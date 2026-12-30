// Copyright 2026  Pierre Krieger

//! Shows an image on a display.
//!
//! The image is in a [`Screen::pixels`] buffer that always contains the last frame. The rows of
//! pixels that have changed are written to a buffer of the GPU, which copies this buffer to an image
//! of the swapchain.
//!
//! The pointer is only added to the rows that are sent to the GPU, so that [`Screen::pixels`] still
//! contains what is under it.

use crate::{next_response, util, vulkan};
use alloc::{vec, vec::Vec};
use core::ops::Range;

/// The rows of pixels are always sent to the GPU in groups of this number of rows. Guarantees that
/// the offsets and the sizes are multiples of `non-coherent-atom-size`, which is at most 256.
const ROWS_GROUP_LEN: usize = 64;

/// Display, and everything that is necessary in order to draw on it.
pub struct Screen {
    /// Size of the display in pixels.
    width: usize,
    /// See [`Screen::width`].
    height: usize,
    /// Content of the display, without the pointer. Four bytes per pixel, in the order that the
    /// images of the swapchain use. Contains additional rows, so that the number of rows is a
    /// multiple of [`ROWS_GROUP_LEN`].
    pixels: Vec<u8>,
    /// Rows of [`Screen::pixels`] that have changed since the last frame.
    changed_rows: Range<usize>,
    /// Position of the pointer in the last frame.
    drawn_pointer: Option<[i32; 2]>,
    /// `true` if the images of the swapchain start with the blue rather than the red.
    blue_first: bool,

    device: vulkan::Device,
    /// Index of the queue family of the only queue of the device.
    queue_family_index: u32,
    /// Memory of the buffer that is copied to the images.
    memory: vulkan::DeviceMemory,
    /// List of images that are shown on the display.
    swapchain: vulkan::Swapchain,
    /// For each image of the swapchain, the command buffer that copies the buffer to the image,
    /// and the semaphore signaled when it has finished.
    images: Vec<(vulkan::CommandBuffer, vulkan::Semaphore)>,
    /// Signaled when the image to draw on can be written.
    image_acquired: vulkan::Semaphore,
    /// Signaled when the GPU isn't using the buffer.
    fence: vulkan::Fence,
}

/// Sends a request on the `vulkan` interface, waits for its response, and evaluates to the content
/// of the given variant of the response. Panics if the response is anything else.
macro_rules! request {
    ($emit:ident, $response:ident :: $variant:ident, $request:expr) => {{
        vulkan::$emit(0, &$request);
        match vulkan::$response::decode(&next_response()) {
            Ok(vulkan::$response::$variant(response)) => response,
            // TODO: create everything again if the device is lost
            response => panic!("{} failed: {response:?}", stringify!($emit)),
        }
    }};
}

impl Screen {
    /// Uses the preferred display.
    ///
    /// # Panic
    ///
    /// Panics if there is no display, or if the GPU doesn't work.
    pub fn new() -> Self {
        vulkan::emit_enumerate_physical_devices_request_with_id(
            0,
            &vulkan::EnumeratePhysicalDevicesRequest { tag: () },
        );
        let response = next_response();
        let physical_devices = match vulkan::EnumeratePhysicalDevicesResponse::decode(&response) {
            Ok(vulkan::EnumeratePhysicalDevicesResponse::PhysicalDevices(devices)) => {
                devices.physical_devices
            }
            response => panic!("failed to enumerate the GPUs: {response:?}"),
        };
        // The devices are sorted by preference.
        let Some(properties) = physical_devices.first() else {
            panic!("no GPU found")
        };
        let physical_device = vulkan::PhysicalDevice(0);

        vulkan::emit_enumerate_displays_request_with_id(
            0,
            &vulkan::EnumerateDisplaysRequest {
                tag: (),
                physical_device: physical_device.clone(),
            },
        );
        let response = next_response();
        let displays = match vulkan::EnumerateDisplaysResponse::decode(&response) {
            Ok(vulkan::EnumerateDisplaysResponse::Displays(displays)) => displays.displays,
            response => panic!("failed to enumerate the displays: {response:?}"),
        };
        let Some(display) = displays.first() else {
            panic!("no display found")
        };
        let display_mode = &display.modes[0];
        let size = &display_mode.visible_region;

        let capabilities = request!(
            emit_get_swapchain_capabilities_request_with_id,
            GetSwapchainCapabilitiesResponse::SwapchainCapabilities,
            vulkan::GetSwapchainCapabilitiesRequest {
                tag: (),
                physical_device: physical_device.clone(),
                display_mode: display_mode.display_mode.clone(),
            }
        );
        // VK_FORMAT_B8G8R8A8_UNORM or VK_FORMAT_R8G8B8A8_UNORM. The pixels are
        // already in the sRGB color space.
        let Some(image_format) = capabilities
            .formats
            .iter()
            .find(|format| matches!(format, vulkan::Format(44 | 37)))
        else {
            panic!("the display doesn't support any known format")
        };
        let Some(queue_family_index) =
            capabilities
                .queue_family_indices
                .iter()
                .copied()
                .find(|index| {
                    usize::try_from(*index)
                        .ok()
                        .and_then(|index| properties.queue_families.get(index))
                        // VK_QUEUE_GRAPHICS_BIT, which implies that copies are supported.
                        .is_some_and(|family| family.queue_flags & 0x1 != 0)
                })
        else {
            panic!("the GPU can't both draw and display images")
        };

        let device = request!(
            emit_create_device_request_with_id,
            CreateDeviceResponse::DeviceCreated,
            vulkan::CreateDeviceRequest {
                tag: (),
                physical_device,
                queues: vec![vulkan::DeviceQueueCreateInfo {
                    queue_family_index,
                    queue_priorities: vec![1.0],
                }],
                enabled_features: vec![],
            }
        )
        .device;

        let (Ok(width), Ok(height)) = (usize::try_from(size.width), usize::try_from(size.height))
        else {
            // `usize` is at least 32 bits on all the supported platforms.
            unreachable!()
        };
        let pixels = vec![0; width * 4 * height.next_multiple_of(ROWS_GROUP_LEN)];
        let created = request!(
            emit_create_buffer_request_with_id,
            CreateBufferResponse::BufferCreated,
            vulkan::CreateBufferRequest {
                tag: (),
                device: device.clone(),
                size: u64::try_from(pixels.len()).unwrap_or_else(|_| unreachable!()),
                // VK_BUFFER_USAGE_TRANSFER_SRC_BIT
                usage: vulkan::BufferUsageFlags(0x1),
                concurrent_queue_families: vec![],
            }
        );
        let buffer = created.buffer;
        let Some((memory_type_index, _)) =
            (0..)
                .zip(&properties.memory_types)
                .find(|(index, memory_type)| {
                    // VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT
                    created.memory_requirements.memory_type_bits & (1 << index) != 0
                        && memory_type.property_flags & 0x2 != 0
                })
        else {
            // Guaranteed by Vulkan.
            panic!("no memory accessible by the CPU")
        };
        let memory = request!(
            emit_allocate_memory_request_with_id,
            AllocateMemoryResponse::MemoryAllocated,
            vulkan::AllocateMemoryRequest {
                tag: (),
                device: device.clone(),
                allocation_size: created.memory_requirements.size,
                memory_type_index,
            }
        )
        .memory;
        request!(
            emit_bind_buffer_memory_request_with_id,
            BindBufferMemoryResponse::Success,
            vulkan::BindBufferMemoryRequest {
                tag: (),
                buffer: buffer.clone(),
                memory: memory.clone(),
                memory_offset: 0,
            }
        );

        let created = request!(
            emit_create_swapchain_request_with_id,
            CreateSwapchainResponse::SwapchainCreated,
            vulkan::CreateSwapchainRequest {
                tag: (),
                device: device.clone(),
                display_mode: display_mode.display_mode.clone(),
                // One image on the screen, one waiting to be shown, and one being drawn.
                min_image_count: 3
                    .clamp(capabilities.min_image_count, capabilities.max_image_count),
                image_format: image_format.clone(),
                // VK_IMAGE_USAGE_TRANSFER_DST_BIT
                image_usage: vulkan::ImageUsageFlags(0x2),
                concurrent_queue_families: vec![],
                old_swapchain: None,
            }
        );
        let (swapchain, swapchain_images) = (created.swapchain, created.images);

        // Each command buffer is used many times, as only the content of the buffer changes.
        let mut images = Vec::with_capacity(swapchain_images.len());
        for image in swapchain_images {
            let subresource_range = vulkan::ImageSubresourceRange {
                aspect_mask: vulkan::ImageAspectFlags(0x1), // VK_IMAGE_ASPECT_COLOR_BIT
                base_mip_level: 0,
                level_count: 1,
                base_array_layer: 0,
                layer_count: 1,
            };
            let command_buffer = request!(
                emit_create_command_buffer_request_with_id,
                CreateCommandBufferResponse::CommandBufferCreated,
                vulkan::CreateCommandBufferRequest {
                    tag: (),
                    device: device.clone(),
                    queue_family_index,
                    one_time_submit: false,
                    simultaneous_use: false,
                    commands: vec![
                        vulkan::Command::PipelineBarrierCommand(vulkan::PipelineBarrierCommand {
                            tag: (),
                            memory_barriers: vec![],
                            buffer_memory_barriers: vec![],
                            image_memory_barriers: vec![vulkan::ImageMemoryBarrier {
                                // VK_PIPELINE_STAGE_TRANSFER_BIT and VK_ACCESS_TRANSFER_WRITE_BIT
                                src_stage_mask: vulkan::PipelineStageFlags(0x1000),
                                src_access_mask: vulkan::AccessFlags(0x1000),
                                dst_stage_mask: vulkan::PipelineStageFlags(0x1000),
                                dst_access_mask: vulkan::AccessFlags(0x1000),
                                // The previous content of the image isn't needed.
                                old_layout: vulkan::ImageLayout(0), // VK_IMAGE_LAYOUT_UNDEFINED
                                // VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL
                                new_layout: vulkan::ImageLayout(7),
                                queue_family_transfer: None,
                                image: image.clone(),
                                subresource_range: subresource_range.clone(),
                            }],
                        }),
                        vulkan::Command::CopyBufferToImageCommand(
                            vulkan::CopyBufferToImageCommand {
                                tag: (),
                                src_buffer: buffer.clone(),
                                dst_image: image.clone(),
                                // VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL
                                dst_image_layout: vulkan::ImageLayout(7),
                                regions: vec![vulkan::BufferImageCopy {
                                    buffer_offset: 0,
                                    buffer_row_length: 0,
                                    buffer_image_height: 0,
                                    image_subresource: vulkan::ImageSubresourceLayers {
                                        // VK_IMAGE_ASPECT_COLOR_BIT
                                        aspect_mask: vulkan::ImageAspectFlags(0x1),
                                        mip_level: 0,
                                        base_array_layer: 0,
                                        layer_count: 1,
                                    },
                                    image_offset: vulkan::Offset3d { x: 0, y: 0, z: 0 },
                                    image_extent: vulkan::Extent3d {
                                        width: size.width,
                                        height: size.height,
                                        depth: 1,
                                    },
                                }],
                            },
                        ),
                        vulkan::Command::PipelineBarrierCommand(vulkan::PipelineBarrierCommand {
                            tag: (),
                            memory_barriers: vec![],
                            buffer_memory_barriers: vec![],
                            image_memory_barriers: vec![vulkan::ImageMemoryBarrier {
                                // See above.
                                src_stage_mask: vulkan::PipelineStageFlags(0x1000),
                                src_access_mask: vulkan::AccessFlags(0x1000),
                                // What comes next waits for a semaphore.
                                dst_stage_mask: vulkan::PipelineStageFlags(0),
                                dst_access_mask: vulkan::AccessFlags(0),
                                // VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL
                                old_layout: vulkan::ImageLayout(7),
                                // VK_IMAGE_LAYOUT_PRESENT_SRC_KHR
                                new_layout: vulkan::ImageLayout(1_000_001_002),
                                queue_family_transfer: None,
                                image,
                                subresource_range,
                            }],
                        }),
                    ],
                }
            )
            .command_buffer;
            let copied = request!(
                emit_create_semaphore_request_with_id,
                CreateSemaphoreResponse::SemaphoreCreated,
                vulkan::CreateSemaphoreRequest {
                    tag: (),
                    device: device.clone(),
                    initial_value: None,
                }
            )
            .semaphore;
            images.push((command_buffer, copied));
        }

        let image_acquired = request!(
            emit_create_semaphore_request_with_id,
            CreateSemaphoreResponse::SemaphoreCreated,
            vulkan::CreateSemaphoreRequest {
                tag: (),
                device: device.clone(),
                initial_value: None,
            }
        )
        .semaphore;
        let fence = request!(
            emit_create_fence_request_with_id,
            CreateFenceResponse::FenceCreated,
            vulkan::CreateFenceRequest {
                tag: (),
                device: device.clone(),
                signaled: true,
            }
        )
        .fence;

        Screen {
            width,
            height,
            pixels,
            changed_rows: 0..height,
            drawn_pointer: None,
            blue_first: matches!(image_format, vulkan::Format(44)),
            device,
            queue_family_index,
            memory,
            swapchain,
            images,
            image_acquired,
            fence,
        }
    }

    /// Returns the width and the height of the display in pixels.
    pub fn size(&self) -> [u32; 2] {
        // The size of a display is always provided by the GPU as `u32`s.
        [self.width, self.height]
            .map(|length| u32::try_from(length).unwrap_or_else(|_| unreachable!()))
    }

    /// Replaces some rows of pixels, starting from `first_row`. Each pixel is made of four bytes:
    /// red, green, blue, and alpha, which must be opaque.
    ///
    /// This only has an effect on the display after calling [`Screen::present`].
    ///
    /// # Panic
    ///
    /// Panics if the rows are outside of the display, or if the last row is incomplete.
    pub fn set_rows(&mut self, first_row: u32, pixels: &[u8]) {
        let row_len = self.width * 4;
        let first_row = usize::try_from(first_row).unwrap_or(usize::MAX);
        assert!(pixels.len().is_multiple_of(row_len));
        let end_row = first_row.saturating_add(pixels.len() / row_len);
        assert!(end_row <= self.height);

        let target = &mut self.pixels[first_row * row_len..end_row * row_len];
        target.copy_from_slice(pixels);
        if self.blue_first {
            for pixel in target.as_chunks_mut::<4>().0 {
                pixel.swap(0, 2);
            }
        }
        self.changed_rows = if self.changed_rows.is_empty() {
            first_row..end_row
        } else {
            self.changed_rows.start.min(first_row)..self.changed_rows.end.max(end_row)
        };
    }

    /// Updates the display. `pointer` is the position of the pointer, or `None` if it isn't on the
    /// display.
    ///
    /// Does nothing if the content of the display wouldn't change. Otherwise, waits until the
    /// previous frame is on the display.
    ///
    /// # Panic
    ///
    /// Panics if the GPU doesn't work.
    pub fn present(&mut self, pointer: Option<[f32; 2]>) {
        // White arrow with a black border. The pointed position is the top-left corner.
        let pointer_image = [
            "#",
            "##",
            "#.#",
            "#..#",
            "#...#",
            "#....#",
            "#.....#",
            "#......#",
            "#.......#",
            "#........#",
            "#.........#",
            "#......####",
            "#...#..#",
            "#..##..#",
            "#.#  #..#",
            "##   #..#",
            "#     #..#",
            "      #..#",
            "       ##",
        ];

        let mut changed_rows = self.changed_rows.clone();
        self.changed_rows = 0..0;
        let pointer = pointer.map(|position| position.map(util::floor_to_i32));
        if pointer != self.drawn_pointer {
            for [_, y] in [pointer, self.drawn_pointer].into_iter().flatten() {
                let first_row = usize::try_from(y).unwrap_or(0).min(self.height);
                let end_row = (first_row + pointer_image.len()).min(self.height);
                changed_rows = if changed_rows.is_empty() {
                    first_row..end_row
                } else {
                    changed_rows.start.min(first_row)..changed_rows.end.max(end_row)
                };
            }
            self.drawn_pointer = pointer;
        }
        if changed_rows.is_empty() {
            return;
        }

        let first_row = changed_rows.start - changed_rows.start % ROWS_GROUP_LEN;
        let end_row = changed_rows.end.next_multiple_of(ROWS_GROUP_LEN);
        let row_len = self.width * 4;
        let mut rows = self.pixels[first_row * row_len..end_row * row_len].to_vec();
        if let Some([pointer_x, pointer_y]) = pointer {
            for (y, line) in (pointer_y..).zip(pointer_image) {
                let Some(row) = usize::try_from(y)
                    .ok()
                    .and_then(|y| y.checked_sub(first_row))
                    .and_then(|y| rows.chunks_exact_mut(row_len).nth(y))
                else {
                    continue;
                };
                for (x, color) in (pointer_x..).zip(line.bytes()) {
                    if let Some(pixel) = usize::try_from(x)
                        .ok()
                        .and_then(|x| row.as_chunks_mut::<4>().0.get_mut(x))
                    {
                        match color {
                            b'#' => *pixel = [0, 0, 0, 255],
                            b'.' => *pixel = [255; 4],
                            _ => {}
                        }
                    }
                }
            }
        }

        // Wait for the GPU to have finished copying the previous frame, as the buffer and
        // `image_acquired` can't be used before that.
        request!(
            emit_wait_for_fences_request_with_id,
            WaitForFencesResponse::Success,
            vulkan::WaitForFencesRequest {
                tag: (),
                fences: vec![self.fence.clone()],
                wait_all: true,
                timeout: u64::MAX,
            }
        );
        let image_index = request!(
            emit_acquire_next_image_request_with_id,
            AcquireNextImageResponse::NextImageAcquired,
            vulkan::AcquireNextImageRequest {
                tag: (),
                swapchain: self.swapchain.clone(),
                semaphore: Some(self.image_acquired.clone()),
                fence: None,
            }
        )
        .image_index;
        let Some((command_buffer, copied)) = usize::try_from(image_index)
            .ok()
            .and_then(|index| self.images.get(index))
        else {
            panic!("invalid image index")
        };
        request!(
            emit_reset_fences_request_with_id,
            ResetFencesResponse::Success,
            vulkan::ResetFencesRequest {
                tag: (),
                fences: vec![self.fence.clone()],
            }
        );
        request!(
            emit_flush_memory_request_with_id,
            FlushMemoryResponse::Success,
            vulkan::FlushMemoryRequest {
                tag: (),
                memory_ranges: vec![vulkan::FlushedMemoryRange {
                    memory: self.memory.clone(),
                    offset: u64::try_from(first_row * row_len).unwrap_or_else(|_| unreachable!()),
                    data: &rows,
                }],
            }
        );
        request!(
            emit_queue_submit_request_with_id,
            QueueSubmitResponse::Success,
            vulkan::QueueSubmitRequest {
                tag: (),
                device: self.device.clone(),
                queue_family_index: self.queue_family_index,
                queue_index: 0,
                submits: vec![vulkan::SubmitInfo {
                    wait_semaphores: vec![vulkan::SemaphoreSubmitInfo {
                        semaphore: self.image_acquired.clone(),
                        value: 0,
                        // VK_PIPELINE_STAGE_TRANSFER_BIT
                        stage_mask: vulkan::PipelineStageFlags(0x1000),
                    }],
                    command_buffers: vec![command_buffer.clone()],
                    signal_semaphores: vec![vulkan::SemaphoreSubmitInfo {
                        semaphore: copied.clone(),
                        value: 0,
                        // VK_PIPELINE_STAGE_ALL_COMMANDS_BIT
                        stage_mask: vulkan::PipelineStageFlags(0x10000),
                    }],
                }],
                fence: Some(self.fence.clone()),
            }
        );
        request!(
            emit_queue_present_request_with_id,
            QueuePresentResponse::Success,
            vulkan::QueuePresentRequest {
                tag: (),
                device: self.device.clone(),
                queue_family_index: self.queue_family_index,
                queue_index: 0,
                wait_semaphores: vec![copied.clone()],
                swapchain: self.swapchain.clone(),
                image_index,
            }
        );
    }
}
