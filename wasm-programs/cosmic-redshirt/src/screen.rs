// Copyright 2026  Pierre Krieger

//! Shows the widgets on a display.
//!
//! The widgets are drawn by the CPU, in a [`Screen::pixels`] buffer that always contains the last
//! frame. Only what has changed is drawn again. The rows of pixels that have changed are then
//! written to a buffer of the GPU, which copies this buffer to an image of the swapchain.
//!
//! The pointer is only added to the rows that are sent to the GPU, so that [`Screen::pixels`] still
//! contains what is under it.

use crate::{next_response, util, vulkan};
use alloc::{vec, vec::Vec};
use cosmic::iced::{Color, Point, Rectangle, Size};
use iced_tiny_skia::graphics::{Viewport, damage};

/// The rows of pixels are always sent to the GPU in groups of this number of rows. Guarantees that
/// the offsets and the sizes are multiples of `non-coherent-atom-size`, which is at most 256.
const ROWS_GROUP_LEN: usize = 64;

/// Display, and everything that is necessary in order to draw on it.
pub struct Screen {
    /// Size of the display in pixels.
    size: Size<u32>,
    /// Content of the display, without the pointer. Four bytes per pixel: blue, green, red, and
    /// alpha. Contains additional rows, so that the number of rows is a multiple of
    /// [`ROWS_GROUP_LEN`].
    pixels: Vec<u8>,
    /// Used when drawing. The content doesn't matter.
    clip_mask: tiny_skia::Mask,
    /// What [`Screen::pixels`] contains. `None` if nothing has been drawn yet.
    drawn_layers: Option<Vec<iced_tiny_skia::Layer>>,
    /// Image of the pointer. The pointed position is the top-left corner.
    pointer_image: tiny_skia::Pixmap,
    /// Position of the top-left corner of [`Screen::pointer_image`] in the last frame.
    drawn_pointer: Option<(i32, i32)>,
    /// True if the images of the swapchain start with the red rather than the blue.
    red_first: bool,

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
        let size = Size::new(
            display_mode.visible_region.width,
            display_mode.visible_region.height,
        );

        let capabilities = request!(
            emit_get_swapchain_capabilities_request_with_id,
            GetSwapchainCapabilitiesResponse::SwapchainCapabilities,
            vulkan::GetSwapchainCapabilitiesRequest {
                tag: (),
                physical_device: physical_device.clone(),
                display_mode: display_mode.display_mode.clone(),
            }
        );
        // VK_FORMAT_B8G8R8A8_UNORM or VK_FORMAT_R8G8B8A8_UNORM. The colors that `libcosmic` draws
        // are already in the sRGB color space.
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

        // White arrow with a black border, similar to the one of the `compositor` program.
        let mut path = tiny_skia::PathBuilder::new();
        path.move_to(1.0, 1.0);
        path.line_to(1.0, 18.0);
        path.line_to(4.9, 14.4);
        path.line_to(7.4, 20.2);
        path.line_to(10.0, 19.1);
        path.line_to(7.5, 13.4);
        path.line_to(13.0, 13.0);
        path.close();
        let (Some(path), Some(mut pointer_image), Some(clip_mask)) = (
            path.finish(),
            tiny_skia::Pixmap::new(16, 24),
            tiny_skia::Mask::new(size.width, size.height),
        ) else {
            // These functions only fail if the path is empty or if a size is 0.
            unreachable!()
        };
        let mut paint = tiny_skia::Paint::default();
        pointer_image.stroke_path(
            &path,
            &paint,
            &tiny_skia::Stroke {
                width: 2.5,
                ..tiny_skia::Stroke::default()
            },
            tiny_skia::Transform::identity(),
            None,
        );
        paint.set_color(tiny_skia::Color::WHITE);
        pointer_image.fill_path(
            &path,
            &paint,
            tiny_skia::FillRule::Winding,
            tiny_skia::Transform::identity(),
            None,
        );

        Screen {
            size,
            pixels,
            clip_mask,
            drawn_layers: None,
            pointer_image,
            drawn_pointer: None,
            red_first: matches!(image_format, vulkan::Format(37)),
            device,
            queue_family_index,
            memory,
            swapchain,
            images,
            image_acquired,
            fence,
        }
    }

    /// Returns the size of the display in pixels.
    pub fn size(&self) -> Size {
        Size::new(
            util::u32_to_f32(self.size.width),
            util::u32_to_f32(self.size.height),
        )
    }

    /// Shows what the widgets have drawn with `renderer`. `pointer` is the position of the
    /// pointer, or `None` if it isn't on the display.
    ///
    /// `background` must always be the same.
    ///
    /// Does nothing if the content of the display wouldn't change. Otherwise, waits until the
    /// previous frame is on the display.
    ///
    /// # Panic
    ///
    /// Panics if the GPU doesn't work.
    pub fn present(
        &mut self,
        renderer: &mut cosmic::Renderer,
        background: Color,
        pointer: Option<Point>,
    ) {
        let entire_screen = Rectangle::with_size(self.size());
        let damage = match &self.drawn_layers {
            Some(drawn_layers) => damage::group(
                damage::diff(
                    drawn_layers,
                    renderer.layers(),
                    |layer| vec![layer.bounds],
                    iced_tiny_skia::Layer::damage,
                ),
                entire_screen,
            ),
            None => vec![entire_screen],
        };
        if !damage.is_empty() {
            let Some(mut pixels) = tiny_skia::PixmapMut::from_bytes(
                &mut self.pixels,
                self.size.width,
                self.size.height,
            ) else {
                // Only fails if the buffer is too small.
                unreachable!()
            };
            renderer.draw(
                &mut pixels,
                &mut self.clip_mask,
                &Viewport::with_physical_size(self.size, 1.0),
                &damage,
                background,
            );
            self.drawn_layers = Some(renderer.layers().to_vec());
        }

        // The rows that must be sent to the GPU.
        let mut first_row = self.size.height;
        let mut end_row = 0;
        for rectangle in &damage {
            first_row = first_row.min(util::floor_to_u32(rectangle.y));
            end_row = end_row.max(util::floor_to_u32(rectangle.y + rectangle.height + 1.0));
        }
        let pointer = pointer.map(|position| {
            (
                util::floor_to_i32(position.x),
                util::floor_to_i32(position.y),
            )
        });
        if pointer != self.drawn_pointer {
            for (_, y) in [pointer, self.drawn_pointer].into_iter().flatten() {
                first_row = first_row.min(u32::try_from(y).unwrap_or(0));
                end_row = end_row.max(
                    u32::try_from(y)
                        .unwrap_or(0)
                        .saturating_add(self.pointer_image.height()),
                );
            }
            self.drawn_pointer = pointer;
        }
        end_row = end_row.min(self.size.height);
        if first_row >= end_row {
            return;
        }

        let (Ok(width), Ok(first_row), Ok(end_row)) = (
            usize::try_from(self.size.width),
            usize::try_from(first_row),
            usize::try_from(end_row),
        ) else {
            // `usize` is at least 32 bits on all the supported platforms.
            unreachable!()
        };
        let first_row = first_row - first_row % ROWS_GROUP_LEN;
        let end_row = end_row.next_multiple_of(ROWS_GROUP_LEN);
        let mut rows = self.pixels[first_row * width * 4..end_row * width * 4].to_vec();
        if let Some((x, y)) = pointer {
            let (Ok(num_rows), Ok(first_row)) =
                (u32::try_from(end_row - first_row), i32::try_from(first_row))
            else {
                // No GPU supports such large images.
                unreachable!()
            };
            let Some(mut pixels) =
                tiny_skia::PixmapMut::from_bytes(&mut rows, self.size.width, num_rows)
            else {
                // Only fails if the buffer is too small or empty.
                unreachable!()
            };
            // The order of the colors doesn't matter, as the pointer is black and white.
            pixels.draw_pixmap(
                x.saturating_sub(1),
                y.saturating_sub(1).saturating_sub(first_row),
                self.pointer_image.as_ref(),
                &tiny_skia::PixmapPaint::default(),
                tiny_skia::Transform::identity(),
                None,
            );
        }
        if self.red_first {
            for pixel in rows.as_chunks_mut::<4>().0 {
                pixel.swap(0, 2);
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
                    offset: u64::try_from(first_row * width * 4).unwrap_or_else(|_| unreachable!()),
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
