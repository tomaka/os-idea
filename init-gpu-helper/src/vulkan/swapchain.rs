//! Swapchains created by the program, and how their images reach the screen.
//!
//! The helper isn't allowed to control the monitors. Instead, `init` provides buffers whose content
//! it is able to show on the screen. When the program presents an image, the GPU copies the image to
//! memory that the CPU can read, after which a thread copies this memory to one of these buffers.
//!
//! These copies work with all GPUs and all monitors, including when the GPU that renders isn't the
//! one that the monitor is connected to.
// TODO: avoid the copies when possible, by making the GPU write directly to the buffers

use super::{
    DeviceState, Event, RequestError, Response,
    bindings::vulkan,
    encode_error,
    objects::{Device, Mapping, Object, ObjectKind},
};
use alloc::{collections::VecDeque, sync::Arc, vec, vec::Vec};
use ash::vk;
use core::ptr::NonNull;
use std::{
    os::fd::OwnedFd,
    sync::{Mutex, mpsc},
};

/// Swapchain that belongs to a device.
pub struct Swapchain {
    /// Device that the swapchain was created from.
    pub device: Arc<Device>,
    /// Identifier of the window that shows the images.
    pub window: u32,
    /// `true` if the program has replaced the swapchain with another one.
    pub retired: bool,
    /// Size in pixels of the images.
    extent: vk::Extent2D,
    /// Number of bytes between two rows of the buffers of the window.
    pitch: u32,
    /// Images of the swapchain.
    images: Vec<SwapchainImage>,
    /// Requests that are waiting for an image to be available, from the oldest to the newest.
    waiting: VecDeque<AcquireRequest>,
    /// Where to send the images to show. The thread at the other end destroys the window once this
    /// sender is destroyed.
    presentations: mpsc::Sender<Presentation>,
}

/// Image of a [`Swapchain`].
struct SwapchainImage {
    /// The Vulkan image.
    image: Arc<Object>,
    /// Buffer that the image is copied to. Bound to host-visible memory.
    readback_buffer: Arc<Object>,
    /// Command buffer that copies the image to [`SwapchainImage::readback_buffer`], and queue family
    /// that it can be submitted to. `None` if the image has never been presented.
    copy_commands: Option<(u32, Arc<Object>)>,
    /// Who is using the image.
    state: ImageState,
}

/// See [`SwapchainImage::state`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum ImageState {
    /// The image can be acquired.
    Available,
    /// The program is using the image.
    Acquired,
    /// The image has been presented, and its content is still on the screen or on its way to it.
    Presented,
}

/// Request to acquire an image.
pub struct AcquireRequest {
    /// Identifier of the request to answer.
    pub request_id: u32,
    /// Semaphore to signal, or null.
    pub semaphore: vk::Semaphore,
    /// Fence to signal, or null.
    pub fence: vk::Fence,
    /// Objects that own [`AcquireRequest::semaphore`] and [`AcquireRequest::fence`].
    pub used: Vec<Arc<Object>>,
}

/// Message sent to the thread that copies the images to the screen.
struct Presentation {
    /// Index of the image.
    image_index: u32,
    /// Timeline semaphore to wait for, and its value.
    copy_finished: (Arc<Object>, u64),
}

/// Buffer provided by `init`, mapped in memory.
struct DisplayBuffer {
    /// The DMA-BUF.
    fd: OwnedFd,
    /// Start of the mapping.
    pointer: Mapping,
    /// Size in bytes of the mapping.
    size: usize,
}

impl Drop for DisplayBuffer {
    fn drop(&mut self) {
        // SAFETY: the memory was mapped with this size, and nothing uses it anymore.
        // Unmapping an existing mapping never fails.
        let _ = unsafe { rustix::mm::munmap(self.pointer.0.as_ptr().cast(), self.size) };
    }
}

impl Swapchain {
    /// Creates a swapchain from its images, and from the window that shows them.
    ///
    /// `buffers` are the buffers of the window, `pitch` is the number of bytes between two rows of
    /// these buffers, and `extent` is their size in pixels. Each pixel is 4 bytes, both in the
    /// buffers and in the images.
    ///
    /// If an error is returned, the caller must destroy the window.
    ///
    /// # Panic
    ///
    /// Panics if the number of images is different from the number of buffers.
    pub fn new(
        device: Arc<Device>,
        window: u32,
        images: Vec<Arc<Object>>,
        buffers: Vec<OwnedFd>,
        pitch: u32,
        extent: vk::Extent2D,
        events: mpsc::Sender<Event>,
    ) -> Result<Self, vk::Result> {
        assert_eq!(images.len(), buffers.len());

        let size = u64::from(pitch) * u64::from(extent.height);
        let size_usize = usize::try_from(size).map_err(|_| vk::Result::ERROR_OUT_OF_HOST_MEMORY)?;

        let mut swapchain_images = Vec::with_capacity(images.len());
        // For each image, the memory that the GPU writes, and the buffer to copy it to.
        let mut copies = Vec::with_capacity(images.len());
        for (image, fd) in images.into_iter().zip(buffers) {
            // SAFETY: the size isn't zero, and the kernel chooses an address that isn't used.
            let pointer = unsafe {
                rustix::mm::mmap(
                    core::ptr::null_mut(),
                    size_usize,
                    rustix::mm::ProtFlags::READ | rustix::mm::ProtFlags::WRITE,
                    rustix::mm::MapFlags::SHARED,
                    &fd,
                    0,
                )
            }
            .map_err(|_| vk::Result::ERROR_MEMORY_MAP_FAILED)?;
            let display_buffer = DisplayBuffer {
                fd,
                // The kernel never successfully maps memory at a null address.
                pointer: Mapping(
                    NonNull::new(pointer.cast::<u8>()).unwrap_or_else(|| unreachable!()),
                ),
                size: size_usize,
            };

            // SAFETY: the size isn't zero.
            let buffer = unsafe {
                device.device.create_buffer(
                    &vk::BufferCreateInfo::default()
                        .size(size)
                        .usage(vk::BufferUsageFlags::TRANSFER_DST),
                    None,
                )
            }?;
            // From now on, the buffer is destroyed automatically.
            let readback_buffer = Arc::new(Object {
                kind: ObjectKind::Buffer {
                    buffer,
                    bound_memory: Mutex::new(None),
                },
                dependencies: Vec::new(),
                device: device.clone(),
            });
            // SAFETY: the buffer belongs to the device.
            let requirements = unsafe { device.device.get_buffer_memory_requirements(buffer) };
            // Reading from memory that isn't cached is extremely slow. Vulkan guarantees that at
            // least one type is host-visible.
            let memory = device.allocate_memory(
                requirements,
                &[
                    vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_CACHED,
                    vk::MemoryPropertyFlags::HOST_VISIBLE,
                ],
            )?;
            // SAFETY: the memory comes from the requirements of the buffer.
            unsafe { device.device.bind_buffer_memory(buffer, memory.0, 0) }?;
            // SAFETY: the memory is host-visible and isn't mapped yet.
            let pointer = unsafe {
                device
                    .device
                    .map_memory(memory.0, 0, vk::WHOLE_SIZE, vk::MemoryMapFlags::empty())
            }?;
            let ObjectKind::Buffer { bound_memory, .. } = &readback_buffer.kind else {
                unreachable!()
            };
            *bound_memory.lock().unwrap_or_else(|_| unreachable!()) = Some(memory.1);

            copies.push((
                memory.0,
                // Vulkan never successfully maps memory at a null address.
                Mapping(NonNull::new(pointer.cast::<u8>()).unwrap_or_else(|| unreachable!())),
                readback_buffer.clone(),
                display_buffer,
            ));
            swapchain_images.push(SwapchainImage {
                image,
                readback_buffer,
                copy_commands: None,
                state: ImageState::Available,
            });
        }

        let (presentations, presentations_rx) = mpsc::channel::<Presentation>();
        let thread_device = device.clone();
        std::thread::Builder::new()
            .spawn(move || {
                while let Ok(presentation) = presentations_rx.recv() {
                    let device = &thread_device.device;
                    let (memory, source, _, destination) =
                        // `u32` always fits in `usize` on supported platforms.
                        &copies[usize::try_from(presentation.image_index)
                            .unwrap_or_else(|_| unreachable!())];

                    let ObjectKind::Semaphore { semaphore, .. } = presentation.copy_finished.0.kind
                    else {
                        unreachable!()
                    };
                    // SAFETY: the semaphore and the memory belong to the device. The range to
                    // invalidate is the entire memory, which is mapped.
                    let copied = unsafe {
                        device
                            .wait_semaphores(
                                &vk::SemaphoreWaitInfo::default()
                                    .semaphores(&[semaphore])
                                    .values(&[presentation.copy_finished.1]),
                                u64::MAX,
                            )
                            .and_then(|()| {
                                // This has no effect if the memory is coherent.
                                device.invalidate_mapped_memory_ranges(&[
                                    vk::MappedMemoryRange::default()
                                        .memory(*memory)
                                        .size(vk::WHOLE_SIZE),
                                ])
                            })
                    };
                    // If an error happens, the device has been lost. The buffer is presented anyway,
                    // as the image would otherwise never become available again.
                    if copied.is_ok() {
                        // Start and end of a write by the CPU. These values are
                        // `DMA_BUF_SYNC_WRITE | DMA_BUF_SYNC_START` and
                        // `DMA_BUF_SYNC_WRITE | DMA_BUF_SYNC_END`. An error could only lead to a
                        // glitch on the screen.
                        // SAFETY: the operation is `DMA_BUF_IOCTL_SYNC`, whose parameter is a
                        // `struct dma_buf_sync`, which only contains a 64 bits number.
                        let _ = unsafe {
                            rustix::ioctl::ioctl(
                                &destination.fd,
                                rustix::ioctl::Setter::<
                                    { rustix::ioctl::opcode::write::<u64>(b'b', 0) },
                                    u64,
                                >::new(2),
                            )
                        };
                        // SAFETY: both memory areas have this size and don't overlap. The GPU has
                        // finished writing the source, and only writes it again after `init` has
                        // released the buffer.
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                source.0.as_ptr(),
                                destination.pointer.0.as_ptr(),
                                destination.size,
                            );
                        }
                        // SAFETY: see above.
                        let _ = unsafe {
                            rustix::ioctl::ioctl(
                                &destination.fd,
                                rustix::ioctl::Setter::<
                                    { rustix::ioctl::opcode::write::<u64>(b'b', 0) },
                                    u64,
                                >::new(2 | 4),
                            )
                        };
                    }

                    // See `Vulkan::request`.
                    let _ = events.send(Event::Present {
                        window,
                        buffer: presentation.image_index,
                    });
                }

                // The buffers must no longer be used when the window is destroyed.
                drop(copies);
                drop(thread_device);
                let _ = events.send(Event::DestroyWindow { window });
            })
            .map_err(|_| vk::Result::ERROR_OUT_OF_HOST_MEMORY)?;

        Ok(Swapchain {
            device,
            window,
            retired: false,
            extent,
            pitch,
            images: swapchain_images,
            waiting: VecDeque::new(),
            presentations,
        })
    }

    /// Returns `true` if the object is one of the images of the swapchain.
    #[inline]
    pub fn contains_image(&self, object: &Arc<Object>) -> bool {
        self.images
            .iter()
            .any(|image| Arc::ptr_eq(&image.image, object))
    }

    /// Prevents any new image from being acquired. Returns the responses to the requests that were
    /// waiting for one.
    pub fn retire(&mut self) -> Vec<Response> {
        self.retired = true;
        self.waiting
            .drain(..)
            .map(|request| Response {
                id: request.request_id,
                message: encode_error(vk::Result::ERROR_OUT_OF_DATE_KHR),
            })
            .collect::<Vec<_>>()
    }

    /// Must be called when `init` has released one of the buffers of the window.
    pub fn buffer_released(&mut self, buffer: u32) {
        if let Some(image) = usize::try_from(buffer)
            .ok()
            .and_then(|buffer| self.images.get_mut(buffer))
        {
            image.state = ImageState::Available;
        }
    }

    /// Adds a request to acquire an image. [`Swapchain::answer_acquire_requests`] must be called
    /// afterwards.
    #[inline]
    pub fn acquire(&mut self, request: AcquireRequest) {
        self.waiting.push_back(request);
    }

    /// Returns the responses to the requests for which an image is available.
    ///
    /// `state` must be the state of [`Swapchain::device`].
    pub fn answer_acquire_requests(&mut self, state: &mut DeviceState) -> Vec<Response> {
        let mut responses = Vec::new();
        while let Some((image_index, image)) = (0u32..)
            .zip(&mut self.images)
            .find(|(_, image)| image.state == ImageState::Available)
            && let Some(request) = self.waiting.pop_front()
        {
            // The image can be written immediately, but there is no other way to signal a fence or
            // a binary semaphore than using a queue.
            let result = if request.used.is_empty() {
                Ok(0)
            } else if let Some(queue) = state.queues.values_mut().next() {
                let signal_semaphores = [vk::SemaphoreSubmitInfo::default()
                    .semaphore(request.semaphore)
                    .stage_mask(vk::PipelineStageFlags2::ALL_COMMANDS)];
                queue.submit(
                    &state.device,
                    &[vk::SubmitInfo2::default().signal_semaphore_infos(
                        if request.semaphore == vk::Semaphore::null() {
                            &[]
                        } else {
                            &signal_semaphores
                        },
                    )],
                    request.fence,
                    request.used,
                )
            } else {
                Err(vk::Result::ERROR_VALIDATION_FAILED_EXT)
            };
            let message = match result {
                Ok(_) => {
                    image.state = ImageState::Acquired;
                    let mut message = Vec::new();
                    vulkan::NextImageAcquired {
                        tag: (),
                        image_index,
                    }
                    .encode_into(|bytes| message.extend_from_slice(bytes));
                    message
                }
                Err(err) => encode_error(err),
            };
            responses.push(Response {
                id: request.request_id,
                message,
            });
        }
        responses
    }

    /// Shows an image on the screen once the given semaphores are signaled. `used` are the objects
    /// that own the semaphores.
    ///
    /// `state` must be the state of [`Swapchain::device`].
    pub fn present(
        &mut self,
        state: &mut DeviceState,
        (queue_family_index, queue_index): (u32, u32),
        image_index: u32,
        wait_semaphores: &[vk::Semaphore],
        mut used: Vec<Arc<Object>>,
    ) -> Result<(), RequestError> {
        let device = &state.device;
        let queue = state
            .queues
            .get_mut(&(queue_family_index, queue_index))
            .ok_or(vk::Result::ERROR_VALIDATION_FAILED_EXT)?;
        let image = usize::try_from(image_index)
            .ok()
            .and_then(|index| self.images.get_mut(index))
            .filter(|image| image.state == ImageState::Acquired)
            .ok_or(vk::Result::ERROR_VALIDATION_FAILED_EXT)?;

        let copy_commands = match &image.copy_commands {
            Some((family, commands)) if *family == queue_family_index => commands.clone(),
            _ => {
                let (ObjectKind::Image { image: source, .. }, ObjectKind::Buffer { buffer, .. }) =
                    (&image.image.kind, &image.readback_buffer.kind)
                else {
                    unreachable!()
                };
                let subresource = vk::ImageSubresourceLayers::default()
                    .aspect_mask(vk::ImageAspectFlags::COLOR)
                    .layer_count(1);

                let (mut object, command_buffer) =
                    device.allocate_command_buffer(queue_family_index)?;
                // SAFETY: the command buffer has just been allocated, and all the objects belong to
                // the device and stay alive for as long as the command buffer.
                unsafe {
                    device.device.begin_command_buffer(
                        command_buffer,
                        &vk::CommandBufferBeginInfo::default(),
                    )?;
                    // `VK_IMAGE_LAYOUT_PRESENT_SRC_KHR` is replaced with
                    // `VK_IMAGE_LAYOUT_GENERAL`, see the `convert` module.
                    device.device.cmd_pipeline_barrier2(
                        command_buffer,
                        &vk::DependencyInfo::default().memory_barriers(&[
                            vk::MemoryBarrier2::default()
                                .src_stage_mask(vk::PipelineStageFlags2::ALL_COMMANDS)
                                .src_access_mask(vk::AccessFlags2::MEMORY_WRITE)
                                .dst_stage_mask(vk::PipelineStageFlags2::ALL_TRANSFER)
                                .dst_access_mask(vk::AccessFlags2::TRANSFER_READ),
                        ]),
                    );
                    device.device.cmd_copy_image_to_buffer(
                        command_buffer,
                        *source,
                        vk::ImageLayout::GENERAL,
                        *buffer,
                        &[vk::BufferImageCopy::default()
                            .buffer_row_length(self.pitch / 4)
                            .image_subresource(subresource)
                            .image_extent(vk::Extent3D {
                                width: self.extent.width,
                                height: self.extent.height,
                                depth: 1,
                            })],
                    );
                    device.device.cmd_pipeline_barrier2(
                        command_buffer,
                        &vk::DependencyInfo::default().memory_barriers(&[
                            vk::MemoryBarrier2::default()
                                .src_stage_mask(vk::PipelineStageFlags2::ALL_TRANSFER)
                                .src_access_mask(vk::AccessFlags2::TRANSFER_WRITE)
                                .dst_stage_mask(vk::PipelineStageFlags2::HOST)
                                .dst_access_mask(vk::AccessFlags2::HOST_READ),
                        ]),
                    );
                    device.device.end_command_buffer(command_buffer)?;
                }
                object.dependencies = vec![image.image.clone(), image.readback_buffer.clone()];
                let object = Arc::new(object);
                image.copy_commands = Some((queue_family_index, object.clone()));
                object
            }
        };

        let ObjectKind::CommandBuffer { command_buffer, .. } = copy_commands.kind else {
            unreachable!()
        };
        used.push(copy_commands);
        let submission = queue.submit(
            device,
            &[vk::SubmitInfo2::default()
                .wait_semaphore_infos(
                    &wait_semaphores
                        .iter()
                        .map(|semaphore| {
                            vk::SemaphoreSubmitInfo::default()
                                .semaphore(*semaphore)
                                .stage_mask(vk::PipelineStageFlags2::ALL_COMMANDS)
                        })
                        .collect::<Vec<_>>(),
                )
                .command_buffer_infos(&[
                    vk::CommandBufferSubmitInfo::default().command_buffer(command_buffer)
                ])],
            vk::Fence::null(),
            used,
        )?;
        image.state = ImageState::Presented;
        // The thread only stops once the sender is destroyed.
        let _ = self.presentations.send(Presentation {
            image_index,
            copy_finished: (queue.timeline_object.clone(), submission),
        });
        Ok(())
    }
}

/// Returns all the usages that the images of a swapchain can have.
#[inline]
pub fn supported_usage() -> vk::ImageUsageFlags {
    vk::ImageUsageFlags::TRANSFER_SRC
        | vk::ImageUsageFlags::TRANSFER_DST
        | vk::ImageUsageFlags::SAMPLED
        | vk::ImageUsageFlags::COLOR_ATTACHMENT
}

/// Returns the formats that the images of a swapchain can have on the given physical device, from
/// the most to the least preferred.
///
/// All of them have the same memory layout as `DRM_FORMAT_XRGB8888`.
pub fn formats_by_preference(
    instance: &ash::Instance,
    physical_device: vk::PhysicalDevice,
    extent: vk::Extent2D,
) -> Vec<vk::Format> {
    [vk::Format::B8G8R8A8_SRGB, vk::Format::B8G8R8A8_UNORM]
        .into_iter()
        .filter(|format| {
            // SAFETY: the physical device belongs to the instance.
            unsafe {
                instance.get_physical_device_image_format_properties(
                    physical_device,
                    *format,
                    vk::ImageType::TYPE_2D,
                    vk::ImageTiling::OPTIMAL,
                    supported_usage(),
                    vk::ImageCreateFlags::empty(),
                )
            }
            .is_ok_and(|properties| {
                properties.max_extent.width >= extent.width
                    && properties.max_extent.height >= extent.height
            })
        })
        .collect::<Vec<_>>()
}
