//! Execution of the messages of the `vulkan` interface sent by a program.
//!
//! The [`Vulkan`] struct verifies that the objects that messages refer to exist, belong to the
//! right device, and are of the right kind, that they stay alive for as long as necessary, and that
//! the CPU never accesses memory out of bounds. It doesn't verify the other "valid usage" rules of
//! the Vulkan specification. A program that violates them can thus corrupt the memory of this
//! process or crash it, which is acceptable because a process only handles a single program, and that
//! `init` has removed the privileges of the process.
//!
//! Unless indicated otherwise, this is also what the `SAFETY` comments rely on: the objects passed
//! to Vulkan are valid, and the program is responsible for the rest.

use alloc::{collections::VecDeque, ffi::CString, string::String, sync::Arc, vec, vec::Vec};
use ash::vk;
use core::ptr::NonNull;
use objects::{Device, Instance, Mapping, Object, ObjectKind, Objects, handles};
use std::{
    os::fd::OwnedFd,
    sync::{Mutex, mpsc},
};
use swapchain::{AcquireRequest, Swapchain};

mod commands;
mod convert;
pub mod objects;
mod swapchain;
mod tests;

pub mod bindings {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/vulkan.cddl");
}

use bindings::vulkan;

/// State of the execution of the messages of a program.
pub struct Vulkan {
    /// GPUs that the program can use, in the order in which they are reported to the program.
    physical_devices: Vec<PhysicalDevice>,
    /// Devices created by the program, indexed by identifier. The identifiers are shared with
    /// [`Vulkan::objects`].
    ///
    /// Before removing a device from this list, one must wait for its queues to have finished.
    devices: hashbrown::HashMap<u64, DeviceState, fnv::FnvBuildHasher>,
    /// Objects created by the program, except for the devices.
    objects: Objects,
    /// Swapchains created by the program, indexed by identifier. The identifiers are shared with
    /// [`Vulkan::objects`].
    swapchains: hashbrown::HashMap<u64, Swapchain, fnv::FnvBuildHasher>,
    /// Swapchains whose window hasn't been created by `init` yet, indexed by window.
    pending_swapchains: hashbrown::HashMap<u32, PendingSwapchain, fnv::FnvBuildHasher>,
    /// Displays that the program can use, in the order in which they are reported to the program.
    displays: Vec<Display>,
    /// Identifier of the next window to create.
    next_window: u32,
    /// Where to send the responses and the messages related to windows. Shared with the threads that
    /// wait for the GPU.
    events: mpsc::Sender<Event>,
}

/// GPU that a program can use.
pub struct PhysicalDevice {
    /// Instance that [`PhysicalDevice::physical_device`] belongs to.
    pub instance: Arc<Instance>,
    /// The Vulkan physical device.
    pub physical_device: vk::PhysicalDevice,
}

/// Display that a program can use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Display {
    /// Human-readable name.
    pub name: String,
    /// Size in millimeters, or 0 if unknown.
    pub physical_dimensions: (u32, u32),
    /// Size in pixels.
    pub resolution: (u32, u32),
    /// Refresh rate in thousandths of a hertz.
    pub refresh_rate: u32,
}

/// Event sent on the channel passed to [`Vulkan::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A request has been answered.
    Response(Response),
    /// `init` must create a window, then either [`Vulkan::window_created`] or
    /// [`Vulkan::window_creation_failed`] must be called.
    CreateWindow {
        /// Identifier of the window.
        window: u32,
        /// Index of the display in the list passed to [`Vulkan::new`].
        display: u32,
        /// Number of buffers of the window. Always between 2 and 8.
        buffer_count: u32,
    },
    /// `init` must show the content of a buffer, then [`Vulkan::buffer_released`] must be called
    /// once the buffer is no longer on the screen.
    Present {
        /// Identifier of the window.
        window: u32,
        /// Index of the buffer.
        buffer: u32,
    },
    /// `init` must destroy a window.
    DestroyWindow {
        /// Identifier of the window.
        window: u32,
    },
}

/// See [`Event::Response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Identifier of the request.
    pub id: u32,
    /// The response, already encoded.
    pub message: Vec<u8>,
}

/// Error returned when a message sent on the `vulkan` interface is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidMessage;

/// Device created by the program.
struct DeviceState {
    /// The device itself.
    device: Arc<Device>,
    /// Queues of the device, indexed by queue family and by index within the family.
    queues: hashbrown::HashMap<(u32, u32), Queue, fnv::FnvBuildHasher>,
}

/// See [`Vulkan::pending_swapchains`].
struct PendingSwapchain {
    /// Identifier of the request to answer.
    request_id: u32,
    /// Images of the swapchain.
    images: Vec<Arc<Object>>,
    /// Size in pixels of the images.
    extent: vk::Extent2D,
    /// Device that the swapchain belongs to.
    device: Arc<Device>,
}

/// Queue of a [`DeviceState`].
struct Queue {
    /// The Vulkan queue.
    queue: vk::Queue,
    /// Timeline semaphore whose value is set to `n` when the `n`th submission has finished,
    /// or a later one.
    timeline: vk::Semaphore,
    /// Object that owns [`Queue::timeline`].
    timeline_object: Arc<Object>,
    /// Number of submissions sent to the queue so far.
    num_submissions: u64,
    /// Submissions that the GPU might not have finished yet, from the oldest to the newest. For
    /// each of them, contains the value that [`Queue::timeline`] will have once it has finished,
    /// and the objects that it uses.
    in_progress: VecDeque<(u64, Vec<Arc<Object>>)>,
}

/// Reason why a request can't be answered successfully.
#[derive(Debug)]
pub enum RequestError {
    /// The message can't be decoded.
    InvalidMessage,
    /// The request must be answered with this error.
    Vulkan(vk::Result),
}

impl From<vk::Result> for RequestError {
    #[inline]
    fn from(err: vk::Result) -> Self {
        RequestError::Vulkan(err)
    }
}

/// Optional features of a physical device or of a device.
#[derive(Default)]
struct Features {
    core: vk::PhysicalDeviceFeatures,
    vulkan11: vk::PhysicalDeviceVulkan11Features<'static>,
    vulkan12: vk::PhysicalDeviceVulkan12Features<'static>,
    vulkan13: vk::PhysicalDeviceVulkan13Features<'static>,
    /// Only supported if the device has the `VK_EXT_provoking_vertex` extension.
    provoking_vertex: vk::PhysicalDeviceProvokingVertexFeaturesEXT<'static>,
}

impl Vulkan {
    /// Initializes the state for a program that hasn't sent any message yet.
    ///
    /// All the physical devices must support Vulkan 1.3.
    ///
    /// `generation` must be greater than the ones previously used for the same program.
    pub fn new(
        physical_devices: Vec<PhysicalDevice>,
        displays: Vec<Display>,
        generation: u32,
        events: mpsc::Sender<Event>,
    ) -> Self {
        Vulkan {
            physical_devices,
            devices: hashbrown::HashMap::default(),
            objects: Objects::new(generation),
            swapchains: hashbrown::HashMap::default(),
            pending_swapchains: hashbrown::HashMap::default(),
            displays,
            next_window: 0,
            events,
        }
    }

    /// Must be called when `init` has created a window, after a [`Event::CreateWindow`].
    ///
    /// `buffers` are the DMA-BUFs of the window, and `pitch` is their number of bytes between the
    /// start of two rows.
    pub fn window_created(&mut self, window: u32, pitch: u32, buffers: Vec<OwnedFd>) {
        let Some(pending) = self.pending_swapchains.remove(&window) else {
            return;
        };

        let swapchain = if buffers.len() != pending.images.len()
            || pitch / 4 < pending.extent.width
            || !pitch.is_multiple_of(4)
        {
            Err(vk::Result::ERROR_INITIALIZATION_FAILED)
        } else if !self
            .devices
            .values()
            .any(|state| Arc::ptr_eq(&state.device, &pending.device))
        {
            // The program has destroyed the device in the meantime.
            Err(vk::Result::ERROR_VALIDATION_FAILED_EXT)
        } else {
            Swapchain::new(
                pending.device,
                window,
                pending.images.clone(),
                buffers,
                pitch,
                pending.extent,
                self.events.clone(),
            )
        };

        let message = match swapchain {
            Ok(swapchain) => {
                let images = pending
                    .images
                    .into_iter()
                    .map(|image| vulkan::Image(self.objects.insert_shared(image)))
                    .collect::<Vec<_>>();
                let id = self.objects.allocate_id();
                self.swapchains.insert(id, swapchain);
                let mut message = Vec::new();
                vulkan::SwapchainCreated {
                    tag: (),
                    swapchain: vulkan::Swapchain(id),
                    images,
                }
                .encode_into(|bytes| message.extend_from_slice(bytes));
                message
            }
            Err(err) => {
                let _ = self.events.send(Event::DestroyWindow { window });
                encode_error(err)
            }
        };
        let _ = self.events.send(Event::Response(Response {
            id: pending.request_id,
            message,
        }));
    }

    /// Must be called when `init` has failed to create a window, after a [`Event::CreateWindow`].
    pub fn window_creation_failed(&mut self, window: u32) {
        if let Some(pending) = self.pending_swapchains.remove(&window) {
            let _ = self.events.send(Event::Response(Response {
                id: pending.request_id,
                message: encode_error(vk::Result::ERROR_INITIALIZATION_FAILED),
            }));
        }
    }

    /// Must be called when a buffer that was presented with [`Event::Present`] is no longer on the
    /// screen.
    pub fn buffer_released(&mut self, window: u32, buffer: u32) {
        // The program might have destroyed the swapchain in the meantime.
        let Some((id, swapchain)) = self
            .swapchains
            .iter_mut()
            .find(|(_, swapchain)| swapchain.window == window)
        else {
            return;
        };
        swapchain.buffer_released(buffer);
        let id = *id;
        self.answer_acquire_requests(id);
    }

    /// Executes a notification.
    pub fn notification(&mut self, message: &[u8]) -> Result<(), InvalidMessage> {
        let Ok(vulkan::DestroyNotification {
            tag: (),
            object: id,
        }) = vulkan::DestroyNotification::decode(message)
        else {
            return Err(InvalidMessage);
        };

        self.release_finished_submissions();

        if let Some(DeviceState { device, queues }) = self.devices.remove(&id) {
            let objects = self
                .objects
                .remove_all_unordered(|object| Arc::ptr_eq(&object.device, &device));
            let swapchains = self
                .swapchains
                .extract_if(|_, swapchain| Arc::ptr_eq(&swapchain.device, &device))
                .map(|(_, swapchain)| swapchain)
                .collect::<Vec<_>>();
            for mut swapchain in swapchains {
                for response in swapchain.retire() {
                    let _ = self.events.send(Event::Response(response));
                }
            }
            // The objects must not be destroyed before the GPU has finished, which can take a long
            // time or never happen.
            // If the thread can't be created, the closure is dropped, and thus everything that it
            // contains. The device is likely unusable anyway.
            let _ = std::thread::Builder::new().spawn(move || {
                // An error means that the device has been lost, in which case the GPU has stopped.
                // SAFETY: nothing else uses the queues, as the device is no longer in the list.
                let _ = unsafe { device.device.device_wait_idle() };
                drop(queues);
                drop(objects);
            });
        } else if let Some(mut swapchain) = self.swapchains.remove(&id) {
            for response in swapchain.retire() {
                let _ = self.events.send(Event::Response(response));
            }
            self.objects
                .remove_all_unordered(|object| swapchain.contains_image(object));
        } else if let Some(object) = self.objects.remove(id)
            && let ObjectKind::DescriptorPool {
                pool: destroyed_pool,
            } = &object.kind
        {
            self.objects.remove_all_unordered(|object| {
                matches!(&object.kind, ObjectKind::DescriptorSet { pool, .. }
                    if pool == destroyed_pool)
            });
        }

        Ok(())
    }

    /// Executes a request.
    ///
    /// The response is sent on the channel passed to [`Vulkan::new`], either before this function
    /// returns or later. No response is sent if an error is returned.
    pub fn request(&mut self, id: u32, message: &[u8]) -> Result<(), InvalidMessage> {
        let response = match self.execute_request(id, message) {
            Ok(Some(response)) => response,
            Ok(None) => return Ok(()),
            Err(RequestError::InvalidMessage) => return Err(InvalidMessage),
            Err(RequestError::Vulkan(err)) => encode_error(err),
        };
        // An error happens if the receiver has been destroyed, in which case nobody is interested
        // in the response.
        let _ = self.events.send(Event::Response(Response {
            id,
            message: response,
        }));
        Ok(())
    }

    /// Executes a request, and returns its response. Returns `None` if the response will be sent
    /// later by another thread.
    fn execute_request(
        &mut self,
        request_id: u32,
        message: &[u8],
    ) -> Result<Option<Vec<u8>>, RequestError> {
        let mut response = Vec::new();

        if let Ok(vulkan::EnumeratePhysicalDevicesRequest { tag: () }) =
            vulkan::EnumeratePhysicalDevicesRequest::decode(message)
        {
            let names = self
                .physical_devices
                .iter()
                .map(|physical_device| {
                    // SAFETY: the physical device belongs to the instance.
                    let properties = unsafe {
                        physical_device
                            .instance
                            .instance
                            .get_physical_device_properties(physical_device.physical_device)
                    };
                    properties
                        .device_name_as_c_str()
                        .map(|name| String::from(name.to_string_lossy()))
                        .unwrap_or_default()
                })
                .collect::<Vec<_>>();
            vulkan::PhysicalDevices {
                tag: (),
                physical_devices: self
                    .physical_devices
                    .iter()
                    .zip(&names)
                    .map(|(physical_device, name)| physical_device.properties(name))
                    .collect::<Vec<_>>(),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::GetFormatPropertiesRequest::decode(message) {
            let physical_device = self.physical_device(request.physical_device)?;
            // SAFETY: see the documentation of the module.
            let properties = unsafe {
                physical_device
                    .instance
                    .instance
                    .get_physical_device_format_properties(
                        physical_device.physical_device,
                        request.format.into(),
                    )
            };
            vulkan::FormatProperties {
                tag: (),
                linear_tiling_features: properties.linear_tiling_features.as_raw(),
                optimal_tiling_features: properties.optimal_tiling_features.as_raw(),
                buffer_features: properties.buffer_features.as_raw(),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::GetImageFormatPropertiesRequest::decode(message) {
            let physical_device = self.physical_device(request.physical_device)?;
            // SAFETY: see the documentation of the module.
            let properties = unsafe {
                physical_device
                    .instance
                    .instance
                    .get_physical_device_image_format_properties(
                        physical_device.physical_device,
                        request.format.into(),
                        request.image_type.into(),
                        request.tiling.into(),
                        request.usage.into(),
                        image_create_flags(request.flags)?,
                    )
            }?;
            vulkan::ImageFormatProperties {
                tag: (),
                max_extent: properties.max_extent.into(),
                max_mip_levels: properties.max_mip_levels,
                max_array_layers: properties.max_array_layers,
                sample_counts: properties.sample_counts.as_raw(),
                max_resource_size: properties.max_resource_size,
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateDeviceRequest::decode(message) {
            let physical_device = self.physical_device(request.physical_device)?;
            let instance = &physical_device.instance.instance;

            let mut supported = physical_device.features();
            // These features are always supported, as Vulkan 1.3 requires them.
            let mut enabled = Features::default();
            enabled.core.robust_buffer_access = vk::TRUE;
            enabled.vulkan12.timeline_semaphore = vk::TRUE;
            enabled.vulkan13.synchronization2 = vk::TRUE;
            enabled.vulkan13.dynamic_rendering = vk::TRUE;
            for name in request.enabled_features {
                let Some((_, field)) = optional_features()
                    .iter()
                    .find(|(feature_name, _)| *feature_name == name)
                else {
                    return Err(vk::Result::ERROR_FEATURE_NOT_PRESENT.into());
                };
                if *field(&mut supported) != vk::TRUE {
                    return Err(vk::Result::ERROR_FEATURE_NOT_PRESENT.into());
                }
                *field(&mut enabled) = vk::TRUE;
            }

            // SAFETY: the physical device belongs to the instance.
            let queue_families = unsafe {
                instance
                    .get_physical_device_queue_family_properties(physical_device.physical_device)
            };
            for (index, queue) in request.queues.iter().enumerate() {
                let exists = usize::try_from(queue.queue_family_index)
                    .ok()
                    .and_then(|family| queue_families.get(family))
                    .is_some_and(|family| {
                        u32::try_from(queue.queue_priorities.len())
                            .is_ok_and(|count| count <= family.queue_count)
                    });
                let duplicate = request
                    .queues
                    .iter()
                    .take(index)
                    .any(|other| other.queue_family_index == queue.queue_family_index);
                if !exists || duplicate {
                    return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
                }
            }

            let queue_create_infos = request
                .queues
                .iter()
                .map(|queue| {
                    vk::DeviceQueueCreateInfo::default()
                        .queue_family_index(queue.queue_family_index)
                        .queue_priorities(&queue.queue_priorities)
                })
                .collect::<Vec<_>>();
            let mut features2 = vk::PhysicalDeviceFeatures2::default().features(enabled.core);
            let mut create_info = vk::DeviceCreateInfo::default()
                .queue_create_infos(&queue_create_infos)
                .push_next(&mut features2)
                .push_next(&mut enabled.vulkan11)
                .push_next(&mut enabled.vulkan12)
                .push_next(&mut enabled.vulkan13);
            // The features of the extension are only enabled if supported, which implies that the
            // extension is supported.
            let provoking_vertex_extension = [ash::ext::provoking_vertex::NAME.as_ptr()];
            if enabled.provoking_vertex.provoking_vertex_last == vk::TRUE {
                create_info = create_info
                    .enabled_extension_names(&provoking_vertex_extension)
                    .push_next(&mut enabled.provoking_vertex);
            }
            // SAFETY: the structures are valid, and the queues, features, and extensions exist.
            // The device is destroyed before the instance.
            let device = unsafe {
                instance.create_device(physical_device.physical_device, &create_info, None)
            }?;
            // SAFETY: the physical device belongs to the instance.
            let limits =
                unsafe { instance.get_physical_device_properties(physical_device.physical_device) }
                    .limits;
            let (memory_properties, usable_memory_types) = physical_device.memory_properties();
            let device = Arc::new(Device {
                device,
                physical_device: physical_device.physical_device,
                memory_properties,
                usable_memory_types,
                // The limit is always a power of two, but be careful to never divide by 0.
                non_coherent_atom_size: limits.non_coherent_atom_size.max(1),
                provoking_vertex_last: enabled.provoking_vertex.provoking_vertex_last == vk::TRUE,
                instance: physical_device.instance.clone(),
            });

            let mut queues = hashbrown::HashMap::default();
            for (family, index) in request.queues.iter().flat_map(|queue| {
                (0..)
                    .zip(&queue.queue_priorities)
                    .map(|(index, _)| (queue.queue_family_index, index))
            }) {
                // SAFETY: the queue has been requested when creating the device.
                let queue = unsafe { device.device.get_device_queue(family, index) };
                // SAFETY: the structures are valid.
                let timeline = unsafe {
                    device.device.create_semaphore(
                        &vk::SemaphoreCreateInfo::default().push_next(
                            &mut vk::SemaphoreTypeCreateInfo::default()
                                .semaphore_type(vk::SemaphoreType::TIMELINE),
                        ),
                        None,
                    )
                }?;
                queues.insert(
                    (family, index),
                    Queue {
                        queue,
                        timeline,
                        timeline_object: Arc::new(Object {
                            kind: ObjectKind::Semaphore {
                                semaphore: timeline,
                                timeline: true,
                            },
                            dependencies: Vec::new(),
                            device: device.clone(),
                        }),
                        num_submissions: 0,
                        in_progress: VecDeque::new(),
                    },
                );
            }

            let id = self.objects.allocate_id();
            self.devices.insert(id, DeviceState { device, queues });
            vulkan::DeviceCreated {
                tag: (),
                device: vulkan::Device(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::AllocateMemoryRequest::decode(message) {
            // Objects that the program has already destroyed might still be using memory.
            self.release_finished_submissions();

            let device = self.device(request.device)?.clone();
            let usable = 1u32
                .checked_shl(request.memory_type_index)
                .is_some_and(|bit| device.usable_memory_types & bit != 0);
            if !usable || request.allocation_size == 0 {
                return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
            }
            let memory_type = device.memory_type_flags(request.memory_type_index);

            // TODO: depending on the kernel driver, the memory might contain data that belonged to
            //       another program
            // SAFETY: the memory type exists.
            let memory = unsafe {
                device.device.allocate_memory(
                    &vk::MemoryAllocateInfo::default()
                        .allocation_size(request.allocation_size)
                        .memory_type_index(request.memory_type_index),
                    None,
                )
            }?;
            let mapping = if memory_type.contains(vk::MemoryPropertyFlags::HOST_VISIBLE) {
                // SAFETY: the memory is host-visible and isn't mapped yet.
                let mapping = unsafe {
                    device
                        .device
                        .map_memory(memory, 0, vk::WHOLE_SIZE, vk::MemoryMapFlags::empty())
                };
                match mapping {
                    // Vulkan never successfully maps memory at a null address.
                    Ok(pointer) => Some(Mapping(
                        NonNull::new(pointer.cast::<u8>()).unwrap_or_else(|| unreachable!()),
                    )),
                    Err(err) => {
                        // SAFETY: the memory isn't used by anything.
                        unsafe { device.device.free_memory(memory, None) };
                        return Err(err.into());
                    }
                }
            } else {
                None
            };

            let id = self.objects.insert(Object {
                kind: ObjectKind::Memory {
                    memory,
                    size: request.allocation_size,
                    memory_type_index: request.memory_type_index,
                    mapping,
                },
                dependencies: Vec::new(),
                device,
            });
            vulkan::MemoryAllocated {
                tag: (),
                memory: vulkan::DeviceMemory(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::FlushMemoryRequest::decode(message) {
            // Everything is verified before anything is written.
            let mut ranges = Vec::with_capacity(request.memory_ranges.len());
            for range in request.memory_ranges {
                // `usize` is never larger than 64 bits on supported platforms.
                let size = u64::try_from(range.data.len()).unwrap_or_else(|_| unreachable!());
                let range_location = self.host_memory_range(range.memory, range.offset, size)?;
                ranges.push((range_location, range.data));
            }
            for (range, data) in &ranges {
                // SAFETY: `host_memory_range` has verified that the range is within the bounds of
                // the memory. `data` was allocated by this process, and thus doesn't overlap.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        data.as_ptr(),
                        range.pointer.as_ptr(),
                        data.len(),
                    );
                }
                if let Some(range_to_flush) = &range.non_coherent_range {
                    // SAFETY: the memory is mapped, and the range has the necessary alignment.
                    unsafe {
                        range
                            .device
                            .device
                            .flush_mapped_memory_ranges(&[*range_to_flush])
                    }?;
                }
            }
            vulkan::Success { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::InvalidateMemoryRequest::decode(message) {
            let mut data = Vec::with_capacity(request.memory_ranges.len());
            for range in request.memory_ranges {
                let location = self.host_memory_range(range.memory, range.offset, range.size)?;
                if let Some(range_to_invalidate) = &location.non_coherent_range {
                    // SAFETY: the memory is mapped, and the range has the necessary alignment.
                    unsafe {
                        location
                            .device
                            .device
                            .invalidate_mapped_memory_ranges(&[*range_to_invalidate])
                    }?;
                }
                // The memory is mapped, and its size thus fits in a `usize`.
                let size = usize::try_from(range.size).unwrap_or_else(|_| unreachable!());
                let mut content = Vec::new();
                content
                    .try_reserve_exact(size)
                    .map_err(|_| vk::Result::ERROR_OUT_OF_HOST_MEMORY)?;
                // SAFETY: `host_memory_range` has verified that the range is within the bounds of
                // the memory, and `content` has enough capacity.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        location.pointer.as_ptr(),
                        content.as_mut_ptr(),
                        size,
                    );
                    content.set_len(size);
                }
                data.push(content);
            }
            vulkan::MemoryInvalidated {
                tag: (),
                data: data
                    .iter()
                    .map(|content| content.as_slice())
                    .collect::<Vec<_>>(),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateBufferRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            let mut create_info = vk::BufferCreateInfo::default()
                .size(request.size)
                .usage(request.usage.into());
            if !request.concurrent_queue_families.is_empty() {
                create_info = create_info
                    .sharing_mode(vk::SharingMode::CONCURRENT)
                    .queue_family_indices(&request.concurrent_queue_families);
            }
            // SAFETY: see the documentation of the module.
            let buffer = unsafe { device.device.create_buffer(&create_info, None) }?;
            // SAFETY: the buffer belongs to the device.
            let requirements = unsafe { device.device.get_buffer_memory_requirements(buffer) };
            let memory_requirements = memory_requirements(&device, requirements);
            let id = self.objects.insert(Object {
                kind: ObjectKind::Buffer {
                    buffer,
                    bound_memory: Mutex::new(None),
                },
                dependencies: Vec::new(),
                device,
            });
            vulkan::BufferCreated {
                tag: (),
                buffer: vulkan::Buffer(id),
                memory_requirements,
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateImageRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            if !request.samples.0.is_power_of_two() {
                return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
            }
            let mut create_info = vk::ImageCreateInfo::default()
                .flags(image_create_flags(request.flags)?)
                .image_type(request.image_type.into())
                .format(request.format.into())
                .extent(request.extent.into())
                .mip_levels(request.mip_levels)
                .array_layers(request.array_layers)
                .samples(request.samples.into())
                .tiling(request.tiling.into())
                .usage(request.usage.into())
                .initial_layout(request.initial_layout.into());
            if !request.concurrent_queue_families.is_empty() {
                create_info = create_info
                    .sharing_mode(vk::SharingMode::CONCURRENT)
                    .queue_family_indices(&request.concurrent_queue_families);
            }
            // SAFETY: see the documentation of the module.
            let image = unsafe { device.device.create_image(&create_info, None) }?;
            // SAFETY: the image belongs to the device.
            let requirements = unsafe { device.device.get_image_memory_requirements(image) };
            let memory_requirements = memory_requirements(&device, requirements);
            let id = self.objects.insert(Object {
                kind: ObjectKind::Image {
                    image,
                    bound_memory: Mutex::new(None),
                },
                dependencies: Vec::new(),
                device,
            });
            vulkan::ImageCreated {
                tag: (),
                image: vulkan::Image(id),
                memory_requirements,
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::BindBufferMemoryRequest::decode(message) {
            let (object, buffer) =
                self.objects
                    .get(None, request.buffer.0, handles!(Buffer { buffer }))?;
            let device = &object.device;
            let (memory_object, (memory, memory_size, memory_type_index)) = self.objects.get(
                Some(device),
                request.memory.0,
                handles!(Memory {
                    memory,
                    size,
                    memory_type_index
                }),
            )?;
            // SAFETY: the buffer belongs to the device.
            let requirements = unsafe { device.device.get_buffer_memory_requirements(buffer) };
            let ObjectKind::Buffer { bound_memory, .. } = &object.kind else {
                unreachable!()
            };
            bind_memory(
                bound_memory,
                memory_object,
                memory_size,
                memory_type_index,
                request.memory_offset,
                requirements,
                // SAFETY: `bind_memory` verifies that the memory is suitable.
                || unsafe {
                    device
                        .device
                        .bind_buffer_memory(buffer, memory, request.memory_offset)
                },
            )?;
            vulkan::Success { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::BindImageMemoryRequest::decode(message) {
            let (object, image) =
                self.objects
                    .get(None, request.image.0, handles!(Image { image }))?;
            let device = &object.device;
            let (memory_object, (memory, memory_size, memory_type_index)) = self.objects.get(
                Some(device),
                request.memory.0,
                handles!(Memory {
                    memory,
                    size,
                    memory_type_index
                }),
            )?;
            // SAFETY: the image belongs to the device.
            let requirements = unsafe { device.device.get_image_memory_requirements(image) };
            let ObjectKind::Image { bound_memory, .. } = &object.kind else {
                unreachable!()
            };
            bind_memory(
                bound_memory,
                memory_object,
                memory_size,
                memory_type_index,
                request.memory_offset,
                requirements,
                // SAFETY: `bind_memory` verifies that the memory is suitable.
                || unsafe {
                    device
                        .device
                        .bind_image_memory(image, memory, request.memory_offset)
                },
            )?;
            vulkan::Success { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::GetImageSubresourceLayoutRequest::decode(message) {
            let (object, image) =
                self.objects
                    .get(None, request.image.0, handles!(Image { image }))?;
            // SAFETY: see the documentation of the module.
            let layout = unsafe {
                object.device.device.get_image_subresource_layout(
                    image,
                    vk::ImageSubresource {
                        aspect_mask: request.aspect.into(),
                        mip_level: request.mip_level,
                        array_layer: request.array_layer,
                    },
                )
            };
            vulkan::ImageSubresourceLayout {
                tag: (),
                offset: layout.offset,
                size: layout.size,
                row_pitch: layout.row_pitch,
                array_pitch: layout.array_pitch,
                depth_pitch: layout.depth_pitch,
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateBufferViewRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            let (object, buffer) =
                self.objects
                    .get(Some(&device), request.buffer.0, handles!(Buffer { buffer }))?;
            let object = object.clone();
            // SAFETY: see the documentation of the module.
            let view = unsafe {
                device.device.create_buffer_view(
                    &vk::BufferViewCreateInfo::default()
                        .buffer(buffer)
                        .format(request.format.into())
                        .offset(request.offset)
                        .range(request.range),
                    None,
                )
            }?;
            let id = self.objects.insert(Object {
                kind: ObjectKind::BufferView { view },
                dependencies: Vec::from([object]),
                device,
            });
            vulkan::BufferViewCreated {
                tag: (),
                buffer_view: vulkan::BufferView(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateImageViewRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            let (object, image) =
                self.objects
                    .get(Some(&device), request.image.0, handles!(Image { image }))?;
            let object = object.clone();
            // SAFETY: see the documentation of the module.
            let view = unsafe {
                device.device.create_image_view(
                    &vk::ImageViewCreateInfo::default()
                        .image(image)
                        .view_type(request.view_type.into())
                        .format(request.format.into())
                        .components(vk::ComponentMapping {
                            r: request.components.r.into(),
                            g: request.components.g.into(),
                            b: request.components.b.into(),
                            a: request.components.a.into(),
                        })
                        .subresource_range(request.subresource_range.into()),
                    None,
                )
            }?;
            let id = self.objects.insert(Object {
                kind: ObjectKind::ImageView { view },
                dependencies: Vec::from([object]),
                device,
            });
            vulkan::ImageViewCreated {
                tag: (),
                image_view: vulkan::ImageView(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateSamplerRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            // SAFETY: see the documentation of the module.
            let sampler = unsafe {
                device.device.create_sampler(
                    &vk::SamplerCreateInfo::default()
                        .mag_filter(request.mag_filter.into())
                        .min_filter(request.min_filter.into())
                        .mipmap_mode(request.mipmap_mode.into())
                        .address_mode_u(request.address_mode_u.into())
                        .address_mode_v(request.address_mode_v.into())
                        .address_mode_w(request.address_mode_w.into())
                        .mip_lod_bias(request.mip_lod_bias)
                        .anisotropy_enable(request.max_anisotropy.is_some())
                        .max_anisotropy(request.max_anisotropy.unwrap_or(1.0))
                        .compare_enable(request.compare_op.is_some())
                        .compare_op(request.compare_op.map_or(vk::CompareOp::NEVER, Into::into))
                        .min_lod(request.min_lod)
                        .max_lod(request.max_lod)
                        .border_color(request.border_color.into())
                        .unnormalized_coordinates(request.unnormalized_coordinates),
                    None,
                )
            }?;
            let id = self.objects.insert(Object {
                kind: ObjectKind::Sampler { sampler },
                dependencies: Vec::new(),
                device,
            });
            vulkan::SamplerCreated {
                tag: (),
                sampler: vulkan::Sampler(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateShaderModuleRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            let (words, remainder) = request.code.as_chunks::<4>();
            let code = words
                .iter()
                .map(|word| u32::from_le_bytes(*word))
                .collect::<Vec<_>>();
            // The first word of SPIR-V code is always this number.
            if !remainder.is_empty() || code.first() != Some(&0x0723_0203) {
                return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
            }
            // SAFETY: see the documentation of the module.
            let module = unsafe {
                device
                    .device
                    .create_shader_module(&vk::ShaderModuleCreateInfo::default().code(&code), None)
            }?;
            let id = self.objects.insert(Object {
                kind: ObjectKind::ShaderModule { module },
                dependencies: Vec::new(),
                device,
            });
            vulkan::ShaderModuleCreated {
                tag: (),
                shader_module: vulkan::ShaderModule(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateDescriptorSetLayoutRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            let mut dependencies = Vec::new();
            let mut bindings = hashbrown::HashMap::default();
            let mut variable_count_binding = None;
            let mut binding_flags = Vec::with_capacity(request.bindings.len());
            let mut immutable_samplers = Vec::with_capacity(request.bindings.len());
            for binding in &request.bindings {
                let samplers = binding
                    .immutable_samplers
                    .iter()
                    .map(|sampler| {
                        self.objects.get_used(
                            &device,
                            sampler.0,
                            handles!(Sampler { sampler }),
                            &mut dependencies,
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if !samplers.is_empty()
                    && u32::try_from(samplers.len()) != Ok(binding.descriptor_count)
                {
                    return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
                }
                immutable_samplers.push(samplers);

                let flags = vk::DescriptorBindingFlags::from(binding.binding_flags.clone());
                if flags.contains(vk::DescriptorBindingFlags::VARIABLE_DESCRIPTOR_COUNT) {
                    variable_count_binding = Some(binding.binding);
                }
                binding_flags.push(flags);

                let previous = bindings.insert(
                    binding.binding,
                    (
                        vk::DescriptorType::from(binding.descriptor_type.clone()),
                        binding.descriptor_count,
                    ),
                );
                if previous.is_some() {
                    return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
                }
            }

            let vk_bindings = request
                .bindings
                .into_iter()
                .zip(&immutable_samplers)
                .map(|(binding, immutable_samplers)| {
                    let info = vk::DescriptorSetLayoutBinding::default()
                        .binding(binding.binding)
                        .descriptor_type(binding.descriptor_type.into())
                        .descriptor_count(binding.descriptor_count)
                        .stage_flags(binding.stage_flags.into());
                    // `immutable_samplers` would set the number of descriptors to 0.
                    if immutable_samplers.is_empty() {
                        info
                    } else {
                        info.immutable_samplers(immutable_samplers)
                    }
                })
                .collect::<Vec<_>>();
            let update_after_bind = binding_flags
                .iter()
                .any(|flags| flags.contains(vk::DescriptorBindingFlags::UPDATE_AFTER_BIND));
            // SAFETY: see the documentation of the module.
            let layout = unsafe {
                device.device.create_descriptor_set_layout(
                    &vk::DescriptorSetLayoutCreateInfo::default()
                        .flags(if update_after_bind {
                            vk::DescriptorSetLayoutCreateFlags::UPDATE_AFTER_BIND_POOL
                        } else {
                            vk::DescriptorSetLayoutCreateFlags::empty()
                        })
                        .bindings(&vk_bindings)
                        .push_next(
                            &mut vk::DescriptorSetLayoutBindingFlagsCreateInfo::default()
                                .binding_flags(&binding_flags),
                        ),
                    None,
                )
            }?;
            let id = self.objects.insert(Object {
                kind: ObjectKind::DescriptorSetLayout {
                    layout,
                    bindings,
                    variable_count_binding,
                },
                dependencies,
                device,
            });
            vulkan::DescriptorSetLayoutCreated {
                tag: (),
                descriptor_set_layout: vulkan::DescriptorSetLayout(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateDescriptorPoolRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            let mut flags = vk::DescriptorPoolCreateFlags::FREE_DESCRIPTOR_SET;
            if request.update_after_bind {
                flags |= vk::DescriptorPoolCreateFlags::UPDATE_AFTER_BIND;
            }
            let pool_sizes = request
                .pool_sizes
                .into_iter()
                .map(|size| vk::DescriptorPoolSize {
                    ty: size.descriptor_type.into(),
                    descriptor_count: size.descriptor_count,
                })
                .collect::<Vec<_>>();
            // SAFETY: see the documentation of the module.
            let pool = unsafe {
                device.device.create_descriptor_pool(
                    &vk::DescriptorPoolCreateInfo::default()
                        .flags(flags)
                        .max_sets(request.max_sets)
                        .pool_sizes(&pool_sizes),
                    None,
                )
            }?;
            let id = self.objects.insert(Object {
                kind: ObjectKind::DescriptorPool { pool },
                dependencies: Vec::new(),
                device,
            });
            vulkan::DescriptorPoolCreated {
                tag: (),
                descriptor_pool: vulkan::DescriptorPool(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::AllocateDescriptorSetsRequest::decode(message) {
            let (pool_object, pool) = self.objects.get(
                None,
                request.descriptor_pool.0,
                handles!(DescriptorPool { pool }),
            )?;
            let pool_object = pool_object.clone();
            let device = pool_object.device.clone();

            let mut layouts = Vec::with_capacity(request.descriptor_sets.len());
            let mut variable_counts = Vec::with_capacity(request.descriptor_sets.len());
            let mut set_infos = Vec::with_capacity(request.descriptor_sets.len());
            for set in &request.descriptor_sets {
                let (layout_object, (layout, bindings)) =
                    self.objects.get(Some(&device), set.layout.0, |kind| {
                        let ObjectKind::DescriptorSetLayout {
                            layout,
                            bindings,
                            variable_count_binding,
                        } = kind
                        else {
                            return None;
                        };
                        let mut bindings = bindings.clone();
                        if let Some(binding) = variable_count_binding {
                            let (_, count) =
                                bindings.get_mut(binding).unwrap_or_else(|| unreachable!());
                            // The number of descriptors in the layout is the maximum.
                            if set.variable_descriptor_count > *count {
                                return None;
                            }
                            *count = set.variable_descriptor_count;
                        }
                        Some((*layout, bindings))
                    })?;
                layouts.push(layout);
                variable_counts.push(set.variable_descriptor_count);
                set_infos.push((layout_object.clone(), bindings));
            }

            let mut sets = Vec::with_capacity(layouts.len());
            // Vulkan doesn't allow allocating 0 descriptor sets.
            if !layouts.is_empty() {
                // SAFETY: see the documentation of the module.
                sets = unsafe {
                    device.device.allocate_descriptor_sets(
                        &vk::DescriptorSetAllocateInfo::default()
                            .descriptor_pool(pool)
                            .set_layouts(&layouts)
                            .push_next(
                                &mut vk::DescriptorSetVariableDescriptorCountAllocateInfo::default(
                                )
                                .descriptor_counts(&variable_counts),
                            ),
                    )
                }?;
            }

            let descriptor_sets = sets
                .into_iter()
                .zip(set_infos)
                .map(|(set, (layout_object, bindings))| {
                    vulkan::DescriptorSet(self.objects.insert(Object {
                        kind: ObjectKind::DescriptorSet {
                            set,
                            pool,
                            bindings,
                            contents: Mutex::new(hashbrown::HashMap::default()),
                        },
                        dependencies: Vec::from([layout_object, pool_object.clone()]),
                        device: device.clone(),
                    }))
                })
                .collect::<Vec<_>>();
            vulkan::DescriptorSetsAllocated {
                tag: (),
                descriptor_sets,
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::UpdateDescriptorSetsRequest::decode(message) {
            let mut writes = Vec::with_capacity(request.descriptor_writes.len());
            for write in request.descriptor_writes {
                let (set_object, (set, descriptor_type, descriptor_count)) =
                    self.objects.get(None, write.dst_set.0, |kind| {
                        let ObjectKind::DescriptorSet { set, bindings, .. } = kind else {
                            return None;
                        };
                        let (ty, count) = bindings.get(&write.dst_binding)?;
                        Some((*set, *ty, *count))
                    })?;
                let device = &set_object.device;

                let mut images = Vec::new();
                let mut buffers = Vec::new();
                let mut texel_buffers = Vec::new();
                // For each descriptor, the objects that it refers to.
                let mut used = Vec::new();
                match (write.descriptors, descriptor_type) {
                    (
                        vulkan::WriteDescriptorSetDescriptors::ImageDescriptors(write),
                        vk::DescriptorType::SAMPLER
                        | vk::DescriptorType::COMBINED_IMAGE_SAMPLER
                        | vk::DescriptorType::SAMPLED_IMAGE
                        | vk::DescriptorType::STORAGE_IMAGE,
                    ) => {
                        for descriptor in write.descriptors {
                            let mut used_by_descriptor = Vec::new();
                            let mut info = vk::DescriptorImageInfo::default()
                                .image_layout(descriptor.image_layout.into());
                            if let Some(sampler) = descriptor.sampler {
                                info = info.sampler(self.objects.get_used(
                                    device,
                                    sampler.0,
                                    handles!(Sampler { sampler }),
                                    &mut used_by_descriptor,
                                )?);
                            }
                            if let Some(view) = descriptor.image_view {
                                info = info.image_view(self.objects.get_used(
                                    device,
                                    view.0,
                                    handles!(ImageView { view }),
                                    &mut used_by_descriptor,
                                )?);
                            } else if descriptor_type != vk::DescriptorType::SAMPLER {
                                return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
                            }
                            images.push(info);
                            used.push(used_by_descriptor);
                        }
                    }
                    (
                        vulkan::WriteDescriptorSetDescriptors::BufferDescriptors(write),
                        vk::DescriptorType::UNIFORM_BUFFER
                        | vk::DescriptorType::STORAGE_BUFFER
                        | vk::DescriptorType::UNIFORM_BUFFER_DYNAMIC
                        | vk::DescriptorType::STORAGE_BUFFER_DYNAMIC,
                    ) => {
                        for descriptor in write.descriptors {
                            let mut used_by_descriptor = Vec::new();
                            buffers.push(vk::DescriptorBufferInfo {
                                buffer: self.objects.get_used(
                                    device,
                                    descriptor.buffer.0,
                                    handles!(Buffer { buffer }),
                                    &mut used_by_descriptor,
                                )?,
                                offset: descriptor.offset,
                                range: descriptor.range,
                            });
                            used.push(used_by_descriptor);
                        }
                    }
                    (
                        vulkan::WriteDescriptorSetDescriptors::TexelBufferDescriptors(write),
                        vk::DescriptorType::UNIFORM_TEXEL_BUFFER
                        | vk::DescriptorType::STORAGE_TEXEL_BUFFER,
                    ) => {
                        for view in write.descriptors {
                            let mut used_by_descriptor = Vec::new();
                            texel_buffers.push(self.objects.get_used(
                                device,
                                view.0,
                                handles!(BufferView { view }),
                                &mut used_by_descriptor,
                            )?);
                            used.push(used_by_descriptor);
                        }
                    }
                    _ => return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into()),
                }

                let in_bounds = u32::try_from(used.len())
                    .ok()
                    .and_then(|len| write.dst_array_element.checked_add(len))
                    .is_some_and(|end| end <= descriptor_count);
                if !in_bounds {
                    return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
                }

                // Vulkan doesn't allow writing 0 descriptors.
                if !used.is_empty() {
                    writes.push((
                        set_object,
                        set,
                        write.dst_binding,
                        write.dst_array_element,
                        descriptor_type,
                        images,
                        buffers,
                        texel_buffers,
                        used,
                    ));
                }
            }

            for (
                set_object,
                set,
                binding,
                array_element,
                descriptor_type,
                images,
                buffers,
                texel_buffers,
                used,
            ) in writes
            {
                let write = vk::WriteDescriptorSet::default()
                    .dst_set(set)
                    .dst_binding(binding)
                    .dst_array_element(array_element)
                    .descriptor_type(descriptor_type);
                // Each of these functions sets the number of descriptors.
                let write = if !images.is_empty() {
                    write.image_info(&images)
                } else if !buffers.is_empty() {
                    write.buffer_info(&buffers)
                } else {
                    write.texel_buffer_view(&texel_buffers)
                };
                // SAFETY: see the documentation of the module.
                unsafe {
                    set_object
                        .device
                        .device
                        .update_descriptor_sets(&[write], &[]);
                }

                let ObjectKind::DescriptorSet { contents, .. } = &set_object.kind else {
                    unreachable!()
                };
                let mut contents = contents.lock().unwrap_or_else(|_| unreachable!());
                for (element, used) in (array_element..).zip(used) {
                    contents.insert((binding, element), used);
                }
            }
            vulkan::Success { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreatePipelineLayoutRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            let mut dependencies = Vec::new();
            let set_layouts = request
                .set_layouts
                .into_iter()
                .map(|layout| {
                    self.objects.get_used(
                        &device,
                        layout.0,
                        handles!(DescriptorSetLayout { layout }),
                        &mut dependencies,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            let push_constant_ranges = request
                .push_constant_ranges
                .into_iter()
                .map(|range| vk::PushConstantRange {
                    stage_flags: range.stage_flags.into(),
                    offset: range.offset,
                    size: range.size,
                })
                .collect::<Vec<_>>();
            // SAFETY: see the documentation of the module.
            let layout = unsafe {
                device.device.create_pipeline_layout(
                    &vk::PipelineLayoutCreateInfo::default()
                        .set_layouts(&set_layouts)
                        .push_constant_ranges(&push_constant_ranges),
                    None,
                )
            }?;
            let id = self.objects.insert(Object {
                kind: ObjectKind::PipelineLayout { layout },
                dependencies,
                device,
            });
            vulkan::PipelineLayoutCreated {
                tag: (),
                pipeline_layout: vulkan::PipelineLayout(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateComputePipelineRequest::decode(message) {
            // TODO: compiling a pipeline can take a long time, during which the other messages of
            //       the program aren't processed
            let device = self.device(request.device)?.clone();
            let mut dependencies = Vec::new();
            let layout = self.objects.get_used(
                &device,
                request.layout.0,
                handles!(PipelineLayout { layout }),
                &mut dependencies,
            )?;
            let stage = ShaderStage::new(&self.objects, &device, &mut dependencies, request.stage)?;
            let specialization = stage.specialization_info();
            // SAFETY: see the documentation of the module.
            let pipelines = unsafe {
                device.device.create_compute_pipelines(
                    vk::PipelineCache::null(),
                    &[vk::ComputePipelineCreateInfo::default()
                        .stage(stage.create_info(&specialization))
                        .layout(layout)],
                    None,
                )
            }
            .map_err(|(_, err)| err)?;
            let [pipeline] = pipelines[..] else {
                unreachable!()
            };
            let id = self.objects.insert(Object {
                kind: ObjectKind::Pipeline {
                    bind_point: vk::PipelineBindPoint::COMPUTE,
                    pipeline,
                },
                dependencies,
                device,
            });
            vulkan::PipelineCreated {
                tag: (),
                pipeline: vulkan::Pipeline(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateGraphicsPipelineRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            let mut dependencies = Vec::new();
            let layout = self.objects.get_used(
                &device,
                request.layout.0,
                handles!(PipelineLayout { layout }),
                &mut dependencies,
            )?;

            let stages = request
                .stages
                .into_iter()
                .map(|stage| ShaderStage::new(&self.objects, &device, &mut dependencies, stage))
                .collect::<Result<Vec<_>, _>>()?;
            let specializations = stages
                .iter()
                .map(|stage| stage.specialization_info())
                .collect::<Vec<_>>();
            let stages = stages
                .iter()
                .zip(&specializations)
                .map(|(stage, specialization)| stage.create_info(specialization))
                .collect::<Vec<_>>();

            let vertex_bindings = request
                .vertex_bindings
                .into_iter()
                .map(|binding| vk::VertexInputBindingDescription {
                    binding: binding.binding,
                    stride: binding.stride,
                    input_rate: binding.input_rate.into(),
                })
                .collect::<Vec<_>>();
            let vertex_attributes = request
                .vertex_attributes
                .into_iter()
                .map(|attribute| vk::VertexInputAttributeDescription {
                    location: attribute.location,
                    binding: attribute.binding,
                    format: attribute.format.into(),
                    offset: attribute.offset,
                })
                .collect::<Vec<_>>();
            let vertex_input_state = vk::PipelineVertexInputStateCreateInfo::default()
                .vertex_binding_descriptions(&vertex_bindings)
                .vertex_attribute_descriptions(&vertex_attributes);
            let input_assembly_state = vk::PipelineInputAssemblyStateCreateInfo::default()
                .topology(request.topology.into())
                .primitive_restart_enable(request.primitive_restart_enable);
            let tessellation_state = vk::PipelineTessellationStateCreateInfo::default()
                .patch_control_points(request.patch_control_points);

            let viewports = request
                .viewports
                .into_iter()
                .map(vk::Viewport::from)
                .collect::<Vec<_>>();
            let scissors = request
                .scissors
                .into_iter()
                .map(vk::Rect2D::from)
                .collect::<Vec<_>>();
            if viewports.len() != scissors.len() {
                return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
            }
            let viewport_state = vk::PipelineViewportStateCreateInfo::default()
                .viewports(&viewports)
                .scissors(&scissors);

            let mut rasterization_state = vk::PipelineRasterizationStateCreateInfo::default()
                .depth_clamp_enable(request.rasterization_state.depth_clamp_enable)
                .rasterizer_discard_enable(request.rasterization_state.rasterizer_discard_enable)
                .polygon_mode(request.rasterization_state.polygon_mode.into())
                .cull_mode(request.rasterization_state.cull_mode.into())
                .front_face(request.rasterization_state.front_face.into())
                .line_width(request.rasterization_state.line_width);
            if let Some(depth_bias) = request.rasterization_state.depth_bias {
                rasterization_state = rasterization_state
                    .depth_bias_enable(true)
                    .depth_bias_constant_factor(depth_bias.constant_factor)
                    .depth_bias_clamp(depth_bias.clamp)
                    .depth_bias_slope_factor(depth_bias.slope_factor);
            }
            let mut provoking_vertex_state =
                vk::PipelineRasterizationProvokingVertexStateCreateInfoEXT::default()
                    .provoking_vertex_mode(vk::ProvokingVertexModeEXT::LAST_VERTEX);
            if request.rasterization_state.provoking_vertex_last {
                if !device.provoking_vertex_last {
                    return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
                }
                rasterization_state = rasterization_state.push_next(&mut provoking_vertex_state);
            }

            let vulkan::SampleCount(num_samples) = request.multisample_state.rasterization_samples;
            let sample_mask = request.multisample_state.sample_mask;
            // Vulkan doesn't know the length of the mask, and expects one item per 32 samples.
            if !num_samples.is_power_of_two()
                || (!sample_mask.is_empty()
                    && u64::try_from(sample_mask.len()) != Ok(num_samples.div_ceil(32)))
            {
                return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
            }
            let mut multisample_state = vk::PipelineMultisampleStateCreateInfo::default()
                .rasterization_samples(vulkan::SampleCount(num_samples).into())
                .sample_shading_enable(request.multisample_state.min_sample_shading.is_some())
                .min_sample_shading(request.multisample_state.min_sample_shading.unwrap_or(0.0))
                .alpha_to_coverage_enable(request.multisample_state.alpha_to_coverage_enable)
                .alpha_to_one_enable(request.multisample_state.alpha_to_one_enable);
            if !sample_mask.is_empty() {
                multisample_state = multisample_state.sample_mask(&sample_mask);
            }

            let mut depth_stencil_state = vk::PipelineDepthStencilStateCreateInfo::default()
                .depth_test_enable(request.depth_stencil_state.depth_test_enable)
                .depth_write_enable(request.depth_stencil_state.depth_write_enable)
                .depth_compare_op(request.depth_stencil_state.depth_compare_op.into())
                .stencil_test_enable(request.depth_stencil_state.stencil_test_enable)
                .front(request.depth_stencil_state.front.into())
                .back(request.depth_stencil_state.back.into());
            if let Some(vulkan::DepthBounds { min, max }) = request.depth_stencil_state.depth_bounds
            {
                depth_stencil_state = depth_stencil_state
                    .depth_bounds_test_enable(true)
                    .min_depth_bounds(min)
                    .max_depth_bounds(max);
            }

            let blend_attachments = request
                .color_blend_state
                .attachments
                .into_iter()
                .map(|attachment| {
                    let info = vk::PipelineColorBlendAttachmentState::default().color_write_mask(
                        // The range in the interface definition only contains valid flags.
                        vk::ColorComponentFlags::from_raw(
                            u32::try_from(attachment.color_write_mask)
                                .unwrap_or_else(|_| unreachable!()),
                        ),
                    );
                    match attachment.blend {
                        Some(blend) => info
                            .blend_enable(true)
                            .src_color_blend_factor(blend.src_color_blend_factor.into())
                            .dst_color_blend_factor(blend.dst_color_blend_factor.into())
                            .color_blend_op(blend.color_blend_op.into())
                            .src_alpha_blend_factor(blend.src_alpha_blend_factor.into())
                            .dst_alpha_blend_factor(blend.dst_alpha_blend_factor.into())
                            .alpha_blend_op(blend.alpha_blend_op.into()),
                        None => info,
                    }
                })
                .collect::<Vec<_>>();
            let color_attachment_formats = request
                .rendering_info
                .color_attachment_formats
                .into_iter()
                .map(|format| format.map_or(vk::Format::UNDEFINED, Into::into))
                .collect::<Vec<_>>();
            if blend_attachments.len() != color_attachment_formats.len() {
                return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
            }
            let vulkan::BlendConstants { r, g, b, a } = request.color_blend_state.blend_constants;
            let mut color_blend_state = vk::PipelineColorBlendStateCreateInfo::default()
                .attachments(&blend_attachments)
                .blend_constants([r, g, b, a]);
            if let Some(logic_op) = request.color_blend_state.logic_op {
                color_blend_state = color_blend_state
                    .logic_op_enable(true)
                    .logic_op(logic_op.into());
            }

            let dynamic_states = request
                .dynamic_states
                .into_iter()
                .map(vk::DynamicState::from)
                .collect::<Vec<_>>();
            let dynamic_state =
                vk::PipelineDynamicStateCreateInfo::default().dynamic_states(&dynamic_states);

            let mut rendering_info = vk::PipelineRenderingCreateInfo::default()
                .view_mask(request.rendering_info.view_mask)
                .color_attachment_formats(&color_attachment_formats)
                .depth_attachment_format(
                    request
                        .rendering_info
                        .depth_attachment_format
                        .map_or(vk::Format::UNDEFINED, Into::into),
                )
                .stencil_attachment_format(
                    request
                        .rendering_info
                        .stencil_attachment_format
                        .map_or(vk::Format::UNDEFINED, Into::into),
                );

            // SAFETY: see the documentation of the module.
            let pipelines = unsafe {
                device.device.create_graphics_pipelines(
                    vk::PipelineCache::null(),
                    &[vk::GraphicsPipelineCreateInfo::default()
                        .stages(&stages)
                        .vertex_input_state(&vertex_input_state)
                        .input_assembly_state(&input_assembly_state)
                        .tessellation_state(&tessellation_state)
                        .viewport_state(&viewport_state)
                        .rasterization_state(&rasterization_state)
                        .multisample_state(&multisample_state)
                        .depth_stencil_state(&depth_stencil_state)
                        .color_blend_state(&color_blend_state)
                        .dynamic_state(&dynamic_state)
                        .layout(layout)
                        .push_next(&mut rendering_info)],
                    None,
                )
            }
            .map_err(|(_, err)| err)?;
            let [pipeline] = pipelines[..] else {
                unreachable!()
            };
            let id = self.objects.insert(Object {
                kind: ObjectKind::Pipeline {
                    bind_point: vk::PipelineBindPoint::GRAPHICS,
                    pipeline,
                },
                dependencies,
                device,
            });
            vulkan::PipelineCreated {
                tag: (),
                pipeline: vulkan::Pipeline(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateQueryPoolRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            let query_type = vk::QueryType::from(request.query_type);
            let mut create_info = vk::QueryPoolCreateInfo::default()
                .query_type(query_type)
                .query_count(request.query_count);
            let mut values_per_query = 1;
            if query_type == vk::QueryType::PIPELINE_STATISTICS {
                // There are at most 11 bits.
                values_per_query = usize::try_from(request.pipeline_statistics.0.count_ones())
                    .unwrap_or_else(|_| unreachable!());
                create_info = create_info.pipeline_statistics(request.pipeline_statistics.into());
            }
            if values_per_query == 0 {
                return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
            }
            // SAFETY: see the documentation of the module.
            let pool = unsafe { device.device.create_query_pool(&create_info, None) }?;
            let id = self.objects.insert(Object {
                kind: ObjectKind::QueryPool {
                    pool,
                    query_count: request.query_count,
                    values_per_query,
                },
                dependencies: Vec::new(),
                device,
            });
            vulkan::QueryPoolCreated {
                tag: (),
                query_pool: vulkan::QueryPool(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::GetQueryPoolResultsRequest::decode(message) {
            let (object, (pool, total_queries, values_per_query)) = self.objects.get(
                None,
                request.query_pool.0,
                handles!(QueryPool {
                    pool,
                    query_count,
                    values_per_query
                }),
            )?;
            if request
                .first_query
                .checked_add(request.query_count)
                .is_none_or(|end| end > total_queries)
            {
                return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
            }
            let mut results = Vec::new();
            for query in request.first_query..(request.first_query + request.query_count) {
                // The last value indicates whether the others are available.
                let mut values = alloc::vec![0u64; values_per_query + 1];
                let values_size = size_of_val(values.as_slice());
                // The function provided by `ash` requires the size of the results to be known at
                // compile time.
                // SAFETY: the queries exist, and `values` is a valid buffer of the given size.
                let outcome = unsafe {
                    (object.device.device.fp_v1_0().get_query_pool_results)(
                        object.device.device.handle(),
                        pool,
                        query,
                        1,
                        values_size,
                        values.as_mut_ptr().cast::<core::ffi::c_void>(),
                        // `usize` is never larger than 64 bits on supported platforms.
                        u64::try_from(values_size).unwrap_or_else(|_| unreachable!()),
                        vk::QueryResultFlags::TYPE_64 | vk::QueryResultFlags::WITH_AVAILABILITY,
                    )
                };
                match outcome {
                    vk::Result::SUCCESS | vk::Result::NOT_READY => {}
                    err => return Err(err.into()),
                }
                results.push(
                    values
                        .pop()
                        .is_some_and(|available| available != 0)
                        .then_some(vulkan::QueryResult(values)),
                );
            }
            vulkan::QueryPoolResults { tag: (), results }
                .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateFenceRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            // SAFETY: the parameters are valid.
            let fence = unsafe {
                device.device.create_fence(
                    &vk::FenceCreateInfo::default().flags(if request.signaled {
                        vk::FenceCreateFlags::SIGNALED
                    } else {
                        vk::FenceCreateFlags::empty()
                    }),
                    None,
                )
            }?;
            let id = self.objects.insert(Object {
                kind: ObjectKind::Fence { fence },
                dependencies: Vec::new(),
                device,
            });
            vulkan::FenceCreated {
                tag: (),
                fence: vulkan::Fence(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::ResetFencesRequest::decode(message) {
            let (device, _, fences) = self.fences(request.fences)?;
            // SAFETY: see the documentation of the module.
            unsafe { device.device.reset_fences(&fences) }?;
            vulkan::Success { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::WaitForFencesRequest::decode(message) {
            let (device, used, fences) = self.fences(request.fences)?;
            return self.wait(request_id, request.timeout, move |timeout| {
                // The fences must stay alive while waiting.
                let _used = &used;
                // SAFETY: see the documentation of the module.
                unsafe {
                    device
                        .device
                        .wait_for_fences(&fences, request.wait_all, timeout)
                }
            });
        } else if let Ok(request) = vulkan::CreateSemaphoreRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            let mut type_create_info = vk::SemaphoreTypeCreateInfo::default()
                .semaphore_type(if request.initial_value.is_some() {
                    vk::SemaphoreType::TIMELINE
                } else {
                    vk::SemaphoreType::BINARY
                })
                .initial_value(request.initial_value.unwrap_or(0));
            // SAFETY: the parameters are valid.
            let semaphore = unsafe {
                device.device.create_semaphore(
                    &vk::SemaphoreCreateInfo::default().push_next(&mut type_create_info),
                    None,
                )
            }?;
            let id = self.objects.insert(Object {
                kind: ObjectKind::Semaphore {
                    semaphore,
                    timeline: request.initial_value.is_some(),
                },
                dependencies: Vec::new(),
                device,
            });
            vulkan::SemaphoreCreated {
                tag: (),
                semaphore: vulkan::Semaphore(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::GetSemaphoreCounterValueRequest::decode(message) {
            let (object, semaphore) =
                self.objects
                    .get(None, request.semaphore.0, timeline_semaphore)?;
            // SAFETY: the semaphore belongs to the device.
            let value = unsafe { object.device.device.get_semaphore_counter_value(semaphore) }?;
            vulkan::SemaphoreCounterValue { tag: (), value }
                .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::SignalSemaphoreRequest::decode(message) {
            let (object, semaphore) =
                self.objects
                    .get(None, request.semaphore.0, timeline_semaphore)?;
            // SAFETY: see the documentation of the module.
            unsafe {
                object.device.device.signal_semaphore(
                    &vk::SemaphoreSignalInfo::default()
                        .semaphore(semaphore)
                        .value(request.value),
                )
            }?;
            vulkan::Success { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::WaitSemaphoresRequest::decode(message) {
            // The interface definition guarantees that there is at least one semaphore.
            let Some(first) = request.semaphores.first() else {
                unreachable!()
            };
            let (object, _) = self
                .objects
                .get(None, first.semaphore.0, timeline_semaphore)?;
            let device = object.device.clone();
            let mut used = Vec::with_capacity(request.semaphores.len());
            let values = request
                .semaphores
                .iter()
                .map(|wait| wait.value)
                .collect::<Vec<_>>();
            let semaphores = request
                .semaphores
                .into_iter()
                .map(|wait| {
                    self.objects
                        .get_used(&device, wait.semaphore.0, timeline_semaphore, &mut used)
                })
                .collect::<Result<Vec<_>, _>>()?;
            return self.wait(request_id, request.timeout, move |timeout| {
                // The semaphores must stay alive while waiting.
                let _used = &used;
                // SAFETY: see the documentation of the module.
                unsafe {
                    device.device.wait_semaphores(
                        &vk::SemaphoreWaitInfo::default()
                            .flags(if request.wait_all {
                                vk::SemaphoreWaitFlags::empty()
                            } else {
                                vk::SemaphoreWaitFlags::ANY
                            })
                            .semaphores(&semaphores)
                            .values(&values),
                        timeout,
                    )
                }
            });
        } else if let Ok(request) = vulkan::CreateCommandBufferRequest::decode(message) {
            let state = self
                .devices
                .get(&request.device.0)
                .ok_or_else(|| self.objects.unknown_id_error(request.device.0))?;
            if !state.queues.contains_key(&(request.queue_family_index, 0)) {
                return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
            }
            let device = state.device.clone();

            let (mut object, allocated) =
                device.allocate_command_buffer(request.queue_family_index)?;
            let mut usage = vk::CommandBufferUsageFlags::empty();
            if request.one_time_submit {
                usage |= vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT;
            }
            if request.simultaneous_use {
                usage |= vk::CommandBufferUsageFlags::SIMULTANEOUS_USE;
            }
            // SAFETY: the command buffer has just been allocated.
            unsafe {
                device.device.begin_command_buffer(
                    allocated,
                    &vk::CommandBufferBeginInfo::default().flags(usage),
                )
            }?;
            object.dependencies =
                commands::record(&self.objects, &device, allocated, request.commands)?;
            // SAFETY: the command buffer is being recorded.
            unsafe { device.device.end_command_buffer(allocated) }?;

            let id = self.objects.insert(object);
            vulkan::CommandBufferCreated {
                tag: (),
                command_buffer: vulkan::CommandBuffer(id),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::QueueSubmitRequest::decode(message) {
            self.release_finished_submissions();

            let DeviceState { device, queues } = self
                .devices
                .get_mut(&request.device.0)
                .ok_or_else(|| self.objects.unknown_id_error(request.device.0))?;
            let queue = queues
                .get_mut(&(request.queue_family_index, request.queue_index))
                .ok_or(vk::Result::ERROR_VALIDATION_FAILED_EXT)?;

            let mut used = Vec::new();
            let mut submits = Vec::with_capacity(request.submits.len());
            for submit in request.submits {
                let mut semaphores = [Vec::new(), Vec::new()];
                for (list, out) in [submit.wait_semaphores, submit.signal_semaphores]
                    .into_iter()
                    .zip(&mut semaphores)
                {
                    for info in list {
                        out.push(
                            vk::SemaphoreSubmitInfo::default()
                                .semaphore(self.objects.get_used(
                                    device,
                                    info.semaphore.0,
                                    handles!(Semaphore { semaphore }),
                                    &mut used,
                                )?)
                                .value(info.value)
                                .stage_mask(info.stage_mask.into()),
                        );
                    }
                }
                let command_buffers = submit
                    .command_buffers
                    .into_iter()
                    .map(|command_buffer| {
                        let command_buffer = self.objects.get_used(
                            device,
                            command_buffer.0,
                            handles!(CommandBuffer { command_buffer }),
                            &mut used,
                        )?;
                        Ok::<_, RequestError>(
                            vk::CommandBufferSubmitInfo::default().command_buffer(command_buffer),
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                submits.push((semaphores, command_buffers));
            }
            let fence = match request.fence {
                Some(fence) => {
                    self.objects
                        .get_used(device, fence.0, handles!(Fence { fence }), &mut used)?
                }
                None => vk::Fence::null(),
            };

            let submit_infos = submits
                .iter()
                .map(|([wait_semaphores, signal_semaphores], command_buffers)| {
                    vk::SubmitInfo2::default()
                        .wait_semaphore_infos(wait_semaphores)
                        .command_buffer_infos(command_buffers)
                        .signal_semaphore_infos(signal_semaphores)
                })
                .collect::<Vec<_>>();
            queue.submit(device, &submit_infos, fence, used)?;
            vulkan::Success { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::EnumerateDisplaysRequest::decode(message) {
            self.physical_device(request.physical_device)?;
            vulkan::Displays {
                tag: (),
                displays: (0u32..)
                    .zip(&self.displays)
                    .map(|(index, display)| {
                        let resolution = vulkan::Extent2d {
                            width: display.resolution.0,
                            height: display.resolution.1,
                        };
                        vulkan::DisplayProperties {
                            display_name: &display.name,
                            physical_dimensions: vulkan::Extent2d {
                                width: display.physical_dimensions.0,
                                height: display.physical_dimensions.1,
                            },
                            physical_resolution: resolution.clone(),
                            // Each display has a single mode, identified by the index of the
                            // display.
                            modes: vec![vulkan::DisplayModeProperties {
                                display_mode: vulkan::DisplayMode(index),
                                visible_region: resolution,
                                refresh_rate: display.refresh_rate,
                            }],
                        }
                    })
                    .collect::<Vec<_>>(),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::GetSwapchainCapabilitiesRequest::decode(message) {
            let physical_device = self.physical_device(request.physical_device)?;
            let extent = self.display_mode_extent(&request.display_mode)?;
            // SAFETY: the physical device belongs to the instance.
            let queue_families = unsafe {
                physical_device
                    .instance
                    .instance
                    .get_physical_device_queue_family_properties(physical_device.physical_device)
            };
            vulkan::SwapchainCapabilities {
                tag: (),
                min_image_count: 2,
                max_image_count: 8,
                supported_usage_flags: vulkan::ImageUsageFlags(u64::from(
                    swapchain::supported_usage().as_raw(),
                )),
                formats: swapchain::formats_by_preference(
                    &physical_device.instance.instance,
                    physical_device.physical_device,
                    extent,
                )
                .into_iter()
                .map(|format| {
                    // The formats are always positive.
                    vulkan::Format(
                        u64::try_from(format.as_raw()).unwrap_or_else(|_| unreachable!()),
                    )
                })
                .collect::<Vec<_>>(),
                queue_family_indices: (0u32..)
                    .zip(queue_families)
                    .filter(|(_, family)| {
                        // Presenting an image performs a copy.
                        family.queue_flags.intersects(
                            vk::QueueFlags::GRAPHICS
                                | vk::QueueFlags::COMPUTE
                                | vk::QueueFlags::TRANSFER,
                        )
                    })
                    .map(|(index, _)| index)
                    .collect::<Vec<_>>(),
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(request) = vulkan::CreateSwapchainRequest::decode(message) {
            let device = self.device(request.device)?.clone();
            let extent = self.display_mode_extent(&request.display_mode)?;
            let format = vk::Format::from(request.image_format);
            let usage = vk::ImageUsageFlags::from(request.image_usage);
            let formats = swapchain::formats_by_preference(
                &device.instance.instance,
                device.physical_device,
                extent,
            );
            if !formats.contains(&format)
                || usage.is_empty()
                || !swapchain::supported_usage().contains(usage)
                || request.min_image_count > 8
            {
                return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
            }
            if let Some(vulkan::Swapchain(id)) = request.old_swapchain {
                let old_swapchain = self
                    .swapchains
                    .get_mut(&id)
                    .ok_or_else(|| self.objects.unknown_id_error(id))?;
                for response in old_swapchain.retire() {
                    let _ = self.events.send(Event::Response(response));
                }
            }

            let buffer_count = request.min_image_count.max(2);
            let mut create_info = vk::ImageCreateInfo::default()
                .image_type(vk::ImageType::TYPE_2D)
                .format(format)
                .extent(vk::Extent3D {
                    width: extent.width,
                    height: extent.height,
                    depth: 1,
                })
                .mip_levels(1)
                .array_layers(1)
                .samples(vk::SampleCountFlags::TYPE_1)
                .tiling(vk::ImageTiling::OPTIMAL)
                // Necessary in order to present the image.
                .usage(usage | vk::ImageUsageFlags::TRANSFER_SRC);
            if !request.concurrent_queue_families.is_empty() {
                create_info = create_info
                    .sharing_mode(vk::SharingMode::CONCURRENT)
                    .queue_family_indices(&request.concurrent_queue_families);
            }
            let images = (0..buffer_count)
                .map(|_| {
                    // SAFETY: see the documentation of the module.
                    let image = unsafe { device.device.create_image(&create_info, None) }?;
                    // From now on, the image is destroyed automatically.
                    let object = Object {
                        kind: ObjectKind::Image {
                            image,
                            bound_memory: Mutex::new(None),
                        },
                        dependencies: Vec::new(),
                        device: device.clone(),
                    };
                    // SAFETY: the image belongs to the device.
                    let requirements =
                        unsafe { device.device.get_image_memory_requirements(image) };
                    let (memory, memory_object) = device.allocate_memory(
                        requirements,
                        &[
                            vk::MemoryPropertyFlags::DEVICE_LOCAL,
                            vk::MemoryPropertyFlags::empty(),
                        ],
                    )?;
                    // SAFETY: the memory comes from the requirements of the image.
                    unsafe { device.device.bind_image_memory(image, memory, 0) }?;
                    if let ObjectKind::Image { bound_memory, .. } = &object.kind {
                        *bound_memory.lock().unwrap_or_else(|_| unreachable!()) =
                            Some(memory_object);
                    }
                    Ok(Arc::new(object))
                })
                .collect::<Result<Vec<_>, vk::Result>>()?;

            let window = self.next_window;
            self.next_window = window.wrapping_add(1);
            self.pending_swapchains.insert(
                window,
                PendingSwapchain {
                    request_id,
                    images,
                    extent,
                    device,
                },
            );
            let _ = self.events.send(Event::CreateWindow {
                window,
                // The mode is identified by the index of the display.
                display: request.display_mode.0,
                buffer_count,
            });
            return Ok(None);
        } else if let Ok(request) = vulkan::AcquireNextImageRequest::decode(message) {
            let vulkan::Swapchain(id) = request.swapchain;
            let swapchain = self
                .swapchains
                .get_mut(&id)
                .ok_or_else(|| self.objects.unknown_id_error(id))?;
            if swapchain.retired {
                return Err(vk::Result::ERROR_OUT_OF_DATE_KHR.into());
            }
            let mut used = Vec::new();
            let semaphore = match request.semaphore {
                Some(semaphore) => self.objects.get_used(
                    &swapchain.device,
                    semaphore.0,
                    binary_semaphore,
                    &mut used,
                )?,
                None => vk::Semaphore::null(),
            };
            let fence = match request.fence {
                Some(fence) => self.objects.get_used(
                    &swapchain.device,
                    fence.0,
                    handles!(Fence { fence }),
                    &mut used,
                )?,
                None => vk::Fence::null(),
            };
            swapchain.acquire(AcquireRequest {
                request_id,
                semaphore,
                fence,
                used,
            });
            self.answer_acquire_requests(id);
            return Ok(None);
        } else if let Ok(request) = vulkan::QueuePresentRequest::decode(message) {
            self.release_finished_submissions();

            let state = self
                .devices
                .get_mut(&request.device.0)
                .ok_or_else(|| self.objects.unknown_id_error(request.device.0))?;
            let swapchain = self
                .swapchains
                .get_mut(&request.swapchain.0)
                .ok_or_else(|| self.objects.unknown_id_error(request.swapchain.0))?;
            if !Arc::ptr_eq(&state.device, &swapchain.device) {
                return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
            }
            let mut used = Vec::new();
            let wait_semaphores = request
                .wait_semaphores
                .into_iter()
                .map(|semaphore| {
                    self.objects
                        .get_used(&state.device, semaphore.0, binary_semaphore, &mut used)
                })
                .collect::<Result<Vec<_>, _>>()?;
            swapchain.present(
                state,
                (request.queue_family_index, request.queue_index),
                request.image_index,
                &wait_semaphores,
                used,
            )?;
            vulkan::Success { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
        } else {
            return Err(RequestError::InvalidMessage);
        }

        Ok(Some(response))
    }

    /// Returns the size in pixels of a display mode.
    fn display_mode_extent(
        &self,
        vulkan::DisplayMode(index): &vulkan::DisplayMode,
    ) -> Result<vk::Extent2D, RequestError> {
        usize::try_from(*index)
            .ok()
            .and_then(|index| self.displays.get(index))
            .map(|display| vk::Extent2D {
                width: display.resolution.0,
                height: display.resolution.1,
            })
            .ok_or(RequestError::Vulkan(
                vk::Result::ERROR_VALIDATION_FAILED_EXT,
            ))
    }

    /// Answers the requests that are waiting for an image of the given swapchain, if possible.
    fn answer_acquire_requests(&mut self, swapchain: u64) {
        let Some(swapchain) = self.swapchains.get_mut(&swapchain) else {
            return;
        };
        let Some(state) = self
            .devices
            .values_mut()
            .find(|state| Arc::ptr_eq(&state.device, &swapchain.device))
        else {
            // Swapchains are destroyed at the same time as their device.
            unreachable!()
        };
        for response in swapchain.answer_acquire_requests(state) {
            // See `Vulkan::request`.
            let _ = self.events.send(Event::Response(response));
        }
    }

    /// Returns the physical device with the given index.
    fn physical_device(
        &self,
        vulkan::PhysicalDevice(index): vulkan::PhysicalDevice,
    ) -> Result<&PhysicalDevice, RequestError> {
        usize::try_from(index)
            .ok()
            .and_then(|index| self.physical_devices.get(index))
            .ok_or(RequestError::Vulkan(
                vk::Result::ERROR_VALIDATION_FAILED_EXT,
            ))
    }

    /// Returns the device with the given identifier.
    fn device(&self, vulkan::Device(id): vulkan::Device) -> Result<&Arc<Device>, RequestError> {
        self.devices
            .get(&id)
            .map(|state| &state.device)
            .ok_or_else(|| self.objects.unknown_id_error(id))
    }

    /// Returns the given fences, their objects, and the device that they all belong to.
    ///
    /// # Panic
    ///
    /// Panics if `fences` is empty.
    #[allow(clippy::type_complexity)]
    fn fences(
        &self,
        fences: Vec<vulkan::Fence>,
    ) -> Result<(Arc<Device>, Vec<Arc<Object>>, Vec<vk::Fence>), RequestError> {
        let (first, _) = self
            .objects
            .get(None, fences[0].0, handles!(Fence { fence }))?;
        let device = first.device.clone();
        let mut used = Vec::with_capacity(fences.len());
        let fences = fences
            .into_iter()
            .map(|fence| {
                self.objects
                    .get_used(&device, fence.0, handles!(Fence { fence }), &mut used)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok((device, used, fences))
    }

    /// Finds the given range of host-visible memory.
    ///
    /// Returns an error if the range is out of bounds, or doesn't have the alignment that the
    /// interface requires.
    fn host_memory_range(
        &self,
        memory: vulkan::DeviceMemory,
        offset: u64,
        size: u64,
    ) -> Result<HostMemoryRange<'_>, RequestError> {
        let (object, (memory, memory_size, memory_type_index, mapping)) = self.objects.get(
            None,
            memory.0,
            handles!(Memory {
                memory,
                size,
                memory_type_index,
                mapping
            }),
        )?;
        let device = &object.device;
        let (Some(Mapping(pointer)), Some(end)) = (mapping, offset.checked_add(size)) else {
            return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
        };
        // The alignment is always verified, even if the memory is actually coherent, so that the
        // behavior is the same with all GPUs.
        if end > memory_size
            || !offset.is_multiple_of(device.non_coherent_atom_size)
            || (end != memory_size && !size.is_multiple_of(device.non_coherent_atom_size))
        {
            return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
        }

        let coherent = device
            .memory_type_flags(memory_type_index)
            .contains(vk::MemoryPropertyFlags::HOST_COHERENT);
        Ok(HostMemoryRange {
            device,
            // SAFETY: the offset is within the bounds of the memory, and as the entire memory is
            // mapped, it also fits in a `usize`.
            pointer: unsafe {
                pointer.add(usize::try_from(offset).unwrap_or_else(|_| unreachable!()))
            },
            // Vulkan doesn't allow empty ranges.
            non_coherent_range: (!coherent && size != 0).then(|| {
                vk::MappedMemoryRange::default()
                    .memory(memory)
                    .offset(offset)
                    .size(if end == memory_size {
                        vk::WHOLE_SIZE
                    } else {
                        size
                    })
            }),
        })
    }

    /// Answers the request `request_id` once `wait` succeeds, or once the timeout has elapsed.
    /// `wait` is passed a timeout in nanoseconds.
    ///
    /// Returns the response if it is immediately known.
    fn wait(
        &self,
        request_id: u32,
        timeout: u64,
        wait: impl Fn(u64) -> Result<(), vk::Result> + Send + 'static,
    ) -> Result<Option<Vec<u8>>, RequestError> {
        // Avoid creating a thread if possible.
        let mut response = Vec::new();
        match wait(0) {
            Ok(()) => {
                vulkan::Success { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
                return Ok(Some(response));
            }
            Err(vk::Result::TIMEOUT) if timeout == 0 => {
                vulkan::Timeout { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
                return Ok(Some(response));
            }
            Err(vk::Result::TIMEOUT) => {}
            Err(err) => return Err(err.into()),
        }

        // TODO: use a single thread for all the requests?
        let events = self.events.clone();
        std::thread::Builder::new()
            .spawn(move || {
                let mut message = Vec::new();
                match wait(timeout) {
                    Ok(()) => vulkan::Success { tag: () }
                        .encode_into(|bytes| message.extend_from_slice(bytes)),
                    Err(vk::Result::TIMEOUT) => vulkan::Timeout { tag: () }
                        .encode_into(|bytes| message.extend_from_slice(bytes)),
                    Err(err) => message = encode_error(err),
                }
                // See `Vulkan::request`.
                let _ = events.send(Event::Response(Response {
                    id: request_id,
                    message,
                }));
            })
            .map_err(|_| vk::Result::ERROR_OUT_OF_HOST_MEMORY)?;
        Ok(None)
    }

    /// Stops keeping alive the objects used by the submissions that the GPU has finished.
    fn release_finished_submissions(&mut self) {
        for DeviceState { device, queues } in self.devices.values_mut() {
            for queue in queues.values_mut() {
                if queue.in_progress.is_empty() {
                    continue;
                }
                // SAFETY: the semaphore belongs to the device.
                let finished =
                    match unsafe { device.device.get_semaphore_counter_value(queue.timeline) } {
                        Ok(value) => value,
                        // The device has been lost, and the GPU has thus stopped.
                        Err(vk::Result::ERROR_DEVICE_LOST) => u64::MAX,
                        Err(_) => continue,
                    };
                while queue
                    .in_progress
                    .pop_front_if(|(index, _)| *index <= finished)
                    .is_some()
                {}
            }
        }
    }
}

impl Queue {
    /// Submits work to the queue, and returns the value that [`Queue::timeline`] will have once it
    /// has finished. `used` are the objects to keep alive in the meantime.
    ///
    /// `device` must be the device that the queue belongs to.
    fn submit(
        &mut self,
        device: &Device,
        submits: &[vk::SubmitInfo2],
        fence: vk::Fence,
        used: Vec<Arc<Object>>,
    ) -> Result<u64, vk::Result> {
        // SAFETY: see the documentation of the module. The queues are only used here.
        unsafe { device.device.queue_submit2(self.queue, submits, fence) }?;
        self.num_submissions += 1;
        self.in_progress.push_back((self.num_submissions, used));

        // Update the timeline of the queue. This is a separate submission because the signal
        // operation of a semaphore waits for everything that was submitted earlier, including
        // the fence, whereas a fence is signaled after the semaphores of the same submission.
        // If an error happens, the next submission will update the timeline.
        // SAFETY: the timeline belongs to the device, and its value only ever increases.
        let _ = unsafe {
            device.device.queue_submit2(
                self.queue,
                &[vk::SubmitInfo2::default().signal_semaphore_infos(&[
                    vk::SemaphoreSubmitInfo::default()
                        .semaphore(self.timeline)
                        .value(self.num_submissions)
                        .stage_mask(vk::PipelineStageFlags2::ALL_COMMANDS),
                ])],
                vk::Fence::null(),
            )
        };
        Ok(self.num_submissions)
    }
}

impl PhysicalDevice {
    /// Returns the properties to report to the program. `device_name` is the name of the physical
    /// device.
    fn properties<'a>(&self, device_name: &'a str) -> vulkan::PhysicalDeviceProperties<'a> {
        let instance = &self.instance.instance;
        // SAFETY: the physical device belongs to the instance.
        let (properties, queue_families) = unsafe {
            (
                instance.get_physical_device_properties(self.physical_device),
                instance.get_physical_device_queue_family_properties(self.physical_device),
            )
        };
        let limits = &properties.limits;
        let (memory_properties, usable_memory_types) = self.memory_properties();
        let mut features = self.features();

        vulkan::PhysicalDeviceProperties {
            device_name,
            device_type: vulkan::PhysicalDeviceType(
                // Types unknown to the interface are reported as `VK_PHYSICAL_DEVICE_TYPE_OTHER`.
                u64::try_from(properties.device_type.as_raw())
                    .ok()
                    .filter(|ty| *ty <= 4)
                    .unwrap_or(0),
            ),
            vendor_id: properties.vendor_id,
            device_id: properties.device_id,
            api_version: properties.api_version,
            driver_version: properties.driver_version,
            limits: vulkan::PhysicalDeviceLimits {
                max_image_dimension1d: limits.max_image_dimension1_d,
                max_image_dimension2d: limits.max_image_dimension2_d,
                max_image_dimension3d: limits.max_image_dimension3_d,
                max_image_dimension_cube: limits.max_image_dimension_cube,
                max_image_array_layers: limits.max_image_array_layers,
                max_texel_buffer_elements: limits.max_texel_buffer_elements,
                max_uniform_buffer_range: limits.max_uniform_buffer_range,
                max_storage_buffer_range: limits.max_storage_buffer_range,
                max_push_constants_size: limits.max_push_constants_size,
                max_memory_allocation_count: limits.max_memory_allocation_count,
                max_sampler_allocation_count: limits.max_sampler_allocation_count,
                buffer_image_granularity: limits.buffer_image_granularity,
                max_bound_descriptor_sets: limits.max_bound_descriptor_sets,
                max_per_stage_descriptor_samplers: limits.max_per_stage_descriptor_samplers,
                max_per_stage_descriptor_uniform_buffers: limits
                    .max_per_stage_descriptor_uniform_buffers,
                max_per_stage_descriptor_storage_buffers: limits
                    .max_per_stage_descriptor_storage_buffers,
                max_per_stage_descriptor_sampled_images: limits
                    .max_per_stage_descriptor_sampled_images,
                max_per_stage_descriptor_storage_images: limits
                    .max_per_stage_descriptor_storage_images,
                max_per_stage_resources: limits.max_per_stage_resources,
                max_descriptor_set_samplers: limits.max_descriptor_set_samplers,
                max_descriptor_set_uniform_buffers: limits.max_descriptor_set_uniform_buffers,
                max_descriptor_set_uniform_buffers_dynamic: limits
                    .max_descriptor_set_uniform_buffers_dynamic,
                max_descriptor_set_storage_buffers: limits.max_descriptor_set_storage_buffers,
                max_descriptor_set_storage_buffers_dynamic: limits
                    .max_descriptor_set_storage_buffers_dynamic,
                max_descriptor_set_sampled_images: limits.max_descriptor_set_sampled_images,
                max_descriptor_set_storage_images: limits.max_descriptor_set_storage_images,
                max_vertex_input_attributes: limits.max_vertex_input_attributes,
                max_vertex_input_bindings: limits.max_vertex_input_bindings,
                max_vertex_input_attribute_offset: limits.max_vertex_input_attribute_offset,
                max_vertex_input_binding_stride: limits.max_vertex_input_binding_stride,
                max_vertex_output_components: limits.max_vertex_output_components,
                max_tessellation_generation_level: limits.max_tessellation_generation_level,
                max_tessellation_patch_size: limits.max_tessellation_patch_size,
                max_tessellation_control_per_vertex_input_components: limits
                    .max_tessellation_control_per_vertex_input_components,
                max_tessellation_control_per_vertex_output_components: limits
                    .max_tessellation_control_per_vertex_output_components,
                max_tessellation_control_per_patch_output_components: limits
                    .max_tessellation_control_per_patch_output_components,
                max_tessellation_control_total_output_components: limits
                    .max_tessellation_control_total_output_components,
                max_tessellation_evaluation_input_components: limits
                    .max_tessellation_evaluation_input_components,
                max_tessellation_evaluation_output_components: limits
                    .max_tessellation_evaluation_output_components,
                max_geometry_shader_invocations: limits.max_geometry_shader_invocations,
                max_geometry_input_components: limits.max_geometry_input_components,
                max_geometry_output_components: limits.max_geometry_output_components,
                max_geometry_output_vertices: limits.max_geometry_output_vertices,
                max_geometry_total_output_components: limits.max_geometry_total_output_components,
                max_fragment_input_components: limits.max_fragment_input_components,
                max_fragment_output_attachments: limits.max_fragment_output_attachments,
                max_fragment_dual_src_attachments: limits.max_fragment_dual_src_attachments,
                max_fragment_combined_output_resources: limits
                    .max_fragment_combined_output_resources,
                max_compute_shared_memory_size: limits.max_compute_shared_memory_size,
                max_compute_work_group_count: limits.max_compute_work_group_count.to_vec(),
                max_compute_work_group_invocations: limits.max_compute_work_group_invocations,
                max_compute_work_group_size: limits.max_compute_work_group_size.to_vec(),
                sub_pixel_precision_bits: limits.sub_pixel_precision_bits,
                sub_texel_precision_bits: limits.sub_texel_precision_bits,
                mipmap_precision_bits: limits.mipmap_precision_bits,
                max_draw_indexed_index_value: limits.max_draw_indexed_index_value,
                max_draw_indirect_count: limits.max_draw_indirect_count,
                max_sampler_lod_bias: limits.max_sampler_lod_bias,
                max_sampler_anisotropy: limits.max_sampler_anisotropy,
                max_viewports: limits.max_viewports,
                max_viewport_dimensions: limits.max_viewport_dimensions.to_vec(),
                viewport_bounds_range: limits.viewport_bounds_range.to_vec(),
                viewport_sub_pixel_bits: limits.viewport_sub_pixel_bits,
                min_texel_buffer_offset_alignment: limits.min_texel_buffer_offset_alignment,
                min_uniform_buffer_offset_alignment: limits.min_uniform_buffer_offset_alignment,
                min_storage_buffer_offset_alignment: limits.min_storage_buffer_offset_alignment,
                min_texel_offset: i64::from(limits.min_texel_offset),
                max_texel_offset: limits.max_texel_offset,
                min_texel_gather_offset: i64::from(limits.min_texel_gather_offset),
                max_texel_gather_offset: limits.max_texel_gather_offset,
                min_interpolation_offset: limits.min_interpolation_offset,
                max_interpolation_offset: limits.max_interpolation_offset,
                sub_pixel_interpolation_offset_bits: limits.sub_pixel_interpolation_offset_bits,
                max_framebuffer_width: limits.max_framebuffer_width,
                max_framebuffer_height: limits.max_framebuffer_height,
                max_framebuffer_layers: limits.max_framebuffer_layers,
                framebuffer_color_sample_counts: limits.framebuffer_color_sample_counts.as_raw(),
                framebuffer_depth_sample_counts: limits.framebuffer_depth_sample_counts.as_raw(),
                framebuffer_stencil_sample_counts: limits
                    .framebuffer_stencil_sample_counts
                    .as_raw(),
                framebuffer_no_attachments_sample_counts: limits
                    .framebuffer_no_attachments_sample_counts
                    .as_raw(),
                max_color_attachments: limits.max_color_attachments,
                sampled_image_color_sample_counts: limits
                    .sampled_image_color_sample_counts
                    .as_raw(),
                sampled_image_integer_sample_counts: limits
                    .sampled_image_integer_sample_counts
                    .as_raw(),
                sampled_image_depth_sample_counts: limits
                    .sampled_image_depth_sample_counts
                    .as_raw(),
                sampled_image_stencil_sample_counts: limits
                    .sampled_image_stencil_sample_counts
                    .as_raw(),
                storage_image_sample_counts: limits.storage_image_sample_counts.as_raw(),
                max_sample_mask_words: limits.max_sample_mask_words,
                timestamp_compute_and_graphics: limits.timestamp_compute_and_graphics == vk::TRUE,
                timestamp_period: limits.timestamp_period,
                max_clip_distances: limits.max_clip_distances,
                max_cull_distances: limits.max_cull_distances,
                max_combined_clip_and_cull_distances: limits.max_combined_clip_and_cull_distances,
                discrete_queue_priorities: limits.discrete_queue_priorities,
                point_size_range: limits.point_size_range.to_vec(),
                line_width_range: limits.line_width_range.to_vec(),
                point_size_granularity: limits.point_size_granularity,
                line_width_granularity: limits.line_width_granularity,
                strict_lines: limits.strict_lines == vk::TRUE,
                standard_sample_locations: limits.standard_sample_locations == vk::TRUE,
                optimal_buffer_copy_offset_alignment: limits.optimal_buffer_copy_offset_alignment,
                optimal_buffer_copy_row_pitch_alignment: limits
                    .optimal_buffer_copy_row_pitch_alignment,
                non_coherent_atom_size: limits.non_coherent_atom_size,
            },
            features: optional_features()
                .iter()
                .filter(|(_, field)| *field(&mut features) == vk::TRUE)
                .map(|(name, _)| *name)
                .collect::<Vec<_>>(),
            queue_families: queue_families
                .into_iter()
                .map(|family| {
                    // Queues that support graphics or compute implicitly support transfers.
                    let mut flags = family.queue_flags
                        & (vk::QueueFlags::GRAPHICS
                            | vk::QueueFlags::COMPUTE
                            | vk::QueueFlags::TRANSFER);
                    if flags.intersects(vk::QueueFlags::GRAPHICS | vk::QueueFlags::COMPUTE) {
                        flags |= vk::QueueFlags::TRANSFER;
                    }
                    vulkan::QueueFamilyProperties {
                        queue_flags: u64::from(flags.as_raw()),
                        queue_count: family.queue_count,
                        timestamp_valid_bits: family.timestamp_valid_bits,
                        min_image_transfer_granularity: family
                            .min_image_transfer_granularity
                            .into(),
                    }
                })
                .collect::<Vec<_>>(),
            memory_heaps: memory_properties
                .memory_heaps_as_slice()
                .iter()
                .map(|heap| vulkan::MemoryHeap {
                    size: heap.size,
                    device_local: heap.flags.contains(vk::MemoryHeapFlags::DEVICE_LOCAL),
                })
                .collect::<Vec<_>>(),
            memory_types: memory_properties
                .memory_types_as_slice()
                .iter()
                .zip(0..)
                .map(|(memory_type, index)| vulkan::MemoryType {
                    property_flags: if usable_memory_types & (1 << index) != 0 {
                        (memory_type.property_flags & !vk::MemoryPropertyFlags::HOST_COHERENT)
                            .as_raw()
                    } else {
                        0
                    },
                    heap_index: memory_type.heap_index,
                })
                .collect::<Vec<_>>(),
        }
    }

    /// Returns the properties of the memory, and the memory types that programs are allowed to use,
    /// where bit `n` corresponds to the type of index `n`.
    ///
    /// The other types have special properties that don't exist in the interface, and that require
    /// enabling a feature.
    fn memory_properties(&self) -> (vk::PhysicalDeviceMemoryProperties, u32) {
        // SAFETY: the physical device belongs to the instance.
        let properties = unsafe {
            self.instance
                .instance
                .get_physical_device_memory_properties(self.physical_device)
        };
        let usable_types = properties
            .memory_types_as_slice()
            .iter()
            .zip(0..)
            .filter(|(memory_type, _)| {
                (vk::MemoryPropertyFlags::DEVICE_LOCAL
                    | vk::MemoryPropertyFlags::HOST_VISIBLE
                    | vk::MemoryPropertyFlags::HOST_COHERENT
                    | vk::MemoryPropertyFlags::HOST_CACHED
                    | vk::MemoryPropertyFlags::LAZILY_ALLOCATED)
                    .contains(memory_type.property_flags)
            })
            .fold(0, |types, (_, index)| types | (1u32 << index));
        (properties, usable_types)
    }

    /// Returns the features that the physical device supports.
    fn features(&self) -> Features {
        let mut features = Features::default();
        let mut features2 = vk::PhysicalDeviceFeatures2::default()
            .push_next(&mut features.vulkan11)
            .push_next(&mut features.vulkan12)
            .push_next(&mut features.vulkan13);
        // SAFETY: the physical device belongs to the instance and supports Vulkan 1.3, and the
        // structures are valid.
        unsafe {
            self.instance
                .instance
                .get_physical_device_features2(self.physical_device, &mut features2);
        }
        features.core = features2.features;
        // These structures contain pointers to each other.
        features.vulkan11.p_next = core::ptr::null_mut();
        features.vulkan12.p_next = core::ptr::null_mut();
        features.vulkan13.p_next = core::ptr::null_mut();

        // SAFETY: the physical device belongs to the instance.
        let extensions = unsafe {
            self.instance
                .instance
                .enumerate_device_extension_properties(self.physical_device)
        }
        .unwrap_or_default();
        // The structure of an extension must only be passed if the extension is supported.
        if extensions.iter().any(|extension| {
            extension.extension_name_as_c_str() == Ok(ash::ext::provoking_vertex::NAME)
        }) {
            let mut features2 =
                vk::PhysicalDeviceFeatures2::default().push_next(&mut features.provoking_vertex);
            // SAFETY: the physical device belongs to the instance and supports the extension, and
            // the structures are valid.
            unsafe {
                self.instance
                    .instance
                    .get_physical_device_features2(self.physical_device, &mut features2);
            }
            features.provoking_vertex.p_next = core::ptr::null_mut();
        }

        features
    }
}

/// Returns all the features that programs can enable, as their name and a function that accesses
/// them.
///
/// Doesn't contain the features that are always enabled, and the features that are only useful for
/// something that doesn't exist in the interface.
#[allow(clippy::type_complexity)]
fn optional_features() -> &'static [(&'static str, fn(&mut Features) -> &mut vk::Bool32)] {
    &[
        ("fullDrawIndexUint32", |features| {
            &mut features.core.full_draw_index_uint32
        }),
        ("imageCubeArray", |features| {
            &mut features.core.image_cube_array
        }),
        ("independentBlend", |features| {
            &mut features.core.independent_blend
        }),
        ("geometryShader", |features| {
            &mut features.core.geometry_shader
        }),
        ("tessellationShader", |features| {
            &mut features.core.tessellation_shader
        }),
        ("sampleRateShading", |features| {
            &mut features.core.sample_rate_shading
        }),
        ("dualSrcBlend", |features| &mut features.core.dual_src_blend),
        ("logicOp", |features| &mut features.core.logic_op),
        ("multiDrawIndirect", |features| {
            &mut features.core.multi_draw_indirect
        }),
        ("drawIndirectFirstInstance", |features| {
            &mut features.core.draw_indirect_first_instance
        }),
        ("depthClamp", |features| &mut features.core.depth_clamp),
        ("depthBiasClamp", |features| {
            &mut features.core.depth_bias_clamp
        }),
        ("fillModeNonSolid", |features| {
            &mut features.core.fill_mode_non_solid
        }),
        ("depthBounds", |features| &mut features.core.depth_bounds),
        ("wideLines", |features| &mut features.core.wide_lines),
        ("largePoints", |features| &mut features.core.large_points),
        ("alphaToOne", |features| &mut features.core.alpha_to_one),
        ("multiViewport", |features| {
            &mut features.core.multi_viewport
        }),
        ("samplerAnisotropy", |features| {
            &mut features.core.sampler_anisotropy
        }),
        ("textureCompressionETC2", |features| {
            &mut features.core.texture_compression_etc2
        }),
        ("textureCompressionASTC_LDR", |features| {
            &mut features.core.texture_compression_astc_ldr
        }),
        ("textureCompressionBC", |features| {
            &mut features.core.texture_compression_bc
        }),
        ("occlusionQueryPrecise", |features| {
            &mut features.core.occlusion_query_precise
        }),
        ("pipelineStatisticsQuery", |features| {
            &mut features.core.pipeline_statistics_query
        }),
        ("vertexPipelineStoresAndAtomics", |features| {
            &mut features.core.vertex_pipeline_stores_and_atomics
        }),
        ("fragmentStoresAndAtomics", |features| {
            &mut features.core.fragment_stores_and_atomics
        }),
        ("shaderTessellationAndGeometryPointSize", |features| {
            &mut features.core.shader_tessellation_and_geometry_point_size
        }),
        ("shaderImageGatherExtended", |features| {
            &mut features.core.shader_image_gather_extended
        }),
        ("shaderStorageImageExtendedFormats", |features| {
            &mut features.core.shader_storage_image_extended_formats
        }),
        ("shaderStorageImageMultisample", |features| {
            &mut features.core.shader_storage_image_multisample
        }),
        ("shaderStorageImageReadWithoutFormat", |features| {
            &mut features.core.shader_storage_image_read_without_format
        }),
        ("shaderStorageImageWriteWithoutFormat", |features| {
            &mut features.core.shader_storage_image_write_without_format
        }),
        ("shaderUniformBufferArrayDynamicIndexing", |features| {
            &mut features.core.shader_uniform_buffer_array_dynamic_indexing
        }),
        ("shaderSampledImageArrayDynamicIndexing", |features| {
            &mut features.core.shader_sampled_image_array_dynamic_indexing
        }),
        ("shaderStorageBufferArrayDynamicIndexing", |features| {
            &mut features.core.shader_storage_buffer_array_dynamic_indexing
        }),
        ("shaderStorageImageArrayDynamicIndexing", |features| {
            &mut features.core.shader_storage_image_array_dynamic_indexing
        }),
        ("shaderClipDistance", |features| {
            &mut features.core.shader_clip_distance
        }),
        ("shaderCullDistance", |features| {
            &mut features.core.shader_cull_distance
        }),
        ("shaderFloat64", |features| {
            &mut features.core.shader_float64
        }),
        ("shaderInt64", |features| &mut features.core.shader_int64),
        ("shaderInt16", |features| &mut features.core.shader_int16),
        ("shaderResourceMinLod", |features| {
            &mut features.core.shader_resource_min_lod
        }),
        ("storageBuffer16BitAccess", |features| {
            &mut features.vulkan11.storage_buffer16_bit_access
        }),
        ("uniformAndStorageBuffer16BitAccess", |features| {
            &mut features.vulkan11.uniform_and_storage_buffer16_bit_access
        }),
        ("storagePushConstant16", |features| {
            &mut features.vulkan11.storage_push_constant16
        }),
        ("storageInputOutput16", |features| {
            &mut features.vulkan11.storage_input_output16
        }),
        ("multiview", |features| &mut features.vulkan11.multiview),
        ("multiviewGeometryShader", |features| {
            &mut features.vulkan11.multiview_geometry_shader
        }),
        ("multiviewTessellationShader", |features| {
            &mut features.vulkan11.multiview_tessellation_shader
        }),
        ("variablePointersStorageBuffer", |features| {
            &mut features.vulkan11.variable_pointers_storage_buffer
        }),
        ("variablePointers", |features| {
            &mut features.vulkan11.variable_pointers
        }),
        ("shaderDrawParameters", |features| {
            &mut features.vulkan11.shader_draw_parameters
        }),
        ("samplerMirrorClampToEdge", |features| {
            &mut features.vulkan12.sampler_mirror_clamp_to_edge
        }),
        ("storageBuffer8BitAccess", |features| {
            &mut features.vulkan12.storage_buffer8_bit_access
        }),
        ("uniformAndStorageBuffer8BitAccess", |features| {
            &mut features.vulkan12.uniform_and_storage_buffer8_bit_access
        }),
        ("storagePushConstant8", |features| {
            &mut features.vulkan12.storage_push_constant8
        }),
        ("shaderBufferInt64Atomics", |features| {
            &mut features.vulkan12.shader_buffer_int64_atomics
        }),
        ("shaderSharedInt64Atomics", |features| {
            &mut features.vulkan12.shader_shared_int64_atomics
        }),
        ("shaderFloat16", |features| {
            &mut features.vulkan12.shader_float16
        }),
        ("shaderInt8", |features| &mut features.vulkan12.shader_int8),
        ("descriptorIndexing", |features| {
            &mut features.vulkan12.descriptor_indexing
        }),
        ("shaderUniformTexelBufferArrayDynamicIndexing", |features| {
            &mut features
                .vulkan12
                .shader_uniform_texel_buffer_array_dynamic_indexing
        }),
        ("shaderStorageTexelBufferArrayDynamicIndexing", |features| {
            &mut features
                .vulkan12
                .shader_storage_texel_buffer_array_dynamic_indexing
        }),
        ("shaderUniformBufferArrayNonUniformIndexing", |features| {
            &mut features
                .vulkan12
                .shader_uniform_buffer_array_non_uniform_indexing
        }),
        ("shaderSampledImageArrayNonUniformIndexing", |features| {
            &mut features
                .vulkan12
                .shader_sampled_image_array_non_uniform_indexing
        }),
        ("shaderStorageBufferArrayNonUniformIndexing", |features| {
            &mut features
                .vulkan12
                .shader_storage_buffer_array_non_uniform_indexing
        }),
        ("shaderStorageImageArrayNonUniformIndexing", |features| {
            &mut features
                .vulkan12
                .shader_storage_image_array_non_uniform_indexing
        }),
        (
            "shaderUniformTexelBufferArrayNonUniformIndexing",
            |features| {
                &mut features
                    .vulkan12
                    .shader_uniform_texel_buffer_array_non_uniform_indexing
            },
        ),
        (
            "shaderStorageTexelBufferArrayNonUniformIndexing",
            |features| {
                &mut features
                    .vulkan12
                    .shader_storage_texel_buffer_array_non_uniform_indexing
            },
        ),
        (
            "descriptorBindingUniformBufferUpdateAfterBind",
            |features| {
                &mut features
                    .vulkan12
                    .descriptor_binding_uniform_buffer_update_after_bind
            },
        ),
        ("descriptorBindingSampledImageUpdateAfterBind", |features| {
            &mut features
                .vulkan12
                .descriptor_binding_sampled_image_update_after_bind
        }),
        ("descriptorBindingStorageImageUpdateAfterBind", |features| {
            &mut features
                .vulkan12
                .descriptor_binding_storage_image_update_after_bind
        }),
        (
            "descriptorBindingStorageBufferUpdateAfterBind",
            |features| {
                &mut features
                    .vulkan12
                    .descriptor_binding_storage_buffer_update_after_bind
            },
        ),
        (
            "descriptorBindingUniformTexelBufferUpdateAfterBind",
            |features| {
                &mut features
                    .vulkan12
                    .descriptor_binding_uniform_texel_buffer_update_after_bind
            },
        ),
        (
            "descriptorBindingStorageTexelBufferUpdateAfterBind",
            |features| {
                &mut features
                    .vulkan12
                    .descriptor_binding_storage_texel_buffer_update_after_bind
            },
        ),
        ("descriptorBindingUpdateUnusedWhilePending", |features| {
            &mut features
                .vulkan12
                .descriptor_binding_update_unused_while_pending
        }),
        ("descriptorBindingPartiallyBound", |features| {
            &mut features.vulkan12.descriptor_binding_partially_bound
        }),
        ("descriptorBindingVariableDescriptorCount", |features| {
            &mut features
                .vulkan12
                .descriptor_binding_variable_descriptor_count
        }),
        ("runtimeDescriptorArray", |features| {
            &mut features.vulkan12.runtime_descriptor_array
        }),
        ("scalarBlockLayout", |features| {
            &mut features.vulkan12.scalar_block_layout
        }),
        ("uniformBufferStandardLayout", |features| {
            &mut features.vulkan12.uniform_buffer_standard_layout
        }),
        ("shaderSubgroupExtendedTypes", |features| {
            &mut features.vulkan12.shader_subgroup_extended_types
        }),
        ("vulkanMemoryModel", |features| {
            &mut features.vulkan12.vulkan_memory_model
        }),
        ("vulkanMemoryModelDeviceScope", |features| {
            &mut features.vulkan12.vulkan_memory_model_device_scope
        }),
        (
            "vulkanMemoryModelAvailabilityVisibilityChains",
            |features| {
                &mut features
                    .vulkan12
                    .vulkan_memory_model_availability_visibility_chains
            },
        ),
        ("shaderOutputViewportIndex", |features| {
            &mut features.vulkan12.shader_output_viewport_index
        }),
        ("shaderOutputLayer", |features| {
            &mut features.vulkan12.shader_output_layer
        }),
        ("subgroupBroadcastDynamicId", |features| {
            &mut features.vulkan12.subgroup_broadcast_dynamic_id
        }),
        ("robustImageAccess", |features| {
            &mut features.vulkan13.robust_image_access
        }),
        ("shaderDemoteToHelperInvocation", |features| {
            &mut features.vulkan13.shader_demote_to_helper_invocation
        }),
        ("shaderTerminateInvocation", |features| {
            &mut features.vulkan13.shader_terminate_invocation
        }),
        ("shaderZeroInitializeWorkgroupMemory", |features| {
            &mut features.vulkan13.shader_zero_initialize_workgroup_memory
        }),
        ("shaderIntegerDotProduct", |features| {
            &mut features.vulkan13.shader_integer_dot_product
        }),
        ("maintenance4", |features| {
            &mut features.vulkan13.maintenance4
        }),
        ("provokingVertexLast", |features| {
            &mut features.provoking_vertex.provoking_vertex_last
        }),
    ]
}

/// Location of a range of host-visible memory. See [`Vulkan::host_memory_range`].
struct HostMemoryRange<'a> {
    /// Device that the memory belongs to.
    device: &'a Arc<Device>,
    /// Pointer to the start of the range.
    pointer: NonNull<u8>,
    /// Range to flush after having written the memory or to invalidate before reading it, or `None`
    /// if this isn't necessary.
    non_coherent_range: Option<vk::MappedMemoryRange<'static>>,
}

/// Stage of a pipeline.
struct ShaderStage {
    stage: vk::ShaderStageFlags,
    module: vk::ShaderModule,
    entry_point: CString,
    /// Location within [`ShaderStage::specialization_data`] of each specialization constant.
    specialization_entries: Vec<vk::SpecializationMapEntry>,
    /// Concatenation of the values of all the specialization constants.
    specialization_data: Vec<u8>,
}

impl ShaderStage {
    /// Converts the description of a stage. The shader module is added to `used`.
    fn new(
        objects: &Objects,
        device: &Arc<Device>,
        used: &mut Vec<Arc<Object>>,
        stage: vulkan::PipelineShaderStage,
    ) -> Result<Self, RequestError> {
        let module = objects.get_used(
            device,
            stage.module.0,
            handles!(ShaderModule { module }),
            used,
        )?;
        if !stage.stage.0.is_power_of_two() {
            return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
        }
        let entry_point =
            CString::new(stage.name).map_err(|_| vk::Result::ERROR_VALIDATION_FAILED_EXT)?;
        let mut specialization_entries = Vec::with_capacity(stage.specialization_constants.len());
        let mut specialization_data = Vec::new();
        for constant in stage.specialization_constants {
            specialization_entries.push(vk::SpecializationMapEntry {
                constant_id: constant.constant_id,
                offset: u32::try_from(specialization_data.len())
                    .map_err(|_| vk::Result::ERROR_VALIDATION_FAILED_EXT)?,
                size: constant.value.len(),
            });
            specialization_data.extend_from_slice(constant.value);
        }
        Ok(ShaderStage {
            stage: stage.stage.into(),
            module,
            entry_point,
            specialization_entries,
            specialization_data,
        })
    }

    /// Returns the structure to pass to [`ShaderStage::create_info`].
    #[inline]
    fn specialization_info(&self) -> vk::SpecializationInfo<'_> {
        vk::SpecializationInfo::default()
            .map_entries(&self.specialization_entries)
            .data(&self.specialization_data)
    }

    /// Returns the structure to pass to Vulkan. `specialization_info` must have been returned by
    /// [`ShaderStage::specialization_info`].
    #[inline]
    fn create_info<'a>(
        &'a self,
        specialization_info: &'a vk::SpecializationInfo<'a>,
    ) -> vk::PipelineShaderStageCreateInfo<'a> {
        vk::PipelineShaderStageCreateInfo::default()
            .stage(self.stage)
            .module(self.module)
            .name(&self.entry_point)
            .specialization_info(specialization_info)
    }
}

/// Function to pass to [`Objects::get`] in order to only accept timeline semaphores.
fn timeline_semaphore(kind: &ObjectKind) -> Option<vk::Semaphore> {
    match kind {
        ObjectKind::Semaphore {
            semaphore,
            timeline: true,
        } => Some(*semaphore),
        _ => None,
    }
}

/// Function to pass to [`Objects::get`] in order to only accept binary semaphores.
fn binary_semaphore(kind: &ObjectKind) -> Option<vk::Semaphore> {
    match kind {
        ObjectKind::Semaphore {
            semaphore,
            timeline: false,
        } => Some(*semaphore),
        _ => None,
    }
}

/// Encodes the response to a request that has failed.
fn encode_error(err: vk::Result) -> Vec<u8> {
    let mut response = Vec::new();
    vulkan::Error {
        tag: (),
        // All errors are negative. Positive values are different kinds of successes, which are
        // unexpected if they end up here.
        result: i64::from(if err.as_raw() < 0 {
            err.as_raw()
        } else {
            vk::Result::ERROR_UNKNOWN.as_raw()
        }),
    }
    .encode_into(|bytes| response.extend_from_slice(bytes));
    response
}

/// Converts the flags of an image. Returns an error if they contain a flag that doesn't exist in
/// the interface.
fn image_create_flags(
    vulkan::ImageCreateFlags(flags): vulkan::ImageCreateFlags,
) -> Result<vk::ImageCreateFlags, RequestError> {
    let flags = vk::ImageCreateFlags::from_raw(flags);
    let allowed = vk::ImageCreateFlags::MUTABLE_FORMAT
        | vk::ImageCreateFlags::CUBE_COMPATIBLE
        | vk::ImageCreateFlags::TYPE_2D_ARRAY_COMPATIBLE
        | vk::ImageCreateFlags::BLOCK_TEXEL_VIEW_COMPATIBLE
        | vk::ImageCreateFlags::EXTENDED_USAGE
        | vk::ImageCreateFlags::ALIAS;
    if !allowed.contains(flags) {
        return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
    }
    Ok(flags)
}

/// Converts the requirements of a buffer or image that belongs to `device`.
fn memory_requirements(
    device: &Device,
    requirements: vk::MemoryRequirements,
) -> vulkan::MemoryRequirements {
    vulkan::MemoryRequirements {
        size: requirements.size,
        alignment: requirements.alignment,
        memory_type_bits: requirements.memory_type_bits & device.usable_memory_types,
    }
}

/// Binds a buffer or image to memory by calling `bind`, after having verified that this is
/// allowed.
///
/// `requirements` are the requirements of the buffer or image, and `bound_memory` is the memory
/// that it is already bound to, which is updated.
fn bind_memory(
    bound_memory: &Mutex<Option<Arc<Object>>>,
    memory: &Arc<Object>,
    memory_size: u64,
    memory_type_index: u32,
    memory_offset: u64,
    requirements: vk::MemoryRequirements,
    bind: impl FnOnce() -> Result<(), vk::Result>,
) -> Result<(), RequestError> {
    let mut bound_memory = bound_memory.lock().unwrap_or_else(|_| unreachable!());
    // The memory type is always inferior to 32, as Vulkan never has more memory types.
    if bound_memory.is_some()
        || requirements.memory_type_bits & (1 << memory_type_index) == 0
        || !memory_offset.is_multiple_of(requirements.alignment)
        || memory_offset
            .checked_add(requirements.size)
            .is_none_or(|end| end > memory_size)
    {
        return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
    }
    bind()?;
    *bound_memory = Some(memory.clone());
    Ok(())
}
