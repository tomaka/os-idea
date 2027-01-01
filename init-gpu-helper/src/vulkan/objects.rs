//! Vulkan objects created by the program, and their lifetimes.
//!
//! Each object is wrapped in an [`Arc`], and holds a strong reference to all the objects that it
//! needs. The Vulkan object is destroyed when the last reference is dropped. This makes it possible
//! for the program to destroy objects in any order, including while the GPU is using them.

use super::RequestError;
use alloc::{sync::Arc, vec::Vec};
use ash::vk;
use core::ptr::NonNull;
use std::sync::Mutex;

/// Vulkan instance, alongside with the driver that it comes from.
pub struct Instance {
    /// The Vulkan instance.
    pub instance: ash::Instance,
    /// Library that contains the driver. Must be unloaded last.
    pub _library: libloading::Library,
}

impl Drop for Instance {
    fn drop(&mut self) {
        // SAFETY: everything that was created from the instance holds a reference to it, and has
        // thus been destroyed.
        unsafe { self.instance.destroy_instance(None) }
    }
}

/// Vulkan device.
pub struct Device {
    /// The Vulkan device.
    pub device: ash::Device,
    /// Physical device that the device was created from.
    pub physical_device: vk::PhysicalDevice,
    /// Properties of the memory of the physical device.
    pub memory_properties: vk::PhysicalDeviceMemoryProperties,
    /// Memory types that the program is allowed to use, where bit `n` corresponds to the type of
    /// index `n`.
    pub usable_memory_types: u32,
    /// `nonCoherentAtomSize` limit of the physical device. Never equal to 0.
    pub non_coherent_atom_size: u64,
    /// `true` if the `provokingVertexLast` feature is enabled.
    pub provoking_vertex_last: bool,
    /// Instance that the device was created from.
    pub instance: Arc<Instance>,
}

impl Device {
    /// Returns the properties of the given memory type.
    ///
    /// # Panic
    ///
    /// Panics if there is no memory type with this index.
    pub fn memory_type_flags(&self, memory_type_index: u32) -> vk::MemoryPropertyFlags {
        usize::try_from(memory_type_index)
            .ok()
            .and_then(|index| self.memory_properties.memory_types_as_slice().get(index))
            .unwrap_or_else(|| panic!("invalid memory type"))
            .property_flags
    }

    /// Allocates memory that satisfies the given requirements, without mapping it.
    ///
    /// The memory type contains the first element of `flags_by_preference` that is possible.
    pub fn allocate_memory(
        self: &Arc<Self>,
        requirements: vk::MemoryRequirements,
        flags_by_preference: &[vk::MemoryPropertyFlags],
    ) -> Result<(vk::DeviceMemory, Arc<Object>), vk::Result> {
        let memory_type_index = flags_by_preference
            .iter()
            .find_map(|flags| {
                (0..self.memory_properties.memory_type_count).find(|index| {
                    requirements.memory_type_bits & self.usable_memory_types & (1 << index) != 0
                        && self.memory_type_flags(*index).contains(*flags)
                })
            })
            .ok_or(vk::Result::ERROR_OUT_OF_DEVICE_MEMORY)?;
        // SAFETY: the memory type exists, and the requirements of an object are never empty.
        let memory = unsafe {
            self.device.allocate_memory(
                &vk::MemoryAllocateInfo::default()
                    .allocation_size(requirements.size)
                    .memory_type_index(memory_type_index),
                None,
            )
        }?;
        Ok((
            memory,
            Arc::new(Object {
                kind: ObjectKind::Memory {
                    memory,
                    size: requirements.size,
                    memory_type_index,
                    mapping: None,
                },
                dependencies: Vec::new(),
                device: self.clone(),
            }),
        ))
    }

    /// Allocates a command buffer that can be submitted to the given queue family.
    ///
    /// The queue family must be one that the device was created with.
    pub fn allocate_command_buffer(
        self: &Arc<Self>,
        queue_family_index: u32,
    ) -> Result<(Object, vk::CommandBuffer), vk::Result> {
        // SAFETY: the queue family exists.
        let pool = unsafe {
            self.device.create_command_pool(
                &vk::CommandPoolCreateInfo::default().queue_family_index(queue_family_index),
                None,
            )
        }?;
        // The pool is stored in an object immediately, so that it is destroyed if an error
        // happens below.
        let mut object = Object {
            kind: ObjectKind::CommandBuffer {
                pool,
                command_buffer: vk::CommandBuffer::null(),
            },
            dependencies: Vec::new(),
            device: self.clone(),
        };
        // SAFETY: the pool belongs to the device.
        let command_buffers = unsafe {
            self.device.allocate_command_buffers(
                &vk::CommandBufferAllocateInfo::default()
                    .command_pool(pool)
                    .level(vk::CommandBufferLevel::PRIMARY)
                    .command_buffer_count(1),
            )
        }?;
        let [allocated] = command_buffers[..] else {
            unreachable!()
        };
        object.kind = ObjectKind::CommandBuffer {
            pool,
            command_buffer: allocated,
        };
        Ok((object, allocated))
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: everything that was created from the device holds a reference to it, and has thus
        // been destroyed. The queues are also not in use, see `Vulkan::devices`.
        unsafe { self.device.destroy_device(None) }
    }
}

/// Object that belongs to a [`Device`].
pub struct Object {
    /// The object itself.
    pub kind: ObjectKind,
    /// Other objects that must be destroyed after this one.
    pub dependencies: Vec<Arc<Object>>,
    /// Device that the object was created from. As fields are dropped in order, this must be the
    /// last one.
    pub device: Arc<Device>,
}

/// See [`Object::kind`].
pub enum ObjectKind {
    Memory {
        memory: vk::DeviceMemory,
        /// Size in bytes of the memory.
        size: u64,
        /// Index of the memory type that the memory was allocated from.
        memory_type_index: u32,
        /// Pointer to the memory. `None` if the memory isn't host-visible.
        mapping: Option<Mapping>,
    },
    Buffer {
        buffer: vk::Buffer,
        /// Memory that the buffer is bound to.
        bound_memory: Mutex<Option<Arc<Object>>>,
    },
    Image {
        image: vk::Image,
        /// Memory that the image is bound to.
        bound_memory: Mutex<Option<Arc<Object>>>,
    },
    BufferView {
        view: vk::BufferView,
    },
    ImageView {
        view: vk::ImageView,
    },
    Sampler {
        sampler: vk::Sampler,
    },
    ShaderModule {
        module: vk::ShaderModule,
    },
    DescriptorSetLayout {
        layout: vk::DescriptorSetLayout,
        /// Type and number of descriptors of each binding, indexed by binding number.
        bindings: hashbrown::HashMap<u32, (vk::DescriptorType, u32), fnv::FnvBuildHasher>,
        /// Binding whose number of descriptors is chosen when a descriptor set is allocated.
        variable_count_binding: Option<u32>,
    },
    DescriptorPool {
        pool: vk::DescriptorPool,
    },
    DescriptorSet {
        set: vk::DescriptorSet,
        /// Pool that the set was allocated from.
        pool: vk::DescriptorPool,
        /// Same as [`ObjectKind::DescriptorSetLayout::bindings`].
        bindings: hashbrown::HashMap<u32, (vk::DescriptorType, u32), fnv::FnvBuildHasher>,
        /// Objects that each descriptor refers to, indexed by binding number and array element.
        #[allow(clippy::type_complexity)]
        contents: Mutex<hashbrown::HashMap<(u32, u32), Vec<Arc<Object>>, fnv::FnvBuildHasher>>,
    },
    PipelineLayout {
        layout: vk::PipelineLayout,
    },
    Pipeline {
        bind_point: vk::PipelineBindPoint,
        pipeline: vk::Pipeline,
    },
    QueryPool {
        pool: vk::QueryPool,
        /// Number of queries in the pool.
        query_count: u32,
        /// Number of integers in the result of each query. Never equal to 0.
        values_per_query: usize,
    },
    Fence {
        fence: vk::Fence,
    },
    Semaphore {
        semaphore: vk::Semaphore,
        /// `true` for timeline semaphores, `false` for binary semaphores.
        timeline: bool,
    },
    CommandBuffer {
        /// Pool that only contains this command buffer.
        pool: vk::CommandPool,
        command_buffer: vk::CommandBuffer,
    },
}

/// See [`ObjectKind::Memory::mapping`].
#[derive(Clone, Copy)]
pub struct Mapping(pub NonNull<u8>);

// SAFETY: this is a pointer to memory that isn't tied to a thread.
unsafe impl Send for Mapping {}
// SAFETY: see above. The pointer is only ever dereferenced by `Vulkan`, through a `&mut self`.
unsafe impl Sync for Mapping {}

impl Drop for Object {
    fn drop(&mut self) {
        let device = &self.device.device;
        // SAFETY: nothing uses the object anymore, as everything that uses an object, including the
        // submissions that the GPU hasn't finished, holds a reference to it.
        // Descriptor pools and command pools must not be used by multiple threads at the same time.
        // Descriptor sets are only ever dropped by the thread that owns the `Vulkan`, or by the
        // thread that destroys a device, which the former no longer has access to. Each command
        // pool only contains one command buffer.
        unsafe {
            match &self.kind {
                // This implicitly unmaps the memory.
                ObjectKind::Memory { memory, .. } => device.free_memory(*memory, None),
                ObjectKind::Buffer { buffer, .. } => device.destroy_buffer(*buffer, None),
                ObjectKind::Image { image, .. } => device.destroy_image(*image, None),
                ObjectKind::BufferView { view } => device.destroy_buffer_view(*view, None),
                ObjectKind::ImageView { view } => device.destroy_image_view(*view, None),
                ObjectKind::Sampler { sampler } => device.destroy_sampler(*sampler, None),
                ObjectKind::ShaderModule { module } => device.destroy_shader_module(*module, None),
                ObjectKind::DescriptorSetLayout { layout, .. } => {
                    device.destroy_descriptor_set_layout(*layout, None);
                }
                ObjectKind::DescriptorPool { pool } => device.destroy_descriptor_pool(*pool, None),
                ObjectKind::DescriptorSet { set, pool, .. } => {
                    // Freeing a descriptor set never fails, despite the return type.
                    let _ = device.free_descriptor_sets(*pool, &[*set]);
                }
                ObjectKind::PipelineLayout { layout } => {
                    device.destroy_pipeline_layout(*layout, None);
                }
                ObjectKind::Pipeline { pipeline, .. } => device.destroy_pipeline(*pipeline, None),
                ObjectKind::QueryPool { pool, .. } => device.destroy_query_pool(*pool, None),
                ObjectKind::Fence { fence } => device.destroy_fence(*fence, None),
                ObjectKind::Semaphore { semaphore, .. } => {
                    device.destroy_semaphore(*semaphore, None);
                }
                // This implicitly frees the command buffer.
                ObjectKind::CommandBuffer { pool, .. } => device.destroy_command_pool(*pool, None),
            }
        }
    }
}

/// Builds a closure, to pass to [`Objects::get`], that extracts the given fields from the given
/// variant of [`ObjectKind`].
macro_rules! handles {
    ($kind:ident { $($field:ident),+ }) => {
        |kind| match kind {
            $crate::vulkan::objects::ObjectKind::$kind { $($field,)+ .. } => Some(($(*$field),+)),
            _ => None,
        }
    };
}
pub(super) use handles;

/// List of all the objects and devices that the program can refer to.
pub struct Objects {
    /// Objects, indexed by identifier.
    objects: hashbrown::HashMap<u64, Arc<Object>, fnv::FnvBuildHasher>,
    /// Identifier of the next object to insert.
    next_id: u64,
    /// Smallest identifier that can be returned by [`Objects::allocate_id`]. Objects with a smaller
    /// identifier were created by a previous process.
    first_id: u64,
}

impl Objects {
    /// Creates an empty list.
    ///
    /// `generation` is part of the identifiers, and must be greater than the ones of the processes
    /// that the same program has previously used.
    pub fn new(generation: u32) -> Self {
        // A process would need to create objects for years before the identifiers overlap with the
        // ones of the next generation. The identifiers of generation 0 start at 1, as 0 designates
        // null objects in Vulkan, and is better avoided.
        let first_id = (u64::from(generation) << 32) | 1;
        Objects {
            objects: hashbrown::HashMap::default(),
            next_id: first_id,
            first_id,
        }
    }

    /// Reserves an identifier.
    pub fn allocate_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// Adds an object to the list, and returns its identifier.
    #[inline]
    pub fn insert(&mut self, object: Object) -> u64 {
        self.insert_shared(Arc::new(object))
    }

    /// Same as [`Objects::insert`], but for an object that is also used by something else.
    pub fn insert_shared(&mut self, object: Arc<Object>) -> u64 {
        let id = self.allocate_id();
        self.objects.insert(id, object);
        id
    }

    /// Removes an object from the list. Returns `None` if there is no object with this identifier.
    #[inline]
    pub fn remove(&mut self, id: u64) -> Option<Arc<Object>> {
        self.objects.remove(&id)
    }

    /// Removes all the objects for which `filter` returns `true`, and returns them in no particular
    /// order.
    pub fn remove_all_unordered(
        &mut self,
        mut filter: impl FnMut(&Arc<Object>) -> bool,
    ) -> Vec<Arc<Object>> {
        self.objects
            .extract_if(|_, object| filter(object))
            .map(|(_, object)| object)
            .collect::<Vec<_>>()
    }

    /// Returns the error to report when `id` doesn't exist.
    pub fn unknown_id_error(&self, id: u64) -> RequestError {
        RequestError::Vulkan(if id < self.first_id {
            vk::Result::ERROR_DEVICE_LOST
        } else {
            vk::Result::ERROR_VALIDATION_FAILED_EXT
        })
    }

    /// Returns the object with the given identifier, alongside with what `extract` returns for this
    /// object.
    ///
    /// Returns an error if there is no such object, if `device` is `Some` and isn't the device that
    /// the object belongs to, or if `extract` returns `None`, which indicates that the object isn't
    /// of the expected kind.
    pub fn get<T>(
        &self,
        device: Option<&Arc<Device>>,
        id: u64,
        extract: impl FnOnce(&ObjectKind) -> Option<T>,
    ) -> Result<(&Arc<Object>, T), RequestError> {
        let object = self
            .objects
            .get(&id)
            .ok_or_else(|| self.unknown_id_error(id))?;
        if device.is_some_and(|device| !Arc::ptr_eq(device, &object.device)) {
            return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
        }
        let extracted = extract(&object.kind).ok_or(vk::Result::ERROR_VALIDATION_FAILED_EXT)?;
        Ok((object, extracted))
    }

    /// Same as [`Objects::get`], but pushes the object to `used` instead of returning it.
    pub fn get_used<T>(
        &self,
        device: &Arc<Device>,
        id: u64,
        extract: impl FnOnce(&ObjectKind) -> Option<T>,
        used: &mut Vec<Arc<Object>>,
    ) -> Result<T, RequestError> {
        let (object, extracted) = self.get(Some(device), id, extract)?;
        used.push(object.clone());
        Ok(extracted)
    }
}
