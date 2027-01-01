// Copyright 2027  Pierre Krieger

//! Shader modules, descriptors, pipeline layouts, and pipelines.

use crate::{
    bindings::vulkan,
    device::Device,
    handles, instance,
    instance::PhysicalDevice,
    resources::{self, Object, Resource, destroy_function, interface_format, store_object},
    transport::{self, request},
    util::{u64_from_enum, usize_from_u32},
};
use alloc::{vec, vec::Vec};
use ash::vk;
use core::ffi::{CStr, c_void};
use std::sync::Mutex;

/// Object designated by a `VkDescriptorSetLayout`.
pub struct DescriptorSetLayout {
    /// Identifier of the layout in the interface.
    pub id: u64,
    /// Bindings of the layout, ordered by binding number.
    bindings: Vec<LayoutBinding>,
}

/// Binding of a [`DescriptorSetLayout`].
#[derive(Clone, Copy)]
struct LayoutBinding {
    binding: u32,
    ty: vk::DescriptorType,
    count: u32,
}

/// Object designated by a `VkDescriptorPool`.
pub struct DescriptorPool {
    /// Identifier of the pool in the interface.
    id: u64,
    /// Descriptor sets allocated from the pool and not freed yet.
    sets: Mutex<Vec<vk::DescriptorSet>>,
}

/// Object designated by a `VkDescriptorSet`.
pub struct DescriptorSet {
    /// Identifier of the set in the interface.
    pub id: u64,
    /// Bindings of the layout of the set, ordered by binding number.
    bindings: Vec<LayoutBinding>,
    /// Descriptors written to the set, by binding, then by array element. Necessary because the
    /// interface has no equivalent of `VkCopyDescriptorSet`.
    contents: Mutex<hashbrown::HashMap<u32, Vec<Option<Descriptor>>, fnv::FnvBuildHasher>>,
}

/// Descriptor written in a [`DescriptorSet`], with the identifiers of the objects of the interface.
#[derive(Clone, Copy)]
enum Descriptor {
    Image {
        sampler: Option<u64>,
        image_view: Option<u64>,
        layout: vk::ImageLayout,
    },
    Buffer {
        buffer: u64,
        offset: u64,
        range: u64,
    },
    TexelBuffer(u64),
}

/// Object designated by a `VkDescriptorUpdateTemplate`.
pub struct DescriptorUpdateTemplate {
    entries: Vec<vk::DescriptorUpdateTemplateEntry>,
}

/// Object designated by a `VkPipelineCache`. Pipeline caches are always empty.
pub struct PipelineCache;

destroy_function!(vkDestroyShaderModule, vk::ShaderModule, Object);
destroy_function!(
    vkDestroyDescriptorSetLayout,
    vk::DescriptorSetLayout,
    DescriptorSetLayout
);
destroy_function!(vkDestroyPipelineLayout, vk::PipelineLayout, Object);
destroy_function!(vkDestroyPipeline, vk::Pipeline, Object);

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateShaderModule(
    device: vk::Device,
    info: *const vk::ShaderModuleCreateInfo,
    _: *const vk::AllocationCallbacks,
    module: *mut vk::ShaderModule,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (device, info) = unsafe { (handles::get::<Device, _>(device), &*info) };
    // SAFETY: guaranteed by the caller. The size is in bytes, and a multiple of 4.
    let code = unsafe { core::slice::from_raw_parts(info.p_code.cast::<u8>(), info.code_size) };
    // The interface expects the words in little endian, which is the byte order of Wasm.
    let result = request!(
        vulkan::CreateShaderModuleRequest {
            tag: (),
            device: vulkan::Device(device.id),
            code,
        },
        CreateShaderModuleResponse::ShaderModuleCreated,
        |response| response.shader_module.0
    );
    store_object!(result, module)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreatePipelineCache(
    _: vk::Device,
    _: *const vk::PipelineCacheCreateInfo,
    _: *const vk::AllocationCallbacks,
    cache: *mut vk::PipelineCache,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    unsafe { *cache = handles::into_handle(PipelineCache) };
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroyPipelineCache(
    _: vk::Device,
    cache: vk::PipelineCache,
    _: *const vk::AllocationCallbacks,
) {
    // SAFETY: guaranteed by the caller.
    let _ = unsafe { handles::take::<PipelineCache, _>(cache) };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPipelineCacheData(
    device: vk::Device,
    _: vk::PipelineCache,
    size: *mut usize,
    data: *mut c_void,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let device = unsafe { handles::get::<Device, _>(device) };
    // SAFETY: the physical device outlives the device.
    let properties =
        &unsafe { handles::get::<PhysicalDevice, _>(device.physical_device) }.properties;
    // The data only contains the header that the specification requires.
    let mut header = Vec::with_capacity(16 + vk::UUID_SIZE);
    header.extend_from_slice(&32u32.to_ne_bytes());
    header.extend_from_slice(&1u32.to_ne_bytes()); // VK_PIPELINE_CACHE_HEADER_VERSION_ONE
    header.extend_from_slice(&properties.vendor_id.to_ne_bytes());
    header.extend_from_slice(&properties.device_id.to_ne_bytes());
    header.extend_from_slice(&properties.pipeline_cache_uuid);
    if data.is_null() {
        // SAFETY: guaranteed by the caller.
        unsafe { *size = header.len() };
        return vk::Result::SUCCESS;
    }
    // SAFETY: guaranteed by the caller.
    if unsafe { *size } < header.len() {
        // SAFETY: guaranteed by the caller.
        unsafe { *size = 0 };
        return vk::Result::INCOMPLETE;
    }
    // SAFETY: guaranteed by the caller.
    unsafe {
        core::ptr::copy_nonoverlapping(header.as_ptr(), data.cast::<u8>(), header.len());
        *size = header.len();
    }
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkMergePipelineCaches(
    _: vk::Device,
    _: vk::PipelineCache,
    _: u32,
    _: *const vk::PipelineCache,
) -> vk::Result {
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateDescriptorSetLayout(
    device: vk::Device,
    info: *const vk::DescriptorSetLayoutCreateInfo,
    _: *const vk::AllocationCallbacks,
    layout: *mut vk::DescriptorSetLayout,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (device, info) = unsafe { (handles::get::<Device, _>(device), &*info) };
    // SAFETY: guaranteed by the caller.
    let bindings =
        unsafe { core::slice::from_raw_parts(info.p_bindings, usize_from_u32(info.binding_count)) };

    // `VkDescriptorSetLayoutBindingFlagsCreateInfo` is in Vulkan 1.2, and thus not supported.
    let mut interface_bindings = Vec::with_capacity(bindings.len());
    for binding in bindings {
        let immutable_samplers = if binding.p_immutable_samplers.is_null() {
            Vec::new()
        } else {
            // SAFETY: guaranteed by the caller.
            unsafe {
                core::slice::from_raw_parts(
                    binding.p_immutable_samplers,
                    usize_from_u32(binding.descriptor_count),
                )
            }
            .iter()
            // SAFETY: guaranteed by the caller.
            .map(|sampler| vulkan::Sampler(unsafe { handles::get::<Object, _>(*sampler) }.id))
            .collect::<Vec<_>>()
        };
        interface_bindings.push(vulkan::DescriptorSetLayoutBinding {
            binding: binding.binding,
            descriptor_type: vulkan::DescriptorType(u64_from_enum(
                binding.descriptor_type.as_raw(),
            )),
            descriptor_count: binding.descriptor_count,
            stage_flags: vulkan::ShaderStageFlags(u64::from(binding.stage_flags.as_raw())),
            immutable_samplers,
            binding_flags: vulkan::DescriptorBindingFlags(0),
        });
    }

    let result = request!(
        vulkan::CreateDescriptorSetLayoutRequest {
            tag: (),
            device: vulkan::Device(device.id),
            bindings: interface_bindings,
        },
        CreateDescriptorSetLayoutResponse::DescriptorSetLayoutCreated,
        |response| response.descriptor_set_layout.0
    );
    match result {
        Ok(id) => {
            let mut bindings = bindings
                .iter()
                .map(|binding| LayoutBinding {
                    binding: binding.binding,
                    ty: binding.descriptor_type,
                    count: binding.descriptor_count,
                })
                .collect::<Vec<_>>();
            bindings.sort_by_key(|binding| binding.binding);
            // SAFETY: guaranteed by the caller.
            unsafe { *layout = handles::into_handle(DescriptorSetLayout { id, bindings }) };
            vk::Result::SUCCESS
        }
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetDescriptorSetLayoutSupport(
    _: vk::Device,
    _: *const vk::DescriptorSetLayoutCreateInfo,
    support: *mut vk::DescriptorSetLayoutSupport,
) {
    // TODO: the interface can't tell in advance whether a layout can be created
    // SAFETY: guaranteed by the caller.
    unsafe { (*support).supported = vk::TRUE };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateDescriptorPool(
    device: vk::Device,
    info: *const vk::DescriptorPoolCreateInfo,
    _: *const vk::AllocationCallbacks,
    pool: *mut vk::DescriptorPool,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (device, info) = unsafe { (handles::get::<Device, _>(device), &*info) };
    // SAFETY: guaranteed by the caller.
    let sizes = unsafe {
        core::slice::from_raw_parts(info.p_pool_sizes, usize_from_u32(info.pool_size_count))
    };
    // All pools allow freeing individual descriptor sets, so
    // `VK_DESCRIPTOR_POOL_CREATE_FREE_DESCRIPTOR_SET_BIT` can be ignored.
    let result = request!(
        vulkan::CreateDescriptorPoolRequest {
            tag: (),
            device: vulkan::Device(device.id),
            max_sets: info.max_sets,
            pool_sizes: sizes
                .iter()
                .map(|size| vulkan::DescriptorPoolSize {
                    descriptor_type: vulkan::DescriptorType(u64_from_enum(size.ty.as_raw())),
                    descriptor_count: size.descriptor_count,
                })
                .collect::<Vec<_>>(),
            update_after_bind: info
                .flags
                .contains(vk::DescriptorPoolCreateFlags::UPDATE_AFTER_BIND),
        },
        CreateDescriptorPoolResponse::DescriptorPoolCreated,
        |response| response.descriptor_pool.0
    );
    match result {
        Ok(id) => {
            // SAFETY: guaranteed by the caller.
            unsafe {
                *pool = handles::into_handle(DescriptorPool {
                    id,
                    sets: Mutex::new(Vec::new()),
                });
            }
            vk::Result::SUCCESS
        }
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroyDescriptorPool(
    _: vk::Device,
    pool: vk::DescriptorPool,
    _: *const vk::AllocationCallbacks,
) {
    // SAFETY: guaranteed by the caller.
    let Some(pool) = (unsafe { handles::take::<DescriptorPool, _>(pool) }) else {
        return;
    };
    // Destroying the pool destroys its descriptor sets in the interface.
    transport::destroy(pool.id);
    for set in pool
        .sets
        .into_inner()
        .unwrap_or_else(|err| err.into_inner())
    {
        // SAFETY: the descriptor sets belong to the pool.
        drop(unsafe { handles::take::<DescriptorSet, _>(set) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkResetDescriptorPool(
    _: vk::Device,
    pool: vk::DescriptorPool,
    _: vk::DescriptorPoolResetFlags,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let pool = unsafe { handles::get::<DescriptorPool, _>(pool) };
    let sets = core::mem::take(&mut *pool.sets.lock().unwrap_or_else(|err| err.into_inner()));
    for set in sets {
        // SAFETY: the descriptor sets belong to the pool.
        if let Some(set) = unsafe { handles::take::<DescriptorSet, _>(set) } {
            transport::destroy(set.id);
        }
    }
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkAllocateDescriptorSets(
    _: vk::Device,
    info: *const vk::DescriptorSetAllocateInfo,
    sets: *mut vk::DescriptorSet,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let info = unsafe { &*info };
    // SAFETY: guaranteed by the caller.
    let pool = unsafe { handles::get::<DescriptorPool, _>(info.descriptor_pool) };
    // SAFETY: guaranteed by the caller.
    let layouts = unsafe {
        core::slice::from_raw_parts(
            info.p_set_layouts,
            usize_from_u32(info.descriptor_set_count),
        )
    }
    .iter()
    // SAFETY: guaranteed by the caller.
    .map(|layout| unsafe { handles::get::<DescriptorSetLayout, _>(*layout) })
    .collect::<Vec<_>>();

    let result = request!(
        vulkan::AllocateDescriptorSetsRequest {
            tag: (),
            descriptor_pool: vulkan::DescriptorPool(pool.id),
            descriptor_sets: layouts
                .iter()
                .map(|layout| vulkan::DescriptorSetAllocateInfo {
                    layout: vulkan::DescriptorSetLayout(layout.id),
                    variable_descriptor_count: 0,
                })
                .collect::<Vec<_>>(),
        },
        AllocateDescriptorSetsResponse::DescriptorSetsAllocated,
        |response| response
            .descriptor_sets
            .into_iter()
            .map(|set| set.0)
            .collect::<Vec<_>>()
    );
    let ids = match result {
        Ok(ids) => ids,
        Err(err) => return err,
    };

    let mut pool_sets = pool.sets.lock().unwrap_or_else(|err| err.into_inner());
    for (index, (id, layout)) in ids.into_iter().zip(&layouts).enumerate() {
        let handle = handles::into_handle(DescriptorSet {
            id,
            bindings: layout.bindings.clone(),
            contents: Mutex::new(hashbrown::HashMap::default()),
        });
        pool_sets.push(handle);
        // SAFETY: guaranteed by the caller.
        unsafe { *sets.add(index) = handle };
    }
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkFreeDescriptorSets(
    _: vk::Device,
    pool: vk::DescriptorPool,
    count: u32,
    sets: *const vk::DescriptorSet,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let pool = unsafe { handles::get::<DescriptorPool, _>(pool) };
    // SAFETY: guaranteed by the caller.
    let sets = unsafe { core::slice::from_raw_parts(sets, usize_from_u32(count)) };
    let mut pool_sets = pool.sets.lock().unwrap_or_else(|err| err.into_inner());
    for set in sets {
        pool_sets.retain(|other| other != set);
        // SAFETY: guaranteed by the caller.
        if let Some(set) = unsafe { handles::take::<DescriptorSet, _>(*set) } {
            transport::destroy(set.id);
        }
    }
    vk::Result::SUCCESS
}

/// Descriptors to write to consecutive array elements of a descriptor set, possibly crossing
/// bindings like `VkWriteDescriptorSet`.
struct Write<'a> {
    set: &'a DescriptorSet,
    binding: u32,
    array_element: u32,
    descriptors: Vec<Descriptor>,
}

/// Converts the `index`th descriptor of a `VkWriteDescriptorSet` or of the data of a
/// `VkDescriptorUpdateTemplate`.
///
/// # Safety
///
/// `image_info`, `buffer_info`, and `texel_buffer_view` must point to valid data for the type of
/// descriptor, as in a `VkWriteDescriptorSet`.
unsafe fn descriptor(
    ty: vk::DescriptorType,
    image_info: *const vk::DescriptorImageInfo,
    buffer_info: *const vk::DescriptorBufferInfo,
    texel_buffer_view: *const vk::BufferView,
) -> Descriptor {
    match ty {
        vk::DescriptorType::SAMPLER
        | vk::DescriptorType::COMBINED_IMAGE_SAMPLER
        | vk::DescriptorType::SAMPLED_IMAGE
        | vk::DescriptorType::STORAGE_IMAGE
        | vk::DescriptorType::INPUT_ATTACHMENT => {
            // SAFETY: guaranteed by the caller.
            let info = unsafe { &*image_info };
            // The handles that aren't relevant for the type of descriptor must be ignored, and
            // can be invalid.
            let uses_sampler = matches!(
                ty,
                vk::DescriptorType::SAMPLER | vk::DescriptorType::COMBINED_IMAGE_SAMPLER
            );
            Descriptor::Image {
                sampler: if uses_sampler {
                    // SAFETY: guaranteed by the caller.
                    unsafe { handles::get_or_null::<Object, _>(info.sampler) }
                        .map(|object| object.id)
                } else {
                    None
                },
                image_view: if ty != vk::DescriptorType::SAMPLER {
                    // SAFETY: guaranteed by the caller.
                    unsafe { handles::get_or_null::<Object, _>(info.image_view) }
                        .map(|object| object.id)
                } else {
                    None
                },
                layout: info.image_layout,
            }
        }
        vk::DescriptorType::UNIFORM_TEXEL_BUFFER | vk::DescriptorType::STORAGE_TEXEL_BUFFER => {
            // SAFETY: guaranteed by the caller.
            Descriptor::TexelBuffer(unsafe { handles::get::<Object, _>(*texel_buffer_view) }.id)
        }
        _ => {
            // SAFETY: guaranteed by the caller.
            let info = unsafe { &*buffer_info };
            Descriptor::Buffer {
                // SAFETY: guaranteed by the caller.
                buffer: unsafe { handles::get::<Resource, _>(info.buffer) }.id,
                offset: info.offset,
                range: info.range,
            }
        }
    }
}

/// Splits the writes into writes that each concern a single binding, records them in the
/// descriptor sets, and converts them to the interface.
fn interface_writes(writes: Vec<Write<'_>>) -> Vec<vulkan::WriteDescriptorSet> {
    let mut out = Vec::with_capacity(writes.len());
    for write in writes {
        let mut contents = write
            .set
            .contents
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let mut binding_index = write
            .set
            .bindings
            .iter()
            .position(|binding| binding.binding == write.binding);
        let mut array_element = write.array_element;
        let mut descriptors = write.descriptors.into_iter().peekable();
        while descriptors.peek().is_some() {
            let Some(binding) = binding_index.and_then(|index| write.set.bindings.get(index))
            else {
                panic!("vkUpdateDescriptorSets: writing beyond the last binding")
            };
            // The rest of the descriptors continue in the next binding.
            if array_element >= binding.count {
                binding_index = binding_index.map(|index| index + 1);
                array_element = 0;
                continue;
            }
            let num_descriptors = usize_from_u32(binding.count - array_element);
            let written = descriptors
                .by_ref()
                .take(num_descriptors)
                .collect::<Vec<_>>();

            let stored = contents
                .entry(binding.binding)
                .or_insert_with(|| vec![None; usize_from_u32(binding.count)]);
            for (slot, descriptor) in stored
                .iter_mut()
                .skip(usize_from_u32(array_element))
                .zip(&written)
            {
                *slot = Some(*descriptor);
            }

            let interface_descriptors = match binding.ty {
                vk::DescriptorType::SAMPLER
                | vk::DescriptorType::COMBINED_IMAGE_SAMPLER
                | vk::DescriptorType::SAMPLED_IMAGE
                | vk::DescriptorType::STORAGE_IMAGE
                | vk::DescriptorType::INPUT_ATTACHMENT => {
                    vulkan::WriteDescriptorSetDescriptors::ImageDescriptors(
                        vulkan::ImageDescriptors {
                            tag: (),
                            descriptors: written
                                .iter()
                                .map(|descriptor| match descriptor {
                                    Descriptor::Image {
                                        sampler,
                                        image_view,
                                        layout,
                                    } => vulkan::DescriptorImageInfo {
                                        sampler: sampler.map(vulkan::Sampler),
                                        image_view: image_view.map(vulkan::ImageView),
                                        image_layout: resources::interface_layout(*layout),
                                    },
                                    _ => unreachable!(),
                                })
                                .collect::<Vec<_>>(),
                        },
                    )
                }
                vk::DescriptorType::UNIFORM_TEXEL_BUFFER
                | vk::DescriptorType::STORAGE_TEXEL_BUFFER => {
                    vulkan::WriteDescriptorSetDescriptors::TexelBufferDescriptors(
                        vulkan::TexelBufferDescriptors {
                            tag: (),
                            descriptors: written
                                .iter()
                                .map(|descriptor| match descriptor {
                                    Descriptor::TexelBuffer(view) => vulkan::BufferView(*view),
                                    _ => unreachable!(),
                                })
                                .collect::<Vec<_>>(),
                        },
                    )
                }
                _ => vulkan::WriteDescriptorSetDescriptors::BufferDescriptors(
                    vulkan::BufferDescriptors {
                        tag: (),
                        descriptors: written
                            .iter()
                            .map(|descriptor| match descriptor {
                                Descriptor::Buffer {
                                    buffer,
                                    offset,
                                    range,
                                } => vulkan::DescriptorBufferInfo {
                                    buffer: vulkan::Buffer(*buffer),
                                    offset: *offset,
                                    range: *range,
                                },
                                _ => unreachable!(),
                            })
                            .collect::<Vec<_>>(),
                    },
                ),
            };
            out.push(vulkan::WriteDescriptorSet {
                dst_set: vulkan::DescriptorSet(write.set.id),
                dst_binding: binding.binding,
                dst_array_element: array_element,
                descriptors: interface_descriptors,
            });
            array_element += u32::try_from(written.len()).unwrap_or(u32::MAX);
        }
    }
    out
}

/// Sends the given writes to the interface.
fn send_writes(writes: Vec<Write<'_>>) {
    let descriptor_writes = interface_writes(writes);
    if descriptor_writes.is_empty() {
        return;
    }
    // The function can't fail. An error is only possible if the device is lost or if the program
    // doesn't follow the specification.
    // TODO: don't wait for the response
    let _ = request!(
        vulkan::UpdateDescriptorSetsRequest {
            tag: (),
            descriptor_writes,
        },
        UpdateDescriptorSetsResponse::Success,
        |_response| ()
    );
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkUpdateDescriptorSets(
    _: vk::Device,
    write_count: u32,
    writes: *const vk::WriteDescriptorSet,
    copy_count: u32,
    copies: *const vk::CopyDescriptorSet,
) {
    // SAFETY: guaranteed by the caller.
    let vk_writes = unsafe { slice(writes, write_count) };
    // SAFETY: guaranteed by the caller.
    let vk_copies = unsafe { slice(copies, copy_count) };

    let mut writes = Vec::with_capacity(vk_writes.len() + vk_copies.len());
    for write in vk_writes {
        let descriptors = (0..usize_from_u32(write.descriptor_count))
            .map(|index| {
                // SAFETY: guaranteed by the caller.
                unsafe {
                    descriptor(
                        write.descriptor_type,
                        write.p_image_info.wrapping_add(index),
                        write.p_buffer_info.wrapping_add(index),
                        write.p_texel_buffer_view.wrapping_add(index),
                    )
                }
            })
            .collect::<Vec<_>>();
        writes.push(Write {
            // SAFETY: guaranteed by the caller.
            set: unsafe { handles::get::<DescriptorSet, _>(write.dst_set) },
            binding: write.dst_binding,
            array_element: write.dst_array_element,
            descriptors,
        });
    }

    // The copies are done after the writes, so the content of the source sets must be read after
    // the writes are recorded.
    let mut pending = interface_writes(writes);
    for copy in vk_copies {
        // SAFETY: guaranteed by the caller.
        let src = unsafe { handles::get::<DescriptorSet, _>(copy.src_set) };
        let mut descriptors = Vec::with_capacity(usize_from_u32(copy.descriptor_count));
        {
            let contents = src.contents.lock().unwrap_or_else(|err| err.into_inner());
            let mut binding_index = src
                .bindings
                .iter()
                .position(|binding| binding.binding == copy.src_binding);
            let mut array_element = copy.src_array_element;
            while u32::try_from(descriptors.len()).unwrap_or(u32::MAX) < copy.descriptor_count {
                let Some(binding) = binding_index.and_then(|index| src.bindings.get(index)) else {
                    panic!("vkUpdateDescriptorSets: copying beyond the last binding")
                };
                if array_element >= binding.count {
                    binding_index = binding_index.map(|index| index + 1);
                    array_element = 0;
                    continue;
                }
                let Some(Some(descriptor)) = contents
                    .get(&binding.binding)
                    .and_then(|stored| stored.get(usize_from_u32(array_element)))
                else {
                    // TODO: copying descriptors that have never been written is allowed, and
                    // should be ignored rather than stop the program
                    panic!("vkUpdateDescriptorSets: copying a descriptor that was never written")
                };
                descriptors.push(*descriptor);
                array_element += 1;
            }
        }
        pending.extend(interface_writes(vec![Write {
            // SAFETY: guaranteed by the caller.
            set: unsafe { handles::get::<DescriptorSet, _>(copy.dst_set) },
            binding: copy.dst_binding,
            array_element: copy.dst_array_element,
            descriptors,
        }]));
    }

    if pending.is_empty() {
        return;
    }
    // The function can't fail. An error is only possible if the device is lost or if the program
    // doesn't follow the specification.
    // TODO: don't wait for the response
    let _ = request!(
        vulkan::UpdateDescriptorSetsRequest {
            tag: (),
            descriptor_writes: pending,
        },
        UpdateDescriptorSetsResponse::Success,
        |_response| ()
    );
}

/// Builds a slice from a pointer and a number of items. Accepts a null pointer if the number is
/// 0.
///
/// # Safety
///
/// If `count` isn't 0, `pointer` must point to `count` valid items.
pub unsafe fn slice<'a, T>(pointer: *const T, count: u32) -> &'a [T] {
    if count == 0 {
        &[]
    } else {
        // SAFETY: guaranteed by the caller.
        unsafe { core::slice::from_raw_parts(pointer, usize_from_u32(count)) }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateDescriptorUpdateTemplate(
    _: vk::Device,
    info: *const vk::DescriptorUpdateTemplateCreateInfo,
    _: *const vk::AllocationCallbacks,
    template: *mut vk::DescriptorUpdateTemplate,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let info = unsafe { &*info };
    if info.template_type != vk::DescriptorUpdateTemplateType::DESCRIPTOR_SET {
        // Push descriptors aren't supported.
        panic!("vkCreateDescriptorUpdateTemplate: push descriptors aren't supported")
    }
    // SAFETY: guaranteed by the caller.
    let entries = Vec::from(unsafe {
        slice(
            info.p_descriptor_update_entries,
            info.descriptor_update_entry_count,
        )
    });
    // SAFETY: guaranteed by the caller.
    unsafe { *template = handles::into_handle(DescriptorUpdateTemplate { entries }) };
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroyDescriptorUpdateTemplate(
    _: vk::Device,
    template: vk::DescriptorUpdateTemplate,
    _: *const vk::AllocationCallbacks,
) {
    // SAFETY: guaranteed by the caller.
    drop(unsafe { handles::take::<DescriptorUpdateTemplate, _>(template) });
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkUpdateDescriptorSetWithTemplate(
    _: vk::Device,
    set: vk::DescriptorSet,
    template: vk::DescriptorUpdateTemplate,
    data: *const c_void,
) {
    // SAFETY: guaranteed by the caller.
    let set = unsafe { handles::get::<DescriptorSet, _>(set) };
    // SAFETY: guaranteed by the caller.
    let template = unsafe { handles::get::<DescriptorUpdateTemplate, _>(template) };
    let data = data.cast::<u8>();
    let writes = template
        .entries
        .iter()
        .map(|entry| Write {
            set,
            binding: entry.dst_binding,
            array_element: entry.dst_array_element,
            descriptors: (0..entry.descriptor_count)
                .map(|index| {
                    let item = data
                        .wrapping_add(entry.offset)
                        .wrapping_add(usize_from_u32(index).wrapping_mul(entry.stride));
                    // SAFETY: guaranteed by the caller. The pointers that aren't relevant for the
                    // type of descriptor aren't read.
                    unsafe {
                        descriptor(entry.descriptor_type, item.cast(), item.cast(), item.cast())
                    }
                })
                .collect::<Vec<_>>(),
        })
        .collect::<Vec<_>>();
    send_writes(writes);
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreatePipelineLayout(
    device: vk::Device,
    info: *const vk::PipelineLayoutCreateInfo,
    _: *const vk::AllocationCallbacks,
    layout: *mut vk::PipelineLayout,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (device, info) = unsafe { (handles::get::<Device, _>(device), &*info) };
    let result = request!(
        vulkan::CreatePipelineLayoutRequest {
            tag: (),
            device: vulkan::Device(device.id),
            // SAFETY: guaranteed by the caller.
            set_layouts: unsafe { slice(info.p_set_layouts, info.set_layout_count) }
                .iter()
                .map(|layout| vulkan::DescriptorSetLayout(
                    // SAFETY: guaranteed by the caller.
                    unsafe { handles::get::<DescriptorSetLayout, _>(*layout) }.id
                ))
                .collect::<Vec<_>>(),
            // SAFETY: guaranteed by the caller.
            push_constant_ranges: unsafe {
                slice(info.p_push_constant_ranges, info.push_constant_range_count)
            }
            .iter()
            .map(|range| vulkan::PushConstantRange {
                stage_flags: vulkan::ShaderStageFlags(u64::from(range.stage_flags.as_raw())),
                offset: range.offset,
                size: range.size,
            })
            .collect::<Vec<_>>(),
        },
        CreatePipelineLayoutResponse::PipelineLayoutCreated,
        |response| response.pipeline_layout.0
    );
    store_object!(result, layout)
}

/// Converts a `VkPipelineShaderStageCreateInfo` to the interface.
///
/// # Safety
///
/// The structure must be valid.
unsafe fn shader_stage<'a>(
    stage: &'a vk::PipelineShaderStageCreateInfo<'a>,
) -> vulkan::PipelineShaderStage<'a> {
    // SAFETY: guaranteed by the caller.
    let name = unsafe { CStr::from_ptr(stage.p_name) };
    let Ok(name) = name.to_str() else {
        panic!("the name of the entry point of a shader isn't UTF-8")
    };
    let mut specialization_constants = Vec::new();
    // SAFETY: guaranteed by the caller.
    if let Some(info) = unsafe { stage.p_specialization_info.as_ref() } {
        // SAFETY: guaranteed by the caller.
        let data = unsafe { core::slice::from_raw_parts(info.p_data.cast::<u8>(), info.data_size) };
        // SAFETY: guaranteed by the caller.
        for entry in unsafe { slice(info.p_map_entries, info.map_entry_count) } {
            let start = usize_from_u32(entry.offset);
            let Some(value) = data.get(start..start.saturating_add(entry.size)) else {
                panic!("specialization constant out of range")
            };
            specialization_constants.push(vulkan::SpecializationConstant {
                constant_id: entry.constant_id,
                value,
            });
        }
    }
    vulkan::PipelineShaderStage {
        stage: vulkan::ShaderStageFlags(u64::from(stage.stage.as_raw())),
        // SAFETY: guaranteed by the caller.
        module: vulkan::ShaderModule(unsafe { handles::get::<Object, _>(stage.module) }.id),
        name,
        specialization_constants,
    }
}

/// Stores the outcomes of the creation of multiple pipelines, and returns the `VkResult` to
/// return.
///
/// # Safety
///
/// `pipelines` must be valid for writing `results.len()` items.
unsafe fn store_pipelines(
    results: Vec<Result<u64, vk::Result>>,
    pipelines: *mut vk::Pipeline,
) -> vk::Result {
    let mut outcome = vk::Result::SUCCESS;
    for (index, result) in results.into_iter().enumerate() {
        let handle = match result {
            Ok(id) => handles::into_handle(Object { id }),
            Err(err) => {
                outcome = err;
                vk::Pipeline::null()
            }
        };
        // SAFETY: guaranteed by the caller.
        unsafe { *pipelines.add(index) = handle };
    }
    outcome
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateComputePipelines(
    device: vk::Device,
    _: vk::PipelineCache,
    count: u32,
    infos: *const vk::ComputePipelineCreateInfo,
    _: *const vk::AllocationCallbacks,
    pipelines: *mut vk::Pipeline,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let device = unsafe { handles::get::<Device, _>(device) };
    // SAFETY: guaranteed by the caller.
    let infos = unsafe { slice(infos, count) };
    let results = infos
        .iter()
        .map(|info| {
            request!(
                vulkan::CreateComputePipelineRequest {
                    tag: (),
                    device: vulkan::Device(device.id),
                    // SAFETY: guaranteed by the caller.
                    stage: unsafe { shader_stage(&info.stage) },
                    // SAFETY: guaranteed by the caller.
                    layout: vulkan::PipelineLayout(
                        unsafe { handles::get::<Object, _>(info.layout) }.id
                    ),
                },
                CreateComputePipelineResponse::PipelineCreated,
                |response| response.pipeline.0
            )
        })
        .collect::<Vec<_>>();
    // SAFETY: guaranteed by the caller.
    unsafe { store_pipelines(results, pipelines) }
}

/// Converts a `VkStencilOpState` to the interface.
fn stencil_op_state(state: &vk::StencilOpState) -> vulkan::StencilOpState {
    vulkan::StencilOpState {
        fail_op: vulkan::StencilOp(u64_from_enum(state.fail_op.as_raw())),
        pass_op: vulkan::StencilOp(u64_from_enum(state.pass_op.as_raw())),
        depth_fail_op: vulkan::StencilOp(u64_from_enum(state.depth_fail_op.as_raw())),
        compare_op: vulkan::CompareOp(u64_from_enum(state.compare_op.as_raw())),
        compare_mask: state.compare_mask,
        write_mask: state.write_mask,
        reference: state.reference,
    }
}

/// Converts a `VkViewport` to the interface.
pub fn viewport(viewport: &vk::Viewport) -> vulkan::Viewport {
    vulkan::Viewport {
        x: viewport.x,
        y: viewport.y,
        width: viewport.width,
        height: viewport.height,
        min_depth: viewport.min_depth,
        max_depth: viewport.max_depth,
    }
}

/// Converts a `VkRect2D` to the interface.
pub fn rect2d(rect: &vk::Rect2D) -> vulkan::Rect2d {
    vulkan::Rect2d {
        x: i64::from(rect.offset.x),
        y: i64::from(rect.offset.y),
        width: rect.extent.width,
        height: rect.extent.height,
    }
}

/// Converts a `VkGraphicsPipelineCreateInfo` to the interface, and creates the pipeline.
///
/// # Safety
///
/// The structure must be valid.
unsafe fn create_graphics_pipeline(
    device: &Device,
    info: &vk::GraphicsPipelineCreateInfo,
) -> Result<u64, vk::Result> {
    if info.render_pass != vk::RenderPass::null() {
        // TODO: support render passes
        panic!("render passes aren't supported")
    }

    let mut rendering_info = vulkan::PipelineRenderingInfo {
        view_mask: 0,
        color_attachment_formats: Vec::new(),
        depth_attachment_format: None,
        stencil_attachment_format: None,
    };
    // SAFETY: guaranteed by the caller.
    for structure in unsafe { instance::chain(info.p_next.cast_mut()) } {
        // SAFETY: guaranteed by the caller.
        if unsafe { (*structure).s_type } == vk::StructureType::PIPELINE_RENDERING_CREATE_INFO {
            // SAFETY: the type of the structure is indicated by `s_type`.
            let rendering = unsafe { &*structure.cast::<vk::PipelineRenderingCreateInfo>() };
            rendering_info = vulkan::PipelineRenderingInfo {
                view_mask: rendering.view_mask,
                // SAFETY: guaranteed by the caller.
                color_attachment_formats: unsafe {
                    slice(
                        rendering.p_color_attachment_formats,
                        rendering.color_attachment_count,
                    )
                }
                .iter()
                .map(|format| interface_format(*format))
                .collect::<Vec<_>>(),
                depth_attachment_format: interface_format(rendering.depth_attachment_format),
                stencil_attachment_format: interface_format(rendering.stencil_attachment_format),
            };
        }
    }

    // SAFETY: guaranteed by the caller.
    let stages = unsafe { slice(info.p_stages, info.stage_count) }
        .iter()
        // SAFETY: guaranteed by the caller.
        .map(|stage| unsafe { shader_stage(stage) })
        .collect::<Vec<_>>();

    // SAFETY: guaranteed by the caller.
    let dynamic_states = unsafe { info.p_dynamic_state.as_ref() }
        .map(|state| {
            // SAFETY: guaranteed by the caller.
            unsafe { slice(state.p_dynamic_states, state.dynamic_state_count) }
        })
        .unwrap_or_default();
    if let Some(state) = dynamic_states
        .iter()
        .find(|state| !(0..=8).contains(&state.as_raw()))
    {
        panic!("unsupported dynamic state: {}", state.as_raw())
    }

    // SAFETY: guaranteed by the caller.
    let vertex_input = unsafe { info.p_vertex_input_state.as_ref() };
    // SAFETY: guaranteed by the caller.
    let input_assembly = unsafe { info.p_input_assembly_state.as_ref() };
    // SAFETY: guaranteed by the caller.
    let viewport_state = unsafe { info.p_viewport_state.as_ref() };
    // SAFETY: guaranteed by the caller.
    let rasterization = unsafe { &*info.p_rasterization_state };
    // The other states are null if the rasterization is disabled.
    // SAFETY: guaranteed by the caller.
    let multisample = unsafe { info.p_multisample_state.as_ref() }
        .filter(|_| rasterization.rasterizer_discard_enable == vk::FALSE);
    // SAFETY: guaranteed by the caller.
    let depth_stencil = unsafe { info.p_depth_stencil_state.as_ref() }
        .filter(|_| rasterization.rasterizer_discard_enable == vk::FALSE);
    // SAFETY: guaranteed by the caller.
    let color_blend = unsafe { info.p_color_blend_state.as_ref() }
        .filter(|_| rasterization.rasterizer_discard_enable == vk::FALSE);

    let mut provoking_vertex_last = false;
    // SAFETY: guaranteed by the caller.
    for structure in unsafe { instance::chain(rasterization.p_next.cast_mut()) } {
        // SAFETY: guaranteed by the caller.
        if unsafe { (*structure).s_type }
            == vk::StructureType::PIPELINE_RASTERIZATION_PROVOKING_VERTEX_STATE_CREATE_INFO_EXT
        {
            // SAFETY: the type of the structure is indicated by `s_type`.
            let state = unsafe {
                &*structure.cast::<vk::PipelineRasterizationProvokingVertexStateCreateInfoEXT>()
            };
            provoking_vertex_last =
                state.provoking_vertex_mode == vk::ProvokingVertexModeEXT::LAST_VERTEX;
        }
    }

    // If the viewports or scissors are dynamic, only their number matters.
    let viewports = match viewport_state {
        Some(state) if !state.p_viewports.is_null() => {
            // SAFETY: guaranteed by the caller.
            unsafe { slice(state.p_viewports, state.viewport_count) }
                .iter()
                .map(viewport)
                .collect::<Vec<_>>()
        }
        _ => vec![
            viewport(&vk::Viewport::default());
            usize_from_u32(viewport_state.map_or(1, |state| state.viewport_count.max(1)))
        ],
    };
    let scissors = match viewport_state {
        Some(state) if !state.p_scissors.is_null() => {
            // SAFETY: guaranteed by the caller.
            unsafe { slice(state.p_scissors, state.scissor_count) }
                .iter()
                .map(rect2d)
                .collect::<Vec<_>>()
        }
        _ => vec![
            rect2d(&vk::Rect2D::default());
            usize_from_u32(viewport_state.map_or(1, |state| state.scissor_count.max(1)))
        ],
    };

    let samples = multisample.map_or(vk::SampleCountFlags::TYPE_1, |state| {
        state.rasterization_samples
    });
    let sample_mask = match multisample {
        // SAFETY: guaranteed by the caller.
        Some(state) if !state.p_sample_mask.is_null() => Vec::from(unsafe {
            core::slice::from_raw_parts(
                state.p_sample_mask,
                usize_from_u32(samples.as_raw().div_ceil(32)),
            )
        }),
        _ => Vec::new(),
    };

    let color_blend_attachments = match color_blend {
        Some(state) if !state.p_attachments.is_null() => {
            // SAFETY: guaranteed by the caller.
            unsafe { slice(state.p_attachments, state.attachment_count) }
                .iter()
                .map(|attachment| vulkan::PipelineColorBlendAttachmentState {
                    blend: (attachment.blend_enable == vk::TRUE).then(|| vulkan::ColorBlend {
                        src_color_blend_factor: vulkan::BlendFactor(u64_from_enum(
                            attachment.src_color_blend_factor.as_raw(),
                        )),
                        dst_color_blend_factor: vulkan::BlendFactor(u64_from_enum(
                            attachment.dst_color_blend_factor.as_raw(),
                        )),
                        color_blend_op: vulkan::BlendOp(u64_from_enum(
                            attachment.color_blend_op.as_raw(),
                        )),
                        src_alpha_blend_factor: vulkan::BlendFactor(u64_from_enum(
                            attachment.src_alpha_blend_factor.as_raw(),
                        )),
                        dst_alpha_blend_factor: vulkan::BlendFactor(u64_from_enum(
                            attachment.dst_alpha_blend_factor.as_raw(),
                        )),
                        alpha_blend_op: vulkan::BlendOp(u64_from_enum(
                            attachment.alpha_blend_op.as_raw(),
                        )),
                    }),
                    color_write_mask: u64::from(attachment.color_write_mask.as_raw()),
                })
                .collect::<Vec<_>>()
        }
        // The interface requires one item per color attachment.
        _ => rendering_info
            .color_attachment_formats
            .iter()
            .map(|_| vulkan::PipelineColorBlendAttachmentState {
                blend: None,
                color_write_mask: 0xf,
            })
            .collect::<Vec<_>>(),
    };

    let disabled_stencil = vk::StencilOpState::default();
    let request = vulkan::CreateGraphicsPipelineRequest {
        tag: (),
        device: vulkan::Device(device.id),
        stages,
        vertex_bindings: vertex_input
            .map(|state| {
                // SAFETY: guaranteed by the caller.
                unsafe {
                    slice(
                        state.p_vertex_binding_descriptions,
                        state.vertex_binding_description_count,
                    )
                }
                .iter()
                .map(|binding| vulkan::VertexInputBinding {
                    binding: binding.binding,
                    stride: binding.stride,
                    input_rate: vulkan::VertexInputRate(u64_from_enum(binding.input_rate.as_raw())),
                })
                .collect::<Vec<_>>()
            })
            .unwrap_or_default(),
        vertex_attributes: vertex_input
            .map(|state| {
                // SAFETY: guaranteed by the caller.
                unsafe {
                    slice(
                        state.p_vertex_attribute_descriptions,
                        state.vertex_attribute_description_count,
                    )
                }
                .iter()
                .map(|attribute| vulkan::VertexInputAttribute {
                    location: attribute.location,
                    binding: attribute.binding,
                    format: interface_format(attribute.format).unwrap_or(vulkan::Format(1)),
                    offset: attribute.offset,
                })
                .collect::<Vec<_>>()
            })
            .unwrap_or_default(),
        topology: vulkan::PrimitiveTopology(u64_from_enum(
            input_assembly.map_or(0, |state| state.topology.as_raw()),
        )),
        primitive_restart_enable: input_assembly
            .is_some_and(|state| state.primitive_restart_enable == vk::TRUE),
        // SAFETY: guaranteed by the caller.
        patch_control_points: unsafe { info.p_tessellation_state.as_ref() }
            .map_or(0, |state| state.patch_control_points),
        viewports,
        scissors,
        rasterization_state: vulkan::PipelineRasterizationState {
            depth_clamp_enable: rasterization.depth_clamp_enable == vk::TRUE,
            rasterizer_discard_enable: rasterization.rasterizer_discard_enable == vk::TRUE,
            polygon_mode: vulkan::PolygonMode(u64_from_enum(rasterization.polygon_mode.as_raw())),
            cull_mode: vulkan::CullModeFlags(u64::from(rasterization.cull_mode.as_raw())),
            front_face: vulkan::FrontFace(u64_from_enum(rasterization.front_face.as_raw())),
            depth_bias: (rasterization.depth_bias_enable == vk::TRUE).then_some(
                vulkan::DepthBias {
                    constant_factor: rasterization.depth_bias_constant_factor,
                    clamp: rasterization.depth_bias_clamp,
                    slope_factor: rasterization.depth_bias_slope_factor,
                },
            ),
            line_width: rasterization.line_width,
            provoking_vertex_last,
        },
        multisample_state: vulkan::PipelineMultisampleState {
            rasterization_samples: vulkan::SampleCount(u64::from(samples.as_raw())),
            min_sample_shading: multisample
                .filter(|state| state.sample_shading_enable == vk::TRUE)
                .map(|state| state.min_sample_shading),
            sample_mask,
            alpha_to_coverage_enable: multisample
                .is_some_and(|state| state.alpha_to_coverage_enable == vk::TRUE),
            alpha_to_one_enable: multisample
                .is_some_and(|state| state.alpha_to_one_enable == vk::TRUE),
        },
        depth_stencil_state: vulkan::PipelineDepthStencilState {
            depth_test_enable: depth_stencil
                .is_some_and(|state| state.depth_test_enable == vk::TRUE),
            depth_write_enable: depth_stencil
                .is_some_and(|state| state.depth_write_enable == vk::TRUE),
            depth_compare_op: vulkan::CompareOp(u64_from_enum(
                depth_stencil.map_or(0, |state| state.depth_compare_op.as_raw()),
            )),
            depth_bounds: depth_stencil
                .filter(|state| state.depth_bounds_test_enable == vk::TRUE)
                .map(|state| vulkan::DepthBounds {
                    min: state.min_depth_bounds,
                    max: state.max_depth_bounds,
                }),
            stencil_test_enable: depth_stencil
                .is_some_and(|state| state.stencil_test_enable == vk::TRUE),
            front: stencil_op_state(depth_stencil.map_or(&disabled_stencil, |state| &state.front)),
            back: stencil_op_state(depth_stencil.map_or(&disabled_stencil, |state| &state.back)),
        },
        color_blend_state: vulkan::PipelineColorBlendState {
            logic_op: color_blend
                .filter(|state| state.logic_op_enable == vk::TRUE)
                .map(|state| vulkan::LogicOp(u64_from_enum(state.logic_op.as_raw()))),
            attachments: color_blend_attachments,
            blend_constants: {
                let [r, g, b, a] = color_blend.map_or([0.0; 4], |state| state.blend_constants);
                vulkan::BlendConstants { r, g, b, a }
            },
        },
        dynamic_states: dynamic_states
            .iter()
            .map(|state| vulkan::DynamicState(u64_from_enum(state.as_raw())))
            .collect::<Vec<_>>(),
        // SAFETY: guaranteed by the caller.
        layout: vulkan::PipelineLayout(unsafe { handles::get::<Object, _>(info.layout) }.id),
        rendering_info,
    };
    request!(
        request,
        CreateGraphicsPipelineResponse::PipelineCreated,
        |response| response.pipeline.0
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateGraphicsPipelines(
    device: vk::Device,
    _: vk::PipelineCache,
    count: u32,
    infos: *const vk::GraphicsPipelineCreateInfo,
    _: *const vk::AllocationCallbacks,
    pipelines: *mut vk::Pipeline,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let device = unsafe { handles::get::<Device, _>(device) };
    // SAFETY: guaranteed by the caller.
    let results = unsafe { slice(infos, count) }
        .iter()
        // SAFETY: guaranteed by the caller.
        .map(|info| unsafe { create_graphics_pipeline(device, info) })
        .collect::<Vec<_>>();
    // SAFETY: guaranteed by the caller.
    unsafe { store_pipelines(results, pipelines) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateRenderPass(
    _: vk::Device,
    _: *const vk::RenderPassCreateInfo,
    _: *const vk::AllocationCallbacks,
    _: *mut vk::RenderPass,
) -> vk::Result {
    // TODO: support render passes by converting them to dynamic rendering
    panic!("render passes aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroyRenderPass(
    _: vk::Device,
    render_pass: vk::RenderPass,
    _: *const vk::AllocationCallbacks,
) {
    // Only null handles can exist, as creating a render pass isn't supported.
    assert_eq!(render_pass, vk::RenderPass::null());
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetRenderAreaGranularity(
    _: vk::Device,
    _: vk::RenderPass,
    _: *mut vk::Extent2D,
) {
    panic!("render passes aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateFramebuffer(
    _: vk::Device,
    _: *const vk::FramebufferCreateInfo,
    _: *const vk::AllocationCallbacks,
    _: *mut vk::Framebuffer,
) -> vk::Result {
    // TODO: support render passes by converting them to dynamic rendering
    panic!("framebuffers aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroyFramebuffer(
    _: vk::Device,
    framebuffer: vk::Framebuffer,
    _: *const vk::AllocationCallbacks,
) {
    // Only null handles can exist, as creating a framebuffer isn't supported.
    assert_eq!(framebuffer, vk::Framebuffer::null());
}
