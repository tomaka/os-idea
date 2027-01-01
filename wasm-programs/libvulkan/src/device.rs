// Copyright 2027  Pierre Krieger

//! Devices, queues, and memory.

use crate::{
    bindings::vulkan,
    handles,
    instance::{self, Features, PhysicalDevice},
    transport::{self, request},
    util::{u64_from_usize, usize_from_u32, usize_from_u64},
};
use alloc::{boxed::Box, vec::Vec};
use ash::vk;
use core::ffi::{CStr, c_void};
use std::sync::Mutex;

/// Object designated by a `VkDevice`.
pub struct Device {
    /// Identifier of the device in the interface.
    pub id: u64,
    /// Physical device that the device was created from.
    pub physical_device: vk::PhysicalDevice,
    /// Queues of the device.
    queues: Vec<vk::Queue>,
}

/// Object designated by a `VkQueue`.
pub struct Queue {
    /// Identifier of the device in the interface.
    pub device: u64,
    pub family_index: u32,
    pub index: u32,
}

/// Object designated by a `VkDeviceMemory`.
pub struct Memory {
    /// Identifier of the memory in the interface.
    pub id: u64,
    /// Size of the memory in bytes.
    size: u64,
    /// `nonCoherentAtomSize` limit of the physical device.
    non_coherent_atom_size: u64,
    /// If the memory is mapped, copy of the content of the memory, which the program reads and
    /// writes. The content is exchanged with the interface when the program flushes or
    /// invalidates ranges of memory.
    mapping: Mutex<Option<Box<[MappingChunk]>>>,
}

/// Alignment of the pointers returned by `vkMapMemory` when the offset is 0, which is the
/// `minMemoryMapAlignment` limit.
pub(crate) const MAPPING_ALIGNMENT: usize = 64;

/// Part of the copy of a memory that is mapped. Only exists to give the copy the right alignment.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
struct MappingChunk([u8; MAPPING_ALIGNMENT]);

/// Returns the bytes of a copy of a mapped memory.
fn mapping_bytes(mapping: &[MappingChunk]) -> &[u8] {
    // SAFETY: the chunks are arrays of bytes without padding.
    unsafe {
        core::slice::from_raw_parts(
            mapping.as_ptr().cast::<u8>(),
            mapping.len() * MAPPING_ALIGNMENT,
        )
    }
}

/// Returns the bytes of a copy of a mapped memory.
fn mapping_bytes_mut(mapping: &mut [MappingChunk]) -> &mut [u8] {
    // SAFETY: the chunks are arrays of bytes without padding.
    unsafe {
        core::slice::from_raw_parts_mut(
            mapping.as_mut_ptr().cast::<u8>(),
            mapping.len() * MAPPING_ALIGNMENT,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateDevice(
    physical_device_handle: vk::PhysicalDevice,
    create_info: *const vk::DeviceCreateInfo,
    _: *const vk::AllocationCallbacks,
    device: *mut vk::Device,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device_handle) };
    // SAFETY: guaranteed by the caller.
    let create_info = unsafe { &*create_info };

    // SAFETY: guaranteed by the caller.
    let extensions = unsafe {
        core::slice::from_raw_parts(
            create_info.pp_enabled_extension_names,
            usize_from_u32(create_info.enabled_extension_count),
        )
    };
    for extension in extensions {
        // SAFETY: guaranteed by the caller.
        let extension = unsafe { CStr::from_ptr(*extension) };
        let Some((_, feature)) = instance::DEVICE_EXTENSIONS
            .iter()
            .find(|(name, _)| *name == extension)
        else {
            return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
        };
        let mut supported = physical_device.features;
        if let Some(feature) = feature
            && !instance::feature_fields()
                .iter()
                .any(|(name, field)| name == feature && *field(&mut supported) == vk::TRUE)
        {
            return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
        }
    }

    let mut enabled = Features::default();
    // SAFETY: guaranteed by the caller.
    if let Some(features) = unsafe { create_info.p_enabled_features.as_ref() } {
        enabled.core = *features;
    }
    // SAFETY: guaranteed by the caller.
    for structure in unsafe { instance::chain(create_info.p_next.cast_mut()) } {
        // SAFETY: guaranteed by the caller.
        let s_type = unsafe { (*structure).s_type };
        let v11 = &mut enabled.vulkan11;
        // SAFETY: the type of the structures is indicated by `s_type`.
        unsafe {
            match s_type {
                vk::StructureType::PHYSICAL_DEVICE_FEATURES_2 => {
                    enabled.core = (*structure.cast::<vk::PhysicalDeviceFeatures2>()).features;
                }
                vk::StructureType::PHYSICAL_DEVICE_16BIT_STORAGE_FEATURES => {
                    let features = &*structure.cast::<vk::PhysicalDevice16BitStorageFeatures>();
                    v11.storage_buffer16_bit_access = features.storage_buffer16_bit_access;
                    v11.uniform_and_storage_buffer16_bit_access =
                        features.uniform_and_storage_buffer16_bit_access;
                    v11.storage_push_constant16 = features.storage_push_constant16;
                    v11.storage_input_output16 = features.storage_input_output16;
                }
                vk::StructureType::PHYSICAL_DEVICE_MULTIVIEW_FEATURES => {
                    let features = &*structure.cast::<vk::PhysicalDeviceMultiviewFeatures>();
                    v11.multiview = features.multiview;
                    v11.multiview_geometry_shader = features.multiview_geometry_shader;
                    v11.multiview_tessellation_shader = features.multiview_tessellation_shader;
                }
                vk::StructureType::PHYSICAL_DEVICE_VARIABLE_POINTERS_FEATURES => {
                    let features = &*structure.cast::<vk::PhysicalDeviceVariablePointersFeatures>();
                    v11.variable_pointers_storage_buffer =
                        features.variable_pointers_storage_buffer;
                    v11.variable_pointers = features.variable_pointers;
                }
                vk::StructureType::PHYSICAL_DEVICE_SHADER_DRAW_PARAMETERS_FEATURES => {
                    v11.shader_draw_parameters =
                        (*structure.cast::<vk::PhysicalDeviceShaderDrawParametersFeatures>())
                            .shader_draw_parameters;
                }
                vk::StructureType::PHYSICAL_DEVICE_PROVOKING_VERTEX_FEATURES_EXT => {
                    enabled.provoking_vertex.provoking_vertex_last =
                        (*structure.cast::<vk::PhysicalDeviceProvokingVertexFeaturesEXT>())
                            .provoking_vertex_last;
                }
                // Protected memory and YCbCr conversions aren't supported, and dynamic rendering
                // is always enabled.
                _ => {}
            }
        }
    }
    let mut enabled_features = Vec::new();
    for (name, field) in instance::feature_fields() {
        if *field(&mut enabled) == vk::TRUE {
            enabled_features.push(*name);
        }
    }

    // SAFETY: guaranteed by the caller.
    let queue_create_infos = unsafe {
        core::slice::from_raw_parts(
            create_info.p_queue_create_infos,
            usize_from_u32(create_info.queue_create_info_count),
        )
    };
    let queues = queue_create_infos
        .iter()
        .map(|info| vulkan::DeviceQueueCreateInfo {
            queue_family_index: info.queue_family_index,
            // SAFETY: guaranteed by the caller.
            queue_priorities: Vec::from(unsafe {
                core::slice::from_raw_parts(
                    info.p_queue_priorities,
                    usize_from_u32(info.queue_count),
                )
            }),
        })
        .collect::<Vec<_>>();

    let result = request!(
        vulkan::CreateDeviceRequest {
            tag: (),
            physical_device: vulkan::PhysicalDevice(physical_device.index),
            queues,
            enabled_features,
        },
        CreateDeviceResponse::DeviceCreated,
        |response| response.device.0
    );
    let id = match result {
        Ok(id) => id,
        Err(err) => return err,
    };

    let queues = queue_create_infos
        .iter()
        .flat_map(|info| (0..info.queue_count).map(|index| (info.queue_family_index, index)))
        .map(|(family_index, index)| {
            handles::into_handle(Queue {
                device: id,
                family_index,
                index,
            })
        })
        .collect::<Vec<vk::Queue>>();

    // SAFETY: guaranteed by the caller.
    unsafe {
        *device = handles::into_handle(Device {
            id,
            physical_device: physical_device_handle,
            queues,
        });
    }
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroyDevice(
    device: vk::Device,
    _: *const vk::AllocationCallbacks,
) {
    // SAFETY: guaranteed by the caller.
    let Some(device) = (unsafe { handles::take::<Device, _>(device) }) else {
        return;
    };
    transport::destroy(device.id);
    for queue in device.queues {
        // SAFETY: the queues belong to the device.
        let _ = unsafe { handles::take::<Queue, _>(queue) };
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetDeviceQueue(
    device: vk::Device,
    family_index: u32,
    index: u32,
    queue: *mut vk::Queue,
) {
    // SAFETY: guaranteed by the caller.
    let device = unsafe { handles::get::<Device, _>(device) };
    let found = device.queues.iter().copied().find(|handle| {
        // SAFETY: the queues belong to the device.
        let candidate = unsafe { handles::get::<Queue, _>(*handle) };
        candidate.family_index == family_index && candidate.index == index
    });
    let Some(found) = found else {
        panic!("vkGetDeviceQueue: the queue doesn't exist")
    };
    // SAFETY: guaranteed by the caller.
    unsafe { *queue = found };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetDeviceQueue2(
    device: vk::Device,
    info: *const vk::DeviceQueueInfo2,
    queue: *mut vk::Queue,
) {
    // SAFETY: guaranteed by the caller.
    let info = unsafe { &*info };
    // Protected queues don't exist.
    if !info.flags.is_empty() {
        // SAFETY: guaranteed by the caller.
        unsafe { *queue = vk::Queue::null() };
        return;
    }
    // SAFETY: guaranteed by the caller.
    unsafe { vkGetDeviceQueue(device, info.queue_family_index, info.queue_index, queue) };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDeviceWaitIdle(device: vk::Device) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let device = unsafe { handles::get::<Device, _>(device) };
    for queue in &device.queues {
        // SAFETY: the queues belong to the device.
        let result = unsafe { crate::sync::vkQueueWaitIdle(*queue) };
        if result != vk::Result::SUCCESS {
            return result;
        }
    }
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkAllocateMemory(
    device: vk::Device,
    info: *const vk::MemoryAllocateInfo,
    _: *const vk::AllocationCallbacks,
    memory: *mut vk::DeviceMemory,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let device = unsafe { handles::get::<Device, _>(device) };
    // SAFETY: the physical device outlives the device.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(device.physical_device) };
    // SAFETY: guaranteed by the caller.
    let info = unsafe { &*info };
    // The structures that can be chained indicate that the memory is dedicated to an image or a
    // buffer, or are about device groups, and can be ignored.
    let result = request!(
        vulkan::AllocateMemoryRequest {
            tag: (),
            device: vulkan::Device(device.id),
            allocation_size: info.allocation_size,
            memory_type_index: info.memory_type_index,
        },
        AllocateMemoryResponse::MemoryAllocated,
        |response| response.memory.0
    );
    match result {
        Ok(id) => {
            // SAFETY: guaranteed by the caller.
            unsafe {
                *memory = handles::into_handle(Memory {
                    id,
                    size: info.allocation_size,
                    non_coherent_atom_size: physical_device
                        .properties
                        .limits
                        .non_coherent_atom_size
                        .max(1),
                    mapping: Mutex::new(None),
                });
            }
            vk::Result::SUCCESS
        }
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkFreeMemory(
    _: vk::Device,
    memory: vk::DeviceMemory,
    _: *const vk::AllocationCallbacks,
) {
    // SAFETY: guaranteed by the caller.
    if let Some(memory) = unsafe { handles::take::<Memory, _>(memory) } {
        transport::destroy(memory.id);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkMapMemory(
    _: vk::Device,
    memory: vk::DeviceMemory,
    offset: vk::DeviceSize,
    _: vk::DeviceSize,
    _: vk::MemoryMapFlags,
    data: *mut *mut c_void,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let memory = unsafe { handles::get::<Memory, _>(memory) };
    let Some(size) = usize_from_u64(memory.size) else {
        return vk::Result::ERROR_MEMORY_MAP_FAILED;
    };
    let mut mapping = memory.mapping.lock().unwrap_or_else(|err| err.into_inner());
    // The content is undefined until the program invalidates the memory.
    let mapping = mapping.get_or_insert_with(|| {
        alloc::vec![MappingChunk([0; MAPPING_ALIGNMENT]); size.div_ceil(MAPPING_ALIGNMENT)]
            .into_boxed_slice()
    });
    let Some(offset) = usize_from_u64(offset) else {
        unreachable!()
    };
    // SAFETY: guaranteed by the caller.
    unsafe {
        *data = mapping_bytes_mut(mapping)
            .as_mut_ptr()
            .wrapping_add(offset)
            .cast()
    };
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkUnmapMemory(_: vk::Device, memory: vk::DeviceMemory) {
    // SAFETY: guaranteed by the caller.
    let memory = unsafe { handles::get::<Memory, _>(memory) };
    *memory.mapping.lock().unwrap_or_else(|err| err.into_inner()) = None;
}

/// Converts a `VkMappedMemoryRange` to the range of bytes of the memory that the interface
/// accepts, by aligning its end on `nonCoherentAtomSize`.
fn aligned_range(memory: &Memory, range: &vk::MappedMemoryRange) -> core::ops::Range<usize> {
    let end = if range.size == vk::WHOLE_SIZE {
        memory.size
    } else {
        range
            .offset
            .saturating_add(range.size)
            .next_multiple_of(memory.non_coherent_atom_size)
            .min(memory.size)
    };
    let (Some(start), Some(end)) = (usize_from_u64(range.offset), usize_from_u64(end)) else {
        // The memory is mapped, and thus fits in the memory of the program.
        unreachable!()
    };
    start..end
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkFlushMappedMemoryRanges(
    _: vk::Device,
    count: u32,
    ranges: *const vk::MappedMemoryRange,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let ranges = unsafe { core::slice::from_raw_parts(ranges, usize_from_u32(count)) };
    // Each memory is locked once, even if it appears in multiple ranges.
    let mut memories = Vec::<&Memory>::with_capacity(ranges.len());
    let mut memory_indices = Vec::with_capacity(ranges.len());
    for range in ranges {
        // SAFETY: guaranteed by the caller.
        let memory = unsafe { handles::get::<Memory, _>(range.memory) };
        let index = match memories
            .iter()
            .position(|other| core::ptr::eq(*other, memory))
        {
            Some(index) => index,
            None => {
                memories.push(memory);
                memories.len() - 1
            }
        };
        memory_indices.push(index);
    }
    let mappings = memories
        .iter()
        .map(|memory| memory.mapping.lock().unwrap_or_else(|err| err.into_inner()))
        .collect::<Vec<_>>();
    let mut memory_ranges = Vec::with_capacity(ranges.len());
    for (range, index) in ranges.iter().zip(memory_indices) {
        let (Some(memory), Some(mapping)) = (memories.get(index), mappings.get(index)) else {
            unreachable!()
        };
        let Some(mapping) = &**mapping else {
            panic!("vkFlushMappedMemoryRanges: the memory isn't mapped")
        };
        let bytes = aligned_range(memory, range);
        memory_ranges.push(vulkan::FlushedMemoryRange {
            memory: vulkan::DeviceMemory(memory.id),
            offset: u64_from_usize(bytes.start),
            data: &mapping_bytes(mapping)[bytes],
        });
    }
    let result = request!(
        vulkan::FlushMemoryRequest {
            tag: (),
            memory_ranges,
        },
        FlushMemoryResponse::Success,
        |_response| ()
    );
    match result {
        Ok(()) => vk::Result::SUCCESS,
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkInvalidateMappedMemoryRanges(
    _: vk::Device,
    count: u32,
    ranges: *const vk::MappedMemoryRange,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let ranges = unsafe { core::slice::from_raw_parts(ranges, usize_from_u32(count)) };
    let requested = ranges
        .iter()
        .map(|range| {
            // SAFETY: guaranteed by the caller.
            let memory = unsafe { handles::get::<Memory, _>(range.memory) };
            (memory, aligned_range(memory, range))
        })
        .collect::<Vec<_>>();
    let result = request!(
        vulkan::InvalidateMemoryRequest {
            tag: (),
            memory_ranges: requested
                .iter()
                .map(|(memory, bytes)| vulkan::InvalidatedMemoryRange {
                    memory: vulkan::DeviceMemory(memory.id),
                    offset: u64_from_usize(bytes.start),
                    size: u64_from_usize(bytes.len()),
                })
                .collect::<Vec<_>>(),
        },
        InvalidateMemoryResponse::MemoryInvalidated,
        |response| {
            for ((memory, bytes), data) in requested.iter().zip(response.data) {
                let mut mapping = memory.mapping.lock().unwrap_or_else(|err| err.into_inner());
                let Some(mapping) = &mut *mapping else {
                    panic!("vkInvalidateMappedMemoryRanges: the memory isn't mapped")
                };
                let Some(out) = mapping_bytes_mut(mapping).get_mut(bytes.clone()) else {
                    unreachable!()
                };
                if out.len() == data.len() {
                    out.copy_from_slice(data);
                }
            }
        }
    );
    match result {
        Ok(()) => vk::Result::SUCCESS,
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetDeviceMemoryCommitment(
    _: vk::Device,
    _: vk::DeviceMemory,
    committed: *mut vk::DeviceSize,
) {
    // Lazily-allocated memory doesn't exist.
    // SAFETY: guaranteed by the caller.
    unsafe { *committed = 0 };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetDeviceGroupPeerMemoryFeatures(
    _: vk::Device,
    _: u32,
    _: u32,
    _: u32,
    features: *mut vk::PeerMemoryFeatureFlags,
) {
    // Device groups always contain a single physical device, in which case everything is
    // supported.
    // SAFETY: guaranteed by the caller.
    unsafe { *features = vk::PeerMemoryFeatureFlags::from_raw(0xf) };
}
