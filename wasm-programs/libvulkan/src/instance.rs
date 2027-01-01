// Copyright 2027  Pierre Krieger

//! Instances and physical devices.

use crate::{
    bindings::vulkan,
    handles,
    transport::request,
    util::{u32_saturating, usize_from_u32},
};
use alloc::vec::Vec;
use ash::vk;
use core::ffi::{CStr, c_char};
use std::sync::Mutex;

/// Object designated by a `VkInstance`.
pub struct Instance {
    /// Physical devices of the instance, in the order of the interface, which is the order of
    /// preference.
    physical_devices: Vec<vk::PhysicalDevice>,
}

/// Returns the physical devices of an instance, in the order of preference.
///
/// # Safety
///
/// The instance must be valid, and must not be destroyed during the lifetime `'a`.
pub unsafe fn physical_devices<'a>(
    instance: vk::Instance,
) -> impl Iterator<Item = &'a PhysicalDevice> {
    // SAFETY: guaranteed by the caller.
    let instance = unsafe { handles::get::<Instance, _>(instance) };
    instance
        .physical_devices
        .iter()
        // SAFETY: the physical devices belong to the instance.
        .map(|physical_device| unsafe { handles::get::<PhysicalDevice, _>(*physical_device) })
}

/// Object designated by a `VkPhysicalDevice`.
pub struct PhysicalDevice {
    /// Index of the physical device in the list of the interface.
    pub index: u32,
    pub properties: vk::PhysicalDeviceProperties,
    /// Features that the physical device supports.
    pub features: Features,
    pub queue_families: Vec<vk::QueueFamilyProperties>,
    pub memory_properties: vk::PhysicalDeviceMemoryProperties,
    /// Properties of the formats that have already been asked for, by value of `VkFormat`.
    format_properties: Mutex<hashbrown::HashMap<i32, vk::FormatProperties, fnv::FnvBuildHasher>>,
    /// Displays connected to the physical device, which never change.
    pub displays: Vec<crate::wsi::Display>,
}

/// Optional features of a physical device or of a device.
#[derive(Default, Clone, Copy)]
pub struct Features {
    pub core: vk::PhysicalDeviceFeatures,
    pub vulkan11: vk::PhysicalDeviceVulkan11Features<'static>,
    pub provoking_vertex: vk::PhysicalDeviceProvokingVertexFeaturesEXT<'static>,
}

// SAFETY: the `p_next` fields of the structures are always null.
unsafe impl Send for Features {}
// SAFETY: the `p_next` fields of the structures are always null.
unsafe impl Sync for Features {}

/// Returns all the features that the interface knows and that exist in Vulkan 1.1 or in the
/// supported extensions, as their name in the interface and a function that accesses them.
///
/// `robustBufferAccess` is missing, as it is always enabled.
#[allow(clippy::type_complexity)]
pub fn feature_fields() -> &'static [(&'static str, fn(&mut Features) -> &mut vk::Bool32)] {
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
        ("provokingVertexLast", |features| {
            &mut features.provoking_vertex.provoking_vertex_last
        }),
    ]
}

/// Version of Vulkan that the library implements.
const API_VERSION: u32 = vk::API_VERSION_1_1;

/// Device extensions that the library implements, and, for the ones that depend on the GPU, the
/// name of the feature that they require.
pub const DEVICE_EXTENSIONS: &[(&CStr, Option<&str>)] = &[
    (ash::khr::dynamic_rendering::NAME, None),
    (ash::khr::image_format_list::NAME, None),
    (ash::khr::swapchain::NAME, None),
    (
        ash::ext::provoking_vertex::NAME,
        Some("provokingVertexLast"),
    ),
];

/// Instance extensions that the library implements.
pub const INSTANCE_EXTENSIONS: &[&CStr] = &[
    ash::khr::display::NAME,
    ash::khr::get_surface_capabilities2::NAME,
    ash::khr::surface::NAME,
];

/// Writes a list of items to the output of a Vulkan function that enumerates something.
///
/// # Safety
///
/// `count` must be valid for reads and writes, and, if `out` isn't null, `out` must be valid for
/// writing `*count` items.
pub unsafe fn enumerate<T: Copy>(items: &[T], count: *mut u32, out: *mut T) -> vk::Result {
    let num_items = u32_saturating(crate::util::u64_from_usize(items.len()));
    if out.is_null() {
        // SAFETY: guaranteed by the caller.
        unsafe { *count = num_items };
        return vk::Result::SUCCESS;
    }
    // SAFETY: guaranteed by the caller.
    let capacity = unsafe { *count };
    let written = capacity.min(num_items);
    for (index, item) in items.iter().take(usize_from_u32(written)).enumerate() {
        // SAFETY: guaranteed by the caller.
        unsafe { out.add(index).write(*item) };
    }
    // SAFETY: guaranteed by the caller.
    unsafe { *count = written };
    if written < num_items {
        vk::Result::INCOMPLETE
    } else {
        vk::Result::SUCCESS
    }
}

/// Iterates over the structures of a `pNext` chain.
///
/// # Safety
///
/// `next` must be null or point to a valid chain of structures, which must not be accessed
/// elsewhere during the iteration.
pub unsafe fn chain(
    mut next: *mut core::ffi::c_void,
) -> impl Iterator<Item = *mut vk::BaseOutStructure<'static>> {
    core::iter::from_fn(move || {
        let current = next.cast::<vk::BaseOutStructure<'static>>();
        if current.is_null() {
            return None;
        }
        // SAFETY: guaranteed by the caller.
        next = unsafe { (*current).p_next }.cast();
        Some(current)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkEnumerateInstanceVersion(api_version: *mut u32) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    unsafe { *api_version = API_VERSION };
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkEnumerateInstanceExtensionProperties(
    layer_name: *const c_char,
    count: *mut u32,
    properties: *mut vk::ExtensionProperties,
) -> vk::Result {
    if !layer_name.is_null() {
        return vk::Result::ERROR_LAYER_NOT_PRESENT;
    }
    let extensions = INSTANCE_EXTENSIONS
        .iter()
        .map(|name| {
            vk::ExtensionProperties::default()
                .extension_name(name)
                .unwrap_or_else(|_| unreachable!())
                .spec_version(1)
        })
        .collect::<Vec<_>>();
    // SAFETY: guaranteed by the caller.
    unsafe { enumerate(&extensions, count, properties) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkEnumerateInstanceLayerProperties(
    count: *mut u32,
    properties: *mut vk::LayerProperties,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    unsafe { enumerate(&[], count, properties) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateInstance(
    create_info: *const vk::InstanceCreateInfo,
    _: *const vk::AllocationCallbacks,
    instance: *mut vk::Instance,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let create_info = unsafe { &*create_info };
    if create_info.enabled_layer_count != 0 {
        return vk::Result::ERROR_LAYER_NOT_PRESENT;
    }
    // SAFETY: guaranteed by the caller.
    let extensions = unsafe {
        crate::pipelines::slice(
            create_info.pp_enabled_extension_names,
            create_info.enabled_extension_count,
        )
    };
    for extension in extensions {
        // SAFETY: guaranteed by the caller.
        let extension = unsafe { CStr::from_ptr(*extension) };
        if !INSTANCE_EXTENSIONS.contains(&extension) {
            return vk::Result::ERROR_EXTENSION_NOT_PRESENT;
        }
    }
    let result = request!(
        vulkan::EnumeratePhysicalDevicesRequest { tag: () },
        EnumeratePhysicalDevicesResponse::PhysicalDevices,
        |response| (0..)
            .zip(response.physical_devices)
            .map(|(index, properties)| handles::into_handle(physical_device(index, properties)))
            .collect::<Vec<vk::PhysicalDevice>>()
    );
    let physical_devices = match result {
        Ok(physical_devices) => physical_devices,
        Err(_) => return vk::Result::ERROR_INITIALIZATION_FAILED,
    };
    // SAFETY: guaranteed by the caller.
    unsafe { *instance = handles::into_handle(Instance { physical_devices }) };
    vk::Result::SUCCESS
}

/// Builds a [`PhysicalDevice`] from what the interface indicates.
fn physical_device(index: u32, properties: vulkan::PhysicalDeviceProperties) -> PhysicalDevice {
    let mut features = Features::default();
    for name in &properties.features {
        if let Some((_, field)) = feature_fields()
            .iter()
            .find(|(field_name, _)| field_name == name)
        {
            *field(&mut features) = vk::TRUE;
        }
    }
    features.core.robust_buffer_access = vk::TRUE;

    let mut device_name = [0; vk::MAX_PHYSICAL_DEVICE_NAME_SIZE];
    for (out, byte) in device_name
        .iter_mut()
        .zip(properties.device_name.bytes().filter(|byte| *byte != 0))
        .take(vk::MAX_PHYSICAL_DEVICE_NAME_SIZE - 1)
    {
        *out = c_char::from_ne_bytes([byte]);
    }

    // The cache of pipelines is always empty, but its identifier must change when the driver
    // changes.
    let mut pipeline_cache_uuid = [0; vk::UUID_SIZE];
    pipeline_cache_uuid[..4].copy_from_slice(&properties.vendor_id.to_le_bytes());
    pipeline_cache_uuid[4..8].copy_from_slice(&properties.device_id.to_le_bytes());
    pipeline_cache_uuid[8..12].copy_from_slice(&properties.driver_version.to_le_bytes());

    let l = properties.limits;
    let limits = vk::PhysicalDeviceLimits {
        // Sparse resources and input attachments aren't supported.
        sparse_address_space_size: 0,
        max_per_stage_descriptor_input_attachments: 0,
        max_descriptor_set_input_attachments: 0,
        min_memory_map_alignment: crate::device::MAPPING_ALIGNMENT,
        max_image_dimension1_d: l.max_image_dimension1d,
        max_image_dimension2_d: l.max_image_dimension2d,
        max_image_dimension3_d: l.max_image_dimension3d,
        max_image_dimension_cube: l.max_image_dimension_cube,
        max_image_array_layers: l.max_image_array_layers,
        max_texel_buffer_elements: l.max_texel_buffer_elements,
        max_uniform_buffer_range: l.max_uniform_buffer_range,
        max_storage_buffer_range: l.max_storage_buffer_range,
        max_push_constants_size: l.max_push_constants_size,
        max_memory_allocation_count: l.max_memory_allocation_count,
        max_sampler_allocation_count: l.max_sampler_allocation_count,
        buffer_image_granularity: l.buffer_image_granularity,
        max_bound_descriptor_sets: l.max_bound_descriptor_sets,
        max_per_stage_descriptor_samplers: l.max_per_stage_descriptor_samplers,
        max_per_stage_descriptor_uniform_buffers: l.max_per_stage_descriptor_uniform_buffers,
        max_per_stage_descriptor_storage_buffers: l.max_per_stage_descriptor_storage_buffers,
        max_per_stage_descriptor_sampled_images: l.max_per_stage_descriptor_sampled_images,
        max_per_stage_descriptor_storage_images: l.max_per_stage_descriptor_storage_images,
        max_per_stage_resources: l.max_per_stage_resources,
        max_descriptor_set_samplers: l.max_descriptor_set_samplers,
        max_descriptor_set_uniform_buffers: l.max_descriptor_set_uniform_buffers,
        max_descriptor_set_uniform_buffers_dynamic: l.max_descriptor_set_uniform_buffers_dynamic,
        max_descriptor_set_storage_buffers: l.max_descriptor_set_storage_buffers,
        max_descriptor_set_storage_buffers_dynamic: l.max_descriptor_set_storage_buffers_dynamic,
        max_descriptor_set_sampled_images: l.max_descriptor_set_sampled_images,
        max_descriptor_set_storage_images: l.max_descriptor_set_storage_images,
        max_vertex_input_attributes: l.max_vertex_input_attributes,
        max_vertex_input_bindings: l.max_vertex_input_bindings,
        max_vertex_input_attribute_offset: l.max_vertex_input_attribute_offset,
        max_vertex_input_binding_stride: l.max_vertex_input_binding_stride,
        max_vertex_output_components: l.max_vertex_output_components,
        max_tessellation_generation_level: l.max_tessellation_generation_level,
        max_tessellation_patch_size: l.max_tessellation_patch_size,
        max_tessellation_control_per_vertex_input_components: l
            .max_tessellation_control_per_vertex_input_components,
        max_tessellation_control_per_vertex_output_components: l
            .max_tessellation_control_per_vertex_output_components,
        max_tessellation_control_per_patch_output_components: l
            .max_tessellation_control_per_patch_output_components,
        max_tessellation_control_total_output_components: l
            .max_tessellation_control_total_output_components,
        max_tessellation_evaluation_input_components: l
            .max_tessellation_evaluation_input_components,
        max_tessellation_evaluation_output_components: l
            .max_tessellation_evaluation_output_components,
        max_geometry_shader_invocations: l.max_geometry_shader_invocations,
        max_geometry_input_components: l.max_geometry_input_components,
        max_geometry_output_components: l.max_geometry_output_components,
        max_geometry_output_vertices: l.max_geometry_output_vertices,
        max_geometry_total_output_components: l.max_geometry_total_output_components,
        max_fragment_input_components: l.max_fragment_input_components,
        max_fragment_output_attachments: l.max_fragment_output_attachments,
        max_fragment_dual_src_attachments: l.max_fragment_dual_src_attachments,
        max_fragment_combined_output_resources: l.max_fragment_combined_output_resources,
        max_compute_shared_memory_size: l.max_compute_shared_memory_size,
        max_compute_work_group_count: l
            .max_compute_work_group_count
            .as_slice()
            .try_into()
            .unwrap_or_default(),
        max_compute_work_group_invocations: l.max_compute_work_group_invocations,
        max_compute_work_group_size: l
            .max_compute_work_group_size
            .as_slice()
            .try_into()
            .unwrap_or_default(),
        sub_pixel_precision_bits: l.sub_pixel_precision_bits,
        sub_texel_precision_bits: l.sub_texel_precision_bits,
        mipmap_precision_bits: l.mipmap_precision_bits,
        max_draw_indexed_index_value: l.max_draw_indexed_index_value,
        max_draw_indirect_count: l.max_draw_indirect_count,
        max_sampler_lod_bias: l.max_sampler_lod_bias,
        max_sampler_anisotropy: l.max_sampler_anisotropy,
        max_viewports: l.max_viewports,
        max_viewport_dimensions: l
            .max_viewport_dimensions
            .as_slice()
            .try_into()
            .unwrap_or_default(),
        viewport_bounds_range: l
            .viewport_bounds_range
            .as_slice()
            .try_into()
            .unwrap_or_default(),
        viewport_sub_pixel_bits: l.viewport_sub_pixel_bits,
        min_texel_buffer_offset_alignment: l.min_texel_buffer_offset_alignment,
        min_uniform_buffer_offset_alignment: l.min_uniform_buffer_offset_alignment,
        min_storage_buffer_offset_alignment: l.min_storage_buffer_offset_alignment,
        min_texel_offset: i32::try_from(l.min_texel_offset).unwrap_or(0),
        max_texel_offset: l.max_texel_offset,
        min_texel_gather_offset: i32::try_from(l.min_texel_gather_offset).unwrap_or(0),
        max_texel_gather_offset: l.max_texel_gather_offset,
        min_interpolation_offset: l.min_interpolation_offset,
        max_interpolation_offset: l.max_interpolation_offset,
        sub_pixel_interpolation_offset_bits: l.sub_pixel_interpolation_offset_bits,
        max_framebuffer_width: l.max_framebuffer_width,
        max_framebuffer_height: l.max_framebuffer_height,
        max_framebuffer_layers: l.max_framebuffer_layers,
        framebuffer_color_sample_counts: vk::SampleCountFlags::from_raw(
            l.framebuffer_color_sample_counts,
        ),
        framebuffer_depth_sample_counts: vk::SampleCountFlags::from_raw(
            l.framebuffer_depth_sample_counts,
        ),
        framebuffer_stencil_sample_counts: vk::SampleCountFlags::from_raw(
            l.framebuffer_stencil_sample_counts,
        ),
        framebuffer_no_attachments_sample_counts: vk::SampleCountFlags::from_raw(
            l.framebuffer_no_attachments_sample_counts,
        ),
        max_color_attachments: l.max_color_attachments,
        sampled_image_color_sample_counts: vk::SampleCountFlags::from_raw(
            l.sampled_image_color_sample_counts,
        ),
        sampled_image_integer_sample_counts: vk::SampleCountFlags::from_raw(
            l.sampled_image_integer_sample_counts,
        ),
        sampled_image_depth_sample_counts: vk::SampleCountFlags::from_raw(
            l.sampled_image_depth_sample_counts,
        ),
        sampled_image_stencil_sample_counts: vk::SampleCountFlags::from_raw(
            l.sampled_image_stencil_sample_counts,
        ),
        storage_image_sample_counts: vk::SampleCountFlags::from_raw(l.storage_image_sample_counts),
        max_sample_mask_words: l.max_sample_mask_words,
        timestamp_compute_and_graphics: vk::Bool32::from(l.timestamp_compute_and_graphics),
        timestamp_period: l.timestamp_period,
        max_clip_distances: l.max_clip_distances,
        max_cull_distances: l.max_cull_distances,
        max_combined_clip_and_cull_distances: l.max_combined_clip_and_cull_distances,
        discrete_queue_priorities: l.discrete_queue_priorities,
        point_size_range: l.point_size_range.as_slice().try_into().unwrap_or_default(),
        line_width_range: l.line_width_range.as_slice().try_into().unwrap_or_default(),
        point_size_granularity: l.point_size_granularity,
        line_width_granularity: l.line_width_granularity,
        strict_lines: vk::Bool32::from(l.strict_lines),
        standard_sample_locations: vk::Bool32::from(l.standard_sample_locations),
        optimal_buffer_copy_offset_alignment: l.optimal_buffer_copy_offset_alignment,
        optimal_buffer_copy_row_pitch_alignment: l.optimal_buffer_copy_row_pitch_alignment,
        non_coherent_atom_size: l.non_coherent_atom_size,
    };

    let mut memory_properties = vk::PhysicalDeviceMemoryProperties::default();
    for (out, heap) in memory_properties
        .memory_heaps
        .iter_mut()
        .zip(&properties.memory_heaps)
    {
        *out = vk::MemoryHeap {
            size: heap.size,
            flags: if heap.device_local {
                vk::MemoryHeapFlags::DEVICE_LOCAL
            } else {
                vk::MemoryHeapFlags::empty()
            },
        };
    }
    memory_properties.memory_heap_count = u32_saturating(crate::util::u64_from_usize(
        properties.memory_heaps.len().min(vk::MAX_MEMORY_HEAPS),
    ));
    for (out, memory_type) in memory_properties
        .memory_types
        .iter_mut()
        .zip(&properties.memory_types)
    {
        *out = vk::MemoryType {
            property_flags: vk::MemoryPropertyFlags::from_raw(memory_type.property_flags),
            heap_index: memory_type.heap_index,
        };
    }
    memory_properties.memory_type_count = u32_saturating(crate::util::u64_from_usize(
        properties.memory_types.len().min(vk::MAX_MEMORY_TYPES),
    ));

    PhysicalDevice {
        index,
        properties: vk::PhysicalDeviceProperties {
            api_version: API_VERSION.min(properties.api_version),
            driver_version: properties.driver_version,
            vendor_id: properties.vendor_id,
            device_id: properties.device_id,
            device_type: vk::PhysicalDeviceType::from_raw(
                i32::try_from(properties.device_type.0).unwrap_or(0),
            ),
            device_name,
            pipeline_cache_uuid,
            limits,
            sparse_properties: vk::PhysicalDeviceSparseProperties::default(),
        },
        features,
        queue_families: properties
            .queue_families
            .iter()
            .map(|family| vk::QueueFamilyProperties {
                queue_flags: vk::QueueFlags::from_raw(
                    u32::try_from(family.queue_flags).unwrap_or(0),
                ),
                queue_count: family.queue_count,
                timestamp_valid_bits: family.timestamp_valid_bits,
                min_image_transfer_granularity: vk::Extent3D {
                    width: family.min_image_transfer_granularity.width,
                    height: family.min_image_transfer_granularity.height,
                    depth: family.min_image_transfer_granularity.depth,
                },
            })
            .collect::<Vec<_>>(),
        memory_properties,
        format_properties: Mutex::new(hashbrown::HashMap::default()),
        displays: crate::wsi::displays(index),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroyInstance(
    instance: vk::Instance,
    _: *const vk::AllocationCallbacks,
) {
    // SAFETY: guaranteed by the caller.
    let Some(instance) = (unsafe { handles::take::<Instance, _>(instance) }) else {
        return;
    };
    for physical_device in instance.physical_devices {
        // SAFETY: the physical devices belong to the instance.
        drop(unsafe { handles::take::<PhysicalDevice, _>(physical_device) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkEnumeratePhysicalDevices(
    instance: vk::Instance,
    count: *mut u32,
    physical_devices: *mut vk::PhysicalDevice,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let instance = unsafe { handles::get::<Instance, _>(instance) };
    // SAFETY: guaranteed by the caller.
    unsafe { enumerate(&instance.physical_devices, count, physical_devices) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkEnumeratePhysicalDeviceGroups(
    instance: vk::Instance,
    count: *mut u32,
    groups: *mut vk::PhysicalDeviceGroupProperties,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let instance = unsafe { handles::get::<Instance, _>(instance) };
    let num_groups = u32_saturating(crate::util::u64_from_usize(instance.physical_devices.len()));
    if groups.is_null() {
        // SAFETY: guaranteed by the caller.
        unsafe { *count = num_groups };
        return vk::Result::SUCCESS;
    }
    // SAFETY: guaranteed by the caller.
    let capacity = unsafe { *count };
    for (index, physical_device) in instance
        .physical_devices
        .iter()
        .take(usize_from_u32(capacity))
        .enumerate()
    {
        // The structure contains a `pNext` that must be kept.
        // SAFETY: guaranteed by the caller.
        let group = unsafe { &mut *groups.add(index) };
        group.physical_device_count = 1;
        group.physical_devices = [vk::PhysicalDevice::null(); vk::MAX_DEVICE_GROUP_SIZE];
        group.physical_devices[0] = *physical_device;
        group.subset_allocation = vk::FALSE;
    }
    let written = capacity.min(num_groups);
    // SAFETY: guaranteed by the caller.
    unsafe { *count = written };
    if written < num_groups {
        vk::Result::INCOMPLETE
    } else {
        vk::Result::SUCCESS
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceProperties(
    physical_device: vk::PhysicalDevice,
    properties: *mut vk::PhysicalDeviceProperties,
) {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    // SAFETY: guaranteed by the caller.
    unsafe { *properties = physical_device.properties };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceProperties2(
    physical_device_handle: vk::PhysicalDevice,
    properties: *mut vk::PhysicalDeviceProperties2,
) {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device_handle) };
    // SAFETY: guaranteed by the caller.
    let properties = unsafe { &mut *properties };
    properties.properties = physical_device.properties;

    let limits = &physical_device.properties.limits;
    // SAFETY: guaranteed by the caller.
    for structure in unsafe { chain(properties.p_next) } {
        // SAFETY: guaranteed by the caller.
        let s_type = unsafe { (*structure).s_type };
        // The `pNext` of each structure is left as it is.
        // SAFETY: the type of the structures is indicated by `s_type`.
        unsafe {
            match s_type {
                vk::StructureType::PHYSICAL_DEVICE_ID_PROPERTIES => {
                    let out = &mut *structure.cast::<vk::PhysicalDeviceIDProperties>();
                    out.device_uuid = physical_device.properties.pipeline_cache_uuid;
                    out.driver_uuid = physical_device.properties.pipeline_cache_uuid;
                    out.device_luid = [0; vk::LUID_SIZE];
                    out.device_node_mask = 0;
                    out.device_luid_valid = vk::FALSE;
                }
                vk::StructureType::PHYSICAL_DEVICE_MAINTENANCE_3_PROPERTIES => {
                    let out = &mut *structure.cast::<vk::PhysicalDeviceMaintenance3Properties>();
                    // The specification requires at least 1024.
                    out.max_per_set_descriptors = limits
                        .max_descriptor_set_samplers
                        .saturating_add(limits.max_descriptor_set_uniform_buffers)
                        .saturating_add(limits.max_descriptor_set_storage_buffers)
                        .saturating_add(limits.max_descriptor_set_sampled_images)
                        .saturating_add(limits.max_descriptor_set_storage_images)
                        .max(1024);
                    out.max_memory_allocation_size = physical_device
                        .memory_properties
                        .memory_heaps_as_slice()
                        .iter()
                        .map(|heap| heap.size)
                        .max()
                        .unwrap_or(0);
                }
                vk::StructureType::PHYSICAL_DEVICE_MULTIVIEW_PROPERTIES => {
                    let out = &mut *structure.cast::<vk::PhysicalDeviceMultiviewProperties>();
                    // TODO: the interface doesn't indicate these limits; these are the minimums
                    // that the specification requires
                    out.max_multiview_view_count = 6;
                    out.max_multiview_instance_index = 134_217_727;
                }
                vk::StructureType::PHYSICAL_DEVICE_POINT_CLIPPING_PROPERTIES => {
                    let out = &mut *structure.cast::<vk::PhysicalDevicePointClippingProperties>();
                    // TODO: the interface doesn't indicate this property; this is the most
                    // restrictive value
                    out.point_clipping_behavior = vk::PointClippingBehavior::USER_CLIP_PLANES_ONLY;
                }
                vk::StructureType::PHYSICAL_DEVICE_PROTECTED_MEMORY_PROPERTIES => {
                    let out = &mut *structure.cast::<vk::PhysicalDeviceProtectedMemoryProperties>();
                    out.protected_no_fault = vk::FALSE;
                }
                vk::StructureType::PHYSICAL_DEVICE_SUBGROUP_PROPERTIES => {
                    let out = &mut *structure.cast::<vk::PhysicalDeviceSubgroupProperties>();
                    // TODO: the interface doesn't indicate the subgroup properties; this says
                    // that subgroup operations aren't supported
                    out.subgroup_size = 1;
                    out.supported_stages = vk::ShaderStageFlags::empty();
                    out.supported_operations = vk::SubgroupFeatureFlags::empty();
                    out.quad_operations_in_all_stages = vk::FALSE;
                }
                vk::StructureType::PHYSICAL_DEVICE_PROVOKING_VERTEX_PROPERTIES_EXT => {
                    let out =
                        &mut *structure.cast::<vk::PhysicalDeviceProvokingVertexPropertiesEXT>();
                    // TODO: the interface doesn't indicate these properties; these are the most
                    // restrictive values
                    out.provoking_vertex_mode_per_pipeline = vk::FALSE;
                    out.transform_feedback_preserves_triangle_fan_provoking_vertex = vk::FALSE;
                }
                _ => {}
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceFeatures(
    physical_device: vk::PhysicalDevice,
    features: *mut vk::PhysicalDeviceFeatures,
) {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    // SAFETY: guaranteed by the caller.
    unsafe { *features = physical_device.features.core };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceFeatures2(
    physical_device: vk::PhysicalDevice,
    features: *mut vk::PhysicalDeviceFeatures2,
) {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    let supported = &physical_device.features;
    // SAFETY: guaranteed by the caller.
    let features = unsafe { &mut *features };
    features.features = supported.core;
    let v11 = &supported.vulkan11;
    // SAFETY: guaranteed by the caller.
    for structure in unsafe { chain(features.p_next) } {
        // SAFETY: guaranteed by the caller.
        let s_type = unsafe { (*structure).s_type };
        // The `pNext` of each structure is left as it is.
        // SAFETY: the type of the structures is indicated by `s_type`.
        unsafe {
            match s_type {
                vk::StructureType::PHYSICAL_DEVICE_16BIT_STORAGE_FEATURES => {
                    let out = &mut *structure.cast::<vk::PhysicalDevice16BitStorageFeatures>();
                    out.storage_buffer16_bit_access = v11.storage_buffer16_bit_access;
                    out.uniform_and_storage_buffer16_bit_access =
                        v11.uniform_and_storage_buffer16_bit_access;
                    out.storage_push_constant16 = v11.storage_push_constant16;
                    out.storage_input_output16 = v11.storage_input_output16;
                }
                vk::StructureType::PHYSICAL_DEVICE_MULTIVIEW_FEATURES => {
                    let out = &mut *structure.cast::<vk::PhysicalDeviceMultiviewFeatures>();
                    out.multiview = v11.multiview;
                    out.multiview_geometry_shader = v11.multiview_geometry_shader;
                    out.multiview_tessellation_shader = v11.multiview_tessellation_shader;
                }
                vk::StructureType::PHYSICAL_DEVICE_VARIABLE_POINTERS_FEATURES => {
                    let out = &mut *structure.cast::<vk::PhysicalDeviceVariablePointersFeatures>();
                    out.variable_pointers_storage_buffer = v11.variable_pointers_storage_buffer;
                    out.variable_pointers = v11.variable_pointers;
                }
                vk::StructureType::PHYSICAL_DEVICE_PROTECTED_MEMORY_FEATURES => {
                    let out = &mut *structure.cast::<vk::PhysicalDeviceProtectedMemoryFeatures>();
                    out.protected_memory = vk::FALSE;
                }
                vk::StructureType::PHYSICAL_DEVICE_SAMPLER_YCBCR_CONVERSION_FEATURES => {
                    let out =
                        &mut *structure.cast::<vk::PhysicalDeviceSamplerYcbcrConversionFeatures>();
                    out.sampler_ycbcr_conversion = vk::FALSE;
                }
                vk::StructureType::PHYSICAL_DEVICE_SHADER_DRAW_PARAMETERS_FEATURES => {
                    let out =
                        &mut *structure.cast::<vk::PhysicalDeviceShaderDrawParametersFeatures>();
                    out.shader_draw_parameters = v11.shader_draw_parameters;
                }
                vk::StructureType::PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES => {
                    let out = &mut *structure.cast::<vk::PhysicalDeviceDynamicRenderingFeatures>();
                    out.dynamic_rendering = vk::TRUE;
                }
                vk::StructureType::PHYSICAL_DEVICE_PROVOKING_VERTEX_FEATURES_EXT => {
                    let out =
                        &mut *structure.cast::<vk::PhysicalDeviceProvokingVertexFeaturesEXT>();
                    out.provoking_vertex_last = supported.provoking_vertex.provoking_vertex_last;
                    out.transform_feedback_preserves_provoking_vertex = vk::FALSE;
                }
                _ => {}
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceQueueFamilyProperties(
    physical_device: vk::PhysicalDevice,
    count: *mut u32,
    properties: *mut vk::QueueFamilyProperties,
) {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    // The function doesn't return `VK_INCOMPLETE`, contrary to the other enumerations.
    // SAFETY: guaranteed by the caller.
    let _ = unsafe { enumerate(&physical_device.queue_families, count, properties) };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceQueueFamilyProperties2(
    physical_device: vk::PhysicalDevice,
    count: *mut u32,
    properties: *mut vk::QueueFamilyProperties2,
) {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    let families = &physical_device.queue_families;
    if properties.is_null() {
        // SAFETY: guaranteed by the caller.
        unsafe { *count = u32_saturating(crate::util::u64_from_usize(families.len())) };
        return;
    }
    // SAFETY: guaranteed by the caller.
    let capacity = usize_from_u32(unsafe { *count });
    for (index, family) in families.iter().take(capacity).enumerate() {
        // The `pNext` of each structure is left as it is.
        // SAFETY: guaranteed by the caller.
        unsafe { (*properties.add(index)).queue_family_properties = *family };
    }
    // SAFETY: guaranteed by the caller.
    unsafe {
        *count = u32_saturating(crate::util::u64_from_usize(capacity.min(families.len())));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceMemoryProperties(
    physical_device: vk::PhysicalDevice,
    properties: *mut vk::PhysicalDeviceMemoryProperties,
) {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    // SAFETY: guaranteed by the caller.
    unsafe { *properties = physical_device.memory_properties };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceMemoryProperties2(
    physical_device: vk::PhysicalDevice,
    properties: *mut vk::PhysicalDeviceMemoryProperties2,
) {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    // SAFETY: guaranteed by the caller.
    unsafe { (*properties).memory_properties = physical_device.memory_properties };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceFormatProperties(
    physical_device: vk::PhysicalDevice,
    format: vk::Format,
    properties: *mut vk::FormatProperties,
) {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    let mut cache = physical_device
        .format_properties
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let result = *cache.entry(format.as_raw()).or_insert_with(|| {
        // The formats that the interface doesn't know aren't supported.
        let Ok(format) = u64::try_from(format.as_raw()) else {
            return vk::FormatProperties::default();
        };
        if !(1..=184).contains(&format) {
            return vk::FormatProperties::default();
        }
        request!(
            vulkan::GetFormatPropertiesRequest {
                tag: (),
                physical_device: vulkan::PhysicalDevice(physical_device.index),
                format: vulkan::Format(format),
            },
            GetFormatPropertiesResponse::FormatProperties,
            |response| vk::FormatProperties {
                linear_tiling_features: vk::FormatFeatureFlags::from_raw(
                    response.linear_tiling_features
                ),
                optimal_tiling_features: vk::FormatFeatureFlags::from_raw(
                    response.optimal_tiling_features
                ),
                buffer_features: vk::FormatFeatureFlags::from_raw(response.buffer_features),
            }
        )
        .unwrap_or_default()
    });
    // SAFETY: guaranteed by the caller.
    unsafe { *properties = result };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceFormatProperties2(
    physical_device: vk::PhysicalDevice,
    format: vk::Format,
    properties: *mut vk::FormatProperties2,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        vkGetPhysicalDeviceFormatProperties(
            physical_device,
            format,
            &raw mut (*properties).format_properties,
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceImageFormatProperties(
    physical_device: vk::PhysicalDevice,
    format: vk::Format,
    ty: vk::ImageType,
    tiling: vk::ImageTiling,
    usage: vk::ImageUsageFlags,
    flags: vk::ImageCreateFlags,
    properties: *mut vk::ImageFormatProperties,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    let (Some(format), Ok(ty), Ok(tiling)) = (
        crate::resources::interface_format(format),
        u64::try_from(ty.as_raw()),
        u64::try_from(tiling.as_raw()),
    ) else {
        return vk::Result::ERROR_FORMAT_NOT_SUPPORTED;
    };
    let result = request!(
        vulkan::GetImageFormatPropertiesRequest {
            tag: (),
            physical_device: vulkan::PhysicalDevice(physical_device.index),
            flags: vulkan::ImageCreateFlags(flags.as_raw()),
            image_type: vulkan::ImageType(ty),
            format,
            tiling: vulkan::ImageTiling(tiling),
            usage: vulkan::ImageUsageFlags(u64::from(usage.as_raw())),
        },
        GetImageFormatPropertiesResponse::ImageFormatProperties,
        |response| vk::ImageFormatProperties {
            max_extent: vk::Extent3D {
                width: response.max_extent.width,
                height: response.max_extent.height,
                depth: response.max_extent.depth,
            },
            max_mip_levels: response.max_mip_levels,
            max_array_layers: response.max_array_layers,
            sample_counts: vk::SampleCountFlags::from_raw(response.sample_counts),
            max_resource_size: response.max_resource_size,
        }
    );
    match result {
        Ok(result) => {
            // SAFETY: guaranteed by the caller.
            unsafe { *properties = result };
            vk::Result::SUCCESS
        }
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceImageFormatProperties2(
    physical_device: vk::PhysicalDevice,
    info: *const vk::PhysicalDeviceImageFormatInfo2,
    properties: *mut vk::ImageFormatProperties2,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let info = unsafe { &*info };
    // SAFETY: guaranteed by the caller.
    for structure in unsafe { chain(info.p_next.cast_mut()) } {
        // SAFETY: guaranteed by the caller.
        let s_type = unsafe { (*structure).s_type };
        // External memory isn't supported.
        if s_type == vk::StructureType::PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO {
            return vk::Result::ERROR_FORMAT_NOT_SUPPORTED;
        }
    }
    // SAFETY: guaranteed by the caller.
    let properties = unsafe { &mut *properties };
    // SAFETY: guaranteed by the caller.
    for structure in unsafe { chain(properties.p_next) } {
        // SAFETY: guaranteed by the caller.
        let s_type = unsafe { (*structure).s_type };
        // SAFETY: the type of the structures is indicated by `s_type`.
        unsafe {
            match s_type {
                vk::StructureType::EXTERNAL_IMAGE_FORMAT_PROPERTIES => {
                    (*structure.cast::<vk::ExternalImageFormatProperties>())
                        .external_memory_properties = vk::ExternalMemoryProperties::default();
                }
                vk::StructureType::SAMPLER_YCBCR_CONVERSION_IMAGE_FORMAT_PROPERTIES => {
                    (*structure.cast::<vk::SamplerYcbcrConversionImageFormatProperties>())
                        .combined_image_sampler_descriptor_count = 1;
                }
                _ => {}
            }
        }
    }
    // SAFETY: guaranteed by the caller.
    unsafe {
        vkGetPhysicalDeviceImageFormatProperties(
            physical_device,
            info.format,
            info.ty,
            info.tiling,
            info.usage,
            info.flags,
            &raw mut properties.image_format_properties,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSparseImageFormatProperties(
    _: vk::PhysicalDevice,
    _: vk::Format,
    _: vk::ImageType,
    _: vk::SampleCountFlags,
    _: vk::ImageUsageFlags,
    _: vk::ImageTiling,
    count: *mut u32,
    _: *mut vk::SparseImageFormatProperties,
) {
    // Sparse resources aren't supported.
    // SAFETY: guaranteed by the caller.
    unsafe { *count = 0 };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSparseImageFormatProperties2(
    _: vk::PhysicalDevice,
    _: *const vk::PhysicalDeviceSparseImageFormatInfo2,
    count: *mut u32,
    _: *mut vk::SparseImageFormatProperties2,
) {
    // Sparse resources aren't supported.
    // SAFETY: guaranteed by the caller.
    unsafe { *count = 0 };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceExternalBufferProperties(
    _: vk::PhysicalDevice,
    _: *const vk::PhysicalDeviceExternalBufferInfo,
    properties: *mut vk::ExternalBufferProperties,
) {
    // External memory isn't supported.
    // SAFETY: guaranteed by the caller.
    unsafe { (*properties).external_memory_properties = vk::ExternalMemoryProperties::default() };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceExternalFenceProperties(
    _: vk::PhysicalDevice,
    _: *const vk::PhysicalDeviceExternalFenceInfo,
    properties: *mut vk::ExternalFenceProperties,
) {
    // External fences aren't supported.
    // SAFETY: guaranteed by the caller.
    let properties = unsafe { &mut *properties };
    properties.export_from_imported_handle_types = vk::ExternalFenceHandleTypeFlags::empty();
    properties.compatible_handle_types = vk::ExternalFenceHandleTypeFlags::empty();
    properties.external_fence_features = vk::ExternalFenceFeatureFlags::empty();
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceExternalSemaphoreProperties(
    _: vk::PhysicalDevice,
    _: *const vk::PhysicalDeviceExternalSemaphoreInfo,
    properties: *mut vk::ExternalSemaphoreProperties,
) {
    // External semaphores aren't supported.
    // SAFETY: guaranteed by the caller.
    let properties = unsafe { &mut *properties };
    properties.export_from_imported_handle_types = vk::ExternalSemaphoreHandleTypeFlags::empty();
    properties.compatible_handle_types = vk::ExternalSemaphoreHandleTypeFlags::empty();
    properties.external_semaphore_features = vk::ExternalSemaphoreFeatureFlags::empty();
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkEnumerateDeviceExtensionProperties(
    physical_device: vk::PhysicalDevice,
    layer_name: *const c_char,
    count: *mut u32,
    properties: *mut vk::ExtensionProperties,
) -> vk::Result {
    if !layer_name.is_null() {
        return vk::Result::ERROR_LAYER_NOT_PRESENT;
    }
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    let mut features = physical_device.features;
    let extensions = DEVICE_EXTENSIONS
        .iter()
        .filter(|(_, feature)| {
            feature.is_none_or(|feature| {
                feature_fields()
                    .iter()
                    .find(|(name, _)| *name == feature)
                    .is_some_and(|(_, field)| *field(&mut features) == vk::TRUE)
            })
        })
        .map(|(name, _)| {
            vk::ExtensionProperties::default()
                .extension_name(name)
                .unwrap_or_else(|_| unreachable!())
                .spec_version(1)
        })
        .collect::<Vec<_>>();
    // SAFETY: guaranteed by the caller.
    unsafe { enumerate(&extensions, count, properties) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkEnumerateDeviceLayerProperties(
    _: vk::PhysicalDevice,
    count: *mut u32,
    properties: *mut vk::LayerProperties,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    unsafe { enumerate(&[], count, properties) }
}
