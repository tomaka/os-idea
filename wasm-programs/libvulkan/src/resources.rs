// Copyright 2027  Pierre Krieger

//! Buffers, images, views, and samplers.

use crate::{
    bindings::vulkan,
    device::{Device, Memory},
    handles, instance,
    transport::request,
    util::{u64_from_enum, usize_from_u32},
};
use alloc::vec::Vec;
use ash::vk;

/// Object designated by the handles that don't need anything else than their identifier in the
/// interface: buffer views, image views, samplers, shader modules, pipeline layouts, pipelines,
/// query pools, fences, and semaphores.
pub struct Object {
    /// Identifier of the object in the interface.
    pub id: u64,
}

/// Object designated by a `VkBuffer` or a `VkImage`.
pub struct Resource {
    /// Identifier of the buffer or image in the interface.
    pub id: u64,
    /// Returned by `vkGet*MemoryRequirements`.
    pub requirements: vk::MemoryRequirements,
}

/// Converts a `VkFormat` to the interface. Returns `None` if the interface doesn't know it.
pub fn interface_format(format: vk::Format) -> Option<vulkan::Format> {
    u64::try_from(format.as_raw())
        .ok()
        .filter(|format| (1..=184).contains(format))
        .map(vulkan::Format)
}

/// Converts a `VkImageLayout` to the interface.
pub fn interface_layout(layout: vk::ImageLayout) -> vulkan::ImageLayout {
    let raw = layout.as_raw();
    if (0..=8).contains(&raw) || layout == vk::ImageLayout::PRESENT_SRC_KHR {
        vulkan::ImageLayout(raw.unsigned_abs())
    } else {
        // TODO: the interface doesn't know the layouts added after Vulkan 1.0, such as
        // `VK_IMAGE_LAYOUT_DEPTH_READ_ONLY_STENCIL_ATTACHMENT_OPTIMAL`; `GENERAL` works in all
        // situations, but can be slower
        vulkan::ImageLayout(1)
    }
}

/// Converts a list of queue families that share a resource to the interface.
///
/// # Safety
///
/// If `sharing_mode` is `VK_SHARING_MODE_CONCURRENT`, `families` must point to `count` items.
pub unsafe fn concurrent_families(
    sharing_mode: vk::SharingMode,
    count: u32,
    families: *const u32,
) -> Vec<u32> {
    if sharing_mode == vk::SharingMode::CONCURRENT {
        // SAFETY: guaranteed by the caller.
        Vec::from(unsafe { core::slice::from_raw_parts(families, usize_from_u32(count)) })
    } else {
        Vec::new()
    }
}

/// Converts memory requirements from the interface.
fn memory_requirements(requirements: vulkan::MemoryRequirements) -> vk::MemoryRequirements {
    vk::MemoryRequirements {
        size: requirements.size,
        alignment: requirements.alignment,
        memory_type_bits: requirements.memory_type_bits,
    }
}

/// Destroys an object created with [`handles::into_handle`] from an [`Object`] or a
/// [`Resource`].
macro_rules! destroy_function {
    ($name:ident, $handle:ty, $object:ty) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "system" fn $name(
            _: vk::Device,
            handle: $handle,
            _: *const vk::AllocationCallbacks,
        ) {
            // SAFETY: guaranteed by the caller.
            if let Some(object) = unsafe { crate::handles::take::<$object, _>(handle) } {
                crate::transport::destroy(object.id);
            }
        }
    };
}

pub(crate) use destroy_function;

/// Stores the outcome of the creation of an [`Object`] in `$out`, and evaluates to the
/// `VkResult` to return.
macro_rules! store_object {
    ($result:expr, $out:expr) => {
        match $result {
            Ok(id) => {
                // SAFETY: guaranteed by the caller.
                unsafe { *$out = crate::handles::into_handle(crate::resources::Object { id }) };
                ash::vk::Result::SUCCESS
            }
            Err(err) => err,
        }
    };
}

pub(crate) use store_object;

destroy_function!(vkDestroyBuffer, vk::Buffer, Resource);
destroy_function!(vkDestroyImage, vk::Image, Resource);
destroy_function!(vkDestroyBufferView, vk::BufferView, Object);
destroy_function!(vkDestroyImageView, vk::ImageView, Object);
destroy_function!(vkDestroySampler, vk::Sampler, Object);

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateBuffer(
    device: vk::Device,
    info: *const vk::BufferCreateInfo,
    _: *const vk::AllocationCallbacks,
    buffer: *mut vk::Buffer,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let device = unsafe { handles::get::<Device, _>(device) };
    // SAFETY: guaranteed by the caller.
    let info = unsafe { &*info };
    let result = request!(
        vulkan::CreateBufferRequest {
            tag: (),
            device: vulkan::Device(device.id),
            size: info.size,
            usage: vulkan::BufferUsageFlags(u64::from(info.usage.as_raw())),
            // SAFETY: guaranteed by the caller.
            concurrent_queue_families: unsafe {
                concurrent_families(
                    info.sharing_mode,
                    info.queue_family_index_count,
                    info.p_queue_family_indices,
                )
            },
        },
        CreateBufferResponse::BufferCreated,
        |response| Resource {
            id: response.buffer.0,
            requirements: memory_requirements(response.memory_requirements),
        }
    );
    match result {
        Ok(resource) => {
            // SAFETY: guaranteed by the caller.
            unsafe { *buffer = handles::into_handle(resource) };
            vk::Result::SUCCESS
        }
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateImage(
    device: vk::Device,
    info: *const vk::ImageCreateInfo,
    _: *const vk::AllocationCallbacks,
    image: *mut vk::Image,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let device = unsafe { handles::get::<Device, _>(device) };
    // SAFETY: guaranteed by the caller.
    let info = unsafe { &*info };
    // `VkImageFormatListCreateInfo` can be ignored, as it only helps the driver.
    let (Some(format), Ok(image_type), Ok(tiling)) = (
        interface_format(info.format),
        u64::try_from(info.image_type.as_raw()),
        u64::try_from(info.tiling.as_raw()),
    ) else {
        return vk::Result::ERROR_FORMAT_NOT_SUPPORTED;
    };
    let result = request!(
        vulkan::CreateImageRequest {
            tag: (),
            device: vulkan::Device(device.id),
            flags: vulkan::ImageCreateFlags(info.flags.as_raw()),
            image_type: vulkan::ImageType(image_type),
            format,
            extent: vulkan::Extent3d {
                width: info.extent.width,
                height: info.extent.height,
                depth: info.extent.depth,
            },
            mip_levels: info.mip_levels,
            array_layers: info.array_layers,
            samples: vulkan::SampleCount(u64::from(info.samples.as_raw())),
            tiling: vulkan::ImageTiling(tiling),
            // Input attachments only exist with render passes, which aren't supported.
            usage: vulkan::ImageUsageFlags(u64::from(
                (info.usage & !vk::ImageUsageFlags::INPUT_ATTACHMENT).as_raw(),
            )),
            // SAFETY: guaranteed by the caller.
            concurrent_queue_families: unsafe {
                concurrent_families(
                    info.sharing_mode,
                    info.queue_family_index_count,
                    info.p_queue_family_indices,
                )
            },
            initial_layout: interface_layout(info.initial_layout),
        },
        CreateImageResponse::ImageCreated,
        |response| Resource {
            id: response.image.0,
            requirements: memory_requirements(response.memory_requirements),
        }
    );
    match result {
        Ok(resource) => {
            // SAFETY: guaranteed by the caller.
            unsafe { *image = handles::into_handle(resource) };
            vk::Result::SUCCESS
        }
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetBufferMemoryRequirements(
    _: vk::Device,
    buffer: vk::Buffer,
    requirements: *mut vk::MemoryRequirements,
) {
    // SAFETY: guaranteed by the caller.
    unsafe { *requirements = handles::get::<Resource, _>(buffer).requirements };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetImageMemoryRequirements(
    _: vk::Device,
    image: vk::Image,
    requirements: *mut vk::MemoryRequirements,
) {
    // SAFETY: guaranteed by the caller.
    unsafe { *requirements = handles::get::<Resource, _>(image).requirements };
}

/// Fills a `VkMemoryRequirements2`.
///
/// # Safety
///
/// The pointers must be valid.
unsafe fn memory_requirements2(resource: &Resource, requirements: *mut vk::MemoryRequirements2) {
    // SAFETY: guaranteed by the caller.
    let requirements = unsafe { &mut *requirements };
    requirements.memory_requirements = resource.requirements;
    // SAFETY: guaranteed by the caller.
    for structure in unsafe { instance::chain(requirements.p_next) } {
        // SAFETY: guaranteed by the caller.
        if unsafe { (*structure).s_type } == vk::StructureType::MEMORY_DEDICATED_REQUIREMENTS {
            // SAFETY: the type of the structure is indicated by `s_type`.
            let out = unsafe { &mut *structure.cast::<vk::MemoryDedicatedRequirements>() };
            out.prefers_dedicated_allocation = vk::FALSE;
            out.requires_dedicated_allocation = vk::FALSE;
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetBufferMemoryRequirements2(
    _: vk::Device,
    info: *const vk::BufferMemoryRequirementsInfo2,
    requirements: *mut vk::MemoryRequirements2,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        memory_requirements2(handles::get::<Resource, _>((*info).buffer), requirements);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetImageMemoryRequirements2(
    _: vk::Device,
    info: *const vk::ImageMemoryRequirementsInfo2,
    requirements: *mut vk::MemoryRequirements2,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        memory_requirements2(handles::get::<Resource, _>((*info).image), requirements);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetImageSparseMemoryRequirements(
    _: vk::Device,
    _: vk::Image,
    count: *mut u32,
    _: *mut vk::SparseImageMemoryRequirements,
) {
    // Sparse resources aren't supported.
    // SAFETY: guaranteed by the caller.
    unsafe { *count = 0 };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetImageSparseMemoryRequirements2(
    _: vk::Device,
    _: *const vk::ImageSparseMemoryRequirementsInfo2,
    count: *mut u32,
    _: *mut vk::SparseImageMemoryRequirements2,
) {
    // Sparse resources aren't supported.
    // SAFETY: guaranteed by the caller.
    unsafe { *count = 0 };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkBindBufferMemory(
    _: vk::Device,
    buffer: vk::Buffer,
    memory: vk::DeviceMemory,
    offset: vk::DeviceSize,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (buffer, memory) = unsafe {
        (
            handles::get::<Resource, _>(buffer),
            handles::get::<Memory, _>(memory),
        )
    };
    let result = request!(
        vulkan::BindBufferMemoryRequest {
            tag: (),
            buffer: vulkan::Buffer(buffer.id),
            memory: vulkan::DeviceMemory(memory.id),
            memory_offset: offset,
        },
        BindBufferMemoryResponse::Success,
        |_response| ()
    );
    match result {
        Ok(()) => vk::Result::SUCCESS,
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkBindImageMemory(
    _: vk::Device,
    image: vk::Image,
    memory: vk::DeviceMemory,
    offset: vk::DeviceSize,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (image, memory) = unsafe {
        (
            handles::get::<Resource, _>(image),
            handles::get::<Memory, _>(memory),
        )
    };
    let result = request!(
        vulkan::BindImageMemoryRequest {
            tag: (),
            image: vulkan::Image(image.id),
            memory: vulkan::DeviceMemory(memory.id),
            memory_offset: offset,
        },
        BindImageMemoryResponse::Success,
        |_response| ()
    );
    match result {
        Ok(()) => vk::Result::SUCCESS,
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkBindBufferMemory2(
    device: vk::Device,
    count: u32,
    infos: *const vk::BindBufferMemoryInfo,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let infos = unsafe { core::slice::from_raw_parts(infos, usize_from_u32(count)) };
    for info in infos {
        // SAFETY: guaranteed by the caller.
        let result =
            unsafe { vkBindBufferMemory(device, info.buffer, info.memory, info.memory_offset) };
        if result != vk::Result::SUCCESS {
            return result;
        }
    }
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkBindImageMemory2(
    device: vk::Device,
    count: u32,
    infos: *const vk::BindImageMemoryInfo,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let infos = unsafe { core::slice::from_raw_parts(infos, usize_from_u32(count)) };
    for info in infos {
        // SAFETY: guaranteed by the caller.
        let result =
            unsafe { vkBindImageMemory(device, info.image, info.memory, info.memory_offset) };
        if result != vk::Result::SUCCESS {
            return result;
        }
    }
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetImageSubresourceLayout(
    _: vk::Device,
    image: vk::Image,
    subresource: *const vk::ImageSubresource,
    layout: *mut vk::SubresourceLayout,
) {
    // SAFETY: guaranteed by the caller.
    let (image, subresource) = unsafe { (handles::get::<Resource, _>(image), &*subresource) };
    let result = request!(
        vulkan::GetImageSubresourceLayoutRequest {
            tag: (),
            image: vulkan::Image(image.id),
            aspect: vulkan::ImageAspectFlags(u64::from(subresource.aspect_mask.as_raw())),
            mip_level: subresource.mip_level,
            array_layer: subresource.array_layer,
        },
        GetImageSubresourceLayoutResponse::ImageSubresourceLayout,
        |response| vk::SubresourceLayout {
            offset: response.offset,
            size: response.size,
            row_pitch: response.row_pitch,
            array_pitch: response.array_pitch,
            depth_pitch: response.depth_pitch,
        }
    );
    // The function can't fail. An error is only possible if the device is lost.
    // SAFETY: guaranteed by the caller.
    unsafe { *layout = result.unwrap_or_default() };
}

/// Converts a `VkImageSubresourceRange` to the interface.
pub fn subresource_range(range: &vk::ImageSubresourceRange) -> vulkan::ImageSubresourceRange {
    vulkan::ImageSubresourceRange {
        aspect_mask: vulkan::ImageAspectFlags(u64::from(range.aspect_mask.as_raw())),
        base_mip_level: range.base_mip_level,
        level_count: range.level_count,
        base_array_layer: range.base_array_layer,
        layer_count: range.layer_count,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateBufferView(
    device: vk::Device,
    info: *const vk::BufferViewCreateInfo,
    _: *const vk::AllocationCallbacks,
    view: *mut vk::BufferView,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (device, info) = unsafe { (handles::get::<Device, _>(device), &*info) };
    let Some(format) = interface_format(info.format) else {
        return vk::Result::ERROR_FORMAT_NOT_SUPPORTED;
    };
    let result = request!(
        vulkan::CreateBufferViewRequest {
            tag: (),
            device: vulkan::Device(device.id),
            // SAFETY: guaranteed by the caller.
            buffer: vulkan::Buffer(unsafe { handles::get::<Resource, _>(info.buffer) }.id),
            format,
            offset: info.offset,
            range: info.range,
        },
        CreateBufferViewResponse::BufferViewCreated,
        |response| response.buffer_view.0
    );
    store_object!(result, view)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateImageView(
    device: vk::Device,
    info: *const vk::ImageViewCreateInfo,
    _: *const vk::AllocationCallbacks,
    view: *mut vk::ImageView,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (device, info) = unsafe { (handles::get::<Device, _>(device), &*info) };
    // `VkImageViewUsageCreateInfo` can be ignored, as it only restricts the usage.
    let (Some(format), Ok(view_type)) = (
        interface_format(info.format),
        u64::try_from(info.view_type.as_raw()),
    ) else {
        return vk::Result::ERROR_FORMAT_NOT_SUPPORTED;
    };
    let result = request!(
        vulkan::CreateImageViewRequest {
            tag: (),
            device: vulkan::Device(device.id),
            // SAFETY: guaranteed by the caller.
            image: vulkan::Image(unsafe { handles::get::<Resource, _>(info.image) }.id),
            view_type: vulkan::ImageViewType(view_type),
            format,
            components: vulkan::ComponentMapping {
                r: vulkan::ComponentSwizzle(u64_from_enum(info.components.r.as_raw())),
                g: vulkan::ComponentSwizzle(u64_from_enum(info.components.g.as_raw())),
                b: vulkan::ComponentSwizzle(u64_from_enum(info.components.b.as_raw())),
                a: vulkan::ComponentSwizzle(u64_from_enum(info.components.a.as_raw())),
            },
            subresource_range: subresource_range(&info.subresource_range),
        },
        CreateImageViewResponse::ImageViewCreated,
        |response| response.image_view.0
    );
    store_object!(result, view)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateSampler(
    device: vk::Device,
    info: *const vk::SamplerCreateInfo,
    _: *const vk::AllocationCallbacks,
    sampler: *mut vk::Sampler,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (device, info) = unsafe { (handles::get::<Device, _>(device), &*info) };
    let result = request!(
        vulkan::CreateSamplerRequest {
            tag: (),
            device: vulkan::Device(device.id),
            mag_filter: vulkan::Filter(u64_from_enum(info.mag_filter.as_raw())),
            min_filter: vulkan::Filter(u64_from_enum(info.min_filter.as_raw())),
            mipmap_mode: vulkan::SamplerMipmapMode(u64_from_enum(info.mipmap_mode.as_raw())),
            address_mode_u: vulkan::SamplerAddressMode(u64_from_enum(info.address_mode_u.as_raw())),
            address_mode_v: vulkan::SamplerAddressMode(u64_from_enum(info.address_mode_v.as_raw())),
            address_mode_w: vulkan::SamplerAddressMode(u64_from_enum(info.address_mode_w.as_raw())),
            mip_lod_bias: info.mip_lod_bias,
            max_anisotropy: (info.anisotropy_enable == vk::TRUE).then_some(info.max_anisotropy),
            compare_op: (info.compare_enable == vk::TRUE)
                .then(|| vulkan::CompareOp(u64_from_enum(info.compare_op.as_raw()))),
            min_lod: info.min_lod,
            max_lod: info.max_lod,
            border_color: vulkan::BorderColor(u64_from_enum(info.border_color.as_raw())),
            unnormalized_coordinates: info.unnormalized_coordinates == vk::TRUE,
        },
        CreateSamplerResponse::SamplerCreated,
        |response| response.sampler.0
    );
    store_object!(result, sampler)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateSamplerYcbcrConversion(
    _: vk::Device,
    _: *const vk::SamplerYcbcrConversionCreateInfo,
    _: *const vk::AllocationCallbacks,
    _: *mut vk::SamplerYcbcrConversion,
) -> vk::Result {
    // The `samplerYcbcrConversion` feature is never supported.
    panic!("vkCreateSamplerYcbcrConversion isn't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroySamplerYcbcrConversion(
    _: vk::Device,
    conversion: vk::SamplerYcbcrConversion,
    _: *const vk::AllocationCallbacks,
) {
    // Only null handles can exist, as creating a conversion isn't supported.
    assert_eq!(conversion, vk::SamplerYcbcrConversion::null());
}
