// Copyright 2027  Pierre Krieger

//! Displays, surfaces, and swapchains.
//!
//! The interface has displays, each with a single plane, and creates swapchains directly from a
//! display mode. The library exposes them through `VK_KHR_display`, `VK_KHR_surface`, and
//! `VK_KHR_swapchain`:
//!
//! - A `VkDisplayKHR` is the index of a display of the physical device, plus one.
//! - A `VkDisplayModeKHR` is the display mode of the interface, plus one.
//! - Display `n` has a single plane, whose index is `n`.
//! - A `VkSurfaceKHR` designates a display mode, and surfaces can only be created with
//!   `vkCreateDisplayPlaneSurfaceKHR`.

use crate::{
    bindings::vulkan,
    device::{Device, Queue},
    handles,
    instance::{PhysicalDevice, enumerate},
    pipelines::slice,
    resources::{Object, Resource, concurrent_families, interface_format},
    transport::request,
    util::usize_from_u32,
};
use alloc::{string::String, vec::Vec};
use ash::vk;

/// Display of a physical device.
pub struct Display {
    /// Name of the display, with a terminating zero, as `vkGetPhysicalDeviceDisplayPropertiesKHR`
    /// returns a pointer to it.
    name: String,
    /// In millimeters.
    physical_dimensions: vk::Extent2D,
    /// In pixels.
    physical_resolution: vk::Extent2D,
    /// Modes of the display, the first one being the preferred one.
    modes: Vec<vk::DisplayModePropertiesKHR>,
}

// SAFETY: the structures don't contain any pointer.
unsafe impl Send for Display {}
// SAFETY: the structures don't contain any pointer.
unsafe impl Sync for Display {}

/// Object designated by a `VkSurfaceKHR`.
struct Surface {
    /// Display mode in the interface.
    display_mode: u32,
    /// Size of the visible region of the display mode.
    extent: vk::Extent2D,
}

/// Object designated by a `VkSwapchainKHR`.
struct Swapchain {
    /// Identifier of the swapchain in the interface.
    id: u64,
    /// Images of the swapchain, which are destroyed at the same time as the swapchain.
    images: Vec<vk::Image>,
}

/// Returns the displays of a physical device, as indicated by the interface. Returns an empty
/// list if the interface returns an error.
pub fn displays(physical_device: u32) -> Vec<Display> {
    request!(
        vulkan::EnumerateDisplaysRequest {
            tag: (),
            physical_device: vulkan::PhysicalDevice(physical_device),
        },
        EnumerateDisplaysResponse::Displays,
        |response| response
            .displays
            .into_iter()
            .map(|display| Display {
                name: alloc::format!("{}\0", display.display_name.replace('\0', "")),
                physical_dimensions: vk::Extent2D {
                    width: display.physical_dimensions.width,
                    height: display.physical_dimensions.height,
                },
                physical_resolution: vk::Extent2D {
                    width: display.physical_resolution.width,
                    height: display.physical_resolution.height,
                },
                modes: display
                    .modes
                    .into_iter()
                    .map(|mode| vk::DisplayModePropertiesKHR {
                        display_mode: vk::Handle::from_raw(u64::from(mode.display_mode.0) + 1),
                        parameters: vk::DisplayModeParametersKHR {
                            visible_region: vk::Extent2D {
                                width: mode.visible_region.width,
                                height: mode.visible_region.height,
                            },
                            refresh_rate: mode.refresh_rate,
                        },
                    })
                    .collect::<Vec<_>>(),
            })
            .collect::<Vec<_>>()
    )
    .unwrap_or_default()
}

/// Asks the interface for the capabilities of a swapchain that uses a surface.
///
/// # Safety
///
/// The handles must be valid, and the surface must not be destroyed during the lifetime `'a`.
unsafe fn swapchain_capabilities<'a>(
    physical_device: vk::PhysicalDevice,
    surface: vk::SurfaceKHR,
) -> Result<(&'a Surface, vulkan::SwapchainCapabilities), vk::Result> {
    // SAFETY: guaranteed by the caller.
    let (physical_device, surface) = unsafe {
        (
            handles::get::<PhysicalDevice, _>(physical_device),
            handles::get::<Surface, _>(surface),
        )
    };
    let capabilities = request!(
        vulkan::GetSwapchainCapabilitiesRequest {
            tag: (),
            physical_device: vulkan::PhysicalDevice(physical_device.index),
            display_mode: vulkan::DisplayMode(surface.display_mode),
        },
        GetSwapchainCapabilitiesResponse::SwapchainCapabilities,
        |capabilities| capabilities
    )?;
    Ok((surface, capabilities))
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceDisplayPropertiesKHR(
    physical_device: vk::PhysicalDevice,
    count: *mut u32,
    properties: *mut vk::DisplayPropertiesKHR<'_>,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    let list = (1..)
        .zip(&physical_device.displays)
        .map(|(handle, display)| vk::DisplayPropertiesKHR {
            display: vk::Handle::from_raw(handle),
            display_name: display.name.as_ptr().cast(),
            physical_dimensions: display.physical_dimensions,
            physical_resolution: display.physical_resolution,
            supported_transforms: vk::SurfaceTransformFlagsKHR::IDENTITY,
            plane_reorder_possible: vk::FALSE,
            persistent_content: vk::FALSE,
            _marker: core::marker::PhantomData,
        })
        .collect::<Vec<_>>();
    // SAFETY: guaranteed by the caller.
    unsafe { enumerate(&list, count, properties) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceDisplayPlanePropertiesKHR(
    physical_device: vk::PhysicalDevice,
    count: *mut u32,
    properties: *mut vk::DisplayPlanePropertiesKHR,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    let list = (1..)
        .take(physical_device.displays.len())
        .map(|handle| vk::DisplayPlanePropertiesKHR {
            current_display: vk::Handle::from_raw(handle),
            current_stack_index: 0,
        })
        .collect::<Vec<_>>();
    // SAFETY: guaranteed by the caller.
    unsafe { enumerate(&list, count, properties) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetDisplayPlaneSupportedDisplaysKHR(
    physical_device: vk::PhysicalDevice,
    plane_index: u32,
    count: *mut u32,
    displays: *mut vk::DisplayKHR,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    let list = if usize_from_u32(plane_index) < physical_device.displays.len() {
        alloc::vec![vk::Handle::from_raw(u64::from(plane_index) + 1)]
    } else {
        Vec::new()
    };
    // SAFETY: guaranteed by the caller.
    unsafe { enumerate(&list, count, displays) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetDisplayModePropertiesKHR(
    physical_device: vk::PhysicalDevice,
    display_handle: vk::DisplayKHR,
    count: *mut u32,
    properties: *mut vk::DisplayModePropertiesKHR,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    let Some(display) = vk::Handle::as_raw(display_handle)
        .checked_sub(1)
        .and_then(crate::util::usize_from_u64)
        .and_then(|index| physical_device.displays.get(index))
    else {
        panic!("invalid VkDisplayKHR")
    };
    // SAFETY: guaranteed by the caller.
    unsafe { enumerate(&display.modes, count, properties) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateDisplayModeKHR(
    _: vk::PhysicalDevice,
    _: vk::DisplayKHR,
    _: *const vk::DisplayModeCreateInfoKHR<'_>,
    _: *const vk::AllocationCallbacks<'_>,
    _: *mut vk::DisplayModeKHR,
) -> vk::Result {
    // The interface can't create display modes.
    vk::Result::ERROR_INITIALIZATION_FAILED
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetDisplayPlaneCapabilitiesKHR(
    physical_device: vk::PhysicalDevice,
    mode: vk::DisplayModeKHR,
    _: u32,
    capabilities: *mut vk::DisplayPlaneCapabilitiesKHR,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let physical_device = unsafe { handles::get::<PhysicalDevice, _>(physical_device) };
    let Some(extent) = physical_device
        .displays
        .iter()
        .flat_map(|display| &display.modes)
        .find(|properties| properties.display_mode == mode)
        .map(|properties| properties.parameters.visible_region)
    else {
        panic!("invalid VkDisplayModeKHR")
    };
    // Images always cover the entire plane.
    // SAFETY: guaranteed by the caller.
    unsafe {
        *capabilities = vk::DisplayPlaneCapabilitiesKHR {
            supported_alpha: vk::DisplayPlaneAlphaFlagsKHR::OPAQUE,
            min_src_position: vk::Offset2D::default(),
            max_src_position: vk::Offset2D::default(),
            min_src_extent: extent,
            max_src_extent: extent,
            min_dst_position: vk::Offset2D::default(),
            max_dst_position: vk::Offset2D::default(),
            min_dst_extent: extent,
            max_dst_extent: extent,
        };
    }
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateDisplayPlaneSurfaceKHR(
    instance: vk::Instance,
    info: *const vk::DisplaySurfaceCreateInfoKHR<'_>,
    _: *const vk::AllocationCallbacks<'_>,
    surface: *mut vk::SurfaceKHR,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let info = unsafe { &*info };
    // The size of the images is always the visible region of the display mode, so the extent of
    // the create info is ignored.
    let Some(display_mode) = vk::Handle::as_raw(info.display_mode)
        .checked_sub(1)
        .and_then(|mode| u32::try_from(mode).ok())
    else {
        panic!("invalid VkDisplayModeKHR")
    };
    // SAFETY: guaranteed by the caller.
    let extent = unsafe { crate::instance::physical_devices(instance) }
        .flat_map(|physical_device| &physical_device.displays)
        .flat_map(|display| &display.modes)
        .find(|properties| properties.display_mode == info.display_mode)
        .map(|properties| properties.parameters.visible_region)
        .unwrap_or(info.image_extent);
    // SAFETY: guaranteed by the caller.
    unsafe {
        *surface = handles::into_handle(Surface {
            display_mode,
            extent,
        });
    }
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroySurfaceKHR(
    _: vk::Instance,
    surface: vk::SurfaceKHR,
    _: *const vk::AllocationCallbacks<'_>,
) {
    // SAFETY: guaranteed by the caller.
    let _ = unsafe { handles::take::<Surface, _>(surface) };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSurfaceSupportKHR(
    physical_device: vk::PhysicalDevice,
    queue_family_index: u32,
    surface: vk::SurfaceKHR,
    supported: *mut vk::Bool32,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    match unsafe { swapchain_capabilities(physical_device, surface) } {
        Ok((_, capabilities)) => {
            let value = if capabilities
                .queue_family_indices
                .contains(&queue_family_index)
            {
                vk::TRUE
            } else {
                vk::FALSE
            };
            // SAFETY: guaranteed by the caller.
            unsafe { *supported = value };
            vk::Result::SUCCESS
        }
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSurfaceCapabilitiesKHR(
    physical_device: vk::PhysicalDevice,
    surface: vk::SurfaceKHR,
    out: *mut vk::SurfaceCapabilitiesKHR,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    match unsafe { swapchain_capabilities(physical_device, surface) } {
        Ok((surface, capabilities)) => {
            // SAFETY: guaranteed by the caller.
            unsafe {
                *out = vk::SurfaceCapabilitiesKHR {
                    min_image_count: capabilities.min_image_count,
                    max_image_count: capabilities.max_image_count,
                    current_extent: surface.extent,
                    min_image_extent: surface.extent,
                    max_image_extent: surface.extent,
                    max_image_array_layers: 1,
                    supported_transforms: vk::SurfaceTransformFlagsKHR::IDENTITY,
                    current_transform: vk::SurfaceTransformFlagsKHR::IDENTITY,
                    supported_composite_alpha: vk::CompositeAlphaFlagsKHR::OPAQUE,
                    supported_usage_flags: vk::ImageUsageFlags::from_raw(
                        u32::try_from(capabilities.supported_usage_flags.0).unwrap_or(0),
                    ),
                };
            }
            vk::Result::SUCCESS
        }
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSurfaceCapabilities2KHR(
    physical_device: vk::PhysicalDevice,
    info: *const vk::PhysicalDeviceSurfaceInfo2KHR<'_>,
    capabilities: *mut vk::SurfaceCapabilities2KHR<'_>,
) -> vk::Result {
    // The structures of the `pNext` chains aren't supported, and are ignored.
    // SAFETY: guaranteed by the caller.
    unsafe {
        vkGetPhysicalDeviceSurfaceCapabilitiesKHR(
            physical_device,
            (*info).surface,
            &raw mut (*capabilities).surface_capabilities,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSurfaceFormatsKHR(
    physical_device: vk::PhysicalDevice,
    surface: vk::SurfaceKHR,
    count: *mut u32,
    formats: *mut vk::SurfaceFormatKHR,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    match unsafe { swapchain_capabilities(physical_device, surface) } {
        Ok((_, capabilities)) => {
            let list = capabilities
                .formats
                .iter()
                .filter_map(|format| i32::try_from(format.0).ok())
                .map(|format| vk::SurfaceFormatKHR {
                    format: vk::Format::from_raw(format),
                    color_space: vk::ColorSpaceKHR::SRGB_NONLINEAR,
                })
                .collect::<Vec<_>>();
            // SAFETY: guaranteed by the caller.
            unsafe { enumerate(&list, count, formats) }
        }
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSurfaceFormats2KHR(
    physical_device: vk::PhysicalDevice,
    info: *const vk::PhysicalDeviceSurfaceInfo2KHR<'_>,
    count: *mut u32,
    formats: *mut vk::SurfaceFormat2KHR<'_>,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let surface = unsafe { (*info).surface };
    if formats.is_null() {
        // SAFETY: guaranteed by the caller.
        return unsafe {
            vkGetPhysicalDeviceSurfaceFormatsKHR(
                physical_device,
                surface,
                count,
                core::ptr::null_mut(),
            )
        };
    }
    // SAFETY: guaranteed by the caller.
    let mut list = alloc::vec![vk::SurfaceFormatKHR::default(); usize_from_u32(unsafe { *count })];
    // SAFETY: guaranteed by the caller.
    let result = unsafe {
        vkGetPhysicalDeviceSurfaceFormatsKHR(physical_device, surface, count, list.as_mut_ptr())
    };
    if result == vk::Result::SUCCESS || result == vk::Result::INCOMPLETE {
        // SAFETY: guaranteed by the caller.
        for (index, format) in list
            .iter()
            .take(usize_from_u32(unsafe { *count }))
            .enumerate()
        {
            // SAFETY: guaranteed by the caller. The `pNext` chain is left untouched.
            unsafe { (*formats.add(index)).surface_format = *format };
        }
    }
    result
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSurfacePresentModesKHR(
    _: vk::PhysicalDevice,
    _: vk::SurfaceKHR,
    count: *mut u32,
    modes: *mut vk::PresentModeKHR,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    unsafe { enumerate(&[vk::PresentModeKHR::FIFO], count, modes) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateSwapchainKHR(
    device: vk::Device,
    info: *const vk::SwapchainCreateInfoKHR<'_>,
    _: *const vk::AllocationCallbacks<'_>,
    swapchain: *mut vk::SwapchainKHR,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (device, info) = unsafe { (handles::get::<Device, _>(device), &*info) };
    // SAFETY: guaranteed by the caller.
    let surface = unsafe { handles::get::<Surface, _>(info.surface) };
    let Some(image_format) = interface_format(info.image_format) else {
        return vk::Result::ERROR_FORMAT_NOT_SUPPORTED;
    };
    // SAFETY: guaranteed by the caller.
    let old_swapchain = unsafe { handles::get_or_null::<Swapchain, _>(info.old_swapchain) }
        .map(|old| vulkan::Swapchain(old.id));
    // TODO: the present mode, the composite alpha, the transform, the clipping, and the number of
    // array layers are ignored, as the interface only supports one value of each
    let result = request!(
        vulkan::CreateSwapchainRequest {
            tag: (),
            device: vulkan::Device(device.id),
            display_mode: vulkan::DisplayMode(surface.display_mode),
            min_image_count: info.min_image_count,
            image_format,
            image_usage: vulkan::ImageUsageFlags(u64::from(info.image_usage.as_raw())),
            // SAFETY: guaranteed by the caller.
            concurrent_queue_families: unsafe {
                concurrent_families(
                    info.image_sharing_mode,
                    info.queue_family_index_count,
                    info.p_queue_family_indices,
                )
            },
            old_swapchain,
        },
        CreateSwapchainResponse::SwapchainCreated,
        |response| Swapchain {
            id: response.swapchain.0,
            images: response
                .images
                .into_iter()
                .map(|image| {
                    handles::into_handle(Resource {
                        id: image.0,
                        // The images are already bound to memory.
                        requirements: vk::MemoryRequirements::default(),
                    })
                })
                .collect::<Vec<_>>(),
        }
    );
    match result {
        Ok(object) => {
            // SAFETY: guaranteed by the caller.
            unsafe { *swapchain = handles::into_handle(object) };
            vk::Result::SUCCESS
        }
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroySwapchainKHR(
    _: vk::Device,
    swapchain: vk::SwapchainKHR,
    _: *const vk::AllocationCallbacks<'_>,
) {
    // SAFETY: guaranteed by the caller.
    let Some(swapchain) = (unsafe { handles::take::<Swapchain, _>(swapchain) }) else {
        return;
    };
    for image in swapchain.images {
        // The images are destroyed by the interface at the same time as the swapchain.
        // SAFETY: the images belong to the swapchain.
        let _ = unsafe { handles::take::<Resource, _>(image) };
    }
    crate::transport::destroy(swapchain.id);
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetSwapchainImagesKHR(
    _: vk::Device,
    swapchain: vk::SwapchainKHR,
    count: *mut u32,
    images: *mut vk::Image,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let swapchain = unsafe { handles::get::<Swapchain, _>(swapchain) };
    // SAFETY: guaranteed by the caller.
    unsafe { enumerate(&swapchain.images, count, images) }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkAcquireNextImageKHR(
    _: vk::Device,
    swapchain: vk::SwapchainKHR,
    _timeout: u64,
    semaphore: vk::Semaphore,
    fence: vk::Fence,
    image_index: *mut u32,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (swapchain, semaphore, fence) = unsafe {
        (
            handles::get::<Swapchain, _>(swapchain),
            handles::get_or_null::<Object, _>(semaphore),
            handles::get_or_null::<Object, _>(fence),
        )
    };
    // TODO: the interface has no timeout, so this always waits until an image is available,
    // even if the timeout is 0
    let result = request!(
        vulkan::AcquireNextImageRequest {
            tag: (),
            swapchain: vulkan::Swapchain(swapchain.id),
            semaphore: semaphore.map(|semaphore| vulkan::Semaphore(semaphore.id)),
            fence: fence.map(|fence| vulkan::Fence(fence.id)),
        },
        AcquireNextImageResponse::NextImageAcquired,
        |response| response.image_index
    );
    match result {
        Ok(index) => {
            // SAFETY: guaranteed by the caller.
            unsafe { *image_index = index };
            vk::Result::SUCCESS
        }
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkAcquireNextImage2KHR(
    device: vk::Device,
    info: *const vk::AcquireNextImageInfoKHR<'_>,
    image_index: *mut u32,
) -> vk::Result {
    // There is a single physical device per device, so the device mask is ignored.
    // SAFETY: guaranteed by the caller.
    let info = unsafe { &*info };
    // SAFETY: guaranteed by the caller.
    unsafe {
        vkAcquireNextImageKHR(
            device,
            info.swapchain,
            info.timeout,
            info.semaphore,
            info.fence,
            image_index,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkQueuePresentKHR(
    queue: vk::Queue,
    info: *const vk::PresentInfoKHR<'_>,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (queue, info) = unsafe { (handles::get::<Queue, _>(queue), &*info) };
    // SAFETY: guaranteed by the caller.
    let (wait_semaphores, swapchains, image_indices) = unsafe {
        (
            slice(info.p_wait_semaphores, info.wait_semaphore_count),
            slice(info.p_swapchains, info.swapchain_count),
            slice(info.p_image_indices, info.swapchain_count),
        )
    };
    // The semaphores are waited for before presenting the first image, and the other images are
    // presented afterwards, in order.
    let mut wait_semaphores = wait_semaphores
        .iter()
        // SAFETY: guaranteed by the caller.
        .map(|semaphore| vulkan::Semaphore(unsafe { handles::get::<Object, _>(*semaphore) }.id))
        .collect::<Vec<_>>();
    let mut overall = vk::Result::SUCCESS;
    for (index, (swapchain, image_index)) in swapchains.iter().zip(image_indices).enumerate() {
        // SAFETY: guaranteed by the caller.
        let swapchain = unsafe { handles::get::<Swapchain, _>(*swapchain) };
        let result = request!(
            vulkan::QueuePresentRequest {
                tag: (),
                device: vulkan::Device(queue.device),
                queue_family_index: queue.family_index,
                queue_index: queue.index,
                wait_semaphores: core::mem::take(&mut wait_semaphores),
                swapchain: vulkan::Swapchain(swapchain.id),
                image_index: *image_index,
            },
            QueuePresentResponse::Success,
            |_response| ()
        );
        let result = match result {
            Ok(()) => vk::Result::SUCCESS,
            Err(err) => err,
        };
        if !info.p_results.is_null() {
            // SAFETY: guaranteed by the caller.
            unsafe { *info.p_results.add(index) = result };
        }
        if overall == vk::Result::SUCCESS {
            overall = result;
        }
    }
    overall
}
