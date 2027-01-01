// Copyright 2027  Pierre Krieger

//! Surfaces and swapchains.
//!
//! TODO: they aren't supported yet. `VK_KHR_surface` and `VK_KHR_swapchain` aren't advertised,
//! and these functions only exist because programs such as ANGLE refer to them

use ash::vk;

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroySurfaceKHR(
    _: vk::Instance,
    surface: vk::SurfaceKHR,
    _: *const vk::AllocationCallbacks,
) {
    // Only null handles can exist, as surfaces can't be created.
    assert_eq!(surface, vk::SurfaceKHR::null());
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSurfaceSupportKHR(
    _: vk::PhysicalDevice,
    _: u32,
    _: vk::SurfaceKHR,
    _: *mut vk::Bool32,
) -> vk::Result {
    panic!("surfaces aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSurfaceCapabilitiesKHR(
    _: vk::PhysicalDevice,
    _: vk::SurfaceKHR,
    _: *mut vk::SurfaceCapabilitiesKHR,
) -> vk::Result {
    panic!("surfaces aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSurfaceFormatsKHR(
    _: vk::PhysicalDevice,
    _: vk::SurfaceKHR,
    _: *mut u32,
    _: *mut vk::SurfaceFormatKHR,
) -> vk::Result {
    panic!("surfaces aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSurfaceCapabilities2KHR(
    _: vk::PhysicalDevice,
    _: *const vk::PhysicalDeviceSurfaceInfo2KHR<'_>,
    _: *mut vk::SurfaceCapabilities2KHR<'_>,
) -> vk::Result {
    panic!("surfaces aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSurfaceFormats2KHR(
    _: vk::PhysicalDevice,
    _: *const vk::PhysicalDeviceSurfaceInfo2KHR<'_>,
    _: *mut u32,
    _: *mut vk::SurfaceFormat2KHR<'_>,
) -> vk::Result {
    panic!("surfaces aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetPhysicalDeviceSurfacePresentModesKHR(
    _: vk::PhysicalDevice,
    _: vk::SurfaceKHR,
    _: *mut u32,
    _: *mut vk::PresentModeKHR,
) -> vk::Result {
    panic!("surfaces aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateSwapchainKHR(
    _: vk::Device,
    _: *const vk::SwapchainCreateInfoKHR,
    _: *const vk::AllocationCallbacks,
    _: *mut vk::SwapchainKHR,
) -> vk::Result {
    panic!("swapchains aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroySwapchainKHR(
    _: vk::Device,
    swapchain: vk::SwapchainKHR,
    _: *const vk::AllocationCallbacks,
) {
    // Only null handles can exist, as swapchains can't be created.
    assert_eq!(swapchain, vk::SwapchainKHR::null());
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetSwapchainImagesKHR(
    _: vk::Device,
    _: vk::SwapchainKHR,
    _: *mut u32,
    _: *mut vk::Image,
) -> vk::Result {
    panic!("swapchains aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkAcquireNextImageKHR(
    _: vk::Device,
    _: vk::SwapchainKHR,
    _: u64,
    _: vk::Semaphore,
    _: vk::Fence,
    _: *mut u32,
) -> vk::Result {
    panic!("swapchains aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkQueuePresentKHR(
    _: vk::Queue,
    _: *const vk::PresentInfoKHR,
) -> vk::Result {
    panic!("swapchains aren't supported")
}
