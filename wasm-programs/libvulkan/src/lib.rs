// Copyright 2027  Pierre Krieger

//! Implementation of the Vulkan API on top of the `vulkan` interface.
//!
//! Programs written in C or C++, such as ANGLE, link to the static library that this crate
//! produces, and call the Vulkan functions as usual. All the functions are exported under their
//! usual names, and [`vkGetInstanceProcAddr`] and [`vkGetDeviceProcAddr`] return them as well.
//!
//! # Supported API
//!
//! The library implements Vulkan 1.1, the instance extensions `VK_KHR_display`,
//! `VK_KHR_get_surface_capabilities2`, and `VK_KHR_surface`, and the device extensions
//! `VK_KHR_dynamic_rendering`, `VK_KHR_image_format_list`, `VK_KHR_swapchain`, and, if the GPU
//! supports it, `VK_EXT_provoking_vertex`. The differences with a regular driver come from the
//! `vulkan` interface:
//!
//! - No memory type is host-coherent. Mapping memory gives access to a copy of the memory that
//!   lives in the memory of the program. `vkFlushMappedMemoryRanges` sends the modified data, and
//!   `vkInvalidateMappedMemoryRanges` retrieves the content of the memory.
//! - Render passes and framebuffers aren't supported. Programs must use dynamic rendering instead.
//! - Events never block. Waiting for events is a pipeline barrier.
//! - Surfaces can only be created from a display, with `vkCreateDisplayPlaneSurfaceKHR`. Each
//!   display has a single plane, and the images of a swapchain always cover the entire display.
//!   The only present mode is `VK_PRESENT_MODE_FIFO_KHR`.
//!
//! The Vulkan functions assume that the program follows the rules of the specification called
//! "valid usage". Violating them leads to unpredictable consequences, including crashes.
//!
//! # Messages
//!
//! Most Vulkan functions send a request on the `vulkan` interface then wait for its response.
//! Recording a command buffer happens entirely in the program, and the command buffer is sent in
//! `vkEndCommandBuffer`.

#![allow(non_snake_case)]
// The Vulkan functions are called through pointers, and their safety requirements are those of the
// Vulkan specification.
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

mod commands;
mod device;
mod handles;
mod instance;
mod pipelines;
mod proc_addr;
mod resources;
mod sync;
mod tests;
mod transport;
mod util;
mod wsi;

pub use proc_addr::{vkGetDeviceProcAddr, vkGetInstanceProcAddr};

mod bindings {
    interface_bindings::interface_bindings!("../../interfaces/vulkan.cddl");
}
