// Copyright 2026  Pierre Krieger

//! Chooses the GPU and the display, and creates the device that everything uses.

use crate::{fatal_error, next_response, request, vulkan};
use alloc::{borrow::ToOwned as _, collections::BTreeSet, string::String, vec::Vec};

/// See [`Gpu::new`].
pub struct Gpu {
    /// Device shared between the compositor and all the clients. It has one or two queues per queue
    /// family, and all the features are enabled.
    pub device: vulkan::Device,
    /// Queue family that the compositor uses.
    pub queue_family_index: u32,
    /// Queue of [`Gpu::queue_family_index`] that the compositor uses. The clients always use the
    /// queue 0 of each family.
    pub queue_index: u32,
    /// Response to send to the clients that ask for the list of physical devices. It only contains
    /// the physical device of [`Gpu::device`], and one queue per family.
    pub physical_devices: Vec<u8>,
    /// Names of the features of the physical device.
    pub features: BTreeSet<String>,
    /// Number of queue families of the physical device.
    pub num_queue_families: u32,
    /// Memory types of the physical device.
    pub memory_types: Vec<vulkan::MemoryType>,
    /// Mode of the display to use.
    pub display_mode: vulkan::DisplayMode,
    /// In thousandths of a hertz.
    pub refresh_rate: u32,
    /// Size of the screen in pixels.
    pub screen_size: [f32; 2],
    /// Same as [`Gpu::screen_size`].
    pub screen_extent: vulkan::Extent2d,
    /// What the swapchains of the display support.
    pub capabilities: vulkan::SwapchainCapabilities,
}

impl Gpu {
    /// Uses the preferred GPU and the preferred display. Stops the program if there is none.
    pub fn new() -> Self {
        // The clients also use 0 as the index of the physical device.
        let physical_device = vulkan::PhysicalDevice(0);

        vulkan::emit_enumerate_physical_devices_request_with_id(
            0,
            &vulkan::EnumeratePhysicalDevicesRequest { tag: () },
        );
        let response = next_response();
        let mut physical_devices = match vulkan::EnumeratePhysicalDevicesResponse::decode(&response)
        {
            Ok(vulkan::EnumeratePhysicalDevicesResponse::PhysicalDevices(devices)) => devices,
            response => fatal_error(&format!("failed to enumerate the GPUs: {response:?}")),
        };
        physical_devices.physical_devices.truncate(1);
        let Some(properties) = physical_devices.physical_devices.first_mut() else {
            fatal_error("no GPU found")
        };

        vulkan::emit_enumerate_displays_request_with_id(
            0,
            &vulkan::EnumerateDisplaysRequest {
                tag: (),
                physical_device: physical_device.clone(),
            },
        );
        let response = next_response();
        let displays = match vulkan::EnumerateDisplaysResponse::decode(&response) {
            Ok(vulkan::EnumerateDisplaysResponse::Displays(displays)) => displays.displays,
            response => fatal_error(&format!("failed to enumerate the displays: {response:?}")),
        };
        // TODO: use all the displays
        let Some(display) = displays.first() else {
            fatal_error("no display found")
        };
        let display_mode = &display.modes[0];
        let screen_extent = display_mode.visible_region.clone();
        let (Ok(width), Ok(height)) = (
            u16::try_from(screen_extent.width),
            u16::try_from(screen_extent.height),
        ) else {
            // No GPU supports such large images.
            fatal_error("the display is too large")
        };
        let screen_size = [f32::from(width), f32::from(height)];

        let capabilities = request!(
            emit_get_swapchain_capabilities_request_with_id,
            GetSwapchainCapabilitiesResponse::SwapchainCapabilities,
            vulkan::GetSwapchainCapabilitiesRequest {
                tag: (),
                physical_device: physical_device.clone(),
                display_mode: display_mode.display_mode.clone(),
            }
        )
        .unwrap_or_else(|err| {
            fatal_error(&format!(
                "failed to get information about the display: {err}"
            ))
        });
        let Some((queue_family_index, queue_family)) = (0u32..)
            .zip(&properties.queue_families)
            .find(|(index, family)| {
                // VK_QUEUE_GRAPHICS_BIT
                family.queue_flags & 0x1 != 0 && capabilities.queue_family_indices.contains(index)
            })
        else {
            fatal_error("the GPU can't both draw and display images")
        };
        // If possible, the compositor has its own queue, so that it doesn't have to wait for the
        // clients.
        let queue_index = queue_family.queue_count.min(2) - 1;

        let device = request!(
            emit_create_device_request_with_id,
            CreateDeviceResponse::DeviceCreated,
            vulkan::CreateDeviceRequest {
                tag: (),
                physical_device,
                queues: (0u32..)
                    .zip(&properties.queue_families)
                    .map(|(index, _)| vulkan::DeviceQueueCreateInfo {
                        queue_family_index: index,
                        queue_priorities: if index == queue_family_index && queue_index == 1 {
                            vec![0.5, 1.0]
                        } else {
                            vec![0.5]
                        },
                    })
                    .collect::<Vec<_>>(),
                enabled_features: properties.features.clone(),
            }
        )
        .unwrap_or_else(|err| fatal_error(&format!("failed to use the GPU: {err}")))
        .device;

        for family in &mut properties.queue_families {
            family.queue_count = 1;
        }
        let features = properties
            .features
            .iter()
            .map(|feature| (*feature).to_owned())
            .collect::<BTreeSet<_>>();
        let Ok(num_queue_families) = u32::try_from(properties.queue_families.len()) else {
            // The indices of the families are on 32 bits.
            unreachable!()
        };
        let memory_types = properties.memory_types.clone();
        let mut encoded_physical_devices = Vec::new();
        physical_devices.encode_into(|bytes| encoded_physical_devices.extend_from_slice(bytes));

        Gpu {
            device,
            queue_family_index,
            queue_index,
            physical_devices: encoded_physical_devices,
            features,
            num_queue_families,
            memory_types,
            display_mode: display_mode.display_mode.clone(),
            refresh_rate: display_mode.refresh_rate,
            screen_size,
            screen_extent,
            capabilities,
        }
    }
}
