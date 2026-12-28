// Copyright 2026  Pierre Krieger

//! For each GPU, writes data to the first half of a buffer, asks the GPU to copy it to the second
//! half, and reads it back. Then, shows an animation on each display with the first GPU. The outcomes
//! are reported through the `test` interface.

interface_bindings::interface_bindings!("../../interfaces/test.cddl");
interface_bindings::interface_bindings!("../../interfaces/vulkan.cddl");

#[link(wasm_import_module = "interface")]
unsafe extern "C" {
    /// Waits for a message, writes it to the `len` bytes starting at `ptr`, and returns its
    /// length. If the message is larger than `len`, nothing is written, and the same message is
    /// returned by the next call. See the documentation of the `program-mailbox` crate for the
    /// format of messages.
    fn wait_for_message(ptr: *mut u8, len: usize) -> usize;
}

/// Waits for the response to the only request that hasn't been answered yet.
fn next_response() -> Vec<u8> {
    let mut buffer = vec![0u8; 2048];
    loop {
        // SAFETY: the pointer and length designate a valid buffer.
        let len = unsafe { wait_for_message(buffer.as_mut_ptr(), buffer.len()) };
        if len > buffer.len() {
            buffer.resize(len, 0);
            continue;
        }
        let Ok(program_mailbox::Delivery {
            kind: program_mailbox::DeliveryKind::Response { .. },
            message,
            ..
        }) = program_mailbox::decode(&buffer[..len])
        else {
            // This program doesn't handle any interface, and `init` never terminates.
            unreachable!()
        };
        return message.to_vec();
    }
}

fn main() {
    vulkan::emit_enumerate_physical_devices_request_with_id(
        0,
        &vulkan::EnumeratePhysicalDevicesRequest { tag: () },
    );
    let response = next_response();
    let Ok(vulkan::EnumeratePhysicalDevicesResponse::PhysicalDevices(devices)) =
        vulkan::EnumeratePhysicalDevicesResponse::decode(&response)
    else {
        test::emit_hello_request_with_id(
            0,
            &test::HelloRequest("vulkan-test: failed to enumerate the GPUs"),
        );
        next_response();
        return;
    };

    for (index, properties) in (0..).zip(&devices.physical_devices) {
        let outcome = match test_device(vulkan::PhysicalDevice(index), properties) {
            Ok(()) => String::from("success"),
            Err(error) => format!("failure: {error}"),
        };
        test::emit_hello_request_with_id(
            0,
            &test::HelloRequest(&format!(
                "vulkan-test: {}: {outcome}",
                properties.device_name
            )),
        );
        next_response();
    }

    if devices.physical_devices.is_empty() {
        return;
    }
    vulkan::emit_enumerate_displays_request_with_id(
        0,
        &vulkan::EnumerateDisplaysRequest {
            tag: (),
            physical_device: vulkan::PhysicalDevice(0),
        },
    );
    let response = next_response();
    let Ok(vulkan::EnumerateDisplaysResponse::Displays(displays)) =
        vulkan::EnumerateDisplaysResponse::decode(&response)
    else {
        test::emit_hello_request_with_id(
            0,
            &test::HelloRequest("vulkan-test: failed to enumerate the displays"),
        );
        next_response();
        return;
    };
    for display in &displays.displays {
        let outcome = match test_display(&display.modes[0].display_mode) {
            Ok(()) => String::from("success"),
            Err(error) => format!("failure: {error}"),
        };
        test::emit_hello_request_with_id(
            0,
            &test::HelloRequest(&format!(
                "vulkan-test: {} ({}x{}): {outcome}",
                display.display_name,
                display.physical_resolution.width,
                display.physical_resolution.height,
            )),
        );
        next_response();
    }
}

/// Performs the test on the given GPU.
fn test_device(
    physical_device: vulkan::PhysicalDevice,
    properties: &vulkan::PhysicalDeviceProperties,
) -> Result<(), String> {
    vulkan::emit_create_device_request_with_id(
        0,
        &vulkan::CreateDeviceRequest {
            tag: (),
            physical_device,
            queues: vec![vulkan::DeviceQueueCreateInfo {
                queue_family_index: 0,
                queue_priorities: vec![1.0],
            }],
            enabled_features: vec![],
        },
    );
    let device = match vulkan::CreateDeviceResponse::decode(&next_response()) {
        Ok(vulkan::CreateDeviceResponse::DeviceCreated(created)) => created.device,
        response => return Err(format!("{response:?}")),
    };

    let data = (0..=255u8).cycle().take(65536).collect::<Vec<_>>();
    let half_size = u64::try_from(data.len()).unwrap_or_else(|_| unreachable!());

    vulkan::emit_create_buffer_request_with_id(
        0,
        &vulkan::CreateBufferRequest {
            tag: (),
            device: device.clone(),
            size: half_size * 2,
            // VK_BUFFER_USAGE_TRANSFER_SRC_BIT and VK_BUFFER_USAGE_TRANSFER_DST_BIT
            usage: vulkan::BufferUsageFlags(0x3),
            concurrent_queue_families: vec![],
        },
    );
    let (buffer, requirements) = match vulkan::CreateBufferResponse::decode(&next_response()) {
        Ok(vulkan::CreateBufferResponse::BufferCreated(created)) => {
            (created.buffer, created.memory_requirements)
        }
        response => return Err(format!("{response:?}")),
    };

    // Vulkan guarantees that there is always such a memory type.
    let Some((memory_type_index, _)) =
        (0..)
            .zip(&properties.memory_types)
            .find(|(index, memory_type)| {
                // VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT
                requirements.memory_type_bits & (1 << index) != 0
                    && memory_type.property_flags & 0x2 != 0
            })
    else {
        return Err(String::from("no memory type accessible by the CPU"));
    };
    vulkan::emit_allocate_memory_request_with_id(
        0,
        &vulkan::AllocateMemoryRequest {
            tag: (),
            device: device.clone(),
            allocation_size: requirements.size,
            memory_type_index,
        },
    );
    let memory = match vulkan::AllocateMemoryResponse::decode(&next_response()) {
        Ok(vulkan::AllocateMemoryResponse::MemoryAllocated(allocated)) => allocated.memory,
        response => return Err(format!("{response:?}")),
    };
    vulkan::emit_bind_buffer_memory_request_with_id(
        0,
        &vulkan::BindBufferMemoryRequest {
            tag: (),
            buffer: buffer.clone(),
            memory: memory.clone(),
            memory_offset: 0,
        },
    );
    match vulkan::BindBufferMemoryResponse::decode(&next_response()) {
        Ok(vulkan::BindBufferMemoryResponse::Success(_)) => {}
        response => return Err(format!("{response:?}")),
    }

    vulkan::emit_flush_memory_request_with_id(
        0,
        &vulkan::FlushMemoryRequest {
            tag: (),
            memory_ranges: vec![vulkan::FlushedMemoryRange {
                memory: memory.clone(),
                offset: 0,
                data: &data,
            }],
        },
    );
    match vulkan::FlushMemoryResponse::decode(&next_response()) {
        Ok(vulkan::FlushMemoryResponse::Success(_)) => {}
        response => return Err(format!("{response:?}")),
    }

    vulkan::emit_create_command_buffer_request_with_id(
        0,
        &vulkan::CreateCommandBufferRequest {
            tag: (),
            device: device.clone(),
            queue_family_index: 0,
            one_time_submit: true,
            simultaneous_use: false,
            commands: vec![
                vulkan::Command::CopyBufferCommand(vulkan::CopyBufferCommand {
                    tag: (),
                    src_buffer: buffer.clone(),
                    dst_buffer: buffer,
                    regions: vec![vulkan::BufferCopy {
                        src_offset: 0,
                        dst_offset: half_size,
                        size: half_size,
                    }],
                }),
                vulkan::Command::PipelineBarrierCommand(vulkan::PipelineBarrierCommand {
                    tag: (),
                    memory_barriers: vec![vulkan::MemoryBarrier {
                        // VK_PIPELINE_STAGE_TRANSFER_BIT
                        src_stage_mask: vulkan::PipelineStageFlags(0x1000),
                        // VK_ACCESS_TRANSFER_WRITE_BIT
                        src_access_mask: vulkan::AccessFlags(0x1000),
                        // VK_PIPELINE_STAGE_HOST_BIT
                        dst_stage_mask: vulkan::PipelineStageFlags(0x4000),
                        // VK_ACCESS_HOST_READ_BIT
                        dst_access_mask: vulkan::AccessFlags(0x2000),
                    }],
                    buffer_memory_barriers: vec![],
                    image_memory_barriers: vec![],
                }),
            ],
        },
    );
    let command_buffer = match vulkan::CreateCommandBufferResponse::decode(&next_response()) {
        Ok(vulkan::CreateCommandBufferResponse::CommandBufferCreated(created)) => {
            created.command_buffer
        }
        response => return Err(format!("{response:?}")),
    };

    vulkan::emit_create_fence_request_with_id(
        0,
        &vulkan::CreateFenceRequest {
            tag: (),
            device: device.clone(),
            signaled: false,
        },
    );
    let fence = match vulkan::CreateFenceResponse::decode(&next_response()) {
        Ok(vulkan::CreateFenceResponse::FenceCreated(created)) => created.fence,
        response => return Err(format!("{response:?}")),
    };
    vulkan::emit_queue_submit_request_with_id(
        0,
        &vulkan::QueueSubmitRequest {
            tag: (),
            device: device.clone(),
            queue_family_index: 0,
            queue_index: 0,
            submits: vec![vulkan::SubmitInfo {
                wait_semaphores: vec![],
                command_buffers: vec![command_buffer],
                signal_semaphores: vec![],
            }],
            fence: Some(fence.clone()),
        },
    );
    match vulkan::QueueSubmitResponse::decode(&next_response()) {
        Ok(vulkan::QueueSubmitResponse::Success(_)) => {}
        response => return Err(format!("{response:?}")),
    }
    vulkan::emit_wait_for_fences_request_with_id(
        0,
        &vulkan::WaitForFencesRequest {
            tag: (),
            fences: vec![fence],
            wait_all: true,
            timeout: u64::MAX,
        },
    );
    match vulkan::WaitForFencesResponse::decode(&next_response()) {
        Ok(vulkan::WaitForFencesResponse::Success(_)) => {}
        response => return Err(format!("{response:?}")),
    }

    vulkan::emit_invalidate_memory_request_with_id(
        0,
        &vulkan::InvalidateMemoryRequest {
            tag: (),
            // `half_size` is a multiple of `non-coherent-atom-size`, which is at most 256.
            memory_ranges: vec![vulkan::InvalidatedMemoryRange {
                memory,
                offset: half_size,
                size: half_size,
            }],
        },
    );
    let response = next_response();
    match vulkan::InvalidateMemoryResponse::decode(&response) {
        Ok(vulkan::InvalidateMemoryResponse::MemoryInvalidated(invalidated)) => {
            if invalidated.data != [&data[..]] {
                return Err(String::from("the GPU has copied the wrong data"));
            }
        }
        response => return Err(format!("{response:?}")),
    }

    // This also destroys everything that was created from the device.
    vulkan::emit_destroy_notification(&vulkan::DestroyNotification {
        tag: (),
        object: device.0,
    });
    Ok(())
}

/// Fades the given display from black to green with the first GPU.
fn test_display(display_mode: &vulkan::DisplayMode) -> Result<(), String> {
    vulkan::emit_get_swapchain_capabilities_request_with_id(
        0,
        &vulkan::GetSwapchainCapabilitiesRequest {
            tag: (),
            physical_device: vulkan::PhysicalDevice(0),
            display_mode: display_mode.clone(),
        },
    );
    let response = next_response();
    let capabilities = match vulkan::GetSwapchainCapabilitiesResponse::decode(&response) {
        Ok(vulkan::GetSwapchainCapabilitiesResponse::SwapchainCapabilities(capabilities)) => {
            capabilities
        }
        response => return Err(format!("{response:?}")),
    };
    let (Some(format), Some(queue_family_index)) = (
        capabilities.formats.first(),
        capabilities.queue_family_indices.first(),
    ) else {
        return Err(String::from("the GPU can't display anything"));
    };

    vulkan::emit_create_device_request_with_id(
        0,
        &vulkan::CreateDeviceRequest {
            tag: (),
            physical_device: vulkan::PhysicalDevice(0),
            queues: vec![vulkan::DeviceQueueCreateInfo {
                queue_family_index: *queue_family_index,
                queue_priorities: vec![1.0],
            }],
            enabled_features: vec![],
        },
    );
    let device = match vulkan::CreateDeviceResponse::decode(&next_response()) {
        Ok(vulkan::CreateDeviceResponse::DeviceCreated(created)) => created.device,
        response => return Err(format!("{response:?}")),
    };

    vulkan::emit_create_swapchain_request_with_id(
        0,
        &vulkan::CreateSwapchainRequest {
            tag: (),
            device: device.clone(),
            display_mode: display_mode.clone(),
            min_image_count: 3,
            image_format: format.clone(),
            // VK_IMAGE_USAGE_TRANSFER_DST_BIT
            image_usage: vulkan::ImageUsageFlags(0x2),
            concurrent_queue_families: vec![],
            old_swapchain: None,
        },
    );
    let (swapchain, images) = match vulkan::CreateSwapchainResponse::decode(&next_response()) {
        Ok(vulkan::CreateSwapchainResponse::SwapchainCreated(created)) => {
            (created.swapchain, created.images)
        }
        response => return Err(format!("{response:?}")),
    };

    for frame in 0..=100u8 {
        // One semaphore signaled when an image is acquired, and one when it has been drawn. They are
        // destroyed immediately after the frame, which is simpler than knowing when they can be
        // used again.
        let mut semaphores = Vec::with_capacity(2);
        for _ in 0..2 {
            vulkan::emit_create_semaphore_request_with_id(
                0,
                &vulkan::CreateSemaphoreRequest {
                    tag: (),
                    device: device.clone(),
                    initial_value: None,
                },
            );
            match vulkan::CreateSemaphoreResponse::decode(&next_response()) {
                Ok(vulkan::CreateSemaphoreResponse::SemaphoreCreated(created)) => {
                    semaphores.push(created.semaphore);
                }
                response => return Err(format!("{response:?}")),
            }
        }

        vulkan::emit_acquire_next_image_request_with_id(
            0,
            &vulkan::AcquireNextImageRequest {
                tag: (),
                swapchain: swapchain.clone(),
                semaphore: Some(semaphores[0].clone()),
                fence: None,
            },
        );
        let image_index = match vulkan::AcquireNextImageResponse::decode(&next_response()) {
            Ok(vulkan::AcquireNextImageResponse::NextImageAcquired(acquired)) => {
                acquired.image_index
            }
            response => return Err(format!("{response:?}")),
        };
        let Some(image) = usize::try_from(image_index)
            .ok()
            .and_then(|index| images.get(index))
        else {
            return Err(String::from("invalid image index"));
        };

        let mut color = [0; 16];
        color[4..8].copy_from_slice(&(f32::from(frame) / 100.0).to_le_bytes());
        color[12..].copy_from_slice(&1.0f32.to_le_bytes());
        let subresource_range = vulkan::ImageSubresourceRange {
            // VK_IMAGE_ASPECT_COLOR_BIT
            aspect_mask: vulkan::ImageAspectFlags(0x1),
            base_mip_level: 0,
            level_count: 1,
            base_array_layer: 0,
            layer_count: 1,
        };
        // From VK_IMAGE_LAYOUT_UNDEFINED to VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, then to
        // VK_IMAGE_LAYOUT_PRESENT_SRC_KHR.
        let [to_clear, to_present] =
            [(0, 7), (7, 1_000_001_002)].map(|(old_layout, new_layout)| {
                vulkan::Command::PipelineBarrierCommand(vulkan::PipelineBarrierCommand {
                    tag: (),
                    memory_barriers: vec![],
                    buffer_memory_barriers: vec![],
                    image_memory_barriers: vec![vulkan::ImageMemoryBarrier {
                        // VK_PIPELINE_STAGE_TRANSFER_BIT and VK_ACCESS_TRANSFER_WRITE_BIT
                        src_stage_mask: vulkan::PipelineStageFlags(0x1000),
                        src_access_mask: vulkan::AccessFlags(0x1000),
                        dst_stage_mask: vulkan::PipelineStageFlags(0x1000),
                        dst_access_mask: vulkan::AccessFlags(0x1000),
                        old_layout: vulkan::ImageLayout(old_layout),
                        new_layout: vulkan::ImageLayout(new_layout),
                        queue_family_transfer: None,
                        image: image.clone(),
                        subresource_range: subresource_range.clone(),
                    }],
                })
            });
        vulkan::emit_create_command_buffer_request_with_id(
            0,
            &vulkan::CreateCommandBufferRequest {
                tag: (),
                device: device.clone(),
                queue_family_index: *queue_family_index,
                one_time_submit: true,
                simultaneous_use: false,
                commands: vec![
                    to_clear,
                    vulkan::Command::ClearColorImageCommand(vulkan::ClearColorImageCommand {
                        tag: (),
                        image: image.clone(),
                        image_layout: vulkan::ImageLayout(7),
                        color: vulkan::ClearColorValue(color),
                        ranges: vec![subresource_range.clone()],
                    }),
                    to_present,
                ],
            },
        );
        let command_buffer = match vulkan::CreateCommandBufferResponse::decode(&next_response()) {
            Ok(vulkan::CreateCommandBufferResponse::CommandBufferCreated(created)) => {
                created.command_buffer
            }
            response => return Err(format!("{response:?}")),
        };

        let [wait_semaphores, signal_semaphores] = [0, 1].map(|index| {
            vec![vulkan::SemaphoreSubmitInfo {
                semaphore: semaphores[index].clone(),
                value: 0,
                stage_mask: vulkan::PipelineStageFlags(0x1000),
            }]
        });
        vulkan::emit_queue_submit_request_with_id(
            0,
            &vulkan::QueueSubmitRequest {
                tag: (),
                device: device.clone(),
                queue_family_index: *queue_family_index,
                queue_index: 0,
                submits: vec![vulkan::SubmitInfo {
                    wait_semaphores,
                    command_buffers: vec![command_buffer.clone()],
                    signal_semaphores,
                }],
                fence: None,
            },
        );
        match vulkan::QueueSubmitResponse::decode(&next_response()) {
            Ok(vulkan::QueueSubmitResponse::Success(_)) => {}
            response => return Err(format!("{response:?}")),
        }

        vulkan::emit_queue_present_request_with_id(
            0,
            &vulkan::QueuePresentRequest {
                tag: (),
                device: device.clone(),
                queue_family_index: *queue_family_index,
                queue_index: 0,
                wait_semaphores: vec![semaphores[1].clone()],
                swapchain: swapchain.clone(),
                image_index,
            },
        );
        match vulkan::QueuePresentResponse::decode(&next_response()) {
            Ok(vulkan::QueuePresentResponse::Success(_)) => {}
            response => return Err(format!("{response:?}")),
        }

        for object in [semaphores[0].0, semaphores[1].0, command_buffer.0] {
            vulkan::emit_destroy_notification(&vulkan::DestroyNotification { tag: (), object });
        }
    }

    vulkan::emit_destroy_notification(&vulkan::DestroyNotification {
        tag: (),
        object: device.0,
    });
    Ok(())
}
