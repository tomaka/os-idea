// Copyright 2026  Pierre Krieger

//! For each GPU, writes data to the first half of a buffer, asks the GPU to copy it to the second
//! half, reads it back, and reports the outcome through the `test` interface.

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
