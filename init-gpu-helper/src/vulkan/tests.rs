#![cfg(test)]

//! These tests need a Vulkan driver. By default, they use lavapipe, which runs on the CPU and is
//! part of Mesa. The `TEST_VULKAN_DRIVER` environment variable can contain the path to another
//! driver.

use super::{Display, Event, InvalidMessage, Response, Vulkan, bindings::vulkan};
use alloc::{collections::VecDeque, vec, vec::Vec};
use ash::vk;
use core::time::Duration;
use std::{ffi::OsString, sync::mpsc};

/// Sends a request to a `Vulkan`, waits for its response, and evaluates to the content of the given
/// variant of the response. Panics if the response is anything else.
macro_rules! request {
    ($vulkan:expr, $responses:expr, $response:ident :: $variant:ident, $request:expr) => {{
        let mut message = Vec::new();
        $request.encode_into(|bytes| message.extend_from_slice(bytes));
        assert_eq!($vulkan.request(5, &message), Ok(()));
        let Event::Response(Response { id: 5, message }) =
            $responses.recv_timeout(Duration::from_secs(60)).unwrap()
        else {
            panic!()
        };
        // The response is leaked in order to not have to deal with its lifetime.
        match vulkan::$response::decode(message.leak()) {
            Ok(vulkan::$response::$variant(response)) => response,
            response => panic!("unexpected response: {response:?}"),
        }
    }};
}

/// Sends a [`vulkan::DestroyNotification`].
macro_rules! destroy {
    ($vulkan:expr, $object:expr) => {{
        let mut message = Vec::new();
        vulkan::DestroyNotification {
            tag: (),
            object: $object.0,
        }
        .encode_into(|bytes| message.extend_from_slice(bytes));
        assert_eq!($vulkan.notification(&message), Ok(()));
    }};
}

/// Performs random operations on random buffers, on both the CPU and the GPU, and compares their
/// content with the expected one. Objects are destroyed at random moments, including while the GPU
/// is using them. Invalid requests are randomly sent as well.
#[test]
fn random_memory_operations() {
    struct Buffer {
        buffer: vulkan::Buffer,
        memory: vulkan::DeviceMemory,
        /// Offset of the buffer within its memory.
        offset: usize,
        /// Size of the buffer.
        size: usize,
        /// Expected content of the entire memory.
        content: Vec<u8>,
    }

    let driver =
        std::env::var_os("TEST_VULKAN_DRIVER").unwrap_or(OsString::from("libvulkan_lvp.so"));

    for generation in 0..5 {
        let physical_devices = crate::load_driver(&driver, None).unwrap();
        let (responses_tx, responses) = mpsc::channel();
        let mut vulkan = Vulkan::new(physical_devices, vec![], generation, responses_tx);

        let physical_devices = request!(
            vulkan,
            responses,
            EnumeratePhysicalDevicesResponse::PhysicalDevices,
            vulkan::EnumeratePhysicalDevicesRequest { tag: () }
        )
        .physical_devices;
        let properties = &physical_devices[0];
        assert!(properties.memory_types.iter().all(|memory_type| {
            !vk::MemoryPropertyFlags::from_raw(memory_type.property_flags)
                .contains(vk::MemoryPropertyFlags::HOST_COHERENT)
        }));
        let atom_size = usize::try_from(properties.limits.non_coherent_atom_size).unwrap();

        let device = request!(
            vulkan,
            responses,
            CreateDeviceResponse::DeviceCreated,
            vulkan::CreateDeviceRequest {
                tag: (),
                physical_device: vulkan::PhysicalDevice(0),
                queues: vec![vulkan::DeviceQueueCreateInfo {
                    queue_family_index: 0,
                    queue_priorities: vec![1.0],
                }],
                enabled_features: properties.features.clone(),
            }
        )
        .device;
        let error = request!(
            vulkan,
            responses,
            CreateDeviceResponse::Error,
            vulkan::CreateDeviceRequest {
                tag: (),
                physical_device: vulkan::PhysicalDevice(0),
                queues: vec![vulkan::DeviceQueueCreateInfo {
                    queue_family_index: 0,
                    queue_priorities: vec![1.0],
                }],
                enabled_features: vec!["unknownFeature"],
            }
        );
        assert_eq!(
            error.result,
            i64::from(vk::Result::ERROR_FEATURE_NOT_PRESENT.as_raw())
        );

        let timeline = request!(
            vulkan,
            responses,
            CreateSemaphoreResponse::SemaphoreCreated,
            vulkan::CreateSemaphoreRequest {
                tag: (),
                device: device.clone(),
                initial_value: Some(0),
            }
        )
        .semaphore;
        let mut num_submissions = 0u64;

        let mut buffers = Vec::<Buffer>::new();
        for _ in 0..500 {
            match rand::random_range(0..10) {
                0 | 1 if buffers.len() < 10 => {
                    let size = 4 * rand::random_range(1..5000);
                    let created = request!(
                        vulkan,
                        responses,
                        CreateBufferResponse::BufferCreated,
                        vulkan::CreateBufferRequest {
                            tag: (),
                            device: device.clone(),
                            size: u64::try_from(size).unwrap(),
                            usage: vulkan::BufferUsageFlags(u64::from(
                                (vk::BufferUsageFlags::TRANSFER_SRC
                                    | vk::BufferUsageFlags::TRANSFER_DST)
                                    .as_raw()
                            )),
                            concurrent_queue_families: vec![],
                        }
                    );
                    let requirements = created.memory_requirements;
                    let offset = requirements.alignment * rand::random_range(0..4);
                    let allocation_size = offset + requirements.size + rand::random_range(0..1000);
                    let memory_type_index = (0..)
                        .zip(&properties.memory_types)
                        .find(|(index, memory_type)| {
                            requirements.memory_type_bits & (1 << index) != 0
                                && vk::MemoryPropertyFlags::from_raw(memory_type.property_flags)
                                    .contains(vk::MemoryPropertyFlags::HOST_VISIBLE)
                        })
                        .unwrap()
                        .0;
                    let memory = request!(
                        vulkan,
                        responses,
                        AllocateMemoryResponse::MemoryAllocated,
                        vulkan::AllocateMemoryRequest {
                            tag: (),
                            device: device.clone(),
                            allocation_size,
                            memory_type_index,
                        }
                    )
                    .memory;

                    // The memory is too small for this offset.
                    let error = request!(
                        vulkan,
                        responses,
                        BindBufferMemoryResponse::Error,
                        vulkan::BindBufferMemoryRequest {
                            tag: (),
                            buffer: created.buffer.clone(),
                            memory: memory.clone(),
                            memory_offset: allocation_size.next_multiple_of(requirements.alignment),
                        }
                    );
                    assert_eq!(
                        error.result,
                        i64::from(vk::Result::ERROR_VALIDATION_FAILED_EXT.as_raw())
                    );
                    request!(
                        vulkan,
                        responses,
                        BindBufferMemoryResponse::Success,
                        vulkan::BindBufferMemoryRequest {
                            tag: (),
                            buffer: created.buffer.clone(),
                            memory: memory.clone(),
                            memory_offset: offset,
                        }
                    );

                    let content = (0..allocation_size)
                        .map(|_| rand::random::<u8>())
                        .collect::<Vec<_>>();
                    request!(
                        vulkan,
                        responses,
                        FlushMemoryResponse::Success,
                        vulkan::FlushMemoryRequest {
                            tag: (),
                            memory_ranges: vec![vulkan::FlushedMemoryRange {
                                memory: memory.clone(),
                                offset: 0,
                                data: &content,
                            }],
                        }
                    );
                    buffers.push(Buffer {
                        buffer: created.buffer,
                        memory,
                        offset: usize::try_from(offset).unwrap(),
                        size,
                        content,
                    });
                }

                // Write or read a random range of memory from the CPU. The range is likely to be
                // invalid.
                2..5 if !buffers.is_empty() => {
                    // The GPU must not be using the memory.
                    request!(
                        vulkan,
                        responses,
                        WaitSemaphoresResponse::Success,
                        vulkan::WaitSemaphoresRequest {
                            tag: (),
                            semaphores: vec![vulkan::SemaphoreWait {
                                semaphore: timeline.clone(),
                                value: num_submissions,
                            }],
                            wait_all: rand::random(),
                            timeout: u64::MAX,
                        }
                    );

                    let index = rand::random_range(0..buffers.len());
                    let buffer = &mut buffers[index];
                    let len = buffer.content.len();
                    let (mut start, mut end) = (
                        rand::random_range(0..=len + 1),
                        rand::random_range(0..=len + 1),
                    );
                    if start > end {
                        core::mem::swap(&mut start, &mut end);
                    }
                    if rand::random_range(0..4) != 0 {
                        start = start / atom_size * atom_size;
                        end = end.next_multiple_of(atom_size).min(len).max(start);
                    }
                    let valid = end <= len
                        && start.is_multiple_of(atom_size)
                        && (end == len || end.is_multiple_of(atom_size));

                    match (rand::random::<bool>(), valid) {
                        (true, valid) => {
                            let data = (start..end)
                                .map(|_| rand::random::<u8>())
                                .collect::<Vec<_>>();
                            // The first range is valid, but nothing must be written if the other
                            // one isn't.
                            let request = vulkan::FlushMemoryRequest {
                                tag: (),
                                memory_ranges: vec![
                                    vulkan::FlushedMemoryRange {
                                        memory: buffer.memory.clone(),
                                        offset: 0,
                                        data: if valid {
                                            &buffer.content
                                        } else {
                                            &data[..data.len() / atom_size * atom_size]
                                        },
                                    },
                                    vulkan::FlushedMemoryRange {
                                        memory: buffer.memory.clone(),
                                        offset: u64::try_from(start).unwrap(),
                                        data: &data,
                                    },
                                ],
                            };
                            if valid {
                                request!(vulkan, responses, FlushMemoryResponse::Success, request);
                                buffer.content[start..end].copy_from_slice(&data);
                            } else {
                                request!(vulkan, responses, FlushMemoryResponse::Error, request);
                            }
                        }
                        (false, true) => {
                            let invalidated = request!(
                                vulkan,
                                responses,
                                InvalidateMemoryResponse::MemoryInvalidated,
                                vulkan::InvalidateMemoryRequest {
                                    tag: (),
                                    memory_ranges: vec![
                                        vulkan::InvalidatedMemoryRange {
                                            memory: buffer.memory.clone(),
                                            offset: u64::try_from(start).unwrap(),
                                            size: u64::try_from(end - start).unwrap(),
                                        },
                                        vulkan::InvalidatedMemoryRange {
                                            memory: buffer.memory.clone(),
                                            offset: 0,
                                            size: u64::try_from(len).unwrap(),
                                        },
                                    ],
                                }
                            );
                            assert_eq!(invalidated.data.len(), 2);
                            assert!(invalidated.data[0] == &buffer.content[start..end]);
                            assert!(invalidated.data[1] == buffer.content);
                        }
                        (false, false) => {
                            request!(
                                vulkan,
                                responses,
                                InvalidateMemoryResponse::Error,
                                vulkan::InvalidateMemoryRequest {
                                    tag: (),
                                    memory_ranges: vec![vulkan::InvalidatedMemoryRange {
                                        memory: buffer.memory.clone(),
                                        offset: u64::try_from(start).unwrap(),
                                        size: u64::try_from(end - start).unwrap(),
                                    }],
                                }
                            );
                        }
                    }
                }

                // Modify the buffers from the GPU.
                5..9 if !buffers.is_empty() => {
                    let barrier =
                        vulkan::Command::PipelineBarrierCommand(vulkan::PipelineBarrierCommand {
                            tag: (),
                            memory_barriers: vec![vulkan::MemoryBarrier {
                                src_stage_mask: vulkan::PipelineStageFlags(
                                    vk::PipelineStageFlags2::ALL_COMMANDS.as_raw(),
                                ),
                                src_access_mask: vulkan::AccessFlags(
                                    vk::AccessFlags2::MEMORY_WRITE.as_raw(),
                                ),
                                dst_stage_mask: vulkan::PipelineStageFlags(
                                    (vk::PipelineStageFlags2::ALL_COMMANDS
                                        | vk::PipelineStageFlags2::HOST)
                                        .as_raw(),
                                ),
                                dst_access_mask: vulkan::AccessFlags(
                                    (vk::AccessFlags2::MEMORY_READ
                                        | vk::AccessFlags2::MEMORY_WRITE
                                        | vk::AccessFlags2::HOST_READ)
                                        .as_raw(),
                                ),
                            }],
                            buffer_memory_barriers: vec![],
                            image_memory_barriers: vec![],
                        });
                    let mut commands = vec![barrier.clone()];
                    let data = (0..256).map(|_| rand::random::<u8>()).collect::<Vec<_>>();
                    for _ in 0..rand::random_range(1..10) {
                        let dst = rand::random_range(0..buffers.len());
                        match rand::random_range(0..3) {
                            0 => {
                                let src = rand::random_range(0..buffers.len());
                                if src == dst {
                                    continue;
                                }
                                let size = rand::random_range(
                                    1..=buffers[src].size.min(buffers[dst].size),
                                );
                                let src_offset = rand::random_range(0..=buffers[src].size - size);
                                let dst_offset = rand::random_range(0..=buffers[dst].size - size);
                                commands.push(vulkan::Command::CopyBufferCommand(
                                    vulkan::CopyBufferCommand {
                                        tag: (),
                                        src_buffer: buffers[src].buffer.clone(),
                                        dst_buffer: buffers[dst].buffer.clone(),
                                        regions: vec![vulkan::BufferCopy {
                                            src_offset: u64::try_from(src_offset).unwrap(),
                                            dst_offset: u64::try_from(dst_offset).unwrap(),
                                            size: u64::try_from(size).unwrap(),
                                        }],
                                    },
                                ));
                                let src_start = buffers[src].offset + src_offset;
                                let copied =
                                    buffers[src].content[src_start..src_start + size].to_vec();
                                let dst_start = buffers[dst].offset + dst_offset;
                                buffers[dst].content[dst_start..dst_start + size]
                                    .copy_from_slice(&copied);
                            }
                            1 => {
                                let dst = &mut buffers[dst];
                                let value = rand::random::<u32>();
                                let offset = 4 * rand::random_range(0..dst.size / 4);
                                commands.push(vulkan::Command::FillBufferCommand(
                                    vulkan::FillBufferCommand {
                                        tag: (),
                                        dst_buffer: dst.buffer.clone(),
                                        dst_offset: u64::try_from(offset).unwrap(),
                                        size: vk::WHOLE_SIZE,
                                        data: value,
                                    },
                                ));
                                for chunk in dst.content[dst.offset..][offset..dst.size]
                                    .as_chunks_mut::<4>()
                                    .0
                                {
                                    *chunk = value.to_ne_bytes();
                                }
                            }
                            _ => {
                                let dst = &mut buffers[dst];
                                let offset = 4 * rand::random_range(0..dst.size / 4);
                                let data = &data[..data.len().min(dst.size - offset)];
                                commands.push(vulkan::Command::UpdateBufferCommand(
                                    vulkan::UpdateBufferCommand {
                                        tag: (),
                                        dst_buffer: dst.buffer.clone(),
                                        dst_offset: u64::try_from(offset).unwrap(),
                                        data,
                                    },
                                ));
                                dst.content[dst.offset + offset..][..data.len()]
                                    .copy_from_slice(data);
                            }
                        }
                        commands.push(barrier.clone());
                    }

                    let command_buffer = request!(
                        vulkan,
                        responses,
                        CreateCommandBufferResponse::CommandBufferCreated,
                        vulkan::CreateCommandBufferRequest {
                            tag: (),
                            device: device.clone(),
                            queue_family_index: 0,
                            one_time_submit: true,
                            simultaneous_use: false,
                            commands,
                        }
                    )
                    .command_buffer;
                    let fence = request!(
                        vulkan,
                        responses,
                        CreateFenceResponse::FenceCreated,
                        vulkan::CreateFenceRequest {
                            tag: (),
                            device: device.clone(),
                            signaled: false,
                        }
                    )
                    .fence;
                    num_submissions += 1;
                    request!(
                        vulkan,
                        responses,
                        QueueSubmitResponse::Success,
                        vulkan::QueueSubmitRequest {
                            tag: (),
                            device: device.clone(),
                            queue_family_index: 0,
                            queue_index: 0,
                            submits: vec![vulkan::SubmitInfo {
                                wait_semaphores: vec![],
                                command_buffers: vec![command_buffer.clone()],
                                signal_semaphores: vec![vulkan::SemaphoreSubmitInfo {
                                    semaphore: timeline.clone(),
                                    value: num_submissions,
                                    stage_mask: vulkan::PipelineStageFlags(
                                        vk::PipelineStageFlags2::ALL_COMMANDS.as_raw()
                                    ),
                                }],
                            }],
                            fence: Some(fence.clone()),
                        }
                    );
                    if rand::random() {
                        request!(
                            vulkan,
                            responses,
                            WaitForFencesResponse::Success,
                            vulkan::WaitForFencesRequest {
                                tag: (),
                                fences: vec![fence.clone()],
                                wait_all: rand::random(),
                                timeout: u64::MAX,
                            }
                        );
                    }
                    // The GPU might still be using these.
                    destroy!(vulkan, command_buffer);
                    destroy!(vulkan, fence);
                    // Destroying an object that doesn't exist has no effect.
                    destroy!(vulkan, fence);
                    let error = request!(
                        vulkan,
                        responses,
                        ResetFencesResponse::Error,
                        vulkan::ResetFencesRequest {
                            tag: (),
                            fences: vec![fence],
                        }
                    );
                    assert_eq!(
                        error.result,
                        i64::from(vk::Result::ERROR_VALIDATION_FAILED_EXT.as_raw())
                    );
                }

                9 if !buffers.is_empty() => {
                    // The GPU might still be using the buffer.
                    let index = rand::random_range(0..buffers.len());
                    let buffer = buffers.swap_remove(index);
                    if rand::random() {
                        destroy!(vulkan, buffer.buffer);
                        destroy!(vulkan, buffer.memory);
                    } else {
                        destroy!(vulkan, buffer.memory);
                        destroy!(vulkan, buffer.buffer);
                    }
                }

                _ => {}
            }
        }

        // A semaphore is used where a fence is expected.
        let error = request!(
            vulkan,
            responses,
            WaitForFencesResponse::Error,
            vulkan::WaitForFencesRequest {
                tag: (),
                fences: vec![vulkan::Fence(timeline.0)],
                wait_all: true,
                timeout: 0,
            }
        );
        assert_eq!(
            error.result,
            i64::from(vk::Result::ERROR_VALIDATION_FAILED_EXT.as_raw())
        );

        // Destroying the device destroys everything else.
        destroy!(vulkan, device);
        let error = request!(
            vulkan,
            responses,
            GetSemaphoreCounterValueResponse::Error,
            vulkan::GetSemaphoreCounterValueRequest {
                tag: (),
                semaphore: timeline,
            }
        );
        assert_eq!(
            error.result,
            i64::from(vk::Result::ERROR_VALIDATION_FAILED_EXT.as_raw())
        );

        // Objects of the previous generation are considered as lost.
        if let Some(previous_generation) = generation.checked_sub(1) {
            let error = request!(
                vulkan,
                responses,
                CreateFenceResponse::Error,
                vulkan::CreateFenceRequest {
                    tag: (),
                    device: vulkan::Device((u64::from(previous_generation) << 32) | 1),
                    signaled: false,
                }
            );
            assert_eq!(
                error.result,
                i64::from(vk::Result::ERROR_DEVICE_LOST.as_raw())
            );
        }

        assert_eq!(vulkan.request(5, b"\x81\x18\xff"), Err(InvalidMessage));
        assert_eq!(vulkan.notification(b"\x81\x18\xff"), Err(InvalidMessage));
        assert!(responses.try_recv().is_err());
    }
}

/// Generates random numbers, processes them with a compute shader, then draws the result as a
/// texture, and checks every pixel.
#[test]
fn compute_then_draw() {
    let shaders = "
        @group(0) @binding(0) var<storage, read_write> pixels: array<u32>;
        var<immediate> multiplier: u32;

        @compute @workgroup_size(64)
        fn compute_main(@builtin(global_invocation_id) id: vec3<u32>) {
            pixels[id.x] = pixels[id.x] * multiplier;
        }

        @group(0) @binding(0) var texture: texture_2d<f32>;
        @group(0) @binding(1) var texture_sampler: sampler;

        struct VertexOutput {
            @builtin(position) position: vec4<f32>,
            @location(0) coordinates: vec2<f32>,
        }

        @vertex
        fn vertex_main(@location(0) coordinates: vec2<f32>) -> VertexOutput {
            var out: VertexOutput;
            out.position = vec4<f32>(coordinates * 2.0 - 1.0, 0.0, 1.0);
            out.coordinates = coordinates;
            return out;
        }

        @fragment
        fn fragment_main(in: VertexOutput) -> @location(0) vec4<f32> {
            return textureSample(texture, texture_sampler, in.coordinates);
        }
    ";
    let shaders = {
        let module = naga::front::wgsl::parse_str(shaders).unwrap();
        let info = naga::valid::Validator::new(
            naga::valid::ValidationFlags::all(),
            naga::valid::Capabilities::all(),
        )
        .validate(&module)
        .unwrap();
        naga::back::spv::write_vec(
            &module,
            &info,
            &naga::back::spv::Options {
                // Otherwise, the Y axis is inverted.
                flags: naga::back::spv::WriterFlags::empty(),
                ..Default::default()
            },
            None,
        )
        .unwrap()
        .into_iter()
        .flat_map(|word| word.to_le_bytes())
        .collect::<Vec<_>>()
    };

    let driver =
        std::env::var_os("TEST_VULKAN_DRIVER").unwrap_or(OsString::from("libvulkan_lvp.so"));
    let physical_devices = crate::load_driver(&driver, None).unwrap();
    let (responses_tx, responses) = mpsc::channel();
    let mut vulkan = Vulkan::new(physical_devices, vec![], 0, responses_tx);

    let properties = request!(
        vulkan,
        responses,
        EnumeratePhysicalDevicesResponse::PhysicalDevices,
        vulkan::EnumeratePhysicalDevicesRequest { tag: () }
    )
    .physical_devices
    .swap_remove(0);
    let memory_types = properties.memory_types;
    // The shaders have no flat output, so the provoking vertex doesn't change the outcome. This only
    // checks that the pipeline can be created.
    let provoking_vertex_last = properties.features.contains(&"provokingVertexLast");
    let device = request!(
        vulkan,
        responses,
        CreateDeviceResponse::DeviceCreated,
        vulkan::CreateDeviceRequest {
            tag: (),
            physical_device: vulkan::PhysicalDevice(0),
            queues: vec![vulkan::DeviceQueueCreateInfo {
                queue_family_index: 0,
                queue_priorities: vec![1.0],
            }],
            enabled_features: if provoking_vertex_last {
                vec!["provokingVertexLast"]
            } else {
                vec![]
            },
        }
    )
    .device;

    let shader_module = request!(
        vulkan,
        responses,
        CreateShaderModuleResponse::ShaderModuleCreated,
        vulkan::CreateShaderModuleRequest {
            tag: (),
            device: device.clone(),
            code: &shaders,
        }
    )
    .shader_module;
    let [compute_stage, vertex_stage, fragment_stage] = [
        (vk::ShaderStageFlags::COMPUTE, "compute_main"),
        (vk::ShaderStageFlags::VERTEX, "vertex_main"),
        (vk::ShaderStageFlags::FRAGMENT, "fragment_main"),
    ]
    .map(|(stage, name)| vulkan::PipelineShaderStage {
        stage: vulkan::ShaderStageFlags(u64::from(stage.as_raw())),
        module: shader_module.clone(),
        name,
        // Constants that the shader doesn't use are ignored.
        specialization_constants: vec![vulkan::SpecializationConstant {
            constant_id: 12,
            value: &[1, 2, 3, 4],
        }],
    });

    let sampler = request!(
        vulkan,
        responses,
        CreateSamplerResponse::SamplerCreated,
        vulkan::CreateSamplerRequest {
            tag: (),
            device: device.clone(),
            mag_filter: vulkan::Filter(0),
            min_filter: vulkan::Filter(0),
            mipmap_mode: vulkan::SamplerMipmapMode(0),
            address_mode_u: vulkan::SamplerAddressMode(0),
            address_mode_v: vulkan::SamplerAddressMode(0),
            address_mode_w: vulkan::SamplerAddressMode(0),
            mip_lod_bias: 0.0,
            max_anisotropy: None,
            compare_op: None,
            min_lod: 0.0,
            max_lod: 0.0,
            border_color: vulkan::BorderColor(0),
            unnormalized_coordinates: false,
        }
    )
    .sampler;

    let [compute_set_layout, draw_set_layout] = [
        vec![(
            vk::DescriptorType::STORAGE_BUFFER,
            vk::ShaderStageFlags::COMPUTE,
        )],
        vec![
            (
                vk::DescriptorType::SAMPLED_IMAGE,
                vk::ShaderStageFlags::FRAGMENT,
            ),
            (vk::DescriptorType::SAMPLER, vk::ShaderStageFlags::FRAGMENT),
        ],
    ]
    .map(|bindings| {
        request!(
            vulkan,
            responses,
            CreateDescriptorSetLayoutResponse::DescriptorSetLayoutCreated,
            vulkan::CreateDescriptorSetLayoutRequest {
                tag: (),
                device: device.clone(),
                bindings: (0..)
                    .zip(bindings)
                    .map(
                        |(binding, (ty, stage))| vulkan::DescriptorSetLayoutBinding {
                            binding,
                            descriptor_type: vulkan::DescriptorType(
                                u64::try_from(ty.as_raw()).unwrap()
                            ),
                            descriptor_count: 1,
                            stage_flags: vulkan::ShaderStageFlags(u64::from(stage.as_raw())),
                            immutable_samplers: vec![],
                            binding_flags: vulkan::DescriptorBindingFlags(0),
                        }
                    )
                    .collect::<Vec<_>>(),
            }
        )
        .descriptor_set_layout
    });
    let [compute_layout, draw_layout] = [
        (
            compute_set_layout.clone(),
            vec![vulkan::PushConstantRange {
                stage_flags: vulkan::ShaderStageFlags(u64::from(
                    vk::ShaderStageFlags::COMPUTE.as_raw(),
                )),
                offset: 0,
                size: 4,
            }],
        ),
        (draw_set_layout.clone(), vec![]),
    ]
    .map(|(set_layout, push_constant_ranges)| {
        request!(
            vulkan,
            responses,
            CreatePipelineLayoutResponse::PipelineLayoutCreated,
            vulkan::CreatePipelineLayoutRequest {
                tag: (),
                device: device.clone(),
                set_layouts: vec![set_layout],
                push_constant_ranges,
            }
        )
        .pipeline_layout
    });

    let compute_pipeline = request!(
        vulkan,
        responses,
        CreateComputePipelineResponse::PipelineCreated,
        vulkan::CreateComputePipelineRequest {
            tag: (),
            device: device.clone(),
            stage: compute_stage,
            layout: compute_layout.clone(),
        }
    )
    .pipeline;
    let image_format = vulkan::Format(u64::try_from(vk::Format::R8G8B8A8_UNORM.as_raw()).unwrap());
    let stencil = vulkan::StencilOpState {
        fail_op: vulkan::StencilOp(0),
        pass_op: vulkan::StencilOp(0),
        depth_fail_op: vulkan::StencilOp(0),
        compare_op: vulkan::CompareOp(0),
        compare_mask: 0,
        write_mask: 0,
        reference: 0,
    };
    let draw_pipeline = request!(
        vulkan,
        responses,
        CreateGraphicsPipelineResponse::PipelineCreated,
        vulkan::CreateGraphicsPipelineRequest {
            tag: (),
            device: device.clone(),
            stages: vec![vertex_stage, fragment_stage],
            vertex_bindings: vec![vulkan::VertexInputBinding {
                binding: 0,
                stride: 8,
                input_rate: vulkan::VertexInputRate(0),
            }],
            vertex_attributes: vec![vulkan::VertexInputAttribute {
                location: 0,
                binding: 0,
                format: vulkan::Format(u64::try_from(vk::Format::R32G32_SFLOAT.as_raw()).unwrap()),
                offset: 0,
            }],
            topology: vulkan::PrimitiveTopology(
                u64::try_from(vk::PrimitiveTopology::TRIANGLE_LIST.as_raw()).unwrap()
            ),
            primitive_restart_enable: false,
            patch_control_points: 0,
            // The content is ignored because the state is dynamic.
            viewports: vec![vulkan::Viewport {
                x: 0.0,
                y: 0.0,
                width: 1.0,
                height: 1.0,
                min_depth: 0.0,
                max_depth: 1.0,
            }],
            scissors: vec![vulkan::Rect2d {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            }],
            rasterization_state: vulkan::PipelineRasterizationState {
                depth_clamp_enable: false,
                rasterizer_discard_enable: false,
                polygon_mode: vulkan::PolygonMode(0),
                cull_mode: vulkan::CullModeFlags(0),
                front_face: vulkan::FrontFace(0),
                depth_bias: None,
                line_width: 1.0,
                provoking_vertex_last,
            },
            multisample_state: vulkan::PipelineMultisampleState {
                rasterization_samples: vulkan::SampleCount(1),
                min_sample_shading: None,
                sample_mask: vec![],
                alpha_to_coverage_enable: false,
                alpha_to_one_enable: false,
            },
            depth_stencil_state: vulkan::PipelineDepthStencilState {
                depth_test_enable: false,
                depth_write_enable: false,
                depth_compare_op: vulkan::CompareOp(0),
                depth_bounds: None,
                stencil_test_enable: false,
                front: stencil.clone(),
                back: stencil,
            },
            color_blend_state: vulkan::PipelineColorBlendState {
                logic_op: None,
                attachments: vec![vulkan::PipelineColorBlendAttachmentState {
                    blend: None,
                    color_write_mask: 0b1111,
                }],
                blend_constants: vulkan::BlendConstants {
                    r: 0.0,
                    g: 0.0,
                    b: 0.0,
                    a: 0.0,
                },
            },
            dynamic_states: [vk::DynamicState::VIEWPORT, vk::DynamicState::SCISSOR]
                .into_iter()
                .map(|state| vulkan::DynamicState(u64::try_from(state.as_raw()).unwrap()))
                .collect::<Vec<_>>(),
            layout: draw_layout.clone(),
            rendering_info: vulkan::PipelineRenderingInfo {
                view_mask: 0,
                color_attachment_formats: vec![Some(image_format.clone())],
                depth_attachment_format: None,
                stencil_attachment_format: None,
            },
        }
    )
    .pipeline;

    // The module is only necessary for creating the pipelines.
    destroy!(vulkan, shader_module);

    for _ in 0..20 {
        let (width, height) = (rand::random_range(1..200u32), rand::random_range(1..200u32));
        let num_pixels = usize::try_from(width * height).unwrap();
        let multiplier = rand::random::<u32>();
        let pixels = (0..num_pixels)
            .map(|_| rand::random::<u32>())
            .collect::<Vec<_>>();

        // The first buffer contains the pixels, the second one the vertices followed with the
        // indices, and the third one receives the output.
        let vertices = [0.0f32, 0.0, 1.0, 0.0, 0.0, 1.0, 1.0, 1.0]
            .into_iter()
            .flat_map(f32::to_ne_bytes)
            .chain([0u16, 1, 2, 2, 1, 3].into_iter().flat_map(u16::to_ne_bytes))
            .collect::<Vec<_>>();
        let buffers = [
            (
                pixels
                    .iter()
                    .flat_map(|pixel| pixel.to_ne_bytes())
                    .collect::<Vec<_>>(),
                vk::BufferUsageFlags::STORAGE_BUFFER | vk::BufferUsageFlags::TRANSFER_SRC,
            ),
            (
                vertices,
                vk::BufferUsageFlags::VERTEX_BUFFER | vk::BufferUsageFlags::INDEX_BUFFER,
            ),
            (vec![0; num_pixels * 4], vk::BufferUsageFlags::TRANSFER_DST),
        ]
        .map(|(content, usage)| {
            let created = request!(
                vulkan,
                responses,
                CreateBufferResponse::BufferCreated,
                vulkan::CreateBufferRequest {
                    tag: (),
                    device: device.clone(),
                    size: u64::try_from(content.len()).unwrap(),
                    usage: vulkan::BufferUsageFlags(u64::from(usage.as_raw())),
                    concurrent_queue_families: vec![],
                }
            );
            let memory = request!(
                vulkan,
                responses,
                AllocateMemoryResponse::MemoryAllocated,
                vulkan::AllocateMemoryRequest {
                    tag: (),
                    device: device.clone(),
                    allocation_size: created.memory_requirements.size,
                    memory_type_index: (0..)
                        .zip(&memory_types)
                        .find(|(index, memory_type)| {
                            created.memory_requirements.memory_type_bits & (1 << index) != 0
                                && vk::MemoryPropertyFlags::from_raw(memory_type.property_flags)
                                    .contains(vk::MemoryPropertyFlags::HOST_VISIBLE)
                        })
                        .unwrap()
                        .0,
                }
            )
            .memory;
            request!(
                vulkan,
                responses,
                BindBufferMemoryResponse::Success,
                vulkan::BindBufferMemoryRequest {
                    tag: (),
                    buffer: created.buffer.clone(),
                    memory: memory.clone(),
                    memory_offset: 0,
                }
            );
            let mut content = content;
            content.resize(
                usize::try_from(created.memory_requirements.size).unwrap(),
                0,
            );
            request!(
                vulkan,
                responses,
                FlushMemoryResponse::Success,
                vulkan::FlushMemoryRequest {
                    tag: (),
                    memory_ranges: vec![vulkan::FlushedMemoryRange {
                        memory: memory.clone(),
                        offset: 0,
                        data: &content,
                    }],
                }
            );
            (created.buffer, memory, created.memory_requirements.size)
        });

        let extent = vulkan::Extent3d {
            width,
            height,
            depth: 1,
        };
        let subresource_range = vulkan::ImageSubresourceRange {
            aspect_mask: vulkan::ImageAspectFlags(1),
            base_mip_level: 0,
            level_count: 1,
            base_array_layer: 0,
            layer_count: 1,
        };
        let [texture, target] = [
            vk::ImageUsageFlags::SAMPLED | vk::ImageUsageFlags::TRANSFER_DST,
            vk::ImageUsageFlags::COLOR_ATTACHMENT | vk::ImageUsageFlags::TRANSFER_SRC,
        ]
        .map(|usage| {
            let created = request!(
                vulkan,
                responses,
                CreateImageResponse::ImageCreated,
                vulkan::CreateImageRequest {
                    tag: (),
                    device: device.clone(),
                    flags: vulkan::ImageCreateFlags(0),
                    image_type: vulkan::ImageType(1),
                    format: image_format.clone(),
                    extent: extent.clone(),
                    mip_levels: 1,
                    array_layers: 1,
                    samples: vulkan::SampleCount(1),
                    tiling: vulkan::ImageTiling(0),
                    usage: vulkan::ImageUsageFlags(u64::from(usage.as_raw())),
                    concurrent_queue_families: vec![],
                    initial_layout: vulkan::ImageLayout(0),
                }
            );
            let memory = request!(
                vulkan,
                responses,
                AllocateMemoryResponse::MemoryAllocated,
                vulkan::AllocateMemoryRequest {
                    tag: (),
                    device: device.clone(),
                    allocation_size: created.memory_requirements.size,
                    memory_type_index: created
                        .memory_requirements
                        .memory_type_bits
                        .trailing_zeros(),
                }
            )
            .memory;
            request!(
                vulkan,
                responses,
                BindImageMemoryResponse::Success,
                vulkan::BindImageMemoryRequest {
                    tag: (),
                    image: created.image.clone(),
                    memory: memory.clone(),
                    memory_offset: 0,
                }
            );
            let view = request!(
                vulkan,
                responses,
                CreateImageViewResponse::ImageViewCreated,
                vulkan::CreateImageViewRequest {
                    tag: (),
                    device: device.clone(),
                    image: created.image.clone(),
                    view_type: vulkan::ImageViewType(1),
                    format: image_format.clone(),
                    components: vulkan::ComponentMapping {
                        r: vulkan::ComponentSwizzle(0),
                        g: vulkan::ComponentSwizzle(0),
                        b: vulkan::ComponentSwizzle(0),
                        a: vulkan::ComponentSwizzle(0),
                    },
                    subresource_range: subresource_range.clone(),
                }
            )
            .image_view;
            // The memory remains allocated for as long as the image is bound to it.
            destroy!(vulkan, memory);
            (created.image, view)
        });

        let descriptor_pool = request!(
            vulkan,
            responses,
            CreateDescriptorPoolResponse::DescriptorPoolCreated,
            vulkan::CreateDescriptorPoolRequest {
                tag: (),
                device: device.clone(),
                max_sets: 2,
                pool_sizes: [
                    vk::DescriptorType::STORAGE_BUFFER,
                    vk::DescriptorType::SAMPLED_IMAGE,
                    vk::DescriptorType::SAMPLER,
                ]
                .into_iter()
                .map(|ty| vulkan::DescriptorPoolSize {
                    descriptor_type: vulkan::DescriptorType(u64::try_from(ty.as_raw()).unwrap()),
                    descriptor_count: 1,
                })
                .collect::<Vec<_>>(),
                update_after_bind: false,
            }
        )
        .descriptor_pool;
        let descriptor_sets = request!(
            vulkan,
            responses,
            AllocateDescriptorSetsResponse::DescriptorSetsAllocated,
            vulkan::AllocateDescriptorSetsRequest {
                tag: (),
                descriptor_pool: descriptor_pool.clone(),
                descriptor_sets: [&compute_set_layout, &draw_set_layout]
                    .into_iter()
                    .map(|layout| vulkan::DescriptorSetAllocateInfo {
                        layout: layout.clone(),
                        variable_descriptor_count: 0,
                    })
                    .collect::<Vec<_>>(),
            }
        )
        .descriptor_sets;
        let descriptor_writes = [
            (
                0,
                0,
                vulkan::WriteDescriptorSetDescriptors::BufferDescriptors(
                    vulkan::BufferDescriptors {
                        tag: (),
                        descriptors: vec![vulkan::DescriptorBufferInfo {
                            buffer: buffers[0].0.clone(),
                            offset: 0,
                            range: vk::WHOLE_SIZE,
                        }],
                    },
                ),
            ),
            (
                1,
                0,
                vulkan::WriteDescriptorSetDescriptors::ImageDescriptors(vulkan::ImageDescriptors {
                    tag: (),
                    descriptors: vec![vulkan::DescriptorImageInfo {
                        sampler: None,
                        image_view: Some(texture.1.clone()),
                        image_layout: vulkan::ImageLayout(5),
                    }],
                }),
            ),
            (
                1,
                1,
                vulkan::WriteDescriptorSetDescriptors::ImageDescriptors(vulkan::ImageDescriptors {
                    tag: (),
                    descriptors: vec![vulkan::DescriptorImageInfo {
                        sampler: Some(sampler.clone()),
                        image_view: None,
                        image_layout: vulkan::ImageLayout(0),
                    }],
                }),
            ),
        ]
        .into_iter()
        .map(
            |(set, dst_binding, descriptors)| vulkan::WriteDescriptorSet {
                dst_set: descriptor_sets[set].clone(),
                dst_binding,
                dst_array_element: 0,
                descriptors,
            },
        )
        .collect::<Vec<_>>();
        request!(
            vulkan,
            responses,
            UpdateDescriptorSetsResponse::Success,
            vulkan::UpdateDescriptorSetsRequest {
                tag: (),
                descriptor_writes,
            }
        );

        let query_pool = request!(
            vulkan,
            responses,
            CreateQueryPoolResponse::QueryPoolCreated,
            vulkan::CreateQueryPoolRequest {
                tag: (),
                device: device.clone(),
                query_type: vulkan::QueryType(0),
                query_count: 1,
                pipeline_statistics: vulkan::QueryPipelineStatisticFlags(0),
            }
        )
        .query_pool;

        let scissor_width = rand::random_range(1..=width);
        let scissor_height = rand::random_range(1..=height);
        let scissor = vulkan::Rect2d {
            x: i64::from(rand::random_range(0..=width - scissor_width)),
            y: i64::from(rand::random_range(0..=height - scissor_height)),
            width: scissor_width,
            height: scissor_height,
        };

        // Barrier between everything that comes before and everything that comes after.
        let [to_transfer, to_draw, to_readback, to_host] = [
            // Old and new layouts of the texture and of the target.
            Some([(0, 7), (0, 2)]),
            Some([(7, 5), (2, 2)]),
            Some([(5, 5), (2, 6)]),
            None,
        ]
        .map(|layouts| {
            let everything = vulkan::PipelineStageFlags(
                (vk::PipelineStageFlags2::ALL_COMMANDS | vk::PipelineStageFlags2::HOST).as_raw(),
            );
            let write = vulkan::AccessFlags(vk::AccessFlags2::MEMORY_WRITE.as_raw());
            let read_write = vulkan::AccessFlags(
                (vk::AccessFlags2::MEMORY_READ | vk::AccessFlags2::MEMORY_WRITE).as_raw(),
            );
            vulkan::Command::PipelineBarrierCommand(vulkan::PipelineBarrierCommand {
                tag: (),
                memory_barriers: vec![vulkan::MemoryBarrier {
                    src_stage_mask: everything.clone(),
                    src_access_mask: write.clone(),
                    dst_stage_mask: everything.clone(),
                    dst_access_mask: read_write.clone(),
                }],
                buffer_memory_barriers: vec![],
                image_memory_barriers: layouts
                    .into_iter()
                    .flat_map(|layouts| [&texture, &target].into_iter().zip(layouts))
                    .map(
                        |((image, _), (old_layout, new_layout))| vulkan::ImageMemoryBarrier {
                            src_stage_mask: everything.clone(),
                            src_access_mask: write.clone(),
                            dst_stage_mask: everything.clone(),
                            dst_access_mask: read_write.clone(),
                            old_layout: vulkan::ImageLayout(old_layout),
                            new_layout: vulkan::ImageLayout(new_layout),
                            queue_family_transfer: None,
                            image: image.clone(),
                            subresource_range: subresource_range.clone(),
                        },
                    )
                    .collect::<Vec<_>>(),
            })
        });
        let copy_region = vulkan::BufferImageCopy {
            buffer_offset: 0,
            buffer_row_length: 0,
            buffer_image_height: 0,
            image_subresource: vulkan::ImageSubresourceLayers {
                aspect_mask: vulkan::ImageAspectFlags(1),
                mip_level: 0,
                base_array_layer: 0,
                layer_count: 1,
            },
            image_offset: vulkan::Offset3d { x: 0, y: 0, z: 0 },
            image_extent: extent,
        };
        let mut clear_value = [0; 16];
        clear_value[..4].copy_from_slice(&1.0f32.to_ne_bytes());
        clear_value[8..12].copy_from_slice(&1.0f32.to_ne_bytes());
        let multiplier_bytes = multiplier.to_ne_bytes();
        let commands = vec![
            vulkan::Command::ResetQueryPoolCommand(vulkan::ResetQueryPoolCommand {
                tag: (),
                query_pool: query_pool.clone(),
                first_query: 0,
                query_count: 1,
            }),
            vulkan::Command::BindPipelineCommand(vulkan::BindPipelineCommand {
                tag: (),
                pipeline: compute_pipeline.clone(),
            }),
            vulkan::Command::BindDescriptorSetsCommand(vulkan::BindDescriptorSetsCommand {
                tag: (),
                pipeline_bind_point: vulkan::PipelineBindPoint(1),
                layout: compute_layout.clone(),
                first_set: 0,
                descriptor_sets: vec![descriptor_sets[0].clone()],
                dynamic_offsets: vec![],
            }),
            vulkan::Command::PushConstantsCommand(vulkan::PushConstantsCommand {
                tag: (),
                layout: compute_layout.clone(),
                stage_flags: vulkan::ShaderStageFlags(u64::from(
                    vk::ShaderStageFlags::COMPUTE.as_raw(),
                )),
                offset: 0,
                values: &multiplier_bytes,
            }),
            vulkan::Command::DispatchCommand(vulkan::DispatchCommand {
                tag: (),
                group_count_x: (width * height).div_ceil(64),
                group_count_y: 1,
                group_count_z: 1,
            }),
            to_transfer,
            vulkan::Command::CopyBufferToImageCommand(vulkan::CopyBufferToImageCommand {
                tag: (),
                src_buffer: buffers[0].0.clone(),
                dst_image: texture.0.clone(),
                dst_image_layout: vulkan::ImageLayout(7),
                regions: vec![copy_region.clone()],
            }),
            to_draw,
            vulkan::Command::BeginQueryCommand(vulkan::BeginQueryCommand {
                tag: (),
                query_pool: query_pool.clone(),
                query: 0,
                precise: false,
            }),
            vulkan::Command::BeginRenderingCommand(vulkan::BeginRenderingCommand {
                tag: (),
                render_area: vulkan::Rect2d {
                    x: 0,
                    y: 0,
                    width,
                    height,
                },
                layer_count: 1,
                view_mask: 0,
                color_attachments: vec![Some(vulkan::ColorAttachment {
                    image_view: target.1.clone(),
                    image_layout: vulkan::ImageLayout(2),
                    resolve: None,
                    load_op: vulkan::AttachmentLoadOp(1),
                    store_op: vulkan::AttachmentStoreOp(0),
                    clear_value: vulkan::ClearColorValue(clear_value),
                })],
                depth_attachment: None,
                stencil_attachment: None,
            }),
            vulkan::Command::BindPipelineCommand(vulkan::BindPipelineCommand {
                tag: (),
                pipeline: draw_pipeline.clone(),
            }),
            vulkan::Command::SetViewportCommand(vulkan::SetViewportCommand {
                tag: (),
                first_viewport: 0,
                viewports: vec![vulkan::Viewport {
                    x: 0.0,
                    y: 0.0,
                    width: f32::from(u16::try_from(width).unwrap()),
                    height: f32::from(u16::try_from(height).unwrap()),
                    min_depth: 0.0,
                    max_depth: 1.0,
                }],
            }),
            vulkan::Command::SetScissorCommand(vulkan::SetScissorCommand {
                tag: (),
                first_scissor: 0,
                scissors: vec![scissor.clone()],
            }),
            vulkan::Command::BindDescriptorSetsCommand(vulkan::BindDescriptorSetsCommand {
                tag: (),
                pipeline_bind_point: vulkan::PipelineBindPoint(0),
                layout: draw_layout.clone(),
                first_set: 0,
                descriptor_sets: vec![descriptor_sets[1].clone()],
                dynamic_offsets: vec![],
            }),
            vulkan::Command::BindVertexBuffersCommand(vulkan::BindVertexBuffersCommand {
                tag: (),
                first_binding: 0,
                buffers: vec![vulkan::VertexBuffer {
                    buffer: buffers[1].0.clone(),
                    offset: 0,
                }],
            }),
            vulkan::Command::BindIndexBufferCommand(vulkan::BindIndexBufferCommand {
                tag: (),
                buffer: buffers[1].0.clone(),
                offset: 32,
                index_type: vulkan::IndexType(0),
            }),
            vulkan::Command::DrawIndexedCommand(vulkan::DrawIndexedCommand {
                tag: (),
                index_count: 6,
                instance_count: 1,
                first_index: 0,
                vertex_offset: 0,
                first_instance: 0,
            }),
            vulkan::Command::EndRenderingCommand(vulkan::EndRenderingCommand { tag: () }),
            vulkan::Command::EndQueryCommand(vulkan::EndQueryCommand {
                tag: (),
                query_pool: query_pool.clone(),
                query: 0,
            }),
            to_readback,
            vulkan::Command::CopyImageToBufferCommand(vulkan::CopyImageToBufferCommand {
                tag: (),
                src_image: target.0.clone(),
                src_image_layout: vulkan::ImageLayout(6),
                dst_buffer: buffers[2].0.clone(),
                regions: vec![copy_region],
            }),
            to_host,
        ];
        let command_buffer = request!(
            vulkan,
            responses,
            CreateCommandBufferResponse::CommandBufferCreated,
            vulkan::CreateCommandBufferRequest {
                tag: (),
                device: device.clone(),
                queue_family_index: 0,
                one_time_submit: true,
                simultaneous_use: false,
                commands,
            }
        )
        .command_buffer;
        let fence = request!(
            vulkan,
            responses,
            CreateFenceResponse::FenceCreated,
            vulkan::CreateFenceRequest {
                tag: (),
                device: device.clone(),
                signaled: false,
            }
        )
        .fence;
        request!(
            vulkan,
            responses,
            QueueSubmitResponse::Success,
            vulkan::QueueSubmitRequest {
                tag: (),
                device: device.clone(),
                queue_family_index: 0,
                queue_index: 0,
                submits: vec![vulkan::SubmitInfo {
                    wait_semaphores: vec![],
                    command_buffers: vec![command_buffer.clone()],
                    signal_semaphores: vec![],
                }],
                fence: Some(fence.clone()),
            }
        );

        // The GPU is still using these, directly or indirectly.
        for object in [
            command_buffer.0,
            descriptor_pool.0,
            texture.0.0,
            texture.1.0,
            target.0.0,
            target.1.0,
            buffers[0].0.0,
            buffers[1].1.0,
            buffers[2].0.0,
        ] {
            destroy!(vulkan, vulkan::Buffer(object));
        }

        request!(
            vulkan,
            responses,
            WaitForFencesResponse::Success,
            vulkan::WaitForFencesRequest {
                tag: (),
                fences: vec![fence.clone()],
                wait_all: true,
                timeout: u64::MAX,
            }
        );
        let results = request!(
            vulkan,
            responses,
            GetQueryPoolResultsResponse::QueryPoolResults,
            vulkan::GetQueryPoolResultsRequest {
                tag: (),
                query_pool: query_pool.clone(),
                first_query: 0,
                query_count: 1,
            }
        )
        .results;
        assert!(results[0].as_ref().unwrap().0[0] > 0);

        let output = request!(
            vulkan,
            responses,
            InvalidateMemoryResponse::MemoryInvalidated,
            vulkan::InvalidateMemoryRequest {
                tag: (),
                memory_ranges: vec![vulkan::InvalidatedMemoryRange {
                    memory: buffers[2].1.clone(),
                    offset: 0,
                    size: buffers[2].2,
                }],
            }
        )
        .data;
        let output = output[0].as_chunks::<4>().0;
        for y in 0..height {
            for x in 0..width {
                let index = usize::try_from(y * width + x).unwrap();
                let (x, y) = (i64::from(x), i64::from(y));
                let expected = if x >= scissor.x
                    && x < scissor.x + i64::from(scissor.width)
                    && y >= scissor.y
                    && y < scissor.y + i64::from(scissor.height)
                {
                    pixels[index].wrapping_mul(multiplier).to_ne_bytes()
                } else {
                    [255, 0, 255, 0]
                };
                assert_eq!(output[index], expected, "at {x}, {y}");
            }
        }

        for object in [
            fence.0,
            query_pool.0,
            buffers[0].1.0,
            buffers[1].0.0,
            buffers[2].1.0,
        ] {
            destroy!(vulkan, vulkan::Buffer(object));
        }
    }
}

/// Verifies that the tags of the interface are the ones that its documentation describes.
#[test]
fn tags_are_hashes_of_names() {
    let mut name = None;
    let mut num_tags = 0;
    for line in include_str!("../../../interfaces/vulkan.cddl").lines() {
        if let Some((rule, _)) = line.split_once(" = [") {
            name = Some(rule);
        } else if let Some(tag) = line.trim().strip_prefix("tag: ") {
            let name = name.take().unwrap();
            assert_eq!(
                tag,
                format!(
                    "{:#018x},",
                    twox_hash::XxHash64::oneshot(0, name.as_bytes())
                ),
                "wrong tag for {name}"
            );
            num_tags += 1;
        }
    }
    assert!(num_tags > 100);
}

/// Performs random operations on swapchains, and compares the content of the buffers of the windows
/// with what the program has presented.
#[test]
fn random_swapchain_operations() {
    let driver =
        std::env::var_os("TEST_VULKAN_DRIVER").unwrap_or(OsString::from("libvulkan_lvp.so"));

    let physical_devices = crate::load_driver(&driver, None).unwrap();
    let (events_tx, events) = mpsc::channel();
    let displays = (0..3)
        .map(|index| Display {
            name: format!("display {index}"),
            physical_dimensions: (rand::random_range(0..1000), rand::random_range(0..1000)),
            resolution: (rand::random_range(1..500), rand::random_range(1..500)),
            refresh_rate: rand::random(),
        })
        .collect::<Vec<_>>();
    let mut vulkan = Vulkan::new(physical_devices, displays.clone(), 0, events_tx);

    let device = request!(
        vulkan,
        events,
        CreateDeviceResponse::DeviceCreated,
        vulkan::CreateDeviceRequest {
            tag: (),
            physical_device: vulkan::PhysicalDevice(0),
            queues: vec![vulkan::DeviceQueueCreateInfo {
                queue_family_index: 0,
                queue_priorities: vec![1.0],
            }],
            enabled_features: vec![],
        }
    )
    .device;

    let reported_displays = request!(
        vulkan,
        events,
        EnumerateDisplaysResponse::Displays,
        vulkan::EnumerateDisplaysRequest {
            tag: (),
            physical_device: vulkan::PhysicalDevice(0),
        }
    )
    .displays;
    assert_eq!(reported_displays.len(), displays.len());

    // Swapchain created by the previous iteration, its window, and its requests that haven't been
    // answered yet.
    let mut old_swapchain = None::<(vulkan::Swapchain, u32, VecDeque<(u32, vulkan::Semaphore)>)>;

    for _ in 0..10 {
        let display_index = rand::random_range(0..displays.len());
        let display = &displays[display_index];
        let reported_display = &reported_displays[display_index];
        assert_eq!(reported_display.display_name, display.name);
        let display_mode = &reported_display.modes[0];
        let (width, height) = display.resolution;
        assert_eq!(
            display_mode.visible_region,
            vulkan::Extent2d { width, height }
        );

        let capabilities = request!(
            vulkan,
            events,
            GetSwapchainCapabilitiesResponse::SwapchainCapabilities,
            vulkan::GetSwapchainCapabilitiesRequest {
                tag: (),
                physical_device: vulkan::PhysicalDevice(0),
                display_mode: display_mode.display_mode.clone(),
            }
        );
        assert!(capabilities.queue_family_indices.contains(&0));
        let format =
            capabilities.formats[rand::random_range(0..capabilities.formats.len())].clone();
        let min_image_count = rand::random_range(0..=capabilities.max_image_count);

        let mut message = Vec::new();
        vulkan::CreateSwapchainRequest {
            tag: (),
            device: device.clone(),
            display_mode: display_mode.display_mode.clone(),
            min_image_count,
            image_format: format.clone(),
            image_usage: vulkan::ImageUsageFlags(u64::from(
                vk::ImageUsageFlags::TRANSFER_DST.as_raw(),
            )),
            concurrent_queue_families: vec![],
            old_swapchain: old_swapchain
                .as_ref()
                .map(|(swapchain, _, _)| swapchain.clone()),
        }
        .encode_into(|bytes| message.extend_from_slice(bytes));
        assert_eq!(vulkan.request(5, &message), Ok(()));
        for (expected_id, _) in old_swapchain.iter().flat_map(|(_, _, waiting)| waiting) {
            let Event::Response(Response { id, message }) =
                events.recv_timeout(Duration::from_secs(60)).unwrap()
            else {
                panic!()
            };
            assert_eq!(id, *expected_id);
            assert!(matches!(
                vulkan::AcquireNextImageResponse::decode(&message),
                Ok(vulkan::AcquireNextImageResponse::Error(vulkan::Error { tag: (), result }))
                    if result == i64::from(vk::Result::ERROR_OUT_OF_DATE_KHR.as_raw())
            ));
        }
        let Event::CreateWindow {
            window,
            display: window_display,
            buffer_count,
        } = events.recv_timeout(Duration::from_secs(60)).unwrap()
        else {
            panic!()
        };
        assert_eq!(usize::try_from(window_display).unwrap(), display_index);
        assert_eq!(buffer_count, min_image_count.max(2));

        // The old swapchain can't be used anymore, but still exists.
        if let Some((old_swapchain, old_window, _)) = old_swapchain.take() {
            let error = request!(
                vulkan,
                events,
                AcquireNextImageResponse::Error,
                vulkan::AcquireNextImageRequest {
                    tag: (),
                    swapchain: old_swapchain.clone(),
                    semaphore: None,
                    fence: None,
                }
            );
            assert_eq!(
                error.result,
                i64::from(vk::Result::ERROR_OUT_OF_DATE_KHR.as_raw())
            );
            destroy!(vulkan, old_swapchain);
            assert_eq!(
                events.recv_timeout(Duration::from_secs(60)).unwrap(),
                Event::DestroyWindow { window: old_window }
            );
        }

        if rand::random_ratio(1, 5) {
            vulkan.window_creation_failed(window);
            let Event::Response(Response { id: 5, message }) =
                events.recv_timeout(Duration::from_secs(60)).unwrap()
            else {
                panic!()
            };
            assert!(matches!(
                vulkan::CreateSwapchainResponse::decode(&message),
                Ok(vulkan::CreateSwapchainResponse::Error(_))
            ));
            continue;
        }

        let pitch = (width + rand::random_range(0..100)) * 4;
        let buffers = (0..buffer_count)
            .map(|_| {
                let fd =
                    rustix::fs::memfd_create("buffer", rustix::fs::MemfdFlags::CLOEXEC).unwrap();
                rustix::fs::ftruncate(&fd, u64::from(pitch) * u64::from(height)).unwrap();
                std::fs::File::from(fd)
            })
            .collect::<Vec<_>>();
        vulkan.window_created(
            window,
            pitch,
            buffers
                .iter()
                .map(|buffer| buffer.try_clone().unwrap().into())
                .collect::<Vec<_>>(),
        );
        let Event::Response(Response { id: 5, message }) =
            events.recv_timeout(Duration::from_secs(60)).unwrap()
        else {
            panic!()
        };
        let Ok(vulkan::CreateSwapchainResponse::SwapchainCreated(vulkan::SwapchainCreated {
            tag: (),
            swapchain,
            images,
        })) = vulkan::CreateSwapchainResponse::decode(&message)
        else {
            panic!()
        };
        assert_eq!(images.len(), buffers.len());

        // Images by state. The acquired ones are associated with the semaphore to wait for.
        let mut available = (0..buffer_count).collect::<Vec<_>>();
        let mut acquired = Vec::<(u32, vulkan::Semaphore)>::new();
        let mut presented = VecDeque::<u32>::new();
        // Identifiers and semaphores of the requests that haven't been answered yet.
        let mut waiting = VecDeque::<(u32, vulkan::Semaphore)>::new();
        let mut next_request_id = 100;

        for _ in 0..100 {
            match rand::random_range(0..4) {
                0 if waiting.len() < 3 => {
                    let semaphore = request!(
                        vulkan,
                        events,
                        CreateSemaphoreResponse::SemaphoreCreated,
                        vulkan::CreateSemaphoreRequest {
                            tag: (),
                            device: device.clone(),
                            initial_value: None,
                        }
                    )
                    .semaphore;
                    let mut message = Vec::new();
                    vulkan::AcquireNextImageRequest {
                        tag: (),
                        swapchain: swapchain.clone(),
                        semaphore: Some(semaphore.clone()),
                        fence: None,
                    }
                    .encode_into(|bytes| message.extend_from_slice(bytes));
                    assert_eq!(vulkan.request(next_request_id, &message), Ok(()));
                    waiting.push_back((next_request_id, semaphore));
                    next_request_id += 1;
                }
                1 if !acquired.is_empty() => {
                    let (index, acquire_semaphore) =
                        acquired.swap_remove(rand::random_range(0..acquired.len()));
                    let present_semaphore = request!(
                        vulkan,
                        events,
                        CreateSemaphoreResponse::SemaphoreCreated,
                        vulkan::CreateSemaphoreRequest {
                            tag: (),
                            device: device.clone(),
                            initial_value: None,
                        }
                    )
                    .semaphore;

                    // Fill the image with either black or white in each component, as these are
                    // the same in all color spaces.
                    let color = core::array::from_fn::<bool, 4, _>(|_| rand::random());
                    let mut clear_value = [0; 16];
                    for (bytes, component) in
                        clear_value.as_chunks_mut::<4>().0.iter_mut().zip(color)
                    {
                        *bytes = f32::from(u8::from(component)).to_ne_bytes();
                    }
                    let subresource_range = vulkan::ImageSubresourceRange {
                        aspect_mask: vulkan::ImageAspectFlags(1),
                        base_mip_level: 0,
                        level_count: 1,
                        base_array_layer: 0,
                        layer_count: 1,
                    };
                    let image = &images[usize::try_from(index).unwrap()];
                    let [to_clear, to_present] = [
                        (0, 7),
                        (
                            7,
                            u32::try_from(vk::ImageLayout::PRESENT_SRC_KHR.as_raw()).unwrap(),
                        ),
                    ]
                    .map(|(old_layout, new_layout)| {
                        vulkan::Command::PipelineBarrierCommand(vulkan::PipelineBarrierCommand {
                            tag: (),
                            memory_barriers: vec![],
                            buffer_memory_barriers: vec![],
                            image_memory_barriers: vec![vulkan::ImageMemoryBarrier {
                                src_stage_mask: vulkan::PipelineStageFlags(
                                    vk::PipelineStageFlags2::ALL_COMMANDS.as_raw(),
                                ),
                                src_access_mask: vulkan::AccessFlags(
                                    vk::AccessFlags2::MEMORY_WRITE.as_raw(),
                                ),
                                dst_stage_mask: vulkan::PipelineStageFlags(
                                    vk::PipelineStageFlags2::ALL_COMMANDS.as_raw(),
                                ),
                                dst_access_mask: vulkan::AccessFlags(
                                    vk::AccessFlags2::MEMORY_WRITE.as_raw(),
                                ),
                                old_layout: vulkan::ImageLayout(old_layout),
                                new_layout: vulkan::ImageLayout(new_layout),
                                queue_family_transfer: None,
                                image: image.clone(),
                                subresource_range: subresource_range.clone(),
                            }],
                        })
                    });
                    let command_buffer = request!(
                        vulkan,
                        events,
                        CreateCommandBufferResponse::CommandBufferCreated,
                        vulkan::CreateCommandBufferRequest {
                            tag: (),
                            device: device.clone(),
                            queue_family_index: 0,
                            one_time_submit: true,
                            simultaneous_use: false,
                            commands: vec![
                                to_clear,
                                vulkan::Command::ClearColorImageCommand(
                                    vulkan::ClearColorImageCommand {
                                        tag: (),
                                        image: image.clone(),
                                        image_layout: vulkan::ImageLayout(7),
                                        color: vulkan::ClearColorValue(clear_value),
                                        ranges: vec![subresource_range],
                                    },
                                ),
                                to_present,
                            ],
                        }
                    )
                    .command_buffer;
                    let [wait_semaphores, signal_semaphores] =
                        [&acquire_semaphore, &present_semaphore].map(|semaphore| {
                            vec![vulkan::SemaphoreSubmitInfo {
                                semaphore: semaphore.clone(),
                                value: 0,
                                stage_mask: vulkan::PipelineStageFlags(
                                    vk::PipelineStageFlags2::ALL_COMMANDS.as_raw(),
                                ),
                            }]
                        });
                    request!(
                        vulkan,
                        events,
                        QueueSubmitResponse::Success,
                        vulkan::QueueSubmitRequest {
                            tag: (),
                            device: device.clone(),
                            queue_family_index: 0,
                            queue_index: 0,
                            submits: vec![vulkan::SubmitInfo {
                                wait_semaphores,
                                command_buffers: vec![command_buffer.clone()],
                                signal_semaphores,
                            }],
                            fence: None,
                        }
                    );
                    let mut message = Vec::new();
                    vulkan::QueuePresentRequest {
                        tag: (),
                        device: device.clone(),
                        queue_family_index: 0,
                        queue_index: 0,
                        wait_semaphores: vec![present_semaphore.clone()],
                        swapchain: swapchain.clone(),
                        image_index: index,
                    }
                    .encode_into(|bytes| message.extend_from_slice(bytes));
                    assert_eq!(vulkan.request(5, &message), Ok(()));
                    for object in [command_buffer.0, acquire_semaphore.0, present_semaphore.0] {
                        destroy!(vulkan, vulkan::Buffer(object));
                    }
                    // The response and the message to `init` come from different threads.
                    let mut received =
                        [(); 2].map(|()| events.recv_timeout(Duration::from_secs(60)).unwrap());
                    received.sort_by_key(|event| matches!(event, Event::Present { .. }));
                    let [Event::Response(Response { id: 5, message }), present] = &received else {
                        panic!()
                    };
                    assert!(matches!(
                        vulkan::QueuePresentResponse::decode(message),
                        Ok(vulkan::QueuePresentResponse::Success(_))
                    ));
                    assert_eq!(
                        *present,
                        Event::Present {
                            window,
                            buffer: index
                        }
                    );
                    presented.push_back(index);

                    let mut content = vec![0; usize::try_from(pitch * height).unwrap()];
                    std::os::unix::fs::FileExt::read_exact_at(
                        &buffers[usize::try_from(index).unwrap()],
                        &mut content,
                        0,
                    )
                    .unwrap();
                    // The components are in a different order in memory.
                    let expected = [color[2], color[1], color[0], color[3]]
                        .map(|component| if component { 255 } else { 0 });
                    for row in content.chunks_exact(usize::try_from(pitch).unwrap()) {
                        assert!(
                            row.as_chunks::<4>()
                                .0
                                .iter()
                                .take(usize::try_from(width).unwrap())
                                .all(|pixel| *pixel == expected)
                        );
                    }
                }
                2 => {
                    if let Some(index) = presented.pop_front() {
                        vulkan.buffer_released(window, index);
                        available.push(index);
                    }
                }
                _ => {
                    // This image either doesn't exist or isn't acquired.
                    let image_index = rand::random_range(0..buffer_count + 3);
                    if acquired.iter().any(|(index, _)| *index == image_index) {
                        continue;
                    }
                    let error = request!(
                        vulkan,
                        events,
                        QueuePresentResponse::Error,
                        vulkan::QueuePresentRequest {
                            tag: (),
                            device: device.clone(),
                            queue_family_index: 0,
                            queue_index: 0,
                            wait_semaphores: vec![],
                            swapchain: swapchain.clone(),
                            image_index,
                        }
                    );
                    assert_eq!(
                        error.result,
                        i64::from(vk::Result::ERROR_VALIDATION_FAILED_EXT.as_raw())
                    );
                }
            }

            while !available.is_empty()
                && let Some((expected_id, semaphore)) = waiting.pop_front()
            {
                let Event::Response(Response { id, message }) =
                    events.recv_timeout(Duration::from_secs(60)).unwrap()
                else {
                    panic!()
                };
                assert_eq!(id, expected_id);
                let Ok(vulkan::AcquireNextImageResponse::NextImageAcquired(
                    vulkan::NextImageAcquired {
                        tag: (),
                        image_index,
                    },
                )) = vulkan::AcquireNextImageResponse::decode(&message)
                else {
                    panic!()
                };
                let position = available
                    .iter()
                    .position(|index| *index == image_index)
                    .unwrap();
                available.swap_remove(position);
                acquired.push((image_index, semaphore));
            }
            assert!(events.try_recv().is_err());
        }

        old_swapchain = Some((swapchain, window, waiting));
    }

    if let Some((swapchain, window, waiting)) = old_swapchain {
        destroy!(vulkan, swapchain);
        for _ in waiting {
            assert!(matches!(
                events.recv_timeout(Duration::from_secs(60)).unwrap(),
                Event::Response(_)
            ));
        }
        assert_eq!(
            events.recv_timeout(Duration::from_secs(60)).unwrap(),
            Event::DestroyWindow { window }
        );
    }
}
