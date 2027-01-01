// Copyright 2027  Pierre Krieger

//! These tests need a Vulkan driver. By default, they use lavapipe, which runs on the CPU and is
//! part of Mesa. The `TEST_VULKAN_DRIVER` environment variable can contain the path to another
//! driver. The messages are executed by `init-gpu-helper`, which the tests compile.

#![cfg(test)]

use crate::{commands, device, instance, pipelines, proc_addr, resources, sync, wsi};
use alloc::{vec, vec::Vec};
use ash::vk;
use core::ptr;

#[test]
fn random_operations() {
    /// Panics if the expression isn't `VK_SUCCESS`.
    macro_rules! check {
        ($result:expr) => {{
            let result = $result;
            assert_eq!(result, vk::Result::SUCCESS);
        }};
    }

    /// Returns the index of a memory type allowed by `$bits` that has the given properties.
    macro_rules! memory_type {
        ($memory_properties:expr, $bits:expr, $flags:expr) => {{
            let memory_properties: &vk::PhysicalDeviceMemoryProperties = &$memory_properties;
            (0..memory_properties.memory_type_count)
                .find(|index| {
                    $bits & (1 << index) != 0
                        && memory_properties.memory_types[crate::util::usize_from_u32(*index)]
                            .property_flags
                            .contains($flags)
                })
                .unwrap()
        }};
    }

    crate::transport::connect_to_helper(
        &std::env::var_os("TEST_VULKAN_DRIVER")
            .unwrap_or(std::ffi::OsString::from("libvulkan_lvp.so")),
    );

    // The functions are found through `vkGetInstanceProcAddr`, as programs do.
    let create_instance = {
        // SAFETY: the name is a valid string.
        let Some(function) = (unsafe {
            proc_addr::vkGetInstanceProcAddr(vk::Instance::null(), c"vkCreateInstance".as_ptr())
        }) else {
            panic!()
        };
        // SAFETY: the function has this signature.
        unsafe {
            core::mem::transmute::<unsafe extern "system" fn(), vk::PFN_vkCreateInstance>(function)
        }
    };
    let mut instance_handle = vk::Instance::null();
    // SAFETY: the parameters are valid.
    check!(unsafe {
        create_instance(
            &vk::InstanceCreateInfo::default().enabled_extension_names(&[
                ash::khr::surface::NAME.as_ptr(),
                ash::khr::display::NAME.as_ptr(),
            ]),
            ptr::null(),
            &mut instance_handle,
        )
    });
    // SAFETY: the name is a valid string.
    assert!(
        unsafe {
            proc_addr::vkGetInstanceProcAddr(instance_handle, c"vkCmdBeginRenderingKHR".as_ptr())
        }
        .is_some()
    );
    // SAFETY: the name is a valid string.
    assert!(
        unsafe { proc_addr::vkGetInstanceProcAddr(instance_handle, c"vkFooBar".as_ptr()) }
            .is_none()
    );

    let mut count = 0;
    // SAFETY: the parameters are valid.
    check!(unsafe {
        instance::vkEnumeratePhysicalDevices(instance_handle, &mut count, ptr::null_mut())
    });
    assert!(count >= 1);
    let mut physical_device = vk::PhysicalDevice::null();
    count = 1;
    // SAFETY: the parameters are valid.
    let result = unsafe {
        instance::vkEnumeratePhysicalDevices(instance_handle, &mut count, &mut physical_device)
    };
    assert!(result == vk::Result::SUCCESS || result == vk::Result::INCOMPLETE);

    let mut properties = vk::PhysicalDeviceProperties::default();
    let mut memory_properties = vk::PhysicalDeviceMemoryProperties::default();
    let mut features = vk::PhysicalDeviceFeatures::default();
    // SAFETY: the parameters are valid.
    unsafe {
        instance::vkGetPhysicalDeviceProperties(physical_device, &mut properties);
        instance::vkGetPhysicalDeviceMemoryProperties(physical_device, &mut memory_properties);
        instance::vkGetPhysicalDeviceFeatures(physical_device, &mut features);
    }
    assert_eq!(properties.api_version, vk::API_VERSION_1_1);
    assert_eq!(features.robust_buffer_access, vk::TRUE);
    assert!(memory_properties.memory_types_as_slice().iter().all(|ty| {
        !ty.property_flags
            .contains(vk::MemoryPropertyFlags::HOST_COHERENT)
    }));
    let mut format_properties = vk::FormatProperties::default();
    // SAFETY: the parameters are valid.
    unsafe {
        instance::vkGetPhysicalDeviceFormatProperties(
            physical_device,
            vk::Format::R8G8B8A8_UNORM,
            &mut format_properties,
        );
    }
    assert!(
        format_properties
            .optimal_tiling_features
            .contains(vk::FormatFeatureFlags::COLOR_ATTACHMENT)
    );

    let mut extensions = [vk::ExtensionProperties::default(); 8];
    count = 8;
    // SAFETY: the parameters are valid.
    check!(unsafe {
        instance::vkEnumerateDeviceExtensionProperties(
            physical_device,
            ptr::null(),
            &mut count,
            extensions.as_mut_ptr(),
        )
    });
    let extensions = &extensions[..crate::util::usize_from_u32(count)];
    assert!(
        extensions
            .iter()
            .any(|ext| ext.extension_name_as_c_str() == Ok(ash::khr::dynamic_rendering::NAME))
    );

    let mut family_count = 0;
    // SAFETY: the parameters are valid.
    unsafe {
        instance::vkGetPhysicalDeviceQueueFamilyProperties(
            physical_device,
            &mut family_count,
            ptr::null_mut(),
        );
    }
    let mut families =
        vec![vk::QueueFamilyProperties::default(); crate::util::usize_from_u32(family_count)];
    // SAFETY: the parameters are valid.
    unsafe {
        instance::vkGetPhysicalDeviceQueueFamilyProperties(
            physical_device,
            &mut family_count,
            families.as_mut_ptr(),
        );
    }
    let family_index = (0..)
        .zip(&families)
        .find(|(_, family)| {
            family
                .queue_flags
                .contains(vk::QueueFlags::GRAPHICS | vk::QueueFlags::COMPUTE)
        })
        .unwrap()
        .0;

    let mut device_handle = vk::Device::null();
    let extension_names = [
        ash::khr::dynamic_rendering::NAME.as_ptr(),
        ash::khr::swapchain::NAME.as_ptr(),
    ];
    // SAFETY: the parameters are valid.
    check!(unsafe {
        device::vkCreateDevice(
            physical_device,
            &vk::DeviceCreateInfo::default()
                .queue_create_infos(&[vk::DeviceQueueCreateInfo::default()
                    .queue_family_index(family_index)
                    .queue_priorities(&[1.0])])
                .enabled_extension_names(&extension_names),
            ptr::null(),
            &mut device_handle,
        )
    });
    let mut queue = vk::Queue::null();
    // SAFETY: the parameters are valid.
    unsafe { device::vkGetDeviceQueue(device_handle, family_index, 0, &mut queue) };

    let mut command_pool = vk::CommandPool::null();
    // SAFETY: the parameters are valid.
    check!(unsafe {
        commands::vkCreateCommandPool(
            device_handle,
            &vk::CommandPoolCreateInfo::default().queue_family_index(family_index),
            ptr::null(),
            &mut command_pool,
        )
    });
    let mut fence = vk::Fence::null();
    // SAFETY: the parameters are valid.
    check!(unsafe {
        sync::vkCreateFence(
            device_handle,
            &vk::FenceCreateInfo::default(),
            ptr::null(),
            &mut fence,
        )
    });

    // Compute pipeline that replaces each number of a buffer with `number * 3 + constant`.
    let shader = {
        let module = naga::front::wgsl::parse_str(
            "
            struct Constants { value: u32 }
            var<immediate> constants: Constants;
            @group(0) @binding(0) var<storage, read_write> data: array<u32>;

            @compute @workgroup_size(64)
            fn main(@builtin(global_invocation_id) id: vec3<u32>) {
                if id.x < arrayLength(&data) {
                    data[id.x] = data[id.x] * 3u + constants.value;
                }
            }
            ",
        )
        .unwrap();
        let info = naga::valid::Validator::new(
            naga::valid::ValidationFlags::all(),
            naga::valid::Capabilities::all(),
        )
        .validate(&module)
        .unwrap();
        naga::back::spv::write_vec(&module, &info, &naga::back::spv::Options::default(), None)
            .unwrap()
    };
    let mut shader_module = vk::ShaderModule::null();
    // SAFETY: the parameters are valid.
    check!(unsafe {
        pipelines::vkCreateShaderModule(
            device_handle,
            &vk::ShaderModuleCreateInfo::default().code(&shader),
            ptr::null(),
            &mut shader_module,
        )
    });
    let mut set_layout = vk::DescriptorSetLayout::null();
    // SAFETY: the parameters are valid.
    check!(unsafe {
        pipelines::vkCreateDescriptorSetLayout(
            device_handle,
            &vk::DescriptorSetLayoutCreateInfo::default().bindings(&[
                vk::DescriptorSetLayoutBinding::default()
                    .binding(0)
                    .descriptor_type(vk::DescriptorType::STORAGE_BUFFER)
                    .descriptor_count(1)
                    .stage_flags(vk::ShaderStageFlags::COMPUTE),
            ]),
            ptr::null(),
            &mut set_layout,
        )
    });
    let mut pipeline_layout = vk::PipelineLayout::null();
    // SAFETY: the parameters are valid.
    check!(unsafe {
        pipelines::vkCreatePipelineLayout(
            device_handle,
            &vk::PipelineLayoutCreateInfo::default()
                .set_layouts(&[set_layout])
                .push_constant_ranges(&[vk::PushConstantRange {
                    stage_flags: vk::ShaderStageFlags::COMPUTE,
                    offset: 0,
                    size: 4,
                }]),
            ptr::null(),
            &mut pipeline_layout,
        )
    });
    let mut compute_pipeline = vk::Pipeline::null();
    // SAFETY: the parameters are valid.
    check!(unsafe {
        pipelines::vkCreateComputePipelines(
            device_handle,
            vk::PipelineCache::null(),
            1,
            &vk::ComputePipelineCreateInfo::default()
                .stage(
                    vk::PipelineShaderStageCreateInfo::default()
                        .stage(vk::ShaderStageFlags::COMPUTE)
                        .module(shader_module)
                        .name(c"main"),
                )
                .layout(pipeline_layout),
            ptr::null(),
            &mut compute_pipeline,
        )
    });
    let mut descriptor_pool = vk::DescriptorPool::null();
    // SAFETY: the parameters are valid.
    check!(unsafe {
        pipelines::vkCreateDescriptorPool(
            device_handle,
            &vk::DescriptorPoolCreateInfo::default()
                .max_sets(2)
                .pool_sizes(&[vk::DescriptorPoolSize {
                    ty: vk::DescriptorType::STORAGE_BUFFER,
                    descriptor_count: 2,
                }]),
            ptr::null(),
            &mut descriptor_pool,
        )
    });

    for _ in 0..40 {
        // Each iteration creates a host-visible buffer, runs a command buffer that writes to
        // it, then checks its content.
        let width = rand::random_range(1..48u32);
        let height = rand::random_range(1..48u32);
        let buffer_size = u64::from(width * height * 4);

        let mut buffer = vk::Buffer::null();
        // SAFETY: the parameters are valid.
        check!(unsafe {
            resources::vkCreateBuffer(
                device_handle,
                &vk::BufferCreateInfo::default().size(buffer_size).usage(
                    vk::BufferUsageFlags::TRANSFER_SRC
                        | vk::BufferUsageFlags::TRANSFER_DST
                        | vk::BufferUsageFlags::STORAGE_BUFFER,
                ),
                ptr::null(),
                &mut buffer,
            )
        });
        let mut requirements = vk::MemoryRequirements::default();
        // SAFETY: the parameters are valid.
        unsafe {
            resources::vkGetBufferMemoryRequirements(device_handle, buffer, &mut requirements)
        };
        let mut memory = vk::DeviceMemory::null();
        // SAFETY: the parameters are valid.
        check!(unsafe {
            device::vkAllocateMemory(
                device_handle,
                &vk::MemoryAllocateInfo::default()
                    .allocation_size(requirements.size)
                    .memory_type_index(memory_type!(
                        memory_properties,
                        requirements.memory_type_bits,
                        vk::MemoryPropertyFlags::HOST_VISIBLE
                    )),
                ptr::null(),
                &mut memory,
            )
        });
        // SAFETY: the parameters are valid.
        check!(unsafe { resources::vkBindBufferMemory(device_handle, buffer, memory, 0) });
        let mut mapped = ptr::null_mut();
        // SAFETY: the parameters are valid.
        check!(unsafe {
            device::vkMapMemory(
                device_handle,
                memory,
                0,
                vk::WHOLE_SIZE,
                vk::MemoryMapFlags::empty(),
                &mut mapped,
            )
        });
        assert_eq!(mapped.addr() % crate::device::MAPPING_ALIGNMENT, 0);
        let whole_memory = vk::MappedMemoryRange::default()
            .memory(memory)
            .size(vk::WHOLE_SIZE);

        let mut command_buffer = vk::CommandBuffer::null();
        // SAFETY: the parameters are valid.
        check!(unsafe {
            commands::vkAllocateCommandBuffers(
                device_handle,
                &vk::CommandBufferAllocateInfo::default()
                    .command_pool(command_pool)
                    .level(vk::CommandBufferLevel::PRIMARY)
                    .command_buffer_count(1),
                &mut command_buffer,
            )
        });
        // SAFETY: the parameters are valid.
        check!(unsafe {
            commands::vkBeginCommandBuffer(
                command_buffer,
                &vk::CommandBufferBeginInfo::default()
                    .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT),
            )
        });

        // Objects to destroy at the end of the iteration.
        let mut image = vk::Image::null();
        let mut image_memory = vk::DeviceMemory::null();
        let mut image_view = vk::ImageView::null();
        let mut descriptor_set = vk::DescriptorSet::null();

        let expected = match rand::random_range(0..3) {
            // Clears an image, with dynamic rendering or with `vkCmdClearColorImage`, then copies
            // it to the buffer.
            0 | 1 => {
                let color = [
                    rand::random::<u8>(),
                    rand::random(),
                    rand::random(),
                    rand::random(),
                ];
                // SAFETY: the parameters are valid.
                check!(unsafe {
                    resources::vkCreateImage(
                        device_handle,
                        &vk::ImageCreateInfo::default()
                            .image_type(vk::ImageType::TYPE_2D)
                            .format(vk::Format::R8G8B8A8_UNORM)
                            .extent(vk::Extent3D {
                                width,
                                height,
                                depth: 1,
                            })
                            .mip_levels(1)
                            .array_layers(1)
                            .samples(vk::SampleCountFlags::TYPE_1)
                            .tiling(vk::ImageTiling::OPTIMAL)
                            .usage(
                                vk::ImageUsageFlags::COLOR_ATTACHMENT
                                    | vk::ImageUsageFlags::TRANSFER_SRC
                                    | vk::ImageUsageFlags::TRANSFER_DST,
                            ),
                        ptr::null(),
                        &mut image,
                    )
                });
                let mut image_requirements = vk::MemoryRequirements::default();
                // SAFETY: the parameters are valid.
                unsafe {
                    resources::vkGetImageMemoryRequirements(
                        device_handle,
                        image,
                        &mut image_requirements,
                    );
                }
                // SAFETY: the parameters are valid.
                check!(unsafe {
                    device::vkAllocateMemory(
                        device_handle,
                        &vk::MemoryAllocateInfo::default()
                            .allocation_size(image_requirements.size)
                            .memory_type_index(memory_type!(
                                memory_properties,
                                image_requirements.memory_type_bits,
                                vk::MemoryPropertyFlags::empty()
                            )),
                        ptr::null(),
                        &mut image_memory,
                    )
                });
                // SAFETY: the parameters are valid.
                check!(unsafe {
                    resources::vkBindImageMemory(device_handle, image, image_memory, 0)
                });
                let color_range = vk::ImageSubresourceRange {
                    aspect_mask: vk::ImageAspectFlags::COLOR,
                    base_mip_level: 0,
                    level_count: 1,
                    base_array_layer: 0,
                    layer_count: 1,
                };
                let clear_value = vk::ClearColorValue {
                    float32: color.map(|component| f32::from(component) / 255.0),
                };
                let layout = if rand::random() {
                    // SAFETY: the parameters are valid.
                    check!(unsafe {
                        resources::vkCreateImageView(
                            device_handle,
                            &vk::ImageViewCreateInfo::default()
                                .image(image)
                                .view_type(vk::ImageViewType::TYPE_2D)
                                .format(vk::Format::R8G8B8A8_UNORM)
                                .subresource_range(color_range),
                            ptr::null(),
                            &mut image_view,
                        )
                    });
                    // SAFETY: the parameters are valid.
                    unsafe {
                        commands::vkCmdPipelineBarrier(
                            command_buffer,
                            vk::PipelineStageFlags::TOP_OF_PIPE,
                            vk::PipelineStageFlags::COLOR_ATTACHMENT_OUTPUT,
                            vk::DependencyFlags::empty(),
                            0,
                            ptr::null(),
                            0,
                            ptr::null(),
                            1,
                            &vk::ImageMemoryBarrier::default()
                                .dst_access_mask(vk::AccessFlags::COLOR_ATTACHMENT_WRITE)
                                .old_layout(vk::ImageLayout::UNDEFINED)
                                .new_layout(vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL)
                                .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                                .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                                .image(image)
                                .subresource_range(color_range),
                        );
                        commands::vkCmdBeginRendering(
                            command_buffer,
                            &vk::RenderingInfo::default()
                                .render_area(vk::Rect2D {
                                    offset: vk::Offset2D { x: 0, y: 0 },
                                    extent: vk::Extent2D { width, height },
                                })
                                .layer_count(1)
                                .color_attachments(&[vk::RenderingAttachmentInfo::default()
                                    .image_view(image_view)
                                    .image_layout(vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL)
                                    .load_op(vk::AttachmentLoadOp::CLEAR)
                                    .store_op(vk::AttachmentStoreOp::STORE)
                                    .clear_value(vk::ClearValue { color: clear_value })]),
                        );
                        commands::vkCmdEndRendering(command_buffer);
                    }
                    vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL
                } else {
                    // SAFETY: the parameters are valid.
                    unsafe {
                        commands::vkCmdPipelineBarrier(
                            command_buffer,
                            vk::PipelineStageFlags::TOP_OF_PIPE,
                            vk::PipelineStageFlags::TRANSFER,
                            vk::DependencyFlags::empty(),
                            0,
                            ptr::null(),
                            0,
                            ptr::null(),
                            1,
                            &vk::ImageMemoryBarrier::default()
                                .dst_access_mask(vk::AccessFlags::TRANSFER_WRITE)
                                .old_layout(vk::ImageLayout::UNDEFINED)
                                .new_layout(vk::ImageLayout::TRANSFER_DST_OPTIMAL)
                                .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                                .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                                .image(image)
                                .subresource_range(color_range),
                        );
                        commands::vkCmdClearColorImage(
                            command_buffer,
                            image,
                            vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                            &clear_value,
                            1,
                            &color_range,
                        );
                    }
                    vk::ImageLayout::TRANSFER_DST_OPTIMAL
                };
                // SAFETY: the parameters are valid.
                unsafe {
                    commands::vkCmdPipelineBarrier(
                        command_buffer,
                        vk::PipelineStageFlags::ALL_COMMANDS,
                        vk::PipelineStageFlags::TRANSFER,
                        vk::DependencyFlags::empty(),
                        0,
                        ptr::null(),
                        0,
                        ptr::null(),
                        1,
                        &vk::ImageMemoryBarrier::default()
                            .src_access_mask(vk::AccessFlags::MEMORY_WRITE)
                            .dst_access_mask(vk::AccessFlags::TRANSFER_READ)
                            .old_layout(layout)
                            .new_layout(vk::ImageLayout::TRANSFER_SRC_OPTIMAL)
                            .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                            .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                            .image(image)
                            .subresource_range(color_range),
                    );
                    commands::vkCmdCopyImageToBuffer(
                        command_buffer,
                        image,
                        vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
                        buffer,
                        1,
                        &vk::BufferImageCopy {
                            buffer_offset: 0,
                            buffer_row_length: 0,
                            buffer_image_height: 0,
                            image_subresource: vk::ImageSubresourceLayers {
                                aspect_mask: vk::ImageAspectFlags::COLOR,
                                mip_level: 0,
                                base_array_layer: 0,
                                layer_count: 1,
                            },
                            image_offset: vk::Offset3D::default(),
                            image_extent: vk::Extent3D {
                                width,
                                height,
                                depth: 1,
                            },
                        },
                    );
                }
                color.repeat(crate::util::usize_from_u32(width * height))
            }

            // Writes numbers to the buffer, then runs the compute shader on them.
            _ => {
                let numbers = (0..width * height)
                    .map(|_| rand::random_range(0..1_000_000u32))
                    .collect::<Vec<_>>();
                let constant = rand::random_range(0..1000u32);
                // SAFETY: the memory is mapped and large enough.
                unsafe {
                    ptr::copy_nonoverlapping(
                        numbers.as_ptr().cast::<u8>(),
                        mapped.cast::<u8>(),
                        numbers.len() * 4,
                    );
                }
                // SAFETY: the parameters are valid.
                check!(unsafe {
                    device::vkFlushMappedMemoryRanges(device_handle, 1, &whole_memory)
                });

                // SAFETY: the parameters are valid.
                check!(unsafe {
                    pipelines::vkAllocateDescriptorSets(
                        device_handle,
                        &vk::DescriptorSetAllocateInfo::default()
                            .descriptor_pool(descriptor_pool)
                            .set_layouts(&[set_layout]),
                        &mut descriptor_set,
                    )
                });
                // SAFETY: the parameters are valid.
                unsafe {
                    pipelines::vkUpdateDescriptorSets(
                        device_handle,
                        1,
                        &vk::WriteDescriptorSet::default()
                            .dst_set(descriptor_set)
                            .dst_binding(0)
                            .descriptor_type(vk::DescriptorType::STORAGE_BUFFER)
                            .buffer_info(&[vk::DescriptorBufferInfo {
                                buffer,
                                offset: 0,
                                range: vk::WHOLE_SIZE,
                            }]),
                        0,
                        ptr::null(),
                    );
                    commands::vkCmdBindPipeline(
                        command_buffer,
                        vk::PipelineBindPoint::COMPUTE,
                        compute_pipeline,
                    );
                    commands::vkCmdBindDescriptorSets(
                        command_buffer,
                        vk::PipelineBindPoint::COMPUTE,
                        pipeline_layout,
                        0,
                        1,
                        &descriptor_set,
                        0,
                        ptr::null(),
                    );
                    commands::vkCmdPushConstants(
                        command_buffer,
                        pipeline_layout,
                        vk::ShaderStageFlags::COMPUTE,
                        0,
                        4,
                        (&raw const constant).cast(),
                    );
                    commands::vkCmdDispatch(command_buffer, (width * height).div_ceil(64), 1, 1);
                }
                numbers
                    .iter()
                    .flat_map(|number| (number * 3 + constant).to_ne_bytes())
                    .collect::<Vec<_>>()
            }
        };

        // SAFETY: the parameters are valid.
        unsafe {
            commands::vkCmdPipelineBarrier(
                command_buffer,
                vk::PipelineStageFlags::ALL_COMMANDS,
                vk::PipelineStageFlags::HOST,
                vk::DependencyFlags::empty(),
                1,
                &vk::MemoryBarrier::default()
                    .src_access_mask(vk::AccessFlags::MEMORY_WRITE)
                    .dst_access_mask(vk::AccessFlags::HOST_READ),
                0,
                ptr::null(),
                0,
                ptr::null(),
            );
        }
        // SAFETY: the parameters are valid.
        check!(unsafe { commands::vkEndCommandBuffer(command_buffer) });
        // SAFETY: the parameters are valid.
        check!(unsafe {
            sync::vkQueueSubmit(
                queue,
                1,
                &vk::SubmitInfo::default().command_buffers(&[command_buffer]),
                fence,
            )
        });
        // SAFETY: the parameters are valid.
        check!(unsafe { sync::vkWaitForFences(device_handle, 1, &fence, vk::TRUE, u64::MAX) });
        // SAFETY: the parameters are valid.
        check!(unsafe { sync::vkGetFenceStatus(device_handle, fence) });
        // SAFETY: the parameters are valid.
        check!(unsafe { sync::vkResetFences(device_handle, 1, &fence) });
        // SAFETY: the parameters are valid.
        assert_eq!(
            unsafe { sync::vkGetFenceStatus(device_handle, fence) },
            vk::Result::NOT_READY
        );

        // SAFETY: the parameters are valid.
        check!(unsafe { device::vkInvalidateMappedMemoryRanges(device_handle, 1, &whole_memory) });
        // SAFETY: the memory is mapped and large enough.
        let content = unsafe { core::slice::from_raw_parts(mapped.cast::<u8>(), expected.len()) };
        assert!(content == expected);

        // SAFETY: the objects aren't used anymore.
        unsafe {
            commands::vkFreeCommandBuffers(device_handle, command_pool, 1, &command_buffer);
            if descriptor_set != vk::DescriptorSet::null() {
                check!(pipelines::vkFreeDescriptorSets(
                    device_handle,
                    descriptor_pool,
                    1,
                    &descriptor_set
                ));
            }
            resources::vkDestroyImageView(device_handle, image_view, ptr::null());
            resources::vkDestroyImage(device_handle, image, ptr::null());
            device::vkFreeMemory(device_handle, image_memory, ptr::null());
            device::vkUnmapMemory(device_handle, memory);
            resources::vkDestroyBuffer(device_handle, buffer, ptr::null());
            device::vkFreeMemory(device_handle, memory, ptr::null());
        }
    }

    // Shows images of random colors on the only display, and checks what the helper shows.
    let (display_width, display_height) = crate::transport::TEST_DISPLAY_SIZE;
    let mut display_properties = vk::DisplayPropertiesKHR::default();
    count = 1;
    // SAFETY: the parameters are valid.
    check!(unsafe {
        wsi::vkGetPhysicalDeviceDisplayPropertiesKHR(
            physical_device,
            &mut count,
            &mut display_properties,
        )
    });
    assert_eq!(count, 1);
    // SAFETY: the name is a valid string.
    assert_eq!(
        unsafe { core::ffi::CStr::from_ptr(display_properties.display_name) },
        c"test"
    );
    let mut mode = vk::DisplayModePropertiesKHR::default();
    count = 1;
    // SAFETY: the parameters are valid.
    check!(unsafe {
        wsi::vkGetDisplayModePropertiesKHR(
            physical_device,
            display_properties.display,
            &mut count,
            &mut mode,
        )
    });
    let extent = vk::Extent2D {
        width: display_width,
        height: display_height,
    };
    assert!(mode.parameters.visible_region == extent);
    let mut surface = vk::SurfaceKHR::null();
    // SAFETY: the parameters are valid.
    check!(unsafe {
        wsi::vkCreateDisplayPlaneSurfaceKHR(
            instance_handle,
            &vk::DisplaySurfaceCreateInfoKHR::default()
                .display_mode(mode.display_mode)
                .image_extent(extent),
            ptr::null(),
            &mut surface,
        )
    });
    let mut supported = vk::FALSE;
    // SAFETY: the parameters are valid.
    check!(unsafe {
        wsi::vkGetPhysicalDeviceSurfaceSupportKHR(
            physical_device,
            family_index,
            surface,
            &mut supported,
        )
    });
    assert_eq!(supported, vk::TRUE);
    let mut capabilities = vk::SurfaceCapabilitiesKHR::default();
    // SAFETY: the parameters are valid.
    check!(unsafe {
        wsi::vkGetPhysicalDeviceSurfaceCapabilitiesKHR(physical_device, surface, &mut capabilities)
    });
    assert!(capabilities.current_extent == extent);
    assert!(
        capabilities
            .supported_usage_flags
            .contains(vk::ImageUsageFlags::TRANSFER_DST)
    );
    let mut formats = [vk::SurfaceFormatKHR::default(); 16];
    count = 16;
    // SAFETY: the parameters are valid.
    let result = unsafe {
        wsi::vkGetPhysicalDeviceSurfaceFormatsKHR(
            physical_device,
            surface,
            &mut count,
            formats.as_mut_ptr(),
        )
    };
    assert!(result == vk::Result::SUCCESS || result == vk::Result::INCOMPLETE);
    // The color is checked byte by byte, which is only possible with a `UNORM` format.
    let Some(format) = formats[..crate::util::usize_from_u32(count)]
        .iter()
        .map(|format| format.format)
        .find(|format| {
            *format == vk::Format::B8G8R8A8_UNORM || *format == vk::Format::R8G8B8A8_UNORM
        })
    else {
        panic!("no UNORM format")
    };
    let mut swapchain = vk::SwapchainKHR::null();
    // SAFETY: the parameters are valid.
    check!(unsafe {
        wsi::vkCreateSwapchainKHR(
            device_handle,
            &vk::SwapchainCreateInfoKHR::default()
                .surface(surface)
                .min_image_count(capabilities.min_image_count)
                .image_format(format)
                .image_color_space(vk::ColorSpaceKHR::SRGB_NONLINEAR)
                .image_extent(extent)
                .image_array_layers(1)
                .image_usage(vk::ImageUsageFlags::TRANSFER_DST)
                .pre_transform(vk::SurfaceTransformFlagsKHR::IDENTITY)
                .composite_alpha(vk::CompositeAlphaFlagsKHR::OPAQUE)
                .present_mode(vk::PresentModeKHR::FIFO)
                .clipped(true),
            ptr::null(),
            &mut swapchain,
        )
    });
    let mut image_count = 0;
    // SAFETY: the parameters are valid.
    check!(unsafe {
        wsi::vkGetSwapchainImagesKHR(device_handle, swapchain, &mut image_count, ptr::null_mut())
    });
    assert!(image_count >= capabilities.min_image_count);
    let mut images = vec![vk::Image::null(); crate::util::usize_from_u32(image_count)];
    // SAFETY: the parameters are valid.
    check!(unsafe {
        wsi::vkGetSwapchainImagesKHR(
            device_handle,
            swapchain,
            &mut image_count,
            images.as_mut_ptr(),
        )
    });
    let mut rendered = vk::Semaphore::null();
    // SAFETY: the parameters are valid.
    check!(unsafe {
        sync::vkCreateSemaphore(
            device_handle,
            &vk::SemaphoreCreateInfo::default(),
            ptr::null(),
            &mut rendered,
        )
    });
    let _ = crate::transport::take_presented_frames();
    for _ in 0..8 {
        let color = rand::random::<[u8; 3]>();
        let mut image_index = 0;
        // SAFETY: the parameters are valid.
        check!(unsafe {
            wsi::vkAcquireNextImageKHR(
                device_handle,
                swapchain,
                u64::MAX,
                vk::Semaphore::null(),
                fence,
                &mut image_index,
            )
        });
        // SAFETY: the parameters are valid.
        check!(unsafe { sync::vkWaitForFences(device_handle, 1, &fence, vk::TRUE, u64::MAX) });
        // SAFETY: the parameters are valid.
        check!(unsafe { sync::vkResetFences(device_handle, 1, &fence) });

        let image = images[crate::util::usize_from_u32(image_index)];
        let color_range = vk::ImageSubresourceRange::default()
            .aspect_mask(vk::ImageAspectFlags::COLOR)
            .level_count(1)
            .layer_count(1);
        let mut command_buffer = vk::CommandBuffer::null();
        // SAFETY: the parameters are valid.
        check!(unsafe {
            commands::vkAllocateCommandBuffers(
                device_handle,
                &vk::CommandBufferAllocateInfo::default()
                    .command_pool(command_pool)
                    .level(vk::CommandBufferLevel::PRIMARY)
                    .command_buffer_count(1),
                &mut command_buffer,
            )
        });
        // SAFETY: the parameters are valid.
        unsafe {
            check!(commands::vkBeginCommandBuffer(
                command_buffer,
                &vk::CommandBufferBeginInfo::default()
                    .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT),
            ));
            commands::vkCmdPipelineBarrier(
                command_buffer,
                vk::PipelineStageFlags::TOP_OF_PIPE,
                vk::PipelineStageFlags::TRANSFER,
                vk::DependencyFlags::empty(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                1,
                &vk::ImageMemoryBarrier::default()
                    .dst_access_mask(vk::AccessFlags::TRANSFER_WRITE)
                    .old_layout(vk::ImageLayout::UNDEFINED)
                    .new_layout(vk::ImageLayout::TRANSFER_DST_OPTIMAL)
                    .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                    .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                    .image(image)
                    .subresource_range(color_range),
            );
            commands::vkCmdClearColorImage(
                command_buffer,
                image,
                vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                &vk::ClearColorValue {
                    float32: [
                        f32::from(color[0]) / 255.0,
                        f32::from(color[1]) / 255.0,
                        f32::from(color[2]) / 255.0,
                        1.0,
                    ],
                },
                1,
                &color_range,
            );
            commands::vkCmdPipelineBarrier(
                command_buffer,
                vk::PipelineStageFlags::TRANSFER,
                vk::PipelineStageFlags::BOTTOM_OF_PIPE,
                vk::DependencyFlags::empty(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                1,
                &vk::ImageMemoryBarrier::default()
                    .src_access_mask(vk::AccessFlags::TRANSFER_WRITE)
                    .old_layout(vk::ImageLayout::TRANSFER_DST_OPTIMAL)
                    .new_layout(vk::ImageLayout::PRESENT_SRC_KHR)
                    .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                    .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
                    .image(image)
                    .subresource_range(color_range),
            );
            check!(commands::vkEndCommandBuffer(command_buffer));
            check!(sync::vkQueueSubmit(
                queue,
                1,
                &vk::SubmitInfo::default()
                    .command_buffers(&[command_buffer])
                    .signal_semaphores(&[rendered]),
                vk::Fence::null(),
            ));
        }
        let mut present_result = vk::Result::ERROR_UNKNOWN;
        // SAFETY: the parameters are valid.
        check!(unsafe {
            wsi::vkQueuePresentKHR(
                queue,
                &vk::PresentInfoKHR::default()
                    .wait_semaphores(&[rendered])
                    .swapchains(&[swapchain])
                    .image_indices(&[image_index])
                    .results(core::slice::from_mut(&mut present_result)),
            )
        });
        assert_eq!(present_result, vk::Result::SUCCESS);

        // The helper shows the image asynchronously. Its messages are processed while waiting
        // for responses.
        let mut frames = Vec::new();
        for _ in 0..10_000 {
            frames.extend(crate::transport::take_presented_frames());
            if !frames.is_empty() {
                break;
            }
            // SAFETY: the parameters are valid.
            check!(unsafe { sync::vkQueueWaitIdle(queue) });
        }
        assert_eq!(frames.len(), 1);
        // The buffers are in the `DRM_FORMAT_XRGB8888` format, in little endian.
        assert!(
            frames[0]
                .chunks(4)
                .all(|pixel| pixel[..3] == [color[2], color[1], color[0]])
        );

        // SAFETY: the command buffer isn't used anymore.
        unsafe { commands::vkFreeCommandBuffers(device_handle, command_pool, 1, &command_buffer) };
    }
    // SAFETY: the objects aren't used anymore.
    unsafe {
        sync::vkDestroySemaphore(device_handle, rendered, ptr::null());
        wsi::vkDestroySwapchainKHR(device_handle, swapchain, ptr::null());
        wsi::vkDestroySurfaceKHR(instance_handle, surface, ptr::null());
    }

    // SAFETY: the objects aren't used anymore.
    unsafe {
        check!(device::vkDeviceWaitIdle(device_handle));
        pipelines::vkDestroyDescriptorPool(device_handle, descriptor_pool, ptr::null());
        pipelines::vkDestroyPipeline(device_handle, compute_pipeline, ptr::null());
        pipelines::vkDestroyPipelineLayout(device_handle, pipeline_layout, ptr::null());
        pipelines::vkDestroyDescriptorSetLayout(device_handle, set_layout, ptr::null());
        pipelines::vkDestroyShaderModule(device_handle, shader_module, ptr::null());
        sync::vkDestroyFence(device_handle, fence, ptr::null());
        commands::vkDestroyCommandPool(device_handle, command_pool, ptr::null());
        device::vkDestroyDevice(device_handle, ptr::null());
        instance::vkDestroyInstance(instance_handle, ptr::null());
    }
}
