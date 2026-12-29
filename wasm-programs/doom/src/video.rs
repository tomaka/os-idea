// Copyright 2026  Pierre Krieger

//! Displays the screen of the game with the GPU. Replaces the `i_video.c` file of the original
//! source code.
//!
//! The screen of the game contains one byte per pixel, which is an index in a palette of 256
//! colors. For each frame, the screen and the palette are written to a buffer, and a shader draws
//! them on an image of the swapchain of the preferred display. See `shaders.wgsl`.

use crate::{fatal_error, next_response, vulkan};
use core::ffi::c_int;
use std::sync::Mutex;

/// Number of pixels of the screen of the game.
const NUM_SCREEN_PIXELS: usize = 320 * 200;

/// State of the module. `None` if the game hasn't called [`I_InitGraphics`] yet.
static VIDEO: Mutex<Option<Video>> = Mutex::new(None);

/// See [`VIDEO`].
struct Video {
    device: vulkan::Device,
    /// Index of the queue family of the only queue of the device.
    queue_family_index: u32,
    /// Memory of the buffer read by the shader.
    memory: vulkan::DeviceMemory,
    /// List of images that are shown on the display.
    swapchain: vulkan::Swapchain,
    /// For each image of the swapchain, the command buffer that draws the content of the buffer on
    /// the image, and the semaphore signaled when it has finished.
    images: Vec<(vulkan::CommandBuffer, vulkan::Semaphore)>,
    /// Signaled when the image to draw on can be written.
    image_acquired: vulkan::Semaphore,
    /// Signaled when the GPU isn't using the buffer.
    fence: vulkan::Fence,
    /// Content of the buffer: the pixels of the screen, followed with the palette.
    content: Vec<u8>,
}

unsafe extern "C" {
    /// Screens of the game. The first one is the one to display.
    static screens: [*mut u8; 5];
    /// Color correction tables.
    static gammatable: [[u8; 256]; 5];
    /// Index of the table of [`gammatable`] to use.
    static usegamma: c_int;
}

/// Sends a request on the `vulkan` interface, waits for its response, and evaluates to the content
/// of the given variant of the response. Stops the program if the response is anything else.
macro_rules! request {
    ($emit:ident, $response:ident :: $variant:ident, $request:expr) => {{
        vulkan::$emit(0, &$request);
        match vulkan::$response::decode(&next_response()) {
            Ok(vulkan::$response::$variant(response)) => response,
            // TODO: create everything again if the device is lost
            response => fatal_error(&format!("{} failed: {response:?}", stringify!($emit))),
        }
    }};
}

/// Prepares everything that is necessary in order to draw.
#[unsafe(no_mangle)]
extern "C" fn I_InitGraphics() {
    vulkan::emit_enumerate_physical_devices_request_with_id(
        0,
        &vulkan::EnumeratePhysicalDevicesRequest { tag: () },
    );
    let response = next_response();
    let physical_devices = match vulkan::EnumeratePhysicalDevicesResponse::decode(&response) {
        Ok(vulkan::EnumeratePhysicalDevicesResponse::PhysicalDevices(devices)) => {
            devices.physical_devices
        }
        response => fatal_error(&format!("failed to enumerate the GPUs: {response:?}")),
    };
    // The devices are sorted by preference.
    let Some(properties) = physical_devices.first() else {
        fatal_error("no GPU found")
    };
    let physical_device = vulkan::PhysicalDevice(0);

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
    // Without this, a machine without a monitor would draw frames that nobody can see.
    let Some(display) = displays.first() else {
        fatal_error("no display found")
    };
    let display_mode = &display.modes[0];

    let capabilities = request!(
        emit_get_swapchain_capabilities_request_with_id,
        GetSwapchainCapabilitiesResponse::SwapchainCapabilities,
        vulkan::GetSwapchainCapabilitiesRequest {
            tag: (),
            physical_device: physical_device.clone(),
            display_mode: display_mode.display_mode.clone(),
        }
    );
    // VK_FORMAT_B8G8R8A8_UNORM or VK_FORMAT_R8G8B8A8_UNORM. The colors of the palette are already
    // in the sRGB color space, and must thus not be converted when they are written.
    let Some(image_format) = capabilities
        .formats
        .iter()
        .find(|format| matches!(format, vulkan::Format(44 | 37)))
    else {
        fatal_error("the display doesn't support any known format")
    };
    let Some(queue_family_index) =
        capabilities
            .queue_family_indices
            .iter()
            .copied()
            .find(|index| {
                usize::try_from(*index)
                    .ok()
                    .and_then(|index| properties.queue_families.get(index))
                    // VK_QUEUE_GRAPHICS_BIT
                    .is_some_and(|family| family.queue_flags & 0x1 != 0)
            })
    else {
        fatal_error("the GPU can't both draw and display images")
    };

    let device = request!(
        emit_create_device_request_with_id,
        CreateDeviceResponse::DeviceCreated,
        vulkan::CreateDeviceRequest {
            tag: (),
            physical_device,
            queues: vec![vulkan::DeviceQueueCreateInfo {
                queue_family_index,
                queue_priorities: vec![1.0],
            }],
            enabled_features: vec![],
        }
    )
    .device;

    // The size is a multiple of `non-coherent-atom-size`, which is at most 256.
    let content = vec![0; NUM_SCREEN_PIXELS + 256 * 4];
    let created = request!(
        emit_create_buffer_request_with_id,
        CreateBufferResponse::BufferCreated,
        vulkan::CreateBufferRequest {
            tag: (),
            device: device.clone(),
            size: u64::try_from(content.len()).unwrap_or_else(|_| unreachable!()),
            // VK_BUFFER_USAGE_STORAGE_BUFFER_BIT
            usage: vulkan::BufferUsageFlags(0x20),
            concurrent_queue_families: vec![],
        }
    );
    let buffer = created.buffer;
    let Some((memory_type_index, _)) =
        (0..)
            .zip(&properties.memory_types)
            .find(|(index, memory_type)| {
                // VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT
                created.memory_requirements.memory_type_bits & (1 << index) != 0
                    && memory_type.property_flags & 0x2 != 0
            })
    else {
        // Guaranteed by Vulkan.
        fatal_error("no memory accessible by the CPU")
    };
    let memory = request!(
        emit_allocate_memory_request_with_id,
        AllocateMemoryResponse::MemoryAllocated,
        vulkan::AllocateMemoryRequest {
            tag: (),
            device: device.clone(),
            allocation_size: created.memory_requirements.size,
            memory_type_index,
        }
    )
    .memory;
    request!(
        emit_bind_buffer_memory_request_with_id,
        BindBufferMemoryResponse::Success,
        vulkan::BindBufferMemoryRequest {
            tag: (),
            buffer: buffer.clone(),
            memory: memory.clone(),
            memory_offset: 0,
        }
    );

    let created = request!(
        emit_create_swapchain_request_with_id,
        CreateSwapchainResponse::SwapchainCreated,
        vulkan::CreateSwapchainRequest {
            tag: (),
            device: device.clone(),
            display_mode: display_mode.display_mode.clone(),
            // One image on the screen, one waiting to be shown, and one being drawn.
            min_image_count: 3.clamp(capabilities.min_image_count, capabilities.max_image_count),
            image_format: image_format.clone(),
            // VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT
            image_usage: vulkan::ImageUsageFlags(0x10),
            concurrent_queue_families: vec![],
            old_swapchain: None,
        }
    );
    let (swapchain, swapchain_images) = (created.swapchain, created.images);

    let shader_module = request!(
        emit_create_shader_module_request_with_id,
        CreateShaderModuleResponse::ShaderModuleCreated,
        vulkan::CreateShaderModuleRequest {
            tag: (),
            device: device.clone(),
            code: include_bytes!(concat!(env!("OUT_DIR"), "/shaders.spv")),
        }
    )
    .shader_module;
    let descriptor_set_layout = request!(
        emit_create_descriptor_set_layout_request_with_id,
        CreateDescriptorSetLayoutResponse::DescriptorSetLayoutCreated,
        vulkan::CreateDescriptorSetLayoutRequest {
            tag: (),
            device: device.clone(),
            bindings: vec![vulkan::DescriptorSetLayoutBinding {
                binding: 0,
                descriptor_type: vulkan::DescriptorType(7), // VK_DESCRIPTOR_TYPE_STORAGE_BUFFER
                descriptor_count: 1,
                stage_flags: vulkan::ShaderStageFlags(0x10), // VK_SHADER_STAGE_FRAGMENT_BIT
                immutable_samplers: vec![],
                binding_flags: vulkan::DescriptorBindingFlags(0),
            }],
        }
    )
    .descriptor_set_layout;
    let pipeline_layout = request!(
        emit_create_pipeline_layout_request_with_id,
        CreatePipelineLayoutResponse::PipelineLayoutCreated,
        vulkan::CreatePipelineLayoutRequest {
            tag: (),
            device: device.clone(),
            set_layouts: vec![descriptor_set_layout.clone()],
            push_constant_ranges: vec![],
        }
    )
    .pipeline_layout;

    // The pixels of the game aren't square: its screen is meant to be stretched to an aspect ratio
    // of 4:3. It is drawn at the center of the display, surrounded with black bars.
    let (Ok(display_width), Ok(display_height)) = (
        u16::try_from(display_mode.visible_region.width),
        u16::try_from(display_mode.visible_region.height),
    ) else {
        // No GPU supports such large images.
        fatal_error("the display is too large")
    };
    let (display_width, display_height) = (f32::from(display_width), f32::from(display_height));
    let width = display_width.min(display_height * 4.0 / 3.0).floor();
    let height = display_height.min(display_width * 3.0 / 4.0).floor();
    let viewport = vulkan::Viewport {
        x: ((display_width - width) / 2.0).floor(),
        y: ((display_height - height) / 2.0).floor(),
        width,
        height,
        min_depth: 0.0,
        max_depth: 1.0,
    };
    // The triangle is clipped by the viewport.
    let entire_image = vulkan::Rect2d {
        x: 0,
        y: 0,
        width: display_mode.visible_region.width,
        height: display_mode.visible_region.height,
    };
    // Ignored, as the stencil test is disabled.
    let stencil = vulkan::StencilOpState {
        fail_op: vulkan::StencilOp(0),
        pass_op: vulkan::StencilOp(0),
        depth_fail_op: vulkan::StencilOp(0),
        compare_op: vulkan::CompareOp(0),
        compare_mask: 0,
        write_mask: 0,
        reference: 0,
    };
    let pipeline = request!(
        emit_create_graphics_pipeline_request_with_id,
        CreateGraphicsPipelineResponse::PipelineCreated,
        vulkan::CreateGraphicsPipelineRequest {
            tag: (),
            device: device.clone(),
            stages: vec![
                vulkan::PipelineShaderStage {
                    stage: vulkan::ShaderStageFlags(0x1), // VK_SHADER_STAGE_VERTEX_BIT
                    module: shader_module.clone(),
                    name: "vertex_main",
                    specialization_constants: vec![],
                },
                vulkan::PipelineShaderStage {
                    stage: vulkan::ShaderStageFlags(0x10), // VK_SHADER_STAGE_FRAGMENT_BIT
                    module: shader_module,
                    name: "fragment_main",
                    specialization_constants: vec![],
                },
            ],
            vertex_bindings: vec![],
            vertex_attributes: vec![],
            topology: vulkan::PrimitiveTopology(3), // VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST
            primitive_restart_enable: false,
            patch_control_points: 0,
            viewports: vec![viewport],
            scissors: vec![entire_image.clone()],
            rasterization_state: vulkan::PipelineRasterizationState {
                depth_clamp_enable: false,
                rasterizer_discard_enable: false,
                polygon_mode: vulkan::PolygonMode(0), // VK_POLYGON_MODE_FILL
                cull_mode: vulkan::CullModeFlags(0),  // VK_CULL_MODE_NONE
                front_face: vulkan::FrontFace(0),
                depth_bias: None,
                line_width: 1.0,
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
            dynamic_states: vec![],
            layout: pipeline_layout.clone(),
            rendering_info: vulkan::PipelineRenderingInfo {
                view_mask: 0,
                color_attachment_formats: vec![Some(image_format.clone())],
                depth_attachment_format: None,
                stencil_attachment_format: None,
            },
        }
    )
    .pipeline;

    let descriptor_pool = request!(
        emit_create_descriptor_pool_request_with_id,
        CreateDescriptorPoolResponse::DescriptorPoolCreated,
        vulkan::CreateDescriptorPoolRequest {
            tag: (),
            device: device.clone(),
            max_sets: 1,
            pool_sizes: vec![vulkan::DescriptorPoolSize {
                descriptor_type: vulkan::DescriptorType(7), // VK_DESCRIPTOR_TYPE_STORAGE_BUFFER
                descriptor_count: 1,
            }],
            update_after_bind: false,
        }
    )
    .descriptor_pool;
    let descriptor_sets = request!(
        emit_allocate_descriptor_sets_request_with_id,
        AllocateDescriptorSetsResponse::DescriptorSetsAllocated,
        vulkan::AllocateDescriptorSetsRequest {
            tag: (),
            descriptor_pool,
            descriptor_sets: vec![vulkan::DescriptorSetAllocateInfo {
                layout: descriptor_set_layout,
                variable_descriptor_count: 0,
            }],
        }
    )
    .descriptor_sets;
    request!(
        emit_update_descriptor_sets_request_with_id,
        UpdateDescriptorSetsResponse::Success,
        vulkan::UpdateDescriptorSetsRequest {
            tag: (),
            descriptor_writes: descriptor_sets
                .iter()
                .map(|descriptor_set| vulkan::WriteDescriptorSet {
                    dst_set: descriptor_set.clone(),
                    dst_binding: 0,
                    dst_array_element: 0,
                    descriptors: vulkan::WriteDescriptorSetDescriptors::BufferDescriptors(
                        vulkan::BufferDescriptors {
                            tag: (),
                            descriptors: vec![vulkan::DescriptorBufferInfo {
                                buffer: buffer.clone(),
                                offset: 0,
                                range: u64::MAX, // VK_WHOLE_SIZE
                            }],
                        },
                    ),
                })
                .collect::<Vec<_>>(),
        }
    );

    // Each command buffer is used many times, as only the content of the buffer changes.
    let mut images = Vec::with_capacity(swapchain_images.len());
    for image in swapchain_images {
        let image_subresource_range = vulkan::ImageSubresourceRange {
            aspect_mask: vulkan::ImageAspectFlags(0x1), // VK_IMAGE_ASPECT_COLOR_BIT
            base_mip_level: 0,
            level_count: 1,
            base_array_layer: 0,
            layer_count: 1,
        };
        let image_view = request!(
            emit_create_image_view_request_with_id,
            CreateImageViewResponse::ImageViewCreated,
            vulkan::CreateImageViewRequest {
                tag: (),
                device: device.clone(),
                image: image.clone(),
                view_type: vulkan::ImageViewType(1), // VK_IMAGE_VIEW_TYPE_2D
                format: image_format.clone(),
                components: vulkan::ComponentMapping {
                    r: vulkan::ComponentSwizzle(0), // VK_COMPONENT_SWIZZLE_IDENTITY
                    g: vulkan::ComponentSwizzle(0),
                    b: vulkan::ComponentSwizzle(0),
                    a: vulkan::ComponentSwizzle(0),
                },
                subresource_range: image_subresource_range.clone(),
            }
        )
        .image_view;
        let command_buffer = request!(
            emit_create_command_buffer_request_with_id,
            CreateCommandBufferResponse::CommandBufferCreated,
            vulkan::CreateCommandBufferRequest {
                tag: (),
                device: device.clone(),
                queue_family_index,
                one_time_submit: false,
                simultaneous_use: false,
                commands: vec![
                    vulkan::Command::PipelineBarrierCommand(vulkan::PipelineBarrierCommand {
                        tag: (),
                        memory_barriers: vec![],
                        buffer_memory_barriers: vec![],
                        image_memory_barriers: vec![vulkan::ImageMemoryBarrier {
                            // VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT and
                            // VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT
                            src_stage_mask: vulkan::PipelineStageFlags(0x400),
                            src_access_mask: vulkan::AccessFlags(0x100),
                            dst_stage_mask: vulkan::PipelineStageFlags(0x400),
                            dst_access_mask: vulkan::AccessFlags(0x100),
                            // The previous content of the image isn't needed.
                            old_layout: vulkan::ImageLayout(0), // VK_IMAGE_LAYOUT_UNDEFINED
                            // VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL
                            new_layout: vulkan::ImageLayout(2),
                            queue_family_transfer: None,
                            image: image.clone(),
                            subresource_range: image_subresource_range.clone(),
                        }],
                    }),
                    vulkan::Command::BeginRenderingCommand(vulkan::BeginRenderingCommand {
                        tag: (),
                        render_area: entire_image.clone(),
                        layer_count: 1,
                        view_mask: 0,
                        color_attachments: vec![Some(vulkan::ColorAttachment {
                            image_view,
                            // VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL
                            image_layout: vulkan::ImageLayout(2),
                            resolve: None,
                            load_op: vulkan::AttachmentLoadOp(1), // VK_ATTACHMENT_LOAD_OP_CLEAR
                            store_op: vulkan::AttachmentStoreOp(0), // VK_ATTACHMENT_STORE_OP_STORE
                            clear_value: vulkan::ClearColorValue([0; 16]),
                        })],
                        depth_attachment: None,
                        stencil_attachment: None,
                    }),
                    vulkan::Command::BindPipelineCommand(vulkan::BindPipelineCommand {
                        tag: (),
                        pipeline: pipeline.clone(),
                    }),
                    vulkan::Command::BindDescriptorSetsCommand(vulkan::BindDescriptorSetsCommand {
                        tag: (),
                        // VK_PIPELINE_BIND_POINT_GRAPHICS
                        pipeline_bind_point: vulkan::PipelineBindPoint(0),
                        layout: pipeline_layout.clone(),
                        first_set: 0,
                        descriptor_sets: descriptor_sets.clone(),
                        dynamic_offsets: vec![],
                    }),
                    vulkan::Command::DrawCommand(vulkan::DrawCommand {
                        tag: (),
                        vertex_count: 3,
                        instance_count: 1,
                        first_vertex: 0,
                        first_instance: 0,
                    }),
                    vulkan::Command::EndRenderingCommand(vulkan::EndRenderingCommand { tag: () }),
                    vulkan::Command::PipelineBarrierCommand(vulkan::PipelineBarrierCommand {
                        tag: (),
                        memory_barriers: vec![],
                        buffer_memory_barriers: vec![],
                        image_memory_barriers: vec![vulkan::ImageMemoryBarrier {
                            // See above.
                            src_stage_mask: vulkan::PipelineStageFlags(0x400),
                            src_access_mask: vulkan::AccessFlags(0x100),
                            // What comes next waits for a semaphore.
                            dst_stage_mask: vulkan::PipelineStageFlags(0),
                            dst_access_mask: vulkan::AccessFlags(0),
                            // VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL
                            old_layout: vulkan::ImageLayout(2),
                            // VK_IMAGE_LAYOUT_PRESENT_SRC_KHR
                            new_layout: vulkan::ImageLayout(1_000_001_002),
                            queue_family_transfer: None,
                            image: image.clone(),
                            subresource_range: image_subresource_range.clone(),
                        }],
                    }),
                ],
            }
        )
        .command_buffer;
        let drawn = request!(
            emit_create_semaphore_request_with_id,
            CreateSemaphoreResponse::SemaphoreCreated,
            vulkan::CreateSemaphoreRequest {
                tag: (),
                device: device.clone(),
                initial_value: None,
            }
        )
        .semaphore;
        images.push((command_buffer, drawn));
    }

    let image_acquired = request!(
        emit_create_semaphore_request_with_id,
        CreateSemaphoreResponse::SemaphoreCreated,
        vulkan::CreateSemaphoreRequest {
            tag: (),
            device: device.clone(),
            initial_value: None,
        }
    )
    .semaphore;
    let fence = request!(
        emit_create_fence_request_with_id,
        CreateFenceResponse::FenceCreated,
        vulkan::CreateFenceRequest {
            tag: (),
            device: device.clone(),
            signaled: true,
        }
    )
    .fence;

    let Ok(mut video) = VIDEO.lock() else {
        // The program has a single thread, which never panics while holding the lock.
        unreachable!()
    };
    *video = Some(Video {
        device,
        queue_family_index,
        memory,
        swapchain,
        images,
        image_acquired,
        fence,
        content,
    });
}

/// Destroys everything that [`I_InitGraphics`] has created. Does nothing if it hasn't been called.
#[unsafe(no_mangle)]
extern "C" fn I_ShutdownGraphics() {
    let Ok(mut video) = VIDEO.lock() else {
        // See `I_InitGraphics`.
        unreachable!()
    };
    if let Some(video) = video.take() {
        vulkan::emit_destroy_notification(&vulkan::DestroyNotification {
            tag: (),
            object: video.device.0,
        });
    }
}

/// Changes the palette. The red, green, and blue components of each of the 256 colors are on one
/// byte each.
///
/// # Safety
///
/// `palette` must point to 768 bytes that are valid for reads.
#[unsafe(no_mangle)]
unsafe extern "C" fn I_SetPalette(palette: *const u8) {
    // SAFETY: `palette` is valid according to the caller. The game always sets `usegamma` to a
    // valid index, and only does so in the same thread as this one.
    let (palette, gamma) = unsafe {
        (
            core::slice::from_raw_parts(palette, 768),
            &gammatable[usize::try_from(usegamma).unwrap_or_else(|_| unreachable!())],
        )
    };
    let Ok(mut video) = VIDEO.lock() else {
        // See `I_InitGraphics`.
        unreachable!()
    };
    let Some(video) = &mut *video else {
        // The game calls `I_InitGraphics` before drawing anything.
        unreachable!()
    };
    for (out, color) in video.content[NUM_SCREEN_PIXELS..]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(palette.as_chunks::<3>().0)
    {
        let [red, green, blue] = color.map(|component| gamma[usize::from(component)]);
        *out = [red, green, blue, 255];
    }
}

/// Displays the first screen of the game.
#[unsafe(no_mangle)]
extern "C" fn I_FinishUpdate() {
    let Ok(mut video) = VIDEO.lock() else {
        // See `I_InitGraphics`.
        unreachable!()
    };
    let Some(video) = &mut *video else {
        // The game calls `I_InitGraphics` before drawing anything.
        unreachable!()
    };

    // SAFETY: the game allocates the screens when it starts, and never frees them.
    video.content[..NUM_SCREEN_PIXELS]
        .copy_from_slice(unsafe { core::slice::from_raw_parts(screens[0], NUM_SCREEN_PIXELS) });

    // Wait for the GPU to have finished drawing the previous frame, as the buffer and
    // `image_acquired` can't be used before that.
    request!(
        emit_wait_for_fences_request_with_id,
        WaitForFencesResponse::Success,
        vulkan::WaitForFencesRequest {
            tag: (),
            fences: vec![video.fence.clone()],
            wait_all: true,
            timeout: u64::MAX,
        }
    );
    // This also limits the speed of the game to the refresh rate of the display.
    let image_index = request!(
        emit_acquire_next_image_request_with_id,
        AcquireNextImageResponse::NextImageAcquired,
        vulkan::AcquireNextImageRequest {
            tag: (),
            swapchain: video.swapchain.clone(),
            semaphore: Some(video.image_acquired.clone()),
            fence: None,
        }
    )
    .image_index;
    let Some((command_buffer, drawn)) = usize::try_from(image_index)
        .ok()
        .and_then(|index| video.images.get(index))
    else {
        fatal_error("invalid image index")
    };
    request!(
        emit_reset_fences_request_with_id,
        ResetFencesResponse::Success,
        vulkan::ResetFencesRequest {
            tag: (),
            fences: vec![video.fence.clone()],
        }
    );
    request!(
        emit_flush_memory_request_with_id,
        FlushMemoryResponse::Success,
        vulkan::FlushMemoryRequest {
            tag: (),
            memory_ranges: vec![vulkan::FlushedMemoryRange {
                memory: video.memory.clone(),
                offset: 0,
                data: &video.content,
            }],
        }
    );
    request!(
        emit_queue_submit_request_with_id,
        QueueSubmitResponse::Success,
        vulkan::QueueSubmitRequest {
            tag: (),
            device: video.device.clone(),
            queue_family_index: video.queue_family_index,
            queue_index: 0,
            submits: vec![vulkan::SubmitInfo {
                wait_semaphores: vec![vulkan::SemaphoreSubmitInfo {
                    semaphore: video.image_acquired.clone(),
                    value: 0,
                    // VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT
                    stage_mask: vulkan::PipelineStageFlags(0x400),
                }],
                command_buffers: vec![command_buffer.clone()],
                signal_semaphores: vec![vulkan::SemaphoreSubmitInfo {
                    semaphore: drawn.clone(),
                    value: 0,
                    // VK_PIPELINE_STAGE_ALL_COMMANDS_BIT
                    stage_mask: vulkan::PipelineStageFlags(0x10000),
                }],
            }],
            fence: Some(video.fence.clone()),
        }
    );
    request!(
        emit_queue_present_request_with_id,
        QueuePresentResponse::Success,
        vulkan::QueuePresentRequest {
            tag: (),
            device: video.device.clone(),
            queue_family_index: video.queue_family_index,
            queue_index: 0,
            wait_semaphores: vec![drawn.clone()],
            swapchain: video.swapchain.clone(),
            image_index,
        }
    );
}

/// Copies the first screen of the game to another one.
///
/// # Safety
///
/// `out` must point to a screen that is valid for writes, and that isn't the first one.
#[unsafe(no_mangle)]
unsafe extern "C" fn I_ReadScreen(out: *mut u8) {
    // SAFETY: guaranteed by the caller. See also `I_FinishUpdate`.
    unsafe { core::ptr::copy_nonoverlapping(screens[0], out, NUM_SCREEN_PIXELS) };
}

/// Called by the game before drawing what doesn't need to be displayed immediately.
#[unsafe(no_mangle)]
extern "C" fn I_UpdateNoBlit() {}

/// Called by the game at the start of each frame.
#[unsafe(no_mangle)]
extern "C" fn I_StartFrame() {}

/// Called by the game in order to receive the inputs of the player.
// TODO: implement once there is an interface for the keyboard and the mouse
#[unsafe(no_mangle)]
extern "C" fn I_StartTic() {}
