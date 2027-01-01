// Copyright 2026  Pierre Krieger

//! Draws the windows on the screen.
//!
//! The entire screen is drawn at each frame, with a few rectangles. See `shaders.wgsl`.
// TODO: only draw what has changed

use crate::{
    PendingRequest, PendingRequests, fatal_error,
    gpu::Gpu,
    request, text, vulkan,
    windows::{BarElementKind, TITLE_BAR_HEIGHT, Windows},
};
use alloc::{collections::BTreeMap, vec::Vec};

/// See [`Renderer::new`].
pub struct Renderer {
    device: vulkan::Device,
    queue_family_index: u32,
    queue_index: u32,
    screen_size: [f32; 2],
    /// Area that covers the entire screen.
    screen_area: vulkan::Rect2d,
    swapchain: vulkan::Swapchain,
    images: Vec<ScreenImage>,
    /// Semaphores signaled when an image can be drawn. They are used in turn. There is one more
    /// than there are images, so that the GPU no longer uses a semaphore when its turn comes again.
    acquire_semaphores: Vec<vulkan::Semaphore>,
    /// Index within [`Renderer::acquire_semaphores`] of the semaphore of the latest request to
    /// acquire an image.
    acquire_semaphore: usize,
    /// Index within [`Renderer::images`] of the image that can be drawn, if any.
    acquired_image: Option<u32>,
    /// Timeline semaphore whose value is the number of the last frame that the GPU has drawn.
    finished_frames: vulkan::Semaphore,
    /// Number of the next frame to draw.
    next_frame: u64,

    /// Layout of the pipelines that don't use the content of a client.
    simple_layout: vulkan::PipelineLayout,
    /// Layout of [`Renderer::content_pipeline`].
    content_pipeline_layout: vulkan::PipelineLayout,
    /// See [`Renderer::content_layout`].
    content_layout: vulkan::DescriptorSetLayout,
    /// Layout of [`Renderer::glyph_pipeline`].
    glyph_pipeline_layout: vulkan::PipelineLayout,
    /// Contains the characters.
    glyphs: vulkan::DescriptorSet,
    color_pipeline: vulkan::Pipeline,
    content_pipeline: vulkan::Pipeline,
    glyph_pipeline: vulkan::Pipeline,
    logo_pipeline: vulkan::Pipeline,
    pointer_pipeline: vulkan::Pipeline,
}

/// Image of the swapchain of the compositor.
struct ScreenImage {
    image: vulkan::Image,
    image_view: vulkan::ImageView,
    /// Signaled when the image has been drawn.
    drawn: vulkan::Semaphore,
}

/// Content of a window.
pub struct Content {
    /// Size in pixels.
    pub size: [f32; 2],
    /// Descriptor set that contains the image to draw. Its layout is
    /// [`Renderer::content_layout`]. The layout of the image must be `VK_IMAGE_LAYOUT_GENERAL`.
    pub descriptor_set: vulkan::DescriptorSet,
    /// Timeline semaphore and its value once the image can be drawn.
    pub ready: (vulkan::Semaphore, u64),
}

impl Renderer {
    /// Prepares everything that is necessary in order to draw on the screen. Stops the program in
    /// case of error.
    pub fn new(gpu: &Gpu, requests: &mut PendingRequests) -> Self {
        Self::try_new(gpu, requests)
            .unwrap_or_else(|err| fatal_error(&format!("failed to prepare the screen: {err}")))
    }

    /// Same as [`Renderer::new`], but returns the `VkResult` in case of error.
    fn try_new(gpu: &Gpu, requests: &mut PendingRequests) -> Result<Self, i64> {
        // VK_FORMAT_B8G8R8A8_UNORM or VK_FORMAT_R8G8B8A8_UNORM, as the shaders don't convert the
        // colors.
        let Some(image_format) = gpu
            .capabilities
            .formats
            .iter()
            .find(|format| matches!(format, vulkan::Format(44 | 37)))
        else {
            fatal_error("the display doesn't support any known format")
        };

        let created = request!(
            emit_create_swapchain_request_with_id,
            CreateSwapchainResponse::SwapchainCreated,
            vulkan::CreateSwapchainRequest {
                tag: (),
                device: gpu.device.clone(),
                display_mode: gpu.display_mode.clone(),
                // As few images as possible, in order to reduce the latency.
                min_image_count: gpu.capabilities.min_image_count,
                image_format: image_format.clone(),
                // VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT
                image_usage: vulkan::ImageUsageFlags(0x10),
                concurrent_queue_families: vec![],
                old_swapchain: None,
            }
        )?;
        let mut images = Vec::with_capacity(created.images.len());
        let mut acquire_semaphores = Vec::with_capacity(created.images.len() + 1);
        for image in created.images {
            let image_view = request!(
                emit_create_image_view_request_with_id,
                CreateImageViewResponse::ImageViewCreated,
                vulkan::CreateImageViewRequest {
                    tag: (),
                    device: gpu.device.clone(),
                    image: image.clone(),
                    view_type: vulkan::ImageViewType(1), // VK_IMAGE_VIEW_TYPE_2D
                    format: image_format.clone(),
                    components: vulkan::ComponentMapping {
                        r: vulkan::ComponentSwizzle(0), // VK_COMPONENT_SWIZZLE_IDENTITY
                        g: vulkan::ComponentSwizzle(0),
                        b: vulkan::ComponentSwizzle(0),
                        a: vulkan::ComponentSwizzle(0),
                    },
                    subresource_range: entire_color_image(),
                }
            )?
            .image_view;
            images.push(ScreenImage {
                image,
                image_view,
                drawn: create_semaphore(&gpu.device, None)?,
            });
            acquire_semaphores.push(create_semaphore(&gpu.device, None)?);
        }
        acquire_semaphores.push(create_semaphore(&gpu.device, None)?);

        let shader_module = request!(
            emit_create_shader_module_request_with_id,
            CreateShaderModuleResponse::ShaderModuleCreated,
            vulkan::CreateShaderModuleRequest {
                tag: (),
                device: gpu.device.clone(),
                code: include_bytes!(concat!(env!("OUT_DIR"), "/shaders.spv")),
            }
        )?
        .shader_module;
        // The sampler is only used with a coordinate that corresponds exactly to a pixel of the
        // image, except while a window changes size.
        let sampler = request!(
            emit_create_sampler_request_with_id,
            CreateSamplerResponse::SamplerCreated,
            vulkan::CreateSamplerRequest {
                tag: (),
                device: gpu.device.clone(),
                mag_filter: vulkan::Filter(1), // VK_FILTER_LINEAR
                min_filter: vulkan::Filter(1),
                mipmap_mode: vulkan::SamplerMipmapMode(0),
                // VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE
                address_mode_u: vulkan::SamplerAddressMode(2),
                address_mode_v: vulkan::SamplerAddressMode(2),
                address_mode_w: vulkan::SamplerAddressMode(2),
                mip_lod_bias: 0.0,
                max_anisotropy: None,
                compare_op: None,
                min_lod: 0.0,
                max_lod: 0.0,
                border_color: vulkan::BorderColor(0),
                unnormalized_coordinates: false,
            }
        )?
        .sampler;
        let content_layout = request!(
            emit_create_descriptor_set_layout_request_with_id,
            CreateDescriptorSetLayoutResponse::DescriptorSetLayoutCreated,
            vulkan::CreateDescriptorSetLayoutRequest {
                tag: (),
                device: gpu.device.clone(),
                bindings: vec![
                    vulkan::DescriptorSetLayoutBinding {
                        binding: 0,
                        // VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE
                        descriptor_type: vulkan::DescriptorType(2),
                        descriptor_count: 1,
                        stage_flags: vulkan::ShaderStageFlags(0x10), // VK_SHADER_STAGE_FRAGMENT_BIT
                        immutable_samplers: vec![],
                        binding_flags: vulkan::DescriptorBindingFlags(0),
                    },
                    vulkan::DescriptorSetLayoutBinding {
                        binding: 1,
                        descriptor_type: vulkan::DescriptorType(0), // VK_DESCRIPTOR_TYPE_SAMPLER
                        descriptor_count: 1,
                        stage_flags: vulkan::ShaderStageFlags(0x10), // VK_SHADER_STAGE_FRAGMENT_BIT
                        immutable_samplers: vec![sampler],
                        binding_flags: vulkan::DescriptorBindingFlags(0),
                    },
                ],
            }
        )?
        .descriptor_set_layout;
        let simple_layout = create_pipeline_layout(&gpu.device, vec![])?;
        let content_pipeline_layout =
            create_pipeline_layout(&gpu.device, vec![content_layout.clone()])?;
        let (glyphs_layout, glyphs) = create_glyphs(gpu)?;
        let glyph_pipeline_layout = create_pipeline_layout(&gpu.device, vec![glyphs_layout])?;

        let screen_area = vulkan::Rect2d {
            x: 0,
            y: 0,
            width: gpu.screen_extent.width,
            height: gpu.screen_extent.height,
        };
        let mut pipelines = Vec::with_capacity(5);
        for (fragment_shader, layout) in [
            ("fragment_color", &simple_layout),
            ("fragment_content", &content_pipeline_layout),
            ("fragment_glyph", &glyph_pipeline_layout),
            ("fragment_logo", &simple_layout),
            ("fragment_pointer", &simple_layout),
        ] {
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
            pipelines.push(
                request!(
                    emit_create_graphics_pipeline_request_with_id,
                    CreateGraphicsPipelineResponse::PipelineCreated,
                    vulkan::CreateGraphicsPipelineRequest {
                        tag: (),
                        device: gpu.device.clone(),
                        stages: vec![
                            vulkan::PipelineShaderStage {
                                // VK_SHADER_STAGE_VERTEX_BIT
                                stage: vulkan::ShaderStageFlags(0x1),
                                module: shader_module.clone(),
                                name: "vertex_main",
                                specialization_constants: vec![],
                            },
                            vulkan::PipelineShaderStage {
                                // VK_SHADER_STAGE_FRAGMENT_BIT
                                stage: vulkan::ShaderStageFlags(0x10),
                                module: shader_module.clone(),
                                name: fragment_shader,
                                specialization_constants: vec![],
                            },
                        ],
                        vertex_bindings: vec![],
                        vertex_attributes: vec![],
                        // VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP
                        topology: vulkan::PrimitiveTopology(4),
                        primitive_restart_enable: false,
                        patch_control_points: 0,
                        viewports: vec![vulkan::Viewport {
                            x: 0.0,
                            y: 0.0,
                            width: gpu.screen_size[0],
                            height: gpu.screen_size[1],
                            min_depth: 0.0,
                            max_depth: 1.0,
                        }],
                        scissors: vec![screen_area.clone()],
                        rasterization_state: vulkan::PipelineRasterizationState {
                            depth_clamp_enable: false,
                            rasterizer_discard_enable: false,
                            polygon_mode: vulkan::PolygonMode(0), // VK_POLYGON_MODE_FILL
                            cull_mode: vulkan::CullModeFlags(0),  // VK_CULL_MODE_NONE
                            front_face: vulkan::FrontFace(0),
                            depth_bias: None,
                            line_width: 1.0,
                            provoking_vertex_last: false,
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
                                blend: Some(vulkan::ColorBlend {
                                    // VK_BLEND_FACTOR_SRC_ALPHA
                                    src_color_blend_factor: vulkan::BlendFactor(6),
                                    // VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA
                                    dst_color_blend_factor: vulkan::BlendFactor(7),
                                    color_blend_op: vulkan::BlendOp(0), // VK_BLEND_OP_ADD
                                    // The alpha component of the screen is ignored.
                                    src_alpha_blend_factor: vulkan::BlendFactor(1),
                                    dst_alpha_blend_factor: vulkan::BlendFactor(0),
                                    alpha_blend_op: vulkan::BlendOp(0),
                                }),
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
                        layout: layout.clone(),
                        rendering_info: vulkan::PipelineRenderingInfo {
                            view_mask: 0,
                            color_attachment_formats: vec![Some(image_format.clone())],
                            depth_attachment_format: None,
                            stencil_attachment_format: None,
                        },
                    }
                )?
                .pipeline,
            );
        }
        let Ok(
            [
                color_pipeline,
                content_pipeline,
                glyph_pipeline,
                logo_pipeline,
                pointer_pipeline,
            ],
        ) = <[vulkan::Pipeline; 5]>::try_from(pipelines)
        else {
            unreachable!()
        };

        let mut renderer = Renderer {
            device: gpu.device.clone(),
            queue_family_index: gpu.queue_family_index,
            queue_index: gpu.queue_index,
            screen_size: gpu.screen_size,
            screen_area,
            swapchain: created.swapchain,
            images,
            acquire_semaphores,
            acquire_semaphore: 0,
            acquired_image: None,
            finished_frames: create_semaphore(&gpu.device, Some(0))?,
            next_frame: 1,
            simple_layout,
            content_pipeline_layout,
            content_layout,
            glyph_pipeline_layout,
            glyphs,
            color_pipeline,
            content_pipeline,
            glyph_pipeline,
            logo_pipeline,
            pointer_pipeline,
        };
        renderer.acquire_next_image(requests);
        Ok(renderer)
    }

    /// Returns the layout of [`Content::descriptor_set`]. The binding 0 is a sampled image. There
    /// is nothing else to write in the descriptor set.
    #[inline]
    pub fn content_layout(&self) -> vulkan::DescriptorSetLayout {
        self.content_layout.clone()
    }

    /// Returns `true` if [`Renderer::draw`] can be called.
    #[inline]
    pub fn can_draw(&self) -> bool {
        self.acquired_image.is_some()
    }

    /// Returns the number of the frame that the next call to [`Renderer::draw`] draws.
    #[inline]
    pub fn next_frame(&self) -> u64 {
        self.next_frame
    }

    /// Returns the number of the frame whose end guarantees that the next call to
    /// [`Renderer::draw`] is visible on the screen, provided that all the frames in between are drawn.
    pub fn next_frame_visible_after(&self) -> u64 {
        // The images are shown one after the other, and an image can only be drawn again once
        // another one has replaced it on the screen. Drawing as many frames as there are images
        // requires the image that comes before the next frame to have been replaced.
        self.next_frame + u64::try_from(self.images.len()).unwrap_or_else(|_| unreachable!()) - 1
    }

    /// Must be called with the response to [`PendingRequest::AcquireImage`]. Stops the program in
    /// case of error.
    pub fn on_image_acquired(&mut self, response: &[u8]) {
        match vulkan::AcquireNextImageResponse::decode(response) {
            Ok(vulkan::AcquireNextImageResponse::NextImageAcquired(acquired)) => {
                self.acquired_image = Some(acquired.image_index);
            }
            // TODO: create everything again if the device is lost
            response => fatal_error(&format!("failed to acquire an image: {response:?}")),
        }
    }

    /// Draws the screen. `contents` contains the content of every window. Stops the program in case
    /// of error.
    ///
    /// # Panic
    ///
    /// Panics if [`Renderer::can_draw`] returns `false`, or if the content of a window is missing.
    pub fn draw(
        &mut self,
        windows: &Windows,
        contents: &BTreeMap<[u8; 32], Content>,
        requests: &mut PendingRequests,
    ) {
        let Some(image_index) = self.acquired_image.take() else {
            panic!("no image has been acquired")
        };
        let Some(ScreenImage {
            image,
            image_view,
            drawn,
        }) = usize::try_from(image_index)
            .ok()
            .and_then(|index| self.images.get(index))
        else {
            fatal_error("invalid image index")
        };

        let [screen_width, screen_height] = self.screen_size;
        // The shader requires these proportions.
        let logo_width = screen_width * 0.5;
        let logo_height = logo_width * 8.0 / 33.0;
        // For each rectangle, its pipeline, the layout of this pipeline, the descriptor set if any, and
        // its shape. From the lowest to the highest.
        let mut shapes = vec![
            (
                &self.color_pipeline,
                &self.simple_layout,
                None,
                Shape {
                    rectangle: [0.0, 0.0, screen_width, screen_height],
                    top_color: [0.12, 0.16, 0.24, 1.0],
                    bottom_color: [0.24, 0.17, 0.30, 1.0],
                    radii: [0.0, 0.0],
                    glyph: [0, 0],
                    softness: 1.0,
                },
            ),
            // Text "redshirt" in the middle of the screen.
            (
                &self.logo_pipeline,
                &self.simple_layout,
                None,
                Shape {
                    rectangle: [
                        (screen_width - logo_width) / 2.0,
                        (screen_height - logo_height) / 2.0,
                        logo_width,
                        logo_height,
                    ],
                    top_color: [1.0, 1.0, 1.0, 0.3],
                    bottom_color: [1.0, 1.0, 1.0, 0.3],
                    radii: [0.0, 0.0],
                    glyph: [0, 0],
                    softness: 1.0,
                },
            ),
        ];
        let windows_from_lowest = windows.windows_from_lowest();
        for (index, window) in windows_from_lowest.iter().enumerate() {
            let Some(content) = contents.get(&window.client) else {
                panic!("missing content")
            };
            let is_highest = index + 1 == windows_from_lowest.len();
            let [x, y] = window.position;
            let [width, height] = window.size;

            // Shadow.
            shapes.push((
                &self.color_pipeline,
                &self.simple_layout,
                None,
                Shape {
                    rectangle: [
                        x,
                        y - TITLE_BAR_HEIGHT + 6.0,
                        width,
                        height + TITLE_BAR_HEIGHT,
                    ],
                    top_color: [0.0, 0.0, 0.0, if is_highest { 0.55 } else { 0.35 }],
                    bottom_color: [0.0, 0.0, 0.0, if is_highest { 0.55 } else { 0.35 }],
                    radii: [16.0, 16.0],
                    glyph: [0, 0],
                    softness: 32.0,
                },
            ));
            // Title bar. It is the only thing that differs between the window that has the keyboard
            // and the others.
            let title_bar_color = if is_highest {
                [0.23, 0.25, 0.30, 1.0]
            } else {
                [0.15, 0.16, 0.19, 1.0]
            };
            shapes.push((
                &self.color_pipeline,
                &self.simple_layout,
                None,
                Shape {
                    rectangle: [x, y - TITLE_BAR_HEIGHT, width, TITLE_BAR_HEIGHT],
                    top_color: title_bar_color,
                    bottom_color: title_bar_color,
                    radii: [10.0, 0.0],
                    glyph: [0, 0],
                    softness: 1.0,
                },
            ));
            shapes.extend(
                text::layout(
                    &windows.window_label(window),
                    [x + 12.0, y - TITLE_BAR_HEIGHT / 2.0 + 5.0],
                    // Stops before the handle.
                    (width / 2.0).floor() - 48.0,
                )
                .into_iter()
                .map(|glyph| {
                    (
                        &self.glyph_pipeline,
                        &self.glyph_pipeline_layout,
                        Some(&self.glyphs),
                        Shape::from_glyph(
                            &glyph,
                            [1.0, 1.0, 1.0, if is_highest { 0.9 } else { 0.5 }],
                        ),
                    )
                }),
            );
            // Handle in the middle of the title bar, showing that the window can be moved.
            let handle_color = [1.0, 1.0, 1.0, if is_highest { 0.45 } else { 0.2 }];
            shapes.push((
                &self.color_pipeline,
                &self.simple_layout,
                None,
                Shape {
                    rectangle: [
                        (x + width / 2.0).floor() - 24.0,
                        y - TITLE_BAR_HEIGHT / 2.0 - 2.0,
                        48.0,
                        4.0,
                    ],
                    top_color: handle_color,
                    bottom_color: handle_color,
                    radii: [2.0, 2.0],
                    glyph: [0, 0],
                    softness: 1.0,
                },
            ));
            shapes.push((
                &self.content_pipeline,
                &self.content_pipeline_layout,
                Some(&content.descriptor_set),
                Shape {
                    rectangle: [x, y, width, height],
                    top_color: [0.0; 4],
                    bottom_color: [0.0; 4],
                    radii: [0.0, 0.0],
                    glyph: [0, 0],
                    softness: 1.0,
                },
            ));
        }
        for element in windows.bar_elements_from_lowest() {
            let [x, y, width, height] = element.rectangle;
            let is_button = matches!(
                element.kind,
                BarElementKind::MenuButton | BarElementKind::Program(_) | BarElementKind::Window(_)
            );
            let color = match element.kind {
                BarElementKind::Panel => [0.09, 0.10, 0.12, 0.95],
                _ if is_button && element.hovered => [1.0, 1.0, 1.0, 0.25],
                _ if is_button && element.active => [1.0, 1.0, 1.0, 0.16],
                BarElementKind::Window(_) => [1.0, 1.0, 1.0, 0.06],
                _ => [0.0; 4],
            };
            shapes.push((
                &self.color_pipeline,
                &self.simple_layout,
                None,
                Shape {
                    rectangle: element.rectangle,
                    top_color: color,
                    bottom_color: color,
                    radii: match element.kind {
                        // The bar touches the borders of the screen.
                        BarElementKind::Panel if x == 0.0 => [0.0, 0.0],
                        _ => [6.0, 6.0],
                    },
                    glyph: [0, 0],
                    softness: 1.0,
                },
            ));
            shapes.extend(
                text::layout(
                    &element.label,
                    [x + 10.0, (y + height / 2.0).floor() + 5.0],
                    width - 20.0,
                )
                .into_iter()
                .map(|glyph| {
                    (
                        &self.glyph_pipeline,
                        &self.glyph_pipeline_layout,
                        Some(&self.glyphs),
                        Shape::from_glyph(&glyph, [0.92, 0.93, 0.95, 1.0]),
                    )
                }),
            );
        }
        if let Some([x, y]) = windows.pointer_to_draw() {
            shapes.push((
                &self.pointer_pipeline,
                &self.simple_layout,
                None,
                Shape {
                    // Slightly larger than the arrow.
                    rectangle: [x, y, 16.0, 24.0],
                    top_color: [0.0; 4],
                    bottom_color: [0.0; 4],
                    radii: [0.0, 0.0],
                    glyph: [0, 0],
                    softness: 2.0,
                },
            ));
        }

        let encoded_shapes = shapes
            .iter()
            .map(|(_, _, _, shape)| {
                shape
                    .rectangle
                    .iter()
                    .chain(&shape.top_color)
                    .chain(&shape.bottom_color)
                    .chain(&self.screen_size)
                    .chain(&shape.radii)
                    .flat_map(|value| value.to_le_bytes())
                    .chain(shape.glyph.iter().flat_map(|value| value.to_le_bytes()))
                    .chain(shape.softness.to_le_bytes())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();

        let mut commands = vec![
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
                    // Also VK_ACCESS_COLOR_ATTACHMENT_READ_BIT, because of the blending.
                    dst_access_mask: vulkan::AccessFlags(0x180),
                    // The previous content of the image isn't needed.
                    old_layout: vulkan::ImageLayout(0), // VK_IMAGE_LAYOUT_UNDEFINED
                    new_layout: vulkan::ImageLayout(2), // VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL
                    queue_family_transfer: None,
                    image: image.clone(),
                    subresource_range: entire_color_image(),
                }],
            }),
            vulkan::Command::BeginRenderingCommand(vulkan::BeginRenderingCommand {
                tag: (),
                render_area: self.screen_area.clone(),
                layer_count: 1,
                view_mask: 0,
                color_attachments: vec![Some(vulkan::ColorAttachment {
                    image_view: image_view.clone(),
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
        ];
        for ((pipeline, layout, descriptor_set, _), values) in shapes.iter().zip(&encoded_shapes) {
            commands.push(vulkan::Command::BindPipelineCommand(
                vulkan::BindPipelineCommand {
                    tag: (),
                    pipeline: (*pipeline).clone(),
                },
            ));
            if let Some(descriptor_set) = descriptor_set {
                commands.push(vulkan::Command::BindDescriptorSetsCommand(
                    vulkan::BindDescriptorSetsCommand {
                        tag: (),
                        // VK_PIPELINE_BIND_POINT_GRAPHICS
                        pipeline_bind_point: vulkan::PipelineBindPoint(0),
                        layout: (*layout).clone(),
                        first_set: 0,
                        descriptor_sets: vec![(*descriptor_set).clone()],
                        dynamic_offsets: vec![],
                    },
                ));
            }
            commands.push(vulkan::Command::PushConstantsCommand(
                vulkan::PushConstantsCommand {
                    tag: (),
                    layout: (*layout).clone(),
                    // VK_SHADER_STAGE_VERTEX_BIT and VK_SHADER_STAGE_FRAGMENT_BIT
                    stage_flags: vulkan::ShaderStageFlags(0x11),
                    offset: 0,
                    values,
                },
            ));
            commands.push(vulkan::Command::DrawCommand(vulkan::DrawCommand {
                tag: (),
                vertex_count: 4,
                instance_count: 1,
                first_vertex: 0,
                first_instance: 0,
            }));
        }
        commands.push(vulkan::Command::EndRenderingCommand(
            vulkan::EndRenderingCommand { tag: () },
        ));
        commands.push(vulkan::Command::PipelineBarrierCommand(
            vulkan::PipelineBarrierCommand {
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
                    old_layout: vulkan::ImageLayout(2), // VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL
                    // VK_IMAGE_LAYOUT_PRESENT_SRC_KHR
                    new_layout: vulkan::ImageLayout(1_000_001_002),
                    queue_family_transfer: None,
                    image: image.clone(),
                    subresource_range: entire_color_image(),
                }],
            },
        ));

        let command_buffer = request!(
            emit_create_command_buffer_request_with_id,
            CreateCommandBufferResponse::CommandBufferCreated,
            vulkan::CreateCommandBufferRequest {
                tag: (),
                device: self.device.clone(),
                queue_family_index: self.queue_family_index,
                one_time_submit: true,
                simultaneous_use: false,
                commands,
            }
        )
        .unwrap_or_else(|err| fatal_error(&format!("failed to draw: {err}")))
        .command_buffer;

        let mut wait_semaphores = vec![vulkan::SemaphoreSubmitInfo {
            semaphore: self.acquire_semaphores[self.acquire_semaphore].clone(),
            value: 0,
            // VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT
            stage_mask: vulkan::PipelineStageFlags(0x400),
        }];
        // These semaphores are already signaled. Waiting for them makes what the clients have
        // written visible to the shaders.
        wait_semaphores.extend(
            contents
                .values()
                .map(|content| vulkan::SemaphoreSubmitInfo {
                    semaphore: content.ready.0.clone(),
                    value: content.ready.1,
                    // VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT
                    stage_mask: vulkan::PipelineStageFlags(0x80),
                }),
        );
        vulkan::emit_queue_submit_request_with_id(
            requests.insert(PendingRequest::Draw),
            &vulkan::QueueSubmitRequest {
                tag: (),
                device: self.device.clone(),
                queue_family_index: self.queue_family_index,
                queue_index: self.queue_index,
                submits: vec![vulkan::SubmitInfo {
                    wait_semaphores,
                    command_buffers: vec![command_buffer.clone()],
                    signal_semaphores: vec![
                        vulkan::SemaphoreSubmitInfo {
                            semaphore: drawn.clone(),
                            value: 0,
                            // VK_PIPELINE_STAGE_ALL_COMMANDS_BIT
                            stage_mask: vulkan::PipelineStageFlags(0x10000),
                        },
                        vulkan::SemaphoreSubmitInfo {
                            semaphore: self.finished_frames.clone(),
                            value: self.next_frame,
                            stage_mask: vulkan::PipelineStageFlags(0x10000),
                        },
                    ],
                }],
                fence: None,
            },
        );
        // It stays alive until the GPU has finished.
        vulkan::emit_destroy_notification(&vulkan::DestroyNotification {
            tag: (),
            object: command_buffer.0,
        });
        vulkan::emit_queue_present_request_with_id(
            requests.insert(PendingRequest::Draw),
            &vulkan::QueuePresentRequest {
                tag: (),
                device: self.device.clone(),
                queue_family_index: self.queue_family_index,
                queue_index: self.queue_index,
                wait_semaphores: vec![drawn.clone()],
                swapchain: self.swapchain.clone(),
                image_index,
            },
        );
        vulkan::emit_wait_semaphores_request_with_id(
            requests.insert(PendingRequest::FrameFinished(self.next_frame)),
            &vulkan::WaitSemaphoresRequest {
                tag: (),
                semaphores: vec![vulkan::SemaphoreWait {
                    semaphore: self.finished_frames.clone(),
                    value: self.next_frame,
                }],
                wait_all: true,
                timeout: u64::MAX,
            },
        );
        self.next_frame += 1;
        self.acquire_next_image(requests);
    }

    /// Asks for the next image to draw.
    fn acquire_next_image(&mut self, requests: &mut PendingRequests) {
        self.acquire_semaphore = (self.acquire_semaphore + 1) % self.acquire_semaphores.len();
        vulkan::emit_acquire_next_image_request_with_id(
            requests.insert(PendingRequest::AcquireImage),
            &vulkan::AcquireNextImageRequest {
                tag: (),
                swapchain: self.swapchain.clone(),
                semaphore: Some(self.acquire_semaphores[self.acquire_semaphore].clone()),
                fence: None,
            },
        );
    }
}

/// Mirror of the structure of the same name in the shaders.
struct Shape {
    rectangle: [f32; 4],
    top_color: [f32; 4],
    bottom_color: [f32; 4],
    radii: [f32; 2],
    glyph: [u32; 2],
    softness: f32,
}

impl Shape {
    /// Returns the shape that corresponds to a character.
    fn from_glyph(glyph: &text::PositionedGlyph, color: [f32; 4]) -> Self {
        Shape {
            rectangle: glyph.rectangle,
            top_color: color,
            bottom_color: color,
            radii: [0.0, 0.0],
            glyph: [glyph.offset, glyph.stride],
            softness: 0.0,
        }
    }
}

/// Creates a semaphore. `initial_value` is `None` for a binary semaphore. Returns the `VkResult` in
/// case of error.
pub fn create_semaphore(
    device: &vulkan::Device,
    initial_value: Option<u64>,
) -> Result<vulkan::Semaphore, i64> {
    Ok(request!(
        emit_create_semaphore_request_with_id,
        CreateSemaphoreResponse::SemaphoreCreated,
        vulkan::CreateSemaphoreRequest {
            tag: (),
            device: device.clone(),
            initial_value,
        }
    )?
    .semaphore)
}

/// Returns the range that covers a color image that has a single mip level and a single layer.
pub fn entire_color_image() -> vulkan::ImageSubresourceRange {
    vulkan::ImageSubresourceRange {
        aspect_mask: vulkan::ImageAspectFlags(0x1), // VK_IMAGE_ASPECT_COLOR_BIT
        base_mip_level: 0,
        level_count: 1,
        base_array_layer: 0,
        layer_count: 1,
    }
}

/// Creates the layout of a pipeline that uses the `Shape` structure of the shaders. Returns the
/// `VkResult` in case of error.
fn create_pipeline_layout(
    device: &vulkan::Device,
    set_layouts: Vec<vulkan::DescriptorSetLayout>,
) -> Result<vulkan::PipelineLayout, i64> {
    Ok(request!(
        emit_create_pipeline_layout_request_with_id,
        CreatePipelineLayoutResponse::PipelineLayoutCreated,
        vulkan::CreatePipelineLayoutRequest {
            tag: (),
            device: device.clone(),
            set_layouts,
            push_constant_ranges: vec![vulkan::PushConstantRange {
                // VK_SHADER_STAGE_VERTEX_BIT and VK_SHADER_STAGE_FRAGMENT_BIT
                stage_flags: vulkan::ShaderStageFlags(0x11),
                offset: 0,
                size: 76,
            }],
        }
    )?
    .pipeline_layout)
}

/// Makes the characters available to the shaders. Returns the `VkResult` in case of error.
fn create_glyphs(gpu: &Gpu) -> Result<(vulkan::DescriptorSetLayout, vulkan::DescriptorSet), i64> {
    let layout = request!(
        emit_create_descriptor_set_layout_request_with_id,
        CreateDescriptorSetLayoutResponse::DescriptorSetLayoutCreated,
        vulkan::CreateDescriptorSetLayoutRequest {
            tag: (),
            device: gpu.device.clone(),
            bindings: vec![vulkan::DescriptorSetLayoutBinding {
                binding: 2,
                // VK_DESCRIPTOR_TYPE_STORAGE_BUFFER
                descriptor_type: vulkan::DescriptorType(7),
                descriptor_count: 1,
                stage_flags: vulkan::ShaderStageFlags(0x10), // VK_SHADER_STAGE_FRAGMENT_BIT
                immutable_samplers: vec![],
                binding_flags: vulkan::DescriptorBindingFlags(0),
            }],
        }
    )?
    .descriptor_set_layout;
    let descriptor_pool = request!(
        emit_create_descriptor_pool_request_with_id,
        CreateDescriptorPoolResponse::DescriptorPoolCreated,
        vulkan::CreateDescriptorPoolRequest {
            tag: (),
            device: gpu.device.clone(),
            max_sets: 1,
            pool_sizes: vec![vulkan::DescriptorPoolSize {
                descriptor_type: vulkan::DescriptorType(7),
                descriptor_count: 1,
            }],
            update_after_bind: false,
        }
    )?
    .descriptor_pool;
    let descriptor_sets = request!(
        emit_allocate_descriptor_sets_request_with_id,
        AllocateDescriptorSetsResponse::DescriptorSetsAllocated,
        vulkan::AllocateDescriptorSetsRequest {
            tag: (),
            descriptor_pool,
            descriptor_sets: vec![vulkan::DescriptorSetAllocateInfo {
                layout: layout.clone(),
                variable_descriptor_count: 0,
            }],
        }
    )?
    .descriptor_sets;
    let Ok([descriptor_set]) = <[vulkan::DescriptorSet; 1]>::try_from(descriptor_sets) else {
        // There is one item per descriptor set in the request.
        unreachable!()
    };

    let mut data = text::PIXELS.to_vec();
    // The shader reads 32 bits at a time.
    data.resize(data.len().next_multiple_of(4), 0);
    let created = request!(
        emit_create_buffer_request_with_id,
        CreateBufferResponse::BufferCreated,
        vulkan::CreateBufferRequest {
            tag: (),
            device: gpu.device.clone(),
            size: u64::try_from(data.len()).unwrap_or_else(|_| unreachable!()),
            // VK_BUFFER_USAGE_STORAGE_BUFFER_BIT
            usage: vulkan::BufferUsageFlags(0x20),
            concurrent_queue_families: vec![],
        }
    )?;
    let Some((memory_type_index, _)) =
        (0u32..)
            .zip(&gpu.memory_types)
            .find(|(index, memory_type)| {
                // VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT
                created.memory_requirements.memory_type_bits & (1 << index) != 0
                    && memory_type.property_flags & 0x2 != 0
            })
    else {
        // Vulkan guarantees that there is at least one.
        unreachable!()
    };
    let memory = request!(
        emit_allocate_memory_request_with_id,
        AllocateMemoryResponse::MemoryAllocated,
        vulkan::AllocateMemoryRequest {
            tag: (),
            device: gpu.device.clone(),
            allocation_size: created.memory_requirements.size,
            memory_type_index,
        }
    )?
    .memory;
    request!(
        emit_bind_buffer_memory_request_with_id,
        BindBufferMemoryResponse::Success,
        vulkan::BindBufferMemoryRequest {
            tag: (),
            buffer: created.buffer.clone(),
            memory: memory.clone(),
            memory_offset: 0,
        }
    )?;
    // The end of the range must be the end of the memory, unless its size is a multiple of a value
    // that depends on the GPU.
    data.resize(
        usize::try_from(created.memory_requirements.size).unwrap_or_else(|_| unreachable!()),
        0,
    );
    request!(
        emit_flush_memory_request_with_id,
        FlushMemoryResponse::Success,
        vulkan::FlushMemoryRequest {
            tag: (),
            memory_ranges: vec![vulkan::FlushedMemoryRange {
                memory,
                offset: 0,
                data: &data,
            }],
        }
    )?;
    request!(
        emit_update_descriptor_sets_request_with_id,
        UpdateDescriptorSetsResponse::Success,
        vulkan::UpdateDescriptorSetsRequest {
            tag: (),
            descriptor_writes: vec![vulkan::WriteDescriptorSet {
                dst_set: descriptor_set.clone(),
                dst_binding: 2,
                dst_array_element: 0,
                descriptors: vulkan::WriteDescriptorSetDescriptors::BufferDescriptors(
                    vulkan::BufferDescriptors {
                        tag: (),
                        descriptors: vec![vulkan::DescriptorBufferInfo {
                            buffer: created.buffer,
                            offset: 0,
                            range: u64::MAX, // VK_WHOLE_SIZE
                        }],
                    },
                ),
            }],
        }
    )?;
    Ok((layout, descriptor_set))
}
