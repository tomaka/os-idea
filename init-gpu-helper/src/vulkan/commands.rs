//! Recording of the commands of a command buffer.

use super::{
    RequestError,
    bindings::vulkan,
    objects::{Device, Object, Objects, handles},
};
use alloc::{sync::Arc, vec::Vec};
use ash::vk;

/// Records the given commands in the given command buffer, which must be in the recording state and
/// belong to `device`.
///
/// Returns the objects that the commands use, which must stay alive for as long as the command
/// buffer. If an error is returned, only some of the commands have been recorded.
pub fn record(
    objects: &Objects,
    device: &Arc<Device>,
    command_buffer: vk::CommandBuffer,
    commands: Vec<vulkan::Command>,
) -> Result<Vec<Arc<Object>>, RequestError> {
    let mut used = Vec::new();
    let raw = &device.device;

    for command in commands {
        match command {
            vulkan::Command::BindPipelineCommand(command) => {
                let (bind_point, pipeline) = objects.get_used(
                    device,
                    command.pipeline.0,
                    handles!(Pipeline {
                        bind_point,
                        pipeline
                    }),
                    &mut used,
                )?;
                // SAFETY: see the documentation of the parent module.
                unsafe { raw.cmd_bind_pipeline(command_buffer, bind_point, pipeline) };
            }
            vulkan::Command::BindDescriptorSetsCommand(command) => {
                let layout = objects.get_used(
                    device,
                    command.layout.0,
                    handles!(PipelineLayout { layout }),
                    &mut used,
                )?;
                let sets = command
                    .descriptor_sets
                    .into_iter()
                    .map(|set| {
                        objects.get_used(device, set.0, handles!(DescriptorSet { set }), &mut used)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_bind_descriptor_sets(
                        command_buffer,
                        command.pipeline_bind_point.into(),
                        layout,
                        command.first_set,
                        &sets,
                        &command.dynamic_offsets,
                    );
                }
            }
            vulkan::Command::BindVertexBuffersCommand(command) => {
                let offsets = command
                    .buffers
                    .iter()
                    .map(|buffer| buffer.offset)
                    .collect::<Vec<_>>();
                let buffers = command
                    .buffers
                    .into_iter()
                    .map(|buffer| {
                        objects.get_used(
                            device,
                            buffer.buffer.0,
                            handles!(Buffer { buffer }),
                            &mut used,
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_bind_vertex_buffers(
                        command_buffer,
                        command.first_binding,
                        &buffers,
                        &offsets,
                    );
                }
            }
            vulkan::Command::BindIndexBufferCommand(command) => {
                let buffer = objects.get_used(
                    device,
                    command.buffer.0,
                    handles!(Buffer { buffer }),
                    &mut used,
                )?;
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_bind_index_buffer(
                        command_buffer,
                        buffer,
                        command.offset,
                        command.index_type.into(),
                    );
                }
            }
            vulkan::Command::PushConstantsCommand(command) => {
                let layout = objects.get_used(
                    device,
                    command.layout.0,
                    handles!(PipelineLayout { layout }),
                    &mut used,
                )?;
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_push_constants(
                        command_buffer,
                        layout,
                        command.stage_flags.into(),
                        command.offset,
                        command.values,
                    );
                }
            }
            vulkan::Command::SetViewportCommand(command) => {
                let viewports = command
                    .viewports
                    .into_iter()
                    .map(vk::Viewport::from)
                    .collect::<Vec<_>>();
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_set_viewport(command_buffer, command.first_viewport, &viewports);
                }
            }
            vulkan::Command::SetScissorCommand(command) => {
                let scissors = command
                    .scissors
                    .into_iter()
                    .map(vk::Rect2D::from)
                    .collect::<Vec<_>>();
                // SAFETY: see the documentation of the parent module.
                unsafe { raw.cmd_set_scissor(command_buffer, command.first_scissor, &scissors) };
            }
            vulkan::Command::SetLineWidthCommand(command) => {
                // SAFETY: see the documentation of the parent module.
                unsafe { raw.cmd_set_line_width(command_buffer, command.line_width) };
            }
            vulkan::Command::SetDepthBiasCommand(command) => {
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_set_depth_bias(
                        command_buffer,
                        command.depth_bias.constant_factor,
                        command.depth_bias.clamp,
                        command.depth_bias.slope_factor,
                    );
                }
            }
            vulkan::Command::SetBlendConstantsCommand(command) => {
                let vulkan::BlendConstants { r, g, b, a } = command.blend_constants;
                // SAFETY: see the documentation of the parent module.
                unsafe { raw.cmd_set_blend_constants(command_buffer, &[r, g, b, a]) };
            }
            vulkan::Command::SetDepthBoundsCommand(command) => {
                let vulkan::DepthBounds { min, max } = command.depth_bounds;
                // SAFETY: see the documentation of the parent module.
                unsafe { raw.cmd_set_depth_bounds(command_buffer, min, max) };
            }
            vulkan::Command::SetStencilCompareMaskCommand(command) => {
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_set_stencil_compare_mask(
                        command_buffer,
                        command.face_mask.into(),
                        command.compare_mask,
                    );
                }
            }
            vulkan::Command::SetStencilWriteMaskCommand(command) => {
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_set_stencil_write_mask(
                        command_buffer,
                        command.face_mask.into(),
                        command.write_mask,
                    );
                }
            }
            vulkan::Command::SetStencilReferenceCommand(command) => {
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_set_stencil_reference(
                        command_buffer,
                        command.face_mask.into(),
                        command.reference,
                    );
                }
            }
            vulkan::Command::BeginRenderingCommand(command) => {
                let mut color_attachments = Vec::with_capacity(command.color_attachments.len());
                for attachment in command.color_attachments {
                    // An attachment without an image view isn't used.
                    let Some(attachment) = attachment else {
                        color_attachments.push(vk::RenderingAttachmentInfo::default());
                        continue;
                    };
                    color_attachments.push(rendering_attachment(
                        objects,
                        device,
                        &mut used,
                        attachment.image_view,
                        attachment.image_layout,
                        attachment.resolve,
                        attachment.load_op,
                        attachment.store_op,
                        vk::ClearValue {
                            color: attachment.clear_value.into(),
                        },
                    )?);
                }
                let mut depth_stencil_attachments = [None; 2];
                for (attachment, out) in [command.depth_attachment, command.stencil_attachment]
                    .into_iter()
                    .zip(&mut depth_stencil_attachments)
                {
                    let Some(attachment) = attachment else {
                        continue;
                    };
                    *out = Some(rendering_attachment(
                        objects,
                        device,
                        &mut used,
                        attachment.image_view,
                        attachment.image_layout,
                        attachment.resolve,
                        attachment.load_op,
                        attachment.store_op,
                        vk::ClearValue {
                            depth_stencil: attachment.clear_value.into(),
                        },
                    )?);
                }
                let [depth_attachment, stencil_attachment] = &depth_stencil_attachments;

                let mut info = vk::RenderingInfo::default()
                    .render_area(command.render_area.into())
                    .layer_count(command.layer_count)
                    .view_mask(command.view_mask)
                    .color_attachments(&color_attachments);
                if let Some(depth_attachment) = depth_attachment {
                    info = info.depth_attachment(depth_attachment);
                }
                if let Some(stencil_attachment) = stencil_attachment {
                    info = info.stencil_attachment(stencil_attachment);
                }
                // SAFETY: see the documentation of the parent module.
                unsafe { raw.cmd_begin_rendering(command_buffer, &info) };
            }
            vulkan::Command::EndRenderingCommand(_) => {
                // SAFETY: see the documentation of the parent module.
                unsafe { raw.cmd_end_rendering(command_buffer) };
            }
            vulkan::Command::DrawCommand(command) => {
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_draw(
                        command_buffer,
                        command.vertex_count,
                        command.instance_count,
                        command.first_vertex,
                        command.first_instance,
                    );
                }
            }
            vulkan::Command::DrawIndexedCommand(command) => {
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_draw_indexed(
                        command_buffer,
                        command.index_count,
                        command.instance_count,
                        command.first_index,
                        // The range in the interface definition is the one of `i32`.
                        i32::try_from(command.vertex_offset).unwrap_or_else(|_| unreachable!()),
                        command.first_instance,
                    );
                }
            }
            vulkan::Command::DrawIndirectCommand(command) => {
                let buffer = objects.get_used(
                    device,
                    command.buffer.0,
                    handles!(Buffer { buffer }),
                    &mut used,
                )?;
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_draw_indirect(
                        command_buffer,
                        buffer,
                        command.offset,
                        command.draw_count,
                        command.stride,
                    );
                }
            }
            vulkan::Command::DrawIndexedIndirectCommand(command) => {
                let buffer = objects.get_used(
                    device,
                    command.buffer.0,
                    handles!(Buffer { buffer }),
                    &mut used,
                )?;
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_draw_indexed_indirect(
                        command_buffer,
                        buffer,
                        command.offset,
                        command.draw_count,
                        command.stride,
                    );
                }
            }
            vulkan::Command::ClearAttachmentsCommand(command) => {
                let attachments = command
                    .attachments
                    .into_iter()
                    .map(|attachment| {
                        match attachment {
                        vulkan::ClearAttachmentsCommandAttachmentsItem::ClearColorAttachment(
                            attachment,
                        ) => vk::ClearAttachment {
                            aspect_mask: vk::ImageAspectFlags::COLOR,
                            color_attachment: attachment.color_attachment,
                            clear_value: vk::ClearValue {
                                color: attachment.clear_value.into(),
                            },
                        },
                        vulkan::ClearAttachmentsCommandAttachmentsItem::ClearDepthStencilAttachment(
                            attachment,
                        ) => vk::ClearAttachment {
                            aspect_mask: attachment.aspect_mask.into(),
                            color_attachment: 0,
                            clear_value: vk::ClearValue {
                                depth_stencil: attachment.clear_value.into(),
                            },
                        },
                    }
                    })
                    .collect::<Vec<_>>();
                let rects = command
                    .rects
                    .into_iter()
                    .map(|rect| vk::ClearRect {
                        rect: rect.rect.into(),
                        base_array_layer: rect.base_array_layer,
                        layer_count: rect.layer_count,
                    })
                    .collect::<Vec<_>>();
                // SAFETY: see the documentation of the parent module.
                unsafe { raw.cmd_clear_attachments(command_buffer, &attachments, &rects) };
            }
            vulkan::Command::DispatchCommand(command) => {
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_dispatch(
                        command_buffer,
                        command.group_count_x,
                        command.group_count_y,
                        command.group_count_z,
                    );
                }
            }
            vulkan::Command::DispatchIndirectCommand(command) => {
                let buffer = objects.get_used(
                    device,
                    command.buffer.0,
                    handles!(Buffer { buffer }),
                    &mut used,
                )?;
                // SAFETY: see the documentation of the parent module.
                unsafe { raw.cmd_dispatch_indirect(command_buffer, buffer, command.offset) };
            }
            vulkan::Command::CopyBufferCommand(command) => {
                let src = objects.get_used(
                    device,
                    command.src_buffer.0,
                    handles!(Buffer { buffer }),
                    &mut used,
                )?;
                let dst = objects.get_used(
                    device,
                    command.dst_buffer.0,
                    handles!(Buffer { buffer }),
                    &mut used,
                )?;
                let regions = command
                    .regions
                    .into_iter()
                    .map(|region| vk::BufferCopy {
                        src_offset: region.src_offset,
                        dst_offset: region.dst_offset,
                        size: region.size,
                    })
                    .collect::<Vec<_>>();
                // SAFETY: see the documentation of the parent module.
                unsafe { raw.cmd_copy_buffer(command_buffer, src, dst, &regions) };
            }
            vulkan::Command::CopyImageCommand(command) => {
                let src = objects.get_used(
                    device,
                    command.src_image.0,
                    handles!(Image { image }),
                    &mut used,
                )?;
                let dst = objects.get_used(
                    device,
                    command.dst_image.0,
                    handles!(Image { image }),
                    &mut used,
                )?;
                let regions = command
                    .regions
                    .into_iter()
                    .map(|region| vk::ImageCopy {
                        src_subresource: region.src_subresource.into(),
                        src_offset: region.src_offset.into(),
                        dst_subresource: region.dst_subresource.into(),
                        dst_offset: region.dst_offset.into(),
                        extent: region.extent.into(),
                    })
                    .collect::<Vec<_>>();
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_copy_image(
                        command_buffer,
                        src,
                        command.src_image_layout.into(),
                        dst,
                        command.dst_image_layout.into(),
                        &regions,
                    );
                }
            }
            vulkan::Command::CopyBufferToImageCommand(command) => {
                let src = objects.get_used(
                    device,
                    command.src_buffer.0,
                    handles!(Buffer { buffer }),
                    &mut used,
                )?;
                let dst = objects.get_used(
                    device,
                    command.dst_image.0,
                    handles!(Image { image }),
                    &mut used,
                )?;
                let regions = command
                    .regions
                    .into_iter()
                    .map(vk::BufferImageCopy::from)
                    .collect::<Vec<_>>();
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_copy_buffer_to_image(
                        command_buffer,
                        src,
                        dst,
                        command.dst_image_layout.into(),
                        &regions,
                    );
                }
            }
            vulkan::Command::CopyImageToBufferCommand(command) => {
                let src = objects.get_used(
                    device,
                    command.src_image.0,
                    handles!(Image { image }),
                    &mut used,
                )?;
                let dst = objects.get_used(
                    device,
                    command.dst_buffer.0,
                    handles!(Buffer { buffer }),
                    &mut used,
                )?;
                let regions = command
                    .regions
                    .into_iter()
                    .map(vk::BufferImageCopy::from)
                    .collect::<Vec<_>>();
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_copy_image_to_buffer(
                        command_buffer,
                        src,
                        command.src_image_layout.into(),
                        dst,
                        &regions,
                    );
                }
            }
            vulkan::Command::BlitImageCommand(command) => {
                let src = objects.get_used(
                    device,
                    command.src_image.0,
                    handles!(Image { image }),
                    &mut used,
                )?;
                let dst = objects.get_used(
                    device,
                    command.dst_image.0,
                    handles!(Image { image }),
                    &mut used,
                )?;
                let regions = command
                    .regions
                    .into_iter()
                    .map(|region| vk::ImageBlit {
                        src_subresource: region.src_subresource.into(),
                        src_offsets: [region.src_offset_start.into(), region.src_offset_end.into()],
                        dst_subresource: region.dst_subresource.into(),
                        dst_offsets: [region.dst_offset_start.into(), region.dst_offset_end.into()],
                    })
                    .collect::<Vec<_>>();
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_blit_image(
                        command_buffer,
                        src,
                        command.src_image_layout.into(),
                        dst,
                        command.dst_image_layout.into(),
                        &regions,
                        command.filter.into(),
                    );
                }
            }
            vulkan::Command::ResolveImageCommand(command) => {
                let src = objects.get_used(
                    device,
                    command.src_image.0,
                    handles!(Image { image }),
                    &mut used,
                )?;
                let dst = objects.get_used(
                    device,
                    command.dst_image.0,
                    handles!(Image { image }),
                    &mut used,
                )?;
                let regions = command
                    .regions
                    .into_iter()
                    .map(|region| vk::ImageResolve {
                        src_subresource: region.src_subresource.into(),
                        src_offset: region.src_offset.into(),
                        dst_subresource: region.dst_subresource.into(),
                        dst_offset: region.dst_offset.into(),
                        extent: region.extent.into(),
                    })
                    .collect::<Vec<_>>();
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_resolve_image(
                        command_buffer,
                        src,
                        command.src_image_layout.into(),
                        dst,
                        command.dst_image_layout.into(),
                        &regions,
                    );
                }
            }
            vulkan::Command::UpdateBufferCommand(command) => {
                let dst = objects.get_used(
                    device,
                    command.dst_buffer.0,
                    handles!(Buffer { buffer }),
                    &mut used,
                )?;
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_update_buffer(command_buffer, dst, command.dst_offset, command.data);
                }
            }
            vulkan::Command::FillBufferCommand(command) => {
                let dst = objects.get_used(
                    device,
                    command.dst_buffer.0,
                    handles!(Buffer { buffer }),
                    &mut used,
                )?;
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_fill_buffer(
                        command_buffer,
                        dst,
                        command.dst_offset,
                        command.size,
                        command.data,
                    );
                }
            }
            vulkan::Command::ClearColorImageCommand(command) => {
                let image = objects.get_used(
                    device,
                    command.image.0,
                    handles!(Image { image }),
                    &mut used,
                )?;
                let ranges = command
                    .ranges
                    .into_iter()
                    .map(vk::ImageSubresourceRange::from)
                    .collect::<Vec<_>>();
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_clear_color_image(
                        command_buffer,
                        image,
                        command.image_layout.into(),
                        &command.color.into(),
                        &ranges,
                    );
                }
            }
            vulkan::Command::ClearDepthStencilImageCommand(command) => {
                let image = objects.get_used(
                    device,
                    command.image.0,
                    handles!(Image { image }),
                    &mut used,
                )?;
                let ranges = command
                    .ranges
                    .into_iter()
                    .map(vk::ImageSubresourceRange::from)
                    .collect::<Vec<_>>();
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_clear_depth_stencil_image(
                        command_buffer,
                        image,
                        command.image_layout.into(),
                        &command.depth_stencil.into(),
                        &ranges,
                    );
                }
            }
            vulkan::Command::PipelineBarrierCommand(command) => {
                let memory_barriers = command
                    .memory_barriers
                    .into_iter()
                    .map(|barrier| {
                        vk::MemoryBarrier2::default()
                            .src_stage_mask(barrier.src_stage_mask.into())
                            .src_access_mask(barrier.src_access_mask.into())
                            .dst_stage_mask(barrier.dst_stage_mask.into())
                            .dst_access_mask(barrier.dst_access_mask.into())
                    })
                    .collect::<Vec<_>>();
                let buffer_barriers = command
                    .buffer_memory_barriers
                    .into_iter()
                    .map(|barrier| {
                        let buffer = objects.get_used(
                            device,
                            barrier.buffer.0,
                            handles!(Buffer { buffer }),
                            &mut used,
                        )?;
                        let (src_queue_family, dst_queue_family) = barrier
                            .queue_family_transfer
                            .map_or((vk::QUEUE_FAMILY_IGNORED, vk::QUEUE_FAMILY_IGNORED), |t| {
                                (t.src_queue_family_index, t.dst_queue_family_index)
                            });
                        Ok::<_, RequestError>(
                            vk::BufferMemoryBarrier2::default()
                                .src_stage_mask(barrier.src_stage_mask.into())
                                .src_access_mask(barrier.src_access_mask.into())
                                .dst_stage_mask(barrier.dst_stage_mask.into())
                                .dst_access_mask(barrier.dst_access_mask.into())
                                .src_queue_family_index(src_queue_family)
                                .dst_queue_family_index(dst_queue_family)
                                .buffer(buffer)
                                .offset(barrier.offset)
                                .size(barrier.size),
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let image_barriers = command
                    .image_memory_barriers
                    .into_iter()
                    .map(|barrier| {
                        let image = objects.get_used(
                            device,
                            barrier.image.0,
                            handles!(Image { image }),
                            &mut used,
                        )?;
                        let (src_queue_family, dst_queue_family) = barrier
                            .queue_family_transfer
                            .map_or((vk::QUEUE_FAMILY_IGNORED, vk::QUEUE_FAMILY_IGNORED), |t| {
                                (t.src_queue_family_index, t.dst_queue_family_index)
                            });
                        Ok::<_, RequestError>(
                            vk::ImageMemoryBarrier2::default()
                                .src_stage_mask(barrier.src_stage_mask.into())
                                .src_access_mask(barrier.src_access_mask.into())
                                .dst_stage_mask(barrier.dst_stage_mask.into())
                                .dst_access_mask(barrier.dst_access_mask.into())
                                .old_layout(barrier.old_layout.into())
                                .new_layout(barrier.new_layout.into())
                                .src_queue_family_index(src_queue_family)
                                .dst_queue_family_index(dst_queue_family)
                                .image(image)
                                .subresource_range(barrier.subresource_range.into()),
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_pipeline_barrier2(
                        command_buffer,
                        &vk::DependencyInfo::default()
                            .memory_barriers(&memory_barriers)
                            .buffer_memory_barriers(&buffer_barriers)
                            .image_memory_barriers(&image_barriers),
                    );
                }
            }
            vulkan::Command::BeginQueryCommand(command) => {
                let pool = objects.get_used(
                    device,
                    command.query_pool.0,
                    handles!(QueryPool { pool }),
                    &mut used,
                )?;
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_begin_query(
                        command_buffer,
                        pool,
                        command.query,
                        if command.precise {
                            vk::QueryControlFlags::PRECISE
                        } else {
                            vk::QueryControlFlags::empty()
                        },
                    );
                }
            }
            vulkan::Command::EndQueryCommand(command) => {
                let pool = objects.get_used(
                    device,
                    command.query_pool.0,
                    handles!(QueryPool { pool }),
                    &mut used,
                )?;
                // SAFETY: see the documentation of the parent module.
                unsafe { raw.cmd_end_query(command_buffer, pool, command.query) };
            }
            vulkan::Command::ResetQueryPoolCommand(command) => {
                let pool = objects.get_used(
                    device,
                    command.query_pool.0,
                    handles!(QueryPool { pool }),
                    &mut used,
                )?;
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_reset_query_pool(
                        command_buffer,
                        pool,
                        command.first_query,
                        command.query_count,
                    );
                }
            }
            vulkan::Command::WriteTimestampCommand(command) => {
                let pool = objects.get_used(
                    device,
                    command.query_pool.0,
                    handles!(QueryPool { pool }),
                    &mut used,
                )?;
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_write_timestamp2(
                        command_buffer,
                        command.stage.into(),
                        pool,
                        command.query,
                    );
                }
            }
            vulkan::Command::CopyQueryPoolResultsCommand(command) => {
                let pool = objects.get_used(
                    device,
                    command.query_pool.0,
                    handles!(QueryPool { pool }),
                    &mut used,
                )?;
                let dst = objects.get_used(
                    device,
                    command.dst_buffer.0,
                    handles!(Buffer { buffer }),
                    &mut used,
                )?;
                // SAFETY: see the documentation of the parent module.
                unsafe {
                    raw.cmd_copy_query_pool_results(
                        command_buffer,
                        pool,
                        command.first_query,
                        command.query_count,
                        dst,
                        command.dst_offset,
                        command.stride,
                        command.flags.into(),
                    );
                }
            }
        }
    }

    Ok(used)
}

/// Builds the description of an attachment, and adds its images to `used`. The parameters after
/// `used` are the fields of the attachment.
#[allow(clippy::too_many_arguments)]
fn rendering_attachment(
    objects: &Objects,
    device: &Arc<Device>,
    used: &mut Vec<Arc<Object>>,
    image_view: vulkan::ImageView,
    image_layout: vulkan::ImageLayout,
    resolve: Option<vulkan::AttachmentResolve>,
    load_op: vulkan::AttachmentLoadOp,
    store_op: vulkan::AttachmentStoreOp,
    clear_value: vk::ClearValue,
) -> Result<vk::RenderingAttachmentInfo<'static>, RequestError> {
    let mut info = vk::RenderingAttachmentInfo::default()
        .image_view(objects.get_used(device, image_view.0, handles!(ImageView { view }), used)?)
        .image_layout(image_layout.into())
        .load_op(load_op.into())
        .store_op(store_op.into())
        .clear_value(clear_value);
    if let Some(resolve) = resolve {
        if !resolve.resolve_mode.0.is_power_of_two() {
            return Err(vk::Result::ERROR_VALIDATION_FAILED_EXT.into());
        }
        info = info
            .resolve_mode(resolve.resolve_mode.into())
            .resolve_image_view(objects.get_used(
                device,
                resolve.image_view.0,
                handles!(ImageView { view }),
                used,
            )?)
            .resolve_image_layout(resolve.image_layout.into());
    }
    Ok(info)
}
