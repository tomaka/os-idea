// Copyright 2027  Pierre Krieger

//! Command pools and command buffers.
//!
//! The commands are encoded as soon as they are recorded, and the command buffer is sent to the
//! interface by `vkEndCommandBuffer`.

use crate::{
    bindings::vulkan,
    device::Device,
    handles,
    pipelines::{self, DescriptorSet, slice},
    resources::{Object, Resource, interface_layout, subresource_range},
    sync::Event,
    transport,
    util::{u64_from_enum, usize_from_u32},
};
use alloc::vec::Vec;
use ash::vk;
use core::ffi::c_void;
use std::sync::Mutex;

/// Object designated by a `VkCommandPool`.
pub struct CommandPool {
    /// Identifier of the device in the interface.
    device: u64,
    family_index: u32,
    /// Command buffers allocated from the pool and not freed yet.
    buffers: Mutex<Vec<vk::CommandBuffer>>,
}

/// Object designated by a `VkCommandBuffer`.
pub struct CommandBuffer {
    /// Identifier of the device in the interface.
    device: u64,
    family_index: u32,
    state: Mutex<Recording>,
}

/// State of a [`CommandBuffer`].
#[derive(Default)]
struct Recording {
    /// Concatenation of the encodings of the commands recorded so far.
    commands: Vec<u8>,
    /// Number of commands in [`Recording::commands`].
    num_commands: u64,
    one_time_submit: bool,
    simultaneous_use: bool,
    /// Identifier of the command buffer in the interface, if `vkEndCommandBuffer` has been
    /// called since the last reset.
    id: Option<u64>,
}

impl Recording {
    /// Clears the commands, and destroys the command buffer of the interface.
    fn reset(&mut self) {
        if let Some(id) = self.id.take() {
            transport::destroy(id);
        }
        self.commands.clear();
        self.num_commands = 0;
    }
}

/// Returns the identifier in the interface of a command buffer that has been ended.
///
/// # Safety
///
/// The handle must be valid.
pub unsafe fn command_buffer_id(command_buffer: vk::CommandBuffer) -> u64 {
    // SAFETY: guaranteed by the caller.
    let command_buffer = unsafe { handles::get::<CommandBuffer, _>(command_buffer) };
    let state = command_buffer
        .state
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let Some(id) = state.id else {
        panic!("submitting a command buffer that isn't in the executable state")
    };
    id
}

/// Adds a command to a command buffer.
///
/// # Safety
///
/// The handle must be valid.
unsafe fn record(command_buffer: vk::CommandBuffer, command: vulkan::Command<'_>) {
    // SAFETY: guaranteed by the caller.
    let command_buffer = unsafe { handles::get::<CommandBuffer, _>(command_buffer) };
    let mut state = command_buffer
        .state
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let state = &mut *state;
    command.encode_into(|bytes| state.commands.extend_from_slice(bytes));
    state.num_commands += 1;
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateCommandPool(
    device: vk::Device,
    info: *const vk::CommandPoolCreateInfo,
    _: *const vk::AllocationCallbacks,
    pool: *mut vk::CommandPool,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (device, info) = unsafe { (handles::get::<Device, _>(device), &*info) };
    // SAFETY: guaranteed by the caller.
    unsafe {
        *pool = handles::into_handle(CommandPool {
            device: device.id,
            family_index: info.queue_family_index,
            buffers: Mutex::new(Vec::new()),
        });
    }
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroyCommandPool(
    _: vk::Device,
    pool: vk::CommandPool,
    _: *const vk::AllocationCallbacks,
) {
    // SAFETY: guaranteed by the caller.
    let Some(pool) = (unsafe { handles::take::<CommandPool, _>(pool) }) else {
        return;
    };
    for buffer in pool
        .buffers
        .into_inner()
        .unwrap_or_else(|err| err.into_inner())
    {
        // SAFETY: the command buffers belong to the pool.
        if let Some(buffer) = unsafe { handles::take::<CommandBuffer, _>(buffer) } {
            buffer
                .state
                .into_inner()
                .unwrap_or_else(|err| err.into_inner())
                .reset();
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkResetCommandPool(
    _: vk::Device,
    pool: vk::CommandPool,
    _: vk::CommandPoolResetFlags,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let pool = unsafe { handles::get::<CommandPool, _>(pool) };
    for buffer in pool
        .buffers
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .iter()
    {
        // SAFETY: the command buffers belong to the pool.
        let buffer = unsafe { handles::get::<CommandBuffer, _>(*buffer) };
        buffer
            .state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .reset();
    }
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkTrimCommandPool(
    _: vk::Device,
    _: vk::CommandPool,
    _: vk::CommandPoolTrimFlags,
) {
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkAllocateCommandBuffers(
    _: vk::Device,
    info: *const vk::CommandBufferAllocateInfo,
    buffers: *mut vk::CommandBuffer,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let info = unsafe { &*info };
    // SAFETY: guaranteed by the caller.
    let pool = unsafe { handles::get::<CommandPool, _>(info.command_pool) };
    let mut pool_buffers = pool.buffers.lock().unwrap_or_else(|err| err.into_inner());
    // Secondary command buffers are recorded the same way as primary ones, and their commands are
    // copied by `vkCmdExecuteCommands`.
    for index in 0..usize_from_u32(info.command_buffer_count) {
        let handle = handles::into_handle(CommandBuffer {
            device: pool.device,
            family_index: pool.family_index,
            state: Mutex::new(Recording::default()),
        });
        pool_buffers.push(handle);
        // SAFETY: guaranteed by the caller.
        unsafe { *buffers.add(index) = handle };
    }
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkFreeCommandBuffers(
    _: vk::Device,
    pool: vk::CommandPool,
    count: u32,
    buffers: *const vk::CommandBuffer,
) {
    // SAFETY: guaranteed by the caller.
    let pool = unsafe { handles::get::<CommandPool, _>(pool) };
    let mut pool_buffers = pool.buffers.lock().unwrap_or_else(|err| err.into_inner());
    // SAFETY: guaranteed by the caller.
    for buffer in unsafe { slice(buffers, count) } {
        pool_buffers.retain(|other| other != buffer);
        // SAFETY: guaranteed by the caller.
        if let Some(buffer) = unsafe { handles::take::<CommandBuffer, _>(*buffer) } {
            buffer
                .state
                .into_inner()
                .unwrap_or_else(|err| err.into_inner())
                .reset();
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkBeginCommandBuffer(
    command_buffer: vk::CommandBuffer,
    info: *const vk::CommandBufferBeginInfo,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (command_buffer, info) =
        unsafe { (handles::get::<CommandBuffer, _>(command_buffer), &*info) };
    let mut state = command_buffer
        .state
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    // Beginning a command buffer implicitly resets it.
    state.reset();
    state.one_time_submit = info
        .flags
        .contains(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT);
    state.simultaneous_use = info
        .flags
        .contains(vk::CommandBufferUsageFlags::SIMULTANEOUS_USE);
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkEndCommandBuffer(command_buffer: vk::CommandBuffer) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let command_buffer = unsafe { handles::get::<CommandBuffer, _>(command_buffer) };
    let mut state = command_buffer
        .state
        .lock()
        .unwrap_or_else(|err| err.into_inner());

    // The request is encoded with an empty list of commands, which is its last field and thus
    // the last byte of the encoding. This byte is then replaced with the encoded commands.
    let mut encoded = Vec::with_capacity(state.commands.len() + 64);
    vulkan::CreateCommandBufferRequest {
        tag: (),
        device: vulkan::Device(command_buffer.device),
        queue_family_index: command_buffer.family_index,
        one_time_submit: state.one_time_submit,
        simultaneous_use: state.simultaneous_use,
        commands: Vec::new(),
    }
    .encode_into(|bytes| encoded.extend_from_slice(bytes));
    // An empty CBOR array is encoded as the byte 0x80.
    let Some(0x80) = encoded.pop() else {
        unreachable!()
    };
    // Header of a CBOR array, whose major type is 4.
    let count = state.num_commands;
    if let Ok(count) = u8::try_from(count)
        && count < 24
    {
        encoded.push(0x80 | count);
    } else if let Ok(count) = u8::try_from(count) {
        encoded.extend_from_slice(&[0x98, count]);
    } else if let Ok(count) = u16::try_from(count) {
        encoded.push(0x99);
        encoded.extend_from_slice(&count.to_be_bytes());
    } else if let Ok(count) = u32::try_from(count) {
        encoded.push(0x9a);
        encoded.extend_from_slice(&count.to_be_bytes());
    } else {
        encoded.push(0x9b);
        encoded.extend_from_slice(&count.to_be_bytes());
    }
    encoded.extend_from_slice(&state.commands);

    let response = match transport::send_request(&encoded) {
        Ok(response) => response,
        Err(err) => return err,
    };
    match vulkan::CreateCommandBufferResponse::decode(&response) {
        Ok(vulkan::CreateCommandBufferResponse::CommandBufferCreated(created)) => {
            state.id = Some(created.command_buffer.0);
            // The commands are no longer needed, except for secondary command buffers.
            // TODO: free the memory of the commands of primary command buffers
            vk::Result::SUCCESS
        }
        Ok(vulkan::CreateCommandBufferResponse::Error(error)) => {
            crate::util::vk_result(error.result)
        }
        Err(_) => vk::Result::ERROR_DEVICE_LOST,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkResetCommandBuffer(
    command_buffer: vk::CommandBuffer,
    _: vk::CommandBufferResetFlags,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let command_buffer = unsafe { handles::get::<CommandBuffer, _>(command_buffer) };
    command_buffer
        .state
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .reset();
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdExecuteCommands(
    command_buffer: vk::CommandBuffer,
    count: u32,
    secondaries: *const vk::CommandBuffer,
) {
    // SAFETY: guaranteed by the caller.
    let primary = unsafe { handles::get::<CommandBuffer, _>(command_buffer) };
    let mut state = primary.state.lock().unwrap_or_else(|err| err.into_inner());
    // SAFETY: guaranteed by the caller.
    for secondary in unsafe { slice(secondaries, count) } {
        // SAFETY: guaranteed by the caller.
        let secondary = unsafe { handles::get::<CommandBuffer, _>(*secondary) };
        let secondary = secondary
            .state
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        state.commands.extend_from_slice(&secondary.commands);
        state.num_commands += secondary.num_commands;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdBindPipeline(
    command_buffer: vk::CommandBuffer,
    _: vk::PipelineBindPoint,
    pipeline: vk::Pipeline,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::BindPipelineCommand(vulkan::BindPipelineCommand {
                tag: (),
                pipeline: vulkan::Pipeline(handles::get::<Object, _>(pipeline).id),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdBindDescriptorSets(
    command_buffer: vk::CommandBuffer,
    bind_point: vk::PipelineBindPoint,
    layout: vk::PipelineLayout,
    first_set: u32,
    set_count: u32,
    sets: *const vk::DescriptorSet,
    dynamic_offset_count: u32,
    dynamic_offsets: *const u32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::BindDescriptorSetsCommand(vulkan::BindDescriptorSetsCommand {
                tag: (),
                pipeline_bind_point: vulkan::PipelineBindPoint(u64_from_enum(bind_point.as_raw())),
                layout: vulkan::PipelineLayout(handles::get::<Object, _>(layout).id),
                first_set,
                descriptor_sets: slice(sets, set_count)
                    .iter()
                    .map(|set| vulkan::DescriptorSet(handles::get::<DescriptorSet, _>(*set).id))
                    .collect::<Vec<_>>(),
                dynamic_offsets: Vec::from(slice(dynamic_offsets, dynamic_offset_count)),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdBindVertexBuffers(
    command_buffer: vk::CommandBuffer,
    first_binding: u32,
    count: u32,
    buffers: *const vk::Buffer,
    offsets: *const vk::DeviceSize,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::BindVertexBuffersCommand(vulkan::BindVertexBuffersCommand {
                tag: (),
                first_binding,
                buffers: slice(buffers, count)
                    .iter()
                    .zip(slice(offsets, count))
                    .map(|(buffer, offset)| vulkan::VertexBuffer {
                        buffer: vulkan::Buffer(handles::get::<Resource, _>(*buffer).id),
                        offset: *offset,
                    })
                    .collect::<Vec<_>>(),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdBindIndexBuffer(
    command_buffer: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
    index_type: vk::IndexType,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::BindIndexBufferCommand(vulkan::BindIndexBufferCommand {
                tag: (),
                buffer: vulkan::Buffer(handles::get::<Resource, _>(buffer).id),
                offset,
                index_type: vulkan::IndexType(u64_from_enum(index_type.as_raw())),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdPushConstants(
    command_buffer: vk::CommandBuffer,
    layout: vk::PipelineLayout,
    stages: vk::ShaderStageFlags,
    offset: u32,
    size: u32,
    values: *const c_void,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::PushConstantsCommand(vulkan::PushConstantsCommand {
                tag: (),
                layout: vulkan::PipelineLayout(handles::get::<Object, _>(layout).id),
                stage_flags: vulkan::ShaderStageFlags(u64::from(stages.as_raw())),
                offset,
                values: slice(values.cast::<u8>(), size),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdSetViewport(
    command_buffer: vk::CommandBuffer,
    first_viewport: u32,
    count: u32,
    viewports: *const vk::Viewport,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::SetViewportCommand(vulkan::SetViewportCommand {
                tag: (),
                first_viewport,
                viewports: slice(viewports, count)
                    .iter()
                    .map(pipelines::viewport)
                    .collect::<Vec<_>>(),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdSetScissor(
    command_buffer: vk::CommandBuffer,
    first_scissor: u32,
    count: u32,
    scissors: *const vk::Rect2D,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::SetScissorCommand(vulkan::SetScissorCommand {
                tag: (),
                first_scissor,
                scissors: slice(scissors, count)
                    .iter()
                    .map(pipelines::rect2d)
                    .collect::<Vec<_>>(),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdSetLineWidth(
    command_buffer: vk::CommandBuffer,
    line_width: f32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::SetLineWidthCommand(vulkan::SetLineWidthCommand {
                tag: (),
                line_width,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdSetDepthBias(
    command_buffer: vk::CommandBuffer,
    constant_factor: f32,
    clamp: f32,
    slope_factor: f32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::SetDepthBiasCommand(vulkan::SetDepthBiasCommand {
                tag: (),
                depth_bias: vulkan::DepthBias {
                    constant_factor,
                    clamp,
                    slope_factor,
                },
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdSetBlendConstants(
    command_buffer: vk::CommandBuffer,
    constants: *const [f32; 4],
) {
    // SAFETY: guaranteed by the caller.
    let [r, g, b, a] = unsafe { *constants };
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::SetBlendConstantsCommand(vulkan::SetBlendConstantsCommand {
                tag: (),
                blend_constants: vulkan::BlendConstants { r, g, b, a },
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdSetDepthBounds(
    command_buffer: vk::CommandBuffer,
    min: f32,
    max: f32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::SetDepthBoundsCommand(vulkan::SetDepthBoundsCommand {
                tag: (),
                depth_bounds: vulkan::DepthBounds { min, max },
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdSetStencilCompareMask(
    command_buffer: vk::CommandBuffer,
    face_mask: vk::StencilFaceFlags,
    compare_mask: u32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::SetStencilCompareMaskCommand(vulkan::SetStencilCompareMaskCommand {
                tag: (),
                face_mask: vulkan::StencilFaceFlags(u64::from(face_mask.as_raw())),
                compare_mask,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdSetStencilWriteMask(
    command_buffer: vk::CommandBuffer,
    face_mask: vk::StencilFaceFlags,
    write_mask: u32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::SetStencilWriteMaskCommand(vulkan::SetStencilWriteMaskCommand {
                tag: (),
                face_mask: vulkan::StencilFaceFlags(u64::from(face_mask.as_raw())),
                write_mask,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdSetStencilReference(
    command_buffer: vk::CommandBuffer,
    face_mask: vk::StencilFaceFlags,
    reference: u32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::SetStencilReferenceCommand(vulkan::SetStencilReferenceCommand {
                tag: (),
                face_mask: vulkan::StencilFaceFlags(u64::from(face_mask.as_raw())),
                reference,
            }),
        );
    }
}

/// Returns the identifier in the interface of an image view, or `None` if the handle is null.
///
/// # Safety
///
/// The handle must be valid or null.
unsafe fn image_view_id(view: vk::ImageView) -> Option<vulkan::ImageView> {
    // SAFETY: guaranteed by the caller.
    unsafe { handles::get_or_null::<Object, _>(view) }.map(|view| vulkan::ImageView(view.id))
}

/// Converts the load operation of an attachment to the interface.
fn load_op(op: vk::AttachmentLoadOp) -> vulkan::AttachmentLoadOp {
    // `VK_ATTACHMENT_LOAD_OP_NONE_KHR` isn't supported, but can be replaced with `LOAD`.
    vulkan::AttachmentLoadOp(
        u64::try_from(op.as_raw())
            .ok()
            .filter(|op| *op <= 2)
            .unwrap_or(0),
    )
}

/// Converts the store operation of an attachment to the interface.
fn store_op(op: vk::AttachmentStoreOp) -> vulkan::AttachmentStoreOp {
    // `VK_ATTACHMENT_STORE_OP_NONE` isn't supported, but can be replaced with `STORE`.
    vulkan::AttachmentStoreOp(
        u64::try_from(op.as_raw())
            .ok()
            .filter(|op| *op <= 1)
            .unwrap_or(0),
    )
}

/// Converts the resolve operation of an attachment to the interface.
///
/// # Safety
///
/// The image view must be valid if the mode isn't `VK_RESOLVE_MODE_NONE`.
unsafe fn resolve(attachment: &vk::RenderingAttachmentInfo) -> Option<vulkan::AttachmentResolve> {
    if attachment.resolve_mode == vk::ResolveModeFlags::NONE {
        return None;
    }
    Some(vulkan::AttachmentResolve {
        resolve_mode: vulkan::ResolveMode(u64::from(attachment.resolve_mode.as_raw())),
        // SAFETY: guaranteed by the caller.
        image_view: unsafe { image_view_id(attachment.resolve_image_view) }?,
        image_layout: interface_layout(attachment.resolve_image_layout),
    })
}

/// Converts the depth or stencil attachment of a `VkRenderingInfo` to the interface.
///
/// # Safety
///
/// The pointer must be null or valid.
unsafe fn depth_stencil_attachment(
    attachment: *const vk::RenderingAttachmentInfo,
) -> Option<vulkan::DepthStencilAttachment> {
    // SAFETY: guaranteed by the caller.
    let attachment = unsafe { attachment.as_ref() }?;
    // SAFETY: guaranteed by the caller.
    let depth_stencil = unsafe { attachment.clear_value.depth_stencil };
    Some(vulkan::DepthStencilAttachment {
        // SAFETY: guaranteed by the caller.
        image_view: unsafe { image_view_id(attachment.image_view) }?,
        image_layout: interface_layout(attachment.image_layout),
        // SAFETY: guaranteed by the caller.
        resolve: unsafe { resolve(attachment) },
        load_op: load_op(attachment.load_op),
        store_op: store_op(attachment.store_op),
        clear_value: vulkan::ClearDepthStencilValue {
            depth: depth_stencil.depth,
            stencil: depth_stencil.stencil,
        },
    })
}

/// Converts a `VkClearColorValue` to the interface.
fn clear_color(value: &vk::ClearColorValue) -> vulkan::ClearColorValue {
    let mut bytes = [0; 16];
    // SAFETY: all the variants of the union are 16 bytes that are valid for any bit pattern.
    let words = unsafe { value.uint32 };
    for (out, word) in bytes.chunks_exact_mut(4).zip(words) {
        out.copy_from_slice(&word.to_le_bytes());
    }
    vulkan::ClearColorValue(bytes)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdBeginRendering(
    command_buffer: vk::CommandBuffer,
    info: *const vk::RenderingInfo,
) {
    // SAFETY: guaranteed by the caller.
    let info = unsafe { &*info };
    // TODO: `VK_RENDERING_SUSPENDING_BIT` and `VK_RENDERING_RESUMING_BIT` are ignored, which is
    // only correct if the render passes that are merged don't clear their attachments
    // SAFETY: guaranteed by the caller.
    let color_attachments = unsafe { slice(info.p_color_attachments, info.color_attachment_count) }
        .iter()
        .map(|attachment| {
            Some(vulkan::ColorAttachment {
                // SAFETY: guaranteed by the caller.
                image_view: unsafe { image_view_id(attachment.image_view) }?,
                image_layout: interface_layout(attachment.image_layout),
                // SAFETY: guaranteed by the caller.
                resolve: unsafe { resolve(attachment) },
                load_op: load_op(attachment.load_op),
                store_op: store_op(attachment.store_op),
                // SAFETY: guaranteed by the caller.
                clear_value: clear_color(unsafe { &attachment.clear_value.color }),
            })
        })
        .collect::<Vec<_>>();
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::BeginRenderingCommand(vulkan::BeginRenderingCommand {
                tag: (),
                render_area: pipelines::rect2d(&info.render_area),
                layer_count: info.layer_count,
                view_mask: info.view_mask,
                color_attachments,
                depth_attachment: depth_stencil_attachment(info.p_depth_attachment),
                stencil_attachment: depth_stencil_attachment(info.p_stencil_attachment),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdEndRendering(command_buffer: vk::CommandBuffer) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::EndRenderingCommand(vulkan::EndRenderingCommand { tag: () }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdBeginRenderPass(
    _: vk::CommandBuffer,
    _: *const vk::RenderPassBeginInfo,
    _: vk::SubpassContents,
) {
    // Render passes can't be created.
    panic!("render passes aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdNextSubpass(_: vk::CommandBuffer, _: vk::SubpassContents) {
    // Render passes can't be created.
    panic!("render passes aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdEndRenderPass(_: vk::CommandBuffer) {
    // Render passes can't be created.
    panic!("render passes aren't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdDraw(
    command_buffer: vk::CommandBuffer,
    vertex_count: u32,
    instance_count: u32,
    first_vertex: u32,
    first_instance: u32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::DrawCommand(vulkan::DrawCommand {
                tag: (),
                vertex_count,
                instance_count,
                first_vertex,
                first_instance,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdDrawIndexed(
    command_buffer: vk::CommandBuffer,
    index_count: u32,
    instance_count: u32,
    first_index: u32,
    vertex_offset: i32,
    first_instance: u32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::DrawIndexedCommand(vulkan::DrawIndexedCommand {
                tag: (),
                index_count,
                instance_count,
                first_index,
                vertex_offset: i64::from(vertex_offset),
                first_instance,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdDrawIndirect(
    command_buffer: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
    draw_count: u32,
    stride: u32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::DrawIndirectCommand(vulkan::DrawIndirectCommand {
                tag: (),
                buffer: vulkan::Buffer(handles::get::<Resource, _>(buffer).id),
                offset,
                draw_count,
                stride,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdDrawIndexedIndirect(
    command_buffer: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
    draw_count: u32,
    stride: u32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::DrawIndexedIndirectCommand(vulkan::DrawIndexedIndirectCommand {
                tag: (),
                buffer: vulkan::Buffer(handles::get::<Resource, _>(buffer).id),
                offset,
                draw_count,
                stride,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdClearAttachments(
    command_buffer: vk::CommandBuffer,
    attachment_count: u32,
    attachments: *const vk::ClearAttachment,
    rect_count: u32,
    rects: *const vk::ClearRect,
) {
    // SAFETY: guaranteed by the caller.
    let attachments = unsafe { slice(attachments, attachment_count) }
        .iter()
        .map(|attachment| {
            if attachment.aspect_mask.contains(vk::ImageAspectFlags::COLOR) {
                vulkan::ClearAttachmentsCommandAttachmentsItem::ClearColorAttachment(
                    vulkan::ClearColorAttachment {
                        tag: (),
                        color_attachment: attachment.color_attachment,
                        // SAFETY: the value is the color, as the attachment is a color one.
                        clear_value: clear_color(unsafe { &attachment.clear_value.color }),
                    },
                )
            } else {
                // SAFETY: the value is a depth and stencil, as the attachment isn't a color one.
                let value = unsafe { attachment.clear_value.depth_stencil };
                vulkan::ClearAttachmentsCommandAttachmentsItem::ClearDepthStencilAttachment(
                    vulkan::ClearDepthStencilAttachment {
                        tag: (),
                        aspect_mask: vulkan::ImageAspectFlags(u64::from(
                            attachment.aspect_mask.as_raw(),
                        )),
                        clear_value: vulkan::ClearDepthStencilValue {
                            depth: value.depth,
                            stencil: value.stencil,
                        },
                    },
                )
            }
        })
        .collect::<Vec<_>>();
    // SAFETY: guaranteed by the caller.
    let rects = unsafe { slice(rects, rect_count) }
        .iter()
        .map(|rect| vulkan::ClearRect {
            rect: pipelines::rect2d(&rect.rect),
            base_array_layer: rect.base_array_layer,
            layer_count: rect.layer_count,
        })
        .collect::<Vec<_>>();
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::ClearAttachmentsCommand(vulkan::ClearAttachmentsCommand {
                tag: (),
                attachments,
                rects,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdDispatch(
    command_buffer: vk::CommandBuffer,
    group_count_x: u32,
    group_count_y: u32,
    group_count_z: u32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::DispatchCommand(vulkan::DispatchCommand {
                tag: (),
                group_count_x,
                group_count_y,
                group_count_z,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdDispatchBase(
    command_buffer: vk::CommandBuffer,
    base_x: u32,
    base_y: u32,
    base_z: u32,
    group_count_x: u32,
    group_count_y: u32,
    group_count_z: u32,
) {
    // TODO: the interface doesn't support a base; this requires a pipeline created with
    // `VK_PIPELINE_CREATE_DISPATCH_BASE_BIT`, which is ignored
    assert_eq!(
        (base_x, base_y, base_z),
        (0, 0, 0),
        "vkCmdDispatchBase isn't supported"
    );
    // SAFETY: guaranteed by the caller.
    unsafe { vkCmdDispatch(command_buffer, group_count_x, group_count_y, group_count_z) };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdDispatchIndirect(
    command_buffer: vk::CommandBuffer,
    buffer: vk::Buffer,
    offset: vk::DeviceSize,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::DispatchIndirectCommand(vulkan::DispatchIndirectCommand {
                tag: (),
                buffer: vulkan::Buffer(handles::get::<Resource, _>(buffer).id),
                offset,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdSetDeviceMask(_: vk::CommandBuffer, device_mask: u32) {
    // Device groups always contain a single physical device.
    assert_eq!(device_mask, 1);
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdCopyBuffer(
    command_buffer: vk::CommandBuffer,
    src: vk::Buffer,
    dst: vk::Buffer,
    count: u32,
    regions: *const vk::BufferCopy,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::CopyBufferCommand(vulkan::CopyBufferCommand {
                tag: (),
                src_buffer: vulkan::Buffer(handles::get::<Resource, _>(src).id),
                dst_buffer: vulkan::Buffer(handles::get::<Resource, _>(dst).id),
                regions: slice(regions, count)
                    .iter()
                    .map(|region| vulkan::BufferCopy {
                        src_offset: region.src_offset,
                        dst_offset: region.dst_offset,
                        size: region.size,
                    })
                    .collect::<Vec<_>>(),
            }),
        );
    }
}

/// Converts a `VkImageSubresourceLayers` to the interface.
fn subresource_layers(layers: &vk::ImageSubresourceLayers) -> vulkan::ImageSubresourceLayers {
    vulkan::ImageSubresourceLayers {
        aspect_mask: vulkan::ImageAspectFlags(u64::from(layers.aspect_mask.as_raw())),
        mip_level: layers.mip_level,
        base_array_layer: layers.base_array_layer,
        layer_count: layers.layer_count,
    }
}

/// Converts a `VkOffset3D` to the interface.
fn offset3d(offset: &vk::Offset3D) -> vulkan::Offset3d {
    vulkan::Offset3d {
        x: i64::from(offset.x),
        y: i64::from(offset.y),
        z: i64::from(offset.z),
    }
}

/// Converts a `VkExtent3D` to the interface.
fn extent3d(extent: &vk::Extent3D) -> vulkan::Extent3d {
    vulkan::Extent3d {
        width: extent.width,
        height: extent.height,
        depth: extent.depth,
    }
}

/// Converts a `VkImageCopy` or a `VkImageResolve`, which have the same fields, to the interface.
fn image_copy(
    src_subresource: &vk::ImageSubresourceLayers,
    src_offset: &vk::Offset3D,
    dst_subresource: &vk::ImageSubresourceLayers,
    dst_offset: &vk::Offset3D,
    extent: &vk::Extent3D,
) -> vulkan::ImageCopy {
    vulkan::ImageCopy {
        src_subresource: subresource_layers(src_subresource),
        src_offset: offset3d(src_offset),
        dst_subresource: subresource_layers(dst_subresource),
        dst_offset: offset3d(dst_offset),
        extent: extent3d(extent),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdCopyImage(
    command_buffer: vk::CommandBuffer,
    src: vk::Image,
    src_layout: vk::ImageLayout,
    dst: vk::Image,
    dst_layout: vk::ImageLayout,
    count: u32,
    regions: *const vk::ImageCopy,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::CopyImageCommand(vulkan::CopyImageCommand {
                tag: (),
                src_image: vulkan::Image(handles::get::<Resource, _>(src).id),
                src_image_layout: interface_layout(src_layout),
                dst_image: vulkan::Image(handles::get::<Resource, _>(dst).id),
                dst_image_layout: interface_layout(dst_layout),
                regions: slice(regions, count)
                    .iter()
                    .map(|region| {
                        image_copy(
                            &region.src_subresource,
                            &region.src_offset,
                            &region.dst_subresource,
                            &region.dst_offset,
                            &region.extent,
                        )
                    })
                    .collect::<Vec<_>>(),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdResolveImage(
    command_buffer: vk::CommandBuffer,
    src: vk::Image,
    src_layout: vk::ImageLayout,
    dst: vk::Image,
    dst_layout: vk::ImageLayout,
    count: u32,
    regions: *const vk::ImageResolve,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::ResolveImageCommand(vulkan::ResolveImageCommand {
                tag: (),
                src_image: vulkan::Image(handles::get::<Resource, _>(src).id),
                src_image_layout: interface_layout(src_layout),
                dst_image: vulkan::Image(handles::get::<Resource, _>(dst).id),
                dst_image_layout: interface_layout(dst_layout),
                regions: slice(regions, count)
                    .iter()
                    .map(|region| {
                        image_copy(
                            &region.src_subresource,
                            &region.src_offset,
                            &region.dst_subresource,
                            &region.dst_offset,
                            &region.extent,
                        )
                    })
                    .collect::<Vec<_>>(),
            }),
        );
    }
}

/// Converts a `VkBufferImageCopy` to the interface.
fn buffer_image_copy(region: &vk::BufferImageCopy) -> vulkan::BufferImageCopy {
    vulkan::BufferImageCopy {
        buffer_offset: region.buffer_offset,
        buffer_row_length: region.buffer_row_length,
        buffer_image_height: region.buffer_image_height,
        image_subresource: subresource_layers(&region.image_subresource),
        image_offset: offset3d(&region.image_offset),
        image_extent: extent3d(&region.image_extent),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdCopyBufferToImage(
    command_buffer: vk::CommandBuffer,
    src: vk::Buffer,
    dst: vk::Image,
    dst_layout: vk::ImageLayout,
    count: u32,
    regions: *const vk::BufferImageCopy,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::CopyBufferToImageCommand(vulkan::CopyBufferToImageCommand {
                tag: (),
                src_buffer: vulkan::Buffer(handles::get::<Resource, _>(src).id),
                dst_image: vulkan::Image(handles::get::<Resource, _>(dst).id),
                dst_image_layout: interface_layout(dst_layout),
                regions: slice(regions, count)
                    .iter()
                    .map(buffer_image_copy)
                    .collect::<Vec<_>>(),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdCopyImageToBuffer(
    command_buffer: vk::CommandBuffer,
    src: vk::Image,
    src_layout: vk::ImageLayout,
    dst: vk::Buffer,
    count: u32,
    regions: *const vk::BufferImageCopy,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::CopyImageToBufferCommand(vulkan::CopyImageToBufferCommand {
                tag: (),
                src_image: vulkan::Image(handles::get::<Resource, _>(src).id),
                src_image_layout: interface_layout(src_layout),
                dst_buffer: vulkan::Buffer(handles::get::<Resource, _>(dst).id),
                regions: slice(regions, count)
                    .iter()
                    .map(buffer_image_copy)
                    .collect::<Vec<_>>(),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdBlitImage(
    command_buffer: vk::CommandBuffer,
    src: vk::Image,
    src_layout: vk::ImageLayout,
    dst: vk::Image,
    dst_layout: vk::ImageLayout,
    count: u32,
    regions: *const vk::ImageBlit,
    filter: vk::Filter,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::BlitImageCommand(vulkan::BlitImageCommand {
                tag: (),
                src_image: vulkan::Image(handles::get::<Resource, _>(src).id),
                src_image_layout: interface_layout(src_layout),
                dst_image: vulkan::Image(handles::get::<Resource, _>(dst).id),
                dst_image_layout: interface_layout(dst_layout),
                regions: slice(regions, count)
                    .iter()
                    .map(|region| vulkan::ImageBlit {
                        src_subresource: subresource_layers(&region.src_subresource),
                        src_offset_start: offset3d(&region.src_offsets[0]),
                        src_offset_end: offset3d(&region.src_offsets[1]),
                        dst_subresource: subresource_layers(&region.dst_subresource),
                        dst_offset_start: offset3d(&region.dst_offsets[0]),
                        dst_offset_end: offset3d(&region.dst_offsets[1]),
                    })
                    .collect::<Vec<_>>(),
                filter: vulkan::Filter(u64_from_enum(filter.as_raw())),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdUpdateBuffer(
    command_buffer: vk::CommandBuffer,
    dst: vk::Buffer,
    offset: vk::DeviceSize,
    size: vk::DeviceSize,
    data: *const c_void,
) {
    // The specification limits the size to 65536 bytes.
    let Some(size) = crate::util::usize_from_u64(size) else {
        unreachable!()
    };
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::UpdateBufferCommand(vulkan::UpdateBufferCommand {
                tag: (),
                dst_buffer: vulkan::Buffer(handles::get::<Resource, _>(dst).id),
                dst_offset: offset,
                data: core::slice::from_raw_parts(data.cast::<u8>(), size),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdFillBuffer(
    command_buffer: vk::CommandBuffer,
    dst: vk::Buffer,
    offset: vk::DeviceSize,
    size: vk::DeviceSize,
    data: u32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::FillBufferCommand(vulkan::FillBufferCommand {
                tag: (),
                dst_buffer: vulkan::Buffer(handles::get::<Resource, _>(dst).id),
                dst_offset: offset,
                size,
                data,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdClearColorImage(
    command_buffer: vk::CommandBuffer,
    image: vk::Image,
    layout: vk::ImageLayout,
    color: *const vk::ClearColorValue,
    count: u32,
    ranges: *const vk::ImageSubresourceRange,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::ClearColorImageCommand(vulkan::ClearColorImageCommand {
                tag: (),
                image: vulkan::Image(handles::get::<Resource, _>(image).id),
                image_layout: interface_layout(layout),
                color: clear_color(&*color),
                ranges: slice(ranges, count)
                    .iter()
                    .map(subresource_range)
                    .collect::<Vec<_>>(),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdClearDepthStencilImage(
    command_buffer: vk::CommandBuffer,
    image: vk::Image,
    layout: vk::ImageLayout,
    value: *const vk::ClearDepthStencilValue,
    count: u32,
    ranges: *const vk::ImageSubresourceRange,
) {
    // SAFETY: guaranteed by the caller.
    let value = unsafe { *value };
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::ClearDepthStencilImageCommand(vulkan::ClearDepthStencilImageCommand {
                tag: (),
                image: vulkan::Image(handles::get::<Resource, _>(image).id),
                image_layout: interface_layout(layout),
                depth_stencil: vulkan::ClearDepthStencilValue {
                    depth: value.depth,
                    stencil: value.stencil,
                },
                ranges: slice(ranges, count)
                    .iter()
                    .map(subresource_range)
                    .collect::<Vec<_>>(),
            }),
        );
    }
}

/// Converts the source and destination queue families of a barrier to the interface.
fn queue_family_transfer(src: u32, dst: u32) -> Option<vulkan::QueueFamilyTransfer> {
    if src == dst || src == vk::QUEUE_FAMILY_IGNORED || dst == vk::QUEUE_FAMILY_IGNORED {
        None
    } else {
        Some(vulkan::QueueFamilyTransfer {
            src_queue_family_index: src,
            dst_queue_family_index: dst,
        })
    }
}

/// Converts access flags of Vulkan 1.0 to the ones of `VK_KHR_synchronization2`, whose values
/// are the same. The accesses of the extensions aren't supported.
fn access_flags(flags: vk::AccessFlags) -> vulkan::AccessFlags {
    vulkan::AccessFlags(u64::from(flags.as_raw() & 0x1ffff))
}

/// Records a pipeline barrier, converting the barriers of Vulkan 1.0 to the ones of
/// `VK_KHR_synchronization2`, whose values are the same for the stages and accesses of
/// Vulkan 1.0.
///
/// # Safety
///
/// The parameters must be valid, as for `vkCmdPipelineBarrier`.
#[allow(clippy::too_many_arguments)]
unsafe fn pipeline_barrier(
    command_buffer: vk::CommandBuffer,
    src_stages: vk::PipelineStageFlags,
    dst_stages: vk::PipelineStageFlags,
    memory_barriers: &[vk::MemoryBarrier],
    buffer_barriers: &[vk::BufferMemoryBarrier],
    image_barriers: &[vk::ImageMemoryBarrier],
) {
    // The stages of the extensions aren't supported.
    let src_stage_mask = vulkan::PipelineStageFlags(u64::from(src_stages.as_raw() & 0x1ffff));
    let dst_stage_mask = vulkan::PipelineStageFlags(u64::from(dst_stages.as_raw() & 0x1ffff));
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::PipelineBarrierCommand(vulkan::PipelineBarrierCommand {
                tag: (),
                memory_barriers: memory_barriers
                    .iter()
                    .map(|barrier| vulkan::MemoryBarrier {
                        src_stage_mask: src_stage_mask.clone(),
                        src_access_mask: access_flags(barrier.src_access_mask),
                        dst_stage_mask: dst_stage_mask.clone(),
                        dst_access_mask: access_flags(barrier.dst_access_mask),
                    })
                    .collect::<Vec<_>>(),
                buffer_memory_barriers: buffer_barriers
                    .iter()
                    .map(|barrier| vulkan::BufferMemoryBarrier {
                        src_stage_mask: src_stage_mask.clone(),
                        src_access_mask: access_flags(barrier.src_access_mask),
                        dst_stage_mask: dst_stage_mask.clone(),
                        dst_access_mask: access_flags(barrier.dst_access_mask),
                        queue_family_transfer: queue_family_transfer(
                            barrier.src_queue_family_index,
                            barrier.dst_queue_family_index,
                        ),
                        buffer: vulkan::Buffer(handles::get::<Resource, _>(barrier.buffer).id),
                        offset: barrier.offset,
                        size: barrier.size,
                    })
                    .collect::<Vec<_>>(),
                image_memory_barriers: image_barriers
                    .iter()
                    .map(|barrier| vulkan::ImageMemoryBarrier {
                        src_stage_mask: src_stage_mask.clone(),
                        src_access_mask: access_flags(barrier.src_access_mask),
                        dst_stage_mask: dst_stage_mask.clone(),
                        dst_access_mask: access_flags(barrier.dst_access_mask),
                        old_layout: interface_layout(barrier.old_layout),
                        new_layout: interface_layout(barrier.new_layout),
                        queue_family_transfer: queue_family_transfer(
                            barrier.src_queue_family_index,
                            barrier.dst_queue_family_index,
                        ),
                        image: vulkan::Image(handles::get::<Resource, _>(barrier.image).id),
                        subresource_range: subresource_range(&barrier.subresource_range),
                    })
                    .collect::<Vec<_>>(),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdPipelineBarrier(
    command_buffer: vk::CommandBuffer,
    src_stages: vk::PipelineStageFlags,
    dst_stages: vk::PipelineStageFlags,
    _: vk::DependencyFlags,
    memory_barrier_count: u32,
    memory_barriers: *const vk::MemoryBarrier,
    buffer_barrier_count: u32,
    buffer_barriers: *const vk::BufferMemoryBarrier,
    image_barrier_count: u32,
    image_barriers: *const vk::ImageMemoryBarrier,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        pipeline_barrier(
            command_buffer,
            src_stages,
            dst_stages,
            slice(memory_barriers, memory_barrier_count),
            slice(buffer_barriers, buffer_barrier_count),
            slice(image_barriers, image_barrier_count),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdSetEvent(
    _: vk::CommandBuffer,
    event: vk::Event,
    _: vk::PipelineStageFlags,
) {
    // TODO: events are only signaled from the point of view of the host, once the command buffer
    // is recorded, as the interface doesn't have events
    // SAFETY: guaranteed by the caller.
    unsafe { handles::get::<Event, _>(event) }.set(true);
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdResetEvent(
    _: vk::CommandBuffer,
    event: vk::Event,
    _: vk::PipelineStageFlags,
) {
    // TODO: see `vkCmdSetEvent`
    // SAFETY: guaranteed by the caller.
    unsafe { handles::get::<Event, _>(event) }.set(false);
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdWaitEvents(
    command_buffer: vk::CommandBuffer,
    _: u32,
    _: *const vk::Event,
    src_stages: vk::PipelineStageFlags,
    dst_stages: vk::PipelineStageFlags,
    memory_barrier_count: u32,
    memory_barriers: *const vk::MemoryBarrier,
    buffer_barrier_count: u32,
    buffer_barriers: *const vk::BufferMemoryBarrier,
    image_barrier_count: u32,
    image_barriers: *const vk::ImageMemoryBarrier,
) {
    // A pipeline barrier waits for more than the events, which is always correct.
    // SAFETY: guaranteed by the caller.
    unsafe {
        pipeline_barrier(
            command_buffer,
            src_stages,
            dst_stages,
            slice(memory_barriers, memory_barrier_count),
            slice(buffer_barriers, buffer_barrier_count),
            slice(image_barriers, image_barrier_count),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdBeginQuery(
    command_buffer: vk::CommandBuffer,
    pool: vk::QueryPool,
    query: u32,
    flags: vk::QueryControlFlags,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::BeginQueryCommand(vulkan::BeginQueryCommand {
                tag: (),
                query_pool: vulkan::QueryPool(handles::get::<Object, _>(pool).id),
                query,
                precise: flags.contains(vk::QueryControlFlags::PRECISE),
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdEndQuery(
    command_buffer: vk::CommandBuffer,
    pool: vk::QueryPool,
    query: u32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::EndQueryCommand(vulkan::EndQueryCommand {
                tag: (),
                query_pool: vulkan::QueryPool(handles::get::<Object, _>(pool).id),
                query,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdResetQueryPool(
    command_buffer: vk::CommandBuffer,
    pool: vk::QueryPool,
    first_query: u32,
    query_count: u32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::ResetQueryPoolCommand(vulkan::ResetQueryPoolCommand {
                tag: (),
                query_pool: vulkan::QueryPool(handles::get::<Object, _>(pool).id),
                first_query,
                query_count,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdWriteTimestamp(
    command_buffer: vk::CommandBuffer,
    stage: vk::PipelineStageFlags,
    pool: vk::QueryPool,
    query: u32,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::WriteTimestampCommand(vulkan::WriteTimestampCommand {
                tag: (),
                stage: vulkan::PipelineStageFlags(u64::from(stage.as_raw() & 0x1ffff)),
                query_pool: vulkan::QueryPool(handles::get::<Object, _>(pool).id),
                query,
            }),
        );
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCmdCopyQueryPoolResults(
    command_buffer: vk::CommandBuffer,
    pool: vk::QueryPool,
    first_query: u32,
    query_count: u32,
    dst: vk::Buffer,
    dst_offset: vk::DeviceSize,
    stride: vk::DeviceSize,
    flags: vk::QueryResultFlags,
) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        record(
            command_buffer,
            vulkan::Command::CopyQueryPoolResultsCommand(vulkan::CopyQueryPoolResultsCommand {
                tag: (),
                query_pool: vulkan::QueryPool(handles::get::<Object, _>(pool).id),
                first_query,
                query_count,
                dst_buffer: vulkan::Buffer(handles::get::<Resource, _>(dst).id),
                dst_offset,
                stride,
                flags: vulkan::QueryResultFlags(u64::from(flags.as_raw())),
            }),
        );
    }
}
