//! Conversions between the types of the `vulkan` interface and the ones of Vulkan.
//!
//! As the interface uses the same numeric values as Vulkan, converting enumerations and flags is
//! only a change of type. The ranges found in the interface definition guarantee that the values
//! are the ones of existing variants or existing bits.

use super::bindings::vulkan;
use ash::vk;

macro_rules! convert_numeric_values {
    ($($from:ident => $to:ident,)*) => {
        $(
            impl From<vulkan::$from> for vk::$to {
                #[inline]
                fn from(vulkan::$from(value): vulkan::$from) -> Self {
                    // The ranges are always within what the type can represent.
                    Self::from_raw(value.try_into().unwrap_or_else(|_| unreachable!()))
                }
            }
        )*
    };
}

convert_numeric_values! {
    AccessFlags => AccessFlags2,
    AttachmentLoadOp => AttachmentLoadOp,
    AttachmentStoreOp => AttachmentStoreOp,
    BlendFactor => BlendFactor,
    BlendOp => BlendOp,
    BorderColor => BorderColor,
    BufferUsageFlags => BufferUsageFlags,
    CompareOp => CompareOp,
    ComponentSwizzle => ComponentSwizzle,
    CullModeFlags => CullModeFlags,
    DescriptorBindingFlags => DescriptorBindingFlags,
    DescriptorType => DescriptorType,
    DynamicState => DynamicState,
    Filter => Filter,
    Format => Format,
    FrontFace => FrontFace,
    ImageAspectFlags => ImageAspectFlags,
    ImageCreateFlags => ImageCreateFlags,
    ImageTiling => ImageTiling,
    ImageType => ImageType,
    ImageUsageFlags => ImageUsageFlags,
    ImageViewType => ImageViewType,
    IndexType => IndexType,
    LogicOp => LogicOp,
    PipelineBindPoint => PipelineBindPoint,
    PipelineStageFlags => PipelineStageFlags2,
    PolygonMode => PolygonMode,
    PrimitiveTopology => PrimitiveTopology,
    QueryPipelineStatisticFlags => QueryPipelineStatisticFlags,
    QueryResultFlags => QueryResultFlags,
    QueryType => QueryType,
    ResolveMode => ResolveModeFlags,
    SampleCount => SampleCountFlags,
    SamplerAddressMode => SamplerAddressMode,
    SamplerMipmapMode => SamplerMipmapMode,
    ShaderStageFlags => ShaderStageFlags,
    StencilFaceFlags => StencilFaceFlags,
    StencilOp => StencilOp,
    VertexInputRate => VertexInputRate,
}

impl From<vulkan::ImageLayout> for vk::ImageLayout {
    fn from(vulkan::ImageLayout(value): vulkan::ImageLayout) -> Self {
        // No valid value is out of range.
        match vk::ImageLayout::from_raw(i32::try_from(value).unwrap_or(i32::MAX)) {
            // This layout doesn't exist from the point of view of the driver, as the driver isn't
            // aware of the swapchains. The general layout doesn't require the image to have any
            // specific usage, and supports the copy that the `swapchain` module performs.
            vk::ImageLayout::PRESENT_SRC_KHR => vk::ImageLayout::GENERAL,
            layout => layout,
        }
    }
}

impl From<vulkan::Extent3d> for vk::Extent3D {
    fn from(extent: vulkan::Extent3d) -> Self {
        vk::Extent3D {
            width: extent.width,
            height: extent.height,
            depth: extent.depth,
        }
    }
}

impl From<vk::Extent3D> for vulkan::Extent3d {
    fn from(extent: vk::Extent3D) -> Self {
        vulkan::Extent3d {
            width: extent.width,
            height: extent.height,
            depth: extent.depth,
        }
    }
}

impl From<vulkan::Offset3d> for vk::Offset3D {
    fn from(offset: vulkan::Offset3d) -> Self {
        // The ranges in the interface definition are the ones of `i32`.
        vk::Offset3D {
            x: i32::try_from(offset.x).unwrap_or_else(|_| unreachable!()),
            y: i32::try_from(offset.y).unwrap_or_else(|_| unreachable!()),
            z: i32::try_from(offset.z).unwrap_or_else(|_| unreachable!()),
        }
    }
}

impl From<vulkan::Rect2d> for vk::Rect2D {
    fn from(rect: vulkan::Rect2d) -> Self {
        // The ranges in the interface definition are the ones of `i32`.
        vk::Rect2D {
            offset: vk::Offset2D {
                x: i32::try_from(rect.x).unwrap_or_else(|_| unreachable!()),
                y: i32::try_from(rect.y).unwrap_or_else(|_| unreachable!()),
            },
            extent: vk::Extent2D {
                width: rect.width,
                height: rect.height,
            },
        }
    }
}

impl From<vulkan::Viewport> for vk::Viewport {
    fn from(viewport: vulkan::Viewport) -> Self {
        vk::Viewport {
            x: viewport.x,
            y: viewport.y,
            width: viewport.width,
            height: viewport.height,
            min_depth: viewport.min_depth,
            max_depth: viewport.max_depth,
        }
    }
}

impl From<vulkan::ImageSubresourceRange> for vk::ImageSubresourceRange {
    fn from(range: vulkan::ImageSubresourceRange) -> Self {
        vk::ImageSubresourceRange {
            aspect_mask: range.aspect_mask.into(),
            base_mip_level: range.base_mip_level,
            level_count: range.level_count,
            base_array_layer: range.base_array_layer,
            layer_count: range.layer_count,
        }
    }
}

impl From<vulkan::ImageSubresourceLayers> for vk::ImageSubresourceLayers {
    fn from(layers: vulkan::ImageSubresourceLayers) -> Self {
        vk::ImageSubresourceLayers {
            aspect_mask: layers.aspect_mask.into(),
            mip_level: layers.mip_level,
            base_array_layer: layers.base_array_layer,
            layer_count: layers.layer_count,
        }
    }
}

impl From<vulkan::BufferImageCopy> for vk::BufferImageCopy {
    fn from(region: vulkan::BufferImageCopy) -> Self {
        vk::BufferImageCopy {
            buffer_offset: region.buffer_offset,
            buffer_row_length: region.buffer_row_length,
            buffer_image_height: region.buffer_image_height,
            image_subresource: region.image_subresource.into(),
            image_offset: region.image_offset.into(),
            image_extent: region.image_extent.into(),
        }
    }
}

impl From<vulkan::StencilOpState> for vk::StencilOpState {
    fn from(state: vulkan::StencilOpState) -> Self {
        vk::StencilOpState {
            fail_op: state.fail_op.into(),
            pass_op: state.pass_op.into(),
            depth_fail_op: state.depth_fail_op.into(),
            compare_op: state.compare_op.into(),
            compare_mask: state.compare_mask,
            write_mask: state.write_mask,
            reference: state.reference,
        }
    }
}

impl From<vulkan::ClearDepthStencilValue> for vk::ClearDepthStencilValue {
    fn from(value: vulkan::ClearDepthStencilValue) -> Self {
        vk::ClearDepthStencilValue {
            depth: value.depth,
            stencil: value.stencil,
        }
    }
}

impl From<vulkan::ClearColorValue> for vk::ClearColorValue {
    fn from(vulkan::ClearColorValue(value): vulkan::ClearColorValue) -> Self {
        // All the variants of `VkClearColorValue` are unions of four 32 bits numbers, and thus have
        // the same bits as the `uint32` one.
        let mut components = [0u32; 4];
        for (component, bytes) in components.iter_mut().zip(value.as_chunks::<4>().0) {
            *component = u32::from_le_bytes(*bytes);
        }
        vk::ClearColorValue { uint32: components }
    }
}
