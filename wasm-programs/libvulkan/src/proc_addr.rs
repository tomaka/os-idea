// Copyright 2027  Pierre Krieger

//! `vkGetInstanceProcAddr` and `vkGetDeviceProcAddr`.

use crate::{commands, device, instance, pipelines, resources, sync, wsi};
use ash::vk;
use core::ffi::{CStr, c_char};

/// Returns the function whose name is `$name` among the given list of name, function, and type
/// of the function.
macro_rules! lookup {
    ($name:expr, [$($string:literal => $function:path: $pfn:ident,)*]) => {
        match $name {
            $(
                $string => {
                    // The type annotation makes sure that the function has the signature of the
                    // specification.
                    let function: vk::$pfn = $function;
                    // SAFETY: all the function pointers have the same representation, and the
                    // caller casts it back to the right type.
                    Some(unsafe { core::mem::transmute::<vk::$pfn, unsafe extern "system" fn()>(function) })
                }
            )*
            _ => None,
        }
    }
}

/// Returns the function of the library whose name is `name`, or `None` if there is none.
fn find(name: &CStr) -> vk::PFN_vkVoidFunction {
    let Ok(name) = name.to_str() else {
        return None;
    };
    lookup!(name, [
        "vkGetInstanceProcAddr" => vkGetInstanceProcAddr: PFN_vkGetInstanceProcAddr,
        "vkGetDeviceProcAddr" => vkGetDeviceProcAddr: PFN_vkGetDeviceProcAddr,
        "vkAcquireNextImageKHR" => wsi::vkAcquireNextImageKHR: PFN_vkAcquireNextImageKHR,
        "vkAcquireNextImage2KHR" => wsi::vkAcquireNextImage2KHR: PFN_vkAcquireNextImage2KHR,
        "vkCreateDisplayModeKHR" => wsi::vkCreateDisplayModeKHR: PFN_vkCreateDisplayModeKHR,
        "vkCreateDisplayPlaneSurfaceKHR" => wsi::vkCreateDisplayPlaneSurfaceKHR: PFN_vkCreateDisplayPlaneSurfaceKHR,
        "vkGetDisplayModePropertiesKHR" => wsi::vkGetDisplayModePropertiesKHR: PFN_vkGetDisplayModePropertiesKHR,
        "vkGetDisplayPlaneCapabilitiesKHR" => wsi::vkGetDisplayPlaneCapabilitiesKHR: PFN_vkGetDisplayPlaneCapabilitiesKHR,
        "vkGetDisplayPlaneSupportedDisplaysKHR" => wsi::vkGetDisplayPlaneSupportedDisplaysKHR: PFN_vkGetDisplayPlaneSupportedDisplaysKHR,
        "vkGetPhysicalDeviceDisplayPlanePropertiesKHR" => wsi::vkGetPhysicalDeviceDisplayPlanePropertiesKHR: PFN_vkGetPhysicalDeviceDisplayPlanePropertiesKHR,
        "vkGetPhysicalDeviceDisplayPropertiesKHR" => wsi::vkGetPhysicalDeviceDisplayPropertiesKHR: PFN_vkGetPhysicalDeviceDisplayPropertiesKHR,
        "vkAllocateCommandBuffers" => commands::vkAllocateCommandBuffers: PFN_vkAllocateCommandBuffers,
        "vkAllocateDescriptorSets" => pipelines::vkAllocateDescriptorSets: PFN_vkAllocateDescriptorSets,
        "vkAllocateMemory" => device::vkAllocateMemory: PFN_vkAllocateMemory,
        "vkBeginCommandBuffer" => commands::vkBeginCommandBuffer: PFN_vkBeginCommandBuffer,
        "vkBindBufferMemory" => resources::vkBindBufferMemory: PFN_vkBindBufferMemory,
        "vkBindBufferMemory2" => resources::vkBindBufferMemory2: PFN_vkBindBufferMemory2,
        "vkBindImageMemory" => resources::vkBindImageMemory: PFN_vkBindImageMemory,
        "vkBindImageMemory2" => resources::vkBindImageMemory2: PFN_vkBindImageMemory2,
        "vkCmdBeginQuery" => commands::vkCmdBeginQuery: PFN_vkCmdBeginQuery,
        "vkCmdBeginRenderPass" => commands::vkCmdBeginRenderPass: PFN_vkCmdBeginRenderPass,
        "vkCmdBeginRendering" => commands::vkCmdBeginRendering: PFN_vkCmdBeginRendering,
        "vkCmdBeginRenderingKHR" => commands::vkCmdBeginRendering: PFN_vkCmdBeginRendering,
        "vkCmdBindDescriptorSets" => commands::vkCmdBindDescriptorSets: PFN_vkCmdBindDescriptorSets,
        "vkCmdBindIndexBuffer" => commands::vkCmdBindIndexBuffer: PFN_vkCmdBindIndexBuffer,
        "vkCmdBindPipeline" => commands::vkCmdBindPipeline: PFN_vkCmdBindPipeline,
        "vkCmdBindVertexBuffers" => commands::vkCmdBindVertexBuffers: PFN_vkCmdBindVertexBuffers,
        "vkCmdBlitImage" => commands::vkCmdBlitImage: PFN_vkCmdBlitImage,
        "vkCmdClearAttachments" => commands::vkCmdClearAttachments: PFN_vkCmdClearAttachments,
        "vkCmdClearColorImage" => commands::vkCmdClearColorImage: PFN_vkCmdClearColorImage,
        "vkCmdClearDepthStencilImage" => commands::vkCmdClearDepthStencilImage: PFN_vkCmdClearDepthStencilImage,
        "vkCmdCopyBuffer" => commands::vkCmdCopyBuffer: PFN_vkCmdCopyBuffer,
        "vkCmdCopyBufferToImage" => commands::vkCmdCopyBufferToImage: PFN_vkCmdCopyBufferToImage,
        "vkCmdCopyImage" => commands::vkCmdCopyImage: PFN_vkCmdCopyImage,
        "vkCmdCopyImageToBuffer" => commands::vkCmdCopyImageToBuffer: PFN_vkCmdCopyImageToBuffer,
        "vkCmdCopyQueryPoolResults" => commands::vkCmdCopyQueryPoolResults: PFN_vkCmdCopyQueryPoolResults,
        "vkCmdDispatch" => commands::vkCmdDispatch: PFN_vkCmdDispatch,
        "vkCmdDispatchBase" => commands::vkCmdDispatchBase: PFN_vkCmdDispatchBase,
        "vkCmdDispatchIndirect" => commands::vkCmdDispatchIndirect: PFN_vkCmdDispatchIndirect,
        "vkCmdDraw" => commands::vkCmdDraw: PFN_vkCmdDraw,
        "vkCmdDrawIndexed" => commands::vkCmdDrawIndexed: PFN_vkCmdDrawIndexed,
        "vkCmdDrawIndexedIndirect" => commands::vkCmdDrawIndexedIndirect: PFN_vkCmdDrawIndexedIndirect,
        "vkCmdDrawIndirect" => commands::vkCmdDrawIndirect: PFN_vkCmdDrawIndirect,
        "vkCmdEndQuery" => commands::vkCmdEndQuery: PFN_vkCmdEndQuery,
        "vkCmdEndRenderPass" => commands::vkCmdEndRenderPass: PFN_vkCmdEndRenderPass,
        "vkCmdEndRendering" => commands::vkCmdEndRendering: PFN_vkCmdEndRendering,
        "vkCmdEndRenderingKHR" => commands::vkCmdEndRendering: PFN_vkCmdEndRendering,
        "vkCmdExecuteCommands" => commands::vkCmdExecuteCommands: PFN_vkCmdExecuteCommands,
        "vkCmdFillBuffer" => commands::vkCmdFillBuffer: PFN_vkCmdFillBuffer,
        "vkCmdNextSubpass" => commands::vkCmdNextSubpass: PFN_vkCmdNextSubpass,
        "vkCmdPipelineBarrier" => commands::vkCmdPipelineBarrier: PFN_vkCmdPipelineBarrier,
        "vkCmdPushConstants" => commands::vkCmdPushConstants: PFN_vkCmdPushConstants,
        "vkCmdResetEvent" => commands::vkCmdResetEvent: PFN_vkCmdResetEvent,
        "vkCmdResetQueryPool" => commands::vkCmdResetQueryPool: PFN_vkCmdResetQueryPool,
        "vkCmdResolveImage" => commands::vkCmdResolveImage: PFN_vkCmdResolveImage,
        "vkCmdSetBlendConstants" => commands::vkCmdSetBlendConstants: PFN_vkCmdSetBlendConstants,
        "vkCmdSetDepthBias" => commands::vkCmdSetDepthBias: PFN_vkCmdSetDepthBias,
        "vkCmdSetDepthBounds" => commands::vkCmdSetDepthBounds: PFN_vkCmdSetDepthBounds,
        "vkCmdSetDeviceMask" => commands::vkCmdSetDeviceMask: PFN_vkCmdSetDeviceMask,
        "vkCmdSetEvent" => commands::vkCmdSetEvent: PFN_vkCmdSetEvent,
        "vkCmdSetLineWidth" => commands::vkCmdSetLineWidth: PFN_vkCmdSetLineWidth,
        "vkCmdSetScissor" => commands::vkCmdSetScissor: PFN_vkCmdSetScissor,
        "vkCmdSetStencilCompareMask" => commands::vkCmdSetStencilCompareMask: PFN_vkCmdSetStencilCompareMask,
        "vkCmdSetStencilReference" => commands::vkCmdSetStencilReference: PFN_vkCmdSetStencilReference,
        "vkCmdSetStencilWriteMask" => commands::vkCmdSetStencilWriteMask: PFN_vkCmdSetStencilWriteMask,
        "vkCmdSetViewport" => commands::vkCmdSetViewport: PFN_vkCmdSetViewport,
        "vkCmdUpdateBuffer" => commands::vkCmdUpdateBuffer: PFN_vkCmdUpdateBuffer,
        "vkCmdWaitEvents" => commands::vkCmdWaitEvents: PFN_vkCmdWaitEvents,
        "vkCmdWriteTimestamp" => commands::vkCmdWriteTimestamp: PFN_vkCmdWriteTimestamp,
        "vkCreateBuffer" => resources::vkCreateBuffer: PFN_vkCreateBuffer,
        "vkCreateBufferView" => resources::vkCreateBufferView: PFN_vkCreateBufferView,
        "vkCreateCommandPool" => commands::vkCreateCommandPool: PFN_vkCreateCommandPool,
        "vkCreateComputePipelines" => pipelines::vkCreateComputePipelines: PFN_vkCreateComputePipelines,
        "vkCreateDescriptorPool" => pipelines::vkCreateDescriptorPool: PFN_vkCreateDescriptorPool,
        "vkCreateDescriptorSetLayout" => pipelines::vkCreateDescriptorSetLayout: PFN_vkCreateDescriptorSetLayout,
        "vkCreateDescriptorUpdateTemplate" => pipelines::vkCreateDescriptorUpdateTemplate: PFN_vkCreateDescriptorUpdateTemplate,
        "vkCreateDevice" => device::vkCreateDevice: PFN_vkCreateDevice,
        "vkCreateEvent" => sync::vkCreateEvent: PFN_vkCreateEvent,
        "vkCreateFence" => sync::vkCreateFence: PFN_vkCreateFence,
        "vkCreateFramebuffer" => pipelines::vkCreateFramebuffer: PFN_vkCreateFramebuffer,
        "vkCreateGraphicsPipelines" => pipelines::vkCreateGraphicsPipelines: PFN_vkCreateGraphicsPipelines,
        "vkCreateImage" => resources::vkCreateImage: PFN_vkCreateImage,
        "vkCreateImageView" => resources::vkCreateImageView: PFN_vkCreateImageView,
        "vkCreateInstance" => instance::vkCreateInstance: PFN_vkCreateInstance,
        "vkCreatePipelineCache" => pipelines::vkCreatePipelineCache: PFN_vkCreatePipelineCache,
        "vkCreatePipelineLayout" => pipelines::vkCreatePipelineLayout: PFN_vkCreatePipelineLayout,
        "vkCreateQueryPool" => sync::vkCreateQueryPool: PFN_vkCreateQueryPool,
        "vkCreateRenderPass" => pipelines::vkCreateRenderPass: PFN_vkCreateRenderPass,
        "vkCreateSampler" => resources::vkCreateSampler: PFN_vkCreateSampler,
        "vkCreateSamplerYcbcrConversion" => resources::vkCreateSamplerYcbcrConversion: PFN_vkCreateSamplerYcbcrConversion,
        "vkCreateSemaphore" => sync::vkCreateSemaphore: PFN_vkCreateSemaphore,
        "vkCreateShaderModule" => pipelines::vkCreateShaderModule: PFN_vkCreateShaderModule,
        "vkCreateSwapchainKHR" => wsi::vkCreateSwapchainKHR: PFN_vkCreateSwapchainKHR,
        "vkDestroyBuffer" => resources::vkDestroyBuffer: PFN_vkDestroyBuffer,
        "vkDestroyBufferView" => resources::vkDestroyBufferView: PFN_vkDestroyBufferView,
        "vkDestroyCommandPool" => commands::vkDestroyCommandPool: PFN_vkDestroyCommandPool,
        "vkDestroyDescriptorPool" => pipelines::vkDestroyDescriptorPool: PFN_vkDestroyDescriptorPool,
        "vkDestroyDescriptorSetLayout" => pipelines::vkDestroyDescriptorSetLayout: PFN_vkDestroyDescriptorSetLayout,
        "vkDestroyDescriptorUpdateTemplate" => pipelines::vkDestroyDescriptorUpdateTemplate: PFN_vkDestroyDescriptorUpdateTemplate,
        "vkDestroyDevice" => device::vkDestroyDevice: PFN_vkDestroyDevice,
        "vkDestroyEvent" => sync::vkDestroyEvent: PFN_vkDestroyEvent,
        "vkDestroyFence" => sync::vkDestroyFence: PFN_vkDestroyFence,
        "vkDestroyFramebuffer" => pipelines::vkDestroyFramebuffer: PFN_vkDestroyFramebuffer,
        "vkDestroyImage" => resources::vkDestroyImage: PFN_vkDestroyImage,
        "vkDestroyImageView" => resources::vkDestroyImageView: PFN_vkDestroyImageView,
        "vkDestroyInstance" => instance::vkDestroyInstance: PFN_vkDestroyInstance,
        "vkDestroyPipeline" => pipelines::vkDestroyPipeline: PFN_vkDestroyPipeline,
        "vkDestroyPipelineCache" => pipelines::vkDestroyPipelineCache: PFN_vkDestroyPipelineCache,
        "vkDestroyPipelineLayout" => pipelines::vkDestroyPipelineLayout: PFN_vkDestroyPipelineLayout,
        "vkDestroyQueryPool" => sync::vkDestroyQueryPool: PFN_vkDestroyQueryPool,
        "vkDestroyRenderPass" => pipelines::vkDestroyRenderPass: PFN_vkDestroyRenderPass,
        "vkDestroySampler" => resources::vkDestroySampler: PFN_vkDestroySampler,
        "vkDestroySamplerYcbcrConversion" => resources::vkDestroySamplerYcbcrConversion: PFN_vkDestroySamplerYcbcrConversion,
        "vkDestroySemaphore" => sync::vkDestroySemaphore: PFN_vkDestroySemaphore,
        "vkDestroyShaderModule" => pipelines::vkDestroyShaderModule: PFN_vkDestroyShaderModule,
        "vkDestroySurfaceKHR" => wsi::vkDestroySurfaceKHR: PFN_vkDestroySurfaceKHR,
        "vkDestroySwapchainKHR" => wsi::vkDestroySwapchainKHR: PFN_vkDestroySwapchainKHR,
        "vkDeviceWaitIdle" => device::vkDeviceWaitIdle: PFN_vkDeviceWaitIdle,
        "vkEndCommandBuffer" => commands::vkEndCommandBuffer: PFN_vkEndCommandBuffer,
        "vkEnumerateDeviceExtensionProperties" => instance::vkEnumerateDeviceExtensionProperties: PFN_vkEnumerateDeviceExtensionProperties,
        "vkEnumerateDeviceLayerProperties" => instance::vkEnumerateDeviceLayerProperties: PFN_vkEnumerateDeviceLayerProperties,
        "vkEnumerateInstanceExtensionProperties" => instance::vkEnumerateInstanceExtensionProperties: PFN_vkEnumerateInstanceExtensionProperties,
        "vkEnumerateInstanceLayerProperties" => instance::vkEnumerateInstanceLayerProperties: PFN_vkEnumerateInstanceLayerProperties,
        "vkEnumerateInstanceVersion" => instance::vkEnumerateInstanceVersion: PFN_vkEnumerateInstanceVersion,
        "vkEnumeratePhysicalDeviceGroups" => instance::vkEnumeratePhysicalDeviceGroups: PFN_vkEnumeratePhysicalDeviceGroups,
        "vkEnumeratePhysicalDevices" => instance::vkEnumeratePhysicalDevices: PFN_vkEnumeratePhysicalDevices,
        "vkFlushMappedMemoryRanges" => device::vkFlushMappedMemoryRanges: PFN_vkFlushMappedMemoryRanges,
        "vkFreeCommandBuffers" => commands::vkFreeCommandBuffers: PFN_vkFreeCommandBuffers,
        "vkFreeDescriptorSets" => pipelines::vkFreeDescriptorSets: PFN_vkFreeDescriptorSets,
        "vkFreeMemory" => device::vkFreeMemory: PFN_vkFreeMemory,
        "vkGetBufferMemoryRequirements" => resources::vkGetBufferMemoryRequirements: PFN_vkGetBufferMemoryRequirements,
        "vkGetBufferMemoryRequirements2" => resources::vkGetBufferMemoryRequirements2: PFN_vkGetBufferMemoryRequirements2,
        "vkGetDescriptorSetLayoutSupport" => pipelines::vkGetDescriptorSetLayoutSupport: PFN_vkGetDescriptorSetLayoutSupport,
        "vkGetDeviceGroupPeerMemoryFeatures" => device::vkGetDeviceGroupPeerMemoryFeatures: PFN_vkGetDeviceGroupPeerMemoryFeatures,
        "vkGetDeviceMemoryCommitment" => device::vkGetDeviceMemoryCommitment: PFN_vkGetDeviceMemoryCommitment,
        "vkGetDeviceQueue" => device::vkGetDeviceQueue: PFN_vkGetDeviceQueue,
        "vkGetDeviceQueue2" => device::vkGetDeviceQueue2: PFN_vkGetDeviceQueue2,
        "vkGetEventStatus" => sync::vkGetEventStatus: PFN_vkGetEventStatus,
        "vkGetFenceStatus" => sync::vkGetFenceStatus: PFN_vkGetFenceStatus,
        "vkGetImageMemoryRequirements" => resources::vkGetImageMemoryRequirements: PFN_vkGetImageMemoryRequirements,
        "vkGetImageMemoryRequirements2" => resources::vkGetImageMemoryRequirements2: PFN_vkGetImageMemoryRequirements2,
        "vkGetImageSparseMemoryRequirements" => resources::vkGetImageSparseMemoryRequirements: PFN_vkGetImageSparseMemoryRequirements,
        "vkGetImageSparseMemoryRequirements2" => resources::vkGetImageSparseMemoryRequirements2: PFN_vkGetImageSparseMemoryRequirements2,
        "vkGetImageSubresourceLayout" => resources::vkGetImageSubresourceLayout: PFN_vkGetImageSubresourceLayout,
        "vkGetPhysicalDeviceExternalBufferProperties" => instance::vkGetPhysicalDeviceExternalBufferProperties: PFN_vkGetPhysicalDeviceExternalBufferProperties,
        "vkGetPhysicalDeviceExternalFenceProperties" => instance::vkGetPhysicalDeviceExternalFenceProperties: PFN_vkGetPhysicalDeviceExternalFenceProperties,
        "vkGetPhysicalDeviceExternalSemaphoreProperties" => instance::vkGetPhysicalDeviceExternalSemaphoreProperties: PFN_vkGetPhysicalDeviceExternalSemaphoreProperties,
        "vkGetPhysicalDeviceFeatures" => instance::vkGetPhysicalDeviceFeatures: PFN_vkGetPhysicalDeviceFeatures,
        "vkGetPhysicalDeviceFeatures2" => instance::vkGetPhysicalDeviceFeatures2: PFN_vkGetPhysicalDeviceFeatures2,
        "vkGetPhysicalDeviceFormatProperties" => instance::vkGetPhysicalDeviceFormatProperties: PFN_vkGetPhysicalDeviceFormatProperties,
        "vkGetPhysicalDeviceFormatProperties2" => instance::vkGetPhysicalDeviceFormatProperties2: PFN_vkGetPhysicalDeviceFormatProperties2,
        "vkGetPhysicalDeviceImageFormatProperties" => instance::vkGetPhysicalDeviceImageFormatProperties: PFN_vkGetPhysicalDeviceImageFormatProperties,
        "vkGetPhysicalDeviceImageFormatProperties2" => instance::vkGetPhysicalDeviceImageFormatProperties2: PFN_vkGetPhysicalDeviceImageFormatProperties2,
        "vkGetPhysicalDeviceMemoryProperties" => instance::vkGetPhysicalDeviceMemoryProperties: PFN_vkGetPhysicalDeviceMemoryProperties,
        "vkGetPhysicalDeviceMemoryProperties2" => instance::vkGetPhysicalDeviceMemoryProperties2: PFN_vkGetPhysicalDeviceMemoryProperties2,
        "vkGetPhysicalDeviceProperties" => instance::vkGetPhysicalDeviceProperties: PFN_vkGetPhysicalDeviceProperties,
        "vkGetPhysicalDeviceProperties2" => instance::vkGetPhysicalDeviceProperties2: PFN_vkGetPhysicalDeviceProperties2,
        "vkGetPhysicalDeviceQueueFamilyProperties" => instance::vkGetPhysicalDeviceQueueFamilyProperties: PFN_vkGetPhysicalDeviceQueueFamilyProperties,
        "vkGetPhysicalDeviceQueueFamilyProperties2" => instance::vkGetPhysicalDeviceQueueFamilyProperties2: PFN_vkGetPhysicalDeviceQueueFamilyProperties2,
        "vkGetPhysicalDeviceSparseImageFormatProperties" => instance::vkGetPhysicalDeviceSparseImageFormatProperties: PFN_vkGetPhysicalDeviceSparseImageFormatProperties,
        "vkGetPhysicalDeviceSparseImageFormatProperties2" => instance::vkGetPhysicalDeviceSparseImageFormatProperties2: PFN_vkGetPhysicalDeviceSparseImageFormatProperties2,
        "vkGetPhysicalDeviceSurfaceCapabilitiesKHR" => wsi::vkGetPhysicalDeviceSurfaceCapabilitiesKHR: PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR,
        "vkGetPhysicalDeviceSurfaceFormatsKHR" => wsi::vkGetPhysicalDeviceSurfaceFormatsKHR: PFN_vkGetPhysicalDeviceSurfaceFormatsKHR,
        "vkGetPhysicalDeviceSurfaceCapabilities2KHR" => wsi::vkGetPhysicalDeviceSurfaceCapabilities2KHR: PFN_vkGetPhysicalDeviceSurfaceCapabilities2KHR,
        "vkGetPhysicalDeviceSurfaceFormats2KHR" => wsi::vkGetPhysicalDeviceSurfaceFormats2KHR: PFN_vkGetPhysicalDeviceSurfaceFormats2KHR,
        "vkGetPhysicalDeviceSurfacePresentModesKHR" => wsi::vkGetPhysicalDeviceSurfacePresentModesKHR: PFN_vkGetPhysicalDeviceSurfacePresentModesKHR,
        "vkGetPhysicalDeviceSurfaceSupportKHR" => wsi::vkGetPhysicalDeviceSurfaceSupportKHR: PFN_vkGetPhysicalDeviceSurfaceSupportKHR,
        "vkGetPipelineCacheData" => pipelines::vkGetPipelineCacheData: PFN_vkGetPipelineCacheData,
        "vkGetQueryPoolResults" => sync::vkGetQueryPoolResults: PFN_vkGetQueryPoolResults,
        "vkGetRenderAreaGranularity" => pipelines::vkGetRenderAreaGranularity: PFN_vkGetRenderAreaGranularity,
        "vkGetSemaphoreCounterValue" => sync::vkGetSemaphoreCounterValue: PFN_vkGetSemaphoreCounterValue,
        "vkGetSwapchainImagesKHR" => wsi::vkGetSwapchainImagesKHR: PFN_vkGetSwapchainImagesKHR,
        "vkInvalidateMappedMemoryRanges" => device::vkInvalidateMappedMemoryRanges: PFN_vkInvalidateMappedMemoryRanges,
        "vkMapMemory" => device::vkMapMemory: PFN_vkMapMemory,
        "vkMergePipelineCaches" => pipelines::vkMergePipelineCaches: PFN_vkMergePipelineCaches,
        "vkQueueBindSparse" => sync::vkQueueBindSparse: PFN_vkQueueBindSparse,
        "vkQueuePresentKHR" => wsi::vkQueuePresentKHR: PFN_vkQueuePresentKHR,
        "vkQueueSubmit" => sync::vkQueueSubmit: PFN_vkQueueSubmit,
        "vkQueueWaitIdle" => sync::vkQueueWaitIdle: PFN_vkQueueWaitIdle,
        "vkResetCommandBuffer" => commands::vkResetCommandBuffer: PFN_vkResetCommandBuffer,
        "vkResetCommandPool" => commands::vkResetCommandPool: PFN_vkResetCommandPool,
        "vkResetDescriptorPool" => pipelines::vkResetDescriptorPool: PFN_vkResetDescriptorPool,
        "vkResetEvent" => sync::vkResetEvent: PFN_vkResetEvent,
        "vkResetFences" => sync::vkResetFences: PFN_vkResetFences,
        "vkSetEvent" => sync::vkSetEvent: PFN_vkSetEvent,
        "vkSignalSemaphore" => sync::vkSignalSemaphore: PFN_vkSignalSemaphore,
        "vkTrimCommandPool" => commands::vkTrimCommandPool: PFN_vkTrimCommandPool,
        "vkUnmapMemory" => device::vkUnmapMemory: PFN_vkUnmapMemory,
        "vkUpdateDescriptorSetWithTemplate" => pipelines::vkUpdateDescriptorSetWithTemplate: PFN_vkUpdateDescriptorSetWithTemplate,
        "vkUpdateDescriptorSets" => pipelines::vkUpdateDescriptorSets: PFN_vkUpdateDescriptorSets,
        "vkWaitForFences" => sync::vkWaitForFences: PFN_vkWaitForFences,
        "vkWaitSemaphores" => sync::vkWaitSemaphores: PFN_vkWaitSemaphores,
    ])
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetInstanceProcAddr(
    instance: vk::Instance,
    name: *const c_char,
) -> vk::PFN_vkVoidFunction {
    // SAFETY: guaranteed by the caller.
    let name = unsafe { CStr::from_ptr(name) };
    // Without an instance, only the functions that don't need one are available.
    if instance == vk::Instance::null()
        && !matches!(
            name.to_bytes(),
            b"vkEnumerateInstanceVersion"
                | b"vkEnumerateInstanceExtensionProperties"
                | b"vkEnumerateInstanceLayerProperties"
                | b"vkCreateInstance"
                | b"vkGetInstanceProcAddr"
        )
    {
        return None;
    }
    find(name)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetDeviceProcAddr(
    _: vk::Device,
    name: *const c_char,
) -> vk::PFN_vkVoidFunction {
    // SAFETY: guaranteed by the caller.
    find(unsafe { CStr::from_ptr(name) })
}
