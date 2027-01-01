// Copyright 2027  Pierre Krieger

//! Fences, semaphores, events, queries, and queue submissions.

use crate::{
    bindings::vulkan,
    commands,
    device::{Device, Queue},
    handles, instance,
    pipelines::slice,
    resources::{Object, destroy_function, store_object},
    transport::request,
    util::u64_from_enum,
};
use alloc::vec::Vec;
use ash::vk;
use core::{
    ffi::c_void,
    sync::atomic::{AtomicBool, Ordering},
};

/// Object designated by a `VkEvent`.
pub struct Event {
    /// `true` if the event is signaled.
    signaled: AtomicBool,
}

impl Event {
    /// Signals or unsignals the event.
    #[inline]
    pub fn set(&self, signaled: bool) {
        self.signaled.store(signaled, Ordering::Release);
    }
}

destroy_function!(vkDestroyFence, vk::Fence, Object);
destroy_function!(vkDestroySemaphore, vk::Semaphore, Object);
destroy_function!(vkDestroyQueryPool, vk::QueryPool, Object);

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateFence(
    device: vk::Device,
    info: *const vk::FenceCreateInfo,
    _: *const vk::AllocationCallbacks,
    fence: *mut vk::Fence,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (device, info) = unsafe { (handles::get::<Device, _>(device), &*info) };
    let result = request!(
        vulkan::CreateFenceRequest {
            tag: (),
            device: vulkan::Device(device.id),
            signaled: info.flags.contains(vk::FenceCreateFlags::SIGNALED),
        },
        CreateFenceResponse::FenceCreated,
        |response| response.fence.0
    );
    store_object!(result, fence)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkResetFences(
    _: vk::Device,
    count: u32,
    fences: *const vk::Fence,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let fences = unsafe { slice(fences, count) }
        .iter()
        // SAFETY: guaranteed by the caller.
        .map(|fence| vulkan::Fence(unsafe { handles::get::<Object, _>(*fence) }.id))
        .collect::<Vec<_>>();
    let result = request!(
        vulkan::ResetFencesRequest { tag: (), fences },
        ResetFencesResponse::Success,
        |_response| ()
    );
    match result {
        Ok(()) => vk::Result::SUCCESS,
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkWaitForFences(
    _: vk::Device,
    count: u32,
    fences: *const vk::Fence,
    wait_all: vk::Bool32,
    timeout: u64,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let fences = unsafe { slice(fences, count) }
        .iter()
        // SAFETY: guaranteed by the caller.
        .map(|fence| vulkan::Fence(unsafe { handles::get::<Object, _>(*fence) }.id))
        .collect::<Vec<_>>();
    let mut encoded = Vec::new();
    vulkan::WaitForFencesRequest {
        tag: (),
        fences,
        wait_all: wait_all == vk::TRUE,
        timeout,
    }
    .encode_into(|bytes| encoded.extend_from_slice(bytes));
    let response = match crate::transport::send_request(&encoded) {
        Ok(response) => response,
        Err(err) => return err,
    };
    match vulkan::WaitForFencesResponse::decode(&response) {
        Ok(vulkan::WaitForFencesResponse::Success(_)) => vk::Result::SUCCESS,
        Ok(vulkan::WaitForFencesResponse::Timeout(_)) => vk::Result::TIMEOUT,
        Ok(vulkan::WaitForFencesResponse::Error(error)) => crate::util::vk_result(error.result),
        Err(_) => vk::Result::ERROR_DEVICE_LOST,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetFenceStatus(device: vk::Device, fence: vk::Fence) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    match unsafe { vkWaitForFences(device, 1, &fence, vk::TRUE, 0) } {
        vk::Result::TIMEOUT => vk::Result::NOT_READY,
        result => result,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateSemaphore(
    device: vk::Device,
    info: *const vk::SemaphoreCreateInfo,
    _: *const vk::AllocationCallbacks,
    semaphore: *mut vk::Semaphore,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (device, info) = unsafe { (handles::get::<Device, _>(device), &*info) };
    let mut initial_value = None;
    // SAFETY: guaranteed by the caller.
    for structure in unsafe { instance::chain(info.p_next.cast_mut()) } {
        // SAFETY: guaranteed by the caller.
        if unsafe { (*structure).s_type } == vk::StructureType::SEMAPHORE_TYPE_CREATE_INFO {
            // SAFETY: the type of the structure is indicated by `s_type`.
            let ty = unsafe { &*structure.cast::<vk::SemaphoreTypeCreateInfo>() };
            if ty.semaphore_type == vk::SemaphoreType::TIMELINE {
                initial_value = Some(ty.initial_value);
            }
        }
    }
    let result = request!(
        vulkan::CreateSemaphoreRequest {
            tag: (),
            device: vulkan::Device(device.id),
            initial_value,
        },
        CreateSemaphoreResponse::SemaphoreCreated,
        |response| response.semaphore.0
    );
    store_object!(result, semaphore)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateEvent(
    _: vk::Device,
    _: *const vk::EventCreateInfo,
    _: *const vk::AllocationCallbacks,
    event: *mut vk::Event,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    unsafe {
        *event = handles::into_handle(Event {
            signaled: AtomicBool::new(false),
        });
    }
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkDestroyEvent(
    _: vk::Device,
    event: vk::Event,
    _: *const vk::AllocationCallbacks,
) {
    // SAFETY: guaranteed by the caller.
    let _ = unsafe { handles::take::<Event, _>(event) };
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetEventStatus(_: vk::Device, event: vk::Event) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    if unsafe { handles::get::<Event, _>(event) }
        .signaled
        .load(Ordering::Acquire)
    {
        vk::Result::EVENT_SET
    } else {
        vk::Result::EVENT_RESET
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkSetEvent(_: vk::Device, event: vk::Event) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    unsafe { handles::get::<Event, _>(event) }.set(true);
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkResetEvent(_: vk::Device, event: vk::Event) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    unsafe { handles::get::<Event, _>(event) }.set(false);
    vk::Result::SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkCreateQueryPool(
    device: vk::Device,
    info: *const vk::QueryPoolCreateInfo,
    _: *const vk::AllocationCallbacks,
    pool: *mut vk::QueryPool,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let (device, info) = unsafe { (handles::get::<Device, _>(device), &*info) };
    let result = request!(
        vulkan::CreateQueryPoolRequest {
            tag: (),
            device: vulkan::Device(device.id),
            query_type: vulkan::QueryType(u64_from_enum(info.query_type.as_raw())),
            query_count: info.query_count,
            pipeline_statistics: vulkan::QueryPipelineStatisticFlags(u64::from(
                info.pipeline_statistics.as_raw()
            )),
        },
        CreateQueryPoolResponse::QueryPoolCreated,
        |response| response.query_pool.0
    );
    store_object!(result, pool)
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetQueryPoolResults(
    _: vk::Device,
    pool: vk::QueryPool,
    first_query: u32,
    query_count: u32,
    data_size: usize,
    data: *mut c_void,
    stride: vk::DeviceSize,
    flags: vk::QueryResultFlags,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let pool = unsafe { handles::get::<Object, _>(pool) };
    let results = loop {
        let result = request!(
            vulkan::GetQueryPoolResultsRequest {
                tag: (),
                query_pool: vulkan::QueryPool(pool.id),
                first_query,
                query_count,
            },
            GetQueryPoolResultsResponse::QueryPoolResults,
            |response| response
                .results
                .into_iter()
                .map(|result| result.map(|values| values.0))
                .collect::<Vec<_>>()
        );
        let results = match result {
            Ok(results) => results,
            Err(err) => return err,
        };
        if !flags.contains(vk::QueryResultFlags::WAIT) || results.iter().all(Option::is_some) {
            break results;
        }
        // TODO: the interface has no way to wait for the results
        std::thread::sleep(core::time::Duration::from_millis(1));
    };

    let Some(stride) = crate::util::usize_from_u64(stride) else {
        unreachable!()
    };
    let data = data.cast::<u8>();
    let mut outcome = vk::Result::SUCCESS;
    for (index, result) in results.iter().enumerate() {
        let mut values = match result {
            Some(values) => values.clone(),
            None => {
                outcome = vk::Result::NOT_READY;
                if !flags.contains(vk::QueryResultFlags::PARTIAL)
                    && !flags.contains(vk::QueryResultFlags::WITH_AVAILABILITY)
                {
                    continue;
                }
                // Partial results aren't available from the interface, but 0 is always a valid
                // intermediate result.
                Vec::new()
            }
        };
        if flags.contains(vk::QueryResultFlags::WITH_AVAILABILITY) {
            values.push(u64::from(result.is_some()));
        }
        let mut offset = index.wrapping_mul(stride);
        for value in values {
            if flags.contains(vk::QueryResultFlags::TYPE_64) {
                let bytes = value.to_ne_bytes();
                if offset + bytes.len() <= data_size {
                    // SAFETY: guaranteed by the caller.
                    unsafe {
                        core::ptr::copy_nonoverlapping(bytes.as_ptr(), data.add(offset), 8);
                    }
                }
                offset += bytes.len();
            } else {
                // Results that don't fit are truncated, as the specification requires.
                let bytes = (value & u64::from(u32::MAX)).to_ne_bytes();
                if offset + 4 <= data_size {
                    #[cfg(target_endian = "little")]
                    let bytes = &bytes[..4];
                    #[cfg(target_endian = "big")]
                    let bytes = &bytes[4..];
                    // SAFETY: guaranteed by the caller.
                    unsafe {
                        core::ptr::copy_nonoverlapping(bytes.as_ptr(), data.add(offset), 4);
                    }
                }
                offset += 4;
            }
        }
    }
    outcome
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkQueueSubmit(
    queue: vk::Queue,
    count: u32,
    submits: *const vk::SubmitInfo,
    fence: vk::Fence,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let queue = unsafe { handles::get::<Queue, _>(queue) };
    // SAFETY: guaranteed by the caller.
    let submits = unsafe { slice(submits, count) };
    let mut interface_submits = Vec::with_capacity(submits.len());
    for submit in submits {
        let mut wait_values: &[u64] = &[];
        let mut signal_values: &[u64] = &[];
        // SAFETY: guaranteed by the caller.
        for structure in unsafe { instance::chain(submit.p_next.cast_mut()) } {
            // SAFETY: guaranteed by the caller.
            if unsafe { (*structure).s_type } == vk::StructureType::TIMELINE_SEMAPHORE_SUBMIT_INFO {
                // SAFETY: the type of the structure is indicated by `s_type`.
                let info = unsafe { &*structure.cast::<vk::TimelineSemaphoreSubmitInfo>() };
                // SAFETY: guaranteed by the caller.
                unsafe {
                    wait_values = slice(
                        info.p_wait_semaphore_values,
                        info.wait_semaphore_value_count,
                    );
                    signal_values = slice(
                        info.p_signal_semaphore_values,
                        info.signal_semaphore_value_count,
                    );
                }
            }
        }

        // SAFETY: guaranteed by the caller.
        let wait_semaphores =
            unsafe { slice(submit.p_wait_semaphores, submit.wait_semaphore_count) }
                .iter()
                // SAFETY: guaranteed by the caller.
                .zip(unsafe { slice(submit.p_wait_dst_stage_mask, submit.wait_semaphore_count) })
                .enumerate()
                .map(|(index, (semaphore, stages))| vulkan::SemaphoreSubmitInfo {
                    // SAFETY: guaranteed by the caller.
                    semaphore: vulkan::Semaphore(
                        unsafe { handles::get::<Object, _>(*semaphore) }.id,
                    ),
                    value: wait_values.get(index).copied().unwrap_or(0),
                    stage_mask: vulkan::PipelineStageFlags(u64::from(stages.as_raw() & 0x1ffff)),
                })
                .collect::<Vec<_>>();
        // SAFETY: guaranteed by the caller.
        let signal_semaphores =
            unsafe { slice(submit.p_signal_semaphores, submit.signal_semaphore_count) }
                .iter()
                .enumerate()
                .map(|(index, semaphore)| vulkan::SemaphoreSubmitInfo {
                    // SAFETY: guaranteed by the caller.
                    semaphore: vulkan::Semaphore(
                        unsafe { handles::get::<Object, _>(*semaphore) }.id,
                    ),
                    value: signal_values.get(index).copied().unwrap_or(0),
                    // VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, as in `vkQueueSubmit`.
                    stage_mask: vulkan::PipelineStageFlags(0x10000),
                })
                .collect::<Vec<_>>();
        // SAFETY: guaranteed by the caller.
        let command_buffers =
            unsafe { slice(submit.p_command_buffers, submit.command_buffer_count) }
                .iter()
                // SAFETY: guaranteed by the caller.
                .map(|buffer| {
                    vulkan::CommandBuffer(unsafe { commands::command_buffer_id(*buffer) })
                })
                .collect::<Vec<_>>();
        interface_submits.push(vulkan::SubmitInfo {
            wait_semaphores,
            command_buffers,
            signal_semaphores,
        });
    }

    let result = request!(
        vulkan::QueueSubmitRequest {
            tag: (),
            device: vulkan::Device(queue.device),
            queue_family_index: queue.family_index,
            queue_index: queue.index,
            submits: interface_submits,
            // SAFETY: guaranteed by the caller.
            fence: unsafe { handles::get_or_null::<Object, _>(fence) }
                .map(|fence| vulkan::Fence(fence.id)),
        },
        QueueSubmitResponse::Success,
        |_response| ()
    );
    match result {
        Ok(()) => vk::Result::SUCCESS,
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkQueueWaitIdle(queue_handle: vk::Queue) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let queue = unsafe { handles::get::<Queue, _>(queue_handle) };
    // A fence submitted without any work is signaled once the work submitted before it is
    // finished.
    let fence = request!(
        vulkan::CreateFenceRequest {
            tag: (),
            device: vulkan::Device(queue.device),
            signaled: false,
        },
        CreateFenceResponse::FenceCreated,
        |response| response.fence.0
    );
    let fence = match fence {
        Ok(fence) => fence,
        Err(err) => return err,
    };
    let submitted = request!(
        vulkan::QueueSubmitRequest {
            tag: (),
            device: vulkan::Device(queue.device),
            queue_family_index: queue.family_index,
            queue_index: queue.index,
            submits: Vec::new(),
            fence: Some(vulkan::Fence(fence)),
        },
        QueueSubmitResponse::Success,
        |_response| ()
    );
    let mut encoded = Vec::new();
    vulkan::WaitForFencesRequest {
        tag: (),
        fences: alloc::vec![vulkan::Fence(fence)],
        wait_all: true,
        timeout: u64::MAX,
    }
    .encode_into(|bytes| encoded.extend_from_slice(bytes));
    let result = match submitted {
        Ok(()) => match crate::transport::send_request(&encoded) {
            Ok(response) => match vulkan::WaitForFencesResponse::decode(&response) {
                Ok(vulkan::WaitForFencesResponse::Success(_)) => vk::Result::SUCCESS,
                Ok(vulkan::WaitForFencesResponse::Error(error)) => {
                    crate::util::vk_result(error.result)
                }
                _ => vk::Result::ERROR_DEVICE_LOST,
            },
            Err(err) => err,
        },
        Err(err) => err,
    };
    crate::transport::destroy(fence);
    result
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkQueueBindSparse(
    _: vk::Queue,
    _: u32,
    _: *const vk::BindSparseInfo,
    _: vk::Fence,
) -> vk::Result {
    // Sparse resources aren't supported.
    panic!("vkQueueBindSparse isn't supported")
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetSemaphoreCounterValue(
    _: vk::Device,
    semaphore: vk::Semaphore,
    value: *mut u64,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let semaphore = unsafe { handles::get::<Object, _>(semaphore) };
    let result = request!(
        vulkan::GetSemaphoreCounterValueRequest {
            tag: (),
            semaphore: vulkan::Semaphore(semaphore.id),
        },
        GetSemaphoreCounterValueResponse::SemaphoreCounterValue,
        |response| response.value
    );
    match result {
        Ok(result) => {
            // SAFETY: guaranteed by the caller.
            unsafe { *value = result };
            vk::Result::SUCCESS
        }
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkSignalSemaphore(
    _: vk::Device,
    info: *const vk::SemaphoreSignalInfo,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let info = unsafe { &*info };
    let result = request!(
        vulkan::SignalSemaphoreRequest {
            tag: (),
            // SAFETY: guaranteed by the caller.
            semaphore: vulkan::Semaphore(unsafe { handles::get::<Object, _>(info.semaphore) }.id),
            value: info.value,
        },
        SignalSemaphoreResponse::Success,
        |_response| ()
    );
    match result {
        Ok(()) => vk::Result::SUCCESS,
        Err(err) => err,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkWaitSemaphores(
    _: vk::Device,
    info: *const vk::SemaphoreWaitInfo,
    timeout: u64,
) -> vk::Result {
    // SAFETY: guaranteed by the caller.
    let info = unsafe { &*info };
    // SAFETY: guaranteed by the caller.
    let semaphores = unsafe { slice(info.p_semaphores, info.semaphore_count) }
        .iter()
        // SAFETY: guaranteed by the caller.
        .zip(unsafe { slice(info.p_values, info.semaphore_count) })
        .map(|(semaphore, value)| vulkan::SemaphoreWait {
            // SAFETY: guaranteed by the caller.
            semaphore: vulkan::Semaphore(unsafe { handles::get::<Object, _>(*semaphore) }.id),
            value: *value,
        })
        .collect::<Vec<_>>();
    let mut encoded = Vec::new();
    vulkan::WaitSemaphoresRequest {
        tag: (),
        semaphores,
        wait_all: !info.flags.contains(vk::SemaphoreWaitFlags::ANY),
        timeout,
    }
    .encode_into(|bytes| encoded.extend_from_slice(bytes));
    let response = match crate::transport::send_request(&encoded) {
        Ok(response) => response,
        Err(err) => return err,
    };
    match vulkan::WaitSemaphoresResponse::decode(&response) {
        Ok(vulkan::WaitSemaphoresResponse::Success(_)) => vk::Result::SUCCESS,
        Ok(vulkan::WaitSemaphoresResponse::Timeout(_)) => vk::Result::TIMEOUT,
        Ok(vulkan::WaitSemaphoresResponse::Error(error)) => crate::util::vk_result(error.result),
        Err(_) => vk::Result::ERROR_DEVICE_LOST,
    }
}
