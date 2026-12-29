// Copyright 2026  Pierre Krieger

//! Decides which program owns which part of a filesystem. Never terminates.
//!
//! Programs don't access the filesystem directly. They instead use interfaces that each have a
//! specific purpose, and that this program handles on top of the `files-disks` interface. The only
//! one at the moment is `cache`. See the [`storage`] module.
//!
//! The program must be passed three command-line arguments, which are embedded in the Wasm binary
//! when it is built:
//!
//! - The UUID of the filesystem to use, in lowercase hexadecimal. This is the value of the `uuid` field of the
//!   `files-disks` interface.
//! - The path of the directory of this filesystem where to store everything, whose components are
//!   separated with `/`. It is created if it doesn't exist. Must not be used by another instance of
//!   this program.
//! - The maximum size in bytes of all the files of the cache together.
//!
//! The filesystem can be connected and disconnected at any time. As long as it isn't connected, the
//! cache doesn't store anything.
//!
//! The requests on the `files-disks` interface are sent one by one, as they are about the same disk
//! and are thus not processed in parallel.

extern crate alloc;

mod filesystem;
mod storage;

interface_bindings::interface_bindings_definitions_only!("../../interfaces/cache.cddl");
interface_bindings::interface_bindings!("../../interfaces/files-disks.cddl");
interface_bindings::interface_bindings!("../../interfaces/timer.cddl");

use alloc::{format, string::String, vec::Vec};
use filesystem::FilesDisks;
use kernel_bindings::DeliveryKind;

/// Identifier of the `list-disks-request` that is waiting for an answer. The other requests all use
/// the identifier 0, as their response is received immediately.
const LIST_DISKS_REQUEST_ID: u32 = 1;

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [uuid, directory, max_cache_size] = &*args else {
        panic!("expected three arguments")
    };
    let directory = directory.split('/').map(String::from).collect::<Vec<_>>();
    let max_cache_size = max_cache_size
        .parse::<u64>()
        .unwrap_or_else(|err| panic!("invalid maximum size: {err}"));

    let mut storage = storage::Storage::new(directory, max_cache_size);
    // Identifier of the filesystem that `storage` uses.
    let mut filesystem_id = None;

    files_disks::emit_list_disks_request_with_id(
        LIST_DISKS_REQUEST_ID,
        &files_disks::ListDisksRequest {
            tag: (),
            known_version: None,
        },
    );

    loop {
        let message = kernel_bindings::next_message();
        let user = message.sender_public_key;
        match message.kind {
            DeliveryKind::Response { .. } => {
                let Ok(response) = files_disks::ListDisksResponse::decode(&message.content) else {
                    // The system always sends valid responses.
                    unreachable!()
                };
                files_disks::emit_list_disks_request_with_id(
                    LIST_DISKS_REQUEST_ID,
                    &files_disks::ListDisksRequest {
                        tag: (),
                        known_version: Some(response.version),
                    },
                );

                let candidates = response
                    .disks
                    .iter()
                    .filter_map(|disk| disk.medium.as_ref())
                    .flat_map(|medium| {
                        medium
                            .partitions
                            .iter()
                            .map(|partition| &partition.filesystem)
                            .chain([&medium.filesystem])
                    })
                    .flatten()
                    .filter(|filesystem| {
                        filesystem.is_supported
                            && filesystem
                                .uuid
                                .iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect::<String>()
                                == *uuid
                    })
                    .map(|filesystem| filesystem.id)
                    .collect::<Vec<_>>();
                // Multiple filesystems can have the same UUID if a disk has been copied. Keep using
                // the same one.
                if filesystem_id.is_none_or(|id| !candidates.contains(&id)) {
                    let new_id = candidates.first().copied();
                    if new_id != filesystem_id {
                        filesystem_id = new_id;
                        storage.set_filesystem(new_id.map(|id| FilesDisks { filesystem: id }));
                    }
                }
            }
            DeliveryKind::UserConnected => storage.user_connected(user),
            DeliveryKind::UserTerminated => storage.user_terminated(&user),
            DeliveryKind::Request { id, .. } => {
                let mut response = Vec::new();
                if let Ok(request) = cache::GetRequest::decode(&message.content) {
                    let value = storage.get(&user, request.key, monotonic_now());
                    cache::GetResponse {
                        tag: (),
                        value: value.as_deref(),
                    }
                    .encode_into(|bytes| response.extend_from_slice(bytes));
                } else if let Ok(request) = cache::SetRequest::decode(&message.content) {
                    storage.set(
                        &user,
                        request.key,
                        request.value,
                        request.expiration,
                        monotonic_now(),
                    );
                    cache::SetResponse { tag: () }
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                } else {
                    // Invalid messages are never answered, as the interface doesn't have any error.
                    continue;
                }
                kernel_bindings::respond(&user, id, &response);
            }
            // The interface doesn't have any notification.
            DeliveryKind::Notification { .. } => {}
            // The system never terminates.
            DeliveryKind::HandlerTerminated { .. } => unreachable!(),
        }
    }
}

/// Returns the current value of the monotonic clock, in nanoseconds.
fn monotonic_now() -> u64 {
    timer::emit_monotonic_now_request_with_id(0, &timer::MonotonicNowRequest { tag: () });
    let Ok(Ok(response)) = kernel_bindings::next_response(0)
        .as_deref()
        .map(timer::MonotonicNowResponse::decode)
    else {
        // The system never terminates and always sends valid responses.
        unreachable!()
    };
    response.nanoseconds
}
