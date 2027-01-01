// Copyright 2026  Pierre Krieger

//! Decides which program owns which part of a filesystem. Never terminates.
//!
//! Programs don't access the filesystem directly. They instead use interfaces that each have a
//! specific purpose, and that this program handles on top of the `files-disks` interface. They are
//! `cache`, see the [`storage`] module, and `persistent-storage`, see the [`vaults`] module.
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
//! cache doesn't store anything, and the requests that unlock a vault wait. Disconnecting it closes all
//! the unlocked vaults.
//!
//! The requests on the `files-disks` interface are sent one by one, as they are about the same disk
//! and are thus not processed in parallel.
//!
//! Only the disks of the machine that this program runs on are supported, and the public key of this
//! machine is obtained with the `machine-id-public` interface.

extern crate alloc;

mod filesystem;
mod storage;
mod vaults;

interface_bindings::interface_bindings_definitions_only!("../../interfaces/cache.cddl");
interface_bindings::interface_bindings!("../../interfaces/files-disks.cddl");
interface_bindings::interface_bindings!("../../interfaces/machine-id-public.cddl");
interface_bindings::interface_bindings_definitions_only!(
    "../../interfaces/persistent-storage.cddl"
);
interface_bindings::interface_bindings!("../../interfaces/random.cddl");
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

    // Answered immediately.
    machine_id_public::emit_public_key_request_with_id(
        0,
        &machine_id_public::PublicKeyRequest { tag: () },
    );
    let Ok(Ok(machine_id_public::PublicKeyResponse {
        tag: (),
        public_key: machine_public_key,
    })) = kernel_bindings::next_response(0)
        .as_deref()
        .map(machine_id_public::PublicKeyResponse::decode)
    else {
        panic!("no valid response from the handler of `machine-id-public`")
    };

    let mut storage = storage::Storage::new(directory.clone(), max_cache_size);
    let mut vaults = vaults::Vaults::new(directory);
    // Identifier of the filesystem that `storage` and `vaults` use.
    let mut filesystem_id = None;
    // Requests to unlock a vault that are waiting for the filesystem to be connected. Contains the
    // sender and the identifier of the request, and the vault. Always empty if `filesystem_id` is
    // `Some`.
    let mut pending_unlocks = Vec::<([u8; 32], u32, u64)>::new();

    files_disks::emit_list_disks_request_with_id(
        LIST_DISKS_REQUEST_ID,
        &files_disks::ListDisksRequest {
            tag: (),
            machine_public_key,
            known_version: None,
        },
    );

    loop {
        let message = kernel_bindings::next_message();
        let user = message.sender_public_key;
        match message.kind {
            DeliveryKind::Response { .. } => {
                let response = match files_disks::ListDisksResponse::decode(&message.content) {
                    Ok(files_disks::ListDisksResponse::DisksList(response)) => response,
                    Ok(files_disks::ListDisksResponse::UnknownMachine(_)) => {
                        panic!("the system and the handler of `machine-id-public` disagree")
                    }
                    // The system always sends valid responses.
                    Err(_) => unreachable!(),
                };
                files_disks::emit_list_disks_request_with_id(
                    LIST_DISKS_REQUEST_ID,
                    &files_disks::ListDisksRequest {
                        tag: (),
                        machine_public_key,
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
                        vaults.set_filesystem(new_id.map(|id| FilesDisks { filesystem: id }));
                        if new_id.is_some() {
                            for (user, id, vault) in pending_unlocks.drain(..) {
                                let outcome = vaults.finish_unlock_vault(&user, vault);
                                respond_unlock_vault(&user, id, outcome);
                            }
                        }
                    }
                }
            }
            // The content is the interface that the user uses. A program that uses both interfaces is
            // notified twice.
            DeliveryKind::UserConnected if message.content == cache::HASH => {
                storage.user_connected(user);
            }
            DeliveryKind::UserConnected => vaults.user_connected(user),
            DeliveryKind::UserTerminated if message.content == cache::HASH => {
                storage.user_terminated(&user);
            }
            DeliveryKind::UserTerminated => {
                pending_unlocks.retain(|(sender, ..)| *sender != user);
                vaults.user_terminated(&user);
            }
            DeliveryKind::Request { id, interface } if interface == cache::HASH => {
                let mut response = Vec::new();
                if let Ok(request) = cache::GetRequest::decode(&message.content) {
                    let value = if request.machine_public_key == machine_public_key {
                        storage.get(&user, request.key, monotonic_now())
                    } else {
                        None
                    };
                    cache::GetResponse {
                        tag: (),
                        value: value.as_deref(),
                    }
                    .encode_into(|bytes| response.extend_from_slice(bytes));
                } else if let Ok(request) = cache::SetRequest::decode(&message.content) {
                    if request.machine_public_key == machine_public_key {
                        storage.set(
                            &user,
                            request.key,
                            request.value,
                            request.expiration,
                            monotonic_now(),
                        );
                    }
                    cache::SetResponse { tag: () }
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                } else {
                    // Invalid messages are never answered, as the interface doesn't have any error.
                    continue;
                }
                kernel_bindings::respond(&user, id, &response);
            }
            DeliveryKind::Request { id, .. } => {
                let mut response = Vec::new();
                let mut out = |bytes: &[u8]| response.extend_from_slice(bytes);
                let content = &*message.content;
                // If `Err`, the request is answered with `failure`. Otherwise, `out` has been called.
                let outcome = if let Ok(request) =
                    persistent_storage::OpenVaultRequest::decode(content)
                {
                    if request.machine_public_key == machine_public_key {
                        let challenge = random_challenge();
                        let vault = vaults.open_vault(
                            &user,
                            request.public_key,
                            request.message.to_vec(),
                            challenge,
                        );
                        persistent_storage::VaultOpened {
                            tag: (),
                            vault: persistent_storage::Vault(vault),
                            challenge,
                        }
                        .encode_into(&mut out);
                    } else {
                        persistent_storage::UnknownMachine { tag: () }.encode_into(&mut out);
                    }
                    Ok(())
                } else if let Ok(request) = persistent_storage::UnlockVaultRequest::decode(content)
                {
                    match vaults.unlock_vault(&user, request.vault.0, &request.signature) {
                        Err(vaults::UnlockVaultError::WaitingForFilesystem) => {
                            pending_unlocks.push((user, id, request.vault.0));
                        }
                        outcome => respond_unlock_vault(&user, id, outcome),
                    }
                    continue;
                } else if let Ok(request) =
                    persistent_storage::ListDirectoryRequest::decode(content)
                {
                    vaults
                        .list_directory_by_name(&user, request.vault.0, &request.path.0)
                        .map(|entries| {
                            persistent_storage::DirectoryContent { tag: (), entries }
                                .encode_into(&mut out);
                        })
                } else if let Ok(request) = persistent_storage::GetEntryRequest::decode(content) {
                    vaults
                        .entry(&user, request.vault.0, &request.path.0)
                        .map(|entry| entry.encode_into(&mut out))
                } else if let Ok(request) = persistent_storage::ReadFileRequest::decode(content) {
                    vaults
                        .read_file(
                            &user,
                            request.vault.0,
                            &request.path.0,
                            request.offset,
                            request.length,
                        )
                        .map(|data| {
                            persistent_storage::FileContent {
                                tag: (),
                                data: &data,
                            }
                            .encode_into(&mut out);
                        })
                } else if let Ok(request) = persistent_storage::OpenWriterRequest::decode(content) {
                    vaults
                        .open_writer(&user, request.vault.0, &request.path.0)
                        .map(|vaults::OpenedWriter { writer, size }| {
                            persistent_storage::WriterOpened {
                                tag: (),
                                writer: persistent_storage::Writer(writer),
                                size,
                            }
                            .encode_into(&mut out);
                        })
                } else {
                    if let Ok(request) = persistent_storage::FlushRequest::decode(content) {
                        vaults.flush(&user, request.vault.0)
                    } else if let Ok(request) =
                        persistent_storage::CreateDirectoryRequest::decode(content)
                    {
                        vaults.create_directory(&user, request.vault.0, &request.path.0)
                    } else if let Ok(request) = persistent_storage::RemoveRequest::decode(content) {
                        vaults.remove(&user, request.vault.0, &request.path.0)
                    } else if let Ok(request) = persistent_storage::RenameRequest::decode(content) {
                        vaults.rename(
                            &user,
                            request.vault.0,
                            &request.old_path.0,
                            &request.new_path.0,
                            request.replace,
                        )
                    } else if let Ok(request) = persistent_storage::WriteRequest::decode(content) {
                        vaults.write(&user, request.writer.0, request.offset, request.data)
                    } else if let Ok(request) = persistent_storage::ResizeRequest::decode(content) {
                        vaults.resize(&user, request.writer.0, request.size)
                    } else {
                        // Invalid messages are never answered, as the interface doesn't have any
                        // corresponding error.
                        continue;
                    }
                    .map(|()| persistent_storage::Success { tag: () }.encode_into(&mut out))
                };
                if let Err(reason) = outcome {
                    persistent_storage::Failure { tag: (), reason }.encode_into(&mut out);
                }
                kernel_bindings::respond(&user, id, &response);
            }
            // The `cache` interface doesn't have any notification.
            DeliveryKind::Notification { .. } => {
                if let Ok(notification) =
                    persistent_storage::CloseVaultNotification::decode(&message.content)
                {
                    vaults.close_vault(&user, notification.vault.0);
                    // There is at most one, as the other ones have already been refused.
                    if let Some(index) = pending_unlocks
                        .iter()
                        .position(|(u, _, vault)| *u == user && *vault == notification.vault.0)
                    {
                        let (_, id, _) = pending_unlocks.remove(index);
                        respond_unlock_vault(&user, id, Err(vaults::UnlockVaultError::NotOpen));
                    }
                } else if let Ok(notification) =
                    persistent_storage::CloseWriterNotification::decode(&message.content)
                {
                    vaults.close_writer(&user, notification.writer.0);
                }
            }
            // The system never terminates.
            DeliveryKind::HandlerTerminated { .. } => unreachable!(),
        }
    }
}

/// Answers a request to unlock a vault.
///
/// # Panic
///
/// Panics if `outcome` is [`vaults::UnlockVaultError::WaitingForFilesystem`].
fn respond_unlock_vault(user: &[u8; 32], id: u32, outcome: Result<(), vaults::UnlockVaultError>) {
    let mut response = Vec::new();
    match outcome {
        Ok(()) => persistent_storage::UnlockVaultResponse::VaultUnlocked(
            persistent_storage::VaultUnlocked { tag: () },
        ),
        Err(vaults::UnlockVaultError::NotOpen) => {
            persistent_storage::UnlockVaultResponse::VaultNotOpen(
                persistent_storage::VaultNotOpen { tag: () },
            )
        }
        Err(vaults::UnlockVaultError::AlreadyUnlocked) => {
            persistent_storage::UnlockVaultResponse::VaultAlreadyUnlocked(
                persistent_storage::VaultAlreadyUnlocked { tag: () },
            )
        }
        Err(vaults::UnlockVaultError::InvalidSignature) => {
            persistent_storage::UnlockVaultResponse::InvalidSignature(
                persistent_storage::InvalidSignature { tag: () },
            )
        }
        Err(vaults::UnlockVaultError::LoadFailed) => {
            persistent_storage::UnlockVaultResponse::UnlockVaultFailure(
                persistent_storage::UnlockVaultFailure { tag: () },
            )
        }
        Err(vaults::UnlockVaultError::WaitingForFilesystem) => {
            panic!("the request can't be answered yet")
        }
    }
    .encode_into(|bytes| response.extend_from_slice(bytes));
    kernel_bindings::respond(user, id, &response);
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

/// Returns random bytes generated by a cryptographically secure random number generator.
fn random_challenge() -> [u8; 32] {
    random::emit_generate_request_with_id(
        0,
        &random::GenerateRequest {
            tag: (),
            length: 32,
        },
    );
    let Ok(response) = kernel_bindings::next_response(0) else {
        // The system never terminates.
        unreachable!()
    };
    let Ok(challenge) = random::GenerateResponse::decode(&response)
        .map_err(|_| ())
        .and_then(|response| <[u8; 32]>::try_from(response.data).map_err(|_| ()))
    else {
        // The system always sends valid responses, that contain the number of bytes asked for.
        unreachable!()
    };
    challenge
}
