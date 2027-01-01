// Copyright 2026  Pierre Krieger

//! Gives access to the content of a vault of the `persistent-storage` interface to the programs that
//! use the `legacy-files` interface. Never terminates.
//!
//! All the users of this program see the same files. In order to give access to different vaults to
//! different programs, start this program multiple times.
//!
//! The program must be passed two command-line arguments, which are embedded in the Wasm binary when
//! it is built:
//!
//! - The ed25519 public key of the vault, in hexadecimal.
//! - The message of the vault. Messages that aren't UTF-8 aren't supported.
//!
//! The vault is stored on the machine that this program runs on, whose public key is obtained with the
//! `machine-id-public` interface.
//!
//! The vault is opened as soon as the `personal-data-access` interface lists it, and the signature is
//! obtained through this same interface. The requests of the users wait in the meantime. If the user
//! refuses, the requests fail, and the signature is asked for again the next time that a program that
//! uses this one starts, or that the list of vaults changes.
//!
//! See the [`files`] module for what is stored in the vault.

extern crate alloc;

mod dates;
mod files;
mod vault;

interface_bindings::interface_bindings_definitions_only!("../../interfaces/legacy-files.cddl");
interface_bindings::interface_bindings!("../../interfaces/machine-id-public.cddl");
interface_bindings::interface_bindings!("../../interfaces/persistent-storage.cddl");
interface_bindings::interface_bindings!("../../interfaces/personal-data-access.cddl");
interface_bindings::interface_bindings!("../../interfaces/realtime-clock.cddl");

use alloc::vec::Vec;
use files::Files;
use kernel_bindings::{DeliveryKind, Message};
use legacy_files::FailureReason;
use vault::PersistentStorage;

/// Identifier of the `list-vaults-request` that is waiting for an answer. The other requests all use
/// the identifier 0, as their response is received immediately.
const LIST_VAULTS_REQUEST_ID: u32 = 1;

/// Whether the vault is open.
enum State {
    /// The vault isn't in the list of vaults that can be opened. Contains the requests to answer once
    /// it is.
    Waiting(Vec<Message>),
    /// The vault is in the list, but couldn't be opened. Contains the reason to answer all the requests
    /// with.
    Failed(FailureReason),
    Open(Files<PersistentStorage>),
}

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [public_key, message] = &*args else {
        panic!("expected two arguments")
    };
    let Some(public_key) = Some(public_key)
        .filter(|public_key| public_key.is_ascii())
        .and_then(|public_key| {
            (0..public_key.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(public_key.get(index..index + 2)?, 16).ok())
                .collect::<Option<Vec<_>>>()
        })
        .and_then(|public_key| <[u8; 32]>::try_from(public_key).ok())
    else {
        panic!("invalid public key")
    };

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

    let mut state = State::Waiting(Vec::new());
    // See `Files::load`.
    let mut next_file_id = 0;

    personal_data_access::emit_list_vaults_request_with_id(
        LIST_VAULTS_REQUEST_ID,
        &personal_data_access::ListVaultsRequest {
            tag: (),
            known_version: None,
        },
    );

    loop {
        let delivery = kernel_bindings::next_message();
        // Set to `true` in order to try to open the vault.
        let mut must_open = false;
        // Messages to process afterwards.
        let mut requests = Vec::new();
        match &delivery.kind {
            DeliveryKind::Response { .. } => {
                let Ok(response) =
                    personal_data_access::ListVaultsResponse::decode(&delivery.content)
                else {
                    panic!("invalid response from the handler of `personal-data-access`")
                };
                personal_data_access::emit_list_vaults_request_with_id(
                    LIST_VAULTS_REQUEST_ID,
                    &personal_data_access::ListVaultsRequest {
                        tag: (),
                        known_version: Some(response.version),
                    },
                );
                let is_listed = response.vaults.iter().any(|vault| {
                    vault.public_key == public_key && vault.message == message.as_bytes()
                });
                match &state {
                    // Removing a vault from the list doesn't close it.
                    State::Open(_) => {}
                    State::Failed(_) if !is_listed => state = State::Waiting(Vec::new()),
                    State::Waiting(_) | State::Failed(_) => must_open = is_listed,
                }
            }
            DeliveryKind::UserConnected => must_open = matches!(state, State::Failed(_)),
            DeliveryKind::UserTerminated => match &mut state {
                State::Waiting(pending) => pending
                    .retain(|request| request.sender_public_key != delivery.sender_public_key),
                State::Failed(_) => {}
                State::Open(files) => {
                    files.user_terminated(&delivery.sender_public_key);
                    files.store_dates();
                }
            },
            DeliveryKind::Notification { .. } => {
                if let Ok(notification) =
                    legacy_files::CloseFileNotification::decode(&delivery.content)
                    && let State::Open(files) = &mut state
                {
                    files.close_file(&delivery.sender_public_key, notification.file.0);
                    files.store_dates();
                }
            }
            DeliveryKind::Request { .. } => requests.push(delivery),
            DeliveryKind::HandlerTerminated { .. } => {
                panic!("the handler of `personal-data-access` has terminated")
            }
        }

        // Processing a request can close the vault, in which case it must be opened again before trying
        // again.
        loop {
            if must_open {
                must_open = false;
                let new_state = open_vault(
                    machine_public_key,
                    public_key,
                    message.as_bytes(),
                    next_file_id,
                );
                if let State::Waiting(pending) = core::mem::replace(&mut state, new_state) {
                    requests.splice(0..0, pending);
                }
            }
            if requests.is_empty() {
                break;
            }
            let request = requests.remove(0);
            let DeliveryKind::Request { id, .. } = request.kind else {
                // Only requests are added to the list.
                unreachable!()
            };
            let outcome = match &mut state {
                State::Waiting(pending) => {
                    pending.push(request);
                    continue;
                }
                State::Failed(reason) => Err(files::Error::Failure(reason.clone())),
                State::Open(files) => {
                    let outcome = process(files, &request);
                    next_file_id = files.next_id();
                    outcome
                }
            };
            let response = match outcome {
                Ok(Some(response)) => response,
                // Invalid messages are never answered, as the interface doesn't have any corresponding
                // error.
                Ok(None) => continue,
                Err(files::Error::VaultNotOpen) => {
                    // The disk has been disconnected. Opening the vault waits until it is connected again.
                    requests.insert(0, request);
                    must_open = true;
                    continue;
                }
                Err(files::Error::Failure(reason)) => {
                    let mut response = Vec::new();
                    legacy_files::Failure { tag: (), reason }
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                    response
                }
            };
            kernel_bindings::respond(&request.sender_public_key, id, &response);
            if let State::Open(files) = &mut state {
                files.store_dates();
            }
        }
    }
}

/// Opens the vault, and returns the new state. Waits for as long as the user hasn't made a decision or
/// the disk isn't connected.
///
/// Must only be called if the vault isn't open, or if it has been closed by the handler.
fn open_vault(
    machine_public_key: [u8; 32],
    public_key: [u8; 32],
    message: &[u8],
    next_file_id: u64,
) -> State {
    loop {
        persistent_storage::emit_open_vault_request_with_id(
            0,
            &persistent_storage::OpenVaultRequest {
                tag: (),
                machine_public_key,
                public_key,
                message,
            },
        );
        let Ok(Ok(persistent_storage::OpenVaultResponse::VaultOpened(
            persistent_storage::VaultOpened {
                vault: persistent_storage::Vault(vault),
                challenge,
                ..
            },
        ))) = kernel_bindings::next_response(0)
            .as_deref()
            .map(persistent_storage::OpenVaultResponse::decode)
        else {
            panic!("no valid response from the handler of `persistent-storage`")
        };

        personal_data_access::emit_sign_challenge_request_with_id(
            0,
            &personal_data_access::SignChallengeRequest {
                tag: (),
                vault: personal_data_access::Vault {
                    public_key,
                    message,
                },
                challenge,
            },
        );
        let Ok(Ok(response)) = kernel_bindings::next_response(0)
            .as_deref()
            .map(personal_data_access::SignChallengeResponse::decode)
        else {
            panic!("no valid response from the handler of `personal-data-access`")
        };
        let failure = match response {
            personal_data_access::SignChallengeResponse::ChallengeSigned(response) => {
                persistent_storage::emit_unlock_vault_request_with_id(
                    0,
                    &persistent_storage::UnlockVaultRequest {
                        tag: (),
                        vault: persistent_storage::Vault(vault),
                        signature: response.signature,
                    },
                );
                let Ok(Ok(response)) = kernel_bindings::next_response(0)
                    .as_deref()
                    .map(persistent_storage::UnlockVaultResponse::decode)
                else {
                    panic!("no valid response from the handler of `persistent-storage`")
                };
                if matches!(
                    response,
                    persistent_storage::UnlockVaultResponse::VaultUnlocked(_)
                ) {
                    match Files::load(PersistentStorage { vault }, next_file_id) {
                        Ok(files) => return State::Open(files),
                        // The disk has already been disconnected again.
                        Err(files::Error::VaultNotOpen) => continue,
                        Err(files::Error::Failure(_)) => {}
                    }
                }
                State::Failed(FailureReason::OtherFailure(legacy_files::OtherFailure {
                    tag: (),
                }))
            }
            personal_data_access::SignChallengeResponse::SignatureRefused(_) => {
                State::Failed(FailureReason::AccessRefused(legacy_files::AccessRefused {
                    tag: (),
                }))
            }
            // The vault has been removed from the list in the meantime.
            personal_data_access::SignChallengeResponse::VaultNotFound(_) => {
                State::Waiting(Vec::new())
            }
        };
        persistent_storage::emit_close_vault_notification(
            &persistent_storage::CloseVaultNotification {
                tag: (),
                vault: persistent_storage::Vault(vault),
            },
        );
        return failure;
    }
}

/// Processes a request, and returns the encoded response, or `None` if the request is invalid.
fn process(
    files: &mut Files<PersistentStorage>,
    request: &Message,
) -> Result<Option<Vec<u8>>, files::Error> {
    let user = &request.sender_public_key;
    let content = &*request.content;
    let mut response = Vec::new();
    let mut out = |bytes: &[u8]| response.extend_from_slice(bytes);

    if let Ok(request) = legacy_files::OpenFileRequest::decode(content) {
        let file = files.open_file(
            user,
            &request.path.0,
            match request.existing {
                legacy_files::OpenFileRequestExisting::Keep(_) => files::Existing::Keep,
                legacy_files::OpenFileRequestExisting::Truncate(_) => files::Existing::Truncate,
                legacy_files::OpenFileRequestExisting::Fail(_) => files::Existing::Fail,
            },
            request.create,
            realtime_now(),
        )?;
        legacy_files::FileOpened {
            tag: (),
            file: legacy_files::File(file),
        }
        .encode_into(&mut out);
    } else if let Ok(request) = legacy_files::ReadRequest::decode(content) {
        legacy_files::FileContent {
            tag: (),
            data: &files.read(user, request.file.0, request.offset, request.length)?,
        }
        .encode_into(&mut out);
    } else if let Ok(request) = legacy_files::WriteRequest::decode(content) {
        legacy_files::DataWritten {
            tag: (),
            end: files.write(
                user,
                request.file.0,
                request.offset,
                request.data,
                realtime_now(),
            )?,
        }
        .encode_into(&mut out);
    } else if let Ok(request) = legacy_files::GetFileMetadataRequest::decode(content) {
        encode_metadata(&files.file_metadata(user, request.file.0)?).encode_into(&mut out);
    } else if let Ok(request) = legacy_files::GetMetadataRequest::decode(content) {
        encode_metadata(&files.metadata(&request.path.0)?).encode_into(&mut out);
    } else if let Ok(request) = legacy_files::ListDirectoryRequest::decode(content) {
        let entries = files.list_directory_unordered(&request.path.0)?;
        legacy_files::DirectoryContent {
            tag: (),
            entries: entries
                .iter()
                .map(|(name, metadata)| legacy_files::DirectoryEntry {
                    name,
                    metadata: encode_metadata(metadata),
                })
                .collect::<Vec<_>>(),
        }
        .encode_into(&mut out);
    } else {
        if let Ok(request) = legacy_files::ResizeRequest::decode(content) {
            files.resize(
                user,
                request.file.0,
                request.size,
                request.only_grow,
                realtime_now(),
            )?;
        } else if let Ok(request) = legacy_files::SetFileDateRequest::decode(content) {
            let date = request.modified.map_or_else(realtime_now, |date| date.0);
            files.set_file_date(user, request.file.0, date)?;
        } else if let Ok(request) = legacy_files::SetDateRequest::decode(content) {
            let date = request.modified.map_or_else(realtime_now, |date| date.0);
            files.set_date(&request.path.0, date)?;
        } else if let Ok(request) = legacy_files::CreateDirectoryRequest::decode(content) {
            files.create_directory(&request.path.0, realtime_now())?;
        } else if let Ok(request) = legacy_files::RemoveFileRequest::decode(content) {
            files.remove(&request.path.0, false, realtime_now())?;
        } else if let Ok(request) = legacy_files::RemoveDirectoryRequest::decode(content) {
            files.remove(&request.path.0, true, realtime_now())?;
        } else if let Ok(request) = legacy_files::RenameRequest::decode(content) {
            files.rename(&request.old_path.0, &request.new_path.0, realtime_now())?;
        } else if legacy_files::FlushRequest::decode(content).is_ok() {
            files.flush()?;
        } else {
            return Ok(None);
        }
        legacy_files::Success { tag: () }.encode_into(&mut out);
    }
    Ok(Some(response))
}

/// Converts information about a file or directory to what the interface uses.
fn encode_metadata(metadata: &files::Metadata) -> legacy_files::Metadata {
    match metadata.file_size {
        Some(size) => legacy_files::Metadata::FileMetadata(legacy_files::FileMetadata {
            tag: (),
            size,
            modified: legacy_files::Date(metadata.modified),
        }),
        None => legacy_files::Metadata::DirectoryMetadata(legacy_files::DirectoryMetadata {
            tag: (),
            modified: legacy_files::Date(metadata.modified),
        }),
    }
}

/// Returns the current date, in nanoseconds since 1970-01-01 00:00:00 TAI.
fn realtime_now() -> u64 {
    realtime_clock::emit_realtime_now_request_with_id(
        0,
        &realtime_clock::RealtimeNowRequest { tag: () },
    );
    let Ok(Ok(response)) = kernel_bindings::next_response(0)
        .as_deref()
        .map(realtime_clock::RealtimeNowResponse::decode)
    else {
        // The system never terminates and always sends valid responses.
        unreachable!()
    };
    response.nanoseconds
}
