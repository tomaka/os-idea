// Copyright 2026  Pierre Krieger

//! Usage of the `persistent-storage` interface.
//!
//! In all the functions of this module, a vault is designated by the names of its two directories
//! (see [`AvailableVault::user_directory_name`] and [`AvailableVault::directory_name`]), and paths
//! are relative to the vault. The functions panic on targets other than Wasm.

use crate::{Errno, personal_data};
use alloc::{borrow::ToOwned as _, collections::BTreeMap, string::String, vec::Vec};

interface_bindings::interface_bindings!("../interfaces/persistent-storage.cddl");

/// Vaults that the program has opened.
pub struct Vaults {
    /// For each vault that is unlocked, its identifier in the messages. Vaults are opened the first
    /// time that their content is accessed, and are never closed.
    unlocked: BTreeMap<[String; 2], u64>,
    /// Files being written, indexed by the identifier of the writer.
    writers: BTreeMap<u64, Writer>,
}

/// See [`Vaults::writers`].
struct Writer {
    vault: [String; 2],
    /// Never changes, as a file that has a writer can't be moved.
    path: Vec<String>,
    /// Current size of the file.
    size: u64,
    /// Number of times that [`Vaults::release_writer`] must be called before the writer is closed.
    /// Never 0.
    users: usize,
}

/// What is found at a path. Contains the size if it is a file.
pub enum Entry {
    File(u64),
    Directory,
}

impl Vaults {
    /// Initially, no vault is open.
    #[inline]
    pub fn new() -> Self {
        Vaults {
            unlocked: BTreeMap::new(),
            writers: BTreeMap::new(),
        }
    }

    /// Unlocks a vault if necessary, sends a request that concerns it by calling `send` with the
    /// vault, and returns the encoded response. `send` must use the identifier 0.
    ///
    /// Returns an error if the response is a `failure`.
    fn request(
        &mut self,
        vault: [&str; 2],
        send: impl Fn(persistent_storage::Vault),
    ) -> Result<Vec<u8>, Errno> {
        let key = vault.map(String::from);
        loop {
            let already_unlocked = self.unlocked.get(&key).copied();
            let id = match already_unlocked {
                Some(id) => id,
                None => {
                    let available = personal_data::list_vaults_unordered()?
                        .into_iter()
                        .find(|available| {
                            [available.user_directory_name(), available.directory_name()] == key
                        })
                        .ok_or(Errno::NOENT)?;

                    persistent_storage::emit_open_vault_request_with_id(
                        0,
                        &persistent_storage::OpenVaultRequest {
                            tag: (),
                            public_key: available.public_key,
                            message: &available.message,
                        },
                    );
                    let response = kernel_bindings::next_response(0).map_err(|_| Errno::IO)?;
                    let persistent_storage::OpenVaultResponse {
                        vault: persistent_storage::Vault(id),
                        challenge,
                        ..
                    } = persistent_storage::OpenVaultResponse::decode(&response)
                        .map_err(|_| Errno::IO)?;

                    let outcome = match personal_data::sign_challenge(&available, challenge) {
                        Ok(signature) => {
                            persistent_storage::emit_unlock_vault_request_with_id(
                                0,
                                &persistent_storage::UnlockVaultRequest {
                                    tag: (),
                                    vault: persistent_storage::Vault(id),
                                    signature,
                                },
                            );
                            let response =
                                kernel_bindings::next_response(0).map_err(|_| Errno::IO)?;
                            match persistent_storage::UnlockVaultResponse::decode(&response) {
                                Ok(persistent_storage::UnlockVaultResponse::VaultUnlocked(_)) => {
                                    Ok(())
                                }
                                Ok(persistent_storage::UnlockVaultResponse::InvalidSignature(
                                    _,
                                )) => Err(Errno::ACCES),
                                _ => Err(Errno::IO),
                            }
                        }
                        Err(err) => Err(err),
                    };
                    if let Err(err) = outcome {
                        persistent_storage::emit_close_vault_notification(
                            &persistent_storage::CloseVaultNotification {
                                tag: (),
                                vault: persistent_storage::Vault(id),
                            },
                        );
                        return Err(err);
                    }
                    self.unlocked.insert(key.clone(), id);
                    id
                }
            };

            send(persistent_storage::Vault(id));
            match next_response() {
                Err(persistent_storage::FailureReason::VaultNotOpen(_)) => {
                    // The handler has closed the vault because the disk has been disconnected.
                    self.unlocked.remove(&key);
                    self.writers.retain(|_, writer| writer.vault != key);
                    // Only try again if the vault might have been closed a long time ago.
                    if already_unlocked.is_none() {
                        return Err(Errno::IO);
                    }
                }
                outcome => return outcome.map_err(failure_to_errno),
            }
        }
    }

    /// Returns what is found at the given path.
    pub fn entry(&mut self, vault: [&str; 2], path: &[&str]) -> Result<Entry, Errno> {
        // This avoids sending a request every time that the size of a file being written is asked for.
        if let Some(writer) = self
            .writers
            .values()
            .find(|writer| writer.vault == vault && writer.path == path)
        {
            return Ok(Entry::File(writer.size));
        }

        let response = self.request(vault, |vault| {
            persistent_storage::emit_get_entry_request_with_id(
                0,
                &persistent_storage::GetEntryRequest {
                    tag: (),
                    vault,
                    path: persistent_storage::Path(path.to_vec()),
                },
            );
        })?;
        match persistent_storage::GetEntryResponse::decode(&response) {
            Ok(persistent_storage::GetEntryResponse::File(file)) => Ok(Entry::File(file.size)),
            Ok(persistent_storage::GetEntryResponse::Directory(_)) => Ok(Entry::Directory),
            _ => Err(Errno::IO),
        }
    }

    /// Returns the name of everything that a directory contains, and whether it is a directory, in no
    /// particular order.
    pub fn list_directory_unordered(
        &mut self,
        vault: [&str; 2],
        path: &[&str],
    ) -> Result<Vec<(String, bool)>, Errno> {
        let response = self.request(vault, |vault| {
            persistent_storage::emit_list_directory_request_with_id(
                0,
                &persistent_storage::ListDirectoryRequest {
                    tag: (),
                    vault,
                    path: persistent_storage::Path(path.to_vec()),
                },
            );
        })?;
        let content =
            persistent_storage::DirectoryContent::decode(&response).map_err(|_| Errno::IO)?;
        Ok(content
            .entries
            .into_iter()
            .map(|entry| {
                (
                    entry.name.to_owned(),
                    matches!(entry.kind, persistent_storage::EntryKind::Directory(_)),
                )
            })
            .collect::<Vec<_>>())
    }

    /// Creates an empty directory.
    pub fn create_directory(&mut self, vault: [&str; 2], path: &[&str]) -> Result<(), Errno> {
        self.request(vault, |vault| {
            persistent_storage::emit_create_directory_request_with_id(
                0,
                &persistent_storage::CreateDirectoryRequest {
                    tag: (),
                    vault,
                    path: persistent_storage::Path(path.to_vec()),
                },
            );
        })
        .map(|_| ())
    }

    /// Removes a file or an empty directory.
    pub fn remove(&mut self, vault: [&str; 2], path: &[&str]) -> Result<(), Errno> {
        self.request(vault, |vault| {
            persistent_storage::emit_remove_request_with_id(
                0,
                &persistent_storage::RemoveRequest {
                    tag: (),
                    vault,
                    path: persistent_storage::Path(path.to_vec()),
                },
            );
        })
        .map(|_| ())
    }

    /// Moves a file or directory within a vault, replacing what is found at the new path.
    pub fn rename(
        &mut self,
        vault: [&str; 2],
        old_path: &[&str],
        new_path: &[&str],
    ) -> Result<(), Errno> {
        self.request(vault, |vault| {
            persistent_storage::emit_rename_request_with_id(
                0,
                &persistent_storage::RenameRequest {
                    tag: (),
                    vault,
                    old_path: persistent_storage::Path(old_path.to_vec()),
                    new_path: persistent_storage::Path(new_path.to_vec()),
                    replace: true,
                },
            );
        })
        .map(|_| ())
    }

    /// Reads a part of a file. Returns less than `len` bytes only if the end of the file is reached.
    ///
    /// `len` must not be more than 16 MiB.
    pub fn read_file(
        &mut self,
        vault: [&str; 2],
        path: &[&str],
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, Errno> {
        let response = self.request(vault, |vault| {
            persistent_storage::emit_read_file_request_with_id(
                0,
                &persistent_storage::ReadFileRequest {
                    tag: (),
                    vault,
                    path: persistent_storage::Path(path.to_vec()),
                    offset,
                    length: u64::try_from(len).unwrap_or_else(|_| unreachable!()),
                },
            );
        })?;
        match persistent_storage::FileContent::decode(&response) {
            Ok(content) if content.data.len() <= len => Ok(content.data.to_vec()),
            _ => Err(Errno::IO),
        }
    }

    /// Waits until everything that has been written to a vault is physically stored. Does nothing if
    /// the vault hasn't been unlocked, as the program then can't have modified it.
    pub fn flush(&mut self, vault: [&str; 2]) -> Result<(), Errno> {
        if !self.unlocked.contains_key(&vault.map(String::from)) {
            return Ok(());
        }
        self.request(vault, |vault| {
            persistent_storage::emit_flush_request_with_id(
                0,
                &persistent_storage::FlushRequest { tag: (), vault },
            );
        })
        .map(|_| ())
    }

    /// Makes it possible to modify a file, creating it if there is nothing at this path. Returns the
    /// identifier of the writer, which must later be passed to [`Vaults::release_writer`].
    ///
    /// The interface only allows one writer per file. If the program opens the same file multiple
    /// times, they all share the same writer.
    pub fn acquire_writer(&mut self, vault: [&str; 2], path: &[&str]) -> Result<u64, Errno> {
        if let Some((id, writer)) = self
            .writers
            .iter_mut()
            .find(|(_, writer)| writer.vault == vault && writer.path == path)
        {
            writer.users += 1;
            return Ok(*id);
        }

        let response = self.request(vault, |vault| {
            persistent_storage::emit_open_writer_request_with_id(
                0,
                &persistent_storage::OpenWriterRequest {
                    tag: (),
                    vault,
                    path: persistent_storage::Path(path.to_vec()),
                },
            );
        })?;
        let persistent_storage::WriterOpened {
            writer: persistent_storage::Writer(id),
            size,
            ..
        } = persistent_storage::WriterOpened::decode(&response).map_err(|_| Errno::IO)?;
        self.writers.insert(
            id,
            Writer {
                vault: vault.map(String::from),
                path: path
                    .iter()
                    .map(|name| String::from(*name))
                    .collect::<Vec<_>>(),
                size,
                users: 1,
            },
        );
        Ok(id)
    }

    /// Closes the writer once this function has been called as many times as
    /// [`Vaults::acquire_writer`] has returned it. Does nothing if the writer has been closed because
    /// the disk has been disconnected.
    pub fn release_writer(&mut self, id: u64) {
        let Some(writer) = self.writers.get_mut(&id) else {
            return;
        };
        writer.users -= 1;
        if writer.users == 0 {
            self.writers.remove(&id);
            persistent_storage::emit_close_writer_notification(
                &persistent_storage::CloseWriterNotification {
                    tag: (),
                    writer: persistent_storage::Writer(id),
                },
            );
        }
    }

    /// Returns the size of the file that corresponds to the writer.
    pub fn writer_file_size(&self, id: u64) -> Result<u64, Errno> {
        self.writers
            .get(&id)
            .map(|writer| writer.size)
            .ok_or(Errno::IO)
    }

    /// Writes some data. If `offset` is past the end of the file, the gap is filled with zeros.
    pub fn write(&mut self, id: u64, offset: u64, data: &[u8]) -> Result<(), Errno> {
        let writer = self.writers.get_mut(&id).ok_or(Errno::IO)?;
        if data.is_empty() {
            return Ok(());
        }
        let end = u64::try_from(data.len())
            .ok()
            .and_then(|len| offset.checked_add(len))
            .ok_or(Errno::FBIG)?;
        persistent_storage::emit_write_request_with_id(
            0,
            &persistent_storage::WriteRequest {
                tag: (),
                writer: persistent_storage::Writer(id),
                offset,
                data,
            },
        );
        match next_response() {
            Ok(_) => {
                writer.size = writer.size.max(end);
                Ok(())
            }
            Err(
                reason @ (persistent_storage::FailureReason::WriterNotOpen(_)
                | persistent_storage::FailureReason::VaultNotOpen(_)),
            ) => {
                self.writers.remove(&id);
                Err(failure_to_errno(reason))
            }
            Err(reason) => {
                // A part of the data might have been written, in which case the size is now unknown.
                // Asking for it requires removing the writer from the list.
                let Some(mut writer) = self.writers.remove(&id) else {
                    unreachable!()
                };
                let vault_id = self.unlocked.get(&writer.vault).copied();
                let path = writer.path.iter().map(String::as_str).collect::<Vec<_>>();
                let [user, message] = &writer.vault;
                let entry = self.entry([user, message], &path);
                // If the vault has been closed in the meantime, the writer no longer exists.
                if vault_id.is_some() && self.unlocked.get(&writer.vault).copied() == vault_id {
                    if let Ok(Entry::File(size)) = entry {
                        writer.size = size;
                    }
                    self.writers.insert(id, writer);
                }
                Err(failure_to_errno(reason))
            }
        }
    }

    /// Changes the size of a file, filling with zeros if it becomes larger.
    pub fn resize(&mut self, id: u64, size: u64) -> Result<(), Errno> {
        let writer = self.writers.get_mut(&id).ok_or(Errno::IO)?;
        persistent_storage::emit_resize_request_with_id(
            0,
            &persistent_storage::ResizeRequest {
                tag: (),
                writer: persistent_storage::Writer(id),
                size,
            },
        );
        match next_response() {
            Ok(_) => {
                writer.size = size;
                Ok(())
            }
            Err(reason) => {
                if matches!(
                    reason,
                    persistent_storage::FailureReason::WriterNotOpen(_)
                        | persistent_storage::FailureReason::VaultNotOpen(_)
                ) {
                    self.writers.remove(&id);
                }
                Err(failure_to_errno(reason))
            }
        }
    }
}

/// Waits for the response to the request with the identifier 0, and returns it encoded. Returns an
/// error if it is a `failure`.
fn next_response() -> Result<Vec<u8>, persistent_storage::FailureReason> {
    let Ok(response) = kernel_bindings::next_response(0) else {
        return Err(persistent_storage::FailureReason::OtherFailure(
            persistent_storage::OtherFailure { tag: () },
        ));
    };
    match persistent_storage::Failure::decode(&response) {
        Ok(failure) => Err(failure.reason),
        Err(_) => Ok(response),
    }
}

/// Returns the error that the program sees when a request has failed for the given reason.
fn failure_to_errno(reason: persistent_storage::FailureReason) -> Errno {
    match reason {
        persistent_storage::FailureReason::NotFound(_) => Errno::NOENT,
        persistent_storage::FailureReason::AlreadyExists(_) => Errno::EXIST,
        persistent_storage::FailureReason::NotAFile(_) => Errno::ISDIR,
        persistent_storage::FailureReason::NotADirectory(_) => Errno::NOTDIR,
        persistent_storage::FailureReason::DirectoryNotEmpty(_) => Errno::NOTEMPTY,
        persistent_storage::FailureReason::InvalidPath(_) => Errno::INVAL,
        persistent_storage::FailureReason::HasWriter(_) => Errno::BUSY,
        persistent_storage::FailureReason::NoSpaceLeft(_) => Errno::NOSPC,
        persistent_storage::FailureReason::FileTooLarge(_) => Errno::FBIG,
        persistent_storage::FailureReason::VaultNotOpen(_)
        | persistent_storage::FailureReason::VaultLocked(_)
        | persistent_storage::FailureReason::WriterNotOpen(_)
        | persistent_storage::FailureReason::OtherFailure(_) => Errno::IO,
    }
}
