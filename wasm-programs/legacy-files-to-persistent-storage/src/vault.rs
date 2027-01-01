// Copyright 2026  Pierre Krieger

//! Operations on the content of a vault of the `persistent-storage` interface.

use crate::persistent_storage::{self, FailureReason};
use alloc::{borrow::ToOwned as _, string::String, vec::Vec};

/// Gives access to the content of an unlocked vault.
///
/// The paths, the failures, and the rules about writers are the ones of `persistent-storage`.
pub trait Vault {
    /// Returns the size of the file at the given path, or `None` if it is a directory.
    fn entry(&mut self, path: &[&str]) -> Result<Option<u64>, FailureReason>;

    /// Returns the name of everything that a directory contains, and the size of the files or `None`
    /// for directories, in no particular order.
    fn list_directory_unordered(
        &mut self,
        path: &[&str],
    ) -> Result<Vec<(String, Option<u64>)>, FailureReason>;

    /// Creates an empty directory.
    fn create_directory(&mut self, path: &[&str]) -> Result<(), FailureReason>;

    /// Removes a file or an empty directory.
    fn remove(&mut self, path: &[&str]) -> Result<(), FailureReason>;

    /// Moves a file or directory, replacing what is found at the new path.
    fn rename(&mut self, old_path: &[&str], new_path: &[&str]) -> Result<(), FailureReason>;

    /// Reads a part of a file. Returns less than `length` bytes only if the end of the file is reached.
    fn read_file(
        &mut self,
        path: &[&str],
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, FailureReason>;

    /// Opens a writer, creating the file if there is nothing at this path.
    fn open_writer(&mut self, path: &[&str]) -> Result<Writer, FailureReason>;

    /// Writes some data. If `offset` is past the end of the file, the gap is filled with zeros.
    fn write(&mut self, writer: u64, offset: u64, data: &[u8]) -> Result<(), FailureReason>;

    /// Changes the size of a file, filling with zeros if it becomes larger.
    fn resize(&mut self, writer: u64, size: u64) -> Result<(), FailureReason>;

    /// Closes a writer.
    fn close_writer(&mut self, writer: u64);

    /// Waits until all the previous modifications are physically stored.
    fn flush(&mut self) -> Result<(), FailureReason>;
}

/// Returned by [`Vault::open_writer`].
#[derive(Debug, Clone, Copy)]
pub struct Writer {
    /// Identifier of the writer.
    pub id: u64,
    /// Current size of the file, in bytes.
    pub size: u64,
}

/// Implementation of [`Vault`] that uses the `persistent-storage` interface.
pub struct PersistentStorage {
    /// Identifier of the vault in the messages. It must be unlocked.
    pub vault: u64,
}

impl Vault for PersistentStorage {
    fn entry(&mut self, path: &[&str]) -> Result<Option<u64>, FailureReason> {
        persistent_storage::emit_get_entry_request_with_id(
            0,
            &persistent_storage::GetEntryRequest {
                tag: (),
                vault: persistent_storage::Vault(self.vault),
                path: persistent_storage::Path(path.to_vec()),
            },
        );
        let response = next_response()?;
        if let Ok(file) = persistent_storage::File::decode(&response) {
            Ok(Some(file.size))
        } else {
            persistent_storage::Directory::decode(&response)
                .map(|_| None)
                .map_err(|_| invalid_response())
        }
    }

    fn list_directory_unordered(
        &mut self,
        path: &[&str],
    ) -> Result<Vec<(String, Option<u64>)>, FailureReason> {
        persistent_storage::emit_list_directory_request_with_id(
            0,
            &persistent_storage::ListDirectoryRequest {
                tag: (),
                vault: persistent_storage::Vault(self.vault),
                path: persistent_storage::Path(path.to_vec()),
            },
        );
        let response = next_response()?;
        let content = persistent_storage::DirectoryContent::decode(&response)
            .map_err(|_| invalid_response())?;
        Ok(content
            .entries
            .into_iter()
            .map(|entry| {
                let size = match entry.kind {
                    persistent_storage::EntryKind::File(file) => Some(file.size),
                    persistent_storage::EntryKind::Directory(_) => None,
                };
                (entry.name.to_owned(), size)
            })
            .collect::<Vec<_>>())
    }

    fn create_directory(&mut self, path: &[&str]) -> Result<(), FailureReason> {
        persistent_storage::emit_create_directory_request_with_id(
            0,
            &persistent_storage::CreateDirectoryRequest {
                tag: (),
                vault: persistent_storage::Vault(self.vault),
                path: persistent_storage::Path(path.to_vec()),
            },
        );
        next_response().map(|_| ())
    }

    fn remove(&mut self, path: &[&str]) -> Result<(), FailureReason> {
        persistent_storage::emit_remove_request_with_id(
            0,
            &persistent_storage::RemoveRequest {
                tag: (),
                vault: persistent_storage::Vault(self.vault),
                path: persistent_storage::Path(path.to_vec()),
            },
        );
        next_response().map(|_| ())
    }

    fn rename(&mut self, old_path: &[&str], new_path: &[&str]) -> Result<(), FailureReason> {
        persistent_storage::emit_rename_request_with_id(
            0,
            &persistent_storage::RenameRequest {
                tag: (),
                vault: persistent_storage::Vault(self.vault),
                old_path: persistent_storage::Path(old_path.to_vec()),
                new_path: persistent_storage::Path(new_path.to_vec()),
                replace: true,
            },
        );
        next_response().map(|_| ())
    }

    fn read_file(
        &mut self,
        path: &[&str],
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, FailureReason> {
        persistent_storage::emit_read_file_request_with_id(
            0,
            &persistent_storage::ReadFileRequest {
                tag: (),
                vault: persistent_storage::Vault(self.vault),
                path: persistent_storage::Path(path.to_vec()),
                offset,
                length,
            },
        );
        persistent_storage::FileContent::decode(&next_response()?)
            .map(|content| content.data.to_vec())
            .map_err(|_| invalid_response())
    }

    fn open_writer(&mut self, path: &[&str]) -> Result<Writer, FailureReason> {
        persistent_storage::emit_open_writer_request_with_id(
            0,
            &persistent_storage::OpenWriterRequest {
                tag: (),
                vault: persistent_storage::Vault(self.vault),
                path: persistent_storage::Path(path.to_vec()),
            },
        );
        persistent_storage::WriterOpened::decode(&next_response()?)
            .map(|response| Writer {
                id: response.writer.0,
                size: response.size,
            })
            .map_err(|_| invalid_response())
    }

    fn write(&mut self, writer: u64, offset: u64, data: &[u8]) -> Result<(), FailureReason> {
        persistent_storage::emit_write_request_with_id(
            0,
            &persistent_storage::WriteRequest {
                tag: (),
                writer: persistent_storage::Writer(writer),
                offset,
                data,
            },
        );
        next_response().map(|_| ())
    }

    fn resize(&mut self, writer: u64, size: u64) -> Result<(), FailureReason> {
        persistent_storage::emit_resize_request_with_id(
            0,
            &persistent_storage::ResizeRequest {
                tag: (),
                writer: persistent_storage::Writer(writer),
                size,
            },
        );
        next_response().map(|_| ())
    }

    #[inline]
    fn close_writer(&mut self, writer: u64) {
        persistent_storage::emit_close_writer_notification(
            &persistent_storage::CloseWriterNotification {
                tag: (),
                writer: persistent_storage::Writer(writer),
            },
        );
    }

    fn flush(&mut self) -> Result<(), FailureReason> {
        persistent_storage::emit_flush_request_with_id(
            0,
            &persistent_storage::FlushRequest {
                tag: (),
                vault: persistent_storage::Vault(self.vault),
            },
        );
        next_response().map(|_| ())
    }
}

/// Waits for the response to the request with the identifier 0, and returns it encoded. Returns an
/// error if it is a `failure`.
fn next_response() -> Result<Vec<u8>, FailureReason> {
    let response = kernel_bindings::next_response(0).map_err(|_| invalid_response())?;
    match persistent_storage::Failure::decode(&response) {
        Ok(failure) => Err(failure.reason),
        Err(_) => Ok(response),
    }
}

/// Reason to return if the handler of `persistent-storage` doesn't answer, or answers with something
/// unexpected.
fn invalid_response() -> FailureReason {
    FailureReason::OtherFailure(persistent_storage::OtherFailure { tag: () })
}
