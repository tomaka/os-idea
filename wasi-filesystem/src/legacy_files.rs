// Copyright 2026  Pierre Krieger

//! Usage of the `legacy-files` interface.
//!
//! The functions of this module each send one request and wait for its response. They panic on targets
//! other than Wasm.

use crate::Errno;
use alloc::{borrow::ToOwned as _, string::String, vec::Vec};

interface_bindings::interface_bindings!("../interfaces/legacy-files.cddl");

/// Information about a file or directory.
pub struct Metadata {
    /// Size of the file, or `None` for directories.
    pub file_size: Option<u64>,
    /// When it has been modified for the last time, in nanoseconds since 1970-01-01 00:00:00 TAI. 0
    /// if it isn't known.
    pub modified: u64,
}

/// Opens a file, and returns its identifier, which must later be passed to [`close`].
///
/// If `create` is `true`, the file is created if it doesn't exist. If `exclusive` is `true`, fails if
/// there is already something at this path. If `truncate` is `true`, the content of the file is removed.
pub fn open(path: &[&str], create: bool, exclusive: bool, truncate: bool) -> Result<u64, Errno> {
    legacy_files::emit_open_file_request_with_id(
        0,
        &legacy_files::OpenFileRequest {
            tag: (),
            path: legacy_files::Path(path.to_vec()),
            existing: if exclusive {
                legacy_files::OpenFileRequestExisting::Fail(legacy_files::Fail { tag: () })
            } else if truncate {
                legacy_files::OpenFileRequestExisting::Truncate(legacy_files::Truncate { tag: () })
            } else {
                legacy_files::OpenFileRequestExisting::Keep(legacy_files::Keep { tag: () })
            },
            create,
        },
    );
    legacy_files::FileOpened::decode(&next_response()?)
        .map(|response| response.file.0)
        .map_err(|_| Errno::IO)
}

/// Closes a file.
#[inline]
pub fn close(file: u64) {
    legacy_files::emit_close_file_notification(&legacy_files::CloseFileNotification {
        tag: (),
        file: legacy_files::File(file),
    });
}

/// Reads a part of a file. Returns less than `len` bytes only if the end of the file is reached.
///
/// `len` must not be more than 16 MiB.
pub fn read(file: u64, offset: u64, len: usize) -> Result<Vec<u8>, Errno> {
    legacy_files::emit_read_request_with_id(
        0,
        &legacy_files::ReadRequest {
            tag: (),
            file: legacy_files::File(file),
            offset,
            length: u64::try_from(len).unwrap_or_else(|_| unreachable!()),
        },
    );
    match legacy_files::FileContent::decode(&next_response()?) {
        Ok(content) if content.data.len() <= len => Ok(content.data.to_vec()),
        _ => Err(Errno::IO),
    }
}

/// Writes some data, at the end of the file if `offset` is `None`. If `offset` is past the end of the
/// file, the gap is filled with zeros. Returns the offset of the end of the data.
pub fn write(file: u64, offset: Option<u64>, data: &[u8]) -> Result<u64, Errno> {
    legacy_files::emit_write_request_with_id(
        0,
        &legacy_files::WriteRequest {
            tag: (),
            file: legacy_files::File(file),
            offset,
            data,
        },
    );
    legacy_files::DataWritten::decode(&next_response()?)
        .map(|response| response.end)
        .map_err(|_| Errno::IO)
}

/// Changes the size of a file, filling with zeros if it becomes larger. If `only_grow` is `true`, the
/// file never becomes smaller.
pub fn resize(file: u64, size: u64, only_grow: bool) -> Result<(), Errno> {
    legacy_files::emit_resize_request_with_id(
        0,
        &legacy_files::ResizeRequest {
            tag: (),
            file: legacy_files::File(file),
            size,
            only_grow,
        },
    );
    next_response().map(|_| ())
}

/// Returns information about an open file.
pub fn file_metadata(file: u64) -> Result<Metadata, Errno> {
    legacy_files::emit_get_file_metadata_request_with_id(
        0,
        &legacy_files::GetFileMetadataRequest {
            tag: (),
            file: legacy_files::File(file),
        },
    );
    legacy_files::FileMetadata::decode(&next_response()?)
        .map(|metadata| Metadata {
            file_size: Some(metadata.size),
            modified: metadata.modified.0,
        })
        .map_err(|_| Errno::IO)
}

/// Changes the modification date of an open file, in nanoseconds since 1970-01-01 00:00:00 TAI. If
/// `None`, uses the current date.
pub fn set_file_date(file: u64, modified: Option<u64>) -> Result<(), Errno> {
    legacy_files::emit_set_file_date_request_with_id(
        0,
        &legacy_files::SetFileDateRequest {
            tag: (),
            file: legacy_files::File(file),
            modified: modified.map(legacy_files::Date),
        },
    );
    next_response().map(|_| ())
}

/// Returns information about what is found at the given path.
pub fn metadata(path: &[&str]) -> Result<Metadata, Errno> {
    legacy_files::emit_get_metadata_request_with_id(
        0,
        &legacy_files::GetMetadataRequest {
            tag: (),
            path: legacy_files::Path(path.to_vec()),
        },
    );
    match legacy_files::Metadata::decode(&next_response()?) {
        Ok(legacy_files::Metadata::FileMetadata(metadata)) => Ok(Metadata {
            file_size: Some(metadata.size),
            modified: metadata.modified.0,
        }),
        Ok(legacy_files::Metadata::DirectoryMetadata(metadata)) => Ok(Metadata {
            file_size: None,
            modified: metadata.modified.0,
        }),
        _ => Err(Errno::IO),
    }
}

/// Same as [`set_file_date`], but for what is found at the given path.
pub fn set_date(path: &[&str], modified: Option<u64>) -> Result<(), Errno> {
    legacy_files::emit_set_date_request_with_id(
        0,
        &legacy_files::SetDateRequest {
            tag: (),
            path: legacy_files::Path(path.to_vec()),
            modified: modified.map(legacy_files::Date),
        },
    );
    next_response().map(|_| ())
}

/// Returns the name of everything that a directory contains, and whether it is a directory, in no
/// particular order.
pub fn list_directory_unordered(path: &[&str]) -> Result<Vec<(String, bool)>, Errno> {
    legacy_files::emit_list_directory_request_with_id(
        0,
        &legacy_files::ListDirectoryRequest {
            tag: (),
            path: legacy_files::Path(path.to_vec()),
        },
    );
    let response = next_response()?;
    let content = legacy_files::DirectoryContent::decode(&response).map_err(|_| Errno::IO)?;
    Ok(content
        .entries
        .into_iter()
        .map(|entry| {
            (
                entry.name.to_owned(),
                matches!(entry.metadata, legacy_files::Metadata::DirectoryMetadata(_)),
            )
        })
        .collect::<Vec<_>>())
}

/// Creates an empty directory.
pub fn create_directory(path: &[&str]) -> Result<(), Errno> {
    legacy_files::emit_create_directory_request_with_id(
        0,
        &legacy_files::CreateDirectoryRequest {
            tag: (),
            path: legacy_files::Path(path.to_vec()),
        },
    );
    next_response().map(|_| ())
}

/// Removes a file. Fails if it is a directory.
pub fn remove_file(path: &[&str]) -> Result<(), Errno> {
    legacy_files::emit_remove_file_request_with_id(
        0,
        &legacy_files::RemoveFileRequest {
            tag: (),
            path: legacy_files::Path(path.to_vec()),
        },
    );
    next_response().map(|_| ())
}

/// Removes an empty directory. Fails if it is a file.
pub fn remove_directory(path: &[&str]) -> Result<(), Errno> {
    legacy_files::emit_remove_directory_request_with_id(
        0,
        &legacy_files::RemoveDirectoryRequest {
            tag: (),
            path: legacy_files::Path(path.to_vec()),
        },
    );
    next_response().map(|_| ())
}

/// Moves a file or directory, replacing what is found at the new path.
pub fn rename(old_path: &[&str], new_path: &[&str]) -> Result<(), Errno> {
    legacy_files::emit_rename_request_with_id(
        0,
        &legacy_files::RenameRequest {
            tag: (),
            old_path: legacy_files::Path(old_path.to_vec()),
            new_path: legacy_files::Path(new_path.to_vec()),
        },
    );
    next_response().map(|_| ())
}

/// Waits until everything that has been modified is physically stored.
pub fn flush() -> Result<(), Errno> {
    legacy_files::emit_flush_request_with_id(0, &legacy_files::FlushRequest { tag: () });
    next_response().map(|_| ())
}

/// Waits for the response to the request with the identifier 0, and returns it encoded. Returns an
/// error if it is a `failure`.
fn next_response() -> Result<Vec<u8>, Errno> {
    let response = kernel_bindings::next_response(0).map_err(|_| Errno::IO)?;
    let Ok(failure) = legacy_files::Failure::decode(&response) else {
        return Ok(response);
    };
    Err(match failure.reason {
        legacy_files::FailureReason::NotFound(_) => Errno::NOENT,
        legacy_files::FailureReason::AlreadyExists(_) => Errno::EXIST,
        legacy_files::FailureReason::NotAFile(_) => Errno::ISDIR,
        legacy_files::FailureReason::NotADirectory(_) => Errno::NOTDIR,
        legacy_files::FailureReason::DirectoryNotEmpty(_) => Errno::NOTEMPTY,
        legacy_files::FailureReason::InvalidPath(_) => Errno::INVAL,
        legacy_files::FailureReason::NoSpaceLeft(_) => Errno::NOSPC,
        legacy_files::FailureReason::FileTooLarge(_) => Errno::FBIG,
        legacy_files::FailureReason::AccessRefused(_) => Errno::ACCES,
        // The files that the program has opened are only closed by the handler if they are no longer
        // available.
        legacy_files::FailureReason::FileNotOpen(_)
        | legacy_files::FailureReason::OtherFailure(_) => Errno::IO,
    })
}
