// Copyright 2026  Pierre Krieger

//! Operations on the files and directories of a filesystem.

use crate::files_disks;
use alloc::{borrow::ToOwned as _, string::String, vec::Vec};

/// Gives access to a filesystem.
///
/// The paths have the same format as in the `files-disks` interface.
pub trait Filesystem {
    /// Returns the names of everything that a directory contains, in no particular order.
    fn list_directory_unordered(&mut self, path: &[&str]) -> Result<Vec<String>, Error>;

    /// Creates an empty directory. The parent directory must exist.
    fn create_directory(&mut self, path: &[&str]) -> Result<(), Error>;

    /// Creates a file with the given content. In case of failure, the file might nonetheless exist.
    fn create_file(&mut self, path: &[&str], data: &[u8]) -> Result<(), Error>;

    /// Returns the entire content of a file, which is expected to be `len` bytes. The returned data
    /// is shorter if the file is shorter.
    fn read_file(&mut self, path: &[&str], len: u64) -> Result<Vec<u8>, Error>;

    /// Removes a file or an empty directory.
    fn remove(&mut self, path: &[&str]) -> Result<(), Error>;

    /// Returns the names of all the files that a directory contains, and information about them, in
    /// no particular order.
    fn list_files_unordered(&mut self, path: &[&str])
    -> Result<Vec<(String, FileMetadata)>, Error>;

    /// Returns information about a file.
    fn file_metadata(&mut self, path: &[&str]) -> Result<FileMetadata, Error>;

    /// Returns `len` bytes of a file starting at `offset`. The returned data is only shorter if the
    /// end of the file has been reached. `len` must not be more than 16 MiB.
    fn read_file_part(&mut self, path: &[&str], offset: u64, len: u64) -> Result<Vec<u8>, Error>;

    /// Writes data to an existing file, and makes it larger if necessary. In case of failure, a part
    /// of the data might have been written.
    fn write_file(&mut self, path: &[&str], offset: u64, data: &[u8]) -> Result<(), Error>;

    /// Changes the size of an existing file, either by removing its end or by adding zeros.
    fn resize_file(&mut self, path: &[&str], size: u64) -> Result<(), Error>;

    /// Waits until all the previous modifications are physically written.
    fn flush(&mut self) -> Result<(), Error>;
}

/// Information about a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMetadata {
    /// In bytes.
    pub size: u64,
    /// When the content has been modified for the last time, in nanoseconds since 1970-01-01
    /// 00:00:00 TAI. 0 if it isn't known.
    pub modified: u64,
}

/// Error returned by the functions of [`Filesystem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// There is nothing at the given path.
    NotFound,
    /// There is already something at the given path.
    AlreadyExists,
    /// The filesystem is full.
    NoSpaceLeft,
    /// The filesystem doesn't support files of this size.
    FileTooLarge,
    /// Any other reason. The operation might nonetheless have had an effect.
    Other,
}

/// Implementation of [`Filesystem`] that uses the `files-disks` interface.
pub struct FilesDisks {
    /// Identifier of the filesystem in the `files-disks` interface.
    pub filesystem: u64,
}

impl Filesystem for FilesDisks {
    fn list_directory_unordered(&mut self, path: &[&str]) -> Result<Vec<String>, Error> {
        files_disks::emit_list_directory_request_with_id(
            0,
            &files_disks::ListDirectoryRequest {
                tag: (),
                filesystem: self.filesystem,
                path: files_disks::Path(path.to_vec()),
            },
        );
        match files_disks::ListDirectoryResponse::decode(&next_response()) {
            Ok(files_disks::ListDirectoryResponse::DirectoryContent(content)) => Ok(content
                .entries
                .into_iter()
                .map(|entry| entry.name.to_owned())
                .collect::<Vec<_>>()),
            Ok(files_disks::ListDirectoryResponse::Failure(failure)) => {
                Err(to_error(&failure.reason))
            }
            // The system always sends valid responses.
            Err(_) => unreachable!(),
        }
    }

    fn create_directory(&mut self, path: &[&str]) -> Result<(), Error> {
        files_disks::emit_create_directory_request_with_id(
            0,
            &files_disks::CreateDirectoryRequest {
                tag: (),
                filesystem: self.filesystem,
                path: files_disks::Path(path.to_vec()),
            },
        );
        next_outcome()
    }

    fn create_file(&mut self, path: &[&str], data: &[u8]) -> Result<(), Error> {
        files_disks::emit_create_file_request_with_id(
            0,
            &files_disks::CreateFileRequest {
                tag: (),
                filesystem: self.filesystem,
                path: files_disks::Path(path.to_vec()),
            },
        );
        next_outcome()?;
        self.write_file(path, 0, data)
    }

    fn read_file(&mut self, path: &[&str], len: u64) -> Result<Vec<u8>, Error> {
        let mut data = Vec::new();
        let mut offset = 0;
        while offset < len {
            // Maximum allowed by the interface.
            let part = self.read_file_part(path, offset, (len - offset).min(16 * 1024 * 1024))?;
            if part.is_empty() {
                break;
            }
            data.extend_from_slice(&part);
            offset += u64::try_from(part.len()).unwrap_or_else(|_| unreachable!());
        }
        Ok(data)
    }

    fn remove(&mut self, path: &[&str]) -> Result<(), Error> {
        files_disks::emit_remove_request_with_id(
            0,
            &files_disks::RemoveRequest {
                tag: (),
                filesystem: self.filesystem,
                path: files_disks::Path(path.to_vec()),
            },
        );
        next_outcome()
    }

    fn list_files_unordered(
        &mut self,
        path: &[&str],
    ) -> Result<Vec<(String, FileMetadata)>, Error> {
        files_disks::emit_list_directory_request_with_id(
            0,
            &files_disks::ListDirectoryRequest {
                tag: (),
                filesystem: self.filesystem,
                path: files_disks::Path(path.to_vec()),
            },
        );
        match files_disks::ListDirectoryResponse::decode(&next_response()) {
            Ok(files_disks::ListDirectoryResponse::DirectoryContent(content)) => Ok(content
                .entries
                .into_iter()
                .filter_map(|entry| match entry.metadata.kind {
                    files_disks::EntryKind::File(file) => Some((
                        entry.name.to_owned(),
                        FileMetadata {
                            size: file.size,
                            modified: entry.metadata.modified,
                        },
                    )),
                    _ => None,
                })
                .collect::<Vec<_>>()),
            Ok(files_disks::ListDirectoryResponse::Failure(failure)) => {
                Err(to_error(&failure.reason))
            }
            // The system always sends valid responses.
            Err(_) => unreachable!(),
        }
    }

    fn file_metadata(&mut self, path: &[&str]) -> Result<FileMetadata, Error> {
        files_disks::emit_get_metadata_request_with_id(
            0,
            &files_disks::GetMetadataRequest {
                tag: (),
                filesystem: self.filesystem,
                path: files_disks::Path(path.to_vec()),
            },
        );
        match files_disks::GetMetadataResponse::decode(&next_response()) {
            Ok(files_disks::GetMetadataResponse::Metadata(files_disks::Metadata {
                kind: files_disks::EntryKind::File(file),
                modified,
                ..
            })) => Ok(FileMetadata {
                size: file.size,
                modified,
            }),
            Ok(files_disks::GetMetadataResponse::Metadata(_)) => Err(Error::Other),
            Ok(files_disks::GetMetadataResponse::Failure(failure)) => {
                Err(to_error(&failure.reason))
            }
            // The system always sends valid responses.
            Err(_) => unreachable!(),
        }
    }

    fn read_file_part(&mut self, path: &[&str], offset: u64, len: u64) -> Result<Vec<u8>, Error> {
        files_disks::emit_read_file_request_with_id(
            0,
            &files_disks::ReadFileRequest {
                tag: (),
                filesystem: self.filesystem,
                path: files_disks::Path(path.to_vec()),
                offset,
                length: len,
            },
        );
        match files_disks::ReadFileResponse::decode(&next_response()) {
            Ok(files_disks::ReadFileResponse::FileContent(content)) => Ok(content.data.to_vec()),
            Ok(files_disks::ReadFileResponse::Failure(failure)) => Err(to_error(&failure.reason)),
            // The system always sends valid responses.
            Err(_) => unreachable!(),
        }
    }

    fn write_file(&mut self, path: &[&str], offset: u64, data: &[u8]) -> Result<(), Error> {
        files_disks::emit_write_file_request_with_id(
            0,
            &files_disks::WriteFileRequest {
                tag: (),
                filesystem: self.filesystem,
                path: files_disks::Path(path.to_vec()),
                offset,
                data,
            },
        );
        next_outcome()
    }

    fn resize_file(&mut self, path: &[&str], size: u64) -> Result<(), Error> {
        files_disks::emit_resize_file_request_with_id(
            0,
            &files_disks::ResizeFileRequest {
                tag: (),
                filesystem: self.filesystem,
                path: files_disks::Path(path.to_vec()),
                size,
            },
        );
        next_outcome()
    }

    fn flush(&mut self) -> Result<(), Error> {
        files_disks::emit_flush_request_with_id(
            0,
            &files_disks::FlushRequest {
                tag: (),
                filesystem: self.filesystem,
            },
        );
        next_outcome()
    }
}

/// Waits for the response to the only request that has the identifier 0.
fn next_response() -> Vec<u8> {
    let Ok(response) = kernel_bindings::next_response(0) else {
        // The system never terminates.
        unreachable!()
    };
    response
}

/// Same as [`next_response`], for the requests that are answered with either `success` or `failure`.
fn next_outcome() -> Result<(), Error> {
    let response = next_response();
    if let Ok(failure) = files_disks::Failure::decode(&response) {
        Err(to_error(&failure.reason))
    } else {
        // The system always sends valid responses.
        debug_assert!(files_disks::Success::decode(&response).is_ok());
        Ok(())
    }
}

/// Converts an error of the `files-disks` interface.
fn to_error(reason: &files_disks::FailureReason) -> Error {
    match reason {
        files_disks::FailureReason::NotFound(_) => Error::NotFound,
        files_disks::FailureReason::AlreadyExists(_) => Error::AlreadyExists,
        files_disks::FailureReason::NoSpaceLeft(_) => Error::NoSpaceLeft,
        files_disks::FailureReason::FileTooLarge(_) => Error::FileTooLarge,
        _ => Error::Other,
    }
}
