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
        files_disks::emit_write_file_request_with_id(
            0,
            &files_disks::WriteFileRequest {
                tag: (),
                filesystem: self.filesystem,
                path: files_disks::Path(path.to_vec()),
                offset: 0,
                data,
            },
        );
        next_outcome()
    }

    fn read_file(&mut self, path: &[&str], len: u64) -> Result<Vec<u8>, Error> {
        let mut data = Vec::new();
        let mut offset = 0;
        while offset < len {
            files_disks::emit_read_file_request_with_id(
                0,
                &files_disks::ReadFileRequest {
                    tag: (),
                    filesystem: self.filesystem,
                    path: files_disks::Path(path.to_vec()),
                    offset,
                    // Maximum allowed by the interface.
                    length: (len - offset).min(16 * 1024 * 1024),
                },
            );
            match files_disks::ReadFileResponse::decode(&next_response()) {
                Ok(files_disks::ReadFileResponse::FileContent(content)) => {
                    if content.data.is_empty() {
                        break;
                    }
                    data.extend_from_slice(content.data);
                    offset += u64::try_from(content.data.len()).unwrap_or_else(|_| unreachable!());
                }
                Ok(files_disks::ReadFileResponse::Failure(failure)) => {
                    return Err(to_error(&failure.reason));
                }
                // The system always sends valid responses.
                Err(_) => unreachable!(),
            }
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
        _ => Error::Other,
    }
}
