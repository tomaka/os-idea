// Copyright 2026  Pierre Krieger

//! Implementation of the `legacy-files` interface on top of a vault.
//!
//! The files and directories that the users see are the ones of the vault, with the same paths. The
//! vault additionally contains a directory named [`RESERVED_DIRECTORY`], that the users can't see, and
//! that contains what `persistent-storage` doesn't provide:
//!
//! - A file named `dates`, that contains the modification dates. See the [`dates`](crate::dates)
//!   module.
//! - Temporarily, a file named `new-dates`, that is about to replace `dates`.
//! - The files that have been removed or replaced while they were open, named `removed-` followed with a
//!   number. They are destroyed once they are closed, or the next time that the vault is loaded.
//! - An empty file named `lock`, that always has a writer, so that two instances of this program never
//!   use the same vault at the same time.
//!
//! As this is the only program that uses the vault, operations that require multiple requests are
//! nonetheless seen as a single one by the users.
// TODO: if a different program uses the vault directly, the dates of what it modifies aren't updated

use crate::{
    dates::Dates,
    legacy_files::{self, FailureReason},
    persistent_storage,
    vault::{Vault, Writer},
};
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString as _},
    vec::Vec,
};

mod tests;

/// Name of the directory, at the root of the vault, that the users can't access.
const RESERVED_DIRECTORY: &str = ".legacy-files";

/// Maximum number of bytes that are read or written at once when copying files.
const COPY_LEN: u64 = 1024 * 1024;

/// State of the implementation of the `legacy-files` interface.
pub struct Files<TVault> {
    vault: TVault,
    dates: Dates,
    /// Writer of the `dates` file. `None` if opening it has failed, in which case this is tried again
    /// later. The size is the one of the valid part of the log.
    dates_writer: Option<Writer>,
    /// The `dates` file is written again from scratch once it is larger than this.
    max_dates_size: u64,
    /// The keys are the public key of the user and the identifier of the file in the interface. The
    /// values are keys in [`Files::open_files`].
    user_files: BTreeMap<([u8; 32], u64), u64>,
    /// Files that are open at least once.
    open_files: BTreeMap<u64, OpenFile>,
    /// Identifier of the next file in both [`Files::user_files`] and [`Files::open_files`], and number
    /// of the next file to be removed while it is open.
    next_id: u64,
}

/// See [`Files::open_files`].
struct OpenFile {
    /// Current path of the file in the vault. In [`RESERVED_DIRECTORY`] if the file has been removed.
    path: Vec<String>,
    /// Number of values of [`Files::user_files`] that refer to this file.
    num_users: usize,
    /// Opened the first time that the file is written. Must be closed before moving or removing the
    /// file.
    writer: Option<Writer>,
    /// Last date that has been stored. Storing the date at every write would be slow, and it is instead
    /// stored at most once per second, then when the file is closed.
    stored_date: u64,
}

/// What to do if the file to open already exists. See [`Files::open_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existing {
    Keep,
    Truncate,
    Fail,
}

/// Information about a file or directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    /// Size of the file in bytes, or `None` for directories.
    pub file_size: Option<u64>,
    /// In nanoseconds since 1970-01-01 00:00:00 TAI, or 0 if it isn't known.
    pub modified: u64,
}

/// Error returned by the functions of [`Files`].
#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    /// The vault is no longer open. The [`Files`] must be destroyed. The operation hasn't been done, or
    /// can be done again.
    VaultNotOpen,
    Failure(FailureReason),
}

impl From<FailureReason> for Error {
    #[inline]
    fn from(reason: FailureReason) -> Self {
        Error::Failure(reason)
    }
}

impl From<persistent_storage::FailureReason> for Error {
    fn from(reason: persistent_storage::FailureReason) -> Self {
        Error::Failure(match reason {
            // The writers are only closed without having been asked to alongside with the vault.
            persistent_storage::FailureReason::VaultNotOpen(_)
            | persistent_storage::FailureReason::VaultLocked(_)
            | persistent_storage::FailureReason::WriterNotOpen(_) => return Error::VaultNotOpen,
            persistent_storage::FailureReason::NotFound(_) => {
                FailureReason::NotFound(legacy_files::NotFound { tag: () })
            }
            persistent_storage::FailureReason::AlreadyExists(_) => {
                FailureReason::AlreadyExists(legacy_files::AlreadyExists { tag: () })
            }
            persistent_storage::FailureReason::NotAFile(_) => {
                FailureReason::NotAFile(legacy_files::NotAFile { tag: () })
            }
            persistent_storage::FailureReason::NotADirectory(_) => {
                FailureReason::NotADirectory(legacy_files::NotADirectory { tag: () })
            }
            persistent_storage::FailureReason::DirectoryNotEmpty(_) => {
                FailureReason::DirectoryNotEmpty(legacy_files::DirectoryNotEmpty { tag: () })
            }
            persistent_storage::FailureReason::InvalidPath(_) => {
                FailureReason::InvalidPath(legacy_files::InvalidPath { tag: () })
            }
            persistent_storage::FailureReason::NoSpaceLeft(_) => {
                FailureReason::NoSpaceLeft(legacy_files::NoSpaceLeft { tag: () })
            }
            persistent_storage::FailureReason::FileTooLarge(_) => {
                FailureReason::FileTooLarge(legacy_files::FileTooLarge { tag: () })
            }
            // Only happens if a different program is using the same vault.
            persistent_storage::FailureReason::HasWriter(_)
            | persistent_storage::FailureReason::OtherFailure(_) => {
                FailureReason::OtherFailure(legacy_files::OtherFailure { tag: () })
            }
        })
    }
}

impl<TVault: Vault> Files<TVault> {
    /// Loads the content of a vault. No file is initially open.
    ///
    /// `next_id` is a value superior to all the identifiers that [`Files::open_file`] has ever
    /// returned. See [`Files::next_id`].
    ///
    /// Fails if a different instance of this program is using the same vault.
    pub fn load(mut vault: TVault, next_id: u64) -> Result<Self, Error> {
        match vault.create_directory(&[RESERVED_DIRECTORY]) {
            Ok(()) | Err(persistent_storage::FailureReason::AlreadyExists(_)) => {}
            Err(err) => return Err(err.into()),
        }
        // Never closed.
        vault.open_writer(&[RESERVED_DIRECTORY, "lock"])?;
        for (name, _) in vault.list_directory_unordered(&[RESERVED_DIRECTORY])? {
            if name.starts_with("removed-") {
                // In case of failure, this is tried again the next time.
                let _ = vault.remove(&[RESERVED_DIRECTORY, &name]);
            }
        }

        let mut dates_writer = vault.open_writer(&[RESERVED_DIRECTORY, "dates"])?;
        let mut log = Vec::new();
        loop {
            let offset = u64::try_from(log.len()).unwrap_or_else(|_| unreachable!());
            let data = vault.read_file(&[RESERVED_DIRECTORY, "dates"], offset, COPY_LEN)?;
            if data.is_empty() {
                break;
            }
            log.extend_from_slice(&data);
        }
        let (mut dates, valid_len) = Dates::from_log(&log);
        // These files have been removed above.
        dates.remove(&[RESERVED_DIRECTORY.to_string()]);
        let valid_len = u64::try_from(valid_len).unwrap_or_else(|_| unreachable!());
        if valid_len != dates_writer.size {
            vault.resize(dates_writer.id, valid_len)?;
            dates_writer.size = valid_len;
        }

        Ok(Files {
            vault,
            dates,
            dates_writer: Some(dates_writer),
            max_dates_size: valid_len * 2 + 65536,
            user_files: BTreeMap::new(),
            open_files: BTreeMap::new(),
            next_id,
        })
    }

    /// Returns a value superior to all the identifiers that [`Files::open_file`] has ever returned.
    #[inline]
    pub fn next_id(&self) -> u64 {
        self.next_id
    }

    /// Stores the dates that have changed. Must be called after all the other functions. It isn't
    /// necessary to do so before answering the users.
    ///
    /// Failures are ignored, as the operation itself has succeeded. This is then tried again the next
    /// time.
    pub fn store_dates(&mut self) {
        let changes = self.dates.unstored_changes();
        if changes.is_empty() {
            return;
        }

        if self.dates_writer.is_none() {
            self.dates_writer = self.vault.open_writer(&[RESERVED_DIRECTORY, "dates"]).ok();
        }
        let Some(writer) = &mut self.dates_writer else {
            return;
        };
        if self.vault.write(writer.id, writer.size, &changes).is_err() {
            return;
        }
        self.dates.set_stored();
        writer.size += u64::try_from(changes.len()).unwrap_or_else(|_| unreachable!());
        if writer.size <= self.max_dates_size {
            return;
        }

        // Most of the log is now obsolete. Write a new one, and only then replace the existing one.
        let log = self.dates.to_log();
        // In case of failure, this is only tried again after the log has become a lot larger.
        self.max_dates_size = writer.size * 2;
        let Ok(new_writer) = self.vault.open_writer(&[RESERVED_DIRECTORY, "new-dates"]) else {
            return;
        };
        let outcome = self.vault.resize(new_writer.id, 0).and_then(|()| {
            let mut offset = 0;
            for chunk in log.chunks(usize::try_from(COPY_LEN).unwrap_or_else(|_| unreachable!())) {
                self.vault.write(new_writer.id, offset, chunk)?;
                offset += COPY_LEN;
            }
            Ok(())
        });
        self.vault.close_writer(new_writer.id);
        // The new log must be physically stored before the existing one disappears.
        if outcome.and_then(|()| self.vault.flush()).is_err() {
            return;
        }
        self.vault.close_writer(writer.id);
        if self
            .vault
            .rename(
                &[RESERVED_DIRECTORY, "new-dates"],
                &[RESERVED_DIRECTORY, "dates"],
            )
            .is_ok()
        {
            self.max_dates_size =
                u64::try_from(log.len()).unwrap_or_else(|_| unreachable!()) * 2 + 65536;
        }
        // Either way, the file is entirely valid.
        self.dates_writer = self.vault.open_writer(&[RESERVED_DIRECTORY, "dates"]).ok();
    }

    /// Opens a file for the given user, and returns its identifier. If `create` is `true`, the file is
    /// created if it doesn't exist. `now` is the current date.
    pub fn open_file(
        &mut self,
        user: &[u8; 32],
        path: &[&str],
        existing: Existing,
        create: bool,
        now: u64,
    ) -> Result<u64, Error> {
        check_path(path)?;
        let already_open = self
            .open_files
            .iter()
            .find(|(_, file)| file.path == path)
            .map(|(id, _)| *id);
        let (open_file, is_created) = match already_open {
            Some(_) if existing == Existing::Fail => {
                return Err(
                    FailureReason::AlreadyExists(legacy_files::AlreadyExists { tag: () }).into(),
                );
            }
            Some(id) => (id, false),
            None => {
                let writer = match self.vault.entry(path) {
                    Ok(_) if existing == Existing::Fail => {
                        return Err(FailureReason::AlreadyExists(legacy_files::AlreadyExists {
                            tag: (),
                        })
                        .into());
                    }
                    Ok(None) => {
                        return Err(
                            FailureReason::NotAFile(legacy_files::NotAFile { tag: () }).into()
                        );
                    }
                    Ok(Some(_)) => None,
                    Err(persistent_storage::FailureReason::NotFound(_)) if create => {
                        Some(self.vault.open_writer(path)?)
                    }
                    Err(err) => return Err(err.into()),
                };
                let path = path
                    .iter()
                    .map(|name| String::from(*name))
                    .collect::<Vec<_>>();
                if writer.is_some() {
                    self.dates.set(&path, now, true);
                    self.dates.set(&path[..path.len() - 1], now, true);
                }
                let id = self.next_id;
                self.next_id += 1;
                self.open_files.insert(
                    id,
                    OpenFile {
                        stored_date: self.dates.get(&path),
                        path,
                        num_users: 0,
                        writer,
                    },
                );
                (id, writer.is_some())
            }
        };

        let Some(file) = self.open_files.get_mut(&open_file) else {
            unreachable!()
        };
        file.num_users += 1;
        let id = self.next_id;
        self.next_id += 1;
        self.user_files.insert((*user, id), open_file);
        if existing == Existing::Truncate
            && !is_created
            && let Err(err) = self.resize(user, id, 0, false, now)
        {
            self.close_file(user, id);
            return Err(err);
        }
        Ok(id)
    }

    /// Closes a file. Does nothing if it isn't open.
    pub fn close_file(&mut self, user: &[u8; 32], id: u64) {
        let Some(open_file) = self.user_files.remove(&(*user, id)) else {
            return;
        };
        let Some(file) = self.open_files.get_mut(&open_file) else {
            unreachable!()
        };
        file.num_users -= 1;
        if file.num_users != 0 {
            return;
        }
        let Some(file) = self.open_files.remove(&open_file) else {
            unreachable!()
        };
        if let Some(writer) = file.writer {
            self.vault.close_writer(writer.id);
        }
        if file.path[0] == RESERVED_DIRECTORY {
            // In case of failure, the file is destroyed the next time that the vault is loaded.
            let _ = self
                .vault
                .remove(&file.path.iter().map(String::as_str).collect::<Vec<_>>());
            self.dates.remove(&file.path);
        } else if self.dates.get(&file.path) != file.stored_date {
            self.dates.set(&file.path, self.dates.get(&file.path), true);
        }
    }

    /// Must be called when a user of the interface terminates. Closes all its files.
    pub fn user_terminated(&mut self, user: &[u8; 32]) {
        while let Some((_, id)) = self
            .user_files
            .range((*user, 0)..=(*user, u64::MAX))
            .next()
            .map(|(key, _)| *key)
        {
            self.close_file(user, id);
        }
    }

    /// Finds an open file.
    fn file(&mut self, user: &[u8; 32], id: u64) -> Result<&mut OpenFile, Error> {
        self.user_files
            .get(&(*user, id))
            .and_then(|id| self.open_files.get_mut(id))
            .ok_or(Error::Failure(FailureReason::FileNotOpen(
                legacy_files::FileNotOpen { tag: () },
            )))
    }

    /// Returns the writer of an open file, after having opened it if necessary.
    fn writer(&mut self, user: &[u8; 32], id: u64) -> Result<Writer, Error> {
        let file = self.file(user, id)?;
        if let Some(writer) = file.writer {
            return Ok(writer);
        }
        let path = file.path.clone();
        let writer = self
            .vault
            .open_writer(&path.iter().map(String::as_str).collect::<Vec<_>>())?;
        self.file(user, id)?.writer = Some(writer);
        Ok(writer)
    }

    /// Updates the state of an open file after a modification. `new_size` is `None` if the modification
    /// has failed, as the size of the file isn't known anymore.
    fn file_modified(
        &mut self,
        user: &[u8; 32],
        id: u64,
        new_size: Option<u64>,
        now: u64,
    ) -> Result<(), Error> {
        let file = self.file(user, id)?;
        let mut failed_writer = None;
        match (&mut file.writer, new_size) {
            (Some(writer), Some(size)) => writer.size = size,
            // Opening a new writer gives the size.
            (writer, _) => failed_writer = writer.take(),
        }
        let must_store = now.abs_diff(file.stored_date) >= 1_000_000_000;
        if must_store {
            file.stored_date = now;
        }
        let path = file.path.clone();
        self.dates.set(&path, now, must_store);
        if let Some(writer) = failed_writer {
            self.vault.close_writer(writer.id);
        }
        Ok(())
    }

    /// Reads a part of an open file. Returns less than `length` bytes only if the end of the file is
    /// reached.
    pub fn read(
        &mut self,
        user: &[u8; 32],
        id: u64,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, Error> {
        let path = self.file(user, id)?.path.clone();
        Ok(self.vault.read_file(
            &path.iter().map(String::as_str).collect::<Vec<_>>(),
            offset,
            length,
        )?)
    }

    /// Writes some data to an open file, at the end if `offset` is `None`. Returns the offset of the
    /// end of the data. `now` is the current date.
    pub fn write(
        &mut self,
        user: &[u8; 32],
        id: u64,
        offset: Option<u64>,
        data: &[u8],
        now: u64,
    ) -> Result<u64, Error> {
        let writer = self.writer(user, id)?;
        let offset = offset.unwrap_or(writer.size);
        let end = u64::try_from(data.len())
            .ok()
            .and_then(|len| offset.checked_add(len))
            .ok_or(FailureReason::FileTooLarge(legacy_files::FileTooLarge {
                tag: (),
            }))?;
        if data.is_empty() {
            return Ok(end);
        }
        let outcome = self.vault.write(writer.id, offset, data);
        self.file_modified(
            user,
            id,
            outcome.is_ok().then_some(writer.size.max(end)),
            now,
        )?;
        outcome?;
        Ok(end)
    }

    /// Changes the size of an open file, filling with zeros if it becomes larger. If `only_grow` is
    /// `true`, never makes the file smaller. `now` is the current date.
    pub fn resize(
        &mut self,
        user: &[u8; 32],
        id: u64,
        size: u64,
        only_grow: bool,
        now: u64,
    ) -> Result<(), Error> {
        let writer = self.writer(user, id)?;
        if only_grow && size <= writer.size {
            return Ok(());
        }
        let outcome = self.vault.resize(writer.id, size);
        self.file_modified(user, id, outcome.is_ok().then_some(size), now)?;
        Ok(outcome?)
    }

    /// Returns information about an open file.
    pub fn file_metadata(&mut self, user: &[u8; 32], id: u64) -> Result<Metadata, Error> {
        let file = self.file(user, id)?;
        let path = file.path.clone();
        let file_size = match file.writer {
            Some(writer) => Some(writer.size),
            None => self
                .vault
                .entry(&path.iter().map(String::as_str).collect::<Vec<_>>())?,
        };
        Ok(Metadata {
            file_size,
            modified: self.dates.get(&path),
        })
    }

    /// Changes the modification date of an open file.
    pub fn set_file_date(&mut self, user: &[u8; 32], id: u64, date: u64) -> Result<(), Error> {
        let file = self.file(user, id)?;
        file.stored_date = date;
        let path = file.path.clone();
        self.dates.set(&path, date, true);
        Ok(())
    }

    /// Returns information about what is found at the given path.
    pub fn metadata(&mut self, path: &[&str]) -> Result<Metadata, Error> {
        check_path(path)?;
        Ok(Metadata {
            file_size: self.vault.entry(path)?,
            modified: self.dates.get(
                &path
                    .iter()
                    .map(|name| String::from(*name))
                    .collect::<Vec<_>>(),
            ),
        })
    }

    /// Changes the modification date of what is found at the given path.
    pub fn set_date(&mut self, path: &[&str], date: u64) -> Result<(), Error> {
        check_path(path)?;
        self.vault.entry(path)?;
        if let Some(file) = self.open_files.values_mut().find(|file| file.path == path) {
            file.stored_date = date;
        }
        self.dates.set(
            &path
                .iter()
                .map(|name| String::from(*name))
                .collect::<Vec<_>>(),
            date,
            true,
        );
        Ok(())
    }

    /// Returns the name of everything that a directory contains and information about it, in no
    /// particular order.
    pub fn list_directory_unordered(
        &mut self,
        path: &[&str],
    ) -> Result<Vec<(String, Metadata)>, Error> {
        check_path(path)?;
        let mut entry_path = path
            .iter()
            .map(|name| String::from(*name))
            .collect::<Vec<_>>();
        let mut entries = Vec::new();
        for (name, file_size) in self.vault.list_directory_unordered(path)? {
            if path.is_empty() && name == RESERVED_DIRECTORY {
                continue;
            }
            entry_path.push(name.clone());
            let modified = self.dates.get(&entry_path);
            entry_path.pop();
            entries.push((
                name,
                Metadata {
                    file_size,
                    modified,
                },
            ));
        }
        Ok(entries)
    }

    /// Creates an empty directory. `now` is the current date.
    pub fn create_directory(&mut self, path: &[&str], now: u64) -> Result<(), Error> {
        check_path(path)?;
        self.vault.create_directory(path)?;
        let path = path
            .iter()
            .map(|name| String::from(*name))
            .collect::<Vec<_>>();
        self.dates.set(&path, now, true);
        // The root can't be created, and there is thus always a parent.
        self.dates.set(&path[..path.len() - 1], now, true);
        Ok(())
    }

    /// Removes either a file, or an empty directory if `is_directory` is `true`. Fails if this isn't
    /// what the path designates. `now` is the current date.
    pub fn remove(&mut self, path: &[&str], is_directory: bool, now: u64) -> Result<(), Error> {
        check_path(path)?;
        match self.vault.entry(path)? {
            Some(_) if is_directory => {
                return Err(
                    FailureReason::NotADirectory(legacy_files::NotADirectory { tag: () }).into(),
                );
            }
            None if !is_directory => {
                return Err(FailureReason::NotAFile(legacy_files::NotAFile { tag: () }).into());
            }
            _ => {}
        }

        let owned_path = path
            .iter()
            .map(|name| String::from(*name))
            .collect::<Vec<_>>();
        if let Some(file) = self.open_files.values_mut().find(|file| file.path == path) {
            // Move the file, so that it is still possible to use it.
            let removed_path = [
                RESERVED_DIRECTORY.to_string(),
                format!("removed-{}", self.next_id),
            ];
            self.next_id += 1;
            if let Some(writer) = file.writer.take() {
                self.vault.close_writer(writer.id);
            }
            self.vault
                .rename(path, &removed_path.each_ref().map(String::as_str))?;
            self.dates.rename(&owned_path, &removed_path);
            file.path = removed_path.to_vec();
        } else {
            self.vault.remove(path)?;
            self.dates.remove(&owned_path);
        }
        // The root can't be removed, and there is thus always a parent.
        self.dates
            .set(&owned_path[..owned_path.len() - 1], now, true);
        Ok(())
    }

    /// Moves a file or directory, replacing what is found at the new path. `now` is the current date.
    pub fn rename(&mut self, old_path: &[&str], new_path: &[&str], now: u64) -> Result<(), Error> {
        check_path(old_path)?;
        check_path(new_path)?;
        if old_path.is_empty() || new_path.is_empty() {
            return Err(FailureReason::InvalidPath(legacy_files::InvalidPath { tag: () }).into());
        }
        let old_is_directory = self.vault.entry(old_path)?.is_none();
        if old_path == new_path {
            return Ok(());
        }

        let old = old_path
            .iter()
            .map(|name| String::from(*name))
            .collect::<Vec<_>>();
        let new = new_path
            .iter()
            .map(|name| String::from(*name))
            .collect::<Vec<_>>();
        for file in self.open_files.values_mut() {
            if (file.path.starts_with(&old) || file.path == new)
                && let Some(writer) = file.writer.take()
            {
                self.vault.close_writer(writer.id);
            }
        }

        // If the file being replaced is open, it must still be possible to use it. It is copied rather
        // than moved, as it would otherwise be lost if the machine loses power before the end.
        let replaced = self
            .open_files
            .iter()
            .find(|(_, file)| file.path == new && !old_is_directory)
            .map(|(id, _)| *id);
        let copy_path = [
            RESERVED_DIRECTORY.to_string(),
            format!("removed-{}", self.next_id),
        ];
        self.next_id += 1;
        let copy_names = copy_path.each_ref().map(String::as_str);
        if replaced.is_some() {
            let writer = self.vault.open_writer(&copy_names)?;
            let mut offset = 0;
            let outcome = loop {
                let data = match self.vault.read_file(new_path, offset, COPY_LEN) {
                    Ok(data) if data.is_empty() => break Ok(()),
                    Ok(data) => data,
                    Err(err) => break Err(err),
                };
                if let Err(err) = self.vault.write(writer.id, offset, &data) {
                    break Err(err);
                }
                offset += u64::try_from(data.len()).unwrap_or_else(|_| unreachable!());
            };
            self.vault.close_writer(writer.id);
            if let Err(err) = outcome {
                let _ = self.vault.remove(&copy_names);
                return Err(err.into());
            }
        }

        if let Err(err) = self.vault.rename(old_path, new_path) {
            if replaced.is_some() {
                let _ = self.vault.remove(&copy_names);
            }
            return Err(err.into());
        }

        if let Some(file) = replaced.and_then(|id| self.open_files.get_mut(&id)) {
            self.dates.rename(&new, &copy_path);
            file.path = copy_path.to_vec();
        }
        self.dates.rename(&old, &new);
        for file in self.open_files.values_mut() {
            if let Some(rest) = file.path.strip_prefix(&old[..]) {
                file.path = [&new[..], rest].concat();
            }
        }
        for path in [&old, &new] {
            self.dates.set(&path[..path.len() - 1], now, true);
        }
        Ok(())
    }

    /// Waits until all the previous modifications are physically stored.
    pub fn flush(&mut self) -> Result<(), Error> {
        for file in self.open_files.values_mut() {
            let date = self.dates.get(&file.path);
            if date != file.stored_date {
                file.stored_date = date;
                self.dates.set(&file.path, date, true);
            }
        }
        self.store_dates();
        Ok(self.vault.flush()?)
    }
}

/// Returns an error if the users aren't allowed to use the given path. The handler of
/// `persistent-storage` verifies everything else.
fn check_path(path: &[&str]) -> Result<(), Error> {
    if path.first() == Some(&RESERVED_DIRECTORY) {
        return Err(FailureReason::InvalidPath(legacy_files::InvalidPath { tag: () }).into());
    }
    Ok(())
}
