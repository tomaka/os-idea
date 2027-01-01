// Copyright 2026  Pierre Krieger

//! Modification dates of files and directories, and how they are stored.
//!
//! The dates are stored as a log, in other words as the list of all the changes that have been made to
//! them. Storing a change thus only requires writing a few bytes at the end of the log. The log
//! consists in a list of batches. Each batch contains:
//!
//! - The length of the changes in bytes, as a little endian `u32`.
//! - The FNV-1a hash of the changes, as a little endian `u64`. If the machine loses power while a batch
//!   is being written, this makes it possible to detect it.
//! - The changes. See [`Dates::set`], [`Dates::remove`], and [`Dates::rename`].

use alloc::{borrow::ToOwned as _, collections::BTreeMap, string::String, vec::Vec};
use core::hash::Hasher as _;

/// First byte of a change that sets a date. Followed with the date and the path.
const CHANGE_SET: u8 = 0;
/// First byte of a change that removes the dates of a path and of everything inside of it. Followed
/// with the path.
const CHANGE_REMOVE: u8 = 1;
/// First byte of a change that moves the dates of a path and of everything inside of it. Followed with
/// the old path and the new path.
const CHANGE_RENAME: u8 = 2;

/// Modification dates, in nanoseconds since 1970-01-01 00:00:00 TAI.
pub struct Dates {
    /// The keys are the paths.
    dates: BTreeMap<Vec<String>, u64>,
    /// Encoded changes that haven't been stored yet.
    changes: Vec<u8>,
}

impl Dates {
    /// Loads the dates from the content of the log. Also returns the length of the valid part of the
    /// log. What follows must be removed before adding anything to the log.
    pub fn from_log(log: &[u8]) -> (Self, usize) {
        let mut dates = Dates {
            dates: BTreeMap::new(),
            changes: Vec::new(),
        };
        let mut remaining = log;
        while let Some((len, rest)) = remaining.split_first_chunk::<4>()
            && let Some((hash, rest)) = rest.split_first_chunk::<8>()
            && let Ok(len) = usize::try_from(u32::from_le_bytes(*len))
            && let Some((mut changes, rest)) = rest.split_at_checked(len)
        {
            let mut hasher = fnv::FnvHasher::default();
            hasher.write(changes);
            if hasher.finish() != u64::from_le_bytes(*hash) {
                break;
            }
            // If a change isn't valid despite the hash, the rest of the batch is ignored.
            while let Some((kind, rest)) = changes.split_first() {
                changes = rest;
                if *kind == CHANGE_SET
                    && let Some((date, rest)) = changes.split_first_chunk::<8>()
                    && let Some((path, rest)) = decode_path(rest)
                {
                    dates.dates.insert(path, u64::from_le_bytes(*date));
                    changes = rest;
                } else if *kind == CHANGE_REMOVE
                    && let Some((path, rest)) = decode_path(changes)
                {
                    dates.remove(&path);
                    changes = rest;
                } else if *kind == CHANGE_RENAME
                    && let Some((old_path, rest)) = decode_path(changes)
                    && let Some((new_path, rest)) = decode_path(rest)
                {
                    dates.rename(&old_path, &new_path);
                    changes = rest;
                } else {
                    break;
                }
            }
            remaining = rest;
        }
        // The functions above believe that these changes are new.
        dates.changes.clear();
        (dates, log.len() - remaining.len())
    }

    /// Returns a log that contains all the dates, and that can replace the existing one. Includes the
    /// changes that haven't been stored yet.
    pub fn to_log(&self) -> Vec<u8> {
        let mut log = Vec::new();
        let mut changes = Vec::new();
        let mut dates = self.dates.iter().peekable();
        while let Some((path, date)) = dates.next() {
            encode_set(&mut changes, path, *date);
            // Arbitrary limit that guarantees that the length of a batch fits in a `u32`.
            if changes.len() >= 65536 || dates.peek().is_none() {
                encode_batch(&mut log, &changes);
                changes.clear();
            }
        }
        log
    }

    /// Returns what must be added at the end of the log in order to store all the changes. Empty if
    /// everything is already stored.
    pub fn unstored_changes(&self) -> Vec<u8> {
        let mut batch = Vec::new();
        if !self.changes.is_empty() {
            encode_batch(&mut batch, &self.changes);
        }
        batch
    }

    /// Must be called after either the return value of [`Dates::unstored_changes`] has been added to
    /// the log, or the log has been replaced with the return value of [`Dates::to_log`].
    #[inline]
    pub fn set_stored(&mut self) {
        self.changes.clear();
    }

    /// Returns the date of a path, or 0 if it isn't known.
    pub fn get(&self, path: &[String]) -> u64 {
        self.dates.get(path).copied().unwrap_or(0)
    }

    /// Changes the date of a path. If `must_store` is `false`, the change is lost when the program
    /// stops, unless this function is called again with `true`.
    pub fn set(&mut self, path: &[String], date: u64, must_store: bool) {
        self.dates.insert(path.to_vec(), date);
        if must_store {
            encode_set(&mut self.changes, path, date);
        }
    }

    /// Forgets the date of a path and of everything inside of it.
    pub fn remove(&mut self, path: &[String]) {
        while let Some(found) = self
            .dates
            .range(path.to_vec()..)
            .next()
            .map(|(found, _)| found)
            .filter(|found| found.starts_with(path))
            .cloned()
        {
            self.dates.remove(&found);
        }
        self.changes.push(CHANGE_REMOVE);
        encode_path(&mut self.changes, path);
    }

    /// Moves the date of a path and of everything inside of it. Replaces the ones of the new path. None
    /// of the two paths can be inside of the other.
    pub fn rename(&mut self, old_path: &[String], new_path: &[String]) {
        let num_changes = self.changes.len();
        self.remove(new_path);
        while let Some(path) = self
            .dates
            .range(old_path.to_vec()..)
            .next()
            .map(|(path, _)| path)
            .filter(|path| path.starts_with(old_path))
            .cloned()
        {
            let Some(date) = self.dates.remove(&path) else {
                unreachable!()
            };
            self.dates
                .insert([new_path, &path[old_path.len()..]].concat(), date);
        }
        // Loading this change also removes the dates of the new path.
        self.changes.truncate(num_changes);
        self.changes.push(CHANGE_RENAME);
        encode_path(&mut self.changes, old_path);
        encode_path(&mut self.changes, new_path);
    }
}

/// Adds a batch to a log.
///
/// # Panic
///
/// Panics if the changes are larger than 4 GiB.
fn encode_batch(log: &mut Vec<u8>, changes: &[u8]) {
    let Ok(len) = u32::try_from(changes.len()) else {
        panic!("too many changes")
    };
    let mut hasher = fnv::FnvHasher::default();
    hasher.write(changes);
    log.extend_from_slice(&len.to_le_bytes());
    log.extend_from_slice(&hasher.finish().to_le_bytes());
    log.extend_from_slice(changes);
}

/// Adds a change that sets a date.
fn encode_set(changes: &mut Vec<u8>, path: &[String], date: u64) {
    changes.push(CHANGE_SET);
    changes.extend_from_slice(&date.to_le_bytes());
    encode_path(changes, path);
}

/// Encodes a path, as the names each followed with a null character, which names can't contain, then
/// another null character.
fn encode_path(changes: &mut Vec<u8>, path: &[String]) {
    for name in path {
        changes.extend_from_slice(name.as_bytes());
        changes.push(0);
    }
    changes.push(0);
}

/// Decodes a path, and returns it alongside with what follows. Returns `None` if it is invalid.
fn decode_path(mut data: &[u8]) -> Option<(Vec<String>, &[u8])> {
    let mut path = Vec::new();
    loop {
        let len = data.iter().position(|byte| *byte == 0)?;
        let name = core::str::from_utf8(&data[..len]).ok()?;
        data = &data[len + 1..];
        // Names are never empty.
        if name.is_empty() {
            return Some((path, data));
        }
        path.push(name.to_owned());
    }
}
