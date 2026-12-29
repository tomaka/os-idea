// Copyright 2026  Pierre Krieger

//! Implementation of the `cache` interface.
//!
//! Each user of the interface has its own directory, named `cache-` followed with its public key. It
//! is created when the user connects, and destroyed with all its content when the user terminates.
//! Each entry is a file of this directory, that contains the value and whose name is a number.
//!
//! Everything else, such as the keys and the expirations, is only in memory. As all the users
//! terminate at the latest when the system stops, the directories that already exist when starting to
//! use a filesystem are leftovers, and are destroyed.
//!
//! When there isn't enough space for a new entry, the entries that haven't been used for the longest
//! time are removed. They are taken from the user that uses the most space, so that a program that
//! stores a lot of data has no consequence on the other ones.

use crate::filesystem::{Error, Filesystem};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec::Vec,
};

mod tests;

/// State of the implementation of the `cache` interface.
pub struct Storage<TFs> {
    /// Path of the directory that contains the directories of the users.
    directory: Vec<String>,
    /// Maximum value of [`Storage::total_size`].
    max_size: u64,
    /// Where to store the files. `None` if the filesystem isn't available, in which case there isn't
    /// any entry.
    filesystem: Option<TFs>,
    /// All the users that are currently connected. The keys are their public keys.
    users: BTreeMap<[u8; 32], User>,
    /// Total size of all the files, as calculated by [`allocated_size`]. Includes the ones that
    /// couldn't be removed.
    total_size: u64,
    /// Entries that expire, starting with the first one to expire. Contains the moment when the entry
    /// expires, the public key of the user, and the key in [`User::entries`].
    expirations: BTreeSet<(u64, [u8; 32], [u8; 32])>,
    /// Name of the next file. Names are never reused, as removing a file can fail.
    next_file: u64,
    /// Next value of [`Entry::last_use`].
    next_use: u64,
}

/// See [`Storage::users`].
struct User {
    /// Name of the directory of the user.
    directory: String,
    /// `true` if the directory has been created.
    is_created: bool,
    /// The keys are the BLAKE3 hashes of the keys chosen by the user. In addition to using a known
    /// amount of memory, this makes it impossible for a user to choose keys that conflict.
    entries: BTreeMap<[u8; 32], Entry>,
    /// Keys in [`User::entries`], indexed by the value of [`Entry::last_use`].
    by_last_use: BTreeMap<u64, [u8; 32]>,
    /// Same as [`Storage::total_size`], but only for the files of this user.
    size: u64,
}

/// See [`User::entries`].
struct Entry {
    /// Name of the file that contains the value.
    file: String,
    /// Size of the value in bytes.
    len: u64,
    /// Moment when the entry expires, if any.
    expiration: Option<u64>,
    /// The higher the value, the more recently the entry has been set or read.
    last_use: u64,
}

impl<TFs: Filesystem> Storage<TFs> {
    /// Initializes a new [`Storage`] without any user nor filesystem.
    ///
    /// `directory` is the path of the directory where to store everything. `max_size` is the maximum
    /// size in bytes of all the files together. The size of each file is rounded up, as done by most
    /// filesystems.
    pub fn new(directory: Vec<String>, max_size: u64) -> Self {
        Storage {
            directory,
            max_size,
            filesystem: None,
            users: BTreeMap::new(),
            total_size: 0,
            expirations: BTreeSet::new(),
            next_file: 0,
            next_use: 0,
        }
    }

    /// Changes the filesystem where the files are stored. `None` if it isn't available.
    ///
    /// All the entries disappear.
    pub fn set_filesystem(&mut self, filesystem: Option<TFs>) {
        self.filesystem = None;
        self.total_size = 0;
        self.expirations.clear();
        for user in self.users.values_mut() {
            user.is_created = false;
            user.entries.clear();
            user.by_last_use.clear();
            user.size = 0;
        }

        let Some(mut filesystem) = filesystem else {
            return;
        };
        let directory = self
            .directory
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        for len in 1..=directory.len() {
            // If this fails for another reason than the directory already existing, listing its
            // content below fails as well.
            let _ = filesystem.create_directory(&directory[..len]);
        }
        let Ok(names) = filesystem.list_directory_unordered(&directory) else {
            return;
        };
        for name in names {
            // The filesystem isn't used if there are leftovers that can't be removed, as their size
            // isn't known and the maximum size could thus be exceeded.
            // The names are checked, in order to never destroy anything that this module hasn't
            // created if the wrong directory has been configured.
            if name
                .strip_prefix("cache-")
                .is_some_and(|key| key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()))
                && remove_user_directory(&mut filesystem, &directory, &name).is_err()
            {
                return;
            }
        }
        for user in self.users.values_mut() {
            user.create_directory(&mut filesystem, &directory);
        }
        self.filesystem = Some(filesystem);
    }

    /// Must be called when a user of the interface connects. Creates its directory.
    pub fn user_connected(&mut self, public_key: [u8; 32]) {
        let mut user = User {
            directory: format!("cache-{}", blake3::Hash::from_bytes(public_key)),
            is_created: false,
            entries: BTreeMap::new(),
            by_last_use: BTreeMap::new(),
            size: 0,
        };
        if let Some(filesystem) = &mut self.filesystem {
            let directory = self
                .directory
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            user.create_directory(filesystem, &directory);
        }
        self.users.insert(public_key, user);
    }

    /// Must be called when a user of the interface terminates. Destroys its directory.
    pub fn user_terminated(&mut self, public_key: &[u8; 32]) {
        let Some(user) = self.users.remove(public_key) else {
            return;
        };
        for (key, entry) in &user.entries {
            if let Some(expiration) = entry.expiration {
                self.expirations.remove(&(expiration, *public_key, *key));
            }
        }
        if let Some(filesystem) = &mut self.filesystem {
            let directory = self
                .directory
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            // In case of failure, the files still count towards the maximum size. They are removed the
            // next time that the filesystem is connected.
            if remove_user_directory(filesystem, &directory, &user.directory).is_ok() {
                self.total_size -= user.size;
            }
        }
    }

    /// Returns the value of an entry, or `None` if there is no such entry.
    ///
    /// `now` is the number of nanoseconds since an arbitrary moment. It must never decrease.
    pub fn get(&mut self, public_key: &[u8; 32], key: &[u8], now: u64) -> Option<Vec<u8>> {
        self.remove_expired(now);

        let key = *blake3::hash(key).as_bytes();
        let user = self.users.get_mut(public_key)?;
        let entry = user.entries.get_mut(&key)?;
        user.by_last_use.remove(&entry.last_use);
        entry.last_use = self.next_use;
        user.by_last_use.insert(entry.last_use, key);
        self.next_use += 1;

        let path = self
            .directory
            .iter()
            .chain([&user.directory, &entry.file])
            .map(String::as_str)
            .collect::<Vec<_>>();
        let Some(filesystem) = &mut self.filesystem else {
            // There isn't any entry if there is no filesystem.
            unreachable!()
        };
        match filesystem.read_file(&path, entry.len) {
            Ok(value) if u64::try_from(value.len()) == Ok(entry.len) => Some(value),
            // Something else has modified the file, or the disk has failed.
            _ => {
                self.remove_entry(public_key, &key);
                None
            }
        }
    }

    /// Sets the value of an entry. `expiration` is the number of nanoseconds after which it expires.
    ///
    /// See [`Storage::get`] for `now`.
    pub fn set(
        &mut self,
        public_key: &[u8; 32],
        key: &[u8],
        value: &[u8],
        expiration: Option<u64>,
        now: u64,
    ) {
        self.remove_expired(now);

        let key = *blake3::hash(key).as_bytes();
        // Done even if the new value can't be stored, as the previous one is obsolete.
        self.remove_entry(public_key, &key);
        if expiration == Some(0) {
            return;
        }

        let len = u64::try_from(value.len()).unwrap_or_else(|_| unreachable!());
        let size = allocated_size(len);
        // Lowered each time that the filesystem turns out to be full.
        let mut max_size = self.max_size;
        loop {
            if self.filesystem.is_none() || size > max_size {
                return;
            }
            while self.total_size > max_size - size {
                let Some((largest_user, oldest)) = self
                    .users
                    .iter()
                    .filter_map(|(user_key, user)| {
                        let (_, oldest) = user.by_last_use.first_key_value()?;
                        Some((user.size, *user_key, *oldest))
                    })
                    .max()
                    .map(|(_, user_key, oldest)| (user_key, oldest))
                else {
                    // All the space is used by files that can't be removed.
                    return;
                };
                self.remove_entry(&largest_user, &oldest);
            }

            let (Some(filesystem), Some(user)) =
                (&mut self.filesystem, self.users.get_mut(public_key))
            else {
                return;
            };
            let directory = self
                .directory
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            // Creating the directory might have failed previously.
            user.create_directory(filesystem, &directory);
            if !user.is_created {
                return;
            }

            let file = format!("{}", self.next_file);
            self.next_file += 1;
            let path = directory
                .into_iter()
                .chain([&*user.directory, &*file])
                .collect::<Vec<_>>();
            let outcome = filesystem.create_file(&path, value);
            if outcome.is_ok() || !matches!(filesystem.remove(&path), Ok(()) | Err(Error::NotFound))
            {
                user.size += size;
                self.total_size += size;
            }
            match outcome {
                Ok(()) => {
                    let expiration = expiration.and_then(|expiration| now.checked_add(expiration));
                    if let Some(expiration) = expiration {
                        self.expirations.insert((expiration, *public_key, key));
                    }
                    user.by_last_use.insert(self.next_use, key);
                    user.entries.insert(
                        key,
                        Entry {
                            file,
                            len,
                            expiration,
                            last_use: self.next_use,
                        },
                    );
                    self.next_use += 1;
                    return;
                }
                // The filesystem also contains other things than the cache. Make some space by
                // removing other entries.
                Err(Error::NoSpaceLeft) => max_size = max_size.min(self.total_size),
                Err(_) => return,
            }
        }
    }

    /// Removes all the entries that have expired.
    fn remove_expired(&mut self, now: u64) {
        while let Some((expiration, user, key)) = self.expirations.first().copied()
            && expiration <= now
        {
            self.remove_entry(&user, &key);
        }
    }

    /// Removes an entry and its file. Does nothing if it doesn't exist.
    fn remove_entry(&mut self, public_key: &[u8; 32], key: &[u8; 32]) {
        let Some(user) = self.users.get_mut(public_key) else {
            return;
        };
        let Some(entry) = user.entries.remove(key) else {
            return;
        };
        user.by_last_use.remove(&entry.last_use);
        if let Some(expiration) = entry.expiration {
            self.expirations.remove(&(expiration, *public_key, *key));
        }

        let path = self
            .directory
            .iter()
            .chain([&user.directory, &entry.file])
            .map(String::as_str)
            .collect::<Vec<_>>();
        let Some(filesystem) = &mut self.filesystem else {
            // There isn't any entry if there is no filesystem.
            unreachable!()
        };
        // In case of failure, the file still counts towards the maximum size. It is removed at the
        // latest at the same time as the directory.
        if let Ok(()) | Err(Error::NotFound) = filesystem.remove(&path) {
            let size = allocated_size(entry.len);
            user.size -= size;
            self.total_size -= size;
        }
    }
}

impl User {
    /// Creates the directory of the user if it isn't created yet. `parent` is the path of the
    /// directory that contains it. Updates [`User::is_created`].
    fn create_directory(&mut self, filesystem: &mut impl Filesystem, parent: &[&str]) {
        if self.is_created {
            return;
        }
        let path = parent
            .iter()
            .copied()
            .chain([&*self.directory])
            .collect::<Vec<_>>();
        // The directory can only already exist if a previous operation has had an effect despite
        // having failed.
        self.is_created = matches!(
            filesystem.create_directory(&path),
            Ok(()) | Err(Error::AlreadyExists)
        );
    }
}

/// Removes the directory of a user and all the files that it contains. `parent` is the path of the
/// directory that contains it. Succeeds if the directory doesn't exist.
fn remove_user_directory(
    filesystem: &mut impl Filesystem,
    parent: &[&str],
    name: &str,
) -> Result<(), Error> {
    let path = parent.iter().copied().chain([name]).collect::<Vec<_>>();
    let files = match filesystem.list_directory_unordered(&path) {
        Ok(files) => files,
        Err(Error::NotFound) => return Ok(()),
        Err(err) => return Err(err),
    };
    for file in &files {
        let path = path.iter().copied().chain([&**file]).collect::<Vec<_>>();
        match filesystem.remove(&path) {
            Ok(()) | Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
    }
    match filesystem.remove(&path) {
        Ok(()) | Err(Error::NotFound) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Returns the space that a file of the given length uses. This is an estimation, as it depends on the
/// filesystem.
///
/// Because it is never 0, the maximum size also limits the number of files and the memory that the
/// entries use.
fn allocated_size(len: u64) -> u64 {
    len.max(1)
        .checked_next_multiple_of(4096)
        .unwrap_or(u64::MAX)
}
