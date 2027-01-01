// Copyright 2026  Pierre Krieger

//! Implementation of the `persistent-storage` interface.
//!
//! Each vault has its own directory, named `vault-` followed with the hash of the public key and
//! message. It is created the first time that the vault is unlocked, and is never
//! destroyed.
//!
//! The names chosen by the users of the interface are never used on the filesystem, as many
//! filesystems aren't case-sensitive or don't support all the characters. Instead, the directory of a
//! vault contains:
//!
//! - One file per file of the vault, that has the same content and whose name is a number.
//! - Two files named `index-0` and `index-1`, that contain the tree of directories, and the number
//!   of each file. See [`encode_entry`].
//!
//! The modification date of a file is the one that the filesystem provides. The ones of directories are
//! in the index.
//!
//! Every modification of the tree writes the entire new index to one of the two index files. The
//! most recent valid one is used when unlocking the vault. As the previous index is always physically
//! written before starting to overwrite the one before it, there is a valid index no matter when the
//! machine loses power, and all modifications of the tree are atomic even if the filesystem doesn't
//! provide any such guarantee. Similarly, a file that is no longer in the tree is only removed once
//! the index is physically written.

// TODO: there is no limit to the space that a vault can use, and a program can thus prevent all the
// other ones from storing anything

use crate::{
    filesystem::{Error, FileMetadata, Filesystem},
    persistent_storage::{self, FailureReason},
};
use alloc::{
    borrow::ToOwned as _,
    collections::BTreeMap,
    format,
    string::{String, ToString as _},
    vec::Vec,
};
use core::mem;

mod tests;

/// Identifies a vault.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct VaultKey {
    /// Name of the directory of the vault.
    directory: String,
}

/// State of the implementation of the `persistent-storage` interface.
pub struct Vaults<TFs> {
    /// Path of the directory that contains the directories of the vaults.
    directory: Vec<String>,
    /// Where to store the files. `None` if the filesystem isn't available, in which case no vault is
    /// unlocked.
    filesystem: Option<TFs>,
    /// All the users that are currently connected. The keys are their public keys.
    users: BTreeMap<[u8; 32], User>,
    /// All the vaults that are unlocked at least once.
    vaults: BTreeMap<VaultKey, Vault>,
}

/// See [`Vaults::users`].
struct User {
    /// Vaults that the user has opened. The keys are the identifiers used in the interface.
    vaults: BTreeMap<u64, UserVault>,
    /// Writers that the user has opened. The keys are the identifiers used in the interface.
    writers: BTreeMap<u64, Writer>,
    /// Next key to insert in [`User::vaults`] or [`User::writers`].
    next_id: u64,
}

/// See [`User::vaults`].
enum UserVault {
    /// The content of the vault can't be accessed.
    Locked {
        /// Public key that identifies the vault.
        public_key: [u8; 32],
        /// Message that identifies the vault.
        message: Vec<u8>,
        challenge: [u8; 32],
        /// `true` if a valid signature has been provided, and the vault is only waiting for the
        /// filesystem.
        is_signed: bool,
    },
    /// Contains the key in [`Vaults::vaults`].
    Unlocked(VaultKey),
}

/// See [`User::writers`].
struct Writer {
    /// Key in [`User::vaults`]. The vault is always unlocked.
    vault: u64,
    /// Path of the file. Can't change, as a file that has a writer can't be moved.
    path: Vec<String>,
}

/// See [`Vaults::vaults`].
struct Vault {
    /// Path of the directory of the vault.
    directory: Vec<String>,
    /// Number of [`UserVault::Unlocked`] that refer to this vault.
    num_unlocked: usize,
    /// Always a [`Entry::Directory`].
    root: Entry,
    /// Number of the next file. Never reused, as removing a file can fail.
    next_file: u64,
    /// Which of the two index files contains [`Vault::root`]. `None` if the tree has never been
    /// written, in which case it is empty.
    current_index: Option<bool>,
    /// Version of the index in [`Vault::current_index`].
    version: u64,
    /// `true` if the index in [`Vault::current_index`] is known to be physically written.
    is_index_flushed: bool,
    /// `true` if writing the other index file than [`Vault::current_index`] has failed. It might
    /// nonetheless be valid, and would then be used the next time that the vault is unlocked.
    is_other_index_invalid: bool,
    /// Numbers of the files that are no longer in the tree, and that must be removed once the index is
    /// physically written.
    obsolete_files: Vec<u64>,
}

/// File or directory of a vault.
#[derive(Clone)]
enum Entry {
    File {
        /// Name of the file in the directory of the vault.
        number: u64,
        /// In bytes.
        size: u64,
        /// See [`FileMetadata::modified`]. `None` if the file has been modified since the last time that
        /// the filesystem has been asked for it.
        modified: Option<u64>,
        has_writer: bool,
    },
    Directory {
        /// The keys are the names.
        children: BTreeMap<String, Entry>,
        /// When `children` has been modified for the last time, not including the content of the
        /// children. Same format as [`FileMetadata::modified`].
        modified: u64,
    },
}

/// Returned by [`Vaults::unlock_vault`] and [`Vaults::finish_unlock_vault`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockVaultError {
    /// The user hasn't opened this vault.
    NotOpen,
    /// The vault is already unlocked, or is waiting for the filesystem.
    AlreadyUnlocked,
    /// The signature doesn't match the public key, the message, and the challenge.
    InvalidSignature,
    /// The signature is valid, but the filesystem isn't available. [`Vaults::finish_unlock_vault`] must
    /// be called once it is.
    WaitingForFilesystem,
    /// The signature is valid, but the content of the vault couldn't be read.
    LoadFailed,
}

/// The content of a vault couldn't be read.
struct LoadError;

/// Returned by [`Vaults::open_writer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedWriter {
    /// Identifier of the writer.
    pub writer: u64,
    /// Current size of the file in bytes.
    pub size: u64,
}

impl<TFs: Filesystem> Vaults<TFs> {
    /// Initializes a new [`Vaults`] without any user nor filesystem.
    ///
    /// `directory` is the path of the directory where to store everything.
    pub fn new(directory: Vec<String>) -> Self {
        Vaults {
            directory,
            filesystem: None,
            users: BTreeMap::new(),
            vaults: BTreeMap::new(),
        }
    }

    /// Changes the filesystem where the files are stored. `None` if it isn't available.
    ///
    /// All the unlocked vaults and all the writers are closed. The locked vaults remain open.
    pub fn set_filesystem(&mut self, mut filesystem: Option<TFs>) {
        if let Some(filesystem) = &mut filesystem {
            let directory = self
                .directory
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            for len in 1..=directory.len() {
                // If this fails for another reason than the directory already existing, opening a vault
                // fails as well.
                let _ = filesystem.create_directory(&directory[..len]);
            }
        }
        self.filesystem = filesystem;
        self.vaults.clear();
        for user in self.users.values_mut() {
            user.vaults
                .retain(|_, vault| matches!(vault, UserVault::Locked { .. }));
            user.writers.clear();
        }
    }

    /// Must be called when a user of the interface connects.
    pub fn user_connected(&mut self, public_key: [u8; 32]) {
        self.users.insert(
            public_key,
            User {
                vaults: BTreeMap::new(),
                writers: BTreeMap::new(),
                next_id: 0,
            },
        );
    }

    /// Must be called when a user of the interface terminates. Closes all its vaults.
    pub fn user_terminated(&mut self, public_key: &[u8; 32]) {
        while let Some(vault) = self
            .users
            .get(public_key)
            .and_then(|user| user.vaults.keys().next().copied())
        {
            self.close_vault(public_key, vault);
        }
        self.users.remove(public_key);
    }

    /// Opens a vault, and returns its identifier. It is locked until [`Vaults::unlock_vault`] is called.
    ///
    /// `challenge` must be generated for this call by a cryptographically secure random number
    /// generator.
    ///
    /// # Panic
    ///
    /// Panics if the user isn't connected.
    pub fn open_vault(
        &mut self,
        public_key: &[u8; 32],
        vault_public_key: [u8; 32],
        message: Vec<u8>,
        challenge: [u8; 32],
    ) -> u64 {
        let Some(user) = self.users.get_mut(public_key) else {
            panic!("the user isn't connected")
        };
        let id = user.next_id;
        user.next_id += 1;
        user.vaults.insert(
            id,
            UserVault::Locked {
                public_key: vault_public_key,
                message,
                challenge,
                is_signed: false,
            },
        );
        id
    }

    /// Unlocks a vault if `signature` is a signature of the concatenation of its message and its
    /// challenge, made with the private key that corresponds to its public key.
    pub fn unlock_vault(
        &mut self,
        public_key: &[u8; 32],
        vault: u64,
        signature: &[u8; 64],
    ) -> Result<(), UnlockVaultError> {
        match self
            .users
            .get_mut(public_key)
            .and_then(|user| user.vaults.get_mut(&vault))
        {
            None => return Err(UnlockVaultError::NotOpen),
            Some(
                UserVault::Unlocked(_)
                | UserVault::Locked {
                    is_signed: true, ..
                },
            ) => return Err(UnlockVaultError::AlreadyUnlocked),
            Some(UserVault::Locked {
                public_key,
                message,
                challenge,
                is_signed,
            }) => {
                // The strict verification refuses the few public keys for which anyone can create
                // valid signatures.
                // As the challenge has a fixed length, there is only one way to split what is signed.
                ed25519_dalek::VerifyingKey::from_bytes(public_key)
                    .and_then(|key| {
                        key.verify_strict(
                            &[&**message, &*challenge].concat(),
                            &ed25519_dalek::Signature::from_bytes(signature),
                        )
                    })
                    .map_err(|_| UnlockVaultError::InvalidSignature)?;
                *is_signed = true;
            }
        }
        self.finish_unlock_vault(public_key, vault)
    }

    /// Unlocks a vault for which [`Vaults::unlock_vault`] has returned
    /// [`UnlockVaultError::WaitingForFilesystem`].
    pub fn finish_unlock_vault(
        &mut self,
        public_key: &[u8; 32],
        vault: u64,
    ) -> Result<(), UnlockVaultError> {
        let Some(user_vault) = self
            .users
            .get_mut(public_key)
            .and_then(|user| user.vaults.get_mut(&vault))
        else {
            return Err(UnlockVaultError::NotOpen);
        };
        let UserVault::Locked {
            public_key,
            message,
            is_signed,
            ..
        } = user_vault
        else {
            return Err(UnlockVaultError::AlreadyUnlocked);
        };
        if !*is_signed {
            return Err(UnlockVaultError::InvalidSignature);
        }
        let Some(filesystem) = &mut self.filesystem else {
            return Err(UnlockVaultError::WaitingForFilesystem);
        };

        // The public key has a fixed length, and two different vaults thus never have the same
        // input.
        let hash = blake3::Hasher::new()
            .update(public_key)
            .update(message)
            .finalize();
        let key = VaultKey {
            directory: format!("vault-{hash}"),
        };
        if let Some(vault) = self.vaults.get_mut(&key) {
            vault.num_unlocked += 1;
        } else {
            let directory = self
                .directory
                .iter()
                .chain([&key.directory])
                .cloned()
                .collect::<Vec<_>>();
            let Ok(vault) = Vault::load(filesystem, directory) else {
                *is_signed = false;
                return Err(UnlockVaultError::LoadFailed);
            };
            self.vaults.insert(key.clone(), vault);
        }
        *user_vault = UserVault::Unlocked(key);
        Ok(())
    }

    /// Closes a vault, locked or not, and all the writers opened through it. Does nothing if it isn't open.
    pub fn close_vault(&mut self, public_key: &[u8; 32], vault: u64) {
        let Some(user) = self.users.get_mut(public_key) else {
            return;
        };
        let writers = user
            .writers
            .iter()
            .filter(|(_, writer)| writer.vault == vault)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for writer in writers {
            self.close_writer(public_key, writer);
        }

        let Some(UserVault::Unlocked(key)) = self
            .users
            .get_mut(public_key)
            .and_then(|user| user.vaults.remove(&vault))
        else {
            return;
        };
        let (Some(filesystem), Some(vault)) = (&mut self.filesystem, self.vaults.get_mut(&key))
        else {
            // No vault is unlocked if there is no filesystem.
            unreachable!()
        };
        vault.num_unlocked -= 1;
        if vault.num_unlocked == 0 {
            if !vault.obsolete_files.is_empty() || vault.is_other_index_invalid {
                // In case of failure, the obsolete files are found again the next time that the vault
                // is opened.
                let _ = vault.flush(filesystem);
            }
            self.vaults.remove(&key);
        }
    }

    /// Waits until everything that has been written is physically stored.
    pub fn flush(&mut self, public_key: &[u8; 32], vault: u64) -> Result<(), FailureReason> {
        let (vault, filesystem) = self.vault(public_key, vault)?;
        vault.flush(filesystem)
    }

    /// Returns the content of a directory, ordered by name.
    pub fn list_directory_by_name(
        &mut self,
        public_key: &[u8; 32],
        vault: u64,
        path: &[&str],
    ) -> Result<Vec<persistent_storage::DirectoryEntry<'_>>, FailureReason> {
        let (vault, filesystem) = self.vault(public_key, vault)?;
        check_path(path)?;
        vault
            .root
            .descendant(path)?
            .children()?
            .iter_mut()
            .map(|(name, entry)| {
                Ok(persistent_storage::DirectoryEntry {
                    name,
                    kind: entry.kind(&vault.directory, filesystem)?,
                })
            })
            .collect::<Result<Vec<_>, _>>()
    }

    /// Returns what is found at the given path.
    pub fn entry(
        &mut self,
        public_key: &[u8; 32],
        vault: u64,
        path: &[&str],
    ) -> Result<persistent_storage::EntryKind, FailureReason> {
        let (vault, filesystem) = self.vault(public_key, vault)?;
        check_path(path)?;
        vault
            .root
            .descendant(path)?
            .kind(&vault.directory, filesystem)
    }

    /// Creates an empty directory.
    ///
    /// `now` is the current date, in nanoseconds since 1970-01-01 00:00:00 TAI.
    pub fn create_directory(
        &mut self,
        public_key: &[u8; 32],
        vault: u64,
        path: &[&str],
        now: u64,
    ) -> Result<(), FailureReason> {
        let (vault, filesystem) = self.vault(public_key, vault)?;
        check_path(path)?;
        let mut root = vault.root.clone();
        let Some((name, parent)) = path.split_last() else {
            return Err(FailureReason::AlreadyExists(
                persistent_storage::AlreadyExists { tag: () },
            ));
        };
        let siblings = root.descendant(parent)?.modify_children(now)?;
        if siblings.contains_key(*name) {
            return Err(FailureReason::AlreadyExists(
                persistent_storage::AlreadyExists { tag: () },
            ));
        }
        siblings.insert(
            (*name).to_owned(),
            Entry::Directory {
                children: BTreeMap::new(),
                modified: now,
            },
        );
        vault.set_root(filesystem, root)
    }

    /// Removes a file or an empty directory.
    ///
    /// `now` is the current date, in nanoseconds since 1970-01-01 00:00:00 TAI.
    pub fn remove(
        &mut self,
        public_key: &[u8; 32],
        vault: u64,
        path: &[&str],
        now: u64,
    ) -> Result<(), FailureReason> {
        let (vault, filesystem) = self.vault(public_key, vault)?;
        check_path(path)?;
        let mut root = vault.root.clone();
        let Some((name, parent)) = path.split_last() else {
            return Err(FailureReason::InvalidPath(
                persistent_storage::InvalidPath { tag: () },
            ));
        };
        let removed = root.descendant(parent)?.modify_children(now)?.remove(*name);
        let obsolete_file = match removed {
            None => {
                return Err(FailureReason::NotFound(persistent_storage::NotFound {
                    tag: (),
                }));
            }
            Some(Entry::File {
                has_writer: true, ..
            }) => {
                return Err(FailureReason::HasWriter(persistent_storage::HasWriter {
                    tag: (),
                }));
            }
            Some(Entry::Directory { children, .. }) if !children.is_empty() => {
                return Err(FailureReason::DirectoryNotEmpty(
                    persistent_storage::DirectoryNotEmpty { tag: () },
                ));
            }
            Some(Entry::File { number, .. }) => Some(number),
            Some(Entry::Directory { .. }) => None,
        };
        vault.set_root(filesystem, root)?;
        vault.obsolete_files.extend(obsolete_file);
        Ok(())
    }

    /// Moves a file or directory. If `replace` is `false`, fails if there is already something at the
    /// new path.
    ///
    /// `now` is the current date, in nanoseconds since 1970-01-01 00:00:00 TAI.
    pub fn rename(
        &mut self,
        public_key: &[u8; 32],
        vault: u64,
        old_path: &[&str],
        new_path: &[&str],
        replace: bool,
        now: u64,
    ) -> Result<(), FailureReason> {
        let (vault, filesystem) = self.vault(public_key, vault)?;
        check_path(old_path)?;
        check_path(new_path)?;
        let invalid_path = FailureReason::InvalidPath(persistent_storage::InvalidPath { tag: () });
        let (Some((old_name, old_parent)), Some((new_name, new_parent))) =
            (old_path.split_last(), new_path.split_last())
        else {
            return Err(invalid_path);
        };

        let moved = vault.root.descendant(old_path)?.clone();
        if moved.has_writer() {
            return Err(FailureReason::HasWriter(persistent_storage::HasWriter {
                tag: (),
            }));
        }
        if matches!(moved, Entry::Directory { .. })
            && new_path.len() > old_path.len()
            && new_path.starts_with(old_path)
        {
            return Err(invalid_path);
        }
        // The maximum depth also applies to what the directory contains.
        if new_parent.len() + moved.height() > 32 {
            return Err(invalid_path);
        }

        let obsolete_file = match vault
            .root
            .descendant(new_parent)?
            .children()?
            .get(*new_name)
        {
            None => None,
            Some(_) if !replace => {
                return Err(FailureReason::AlreadyExists(
                    persistent_storage::AlreadyExists { tag: () },
                ));
            }
            // Nothing to do.
            Some(_) if old_path == new_path => return Ok(()),
            Some(replaced) => match (&moved, replaced) {
                (Entry::File { .. }, Entry::Directory { .. }) => {
                    return Err(FailureReason::NotAFile(persistent_storage::NotAFile {
                        tag: (),
                    }));
                }
                (Entry::Directory { .. }, Entry::File { .. }) => {
                    return Err(FailureReason::NotADirectory(
                        persistent_storage::NotADirectory { tag: () },
                    ));
                }
                (_, Entry::Directory { children, .. }) if !children.is_empty() => {
                    return Err(FailureReason::DirectoryNotEmpty(
                        persistent_storage::DirectoryNotEmpty { tag: () },
                    ));
                }
                (
                    _,
                    Entry::File {
                        has_writer: true, ..
                    },
                ) => {
                    return Err(FailureReason::HasWriter(persistent_storage::HasWriter {
                        tag: (),
                    }));
                }
                (_, Entry::Directory { .. }) => None,
                (_, Entry::File { number, .. }) => Some(*number),
            },
        };

        let mut root = vault.root.clone();
        root.descendant(old_parent)?
            .modify_children(now)?
            .remove(*old_name);
        root.descendant(new_parent)?
            .modify_children(now)?
            .insert((*new_name).to_owned(), moved);
        vault.set_root(filesystem, root)?;
        vault.obsolete_files.extend(obsolete_file);
        Ok(())
    }

    /// Reads a part of a file. The returned data is only shorter than `length` if the end of the file
    /// has been reached. `length` must not be more than 16 MiB.
    pub fn read_file(
        &mut self,
        public_key: &[u8; 32],
        vault: u64,
        path: &[&str],
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, FailureReason> {
        let (vault, filesystem) = self.vault(public_key, vault)?;
        check_path(path)?;
        let Entry::File { number, .. } = vault.root.descendant(path)? else {
            return Err(FailureReason::NotAFile(persistent_storage::NotAFile {
                tag: (),
            }));
        };
        let number = number.to_string();
        filesystem
            .read_file_part(&vault.file_path(&number), offset, length)
            .map_err(to_failure)
    }

    /// Opens a writer, and creates the file if it doesn't exist.
    ///
    /// `now` is the current date, in nanoseconds since 1970-01-01 00:00:00 TAI.
    pub fn open_writer(
        &mut self,
        public_key: &[u8; 32],
        vault_id: u64,
        path: &[&str],
        now: u64,
    ) -> Result<OpenedWriter, FailureReason> {
        let (vault, filesystem) = self.vault(public_key, vault_id)?;
        check_path(path)?;
        let Some((name, parent)) = path.split_last() else {
            return Err(FailureReason::NotAFile(persistent_storage::NotAFile {
                tag: (),
            }));
        };
        let siblings = vault.root.descendant(parent)?.children()?;
        let size = match siblings.get_mut(*name) {
            Some(Entry::Directory { .. }) => {
                return Err(FailureReason::NotAFile(persistent_storage::NotAFile {
                    tag: (),
                }));
            }
            Some(Entry::File {
                has_writer: true, ..
            }) => {
                return Err(FailureReason::HasWriter(persistent_storage::HasWriter {
                    tag: (),
                }));
            }
            Some(Entry::File {
                has_writer, size, ..
            }) => {
                *has_writer = true;
                *size
            }
            None => {
                let number = vault.next_file;
                vault.next_file += 1;
                // If anything fails afterwards, this file isn't in the tree, and is removed the next
                // time that the vault is opened.
                filesystem
                    .create_file(&vault.file_path(&number.to_string()), &[])
                    .map_err(to_failure)?;
                let mut root = vault.root.clone();
                root.descendant(parent)?.modify_children(now)?.insert(
                    (*name).to_owned(),
                    Entry::File {
                        number,
                        size: 0,
                        modified: None,
                        has_writer: true,
                    },
                );
                vault.set_root(filesystem, root)?;
                0
            }
        };

        let Some(user) = self.users.get_mut(public_key) else {
            // The user has opened the vault.
            unreachable!()
        };
        let writer = user.next_id;
        user.next_id += 1;
        user.writers.insert(
            writer,
            Writer {
                vault: vault_id,
                path: path
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect::<Vec<_>>(),
            },
        );
        Ok(OpenedWriter { writer, size })
    }

    /// Closes a writer. Does nothing if it isn't open.
    pub fn close_writer(&mut self, public_key: &[u8; 32], writer: u64) {
        let Some(writer) = self
            .users
            .get_mut(public_key)
            .and_then(|user| user.writers.remove(&writer))
        else {
            return;
        };
        let path = writer.path.iter().map(String::as_str).collect::<Vec<_>>();
        let Ok((vault, _)) = self.vault(public_key, writer.vault) else {
            // Closing a vault first closes its writers.
            unreachable!()
        };
        let Ok(Entry::File { has_writer, .. }) = vault.root.descendant(&path) else {
            // A file that has a writer can't be moved or removed.
            unreachable!()
        };
        *has_writer = false;
    }

    /// Writes data to a file, and makes it larger if necessary.
    pub fn write(
        &mut self,
        public_key: &[u8; 32],
        writer: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<(), FailureReason> {
        self.modify_file(public_key, writer, |filesystem, path, size| {
            filesystem.write_file(path, offset, data)?;
            let len = u64::try_from(data.len()).unwrap_or_else(|_| unreachable!());
            Ok(if len == 0 {
                size
            } else {
                size.max(offset.saturating_add(len))
            })
        })
    }

    /// Changes the size of a file.
    pub fn resize(
        &mut self,
        public_key: &[u8; 32],
        writer: u64,
        size: u64,
    ) -> Result<(), FailureReason> {
        self.modify_file(public_key, writer, |filesystem, path, _| {
            filesystem.resize_file(path, size)?;
            Ok(size)
        })
    }

    /// Modifies the file of a writer.
    ///
    /// `modify` must modify the file at the path passed as parameter, whose current size is also passed
    /// as parameter, and return the new size. It is called a second time if the filesystem is full and
    /// some space could be made.
    fn modify_file(
        &mut self,
        public_key: &[u8; 32],
        writer: u64,
        mut modify: impl FnMut(&mut TFs, &[&str], u64) -> Result<u64, Error>,
    ) -> Result<(), FailureReason> {
        let Some(writer) = self
            .users
            .get(public_key)
            .and_then(|user| user.writers.get(&writer))
        else {
            return Err(FailureReason::WriterNotOpen(
                persistent_storage::WriterNotOpen { tag: () },
            ));
        };
        let vault_id = writer.vault;
        let path = writer.path.clone();
        let path = path.iter().map(String::as_str).collect::<Vec<_>>();
        let (vault, filesystem) = self.vault(public_key, vault_id)?;
        let Ok(Entry::File { number, size, .. }) = vault.root.descendant(&path) else {
            // A file that has a writer can't be moved or removed.
            unreachable!()
        };
        let old_size = *size;
        let name = number.to_string();

        let mut outcome = modify(filesystem, &vault.file_path(&name), old_size);
        if outcome == Err(Error::NoSpaceLeft)
            && !vault.obsolete_files.is_empty()
            && vault.flush(filesystem).is_ok()
        {
            outcome = modify(filesystem, &vault.file_path(&name), old_size);
        }
        let new_size = match &outcome {
            Ok(size) => *size,
            // The operation might have been partially done.
            Err(_) => filesystem
                .file_metadata(&vault.file_path(&name))
                .map_or(old_size, |metadata| metadata.size),
        };
        if let Ok(Entry::File { size, modified, .. }) = vault.root.descendant(&path) {
            *size = new_size;
            // Only asked for when it is necessary, as most programs write a file in many small parts.
            *modified = None;
        }
        outcome.map(|_| ()).map_err(to_failure)
    }

    /// Finds a vault that a user has opened and unlocked.
    fn vault(
        &mut self,
        public_key: &[u8; 32],
        vault: u64,
    ) -> Result<(&mut Vault, &mut TFs), FailureReason> {
        let key = match self
            .users
            .get(public_key)
            .and_then(|user| user.vaults.get(&vault))
        {
            Some(UserVault::Unlocked(key)) => key,
            Some(UserVault::Locked { .. }) => {
                return Err(FailureReason::VaultLocked(
                    persistent_storage::VaultLocked { tag: () },
                ));
            }
            None => {
                return Err(FailureReason::VaultNotOpen(
                    persistent_storage::VaultNotOpen { tag: () },
                ));
            }
        };
        let (Some(vault), Some(filesystem)) = (self.vaults.get_mut(key), &mut self.filesystem)
        else {
            // No vault is unlocked if there is no filesystem.
            unreachable!()
        };
        Ok((vault, filesystem))
    }
}

impl Vault {
    /// Reads the tree of a vault, or creates the directory of the vault if it doesn't exist.
    fn load(filesystem: &mut impl Filesystem, directory: Vec<String>) -> Result<Self, LoadError> {
        let path = directory.iter().map(String::as_str).collect::<Vec<_>>();
        let files = match filesystem.list_files_unordered(&path) {
            Ok(files) => files,
            Err(Error::NotFound) => {
                filesystem.create_directory(&path).map_err(|_| LoadError)?;
                Vec::new()
            }
            Err(_) => return Err(LoadError),
        };

        // Information about each of the files that contain the content of the files of the vault.
        let mut metadata = files
            .iter()
            .filter_map(|(name, metadata)| Some((name.parse::<u64>().ok()?, metadata.clone())))
            .collect::<BTreeMap<_, _>>();
        let mut next_file = metadata
            .last_key_value()
            .map_or(0, |(number, _)| number.saturating_add(1));

        let mut num_index_files = 0;
        // Most recent index, alongside with its version and the file where it is.
        let mut newest = None::<(u64, bool, Vec<u8>)>;
        for index in [false, true] {
            let name = index_name(index);
            let Some((_, FileMetadata { size, .. })) = files.iter().find(|(file, _)| file == name)
            else {
                continue;
            };
            num_index_files += 1;
            let path = path.iter().copied().chain([name]).collect::<Vec<_>>();
            // If the disk fails, don't use the other index, as it might be older.
            let content = filesystem.read_file(&path, *size).map_err(|_| LoadError)?;
            if let Some((version, tree)) = decode_index(&content)
                && newest
                    .as_ref()
                    .is_none_or(|(newest_version, ..)| *newest_version < version)
            {
                newest = Some((version, index, tree.to_vec()));
            }
        }

        let (root, current_index, version) = match newest {
            Some((version, index, tree)) => {
                let mut tree = &*tree;
                let Some(Some(root @ Entry::Directory { .. })) =
                    decode_entry(&mut tree, &mut metadata, &mut next_file)
                else {
                    return Err(LoadError);
                };
                (root, Some(index), version)
            }
            // The second index is only created once the first one is physically written. If it doesn't
            // exist, the machine has lost power before anything has been stored in the vault.
            None if num_index_files < 2 => (
                Entry::Directory {
                    children: BTreeMap::new(),
                    modified: 0,
                },
                None,
                0,
            ),
            None => return Err(LoadError),
        };

        Ok(Vault {
            num_unlocked: 1,
            root,
            next_file,
            // Nothing needs to be physically written if there is no index.
            is_index_flushed: current_index.is_none(),
            current_index,
            version,
            is_other_index_invalid: false,
            // Only contains the files that aren't in the tree, as the other ones have been removed when
            // decoding the tree.
            obsolete_files: metadata.into_keys().collect::<Vec<_>>(),
            directory,
        })
    }

    /// Changes the tree. In case of failure, the tree isn't modified.
    fn set_root(
        &mut self,
        filesystem: &mut impl Filesystem,
        root: Entry,
    ) -> Result<(), FailureReason> {
        if !self.is_index_flushed {
            self.flush(filesystem)?;
        }

        let mut content = [0; 32].to_vec();
        content.extend_from_slice(&(self.version + 1).to_le_bytes());
        content.extend_from_slice(&[0; 8]);
        encode_entry(&root, &mut content);
        let tree_len = u64::try_from(content.len() - 48).unwrap_or_else(|_| unreachable!());
        content[40..48].copy_from_slice(&tree_len.to_le_bytes());
        let hash = blake3::hash(&content[32..]);
        content[..32].copy_from_slice(hash.as_bytes());

        let index = self.current_index.is_some_and(|index| !index);
        let outcome = match filesystem.create_file(&self.file_path(index_name(index)), &content) {
            // The end of the previous content isn't removed, as the length is in the content.
            Err(Error::AlreadyExists) => {
                filesystem.write_file(&self.file_path(index_name(index)), 0, &content)
            }
            outcome => outcome,
        };
        if let Err(err) = outcome {
            self.is_other_index_invalid = true;
            // Attempted again when flushing in case of failure.
            let _ = self.invalidate_other_index(filesystem);
            return Err(to_failure(err));
        }
        self.root = root;
        self.current_index = Some(index);
        self.version += 1;
        self.is_index_flushed = false;
        self.is_other_index_invalid = false;
        Ok(())
    }

    /// Waits until everything is physically written, then removes the obsolete files.
    fn flush(&mut self, filesystem: &mut impl Filesystem) -> Result<(), FailureReason> {
        self.invalidate_other_index(filesystem)?;
        filesystem.flush().map_err(to_failure)?;
        self.is_index_flushed = true;
        for number in mem::take(&mut self.obsolete_files) {
            if !matches!(
                filesystem.remove(&self.file_path(&number.to_string())),
                Ok(()) | Err(Error::NotFound)
            ) {
                self.obsolete_files.push(number);
            }
        }
        Ok(())
    }

    /// Makes sure that the other index file than [`Vault::current_index`] isn't used if writing it has
    /// failed. See [`Vault::is_other_index_invalid`].
    fn invalidate_other_index(
        &mut self,
        filesystem: &mut impl Filesystem,
    ) -> Result<(), FailureReason> {
        if !self.is_other_index_invalid {
            return Ok(());
        }
        let index = self.current_index.is_some_and(|index| !index);
        // Contrary to writing something else, this works even if the filesystem is full.
        match filesystem.resize_file(&self.file_path(index_name(index)), 0) {
            Ok(()) | Err(Error::NotFound) => {
                self.is_other_index_invalid = false;
                Ok(())
            }
            Err(err) => Err(to_failure(err)),
        }
    }

    /// Returns the path of a file of the directory of the vault.
    fn file_path<'a>(&'a self, name: &'a str) -> Vec<&'a str> {
        self.directory
            .iter()
            .map(String::as_str)
            .chain([name])
            .collect::<Vec<_>>()
    }
}

impl Entry {
    /// Returns what is found at the given path relative to this entry.
    fn descendant(&mut self, path: &[&str]) -> Result<&mut Entry, FailureReason> {
        let mut entry = self;
        for name in path {
            entry = entry
                .children()?
                .get_mut(*name)
                .ok_or(FailureReason::NotFound(persistent_storage::NotFound {
                    tag: (),
                }))?;
        }
        Ok(entry)
    }

    /// Returns the content of the directory, or an error if this is a file.
    fn children(&mut self) -> Result<&mut BTreeMap<String, Entry>, FailureReason> {
        match self {
            Entry::Directory { children, .. } => Ok(children),
            Entry::File { .. } => Err(FailureReason::NotADirectory(
                persistent_storage::NotADirectory { tag: () },
            )),
        }
    }

    /// Same as [`Entry::children`], but also changes the modification date of the directory to `now`.
    fn modify_children(&mut self, now: u64) -> Result<&mut BTreeMap<String, Entry>, FailureReason> {
        if let Entry::Directory { modified, .. } = self {
            *modified = now;
        }
        self.children()
    }

    /// Returns the representation of this entry in the interface. `directory` is the value of
    /// [`Vault::directory`].
    fn kind(
        &mut self,
        directory: &[String],
        filesystem: &mut impl Filesystem,
    ) -> Result<persistent_storage::EntryKind, FailureReason> {
        Ok(match self {
            Entry::File {
                number,
                size,
                modified,
                ..
            } => {
                let date = match *modified {
                    Some(date) => date,
                    None => {
                        let name = number.to_string();
                        let path = directory
                            .iter()
                            .map(String::as_str)
                            .chain([&*name])
                            .collect::<Vec<_>>();
                        filesystem
                            .file_metadata(&path)
                            .map_err(to_failure)?
                            .modified
                    }
                };
                *modified = Some(date);
                persistent_storage::EntryKind::File(persistent_storage::File {
                    tag: (),
                    size: *size,
                    modified: persistent_storage::Date(date),
                })
            }
            Entry::Directory { modified, .. } => {
                persistent_storage::EntryKind::Directory(persistent_storage::Directory {
                    tag: (),
                    modified: persistent_storage::Date(*modified),
                })
            }
        })
    }

    /// Returns `true` if this is a file that has a writer, or a directory that directly or indirectly
    /// contains one.
    fn has_writer(&self) -> bool {
        match self {
            Entry::File { has_writer, .. } => *has_writer,
            Entry::Directory { children, .. } => children.values().any(Entry::has_writer),
        }
    }

    /// Returns the number of names in the longest path that starts with this entry.
    fn height(&self) -> usize {
        match self {
            Entry::File { .. } => 1,
            Entry::Directory { children, .. } => {
                1 + children.values().map(Entry::height).max().unwrap_or(0)
            }
        }
    }
}

/// Returns the name of one of the two index files.
fn index_name(index: bool) -> &'static str {
    if index { "index-1" } else { "index-0" }
}

/// Decodes the content of an index file. Returns its version and the encoded tree, or `None` if the
/// file is invalid.
///
/// The file contains, in this order: the BLAKE3 hash of everything that follows, the version, the
/// length of the tree, and the tree. It can be followed with leftovers of a previous index.
fn decode_index(content: &[u8]) -> Option<(u64, &[u8])> {
    let (hash, rest) = content.split_first_chunk::<32>()?;
    let (version, after_version) = rest.split_first_chunk::<8>()?;
    let (len, tree) = after_version.split_first_chunk::<8>()?;
    let len = usize::try_from(u64::from_le_bytes(*len)).ok()?;
    let tree = tree.get(..len)?;
    let hashed = rest.get(..len.checked_add(16)?)?;
    (blake3::hash(hashed) == *hash).then_some((u64::from_le_bytes(*version), tree))
}

/// Appends the encoding of an entry to `out`.
///
/// A file is encoded as a 0 followed with its number. A directory is encoded as a 2 followed with its
/// modification date and its number of entries, then for each entry the length of its name, its name,
/// and its encoding. All the numbers are little endian and, except for the first byte, 64 bits.
///
/// The vaults that were written before modification dates were introduced contain directories that are
/// encoded as a 1 rather than a 2, without any date.
fn encode_entry(entry: &Entry, out: &mut Vec<u8>) {
    match entry {
        Entry::File { number, .. } => {
            out.push(0);
            out.extend_from_slice(&number.to_le_bytes());
        }
        Entry::Directory { children, modified } => {
            out.push(2);
            out.extend_from_slice(&modified.to_le_bytes());
            let len = u64::try_from(children.len()).unwrap_or_else(|_| unreachable!());
            out.extend_from_slice(&len.to_le_bytes());
            for (name, child) in children {
                let len = u64::try_from(name.len()).unwrap_or_else(|_| unreachable!());
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(name.as_bytes());
                encode_entry(child, out);
            }
        }
    }
}

/// Decodes an entry found at the start of `data`, and removes it from `data`. Returns `None` if it is
/// invalid. See [`encode_entry`].
///
/// The files of the tree are removed from `metadata`, which contains all the existing files.
/// Returns `Some(None)` for the ones that don't exist, and leaves them out of their directory. This
/// happens if the machine has lost power just after having created a file. `next_file` is increased if
/// necessary.
fn decode_entry(
    data: &mut &[u8],
    metadata: &mut BTreeMap<u64, FileMetadata>,
    next_file: &mut u64,
) -> Option<Option<Entry>> {
    let (kind, rest) = data.split_first()?;
    let (number, rest) = rest.split_first_chunk::<8>()?;
    let number = u64::from_le_bytes(*number);
    *data = rest;
    match kind {
        0 => {
            *next_file = (*next_file).max(number.checked_add(1)?);
            Some(metadata.remove(&number).map(|metadata| Entry::File {
                number,
                size: metadata.size,
                modified: Some(metadata.modified),
                has_writer: false,
            }))
        }
        1 | 2 => {
            let (modified, num_children) = if *kind == 1 {
                (0, number)
            } else {
                let (num_children, rest) = data.split_first_chunk::<8>()?;
                *data = rest;
                (number, u64::from_le_bytes(*num_children))
            };
            let mut children = BTreeMap::new();
            for _ in 0..num_children {
                let (len, rest) = data.split_first_chunk::<8>()?;
                let (name, rest) =
                    rest.split_at_checked(usize::try_from(u64::from_le_bytes(*len)).ok()?)?;
                *data = rest;
                let name = core::str::from_utf8(name).ok()?;
                if let Some(child) = decode_entry(data, metadata, next_file)? {
                    children.insert(name.to_owned(), child);
                }
            }
            Some(Some(Entry::Directory { children, modified }))
        }
        _ => None,
    }
}

/// Returns an error if a path doesn't respect the rules of the interface.
fn check_path(path: &[&str]) -> Result<(), FailureReason> {
    if path.len() > 32
        || path.iter().any(|name| {
            matches!(*name, "" | "." | "..") || name.len() > 255 || name.contains(['/', '\0'])
        })
    {
        return Err(FailureReason::InvalidPath(
            persistent_storage::InvalidPath { tag: () },
        ));
    }
    Ok(())
}

/// Converts an error of the filesystem that isn't caused by the request.
fn to_failure(err: Error) -> FailureReason {
    match err {
        Error::NoSpaceLeft => {
            FailureReason::NoSpaceLeft(persistent_storage::NoSpaceLeft { tag: () })
        }
        Error::FileTooLarge => {
            FailureReason::FileTooLarge(persistent_storage::FileTooLarge { tag: () })
        }
        Error::NotFound | Error::AlreadyExists | Error::Other => {
            FailureReason::OtherFailure(persistent_storage::OtherFailure { tag: () })
        }
    }
}
