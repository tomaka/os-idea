// Copyright 2026  Pierre Krieger

//! Paths and file descriptors.

use crate::{
    Errno, personal_data,
    temporary::{self, Node},
    vaults::Vaults,
};
use alloc::{
    borrow::ToOwned as _,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    string::String,
    vec::Vec,
};
use core::{cell::RefCell, hash::Hasher as _};

/// Maximum number of bytes that are read or written at once. Larger operations are only partially
/// executed, and the program then asks for the rest.
pub const MAX_TRANSFER_LEN: usize = 1024 * 1024;

/// Right to read a file, amongst the rights of a file descriptor.
const RIGHT_READ: u64 = 1 << 1;
/// Right to write to a file, amongst the rights of a file descriptor.
const RIGHT_WRITE: u64 = 1 << 6;

/// Bit of the flags of a file descriptor indicating that data is always written at the end.
const FLAG_APPEND: u16 = 1 << 0;

/// All the files that the program has access to, and the ones that it has opened.
pub struct Filesystem {
    vaults: Vaults,
    /// Content of `/tmp`.
    temporary: temporary::Directory,
    /// Value of [`temporary::Directory::id`] or [`temporary::File::id`] of the next file or directory.
    next_temporary_id: u64,
    /// The indices are the file descriptors. `None` for the ones that aren't open.
    descriptors: Vec<Option<Descriptor>>,
}

/// Open file or directory.
struct Descriptor {
    /// Names of the parent directories, starting from the root, then name of the file or directory
    /// itself. Updated when the program renames it. Empty for the root directory.
    // TODO: if a directory, or a file of a vault that has been opened for reading only, is removed or
    // replaced, or if it is renamed by a different program, the descriptor designates whatever is
    // now found at its path; solving this requires `persistent-storage` to identify files
    path: Vec<String>,
    /// Flags, as defined by WASI. Doesn't contain any unknown flag.
    flags: u16,
    /// Rights, as defined by WASI. Only the ones to read and write have an effect.
    rights: u64,
    /// Maximum rights of what is opened relative to this descriptor, as defined by WASI.
    inheriting_rights: u64,
    kind: DescriptorKind,
}

/// See [`Descriptor::kind`].
enum DescriptorKind {
    Directory {
        /// What [`Filesystem::read_directory`] returns. Refreshed when the program starts reading
        /// the directory from the beginning.
        entries: Vec<DirectoryEntry>,
    },
    TemporaryFile {
        file: Rc<RefCell<temporary::File>>,
        position: u64,
    },
    VaultFile {
        /// If the file is open for writing, writer that must be released when the descriptor is
        /// closed.
        writer: Option<u64>,
        position: u64,
    },
}

/// See [`Filesystem::read_directory`].
#[derive(Clone)]
pub struct DirectoryEntry {
    pub name: String,
    pub inode: u64,
    pub is_directory: bool,
}

/// See [`Filesystem::path_metadata`] and [`Filesystem::descriptor_metadata`].
pub struct Metadata {
    /// Different for `/tmp` and for the vaults.
    pub device: u64,
    /// Unique within the device.
    pub inode: u64,
    pub is_directory: bool,
    /// Size of the file, or 0 for directories.
    pub size: u64,
    /// When it has been modified for the last time, in nanoseconds since 1970-01-01 00:00:00 TAI. 0
    /// if it isn't known, which is always the case outside of the vaults.
    // TODO: provide the dates of `/tmp`
    pub modified: u64,
}

/// See [`Filesystem::descriptor_status`].
pub struct DescriptorStatus {
    pub is_directory: bool,
    pub flags: u16,
    pub rights: u64,
    pub inheriting_rights: u64,
}

/// Parameters of [`Filesystem::open`].
pub struct OpenOptions {
    /// Create the file if it doesn't exist.
    pub create: bool,
    /// Fail if the file already exists. Only has an effect if `create` is `true`.
    pub exclusive: bool,
    /// Fail if the path doesn't designate a directory.
    pub directory: bool,
    /// Remove the content of the file.
    pub truncate: bool,
    /// See [`Descriptor::flags`].
    pub flags: u16,
    /// See [`Descriptor::rights`].
    pub rights: u64,
    /// See [`Descriptor::inheriting_rights`].
    pub inheriting_rights: u64,
}

/// Origin of the offset passed to [`Filesystem::seek`].
pub enum SeekFrom {
    Start,
    Current,
    End,
}

/// Path relative to the root, obtained by combining the path of a directory and a relative path.
struct ResolvedPath {
    /// See [`Descriptor::path`].
    names: Vec<String>,
    /// If `true`, the path ends in a way that is only possible for directories.
    must_be_directory: bool,
}

impl Filesystem {
    /// Initially, only the root directory is open, with the file descriptor 3.
    pub fn new() -> Self {
        Filesystem {
            vaults: Vaults::new(),
            temporary: temporary::Directory {
                id: 1,
                entries: BTreeMap::new(),
            },
            next_temporary_id: 2,
            descriptors: Vec::from([
                // Standard input, output, and error.
                // TODO: implement the standard output and error once there is an interface for them
                None,
                None,
                None,
                Some(Descriptor {
                    path: Vec::new(),
                    flags: 0,
                    rights: (1 << 30) - 1,
                    inheriting_rights: (1 << 30) - 1,
                    kind: DescriptorKind::Directory {
                        entries: Vec::new(),
                    },
                }),
            ]),
        }
    }

    fn descriptor(&self, fd: u32) -> Result<&Descriptor, Errno> {
        usize::try_from(fd)
            .ok()
            .and_then(|fd| self.descriptors.get(fd))
            .and_then(Option::as_ref)
            .ok_or(Errno::BADF)
    }

    fn descriptor_mut(&mut self, fd: u32) -> Result<&mut Descriptor, Errno> {
        usize::try_from(fd)
            .ok()
            .and_then(|fd| self.descriptors.get_mut(fd))
            .and_then(Option::as_mut)
            .ok_or(Errno::BADF)
    }

    /// Finds what a path relative to the directory `fd` designates. Doesn't check whether it exists.
    fn resolve(&self, fd: u32, path: &str) -> Result<ResolvedPath, Errno> {
        let base = self.descriptor(fd)?;
        if !matches!(base.kind, DescriptorKind::Directory { .. }) {
            return Err(Errno::NOTDIR);
        }
        if path.is_empty() {
            return Err(Errno::NOENT);
        }
        if path.starts_with('/') {
            return Err(Errno::NOTCAPABLE);
        }

        let mut names = base.path.clone();
        let mut must_be_directory = false;
        for name in path.split('/') {
            must_be_directory = matches!(name, "" | "." | "..");
            match name {
                "" | "." => {}
                // There isn't any symbolic link, so the parent directory can be found without looking
                // at what is on the disk.
                // TODO: `foo/..` works even if `foo` doesn't exist or is a file
                ".." => {
                    if names.len() == base.path.len() {
                        return Err(Errno::NOTCAPABLE);
                    }
                    names.pop();
                }
                name => {
                    if name.contains('\0') {
                        return Err(Errno::INVAL);
                    }
                    names.push(name.to_owned());
                }
            }
        }

        // The names of the directories of the vaults can be longer than the ones of files.
        let is_too_long = match &names[..] {
            [root, _, _, names @ ..] if root == "persistent-storage" => names,
            names => names,
        }
        .iter()
        .any(|name| name.len() > 255);
        if is_too_long {
            return Err(Errno::NAMETOOLONG);
        }

        Ok(ResolvedPath {
            names,
            must_be_directory,
        })
    }

    /// Returns information about what is found at the given path relative to the root.
    fn metadata(&mut self, path: &[&str]) -> Result<Metadata, Errno> {
        let mut metadata = Metadata {
            device: 1,
            inode: path_inode(path),
            is_directory: true,
            size: 0,
            modified: 0,
        };

        match path {
            [] | ["persistent-storage"] => {}
            ["tmp"] => {
                metadata.device = 2;
                metadata.inode = self.temporary.id;
            }
            ["tmp", parent @ .., name] => {
                metadata.device = 2;
                match self
                    .temporary
                    .directory(parent)?
                    .entries
                    .get(*name)
                    .ok_or(Errno::NOENT)?
                {
                    Node::Directory(directory) => metadata.inode = directory.id,
                    Node::File(file) => {
                        let file = file.borrow();
                        metadata.inode = file.id;
                        metadata.is_directory = false;
                        metadata.size =
                            u64::try_from(file.content.len()).unwrap_or_else(|_| unreachable!());
                    }
                }
            }
            ["persistent-storage", user] => {
                if !personal_data::list_vaults_unordered()?
                    .iter()
                    .any(|vault| vault.user_directory_name() == *user)
                {
                    return Err(Errno::NOENT);
                }
            }
            // Asking whether a vault exists doesn't unlock it, as this might ask the user for their
            // permission.
            ["persistent-storage", user, vault] => {
                if !personal_data::list_vaults_unordered()?
                    .iter()
                    .any(|available| {
                        available.user_directory_name() == *user
                            && available.directory_name() == *vault
                    })
                {
                    return Err(Errno::NOENT);
                }
            }
            ["persistent-storage", user, vault, path @ ..] => {
                let entry = self.vaults.entry([user, vault], path)?;
                metadata.is_directory = entry.file_size.is_none();
                metadata.size = entry.file_size.unwrap_or(0);
                metadata.modified = entry.modified;
            }
            _ => return Err(Errno::NOENT),
        }
        Ok(metadata)
    }

    /// Opens a file or directory, and returns its file descriptor.
    pub fn open(&mut self, base: u32, path: &str, options: OpenOptions) -> Result<u32, Errno> {
        let ResolvedPath {
            names: path,
            must_be_directory,
        } = self.resolve(base, path)?;
        let must_be_directory = must_be_directory || options.directory;
        let names = path.iter().map(String::as_str).collect::<Vec<_>>();
        // The rights to change the size of the file also require being able to modify it.
        let writable =
            options.truncate || options.rights & (RIGHT_WRITE | (1 << 8) | (1 << 22)) != 0;

        let kind = match self.metadata(&names) {
            Ok(_) if options.create && options.exclusive => return Err(Errno::EXIST),
            Ok(metadata) if metadata.is_directory => {
                if options.truncate || options.create || (writable && !must_be_directory) {
                    return Err(Errno::ISDIR);
                }
                DescriptorKind::Directory {
                    entries: Vec::new(),
                }
            }
            Ok(_) if must_be_directory => return Err(Errno::NOTDIR),
            Err(Errno::NOENT) if !options.create => return Err(Errno::NOENT),
            Err(Errno::NOENT) if must_be_directory => return Err(Errno::INVAL),
            outcome @ (Ok(_) | Err(Errno::NOENT)) => match &names[..] {
                ["tmp", parent @ .., name] => {
                    let directory = self.temporary.directory_mut(parent)?;
                    let file = match directory.entries.get(*name) {
                        Some(Node::File(file)) => file.clone(),
                        // Checked above.
                        Some(Node::Directory(_)) => unreachable!(),
                        None => {
                            let file = Rc::new(RefCell::new(temporary::File {
                                id: self.next_temporary_id,
                                content: Vec::new(),
                            }));
                            self.next_temporary_id += 1;
                            directory.insert(name, Node::File(file.clone()))?;
                            file
                        }
                    };
                    if options.truncate {
                        file.borrow_mut().content = Vec::new();
                    }
                    DescriptorKind::TemporaryFile { file, position: 0 }
                }
                ["persistent-storage", user, vault, path @ ..] if !path.is_empty() => {
                    // Creating a file requires a writer, even if the program only wants to read it.
                    let writer = if writable || outcome.is_err() {
                        Some(self.vaults.acquire_writer([user, vault], path)?)
                    } else {
                        None
                    };
                    if let Some(writer) = writer
                        && options.truncate
                        && let Err(err) = self.vaults.resize(writer, 0)
                    {
                        self.vaults.release_writer(writer);
                        return Err(err);
                    }
                    // Don't prevent other programs from writing to the file for longer than necessary.
                    if let Some(writer) = writer
                        && !writable
                    {
                        self.vaults.release_writer(writer);
                    }
                    DescriptorKind::VaultFile {
                        writer: writer.filter(|_| writable),
                        position: 0,
                    }
                }
                _ => return Err(Errno::ROFS),
            },
            Err(err) => return Err(err),
        };

        let descriptor = Some(Descriptor {
            path,
            flags: options.flags,
            rights: options.rights,
            inheriting_rights: options.inheriting_rights,
            kind,
        });
        // The standard input, output, and error are never replaced, even though they aren't open.
        let index = match self.descriptors.iter().skip(3).position(Option::is_none) {
            Some(index) => {
                let index = index + 3;
                self.descriptors[index] = descriptor;
                index
            }
            None => {
                self.descriptors.push(descriptor);
                self.descriptors.len() - 1
            }
        };
        Ok(u32::try_from(index).unwrap_or_else(|_| unreachable!()))
    }

    /// Closes a file descriptor.
    pub fn close(&mut self, fd: u32) -> Result<(), Errno> {
        let descriptor = usize::try_from(fd)
            .ok()
            .and_then(|fd| self.descriptors.get_mut(fd))
            .and_then(Option::take)
            .ok_or(Errno::BADF)?;
        if let DescriptorKind::VaultFile {
            writer: Some(writer),
            ..
        } = descriptor.kind
        {
            self.vaults.release_writer(writer);
        }
        Ok(())
    }

    /// Closes the file descriptor `to`, then changes `from` to `to`.
    pub fn renumber(&mut self, from: u32, to: u32) -> Result<(), Errno> {
        self.descriptor(from)?;
        self.descriptor(to)?;
        if from == to {
            return Ok(());
        }
        self.close(to)?;
        let (Ok(from), Ok(to)) = (usize::try_from(from), usize::try_from(to)) else {
            unreachable!()
        };
        self.descriptors.swap(from, to);
        Ok(())
    }

    /// Returns information about a file descriptor.
    pub fn descriptor_status(&self, fd: u32) -> Result<DescriptorStatus, Errno> {
        let descriptor = self.descriptor(fd)?;
        Ok(DescriptorStatus {
            is_directory: matches!(descriptor.kind, DescriptorKind::Directory { .. }),
            flags: descriptor.flags,
            rights: descriptor.rights,
            inheriting_rights: descriptor.inheriting_rights,
        })
    }

    /// Changes the flags of a file descriptor.
    pub fn set_flags(&mut self, fd: u32, flags: u16) -> Result<(), Errno> {
        self.descriptor_mut(fd)?.flags = flags;
        Ok(())
    }

    /// Removes some of the rights of a file descriptor.
    pub fn set_rights(
        &mut self,
        fd: u32,
        rights: u64,
        inheriting_rights: u64,
    ) -> Result<(), Errno> {
        let descriptor = self.descriptor_mut(fd)?;
        if rights & !descriptor.rights != 0
            || inheriting_rights & !descriptor.inheriting_rights != 0
        {
            return Err(Errno::NOTCAPABLE);
        }
        descriptor.rights = rights;
        descriptor.inheriting_rights = inheriting_rights;
        Ok(())
    }

    /// Returns information about an open file or directory.
    pub fn descriptor_metadata(&mut self, fd: u32) -> Result<Metadata, Errno> {
        let descriptor = self.descriptor(fd)?;
        if let DescriptorKind::TemporaryFile { file, .. } = &descriptor.kind {
            // The file might no longer be in any directory.
            let file = file.borrow();
            return Ok(Metadata {
                device: 2,
                inode: file.id,
                is_directory: false,
                size: u64::try_from(file.content.len()).unwrap_or_else(|_| unreachable!()),
                modified: 0,
            });
        }
        let path = descriptor.path.clone();
        self.metadata(&path.iter().map(String::as_str).collect::<Vec<_>>())
    }

    /// Returns information about what is found at the given path.
    pub fn path_metadata(&mut self, base: u32, path: &str) -> Result<Metadata, Errno> {
        let path = self.resolve(base, path)?;
        let names = path.names.iter().map(String::as_str).collect::<Vec<_>>();
        let metadata = self.metadata(&names)?;
        if path.must_be_directory && !metadata.is_directory {
            return Err(Errno::NOTDIR);
        }
        Ok(metadata)
    }

    /// Changes the size of an open file. If `only_grow` is `true`, the file never becomes smaller.
    pub fn set_size(&mut self, fd: u32, size: u64, only_grow: bool) -> Result<(), Errno> {
        // Doesn't use `descriptor_mut` because of the borrow of `vaults` below.
        let descriptor = self.descriptor(fd)?;
        match &descriptor.kind {
            DescriptorKind::Directory { .. } => Err(Errno::ISDIR),
            _ if descriptor.rights & (RIGHT_WRITE | (1 << 8) | (1 << 22)) == 0 => Err(Errno::BADF),
            DescriptorKind::TemporaryFile { file, .. } => {
                let mut file = file.borrow_mut();
                if only_grow && usize::try_from(size).is_ok_and(|size| size <= file.content.len()) {
                    return Ok(());
                }
                file.resize(size)
            }
            DescriptorKind::VaultFile { writer, .. } => {
                let writer = writer.ok_or(Errno::BADF)?;
                if only_grow && size <= self.vaults.writer_file_size(writer)? {
                    return Ok(());
                }
                self.vaults.resize(writer, size)
            }
        }
    }

    /// Waits until everything that has been written to a file is physically stored.
    pub fn flush(&mut self, fd: u32) -> Result<(), Errno> {
        let path = self.descriptor(fd)?.path.clone();
        match &path[..] {
            [root, user, vault, ..] if root == "persistent-storage" => {
                self.vaults.flush([user, vault])
            }
            _ => Ok(()),
        }
    }

    /// Reads a part of a file. If `offset` is `None`, uses and updates the position of the
    /// descriptor. Returns less than `len` bytes only if the end of the file is reached.
    ///
    /// `len` must not be more than [`MAX_TRANSFER_LEN`].
    pub fn read(&mut self, fd: u32, offset: Option<u64>, len: usize) -> Result<Vec<u8>, Errno> {
        let descriptor = usize::try_from(fd)
            .ok()
            .and_then(|fd| self.descriptors.get_mut(fd))
            .and_then(Option::as_mut)
            .ok_or(Errno::BADF)?;
        let (data, position) = match &mut descriptor.kind {
            DescriptorKind::Directory { .. } => return Err(Errno::ISDIR),
            _ if descriptor.rights & RIGHT_READ == 0 => return Err(Errno::BADF),
            DescriptorKind::TemporaryFile { file, position } => {
                let file = file.borrow();
                let start = usize::try_from(offset.unwrap_or(*position))
                    .unwrap_or(usize::MAX)
                    .min(file.content.len());
                let end = start.saturating_add(len).min(file.content.len());
                (file.content[start..end].to_vec(), position)
            }
            DescriptorKind::VaultFile { position, .. } => {
                let names = descriptor
                    .path
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>();
                // Files of vaults are always inside of a vault.
                let ["persistent-storage", user, vault, path @ ..] = &names[..] else {
                    unreachable!()
                };
                (
                    self.vaults
                        .read_file([user, vault], path, offset.unwrap_or(*position), len)?,
                    position,
                )
            }
        };
        if offset.is_none() {
            *position += u64::try_from(data.len()).unwrap_or_else(|_| unreachable!());
        }
        Ok(data)
    }

    /// Writes some data. If `offset` is `None`, uses and updates the position of the descriptor.
    pub fn write(&mut self, fd: u32, offset: Option<u64>, data: &[u8]) -> Result<(), Errno> {
        let descriptor = usize::try_from(fd)
            .ok()
            .and_then(|fd| self.descriptors.get_mut(fd))
            .and_then(Option::as_mut)
            .ok_or(Errno::BADF)?;
        let append = descriptor.flags & FLAG_APPEND != 0 && offset.is_none();
        let len = u64::try_from(data.len()).unwrap_or_else(|_| unreachable!());
        let (new_position, position) = match &mut descriptor.kind {
            DescriptorKind::Directory { .. } => return Err(Errno::ISDIR),
            _ if descriptor.rights & RIGHT_WRITE == 0 => return Err(Errno::BADF),
            DescriptorKind::TemporaryFile { file, position } => {
                let mut file = file.borrow_mut();
                let offset = if append {
                    u64::try_from(file.content.len()).unwrap_or_else(|_| unreachable!())
                } else {
                    offset.unwrap_or(*position)
                };
                file.write(offset, data)?;
                (offset + len, position)
            }
            DescriptorKind::VaultFile { writer, position } => {
                let writer = writer.ok_or(Errno::BADF)?;
                let offset = if append {
                    self.vaults.writer_file_size(writer)?
                } else {
                    offset.unwrap_or(*position)
                };
                self.vaults.write(writer, offset, data)?;
                (offset.saturating_add(len), position)
            }
        };
        if offset.is_none() {
            *position = new_position;
        }
        // Bits 1 and 4 ask for the data to be physically stored before returning.
        if descriptor.flags & ((1 << 1) | (1 << 4)) != 0 {
            self.flush(fd)?;
        }
        Ok(())
    }

    /// Changes the position of a descriptor, and returns the new position.
    pub fn seek(&mut self, fd: u32, offset: i64, from: SeekFrom) -> Result<u64, Errno> {
        let (current, writer) = match &self.descriptor(fd)?.kind {
            DescriptorKind::Directory { .. } => return Err(Errno::ISDIR),
            DescriptorKind::TemporaryFile { position, .. } => (*position, None),
            DescriptorKind::VaultFile { position, writer } => (*position, *writer),
        };
        let origin = match from {
            SeekFrom::Start => 0,
            SeekFrom::Current => current,
            // This avoids sending a request if the file is being written.
            SeekFrom::End => match writer.map(|writer| self.vaults.writer_file_size(writer)) {
                Some(Ok(size)) => size,
                _ => self.descriptor_metadata(fd)?.size,
            },
        };
        // The position must fit in an `i64`, as this is how programs represent it.
        let new_position = origin
            .checked_add_signed(offset)
            .filter(|position| i64::try_from(*position).is_ok())
            .ok_or(Errno::INVAL)?;
        match &mut self.descriptor_mut(fd)?.kind {
            DescriptorKind::Directory { .. } => unreachable!(),
            DescriptorKind::TemporaryFile { position, .. }
            | DescriptorKind::VaultFile { position, .. } => *position = new_position,
        }
        Ok(new_position)
    }

    /// Returns the entries of a directory, starting with the one with index `start`. They remain the
    /// same until this function is called with a `start` of 0. The order is by name, except for `.`
    /// and `..` which are first.
    pub fn read_directory(
        &mut self,
        fd: u32,
        start: u64,
    ) -> Result<impl Iterator<Item = &DirectoryEntry>, Errno> {
        let descriptor = self.descriptor(fd)?;
        if !matches!(descriptor.kind, DescriptorKind::Directory { .. }) {
            return Err(Errno::NOTDIR);
        }

        if start == 0 {
            let path = descriptor.path.clone();
            let names = path.iter().map(String::as_str).collect::<Vec<_>>();
            let children = match &names[..] {
                [] => ["persistent-storage", "tmp"]
                    .map(|name| (name.to_owned(), true))
                    .to_vec(),
                ["persistent-storage"] => personal_data::list_vaults_unordered()?
                    .iter()
                    .map(|vault| (vault.user_directory_name(), true))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>(),
                ["persistent-storage", user] => {
                    let vaults = personal_data::list_vaults_unordered()?
                        .iter()
                        .filter(|vault| vault.user_directory_name() == *user)
                        .map(|vault| (vault.directory_name(), true))
                        .collect::<Vec<_>>();
                    // The directory only exists if it contains something.
                    if vaults.is_empty() {
                        return Err(Errno::NOENT);
                    }
                    vaults
                }
                ["persistent-storage", user, vault, path @ ..] => {
                    self.vaults.list_directory_unordered([user, vault], path)?
                }
                ["tmp", path @ ..] => self
                    .temporary
                    .directory(path)?
                    .entries
                    .iter()
                    .map(|(name, node)| (name.clone(), matches!(node, Node::Directory(_))))
                    .collect::<Vec<_>>(),
                // Other directories don't exist.
                _ => unreachable!(),
            };

            let mut new_entries = Vec::with_capacity(children.len() + 2);
            let parent = names.split_last().map_or(&names[..], |(_, parent)| parent);
            for (name, path) in [(".", &names[..]), ("..", parent)] {
                new_entries.push(DirectoryEntry {
                    name: name.to_owned(),
                    inode: if path.first() == Some(&"tmp") {
                        self.metadata(path)?.inode
                    } else {
                        path_inode(path)
                    },
                    is_directory: true,
                });
            }
            for (name, is_directory) in children {
                let mut path = names.clone();
                path.push(&name);
                // `metadata` isn't used for the vaults, as it would send one request per entry.
                let inode = if path.first() == Some(&"tmp") {
                    self.metadata(&path)?.inode
                } else {
                    path_inode(&path)
                };
                new_entries.push(DirectoryEntry {
                    name,
                    inode,
                    is_directory,
                });
            }
            new_entries[2..].sort_by(|a, b| a.name.cmp(&b.name));

            let DescriptorKind::Directory { entries } = &mut self.descriptor_mut(fd)?.kind else {
                unreachable!()
            };
            *entries = new_entries;
        }

        let DescriptorKind::Directory { entries } = &self.descriptor(fd)?.kind else {
            unreachable!()
        };
        Ok(entries
            .iter()
            .skip(usize::try_from(start).unwrap_or(usize::MAX)))
    }

    /// Creates an empty directory.
    pub fn create_directory(&mut self, base: u32, path: &str) -> Result<(), Errno> {
        let path = self.resolve(base, path)?;
        let names = path.names.iter().map(String::as_str).collect::<Vec<_>>();
        match &names[..] {
            ["tmp", parent @ .., name] => {
                let id = self.next_temporary_id;
                self.next_temporary_id += 1;
                self.temporary.directory_mut(parent)?.insert(
                    name,
                    Node::Directory(temporary::Directory {
                        id,
                        entries: BTreeMap::new(),
                    }),
                )
            }
            ["persistent-storage", user, vault, path @ ..] if !path.is_empty() => {
                self.vaults.create_directory([user, vault], path)
            }
            names => match self.metadata(names) {
                Ok(_) => Err(Errno::EXIST),
                Err(Errno::NOENT) => Err(Errno::ROFS),
                Err(err) => Err(err),
            },
        }
    }

    /// Removes either a file, or an empty directory if `is_directory` is `true`. Fails if this isn't
    /// what the path designates.
    pub fn remove(&mut self, base: u32, path: &str, is_directory: bool) -> Result<(), Errno> {
        let path = self.resolve(base, path)?;
        let names = path.names.iter().map(String::as_str).collect::<Vec<_>>();
        let metadata = self.metadata(&names)?;
        if !metadata.is_directory && (is_directory || path.must_be_directory) {
            return Err(Errno::NOTDIR);
        }
        if metadata.is_directory && !is_directory {
            return Err(Errno::ISDIR);
        }
        match &names[..] {
            ["tmp", parent @ .., name] => {
                let parent = self.temporary.directory_mut(parent)?;
                if let Some(Node::Directory(directory)) = parent.entries.get(*name)
                    && !directory.entries.is_empty()
                {
                    return Err(Errno::NOTEMPTY);
                }
                parent.entries.remove(*name);
                Ok(())
            }
            // TODO: removing or renaming a file that this program is itself writing fails, while
            // programs usually expect it to work
            ["persistent-storage", user, vault, path @ ..] if !path.is_empty() => {
                self.vaults.remove([user, vault], path)
            }
            _ => Err(Errno::ROFS),
        }
    }

    /// Moves a file or directory, replacing what is found at the new path.
    pub fn rename(
        &mut self,
        old_base: u32,
        old_path: &str,
        new_base: u32,
        new_path: &str,
    ) -> Result<(), Errno> {
        let old_path = self.resolve(old_base, old_path)?;
        let new_path = self.resolve(new_base, new_path)?;
        let old = old_path
            .names
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let new = new_path
            .names
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        if !self.metadata(&old)?.is_directory
            && (old_path.must_be_directory || new_path.must_be_directory)
        {
            return Err(Errno::NOTDIR);
        }

        match (&old[..], &new[..]) {
            (
                []
                | ["tmp"]
                | ["persistent-storage"]
                | ["persistent-storage", _]
                | ["persistent-storage", _, _],
                _,
            )
            | (
                _,
                []
                | ["tmp"]
                | ["persistent-storage"]
                | ["persistent-storage", _]
                | ["persistent-storage", _, _],
            ) => return Err(Errno::ROFS),
            (old, new) if old == new => return Ok(()),
            (["tmp", old_parent @ .., old_name], ["tmp", new_parent @ .., new_name]) => {
                self.temporary
                    .rename((old_parent, old_name), (new_parent, new_name))?;
            }
            (
                ["persistent-storage", old_user, old_vault, old @ ..],
                ["persistent-storage", new_user, new_vault, new @ ..],
            ) if old_user == new_user && old_vault == new_vault => {
                self.vaults.rename([old_user, old_vault], old, new)?;
            }
            (_, ["tmp" | "persistent-storage", ..]) => return Err(Errno::XDEV),
            _ => return Err(Errno::ROFS),
        }

        for descriptor in self.descriptors.iter_mut().flatten() {
            if let Some(rest) = descriptor.path.strip_prefix(&old_path.names[..]) {
                descriptor.path = [&new_path.names[..], rest].concat();
            }
        }
        Ok(())
    }
}

/// Returns the value of [`Metadata::inode`] for the given path relative to the root, except for `/tmp`
/// and what it contains.
///
/// The files of the vaults and the directories that contain the vaults don't have any identifier, and
/// the hash of their path is used instead.
fn path_inode(path: &[&str]) -> u64 {
    let mut hasher = fnv::FnvHasher::default();
    for name in path {
        hasher.write(name.as_bytes());
        // Can't be found in names.
        hasher.write_u8(0);
    }
    // Programs sometimes ignore the files whose identifier is 0.
    hasher.finish().max(1)
}
