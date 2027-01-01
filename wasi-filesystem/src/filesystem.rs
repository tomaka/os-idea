// Copyright 2026  Pierre Krieger

//! Paths and file descriptors.

use crate::{
    Errno, legacy_files,
    temporary::{self, Node},
};
use alloc::{borrow::ToOwned as _, collections::BTreeMap, rc::Rc, string::String, vec::Vec};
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
    // TODO: if a directory is removed or replaced, or if it is renamed by a different program, the
    // descriptor designates whatever is now found at its path; solving this requires `legacy-files` to
    // identify directories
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
    /// File of the `legacy-files` interface.
    LegacyFile {
        /// Identifier of the file in the messages.
        file: u64,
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
    /// Different for `/tmp` and for the rest.
    pub device: u64,
    /// Unique within the device.
    pub inode: u64,
    pub is_directory: bool,
    /// Size of the file, or 0 for directories.
    pub size: u64,
    /// When it has been modified for the last time, in nanoseconds since 1970-01-01 00:00:00 TAI. 0
    /// if it isn't known, which is always the case in `/tmp`.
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

        if names.iter().any(|name| name.len() > 255) {
            return Err(Errno::NAMETOOLONG);
        }

        Ok(ResolvedPath {
            names,
            must_be_directory,
        })
    }

    /// Returns information about what is found at the given path relative to the root.
    fn metadata(&self, path: &[&str]) -> Result<Metadata, Errno> {
        let (inode, file_size) = match path {
            ["tmp"] => (self.temporary.id, None),
            ["tmp", parent @ .., name] => match self
                .temporary
                .directory(parent)?
                .entries
                .get(*name)
                .ok_or(Errno::NOENT)?
            {
                Node::Directory(directory) => (directory.id, None),
                Node::File(file) => {
                    let file = file.borrow();
                    (file.id, Some(file.content.len()))
                }
            },
            path => {
                let metadata = legacy_files::metadata(path)?;
                return Ok(Metadata {
                    device: 1,
                    inode: path_inode(path),
                    is_directory: metadata.file_size.is_none(),
                    size: metadata.file_size.unwrap_or(0),
                    modified: metadata.modified,
                });
            }
        };
        Ok(Metadata {
            device: 2,
            inode,
            is_directory: file_size.is_none(),
            size: u64::try_from(file_size.unwrap_or(0)).unwrap_or_else(|_| unreachable!()),
            modified: 0,
        })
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

        let directory = DescriptorKind::Directory {
            entries: Vec::new(),
        };
        let opens_as_directory = !options.truncate && !options.create;
        let kind = match &names[..] {
            // Only files can be created, and they can't have such a path.
            _ if must_be_directory => match self.metadata(&names) {
                Ok(_) if options.create && options.exclusive => return Err(Errno::EXIST),
                Ok(metadata) if !metadata.is_directory => return Err(Errno::NOTDIR),
                Ok(_) if opens_as_directory => directory,
                Ok(_) => return Err(Errno::ISDIR),
                Err(Errno::NOENT) if options.create => return Err(Errno::INVAL),
                Err(err) => return Err(err),
            },
            ["tmp"] if options.create && options.exclusive => return Err(Errno::EXIST),
            ["tmp"] if opens_as_directory && !writable => directory,
            ["tmp"] => return Err(Errno::ISDIR),
            ["tmp", parent @ .., name] => {
                let parent = self.temporary.directory_mut(parent)?;
                match parent.entries.get(*name) {
                    Some(_) if options.create && options.exclusive => return Err(Errno::EXIST),
                    Some(Node::Directory(_)) if opens_as_directory && !writable => directory,
                    Some(Node::Directory(_)) => return Err(Errno::ISDIR),
                    Some(Node::File(file)) => {
                        if options.truncate {
                            file.borrow_mut().content = Vec::new();
                        }
                        DescriptorKind::TemporaryFile {
                            file: file.clone(),
                            position: 0,
                        }
                    }
                    None if options.create => {
                        let file = Rc::new(RefCell::new(temporary::File {
                            id: self.next_temporary_id,
                            content: Vec::new(),
                        }));
                        self.next_temporary_id += 1;
                        parent.insert(name, Node::File(file.clone()))?;
                        DescriptorKind::TemporaryFile { file, position: 0 }
                    }
                    None => return Err(Errno::NOENT),
                }
            }
            // Everything is done by a single request, as other programs might be using the same files.
            path => match legacy_files::open(
                path,
                options.create,
                options.create && options.exclusive,
                options.truncate,
            ) {
                Ok(file) => DescriptorKind::LegacyFile { file, position: 0 },
                Err(Errno::ISDIR) if opens_as_directory && !writable => directory,
                Err(err) => return Err(err),
            },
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
        if let DescriptorKind::LegacyFile { file, .. } = descriptor.kind {
            legacy_files::close(file);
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
    pub fn descriptor_metadata(&self, fd: u32) -> Result<Metadata, Errno> {
        let descriptor = self.descriptor(fd)?;
        let path = descriptor
            .path
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        // Files might no longer be at the path that was used to open them.
        match &descriptor.kind {
            DescriptorKind::Directory { .. } => self.metadata(&path),
            DescriptorKind::TemporaryFile { file, .. } => {
                let file = file.borrow();
                Ok(Metadata {
                    device: 2,
                    inode: file.id,
                    is_directory: false,
                    size: u64::try_from(file.content.len()).unwrap_or_else(|_| unreachable!()),
                    modified: 0,
                })
            }
            DescriptorKind::LegacyFile { file, .. } => {
                let metadata = legacy_files::file_metadata(*file)?;
                Ok(Metadata {
                    device: 1,
                    inode: path_inode(&path),
                    is_directory: false,
                    size: metadata.file_size.unwrap_or(0),
                    modified: metadata.modified,
                })
            }
        }
    }

    /// Returns information about what is found at the given path.
    pub fn path_metadata(&self, base: u32, path: &str) -> Result<Metadata, Errno> {
        let path = self.resolve(base, path)?;
        let names = path.names.iter().map(String::as_str).collect::<Vec<_>>();
        let metadata = self.metadata(&names)?;
        if path.must_be_directory && !metadata.is_directory {
            return Err(Errno::NOTDIR);
        }
        Ok(metadata)
    }

    /// Changes the modification date of an open file or directory, in nanoseconds since 1970-01-01
    /// 00:00:00 TAI. If `modified` is `None`, uses the current date.
    pub fn set_descriptor_date(&self, fd: u32, modified: Option<u64>) -> Result<(), Errno> {
        let descriptor = self.descriptor(fd)?;
        match (&descriptor.kind, descriptor.path.first()) {
            (DescriptorKind::LegacyFile { file, .. }, _) => {
                legacy_files::set_file_date(*file, modified)
            }
            (DescriptorKind::TemporaryFile { .. }, _) => Err(Errno::NOTSUP),
            (DescriptorKind::Directory { .. }, Some(root)) if root == "tmp" => Err(Errno::NOTSUP),
            (DescriptorKind::Directory { .. }, _) => legacy_files::set_date(
                &descriptor
                    .path
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                modified,
            ),
        }
    }

    /// Same as [`Filesystem::set_descriptor_date`], but for what is found at the given path.
    pub fn set_path_date(&self, base: u32, path: &str, modified: Option<u64>) -> Result<(), Errno> {
        let resolved = self.resolve(base, path)?;
        let names = resolved
            .names
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        if resolved.must_be_directory || names.first() == Some(&"tmp") {
            self.path_metadata(base, path)?;
        }
        if names.first() == Some(&"tmp") {
            return Err(Errno::NOTSUP);
        }
        legacy_files::set_date(&names, modified)
    }

    /// Changes the size of an open file. If `only_grow` is `true`, the file never becomes smaller.
    pub fn set_size(&self, fd: u32, size: u64, only_grow: bool) -> Result<(), Errno> {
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
            DescriptorKind::LegacyFile { file, .. } => legacy_files::resize(*file, size, only_grow),
        }
    }

    /// Waits until everything that has been written to a file is physically stored.
    pub fn flush(&self, fd: u32) -> Result<(), Errno> {
        match self.descriptor(fd)?.path.first() {
            Some(root) if root == "tmp" => Ok(()),
            _ => legacy_files::flush(),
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
            DescriptorKind::LegacyFile { file, position } => (
                legacy_files::read(*file, offset.unwrap_or(*position), len)?,
                position,
            ),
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
            DescriptorKind::LegacyFile { file, position } => {
                let offset = (!append).then_some(offset.unwrap_or(*position));
                (legacy_files::write(*file, offset, data)?, position)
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
        let current = match &self.descriptor(fd)?.kind {
            DescriptorKind::Directory { .. } => return Err(Errno::ISDIR),
            DescriptorKind::TemporaryFile { position, .. }
            | DescriptorKind::LegacyFile { position, .. } => *position,
        };
        let origin = match from {
            SeekFrom::Start => 0,
            SeekFrom::Current => current,
            SeekFrom::End => self.descriptor_metadata(fd)?.size,
        };
        // The position must fit in an `i64`, as this is how programs represent it.
        let new_position = origin
            .checked_add_signed(offset)
            .filter(|position| i64::try_from(*position).is_ok())
            .ok_or(Errno::INVAL)?;
        match &mut self.descriptor_mut(fd)?.kind {
            DescriptorKind::Directory { .. } => unreachable!(),
            DescriptorKind::TemporaryFile { position, .. }
            | DescriptorKind::LegacyFile { position, .. } => *position = new_position,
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
                ["tmp", path @ ..] => self
                    .temporary
                    .directory(path)?
                    .entries
                    .iter()
                    .map(|(name, node)| (name.clone(), matches!(node, Node::Directory(_))))
                    .collect::<Vec<_>>(),
                path => {
                    let mut children = legacy_files::list_directory_unordered(path)?;
                    if path.is_empty() {
                        // `/tmp` hides what has the same path in the interface, if anything.
                        children.retain(|(name, _)| name != "tmp");
                        children.push(("tmp".to_owned(), true));
                    }
                    children
                }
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
                // `metadata` is only used for `/tmp`, as it would otherwise send one request per entry.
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
            [] | ["tmp"] => Err(Errno::EXIST),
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
            path => legacy_files::create_directory(path),
        }
    }

    /// Removes either a file, or an empty directory if `is_directory` is `true`. Fails if this isn't
    /// what the path designates.
    pub fn remove(&mut self, base: u32, path: &str, is_directory: bool) -> Result<(), Errno> {
        let path = self.resolve(base, path)?;
        let names = path.names.iter().map(String::as_str).collect::<Vec<_>>();
        // The handler does the same verification, except for the last character of the path.
        if path.must_be_directory || matches!(&names[..], [] | ["tmp", ..]) {
            let metadata = self.metadata(&names)?;
            if !metadata.is_directory && (is_directory || path.must_be_directory) {
                return Err(Errno::NOTDIR);
            }
            if metadata.is_directory && !is_directory {
                return Err(Errno::ISDIR);
            }
        }
        match &names[..] {
            [] | ["tmp"] => Err(Errno::ROFS),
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
            path if is_directory => legacy_files::remove_directory(path),
            path => legacy_files::remove_file(path),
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
        let must_be_directory = old_path.must_be_directory || new_path.must_be_directory;
        let is_temporary = [&old, &new].map(|path| path.first() == Some(&"tmp"));
        // If only the interface is used, the handler does this verification, except for the last
        // character of the paths.
        if (must_be_directory || is_temporary != [false, false])
            && !self.metadata(&old)?.is_directory
            && must_be_directory
        {
            return Err(Errno::NOTDIR);
        }

        match (&old[..], &new[..]) {
            ([] | ["tmp"], _) | (_, [] | ["tmp"]) => return Err(Errno::ROFS),
            (["tmp", ..], _) if old == new => return Ok(()),
            (["tmp", old_parent @ .., old_name], ["tmp", new_parent @ .., new_name]) => {
                self.temporary
                    .rename((old_parent, old_name), (new_parent, new_name))?;
            }
            _ if is_temporary[0] || is_temporary[1] => return Err(Errno::XDEV),
            (old, new) => legacy_files::rename(old, new)?,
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
/// The files of the `legacy-files` interface don't have any identifier that persists, and the hash of
/// their path is used instead.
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
