// Copyright 2026  Pierre Krieger

//! Files and directories of `/tmp`, which only exist in memory.

use crate::Errno;
use alloc::{
    borrow::ToOwned as _,
    collections::{BTreeMap, btree_map},
    rc::Rc,
    string::String,
    vec::Vec,
};
use core::cell::RefCell;

/// Directory in memory.
pub struct Directory {
    /// Different for each file and directory.
    pub id: u64,
    pub entries: BTreeMap<String, Node>,
}

/// File in memory. Continues to exist after having been removed from its directory, for as long as
/// it is open.
pub struct File {
    /// Different for each file and directory.
    pub id: u64,
    pub content: Vec<u8>,
}

/// Entry of a [`Directory`].
pub enum Node {
    File(Rc<RefCell<File>>),
    Directory(Directory),
}

impl File {
    /// Changes the size of the file, filling with zeros if it becomes larger.
    pub fn resize(&mut self, size: u64) -> Result<(), Errno> {
        let size = usize::try_from(size).map_err(|_| Errno::FBIG)?;
        self.content
            .try_reserve(size.saturating_sub(self.content.len()))
            .map_err(|_| Errno::NOSPC)?;
        self.content.resize(size, 0);
        Ok(())
    }

    /// Writes some data. If `offset` is past the end of the file, the gap is filled with zeros.
    pub fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), Errno> {
        let start = usize::try_from(offset).map_err(|_| Errno::FBIG)?;
        let end = start.checked_add(data.len()).ok_or(Errno::FBIG)?;
        if !data.is_empty() && end > self.content.len() {
            self.resize(u64::try_from(end).unwrap_or_else(|_| unreachable!()))?;
        }
        if let Some(destination) = self.content.get_mut(start..end) {
            destination.copy_from_slice(data);
        }
        Ok(())
    }
}

impl Directory {
    /// Finds the directory with the given path, relative to this one.
    pub fn directory(&self, path: &[&str]) -> Result<&Directory, Errno> {
        let mut directory = self;
        for name in path {
            directory = match directory.entries.get(*name) {
                Some(Node::Directory(directory)) => directory,
                Some(Node::File(_)) => return Err(Errno::NOTDIR),
                None => return Err(Errno::NOENT),
            };
        }
        Ok(directory)
    }

    /// Same as [`Directory::directory`], but returns a mutable reference.
    pub fn directory_mut(&mut self, path: &[&str]) -> Result<&mut Directory, Errno> {
        let mut directory = self;
        for name in path {
            directory = match directory.entries.get_mut(*name) {
                Some(Node::Directory(directory)) => directory,
                Some(Node::File(_)) => return Err(Errno::NOTDIR),
                None => return Err(Errno::NOENT),
            };
        }
        Ok(directory)
    }

    /// Adds an entry. Fails if there is already one with this name.
    pub fn insert(&mut self, name: &str, node: Node) -> Result<(), Errno> {
        match self.entries.entry(name.to_owned()) {
            btree_map::Entry::Occupied(_) => Err(Errno::EXIST),
            btree_map::Entry::Vacant(entry) => {
                entry.insert(node);
                Ok(())
            }
        }
    }

    /// Moves an entry, replacing what is found at the new path. Both paths are relative to this
    /// directory, and consist in the path of the parent and the name. They must be different.
    pub fn rename(
        &mut self,
        (old_parent, old_name): (&[&str], &str),
        (new_parent, new_name): (&[&str], &str),
    ) -> Result<(), Errno> {
        let old_is_directory = match self.directory(old_parent)?.entries.get(old_name) {
            Some(Node::Directory(_)) => true,
            Some(Node::File(_)) => false,
            None => return Err(Errno::NOENT),
        };
        // Check whether the new path is inside of the old one.
        if old_is_directory
            && new_parent
                .strip_prefix(old_parent)
                .is_some_and(|rest| rest.first() == Some(&old_name))
        {
            return Err(Errno::INVAL);
        }
        match (
            old_is_directory,
            self.directory(new_parent)?.entries.get(new_name),
        ) {
            (_, None) | (false, Some(Node::File(_))) => {}
            (true, Some(Node::Directory(directory))) if directory.entries.is_empty() => {}
            (true, Some(Node::Directory(_))) => return Err(Errno::NOTEMPTY),
            (true, Some(Node::File(_))) => return Err(Errno::NOTDIR),
            (false, Some(Node::Directory(_))) => return Err(Errno::ISDIR),
        }

        // If the old path is inside of the directory being replaced, then this directory isn't
        // empty, and an error has been returned above. Removing the old entry consequently can't
        // make the new parent disappear.
        let Some(node) = self.directory_mut(old_parent)?.entries.remove(old_name) else {
            unreachable!()
        };
        self.directory_mut(new_parent)?
            .entries
            .insert(new_name.to_owned(), node);
        Ok(())
    }
}
