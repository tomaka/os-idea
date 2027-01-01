// Copyright 2026  Pierre Krieger

#![cfg(test)]

use super::{UnlockVaultError, Vaults, decode_entry, encode_entry};
use crate::{
    filesystem::{Error, FileMetadata, Filesystem},
    persistent_storage::{self, EntryKind, FailureReason},
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    rc::Rc,
    string::String,
    vec,
    vec::Vec,
};
use core::cell::RefCell;

/// Performs random operations on top of a filesystem that randomly fails, is full, or loses the
/// modifications that haven't been flushed, and compares the outcome with a simple model.
#[test]
fn fuzz() {
    /// Filesystem in memory.
    struct State {
        /// The keys are the paths joined with `/`. Contains `None` for directories.
        entries: BTreeMap<String, Option<Vec<u8>>>,
        /// Value of `entries` the last time that it was flushed.
        flushed: BTreeMap<String, Option<Vec<u8>>>,
        /// Modification date of each file that has ever existed.
        modified: BTreeMap<String, u64>,
        /// Current date.
        now: u64,
        /// Total size of the files that the filesystem can contain, rounded up to 512 bytes each.
        capacity: usize,
        /// One operation out of this number fails. No failure if 0.
        failure_rate: u64,
        rng: u64,
    }

    impl State {
        fn random(&mut self) -> u64 {
            // Xorshift.
            self.rng ^= self.rng << 13;
            self.rng ^= self.rng >> 7;
            self.rng ^= self.rng << 17;
            self.rng >> 8
        }

        /// Returns an error if the operation must fail without any effect. The boolean indicates
        /// whether it must fail after having had an effect.
        fn start(&mut self) -> Result<bool, Error> {
            if self.failure_rate == 0 || !self.random().is_multiple_of(self.failure_rate) {
                return Ok(false);
            }
            if self.random().is_multiple_of(2) {
                Err(Error::Other)
            } else {
                Ok(true)
            }
        }

        fn is_full(&self) -> bool {
            self.entries
                .values()
                .flatten()
                .map(|content| content.len().next_multiple_of(512))
                .sum::<usize>()
                > self.capacity
        }

        /// Simulates a loss of power. Each file has either its flushed content, its most recent
        /// content, or a mix of both.
        fn lose_power(&mut self) {
            let paths = self
                .entries
                .keys()
                .chain(self.flushed.keys())
                .cloned()
                .collect::<BTreeSet<_>>();
            let mut result = BTreeMap::new();
            for path in paths {
                let old = self.flushed.get(&path).cloned();
                let new = self.entries.get(&path).cloned();
                let random = self.random();
                let content = match (old, new) {
                    (Some(None), _) | (_, Some(None)) => Some(None),
                    (Some(Some(mut old)), Some(Some(new))) if random.is_multiple_of(3) => {
                        let len = usize::try_from(random >> 8).unwrap() % (new.len() + 1);
                        old.resize(old.len().max(len), 0);
                        old[..len].copy_from_slice(&new[..len]);
                        Some(Some(old))
                    }
                    (old, _) if random.is_multiple_of(2) => old,
                    (_, new) => new,
                };
                if let Some(content) = content {
                    result.insert(path, content);
                }
            }
            self.entries = result.clone();
            self.flushed = result;
        }
    }

    #[derive(Clone)]
    struct TestFilesystem(Rc<RefCell<State>>);

    impl Filesystem for TestFilesystem {
        fn list_directory_unordered(&mut self, _: &[&str]) -> Result<Vec<String>, Error> {
            unreachable!()
        }

        fn create_directory(&mut self, path: &[&str]) -> Result<(), Error> {
            let mut state = self.0.borrow_mut();
            let fails = state.start()?;
            let path = path.join("/");
            if state.entries.contains_key(&path) {
                return Err(Error::AlreadyExists);
            }
            state.entries.insert(path, None);
            if fails { Err(Error::Other) } else { Ok(()) }
        }

        fn create_file(&mut self, path: &[&str], data: &[u8]) -> Result<(), Error> {
            {
                let mut state = self.0.borrow_mut();
                let fails = state.start()?;
                assert_eq!(state.entries[&path[..path.len() - 1].join("/")], None);
                // Supported by all the filesystems.
                assert!(
                    path.last()
                        .unwrap()
                        .bytes()
                        .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
                );
                let path = path.join("/");
                if state.entries.contains_key(&path) {
                    return Err(Error::AlreadyExists);
                }
                let now = state.now;
                state.modified.insert(path.clone(), now);
                state.entries.insert(path, Some(Vec::new()));
                if fails {
                    return Err(Error::Other);
                }
            }
            self.write_file(path, 0, data)
        }

        fn read_file(&mut self, path: &[&str], len: u64) -> Result<Vec<u8>, Error> {
            self.read_file_part(path, 0, len)
        }

        fn remove(&mut self, path: &[&str]) -> Result<(), Error> {
            let mut state = self.0.borrow_mut();
            let fails = state.start()?;
            let removed = state.entries.remove(&path.join("/"));
            assert!(!matches!(removed, Some(None)));
            if fails {
                return Err(Error::Other);
            }
            removed.map(|_| ()).ok_or(Error::NotFound)
        }

        fn list_files_unordered(
            &mut self,
            path: &[&str],
        ) -> Result<Vec<(String, FileMetadata)>, Error> {
            let mut state = self.0.borrow_mut();
            if state.start() != Ok(false) {
                return Err(Error::Other);
            }
            let prefix = format!("{}/", path.join("/"));
            if !state.entries.contains_key(&path.join("/")) {
                return Err(Error::NotFound);
            }
            Ok(state
                .entries
                .iter()
                .filter_map(|(path, content)| {
                    let metadata = FileMetadata {
                        size: u64::try_from(content.as_ref()?.len()).unwrap(),
                        modified: state.modified[path],
                    };
                    Some((String::from(path.strip_prefix(&prefix)?), metadata))
                })
                .collect::<Vec<_>>())
        }

        fn file_metadata(&mut self, path: &[&str]) -> Result<FileMetadata, Error> {
            // Never fails, as the size returned by the interface would otherwise be wrong.
            let state = self.0.borrow();
            let path = path.join("/");
            let content = state.entries.get(&path).ok_or(Error::NotFound)?;
            Ok(FileMetadata {
                size: u64::try_from(content.as_ref().unwrap().len()).unwrap(),
                modified: state.modified[&path],
            })
        }

        fn read_file_part(
            &mut self,
            path: &[&str],
            offset: u64,
            len: u64,
        ) -> Result<Vec<u8>, Error> {
            let mut state = self.0.borrow_mut();
            if state.start() != Ok(false) {
                return Err(Error::Other);
            }
            let content = state.entries.get(&path.join("/")).ok_or(Error::NotFound)?;
            let content = content.as_ref().unwrap();
            let start = content.len().min(usize::try_from(offset).unwrap());
            let end = content.len().min(start + usize::try_from(len).unwrap());
            Ok(content[start..end].to_vec())
        }

        fn write_file(&mut self, path: &[&str], offset: u64, data: &[u8]) -> Result<(), Error> {
            let mut state = self.0.borrow_mut();
            let fails = state.start()?;
            let offset = usize::try_from(offset).unwrap();
            let path = path.join("/");
            let Some(Some(content)) = state.entries.get(&path) else {
                return Err(Error::NotFound);
            };
            let old = content.clone();
            let write = |data: &[u8]| {
                let mut content = old.clone();
                if !data.is_empty() {
                    content.resize(content.len().max(offset + data.len()), 0);
                    content[offset..][..data.len()].copy_from_slice(data);
                }
                Some(content)
            };
            state.entries.insert(path.clone(), write(data));
            if !data.is_empty() {
                let now = state.now;
                state.modified.insert(path.clone(), now);
            }
            if fails {
                let len = usize::try_from(state.random()).unwrap() % (data.len() + 1);
                state.entries.insert(path, write(&data[..len]));
                return Err(Error::Other);
            }
            if state.is_full() {
                state.entries.insert(path, Some(old));
                return Err(Error::NoSpaceLeft);
            }
            Ok(())
        }

        fn resize_file(&mut self, path: &[&str], size: u64) -> Result<(), Error> {
            let mut state = self.0.borrow_mut();
            let fails = state.start()?;
            let path = path.join("/");
            // Makes it possible to borrow the fields separately.
            let state = &mut *state;
            let Some(Some(content)) = state.entries.get_mut(&path) else {
                return Err(Error::NotFound);
            };
            state.modified.insert(path.clone(), state.now);
            let old = content.clone();
            content.resize(usize::try_from(size).unwrap(), 0);
            if fails {
                return Err(Error::Other);
            }
            if content.len() > old.len() && state.is_full() {
                state.entries.insert(path, Some(old));
                return Err(Error::NoSpaceLeft);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), Error> {
            let mut state = self.0.borrow_mut();
            let fails = state.start()?;
            state.flushed = state.entries.clone();
            if fails { Err(Error::Other) } else { Ok(()) }
        }
    }

    /// Expected tree. Contains the identifiers of the files, or `None` for directories.
    type Tree = BTreeMap<Vec<&'static str>, Option<u64>>;

    /// Expected state of a vault.
    struct Model {
        tree: Tree,
        /// Content of all the files that have ever existed.
        contents: BTreeMap<u64, Vec<u8>>,
        /// Modification date of everything in `tree`.
        dates: BTreeMap<Vec<&'static str>, u64>,
        /// All the trees that can be found after a loss of power.
        possible_trees: Vec<Tree>,
        /// Files that have been created or modified since the last flush.
        modified: BTreeSet<u64>,
        /// Paths of the files that have a writer.
        with_writer: BTreeSet<Vec<&'static str>>,
        /// `true` if the content of the vault must be compared with `possible_trees` the next time
        /// that it is open.
        is_uncertain: bool,
    }

    /// Failure when accessing the content of the directory at the given path.
    fn directory_failure(tree: &Tree, path: &[&'static str]) -> Option<FailureReason> {
        (0..=path.len()).find_map(|len| match tree.get(&path[..len]) {
            None => Some(FailureReason::NotFound(persistent_storage::NotFound {
                tag: (),
            })),
            Some(Some(_)) => Some(FailureReason::NotADirectory(
                persistent_storage::NotADirectory { tag: () },
            )),
            Some(None) => None,
        })
    }

    // The first one is as long as possible, and the second one is one byte longer.
    let long_name = &*String::leak("é".repeat(127) + "x");
    let too_long_name = &*String::leak("é".repeat(128));

    let not_found = FailureReason::NotFound(persistent_storage::NotFound { tag: () });
    let already_exists =
        FailureReason::AlreadyExists(persistent_storage::AlreadyExists { tag: () });
    let not_a_file = FailureReason::NotAFile(persistent_storage::NotAFile { tag: () });
    let not_a_directory =
        FailureReason::NotADirectory(persistent_storage::NotADirectory { tag: () });
    let not_empty =
        FailureReason::DirectoryNotEmpty(persistent_storage::DirectoryNotEmpty { tag: () });
    let invalid_path = FailureReason::InvalidPath(persistent_storage::InvalidPath { tag: () });
    let has_writer = FailureReason::HasWriter(persistent_storage::HasWriter { tag: () });
    let no_space_left = FailureReason::NoSpaceLeft(persistent_storage::NoSpaceLeft { tag: () });
    let other_failure = FailureReason::OtherFailure(persistent_storage::OtherFailure { tag: () });

    /// Opens and unlocks a vault. Closes it in case of failure.
    fn open_and_unlock(
        vaults: &mut Vaults<TestFilesystem>,
        user: &[u8; 32],
        (private_key, message): &([u8; 32], &[u8]),
    ) -> Result<u64, UnlockVaultError> {
        let private_key = ed25519_dalek::SigningKey::from_bytes(private_key);
        let vault = vaults.open_vault(
            user,
            private_key.verifying_key().to_bytes(),
            message.to_vec(),
            [5; 32],
        );
        let signature =
            ed25519_dalek::Signer::sign(&private_key, &[*message, &[5; 32]].concat()).to_bytes();
        match vaults.unlock_vault(user, vault, &signature) {
            Ok(()) => Ok(vault),
            Err(err) => {
                vaults.close_vault(user, vault);
                Err(err)
            }
        }
    }

    // Private key and message of each vault.
    let keys = [([1; 32], &b"foo"[..]), ([1; 32], b"bar"), ([2; 32], b"foo")];

    let mut num_per_outcome = BTreeMap::<String, u32>::new();
    let mut num_power_losses = 0;
    let mut num_lost_modifications = 0;

    for iteration in 0..200u64 {
        let failure_rate = if iteration % 4 == 1 { 15 } else { 0 };
        let is_full = iteration % 4 == 2;
        let state = Rc::new(RefCell::new(State {
            entries: BTreeMap::from([(String::from("dir"), None)]),
            flushed: BTreeMap::from([(String::from("dir"), None)]),
            modified: BTreeMap::new(),
            now: 0,
            capacity: if is_full { 12_000 } else { usize::MAX },
            failure_rate,
            rng: 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(iteration + 1),
        }));
        let mut vaults = Vaults::new(vec![String::from("dir")]);
        vaults.set_filesystem(Some(TestFilesystem(state.clone())));
        for user in 0..3 {
            vaults.user_connected([user; 32]);
        }

        let mut models = [(); 3].map(|()| Model {
            tree: BTreeMap::from([(vec![], None)]),
            contents: BTreeMap::new(),
            dates: BTreeMap::from([(vec![], 0)]),
            possible_trees: vec![BTreeMap::from([(vec![], None)])],
            modified: BTreeSet::new(),
            with_writer: BTreeSet::new(),
            is_uncertain: false,
        });
        let mut next_file = 0;
        // User, identifier, and index in `models`.
        let mut handles = Vec::<([u8; 32], u64, usize)>::new();
        // User, identifier, identifier of the vault, index in `models`, and path.
        let mut writers = Vec::<([u8; 32], u64, u64, usize, Vec<&'static str>)>::new();

        for step in 0..400u64 {
            // Different for each operation.
            let now = step + 1;
            state.borrow_mut().now = now;
            let random = || usize::try_from(state.borrow_mut().random()).unwrap();
            let random_path = || {
                if random().is_multiple_of(60) {
                    return vec!["a"; 33];
                }
                (0..[0, 1, 1, 2, 2, 2, 3, 3][random() % 8])
                    .map(|_| match random() % 100 {
                        0 => ["", ".", "..", "a/b", "\0", too_long_name][random() % 6],
                        n => ["a", "A", "b", "con:*?\\", long_name][n % 5],
                    })
                    .collect::<Vec<_>>()
            };
            let path = random_path();
            let other_path = random_path();
            let is_invalid = |path: &[&str]| {
                path.len() > 32
                    || path
                        .iter()
                        .any(|name| ["", ".", "..", "a/b", "\0", too_long_name].contains(name))
            };
            let operation = random() % 100;

            // Close everything, either normally or due to a loss of power.
            if operation == 0 {
                let loses_power = random().is_multiple_of(2);
                if loses_power {
                    state.borrow_mut().lose_power();
                    num_power_losses += 1;
                    vaults.set_filesystem(None);
                    assert_eq!(
                        open_and_unlock(&mut vaults, &[0; 32], &keys[0]),
                        Err(UnlockVaultError::WaitingForFilesystem)
                    );
                    vaults.set_filesystem(Some(TestFilesystem(state.clone())));
                } else {
                    for user in 0..3 {
                        vaults.user_terminated(&[user; 32]);
                        vaults.user_connected([user; 32]);
                    }
                }
                assert!(vaults.vaults.is_empty());
                for (user, vault, _) in handles.drain(..) {
                    assert_eq!(
                        vaults.entry(&user, vault, &[]),
                        Err(FailureReason::VaultNotOpen(
                            persistent_storage::VaultNotOpen { tag: () }
                        ))
                    );
                }
                for (user, writer, ..) in writers.drain(..) {
                    assert_eq!(
                        vaults.write(&user, writer, 0, b"foo"),
                        Err(FailureReason::WriterNotOpen(
                            persistent_storage::WriterNotOpen { tag: () }
                        ))
                    );
                }
                for model in &mut models {
                    model.with_writer.clear();
                    model.is_uncertain |= loses_power || failure_rate != 0 || is_full;
                }
                continue;
            }

            // Open a vault.
            if handles.is_empty() || operation < 4 {
                let index = random() % 3;
                let user = [u8::try_from(random() % 3).unwrap(); 32];
                let handle = match open_and_unlock(&mut vaults, &user, &keys[index]) {
                    Ok(handle) => handle,
                    Err(err) => {
                        assert_eq!(err, UnlockVaultError::LoadFailed);
                        assert_ne!(failure_rate, 0);
                        continue;
                    }
                };
                assert!(!handles.iter().any(|(u, h, _)| (*u, *h) == (user, handle)));
                handles.push((user, handle, index));

                let model = &mut models[index];
                if !model.is_uncertain {
                    continue;
                }
                model.is_uncertain = false;
                state.borrow_mut().failure_rate = 0;

                // Read everything.
                let mut found = BTreeMap::<Vec<&'static str>, Option<Vec<u8>>>::new();
                let mut stack = vec![Vec::new()];
                while let Some(path) = stack.pop() {
                    for entry in vaults.list_directory_by_name(&user, handle, &path).unwrap() {
                        let name = ["a", "A", "b", "con:*?\\", long_name]
                            .into_iter()
                            .find(|name| *name == entry.name)
                            .unwrap();
                        let child = path.iter().copied().chain([name]).collect::<Vec<_>>();
                        match entry.kind {
                            EntryKind::Directory(_) => stack.push(child),
                            EntryKind::File(_) => {
                                found.insert(child, Some(Vec::new()));
                            }
                        }
                    }
                    found.insert(path, None);
                }
                for (path, content) in &mut found {
                    if let Some(content) = content {
                        *content = vaults
                            .read_file(&user, handle, path, 0, 16 * 1024 * 1024)
                            .unwrap();
                    }
                }

                // Find which tree this is, starting from the most recent one.
                let tree = model
                    .possible_trees
                    .iter()
                    .rev()
                    .find(|tree| {
                        found
                            .iter()
                            .all(|(path, content)| match (content, tree.get(path)) {
                                (None, Some(None)) => true,
                                (Some(content), Some(Some(file))) => {
                                    model.modified.contains(file)
                                        || *content == model.contents[file]
                                }
                                _ => false,
                            })
                            && tree.iter().all(|(path, file)| {
                                found.contains_key(path)
                                    || file.is_some_and(|file| model.modified.contains(&file))
                            })
                    })
                    .unwrap_or_else(|| panic!("unexpected content: {found:?}"));
                if *tree != model.tree {
                    num_lost_modifications += 1;
                }
                model.tree = tree
                    .iter()
                    .filter(|(path, _)| found.contains_key(*path))
                    .map(|(path, file)| (path.clone(), *file))
                    .collect::<BTreeMap<_, _>>();
                for (path, file) in &model.tree {
                    if let (Some(file), Some(content)) = (file, &found[path]) {
                        model.contents.insert(*file, content.clone());
                    }
                }
                model.dates = BTreeMap::new();
                for path in model.tree.keys() {
                    let (EntryKind::File(persistent_storage::File { modified, .. })
                    | EntryKind::Directory(persistent_storage::Directory { modified, .. })) =
                        vaults.entry(&user, handle, path).unwrap();
                    assert!(modified.0 < now);
                    model.dates.insert(path.clone(), modified.0);
                }
                if state.borrow().entries != state.borrow().flushed {
                    // No power loss.
                    model.modified.extend(model.tree.values().flatten());
                    model.possible_trees.push(model.tree.clone());
                } else {
                    model.modified.clear();
                    model.possible_trees = vec![model.tree.clone()];
                }
                state.borrow_mut().failure_rate = failure_rate;
                continue;
            }

            let handle_index = random() % handles.len();
            let (user, handle, index) = handles[handle_index];
            let model = &mut models[index];
            let mut new_tree = model.tree.clone();
            let mut new_dates = model.dates.clone();
            let parent_failure = path
                .split_last()
                .and_then(|(_, parent)| directory_failure(&model.tree, parent));

            // Each operation evaluates to its name, its outcome, and the expected one.
            let (name, outcome, expected) = match operation {
                4..=5 => {
                    vaults.close_vault(&user, handle);
                    handles.remove(handle_index);
                    writers.retain(|(u, _, h, _, path)| {
                        let closed = (*u, *h) == (user, handle);
                        if closed {
                            model.with_writer.remove(path);
                        }
                        !closed
                    });
                    if !handles.iter().any(|(_, _, other)| *other == index) {
                        model.is_uncertain |= failure_rate != 0 || is_full;
                    }
                    continue;
                }
                6..=8 => {
                    let outcome = vaults.flush(&user, handle);
                    if outcome.is_ok() {
                        model.modified.clear();
                        model.possible_trees = vec![model.tree.clone()];
                    }
                    ("flush", outcome, Ok(()))
                }
                9..=25 => {
                    let expected = if is_invalid(&path) {
                        Err(invalid_path.clone())
                    } else if let Some(failure) = parent_failure {
                        Err(failure)
                    } else if model.tree.contains_key(&path) {
                        Err(already_exists.clone())
                    } else {
                        new_tree.insert(path.clone(), None);
                        new_dates.insert(path.clone(), now);
                        new_dates.insert(path[..path.len() - 1].to_vec(), now);
                        Ok(())
                    };
                    let outcome = vaults.create_directory(&user, handle, &path, now);
                    ("create", outcome, expected)
                }
                26..=35 => {
                    let expected = if is_invalid(&path) || path.is_empty() {
                        Err(invalid_path.clone())
                    } else if let Some(failure) = parent_failure {
                        Err(failure)
                    } else if !model.tree.contains_key(&path) {
                        Err(not_found.clone())
                    } else if model.with_writer.contains(&path) {
                        Err(has_writer.clone())
                    } else if model
                        .tree
                        .keys()
                        .any(|other| other.len() > path.len() && other.starts_with(&path))
                    {
                        Err(not_empty.clone())
                    } else {
                        new_tree.remove(&path);
                        new_dates.remove(&path);
                        new_dates.insert(path[..path.len() - 1].to_vec(), now);
                        Ok(())
                    };
                    ("remove", vaults.remove(&user, handle, &path, now), expected)
                }
                36..=55 => {
                    let replace = random().is_multiple_of(2);
                    let expected = if is_invalid(&path)
                        || is_invalid(&other_path)
                        || path.is_empty()
                        || other_path.is_empty()
                    {
                        Err(invalid_path.clone())
                    } else if let Some(failure) = parent_failure {
                        Err(failure)
                    } else if !model.tree.contains_key(&path) {
                        Err(not_found.clone())
                    } else if model.with_writer.iter().any(|p| p.starts_with(&path)) {
                        Err(has_writer.clone())
                    } else if model.tree[&path].is_none()
                        && other_path != path
                        && other_path.starts_with(&path)
                    {
                        Err(invalid_path.clone())
                    } else if let Some(failure) =
                        directory_failure(&model.tree, &other_path[..other_path.len() - 1])
                    {
                        Err(failure)
                    } else {
                        match (model.tree[&path], model.tree.get(&other_path)) {
                            (_, Some(_)) if !replace => Err(already_exists.clone()),
                            (Some(_), Some(None)) => Err(not_a_file.clone()),
                            (None, Some(Some(_))) => Err(not_a_directory.clone()),
                            (None, Some(None))
                                if path != other_path
                                    && model.tree.keys().any(|other| {
                                        other.len() > other_path.len()
                                            && other.starts_with(&other_path)
                                    }) =>
                            {
                                Err(not_empty.clone())
                            }
                            (_, Some(Some(_))) if model.with_writer.contains(&other_path) => {
                                Err(has_writer.clone())
                            }
                            _ => {
                                let moved = model
                                    .tree
                                    .iter()
                                    .filter(|(p, _)| p.starts_with(&path))
                                    .map(|(p, file)| (p.clone(), *file))
                                    .collect::<Vec<_>>();
                                for (p, _) in &moved {
                                    new_tree.remove(p);
                                    new_dates.remove(p);
                                }
                                for (p, file) in moved {
                                    let mut new = other_path.clone();
                                    new.extend_from_slice(&p[path.len()..]);
                                    new_dates.insert(new.clone(), model.dates[&p]);
                                    new_tree.insert(new, file);
                                }
                                if path != other_path {
                                    for path in [&path, &other_path] {
                                        new_dates.insert(path[..path.len() - 1].to_vec(), now);
                                    }
                                }
                                Ok(())
                            }
                        }
                    };
                    let outcome = vaults.rename(&user, handle, &path, &other_path, replace, now);
                    ("rename", outcome, expected)
                }
                56..=70 => {
                    let mut size = 0;
                    let expected = if is_invalid(&path) {
                        Err(invalid_path.clone())
                    } else if let Some(failure) = parent_failure {
                        Err(failure)
                    } else if model.with_writer.contains(&path) {
                        Err(has_writer.clone())
                    } else {
                        match model.tree.get(&path) {
                            Some(None) => Err(not_a_file.clone()),
                            Some(Some(file)) => {
                                size = u64::try_from(model.contents[file].len()).unwrap();
                                Ok(())
                            }
                            None => {
                                new_tree.insert(path.clone(), Some(next_file));
                                new_dates.insert(path.clone(), now);
                                new_dates.insert(path[..path.len() - 1].to_vec(), now);
                                model.contents.insert(next_file, Vec::new());
                                model.modified.insert(next_file);
                                next_file += 1;
                                Ok(())
                            }
                        }
                    };
                    let outcome = vaults.open_writer(&user, handle, &path, now).map(|opened| {
                        assert_eq!(opened.size, size);
                        assert!(model.with_writer.insert(path.clone()));
                        writers.push((user, opened.writer, handle, index, path.clone()));
                    });
                    ("open", outcome, expected)
                }
                71..=90 if !writers.is_empty() => {
                    let writer_index = random() % writers.len();
                    let (user, writer, handle, index, path) = writers[writer_index].clone();
                    let model = &mut models[index];
                    if random().is_multiple_of(4) {
                        vaults.close_writer(&user, writer);
                        writers.remove(writer_index);
                        assert!(model.with_writer.remove(&path));
                        continue;
                    }
                    let Some(Some(file)) = model.tree.get(&path) else {
                        panic!()
                    };
                    let mut expected = model.contents[file].clone();
                    let offset = random() % 2000;
                    let mut date = now;
                    let outcome = if random().is_multiple_of(3) {
                        expected.resize(offset, 0);
                        vaults.resize(&user, writer, u64::try_from(offset).unwrap())
                    } else {
                        let data = step
                            .to_le_bytes()
                            .into_iter()
                            .cycle()
                            .take(random() % 1500)
                            .collect::<Vec<_>>();
                        if !data.is_empty() {
                            expected.resize(expected.len().max(offset + data.len()), 0);
                            expected[offset..][..data.len()].copy_from_slice(&data);
                        } else {
                            date = model.dates[&path];
                        }
                        vaults.write(&user, writer, u64::try_from(offset).unwrap(), &data)
                    };
                    model.modified.insert(*file);
                    if let Err(err) = &outcome {
                        assert!(
                            (is_full && *err == no_space_left)
                                || (failure_rate != 0 && *err == other_failure)
                        );
                        state.borrow_mut().failure_rate = 0;
                        expected = vaults
                            .read_file(&user, handle, &path, 0, 16 * 1024 * 1024)
                            .unwrap();
                        state.borrow_mut().failure_rate = failure_rate;
                        // The file might have been modified.
                        let Ok(EntryKind::File(entry)) = vaults.entry(&user, handle, &path) else {
                            panic!()
                        };
                        date = entry.modified.0;
                        assert!(date == now || date == model.dates[&path]);
                    }
                    model.dates.insert(path, date);
                    *num_per_outcome
                        .entry(format!("write {outcome:?}"))
                        .or_default() += 1;
                    model.contents.insert(*file, expected);
                    continue;
                }
                _ => {
                    let entry = vaults.entry(&user, handle, &path);
                    let list = vaults
                        .list_directory_by_name(&user, handle, &path)
                        .map(|entries| {
                            entries
                                .iter()
                                .map(|entry| {
                                    let (EntryKind::File(persistent_storage::File {
                                        modified,
                                        ..
                                    })
                                    | EntryKind::Directory(persistent_storage::Directory {
                                        modified,
                                        ..
                                    })) = &entry.kind;
                                    (String::from(entry.name), modified.0)
                                })
                                .collect::<Vec<_>>()
                        });
                    let offset = random() % 3000;
                    let len = random() % 3000;
                    let content = vaults.read_file(
                        &user,
                        handle,
                        &path,
                        u64::try_from(offset).unwrap(),
                        u64::try_from(len).unwrap(),
                    );
                    if is_invalid(&path) {
                        assert_eq!(entry, Err(invalid_path.clone()));
                        assert_eq!(list, Err(invalid_path.clone()));
                        assert_eq!(content, Err(invalid_path.clone()));
                    } else if let Some(failure) = parent_failure {
                        assert_eq!(entry, Err(failure.clone()));
                        assert_eq!(list, Err(failure.clone()));
                        assert_eq!(content, Err(failure));
                    } else {
                        match model.tree.get(&path) {
                            None => {
                                assert_eq!(entry, Err(not_found.clone()));
                                assert_eq!(list, Err(not_found.clone()));
                                assert_eq!(content, Err(not_found.clone()));
                            }
                            Some(None) => {
                                let Ok(EntryKind::Directory(entry)) = entry else {
                                    panic!()
                                };
                                assert_eq!(entry.modified.0, model.dates[&path]);
                                let expected = model
                                    .tree
                                    .keys()
                                    .filter(|other| {
                                        other.len() == path.len() + 1 && other.starts_with(&path)
                                    })
                                    .map(|other| {
                                        (String::from(other[path.len()]), model.dates[other])
                                    })
                                    .collect::<Vec<_>>();
                                assert_eq!(list, Ok(expected));
                                assert_eq!(content, Err(not_a_file.clone()));
                            }
                            Some(Some(file)) => {
                                let expected = &model.contents[file];
                                let Ok(EntryKind::File(entry)) = entry else {
                                    panic!()
                                };
                                assert_eq!(entry.size, u64::try_from(expected.len()).unwrap());
                                assert_eq!(entry.modified.0, model.dates[&path]);
                                assert_eq!(list, Err(not_a_directory.clone()));
                                let start = expected.len().min(offset);
                                let end = expected.len().min(offset + len);
                                if failure_rate == 0 || content.is_ok() {
                                    assert_eq!(content.as_deref(), Ok(&expected[start..end]));
                                }
                            }
                        }
                    }
                    continue;
                }
            };

            *num_per_outcome
                .entry(format!("{name} {outcome:?}"))
                .or_default() += 1;
            if outcome != expected {
                let Err(err) = &outcome else {
                    panic!("{name} should have failed with {expected:?}")
                };
                assert_eq!(expected, Ok(()), "{name} has failed with {err:?}");
                assert!(
                    (is_full && *err == no_space_left)
                        || (failure_rate != 0 && *err == other_failure),
                    "{name} has failed with {err:?}"
                );
            }
            if outcome.is_ok() {
                model.dates = new_dates;
            }
            if new_tree != model.tree {
                // Even in case of failure, the modification can be found after a loss of power.
                model.possible_trees.push(new_tree.clone());
                if outcome.is_ok() {
                    model.tree = new_tree;
                } else {
                    model.possible_trees.push(model.tree.clone());
                }
            }
        }

        // Nothing is leaked.
        state.borrow_mut().failure_rate = 0;
        for user in 0..3 {
            vaults.user_terminated(&[user; 32]);
        }
        vaults.user_connected([0; 32]);
        for key in &keys {
            let handle = open_and_unlock(&mut vaults, &[0; 32], key).unwrap();
            if vaults.flush(&[0; 32], handle).is_err() {
                panic!()
            }
            // This is the only vault that is unlocked.
            let vault = vaults.vaults.values().next().unwrap();
            let prefix = format!("{}/", vault.directory.join("/"));
            let mut num_files = 0;
            let mut stack = vec![&vault.root];
            while let Some(entry) = stack.pop() {
                match entry {
                    super::Entry::File { number, .. } => {
                        num_files += 1;
                        assert!(
                            state
                                .borrow()
                                .entries
                                .contains_key(&format!("{prefix}{number}"))
                        );
                    }
                    super::Entry::Directory { children, .. } => stack.extend(children.values()),
                }
            }
            assert_eq!(
                state
                    .borrow()
                    .entries
                    .keys()
                    .filter_map(|path| path.strip_prefix(&prefix))
                    .filter(|name| !name.starts_with("index-"))
                    .count(),
                num_files
            );
            vaults.close_vault(&[0; 32], handle);
            assert!(vaults.vaults.is_empty());
        }
    }

    for outcome in [
        "create Ok",
        "create Err(AlreadyExists",
        "create Err(InvalidPath",
        "create Err(NoSpaceLeft",
        "create Err(NotADirectory",
        "create Err(OtherFailure",
        "flush Ok",
        "open Ok",
        "open Err(HasWriter",
        "open Err(NotAFile",
        "remove Ok",
        "remove Err(DirectoryNotEmpty",
        "remove Err(HasWriter",
        "rename Ok",
        "rename Err(AlreadyExists",
        "rename Err(DirectoryNotEmpty",
        "rename Err(HasWriter",
        "rename Err(InvalidPath",
        "rename Err(NotADirectory",
        "rename Err(NotAFile",
        "write Ok",
        "write Err(NoSpaceLeft",
        "write Err(OtherFailure",
    ] {
        assert!(
            num_per_outcome
                .iter()
                .filter(|(key, _)| key.starts_with(outcome))
                .map(|(_, num)| *num)
                .sum::<u32>()
                >= 10,
            "{outcome}: {num_per_outcome:?}"
        );
    }
    assert!(num_power_losses > 100);
    assert!(num_lost_modifications > 20);
}

/// Checks that only the right signature unlocks a vault, that each combination of public key and message
/// has its own directory, and that the maximum depth can't be exceeded by moving a directory.
#[test]
fn unlocking_and_depth() {
    /// Filesystem that never fails and whose content is never read.
    struct WriteOnly;

    impl Filesystem for WriteOnly {
        fn list_directory_unordered(&mut self, _: &[&str]) -> Result<Vec<String>, Error> {
            unreachable!()
        }
        fn create_directory(&mut self, _: &[&str]) -> Result<(), Error> {
            Ok(())
        }
        fn create_file(&mut self, _: &[&str], _: &[u8]) -> Result<(), Error> {
            Ok(())
        }
        fn read_file(&mut self, _: &[&str], _: u64) -> Result<Vec<u8>, Error> {
            unreachable!()
        }
        fn remove(&mut self, _: &[&str]) -> Result<(), Error> {
            Ok(())
        }
        fn list_files_unordered(
            &mut self,
            _: &[&str],
        ) -> Result<Vec<(String, FileMetadata)>, Error> {
            Ok(Vec::new())
        }
        fn file_metadata(&mut self, _: &[&str]) -> Result<FileMetadata, Error> {
            unreachable!()
        }
        fn read_file_part(&mut self, _: &[&str], _: u64, _: u64) -> Result<Vec<u8>, Error> {
            unreachable!()
        }
        fn write_file(&mut self, _: &[&str], _: u64, _: &[u8]) -> Result<(), Error> {
            Ok(())
        }
        fn resize_file(&mut self, _: &[&str], _: u64) -> Result<(), Error> {
            Ok(())
        }
        fn flush(&mut self) -> Result<(), Error> {
            Ok(())
        }
    }

    /// Vault that is expected to be open.
    struct Model<'a> {
        user: [u8; 32],
        id: u64,
        private_key: &'a ed25519_dalek::SigningKey,
        message: &'static [u8],
        challenge: [u8; 32],
        /// `true` if a valid signature has been provided.
        is_signed: bool,
        is_unlocked: bool,
    }

    let mut vaults = Vaults::new(vec![String::from("dir")]);
    for user in 0..2 {
        vaults.user_connected([user; 32]);
    }

    // State of the xorshift random number generator.
    let mut rng = 0x2545_f491_4f6c_dd1du64;
    let mut random = |max: usize| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        usize::try_from(rng >> 8).unwrap() % max
    };
    let private_keys = [[1; 32], [2; 32]].map(|key| ed25519_dalek::SigningKey::from_bytes(&key));
    let messages = [&b""[..], b"foo", b"fop", b"foo\0"];
    let mut is_available = false;
    let mut models = Vec::<Model>::new();
    // Signatures that have been valid at some point.
    let mut old_signatures = vec![[0; 64]];
    let mut directories = BTreeMap::new();
    let mut num_unlocked = 0;
    let mut num_delayed = 0;
    let mut num_invalid = 0;
    for step in 0..5000u32 {
        let operation = random(100);
        if operation < 3 {
            is_available = !is_available;
            vaults.set_filesystem(is_available.then_some(WriteOnly));
            // The vaults that are locked remain open.
            models.retain(|model| {
                assert!(!is_available || !model.is_unlocked);
                let is_open = !model.is_unlocked;
                if !is_open {
                    assert_eq!(
                        vaults.entry(&model.user, model.id, &[]),
                        Err(FailureReason::VaultNotOpen(
                            persistent_storage::VaultNotOpen { tag: () }
                        ))
                    );
                }
                is_open
            });
            for model in &mut models {
                if is_available && model.is_signed {
                    assert_eq!(vaults.finish_unlock_vault(&model.user, model.id), Ok(()));
                    model.is_unlocked = true;
                    num_delayed += 1;
                } else {
                    assert_eq!(
                        vaults.finish_unlock_vault(&model.user, model.id),
                        Err(if model.is_signed {
                            UnlockVaultError::WaitingForFilesystem
                        } else {
                            UnlockVaultError::InvalidSignature
                        })
                    );
                }
            }
        } else if models.is_empty() || (operation < 30 && models.len() < 20) {
            let user = [u8::try_from(random(2)).unwrap(); 32];
            let private_key = &private_keys[random(2)];
            let message = messages[random(4)];
            let mut challenge = [0; 32];
            challenge[..4].copy_from_slice(&step.to_le_bytes());
            let id = vaults.open_vault(
                &user,
                private_key.verifying_key().to_bytes(),
                message.to_vec(),
                challenge,
            );
            assert!(!models.iter().any(|m| (m.user, m.id) == (user, id)));
            models.push(Model {
                user,
                id,
                private_key,
                message,
                challenge,
                is_signed: false,
                is_unlocked: false,
            });
        } else if operation < 45 {
            // Close a vault, no matter its state.
            let model = models.swap_remove(random(models.len()));
            vaults.close_vault(&model.user, model.id);
            assert_eq!(
                vaults.unlock_vault(&model.user, model.id, &old_signatures[0]),
                Err(UnlockVaultError::NotOpen)
            );
        } else {
            let index = random(models.len());
            let other_challenge = models[random(models.len())].challenge;
            let model = &mut models[index];
            let sign = |private_key: &ed25519_dalek::SigningKey, parts: [&[u8]; 2]| {
                ed25519_dalek::Signer::sign(private_key, &parts.concat()).to_bytes()
            };
            let valid = sign(model.private_key, [model.message, &model.challenge]);
            let signature = match random(12) {
                0 => sign(&private_keys[random(2)], [model.message, &model.challenge]),
                1 => sign(model.private_key, [messages[random(4)], &model.challenge]),
                2 => sign(model.private_key, [model.message, &other_challenge]),
                3 => sign(model.private_key, [model.message, &[]]),
                4 | 5 => old_signatures[random(old_signatures.len())],
                6 => {
                    let mut signature = valid;
                    let bit = random(512);
                    signature[bit / 8] ^= 1 << (bit % 8);
                    signature
                }
                _ => valid,
            };
            let outcome = vaults.unlock_vault(&model.user, model.id, &signature);
            if model.is_signed {
                assert_eq!(outcome, Err(UnlockVaultError::AlreadyUnlocked));
            } else if signature != valid {
                assert_eq!(outcome, Err(UnlockVaultError::InvalidSignature));
                num_invalid += 1;
            } else {
                model.is_signed = true;
                old_signatures.push(valid);
                if is_available {
                    assert_eq!(outcome, Ok(()));
                    model.is_unlocked = true;
                    num_unlocked += 1;
                } else {
                    assert_eq!(outcome, Err(UnlockVaultError::WaitingForFilesystem));
                }
            }
        }

        for model in &models {
            match vaults.vault(&model.user, model.id) {
                Ok((vault, _)) => {
                    assert!(model.is_unlocked);
                    // The same vault always has the same directory.
                    let expected = directories
                        .entry((model.private_key.to_bytes(), model.message))
                        .or_insert(vault.directory.clone());
                    assert_eq!(*expected, vault.directory);
                }
                Err(err) => {
                    assert!(!model.is_unlocked);
                    assert_eq!(
                        err,
                        FailureReason::VaultLocked(persistent_storage::VaultLocked { tag: () })
                    );
                }
            }
        }
        assert_eq!(
            vaults
                .vaults
                .values()
                .map(|vault| vault.num_unlocked)
                .sum::<usize>(),
            models.iter().filter(|model| model.is_unlocked).count()
        );
    }
    assert!(num_unlocked > 100);
    assert!(num_delayed > 100);
    assert!(num_invalid > 100);
    assert_eq!(directories.values().collect::<BTreeSet<_>>().len(), 8);

    vaults.set_filesystem(Some(WriteOnly));

    // With this public key, which is the neutral element of the curve, this signature is valid for
    // everything according to the least strict definition of Ed25519.
    let mut neutral = [0; 32];
    neutral[0] = 1;
    let mut signature = [0; 64];
    signature[0] = 1;
    let vault = vaults.open_vault(&[0; 32], neutral, b"foo".to_vec(), [5; 32]);
    assert_eq!(
        vaults.unlock_vault(&[0; 32], vault, &signature),
        Err(UnlockVaultError::InvalidSignature)
    );

    let vault = vaults.open_vault(
        &[0; 32],
        private_keys[0].verifying_key().to_bytes(),
        b"foo".to_vec(),
        [5; 32],
    );
    let signature =
        ed25519_dalek::Signer::sign(&private_keys[0], &[&b"foo"[..], &[5; 32]].concat());
    vaults
        .unlock_vault(&[0; 32], vault, &signature.to_bytes())
        .unwrap();
    for len in 1..=16 {
        for name in ["a", "b"] {
            vaults
                .create_directory(&[0; 32], vault, &vec![name; len], 0)
                .unwrap();
        }
    }
    let mut destination = vec!["b"; 16];
    destination.push("a");
    // The first move below would put the most deeply nested directory at a depth of 33, and the second
    // one at a depth of 32.
    vaults.create_directory(&[0; 32], vault, &["c"], 0).unwrap();
    vaults
        .rename(&[0; 32], vault, &["a"], &["c", "a"], false, 0)
        .unwrap();
    assert_eq!(
        vaults.rename(&[0; 32], vault, &["c"], &destination, false, 0),
        Err(FailureReason::InvalidPath(
            persistent_storage::InvalidPath { tag: () }
        ))
    );
    vaults
        .rename(&[0; 32], vault, &["c", "a"], &destination, false, 0)
        .unwrap();
}

/// Checks that the vaults written before modification dates were introduced can still be read.
#[test]
fn tree_without_dates() {
    /// Same as [`encode_entry`], with the old format.
    fn encode(entry: &[(&str, Option<u64>)], out: &mut Vec<u8>) {
        out.push(1);
        out.extend_from_slice(&u64::try_from(entry.len()).unwrap().to_le_bytes());
        for (name, file) in entry {
            out.extend_from_slice(&u64::try_from(name.len()).unwrap().to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            match file {
                Some(number) => {
                    out.push(0);
                    out.extend_from_slice(&number.to_le_bytes());
                }
                None => encode(&[("foo", Some(7))], out),
            }
        }
    }

    let mut old = Vec::new();
    encode(
        &[("dir", None), ("file", Some(3)), ("lost", Some(9))],
        &mut old,
    );
    let metadata = [(3, 30), (7, 70)]
        .map(|(number, modified)| (number, FileMetadata { size: 5, modified }))
        .into_iter()
        .collect::<BTreeMap<_, _>>();

    // Decode the old format, then encode what has been found with the current one, and decode it.
    let mut encoded = old;
    for _ in 0..2 {
        let mut next_file = 0;
        let mut data = &*encoded;
        let mut root = decode_entry(&mut data, &mut metadata.clone(), &mut next_file)
            .unwrap()
            .unwrap();
        assert!(data.is_empty());
        assert_eq!(next_file, if encoded[0] == 1 { 10 } else { 8 });
        assert_eq!(root.children().unwrap().len(), 2);
        for (path, number, date) in [(&["file"][..], 3, 30), (&["dir", "foo"], 7, 70)] {
            assert!(matches!(
                root.descendant(path),
                Ok(super::Entry::File { number: n, size: 5, modified: Some(d), .. })
                    if (*n, *d) == (number, date)
            ));
        }
        for path in [&[][..], &["dir"]] {
            assert!(matches!(
                root.descendant(path),
                Ok(super::Entry::Directory { modified: 0, .. })
            ));
        }
        encoded = Vec::new();
        encode_entry(&root, &mut encoded);
        assert_eq!(encoded[0], 2);
    }
}
