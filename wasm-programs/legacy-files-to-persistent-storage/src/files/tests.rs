// Copyright 2026  Pierre Krieger

#![cfg(test)]

use super::{Error, Existing, Files, Metadata};
use crate::{
    legacy_files::{self, FailureReason as Reason},
    persistent_storage::{self, FailureReason},
    vault::{Vault, Writer},
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    string::String,
    vec,
    vec::Vec,
};
use core::cell::RefCell;

/// Performs random operations on top of a vault that randomly fails, is closed, or has its list of
/// dates corrupted, and compares the outcome with a simple model.
#[test]
fn fuzz() {
    /// Vault in memory.
    struct State {
        /// Contains `None` for directories. Doesn't contain the root.
        entries: BTreeMap<Vec<String>, Option<Vec<u8>>>,
        /// Path of the file of each writer.
        writers: BTreeMap<u64, Vec<String>>,
        next_writer: u64,
        /// Incremented when the vault is closed.
        generation: u64,
        /// One operation out of this number fails. No failure if 0.
        failure_rate: u64,
        /// Set to `true` when an operation has failed because of `failure_rate`.
        has_failed: bool,
        rng: u64,
    }

    impl State {
        /// Returns whether the entry is a file, or an error if it doesn't exist.
        fn is_file(&self, path: &[String]) -> Result<bool, FailureReason> {
            for len in 1..path.len() {
                match self.entries.get(&path[..len]) {
                    Some(None) => {}
                    Some(Some(_)) => {
                        return Err(FailureReason::NotADirectory(
                            persistent_storage::NotADirectory { tag: () },
                        ));
                    }
                    None => break,
                }
            }
            if path.is_empty() {
                return Ok(false);
            }
            self.entries
                .get(path)
                .map(Option::is_some)
                .ok_or(FailureReason::NotFound(persistent_storage::NotFound {
                    tag: (),
                }))
        }

        /// Returns an error if there can't be anything at the given path.
        fn check_parent(&self, path: &[String]) -> Result<(), FailureReason> {
            if path.is_empty() {
                return Err(FailureReason::InvalidPath(
                    persistent_storage::InvalidPath { tag: () },
                ));
            }
            if self.is_file(&path[..path.len() - 1])? {
                return Err(FailureReason::NotADirectory(
                    persistent_storage::NotADirectory { tag: () },
                ));
            }
            Ok(())
        }

        fn check_no_writer(&self, path: &[String]) -> Result<(), FailureReason> {
            if self.writers.values().any(|file| file.starts_with(path)) {
                return Err(FailureReason::HasWriter(persistent_storage::HasWriter {
                    tag: (),
                }));
            }
            Ok(())
        }

        fn check_empty(&self, path: &[String]) -> Result<(), FailureReason> {
            if self
                .entries
                .keys()
                .any(|entry| entry.len() > path.len() && entry.starts_with(path))
            {
                return Err(FailureReason::DirectoryNotEmpty(
                    persistent_storage::DirectoryNotEmpty { tag: () },
                ));
            }
            Ok(())
        }
    }

    struct TestVault {
        state: Rc<RefCell<State>>,
        generation: u64,
    }

    impl TestVault {
        /// Called at the beginning of every operation.
        fn start(&self) -> Result<core::cell::RefMut<'_, State>, FailureReason> {
            let mut state = self.state.borrow_mut();
            if state.generation != self.generation {
                return Err(FailureReason::VaultNotOpen(
                    persistent_storage::VaultNotOpen { tag: () },
                ));
            }
            // Xorshift.
            state.rng ^= state.rng << 13;
            state.rng ^= state.rng >> 7;
            state.rng ^= state.rng << 17;
            if state.failure_rate != 0 && (state.rng >> 8).is_multiple_of(state.failure_rate) {
                state.has_failed = true;
                return Err(FailureReason::OtherFailure(
                    persistent_storage::OtherFailure { tag: () },
                ));
            }
            Ok(state)
        }
    }

    impl Vault for TestVault {
        fn entry(&mut self, path: &[&str]) -> Result<Option<u64>, FailureReason> {
            let state = self.start()?;
            let path = path.iter().copied().map(String::from).collect::<Vec<_>>();
            state.is_file(&path)?;
            Ok(state
                .entries
                .get(&path)
                .and_then(Option::as_ref)
                .map(|content| u64::try_from(content.len()).unwrap()))
        }

        fn list_directory_unordered(
            &mut self,
            path: &[&str],
        ) -> Result<Vec<(String, Option<u64>)>, FailureReason> {
            let state = self.start()?;
            let path = path.iter().copied().map(String::from).collect::<Vec<_>>();
            if state.is_file(&path)? {
                return Err(FailureReason::NotADirectory(
                    persistent_storage::NotADirectory { tag: () },
                ));
            }
            Ok(state
                .entries
                .iter()
                .rev()
                .filter(|(entry, _)| entry.len() == path.len() + 1 && entry.starts_with(&path))
                .map(|(entry, content)| {
                    (
                        entry[path.len()].clone(),
                        content
                            .as_ref()
                            .map(|content| u64::try_from(content.len()).unwrap()),
                    )
                })
                .collect::<Vec<_>>())
        }

        fn create_directory(&mut self, path: &[&str]) -> Result<(), FailureReason> {
            let mut state = self.start()?;
            let path = path.iter().copied().map(String::from).collect::<Vec<_>>();
            if state.is_file(&path).is_ok() {
                return Err(FailureReason::AlreadyExists(
                    persistent_storage::AlreadyExists { tag: () },
                ));
            }
            state.check_parent(&path)?;
            state.entries.insert(path, None);
            Ok(())
        }

        fn remove(&mut self, path: &[&str]) -> Result<(), FailureReason> {
            let mut state = self.start()?;
            let path = path.iter().copied().map(String::from).collect::<Vec<_>>();
            state.is_file(&path)?;
            state.check_parent(&path)?;
            state.check_empty(&path)?;
            state.check_no_writer(&path)?;
            state.entries.remove(&path);
            Ok(())
        }

        fn rename(&mut self, old_path: &[&str], new_path: &[&str]) -> Result<(), FailureReason> {
            let mut state = self.start()?;
            let old = old_path
                .iter()
                .copied()
                .map(String::from)
                .collect::<Vec<_>>();
            let new = new_path
                .iter()
                .copied()
                .map(String::from)
                .collect::<Vec<_>>();
            assert_ne!(old, new);
            let old_is_file = state.is_file(&old)?;
            if !old_is_file && new.starts_with(&old) {
                return Err(FailureReason::InvalidPath(
                    persistent_storage::InvalidPath { tag: () },
                ));
            }
            state.check_parent(&old)?;
            state.check_parent(&new)?;
            match (old_is_file, state.is_file(&new)) {
                (_, Err(_)) | (true, Ok(true)) => {}
                (true, Ok(false)) => {
                    return Err(FailureReason::NotAFile(persistent_storage::NotAFile {
                        tag: (),
                    }));
                }
                (false, Ok(true)) => {
                    return Err(FailureReason::NotADirectory(
                        persistent_storage::NotADirectory { tag: () },
                    ));
                }
                (false, Ok(false)) => state.check_empty(&new)?,
            }
            state.check_no_writer(&old)?;
            state.check_no_writer(&new)?;
            let moved = state
                .entries
                .extract_if(.., |path, _| path.starts_with(&old))
                .collect::<Vec<_>>();
            for (path, content) in moved {
                state
                    .entries
                    .insert([&new[..], &path[old.len()..]].concat(), content);
            }
            Ok(())
        }

        fn read_file(
            &mut self,
            path: &[&str],
            offset: u64,
            length: u64,
        ) -> Result<Vec<u8>, FailureReason> {
            let state = self.start()?;
            let path = path.iter().copied().map(String::from).collect::<Vec<_>>();
            assert!(state.is_file(&path)?);
            Ok(state.entries[&path]
                .iter()
                .flatten()
                .copied()
                .skip(usize::try_from(offset).unwrap())
                .take(usize::try_from(length).unwrap())
                .collect::<Vec<_>>())
        }

        fn open_writer(&mut self, path: &[&str]) -> Result<Writer, FailureReason> {
            let mut state = self.start()?;
            let path = path.iter().copied().map(String::from).collect::<Vec<_>>();
            match state.is_file(&path) {
                Ok(true) => state.check_no_writer(&path)?,
                Ok(false) => {
                    return Err(FailureReason::NotAFile(persistent_storage::NotAFile {
                        tag: (),
                    }));
                }
                Err(_) => {
                    state.check_parent(&path)?;
                    state.entries.insert(path.clone(), Some(Vec::new()));
                }
            }
            let size = state.entries[&path].as_ref().map_or(0, Vec::len);
            state.next_writer += 1;
            let id = state.next_writer;
            state.writers.insert(id, path);
            Ok(Writer {
                id,
                size: u64::try_from(size).unwrap(),
            })
        }

        fn write(&mut self, writer: u64, offset: u64, data: &[u8]) -> Result<(), FailureReason> {
            let mut state = self.start()?;
            let path = state.writers[&writer].clone();
            let content = state.entries.get_mut(&path).unwrap().as_mut().unwrap();
            let offset = usize::try_from(offset).unwrap();
            content.resize(content.len().max(offset + data.len()), 0);
            content[offset..][..data.len()].copy_from_slice(data);
            Ok(())
        }

        fn resize(&mut self, writer: u64, size: u64) -> Result<(), FailureReason> {
            let mut state = self.start()?;
            let path = state.writers[&writer].clone();
            let content = state.entries.get_mut(&path).unwrap().as_mut().unwrap();
            content.resize(usize::try_from(size).unwrap(), 0);
            Ok(())
        }

        fn close_writer(&mut self, writer: u64) {
            let mut state = self.state.borrow_mut();
            if state.generation == self.generation {
                assert!(state.writers.remove(&writer).is_some());
            }
        }

        fn flush(&mut self) -> Result<(), FailureReason> {
            self.start().map(|_| ())
        }
    }

    /// Content and date of a file, or only date of a directory.
    type Node = Rc<RefCell<(Option<Vec<u8>>, u64)>>;

    /// What the users are expected to see. Contains the root.
    struct Model(BTreeMap<Vec<String>, Node>);

    impl Model {
        fn get(&self, path: &[String]) -> Result<Node, Reason> {
            for len in 0..path.len() {
                match self.0.get(&path[..len]) {
                    Some(node) if node.borrow().0.is_some() => {
                        return Err(Reason::NotADirectory(legacy_files::NotADirectory {
                            tag: (),
                        }));
                    }
                    Some(_) => {}
                    None => break,
                }
            }
            self.0
                .get(path)
                .cloned()
                .ok_or(Reason::NotFound(legacy_files::NotFound { tag: () }))
        }

        /// Adds or removes a node, and updates the date of its parent.
        fn set(&mut self, path: &[String], node: Option<Node>, now: u64) -> Result<(), Reason> {
            let Some((_, parent)) = path.split_last() else {
                return Err(Reason::InvalidPath(legacy_files::InvalidPath { tag: () }));
            };
            let parent = self.get(parent)?;
            if parent.borrow().0.is_some() {
                return Err(Reason::NotADirectory(legacy_files::NotADirectory {
                    tag: (),
                }));
            }
            parent.borrow_mut().1 = now;
            match node {
                Some(node) => self.0.insert(path.to_vec(), node),
                None => self.0.remove(path),
            };
            Ok(())
        }

        /// Checks that what is at the given path, if anything, can be removed or replaced.
        fn check_removable(&self, path: &[String], is_directory: bool) -> Result<(), Reason> {
            let is_file = self.get(path)?.borrow().0.is_some();
            if is_file && is_directory {
                return Err(Reason::NotADirectory(legacy_files::NotADirectory {
                    tag: (),
                }));
            }
            if !is_file && !is_directory {
                return Err(Reason::NotAFile(legacy_files::NotAFile { tag: () }));
            }
            if self
                .0
                .keys()
                .any(|entry| entry.len() > path.len() && entry.starts_with(path))
            {
                return Err(Reason::DirectoryNotEmpty(legacy_files::DirectoryNotEmpty {
                    tag: (),
                }));
            }
            Ok(())
        }
    }

    let mut num_compactions = 0;
    let mut num_successes = BTreeMap::<u64, usize>::new();
    for round in 0..6 {
        let state = Rc::new(RefCell::new(State {
            entries: BTreeMap::new(),
            writers: BTreeMap::new(),
            next_writer: 0,
            generation: 0,
            failure_rate: 0,
            has_failed: false,
            rng: 0x9e37_79b9_7f4a_7c15 + round,
        }));
        let mut rng = 0xd1b5_4a32_d192_ed03 + round;
        let mut random = |max: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            (rng >> 11) % max
        };
        let mut files = Files::load(
            TestVault {
                state: state.clone(),
                generation: 0,
            },
            0,
        )
        .unwrap();
        let mut model = Model(BTreeMap::from([(Vec::new(), Node::default())]));
        let mut open_files = BTreeMap::<([u8; 32], u64), Node>::new();
        // Identifiers must never be reused.
        let mut max_file_id = None;
        let mut now = 1_700_000_000_000_000_000;
        let log_path = vec![String::from(".legacy-files"), String::from("dates")];
        let mut log_len = 0;
        // All the dates that something has ever had.
        let mut known_dates = BTreeSet::from([0]);

        for step in 0..4000 {
            now += random(600_000_000);
            known_dates.insert(now);
            state.borrow_mut().failure_rate = if round % 2 == 0 { 0 } else { 40 };
            state.borrow_mut().has_failed = false;

            let path = |random: &mut dyn FnMut(u64) -> u64| {
                let mut path = (0..[1, 1, 2, 2, 3][usize::try_from(random(5)).unwrap()])
                    .map(|_| String::from(["a", "b", "c"][usize::try_from(random(3)).unwrap()]))
                    .collect::<Vec<_>>();
                match random(60) {
                    0 => path.clear(),
                    1 => path[0] = String::from(".legacy-files"),
                    _ => {}
                }
                path
            };
            let path1 = path(&mut random);
            let path2 = path(&mut random);
            let names1 = path1.iter().map(String::as_str).collect::<Vec<_>>();
            let names2 = path2.iter().map(String::as_str).collect::<Vec<_>>();
            let is_reserved =
                |path: &[String]| path.first().is_some_and(|name| name == ".legacy-files");
            let invalid_path = Reason::InvalidPath(legacy_files::InvalidPath { tag: () });
            let user = [u8::try_from(random(3)).unwrap(); 32];
            // Most of the time, a file that is open.
            let (file_user, file) = open_files
                .keys()
                .nth(usize::try_from(random(u64::try_from(open_files.len()).unwrap() + 1)).unwrap())
                .copied()
                .unwrap_or((user, random(1000)));
            let open_file = open_files
                .get(&(file_user, file))
                .cloned()
                .ok_or(Reason::FileNotOpen(legacy_files::FileNotOpen { tag: () }));

            let operation = random(100);
            // Compares the outcome of an operation with the expected one. The second parameter updates the
            // model, and is only called if no failure has been simulated, as nothing must otherwise have
            // been done.
            macro_rules! check {
                ($actual:expr, $expected:expr $(,)?) => {{
                    let actual: Result<(), Error> = $actual;
                    let other = Reason::OtherFailure(legacy_files::OtherFailure { tag: () });
                    if state.borrow().has_failed && actual == Err(Error::Failure(other)) {
                        true
                    } else {
                        let expected: Result<(), Reason> = ($expected)();
                        assert_eq!(
                            actual,
                            expected.clone().map_err(Error::Failure),
                            "round {round}, step {step}, operation {operation}, {path1:?} {path2:?}"
                        );
                        if expected.is_ok() {
                            *num_successes.entry(operation).or_default() += 1;
                        }
                        false
                    }
                }};
            }

            let has_failed = match operation {
                0..20 => {
                    let existing = [Existing::Keep, Existing::Truncate, Existing::Fail]
                        [usize::try_from(random(3)).unwrap()];
                    let create = random(3) != 0;
                    let outcome = files.open_file(&user, &names1, existing, create, now);
                    let id = outcome.as_ref().ok().copied();
                    check!(outcome.map(|_| ()), || {
                        if is_reserved(&path1) {
                            return Err(invalid_path.clone());
                        }
                        let node = match model.get(&path1) {
                            Ok(_) if existing == Existing::Fail => {
                                return Err(Reason::AlreadyExists(legacy_files::AlreadyExists {
                                    tag: (),
                                }));
                            }
                            Ok(node) if node.borrow().0.is_none() => {
                                return Err(Reason::NotAFile(legacy_files::NotAFile { tag: () }));
                            }
                            Ok(node) => {
                                if existing == Existing::Truncate {
                                    *node.borrow_mut() = (Some(Vec::new()), now);
                                }
                                node
                            }
                            Err(Reason::NotFound(_)) if create => {
                                let node = Rc::new(RefCell::new((Some(Vec::new()), now)));
                                model.set(&path1, Some(node.clone()), now)?;
                                node
                            }
                            Err(err) => return Err(err),
                        };
                        assert!(id > max_file_id);
                        max_file_id = id;
                        open_files.insert((user, id.unwrap()), node);
                        Ok(())
                    })
                }
                20..30 => {
                    files.close_file(&file_user, file);
                    open_files.remove(&(file_user, file));
                    check!(Ok(()), || Ok(()))
                }
                30..32 => {
                    files.user_terminated(&user);
                    open_files.retain(|(u, _), _| *u != user);
                    check!(Ok(()), || Ok(()))
                }
                32..50 => {
                    let offset = (random(3) != 0).then(|| random(300));
                    let data = (0..random(200))
                        .map(|_| u8::try_from(random(256)).unwrap())
                        .collect::<Vec<_>>();
                    let outcome = files.write(&file_user, file, offset, &data, now);
                    let end = outcome.as_ref().ok().copied();
                    check!(outcome.map(|_| ()), || {
                        let node = open_file.clone()?;
                        let (content, date) = &mut *node.borrow_mut();
                        let content = content.as_mut().unwrap();
                        let start =
                            offset.map_or(content.len(), |offset| usize::try_from(offset).unwrap());
                        if !data.is_empty() {
                            content.resize(content.len().max(start + data.len()), 0);
                            content[start..][..data.len()].copy_from_slice(&data);
                            *date = now;
                        }
                        assert_eq!(end, Some(u64::try_from(start + data.len()).unwrap()));
                        Ok(())
                    })
                }
                50..54 => {
                    let size = random(400);
                    let only_grow = random(2) == 0;
                    check!(files.resize(&file_user, file, size, only_grow, now), || {
                        let node = open_file.clone()?;
                        let (content, date) = &mut *node.borrow_mut();
                        let content = content.as_mut().unwrap();
                        let size = usize::try_from(size).unwrap();
                        if !only_grow || size > content.len() {
                            content.resize(size, 0);
                            *date = now;
                        }
                        Ok(())
                    })
                }
                54..60 => {
                    let offset = random(300);
                    let length = random(300);
                    let outcome = files.read(&file_user, file, offset, length);
                    let data = outcome.as_ref().ok().cloned();
                    check!(outcome.map(|_| ()), || {
                        let node = open_file.clone()?;
                        let expected = node
                            .borrow()
                            .0
                            .iter()
                            .flatten()
                            .copied()
                            .skip(usize::try_from(offset).unwrap())
                            .take(usize::try_from(length).unwrap())
                            .collect::<Vec<_>>();
                        assert_eq!(data, Some(expected));
                        Ok(())
                    })
                }
                60..64 => {
                    let date = random(1 << 60);
                    known_dates.insert(date);
                    if random(2) == 0 {
                        check!(files.set_file_date(&file_user, file, date), || {
                            open_file.clone()?.borrow_mut().1 = date;
                            Ok(())
                        })
                    } else {
                        check!(files.set_date(&names1, date), || {
                            if is_reserved(&path1) {
                                return Err(invalid_path.clone());
                            }
                            model.get(&path1)?.borrow_mut().1 = date;
                            Ok(())
                        })
                    }
                }
                64..71 => check!(files.create_directory(&names1, now), || {
                    if is_reserved(&path1) {
                        return Err(invalid_path.clone());
                    }
                    if model.get(&path1).is_ok() {
                        return Err(Reason::AlreadyExists(legacy_files::AlreadyExists {
                            tag: (),
                        }));
                    }
                    model.set(&path1, Some(Rc::new(RefCell::new((None, now)))), now)
                }),
                71..80 => {
                    let is_directory = random(2) == 0;
                    check!(files.remove(&names1, is_directory, now), || {
                        if is_reserved(&path1) {
                            return Err(invalid_path.clone());
                        }
                        if path1.is_empty() && is_directory {
                            return Err(invalid_path.clone());
                        }
                        model.check_removable(&path1, is_directory)?;
                        model.set(&path1, None, now)
                    })
                }
                80..92 => check!(files.rename(&names1, &names2, now), || {
                    if [&path1, &path2]
                        .iter()
                        .any(|path| is_reserved(path) || path.is_empty())
                    {
                        return Err(invalid_path.clone());
                    }
                    let node = model.get(&path1)?;
                    if path1 == path2 {
                        return Ok(());
                    }
                    let is_directory = node.borrow().0.is_none();
                    if is_directory && path2.starts_with(&path1) {
                        return Err(invalid_path.clone());
                    }
                    match model.check_removable(&path2, is_directory) {
                        Ok(()) | Err(Reason::NotFound(_)) => {}
                        Err(err) => return Err(err),
                    }
                    model.set(&path2, Some(node), now)?;
                    model.set(&path1, None, now)?;
                    let moved = model
                        .0
                        .extract_if(.., |path, _| {
                            path.len() > path1.len() && path.starts_with(&path1)
                        })
                        .collect::<Vec<_>>();
                    for (path, node) in moved {
                        model
                            .0
                            .insert([&path2[..], &path[path1.len()..]].concat(), node);
                    }
                    Ok(())
                }),
                92..94 => check!(files.flush(), || Ok(())),
                94..98 => {
                    let outcome = files.list_directory_unordered(&names1);
                    let entries = outcome.as_ref().ok().cloned();
                    check!(outcome.map(|_| ()), || {
                        if is_reserved(&path1) {
                            return Err(invalid_path.clone());
                        }
                        if model.get(&path1)?.borrow().0.is_some() {
                            return Err(Reason::NotADirectory(legacy_files::NotADirectory {
                                tag: (),
                            }));
                        }
                        let mut entries = entries.clone().unwrap();
                        entries.sort_by(|a, b| a.0.cmp(&b.0));
                        let expected = model
                            .0
                            .iter()
                            .filter(|(path, _)| {
                                path.len() == path1.len() + 1 && path.starts_with(&path1)
                            })
                            .map(|(path, node)| {
                                let (content, modified) = &*node.borrow();
                                (
                                    path[path1.len()].clone(),
                                    Metadata {
                                        file_size: content
                                            .as_ref()
                                            .map(|content| u64::try_from(content.len()).unwrap()),
                                        modified: *modified,
                                    },
                                )
                            })
                            .collect::<Vec<_>>();
                        assert_eq!(entries, expected);
                        Ok(())
                    })
                }
                98 => {
                    // A second instance can't use the same vault.
                    let generation = state.borrow().generation;
                    let outcome = Files::load(
                        TestVault {
                            state: state.clone(),
                            generation,
                        },
                        0,
                    );
                    assert!(matches!(
                        outcome,
                        Err(Error::Failure(Reason::OtherFailure(_)))
                    ));
                    continue;
                }
                _ => {
                    // The vault is closed, and everything that isn't stored in it is lost.
                    state.borrow_mut().failure_rate = 0;
                    let is_flushed = random(2) == 0;
                    if is_flushed {
                        files.flush().unwrap();
                    } else {
                        files.store_dates();
                    }
                    let generation = {
                        let mut state = state.borrow_mut();
                        state.generation += 1;
                        state.writers.clear();
                        state.generation
                    };
                    assert_eq!(files.metadata(&[]), Err(Error::VaultNotOpen));
                    assert_eq!(
                        files.create_directory(&["a"], now),
                        Err(Error::VaultNotOpen)
                    );
                    if open_file.is_ok() {
                        assert_eq!(
                            files.write(&file_user, file, None, &[1], now),
                            Err(Error::VaultNotOpen)
                        );
                    }
                    files.store_dates();
                    // Simulate a loss of power while the dates were being written.
                    let is_corrupted = random(3) == 0;
                    if is_corrupted {
                        let mut state = state.borrow_mut();
                        let log = state.entries.get_mut(&log_path).unwrap().as_mut().unwrap();
                        if !log.is_empty() {
                            let position = usize::try_from(random(1 << 32)).unwrap() % log.len();
                            if random(2) == 0 {
                                log.truncate(position);
                            } else {
                                log[position] ^= 0x10;
                            }
                        }
                    }
                    files = Files::load(
                        TestVault {
                            state: state.clone(),
                            generation,
                        },
                        files.next_id(),
                    )
                    .unwrap();
                    for (path, node) in &model.0 {
                        let metadata = files
                            .metadata(&path.iter().map(String::as_str).collect::<Vec<_>>())
                            .unwrap();
                        let is_open = open_files
                            .values()
                            .any(|open_file| Rc::ptr_eq(open_file, node));
                        let date = &mut node.borrow_mut().1;
                        if !is_corrupted {
                            // The date of files that are being written is only stored once per
                            // second.
                            let max_difference = if is_open && !is_flushed {
                                999_999_999
                            } else {
                                0
                            };
                            assert!(date.abs_diff(metadata.modified) <= max_difference);
                        }
                        assert!(known_dates.contains(&metadata.modified));
                        *date = metadata.modified;
                    }
                    open_files.clear();
                    // What had been removed while being open is destroyed.
                    assert_eq!(
                        state
                            .borrow()
                            .entries
                            .keys()
                            .filter(|path| path.len() == 2 && is_reserved(path))
                            .filter(|path| path[1].starts_with("removed-"))
                            .count(),
                        0
                    );
                    continue;
                }
            };

            if has_failed {
                // The date might nonetheless have been updated.
                state.borrow_mut().failure_rate = 0;
                if let Ok(node) = &open_file {
                    node.borrow_mut().1 = files.file_metadata(&file_user, file).unwrap().modified;
                }
                if !is_reserved(&path1)
                    && let Ok(node) = model.get(&path1)
                {
                    node.borrow_mut().1 = files.metadata(&names1).unwrap().modified;
                }
            }
            files.store_dates();
            {
                let state = state.borrow();
                let new_log_len = state.entries[&log_path].as_ref().unwrap().len();
                if new_log_len < log_len {
                    num_compactions += 1;
                }
                log_len = new_log_len;
                assert!(log_len < 200_000);
            }

            // Verify the information about a random path and a random open file.
            state.borrow_mut().failure_rate = 0;
            for (path, names) in [(&path1, &names1), (&path2, &names2)] {
                let expected = if is_reserved(path) {
                    Err(invalid_path.clone())
                } else {
                    model.get(path)
                };
                assert_eq!(
                    files.metadata(names),
                    expected
                        .map(|node| Metadata {
                            file_size: node
                                .borrow()
                                .0
                                .as_ref()
                                .map(|content| u64::try_from(content.len()).unwrap()),
                            modified: node.borrow().1,
                        })
                        .map_err(Error::Failure)
                );
            }
            if let Some(((user, id), node)) = open_files.iter().next_back() {
                let (content, modified) = &*node.borrow();
                let content = content.as_ref().unwrap();
                assert_eq!(
                    files.file_metadata(user, *id),
                    Ok(Metadata {
                        file_size: Some(u64::try_from(content.len()).unwrap()),
                        modified: *modified
                    })
                );
                assert_eq!(files.read(user, *id, 0, 1 << 20).as_ref(), Ok(content));
            }
        }

        // The vault contains what the users see, and nothing else than what is documented.
        for user in 0..3 {
            files.user_terminated(&[user; 32]);
        }
        let entries = state.borrow().entries.clone();
        let (reserved, entries) = entries
            .into_iter()
            .partition::<BTreeMap<_, _>, _>(|(path, _)| path[0] == ".legacy-files");
        let expected = model
            .0
            .iter()
            .filter(|(path, _)| !path.is_empty())
            .map(|(path, node)| (path.clone(), node.borrow().0.clone()))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(entries, expected);
        if round % 2 == 0 {
            assert_eq!(
                reserved
                    .keys()
                    .map(|path| path.join("/"))
                    .collect::<Vec<_>>(),
                [".legacy-files", ".legacy-files/dates", ".legacy-files/lock"]
            );
        }
    }

    // Make sure that the test is meaningful.
    assert!(num_compactions >= 1);
    for operation in [0, 20, 32, 50, 54, 60, 64, 71, 80, 92, 94] {
        assert!(num_successes.get(&operation).is_some_and(|num| *num >= 10));
    }
}
