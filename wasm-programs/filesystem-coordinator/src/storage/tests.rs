// Copyright 2026  Pierre Krieger

#![cfg(test)]

use super::Storage;
use crate::filesystem::{Error, FileMetadata, Filesystem};
use alloc::{
    collections::BTreeMap,
    format,
    rc::Rc,
    string::{String, ToString as _},
    vec,
    vec::Vec,
};
use core::cell::RefCell;

/// Performs random operations on top of a filesystem that randomly fails, is full, or is replaced,
/// and compares the outcome with a simple model.
#[test]
fn fuzz() {
    /// Filesystem in memory.
    struct State {
        /// The keys are the paths joined with `/`. Contains `None` for directories.
        entries: BTreeMap<String, Option<Vec<u8>>>,
        /// Total size of the files that the filesystem can contain, rounded up to 4096 bytes each.
        capacity: usize,
        /// Maximum size that the cache is configured with.
        max_cache_size: usize,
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

        fn fails(&mut self) -> bool {
            self.failure_rate != 0 && self.random().is_multiple_of(self.failure_rate)
        }

        /// Returns the total size of the files whose path starts with `prefix`.
        fn used(&self, prefix: &str) -> usize {
            self.entries
                .iter()
                .filter(|(path, _)| path.starts_with(prefix))
                .filter_map(|(_, content)| content.as_ref())
                .map(|content| content.len().max(1).next_multiple_of(4096))
                .sum::<usize>()
        }
    }

    struct TestFilesystem(Rc<RefCell<State>>);

    impl Filesystem for TestFilesystem {
        fn list_directory_unordered(&mut self, path: &[&str]) -> Result<Vec<String>, Error> {
            let mut state = self.0.borrow_mut();
            if state.fails() {
                return Err(Error::Other);
            }
            let path = path.join("/");
            match state.entries.get(&path) {
                Some(None) => {}
                Some(Some(_)) => return Err(Error::Other),
                None => return Err(Error::NotFound),
            }
            Ok(state
                .entries
                .keys()
                .filter_map(|entry| entry.strip_prefix(&path)?.strip_prefix('/'))
                .filter(|name| !name.contains('/'))
                .map(String::from)
                .collect::<Vec<_>>())
        }

        fn create_directory(&mut self, path: &[&str]) -> Result<(), Error> {
            let mut state = self.0.borrow_mut();
            let fails = state.fails();
            if fails && state.random().is_multiple_of(2) {
                return Err(Error::Other);
            }
            if path.len() > 1
                && !state
                    .entries
                    .contains_key(&path[..path.len() - 1].join("/"))
            {
                return Err(Error::NotFound);
            }
            let path = path.join("/");
            if state.entries.contains_key(&path) {
                return Err(Error::AlreadyExists);
            }
            state.entries.insert(path, None);
            if fails { Err(Error::Other) } else { Ok(()) }
        }

        fn create_file(&mut self, path: &[&str], data: &[u8]) -> Result<(), Error> {
            let mut state = self.0.borrow_mut();
            let fails = state.fails();
            if fails && state.random().is_multiple_of(2) {
                return Err(Error::Other);
            }
            assert_eq!(state.entries[&path[..path.len() - 1].join("/")], None);
            let path = path.join("/");
            assert!(!state.entries.contains_key(&path));
            state.entries.insert(path.clone(), Some(data.to_vec()));
            // The maximum size is never exceeded, even temporarily. All the public keys start with 0.
            assert!(state.used("a/b/cache-0") <= state.max_cache_size);
            if fails || state.used("") > state.capacity {
                // Only a part of the data has been written.
                let len = data.len() / 2;
                state.entries.insert(path, Some(data[..len].to_vec()));
                return Err(if fails {
                    Error::Other
                } else {
                    Error::NoSpaceLeft
                });
            }
            Ok(())
        }

        fn read_file(&mut self, path: &[&str], len: u64) -> Result<Vec<u8>, Error> {
            let mut state = self.0.borrow_mut();
            if state.fails() {
                return Err(Error::Other);
            }
            let Some(Some(content)) = state.entries.get(&path.join("/")) else {
                return Err(Error::NotFound);
            };
            let len = content.len().min(usize::try_from(len).unwrap());
            Ok(content[..len].to_vec())
        }

        fn remove(&mut self, path: &[&str]) -> Result<(), Error> {
            let mut state = self.0.borrow_mut();
            if state.fails() {
                return Err(Error::Other);
            }
            let path = path.join("/");
            let children = format!("{path}/");
            if state
                .entries
                .keys()
                .any(|entry| entry.starts_with(&children))
            {
                return Err(Error::Other);
            }
            state
                .entries
                .remove(&path)
                .map(|_| ())
                .ok_or(Error::NotFound)
        }

        // The operations below aren't used by the cache.
        fn list_files_unordered(
            &mut self,
            _: &[&str],
        ) -> Result<Vec<(String, FileMetadata)>, Error> {
            unreachable!()
        }
        fn file_metadata(&mut self, _: &[&str]) -> Result<FileMetadata, Error> {
            unreachable!()
        }
        fn read_file_part(&mut self, _: &[&str], _: u64, _: u64) -> Result<Vec<u8>, Error> {
            unreachable!()
        }
        fn write_file(&mut self, _: &[&str], _: u64, _: &[u8]) -> Result<(), Error> {
            unreachable!()
        }
        fn resize_file(&mut self, _: &[&str], _: u64) -> Result<(), Error> {
            unreachable!()
        }
        fn flush(&mut self) -> Result<(), Error> {
            unreachable!()
        }
    }

    // Number of times that each interesting situation has happened.
    let mut num_hits = 0u32;
    let mut num_evicted = 0u32;
    let mut num_expired = 0u32;
    let mut num_kept_when_full = 0u32;

    for iteration in 0..300u64 {
        let max_cache_size = 4096 * usize::try_from(1 + iteration * 7 % 100).unwrap();
        let failure_rate = [0, 0, 10, 60][usize::try_from(iteration % 4).unwrap()];
        // The filesystem contains things that don't belong to the cache, and leftovers.
        let foreign = BTreeMap::from([
            (String::from("a"), None),
            (String::from("a/other"), Some(vec![1; 5000])),
            (String::from("a/b"), None),
            (String::from("a/b/cache-notes"), Some(vec![2; 10])),
            (String::from("a/b/photos"), None),
            (String::from("a/b/photos/1"), Some(vec![3; 10])),
        ]);
        let mut entries = foreign.clone();
        for leftover in 0..iteration % 3 {
            let directory = format!("a/b/cache-{leftover:064x}");
            entries.insert(directory.clone(), None);
            entries.insert(format!("{directory}/0"), Some(vec![4; 4096]));
        }
        let is_full = iteration % 5 == 0;
        let state = Rc::new(RefCell::new(State {
            entries,
            // The foreign files use 16384 bytes.
            capacity: if is_full {
                16384 + max_cache_size / 2
            } else {
                usize::MAX
            },
            max_cache_size,
            failure_rate,
            rng: 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(iteration + 1),
        }));

        let mut storage = Storage::new(
            vec![String::from("a"), String::from("b")],
            u64::try_from(max_cache_size).unwrap(),
        );
        let mut available = true;
        storage.set_filesystem(Some(TestFilesystem(state.clone())));
        let mut now = 0u64;
        // For each user, the last value of each entry and the moment when it expires.
        let mut users = BTreeMap::<[u8; 32], BTreeMap<Vec<u8>, (Vec<u8>, Option<u64>)>>::new();

        for step in 0..400u64 {
            let random = state.borrow_mut().random();
            let user = [u8::try_from(random % 4).unwrap(); 32];
            let key = ((random >> 4) % 12).to_string().into_bytes();
            now += (random >> 10) % 10;
            match (random >> 16) % 150 {
                0 => {
                    available = (random >> 24) % 4 != 0;
                    storage.set_filesystem(available.then(|| TestFilesystem(state.clone())));
                    users.values_mut().for_each(BTreeMap::clear);
                }
                1..=3 => {
                    if users.remove(&user).is_some() {
                        storage.user_terminated(&user);
                    }
                }
                _ if !users.contains_key(&user) => {
                    storage.user_connected(user);
                    users.insert(user, BTreeMap::new());
                }
                4..=60 => {
                    let len = match (random >> 24) % 8 {
                        0 => 0,
                        1 => 4096,
                        2 => 40000,
                        _ => usize::try_from((random >> 28) % 9000).unwrap(),
                    };
                    let mut value = vec![0; len];
                    for (byte, source) in value.iter_mut().zip(step.to_le_bytes().iter().cycle()) {
                        *byte = *source;
                    }
                    let expiration = match (random >> 44) % 4 {
                        0 => Some((random >> 48) % 100),
                        1 => Some(u64::MAX),
                        _ => None,
                    };
                    storage.set(&user, &key, &value, expiration, now);
                    let expiration = expiration.and_then(|expiration| now.checked_add(expiration));
                    let fits = len.max(1).next_multiple_of(4096) <= max_cache_size;
                    if available
                        && fits
                        && failure_rate == 0
                        && !is_full
                        && expiration.is_none_or(|expiration| expiration > now)
                    {
                        assert_eq!(storage.get(&user, &key, now).as_ref(), Some(&value));
                    }
                    if let Some(entries) = users.get_mut(&user) {
                        entries.insert(key, (value, expiration));
                    }
                }
                _ => {
                    let value = storage.get(&user, &key, now);
                    let expected = users[&user].get(&key);
                    match (value, expected) {
                        (Some(value), Some((expected, expiration))) => {
                            assert!(value == *expected);
                            assert!(expiration.is_none_or(|expiration| expiration > now));
                            assert!(available);
                            num_hits += 1;
                            num_kept_when_full += u32::from(is_full);
                        }
                        (Some(_), None) => panic!("unknown entry"),
                        (None, Some((_, Some(expiration)))) if *expiration <= now => {
                            num_expired += 1;
                        }
                        (None, Some(_)) => num_evicted += 1,
                        (None, None) => {}
                    }
                }
            }

            let state = state.borrow();
            for (path, content) in &foreign {
                assert_eq!(state.entries.get(path), Some(content));
            }
            if available && failure_rate == 0 {
                // There is exactly one directory per user.
                let directories = state
                    .entries
                    .iter()
                    .filter(|(path, content)| content.is_none() && path.starts_with("a/b/cache-"))
                    .map(|(path, _)| path.clone())
                    .collect::<Vec<_>>();
                let expected = users
                    .keys()
                    .map(|user| format!("a/b/cache-{}", blake3::Hash::from_bytes(*user)))
                    .collect::<Vec<_>>();
                assert_eq!(directories, expected);
            }
        }

        // Once the filesystem works again, nothing remains after all the users have terminated.
        state.borrow_mut().failure_rate = 0;
        storage.set_filesystem(Some(TestFilesystem(state.clone())));
        for user in users.keys() {
            storage.set(user, b"foo", b"bar", None, now);
            storage.user_terminated(user);
        }
        assert_eq!(state.borrow().entries, foreign);
    }

    assert!(num_hits > 5_000);
    assert!(num_evicted > 1_000);
    assert!(num_expired > 1_000);
    assert!(num_kept_when_full > 500);
}

/// Checks that a program that stores a lot of data doesn't make the entries of the other ones
/// disappear, and that the entries that are used are kept for longer.
#[test]
fn eviction_order() {
    struct Memory(BTreeMap<String, Vec<u8>>);

    impl Filesystem for Memory {
        fn list_directory_unordered(&mut self, _: &[&str]) -> Result<Vec<String>, Error> {
            Ok(Vec::new())
        }
        fn create_directory(&mut self, _: &[&str]) -> Result<(), Error> {
            Ok(())
        }
        fn create_file(&mut self, path: &[&str], data: &[u8]) -> Result<(), Error> {
            self.0.insert(path.join("/"), data.to_vec());
            Ok(())
        }
        fn read_file(&mut self, path: &[&str], _: u64) -> Result<Vec<u8>, Error> {
            self.0.get(&path.join("/")).cloned().ok_or(Error::NotFound)
        }
        fn remove(&mut self, path: &[&str]) -> Result<(), Error> {
            self.0
                .remove(&path.join("/"))
                .map(|_| ())
                .ok_or(Error::NotFound)
        }

        // The operations below aren't used by the cache.
        fn list_files_unordered(
            &mut self,
            _: &[&str],
        ) -> Result<Vec<(String, FileMetadata)>, Error> {
            unreachable!()
        }
        fn file_metadata(&mut self, _: &[&str]) -> Result<FileMetadata, Error> {
            unreachable!()
        }
        fn read_file_part(&mut self, _: &[&str], _: u64, _: u64) -> Result<Vec<u8>, Error> {
            unreachable!()
        }
        fn write_file(&mut self, _: &[&str], _: u64, _: &[u8]) -> Result<(), Error> {
            unreachable!()
        }
        fn resize_file(&mut self, _: &[&str], _: u64) -> Result<(), Error> {
            unreachable!()
        }
        fn flush(&mut self) -> Result<(), Error> {
            unreachable!()
        }
    }

    let mut storage = Storage::new(vec![String::from("a")], 4096 * 10);
    storage.set_filesystem(Some(Memory(BTreeMap::new())));
    storage.user_connected([0; 32]);
    storage.user_connected([1; 32]);
    storage.set(&[0; 32], b"small", b"value", None, 0);
    storage.set(&[1; 32], b"used", b"value", None, 0);
    for index in 0..1000u32 {
        storage.set(&[1; 32], &index.to_le_bytes(), b"value", None, 0);
        assert!(storage.get(&[1; 32], b"used", 0).is_some());
    }
    assert!(storage.get(&[0; 32], b"small", 0).is_some());
    for index in 0..1000u32 {
        assert_eq!(
            storage.get(&[1; 32], &index.to_le_bytes(), 0).is_some(),
            index >= 992
        );
    }
}
