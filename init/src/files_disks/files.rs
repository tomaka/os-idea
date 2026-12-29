//! Operations on the files and directories of a filesystem.
//!
//! All the functions take as parameter the root directory of the filesystem, and never access
//! anything outside of it, no matter what the symbolic links that it contains look like.
//!
//! Everything in this module can block until the disk has answered.

use super::bindings::files_disks;
use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use rustix::{
    fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags, inotify},
    io::Errno,
};
use std::{
    fs::File,
    os::fd::{AsRawFd as _, BorrowedFd, OwnedFd},
};

/// Returns the content of a directory, in no particular order.
pub fn list_directory_unordered(
    root: BorrowedFd<'_>,
    path: &[&str],
) -> Result<Vec<(String, files_disks::Metadata)>, files_disks::FailureReason> {
    let directory = open(root, path, OFlags::RDONLY | OFlags::DIRECTORY)?;
    let mut entries = Vec::new();
    for entry in rustix::fs::Dir::read_from(&directory).map_err(to_failure)? {
        let entry = entry.map_err(to_failure)?;
        // The names that aren't UTF-8 can't be represented in the interface.
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if matches!(name, "." | "..") {
            continue;
        }
        let metadata =
            match rustix::fs::statat(&directory, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => to_metadata(&stat),
                Err(Errno::NOENT) => continue,
                // If the filesystem is corrupted, a single entry can be inaccessible. The other ones must
                // remain accessible.
                Err(_) => files_disks::Metadata {
                    tag: (),
                    kind: files_disks::EntryKind::SpecialEntry(files_disks::SpecialEntry {
                        tag: (),
                    }),
                    modified: 0,
                },
            };
        entries.push((String::from(name), metadata));
    }
    Ok(entries)
}

/// Returns information about a file or directory.
pub fn metadata(
    root: BorrowedFd<'_>,
    path: &[&str],
) -> Result<files_disks::Metadata, files_disks::FailureReason> {
    let entry = open(root, path, OFlags::PATH)?;
    Ok(to_metadata(&rustix::fs::fstat(&entry).map_err(to_failure)?))
}

/// Reads a part of a file. The returned data is only shorter than `length` if the end of the file has
/// been reached.
pub fn read(
    root: BorrowedFd<'_>,
    path: &[&str],
    offset: u64,
    length: u64,
) -> Result<Vec<u8>, files_disks::FailureReason> {
    let (file, size) = open_file(root, path, OFlags::RDONLY)?;
    let length = usize::try_from(length.min(size.saturating_sub(offset))).map_err(|_| {
        files_disks::FailureReason::OtherFailure(files_disks::OtherFailure { tag: () })
    })?;
    let mut data = vec![0; length];
    let mut filled = 0;
    while filled < length {
        match rustix::io::pread(
            &file,
            &mut data[filled..],
            offset.saturating_add(u64::try_from(filled).unwrap_or_else(|_| unreachable!())),
        ) {
            Ok(0) => break,
            Ok(len) => filled += len,
            Err(Errno::INTR) => {}
            Err(err) => return Err(to_failure(err)),
        }
    }
    data.truncate(filled);
    Ok(data)
}

/// Writes data to an existing file.
pub fn write(
    root: BorrowedFd<'_>,
    path: &[&str],
    offset: u64,
    mut data: &[u8],
) -> Result<(), files_disks::FailureReason> {
    let (file, _) = open_file(root, path, OFlags::WRONLY)?;
    // The kernel considers offsets as signed.
    if u64::try_from(data.len())
        .ok()
        .and_then(|len| offset.checked_add(len))
        .is_none_or(|end| i64::try_from(end).is_err())
    {
        return Err(files_disks::FailureReason::FileTooLarge(
            files_disks::FileTooLarge { tag: () },
        ));
    }
    let mut offset = offset;
    while !data.is_empty() {
        match rustix::io::pwrite(&file, data, offset) {
            Ok(0) => {
                return Err(files_disks::FailureReason::OtherFailure(
                    files_disks::OtherFailure { tag: () },
                ));
            }
            Ok(len) => {
                data = &data[len..];
                offset += u64::try_from(len).unwrap_or_else(|_| unreachable!());
            }
            Err(Errno::INTR) => {}
            Err(err) => return Err(to_failure(err)),
        }
    }
    Ok(())
}

/// Changes the size of an existing file.
pub fn resize(
    root: BorrowedFd<'_>,
    path: &[&str],
    size: u64,
) -> Result<(), files_disks::FailureReason> {
    let (file, _) = open_file(root, path, OFlags::WRONLY)?;
    // The kernel considers sizes as signed.
    if i64::try_from(size).is_err() {
        return Err(files_disks::FailureReason::FileTooLarge(
            files_disks::FileTooLarge { tag: () },
        ));
    }
    rustix::fs::ftruncate(&file, size).map_err(to_failure)
}

/// Creates an empty file, or an empty directory if `is_directory` is `true`.
pub fn create(
    root: BorrowedFd<'_>,
    path: &[&str],
    is_directory: bool,
) -> Result<(), files_disks::FailureReason> {
    let Some((name, parent)) = path.split_last() else {
        return Err(files_disks::FailureReason::AlreadyExists(
            files_disks::AlreadyExists { tag: () },
        ));
    };
    check_names(&[name])?;
    let parent = open(root, parent, OFlags::PATH | OFlags::DIRECTORY)?;
    if is_directory {
        rustix::fs::mkdirat(&parent, *name, Mode::from_raw_mode(0o755))
    } else {
        rustix::fs::openat(
            &parent,
            *name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )
        .map(|_| ())
    }
    .map_err(|err| match err {
        // Some filesystems don't allow some characters.
        Errno::INVAL => {
            files_disks::FailureReason::InvalidName(files_disks::InvalidName { tag: () })
        }
        err => to_failure(err),
    })
}

/// Removes a file, a symbolic link, or an empty directory.
pub fn remove(root: BorrowedFd<'_>, path: &[&str]) -> Result<(), files_disks::FailureReason> {
    let Some((name, parent)) = path.split_last() else {
        return Err(files_disks::FailureReason::OtherFailure(
            files_disks::OtherFailure { tag: () },
        ));
    };
    check_names(&[name])?;
    let parent = open(root, parent, OFlags::PATH | OFlags::DIRECTORY)?;
    let stat = rustix::fs::statat(&parent, *name, AtFlags::SYMLINK_NOFOLLOW).map_err(to_failure)?;
    let flags = if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
        AtFlags::REMOVEDIR
    } else {
        AtFlags::empty()
    };
    rustix::fs::unlinkat(&parent, *name, flags).map_err(to_failure)
}

/// Moves a file, a symbolic link, or a directory. If `replace` is `false`, fails if there is already
/// something at the new path.
pub fn rename(
    root: BorrowedFd<'_>,
    old_path: &[&str],
    new_path: &[&str],
    replace: bool,
) -> Result<(), files_disks::FailureReason> {
    let (Some((old_name, old_parent)), Some((new_name, new_parent))) =
        (old_path.split_last(), new_path.split_last())
    else {
        return Err(files_disks::FailureReason::OtherFailure(
            files_disks::OtherFailure { tag: () },
        ));
    };
    check_names(&[old_name, new_name])?;
    let old_parent = open(root, old_parent, OFlags::PATH | OFlags::DIRECTORY)?;
    let new_parent = open(root, new_parent, OFlags::PATH | OFlags::DIRECTORY)?;
    let old = rustix::fs::statat(&old_parent, *old_name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(to_failure)?;
    if !replace {
        // The kernel can do this check by itself, but not for all the formats of filesystems. There
        // is no race condition, as nothing else modifies the filesystem at the same time.
        match rustix::fs::statat(&new_parent, *new_name, AtFlags::SYMLINK_NOFOLLOW) {
            // If the filesystem isn't case-sensitive, changing the casing of a name isn't a conflict.
            // A file that has multiple hard links can legitimately be found at both paths.
            Ok(new)
                if new.st_ino == old.st_ino
                    && old_name != new_name
                    && (new.st_nlink == 1
                        || FileType::from_raw_mode(new.st_mode) == FileType::Directory) => {}
            Err(Errno::NOENT) => {}
            Ok(_) => {
                return Err(files_disks::FailureReason::AlreadyExists(
                    files_disks::AlreadyExists { tag: () },
                ));
            }
            Err(err) => return Err(to_failure(err)),
        }
    }
    rustix::fs::renameat(&old_parent, *old_name, &new_parent, *new_name).map_err(|err| match err {
        // Either some characters aren't allowed, or a directory is moved inside of itself.
        Errno::INVAL => {
            files_disks::FailureReason::InvalidName(files_disks::InvalidName { tag: () })
        }
        err => to_failure(err),
    })
}

/// Starts watching the content of a directory. Returns an inotify instance in non-blocking mode.
///
/// Requires `/proc` to be mounted.
pub fn watch(root: BorrowedFd<'_>, path: &[&str]) -> Result<Arc<File>, files_disks::FailureReason> {
    let directory = open(root, path, OFlags::PATH | OFlags::DIRECTORY)?;
    let watch = inotify::init(inotify::CreateFlags::NONBLOCK | inotify::CreateFlags::CLOEXEC)
        .map_err(to_failure)?;
    inotify::add_watch(
        &watch,
        format!("/proc/self/fd/{}", directory.as_raw_fd()),
        inotify::WatchFlags::CREATE
            | inotify::WatchFlags::DELETE
            | inotify::WatchFlags::MODIFY
            | inotify::WatchFlags::MOVED_FROM
            | inotify::WatchFlags::MOVED_TO
            | inotify::WatchFlags::DELETE_SELF
            | inotify::WatchFlags::MOVE_SELF,
    )
    .map_err(to_failure)?;
    Ok(Arc::new(<File as From<OwnedFd>>::from(watch)))
}

/// Opens an existing file, and returns its size. Fails if the path designates something else than a
/// file.
fn open_file(
    root: BorrowedFd<'_>,
    path: &[&str],
    flags: OFlags,
) -> Result<(OwnedFd, u64), files_disks::FailureReason> {
    let not_a_file = files_disks::FailureReason::NotAFile(files_disks::NotAFile { tag: () });
    // `NONBLOCK` has no effect on files, but opening a named pipe would otherwise block forever.
    let file = match open(root, path, flags | OFlags::NONBLOCK) {
        Ok(file) => file,
        Err(err) => {
            // The error when opening devices, named pipes, and sockets depends on many things.
            return Err(
                match open(root, path, OFlags::PATH).map(|entry| rustix::fs::fstat(&entry)) {
                    Ok(Ok(stat))
                        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile =>
                    {
                        not_a_file
                    }
                    _ => err,
                },
            );
        }
    };
    let stat = rustix::fs::fstat(&file).map_err(to_failure)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(not_a_file);
    }
    Ok((file, u64::try_from(stat.st_size).unwrap_or(0)))
}

/// Opens what is found at the given path, after following the symbolic links.
fn open(
    root: BorrowedFd<'_>,
    path: &[&str],
    flags: OFlags,
) -> Result<OwnedFd, files_disks::FailureReason> {
    check_names(path)?;
    let joined = if path.is_empty() {
        String::from(".")
    } else {
        path.join("/")
    };
    loop {
        match rustix::fs::openat2(
            root,
            joined.as_str(),
            flags | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
        ) {
            Ok(fd) => return Ok(fd),
            // `AGAIN` happens if something, anywhere in the system, is renamed while the path
            // contains `..`, which can be the case in symbolic links.
            Err(Errno::INTR | Errno::AGAIN) => {}
            Err(err) => return Err(to_failure(err)),
        }
    }
}

/// Returns an error if one of the names is never allowed, no matter the filesystem.
fn check_names(names: &[&str]) -> Result<(), files_disks::FailureReason> {
    if names
        .iter()
        .any(|name| matches!(*name, "" | "." | "..") || name.contains(['/', '\0']))
    {
        return Err(files_disks::FailureReason::InvalidName(
            files_disks::InvalidName { tag: () },
        ));
    }
    Ok(())
}

/// Converts the information provided by the kernel to the format of the interface.
fn to_metadata(stat: &rustix::fs::Stat) -> files_disks::Metadata {
    files_disks::Metadata {
        tag: (),
        kind: match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => files_disks::EntryKind::File(files_disks::File {
                tag: (),
                size: u64::try_from(stat.st_size).unwrap_or(0),
            }),
            FileType::Directory => {
                files_disks::EntryKind::Directory(files_disks::Directory { tag: () })
            }
            FileType::Symlink => {
                files_disks::EntryKind::SymbolicLink(files_disks::SymbolicLink { tag: () })
            }
            _ => files_disks::EntryKind::SpecialEntry(files_disks::SpecialEntry { tag: () }),
        },
        // The kernel uses UTC, while the interface uses TAI. The offset is the same as the one that
        // is given to the kernel when the system starts.
        // TODO: this is only correct as long as no new leap second is announced
        modified: match u64::try_from(stat.st_mtime) {
            Ok(0) | Err(_) => 0,
            Ok(seconds) => seconds
                .saturating_add(37)
                .saturating_mul(1_000_000_000)
                .saturating_add(stat.st_mtime_nsec),
        },
    }
}

/// Converts an error returned by the kernel to the format of the interface.
pub fn to_failure(err: Errno) -> files_disks::FailureReason {
    match err {
        // `LOOP` means that symbolic links form a loop.
        Errno::NOENT | Errno::LOOP => {
            files_disks::FailureReason::NotFound(files_disks::NotFound { tag: () })
        }
        Errno::EXIST => {
            files_disks::FailureReason::AlreadyExists(files_disks::AlreadyExists { tag: () })
        }
        Errno::ISDIR => files_disks::FailureReason::NotAFile(files_disks::NotAFile { tag: () }),
        Errno::NOTDIR => {
            files_disks::FailureReason::NotADirectory(files_disks::NotADirectory { tag: () })
        }
        Errno::NOTEMPTY => {
            files_disks::FailureReason::DirectoryNotEmpty(files_disks::DirectoryNotEmpty {
                tag: (),
            })
        }
        Errno::NAMETOOLONG | Errno::ILSEQ => {
            files_disks::FailureReason::InvalidName(files_disks::InvalidName { tag: () })
        }
        Errno::ROFS | Errno::ACCESS | Errno::PERM => {
            files_disks::FailureReason::ReadOnly(files_disks::ReadOnly { tag: () })
        }
        Errno::NOSPC | Errno::DQUOT => {
            files_disks::FailureReason::NoSpaceLeft(files_disks::NoSpaceLeft { tag: () })
        }
        Errno::FBIG | Errno::OVERFLOW => {
            files_disks::FailureReason::FileTooLarge(files_disks::FileTooLarge { tag: () })
        }
        // `UCLEAN` and `BADMSG` mean that the filesystem is corrupted.
        Errno::IO
        | Errno::UCLEAN
        | Errno::BADMSG
        | Errno::NODEV
        | Errno::NXIO
        | Errno::NOMEDIUM
        | Errno::NODATA
        | Errno::REMOTEIO => {
            files_disks::FailureReason::DiskError(files_disks::DiskError { tag: () })
        }
        _ => files_disks::FailureReason::OtherFailure(files_disks::OtherFailure { tag: () }),
    }
}

#[cfg(test)]
mod tests {
    use super::super::bindings::files_disks::{self, FailureReason};
    use alloc::{
        collections::BTreeMap,
        format,
        string::{String, ToString as _},
        vec::Vec,
    };
    use std::os::fd::AsFd as _;

    /// Performs random operations on an actual directory, and verifies that the outcomes and the
    /// content of the directory are always the expected ones.
    #[test]
    fn fuzz() {
        /// Failure that is expected when accessing the given path, not including the lack of anything
        /// at this path if its parent exists.
        fn parent_failure(
            model: &BTreeMap<Vec<&'static str>, Option<Vec<u8>>>,
            path: &[&'static str],
        ) -> Option<FailureReason> {
            (0..path.len()).find_map(|len| match model.get(&path[..len]) {
                None => Some(FailureReason::NotFound(files_disks::NotFound { tag: () })),
                Some(Some(_)) => Some(FailureReason::NotADirectory(files_disks::NotADirectory {
                    tag: (),
                })),
                Some(None) => None,
            })
        }

        fn is_invalid(path: &[&str]) -> bool {
            path.iter()
                .any(|name| matches!(*name, ".." | "." | "" | "a/b" | "a\0"))
        }

        fn has_children(
            model: &BTreeMap<Vec<&'static str>, Option<Vec<u8>>>,
            path: &[&'static str],
        ) -> bool {
            model
                .keys()
                .any(|other| other.len() > path.len() && other.starts_with(path))
        }

        let directory =
            std::env::temp_dir().join(format!("redshirt-files-fuzz-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let root_file = std::fs::File::open(&directory).unwrap();
        let root = root_file.as_fd();

        // State of the xorshift random number generator.
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        let mut num_per_outcome = BTreeMap::<String, u32>::new();

        // Expected content. The value is `None` for directories. The root is always present.
        let mut model = BTreeMap::<Vec<&str>, Option<Vec<u8>>>::from([(Vec::new(), None)]);

        for _ in 0..50_000 {
            let mut random_paths = [Vec::new(), Vec::new()];
            for path in &mut random_paths {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let len = [0, 1, 1, 1, 2, 2, 2, 3][usize::try_from(rng % 8).unwrap()];
                for shift in 0..len {
                    // The invalid names are rare.
                    let names = ["a", "b", "é c"];
                    let index = usize::try_from((rng >> (8 + shift * 8)) % 200).unwrap();
                    path.push(match index {
                        0 => "..",
                        1 => ".",
                        2 => "",
                        3 => "a/b",
                        4 => "a\0",
                        _ => names[index % 3],
                    });
                }
            }
            let [path, other_path] = random_paths;
            let random = rng.rotate_left(17);
            let position = (random >> 16) % 64;
            let data = random.to_le_bytes().repeat(3);
            let data = &data[..usize::try_from((random >> 24) % 24).unwrap()];

            let not_found = FailureReason::NotFound(files_disks::NotFound { tag: () });
            let not_a_file = FailureReason::NotAFile(files_disks::NotAFile { tag: () });
            let not_a_directory =
                FailureReason::NotADirectory(files_disks::NotADirectory { tag: () });
            let already_exists =
                FailureReason::AlreadyExists(files_disks::AlreadyExists { tag: () });
            let not_empty =
                FailureReason::DirectoryNotEmpty(files_disks::DirectoryNotEmpty { tag: () });
            let invalid_name = FailureReason::InvalidName(files_disks::InvalidName { tag: () });
            let other_failure = FailureReason::OtherFailure(files_disks::OtherFailure { tag: () });

            // The order in which multiple problems are detected is an implementation detail.
            let operation = random % 9;
            if is_invalid(&path) || (operation == 8 && is_invalid(&other_path)) {
                let outcome = match operation {
                    0 | 1 => super::create(root, &path, operation == 1),
                    2 => super::write(root, &path, position, data),
                    3 => super::resize(root, &path, position),
                    4 => super::read(root, &path, position, 10).map(|_| ()),
                    5 => super::metadata(root, &path).map(|_| ()),
                    6 => super::list_directory_unordered(root, &path).map(|_| ()),
                    7 => super::remove(root, &path),
                    _ => super::rename(root, &path, &other_path, true),
                };
                assert!(outcome.is_err());
                assert!(
                    operation == 8 || outcome == Err(invalid_name),
                    "{path:?} {outcome:?}"
                );
                continue;
            }

            let failure = parent_failure(&model, &path);
            let existing = model.get(&path).cloned();
            let expected_file = match (&failure, &existing) {
                (Some(failure), _) => Err(failure.clone()),
                (None, None) => Err(not_found.clone()),
                (None, Some(None)) => Err(not_a_file.clone()),
                (None, Some(Some(content))) => Ok(content.clone()),
            };

            let outcome = match operation {
                0 | 1 => {
                    let outcome = super::create(root, &path, operation == 1);
                    let expected = match (failure, existing) {
                        (Some(failure), _) => Err(failure),
                        (None, Some(_)) => Err(already_exists),
                        (None, None) => {
                            model.insert(path, (operation == 0).then(Vec::new));
                            Ok(())
                        }
                    };
                    assert_eq!(outcome, expected);
                    outcome
                }
                2 => {
                    let outcome = super::write(root, &path, position, data);
                    assert_eq!(
                        outcome,
                        expected_file.as_ref().map(|_| ()).map_err(Clone::clone)
                    );
                    if let Ok(mut content) = expected_file
                        && !data.is_empty()
                    {
                        let start = usize::try_from(position).unwrap();
                        content.resize(content.len().max(start + data.len()), 0);
                        content[start..][..data.len()].copy_from_slice(data);
                        model.insert(path, Some(content));
                    }
                    outcome
                }
                3 => {
                    let outcome = super::resize(root, &path, position);
                    assert_eq!(
                        outcome,
                        expected_file.as_ref().map(|_| ()).map_err(Clone::clone)
                    );
                    if let Ok(mut content) = expected_file {
                        content.resize(usize::try_from(position).unwrap(), 0);
                        model.insert(path, Some(content));
                    }
                    outcome
                }
                4 => {
                    let outcome = super::read(root, &path, position, 10);
                    let expected = expected_file.map(|content| {
                        content
                            .into_iter()
                            .skip(usize::try_from(position).unwrap())
                            .take(10)
                            .collect::<Vec<_>>()
                    });
                    assert_eq!(outcome, expected);
                    outcome.map(|_| ())
                }
                5 => {
                    let outcome = super::metadata(root, &path).map(|metadata| metadata.kind);
                    let expected = match (failure, existing) {
                        (Some(failure), _) => Err(failure),
                        (None, None) => Err(not_found),
                        (None, Some(None)) => {
                            Ok(files_disks::EntryKind::Directory(files_disks::Directory {
                                tag: (),
                            }))
                        }
                        (None, Some(Some(content))) => {
                            Ok(files_disks::EntryKind::File(files_disks::File {
                                tag: (),
                                size: u64::try_from(content.len()).unwrap(),
                            }))
                        }
                    };
                    assert_eq!(outcome, expected);
                    outcome.map(|_| ())
                }
                6 => {
                    let outcome = super::list_directory_unordered(root, &path).map(|entries| {
                        entries
                            .into_iter()
                            .map(|(name, metadata)| {
                                let files_disks::EntryKind::File(file) = metadata.kind else {
                                    return (name, None);
                                };
                                (name, Some(file.size))
                            })
                            .collect::<BTreeMap<_, _>>()
                    });
                    let expected = match (failure, existing) {
                        (Some(failure), _) => Err(failure),
                        (None, None) => Err(not_found),
                        (None, Some(Some(_))) => Err(not_a_directory),
                        (None, Some(None)) => Ok(model
                            .iter()
                            .filter(|(other, _)| {
                                other.len() == path.len() + 1 && other.starts_with(&path)
                            })
                            .map(|(other, content)| {
                                (
                                    other[path.len()].to_string(),
                                    content.as_ref().map(|c| u64::try_from(c.len()).unwrap()),
                                )
                            })
                            .collect::<BTreeMap<_, _>>()),
                    };
                    assert_eq!(outcome, expected);
                    outcome.map(|_| ())
                }
                7 => {
                    let outcome = super::remove(root, &path);
                    let expected = match (failure, existing) {
                        (Some(failure), _) => Err(failure),
                        (None, None) => Err(not_found),
                        (None, Some(_)) if path.is_empty() => Err(other_failure),
                        (None, Some(None)) if has_children(&model, &path) => Err(not_empty),
                        (None, Some(_)) => {
                            model.remove(&path);
                            Ok(())
                        }
                    };
                    assert_eq!(outcome, expected);
                    outcome
                }
                _ => {
                    let replace = random >> 63 == 0;
                    let outcome = super::rename(root, &path, &other_path, replace);
                    let other = model.get(&other_path).cloned();
                    // Only the fact that it fails is verified, as there can be multiple reasons.
                    let is_allowed = failure.is_none()
                        && parent_failure(&model, &other_path).is_none()
                        && !path.is_empty()
                        && !other_path.is_empty()
                        && existing.is_some()
                        && !(other_path.len() > path.len() && other_path.starts_with(&path))
                        && match (&existing, &other) {
                            (_, None) => true,
                            (_, Some(_)) if !replace => false,
                            (Some(None), Some(None)) => {
                                path == other_path || !has_children(&model, &other_path)
                            }
                            (Some(Some(_)), Some(Some(_))) => true,
                            _ => false,
                        };
                    assert_eq!(
                        outcome.is_ok(),
                        is_allowed,
                        "{path:?} {other_path:?} {outcome:?}"
                    );
                    if is_allowed {
                        let moved = model
                            .extract_if(.., |other, _| other.starts_with(&path))
                            .collect::<Vec<_>>();
                        for (old, content) in moved {
                            let mut new = other_path.clone();
                            new.extend_from_slice(&old[path.len()..]);
                            model.insert(new, content);
                        }
                    }
                    outcome
                }
            };
            *num_per_outcome
                .entry(match outcome {
                    Ok(()) => format!("{operation}"),
                    Err(reason) => format!("{reason:?}"),
                })
                .or_default() += 1;
        }

        std::fs::remove_dir_all(&directory).unwrap();

        // Make sure that the test actually tests something. There are nine operations and six reasons
        // to fail.
        assert!(num_per_outcome.len() >= 9 + 6, "{num_per_outcome:?}");
        assert!(
            num_per_outcome.values().all(|n| *n >= 10),
            "{num_per_outcome:?}"
        );
    }

    /// Verifies that symbolic links can't give access to what is outside of the root, and that
    /// accessing something else than a file neither blocks nor succeeds.
    #[test]
    fn links_and_special_entries() {
        let directory =
            std::env::temp_dir().join(format!("redshirt-files-links-{}", std::process::id()));
        std::fs::create_dir_all(directory.join("root/dir")).unwrap();
        std::fs::write(directory.join("secret"), b"secret").unwrap();
        std::fs::write(directory.join("root/dir/file"), b"hello").unwrap();
        for (target, link) in [
            ("../../../secret", "relative"),
            ("../../../dir/file", "clamped"),
            (directory.join("secret").to_str().unwrap(), "absolute"),
            ("/dir", "to-dir"),
            ("loop", "loop"),
        ] {
            std::os::unix::fs::symlink(target, directory.join("root").join(link)).unwrap();
        }
        rustix::fs::mknodat(
            rustix::fs::CWD,
            directory.join("root/pipe"),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let _socket =
            std::os::unix::net::UnixListener::bind(directory.join("root/socket")).unwrap();

        let root_file = std::fs::File::open(directory.join("root")).unwrap();
        let root = root_file.as_fd();

        let not_found = FailureReason::NotFound(files_disks::NotFound { tag: () });
        let not_a_file = FailureReason::NotAFile(files_disks::NotAFile { tag: () });
        for name in ["relative", "absolute", "loop"] {
            assert_eq!(super::read(root, &[name], 0, 10), Err(not_found.clone()));
            assert_eq!(super::write(root, &[name], 0, b"a"), Err(not_found.clone()));
        }
        assert_eq!(super::read(root, &["clamped"], 0, 10).unwrap(), b"hello");
        assert_eq!(
            super::read(root, &["to-dir", "file"], 1, 3).unwrap(),
            b"ell"
        );
        for name in ["pipe", "socket", "dir", "to-dir"] {
            assert_eq!(super::read(root, &[name], 0, 10), Err(not_a_file.clone()));
            assert_eq!(
                super::write(root, &[name], 0, b"a"),
                Err(not_a_file.clone())
            );
            assert_eq!(super::resize(root, &[name], 0), Err(not_a_file.clone()));
        }
        assert_eq!(
            super::create(root, &["absolute"], false),
            Err(FailureReason::AlreadyExists(files_disks::AlreadyExists {
                tag: ()
            }))
        );
        assert_eq!(
            super::write(root, &["dir", "file"], u64::MAX, b"a"),
            Err(FailureReason::FileTooLarge(files_disks::FileTooLarge {
                tag: ()
            }))
        );

        // It is the link itself that is removed.
        super::remove(root, &["to-dir"]).unwrap();
        super::remove(root, &["absolute"]).unwrap();
        assert!(directory.join("root/dir/file").exists());
        assert_eq!(std::fs::read(directory.join("secret")).unwrap(), b"secret");

        std::fs::remove_dir_all(&directory).unwrap();
    }
}
