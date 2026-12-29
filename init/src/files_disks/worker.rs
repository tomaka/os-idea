//! Thread that performs all the operations that concern a specific disk.
//!
//! Accessing a disk can block for a long time, and there is no alternative as far as the kernel is
//! concerned. Each disk has its own thread, so that a disk that is slow or that doesn't answer has no
//! consequence on the rest of the system.

use super::{
    bindings::files_disks::{self, FailureReason},
    detection, files,
};
use alloc::{
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use rustix::{
    io::Errno,
    mount::{FsMountFlags, FsOpenFlags, FsPickFlags, MountAttrFlags},
};
use std::{
    fs::File,
    os::{
        fd::{AsFd as _, OwnedFd},
        unix::fs::FileExt as _,
    },
    path::Path,
    sync::mpsc,
};

/// Something that a [`Worker`] must do. The commands are processed in order.
pub enum Command {
    /// Examine the content of the disk. The answer is [`Outcome::Examined`].
    Examine,
    /// Process a request of the interface that concerns a filesystem of this disk. The answer is
    /// [`Outcome::Response`] or [`Outcome::Watched`].
    Request {
        /// Opaque value found in the answer.
        id: u64,
        /// The request. Must be one of the requests that contain a filesystem.
        message: Vec<u8>,
    },
}

/// Answer to a [`Command`].
pub enum Outcome {
    /// Content of the disk. `None` if the disk is a drive that is currently empty.
    Examined(Option<Medium>),
    /// Response to a request.
    Response {
        /// Value that was found in [`Command::Request`].
        id: u64,
        /// The response, already encoded.
        message: Vec<u8>,
    },
    /// A `watch-directory-request` has succeeded.
    Watched {
        /// Value that was found in [`Command::Request`].
        id: u64,
        /// Identifier of the filesystem that the directory belongs to.
        filesystem: u64,
        /// The inotify instance. The filesystem remains in use for as long as it is alive.
        watch: Arc<File>,
    },
}

/// Content of a disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Medium {
    /// In bytes.
    pub size: u64,
    /// `true` if nothing can be modified.
    pub is_read_only: bool,
    /// Filesystem that is outside of any partition.
    pub filesystem: Option<Filesystem>,
    /// Ordered by number.
    pub partitions: Vec<Partition>,
}

/// See [`Medium::partitions`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    /// Number within the partition table.
    pub number: u32,
    /// In bytes.
    pub offset: u64,
    /// In bytes.
    pub size: u64,
    /// Name found in the partition table. Can be empty.
    pub name: String,
    /// Content of the partition, if it is recognized.
    pub filesystem: Option<Filesystem>,
}

/// See [`Medium::filesystem`] and [`Partition::filesystem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filesystem {
    /// Never reused.
    pub id: u64,
    /// Information found in the filesystem itself.
    pub info: detection::Filesystem,
    /// `true` if the kernel supports this format.
    pub is_supported: bool,
}

/// State of the thread of a disk.
pub struct Worker {
    /// Identifier of the disk, sent alongside with every [`Outcome`].
    pub disk_id: u64,
    /// Name of the disk in `/sys/class/block`.
    pub disk_name: String,
    /// Where the commands come from. The thread stops when it is disconnected.
    pub commands: mpsc::Receiver<Command>,
    /// Where to send the answers.
    pub outcomes: mpsc::Sender<(u64, Outcome)>,
    /// Must be written after having sent an answer.
    pub wake_up: Arc<File>,
    /// Identifier of the next filesystem. Shared between all the disks.
    pub next_filesystem_id: Arc<AtomicU64>,
}

/// Filesystem found on the disk.
struct KnownFilesystem {
    /// What is reported in [`Outcome::Examined`].
    filesystem: Filesystem,
    /// Path to the block device that contains the filesystem.
    device: String,
    /// Offset and size of the block device within the disk, in bytes.
    location: (u64, u64),
    /// Value that is different for each medium that is inserted in the drive.
    medium_sequence: String,
    /// Root directory, if the filesystem is currently mounted. The filesystem is unmounted when it
    /// is closed.
    root: Option<OwnedFd>,
    /// `true` if it was impossible to mount the filesystem in a way that allows modifying it.
    /// Irrelevant if [`KnownFilesystem::root`] is `None`.
    is_read_only: bool,
    /// `true` if the filesystem is also mounted by `init` itself, which is the case of the boot
    /// partition. Closing [`KnownFilesystem::root`] then doesn't unmount it. Irrelevant if
    /// [`KnownFilesystem::root`] is `None`.
    is_shared: bool,
    /// `true` if the filesystem is temporarily mounted as read-only, as it isn't being modified.
    /// Irrelevant if [`KnownFilesystem::root`] is `None`.
    is_suspended: bool,
    /// `true` if some modifications might not have been written to the disk yet.
    is_dirty: bool,
    /// Watches on the directories of the filesystem. The kernel would destroy them if the filesystem
    /// was unmounted.
    watches: Vec<Weak<File>>,
}

impl Worker {
    /// Processes commands until [`Worker::commands`] is disconnected.
    pub fn run(self) {
        let mut filesystems = Vec::<KnownFilesystem>::new();
        loop {
            // The filesystems are unmounted when they aren't used, as the user can disconnect the
            // disk at any time. The duration is arbitrary.
            let needs_cleanup = filesystems
                .iter()
                .any(|filesystem| filesystem.root.is_some());
            let command = if needs_cleanup {
                self.commands.recv_timeout(Duration::from_secs(2))
            } else {
                self.commands
                    .recv()
                    .map_err(|_| mpsc::RecvTimeoutError::Disconnected)
            };
            let mut outcomes = Vec::with_capacity(2);
            match command {
                Ok(Command::Examine) => {
                    outcomes.push(Outcome::Examined(self.examine(&mut filesystems)));
                }
                Ok(Command::Request { id, message }) => {
                    let outcome = handle_request(&mut filesystems, id, &message);
                    // Some drives don't report that their medium has been removed. Trying to access
                    // it is the only way to know.
                    let has_disk_error = matches!(
                        &outcome,
                        Outcome::Response { message, .. } if matches!(
                            files_disks::Failure::decode(message),
                            Ok(files_disks::Failure {
                                tag: (),
                                reason: FailureReason::DiskError(_),
                            })
                        )
                    );
                    outcomes.push(outcome);
                    if has_disk_error {
                        outcomes.push(Outcome::Examined(self.examine(&mut filesystems)));
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    for filesystem in &mut filesystems {
                        if let Err(err) = filesystem.flush() {
                            println!("Failed to flush {}: {err}", filesystem.device);
                        }
                        filesystem.watches.retain(|watch| watch.strong_count() != 0);
                        if (filesystem.is_shared || !filesystem.watches.is_empty())
                            && !filesystem.is_read_only
                            && !filesystem.is_suspended
                            && filesystem.root.is_some()
                        {
                            // Filesystems contain an indication that they were being modified, which
                            // must be removed in case the user disconnects the disk.
                            match filesystem.reconfigure("ro") {
                                Ok(()) => filesystem.is_suspended = true,
                                Err(err) => {
                                    println!("Failed to suspend {}: {err}", filesystem.device);
                                    // Try again later.
                                    continue;
                                }
                            }
                        }
                        if filesystem.watches.is_empty() {
                            filesystem.root = None;
                        }
                    }
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            for outcome in outcomes {
                // Fails if the system is stopping, in which case nothing matters.
                let _ = self.outcomes.send((self.disk_id, outcome));
            }
            // Can only fail if the counter overflows, in which case the reader is already going to
            // wake up.
            let _ = rustix::io::write(&*self.wake_up, &1u64.to_ne_bytes());
        }
    }

    /// Finds out what the disk contains. The filesystems that are still the same as the ones in
    /// `filesystems` keep their identifier, and the other ones are replaced.
    fn examine(&self, filesystems: &mut Vec<KnownFilesystem>) -> Option<Medium> {
        let sysfs = Path::new("/sys/class/block").join(&self.disk_name);

        let device = device_path(&sysfs)?;
        let mut num_attempts = 0;
        let (disk, size) = loop {
            // Opening the disk makes the kernel detect whether the medium has changed, in which case
            // it updates the list of partitions.
            let disk = File::open(&device)
                .and_then(|disk| {
                    let size = rustix::fs::seek(&disk, rustix::fs::SeekFrom::End(0))?;
                    Ok((disk, size))
                })
                .ok()
                .filter(|(_, size)| *size != 0);
            let Some((disk, size)) = disk else {
                // This is what happens if there is no medium.
                filesystems.clear();
                return None;
            };
            // After a disc has been inserted, the first attempts to read it can fail. The number of
            // attempts is arbitrary.
            num_attempts += 1;
            if num_attempts == 5 || disk.read_exact_at(&mut [0; 512], 0).is_ok() {
                break (disk, size);
            }
            drop(disk);
            std::thread::sleep(Duration::from_millis(500));
        };

        let medium_sequence = read_attribute(&sysfs, "diskseq");
        let sector_size = read_attribute(&sysfs, "queue/logical_block_size")
            .parse::<u64>()
            .unwrap_or(512);
        let supported = std::fs::read_to_string("/proc/filesystems").unwrap_or_default();
        let mut previous = core::mem::take(filesystems);

        // Contains the number, the path in `sysfs`, the offset, the size, and the name.
        let mut partitions = std::fs::read_dir(&sysfs)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let path = entry.path();
                let number = read_attribute(&path, "partition").parse::<u32>().ok()?;
                // Always in units of 512 bytes.
                let [offset, size] = ["start", "size"].map(|name| {
                    let sectors = read_attribute(&path, name).parse::<u64>().ok()?;
                    sectors.checked_mul(512)
                });
                let name = detection::gpt_partition_name(number, sector_size, |offset, buffer| {
                    disk.read_exact_at(buffer, offset).is_ok()
                });
                Some((number, path, offset?, size?, name))
            })
            .collect::<Vec<_>>();
        partitions.sort_by_key(|(number, ..)| *number);

        // The disk itself, followed with each partition. `None` for the ones that can't be opened.
        let mut devices = Vec::with_capacity(partitions.len() + 1);
        devices.push(Some((device, disk, (0, size))));
        devices.extend(partitions.iter().map(|(_, path, offset, size, _)| {
            let device = device_path(path)?;
            let file = File::open(&device).ok()?;
            Some((device, file, (*offset, *size)))
        }));

        // Filesystem of each element of `devices`.
        let mut found = Vec::with_capacity(devices.len());
        for (index, device) in devices.into_iter().enumerate() {
            let Some((device, file, location)) = device else {
                found.push(None);
                continue;
            };
            let mut candidates = detection::detect_by_preference(|offset, buffer| {
                file.read_exact_at(buffer, offset).is_ok()
            });
            // Creating partitions on a disk doesn't necessarily erase the filesystem that was
            // previously covering the entire disk. Optical discs are the only situation where both
            // can legitimately exist.
            if index == 0 && !partitions.is_empty() {
                candidates.retain(|info| matches!(info.format, "iso9660" | "udf"));
            }
            // `/proc/filesystems` contains one format per line, preceded with a tabulation.
            let position = candidates.iter().position(|info| {
                supported
                    .lines()
                    .any(|line| line.trim_start() == info.linux_name)
            });
            let is_supported = position.is_some();
            if candidates.is_empty() {
                found.push(None);
                continue;
            }
            let info = candidates.swap_remove(position.unwrap_or(0));

            let known = previous.iter().position(|known| {
                known.device == device
                    && known.location == location
                    && known.medium_sequence == medium_sequence
                    && known.filesystem.info == info
            });
            let known = match known {
                Some(known) => previous.swap_remove(known),
                None => KnownFilesystem {
                    filesystem: Filesystem {
                        id: self.next_filesystem_id.fetch_add(1, Ordering::Relaxed),
                        info,
                        is_supported,
                    },
                    device,
                    location,
                    medium_sequence: medium_sequence.clone(),
                    root: None,
                    is_read_only: false,
                    is_shared: false,
                    is_suspended: false,
                    is_dirty: false,
                    watches: Vec::new(),
                },
            };
            found.push(Some(known.filesystem.clone()));
            filesystems.push(known);
        }

        let mut found = found.into_iter();
        Some(Medium {
            size,
            is_read_only: read_attribute(&sysfs, "ro") == "1",
            filesystem: found.next().flatten(),
            partitions: partitions
                .into_iter()
                .map(|(number, _, offset, size, name)| Partition {
                    number,
                    offset,
                    size,
                    name,
                    filesystem: found.next().flatten(),
                })
                .collect::<Vec<_>>(),
        })
    }
}

impl KnownFilesystem {
    /// Mounts the filesystem if it isn't mounted yet, and returns its root directory.
    fn root(&mut self) -> Result<&OwnedFd, FailureReason> {
        if !self.filesystem.is_supported {
            return Err(FailureReason::FilesystemNotSupported(
                files_disks::FilesystemNotSupported { tag: () },
            ));
        }
        if self.root.is_none() {
            self.is_shared = false;
            self.is_suspended = false;
            let root = match self.mount(false) {
                // The disk is read-only.
                Err(Errno::ROFS | Errno::ACCESS) => {
                    self.is_read_only = true;
                    self.mount(true)
                }
                // The filesystem is already mounted as read-only, which is the case of the boot
                // partition. This is the same situation as if it was suspended. The mount point of
                // `init` itself always remains read-only.
                Err(Errno::BUSY) => {
                    self.is_read_only = false;
                    self.is_shared = true;
                    self.is_suspended = true;
                    self.mount(true)
                }
                // The kernel refuses to modify an NTFS filesystem that wasn't properly unmounted, or
                // that belongs to a hibernated Windows, but is able to read it.
                Err(Errno::INVAL) if self.filesystem.info.format == "ntfs" => {
                    self.is_read_only = true;
                    self.mount(true)
                }
                outcome => {
                    self.is_read_only = false;
                    outcome
                }
            };
            self.root = Some(root.map_err(|err| {
                println!("Failed to mount {}: {err}", self.device);
                match err {
                    // This is how most filesystems indicate that they are corrupted.
                    Errno::INVAL => FailureReason::DiskError(files_disks::DiskError { tag: () }),
                    err => files::to_failure(err),
                }
            })?);
        }
        Ok(self.root.as_ref().unwrap_or_else(|| unreachable!()))
    }

    /// Mounts the filesystem, and returns its root directory.
    ///
    /// The filesystem isn't attached to the file hierarchy of the system. Closing the root directory
    /// unmounts it.
    fn mount(&self, read_only: bool) -> Result<OwnedFd, Errno> {
        let context =
            rustix::mount::fsopen(self.filesystem.info.linux_name, FsOpenFlags::FSOPEN_CLOEXEC)?;
        rustix::mount::fsconfig_set_string(&context, "source", self.device.as_str())?;
        self.set_options(&context)?;
        if read_only {
            rustix::mount::fsconfig_set_flag(&context, "ro")?;
        }
        rustix::mount::fsconfig_create(&context)?;
        // The filesystem isn't trusted, and for example must not be able to give access to devices.
        let mut attributes = MountAttrFlags::MOUNT_ATTR_NODEV
            | MountAttrFlags::MOUNT_ATTR_NOSUID
            | MountAttrFlags::MOUNT_ATTR_NOEXEC
            | MountAttrFlags::MOUNT_ATTR_NOATIME;
        // If the filesystem is suspended, it becomes writable later.
        if read_only && !self.is_suspended {
            attributes |= MountAttrFlags::MOUNT_ATTR_RDONLY;
        }
        rustix::mount::fsmount(&context, FsMountFlags::FSMOUNT_CLOEXEC, attributes)
    }

    /// Sets the options of the filesystem that are specific to its format.
    fn set_options(&self, context: &OwnedFd) -> Result<(), Errno> {
        match self.filesystem.info.format {
            "fat" | "iso9660" => rustix::mount::fsconfig_set_flag(context, "utf8"),
            "ntfs" => {
                rustix::mount::fsconfig_set_string(context, "iocharset", "utf8")?;
                // Otherwise, it would be possible to create files that Windows can't open.
                rustix::mount::fsconfig_set_flag(context, "windows_names")
            }
            // By default, it is the filesystem itself that indicates what to do if it is corrupted,
            // and this can be to stop the entire system.
            "ext" => rustix::mount::fsconfig_set_string(context, "errors", "remount-ro"),
            _ => Ok(()),
        }
    }

    /// Changes an option of the filesystem, which must be mounted.
    fn reconfigure(&self, option: &str) -> Result<(), Errno> {
        let Some(root) = &self.root else {
            unreachable!()
        };
        let context = rustix::mount::fspick(
            root,
            "",
            FsPickFlags::FSPICK_EMPTY_PATH | FsPickFlags::FSPICK_CLOEXEC,
        )?;
        // Some formats reset the options that aren't provided again.
        self.set_options(&context)?;
        rustix::mount::fsconfig_set_flag(&context, option)?;
        rustix::mount::fsconfig_reconfigure(&context)
    }

    /// Writes to the disk everything that hasn't been written yet.
    fn flush(&mut self) -> Result<(), Errno> {
        let Some(root) = self.root.as_ref().filter(|_| self.is_dirty) else {
            return Ok(());
        };
        // The root is only a path, and must be opened for real.
        rustix::fs::syncfs(rustix::fs::openat(
            root,
            ".",
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?)?;
        // Some filesystems, such as FAT, don't flush the cache that is inside of the disk.
        rustix::fs::fsync(rustix::fs::open(
            self.device.as_str(),
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?)?;
        self.is_dirty = false;
        Ok(())
    }
}

/// Processes a request of the interface. See [`Command::Request`].
fn handle_request(filesystems: &mut [KnownFilesystem], id: u64, message: &[u8]) -> Outcome {
    let mut response = Vec::new();

    if let Ok(request) = files_disks::GetFilesystemUsageRequest::decode(message) {
        let outcome = find(filesystems, request.filesystem).and_then(|filesystem| {
            let usage = rustix::fs::fstatvfs(filesystem.root()?).map_err(files::to_failure)?;
            // The kernel can also decide to make the filesystem read-only after an error.
            let is_read_only = filesystem.is_read_only
                || (!filesystem.is_suspended
                    && usage.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY));
            Ok((usage, is_read_only))
        });
        match outcome {
            Ok((usage, is_read_only)) => files_disks::GetFilesystemUsageResponse::FilesystemUsage(
                files_disks::FilesystemUsage {
                    tag: (),
                    total_size: usage.f_blocks.saturating_mul(usage.f_frsize),
                    available_size: usage.f_bavail.saturating_mul(usage.f_frsize),
                    is_read_only,
                },
            ),
            Err(reason) => files_disks::GetFilesystemUsageResponse::Failure(files_disks::Failure {
                tag: (),
                reason,
            }),
        }
        .encode_into(|bytes| response.extend_from_slice(bytes));
    } else if let Ok(request) = files_disks::ListDirectoryRequest::decode(message) {
        let outcome = find(filesystems, request.filesystem).and_then(|filesystem| {
            files::list_directory_unordered(filesystem.root()?.as_fd(), &request.path.0)
        });
        match &outcome {
            Ok(entries) => files_disks::ListDirectoryResponse::DirectoryContent(
                files_disks::DirectoryContent {
                    tag: (),
                    entries: entries
                        .iter()
                        .map(|(name, metadata)| files_disks::DirectoryEntry {
                            name,
                            metadata: metadata.clone(),
                        })
                        .collect::<Vec<_>>(),
                },
            ),
            Err(reason) => files_disks::ListDirectoryResponse::Failure(files_disks::Failure {
                tag: (),
                reason: reason.clone(),
            }),
        }
        .encode_into(|bytes| response.extend_from_slice(bytes));
    } else if let Ok(request) = files_disks::GetMetadataRequest::decode(message) {
        let outcome = find(filesystems, request.filesystem)
            .and_then(|filesystem| files::metadata(filesystem.root()?.as_fd(), &request.path.0));
        match outcome {
            Ok(metadata) => files_disks::GetMetadataResponse::Metadata(metadata),
            Err(reason) => {
                files_disks::GetMetadataResponse::Failure(files_disks::Failure { tag: (), reason })
            }
        }
        .encode_into(|bytes| response.extend_from_slice(bytes));
    } else if let Ok(request) = files_disks::ReadFileRequest::decode(message) {
        let outcome = find(filesystems, request.filesystem).and_then(|filesystem| {
            files::read(
                filesystem.root()?.as_fd(),
                &request.path.0,
                request.offset,
                request.length,
            )
        });
        match &outcome {
            Ok(data) => files_disks::ReadFileResponse::FileContent(files_disks::FileContent {
                tag: (),
                data,
            }),
            Err(reason) => files_disks::ReadFileResponse::Failure(files_disks::Failure {
                tag: (),
                reason: reason.clone(),
            }),
        }
        .encode_into(|bytes| response.extend_from_slice(bytes));
    } else if let Ok(request) = files_disks::WatchDirectoryRequest::decode(message) {
        let outcome = find(filesystems, request.filesystem).and_then(|filesystem| {
            let watch = files::watch(filesystem.root()?.as_fd(), &request.path.0)?;
            filesystem.watches.push(Arc::downgrade(&watch));
            Ok(watch)
        });
        match outcome {
            Ok(watch) => {
                return Outcome::Watched {
                    id,
                    filesystem: request.filesystem,
                    watch,
                };
            }
            Err(reason) => files_disks::WatchDirectoryResponse::Failure(files_disks::Failure {
                tag: (),
                reason,
            }),
        }
        .encode_into(|bytes| response.extend_from_slice(bytes));
    } else {
        // All the other requests have the same responses.
        let outcome = if let Ok(request) = files_disks::FlushRequest::decode(message) {
            find(filesystems, request.filesystem).and_then(|filesystem| {
                // If it isn't mounted, everything has already been written.
                if !filesystem.filesystem.is_supported {
                    filesystem.root()?;
                }
                filesystem.flush().map_err(files::to_failure)
            })
        } else if let Ok(request) = files_disks::WriteFileRequest::decode(message) {
            modify(filesystems, request.filesystem, |root| {
                files::write(root, &request.path.0, request.offset, request.data)
            })
        } else if let Ok(request) = files_disks::ResizeFileRequest::decode(message) {
            modify(filesystems, request.filesystem, |root| {
                files::resize(root, &request.path.0, request.size)
            })
        } else if let Ok(request) = files_disks::CreateFileRequest::decode(message) {
            modify(filesystems, request.filesystem, |root| {
                files::create(root, &request.path.0, false)
            })
        } else if let Ok(request) = files_disks::CreateDirectoryRequest::decode(message) {
            modify(filesystems, request.filesystem, |root| {
                files::create(root, &request.path.0, true)
            })
        } else if let Ok(request) = files_disks::RemoveRequest::decode(message) {
            modify(filesystems, request.filesystem, |root| {
                files::remove(root, &request.path.0)
            })
        } else if let Ok(request) = files_disks::RenameRequest::decode(message) {
            modify(filesystems, request.filesystem, |root| {
                files::rename(
                    root,
                    &request.old_path.0,
                    &request.new_path.0,
                    request.replace,
                )
            })
        } else {
            // The message has already been validated.
            unreachable!()
        };
        match outcome {
            Ok(()) => files_disks::Success { tag: () }
                .encode_into(|bytes| response.extend_from_slice(bytes)),
            Err(reason) => files_disks::Failure { tag: (), reason }
                .encode_into(|bytes| response.extend_from_slice(bytes)),
        }
    }

    Outcome::Response {
        id,
        message: response,
    }
}

/// Finds the filesystem with the given identifier.
fn find(
    filesystems: &mut [KnownFilesystem],
    id: u64,
) -> Result<&mut KnownFilesystem, FailureReason> {
    filesystems
        .iter_mut()
        .find(|filesystem| filesystem.filesystem.id == id)
        .ok_or(FailureReason::FilesystemNotFound(
            files_disks::FilesystemNotFound { tag: () },
        ))
}

/// Performs an operation that modifies the filesystem with the given identifier. `operation` is
/// passed the root directory.
fn modify(
    filesystems: &mut [KnownFilesystem],
    id: u64,
    operation: impl FnOnce(std::os::fd::BorrowedFd<'_>) -> Result<(), FailureReason>,
) -> Result<(), FailureReason> {
    let filesystem = find(filesystems, id)?;
    filesystem.root()?;
    if filesystem.is_suspended {
        filesystem.reconfigure("rw").map_err(|err| {
            // The boot partition can be on a read-only disk.
            if let Errno::ROFS | Errno::ACCESS = err {
                filesystem.is_read_only = true;
                filesystem.is_suspended = false;
            }
            files::to_failure(err)
        })?;
        filesystem.is_suspended = false;
    }
    filesystem.is_dirty = !filesystem.is_read_only;
    operation(filesystem.root()?.as_fd())
}

/// Returns the path in `/dev` of the disk or partition that corresponds to a directory of `sysfs`.
fn device_path(sysfs: &Path) -> Option<String> {
    std::fs::read_to_string(sysfs.join("uevent"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("DEVNAME="))
        .map(|name| format!("/dev/{name}"))
}

/// Reads a file of `sysfs`. Returns an empty string if it doesn't exist.
pub fn read_attribute(directory: &Path, name: &str) -> String {
    std::fs::read_to_string(directory.join(name))
        .map_or(String::new(), |content| String::from(content.trim()))
}
