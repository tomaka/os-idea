//! Native implementation of the `files-disks` interface.
//!
//! Each disk has its own thread, which performs all the operations that can block. See the [`worker`]
//! module. The [`FilesDisks`] struct keeps track of the disks that are connected, and dispatches the
//! requests between the threads.
//!
//! The [`FilesDisks`] struct doesn't interact with the executor. The user is expected to pass to it
//! the events of the `files-disks` interface, to watch the file descriptors, and to send the
//! responses that are returned.
// TODO: limit the resources that each program can use, such as the number of watches and requests

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::{String, ToString as _},
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::AtomicU64;
use std::{
    fs::File,
    os::fd::{AsRawFd as _, OwnedFd},
    path::Path,
    sync::mpsc,
};

mod detection;
mod files;
mod worker;

pub mod bindings {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/files-disks.cddl");
}

use bindings::files_disks;

/// State of the native implementation of the `files-disks` interface.
pub struct FilesDisks {
    /// Disks that are currently connected. The key is the identifier of the disk. As identifiers are
    /// never reused, the disks are ordered by the moment when they have been connected.
    disks: BTreeMap<u64, Disk>,
    /// Key in [`FilesDisks::disks`] of the next disk.
    next_disk_id: u64,
    /// Incremented every time that the response to `list-disks-request` changes.
    version: u64,
    /// See [`worker::Worker::boot_device`].
    boot_device: Arc<str>,
    /// See [`worker::Worker::next_filesystem_id`].
    next_filesystem_id: Arc<AtomicU64>,

    /// Requests that have been sent to the threads and that haven't been answered yet. The key is
    /// the identifier passed to the thread.
    pending_requests: hashbrown::HashMap<u64, PendingRequest, fnv::FnvBuildHasher>,
    /// Key in [`FilesDisks::pending_requests`] of the next request.
    next_request_id: u64,
    /// `list-disks-request`s that wait for the list to change, from the oldest to the newest. Contains
    /// the sender and the identifier of the request.
    pending_lists: Vec<([u8; 32], u32)>,

    /// Directories that are being watched. The key is the identifier of the watch.
    watches: BTreeMap<u64, Watch>,
    /// Key in [`FilesDisks::watches`] of the next watch.
    next_watch_id: u64,

    /// Socket on which the kernel sends a message when a disk is connected or disconnected. `None` if
    /// it couldn't be created.
    device_events: Option<OwnedFd>,
    /// Answers of the threads.
    outcomes: mpsc::Receiver<(u64, worker::Outcome)>,
    /// Given to each thread.
    outcomes_sender: mpsc::Sender<(u64, worker::Outcome)>,
    /// `eventfd` that is readable when there might be something in [`FilesDisks::outcomes`].
    wake_up: Arc<File>,
}

/// See [`FilesDisks::disks`].
struct Disk {
    /// Name of the disk in `/sys/class/block`. Can be reused after the disk is disconnected.
    name: String,
    /// Kind of disk.
    kind: files_disks::DiskKind,
    /// Name of the disk that can be shown to the user.
    display_name: String,
    /// Content of the disk. `None` as long as it hasn't been examined.
    medium: Option<Option<worker::Medium>>,
    /// Commands sent to the thread of the disk. The thread stops when this is destroyed.
    commands: mpsc::Sender<worker::Command>,
}

/// See [`FilesDisks::pending_requests`].
struct PendingRequest {
    /// Program that has sent the request.
    requester: [u8; 32],
    /// Identifier of the request, chosen by the program.
    id: u32,
    /// Disk that the request is about.
    disk_id: u64,
}

/// See [`FilesDisks::watches`].
struct Watch {
    /// Program that has created the watch.
    owner: [u8; 32],
    /// Disk that the directory belongs to.
    disk_id: u64,
    /// Filesystem that the directory belongs to.
    filesystem: u64,
    /// The inotify instance. As the kernel already stores the events, they are only read once the
    /// program asks for them.
    inotify: Arc<File>,
    /// Identifiers of the requests that wait for an event, from the oldest to the newest.
    pending_requests: VecDeque<u32>,
}

/// Response to send to a user of the interface, as returned by the functions of [`FilesDisks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Public key of the user that has sent the request.
    pub requester: [u8; 32],
    /// Identifier of the request.
    pub id: u32,
    /// The response, already encoded.
    pub message: Vec<u8>,
}

/// Error returned when a message sent on the `files-disks` interface is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidMessage;

/// What a file descriptor returned by [`FilesDisks::fds_to_poll_unordered`] corresponds to.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum FdSource {
    /// Disks have been connected or disconnected.
    DeviceEvents,
    /// The thread of a disk has finished something.
    Outcomes,
    /// Something has happened in the directory of the watch with this identifier.
    Watch(u64),
}

impl FilesDisks {
    /// Starts looking for disks.
    ///
    /// `boot_device` is the path to the block device of the partition that the system has started from,
    /// in the form `/dev/name`. It is part of the list of disks, but users can't access its content.
    ///
    /// Requires `/sys`, `/proc`, and `/dev` to be mounted.
    ///
    /// # Panic
    ///
    /// Panics if the kernel refuses to create an `eventfd`, which only happens if there isn't enough
    /// memory.
    pub fn new(boot_device: &str) -> Self {
        for (path, value) in [
            // Interval in milliseconds at which to check whether a disc or memory card has been
            // inserted. By default, the kernel doesn't check.
            ("/sys/module/block/parameters/events_dfl_poll_msecs", "2000"),
            // By default, accessing an optical drive closes its tray. As the system tries to read the
            // disc after each change, the user would otherwise be unable to open the tray.
            ("/proc/sys/dev/cdrom/autoclose", "0"),
            // Similarly, don't prevent the user from ejecting a disc that is being used.
            ("/proc/sys/dev/cdrom/lock", "0"),
            // Each watch uses one instance. The default value is 128.
            ("/proc/sys/fs/inotify/max_user_instances", "65536"),
        ] {
            // Some files don't exist if there is no optical drive.
            if let Err(err) = std::fs::write(path, value)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                println!("Failed to write {path}: {err}");
            }
        }

        let device_events = rustix::net::socket_with(
            rustix::net::AddressFamily::NETLINK,
            rustix::net::SocketType::DGRAM,
            rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
            Some(rustix::net::netlink::KOBJECT_UEVENT),
        )
        .and_then(|socket| {
            // The first group contains the messages sent by the kernel itself.
            rustix::net::bind(&socket, &rustix::net::netlink::SocketAddrNetlink::new(0, 1))?;
            Ok(socket)
        })
        .inspect_err(|err| println!("Failed to watch the disks: {err}"))
        .ok();
        let wake_up = rustix::event::eventfd(
            0,
            rustix::event::EventfdFlags::CLOEXEC | rustix::event::EventfdFlags::NONBLOCK,
        )
        .unwrap_or_else(|err| panic!("eventfd failed: {err}"));
        let (outcomes_sender, outcomes) = mpsc::channel();

        let mut files_disks = FilesDisks {
            disks: BTreeMap::new(),
            next_disk_id: 0,
            version: 0,
            boot_device: Arc::from(boot_device),
            next_filesystem_id: Arc::new(AtomicU64::new(0)),
            pending_requests: hashbrown::HashMap::default(),
            next_request_id: 0,
            pending_lists: Vec::new(),
            watches: BTreeMap::new(),
            next_watch_id: 0,
            device_events,
            outcomes,
            outcomes_sender,
            wake_up: Arc::new(<File as From<OwnedFd>>::from(wake_up)),
        };
        files_disks.add_new_disks();
        files_disks
    }

    /// Returns the file descriptors to watch for reading, in no particular order, alongside with the
    /// value to pass to [`FilesDisks::on_ready`] when they are ready.
    pub fn fds_to_poll_unordered(&self) -> impl Iterator<Item = (FdSource, i32)> {
        self.device_events
            .iter()
            .map(|socket| (FdSource::DeviceEvents, socket.as_raw_fd()))
            .chain([(FdSource::Outcomes, self.wake_up.as_raw_fd())])
            .chain(
                self.watches
                    .iter()
                    .filter(|(_, watch)| !watch.pending_requests.is_empty())
                    .map(|(id, watch)| (FdSource::Watch(*id), watch.inotify.as_raw_fd())),
            )
    }

    /// Must be called when a file descriptor returned by [`FilesDisks::fds_to_poll_unordered`] is
    /// ready. Never blocks.
    ///
    /// Returns the responses to send.
    pub fn on_ready(&mut self, source: FdSource) -> Vec<Response> {
        match source {
            FdSource::DeviceEvents => self.on_device_events(),
            FdSource::Outcomes => {
                // Must be done before reading the outcomes, in order to not miss any.
                let _ = rustix::io::read(&*self.wake_up, &mut [0u8; 8]);
                let mut responses = Vec::new();
                while let Ok((disk_id, outcome)) = self.outcomes.try_recv() {
                    responses.extend(self.on_outcome(disk_id, outcome));
                }
                responses
            }
            FdSource::Watch(id) => self.read_watch(id),
        }
    }

    /// Must be called when a user of the interface is destroyed. Forgets about its requests and
    /// watches.
    pub fn user_terminated(&mut self, user: &[u8; 32]) {
        self.pending_requests
            .retain(|_, request| request.requester != *user);
        self.pending_lists
            .retain(|(requester, _)| requester != user);
        self.watches.retain(|_, watch| watch.owner != *user);
    }

    /// Must be called when a user sends a request on the interface.
    ///
    /// Returns the responses to send. If they don't include the response to this request, it will
    /// later be returned by one of the other functions.
    pub fn request(
        &mut self,
        machine_public_key: Option<&[u8; 32]>,
        sender: [u8; 32],
        id: u32,
        message: Vec<u8>,
    ) -> Result<Vec<Response>, InvalidMessage> {
        if let Ok(files_disks::ListDisksRequest {
            tag: (),
            machine_public_key: requested_machine,
            known_version,
        }) = files_disks::ListDisksRequest::decode(&message)
        {
            if machine_public_key != Some(&requested_machine) {
                let mut response = Vec::new();
                files_disks::UnknownMachine { tag: () }
                    .encode_into(|bytes| response.extend_from_slice(bytes));
                return Ok(Vec::from([Response {
                    requester: sender,
                    id,
                    message: response,
                }]));
            }
            if let Some(known_version) = known_version
                && known_version == self.version
            {
                self.pending_lists.push((sender, id));
                return Ok(Vec::new());
            }
            return Ok(Vec::from([Response {
                requester: sender,
                id,
                message: self.encode_list(),
            }]));
        }

        if let Ok(files_disks::NextDirectoryEventsRequest {
            tag: (),
            watch: watch_id,
        }) = files_disks::NextDirectoryEventsRequest::decode(&message)
        {
            return Ok(match self.watches.get_mut(&watch_id) {
                Some(watch) if watch.owner == sender => {
                    watch.pending_requests.push_back(id);
                    self.read_watch(watch_id)
                }
                _ => Vec::from([watch_ended(sender, id)]),
            });
        }

        let filesystem =
            if let Ok(request) = files_disks::GetFilesystemUsageRequest::decode(&message) {
                request.filesystem
            } else if let Ok(request) = files_disks::FlushRequest::decode(&message) {
                request.filesystem
            } else if let Ok(request) = files_disks::ListDirectoryRequest::decode(&message) {
                request.filesystem
            } else if let Ok(request) = files_disks::GetMetadataRequest::decode(&message) {
                request.filesystem
            } else if let Ok(request) = files_disks::ReadFileRequest::decode(&message) {
                request.filesystem
            } else if let Ok(request) = files_disks::WriteFileRequest::decode(&message) {
                request.filesystem
            } else if let Ok(request) = files_disks::ResizeFileRequest::decode(&message) {
                request.filesystem
            } else if let Ok(request) = files_disks::CreateFileRequest::decode(&message) {
                request.filesystem
            } else if let Ok(request) = files_disks::CreateDirectoryRequest::decode(&message) {
                request.filesystem
            } else if let Ok(request) = files_disks::RemoveRequest::decode(&message) {
                request.filesystem
            } else if let Ok(request) = files_disks::RenameRequest::decode(&message) {
                request.filesystem
            } else if let Ok(request) = files_disks::WatchDirectoryRequest::decode(&message) {
                request.filesystem
            } else {
                return Err(InvalidMessage);
            };

        let disk = self.disks.iter().find(|(_, disk)| {
            disk.medium.iter().flatten().any(|medium| {
                medium
                    .partitions
                    .iter()
                    .map(|partition| &partition.filesystem)
                    .chain([&medium.filesystem])
                    .flatten()
                    .any(|f| f.id == filesystem)
            })
        });
        let Some((disk_id, disk)) = disk else {
            return Ok(Vec::from([filesystem_not_found(sender, id)]));
        };
        let request_id = self.next_request_id;
        if disk
            .commands
            .send(worker::Command::Request {
                id: request_id,
                message,
            })
            .is_err()
        {
            // The thread has crashed.
            return Ok(Vec::from([filesystem_not_found(sender, id)]));
        }
        self.next_request_id += 1;
        self.pending_requests.insert(
            request_id,
            PendingRequest {
                requester: sender,
                id,
                disk_id: *disk_id,
            },
        );
        Ok(Vec::new())
    }

    /// Must be called when a user sends a notification on the interface.
    ///
    /// Returns the responses to send.
    pub fn notification(
        &mut self,
        sender: &[u8; 32],
        message: &[u8],
    ) -> Result<Vec<Response>, InvalidMessage> {
        let Ok(files_disks::UnwatchDirectoryNotification {
            tag: (),
            watch: watch_id,
        }) = files_disks::UnwatchDirectoryNotification::decode(message)
        else {
            return Err(InvalidMessage);
        };
        Ok(self.end_watches(|id, watch| id == watch_id && watch.owner == *sender))
    }

    /// Reads the messages of the kernel about disks being connected or disconnected.
    fn on_device_events(&mut self) -> Vec<Response> {
        let mut responses = Vec::new();
        // Names of the disks whose content might have changed.
        let mut changed = BTreeSet::new();
        // The messages are never larger than that.
        let mut buffer = [0u8; 8192];
        while let Some(socket) = &self.device_events {
            let len =
                match rustix::net::recv(socket, &mut buffer[..], rustix::net::RecvFlags::empty()) {
                    Ok((_, len)) => len,
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(rustix::io::Errno::NOBUFS) => {
                        // Some messages have been lost.
                        changed.extend(self.disks.values().map(|disk| disk.name.clone()));
                        continue;
                    }
                    Err(_) => break,
                };

            // A message is a list of strings terminated with null characters. The first one is a
            // summary, and the other ones have the form `KEY=value`.
            let message = String::from_utf8_lossy(buffer.get(..len).unwrap_or(&buffer));
            let [action, subsystem, device_type, path] =
                ["ACTION=", "SUBSYSTEM=", "DEVTYPE=", "DEVPATH="].map(|key| {
                    message
                        .split('\0')
                        .find_map(|field| field.strip_prefix(key))
                        .unwrap_or("")
                });
            if subsystem != "block" {
                continue;
            }
            // The directory of a partition is inside of the one of its disk.
            let mut components = path.rsplit('/');
            if device_type == "partition" {
                components.next();
            }
            let disk_name = components.next().unwrap_or("");
            if device_type == "disk" && action == "remove" {
                changed.remove(disk_name);
                responses.extend(self.remove_disks(|disk| disk.name == disk_name));
            } else {
                changed.insert(String::from(disk_name));
            }
        }

        // Normally does nothing, unless some messages have been lost.
        responses.extend(
            self.remove_disks(|disk| !Path::new("/sys/class/block").join(&disk.name).exists()),
        );

        for disk in self.disks.values() {
            if changed.contains(&disk.name) {
                // Fails if the thread has crashed, in which case nothing can be done.
                let _ = disk.commands.send(worker::Command::Examine);
            }
        }
        self.add_new_disks();
        responses
    }

    /// Starts a thread for each of the disks that aren't in the list yet.
    fn add_new_disks(&mut self) {
        let mut new_disks = std::fs::read_dir("/sys/class/block")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let sysfs = std::fs::canonicalize(entry.path()).ok()?;
                let sysfs = sysfs.to_str()?;
                let is_ignored = Path::new(sysfs).join("partition").exists()
                    // Disks that don't correspond to any hardware, such as `loop0`. SSDs that can be
                    // accessed through multiple paths are an exception.
                    || (sysfs.starts_with("/sys/devices/virtual/")
                        && !sysfs.starts_with("/sys/devices/virtual/nvme-subsystem/"))
                    || worker::read_attribute(Path::new(sysfs), "hidden") == "1"
                    // Reserved areas of soldered memory, that only contain firmware.
                    || (name.starts_with("mmcblk") && name.contains("boot"))
                    || self.disks.values().any(|disk| disk.name == name);
                (!is_ignored).then(|| (name, String::from(sysfs)))
            })
            .collect::<Vec<_>>();
        // The order in which the kernel returns them is arbitrary.
        new_disks.sort();

        for (name, sysfs) in new_disks {
            let kind = if name.starts_with("sr") {
                files_disks::DiskKind::OpticalDrive(files_disks::OpticalDrive { tag: () })
            } else if name.starts_with("fd") {
                files_disks::DiskKind::FloppyDrive(files_disks::FloppyDrive { tag: () })
            } else if name.starts_with("mmcblk") {
                files_disks::DiskKind::MemoryCard(files_disks::MemoryCard { tag: () })
            } else if sysfs.contains("/usb") {
                files_disks::DiskKind::UsbDrive(files_disks::UsbDrive { tag: () })
            } else if worker::read_attribute(Path::new(&sysfs), "queue/rotational") == "0" {
                files_disks::DiskKind::SolidStateDrive(files_disks::SolidStateDrive { tag: () })
            } else {
                files_disks::DiskKind::HardDrive(files_disks::HardDrive { tag: () })
            };
            let [vendor, model, card_name] = ["device/vendor", "device/model", "device/name"]
                .map(|attribute| worker::read_attribute(Path::new(&sysfs), attribute));
            let display_name = match (vendor.as_str(), model.as_str()) {
                // The vendor is a number if the disk is directly a PCI device.
                (_, "") => card_name,
                ("" | "ATA", model) => String::from(model),
                (vendor, model) if vendor.starts_with("0x") || model.starts_with(vendor) => {
                    String::from(model)
                }
                (vendor, model) => format!("{vendor} {model}"),
            };

            let id = self.next_disk_id;
            self.next_disk_id += 1;
            let (commands, commands_receiver) = mpsc::channel();
            commands
                .send(worker::Command::Examine)
                .unwrap_or_else(|_| unreachable!());
            let worker = worker::Worker {
                disk_id: id,
                disk_name: name.clone(),
                boot_device: Arc::clone(&self.boot_device),
                commands: commands_receiver,
                outcomes: self.outcomes_sender.clone(),
                wake_up: Arc::clone(&self.wake_up),
                next_filesystem_id: Arc::clone(&self.next_filesystem_id),
            };
            if let Err(err) = std::thread::Builder::new()
                .name(format!("disk-{name}"))
                .spawn(move || worker.run())
            {
                println!("Failed to start the thread of {name}: {err}");
                continue;
            }
            self.disks.insert(
                id,
                Disk {
                    name,
                    kind,
                    display_name,
                    medium: None,
                    commands,
                },
            );
        }
    }

    /// Removes the disks for which `filter` returns `true`. Returns the responses to send.
    fn remove_disks(&mut self, mut filter: impl FnMut(&Disk) -> bool) -> Vec<Response> {
        let removed = self
            .disks
            .extract_if(.., |_, disk| filter(disk))
            .collect::<BTreeMap<_, _>>();
        // The thread might be blocked for a long time, and its answers no longer matter.
        let mut responses = self
            .pending_requests
            .extract_if(|_, request| removed.contains_key(&request.disk_id))
            .map(|(_, request)| filesystem_not_found(request.requester, request.id))
            .collect::<Vec<_>>();
        responses.extend(self.end_watches(|_, watch| removed.contains_key(&watch.disk_id)));
        if removed.values().any(|disk| disk.medium.is_some()) {
            responses.extend(self.on_list_changed());
        }
        responses
    }

    /// Called when the thread of a disk has finished something. Returns the responses to send.
    fn on_outcome(&mut self, disk_id: u64, outcome: worker::Outcome) -> Vec<Response> {
        match outcome {
            worker::Outcome::Examined(medium) => {
                let Some(disk) = self.disks.get_mut(&disk_id) else {
                    return Vec::new();
                };
                if disk.medium.as_ref() == Some(&medium) {
                    return Vec::new();
                }
                let filesystems = medium
                    .iter()
                    .flat_map(|medium| {
                        medium
                            .partitions
                            .iter()
                            .map(|partition| &partition.filesystem)
                            .chain([&medium.filesystem])
                    })
                    .flatten()
                    .map(|filesystem| filesystem.id)
                    .collect::<BTreeSet<_>>();
                disk.medium = Some(medium);
                let mut responses = self.end_watches(|_, watch| {
                    watch.disk_id == disk_id && !filesystems.contains(&watch.filesystem)
                });
                responses.extend(self.on_list_changed());
                responses
            }
            worker::Outcome::Response { id, message } => self
                .pending_requests
                .remove(&id)
                .map(|request| Response {
                    requester: request.requester,
                    id: request.id,
                    message,
                })
                .into_iter()
                .collect::<Vec<_>>(),
            worker::Outcome::Watched {
                id,
                filesystem,
                watch,
            } => {
                let Some(request) = self.pending_requests.remove(&id) else {
                    return Vec::new();
                };
                let watch_id = self.next_watch_id;
                self.next_watch_id += 1;
                self.watches.insert(
                    watch_id,
                    Watch {
                        owner: request.requester,
                        disk_id,
                        filesystem,
                        inotify: watch,
                        pending_requests: VecDeque::new(),
                    },
                );
                let mut message = Vec::new();
                files_disks::DirectoryWatched {
                    tag: (),
                    watch: watch_id,
                }
                .encode_into(|bytes| message.extend_from_slice(bytes));
                Vec::from([Response {
                    requester: request.requester,
                    id: request.id,
                    message,
                }])
            }
        }
    }

    /// Must be called after the list of disks has changed. Returns the responses to send.
    fn on_list_changed(&mut self) -> Vec<Response> {
        self.version += 1;
        let pending = core::mem::take(&mut self.pending_lists);
        if pending.is_empty() {
            return Vec::new();
        }
        let message = self.encode_list();
        pending
            .into_iter()
            .map(|(requester, id)| Response {
                requester,
                id,
                message: message.clone(),
            })
            .collect::<Vec<_>>()
    }

    /// Builds the response to `list-disks-request`.
    fn encode_list(&self) -> Vec<u8> {
        let mut message = Vec::new();
        files_disks::DisksList {
            tag: (),
            version: self.version,
            disks: self
                .disks
                .iter()
                .filter_map(|(id, disk)| {
                    let medium = disk.medium.as_ref()?;
                    Some(files_disks::Disk {
                        id: *id,
                        kind: disk.kind.clone(),
                        name: &disk.display_name,
                        medium: medium.as_ref().map(|medium| files_disks::Medium {
                            size: medium.size,
                            is_read_only: medium.is_read_only,
                            filesystem: medium.filesystem.as_ref().map(to_interface),
                            partitions: medium
                                .partitions
                                .iter()
                                .map(|partition| files_disks::Partition {
                                    number: partition.number,
                                    offset: partition.offset,
                                    size: partition.size,
                                    name: &partition.name,
                                    filesystem: partition.filesystem.as_ref().map(to_interface),
                                })
                                .collect::<Vec<_>>(),
                        }),
                    })
                })
                .collect::<Vec<_>>(),
        }
        .encode_into(|bytes| message.extend_from_slice(bytes));
        message
    }

    /// Destroys the watches for which `filter` returns `true`. Returns the responses to send.
    fn end_watches(&mut self, mut filter: impl FnMut(u64, &Watch) -> bool) -> Vec<Response> {
        self.watches
            .extract_if(.., |id, watch| filter(*id, watch))
            .flat_map(|(_, watch)| {
                watch
                    .pending_requests
                    .into_iter()
                    .map(move |id| watch_ended(watch.owner, id))
            })
            .collect::<Vec<_>>()
    }

    /// If something has happened in a directory and a request is waiting for it, answers the oldest of
    /// these requests. If the watch has ended, answers all of them and destroys the watch. Returns the
    /// responses to send.
    fn read_watch(&mut self, watch_id: u64) -> Vec<Response> {
        let Some(watch) = self.watches.get_mut(&watch_id) else {
            return Vec::new();
        };
        let Some(id) = watch.pending_requests.front().copied() else {
            return Vec::new();
        };

        // Contains the name of an entry and what has happened to it.
        let mut events = Vec::<(String, WatchEvent)>::new();
        let mut has_ended = false;
        // Large enough for any event.
        let mut buffer = [core::mem::MaybeUninit::uninit(); 4096];
        let mut reader = rustix::fs::inotify::Reader::new(&*watch.inotify, &mut buffer);
        loop {
            let event = match reader.next() {
                Ok(event) => event,
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => break,
            };
            let flags = event.events();
            let kind = if flags.intersects(
                rustix::fs::inotify::ReadFlags::IGNORED
                    | rustix::fs::inotify::ReadFlags::UNMOUNT
                    | rustix::fs::inotify::ReadFlags::DELETE_SELF
                    | rustix::fs::inotify::ReadFlags::MOVE_SELF,
            ) {
                has_ended = true;
                break;
            } else if flags.contains(rustix::fs::inotify::ReadFlags::QUEUE_OVERFLOW) {
                WatchEvent::Lost
            } else if flags.intersects(
                rustix::fs::inotify::ReadFlags::CREATE | rustix::fs::inotify::ReadFlags::MOVED_TO,
            ) {
                WatchEvent::Added
            } else if flags.intersects(
                rustix::fs::inotify::ReadFlags::DELETE | rustix::fs::inotify::ReadFlags::MOVED_FROM,
            ) {
                WatchEvent::Removed
            } else if flags.contains(rustix::fs::inotify::ReadFlags::MODIFY) {
                WatchEvent::Modified
            } else {
                continue;
            };
            let name = match event.file_name().map(|name| name.to_str()) {
                Some(Ok(name)) => name.to_string(),
                None if kind == WatchEvent::Lost => String::new(),
                // Names that aren't UTF-8 can't be represented in the interface.
                Some(Err(_)) | None => continue,
            };
            // Writing a file typically generates many identical events.
            let event = (name, kind);
            if events.last() != Some(&event) {
                events.push(event);
            }
        }

        let mut encoded_events = events
            .iter()
            .map(|(name, kind)| match kind {
                WatchEvent::Added => {
                    files_disks::DirectoryEvent::EntryAdded(files_disks::EntryAdded {
                        tag: (),
                        name,
                    })
                }
                WatchEvent::Removed => {
                    files_disks::DirectoryEvent::EntryRemoved(files_disks::EntryRemoved {
                        tag: (),
                        name,
                    })
                }
                WatchEvent::Modified => {
                    files_disks::DirectoryEvent::FileModified(files_disks::FileModified {
                        tag: (),
                        name,
                    })
                }
                WatchEvent::Lost => {
                    files_disks::DirectoryEvent::EventsLost(files_disks::EventsLost { tag: () })
                }
            })
            .collect::<Vec<_>>();
        if has_ended {
            encoded_events.push(files_disks::DirectoryEvent::WatchEnded(
                files_disks::WatchEnded { tag: () },
            ));
        }
        if encoded_events.is_empty() {
            return Vec::new();
        }
        let mut message = Vec::new();
        files_disks::NextDirectoryEventsResponse {
            tag: (),
            events: encoded_events,
        }
        .encode_into(|bytes| message.extend_from_slice(bytes));
        watch.pending_requests.pop_front();
        let mut responses = Vec::from([Response {
            requester: watch.owner,
            id,
            message,
        }]);
        if has_ended {
            responses.extend(self.end_watches(|id, _| id == watch_id));
        }
        responses
    }
}

/// See [`FilesDisks::read_watch`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum WatchEvent {
    /// `entry-added`
    Added,
    /// `entry-removed`
    Removed,
    /// `file-modified`
    Modified,
    /// `events-lost`
    Lost,
}

/// Converts a filesystem to the format of the interface.
fn to_interface(filesystem: &worker::Filesystem) -> files_disks::Filesystem<'_> {
    files_disks::Filesystem {
        id: filesystem.id,
        format: filesystem.info.format,
        label: &filesystem.info.label,
        uuid: &filesystem.info.uuid,
        is_supported: filesystem.is_supported,
    }
}

/// Builds a response indicating that the filesystem doesn't exist.
fn filesystem_not_found(requester: [u8; 32], id: u32) -> Response {
    let mut message = Vec::new();
    files_disks::Failure {
        tag: (),
        reason: files_disks::FailureReason::FilesystemNotFound(files_disks::FilesystemNotFound {
            tag: (),
        }),
    }
    .encode_into(|bytes| message.extend_from_slice(bytes));
    Response {
        requester,
        id,
        message,
    }
}

/// Builds a response indicating that a watch doesn't exist.
fn watch_ended(requester: [u8; 32], id: u32) -> Response {
    let mut message = Vec::new();
    files_disks::NextDirectoryEventsResponse {
        tag: (),
        events: Vec::from([files_disks::DirectoryEvent::WatchEnded(
            files_disks::WatchEnded { tag: () },
        )]),
    }
    .encode_into(|bytes| message.extend_from_slice(bytes));
    Response {
        requester,
        id,
        message,
    }
}
