//! Native implementation of the `vulkan` interface.
//!
//! `init` is a statically-linked binary, and can thus not load the Vulkan drivers, which are
//! shared libraries. Instead, the messages are forwarded to `init-gpu-helper` processes, which
//! execute them.
//!
//! Each user of the interface has its own process, which is started when the user sends its first
//! request, and handles all the GPUs of the system. The Vulkan drivers trust the commands that they
//! are given, meaning that a user might be able to crash them, or even to take control of the
//! process. The processes consequently have no privilege, and each one runs as a different Linux
//! user. If a process crashes, only the objects of the corresponding user are lost.
//!
//! The helper is a dynamically-linked executable stored at `/boot/gpu/init-gpu-helper`, and its
//! dynamic loader and shared libraries, including the Vulkan drivers, are in `/boot/gpu/lib`. The
//! dynamic loader is executed directly, so that the path to the dynamic loader written in the
//! executable doesn't need to exist.
//!
//! The processes have no access to the monitors. When a program wants to show something, its process
//! asks for a window, and receives file descriptors that make it possible to write to the buffers of
//! this window. See the `display` module.
//!
//! The [`Vulkan`] struct doesn't interact with the executor. The user is expected to pass to it the
//! events of the `vulkan` interface, to send the responses that it returns, and to call
//! [`Vulkan::on_ready`] when one of the file descriptors returned by
//! [`Vulkan::fds_to_poll_unordered`] is ready.

use crate::{
    display::{Displays, InvalidBuffer, ReleasedBuffer, WindowId},
    gpu::Gpu,
};
use alloc::{collections::VecDeque, vec, vec::Vec};
use core::{mem::MaybeUninit, num::NonZero};
use std::{
    io,
    os::{
        fd::{AsFd as _, AsRawFd as _, OwnedFd},
        unix::net::UnixStream,
    },
    process,
};

pub mod bindings {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/vulkan.cddl");
}

mod helper_protocol {
    interface_bindings::interface_bindings_definitions_only!("../init-gpu-helper/protocol.cddl");
}

/// State of the native implementation of the `vulkan` interface.
pub struct Vulkan {
    /// GPUs that the programs can use, from the most to the least preferred.
    gpus: Vec<Gpu>,
    /// Monitors that the programs can use, and their windows.
    displays: Displays,
    /// Users of the interface that have sent at least one request.
    users: hashbrown::HashMap<[u8; 32], User, fnv::FnvBuildHasher>,
    /// Linux user and group that the processes of the next new entry of [`Vulkan::users`] run as.
    next_linux_user: u32,
    /// Processes that have been killed, but that the kernel might not have finished destroying.
    killed_helpers: Vec<process::Child>,
}

/// See [`Vulkan::users`].
struct User {
    /// Linux user and group that the process runs as.
    linux_user: u32,
    /// The process that executes the requests, or `None` if it needs to be started.
    helper: Option<Helper>,
    /// Number of processes started for this user.
    num_helpers_started: u32,
}

/// `init-gpu-helper` process.
struct Helper {
    /// The process itself.
    process: process::Child,
    /// Non-blocking socket connected to the process.
    socket: UnixStream,
    /// Data that couldn't be written to the socket yet.
    outgoing: Vec<u8>,
    /// File descriptors that couldn't be sent yet, ordered by the position in [`Helper::outgoing`]
    /// of the byte that they must be sent with.
    outgoing_fds: VecDeque<(usize, Vec<OwnedFd>)>,
    /// Data received from the socket that doesn't form a complete message yet.
    incoming: Vec<u8>,
    /// Identifiers of the requests that haven't been answered yet. As nothing prevents a user from
    /// using the same identifier multiple times, each one is associated with the number of requests.
    pending_requests: hashbrown::HashMap<u32, NonZero<usize>, fnv::FnvBuildHasher>,
}

/// File descriptor to watch, as returned by [`Vulkan::fds_to_poll_unordered`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdToPoll {
    /// What the file descriptor corresponds to, to pass to [`Vulkan::on_ready`].
    pub source: FdSource,
    /// The file descriptor. Must always be watched for reading.
    pub fd: i32,
    /// `true` if the file descriptor must also be watched for writing.
    pub writable: bool,
}

/// See [`FdToPoll::source`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FdSource {
    /// Process of the user of the interface with this public key.
    User([u8; 32]),
    /// Graphics card, as returned by [`Displays::fds_to_poll_unordered`].
    Card(usize),
}

/// Response to send to a user of the interface, as returned by [`Vulkan::on_ready`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Identifier of the request.
    pub id: u32,
    /// Public key of the user of the interface.
    pub requester: [u8; 32],
    /// The response, already encoded.
    pub message: Vec<u8>,
}

impl Vulkan {
    /// Initializes a new [`Vulkan`] with no user.
    pub fn new(gpus: Vec<Gpu>, displays: Displays) -> Self {
        Vulkan {
            gpus,
            displays,
            users: hashbrown::HashMap::default(),
            // No Linux user exists apart from root, and any other number is thus suitable.
            next_linux_user: 0x10000,
            killed_helpers: Vec::new(),
        }
    }

    /// Returns the monitors that the programs can use, and their windows.
    #[inline]
    pub fn displays(&self) -> &Displays {
        &self.displays
    }

    /// Must be called when a user of the interface is destroyed. Destroys all the Vulkan objects of
    /// this user, and forgets about its requests.
    pub fn user_terminated(&mut self, user: &[u8; 32]) {
        let released = self
            .displays
            .destroy_windows(|window| window.owner == *user);
        self.buffers_released(released);

        if let Some(mut helper) = self.users.remove(user).and_then(|user| user.helper) {
            // Can only fail if the process has already exited.
            let _ = helper.process.kill();
            self.killed_helpers.push(helper.process);
        }
    }

    /// Must be called when a user sends a request on the interface.
    ///
    /// Returns the response to this request if it can be answered immediately, which only happens
    /// if there is an error. Otherwise, the response will later be returned by
    /// [`Vulkan::on_ready`].
    pub fn request(&mut self, sender: [u8; 32], id: u32, message: &[u8]) -> Option<Vec<u8>> {
        let user = self.users.entry(sender).or_insert_with(|| {
            let linux_user = self.next_linux_user;
            // Wrapping around would require billions of programs.
            self.next_linux_user = linux_user.checked_add(1).unwrap_or(0x10000);
            User {
                linux_user,
                helper: None,
                num_helpers_started: 0,
            }
        });

        let helper = match &mut user.helper {
            Some(helper) => helper,
            None => {
                self.killed_helpers
                    .retain_mut(|process| matches!(process.try_wait(), Ok(None)));

                match Helper::start(
                    &self.gpus,
                    &self.displays,
                    user.linux_user,
                    user.num_helpers_started,
                ) {
                    Ok(helper) => {
                        user.num_helpers_started += 1;
                        user.helper.insert(helper)
                    }
                    Err(err) => {
                        println!("Failed to start init-gpu-helper: {err}");
                        let mut response = Vec::new();
                        bindings::vulkan::Error {
                            tag: (),
                            result: -3, // VK_ERROR_INITIALIZATION_FAILED
                        }
                        .encode_into(|bytes| response.extend_from_slice(bytes));
                        return Some(response);
                    }
                }
            }
        };

        helper
            .pending_requests
            .entry(id)
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(NonZero::<usize>::MIN);
        let mut encoded = Vec::with_capacity(message.len() + 32);
        helper_protocol::protocol::Request {
            tag: (),
            id,
            message,
        }
        .encode_into(|bytes| encoded.extend_from_slice(bytes));
        helper.send(&encoded, Vec::new());
        None
    }

    /// Must be called when a user sends a notification on the interface.
    pub fn notification(&mut self, sender: &[u8; 32], message: &[u8]) {
        // The only notification destroys an object. If there is no process, there is no object.
        let Some(helper) = self
            .users
            .get_mut(sender)
            .and_then(|user| user.helper.as_mut())
        else {
            return;
        };
        let mut encoded = Vec::with_capacity(message.len() + 32);
        helper_protocol::protocol::Notification { tag: (), message }
            .encode_into(|bytes| encoded.extend_from_slice(bytes));
        helper.send(&encoded, Vec::new());
    }

    /// Returns the list of file descriptors to watch, in no particular order. [`Vulkan::on_ready`]
    /// must be called when one of them is ready.
    pub fn fds_to_poll_unordered(&self) -> impl Iterator<Item = FdToPoll> {
        self.users
            .iter()
            .filter_map(|(user, state)| {
                state.helper.as_ref().map(|helper| FdToPoll {
                    source: FdSource::User(*user),
                    fd: helper.socket.as_raw_fd(),
                    writable: !helper.outgoing.is_empty(),
                })
            })
            .chain(
                self.displays
                    .fds_to_poll_unordered()
                    .map(|(card, fd)| FdToPoll {
                        source: FdSource::Card(card),
                        fd,
                        writable: false,
                    }),
            )
    }

    /// Must be called when a file descriptor returned by [`Vulkan::fds_to_poll_unordered`] is ready.
    /// Never blocks.
    ///
    /// Returns the responses to send.
    pub fn on_ready(&mut self, source: &FdSource) -> Vec<Response> {
        let public_key = match source {
            FdSource::User(user) => user,
            FdSource::Card(card) => {
                let released = self.displays.on_ready(*card);
                self.buffers_released(released);
                return Vec::new();
            }
        };
        let Some(user) = self.users.get_mut(public_key) else {
            return Vec::new();
        };
        let Some(helper) = &mut user.helper else {
            return Vec::new();
        };

        helper.flush();

        // Receive everything that is available. The amount of data read at once is limited, so that
        // a single user can't block the others.
        let mut buffer = vec![0; 256 * 1024];
        let disconnected = match io::Read::read(&mut &helper.socket, &mut buffer) {
            Ok(0) => true,
            Ok(len) => {
                helper.incoming.extend_from_slice(&buffer[..len]);
                false
            }
            Err(err) => !matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ),
        };

        // Extract the complete messages. Each one is preceded with its length.
        let mut responses = Vec::new();
        let mut released = Vec::new();
        let mut consumed = 0;
        let mut invalid = false;
        while !invalid
            && let Some((length, remaining)) = helper.incoming[consumed..].split_first_chunk::<8>()
            && let Ok(length) = usize::try_from(u64::from_le_bytes(*length))
            && let Some(message) = remaining.get(..length)
        {
            consumed += 8 + length;
            // The process might be under the control of the user of the interface, and must thus not
            // be trusted.
            if let Ok(helper_protocol::protocol::Response {
                tag: (),
                id,
                message,
            }) = helper_protocol::protocol::Response::decode(message)
            {
                let hashbrown::hash_map::Entry::Occupied(mut entry) =
                    helper.pending_requests.entry(id)
                else {
                    invalid = true;
                    continue;
                };
                match NonZero::new(entry.get().get() - 1) {
                    Some(count) => *entry.get_mut() = count,
                    None => {
                        entry.remove();
                    }
                }
                responses.push(Response {
                    id,
                    requester: *public_key,
                    message: message.to_vec(),
                });
            } else if let Ok(helper_protocol::protocol::Present {
                tag: (),
                window,
                buffer,
            }) = helper_protocol::protocol::Present::decode(message)
            {
                match self.displays.present(
                    &WindowId {
                        owner: *public_key,
                        id: window,
                    },
                    buffer,
                ) {
                    Ok(buffers) => released.extend(buffers),
                    Err(InvalidBuffer) => invalid = true,
                }
            } else if let Ok(helper_protocol::protocol::CreateWindow {
                tag: (),
                window,
                display,
                buffer_count,
            }) = helper_protocol::protocol::CreateWindow::decode(message)
            {
                // The range in the definition of the protocol guarantees that this fits.
                let buffer_count = usize::try_from(buffer_count)
                    .ok()
                    .and_then(NonZero::new)
                    .unwrap_or_else(|| unreachable!());
                let mut encoded = Vec::new();
                // TODO: limit the number of windows that a program can create?
                let fds = match self.displays.create_window(
                    WindowId {
                        owner: *public_key,
                        id: window,
                    },
                    display,
                    buffer_count,
                ) {
                    Ok(new_window) => {
                        helper_protocol::protocol::WindowCreated {
                            tag: (),
                            window,
                            pitch: new_window.pitch,
                        }
                        .encode_into(|bytes| encoded.extend_from_slice(bytes));
                        new_window.buffers
                    }
                    Err(err) => {
                        println!("Failed to create a window: {err}");
                        helper_protocol::protocol::WindowCreationFailed { tag: (), window }
                            .encode_into(|bytes| encoded.extend_from_slice(bytes));
                        Vec::new()
                    }
                };
                helper.send(&encoded, fds);
            } else if let Ok(helper_protocol::protocol::DestroyWindow { tag: (), window }) =
                helper_protocol::protocol::DestroyWindow::decode(message)
            {
                released.extend(self.displays.destroy_windows(|id| {
                    *id == WindowId {
                        owner: *public_key,
                        id: window,
                    }
                }));
            } else {
                invalid = true;
            }
        }
        helper.incoming.drain(..consumed);

        if disconnected || invalid {
            // The process has crashed. A new one is started when the user sends its next request.
            // The identifiers of the objects contain the number of processes started so far, which
            // makes it possible for the new process to answer that they are lost.
            println!("init-gpu-helper has stopped, all its Vulkan objects are lost");
            let Some(mut helper) = user.helper.take() else {
                unreachable!()
            };
            // Can only fail if the process has already exited.
            let _ = helper.process.kill();
            self.killed_helpers.push(helper.process);
            released.extend(
                self.displays
                    .destroy_windows(|window| window.owner == *public_key),
            );

            let mut message = Vec::new();
            bindings::vulkan::Error {
                tag: (),
                result: -4, // VK_ERROR_DEVICE_LOST
            }
            .encode_into(|bytes| message.extend_from_slice(bytes));
            responses.extend(helper.pending_requests.into_iter().flat_map(|(id, count)| {
                core::iter::repeat_n(
                    Response {
                        id,
                        requester: *public_key,
                        message: message.clone(),
                    },
                    count.get(),
                )
            }));
        }

        self.buffers_released(released);
        responses
    }

    /// Informs the processes that they can write again to the given buffers.
    fn buffers_released(&mut self, buffers: Vec<ReleasedBuffer>) {
        for ReleasedBuffer { window, buffer } in buffers {
            let Some(helper) = self
                .users
                .get_mut(&window.owner)
                .and_then(|user| user.helper.as_mut())
            else {
                continue;
            };
            let mut encoded = Vec::new();
            helper_protocol::protocol::BufferReleased {
                tag: (),
                window: window.id,
                buffer,
            }
            .encode_into(|bytes| encoded.extend_from_slice(bytes));
            helper.send(&encoded, Vec::new());
        }
    }
}

impl Helper {
    /// Starts a process that runs as the given Linux user and group.
    ///
    /// `generation` must be greater than the ones of the previous processes of the same user of
    /// the interface.
    fn start(
        gpus: &[Gpu],
        displays: &Displays,
        linux_user: u32,
        generation: u32,
    ) -> Result<Self, io::Error> {
        let (socket, helper_socket) = UnixStream::pair()?;
        socket.set_nonblocking(true)?;

        let mut command = process::Command::new(format!(
            // The name of the musl dynamic loader contains the name of the architecture, which
            // matches `std::env::consts::ARCH` on the architectures that we support.
            "/boot/gpu/lib/ld-musl-{}.so.1",
            std::env::consts::ARCH
        ));
        command
            .args([
                "--library-path",
                "/boot/gpu/lib",
                "/boot/gpu/init-gpu-helper",
                "--generation",
            ])
            .arg(generation.to_string())
            .env_clear()
            // There is no writable directory where the driver could store its shader cache.
            .env("MESA_SHADER_CACHE_DISABLE", "true")
            .stdin(process::Stdio::null());
        for gpu in gpus {
            command.arg("--gpu");
            if let Some(pci_address) = &gpu.pci_address {
                command.args(["--pci-address", pci_address]);
            }
            command.args(gpu.icds);
        }
        // This also removes all the supplementary groups and the capabilities.
        // TODO: restrict what the process has access to even more, with namespaces and seccomp
        std::os::unix::process::CommandExt::uid(&mut command, linux_user);
        std::os::unix::process::CommandExt::gid(&mut command, linux_user);
        let helper_socket_fd = helper_socket.as_raw_fd();
        // SAFETY: the closure only performs system calls that are async-signal-safe.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut command, move || {
                // Prevent the process from ever gaining privileges.
                syscalls::syscall!(syscalls::Sysno::prctl, 38usize, 1usize, 0, 0, 0) // PR_SET_NO_NEW_PRIVS
                    .map_err(|err| io::Error::from_raw_os_error(err.into_raw()))?;
                // Make the socket available as file descriptor 3, without `FD_CLOEXEC`.
                // `dup3` without flags clears `FD_CLOEXEC` on the new file descriptor, but
                // fails if both file descriptors are equal. `dup3` is used rather than `dup2`,
                // as `dup2` doesn't exist on some architectures such as AArch64.
                let result = if helper_socket_fd == 3 {
                    syscalls::syscall!(syscalls::Sysno::fcntl, 3usize, 2usize, 0usize) // F_SETFD
                } else {
                    syscalls::syscall!(syscalls::Sysno::dup3, helper_socket_fd, 3usize, 0usize)
                };
                result
                    .map(|_| ())
                    .map_err(|err| io::Error::from_raw_os_error(err.into_raw()))
            })
        };

        let mut helper = Helper {
            process: command.spawn()?,
            socket,
            outgoing: Vec::new(),
            outgoing_fds: VecDeque::new(),
            incoming: Vec::new(),
            pending_requests: hashbrown::HashMap::default(),
        };
        let mut encoded = Vec::new();
        helper_protocol::protocol::Displays {
            tag: (),
            displays: displays
                .infos_by_preference()
                .map(|info| helper_protocol::protocol::Display {
                    name: &info.name,
                    physical_width: info.physical_dimensions.0,
                    physical_height: info.physical_dimensions.1,
                    width: info.resolution.0.get(),
                    height: info.resolution.1.get(),
                    refresh_rate: info.refresh_rate,
                })
                .collect::<Vec<_>>(),
        }
        .encode_into(|bytes| encoded.extend_from_slice(bytes));
        helper.send(&encoded, Vec::new());
        Ok(helper)
    }

    /// Sends a message, preceded with its length, to the process, accompanied with the given file
    /// descriptors. There must be at most 8 of them. Never blocks.
    fn send(&mut self, message: &[u8], fds: Vec<OwnedFd>) {
        // `usize` is never larger than 64 bits on supported platforms.
        let length = u64::try_from(message.len()).unwrap_or_else(|_| unreachable!());
        if !fds.is_empty() {
            self.outgoing_fds.push_back((self.outgoing.len(), fds));
        }
        // TODO: `outgoing` can grow forever if the user sends messages faster than they are executed
        self.outgoing.extend_from_slice(&length.to_le_bytes());
        self.outgoing.extend_from_slice(message);
        self.flush();
    }

    /// Writes as much as possible of [`Helper::outgoing`] to the socket. Never blocks.
    fn flush(&mut self) {
        let mut written = 0;
        while written < self.outgoing.len() {
            // File descriptors are sent at the same time as the first byte that is written. The
            // data must thus be cut before the next file descriptors.
            let fds = self
                .outgoing_fds
                .front()
                .filter(|(position, _)| *position == written)
                .map_or(&[][..], |(_, fds)| fds);
            let end = self
                .outgoing_fds
                .iter()
                .map(|(position, _)| *position)
                .find(|position| *position > written)
                .unwrap_or(self.outgoing.len());

            let fds = fds.iter().map(|fd| fd.as_fd()).collect::<Vec<_>>();
            let mut control = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
            let mut control = rustix::net::SendAncillaryBuffer::new(&mut control);
            if !fds.is_empty() && !control.push(rustix::net::SendAncillaryMessage::ScmRights(&fds))
            {
                // There are at most 8 file descriptors.
                unreachable!()
            }
            match rustix::net::sendmsg(
                &self.socket,
                &[io::IoSlice::new(&self.outgoing[written..end])],
                &mut control,
                rustix::net::SendFlags::NOSIGNAL,
            ) {
                Ok(len) => {
                    if !fds.is_empty() {
                        self.outgoing_fds.pop_front();
                    }
                    written += len;
                }
                Err(rustix::io::Errno::INTR) => {}
                Err(rustix::io::Errno::AGAIN) => break,
                Err(_) => {
                    // The process has exited, which `Vulkan::on_ready` will detect when reading.
                    self.outgoing_fds.clear();
                    written = self.outgoing.len();
                }
            }
        }
        self.outgoing.drain(..written);
        for (position, _) in &mut self.outgoing_fds {
            *position -= written;
        }
    }
}
