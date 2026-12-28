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
//! The [`Vulkan`] struct doesn't interact with the executor. The user is expected to pass to it the
//! events of the `vulkan` interface, to send the responses that it returns, and to call
//! [`Vulkan::on_ready`] when one of the sockets returned by [`Vulkan::sockets_to_poll_unordered`]
//! is ready.

use crate::gpu::Gpu;
use alloc::{vec, vec::Vec};
use core::num::NonZero;
use std::{
    io,
    os::{fd::AsRawFd as _, unix::net::UnixStream},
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
    /// Data received from the socket that doesn't form a complete message yet.
    incoming: Vec<u8>,
    /// Identifiers of the requests that haven't been answered yet. As nothing prevents a user from
    /// using the same identifier multiple times, each one is associated with the number of requests.
    pending_requests: hashbrown::HashMap<u32, NonZero<usize>, fnv::FnvBuildHasher>,
}

/// Socket to watch, as returned by [`Vulkan::sockets_to_poll_unordered`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketToPoll {
    /// Public key of the user of the interface, to pass to [`Vulkan::on_ready`].
    pub user: [u8; 32],
    /// File descriptor of the socket. Must always be watched for reading.
    pub fd: i32,
    /// `true` if the socket must also be watched for writing.
    pub writable: bool,
}

/// Response to send to a user of the interface, as returned by [`Vulkan::on_ready`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Identifier of the request.
    pub id: u32,
    /// The response, already encoded.
    pub message: Vec<u8>,
}

impl Vulkan {
    /// Initializes a new [`Vulkan`] with no user.
    pub fn new(gpus: Vec<Gpu>) -> Self {
        Vulkan {
            gpus,
            users: hashbrown::HashMap::default(),
            // No Linux user exists apart from root, and any other number is thus suitable.
            next_linux_user: 0x10000,
            killed_helpers: Vec::new(),
        }
    }

    /// Must be called when a user of the interface is destroyed. Destroys all the Vulkan objects of
    /// this user, and forgets about its requests.
    pub fn user_terminated(&mut self, user: &[u8; 32]) {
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

                match Helper::start(&self.gpus, user.linux_user, user.num_helpers_started) {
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
        helper.send(&encoded);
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
        helper.send(&encoded);
    }

    /// Returns the list of sockets to watch, in no particular order. [`Vulkan::on_ready`] must be
    /// called when one of them is ready.
    pub fn sockets_to_poll_unordered(&self) -> impl Iterator<Item = SocketToPoll> {
        self.users.iter().filter_map(|(user, state)| {
            state.helper.as_ref().map(|helper| SocketToPoll {
                user: *user,
                fd: helper.socket.as_raw_fd(),
                writable: !helper.outgoing.is_empty(),
            })
        })
    }

    /// Must be called when a socket returned by [`Vulkan::sockets_to_poll_unordered`] is ready.
    /// Never blocks.
    ///
    /// Returns the responses to send to the given user.
    pub fn on_ready(&mut self, user: &[u8; 32]) -> Vec<Response> {
        let Some(user) = self.users.get_mut(user) else {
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
        let mut consumed = 0;
        let mut invalid = false;
        while let Some((length, remaining)) = helper.incoming[consumed..].split_first_chunk::<8>()
            && let Ok(length) = usize::try_from(u64::from_le_bytes(*length))
            && let Some(message) = remaining.get(..length)
        {
            consumed += 8 + length;
            // The process might be under the control of the user of the interface, and must thus not
            // be trusted.
            let Ok(helper_protocol::protocol::Response {
                tag: (),
                id,
                message,
            }) = helper_protocol::protocol::Response::decode(message)
            else {
                invalid = true;
                break;
            };
            let hashbrown::hash_map::Entry::Occupied(mut entry) = helper.pending_requests.entry(id)
            else {
                invalid = true;
                break;
            };
            match NonZero::new(entry.get().get() - 1) {
                Some(count) => *entry.get_mut() = count,
                None => {
                    entry.remove();
                }
            }
            responses.push(Response {
                id,
                message: message.to_vec(),
            });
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
                        message: message.clone(),
                    },
                    count.get(),
                )
            }));
        }

        responses
    }
}

impl Helper {
    /// Starts a process that runs as the given Linux user and group.
    ///
    /// `generation` must be greater than the ones of the previous processes of the same user of
    /// the interface.
    fn start(gpus: &[Gpu], linux_user: u32, generation: u32) -> Result<Self, io::Error> {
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

        Ok(Helper {
            process: command.spawn()?,
            socket,
            outgoing: Vec::new(),
            incoming: Vec::new(),
            pending_requests: hashbrown::HashMap::default(),
        })
    }

    /// Sends a message, preceded with its length, to the process. Never blocks.
    fn send(&mut self, message: &[u8]) {
        // `usize` is never larger than 64 bits on supported platforms.
        let length = u64::try_from(message.len()).unwrap_or_else(|_| unreachable!());
        // TODO: `outgoing` can grow forever if the user sends messages faster than they are executed
        self.outgoing.extend_from_slice(&length.to_le_bytes());
        self.outgoing.extend_from_slice(message);
        self.flush();
    }

    /// Writes as much as possible of [`Helper::outgoing`] to the socket. Never blocks.
    fn flush(&mut self) {
        let mut written = 0;
        while written < self.outgoing.len() {
            match io::Write::write(&mut &self.socket, &self.outgoing[written..]) {
                Ok(len) => written += len,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    // The process has exited, which `Vulkan::on_ready` will detect when reading.
                    written = self.outgoing.len();
                }
            }
        }
        self.outgoing.drain(..written);
    }
}
