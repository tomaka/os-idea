//! Native implementation of the `tcp` interface.
//!
//! Each connection corresponds to a non-blocking IPv6 TCP socket, which also connects to IPv4
//! addresses by using IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`).
//!
//! Data is only read from a socket when a program is waiting for some. Until then, it stays in the
//! receive buffer of the socket, and the kernel slows down the remote when that buffer is full. This
//! guarantees that a program that doesn't read its data can't make `init` use an unbounded amount
//! of memory.
//!
//! The [`Tcp`] struct doesn't interact with the executor. The user is expected to pass to it the
//! events of the `tcp` interface, to send the responses that it returns, and to call
//! [`Tcp::on_ready`] when one of the sockets returned by [`Tcp::sockets_to_poll_unordered`] is ready.
// TODO: limit the number of connections that each program can open

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    vec,
    vec::Vec,
};
use std::os::fd::{AsRawFd as _, OwnedFd};

pub mod bindings {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/tcp.cddl");
}

use bindings::tcp;

/// State of the native implementation of the `tcp` interface.
pub struct Tcp {
    /// Users of the interface, indexed by public key.
    users: hashbrown::HashMap<[u8; 32], User, fnv::FnvBuildHasher>,
    /// Buffer that data is read into.
    receive_buffer: Box<[u8]>,
}

/// User of the interface.
#[derive(Default)]
struct User {
    /// Connections that are open or being opened. The key is the identifier of the connection.
    connections: BTreeMap<u64, Connection>,
    /// Key in [`User::connections`] of the next connection.
    next_connection_id: u64,
}

/// See [`User::connections`].
struct Connection {
    socket: OwnedFd,
    /// Identifier of the `connect-request`, if it hasn't been answered yet. In that case, the user
    /// doesn't know the identifier of the connection, and the other fields have their initial value.
    connecting: Option<u32>,
    /// Identifiers of the `receive-request`s that haven't been answered yet, from the oldest to the
    /// newest.
    receive_requests: VecDeque<u32>,
    /// `send-request`s that haven't been answered yet, from the oldest to the newest.
    send_requests: VecDeque<SendRequest>,
    /// `true` if the user has sent a `finish-sending-notification`.
    finish_sending: bool,
    /// `true` if an operation on the socket has failed. The socket might still contain data that has
    /// been received before the failure.
    failed: bool,
}

/// See [`Connection::send_requests`].
struct SendRequest {
    /// Identifier of the request.
    id: u32,
    /// Data to send.
    data: Vec<u8>,
    /// Number of bytes at the start of `data` that have already been written to the socket.
    written: usize,
}

/// Socket that must be polled, as returned by [`Tcp::sockets_to_poll_unordered`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketToPoll {
    /// Value to pass to [`Tcp::on_ready`].
    pub source: Source,
    /// File descriptor of the socket.
    pub fd: i32,
    /// `true` if the socket must be polled for readability.
    pub readable: bool,
    /// `true` if the socket must be polled for writability.
    pub writable: bool,
}

/// Identifies a connection among all the users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Public key of the user that has opened the connection.
    user: [u8; 32],
    /// Key in [`User::connections`].
    connection_id: u64,
}

/// Mirror of the `sockaddr_in6` structure of the Linux kernel.
#[repr(C)]
struct SockAddrIn6 {
    /// Always `AF_INET6`.
    family: u16,
    /// Port, in big endian.
    port: [u8; 2],
    /// IPv6 flow information.
    flow_info: u32,
    /// IPv6 address.
    address: [u8; 16],
    /// Scope of the address.
    scope_id: u32,
}

/// Value of the `family` field of [`SockAddrIn6`].
const AF_INET6: u16 = 10;

/// Response to send to a user of the interface, as returned by the functions of [`Tcp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Public key of the user that has sent the request.
    pub requester: [u8; 32],
    /// Identifier of the request.
    pub id: u32,
    /// The response, already encoded.
    pub message: Vec<u8>,
}

/// Error returned when a message sent on the `tcp` interface is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidMessage;

impl Tcp {
    /// Initializes a new [`Tcp`] with no user.
    pub fn new() -> Self {
        Tcp {
            users: hashbrown::HashMap::default(),
            receive_buffer: vec![0; 65536].into_boxed_slice(),
        }
    }

    /// Must be called when a user of the interface is destroyed. Closes all the connections of this
    /// user and forgets about its requests.
    pub fn user_terminated(&mut self, user: &[u8; 32]) {
        self.users.remove(user);
    }

    /// Must be called when a user sends a request on the interface.
    ///
    /// Returns the response to this request, if it can be answered immediately. Otherwise, the
    /// response will later be returned by [`Tcp::on_ready`] or [`Tcp::notification`].
    pub fn request(
        &mut self,
        sender: [u8; 32],
        id: u32,
        message: &[u8],
    ) -> Result<Option<Vec<u8>>, InvalidMessage> {
        let user = self.users.entry(sender).or_default();
        let mut response = Vec::new();

        if let Ok(tcp::ConnectRequest {
            tag: (),
            remote_address,
            remote_port,
        }) = tcp::ConnectRequest::decode(message)
        {
            let remote = SockAddrIn6 {
                family: AF_INET6,
                port: u16::try_from(remote_port)
                    .unwrap_or_else(|_| unreachable!())
                    .to_be_bytes(),
                flow_info: 0,
                address: match remote_address {
                    tcp::ConnectRequestRemoteAddress::Ipv4Address(tcp::Ipv4Address(
                        [a, b, c, d],
                    )) => [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d],
                    tcp::ConnectRequestRemoteAddress::Ipv6Address(tcp::Ipv6Address(address)) => {
                        address
                    }
                },
                scope_id: 0,
            };
            // SAFETY: creating a socket doesn't affect the memory of this program.
            let socket = unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::socket,
                    usize::from(AF_INET6),
                    1usize | 0o4000 | 0o2000000, // SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC
                    0usize
                )
            }
            .and_then(|fd| {
                let fd = i32::try_from(fd).unwrap_or_else(|_| unreachable!());
                // SAFETY: `fd` is a newly-created file descriptor that nothing else owns.
                let socket = unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
                for (level, option, value) in [
                    // Allow IPv4 addresses as well.
                    (41usize, 26usize, 0i32), // IPPROTO_IPV6, IPV6_V6ONLY
                    // Programs are expected to send entire messages at once. Delaying the small ones
                    // would only make everything slower.
                    (6, 1, 1), // IPPROTO_TCP, TCP_NODELAY
                ] {
                    // SAFETY: `value` is a valid buffer of the given length.
                    unsafe {
                        syscalls::syscall!(
                            syscalls::Sysno::setsockopt,
                            socket.as_raw_fd(),
                            level,
                            option,
                            &raw const value,
                            size_of::<i32>()
                        )
                    }?;
                }
                // SAFETY: `remote` is a valid buffer of the given length.
                match unsafe {
                    syscalls::syscall!(
                        syscalls::Sysno::connect,
                        socket.as_raw_fd(),
                        &raw const remote,
                        size_of::<SockAddrIn6>()
                    )
                } {
                    Ok(_) | Err(syscalls::Errno::EINPROGRESS) => Ok(socket),
                    Err(err) => Err(err),
                }
            });
            match socket {
                Ok(socket) => {
                    user.connections.insert(
                        user.next_connection_id,
                        Connection {
                            socket,
                            connecting: Some(id),
                            receive_requests: VecDeque::new(),
                            send_requests: VecDeque::new(),
                            finish_sending: false,
                            failed: false,
                        },
                    );
                    user.next_connection_id += 1;
                    return Ok(None);
                }
                Err(err) => tcp::ConnectResponse::ConnectFailure(tcp::ConnectFailure {
                    tag: (),
                    reason: connect_failure_reason(err),
                })
                .encode_into(|bytes| response.extend_from_slice(bytes)),
            }
        } else if let Ok(tcp::ReceiveRequest {
            tag: (),
            connection: tcp::Connection(connection_id),
        }) = tcp::ReceiveRequest::decode(message)
        {
            if let Some(connection) = user
                .connections
                .get_mut(&connection_id)
                .filter(|connection| connection.connecting.is_none())
            {
                // This is also the case if the connection has failed, as there might still be some
                // data to return. The socket is then always ready.
                connection.receive_requests.push_back(id);
                return Ok(None);
            }
            tcp::ConnectionLost { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(tcp::SendRequest {
            tag: (),
            connection: tcp::Connection(connection_id),
            data,
        }) = tcp::SendRequest::decode(message)
        {
            if let Some(connection) =
                user.connections
                    .get_mut(&connection_id)
                    .filter(|connection| {
                        connection.connecting.is_none()
                            && !connection.finish_sending
                            && !connection.failed
                    })
            {
                connection.send_requests.push_back(SendRequest {
                    id,
                    data: data.to_vec(),
                    written: 0,
                });
                return Ok(None);
            }
            tcp::ConnectionLost { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
        } else {
            return Err(InvalidMessage);
        }

        Ok(Some(response))
    }

    /// Must be called when a user sends a notification on the interface.
    ///
    /// Returns the responses to requests that this notification has caused to be answered, in no
    /// particular order.
    pub fn notification(
        &mut self,
        sender: [u8; 32],
        message: &[u8],
    ) -> Result<Vec<Response>, InvalidMessage> {
        let user = self.users.entry(sender).or_default();

        if let Ok(tcp::FinishSendingNotification {
            tag: (),
            connection: tcp::Connection(connection_id),
        }) = tcp::FinishSendingNotification::decode(message)
        {
            if let Some(connection) = user
                .connections
                .get_mut(&connection_id)
                .filter(|connection| connection.connecting.is_none() && !connection.finish_sending)
            {
                connection.finish_sending = true;
                // Otherwise, this is done once everything has been sent.
                if connection.send_requests.is_empty() {
                    shutdown_write(&connection.socket);
                }
            }
            Ok(Vec::new())
        } else if let Ok(tcp::CloseNotification {
            tag: (),
            connection: tcp::Connection(connection_id),
        }) = tcp::CloseNotification::decode(message)
        {
            // The identifier of a connection that isn't open yet can only have been guessed.
            if user
                .connections
                .get(&connection_id)
                .is_none_or(|connection| connection.connecting.is_some())
            {
                return Ok(Vec::new());
            }
            let Some(connection) = user.connections.remove(&connection_id) else {
                unreachable!()
            };
            let mut response = Vec::new();
            tcp::ConnectionLost { tag: () }.encode_into(|bytes| response.extend_from_slice(bytes));
            Ok(connection
                .receive_requests
                .into_iter()
                .chain(
                    connection
                        .send_requests
                        .into_iter()
                        .map(|request| request.id),
                )
                .map(|id| Response {
                    requester: sender,
                    id,
                    message: response.clone(),
                })
                .collect::<Vec<_>>())
        } else {
            Err(InvalidMessage)
        }
    }

    /// Returns the sockets that must be polled, in no particular order. This only includes the
    /// connections that a request is waiting for.
    pub fn sockets_to_poll_unordered(&self) -> impl Iterator<Item = SocketToPoll> {
        self.users
            .iter()
            .flat_map(|(user, User { connections, .. })| {
                connections
                    .iter()
                    .filter_map(|(connection_id, connection)| {
                        let readable = !connection.receive_requests.is_empty();
                        let writable =
                            connection.connecting.is_some() || !connection.send_requests.is_empty();
                        (readable || writable).then(|| SocketToPoll {
                            source: Source {
                                user: *user,
                                connection_id: *connection_id,
                            },
                            fd: connection.socket.as_raw_fd(),
                            readable,
                            writable,
                        })
                    })
            })
    }

    /// Makes as much progress as possible on the requests of the given connection, and returns the
    /// responses to the ones that are finished. The responses to the `receive-request`s are ordered,
    /// and so are the responses to the `send-request`s.
    ///
    /// Must be called when a socket returned by [`Tcp::sockets_to_poll_unordered`] is ready or has
    /// encountered an error, but can also be called at any time. Does nothing if the connection
    /// doesn't exist anymore.
    pub fn on_ready(&mut self, source: &Source) -> Vec<Response> {
        let mut responses = Vec::new();
        let Some(connections) = self
            .users
            .get_mut(&source.user)
            .map(|user| &mut user.connections)
        else {
            return responses;
        };
        let Some(connection) = connections.get_mut(&source.connection_id) else {
            return responses;
        };

        if let Some(id) = connection.connecting {
            let mut error = 0i32;
            let mut error_len = size_of::<i32>();
            // SAFETY: `error` and `error_len` are valid writable buffers of the given lengths.
            let outcome = unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::getsockopt,
                    connection.socket.as_raw_fd(),
                    1usize, // SOL_SOCKET
                    4usize, // SO_ERROR
                    &raw mut error,
                    &raw mut error_len
                )
            }
            .and_then(|_| match error {
                0 => Ok(()),
                error => Err(syscalls::Errno::new(error)),
            })
            .and_then(|()| {
                // The absence of error doesn't mean that the connection is open. Only the sockets that
                // are connected have a remote address.
                let mut remote = [0u8; size_of::<SockAddrIn6>()];
                let mut remote_len = remote.len();
                // SAFETY: `remote` and `remote_len` are valid writable buffers of the given lengths.
                unsafe {
                    syscalls::syscall!(
                        syscalls::Sysno::getpeername,
                        connection.socket.as_raw_fd(),
                        remote.as_mut_ptr(),
                        &raw mut remote_len
                    )
                }
            });
            let response = match outcome {
                Ok(_) => {
                    connection.connecting = None;
                    tcp::ConnectResponse::Connected(tcp::Connected {
                        tag: (),
                        connection: tcp::Connection(source.connection_id),
                    })
                }
                Err(syscalls::Errno::ENOTCONN) => return responses,
                Err(err) => {
                    connections.remove(&source.connection_id);
                    tcp::ConnectResponse::ConnectFailure(tcp::ConnectFailure {
                        tag: (),
                        reason: connect_failure_reason(err),
                    })
                }
            };
            let mut message = Vec::new();
            response.encode_into(|bytes| message.extend_from_slice(bytes));
            responses.push(Response {
                requester: source.user,
                id,
                message,
            });
            return responses;
        }

        // Send first, so that a failure is known when receiving. See below.
        while !connection.failed
            && let Some(request) = connection.send_requests.front_mut()
        {
            if let Some(remaining) = request
                .data
                .get(request.written..)
                .filter(|remaining| !remaining.is_empty())
            {
                // SAFETY: `remaining` is a valid buffer of the given length.
                match unsafe {
                    syscalls::syscall!(
                        syscalls::Sysno::sendto,
                        connection.socket.as_raw_fd(),
                        remaining.as_ptr(),
                        remaining.len(),
                        0x4000usize | 0x40, // MSG_NOSIGNAL | MSG_DONTWAIT
                        0usize,
                        0usize
                    )
                } {
                    Ok(written) => request.written += written,
                    Err(syscalls::Errno::EAGAIN) => break,
                    Err(syscalls::Errno::EINTR) => {}
                    Err(_) => connection.failed = true,
                }
                continue;
            }

            let mut message = Vec::new();
            tcp::SendResponse::Sent(tcp::Sent { tag: () })
                .encode_into(|bytes| message.extend_from_slice(bytes));
            responses.push(Response {
                requester: source.user,
                id: request.id,
                message,
            });
            connection.send_requests.pop_front();
            if connection.finish_sending && connection.send_requests.is_empty() {
                shutdown_write(&connection.socket);
            }
        }

        while let Some(id) = connection.receive_requests.front().copied() {
            // SAFETY: `receive_buffer` is a valid writable buffer of the given length.
            let response = match unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::recvfrom,
                    connection.socket.as_raw_fd(),
                    self.receive_buffer.as_mut_ptr(),
                    self.receive_buffer.len(),
                    0x40usize, // MSG_DONTWAIT
                    0usize,
                    0usize
                )
            } {
                // The kernel only reports a failure once, and then pretends that the remote has
                // finished sending.
                Ok(0) if connection.failed => {
                    tcp::ReceiveResponse::ConnectionLost(tcp::ConnectionLost { tag: () })
                }
                Ok(0) => tcp::ReceiveResponse::EndOfData(tcp::EndOfData { tag: () }),
                Ok(len) => tcp::ReceiveResponse::Received(tcp::Received {
                    tag: (),
                    data: &self.receive_buffer[..len],
                }),
                Err(syscalls::Errno::EAGAIN) if !connection.failed => break,
                Err(syscalls::Errno::EINTR) => continue,
                Err(_) => {
                    connection.failed = true;
                    tcp::ReceiveResponse::ConnectionLost(tcp::ConnectionLost { tag: () })
                }
            };
            let mut message = Vec::new();
            response.encode_into(|bytes| message.extend_from_slice(bytes));
            responses.push(Response {
                requester: source.user,
                id,
                message,
            });
            connection.receive_requests.pop_front();
        }

        if connection.failed {
            let mut message = Vec::new();
            tcp::ConnectionLost { tag: () }.encode_into(|bytes| message.extend_from_slice(bytes));
            responses.extend(connection.send_requests.drain(..).map(|request| Response {
                requester: source.user,
                id: request.id,
                message: message.clone(),
            }));
        }

        responses
    }
}

impl Default for Tcp {
    fn default() -> Self {
        Self::new()
    }
}

/// Converts an error returned by the kernel when opening a connection.
fn connect_failure_reason(err: syscalls::Errno) -> tcp::ConnectFailureReason {
    match err {
        syscalls::Errno::ECONNREFUSED => {
            tcp::ConnectFailureReason::ConnectionRefused(tcp::ConnectionRefused { tag: () })
        }
        // The kernel returns `EACCES` or `EPERM` for the addresses that a router prohibits, and
        // `EINVAL` for example for the link-local addresses, as it isn't known which network they
        // are on.
        syscalls::Errno::ENETUNREACH
        | syscalls::Errno::EHOSTUNREACH
        | syscalls::Errno::ENETDOWN
        | syscalls::Errno::EHOSTDOWN
        | syscalls::Errno::EADDRNOTAVAIL
        | syscalls::Errno::EACCES
        | syscalls::Errno::EPERM
        | syscalls::Errno::EINVAL => {
            tcp::ConnectFailureReason::Unreachable(tcp::Unreachable { tag: () })
        }
        syscalls::Errno::ETIMEDOUT => {
            tcp::ConnectFailureReason::TimedOut(tcp::TimedOut { tag: () })
        }
        err => {
            println!("Failed to open a TCP connection: {err}");
            tcp::ConnectFailureReason::OtherFailure(tcp::OtherFailure { tag: () })
        }
    }
}

/// Indicates to the remote that nothing more will be sent.
fn shutdown_write(socket: &OwnedFd) {
    // An error means that the connection has failed, which is detected by the next operation.
    // SAFETY: `shutdown` doesn't access the memory of this program.
    let _ = unsafe {
        syscalls::syscall!(
            syscalls::Sysno::shutdown,
            socket.as_raw_fd(),
            1usize // SHUT_WR
        )
    };
}

#[cfg(test)]
mod tests {
    use super::bindings::tcp;
    use alloc::{collections::BTreeMap, collections::VecDeque, vec, vec::Vec};
    use std::io::{Read as _, Write as _};

    /// Performs random operations on a [`super::Tcp`] that opens real connections on the loopback
    /// interface, and compares the outcome with a model of what is expected.
    #[test]
    fn fuzz() {
        /// Returns `len` bytes of the stream that is sent on every connection, starting at the given
        /// offset. The byte at offset `n` is `n % 251`.
        fn stream_bytes(start: u64, len: usize) -> Vec<u8> {
            (start..)
                .take(len)
                .map(|n| u8::try_from(n % 251).unwrap_or_else(|_| unreachable!()))
                .collect::<Vec<_>>()
        }

        /// Connection that has been opened, as seen by the test.
        struct ModelConnection {
            /// Other side of the connection. `None` if it has been aborted.
            peer: Option<std::net::TcpStream>,
            /// `receive-request`s that are waiting.
            receive_requests: VecDeque<u32>,
            /// `send-request`s that are waiting.
            send_requests: VecDeque<u32>,
            /// Number of bytes passed to `send-request`s, and read by the peer.
            sent: (u64, u64),
            /// Number of bytes written by the peer, and returned by `receive-request`s.
            received: (u64, u64),
            /// Whether a `finish-sending-notification` has been sent.
            finished: bool,
            /// Whether the peer has finished sending.
            peer_finished: bool,
            /// Whether a request has been answered with `connection-lost`.
            lost: bool,
        }

        let listeners = ["127.0.0.1:0", "[::1]:0"]
            .map(|address| std::net::TcpListener::bind(address).unwrap_or_else(|_| panic!()));
        // Port that nothing listens on, as the listener is immediately destroyed.
        let closed_port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap_or_else(|_| panic!())
            .port();

        let mut tcp = super::Tcp::new();
        // Indexed by user and identifier of the connection.
        let mut model = BTreeMap::<([u8; 32], u64), ModelConnection>::new();
        // Number of each kind of outcome, in order to make sure that they are all tested.
        let mut num_received = 0u32;
        let mut num_sent = 0u32;
        let mut num_ends = 0u32;
        let mut num_lost = 0u32;

        // State of the xorshift random number generator.
        let mut rng = 0x2545_f491_4f6c_dd1du64;

        for (step, id) in (0..10000u32).zip(1u32..) {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let random = rng;

            let sender = [u8::try_from(random % 3).unwrap_or_else(|_| unreachable!()); 32];
            // Connection to use. Doesn't exist from time to time.
            let connection_id = model
                .keys()
                .filter(|(user, _)| *user == sender && (random >> 8) % 16 != 0)
                .map(|(_, connection_id)| *connection_id)
                .min_by_key(|connection_id| {
                    connection_id.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (random >> 16)
                })
                .unwrap_or(u64::MAX);
            let num_connections = model.len();
            let mut entry = model.get_mut(&(sender, connection_id));
            let size = usize::try_from(match (random >> 48) % 4 {
                0 => 0,
                1 | 2 => (random >> 24) % 1000,
                _ => (random >> 24) % 300_000,
            })
            .unwrap_or_else(|_| unreachable!());

            let mut message = Vec::new();
            match (random >> 40) % 64 {
                0 => {
                    tcp.user_terminated(&sender);
                    model.retain(|(user, _), _| *user != sender);
                }
                1..=4 if num_connections < 20 => {
                    let ipv4 = (random >> 50) % 2 == 0;
                    let listener = &listeners[usize::from(!ipv4)];
                    let refused = ipv4 && (random >> 51) % 4 == 0;
                    let port = if refused {
                        closed_port
                    } else {
                        listener.local_addr().unwrap_or_else(|_| panic!()).port()
                    };
                    tcp::ConnectRequest {
                        tag: (),
                        remote_address: if ipv4 {
                            tcp::ConnectRequestRemoteAddress::Ipv4Address(tcp::Ipv4Address([
                                127, 0, 0, 1,
                            ]))
                        } else {
                            tcp::ConnectRequestRemoteAddress::Ipv6Address(tcp::Ipv6Address([
                                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                            ]))
                        },
                        remote_port: u64::from(port),
                    }
                    .encode_into(|bytes| message.extend_from_slice(bytes));
                    let response = match tcp.request(sender, id, &message) {
                        Ok(Some(response)) => response,
                        Ok(None) => {
                            // Connecting to the loopback interface is immediate.
                            let Some(socket) = tcp.sockets_to_poll_unordered().find(|socket| {
                                socket.source.user == sender
                                    && socket.writable
                                    && !model.contains_key(&(sender, socket.source.connection_id))
                            }) else {
                                panic!()
                            };
                            let responses = tcp.on_ready(&socket.source);
                            let [response] = &responses[..] else { panic!() };
                            assert_eq!((response.requester, response.id), (sender, id));
                            response.message.clone()
                        }
                        Err(_) => panic!(),
                    };
                    match tcp::ConnectResponse::decode(&response) {
                        Ok(tcp::ConnectResponse::Connected(connected)) => {
                            assert!(!refused);
                            let (peer, _) = listener.accept().unwrap_or_else(|_| panic!());
                            peer.set_nonblocking(true).unwrap_or_else(|_| panic!());
                            let previous = model.insert(
                                (sender, connected.connection.0),
                                ModelConnection {
                                    peer: Some(peer),
                                    receive_requests: VecDeque::new(),
                                    send_requests: VecDeque::new(),
                                    sent: (0, 0),
                                    received: (0, 0),
                                    finished: false,
                                    peer_finished: false,
                                    lost: false,
                                },
                            );
                            assert!(previous.is_none());
                        }
                        Ok(tcp::ConnectResponse::ConnectFailure(failure)) => {
                            assert!(refused);
                            assert!(matches!(
                                failure.reason,
                                tcp::ConnectFailureReason::ConnectionRefused(_)
                            ));
                        }
                        Err(_) => panic!(),
                    }
                }
                5..=14 => {
                    tcp::ReceiveRequest {
                        tag: (),
                        connection: tcp::Connection(connection_id),
                    }
                    .encode_into(|bytes| message.extend_from_slice(bytes));
                    match (tcp.request(sender, id, &message), &mut entry) {
                        (Ok(None), Some(connection)) => connection.receive_requests.push_back(id),
                        (Ok(Some(response)), None) => {
                            assert!(tcp::ConnectionLost::decode(&response).is_ok());
                        }
                        _ => panic!(),
                    }
                }
                15..=24 => {
                    let offset = entry.as_ref().map_or(0, |connection| connection.sent.0);
                    let data = stream_bytes(offset, size);
                    tcp::SendRequest {
                        tag: (),
                        connection: tcp::Connection(connection_id),
                        data: &data,
                    }
                    .encode_into(|bytes| message.extend_from_slice(bytes));
                    match (tcp.request(sender, id, &message), &mut entry) {
                        (Ok(None), Some(connection)) => {
                            assert!(!connection.finished);
                            connection.send_requests.push_back(id);
                            connection.sent.0 +=
                                u64::try_from(size).unwrap_or_else(|_| unreachable!());
                        }
                        (Ok(Some(response)), connection) => {
                            assert!(
                                connection
                                    .as_ref()
                                    .is_none_or(|c| c.finished || c.peer.is_none())
                            );
                            assert!(tcp::ConnectionLost::decode(&response).is_ok());
                        }
                        _ => panic!(),
                    }
                }
                25 => {
                    tcp::FinishSendingNotification {
                        tag: (),
                        connection: tcp::Connection(connection_id),
                    }
                    .encode_into(|bytes| message.extend_from_slice(bytes));
                    assert_eq!(tcp.notification(sender, &message), Ok(Vec::new()));
                    if let Some(connection) = &mut entry {
                        connection.finished = true;
                    }
                }
                26 => {
                    tcp::CloseNotification {
                        tag: (),
                        connection: tcp::Connection(connection_id),
                    }
                    .encode_into(|bytes| message.extend_from_slice(bytes));
                    let Ok(responses) = tcp.notification(sender, &message) else {
                        panic!()
                    };
                    let mut ids = Vec::new();
                    for response in responses {
                        assert_eq!(response.requester, sender);
                        assert!(tcp::ConnectionLost::decode(&response.message).is_ok());
                        ids.push(response.id);
                    }
                    let mut expected_ids = model
                        .remove(&(sender, connection_id))
                        .into_iter()
                        .flat_map(|c| c.receive_requests.into_iter().chain(c.send_requests))
                        .collect::<Vec<_>>();
                    ids.sort_unstable();
                    expected_ids.sort_unstable();
                    assert_eq!(ids, expected_ids);
                }
                27 => {
                    // Abort the connection. Destroying a socket that contains unread data, or that
                    // later receives some, resets the connection.
                    if let Some(connection) = &mut entry {
                        connection.peer = None;
                    }
                }
                28 => {
                    if let Some(connection) = &mut entry
                        && let Some(peer) = &connection.peer
                    {
                        // Fails if the connection has been aborted by the other side.
                        let _ = peer.shutdown(std::net::Shutdown::Write);
                        connection.peer_finished = true;
                    }
                }
                29..=38 => {
                    if let Some(connection) = &mut entry
                        && let Some(peer) = &mut connection.peer
                        && !connection.peer_finished
                    {
                        match peer.write(&stream_bytes(connection.received.0, size)) {
                            Ok(written) => {
                                connection.received.0 +=
                                    u64::try_from(written).unwrap_or_else(|_| unreachable!());
                            }
                            Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock),
                        }
                    }
                }
                39..=48 => {
                    if let Some(connection) = &mut entry
                        && let Some(peer) = &mut connection.peer
                    {
                        let mut buffer = vec![0; size.max(1)];
                        match peer.read(&mut buffer) {
                            Ok(0) => {
                                assert!(connection.finished && connection.send_requests.is_empty());
                                assert_eq!(connection.sent.0, connection.sent.1);
                            }
                            Ok(len) => {
                                assert!(buffer[..len] == stream_bytes(connection.sent.1, len)[..]);
                                connection.sent.1 +=
                                    u64::try_from(len).unwrap_or_else(|_| unreachable!());
                                assert!(connection.sent.1 <= connection.sent.0);
                            }
                            Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock),
                        }
                    }
                }
                _ => {
                    // Notify of all the sockets, including the ones that aren't ready.
                    let sockets = tcp.sockets_to_poll_unordered().collect::<Vec<_>>();
                    assert_eq!(
                        sockets.len(),
                        model
                            .values()
                            .filter(|c| {
                                !c.receive_requests.is_empty() || !c.send_requests.is_empty()
                            })
                            .count()
                    );
                    for socket in sockets {
                        let Some(connection) =
                            model.get_mut(&(socket.source.user, socket.source.connection_id))
                        else {
                            panic!()
                        };
                        assert_eq!(socket.readable, !connection.receive_requests.is_empty());
                        assert_eq!(socket.writable, !connection.send_requests.is_empty());
                        for response in tcp.on_ready(&socket.source) {
                            assert_eq!(response.requester, socket.source.user);
                            if connection.receive_requests.front() == Some(&response.id) {
                                connection.receive_requests.pop_front();
                                match tcp::ReceiveResponse::decode(&response.message) {
                                    Ok(tcp::ReceiveResponse::Received(received)) => {
                                        assert!(!received.data.is_empty());
                                        assert!(
                                            received.data
                                                == stream_bytes(
                                                    connection.received.1,
                                                    received.data.len()
                                                )
                                        );
                                        connection.received.1 += u64::try_from(received.data.len())
                                            .unwrap_or_else(|_| unreachable!());
                                        assert!(connection.received.1 <= connection.received.0);
                                        num_received += 1;
                                    }
                                    Ok(tcp::ReceiveResponse::EndOfData(_)) => {
                                        assert!(
                                            connection.peer_finished || connection.peer.is_none()
                                        );
                                        assert_eq!(connection.received.0, connection.received.1);
                                        assert!(!connection.lost);
                                        num_ends += 1;
                                    }
                                    Ok(tcp::ReceiveResponse::ConnectionLost(_)) => {
                                        assert!(connection.peer.is_none());
                                        connection.lost = true;
                                        num_lost += 1;
                                    }
                                    Err(_) => panic!(),
                                }
                            } else {
                                assert_eq!(connection.send_requests.pop_front(), Some(response.id));
                                match tcp::SendResponse::decode(&response.message) {
                                    Ok(tcp::SendResponse::Sent(_)) => num_sent += 1,
                                    Ok(tcp::SendResponse::ConnectionLost(_)) => {
                                        assert!(connection.peer.is_none());
                                        connection.lost = true;
                                        num_lost += 1;
                                    }
                                    Err(_) => panic!(),
                                }
                            }
                        }
                    }
                }
            }

            // From time to time, let one connection transfer everything, and check that nothing is
            // missing.
            if step % 500 == 499
                && let Some((key, connection)) = model
                    .iter_mut()
                    .find(|(_, connection)| connection.peer.is_some())
            {
                let source = super::Source {
                    user: key.0,
                    connection_id: key.1,
                };
                let deadline = std::time::Instant::now() + core::time::Duration::from_secs(20);
                while !connection.send_requests.is_empty() || connection.sent.0 != connection.sent.1
                {
                    assert!(std::time::Instant::now() < deadline);
                    let Some(peer) = &mut connection.peer else {
                        unreachable!()
                    };
                    let mut buffer = vec![0; 65536];
                    if let Ok(len) = peer.read(&mut buffer) {
                        assert_ne!(len, 0);
                        assert!(buffer[..len] == stream_bytes(connection.sent.1, len)[..]);
                        connection.sent.1 += u64::try_from(len).unwrap_or_else(|_| unreachable!());
                    }
                    for response in tcp.on_ready(&source) {
                        if connection.send_requests.front() == Some(&response.id) {
                            assert!(tcp::Sent::decode(&response.message).is_ok());
                            connection.send_requests.pop_front();
                        } else {
                            assert_eq!(connection.receive_requests.pop_front(), Some(response.id));
                            if let Ok(received) = tcp::Received::decode(&response.message) {
                                connection.received.1 += u64::try_from(received.data.len())
                                    .unwrap_or_else(|_| unreachable!());
                            }
                        }
                    }
                }
            }
        }

        assert!(num_received > 100 && num_sent > 100 && num_ends > 10 && num_lost > 10);
    }
}
