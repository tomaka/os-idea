//! Native implementation of the `udp` interface.
//!
//! Each port bound by a program corresponds to a dual-stack IPv6 UDP socket, which also sends
//! and receives IPv4 datagrams by using IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`).
//!
//! Datagrams are only read from a socket when a program is waiting for one. Until then, they
//! stay in the receive buffer of the socket, and the kernel drops new datagrams when that buffer
//! is full. This guarantees that a program that doesn't read its datagrams can't make `init`
//! use an unbounded amount of memory.
//!
//! The [`Udp`] struct doesn't interact with the executor. The user is expected to pass to it
//! the events of the `udp` interface, to send the responses that it returns, and to call
//! [`Udp::on_readable`] when one of the sockets returned by [`Udp::sockets_to_poll_unordered`]
//! is readable.

use alloc::{boxed::Box, collections::VecDeque, vec, vec::Vec};
use std::os::fd::AsRawFd as _;

pub mod bindings {
    interface_bindings::interface_bindings_definitions_only!("../interfaces/udp.cddl");
}

use bindings::udp;

/// State of the native implementation of the `udp` interface.
pub struct Udp {
    /// Ports that are currently bound, indexed by port number.
    ports: hashbrown::HashMap<u16, Port, fnv::FnvBuildHasher>,
    /// For each user of the interface, the identifiers of the `next-incoming-request`s that
    /// haven't been answered yet, from the oldest to the newest.
    users: hashbrown::HashMap<[u8; 32], VecDeque<u32>, fnv::FnvBuildHasher>,
    /// Buffer that datagrams are read into. Large enough to contain any UDP datagram.
    receive_buffer: Box<[u8]>,
}

/// Port that is currently bound.
struct Port {
    /// Socket bound to this port.
    socket: std::os::fd::OwnedFd,
    /// Public key of the user that has bound this port.
    owner: [u8; 32],
    /// Identifiers of the `next-incoming-on-port-request`s sent by the owner on this port and
    /// that haven't been answered yet, from the oldest to the newest.
    pending_requests: VecDeque<u32>,
}

/// Mirror of the `sockaddr_in6` structure of the Linux kernel.
#[repr(C)]
#[derive(Default)]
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

/// Mirror of the `iovec` structure of the Linux kernel.
#[repr(C)]
struct IoVec {
    /// Pointer to the buffer.
    base: *mut u8,
    /// Length of the buffer in bytes.
    len: usize,
}

/// Mirror of the `user_msghdr` structure of the Linux kernel, on 64-bit platforms.
#[repr(C)]
struct MsgHdr {
    /// Pointer to the source address of the datagram.
    name: *mut SockAddrIn6,
    /// Size of what `name` points to, in bytes.
    name_len: usize,
    /// Pointer to the list of buffers to write the datagram to.
    buffers: *mut IoVec,
    /// Number of elements in `buffers`.
    num_buffers: usize,
    /// Pointer to the additional information about the datagram.
    control: *mut PacketInfo,
    /// Size of what `control` points to, in bytes. The kernel replaces it with what it has written.
    control_len: usize,
    /// Flags written by the kernel.
    flags: usize,
}

/// Mirror of a `cmsghdr` structure of the Linux kernel followed with an `in6_pktinfo` structure, on
/// 64-bit platforms.
#[repr(C)]
#[derive(Default)]
struct PacketInfo {
    /// Size of the two structures, in bytes.
    len: usize,
    /// Always `IPPROTO_IPV6`.
    level: i32,
    /// Always `IPV6_PKTINFO`.
    ty: i32,
    /// Destination address of the datagram.
    address: [u8; 16],
    /// Index of the network interface that the datagram has been received on.
    interface_index: u32,
    /// Alignment of the structures.
    padding: u32,
}

/// Mirror of the `ipv6_mreq` structure of the Linux kernel.
#[repr(C)]
struct Ipv6Mreq {
    /// Address of the multicast group.
    group: [u8; 16],
    /// Index of the network interface.
    interface_index: u32,
}

/// Value of the `family` field of [`SockAddrIn6`].
const AF_INET6: u16 = 10;

/// Response to send to a user of the interface, as returned by the functions of [`Udp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Public key of the user that has sent the request.
    pub requester: [u8; 32],
    /// Identifier of the request.
    pub id: u32,
    /// The response, already encoded.
    pub message: Vec<u8>,
}

/// Error returned when a message sent on the `udp` interface is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidMessage;

impl Udp {
    /// Initializes a new [`Udp`] with no port bound and no user.
    pub fn new() -> Self {
        Udp {
            ports: hashbrown::HashMap::default(),
            users: hashbrown::HashMap::default(),
            receive_buffer: vec![0; 65536].into_boxed_slice(),
        }
    }

    /// Must be called when a new user of the interface is created.
    pub fn user_connected(&mut self, user: [u8; 32]) {
        self.users.insert(user, VecDeque::new());
    }

    /// Must be called when a user of the interface is destroyed. Unbinds all the ports of this
    /// user and forgets about its requests.
    pub fn user_terminated(&mut self, user: &[u8; 32]) {
        self.users.remove(user);
        self.ports.retain(|_, port| port.owner != *user);
    }

    /// Must be called when a user sends a request on the interface.
    ///
    /// Returns the response to this request, if it can be answered immediately. Otherwise, the
    /// response will later be returned by [`Udp::on_readable`] or [`Udp::notification`].
    ///
    /// `machine_public_key` is the public key of the machine that this program runs on, or `None` if
    /// it isn't known, in which case it isn't possible to bind any port.
    pub fn request(
        &mut self,
        machine_public_key: Option<&[u8; 32]>,
        sender: [u8; 32],
        id: u32,
        message: &[u8],
    ) -> Result<Option<Vec<u8>>, InvalidMessage> {
        let mut response = Vec::new();

        if let Ok(udp::BindRequest {
            tag: (),
            machine_public_key: requested_machine,
            local_port,
        }) = udp::BindRequest::decode(message)
        {
            let local_port = u16::try_from(local_port).unwrap_or_else(|_| unreachable!());
            if machine_public_key != Some(&requested_machine) {
                udp::BindResponse::UnknownMachine(udp::UnknownMachine { tag: () })
            } else if !self.ports.contains_key(&local_port)
                && self.bind(sender, local_port).is_some()
            {
                udp::BindResponse::Bound(udp::Bound { tag: () })
            } else {
                udp::BindResponse::PortInUse(udp::PortInUse { tag: () })
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(udp::BindAnyRequest {
            tag: (),
            machine_public_key: requested_machine,
        }) = udp::BindAnyRequest::decode(message)
        {
            if machine_public_key != Some(&requested_machine) {
                udp::BindAnyResponse::UnknownMachine(udp::UnknownMachine { tag: () })
            } else if let Some(local_port) = self.bind(sender, 0) {
                udp::BindAnyResponse::BoundAny(udp::BoundAny {
                    tag: (),
                    local_port: u64::from(local_port),
                })
            } else {
                udp::BindAnyResponse::NoPortAvailable(udp::NoPortAvailable { tag: () })
            }
            .encode_into(|bytes| response.extend_from_slice(bytes));
        } else if let Ok(udp::NextIncomingRequest { tag: () }) =
            udp::NextIncomingRequest::decode(message)
        {
            self.users.entry(sender).or_default().push_back(id);
            return Ok(None);
        } else if let Ok(udp::NextIncomingOnPortRequest {
            tag: (),
            local_port,
        }) = udp::NextIncomingOnPortRequest::decode(message)
        {
            let local_port = u16::try_from(local_port).unwrap_or_else(|_| unreachable!());
            match self.ports.get_mut(&local_port) {
                Some(port) if port.owner == sender => {
                    port.pending_requests.push_back(id);
                    return Ok(None);
                }
                _ => udp::PortNotBound { tag: () }
                    .encode_into(|bytes| response.extend_from_slice(bytes)),
            }
        } else if let Ok(udp::JoinIpv6MulticastRequest {
            tag: (),
            local_port,
            group_address,
        }) = udp::JoinIpv6MulticastRequest::decode(message)
        {
            let local_port = u16::try_from(local_port).unwrap_or_else(|_| unreachable!());
            let mut success = false;
            if group_address.starts_with(&[0xff, 0x02])
                && let Some(port) = self
                    .ports
                    .get(&local_port)
                    .filter(|port| port.owner == sender)
            {
                for interface_index in network_interfaces_unordered() {
                    let membership = Ipv6Mreq {
                        group: group_address,
                        interface_index,
                    };
                    // SAFETY: `membership` is a valid buffer of the given length.
                    let result = unsafe {
                        syscalls::syscall!(
                            syscalls::Sysno::setsockopt,
                            port.socket.as_raw_fd(),
                            41usize, // IPPROTO_IPV6
                            20usize, // IPV6_ADD_MEMBERSHIP
                            &raw const membership,
                            size_of::<Ipv6Mreq>()
                        )
                    };
                    // `EADDRINUSE` indicates that the socket is already in this group.
                    success |= matches!(result, Ok(_) | Err(syscalls::Errno::EADDRINUSE));
                }
            }
            udp::JoinIpv6MulticastResponse { tag: (), success }
                .encode_into(|bytes| response.extend_from_slice(bytes));
        } else {
            return Err(InvalidMessage);
        }

        Ok(Some(response))
    }

    /// Must be called when a user sends a notification on the interface.
    ///
    /// Returns the responses to requests that this notification has caused to be answered, in
    /// no particular order.
    pub fn notification(
        &mut self,
        sender: [u8; 32],
        message: &[u8],
    ) -> Result<Vec<Response>, InvalidMessage> {
        let (local_port, address, network, remote_port, payload) =
            if let Ok(udp::UnbindNotification {
                tag: (),
                local_port,
            }) = udp::UnbindNotification::decode(message)
            {
                let local_port = u16::try_from(local_port).unwrap_or_else(|_| unreachable!());
                if !self
                    .ports
                    .get(&local_port)
                    .is_some_and(|port| port.owner == sender)
                {
                    return Ok(Vec::new());
                }
                let Some(port) = self.ports.remove(&local_port) else {
                    unreachable!()
                };
                let mut response = Vec::new();
                udp::PortNotBound { tag: () }
                    .encode_into(|bytes| response.extend_from_slice(bytes));
                return Ok(port
                    .pending_requests
                    .into_iter()
                    .map(|id| Response {
                        requester: sender,
                        id,
                        message: response.clone(),
                    })
                    .collect::<Vec<_>>());
            } else if let Ok(message) = udp::UdpIpv6Message::decode(message) {
                (
                    message.local_port,
                    message.remote_address,
                    u32::try_from(message.remote_network).unwrap_or_else(|_| unreachable!()),
                    message.remote_port,
                    message.payload,
                )
            } else if let Ok(message) = udp::UdpIpv4Message::decode(message) {
                let [a, b, c, d] = message.remote_address;
                (
                    message.local_port,
                    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d],
                    0,
                    message.remote_port,
                    message.payload,
                )
            } else {
                return Err(InvalidMessage);
            };

        let local_port = u16::try_from(local_port).unwrap_or_else(|_| unreachable!());
        let remote_port = u16::try_from(remote_port).unwrap_or_else(|_| unreachable!());
        let Some(port) = self
            .ports
            .get(&local_port)
            .filter(|port| port.owner == sender)
        else {
            return Ok(Vec::new());
        };

        let networks = if address.starts_with(&[0xff, 0x02]) && network == 0 {
            network_interfaces_unordered()
        } else {
            vec![network]
        };
        // The kernel ignores the scope of the addresses that aren't specific to a network.
        for scope_id in networks {
            let remote = SockAddrIn6 {
                family: AF_INET6,
                port: remote_port.to_be_bytes(),
                flow_info: 0,
                address,
                scope_id,
            };
            // Errors, such as a full send buffer, an unreachable network, or a remote port equal to
            // 0, are ignored, as UDP doesn't guarantee the delivery of datagrams anyway.
            // SAFETY: `payload` and `remote` are valid buffers of the given lengths.
            let _ = unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::sendto,
                    port.socket.as_raw_fd(),
                    payload.as_ptr(),
                    payload.len(),
                    0x40usize, // MSG_DONTWAIT
                    &raw const remote,
                    size_of::<SockAddrIn6>()
                )
            };
        }
        Ok(Vec::new())
    }

    /// Returns the ports, and the file descriptors of their sockets, that must be polled for
    /// readability, in no particular order. This only includes the ports that a request is
    /// waiting for.
    pub fn sockets_to_poll_unordered(&self) -> impl Iterator<Item = (u16, i32)> {
        self.ports
            .iter()
            .filter(|(_, port)| {
                !port.pending_requests.is_empty()
                    || self
                        .users
                        .get(&port.owner)
                        .is_some_and(|requests| !requests.is_empty())
            })
            .map(|(port_number, port)| (*port_number, port.socket.as_raw_fd()))
    }

    /// Reads one datagram from the socket of the given port, if any is available and if a
    /// request is waiting for it, and returns the response to this request.
    ///
    /// The oldest `next-incoming-on-port-request` on this port is answered in priority, and the
    /// oldest `next-incoming-request` of the owner of the port otherwise.
    ///
    /// Must be called when a socket returned by [`Udp::sockets_to_poll_unordered`] is readable,
    /// but can also be called at any time. Does nothing if the port isn't bound.
    pub fn on_readable(&mut self, local_port: u16) -> Option<Response> {
        let port = self.ports.get_mut(&local_port)?;
        let user_requests = self.users.get_mut(&port.owner);
        if port.pending_requests.is_empty()
            && user_requests
                .as_ref()
                .is_none_or(|requests| requests.is_empty())
        {
            return None;
        }

        let mut remote = SockAddrIn6::default();
        let mut packet_info = PacketInfo::default();
        let mut buffer = IoVec {
            base: self.receive_buffer.as_mut_ptr(),
            len: self.receive_buffer.len(),
        };
        let mut header = MsgHdr {
            name: &raw mut remote,
            name_len: size_of::<SockAddrIn6>(),
            buffers: &raw mut buffer,
            num_buffers: 1,
            control: &raw mut packet_info,
            control_len: size_of::<PacketInfo>(),
            flags: 0,
        };
        // SAFETY: `header` is valid and contains pointers to valid writable buffers of the given
        // lengths.
        let Ok(payload_len) = (unsafe {
            syscalls::syscall!(
                syscalls::Sysno::recvmsg,
                port.socket.as_raw_fd(),
                &raw mut header,
                0x40usize // MSG_DONTWAIT
            )
        }) else {
            // Most likely `EAGAIN`, if no datagram is available. Other errors, such as pending
            // ICMP errors, are ignored.
            return None;
        };
        let payload = &self.receive_buffer[..payload_len];

        let id = match port.pending_requests.pop_front() {
            Some(id) => id,
            None => user_requests
                .and_then(|requests| requests.pop_front())
                .unwrap_or_else(|| unreachable!()),
        };

        let mut message = Vec::new();
        let remote_port = u64::from(u16::from_be_bytes(remote.port));
        match remote.address {
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d] => udp::UdpIpv4Message {
                tag: (),
                local_port: u64::from(local_port),
                remote_address: [a, b, c, d],
                remote_port,
                payload,
            }
            .encode_into(|bytes| message.extend_from_slice(bytes)),
            remote_address => udp::UdpIpv6Message {
                tag: (),
                local_port: u64::from(local_port),
                remote_address,
                remote_network: u64::from(packet_info.interface_index),
                remote_port,
                payload,
            }
            .encode_into(|bytes| message.extend_from_slice(bytes)),
        }

        Some(Response {
            requester: port.owner,
            id,
            message,
        })
    }

    /// Opens a socket bound to the given port, or to any free port if `local_port` is 0, and
    /// marks this port as owned by `owner`. Returns the port number, or `None` if the port is
    /// already in use or if opening the socket fails.
    fn bind(&mut self, owner: [u8; 32], local_port: u16) -> Option<u16> {
        // SAFETY: creating a socket doesn't affect the memory of this program.
        let socket = match unsafe {
            syscalls::syscall!(
                syscalls::Sysno::socket,
                usize::from(AF_INET6),
                2usize | 0o4000 | 0o2000000, // SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC
                0usize
            )
        } {
            Ok(fd) => {
                let fd = i32::try_from(fd).unwrap_or_else(|_| unreachable!());
                // SAFETY: `fd` is a newly-created file descriptor that nothing else owns.
                unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) }
            }
            Err(err) => {
                println!("Failed to create a UDP socket: {err}");
                return None;
            }
        };

        // Accept IPv4 datagrams as well.
        let v6_only = 0i32;
        // SAFETY: `v6_only` is a valid buffer of the given length.
        if let Err(err) = unsafe {
            syscalls::syscall!(
                syscalls::Sysno::setsockopt,
                socket.as_raw_fd(),
                41usize, // IPPROTO_IPV6
                26usize, // IPV6_V6ONLY
                &raw const v6_only,
                size_of::<i32>()
            )
        } {
            println!("Failed to make a UDP socket dual-stack: {err}");
            return None;
        }

        // By default, a socket receives the datagrams of all the multicast groups that any socket of
        // the machine has joined.
        let multicast_all = 0i32;
        // SAFETY: `multicast_all` is a valid buffer of the given length.
        if let Err(err) = unsafe {
            syscalls::syscall!(
                syscalls::Sysno::setsockopt,
                socket.as_raw_fd(),
                41usize, // IPPROTO_IPV6
                29usize, // IPV6_MULTICAST_ALL
                &raw const multicast_all,
                size_of::<i32>()
            )
        } {
            println!("Failed to restrict the multicast groups of a UDP socket: {err}");
            return None;
        }

        // Receive the network interface of each datagram, see `PacketInfo`.
        let receive_packet_info = 1i32;
        // SAFETY: `receive_packet_info` is a valid buffer of the given length.
        if let Err(err) = unsafe {
            syscalls::syscall!(
                syscalls::Sysno::setsockopt,
                socket.as_raw_fd(),
                41usize, // IPPROTO_IPV6
                49usize, // IPV6_RECVPKTINFO
                &raw const receive_packet_info,
                size_of::<i32>()
            )
        } {
            println!("Failed to configure a UDP socket: {err}");
            return None;
        }

        let mut address = SockAddrIn6 {
            family: AF_INET6,
            port: local_port.to_be_bytes(),
            ..SockAddrIn6::default()
        };
        // SAFETY: `address` is a valid buffer of the given length.
        match unsafe {
            syscalls::syscall!(
                syscalls::Sysno::bind,
                socket.as_raw_fd(),
                &raw const address,
                size_of::<SockAddrIn6>()
            )
        } {
            Ok(_) => {}
            Err(syscalls::Errno::EADDRINUSE) => return None,
            Err(err) => {
                println!("Failed to bind a UDP socket: {err}");
                return None;
            }
        }

        // Read back the port, in case the kernel has chosen it.
        let mut address_len = size_of::<SockAddrIn6>();
        // SAFETY: `address` and `address_len` are valid writable buffers of the given lengths.
        if let Err(err) = unsafe {
            syscalls::syscall!(
                syscalls::Sysno::getsockname,
                socket.as_raw_fd(),
                &raw mut address,
                &raw mut address_len
            )
        } {
            println!("Failed to get the port of a UDP socket: {err}");
            return None;
        }
        let local_port = u16::from_be_bytes(address.port);

        self.ports.insert(
            local_port,
            Port {
                socket,
                owner,
                pending_requests: VecDeque::new(),
            },
        );
        Some(local_port)
    }
}

/// Returns the indices of the network interfaces that have a link-local IPv6 address, in no particular
/// order. This doesn't include the loopback interface.
///
/// Requires `/proc` to be mounted. If it isn't, the list is empty.
fn network_interfaces_unordered() -> Vec<u32> {
    // Each line contains the address as 32 hexadecimal digits, then the index of the interface in
    // hexadecimal, and other fields.
    let mut interfaces = std::fs::read_to_string("/proc/net/if_inet6")
        .unwrap_or_default()
        .lines()
        .filter(|line| line.starts_with("fe80"))
        .filter_map(|line| u32::from_str_radix(line.split_whitespace().nth(1)?, 16).ok())
        .collect::<Vec<_>>();
    interfaces.sort_unstable();
    interfaces.dedup();
    interfaces
}

impl Default for Udp {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::bindings::udp;
    use alloc::{collections::VecDeque, vec::Vec};

    /// Performs random operations on a [`super::Udp`] using real sockets on the loopback
    /// interface, and compares the outcome with a model of what is expected.
    #[test]
    fn fuzz() {
        let mut udp = super::Udp::new();

        // State of the xorshift random number generator.
        let mut rng = 0x2545_f491_4f6c_dd1du64;

        // For each port bound in `udp`: its owner, the `next-incoming-on-port-request`s waiting
        // on it, and the datagrams sent to it that haven't been delivered yet as
        // `(payload, remote is IPv4, remote port, sent to a multicast group)`.
        let mut model_ports = hashbrown::HashMap::<
            u16,
            (
                [u8; 32],
                VecDeque<u32>,
                VecDeque<(Vec<u8>, bool, u16, bool)>,
            ),
            fnv::FnvBuildHasher,
        >::default();
        // For each user, its `next-incoming-request`s waiting for a datagram.
        let mut model_users =
            hashbrown::HashMap::<[u8; 32], VecDeque<u32>, fnv::FnvBuildHasher>::default();
        for user in 0..3u8 {
            udp.user_connected([user; 32]);
            model_users.insert([user; 32], VecDeque::new());
        }

        // For each port bound in `udp`, the last byte of the addresses `ff02::4d00:x` of the
        // multicast groups that it has joined.
        let mut model_groups = hashbrown::HashMap::<u16, Vec<u8>, fnv::FnvBuildHasher>::default();
        // Multicast requires the machine that runs the test to be connected to a network.
        let mut multicast_available = None::<bool>;

        let mut next_payload = 0u64;

        // The last steps only deliver the datagrams that are still in flight.
        for (step, id) in (0..10000).zip(1u32..) {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let random = rng;

            let sender = [u8::try_from(random % 3).unwrap_or_else(|_| unreachable!()); 32];
            // Ports chosen by the test are taken in a small range, in order to often hit ports
            // that are already bound, and below the range of ephemeral ports chosen by the kernel.
            let chosen_port =
                21000 + u16::try_from((random >> 8) % 12).unwrap_or_else(|_| unreachable!());
            // Port bound in `udp`, if any.
            let bound_port = model_ports.keys().copied().min_by_key(|port| {
                u64::from(*port).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (random >> 16)
            });

            // Most of the time, the machine is known and is the right one.
            let known_machine = ((random >> 57) % 16 != 0).then_some(&[0xaa; 32]);
            let machine = if (random >> 54) % 8 == 0 { 0xab } else { 0xaa };

            let operation = if step < 9500 { (random >> 40) % 9 } else { 8 };
            match operation {
                0 => {
                    udp.user_terminated(&sender);
                    model_ports.retain(|_, (owner, _, _)| *owner != sender);
                    model_groups.retain(|port, _| model_ports.contains_key(port));
                    udp.user_connected(sender);
                    model_users.insert(sender, VecDeque::new());
                }
                1 => {
                    let mut request = Vec::new();
                    udp::BindRequest {
                        tag: (),
                        machine_public_key: [machine; 32],
                        local_port: u64::from(chosen_port),
                    }
                    .encode_into(|bytes| request.extend_from_slice(bytes));
                    let Ok(Some(response)) = udp.request(known_machine, sender, id, &request)
                    else {
                        panic!()
                    };
                    match udp::BindResponse::decode(&response) {
                        Ok(udp::BindResponse::UnknownMachine(_)) => {
                            assert!(known_machine != Some(&[machine; 32]));
                        }
                        Ok(udp::BindResponse::PortInUse(_)) => {
                            assert!(known_machine == Some(&[machine; 32]));
                            assert!(model_ports.contains_key(&chosen_port));
                        }
                        Ok(udp::BindResponse::Bound(_)) => {
                            assert!(known_machine == Some(&[machine; 32]));
                            let previous = model_ports
                                .insert(chosen_port, (sender, VecDeque::new(), VecDeque::new()));
                            assert!(previous.is_none());
                        }
                        Err(_) => panic!(),
                    }
                }
                2 => {
                    let mut request = Vec::new();
                    udp::BindAnyRequest {
                        tag: (),
                        machine_public_key: [machine; 32],
                    }
                    .encode_into(|bytes| request.extend_from_slice(bytes));
                    let Ok(Some(response)) = udp.request(known_machine, sender, id, &request)
                    else {
                        panic!()
                    };
                    if known_machine != Some(&[machine; 32]) {
                        assert!(udp::UnknownMachine::decode(&response).is_ok());
                        continue;
                    }
                    let Ok(udp::BindAnyResponse::BoundAny(udp::BoundAny {
                        tag: (),
                        local_port,
                    })) = udp::BindAnyResponse::decode(&response)
                    else {
                        panic!()
                    };
                    let local_port = u16::try_from(local_port).unwrap_or_else(|_| panic!());
                    assert!(
                        model_ports
                            .insert(local_port, (sender, VecDeque::new(), VecDeque::new()))
                            .is_none()
                    );
                }
                3 => {
                    let local_port = bound_port.unwrap_or(chosen_port);
                    let mut notification = Vec::new();
                    udp::UnbindNotification {
                        tag: (),
                        local_port: u64::from(local_port),
                    }
                    .encode_into(|bytes| notification.extend_from_slice(bytes));
                    let Ok(responses) = udp.notification(sender, &notification) else {
                        panic!()
                    };
                    let mut expected_ids = Vec::new();
                    if model_ports
                        .get(&local_port)
                        .is_some_and(|(owner, _, _)| *owner == sender)
                    {
                        let Some((_, waiting, _)) = model_ports.remove(&local_port) else {
                            unreachable!()
                        };
                        model_groups.remove(&local_port);
                        expected_ids.extend(waiting);
                    }
                    let mut ids = Vec::new();
                    for response in responses {
                        assert_eq!(response.requester, sender);
                        assert!(udp::PortNotBound::decode(&response.message).is_ok());
                        ids.push(response.id);
                    }
                    ids.sort_unstable();
                    expected_ids.sort_unstable();
                    assert_eq!(ids, expected_ids);
                }
                4 => {
                    // Most of the time, send from a port owned by the sender to a bound port.
                    let local_port = if (random >> 52) % 4 == 0 {
                        bound_port.unwrap_or(chosen_port)
                    } else {
                        model_ports
                            .iter()
                            .filter(|(_, (owner, _, _))| *owner == sender)
                            .map(|(port, _)| *port)
                            .min_by_key(|port| {
                                u64::from(*port).wrapping_mul(0x9e37_79b9_7f4a_7c15)
                                    ^ (random >> 24)
                            })
                            .unwrap_or(chosen_port)
                    };
                    let remote_port = if (random >> 50) % 4 == 0 {
                        chosen_port
                    } else {
                        model_ports
                            .keys()
                            .copied()
                            .max_by_key(|port| {
                                u64::from(*port).wrapping_mul(0x9e37_79b9_7f4a_7c15)
                                    ^ (random >> 20)
                            })
                            .unwrap_or(chosen_port)
                    };
                    let ipv4 = (random >> 51) % 2 == 0;
                    let group = (!ipv4 && (random >> 56) % 2 == 0).then(|| {
                        u8::try_from((random >> 57) % 2).unwrap_or_else(|_| unreachable!())
                    });
                    next_payload += 1;
                    let payload = next_payload.to_le_bytes();
                    let mut notification = Vec::new();
                    if ipv4 {
                        udp::UdpIpv4Message {
                            tag: (),
                            local_port: u64::from(local_port),
                            remote_address: [127, 0, 0, 1],
                            remote_port: u64::from(remote_port),
                            payload: &payload,
                        }
                        .encode_into(|bytes| notification.extend_from_slice(bytes));
                    } else {
                        udp::UdpIpv6Message {
                            tag: (),
                            local_port: u64::from(local_port),
                            remote_address: group.map_or(
                                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                                |group| [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x4d, 0, 0, group],
                            ),
                            // Only a hint if the address isn't specific to a network.
                            remote_network: if group.is_none() {
                                (random >> 57) % 4
                            } else {
                                0
                            },
                            remote_port: u64::from(remote_port),
                            payload: &payload,
                        }
                        .encode_into(|bytes| notification.extend_from_slice(bytes));
                    }
                    let Ok(responses) = udp.notification(sender, &notification) else {
                        panic!()
                    };
                    assert!(responses.is_empty());
                    if model_ports
                        .get(&local_port)
                        .is_some_and(|(owner, _, _)| *owner == sender)
                        && group.is_none_or(|group| {
                            model_groups
                                .get(&remote_port)
                                .is_some_and(|groups| groups.contains(&group))
                        })
                        && let Some((_, _, in_flight)) = model_ports.get_mut(&remote_port)
                    {
                        in_flight.push_back((payload.to_vec(), ipv4, local_port, group.is_some()));
                    }
                }
                5 => {
                    let mut request = Vec::new();
                    udp::NextIncomingRequest { tag: () }
                        .encode_into(|bytes| request.extend_from_slice(bytes));
                    assert_eq!(udp.request(known_machine, sender, id, &request), Ok(None));
                    model_users.entry(sender).or_default().push_back(id);
                }
                6 => {
                    let local_port = bound_port.unwrap_or(chosen_port);
                    let mut request = Vec::new();
                    udp::NextIncomingOnPortRequest {
                        tag: (),
                        local_port: u64::from(local_port),
                    }
                    .encode_into(|bytes| request.extend_from_slice(bytes));
                    let response = udp.request(known_machine, sender, id, &request);
                    match model_ports.get_mut(&local_port) {
                        Some((owner, waiting, _)) if *owner == sender => {
                            assert_eq!(response, Ok(None));
                            waiting.push_back(id);
                        }
                        _ => {
                            let Ok(Some(response)) = response else {
                                panic!()
                            };
                            assert!(udp::PortNotBound::decode(&response).is_ok());
                        }
                    }
                }
                7 => {
                    let local_port = bound_port.unwrap_or(chosen_port);
                    let group = u8::try_from((random >> 57) % 2).unwrap_or_else(|_| unreachable!());
                    // Sometimes use an address that isn't in `ff02::/16`.
                    let is_multicast = (random >> 58) % 8 != 0;
                    let mut request = Vec::new();
                    udp::JoinIpv6MulticastRequest {
                        tag: (),
                        local_port: u64::from(local_port),
                        group_address: [
                            0xff,
                            if is_multicast { 2 } else { 0x0e },
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0x4d,
                            0,
                            0,
                            group,
                        ],
                    }
                    .encode_into(|bytes| request.extend_from_slice(bytes));
                    let Ok(Some(response)) = udp.request(known_machine, sender, id, &request)
                    else {
                        panic!()
                    };
                    let Ok(udp::JoinIpv6MulticastResponse { tag: (), success }) =
                        udp::JoinIpv6MulticastResponse::decode(&response)
                    else {
                        panic!()
                    };
                    if is_multicast
                        && model_ports
                            .get(&local_port)
                            .is_some_and(|(owner, _, _)| *owner == sender)
                    {
                        // Either always works or never does.
                        assert_eq!(success, *multicast_available.get_or_insert(success));
                        if success {
                            model_groups.entry(local_port).or_default().push(group);
                        }
                    } else {
                        assert!(!success);
                    }
                }
                _ => {
                    let ports = udp
                        .sockets_to_poll_unordered()
                        .map(|(port, _)| port)
                        .collect::<Vec<_>>();
                    let mut poll_fds = udp
                        .sockets_to_poll_unordered()
                        .map(|(_, fd)| [fd, 0x1]) // POLLIN, with `revents` equal to 0
                        .collect::<Vec<[i32; 2]>>();
                    // Mirror of the `timespec` structure: seconds and nanoseconds.
                    let timeout = [0i64, if step < 9500 { 0 } else { 2_000_000 }];
                    // SAFETY: `poll_fds` has the same layout as an array of `pollfd`, and
                    // `timeout` is a valid `timespec` structure. The signal mask is null,
                    // meaning that it is left unchanged.
                    let _ = unsafe {
                        syscalls::syscall!(
                            syscalls::Sysno::ppoll,
                            poll_fds.as_mut_ptr(),
                            poll_fds.len(),
                            timeout.as_ptr(),
                            0usize,
                            8usize
                        )
                    };
                    for port in ports {
                        let Some(response) = udp.on_readable(port) else {
                            continue;
                        };
                        let (local_port, ipv4, remote_address, network, remote_port, payload) =
                            if let Ok(message) = udp::UdpIpv6Message::decode(&response.message) {
                                (
                                    message.local_port,
                                    false,
                                    message.remote_address.to_vec(),
                                    message.remote_network,
                                    message.remote_port,
                                    message.payload.to_vec(),
                                )
                            } else if let Ok(message) =
                                udp::UdpIpv4Message::decode(&response.message)
                            {
                                (
                                    message.local_port,
                                    true,
                                    message.remote_address.to_vec(),
                                    0,
                                    message.remote_port,
                                    message.payload.to_vec(),
                                )
                            } else {
                                panic!()
                            };
                        assert_eq!(local_port, u64::from(port));
                        let Some((owner, waiting, in_flight)) = model_ports.get_mut(&port) else {
                            panic!()
                        };
                        assert_eq!(response.requester, *owner);
                        let expected_id = match waiting.pop_front() {
                            Some(id) => id,
                            None => model_users
                                .get_mut(owner)
                                .and_then(|requests| requests.pop_front())
                                .unwrap_or_else(|| panic!()),
                        };
                        assert_eq!(response.id, expected_id);
                        let Some(expected) = in_flight.pop_front() else {
                            panic!()
                        };
                        assert_eq!(
                            (payload, ipv4, u16::try_from(remote_port).ok()),
                            (expected.0, expected.1, Some(expected.2))
                        );
                        assert_eq!(network == 0, ipv4);
                        if expected.3 {
                            // The source is the address of the machine on its network. It must be
                            // possible to answer.
                            assert!(remote_address.starts_with(&[0xfe, 0x80]));
                        } else if ipv4 {
                            assert_eq!(remote_address, [127, 0, 0, 1]);
                        } else {
                            assert_eq!(
                                remote_address,
                                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                            );
                        }
                    }
                }
            }
        }

        if multicast_available != Some(true) {
            println!("Multicast isn't available on this machine and hasn't been tested");
        }

        // All the datagrams that a request is waiting for must have been delivered.
        for (owner, waiting, in_flight) in model_ports.values() {
            assert!(in_flight.is_empty() || (waiting.is_empty() && model_users[owner].is_empty()));
        }
    }
}
