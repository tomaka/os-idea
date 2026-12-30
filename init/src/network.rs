//! Configuration of the network interfaces.
//!
//! See [`configure`].

use alloc::{string::String, vec::Vec};
use core::net::Ipv6Addr;
use std::os::fd::AsRawFd as _;

/// Mirror of the `sockaddr_in` structure of the Linux kernel.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct SockAddrIn {
    /// Always `AF_INET`, which is 2.
    family: u16,
    /// Port, in big endian.
    port: [u8; 2],
    /// IPv4 address.
    address: [u8; 4],
    /// Unused.
    padding: [u8; 8],
}

/// Mirror of the `ifreq` structure of the Linux kernel, where the union is the `ifr_flags`
/// field.
#[repr(C)]
struct IfReqFlags {
    /// Name of the interface, followed with at least one NUL byte.
    name: [u8; 16],
    /// Flags of the interface.
    flags: i16,
    /// Rest of the union.
    padding: [u8; 22],
}

/// Mirror of the `ifreq` structure of the Linux kernel, where the union is an IPv4 address.
#[repr(C)]
struct IfReqAddress {
    /// Name of the interface, followed with at least one NUL byte.
    name: [u8; 16],
    /// The address.
    address: SockAddrIn,
    /// Rest of the union.
    padding: [u8; 8],
}

/// Mirror of the `in6_ifreq` structure of the Linux kernel.
#[repr(C)]
struct In6IfReq {
    /// The address.
    address: [u8; 16],
    /// Number of bits of the address that are common to all the machines of the network.
    prefix_len: u32,
    /// Index of the interface.
    interface_index: i32,
}

/// Mirror of the `rtentry` structure of the Linux kernel, on 64-bit platforms.
#[repr(C)]
struct RtEntry {
    /// Unused.
    padding1: u64,
    /// Destination of the route.
    destination: SockAddrIn,
    /// Gateway that the datagrams are sent to.
    gateway: SockAddrIn,
    /// Network mask of the destination.
    netmask: SockAddrIn,
    /// Flags of the route.
    flags: u16,
    /// Fields that aren't used by this program, from `rt_pad3` to `rt_metric`.
    padding2: [u64; 3],
    /// Pointer to the NUL-terminated name of the interface of the route.
    device: *const u8,
    /// Fields that aren't used by this program, from `rt_mtu` to the end of the structure.
    padding3: [u64; 3],
}

/// Ethernet interface that is trying to obtain an address with DHCP.
struct DhcpClient {
    /// Name of the interface, followed with NUL bytes.
    name: [u8; 16],
    /// MAC address of the interface.
    mac_address: [u8; 6],
    /// Socket bound to the interface and to the port of DHCP clients.
    socket: std::os::fd::OwnedFd,
    /// Identifier of the DHCP transaction, chosen randomly.
    transaction_id: [u8; 4],
    /// Address offered by a DHCP server and identifier of that server, if an offer has been
    /// received. The address has then been requested but isn't acknowledged yet.
    offer: Option<([u8; 4], [u8; 4])>,
    /// When to send, again or for the first time, the message corresponding to the current
    /// state of the client.
    next_send: std::time::Instant,
}

/// Brings up the loopback and Ethernet interfaces, then obtains an IPv4 address and a default
/// route with DHCP and assigns them to the interface that they have been obtained on.
///
/// All the Ethernet interfaces look for a DHCP server at the same time, and this function
/// returns `true` as soon as one of them has been configured. Interfaces can appear a long time
/// after the kernel has started, for example if they are behind a bus that is slow to initialize,
/// and are taken into account when they do. This function only gives up and returns `false` after
/// two minutes, even if there is no Ethernet interface at all.
///
/// If `ipv6_address` is `None`, IPv6 addresses don't need anything more than bringing the interfaces
/// up, as the kernel configures them by itself when a router advertises itself. If it is `Some`, it
/// is assigned to all the Ethernet interfaces, and is the only IPv6 address that they have apart from
/// the link-local ones. The routes are still the ones that the router advertises.
///
/// If a public IPv6 address is usable but no DHCP server has been found ten seconds later, the
/// network is assumed to only support IPv6, and this function returns `true` as well.
///
/// Requires `/sys` and `/proc` to be mounted. Errors are printed and otherwise ignored, except for
/// the ones concerning the loopback interface.
///
/// # Panic
///
/// Panics if the loopback interface can't be brought up.
// TODO: the lease is never renewed, and the DNS servers advertised by the DHCP server are
// ignored
// TODO: do this in the background rather than delaying the start of the programs
#[must_use]
pub fn configure(ipv6_address: Option<Ipv6Addr>) -> bool {
    let mut dhcp_clients = Vec::<DhcpClient>::new();
    // Names of the interfaces that don't need to be considered again: the ones that are in
    // `dhcp_clients`, the loopback interface, and the ones that can't be used.
    let mut known_interfaces = Vec::<[u8; 16]>::new();
    // Names of the interfaces that have failed to be brought up at least once.
    let mut failed_interfaces = Vec::<[u8; 16]>::new();

    let deadline = std::time::Instant::now() + core::time::Duration::from_secs(120);
    let mut next_message = std::time::Instant::now() + core::time::Duration::from_secs(10);
    // When to stop looking for a DHCP server, if a public IPv6 address is usable.
    let mut ipv6_only_deadline = None::<std::time::Instant>;
    let mut receive_buffer = [0u8; 2048];

    // Exchange DHCP messages until a server acknowledges an address. `client_index` is the
    // index in `dhcp_clients` of the corresponding client.
    let (client_index, address, netmask, gateway) = loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            if dhcp_clients.is_empty() {
                println!("No network interface found");
            } else {
                println!("No DHCP server found");
            }
            return false;
        }
        if let Some(ipv6_only_deadline) = ipv6_only_deadline {
            if now >= ipv6_only_deadline {
                println!("No DHCP server found, only IPv6 is available");
                return true;
            }
        } else if std::fs::read_to_string("/proc/net/if_inet6").is_ok_and(|addresses| {
            // Each line contains the address as 32 hexadecimal digits, then the index of the
            // interface, the length of the prefix, the scope, and the flags, in hexadecimal, and
            // the name of the interface. Public addresses are in `2000::/3`. An address has the
            // flag `0x40` (tentative) until the link is up and the address is known to be unique,
            // and `0x08` if it isn't.
            addresses.lines().any(|line| {
                line.starts_with(['2', '3'])
                    && line
                        .split_whitespace()
                        .nth(4)
                        .and_then(|flags| u32::from_str_radix(flags, 16).ok())
                        .is_some_and(|flags| flags & (0x40 | 0x08) == 0)
            })
        }) {
            ipv6_only_deadline = Some(now + core::time::Duration::from_secs(10));
        }
        if now >= next_message {
            next_message = now + core::time::Duration::from_secs(10);
            println!("Still waiting for the network");
        }

        // Set up the interfaces that have appeared since the previous iteration.
        for entry in std::fs::read_dir("/sys/class/net").into_iter().flatten() {
            // The `type` file contains the type of hardware of the interface: 1 for Ethernet and
            // 772 for loopback. Other types of interfaces are ignored.
            let Some((name, sysfs_directory, is_loopback)) = entry.ok().and_then(|entry| {
                let sysfs_directory = entry.path();
                let is_loopback = match std::fs::read_to_string(sysfs_directory.join("type"))
                    .ok()?
                    .trim()
                {
                    "1" => false,
                    "772" => true,
                    _ => return None,
                };
                Some((
                    entry.file_name().into_string().ok()?,
                    sysfs_directory,
                    is_loopback,
                ))
            }) else {
                continue;
            };
            // Names of interfaces are at most 15 bytes long.
            let mut name_bytes = [0u8; 16];
            let Some(destination) = name_bytes.get_mut(..name.len()).filter(|_| name.len() < 16)
            else {
                continue;
            };
            destination.copy_from_slice(name.as_bytes());
            if known_interfaces.contains(&name_bytes) {
                continue;
            }

            // The socket is used to configure the interface, then for DHCP.
            // SAFETY: creating a socket doesn't affect the memory of this program.
            let socket = match unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::socket,
                    2usize,             // AF_INET
                    2usize | 0o2000000, // SOCK_DGRAM | SOCK_CLOEXEC
                    0usize
                )
            } {
                Ok(fd) => {
                    let fd = i32::try_from(fd).unwrap_or_else(|_| unreachable!());
                    // SAFETY: `fd` is a newly-created file descriptor that nothing else owns.
                    unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) }
                }
                Err(err) => panic!("Failed to create a socket to configure `{name}`: {err}"),
            };

            // The kernel must not add other addresses to the one that was asked for, as it might
            // otherwise use them as the source of the datagrams that it sends. This is done before
            // the interface is up, and thus before any router can advertise itself.
            if ipv6_address.is_some()
                && !is_loopback
                && let Err(err) =
                    std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/autoconf"), "0")
            {
                println!("Failed to disable the automatic IPv6 addresses of {name}: {err}");
            }

            // Bring the interface up. Interfaces are down by default, in which case even datagrams
            // sent to `::1` or `127.0.0.1` aren't delivered.
            let mut request = IfReqFlags {
                name: name_bytes,
                flags: 0,
                padding: [0; 22],
            };
            // SAFETY: `request` is a valid `ifreq` structure.
            let mut outcome = unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::ioctl,
                    socket.as_raw_fd(),
                    0x8913usize, // SIOCGIFFLAGS
                    &raw mut request
                )
            };
            if outcome.is_ok() {
                request.flags |= 0x1; // IFF_UP
                // SAFETY: `request` is a valid `ifreq` structure.
                outcome = unsafe {
                    syscalls::syscall!(
                        syscalls::Sysno::ioctl,
                        socket.as_raw_fd(),
                        0x8914usize, // SIOCSIFFLAGS
                        &raw const request
                    )
                };
            }
            match outcome {
                Ok(_) => known_interfaces.push(name_bytes),
                Err(err) if is_loopback => panic!("Failed to bring `{name}` up: {err}"),
                // Tried again at the next iteration, as the hardware might not be ready yet.
                Err(err) => {
                    if !failed_interfaces.contains(&name_bytes) {
                        println!("Failed to bring network interface {name} up: {err}");
                        failed_interfaces.push(name_bytes);
                    }
                    continue;
                }
            }
            if is_loopback {
                continue;
            }

            if let Some(ipv6_address) = ipv6_address {
                // SAFETY: creating a socket doesn't affect the memory of this program.
                let outcome = unsafe {
                    syscalls::syscall!(
                        syscalls::Sysno::socket,
                        10usize,            // AF_INET6
                        2usize | 0o2000000, // SOCK_DGRAM | SOCK_CLOEXEC
                        0usize
                    )
                }
                .map_err(|err| alloc::string::ToString::to_string(&err))
                .and_then(|fd| {
                    let fd = i32::try_from(fd).unwrap_or_else(|_| unreachable!());
                    // SAFETY: `fd` is a newly-created file descriptor that nothing else owns.
                    let socket = unsafe {
                        <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd)
                    };
                    let interface_index = std::fs::read_to_string(sysfs_directory.join("ifindex"))
                        .map_err(|err| alloc::string::ToString::to_string(&err))?
                        .trim()
                        .parse::<i32>()
                        .map_err(|err| alloc::string::ToString::to_string(&err))?;
                    let request = In6IfReq {
                        address: ipv6_address.octets(),
                        // The other addresses of the network are reached through the router.
                        prefix_len: 128,
                        interface_index,
                    };
                    // SAFETY: `request` is a valid `in6_ifreq` structure.
                    unsafe {
                        syscalls::syscall!(
                            syscalls::Sysno::ioctl,
                            socket.as_raw_fd(),
                            0x8916usize, // SIOCSIFADDR
                            &raw const request
                        )
                    }
                    .map_err(|err| alloc::string::ToString::to_string(&err))
                });
                match outcome {
                    Ok(_) => println!("Network interface {name}: address {ipv6_address}"),
                    Err(err) => println!("Failed to set the IPv6 address of {name}: {err}"),
                }
            }

            // The file contains the MAC address in the form `01:23:45:67:89:ab`.
            let Some(mac_address) = std::fs::read_to_string(sysfs_directory.join("address"))
                .ok()
                .and_then(|address| {
                    let bytes = address
                        .trim()
                        .split(':')
                        .map(|byte| u8::from_str_radix(byte, 16).ok())
                        .collect::<Option<Vec<_>>>()?;
                    <[u8; 6]>::try_from(bytes).ok()
                })
            else {
                println!("Failed to read the MAC address of network interface {name}");
                continue;
            };

            // The socket must be able to send and receive broadcast datagrams through this specific
            // interface, even though it doesn't have any address yet, and to be bound to the same
            // port as the sockets of the other interfaces.
            let enabled = 1i32;
            // DHCP clients use the port 68.
            let local_address = SockAddrIn {
                family: 2,
                port: 68u16.to_be_bytes(),
                ..SockAddrIn::default()
            };
            // SAFETY: the pointers and lengths designate valid buffers.
            let outcome = [
                (2usize, (&raw const enabled).cast::<u8>(), size_of::<i32>()), // SO_REUSEADDR
                (6, (&raw const enabled).cast::<u8>(), size_of::<i32>()),      // SO_BROADCAST
                (25, name_bytes.as_ptr(), name.len()),                         // SO_BINDTODEVICE
            ]
            .into_iter()
            .try_for_each(|(option, value, value_len)| unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::setsockopt,
                    socket.as_raw_fd(),
                    1usize, // SOL_SOCKET
                    option,
                    value,
                    value_len
                )
                .map(|_| ())
            })
            .and_then(|()| unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::bind,
                    socket.as_raw_fd(),
                    &raw const local_address,
                    size_of::<SockAddrIn>()
                )
            });
            if let Err(err) = outcome {
                println!("Failed to set up the DHCP socket of network interface {name}: {err}");
                continue;
            }

            let mut transaction_id = [0u8; 4];
            // SAFETY: `transaction_id` is a valid writable buffer of the given length.
            if let Err(err) = unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::getrandom,
                    transaction_id.as_mut_ptr(),
                    transaction_id.len(),
                    0
                )
            } {
                println!("Failed to generate a DHCP transaction identifier: {err}");
                continue;
            }

            dhcp_clients.push(DhcpClient {
                name: name_bytes,
                mac_address,
                socket,
                transaction_id,
                offer: None,
                next_send: now,
            });
        }

        // Send the `DHCPDISCOVER` and `DHCPREQUEST` messages that are due. They are sent again
        // every second, as the first ones are likely lost while the link is coming up.
        for client in dhcp_clients
            .iter_mut()
            .filter(|client| client.next_send <= now)
        {
            client.next_send = now + core::time::Duration::from_secs(1);

            // A DHCP message starts with a header of 236 bytes: the type of message (1 for
            // messages sent by clients), the type and length of the hardware address (1 and 6
            // for Ethernet), a hop count, the transaction identifier, the number of seconds
            // elapsed, flags (where `0x8000` asks the server to broadcast its answers, as the
            // interface doesn't have an address yet), four IP addresses that clients leave to
            // zero, the hardware address on 16 bytes, and 192 unused bytes. The header is
            // followed with a magic value, then with options made of a type, a length, and a
            // value.
            let mut message = Vec::with_capacity(300);
            message.extend_from_slice(&[1, 1, 6, 0]);
            message.extend_from_slice(&client.transaction_id);
            message.extend_from_slice(&[0, 0, 0x80, 0]);
            message.extend_from_slice(&[0; 16]);
            message.extend_from_slice(&client.mac_address);
            message.extend_from_slice(&[0; 202]);
            message.extend_from_slice(&[0x63, 0x82, 0x53, 0x63]);
            match client.offer {
                // Option 53 is the DHCP message type, 1 being `DHCPDISCOVER`.
                None => message.extend_from_slice(&[53, 1, 1]),
                // 3 is `DHCPREQUEST`. Option 50 is the requested address, and option 54 the
                // identifier of the server whose offer is being accepted.
                Some((address, server)) => {
                    message.extend_from_slice(&[53, 1, 3, 50, 4]);
                    message.extend_from_slice(&address);
                    message.extend_from_slice(&[54, 4]);
                    message.extend_from_slice(&server);
                }
            }
            // Option 55 is the list of options that the server is asked to provide: the network
            // mask (1) and the routers (3). Option 255 marks the end of the options.
            message.extend_from_slice(&[55, 2, 1, 3, 255]);
            // Some servers ignore messages shorter than 300 bytes.
            message.resize(message.len().max(300), 0);

            // DHCP servers use the port 67.
            let destination = SockAddrIn {
                family: 2,
                port: 67u16.to_be_bytes(),
                address: [255; 4],
                padding: [0; 8],
            };
            // Errors are expected while the link is down, and are ignored as the message is
            // sent again later.
            // SAFETY: `message` and `destination` are valid buffers of the given lengths.
            let _ = unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::sendto,
                    client.socket.as_raw_fd(),
                    message.as_ptr(),
                    message.len(),
                    0usize,
                    &raw const destination,
                    size_of::<SockAddrIn>()
                )
            };
        }

        // Wait for an answer, until a message must be sent again, or until the deadline. The
        // interfaces are listed again at least twice per second.
        let wake_up = dhcp_clients
            .iter()
            .map(|client| client.next_send)
            .fold(
                deadline.min(now + core::time::Duration::from_millis(500)),
                |wake_up, next_send| wake_up.min(next_send),
            )
            .saturating_duration_since(now);
        // Mirror of the `timespec` structure: seconds and nanoseconds.
        let timeout = [
            i64::try_from(wake_up.as_secs()).unwrap_or(i64::MAX),
            i64::from(wake_up.subsec_nanos()),
        ];
        let mut poll_fds = dhcp_clients
            .iter()
            .map(|client| crate::PollFd {
                fd: client.socket.as_raw_fd(),
                events: 0x1, // POLLIN
                revents: 0,
            })
            .collect::<Vec<_>>();
        // SAFETY: `poll_fds` is a valid array of `pollfd` structures of the given length, and
        // `timeout` is a valid `timespec` structure. The signal mask is null, meaning that it
        // is left unchanged.
        // `ppoll` is used rather than `poll`, as `poll` doesn't exist on some architectures
        // such as AArch64.
        if let Err(err) = unsafe {
            syscalls::syscall!(
                syscalls::Sysno::ppoll,
                poll_fds.as_mut_ptr(),
                poll_fds.len(),
                timeout.as_ptr(),
                0usize,
                8usize
            )
        } && err != syscalls::Errno::EINTR
        {
            println!("ppoll failed: {err}");
            return false;
        }

        // Lease obtained by one of the clients during this iteration, if any.
        let mut lease = None;
        // `poll_fds` is in the same order as `dhcp_clients`.
        for (client_index, (client, _)) in dhcp_clients
            .iter_mut()
            .zip(&poll_fds)
            .enumerate()
            .filter(|(_, (_, poll_fd))| poll_fd.revents != 0)
        {
            // SAFETY: `receive_buffer` is a valid writable buffer of the given length. The
            // address of the sender isn't asked for.
            let Ok(message_len) = (unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::recvfrom,
                    client.socket.as_raw_fd(),
                    receive_buffer.as_mut_ptr(),
                    receive_buffer.len(),
                    0x40usize, // MSG_DONTWAIT
                    0usize,
                    0usize
                )
            }) else {
                continue;
            };

            // Ignore everything but the answers of servers (type 2) to this client. The header
            // contains the address given to the client, which is one of the four IP addresses.
            let Some((header, mut options)) = receive_buffer
                .get(..message_len)
                .and_then(|message| message.split_at_checked(240))
                .filter(|(header, _)| {
                    header[0] == 2
                        && header[4..8] == client.transaction_id
                        && header[28..34] == client.mac_address
                        && header[236..240] == [0x63, 0x82, 0x53, 0x63]
                })
            else {
                continue;
            };
            let Some(address) = header.get(16..20).and_then(|address| address.first_chunk()) else {
                unreachable!()
            };

            let mut message_type = None;
            let mut netmask = None::<[u8; 4]>;
            let mut gateway = None::<[u8; 4]>;
            let mut server = None::<[u8; 4]>;
            // Options are a type, a length, and a value, except for the padding (0) and the end
            // of the options (255) which only have a type.
            loop {
                let (option, value) = match *options {
                    [0, ref rest @ ..] => {
                        options = rest;
                        continue;
                    }
                    [option @ 1..=254, len, ref rest @ ..] => {
                        let Some((value, rest)) = rest.split_at_checked(usize::from(len)) else {
                            break;
                        };
                        options = rest;
                        (option, value)
                    }
                    _ => break,
                };
                match (option, value) {
                    (53, &[value]) => message_type = Some(value),
                    (1, value) => netmask = value.first_chunk().copied(),
                    // The option contains a list of routers, in order of preference.
                    (3, value) => gateway = value.first_chunk().copied(),
                    (54, value) => server = value.first_chunk().copied(),
                    _ => {}
                }
            }

            match (message_type, client.offer, server, netmask) {
                // `DHCPOFFER`. The address is requested immediately.
                (Some(2), None, Some(server), _) => {
                    client.offer = Some((*address, server));
                    client.next_send = now;
                }
                // `DHCPACK`.
                (Some(5), Some(_), _, Some(netmask)) => {
                    lease = Some((client_index, *address, netmask, gateway));
                    break;
                }
                // `DHCPNAK`. Start again.
                (Some(6), Some(_), _, _) => {
                    client.offer = None;
                    client.next_send = now;
                }
                _ => {}
            }
        }

        if let Some(lease) = lease {
            break lease;
        }
    };

    let Some(client) = dhcp_clients.get(client_index) else {
        unreachable!()
    };
    let name = String::from_utf8_lossy(&client.name);
    let name = name.trim_end_matches('\0');

    // The address must be set before the network mask.
    for (request_code, value) in [
        (0x8916usize, address), // SIOCSIFADDR
        (0x891c, netmask),      // SIOCSIFNETMASK
    ] {
        let request = IfReqAddress {
            name: client.name,
            address: SockAddrIn {
                family: 2,
                address: value,
                ..SockAddrIn::default()
            },
            padding: [0; 8],
        };
        // SAFETY: `request` is a valid `ifreq` structure.
        if let Err(err) = unsafe {
            syscalls::syscall!(
                syscalls::Sysno::ioctl,
                client.socket.as_raw_fd(),
                request_code,
                &raw const request
            )
        } {
            println!("Failed to set the address of network interface {name}: {err}");
            return false;
        }
    }

    if let Some(gateway) = gateway {
        // The kernel refuses a gateway that it doesn't know how to reach. Some hosting providers
        // give a gateway that is outside of the network of the interface, typically alongside with
        // the network mask `255.255.255.255`, in which case a route to the gateway itself must be
        // added first.
        let is_gateway_in_network = (u32::from_be_bytes(address) ^ u32::from_be_bytes(gateway))
            & u32::from_be_bytes(netmask)
            == 0;
        // Each route is a destination, a network mask, a gateway, and flags.
        let gateway_route = (!is_gateway_in_network).then_some((
            gateway,
            [255; 4],
            [0; 4],
            0x1 | 0x4, // RTF_UP | RTF_HOST
        ));
        // Route to `0.0.0.0/0`.
        let default_route = (
            [0; 4],
            [0; 4],
            gateway,
            0x1 | 0x2, // RTF_UP | RTF_GATEWAY
        );

        for (destination, netmask, gateway, flags) in
            gateway_route.into_iter().chain([default_route])
        {
            let route = RtEntry {
                padding1: 0,
                destination: SockAddrIn {
                    family: 2,
                    address: destination,
                    ..SockAddrIn::default()
                },
                gateway: SockAddrIn {
                    family: 2,
                    address: gateway,
                    ..SockAddrIn::default()
                },
                netmask: SockAddrIn {
                    family: 2,
                    address: netmask,
                    ..SockAddrIn::default()
                },
                flags,
                padding2: [0; 3],
                device: client.name.as_ptr(),
                padding3: [0; 3],
            };
            // SAFETY: `route` is a valid `rtentry` structure, whose `device` field points to a
            // NUL-terminated string that outlives the system call.
            if let Err(err) = unsafe {
                syscalls::syscall!(
                    syscalls::Sysno::ioctl,
                    client.socket.as_raw_fd(),
                    0x890busize, // SIOCADDRT
                    &raw const route
                )
            } {
                println!(
                    "Failed to set the route to {} on network interface {name}: {err}",
                    core::net::Ipv4Addr::from(destination)
                );
                return false;
            }
        }
    }

    println!(
        "Network interface {name}: address {}/{}, gateway {}",
        core::net::Ipv4Addr::from(address),
        u32::from_be_bytes(netmask).leading_ones(),
        gateway.map_or_else(
            || String::from("none"),
            |gateway| core::net::Ipv4Addr::from(gateway).to_string()
        ),
    );
    true
}
