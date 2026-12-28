// Copyright 2026  Pierre Krieger

//! Peer-to-peer server. Runs a node of the peer-to-peer network of `p2p-lib` on top of the `udp`
//! interface, and never terminates.
//!
//! The private key of the node, the UDP port that it listens on, and the bootstrap nodes are
//! obtained through the `p2p-server-config` interface.
//!
//! The program waits for UDP datagrams and for timers at the same time. It thus sends its
//! requests with the `emit_*_with_id` functions and receives their responses with
//! `interface.wait_for_message`, rather than waiting for the response to each request in turn.
//! The WASI functions that the standard library calls, for example in order to read the clock,
//! receive messages as well, and pass the ones that aren't for them to
//! [`redshirt_wasi_foreign_message`].

extern crate alloc;

use alloc::{collections::VecDeque, vec, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use std::{sync::Mutex, time::Instant};

interface_bindings::interface_bindings!("../../interfaces/p2p-server-config.cddl");
interface_bindings::interface_bindings!("../../interfaces/random.cddl");
interface_bindings::interface_bindings!("../../interfaces/realtime-clock.cddl");
interface_bindings::interface_bindings!("../../interfaces/timer.cddl");
interface_bindings::interface_bindings!("../../interfaces/udp.cddl");

/// Messages that the WASI functions have received while waiting for the response to one of
/// their own requests, from the oldest to the newest. See [`redshirt_wasi_foreign_message`].
static FOREIGN_MESSAGES: Mutex<VecDeque<Vec<u8>>> = Mutex::new(VecDeque::new());

#[link(wasm_import_module = "interface")]
unsafe extern "C" {
    /// Waits for a message, writes it to the `len` bytes starting at `ptr`, and returns its
    /// length. If the message is larger than `len`, nothing is written, and the same message is
    /// returned by the next call. See the documentation of the `program-mailbox` crate for the
    /// format of messages.
    fn wait_for_message(ptr: *mut u8, len: usize) -> usize;
}

/// Called by the WASI functions, as implemented by `wasi-to-redshirt`, for each message that
/// they receive and that isn't the response they are waiting for. The message is the `len`
/// bytes starting at `ptr`, and is later returned by [`next_response`].
///
/// # Safety
///
/// `ptr` must point to `len` bytes that are valid for reads.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn redshirt_wasi_foreign_message(ptr: *const u8, len: usize) {
    // SAFETY: guaranteed by the caller.
    let message = unsafe { core::slice::from_raw_parts(ptr, len) };
    let Ok(mut foreign_messages) = FOREIGN_MESSAGES.lock() else {
        // The program has a single thread, which never panics while holding the lock.
        unreachable!()
    };
    foreign_messages.push_back(message.to_vec());
}

fn main() {
    // Identifier of the latest request sent by this program. Each request has its own
    // identifier. The identifier 0 is never used, as it is the one that the WASI functions use.
    let mut request_id = 0u32;

    request_id += 1;
    p2p_server_config::emit_private_key_request_with_id(
        request_id,
        &p2p_server_config::PrivateKeyRequest { tag: () },
    );
    let Ok(p2p_server_config::PrivateKeyResponse {
        tag: (),
        private_key,
    }) = p2p_server_config::PrivateKeyResponse::decode(&next_response().1)
    else {
        panic!("invalid response to the request for the private key")
    };

    request_id += 1;
    p2p_server_config::emit_udp_listening_port_request_with_id(
        request_id,
        &p2p_server_config::UdpListeningPortRequest { tag: () },
    );
    let Ok(p2p_server_config::UdpListeningPortResponse {
        tag: (),
        port: local_port,
    }) = p2p_server_config::UdpListeningPortResponse::decode(&next_response().1)
    else {
        panic!("invalid response to the request for the UDP listening port")
    };

    request_id += 1;
    p2p_server_config::emit_bootstrap_nodes_request_with_id(
        request_id,
        &p2p_server_config::BootstrapNodesRequest { tag: () },
    );
    let Ok(p2p_server_config::BootstrapNodesResponse {
        tag: (),
        nodes: bootstrap_nodes,
    }) = p2p_server_config::BootstrapNodesResponse::decode(&next_response().1)
    else {
        panic!("invalid response to the request for the bootstrap nodes")
    };

    request_id += 1;
    udp::emit_bind_request_with_id(
        request_id,
        &udp::BindRequest {
            tag: (),
            local_port,
        },
    );
    let Ok(udp::BindResponse {
        tag: (),
        success: true,
    }) = udp::BindResponse::decode(&next_response().1)
    else {
        panic!("the UDP port {local_port} is already in use")
    };

    request_id += 1;
    random::emit_generate_request_with_id(
        request_id,
        &random::GenerateRequest {
            tag: (),
            length: 32,
        },
    );
    let randomness_seed = match random::GenerateResponse::decode(&next_response().1) {
        // The handler of the interface always returns the requested number of bytes.
        Ok(random::GenerateResponse { tag: (), data }) => {
            <[u8; 32]>::try_from(data).unwrap_or_else(|_| unreachable!())
        }
        // The handler of the interface always sends valid responses.
        Err(_) => unreachable!(),
    };

    request_id += 1;
    realtime_clock::emit_realtime_now_request_with_id(
        request_id,
        &realtime_clock::RealtimeNowRequest { tag: () },
    );
    let Ok(realtime_clock::RealtimeNowResponse {
        tag: (),
        nanoseconds,
    }) = realtime_clock::RealtimeNowResponse::decode(&next_response().1)
    else {
        // The handler of the interface always sends valid responses.
        unreachable!()
    };

    // The node measures the time since this moment.
    let start = Instant::now();
    let mut node = p2p_lib::Node::new(
        Duration::ZERO,
        p2p_lib::Config {
            private_key,
            randomness_seed,
            // Arbitrary value. Changing it creates a different network.
            network_id: *b"redshirt peer-to-peer network v1",
            bootstrap_nodes: bootstrap_nodes
                .into_iter()
                .map(|node| p2p_lib::NodeAddress {
                    id: p2p_lib::NodeId(node.public_key),
                    address: SocketAddr::new(
                        match node.address {
                            p2p_server_config::BootstrapNodeAddress::Ipv4Address(
                                p2p_server_config::Ipv4Address(ip),
                            ) => IpAddr::V4(Ipv4Addr::from(ip)),
                            p2p_server_config::BootstrapNodeAddress::Ipv6Address(
                                p2p_server_config::Ipv6Address(ip),
                            ) => IpAddr::V6(Ipv6Addr::from(ip)),
                        },
                        // The ports are at most 65535, as otherwise the decoding fails.
                        u16::try_from(node.port).unwrap_or_else(|_| unreachable!()),
                    ),
                })
                .collect::<Vec<_>>(),
            target_outgoing_connections: 25,
            max_incoming_connections: 100,
            max_provider_records: 65536,
            realtime: Duration::from_nanos(nanoseconds),
        },
    );

    // Identifier of the `next-incoming-on-port` request that hasn't been answered yet, if any.
    let mut receive_request = None::<u32>;
    // Identifier of the latest `wake-up-in` request, and moment when it is answered, if it
    // hasn't been answered yet.
    let mut timeout_request = None::<(u32, Duration)>;

    // Each iteration lets the node react to what has happened since the previous one, then
    // waits for a datagram or for a timer.
    loop {
        let now = start.elapsed();

        let wake_up = loop {
            match node.poll(now) {
                p2p_lib::Output::SendDatagram(datagram) => match datagram.remote_address {
                    SocketAddr::V4(destination) => {
                        udp::emit_udp_ipv4_message(&udp::UdpIpv4Message {
                            tag: (),
                            local_port,
                            remote_address: destination.ip().octets(),
                            remote_port: u64::from(destination.port()),
                            payload: &datagram.payload,
                        });
                    }
                    SocketAddr::V6(destination) => {
                        udp::emit_udp_ipv6_message(&udp::UdpIpv6Message {
                            tag: (),
                            local_port,
                            remote_address: destination.ip().octets(),
                            remote_port: u64::from(destination.port()),
                            payload: &datagram.payload,
                        });
                    }
                },
                // This program never downloads any blob.
                p2p_lib::Output::Event(p2p_lib::Event::BlobDownloaded { .. }) => unreachable!(),
                p2p_lib::Output::Idle { wake_up } => break wake_up,
            }
        };

        if receive_request.is_none() {
            // The identifier 0 is skipped when wrapping around. See above.
            request_id = request_id.checked_add(1).unwrap_or(1);
            receive_request = Some(request_id);
            udp::emit_next_incoming_on_port_request_with_id(
                request_id,
                &udp::NextIncomingOnPortRequest {
                    tag: (),
                    local_port,
                },
            );
        }
        // Timers can't be cancelled. If the node must now be woken up later than what has been
        // asked for, the response is simply received too early, and a new request is then sent.
        // If it must be woken up earlier, a new request is sent, and the response to the
        // previous one will be ignored.
        if let Some(wake_up) = wake_up
            && timeout_request.is_none_or(|(_, answered_at)| wake_up < answered_at)
        {
            request_id = request_id.checked_add(1).unwrap_or(1);
            timeout_request = Some((request_id, wake_up));
            timer::emit_wake_up_in_request_with_id(
                request_id,
                &timer::WakeUpInRequest {
                    tag: (),
                    nanoseconds: u64::try_from(wake_up.saturating_sub(now).as_nanos())
                        .unwrap_or(u64::MAX),
                },
            );
        }

        let (id, message) = next_response();
        if timeout_request.is_some_and(|(timeout_id, _)| timeout_id == id) {
            timeout_request = None;
            continue;
        }
        if receive_request != Some(id) {
            continue;
        }
        receive_request = None;

        // The ports are at most 65535, as otherwise the decoding fails.
        let (remote_address, payload) = match udp::NextIncomingOnPortResponse::decode(&message) {
            Ok(udp::NextIncomingOnPortResponse::UdpIpv4Message(datagram)) => (
                SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(datagram.remote_address)),
                    u16::try_from(datagram.remote_port).unwrap_or_else(|_| unreachable!()),
                ),
                datagram.payload,
            ),
            Ok(udp::NextIncomingOnPortResponse::UdpIpv6Message(datagram)) => (
                SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(datagram.remote_address)),
                    u16::try_from(datagram.remote_port).unwrap_or_else(|_| unreachable!()),
                ),
                datagram.payload,
            ),
            // The port is never unbound, and the handler of the interface always sends valid
            // responses.
            _ => unreachable!(),
        };
        node.inject_datagram(start.elapsed(), remote_address, None, payload);
    }
}

/// Waits for the response to one of the requests sent by this program, and returns the
/// identifier of that request and the response.
///
/// Messages that are neither responses nor failures are ignored.
///
/// # Panic
///
/// Panics if a message isn't in the format that the executor is supposed to use, or if a request
/// has failed.
fn next_response() -> (u32, Vec<u8>) {
    loop {
        // The lock is released at the end of this statement.
        let Ok(foreign_message) = FOREIGN_MESSAGES
            .lock()
            .map(|mut foreign_messages| foreign_messages.pop_front())
        else {
            // The program has a single thread, which never panics while holding the lock.
            unreachable!()
        };
        let message = match foreign_message {
            Some(message) => message,
            None => {
                let mut buffer = vec![0u8; 2048];
                loop {
                    // SAFETY: the pointer and length designate a valid buffer.
                    let len = unsafe { wait_for_message(buffer.as_mut_ptr(), buffer.len()) };
                    if len <= buffer.len() {
                        buffer.truncate(len);
                        break;
                    }
                    buffer.resize(len, 0);
                }
                buffer
            }
        };

        let Ok(delivery) = program_mailbox::decode(&message) else {
            panic!()
        };
        match delivery.kind {
            program_mailbox::DeliveryKind::Response { id } => {
                return (id, delivery.message.to_vec());
            }
            program_mailbox::DeliveryKind::HandlerTerminated { .. } => panic!(),
            _ => {}
        }
    }
}
