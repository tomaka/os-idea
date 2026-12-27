// Copyright 2026  Pierre Krieger

//! Creates three nodes of the peer-to-peer network of `p2p-lib` that communicate through the
//! loopback interface, transfers a blob from one to another, and reports the outcome through the
//! `test` interface.
//!
//! Each node has its own UDP port. The second and third nodes only know the address of the first
//! one. The second node provides the blob, and the third one must find out by itself, thanks to
//! the first one, which node to download the blob from.
//!
//! The program waits for UDP datagrams and for timers at the same time. It thus sends its
//! requests with the `emit_*_with_id` functions and receives their responses with
//! `interface.wait_for_message`, rather than waiting for the response to each request in turn. The WASI functions that the standard library calls, for example in order to
//! read the clock, receive messages as well, and pass the ones that aren't for them to
//! [`redshirt_wasi_foreign_message`].

extern crate alloc;

use alloc::{collections::VecDeque, format, vec, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use std::{sync::Mutex, time::Instant};

interface_bindings::interface_bindings!("../../interfaces/random.cddl");
interface_bindings::interface_bindings!("../../interfaces/realtime-clock.cddl");
interface_bindings::interface_bindings!("../../interfaces/test.cddl");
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

/// Node of the peer-to-peer network, and the requests that concern it.
struct LocalNode {
    /// The node itself.
    node: p2p_lib::Node,
    /// UDP port of the node.
    local_port: u64,
    /// Identifier of the `next-incoming-on-port` request that hasn't been answered yet, if any.
    receive_request: Option<u32>,
    /// Identifier of the latest `wake-up-in` request, and moment when it is answered, if it
    /// hasn't been answered yet.
    timeout_request: Option<(u32, Duration)>,
}

fn main() {
    // Identifier of the latest request sent by this program. Each request has its own
    // identifier. The identifier 0 is never used, as it is the one that the WASI functions use.
    let mut request_id = 0u32;

    // The response is waited for, as the code below would otherwise mistake it for the response
    // to its own requests.
    request_id += 1;
    test::emit_hello_request_with_id(request_id, &test::HelloRequest("p2p-test: starting"));
    next_response();

    // The nodes measure the time since this moment.
    let start = Instant::now();

    // The network is a new one, in order to never interact with nodes other than the ones below.
    // The identifier of the network is followed with the private key and the randomness seed of
    // each of the three nodes.
    request_id += 1;
    random::emit_generate_request_with_id(
        request_id,
        &random::GenerateRequest {
            tag: (),
            length: 7 * 32,
        },
    );
    let random_bytes = next_response().1;
    let Ok(random::GenerateResponse {
        tag: (),
        data: random_bytes,
    }) = random::GenerateResponse::decode(&random_bytes)
    else {
        // The handler of the interface always sends valid responses.
        unreachable!()
    };
    let (&[network_id, ref nodes_randomness @ ..], &[]) = random_bytes.as_chunks::<32>() else {
        // The handler of the interface always returns the requested number of bytes.
        unreachable!()
    };

    let mut nodes = Vec::<LocalNode>::with_capacity(3);
    // Address of the first node, once it has been created.
    let mut bootstrap_node = None::<p2p_lib::NodeAddress>;
    for &[private_key, randomness_seed] in nodes_randomness.as_chunks::<2>().0 {
        request_id += 1;
        udp::emit_bind_any_request_with_id(request_id, &udp::BindAnyRequest { tag: () });
        let local_port = match udp::BindAnyResponse::decode(&next_response().1) {
            Ok(udp::BindAnyResponse::BoundAny(udp::BoundAny {
                tag: (),
                local_port,
            })) => local_port,
            _ => {
                test::emit_hello_request_with_id(
                    u32::MAX,
                    &test::HelloRequest("p2p-test: no UDP port available"),
                );
                return;
            }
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

        let node = p2p_lib::Node::new(
            start.elapsed(),
            p2p_lib::Config {
                private_key,
                randomness_seed,
                network_id,
                bootstrap_nodes: bootstrap_node.iter().cloned().collect::<Vec<_>>(),
                target_outgoing_connections: 25,
                max_incoming_connections: 25,
                max_provider_records: 1024,
                realtime: Duration::from_nanos(nanoseconds),
            },
        );
        if bootstrap_node.is_none() {
            bootstrap_node = Some(p2p_lib::NodeAddress {
                id: *node.id(),
                address: SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    // The ports are at most 65535, as otherwise the decoding fails.
                    u16::try_from(local_port).unwrap_or_else(|_| unreachable!()),
                ),
            });
        }
        nodes.push(LocalNode {
            node,
            local_port,
            receive_request: None,
            timeout_request: None,
        });
    }

    // 1 MiB, which requires a large number of datagrams.
    let blob = (0..256 * 1024u32)
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    let blob_hash = nodes[1].node.provide_blob(blob.clone());
    nodes[2].node.download_blob(blob_hash, blob.len());

    // Each iteration lets the nodes react to what has happened since the previous one, then
    // waits for a datagram or for a timer.
    loop {
        let now = start.elapsed();

        for local_node in &mut nodes {
            let wake_up = loop {
                match local_node.node.poll(now) {
                    p2p_lib::Output::SendDatagram(datagram) => match datagram.remote_address {
                        SocketAddr::V4(destination) => {
                            udp::emit_udp_ipv4_message(&udp::UdpIpv4Message {
                                tag: (),
                                local_port: local_node.local_port,
                                remote_address: destination.ip().octets(),
                                remote_port: u64::from(destination.port()),
                                payload: &datagram.payload,
                            });
                        }
                        SocketAddr::V6(destination) => {
                            udp::emit_udp_ipv6_message(&udp::UdpIpv6Message {
                                tag: (),
                                local_port: local_node.local_port,
                                remote_address: destination.ip().octets(),
                                remote_port: u64::from(destination.port()),
                                payload: &datagram.payload,
                            });
                        }
                    },
                    p2p_lib::Output::Event(p2p_lib::Event::BlobDownloaded {
                        blob: downloaded,
                        ..
                    }) => {
                        // The program terminates without waiting for the response.
                        test::emit_hello_request_with_id(
                            u32::MAX,
                            &test::HelloRequest(&if downloaded == blob {
                                format!(
                                    "p2p-test: downloaded {} bytes in {} ms",
                                    downloaded.len(),
                                    start.elapsed().as_millis()
                                )
                            } else {
                                String::from("p2p-test: the downloaded blob is wrong")
                            }),
                        );
                        return;
                    }
                    p2p_lib::Output::Idle { wake_up } => break wake_up,
                }
            };

            if local_node.receive_request.is_none() {
                request_id += 1;
                local_node.receive_request = Some(request_id);
                udp::emit_next_incoming_on_port_request_with_id(
                    request_id,
                    &udp::NextIncomingOnPortRequest {
                        tag: (),
                        local_port: local_node.local_port,
                    },
                );
            }
            // Timers can't be cancelled. If the node must now be woken up later than what has
            // been asked for, the response is simply received too early, and a new request is
            // then sent. If it must be woken up earlier, a new request is sent, and the response
            // to the previous one will be ignored.
            if let Some(wake_up) = wake_up
                && local_node
                    .timeout_request
                    .is_none_or(|(_, answered_at)| wake_up < answered_at)
            {
                request_id += 1;
                local_node.timeout_request = Some((request_id, wake_up));
                timer::emit_wake_up_in_request_with_id(
                    request_id,
                    &timer::WakeUpInRequest {
                        tag: (),
                        nanoseconds: u64::try_from(wake_up.saturating_sub(now).as_nanos())
                            .unwrap_or(u64::MAX),
                    },
                );
            }
        }

        let (id, message) = next_response();
        for local_node in &mut nodes {
            if local_node
                .timeout_request
                .is_some_and(|(timeout_id, _)| timeout_id == id)
            {
                local_node.timeout_request = None;
            }
            if local_node.receive_request != Some(id) {
                continue;
            }
            local_node.receive_request = None;

            // The ports are at most 65535, as otherwise the decoding fails.
            let (remote_address, payload) = match udp::NextIncomingOnPortResponse::decode(&message)
            {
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
            local_node
                .node
                .inject_datagram(start.elapsed(), remote_address, None, payload);
        }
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
