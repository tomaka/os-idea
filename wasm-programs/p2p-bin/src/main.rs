// Copyright 2026  Pierre Krieger

//! Peer-to-peer server. Handles the `p2p-server` interface, by running nodes of the peer-to-peer
//! network of `p2p-lib` on top of the `udp` interface. Never terminates.
//!
//! The program doesn't run any node until it is asked to, and can run any number of nodes at the
//! same time. Each node has its own private key and UDP port, and is shut down when the program that
//! has asked for it terminates.
//!
//! The program waits for requests, for UDP datagrams, and for timers at the same time. It thus
//! sends its own requests with the `emit_*_with_id` functions and receives their responses with
//! [`kernel_bindings::next_message`], rather than waiting for the response to each request in turn.

extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use std::time::Instant;

interface_bindings::interface_bindings_definitions_only!("../../interfaces/p2p-server.cddl");
interface_bindings::interface_bindings!("../../interfaces/random.cddl");
interface_bindings::interface_bindings!("../../interfaces/realtime-clock.cddl");
interface_bindings::interface_bindings!("../../interfaces/timer.cddl");
interface_bindings::interface_bindings!("../../interfaces/udp.cddl");

/// Request sent by this program and that hasn't been answered yet.
enum PendingRequest {
    /// `bind` request, for the port of the given node.
    Bind(StartingNode),
    /// `generate` request, for the randomness seed of the given node.
    RandomnessSeed(StartingNode),
    /// `realtime-now` request, whose response is passed to the given node.
    RealtimeNow {
        node: StartingNode,
        randomness_seed: [u8; 32],
    },
    /// `next-incoming-on-port` request, for the node that listens on the given port.
    NextIncoming { local_port: u64 },
    /// `wake-up-in` request, for the node that listens on the given port.
    WakeUp { local_port: u64 },
}

/// Node that a program has asked to start, but that isn't running yet.
struct StartingNode {
    /// Public key of the program that has asked for the node to be started.
    requester: [u8; 32],
    /// Identifier of the request of `requester`, which must be answered.
    requester_id: u32,
    private_key: [u8; 32],
    /// UDP port to listen on. Always between 1 and 65535.
    local_port: u64,
    bootstrap_nodes: Vec<p2p_lib::NodeAddress>,
    /// `true` if `requester` has terminated, in which case the node must not be started.
    cancelled: bool,
}

/// Node that is running.
struct RunningNode {
    node: p2p_lib::Node,
    /// Public key of the program that has asked for the node to be started.
    requester: [u8; 32],
    private_key: [u8; 32],
    /// Identifier of the `next-incoming-on-port` request that hasn't been answered yet.
    next_incoming: u32,
    /// Identifier of the latest `wake-up-in` request, and moment when it is answered, if it
    /// hasn't been answered yet.
    wake_up: Option<(u32, Duration)>,
}

fn main() {
    // All the moments passed to the nodes are measured since this one.
    let start = Instant::now();
    // Nodes that are running. The keys are the UDP ports that they listen on.
    let mut nodes = BTreeMap::<u64, RunningNode>::new();
    // Private keys of all the nodes, either starting or running.
    let mut private_keys = BTreeSet::<[u8; 32]>::new();
    // The keys are the identifiers of the requests.
    let mut pending_requests = BTreeMap::<u32, PendingRequest>::new();

    // Each iteration waits for a message, processes it, then lets the node that it concerns, if
    // any, react to it.
    loop {
        let message = kernel_bindings::next_message();

        let request = match message.kind {
            kernel_bindings::DeliveryKind::Request { interface, id }
                if interface == p2p_server::HASH =>
            {
                // Invalid requests are ignored and never answered.
                let Ok(request) = p2p_server::StartNodeRequest::decode(&message.content) else {
                    continue;
                };
                if !private_keys.insert(request.private_key) {
                    respond_start_node(
                        &message.sender_public_key,
                        id,
                        p2p_server::StartNodeResponse::PrivateKeyAlreadyUsed(
                            p2p_server::PrivateKeyAlreadyUsed { tag: () },
                        ),
                    );
                    continue;
                }
                let request_id = insert_request(
                    &mut pending_requests,
                    PendingRequest::Bind(StartingNode {
                        requester: message.sender_public_key,
                        requester_id: id,
                        private_key: request.private_key,
                        local_port: request.udp_listening_port,
                        bootstrap_nodes: request
                            .bootstrap_nodes
                            .into_iter()
                            .map(|node| p2p_lib::NodeAddress {
                                id: p2p_lib::NodeId(node.public_key),
                                address: SocketAddr::new(
                                    match node.address {
                                        p2p_server::BootstrapNodeAddress::Ipv4Address(
                                            p2p_server::Ipv4Address(ip),
                                        ) => IpAddr::V4(Ipv4Addr::from(ip)),
                                        p2p_server::BootstrapNodeAddress::Ipv6Address(
                                            p2p_server::Ipv6Address(ip),
                                        ) => IpAddr::V6(Ipv6Addr::from(ip)),
                                    },
                                    // The ports are at most 65535, as otherwise the decoding
                                    // fails.
                                    u16::try_from(node.port).unwrap_or_else(|_| unreachable!()),
                                ),
                            })
                            .collect::<Vec<_>>(),
                        cancelled: false,
                    }),
                );
                udp::emit_bind_request_with_id(
                    request_id,
                    &udp::BindRequest {
                        tag: (),
                        local_port: request.udp_listening_port,
                    },
                );
                continue;
            }
            kernel_bindings::DeliveryKind::Response { id } => {
                let Some(request) = pending_requests.remove(&id) else {
                    // Only the requests sent by this program are answered, and only once.
                    unreachable!()
                };
                // Ignore the responses that concern a node that has been shut down, even if another
                // node now listens on the same port, and the requests to wake up a node that have
                // been replaced with a more recent one.
                match &request {
                    PendingRequest::NextIncoming { local_port }
                        if nodes
                            .get(local_port)
                            .is_none_or(|node| node.next_incoming != id) =>
                    {
                        continue;
                    }
                    PendingRequest::WakeUp { local_port }
                        if nodes
                            .get(local_port)
                            .and_then(|node| node.wake_up)
                            .is_none_or(|(latest_id, _)| latest_id != id) =>
                    {
                        continue;
                    }
                    _ => {}
                }
                request
            }
            kernel_bindings::DeliveryKind::HandlerTerminated { .. } => {
                panic!("the handler of an interface has terminated")
            }
            kernel_bindings::DeliveryKind::UserTerminated => {
                // Shut down all the nodes that this program has started. The other nodes of the
                // network notice it because these nodes stop answering.
                nodes.retain(|local_port, node| {
                    if node.requester != message.sender_public_key {
                        return true;
                    }
                    private_keys.remove(&node.private_key);
                    udp::emit_unbind_notification(&udp::UnbindNotification {
                        tag: (),
                        local_port: *local_port,
                    });
                    false
                });
                for request in pending_requests.values_mut() {
                    if let PendingRequest::Bind(node)
                    | PendingRequest::RandomnessSeed(node)
                    | PendingRequest::RealtimeNow { node, .. } = request
                        && node.requester == message.sender_public_key
                    {
                        node.cancelled = true;
                    }
                }
                continue;
            }
            _ => continue,
        };

        // Process the response to the request. The handlers of the interfaces used below always
        // send valid responses.
        let local_port = match request {
            PendingRequest::Bind(node) => {
                let Ok(udp::BindResponse { tag: (), success }) =
                    udp::BindResponse::decode(&message.content)
                else {
                    unreachable!()
                };
                if !success {
                    private_keys.remove(&node.private_key);
                    respond_start_node(
                        &node.requester,
                        node.requester_id,
                        p2p_server::StartNodeResponse::UdpPortOccupied(
                            p2p_server::UdpPortOccupied { tag: () },
                        ),
                    );
                    continue;
                }
                let request_id =
                    insert_request(&mut pending_requests, PendingRequest::RandomnessSeed(node));
                random::emit_generate_request_with_id(
                    request_id,
                    &random::GenerateRequest {
                        tag: (),
                        length: 32,
                    },
                );
                continue;
            }
            PendingRequest::RandomnessSeed(node) => {
                let Ok(random::GenerateResponse { tag: (), data }) =
                    random::GenerateResponse::decode(&message.content)
                else {
                    unreachable!()
                };
                let request_id = insert_request(
                    &mut pending_requests,
                    PendingRequest::RealtimeNow {
                        node,
                        // The response always contains the requested number of bytes.
                        randomness_seed: <[u8; 32]>::try_from(data)
                            .unwrap_or_else(|_| unreachable!()),
                    },
                );
                realtime_clock::emit_realtime_now_request_with_id(
                    request_id,
                    &realtime_clock::RealtimeNowRequest { tag: () },
                );
                continue;
            }
            PendingRequest::RealtimeNow {
                node,
                randomness_seed,
            } => {
                let Ok(realtime_clock::RealtimeNowResponse {
                    tag: (),
                    nanoseconds,
                }) = realtime_clock::RealtimeNowResponse::decode(&message.content)
                else {
                    unreachable!()
                };
                if node.cancelled {
                    private_keys.remove(&node.private_key);
                    udp::emit_unbind_notification(&udp::UnbindNotification {
                        tag: (),
                        local_port: node.local_port,
                    });
                    continue;
                }
                let request_id = insert_request(
                    &mut pending_requests,
                    PendingRequest::NextIncoming {
                        local_port: node.local_port,
                    },
                );
                udp::emit_next_incoming_on_port_request_with_id(
                    request_id,
                    &udp::NextIncomingOnPortRequest {
                        tag: (),
                        local_port: node.local_port,
                    },
                );
                nodes.insert(
                    node.local_port,
                    RunningNode {
                        node: p2p_lib::Node::new(
                            start.elapsed(),
                            p2p_lib::Config {
                                private_key: node.private_key,
                                randomness_seed,
                                // Arbitrary value. Changing it creates a different network.
                                network_id: *b"redshirt peer-to-peer network v1",
                                bootstrap_nodes: node.bootstrap_nodes,
                                target_outgoing_connections: 25,
                                max_incoming_connections: 100,
                                max_provider_records: 65536,
                                realtime: Duration::from_nanos(nanoseconds),
                            },
                        ),
                        requester: node.requester,
                        private_key: node.private_key,
                        next_incoming: request_id,
                        wake_up: None,
                    },
                );
                respond_start_node(
                    &node.requester,
                    node.requester_id,
                    p2p_server::StartNodeResponse::NodeStarted(p2p_server::NodeStarted { tag: () }),
                );
                node.local_port
            }
            PendingRequest::NextIncoming { local_port } => {
                // The ports are at most 65535, as otherwise the decoding fails.
                let (remote_address, payload) =
                    match udp::NextIncomingOnPortResponse::decode(&message.content) {
                        Ok(udp::NextIncomingOnPortResponse::UdpIpv4Message(datagram)) => (
                            SocketAddr::new(
                                IpAddr::V4(Ipv4Addr::from(datagram.remote_address)),
                                u16::try_from(datagram.remote_port)
                                    .unwrap_or_else(|_| unreachable!()),
                            ),
                            datagram.payload,
                        ),
                        Ok(udp::NextIncomingOnPortResponse::UdpIpv6Message(datagram)) => (
                            SocketAddr::new(
                                IpAddr::V6(Ipv6Addr::from(datagram.remote_address)),
                                u16::try_from(datagram.remote_port)
                                    .unwrap_or_else(|_| unreachable!()),
                            ),
                            datagram.payload,
                        ),
                        // The port is only unbound when the node is shut down.
                        _ => unreachable!(),
                    };
                let Some(node) = nodes.get_mut(&local_port) else {
                    // Checked above.
                    unreachable!()
                };
                node.node
                    .inject_datagram(start.elapsed(), remote_address, None, payload);
                let request_id = insert_request(
                    &mut pending_requests,
                    PendingRequest::NextIncoming { local_port },
                );
                node.next_incoming = request_id;
                udp::emit_next_incoming_on_port_request_with_id(
                    request_id,
                    &udp::NextIncomingOnPortRequest {
                        tag: (),
                        local_port,
                    },
                );
                local_port
            }
            PendingRequest::WakeUp { local_port } => {
                let Some(node) = nodes.get_mut(&local_port) else {
                    // Checked above.
                    unreachable!()
                };
                node.wake_up = None;
                local_port
            }
        };

        let Some(node) = nodes.get_mut(&local_port) else {
            // The node has been accessed just above.
            unreachable!()
        };
        let now = start.elapsed();
        let wake_up = loop {
            match node.node.poll(now) {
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

        // Timers can't be cancelled. If the node must now be woken up later than what has been
        // asked for, the response is simply received too early, and a new request is then sent.
        // If it must be woken up earlier, a new request is sent, and the response to the
        // previous one will be ignored.
        if let Some(wake_up) = wake_up
            && node
                .wake_up
                .is_none_or(|(_, answered_at)| wake_up < answered_at)
        {
            let request_id =
                insert_request(&mut pending_requests, PendingRequest::WakeUp { local_port });
            node.wake_up = Some((request_id, wake_up));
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
}

/// Inserts a request in the list, and returns the identifier that it must be sent with.
///
/// The identifier 0 is never used, as it is the one that the WASI functions use.
///
/// # Panic
///
/// Panics if all the identifiers are used.
fn insert_request(
    pending_requests: &mut BTreeMap<u32, PendingRequest>,
    request: PendingRequest,
) -> u32 {
    // The identifiers that aren't used anymore are reused, starting from the lowest.
    let Some(id) = (1..=u32::MAX).find(|id| !pending_requests.contains_key(id)) else {
        panic!("too many requests in progress")
    };
    pending_requests.insert(id, request);
    id
}

/// Answers the request to start a node that has been sent by `requester` with the identifier `id`,
/// and that must not have been answered yet.
fn respond_start_node(requester: &[u8; 32], id: u32, response: p2p_server::StartNodeResponse) {
    let mut encoded = Vec::new();
    response.encode_into(|bytes| encoded.extend_from_slice(bytes));
    kernel_bindings::respond(requester, id, &encoded);
}
