// Copyright 2026  Pierre Krieger

//! Peer-to-peer server. Handles the `p2p-server` interface, by running nodes of the peer-to-peer
//! network of `p2p-lib` on top of the `udp` interface. Never terminates.
//!
//! The program doesn't run any node until it is asked to, and can run any number of nodes at the
//! same time. Each node has its own private key and UDP port, and is shut down when the program that
//! has asked for it terminates.
//!
//! Blobs are downloaded through all the nodes at the same time, as the nodes don't necessarily know
//! the same part of the network. The first node that finishes a download wins. Similarly, blobs are
//! provided through all the nodes.
//!
//! The program waits for requests, for UDP datagrams, and for timers at the same time. It thus
//! sends its own requests with the `emit_*_with_id` functions and receives their responses with
//! [`kernel_bindings::next_message`], rather than waiting for the response to each request in turn.

extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec::Vec,
};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZero,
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

/// Blob that at least one program has asked for, and that hasn't been downloaded yet.
struct BlobRequest {
    /// Public keys of the programs that have asked for the blob, and identifiers of their
    /// requests, which must all be answered. Never empty.
    requesters: Vec<([u8; 32], u32)>,
    /// Download of the blob on each of the nodes that are running. The keys are the UDP ports that
    /// the nodes listen on.
    downloads: BTreeMap<u64, p2p_lib::DownloadId>,
}

/// Blob that all the running nodes provide.
struct ProvidedBlob {
    blob: Arc<[u8]>,
    /// Number of references to the blob that each program has. The keys are the public keys of the
    /// programs. Never empty.
    references: BTreeMap<[u8; 32], NonZero<u64>>,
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

    // The keys are the hashes of the blobs.
    let mut blob_requests = BTreeMap::<[u8; 32], BlobRequest>::new();
    // The keys are the hashes of the blobs. Never contains any of the keys of `blob_requests`.
    let mut provided_blobs = BTreeMap::<[u8; 32], ProvidedBlob>::new();
    // UDP ports of the running nodes that something has happened to since they were last polled.
    let mut nodes_to_poll = BTreeSet::<u64>::new();

    // Each iteration lets the nodes react to what has happened to them, then waits for a message
    // and processes it.
    loop {
        while let Some(local_port) = nodes_to_poll.pop_first() {
            let now = start.elapsed();
            let (node, wake_up) = loop {
                let Some(node) = nodes.get_mut(&local_port) else {
                    // The list only contains nodes that are running.
                    unreachable!()
                };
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
                    p2p_lib::Output::Event(p2p_lib::Event::BlobDownloaded { id, blob }) => {
                        let Some((_, mut request)) = blob_requests
                            .extract_if(.., |_, request| {
                                request.downloads.get(&local_port) == Some(&id)
                            })
                            .next()
                        else {
                            // Downloads are cancelled when their request is removed.
                            unreachable!()
                        };
                        // This download has finished, and thus must not be cancelled.
                        request.downloads.remove(&local_port);
                        cancel_downloads(&request.downloads, &mut nodes, &mut nodes_to_poll);
                        respond_get_blob_by_hash(&request.requesters, &blob);
                    }
                    p2p_lib::Output::Idle { wake_up } => break (node, wake_up),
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

        let message = kernel_bindings::next_message();

        let request = match message.kind {
            kernel_bindings::DeliveryKind::Request { interface, id }
                if interface == p2p_server::HASH =>
            {
                if let Ok(p2p_server::GetBlobByHashRequest { tag: (), hash }) =
                    p2p_server::GetBlobByHashRequest::decode(&message.content)
                {
                    if let Some(provided) = provided_blobs.get(&hash) {
                        respond_get_blob_by_hash(
                            &[(message.sender_public_key, id)],
                            &provided.blob,
                        );
                        continue;
                    }
                    blob_requests
                        .entry(hash)
                        .or_insert_with(|| BlobRequest {
                            requesters: Vec::new(),
                            downloads: nodes
                                .iter_mut()
                                .map(|(local_port, node)| {
                                    nodes_to_poll.insert(*local_port);
                                    (*local_port, start_download(&mut node.node, hash))
                                })
                                .collect::<BTreeMap<_, _>>(),
                        })
                        .requesters
                        .push((message.sender_public_key, id));
                    continue;
                }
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
            kernel_bindings::DeliveryKind::Notification { interface }
                if interface == p2p_server::HASH =>
            {
                if let Ok(p2p_server::BlobProvideStart { tag: (), blob }) =
                    p2p_server::BlobProvideStart::decode(&message.content)
                {
                    let hash = *blake3::hash(blob).as_bytes();
                    let provided = provided_blobs.entry(hash).or_insert_with(|| {
                        let blob = Arc::<[u8]>::from(blob);
                        for (local_port, node) in &mut nodes {
                            node.node.provide_blob(blob.clone());
                            nodes_to_poll.insert(*local_port);
                        }
                        ProvidedBlob {
                            blob,
                            references: BTreeMap::new(),
                        }
                    });
                    provided
                        .references
                        .entry(message.sender_public_key)
                        .and_modify(|count| *count = count.saturating_add(1))
                        .or_insert(NonZero::<u64>::MIN);
                    // It is no longer necessary to download the blob.
                    if let Some(request) = blob_requests.remove(&hash) {
                        cancel_downloads(&request.downloads, &mut nodes, &mut nodes_to_poll);
                        respond_get_blob_by_hash(&request.requesters, &provided.blob);
                    }
                } else if let Ok(p2p_server::BlobProvideStop { tag: (), hash }) =
                    p2p_server::BlobProvideStop::decode(&message.content)
                    && let Some(provided) = provided_blobs.get_mut(&hash)
                    && let Some(count) = provided.references.get_mut(&message.sender_public_key)
                {
                    if let Some(new_count) = NonZero::new(count.get() - 1) {
                        *count = new_count;
                    } else {
                        provided.references.remove(&message.sender_public_key);
                    }
                    if provided.references.is_empty() {
                        provided_blobs.remove(&hash);
                        stop_providing(&hash, &mut nodes, &mut nodes_to_poll);
                    }
                }
                // Invalid notifications are ignored.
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
                    for request in blob_requests.values_mut() {
                        request.downloads.remove(local_port);
                    }
                    false
                });
                // Cancel the downloads that only this program has asked for.
                blob_requests.retain(|_, request| {
                    request
                        .requesters
                        .retain(|(requester, _)| *requester != message.sender_public_key);
                    if !request.requesters.is_empty() {
                        return true;
                    }
                    cancel_downloads(&request.downloads, &mut nodes, &mut nodes_to_poll);
                    false
                });
                // Remove all the references of this program.
                provided_blobs.retain(|hash, provided| {
                    provided.references.remove(&message.sender_public_key);
                    if !provided.references.is_empty() {
                        return true;
                    }
                    stop_providing(hash, &mut nodes, &mut nodes_to_poll);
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
        match request {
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
                let mut p2p_node = p2p_lib::Node::new(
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
                );
                for (hash, request) in &mut blob_requests {
                    request
                        .downloads
                        .insert(node.local_port, start_download(&mut p2p_node, *hash));
                }
                for provided in provided_blobs.values() {
                    p2p_node.provide_blob(provided.blob.clone());
                }
                nodes.insert(
                    node.local_port,
                    RunningNode {
                        node: p2p_node,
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
                nodes_to_poll.insert(node.local_port);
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
                nodes_to_poll.insert(local_port);
            }
            PendingRequest::WakeUp { local_port } => {
                let Some(node) = nodes.get_mut(&local_port) else {
                    // Checked above.
                    unreachable!()
                };
                node.wake_up = None;
                nodes_to_poll.insert(local_port);
            }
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

/// Starts downloading a blob through the given node.
fn start_download(node: &mut p2p_lib::Node, hash: [u8; 32]) -> p2p_lib::DownloadId {
    // The nodes that provide the blob aren't trusted, and could otherwise exhaust the memory of
    // this program. The value is documented in the interface.
    // TODO: this limit is arbitrary; find a way to download blobs of any size without letting the
    // providers exhaust the memory
    node.download_blob(p2p_lib::BlobHash(hash), 256 * 1024 * 1024)
}

/// Cancels downloads that are in progress. The keys of `downloads` are the UDP ports of the nodes,
/// which are added to `nodes_to_poll`.
///
/// # Panic
///
/// Panics if one of the nodes isn't running, or if one of the downloads has already finished or
/// been cancelled.
fn cancel_downloads(
    downloads: &BTreeMap<u64, p2p_lib::DownloadId>,
    nodes: &mut BTreeMap<u64, RunningNode>,
    nodes_to_poll: &mut BTreeSet<u64>,
) {
    for (local_port, download_id) in downloads {
        let Some(node) = nodes.get_mut(local_port) else {
            panic!("the node isn't running")
        };
        node.node.cancel_download(*download_id);
        nodes_to_poll.insert(*local_port);
    }
}

/// Makes all the nodes stop providing a blob, and adds them to `nodes_to_poll`.
fn stop_providing(
    hash: &[u8; 32],
    nodes: &mut BTreeMap<u64, RunningNode>,
    nodes_to_poll: &mut BTreeSet<u64>,
) {
    for (local_port, node) in nodes {
        node.node.stop_providing_blob(&p2p_lib::BlobHash(*hash));
        nodes_to_poll.insert(*local_port);
    }
}

/// Answers requests to download the given blob. `requesters` contains the public keys of the
/// programs that have sent the requests and the identifiers of these requests, which must not have
/// been answered yet.
fn respond_get_blob_by_hash(requesters: &[([u8; 32], u32)], blob: &[u8]) {
    let mut encoded = Vec::new();
    p2p_server::GetBlobByHashResponse { tag: (), blob }
        .encode_into(|bytes| encoded.extend_from_slice(bytes));
    for (requester, id) in requesters {
        kernel_bindings::respond(requester, *id, &encoded);
    }
}
