// Copyright 2026  Pierre Krieger

//! Peer-to-peer server. Handles the `p2p-server` interface, by running a node of the peer-to-peer
//! network of `p2p-lib` on top of the `udp` interface. Never terminates.
//!
//! Also handles the `content-address-fetch` interface, by downloading the payloads from the network
//! in the same way as the blobs of the `p2p-server` interface.
//!
//! The program doesn't run any node until it is asked to, and the node is shut down when the program
//! that has asked for it terminates. The node is identified by the public key of the machine, and
//! there is consequently never more than one. The private key is never known by this program, which
//! instead uses the `machine-id` interface in order to sign messages.
//!
//! The blobs that are downloaded are never entirely in memory. The node stops downloading when the
//! program that has asked for the blob is too far behind.
//!
//! The node is announced on the local network with multicast DNS, and is told about the nodes of
//! the other machines of the local network, as explained in `p2p-lib-mdns`. The node works without
//! it if the UDP port of multicast DNS is already in use or if the machine isn't connected to any network.
//!
//! The program waits for requests, for UDP datagrams, and for timers at the same time. It thus
//! sends its own requests with the `emit_*_with_id` functions and receives their responses with
//! [`kernel_bindings::next_message`], rather than waiting for the response to each request in turn.

extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
    vec::Vec,
};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    num::NonZero,
    ops::Range,
    time::Duration,
};
use std::time::Instant;

interface_bindings::interface_bindings_definitions_only!(
    "../../interfaces/content-address-fetch.cddl"
);
interface_bindings::interface_bindings_definitions_only!("../../interfaces/p2p-server.cddl");
interface_bindings::interface_bindings!("../../interfaces/machine-id.cddl");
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
    /// `public-key` request, for the public key of the given node.
    PublicKey {
        node: StartingNode,
        randomness_seed: [u8; 32],
    },
    /// `realtime-now` request, whose response is passed to the given node.
    RealtimeNow {
        node: StartingNode,
        randomness_seed: [u8; 32],
        public_key: [u8; 32],
    },
    /// `sign` request, for the node that listens on the given port.
    Sign { local_port: u64 },
    /// `next-incoming-on-port` request, for the node that listens on the given port.
    NextIncoming { local_port: u64 },
    /// `wake-up-in` request, for the node that listens on the given port.
    WakeUp { local_port: u64 },
    /// `bind` request, for the port of multicast DNS.
    MdnsBind,
    /// `join-ipv6-multicast` request, for the port of multicast DNS.
    MdnsJoin,
    /// `next-incoming-on-port` request, for the port of multicast DNS.
    MdnsNextIncoming,
    /// `wake-up-in` request, for multicast DNS.
    MdnsWakeUp,
}

/// Node that a program has asked to start, but that isn't running yet.
struct StartingNode {
    /// Public key of the program that has asked for the node to be started.
    requester: [u8; 32],
    /// Identifier of the request of `requester`, which must be answered.
    requester_id: u32,
    /// UDP port to listen on. Always between 1 and 65535.
    local_port: u64,
    bootstrap_nodes: Vec<p2p_lib::NodeAddress>,
    /// `true` if `requester` has terminated, in which case the node must not be started.
    cancelled: bool,
}

/// Blob that a program is downloading.
struct BlobDownload {
    /// Public key of the program that has asked for the blob.
    requester: [u8; 32],
    /// Interface that the blob has been asked through, either `p2p-server` or
    /// `content-address-fetch`. The download can only be used through this interface.
    interface: [u8; 32],
    hash: [u8; 32],
    /// Identifier of the `blob-download-start` or `fetch-start` request, if it hasn't been answered
    /// yet.
    start_request: Option<u32>,
    /// Identifiers of the `blob-download-next` or `fetch-next` requests that haven't been answered
    /// yet, starting with the oldest.
    next_requests: VecDeque<u32>,
    source: BlobSource,
    /// Total length of the blob in bytes, once it is known.
    blob_len: Option<u64>,
    /// Number of bytes at the start of the blob that have been obtained from `source`.
    received: u64,
    /// Data that has been obtained from `source` but not sent to the requester yet. None of the
    /// elements is empty.
    buffer: VecDeque<Vec<u8>>,
}

/// See [`BlobDownload::source`].
enum BlobSource {
    /// The blob is being downloaded from the network. Contains the download on each of the nodes that
    /// are running, unless it has finished. The keys are the UDP ports that the nodes listen on.
    Network(BTreeMap<u64, p2p_lib::DownloadId>),
    /// The blob is or was provided by a program.
    Provided(Arc<[u8]>),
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
    /// Identifiers of the `sign` requests that haven't been answered yet, and what to pass to the
    /// node alongside with each signature.
    signatures: BTreeMap<u32, p2p_lib::SignatureId>,
    /// Identifier of the `next-incoming-on-port` request that hasn't been answered yet.
    next_incoming: u32,
    /// Identifier of the latest `wake-up-in` request, and moment when it is answered, if it
    /// hasn't been answered yet.
    wake_up: Option<(u32, Duration)>,
}

fn main() {
    // All the moments passed to the nodes are measured since this one.
    let start = Instant::now();
    // Nodes that are running. The keys are the UDP ports that they listen on. Never contains more
    // than one element.
    let mut nodes = BTreeMap::<u64, RunningNode>::new();
    // The keys are the identifiers of the requests.
    let mut pending_requests = BTreeMap::<u32, PendingRequest>::new();

    // The keys are the identifiers of the downloads.
    let mut blob_downloads = BTreeMap::<u64, BlobDownload>::new();
    let mut next_blob_download_id = 0u64;
    // The keys are the hashes of the blobs.
    let mut provided_blobs = BTreeMap::<[u8; 32], ProvidedBlob>::new();
    // UDP ports of the running nodes that something has happened to since they were last polled.
    let mut nodes_to_poll = BTreeSet::<u64>::new();

    // Contains all the running nodes.
    let mut mdns = p2p_lib_mdns::Mdns::new();
    // `true` if the port of multicast DNS is bound and has joined the multicast group. `mdns` isn't
    // polled until then.
    let mut mdns_ready = false;
    // Same as `RunningNode::wake_up`, for `mdns`.
    let mut mdns_wake_up = None::<(u32, Duration)>;
    let mdns_port = u64::from(p2p_lib_mdns::MULTICAST_ADDRESS.port());
    udp::emit_bind_request_with_id(
        insert_request(&mut pending_requests, PendingRequest::MdnsBind),
        &udp::BindRequest {
            tag: (),
            local_port: mdns_port,
        },
    );

    // Each iteration lets the nodes react to what has happened to them, then waits for a message
    // and processes it.
    loop {
        if mdns_ready {
            loop {
                let now = start.elapsed();
                match mdns.poll(now) {
                    p2p_lib_mdns::Output::SendDatagram(payload) => {
                        udp::emit_udp_ipv6_message(&udp::UdpIpv6Message {
                            tag: (),
                            local_port: mdns_port,
                            remote_address: p2p_lib_mdns::MULTICAST_ADDRESS.ip().octets(),
                            // All the networks.
                            remote_network: 0,
                            remote_port: mdns_port,
                            payload: &payload,
                        });
                    }
                    p2p_lib_mdns::Output::Discovered(discovered) => {
                        for (local_port, node) in &mut nodes {
                            node.node.node_discovered(
                                now,
                                p2p_lib::NodeAddress {
                                    id: p2p_lib::NodeId(discovered.public_key),
                                    address: SocketAddr::V6(discovered.address),
                                },
                            );
                            nodes_to_poll.insert(*local_port);
                        }
                    }
                    p2p_lib_mdns::Output::Idle { wake_up } => {
                        // This works in the same way as for the nodes, see below.
                        if let Some(wake_up) = wake_up
                            && mdns_wake_up.is_none_or(|(_, answered_at)| wake_up < answered_at)
                        {
                            let request_id =
                                insert_request(&mut pending_requests, PendingRequest::MdnsWakeUp);
                            mdns_wake_up = Some((request_id, wake_up));
                            timer::emit_wake_up_in_request_with_id(
                                request_id,
                                &timer::WakeUpInRequest {
                                    tag: (),
                                    nanoseconds: u64::try_from(
                                        wake_up.saturating_sub(now).as_nanos(),
                                    )
                                    .unwrap_or(u64::MAX),
                                },
                            );
                        }
                        break;
                    }
                }
            }
        }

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
                                remote_network: u64::from(destination.scope_id()),
                                remote_port: u64::from(destination.port()),
                                payload: &datagram.payload,
                            });
                        }
                    },
                    p2p_lib::Output::Event(p2p_lib::Event::BlobData {
                        id: node_download_id,
                        blob_len,
                        offset,
                        mut data,
                    }) => {
                        let Some((download_id, download)) =
                            blob_downloads.iter_mut().find(|(_, download)| {
                                matches!(
                                    &download.source,
                                    BlobSource::Network(node_downloads)
                                        if node_downloads.get(&local_port)
                                            == Some(&node_download_id)
                                )
                            })
                        else {
                            // The downloads of the nodes are cancelled when they are removed from
                            // the list.
                            unreachable!()
                        };
                        let download_id = *download_id;
                        let data_end =
                            offset + u64::try_from(data.len()).unwrap_or_else(|_| unreachable!());
                        if data_end == blob_len
                            && let BlobSource::Network(node_downloads) = &mut download.source
                        {
                            // The node has finished, and its download must thus not be cancelled.
                            node_downloads.remove(&local_port);
                        }
                        // Another node might have been faster. No node is ever ahead of what has
                        // been received, as all of them return the data in order.
                        let already_received = download.received.min(data_end) - offset;
                        data.drain(
                            ..usize::try_from(already_received).unwrap_or_else(|_| unreachable!()),
                        );
                        download.blob_len = Some(blob_len);
                        download.received = download.received.max(data_end);
                        if !data.is_empty() {
                            download.buffer.push_back(data);
                        }
                        advance_blob_download(
                            download_id,
                            &mut blob_downloads,
                            &mut nodes,
                            &mut nodes_to_poll,
                        );
                    }
                    p2p_lib::Output::Sign {
                        id: signature_id,
                        message,
                    } => {
                        let request_id = insert_request(
                            &mut pending_requests,
                            PendingRequest::Sign { local_port },
                        );
                        node.signatures.insert(request_id, signature_id);
                        machine_id::emit_sign_request_with_id(
                            request_id,
                            &machine_id::SignRequest {
                                tag: (),
                                message: &message,
                            },
                        );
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

        // `request_id` is the identifier that `request` was sent with.
        let (request_id, request) = match message.kind {
            kernel_bindings::DeliveryKind::Request { interface, id }
                if interface == p2p_server::HASH || interface == content_address_fetch::HASH =>
            {
                // Hash of the blob whose download must be started, if any.
                let start_hash = if interface == content_address_fetch::HASH {
                    content_address_fetch::FetchStartRequest::decode(&message.content)
                        .ok()
                        .map(|request| request.hash)
                } else {
                    p2p_server::BlobDownloadStartRequest::decode(&message.content)
                        .ok()
                        .map(|request| request.hash)
                };
                if let Some(hash) = start_hash {
                    let download_id = next_blob_download_id;
                    next_blob_download_id += 1;
                    let source = if let Some(provided) = provided_blobs.get(&hash) {
                        BlobSource::Provided(provided.blob.clone())
                    } else {
                        // The window is set by `advance_blob_download`.
                        BlobSource::Network(
                            nodes
                                .iter_mut()
                                .map(|(local_port, node)| {
                                    let id = node.node.download_blob(p2p_lib::BlobHash(hash), 0..0);
                                    (*local_port, id)
                                })
                                .collect::<BTreeMap<_, _>>(),
                        )
                    };
                    blob_downloads.insert(
                        download_id,
                        BlobDownload {
                            requester: message.sender_public_key,
                            interface,
                            hash,
                            start_request: Some(id),
                            next_requests: VecDeque::new(),
                            source,
                            blob_len: None,
                            received: 0,
                            buffer: VecDeque::new(),
                        },
                    );
                    advance_blob_download(
                        download_id,
                        &mut blob_downloads,
                        &mut nodes,
                        &mut nodes_to_poll,
                    );
                    continue;
                }
                // Download whose next part is requested, if any.
                let next_download_id = if interface == content_address_fetch::HASH {
                    content_address_fetch::FetchNextRequest::decode(&message.content)
                        .ok()
                        .map(|request| request.fetch_id)
                } else {
                    p2p_server::BlobDownloadNextRequest::decode(&message.content)
                        .ok()
                        .map(|request| request.download_id)
                };
                if let Some(download_id) = next_download_id {
                    // The identifiers can be guessed, and are only valid for the requester.
                    if let Some(download) =
                        blob_downloads.get_mut(&download_id).filter(|download| {
                            download.requester == message.sender_public_key
                                && download.interface == interface
                        })
                    {
                        download.next_requests.push_back(id);
                        advance_blob_download(
                            download_id,
                            &mut blob_downloads,
                            &mut nodes,
                            &mut nodes_to_poll,
                        );
                    }
                    continue;
                }
                // Invalid requests are ignored and never answered. This includes all the other requests
                // of `content-address-fetch`.
                if interface != p2p_server::HASH {
                    continue;
                }
                let Ok(request) = p2p_server::StartNodeRequest::decode(&message.content) else {
                    continue;
                };
                // All the nodes would have the same public key, as it is the one of the machine.
                if !nodes.is_empty()
                    || pending_requests.values().any(|request| {
                        matches!(
                            request,
                            PendingRequest::Bind(_)
                                | PendingRequest::RandomnessSeed(_)
                                | PendingRequest::PublicKey { .. }
                                | PendingRequest::RealtimeNow { .. }
                        )
                    })
                {
                    respond_start_node(
                        &message.sender_public_key,
                        id,
                        p2p_server::StartNodeResponse::NodeAlreadyRunning(
                            p2p_server::NodeAlreadyRunning { tag: () },
                        ),
                    );
                    continue;
                }
                let request_id = insert_request(
                    &mut pending_requests,
                    PendingRequest::Bind(StartingNode {
                        requester: message.sender_public_key,
                        requester_id: id,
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
                if interface == p2p_server::HASH || interface == content_address_fetch::HASH =>
            {
                // Download to cancel, if any.
                let stop_download_id = if interface == content_address_fetch::HASH {
                    content_address_fetch::FetchStop::decode(&message.content)
                        .ok()
                        .map(|notification| notification.fetch_id)
                } else {
                    p2p_server::BlobDownloadStop::decode(&message.content)
                        .ok()
                        .map(|notification| notification.download_id)
                };
                if let Some(download_id) = stop_download_id {
                    if blob_downloads.get(&download_id).is_some_and(|download| {
                        download.requester == message.sender_public_key
                            && download.interface == interface
                    }) && let Some(download) = blob_downloads.remove(&download_id)
                    {
                        cancel_blob_download(&download, &mut nodes, &mut nodes_to_poll);
                    }
                    continue;
                }
                if interface != p2p_server::HASH {
                    continue;
                }
                if let Ok(p2p_server::BlobProvideStart { tag: (), blob }) =
                    p2p_server::BlobProvideStart::decode(&message.content)
                {
                    let hash = *blob_hash::Tree::new(blob).hash();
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
                    let download_ids = blob_downloads
                        .iter()
                        .filter(|(_, download)| {
                            download.hash == hash
                                && matches!(download.source, BlobSource::Network(_))
                        })
                        .map(|(id, _)| *id)
                        .collect::<Vec<_>>();
                    for download_id in download_ids {
                        let Some(download) = blob_downloads.get_mut(&download_id) else {
                            unreachable!()
                        };
                        cancel_blob_download(download, &mut nodes, &mut nodes_to_poll);
                        download.source = BlobSource::Provided(provided.blob.clone());
                        advance_blob_download(
                            download_id,
                            &mut blob_downloads,
                            &mut nodes,
                            &mut nodes_to_poll,
                        );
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
                    PendingRequest::Sign { local_port }
                        if nodes
                            .get(local_port)
                            .is_none_or(|node| !node.signatures.contains_key(&id)) =>
                    {
                        continue;
                    }
                    PendingRequest::MdnsWakeUp
                        if mdns_wake_up.is_none_or(|(latest_id, _)| latest_id != id) =>
                    {
                        continue;
                    }
                    _ => {}
                }
                (id, request)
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
                    mdns.remove_node(&node.node.id().0);
                    udp::emit_unbind_notification(&udp::UnbindNotification {
                        tag: (),
                        local_port: *local_port,
                    });
                    for download in blob_downloads.values_mut() {
                        if let BlobSource::Network(node_downloads) = &mut download.source {
                            node_downloads.remove(local_port);
                        }
                    }
                    false
                });
                // Cancel the downloads of this program.
                blob_downloads.retain(|_, download| {
                    if download.requester != message.sender_public_key {
                        return true;
                    }
                    cancel_blob_download(download, &mut nodes, &mut nodes_to_poll);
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
                    | PendingRequest::PublicKey { node, .. }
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
                    PendingRequest::PublicKey {
                        node,
                        // The response always contains the requested number of bytes.
                        randomness_seed: <[u8; 32]>::try_from(data)
                            .unwrap_or_else(|_| unreachable!()),
                    },
                );
                machine_id::emit_public_key_request_with_id(
                    request_id,
                    &machine_id::PublicKeyRequest { tag: () },
                );
                continue;
            }
            PendingRequest::PublicKey {
                node,
                randomness_seed,
            } => {
                let Ok(machine_id::PublicKeyResponse {
                    tag: (),
                    public_key,
                }) = machine_id::PublicKeyResponse::decode(&message.content)
                else {
                    unreachable!()
                };
                let request_id = insert_request(
                    &mut pending_requests,
                    PendingRequest::RealtimeNow {
                        node,
                        randomness_seed,
                        public_key,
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
                public_key,
            } => {
                let Ok(realtime_clock::RealtimeNowResponse {
                    tag: (),
                    nanoseconds,
                }) = realtime_clock::RealtimeNowResponse::decode(&message.content)
                else {
                    unreachable!()
                };
                if node.cancelled {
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
                        public_key,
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
                for download in blob_downloads.values_mut() {
                    let window = download.window();
                    if let BlobSource::Network(node_downloads) = &mut download.source
                        && download.blob_len != Some(download.received)
                    {
                        node_downloads.insert(
                            node.local_port,
                            p2p_node.download_blob(p2p_lib::BlobHash(download.hash), window),
                        );
                    }
                }
                for provided in provided_blobs.values() {
                    p2p_node.provide_blob(provided.blob.clone());
                }
                mdns.add_node(
                    start.elapsed(),
                    p2p_node.id().0,
                    // The ports are between 1 and 65535, as otherwise the decoding fails.
                    u16::try_from(node.local_port)
                        .ok()
                        .and_then(NonZero::new)
                        .unwrap_or_else(|| unreachable!()),
                );
                nodes.insert(
                    node.local_port,
                    RunningNode {
                        node: p2p_node,
                        requester: node.requester,
                        signatures: BTreeMap::new(),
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
            PendingRequest::Sign { local_port } => {
                let Ok(machine_id::SignResponse { tag: (), signature }) =
                    machine_id::SignResponse::decode(&message.content)
                else {
                    unreachable!()
                };
                let Some((node, signature_id)) = nodes.get_mut(&local_port).and_then(|node| {
                    let signature_id = node.signatures.remove(&request_id)?;
                    Some((node, signature_id))
                }) else {
                    // Checked above.
                    unreachable!()
                };
                node.node
                    .inject_signature(start.elapsed(), signature_id, &signature);
                nodes_to_poll.insert(local_port);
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
                            SocketAddr::V6(SocketAddrV6::new(
                                Ipv6Addr::from(datagram.remote_address),
                                u16::try_from(datagram.remote_port)
                                    .unwrap_or_else(|_| unreachable!()),
                                0,
                                // The network is only part of the address if it is a link-local
                                // one. The nodes would otherwise consider that the same remote has
                                // multiple addresses.
                                if Ipv6Addr::from(datagram.remote_address).is_unicast_link_local() {
                                    // At most `u32::MAX`, as otherwise the decoding fails.
                                    u32::try_from(datagram.remote_network)
                                        .unwrap_or_else(|_| unreachable!())
                                } else {
                                    0
                                },
                            )),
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
            PendingRequest::MdnsBind => {
                let Ok(udp::BindResponse { tag: (), success }) =
                    udp::BindResponse::decode(&message.content)
                else {
                    unreachable!()
                };
                if success {
                    udp::emit_join_ipv6_multicast_request_with_id(
                        insert_request(&mut pending_requests, PendingRequest::MdnsJoin),
                        &udp::JoinIpv6MulticastRequest {
                            tag: (),
                            local_port: mdns_port,
                            group_address: p2p_lib_mdns::MULTICAST_ADDRESS.ip().octets(),
                        },
                    );
                }
            }
            PendingRequest::MdnsJoin => {
                let Ok(udp::JoinIpv6MulticastResponse { tag: (), success }) =
                    udp::JoinIpv6MulticastResponse::decode(&message.content)
                else {
                    unreachable!()
                };
                if success {
                    mdns_ready = true;
                    udp::emit_next_incoming_on_port_request_with_id(
                        insert_request(&mut pending_requests, PendingRequest::MdnsNextIncoming),
                        &udp::NextIncomingOnPortRequest {
                            tag: (),
                            local_port: mdns_port,
                        },
                    );
                } else {
                    // Let other programs use the port.
                    udp::emit_unbind_notification(&udp::UnbindNotification {
                        tag: (),
                        local_port: mdns_port,
                    });
                }
            }
            PendingRequest::MdnsNextIncoming => {
                match udp::NextIncomingOnPortResponse::decode(&message.content) {
                    Ok(udp::NextIncomingOnPortResponse::UdpIpv6Message(datagram)) => {
                        mdns.inject_datagram(
                            start.elapsed(),
                            SocketAddrV6::new(
                                Ipv6Addr::from(datagram.remote_address),
                                u16::try_from(datagram.remote_port)
                                    .unwrap_or_else(|_| unreachable!()),
                                0,
                                u32::try_from(datagram.remote_network)
                                    .unwrap_or_else(|_| unreachable!()),
                            ),
                            datagram.payload,
                        );
                    }
                    // Only IPv6 is supported.
                    Ok(udp::NextIncomingOnPortResponse::UdpIpv4Message(_)) => {}
                    // The port is never unbound once it has joined the multicast group.
                    _ => unreachable!(),
                }
                udp::emit_next_incoming_on_port_request_with_id(
                    insert_request(&mut pending_requests, PendingRequest::MdnsNextIncoming),
                    &udp::NextIncomingOnPortRequest {
                        tag: (),
                        local_port: mdns_port,
                    },
                );
            }
            PendingRequest::MdnsWakeUp => mdns_wake_up = None,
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

impl BlobDownload {
    /// Returns the range of bytes of the blob that the nodes must download at the moment.
    fn window(&self) -> Range<u64> {
        let buffered = self.buffer.iter().map(Vec::len).sum::<usize>();
        let sent = self.received - u64::try_from(buffered).unwrap_or_else(|_| unreachable!());
        // Arbitrary amount of data to download in advance. It limits the speed of the downloads if
        // the latency is high, and is roughly the maximum amount of memory that a download uses.
        self.received..sent.saturating_add(4 * 1024 * 1024)
    }
}

/// Answers as many requests as possible about a download, then updates what the nodes must download.
/// The nodes whose state has changed are added to `nodes_to_poll`. The download is removed from the
/// list if it has finished.
///
/// # Panic
///
/// Panics if the download isn't in the list, or if one of its nodes isn't running.
fn advance_blob_download(
    download_id: u64,
    downloads: &mut BTreeMap<u64, BlobDownload>,
    nodes: &mut BTreeMap<u64, RunningNode>,
    nodes_to_poll: &mut BTreeSet<u64>,
) {
    let Some(download) = downloads.get_mut(&download_id) else {
        panic!("the download doesn't exist")
    };

    if let BlobSource::Provided(blob) = &download.source {
        download.blob_len = Some(u64::try_from(blob.len()).unwrap_or_else(|_| unreachable!()));
    }
    let Some(blob_len) = download.blob_len else {
        // Nothing has been downloaded yet.
        update_download_windows(download, nodes, nodes_to_poll);
        return;
    };

    let mut encoded = Vec::new();
    if let Some(request_id) = download.start_request.take() {
        if download.interface == content_address_fetch::HASH {
            content_address_fetch::FetchStarted {
                tag: (),
                fetch_id: download_id,
                payload_length: blob_len,
            }
            .encode_into(|bytes| encoded.extend_from_slice(bytes));
        } else {
            p2p_server::BlobDownloadStarted {
                tag: (),
                download_id,
                blob_length: blob_len,
            }
            .encode_into(|bytes| encoded.extend_from_slice(bytes));
        }
        kernel_bindings::respond(&download.requester, request_id, &encoded);
    }

    let mut finished = false;
    while let Some(request_id) = download.next_requests.front().copied() {
        if download.buffer.is_empty()
            && download.received != blob_len
            && let BlobSource::Provided(blob) = &download.source
        {
            // The blob is in memory, and thus its length fits in a `usize`.
            let start = usize::try_from(download.received).unwrap_or_else(|_| unreachable!());
            // The maximum length is arbitrary.
            let data = &blob[start..blob.len().min(start + 65536)];
            download.received += u64::try_from(data.len()).unwrap_or_else(|_| unreachable!());
            download.buffer.push_back(data.to_vec());
        }
        encoded.clear();
        if let Some(data) = download.buffer.front() {
            if download.interface == content_address_fetch::HASH {
                content_address_fetch::FetchData { tag: (), data }
                    .encode_into(|bytes| encoded.extend_from_slice(bytes));
            } else {
                p2p_server::BlobDownloadData { tag: (), data }
                    .encode_into(|bytes| encoded.extend_from_slice(bytes));
            }
        } else if download.received == blob_len {
            finished = true;
            if download.interface == content_address_fetch::HASH {
                content_address_fetch::FetchFinished { tag: () }
                    .encode_into(|bytes| encoded.extend_from_slice(bytes));
            } else {
                p2p_server::BlobDownloadFinished { tag: () }
                    .encode_into(|bytes| encoded.extend_from_slice(bytes));
            }
        } else {
            break;
        }
        kernel_bindings::respond(&download.requester, request_id, &encoded);
        download.next_requests.pop_front();
        download.buffer.pop_front();
    }

    if download.received == blob_len {
        // The nodes that haven't finished are no longer useful.
        cancel_blob_download(download, nodes, nodes_to_poll);
        if let BlobSource::Network(node_downloads) = &mut download.source {
            node_downloads.clear();
        }
    } else {
        update_download_windows(download, nodes, nodes_to_poll);
    }
    if finished {
        downloads.remove(&download_id);
    }
}

/// Updates the windows of the downloads of the nodes, and adds these nodes to `nodes_to_poll`.
///
/// # Panic
///
/// Panics if one of the nodes isn't running.
fn update_download_windows(
    download: &BlobDownload,
    nodes: &mut BTreeMap<u64, RunningNode>,
    nodes_to_poll: &mut BTreeSet<u64>,
) {
    let BlobSource::Network(node_downloads) = &download.source else {
        return;
    };
    let window = download.window();
    for (local_port, id) in node_downloads {
        let Some(node) = nodes.get_mut(local_port) else {
            panic!("the node isn't running")
        };
        node.node.set_download_window(*id, window.clone());
        nodes_to_poll.insert(*local_port);
    }
}

/// Cancels the downloads of the nodes, and adds these nodes to `nodes_to_poll`. The source of
/// `download` must be modified afterwards, or `download` be dropped.
///
/// # Panic
///
/// Panics if one of the nodes isn't running, or if one of the downloads has already finished or
/// been cancelled.
fn cancel_blob_download(
    download: &BlobDownload,
    nodes: &mut BTreeMap<u64, RunningNode>,
    nodes_to_poll: &mut BTreeSet<u64>,
) {
    let BlobSource::Network(node_downloads) = &download.source else {
        return;
    };
    for (local_port, id) in node_downloads {
        let Some(node) = nodes.get_mut(local_port) else {
            panic!("the node isn't running")
        };
        node.node.cancel_download(*id);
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
