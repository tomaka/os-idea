#![cfg(test)]

use super::{
    BlobHash, Config, ConnectionKind, DownloadId, Event, Node, NodeAddress, NodeId, Output,
    SignatureId, is_address_shareable,
    message::{self, Nodes, Provider, Request},
    providers::ProviderStore,
    routing_table::{RoutingTable, distance},
};
use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};
use chacha20::rand_core::{Rng as _, SeedableRng as _};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

/// Simulates a network of nodes that start and stop, and that provide and download blobs, some of
/// them maliciously, while datagrams are delayed and dropped.
///
/// During a second phase, the network becomes reliable and the nodes stop changing. All the
/// downloads that can succeed must then succeed, and all the nodes must have enough connections.
#[test]
fn fuzz_network() {
    /// Machine that a node can run on.
    struct Machine {
        address: SocketAddr,
        private_key: [u8; 32],
        /// `true` if the machine only receives datagrams from addresses that it has already sent
        /// a datagram to.
        nat: bool,
        /// `true` if the node sends wrong data instead of the blobs that it claims to provide, and
        /// gives wrong addresses for the other nodes.
        malicious: bool,
        /// Percentage of the large datagrams sent by the machine that are always lost, even
        /// during the second phase.
        large_loss_percent: u32,
        /// Addresses that the machine has sent datagrams to.
        contacted: BTreeSet<SocketAddr>,
        /// When to start the node if it isn't running.
        next_start: Duration,
        running: Option<Running>,
    }

    struct Running {
        node: Node,
        wake_up: Option<Duration>,
        /// Indices of the blobs that the node provides.
        provided: BTreeSet<usize>,
        /// Downloads in progress.
        downloads: BTreeMap<DownloadId, TestDownload>,
        /// Messages that the node has asked to sign, by time when the signature is ready.
        signatures: BTreeMap<(Duration, SignatureId), Vec<u8>>,
    }

    struct TestDownload {
        /// Index of the blob.
        blob: usize,
        /// Offset within the blob of the next data.
        position: usize,
        /// End of the window that has been passed to the node.
        window_end: u64,
        /// When to extend the window, if the download is paused.
        resume: Option<Duration>,
    }

    struct Flight {
        source: SocketAddr,
        destination: SocketAddr,
        payload: Vec<u8>,
    }

    // In order to reproduce a failure, replace this value with the one printed by the failed
    // test.
    let seed: u64 = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8);
    println!("seed: {seed}");
    let mut rng = chacha20::ChaCha20Rng::seed_from_u64(seed);

    let num_machines = [2, 4, 8, 16][usize::try_from(rng.next_u32() % 4).unwrap()];
    let target_connections = [1, 3, 8, 25][usize::try_from(rng.next_u32() % 4).unwrap()];
    let limited_incoming = rng.next_u32() % 5 == 0;
    let loss_percent = [0, 0, 2, 10][usize::try_from(rng.next_u32() % 4).unwrap()];
    let latency_micros = [100, 5_000, 50_000][usize::try_from(rng.next_u32() % 3).unwrap()];
    let nat_enabled = rng.next_u32() % 2 == 0;
    let malicious_enabled = rng.next_u32() % 2 == 0;
    let churn_enabled = rng.next_u32() % 3 != 0;
    // If `true`, there are no bootstrap nodes. Instead, the nodes are told about each other when one
    // of them starts.
    let local_discovery = rng.next_u32() % 4 == 0;
    // With a single outgoing connection each and no bootstrap node in common, the nodes can form
    // several groups that aren't connected to each other.
    let target_connections = if local_discovery {
        target_connections.max(3)
    } else {
        target_connections
    };
    println!(
        "machines: {num_machines}, target: {target_connections}, limited incoming: \
         {limited_incoming}, loss: {loss_percent}%, latency: {latency_micros}µs, nat: \
         {nat_enabled}, malicious: {malicious_enabled}, churn: {churn_enabled}, \
         local discovery: {local_discovery}"
    );

    // The first blob is sometimes empty. All the blobs are different.
    let blobs = (0..6u8)
        .map(|index| {
            let max_len =
                [1, 1_000, 100_000, 1_000_000][usize::try_from(rng.next_u32() % 4).unwrap()];
            let mut blob = vec![0; usize::try_from(rng.next_u32()).unwrap() % max_len];
            rng.fill_bytes(&mut blob);
            if index != 0 {
                blob.push(index);
            }
            blob
        })
        .collect::<Vec<_>>();
    let hashes = blobs
        .iter()
        .map(|blob| BlobHash(*blob_hash::Tree::new(blob).hash()))
        .collect::<Vec<_>>();

    let start = Duration::from_millis(rng.next_u64() % 1_000_000_000);

    // The first two machines are the bootstrap nodes.
    let mut machines = (0..num_machines)
        .map(|index: u16| {
            let mut private_key = [0; 32];
            rng.fill_bytes(&mut private_key);
            let [high, low] = index.to_be_bytes();
            let malicious = index >= 2 && malicious_enabled && rng.next_u32() % 4 == 0;
            Machine {
                address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(80, 0, high, low)), 1000),
                private_key,
                nat: index >= 2 && nat_enabled && rng.next_u32() % 4 == 0,
                malicious,
                large_loss_percent: if malicious {
                    [0, 0, 60, 90][usize::try_from(rng.next_u32() % 4).unwrap()]
                } else {
                    0
                },
                contacted: BTreeSet::new(),
                next_start: start + Duration::from_millis(rng.next_u64() % 10_000),
                running: None,
            }
        })
        .collect::<Vec<_>>();
    let node_addresses = machines
        .iter()
        .map(|machine| NodeAddress {
            id: NodeId(
                ed25519_dalek::SigningKey::from_bytes(&machine.private_key)
                    .verifying_key()
                    .to_bytes(),
            ),
            address: machine.address,
        })
        .collect::<Vec<_>>();

    let mut now = start;
    let mut network = BTreeMap::<(Duration, u64), Flight>::new();
    let mut num_flights = 0u64;
    let mut num_downloaded = 0u32;
    let mut remaining_actions = 50 + rng.next_u32() % 200;
    let mut next_action = now;
    let mut settle_limit = None;
    // Once everything has succeeded, small networks continue to run for a long time.
    let mut idle_until = None;
    let mut idle_finished = false;

    loop {
        // Machines whose node must be polled.
        let mut dirty = BTreeSet::<usize>::new();

        while let Some(entry) = network.first_entry().filter(|entry| entry.key().0 <= now) {
            let flight = entry.remove();
            let Some((index, machine)) = machines
                .iter_mut()
                .enumerate()
                .find(|(_, machine)| machine.address == flight.destination)
            else {
                continue;
            };
            if machine.nat && !machine.contacted.contains(&flight.source) {
                continue;
            }
            if let Some(running) = &mut machine.running {
                running
                    .node
                    .inject_datagram(now, flight.source, None, &flight.payload);
                dirty.insert(index);
            }
        }

        if remaining_actions != 0 && next_action <= now {
            remaining_actions -= 1;
            next_action = now + Duration::from_micros(rng.next_u64() % 2_000_000);
            let index = usize::try_from(rng.next_u32()).unwrap() % machines.len();
            let blob = usize::try_from(rng.next_u32()).unwrap() % blobs.len();
            let roll = rng.next_u32() % 100;
            let machine = &mut machines[index];
            dirty.insert(index);
            if let Some(running) = &mut machine.running {
                if roll < 30 {
                    let hash = running.node.provide_blob(blobs[blob].clone().into());
                    assert_eq!(hash, hashes[blob]);
                    if machine.malicious {
                        let Some(provided) = running.node.provided.get_mut(&hash) else {
                            panic!()
                        };
                        // Either send an entirely different blob, or alter only one of the pieces.
                        let mut altered = provided.blob.to_vec();
                        if rng.next_u32() % 2 == 0 {
                            altered.push(1);
                            provided.tree = Arc::new(blob_hash::Tree::new(&altered));
                        } else if !altered.is_empty() {
                            let index = usize::try_from(rng.next_u32()).unwrap() % altered.len();
                            altered[index] ^= 1;
                        }
                        provided.blob = altered.into();
                    } else {
                        running.provided.insert(blob);
                    }
                } else if roll < 40 {
                    let stopped = running.node.stop_providing_blob(&hashes[blob]);
                    assert!(machine.malicious || stopped == running.provided.contains(&blob));
                    running.provided.remove(&blob);
                } else if roll < 75 {
                    // Some downloads start in the middle of the blob, and some are regularly
                    // paused.
                    let start = if rng.next_u32() % 3 == 0 {
                        usize::try_from(rng.next_u32()).unwrap() % (blobs[blob].len() + 1)
                    } else {
                        0
                    };
                    let window_end = if rng.next_u32() % 2 == 0 {
                        u64::from(rng.next_u32() % 200_000)
                    } else {
                        u64::MAX
                    };
                    // A malicious node believes its own corrupted blob to be correct.
                    if !machine.malicious {
                        let id = running
                            .node
                            .download_blob(hashes[blob], u64::try_from(start).unwrap()..window_end);
                        let download = TestDownload {
                            blob,
                            position: start,
                            window_end,
                            // The window might be empty from the start.
                            resume: Some(now),
                        };
                        assert!(running.downloads.insert(id, download).is_none());
                    }
                } else if roll < 85 {
                    if let Some((id, _)) = running.downloads.pop_first() {
                        running.node.cancel_download(id);
                    }
                } else if roll < 90 {
                    // Random datagram.
                    let mut payload = vec![0; usize::try_from(rng.next_u32() % 1500).unwrap()];
                    rng.fill_bytes(&mut payload);
                    running.node.inject_datagram(
                        now,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(80, 1, 0, 0)), 1),
                        None,
                        &payload,
                    );
                } else if churn_enabled {
                    machine.running = None;
                    machine.next_start = now + Duration::from_millis(rng.next_u64() % 60_000);
                }
            }
        }

        // Start the nodes that aren't running, either when it is time or for the second phase.
        let mut started = Vec::new();
        for (index, machine) in machines.iter_mut().enumerate() {
            if machine.running.is_some() || (remaining_actions != 0 && machine.next_start > now) {
                continue;
            }
            let mut randomness_seed = [0; 32];
            rng.fill_bytes(&mut randomness_seed);
            machine.running = Some(Running {
                node: Node::new(
                    now,
                    Config {
                        public_key: node_addresses[index].id.0,
                        randomness_seed,
                        network_id: [5; 32],
                        bootstrap_nodes: if local_discovery {
                            Vec::new()
                        } else {
                            node_addresses[..2].to_vec()
                        },
                        target_outgoing_connections: target_connections,
                        max_incoming_connections: if limited_incoming { 4 } else { 1000 },
                        max_provider_records: 1000,
                        realtime: Duration::from_secs(1_800_000_000) + now,
                    },
                ),
                wake_up: None,
                provided: BTreeSet::new(),
                downloads: BTreeMap::new(),
                signatures: BTreeMap::new(),
            });
            started.push(index);
            dirty.insert(index);
        }
        if local_discovery {
            for started in started {
                for index in 0..machines.len() {
                    for (local, remote) in [(index, started), (started, index)] {
                        if machines[remote].running.is_some()
                            && let Some(running) = &mut machines[local].running
                        {
                            running.node.node_discovered(now, node_addresses[remote]);
                            dirty.insert(local);
                        }
                    }
                }
            }
        }

        for (index, machine) in machines.iter_mut().enumerate() {
            if let Some(running) = &mut machine.running {
                for (id, download) in &mut running.downloads {
                    if download.resume.is_none_or(|resume| resume > now) {
                        continue;
                    }
                    download.resume = None;
                    let position = u64::try_from(download.position).unwrap();
                    if position >= download.window_end {
                        download.window_end = position + 1 + u64::from(rng.next_u32() % 200_000);
                        running
                            .node
                            .set_download_window(*id, position..download.window_end);
                        dirty.insert(index);
                    }
                }
                while let Some(entry) = running
                    .signatures
                    .first_entry()
                    .filter(|entry| entry.key().0 <= now)
                {
                    let ((_, id), message) = entry.remove_entry();
                    let signature = ed25519_dalek::Signer::sign(
                        &ed25519_dalek::SigningKey::from_bytes(&machine.private_key),
                        &message,
                    );
                    running
                        .node
                        .inject_signature(now, id, &signature.to_bytes());
                    dirty.insert(index);
                }
            }
            if let Some(running) = &machine.running
                && running.wake_up.is_some_and(|wake_up| wake_up <= now)
            {
                dirty.insert(index);
            }
        }

        for index in dirty {
            let machine = &mut machines[index];
            let Some(running) = &mut machine.running else {
                continue;
            };
            if machine.malicious {
                // Associate a wrong address to everything that the node might tell others about.
                let wrong_address = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(80, 2, 0, 0)), 1);
                for node in running.node.known_nodes_unordered().collect::<Vec<_>>() {
                    running
                        .node
                        .routing_table
                        .insert(now, node.id, wrong_address);
                }
                let now_millis = running.node.now_millis();
                for hash in &hashes {
                    let providers = running
                        .node
                        .provider_store
                        .providers_unordered(now_millis, hash)
                        .cloned()
                        .collect::<Vec<_>>();
                    for mut provider in providers {
                        provider.address = Some(wrong_address);
                        running
                            .node
                            .provider_store
                            .insert(now_millis, hash, provider);
                    }
                }
            }
            loop {
                match running.node.poll(now) {
                    Output::SendDatagram(datagram) => {
                        assert_ne!(datagram.remote_address, machine.address);
                        machine.contacted.insert(datagram.remote_address);
                        if (remaining_actions != 0 && rng.next_u32() % 100 < loss_percent)
                            || (datagram.payload.len() > 1000
                                && rng.next_u32() % 100 < machine.large_loss_percent)
                        {
                            continue;
                        }
                        let arrival = now
                            + Duration::from_micros(
                                latency_micros + rng.next_u64() % latency_micros,
                            );
                        num_flights += 1;
                        network.insert(
                            (arrival, num_flights),
                            Flight {
                                source: machine.address,
                                destination: datagram.remote_address,
                                payload: datagram.payload,
                            },
                        );
                    }
                    Output::Event(Event::BlobData {
                        id,
                        blob_len,
                        offset,
                        data,
                    }) => {
                        let Some(download) = running.downloads.get_mut(&id) else {
                            panic!()
                        };
                        let blob = &blobs[download.blob];
                        assert_eq!(blob_len, u64::try_from(blob.len()).unwrap());
                        assert_eq!(offset, u64::try_from(download.position).unwrap());
                        // The node can go slightly further than the window.
                        assert!(offset <= download.window_end.saturating_add(2 * 65536));
                        assert!(blob[download.position..].starts_with(&data));
                        download.position += data.len();
                        if download.position == blob.len() {
                            running.downloads.remove(&id);
                            num_downloaded += 1;
                        } else if u64::try_from(download.position).unwrap() >= download.window_end {
                            download.resume = Some(
                                now + Duration::from_millis(
                                    [0, 1, 20_000][usize::try_from(rng.next_u32() % 3).unwrap()],
                                ),
                            );
                        }
                    }
                    Output::Sign { id, message } => {
                        let delay =
                            [0, 1_000, 20_000][usize::try_from(rng.next_u32() % 3).unwrap()];
                        running
                            .signatures
                            .insert((now + Duration::from_micros(delay), id), message);
                    }
                    Output::Idle { wake_up } => {
                        assert!(wake_up.is_none_or(|wake_up| wake_up > now));
                        running.wake_up = wake_up;
                        break;
                    }
                }
            }

            // Nodes never have more than one established connection with the same node.
            let mut remotes = BTreeSet::new();
            for connection in running.node.connections_unordered() {
                assert!(remotes.insert(connection.remote.id));
            }
        }

        if let Some(time) = idle_until
            && time <= now
            && !idle_finished
        {
            idle_finished = true;

            // The nodes must have forgotten about the providers that no longer exist.
            let providers = machines
                .iter()
                .filter_map(|machine| machine.running.as_ref())
                .flat_map(|running| {
                    running
                        .node
                        .provided
                        .keys()
                        .map(|hash| (*running.node.id(), *hash))
                })
                .collect::<BTreeSet<_>>();
            for machine in &mut machines {
                let Some(running) = &mut machine.running else {
                    panic!()
                };
                for (blob, hash) in hashes.iter().enumerate() {
                    for provider in running
                        .node
                        .provider_store
                        .providers_unordered(running.node.now_millis(), hash)
                    {
                        assert!(providers.contains(&(provider.id, *hash)));
                    }
                    // The blobs that are still provided must still be possible to download.
                    if !machine.malicious {
                        let id = running.node.download_blob(*hash, 0..u64::MAX);
                        running.downloads.insert(
                            id,
                            TestDownload {
                                blob,
                                position: 0,
                                window_end: u64::MAX,
                                resume: None,
                            },
                        );
                        running.wake_up = Some(now);
                    }
                }
            }
            continue;
        }

        if remaining_actions == 0 && idle_until.is_none_or(|time| time <= now) {
            // Machines that all the others must manage to connect to.
            let public = machines
                .iter()
                .filter(|machine| !machine.nat && machine.large_loss_percent == 0)
                .filter_map(|machine| machine.running.as_ref())
                .map(|running| *running.node.id())
                .collect::<BTreeSet<_>>();
            let available = machines
                .iter()
                .filter(|machine| !machine.nat)
                .filter_map(|machine| machine.running.as_ref())
                .flat_map(|running| running.provided.iter().copied())
                .collect::<BTreeSet<_>>();
            let mut problems = Vec::new();
            for (index, machine) in machines.iter().enumerate() {
                let Some(running) = &machine.running else {
                    panic!()
                };
                // Downloading is only guaranteed to work if nodes don't refuse connections.
                if limited_incoming {
                    continue;
                }
                for download in running.downloads.values() {
                    if available.contains(&download.blob) {
                        problems.push(format!("{index} is still downloading {}", download.blob));
                    }
                }
                let connections = running.node.connections_unordered().collect::<Vec<_>>();
                let num_outgoing = connections
                    .iter()
                    .filter(|connection| connection.kind == ConnectionKind::Outgoing)
                    .count();
                assert!(num_outgoing <= target_connections);
                let connected = connections
                    .iter()
                    .map(|connection| connection.remote.id)
                    .collect::<BTreeSet<_>>();
                if machine.large_loss_percent == 0
                    && num_outgoing < target_connections
                    && public
                        .iter()
                        .any(|id| id != running.node.id() && !connected.contains(id))
                {
                    problems.push(format!(
                        "{index} only has {num_outgoing} outgoing connections"
                    ));
                }
            }
            if problems.is_empty() {
                if idle_until.is_some() || num_machines > 5 {
                    break;
                }
                idle_until = Some(now + Duration::from_secs(4 * 3600));
                settle_limit = None;
                continue;
            }
            let limit = *settle_limit.get_or_insert(now + Duration::from_secs(1200));
            assert!(now < limit, "{problems:?}");
        }

        let Some(next) = network
            .keys()
            .map(|(time, _)| *time)
            .next()
            .into_iter()
            .chain((remaining_actions != 0).then_some(next_action))
            .chain(idle_until.filter(|_| !idle_finished))
            .chain(
                machines
                    .iter()
                    .filter(|machine| machine.running.is_none())
                    .map(|machine| machine.next_start),
            )
            .chain(
                machines
                    .iter()
                    .filter_map(|machine| machine.running.as_ref())
                    .flat_map(|running| {
                        running
                            .downloads
                            .values()
                            .filter_map(|download| download.resume)
                            .chain(running.signatures.keys().next().map(|(time, _)| *time))
                            .chain(running.wake_up)
                    }),
            )
            .min()
        else {
            panic!()
        };
        now = now.max(next);
    }

    println!(
        "finished after {:?}, datagrams: {num_flights}, downloaded blobs: {num_downloaded}",
        now - start
    );

    // Cancelling a download is possible until its event has been returned.
    let Some(running) = &mut machines[0].running else {
        panic!()
    };
    let hash = running.node.provide_blob(b"local".as_slice().into());
    let cancelled = running.node.download_blob(hash, 0..5);
    let finished = running.node.download_blob(hash, 0..5);
    let mut outputs = VecDeque::new();
    while !outputs.contains(&Event::BlobData {
        id: cancelled,
        blob_len: 5,
        offset: 0,
        data: b"local".to_vec(),
    }) {
        match running.node.poll(now) {
            Output::Event(event) => outputs.push_back(event),
            Output::SendDatagram(_) | Output::Sign { .. } => {}
            Output::Idle { .. } => panic!(),
        }
    }
    running.node.cancel_download(finished);
    while !matches!(running.node.poll(now), Output::Idle { .. }) {}
    for id in [cancelled, finished] {
        assert!(
            std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
                running.node.cancel_download(id);
            }))
            .is_err()
        );
    }
}

/// Makes two nodes interact with remotes that behave randomly and violate the protocol. One of
/// the nodes must nonetheless manage to download blobs from the other.
#[test]
fn fuzz_rogue_remotes() {
    struct Rogue {
        endpoint: p2p_lib_quic::Endpoint,
        address: SocketAddr,
        private_key: [u8; 32],
        connections: BTreeMap<p2p_lib_quic::ConnectionId, BTreeSet<p2p_lib_quic::StreamId>>,
        /// Streams on which blobs are sent extremely slowly.
        slow_blobs: Vec<(p2p_lib_quic::ConnectionId, p2p_lib_quic::StreamId)>,
        wake_up: Option<Duration>,
    }

    let seed: u64 = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8);
    println!("seed: {seed}");
    let mut rng = chacha20::ChaCha20Rng::seed_from_u64(seed);

    // `true` if the rogue remotes behave correctly except that they send blobs extremely slowly.
    let slow_blobs = rng.next_u32() % 2 == 0;
    println!("slow blobs: {slow_blobs}");

    let network_id = [9; 32];
    let addresses = (0..6u8)
        .map(|index| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(80, 0, 0, index)), 1000))
        .collect::<Vec<_>>();
    let private_keys = (0..6)
        .map(|_| {
            let mut private_key = [0; 32];
            rng.fill_bytes(&mut private_key);
            private_key
        })
        .collect::<Vec<_>>();
    let ids = private_keys
        .iter()
        .map(|private_key| {
            NodeId(
                ed25519_dalek::SigningKey::from_bytes(private_key)
                    .verifying_key()
                    .to_bytes(),
            )
        })
        .collect::<Vec<_>>();
    let mut protocol = b"redshirt/1/".to_vec();
    protocol.extend_from_slice(blake3::Hash::from_bytes(network_id).to_hex().as_bytes());

    let blobs = (0..3u8)
        .map(|index| {
            let mut blob = vec![0; usize::try_from(rng.next_u32() % 600_000).unwrap()];
            rng.fill_bytes(&mut blob);
            blob.push(index);
            blob
        })
        .collect::<Vec<_>>();
    let hashes = blobs
        .iter()
        .map(|blob| BlobHash(*blob_hash::Tree::new(blob).hash()))
        .collect::<Vec<_>>();

    let start = Duration::from_secs(1000);
    let mut now = start;
    let realtime = Duration::from_secs(1_800_000_000);
    // The first two addresses are the nodes, and the others the rogue remotes.
    let mut nodes = (0..2)
        .map(|index| {
            let mut randomness_seed = [0; 32];
            rng.fill_bytes(&mut randomness_seed);
            let node = Node::new(
                now,
                Config {
                    public_key: ids[index].0,
                    randomness_seed,
                    network_id,
                    bootstrap_nodes: ids
                        .iter()
                        .zip(&addresses)
                        .map(|(id, address)| NodeAddress {
                            id: *id,
                            address: *address,
                        })
                        .collect::<Vec<_>>(),
                    target_outgoing_connections: 4,
                    max_incoming_connections: 100,
                    max_provider_records: 50,
                    realtime,
                },
            );
            (node, Some(now))
        })
        .collect::<Vec<_>>();
    let mut rogues = (2..6)
        .map(|index| {
            let mut randomness_seed = [0; 32];
            rng.fill_bytes(&mut randomness_seed);
            Rogue {
                endpoint: p2p_lib_quic::Endpoint::new(p2p_lib_quic::Config {
                    public_key: ids[index].0,
                    randomness_seed,
                    protocols: vec![protocol.clone()],
                    accept_incoming: true,
                    validate_incoming_addresses: false,
                    max_idle_timeout: Duration::from_secs(30),
                    keep_alive_interval: Some(Duration::from_secs(10)),
                    max_incoming_bidirectional_streams: 1 + rng.next_u64() % 20,
                    max_incoming_unidirectional_streams: 1,
                    stream_receive_window: 1 + rng.next_u64() % 10_000,
                    connection_receive_window: 1 + rng.next_u64() % 100_000,
                    stream_send_buffer_size: 1_000_000,
                })
                .unwrap(),
                address: addresses[index],
                private_key: private_keys[index],
                connections: BTreeMap::new(),
                slow_blobs: Vec::new(),
                wake_up: None,
            }
        })
        .collect::<Vec<_>>();

    for blob in &blobs {
        nodes[1].0.provide_blob(blob.clone().into());
    }
    let mut downloads = BTreeMap::new();
    let mut num_downloaded = 0;
    let mut network = BTreeMap::<(Duration, u64), (SocketAddr, SocketAddr, Vec<u8>)>::new();
    let mut num_datagrams = 0;
    let mut next_action = now;

    while num_downloaded < 15 || now - start < Duration::from_secs(60) {
        assert!(now - start < Duration::from_secs(3 * 3600), "{downloads:?}");

        while let Some(entry) = network.first_entry().filter(|entry| entry.key().0 <= now) {
            let (source, destination, payload) = entry.remove();
            if let Some(index) = addresses[..2].iter().position(|a| *a == destination) {
                nodes[index].0.inject_datagram(now, source, None, &payload);
                nodes[index].1 = Some(now);
            } else if let Some(rogue) = rogues.iter_mut().find(|r| r.address == destination) {
                rogue.endpoint.inject_datagram(now, source, None, &payload);
                rogue.wake_up = Some(now);
            }
        }

        if next_action <= now {
            next_action = now + Duration::from_micros(rng.next_u64() % 100_000);

            if downloads.len() < 3 {
                let blob = usize::try_from(rng.next_u32() % 3).unwrap();
                let id = nodes[0].0.download_blob(hashes[blob], 0..u64::MAX);
                downloads.insert(id, (blob, 0));
                // Also try to download blobs that don't exist.
                for _ in 0..rng.next_u32() % 5 {
                    let mut hash = [0; 32];
                    rng.fill_bytes(&mut hash);
                    let id = nodes[0].0.download_blob(BlobHash(hash), 0..1000);
                    if rng.next_u32() % 2 == 0 {
                        nodes[0].0.cancel_download(id);
                    }
                }
                nodes[0].1 = Some(now);
            }
            if rng.next_u32() % 500 == 0 {
                let blob = usize::try_from(rng.next_u32() % 3).unwrap();
                assert!(nodes[1].0.stop_providing_blob(&hashes[blob]));
                nodes[1].0.provide_blob(blobs[blob].clone().into());
                nodes[1].1 = Some(now);
            }

            let rogue_index = usize::try_from(rng.next_u32() % 4).unwrap();
            let rogue = &mut rogues[rogue_index];
            rogue.wake_up = Some(now);
            if rogue.connections.len() < 4 && rng.next_u32() % 50 == 0 {
                let target = usize::try_from(rng.next_u32() % 2).unwrap();
                rogue
                    .endpoint
                    .connect(now, addresses[target], Some(ids[target].0), &[]);
            }
            if rng.next_u32() % 1000 == 0 {
                rogue.address.set_port(rogue.address.port() + 1);
            }

            rogue.slow_blobs.retain(|(connection, stream)| {
                if let Some(p2p_lib_quic::ConnectionMut::Established(mut connection)) =
                    rogue.endpoint.connection_mut(*connection)
                    && let Some(mut stream) = connection.send_stream(*stream)
                {
                    stream.write(&[0; 2]);
                    true
                } else {
                    false
                }
            });

            // Do something on a random stream of a random connection.
            if let Some((connection_id, streams)) = rogue
                .connections
                .iter_mut()
                .nth(usize::try_from(rng.next_u32() % 4).unwrap())
                && let Some(p2p_lib_quic::ConnectionMut::Established(mut connection)) =
                    rogue.endpoint.connection_mut(*connection_id)
            {
                if rng.next_u32() % 300 == 0 {
                    connection.close(rng.next_u64() % 4, b"");
                    let connection_id = *connection_id;
                    rogue.connections.remove(&connection_id);
                    continue;
                }
                if rng.next_u32() % 3 == 0
                    && let Some(stream) = connection.open_bidirectional_stream()
                {
                    // Send a request that is potentially invalid.
                    let hash = hashes[usize::try_from(rng.next_u32() % 3).unwrap()];
                    let date_millis = u64::try_from((realtime + now - start).as_millis()).unwrap();
                    let signature = ed25519_dalek::Signer::sign(
                        &ed25519_dalek::SigningKey::from_bytes(&rogue.private_key),
                        &message::provider_signature_payload(&network_id, &hash, date_millis),
                    )
                    .to_bytes();
                    let mut request = message::encode_request(&match rng.next_u32() % 5 {
                        0 => Request::FindNode { position: hash.0 },
                        1 => Request::FindProviders { hash },
                        2 => Request::AddProvider {
                            hash,
                            date_millis,
                            signature,
                        },
                        3 => Request::RemoveProvider { hash, date_millis },
                        _ => Request::GetBlob {
                            hash,
                            start: rng.next_u64() % 1_000_000,
                        },
                    });
                    let index = usize::try_from(rng.next_u32()).unwrap() % request.len();
                    match rng.next_u32() % 10 {
                        0 => request.truncate(index),
                        1 => request.resize(request.len() + index, 0),
                        2 => request[index] ^= 1,
                        _ => {}
                    }
                    let Some(mut send) = connection.send_stream(stream) else {
                        panic!()
                    };
                    send.write(&request);
                    match rng.next_u32() % 10 {
                        0 => {}
                        1 => send.reset(5),
                        _ => send.finish(),
                    }
                    streams.insert(stream);
                }
                if let Some(stream) = streams
                    .iter()
                    .nth(usize::try_from(rng.next_u32() % 20).unwrap())
                    .copied()
                {
                    if rng.next_u32() % 2 == 0
                        && let Some(mut receive) = connection.receive_stream(stream)
                    {
                        if rng.next_u32() % 10 == 0 {
                            receive.stop(3);
                        } else {
                            let mut buffer = [0; 5000];
                            receive.read(&mut buffer);
                        }
                    } else if let Some(mut send) = connection.send_stream(stream) {
                        match rng.next_u32() % 20 {
                            0 => send.finish(),
                            1 => send.reset(3),
                            _ => {
                                send.write(&[0; 2]);
                            }
                        }
                    } else if connection.receive_stream(stream).is_none() {
                        streams.remove(&stream);
                    }
                }
            }
        }

        for (index, (node, wake_up)) in nodes.iter_mut().enumerate() {
            if wake_up.is_none_or(|time| time > now) {
                continue;
            }
            loop {
                match node.poll(now) {
                    Output::SendDatagram(datagram) => {
                        num_datagrams += 1;
                        network.insert(
                            (now + Duration::from_millis(5), num_datagrams),
                            (addresses[index], datagram.remote_address, datagram.payload),
                        );
                    }
                    Output::Event(Event::BlobData {
                        id, offset, data, ..
                    }) => {
                        let Some((blob, position)) = downloads.get_mut(&id) else {
                            panic!()
                        };
                        assert_eq!(offset, u64::try_from(*position).unwrap());
                        assert!(blobs[*blob][*position..].starts_with(&data));
                        *position += data.len();
                        if *position == blobs[*blob].len() {
                            downloads.remove(&id);
                            num_downloaded += 1;
                        }
                    }
                    Output::Sign { id, message } => {
                        let signature = ed25519_dalek::Signer::sign(
                            &ed25519_dalek::SigningKey::from_bytes(&private_keys[index]),
                            &message,
                        );
                        node.inject_signature(now, id, &signature.to_bytes());
                    }
                    Output::Idle { wake_up: time } => {
                        assert!(time.is_none_or(|time| time > now));
                        *wake_up = time;
                        break;
                    }
                }
            }
        }

        for rogue in &mut rogues {
            if rogue.wake_up.is_none_or(|time| time > now) {
                continue;
            }
            loop {
                while let Some(event) = rogue.endpoint.next_event() {
                    match event {
                        p2p_lib_quic::Event::SignatureNeeded {
                            connection,
                            message,
                        } => {
                            let signature = ed25519_dalek::Signer::sign(
                                &ed25519_dalek::SigningKey::from_bytes(&rogue.private_key),
                                &message,
                            );
                            rogue
                                .endpoint
                                .inject_signature(now, connection, &signature.to_bytes());
                        }
                        p2p_lib_quic::Event::Connected { connection, .. } => {
                            rogue.connections.insert(connection, BTreeSet::new());
                        }
                        p2p_lib_quic::Event::ConnectionClosed { connection, .. } => {
                            rogue.connections.remove(&connection);
                        }
                        p2p_lib_quic::Event::StreamReadable {
                            connection: connection_id,
                            stream,
                        } => {
                            let Some(p2p_lib_quic::ConnectionMut::Established(mut connection)) =
                                rogue.endpoint.connection_mut(connection_id)
                            else {
                                continue;
                            };
                            // Streams opened by the remote are the ones that aren't known.
                            let Some(streams) = rogue.connections.get(&connection_id) else {
                                continue;
                            };
                            if streams.contains(&stream) {
                                continue;
                            }
                            let mut request = [0; message::MAX_REQUEST_LEN];
                            if let Some(mut receive) = connection.receive_stream(stream) {
                                receive.read(&mut request);
                                receive.stop(0);
                            }
                            let Some(mut send) = connection.send_stream(stream) else {
                                continue;
                            };
                            let roll = match (slow_blobs, request[0]) {
                                (true, 4) => 10,
                                (true, _) => 0,
                                (false, _) => rng.next_u32() % 20,
                            };
                            if roll < 10 {
                                // Claim that all the rogue remotes provide all the blobs.
                                let hash = hashes[usize::try_from(rng.next_u32() % 3).unwrap()];
                                let date_millis = rng.next_u64();
                                let mut fake_nodes = [[0; 32]; 3];
                                for id in &mut fake_nodes {
                                    rng.fill_bytes(id);
                                }
                                let response = Nodes {
                                    providers: (2..6)
                                        .map(|index| Provider {
                                            id: ids[index],
                                            date_millis,
                                            signature: ed25519_dalek::Signer::sign(
                                                &ed25519_dalek::SigningKey::from_bytes(
                                                    &private_keys[index],
                                                ),
                                                &message::provider_signature_payload(
                                                    &network_id,
                                                    &hash,
                                                    date_millis,
                                                ),
                                            )
                                            .to_bytes(),
                                            address: (rng.next_u32() % 3 != 0)
                                                .then_some(addresses[index]),
                                        })
                                        .collect::<Vec<_>>(),
                                    nodes: fake_nodes
                                        .into_iter()
                                        .map(|id| NodeAddress {
                                            id: NodeId(id),
                                            address: SocketAddr::new(
                                                IpAddr::V4(Ipv4Addr::from_bits(rng.next_u32())),
                                                5,
                                            ),
                                        })
                                        .collect::<Vec<_>>(),
                                };
                                send.write(&message::encode_nodes(&response));
                                send.finish();
                            } else if roll < 16 {
                                // Start of a blob. Everything is correct until the content of the
                                // first piece.
                                let mut response = vec![1];
                                if let Some(Request::GetBlob { hash, start }) =
                                    message::decode_request(&request[..1 + 32 + 8])
                                    && let Some(blob) = hashes.iter().position(|h| *h == hash)
                                {
                                    let tree = Arc::new(blob_hash::Tree::new(&blobs[blob]));
                                    let mut encoder = blob_hash::Encoder::new(tree, start);
                                    response.extend_from_slice(&encoder.next().unwrap().proof);
                                }
                                send.write(&response);
                                rogue.slow_blobs.push((connection_id, stream));
                            } else if roll < 18 {
                                let mut response =
                                    vec![0; usize::try_from(rng.next_u32() % 20_000).unwrap()];
                                rng.fill_bytes(&mut response);
                                send.write(&response);
                                send.finish();
                            } else if roll < 19 {
                                send.finish();
                            }
                        }
                        _ => {}
                    }
                }
                match rogue.endpoint.next_datagram(now) {
                    p2p_lib_quic::NextDatagram::Send(datagram) => {
                        num_datagrams += 1;
                        network.insert(
                            (now + Duration::from_millis(5), num_datagrams),
                            (rogue.address, datagram.remote_address, datagram.payload),
                        );
                    }
                    p2p_lib_quic::NextDatagram::Idle { wake_up } => {
                        rogue.wake_up = wake_up;
                        break;
                    }
                }
            }
        }

        let next = network
            .keys()
            .map(|(time, _)| *time)
            .next()
            .into_iter()
            .chain(nodes.iter().filter_map(|(_, wake_up)| *wake_up))
            .chain(rogues.iter().filter_map(|rogue| rogue.wake_up))
            .fold(next_action, |a, b| a.min(b));
        now = now.max(next);
    }

    println!(
        "finished after {:?}, datagrams: {num_datagrams}",
        now - start
    );
}

/// Decodes random messages, valid messages, and slightly modified valid messages.
#[test]
fn fuzz_messages() {
    let seed: u64 = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8);
    println!("seed: {seed}");
    let mut rng = chacha20::ChaCha20Rng::seed_from_u64(seed);

    for _ in 0..20_000 {
        let mut bytes = [0; 32];
        rng.fill_bytes(&mut bytes);
        let mut signature = [0; 64];
        rng.fill_bytes(&mut signature);
        let hash = BlobHash(bytes);
        let date_millis = rng.next_u64();
        let request = match rng.next_u32() % 5 {
            0 => Request::FindNode { position: bytes },
            1 => Request::FindProviders { hash },
            2 => Request::AddProvider {
                hash,
                date_millis,
                signature,
            },
            3 => Request::RemoveProvider { hash, date_millis },
            _ => Request::GetBlob {
                hash,
                start: date_millis,
            },
        };
        let mut encoded = message::encode_request(&request);
        assert!(encoded.len() <= message::MAX_REQUEST_LEN);
        assert_eq!(message::decode_request(&encoded), Some(request));
        encoded.pop();
        assert_eq!(message::decode_request(&encoded), None);

        let mut addresses = (0..52)
            .map(|_| {
                let port = u16::try_from(rng.next_u32() % 65536).unwrap();
                if rng.next_u32() % 2 == 0 {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::from_bits(rng.next_u32())), port)
                } else {
                    let ip = u128::from(rng.next_u64()) << 64 | u128::from(rng.next_u64());
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::from_bits(ip)), port)
                }
            })
            .collect::<VecDeque<_>>();
        let nodes = Nodes {
            providers: (0..rng.next_u32() % 33)
                .map(|_| Provider {
                    id: NodeId(bytes),
                    date_millis,
                    signature,
                    address: addresses.pop_front().filter(|_| rng.next_u32() % 4 != 0),
                })
                .collect::<Vec<_>>(),
            nodes: (0..rng.next_u32() % 21)
                .map(|_| NodeAddress {
                    id: NodeId(bytes),
                    address: addresses.pop_front().unwrap(),
                })
                .collect::<Vec<_>>(),
        };
        let mut encoded = message::encode_nodes(&nodes);
        assert!(encoded.len() <= message::MAX_RESPONSE_LEN);
        assert_eq!(message::decode_nodes(&encoded).as_ref(), Some(&nodes));

        // Decoding must never panic, and is the opposite of encoding.
        let index = usize::try_from(rng.next_u32()).unwrap() % encoded.len();
        encoded[index] = encoded[index].wrapping_add(1);
        if rng.next_u32() % 2 == 0 {
            encoded.truncate(index);
        }
        if let Some(decoded) = message::decode_nodes(&encoded) {
            assert_eq!(message::encode_nodes(&decoded), encoded);
        }
        if let Some(decoded) = message::decode_request(&encoded) {
            assert_eq!(message::encode_request(&decoded), encoded);
        }
    }
}

/// Checks which addresses can be shared between nodes.
#[test]
fn address_sharing() {
    // Addresses from the most widely reachable to the least.
    let scopes = [
        &["80.0.0.1:1", "[2a00::1]:1", "[::ffff:80.0.0.1]:1"][..],
        &["10.0.0.1:1", "192.168.0.1:1", "100.64.0.1:1", "[fd00::1]:1"][..],
        &["127.0.0.1:1", "[::1]:1", "[::ffff:127.0.0.1]:1"][..],
    ];
    let invalid = [
        "0.0.0.0:1",
        "[::]:1",
        "224.0.0.1:1",
        "255.255.255.255:1",
        "80.0.0.1:0",
        // Never shareable, even between nodes that are on the same network.
        "[fe80::1]:1",
        "[fe80::1%3]:1",
    ];
    for (other_scope, others) in scopes.iter().enumerate() {
        // A link-local address can however be the one of the node that shares the addresses.
        let link_local = (other_scope == 1).then_some("[fe80::2%3]:1");
        for other in others.iter().copied().chain(link_local) {
            for (scope, addresses) in scopes.iter().enumerate() {
                for address in *addresses {
                    assert_eq!(
                        is_address_shareable(address.parse().unwrap(), other.parse().unwrap()),
                        scope <= other_scope
                    );
                }
            }
            for address in invalid {
                assert!(!is_address_shareable(
                    address.parse().unwrap(),
                    other.parse().unwrap()
                ));
            }
        }
    }
}

/// Performs random operations on a [`RoutingTable`] and compares it with a simple model.
#[test]
fn fuzz_routing_table() {
    let seed: u64 = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8);
    println!("seed: {seed}");
    let mut rng = chacha20::ChaCha20Rng::seed_from_u64(seed);

    let local = NodeId([0; 32]);
    let mut table = RoutingTable::new(&local);
    // Nodes in the table, with their address, number of failures, and when they were last seen.
    let mut model = BTreeMap::<NodeId, (SocketAddr, u32, Duration)>::new();

    for step in 0..5000 {
        let now = Duration::from_secs(step);
        let mut id = NodeId([0; 32]);
        id.0[0] = u8::try_from(rng.next_u32() % 200).unwrap();
        let address = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(80, 0, 0, id.0[0])),
            u16::try_from(1 + rng.next_u32() % 2).unwrap(),
        );
        if rng.next_u32() % 3 == 0 {
            table.on_unreachable(&id, address);
            if let Some((known_address, failures, _)) = model.get_mut(&id)
                && *known_address == address
            {
                *failures += 1;
                if *failures == 3 {
                    model.remove(&id);
                }
            }
        } else {
            let probe = table.insert(now, id, address);
            // Two nodes are in the same bucket if the most significant bits of their distances to
            // the local node are the same. Comparing the first 16 bytes is enough here.
            let id_distance = distance(
                blake3::hash(&local.0).as_bytes(),
                blake3::hash(&id.0).as_bytes(),
            );
            let Some(first) = id_distance.first_chunk::<16>() else {
                panic!()
            };
            let prefix = u128::from_be_bytes(*first).leading_zeros();
            let bucket = model
                .iter()
                .filter(|(other, _)| {
                    let distance = distance(
                        blake3::hash(&local.0).as_bytes(),
                        blake3::hash(&other.0).as_bytes(),
                    );
                    let Some(first) = distance.first_chunk::<16>() else {
                        panic!()
                    };
                    u128::from_be_bytes(*first).leading_zeros() == prefix
                })
                .map(|(id, entry)| (*id, *entry))
                .collect::<Vec<_>>();
            if id == local {
                assert!(probe.is_none());
            } else if model.contains_key(&id) || bucket.len() < 20 {
                assert!(probe.is_none());
                model.insert(id, (address, 0, now));
            } else if bucket.iter().any(|(_, (_, failures, _))| *failures != 0) {
                assert!(probe.is_none());
                // Exactly one of the unreachable nodes has been replaced.
                let mut replaced = bucket
                    .iter()
                    .filter(|(id, (_, failures, _))| *failures != 0 && !table.contains(id));
                let Some((replaced_id, _)) = replaced.next() else {
                    panic!()
                };
                assert!(replaced.next().is_none());
                model.remove(replaced_id);
                model.insert(id, (address, 0, now));
            } else {
                let Some(oldest) = bucket.iter().min_by_key(|(_, (_, _, seen))| *seen) else {
                    panic!()
                };
                assert_eq!(probe.map(|probe| probe.id), Some(oldest.0));
            }
        }

        let mut target = [0; 32];
        rng.fill_bytes(&mut target);
        let mut expected = model
            .iter()
            .filter(|(_, (_, failures, _))| *failures == 0)
            .map(|(id, (address, _, _))| NodeAddress {
                id: *id,
                address: *address,
            })
            .collect::<Vec<_>>();
        expected.sort_by_key(|node| distance(&target, blake3::hash(&node.id.0).as_bytes()));
        assert_eq!(
            table.closest_by_distance(&target).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(table.iter_unordered().count(), expected.len());
    }
}

/// Performs random operations on a [`ProviderStore`] and compares it with a simple model.
#[test]
fn fuzz_provider_store() {
    let seed: u64 = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8);
    println!("seed: {seed}");
    let mut rng = chacha20::ChaCha20Rng::seed_from_u64(seed);

    for _ in 0..50 {
        let max_records = [0, 1, 20, 100_000][usize::try_from(rng.next_u32() % 4).unwrap()];
        let num_nodes = [1, 5, 60][usize::try_from(rng.next_u32() % 3).unwrap()];
        let mut store = ProviderStore::new(&NodeId([0; 32]), max_records);
        // For each blob and node, the date of the last record that has been accepted.
        let mut model = BTreeMap::<(BlobHash, NodeId), u64>::new();
        let mut now = 1_000_000_000_000u64;

        for _ in 0..1000 {
            now += rng.next_u64() % [1000, 1_000_000][usize::try_from(rng.next_u32() % 2).unwrap()];
            let hash = BlobHash([u8::try_from(rng.next_u32() % 4).unwrap(); 32]);
            let id = NodeId([u8::try_from(rng.next_u32() % num_nodes).unwrap(); 32]);
            let hour = 3_600_000;
            let date_millis = now + 2 * hour - rng.next_u64() % (6 * hour);
            if rng.next_u32() % 5 == 0 {
                store.remove(&hash, &id, date_millis);
                if model.get(&(hash, id)).is_some_and(|d| *d <= date_millis) {
                    model.remove(&(hash, id));
                }
            } else {
                let accepted = store.insert(
                    now,
                    &hash,
                    Provider {
                        id,
                        date_millis,
                        signature: [0; 64],
                        address: None,
                    },
                );
                let valid = date_millis <= now + hour / 6 && date_millis + 3 * hour > now;
                let outdated = model
                    .get(&(hash, id))
                    .is_some_and(|d| *d > date_millis && d + 3 * hour > now);
                if accepted {
                    assert!(valid);
                    assert!(!outdated);
                    model.insert((hash, id), date_millis);
                } else if max_records == 100_000 && num_nodes <= 32 {
                    assert!(!valid || outdated);
                }
            }

            model.retain(|_, date| *date + 3 * hour > now);
            let mut total = 0;
            for hash in (0..4).map(|n| BlobHash([n; 32])) {
                let providers = store
                    .providers_unordered(now, &hash)
                    .map(|provider| ((hash, provider.id), provider.date_millis))
                    .collect::<Vec<_>>();
                assert!(providers.len() <= message::MAX_PROVIDERS);
                total += providers.len();
                for (key, date) in providers {
                    assert_eq!(model.get(&key), Some(&date));
                }
            }
            assert!(total <= max_records);
            if max_records == 100_000 {
                // Nothing is ever evicted.
                assert_eq!(total, model.len());
            } else {
                // Forget what has been evicted.
                model.retain(|(hash, id), _| {
                    store
                        .providers_unordered(now, hash)
                        .any(|provider| provider.id == *id)
                });
            }
        }
        store.remove_expired(now + 6 * 3_600_000);
        assert!(store.is_empty());
    }
}
