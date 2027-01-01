#![cfg(test)]

use super::{
    CloseReason, Config, ConnectionId, ConnectionMut, EcnCodepoint, Endpoint, Event, NextDatagram,
    ReadOutcome, StreamId,
    crypto::{self, CipherSuite, HeaderKey, PacketKey},
    frame::{self, Frame},
    packet::{self, Cid, PacketType},
    range_set::RangeSet,
    tls::{self, Level},
    transport_parameters::{self, PreferredAddress, TransportParameters},
    varint,
};
use alloc::collections::{BTreeMap, BTreeSet};
use chacha20::rand_core::{Rng as _, SeedableRng as _};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};

/// Connects two virtual programs to each other through a simulated network that delays,
/// reorders, duplicates, corrupts, and drops datagrams, and makes the programs perform random
/// actions. Everything that the programs observe is compared with what the other program has
/// done.
///
/// The test is made of four phases:
///
/// - The programs perform random actions on an unreliable network.
/// - The network becomes reliable, and the programs finish what they have started. All the
///   data written by a program must then have been received by the other.
/// - The programs close their connections.
/// - The endpoints must have cleaned up everything.
#[test]
fn fuzz_two_programs() {
    /// One of the two programs.
    struct Program {
        endpoint: Endpoint,
        config: Config,
        private_key: ed25519_dalek::SigningKey,
        /// Messages that the endpoint has asked to sign, by time when the signature is ready.
        signatures: BTreeMap<(Duration, ConnectionId), Vec<u8>>,
        /// Address that the datagrams of the program are sent from and received on.
        address: SocketAddr,
        /// Connections that the program knows about and that aren't closed.
        connections: BTreeMap<ConnectionId, Connection>,
        /// All the connection identifiers that have ever existed.
        seen_connections: BTreeSet<ConnectionId>,
        /// Tokens received from the other program.
        tokens: Vec<Vec<u8>>,
        /// Error codes of all the connections that the program has closed.
        close_codes: BTreeSet<u64>,
        num_dials: u32,
        num_rebinds: u16,
        /// When the endpoint has asked to be called again, the last time it had nothing to
        /// send.
        wake_up: Option<Duration>,
    }

    /// What a program knows about one of its connections.
    struct Connection {
        /// `true` if the program has initiated the connection.
        outgoing: bool,
        /// When the handshake has finished, if it has.
        established: Option<Duration>,
        /// `true` if a change of address might have broken the connection.
        disrupted: bool,
        /// `true` if the address of the program has changed and the connection is expected to
        /// survive. The other program might nonetheless not know about the new address yet when
        /// it closes the connection.
        rebound: bool,
        expectation: Expectation,
        /// `true` if opening a stream has failed and no event has been received since then.
        open_blocked: [bool; 2],
        /// Number of streams opened by the program, bidirectional then unidirectional.
        num_opened: [u64; 2],
        streams: BTreeMap<StreamId, Stream>,
    }

    /// How a connection is expected to end up.
    #[derive(Debug, PartialEq, Eq)]
    enum Expectation {
        /// The handshake succeeds.
        Success,
        /// Nothing answers.
        Unreachable,
        /// The two programs have no application protocol in common.
        NoProtocol,
        /// The other program doesn't have the expected public key.
        WrongKey,
    }

    /// What a program knows about one of its streams.
    struct Stream {
        /// Key in `directions` of the data that the program writes on the stream.
        send_seed: Option<u64>,
        /// `true` if the program can still write on the stream.
        send_active: bool,
        /// `true` if a write has been refused and no event has been received since then.
        send_blocked: bool,
        /// `true` if the program can still read from the stream.
        recv_active: bool,
        /// `true` if the stream might have something to read.
        recv_readable: bool,
        /// Number of bytes read so far.
        recv_len: u64,
        /// First bytes read from the stream.
        recv_header: Vec<u8>,
    }

    /// One direction of one stream, as seen by an omniscient observer. The first 8 bytes of
    /// the data of each direction are a seed that is unique to that direction, and all the
    /// other bytes are derived from the seed and from their offset.
    struct Direction {
        /// Index of the program that writes, its connection, and the stream.
        writer: (usize, ConnectionId, StreamId),
        /// Number of bytes that the writer intends to write.
        planned: u64,
        /// Number of bytes that the writer has written so far.
        written: u64,
        /// How the writer has stopped writing, if it has.
        writer_end: Option<End>,
        /// Connection of the program that reads, if it has read the seed.
        reader: Option<ConnectionId>,
        /// How the reader has stopped reading, if it has.
        reader_end: Option<End>,
    }

    #[derive(Debug, Copy, Clone, PartialEq, Eq)]
    enum End {
        Finished,
        Reset,
        Stopped,
    }

    /// Something that a program does.
    enum Operation {
        Dial,
        Abort(ConnectionId),
        Close(ConnectionId),
        OpenStream(ConnectionId),
        Write {
            connection: ConnectionId,
            stream: StreamId,
            max_len: u64,
            until_blocked: bool,
        },
        Finish(ConnectionId, StreamId),
        Reset(ConnectionId, StreamId),
        Read {
            connection: ConnectionId,
            stream: StreamId,
            buffer_len: usize,
            until_blocked: bool,
        },
        Stop(ConnectionId, StreamId),
        UpdateKeys(ConnectionId),
        Rebind,
    }

    enum Phase {
        /// The programs perform random actions.
        Random { remaining: u32 },
        /// The programs finish what they have started.
        Settle {
            /// Time when everything was last seen to be finished.
            finished_since: Option<Duration>,
            /// Time when the test fails if this phase is still in progress.
            limit: Duration,
        },
        /// Some connections have been closed and the others are about to be.
        Close { time: Duration },
        /// The connections are closed and the endpoints clean up.
        Shutdown { limit: Duration },
    }

    /// Datagram in transit.
    struct Flight {
        source: SocketAddr,
        destination: SocketAddr,
        ecn: Option<EcnCodepoint>,
        payload: Vec<u8>,
    }

    // In order to reproduce a failure, replace this value with the one printed by the failed
    // test.
    let seed: u64 = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8);
    println!("seed: {seed}");
    let mut rng = chacha20::ChaCha20Rng::seed_from_u64(seed);

    // Characteristics of the network.
    let loss_percent = [0, 0, 1, 5, 15, 30][usize::try_from(rng.next_u32() % 6).unwrap_or(0)];
    let corruption_percent = [0, 0, 0, 1, 5][usize::try_from(rng.next_u32() % 5).unwrap_or(0)];
    let duplication_percent = [0, 0, 2, 10][usize::try_from(rng.next_u32() % 4).unwrap_or(0)];
    let congestion_percent = [0, 0, 3, 20][usize::try_from(rng.next_u32() % 4).unwrap_or(0)];
    let ecn_erased = rng.next_u32() % 4 == 0;
    let latency_micros =
        [200, 5_000, 30_000, 150_000][usize::try_from(rng.next_u32() % 4).unwrap_or(0)];
    let jitter_micros =
        [1, 1_000, 20_000, 200_000][usize::try_from(rng.next_u32() % 4).unwrap_or(0)];
    let rebinds_enabled = rng.next_u32() % 3 == 0;
    let blackouts_enabled = rng.next_u32() % 4 == 0;
    let garbage_enabled = rng.next_u32() % 2 == 0;
    // `true` if datagrams can fail to arrive during the first phase for a reason other than a
    // change of address.
    let lossy = loss_percent != 0 || corruption_percent != 0 || blackouts_enabled;
    println!(
        "loss: {loss_percent}%, corruption: {corruption_percent}%, duplication: \
         {duplication_percent}%, congestion: {congestion_percent}%, latency: \
         {latency_micros}µs, jitter: {jitter_micros}µs, rebinds: {rebinds_enabled}, blackouts: \
         {blackouts_enabled}"
    );

    let mut programs = (0..2u8)
        .map(|index| {
            let mut private_key = [0; 32];
            rng.fill_bytes(&mut private_key);
            let private_key = ed25519_dalek::SigningKey::from_bytes(&private_key);
            let mut randomness_seed = [0; 32];
            rng.fill_bytes(&mut randomness_seed);
            // Random non-empty list of protocols in a random order.
            let mut protocols = [&b"alpha"[..], &b"beta"[..], &b"gamma"[..]]
                .into_iter()
                .filter(|_| rng.next_u32() % 3 != 0)
                .map(|protocol| protocol.to_vec())
                .collect::<Vec<_>>();
            if protocols.is_empty() || rng.next_u32() % 2 == 0 {
                protocols.push(b"common".to_vec());
            }
            if rng.next_u32() % 2 == 0 {
                protocols.reverse();
            }
            let config = Config {
                public_key: private_key.verifying_key().to_bytes(),
                randomness_seed,
                protocols,
                accept_incoming: rng.next_u32() % 8 != 0,
                validate_incoming_addresses: rng.next_u32() % 2 == 0,
                max_idle_timeout: Duration::from_secs(
                    [4, 30, 120][usize::try_from(rng.next_u32() % 3).unwrap_or(0)],
                ),
                keep_alive_interval: [
                    None,
                    Some(Duration::from_secs(1)),
                    Some(Duration::from_secs(10)),
                ][usize::try_from(rng.next_u32() % 3).unwrap_or(0)],
                max_incoming_bidirectional_streams: [0, 1, 3, 100]
                    [usize::try_from(rng.next_u32() % 4).unwrap_or(0)],
                max_incoming_unidirectional_streams: [0, 1, 3, 100]
                    [usize::try_from(rng.next_u32() % 4).unwrap_or(0)],
                stream_receive_window: [300, 5_000, 100_000, 10_000_000]
                    [usize::try_from(rng.next_u32() % 4).unwrap_or(0)],
                connection_receive_window: [500, 20_000, 1_000_000, u64::MAX]
                    [usize::try_from(rng.next_u32() % 4).unwrap_or(0)],
                stream_send_buffer_size: [8, 64, 2_000, 100_000]
                    [usize::try_from(rng.next_u32() % 4).unwrap_or(0)],
            };
            let Ok(endpoint) = Endpoint::new(config.clone()) else {
                panic!()
            };
            println!("program {index}: {config:?}");
            Program {
                private_key,
                signatures: BTreeMap::new(),
                endpoint,
                config,
                address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, index, 1)), 1000),
                connections: BTreeMap::new(),
                seen_connections: BTreeSet::new(),
                tokens: Vec::new(),
                close_codes: BTreeSet::new(),
                num_dials: 0,
                num_rebinds: 0,
                wake_up: None,
            }
        })
        .collect::<Vec<_>>();

    // A connection whose two sides are alive and that has an effective keep-alive must never
    // time out on a network that doesn't drop anything.
    let keep_alive_effective = programs
        .iter()
        .filter_map(|program| program.config.keep_alive_interval)
        .min()
        .is_some_and(|interval| {
            programs
                .iter()
                .all(|program| interval * 3 <= program.config.max_idle_timeout)
        });
    // How long the programs must have been finished for before the connections are closed.
    let settle_duration = Duration::from_secs(20)
        + programs
            .iter()
            .map(|program| program.config.max_idle_timeout)
            .max()
            .unwrap_or(Duration::ZERO);
    // All the directions of all the streams, by seed.
    let mut directions = BTreeMap::<u64, Direction>::new();
    // For each connection of each program, the connection of the other program that it is
    // known to be connected to.
    let mut peers = BTreeMap::<(usize, ConnectionId), ConnectionId>::new();
    // Error codes of all the streams that have been reset.
    let mut reset_codes = BTreeSet::<u64>::new();

    // Datagrams in transit, by time of arrival.
    let mut network = BTreeMap::<(Duration, u64), Flight>::new();
    let mut num_flights = 0u64;
    // Everything sent before this time is lost.
    let mut blackout_until = Duration::ZERO;

    let mut now = Duration::from_millis(rng.next_u64() % 1_000_000_000);
    let mut next_action = now;
    let mut phase = Phase::Random {
        remaining: 300 + rng.next_u32() % 3000,
    };

    loop {
        // Deliver the datagrams that have arrived.
        while let Some(entry) = network.first_entry().filter(|entry| entry.key().0 <= now) {
            let flight = entry.remove();
            if let Some(program) = programs
                .iter_mut()
                .find(|program| program.address == flight.destination)
            {
                program
                    .endpoint
                    .inject_datagram(now, flight.source, flight.ecn, &flight.payload);
            }
        }

        // Answer the requests to sign messages.
        for program in &mut programs {
            while let Some(entry) = program
                .signatures
                .first_entry()
                .filter(|entry| entry.key().0 <= now)
            {
                let ((_, connection), message) = entry.remove_entry();
                let signature =
                    ed25519_dalek::Signer::sign(&program.private_key, &message).to_bytes();
                // The second time has no effect.
                for _ in 0..1 + rng.next_u32() % 2 {
                    program
                        .endpoint
                        .inject_signature(now, connection, &signature);
                }
            }
        }

        // The first pass handles the consequences of the datagrams and of time passing, and
        // the second pass the consequences of what the programs do in between. The third pass
        // only sends the datagrams that result from the events of the second pass.
        for pass in 0..3 {
            if pass == 1 {
                // Decide what the programs do.
                let mut operations = Vec::<(usize, Operation)>::new();
                match &mut phase {
                    Phase::Random { remaining } => {
                        if next_action <= now {
                            next_action = now + Duration::from_micros(rng.next_u64() % 40_000);
                            *remaining -= 1;
                            let index = usize::from(rng.next_u32() % 2 == 0);
                            let program = &programs[index];
                            let roll = rng.next_u32() % 1000;
                            let connection = program
                                .connections
                                .iter()
                                .nth(
                                    usize::try_from(rng.next_u32()).unwrap_or(0)
                                        % program.connections.len().max(1),
                                )
                                .map(|(id, connection)| (*id, connection));
                            if roll < 60 {
                                if program.num_dials < 8
                                    && program
                                        .connections
                                        .values()
                                        .filter(|connection| connection.outgoing)
                                        .count()
                                        < 2
                                {
                                    operations.push((index, Operation::Dial));
                                }
                            } else if roll < 70 {
                                if rebinds_enabled && program.num_rebinds < 3 {
                                    operations.push((index, Operation::Rebind));
                                }
                            } else if roll < 75 {
                                if blackouts_enabled {
                                    blackout_until =
                                        now + Duration::from_millis(rng.next_u64() % 3_000);
                                }
                            } else if roll < 90 {
                                if garbage_enabled {
                                    // Random datagram coming from a random address.
                                    let mut payload = vec![
                                        0;
                                        usize::try_from(rng.next_u32() % 1500)
                                            .unwrap_or_else(|_| unreachable!())
                                    ];
                                    rng.fill_bytes(&mut payload);
                                    network.insert(
                                        (now, num_flights),
                                        Flight {
                                            source: if rng.next_u32() % 2 == 0 {
                                                programs[1 - index].address
                                            } else {
                                                SocketAddr::new(
                                                    IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)),
                                                    1,
                                                )
                                            },
                                            destination: program.address,
                                            ecn: None,
                                            payload,
                                        },
                                    );
                                    num_flights += 1;
                                }
                            } else if let Some((id, connection)) = connection {
                                if connection.established.is_none() {
                                    if roll < 120 {
                                        operations.push((index, Operation::Abort(id)));
                                    }
                                } else if roll < 100 {
                                    operations.push((index, Operation::Close(id)));
                                } else if roll < 120 {
                                    operations.push((index, Operation::UpdateKeys(id)));
                                } else if roll < 220 {
                                    if connection.num_opened.iter().sum::<u64>() < 12 {
                                        operations.push((index, Operation::OpenStream(id)));
                                    }
                                } else if let Some((stream_id, stream)) =
                                    connection.streams.iter().nth(
                                        usize::try_from(rng.next_u32()).unwrap_or(0)
                                            % connection.streams.len().max(1),
                                    )
                                {
                                    if roll < 560 {
                                        if stream.send_active {
                                            operations.push((
                                                index,
                                                Operation::Write {
                                                    connection: id,
                                                    stream: *stream_id,
                                                    max_len: rng.next_u64() % 20_000,
                                                    until_blocked: rng.next_u32() % 2 == 0,
                                                },
                                            ));
                                        }
                                    } else if roll < 580 {
                                        if stream.send_active {
                                            operations
                                                .push((index, Operation::Finish(id, *stream_id)));
                                        }
                                    } else if roll < 610 {
                                        if stream.send_active {
                                            operations
                                                .push((index, Operation::Reset(id, *stream_id)));
                                        }
                                    } else if roll < 640 {
                                        if stream.recv_active {
                                            operations
                                                .push((index, Operation::Stop(id, *stream_id)));
                                        }
                                    } else if stream.recv_active {
                                        operations.push((
                                            index,
                                            Operation::Read {
                                                connection: id,
                                                stream: *stream_id,
                                                buffer_len: usize::try_from(rng.next_u32() % 4000)
                                                    .unwrap_or(0)
                                                    * usize::from(rng.next_u32() % 16 != 0),
                                                until_blocked: rng.next_u32() % 2 == 0,
                                            },
                                        ));
                                    }
                                }
                            }

                            if *remaining == 0 {
                                phase = Phase::Settle {
                                    finished_since: Some(now),
                                    limit: now + Duration::from_secs(3600),
                                };
                            }
                        }
                    }

                    Phase::Settle {
                        finished_since,
                        limit,
                    } => {
                        assert!(now < *limit, "the programs never finish");

                        // The programs write and read everything that they can.
                        for (index, program) in programs.iter().enumerate() {
                            for (connection_id, connection) in &program.connections {
                                for (stream_id, stream) in &connection.streams {
                                    if stream.send_active && !stream.send_blocked {
                                        operations.push((
                                            index,
                                            Operation::Write {
                                                connection: *connection_id,
                                                stream: *stream_id,
                                                max_len: 4096,
                                                until_blocked: true,
                                            },
                                        ));
                                    }
                                    if stream.recv_active && stream.recv_readable {
                                        operations.push((
                                            index,
                                            Operation::Read {
                                                connection: *connection_id,
                                                stream: *stream_id,
                                                buffer_len: 4096,
                                                until_blocked: true,
                                            },
                                        ));
                                    }
                                }
                            }
                        }

                        // Everything is finished once no connection is being established, no
                        // stream is in progress, and all the data that has been written has
                        // been read.
                        let finished = programs.iter().all(|program| {
                            program.connections.values().all(|connection| {
                                connection.established.is_some()
                                    && connection
                                        .streams
                                        .values()
                                        .all(|stream| !stream.send_active && !stream.recv_active)
                            })
                        }) && directions.values().all(|direction| {
                            !programs[direction.writer.0]
                                .connections
                                .contains_key(&direction.writer.1)
                                || direction.writer_end != Some(End::Finished)
                                || direction.reader_end.is_some()
                        });
                        if !finished {
                            *finished_since = None;
                        } else if let Some(finished_since) = *finished_since {
                            // Wait for long enough for the connections that are closed on
                            // only one side to time out.
                            if now >= finished_since + settle_duration {
                                // The two programs must agree on which connections exist.
                                assert_eq!(
                                    programs[0].connections.len(),
                                    programs[1].connections.len()
                                );
                                for ((index, connection), peer) in &peers {
                                    assert_eq!(
                                        programs[*index].connections.contains_key(connection),
                                        programs[1 - *index].connections.contains_key(peer),
                                    );
                                }

                                for (index, program) in programs.iter().enumerate() {
                                    let peer_config = &programs[1 - index].config;
                                    for connection in program.connections.values() {
                                        // Now that all the streams are closed, the other
                                        // program must have allowed more to be opened.
                                        assert!(
                                            !connection.open_blocked[0]
                                                || peer_config.max_incoming_bidirectional_streams
                                                    == 0
                                        );
                                        assert!(
                                            !connection.open_blocked[1]
                                                || peer_config.max_incoming_unidirectional_streams
                                                    == 0
                                        );
                                    }
                                }

                                for direction in directions.values() {
                                    if !programs[direction.writer.0]
                                        .connections
                                        .contains_key(&direction.writer.1)
                                    {
                                        continue;
                                    }
                                    match (direction.writer_end, direction.reader_end) {
                                        (
                                            Some(End::Finished),
                                            Some(End::Finished | End::Stopped),
                                        )
                                        | (
                                            Some(End::Reset),
                                            Some(End::Reset | End::Stopped) | None,
                                        )
                                        | (Some(End::Stopped), Some(End::Stopped)) => {}
                                        ends => panic!("{ends:?}"),
                                    }
                                }

                                // The first program closes some of its connections.
                                for connection in programs[0].connections.keys() {
                                    if rng.next_u32() % 2 == 0 {
                                        operations.push((0, Operation::Close(*connection)));
                                    }
                                }
                                phase = Phase::Close {
                                    time: now + Duration::from_secs(5),
                                };
                            }
                        } else {
                            *finished_since = Some(now);
                        }
                    }

                    Phase::Close { time } => {
                        if now >= *time {
                            // The other connections of the first program have necessarily been
                            // closed by the first program.
                            assert_eq!(
                                programs[0].connections.len(),
                                programs[1].connections.len()
                            );
                            for (index, program) in programs.iter().enumerate() {
                                for connection in program.connections.keys() {
                                    operations.push((index, Operation::Close(*connection)));
                                }
                            }
                            phase = Phase::Shutdown {
                                limit: now + Duration::from_secs(3600),
                            };
                        }
                    }

                    Phase::Shutdown { limit } => {
                        assert!(now < *limit, "the endpoints never clean up");
                    }
                }

                // Do what has been decided.
                for (index, operation) in operations {
                    let (left, right) = programs.split_at_mut(1);
                    let (program, peer) = if index == 0 {
                        (&mut left[0], &mut right[0])
                    } else {
                        (&mut right[0], &mut left[0])
                    };

                    match operation {
                        Operation::Dial => {
                            let unreachable = rng.next_u32() % 10 == 0;
                            let wrong_key = rng.next_u32() % 8 == 0;
                            let mut expected_public_key = [0; 32];
                            rng.fill_bytes(&mut expected_public_key);
                            let mut token = Vec::new();
                            match rng.next_u32() % 5 {
                                0 | 1 => {
                                    if let Some(known) = program.tokens.get(
                                        usize::try_from(rng.next_u32()).unwrap_or(0)
                                            % program.tokens.len().max(1),
                                    ) {
                                        token.clone_from(known);
                                    }
                                }
                                2 => {
                                    token.resize(
                                        usize::try_from(rng.next_u32() % 80).unwrap_or(0),
                                        0,
                                    );
                                    rng.fill_bytes(&mut token);
                                }
                                _ => {}
                            }
                            let id = program.endpoint.connect(
                                now,
                                if unreachable {
                                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), 1)
                                } else {
                                    peer.address
                                },
                                if wrong_key {
                                    Some(expected_public_key)
                                } else if rng.next_u32() % 2 == 0 {
                                    Some(peer.config.public_key)
                                } else {
                                    None
                                },
                                &token,
                            );
                            assert!(program.seen_connections.insert(id));
                            program.num_dials += 1;
                            program.connections.insert(
                                id,
                                Connection {
                                    outgoing: true,
                                    established: None,
                                    disrupted: false,
                                    rebound: false,
                                    expectation: if unreachable || !peer.config.accept_incoming {
                                        Expectation::Unreachable
                                    } else if !peer
                                        .config
                                        .protocols
                                        .iter()
                                        .any(|protocol| program.config.protocols.contains(protocol))
                                    {
                                        Expectation::NoProtocol
                                    } else if wrong_key {
                                        Expectation::WrongKey
                                    } else {
                                        Expectation::Success
                                    },
                                    open_blocked: [false; 2],
                                    num_opened: [0; 2],
                                    streams: BTreeMap::new(),
                                },
                            );
                        }

                        Operation::Abort(id) => {
                            let Some(ConnectionMut::Handshaking(handshaking)) =
                                program.endpoint.connection_mut(id)
                            else {
                                panic!()
                            };
                            handshaking.close();
                            assert!(program.endpoint.connection_mut(id).is_none());
                            program.connections.remove(&id);
                        }

                        Operation::Close(id) => {
                            let Some(ConnectionMut::Established(established)) =
                                program.endpoint.connection_mut(id)
                            else {
                                panic!()
                            };
                            // The reason is derived from the error code, so that the other
                            // program can verify it.
                            let error_code = rng.next_u64() >> 2;
                            let reason = (0..error_code % 300)
                                .map(|n| (error_code ^ n).to_le_bytes()[0])
                                .collect::<Vec<_>>();
                            established.close(error_code, &reason);
                            assert!(program.endpoint.connection_mut(id).is_none());
                            program.close_codes.insert(error_code);
                            program.connections.remove(&id);
                        }

                        Operation::UpdateKeys(id) => {
                            let Some(ConnectionMut::Established(mut established)) =
                                program.endpoint.connection_mut(id)
                            else {
                                panic!()
                            };
                            established.update_keys();
                        }

                        Operation::OpenStream(id) => {
                            let Some(ConnectionMut::Established(mut established)) =
                                program.endpoint.connection_mut(id)
                            else {
                                panic!()
                            };
                            let Some(connection) = program.connections.get_mut(&id) else {
                                panic!()
                            };
                            let bidirectional = rng.next_u32() % 2 == 0;
                            let kind = usize::from(!bidirectional);
                            let Some(stream_id) = (if bidirectional {
                                established.open_bidirectional_stream()
                            } else {
                                established.open_unidirectional_stream()
                            }) else {
                                // The other program has necessarily allowed its initial number
                                // of streams.
                                assert!(
                                    connection.num_opened[kind]
                                        >= if bidirectional {
                                            peer.config.max_incoming_bidirectional_streams
                                        } else {
                                            peer.config.max_incoming_unidirectional_streams
                                        }
                                );
                                connection.open_blocked[kind] = true;
                                continue;
                            };
                            assert_eq!(stream_id.is_bidirectional(), bidirectional);
                            assert_eq!(stream_id.is_opened_by_initiator(), connection.outgoing);
                            connection.num_opened[kind] += 1;

                            // The seed is written immediately.
                            let seed = rng.next_u64();
                            let Some(mut send) = established.send_stream(stream_id) else {
                                panic!()
                            };
                            assert_eq!(send.write(&seed.to_be_bytes()), 8);
                            assert_eq!(
                                established.receive_stream(stream_id).is_some(),
                                bidirectional
                            );
                            let previous = directions.insert(
                                seed,
                                Direction {
                                    writer: (index, id, stream_id),
                                    // The length is proportional to the maximum number of bytes
                                    // that can be in transit at any given time, in order for
                                    // the transfer to not take too long.
                                    planned: 8 + rng.next_u64()
                                        % (40
                                            * u64::try_from(
                                                program.config.stream_send_buffer_size,
                                            )
                                            .unwrap_or(u64::MAX)
                                            .min(peer.config.stream_receive_window)
                                            .min(peer.config.connection_receive_window)
                                            .min(10_000)),
                                    written: 8,
                                    writer_end: None,
                                    reader: None,
                                    reader_end: None,
                                },
                            );
                            assert!(previous.is_none());
                            let previous = connection.streams.insert(
                                stream_id,
                                Stream {
                                    send_seed: Some(seed),
                                    send_active: true,
                                    send_blocked: false,
                                    recv_active: bidirectional,
                                    recv_readable: false,
                                    recv_len: 0,
                                    recv_header: Vec::new(),
                                },
                            );
                            assert!(previous.is_none());
                        }

                        Operation::Write {
                            connection: id,
                            stream: stream_id,
                            max_len,
                            until_blocked,
                        } => {
                            let Some(ConnectionMut::Established(mut established)) =
                                program.endpoint.connection_mut(id)
                            else {
                                panic!()
                            };
                            let Some(stream) = program
                                .connections
                                .get_mut(&id)
                                .and_then(|connection| connection.streams.get_mut(&stream_id))
                            else {
                                panic!()
                            };
                            let Some(seed) = stream.send_seed else {
                                panic!()
                            };
                            let Some(direction) = directions.get_mut(&seed) else {
                                panic!()
                            };
                            let Some(mut send) = established.send_stream(stream_id) else {
                                panic!()
                            };
                            loop {
                                let data = (direction.written
                                    ..direction.planned.min(direction.written + max_len))
                                    .map(|offset| {
                                        (seed ^ offset)
                                            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                                            .to_be_bytes()[0]
                                    })
                                    .collect::<Vec<_>>();
                                let capacity = send.capacity();
                                let written = send.write(&data);
                                assert_eq!(written, data.len().min(capacity));
                                direction.written += u64::try_from(written).unwrap_or(u64::MAX);
                                if written < data.len() {
                                    stream.send_blocked = true;
                                    break;
                                }
                                if direction.written == direction.planned {
                                    send.finish();
                                    direction.writer_end = Some(End::Finished);
                                    stream.send_active = false;
                                    assert!(established.send_stream(stream_id).is_none());
                                    break;
                                }
                                if !until_blocked || data.is_empty() {
                                    break;
                                }
                            }
                        }

                        Operation::Finish(id, stream_id) | Operation::Reset(id, stream_id) => {
                            let Some(ConnectionMut::Established(mut established)) =
                                program.endpoint.connection_mut(id)
                            else {
                                panic!()
                            };
                            let Some(stream) = program
                                .connections
                                .get_mut(&id)
                                .and_then(|connection| connection.streams.get_mut(&stream_id))
                            else {
                                panic!()
                            };
                            let Some(seed) = stream.send_seed else {
                                panic!()
                            };
                            let Some(direction) = directions.get_mut(&seed) else {
                                panic!()
                            };
                            let Some(send) = established.send_stream(stream_id) else {
                                panic!()
                            };
                            if let Operation::Finish(..) = operation {
                                send.finish();
                                direction.writer_end = Some(End::Finished);
                            } else {
                                // The error code is derived from the seed, so that the other
                                // program can verify it.
                                send.reset(seed >> 3);
                                reset_codes.insert(seed >> 3);
                                direction.writer_end = Some(End::Reset);
                            }
                            stream.send_active = false;
                            assert!(established.send_stream(stream_id).is_none());
                        }

                        Operation::Read {
                            connection: id,
                            stream: stream_id,
                            buffer_len,
                            until_blocked,
                        } => {
                            let Some(ConnectionMut::Established(mut established)) =
                                program.endpoint.connection_mut(id)
                            else {
                                panic!()
                            };
                            let Some(stream) = program
                                .connections
                                .get_mut(&id)
                                .and_then(|connection| connection.streams.get_mut(&stream_id))
                            else {
                                panic!()
                            };
                            let Some(mut receive) = established.receive_stream(stream_id) else {
                                panic!()
                            };
                            let mut buffer = vec![0; buffer_len];
                            loop {
                                match receive.read(&mut buffer) {
                                    ReadOutcome::Data(len) => {
                                        assert!(len <= buffer_len);
                                        assert!(len != 0 || buffer_len == 0);
                                        for byte in &buffer[..len] {
                                            if stream.recv_len >= 8 {
                                                let Ok(seed) =
                                                    <[u8; 8]>::try_from(&stream.recv_header[..])
                                                else {
                                                    panic!()
                                                };
                                                assert_eq!(
                                                    *byte,
                                                    (u64::from_be_bytes(seed) ^ stream.recv_len)
                                                        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                                                        .to_be_bytes()[0]
                                                );
                                                stream.recv_len += 1;
                                                continue;
                                            }

                                            stream.recv_header.push(*byte);
                                            stream.recv_len += 1;
                                            let Ok(seed) =
                                                <[u8; 8]>::try_from(&stream.recv_header[..])
                                            else {
                                                continue;
                                            };
                                            // The seed is now known, and thus what the stream
                                            // and the connection are connected to.
                                            let Some(direction) =
                                                directions.get_mut(&u64::from_be_bytes(seed))
                                            else {
                                                panic!("unknown seed")
                                            };
                                            assert_eq!(direction.writer.0, 1 - index);
                                            assert_eq!(direction.writer.2, stream_id);
                                            assert!(direction.reader.is_none());
                                            direction.reader = Some(id);
                                            assert_eq!(
                                                *peers
                                                    .entry((index, id))
                                                    .or_insert(direction.writer.1),
                                                direction.writer.1
                                            );
                                            assert_eq!(
                                                *peers
                                                    .entry((1 - index, direction.writer.1))
                                                    .or_insert(id),
                                                id
                                            );
                                        }
                                        if let Ok(seed) =
                                            <[u8; 8]>::try_from(&stream.recv_header[..])
                                        {
                                            assert!(
                                                stream.recv_len
                                                    <= directions[&u64::from_be_bytes(seed)]
                                                        .written
                                            );
                                        }
                                        if buffer_len == 0 {
                                            break;
                                        }
                                    }
                                    ReadOutcome::Blocked => {
                                        stream.recv_readable = false;
                                        break;
                                    }
                                    ReadOutcome::Finished => {
                                        // The writer never finishes a stream before having
                                        // written the seed.
                                        let Ok(seed) = <[u8; 8]>::try_from(&stream.recv_header[..])
                                        else {
                                            panic!()
                                        };
                                        let Some(direction) =
                                            directions.get_mut(&u64::from_be_bytes(seed))
                                        else {
                                            panic!()
                                        };
                                        assert_eq!(direction.writer_end, Some(End::Finished));
                                        assert_eq!(direction.written, stream.recv_len);
                                        direction.reader_end = Some(End::Finished);
                                        assert_eq!(
                                            receive.read(&mut buffer),
                                            ReadOutcome::Finished
                                        );
                                        stream.recv_active = false;
                                        assert!(established.receive_stream(stream_id).is_none());
                                        break;
                                    }
                                    ReadOutcome::Reset { error_code } => {
                                        assert!(reset_codes.contains(&error_code));
                                        if let Ok(seed) =
                                            <[u8; 8]>::try_from(&stream.recv_header[..])
                                        {
                                            let Some(direction) =
                                                directions.get_mut(&u64::from_be_bytes(seed))
                                            else {
                                                panic!()
                                            };
                                            assert_eq!(direction.writer_end, Some(End::Reset));
                                            assert_eq!(error_code, u64::from_be_bytes(seed) >> 3);
                                            direction.reader_end = Some(End::Reset);
                                        }
                                        assert_eq!(
                                            receive.read(&mut buffer),
                                            ReadOutcome::Reset { error_code }
                                        );
                                        stream.recv_active = false;
                                        assert!(established.receive_stream(stream_id).is_none());
                                        break;
                                    }
                                }
                                if !until_blocked {
                                    break;
                                }
                            }
                        }

                        Operation::Stop(id, stream_id) => {
                            let Some(ConnectionMut::Established(mut established)) =
                                program.endpoint.connection_mut(id)
                            else {
                                panic!()
                            };
                            let Some(stream) = program
                                .connections
                                .get_mut(&id)
                                .and_then(|connection| connection.streams.get_mut(&stream_id))
                            else {
                                panic!()
                            };
                            let Some(receive) = established.receive_stream(stream_id) else {
                                panic!()
                            };
                            // What is being stopped is found either thanks to the seed, or
                            // thanks to the connection of the other program. If it can't be
                            // found, the stream isn't stopped.
                            let seed = match <[u8; 8]>::try_from(&stream.recv_header[..]) {
                                Ok(seed) => Some(u64::from_be_bytes(seed)),
                                Err(_) => peers.get(&(index, id)).and_then(|peer_connection| {
                                    peer.connections
                                        .get(peer_connection)
                                        .and_then(|connection| connection.streams.get(&stream_id))
                                        .and_then(|stream| stream.send_seed)
                                }),
                            };
                            let Some(seed) = seed else {
                                continue;
                            };
                            let Some(direction) = directions.get_mut(&seed) else {
                                panic!()
                            };
                            direction.reader_end = Some(End::Stopped);
                            // The error code is derived from the seed, so that the other
                            // program can verify it.
                            receive.stop((seed >> 3) + 1);
                            stream.recv_active = false;
                            assert!(established.receive_stream(stream_id).is_none());
                        }

                        Operation::Rebind => {
                            // The address of the program changes, as if it was behind a
                            // network address translator that has forgotten about it.
                            program.num_rebinds += 1;
                            program.address = SocketAddr::new(
                                if rng.next_u32() % 2 == 0 {
                                    program.address.ip()
                                } else {
                                    IpAddr::V4(Ipv4Addr::new(
                                        10,
                                        0,
                                        u8::try_from(index).unwrap_or(0),
                                        1 + rng.next_u32().to_be_bytes()[0] % 200,
                                    ))
                                },
                                1000 + program.num_rebinds,
                            );
                            // The connections that the program has initiated survive, provided
                            // that their handshake is finished on both sides, and that the
                            // other program finds out about the new address before closing
                            // the connections for being idle, which is guaranteed only if the
                            // program regularly sends something. The connections that the
                            // other program has initiated can't survive.
                            let survival =
                                program.config.keep_alive_interval.is_some_and(|interval| {
                                    interval * 3
                                        <= program
                                            .config
                                            .max_idle_timeout
                                            .min(peer.config.max_idle_timeout)
                                }) && program
                                    .connections
                                    .values()
                                    .filter(|connection| connection.outgoing)
                                    .all(|connection| {
                                        connection.established.is_some_and(|established| {
                                            now >= established + Duration::from_secs(1)
                                        })
                                    });
                            for connection in program.connections.values_mut() {
                                connection.disrupted |= !survival || !connection.outgoing;
                                connection.rebound = true;
                            }
                            for connection in peer.connections.values_mut() {
                                connection.disrupted |= !survival || connection.outgoing;
                            }

                            for (id, connection) in &program.connections {
                                if connection.established.is_some()
                                    && connection.outgoing
                                    && rng.next_u32() % 2 == 0
                                {
                                    let Some(ConnectionMut::Established(mut established)) =
                                        program.endpoint.connection_mut(*id)
                                    else {
                                        panic!()
                                    };
                                    established.local_address_changed();
                                }
                            }
                        }
                    }
                }
            }

            // Send the datagrams.
            for program in &mut programs {
                let mut num_datagrams = 0;
                loop {
                    let datagram = match program.endpoint.next_datagram(now) {
                        NextDatagram::Send(datagram) => datagram,
                        NextDatagram::Idle { wake_up } => {
                            // The endpoint must not ask to be called again immediately.
                            assert!(wake_up.is_none_or(|time| time > now));
                            program.wake_up = wake_up;
                            break;
                        }
                    };
                    num_datagrams += 1;
                    assert!(num_datagrams < 2000, "the endpoint never stops sending");
                    assert!(!datagram.payload.is_empty());
                    assert!(datagram.payload.len() <= 1200);
                    let random_phase = matches!(phase, Phase::Random { .. });
                    if random_phase && (now < blackout_until || rng.next_u32() % 100 < loss_percent)
                    {
                        continue;
                    }
                    let mut payload = datagram.payload;
                    if random_phase && rng.next_u32() % 100 < corruption_percent {
                        let position = usize::try_from(rng.next_u32()).unwrap_or(0) % payload.len();
                        payload[position] ^= 1 << (rng.next_u32() % 8);
                    }
                    let ecn = match datagram.ecn {
                        _ if ecn_erased => None,
                        Some(_) if rng.next_u32() % 100 < congestion_percent => {
                            Some(EcnCodepoint::Ce)
                        }
                        ecn => ecn,
                    };
                    for _ in 0..1 + u32::from(rng.next_u32() % 100 < duplication_percent) {
                        network.insert(
                            (
                                now + Duration::from_micros(
                                    latency_micros + rng.next_u64() % jitter_micros,
                                ),
                                num_flights,
                            ),
                            Flight {
                                source: program.address,
                                destination: datagram.remote_address,
                                ecn,
                                payload: payload.clone(),
                            },
                        );
                        num_flights += 1;
                    }
                }
            }
            if pass == 2 {
                continue;
            }

            // Handle the events.
            for index in 0..2 {
                let (left, right) = programs.split_at_mut(1);
                let (program, peer) = if index == 0 {
                    (&mut left[0], &right[0])
                } else {
                    (&mut right[0], &left[0])
                };

                while let Some(event) = program.endpoint.next_event() {
                    match event {
                        Event::SignatureNeeded {
                            connection: id,
                            message,
                        } => {
                            let delay = [0, 1_000, 50_000]
                                [usize::try_from(rng.next_u32() % 3).unwrap_or(0)];
                            program
                                .signatures
                                .insert((now + Duration::from_micros(delay), id), message);
                        }

                        Event::Connected {
                            connection: id,
                            incoming,
                            remote_public_key,
                        } => {
                            assert_eq!(remote_public_key, peer.config.public_key);
                            if incoming {
                                assert!(program.config.accept_incoming);
                                assert!(program.seen_connections.insert(id));
                                program.connections.insert(
                                    id,
                                    Connection {
                                        outgoing: false,
                                        established: Some(now),
                                        disrupted: false,
                                        rebound: false,
                                        expectation: Expectation::Success,
                                        open_blocked: [false; 2],
                                        num_opened: [0; 2],
                                        streams: BTreeMap::new(),
                                    },
                                );
                            } else {
                                let Some(connection) = program.connections.get_mut(&id) else {
                                    panic!()
                                };
                                assert!(connection.established.is_none());
                                assert_eq!(connection.expectation, Expectation::Success);
                                connection.established = Some(now);
                            }

                            // The connection might already be closed.
                            match program.endpoint.connection_mut(id) {
                                Some(ConnectionMut::Established(established)) => {
                                    assert_eq!(
                                        *established.remote_public_key(),
                                        peer.config.public_key
                                    );
                                    // The protocol is the favorite one of the program that
                                    // has received the connection.
                                    let (acceptor, initiator) = if incoming {
                                        (&program.config, &peer.config)
                                    } else {
                                        (&peer.config, &program.config)
                                    };
                                    assert_eq!(
                                        Some(established.protocol()),
                                        acceptor
                                            .protocols
                                            .iter()
                                            .find(|protocol| initiator.protocols.contains(protocol))
                                            .map(|protocol| &protocol[..])
                                    );
                                }
                                Some(ConnectionMut::Handshaking(_)) => panic!(),
                                None => {}
                            }
                        }

                        Event::ConnectionClosed {
                            connection: id,
                            reason,
                        } => {
                            let Some(connection) = program.connections.remove(&id) else {
                                panic!()
                            };
                            assert!(program.endpoint.connection_mut(id).is_none());
                            // `true` if the connection is allowed to end without the other
                            // program having managed to say why.
                            let silence_expected = lossy
                                || connection.disrupted
                                || (connection.established.is_some() && !keep_alive_effective)
                                || (connection.rebound
                                    && peers.get(&(index, id)).is_none_or(|peer_connection| {
                                        !peer.connections.contains_key(peer_connection)
                                    }));
                            match reason {
                                CloseReason::ClosedByRemote { error_code, reason } => {
                                    assert!(connection.established.is_some());
                                    assert!(peer.close_codes.contains(&error_code));
                                    assert_eq!(
                                        reason,
                                        (0..error_code % 300)
                                            .map(|n| (error_code ^ n).to_le_bytes()[0])
                                            .take(256)
                                            .collect::<Vec<_>>()
                                    );
                                }
                                CloseReason::IdleTimeout => {
                                    assert!(
                                        connection.expectation == Expectation::Unreachable
                                            || silence_expected,
                                        "unexpected idle timeout"
                                    );
                                }
                                CloseReason::StatelessReset => {
                                    assert_ne!(connection.expectation, Expectation::Unreachable);
                                    assert!(silence_expected, "unexpected stateless reset");
                                }
                                CloseReason::LocalError { error_code, .. } => {
                                    // The other program has presented the wrong key.
                                    assert_eq!(connection.expectation, Expectation::WrongKey);
                                    assert_eq!(error_code, 0x100 + 42);
                                }
                                CloseReason::RemoteError { error_code, .. } => {
                                    // The other program has found no protocol in common.
                                    assert_eq!(connection.expectation, Expectation::NoProtocol);
                                    assert_eq!(error_code, 0x100 + 120);
                                }
                                CloseReason::UnsupportedVersion => panic!(),
                            }
                        }

                        Event::StreamOpened {
                            connection: id,
                            stream: stream_id,
                        } => {
                            let Some(connection) = program.connections.get_mut(&id) else {
                                panic!()
                            };
                            assert!(connection.established.is_some());
                            assert_ne!(stream_id.is_opened_by_initiator(), connection.outgoing);
                            // The number of streams that the other program has opened and
                            // that aren't closed must never exceed the limit.
                            let limit = if stream_id.is_bidirectional() {
                                program.config.max_incoming_bidirectional_streams
                            } else {
                                program.config.max_incoming_unidirectional_streams
                            };
                            assert!(
                                connection
                                    .streams
                                    .iter()
                                    .filter(|(other_id, stream)| {
                                        other_id.is_bidirectional() == stream_id.is_bidirectional()
                                            && other_id.is_opened_by_initiator()
                                                == stream_id.is_opened_by_initiator()
                                            && (stream.send_active || stream.recv_active)
                                    })
                                    .count()
                                    < usize::try_from(limit).unwrap_or(usize::MAX)
                            );

                            // If the stream is bidirectional, the seed of the data that the
                            // program writes on it is written immediately, unless the
                            // connection is already closed.
                            let mut send_seed = None;
                            if stream_id.is_bidirectional()
                                && let Some(ConnectionMut::Established(mut established)) =
                                    program.endpoint.connection_mut(id)
                            {
                                let seed = rng.next_u64();
                                let Some(mut send) = established.send_stream(stream_id) else {
                                    panic!()
                                };
                                assert_eq!(send.write(&seed.to_be_bytes()), 8);
                                let previous = directions.insert(
                                    seed,
                                    Direction {
                                        writer: (index, id, stream_id),
                                        // The length is proportional to the maximum number of bytes
                                        // that can be in transit at any given time, in order for
                                        // the transfer to not take too long.
                                        planned: 8 + rng.next_u64()
                                            % (40
                                                * u64::try_from(
                                                    program.config.stream_send_buffer_size,
                                                )
                                                .unwrap_or(u64::MAX)
                                                .min(peer.config.stream_receive_window)
                                                .min(peer.config.connection_receive_window)
                                                .min(10_000)),
                                        written: 8,
                                        writer_end: None,
                                        reader: None,
                                        reader_end: None,
                                    },
                                );
                                assert!(previous.is_none());
                                send_seed = Some(seed);
                            }
                            let previous = connection.streams.insert(
                                stream_id,
                                Stream {
                                    send_seed,
                                    send_active: send_seed.is_some(),
                                    send_blocked: false,
                                    recv_active: true,
                                    recv_readable: false,
                                    recv_len: 0,
                                    recv_header: Vec::new(),
                                },
                            );
                            assert!(previous.is_none());
                        }

                        Event::StreamReadable {
                            connection: id,
                            stream: stream_id,
                        } => {
                            let Some(stream) = program
                                .connections
                                .get_mut(&id)
                                .and_then(|connection| connection.streams.get_mut(&stream_id))
                            else {
                                panic!()
                            };
                            assert!(stream.recv_active);
                            stream.recv_readable = true;
                        }

                        Event::StreamWritable {
                            connection: id,
                            stream: stream_id,
                        } => {
                            let Some(stream) = program
                                .connections
                                .get_mut(&id)
                                .and_then(|connection| connection.streams.get_mut(&stream_id))
                            else {
                                panic!()
                            };
                            assert!(stream.send_active);
                            assert!(stream.send_blocked);
                            stream.send_blocked = false;
                        }

                        Event::StreamStopped {
                            connection: id,
                            stream: stream_id,
                            error_code,
                        } => {
                            let Some(stream) = program
                                .connections
                                .get_mut(&id)
                                .and_then(|connection| connection.streams.get_mut(&stream_id))
                            else {
                                panic!()
                            };
                            let Some(seed) = stream.send_seed else {
                                panic!()
                            };
                            let Some(direction) = directions.get_mut(&seed) else {
                                panic!()
                            };
                            // The program might have finished the stream, but can't have
                            // reset it.
                            assert!(matches!(direction.writer_end, None | Some(End::Finished)));
                            assert_eq!(direction.reader_end, Some(End::Stopped));
                            assert_eq!(error_code, (seed >> 3) + 1);
                            direction.writer_end = Some(End::Stopped);
                            stream.send_active = false;
                            stream.send_blocked = false;
                        }

                        Event::StreamsAvailable {
                            connection: id,
                            bidirectional,
                        } => {
                            let Some(connection) = program.connections.get_mut(&id) else {
                                panic!()
                            };
                            assert!(connection.open_blocked[usize::from(!bidirectional)]);
                            connection.open_blocked[usize::from(!bidirectional)] = false;
                        }

                        Event::AddressValidationToken {
                            connection: id,
                            token,
                        } => {
                            let Some(connection) = program.connections.get(&id) else {
                                panic!()
                            };
                            assert!(connection.outgoing);
                            assert!(!token.is_empty());
                            program.tokens.push(token);
                        }
                    }
                }
            }
        }

        // Advance the time to the next moment when something happens.
        let next = [
            network.first_key_value().map(|((time, _), _)| *time),
            programs[0].wake_up,
            programs[1].wake_up,
            programs[0].signatures.keys().next().map(|(time, _)| *time),
            programs[1].signatures.keys().next().map(|(time, _)| *time),
            match &phase {
                Phase::Random { .. } => Some(next_action),
                Phase::Close { time } => Some(*time),
                Phase::Settle { finished_since, .. } => {
                    finished_since.map(|time| time + settle_duration)
                }
                Phase::Shutdown { .. } => None,
            },
        ]
        .into_iter()
        .flatten()
        .min();
        let Some(next) = next else {
            break;
        };
        // During the last two seconds of each minute, time advances in small steps, in order to
        // check that calling the endpoints too early isn't a problem.
        now = if now.as_secs() % 60 >= 58 {
            next.min(now + Duration::from_millis(1)).max(now)
        } else {
            next.max(now)
        };
    }

    // Nothing is in transit anymore, and the endpoints aren't waiting for anything.
    assert!(
        matches!(phase, Phase::Shutdown { .. }),
        "the programs are stuck"
    );
    for program in &programs {
        assert!(program.connections.is_empty());
        assert!(program.endpoint.connections.is_empty());
        assert!(program.endpoint.cids.is_empty());
        assert!(program.endpoint.reset_tokens.is_empty());
        assert!(program.endpoint.timers.is_empty());
        assert!(program.endpoint.send_queue.is_empty());
        assert!(program.endpoint.event_queue.is_empty());
        assert!(program.endpoint.stateless_datagrams.is_empty());
    }
}

/// Compares the encodings and the cryptographic operations with the examples found in the
/// appendices of RFC 9000 and RFC 9001.
#[test]
fn rfc_examples() {
    // Variable-length integers. RFC 9000, appendix A.1.
    for (encoded, value) in [
        (
            &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c][..],
            151_288_809_941_952_652,
        ),
        (&[0x9d, 0x7f, 0x3e, 0x7d][..], 494_878_333),
        (&[0x7b, 0xbd][..], 15_293),
        (&[0x25][..], 37),
    ] {
        assert_eq!(varint::decode(encoded), Some((value, &[][..])));
        let mut out = Vec::new();
        varint::encode(value, &mut out);
        assert_eq!(out, encoded);
    }
    assert_eq!(varint::decode(&[0x40, 0x25]), Some((37, &[][..])));

    // Packet numbers. RFC 9000, appendices A.2 and A.3.
    assert_eq!(packet::packet_number_len(0xac_5c02, Some(0xab_e8b3)), 2);
    assert_eq!(packet::packet_number_len(0xac_e8fe, Some(0xab_e8b3)), 3);
    assert_eq!(
        packet::decode_packet_number(Some(0xa82f_30ea), 0x9b32, 2),
        0xa82f_9b32
    );

    // Secrets of the initial packets. RFC 9001, appendix A.1.
    let connection_id = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let (client_secret, server_secret) = crypto::initial_secrets(&connection_id);
    assert_eq!(
        client_secret,
        [
            0xc0, 0x0c, 0xf1, 0x51, 0xca, 0x5b, 0xe0, 0x75, 0xed, 0x0e, 0xbf, 0xb5, 0xc8, 0x03,
            0x23, 0xc4, 0x2d, 0x6b, 0x7d, 0xb6, 0x78, 0x81, 0x28, 0x9a, 0xf4, 0x00, 0x8f, 0x1f,
            0x6c, 0x35, 0x7a, 0xea
        ]
    );
    assert_eq!(
        server_secret,
        [
            0x3c, 0x19, 0x98, 0x28, 0xfd, 0x13, 0x9e, 0xfd, 0x21, 0x6c, 0x15, 0x5a, 0xd8, 0x44,
            0xcc, 0x81, 0xfb, 0x82, 0xfa, 0x8d, 0x74, 0x46, 0xfa, 0x7d, 0x78, 0xbe, 0x80, 0x3a,
            0xcd, 0xda, 0x95, 0x1b
        ]
    );

    // Header protection of the initial packet of the client. RFC 9001, appendix A.2.
    assert_eq!(
        HeaderKey::new(CipherSuite::Aes128GcmSha256, &client_secret).mask(&[
            0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8, 0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23,
            0xdc, 0x9b
        ]),
        [0x43, 0x7b, 0x9a, 0xec, 0x36]
    );

    // Initial packet of the server. RFC 9001, appendix A.3.
    assert_eq!(
        HeaderKey::new(CipherSuite::Aes128GcmSha256, &server_secret).mask(&[
            0x2c, 0xd0, 0x99, 0x1c, 0xd2, 0x5b, 0x0a, 0xac, 0x40, 0x6a, 0x58, 0x16, 0xb6, 0x39,
            0x41, 0x00
        ]),
        [0x2e, 0xc0, 0xd8, 0x35, 0x6a]
    );
    let mut payload = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x40, 0x5a, 0x02, 0x00, 0x00, 0x56, 0x03, 0x03,
        0xee, 0xfc, 0xe7,
    ];
    PacketKey::new(CipherSuite::Aes128GcmSha256, &server_secret).encrypt(
        1,
        &[
            0xc1, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62,
            0xb5, 0x00, 0x40, 0x75, 0x00, 0x01,
        ],
        &mut payload,
    );
    assert_eq!(
        payload,
        [
            0x5a, 0x48, 0x2c, 0xd0, 0x99, 0x1c, 0xd2, 0x5b, 0x0a, 0xac, 0x40, 0x6a, 0x58, 0x16,
            0xb6, 0x39, 0x41, 0x00
        ]
    );

    // Retry packet. RFC 9001, appendix A.4.
    assert_eq!(
        crypto::retry_integrity_tag(
            &connection_id,
            &[
                0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62,
                0xb5, 0x74, 0x6f, 0x6b, 0x65, 0x6e
            ]
        ),
        [
            0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24,
            0x96, 0xba
        ]
    );

    // Packet with a short header protected with ChaCha20-Poly1305. RFC 9001, appendix A.5.
    let secret = [
        0x9a, 0xc3, 0x12, 0xa7, 0xf8, 0x77, 0x46, 0x8e, 0xbe, 0x69, 0x42, 0x27, 0x48, 0xad, 0x00,
        0xa1, 0x54, 0x43, 0xf1, 0x82, 0x03, 0xa0, 0x7d, 0x60, 0x60, 0xf6, 0x88, 0xf3, 0x0f, 0x21,
        0x63, 0x2b,
    ];
    let packet_key = PacketKey::new(CipherSuite::ChaCha20Poly1305Sha256, &secret);
    let header_key = HeaderKey::new(CipherSuite::ChaCha20Poly1305Sha256, &secret);
    let mut packet = [0; 21];
    packet[..5].copy_from_slice(&[0x42, 0x00, 0xbf, 0xf4, 0x01]);
    packet::seal(&mut packet, 1, 3, 654_360_564, &packet_key, &header_key);
    assert_eq!(
        packet,
        [
            0x4c, 0xfe, 0x41, 0x89, 0x65, 0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80, 0x57,
            0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb
        ]
    );
    assert_eq!(
        packet::remove_header_protection(&mut packet, 1, &header_key),
        Some((3, 0x00_bff4))
    );
    assert_eq!(
        packet::decode_packet_number(Some(654_360_500), 0x00_bff4, 3),
        654_360_564
    );
    assert_eq!(
        packet::decrypt(&mut packet, 1, 3, 654_360_564, &packet_key),
        Ok(4..5)
    );
    assert_eq!(packet[..5], [0x42, 0x00, 0xbf, 0xf4, 0x01]);
    let mut next_secret = [0; 32];
    crypto::hkdf_expand_label(&secret, b"quic ku", &[], &mut next_secret);
    assert_eq!(
        next_secret,
        [
            0x12, 0x23, 0x50, 0x47, 0x55, 0x03, 0x6d, 0x55, 0x63, 0x42, 0xee, 0x93, 0x61, 0xd2,
            0x53, 0x42, 0x1a, 0x82, 0x6c, 0x9e, 0xcd, 0xf3, 0xc7, 0x14, 0x86, 0x84, 0xb3, 0x6b,
            0x71, 0x48, 0x81, 0xf9
        ]
    );
}

/// Feeds random values and random bytes to the functions that encode and decode integers,
/// frames, transport parameters, packets, and TLS handshake messages, and compares a
/// [`RangeSet`] with a naive implementation.
#[test]
fn fuzz_encodings() {
    // In order to reproduce a failure, replace this value with the one printed by the failed
    // test.
    let seed: u64 = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8);
    println!("seed: {seed}");
    let mut rng = chacha20::ChaCha20Rng::seed_from_u64(seed);

    for iteration in 0..3000 {
        // Random values used by the rest of the iteration. The integers all fit in 62 bits, and
        // small values are as likely as large ones.
        let mut integers = [0u64; 8];
        for integer in &mut integers {
            *integer = rng.next_u64() >> (2 + rng.next_u32() % 62);
        }
        let mut bytes =
            vec![0; usize::try_from(rng.next_u32() % 80).unwrap_or_else(|_| unreachable!())];
        rng.fill_bytes(&mut bytes);
        let mut token = [0; 16];
        rng.fill_bytes(&mut token);
        // Makes it possible to append the token to a `PADDING` frame.
        token[0] |= 1;
        let mut cids = [const { None }; 3];
        for cid in &mut cids {
            let mut cid_bytes = [0; 20];
            rng.fill_bytes(&mut cid_bytes);
            let len = usize::try_from(1 + rng.next_u32() % 20).unwrap_or_else(|_| unreachable!());
            *cid = (rng.next_u32() % 4 != 0)
                .then(|| Cid::new(&cid_bytes[..len]).unwrap_or_else(|| unreachable!()));
        }

        // Variable-length integers.
        let mut encoded = Vec::new();
        varint::encode(integers[0], &mut encoded);
        assert_eq!(encoded.len(), varint::encoded_len(integers[0]));
        assert_eq!(varint::decode(&encoded[..encoded.len() - 1]), None);
        encoded.extend_from_slice(&bytes);
        assert_eq!(varint::decode(&encoded), Some((integers[0], &bytes[..])));

        // A set of ranges must behave like a set of integers.
        let mut ranges = RangeSet::new();
        let mut naive = BTreeSet::new();
        for _ in 0..rng.next_u32() % 40 {
            let start = u64::from(rng.next_u32() % 100);
            let range = start..start + u64::from(rng.next_u32() % 12);
            if rng.next_u32() % 3 != 0 {
                ranges.insert(range.clone());
                naive.extend(range.clone());
            } else {
                ranges.remove(range.clone());
                naive.retain(|value| !range.contains(value));
            }

            let list = ranges.ranges_ascending().collect::<Vec<_>>();
            assert_eq!(
                list.iter().cloned().flatten().collect::<Vec<_>>(),
                naive.iter().copied().collect::<Vec<_>>()
            );
            assert!(list.iter().all(|range| range.start < range.end));
            assert!(list.windows(2).all(|pair| pair[0].end < pair[1].start));
            assert_eq!(ranges.num_ranges(), list.len());
            assert_eq!(ranges.is_empty(), naive.is_empty());
            assert_eq!(ranges.first(), list.first().cloned());
            assert_eq!(ranges.last(), list.last().cloned());
            assert_eq!(ranges.contains(start), naive.contains(&start));
            let other_start = u64::from(rng.next_u32() % 110);
            let other = other_start..other_start + u64::from(rng.next_u32() % 30);
            assert_eq!(
                ranges
                    .intersection_ascending(other.clone())
                    .flatten()
                    .collect::<Vec<_>>(),
                naive.range(other).copied().collect::<Vec<_>>()
            );
        }

        // An `ACK` frame built from a set of ranges contains the largest ranges of the set.
        if !ranges.is_empty() {
            let ecn = (rng.next_u32() % 2 == 0).then_some([integers[1], integers[2], integers[3]]);
            let max_len = usize::try_from(rng.next_u32() % 200).unwrap_or_else(|_| unreachable!());
            let mut encoded = Vec::new();
            frame::encode_ack(&mut encoded, &ranges, integers[0], ecn, max_len);
            assert!(encoded.len() <= max_len.max(50));
            let Ok((
                Frame::Ack {
                    ranges: decoded_ranges,
                    delay: decoded_delay,
                    ecn: decoded_ecn,
                },
                &[],
            )) = frame::decode(&encoded)
            else {
                panic!()
            };
            assert_eq!((decoded_delay, decoded_ecn), (integers[0], ecn));
            let decoded = decoded_ranges.ranges_descending().collect::<Vec<_>>();
            assert_eq!(decoded_ranges.largest() + 1, decoded[0].end);
            assert_eq!(
                decoded,
                ranges
                    .ranges_ascending()
                    .rev()
                    .take(decoded.len())
                    .collect::<Vec<_>>()
            );
            // Ranges are left out only if there is no space left for them.
            assert!(decoded.len() == ranges.num_ranges() || encoded.len() + 12 > max_len);
            while let Some(range) = ranges.pop_first() {
                assert!(naive.extract_if(range, |_| true).count() != 0);
            }
            assert!(naive.is_empty());
        }

        // Frames are decoded to what has been encoded.
        let frame = match rng.next_u32() % 20 {
            0 => Frame::Padding {
                len: 1 + usize::try_from(rng.next_u32() % 20).unwrap_or_else(|_| unreachable!()),
            },
            1 => Frame::Ping,
            2 => Frame::ResetStream {
                stream_id: integers[0],
                error_code: integers[1],
                final_size: integers[2],
            },
            3 => Frame::StopSending {
                stream_id: integers[0],
                error_code: integers[1],
            },
            4 => Frame::Crypto {
                offset: integers[0] / 2,
                data: &bytes,
            },
            5 => Frame::NewToken { token: &token },
            6 => Frame::Stream {
                stream_id: integers[0],
                offset: integers[1] / 2,
                data: &bytes,
                fin: rng.next_u32() % 2 == 0,
            },
            7 => Frame::MaxData(integers[0]),
            8 => Frame::MaxStreamData {
                stream_id: integers[0],
                max: integers[1],
            },
            9 => Frame::MaxStreams {
                bidirectional: rng.next_u32() % 2 == 0,
                max: integers[0] / 4,
            },
            10 => Frame::DataBlocked(integers[0]),
            11 => Frame::StreamDataBlocked {
                stream_id: integers[0],
                limit: integers[1],
            },
            12 => Frame::StreamsBlocked {
                bidirectional: rng.next_u32() % 2 == 0,
                limit: integers[0] / 4,
            },
            13 => Frame::NewConnectionId {
                sequence: integers[0].max(integers[1]),
                retire_prior_to: integers[0].min(integers[1]),
                cid: cids[0].unwrap_or(Cid::new(&token).unwrap_or_else(|| unreachable!())),
                reset_token: token,
            },
            14 => Frame::RetireConnectionId(integers[0]),
            15 => Frame::PathChallenge(*token.first_chunk::<8>().unwrap_or_else(|| unreachable!())),
            16 => Frame::PathResponse(*token.first_chunk::<8>().unwrap_or_else(|| unreachable!())),
            17 => Frame::ConnectionClose {
                error_code: integers[0],
                frame_type: Some(integers[1]),
                reason: &bytes,
            },
            18 => Frame::ConnectionClose {
                error_code: integers[0],
                frame_type: None,
                reason: &bytes,
            },
            _ => Frame::HandshakeDone,
        };
        let mut encoded = Vec::new();
        frame.encode(&mut encoded);
        encoded.extend_from_slice(&token);
        assert_eq!(frame::decode(&encoded), Ok((frame, &token[..])));

        // Decoding arbitrary bytes never panics and always makes progress, and what has been
        // decoded can be encoded back.
        let mut garbage = bytes.clone();
        if let Some(first) = garbage.first_mut().filter(|_| rng.next_u32() % 4 != 0) {
            *first %= 0x20;
        }
        let mut remaining = &garbage[..];
        while !remaining.is_empty() {
            let Ok((frame, rest)) = frame::decode(remaining) else {
                break;
            };
            assert!(rest.len() < remaining.len());
            remaining = rest;
            if let Frame::Ack { ranges, .. } = &frame {
                let list = ranges.ranges_descending().collect::<Vec<_>>();
                assert!(list.iter().all(|range| range.start < range.end));
                assert!(list.windows(2).all(|pair| pair[1].end < pair[0].start));
            }
            let mut encoded = Vec::new();
            frame.encode(&mut encoded);
            assert_eq!(frame::decode(&encoded), Ok((frame, &[][..])));
        }
        if let Some(parameters) = transport_parameters::decode(&garbage) {
            let mut encoded = Vec::new();
            parameters.encode(&mut encoded);
            assert_eq!(transport_parameters::decode(&encoded), Some(parameters));
        }
        if let Some(header) = packet::decode_header(
            &garbage,
            usize::try_from(rng.next_u32() % 21).unwrap_or_else(|_| unreachable!()),
        ) {
            assert!(header.len <= garbage.len());
            assert!(header.pn_offset <= header.len);
            assert!(header.token.start <= header.token.end && header.token.end <= header.len);
        }

        // Transport parameters are decoded to what has been encoded.
        let mut address = [0; 22];
        rng.fill_bytes(&mut address);
        let parameters = TransportParameters {
            original_destination_connection_id: cids[0],
            max_idle_timeout: integers[0],
            stateless_reset_token: (rng.next_u32() % 2 == 0).then_some(token),
            max_udp_payload_size: integers[1].max(1200),
            initial_max_data: integers[2],
            initial_max_stream_data_bidi_local: integers[3],
            initial_max_stream_data_bidi_remote: integers[4],
            initial_max_stream_data_uni: integers[5],
            initial_max_streams_bidi: integers[6] / 4,
            initial_max_streams_uni: integers[7] / 4,
            ack_delay_exponent: u8::try_from(rng.next_u32() % 21)
                .unwrap_or_else(|_| unreachable!()),
            max_ack_delay: u64::from(rng.next_u32() % (1 << 14)),
            disable_active_migration: rng.next_u32() % 2 == 0,
            preferred_address: (rng.next_u32() % 2 == 0).then(|| PreferredAddress {
                ipv4: (address[0] != 0 && address[1] % 2 == 0).then(|| {
                    SocketAddrV4::new(
                        Ipv4Addr::from(
                            *address[..4]
                                .first_chunk::<4>()
                                .unwrap_or_else(|| unreachable!()),
                        ),
                        1 + u16::from(address[4]),
                    )
                }),
                ipv6: (address[6] != 0 && address[7] % 2 == 0).then(|| {
                    SocketAddrV6::new(
                        Ipv6Addr::from(
                            *address[6..]
                                .first_chunk::<16>()
                                .unwrap_or_else(|| unreachable!()),
                        ),
                        1 + u16::from(address[5]),
                        0,
                        0,
                    )
                }),
                cid: cids[1].unwrap_or(Cid::new(&token).unwrap_or_else(|| unreachable!())),
                reset_token: token,
            }),
            active_connection_id_limit: integers[0].max(2),
            initial_source_connection_id: cids[1],
            retry_source_connection_id: cids[2],
        };
        let mut encoded = Vec::new();
        parameters.encode(&mut encoded);
        assert_eq!(transport_parameters::decode(&encoded), Some(parameters));

        // Packets are decrypted to what has been encrypted, unless they have been altered.
        let mut secret = [0; 32];
        rng.fill_bytes(&mut secret);
        let suite = if rng.next_u32() % 2 == 0 {
            CipherSuite::Aes128GcmSha256
        } else {
            CipherSuite::ChaCha20Poly1305Sha256
        };
        let packet_key = PacketKey::new(suite, &secret);
        let header_key = HeaderKey::new(suite, &secret);
        let largest_acked = (rng.next_u32() % 4 != 0).then_some(integers[0] >> 2);
        // The sender must not be too far ahead of what the receiver has acknowledged.
        let ahead = 1 + (rng.next_u64() >> (34 + rng.next_u32() % 30));
        let packet_number = largest_acked.map_or(ahead - 1, |acked| acked + ahead);
        // The receiver has processed at least the packets that it has acknowledged.
        let largest_received = match largest_acked {
            Some(acked) => Some(acked + rng.next_u64() % ahead),
            None if packet_number == 0 || rng.next_u32() % 2 == 0 => None,
            None => Some(rng.next_u64() % packet_number),
        };
        let pn_len = packet::packet_number_len(packet_number, largest_acked);
        let dcid = cids[0].unwrap_or(Cid::new(&[]).unwrap_or_else(|| unreachable!()));
        let scid = cids[1].unwrap_or(Cid::new(&[]).unwrap_or_else(|| unreachable!()));
        let ty = match rng.next_u32() % 3 {
            0 => PacketType::Initial,
            1 => PacketType::Handshake,
            _ => PacketType::Short,
        };
        let mut packet = Vec::new();
        let pn_offset = if let PacketType::Short = ty {
            let key_phase = rng.next_u32() % 2 == 0;
            packet::encode_short_header(&mut packet, &dcid, key_phase, packet_number, pn_len)
        } else {
            packet::encode_long_header(&mut packet, ty, &dcid, &scid, &token, packet_number, pn_len)
        };
        packet.extend_from_slice(&bytes);
        // The payload of a packet is at least a few bytes long.
        packet.extend_from_slice(&[0; 4 + 16]);
        let payload = packet[pn_offset + pn_len..packet.len() - 16].to_vec();
        packet::seal(
            &mut packet,
            pn_offset,
            pn_len,
            packet_number,
            &packet_key,
            &header_key,
        );
        let Some(header) = packet::decode_header(&packet, dcid.as_ref().len()) else {
            panic!()
        };
        assert_eq!(
            (header.ty, header.dcid, header.pn_offset, header.len),
            (ty, dcid, pn_offset, packet.len())
        );
        match ty {
            PacketType::Short => {}
            PacketType::Initial => {
                assert_eq!((header.scid, &packet[header.token]), (scid, &token[..]));
            }
            _ => assert_eq!((header.scid, header.token), (scid, 0..0)),
        }
        let mut altered = packet.clone();
        altered
            [usize::try_from(rng.next_u32()).unwrap_or_else(|_| unreachable!()) % packet.len()] ^=
            1 << (rng.next_u32() % 8);
        for (packet, is_altered) in [(&mut packet, false), (&mut altered, true)] {
            let Some((decoded_pn_len, truncated)) =
                packet::remove_header_protection(packet, pn_offset, &header_key)
            else {
                panic!()
            };
            let decoded_packet_number =
                packet::decode_packet_number(largest_received, truncated, decoded_pn_len);
            let decrypted = packet::decrypt(
                packet,
                pn_offset,
                decoded_pn_len,
                decoded_packet_number,
                &packet_key,
            );
            if is_altered {
                assert!(decrypted.is_err());
            } else {
                assert_eq!(decoded_packet_number, packet_number);
                assert_eq!(decrypted.map(|range| &packet[range]), Ok(&payload[..]));
            }
        }

        // TLS handshakes are slow, and are not performed at every iteration.
        if iteration % 32 != 0 {
            continue;
        }

        // TLS handshake between a client and a server. The handshake must succeed if and only
        // if the two sides agree on a protocol, the server has the public key that the client
        // expects, and no message is altered on the way.
        let mut secrets = [[0; 32]; 7];
        for secret in &mut secrets {
            rng.fill_bytes(secret);
        }
        let public_keys = [&secrets[0], &secrets[1], &secrets[2]].map(|private_key| {
            ed25519_dalek::SigningKey::from_bytes(private_key)
                .verifying_key()
                .to_bytes()
        });
        let mut protocols = [Vec::new(), Vec::new()];
        for list in &mut protocols {
            for protocol in [&b"first"[..], &b"second"[..], &b"third"[..], &bytes[..]] {
                if !protocol.is_empty() && rng.next_u32() % 2 == 0 {
                    list.insert(
                        usize::try_from(rng.next_u32()).unwrap_or_else(|_| unreachable!())
                            % (list.len() + 1),
                        protocol.to_vec(),
                    );
                }
            }
            if list.is_empty() {
                list.push(b"last".to_vec());
            }
        }
        // The server chooses the protocol that it prefers.
        let common_protocol = protocols[1]
            .iter()
            .find(|protocol| protocols[0].contains(protocol))
            .cloned();
        let expected_public_key = match rng.next_u32() % 4 {
            0 => None,
            1 => Some(public_keys[2]),
            _ => Some(public_keys[1]),
        };
        let parameters = [bytes.clone(), token.to_vec()];
        let mut handshakes = [
            tls::Handshake::new_client(
                public_keys[0],
                expected_public_key,
                protocols[0].clone(),
                parameters[0].clone(),
                secrets[3],
                secrets[4],
            ),
            tls::Handshake::new_server(
                public_keys[1],
                protocols[1].clone(),
                parameters[1].clone(),
                secrets[5],
                secrets[6],
            ),
        ];
        let alter = rng.next_u32() % 3 == 0;
        // For each side, whether it has received something that isn't what the other has sent.
        let mut altered = [false; 2];
        let mut alerts = [None; 2];
        loop {
            let mut progress = false;
            for level in [Level::Initial, Level::Handshake] {
                for sender in 0..2 {
                    let mut data = core::mem::take(handshakes[sender].output(level));
                    if data.is_empty() || alerts[1 - sender].is_some() {
                        continue;
                    }
                    progress = true;
                    if alter && rng.next_u32() % 3 == 0 {
                        let position = usize::try_from(rng.next_u32())
                            .unwrap_or_else(|_| unreachable!())
                            % data.len();
                        data[position] ^= 1 << (rng.next_u32() % 8);
                        altered[1 - sender] = true;
                    }
                    // The messages aren't necessarily received in one piece.
                    let middle = usize::try_from(rng.next_u32()).unwrap_or_else(|_| unreachable!())
                        % (data.len() + 1);
                    alerts[1 - sender] = handshakes[1 - sender]
                        .inject(level, &data[..middle])
                        .and_then(|()| handshakes[1 - sender].inject(level, &data[middle..]))
                        .err();
                }
            }
            for side in 0..2 {
                let Some(message) = handshakes[side].take_message_to_sign() else {
                    continue;
                };
                progress = true;
                let mut signature = ed25519_dalek::Signer::sign(
                    &ed25519_dalek::SigningKey::from_bytes(&secrets[side]),
                    &message,
                )
                .to_bytes();
                if alter && rng.next_u32() % 8 == 0 {
                    signature[usize::try_from(rng.next_u32() % 64)
                        .unwrap_or_else(|_| unreachable!())] ^= 1 << (rng.next_u32() % 8);
                    altered[1 - side] = true;
                }
                if alerts[side].is_none() {
                    alerts[side] = handshakes[side].inject_signature(&signature).err();
                }
            }
            if !progress {
                break;
            }
        }
        let finished = [0, 1].map(|side| handshakes[side].peer_public_key().is_some());
        if !altered[0]
            && !altered[1]
            && common_protocol.is_some()
            && expected_public_key.is_none_or(|key| key == public_keys[1])
        {
            assert_eq!(alerts, [None; 2]);
            for side in 0..2 {
                assert_eq!(
                    handshakes[side].peer_public_key(),
                    Some(&public_keys[1 - side])
                );
                assert_eq!(handshakes[side].protocol(), common_protocol.as_deref());
                assert_eq!(
                    handshakes[side].take_peer_transport_parameters().as_ref(),
                    Some(&parameters[1 - side])
                );
            }
            // Both sides must have derived the same secrets.
            let [client, server] = &mut handshakes;
            for (client_secrets, server_secrets) in [
                (
                    client.take_handshake_secrets(),
                    server.take_handshake_secrets(),
                ),
                (
                    client.take_application_secrets(),
                    server.take_application_secrets(),
                ),
            ] {
                let (Some(client_secrets), Some(server_secrets)) = (client_secrets, server_secrets)
                else {
                    panic!()
                };
                assert_eq!(client_secrets.suite, server_secrets.suite);
                assert_eq!(client_secrets.client, server_secrets.client);
                assert_eq!(client_secrets.server, server_secrets.server);
                assert_ne!(client_secrets.client, client_secrets.server);
            }
        } else if altered[0] || altered[1] {
            // A side that has received an altered message never finishes its handshake.
            assert!(!(altered[0] && finished[0]) && !(altered[1] && finished[1]));
            assert!(!(finished[0] && finished[1]));
        } else if common_protocol.is_none() {
            assert_eq!(finished, [false; 2]);
            assert_eq!(alerts[1], Some(tls::Alert(120)));
        } else {
            assert_eq!(finished, [false; 2]);
            assert_eq!(alerts[0], Some(tls::Alert(42)));
        }
    }
}
