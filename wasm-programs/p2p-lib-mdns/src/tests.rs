#![cfg(test)]

use super::{
    DiscoveredNode, MULTICAST_ADDRESS, Mdns, Output,
    message::{self, Message, Question, Record, RecordData},
};
use alloc::{collections::BTreeMap, vec::Vec};
use core::{
    net::{Ipv6Addr, SocketAddrV6},
    num::NonZero,
    time::Duration,
};

/// Simulates machines on a local network, where nodes start and stop while datagrams are delayed,
/// dropped, and corrupted.
///
/// During a second phase, the network becomes reliable and nodes stop changing. All the machines that
/// have a node must then know all the nodes of the other machines.
#[test]
fn fuzz_network() {
    /// Returns a number between 0 and `max` excluded.
    fn random(rng: &mut u64, max: u64) -> u64 {
        *rng ^= *rng << 13;
        *rng ^= *rng >> 7;
        *rng ^= *rng << 17;
        (*rng >> 16) % max
    }

    struct Machine {
        address: Ipv6Addr,
        mdns: Mdns,
        nodes: BTreeMap<[u8; 32], NonZero<u16>>,
        wake_up: Option<Duration>,
        /// Nodes discovered since the second phase has started.
        discovered: BTreeMap<[u8; 32], SocketAddrV6>,
    }

    for _ in 0..200 {
        // In order to reproduce a failure, replace this value with the one printed by the failed
        // test.
        let seed: u64 = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0u8);
        println!("seed: {seed}");
        // State of the xorshift random number generator.
        let mut rng = seed | 1;

        let num_machines = 1 + random(&mut rng, 6);
        let mut machines = (0..num_machines)
            .map(|index| Machine {
                address: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1 + u16::try_from(index).unwrap()),
                mdns: Mdns::new(),
                nodes: BTreeMap::new(),
                wake_up: None,
                discovered: BTreeMap::new(),
            })
            .collect::<Vec<_>>();

        let mut now = Duration::from_millis(random(&mut rng, 1_000_000_000));
        // The keys are the time of arrival and a unique number. The values are the source, the index
        // of the destination, and the payload.
        let mut network = BTreeMap::<(Duration, u64), (SocketAddrV6, usize, Vec<u8>)>::new();
        let mut num_datagrams = 0u64;
        let mut remaining_actions = random(&mut rng, 60);
        let mut next_action = now;
        // End of the second phase, once it has started.
        let mut end = None::<Duration>;

        loop {
            if end.is_some_and(|end| end <= now) {
                break;
            }

            while let Some(entry) = network.first_entry().filter(|entry| entry.key().0 <= now) {
                let (source, destination, payload) = entry.remove();
                machines[destination]
                    .mdns
                    .inject_datagram(now, source, &payload);
            }

            if next_action <= now && end.is_none() {
                next_action = now + Duration::from_millis(random(&mut rng, 3_000));
                let index = usize::try_from(random(&mut rng, num_machines)).unwrap();
                let machine = &mut machines[index];
                if remaining_actions == 0 {
                    // Start the second phase. Restarting a node of each machine makes them all look
                    // for the other nodes again.
                    end = Some(now + Duration::from_secs(20));
                    network.clear();
                    for machine in &mut machines {
                        machine.discovered.clear();
                        if let Some((public_key, port)) = machine.nodes.first_key_value() {
                            machine.mdns.add_node(now, *public_key, *port);
                        }
                    }
                } else if random(&mut rng, 3) != 0 {
                    let public_key =
                        core::array::from_fn(|_| u8::try_from(random(&mut rng, 256)).unwrap());
                    let port =
                        NonZero::new(1 + u16::try_from(random(&mut rng, 65535)).unwrap()).unwrap();
                    machine.mdns.add_node(now, public_key, port);
                    machine.nodes.insert(public_key, port);
                } else if let Some((public_key, _)) = machine.nodes.pop_first() {
                    machine.mdns.remove_node(&public_key);
                }
                remaining_actions = remaining_actions.saturating_sub(1);
            }

            for index in 0..machines.len() {
                let source = SocketAddrV6::new(machines[index].address, 5353, 0, 3);
                loop {
                    let machine = &mut machines[index];
                    match machine.mdns.poll(now) {
                        Output::SendDatagram(payload) => {
                            let message = message::decode(&payload).unwrap();
                            assert_eq!(message::encode(&message), payload);
                            assert!(payload.len() <= 1200);
                            // The sender also receives the datagram.
                            for destination in 0..machines.len() {
                                let mut payload = payload.clone();
                                if end.is_none() {
                                    if random(&mut rng, 5) == 0 {
                                        continue;
                                    }
                                    if random(&mut rng, 5) == 0 {
                                        let index = usize::try_from(random(&mut rng, 1200))
                                            .unwrap()
                                            % payload.len();
                                        payload[index] =
                                            u8::try_from(random(&mut rng, 256)).unwrap();
                                    }
                                }
                                num_datagrams += 1;
                                network.insert(
                                    (
                                        now + Duration::from_micros(random(&mut rng, 20_000)),
                                        num_datagrams,
                                    ),
                                    (source, destination, payload),
                                );
                            }
                        }
                        Output::Discovered(DiscoveredNode {
                            public_key,
                            address,
                        }) => {
                            assert_ne!(address.port(), 0);
                            machine.discovered.insert(public_key, address);
                        }
                        Output::Idle { wake_up } => {
                            assert!(wake_up.is_none_or(|wake_up| wake_up > now));
                            assert_eq!(wake_up.is_none(), machine.nodes.is_empty());
                            machine.wake_up = wake_up;
                            break;
                        }
                    }
                }
            }

            now = machines
                .iter()
                .filter_map(|machine| machine.wake_up)
                .chain(network.keys().map(|(time, _)| *time))
                .chain(end)
                .chain(end.is_none().then_some(next_action))
                .min()
                .unwrap()
                .max(now);
        }

        // The machines must not flood the network.
        let num_nodes = machines
            .iter()
            .map(|machine| u64::try_from(machine.nodes.len()).unwrap())
            .sum::<u64>();
        assert!(
            num_datagrams < 200_000,
            "{num_datagrams} for {num_nodes} nodes"
        );

        let expected = machines
            .iter()
            .flat_map(|machine| {
                machine.nodes.iter().map(|(public_key, port)| {
                    (
                        *public_key,
                        SocketAddrV6::new(machine.address, port.get(), 0, 3),
                    )
                })
            })
            .collect::<BTreeMap<_, _>>();
        for machine in &machines {
            if !machine.nodes.is_empty() {
                // The nodes of the machine itself might or might not have been discovered.
                let [discovered, expected] = [&machine.discovered, &expected].map(|nodes| {
                    nodes
                        .iter()
                        .filter(|(_, address)| *address.ip() != machine.address)
                        .collect::<BTreeMap<_, _>>()
                });
                assert_eq!(discovered, expected);
            }
        }
    }
}

/// Sends queries and responses as other implementations of multicast DNS do, and random datagrams.
#[test]
fn fuzz_messages() {
    /// Returns a number between 0 and `max` excluded.
    fn random(rng: &mut u64, max: u64) -> u64 {
        *rng ^= *rng << 13;
        *rng ^= *rng >> 7;
        *rng ^= *rng << 17;
        (*rng >> 16) % max
    }

    /// Encodes a query that contains one question.
    fn query(name: &[u8], records: &[Record]) -> Vec<u8> {
        message::encode(&Message {
            is_response: false,
            questions: Vec::from([Question {
                name: name.to_vec(),
                record_type: message::TYPE_PTR,
            }]),
            records: records.to_vec(),
        })
    }

    // State of the xorshift random number generator.
    let mut rng = 0x2545_f491_4f6c_dd1du64;

    let instance = [
        &b"\x20abababababababababababababababab"[..],
        super::SERVICE_NAME,
    ]
    .concat();
    let host = b"\x20abababababababababababababababab\x05local\x00".to_vec();
    for _ in 0..20_000 {
        let mut now = Duration::from_secs(random(&mut rng, 1_000_000));
        let mut mdns = Mdns::new();
        let port = NonZero::new(7467).unwrap();
        mdns.add_node(now, [0xab; 32], port);
        // Let the initial announcements and a few queries pass.
        let mut num_announcements = 0;
        loop {
            match mdns.poll(now) {
                Output::SendDatagram(datagram) => {
                    if message::decode(&datagram).unwrap().is_response {
                        num_announcements += 1;
                        // Receiving its own announcement is how the machine learns its address.
                        let source = SocketAddrV6::new(
                            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                            5353,
                            0,
                            3,
                        );
                        mdns.inject_datagram(now, source, &datagram);
                    }
                }
                Output::Discovered(node) => assert_eq!(
                    node,
                    DiscoveredNode {
                        public_key: [0xab; 32],
                        address: SocketAddrV6::new(
                            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                            7467,
                            0,
                            3
                        ),
                    }
                ),
                Output::Idle { wake_up } => {
                    let wake_up = wake_up.unwrap();
                    if num_announcements == 2 && wake_up > now + Duration::from_secs(10) {
                        break;
                    }
                    now = wake_up;
                }
            }
        }
        now += Duration::from_secs(2);

        // Each element is a source, a datagram, and whether the node must be announced in response.
        let other = SocketAddrV6::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2), 5353, 0, 3);
        // Upper case, and compressed: the second question is a label followed with a pointer to the
        // first one.
        let mut compressed = query(b"\x04_UDP\x05LOCAL\x00", &[]);
        compressed[5] = 2;
        compressed.extend_from_slice(b"\x09_RedShirt\xc0\x0c\x00\x0c\x80\x01");
        let mut wrong_class = query(super::SERVICE_NAME, &[]);
        *wrong_class.last_mut().unwrap() = 3;
        let mut random_datagram = (0..random(&mut rng, 100))
            .map(|_| u8::try_from(random(&mut rng, 256)).unwrap())
            .collect::<Vec<_>>();
        if let Some(flags) = random_datagram.get_mut(2) {
            // Never a valid query.
            *flags |= 0x80;
        }
        // The sender of the query already knows the node.
        let [known, expiring] = [4500, 100].map(|ttl| Record {
            name: super::SERVICE_NAME.to_vec(),
            ttl,
            data: RecordData::Ptr(instance.clone()),
        });
        let (source, datagram, expected) = match random(&mut rng, 14) {
            0 => (other, query(super::SERVICE_NAME, &[]), true),
            1 => (other, query(super::SERVICE_NAME, &[known]), false),
            2 => (other, query(super::SERVICE_NAME, &[expiring]), true),
            3 => (other, query(&instance, &[]), true),
            4 => (other, query(&host, &[]), true),
            5 => (other, query(b"\x05local\x00", &[]), false),
            6 => (other, compressed, true),
            7 => (other, wrong_class, false),
            // Must be answered directly to its sender.
            8 => (
                SocketAddrV6::new(*other.ip(), 40000, 0, 3),
                query(super::SERVICE_NAME, &[]),
                false,
            ),
            // Comes from the Internet.
            9 => (
                SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 5353, 0, 3),
                query(super::SERVICE_NAME, &[]),
                false,
            ),
            // Comes from the machine itself.
            10 => (
                SocketAddrV6::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), 5353, 0, 3),
                query(super::SERVICE_NAME, &[]),
                false,
            ),
            // Pointer to itself.
            11 => (
                other,
                b"\0\0\0\0\0\x01\0\0\0\0\0\0\xc0\x0c\0\x0c\0\x01".to_vec(),
                false,
            ),
            // The node of another machine is removed.
            12 => (
                other,
                super::announcement(&[0xcd; 32], port, None, true),
                false,
            ),
            _ => (other, random_datagram, false),
        };
        mdns.inject_datagram(now, source, &datagram);

        let Output::Idle {
            wake_up: Some(wake_up),
        } = mdns.poll(now)
        else {
            panic!()
        };
        assert_eq!(wake_up <= now + Duration::from_millis(120), expected);
        if expected {
            assert!(wake_up >= now + Duration::from_millis(20));
            let Output::SendDatagram(datagram) = mdns.poll(wake_up) else {
                panic!()
            };
            assert_eq!(
                datagram,
                super::announcement(
                    &[0xab; 32],
                    port,
                    Some(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                    false
                )
            );
            // The same query sent again right after is only answered one second later.
            mdns.inject_datagram(wake_up, source, &query(super::SERVICE_NAME, &[]));
            let Output::Idle {
                wake_up: Some(second),
            } = mdns.poll(wake_up)
            else {
                panic!()
            };
            assert_eq!(second, wake_up + Duration::from_secs(1));
        }
        mdns.remove_node(&[0xab; 32]);
        let Output::SendDatagram(datagram) = mdns.poll(now) else {
            panic!()
        };
        let message = message::decode(&datagram).unwrap();
        assert!(message.is_response && message.records.iter().all(|record| record.ttl == 0));
        assert_eq!(mdns.poll(now), Output::Idle { wake_up: None });
    }

    // The multicast address is well-known.
    assert_eq!(MULTICAST_ADDRESS.to_string(), "[ff02::fb]:5353");
}
