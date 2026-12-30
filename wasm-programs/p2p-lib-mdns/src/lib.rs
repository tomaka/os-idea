//! Announcement of the nodes of the peer-to-peer network on the local network, and discovery of the
//! ones that run on other machines, using multicast DNS (RFC 6762) and DNS-SD (RFC 6763).
//!
//! This library doesn't perform any I/O and doesn't read any clock by itself. The user is
//! responsible for sending and receiving UDP datagrams, and for providing the current time.
//!
//! # Usage
//!
//! Create a [`Mdns`] with [`Mdns::new`], and indicate the nodes that run on the local machine with
//! [`Mdns::add_node`] and [`Mdns::remove_node`].
//!
//! The user is expected to bind the UDP port of [`MULTICAST_ADDRESS`], to join its multicast group,
//! and then to:
//!
//! - Call [`Mdns::inject_datagram`] whenever a UDP datagram is received on this port.
//! - Call [`Mdns::poll`] and process what it returns, until it returns [`Output::Idle`]. This must
//!   be done after any other function that takes `&mut self` has been called, and when the time
//!   indicated by [`Output::Idle`] is reached.
//!
//! The time is represented as a [`Duration`] elapsed since an arbitrary moment in the past that
//! never changes. If the clock goes backwards, no time is considered to have elapsed.
//!
//! # How it works
//!
//! Each node is an instance of the `_redshirt._udp.local` service. Its `SRV` record contains the UDP
//! port that it listens on, and its `TXT` record contains its public key, as `pk=` followed with 64
//! hexadecimal digits.
//!
//! The address of a node is the one that its announcements are sent from. The nodes also announce
//! an `AAAA` record, that only exists for the benefit of the other implementations of multicast DNS. As
//! the local machine doesn't know its own address, this record is missing until the machine has
//! received one of its own announcements.
//!
//! The names contain a part of the public key, and are thus assumed to be unique without checking.
//!
//! Nothing proves that the machine that announces a node really runs it. This must be verified when
//! connecting to the node.
//!
//! # Limitations
//!
//! Only IPv6 is supported. All the machines that support IPv6 have a link-local address, even if there
//! is no router. The datagrams that don't come from such an address are ignored, as they might come
//! from the Internet. The answers are always sent to the multicast group, and queries that must be
//! answered directly to their sender are ignored.
//!
//! If the local machine is connected to multiple networks, the `AAAA` record contains its address on
//! only one of them. The nodes are still discovered properly on all the networks.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::{
    collections::{BTreeMap, VecDeque},
    format,
    vec::Vec,
};
use core::{
    net::{Ipv6Addr, SocketAddrV6},
    num::NonZero,
    time::Duration,
};

mod message;
mod tests;

/// Address that all the datagrams must be sent to, whose port must be bound, and whose multicast
/// group must be joined. The datagrams must be sent to all the networks of the machine.
pub const MULTICAST_ADDRESS: SocketAddrV6 =
    SocketAddrV6::new(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb), 5353, 0, 0);

/// `_redshirt._udp.local`, encoded in the same way as [`message::Record::name`].
const SERVICE_NAME: &[u8] = b"\x09_redshirt\x04_udp\x05local\x00";

/// Minimum time between two announcements of the same node, and between the first two queries.
const MIN_INTERVAL: Duration = Duration::from_secs(1);

/// Time to live of the records that don't depend on the address of the machine, in seconds. This is
/// the value that RFC 6762 recommends.
const LONG_TTL: u32 = 75 * 60;

/// See [the crate-level documentation](crate).
#[derive(Debug)]
pub struct Mdns {
    /// Latest time that has been provided by the user.
    now: Duration,
    /// Nodes that run on the local machine. The keys are their public keys.
    nodes: BTreeMap<[u8; 32], LocalNode>,
    /// Address of the local machine, if it is known.
    local_address: Option<Ipv6Addr>,
    /// When to look for the nodes of the other machines. Irrelevant if there is no local node.
    next_query: Duration,
    /// Time to wait after the next query.
    query_delay: Duration,
    /// What [`Mdns::poll`] must return before anything else.
    outputs: VecDeque<Output>,
}

/// See [`Mdns::nodes`].
#[derive(Debug)]
struct LocalNode {
    port: NonZero<u16>,
    /// How long to wait before sending something that other machines might send at the same time.
    /// RFC 6762 recommends a random value between 20ms and 120ms. This is calculated from the public
    /// key instead, which has the same effect as it is different on each machine.
    jitter: Duration,
    /// When to announce the node, if this is planned.
    next_announcement: Option<Duration>,
    /// When the node was last announced, if it ever was.
    last_announcement: Option<Duration>,
}

/// Node that runs on a machine of the local network.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DiscoveredNode {
    /// Public key of the node, according to the machine at this address.
    pub public_key: [u8; 32],
    /// UDP address of the node. This is a link-local address, whose scope is the one of the source
    /// that was passed to [`Mdns::inject_datagram`].
    pub address: SocketAddrV6,
}

/// Outcome of [`Mdns::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// The datagram must be sent to [`MULTICAST_ADDRESS`] from the same port, after which
    /// [`Mdns::poll`] must be called again.
    SendDatagram(Vec<u8>),
    /// A node has been announced. [`Mdns::poll`] must then be called again.
    ///
    /// The same node is returned every time that it is announced. This includes the nodes that run
    /// on the local machine.
    Discovered(DiscoveredNode),
    /// There is nothing to do for now.
    Idle {
        /// Time when [`Mdns::poll`] must be called again even if nothing else happens in the
        /// meantime, if any.
        wake_up: Option<Duration>,
    },
}

impl Mdns {
    /// Initializes a new [`Mdns`] without any local node. It doesn't do anything until one is added.
    pub fn new() -> Self {
        Mdns {
            now: Duration::ZERO,
            nodes: BTreeMap::new(),
            local_address: None,
            next_query: Duration::ZERO,
            query_delay: MIN_INTERVAL,
            outputs: VecDeque::new(),
        }
    }

    /// Starts announcing a node that runs on the local machine and listens on the given UDP port, and
    /// looks for the nodes of the other machines again.
    ///
    /// If there is already a local node with this public key, it is replaced.
    pub fn add_node(&mut self, now: Duration, public_key: [u8; 32], port: NonZero<u16>) {
        self.now = self.now.max(now);
        let jitter = Duration::from_millis(20 + u64::from(public_key[0]) % 100);
        self.nodes.insert(
            public_key,
            LocalNode {
                port,
                jitter,
                next_announcement: Some(self.now),
                last_announcement: None,
            },
        );
        self.next_query = self.now.saturating_add(jitter);
        self.query_delay = MIN_INTERVAL;
    }

    /// Stops announcing a node, and informs the other machines that it no longer exists. Does nothing
    /// if there is no local node with this public key.
    pub fn remove_node(&mut self, public_key: &[u8; 32]) {
        if let Some(node) = self.nodes.remove(public_key)
            && node.last_announcement.is_some()
        {
            self.outputs.push_back(Output::SendDatagram(announcement(
                public_key,
                node.port,
                self.local_address,
                true,
            )));
        }
    }

    /// Processes a UDP datagram that has been received on the port of [`MULTICAST_ADDRESS`].
    ///
    /// `source` is the source address of the datagram. Its scope must identify the network that the
    /// datagram comes from.
    pub fn inject_datagram(&mut self, now: Duration, source: SocketAddrV6, payload: &[u8]) {
        self.now = self.now.max(now);

        // The port is different if the sender of a query expects the answer to be sent directly to it.
        if source.port() != MULTICAST_ADDRESS.port() || !source.ip().is_unicast_link_local() {
            return;
        }
        let Some(message) = message::decode(payload) else {
            return;
        };

        if message.is_response {
            for record in &message.records {
                let message::RecordData::Srv { port, .. } = &record.data else {
                    continue;
                };
                // The first label is the name of the instance.
                let is_instance = record
                    .name
                    .first()
                    .and_then(|len| record.name.get(usize::from(*len) + 1..))
                    .is_some_and(|service| service == SERVICE_NAME);
                // The time to live is 0 if the node no longer exists.
                if !is_instance || record.ttl == 0 {
                    continue;
                }
                let Some(port) = NonZero::new(*port) else {
                    continue;
                };
                let Some(public_key) = message
                    .records
                    .iter()
                    .filter(|other| other.name == record.name)
                    .find_map(|other| match &other.data {
                        message::RecordData::Txt(strings) => strings
                            .iter()
                            .find_map(|string| string.strip_prefix(b"pk=")),
                        _ => None,
                    })
                    .and_then(|digits| {
                        let mut public_key = [0; 32];
                        let (pairs, remainder) = digits.as_chunks::<2>();
                        if pairs.len() != public_key.len() || !remainder.is_empty() {
                            return None;
                        }
                        for (byte, pair) in public_key.iter_mut().zip(pairs) {
                            // `from_str_radix` would otherwise accept a sign.
                            if !pair.iter().all(u8::is_ascii_hexdigit) {
                                return None;
                            }
                            *byte =
                                u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?;
                        }
                        Some(public_key)
                    })
                else {
                    continue;
                };
                if self.nodes.contains_key(&public_key) {
                    self.local_address = Some(*source.ip());
                }
                self.outputs.push_back(Output::Discovered(DiscoveredNode {
                    public_key,
                    address: SocketAddrV6::new(*source.ip(), port.get(), 0, source.scope_id()),
                }));
            }
        } else if self.local_address != Some(*source.ip()) {
            // The queries of the local machine are also received, and don't need any answer.
            for (public_key, node) in &mut self.nodes {
                let [instance, host] = names(public_key);
                // The type of the records that are asked for is ignored, as an announcement contains
                // all of them anyway.
                let is_concerned = message.questions.iter().any(|question| {
                    if question.name == SERVICE_NAME {
                        // The sender of the query indicates which nodes it already knows.
                        !message.records.iter().any(|record| {
                            record.name == SERVICE_NAME
                                && record.ttl >= LONG_TTL / 2
                                && record.data == message::RecordData::Ptr(instance.clone())
                        })
                    } else {
                        question.name == instance || question.name == host
                    }
                });
                if !is_concerned {
                    continue;
                }
                let mut time = self.now.saturating_add(node.jitter);
                if let Some(last_announcement) = node.last_announcement {
                    time = time.max(last_announcement.saturating_add(MIN_INTERVAL));
                }
                node.next_announcement =
                    Some(node.next_announcement.map_or(time, |next| next.min(time)));
            }
        }
    }

    /// Returns what the user must do next. See [the crate-level documentation](crate).
    pub fn poll(&mut self, now: Duration) -> Output {
        self.now = self.now.max(now);

        if let Some(output) = self.outputs.pop_front() {
            return output;
        }

        for (public_key, node) in &mut self.nodes {
            if node.next_announcement.is_none_or(|time| time > self.now) {
                continue;
            }
            // The first announcement is repeated once, in case it gets lost.
            node.next_announcement = if node.last_announcement.is_none() {
                Some(self.now.saturating_add(MIN_INTERVAL))
            } else {
                None
            };
            node.last_announcement = Some(self.now);
            return Output::SendDatagram(announcement(
                public_key,
                node.port,
                self.local_address,
                false,
            ));
        }

        if self.nodes.is_empty() {
            return Output::Idle { wake_up: None };
        }

        if self.next_query <= self.now {
            // The nodes announce themselves when they start. The queries are only necessary to find
            // the ones that have started before, and are thus less and less frequent.
            self.next_query = self.now.saturating_add(self.query_delay);
            self.query_delay = (self.query_delay * 2).min(Duration::from_secs(3600));
            return Output::SendDatagram(message::encode(&message::Message {
                is_response: false,
                questions: Vec::from([message::Question {
                    name: SERVICE_NAME.to_vec(),
                    record_type: message::TYPE_PTR,
                }]),
                records: Vec::new(),
            }));
        }

        Output::Idle {
            wake_up: self
                .nodes
                .values()
                .filter_map(|node| node.next_announcement)
                .chain([self.next_query])
                .min(),
        }
    }
}

impl Default for Mdns {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns the name of the service instance that corresponds to a node, and the name of the machine
/// that this node runs on, encoded in the same way as [`message::Record::name`].
fn names(public_key: &[u8; 32]) -> [Vec<u8>; 2] {
    // A label can't contain more than 63 bytes, and thus not the whole public key.
    let mut label = Vec::from([32]);
    for byte in &public_key[..16] {
        label.extend_from_slice(format!("{byte:02x}").as_bytes());
    }
    [SERVICE_NAME, b"\x05local\x00"].map(|suffix| [&label, suffix].concat())
}

/// Generates the datagram that announces a node, or that announces that it no longer exists if
/// `removed` is `true`.
fn announcement(
    public_key: &[u8; 32],
    port: NonZero<u16>,
    local_address: Option<Ipv6Addr>,
    removed: bool,
) -> Vec<u8> {
    let [instance, host] = names(public_key);
    // Value that RFC 6762 recommends for the records that depend on the address of the machine.
    let short_ttl = if removed { 0 } else { 120 };
    let long_ttl = if removed { 0 } else { LONG_TTL };
    let mut public_key_string = b"pk=".to_vec();
    for byte in public_key {
        public_key_string.extend_from_slice(format!("{byte:02x}").as_bytes());
    }

    let mut records = Vec::from([
        message::Record {
            name: SERVICE_NAME.to_vec(),
            ttl: long_ttl,
            data: message::RecordData::Ptr(instance.clone()),
        },
        message::Record {
            name: instance.clone(),
            ttl: short_ttl,
            data: message::RecordData::Srv {
                port: port.get(),
                target: host.clone(),
            },
        },
        message::Record {
            name: instance,
            ttl: long_ttl,
            data: message::RecordData::Txt(Vec::from([public_key_string])),
        },
    ]);
    if let Some(local_address) = local_address {
        records.push(message::Record {
            name: host,
            ttl: short_ttl,
            data: message::RecordData::Aaaa(local_address),
        });
    }
    message::encode(&message::Message {
        is_response: true,
        questions: Vec::new(),
        records,
    })
}
