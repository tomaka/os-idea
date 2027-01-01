//! Peer-to-peer network where nodes provide blobs to each other. Blobs are designated by their
//! hash.
//!
//! This library doesn't perform any I/O, doesn't read any clock, and doesn't generate any
//! randomness by itself. The user is responsible for sending and receiving UDP datagrams, for
//! providing the current time, and for providing a seed of randomness.
//!
//! # Usage
//!
//! Create a [`Node`] with [`Node::new`]. A [`Node`] corresponds to one UDP socket, which is used
//! both to connect to other nodes and to receive connections from them.
//!
//! The user is then expected to:
//!
//! - Call [`Node::inject_datagram`] whenever a UDP datagram is received.
//! - Call [`Node::poll`] and process what it returns, until it returns [`Output::Idle`]. This
//!   must be done after any other function that takes `&mut self` has been called, and when the
//!   time indicated by [`Output::Idle`] is reached.
//! - Call [`Node::inject_signature`] in response to each [`Output::Sign`].
//!
//! All the functions can be called at any time. In particular, it isn't necessary to wait for the
//! node to be connected to other nodes before calling [`Node::provide_blob`] or
//! [`Node::download_blob`].
//!
//! The time is represented as a [`Duration`] elapsed since an arbitrary moment in the past that
//! never changes. If the clock goes backwards, the node considers that no time has elapsed.
//!
//! # How it works
//!
//! Every node is identified by an Ed25519 public key. The nodes communicate using QUIC, and
//! authenticate each other when connecting. This library never has access to the private key of the
//! local node, and instead asks the user to sign messages.
//!
//! The nodes form a Kademlia distributed hash table. The nodes and the blobs have a position,
//! which is the BLAKE3 hash of respectively their public key and their hash. A node that provides
//! a blob regularly informs the nodes that are the closest to the blob. In order to download a
//! blob, a node asks the nodes that are the closest to the blob for the list of its providers,
//! then downloads the blob directly from one of them. The hash of a blob is the root of a Merkle
//! tree, see [`blob_hash`]. Each piece of a blob is thus verified as soon as it is received, and a
//! download that is interrupted continues from another provider without starting over.
//!
//! In addition to the connections that are necessary for these operations, each node maintains a
//! certain number of outgoing connections with random nodes. These nodes are found by regularly
//! searching for the nodes that are the closest to a random position.
//!
//! The first nodes to connect to are either [`Config::bootstrap_nodes`], or nodes that the user has
//! found by other means and passed to [`Node::node_discovered`].
//!
//! # Limitations
//!
//! There is no NAT traversal. A node that is behind a NAT can download blobs, but other nodes
//! generally can't download blobs from it.
//!
//! The blobs that are provided are entirely in memory. The ones that are downloaded aren't.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
    vec::Vec,
};
use core::{
    fmt,
    net::{IpAddr, SocketAddr},
    ops::Range,
    time::Duration,
};

pub use p2p_lib_quic::{Datagram, EcnCodepoint};

mod lookup;
mod message;
mod providers;
mod routing_table;
mod tests;

/// Error code of connections closed because the node has too many incoming connections.
const CLOSE_TOO_MANY_CONNECTIONS: u64 = 1;
/// Error code of connections closed because the two nodes have another connection.
const CLOSE_DUPLICATE: u64 = 2;

/// How long to wait before trying something again after the first failure, or before closing a
/// connection that is no longer useful.
const MIN_RETRY_DELAY: Duration = Duration::from_secs(1);
/// How long to wait before looking for nodes or providers again after many failures.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(60);
/// How long a connection can take to be established, or stay unused if it is temporary. Also how
/// long a transfer is given before another provider is tried in parallel.
const PATIENCE: Duration = Duration::from_secs(10);
/// Maximum time between two pieces of progress of a request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration of a [`Node`].
#[derive(Clone)]
pub struct Config {
    /// Ed25519 public key that identifies the local node towards the other nodes. The user must be
    /// able to sign messages with the corresponding private key.
    pub public_key: [u8; 32],
    /// Seed of the random number generator of the node. Must be unpredictable, and must be
    /// different every time a node is created.
    pub randomness_seed: [u8; 32],
    /// Identifier of the network to join. Nodes that have different values can't connect to each
    /// other.
    pub network_id: [u8; 32],
    /// Nodes to connect to in order to discover the rest of the network. Can be empty, in which
    /// case the node waits for other nodes to connect to it or for [`Node::node_discovered`].
    pub bootstrap_nodes: Vec<NodeAddress>,
    /// Number of outgoing connections that the node tries to maintain. The recommended value is
    /// 25.
    ///
    /// The node temporarily opens additional connections when necessary.
    pub target_outgoing_connections: usize,
    /// Maximum number of simultaneous connections opened by other nodes. Further connections are
    /// refused.
    pub max_incoming_connections: usize,
    /// Maximum number of entries to store on behalf of the network. Each entry indicates that a
    /// certain node provides a certain blob.
    pub max_provider_records: usize,
    /// Time elapsed since 1970-01-01 00:00:00 TAI at the moment when the node is created.
    ///
    /// If this value is wrong by more than a few minutes, other nodes might not be able to find
    /// the blobs that the local node provides. Everything else continues to work.
    pub realtime: Duration,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The seed is left out, as it must remain secret.
        f.debug_struct("Config")
            .field("public_key", &NodeId(self.public_key))
            .field("network_id", &self.network_id)
            .field("bootstrap_nodes", &self.bootstrap_nodes)
            .field(
                "target_outgoing_connections",
                &self.target_outgoing_connections,
            )
            .field("max_incoming_connections", &self.max_incoming_connections)
            .field("max_provider_records", &self.max_provider_records)
            .field("realtime", &self.realtime)
            .finish_non_exhaustive()
    }
}

/// Ed25519 public key that identifies a node.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub [u8; 32]);

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", blake3::Hash::from_bytes(self.0).to_hex())
    }
}

/// Hash of a blob, as calculated by [`blob_hash::Tree`].
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobHash(pub [u8; 32]);

impl fmt::Debug for BlobHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlobHash({})", blake3::Hash::from_bytes(self.0).to_hex())
    }
}

/// Node, and the address where it can be reached.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct NodeAddress {
    /// Public key of the node.
    pub id: NodeId,
    /// UDP address of the node.
    pub address: SocketAddr,
}

/// Identifier of a download. See [`Node::download_blob`].
///
/// Identifiers are never reused, even after a download has finished.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DownloadId(u64);

/// Identifier of a message to sign. See [`Output::Sign`].
///
/// Identifiers are never reused by the same node.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureId(u64);

/// Connection between the local node and another node. See [`Node::connections_unordered`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ConnectionInfo {
    /// Node at the other side of the connection, and address that the datagrams are sent to.
    pub remote: NodeAddress,
    /// Why the connection exists.
    pub kind: ConnectionKind,
}

/// See [`ConnectionInfo::kind`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ConnectionKind {
    /// Connection opened by the remote.
    Incoming,
    /// Connection opened by the local node, and that counts towards
    /// [`Config::target_outgoing_connections`].
    Outgoing,
    /// Connection opened by the local node, and that it closes when it is no longer necessary.
    TemporaryOutgoing,
}

/// Outcome of [`Node::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// The datagram must be sent, after which [`Node::poll`] must be called again.
    SendDatagram(Datagram),
    /// Something has happened. [`Node::poll`] must then be called again.
    Event(Event),
    /// The message must be signed with the private key that corresponds to [`Config::public_key`],
    /// and the signature passed to [`Node::inject_signature`]. [`Node::poll`] must be called again,
    /// without waiting for the signature.
    ///
    /// Connections fail to be established if signing takes more than a few seconds.
    Sign {
        /// Value to pass to [`Node::inject_signature`].
        id: SignatureId,
        /// Message to sign.
        message: Vec<u8>,
    },
    /// There is nothing to do for now.
    Idle {
        /// Time when [`Node::poll`] must be called again even if nothing else happens in the
        /// meantime, if any.
        wake_up: Option<Duration>,
    },
}

/// Event that happened on a [`Node`].
#[derive(Clone, PartialEq, Eq)]
pub enum Event {
    /// Part of a blob has been downloaded. The parts of a blob are always returned in order.
    ///
    /// The download has succeeded once the end of the blob has been returned, in other words once
    /// `offset + data.len() == blob_len`. The [`DownloadId`] is then no longer valid.
    BlobData {
        /// Value that was returned by [`Node::download_blob`].
        id: DownloadId,
        /// Total length of the blob in bytes.
        blob_len: u64,
        /// Offset of `data` within the blob, in bytes.
        offset: u64,
        /// Part of the content of the blob, which is guaranteed to match the requested hash. Can
        /// only be empty at the end of the blob.
        data: Vec<u8>,
    },
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // The data is potentially huge.
            Event::BlobData {
                id,
                blob_len,
                offset,
                data,
            } => f
                .debug_struct("BlobData")
                .field("id", id)
                .field("blob_len", blob_len)
                .field("offset", offset)
                .field("data_len", &data.len())
                .finish_non_exhaustive(),
        }
    }
}

/// Member of the peer-to-peer network.
///
/// See [the crate-level documentation](crate) for an overview.
pub struct Node {
    id: NodeId,
    network_id: [u8; 32],
    target_outgoing_connections: usize,
    max_incoming_connections: usize,
    rng: chacha20::ChaCha20Rng,
    /// Latest time that has been provided by the user.
    now: Duration,
    /// Value of [`Node::now`] when the node was created, and corresponding TAI time.
    clock_reference: (Duration, Duration),
    quic: p2p_lib_quic::Endpoint,
    /// Next value to use for the various kinds of identifiers.
    next_id: u64,
    /// When things must happen. The values that contain an identifier always correspond to an
    /// object whose `timer` field is `Some`.
    timers: BTreeSet<(Duration, Timer)>,
    /// Events that haven't been returned by [`Node::poll`] yet.
    events: VecDeque<Event>,
    /// Messages to sign that haven't been returned by [`Node::poll`] yet.
    messages_to_sign: VecDeque<(SignatureId, Vec<u8>)>,
    /// What the signatures that the user hasn't provided yet are for.
    signatures: BTreeMap<SignatureId, SignaturePurpose>,

    /// All the connections that are being established or are established.
    connections: BTreeMap<p2p_lib_quic::ConnectionId, Connection>,
    /// Connections of [`Node::connections`] by remote. Never contains an entry whose fields are
    /// all `None`.
    links: BTreeMap<NodeId, Links>,
    /// Requests sent or waiting to be sent to other nodes.
    requests: BTreeMap<u64, Request>,
    /// Nodes that have been connected to at least once.
    routing_table: routing_table::RoutingTable,
    /// Value of [`Config::bootstrap_nodes`], without the local node.
    bootstrap_nodes: BTreeMap<NodeId, Candidate>,
    /// Nodes that might exist and that outgoing connections can be opened to. Doesn't contain the
    /// bootstrap nodes nor the local node.
    candidates: BTreeMap<NodeId, Candidate>,
    /// `true` if it might be possible to open more outgoing connections.
    slots_dirty: bool,
    /// Time of [`Timer::Slots`] in [`Node::timers`].
    slots_timer: Option<Duration>,

    lookups: BTreeMap<u64, Lookup>,
    /// Time of [`Timer::Discovery`] in [`Node::timers`]. `None` if a discovery is in progress.
    discovery_timer: Option<Duration>,
    /// Time to wait after the next discovery if there still aren't enough connections.
    discovery_delay: Duration,
    /// `true` if the next discovery must be about the position of the local node rather than
    /// about a random one.
    discover_self: bool,

    /// Blobs that the user wants to provide.
    provided: BTreeMap<BlobHash, Provided>,
    /// Entries stored on behalf of other nodes.
    provider_store: providers::ProviderStore,
    /// Time of [`Timer::ProviderExpiration`] in [`Node::timers`].
    provider_expiration_timer: Option<Duration>,
    downloads: BTreeMap<DownloadId, Download>,
}

/// See [`Node::timers`].
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Timer {
    Connection(p2p_lib_quic::ConnectionId),
    Request(u64),
    Slots,
    Discovery,
    Announce(BlobHash),
    ProviderExpiration,
    Download(DownloadId),
}

/// See [`Node::signatures`].
#[derive(Copy, Clone)]
enum SignaturePurpose {
    /// Handshake of a connection, which might have been closed in the meantime.
    Handshake(p2p_lib_quic::ConnectionId),
    /// Proof that the local node provides a blob. Only useful if [`Provided::pending_signature`] is
    /// this signature.
    ProviderRecord {
        hash: BlobHash,
        /// See [`message::Provider::date_millis`].
        date_millis: u64,
    },
}

/// See [`Node::connections`].
struct Connection {
    remote: NodeAddress,
    outgoing: bool,
    /// `true` if the connection counts towards [`Config::target_outgoing_connections`]. Always
    /// `false` if `outgoing` is `false`.
    slot: bool,
    /// When the handshake has finished, if it has.
    established: Option<Duration>,
    /// Last time when a request in either direction was active.
    last_used: Duration,
    timer: Option<Duration>,
    /// Requests of [`Node::requests`] that have been sent on this connection.
    requests: BTreeMap<p2p_lib_quic::StreamId, u64>,
    /// Requests sent by the remote.
    incoming: BTreeMap<p2p_lib_quic::StreamId, IncomingRequest>,
}

/// See [`Node::links`].
#[derive(Default)]
struct Links {
    established: Option<p2p_lib_quic::ConnectionId>,
    dialing: Option<p2p_lib_quic::ConnectionId>,
}

/// See [`Connection::incoming`].
enum IncomingRequest {
    /// The request is being received. Contains what has been received so far.
    Receiving(Vec<u8>),
    /// The response is being sent.
    Responding {
        /// What remains to be sent before `blob`.
        head: Vec<u8>,
        blob: Option<OutgoingBlob>,
    },
}

/// See [`IncomingRequest::Responding`].
struct OutgoingBlob {
    hash: BlobHash,
    /// What remains to be sent of the current piece, as a range of bytes of the blob.
    piece: Range<usize>,
    /// Generates the next pieces.
    encoder: blob_hash::Encoder,
}

/// See [`Node::requests`].
struct Request {
    node: NodeId,
    /// Address to connect to if there is no connection with the node.
    address: Option<SocketAddr>,
    message: message::Request,
    purpose: Purpose,
    /// Where the request has been sent, if it has.
    stream: Option<(p2p_lib_quic::ConnectionId, p2p_lib_quic::StreamId)>,
    /// Response received so far. Always empty if the purpose is [`Purpose::Transfer`].
    received: Vec<u8>,
    /// Decodes the blob. `None` if the purpose isn't [`Purpose::Transfer`], or if nothing has been
    /// received yet.
    decoder: Option<blob_hash::Decoder>,
    /// Time when the request fails if nothing happens.
    timer: Option<Duration>,
}

/// Why a request is sent.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Purpose {
    /// Part of the lookup of [`Node::lookups`] with the given identifier.
    Lookup(u64),
    /// Part of the announcement of the given blob.
    Announce(BlobHash),
    /// Download of the content of a blob.
    Transfer(DownloadId),
    /// The response doesn't matter.
    Nothing,
}

/// How a request has ended.
enum RequestOutcome {
    Response(Vec<u8>),
    /// Couldn't connect to the node, or no response has been received.
    Failure,
    /// The node has sent something that it shouldn't have.
    Misbehavior,
    /// The request is a transfer that is no longer useful, because the user hasn't asked for more
    /// data for a while.
    Paused,
}

/// See [`Node::candidates`].
struct Candidate {
    /// Addresses where the node might be, starting with the next one to try. Never empty. There
    /// can be multiple ones because the other nodes might give wrong addresses.
    addresses: Vec<SocketAddr>,
    /// Number of addresses that have been tried since the last time that all of them have been.
    num_tried: usize,
    /// Number of consecutive times that connecting to all the addresses has failed, or that the
    /// connection has been closed quickly.
    failures: u32,
    /// Don't try to connect before this time.
    retry: Duration,
}

/// See [`Node::lookups`].
struct Lookup {
    state: lookup::Lookup,
    purpose: LookupPurpose,
}

/// Why a lookup is performed.
#[derive(Copy, Clone, PartialEq, Eq)]
enum LookupPurpose {
    /// Discover nodes.
    Discovery,
    /// Find the nodes that must be told that the local node provides a blob.
    Announce(BlobHash),
    /// Find the providers of a blob.
    FindProviders(DownloadId),
    /// Find the address of a provider of a blob.
    FindAddress(DownloadId, NodeId),
}

/// See [`Node::provided`].
struct Provided {
    blob: Arc<[u8]>,
    tree: Arc<blob_hash::Tree>,
    /// Date and signature of the latest entry, if any has been signed yet. See
    /// [`message::Provider`].
    record: Option<(u64, [u8; 64])>,
    /// Signature of the next entry, if it has been asked to the user. The announcement starts once
    /// it is provided.
    pending_signature: Option<SignatureId>,
    /// Nodes that have stored the entry during the latest announcement.
    holders: BTreeMap<NodeId, SocketAddr>,
    /// Number of nodes that have been informed and haven't answered yet.
    num_pending: usize,
    /// Time to wait after the next successful announcement.
    delay: Duration,
    /// Time to wait after the next failed announcement.
    retry_delay: Duration,
    /// Time of the next announcement. `None` if one is in progress.
    timer: Option<Duration>,
}

/// See [`Node::downloads`].
struct Download {
    hash: BlobHash,
    /// What the user is interested in. The start is increased whenever data is returned. If the range
    /// is empty, the download is paused.
    window: Range<u64>,
    /// Nodes that claim to provide the blob.
    providers: BTreeMap<NodeId, DownloadProvider>,
    /// Transfers in progress. The keys are the identifiers of the requests of [`Node::requests`].
    transfers: BTreeMap<u64, Transfer>,
    /// `true` if the providers are being looked up.
    looking_up: bool,
    /// Time of the next lookup, if there is none in progress.
    next_lookup: Duration,
    /// Time to wait after the next lookup.
    lookup_delay: Duration,
    timer: Option<Duration>,
}

/// See [`Download::transfers`].
struct Transfer {
    provider: NodeId,
    /// When the transfer has started, or when the download was last resumed after a pause.
    start: Duration,
    /// Number of bytes of the blob received since `start`.
    received: u64,
}

/// See [`Download::providers`].
struct DownloadProvider {
    date_millis: u64,
    /// Addresses that haven't been tried yet, in the order in which they must be.
    addresses: VecDeque<SocketAddr>,
    /// Addresses that have already been in `addresses`.
    known_addresses: Vec<SocketAddr>,
    /// `true` if the address of the provider has been looked up.
    looked_up: bool,
    state: DownloadProviderState,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum DownloadProviderState {
    /// Can be used.
    Ready,
    /// In [`Download::transfers`].
    Transferring,
    /// The address of the provider is being looked up.
    LookingUp,
    /// Doesn't work at the moment.
    Failed,
    /// Has sent invalid data. Must not be used again.
    Banned,
}

impl Node {
    /// Initializes a new node.
    ///
    /// `now` is the current time. See [the crate-level documentation](crate).
    pub fn new(now: Duration, config: Config) -> Self {
        let mut rng = <chacha20::ChaCha20Rng as chacha20::rand_core::SeedableRng>::from_seed(
            config.randomness_seed,
        );
        let mut quic_seed = [0; 32];
        chacha20::rand_core::Rng::fill_bytes(&mut rng, &mut quic_seed);

        let mut protocol = b"redshirt/1/".to_vec();
        protocol.extend_from_slice(
            blake3::Hash::from_bytes(config.network_id)
                .to_hex()
                .as_bytes(),
        );
        let Ok(quic) = p2p_lib_quic::Endpoint::new(p2p_lib_quic::Config {
            public_key: config.public_key,
            randomness_seed: quic_seed,
            protocols: Vec::from([protocol]),
            accept_incoming: true,
            validate_incoming_addresses: true,
            max_idle_timeout: Duration::from_secs(30),
            keep_alive_interval: Some(Duration::from_secs(10)),
            max_incoming_bidirectional_streams: 16,
            max_incoming_unidirectional_streams: 0,
            stream_receive_window: 1024 * 1024,
            connection_receive_window: 2 * 1024 * 1024,
            stream_send_buffer_size: 256 * 1024,
        }) else {
            // There is one protocol of a valid length, and the keep-alive interval isn't zero.
            unreachable!()
        };

        let id = NodeId(config.public_key);
        let mut node = Node {
            id,
            network_id: config.network_id,
            target_outgoing_connections: config.target_outgoing_connections,
            max_incoming_connections: config.max_incoming_connections,
            rng,
            now,
            clock_reference: (now, config.realtime),
            quic,
            next_id: 0,
            timers: BTreeSet::new(),
            events: VecDeque::new(),
            messages_to_sign: VecDeque::new(),
            signatures: BTreeMap::new(),
            connections: BTreeMap::new(),
            links: BTreeMap::new(),
            requests: BTreeMap::new(),
            routing_table: routing_table::RoutingTable::new(&id),
            bootstrap_nodes: config
                .bootstrap_nodes
                .into_iter()
                .filter(|node| node.id != id)
                .map(|node| {
                    (
                        node.id,
                        Candidate {
                            addresses: Vec::from([node.address]),
                            num_tried: 0,
                            failures: 0,
                            retry: now,
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>(),
            candidates: BTreeMap::new(),
            slots_dirty: true,
            slots_timer: None,
            lookups: BTreeMap::new(),
            discovery_timer: None,
            discovery_delay: MIN_RETRY_DELAY,
            discover_self: true,
            provided: BTreeMap::new(),
            provider_store: providers::ProviderStore::new(&id, config.max_provider_records),
            provider_expiration_timer: None,
            downloads: BTreeMap::new(),
        };
        set_timer(
            &mut node.timers,
            &mut node.discovery_timer,
            Timer::Discovery,
            Some(now),
        );
        node
    }

    /// Returns the public key of the local node, which is [`Config::public_key`].
    #[inline]
    pub fn id(&self) -> &NodeId {
        &self.id
    }

    /// Returns the list of established connections.
    pub fn connections_unordered(&self) -> impl Iterator<Item = ConnectionInfo> {
        self.connections
            .values()
            .filter(|connection| connection.established.is_some())
            .map(|connection| ConnectionInfo {
                remote: connection.remote,
                kind: match (connection.outgoing, connection.slot) {
                    (false, _) => ConnectionKind::Incoming,
                    (true, true) => ConnectionKind::Outgoing,
                    (true, false) => ConnectionKind::TemporaryOutgoing,
                },
            })
    }

    /// Returns nodes that the local node has been connected to and that are believed to still be
    /// reachable.
    ///
    /// This list can be saved and passed as [`Config::bootstrap_nodes`] in the future.
    #[inline]
    pub fn known_nodes_unordered(&self) -> impl Iterator<Item = NodeAddress> {
        self.routing_table.iter_unordered()
    }

    /// Starts providing a blob to the other nodes, until [`Node::stop_providing_blob`] is called.
    /// Returns the hash of the blob.
    ///
    /// Has no effect if the blob is already being provided.
    pub fn provide_blob(&mut self, blob: Arc<[u8]>) -> BlobHash {
        let tree = Arc::new(blob_hash::Tree::new(&blob));
        let hash = BlobHash(*tree.hash());
        if !self.provided.contains_key(&hash) {
            let mut provided = Provided {
                blob,
                tree,
                record: None,
                pending_signature: None,
                holders: BTreeMap::new(),
                num_pending: 0,
                delay: MAX_RETRY_DELAY,
                retry_delay: MIN_RETRY_DELAY,
                timer: None,
            };
            set_timer(
                &mut self.timers,
                &mut provided.timer,
                Timer::Announce(hash),
                Some(self.now),
            );
            self.provided.insert(hash, provided);
        }
        hash
    }

    /// Stops providing a blob, including to the nodes that are currently downloading it. Returns
    /// `false` if the blob wasn't being provided.
    pub fn stop_providing_blob(&mut self, hash: &BlobHash) -> bool {
        let Some(mut provided) = self.provided.remove(hash) else {
            return false;
        };
        set_timer(
            &mut self.timers,
            &mut provided.timer,
            Timer::Announce(*hash),
            None,
        );
        self.cancel_lookups(|purpose| purpose == LookupPurpose::Announce(*hash));

        // Also inform the nodes that haven't answered yet, as they might have received the entry.
        let pending = self
            .requests
            .iter()
            .filter(|(_, request)| request.purpose == Purpose::Announce(*hash))
            .map(|(id, request)| (*id, request.node, request.address))
            .collect::<Vec<_>>();
        for (request_id, node, address) in pending {
            self.remove_request(request_id);
            if let Some(address) = address {
                provided.holders.insert(node, address);
            }
        }
        // Nothing has been announced if nothing has been signed.
        if let Some((date_millis, _)) = provided.record {
            for (node, address) in provided.holders {
                self.send_request(
                    node,
                    Some(address),
                    message::Request::RemoveProvider {
                        hash: *hash,
                        date_millis,
                    },
                    Purpose::Nothing,
                );
            }
        }
        true
    }

    /// Starts downloading the blob with the given hash.
    ///
    /// The content of the blob is returned through [`Event::BlobData`]. The download never fails. It
    /// continues until the end of the blob has been returned, or until [`Node::cancel_download`] is
    /// called. If no node provides the blob at the moment, the node regularly tries again.
    ///
    /// `window` is the range of bytes of the blob to download, and can extend beyond the end of the
    /// blob. The download is paused once everything within the window has been returned, until
    /// [`Node::set_download_window`] is called. The node can return slightly more data than what is
    /// in the window. This makes it possible to download blobs that are too large to fit in memory.
    pub fn download_blob(&mut self, hash: BlobHash, window: Range<u64>) -> DownloadId {
        let id = DownloadId(self.next_id);
        self.next_id += 1;
        let mut download = Download {
            hash,
            window,
            providers: BTreeMap::new(),
            transfers: BTreeMap::new(),
            looking_up: false,
            next_lookup: self.now,
            lookup_delay: MIN_RETRY_DELAY,
            timer: None,
        };
        set_timer(
            &mut self.timers,
            &mut download.timer,
            Timer::Download(id),
            Some(self.now),
        );
        self.downloads.insert(id, download);
        id
    }

    /// Changes the range of bytes of the blob to download. See [`Node::download_blob`].
    ///
    /// The data before the start of the window is no longer returned, except for what is already
    /// waiting to be returned by [`Node::poll`]. Moving the start of the window backwards has no
    /// effect.
    ///
    /// Has no effect if the download has finished or has been cancelled.
    pub fn set_download_window(&mut self, id: DownloadId, window: Range<u64>) {
        let Some(download) = self.downloads.get_mut(&id) else {
            return;
        };
        let was_paused = download.window.is_empty();
        download.window = download.window.start.max(window.start)..window.end;
        if was_paused && !download.window.is_empty() {
            // The time spent waiting for the user must not be blamed on the providers.
            for transfer in download.transfers.values_mut() {
                transfer.start = self.now;
                transfer.received = 0;
            }
            set_timer(
                &mut self.timers,
                &mut download.timer,
                Timer::Download(id),
                Some(self.now),
            );
        }
    }

    /// Cancels a download. No [`Event::BlobData`] will be returned anymore for this download.
    ///
    /// # Panic
    ///
    /// Panics if the download has already been cancelled, or if [`Node::poll`] has already
    /// returned the end of the blob.
    pub fn cancel_download(&mut self, id: DownloadId) {
        let in_progress = self.remove_download(id);
        let num_events = self.events.len();
        self.events
            .retain(|Event::BlobData { id: event_id, .. }| *event_id != id);
        assert!(
            in_progress || self.events.len() != num_events,
            "the download has already finished or been cancelled"
        );
    }

    /// Must be called when a node might be reachable at the given address, for example because it has
    /// been found on the local network.
    ///
    /// The node is treated like the ones that the other nodes of the network know, except that this
    /// address is the first one to be tried, and without waiting even if connecting to the node has
    /// failed recently. If this is the local node, nothing happens.
    pub fn node_discovered(&mut self, now: Duration, node: NodeAddress) {
        self.now = self.now.max(now);
        self.add_candidate(node.id, node.address);
        if let Some(candidate) = self.candidates.get_mut(&node.id)
            && let Some(index) = candidate
                .addresses
                .iter()
                .position(|address| *address == node.address)
        {
            candidate.addresses.swap(0, index);
            candidate.num_tried = 0;
            candidate.retry = candidate.retry.min(self.now);
            self.slots_dirty = true;
        }
    }

    /// Processes a UDP datagram that has been received.
    ///
    /// `remote_address` is the source address of the datagram. `ecn` is the explicit congestion
    /// notification marking of the IP packet that contained the datagram, or `None` if it isn't
    /// marked or if this information isn't available.
    pub fn inject_datagram(
        &mut self,
        now: Duration,
        remote_address: SocketAddr,
        ecn: Option<EcnCodepoint>,
        payload: &[u8],
    ) {
        self.now = self.now.max(now);
        self.quic
            .inject_datagram(self.now, remote_address, ecn, payload);
    }

    /// Must be called after [`Node::poll`] has returned an [`Output::Sign`]. `signature` is the Ed25519
    /// signature, as defined in RFC 8032, of the message.
    ///
    /// If the signature is invalid, the other nodes refuse the connection or the information that
    /// it is for.
    ///
    /// # Panic
    ///
    /// Panics if no signature with this identifier is needed, or if it has already been provided.
    pub fn inject_signature(&mut self, now: Duration, id: SignatureId, signature: &[u8; 64]) {
        self.now = self.now.max(now);
        match self.signatures.remove(&id) {
            None => panic!("the signature isn't needed or has already been provided"),
            Some(SignaturePurpose::Handshake(connection)) => {
                self.quic.inject_signature(self.now, connection, signature);
            }
            Some(SignaturePurpose::ProviderRecord { hash, date_millis }) => {
                // The user might have stopped providing the blob, and might even have started
                // providing it again.
                if let Some(provided) = self.provided.get_mut(&hash)
                    && provided.pending_signature == Some(id)
                {
                    provided.pending_signature = None;
                    provided.record = Some((date_millis, *signature));
                    self.start_lookup(
                        *blake3::hash(&hash.0).as_bytes(),
                        LookupPurpose::Announce(hash),
                    );
                }
            }
        }
    }

    /// Returns what the user must do next. See [the crate-level documentation](crate).
    pub fn poll(&mut self, now: Duration) -> Output {
        self.now = self.now.max(now);

        loop {
            while let Some(event) = self.quic.next_event() {
                self.on_quic_event(event);
            }
            while let Some((_, timer)) = self
                .timers
                .first()
                .copied()
                .filter(|(time, _)| *time <= self.now)
            {
                self.timers.pop_first();
                match timer {
                    Timer::Connection(id) => {
                        let Some(connection) = self.connections.get_mut(&id) else {
                            unreachable!()
                        };
                        connection.timer = None;
                        if connection.established.is_none() {
                            if let Some(p2p_lib_quic::ConnectionMut::Handshaking(handshaking)) =
                                self.quic.connection_mut(id)
                            {
                                handshaking.close();
                                self.remove_connection(id, false, true);
                            }
                            // Otherwise, an event has been generated and is going to be processed.
                            continue;
                        }
                        if connection.slot {
                            continue;
                        }
                        let expiration =
                            if connection.requests.is_empty() && connection.incoming.is_empty() {
                                connection.last_used.saturating_add(PATIENCE)
                            } else {
                                self.now.saturating_add(PATIENCE)
                            };
                        if expiration <= self.now {
                            self.close_connection(id, 0);
                        } else {
                            set_timer(
                                &mut self.timers,
                                &mut connection.timer,
                                timer,
                                Some(expiration),
                            );
                        }
                    }

                    Timer::Request(id) => {
                        let Some(request) = self.requests.get_mut(&id) else {
                            unreachable!()
                        };
                        request.timer = None;
                        let is_paused = request.stream.is_some()
                            && matches!(
                                request.purpose,
                                Purpose::Transfer(download_id) if self
                                    .downloads
                                    .get(&download_id)
                                    .is_some_and(|download| download.window.is_empty())
                            );
                        self.finish_request(
                            id,
                            if is_paused {
                                RequestOutcome::Paused
                            } else {
                                RequestOutcome::Failure
                            },
                        );
                    }

                    Timer::Slots => {
                        self.slots_timer = None;
                        self.slots_dirty = true;
                    }

                    Timer::Discovery => {
                        self.discovery_timer = None;
                        let mut target = *blake3::hash(&self.id.0).as_bytes();
                        if !self.discover_self {
                            chacha20::rand_core::Rng::fill_bytes(&mut self.rng, &mut target);
                        }
                        self.discover_self = !self.discover_self;
                        self.start_lookup(target, LookupPurpose::Discovery);
                    }

                    Timer::Announce(hash) => {
                        // Generate a new entry. The announcement continues once it is signed.
                        let date_millis = self.now_millis();
                        let signature_id = SignatureId(self.next_id);
                        self.next_id += 1;
                        let Some(provided) = self.provided.get_mut(&hash) else {
                            unreachable!()
                        };
                        provided.timer = None;
                        provided.pending_signature = Some(signature_id);
                        self.signatures.insert(
                            signature_id,
                            SignaturePurpose::ProviderRecord { hash, date_millis },
                        );
                        self.messages_to_sign.push_back((
                            signature_id,
                            message::provider_signature_payload(
                                &self.network_id,
                                &hash,
                                date_millis,
                            ),
                        ));
                    }

                    Timer::ProviderExpiration => {
                        self.provider_expiration_timer = None;
                        self.provider_store.remove_expired(self.now_millis());
                        self.update_provider_expiration_timer();
                    }

                    Timer::Download(id) => {
                        let Some(download) = self.downloads.get_mut(&id) else {
                            unreachable!()
                        };
                        download.timer = None;
                        // If the download was paused, data might be waiting to be read.
                        let transfers = download.transfers.keys().copied().collect::<Vec<_>>();
                        for request_id in transfers {
                            self.read_response(request_id);
                        }
                        self.advance_download(id);
                    }
                }
            }
            if self.slots_dirty {
                // Open as many outgoing connections as necessary and possible.
                self.slots_dirty = false;
                set_timer(&mut self.timers, &mut self.slots_timer, Timer::Slots, None);

                let mut num_missing = self.target_outgoing_connections.saturating_sub(
                    self.connections
                        .values()
                        .filter(|connection| connection.slot)
                        .count(),
                );

                // The bootstrap nodes are used only as a last resort.
                for use_bootstrap_nodes in [false, true] {
                    let candidates = if use_bootstrap_nodes {
                        &self.bootstrap_nodes
                    } else {
                        &self.candidates
                    };
                    let mut available = candidates
                        .iter()
                        .filter(|(id, _)| {
                            // Nodes with a temporary connection can be used, and nodes with any other
                            // connection can't.
                            self.links.get(*id).is_none_or(|links| {
                                [links.established, links.dialing]
                                    .into_iter()
                                    .flatten()
                                    .all(|connection| {
                                        self.connections.get(&connection).is_some_and(
                                            |connection| connection.outgoing && !connection.slot,
                                        )
                                    })
                            })
                        })
                        .map(|(id, candidate)| {
                            (
                                NodeAddress {
                                    id: *id,
                                    address: candidate.addresses[0],
                                },
                                candidate.retry,
                            )
                        })
                        .collect::<Vec<_>>();

                    if num_missing != 0
                        && let Some(retry) = available
                            .iter()
                            .map(|(_, retry)| *retry)
                            .filter(|retry| *retry > self.now)
                            .min()
                        && self.slots_timer.is_none_or(|timer| timer > retry)
                    {
                        set_timer(
                            &mut self.timers,
                            &mut self.slots_timer,
                            Timer::Slots,
                            Some(retry),
                        );
                    }

                    available.retain(|(_, retry)| *retry <= self.now);
                    while num_missing != 0 && !available.is_empty() {
                        let index = random_index(&mut self.rng, available.len());
                        let (node, _) = available.swap_remove(index);
                        num_missing -= 1;
                        let existing = self
                            .links
                            .get(&node.id)
                            .and_then(|links| links.established.or(links.dialing));
                        if let Some(connection) = existing {
                            let Some(connection) = self.connections.get_mut(&connection) else {
                                unreachable!()
                            };
                            connection.slot = true;
                        } else {
                            self.dial(node, true);
                        }
                    }
                }
            }

            if let Some((id, message)) = self.messages_to_sign.pop_front() {
                return Output::Sign { id, message };
            }
            if let Some(event) = self.events.pop_front() {
                return Output::Event(event);
            }
            match self.quic.next_datagram(self.now) {
                p2p_lib_quic::NextDatagram::Send(datagram) => {
                    return Output::SendDatagram(datagram);
                }
                p2p_lib_quic::NextDatagram::Idle { wake_up } => {
                    // The passage of time can generate events.
                    if let Some(event) = self.quic.next_event() {
                        self.on_quic_event(event);
                        continue;
                    }
                    let timer = self.timers.first().map(|(time, _)| *time);
                    return Output::Idle {
                        wake_up: wake_up.into_iter().chain(timer).min(),
                    };
                }
            }
        }
    }

    /// Processes an event of [`Node::quic`].
    fn on_quic_event(&mut self, event: p2p_lib_quic::Event) {
        match event {
            p2p_lib_quic::Event::SignatureNeeded {
                connection,
                message,
            } => {
                let id = SignatureId(self.next_id);
                self.next_id += 1;
                self.signatures
                    .insert(id, SignaturePurpose::Handshake(connection));
                self.messages_to_sign.push_back((id, message));
            }

            p2p_lib_quic::Event::Connected {
                connection: connection_id,
                incoming,
                remote_public_key,
            } => {
                let remote = NodeId(remote_public_key);
                let Some(p2p_lib_quic::ConnectionMut::Established(established)) =
                    self.quic.connection_mut(connection_id)
                else {
                    // Closed in the meantime.
                    return;
                };
                let address = established.remote_address();
                let links = self.links.entry(remote).or_default();

                if incoming {
                    // A connection that replaces an existing one is always accepted.
                    if remote == self.id
                        || (links.established.is_none()
                            && self
                                .connections
                                .values()
                                .filter(|connection| !connection.outgoing)
                                .count()
                                >= self.max_incoming_connections)
                    {
                        established.close(CLOSE_TOO_MANY_CONNECTIONS, b"");
                        if links.dialing.is_none() && links.established.is_none() {
                            self.links.remove(&remote);
                        }
                        return;
                    }
                    self.connections.insert(
                        connection_id,
                        Connection {
                            remote: NodeAddress {
                                id: remote,
                                address,
                            },
                            outgoing: false,
                            slot: false,
                            established: Some(self.now),
                            last_used: self.now,
                            timer: None,
                            requests: BTreeMap::new(),
                            incoming: BTreeMap::new(),
                        },
                    );
                } else {
                    let Some(connection) = self.connections.get_mut(&connection_id) else {
                        unreachable!()
                    };
                    connection.established = Some(self.now);
                    connection.last_used = self.now;
                    links.dialing = None;
                    set_timer(
                        &mut self.timers,
                        &mut connection.timer,
                        Timer::Connection(connection_id),
                        (!connection.slot).then(|| self.now.saturating_add(PATIENCE)),
                    );
                }

                // If the two nodes have connected to each other at the same time, they must agree
                // on which connection to keep.
                let outgoing_wins = self.id < remote;
                let mut duplicate = None;
                if let Some(existing_id) = links.established {
                    let Some(existing) = self.connections.get(&existing_id) else {
                        unreachable!()
                    };
                    // If the existing connection isn't recent, the remote no longer knows about
                    // it, as it wouldn't have opened a new one otherwise.
                    if existing.outgoing != incoming
                        || existing
                            .established
                            .is_some_and(|time| time.saturating_add(PATIENCE) <= self.now)
                        || outgoing_wins != incoming
                    {
                        links.established = Some(connection_id);
                        duplicate = Some(existing_id);
                    } else {
                        duplicate = Some(connection_id);
                    }
                } else {
                    links.established = Some(connection_id);
                }
                if let Some(dialing) = links.dialing
                    && !outgoing_wins
                    && duplicate.is_none()
                {
                    duplicate = Some(dialing);
                }
                if let Some(duplicate) = duplicate {
                    self.close_connection(duplicate, CLOSE_DUPLICATE);
                }

                let probe = self.routing_table.insert(self.now, remote, address);
                self.add_candidate(remote, address);
                if let Some(candidate) = self.candidates.get_mut(&remote) {
                    // This address is known to be the right one.
                    candidate.addresses = Vec::from([address]);
                    candidate.num_tried = 0;
                }
                self.advance_requests(&remote);

                // Check whether a node of the routing table can be replaced with the new one the
                // next time that it is encountered.
                if let Some(probe) = probe {
                    if self
                        .links
                        .get(&probe.id)
                        .is_some_and(|links| links.established.is_some())
                    {
                        self.routing_table.insert(self.now, probe.id, probe.address);
                    } else if !self.links.contains_key(&probe.id) {
                        self.dial(probe, false);
                    }
                }
            }

            p2p_lib_quic::Event::ConnectionClosed { connection, reason } => {
                let duplicate = matches!(
                    reason,
                    p2p_lib_quic::CloseReason::ClosedByRemote {
                        error_code: CLOSE_DUPLICATE,
                        ..
                    }
                );
                let unreachable = matches!(
                    reason,
                    p2p_lib_quic::CloseReason::IdleTimeout
                        | p2p_lib_quic::CloseReason::StatelessReset
                );
                self.remove_connection(connection, duplicate, unreachable);
            }

            p2p_lib_quic::Event::StreamOpened { connection, stream } => {
                if let Some(connection) = self.connections.get_mut(&connection) {
                    connection
                        .incoming
                        .insert(stream, IncomingRequest::Receiving(Vec::new()));
                }
                // `StreamReadable` is generated separately.
            }

            p2p_lib_quic::Event::StreamReadable {
                connection: connection_id,
                stream,
            } => {
                let Some(connection) = self.connections.get_mut(&connection_id) else {
                    return;
                };
                connection.last_used = self.now;
                if let Some(request_id) = connection.requests.get(&stream).copied() {
                    self.read_response(request_id);
                } else if connection.incoming.contains_key(&stream) {
                    self.read_incoming_request(connection_id, stream);
                }
            }

            p2p_lib_quic::Event::StreamWritable { connection, stream } => {
                self.write_response(connection, stream);
            }

            p2p_lib_quic::Event::StreamStopped {
                connection, stream, ..
            } => {
                if let Some(connection) = self.connections.get_mut(&connection) {
                    connection.incoming.remove(&stream);
                }
            }

            p2p_lib_quic::Event::StreamsAvailable { connection, .. } => {
                if let Some(connection) = self.connections.get(&connection) {
                    let remote = connection.remote.id;
                    self.advance_requests(&remote);
                }
            }

            p2p_lib_quic::Event::AddressValidationToken { .. } => {}
        }
    }

    /// Reads as much as possible of the response to a request, and finishes the request if the
    /// response is complete. Has no effect if the request doesn't exist or hasn't been sent.
    fn read_response(&mut self, request_id: u64) {
        let Some(request) = self.requests.get_mut(&request_id) else {
            return;
        };
        let Some((connection_id, stream)) = request.stream else {
            return;
        };
        let Some(p2p_lib_quic::ConnectionMut::Established(mut connection)) =
            self.quic.connection_mut(connection_id)
        else {
            return;
        };
        let Some(mut stream) = connection.receive_stream(stream) else {
            return;
        };

        let mut buffer = [0; 4096];
        let outcome = loop {
            // While a download is paused, nothing is read, which eventually prevents the remote from
            // sending more. The request ends with `RequestOutcome::Paused` if this lasts.
            let is_paused = matches!(
                request.purpose,
                Purpose::Transfer(id)
                    if self.downloads.get(&id).is_some_and(|download| download.window.is_empty())
            );
            let read_outcome = if is_paused {
                p2p_lib_quic::ReadOutcome::Blocked
            } else {
                stream.read(&mut buffer)
            };
            let mut data = match read_outcome {
                p2p_lib_quic::ReadOutcome::Data(len) => &buffer[..len],
                p2p_lib_quic::ReadOutcome::Blocked => {
                    set_timer(
                        &mut self.timers,
                        &mut request.timer,
                        Timer::Request(request_id),
                        Some(self.now.saturating_add(REQUEST_TIMEOUT)),
                    );
                    return;
                }
                p2p_lib_quic::ReadOutcome::Reset { .. } => break RequestOutcome::Failure,
                // Transfers end as soon as the end of the blob is received.
                p2p_lib_quic::ReadOutcome::Finished
                    if matches!(request.purpose, Purpose::Transfer(_)) =>
                {
                    break RequestOutcome::Misbehavior;
                }
                p2p_lib_quic::ReadOutcome::Finished => {
                    break RequestOutcome::Response(core::mem::take(&mut request.received));
                }
            };

            let message::Request::GetBlob { hash, start } = request.message else {
                request.received.extend_from_slice(data);
                if request.received.len() > message::MAX_RESPONSE_LEN {
                    break RequestOutcome::Misbehavior;
                }
                continue;
            };
            let Purpose::Transfer(download_id) = request.purpose else {
                unreachable!()
            };
            if request.decoder.is_none() {
                match data.split_off_first() {
                    // The remote doesn't have the blob.
                    Some(0) => break RequestOutcome::Failure,
                    Some(1) => {}
                    _ => break RequestOutcome::Misbehavior,
                }
            }
            let decoder = request
                .decoder
                .get_or_insert_with(|| blob_hash::Decoder::new(hash.0, start));

            let mut finished = false;
            let result = loop {
                let mut piece = match decoder.decode(&mut data) {
                    Ok(Some(piece)) => piece,
                    Ok(None) => break Ok(()),
                    Err(err) => break Err(err),
                };
                let Some(download) = self.downloads.get_mut(&download_id) else {
                    unreachable!()
                };
                let Some(transfer) = download.transfers.get_mut(&request_id) else {
                    unreachable!()
                };
                let piece_len = u64::try_from(piece.data.len()).unwrap_or_else(|_| unreachable!());
                transfer.received += piece_len;
                let piece_end = piece.offset + piece_len;
                finished = piece_end == piece.blob_len;
                // Another transfer might already have received this piece, and the user might not be
                // interested in it. The end of the blob is always returned, as it indicates that the
                // download has succeeded.
                if piece_end > download.window.start || finished {
                    let offset = download.window.start.clamp(piece.offset, piece_end);
                    piece.data.drain(
                        ..usize::try_from(offset - piece.offset).unwrap_or_else(|_| unreachable!()),
                    );
                    download.window.start = download.window.start.max(piece_end);
                    self.events.push_back(Event::BlobData {
                        id: download_id,
                        blob_len: piece.blob_len,
                        offset,
                        data: piece.data,
                    });
                }
                if finished {
                    break Ok(());
                }
            };
            if finished {
                self.remove_download(download_id);
                return;
            }
            if result.is_err() {
                break RequestOutcome::Misbehavior;
            }
        };
        self.finish_request(request_id, outcome);
    }

    /// Returns the current TAI time, in milliseconds.
    fn now_millis(&self) -> u64 {
        let (reference, realtime) = self.clock_reference;
        u64::try_from(
            realtime
                .saturating_add(self.now.saturating_sub(reference))
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    }

    /// Makes sure that the entries of [`Node::provider_store`] are eventually removed.
    fn update_provider_expiration_timer(&mut self) {
        if self.provider_expiration_timer.is_none() && !self.provider_store.is_empty() {
            set_timer(
                &mut self.timers,
                &mut self.provider_expiration_timer,
                Timer::ProviderExpiration,
                Some(self.now.saturating_add(Duration::from_secs(600))),
            );
        }
    }

    /// Adds a node to the list of nodes that outgoing connections can be opened to.
    fn add_candidate(&mut self, id: NodeId, address: SocketAddr) {
        if id == self.id || self.bootstrap_nodes.contains_key(&id) {
            return;
        }
        if let Some(candidate) = self.candidates.get_mut(&id) {
            if candidate.addresses.contains(&address) {
                return;
            }
            if candidate.addresses.len() < 4 {
                if candidate.failures == 0 {
                    candidate.addresses.push(address);
                } else {
                    candidate.addresses.insert(0, address);
                    candidate.retry = self.now;
                    self.slots_dirty = true;
                }
            } else {
                // Limiting the number of addresses, and not trying the new one earlier, prevents
                // malicious nodes from making the local node connect to many addresses.
                let index = random_index(&mut self.rng, candidate.addresses.len());
                candidate.addresses[index] = address;
            }
            return;
        }
        if self.candidates.len() >= 1000 {
            let index = random_index(&mut self.rng, self.candidates.len());
            let Some(evicted) = self.candidates.keys().nth(index).copied() else {
                unreachable!()
            };
            self.candidates.remove(&evicted);
        }
        self.candidates.insert(
            id,
            Candidate {
                addresses: Vec::from([address]),
                num_tried: 0,
                failures: 0,
                retry: self.now,
            },
        );
        self.slots_dirty = true;
        self.discovery_delay = MIN_RETRY_DELAY;
    }

    /// Starts connecting to a node. There must not be any connection with this node.
    fn dial(&mut self, node: NodeAddress, slot: bool) {
        let id = self
            .quic
            .connect(self.now, node.address, Some(node.id.0), &[]);
        let mut connection = Connection {
            remote: node,
            outgoing: true,
            slot,
            established: None,
            last_used: self.now,
            timer: None,
            requests: BTreeMap::new(),
            incoming: BTreeMap::new(),
        };
        set_timer(
            &mut self.timers,
            &mut connection.timer,
            Timer::Connection(id),
            Some(self.now.saturating_add(PATIENCE)),
        );
        self.connections.insert(id, connection);
        self.links.entry(node.id).or_default().dialing = Some(id);
    }

    /// Closes a connection of [`Node::connections`].
    fn close_connection(&mut self, id: p2p_lib_quic::ConnectionId, error_code: u64) {
        match self.quic.connection_mut(id) {
            Some(p2p_lib_quic::ConnectionMut::Established(connection)) => {
                connection.close(error_code, b"");
            }
            Some(p2p_lib_quic::ConnectionMut::Handshaking(connection)) => connection.close(),
            None => {}
        }
        self.remove_connection(id, error_code == CLOSE_DUPLICATE, false);
    }

    /// Updates the state of the node after a connection has been closed.
    ///
    /// `duplicate` indicates that there is or is about to be another connection with the same
    /// node. `unreachable` indicates that the remote no longer answers.
    fn remove_connection(
        &mut self,
        id: p2p_lib_quic::ConnectionId,
        duplicate: bool,
        unreachable: bool,
    ) {
        let Some(mut connection) = self.connections.remove(&id) else {
            return;
        };
        set_timer(
            &mut self.timers,
            &mut connection.timer,
            Timer::Connection(id),
            None,
        );
        let node = connection.remote;
        let Some(links) = self.links.get_mut(&node.id) else {
            unreachable!()
        };
        if links.established == Some(id) {
            links.established = None;
        }
        if links.dialing == Some(id) {
            links.dialing = None;
        }
        let has_other = links.established.is_some() || links.dialing.is_some();
        if !has_other {
            self.links.remove(&node.id);
        }

        if !duplicate {
            if unreachable || connection.established.is_none() {
                self.routing_table.on_unreachable(&node.id, node.address);
            }
            if connection.outgoing
                && let Some(candidate) = self
                    .candidates
                    .get_mut(&node.id)
                    .or_else(|| self.bootstrap_nodes.get_mut(&node.id))
                && (connection.slot || connection.established.is_none())
                && candidate.addresses[0] == node.address
            {
                if connection
                    .established
                    .is_some_and(|time| time.saturating_add(MAX_RETRY_DELAY) <= self.now)
                {
                    candidate.failures = 0;
                }
                if connection.established.is_none() {
                    candidate.addresses.rotate_left(1);
                    candidate.num_tried += 1;
                }
                if connection.established.is_some()
                    || candidate.num_tried >= candidate.addresses.len()
                {
                    candidate.num_tried = 0;
                    candidate.retry = self
                        .now
                        .saturating_add(MIN_RETRY_DELAY * (1 << candidate.failures.min(9)));
                    candidate.failures += 1;
                }
            }
        }
        self.slots_dirty = true;
        if connection.slot
            && let Some(timer) = self.discovery_timer
        {
            // Quickly look for a replacement.
            let time = timer.min(self.now.saturating_add(self.discovery_delay));
            set_timer(
                &mut self.timers,
                &mut self.discovery_timer,
                Timer::Discovery,
                Some(time),
            );
        }

        // Requests that were in progress on the connection. All of them must be updated before any
        // of them is finished, as finishing a request can cancel other ones.
        for request_id in connection.requests.values() {
            let Some(request) = self.requests.get_mut(request_id) else {
                unreachable!()
            };
            request.stream = None;
            request.received.clear();
            request.decoder = None;
        }
        for request_id in connection.requests.into_values() {
            if has_other {
                self.advance_request(request_id);
            } else if !duplicate {
                self.finish_request(request_id, RequestOutcome::Failure);
            }
            // Otherwise, the request is sent again once the other connection is established.
        }

        // Requests that were waiting for the connection to be established.
        if connection.established.is_none() && !has_other {
            let waiting = self
                .requests
                .iter()
                .filter(|(_, request)| request.node == node.id && request.stream.is_none())
                .map(|(request_id, request)| (*request_id, request.address))
                .collect::<Vec<_>>();
            for (request_id, address) in waiting {
                if address.is_none_or(|address| address == node.address) {
                    self.finish_request(request_id, RequestOutcome::Failure);
                } else {
                    self.advance_request(request_id);
                }
            }
        }
    }

    /// Sends a request to a node, connecting to it if necessary. Returns the identifier of the
    /// request.
    ///
    /// The request later ends with [`Node::finish_request`], but never within this function.
    fn send_request(
        &mut self,
        node: NodeId,
        address: Option<SocketAddr>,
        message: message::Request,
        purpose: Purpose,
    ) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let mut request = Request {
            node,
            address,
            message,
            purpose,
            stream: None,
            received: Vec::new(),
            decoder: None,
            timer: None,
        };
        set_timer(
            &mut self.timers,
            &mut request.timer,
            Timer::Request(id),
            Some(self.now.saturating_add(REQUEST_TIMEOUT)),
        );
        self.requests.insert(id, request);
        self.advance_request(id);
        id
    }

    /// Sends the requests to the given node that haven't been sent yet.
    fn advance_requests(&mut self, node: &NodeId) {
        let waiting = self
            .requests
            .iter()
            .filter(|(_, request)| request.node == *node && request.stream.is_none())
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in waiting {
            self.advance_request(id);
        }
    }

    /// Sends a request if there is a connection with its destination, or starts connecting
    /// otherwise. Has no effect if the request no longer exists or has already been sent.
    fn advance_request(&mut self, id: u64) {
        let Some(request) = self.requests.get_mut(&id) else {
            return;
        };
        if request.stream.is_some() {
            return;
        }
        let Some(links) = self.links.get(&request.node) else {
            // If there is no address, the request times out.
            if let Some(address) = request.address {
                let node = NodeAddress {
                    id: request.node,
                    address,
                };
                self.dial(node, false);
            }
            return;
        };
        let Some(connection_id) = links.established else {
            return;
        };
        let Some(p2p_lib_quic::ConnectionMut::Established(mut quic_connection)) =
            self.quic.connection_mut(connection_id)
        else {
            // The connection has just been closed, and an event is going to be processed.
            return;
        };
        let Some(stream) = quic_connection.open_bidirectional_stream() else {
            // Tried again when streams are available.
            return;
        };
        let Some(mut send_stream) = quic_connection.send_stream(stream) else {
            unreachable!()
        };
        // Requests are always much smaller than the buffer of a stream.
        send_stream.write(&message::encode_request(&request.message));
        send_stream.finish();
        request.stream = Some((connection_id, stream));
        let Some(connection) = self.connections.get_mut(&connection_id) else {
            unreachable!()
        };
        connection.requests.insert(stream, id);
        connection.last_used = self.now;
    }

    /// Removes a request, and tells the remote that its response is no longer of interest.
    /// Returns `None` if the request doesn't exist.
    fn remove_request(&mut self, id: u64) -> Option<Request> {
        let mut request = self.requests.remove(&id)?;
        set_timer(
            &mut self.timers,
            &mut request.timer,
            Timer::Request(id),
            None,
        );
        if let Some((connection_id, stream)) = request.stream {
            let Some(connection) = self.connections.get_mut(&connection_id) else {
                unreachable!()
            };
            connection.requests.remove(&stream);
            connection.last_used = self.now;
            if let Some(p2p_lib_quic::ConnectionMut::Established(mut connection)) =
                self.quic.connection_mut(connection_id)
                && let Some(stream) = connection.receive_stream(stream)
            {
                stream.stop(0);
            }
        }
        Some(request)
    }

    /// Removes a request and processes its outcome. Has no effect if the request no longer
    /// exists.
    fn finish_request(&mut self, id: u64, outcome: RequestOutcome) {
        // Address of the node that has answered.
        let source = self
            .requests
            .get(&id)
            .and_then(|request| request.stream)
            .and_then(|(connection, _)| self.connections.get(&connection))
            .map(|connection| connection.remote.address);
        let Some(request) = self.remove_request(id) else {
            return;
        };

        match request.purpose {
            Purpose::Nothing => {}

            Purpose::Lookup(lookup_id) => {
                let nodes = if let RequestOutcome::Response(response) = &outcome {
                    message::decode_nodes(response)
                } else {
                    None
                };
                let Some(lookup) = self.lookups.get_mut(&lookup_id) else {
                    unreachable!()
                };
                let purpose = lookup.purpose;
                let (Some(nodes), Some(source)) = (nodes, source) else {
                    lookup.state.on_failure(&request.node);
                    self.advance_lookup(lookup_id);
                    return;
                };
                lookup.state.on_answer(&request.node);
                let mut discovered = Vec::with_capacity(nodes.nodes.len());
                for node in nodes.nodes {
                    if node.id != self.id && is_address_shareable(node.address, source) {
                        lookup.state.insert(node.id, node.address);
                        discovered.push(node);
                    }
                }
                for node in discovered {
                    self.add_candidate(node.id, node.address);
                }
                if let LookupPurpose::FindProviders(download_id) = purpose {
                    for mut provider in nodes.providers {
                        provider.address = provider
                            .address
                            .filter(|address| is_address_shareable(*address, source));
                        self.add_download_provider(download_id, provider);
                    }
                    self.advance_download(download_id);
                }
                self.advance_lookup(lookup_id);
            }

            Purpose::Announce(hash) => {
                let Some(provided) = self.provided.get_mut(&hash) else {
                    unreachable!()
                };
                provided.num_pending -= 1;
                if let RequestOutcome::Response(response) = &outcome
                    && *response == [1]
                    && let Some(address) = source
                {
                    provided.holders.insert(request.node, address);
                }
                if provided.num_pending == 0 {
                    self.finish_announcement(hash);
                }
            }

            Purpose::Transfer(download_id) => {
                let Some(download) = self.downloads.get_mut(&download_id) else {
                    unreachable!()
                };
                download.transfers.remove(&id);
                let Some(provider) = download.providers.get_mut(&request.node) else {
                    unreachable!()
                };
                match outcome {
                    // Successful transfers don't go through this function.
                    RequestOutcome::Response(_) => unreachable!(),
                    RequestOutcome::Misbehavior => {
                        provider.state = DownloadProviderState::Banned;
                    }
                    RequestOutcome::Paused => {
                        provider.state = DownloadProviderState::Ready;
                        // This address is known to work.
                        if let Some(source) = source {
                            provider.addresses.push_front(source);
                        }
                    }
                    RequestOutcome::Failure if request.stream.is_some() => {
                        provider.state = DownloadProviderState::Failed;
                    }
                    RequestOutcome::Failure => {
                        // Couldn't connect to the provider. Try its other addresses.
                        provider.state = DownloadProviderState::Ready;
                    }
                }
                self.advance_download(download_id);
            }
        }
    }

    /// Reads as much as possible of a request sent by another node, and answers it if it is
    /// complete.
    fn read_incoming_request(
        &mut self,
        connection_id: p2p_lib_quic::ConnectionId,
        stream_id: p2p_lib_quic::StreamId,
    ) {
        let Some(connection) = self.connections.get_mut(&connection_id) else {
            return;
        };
        let Some(IncomingRequest::Receiving(received)) = connection.incoming.get_mut(&stream_id)
        else {
            return;
        };
        let Some(p2p_lib_quic::ConnectionMut::Established(mut quic_connection)) =
            self.quic.connection_mut(connection_id)
        else {
            return;
        };

        // The address of the remote might have changed since the beginning of the connection.
        let address = quic_connection.remote_address();
        if connection.remote.address != address {
            connection.remote.address = address;
            self.routing_table
                .insert(self.now, connection.remote.id, address);
        }

        let Some(mut stream) = quic_connection.receive_stream(stream_id) else {
            return;
        };
        let mut buffer = [0; message::MAX_REQUEST_LEN + 1];
        let request = loop {
            match stream.read(&mut buffer) {
                p2p_lib_quic::ReadOutcome::Data(len) => {
                    received.extend_from_slice(&buffer[..len]);
                    if received.len() > message::MAX_REQUEST_LEN {
                        break None;
                    }
                }
                p2p_lib_quic::ReadOutcome::Blocked => return,
                p2p_lib_quic::ReadOutcome::Reset { .. } => break None,
                p2p_lib_quic::ReadOutcome::Finished => break message::decode_request(received),
            }
        };
        let Some(request) = request else {
            if let Some(stream) = quic_connection.receive_stream(stream_id) {
                stream.stop(0);
            }
            if let Some(stream) = quic_connection.send_stream(stream_id) {
                stream.reset(0);
            }
            connection.incoming.remove(&stream_id);
            return;
        };

        let remote = connection.remote;
        let mut blob = None;
        let head = match request {
            message::Request::FindNode { .. } | message::Request::FindProviders { .. } => {
                let mut providers = Vec::new();
                let position = match request {
                    message::Request::FindProviders { hash } => {
                        if let Some((date_millis, signature)) = self
                            .provided
                            .get(&hash)
                            .and_then(|provided| provided.record)
                        {
                            // The remote is connected to the local node, and thus already knows
                            // its address.
                            providers.push(message::Provider {
                                id: self.id,
                                date_millis,
                                signature,
                                address: None,
                            });
                        }
                        providers.extend(
                            self.provider_store
                                .providers_unordered(self.now_millis(), &hash)
                                .filter(|provider| provider.id != remote.id)
                                .take(message::MAX_PROVIDERS - providers.len())
                                .map(|provider| message::Provider {
                                    address: provider.address.filter(|address| {
                                        is_address_shareable(*address, remote.address)
                                    }),
                                    ..provider.clone()
                                }),
                        );
                        *blake3::hash(&hash.0).as_bytes()
                    }
                    message::Request::FindNode { position } => position,
                    _ => unreachable!(),
                };
                message::encode_nodes(&message::Nodes {
                    providers,
                    nodes: self
                        .routing_table
                        .closest_by_distance(&position)
                        .filter(|node| {
                            node.id != remote.id
                                && is_address_shareable(node.address, remote.address)
                        })
                        .take(routing_table::CLOSEST)
                        .collect::<Vec<_>>(),
                })
            }

            message::Request::AddProvider {
                hash,
                date_millis,
                signature,
            } => {
                let provider = message::Provider {
                    id: remote.id,
                    date_millis,
                    signature,
                    address: Some(remote.address),
                };
                let accepted = is_provider_signature_valid(&self.network_id, &hash, &provider)
                    && self
                        .provider_store
                        .insert(self.now_millis(), &hash, provider);
                self.update_provider_expiration_timer();
                Vec::from([u8::from(accepted)])
            }

            message::Request::RemoveProvider { hash, date_millis } => {
                self.provider_store.remove(&hash, &remote.id, date_millis);
                Vec::from([1])
            }

            message::Request::GetBlob { hash, start } => {
                if let Some(provided) = self.provided.get(&hash) {
                    blob = Some(OutgoingBlob {
                        hash,
                        piece: 0..0,
                        encoder: blob_hash::Encoder::new(provided.tree.clone(), start),
                    });
                    Vec::from([1])
                } else {
                    Vec::from([0])
                }
            }
        };

        let Some(connection) = self.connections.get_mut(&connection_id) else {
            unreachable!()
        };
        connection
            .incoming
            .insert(stream_id, IncomingRequest::Responding { head, blob });
        self.write_response(connection_id, stream_id);
    }

    /// Sends as much as possible of the response to a request sent by another node. Has no effect
    /// if there is no response to send.
    fn write_response(
        &mut self,
        connection_id: p2p_lib_quic::ConnectionId,
        stream_id: p2p_lib_quic::StreamId,
    ) {
        let Some(connection) = self.connections.get_mut(&connection_id) else {
            return;
        };
        let Some(IncomingRequest::Responding { head, blob }) =
            connection.incoming.get_mut(&stream_id)
        else {
            return;
        };
        let Some(p2p_lib_quic::ConnectionMut::Established(mut quic_connection)) =
            self.quic.connection_mut(connection_id)
        else {
            return;
        };
        connection.last_used = self.now;

        if let Some(mut stream) = quic_connection.send_stream(stream_id) {
            loop {
                let written = stream.write(head);
                head.drain(..written);
                if !head.is_empty() {
                    return;
                }
                let Some(blob) = blob else {
                    break;
                };
                let Some(provided) = self.provided.get(&blob.hash) else {
                    // No longer provided.
                    stream.reset(0);
                    connection.incoming.remove(&stream_id);
                    return;
                };
                blob.piece.start += stream.write(&provided.blob[blob.piece.clone()]);
                if !blob.piece.is_empty() {
                    return;
                }
                let Some(next) = blob.encoder.next() else {
                    break;
                };
                *head = next.proof;
                blob.piece = next.piece;
            }
            stream.finish();
        }
        connection.incoming.remove(&stream_id);
    }

    /// Starts searching for the nodes that are the closest to the given position.
    fn start_lookup(&mut self, target: [u8; 32], purpose: LookupPurpose) {
        let mut state = lookup::Lookup::new(target);
        let known = self
            .routing_table
            .closest_by_distance(&target)
            .take(routing_table::CLOSEST)
            .collect::<Vec<_>>();
        if known.len() < routing_table::CLOSEST {
            // Always relying on the few nodes that are known would make it possible for them to
            // hide the rest of the network.
            for (id, node) in &self.bootstrap_nodes {
                state.insert(*id, node.addresses[0]);
            }
        }
        for node in known {
            state.insert(node.id, node.address);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.lookups.insert(id, Lookup { state, purpose });
        self.advance_lookup(id);
    }

    /// Sends the requests that a lookup needs, or processes its outcome if it is finished. Has no
    /// effect if the lookup no longer exists.
    fn advance_lookup(&mut self, id: u64) {
        while let Some(lookup) = self.lookups.get_mut(&id)
            && let Some((node, address)) = lookup.state.next_request()
        {
            let request = if let LookupPurpose::FindProviders(download_id) = lookup.purpose {
                let Some(download) = self.downloads.get(&download_id) else {
                    unreachable!()
                };
                message::Request::FindProviders {
                    hash: download.hash,
                }
            } else {
                message::Request::FindNode {
                    position: *lookup.state.target(),
                }
            };
            self.send_request(node, Some(address), request, Purpose::Lookup(id));
        }

        if self
            .lookups
            .get(&id)
            .is_none_or(|lookup| !lookup.state.is_idle())
        {
            return;
        }
        let Some(lookup) = self.lookups.remove(&id) else {
            unreachable!()
        };
        match lookup.purpose {
            LookupPurpose::Discovery => {
                let num_established = self
                    .connections
                    .values()
                    .filter(|connection| connection.slot && connection.established.is_some())
                    .count();
                let delay = if num_established < self.target_outgoing_connections {
                    let delay = self.discovery_delay;
                    self.discovery_delay = (delay * 2).min(MAX_RETRY_DELAY);
                    delay
                } else {
                    self.discovery_delay = MIN_RETRY_DELAY;
                    Duration::from_secs(600)
                };
                set_timer(
                    &mut self.timers,
                    &mut self.discovery_timer,
                    Timer::Discovery,
                    Some(self.now.saturating_add(delay)),
                );
            }

            LookupPurpose::Announce(hash) => {
                let nodes = lookup.state.answered_by_distance().collect::<Vec<_>>();
                let Some(provided) = self.provided.get_mut(&hash) else {
                    unreachable!()
                };
                provided.holders.clear();
                provided.num_pending = nodes.len();
                let Some((date_millis, signature)) = provided.record else {
                    // The announcement only starts once the entry is signed.
                    unreachable!()
                };
                if nodes.is_empty() {
                    self.finish_announcement(hash);
                }
                for (node, address) in nodes {
                    self.send_request(
                        node,
                        Some(address),
                        message::Request::AddProvider {
                            hash,
                            date_millis,
                            signature,
                        },
                        Purpose::Announce(hash),
                    );
                }
            }

            LookupPurpose::FindProviders(download_id) => {
                let Some(download) = self.downloads.get_mut(&download_id) else {
                    unreachable!()
                };
                download.looking_up = false;
                download.next_lookup = self.now.saturating_add(download.lookup_delay);
                download.lookup_delay = (download.lookup_delay * 2).min(MAX_RETRY_DELAY);
                self.advance_download(download_id);
            }

            LookupPurpose::FindAddress(download_id, node) => {
                let Some(download) = self.downloads.get_mut(&download_id) else {
                    unreachable!()
                };
                let Some(provider) = download.providers.get_mut(&node) else {
                    unreachable!()
                };
                provider.state = DownloadProviderState::Ready;
                for address in lookup.state.addresses_by_discovery(&node) {
                    provider.add_address(address);
                }
                self.advance_download(download_id);
            }
        }
    }

    /// Cancels the lookups whose purpose passes the given filter.
    fn cancel_lookups(&mut self, filter: impl Fn(LookupPurpose) -> bool) {
        let lookups = self
            .lookups
            .iter()
            .filter(|(_, lookup)| filter(lookup.purpose))
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in lookups {
            self.lookups.remove(&id);
            let requests = self
                .requests
                .iter()
                .filter(|(_, request)| request.purpose == Purpose::Lookup(id))
                .map(|(id, _)| *id)
                .collect::<Vec<_>>();
            for request in requests {
                self.remove_request(request);
            }
        }
    }

    /// Must be called when all the nodes that have been told about a blob have answered. Schedules
    /// the next announcement.
    fn finish_announcement(&mut self, hash: BlobHash) {
        let Some(provided) = self.provided.get_mut(&hash) else {
            unreachable!()
        };
        let delay = if provided.holders.is_empty() {
            let delay = provided.retry_delay;
            provided.retry_delay = (delay * 2).min(MAX_RETRY_DELAY);
            delay
        } else {
            // The nodes that are the closest to the blob change a lot while the network is being
            // discovered, and rarely afterwards.
            let delay = provided.delay;
            provided.delay = (delay * 2).min(Duration::from_secs(3600));
            provided.retry_delay = MIN_RETRY_DELAY;
            delay
        };
        set_timer(
            &mut self.timers,
            &mut provided.timer,
            Timer::Announce(hash),
            Some(self.now.saturating_add(delay)),
        );
    }

    /// Adds a provider to a download, after checking its validity. Has no effect if the download
    /// no longer exists.
    fn add_download_provider(&mut self, id: DownloadId, record: message::Provider) {
        let Some(download) = self.downloads.get_mut(&id) else {
            return;
        };
        if record.id == self.id
            || !is_provider_signature_valid(&self.network_id, &download.hash, &record)
        {
            return;
        }
        if download.providers.len() >= 256 && !download.providers.contains_key(&record.id) {
            let Some(useless) = download
                .providers
                .iter()
                .find(|(_, provider)| {
                    matches!(
                        provider.state,
                        DownloadProviderState::Failed | DownloadProviderState::Banned
                    )
                })
                .map(|(id, _)| *id)
            else {
                return;
            };
            download.providers.remove(&useless);
        }
        let provider = download
            .providers
            .entry(record.id)
            .or_insert_with(|| DownloadProvider {
                date_millis: 0,
                addresses: VecDeque::new(),
                known_addresses: Vec::new(),
                looked_up: false,
                state: DownloadProviderState::Ready,
            });
        provider.date_millis = provider.date_millis.max(record.date_millis);
        if let Some(address) = record.address {
            provider.add_address(address);
        }
    }

    /// Does everything that can be done at the moment in order to make a download progress. Has
    /// no effect if the download no longer exists.
    fn advance_download(&mut self, id: DownloadId) {
        let Some(download) = self.downloads.get_mut(&id) else {
            return;
        };
        let hash = download.hash;

        if download.window.is_empty() {
            // The download continues when the user changes the window.
            set_timer(
                &mut self.timers,
                &mut download.timer,
                Timer::Download(id),
                None,
            );
            return;
        }

        if let Some(provided) = self.provided.get(&hash) {
            let blob_len = u64::try_from(provided.blob.len()).unwrap_or_else(|_| unreachable!());
            let [start, end] =
                [download.window.start, download.window.end].map(|offset| offset.min(blob_len));
            // The blob is in memory, and thus its length fits in a `usize`.
            let [data_start, data_end] = [start, end]
                .map(|offset| usize::try_from(offset).unwrap_or_else(|_| unreachable!()));
            self.events.push_back(Event::BlobData {
                id,
                blob_len,
                offset: start,
                data: provided.blob[data_start..data_end].to_vec(),
            });
            download.window.start = download.window.start.max(end);
            if end == blob_len {
                self.remove_download(id);
            }
            return;
        }

        if !download.looking_up && download.next_lookup <= self.now {
            // Give another chance to the providers that have failed, if they still exist.
            download
                .providers
                .retain(|_, provider| provider.state != DownloadProviderState::Failed);
            download.looking_up = true;
            let known = self
                .provider_store
                .providers_unordered(self.now_millis(), &hash)
                .cloned()
                .collect::<Vec<_>>();
            for provider in known {
                self.add_download_provider(id, provider);
            }
            self.start_lookup(
                *blake3::hash(&hash.0).as_bytes(),
                LookupPurpose::FindProviders(id),
            );
        }

        // Start transfers. Each iteration changes the state of at least one provider.
        while let Some(download) = self.downloads.get_mut(&id) {
            let Some((node, provider)) = download
                .providers
                .iter_mut()
                .filter(|(_, provider)| provider.state == DownloadProviderState::Ready)
                .max_by_key(|(_, provider)| provider.date_millis)
            else {
                break;
            };
            let node = *node;

            let connected = self
                .links
                .get(&node)
                .is_some_and(|links| links.established.is_some());
            if !connected && provider.addresses.is_empty() {
                if provider.looked_up {
                    provider.state = DownloadProviderState::Failed;
                } else {
                    provider.looked_up = true;
                    provider.state = DownloadProviderState::LookingUp;
                    self.start_lookup(
                        *blake3::hash(&node.0).as_bytes(),
                        LookupPurpose::FindAddress(id, node),
                    );
                }
                continue;
            }

            // Each transfer that takes a long time makes it possible to start another one.
            let num_slow = download
                .transfers
                .values()
                .filter(|transfer| transfer.start.saturating_add(PATIENCE) <= self.now)
                .count();
            if num_slow >= 3 {
                // Replace the slowest transfer, in order to prevent malicious providers from
                // blocking the download by being extremely slow.
                let Some(slowest) = download
                    .transfers
                    .iter()
                    .min_by_key(|(_, transfer)| {
                        u128::from(transfer.received) * 1000
                            / self.now.saturating_sub(transfer.start).as_millis().max(1)
                    })
                    .map(|(request_id, _)| *request_id)
                else {
                    unreachable!()
                };
                let Some(slow_transfer) = download.transfers.remove(&slowest) else {
                    unreachable!()
                };
                let Some(slow_provider) = download.providers.get_mut(&slow_transfer.provider)
                else {
                    unreachable!()
                };
                slow_provider.state = DownloadProviderState::Failed;
                self.remove_request(slowest);
                continue;
            }
            if download.transfers.len() > num_slow {
                break;
            }

            provider.state = DownloadProviderState::Transferring;
            let address = if connected {
                None
            } else {
                provider.addresses.pop_front()
            };
            let start = download.window.start;
            let request_id = self.send_request(
                node,
                address,
                message::Request::GetBlob { hash, start },
                Purpose::Transfer(id),
            );
            let Some(download) = self.downloads.get_mut(&id) else {
                unreachable!()
            };
            download.transfers.insert(
                request_id,
                Transfer {
                    provider: node,
                    start: self.now,
                    received: 0,
                },
            );
        }

        let Some(download) = self.downloads.get_mut(&id) else {
            return;
        };
        let wake_up = download
            .transfers
            .values()
            .map(|transfer| transfer.start.saturating_add(PATIENCE))
            .chain((!download.looking_up).then_some(download.next_lookup))
            .filter(|time| *time > self.now)
            .min();
        set_timer(
            &mut self.timers,
            &mut download.timer,
            Timer::Download(id),
            wake_up,
        );
    }

    /// Removes a download and everything that is in progress because of it. Returns `false` if the
    /// download doesn't exist.
    fn remove_download(&mut self, id: DownloadId) -> bool {
        let Some(mut download) = self.downloads.remove(&id) else {
            return false;
        };
        set_timer(
            &mut self.timers,
            &mut download.timer,
            Timer::Download(id),
            None,
        );
        for request in download.transfers.into_keys() {
            self.remove_request(request);
        }
        self.cancel_lookups(|purpose| match purpose {
            LookupPurpose::FindProviders(download) | LookupPurpose::FindAddress(download, _) => {
                download == id
            }
            LookupPurpose::Discovery | LookupPurpose::Announce(_) => false,
        });
        true
    }
}

impl fmt::Debug for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Node").field("id", &self.id).finish()
    }
}

impl DownloadProvider {
    /// Adds an address to try, unless it has already been added in the past.
    fn add_address(&mut self, address: SocketAddr) {
        if self.known_addresses.len() < 8 && !self.known_addresses.contains(&address) {
            self.known_addresses.push(address);
            self.addresses.push_back(address);
        }
    }
}

/// Changes the time of a timer, or removes it.
///
/// `current` is where the time of this specific timer is stored.
fn set_timer(
    timers: &mut BTreeSet<(Duration, Timer)>,
    current: &mut Option<Duration>,
    timer: Timer,
    time: Option<Duration>,
) {
    if let Some(current) = *current {
        timers.remove(&(current, timer));
    }
    if let Some(time) = time {
        timers.insert((time, timer));
    }
    *current = time;
}

/// Returns a random number between 0 and `len` excluded.
///
/// # Panic
///
/// Panics if `len` is 0.
fn random_index(rng: &mut chacha20::ChaCha20Rng, len: usize) -> usize {
    let len = u64::try_from(len).unwrap_or_else(|_| unreachable!());
    usize::try_from(chacha20::rand_core::Rng::next_u64(rng) % len)
        .unwrap_or_else(|_| unreachable!())
}

/// Returns `true` if a provider has really claimed to provide the given blob.
fn is_provider_signature_valid(
    network_id: &[u8; 32],
    hash: &BlobHash,
    provider: &message::Provider,
) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(&provider.id.0).is_ok_and(|key| {
        key.verify_strict(
            &message::provider_signature_payload(network_id, hash, provider.date_millis),
            &ed25519_dalek::Signature::from_bytes(&provider.signature),
        )
        .is_ok()
    })
}

/// Returns `true` if it makes sense for a node to tell another one about `address`, where `other`
/// is the address of one of the two nodes as seen by the other.
///
/// Addresses that only exist within a local network must not be shared outside of it. This also
/// prevents nodes on the Internet from making the local node connect to machines of its local
/// network.
///
/// Link-local IPv6 addresses are never shared, as they are only meaningful together with a scope that
/// is specific to each machine.
fn is_address_shareable(address: SocketAddr, other: SocketAddr) -> bool {
    if let IpAddr::V6(ip) = address.ip()
        && ip.is_unicast_link_local()
    {
        return false;
    }
    // 0 is an address on the Internet, 1 an address on a local network, and 2 an address on the
    // same machine. `None` is an address that isn't the one of a machine.
    let [address_scope, other_scope] =
        [address, other].map(|address| match address.ip().to_canonical() {
            ip if ip.is_unspecified() || ip.is_multicast() || address.port() == 0 => None,
            ip if ip.is_loopback() => Some(2),
            IpAddr::V4(ip) if ip.is_broadcast() => None,
            IpAddr::V4(ip) => {
                let is_shared = ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64;
                Some(u8::from(ip.is_private() || ip.is_link_local() || is_shared))
            }
            IpAddr::V6(ip) => Some(u8::from(ip.is_unique_local() || ip.is_unicast_link_local())),
        });
    address_scope.is_some_and(|address| other_scope.is_some_and(|other| address <= other))
}
