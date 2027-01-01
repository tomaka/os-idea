//! State machine of a single QUIC connection.
//!
//! A [`Connection`] contains everything that is specific to one connection: the TLS handshake,
//! the keys, the streams, the flow control, the loss recovery, and so on. It processes the
//! datagrams that the [`Endpoint`](crate::Endpoint) has determined are for this connection, and
//! produces the datagrams to send to the remote.
//!
//! The [`Endpoint`](crate::Endpoint) is responsible for calling [`Connection::on_timeout`] when
//! the time returned by [`Connection::timeout`] is reached, for calling
//! [`Connection::next_datagram`] after anything has happened to the connection, and for
//! updating its routing tables according to [`Connection::next_routing_event`].

use crate::{
    CloseReason, Config, ConnectionId, Datagram, EcnCodepoint, Event, LOCAL_CID_LEN, ReadOutcome,
    StreamId,
    crypto::{self, CipherSuite, HeaderKey, PacketKey},
    frame::{self, Frame},
    packet::{self, Cid, PacketType},
    range_set::RangeSet,
    recovery::{self, Recovery},
    stream::{RecvBuffer, SendBuffer},
    tls::{self, Level},
    transport_parameters::{self, TransportParameters},
    varint,
};
use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    vec::Vec,
};
use core::{net::SocketAddr, ops::Range, time::Duration};

/// Minimum number of bytes that must be available for the frames of a packet in order for the
/// packet to be built. Large enough for the largest possible `ACK` frame that acknowledges a
/// single range.
const MIN_PAYLOAD_LEN: usize = 64;

/// Maximum length in bytes of the address validation tokens put in initial packets. Longer
/// tokens wouldn't leave enough space in the packets for the handshake.
const MAX_INITIAL_TOKEN_LEN: usize = 1024;

/// State of a single connection.
pub struct Connection {
    /// Identifier of the connection in the endpoint. Used when generating events.
    id: ConnectionId,
    /// `true` if the connection has been initiated by the local endpoint.
    is_client: bool,
    /// Phase of the lifetime of the connection.
    state: State,
    /// `true` if it is certain that the remote has finished the handshake as well.
    handshake_confirmed: bool,
    /// `true` if a packet from the remote has been successfully processed.
    remote_seen: bool,
    /// Source of randomness of the connection.
    rng: chacha20::ChaCha20Rng,
    /// Latest time that has been passed to the connection.
    last_now: Duration,

    /// See [`Config::max_idle_timeout`].
    max_idle_timeout: Duration,
    /// See [`Config::keep_alive_interval`].
    keep_alive_interval: Option<Duration>,
    /// See [`Config::stream_receive_window`].
    stream_receive_window: u64,
    /// See [`Config::connection_receive_window`].
    connection_receive_window: u64,
    /// See [`Config::stream_send_buffer_size`].
    stream_send_buffer_size: usize,

    /// State of the TLS handshake.
    tls: tls::Handshake,
    /// Transport parameters of the remote. Contains the default values until the parameters
    /// have been received.
    remote_parameters: TransportParameters,

    /// Keys that protect initial packets. `None` once discarded.
    initial_keys: Option<KeyPair>,
    /// Keys that protect handshake packets. `None` if not available yet or discarded.
    handshake_keys: Option<KeyPair>,
    /// Keys that protect 1-RTT packets. `None` if not available yet.
    application_keys: Option<ApplicationKeys>,
    /// State of each packet number space.
    spaces: [PacketSpace; 3],
    /// Loss detection and congestion control.
    recovery: Recovery<SentPacket>,
    /// Packets that have been received before the keys that protect them were available.
    undecryptable: Vec<ReceivedDatagram>,
    /// Maximum size of the UDP payloads that the connection sends.
    max_datagram_size: usize,
    /// `true` if the latest attempt at sending data wasn't limited by the congestion window.
    application_limited: bool,

    /// Key used to generate the stateless reset tokens of the local connection identifiers.
    reset_key: [u8; 32],
    /// Source connection identifier of the packets with a long header.
    initial_scid: Cid,
    /// Connection identifiers that the remote can use as destination, with their sequence
    /// number.
    local_cids: Vec<(u64, Cid)>,
    /// Sequence number of the next local connection identifier.
    next_local_cid_sequence: u64,
    /// Sequence numbers of the local connection identifiers that the remote must be informed
    /// of.
    new_cids_pending: Vec<u64>,
    /// Connection identifiers issued by the remote that haven't been retired.
    remote_cids: Vec<RemoteCid>,
    /// Sequence number of the entry of `remote_cids` used as destination of outgoing packets.
    remote_cid_sequence: u64,
    /// Largest `retire_prior_to` value received from the remote.
    remote_retire_prior_to: u64,
    /// Sequence numbers of the remote connection identifiers whose retirement must be notified
    /// to the remote.
    retires_pending: Vec<u64>,
    /// Destination connection identifier of the very first initial packet sent by the client.
    original_dcid: Cid,
    /// Source connection identifier of the retry packet sent by the server, if any.
    retry_scid: Option<Cid>,
    /// Client only. Address validation token to put in initial packets.
    initial_token: Vec<u8>,
    /// Server only. Address validation token to send to the client once the handshake is
    /// finished, if it hasn't been sent or must be sent again.
    new_token_pending: Option<Vec<u8>>,
    /// Server only. Copy of the token sent to the client, in case it must be sent again.
    new_token: Option<Vec<u8>>,

    /// Network path currently in use.
    path: Path,
    /// Address of the remote before it has changed to the current one, if the validation of
    /// the current one isn't finished. The connection goes back to this address if the
    /// validation fails.
    fallback_remote: Option<SocketAddr>,
    /// Ongoing validation of the current path. Always `Some` if the handshake is finished and
    /// the path isn't validated.
    challenge: Option<PathChallenge>,
    /// `PATH_RESPONSE` frames that must be sent, with their destination address.
    path_responses: VecDeque<(SocketAddr, [u8; 8])>,

    /// Time when the connection is closed if nothing is received.
    idle_deadline: Duration,
    /// `true` if an ack-eliciting packet has been sent since the last time a packet has been
    /// received.
    ack_eliciting_sent_since_receive: bool,
    /// Time when a `PING` frame must be sent in order to keep the connection alive.
    keep_alive_deadline: Option<Duration>,
    /// `true` if a `PING` frame must be sent.
    ping_pending: bool,
    /// Server only. `true` if a `HANDSHAKE_DONE` frame must be sent.
    handshake_done_pending: bool,

    /// Streams that are still in use, by identifier.
    streams: BTreeMap<u64, Stream>,
    /// Streams that have data or the end of the stream to send.
    send_queue: BTreeSet<u64>,
    /// The stream of `send_queue` to serve next is the first one whose identifier is superior
    /// or equal to this value.
    send_cursor: u64,
    /// Streams that have frames to send other than `STREAM` frames.
    control_queue: BTreeSet<u64>,
    /// Number of streams opened by the local endpoint so far, for bidirectional and
    /// unidirectional streams respectively.
    next_local_stream: [u64; 2],
    /// Number of streams opened by the remote so far.
    next_remote_stream: [u64; 2],
    /// Total number of streams that the remote is allowed to open.
    local_max_streams: [u64; 2],
    /// Total number of streams that the local endpoint is allowed to open.
    remote_max_streams: [u64; 2],
    /// `true` if the corresponding value of `local_max_streams` must be sent to the remote.
    max_streams_pending: [bool; 2],
    /// `true` if the local endpoint has failed to open a stream because of the limit imposed by
    /// the remote, and no [`Event::StreamsAvailable`] has been generated since then.
    open_blocked: [bool; 2],
    /// `true` if a `STREAMS_BLOCKED` frame must be sent.
    streams_blocked_pending: [bool; 2],

    /// Sum of the highest offsets sent on each stream.
    data_sent: u64,
    /// `true` if a `DATA_BLOCKED` frame must be sent.
    data_blocked_pending: bool,
    /// Value of `remote_parameters.initial_max_data` or of the latest `MAX_DATA` frame.
    remote_max_data: u64,
    /// Maximum value of `data_received` that the remote is allowed to reach.
    local_max_data: u64,
    /// Sum of the highest offsets received on each stream.
    data_received: u64,
    /// Number of bytes received on all streams that have been read or discarded.
    data_consumed: u64,
    /// `true` if `local_max_data` must be sent to the remote.
    max_data_pending: bool,

    /// Events to report to the user.
    events: VecDeque<Event>,
    /// Changes to apply to the routing tables of the endpoint.
    routing_events: VecDeque<RoutingEvent>,
}

/// Change to apply to the routing tables of the endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutingEvent {
    /// Packets whose destination connection identifier is the given one must be given to this
    /// connection.
    CidAdded(Cid),
    /// Opposite of [`RoutingEvent::CidAdded`].
    CidRemoved(Cid),
    /// Datagrams that can't be attributed to a connection and that end with the given token
    /// are stateless resets of this connection.
    ResetTokenAdded([u8; 16]),
    /// Opposite of [`RoutingEvent::ResetTokenAdded`].
    ResetTokenRemoved([u8; 16]),
}

/// See [`Connection::state`].
enum State {
    /// The handshake is in progress.
    Handshaking,
    /// The handshake is finished.
    Established,
    /// The local endpoint has closed the connection, and only informs the remote of it.
    Closing {
        /// Content of the `CONNECTION_CLOSE` frame.
        error_code: u64,
        /// Content of the `CONNECTION_CLOSE` frame.
        frame_type: Option<u64>,
        /// Content of the `CONNECTION_CLOSE` frame.
        reason: Vec<u8>,
        /// When to switch to [`State::Closed`]. `None` until the first frame has been sent.
        deadline: Option<Duration>,
        /// `true` if a `CONNECTION_CLOSE` frame must be sent.
        send_pending: bool,
        /// Number of datagrams received from the remote since the connection has been closed.
        num_received: u32,
    },
    /// The remote has closed the connection, and the connection only exists in order to absorb
    /// the packets that the remote might have sent beforehand.
    Draining {
        /// When to switch to [`State::Closed`]. `None` until the time is known.
        deadline: Option<Duration>,
    },
    /// The connection must be destroyed.
    Closed,
}

/// Keys of one encryption level in one direction.
struct Keys {
    packet: PacketKey,
    header: HeaderKey,
}

/// Keys of one encryption level.
struct KeyPair {
    /// Keys that protect the packets sent by the local endpoint.
    tx: Keys,
    /// Keys that protect the packets sent by the remote.
    rx: Keys,
}

/// Keys of the application level, which can be updated during the lifetime of the connection.
struct ApplicationKeys {
    /// Algorithms that the keys are for.
    suite: CipherSuite,
    /// Key that protects the headers of the packets sent by the local endpoint.
    tx_header: HeaderKey,
    /// Key that protects the headers of the packets sent by the remote.
    rx_header: HeaderKey,
    /// Key that protects the payload of the packets sent by the local endpoint.
    tx: PacketKey,
    /// Key that protects the payload of the packets sent by the remote during the current key
    /// phase.
    rx: PacketKey,
    /// Key that protects the payload of the packets sent by the remote during the next key
    /// phase.
    next_rx: PacketKey,
    /// Key that protects the payload of the packets sent by the remote during the previous key
    /// phase, if it hasn't been discarded yet.
    previous_rx: Option<PacketKey>,
    /// When to discard `previous_rx`. `None` if `previous_rx` is `None` or if the remote hasn't
    /// sent any packet in the current key phase yet.
    previous_rx_discard: Option<Duration>,
    /// Secret that the keys of the next phase of the local endpoint are derived from.
    next_tx_secret: [u8; 32],
    /// Secret that the keys of the phase that follows the one of `next_rx` are derived from.
    next_rx_secret: [u8; 32],
    /// Value of the key phase bit of the current phase.
    key_phase: bool,
    /// Smallest packet number received during the current key phase.
    rx_first_packet_number: Option<u64>,
    /// Number of the first packet sent during the current key phase.
    tx_first_packet_number: Option<u64>,
    /// `true` if the remote has acknowledged a packet sent during the current key phase.
    phase_acknowledged: bool,
    /// `true` if the keys must be updated as soon as possible.
    update_requested: bool,
    /// Number of packets sent with `tx`.
    num_sent: u64,
    /// Number of packets received that have failed to authenticate.
    num_invalid: u64,
}

impl ApplicationKeys {
    /// Switches to the next key phase.
    fn update(&mut self) {
        self.tx = PacketKey::new(self.suite, &self.next_tx_secret);
        let mut secret = [0; 32];
        crypto::hkdf_expand_label(&self.next_tx_secret, b"quic ku", &[], &mut secret);
        self.next_tx_secret = secret;
        let next_rx = PacketKey::new(self.suite, &self.next_rx_secret);
        crypto::hkdf_expand_label(&self.next_rx_secret, b"quic ku", &[], &mut secret);
        self.next_rx_secret = secret;
        let rx = core::mem::replace(&mut self.next_rx, next_rx);
        self.previous_rx = Some(core::mem::replace(&mut self.rx, rx));
        self.key_phase = !self.key_phase;
        self.rx_first_packet_number = None;
        self.tx_first_packet_number = None;
        self.phase_acknowledged = false;
        self.update_requested = false;
        self.num_sent = 0;
    }
}

/// State of a packet number space.
struct PacketSpace {
    /// Number of the next packet to send.
    next_packet_number: u64,
    /// Numbers of the packets that have been received and that the remote isn't known to know
    /// about.
    received: RangeSet,
    /// All the packets whose number is inferior to this value are considered as having been
    /// received.
    received_floor: u64,
    /// Largest packet number received, and when it has been received.
    largest_received: Option<(u64, Duration)>,
    /// When an `ACK` frame must be sent at the latest. `None` if no ack-eliciting packet has
    /// been received since the latest `ACK` frame.
    ack_deadline: Option<Duration>,
    /// Number of ack-eliciting packets received since the latest `ACK` frame.
    num_unacked: u32,
    /// Number of packets received with each ECN marking.
    ecn_counts: [u64; 3],
    /// TLS handshake messages to send.
    crypto_send: SendBuffer,
    /// TLS handshake messages received.
    crypto_recv: RecvBuffer,
    /// Number of ack-eliciting packets that must be sent regardless of the congestion window.
    num_probes: u8,
}

/// Datagram, or part of a datagram, received from the remote.
struct ReceivedDatagram {
    /// Address that the datagram comes from.
    remote: SocketAddr,
    /// ECN marking of the datagram.
    ecn: Option<EcnCodepoint>,
    /// `true` if the datagram is at least 1200 bytes.
    full_size: bool,
    /// The packets.
    data: Vec<u8>,
}

/// What the loss recovery remembers about each packet.
#[derive(Clone)]
struct SentPacket {
    /// Space of the packet.
    level: Level,
    /// Frames of the packet that are relevant if the packet is acknowledged or lost.
    frames: Vec<SentFrame>,
}

/// See [`SentPacket::frames`].
#[derive(Clone)]
enum SentFrame {
    Ack {
        largest: u64,
    },
    Crypto {
        range: Range<u64>,
    },
    Stream {
        id: u64,
        range: Range<u64>,
        fin: bool,
    },
    ResetStream {
        id: u64,
    },
    StopSending {
        id: u64,
    },
    MaxData,
    MaxStreamData {
        id: u64,
    },
    MaxStreams {
        direction: usize,
    },
    DataBlocked,
    StreamDataBlocked {
        id: u64,
    },
    StreamsBlocked {
        direction: usize,
    },
    NewConnectionId {
        sequence: u64,
    },
    RetireConnectionId {
        sequence: u64,
    },
    HandshakeDone,
    NewToken,
}

/// See [`Connection::remote_cids`].
struct RemoteCid {
    sequence: u64,
    cid: Cid,
    /// Token of the stateless resets of this identifier. `None` if unknown.
    reset_token: Option<[u8; 16]>,
}

/// See [`Connection::path`].
struct Path {
    /// Address of the remote.
    remote: SocketAddr,
    /// `true` if the remote is known to receive the datagrams sent to this address.
    validated: bool,
    /// Number of bytes received from this address. Only updated if `validated` is `false`.
    bytes_received: u64,
    /// Number of bytes sent to this address. Only updated if `validated` is `false`.
    bytes_sent: u64,
}

impl Path {
    /// Returns the number of bytes that can still be sent to the address, or `None` if there
    /// is no limit.
    ///
    /// An endpoint must not send more than three times what it has received from an address
    /// until it knows that its remote is really at that address.
    fn send_budget(&self) -> Option<usize> {
        if self.validated {
            return None;
        }
        Some(
            usize::try_from(
                self.bytes_received
                    .saturating_mul(3)
                    .saturating_sub(self.bytes_sent),
            )
            .unwrap_or(usize::MAX),
        )
    }
}

/// See [`Connection::challenge`].
struct PathChallenge {
    /// Content of the `PATH_CHALLENGE` frames that have been sent, and whether each of them
    /// has been sent in a datagram of at least 1200 bytes.
    data: Vec<([u8; 8], bool)>,
    /// `true` if a `PATH_CHALLENGE` frame must be sent.
    send_pending: bool,
    /// When the latest `PATH_CHALLENGE` frame has been sent. `None` if `send_pending` is `true`.
    last_sent: Option<Duration>,
    /// When to consider that the validation has failed. `None` until the first frame has been
    /// sent.
    deadline: Option<Duration>,
}

/// See [`Connection::streams`].
struct Stream {
    /// Sending side. `None` for unidirectional streams opened by the remote.
    send: Option<SendHalf>,
    /// Receiving side. `None` for unidirectional streams opened by the local endpoint.
    recv: Option<RecvHalf>,
}

/// See [`Stream::send`].
struct SendHalf {
    /// Data written by the user.
    buffer: SendBuffer,
    /// Maximum offset that the remote allows sending.
    max_data: u64,
    /// `None` if the user hasn't finished the stream.
    fin: Option<FinState>,
    /// `Some` if the stream has been reset, by the user or because the remote has asked to.
    reset: Option<SendReset>,
    /// `true` if the user has tried to write more data than the buffer can hold, and no
    /// [`Event::StreamWritable`] has been generated since then.
    write_blocked: bool,
    /// `true` if a `STREAM_DATA_BLOCKED` frame must be sent.
    blocked_pending: bool,
}

/// See [`SendHalf::fin`].
#[derive(Copy, Clone, PartialEq, Eq)]
enum FinState {
    /// The end of the stream must be sent.
    Pending,
    /// The end of the stream has been sent.
    Sent,
    /// The remote has acknowledged the end of the stream.
    Acked,
}

/// See [`SendHalf::reset`].
struct SendReset {
    error_code: u64,
    /// Highest offset that has been sent on the stream.
    final_size: u64,
    /// `true` if a `RESET_STREAM` frame must be sent.
    pending: bool,
    /// `true` if the remote has acknowledged the `RESET_STREAM` frame.
    acked: bool,
}

/// See [`Stream::recv`].
struct RecvHalf {
    /// Data received and not read yet.
    buffer: RecvBuffer,
    /// Highest offset received.
    highest: u64,
    /// Maximum offset that the remote is allowed to send.
    max_data: u64,
    /// `true` if `max_data` must be sent to the remote.
    max_data_pending: bool,
    /// Total length of the stream, if known.
    final_size: Option<u64>,
    /// Error code of the `RESET_STREAM` frame sent by the remote, if any.
    reset: Option<u64>,
    /// Error code passed by the user when it has stopped the stream, if it did.
    stop: Option<u64>,
    /// `true` if a `STOP_SENDING` frame must be sent.
    stop_pending: bool,
    /// `true` if the user is done with this side of the stream, either because it has been
    /// informed of its termination or because it has stopped it.
    user_done: bool,
    /// Number of bytes of this stream counted in [`Connection::data_consumed`].
    consumed: u64,
}

/// Error that leads to the connection being closed by the local endpoint.
struct TransportError {
    /// QUIC transport error code.
    code: u64,
    /// Type of the frame that has triggered the error, or 0.
    frame_type: u64,
    /// Human-readable explanation.
    reason: &'static str,
}

impl From<tls::Alert> for TransportError {
    fn from(alert: tls::Alert) -> Self {
        TransportError {
            code: 0x100 + u64::from(alert.0),
            frame_type: 0x06,
            reason: "TLS handshake failure",
        }
    }
}

/// See [`Connection::process_frames`].
struct FramesSummary {
    /// `true` if the packet must be acknowledged.
    ack_eliciting: bool,
    /// `true` if the packet contains frames other than the ones used to probe a path.
    non_probing: bool,
    /// `true` if the remote has closed the connection.
    closed: bool,
}

impl Connection {
    /// Initializes a connection initiated by the local endpoint.
    ///
    /// `randomness_seed` must be unique to this connection and unpredictable. `reset_key` is
    /// the key from which the endpoint derives stateless reset tokens. See
    /// [`Endpoint::connect`](crate::Endpoint::connect) for the other parameters.
    #[expect(clippy::too_many_arguments)]
    pub fn new_client(
        id: ConnectionId,
        now: Duration,
        config: &Config,
        randomness_seed: [u8; 32],
        reset_key: [u8; 32],
        remote: SocketAddr,
        expected_public_key: Option<[u8; 32]>,
        token: Vec<u8>,
    ) -> Self {
        let mut rng =
            <chacha20::ChaCha20Rng as chacha20::rand_core::SeedableRng>::from_seed(randomness_seed);
        let mut random = [0; 2 * LOCAL_CID_LEN + 64];
        chacha20::rand_core::Rng::fill_bytes(&mut rng, &mut random);
        let (original_dcid, random) = random.split_at(LOCAL_CID_LEN);
        let (local_cid, random) = random.split_at(LOCAL_CID_LEN);
        let (hello_random, key_exchange_secret) = random.split_at(32);
        let original_dcid = Cid::new(original_dcid).unwrap_or_else(|| unreachable!());
        let local_cid = Cid::new(local_cid).unwrap_or_else(|| unreachable!());

        let mut parameters = Vec::new();
        local_transport_parameters(config, local_cid, None).encode(&mut parameters);
        let mut tls = tls::Handshake::new_client(
            config.public_key,
            expected_public_key,
            config.protocols.clone(),
            parameters,
            <[u8; 32]>::try_from(hello_random).unwrap_or_else(|_| unreachable!()),
            <[u8; 32]>::try_from(key_exchange_secret).unwrap_or_else(|_| unreachable!()),
        );
        let hello = core::mem::take(tls.output(Level::Initial));

        let (client_secret, server_secret) = crypto::initial_secrets(original_dcid.as_ref());
        let mut connection = Connection::new(
            id,
            now,
            config,
            rng,
            reset_key,
            remote,
            tls,
            true,
            local_cid,
            original_dcid,
            original_dcid,
            None,
            &client_secret,
            &server_secret,
        );
        if token.len() <= MAX_INITIAL_TOKEN_LEN {
            connection.initial_token = token;
        }
        connection.spaces[0].crypto_send.write(&hello);
        connection
    }

    /// Initializes a connection initiated by a remote.
    ///
    /// `remote_cid` is the source connection identifier of the initial packet that the remote
    /// has sent, and `initial_dcid` its destination connection identifier. `original_dcid` is
    /// the destination connection identifier of the very first initial packet that the remote
    /// has sent, which is different from `initial_dcid` if and only if a retry packet has been
    /// sent to the remote, in which case `retried` must be `true`. `address_validated` must be
    /// `true` if the remote has proven that it receives the datagrams sent to its address.
    ///
    /// See [`Connection::new_client`] for the other parameters.
    #[expect(clippy::too_many_arguments)]
    pub fn new_server(
        id: ConnectionId,
        now: Duration,
        config: &Config,
        randomness_seed: [u8; 32],
        reset_key: [u8; 32],
        remote: SocketAddr,
        remote_cid: Cid,
        initial_dcid: Cid,
        original_dcid: Cid,
        retried: bool,
        address_validated: bool,
    ) -> Self {
        let mut rng =
            <chacha20::ChaCha20Rng as chacha20::rand_core::SeedableRng>::from_seed(randomness_seed);
        let mut random = [0; LOCAL_CID_LEN + 64];
        chacha20::rand_core::Rng::fill_bytes(&mut rng, &mut random);
        let (local_cid, random) = random.split_at(LOCAL_CID_LEN);
        let (hello_random, key_exchange_secret) = random.split_at(32);
        let local_cid = Cid::new(local_cid).unwrap_or_else(|| unreachable!());

        let mut parameters = Vec::new();
        local_transport_parameters(
            config,
            local_cid,
            Some((
                original_dcid,
                retried.then_some(initial_dcid),
                crypto::stateless_reset_token(&reset_key, local_cid.as_ref()),
            )),
        )
        .encode(&mut parameters);
        let tls = tls::Handshake::new_server(
            config.public_key,
            config.protocols.clone(),
            parameters,
            <[u8; 32]>::try_from(hello_random).unwrap_or_else(|_| unreachable!()),
            <[u8; 32]>::try_from(key_exchange_secret).unwrap_or_else(|_| unreachable!()),
        );

        let (client_secret, server_secret) = crypto::initial_secrets(initial_dcid.as_ref());
        let mut connection = Connection::new(
            id,
            now,
            config,
            rng,
            reset_key,
            remote,
            tls,
            false,
            local_cid,
            remote_cid,
            original_dcid,
            retried.then_some(initial_dcid),
            &server_secret,
            &client_secret,
        );
        connection.remote_seen = true;
        connection.path.validated = address_validated;
        connection
    }

    /// Common part of [`Connection::new_client`] and [`Connection::new_server`].
    #[expect(clippy::too_many_arguments)]
    fn new(
        id: ConnectionId,
        now: Duration,
        config: &Config,
        rng: chacha20::ChaCha20Rng,
        reset_key: [u8; 32],
        remote: SocketAddr,
        tls: tls::Handshake,
        is_client: bool,
        local_cid: Cid,
        remote_cid: Cid,
        original_dcid: Cid,
        retry_scid: Option<Cid>,
        tx_secret: &[u8; 32],
        rx_secret: &[u8; 32],
    ) -> Self {
        Connection {
            id,
            is_client,
            state: State::Handshaking,
            handshake_confirmed: false,
            remote_seen: false,
            rng,
            last_now: now,
            max_idle_timeout: config.max_idle_timeout,
            keep_alive_interval: config.keep_alive_interval,
            stream_receive_window: config.stream_receive_window.min(varint::MAX),
            connection_receive_window: config.connection_receive_window.min(varint::MAX),
            stream_send_buffer_size: config.stream_send_buffer_size,
            tls,
            remote_parameters: TransportParameters::default(),
            initial_keys: Some(KeyPair {
                tx: Keys {
                    packet: PacketKey::new(CipherSuite::Aes128GcmSha256, tx_secret),
                    header: HeaderKey::new(CipherSuite::Aes128GcmSha256, tx_secret),
                },
                rx: Keys {
                    packet: PacketKey::new(CipherSuite::Aes128GcmSha256, rx_secret),
                    header: HeaderKey::new(CipherSuite::Aes128GcmSha256, rx_secret),
                },
            }),
            handshake_keys: None,
            application_keys: None,
            spaces: [(); 3].map(|()| PacketSpace {
                next_packet_number: 0,
                received: RangeSet::new(),
                received_floor: 0,
                largest_received: None,
                ack_deadline: None,
                num_unacked: 0,
                ecn_counts: [0; 3],
                crypto_send: SendBuffer::new(),
                crypto_recv: RecvBuffer::new(),
                num_probes: 0,
            }),
            recovery: Recovery::new(is_client, 1200),
            undecryptable: Vec::new(),
            max_datagram_size: 1200,
            application_limited: false,
            reset_key,
            initial_scid: local_cid,
            local_cids: Vec::from([(0, local_cid)]),
            next_local_cid_sequence: 1,
            new_cids_pending: Vec::new(),
            remote_cids: Vec::from([RemoteCid {
                sequence: 0,
                cid: remote_cid,
                reset_token: None,
            }]),
            remote_cid_sequence: 0,
            remote_retire_prior_to: 0,
            retires_pending: Vec::new(),
            original_dcid,
            retry_scid,
            initial_token: Vec::new(),
            new_token_pending: None,
            new_token: None,
            path: Path {
                remote,
                validated: true,
                bytes_received: 0,
                bytes_sent: 0,
            },
            fallback_remote: None,
            challenge: None,
            path_responses: VecDeque::new(),
            idle_deadline: now.saturating_add(config.max_idle_timeout),
            ack_eliciting_sent_since_receive: false,
            keep_alive_deadline: None,
            ping_pending: false,
            handshake_done_pending: false,
            streams: BTreeMap::new(),
            send_queue: BTreeSet::new(),
            send_cursor: 0,
            control_queue: BTreeSet::new(),
            next_local_stream: [0; 2],
            next_remote_stream: [0; 2],
            local_max_streams: [
                config.max_incoming_bidirectional_streams.min(1 << 60),
                config.max_incoming_unidirectional_streams.min(1 << 60),
            ],
            remote_max_streams: [0; 2],
            max_streams_pending: [false; 2],
            open_blocked: [false; 2],
            streams_blocked_pending: [false; 2],
            data_sent: 0,
            data_blocked_pending: false,
            remote_max_data: 0,
            local_max_data: config.connection_receive_window.min(varint::MAX),
            data_received: 0,
            data_consumed: 0,
            max_data_pending: false,
            events: VecDeque::new(),
            routing_events: VecDeque::from([RoutingEvent::CidAdded(local_cid)]),
        }
    }

    /// Returns the next event to report to the user, if any.
    #[inline]
    pub fn next_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Returns the next change to apply to the routing tables of the endpoint, if any.
    #[inline]
    pub fn next_routing_event(&mut self) -> Option<RoutingEvent> {
        self.routing_events.pop_front()
    }

    /// Returns `true` if the connection must be destroyed. No function other than
    /// [`Connection::next_event`] must be called anymore.
    #[inline]
    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed)
    }

    /// Returns `true` if the user can still interact with the connection, in other words if it
    /// is neither closed nor being closed.
    #[inline]
    pub fn is_alive(&self) -> bool {
        matches!(self.state, State::Handshaking | State::Established)
    }

    /// Returns `true` if a valid packet has been received from the remote.
    #[inline]
    pub fn has_received_packet(&self) -> bool {
        self.spaces
            .iter()
            .any(|space| space.largest_received.is_some())
    }

    /// Returns `true` if the handshake has finished and the connection isn't closed or being
    /// closed.
    #[inline]
    pub fn is_established(&self) -> bool {
        matches!(self.state, State::Established)
    }

    /// Returns the address of the remote.
    #[inline]
    pub fn remote_address(&self) -> SocketAddr {
        self.path.remote
    }

    /// Returns the Ed25519 public key of the remote, if the handshake has finished.
    #[inline]
    pub fn remote_public_key(&self) -> Option<&[u8; 32]> {
        self.tls.peer_public_key()
    }

    /// Returns the application protocol that has been negotiated, if the handshake has
    /// finished.
    #[inline]
    pub fn protocol(&self) -> Option<&[u8]> {
        self.tls.protocol()
    }

    /// Server only. Sets the address validation token to send to the client once the handshake
    /// has finished.
    #[inline]
    pub fn set_new_token(&mut self, token: Vec<u8>) {
        self.new_token_pending = Some(token);
    }

    /// Must be called when a datagram that can't be decrypted ends with one of the stateless
    /// reset tokens of this connection.
    pub fn on_stateless_reset(&mut self) {
        if !matches!(self.state, State::Closed) {
            self.state = State::Closed;
            self.events.push_back(Event::ConnectionClosed {
                connection: self.id,
                reason: CloseReason::StatelessReset,
            });
        }
    }

    /// Processes a datagram received from the remote.
    pub fn inject_datagram(
        &mut self,
        now: Duration,
        remote: SocketAddr,
        ecn: Option<EcnCodepoint>,
        data: Vec<u8>,
    ) {
        self.last_now = now;
        match &mut self.state {
            State::Closed | State::Draining { .. } => return,
            State::Closing {
                send_pending,
                num_received,
                ..
            } => {
                // The remote is informed again that the connection is closed, but less and
                // less often.
                *num_received = num_received.saturating_add(1);
                *send_pending |= num_received.is_power_of_two();
                return;
            }
            State::Handshaking | State::Established => {}
        }

        if remote == self.path.remote {
            if !self.path.validated {
                self.path.bytes_received = self
                    .path
                    .bytes_received
                    .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
            }
        } else if self.is_client || !self.handshake_confirmed {
            // Only clients can change address, and only once the handshake is confirmed.
            return;
        }

        let datagram = ReceivedDatagram {
            remote,
            ecn,
            full_size: data.len() >= 1200,
            data,
        };
        let outcome = self.process_datagrams(now, VecDeque::from([datagram]));
        self.finish_processing(now, outcome);
    }

    /// Continues the handshake after an [`Event::SignatureNeeded`] has been generated. `signature`
    /// is the signature of the message that it contains.
    ///
    /// Has no effect if the connection isn't waiting for a signature.
    pub fn inject_signature(&mut self, now: Duration, signature: &[u8; 64]) {
        self.last_now = now;
        if !matches!(self.state, State::Handshaking) {
            return;
        }
        let outcome = self
            .tls
            .inject_signature(signature)
            .map_err(TransportError::from)
            .and_then(|()| self.process_tls_progress(now))
            .and_then(|datagrams| self.process_datagrams(now, VecDeque::from(datagrams)));
        self.finish_processing(now, outcome);
    }

    /// Must be called with the outcome of [`Connection::process_datagrams`]. Starts closing the
    /// connection if it is an error.
    fn finish_processing(&mut self, now: Duration, outcome: Result<(), TransportError>) {
        if let Err(error) = outcome {
            self.events.push_back(Event::ConnectionClosed {
                connection: self.id,
                reason: CloseReason::LocalError {
                    error_code: error.code,
                    reason: error.reason,
                },
            });
            self.start_closing(
                error.code,
                Some(error.frame_type),
                error.reason.as_bytes().to_vec(),
            );
        }
        self.update_recovery_status(now);
    }

    /// Processes the given datagrams, then the packets that had been set aside in
    /// [`Connection::undecryptable`] and that can now be decrypted.
    fn process_datagrams(
        &mut self,
        now: Duration,
        mut queue: VecDeque<ReceivedDatagram>,
    ) -> Result<(), TransportError> {
        while let Some(mut datagram) = queue.pop_front() {
            let mut offset = 0;
            let mut first_dcid = None::<Cid>;

            while offset < datagram.data.len() {
                let Some(header) = packet::decode_header(&datagram.data[offset..], LOCAL_CID_LEN)
                else {
                    break;
                };
                // All the packets of a datagram must have the same destination.
                if *first_dcid.get_or_insert(header.dcid) != header.dcid {
                    break;
                }
                let packet_start = offset;
                offset += header.len;

                let level = match header.ty {
                    PacketType::UnsupportedVersion => break,
                    PacketType::VersionNegotiation => {
                        let versions = &datagram.data[packet_start..][header.token.clone()];
                        if self.is_client
                            && !self.remote_seen
                            && header.dcid == self.local_cids[0].1
                            && header.scid == self.remote_cids[0].cid
                            && !versions.is_empty()
                            && versions.chunks(4).all(|version| version != [0, 0, 0, 1])
                        {
                            self.state = State::Closed;
                            self.events.push_back(Event::ConnectionClosed {
                                connection: self.id,
                                reason: CloseReason::UnsupportedVersion,
                            });
                            return Ok(());
                        }
                        break;
                    }
                    PacketType::Retry => {
                        let packet = &datagram.data[packet_start..offset];
                        let (unsigned, tag) = packet.split_at(packet.len() - 16);
                        if self.is_client
                            && !self.remote_seen
                            && self.retry_scid.is_none()
                            && !header.token.is_empty()
                            && header.token.len() <= MAX_INITIAL_TOKEN_LEN
                            && header.scid != self.remote_cids[0].cid
                            && crypto::retry_integrity_tag(self.original_dcid.as_ref(), unsigned)
                                == *tag
                        {
                            // The handshake restarts with the token and the connection
                            // identifier provided by the server.
                            self.retry_scid = Some(header.scid);
                            self.remote_cids[0].cid = header.scid;
                            self.initial_token = packet[header.token.clone()].to_vec();
                            let (client_secret, server_secret) =
                                crypto::initial_secrets(header.scid.as_ref());
                            self.initial_keys = Some(KeyPair {
                                tx: Keys {
                                    packet: PacketKey::new(
                                        CipherSuite::Aes128GcmSha256,
                                        &client_secret,
                                    ),
                                    header: HeaderKey::new(
                                        CipherSuite::Aes128GcmSha256,
                                        &client_secret,
                                    ),
                                },
                                rx: Keys {
                                    packet: PacketKey::new(
                                        CipherSuite::Aes128GcmSha256,
                                        &server_secret,
                                    ),
                                    header: HeaderKey::new(
                                        CipherSuite::Aes128GcmSha256,
                                        &server_secret,
                                    ),
                                },
                            });
                            self.recovery.reset_space(now, Level::Initial);
                            self.spaces[0].crypto_send.retransmit_all();
                        }
                        break;
                    }
                    // 0-RTT isn't supported.
                    PacketType::ZeroRtt => continue,
                    PacketType::Initial => Level::Initial,
                    PacketType::Handshake => Level::Handshake,
                    PacketType::Short => Level::Application,
                };

                if let Level::Initial = level
                    && ((!self.is_client && !datagram.full_size)
                        || (self.is_client && !header.token.is_empty()))
                {
                    continue;
                }

                // Remove the protection of the packet. `decrypted` contains the packet number
                // and the location of the payload.
                let handshake_finished = self.tls.peer_public_key().is_some();
                let largest_received = self.spaces[level.index()]
                    .largest_received
                    .map(|(packet_number, _)| packet_number);
                let packet = &mut datagram.data[packet_start..offset];
                let decrypted = match level {
                    Level::Initial | Level::Handshake => {
                        let keys = if let Level::Initial = level {
                            &self.initial_keys
                        } else {
                            &self.handshake_keys
                        };
                        let Some(keys) = keys else {
                            // Either the keys have been discarded, or they aren't available
                            // yet, in which case the packet is processed again later.
                            if matches!(self.state, State::Handshaking)
                                && matches!(level, Level::Handshake)
                                && self.undecryptable.len() < 8
                            {
                                self.undecryptable.push(ReceivedDatagram {
                                    remote: datagram.remote,
                                    ecn: datagram.ecn,
                                    full_size: datagram.full_size,
                                    data: packet.to_vec(),
                                });
                            }
                            continue;
                        };
                        packet::remove_header_protection(packet, header.pn_offset, &keys.rx.header)
                            .and_then(|(pn_len, truncated)| {
                                let packet_number = packet::decode_packet_number(
                                    largest_received,
                                    truncated,
                                    pn_len,
                                );
                                let payload = packet::decrypt(
                                    packet,
                                    header.pn_offset,
                                    pn_len,
                                    packet_number,
                                    &keys.rx.packet,
                                )
                                .ok()?;
                                Some((packet_number, payload))
                            })
                    }
                    Level::Application => {
                        // The server doesn't process 1-RTT packets until the client is
                        // authenticated.
                        let Some(keys) = self
                            .application_keys
                            .as_mut()
                            .filter(|_| handshake_finished)
                        else {
                            if matches!(self.state, State::Handshaking)
                                && self.undecryptable.len() < 8
                            {
                                self.undecryptable.push(ReceivedDatagram {
                                    remote: datagram.remote,
                                    ecn: datagram.ecn,
                                    full_size: datagram.full_size,
                                    data: packet.to_vec(),
                                });
                            }
                            // A packet with a short header is always the last of a datagram.
                            continue;
                        };
                        let unprotected = packet::remove_header_protection(
                            packet,
                            header.pn_offset,
                            &keys.rx_header,
                        );
                        let decrypted = if let Some((pn_len, truncated)) = unprotected {
                            let packet_number =
                                packet::decode_packet_number(largest_received, truncated, pn_len);
                            let key_phase = packet[0] & 0x04 != 0;
                            if key_phase == keys.key_phase {
                                packet::decrypt(
                                    packet,
                                    header.pn_offset,
                                    pn_len,
                                    packet_number,
                                    &keys.rx,
                                )
                                .ok()
                                .map(|payload| {
                                    if keys.rx_first_packet_number.is_none()
                                        && keys.previous_rx.is_some()
                                    {
                                        // The remote has started using the keys of a phase
                                        // initiated by the local endpoint. The packets that
                                        // it has sent before might still arrive.
                                        keys.previous_rx_discard = Some(
                                            now.saturating_add(3 * self.recovery.probe_timeout()),
                                        );
                                    }
                                    if keys
                                        .rx_first_packet_number
                                        .is_none_or(|first| packet_number < first)
                                    {
                                        keys.rx_first_packet_number = Some(packet_number);
                                    }
                                    (packet_number, payload)
                                })
                            } else if let Some(previous_rx) =
                                keys.previous_rx.as_ref().filter(|_| {
                                    keys.rx_first_packet_number
                                        .is_none_or(|first| packet_number < first)
                                })
                            {
                                // Packet sent before the latest key update.
                                packet::decrypt(
                                    packet,
                                    header.pn_offset,
                                    pn_len,
                                    packet_number,
                                    previous_rx,
                                )
                                .ok()
                                .map(|payload| (packet_number, payload))
                            } else {
                                // The remote has likely updated its keys.
                                packet::decrypt(
                                    packet,
                                    header.pn_offset,
                                    pn_len,
                                    packet_number,
                                    &keys.next_rx,
                                )
                                .ok()
                                .map(|payload| {
                                    keys.update();
                                    keys.rx_first_packet_number = Some(packet_number);
                                    keys.previous_rx_discard =
                                        Some(now.saturating_add(3 * self.recovery.probe_timeout()));
                                    (packet_number, payload)
                                })
                            }
                        } else {
                            None
                        };
                        if decrypted.is_none() {
                            // Either the packet has been corrupted or forged, or it is a
                            // stateless reset.
                            if let Some(token) = datagram.data.last_chunk::<16>()
                                && self.remote_cids.iter().any(|remote_cid| {
                                    remote_cid.reset_token.is_some_and(|expected| {
                                        expected
                                            .iter()
                                            .zip(token)
                                            .fold(0, |diff, (a, b)| diff | (a ^ b))
                                            == 0
                                    })
                                })
                            {
                                self.on_stateless_reset();
                                return Ok(());
                            }
                            keys.num_invalid += 1;
                            if keys.num_invalid > 1 << 36 {
                                return Err(TransportError {
                                    code: 0x0f,
                                    frame_type: 0,
                                    reason: "too many packets failed to authenticate",
                                });
                            }
                        }
                        decrypted
                    }
                };
                let Some((packet_number, payload)) = decrypted else {
                    continue;
                };

                let first_byte = datagram.data[packet_start];
                if first_byte & if first_byte & 0x80 != 0 { 0x0c } else { 0x18 } != 0 {
                    return Err(TransportError {
                        code: 0x0a,
                        frame_type: 0,
                        reason: "reserved bits of the packet header are set",
                    });
                }
                let space = &self.spaces[level.index()];
                if packet_number < space.received_floor || space.received.contains(packet_number) {
                    // Duplicate packet.
                    continue;
                }
                let payload = &datagram.data[packet_start..][payload];
                if payload.is_empty() {
                    return Err(TransportError {
                        code: 0x0a,
                        frame_type: 0,
                        reason: "packet without any frame",
                    });
                }

                // The packet is authentic.
                if !self.remote_seen {
                    // First packet received from the server, which is necessarily an initial
                    // packet. The server has chosen its connection identifier.
                    self.remote_seen = true;
                    self.remote_cids[0].cid = header.scid;
                }
                if !self.is_client && matches!(level, Level::Handshake) {
                    // Only someone that receives the datagrams sent to the address of the
                    // client is able to send handshake packets.
                    if self.initial_keys.is_some() {
                        self.discard_keys(now, Level::Initial);
                    }
                    if datagram.remote == self.path.remote {
                        self.path.validated = true;
                    }
                }

                let summary =
                    self.process_frames(now, level, datagram.remote, &header.dcid, payload)?;
                if summary.closed {
                    return Ok(());
                }

                // Remember that the packet has been received, and plan its acknowledgment.
                let space = &mut self.spaces[level.index()];
                space.received.insert(packet_number..packet_number + 1);
                if space.received.num_ranges() > 64
                    && let Some(first) = space.received.pop_first()
                {
                    space.received_floor = first.end;
                }
                let previous_largest = space.largest_received.map(|(largest, _)| largest);
                let is_largest = previous_largest.is_none_or(|largest| packet_number > largest);
                if is_largest {
                    space.largest_received = Some((packet_number, now));
                }
                match datagram.ecn {
                    Some(EcnCodepoint::Ect0) => space.ecn_counts[0] += 1,
                    Some(EcnCodepoint::Ect1) => space.ecn_counts[1] += 1,
                    Some(EcnCodepoint::Ce) => space.ecn_counts[2] += 1,
                    None => {}
                }
                if summary.ack_eliciting {
                    space.num_unacked += 1;
                    // Acknowledgments are sent immediately during the handshake, when a packet
                    // is likely missing, when the network signals a congestion, and for every
                    // second packet.
                    let immediate = !matches!(level, Level::Application)
                        || space.num_unacked >= 2
                        || previous_largest.is_some_and(|largest| packet_number != largest + 1)
                        || matches!(datagram.ecn, Some(EcnCodepoint::Ce));
                    let deadline = if immediate {
                        now
                    } else {
                        now + Duration::from_millis(25)
                    };
                    if space.ack_deadline.is_none_or(|current| deadline < current) {
                        space.ack_deadline = Some(deadline);
                    }
                }
                self.idle_deadline = now.saturating_add(self.idle_timeout());
                self.ack_eliciting_sent_since_receive = false;
                if let Some(interval) = self.keep_alive_interval {
                    self.keep_alive_deadline = Some(now.saturating_add(interval));
                }

                // The client has changed address.
                if datagram.remote != self.path.remote
                    && matches!(level, Level::Application)
                    && is_largest
                    && summary.non_probing
                {
                    if self.path.validated {
                        // The previous address is kept if its validation isn't finished.
                        self.fallback_remote.get_or_insert(self.path.remote);
                    }
                    if datagram.remote.ip() != self.path.remote.ip() {
                        self.recovery.on_path_change(now);
                    }
                    self.path = Path {
                        remote: datagram.remote,
                        validated: false,
                        bytes_received: u64::try_from(datagram.data.len()).unwrap_or(u64::MAX),
                        bytes_sent: 0,
                    };
                    self.challenge = Some(PathChallenge {
                        data: Vec::new(),
                        send_pending: true,
                        last_sent: None,
                        deadline: None,
                    });
                    self.switch_remote_cid();
                }

                // Give to the TLS handshake the messages that the packet contains.
                let space = &mut self.spaces[level.index()];
                let readable = space.crypto_recv.readable_len();
                if readable == 0 {
                    continue;
                }
                let mut messages = alloc::vec![0; readable];
                space.crypto_recv.read(&mut messages);
                self.tls.inject(level, &messages)?;
                queue.extend(self.process_tls_progress(now)?);
            }
        }

        Ok(())
    }

    /// Must be called after the TLS handshake has progressed. Updates the connection accordingly.
    ///
    /// Returns the packets that had been set aside in [`Connection::undecryptable`] and that must
    /// now be processed again.
    fn process_tls_progress(
        &mut self,
        now: Duration,
    ) -> Result<Vec<ReceivedDatagram>, TransportError> {
        let mut decryptable = Vec::new();

        for (space, level) in self
            .spaces
            .iter_mut()
            .zip([Level::Initial, Level::Handshake])
        {
            let output = core::mem::take(self.tls.output(level));
            space.crypto_send.write(&output);
        }

        if let Some(message) = self.tls.take_message_to_sign() {
            self.events.push_back(Event::SignatureNeeded {
                connection: self.id,
                message,
            });
        }

        if let Some(parameters) = self.tls.take_peer_transport_parameters() {
            let parameters = transport_parameters::decode(&parameters).ok_or(TransportError {
                code: 0x08,
                frame_type: 0,
                reason: "malformed transport parameters",
            })?;
            let remote_cid = Some(self.remote_cids[0].cid);
            let valid = if self.is_client {
                parameters.original_destination_connection_id == Some(self.original_dcid)
                    && parameters.initial_source_connection_id == remote_cid
                    && parameters.retry_source_connection_id == self.retry_scid
            } else {
                parameters.original_destination_connection_id.is_none()
                    && parameters.initial_source_connection_id == remote_cid
                    && parameters.retry_source_connection_id.is_none()
                    && parameters.stateless_reset_token.is_none()
                    && parameters.preferred_address.is_none()
            };
            if !valid {
                return Err(TransportError {
                    code: 0x08,
                    frame_type: 0,
                    reason: "invalid transport parameters",
                });
            }
            if let Some(token) = parameters.stateless_reset_token {
                self.remote_cids[0].reset_token = Some(token);
                self.routing_events
                    .push_back(RoutingEvent::ResetTokenAdded(token));
            }
            self.remote_max_data = parameters.initial_max_data;
            self.remote_max_streams = [
                parameters.initial_max_streams_bidi,
                parameters.initial_max_streams_uni,
            ];
            self.recovery
                .set_max_ack_delay(Duration::from_millis(parameters.max_ack_delay));
            self.remote_parameters = parameters;
        }

        if let Some(secrets) = self.tls.take_handshake_secrets() {
            let (tx, rx) = if self.is_client {
                (&secrets.client, &secrets.server)
            } else {
                (&secrets.server, &secrets.client)
            };
            self.handshake_keys = Some(KeyPair {
                tx: Keys {
                    packet: PacketKey::new(secrets.suite, tx),
                    header: HeaderKey::new(secrets.suite, tx),
                },
                rx: Keys {
                    packet: PacketKey::new(secrets.suite, rx),
                    header: HeaderKey::new(secrets.suite, rx),
                },
            });
            decryptable.append(&mut self.undecryptable);
        }

        if let Some(secrets) = self.tls.take_application_secrets() {
            let (tx, rx) = if self.is_client {
                (&secrets.client, &secrets.server)
            } else {
                (&secrets.server, &secrets.client)
            };
            let mut next_tx_secret = [0; 32];
            crypto::hkdf_expand_label(tx, b"quic ku", &[], &mut next_tx_secret);
            let mut next_rx = [0; 32];
            crypto::hkdf_expand_label(rx, b"quic ku", &[], &mut next_rx);
            let mut next_rx_secret = [0; 32];
            crypto::hkdf_expand_label(&next_rx, b"quic ku", &[], &mut next_rx_secret);
            self.application_keys = Some(ApplicationKeys {
                suite: secrets.suite,
                tx_header: HeaderKey::new(secrets.suite, tx),
                rx_header: HeaderKey::new(secrets.suite, rx),
                tx: PacketKey::new(secrets.suite, tx),
                rx: PacketKey::new(secrets.suite, rx),
                next_rx: PacketKey::new(secrets.suite, &next_rx),
                previous_rx: None,
                previous_rx_discard: None,
                next_tx_secret,
                next_rx_secret,
                key_phase: false,
                rx_first_packet_number: None,
                tx_first_packet_number: None,
                phase_acknowledged: false,
                update_requested: false,
                num_sent: 0,
                num_invalid: 0,
            });
        }

        if let (State::Handshaking, Some(remote_public_key)) =
            (&self.state, self.tls.peer_public_key())
        {
            // The handshake has just finished.
            self.events.push_back(Event::Connected {
                connection: self.id,
                incoming: !self.is_client,
                remote_public_key: *remote_public_key,
            });
            self.state = State::Established;
            if !self.is_client {
                // The client has necessarily finished the handshake as well.
                self.handshake_confirmed = true;
                self.handshake_done_pending = true;
                self.discard_keys(now, Level::Handshake);
            }
            self.issue_cids();
            decryptable.append(&mut self.undecryptable);
        }

        Ok(decryptable)
    }

    /// Processes the frames found in the payload of a packet.
    ///
    /// `remote` is the address that the packet has been received from, and `packet_dcid` the
    /// destination connection identifier of the packet.
    fn process_frames(
        &mut self,
        now: Duration,
        level: Level,
        remote: SocketAddr,
        packet_dcid: &Cid,
        mut payload: &[u8],
    ) -> Result<FramesSummary, TransportError> {
        let mut summary = FramesSummary {
            ack_eliciting: false,
            non_probing: false,
            closed: false,
        };

        while !payload.is_empty() {
            let (frame, rest) = frame::decode(payload).map_err(|error| TransportError {
                code: 0x07,
                frame_type: error.frame_type,
                reason: "malformed frame",
            })?;
            payload = rest;

            if !matches!(level, Level::Application)
                && !matches!(
                    frame,
                    Frame::Padding { .. }
                        | Frame::Ping
                        | Frame::Ack { .. }
                        | Frame::Crypto { .. }
                        | Frame::ConnectionClose {
                            frame_type: Some(_),
                            ..
                        }
                )
            {
                return Err(TransportError {
                    code: 0x0a,
                    frame_type: 0,
                    reason: "frame not allowed in this type of packet",
                });
            }
            summary.ack_eliciting |= !matches!(
                frame,
                Frame::Padding { .. } | Frame::Ack { .. } | Frame::ConnectionClose { .. }
            );
            summary.non_probing |= !matches!(
                frame,
                Frame::Padding { .. }
                    | Frame::PathChallenge(_)
                    | Frame::PathResponse(_)
                    | Frame::NewConnectionId { .. }
            );

            match frame {
                Frame::Padding { .. } | Frame::Ping => {}

                Frame::Ack { ranges, delay, ecn } => {
                    let ack_delay = if let Level::Application = level {
                        let exponent = u32::from(self.remote_parameters.ack_delay_exponent);
                        Duration::from_micros(if delay.leading_zeros() >= exponent {
                            delay << exponent
                        } else {
                            u64::MAX
                        })
                    } else {
                        Duration::ZERO
                    };
                    let mut acked = Vec::new();
                    let mut lost = Vec::new();
                    self.recovery
                        .on_ack_received(
                            now,
                            level,
                            ranges.ranges_descending(),
                            ack_delay,
                            ecn,
                            &mut acked,
                            &mut lost,
                        )
                        .map_err(|recovery::InvalidAck| TransportError {
                            code: 0x0a,
                            frame_type: 0x02,
                            reason: "acknowledgment of a packet that was never sent",
                        })?;
                    if let (Level::Application, Some(keys)) = (level, &mut self.application_keys)
                        && keys
                            .tx_first_packet_number
                            .is_some_and(|first| ranges.largest() >= first)
                    {
                        keys.phase_acknowledged = true;
                    }
                    if let Level::Application = level
                        && self.is_client
                        && !self.handshake_confirmed
                        && !acked.is_empty()
                    {
                        // The server can only acknowledge packets of this level if it has
                        // finished the handshake. Not waiting for the `HANDSHAKE_DONE` frame
                        // makes the client stop sending handshake packets earlier.
                        self.handshake_confirmed = true;
                        self.discard_keys(now, Level::Handshake);
                    }

                    for packet in acked {
                        for sent_frame in packet.frames {
                            match sent_frame {
                                SentFrame::Ack { largest } => {
                                    // The remote knows which packets have been received up to
                                    // `largest`, and no longer needs to be told about them.
                                    let space = &mut self.spaces[packet.level.index()];
                                    space.received.remove(0..largest + 1);
                                    space.received_floor = space.received_floor.max(largest + 1);
                                }
                                SentFrame::Crypto { range } => {
                                    self.spaces[packet.level.index()]
                                        .crypto_send
                                        .on_acked(range);
                                }
                                SentFrame::Stream { id, range, fin } => {
                                    let Some(send) = self
                                        .streams
                                        .get_mut(&id)
                                        .and_then(|stream| stream.send.as_mut())
                                    else {
                                        continue;
                                    };
                                    send.buffer.on_acked(range);
                                    if fin && send.fin.is_some() {
                                        send.fin = Some(FinState::Acked);
                                    }
                                    if send.write_blocked
                                        && send.buffer.len() < self.stream_send_buffer_size
                                    {
                                        send.write_blocked = false;
                                        self.events.push_back(Event::StreamWritable {
                                            connection: self.id,
                                            stream: StreamId(id),
                                        });
                                    }
                                    self.remove_stream_if_finished(id);
                                }
                                SentFrame::ResetStream { id } => {
                                    if let Some(reset) = self
                                        .streams
                                        .get_mut(&id)
                                        .and_then(|stream| stream.send.as_mut())
                                        .and_then(|send| send.reset.as_mut())
                                    {
                                        reset.acked = true;
                                        reset.pending = false;
                                    }
                                    self.remove_stream_if_finished(id);
                                }
                                _ => {}
                            }
                        }
                    }
                    self.on_packets_lost(lost);
                }

                Frame::Crypto { offset, data } => {
                    let space = &mut self.spaces[level.index()];
                    // Handshake messages are small. This check bounds the memory that the
                    // remote can make the local endpoint allocate.
                    let end = offset + u64::try_from(data.len()).unwrap_or_else(|_| unreachable!());
                    if end > space.crypto_recv.read_offset() + 65536 {
                        return Err(TransportError {
                            code: 0x0d,
                            frame_type: 0x06,
                            reason: "too much out-of-order handshake data",
                        });
                    }
                    space.crypto_recv.insert(offset, data);
                }

                Frame::NewToken { token } => {
                    if !self.is_client {
                        return Err(TransportError {
                            code: 0x0a,
                            frame_type: 0x07,
                            reason: "NEW_TOKEN frame sent by a client",
                        });
                    }
                    self.events.push_back(Event::AddressValidationToken {
                        connection: self.id,
                        token: token.to_vec(),
                    });
                }

                Frame::Stream {
                    stream_id,
                    offset,
                    data,
                    fin,
                } => {
                    if !self.prepare_stream(stream_id, 0x08)? {
                        continue;
                    }
                    let Some(recv) = self
                        .streams
                        .get_mut(&stream_id)
                        .and_then(|stream| stream.recv.as_mut())
                    else {
                        return Err(TransportError {
                            code: 0x05,
                            frame_type: 0x08,
                            reason: "data received on a send-only stream",
                        });
                    };
                    let end = offset + u64::try_from(data.len()).unwrap_or_else(|_| unreachable!());
                    if recv
                        .final_size
                        .is_some_and(|final_size| end > final_size || (fin && end != final_size))
                        || (fin && end < recv.highest)
                    {
                        return Err(TransportError {
                            code: 0x06,
                            frame_type: 0x08,
                            reason: "the final size of a stream has changed",
                        });
                    }
                    if end > recv.max_data {
                        return Err(TransportError {
                            code: 0x03,
                            frame_type: 0x08,
                            reason: "stream flow control limit exceeded",
                        });
                    }
                    // Whether reading the stream returns something else than
                    // `ReadOutcome::Blocked`.
                    let was_readable = !recv.user_done
                        && (recv.reset.is_some()
                            || recv.buffer.readable_len() != 0
                            || recv.final_size == Some(recv.buffer.read_offset()));
                    if end > recv.highest {
                        self.data_received += end - recv.highest;
                        recv.highest = end;
                    }
                    if fin {
                        recv.final_size = Some(end);
                        recv.max_data_pending = false;
                        recv.stop_pending = false;
                    }
                    if recv.stop.is_some() || recv.reset.is_some() {
                        // The data is discarded.
                        self.data_consumed += recv.highest - recv.consumed;
                        recv.consumed = recv.highest;
                    } else {
                        recv.buffer.insert(offset, data);
                        if !was_readable
                            && !recv.user_done
                            && (recv.reset.is_some()
                                || recv.buffer.readable_len() != 0
                                || recv.final_size == Some(recv.buffer.read_offset()))
                        {
                            self.events.push_back(Event::StreamReadable {
                                connection: self.id,
                                stream: StreamId(stream_id),
                            });
                        }
                    }
                    if self.data_received > self.local_max_data {
                        return Err(TransportError {
                            code: 0x03,
                            frame_type: 0x08,
                            reason: "connection flow control limit exceeded",
                        });
                    }
                    self.remove_stream_if_finished(stream_id);
                    self.update_local_max_data();
                }

                Frame::ResetStream {
                    stream_id,
                    error_code,
                    final_size,
                } => {
                    if !self.prepare_stream(stream_id, 0x04)? {
                        continue;
                    }
                    let Some(recv) = self
                        .streams
                        .get_mut(&stream_id)
                        .and_then(|stream| stream.recv.as_mut())
                    else {
                        return Err(TransportError {
                            code: 0x05,
                            frame_type: 0x04,
                            reason: "reset of a send-only stream",
                        });
                    };
                    if recv.final_size.is_some_and(|known| known != final_size)
                        || final_size < recv.highest
                    {
                        return Err(TransportError {
                            code: 0x06,
                            frame_type: 0x04,
                            reason: "the final size of a stream has changed",
                        });
                    }
                    if final_size > recv.max_data {
                        return Err(TransportError {
                            code: 0x03,
                            frame_type: 0x04,
                            reason: "stream flow control limit exceeded",
                        });
                    }
                    // Whether reading the stream returns something else than
                    // `ReadOutcome::Blocked`.
                    let was_readable = !recv.user_done
                        && (recv.reset.is_some()
                            || recv.buffer.readable_len() != 0
                            || recv.final_size == Some(recv.buffer.read_offset()));
                    self.data_received += final_size - recv.highest;
                    recv.highest = final_size;
                    recv.final_size = Some(final_size);
                    recv.max_data_pending = false;
                    recv.stop_pending = false;
                    // The reset is ignored if the user has already read the entire stream.
                    if recv.reset.is_none() && (!recv.user_done || recv.stop.is_some()) {
                        recv.reset = Some(error_code);
                        recv.buffer = RecvBuffer::new();
                        self.data_consumed += final_size - recv.consumed;
                        recv.consumed = final_size;
                        if !was_readable
                            && !recv.user_done
                            && (recv.reset.is_some()
                                || recv.buffer.readable_len() != 0
                                || recv.final_size == Some(recv.buffer.read_offset()))
                        {
                            self.events.push_back(Event::StreamReadable {
                                connection: self.id,
                                stream: StreamId(stream_id),
                            });
                        }
                    }
                    if self.data_received > self.local_max_data {
                        return Err(TransportError {
                            code: 0x03,
                            frame_type: 0x04,
                            reason: "connection flow control limit exceeded",
                        });
                    }
                    self.remove_stream_if_finished(stream_id);
                    self.update_local_max_data();
                }

                Frame::StopSending {
                    stream_id,
                    error_code,
                } => {
                    if !self.prepare_stream(stream_id, 0x05)? {
                        continue;
                    }
                    let Some(send) = self
                        .streams
                        .get_mut(&stream_id)
                        .and_then(|stream| stream.send.as_mut())
                    else {
                        return Err(TransportError {
                            code: 0x05,
                            frame_type: 0x05,
                            reason: "STOP_SENDING frame for a receive-only stream",
                        });
                    };
                    // Nothing to do if the stream has already been reset, or if the remote
                    // has already received everything.
                    if send.reset.is_none()
                        && !(send.fin == Some(FinState::Acked) && send.buffer.is_empty())
                    {
                        send.reset = Some(SendReset {
                            error_code,
                            final_size: send.buffer.sent_end(),
                            pending: true,
                            acked: false,
                        });
                        send.buffer = SendBuffer::new();
                        send.write_blocked = false;
                        self.control_queue.insert(stream_id);
                        self.events.push_back(Event::StreamStopped {
                            connection: self.id,
                            stream: StreamId(stream_id),
                            error_code,
                        });
                    }
                }

                Frame::MaxData(max) => {
                    if max > self.remote_max_data {
                        self.remote_max_data = max;
                        self.data_blocked_pending = false;
                        for (stream_id, stream) in &self.streams {
                            if stream
                                .send
                                .as_ref()
                                .is_some_and(|send| send.buffer.has_pending())
                            {
                                self.send_queue.insert(*stream_id);
                            }
                        }
                    }
                }

                Frame::MaxStreamData { stream_id, max } => {
                    if !self.prepare_stream(stream_id, 0x11)? {
                        continue;
                    }
                    let Some(send) = self
                        .streams
                        .get_mut(&stream_id)
                        .and_then(|stream| stream.send.as_mut())
                    else {
                        return Err(TransportError {
                            code: 0x05,
                            frame_type: 0x11,
                            reason: "MAX_STREAM_DATA frame for a receive-only stream",
                        });
                    };
                    if max > send.max_data {
                        send.max_data = max;
                        send.blocked_pending = false;
                        if send.buffer.has_pending() {
                            self.send_queue.insert(stream_id);
                        }
                    }
                }

                Frame::MaxStreams { bidirectional, max } => {
                    let direction = usize::from(!bidirectional);
                    if max > self.remote_max_streams[direction] {
                        self.remote_max_streams[direction] = max;
                        self.streams_blocked_pending[direction] = false;
                        if core::mem::replace(&mut self.open_blocked[direction], false) {
                            self.events.push_back(Event::StreamsAvailable {
                                connection: self.id,
                                bidirectional,
                            });
                        }
                    }
                }

                Frame::DataBlocked(_) | Frame::StreamsBlocked { .. } => {}

                Frame::StreamDataBlocked { stream_id, .. } => {
                    if self.prepare_stream(stream_id, 0x15)?
                        && self
                            .streams
                            .get(&stream_id)
                            .is_some_and(|stream| stream.recv.is_none())
                    {
                        return Err(TransportError {
                            code: 0x05,
                            frame_type: 0x15,
                            reason: "STREAM_DATA_BLOCKED frame for a send-only stream",
                        });
                    }
                }

                Frame::NewConnectionId {
                    sequence,
                    retire_prior_to,
                    cid,
                    reset_token,
                } => {
                    if self
                        .remote_cids
                        .iter()
                        .any(|existing| existing.cid.as_ref().is_empty())
                    {
                        return Err(TransportError {
                            code: 0x0a,
                            frame_type: 0x18,
                            reason: "NEW_CONNECTION_ID frame with zero-length identifiers in use",
                        });
                    }
                    if let Some(existing) = self
                        .remote_cids
                        .iter()
                        .find(|existing| existing.sequence == sequence || existing.cid == cid)
                    {
                        if existing.sequence != sequence
                            || existing.cid != cid
                            || existing
                                .reset_token
                                .is_some_and(|existing| existing != reset_token)
                        {
                            return Err(TransportError {
                                code: 0x0a,
                                frame_type: 0x18,
                                reason: "conflicting connection identifiers",
                            });
                        }
                    } else if sequence < self.remote_retire_prior_to {
                        // The identifier has already been retired.
                        if !self.retires_pending.contains(&sequence) {
                            self.retires_pending.push(sequence);
                        }
                    } else {
                        self.remote_cids.push(RemoteCid {
                            sequence,
                            cid,
                            reset_token: Some(reset_token),
                        });
                        self.routing_events
                            .push_back(RoutingEvent::ResetTokenAdded(reset_token));
                    }

                    if retire_prior_to > self.remote_retire_prior_to {
                        self.remote_retire_prior_to = retire_prior_to;
                        for retired in self
                            .remote_cids
                            .extract_if(.., |existing| existing.sequence < retire_prior_to)
                        {
                            self.retires_pending.push(retired.sequence);
                            if let Some(token) = retired.reset_token {
                                self.routing_events
                                    .push_back(RoutingEvent::ResetTokenRemoved(token));
                            }
                        }
                        // The frame necessarily provides an identifier that isn't retired.
                        if self.remote_cid_sequence < retire_prior_to {
                            self.remote_cid_sequence = self
                                .remote_cids
                                .iter()
                                .map(|existing| existing.sequence)
                                .min()
                                .unwrap_or_else(|| unreachable!());
                        }
                    }

                    // The first limit is the one in the transport parameters of the local
                    // endpoint. The second one protects against a remote that would make the
                    // local endpoint retire identifiers faster than it can notify of it.
                    if self.remote_cids.len() > 4 || self.retires_pending.len() > 64 {
                        return Err(TransportError {
                            code: 0x09,
                            frame_type: 0x18,
                            reason: "too many connection identifiers",
                        });
                    }
                }

                Frame::RetireConnectionId(sequence) => {
                    if sequence >= self.next_local_cid_sequence {
                        return Err(TransportError {
                            code: 0x0a,
                            frame_type: 0x19,
                            reason: "retirement of a connection identifier that was never issued",
                        });
                    }
                    if let Some(position) = self
                        .local_cids
                        .iter()
                        .position(|(existing, _)| *existing == sequence)
                    {
                        let (_, cid) = self.local_cids.remove(position);
                        if cid == *packet_dcid {
                            return Err(TransportError {
                                code: 0x0a,
                                frame_type: 0x19,
                                reason: "retirement of the connection identifier of the packet",
                            });
                        }
                        self.new_cids_pending.retain(|pending| *pending != sequence);
                        self.routing_events.push_back(RoutingEvent::CidRemoved(cid));
                        self.issue_cids();
                    }
                }

                Frame::PathChallenge(data) => {
                    if self.path_responses.len() < 8 {
                        self.path_responses.push_back((remote, data));
                    }
                }

                Frame::PathResponse(data) => {
                    if let Some((_, full_size)) = self
                        .challenge
                        .as_ref()
                        .and_then(|challenge| challenge.data.iter().find(|(sent, _)| *sent == data))
                    {
                        self.path.validated = true;
                        if *full_size {
                            self.challenge = None;
                            self.fallback_remote = None;
                        } else {
                            // Only small datagrams are known to reach the remote. Now that
                            // what can be sent is no longer limited, the path is challenged
                            // again with a datagram of the maximum size.
                            self.challenge = Some(PathChallenge {
                                data: Vec::new(),
                                send_pending: true,
                                last_sent: None,
                                deadline: None,
                            });
                        }
                    }
                }

                Frame::HandshakeDone => {
                    if !self.is_client {
                        return Err(TransportError {
                            code: 0x0a,
                            frame_type: 0x1e,
                            reason: "HANDSHAKE_DONE frame sent by a client",
                        });
                    }
                    if !self.handshake_confirmed {
                        self.handshake_confirmed = true;
                        self.discard_keys(now, Level::Handshake);
                    }
                }

                Frame::ConnectionClose {
                    error_code,
                    frame_type,
                    reason,
                } => {
                    self.events.push_back(Event::ConnectionClosed {
                        connection: self.id,
                        reason: match frame_type {
                            None => CloseReason::ClosedByRemote {
                                error_code,
                                reason: reason.to_vec(),
                            },
                            // Error code used when the application closes the connection
                            // before the end of the handshake.
                            Some(_) if error_code == 0x0c => CloseReason::ClosedByRemote {
                                error_code: 0,
                                reason: Vec::new(),
                            },
                            Some(_) => CloseReason::RemoteError {
                                error_code,
                                reason: reason.to_vec(),
                            },
                        },
                    });
                    self.state = State::Draining {
                        deadline: Some(now.saturating_add(3 * self.recovery.probe_timeout())),
                    };
                    self.streams.clear();
                    summary.closed = true;
                    return Ok(summary);
                }
            }
        }

        Ok(summary)
    }

    /// Verifies that a frame can refer to the stream with the given identifier, and creates the
    /// stream if it has been opened by the remote and doesn't exist yet. `frame_type` is the
    /// type of the frame, for error reporting.
    ///
    /// Returns `true` if the stream now exists, and `false` if it has existed in the past and
    /// is now closed, in which case the frame must be ignored.
    fn prepare_stream(&mut self, stream_id: u64, frame_type: u64) -> Result<bool, TransportError> {
        let direction = usize::from(stream_id & 0b10 != 0);
        let index = stream_id >> 2;
        if (stream_id & 0b01 == 0) == self.is_client {
            if index >= self.next_local_stream[direction] {
                return Err(TransportError {
                    code: 0x05,
                    frame_type,
                    reason: "frame for a stream that hasn't been opened",
                });
            }
        } else {
            if index >= self.local_max_streams[direction] {
                return Err(TransportError {
                    code: 0x04,
                    frame_type,
                    reason: "too many streams opened",
                });
            }
            // Opening a stream implicitly opens all the streams of the same type with a lower
            // identifier.
            while self.next_remote_stream[direction] <= index {
                let new_id = (self.next_remote_stream[direction] << 2) | (stream_id & 0b11);
                self.next_remote_stream[direction] += 1;
                self.streams.insert(
                    new_id,
                    Stream {
                        send: (direction == 0).then(|| SendHalf {
                            buffer: SendBuffer::new(),
                            max_data: self.remote_parameters.initial_max_stream_data_bidi_local,
                            fin: None,
                            reset: None,
                            write_blocked: false,
                            blocked_pending: false,
                        }),
                        recv: Some(RecvHalf {
                            buffer: RecvBuffer::new(),
                            highest: 0,
                            max_data: self.stream_receive_window,
                            max_data_pending: false,
                            final_size: None,
                            reset: None,
                            stop: None,
                            stop_pending: false,
                            user_done: false,
                            consumed: 0,
                        }),
                    },
                );
                self.events.push_back(Event::StreamOpened {
                    connection: self.id,
                    stream: StreamId(new_id),
                });
            }
        }
        Ok(self.streams.contains_key(&stream_id))
    }

    /// Destroys the stream with the given identifier if nothing can happen on it anymore.
    fn remove_stream_if_finished(&mut self, stream_id: u64) {
        let Some(stream) = self.streams.get(&stream_id) else {
            return;
        };
        let send_finished = stream.send.as_ref().is_none_or(|send| {
            send.reset.as_ref().is_some_and(|reset| reset.acked)
                || (send.fin == Some(FinState::Acked) && send.buffer.is_empty())
        });
        let recv_finished = stream.recv.as_ref().is_none_or(|recv| {
            recv.user_done && (recv.reset.is_some() || recv.final_size.is_some())
        });
        if !send_finished || !recv_finished {
            return;
        }
        self.streams.remove(&stream_id);
        self.send_queue.remove(&stream_id);
        self.control_queue.remove(&stream_id);
        if (stream_id & 0b01 == 0) != self.is_client {
            // The remote is allowed to open another stream.
            let direction = usize::from(stream_id & 0b10 != 0);
            self.local_max_streams[direction] =
                (self.local_max_streams[direction] + 1).min(1 << 60);
            self.max_streams_pending[direction] = true;
        }
    }

    /// Increases the connection-level flow control limit of the remote if enough data has been
    /// consumed.
    fn update_local_max_data(&mut self) {
        let new_max = self
            .data_consumed
            .saturating_add(self.connection_receive_window)
            .min(varint::MAX);
        if new_max - self.local_max_data >= self.connection_receive_window / 2
            && new_max != self.local_max_data
        {
            self.local_max_data = new_max;
            self.max_data_pending = true;
        }
    }

    /// Issues new connection identifiers to the remote, up to the limit.
    fn issue_cids(&mut self) {
        let limit = usize::try_from(self.remote_parameters.active_connection_id_limit.min(4))
            .unwrap_or_else(|_| unreachable!());
        while self.local_cids.len() < limit {
            let mut cid = [0; LOCAL_CID_LEN];
            chacha20::rand_core::Rng::fill_bytes(&mut self.rng, &mut cid);
            let cid = Cid::new(&cid).unwrap_or_else(|| unreachable!());
            self.local_cids.push((self.next_local_cid_sequence, cid));
            self.new_cids_pending.push(self.next_local_cid_sequence);
            self.next_local_cid_sequence += 1;
            self.routing_events.push_back(RoutingEvent::CidAdded(cid));
        }
    }

    /// Starts using another connection identifier of the remote, if one is available, and
    /// retires the current one. Must be called when the network path changes, in order to
    /// prevent observers from linking the activity on the two paths.
    fn switch_remote_cid(&mut self) {
        let Some(next_sequence) = self
            .remote_cids
            .iter()
            .map(|remote_cid| remote_cid.sequence)
            .filter(|sequence| *sequence != self.remote_cid_sequence)
            .min()
        else {
            return;
        };
        for retired in self.remote_cids.extract_if(.., |remote_cid| {
            remote_cid.sequence == self.remote_cid_sequence
        }) {
            self.retires_pending.push(retired.sequence);
            if let Some(token) = retired.reset_token {
                self.routing_events
                    .push_back(RoutingEvent::ResetTokenRemoved(token));
            }
        }
        self.remote_cid_sequence = next_sequence;
    }

    /// Discards the keys of the initial or handshake level, alongside with everything specific
    /// to that level.
    ///
    /// # Panic
    ///
    /// Panics if `level` is [`Level::Application`].
    fn discard_keys(&mut self, now: Duration, level: Level) {
        match level {
            Level::Initial => self.initial_keys = None,
            Level::Handshake => self.handshake_keys = None,
            Level::Application => panic!(),
        }
        self.recovery.reset_space(now, level);
        let space = &mut self.spaces[level.index()];
        space.crypto_send = SendBuffer::new();
        space.crypto_recv = RecvBuffer::new();
        space.ack_deadline = None;
        space.num_probes = 0;
    }

    /// Must be called with the content of the packets that have been declared lost. Plans the
    /// retransmission of the frames that they contained.
    fn on_packets_lost(&mut self, lost: Vec<SentPacket>) {
        for packet in lost {
            for frame in packet.frames {
                match frame {
                    SentFrame::Ack { .. } => {}
                    SentFrame::Crypto { range } => {
                        self.spaces[packet.level.index()].crypto_send.on_lost(range);
                    }
                    SentFrame::Stream { id, range, fin } => {
                        if let Some(send) = self
                            .streams
                            .get_mut(&id)
                            .and_then(|stream| stream.send.as_mut())
                            .filter(|send| send.reset.is_none())
                        {
                            send.buffer.on_lost(range);
                            if fin && send.fin == Some(FinState::Sent) {
                                send.fin = Some(FinState::Pending);
                            }
                            self.send_queue.insert(id);
                        }
                    }
                    SentFrame::ResetStream { id } => {
                        if let Some(reset) = self
                            .streams
                            .get_mut(&id)
                            .and_then(|stream| stream.send.as_mut())
                            .and_then(|send| send.reset.as_mut())
                            .filter(|reset| !reset.acked)
                        {
                            reset.pending = true;
                            self.control_queue.insert(id);
                        }
                    }
                    SentFrame::StopSending { id } => {
                        if let Some(recv) = self
                            .streams
                            .get_mut(&id)
                            .and_then(|stream| stream.recv.as_mut())
                            .filter(|recv| recv.stop.is_some() && recv.final_size.is_none())
                        {
                            recv.stop_pending = true;
                            self.control_queue.insert(id);
                        }
                    }
                    SentFrame::MaxData => self.max_data_pending = true,
                    SentFrame::MaxStreamData { id } => {
                        if let Some(recv) = self
                            .streams
                            .get_mut(&id)
                            .and_then(|stream| stream.recv.as_mut())
                            .filter(|recv| recv.stop.is_none() && recv.final_size.is_none())
                        {
                            recv.max_data_pending = true;
                            self.control_queue.insert(id);
                        }
                    }
                    SentFrame::MaxStreams { direction } => {
                        self.max_streams_pending[direction] = true;
                    }
                    SentFrame::DataBlocked => self.data_blocked_pending = true,
                    SentFrame::StreamDataBlocked { id } => {
                        if let Some(send) = self
                            .streams
                            .get_mut(&id)
                            .and_then(|stream| stream.send.as_mut())
                            .filter(|send| send.reset.is_none())
                        {
                            send.blocked_pending = true;
                            self.control_queue.insert(id);
                        }
                    }
                    SentFrame::StreamsBlocked { direction } => {
                        self.streams_blocked_pending[direction] = true;
                    }
                    SentFrame::NewConnectionId { sequence } => {
                        if self
                            .local_cids
                            .iter()
                            .any(|(existing, _)| *existing == sequence)
                            && !self.new_cids_pending.contains(&sequence)
                        {
                            self.new_cids_pending.push(sequence);
                        }
                    }
                    SentFrame::RetireConnectionId { sequence } => {
                        if !self.retires_pending.contains(&sequence) {
                            self.retires_pending.push(sequence);
                        }
                    }
                    SentFrame::HandshakeDone => self.handshake_done_pending = true,
                    SentFrame::NewToken => self.new_token_pending = self.new_token.clone(),
                }
            }
        }
    }

    /// Returns the duration without receiving anything after which the connection is closed.
    fn idle_timeout(&self) -> Duration {
        let remote = Duration::from_millis(self.remote_parameters.max_idle_timeout);
        let timeout = if remote.is_zero() {
            self.max_idle_timeout
        } else {
            self.max_idle_timeout.min(remote)
        };
        timeout.max(3 * self.recovery.probe_timeout())
    }

    /// Informs the loss recovery of the state of the connection.
    fn update_recovery_status(&mut self, now: Duration) {
        self.recovery.set_status(
            now,
            recovery::Status {
                handshake_keys_available: self.handshake_keys.is_some(),
                handshake_confirmed: self.handshake_confirmed,
                amplification_limited: self.datagram_size_limit().is_none(),
                application_limited: self.application_limited,
            },
        );
    }

    /// Switches to [`State::Closing`], with the given content for the `CONNECTION_CLOSE` frame.
    fn start_closing(&mut self, error_code: u64, frame_type: Option<u64>, reason: Vec<u8>) {
        self.state = State::Closing {
            error_code,
            frame_type,
            reason,
            deadline: None,
            send_pending: true,
            num_received: 0,
        };
        self.streams.clear();
    }

    /// Returns the maximum size in bytes of the next datagram to send, or `None` if no datagram
    /// can be sent for now.
    fn datagram_size_limit(&self) -> Option<usize> {
        let Some(budget) = self.path.send_budget() else {
            return Some(self.max_datagram_size);
        };
        // The datagrams of the handshake are often padded to the maximum size, and are not
        // sent until this is possible.
        if !matches!(self.state, State::Established) {
            return (budget >= self.max_datagram_size).then_some(self.max_datagram_size);
        }
        // Once the handshake is finished, the address is not validated only if the remote has
        // changed address. What is necessary to challenge the new address once more is always
        // left available, as the connection would otherwise stay blocked if a challenge or
        // its answer is lost and the remote has nothing else to send.
        let remote_cid_len = self.remote_cid().as_ref().len();
        let budget = budget.saturating_sub(30 + remote_cid_len);
        // Size of the smallest packet that can be built.
        let minimum = 5 + remote_cid_len + 16 + MIN_PAYLOAD_LEN;
        (budget >= minimum).then_some(budget.min(self.max_datagram_size))
    }

    /// Returns the connection identifier of the remote to use as destination of packets.
    fn remote_cid(&self) -> Cid {
        let Some(remote_cid) = self
            .remote_cids
            .iter()
            .find(|remote_cid| remote_cid.sequence == self.remote_cid_sequence)
        else {
            // The identifier in use is never removed from the list.
            unreachable!()
        };
        remote_cid.cid
    }

    /// Allocates a packet number in the given space and appends the header of a packet to
    /// `buf`.
    ///
    /// # Panic
    ///
    /// Panics if `level` is [`Level::Application`] and the application keys aren't available.
    fn begin_packet(&mut self, buf: &mut Vec<u8>, level: Level) -> PendingPacket {
        let space = &mut self.spaces[level.index()];
        let packet_number = space.next_packet_number;
        space.next_packet_number += 1;
        let pn_len = packet::packet_number_len(packet_number, self.recovery.largest_acked(level));
        let remote_cid = self.remote_cid();
        let start = buf.len();
        let pn_offset = match level {
            Level::Initial => packet::encode_long_header(
                buf,
                PacketType::Initial,
                &remote_cid,
                &self.initial_scid,
                &self.initial_token,
                packet_number,
                pn_len,
            ),
            Level::Handshake => packet::encode_long_header(
                buf,
                PacketType::Handshake,
                &remote_cid,
                &self.initial_scid,
                &[],
                packet_number,
                pn_len,
            ),
            Level::Application => {
                let Some(keys) = &mut self.application_keys else {
                    panic!()
                };
                keys.tx_first_packet_number.get_or_insert(packet_number);
                keys.num_sent += 1;
                // The same key must not protect too many packets.
                keys.update_requested |= keys.num_sent >= 1 << 22;
                packet::encode_short_header(buf, &remote_cid, keys.key_phase, packet_number, pn_len)
            }
        };
        PendingPacket {
            level,
            start,
            pn_offset: pn_offset - start,
            pn_len,
            packet_number,
        }
    }

    /// Protects the given packets, which must be the entire content of `buf`, in order.
    fn seal_packets(&self, buf: &mut [u8], packets: &[PendingPacket]) {
        for (index, packet) in packets.iter().enumerate() {
            let end = packets.get(index + 1).map_or(buf.len(), |next| next.start);
            let (packet_key, header_key) = match packet.level {
                Level::Initial => {
                    let Some(keys) = &self.initial_keys else {
                        unreachable!()
                    };
                    (&keys.tx.packet, &keys.tx.header)
                }
                Level::Handshake => {
                    let Some(keys) = &self.handshake_keys else {
                        unreachable!()
                    };
                    (&keys.tx.packet, &keys.tx.header)
                }
                Level::Application => {
                    let Some(keys) = &self.application_keys else {
                        unreachable!()
                    };
                    (&keys.tx, &keys.tx_header)
                }
            };
            packet::seal(
                &mut buf[packet.start..end],
                packet.pn_offset,
                packet.pn_len,
                packet.packet_number,
                packet_key,
                header_key,
            );
        }
    }

    /// Returns the next datagram to send to the remote, if any.
    ///
    /// Must be called until it returns `None` after any other function of the connection has
    /// been called.
    pub fn next_datagram(&mut self, now: Duration) -> Option<Datagram> {
        self.last_now = now;
        let datagram = self.build_datagram(now);
        self.update_recovery_status(now);
        datagram
    }

    /// Implementation of [`Connection::next_datagram`].
    fn build_datagram(&mut self, now: Duration) -> Option<Datagram> {
        let datagram_size_limit = self.datagram_size_limit();
        let handshake_finished = self.tls.peer_public_key().is_some();

        match &mut self.state {
            State::Closed | State::Draining { .. } => return None,
            State::Closing {
                error_code,
                frame_type,
                reason,
                deadline,
                send_pending,
                ..
            } => {
                if !*send_pending {
                    return None;
                }
                *send_pending = false;
                deadline.get_or_insert(now.saturating_add(3 * self.recovery.probe_timeout()));
                datagram_size_limit?;
                let (error_code, frame_type, reason) =
                    (*error_code, *frame_type, core::mem::take(reason));

                // The frame is sent at every level that the remote might be able to read.
                let mut buf = Vec::with_capacity(self.max_datagram_size);
                let mut packets = Vec::with_capacity(3);
                for level in [Level::Initial, Level::Handshake, Level::Application] {
                    let has_keys = match level {
                        Level::Initial => self.initial_keys.is_some(),
                        Level::Handshake => self.handshake_keys.is_some(),
                        Level::Application => self.application_keys.is_some() && handshake_finished,
                    };
                    // The worst case of the size of a packet is 100 bytes plus the reason.
                    if !has_keys || buf.len() + 100 + reason.len().min(256) > self.max_datagram_size
                    {
                        continue;
                    }
                    packets.push(self.begin_packet(&mut buf, level));
                    // Errors at the application level can't be sent as such before the end of
                    // the handshake.
                    match (level, frame_type) {
                        (Level::Initial | Level::Handshake, None) => Frame::ConnectionClose {
                            error_code: 0x0c,
                            frame_type: Some(0),
                            reason: &[],
                        },
                        _ => Frame::ConnectionClose {
                            error_code,
                            frame_type,
                            reason: &reason[..reason.len().min(256)],
                        },
                    }
                    .encode(&mut buf);
                    buf.extend_from_slice(&[0; 16]);
                }
                if let Some(Level::Initial) = packets.first().map(|packet| packet.level)
                    && buf.len() < 1200
                {
                    buf.truncate(buf.len() - 16);
                    buf.resize(1200, 0);
                }
                self.seal_packets(&mut buf, &packets);
                // The numbers of the packets must be known to the loss recovery, as the latter
                // otherwise considers that they haven't been sent.
                for packet in &packets {
                    self.recovery.on_packet_sent(
                        now,
                        packet.level,
                        packet.packet_number,
                        0,
                        false,
                        false,
                        false,
                        SentPacket {
                            level: packet.level,
                            frames: Vec::new(),
                        },
                    );
                }
                if let State::Closing {
                    reason: reason_field,
                    ..
                } = &mut self.state
                {
                    *reason_field = reason;
                }
                if packets.is_empty() {
                    return None;
                }
                if !self.path.validated {
                    self.path.bytes_sent = self
                        .path
                        .bytes_sent
                        .saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX));
                }
                return Some(Datagram {
                    remote_address: self.path.remote,
                    ecn: None,
                    payload: buf,
                });
            }
            State::Handshaking | State::Established => {}
        }

        let established = matches!(self.state, State::Established);

        // Answer to a `PATH_CHALLENGE` frame received from another address than the one of the
        // remote. The remote might be about to change address, or someone is replaying its
        // packets.
        if established
            && let Some(position) = self
                .path_responses
                .iter()
                .position(|(remote, _)| *remote != self.path.remote)
            && let Some((remote, data)) = self.path_responses.remove(position)
        {
            let mut buf = Vec::with_capacity(1200);
            let packet = self.begin_packet(&mut buf, Level::Application);
            Frame::PathResponse(data).encode(&mut buf);
            buf.resize(1200, 0);
            self.seal_packets(&mut buf, core::slice::from_ref(&packet));
            // The packet isn't sent on the path of the connection, and mustn't influence its
            // congestion control.
            self.recovery.on_packet_sent(
                now,
                Level::Application,
                packet.packet_number,
                0,
                false,
                false,
                false,
                SentPacket {
                    level: Level::Application,
                    frames: Vec::new(),
                },
            );
            return Some(Datagram {
                remote_address: remote,
                ecn: None,
                payload: buf,
            });
        }

        // Challenge of the new address of the remote. The frame is sent alone in its datagram,
        // as very little can generally be sent to an address that isn't validated, and several
        // challenges might be necessary if datagrams get lost.
        if let Some(budget) = self.path.send_budget()
            && established
            && self
                .challenge
                .as_ref()
                .is_some_and(|challenge| challenge.send_pending)
            && budget >= 30 + self.remote_cid().as_ref().len()
        {
            let mut data = [0; 8];
            chacha20::rand_core::Rng::fill_bytes(&mut self.rng, &mut data);
            let mut buf = Vec::with_capacity(1200);
            let packet = self.begin_packet(&mut buf, Level::Application);
            Frame::PathChallenge(data).encode(&mut buf);
            // The datagram should have the maximum size, in order to check that the path
            // lets large datagrams through, but this is rarely possible.
            let full_size = budget >= 1200;
            buf.resize(if full_size { 1200 } else { buf.len() + 16 }, 0);
            self.seal_packets(&mut buf, core::slice::from_ref(&packet));
            // Challenges have their own retransmission logic, and are small enough to not
            // matter for the congestion control.
            self.recovery.on_packet_sent(
                now,
                Level::Application,
                packet.packet_number,
                0,
                false,
                false,
                false,
                SentPacket {
                    level: Level::Application,
                    frames: Vec::new(),
                },
            );
            let probe_timeout = self.recovery.probe_timeout().max(Duration::from_secs(1));
            let Some(challenge) = &mut self.challenge else {
                unreachable!()
            };
            // Only the most recent challenges are remembered.
            if challenge.data.len() >= 4 {
                challenge.data.remove(0);
            }
            challenge.data.push((data, full_size));
            challenge.send_pending = false;
            challenge.last_sent = Some(now);
            challenge
                .deadline
                .get_or_insert(now.saturating_add(3 * probe_timeout));
            self.path.bytes_sent = self
                .path
                .bytes_sent
                .saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX));
            if !self.ack_eliciting_sent_since_receive {
                self.ack_eliciting_sent_since_receive = true;
                self.idle_deadline = now.saturating_add(self.idle_timeout());
            }
            return Some(Datagram {
                remote_address: self.path.remote,
                ecn: None,
                payload: buf,
            });
        }

        let max_datagram_size = datagram_size_limit?;

        // Initiate a key update if necessary and permitted.
        if let Some(keys) = &mut self.application_keys
            && keys.update_requested
            && keys.phase_acknowledged
            && self.handshake_confirmed
        {
            // The previous keys are kept until the remote starts using the new ones.
            keys.update();
            keys.previous_rx_discard = None;
        }

        let congestion_blocked =
            self.recovery.available_window() < u64::try_from(max_datagram_size).unwrap_or(u64::MAX);
        let remote_cid_len = self.remote_cid().as_ref().len();
        let mut buf = Vec::with_capacity(max_datagram_size);
        let mut packets = Vec::<PendingPacket>::with_capacity(3);
        // For each element in `packets`, what to pass to the loss recovery and whether the
        // packet is ack-eliciting.
        let mut sent_packets = Vec::<(SentPacket, bool)>::with_capacity(3);
        // `true` if the datagram must be padded to 1200 bytes.
        let mut pad = false;
        let mut payload = Vec::with_capacity(max_datagram_size);

        for level in [Level::Initial, Level::Handshake, Level::Application] {
            // Worst case of the size of the header of the packet.
            let header_len = match level {
                Level::Initial if self.initial_keys.is_some() => {
                    28 + remote_cid_len + LOCAL_CID_LEN + self.initial_token.len()
                }
                Level::Handshake if self.handshake_keys.is_some() => {
                    20 + remote_cid_len + LOCAL_CID_LEN
                }
                Level::Application if self.application_keys.is_some() && established => {
                    5 + remote_cid_len
                }
                _ => continue,
            };
            // Maximum size of the payload of the packet.
            let Some(budget) = max_datagram_size
                .checked_sub(buf.len() + header_len + 16)
                .filter(|budget| *budget >= MIN_PAYLOAD_LEN)
            else {
                break;
            };

            payload.clear();
            let mut frames = Vec::new();
            let space = &mut self.spaces[level.index()];

            // Acknowledge the packets of the remote. If the packet ends up containing nothing
            // else and no acknowledgment is due yet, it is not sent.
            let ack_due = space.ack_deadline.is_some_and(|deadline| deadline <= now);
            if space.ack_deadline.is_some()
                && let Some(newest) = space.received.last()
            {
                let delay = space
                    .largest_received
                    .map_or(Duration::ZERO, |(_, time)| now.saturating_sub(time));
                frame::encode_ack(
                    &mut payload,
                    &space.received,
                    // The delay is expressed in multiples of 8 microseconds.
                    u64::try_from(delay.as_micros() / 8)
                        .unwrap_or(varint::MAX)
                        .min(varint::MAX),
                    (space.ecn_counts != [0; 3]).then_some(space.ecn_counts),
                    // Some space is always left for the small frames of the path validation.
                    (budget - 24).min(256),
                );
                frames.push(SentFrame::Ack {
                    largest: newest.end - 1,
                });
            }
            let ack_len = payload.len();

            if !congestion_blocked || space.num_probes != 0 {
                // TLS handshake messages.
                while let Some(range) = budget
                    .checked_sub(payload.len() + 11)
                    .and_then(|max_len| space.crypto_send.next_pending(max_len, u64::MAX))
                {
                    payload.push(0x06);
                    varint::encode(range.start, &mut payload);
                    varint::encode(range.end - range.start, &mut payload);
                    space.crypto_send.send(range.clone(), &mut payload);
                    frames.push(SentFrame::Crypto { range });
                }

                if let Level::Application = level {
                    if self.handshake_done_pending
                        && push_frame(&mut payload, budget, &Frame::HandshakeDone)
                    {
                        self.handshake_done_pending = false;
                        frames.push(SentFrame::HandshakeDone);
                    }

                    // Path validation.
                    while let Some(position) = self
                        .path_responses
                        .iter()
                        .position(|(remote, _)| *remote == self.path.remote)
                    {
                        let frame = Frame::PathResponse(self.path_responses[position].1);
                        if !push_frame(&mut payload, budget, &frame) {
                            break;
                        }
                        self.path_responses.remove(position);
                        pad = true;
                    }
                    if let Some(challenge) = self.challenge.as_mut().filter(|c| c.send_pending) {
                        let mut data = [0; 8];
                        chacha20::rand_core::Rng::fill_bytes(&mut self.rng, &mut data);
                        if push_frame(&mut payload, budget, &Frame::PathChallenge(data)) {
                            // Only the most recent challenges are remembered.
                            if challenge.data.len() >= 4 {
                                challenge.data.remove(0);
                            }
                            challenge.data.push((data, max_datagram_size >= 1200));
                            challenge.send_pending = false;
                            challenge.last_sent = Some(now);
                            // The remote might be slower to reach through the new path than
                            // through the previous one, hence the minimum.
                            let probe_timeout =
                                self.recovery.probe_timeout().max(Duration::from_secs(1));
                            challenge
                                .deadline
                                .get_or_insert(now.saturating_add(3 * probe_timeout));
                            pad = true;
                        }
                    }

                    // Connection identifiers.
                    while let Some(sequence) = self.retires_pending.last().copied() {
                        if !push_frame(&mut payload, budget, &Frame::RetireConnectionId(sequence)) {
                            break;
                        }
                        self.retires_pending.pop();
                        frames.push(SentFrame::RetireConnectionId { sequence });
                    }
                    while let Some(sequence) = self.new_cids_pending.last().copied() {
                        let Some((_, cid)) = self
                            .local_cids
                            .iter()
                            .find(|(existing, _)| *existing == sequence)
                        else {
                            // The identifier is retired as soon as the remote asks to, and
                            // is never in the list of pending identifiers afterwards.
                            unreachable!()
                        };
                        let frame = Frame::NewConnectionId {
                            sequence,
                            retire_prior_to: 0,
                            cid: *cid,
                            reset_token: crypto::stateless_reset_token(
                                &self.reset_key,
                                cid.as_ref(),
                            ),
                        };
                        if !push_frame(&mut payload, budget, &frame) {
                            break;
                        }
                        self.new_cids_pending.pop();
                        frames.push(SentFrame::NewConnectionId { sequence });
                    }

                    // Flow control.
                    if self.max_data_pending
                        && push_frame(&mut payload, budget, &Frame::MaxData(self.local_max_data))
                    {
                        self.max_data_pending = false;
                        frames.push(SentFrame::MaxData);
                    }
                    if self.data_blocked_pending
                        && push_frame(
                            &mut payload,
                            budget,
                            &Frame::DataBlocked(self.remote_max_data),
                        )
                    {
                        self.data_blocked_pending = false;
                        frames.push(SentFrame::DataBlocked);
                    }
                    for direction in 0..2 {
                        if self.max_streams_pending[direction]
                            && push_frame(
                                &mut payload,
                                budget,
                                &Frame::MaxStreams {
                                    bidirectional: direction == 0,
                                    max: self.local_max_streams[direction],
                                },
                            )
                        {
                            self.max_streams_pending[direction] = false;
                            frames.push(SentFrame::MaxStreams { direction });
                        }
                        if self.streams_blocked_pending[direction]
                            && push_frame(
                                &mut payload,
                                budget,
                                &Frame::StreamsBlocked {
                                    bidirectional: direction == 0,
                                    limit: self.remote_max_streams[direction],
                                },
                            )
                        {
                            self.streams_blocked_pending[direction] = false;
                            frames.push(SentFrame::StreamsBlocked { direction });
                        }
                    }

                    // Frames about individual streams, other than their data.
                    while let Some(stream_id) = self.control_queue.first().copied() {
                        let Some(stream) = self.streams.get_mut(&stream_id) else {
                            self.control_queue.pop_first();
                            continue;
                        };
                        let mut all_sent = true;
                        if let Some(send) = &mut stream.send {
                            if let Some(reset) = send.reset.as_mut().filter(|r| r.pending) {
                                let frame = Frame::ResetStream {
                                    stream_id,
                                    error_code: reset.error_code,
                                    final_size: reset.final_size,
                                };
                                if push_frame(&mut payload, budget, &frame) {
                                    reset.pending = false;
                                    frames.push(SentFrame::ResetStream { id: stream_id });
                                } else {
                                    all_sent = false;
                                }
                            }
                            if send.blocked_pending {
                                let frame = Frame::StreamDataBlocked {
                                    stream_id,
                                    limit: send.max_data,
                                };
                                if send.reset.is_some() {
                                    send.blocked_pending = false;
                                } else if push_frame(&mut payload, budget, &frame) {
                                    send.blocked_pending = false;
                                    frames.push(SentFrame::StreamDataBlocked { id: stream_id });
                                } else {
                                    all_sent = false;
                                }
                            }
                        }
                        if let Some(recv) = &mut stream.recv {
                            if let Some(error_code) = recv.stop.filter(|_| recv.stop_pending) {
                                let frame = Frame::StopSending {
                                    stream_id,
                                    error_code,
                                };
                                if push_frame(&mut payload, budget, &frame) {
                                    recv.stop_pending = false;
                                    frames.push(SentFrame::StopSending { id: stream_id });
                                } else {
                                    all_sent = false;
                                }
                            }
                            if recv.max_data_pending {
                                let frame = Frame::MaxStreamData {
                                    stream_id,
                                    max: recv.max_data,
                                };
                                if push_frame(&mut payload, budget, &frame) {
                                    recv.max_data_pending = false;
                                    frames.push(SentFrame::MaxStreamData { id: stream_id });
                                } else {
                                    all_sent = false;
                                }
                            }
                        }
                        if !all_sent {
                            break;
                        }
                        self.control_queue.pop_first();
                    }

                    // Address validation token for future connections.
                    if let Some(token) = &self.new_token_pending
                        && push_frame(&mut payload, budget, &Frame::NewToken { token })
                    {
                        self.new_token = self.new_token_pending.take();
                        frames.push(SentFrame::NewToken);
                    }

                    // Data of the streams. Streams are served in turn.
                    for _ in 0..self.send_queue.len() {
                        let Some(stream_id) = self
                            .send_queue
                            .range(self.send_cursor..)
                            .next()
                            .or_else(|| self.send_queue.first())
                            .copied()
                        else {
                            break;
                        };
                        let Some(send) = self
                            .streams
                            .get_mut(&stream_id)
                            .and_then(|stream| stream.send.as_mut())
                            .filter(|send| send.reset.is_none())
                        else {
                            self.send_queue.remove(&stream_id);
                            continue;
                        };
                        // The header of a `STREAM` frame consists of its type, the identifier
                        // of the stream, an offset, and a length of two bytes.
                        let Some(max_len) =
                            budget.checked_sub(payload.len() + 11 + varint::encoded_len(stream_id))
                        else {
                            break;
                        };
                        let written = send.buffer.written();
                        let fin_pending = send.fin == Some(FinState::Pending);
                        let range = send.buffer.next_pending(
                            max_len.min(16383),
                            send.max_data.min(send.buffer.sent_end().saturating_add(
                                self.remote_max_data.saturating_sub(self.data_sent),
                            )),
                        );
                        let range = match range {
                            Some(range) => range,
                            None if fin_pending && !send.buffer.has_pending() => written..written,
                            None if max_len == 0 => break,
                            None => {
                                // Flow control prevents from sending more. The stream is put
                                // back in the queue when the remote raises a limit.
                                if send.buffer.sent_end() >= send.max_data {
                                    send.blocked_pending = true;
                                    self.control_queue.insert(stream_id);
                                } else {
                                    self.data_blocked_pending = true;
                                }
                                self.send_queue.remove(&stream_id);
                                continue;
                            }
                        };
                        self.send_cursor = stream_id + 1;
                        let fin = fin_pending && range.end == written;
                        let previous_sent_end = send.buffer.sent_end();
                        payload
                            .push(0x0a | u8::from(fin) | if range.start != 0 { 0x04 } else { 0 });
                        varint::encode(stream_id, &mut payload);
                        if range.start != 0 {
                            varint::encode(range.start, &mut payload);
                        }
                        varint::encode(range.end - range.start, &mut payload);
                        send.buffer.send(range.clone(), &mut payload);
                        self.data_sent += send.buffer.sent_end() - previous_sent_end;
                        if fin {
                            send.fin = Some(FinState::Sent);
                        }
                        if !send.buffer.has_pending() && send.fin != Some(FinState::Pending) {
                            self.send_queue.remove(&stream_id);
                        }
                        frames.push(SentFrame::Stream {
                            id: stream_id,
                            range,
                            fin,
                        });
                    }
                }

                // A `PING` frame makes the packet ack-eliciting if nothing else does.
                let ping_pending = matches!(level, Level::Application) && self.ping_pending;
                if (space.num_probes != 0 || ping_pending) && payload.len() == ack_len {
                    payload.push(0x01);
                }
                if matches!(level, Level::Application) && payload.len() != ack_len {
                    self.ping_pending = false;
                }
            }

            let ack_eliciting = payload.len() != ack_len;
            if payload.is_empty() || (!ack_eliciting && !ack_due) {
                continue;
            }
            if ack_len != 0 {
                space.ack_deadline = None;
                space.num_unacked = 0;
            }
            if ack_eliciting {
                space.num_probes = space.num_probes.saturating_sub(1);
            }

            let packet = self.begin_packet(&mut buf, level);
            // The header protection needs the packet number and the payload to be at least
            // 4 bytes in total. This is done by adding `PADDING` frames.
            if packet.pn_len + payload.len() < 4 {
                payload.resize(4 - packet.pn_len, 0);
            }
            buf.extend_from_slice(&payload);
            buf.extend_from_slice(&[0; 16]);
            pad |= matches!(level, Level::Initial) && (self.is_client || ack_eliciting);
            packets.push(packet);
            sent_packets.push((SentPacket { level, frames }, ack_eliciting));
        }

        if packets.is_empty() {
            // Nothing to send. If the congestion window isn't what prevents from sending, the
            // connection doesn't use its full window, which then mustn't grow.
            self.application_limited = !congestion_blocked;
            return None;
        }

        // Datagrams aren't padded if what can be sent is limited, in order to not waste the
        // little that can be sent.
        let padded = pad && buf.len() < 1200 && max_datagram_size >= 1200;
        if padded {
            buf.truncate(buf.len() - 16);
            buf.resize(1200, 0);
        }
        self.seal_packets(&mut buf, &packets);

        let ecn_marked = self.recovery.ecn_enabled()
            && packets
                .iter()
                .all(|packet| matches!(packet.level, Level::Application));
        let mut any_ack_eliciting = false;
        let mut handshake_packet_sent = false;
        let num_packets = packets.len();
        for (index, (packet, (sent_packet, ack_eliciting))) in
            packets.iter().zip(sent_packets).enumerate()
        {
            let end = packets.get(index + 1).map_or(buf.len(), |next| next.start);
            any_ack_eliciting |= ack_eliciting;
            handshake_packet_sent |= matches!(packet.level, Level::Handshake);
            self.recovery.on_packet_sent(
                now,
                packet.level,
                packet.packet_number,
                u64::try_from(end - packet.start).unwrap_or_else(|_| unreachable!()),
                ack_eliciting,
                ack_eliciting || (padded && index + 1 == num_packets),
                ecn_marked,
                sent_packet,
            );
        }

        // The client knows that the server has the handshake keys, and thus that it no longer
        // needs initial packets, once it sends a handshake packet.
        if self.is_client && handshake_packet_sent && self.initial_keys.is_some() {
            self.discard_keys(now, Level::Initial);
        }
        if !self.path.validated {
            self.path.bytes_sent = self
                .path
                .bytes_sent
                .saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX));
        }
        if any_ack_eliciting && !self.ack_eliciting_sent_since_receive {
            self.ack_eliciting_sent_since_receive = true;
            self.idle_deadline = now.saturating_add(self.idle_timeout());
        }

        Some(Datagram {
            remote_address: self.path.remote,
            ecn: ecn_marked.then_some(EcnCodepoint::Ect0),
            payload: buf,
        })
    }

    /// Returns the time when [`Connection::on_timeout`] must be called, if any.
    pub fn timeout(&self) -> Option<Duration> {
        match &self.state {
            State::Closed => None,
            State::Closing { deadline, .. } | State::Draining { deadline } => *deadline,
            State::Handshaking | State::Established => {
                let ack_deadline = self
                    .spaces
                    .iter()
                    .filter_map(|space| space.ack_deadline)
                    .min()
                    .filter(|_| self.datagram_size_limit().is_some());
                [
                    Some(self.idle_deadline),
                    self.recovery.timeout(),
                    ack_deadline,
                    self.keep_alive_deadline,
                    self.challenge.as_ref().and_then(|c| c.deadline),
                    self.challenge
                        .as_ref()
                        .and_then(|c| c.last_sent)
                        .map(|sent| sent.saturating_add(self.recovery.probe_timeout())),
                    self.application_keys
                        .as_ref()
                        .and_then(|keys| keys.previous_rx_discard),
                ]
                .into_iter()
                .flatten()
                .min()
            }
        }
    }

    /// Must be called when the time returned by [`Connection::timeout`] is reached. Has no
    /// effect if this time isn't reached yet.
    pub fn on_timeout(&mut self, now: Duration) {
        self.last_now = now;
        match &self.state {
            State::Closed => return,
            State::Closing { deadline, .. } | State::Draining { deadline } => {
                if deadline.is_some_and(|deadline| deadline <= now) {
                    self.state = State::Closed;
                }
                return;
            }
            State::Handshaking | State::Established => {}
        }

        if self.idle_deadline <= now {
            self.state = State::Closed;
            self.events.push_back(Event::ConnectionClosed {
                connection: self.id,
                reason: CloseReason::IdleTimeout,
            });
            return;
        }

        let mut lost = Vec::new();
        let probe_level = self.recovery.on_timeout(now, &mut lost);
        self.on_packets_lost(lost);
        match probe_level {
            Some(level @ (Level::Initial | Level::Handshake)) => {
                let space = &mut self.spaces[level.index()];
                space.num_probes = 1;
                space.crypto_send.retransmit_all();
            }
            Some(Level::Application) => {
                // The probes carry again the content of the oldest packets that the remote
                // hasn't acknowledged, as these packets are likely lost.
                self.spaces[2].num_probes = 2;
                let unacked = self
                    .recovery
                    .unacked_ascending(Level::Application)
                    .filter(|packet| {
                        packet
                            .frames
                            .iter()
                            .any(|frame| !matches!(frame, SentFrame::Ack { .. }))
                    })
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>();
                self.on_packets_lost(unacked);
            }
            None => {}
        }

        if let Some(keys) = &mut self.application_keys
            && keys.previous_rx_discard.is_some_and(|time| time <= now)
        {
            keys.previous_rx = None;
            keys.previous_rx_discard = None;
        }

        if self.keep_alive_deadline.is_some_and(|time| time <= now) {
            self.ping_pending = true;
            self.keep_alive_deadline = self
                .keep_alive_interval
                .map(|interval| now.saturating_add(interval));
        }

        if let Some(challenge) = &mut self.challenge {
            if challenge.deadline.is_some_and(|time| time <= now) {
                // The remote can't be reached at its new address, or large datagrams can't. A
                // client that challenges the address of its server has no other address to go
                // back to, and lets the idle timeout close the connection.
                self.challenge = None;
                if let Some(fallback_remote) = self.fallback_remote.take() {
                    if fallback_remote.ip() != self.path.remote.ip() {
                        self.recovery.on_path_change(now);
                    }
                    self.path = Path {
                        remote: fallback_remote,
                        validated: true,
                        bytes_received: 0,
                        bytes_sent: 0,
                    };
                }
            } else if challenge
                .last_sent
                .is_some_and(|sent| sent.saturating_add(self.recovery.probe_timeout()) <= now)
            {
                // The frame or its answer has likely been lost.
                challenge.last_sent = None;
                challenge.send_pending = true;
            }
        }

        self.update_recovery_status(now);
    }

    /// Closes the connection. `error_code` and `reason` are sent to the remote, unless the
    /// handshake isn't finished. Has no effect if the connection is already closed.
    pub fn close(&mut self, error_code: u64, reason: &[u8]) {
        if self.is_alive() {
            self.start_closing(error_code.min(varint::MAX), None, reason.to_vec());
        }
    }

    /// Opens a stream. Returns `None` if the handshake isn't finished, if the connection is
    /// closed, or if the remote doesn't allow more streams to be opened at the moment.
    pub fn open_stream(&mut self, bidirectional: bool) -> Option<StreamId> {
        if !self.is_established() {
            return None;
        }
        let direction = usize::from(!bidirectional);
        let index = self.next_local_stream[direction];
        if index >= self.remote_max_streams[direction] {
            self.open_blocked[direction] = true;
            self.streams_blocked_pending[direction] = true;
            return None;
        }
        self.next_local_stream[direction] += 1;
        let stream_id =
            (index << 2) | if bidirectional { 0b00 } else { 0b10 } | u64::from(!self.is_client);
        self.streams.insert(
            stream_id,
            Stream {
                send: Some(SendHalf {
                    buffer: SendBuffer::new(),
                    max_data: if bidirectional {
                        self.remote_parameters.initial_max_stream_data_bidi_remote
                    } else {
                        self.remote_parameters.initial_max_stream_data_uni
                    },
                    fin: None,
                    reset: None,
                    write_blocked: false,
                    blocked_pending: false,
                }),
                recv: bidirectional.then(|| RecvHalf {
                    buffer: RecvBuffer::new(),
                    highest: 0,
                    max_data: self.stream_receive_window,
                    max_data_pending: false,
                    final_size: None,
                    reset: None,
                    stop: None,
                    stop_pending: false,
                    user_done: false,
                    consumed: 0,
                }),
            },
        );
        Some(StreamId(stream_id))
    }

    /// Returns `true` if data can still be written on the given stream.
    pub fn stream_is_writable(&self, stream: StreamId) -> bool {
        self.streams
            .get(&stream.0)
            .and_then(|stream| stream.send.as_ref())
            .is_some_and(|send| send.fin.is_none() && send.reset.is_none())
    }

    /// Returns `true` if the receiving side of the given stream exists and the user hasn't been
    /// informed of its termination yet.
    pub fn stream_is_readable(&self, stream: StreamId) -> bool {
        self.streams
            .get(&stream.0)
            .and_then(|stream| stream.recv.as_ref())
            .is_some_and(|recv| !recv.user_done)
    }

    /// Returns the number of bytes that [`Connection::stream_write`] currently accepts.
    pub fn stream_write_capacity(&self, stream: StreamId) -> usize {
        self.streams
            .get(&stream.0)
            .and_then(|stream| stream.send.as_ref())
            .filter(|send| send.fin.is_none() && send.reset.is_none())
            .map_or(0, |send| {
                self.stream_send_buffer_size
                    .saturating_sub(send.buffer.len())
            })
    }

    /// Queues data for sending on the given stream. Returns the number of bytes that have been
    /// accepted, which is 0 if the stream isn't writable.
    pub fn stream_write(&mut self, stream: StreamId, data: &[u8]) -> usize {
        let Some(send) = self
            .streams
            .get_mut(&stream.0)
            .and_then(|stream| stream.send.as_mut())
            .filter(|send| send.fin.is_none() && send.reset.is_none())
        else {
            return 0;
        };
        let len = data.len().min(
            self.stream_send_buffer_size
                .saturating_sub(send.buffer.len()),
        );
        send.buffer.write(&data[..len]);
        send.write_blocked |= len < data.len();
        if len != 0 {
            self.send_queue.insert(stream.0);
        }
        len
    }

    /// Marks the end of the given stream. Has no effect if the stream isn't writable.
    pub fn stream_finish(&mut self, stream: StreamId) {
        if let Some(send) = self
            .streams
            .get_mut(&stream.0)
            .and_then(|stream| stream.send.as_mut())
            .filter(|send| send.fin.is_none() && send.reset.is_none())
        {
            send.fin = Some(FinState::Pending);
            send.write_blocked = false;
            self.send_queue.insert(stream.0);
        }
    }

    /// Abruptly terminates the sending side of the given stream. Has no effect if the stream
    /// isn't writable.
    pub fn stream_reset(&mut self, stream: StreamId, error_code: u64) {
        if let Some(send) = self
            .streams
            .get_mut(&stream.0)
            .and_then(|stream| stream.send.as_mut())
            .filter(|send| send.fin.is_none() && send.reset.is_none())
        {
            send.reset = Some(SendReset {
                error_code: error_code.min(varint::MAX),
                final_size: send.buffer.sent_end(),
                pending: true,
                acked: false,
            });
            send.buffer = SendBuffer::new();
            send.write_blocked = false;
            self.send_queue.remove(&stream.0);
            self.control_queue.insert(stream.0);
        }
    }

    /// Reads data from the given stream. Returns [`ReadOutcome::Blocked`] if the stream isn't
    /// readable.
    pub fn stream_read(&mut self, stream: StreamId, out: &mut [u8]) -> ReadOutcome {
        let Some(recv) = self
            .streams
            .get_mut(&stream.0)
            .and_then(|stream| stream.recv.as_mut())
            .filter(|recv| !recv.user_done)
        else {
            return ReadOutcome::Blocked;
        };

        if let Some(error_code) = recv.reset {
            recv.user_done = true;
            self.remove_stream_if_finished(stream.0);
            return ReadOutcome::Reset { error_code };
        }

        let available = recv.buffer.readable_len();
        if available != 0 {
            let len = recv.buffer.read(out);
            let len_u64 = u64::try_from(len).unwrap_or_else(|_| unreachable!());
            recv.consumed += len_u64;
            self.data_consumed += len_u64;
            // Let the remote send more once half of the window has been consumed.
            let new_max = recv
                .buffer
                .read_offset()
                .saturating_add(self.stream_receive_window)
                .min(varint::MAX);
            if recv.final_size.is_none()
                && new_max - recv.max_data >= self.stream_receive_window / 2
                && new_max != recv.max_data
            {
                recv.max_data = new_max;
                recv.max_data_pending = true;
                self.control_queue.insert(stream.0);
            }
            self.update_local_max_data();
            return ReadOutcome::Data(len);
        }

        if recv.final_size == Some(recv.buffer.read_offset()) {
            recv.user_done = true;
            self.remove_stream_if_finished(stream.0);
            return ReadOutcome::Finished;
        }
        ReadOutcome::Blocked
    }

    /// Indicates to the remote that the data of the given stream is no longer of interest. The
    /// data received and not read yet is discarded. Has no effect if the stream isn't readable.
    pub fn stream_stop(&mut self, stream: StreamId, error_code: u64) {
        let Some(recv) = self
            .streams
            .get_mut(&stream.0)
            .and_then(|stream| stream.recv.as_mut())
            .filter(|recv| !recv.user_done)
        else {
            return;
        };
        recv.user_done = true;
        recv.stop = Some(error_code.min(varint::MAX));
        recv.buffer = RecvBuffer::new();
        recv.max_data_pending = false;
        self.data_consumed += recv.highest - recv.consumed;
        recv.consumed = recv.highest;
        // The remote doesn't need to be told if it has already sent everything.
        if recv.final_size.is_none() {
            recv.stop_pending = true;
            self.control_queue.insert(stream.0);
        }
        self.remove_stream_if_finished(stream.0);
        self.update_local_max_data();
    }

    /// Asks for the keys that protect packets to be replaced as soon as the protocol permits
    /// it.
    pub fn request_key_update(&mut self) {
        if let Some(keys) = &mut self.application_keys {
            keys.update_requested = true;
        }
    }

    /// Must be called when the address that the local endpoint sends from has changed. Has no
    /// effect if the handshake isn't confirmed.
    pub fn on_local_address_changed(&mut self) {
        if !self.is_established() || !self.handshake_confirmed {
            return;
        }
        self.switch_remote_cid();
        self.recovery.on_path_change(self.last_now);
        self.challenge = Some(PathChallenge {
            data: Vec::new(),
            send_pending: true,
            last_sent: None,
            deadline: None,
        });
    }
}

/// Offsets of a packet whose content has been written to a buffer and that isn't protected
/// yet.
struct PendingPacket {
    /// Space of the packet.
    level: Level,
    /// Offset of the start of the packet within the buffer.
    start: usize,
    /// Offset of the packet number within the packet.
    pn_offset: usize,
    /// Length in bytes of the encoded packet number.
    pn_len: usize,
    /// Number of the packet.
    packet_number: u64,
}

/// Appends the given frame to `payload`, unless the size of `payload` would exceed `budget`.
/// Returns `true` if the frame has been appended.
fn push_frame(payload: &mut Vec<u8>, budget: usize, frame: &Frame) -> bool {
    let len_before = payload.len();
    frame.encode(payload);
    if payload.len() > budget {
        payload.truncate(len_before);
        return false;
    }
    true
}

/// Returns the transport parameters to send to the remote.
///
/// `local_cid` is the first connection identifier of the local endpoint. `server` must be
/// `Some` if the local endpoint is the server, in which case it contains the destination
/// connection identifier of the very first initial packet sent by the client, the source
/// connection identifier of the retry packet if any, and the stateless reset token of
/// `local_cid`.
fn local_transport_parameters(
    config: &Config,
    local_cid: Cid,
    server: Option<(Cid, Option<Cid>, [u8; 16])>,
) -> TransportParameters {
    let stream_receive_window = config.stream_receive_window.min(varint::MAX);
    TransportParameters {
        original_destination_connection_id: server.map(|(original_dcid, _, _)| original_dcid),
        // Zero would mean that there is no timeout.
        max_idle_timeout: u64::try_from(config.max_idle_timeout.as_millis())
            .unwrap_or(varint::MAX)
            .clamp(1, varint::MAX),
        stateless_reset_token: server.map(|(_, _, token)| token),
        initial_max_data: config.connection_receive_window.min(varint::MAX),
        initial_max_stream_data_bidi_local: stream_receive_window,
        initial_max_stream_data_bidi_remote: stream_receive_window,
        initial_max_stream_data_uni: stream_receive_window,
        initial_max_streams_bidi: config.max_incoming_bidirectional_streams.min(1 << 60),
        initial_max_streams_uni: config.max_incoming_unidirectional_streams.min(1 << 60),
        // Number of connection identifiers of the remote that the local endpoint stores.
        active_connection_id_limit: 4,
        initial_source_connection_id: Some(local_cid),
        retry_source_connection_id: server.and_then(|(_, retry_scid, _)| retry_scid),
        ..TransportParameters::default()
    }
}
