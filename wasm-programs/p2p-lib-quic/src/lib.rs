//! Implementation of the QUIC protocol, as defined by RFC 9000, RFC 9001, and RFC 9002.
//!
//! This library doesn't perform any I/O, doesn't read any clock, and doesn't generate any
//! randomness by itself. The user is responsible for sending and receiving UDP datagrams, for
//! providing the current time, and for providing a seed of randomness.
//!
//! # Identities
//!
//! This library is designed for peer-to-peer usages. Every endpoint is identified by an Ed25519
//! public key rather than by a domain name and a X.509 certificate. During the TLS handshake of
//! each connection, the two endpoints always authenticate to each other by proving that they
//! own the private key that corresponds to their public key, using the raw public keys of
//! RFC 7250. Connecting to an endpoint that authenticates with a X.509 certificate, such as a
//! typical HTTP/3 server, isn't supported.
//!
//! This library never has access to the private key of the local endpoint. It instead asks the user
//! to sign a message once per connection, by generating an [`Event::SignatureNeeded`].
//!
//! # Usage
//!
//! Create an [`Endpoint`] with [`Endpoint::new`]. An [`Endpoint`] corresponds to one UDP socket,
//! and holds any number of connections. Connections are either created with
//! [`Endpoint::connect`], or initiated by other endpoints.
//!
//! The user is then expected to:
//!
//! - Call [`Endpoint::inject_datagram`] whenever a UDP datagram is received.
//! - Call [`Endpoint::next_datagram`] and send the datagrams that it returns, until it returns
//!   [`NextDatagram::Idle`]. This must be done after [`Endpoint::connect`],
//!   [`Endpoint::connection_mut`], [`Endpoint::inject_datagram`], or
//!   [`Endpoint::inject_signature`] has been called, and when the time indicated by
//!   [`NextDatagram::Idle`] is reached.
//! - Call [`Endpoint::next_event`] until it returns `None`, in order to know what happened.
//! - Call [`Endpoint::inject_signature`] in response to each [`Event::SignatureNeeded`].
//!
//! Connections and streams are designated by [`ConnectionId`]s and [`StreamId`]s. Use
//! [`Endpoint::connection_mut`] in order to interact with a connection. The operations that
//! are available depend on the state of the connection, and for this reason are found on the
//! [`Handshaking`], [`Established`], [`SendStream`], and [`ReceiveStream`] types.
//!
//! The time is represented as a [`Duration`] elapsed since an arbitrary moment in the past that
//! never changes. The clock must be monotonic.
//!
//! # Limitations
//!
//! The following optional parts of QUIC are not implemented: session resumption and 0-RTT,
//! discovery of the maximum datagram size supported by the path (datagrams are never larger
//! than 1200 bytes), and usage of the preferred address of a server.
//!
//! The TLS handshake only supports the X25519 key exchange, Ed25519 signatures, and the
//! `TLS_AES_128_GCM_SHA256` and `TLS_CHACHA20_POLY1305_SHA256` cipher suites.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::{
    collections::{BTreeSet, VecDeque},
    vec::Vec,
};
use core::{fmt, net::SocketAddr, time::Duration};

mod connection;
mod crypto;
mod frame;
mod packet;
mod range_set;
mod recovery;
mod stream;
mod tests;
mod tls;
mod transport_parameters;
mod varint;

/// Length in bytes of the connection identifiers issued by the local endpoint.
const LOCAL_CID_LEN: usize = 8;

/// Configuration of an [`Endpoint`].
#[derive(Clone)]
pub struct Config {
    /// Ed25519 public key that identifies the local endpoint towards the other endpoints. The user
    /// must be able to sign messages with the corresponding private key.
    pub public_key: [u8; 32],
    /// Seed of the random number generator of the endpoint. Must be unpredictable, and must be
    /// different every time an endpoint is created.
    pub randomness_seed: [u8; 32],
    /// List of application protocols that the local endpoint supports, by decreasing
    /// preference. See RFC 7301. Each connection uses the first protocol of the list of the
    /// endpoint that has received the connection that the other endpoint supports as well.
    ///
    /// Must not be empty, and each protocol must be between 1 and 255 bytes.
    pub protocols: Vec<Vec<u8>>,
    /// If `false`, connections initiated by other endpoints are refused.
    pub accept_incoming: bool,
    /// If `true`, other endpoints must prove that they can receive datagrams at their address
    /// before the local endpoint allocates any resource for their incoming connection, at the
    /// cost of one additional round-trip.
    pub validate_incoming_addresses: bool,
    /// Connections are closed if nothing is received from their remote for this duration.
    ///
    /// The duration that is actually used is shorter if the remote asks for a shorter one, and
    /// is never shorter than a few times the time that the remote takes to acknowledge what it
    /// receives.
    pub max_idle_timeout: Duration,
    /// If `Some`, the local endpoint makes sure that the remote of each connection sends
    /// something at least this often, in order to prevent the connection from being closed for
    /// being idle. Must not be zero.
    pub keep_alive_interval: Option<Duration>,
    /// Maximum number of bidirectional streams that the remote of each connection can have open
    /// at the same time.
    pub max_incoming_bidirectional_streams: u64,
    /// Maximum number of unidirectional streams that the remote of each connection can have
    /// open at the same time.
    pub max_incoming_unidirectional_streams: u64,
    /// Maximum number of bytes received on each stream that the endpoint buffers until they
    /// are read with [`ReceiveStream::read`].
    pub stream_receive_window: u64,
    /// Maximum number of bytes received on all the streams of a connection combined that the
    /// endpoint buffers until they are read with [`ReceiveStream::read`].
    pub connection_receive_window: u64,
    /// Maximum number of bytes written with [`SendStream::write`] on each stream that the
    /// endpoint buffers until the remote acknowledges them.
    pub stream_send_buffer_size: usize,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The seed is left out, as it must remain secret.
        f.debug_struct("Config")
            .field("public_key", &self.public_key)
            .field("protocols", &self.protocols)
            .field("accept_incoming", &self.accept_incoming)
            .field(
                "validate_incoming_addresses",
                &self.validate_incoming_addresses,
            )
            .field("max_idle_timeout", &self.max_idle_timeout)
            .field("keep_alive_interval", &self.keep_alive_interval)
            .field(
                "max_incoming_bidirectional_streams",
                &self.max_incoming_bidirectional_streams,
            )
            .field(
                "max_incoming_unidirectional_streams",
                &self.max_incoming_unidirectional_streams,
            )
            .field("stream_receive_window", &self.stream_receive_window)
            .field("connection_receive_window", &self.connection_receive_window)
            .field("stream_send_buffer_size", &self.stream_send_buffer_size)
            .finish_non_exhaustive()
    }
}

/// Identifier of a connection of an [`Endpoint`].
///
/// Identifiers are never reused, even after a connection has been closed.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(u64);

/// Identifier of a stream within a connection.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(u64);

impl StreamId {
    /// Returns `true` if data can be sent in both directions on the stream, and `false` if only
    /// the endpoint that has opened the stream can send data on it.
    #[inline]
    pub fn is_bidirectional(self) -> bool {
        self.0 & 0b10 == 0
    }

    /// Returns `true` if the stream has been opened by the endpoint that has initiated the
    /// connection, and `false` if it has been opened by the endpoint that has received it.
    #[inline]
    pub fn is_opened_by_initiator(self) -> bool {
        self.0 & 0b01 == 0
    }
}

impl fmt::Debug for StreamId {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

/// Explicit congestion notification marking of an IP packet. See RFC 3168.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum EcnCodepoint {
    /// `ECT(0)`. The IP packet has the bits `10`.
    Ect0,
    /// `ECT(1)`. The IP packet has the bits `01`.
    Ect1,
    /// `CE`. The IP packet has the bits `11`.
    Ce,
}

/// Event that happened on an [`Endpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The handshake of a connection can't continue until the user signs a message with the private
    /// key that corresponds to [`Config::public_key`], then calls [`Endpoint::inject_signature`].
    ///
    /// This can take some time, but the handshake fails if it takes too long. Generated at most once
    /// per connection. The connection might be one that has been initiated by a remote and that no
    /// other event has reported yet.
    SignatureNeeded {
        /// Connection in question.
        connection: ConnectionId,
        /// Message to sign.
        message: Vec<u8>,
    },
    /// The handshake of a connection has finished. The remote is now authenticated, and streams
    /// can be opened.
    ///
    /// If `incoming` is `true`, no event has reported the [`ConnectionId`] before, except for
    /// [`Event::SignatureNeeded`].
    Connected {
        /// Connection in question.
        connection: ConnectionId,
        /// `true` if the connection has been initiated by the remote. `false` if it has been
        /// created with [`Endpoint::connect`].
        incoming: bool,
        /// Ed25519 public key of the remote.
        remote_public_key: [u8; 32],
    },
    /// A connection has been closed for a reason other than [`Handshaking::close`] or
    /// [`Established::close`] being called. The [`ConnectionId`] is no longer valid.
    ConnectionClosed {
        /// Connection in question.
        connection: ConnectionId,
        /// Why the connection has been closed.
        reason: CloseReason,
    },
    /// The remote has opened a stream.
    StreamOpened {
        /// Connection in question.
        connection: ConnectionId,
        /// Stream that has been opened.
        stream: StreamId,
    },
    /// [`ReceiveStream::read`] would no longer return [`ReadOutcome::Blocked`].
    ///
    /// This event isn't generated again until everything that is available on the stream has
    /// been read.
    StreamReadable {
        /// Connection in question.
        connection: ConnectionId,
        /// Stream that can be read.
        stream: StreamId,
    },
    /// [`SendStream::write`] would no longer return 0.
    ///
    /// This event is generated only after [`SendStream::write`] has accepted less data than
    /// what it has been passed.
    StreamWritable {
        /// Connection in question.
        connection: ConnectionId,
        /// Stream that can be written.
        stream: StreamId,
    },
    /// The remote has indicated that it is no longer interested in the data sent on a stream.
    /// The sending side of the stream is now closed, as if [`SendStream::reset`] had been
    /// called.
    StreamStopped {
        /// Connection in question.
        connection: ConnectionId,
        /// Stream in question.
        stream: StreamId,
        /// Error code chosen by the remote.
        error_code: u64,
    },
    /// The remote has allowed more streams to be opened, after [`Established::open_bidirectional_stream`]
    /// or [`Established::open_unidirectional_stream`] has returned `None`.
    StreamsAvailable {
        /// Connection in question.
        connection: ConnectionId,
        /// `true` if more bidirectional streams can be opened, `false` if more unidirectional
        /// streams can be opened.
        bidirectional: bool,
    },
    /// The remote has provided a token that can be passed to [`Endpoint::connect`] when
    /// connecting to the same address again in the future, in order to avoid the round-trip
    /// that the remote might otherwise require in order to validate the address of the local
    /// endpoint.
    AddressValidationToken {
        /// Connection in question.
        connection: ConnectionId,
        /// The token.
        token: Vec<u8>,
    },
}

/// Reason why a connection has been closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// The remote has closed the connection.
    ClosedByRemote {
        /// Error code chosen by the application on the remote. Always 0 if the connection has
        /// been closed before the end of the handshake.
        error_code: u64,
        /// Explanation chosen by the application on the remote.
        reason: Vec<u8>,
    },
    /// The remote has closed the connection because it has detected an error, for example
    /// because it considers that the local endpoint has violated the protocol.
    RemoteError {
        /// QUIC transport error code. See section 20.1 of RFC 9000. Values between `0x100` and
        /// `0x1ff` are TLS alerts.
        error_code: u64,
        /// Explanation sent by the remote. Not necessarily valid UTF-8.
        reason: Vec<u8>,
    },
    /// The local endpoint has closed the connection because it has detected an error, for
    /// example because the remote has violated the protocol or has failed to authenticate.
    LocalError {
        /// QUIC transport error code. See section 20.1 of RFC 9000. Values between `0x100` and
        /// `0x1ff` are TLS alerts.
        error_code: u64,
        /// Explanation that has been sent to the remote.
        reason: &'static str,
    },
    /// Nothing has been received from the remote for too long.
    IdleTimeout,
    /// The remote has indicated that it doesn't know about this connection, most likely because
    /// it has restarted.
    StatelessReset,
    /// The remote doesn't support the version 1 of QUIC.
    UnsupportedVersion,
}

/// Outcome of [`ReceiveStream::read`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ReadOutcome {
    /// The given number of bytes have been copied to the start of the buffer. Never zero unless
    /// the buffer is empty.
    Data(usize),
    /// No data is available at the moment. A [`Event::StreamReadable`] event will be generated
    /// once this changes.
    Blocked,
    /// The remote has finished the stream, and all its data has been read. The receiving side
    /// of the stream is now closed.
    Finished,
    /// The remote has abruptly terminated the stream. The receiving side of the stream is now
    /// closed.
    Reset {
        /// Error code chosen by the remote.
        error_code: u64,
    },
}

/// UDP datagram that must be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    /// Address to send the datagram to.
    pub remote_address: SocketAddr,
    /// Explicit congestion notification marking that the IP packet should have. Leaving the
    /// packet unmarked is always acceptable.
    pub ecn: Option<EcnCodepoint>,
    /// Payload of the datagram.
    pub payload: Vec<u8>,
}

/// Outcome of [`Endpoint::next_datagram`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextDatagram {
    /// The datagram must be sent, after which [`Endpoint::next_datagram`] must be called again.
    Send(Datagram),
    /// There is nothing to send for now.
    Idle {
        /// Time when [`Endpoint::next_datagram`] must be called again even if nothing else
        /// happens in the meantime, if any. Always superior to the time that has been passed
        /// to [`Endpoint::next_datagram`].
        wake_up: Option<Duration>,
    },
}

/// Error returned by [`Endpoint::new`] if the [`Config`] is invalid.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// [`Config::protocols`] is empty.
    NoProtocol,
    /// One of the protocols of [`Config::protocols`] is empty or longer than 255 bytes.
    InvalidProtocolLength,
    /// [`Config::keep_alive_interval`] is zero.
    ZeroKeepAliveInterval,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::NoProtocol => write!(f, "no application protocol"),
            ConfigError::InvalidProtocolLength => {
                write!(f, "application protocol empty or longer than 255 bytes")
            }
            ConfigError::ZeroKeepAliveInterval => write!(f, "keep-alive interval of zero"),
        }
    }
}

impl core::error::Error for ConfigError {}

/// Collection of QUIC connections that share the same UDP socket.
///
/// See [the crate-level documentation](crate) for an overview.
pub struct Endpoint {
    /// Configuration passed at initialization.
    config: Config,
    /// Source of randomness of the endpoint.
    rng: chacha20::ChaCha20Rng,
    /// Key from which stateless reset tokens are derived.
    reset_key: [u8; 32],
    /// Key that encrypts address validation tokens.
    token_key: chacha20poly1305::ChaCha20Poly1305,
    /// All the connections, including the ones that the user doesn't know about or thinks are
    /// closed.
    connections: hashbrown::HashMap<ConnectionId, ConnectionEntry, fnv::FnvBuildHasher>,
    /// Identifier of the next connection.
    next_connection_id: u64,
    /// Connection that the packets with a given destination connection identifier are for.
    cids: hashbrown::HashMap<packet::Cid, ConnectionId, SipHasherBuild>,
    /// Connection that is closed when a datagram that can't be attributed to a connection ends
    /// with a given token.
    reset_tokens: hashbrown::HashMap<[u8; 16], ConnectionId, SipHasherBuild>,
    /// Value of [`ConnectionEntry::timer`] of each connection where it is `Some`.
    timers: BTreeSet<(Duration, ConnectionId)>,
    /// Connections whose [`ConnectionEntry::in_send_queue`] is `true`.
    send_queue: VecDeque<ConnectionId>,
    /// Connections whose [`ConnectionEntry::in_event_queue`] is `true`.
    event_queue: VecDeque<ConnectionId>,
    /// Datagrams to send that don't belong to any connection.
    stateless_datagrams: VecDeque<Datagram>,
}

/// See [`Endpoint::connections`].
struct ConnectionEntry {
    /// State machine of the connection.
    connection: connection::Connection,
    /// Time when [`connection::Connection::on_timeout`] must be called, if any.
    timer: Option<Duration>,
    /// `true` if the connection might have datagrams to send.
    in_send_queue: bool,
    /// `true` if the connection might have events to report.
    in_event_queue: bool,
    /// `true` if the user knows about the connection and hasn't been told that it is closed.
    visible: bool,
    /// Keys of [`Endpoint::cids`] whose value is this connection.
    cids: Vec<packet::Cid>,
    /// Keys of [`Endpoint::reset_tokens`] whose value is this connection.
    reset_tokens: Vec<[u8; 16]>,
}

/// Builds SipHash hashers with a key specific to the endpoint, for hash maps whose keys are
/// chosen by other endpoints.
#[derive(Clone)]
struct SipHasherBuild([u8; 16]);

impl core::hash::BuildHasher for SipHasherBuild {
    type Hasher = siphasher::sip::SipHasher13;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        siphasher::sip::SipHasher13::new_with_key(&self.0)
    }
}

impl Endpoint {
    /// Initializes a new endpoint without any connection.
    pub fn new(config: Config) -> Result<Self, ConfigError> {
        if config.protocols.is_empty() {
            return Err(ConfigError::NoProtocol);
        }
        if config
            .protocols
            .iter()
            .any(|protocol| protocol.is_empty() || protocol.len() > 255)
        {
            return Err(ConfigError::InvalidProtocolLength);
        }
        if config
            .keep_alive_interval
            .is_some_and(|interval| interval.is_zero())
        {
            return Err(ConfigError::ZeroKeepAliveInterval);
        }

        let mut rng = <chacha20::ChaCha20Rng as chacha20::rand_core::SeedableRng>::from_seed(
            config.randomness_seed,
        );
        let mut reset_key = [0; 32];
        chacha20::rand_core::Rng::fill_bytes(&mut rng, &mut reset_key);
        let mut token_key = [0; 32];
        chacha20::rand_core::Rng::fill_bytes(&mut rng, &mut token_key);
        let mut cids_key = [0; 16];
        chacha20::rand_core::Rng::fill_bytes(&mut rng, &mut cids_key);
        let mut reset_tokens_key = [0; 16];
        chacha20::rand_core::Rng::fill_bytes(&mut rng, &mut reset_tokens_key);

        Ok(Endpoint {
            config,
            rng,
            reset_key,
            token_key: chacha20poly1305::KeyInit::new(&token_key.into()),
            connections: hashbrown::HashMap::with_hasher(fnv::FnvBuildHasher::default()),
            next_connection_id: 0,
            cids: hashbrown::HashMap::with_hasher(SipHasherBuild(cids_key)),
            reset_tokens: hashbrown::HashMap::with_hasher(SipHasherBuild(reset_tokens_key)),
            timers: BTreeSet::new(),
            send_queue: VecDeque::new(),
            event_queue: VecDeque::new(),
            stateless_datagrams: VecDeque::new(),
        })
    }

    /// Returns the value of [`Config::public_key`].
    #[inline]
    pub fn public_key(&self) -> &[u8; 32] {
        &self.config.public_key
    }

    /// Starts connecting to the endpoint at the given address.
    ///
    /// If `expected_public_key` is `Some`, the connection fails if the Ed25519 public key of
    /// the remote isn't the given one.
    ///
    /// `address_validation_token` can contain a token previously provided by the same remote
    /// through [`Event::AddressValidationToken`], or be empty. Tokens longer than 1024 bytes
    /// are ignored.
    ///
    /// Either [`Event::Connected`] or [`Event::ConnectionClosed`] is later generated.
    pub fn connect(
        &mut self,
        now: Duration,
        remote_address: SocketAddr,
        expected_public_key: Option<[u8; 32]>,
        address_validation_token: &[u8],
    ) -> ConnectionId {
        let id = ConnectionId(self.next_connection_id);
        self.next_connection_id += 1;
        let mut seed = [0; 32];
        chacha20::rand_core::Rng::fill_bytes(&mut self.rng, &mut seed);
        let connection = connection::Connection::new_client(
            id,
            now,
            &self.config,
            seed,
            self.reset_key,
            remote_address,
            expected_public_key,
            address_validation_token.to_vec(),
        );
        self.connections.insert(
            id,
            ConnectionEntry {
                connection,
                timer: None,
                in_send_queue: false,
                in_event_queue: false,
                visible: true,
                cids: Vec::new(),
                reset_tokens: Vec::new(),
            },
        );
        self.update_connection(id, true, true);
        id
    }

    /// Gives access to the connection with the given identifier.
    ///
    /// Returns `None` if the identifier is invalid, or if the connection is closed, in which
    /// case a [`Event::ConnectionClosed`] is going to be returned by [`Endpoint::next_event`].
    pub fn connection_mut(&mut self, id: ConnectionId) -> Option<ConnectionMut<'_>> {
        // Whatever the user does with the connection likely leads to datagrams being sent.
        let entry = self.connections.get_mut(&id)?;
        if !entry.visible || !entry.connection.is_alive() {
            return None;
        }
        if !core::mem::replace(&mut entry.in_send_queue, true) {
            self.send_queue.push_back(id);
        }
        Some(if entry.connection.is_established() {
            ConnectionMut::Established(Established { entry })
        } else {
            ConnectionMut::Handshaking(Handshaking { entry })
        })
    }

    /// Processes a UDP datagram that has been received.
    ///
    /// `remote_address` is the source address of the datagram. `ecn` is the explicit
    /// congestion notification marking of the IP packet that contained the datagram, or `None`
    /// if it isn't marked or if this information isn't available.
    pub fn inject_datagram(
        &mut self,
        now: Duration,
        remote_address: SocketAddr,
        ecn: Option<EcnCodepoint>,
        payload: &[u8],
    ) {
        let Some(header) = packet::decode_header(payload, LOCAL_CID_LEN) else {
            return;
        };

        if let Some(id) = self.cids.get(&header.dcid).copied() {
            let Some(entry) = self.connections.get_mut(&id) else {
                unreachable!()
            };
            entry
                .connection
                .inject_datagram(now, remote_address, ecn, payload.to_vec());
            self.update_connection(id, true, true);
            return;
        }

        // A stateless reset is designed to look like a packet with a short header, and its
        // destination connection identifier is random.
        if let Some(id) = payload
            .last_chunk::<16>()
            .and_then(|token| self.reset_tokens.get(token))
            .copied()
        {
            let Some(entry) = self.connections.get_mut(&id) else {
                unreachable!()
            };
            entry.connection.on_stateless_reset();
            self.update_connection(id, true, true);
            return;
        }

        // The datagram doesn't belong to any connection. Bound the number of datagrams that
        // are sent in response.
        if self.stateless_datagrams.len() >= 64 {
            return;
        }

        match header.ty {
            packet::PacketType::Short => {
                // The remote thinks that a connection exists. Tell it that it doesn't. The
                // response must be smaller than the datagram, in order to prevent two
                // endpoints from answering each other forever, and at least 21 bytes.
                let len = (payload.len() - 1).min(40);
                if len < 21 {
                    return;
                }
                let mut reset = alloc::vec![0; len];
                chacha20::rand_core::Rng::fill_bytes(&mut self.rng, &mut reset);
                reset[0] = 0x40 | (reset[0] & 0x3f);
                reset[len - 16..].copy_from_slice(&crypto::stateless_reset_token(
                    &self.reset_key,
                    header.dcid.as_ref(),
                ));
                self.stateless_datagrams.push_back(Datagram {
                    remote_address,
                    ecn: None,
                    payload: reset,
                });
            }

            packet::PacketType::UnsupportedVersion => {
                // Tell the remote which versions are supported. Small datagrams are ignored,
                // as they can't contain a valid attempt to connect.
                if !self.config.accept_incoming || payload.len() < 1200 {
                    return;
                }
                let mut random = [0; 1];
                chacha20::rand_core::Rng::fill_bytes(&mut self.rng, &mut random);
                let mut negotiation = Vec::with_capacity(64);
                negotiation.push(0x80 | random[0]);
                negotiation.extend_from_slice(&[0; 4]);
                // Connection identifiers are never longer than 20 bytes.
                negotiation.push(
                    u8::try_from(header.scid.as_ref().len()).unwrap_or_else(|_| unreachable!()),
                );
                negotiation.extend_from_slice(header.scid.as_ref());
                negotiation.push(
                    u8::try_from(header.dcid.as_ref().len()).unwrap_or_else(|_| unreachable!()),
                );
                negotiation.extend_from_slice(header.dcid.as_ref());
                negotiation.extend_from_slice(&[0, 0, 0, 1]);
                self.stateless_datagrams.push_back(Datagram {
                    remote_address,
                    ecn: None,
                    payload: negotiation,
                });
            }

            packet::PacketType::Initial => {
                // Attempt to connect. The first datagram of a connection is always at least
                // 1200 bytes, and its destination connection identifier at least 8 bytes.
                if !self.config.accept_incoming
                    || payload.len() < 1200
                    || header.dcid.as_ref().len() < 8
                {
                    return;
                }

                // The address of the remote, as authenticated by address validation tokens.
                let mut token_address = Vec::with_capacity(18);
                match remote_address.ip() {
                    core::net::IpAddr::V4(ip) => token_address.extend_from_slice(&ip.octets()),
                    core::net::IpAddr::V6(ip) => token_address.extend_from_slice(&ip.octets()),
                }
                let now_millis = u64::try_from(now.as_millis()).unwrap_or(u64::MAX);

                // An address validation token consists of a nonce followed with an encrypted
                // and authenticated payload. The payload consists of the time when the token
                // has been issued, followed with, if the token has been sent in a retry
                // packet, the destination connection identifier of the packet that the retry
                // packet was a response to. Tokens sent in retry packets are bound to the port
                // of the remote and expire quickly.
                let mut original_dcid = None;
                let mut address_validated = false;
                if let Some((nonce, encrypted)) =
                    payload[header.token.clone()].split_first_chunk::<12>()
                    && let Some(tag_offset) = encrypted.len().checked_sub(16)
                {
                    let tag = <[u8; 16]>::try_from(&encrypted[tag_offset..])
                        .unwrap_or_else(|_| unreachable!());
                    for with_port in [false, true] {
                        if with_port {
                            token_address.extend_from_slice(&remote_address.port().to_be_bytes());
                        }
                        let mut plaintext = encrypted[..tag_offset].to_vec();
                        if chacha20poly1305::aead::AeadInOut::decrypt_inout_detached(
                            &self.token_key,
                            &(*nonce).into(),
                            &token_address,
                            plaintext.as_mut_slice().into(),
                            &tag.into(),
                        )
                        .is_err()
                        {
                            continue;
                        }
                        let Some((issued, retry_dcid)) = plaintext.split_first_chunk::<8>() else {
                            continue;
                        };
                        let age = now_millis.saturating_sub(u64::from_be_bytes(*issued));
                        if with_port && age <= 30_000 {
                            original_dcid = packet::Cid::new(retry_dcid);
                            address_validated = original_dcid.is_some();
                        } else if !with_port && age <= 24 * 3600 * 1000 {
                            address_validated = true;
                        }
                    }
                    token_address.truncate(token_address.len() - 2);
                }

                if self.config.validate_incoming_addresses && !address_validated {
                    // Ask the remote to try again with a token that proves that it receives
                    // what is sent to its address.
                    let mut random = [0; 1 + LOCAL_CID_LEN + 12];
                    chacha20::rand_core::Rng::fill_bytes(&mut self.rng, &mut random);
                    let (first_byte, random) = random.split_at(1);
                    let (retry_scid, nonce) = random.split_at(LOCAL_CID_LEN);
                    let nonce = <[u8; 12]>::try_from(nonce).unwrap_or_else(|_| unreachable!());

                    let mut token = Vec::with_capacity(64);
                    token.extend_from_slice(&now_millis.to_be_bytes());
                    token.extend_from_slice(header.dcid.as_ref());
                    token_address.extend_from_slice(&remote_address.port().to_be_bytes());
                    let Ok(tag) = chacha20poly1305::aead::AeadInOut::encrypt_inout_detached(
                        &self.token_key,
                        &nonce.into(),
                        &token_address,
                        token.as_mut_slice().into(),
                    ) else {
                        // Encryption only fails if the message is gigabytes long.
                        unreachable!()
                    };

                    let mut retry = Vec::with_capacity(128);
                    retry.push(0xf0 | (first_byte[0] & 0x0f));
                    retry.extend_from_slice(&[0, 0, 0, 1]);
                    // Connection identifiers are never longer than 20 bytes.
                    retry.push(
                        u8::try_from(header.scid.as_ref().len()).unwrap_or_else(|_| unreachable!()),
                    );
                    retry.extend_from_slice(header.scid.as_ref());
                    retry.push(u8::try_from(retry_scid.len()).unwrap_or_else(|_| unreachable!()));
                    retry.extend_from_slice(retry_scid);
                    retry.extend_from_slice(&nonce);
                    retry.extend_from_slice(&token);
                    retry.extend_from_slice(&tag);
                    let integrity_tag = crypto::retry_integrity_tag(header.dcid.as_ref(), &retry);
                    retry.extend_from_slice(&integrity_tag);
                    self.stateless_datagrams.push_back(Datagram {
                        remote_address,
                        ecn: None,
                        payload: retry,
                    });
                    return;
                }

                let id = ConnectionId(self.next_connection_id);
                let mut random = [0; 32 + 12];
                chacha20::rand_core::Rng::fill_bytes(&mut self.rng, &mut random);
                let (seed, nonce) = random.split_at(32);
                let mut connection = connection::Connection::new_server(
                    id,
                    now,
                    &self.config,
                    <[u8; 32]>::try_from(seed).unwrap_or_else(|_| unreachable!()),
                    self.reset_key,
                    remote_address,
                    header.scid,
                    header.dcid,
                    original_dcid.unwrap_or(header.dcid),
                    original_dcid.is_some(),
                    address_validated,
                );

                // Token that the remote can use for its future connections.
                let nonce = <[u8; 12]>::try_from(nonce).unwrap_or_else(|_| unreachable!());
                let mut token = now_millis.to_be_bytes();
                let Ok(tag) = chacha20poly1305::aead::AeadInOut::encrypt_inout_detached(
                    &self.token_key,
                    &nonce.into(),
                    &token_address,
                    token.as_mut_slice().into(),
                ) else {
                    unreachable!()
                };
                let mut new_token = Vec::with_capacity(36);
                new_token.extend_from_slice(&nonce);
                new_token.extend_from_slice(&token);
                new_token.extend_from_slice(&tag);
                connection.set_new_token(new_token);

                connection.inject_datagram(now, remote_address, ecn, payload.to_vec());
                if !connection.has_received_packet() {
                    // The datagram isn't a valid attempt to connect.
                    return;
                }

                self.next_connection_id += 1;
                self.connections.insert(
                    id,
                    ConnectionEntry {
                        connection,
                        timer: None,
                        in_send_queue: false,
                        in_event_queue: false,
                        visible: false,
                        cids: Vec::from([header.dcid]),
                        reset_tokens: Vec::new(),
                    },
                );
                // Until the remote switches to the connection identifier chosen by the local
                // endpoint, its packets use the same one as in this first packet.
                self.cids.insert(header.dcid, id);
                self.update_connection(id, true, true);
            }

            packet::PacketType::VersionNegotiation
            | packet::PacketType::ZeroRtt
            | packet::PacketType::Handshake
            | packet::PacketType::Retry => {}
        }
    }

    /// Must be called after an [`Event::SignatureNeeded`] has been generated. `signature` is the
    /// Ed25519 signature, as defined in RFC 8032, of the message found in the event.
    ///
    /// Has no effect if the connection has been closed in the meantime, or if it isn't waiting for a
    /// signature. If the signature is invalid, the remote refuses the connection.
    pub fn inject_signature(&mut self, now: Duration, id: ConnectionId, signature: &[u8; 64]) {
        let Some(entry) = self.connections.get_mut(&id) else {
            return;
        };
        entry.connection.inject_signature(now, signature);
        self.update_connection(id, true, true);
    }

    /// Returns the next UDP datagram to send, or the time when the endpoint must be woken up
    /// if there is nothing to send.
    ///
    /// The time-related processing of the connections is also performed by this function.
    pub fn next_datagram(&mut self, now: Duration) -> NextDatagram {
        loop {
            // Process the timers that have expired. The timer of each connection is set again
            // once the connection has no more datagram to send, as some timers consist in
            // sending something.
            while let Some((_, id)) = self
                .timers
                .first()
                .copied()
                .filter(|(time, _)| *time <= now)
            {
                self.timers.pop_first();
                let Some(entry) = self.connections.get_mut(&id) else {
                    unreachable!()
                };
                entry.timer = None;
                entry.connection.on_timeout(now);
                if !core::mem::replace(&mut entry.in_send_queue, true) {
                    self.send_queue.push_back(id);
                }
            }

            if let Some(datagram) = self.stateless_datagrams.pop_front() {
                return NextDatagram::Send(datagram);
            }

            // The connections send one datagram each in turn.
            while let Some(id) = self.send_queue.pop_front() {
                let Some(entry) = self.connections.get_mut(&id) else {
                    unreachable!()
                };
                let datagram = entry.connection.next_datagram(now);
                if datagram.is_some() {
                    self.send_queue.push_back(id);
                } else {
                    entry.in_send_queue = false;
                }
                self.update_connection(id, true, false);
                if let Some(datagram) = datagram {
                    return NextDatagram::Send(datagram);
                }
            }

            // The timer of a connection can be set to a time in the past, in which case it must
            // be processed immediately.
            let wake_up = self.timers.first().map(|(time, _)| *time);
            if wake_up.is_none_or(|time| time > now) {
                return NextDatagram::Idle { wake_up };
            }
        }
    }

    /// Returns the next event that happened on the endpoint, if any.
    pub fn next_event(&mut self) -> Option<Event> {
        while let Some(id) = self.event_queue.front().copied() {
            let Some(entry) = self.connections.get_mut(&id) else {
                unreachable!()
            };
            let Some(event) = entry.connection.next_event() else {
                self.event_queue.pop_front();
                entry.in_event_queue = false;
                self.update_connection(id, false, false);
                continue;
            };
            match event {
                // Incoming connections are reported to the user once their handshake is
                // finished.
                Event::Connected { .. } => entry.visible = true,
                // Incoming connections aren't visible at this point.
                Event::SignatureNeeded { .. } => {
                    if !entry.connection.is_alive() {
                        continue;
                    }
                }
                Event::ConnectionClosed { .. } => {
                    if !core::mem::replace(&mut entry.visible, false) {
                        continue;
                    }
                }
                _ => {
                    if !entry.visible {
                        continue;
                    }
                }
            }
            return Some(event);
        }
        None
    }

    /// Must be called after anything has happened on the connection with the given identifier.
    /// Updates the state of the endpoint to match the one of the connection.
    ///
    /// `events` and `datagrams` indicate whether what has happened might have generated events
    /// and datagrams to send.
    fn update_connection(&mut self, id: ConnectionId, events: bool, datagrams: bool) {
        let Some(entry) = self.connections.get_mut(&id) else {
            unreachable!()
        };

        if events && !core::mem::replace(&mut entry.in_event_queue, true) {
            self.event_queue.push_back(id);
        }

        if entry.connection.is_closed() {
            // The connection is destroyed once the user has been informed.
            if let Some(timer) = entry.timer.take() {
                self.timers.remove(&(timer, id));
            }
            if entry.in_send_queue || entry.in_event_queue {
                return;
            }
            let Some(entry) = self.connections.remove(&id) else {
                unreachable!()
            };
            for cid in entry.cids {
                self.cids.remove(&cid);
            }
            for token in entry.reset_tokens {
                self.reset_tokens.remove(&token);
            }
            return;
        }

        if datagrams && !core::mem::replace(&mut entry.in_send_queue, true) {
            self.send_queue.push_back(id);
        }

        while let Some(event) = entry.connection.next_routing_event() {
            match event {
                connection::RoutingEvent::CidAdded(cid) => {
                    // In the extremely unlikely event that two connections generate the same
                    // identifier, packets continue to go to the first one.
                    if let hashbrown::hash_map::Entry::Vacant(vacant) = self.cids.entry(cid) {
                        vacant.insert(id);
                        entry.cids.push(cid);
                    }
                }
                connection::RoutingEvent::CidRemoved(cid) => {
                    if let Some(position) = entry.cids.iter().position(|c| *c == cid) {
                        entry.cids.swap_remove(position);
                        self.cids.remove(&cid);
                    }
                }
                connection::RoutingEvent::ResetTokenAdded(token) => {
                    if let hashbrown::hash_map::Entry::Vacant(vacant) =
                        self.reset_tokens.entry(token)
                    {
                        vacant.insert(id);
                        entry.reset_tokens.push(token);
                    }
                }
                connection::RoutingEvent::ResetTokenRemoved(token) => {
                    if let Some(position) = entry.reset_tokens.iter().position(|t| *t == token) {
                        entry.reset_tokens.swap_remove(position);
                        self.reset_tokens.remove(&token);
                    }
                }
            }
        }

        let timer = entry.connection.timeout();
        if timer != entry.timer {
            if let Some(previous) = entry.timer {
                self.timers.remove(&(previous, id));
            }
            if let Some(timer) = timer {
                self.timers.insert((timer, id));
            }
            entry.timer = timer;
        }
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint").finish()
    }
}

/// Access to a connection of an [`Endpoint`]. See [`Endpoint::connection_mut`].
#[derive(Debug)]
pub enum ConnectionMut<'a> {
    /// The handshake of the connection is in progress.
    Handshaking(Handshaking<'a>),
    /// The handshake of the connection has finished.
    Established(Established<'a>),
}

/// Access to a connection whose handshake is in progress.
pub struct Handshaking<'a> {
    entry: &'a mut ConnectionEntry,
}

impl Handshaking<'_> {
    /// Returns the address that datagrams are sent to.
    #[inline]
    pub fn remote_address(&self) -> SocketAddr {
        self.entry.connection.remote_address()
    }

    /// Aborts the handshake. The [`ConnectionId`] is immediately invalid, and no event is
    /// generated.
    pub fn close(self) {
        self.entry.connection.close(0, &[]);
        self.entry.visible = false;
    }
}

impl fmt::Debug for Handshaking<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handshaking").finish()
    }
}

/// Access to a connection whose handshake has finished.
pub struct Established<'a> {
    entry: &'a mut ConnectionEntry,
}

impl Established<'_> {
    /// Returns the address that datagrams are sent to.
    #[inline]
    pub fn remote_address(&self) -> SocketAddr {
        self.entry.connection.remote_address()
    }

    /// Returns the Ed25519 public key of the remote.
    pub fn remote_public_key(&self) -> &[u8; 32] {
        let Some(public_key) = self.entry.connection.remote_public_key() else {
            // The public key is known once the handshake is finished.
            unreachable!()
        };
        public_key
    }

    /// Returns the application protocol that has been negotiated, which is one of the elements
    /// of [`Config::protocols`].
    pub fn protocol(&self) -> &[u8] {
        let Some(protocol) = self.entry.connection.protocol() else {
            // The protocol is known once the handshake is finished.
            unreachable!()
        };
        protocol
    }

    /// Opens a stream on which both endpoints can send data.
    ///
    /// Returns `None` if the remote doesn't allow more bidirectional streams to be opened at
    /// the moment, in which case a [`Event::StreamsAvailable`] is generated later.
    #[inline]
    pub fn open_bidirectional_stream(&mut self) -> Option<StreamId> {
        self.entry.connection.open_stream(true)
    }

    /// Opens a stream on which only the local endpoint can send data.
    ///
    /// Returns `None` if the remote doesn't allow more unidirectional streams to be opened at
    /// the moment, in which case a [`Event::StreamsAvailable`] is generated later.
    #[inline]
    pub fn open_unidirectional_stream(&mut self) -> Option<StreamId> {
        self.entry.connection.open_stream(false)
    }

    /// Gives access to the sending side of a stream.
    ///
    /// Returns `None` if the stream doesn't exist, if only the remote can send data on it, or
    /// if its sending side is closed, which happens after [`SendStream::finish`] or
    /// [`SendStream::reset`] is called or after a [`Event::StreamStopped`] is generated.
    pub fn send_stream(&mut self, stream: StreamId) -> Option<SendStream<'_>> {
        if !self.entry.connection.stream_is_writable(stream) {
            return None;
        }
        Some(SendStream {
            connection: &mut self.entry.connection,
            stream,
        })
    }

    /// Gives access to the receiving side of a stream.
    ///
    /// Returns `None` if the stream doesn't exist, if only the local endpoint can send data on
    /// it, or if its receiving side is closed, which happens after [`ReceiveStream::read`]
    /// returns [`ReadOutcome::Finished`] or [`ReadOutcome::Reset`] or after
    /// [`ReceiveStream::stop`] is called.
    pub fn receive_stream(&mut self, stream: StreamId) -> Option<ReceiveStream<'_>> {
        if !self.entry.connection.stream_is_readable(stream) {
            return None;
        }
        Some(ReceiveStream {
            connection: &mut self.entry.connection,
            stream,
            end: None,
        })
    }

    /// Replaces the keys that protect the packets of the connection with new ones, as soon as
    /// the protocol permits it. This is done automatically when necessary, and there is
    /// normally no need to call this function.
    #[inline]
    pub fn update_keys(&mut self) {
        self.entry.connection.request_key_update();
    }

    /// Must be called when the address that the datagrams of this connection are sent from has
    /// changed, if this is known. Calling this function is optional, but makes the connection
    /// recover faster.
    #[inline]
    pub fn local_address_changed(&mut self) {
        self.entry.connection.on_local_address_changed();
    }

    /// Closes the connection. The [`ConnectionId`] is immediately invalid, and no event is
    /// generated.
    ///
    /// `error_code` and `reason` are sent to the remote, but aren't guaranteed to reach it.
    /// `error_code` must be inferior to `2^62`, and is otherwise clamped. `reason` is truncated
    /// to 256 bytes.
    ///
    /// The data that has been written on the streams of the connection and that hasn't been
    /// received by the remote yet is lost.
    pub fn close(self, error_code: u64, reason: &[u8]) {
        self.entry.connection.close(error_code, reason);
        self.entry.visible = false;
    }
}

impl fmt::Debug for Established<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Established").finish()
    }
}

/// Access to the sending side of a stream. See [`Established::send_stream`].
pub struct SendStream<'a> {
    connection: &'a mut connection::Connection,
    stream: StreamId,
}

impl SendStream<'_> {
    /// Returns the number of bytes that [`SendStream::write`] accepts at the moment.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.connection.stream_write_capacity(self.stream)
    }

    /// Queues data to send on the stream, and returns the number of bytes of `data` that have
    /// been queued.
    ///
    /// The amount of data that can be queued is limited to [`Config::stream_send_buffer_size`].
    /// If the value returned is inferior to the length of `data`, a [`Event::StreamWritable`]
    /// is generated once more data can be queued.
    #[inline]
    pub fn write(&mut self, data: &[u8]) -> usize {
        self.connection.stream_write(self.stream, data)
    }

    /// Indicates that no more data will be written on the stream. The remote is informed once
    /// it has received all the data.
    #[inline]
    pub fn finish(self) {
        self.connection.stream_finish(self.stream);
    }

    /// Abruptly terminates the sending side of the stream. The data that hasn't been received
    /// by the remote yet is discarded, and the remote is informed of the error code.
    ///
    /// `error_code` must be inferior to `2^62`, and is otherwise clamped.
    #[inline]
    pub fn reset(self, error_code: u64) {
        self.connection.stream_reset(self.stream, error_code);
    }
}

impl fmt::Debug for SendStream<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendStream")
            .field("stream", &self.stream)
            .finish()
    }
}

/// Access to the receiving side of a stream. See [`Established::receive_stream`].
pub struct ReceiveStream<'a> {
    connection: &'a mut connection::Connection,
    stream: StreamId,
    /// Outcome to return for all further reads, if the stream has reached its end.
    end: Option<ReadOutcome>,
}

impl ReceiveStream<'_> {
    /// Copies to `out` data received on the stream, in the order in which the remote has
    /// written it.
    pub fn read(&mut self, out: &mut [u8]) -> ReadOutcome {
        if let Some(end) = self.end {
            return end;
        }
        let outcome = self.connection.stream_read(self.stream, out);
        if let ReadOutcome::Finished | ReadOutcome::Reset { .. } = outcome {
            self.end = Some(outcome);
        }
        outcome
    }

    /// Asks the remote to stop sending data on the stream, and closes the receiving side of the
    /// stream. The data that has been received and not read is discarded.
    ///
    /// `error_code` must be inferior to `2^62`, and is otherwise clamped.
    #[inline]
    pub fn stop(self, error_code: u64) {
        self.connection.stream_stop(self.stream, error_code);
    }
}

impl fmt::Debug for ReceiveStream<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiveStream")
            .field("stream", &self.stream)
            .finish()
    }
}
