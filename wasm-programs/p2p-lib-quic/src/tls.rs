//! TLS 1.3 handshake, as used by QUIC.
//!
//! This module implements the subset of TLS 1.3 (RFC 8446) that QUIC uses (RFC 9001): the
//! handshake messages are exchanged without any record layer, and the handshake only produces
//! secrets, which are then used in order to protect QUIC packets.
//!
//! The two peers authenticate each other with Ed25519 raw public keys (RFC 7250) rather than
//! X.509 certificates. The authentication is always mutual. The key exchange is always X25519,
//! and the cipher suite is either `TLS_AES_128_GCM_SHA256` or `TLS_CHACHA20_POLY1305_SHA256`.
//! Session resumption and 0-RTT aren't supported.
//!
//! # Usage
//!
//! Create a [`Handshake`] with [`Handshake::new_client`] or [`Handshake::new_server`]. Pass the
//! handshake messages received from the peer to [`Handshake::inject`], then send to the peer
//! the content of [`Handshake::output`] and read the outcome of the handshake using the other
//! methods of the [`Handshake`].
//!
//! The private key of the local endpoint isn't known by this module. Instead, each handshake asks
//! the user to sign one message, through [`Handshake::take_message_to_sign`] and
//! [`Handshake::inject_signature`].

use crate::crypto::{CipherSuite, hkdf_expand_label, hkdf_extract};
use alloc::vec::Vec;

/// Encryption level of handshake messages. Each level has its own stream of messages.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Level {
    /// Messages carried by initial packets.
    Initial,
    /// Messages carried by handshake packets.
    Handshake,
    /// Messages carried by 1-RTT packets.
    Application,
}

impl Level {
    /// Returns 0, 1, or 2 depending on the level. Can be used to index arrays that contain one
    /// element per level.
    pub fn index(self) -> usize {
        match self {
            Level::Initial => 0,
            Level::Handshake => 1,
            Level::Application => 2,
        }
    }
}

/// Fatal error in the handshake. Contains the TLS alert description that describes the error.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Alert(pub u8);

/// Secrets from which the keys that protect the packets of an encryption level are derived.
#[derive(Clone)]
pub struct Secrets {
    /// Cipher suite that has been negotiated.
    pub suite: CipherSuite,
    /// Secret that protects the packets sent by the client.
    pub client: [u8; 32],
    /// Secret that protects the packets sent by the server.
    pub server: [u8; 32],
}

/// State of a TLS handshake.
pub struct Handshake {
    /// What message is expected next.
    state: State,
    /// Hash of all the handshake messages exchanged so far.
    transcript: sha2::Sha256,
    /// Ed25519 public key that authenticates the local endpoint.
    local_public_key: [u8; 32],
    /// Message that the user must sign, if it hasn't been extracted by the user yet.
    message_to_sign: Option<Vec<u8>>,
    /// Public key that the peer must have, if any.
    expected_peer_public_key: Option<[u8; 32]>,
    /// ALPN protocols supported by the local endpoint, by decreasing preference.
    protocols: Vec<Vec<u8>>,
    /// Encoded QUIC transport parameters of the local endpoint.
    local_transport_parameters: Vec<u8>,
    /// Level of the messages in `incoming`.
    incoming_level: Level,
    /// Start of a message that hasn't been entirely received yet.
    incoming: Vec<u8>,
    /// Messages to send to the peer at the initial and handshake levels respectively.
    output: [Vec<u8>; 2],
    /// Cipher suite that has been negotiated. Only meaningful once the hello messages have been
    /// exchanged.
    suite: CipherSuite,
    /// Secrets of the handshake level. Only meaningful once the hello messages have been
    /// exchanged.
    handshake_secrets: ([u8; 32], [u8; 32]),
    /// Salt to pass to `HKDF-Extract` in order to obtain the master secret. Only meaningful once
    /// the hello messages have been exchanged.
    master_salt: [u8; 32],
    /// Secrets of the handshake level, if they haven't been extracted by the user yet.
    new_handshake_secrets: Option<Secrets>,
    /// Secrets of the application level, if they haven't been extracted by the user yet.
    new_application_secrets: Option<Secrets>,
    /// Encoded QUIC transport parameters of the peer, if they haven't been extracted by the
    /// user yet.
    peer_transport_parameters: Option<Vec<u8>>,
    /// ALPN protocol that has been negotiated, if any yet.
    protocol: Option<Vec<u8>>,
    /// Ed25519 public key of the peer. Only `Some` once the peer has proven that it owns it.
    peer_public_key: Option<[u8; 32]>,
    /// Client only. `true` if the server has asked the client to authenticate.
    client_authentication_requested: bool,
    /// Client only. `true` if the server has accepted that the client authenticates with a
    /// raw public key.
    client_raw_public_key: bool,
    /// Client only. `true` if the server authenticates with a raw public key.
    server_raw_public_key: bool,
}

/// See [`Handshake::state`].
enum State {
    /// The client has sent its hello and expects the hello of the server.
    ClientExpectServerHello {
        /// X25519 secret key of the client.
        key_exchange_secret: [u8; 32],
    },
    /// The client expects the encrypted extensions of the server.
    ClientExpectEncryptedExtensions,
    /// The client expects either a certificate request or the certificate of the server.
    ClientExpectCertificateRequest,
    /// The client expects the certificate of the server.
    ClientExpectCertificate,
    /// The client expects the proof that the server owns its key.
    ClientExpectCertificateVerify {
        /// Public key found in the certificate of the server.
        peer_public_key: ed25519_dalek::VerifyingKey,
    },
    /// The client expects the end of the flight of the server.
    ClientExpectFinished {
        /// Public key of the server.
        peer_public_key: [u8; 32],
    },
    /// The client waits for the user to call [`Handshake::inject_signature`].
    ClientExpectSignature {
        /// Public key of the server.
        peer_public_key: [u8; 32],
        /// Start of the flight of the client, up to the signature.
        flight: Vec<u8>,
    },
    /// The server expects the hello of the client.
    ServerExpectClientHello {
        /// Value of the random field of the hello of the server.
        hello_random: [u8; 32],
        /// X25519 secret key of the server.
        key_exchange_secret: [u8; 32],
        /// `true` if the server has already asked the client to send another hello.
        retry_sent: bool,
    },
    /// The server waits for the user to call [`Handshake::inject_signature`].
    ServerExpectSignature {
        /// Start of the flight of the server, without the hello and up to the signature.
        flight: Vec<u8>,
    },
    /// The server expects the certificate of the client.
    ServerExpectCertificate,
    /// The server expects the proof that the client owns its key.
    ServerExpectCertificateVerify {
        /// Public key found in the certificate of the client.
        peer_public_key: ed25519_dalek::VerifyingKey,
    },
    /// The server expects the end of the flight of the client.
    ServerExpectFinished {
        /// Public key of the client.
        peer_public_key: [u8; 32],
    },
    /// The handshake is finished.
    Finished {
        /// `true` if the local endpoint is the client.
        is_client: bool,
    },
    /// [`Handshake::inject`] has returned an error in the past.
    Failed,
}

impl Handshake {
    /// Starts a handshake as a client.
    ///
    /// `public_key` is the Ed25519 public key that authenticates the local endpoint. If
    /// `expected_peer_public_key` is `Some`, the handshake fails if the server authenticates
    /// with a different Ed25519 public key. `protocols` is the list of ALPN protocols to
    /// propose to the server. `transport_parameters` is the encoded QUIC transport parameters
    /// of the client.
    ///
    /// `hello_random` and `key_exchange_secret` must each have been generated by a
    /// cryptographically-secure random number generator, and never be reused.
    ///
    /// The message to send to the server is immediately available in [`Handshake::output`].
    ///
    /// # Panic
    ///
    /// Panics if `protocols` is empty, if one of the protocols is empty or longer than 255
    /// bytes, or if the protocols or the transport parameters are larger than a few kilobytes.
    pub fn new_client(
        public_key: [u8; 32],
        expected_peer_public_key: Option<[u8; 32]>,
        protocols: Vec<Vec<u8>>,
        transport_parameters: Vec<u8>,
        hello_random: [u8; 32],
        key_exchange_secret: [u8; 32],
    ) -> Self {
        assert!(!protocols.is_empty());

        let mut hello = Vec::with_capacity(256 + transport_parameters.len());
        // Type of message and length.
        hello.extend_from_slice(&[1, 0, 0, 0]);
        // Legacy version.
        hello.extend_from_slice(&[3, 3]);
        hello.extend_from_slice(&hello_random);
        // Empty legacy session identifier.
        hello.push(0);
        // Cipher suites.
        hello.extend_from_slice(&[0, 4, 0x13, 0x01, 0x13, 0x03]);
        // Legacy compression methods.
        hello.extend_from_slice(&[1, 0]);
        // Length of the extensions.
        let extensions_start = hello.len();
        hello.extend_from_slice(&[0, 0]);
        // `supported_versions`: TLS 1.3 only.
        hello.extend_from_slice(&[0, 43, 0, 3, 2, 3, 4]);
        // `supported_groups`: X25519 only.
        hello.extend_from_slice(&[0, 10, 0, 4, 0, 2, 0, 29]);
        // `signature_algorithms`: Ed25519 only.
        hello.extend_from_slice(&[0, 13, 0, 4, 0, 2, 8, 7]);
        // `key_share`.
        hello.extend_from_slice(&[0, 51, 0, 38, 0, 36, 0, 29, 0, 32]);
        hello.extend_from_slice(&x25519_dalek::x25519(
            key_exchange_secret,
            x25519_dalek::X25519_BASEPOINT_BYTES,
        ));
        // `application_layer_protocol_negotiation`.
        hello.extend_from_slice(&[0, 16, 0, 0, 0, 0]);
        let protocols_start = hello.len();
        for protocol in &protocols {
            assert!(!protocol.is_empty());
            hello.push(u8::try_from(protocol.len()).unwrap_or_else(|_| panic!()));
            hello.extend_from_slice(protocol);
        }
        finish_length_prefix(&mut hello, protocols_start - 2, 2);
        finish_length_prefix(&mut hello, protocols_start - 4, 2);
        // `client_certificate_type` and `server_certificate_type`: raw public keys only.
        hello.extend_from_slice(&[0, 19, 0, 2, 1, 2]);
        hello.extend_from_slice(&[0, 20, 0, 2, 1, 2]);
        // `quic_transport_parameters`.
        hello.extend_from_slice(&[0, 57, 0, 0]);
        let parameters_start = hello.len();
        hello.extend_from_slice(&transport_parameters);
        finish_length_prefix(&mut hello, parameters_start - 2, 2);
        finish_length_prefix(&mut hello, extensions_start, 2);
        finish_length_prefix(&mut hello, 1, 3);

        let mut transcript = <sha2::Sha256 as sha2::Digest>::new();
        sha2::Digest::update(&mut transcript, &hello);

        Handshake {
            state: State::ClientExpectServerHello {
                key_exchange_secret,
            },
            transcript,
            local_public_key: public_key,
            message_to_sign: None,
            expected_peer_public_key,
            protocols,
            local_transport_parameters: transport_parameters,
            incoming_level: Level::Initial,
            incoming: Vec::new(),
            output: [hello, Vec::new()],
            suite: CipherSuite::Aes128GcmSha256,
            handshake_secrets: ([0; 32], [0; 32]),
            master_salt: [0; 32],
            new_handshake_secrets: None,
            new_application_secrets: None,
            peer_transport_parameters: None,
            protocol: None,
            peer_public_key: None,
            client_authentication_requested: false,
            client_raw_public_key: false,
            server_raw_public_key: false,
        }
    }

    /// Starts a handshake as a server.
    ///
    /// `public_key` is the Ed25519 public key that authenticates the local endpoint.
    /// `protocols` is the list of ALPN protocols that the server supports, by decreasing
    /// preference. `transport_parameters` is the encoded QUIC transport parameters of the
    /// server.
    ///
    /// `hello_random` and `key_exchange_secret` must each have been generated by a
    /// cryptographically-secure random number generator, and never be reused.
    pub fn new_server(
        public_key: [u8; 32],
        protocols: Vec<Vec<u8>>,
        transport_parameters: Vec<u8>,
        hello_random: [u8; 32],
        key_exchange_secret: [u8; 32],
    ) -> Self {
        Handshake {
            state: State::ServerExpectClientHello {
                hello_random,
                key_exchange_secret,
                retry_sent: false,
            },
            transcript: <sha2::Sha256 as sha2::Digest>::new(),
            local_public_key: public_key,
            message_to_sign: None,
            expected_peer_public_key: None,
            protocols,
            local_transport_parameters: transport_parameters,
            incoming_level: Level::Initial,
            incoming: Vec::new(),
            output: [Vec::new(), Vec::new()],
            suite: CipherSuite::Aes128GcmSha256,
            handshake_secrets: ([0; 32], [0; 32]),
            master_salt: [0; 32],
            new_handshake_secrets: None,
            new_application_secrets: None,
            peer_transport_parameters: None,
            protocol: None,
            peer_public_key: None,
            client_authentication_requested: false,
            client_raw_public_key: false,
            server_raw_public_key: false,
        }
    }

    /// Returns the handshake messages that must be sent to the peer at the given level. The
    /// user is expected to remove from the buffer the data that it has processed.
    ///
    /// # Panic
    ///
    /// Panics if `level` is [`Level::Application`], as nothing is ever sent at this level.
    #[inline]
    pub fn output(&mut self, level: Level) -> &mut Vec<u8> {
        match level {
            Level::Initial => &mut self.output[0],
            Level::Handshake => &mut self.output[1],
            Level::Application => panic!(),
        }
    }

    /// Returns the message that must be signed with the private key of the local endpoint, if it
    /// has been determined since the last time this function has been called.
    ///
    /// The signature must be passed to [`Handshake::inject_signature`]. The handshake is paused
    /// until then.
    #[inline]
    pub fn take_message_to_sign(&mut self) -> Option<Vec<u8>> {
        self.message_to_sign.take()
    }

    /// Returns the secrets of the handshake level if they have been determined since the last
    /// time this function has been called.
    #[inline]
    pub fn take_handshake_secrets(&mut self) -> Option<Secrets> {
        self.new_handshake_secrets.take()
    }

    /// Returns the secrets of the application level if they have been determined since the last
    /// time this function has been called.
    ///
    /// On the server side, these secrets are available before the client is authenticated. No
    /// packet received from the client must be decrypted with them before
    /// [`Handshake::peer_public_key`] returns `Some`.
    #[inline]
    pub fn take_application_secrets(&mut self) -> Option<Secrets> {
        self.new_application_secrets.take()
    }

    /// Returns the encoded QUIC transport parameters of the peer if they have been received
    /// since the last time this function has been called.
    ///
    /// The parameters are authenticated only once the handshake is finished.
    #[inline]
    pub fn take_peer_transport_parameters(&mut self) -> Option<Vec<u8>> {
        self.peer_transport_parameters.take()
    }

    /// Returns the ALPN protocol that has been negotiated. Always `Some` once the handshake is
    /// finished.
    #[inline]
    pub fn protocol(&self) -> Option<&[u8]> {
        self.protocol.as_deref()
    }

    /// Returns the Ed25519 public key of the peer. `Some` if and only if the handshake is
    /// finished, meaning that the peer is authenticated and that all the handshake messages
    /// have been verified.
    #[inline]
    pub fn peer_public_key(&self) -> Option<&[u8; 32]> {
        self.peer_public_key.as_ref()
    }

    /// Processes handshake messages received from the peer.
    ///
    /// `data` must be the bytes that immediately follow, in the stream of the given level, the
    /// ones passed to the previous call for the same level. It doesn't have to contain entire
    /// messages.
    ///
    /// If an error is returned, the handshake has failed and the alert must be reported to the
    /// peer. All further calls return an error as well.
    pub fn inject(&mut self, level: Level, data: &[u8]) -> Result<(), Alert> {
        if level != self.incoming_level {
            // A message can't be split across two levels.
            if !self.incoming.is_empty() {
                self.state = State::Failed;
                return Err(Alert(10));
            }
            self.incoming_level = level;
        }
        self.incoming.extend_from_slice(data);
        self.process_incoming()
    }

    /// Resumes the handshake after [`Handshake::take_message_to_sign`] has returned a message.
    /// `signature` is the Ed25519 signature of this message.
    ///
    /// Has no effect if the handshake isn't waiting for a signature. If the signature is invalid,
    /// it is the peer that makes the handshake fail.
    ///
    /// If an error is returned, the handshake has failed in the same way as for
    /// [`Handshake::inject`].
    pub fn inject_signature(&mut self, signature: &[u8; 64]) -> Result<(), Alert> {
        let (peer_public_key, flight) = match &mut self.state {
            State::ClientExpectSignature {
                peer_public_key,
                flight,
            } => (Some(*peer_public_key), flight),
            State::ServerExpectSignature { flight } => (None, flight),
            _ => return Ok(()),
        };
        let mut flight = core::mem::take(flight);

        // CertificateVerify.
        let verify_start = flight.len();
        flight.extend_from_slice(&[15, 0, 0, 68, 8, 7, 0, 64]);
        flight.extend_from_slice(signature);
        sha2::Digest::update(&mut self.transcript, &flight[verify_start..]);

        if let Some(peer_public_key) = peer_public_key {
            self.finish_flight(flight, true);
            self.peer_public_key = Some(peer_public_key);
            self.state = State::Finished { is_client: true };
        } else {
            self.finish_flight(flight, false);
            self.derive_application_secrets();
            self.state = State::ServerExpectCertificate;
        }
        self.process_incoming()
    }

    /// Processes all the entire messages found in [`Handshake::incoming`], unless the handshake is
    /// waiting for a signature.
    fn process_incoming(&mut self) -> Result<(), Alert> {
        loop {
            if let State::ClientExpectSignature { .. } | State::ServerExpectSignature { .. } =
                self.state
            {
                // The messages are processed later. This bounds the memory that the peer can make
                // the local endpoint allocate in the meantime.
                if self.incoming.len() > 65536 {
                    self.state = State::Failed;
                    return Err(Alert(80));
                }
                return Ok(());
            }
            let Some(&[_, len0, len1, len2]) = self.incoming.first_chunk::<4>() else {
                return Ok(());
            };
            // None of the messages that this module accepts is larger than 64 kilobytes. This
            // check bounds the memory that the peer can make the local endpoint allocate.
            if len0 != 0 {
                self.state = State::Failed;
                return Err(Alert(50));
            }
            let message_len = 4 + usize::from(u16::from_be_bytes([len1, len2]));
            if self.incoming.len() < message_len {
                return Ok(());
            }
            let message = self.incoming.drain(..message_len).collect::<Vec<_>>();
            if let Err(alert) = self.process_message(self.incoming_level, &message) {
                self.state = State::Failed;
                return Err(alert);
            }
        }
    }

    /// Processes one entire handshake message, including its header.
    fn process_message(&mut self, level: Level, message: &[u8]) -> Result<(), Alert> {
        let message_type = message[0];
        let body = &message[4..];

        match (&self.state, level, message_type) {
            // ServerHello.
            (
                State::ClientExpectServerHello {
                    key_exchange_secret,
                },
                Level::Initial,
                2,
            ) => {
                let ([3, 3], body) = body.split_first_chunk::<2>().ok_or(Alert(50))? else {
                    return Err(Alert(47));
                };
                let (random, body) = body.split_first_chunk::<32>().ok_or(Alert(50))?;
                // A `HelloRetryRequest` is never legitimate, as the hello of the client contains
                // a key share for the only group that it supports.
                if *random == HELLO_RETRY_REQUEST_RANDOM {
                    return Err(Alert(47));
                }
                let (session_id, body) = split_length_prefixed(body, 1).ok_or(Alert(50))?;
                let (suite, body) = body.split_first_chunk::<2>().ok_or(Alert(50))?;
                let (&[0], body) = body.split_first_chunk::<1>().ok_or(Alert(50))? else {
                    return Err(Alert(47));
                };
                let (mut extensions, &[]) = split_length_prefixed(body, 2).ok_or(Alert(50))? else {
                    return Err(Alert(50));
                };
                if !session_id.is_empty() {
                    return Err(Alert(47));
                }
                self.suite = match suite {
                    [0x13, 0x01] => CipherSuite::Aes128GcmSha256,
                    [0x13, 0x03] => CipherSuite::ChaCha20Poly1305Sha256,
                    _ => return Err(Alert(47)),
                };

                let mut version_found = false;
                let mut key_share = None;
                while !extensions.is_empty() {
                    let (extension_type, rest) =
                        extensions.split_first_chunk::<2>().ok_or(Alert(50))?;
                    let (extension, rest) = split_length_prefixed(rest, 2).ok_or(Alert(50))?;
                    extensions = rest;
                    match u16::from_be_bytes(*extension_type) {
                        43 => {
                            if version_found || extension != [3, 4] {
                                return Err(Alert(47));
                            }
                            version_found = true;
                        }
                        51 => {
                            let Some((&[0, 29, 0, 32], key)) = extension.split_first_chunk::<4>()
                            else {
                                return Err(Alert(47));
                            };
                            let key = <[u8; 32]>::try_from(key).map_err(|_| Alert(50))?;
                            if key_share.replace(key).is_some() {
                                return Err(Alert(47));
                            }
                        }
                        _ => return Err(Alert(110)),
                    }
                }
                if !version_found {
                    return Err(Alert(70));
                }
                let key_share = key_share.ok_or(Alert(109))?;

                let shared_secret = x25519_dalek::x25519(*key_exchange_secret, key_share);
                if shared_secret == [0; 32] {
                    return Err(Alert(47));
                }
                sha2::Digest::update(&mut self.transcript, message);
                self.derive_handshake_secrets(&shared_secret);
                self.state = State::ClientExpectEncryptedExtensions;
                Ok(())
            }

            // EncryptedExtensions.
            (State::ClientExpectEncryptedExtensions, Level::Handshake, 8) => {
                let (mut extensions, &[]) = split_length_prefixed(body, 2).ok_or(Alert(50))? else {
                    return Err(Alert(50));
                };
                let mut found = [false; 4];
                while !extensions.is_empty() {
                    let (extension_type, rest) =
                        extensions.split_first_chunk::<2>().ok_or(Alert(50))?;
                    let (extension, rest) = split_length_prefixed(rest, 2).ok_or(Alert(50))?;
                    extensions = rest;
                    let found_index = match u16::from_be_bytes(*extension_type) {
                        // The server is allowed to indicate the groups that it supports.
                        10 => continue,
                        16 => {
                            let (list, &[]) =
                                split_length_prefixed(extension, 2).ok_or(Alert(50))?
                            else {
                                return Err(Alert(50));
                            };
                            let (protocol, &[]) =
                                split_length_prefixed(list, 1).ok_or(Alert(50))?
                            else {
                                return Err(Alert(50));
                            };
                            if !self.protocols.iter().any(|p| p == protocol) {
                                return Err(Alert(47));
                            }
                            self.protocol = Some(protocol.to_vec());
                            0
                        }
                        19 => {
                            self.client_raw_public_key = match extension {
                                [2] => true,
                                [_] => return Err(Alert(47)),
                                _ => return Err(Alert(50)),
                            };
                            1
                        }
                        20 => {
                            self.server_raw_public_key = match extension {
                                [2] => true,
                                [_] => return Err(Alert(47)),
                                _ => return Err(Alert(50)),
                            };
                            2
                        }
                        57 => {
                            self.peer_transport_parameters = Some(extension.to_vec());
                            3
                        }
                        _ => return Err(Alert(110)),
                    };
                    if core::mem::replace(&mut found[found_index], true) {
                        return Err(Alert(47));
                    }
                }
                if self.protocol.is_none() {
                    return Err(Alert(120));
                }
                if self.peer_transport_parameters.is_none() {
                    return Err(Alert(109));
                }
                sha2::Digest::update(&mut self.transcript, message);
                self.state = State::ClientExpectCertificateRequest;
                Ok(())
            }

            // CertificateRequest.
            (State::ClientExpectCertificateRequest, Level::Handshake, 13) => {
                let (&[], body) = split_length_prefixed(body, 1).ok_or(Alert(50))? else {
                    return Err(Alert(47));
                };
                let (mut extensions, &[]) = split_length_prefixed(body, 2).ok_or(Alert(50))? else {
                    return Err(Alert(50));
                };
                let mut ed25519_supported = None;
                while !extensions.is_empty() {
                    let (extension_type, rest) =
                        extensions.split_first_chunk::<2>().ok_or(Alert(50))?;
                    let (extension, rest) = split_length_prefixed(rest, 2).ok_or(Alert(50))?;
                    extensions = rest;
                    if *extension_type != [0, 13] {
                        continue;
                    }
                    let (algorithms, &[]) = split_length_prefixed(extension, 2).ok_or(Alert(50))?
                    else {
                        return Err(Alert(50));
                    };
                    let supported = algorithms.as_chunks::<2>().0.contains(&[8, 7]);
                    if ed25519_supported.replace(supported).is_some() {
                        return Err(Alert(47));
                    }
                }
                // If the server doesn't support Ed25519, the client sends an empty certificate.
                self.client_raw_public_key &= ed25519_supported.ok_or(Alert(109))?;
                self.client_authentication_requested = true;
                sha2::Digest::update(&mut self.transcript, message);
                self.state = State::ClientExpectCertificate;
                Ok(())
            }

            // Certificate.
            (
                State::ClientExpectCertificateRequest
                | State::ClientExpectCertificate
                | State::ServerExpectCertificate,
                Level::Handshake,
                11,
            ) => {
                let is_client = !matches!(self.state, State::ServerExpectCertificate);
                let (&[], body) = split_length_prefixed(body, 1).ok_or(Alert(50))? else {
                    return Err(Alert(47));
                };
                let (list, &[]) = split_length_prefixed(body, 3).ok_or(Alert(50))? else {
                    return Err(Alert(50));
                };
                if list.is_empty() {
                    return Err(Alert(if is_client { 50 } else { 116 }));
                }
                if is_client && !self.server_raw_public_key {
                    // The server has sent X.509 certificates.
                    return Err(Alert(43));
                }
                let (certificate, list) = split_length_prefixed(list, 3).ok_or(Alert(50))?;
                let (_, &[]) = split_length_prefixed(list, 2).ok_or(Alert(50))? else {
                    // Only one raw public key can be sent.
                    return Err(Alert(50));
                };
                // The certificate is the DER encoding of a `SubjectPublicKeyInfo`. For an
                // Ed25519 key, the encoding is the key prefixed with constant bytes.
                let Some((prefix, public_key)) = certificate.split_first_chunk::<12>() else {
                    return Err(Alert(43));
                };
                if *prefix != ED25519_SUBJECT_PUBLIC_KEY_INFO_PREFIX {
                    return Err(Alert(43));
                }
                let public_key = <[u8; 32]>::try_from(public_key).map_err(|_| Alert(43))?;
                if self
                    .expected_peer_public_key
                    .is_some_and(|expected| expected != public_key)
                {
                    return Err(Alert(42));
                }
                let peer_public_key =
                    ed25519_dalek::VerifyingKey::from_bytes(&public_key).map_err(|_| Alert(42))?;
                sha2::Digest::update(&mut self.transcript, message);
                self.state = if is_client {
                    State::ClientExpectCertificateVerify { peer_public_key }
                } else {
                    State::ServerExpectCertificateVerify { peer_public_key }
                };
                Ok(())
            }

            // CertificateVerify.
            (
                State::ClientExpectCertificateVerify { peer_public_key }
                | State::ServerExpectCertificateVerify { peer_public_key },
                Level::Handshake,
                15,
            ) => {
                let is_client = matches!(self.state, State::ClientExpectCertificateVerify { .. });
                let (&[8, 7], body) = body.split_first_chunk::<2>().ok_or(Alert(50))? else {
                    return Err(Alert(47));
                };
                let (signature, &[]) = split_length_prefixed(body, 2).ok_or(Alert(50))? else {
                    return Err(Alert(50));
                };
                let signature =
                    ed25519_dalek::Signature::from_slice(signature).map_err(|_| Alert(51))?;
                let transcript_hash =
                    <[u8; 32]>::from(sha2::Digest::finalize(self.transcript.clone()));
                peer_public_key
                    .verify_strict(
                        &certificate_verify_content(is_client, &transcript_hash),
                        &signature,
                    )
                    .map_err(|_| Alert(51))?;
                let peer_public_key = peer_public_key.to_bytes();
                sha2::Digest::update(&mut self.transcript, message);
                self.state = if is_client {
                    State::ClientExpectFinished { peer_public_key }
                } else {
                    State::ServerExpectFinished { peer_public_key }
                };
                Ok(())
            }

            // Finished.
            (
                State::ClientExpectFinished { peer_public_key }
                | State::ServerExpectFinished { peer_public_key },
                Level::Handshake,
                20,
            ) => {
                let is_client = matches!(self.state, State::ClientExpectFinished { .. });
                let peer_public_key = *peer_public_key;
                let peer_secret = if is_client {
                    &self.handshake_secrets.1
                } else {
                    &self.handshake_secrets.0
                };
                let transcript_hash =
                    <[u8; 32]>::from(sha2::Digest::finalize(self.transcript.clone()));
                let mut finished_key = [0; 32];
                hkdf_expand_label(peer_secret, b"finished", &[], &mut finished_key);
                let Ok(mut mac) =
                    <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(&finished_key)
                else {
                    // HMAC accepts keys of any length.
                    unreachable!()
                };
                hmac::Mac::update(&mut mac, &transcript_hash);
                hmac::Mac::verify_slice(mac, body).map_err(|_| Alert(51))?;
                sha2::Digest::update(&mut self.transcript, message);

                if is_client {
                    self.derive_application_secrets();

                    // Flight of the client.
                    let mut flight = Vec::new();
                    if self.client_authentication_requested {
                        flight.extend_from_slice(&[11, 0, 0, 0, 0, 0, 0, 0]);
                        if self.client_raw_public_key {
                            flight.extend_from_slice(&[0, 0, 44]);
                            flight.extend_from_slice(&ED25519_SUBJECT_PUBLIC_KEY_INFO_PREFIX);
                            flight.extend_from_slice(&self.local_public_key);
                            flight.extend_from_slice(&[0, 0]);
                        }
                        finish_length_prefix(&mut flight, 5, 3);
                        finish_length_prefix(&mut flight, 1, 3);
                        sha2::Digest::update(&mut self.transcript, &flight);

                        if self.client_raw_public_key {
                            let transcript_hash =
                                <[u8; 32]>::from(sha2::Digest::finalize(self.transcript.clone()));
                            self.message_to_sign =
                                Some(certificate_verify_content(false, &transcript_hash));
                            self.state = State::ClientExpectSignature {
                                peer_public_key,
                                flight,
                            };
                            return Ok(());
                        }
                    }
                    self.finish_flight(flight, true);
                }

                self.peer_public_key = Some(peer_public_key);
                self.state = State::Finished { is_client };
                Ok(())
            }

            // ClientHello.
            (
                State::ServerExpectClientHello {
                    hello_random,
                    key_exchange_secret,
                    retry_sent,
                },
                Level::Initial,
                1,
            ) => {
                let (hello_random, key_exchange_secret, retry_sent) =
                    (*hello_random, *key_exchange_secret, *retry_sent);

                let (_legacy_version, body) = body.split_first_chunk::<2>().ok_or(Alert(50))?;
                let (_random, body) = body.split_first_chunk::<32>().ok_or(Alert(50))?;
                let (session_id, body) = split_length_prefixed(body, 1).ok_or(Alert(50))?;
                let (suites, body) = split_length_prefixed(body, 2).ok_or(Alert(50))?;
                let (compression_methods, body) =
                    split_length_prefixed(body, 1).ok_or(Alert(50))?;
                let (mut extensions, &[]) = split_length_prefixed(body, 2).ok_or(Alert(50))? else {
                    return Err(Alert(50));
                };
                // QUIC forbids the compatibility mode of TLS 1.3, where the session identifier
                // isn't empty.
                if !session_id.is_empty() || compression_methods != [0] || suites.len() % 2 != 0 {
                    return Err(Alert(47));
                }

                let mut found = [false; 8];
                let mut tls13_supported = false;
                let mut x25519_supported = false;
                let mut ed25519_supported = false;
                let mut client_raw_public_key = false;
                let mut server_raw_public_key = false;
                let mut key_share = None;
                let mut protocol = None;
                let mut transport_parameters = None;
                while !extensions.is_empty() {
                    let (extension_type, rest) =
                        extensions.split_first_chunk::<2>().ok_or(Alert(50))?;
                    let (extension, rest) = split_length_prefixed(rest, 2).ok_or(Alert(50))?;
                    extensions = rest;
                    let found_index = match u16::from_be_bytes(*extension_type) {
                        43 => {
                            let (versions, &[]) =
                                split_length_prefixed(extension, 1).ok_or(Alert(50))?
                            else {
                                return Err(Alert(50));
                            };
                            tls13_supported = versions.as_chunks::<2>().0.contains(&[3, 4]);
                            0
                        }
                        10 => {
                            let (groups, &[]) =
                                split_length_prefixed(extension, 2).ok_or(Alert(50))?
                            else {
                                return Err(Alert(50));
                            };
                            x25519_supported = groups.as_chunks::<2>().0.contains(&[0, 29]);
                            1
                        }
                        13 => {
                            let (algorithms, &[]) =
                                split_length_prefixed(extension, 2).ok_or(Alert(50))?
                            else {
                                return Err(Alert(50));
                            };
                            ed25519_supported = algorithms.as_chunks::<2>().0.contains(&[8, 7]);
                            2
                        }
                        51 => {
                            let (mut shares, &[]) =
                                split_length_prefixed(extension, 2).ok_or(Alert(50))?
                            else {
                                return Err(Alert(50));
                            };
                            while !shares.is_empty() {
                                let (group, rest) =
                                    shares.split_first_chunk::<2>().ok_or(Alert(50))?;
                                let (key, rest) =
                                    split_length_prefixed(rest, 2).ok_or(Alert(50))?;
                                shares = rest;
                                if *group == [0, 29] {
                                    key_share =
                                        Some(<[u8; 32]>::try_from(key).map_err(|_| Alert(47))?);
                                }
                            }
                            3
                        }
                        16 => {
                            let (mut list, &[]) =
                                split_length_prefixed(extension, 2).ok_or(Alert(50))?
                            else {
                                return Err(Alert(50));
                            };
                            // Position in `self.protocols` of the best protocol found so far.
                            let mut best = None::<usize>;
                            while !list.is_empty() {
                                let (name, rest) =
                                    split_length_prefixed(list, 1).ok_or(Alert(50))?;
                                list = rest;
                                if let Some(position) =
                                    self.protocols.iter().position(|p| p == name)
                                    && best.is_none_or(|best| position < best)
                                {
                                    best = Some(position);
                                }
                            }
                            protocol = best;
                            4
                        }
                        19 => {
                            let (types, &[]) =
                                split_length_prefixed(extension, 1).ok_or(Alert(50))?
                            else {
                                return Err(Alert(50));
                            };
                            client_raw_public_key = types.contains(&2);
                            5
                        }
                        20 => {
                            let (types, &[]) =
                                split_length_prefixed(extension, 1).ok_or(Alert(50))?
                            else {
                                return Err(Alert(50));
                            };
                            server_raw_public_key = types.contains(&2);
                            6
                        }
                        57 => {
                            transport_parameters = Some(extension.to_vec());
                            7
                        }
                        _ => continue,
                    };
                    if core::mem::replace(&mut found[found_index], true) {
                        return Err(Alert(47));
                    }
                }

                if !tls13_supported {
                    return Err(Alert(70));
                }
                // Presence of `supported_groups`, `signature_algorithms`, and `key_share`.
                if !found[1] || !found[2] || !found[3] {
                    return Err(Alert(109));
                }
                let transport_parameters = transport_parameters.ok_or(Alert(109))?;
                // The first cipher suite proposed by the client that is supported.
                let Some(suite) = suites
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .find_map(|suite| match suite {
                        [0x13, 0x01] => Some(CipherSuite::Aes128GcmSha256),
                        [0x13, 0x03] => Some(CipherSuite::ChaCha20Poly1305Sha256),
                        _ => None,
                    })
                else {
                    return Err(Alert(40));
                };
                if !x25519_supported || !ed25519_supported {
                    return Err(Alert(40));
                }
                if !client_raw_public_key || !server_raw_public_key {
                    return Err(Alert(43));
                }
                let protocol = self.protocols[protocol.ok_or(Alert(120))?].clone();

                let Some(key_share) = key_share else {
                    // The client supports X25519 but hasn't sent a key for it. Ask it to send
                    // another hello that contains one.
                    if retry_sent {
                        return Err(Alert(47));
                    }
                    sha2::Digest::update(&mut self.transcript, message);
                    let hello_hash = sha2::Digest::finalize(core::mem::take(&mut self.transcript));
                    sha2::Digest::update(&mut self.transcript, [254, 0, 0, 32]);
                    sha2::Digest::update(&mut self.transcript, hello_hash);
                    let mut retry = Vec::with_capacity(64);
                    retry.extend_from_slice(&[2, 0, 0, 0, 3, 3]);
                    retry.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
                    retry.push(0);
                    retry.extend_from_slice(match suite {
                        CipherSuite::Aes128GcmSha256 => &[0x13, 0x01],
                        CipherSuite::ChaCha20Poly1305Sha256 => &[0x13, 0x03],
                    });
                    retry.extend_from_slice(&[0, 0, 12, 0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, 29]);
                    finish_length_prefix(&mut retry, 1, 3);
                    sha2::Digest::update(&mut self.transcript, &retry);
                    self.output[0].extend_from_slice(&retry);
                    self.state = State::ServerExpectClientHello {
                        hello_random,
                        key_exchange_secret,
                        retry_sent: true,
                    };
                    return Ok(());
                };

                let shared_secret = x25519_dalek::x25519(key_exchange_secret, key_share);
                if shared_secret == [0; 32] {
                    return Err(Alert(47));
                }
                sha2::Digest::update(&mut self.transcript, message);

                // ServerHello.
                let mut hello = Vec::with_capacity(128);
                hello.extend_from_slice(&[2, 0, 0, 0, 3, 3]);
                hello.extend_from_slice(&hello_random);
                hello.push(0);
                hello.extend_from_slice(match suite {
                    CipherSuite::Aes128GcmSha256 => &[0x13, 0x01],
                    CipherSuite::ChaCha20Poly1305Sha256 => &[0x13, 0x03],
                });
                hello.extend_from_slice(&[0, 0, 46, 0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 29, 0, 32]);
                hello.extend_from_slice(&x25519_dalek::x25519(
                    key_exchange_secret,
                    x25519_dalek::X25519_BASEPOINT_BYTES,
                ));
                finish_length_prefix(&mut hello, 1, 3);
                sha2::Digest::update(&mut self.transcript, &hello);
                self.output[0].extend_from_slice(&hello);
                self.suite = suite;
                self.derive_handshake_secrets(&shared_secret);

                // EncryptedExtensions.
                let mut flight = Vec::with_capacity(512 + self.local_transport_parameters.len());
                flight.extend_from_slice(&[8, 0, 0, 0, 0, 0]);
                flight.extend_from_slice(&[0, 16, 0, 0, 0, 0, 0]);
                flight.extend_from_slice(&protocol);
                finish_length_prefix(&mut flight, 12, 1);
                finish_length_prefix(&mut flight, 10, 2);
                finish_length_prefix(&mut flight, 8, 2);
                flight.extend_from_slice(&[0, 19, 0, 1, 2]);
                flight.extend_from_slice(&[0, 20, 0, 1, 2]);
                flight.extend_from_slice(&[0, 57, 0, 0]);
                flight.extend_from_slice(&self.local_transport_parameters);
                let parameters_start = flight.len() - self.local_transport_parameters.len() - 2;
                finish_length_prefix(&mut flight, parameters_start, 2);
                finish_length_prefix(&mut flight, 4, 2);
                finish_length_prefix(&mut flight, 1, 3);
                // CertificateRequest, asking for an Ed25519 signature.
                flight.extend_from_slice(&[13, 0, 0, 11, 0, 0, 8, 0, 13, 0, 4, 0, 2, 8, 7]);
                // Certificate.
                flight.extend_from_slice(&[11, 0, 0, 53, 0, 0, 0, 49, 0, 0, 44]);
                flight.extend_from_slice(&ED25519_SUBJECT_PUBLIC_KEY_INFO_PREFIX);
                flight.extend_from_slice(&self.local_public_key);
                flight.extend_from_slice(&[0, 0]);
                sha2::Digest::update(&mut self.transcript, &flight);
                // The signature must cover everything above.
                let transcript_hash =
                    <[u8; 32]>::from(sha2::Digest::finalize(self.transcript.clone()));
                self.message_to_sign = Some(certificate_verify_content(true, &transcript_hash));
                self.protocol = Some(protocol);
                self.peer_transport_parameters = Some(transport_parameters);
                self.state = State::ServerExpectSignature { flight };
                Ok(())
            }

            // NewSessionTicket. Session resumption isn't supported, and tickets are ignored.
            (State::Finished { is_client: true }, Level::Application, 4) => Ok(()),

            _ => Err(Alert(10)),
        }
    }

    /// Adds a `Finished` message at the end of the flight of the local endpoint, then adds the flight
    /// to [`Handshake::output`]. The transcript must contain all the messages up to the end of
    /// `flight`.
    fn finish_flight(&mut self, mut flight: Vec<u8>, is_client: bool) {
        let transcript_hash = <[u8; 32]>::from(sha2::Digest::finalize(self.transcript.clone()));
        let local_secret = if is_client {
            &self.handshake_secrets.0
        } else {
            &self.handshake_secrets.1
        };
        let mut finished_key = [0; 32];
        hkdf_expand_label(local_secret, b"finished", &[], &mut finished_key);
        let Ok(mut mac) =
            <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(&finished_key)
        else {
            // HMAC accepts keys of any length.
            unreachable!()
        };
        hmac::Mac::update(&mut mac, &transcript_hash);
        let finished_start = flight.len();
        flight.extend_from_slice(&[20, 0, 0, 32]);
        flight.extend_from_slice(&hmac::Mac::finalize(mac).into_bytes());
        sha2::Digest::update(&mut self.transcript, &flight[finished_start..]);
        self.output[1].extend_from_slice(&flight);
    }

    /// Computes [`Handshake::handshake_secrets`] and sets [`Handshake::new_handshake_secrets`].
    /// The transcript must contain the hello messages, and [`Handshake::suite`] must be set.
    fn derive_handshake_secrets(&mut self, shared_secret: &[u8; 32]) {
        let transcript_hash = <[u8; 32]>::from(sha2::Digest::finalize(self.transcript.clone()));
        // The salt of each secret of the key schedule is derived from the previous secret.
        let empty_hash = <[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest([]));
        let mut handshake_salt = [0; 32];
        hkdf_expand_label(
            &hkdf_extract(&[0; 32], &[0; 32]),
            b"derived",
            &empty_hash,
            &mut handshake_salt,
        );
        let handshake_secret = hkdf_extract(&handshake_salt, shared_secret);
        hkdf_expand_label(
            &handshake_secret,
            b"c hs traffic",
            &transcript_hash,
            &mut self.handshake_secrets.0,
        );
        hkdf_expand_label(
            &handshake_secret,
            b"s hs traffic",
            &transcript_hash,
            &mut self.handshake_secrets.1,
        );
        self.new_handshake_secrets = Some(Secrets {
            suite: self.suite,
            client: self.handshake_secrets.0,
            server: self.handshake_secrets.1,
        });
        hkdf_expand_label(
            &handshake_secret,
            b"derived",
            &empty_hash,
            &mut self.master_salt,
        );
    }

    /// Sets [`Handshake::new_application_secrets`]. The transcript must contain all the
    /// messages up to the end of the flight of the server.
    fn derive_application_secrets(&mut self) {
        let transcript_hash = <[u8; 32]>::from(sha2::Digest::finalize(self.transcript.clone()));
        let master_secret = hkdf_extract(&self.master_salt, &[0; 32]);
        let mut secrets = Secrets {
            suite: self.suite,
            client: [0; 32],
            server: [0; 32],
        };
        hkdf_expand_label(
            &master_secret,
            b"c ap traffic",
            &transcript_hash,
            &mut secrets.client,
        );
        hkdf_expand_label(
            &master_secret,
            b"s ap traffic",
            &transcript_hash,
            &mut secrets.server,
        );
        self.new_application_secrets = Some(secrets);
    }
}

/// Returns the content that is signed in `CertificateVerify` messages.
///
/// `transcript_hash` is the hash of all the handshake messages that precede the
/// `CertificateVerify` message.
fn certificate_verify_content(signed_by_server: bool, transcript_hash: &[u8; 32]) -> Vec<u8> {
    let mut content = Vec::with_capacity(130);
    content.extend_from_slice(&[0x20; 64]);
    content.extend_from_slice(if signed_by_server {
        b"TLS 1.3, server CertificateVerify"
    } else {
        b"TLS 1.3, client CertificateVerify"
    });
    content.push(0);
    content.extend_from_slice(transcript_hash);
    content
}

/// Value of the random field that distinguishes a `HelloRetryRequest` from a `ServerHello`.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Bytes that precede an Ed25519 public key in the DER encoding of its `SubjectPublicKeyInfo`.
const ED25519_SUBJECT_PUBLIC_KEY_INFO_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Reads a big endian integer of `prefix_len` bytes at the start of `data`, and returns the
/// bytes that follow it whose number is equal to this integer, followed with the rest of the
/// data. Returns `None` if `data` is too short.
fn split_length_prefixed(data: &[u8], prefix_len: usize) -> Option<(&[u8], &[u8])> {
    let (prefix, rest) = data.split_at_checked(prefix_len)?;
    let len = prefix
        .iter()
        .fold(0usize, |len, byte| (len << 8) | usize::from(*byte));
    rest.split_at_checked(len)
}

/// Overwrites the `prefix_len` bytes of `out` at `position` with the number of bytes that
/// follow them, in big endian.
///
/// # Panic
///
/// Panics if the number of bytes doesn't fit in `prefix_len` bytes.
fn finish_length_prefix(out: &mut [u8], position: usize, prefix_len: usize) {
    let len = out.len() - position - prefix_len;
    assert!(prefix_len >= 8 || len < 1 << (prefix_len * 8));
    let len = u64::try_from(len)
        .unwrap_or_else(|_| unreachable!())
        .to_be_bytes();
    out[position..position + prefix_len].copy_from_slice(&len[8 - prefix_len..]);
}
