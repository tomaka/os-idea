// Copyright 2026  Pierre Krieger

//! Cryptography of QUIC, on top of `rustls` and of the pure Rust algorithms of RustCrypto.
//!
//! `quinn-proto` only contains its integration with `rustls` when it is compiled with `ring` or
//! `aws-lc-rs`, which both contain C code and thus need a C compiler that targets Wasm. This
//! module contains the client side of that integration instead: [`ClientConfig`] and [`Session`]
//! run the TLS 1.3 handshake of a connection, and [`HmacSha256Key`] authenticates the stateless
//! resets of an endpoint.
//!
//! The provider of `rustls` based on RustCrypto doesn't implement the protection of QUIC
//! packets, which this module also contains, for `TLS13_AES_128_GCM_SHA256` only. See
//! [`TLS13_AES_128_GCM_SHA256`].
//!
//! Only the version 1 of QUIC is supported.

use alloc::{boxed::Box, format, string::ToString as _, sync::Arc, vec::Vec};
use core::any::Any;

/// The `TLS13_AES_128_GCM_SHA256` cipher suite of `rustls-rustcrypto`, with the addition of the
/// protection of QUIC packets, which [`Session`] requires.
///
/// It is the cipher suite that protects the initial packets of every QUIC connection, and that
/// every implementation of TLS 1.3 must support. It must be the only cipher suite of the
/// [`rustls::ClientConfig`] passed to [`ClientConfig`].
pub static TLS13_AES_128_GCM_SHA256: rustls::Tls13CipherSuite =
    match rustls_rustcrypto::TLS13_AES_128_GCM_SHA256 {
        rustls::SupportedCipherSuite::Tls13(suite) => rustls::Tls13CipherSuite {
            common: rustls::crypto::CipherSuiteCommon {
                suite: rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
                hash_provider: suite.common.hash_provider,
                // Maximum number of packets that can be encrypted with one AES-GCM key, as
                // defined by RFC 9001.
                confidentiality_limit: 1 << 23,
            },
            hkdf_provider: suite.hkdf_provider,
            aead_alg: suite.aead_alg,
            quic: Some(&Aes128GcmPacketProtection),
        },
        // There is another variant if a program of the workspace enables TLS 1.2 in `rustls`.
        #[allow(unreachable_patterns)]
        _ => unreachable!(),
    };

/// Protection of QUIC packets with AES-128-GCM, as defined by RFC 9001.
struct Aes128GcmPacketProtection;

impl rustls::quic::Algorithm for Aes128GcmPacketProtection {
    fn packet_key(
        &self,
        key: rustls::crypto::cipher::AeadKey,
        iv: rustls::crypto::cipher::Iv,
    ) -> Box<dyn rustls::quic::PacketKey> {
        let Ok(cipher) = <aes_gcm::Aes128Gcm as aes_gcm::KeyInit>::new_from_slice(key.as_ref())
        else {
            // `rustls` passes keys of `aead_key_len` bytes.
            unreachable!()
        };
        Box::new(Aes128GcmPacketKey { cipher, iv })
    }

    fn header_protection_key(
        &self,
        key: rustls::crypto::cipher::AeadKey,
    ) -> Box<dyn rustls::quic::HeaderProtectionKey> {
        let Ok(cipher) = <aes_gcm::aes::Aes128 as aes_gcm::KeyInit>::new_from_slice(key.as_ref())
        else {
            // `rustls` passes keys of `aead_key_len` bytes.
            unreachable!()
        };
        Box::new(Aes128HeaderProtectionKey(cipher))
    }

    #[inline]
    fn aead_key_len(&self) -> usize {
        16
    }
}

/// Key that encrypts and authenticates the payload of QUIC packets.
struct Aes128GcmPacketKey {
    cipher: aes_gcm::Aes128Gcm,
    /// Combined with the number of each packet in order to obtain the nonce of that packet.
    iv: rustls::crypto::cipher::Iv,
}

impl rustls::quic::PacketKey for Aes128GcmPacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<rustls::quic::Tag, rustls::Error> {
        let nonce = rustls::crypto::cipher::Nonce::new(&self.iv, packet_number).0;
        let tag = aes_gcm::aead::AeadInOut::encrypt_inout_detached(
            &self.cipher,
            &nonce.into(),
            header,
            payload.into(),
        )
        .map_err(|_| rustls::Error::EncryptError)?;
        Ok(rustls::quic::Tag::from(tag.as_slice()))
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], rustls::Error> {
        // The payload ends with the authentication tag.
        let Some((ciphertext, tag)) = payload
            .len()
            .checked_sub(16)
            .and_then(|tag_offset| payload.split_at_mut_checked(tag_offset))
        else {
            return Err(rustls::Error::DecryptError);
        };
        let tag = <[u8; 16]>::try_from(&*tag).unwrap_or_else(|_| unreachable!());
        let nonce = rustls::crypto::cipher::Nonce::new(&self.iv, packet_number).0;
        aes_gcm::aead::AeadInOut::decrypt_inout_detached(
            &self.cipher,
            &nonce.into(),
            header,
            (&mut *ciphertext).into(),
            &tag.into(),
        )
        .map_err(|_| rustls::Error::DecryptError)?;
        Ok(ciphertext)
    }

    #[inline]
    fn tag_len(&self) -> usize {
        16
    }

    #[inline]
    fn confidentiality_limit(&self) -> u64 {
        1 << 23
    }

    #[inline]
    fn integrity_limit(&self) -> u64 {
        1 << 52
    }
}

/// Key that hides the number of QUIC packets and some of the bits of their first byte.
struct Aes128HeaderProtectionKey(aes_gcm::aes::Aes128);

impl Aes128HeaderProtectionKey {
    /// Applies or removes the protection, which are the same operation except for where the
    /// length of the packet number is read from. `first` is the first byte of the packet,
    /// `packet_number` starts with the packet number, and `sample` is 16 bytes of the encrypted
    /// payload.
    fn xor_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
        is_protected: bool,
    ) -> Result<(), rustls::Error> {
        // The mask is the sample encrypted with AES.
        let Ok(mask) = <[u8; 16]>::try_from(sample) else {
            return Err(rustls::Error::General(
                "invalid header protection sample".to_string(),
            ));
        };
        let mut mask = mask.into();
        aes_gcm::aes::cipher::BlockCipherEncrypt::encrypt_block(&self.0, &mut mask);
        let [first_mask, packet_number_mask @ ..] = <[u8; 16]>::from(mask);

        // Four bits of the first byte are protected in packets with a long header, which are
        // the ones whose highest bit is set, and five bits in the others. The lowest two bits,
        // which are among the protected ones, are the length of the packet number minus one.
        let first_mask = first_mask & if *first & 0x80 == 0x80 { 0x0f } else { 0x1f };
        let first_plain = if is_protected {
            *first ^ first_mask
        } else {
            *first
        };
        *first ^= first_mask;
        for (byte, mask) in packet_number
            .iter_mut()
            .zip(packet_number_mask)
            .take(usize::from(first_plain & 0x03) + 1)
        {
            *byte ^= mask;
        }
        Ok(())
    }
}

impl rustls::quic::HeaderProtectionKey for Aes128HeaderProtectionKey {
    #[inline]
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        self.xor_in_place(sample, first, packet_number, false)
    }

    #[inline]
    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        self.xor_in_place(sample, first, packet_number, true)
    }

    #[inline]
    fn sample_len(&self) -> usize {
        16
    }
}

/// Adapter between the packet keys of `rustls` and the ones of `quinn-proto`.
struct PacketKeyAdapter(Box<dyn rustls::quic::PacketKey>);

impl quinn_proto::crypto::PacketKey for PacketKeyAdapter {
    /// # Panic
    ///
    /// Panics if `buf` is shorter than `header_len` plus the length of the authentication tag.
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        // `buf` contains the header, the payload, and room for the authentication tag.
        let Some((header, payload, tag)) =
            buf.split_at_mut_checked(header_len)
                .and_then(|(header, after_header)| {
                    let tag_offset = after_header.len().checked_sub(self.0.tag_len())?;
                    let (payload, tag) = after_header.split_at_mut(tag_offset);
                    Some((header, payload, tag))
                })
        else {
            panic!()
        };
        let Ok(computed_tag) = self.0.encrypt_in_place(packet, header, payload) else {
            // The encryption only fails if the payload is larger than what AES-GCM supports,
            // which is far more than a packet.
            unreachable!()
        };
        tag.copy_from_slice(computed_tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut bytes::BytesMut,
    ) -> Result<(), quinn_proto::crypto::CryptoError> {
        let plaintext_len = self
            .0
            .decrypt_in_place(packet, header, payload.as_mut())
            .map_err(|_| quinn_proto::crypto::CryptoError)?
            .len();
        payload.truncate(plaintext_len);
        Ok(())
    }

    #[inline]
    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    #[inline]
    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    #[inline]
    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

/// Adapter between the header protection keys of `rustls` and the ones of `quinn-proto`.
struct HeaderKeyAdapter(Box<dyn rustls::quic::HeaderProtectionKey>);

impl quinn_proto::crypto::HeaderKey for HeaderKeyAdapter {
    /// # Panic
    ///
    /// Panics if `pn_offset` is 0 or if `packet` is shorter than `pn_offset` plus 4 bytes plus
    /// the size of the sample.
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        // The packet number is at most 4 bytes long, and is followed with the sample.
        let Some((header, sample)) = packet.split_at_mut_checked(pn_offset + 4) else {
            panic!()
        };
        let (Some((first, packet_number)), Some(sample)) = (
            header
                .split_at_mut_checked(pn_offset)
                .and_then(|(before, packet_number)| Some((before.first_mut()?, packet_number))),
            sample.get(..self.0.sample_len()),
        ) else {
            panic!()
        };
        self.0
            .decrypt_in_place(sample, first, packet_number)
            .unwrap_or_else(|_| unreachable!());
    }

    /// # Panic
    ///
    /// Panics if `pn_offset` is 0 or if `packet` is shorter than `pn_offset` plus 4 bytes plus
    /// the size of the sample.
    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        // The packet number is at most 4 bytes long, and is followed with the sample.
        let Some((header, sample)) = packet.split_at_mut_checked(pn_offset + 4) else {
            panic!()
        };
        let (Some((first, packet_number)), Some(sample)) = (
            header
                .split_at_mut_checked(pn_offset)
                .and_then(|(before, packet_number)| Some((before.first_mut()?, packet_number))),
            sample.get(..self.0.sample_len()),
        ) else {
            panic!()
        };
        self.0
            .encrypt_in_place(sample, first, packet_number)
            .unwrap_or_else(|_| unreachable!());
    }

    #[inline]
    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

/// HMAC-SHA256 key, to pass to [`quinn_proto::EndpointConfig::new`].
pub struct HmacSha256Key(hmac::Hmac<sha2::Sha256>);

impl HmacSha256Key {
    /// Builds a key from the given bytes, which should be random.
    pub fn new(key: &[u8; 64]) -> Self {
        let Ok(key) = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(key) else {
            // HMAC accepts keys of any length.
            unreachable!()
        };
        HmacSha256Key(key)
    }
}

impl quinn_proto::crypto::HmacKey for HmacSha256Key {
    /// # Panic
    ///
    /// Panics if the length of `signature_out` isn't [`HmacSha256Key::signature_len`].
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let mut mac = self.0.clone();
        hmac::Mac::update(&mut mac, data);
        signature_out.copy_from_slice(&hmac::Mac::finalize(mac).into_bytes());
    }

    #[inline]
    fn signature_len(&self) -> usize {
        32
    }

    fn verify(
        &self,
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), quinn_proto::crypto::CryptoError> {
        let mut mac = self.0.clone();
        hmac::Mac::update(&mut mac, data);
        hmac::Mac::verify_slice(mac, signature).map_err(|_| quinn_proto::crypto::CryptoError)
    }
}

/// TLS configuration of the connections of a QUIC client, to pass to
/// [`quinn_proto::ClientConfig::new`].
///
/// The configuration must have TLS 1.3 enabled, and [`TLS13_AES_128_GCM_SHA256`] must be its
/// only cipher suite.
pub struct ClientConfig(pub Arc<rustls::ClientConfig>);

impl quinn_proto::crypto::ClientConfig for ClientConfig {
    /// # Panic
    ///
    /// Panics if the configuration doesn't fulfill the requirements of [`ClientConfig`].
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &quinn_proto::transport_parameters::TransportParameters,
    ) -> Result<Box<dyn quinn_proto::crypto::Session>, quinn_proto::ConnectError> {
        if version != 1 {
            return Err(quinn_proto::ConnectError::UnsupportedVersion);
        }
        let server_name = rustls::pki_types::ServerName::try_from(server_name)
            .map_err(|_| quinn_proto::ConnectError::InvalidServerName(server_name.to_string()))?
            .to_owned();
        let mut encoded_params = Vec::new();
        params.write(&mut encoded_params);
        let Ok(connection) = rustls::quic::ClientConnection::new(
            self.0.clone(),
            rustls::quic::Version::V1,
            server_name,
            encoded_params,
        ) else {
            // The configuration doesn't fulfill the requirements of `ClientConfig`.
            panic!()
        };
        Ok(Box::new(Session {
            connection: rustls::quic::Connection::Client(connection),
            got_handshake_data: false,
            next_secrets: None,
        }))
    }
}

/// TLS 1.3 handshake of a QUIC connection, on the client side.
pub struct Session {
    /// Always a [`rustls::quic::Connection::Client`].
    connection: rustls::quic::Connection,
    /// `true` if [`quinn_proto::crypto::Session::read_handshake`] has reported that the data
    /// of the handshake is available.
    got_handshake_data: bool,
    /// Secrets that the next packet keys are derived from, once the handshake has finished.
    next_secrets: Option<rustls::quic::Secrets>,
}

impl quinn_proto::crypto::Session for Session {
    fn initial_keys(
        &self,
        dst_cid: &quinn_proto::ConnectionId,
        side: quinn_proto::Side,
    ) -> quinn_proto::crypto::Keys {
        let keys = rustls::quic::Keys::initial(
            rustls::quic::Version::V1,
            &TLS13_AES_128_GCM_SHA256,
            &Aes128GcmPacketProtection,
            dst_cid,
            match side {
                quinn_proto::Side::Client => rustls::Side::Client,
                quinn_proto::Side::Server => rustls::Side::Server,
            },
        );
        quinn_proto::crypto::Keys {
            header: quinn_proto::crypto::KeyPair {
                local: Box::new(HeaderKeyAdapter(keys.local.header)),
                remote: Box::new(HeaderKeyAdapter(keys.remote.header)),
            },
            packet: quinn_proto::crypto::KeyPair {
                local: Box::new(PacketKeyAdapter(keys.local.packet)),
                remote: Box::new(PacketKeyAdapter(keys.remote.packet)),
            },
        }
    }

    /// The `Any` is an `Option<Vec<u8>>` that contains the protocol negotiated with ALPN.
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(
            self.connection.alpn_protocol().map(<[u8]>::to_vec),
        ))
    }

    /// The `Any` is a `Vec<rustls::pki_types::CertificateDer<'static>>`.
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        let certificates = self
            .connection
            .peer_certificates()?
            .iter()
            .map(|certificate| certificate.clone().into_owned())
            .collect::<Vec<_>>();
        Some(Box::new(certificates))
    }

    /// Always `None`, as sending data before the end of the handshake isn't supported.
    #[inline]
    fn early_crypto(
        &self,
    ) -> Option<(
        Box<dyn quinn_proto::crypto::HeaderKey>,
        Box<dyn quinn_proto::crypto::PacketKey>,
    )> {
        None
    }

    #[inline]
    fn early_data_accepted(&self) -> Option<bool> {
        match self.connection {
            rustls::quic::Connection::Client(ref connection) => {
                Some(connection.is_early_data_accepted())
            }
            rustls::quic::Connection::Server(_) => unreachable!(),
        }
    }

    #[inline]
    fn is_handshaking(&self) -> bool {
        self.connection.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, quinn_proto::TransportError> {
        // `quinn-proto` doesn't indicate which packet number space the data comes from, which
        // the replacement of this function requires.
        #[expect(deprecated)]
        let outcome = self.connection.read_hs(buf);
        if let Err(err) = outcome {
            return Err(match self.connection.alert() {
                Some(alert) => quinn_proto::TransportError {
                    code: quinn_proto::TransportErrorCode::crypto(alert.into()),
                    frame: None,
                    reason: err.to_string(),
                },
                None => quinn_proto::TransportError {
                    code: quinn_proto::TransportErrorCode::PROTOCOL_VIOLATION,
                    frame: None,
                    reason: format!("TLS error: {err}"),
                },
            });
        }
        // `rustls` doesn't indicate when the negotiation of ALPN finishes, which is when the
        // data of the handshake becomes available.
        if !self.got_handshake_data
            && (self.connection.alpn_protocol().is_some() || !self.connection.is_handshaking())
        {
            self.got_handshake_data = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(
        &self,
    ) -> Result<
        Option<quinn_proto::transport_parameters::TransportParameters>,
        quinn_proto::TransportError,
    > {
        let Some(mut encoded_params) = self.connection.quic_transport_parameters() else {
            return Ok(None);
        };
        Ok(Some(
            quinn_proto::transport_parameters::TransportParameters::read(
                quinn_proto::Side::Client,
                &mut encoded_params,
            )?,
        ))
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<quinn_proto::crypto::Keys> {
        let keys = match self.connection.write_hs(buf)? {
            rustls::quic::KeyChange::Handshake { keys } => keys,
            rustls::quic::KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                keys
            }
        };
        Some(quinn_proto::crypto::Keys {
            header: quinn_proto::crypto::KeyPair {
                local: Box::new(HeaderKeyAdapter(keys.local.header)),
                remote: Box::new(HeaderKeyAdapter(keys.remote.header)),
            },
            packet: quinn_proto::crypto::KeyPair {
                local: Box::new(PacketKeyAdapter(keys.local.packet)),
                remote: Box::new(PacketKeyAdapter(keys.remote.packet)),
            },
        })
    }

    fn next_1rtt_keys(
        &mut self,
    ) -> Option<quinn_proto::crypto::KeyPair<Box<dyn quinn_proto::crypto::PacketKey>>> {
        let keys = self.next_secrets.as_mut()?.next_packet_keys();
        Some(quinn_proto::crypto::KeyPair {
            local: Box::new(PacketKeyAdapter(keys.local)),
            remote: Box::new(PacketKeyAdapter(keys.remote)),
        })
    }

    fn is_valid_retry(
        &self,
        orig_dst_cid: &quinn_proto::ConnectionId,
        header: &[u8],
        payload: &[u8],
    ) -> bool {
        // A `Retry` packet ends with an authentication tag, which is the tag that AES-128-GCM
        // produces when it encrypts nothing with the key and nonce below, which are defined by
        // RFC 9001, and with as associated data the connection identifier that the client has
        // initially sent to, preceded with its length, followed with the rest of the packet.
        let Some((token, tag)) = payload
            .len()
            .checked_sub(16)
            .and_then(|tag_offset| payload.split_at_checked(tag_offset))
        else {
            return false;
        };
        let tag = <[u8; 16]>::try_from(tag).unwrap_or_else(|_| unreachable!());
        // Connection identifiers are at most 20 bytes long.
        let mut pseudo_packet =
            Vec::from([u8::try_from(orig_dst_cid.len()).unwrap_or_else(|_| unreachable!())]);
        pseudo_packet.extend_from_slice(orig_dst_cid);
        pseudo_packet.extend_from_slice(header);
        pseudo_packet.extend_from_slice(token);

        let key = [
            0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68,
            0xc8, 0x4e,
        ];
        let nonce = [
            0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
        ];
        let cipher = <aes_gcm::Aes128Gcm as aes_gcm::KeyInit>::new(&key.into());
        aes_gcm::aead::AeadInOut::decrypt_inout_detached(
            &cipher,
            &nonce.into(),
            &pseudo_packet,
            (&mut [][..]).into(),
            &tag.into(),
        )
        .is_ok()
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), quinn_proto::crypto::ExportKeyingMaterialError> {
        self.connection
            .export_keying_material(output, label, Some(context))
            .map(|_| ())
            .map_err(|_| quinn_proto::crypto::ExportKeyingMaterialError)
    }
}
