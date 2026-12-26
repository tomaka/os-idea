//! Cryptographic primitives used to protect QUIC packets, as defined by RFC 9001.
//!
//! Every packet is encrypted and authenticated with a [`PacketKey`], and some parts of its header
//! are then hidden using a [`HeaderKey`]. Both are derived from a 32 bytes secret, which is
//! either derived from the connection identifier chosen by the client (see [`initial_secrets`])
//! or produced by the TLS handshake.

use alloc::vec::Vec;

/// Algorithms that protect packets. All the supported cipher suites use SHA-256 as their hash
/// function.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum CipherSuite {
    /// `TLS_AES_128_GCM_SHA256`. Always used for initial packets.
    Aes128GcmSha256,
    /// `TLS_CHACHA20_POLY1305_SHA256`.
    ChaCha20Poly1305Sha256,
}

/// Error returned by [`PacketKey::decrypt`] if the packet isn't authentic.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DecryptError;

/// Key that encrypts and authenticates the payload of packets, in one direction.
pub struct PacketKey {
    /// Cipher, initialized with the key.
    cipher: PacketCipher,
    /// Combined with the number of each packet in order to obtain the nonce of that packet.
    iv: [u8; 12],
}

/// See [`PacketKey::cipher`].
// Keys are created rarely and live for a long time, and an indirection would only add an
// allocation. Whether the lint triggers depends on the target.
#[allow(clippy::large_enum_variant)]
enum PacketCipher {
    Aes128Gcm(aes_gcm::Aes128Gcm),
    ChaCha20Poly1305(chacha20poly1305::ChaCha20Poly1305),
}

impl PacketKey {
    /// Derives the key from the given secret.
    pub fn new(suite: CipherSuite, secret: &[u8; 32]) -> Self {
        let mut iv = [0; 12];
        hkdf_expand_label(secret, b"quic iv", &[], &mut iv);
        let cipher = match suite {
            CipherSuite::Aes128GcmSha256 => {
                let mut key = [0; 16];
                hkdf_expand_label(secret, b"quic key", &[], &mut key);
                PacketCipher::Aes128Gcm(aes_gcm::KeyInit::new(&key.into()))
            }
            CipherSuite::ChaCha20Poly1305Sha256 => {
                let mut key = [0; 32];
                hkdf_expand_label(secret, b"quic key", &[], &mut key);
                PacketCipher::ChaCha20Poly1305(chacha20poly1305::KeyInit::new(&key.into()))
            }
        };
        PacketKey { cipher, iv }
    }

    /// Encrypts `payload` in place, and returns the authentication tag that must be appended
    /// to it. `header` is the header of the packet without any header protection.
    pub fn encrypt(&self, packet_number: u64, header: &[u8], payload: &mut [u8]) -> [u8; 16] {
        let mut nonce = self.iv;
        for (nonce_byte, number_byte) in nonce[4..].iter_mut().zip(packet_number.to_be_bytes()) {
            *nonce_byte ^= number_byte;
        }
        // Encryption can only fail if the payload is larger than what the algorithms support,
        // which is far larger than any UDP datagram.
        match &self.cipher {
            PacketCipher::Aes128Gcm(cipher) => aes_gcm::aead::AeadInOut::encrypt_inout_detached(
                cipher,
                &nonce.into(),
                header,
                payload.into(),
            )
            .unwrap_or_else(|_| unreachable!())
            .into(),
            PacketCipher::ChaCha20Poly1305(cipher) => {
                chacha20poly1305::aead::AeadInOut::encrypt_inout_detached(
                    cipher,
                    &nonce.into(),
                    header,
                    payload.into(),
                )
                .unwrap_or_else(|_| unreachable!())
                .into()
            }
        }
    }

    /// Verifies that `header` and `payload` match the authentication tag, and if so decrypts
    /// `payload` in place. `header` is the header of the packet without any header protection.
    ///
    /// If an error is returned, the content of `payload` is unspecified.
    pub fn decrypt(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), DecryptError> {
        let mut nonce = self.iv;
        for (nonce_byte, number_byte) in nonce[4..].iter_mut().zip(packet_number.to_be_bytes()) {
            *nonce_byte ^= number_byte;
        }
        match &self.cipher {
            PacketCipher::Aes128Gcm(cipher) => aes_gcm::aead::AeadInOut::decrypt_inout_detached(
                cipher,
                &nonce.into(),
                header,
                payload.into(),
                &(*tag).into(),
            )
            .map_err(|_| DecryptError),
            PacketCipher::ChaCha20Poly1305(cipher) => {
                chacha20poly1305::aead::AeadInOut::decrypt_inout_detached(
                    cipher,
                    &nonce.into(),
                    header,
                    payload.into(),
                    &(*tag).into(),
                )
                .map_err(|_| DecryptError)
            }
        }
    }
}

/// Key that hides the packet number and some bits of the first byte of packets, in one
/// direction.
pub struct HeaderKey(HeaderCipher);

/// See [`HeaderKey`].
// Same remark as for `PacketCipher`.
#[allow(clippy::large_enum_variant)]
enum HeaderCipher {
    Aes128(aes_gcm::aes::Aes128),
    ChaCha20([u8; 32]),
}

impl HeaderKey {
    /// Derives the key from the given secret.
    pub fn new(suite: CipherSuite, secret: &[u8; 32]) -> Self {
        match suite {
            CipherSuite::Aes128GcmSha256 => {
                let mut key = [0; 16];
                hkdf_expand_label(secret, b"quic hp", &[], &mut key);
                HeaderKey(HeaderCipher::Aes128(aes_gcm::KeyInit::new(&key.into())))
            }
            CipherSuite::ChaCha20Poly1305Sha256 => {
                let mut key = [0; 32];
                hkdf_expand_label(secret, b"quic hp", &[], &mut key);
                HeaderKey(HeaderCipher::ChaCha20(key))
            }
        }
    }

    /// Returns the mask of a packet. `sample` is the 16 bytes of the encrypted payload that
    /// start 4 bytes after the start of the packet number.
    ///
    /// Some of the bits of the first byte of the mask must be XOR'ed with the first byte of the
    /// packet, and the following bytes with the packet number.
    pub fn mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        let mut mask = [0; 5];
        match &self.0 {
            HeaderCipher::Aes128(cipher) => {
                let mut block = (*sample).into();
                aes_gcm::aes::cipher::BlockCipherEncrypt::encrypt_block(cipher, &mut block);
                mask.copy_from_slice(&block[..5]);
            }
            HeaderCipher::ChaCha20(key) => {
                // The first 4 bytes of the sample are the block counter, and the rest the nonce.
                let [c0, c1, c2, c3, nonce @ ..] = *sample;
                let mut cipher =
                    <chacha20::ChaCha20 as chacha20::KeyIvInit>::new(&(*key).into(), &nonce.into());
                chacha20::cipher::StreamCipherSeek::seek(
                    &mut cipher,
                    u64::from(u32::from_le_bytes([c0, c1, c2, c3])) * 64,
                );
                chacha20::cipher::StreamCipher::apply_keystream(&mut cipher, &mut mask);
            }
        }
        mask
    }
}

/// Computes the `HKDF-Expand-Label` function of TLS 1.3 with SHA-256, and writes its output to
/// `out`. `label` must not include the `tls13 ` prefix.
///
/// # Panic
///
/// Panics if `label` is longer than 249 bytes, if `context` is longer than 255 bytes, or if
/// `out` is longer than 8160 bytes.
pub fn hkdf_expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let mut info = Vec::with_capacity(10 + label.len() + context.len());
    info.extend_from_slice(
        &u16::try_from(out.len())
            .unwrap_or_else(|_| panic!())
            .to_be_bytes(),
    );
    info.push(u8::try_from(6 + label.len()).unwrap_or_else(|_| panic!()));
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(u8::try_from(context.len()).unwrap_or_else(|_| panic!()));
    info.extend_from_slice(context);
    let Ok(hkdf) = hkdf::Hkdf::<sha2::Sha256>::from_prk(secret) else {
        // The secret has the same length as the output of the hash function.
        unreachable!()
    };
    hkdf.expand(&info, out).unwrap_or_else(|_| panic!());
}

/// Computes the `HKDF-Extract` function with SHA-256.
#[inline]
pub fn hkdf_extract(salt: &[u8], input_key_material: &[u8]) -> [u8; 32] {
    hkdf::Hkdf::<sha2::Sha256>::extract(Some(salt), input_key_material)
        .0
        .into()
}

/// Returns the secret that protects the initial packets sent by the client, followed with the
/// one that protects the initial packets sent by the server.
///
/// `destination_connection_id` is the destination connection identifier of the first initial
/// packet sent by the client, or of the first one after a retry.
pub fn initial_secrets(destination_connection_id: &[u8]) -> ([u8; 32], [u8; 32]) {
    let initial_secret = hkdf_extract(
        &[
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
            0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
        ],
        destination_connection_id,
    );
    let mut client = [0; 32];
    hkdf_expand_label(&initial_secret, b"client in", &[], &mut client);
    let mut server = [0; 32];
    hkdf_expand_label(&initial_secret, b"server in", &[], &mut server);
    (client, server)
}

/// Computes the integrity tag found at the end of retry packets.
///
/// `original_destination_connection_id` is the destination connection identifier of the packet
/// that the retry packet is a response to, and `retry_packet` is the entire retry packet
/// without its tag.
///
/// # Panic
///
/// Panics if `original_destination_connection_id` is longer than 255 bytes.
pub fn retry_integrity_tag(
    original_destination_connection_id: &[u8],
    retry_packet: &[u8],
) -> [u8; 16] {
    let mut pseudo_packet =
        Vec::with_capacity(1 + original_destination_connection_id.len() + retry_packet.len());
    pseudo_packet
        .push(u8::try_from(original_destination_connection_id.len()).unwrap_or_else(|_| panic!()));
    pseudo_packet.extend_from_slice(original_destination_connection_id);
    pseudo_packet.extend_from_slice(retry_packet);
    let cipher = <aes_gcm::Aes128Gcm as aes_gcm::KeyInit>::new(
        &[
            0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68,
            0xc8, 0x4e,
        ]
        .into(),
    );
    aes_gcm::aead::AeadInOut::encrypt_inout_detached(
        &cipher,
        &[
            0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
        ]
        .into(),
        &pseudo_packet,
        (&mut [][..]).into(),
    )
    .unwrap_or_else(|_| unreachable!())
    .into()
}

/// Computes the token found at the end of the stateless resets of a connection identifier
/// issued by the local endpoint.
///
/// `key` is a secret generated when the endpoint is created.
pub fn stateless_reset_token(key: &[u8; 32], connection_id: &[u8]) -> [u8; 16] {
    let Ok(mut mac) = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(key) else {
        // HMAC accepts keys of any length.
        unreachable!()
    };
    hmac::Mac::update(&mut mac, connection_id);
    let output = hmac::Mac::finalize(mac).into_bytes();
    let mut token = [0; 16];
    token.copy_from_slice(&output[..16]);
    token
}
