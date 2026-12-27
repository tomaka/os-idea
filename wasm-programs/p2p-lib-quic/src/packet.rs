//! Encoding and decoding of the headers of QUIC packets, and application and removal of the
//! protection of packets, as defined by RFC 9000 and RFC 9001.
//!
//! A UDP datagram contains one or more packets. Use [`decode_header`] to find out the
//! boundaries of the first packet of a datagram and the fields that aren't protected. If the
//! packet is protected, use [`remove_header_protection`] then [`decode_packet_number`] then
//! [`decrypt`].
//!
//! In order to build a packet, use [`encode_long_header`] or [`encode_short_header`], append
//! the payload followed with 16 bytes reserved for the authentication tag, then call [`seal`].

use crate::{
    crypto::{DecryptError, HeaderKey, PacketKey},
    varint,
};
use alloc::vec::Vec;
use core::{fmt, ops::Range};

/// Connection identifier found in the header of packets. Between 0 and 20 bytes.
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
pub struct Cid {
    /// Number of bytes of `bytes` that are part of the identifier.
    len: u8,
    /// The identifier, followed with zeroes.
    bytes: [u8; 20],
}

impl Cid {
    /// Builds an identifier from its bytes. Returns `None` if longer than 20 bytes.
    pub fn new(bytes: &[u8]) -> Option<Self> {
        let mut out = Cid {
            len: u8::try_from(bytes.len()).ok()?,
            bytes: [0; 20],
        };
        out.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(out)
    }
}

impl AsRef<[u8]> for Cid {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl fmt::Debug for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.as_ref() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Type of a packet.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PacketType {
    /// Long header packet whose version isn't the version 1 of QUIC, and isn't a version
    /// negotiation packet either.
    UnsupportedVersion,
    /// Version negotiation packet. Not protected.
    VersionNegotiation,
    /// Initial packet.
    Initial,
    /// 0-RTT packet.
    ZeroRtt,
    /// Handshake packet.
    Handshake,
    /// Retry packet. Not protected, but ends with an integrity tag.
    Retry,
    /// Packet with a short header, also called 1-RTT packet.
    Short,
}

/// Fields of the header of a packet that can be read without removing its protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Type of the packet.
    pub ty: PacketType,
    /// Destination connection identifier.
    pub dcid: Cid,
    /// Source connection identifier. Empty for [`PacketType::Short`].
    pub scid: Cid,
    /// Position within the packet of the address validation token of [`PacketType::Initial`]
    /// and [`PacketType::Retry`] packets, or of the list of versions of
    /// [`PacketType::VersionNegotiation`] packets. Empty for other types.
    pub token: Range<usize>,
    /// Offset within the packet of the packet number. Equal to [`Header::len`] for the types
    /// of packets that aren't protected.
    pub pn_offset: usize,
    /// Length of the packet in bytes, including its header. The next packet of the datagram,
    /// if any, immediately follows.
    pub len: usize,
}

/// Decodes the header of the first packet of the given datagram.
///
/// `local_cid_len` is the length of the destination connection identifier of packets with a
/// short header.
///
/// Returns `None` if the packet is malformed, in which case the datagram must be discarded
/// altogether.
pub fn decode_header(datagram: &[u8], local_cid_len: usize) -> Option<Header> {
    let (&first, rest) = datagram.split_first()?;

    if first & 0x80 == 0 {
        if first & 0x40 == 0 {
            return None;
        }
        let dcid = Cid::new(rest.get(..local_cid_len)?)?;
        return Some(Header {
            ty: PacketType::Short,
            dcid,
            scid: Cid::new(&[])?,
            token: 0..0,
            pn_offset: 1 + local_cid_len,
            len: datagram.len(),
        });
    }

    let (version, rest) = rest.split_first_chunk::<4>()?;
    let version = u32::from_be_bytes(*version);
    let (&dcid_len, rest) = rest.split_first()?;
    let (dcid, rest) = rest.split_at_checked(usize::from(dcid_len))?;
    let (&scid_len, rest) = rest.split_first()?;
    let (scid, rest) = rest.split_at_checked(usize::from(scid_len))?;

    if version != 1 {
        // Versions other than 1 can use connection identifiers longer than 20 bytes. Packets
        // that do are discarded, as the specification permits.
        return Some(Header {
            ty: if version == 0 {
                PacketType::VersionNegotiation
            } else {
                PacketType::UnsupportedVersion
            },
            dcid: Cid::new(dcid)?,
            scid: Cid::new(scid)?,
            token: datagram.len() - rest.len()..datagram.len(),
            pn_offset: datagram.len(),
            len: datagram.len(),
        });
    }

    if first & 0x40 == 0 {
        return None;
    }
    let dcid = Cid::new(dcid)?;
    let scid = Cid::new(scid)?;

    let (ty, token, rest) = match (first >> 4) & 0b11 {
        0 => {
            let (token_len, rest) = varint::decode(rest)?;
            let (token, rest) = rest.split_at_checked(usize::try_from(token_len).ok()?)?;
            let token_start = datagram.len() - rest.len() - token.len();
            (
                PacketType::Initial,
                token_start..token_start + token.len(),
                rest,
            )
        }
        1 => (PacketType::ZeroRtt, 0..0, rest),
        2 => (PacketType::Handshake, 0..0, rest),
        _ => {
            // The retry token is followed with the 16 bytes of the integrity tag.
            let token_start = datagram.len() - rest.len();
            let token_end = datagram.len().checked_sub(16)?;
            if token_end < token_start {
                return None;
            }
            return Some(Header {
                ty: PacketType::Retry,
                dcid,
                scid,
                token: token_start..token_end,
                pn_offset: datagram.len(),
                len: datagram.len(),
            });
        }
    };

    let (length, rest) = varint::decode(rest)?;
    let length = usize::try_from(length).ok()?;
    if rest.len() < length {
        return None;
    }
    let pn_offset = datagram.len() - rest.len();
    Some(Header {
        ty,
        dcid,
        scid,
        token,
        pn_offset,
        len: pn_offset + length,
    })
}

/// Removes the header protection of the given packet, in place.
///
/// `pn_offset` is the offset of the packet number within the packet, as found in
/// [`Header::pn_offset`].
///
/// On success, returns the length in bytes of the encoded packet number, between 1 and 4, and
/// the encoded packet number. The first byte of the packet and its encoded packet number are
/// then no longer protected.
///
/// Returns `None`, and leaves the packet untouched, if the packet is too short to be valid.
pub fn remove_header_protection(
    packet: &mut [u8],
    pn_offset: usize,
    key: &HeaderKey,
) -> Option<(usize, u32)> {
    let sample = packet
        .get(pn_offset.checked_add(4)?..)?
        .first_chunk::<16>()?;
    let mask = key.mask(sample);
    let first = packet.first_mut()?;
    *first ^= mask[0] & if *first & 0x80 != 0 { 0x0f } else { 0x1f };
    let pn_len = usize::from(*first & 0b11) + 1;
    let mut truncated = 0;
    for (byte, mask) in packet[pn_offset..][..pn_len].iter_mut().zip(&mask[1..]) {
        *byte ^= mask;
        truncated = (truncated << 8) | u32::from(*byte);
    }
    Some((pn_len, truncated))
}

/// Recovers a full packet number from its encoding, as described by appendix A.3 of RFC 9000.
///
/// `largest` is the largest packet number that has been successfully processed so far in the
/// same packet number space, if any. `truncated` and `pn_len` are the values returned by
/// [`remove_header_protection`].
pub fn decode_packet_number(largest: Option<u64>, truncated: u32, pn_len: usize) -> u64 {
    let expected = largest.map_or(0, |largest| largest + 1);
    let window = 1u64 << (pn_len * 8);
    let half_window = window / 2;
    let candidate = (expected & !(window - 1)) | u64::from(truncated);
    if candidate + half_window <= expected && candidate < (1 << 62) - window {
        candidate + window
    } else if candidate > expected + half_window && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}

/// Verifies and decrypts in place the payload of a packet whose header protection has been
/// removed.
///
/// On success, returns the position of the decrypted payload within the packet.
pub fn decrypt(
    packet: &mut [u8],
    pn_offset: usize,
    pn_len: usize,
    packet_number: u64,
    key: &PacketKey,
) -> Result<Range<usize>, DecryptError> {
    let header_len = pn_offset + pn_len;
    let tag_offset = packet
        .len()
        .checked_sub(16)
        .filter(|tag_offset| *tag_offset >= header_len)
        .ok_or(DecryptError)?;
    let (header, payload) = packet.split_at_mut(header_len);
    let (payload, tag) = payload.split_at_mut(tag_offset - header_len);
    let tag = <[u8; 16]>::try_from(&*tag).unwrap_or_else(|_| unreachable!());
    key.decrypt(packet_number, header, payload, &tag)?;
    Ok(header_len..tag_offset)
}

/// Returns the number of bytes to use in order to encode the given packet number.
///
/// `largest_acked` is the largest packet number of the same packet number space that the remote
/// has acknowledged, if any.
pub fn packet_number_len(packet_number: u64, largest_acked: Option<u64>) -> usize {
    // The encoding must be able to represent more than twice the number of packets that the
    // remote might not have received yet.
    let num_unacked = largest_acked.map_or(packet_number + 1, |acked| packet_number - acked);
    match num_unacked {
        0..0x80 => 1,
        0x80..0x8000 => 2,
        0x8000..0x80_0000 => 3,
        _ => 4,
    }
}

/// Appends to `out` the header of a packet with a long header.
///
/// The length of the packet is left blank, and is filled by [`seal`]. `token` is ignored if
/// `ty` isn't [`PacketType::Initial`].
///
/// Returns the offset within `out` of the packet number.
///
/// # Panic
///
/// Panics if `ty` isn't [`PacketType::Initial`], [`PacketType::ZeroRtt`], or
/// [`PacketType::Handshake`], or if `pn_len` isn't between 1 and 4.
pub fn encode_long_header(
    out: &mut Vec<u8>,
    ty: PacketType,
    dcid: &Cid,
    scid: &Cid,
    token: &[u8],
    packet_number: u64,
    pn_len: usize,
) -> usize {
    assert!((1..=4).contains(&pn_len));
    let ty_bits = match ty {
        PacketType::Initial => 0,
        PacketType::ZeroRtt => 1,
        PacketType::Handshake => 2,
        _ => panic!(),
    };
    out.push(0xc0 | (ty_bits << 4) | u8::try_from(pn_len - 1).unwrap_or_else(|_| unreachable!()));
    out.extend_from_slice(&1u32.to_be_bytes());
    out.push(dcid.len);
    out.extend_from_slice(dcid.as_ref());
    out.push(scid.len);
    out.extend_from_slice(scid.as_ref());
    if let PacketType::Initial = ty {
        varint::encode(
            u64::try_from(token.len()).unwrap_or_else(|_| unreachable!()),
            out,
        );
        out.extend_from_slice(token);
    }
    // Length of the packet, as a 2 bytes variable-length integer.
    out.extend_from_slice(&[0x40, 0]);
    let pn_offset = out.len();
    out.extend_from_slice(&packet_number.to_be_bytes()[8 - pn_len..]);
    pn_offset
}

/// Appends to `out` the header of a packet with a short header.
///
/// Returns the offset within `out` of the packet number.
///
/// # Panic
///
/// Panics if `pn_len` isn't between 1 and 4.
pub fn encode_short_header(
    out: &mut Vec<u8>,
    dcid: &Cid,
    key_phase: bool,
    packet_number: u64,
    pn_len: usize,
) -> usize {
    assert!((1..=4).contains(&pn_len));
    out.push(
        0x40 | (u8::from(key_phase) << 2)
            | u8::try_from(pn_len - 1).unwrap_or_else(|_| unreachable!()),
    );
    out.extend_from_slice(dcid.as_ref());
    let pn_offset = out.len();
    out.extend_from_slice(&packet_number.to_be_bytes()[8 - pn_len..]);
    pn_offset
}

/// Protects a packet in place.
///
/// `packet` must contain a header written by [`encode_long_header`] or [`encode_short_header`],
/// followed with the payload, followed with 16 bytes which are overwritten with the
/// authentication tag. `pn_offset` is the offset of the packet number within `packet`.
///
/// # Panic
///
/// Panics if the payload is shorter than `4 - pn_len` bytes, or if the packet has a long header
/// and is larger than 16383 bytes.
pub fn seal(
    packet: &mut [u8],
    pn_offset: usize,
    pn_len: usize,
    packet_number: u64,
    packet_key: &PacketKey,
    header_key: &HeaderKey,
) {
    let is_long = packet[0] & 0x80 != 0;
    if is_long {
        let length = u16::try_from(packet.len() - pn_offset).unwrap_or_else(|_| panic!());
        assert!(length < 0x4000);
        packet[pn_offset - 2..pn_offset].copy_from_slice(&(0x4000 | length).to_be_bytes());
    }
    let tag_offset = packet.len() - 16;
    let (header, payload) = packet.split_at_mut(pn_offset + pn_len);
    let (payload, tag) = payload.split_at_mut(tag_offset - pn_offset - pn_len);
    tag.copy_from_slice(&packet_key.encrypt(packet_number, header, payload));
    let Some(sample) = packet[pn_offset + 4..].first_chunk::<16>() else {
        panic!()
    };
    let mask = header_key.mask(sample);
    packet[0] ^= mask[0] & if is_long { 0x0f } else { 0x1f };
    for (byte, mask) in packet[pn_offset..][..pn_len].iter_mut().zip(&mask[1..]) {
        *byte ^= mask;
    }
}
