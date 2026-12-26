//! Encoding and decoding of the transport parameters that the two endpoints of a connection
//! exchange during the TLS handshake, as defined by section 18 of RFC 9000.

use crate::{packet::Cid, varint};
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

/// Transport parameters of one endpoint of a connection.
///
/// The [`Default`] implementation returns the values that apply when a parameter is absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportParameters {
    /// Destination connection identifier of the first initial packet sent by the client. Only
    /// sent by the server.
    pub original_destination_connection_id: Option<Cid>,
    /// Number of milliseconds of inactivity after which the connection is silently closed. Zero
    /// if the endpoint doesn't have any timeout.
    pub max_idle_timeout: u64,
    /// Token found at the end of stateless resets of the connection identifier that the server
    /// has chosen during the handshake. Only sent by the server.
    pub stateless_reset_token: Option<[u8; 16]>,
    /// Maximum size in bytes of the UDP payloads that the endpoint is willing to receive. At
    /// least 1200.
    pub max_udp_payload_size: u64,
    /// Initial value of the maximum number of bytes that can be sent to the endpoint, all
    /// streams combined.
    pub initial_max_data: u64,
    /// Initial value of the maximum number of bytes that can be sent to the endpoint on each
    /// bidirectional stream that it has opened itself.
    pub initial_max_stream_data_bidi_local: u64,
    /// Initial value of the maximum number of bytes that can be sent to the endpoint on each
    /// bidirectional stream opened by its peer.
    pub initial_max_stream_data_bidi_remote: u64,
    /// Initial value of the maximum number of bytes that can be sent to the endpoint on each
    /// unidirectional stream.
    pub initial_max_stream_data_uni: u64,
    /// Initial value of the total number of bidirectional streams that the peer of the endpoint
    /// can open. At most `2^60`.
    pub initial_max_streams_bidi: u64,
    /// Initial value of the total number of unidirectional streams that the peer of the
    /// endpoint can open. At most `2^60`.
    pub initial_max_streams_uni: u64,
    /// The delays in the `ACK` frames sent by the endpoint must be multiplied by two to the
    /// power of this value in order to obtain microseconds. At most 20.
    pub ack_delay_exponent: u8,
    /// Maximum number of milliseconds by which the endpoint delays sending acknowledgments.
    /// Less than `2^14`.
    pub max_ack_delay: u64,
    /// If `true`, the peer of the endpoint must not deliberately send packets from a different
    /// address than the one it has used during the handshake.
    pub disable_active_migration: bool,
    /// Other address of the server, that the client should preferably use once the handshake is
    /// finished. Only sent by the server.
    pub preferred_address: Option<PreferredAddress>,
    /// Maximum number of connection identifiers issued by its peer that the endpoint is willing
    /// to store. At least 2.
    pub active_connection_id_limit: u64,
    /// Source connection identifier of the first initial packet sent by the endpoint.
    pub initial_source_connection_id: Option<Cid>,
    /// Source connection identifier of the retry packet sent by the server, if any. Only sent
    /// by the server.
    pub retry_source_connection_id: Option<Cid>,
}

/// See [`TransportParameters::preferred_address`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreferredAddress {
    /// IPv4 address and port of the server, if any.
    pub ipv4: Option<SocketAddrV4>,
    /// IPv6 address and port of the server, if any.
    pub ipv6: Option<SocketAddrV6>,
    /// Connection identifier of sequence number 1, to use when sending to these addresses.
    /// Never empty.
    pub cid: Cid,
    /// Token found at the end of stateless resets of `cid`.
    pub reset_token: [u8; 16],
}

impl Default for TransportParameters {
    fn default() -> Self {
        TransportParameters {
            original_destination_connection_id: None,
            max_idle_timeout: 0,
            stateless_reset_token: None,
            max_udp_payload_size: 65527,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: 3,
            max_ack_delay: 25,
            disable_active_migration: false,
            preferred_address: None,
            active_connection_id_limit: 2,
            initial_source_connection_id: None,
            retry_source_connection_id: None,
        }
    }
}

impl TransportParameters {
    /// Appends the encoding of the parameters to `out`. Parameters that are equal to their
    /// default value are left out.
    ///
    /// # Panic
    ///
    /// Panics if one of the integers is larger than [`varint::MAX`].
    pub fn encode(&self, out: &mut Vec<u8>) {
        let default = TransportParameters::default();
        for (id, cid) in [
            (0x00u8, &self.original_destination_connection_id),
            (0x0f, &self.initial_source_connection_id),
            (0x10, &self.retry_source_connection_id),
        ] {
            if let Some(cid) = cid {
                // Connection identifiers are never longer than 20 bytes.
                out.extend_from_slice(&[
                    id,
                    u8::try_from(cid.as_ref().len()).unwrap_or_else(|_| unreachable!()),
                ]);
                out.extend_from_slice(cid.as_ref());
            }
        }
        if let Some(token) = &self.stateless_reset_token {
            out.extend_from_slice(&[0x02, 16]);
            out.extend_from_slice(token);
        }
        for (id, value, default) in [
            (0x01u8, self.max_idle_timeout, default.max_idle_timeout),
            (
                0x03,
                self.max_udp_payload_size,
                default.max_udp_payload_size,
            ),
            (0x04, self.initial_max_data, default.initial_max_data),
            (
                0x05,
                self.initial_max_stream_data_bidi_local,
                default.initial_max_stream_data_bidi_local,
            ),
            (
                0x06,
                self.initial_max_stream_data_bidi_remote,
                default.initial_max_stream_data_bidi_remote,
            ),
            (
                0x07,
                self.initial_max_stream_data_uni,
                default.initial_max_stream_data_uni,
            ),
            (
                0x08,
                self.initial_max_streams_bidi,
                default.initial_max_streams_bidi,
            ),
            (
                0x09,
                self.initial_max_streams_uni,
                default.initial_max_streams_uni,
            ),
            (
                0x0a,
                u64::from(self.ack_delay_exponent),
                u64::from(default.ack_delay_exponent),
            ),
            (0x0b, self.max_ack_delay, default.max_ack_delay),
            (
                0x0e,
                self.active_connection_id_limit,
                default.active_connection_id_limit,
            ),
        ] {
            if value != default {
                // The length of a variable-length integer is at most 8.
                out.extend_from_slice(&[
                    id,
                    u8::try_from(varint::encoded_len(value)).unwrap_or_else(|_| unreachable!()),
                ]);
                varint::encode(value, out);
            }
        }
        if self.disable_active_migration {
            out.extend_from_slice(&[0x0c, 0]);
        }
        if let Some(preferred_address) = &self.preferred_address {
            let cid = preferred_address.cid.as_ref();
            out.extend_from_slice(&[
                0x0d,
                u8::try_from(41 + cid.len()).unwrap_or_else(|_| unreachable!()),
            ]);
            let ipv4 = preferred_address
                .ipv4
                .unwrap_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
            out.extend_from_slice(&ipv4.ip().octets());
            out.extend_from_slice(&ipv4.port().to_be_bytes());
            let ipv6 =
                preferred_address
                    .ipv6
                    .unwrap_or(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0));
            out.extend_from_slice(&ipv6.ip().octets());
            out.extend_from_slice(&ipv6.port().to_be_bytes());
            out.push(u8::try_from(cid.len()).unwrap_or_else(|_| unreachable!()));
            out.extend_from_slice(cid);
            out.extend_from_slice(&preferred_address.reset_token);
        }
    }
}

/// Decodes transport parameters. Parameters that are absent are set to their default value.
///
/// Returns `None` if the encoding is invalid, if a parameter is present multiple times, or if
/// the value of a parameter is forbidden by the specification.
pub fn decode(mut data: &[u8]) -> Option<TransportParameters> {
    let mut out = TransportParameters::default();
    // Bit `n` is set if the parameter of identifier `n` has been found.
    let mut found = 0u32;

    while !data.is_empty() {
        let (id, rest) = varint::decode(data)?;
        let (len, rest) = varint::decode(rest)?;
        let (value, rest) = rest.split_at_checked(usize::try_from(len).ok()?)?;
        data = rest;

        if id > 0x10 {
            // Unknown parameters must be ignored.
            continue;
        }
        if found & (1 << id) != 0 {
            return None;
        }
        found |= 1 << id;

        match id {
            0x00 => out.original_destination_connection_id = Some(Cid::new(value)?),
            0x0f => out.initial_source_connection_id = Some(Cid::new(value)?),
            0x10 => out.retry_source_connection_id = Some(Cid::new(value)?),
            0x02 => out.stateless_reset_token = Some(<[u8; 16]>::try_from(value).ok()?),
            0x0c => {
                if !value.is_empty() {
                    return None;
                }
                out.disable_active_migration = true;
            }
            0x0d => {
                let (ipv4, value) = value.split_first_chunk::<4>()?;
                let (ipv4_port, value) = value.split_first_chunk::<2>()?;
                let (ipv6, value) = value.split_first_chunk::<16>()?;
                let (ipv6_port, value) = value.split_first_chunk::<2>()?;
                let (&cid_len, value) = value.split_first()?;
                let (cid, value) = value.split_at_checked(usize::from(cid_len))?;
                if cid.is_empty() {
                    return None;
                }
                let ipv4 = SocketAddrV4::new(Ipv4Addr::from(*ipv4), u16::from_be_bytes(*ipv4_port));
                let ipv6 =
                    SocketAddrV6::new(Ipv6Addr::from(*ipv6), u16::from_be_bytes(*ipv6_port), 0, 0);
                out.preferred_address = Some(PreferredAddress {
                    ipv4: (!ipv4.ip().is_unspecified() && ipv4.port() != 0).then_some(ipv4),
                    ipv6: (!ipv6.ip().is_unspecified() && ipv6.port() != 0).then_some(ipv6),
                    cid: Cid::new(cid)?,
                    reset_token: <[u8; 16]>::try_from(value).ok()?,
                });
            }
            _ => {
                let (integer, &[]) = varint::decode(value)? else {
                    return None;
                };
                match id {
                    0x01 => out.max_idle_timeout = integer,
                    0x03 if integer >= 1200 => out.max_udp_payload_size = integer,
                    0x04 => out.initial_max_data = integer,
                    0x05 => out.initial_max_stream_data_bidi_local = integer,
                    0x06 => out.initial_max_stream_data_bidi_remote = integer,
                    0x07 => out.initial_max_stream_data_uni = integer,
                    0x08 if integer <= 1 << 60 => out.initial_max_streams_bidi = integer,
                    0x09 if integer <= 1 << 60 => out.initial_max_streams_uni = integer,
                    0x0a if integer <= 20 => out.ack_delay_exponent = u8::try_from(integer).ok()?,
                    0x0b if integer < 1 << 14 => out.max_ack_delay = integer,
                    0x0e if integer >= 2 => out.active_connection_id_limit = integer,
                    _ => return None,
                }
            }
        }
    }

    Some(out)
}
