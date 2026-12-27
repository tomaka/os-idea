//! Encoding and decoding of the frames found in the payload of QUIC packets, as defined by
//! section 19 of RFC 9000.

use crate::{packet::Cid, range_set::RangeSet, varint};
use alloc::vec::Vec;
use core::ops::Range;

/// Frame found in the payload of a packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<'a> {
    /// One or more consecutive `PADDING` frames.
    Padding {
        /// Number of consecutive `PADDING` frames. Never zero when decoding.
        len: usize,
    },
    /// `PING` frame.
    Ping,
    /// `ACK` frame.
    Ack {
        /// Packet numbers being acknowledged.
        ranges: AckRanges<'a>,
        /// Time between the moment when the largest acknowledged packet has been received and
        /// the moment when the frame has been sent, in microseconds, before being multiplied
        /// by two to the power of the `ack_delay_exponent` of the sender.
        delay: u64,
        /// Number of packets received so far in the same packet number space with the `ECT(0)`,
        /// `ECT(1)`, and `ECN-CE` markings respectively.
        ecn: Option<[u64; 3]>,
    },
    /// `RESET_STREAM` frame.
    ResetStream {
        /// Identifier of the stream.
        stream_id: u64,
        /// Error code chosen by the application.
        error_code: u64,
        /// Total number of bytes that the sender of the frame has sent on the stream.
        final_size: u64,
    },
    /// `STOP_SENDING` frame.
    StopSending {
        /// Identifier of the stream.
        stream_id: u64,
        /// Error code chosen by the application.
        error_code: u64,
    },
    /// `CRYPTO` frame.
    Crypto {
        /// Offset of `data` in the stream of TLS handshake messages of the encryption level.
        offset: u64,
        /// TLS handshake messages.
        data: &'a [u8],
    },
    /// `NEW_TOKEN` frame.
    NewToken {
        /// Token that the client can use in the initial packets of a future connection.
        token: &'a [u8],
    },
    /// `STREAM` frame.
    Stream {
        /// Identifier of the stream.
        stream_id: u64,
        /// Offset of `data` in the stream.
        offset: u64,
        /// Data of the stream.
        data: &'a [u8],
        /// `true` if the end of `data` is the end of the stream.
        fin: bool,
    },
    /// `MAX_DATA` frame. Contains the maximum number of bytes that can be sent on the
    /// connection, all streams combined.
    MaxData(u64),
    /// `MAX_STREAM_DATA` frame.
    MaxStreamData {
        /// Identifier of the stream.
        stream_id: u64,
        /// Maximum number of bytes that can be sent on the stream.
        max: u64,
    },
    /// `MAX_STREAMS` frame.
    MaxStreams {
        /// `true` if the frame concerns bidirectional streams, `false` for unidirectional ones.
        bidirectional: bool,
        /// Total number of streams of that type that the recipient can open over the lifetime
        /// of the connection.
        max: u64,
    },
    /// `DATA_BLOCKED` frame. Contains the connection-level limit that prevents the sender from
    /// sending more data.
    DataBlocked(u64),
    /// `STREAM_DATA_BLOCKED` frame.
    StreamDataBlocked {
        /// Identifier of the stream.
        stream_id: u64,
        /// Stream-level limit that prevents the sender from sending more data.
        limit: u64,
    },
    /// `STREAMS_BLOCKED` frame.
    StreamsBlocked {
        /// `true` if the frame concerns bidirectional streams, `false` for unidirectional ones.
        bidirectional: bool,
        /// Limit that prevents the sender from opening more streams.
        limit: u64,
    },
    /// `NEW_CONNECTION_ID` frame.
    NewConnectionId {
        /// Sequence number of the connection identifier.
        sequence: u64,
        /// The recipient must retire all the connection identifiers whose sequence number is
        /// inferior to this value.
        retire_prior_to: u64,
        /// The connection identifier. Between 1 and 20 bytes.
        cid: Cid,
        /// Token found at the end of stateless resets of this connection identifier.
        reset_token: [u8; 16],
    },
    /// `RETIRE_CONNECTION_ID` frame. Contains the sequence number of the connection identifier.
    RetireConnectionId(u64),
    /// `PATH_CHALLENGE` frame.
    PathChallenge([u8; 8]),
    /// `PATH_RESPONSE` frame.
    PathResponse([u8; 8]),
    /// `CONNECTION_CLOSE` frame.
    ConnectionClose {
        /// Error code. An application error code if `frame_type` is `None`, and a transport
        /// error code otherwise.
        error_code: u64,
        /// Type of the frame that triggered the error, or 0 if unknown. `None` if the frame
        /// signals an error at the application level.
        frame_type: Option<u64>,
        /// Human-readable explanation. Not necessarily valid UTF-8.
        reason: &'a [u8],
    },
    /// `HANDSHAKE_DONE` frame.
    HandshakeDone,
}

/// Packet numbers acknowledged by an `ACK` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckRanges<'a> {
    /// Largest packet number being acknowledged.
    largest: u64,
    /// Number of packets preceding `largest` that are also being acknowledged.
    first_range: u64,
    /// Encoded gaps and ranges that follow the first range. Guaranteed to be valid.
    encoded: &'a [u8],
}

impl AckRanges<'_> {
    /// Returns the largest packet number being acknowledged.
    #[inline]
    pub fn largest(&self) -> u64 {
        self.largest
    }

    /// Returns the ranges of packet numbers being acknowledged, by descending packet numbers.
    /// The ranges are never empty and never overlap.
    pub fn ranges_descending(&self) -> impl Iterator<Item = Range<u64>> {
        let first = self.largest - self.first_range..self.largest + 1;
        let mut smallest = first.start;
        let mut encoded = self.encoded;
        core::iter::once(first).chain(core::iter::from_fn(move || {
            let (gap, rest) = varint::decode(encoded)?;
            let (len, rest) = varint::decode(rest)?;
            encoded = rest;
            // Guaranteed to not underflow, as verified when decoding the frame.
            let end = smallest - gap - 1;
            smallest = end - 1 - len;
            Some(smallest..end)
        }))
    }
}

/// Error returned by [`decode`].
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct DecodeError {
    /// Type of the frame that failed to decode, or 0 if the type itself failed to decode.
    pub frame_type: u64,
}

/// Decodes the frame at the start of `data`. Returns the frame and the rest of the data.
///
/// `data` must not be empty.
///
/// Fields that are limited to 62 bits by their encoding are guaranteed to not exceed this limit
/// in the returned frame.
pub fn decode(data: &[u8]) -> Result<(Frame<'_>, &[u8]), DecodeError> {
    let (frame_type, rest) = varint::decode(data).ok_or(DecodeError { frame_type: 0 })?;
    // The type of a frame must use the shortest possible encoding, and all the types that
    // exist fit in one byte.
    if rest.len() + 1 != data.len() {
        return Err(DecodeError { frame_type });
    }
    decode_inner(frame_type, data, rest).ok_or(DecodeError { frame_type })
}

/// Implementation of [`decode`]. `data` is the frame, and `rest` is the same without its type.
fn decode_inner<'a>(
    frame_type: u64,
    data: &'a [u8],
    rest: &'a [u8],
) -> Option<(Frame<'a>, &'a [u8])> {
    Some(match frame_type {
        0x00 => {
            let len = data
                .iter()
                .position(|byte| *byte != 0)
                .unwrap_or(data.len());
            (Frame::Padding { len }, &data[len..])
        }
        0x01 => (Frame::Ping, rest),
        0x02 | 0x03 => {
            let (largest, rest) = varint::decode(rest)?;
            let (delay, rest) = varint::decode(rest)?;
            let (range_count, rest) = varint::decode(rest)?;
            let (first_range, rest) = varint::decode(rest)?;
            let mut smallest = largest.checked_sub(first_range)?;
            let mut after_ranges = rest;
            for _ in 0..range_count {
                let (gap, after_gap) = varint::decode(after_ranges)?;
                let (len, after_len) = varint::decode(after_gap)?;
                after_ranges = after_len;
                smallest = smallest
                    .checked_sub(gap)?
                    .checked_sub(2)?
                    .checked_sub(len)?;
            }
            let ranges = AckRanges {
                largest,
                first_range,
                encoded: &rest[..rest.len() - after_ranges.len()],
            };
            let (ecn, rest) = if frame_type == 0x03 {
                let (ect0, rest) = varint::decode(after_ranges)?;
                let (ect1, rest) = varint::decode(rest)?;
                let (ce, rest) = varint::decode(rest)?;
                (Some([ect0, ect1, ce]), rest)
            } else {
                (None, after_ranges)
            };
            (Frame::Ack { ranges, delay, ecn }, rest)
        }
        0x04 => {
            let (stream_id, rest) = varint::decode(rest)?;
            let (error_code, rest) = varint::decode(rest)?;
            let (final_size, rest) = varint::decode(rest)?;
            (
                Frame::ResetStream {
                    stream_id,
                    error_code,
                    final_size,
                },
                rest,
            )
        }
        0x05 => {
            let (stream_id, rest) = varint::decode(rest)?;
            let (error_code, rest) = varint::decode(rest)?;
            (
                Frame::StopSending {
                    stream_id,
                    error_code,
                },
                rest,
            )
        }
        0x06 => {
            let (offset, rest) = varint::decode(rest)?;
            let (len, rest) = varint::decode(rest)?;
            let (data, rest) = rest.split_at_checked(usize::try_from(len).ok()?)?;
            if offset.checked_add(len)? > varint::MAX {
                return None;
            }
            (Frame::Crypto { offset, data }, rest)
        }
        0x07 => {
            let (len, rest) = varint::decode(rest)?;
            let (token, rest) = rest.split_at_checked(usize::try_from(len).ok()?)?;
            if token.is_empty() {
                return None;
            }
            (Frame::NewToken { token }, rest)
        }
        0x08..=0x0f => {
            let (stream_id, rest) = varint::decode(rest)?;
            let (offset, rest) = if frame_type & 0x04 != 0 {
                varint::decode(rest)?
            } else {
                (0, rest)
            };
            let (data, rest) = if frame_type & 0x02 != 0 {
                let (len, rest) = varint::decode(rest)?;
                rest.split_at_checked(usize::try_from(len).ok()?)?
            } else {
                (rest, &[][..])
            };
            if offset.checked_add(u64::try_from(data.len()).ok()?)? > varint::MAX {
                return None;
            }
            (
                Frame::Stream {
                    stream_id,
                    offset,
                    data,
                    fin: frame_type & 0x01 != 0,
                },
                rest,
            )
        }
        0x10 => {
            let (max, rest) = varint::decode(rest)?;
            (Frame::MaxData(max), rest)
        }
        0x11 => {
            let (stream_id, rest) = varint::decode(rest)?;
            let (max, rest) = varint::decode(rest)?;
            (Frame::MaxStreamData { stream_id, max }, rest)
        }
        0x12 | 0x13 => {
            let (max, rest) = varint::decode(rest)?;
            if max > 1 << 60 {
                return None;
            }
            (
                Frame::MaxStreams {
                    bidirectional: frame_type == 0x12,
                    max,
                },
                rest,
            )
        }
        0x14 => {
            let (limit, rest) = varint::decode(rest)?;
            (Frame::DataBlocked(limit), rest)
        }
        0x15 => {
            let (stream_id, rest) = varint::decode(rest)?;
            let (limit, rest) = varint::decode(rest)?;
            (Frame::StreamDataBlocked { stream_id, limit }, rest)
        }
        0x16 | 0x17 => {
            let (limit, rest) = varint::decode(rest)?;
            if limit > 1 << 60 {
                return None;
            }
            (
                Frame::StreamsBlocked {
                    bidirectional: frame_type == 0x16,
                    limit,
                },
                rest,
            )
        }
        0x18 => {
            let (sequence, rest) = varint::decode(rest)?;
            let (retire_prior_to, rest) = varint::decode(rest)?;
            let (&cid_len, rest) = rest.split_first()?;
            let (cid, rest) = rest.split_at_checked(usize::from(cid_len))?;
            let (reset_token, rest) = rest.split_first_chunk::<16>()?;
            if cid.is_empty() || retire_prior_to > sequence {
                return None;
            }
            (
                Frame::NewConnectionId {
                    sequence,
                    retire_prior_to,
                    cid: Cid::new(cid)?,
                    reset_token: *reset_token,
                },
                rest,
            )
        }
        0x19 => {
            let (sequence, rest) = varint::decode(rest)?;
            (Frame::RetireConnectionId(sequence), rest)
        }
        0x1a => {
            let (data, rest) = rest.split_first_chunk::<8>()?;
            (Frame::PathChallenge(*data), rest)
        }
        0x1b => {
            let (data, rest) = rest.split_first_chunk::<8>()?;
            (Frame::PathResponse(*data), rest)
        }
        0x1c | 0x1d => {
            let (error_code, rest) = varint::decode(rest)?;
            let (frame_type, rest) = if frame_type == 0x1c {
                let (frame_type, rest) = varint::decode(rest)?;
                (Some(frame_type), rest)
            } else {
                (None, rest)
            };
            let (len, rest) = varint::decode(rest)?;
            let (reason, rest) = rest.split_at_checked(usize::try_from(len).ok()?)?;
            (
                Frame::ConnectionClose {
                    error_code,
                    frame_type,
                    reason,
                },
                rest,
            )
        }
        0x1e => (Frame::HandshakeDone, rest),
        _ => return None,
    })
}

impl Frame<'_> {
    /// Appends the encoding of the frame to `out`.
    ///
    /// `STREAM` frames are always encoded with their length, and can thus always be followed
    /// with other frames.
    ///
    /// # Panic
    ///
    /// Panics if one of the integers of the frame is larger than [`varint::MAX`].
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Frame::Padding { len } => out.resize(out.len() + len, 0),
            Frame::Ping => out.push(0x01),
            Frame::Ack { ranges, delay, ecn } => {
                out.push(if ecn.is_some() { 0x03 } else { 0x02 });
                varint::encode(ranges.largest, out);
                varint::encode(*delay, out);
                // The number of ranges is equal to half the number of integers in `encoded`.
                let range_count = ranges.ranges_descending().count() - 1;
                varint::encode(
                    u64::try_from(range_count).unwrap_or_else(|_| unreachable!()),
                    out,
                );
                varint::encode(ranges.first_range, out);
                out.extend_from_slice(ranges.encoded);
                for count in ecn.iter().flatten() {
                    varint::encode(*count, out);
                }
            }
            Frame::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                out.push(0x04);
                varint::encode(*stream_id, out);
                varint::encode(*error_code, out);
                varint::encode(*final_size, out);
            }
            Frame::StopSending {
                stream_id,
                error_code,
            } => {
                out.push(0x05);
                varint::encode(*stream_id, out);
                varint::encode(*error_code, out);
            }
            Frame::Crypto { offset, data } => {
                out.push(0x06);
                varint::encode(*offset, out);
                varint::encode(
                    u64::try_from(data.len()).unwrap_or_else(|_| unreachable!()),
                    out,
                );
                out.extend_from_slice(data);
            }
            Frame::NewToken { token } => {
                out.push(0x07);
                varint::encode(
                    u64::try_from(token.len()).unwrap_or_else(|_| unreachable!()),
                    out,
                );
                out.extend_from_slice(token);
            }
            Frame::Stream {
                stream_id,
                offset,
                data,
                fin,
            } => {
                out.push(0x0a | u8::from(*fin) | if *offset != 0 { 0x04 } else { 0 });
                varint::encode(*stream_id, out);
                if *offset != 0 {
                    varint::encode(*offset, out);
                }
                varint::encode(
                    u64::try_from(data.len()).unwrap_or_else(|_| unreachable!()),
                    out,
                );
                out.extend_from_slice(data);
            }
            Frame::MaxData(max) => {
                out.push(0x10);
                varint::encode(*max, out);
            }
            Frame::MaxStreamData { stream_id, max } => {
                out.push(0x11);
                varint::encode(*stream_id, out);
                varint::encode(*max, out);
            }
            Frame::MaxStreams { bidirectional, max } => {
                out.push(if *bidirectional { 0x12 } else { 0x13 });
                varint::encode(*max, out);
            }
            Frame::DataBlocked(limit) => {
                out.push(0x14);
                varint::encode(*limit, out);
            }
            Frame::StreamDataBlocked { stream_id, limit } => {
                out.push(0x15);
                varint::encode(*stream_id, out);
                varint::encode(*limit, out);
            }
            Frame::StreamsBlocked {
                bidirectional,
                limit,
            } => {
                out.push(if *bidirectional { 0x16 } else { 0x17 });
                varint::encode(*limit, out);
            }
            Frame::NewConnectionId {
                sequence,
                retire_prior_to,
                cid,
                reset_token,
            } => {
                out.push(0x18);
                varint::encode(*sequence, out);
                varint::encode(*retire_prior_to, out);
                // Connection identifiers are never longer than 20 bytes.
                out.push(u8::try_from(cid.as_ref().len()).unwrap_or_else(|_| unreachable!()));
                out.extend_from_slice(cid.as_ref());
                out.extend_from_slice(reset_token);
            }
            Frame::RetireConnectionId(sequence) => {
                out.push(0x19);
                varint::encode(*sequence, out);
            }
            Frame::PathChallenge(data) => {
                out.push(0x1a);
                out.extend_from_slice(data);
            }
            Frame::PathResponse(data) => {
                out.push(0x1b);
                out.extend_from_slice(data);
            }
            Frame::ConnectionClose {
                error_code,
                frame_type,
                reason,
            } => {
                out.push(if frame_type.is_some() { 0x1c } else { 0x1d });
                varint::encode(*error_code, out);
                if let Some(frame_type) = frame_type {
                    varint::encode(*frame_type, out);
                }
                varint::encode(
                    u64::try_from(reason.len()).unwrap_or_else(|_| unreachable!()),
                    out,
                );
                out.extend_from_slice(reason);
            }
            Frame::HandshakeDone => out.push(0x1e),
        }
    }
}

/// Appends to `out` an `ACK` frame that acknowledges the given packet numbers.
///
/// If the frame would be larger than `max_len` bytes, the ranges with the smallest packet
/// numbers are left out. The range with the largest packet numbers is always included, and
/// the frame can thus be up to 50 bytes long no matter the value of `max_len`.
///
/// See [`Frame::Ack`] for the meaning of `delay` and `ecn`.
///
/// # Panic
///
/// Panics if `received` is empty, or if one of the integers of the frame is larger than
/// [`varint::MAX`].
pub fn encode_ack(
    out: &mut Vec<u8>,
    received: &RangeSet,
    delay: u64,
    ecn: Option<[u64; 3]>,
    max_len: usize,
) {
    let mut ranges = received.ranges_ascending().rev();
    let Some(first) = ranges.next() else { panic!() };
    let ecn_len = ecn
        .iter()
        .flatten()
        .map(|count| varint::encoded_len(*count))
        .sum::<usize>();
    // The header of the frame, without the number of ranges, whose length isn't known yet.
    let start = out.len();
    out.push(if ecn.is_some() { 0x03 } else { 0x02 });
    varint::encode(first.end - 1, out);
    varint::encode(delay, out);
    let mut encoded_ranges = Vec::new();
    varint::encode(first.end - 1 - first.start, &mut encoded_ranges);
    // The 8 bytes account for the number of ranges.
    let mut remaining =
        max_len.saturating_sub(out.len() - start + 8 + encoded_ranges.len() + ecn_len);
    let mut range_count = 0u64;
    let mut smallest = first.start;
    for range in ranges {
        let gap = smallest - range.end - 1;
        let len = range.end - 1 - range.start;
        let Some(new_remaining) =
            remaining.checked_sub(varint::encoded_len(gap) + varint::encoded_len(len))
        else {
            break;
        };
        remaining = new_remaining;
        varint::encode(gap, &mut encoded_ranges);
        varint::encode(len, &mut encoded_ranges);
        range_count += 1;
        smallest = range.start;
    }
    varint::encode(range_count, out);
    out.extend_from_slice(&encoded_ranges);
    for count in ecn.iter().flatten() {
        varint::encode(*count, out);
    }
}
