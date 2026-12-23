//! Encoding and decoding of the messages delivered to programs.
//!
//! This is the format of the messages that Wasm programs receive by calling `wait_for_message`,
//! and of the messages carried by the `message-tunneling` interface.
//!
//! A message is encoded as a CBOR sequence of:
//!
//! - The public key of the sender, as a `bstr` of 32 bytes.
//! - The kind of message, as a `uint`. See [`DeliveryKind`].
//! - The identifier of the request as a `uint` that fits in 32 bits, or `nil` for the kinds of
//!   messages that don't have any.
//! - For notifications and requests only, the interface that the message has been sent on, as a
//!   `bstr` of 32 bytes.
//! - The message itself, as a `bstr`.

#![cfg_attr(not(test), no_std)]

mod tests;

use core::fmt;

/// Message delivered to a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delivery<'a> {
    /// Public key of the program that has sent the message, or that the message is about. See
    /// [`DeliveryKind`].
    pub sender_public_key: &'a [u8; 32],
    /// Kind of message.
    pub kind: DeliveryKind,
    /// The message itself.
    pub message: &'a [u8],
}

/// See [`Delivery::kind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeliveryKind {
    /// The sender has sent a notification. Encoded as `0`.
    Notification {
        /// Interface that the notification has been sent on.
        interface: [u8; 32],
    },
    /// The sender has sent a request. Encoded as `1`.
    Request {
        /// Interface that the request has been sent on.
        interface: [u8; 32],
        /// Identifier chosen by the sender. Must be passed back in the response.
        id: u32,
    },
    /// The sender has answered a request. Encoded as `2`.
    Response {
        /// Identifier of the request being answered.
        id: u32,
    },
    /// The sender, which uses an interface handled by the recipient, has been created. The
    /// message is the 32 bytes identifier of the interface. Encoded as `3`.
    UserConnected,
    /// The sender, which uses an interface handled by the recipient, has terminated. The
    /// message is the 32 bytes identifier of the interface. Encoded as `4`.
    UserTerminated,
    /// The sender has terminated, either before or after the request was sent, without answering
    /// it. The message is empty. Encoded as `5`.
    HandlerTerminated {
        /// Identifier of the request that has failed.
        id: u32,
    },
}

impl Delivery<'_> {
    /// Returns the total number of bytes that [`Delivery::encode_into`] produces.
    pub fn encoded_len(&self) -> usize {
        let mut len = 0usize;
        self.encode_into(|bytes| len = len.saturating_add(bytes.len()));
        len
    }

    /// Encodes the message by calling `out` multiple times. The concatenation of all the slices
    /// passed to `out` forms the encoding.
    pub fn encode_into(&self, mut out: impl FnMut(&[u8])) {
        out(&[0x58, 32]);
        out(self.sender_public_key);
        let (kind, id, interface) = match &self.kind {
            DeliveryKind::Notification { interface } => (0, None, Some(interface)),
            DeliveryKind::Request { interface, id } => (1, Some(*id), Some(interface)),
            DeliveryKind::Response { id } => (2, Some(*id), None),
            DeliveryKind::UserConnected => (3, None, None),
            DeliveryKind::UserTerminated => (4, None, None),
            DeliveryKind::HandlerTerminated { id } => (5, Some(*id), None),
        };
        out(&[kind]);
        match id {
            Some(id) => encode_head(0, u64::from(id), &mut out),
            None => out(&[0xf6]),
        }
        if let Some(interface) = interface {
            out(&[0x58, 32]);
            out(interface);
        }
        // `usize` is never larger than 64 bits on supported platforms.
        let len = u64::try_from(self.message.len()).unwrap_or_else(|_| unreachable!());
        encode_head(2, len, &mut out);
        out(self.message);
    }
}

/// Decodes a message encoded with [`Delivery::encode_into`].
///
/// Returns an error if the message is malformed, or is followed with additional data.
pub fn decode(data: &[u8]) -> Result<Delivery<'_>, DecodeError> {
    let ((2, 32), data) = decode_head(data)? else {
        return Err(DecodeError);
    };
    let (sender_public_key, data) = data.split_first_chunk::<32>().ok_or(DecodeError)?;

    let ((0, kind), data) = decode_head(data)? else {
        return Err(DecodeError);
    };
    let (id, data) = match data {
        [0xf6, data @ ..] => (None, data),
        _ => {
            let ((0, id), data) = decode_head(data)? else {
                return Err(DecodeError);
            };
            (Some(u32::try_from(id).map_err(|_| DecodeError)?), data)
        }
    };
    let (interface, data) = if let 0 | 1 = kind {
        let ((2, 32), data) = decode_head(data)? else {
            return Err(DecodeError);
        };
        let (interface, data) = data.split_first_chunk::<32>().ok_or(DecodeError)?;
        (Some(*interface), data)
    } else {
        (None, data)
    };
    let kind = match (kind, id, interface) {
        (0, None, Some(interface)) => DeliveryKind::Notification { interface },
        (1, Some(id), Some(interface)) => DeliveryKind::Request { interface, id },
        (2, Some(id), None) => DeliveryKind::Response { id },
        (3, None, None) => DeliveryKind::UserConnected,
        (4, None, None) => DeliveryKind::UserTerminated,
        (5, Some(id), None) => DeliveryKind::HandlerTerminated { id },
        _ => return Err(DecodeError),
    };

    let ((2, len), message) = decode_head(data)? else {
        return Err(DecodeError);
    };
    if u64::try_from(message.len()) != Ok(len) {
        return Err(DecodeError);
    }

    Ok(Delivery {
        sender_public_key,
        kind,
        message,
    })
}

/// Error returned by [`decode`] when the data isn't a valid message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError;

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid message")
    }
}

impl core::error::Error for DecodeError {}

/// Passes to `out` the head of a CBOR data item of the given major type and argument, using the
/// shortest possible encoding.
///
/// # Panic
///
/// Panics if `major_type` isn't between 0 and 7.
fn encode_head(major_type: u8, argument: u64, out: &mut impl FnMut(&[u8])) {
    assert!(major_type < 8);
    let major_type = major_type << 5;
    if let Ok(argument) = u8::try_from(argument) {
        if argument < 24 {
            out(&[major_type | argument]);
        } else {
            out(&[major_type | 24, argument]);
        }
    } else if let Ok(argument) = u16::try_from(argument) {
        out(&[major_type | 25]);
        out(&argument.to_be_bytes());
    } else if let Ok(argument) = u32::try_from(argument) {
        out(&[major_type | 26]);
        out(&argument.to_be_bytes());
    } else {
        out(&[major_type | 27]);
        out(&argument.to_be_bytes());
    }
}

/// Decodes the head of the CBOR data item found at the start of `data`. Returns the major type
/// of the item and its argument, and what follows the head in `data`.
///
/// Returns an error if `data` doesn't start with the head of an item of definite length.
fn decode_head(data: &[u8]) -> Result<((u8, u64), &[u8]), DecodeError> {
    let (initial, data) = data.split_first().ok_or(DecodeError)?;
    let argument_len = match initial & 0x1f {
        argument @ 0..=23 => return Ok(((initial >> 5, u64::from(argument)), data)),
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => return Err(DecodeError),
    };
    let (argument, data) = data.split_at_checked(argument_len).ok_or(DecodeError)?;
    let argument = argument
        .iter()
        .fold(0, |argument, byte| (argument << 8) | u64::from(*byte));
    Ok(((initial >> 5, argument), data))
}
