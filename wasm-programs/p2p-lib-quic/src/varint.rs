//! Variable-length integers, as defined by section 16 of RFC 9000.
//!
//! The two most significant bits of the first byte indicate the length of the encoding (1, 2, 4,
//! or 8 bytes), and the remaining bits contain the value in big endian.

use alloc::vec::Vec;

/// Largest value that can be encoded as a variable-length integer.
pub const MAX: u64 = (1 << 62) - 1;

/// Returns the number of bytes that [`encode`] appends for the given value.
///
/// # Panic
///
/// Panics if the value is larger than [`MAX`].
pub fn encoded_len(value: u64) -> usize {
    match value {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        0x4000_0000..=MAX => 8,
        _ => panic!(),
    }
}

/// Appends to `out` the shortest encoding of the given value.
///
/// # Panic
///
/// Panics if the value is larger than [`MAX`].
pub fn encode(value: u64, out: &mut Vec<u8>) {
    let bytes = value.to_be_bytes();
    match value {
        0..=0x3f => out.push(bytes[7]),
        0x40..=0x3fff => out.extend_from_slice(&[0x40 | bytes[6], bytes[7]]),
        0x4000..=0x3fff_ffff => {
            out.extend_from_slice(&[0x80 | bytes[4], bytes[5], bytes[6], bytes[7]]);
        }
        0x4000_0000..=MAX => {
            out.push(0xc0 | bytes[0]);
            out.extend_from_slice(&bytes[1..]);
        }
        _ => panic!(),
    }
}

/// Decodes the variable-length integer at the start of `data`. Returns the value and the rest of
/// the data, or `None` if `data` is too short.
///
/// Encodings that are longer than necessary are accepted, as mandated by the specification.
pub fn decode(data: &[u8]) -> Option<(u64, &[u8])> {
    let (first, _) = data.split_first()?;
    let len = 1usize << (first >> 6);
    let (encoded, rest) = data.split_at_checked(len)?;
    let mut bytes = [0; 8];
    bytes[8 - len..].copy_from_slice(encoded);
    bytes[8 - len] &= 0x3f;
    Some((u64::from_be_bytes(bytes), rest))
}
