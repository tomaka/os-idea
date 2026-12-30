// Copyright 2026  Pierre Krieger

//! Encodes DNS queries and decodes their answers.

use alloc::vec::Vec;
use core::net::Ipv4Addr;

/// Answer to a DNS query. See [`decode_answer`].
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    /// Identifier of the query.
    pub query_id: u16,
    /// Address of the domain, or `None` if the resolver hasn't found any.
    pub address: Option<Ipv4Addr>,
}

/// Encodes a recursive query for the `A` records of `domain`.
///
/// Returns `None` if `domain` isn't a valid domain name.
pub fn encode_query(query_id: u16, domain: &str) -> Option<Vec<u8>> {
    let mut query = Vec::with_capacity(domain.len() + 18);
    query.extend_from_slice(&query_id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    // A domain can end with a dot, which doesn't have any influence.
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if domain.len() > 253 {
        return None;
    }
    for label in domain.split('.') {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|len| (1..=63).contains(len))?;
        query.push(len);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    Some(query)
}

/// Decodes what a DNS resolver has sent.
///
/// Returns `None` if it isn't an answer.
pub fn decode_answer(message: &[u8]) -> Option<Answer> {
    // The header contains the identifier of the query, flags, and the number of items of each of the
    // four sections that follow.
    let header = message.first_chunk::<12>()?;
    if header[2] & 0xf8 != 0x80 {
        return None;
    }
    let mut answer = Answer {
        query_id: u16::from_be_bytes([header[0], header[1]]),
        address: None,
    };
    // Error reported by the resolver, for example if the domain doesn't exist.
    if header[3] & 0x0f != 0 {
        return Some(answer);
    }

    // The header is followed with the questions, which consist in a name, a type, and a class.
    let mut offset = 12;
    for _ in 0..u16::from_be_bytes([header[4], header[5]]) {
        offset = skip_name(message, offset)? + 4;
    }
    // The questions are followed with the records, which consist in a name, a type, a class, a time
    // to live, and data preceded with its length. The address is the data of a record of type `A` and
    // of class `IN`.
    for _ in 0..u16::from_be_bytes([header[6], header[7]]) {
        offset = skip_name(message, offset)?;
        let &[type0, type1, class0, class1, _, _, _, _, length0, length1] =
            message.get(offset..)?.first_chunk::<10>()?;
        let data = message
            .get(offset + 10..)?
            .get(..usize::from(u16::from_be_bytes([length0, length1])))?;
        if [type0, type1, class0, class1] == [0, 1, 0, 1]
            && let Ok(octets) = <[u8; 4]>::try_from(data)
        {
            answer.address = Some(Ipv4Addr::from(octets));
            break;
        }
        offset += 10 + data.len();
    }
    Some(answer)
}

/// Returns the offset of what follows the domain name found at `offset`. The returned offset can be
/// out of bounds.
///
/// Returns `None` if the name is truncated.
fn skip_name(message: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        match *message.get(offset)? {
            0 => return Some(offset + 1),
            // Pointer to the rest of the name, on two bytes.
            len if len >= 0xc0 => return Some(offset + 2),
            len => offset += 1 + usize::from(len),
        }
    }
}
