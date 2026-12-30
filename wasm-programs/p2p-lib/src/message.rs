//! Encoding of the requests and responses exchanged between nodes.
//!
//! Each request is sent on its own bidirectional stream, and the response is sent on the same
//! stream. The end of a message is the end of the stream. Integers are in big endian.
//!
//! The response to a request for a blob isn't covered by this module, as it isn't necessarily
//! available in one piece. See [`Request::GetBlob`].

use crate::{BlobHash, NodeAddress, NodeId, routing_table::CLOSEST};
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Maximum number of providers in a response.
pub const MAX_PROVIDERS: usize = 32;

/// Maximum length in bytes of a request.
pub const MAX_REQUEST_LEN: usize = 1 + 32 + 8 + 64;

/// Maximum length in bytes of a response that doesn't contain a blob.
pub const MAX_RESPONSE_LEN: usize =
    2 + MAX_PROVIDERS * (32 + 8 + 64 + 1 + 16 + 2) + CLOSEST * (32 + 1 + 16 + 2);

/// Request sent to another node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Asks for the known nodes that are the closest to a position. The response is a
    /// [`Nodes`] without any provider.
    FindNode { position: [u8; 32] },
    /// Asks for the known providers of a blob, and for the known nodes that are the closest to
    /// its position. The response is a [`Nodes`].
    FindProviders { hash: BlobHash },
    /// Informs that the sender provides a blob. The response is a boolean.
    AddProvider {
        hash: BlobHash,
        /// See [`Provider::date_millis`].
        date_millis: u64,
        /// See [`Provider::signature`].
        signature: [u8; 64],
    },
    /// Informs that the sender no longer provides a blob. Cancels all the
    /// [`Request::AddProvider`]s up to the given date. The response is a boolean.
    RemoveProvider { hash: BlobHash, date_millis: u64 },
    /// Asks for the content of a blob, starting from the piece that contains the byte at the given
    /// offset.
    ///
    /// The response is a single 0 if the receiver doesn't provide the blob. Otherwise, it is a 1
    /// followed with what [`blob_hash::Encoder`] generates.
    GetBlob { hash: BlobHash, start: u64 },
}

/// Response to [`Request::FindNode`] and [`Request::FindProviders`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nodes {
    /// Never more than [`MAX_PROVIDERS`] elements.
    pub providers: Vec<Provider>,
    /// Never more than [`CLOSEST`] elements.
    pub nodes: Vec<NodeAddress>,
}

/// Proof that a node provides a blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    pub id: NodeId,
    /// Date of the signature, in milliseconds since the TAI epoch.
    pub date_millis: u64,
    /// Signature by the provider of the value returned by [`provider_signature_payload`].
    pub signature: [u8; 64],
    /// Address of the provider according to the sender of the message, if it can be shared.
    pub address: Option<SocketAddr>,
}

/// Returns the message that providers sign.
pub fn provider_signature_payload(
    network_id: &[u8; 32],
    hash: &BlobHash,
    date_millis: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"redshirt p2p-lib provider record\0");
    out.extend_from_slice(network_id);
    out.extend_from_slice(&hash.0);
    out.extend_from_slice(&date_millis.to_be_bytes());
    out
}

/// Encodes a request.
pub fn encode_request(request: &Request) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAX_REQUEST_LEN);
    match request {
        Request::FindNode { position } => {
            out.push(0);
            out.extend_from_slice(position);
        }
        Request::FindProviders { hash } => {
            out.push(1);
            out.extend_from_slice(&hash.0);
        }
        Request::AddProvider {
            hash,
            date_millis,
            signature,
        } => {
            out.push(2);
            out.extend_from_slice(&hash.0);
            out.extend_from_slice(&date_millis.to_be_bytes());
            out.extend_from_slice(signature);
        }
        Request::RemoveProvider { hash, date_millis } => {
            out.push(3);
            out.extend_from_slice(&hash.0);
            out.extend_from_slice(&date_millis.to_be_bytes());
        }
        Request::GetBlob { hash, start } => {
            out.push(4);
            out.extend_from_slice(&hash.0);
            out.extend_from_slice(&start.to_be_bytes());
        }
    }
    out
}

/// Decodes a request. Returns `None` if it is invalid.
pub fn decode_request(data: &[u8]) -> Option<Request> {
    let (tag, data) = data.split_first()?;
    let (hash, data) = data.split_first_chunk::<32>()?;
    let (request, rest) = match tag {
        0 => (Request::FindNode { position: *hash }, data),
        1 => (
            Request::FindProviders {
                hash: BlobHash(*hash),
            },
            data,
        ),
        2 => {
            let (date, data) = data.split_first_chunk::<8>()?;
            let (signature, data) = data.split_first_chunk::<64>()?;
            (
                Request::AddProvider {
                    hash: BlobHash(*hash),
                    date_millis: u64::from_be_bytes(*date),
                    signature: *signature,
                },
                data,
            )
        }
        3 => {
            let (date, data) = data.split_first_chunk::<8>()?;
            (
                Request::RemoveProvider {
                    hash: BlobHash(*hash),
                    date_millis: u64::from_be_bytes(*date),
                },
                data,
            )
        }
        4 => {
            let (start, data) = data.split_first_chunk::<8>()?;
            (
                Request::GetBlob {
                    hash: BlobHash(*hash),
                    start: u64::from_be_bytes(*start),
                },
                data,
            )
        }
        _ => return None,
    };
    rest.is_empty().then_some(request)
}

/// Encodes a list of providers and nodes.
///
/// # Panic
///
/// Panics if there are more than 255 providers or 255 nodes.
pub fn encode_nodes(nodes: &Nodes) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAX_RESPONSE_LEN);
    out.push(u8::try_from(nodes.providers.len()).unwrap_or_else(|_| panic!()));
    for provider in &nodes.providers {
        out.extend_from_slice(&provider.id.0);
        out.extend_from_slice(&provider.date_millis.to_be_bytes());
        out.extend_from_slice(&provider.signature);
        encode_address(provider.address, &mut out);
    }
    out.push(u8::try_from(nodes.nodes.len()).unwrap_or_else(|_| panic!()));
    for node in &nodes.nodes {
        out.extend_from_slice(&node.id.0);
        encode_address(Some(node.address), &mut out);
    }
    out
}

/// Decodes a list of providers and nodes. Returns `None` if it is invalid.
pub fn decode_nodes(data: &[u8]) -> Option<Nodes> {
    let (num_providers, mut data) = data.split_first()?;
    if usize::from(*num_providers) > MAX_PROVIDERS {
        return None;
    }
    let mut providers = Vec::with_capacity(usize::from(*num_providers));
    for _ in 0..*num_providers {
        let (id, rest) = data.split_first_chunk::<32>()?;
        let (date, rest) = rest.split_first_chunk::<8>()?;
        let (signature, rest) = rest.split_first_chunk::<64>()?;
        let (address, rest) = decode_address(rest)?;
        providers.push(Provider {
            id: NodeId(*id),
            date_millis: u64::from_be_bytes(*date),
            signature: *signature,
            address,
        });
        data = rest;
    }

    let (num_nodes, mut data) = data.split_first()?;
    if usize::from(*num_nodes) > CLOSEST {
        return None;
    }
    let mut nodes = Vec::with_capacity(usize::from(*num_nodes));
    for _ in 0..*num_nodes {
        let (id, rest) = data.split_first_chunk::<32>()?;
        let (address, rest) = decode_address(rest)?;
        nodes.push(NodeAddress {
            id: NodeId(*id),
            address: address?,
        });
        data = rest;
    }

    data.is_empty().then_some(Nodes { providers, nodes })
}

/// Appends an address to `out`.
fn encode_address(address: Option<SocketAddr>, out: &mut Vec<u8>) {
    match address.map(|address| (address.ip(), address.port())) {
        None => out.push(0),
        Some((IpAddr::V4(ip), port)) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        Some((IpAddr::V6(ip), port)) => {
            out.push(6);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
}

/// Decodes the address at the start of `data`, and returns it with the rest of the data. Returns
/// `None` if it is invalid.
fn decode_address(data: &[u8]) -> Option<(Option<SocketAddr>, &[u8])> {
    let (tag, data) = data.split_first()?;
    let (ip, data) = match tag {
        0 => return Some((None, data)),
        4 => {
            let (ip, data) = data.split_first_chunk::<4>()?;
            (IpAddr::V4(Ipv4Addr::from(*ip)), data)
        }
        6 => {
            let (ip, data) = data.split_first_chunk::<16>()?;
            (IpAddr::V6(Ipv6Addr::from(*ip)), data)
        }
        _ => return None,
    };
    let (port, data) = data.split_first_chunk::<2>()?;
    Some((Some(SocketAddr::new(ip, u16::from_be_bytes(*port))), data))
}
