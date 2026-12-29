// Copyright 2026  Pierre Krieger

//! Hash that identifies a blob, such as the binary of a program.
//!
//! The hash is the root of a Merkle tree of BLAKE3 hashes. Contrary to a hash of the whole blob, it
//! makes it possible to verify each piece of the blob as soon as it is received, and to start
//! from any piece.
//!
//! # Hash
//!
//! The blob is split into pieces of 64 KiB. The last piece can be shorter. An empty blob has one
//! empty piece.
//!
//! The pieces are the leaves of a binary tree. The left child of a node that covers `n` pieces,
//! where `n >= 2`, covers the first `p` pieces, where `p` is the largest power of two strictly
//! inferior to `n`. The right child covers the other pieces.
//!
//! - The hash of a leaf is `BLAKE3(0x00 || piece)`.
//! - The hash of any other node is `BLAKE3(0x01 || hash of left child || hash of right child)`.
//! - The hash of the blob is `BLAKE3(0x02 || length of the blob || hash of the root node)`, where
//!   the length is in bytes and is a 64 bits big endian integer.
//!
//! # Encoding
//!
//! [`Encoder`] and [`Decoder`] make it possible to transfer a blob, starting from any of its
//! pieces, to someone who knows only its hash. The encoding is:
//!
//! - The length of the blob, as a 64 bits big endian integer, and the hash of the root node.
//! - The nodes of the tree in depth-first order, starting with the root node, and where the left
//!   child is before the right child. The nodes that only cover pieces found before the first
//!   piece to transfer are skipped. A leaf is encoded as the content of the piece, and any other
//!   node as the hash of its left child followed with the hash of its right child.
//!
//! Everything can thus be verified using only what has been received before.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::{sync::Arc, vec::Vec};
use core::{fmt, ops::Range};

mod tests;

/// Length in bytes of all the pieces of a blob except for the last one.
const PIECE_LEN: u64 = 64 * 1024;

/// Merkle tree of a blob.
///
/// Contains the hashes, but not the blob itself. Its size is around one thousandth of the size of
/// the blob.
#[derive(Clone)]
pub struct Tree {
    hash: [u8; 32],
    blob_len: u64,
    root_node: [u8; 32],
    /// Hashes of the two children of each node that isn't a leaf, in depth-first order.
    parents: Vec<[[u8; 32]; 2]>,
}

impl Tree {
    /// Calculates the tree of the given blob.
    pub fn new(blob: &[u8]) -> Self {
        let mut parents = Vec::new();
        let root_node = hash_node(blob, &mut parents);
        let blob_len = u64::try_from(blob.len()).unwrap_or_else(|_| unreachable!());
        Tree {
            hash: tagged_hash(2, &blob_len.to_be_bytes(), &root_node),
            blob_len,
            root_node,
            parents,
        }
    }

    /// Returns the hash of the blob.
    #[inline]
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
}

impl fmt::Debug for Tree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tree")
            .field("hash", &blake3::Hash::from_bytes(self.hash).to_hex())
            .finish_non_exhaustive()
    }
}

/// Iterator that encodes a blob. See [the crate-level documentation](crate).
pub struct Encoder {
    tree: Arc<Tree>,
    /// Offset in bytes within the blob that was passed to [`Encoder::new`].
    start: u64,
    header_sent: bool,
    /// Nodes that remain to be encoded, starting with the last one. Contains the range of bytes
    /// that the node covers, and its index in [`Tree::parents`]. For leaves, the index is
    /// meaningless.
    stack: Vec<(Range<u64>, u64)>,
}

/// See [`Encoder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedPiece {
    /// Bytes to send before the piece.
    pub proof: Vec<u8>,
    /// Location of the piece within the blob.
    pub piece: Range<usize>,
}

impl Encoder {
    /// Starts encoding a blob from the piece that contains the byte at offset `start`, or from the
    /// last piece if `start` is superior or equal to the length of the blob.
    pub fn new(tree: Arc<Tree>, start: u64) -> Self {
        let stack = Vec::from([(0..tree.blob_len, 0)]);
        Encoder {
            tree,
            start,
            header_sent: false,
            stack,
        }
    }
}

impl Iterator for Encoder {
    type Item = EncodedPiece;

    fn next(&mut self) -> Option<EncodedPiece> {
        let mut proof = Vec::new();
        loop {
            let (range, index) = self.stack.pop()?;
            if !self.header_sent {
                self.header_sent = true;
                proof.extend_from_slice(&self.tree.blob_len.to_be_bytes());
                proof.extend_from_slice(&self.tree.root_node);
            }
            let Some(middle) = split(&range) else {
                // The blob is in memory, and thus its length fits in a `usize`.
                let [start, end] = [range.start, range.end]
                    .map(|offset| usize::try_from(offset).unwrap_or_else(|_| unreachable!()));
                return Some(EncodedPiece {
                    proof,
                    piece: start..end,
                });
            };
            for hash in
                &self.tree.parents[usize::try_from(index).unwrap_or_else(|_| unreachable!())]
            {
                proof.extend_from_slice(hash);
            }
            // The left child covers `n` pieces, and thus contains `n - 1` nodes that aren't leaves.
            self.stack.push((
                middle..range.end,
                index + (middle - range.start) / PIECE_LEN,
            ));
            if self.start < middle {
                self.stack.push((range.start..middle, index + 1));
            }
        }
    }
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoder").finish_non_exhaustive()
    }
}

/// Decodes and verifies what an [`Encoder`] has generated.
pub struct Decoder {
    hash: [u8; 32],
    /// Same as [`Encoder::start`].
    start: u64,
    /// `None` if the header hasn't been received yet.
    blob_len: Option<u64>,
    /// Nodes that remain to be received, starting with the last one. Contains the range of bytes
    /// that the node covers, and its hash.
    stack: Vec<(Range<u64>, [u8; 32])>,
    /// Start of the header or node that is being received.
    buffer: Vec<u8>,
}

/// Piece of a blob that has been verified. See [`Decoder::decode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    /// Total length in bytes of the blob.
    pub blob_len: u64,
    /// Offset in bytes of the piece within the blob.
    pub offset: u64,
    /// Content of the piece. Never empty unless the blob is empty.
    pub data: Vec<u8>,
}

/// Error returned by [`Decoder::decode`] if the data isn't an encoding of the expected blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidEncoding;

impl fmt::Display for InvalidEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the data doesn't match the hash of the blob")
    }
}

impl core::error::Error for InvalidEncoding {}

impl Decoder {
    /// Starts decoding the blob that has the given hash.
    ///
    /// `start` must be the value that was passed to [`Encoder::new`].
    pub fn new(hash: [u8; 32], start: u64) -> Self {
        Decoder {
            hash,
            start,
            blob_len: None,
            stack: Vec::new(),
            buffer: Vec::new(),
        }
    }

    /// Processes some data, and removes from `data` what has been processed.
    ///
    /// Must be called again until it returns `Ok(None)`, which indicates that all the data has been
    /// processed. The pieces are returned in order, and the last piece is always the end of the
    /// blob.
    ///
    /// The data that hasn't been verified yet never occupies more than 64 KiB of memory.
    ///
    /// Once an error has been returned, all the further calls return an error as well.
    pub fn decode(&mut self, data: &mut &[u8]) -> Result<Option<Piece>, InvalidEncoding> {
        loop {
            let expected_len = match (self.blob_len, self.stack.last()) {
                (None, _) => 8 + 32,
                (Some(_), Some((range, _))) if split(range).is_some() => 32 + 32,
                (Some(_), Some((range, _))) => range.end - range.start,
                (Some(_), None) if data.is_empty() => return Ok(None),
                (Some(_), None) => return Err(InvalidEncoding),
            };
            // Never more than `PIECE_LEN`.
            let expected_len = usize::try_from(expected_len).unwrap_or_else(|_| unreachable!());
            let (received, rest) = data.split_at(data.len().min(expected_len - self.buffer.len()));
            self.buffer.extend_from_slice(received);
            *data = rest;
            if self.buffer.len() < expected_len {
                return Ok(None);
            }

            let Some(blob_len) = self.blob_len else {
                let Some((blob_len, root_node)) = self.buffer.split_first_chunk::<8>() else {
                    unreachable!()
                };
                if tagged_hash(2, blob_len, root_node) != self.hash {
                    return Err(InvalidEncoding);
                }
                let blob_len = u64::from_be_bytes(*blob_len);
                self.blob_len = Some(blob_len);
                self.stack.push((
                    0..blob_len,
                    <[u8; 32]>::try_from(root_node).unwrap_or_else(|_| unreachable!()),
                ));
                self.buffer.clear();
                continue;
            };

            let Some((range, hash)) = self.stack.last().cloned() else {
                unreachable!()
            };
            let Some(middle) = split(&range) else {
                if tagged_hash(0, &self.buffer, &[]) != hash {
                    return Err(InvalidEncoding);
                }
                self.stack.pop();
                return Ok(Some(Piece {
                    blob_len,
                    offset: range.start,
                    data: core::mem::take(&mut self.buffer),
                }));
            };
            if tagged_hash(1, &self.buffer, &[]) != hash {
                return Err(InvalidEncoding);
            }
            let ([left, right], []) = self.buffer.as_chunks::<32>() else {
                unreachable!()
            };
            self.stack.pop();
            self.stack.push((middle..range.end, *right));
            if self.start < middle {
                self.stack.push((range.start..middle, *left));
            }
            self.buffer.clear();
        }
    }
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("hash", &blake3::Hash::from_bytes(self.hash).to_hex())
            .finish_non_exhaustive()
    }
}

/// Returns the offset that separates the two children of the node that covers the given range of
/// bytes, or `None` if the node is a leaf.
fn split(range: &Range<u64>) -> Option<u64> {
    let num_pieces = (range.end - range.start).div_ceil(PIECE_LEN);
    (num_pieces >= 2).then(|| range.start + num_pieces.next_power_of_two() / 2 * PIECE_LEN)
}

/// Returns the hash of the node that covers `data`, and appends to `parents` all the nodes that
/// aren't leaves, in depth-first order.
fn hash_node(data: &[u8], parents: &mut Vec<[[u8; 32]; 2]>) -> [u8; 32] {
    let len = u64::try_from(data.len()).unwrap_or_else(|_| unreachable!());
    let Some(middle) = split(&(0..len)) else {
        return tagged_hash(0, data, &[]);
    };
    let (left, right) = data.split_at(usize::try_from(middle).unwrap_or_else(|_| unreachable!()));
    let index = parents.len();
    parents.push([[0; 32]; 2]);
    // The depth of the recursion is the logarithm of the number of pieces.
    let left = hash_node(left, parents);
    let right = hash_node(right, parents);
    parents[index] = [left, right];
    tagged_hash(1, &left, &right)
}

/// Returns the BLAKE3 hash of the concatenation of the parameters. The tag prevents the various
/// kinds of nodes from being confused with each other.
fn tagged_hash(tag: u8, first: &[u8], second: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[tag]);
    hasher.update(first);
    hasher.update(second);
    *hasher.finalize().as_bytes()
}
