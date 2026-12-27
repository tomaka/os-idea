//! List of nodes that the local node has successfully been connected to, organized according to
//! their distance to the local node.
//!
//! The position of a node is the BLAKE3 hash of its identifier, and the distance between two
//! positions is their XOR. Nodes that are close to the local node are kept in priority, which
//! guarantees that lookups get closer to their target at each step.

use crate::{NodeAddress, NodeId};
use alloc::vec::Vec;
use core::{net::SocketAddr, time::Duration};

/// Number of nodes that are considered to be the closest ones to a position. Also the maximum
/// number of nodes in the table for each length of prefix shared with the local node.
pub const CLOSEST: usize = 20;

/// See [the module-level documentation](self).
pub struct RoutingTable {
    /// Position of the local node.
    local: [u8; 32],
    /// The element at index `n` contains the nodes whose position shares exactly `n` leading
    /// bits with the position of the local node. Never more than [`CLOSEST`] nodes each.
    buckets: Vec<Vec<Entry>>,
}

struct Entry {
    id: NodeId,
    position: [u8; 32],
    address: SocketAddr,
    /// Number of failed attempts to connect since the last successful connection.
    failures: u32,
    /// Last time when the node was known to be reachable.
    last_seen: Duration,
}

/// Returns the distance between two positions.
pub fn distance(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    core::array::from_fn(|index| a[index] ^ b[index])
}

impl RoutingTable {
    /// Initializes an empty table.
    pub fn new(local: &NodeId) -> Self {
        RoutingTable {
            local: *blake3::hash(&local.0).as_bytes(),
            buckets: (0..256).map(|_| Vec::new()).collect::<Vec<_>>(),
        }
    }

    /// Must be called when a node, which must not be the local node, is known to be reachable at
    /// the given address.
    ///
    /// If there is no room for the node, returns the node that would leave the table if it turned
    /// out to no longer be reachable.
    pub fn insert(
        &mut self,
        now: Duration,
        id: NodeId,
        address: SocketAddr,
    ) -> Option<NodeAddress> {
        let position = *blake3::hash(&id.0).as_bytes();
        let bucket = self.bucket_mut(&position)?;
        let entry = Entry {
            id,
            position,
            address,
            failures: 0,
            last_seen: now,
        };
        if let Some(existing) = bucket.iter_mut().find(|entry| entry.id == id) {
            *existing = entry;
        } else if bucket.len() < CLOSEST {
            bucket.push(entry);
        } else if let Some(unreachable) = bucket.iter_mut().find(|entry| entry.failures != 0) {
            *unreachable = entry;
        } else {
            return bucket
                .iter()
                .min_by_key(|entry| entry.last_seen)
                .map(|entry| NodeAddress {
                    id: entry.id,
                    address: entry.address,
                });
        }
        None
    }

    /// Must be called after failing to connect to a node.
    ///
    /// The node is removed after multiple failures in a row.
    pub fn on_unreachable(&mut self, id: &NodeId, address: SocketAddr) {
        let Some(bucket) = self.bucket_mut(blake3::hash(&id.0).as_bytes()) else {
            return;
        };
        if let Some(index) = bucket
            .iter()
            .position(|entry| entry.id == *id && entry.address == address)
        {
            bucket[index].failures += 1;
            if bucket[index].failures >= 3 {
                bucket.swap_remove(index);
            }
        }
    }

    /// Returns the nodes that are closest to the given position, starting with the closest.
    ///
    /// The nodes that couldn't be reached the last time are ignored.
    pub fn closest_by_distance(&self, position: &[u8; 32]) -> impl Iterator<Item = NodeAddress> {
        let mut nodes = self
            .buckets
            .iter()
            .flatten()
            .filter(|entry| entry.failures == 0)
            .map(|entry| (distance(&entry.position, position), entry.id, entry.address))
            .collect::<Vec<_>>();
        nodes.sort_unstable_by_key(|(distance, _, _)| *distance);
        nodes
            .into_iter()
            .map(|(_, id, address)| NodeAddress { id, address })
    }

    /// Returns all the nodes that could be reached the last time.
    pub fn iter_unordered(&self) -> impl Iterator<Item = NodeAddress> {
        self.buckets
            .iter()
            .flatten()
            .filter(|entry| entry.failures == 0)
            .map(|entry| NodeAddress {
                id: entry.id,
                address: entry.address,
            })
    }

    /// Returns `true` if the node is in the table, even if it couldn't be reached the last time.
    #[cfg(test)]
    pub fn contains(&self, id: &NodeId) -> bool {
        self.buckets.iter().flatten().any(|entry| entry.id == *id)
    }

    /// Returns the bucket that contains the given position, or `None` if it is the position of
    /// the local node.
    fn bucket_mut(&mut self, position: &[u8; 32]) -> Option<&mut Vec<Entry>> {
        let mut shared_bits = 0;
        for byte in distance(&self.local, position) {
            shared_bits += byte.leading_zeros();
            if byte != 0 {
                break;
            }
        }
        self.buckets
            .get_mut(usize::try_from(shared_bits).unwrap_or_else(|_| unreachable!()))
    }
}
