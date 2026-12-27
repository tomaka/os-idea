//! Search for the nodes that are the closest to a certain position.
//!
//! The closest known nodes are asked for the closest nodes that they know, and so on until the
//! closest nodes have all answered.

use crate::{
    NodeId,
    routing_table::{CLOSEST, distance},
};
use alloc::{collections::BTreeMap, vec::Vec};
use core::net::SocketAddr;

/// See [the module-level documentation](self).
pub struct Lookup {
    target: [u8; 32],
    /// All the nodes that have been heard of, by distance to the target.
    nodes: BTreeMap<[u8; 32], Node>,
    num_pending: usize,
    num_requests: usize,
}

struct Node {
    id: NodeId,
    /// Addresses to try, in order. Never empty.
    addresses: Vec<SocketAddr>,
    /// Index in [`Node::addresses`] of the address in use.
    current_address: usize,
    state: State,
}

#[derive(PartialEq, Eq)]
enum State {
    New,
    Pending,
    Answered,
    Failed,
}

impl Lookup {
    /// Starts a lookup that doesn't know about any node.
    pub fn new(target: [u8; 32]) -> Self {
        Lookup {
            target,
            nodes: BTreeMap::new(),
            num_pending: 0,
            num_requests: 0,
        }
    }

    /// Returns the position whose closest nodes are being searched.
    #[inline]
    pub fn target(&self) -> &[u8; 32] {
        &self.target
    }

    /// Adds a node that might exist at the given address. Must not be the local node.
    pub fn insert(&mut self, id: NodeId, address: SocketAddr) {
        let node = self
            .nodes
            .entry(distance(&self.target, blake3::hash(&id.0).as_bytes()))
            .or_insert_with(|| Node {
                id,
                addresses: Vec::new(),
                current_address: 0,
                state: State::New,
            });
        if node.addresses.len() < 3 && !node.addresses.contains(&address) {
            node.addresses.push(address);
            if node.state == State::Failed {
                node.current_address = node.addresses.len() - 1;
                node.state = State::New;
            }
        }
    }

    /// Returns a node to send a request to, if any. [`Lookup::on_answer`] or
    /// [`Lookup::on_failure`] must later be called.
    pub fn next_request(&mut self) -> Option<(NodeId, SocketAddr)> {
        // The total number of requests is limited in order to prevent malicious nodes from making
        // the lookup last forever by inventing nodes.
        if self.num_pending >= 3 || self.num_requests >= 200 {
            return None;
        }
        let node = self
            .nodes
            .values_mut()
            .filter(|node| node.state != State::Failed)
            .take(CLOSEST)
            .find(|node| node.state == State::New)?;
        node.state = State::Pending;
        self.num_pending += 1;
        self.num_requests += 1;
        Some((node.id, node.addresses[node.current_address]))
    }

    /// Returns `true` if no request is in progress. If [`Lookup::next_request`] returns `None` as
    /// well, the lookup is finished.
    #[inline]
    pub fn is_idle(&self) -> bool {
        self.num_pending == 0
    }

    /// Must be called when a node returned by [`Lookup::next_request`] has answered.
    pub fn on_answer(&mut self, id: &NodeId) {
        if let Some(node) = self
            .nodes
            .get_mut(&distance(&self.target, blake3::hash(&id.0).as_bytes()))
            .filter(|node| node.state == State::Pending)
        {
            node.state = State::Answered;
            self.num_pending -= 1;
        }
    }

    /// Must be called when a node returned by [`Lookup::next_request`] has failed to answer.
    pub fn on_failure(&mut self, id: &NodeId) {
        if let Some(node) = self
            .nodes
            .get_mut(&distance(&self.target, blake3::hash(&id.0).as_bytes()))
            .filter(|node| node.state == State::Pending)
        {
            self.num_pending -= 1;
            if node.current_address + 1 < node.addresses.len() {
                node.current_address += 1;
                node.state = State::New;
            } else {
                node.state = State::Failed;
            }
        }
    }

    /// Returns the closest nodes among the ones that have answered, starting with the closest.
    pub fn answered_by_distance(&self) -> impl Iterator<Item = (NodeId, SocketAddr)> {
        self.nodes
            .values()
            .filter(|node| node.state == State::Answered)
            .take(CLOSEST)
            .map(|node| (node.id, node.addresses[node.current_address]))
    }

    /// Returns the addresses where the given node might be, in the order in which they have been
    /// discovered.
    pub fn addresses_by_discovery(&self, id: &NodeId) -> impl Iterator<Item = SocketAddr> {
        self.nodes
            .get(&distance(&self.target, blake3::hash(&id.0).as_bytes()))
            .into_iter()
            .flat_map(|node| node.addresses.iter().copied())
    }
}
