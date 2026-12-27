//! Provider records that the local node stores on behalf of other nodes.

use crate::{
    BlobHash, NodeId,
    message::{MAX_PROVIDERS, Provider},
    routing_table::distance,
};
use alloc::{collections::BTreeMap, vec::Vec};

/// Records whose date is older than this are discarded.
const MAX_AGE_MILLIS: u64 = 3 * 3600 * 1000;

/// See [the module-level documentation](self).
pub struct ProviderStore {
    /// Position of the local node.
    local: [u8; 32],
    /// Maximum value of [`ProviderStore::num_records`].
    max_records: usize,
    /// Total number of records in [`ProviderStore::blobs`].
    num_records: usize,
    /// Blobs that have at least one provider, by distance between their position and the local
    /// node.
    blobs: BTreeMap<[u8; 32], Vec<Provider>>,
}

impl ProviderStore {
    /// Initializes an empty store.
    pub fn new(local: &NodeId, max_records: usize) -> Self {
        ProviderStore {
            local: *blake3::hash(&local.0).as_bytes(),
            max_records,
            num_records: 0,
            blobs: BTreeMap::new(),
        }
    }

    /// Stores a record whose signature has been verified. Returns `false` if it is refused, for
    /// example because its date is too old or too far in the future.
    pub fn insert(&mut self, now_millis: u64, hash: &BlobHash, provider: Provider) -> bool {
        if provider.date_millis > now_millis.saturating_add(10 * 60 * 1000)
            || provider.date_millis.saturating_add(MAX_AGE_MILLIS) <= now_millis
        {
            return false;
        }

        let key = distance(&self.local, blake3::hash(&hash.0).as_bytes());
        if let Some(providers) = self.blobs.get_mut(&key) {
            if let Some(existing) = providers.iter_mut().find(|p| p.id == provider.id) {
                if existing.date_millis > provider.date_millis {
                    return false;
                }
                *existing = provider;
                return true;
            }
            if providers.len() >= MAX_PROVIDERS {
                self.remove_expired(now_millis);
            }
        }
        if self.num_records >= self.max_records {
            self.remove_expired(now_millis);
        }
        if self
            .blobs
            .get(&key)
            .is_some_and(|providers| providers.len() >= MAX_PROVIDERS)
        {
            return false;
        }

        if self.num_records >= self.max_records {
            // Make room by removing a record of the furthest blob.
            let Some(mut furthest) = self.blobs.last_entry() else {
                return false;
            };
            if *furthest.key() <= key {
                return false;
            }
            furthest.get_mut().pop();
            if furthest.get().is_empty() {
                furthest.remove();
            }
            self.num_records -= 1;
        }

        self.blobs.entry(key).or_default().push(provider);
        self.num_records += 1;
        true
    }

    /// Removes the record of a provider, unless it is more recent than the given date.
    pub fn remove(&mut self, hash: &BlobHash, id: &NodeId, date_millis: u64) {
        let key = distance(&self.local, blake3::hash(&hash.0).as_bytes());
        let Some(providers) = self.blobs.get_mut(&key) else {
            return;
        };
        if let Some(index) = providers
            .iter()
            .position(|provider| provider.id == *id && provider.date_millis <= date_millis)
        {
            providers.swap_remove(index);
            self.num_records -= 1;
            if providers.is_empty() {
                self.blobs.remove(&key);
            }
        }
    }

    /// Returns the providers of a blob.
    pub fn providers_unordered(
        &self,
        now_millis: u64,
        hash: &BlobHash,
    ) -> impl Iterator<Item = &Provider> {
        self.blobs
            .get(&distance(&self.local, blake3::hash(&hash.0).as_bytes()))
            .into_iter()
            .flatten()
            .filter(move |provider| {
                provider.date_millis.saturating_add(MAX_AGE_MILLIS) > now_millis
            })
    }

    /// Returns `true` if the store is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }

    /// Frees the memory used by the records that are too old.
    pub fn remove_expired(&mut self, now_millis: u64) {
        self.blobs.retain(|_, providers| {
            providers.retain(|provider| {
                provider.date_millis.saturating_add(MAX_AGE_MILLIS) > now_millis
            });
            !providers.is_empty()
        });
        self.num_records = self.blobs.values().map(|providers| providers.len()).sum();
    }
}
