//! Storage for the exceptions that Wasm code holds a reference to.

use alloc::vec::Vec;

/// Every reference is superior or equal to this value, which makes it unlikely that an unrelated
/// number is mistaken for a reference. See [`Exceptions::insert`].
const FIRST_REFERENCE: u64 = 0xe7c5_0000_0000_0001;

/// Maximum value of [`Exceptions::num_slots`]. Prevents Wasm code from using an unlimited amount of
/// memory, which is otherwise possible by storing in each exception a reference to the previous one.
const MAX_SLOTS: usize = 1 << 20;

/// List of the exceptions that Wasm code might hold a reference to.
///
/// Exceptions that are no longer referenced are removed by [`Exceptions::insert`].
pub struct Exceptions {
    /// Ordered by reference.
    list: Vec<Exception>,
    /// Reference of the next exception. References are never used twice.
    next_reference: u64,
    /// Number of slots that `list` uses, where each exception uses one slot plus one per value.
    num_slots: usize,
    /// Unreferenced exceptions are removed once `num_slots` would exceed this value.
    collect_at: usize,
}

/// See [`Exceptions::list`].
struct Exception {
    reference: u64,
    tag: u32,
    values: Vec<u64>,
    /// `true` if the exception has been found to be referenced. Always `false` outside of
    /// [`Exceptions::insert`].
    marked: bool,
}

impl Exceptions {
    /// Initializes an empty list.
    pub fn new() -> Self {
        Exceptions {
            list: Vec::new(),
            next_reference: FIRST_REFERENCE,
            num_slots: 0,
            collect_at: 1024,
        }
    }

    /// Removes all the exceptions. Must only be called if the Wasm code doesn't hold any reference.
    pub fn clear(&mut self) {
        self.list.clear();
        self.num_slots = 0;
    }

    /// Adds an exception, and returns the reference to it, which is never 0. Returns `None` if there
    /// are too many exceptions.
    ///
    /// `roots` must contain all the references that the Wasm code holds, except for the ones found in
    /// other exceptions. It can also contain unrelated numbers, in which case an exception whose
    /// reference is equal to one of them is simply kept for longer than necessary.
    pub fn insert(&mut self, tag: u32, values: &[u64], roots: &[u64]) -> Option<u64> {
        let added_slots = 1 + values.len();
        if self.num_slots + added_slots > self.collect_at {
            // Values found in `roots` or in a marked exception, and that haven't been looked at yet.
            let mut to_visit = Vec::new();
            for value in roots.iter().chain(values) {
                to_visit.push(*value);
                while let Some(value) = to_visit.pop() {
                    if value < FIRST_REFERENCE || value >= self.next_reference {
                        continue;
                    }
                    if let Ok(index) = self
                        .list
                        .binary_search_by_key(&value, |exception| exception.reference)
                        && !self.list[index].marked
                    {
                        self.list[index].marked = true;
                        to_visit.extend_from_slice(&self.list[index].values);
                    }
                }
            }
            self.list
                .retain_mut(|exception| core::mem::take(&mut exception.marked));
            self.num_slots = self
                .list
                .iter()
                .map(|exception| 1 + exception.values.len())
                .sum();
            if self.num_slots + added_slots > MAX_SLOTS {
                return None;
            }
            // Makes the cost of looking for references proportional to the number of insertions.
            self.collect_at = (2 * (self.num_slots + added_slots)).clamp(1024, MAX_SLOTS);
        }

        let reference = self.next_reference;
        self.next_reference += 1;
        self.num_slots += added_slots;
        self.list.push(Exception {
            reference,
            tag,
            values: values.to_vec(),
            marked: false,
        });
        Some(reference)
    }

    /// Returns the tag and the values of an exception, or `None` if it doesn't exist.
    pub fn get(&self, reference: u64) -> Option<(u32, &[u64])> {
        let index = self
            .list
            .binary_search_by_key(&reference, |exception| exception.reference)
            .ok()?;
        Some((self.list[index].tag, &self.list[index].values))
    }
}
