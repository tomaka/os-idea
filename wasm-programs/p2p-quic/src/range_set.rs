//! Set of `u64` values, stored as a list of non-overlapping and non-adjacent ranges.
//!
//! This is used for example to track which packet numbers have been received, or which bytes of
//! a stream have been acknowledged.

use alloc::collections::BTreeMap;
use core::{fmt, ops::Range};

/// Set of `u64` values. Efficient when the set consists of few contiguous ranges.
///
/// The value `u64::MAX` can't be inserted in the set, as ranges are designated by their
/// exclusive end.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RangeSet {
    /// Start (inclusive) and end (exclusive) of each range. Ranges are never empty, never
    /// overlap, and are never adjacent to each other.
    ranges: BTreeMap<u64, u64>,
}

impl RangeSet {
    /// Returns an empty set.
    #[inline]
    pub fn new() -> Self {
        RangeSet {
            ranges: BTreeMap::new(),
        }
    }

    /// Returns `true` if the set contains no value.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Returns the number of contiguous ranges that the set consists of.
    #[inline]
    pub fn num_ranges(&self) -> usize {
        self.ranges.len()
    }

    /// Returns `true` if the given value is in the set.
    pub fn contains(&self, value: u64) -> bool {
        self.ranges
            .range(..=value)
            .next_back()
            .is_some_and(|(_, end)| *end > value)
    }

    /// Returns the range with the smallest values, if any.
    #[inline]
    pub fn first(&self) -> Option<Range<u64>> {
        self.ranges
            .first_key_value()
            .map(|(start, end)| *start..*end)
    }

    /// Returns the range with the largest values, if any.
    #[inline]
    pub fn last(&self) -> Option<Range<u64>> {
        self.ranges
            .last_key_value()
            .map(|(start, end)| *start..*end)
    }

    /// Removes from the set and returns the range with the smallest values, if any.
    #[inline]
    pub fn pop_first(&mut self) -> Option<Range<u64>> {
        self.ranges.pop_first().map(|(start, end)| start..end)
    }

    /// Returns the ranges that the set consists of, by ascending values. The ranges are never
    /// empty, and there is always at least one missing value between two consecutive ranges.
    #[inline]
    pub fn ranges_ascending(&self) -> impl DoubleEndedIterator<Item = Range<u64>> + Clone + '_ {
        self.ranges.iter().map(|(start, end)| *start..*end)
    }

    /// Returns the parts of `range` that are in the set, by ascending values.
    pub fn intersection_ascending(&self, range: Range<u64>) -> impl Iterator<Item = Range<u64>> {
        // Range of the set that contains `range.start`, or that precedes it.
        let before = self
            .ranges
            .range(..range.start)
            .next_back()
            .map(|(start, end)| (*start, *end));
        before
            .into_iter()
            .chain(
                self.ranges
                    .range(range.start..range.end.max(range.start))
                    .map(|(start, end)| (*start, *end)),
            )
            .filter_map(move |(start, end)| {
                let intersection = start.max(range.start)..end.min(range.end);
                (intersection.start < intersection.end).then_some(intersection)
            })
    }

    /// Adds to the set all the values in the given range. Does nothing if the range is empty.
    pub fn insert(&mut self, range: Range<u64>) {
        if range.start >= range.end {
            return;
        }
        let mut start = range.start;
        let mut end = range.end;
        // Range that starts before `start`, and that overlaps or is adjacent to the new one.
        if let Some((prev_start, prev_end)) = self.ranges.range(..start).next_back()
            && *prev_end >= start
        {
            start = *prev_start;
            end = end.max(*prev_end);
        }
        // Ranges that start within the new one, or right after it.
        while let Some((next_start, next_end)) = self.ranges.range(start..=end).next() {
            end = end.max(*next_end);
            let next_start = *next_start;
            self.ranges.remove(&next_start);
        }
        self.ranges.insert(start, end);
    }

    /// Removes from the set all the values in the given range. Does nothing if the range is
    /// empty.
    pub fn remove(&mut self, range: Range<u64>) {
        if range.start >= range.end {
            return;
        }
        // Range that starts before `range.start` and overlaps it.
        if let Some((prev_start, prev_end)) = self.ranges.range_mut(..range.start).next_back()
            && *prev_end > range.start
        {
            let prev_start = *prev_start;
            let old_end = core::mem::replace(prev_end, range.start);
            debug_assert!(prev_start < range.start);
            if old_end > range.end {
                self.ranges.insert(range.end, old_end);
                return;
            }
        }
        // Ranges that start within the removed range.
        while let Some((next_start, next_end)) = self.ranges.range(range.clone()).next() {
            let (next_start, next_end) = (*next_start, *next_end);
            self.ranges.remove(&next_start);
            if next_end > range.end {
                self.ranges.insert(range.end, next_end);
            }
        }
    }
}

impl fmt::Debug for RangeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.ranges_ascending()).finish()
    }
}
