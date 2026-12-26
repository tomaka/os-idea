//! Buffers for the data sent and received on a stream.
//!
//! A [`SendBuffer`] holds the bytes written to a stream until they are acknowledged by the
//! peer, and tracks which of them must be sent or sent again. A [`RecvBuffer`] reorders the
//! bytes received on a stream.
//!
//! These buffers are also used for the streams of TLS handshake messages.

use crate::range_set::RangeSet;
use alloc::{collections::VecDeque, vec::Vec};
use core::ops::Range;

/// Bytes written to a stream and not acknowledged yet.
pub struct SendBuffer {
    /// All the bytes whose offset is superior or equal to `base`.
    data: VecDeque<u8>,
    /// Offset in the stream of the first byte of `data`. All the bytes before this offset have
    /// been acknowledged.
    base: u64,
    /// Offsets after `base` that have been acknowledged.
    acked: RangeSet,
    /// Offsets that must be sent, either for the first time or again. Never intersects with
    /// `acked`, and is always within the bounds of `data`.
    pending: RangeSet,
    /// Offset of the end of the highest byte that has ever been sent.
    sent_end: u64,
}

impl SendBuffer {
    /// Returns an empty buffer for a stream on which nothing has been written.
    pub fn new() -> Self {
        SendBuffer {
            data: VecDeque::new(),
            base: 0,
            acked: RangeSet::new(),
            pending: RangeSet::new(),
            sent_end: 0,
        }
    }

    /// Returns the total number of bytes that have been written to the stream.
    #[inline]
    pub fn written(&self) -> u64 {
        self.base + u64::try_from(self.data.len()).unwrap_or_else(|_| unreachable!())
    }

    /// Returns the offset of the end of the highest byte that has ever been sent.
    #[inline]
    pub fn sent_end(&self) -> u64 {
        self.sent_end
    }

    /// Returns the number of bytes that are held by the buffer. Note that some bytes that have
    /// been acknowledged can still be in the buffer if they follow bytes that haven't.
    #[inline]
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns `true` if all the bytes written to the stream have been acknowledged.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns `true` if some bytes must be sent.
    #[inline]
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Appends data at the end of the stream.
    pub fn write(&mut self, data: &[u8]) {
        let start = self.written();
        self.data.extend(data);
        self.pending.insert(start..self.written());
    }

    /// Returns the first range of offsets that must be sent, if any.
    ///
    /// The range contains at most `max_len` bytes. Bytes that have never been sent and whose
    /// offset is superior or equal to `max_offset` are not returned.
    pub fn next_pending(&self, max_len: usize, max_offset: u64) -> Option<Range<u64>> {
        let range = self.pending.first()?;
        let end = range
            .end
            .min(
                range
                    .start
                    .saturating_add(u64::try_from(max_len).unwrap_or(u64::MAX)),
            )
            .min(max_offset.max(self.sent_end));
        (range.start < end).then_some(range.start..end)
    }

    /// Appends to `out` the bytes at the given offsets, and marks them as no longer having to
    /// be sent.
    ///
    /// # Panic
    ///
    /// Panics if the range isn't one returned by [`SendBuffer::next_pending`].
    pub fn send(&mut self, range: Range<u64>, out: &mut Vec<u8>) {
        assert!(range.start >= self.base && range.end <= self.written());
        let start = usize::try_from(range.start - self.base).unwrap_or_else(|_| unreachable!());
        let end = usize::try_from(range.end - self.base).unwrap_or_else(|_| unreachable!());
        out.extend(self.data.range(start..end));
        self.sent_end = self.sent_end.max(range.end);
        self.pending.remove(range);
    }

    /// Must be called when the peer has acknowledged the bytes at the given offsets.
    pub fn on_acked(&mut self, range: Range<u64>) {
        let range = range.start.max(self.base)..range.end.min(self.written());
        self.pending.remove(range.clone());
        self.acked.insert(range);
        if let Some(first) = self.acked.first()
            && first.start == self.base
        {
            self.acked.pop_first();
            let len = usize::try_from(first.end - first.start).unwrap_or_else(|_| unreachable!());
            self.data.drain(..len);
            self.base = first.end;
        }
    }

    /// Must be called when the bytes at the given offsets have been sent in a packet that has
    /// been lost. The bytes that haven't been acknowledged in the meanwhile will be sent again.
    pub fn on_lost(&mut self, range: Range<u64>) {
        let range = range.start.max(self.base)..range.end.min(self.written());
        self.pending.insert(range.clone());
        for acked in self.acked.intersection_ascending(range).collect::<Vec<_>>() {
            self.pending.remove(acked);
        }
    }

    /// Marks all the bytes that have been sent and not acknowledged as having to be sent again.
    pub fn retransmit_all(&mut self) {
        self.pending.insert(self.base..self.sent_end);
        for acked in self.acked.ranges_ascending() {
            self.pending.remove(acked);
        }
    }
}

/// Bytes received on a stream and not read yet.
pub struct RecvBuffer {
    /// Bytes whose offset is superior or equal to `read_offset`. The value of the bytes whose
    /// offset isn't in `received` is unspecified.
    data: VecDeque<u8>,
    /// Offset in the stream of the first byte of `data`.
    read_offset: u64,
    /// Offsets superior or equal to `read_offset` that have been received.
    received: RangeSet,
}

impl RecvBuffer {
    /// Returns an empty buffer for a stream on which nothing has been received.
    pub fn new() -> Self {
        RecvBuffer {
            data: VecDeque::new(),
            read_offset: 0,
            received: RangeSet::new(),
        }
    }

    /// Returns the number of bytes that have been read from the buffer.
    #[inline]
    pub fn read_offset(&self) -> u64 {
        self.read_offset
    }

    /// Returns the number of bytes that [`RecvBuffer::read`] can return.
    pub fn readable_len(&self) -> usize {
        match self.received.first() {
            Some(first) if first.start == self.read_offset => {
                usize::try_from(first.end - first.start).unwrap_or_else(|_| unreachable!())
            }
            _ => 0,
        }
    }

    /// Adds to the buffer data received at the given offset of the stream. Data that has
    /// already been received or read is ignored.
    ///
    /// The buffer allocates enough memory to store everything between the first byte that
    /// hasn't been read and the end of `data`. The caller is responsible for enforcing a limit.
    pub fn insert(&mut self, offset: u64, data: &[u8]) {
        // Bytes before `read_offset` have already been read.
        let skipped = usize::try_from(self.read_offset.saturating_sub(offset))
            .unwrap_or(usize::MAX)
            .min(data.len());
        let data = &data[skipped..];
        if data.is_empty() {
            return;
        }
        let start = offset.max(self.read_offset);
        let end = start + u64::try_from(data.len()).unwrap_or_else(|_| unreachable!());
        let buffer_start =
            usize::try_from(start - self.read_offset).unwrap_or_else(|_| unreachable!());
        if self.data.len() < buffer_start + data.len() {
            self.data.resize(buffer_start + data.len(), 0);
        }
        for (dest, src) in self
            .data
            .range_mut(buffer_start..buffer_start + data.len())
            .zip(data)
        {
            *dest = *src;
        }
        self.received.insert(start..end);
    }

    /// Moves to `out` the bytes that follow the ones that have already been read. Returns the
    /// number of bytes that have been moved.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let len = self.readable_len().min(out.len());
        for (dest, src) in out.iter_mut().zip(self.data.drain(..len)) {
            *dest = src;
        }
        let new_read_offset =
            self.read_offset + u64::try_from(len).unwrap_or_else(|_| unreachable!());
        self.received.remove(self.read_offset..new_read_offset);
        self.read_offset = new_read_offset;
        len
    }
}
