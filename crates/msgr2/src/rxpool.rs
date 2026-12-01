// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Recycling of large receive segment buffers.
//!
//! A multi-MiB segment buffer allocated per message is returned to the system when the application releases it, and
//! the allocator trims the heap top: the next message page-faults and zero-fills the same memory again. A [`Shelf`]
//! keeps released buffers per size class (powers of two) and hands them out again. The shelf belongs to a dispatch
//! domain ([`crate::DispatchBudget`]): the domain's byte target is the credit for all messages in flight, so it also
//! bounds the memory parked here; a domain without a byte target keeps nothing. A decoder or connection outside a
//! domain attaches a shelf of its own ([`crate::Decoder::attach_shelf`], [`crate::Connection::attach_shelf`]), limited
//! by its byte budget. Only the client library (`rados-rt`, `msgr2::RxShelf`) attaches one; the OSD never does.
//!
//! The shelf is lock-free: one bounded queue per size class plus an atomic reservation of the byte limit (taken before
//! a push, released after a pop), so `take` and `put` never lock; only a `take` from an empty class allocates.
//!
//! Ownership: a buffer reaches the application as [`bytes::Bytes`] (see [`Shelf::adopt`]); it returns to the shelf
//! only when the last reference (slice, clone, any thread) is dropped, never earlier.
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crossbeam_queue::ArrayQueue;

/// Segments shorter than this are not recycled (the allocator serves them from its bins without trimming).
pub(crate) const MIN_POOLED: usize = crate::decode::BLOCKS_MIN;

/// Room for the leading pad of a placed data segment (`Decoder::set_rx_place`): every size class is a power of two plus
/// this, so a placed power-of-two segment never takes the next class.
pub(crate) const PAD_ROOM: usize = crc::blocks::BLK;

/// Size class of the smallest pooled buffer: `log2(MIN_POOLED)`.
const MIN_CLASS: u32 = MIN_POOLED.trailing_zeros();

/// Size-classed store of released segment buffers, bounded by `limit` bytes.
#[derive(Debug)]
pub struct Shelf {
    limit: usize,
    /// Capacity of all parked buffers, reserved by a `put` before its push and released by a `take` after its pop, so
    /// it never exceeds `limit` and never drops below the sum of the queued capacities.
    bytes: AtomicUsize,
    /// One queue per size class, index = class - [`MIN_CLASS`]; empty when the limit holds no class at all.
    classes: Box<[ArrayQueue<Vec<u8>>]>,
}

/// A parked-to-be buffer owned by a [`bytes::Bytes`]; returns to its shelf on drop.
struct Lease {
    buf: Vec<u8>,
    shelf: Arc<Shelf>,
}

impl AsRef<[u8]> for Lease {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.shelf.put(core::mem::take(&mut self.buf));
    }
}

impl Shelf {
    /// A shelf parking at most `min(limit, u32::MAX)` bytes of released buffers (0: recycles nothing); a larger limit
    /// is clamped, which bounds the per-class queue index.
    pub fn new(limit: u64) -> Self {
        let limit = usize::try_from(limit.min(u64::from(u32::MAX))).unwrap_or(usize::MAX);
        let mut classes = Vec::new();
        if let Some(max_body) = limit.checked_sub(PAD_ROOM).filter(|b| *b >= MIN_POOLED) {
            let max_class = usize::BITS - 1 - max_body.leading_zeros();
            for class in MIN_CLASS..=max_class {
                // The limit holds exactly this many buffers of the class, so a reserved buffer always fits.
                classes.push(ArrayQueue::new(limit / ((1usize << class) + PAD_ROOM)));
            }
        }
        Self {
            limit,
            bytes: AtomicUsize::new(0),
            classes: classes.into_boxed_slice(),
        }
    }

    /// Size class of a buffer capacity: `2^k + PAD_ROOM` with `2^k >= MIN_POOLED` is class `k`.
    fn class(capacity: usize) -> Option<u32> {
        let body = capacity.checked_sub(PAD_ROOM)?;
        (body >= MIN_POOLED && body.is_power_of_two()).then(|| body.trailing_zeros())
    }

    /// Queue of the class a buffer of `capacity` parks in; none when it is not a pooled class or the limit holds none.
    fn queue(&self, capacity: usize) -> Option<&ArrayQueue<Vec<u8>>> {
        self.classes
            .get((Self::class(capacity)? - MIN_CLASS) as usize)
    }

    /// Reserve `cap` bytes of the limit; false when the parked buffers already fill it.
    fn reserve(&self, cap: usize) -> bool {
        let mut cur = self.bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = cur.checked_add(cap).filter(|n| *n <= self.limit) else {
                return false;
            };
            match self
                .bytes
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// An empty buffer with room for `len` bytes: a recycled one when the class is stocked, else a new allocation
    /// of the class size (exactly `len` when this shelf recycles nothing).
    pub(crate) fn take(&self, len: usize) -> Result<Vec<u8>, std::collections::TryReserveError> {
        let mut v = Vec::new();
        if self.limit == 0 || len < MIN_POOLED {
            v.try_reserve_exact(len)?;
            return Ok(v);
        }
        let cap = len
            .saturating_sub(PAD_ROOM)
            .max(MIN_POOLED)
            .checked_next_power_of_two()
            .and_then(|b| b.checked_add(PAD_ROOM))
            .unwrap_or(len);
        if let Some(b) = self.queue(cap).and_then(ArrayQueue::pop) {
            self.bytes.fetch_sub(b.capacity(), Ordering::Release);
            return Ok(b);
        }
        v.try_reserve_exact(cap)?;
        Ok(v)
    }

    /// Park a released buffer of a pooled class; a buffer the shelf does not pool or has no room for is freed.
    pub(crate) fn put(&self, mut buf: Vec<u8>) {
        let cap = buf.capacity();
        let Some(queue) = self.queue(cap) else {
            return;
        };
        buf.clear();
        if !self.reserve(cap) {
            return;
        }
        if let Err(b) = queue.push(buf) {
            self.bytes.fetch_sub(b.capacity(), Ordering::Release);
        }
    }

    /// Hand a filled segment buffer to the application. A buffer of a recyclable class returns here when its last
    /// reference is dropped; any other (or any buffer of a shelf that recycles nothing) is an ordinary owned `Bytes`.
    pub(crate) fn adopt(self: &Arc<Self>, buf: Vec<u8>) -> bytes::Bytes {
        if self.limit != 0 && Self::class(buf.capacity()).is_some() {
            bytes::Bytes::from_owner(Lease {
                buf,
                shelf: self.clone(),
            })
        } else {
            bytes::Bytes::from(buf)
        }
    }

    #[cfg(test)]
    pub(crate) fn parked(&self) -> usize {
        self.bytes.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pops every parked buffer of `shelf`, returning the sum of their capacities; releases the byte reservation
    /// exactly as [`Shelf::take`] does.
    fn drain(shelf: &Shelf) -> usize {
        let mut sum = 0;
        for queue in shelf.classes.iter() {
            while let Some(b) = queue.pop() {
                sum += b.capacity();
                shelf.bytes.fetch_sub(b.capacity(), Ordering::Release);
            }
        }
        sum
    }

    #[test]
    fn recycles_by_class_and_bounds_memory() {
        let shelf = Arc::new(Shelf::new(2 * ((4 << 20) + PAD_ROOM) as u64));
        let a = shelf.take(4 << 20).unwrap();
        let ptr = a.as_ptr();
        assert_eq!(a.capacity(), (4 << 20) + PAD_ROOM);
        let mut a = a;
        a.resize(4 << 20, 7);
        let bytes = shelf.adopt(a);
        let tail = bytes.slice(1000..);
        drop(bytes);
        assert_eq!(shelf.parked(), 0, "a slice still references the buffer");
        drop(tail);
        assert_eq!(shelf.parked(), (4 << 20) + PAD_ROOM);
        let b = shelf.take(4 << 20).unwrap();
        assert_eq!(b.as_ptr(), ptr);
        assert!(b.is_empty());
        assert_eq!(shelf.parked(), 0);
        // limit: only two 4 MiB buffers stay parked
        let held: Vec<_> = (0..3)
            .map(|_| shelf.adopt(shelf.take(4 << 20).unwrap()))
            .collect();
        drop(held);
        assert_eq!(shelf.parked(), 2 * ((4 << 20) + PAD_ROOM));
    }

    #[test]
    fn disabled_shelf_and_small_segments_do_not_recycle() {
        let off = Arc::new(Shelf::new(0));
        let v = off.take(4 << 20).unwrap();
        assert_eq!(v.capacity(), 4 << 20);
        drop(off.adopt(v));
        assert_eq!(off.parked(), 0);
        let on = Arc::new(Shelf::new(1 << 30));
        let small = on.take(MIN_POOLED - 1).unwrap();
        drop(on.adopt(small));
        assert_eq!(on.parked(), 0);
        let odd = on.take(5 << 20).unwrap();
        assert_eq!(odd.capacity(), (8 << 20) + PAD_ROOM);
        // a placed power-of-two segment (pad room added by the caller) stays in its class
        let placed = on.take((4 << 20) + PAD_ROOM).unwrap();
        assert_eq!(placed.capacity(), (4 << 20) + PAD_ROOM);
    }

    #[test]
    fn concurrent_puts_stay_within_the_limit_and_count_what_is_parked() {
        const THREADS: usize = 8;
        const PUTS: usize = 12;
        // three pooled classes against a limit far below what the threads offer
        let limit = 1 << 20;
        let shelf = Arc::new(Shelf::new(limit as u64));
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let shelf = &shelf;
                scope.spawn(move || {
                    for i in 0..PUTS {
                        let class = MIN_CLASS + ((thread + i) % 3) as u32;
                        let len = (1usize << class) + PAD_ROOM;
                        let mut v = shelf.take(len).unwrap();
                        assert_eq!(v.capacity(), len);
                        v.resize(len, (thread + i) as u8);
                        shelf.put(v);
                    }
                });
            }
        });
        let parked = shelf.parked();
        assert!(
            parked <= limit,
            "{parked} parked against a limit of {limit}"
        );
        // the counter is exactly the sum of the capacities still parked in the class queues
        let drained = drain(&shelf);
        assert!(drained > 0, "nothing was parked");
        assert_eq!(parked, drained);
        assert_eq!(shelf.parked(), 0);
    }

    #[test]
    fn take_returns_the_parked_buffer_of_its_class() {
        let shelf = Arc::new(Shelf::new(1 << 20));
        let mut v = shelf.take(MIN_POOLED).unwrap();
        let ptr = v.as_ptr();
        assert_eq!(v.capacity(), MIN_POOLED + PAD_ROOM);
        v.resize(MIN_POOLED, 3);
        shelf.put(v);
        assert_eq!(shelf.parked(), MIN_POOLED + PAD_ROOM);
        let again = shelf.take(MIN_POOLED).unwrap();
        assert_eq!(again.as_ptr(), ptr);
        assert!(again.is_empty());
        assert_eq!(shelf.parked(), 0);
    }

    #[test]
    fn a_limit_above_u32_is_clamped() {
        let shelf = Arc::new(Shelf::new(u64::MAX));
        assert!(shelf.limit <= u32::MAX as usize);
        // the documented bound on the queue index: <= 4 MiB of slots
        let slots: usize = shelf.classes.iter().map(|q| q.capacity()).sum();
        assert!(slots * core::mem::size_of::<Vec<u8>>() <= 4 << 20);
        let mut v = shelf.take(MIN_POOLED).unwrap();
        let ptr = v.as_ptr();
        v.resize(MIN_POOLED, 9);
        shelf.put(v);
        assert!(shelf.parked() <= u32::MAX as usize);
        assert_eq!(shelf.parked(), MIN_POOLED + PAD_ROOM);
        let again = shelf.take(MIN_POOLED).unwrap();
        assert_eq!(again.as_ptr(), ptr);
        assert_eq!(shelf.parked(), 0);
    }

    #[test]
    fn limit_zero_parks_nothing() {
        let shelf = Arc::new(Shelf::new(0));
        let mut v = shelf.take(MIN_POOLED).unwrap();
        v.resize(MIN_POOLED, 1);
        shelf.put(v);
        assert_eq!(shelf.parked(), 0);
        let fresh = shelf.take(MIN_POOLED).unwrap();
        assert_eq!(
            fresh.capacity(),
            MIN_POOLED,
            "a disabled shelf reserves exactly len"
        );
        assert!(fresh.is_empty());
        // the offered 64 KiB buffer was freed, not parked: a further put keeps the counter at zero
        shelf.put(fresh);
        assert_eq!(shelf.parked(), 0);
    }
}
