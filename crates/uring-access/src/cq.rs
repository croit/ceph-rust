// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Dropped-CQE detection of the process's io_uring completion queues (knet, zcrx, the nvme kernel store ring) of
//! the OSD: the owner keeps the ring's `CompletionQueue::overflow()` value as of its last reap and calls
//! [`check_cq_overflow`] with the value it read after this one.
//!
//! A full CQ makes the kernel park new CQEs in its overflow list; when even that `GFP_ATOMIC` allocation fails (memory
//! pressure) the CQE is dropped and only the ring's counter rises. Nothing in userspace can reconstruct what the kernel
//! dropped: a lost final recv/send/connect CQE leaves a transport's in-flight count high (never re-armed, the session
//! stalls silently), a lost device CQE keeps its SQE slot and the store command forever, a lost wake leaves the core's
//! eventfd read unarmed. So every reap checks the counter and the core stops: loud beats a silent stall. No ring call
//! and no allocation here, one compare on the normal path.

/// CPU of the calling thread (`sched_getcpu`; an OSD core is pinned to one CPU). `None` where the platform has no such
/// call.
#[cfg(target_os = "linux")]
fn this_cpu() -> Option<usize> {
    // SAFETY: no arguments; returns -1 on error.
    let c = unsafe { libc::sched_getcpu() };
    (c >= 0).then_some(c as usize)
}

/// CPU of the calling thread: not known on this platform.
#[cfg(not(target_os = "linux"))]
fn this_cpu() -> Option<usize> {
    None
}

/// Fail the core when the kernel dropped completions, checked after every reap of `ring`.
///
/// `last` is the counter as of the previous reap (kept per ring by the owner), `now` the value the owner read with
/// `CompletionQueue::overflow()` (u32, io-uring 0.7) after this reap. A drop is unrecoverable state, not backpressure,
/// so there is no retry and no timeout: the panic names the ring, the core, the newly dropped count and the counter
/// total. `wrapping_sub` keeps the u32 counter correct across its wraparound.
pub fn check_cq_overflow(last: &mut u32, now: u32, ring: &'static str) {
    let dropped = now.wrapping_sub(*last);
    if dropped != 0 {
        let core = this_cpu().map_or_else(|| "?".to_string(), |c| c.to_string());
        panic!(
            "{ring}: {dropped} CQE(s) dropped by the kernel: connection state lost (core {core}, counter {now} on this ring; the dropped completion cannot be reconstructed)"
        );
    }
    *last = now;
}

#[cfg(test)]
mod tests {
    use super::check_cq_overflow;

    /// A dropped CQE is unrecoverable state (NET-7): the check fails on any counter increase, and only on an increase.
    /// Its normal case is the one compare of every reap with an unchanged counter.
    #[test]
    fn cq_overflow_unchanged_is_not_fatal() {
        let mut last = 0u32;
        check_cq_overflow(&mut last, 0, "knet");
        assert_eq!(last, 0);
        let mut last = u32::MAX;
        check_cq_overflow(&mut last, u32::MAX, "zcrx");
        assert_eq!(last, u32::MAX);
        check_cq_overflow(&mut last, u32::MAX, "zcrx");
        assert_eq!(last, u32::MAX);
    }

    #[test]
    #[should_panic(expected = "knet: 3 CQE(s) dropped by the kernel: connection state lost")]
    fn cq_overflow_increase_is_fatal() {
        let mut last = 41u32;
        check_cq_overflow(&mut last, 44, "knet");
    }

    /// The counter is a u32 that the kernel keeps incrementing: its wraparound is a delta, not a reset.
    #[test]
    #[should_panic(expected = "zcrx: 2 CQE(s) dropped by the kernel: connection state lost")]
    fn cq_overflow_increase_wraps_u32() {
        let mut last = u32::MAX;
        check_cq_overflow(&mut last, 1, "zcrx");
    }
}
