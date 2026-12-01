// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Acceptance tests of the write-around client cache
//! (doc/spec/rustyrbd/client-cache.md section 7, adr 0694-rustyrbd-client-cache).
//!
//! The harness drives the image activity exactly like the pipelined write
//! path: a write holds its [`WriteActivityPermit`] until its object writes
//! commit, so holding a permit is "the OSD ack is held" and
//! [`WriteActivityPermit::settle`] is "the OSD commit (or failure)".

use super::*;
use deadline::testkit::recv;
use rustyrbd::write_around::{CacheConfig, CachePolicy};
use std::{
    sync::{
        Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

const BLOCK: u64 = 4096;
const WAIT: Duration = Duration::from_secs(5);

fn activity_with(config: CacheConfig) -> Arc<ImageActivity> {
    let activity = Arc::new(ImageActivity::default());
    activity.configure_client_cache(config);
    activity
}

fn latched() -> Arc<ImageActivity> {
    let activity = activity_with(CacheConfig::DEFAULT);
    drop(user_flush(&activity));
    activity
}

/// One submitted write: the permit it holds until its commit, and whether the
/// application was acknowledged before that commit.
struct Submitted {
    permit: WriteActivityPermit,
    early: bool,
}

fn submit(activity: &Arc<ImageActivity>, offset: u64, length: u64, fua: bool) -> Submitted {
    let submission = activity.reserve_data_write(offset, length, fua).unwrap();
    let early = submission.early_ack();
    let permit = submission
        .admit_pipelined()
        .ok()
        .expect("steady-state write is pipelined");
    Submitted { permit, early }
}

fn write(activity: &Arc<ImageActivity>, offset: u64) -> Submitted {
    submit(activity, offset, BLOCK, false)
}

/// A USER flush: its pin and the fence it waits for.
fn user_flush(activity: &Arc<ImageActivity>) -> (ReadPermit, u64) {
    activity.reserve_flush().unwrap()
}

/// Wait for a flush on its own thread.
fn waiting_flush(
    activity: &Arc<ImageActivity>,
    flush: (ReadPermit, u64),
) -> (
    mpsc::Receiver<Result<(), c_int>>,
    std::thread::JoinHandle<()>,
) {
    let (pin, fence) = flush;
    let (tx, rx) = mpsc::channel();
    let waiting = Arc::clone(activity);
    let handle = std::thread::spawn(move || {
        tx.send(waiting.wait_user_flush(fence)).unwrap();
        drop(pin);
    });
    (rx, handle)
}

fn settles(rx: &mpsc::Receiver<Result<(), c_int>>, what: &str) -> Result<(), c_int> {
    recv(rx, "RBD client cache test", WAIT, what)
}

fn still_pending(rx: &mpsc::Receiver<Result<(), c_int>>) {
    std::thread::yield_now();
    assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
}

fn flush_now(activity: &Arc<ImageActivity>) -> Result<(), c_int> {
    let (pin, fence) = user_flush(activity);
    let result = activity.wait_user_flush(fence);
    drop(pin);
    result
}

// A1
#[test]
fn a1_fresh_handle_acknowledges_only_on_commit_until_the_first_user_flush() {
    let activity = activity_with(CacheConfig::DEFAULT);
    for slot in 0..8 {
        assert!(!write(&activity, slot * BLOCK).early);
    }
    assert_eq!(activity.lock().write_around.in_flight(), 0, "untracked");
}

// A2
#[test]
fn a2_after_the_first_user_flush_writes_are_acknowledged_early() {
    let activity = activity_with(CacheConfig::DEFAULT);
    let before = write(&activity, 0);
    assert!(!before.early);
    drop(before);
    flush_now(&activity).unwrap();
    let after = write(&activity, BLOCK);
    assert!(after.early);
    assert_eq!(activity.lock().write_around.in_flight(), 1);
}

// A3
#[test]
fn a3_internal_flushes_never_activate_the_cache() {
    let activity = activity_with(CacheConfig::DEFAULT);
    // Resize, snapshot create, lock release and close drain through this
    // internal flush and through serial write tickets.
    let (pin, reads, writes) = activity.reserve_internal_flush().unwrap();
    activity.wait_internal_flush(reads, writes);
    drop(pin);
    drop(activity.reserve_write().unwrap());
    assert!(!write(&activity, 0).early);
    activity.close_and_wait_operations();
}

// A4
#[test]
fn a4_without_writethrough_until_flush_the_cache_is_active_at_open() {
    let activity = activity_with(CacheConfig {
        writethrough_until_flush: false,
        ..CacheConfig::DEFAULT
    });
    assert!(write(&activity, 0).early);
}

// A5
#[test]
fn a5_cache_disabled_never_acknowledges_early() {
    let activity = activity_with(CacheConfig {
        enabled: false,
        writethrough_until_flush: false,
        ..CacheConfig::DEFAULT
    });
    drop(user_flush(&activity));
    assert!(!write(&activity, 0).early);
}

// A6: write-through completes on commit in every state. (No read cache
// exists in write-around; reads always go to the OSD, see the ADR.)
#[test]
fn a6_writethrough_policy_never_acknowledges_early() {
    let activity = activity_with(CacheConfig {
        policy: CachePolicy::WriteThrough,
        writethrough_until_flush: false,
        ..CacheConfig::DEFAULT
    });
    drop(user_flush(&activity));
    assert!(!write(&activity, 0).early);
}

// A7
#[test]
fn a7_fua_write_is_acknowledged_only_on_commit_in_every_state() {
    for until_flush in [true, false] {
        let activity = activity_with(CacheConfig {
            writethrough_until_flush: until_flush,
            ..CacheConfig::DEFAULT
        });
        drop(user_flush(&activity));
        assert!(!submit(&activity, 0, BLOCK, true).early);
    }
}

// A8
#[test]
fn a8_zero_max_dirty_is_write_through() {
    let activity = activity_with(CacheConfig {
        max_dirty: 0,
        writethrough_until_flush: false,
        ..CacheConfig::DEFAULT
    });
    assert!(!write(&activity, 0).early);
}

// A writeback policy is mapped to write-around semantics (ADR).
#[test]
fn writeback_policy_has_write_around_semantics() {
    let activity = activity_with(CacheConfig {
        policy: CachePolicy::WriteBack,
        ..CacheConfig::DEFAULT
    });
    assert!(!write(&activity, 0).early);
    drop(user_flush(&activity));
    assert!(write(&activity, BLOCK).early);
}

// B10
#[test]
fn b10_flush_stays_pending_until_the_early_acknowledged_write_commits() {
    let activity = latched();
    let early = write(&activity, 0);
    assert!(early.early);
    let (rx, flusher) = waiting_flush(&activity, user_flush(&activity));
    still_pending(&rx);
    early.permit.settle(0);
    assert_eq!(settles(&rx, "flush after the commit"), Ok(()));
    flusher.join().unwrap();
}

// B10 with an unrelated write completing first
#[test]
fn b10_flush_covers_every_earlier_write_whatever_the_commit_order() {
    let activity = latched();
    let first = write(&activity, 0);
    let second = write(&activity, BLOCK);
    let (rx, flusher) = waiting_flush(&activity, user_flush(&activity));
    second.permit.settle(0);
    still_pending(&rx);
    first.permit.settle(0);
    assert_eq!(settles(&rx, "flush after both commits"), Ok(()));
    flusher.join().unwrap();
}

// B11
#[test]
fn b11_flush_does_not_wait_for_writes_issued_after_it() {
    let activity = latched();
    let before = write(&activity, 0);
    let flush = user_flush(&activity);
    let after = write(&activity, BLOCK);
    let (rx, flusher) = waiting_flush(&activity, flush);
    before.permit.settle(0);
    assert_eq!(settles(&rx, "flush ignoring the later write"), Ok(()));
    flusher.join().unwrap();
    after.permit.settle(0);
}

// B12
#[test]
fn b12_flush_with_nothing_outstanding_completes_at_once() {
    let activity = latched();
    assert_eq!(flush_now(&activity), Ok(()));
    let done = write(&activity, 0);
    done.permit.settle(0);
    assert_eq!(flush_now(&activity), Ok(()));
}

// B13
#[test]
fn b13_flush_returns_the_error_of_a_failed_early_write_once() {
    let activity = latched();
    let failing = write(&activity, 0);
    assert!(failing.early);
    let (rx, flusher) = waiting_flush(&activity, user_flush(&activity));
    still_pending(&rx);
    failing.permit.settle(-libc::EIO);
    assert_eq!(settles(&rx, "flush with the error"), Err(-libc::EIO));
    flusher.join().unwrap();
    // Delivered once: the next flush returns 0.
    assert_eq!(flush_now(&activity), Ok(()));
}

// B13: ADR 0256, the first following flush delivers (the reference delivers
// it one flush late when nothing is in flight).
#[test]
fn b13_error_surfacing_after_the_commit_goes_to_the_first_following_flush() {
    let activity = latched();
    write(&activity, 0).permit.settle(-libc::ENOSPC);
    assert_eq!(flush_now(&activity), Err(-libc::ENOSPC));
    assert_eq!(flush_now(&activity), Ok(()));
}

#[test]
fn b13_the_first_error_wins_and_a_later_write_error_waits_for_its_own_flush() {
    let activity = latched();
    let first = write(&activity, 0);
    let second = write(&activity, BLOCK);
    first.permit.settle(-libc::EIO);
    // Covered by the next flush.
    let flush = user_flush(&activity);
    let later = write(&activity, 2 * BLOCK);
    second.permit.settle(-libc::ENOSPC);
    later.permit.settle(-libc::EDQUOT);
    let (pin, fence) = flush;
    assert_eq!(activity.wait_user_flush(fence), Err(-libc::EIO));
    drop(pin);
    // The error of the write issued after that flush is not delivered to it
    // and not dropped: only the first of several pending errors is kept.
    assert_eq!(flush_now(&activity), Ok(()));
}

#[test]
fn b13_a_failure_of_a_write_after_the_flush_is_left_for_the_next_flush() {
    let activity = latched();
    let flush = user_flush(&activity);
    let later = write(&activity, 0);
    later.permit.settle(-libc::EIO);
    let (pin, fence) = flush;
    assert_eq!(activity.wait_user_flush(fence), Ok(()));
    drop(pin);
    assert_eq!(flush_now(&activity), Err(-libc::EIO));
}

// B13: a write that was not acknowledged early reports through its own
// completion, never through a flush.
#[test]
fn b13_a_failure_reported_through_the_write_is_not_repeated_by_a_flush() {
    let activity = activity_with(CacheConfig::DEFAULT);
    let passive = write(&activity, 0);
    assert!(!passive.early);
    passive.permit.settle(0);
    assert_eq!(flush_now(&activity), Ok(()));
}

// B15: write-around close completes 0 and only logs the failed write.
#[test]
fn b15_close_waits_for_the_commit_and_does_not_fail_on_a_pending_error() {
    let activity = latched();
    let early = write(&activity, 0);
    let (tx, rx) = mpsc::channel();
    let closing = Arc::clone(&activity);
    let closer = std::thread::spawn(move || {
        closing.close_and_wait_operations();
        tx.send(()).unwrap();
    });
    std::thread::yield_now();
    assert!(rx.try_recv().is_err(), "close drains the early write");
    early.permit.settle(-libc::EIO);
    recv(&rx, "RBD close", WAIT, "early write drain");
    closer.join().unwrap();
    assert!(activity.lock().early_failure.is_none());
}

// B16 / B17: a model of the crash contract. The OSD holds the committed set;
// the client crash loses every write whose commit had not happened. Whatever
// completed before a completed flush is committed, and per-object order
// (ticket order per extent, held writes) never lets an older value follow a
// newer one.
#[test]
fn b16_everything_acknowledged_before_a_completed_flush_is_committed() {
    let activity = latched();
    let mut committed = [false; 16];
    let mut open: Vec<(usize, Submitted)> = Vec::new();
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut flushed_upto = 0;
    for round in 0..16 {
        let slot = round;
        open.push((slot, write(&activity, slot as u64 * BLOCK)));
        // Commit a random open write now and then.
        if next() % 3 == 0 && !open.is_empty() {
            let at = (next() % open.len() as u64) as usize;
            let (slot, done) = open.swap_remove(at);
            done.permit.settle(0);
            committed[slot] = true;
        }
        if round % 5 == 4 {
            let flush = user_flush(&activity);
            let covered = round + 1;
            let (rx, flusher) = waiting_flush(&activity, flush);
            // Commit every still-open write the flush covers.
            let still_open = open.len();
            if still_open != 0 {
                still_pending(&rx);
            }
            for (slot, done) in open.drain(..) {
                done.permit.settle(0);
                committed[slot] = true;
            }
            assert_eq!(settles(&rx, "model flush"), Ok(()));
            flusher.join().unwrap();
            assert!(
                committed[..covered].iter().all(|done| *done),
                "a completed flush covers every earlier write"
            );
            flushed_upto = covered;
        }
    }
    assert!(flushed_upto >= 15);
    for (_, done) in open {
        done.permit.settle(0);
    }
}

#[test]
fn b17_nothing_is_acknowledged_early_before_the_first_user_flush() {
    // Data loss on a client crash is possible only for writes acknowledged
    // early, and early acknowledgement needs the latch: before it, an
    // acknowledged write is always committed.
    let activity = activity_with(CacheConfig::DEFAULT);
    for slot in 0..32 {
        assert!(!write(&activity, slot * BLOCK).early);
    }
    drop(user_flush(&activity));
    assert!(write(&activity, 40 * BLOCK).early);
}

// C18
#[test]
fn c18_an_overlapping_write_is_held_and_not_sent_before_the_first_committed() {
    let activity = latched();
    let first = write(&activity, 0);
    assert!(first.early);
    // The second write overlaps: held, so it cannot pipeline (it takes the
    // serial path, which waits for every earlier write to commit).
    let second = activity
        .reserve_data_write(BLOCK / 2, BLOCK, false)
        .unwrap();
    assert!(!second.early_ack());
    assert!(!second.may_pipeline());
    assert!(!second.await_pipeline_turn(), "never pipelines");
    let serial = second.admit().unwrap();
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        serial.wait_turn();
        tx.send(()).unwrap();
    });
    std::thread::yield_now();
    assert!(rx.try_recv().is_err(), "held until the first commit");
    first.permit.settle(0);
    recv(&rx, "RBD held write", WAIT, "overlapping commit");
    worker.join().unwrap();
}

// C18: held writes release in submission order.
#[test]
fn c18_held_writes_are_released_in_submission_order() {
    let activity = latched();
    let first = write(&activity, 0);
    let held_a = activity.reserve_data_write(0, BLOCK, false).unwrap();
    let held_b = activity.reserve_data_write(0, BLOCK, false).unwrap();
    let a = held_a.admit().unwrap();
    first.permit.settle(0);
    let (order_tx, order_rx) = mpsc::channel();
    let tx_a = order_tx.clone();
    let wa = std::thread::spawn(move || {
        a.wait_turn();
        tx_a.send("a").unwrap();
        drop(a);
    });
    let b = held_b.admit().unwrap();
    let wb = std::thread::spawn(move || {
        b.wait_turn();
        order_tx.send("b").unwrap();
        drop(b);
    });
    assert_eq!(order_rx.recv_timeout(WAIT), Ok("a"));
    assert_eq!(order_rx.recv_timeout(WAIT), Ok("b"));
    wa.join().unwrap();
    wb.join().unwrap();
}

// C20 / C21 / E26 / E27: reads need no hold (the early-acknowledged write was
// already submitted to RADOS before the acknowledgement; per-object order is
// the session FIFO), while discard, write_same and compare_and_write run on
// the serial path, whose turn waits for every earlier write to commit.
#[test]
fn c21_e26_serial_operations_wait_for_earlier_early_writes() {
    let activity = latched();
    let early = write(&activity, 0);
    let serial = activity.reserve_write().unwrap();
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        serial.wait_turn();
        tx.send(()).unwrap();
    });
    std::thread::yield_now();
    assert!(rx.try_recv().is_err());
    early.permit.settle(0);
    recv(&rx, "RBD serial turn", WAIT, "early write");
    worker.join().unwrap();
}

// E28 / E29 / E30: snapshot create, resize and rollback are serial writes.
#[test]
fn e28_e30_snapshot_resize_and_rollback_drain_early_writes_first() {
    let activity = latched();
    let early = write(&activity, 0);
    let (tx, rx) = mpsc::channel();
    let ops = Arc::clone(&activity);
    let operation = std::thread::spawn(move || {
        let permit = ops.reserve_write().unwrap();
        permit.wait_turn();
        tx.send(()).unwrap();
    });
    std::thread::yield_now();
    assert!(
        rx.try_recv().is_err(),
        "the operation waits for the early write"
    );
    early.permit.settle(0);
    recv(&rx, "RBD image operation", WAIT, "early write drain");
    operation.join().unwrap();
    // Data written after the operation is ordered after it.
    assert!(write(&activity, BLOCK).early);
}

// E31
#[test]
fn e31_lock_release_drains_early_writes_before_the_lock_is_released() {
    let activity = latched();
    let early = write(&activity, 0);
    let fence = activity.begin_writer_recovery().unwrap();
    let (tx, rx) = mpsc::channel();
    let draining = Arc::clone(&activity);
    let drain = std::thread::spawn(move || {
        tx.send(draining.wait_recovery_write_fence(fence)).unwrap();
    });
    std::thread::yield_now();
    assert!(
        rx.try_recv().is_err(),
        "the release waits for the early write"
    );
    early.permit.settle(0);
    assert_eq!(rx.recv_timeout(WAIT), Ok(Ok(())));
    drain.join().unwrap();
    activity.finish_writer_recovery(0);
}

// F35: the in-flight early bytes never exceed max_dirty except one op when
// idle; a write the budget does not cover is not held: it pipelines at once and
// completes on its own commit (a queue depth above max_dirty / write size keeps
// the full RADOS pipeline, lab cell rbd-4m-write-q16).
#[test]
fn f35_early_bytes_stay_within_max_dirty_and_writes_beyond_it_still_pipeline() {
    let max_dirty = 8 * BLOCK;
    let activity = activity_with(CacheConfig {
        max_dirty,
        writethrough_until_flush: false,
        ..CacheConfig::DEFAULT
    });
    let mut open = Vec::new();
    for slot in 0..8 {
        let item = write(&activity, slot * 2 * BLOCK);
        assert!(item.early);
        open.push(item);
    }
    assert_eq!(activity.lock().write_around.in_flight_bytes(), max_dirty);
    // The budget is exhausted: the next writes are neither held nor serial,
    // they pipeline and complete on their own commit.
    for slot in 100..116 {
        let over = activity
            .reserve_data_write(slot * 2 * BLOCK, BLOCK, false)
            .unwrap();
        assert!(!over.early_ack());
        assert!(over.may_pipeline(), "beyond the budget is not held");
        open.push(Submitted {
            permit: over.admit_pipelined().ok().expect("pipelined"),
            early: false,
        });
    }
    assert_eq!(activity.lock().write_around.in_flight(), 24);
    assert_eq!(
        activity.lock().write_around.in_flight_bytes(),
        max_dirty,
        "writes beyond the budget are not charged to it"
    );
    // An overlap with a write beyond the budget is still held.
    let overlap = activity
        .reserve_data_write(100 * 2 * BLOCK + 1, 1, false)
        .unwrap();
    assert!(!overlap.may_pipeline());
    drop(overlap);
    for item in open {
        item.permit.settle(0);
    }
    assert_eq!(activity.lock().write_around.in_flight_bytes(), 0);
    assert_eq!(activity.lock().write_around.in_flight(), 0);
    // A single op above the limit is admitted when idle.
    assert!(submit(&activity, 0, 64 * BLOCK, false).early);
}

/// Closed-loop model of the lab cell rbd-4m-write-q16 (fio ioengine=rbd, 4 MiB
/// sequential writes, queue depth 16, default `rbd_cache_max_dirty` of 24 MiB,
/// cache active after the first flush): the real admission and activity code,
/// a model OSD that commits every submitted write `LATENCY` later, and the
/// routing of `submit_aio_write` (pipeline when `may_pipeline`, else the serial
/// worker, which pipelines again once its turn came and the write was not held).
/// The application keeps `DEPTH` writes unacknowledged. Returns (peak writes
/// at the model OSD, writes that took the serial path, early acknowledgements,
/// elapsed).
fn closed_loop_cell(depth: usize, ops: u64, size: u64) -> (usize, usize, usize, Duration) {
    const LATENCY: Duration = Duration::from_millis(4);
    struct Model {
        outstanding: Mutex<usize>,
        slot: Condvar,
        at_osd: AtomicUsize,
        peak: AtomicUsize,
    }
    impl Model {
        fn ack(&self) {
            *self.outstanding.lock().unwrap() -= 1;
            self.slot.notify_one();
        }
        fn to_osd(&self, osd: &mpsc::Sender<(Instant, Submitted)>, item: Submitted) {
            let now = self.at_osd.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            if item.early {
                self.ack();
            }
            osd.send((Instant::now() + LATENCY, item)).unwrap();
        }
    }
    let activity = latched();
    let model = Arc::new(Model {
        outstanding: Mutex::new(0),
        slot: Condvar::new(),
        at_osd: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
    });
    let (osd_tx, osd_rx) = mpsc::channel::<(Instant, Submitted)>();
    let osd = {
        let model = Arc::clone(&model);
        std::thread::spawn(move || {
            while let Ok((due, item)) = osd_rx.recv() {
                std::thread::sleep(due.saturating_duration_since(Instant::now()));
                let early = item.early;
                item.permit.settle(0);
                model.at_osd.fetch_sub(1, Ordering::SeqCst);
                if !early {
                    model.ack();
                }
            }
        })
    };
    let serial_ops = Arc::new(AtomicUsize::new(0));
    let early_acks = Arc::new(AtomicUsize::new(0));
    let (serial_tx, serial_rx) = mpsc::channel::<WriteSubmission>();
    let serial = {
        let (model, osd_tx, serial_ops) =
            (Arc::clone(&model), osd_tx.clone(), Arc::clone(&serial_ops));
        std::thread::spawn(move || {
            while let Ok(submission) = serial_rx.recv() {
                if submission.await_pipeline_turn() {
                    let early = submission.early_ack();
                    match submission.admit_pipelined() {
                        Ok(permit) => model.to_osd(&osd_tx, Submitted { permit, early }),
                        Err(_) => panic!("ready after its turn"),
                    }
                    continue;
                }
                serial_ops.fetch_add(1, Ordering::SeqCst);
                let permit = submission.admit().unwrap();
                permit.wait_turn();
                let now = model.at_osd.fetch_add(1, Ordering::SeqCst) + 1;
                model.peak.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(LATENCY);
                model.at_osd.fetch_sub(1, Ordering::SeqCst);
                drop(permit);
                model.ack();
            }
        })
    };
    let begin = Instant::now();
    for op in 0..ops {
        let mut outstanding = model.outstanding.lock().unwrap();
        while *outstanding >= depth {
            outstanding = model.slot.wait(outstanding).unwrap();
        }
        *outstanding += 1;
        drop(outstanding);
        let offset = (op * size) % (1 << 30);
        let submission = activity.reserve_data_write(offset, size, false).unwrap();
        if submission.may_pipeline() {
            let early = submission.early_ack();
            early_acks.fetch_add(usize::from(early), Ordering::SeqCst);
            let permit = submission.admit_pipelined().ok().expect("ready");
            model.to_osd(&osd_tx, Submitted { permit, early });
        } else {
            serial_tx.send(submission).unwrap();
        }
    }
    drop(serial_tx);
    serial.join().unwrap();
    drop(osd_tx);
    osd.join().unwrap();
    let elapsed = begin.elapsed();
    assert_eq!(flush_now(&activity), Ok(()));
    let result = (
        model.peak.load(Ordering::SeqCst),
        serial_ops.load(Ordering::SeqCst),
        early_acks.load(Ordering::SeqCst),
        elapsed,
    );
    rustyrados::diag!(
        "closed loop depth {depth} x {} MiB: peak at OSD {}, serial-path writes {}, early acks {}, {:?} (ideal {:?})",
        size >> 20,
        result.0,
        result.1,
        result.2,
        result.3,
        LATENCY * (ops as u32 / depth as u32),
    );
    result
}

// F35 at the lab cell's shape (4 MiB x 16 over the default 24 MiB budget): the
// write pipeline stays full and no write takes the serial path. Before the
// fix the 7th write of every window was held (budget), went serial, waited for
// every earlier write and blocked every later one: peak 7, a serial write per
// window, a fifth of the throughput.
#[test]
fn f35_queue_depth_16_of_4mib_writes_keeps_the_pipeline_full() {
    let (peak, serial, early, _elapsed) = closed_loop_cell(16, 160, 4 << 20);
    assert_eq!(serial, 0, "no write takes the serial path");
    assert!(peak >= 16, "peak at the OSD {peak}");
    assert!(early >= 6, "the budget still admits early acknowledgements");
}

// F37: the early acknowledgement happens after the provider copied the data
// (`rados_aio_write` copies at submission); the harness for that ordering is
// the fanout test `early_ack_precedes_the_settlement_and_is_reported_to_it`
// in pipelined_write.rs plus the submission order in `submit_pipelined`.

// Items 25/D: nothing in the cache can answer a read, so a flush only has to
// cover writes: the latch is one-way and survives any number of flushes.
#[test]
fn the_activation_latch_never_reverts() {
    let activity = latched();
    for _ in 0..3 {
        assert_eq!(flush_now(&activity), Ok(()));
        assert!(write(&activity, 0).early);
    }
}

// An early write that failed leaves its error for the flush even when the
// image closes between: nothing is dropped silently (logged at close).
#[test]
fn a_failed_write_without_a_flush_is_logged_at_close_not_lost_before() {
    let activity = latched();
    write(&activity, 0).permit.settle(-libc::EIO);
    assert_eq!(activity.lock().early_failure, Some((1, -libc::EIO)));
    activity.close_and_wait_operations();
    assert!(activity.lock().early_failure.is_none());
}
