// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Slow device IO of the store (adr 0785): the counting at a command's completion, the in-flight detection of the
//! device check, and the rate-limited `WARNING SLOW IO` line. Child of `shardio` so it can drive a shard's device
//! and its counters directly.

use super::{DevStall, STALL_NS};
use crate::dev::{OldestIo, Op, SimClock, SimConfig, SimDev, SimDisk};
use crate::layout::{MkfsParams, mkfs};
use crate::obj::{OTxn, Store, StoreCfg};
use denc::types::{CollT, Ghobject, Hobject, PgT, ShardId, SnapId, SpgT};

/// A mounted store on a simulated device of `cfg`, with `flashstore_slow_io_ms` = `slow_ms`.
fn slow_store(cfg: SimConfig, slow_ms: u64) -> (Store<SimDev, SimClock>, SimDisk) {
    let disk = SimDisk::new(cfg);
    let p = MkfsParams {
        shards: 1,
        wal_blocks: 1024,
        align_blocks: 1,
        ..Default::default()
    };
    mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
    let (mut st, _) =
        Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default()).unwrap();
    st.set_slow_io_ms(slow_ms);
    (st, disk)
}

/// A simulated device whose writes take `write_ns` and whose reads are fast.
fn write_cfg(write_ns: u64) -> SimConfig {
    let mut cfg = SimConfig::new(64 << 20);
    cfg.write_ns = write_ns;
    cfg.jitter_ns = 0;
    cfg
}

/// One committed txn that writes a 4 KiB object: its WAL unit and data write are device commands of the shard.
fn write_one(st: &mut Store<SimDev, SimClock>) {
    let c = CollT::Pg(SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId::NO_SHARD,
    });
    let o = Ghobject::new(
        Hobject::new(b"slowio", SnapId::NOSNAP, 1, 1, b""),
        Ghobject::NO_GEN,
        ShardId::NO_SHARD,
    );
    let mut t = OTxn::new();
    t.mkcoll(c);
    t.write(c, &o, 0, &[7; 4096]);
    st.commit(&crate::Mounting::for_tests(), &t).unwrap();
}

/// The same txn, queued without waiting for its acknowledgement: its device commands are in flight.
fn queue_one(st: &mut Store<SimDev, SimClock>, token: u64) {
    let c = CollT::Pg(SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId::NO_SHARD,
    });
    let o = Ghobject::new(
        Hobject::new(b"slowio", SnapId::NOSNAP, 1, 1, b""),
        Ghobject::NO_GEN,
        ShardId::NO_SHARD,
    );
    let mut t = OTxn::new();
    t.mkcoll(c);
    t.write(c, &o, 0, &[7; 4096]);
    st.queue(&t, token).unwrap();
}

/// One shard poll at store time `now`: reaps what the simulated device completed by then and runs the device check.
fn pump_at(st: &mut Store<SimDev, SimClock>, now: u64) {
    st.shards[0].pump_at(now).unwrap();
}

/// Slow device IO (adr 0785): a device command whose latency reaches `flashstore_slow_io_ms` counts at its completion
/// with its op, LBA and latency, and the store's line names it.
#[test]
fn a_slow_device_command_is_counted_and_reported() {
    // the simulated device writes for 1.5 s, the threshold is 1 s
    let (mut st, _disk) = slow_store(write_cfg(1_500_000_000), 1000);
    let before = st.shards[0].sh.stats.slow_io;
    queue_one(&mut st, 201);
    // Observe the command still absent before it completes: reap latency alone is not evidence.
    let start = st.clk.t;
    for step in 1..=40 {
        st.clk.t = start + step * 100_000_000;
        let now = st.clk.t;
        pump_at(&mut st, now);
    }
    let io = st.shards[0].sh.stats.slow_io;
    assert!(
        io.count > before.count,
        "the commit is a proven slow command"
    );
    assert!(
        io.max_ns >= 1_000_000_000,
        "worst lower bound {}",
        io.max_ns
    );
    let last = io.last.expect("the newest slow command");
    assert_eq!(last.op, Op::Write);
    let line = st.slow_io_line(1_000_000_000).expect("a line is due");
    assert!(
        line.starts_with(&format!("WARNING SLOW IO write lba={} ", last.lba)),
        "{line}"
    );
    assert!(
        line.ends_with(&format!(" {} ms (dev sim)", last.ns / 1_000_000)),
        "{line}"
    );
    assert!(last.observed_ns >= last.ns);
}

/// No false positive: a device command below the threshold counts nothing and prints no line.
#[test]
fn a_fast_device_command_is_not_counted() {
    let (mut st, _disk) = slow_store(write_cfg(10_000), 5000);
    let before = st.shards[0].sh.stats.slow_io;
    write_one(&mut st);
    assert!(st.shards[0].sh.stats.io_completions > 0, "the commit ran");
    assert_eq!(
        st.shards[0].sh.stats.slow_io.count, before.count,
        "not slow"
    );
    assert!(st.shards[0].sh.stats.slow_io.last.is_none());
    assert_eq!(st.slow_io_line(1_000_000_000), None);
}

/// Slow device IO (adr 0785): a command still in flight past the threshold counts before it completes — the existing
/// device check judges it by the age the store saw pass.
#[test]
fn a_command_in_flight_past_the_threshold_counts_before_it_completes() {
    use nvme::BlockDev;
    // the device writes for 5 s, the threshold is 1 s
    let (mut st, _disk) = slow_store(write_cfg(5_000_000_000), 1000);
    queue_one(&mut st, 200);
    assert!(st.shards[0].sh.dev().in_flight() > 0, "the write went out");
    let ios = st.shards[0].sh.stats.io_completions;
    let due = st.shards[0].sh.dev().next_deadline().expect("a command");
    // the device check runs once per second: step past its first sighting, still before the completion
    let mut now = st.clk.t + 1_000_000;
    while now < due && st.shards[0].sh.stats.slow_io.count == 0 {
        pump_at(&mut st, now);
        now += 1_100_000_000;
    }
    assert!(now < due, "counted before the command completes");
    assert_eq!(st.shards[0].sh.stats.io_completions, ios, "no completion");
    assert!(st.shards[0].acked.is_empty(), "the txn is not acknowledged");
    let io = st.shards[0].sh.stats.slow_io;
    let last = io.last.expect("the in-flight command");
    assert_eq!(last.op, Op::Write, "the WAL write of the txn");
    assert!(last.ns >= 1_000_000_000, "judged age {}", last.ns);
    // the 30 s stall bound is a separate one, unchanged by the slow threshold
    assert_eq!(STALL_NS, 30_000_000_000);
}

/// No false slow IO after an idle wait (adr 0785): the core loop refreshes the store's device pass clock before the op
/// path submits, so a command of the first pass after a 2 s sleep is timed from the pass, not from the last poll.
#[test]
fn no_false_slow_io_after_an_idle_wait() {
    use nvme::BlockDev;
    // the device writes for 10 us, the threshold is 1 s: only a sleep counted as latency could trip it
    let (mut st, _disk) = slow_store(write_cfg(10_000), 1000);
    let t0 = 1_000_000_000;
    st.clk.t = t0;
    pump_at(&mut st, t0);
    // drain the mount's own commands: none may span the idle gap below
    let mut t = t0;
    while st.shards[0].sh.dev().in_flight() > 0 && t < t0 + 1_000_000_000 {
        t += 1_000_000;
        st.clk.t = t;
        pump_at(&mut st, t);
    }
    let before = st.shards[0].sh.stats.slow_io.count;
    // the core sleeps 2 s (no poll, no pass), then wakes on a message and refreshes the pass clock before submitting
    let t1 = t + 2_000_000_000;
    st.clk.t = t1;
    st.note_pass(t1);
    write_one(&mut st);
    pump_at(&mut st, t1 + 1_000_000);
    assert!(st.shards[0].sh.stats.io_completions > 0, "the commit ran");
    assert_eq!(
        st.shards[0].sh.stats.slow_io.count, before,
        "the idle wait is not a slow device command"
    );
    assert_eq!(st.slow_io_line(t1 + 1_000_000), None);
}

/// Slow device IO (adr 0785): one line per store per 10 s, the commands the window holds back follow as
/// `(suppressed N)`.
#[test]
fn the_slow_io_line_is_rate_limited_with_a_suppressed_count() {
    let (mut st, _disk) = slow_store(write_cfg(10_000), 0);
    let t = 1_000_000_000;
    for i in 0..3 {
        st.shards[0]
            .sh
            .stats
            .slow_io
            .note(Op::Read, 64 + i, 1_200_000_000, t);
    }
    let line = st.slow_io_line(t).expect("first line");
    assert!(!line.contains("suppressed"), "{line}");
    for i in 0..2 {
        st.shards[0]
            .sh
            .stats
            .slow_io
            .note(Op::Write, 200 + i, 1_500_000_000, t + 1_000_000_000);
    }
    assert_eq!(
        st.slow_io_line(t + 1_000_000_000),
        None,
        "inside the 10 s window"
    );
    st.shards[0]
        .sh
        .stats
        .slow_io
        .note(Op::WriteZeroes, 300, 2_000_000_000, t + 11_000_000_000);
    let line = st
        .slow_io_line(t + 11_000_000_000)
        .expect("the next window");
    assert_eq!(
        line, "WARNING SLOW IO write_zeroes lba=300 2000 ms (dev sim) (suppressed 2)",
        "the held-back commands follow the line"
    );
}

/// The slow threshold is a separate bound: a command slow at 1 s is a device stall only at the unchanged 30 s.
#[test]
fn the_slow_threshold_does_not_change_the_stall_bound() {
    assert_eq!(STALL_NS, 30_000_000_000);
    let mut d = DevStall::default();
    let o = OldestIo {
        queue: 0,
        op: Op::Read,
        lba: 64,
        age_ns: 1_500_000_000,
        issued_ns: 7,
    };
    let t = 10 * STALL_NS;
    assert_eq!(d.line(0, o, t), None, "first sighting");
    assert_eq!(d.line(0, o, t + 3_000_000_000), None, "no stall at 3 s");
    assert!(
        d.slow(o, t, 1_000_000_000).is_some(),
        "slow on its first scan at age 1.5 s"
    );
    assert!(
        d.slow(o, t + 1_000_000_000, 1_000_000_000).is_none(),
        "one in-flight observation"
    );
}

/// The old first-sighting clock waited another threshold after the first scan. A command submitted just after a
/// scan must be reported by threshold + one scan period (2 s for the default 1 s threshold), even on its first sighting.
#[test]
fn first_in_flight_scan_uses_submission_age() {
    let mut d = DevStall::default();
    let period = super::DEV_STALL_CHECK_NS;
    assert!(d.due(1)); // empty scan immediately before submission
    let submitted = 2;
    let mut o = OldestIo {
        queue: 0,
        op: Op::Read,
        lba: 99,
        issued_ns: submitted,
        age_ns: 0,
    };
    assert!(!d.due(period));
    assert!(d.due(period + 1));
    o.age_ns = period - 1;
    assert_eq!(d.slow(o, period + 1, period), None);
    assert!(d.due(2 * period + 1));
    o.age_ns = 2 * period - 1;
    assert_eq!(
        d.slow(o, 2 * period + 1, period),
        Some((Op::Read, 99, o.age_ns))
    );
    assert!(2 * period + 1 - submitted <= 2 * period);
    // A first scan delayed until the command already reached the threshold reports immediately, too.
    let mut first = DevStall::default();
    o.age_ns = period;
    assert_eq!(
        first.slow(o, submitted + period, period),
        Some((Op::Read, 99, period))
    );
    assert_eq!(DevStall::default().slow(o, submitted + period, 0), None);
}

/// A fast command reaped after a scheduler gap must not feed the counter, line or health feed. The former
/// submit-to-reap comparison reports this as 5 s device latency, despite the previous poll seeing <1 s of age.
#[test]
fn delayed_reap_is_only_observed_latency() {
    use nvme::BlockDev;
    let (mut st, _disk) = slow_store(write_cfg(10_000), 1000);
    let start = st.clk.t + 1;
    st.clk.t = start;
    st.note_pass(start);
    let before = st.shards[0].sh.stats.slow_io.count;
    queue_one(&mut st, 202);
    pump_at(&mut st, start + 1);
    pump_at(&mut st, start + 5_000_000_000);
    assert!(st.shards[0].sh.stats.io_completions > 0);
    assert_eq!(st.shards[0].sh.stats.slow_io.count, before);
    assert_eq!(st.slow_io_line(start + 5_000_000_000), None);
    assert_eq!(st.take_slow_io().0, 0, "no health observation");
    // A subsequent submit has a fresh simulated submission time, not the pre-gap pass time.
    let o = st.shards[0].sh.dev().oldest_in_flight();
    assert!(o.is_none_or(|o| o.age_ns < 1_000_000_000));
}

/// The old early return at new == 0 stranded the last suppressed events forever. The existing poll path must
/// flush them exactly at the deadline, with no further observation, and print them only once.
#[test]
fn suppressed_slow_io_flushes_without_a_new_observation() {
    let (mut st, _disk) = slow_store(write_cfg(10_000), 0);
    let t = 1_000_000_000;
    st.shards[0].sh.stats.slow_io.note(Op::Read, 64, t, t);
    assert!(st.slow_io_line(t).is_some());
    st.shards[0]
        .sh
        .stats
        .slow_io
        .note(Op::Write, 65, 2 * t, t + 1);
    assert_eq!(st.slow_io_line(t + 1), None);
    assert_eq!(st.slow_io_line(t + 10_000_000_000 - 1), None);
    assert_eq!(
        st.slow_io_line(t + 10_000_000_000).as_deref(),
        Some("WARNING SLOW IO write lba=65 2000 ms (dev sim) (suppressed 1)")
    );
    assert_eq!(st.slow_io_line(t + 20_000_000_000), None);
}
