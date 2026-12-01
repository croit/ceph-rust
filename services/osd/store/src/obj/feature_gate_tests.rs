// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The feature gate's superblock read-modify-write ([`Store::feature_poll`]) with per-core stores of one device (the
//! daemon mounts one store per core, [`Store::mount_shards`]): the gate reads both superblock copies, unions their
//! sticky bits with the bit it needs and writes both back. Two cores that make a different bit durable must not drop
//! each other's bit, so one read-modify-write per device runs at a time ([`crate::layout::SuperRmw`]) and the other
//! core starts its read only after that write is durable. Each test uses its own simulated disk, its own lock domain.
use super::*;
use crate::dev::{SimClock, SimConfig, SimDev, SimDisk};
use crate::layout::{FEAT_COMPRESSION, FEAT_DEDUP, MkfsParams, mkfs, read_super};

type St = Store<SimDev, SimClock>;

fn disk() -> SimDisk {
    let mut sim = SimConfig::new(128 << 20);
    sim.jitter_ns = 0;
    let disk = SimDisk::new(sim);
    mkfs(
        &mut disk.queue(),
        &mut SimClock::default(),
        &MkfsParams {
            shards: 2,
            wal_blocks: 256,
            align_blocks: 1,
            ..Default::default()
        },
    )
    .unwrap();
    disk
}

/// The store of one core: it mounts the shards `s % 2 == core`, as [`Store::mount_shards`] takes them per core.
fn core_store(disk: &SimDisk, core: usize) -> St {
    let d = disk.clone();
    let mut cfg = StoreCfg::default();
    cfg.shard.lend_owner = core == 0;
    Store::mount_shards(
        move || d.queue(),
        SimClock::default(),
        cfg,
        move |s| s as usize % 2 == core,
    )
    .unwrap()
    .0
}

/// Poll and idle the core until `done` holds (the gate's steps are device completions). Other store tests of this
/// process (other devices) may hold the process-wide lock for a while: rounds without progress are cheap.
fn drive(st: &mut St, what: &str, done: impl Fn(&St) -> bool) {
    let mut acked = Vec::new();
    for _ in 0..100_000 {
        if done(st) {
            return;
        }
        st.poll(&mut acked).unwrap();
        st.idle();
    }
    panic!("the feature gate did not reach {what}");
}

/// Two cores of one device make a different sticky bit durable: both bits end up in the superblock, also after a
/// re-read from the device. Overlapping read-modify-writes would each write the block built from their own read, so the
/// later one drops the earlier bit: core 0's compressed extents would exist while `FEAT_COMPRESSION` is not durable.
#[test]
fn two_cores_keep_each_others_sticky_bit() {
    let disk = disk();
    let (mut s0, mut s1) = (core_store(&disk, 0), core_store(&disk, 1));
    // the first compressed chunk of core 0 and the first dedup record of core 1
    s0.feat_want |= FEAT_COMPRESSION;
    s1.feat_want |= FEAT_DEDUP;
    let mut acked = Vec::new();
    s0.poll(&mut acked).unwrap();
    assert!(!s0.feature_on(FEAT_COMPRESSION));
    s1.take_wake();
    s1.poll(&mut acked).unwrap();
    assert!(
        s1.feat_fly.is_none() && s1.feat_want & FEAT_DEDUP != 0,
        "second core started its own superblock read-modify-write while the first one holds it"
    );
    // deferring is no progress: no wake (a settle loop would spin without advancing time) and no "poll now" hint (a
    // core loop would poll without sleeping while the other core holds the lock), but the store stays busy
    assert!(!s1.take_wake(), "a deferred feature write reported a wake");
    assert!(!s1.quiet());
    // and no device estimate either: a long one would park the core past the holder's release
    assert_eq!(s1.wait_hint(), None);
    drive(&mut s0, "the compression bit", |s| {
        s.feature_on(FEAT_COMPRESSION)
    });
    drive(&mut s1, "the dedup bit", |s| s.feature_on(FEAT_DEDUP));
    let (sb, _) = read_super(&mut disk.queue(), &mut SimClock::default()).unwrap();
    assert_eq!(
        sb.features & (FEAT_COMPRESSION | FEAT_DEDUP),
        FEAT_COMPRESSION | FEAT_DEDUP,
        "a core's superblock write dropped the other core's sticky bit"
    );
}

/// The driver idles (advances time, [`Store::idle`]) only after a round in which no store moved, as the OSD's core loop
/// and its simulation do. A core deferring behind the other core's read-modify-write waits for that core: a wake from it
/// would keep the driver from idling, and the holder's device completions arrive only when it idles (the deferred core
/// spun on its own wake and neither bit ever landed).
#[test]
fn a_deferred_core_lets_the_driver_idle() {
    let disk = disk();
    let mut st = [core_store(&disk, 0), core_store(&disk, 1)];
    st[0].feat_want |= FEAT_COMPRESSION;
    st[1].feat_want |= FEAT_DEDUP;
    let mut acked = Vec::new();
    let mut deferred = 0;
    // a store of another test thread may hold the process-wide lock for a while: rounds without progress are cheap
    for _ in 0..100_000 {
        if st[0].feature_on(FEAT_COMPRESSION) && st[1].feature_on(FEAT_DEDUP) {
            assert!(deferred > 0, "the second core never waited for the first");
            let (sb, _) = read_super(&mut disk.queue(), &mut SimClock::default()).unwrap();
            assert_eq!(
                sb.features & (FEAT_COMPRESSION | FEAT_DEDUP),
                FEAT_COMPRESSION | FEAT_DEDUP
            );
            return;
        }
        let mut moved = false;
        for s in &mut st {
            s.poll(&mut acked).unwrap();
            deferred += usize::from(s.feat_deferred);
            moved |= s.take_wake();
        }
        if !moved {
            for s in &mut st {
                s.idle();
            }
        }
    }
    panic!("the feature gates did not finish with a driver that idles only when nothing moved");
}
