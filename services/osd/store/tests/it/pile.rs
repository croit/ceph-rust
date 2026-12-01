// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Omap pile tier (adr 0815) at shard level: run spills, filings into the tree, the read and write gates that keep an
//! object's versions in order (tree < pile < runs), whole-omap removals, frees of filed runs, and remounts after
//! crashes (the manifest and the runs' metas come back; the replay drops spilled runs again).
use crate::common::*;
use std::collections::BTreeMap;
use store::dev::{CrashPolicy, SimDisk};
use store::obj::keys::OmapId;
use store::runs::RunBuilder;
use store::shard::ShardCfg;
use store::state::Op;

fn env(budget: u64) -> Env {
    env_cfg(budget, |_| {})
}

fn env_cfg(budget: u64, tweak: impl FnOnce(&mut ShardCfg)) -> Env {
    OMAP_PILE.set(true);
    let mut cfg = ShardCfg {
        cache_pages: 512,
        dirty_soft_pages: 96,
        dirty_hard_pages: 800,
        run_soft_bytes: 48 << 10,
        pile_budget_bytes: budget,
        // merges as soon as four runs of a tier exist: the rigs hold few runs (am. 5 threshold: its own test)
        pile_merge_runs: 3,
        ..Default::default()
    };
    tweak(&mut cfg);
    let e = make_env(128, 1024, 1, cfg);
    OMAP_PILE.set(false);
    e
}

/// Test objects share one pool and hash: their ids order by onode, like the plain onode ids before the PG-ordered keys.
const fn oid(onode: u64) -> OmapId {
    OmapId::from_parts(1, 0, onode)
}

fn omap_key(id: u64, k: &[u8]) -> Vec<u8> {
    store::obj::keys::omap_key(oid(id), k)
}

fn ok(id: u64, i: u64) -> Vec<u8> {
    omap_key(id, format!("key{i:06}").as_bytes())
}

/// Inline value record (form 0).
fn val(i: u64, g: u64) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend_from_slice(format!("v{i}-{g}-{:x<40}", "").as_bytes());
    v
}

/// A run of object `id`: `(i, Some(g))` puts generation `g` of key `i`, `(i, None)` removes it.
fn run(id: u64, ents: impl IntoIterator<Item = (u64, Option<u64>)>) -> Op {
    let m: BTreeMap<Vec<u8>, Vec<u8>> = ents
        .into_iter()
        .map(|(i, g)| (ok(id, i), g.map_or_else(Vec::new, |g| val(i, g))))
        .collect();
    let mut b = RunBuilder::default();
    for (k, v) in &m {
        b.push(k, &[], v, &[]);
    }
    Op::RunPut(b.finish(oid(id)).expect("non-empty run"))
}

/// Point reads and a budgeted scan of the omap space agree with the model.
fn check(r: &mut Rig) {
    let (a, b) = (b"o".to_vec(), b"p".to_vec());
    let want = r.model_range(&a, &b);
    assert_eq!(r.scan(&a, &b, 37), want, "scan of the omap space");
    for (k, v) in want {
        assert_eq!(r.get(&k), Some(v));
    }
}

fn crash_remount(r: &mut Rig) {
    r.sync();
    let img = r.disk.crash_image(CrashPolicy::DROP_ALL);
    r.disk = SimDisk::from_image(&img, r.env.sim.clone());
    let (shard, _) = mount(&r.env, &r.disk, &mut r.clk).unwrap();
    r.shard = shard;
    r.submitted = 0;
    r.acked = 0;
}

/// Drain (`Shard::drain_runs`: spill the runs, file every object) and pump, advancing the clock, until the pile has no
/// waiting object and no run left.
fn drain(r: &mut Rig) {
    for _ in 0..200_000 {
        let (runs, _, waiting) = r.shard.pile_gauges().expect("pile store");
        if runs == 0 && waiting == 0 && r.shard.state().runs.is_empty() {
            return;
        }
        r.shard.drain_runs();
        r.clk.t += 1_000_000;
        r.pump();
    }
    panic!("pile never drained: {:?}", r.shard.pile_gauges());
}

#[test]
fn a_pile_store_spills_files_and_reads_back_exactly() {
    let env = env(256 << 10);
    let mut r = Rig::new(&env, 1);
    assert!(r.shard.pile_on());
    let ids = [11u64, 12, 13];
    let mut rng = 0x9e3779b97f4a7c15u64;
    for round in 0..120u64 {
        for &id in &ids {
            // a batch of 64 keys out of 2000, about 1 in 8 a removal
            let ents: Vec<(u64, Option<u64>)> = (0..64)
                .map(|_| {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    let i = rng % 2000;
                    (i, (!(rng >> 40).is_multiple_of(8)).then_some(round))
                })
                .collect();
            r.apply(vec![run(id, ents)]);
            r.sync();
        }
        if round % 17 == 5 {
            check(&mut r);
        }
    }
    r.sync();
    let s = r.shard.pile_stats().unwrap();
    assert!(s.spills > 3, "spills: {s:?}");
    assert!(s.filings > 0 && s.filed_ents > 0, "filings: {s:?}");
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
    drain(&mut r);
    check(&mut r);
    let s = r.shard.pile_stats().unwrap();
    assert!(
        s.freed_runs > 0 || r.shard.pile_gauges().unwrap().0 == 0,
        "{s:?}"
    );
}

/// adr 0815 am. 2: tree ops of a piled object (inline puts, removals, range removals inside its omap) become runs of
/// their record in the write gate: admitted without the object's filing, newer than its pile entries.
#[test]
fn tree_ops_on_a_piled_object_become_runs_without_filing() {
    let env = env(64 << 20);
    let mut r = Rig::new(&env, 2);
    let id = 21;
    for g in 0..40u64 {
        r.apply(vec![run(
            id,
            (0..64).map(|i| ((i * 7 + g * 3) % 500, Some(g))),
        )]);
    }
    // a spill took the runs: the object is in the pile, below the budget (no filing yet)
    r.clk.t += 20_000_000_000;
    for _ in 0..50 {
        r.pump();
    }
    assert!(
        r.shard.pile_gauges().unwrap().2 > 0,
        "{:?}",
        r.shard.pile_gauges()
    );
    // single-key tree ops of the piled object: a run of the record, no filing (the pile values stay older)
    let filings = r.shard.pile_stats().unwrap().filings;
    r.apply(vec![Op::Put(ok(id, 3), val(3, 999)), Op::Del(ok(id, 10))]);
    assert_eq!(r.shard.pile_stats().unwrap().filings, filings, "no filing");
    assert!(r.shard.pile_stats().unwrap().gate_runs > 0);
    assert!(r.shard.pile_gauges().unwrap().2 > 0, "still piled");
    assert_eq!(r.get(&ok(id, 3)), Some(val(3, 999)));
    assert_eq!(r.get(&ok(id, 10)), None);
    check(&mut r);
    // a partial range removal: its keys (pile, tree and runs) become run removals, still no filing
    for g in 40..60u64 {
        r.apply(vec![run(id, (0..64).map(|i| ((i * 5 + g) % 500, Some(g))))]);
    }
    r.clk.t += 20_000_000_000;
    for _ in 0..50 {
        r.pump();
    }
    let filings = r.shard.pile_stats().unwrap().filings;
    r.apply(vec![Op::DelRange(ok(id, 100), ok(id, 200))]);
    assert_eq!(r.shard.pile_stats().unwrap().filings, filings, "no filing");
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
}

#[test]
fn removing_a_piled_objects_omap_files_it_as_removed() {
    let env = env(64 << 20);
    let mut r = Rig::new(&env, 3);
    let (id, other) = (31u64, 32u64);
    for g in 0..30u64 {
        r.apply(vec![run(id, (0..64).map(|i| ((i * 3 + g) % 400, Some(g))))]);
        r.apply(vec![run(
            other,
            (0..64).map(|i| ((i * 11 + g) % 400, Some(g))),
        )]);
    }
    r.clk.t += 20_000_000_000;
    for _ in 0..50 {
        r.pump();
    }
    assert!(r.shard.pile_gauges().unwrap().2 >= 2);
    // the whole omap of `id` goes: its pile entries die with the record, the other object keeps its own
    let mut hi = omap_key(id, b"");
    *hi.last_mut().unwrap() += 1;
    r.apply(vec![Op::DelRange(omap_key(id, b""), hi)]);
    assert_eq!(r.get(&ok(id, 3)), None);
    check(&mut r);
    crash_remount(&mut r);
    assert_eq!(r.get(&ok(id, 3)), None);
    check(&mut r);
    // new keys of the removed object after the removal stay
    r.apply(vec![run(id, (0..64).map(|i| (i, Some(77))))]);
    check(&mut r);
    drain(&mut r);
    check(&mut r);
}

#[test]
fn crashes_between_spills_and_filings_keep_every_acked_key() {
    let env = env(192 << 10);
    let mut r = Rig::new(&env, 4);
    let ids = [41u64, 42];
    let mut rng = 0x2545f4914f6cdd1du64;
    for round in 0..90u64 {
        for &id in &ids {
            let ents: Vec<(u64, Option<u64>)> = (0..64)
                .map(|_| {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    (
                        rng % 1500,
                        (!(rng >> 33).is_multiple_of(6)).then_some(round),
                    )
                })
                .collect();
            r.apply(vec![run(id, ents)]);
            r.sync();
        }
        if round % 9 == 4 {
            crash_remount(&mut r);
            check(&mut r);
        }
    }
    crash_remount(&mut r);
    check(&mut r);
}

#[test]
fn mkfs_refuses_the_pile_tier_with_an_omap_engine() {
    use store::layout::{FEAT_OMAP_PILE, MkfsParams, feature_names, mkfs};
    let sim = store::dev::SimConfig::new(64 << 20);
    let disk = SimDisk::new(sim);
    let mut dev = disk.queue();
    let mut clk = store::dev::SimClock::default();
    let p = MkfsParams {
        shards: 1,
        align_blocks: 1,
        wal_blocks: 512,
        omap_pile: true,
        omap_lsm: true,
        ..Default::default()
    };
    assert!(mkfs(&mut dev, &mut clk, &p).is_err());
    let p = MkfsParams {
        omap_lsm: false,
        ..p
    };
    let (sb, _) = mkfs(&mut dev, &mut clk, &p).unwrap();
    assert!(sb.features & FEAT_OMAP_PILE != 0);
    assert!(feature_names(sb.features).iter().any(|n| n == "omap_pile"));
}

/// fsck of crash images of a pile store: every block of a pile run is owned by its manifest record (no leak, no
/// unaccounted allocation), also with runs half filed, after frees, and with a run's meta extent written last.
#[test]
fn fsck_accounts_pile_run_blocks() {
    let env = env(160 << 10);
    let mut r = Rig::new(&env, 5);
    let fsck_now = |r: &mut Rig, label: &str| {
        r.sync();
        let img = r.disk.crash_image(CrashPolicy::DROP_ALL);
        let d = SimDisk::from_image(&img, r.env.sim.clone());
        let mut dev = d.queue();
        let mut clk = store::dev::SimClock::default();
        store::fsck::fsck(&mut dev, &mut clk, Some(&obj_refs))
            .unwrap_or_else(|e| panic!("{label}: fsck: {e}"));
    };
    let mut rng = 0x51u64;
    for round in 0..60u64 {
        for id in [51u64, 52, 53] {
            let ents: Vec<(u64, Option<u64>)> = (0..64)
                .map(|_| {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    (
                        rng % 1200,
                        (!(rng >> 29).is_multiple_of(5)).then_some(round),
                    )
                })
                .collect();
            r.apply(vec![run(id, ents)]);
            r.sync();
        }
        if round % 15 == 7 {
            fsck_now(&mut r, &format!("round {round}"));
        }
    }
    assert!(r.shard.pile_stats().unwrap().spills > 0);
    fsck_now(&mut r, "loaded");
    drain(&mut r);
    r.checkpoint();
    fsck_now(&mut r, "drained");
    check(&mut r);
}

/// fsck checks the pile manifest as the mount reads it (review 2026-11-30, L3): an object record of a run the manifest
/// does not hold, or a pile record of an unknown kind, fails fsck, and the mount refuses the same image.
#[test]
fn fsck_refuses_a_pile_manifest_the_mount_refuses() {
    let unknown_kind = {
        let mut k = store::pile::run_key(5);
        k[1] = b'Q';
        k
    };
    for (k, v) in [
        (
            store::pile::obj_key(999, oid(5)),
            7u32.to_le_bytes().to_vec(),
        ),
        (unknown_kind, vec![0u8; 8]),
    ] {
        let env = env(64 << 20);
        let mut r = Rig::new(&env, 5);
        r.apply(vec![run(5, (0..10).map(|i| (i, Some(1))))]);
        r.apply(vec![Op::Put(k.clone(), v)]);
        r.checkpoint();
        let img = r.disk.crash_image(CrashPolicy::DROP_ALL);
        let d = SimDisk::from_image(&img, r.env.sim.clone());
        let mut dev = d.queue();
        let mut clk = store::dev::SimClock::default();
        let err = store::fsck::fsck(&mut dev, &mut clk, Some(&obj_refs)).unwrap_err();
        assert!(err.contains("omap pile"), "{k:02x?}: {err}");
        let d2 = SimDisk::from_image(&img, r.env.sim.clone());
        assert!(
            mount(&r.env, &d2, &mut r.clk).is_err(),
            "{k:02x?}: the mount takes what fsck refuses"
        );
    }
}

/// A whole-omap removal and a new run of the same object in one record (review finding 1): the run is newer than the
/// removal's cutoff, so a spill that takes it as its newest run keeps its keys live (also after a remount).
#[test]
fn a_run_logged_with_a_whole_omap_removal_survives_the_next_spill() {
    let env = env(64 << 20);
    let mut r = Rig::new(&env, 6);
    let id = 61u64;
    for g in 0..20u64 {
        r.apply(vec![run(id, (0..64).map(|i| ((i * 3 + g) % 300, Some(g))))]);
        r.sync();
    }
    for _ in 0..60 {
        r.clk.t += 1_000_000_000;
        r.pump();
    }
    assert!(r.shard.pile_gauges().unwrap().2 > 0, "the object is piled");
    let mut hi = omap_key(id, b"");
    *hi.last_mut().unwrap() += 1;
    r.apply(vec![
        Op::DelRange(omap_key(id, b""), hi),
        run(id, (1000..1064).map(|i| (i, Some(5)))),
    ]);
    r.sync();
    // the next spill: that run is the newest one
    r.shard.drain_runs();
    for _ in 0..200 {
        r.clk.t += 1_000_000;
        r.pump();
        if r.shard.state().runs.is_empty() {
            break;
        }
    }
    assert!(r.shard.state().runs.is_empty(), "spilled");
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
    drain(&mut r);
    check(&mut r);
}

/// A spill of runs over hundreds of objects (review finding 3): the manifest holds one record per object, never one
/// value that outgrows a tree entry.
#[test]
fn a_spill_over_hundreds_of_objects_keeps_the_shard() {
    let env = env(64 << 20);
    let mut r = Rig::new(&env, 7);
    let t0 = std::time::Instant::now();
    for id in 100..600u64 {
        r.apply(vec![run(id, (0..64).map(|i| (i, Some(id))))]);
    }
    r.sync();
    // idle spills take what is left (no drain: the objects stay piled)
    for _ in 0..200 {
        r.clk.t += 1_000_000_000;
        r.pump();
        if r.shard.state().runs.is_empty() {
            break;
        }
    }
    let s = r.shard.pile_stats().unwrap();
    let (runs, _, waiting) = r.shard.pile_gauges().unwrap();
    assert!(
        s.spills > 0 && runs > 0 && waiting >= 400,
        "{s:?} runs {runs} waiting {waiting}"
    );
    eprintln!("spilled {:?}", t0.elapsed());
    // the last spill is the shard's own record (no client txn waits for it): only a durable spill must come back, so
    // the crash waits for it
    for _ in 0..10_000 {
        if r.shard.durable_lsn() + 1 >= r.shard.next_lsn() {
            break;
        }
        r.pump();
    }
    assert!(
        r.shard.durable_lsn() + 1 >= r.shard.next_lsn(),
        "spill durable"
    );
    crash_remount(&mut r);
    assert_eq!(
        r.shard.pile_gauges().unwrap().2,
        waiting,
        "the manifest comes back"
    );
    eprintln!("remounted {:?}", t0.elapsed());
    drain(&mut r);
    eprintln!("drained {:?}", t0.elapsed());
    check(&mut r);
    eprintln!("checked {:?}", t0.elapsed());
}

/// Runs of removals only (blind removal batches, adr 0647) carry no tree bytes but their keys (review finding 4): the
/// spill leases room for them and goes through.
#[test]
fn removal_only_runs_spill() {
    let env = env(64 << 20);
    let mut r = Rig::new(&env, 8);
    let id = 81u64;
    r.apply(vec![run(id, (0..300).map(|i| (i, Some(1))))]);
    r.sync();
    for g in 0..40u64 {
        r.apply(vec![run(
            id,
            (0..64).map(|i| ((i * 7 + g * 13) % 2000, None)),
        )]);
        r.sync();
    }
    r.shard.drain_runs();
    for _ in 0..2000 {
        r.clk.t += 1_000_000;
        r.pump();
        if r.shard.state().runs.is_empty() {
            break;
        }
    }
    assert!(
        r.shard.state().runs.is_empty(),
        "{:?}",
        r.shard.pile_stats()
    );
    check(&mut r);
    drain(&mut r);
    check(&mut r);
}

/// Point reads of a piled object are answered by its pile runs (fence, bloom, one page), not by filing it; values,
/// removals and keys the pile never held agree with the model, also across several spills (newest pile run wins).
#[test]
fn point_reads_come_from_the_pile_without_filing() {
    let env = env(64 << 20);
    let mut r = Rig::new(&env, 9);
    let id = 91u64;
    for g in 0..30u64 {
        let ents: Vec<(u64, Option<u64>)> = (0..64)
            .map(|i| {
                let k = (i * 5 + g * 7) % 400;
                (k, (k % 9 != 0 || g % 2 == 0).then_some(g))
            })
            .collect();
        r.apply(vec![run(id, ents)]);
        r.sync();
        if g % 10 == 9 {
            // one spill per ten batches: several pile runs, the newest wins
            for _ in 0..60 {
                r.clk.t += 1_000_000_000;
                r.pump();
                if r.shard.state().runs.is_empty() {
                    break;
                }
            }
        }
    }
    let before = r.shard.pile_stats().unwrap();
    assert!(
        before.spills >= 2 && r.shard.pile_gauges().unwrap().2 == 1,
        "{before:?}"
    );
    for i in 0..450u64 {
        let k = ok(id, i);
        let want = r.model.get(&k).cloned();
        assert_eq!(r.get(&k), want, "key {i}");
    }
    let after = r.shard.pile_stats().unwrap();
    assert_eq!(after.filings, before.filings, "reads filed nothing");
    assert!(after.pile_gets > 0, "{after:?}");
    assert_eq!(r.shard.pile_gauges().unwrap().2, 1, "still piled");
    // scans merge the pile runs too (overlay scan), still without filing
    let (a, b) = (omap_key(id, b""), omap_key(id + 1, b""));
    assert_eq!(r.scan(&a, &b, 13), r.model_range(&a, &b), "overlay scan");
    assert_eq!(
        r.shard.pile_stats().unwrap().filings,
        before.filings,
        "scans filed nothing"
    );
    crash_remount(&mut r);
    for i in (0..450u64).step_by(7) {
        let k = ok(id, i);
        let want = r.model.get(&k).cloned();
        assert_eq!(r.get(&k), want, "key {i} after remount");
    }
}

/// Tiered merges (fan 4) keep the number of pile runs bounded when objects stay piled (no filing below the budget):
/// many spills, merged in the background; reads, scans, a crash remount and fsck agree with the model.
#[test]
fn tiered_merges_bound_the_run_count() {
    let env = env(1 << 40);
    let mut r = Rig::new(&env, 10);
    let mut rng = 0xabcdu64;
    let mut max_runs = 0;
    for round in 0..80u64 {
        for id in [101u64, 102] {
            let ents: Vec<(u64, Option<u64>)> = (0..64)
                .map(|_| {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    (
                        rng % 3000,
                        (!(rng >> 31).is_multiple_of(7)).then_some(round),
                    )
                })
                .collect();
            r.apply(vec![run(id, ents)]);
            r.sync();
        }
        // a spill every round (idle), merges in the background
        for _ in 0..20 {
            r.clk.t += 1_000_000_000;
            r.pump();
        }
        max_runs = max_runs.max(r.shard.pile_gauges().unwrap().0);
    }
    for _ in 0..2000 {
        r.clk.t += 1_000_000;
        r.pump();
    }
    let s = r.shard.pile_stats().unwrap();
    let (runs, _, waiting) = r.shard.pile_gauges().unwrap();
    assert!(s.spills >= 60, "{s:?}");
    assert!(s.merges >= 10, "{s:?}");
    assert_eq!(s.filings, 0, "below the budget nothing is filed: {s:?}");
    assert!(
        runs <= 12 && max_runs <= 28,
        "runs {runs}, at most {max_runs}: {s:?}"
    );
    assert_eq!(waiting, 2);
    check(&mut r);
    let img = {
        r.sync();
        r.disk.crash_image(CrashPolicy::DROP_ALL)
    };
    let d = SimDisk::from_image(&img, r.env.sim.clone());
    store::fsck::fsck(
        &mut d.queue(),
        &mut store::dev::SimClock::default(),
        Some(&obj_refs),
    )
    .unwrap_or_else(|e| panic!("fsck: {e}"));
    crash_remount(&mut r);
    check(&mut r);
    drain(&mut r);
    check(&mut r);
}

/// Merges wait for the run threshold (adr 0815 am. 5): up to `pile_merge_runs` runs nothing is merged (the runs wait for
/// their filing); above it tiered merges bring the count back under it. Reads, a crash remount and fsck agree.
#[test]
fn merges_wait_for_the_run_threshold() {
    let env = env_cfg(1 << 40, |c| c.pile_merge_runs = 8);
    let mut r = Rig::new(&env, 12);
    let mut rng = 0x7e57u64;
    let (mut max_runs, mut held_eight) = (0, false);
    for round in 0..40u64 {
        for id in [121u64, 122] {
            let ents: Vec<(u64, Option<u64>)> = (0..64)
                .map(|_| {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    (
                        rng % 3000,
                        (!(rng >> 31).is_multiple_of(7)).then_some(round),
                    )
                })
                .collect();
            r.apply(vec![run(id, ents)]);
            r.sync();
        }
        for _ in 0..20 {
            r.clk.t += 1_000_000_000;
            r.pump();
        }
        let s = r.shard.pile_stats().unwrap();
        let runs = r.shard.pile_gauges().unwrap().0;
        if s.spills <= 8 {
            // nothing filed (budget), nothing merged: one run per spill
            assert_eq!((s.merges_started, runs as u64), (0, s.spills), "{s:?}");
            held_eight |= s.spills == 8;
        }
        max_runs = max_runs.max(runs);
    }
    for _ in 0..2000 {
        r.clk.t += 1_000_000;
        r.pump();
    }
    let s = r.shard.pile_stats().unwrap();
    let runs = r.shard.pile_gauges().unwrap().0;
    assert!(held_eight, "eight runs held unmerged: {s:?}");
    assert!(s.spills >= 30 && s.merges >= 3, "{s:?}");
    assert_eq!(s.filings, 0, "{s:?}");
    assert!(
        runs <= 8 && max_runs <= 24,
        "runs {runs}, at most {max_runs}: {s:?}"
    );
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
}

/// Slow, reordered device writes (lab sp56: a merge read a just-spilled run before its blocks landed, "meta page crc
/// mismatch"): merges, filings and reads only touch runs whose spill is durable.
#[test]
fn slow_writes_never_expose_unlanded_pile_runs() {
    let mut env = env(256 << 10);
    env.sim.write_ns = 3_000_000;
    env.sim.jitter_ns = 2_000_000;
    let mut r = Rig::new(&env, 11);
    let mut rng = 0x5eedu64;
    for round in 0..60u64 {
        for id in [111u64, 112] {
            let ents: Vec<(u64, Option<u64>)> = (0..64)
                .map(|_| {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    (
                        rng % 2500,
                        (!(rng >> 29).is_multiple_of(6)).then_some(round),
                    )
                })
                .collect();
            r.apply(vec![run(id, ents)]);
        }
        // few polls between batches: merges and filings start right after spills
        for _ in 0..3 {
            r.clk.t += 200_000_000;
            r.pump();
        }
        if round % 20 == 19 {
            check(&mut r);
        }
    }
    r.sync();
    let s = r.shard.pile_stats().unwrap();
    assert!(s.spills > 5 && s.merges_started > 0, "{s:?}");
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
}

/// A listing cursor (read-ahead window, cold, measured) driven through misses like `Rig::scan`.
fn listing_scan(r: &mut Rig, a: &[u8], b: &[u8], max: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    use store::tree::{ScanCursor, ScanStatus};
    let mut cur = ScanCursor::new(a, b).with_readahead(8).omap_listing();
    let mut out = Vec::new();
    for _ in 0..10_000_000 {
        match r.shard.scan(&mut cur, max, usize::MAX, &mut |k, v| {
            out.push((k.to_vec(), v.to_vec()))
        }) {
            Ok(store::tree::ScanStatus::Done) => return out,
            Ok(ScanStatus::More) => {}
            Err(store::error::StoreError::Miss) => r.pump(),
            Err(e) => panic!("scan failed: {e:?}"),
        }
    }
    panic!("scan never completed");
}

/// adr 0815 am. 1: the overlay scan streams the pile entries between the tree's and the runs' (newest pile run per key,
/// a pile removal hides the tree value, the in-RAM runs decide their keys), cut exactly at every budget and resumed after
/// cold leaves and pile chunks, across the neighbours of the piled object, with plain and listing cursors.
#[test]
fn overlay_scans_stream_through_budgets_misses_and_newer_runs() {
    // the scans merge the pile and file nothing: their many passes over the removals would queue a filing (am. 23,
    // tested apart)
    let env = env_cfg(64 << 20, |c| c.pile_scan_file = false);
    let mut r = Rig::new(&env, 31);
    let id = 31u64;
    // the tree: the piled object and its plain neighbours, filed
    for o in [id - 1, id, id + 1] {
        for c in 0..20u64 {
            r.apply(vec![run(o, (c * 60..c * 60 + 60).map(|i| (i, Some(0))))]);
            r.sync();
        }
    }
    drain(&mut r);
    // newer versions of the piled object: several pile runs, then a few batches left in the in-RAM runs
    let mut rng = 0x2545f4914f6cdd1du64;
    for g in 1..=26u64 {
        let ents: Vec<(u64, Option<u64>)> = (0..64)
            .map(|_| {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let i = rng % 1300;
                (i, (!(rng >> 37).is_multiple_of(5)).then_some(g))
            })
            .collect();
        r.apply(vec![run(id, ents)]);
        r.sync();
        if g % 6 == 0 && g <= 18 {
            for _ in 0..60 {
                r.clk.t += 1_000_000_000;
                r.pump();
                if r.shard.state().runs.is_empty() {
                    break;
                }
            }
        }
    }
    let before = r.shard.pile_stats().unwrap();
    assert!(
        before.spills >= 3 && r.shard.pile_gauges().unwrap().2 >= 1,
        "piled: {before:?} {:?}",
        r.shard.pile_gauges()
    );
    let (a, b) = (omap_key(id - 1, b""), omap_key(id + 2, b""));
    let (oa, ob) = (omap_key(id, b""), omap_key(id + 1, b""));
    assert!(
        r.shard.state().runs.any_in(&oa, &ob),
        "the in-RAM runs hold keys of the piled object"
    );
    let want = r.model_range(&a, &b);
    for max in [1usize, 2, 5, 13, 64, 257, 5000] {
        assert_eq!(r.scan(&a, &b, max), want, "plain cursor, budget {max}");
        assert_eq!(
            listing_scan(&mut r, &a, &b, max),
            want,
            "listing cursor, budget {max}"
        );
    }
    // cold: a crash remount empties the cache; leaves and pile chunks load mid-window
    crash_remount(&mut r);
    for max in [3usize, 64, 1024] {
        assert_eq!(r.scan(&a, &b, max), want, "cold plain cursor, budget {max}");
        crash_remount(&mut r);
        assert_eq!(
            listing_scan(&mut r, &a, &b, max),
            want,
            "cold listing cursor, budget {max}"
        );
        crash_remount(&mut r);
    }
    // the scans merged the pile, they did not file it (the stats restart at each remount)
    assert!(
        r.shard.pile_gauges().unwrap().2 >= 1,
        "still piled: {:?}",
        r.shard.pile_gauges()
    );
    assert_eq!(
        r.shard.pile_stats().unwrap().filings,
        0,
        "scans filed nothing"
    );
}

/// Cost per 1024-entry listing page of a piled object (every key has a newer version in the pile) against the same object
/// filed (plain tree path), warm. Prints `PILESCAN`.
#[test]
#[ignore = "T4: benchmark: cargo test --release -p store --test it pile::overlay_listing_cost -- --ignored --nocapture"]
fn overlay_listing_cost() {
    let n: u64 = std::env::var("PILE_KEYS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000);
    let env = env(1 << 30);
    let mut r = Rig::new(&env, 41);
    let id = 41u64;
    let batch = |r: &mut Rig, g: u64| {
        for c in 0..n.div_ceil(64) {
            r.apply(vec![run(
                id,
                (c * 64..(c * 64 + 64).min(n)).map(|i| (i, Some(g))),
            )]);
            r.sync();
        }
    };
    let settle = |r: &mut Rig| {
        for _ in 0..10_000 {
            r.clk.t += 1_000_000_000;
            r.pump();
            if r.shard.state().runs.is_empty() {
                return;
            }
        }
    };
    batch(&mut r, 0);
    drain(&mut r);
    batch(&mut r, 1);
    settle(&mut r);
    assert!(r.shard.pile_gauges().unwrap().2 >= 1, "piled");
    let (a, b) = (omap_key(id, b""), omap_key(id + 1, b""));
    let want = r.model_range(&a, &b);
    let time = |r: &mut Rig, what: &str| {
        let mut best = f64::MAX;
        for _ in 0..5 {
            let t0 = std::time::Instant::now();
            let got = listing_scan(r, &a, &b, 1024);
            let dt = t0.elapsed().as_secs_f64();
            assert_eq!(got.len(), want.len(), "{what}");
            best = best.min(dt);
        }
        let pages = (want.len() as f64 / 1024.0).max(1.0);
        eprintln!(
            "PILESCAN {what} keys={} runs={:?} {:.1} us/page",
            want.len(),
            r.shard.pile_gauges(),
            best * 1e6 / pages
        );
    };
    time(&mut r, "overlay");
    drain(&mut r);
    time(&mut r, "plain");
}

/// Put a piled object (`id`, keys `0..n` at generation 0 in the tree, then generation 1 of every key in the pile, no
/// filing): the state the write gate converts against.
fn piled(r: &mut Rig, id: u64, n: u64) {
    for g in 0..2u64 {
        for c in 0..n.div_ceil(64) {
            r.apply(vec![run(
                id,
                (c * 64..(c * 64 + 64).min(n)).map(|i| (i, Some(g))),
            )]);
            r.sync();
        }
        if g == 0 {
            drain(r);
        }
    }
    for _ in 0..2000 {
        r.clk.t += 1_000_000_000;
        r.pump();
        if r.shard.state().runs.is_empty() {
            break;
        }
    }
    assert!(
        r.shard.pile_gauges().unwrap().2 > 0,
        "piled: {:?}",
        r.shard.pile_gauges()
    );
}

/// adr 0815 am. 2: one record with a put, a range removal over it and over pile and tree keys, a removal and a run batch
/// of the same piled object folds in record order (the record's run last, newest), from a cold cache (the gate reads the
/// range first) and across a crash; no filing.
#[test]
fn a_mixed_record_of_a_piled_object_folds_into_one_run() {
    let env = env(64 << 20);
    let mut r = Rig::new(&env, 51);
    let id = 51u64;
    piled(&mut r, id, 1500);
    crash_remount(&mut r); // cold: leaves and pile chunks are read by the gate's range scan
    let filings = r.shard.pile_stats().unwrap().filings;
    r.apply(vec![
        Op::Put(ok(id, 400), val(400, 7)),
        Op::Put(ok(id, 2000), val(2000, 7)),
        Op::DelRange(ok(id, 300), ok(id, 700)),
        Op::Put(ok(id, 500), val(500, 8)),
        Op::Del(ok(id, 900)),
        run(id, [(450, Some(9)), (900, Some(9)), (1000, None)]),
    ]);
    assert_eq!(r.shard.pile_stats().unwrap().filings, filings, "no filing");
    assert_eq!(
        r.get(&ok(id, 400)),
        None,
        "removed by the range after its put"
    );
    assert_eq!(
        r.get(&ok(id, 500)),
        Some(val(500, 8)),
        "put after the range"
    );
    assert_eq!(
        r.get(&ok(id, 450)),
        Some(val(450, 9)),
        "the record's run wins"
    );
    assert_eq!(
        r.get(&ok(id, 900)),
        Some(val(900, 9)),
        "the record's run after the removal"
    );
    assert_eq!(r.get(&ok(id, 1000)), None);
    assert_eq!(r.get(&ok(id, 2000)), Some(val(2000, 7)));
    assert_eq!(
        r.get(&ok(id, 299)),
        Some(val(299, 1)),
        "below the range: the pile's"
    );
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
    drain(&mut r);
    check(&mut r);
}

/// adr 0815 am. 12: a range removal of a piled object holding more keys than the gate converts (am. 2) is admitted at
/// once as a range cutoff: no filing first. The older pile entries of the range stay dead for point reads and scans,
/// across a crash, under newer writes into the range, and through the spills and filings that follow (a filing skips
/// them, so nothing comes back).
#[test]
fn a_large_range_removal_of_a_piled_object_sets_a_range_cutoff() {
    let env = env(64 << 20);
    let mut r = Rig::new(&env, 52);
    let id = 52u64;
    piled(&mut r, id, 5000);
    let before = r.shard.pile_stats().unwrap();
    r.apply(vec![Op::DelRange(ok(id, 100), ok(id, 4900))]);
    let after = r.shard.pile_stats().unwrap();
    assert_eq!(after.pressed, before.pressed, "no filing first: {after:?}");
    assert_eq!(after.filings, before.filings, "{after:?}");
    assert_eq!(after.range_cuts, before.range_cuts + 1, "{after:?}");
    assert!(r.shard.pile_gauges().unwrap().2 > 0, "still piled");
    assert_eq!(r.get(&ok(id, 100)), None);
    assert_eq!(r.get(&ok(id, 4899)), None);
    assert_eq!(r.get(&ok(id, 99)), Some(val(99, 1)));
    assert_eq!(r.get(&ok(id, 4900)), Some(val(4900, 1)));
    check(&mut r);
    crash_remount(&mut r);
    assert_eq!(
        r.get(&ok(id, 2500)),
        None,
        "the range cutoff came back with the mount"
    );
    check(&mut r);
    // newer writes into the range: they are newer than the cutoff
    r.apply(vec![run(id, (2000..2064).map(|i| (i, Some(7))))]);
    check(&mut r);
    drain(&mut r);
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
}

/// adr 0815 am. 12: tiered merges after a range cutoff drop the dead entries (their output is newer than the cutoff
/// and must not carry them); later range removals of the same object add cutoffs; all exact against the model.
#[test]
fn range_cutoffs_survive_merges_and_repeat() {
    let env = env(64 << 20);
    let mut r = Rig::new(&env, 53);
    let id = 53u64;
    piled(&mut r, id, 6000);
    r.apply(vec![Op::DelRange(ok(id, 0), ok(id, 4500))]);
    // more spills of the object: rewrites outside the range and inside it, merges once four runs of a tier exist
    for g in 10..18u64 {
        r.apply(vec![run(
            id,
            (0..64).map(|i| ((i * 97 + g * 13) % 6000, Some(g))),
        )]);
        r.sync();
        r.clk.t += 20_000_000_000;
        for _ in 0..200 {
            r.pump();
            if r.shard.state().runs.is_empty() {
                break;
            }
        }
        check(&mut r);
    }
    r.apply(vec![Op::DelRange(ok(id, 4600), ok(id, 5990))]);
    check(&mut r);
    let s = r.shard.pile_stats().unwrap();
    assert!(s.range_cuts >= 1 && s.merges > 0, "{s:?}");
    crash_remount(&mut r);
    check(&mut r);
    drain(&mut r);
    check(&mut r);
}

/// adr 0815 am. 12: a range removal while the object's filing runs (small slices: many polls) drops that filing (its
/// built records hold the range's old values); the next filing skips the dead entries.
#[test]
fn a_range_cutoff_during_a_filing_aborts_it() {
    let env = env_cfg(64 << 20, |c| c.pile_file_slice = 20);
    let mut r = Rig::new(&env, 54);
    let id = 54u64;
    piled(&mut r, id, 20_000);
    // start the filing (a drain presses every piled object) and let it run a few slices
    r.shard.drain_runs();
    for _ in 0..40 {
        r.clk.t += 1_000_000;
        r.pump();
    }
    let s0 = r.shard.pile_stats().unwrap();
    assert!(
        s0.file_records > 0 && r.shard.pile_gauges().unwrap().2 > 0,
        "{s0:?}"
    );
    r.apply(vec![Op::DelRange(ok(id, 1000), ok(id, 19_800))]);
    let s1 = r.shard.pile_stats().unwrap();
    assert_eq!(s1.range_cuts, s0.range_cuts + 1, "{s1:?}");
    assert!(
        s1.aborted > s0.aborted,
        "the filing under way was dropped: {s1:?}"
    );
    check(&mut r);
    drain(&mut r);
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
}

/// Warm point reads of a piled object: every key has a newer version in the pile; the keys' pages are read once, then
/// each key is read again from the pile cache. Prints `PILEGET` (ns per key).
#[test]
#[ignore = "T4: benchmark: cargo test --release -p store --test it pile::pile_point_get_cost -- --ignored --nocapture"]
fn pile_point_get_cost() {
    let n: u64 = std::env::var("PILE_KEYS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2_000);
    let env = env(1 << 30);
    let mut r = Rig::new(&env, 61);
    let id = 61u64;
    piled(&mut r, id, n);
    // more pile runs: each round rewrites a quarter of the keys and spills (PILE_ROUNDS, default 1)
    let rounds: u64 = std::env::var("PILE_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    for g in 2..=rounds {
        let sub: Vec<u64> = (0..n).filter(|i| (i * 31 + g * 7) % 4 == 0).collect();
        for c in sub.chunks(64) {
            r.apply(vec![run(id, c.iter().map(|&i| (i, Some(g))))]);
            r.sync();
        }
        for _ in 0..2000 {
            r.clk.t += 1_000_000_000;
            r.pump();
            if r.shard.state().runs.is_empty() {
                break;
            }
        }
    }
    let keys: Vec<Vec<u8>> = (0..n).map(|i| ok(id, (i * 7919) % n)).collect();
    for k in &keys {
        assert!(r.get(k).is_some()); // warms the pile cache
    }
    let mut best = f64::MAX;
    for _ in 0..5 {
        let t0 = std::time::Instant::now();
        for k in &keys {
            std::hint::black_box(r.get(k));
        }
        best = best.min(t0.elapsed().as_secs_f64());
    }
    eprintln!(
        "PILEGET keys={n} runs={:?} {:.0} ns/key",
        r.shard.pile_gauges(),
        best * 1e9 / n as f64
    );
}

/// adr 0815 am. 3: a point read that misses a pile page names the pile token (`Shard::pile_missed`) and its page's
/// landing is reported as `Event::PileRead`, not as a wake of every op; the read then answers.
#[test]
fn a_pile_page_landing_wakes_its_readers_by_name() {
    use store::shard::Event;
    let env = env(64 << 20);
    let mut r = Rig::new(&env, 71);
    let id = 71u64;
    piled(&mut r, id, 600);
    crash_remount(&mut r); // cold pile cache
    let k = ok(id, 77);
    let want = r.model.get(&k).cloned();
    let mut out = Vec::new();
    r.shard.miss_log_clear();
    match r.shard.get(&k, &mut out) {
        Err(store::error::StoreError::Miss) => {}
        other => panic!("a cold pile page misses: {other:?}"),
    }
    assert!(r.shard.pile_missed(), "the miss names the pile token");
    let mut landed = false;
    for _ in 0..100_000 {
        let mut ev = Vec::new();
        r.clk.t += 10_000;
        r.shard.poll(r.clk.t, &mut ev);
        if ev.iter().any(|e| matches!(e, Event::PileRead)) {
            landed = true;
            break;
        }
    }
    assert!(landed, "the page's landing is reported as PileRead");
    out.clear();
    r.shard.miss_log_clear();
    // the bloom page may land before the data page: at most a few named rounds
    for _ in 0..8 {
        match r.shard.get(&k, &mut out) {
            Ok(found) => {
                assert_eq!(found.then(|| out.clone()), want);
                return;
            }
            Err(store::error::StoreError::Miss) => {
                assert!(r.shard.pile_missed());
                for _ in 0..100_000 {
                    let mut ev = Vec::new();
                    r.clk.t += 10_000;
                    r.shard.poll(r.clk.t, &mut ev);
                    if ev.iter().any(|e| matches!(e, Event::PileRead)) {
                        break;
                    }
                }
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    panic!("the read never answered");
}

/// Write cost of a pile store (adr 0815 am. 4): random 64-key batches of 256-byte values into two objects, production
/// run budget (16 MiB); `PILE_FAN` / `PILE_MAX` set the pile run compaction fan and run limit (default 16 / 48 here). Prints
/// `PILEWRITE` (us per key, compacted entries per key).
#[test]
#[ignore = "T4: benchmark: cargo test --release -p store --test it pile::pile_write_cost -- --ignored --nocapture"]
fn pile_write_cost() {
    let var = |k: &str, d: u64| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let (fan, max, keys) = (
        var("PILE_FAN", 16),
        var("PILE_MAX", 48),
        var("PILE_KEYS", 400_000),
    );
    OMAP_PILE.set(true);
    let cfg = ShardCfg {
        cache_pages: 4096,
        dirty_soft_pages: 2048,
        dirty_hard_pages: 6144,
        run_soft_bytes: 16 << 20,
        pile_budget_bytes: 1 << 30,
        pile_run_fan: fan as usize,
        pile_run_max: max as usize,
        ..Default::default()
    };
    let env = make_env(4096, 16384, 1, cfg);
    OMAP_PILE.set(false);
    let mut r = Rig::new(&env, 81);
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let big = |i: u64, g: u64| {
        let mut v = vec![0u8];
        v.extend_from_slice(format!("v{i}-{g}-{:x<250}", "").as_bytes());
        v
    };
    let t0 = std::time::Instant::now();
    for b in 0..keys / 64 {
        let id = 81 + (b & 1);
        let m: BTreeMap<Vec<u8>, Vec<u8>> = (0..64)
            .map(|_| {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let i = rng % 1_000_000;
                (ok(id, i), big(i, b))
            })
            .collect();
        let mut rb = RunBuilder::default();
        for (k, v) in &m {
            rb.push(k, &[], v, &[]);
        }
        r.apply(vec![Op::RunPut(rb.finish(oid(id)).expect("run"))]);
        if b % 64 == 63 {
            r.sync();
        }
    }
    r.sync();
    let dt = t0.elapsed().as_secs_f64();
    let st = &r.shard.stats;
    eprintln!(
        "PILEWRITE fan={fan} max={max} keys={keys} {:.2} us/key compacted/key={:.2} compactions={} spills={:?}",
        dt * 1e6 / keys as f64,
        st.run_compacted_ents as f64 / keys as f64,
        st.run_compactions,
        r.shard.pile_stats().map(|s| s.spills)
    );
}

/// A big object (about 1300 keys, 30 batches) and a small one (8 keys), spilled while a client keeps reading (100 ms
/// steps): both piled, nothing filed.
fn piled_big_and_small(r: &mut Rig, big: u64, small: u64) {
    for g in 0..30u64 {
        let ents: Vec<(u64, Option<u64>)> = (0..64)
            .map(|i| ((i * 31 + g * 67) % 2000, Some(g)))
            .collect();
        r.apply(vec![run(big, ents)]);
        r.sync();
    }
    r.apply(vec![run(small, (0..8).map(|i| (i, Some(0))))]);
    r.sync();
    let probe = ok(big, 1);
    for _ in 0..600 {
        if r.shard.state().runs.is_empty() {
            break;
        }
        reading(r, &probe, 1);
    }
    assert!(r.shard.state().runs.is_empty(), "the runs spilled");
    reading(r, &probe, 30);
    let s = r.shard.pile_stats().unwrap();
    assert_eq!(
        (s.filings, s.idle_filings),
        (0, 0),
        "no filing while a client reads: {s:?}"
    );
    assert_eq!(r.shard.pile_gauges().unwrap().2, 2, "both objects piled");
}

/// `rounds` steps of 100 ms, each with a client point read.
fn reading(r: &mut Rig, key: &[u8], rounds: usize) {
    for _ in 0..rounds {
        r.clk.t += 100_000_000;
        let _ = r.get(key);
        r.pump();
    }
}

/// adr 0815 am. 4: once no client txn or read came for 500 ms, an idle shard files the piled objects below the budget
/// that hold at least 1/64 of it (the big one), not the small one; reads, scans and a crash remount agree with the model.
#[test]
fn an_idle_shard_files_objects_worth_it_below_the_budget() {
    let env = env(2 << 20);
    let mut r = Rig::new(&env, 21);
    piled_big_and_small(&mut r, 31, 32);
    for _ in 0..400 {
        r.clk.t += 100_000_000;
        r.pump();
        if r.shard.pile_gauges().unwrap().2 == 1 {
            break;
        }
    }
    for _ in 0..50 {
        r.clk.t += 100_000_000;
        r.pump();
    }
    let s = r.shard.pile_stats().unwrap();
    assert_eq!((s.filings, s.idle_filings), (1, 1), "{s:?}");
    assert!(s.filed_ents > 1000, "the big object: {s:?}");
    assert_eq!(
        r.shard.pile_gauges().unwrap().2,
        1,
        "the small object stays piled"
    );
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
}

/// `ShardCfg::pile_idle_file = false`: a quiet shard below the budget files nothing (adr 0815 am. 4).
#[test]
fn idle_filing_can_be_turned_off() {
    let env = env_cfg(2 << 20, |c| c.pile_idle_file = false);
    let mut r = Rig::new(&env, 22);
    piled_big_and_small(&mut r, 31, 32);
    for _ in 0..100 {
        r.clk.t += 100_000_000;
        r.pump();
    }
    let s = r.shard.pile_stats().unwrap();
    assert_eq!((s.filings, s.idle_filings), (0, 0), "{s:?}");
    assert_eq!(r.shard.pile_gauges().unwrap().2, 2);
    check(&mut r);
}

/// A filed object (`id`, keys `0..n` at generation 0 in the tree) whose removals of keys `0..rm` and new versions of keys
/// `rm..rm + puts` are spilled: one piled object holding `rm + puts` waiting entries. Idle filing off and a budget far
/// above: neither files it.
fn piled_removals(r: &mut Rig, id: u64, n: u64, rm: u64, puts: u64) {
    for c in 0..n.div_ceil(64) {
        r.apply(vec![run(
            id,
            (c * 64..(c * 64 + 64).min(n)).map(|i| (i, Some(0))),
        )]);
        r.sync();
    }
    drain(r);
    let ents: Vec<(u64, Option<u64>)> = (0..rm)
        .map(|i| (i, None))
        .chain((rm..rm + puts).map(|i| (i, Some(1))))
        .collect();
    for c in ents.chunks(64) {
        r.apply(vec![run(id, c.iter().copied())]);
        r.sync();
    }
    for _ in 0..10_000 {
        r.clk.t += 1_000_000_000;
        r.pump();
        let s = r.shard.pile_stats().unwrap();
        if r.shard.state().runs.is_empty() && s.merges_started == s.merges {
            break;
        }
    }
    assert!(r.shard.state().runs.is_empty(), "the runs spilled");
    assert_eq!(r.shard.pile_gauges().unwrap().2, 1, "the object is piled");
}

/// A full listing of object `id` (1,000-entry pages, misses pumped) equals the model; returns the pile removals it walked.
fn listing_removals(r: &mut Rig, id: u64) -> u64 {
    let (a, b) = (omap_key(id, b""), omap_key(id + 1, b""));
    let want = r.model_range(&a, &b);
    let s0 = r.shard.pile_stats().unwrap().scan_pile_removals;
    assert_eq!(listing_scan(r, &a, &b, 1000), want, "listing");
    r.shard.pile_stats().unwrap().scan_pile_removals - s0
}

/// Pump (1 ms steps) until the pile holds no waiting object, at most `polls` times.
fn filed_within(r: &mut Rig, polls: usize) -> bool {
    for _ in 0..polls {
        if r.shard.pile_gauges().unwrap().2 == 0 {
            return true;
        }
        r.clk.t += 1_000_000;
        r.pump();
    }
    r.shard.pile_gauges().unwrap().2 == 0
}

/// adr 0815 am. 23: a piled object below the budget and the idle share keeps its removals in the pile, and every listing
/// walks them again (the tree still holds the keys). Once the listings walked as many of its removals as it has waiting
/// entries, it is queued for filing: the tree drops the keys and the next listing walks none. Fewer walked removals queue
/// nothing; a spill of the object restarts the count; an object with a run in RAM is not queued; with `pile_scan_file`
/// off the object stays piled. Listings, point reads and a remount agree with the model.
#[test]
fn listings_that_keep_walking_removals_file_the_object() {
    let cfg = |on: bool| {
        env_cfg(64 << 20, move |c| {
            c.pile_idle_file = false;
            c.pile_scan_file = on;
        })
    };
    // 5,000 removals of 6,000 filed keys: the first listing walks all of them, as many as are waiting
    let env = cfg(true);
    let mut r = Rig::new(&env, 61);
    piled_removals(&mut r, 61, 6000, 5000, 0);
    let f0 = r.shard.pile_stats().unwrap().filings;
    assert!(listing_removals(&mut r, 61) >= 5000);
    assert!(filed_within(&mut r, 20_000), "{:?}", r.shard.pile_stats());
    let s = r.shard.pile_stats().unwrap();
    assert_eq!((s.scan_filings_queued, s.filings - f0), (1, 1), "{s:?}");
    assert_eq!(
        listing_removals(&mut r, 61),
        0,
        "filed: nothing left to walk"
    );
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);

    // 1,000 removals and 5,000 new versions: 6,000 waiting entries, a listing walks 1,000 removals (the window holding
    // the last removals and the first new versions returns entries: its removals may not count); queued only once the
    // listings walked at least 6,000, and never by the first
    let queued_after = |r: &mut Rig, id: u64, max: u32| -> (u32, u64) {
        let f0 = r.shard.pile_stats().unwrap().filings;
        let q0 = r.shard.pile_stats().unwrap().scan_filings_queued;
        let (mut walked, mut passes) = (0u64, 0u32);
        while r.shard.pile_stats().unwrap().scan_filings_queued == q0 {
            passes += 1;
            assert!(passes <= max, "not queued: {:?}", r.shard.pile_stats());
            let w = listing_removals(r, id);
            assert!(w >= 1000, "pass {passes}: {w}");
            walked += w;
            if r.shard.pile_stats().unwrap().scan_filings_queued == q0 {
                assert!(!filed_within(r, 200), "pass {passes}: filed unqueued");
                assert_eq!(r.shard.pile_stats().unwrap().filings, f0);
            }
        }
        (passes, walked)
    };
    let env = cfg(true);
    let mut r = Rig::new(&env, 62);
    piled_removals(&mut r, 62, 6000, 1000, 5000);
    let (passes, walked) = queued_after(&mut r, 62, 12);
    assert!(
        passes >= 2 && walked >= 6000,
        "passes {passes}, walked {walked}"
    );
    assert!(filed_within(&mut r, 20_000), "{:?}", r.shard.pile_stats());
    assert_eq!(r.shard.pile_stats().unwrap().scan_filings_queued, 1);
    check(&mut r);

    // a spill of the object (it was written) restarts the count: four listings, a spill, then four listings queue
    // nothing yet (eight would have)
    let env = cfg(true);
    let mut r = Rig::new(&env, 65);
    piled_removals(&mut r, 65, 6000, 1000, 5000);
    for _ in 0..4 {
        assert!(listing_removals(&mut r, 65) >= 1000);
    }
    r.apply(vec![run(65, [(7000, Some(2))])]);
    r.sync();
    for _ in 0..2000 {
        r.clk.t += 1_000_000_000;
        r.pump();
        if r.shard.state().runs.is_empty() {
            break;
        }
    }
    assert!(r.shard.state().runs.is_empty(), "spilled");
    for _ in 0..4 {
        assert!(listing_removals(&mut r, 65) >= 1000);
    }
    assert_eq!(r.shard.pile_stats().unwrap().scan_filings_queued, 0);
    let (_, walked) = queued_after(&mut r, 65, 12);
    assert!(walked >= 2000, "walked {walked} after the restart");
    assert!(filed_within(&mut r, 20_000), "{:?}", r.shard.pile_stats());
    check(&mut r);

    // being written (a run of the object in RAM): a filing would rewrite the leaves the next writes pile up again (am. 17),
    // the listings queue nothing
    let env = cfg(true);
    let mut r = Rig::new(&env, 64);
    piled_removals(&mut r, 64, 6000, 5000, 0);
    r.apply(vec![run(64, [(7000, Some(2))])]);
    r.sync();
    for _ in 0..3 {
        assert!(listing_removals(&mut r, 64) >= 5000);
    }
    assert!(!r.shard.state().runs.is_empty(), "the run stayed in RAM");
    assert_eq!(r.shard.pile_stats().unwrap().scan_filings_queued, 0);
    check(&mut r);

    // off: every listing walks the removals again, nothing is filed
    let env = cfg(false);
    let mut r = Rig::new(&env, 63);
    piled_removals(&mut r, 63, 6000, 5000, 0);
    let f0 = r.shard.pile_stats().unwrap().filings;
    for _ in 0..3 {
        assert!(listing_removals(&mut r, 63) >= 5000);
        assert!(!filed_within(&mut r, 200));
    }
    let s = r.shard.pile_stats().unwrap();
    assert_eq!((s.scan_filings_queued, s.filings - f0), (0, 0), "{s:?}");
    check(&mut r);
}

/// adr 0815 am. 4: the last spill of a load may come only once the client stopped (the idle spill of the shard's runs);
/// the idle filing that follows waits for that spill to be durable, then files the big object.
#[test]
fn an_idle_filing_after_an_idle_spill_files() {
    let env = env_cfg(2 << 20, |c| c.ckpt_interval_ns = 200_000_000);
    let mut r = Rig::new(&env, 23);
    piled_big_and_small(&mut r, 31, 32);
    // one more batch of the big object stays in the shard's runs: no client comes after it
    r.apply(vec![run(31, (0..64).map(|i| (i * 7 % 2000, Some(99))))]);
    let spills = r.shard.pile_stats().unwrap().spills;
    for _ in 0..400 {
        r.clk.t += 100_000_000;
        r.pump();
        if r.shard.pile_gauges().unwrap().2 == 1 {
            break;
        }
    }
    for _ in 0..50 {
        r.clk.t += 100_000_000;
        r.pump();
    }
    let s = r.shard.pile_stats().unwrap();
    assert!(s.spills > spills, "the idle spill: {s:?}");
    assert_eq!(s.filings, 1, "{s:?}");
    assert_eq!(
        r.shard.pile_gauges().unwrap().2,
        1,
        "the small object stays piled"
    );
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
}

/// adr 0815 am. 4: a shard that nothing else wakes (no deallocate turn, checkpoint persisted) still sees its idle period
/// end and files: the idle bookkeeping runs on every poll, before its quiescent return. Afterwards the shard is quiet
/// again (no poll loop over a filing that never starts).
#[test]
fn a_quiescent_shard_still_files_when_idle() {
    let env = env_cfg(2 << 20, |c| c.trim = false);
    let mut r = Rig::new(&env, 24);
    piled_big_and_small(&mut r, 31, 32);
    for _ in 0..100 {
        r.clk.t += 100_000_000;
        r.pump();
    }
    let s = r.shard.pile_stats().unwrap();
    assert_eq!((s.filings, s.idle_filings), (1, 1), "{s:?}");
    assert!(s.filed_ents > 1000, "the big object: {s:?}");
    assert_eq!(
        r.shard.pile_gauges().unwrap().2,
        1,
        "the small object stays piled"
    );
    assert!(r.shard.quiet(), "nothing left to drive");
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
}

/// Pump with the clock past the idle mark until the shard has submitted `spills` spills (adr 0815 am. 10 helpers).
fn spill_until(r: &mut Rig, spills: u64) {
    for _ in 0..100_000 {
        if r.shard.pile_stats().unwrap().spills >= spills {
            return;
        }
        r.clk.t += 1_000_000;
        r.pump();
    }
    panic!("no spill: {:?}", r.shard.pile_stats());
}

/// Pump until a spill build took at least `slices` slices in all, none submitted yet.
fn building(r: &mut Rig, slices: u64) {
    for _ in 0..100_000 {
        let s = r.shard.pile_stats().unwrap();
        assert_eq!(s.spills, 0, "the spill ended before the check: {s:?}");
        if s.spill_slices >= slices {
            return;
        }
        r.clk.t += 1_000_000;
        r.pump();
    }
    panic!("no spill build: {:?}", r.shard.pile_stats());
}

/// 400 keys of each of `ids` in 20 runs each, then the clock past the idle mark (the spill starts at the next poll).
fn runs_of(r: &mut Rig, ids: &[u64]) {
    for g in 0..20u64 {
        for &id in ids {
            r.apply(vec![run(
                id,
                (0..64).map(|i| ((i * 7 + g * 5) % 400, Some(g))),
            )]);
        }
    }
    r.sync();
    r.clk.t += 20_000_000_000;
}

/// adr 0815 am. 10: a spill is built over several polls (`pile_spill_slice` entries each); runs logged between its
/// slices are newer than its cutoff and stay in RAM, newer than the pile run it submits.
#[test]
fn a_sliced_spill_builds_over_polls_with_runs_between_slices() {
    let env = env_cfg(64 << 20, |c| c.pile_spill_slice = 16);
    let mut r = Rig::new(&env, 4);
    runs_of(&mut r, &[51, 52, 53]);
    building(&mut r, 3);
    for g in 100..110u64 {
        r.apply(vec![run(51, (0..8).map(|i| (i * 31 % 400, Some(g))))]);
        r.pump();
    }
    spill_until(&mut r, 1);
    let s = r.shard.pile_stats().unwrap();
    assert!(
        s.spill_slices >= 3 * 400 / 16 && s.spill_aborts == 0,
        "{s:?}"
    );
    assert!(!r.shard.state().runs.is_empty(), "the newer runs stay");
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
    drain(&mut r);
    check(&mut r);
}

/// adr 0815 am. 10: a tree op on a key the spill under way may have built (an object not piled yet: the write gate
/// admits it, and it kills the key's run entries) aborts the build, which then starts again without the killed entries:
/// the tree value stays visible. A build that went on would file the older run value above the tree.
#[test]
fn a_tree_op_during_a_sliced_spill_aborts_and_rebuilds_it() {
    let env = env_cfg(64 << 20, |c| c.pile_spill_slice = 16);
    let mut r = Rig::new(&env, 5);
    let id = 61u64;
    runs_of(&mut r, &[id]);
    building(&mut r, 3);
    // keys 0 and 7 sort first: built already
    r.apply(vec![Op::Put(ok(id, 0), val(0, 777)), Op::Del(ok(id, 7))]);
    spill_until(&mut r, 1);
    assert_eq!(r.get(&ok(id, 0)), Some(val(0, 777)));
    assert_eq!(r.get(&ok(id, 7)), None);
    let s = r.shard.pile_stats().unwrap();
    assert!(s.spill_aborts >= 1, "{s:?}");
    check(&mut r);
    crash_remount(&mut r);
    assert_eq!(r.get(&ok(id, 0)), Some(val(0, 777)));
    check(&mut r);
    drain(&mut r);
    check(&mut r);
}

/// adr 0815 am. 10: after `SPILL_ABORTS_MAX` (4) aborted builds in a row the next spill is built in one step, so tree
/// ops that keep killing run entries cannot starve the spills; `pile_spill_slice` 0 always builds in one step.
#[test]
fn aborted_sliced_spills_fall_back_to_one_step() {
    let env = env_cfg(64 << 20, |c| c.pile_spill_slice = 16);
    let mut r = Rig::new(&env, 6);
    let id = 71u64;
    runs_of(&mut r, &[id]);
    for k in 0..4u64 {
        let s0 = r.shard.pile_stats().unwrap().spill_slices;
        building(&mut r, s0 + 2);
        r.apply(vec![Op::Put(ok(id, 7 * k), val(7 * k, 900 + k))]);
        r.pump();
        assert_eq!(r.shard.pile_stats().unwrap().spill_aborts, k + 1);
    }
    let s0 = r.shard.pile_stats().unwrap().spill_slices;
    spill_until(&mut r, 1);
    let s = r.shard.pile_stats().unwrap();
    assert_eq!((s.spill_aborts, s.spill_slices - s0), (4, 1), "{s:?}");
    check(&mut r);

    let env = env_cfg(64 << 20, |c| c.pile_spill_slice = 0);
    let mut r = Rig::new(&env, 7);
    runs_of(&mut r, &[72]);
    spill_until(&mut r, 1);
    let s = r.shard.pile_stats().unwrap();
    assert_eq!(
        (s.spills, s.spill_slices, s.spill_aborts),
        (1, 1, 0),
        "{s:?}"
    );
    check(&mut r);
}

/// adr 0815 am. 11: with `pile_file_slice` a filing record holds at most that many entries and a poll submits at most
/// one; objects are still filed whole (their cutoff with the last record) and reads stay exact, also after a crash in
/// the middle of a filing.
#[test]
fn filing_slices_bound_records_per_poll_and_still_file_whole_objects() {
    let env = env_cfg(16 << 10, |c| c.pile_file_slice = 50);
    let mut r = Rig::new(&env, 8);
    runs_of(&mut r, &[81, 82]);
    spill_until(&mut r, 1);
    // the pile is over its budget: filing goes, one record per poll at most
    let mut prev = r.shard.pile_stats().unwrap().file_records;
    for _ in 0..20_000 {
        r.clk.t += 1_000_000;
        r.pump();
        let s = r.shard.pile_stats().unwrap();
        assert!(s.file_records <= prev + 1, "{prev} -> {}", s.file_records);
        prev = s.file_records;
        if s.file_records >= 6 {
            break;
        }
    }
    let s = r.shard.pile_stats().unwrap();
    assert!(s.file_records >= 6, "{s:?}");
    assert!(s.filed_ents <= s.file_records * 50, "{s:?}");
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
    drain(&mut r);
    check(&mut r);
    let s = r.shard.pile_stats().unwrap();
    assert!(s.filed_ents <= s.file_records * 50, "{s:?}");
}

/// A filing whose live entries end exactly at a slice boundary ends with a record that holds only the object's cutoff
/// (`Y C`, nothing left to file): that cutoff must reach the log. Object 91 (100 keys, filing slice 50) is filed while
/// object 92 of the same pile run stays piled (the run is not freed); 91 then takes tree-path writes (an overwrite and
/// a removal). After a crash and remount the pile sections of 91 must stay dead under its cutoff: reads, a scan and a
/// drain agree with the model (no older pile value comes back over the tree).
#[test]
fn a_filing_ending_on_a_slice_boundary_logs_its_cutoff() {
    let env = env_cfg(64 << 20, |c| {
        c.pile_file_slice = 50;
        c.pile_idle_file = false;
        c.pile_scan_file = false;
    });
    let mut r = Rig::new(&env, 91);
    r.apply(vec![run(91, (0..100).map(|i| (i, Some(1))))]);
    r.apply(vec![run(92, (0..10).map(|i| (i, Some(1))))]);
    r.sync();
    r.clk.t += 20_000_000_000;
    spill_until(&mut r, 1);
    assert!(r.shard.pile_live(oid(91)) && r.shard.pile_live(oid(92)));
    let s0 = r.shard.pile_stats().unwrap();
    r.shard.pile_press(oid(91));
    for _ in 0..100_000 {
        if !r.shard.pile_live(oid(91)) {
            break;
        }
        r.clk.t += 1_000_000;
        r.pump();
    }
    assert!(!r.shard.pile_live(oid(91)), "object 91 never filed");
    assert!(r.shard.pile_live(oid(92)), "object 92 must stay piled");
    let s = r.shard.pile_stats().unwrap();
    assert_eq!(s.filed_ents - s0.filed_ents, 100, "{s:?}");
    // tree-path writes of the filed object: an overwrite and a removal
    r.apply(vec![Op::Put(ok(91, 5), val(5, 9)), Op::Del(ok(91, 6))]);
    r.sync();
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
    drain(&mut r);
    check(&mut r);
}

/// A spill built over many polls takes every run up to its cutoff; a compaction during the build must not merge a run
/// at or below the cutoff with newer ones (the merged run's order lsn is its newest part, so the build would skip it
/// while the replayed spill record still drops the older run). Object 59 holds one run inside the cutoff; a second run
/// of the same tier arrives while object 51 (built first, 200 keys, slice 8) is built. After the spill record is durable,
/// a crash and remount must keep every key of 59 (reads, scan, drain agree with the model).
#[test]
fn a_compaction_during_a_sliced_spill_keeps_its_runs_in_the_spill() {
    let env = env_cfg(64 << 20, |c| {
        c.pile_spill_slice = 8;
        c.pile_run_fan = 2;
        c.pile_idle_file = false;
        c.pile_scan_file = false;
    });
    let mut r = Rig::new(&env, 59);
    r.apply(vec![run(51, (0..200).map(|i| (i, Some(1))))]);
    r.apply(vec![run(59, [(1, Some(1))])]);
    r.sync();
    r.clk.t += 20_000_000_000;
    building(&mut r, 2);
    // a run of 59 newer than the cutoff, the tier of its older run: a compaction may pair them
    r.apply(vec![run(59, [(2, Some(1))])]);
    r.sync();
    spill_until(&mut r, 1);
    // the spill record durable, no second spill (no idle mark crossed)
    for _ in 0..200 {
        r.clk.t += 100_000;
        r.pump();
    }
    assert_eq!(r.shard.pile_stats().unwrap().spills, 1);
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
    drain(&mut r);
    check(&mut r);
}

/// A sliding-window object (each batch puts new keys and removes the oldest, as a dirfrag commit does), its batches
/// spilled and merged, never filed after `filed_first` (the first keys filed into the tree first). With `big_base` its
/// first keys share one larger spill with two other objects (as the populate run of omap-real dirfrag; whether a merge
/// of the batch runs reads it depends on the run counts). With `spread` the first keys are every 100th key and the batch
/// keys fall between them (as hashed dentry names do), so an older run's fences cover every batch key and only its chunk
/// blooms can rule it out. Returns the pile entries and removals a full listing walked, and the pile counters.
fn sliding_window(
    drop_removals: bool,
    filed_first: bool,
    big_base: bool,
    spread: bool,
) -> (u64, u64, store::pile::Stats) {
    use store::tree::{ScanCursor, ScanStatus};
    let env = env_cfg(64 << 20, |c| {
        c.pile_idle_file = false;
        // the listing measures what the merges left: a listing-queued filing (am. 23) must not file the object under it
        c.pile_scan_file = false;
        c.pile_merge_drop_removals = drop_removals;
        if spread {
            // merges stop at six runs: the four newest are merged, the base run stays older than every merge
            c.pile_merge_runs = 6;
        }
    });
    let mut r = Rig::new(&env, 53);
    let id = 53u64;
    let (live, batch, batches) = (256u64, 64u64, 40u64);
    // the key of the i-th put: the first `live` are the base keys
    let key = |i: u64| match (spread, i < live) {
        (false, _) => i,
        (true, true) => 100 * i,
        // scattered over the whole object (977 is coprime to 2,560): one merge's removals span many base-run chunks
        (true, false) => 10 * ((i - live) * 977 % 2_560) + 5,
    };
    r.apply(vec![run(id, (0..live).map(|i| (key(i), Some(1))))]);
    // with `spread`, 20,480 more keys of the object that stay (between the batch keys): its section of the base run spans
    // many chunks, so a merge walks its bloom pages window by window
    let extra = if spread { 8 * 2_560 } else { 0 };
    if spread {
        for d in [1u64, 2, 3, 4, 6, 7, 8, 9] {
            r.apply(vec![run(id, (0..2_560u64).map(|t| (10 * t + d, Some(1))))]);
        }
    }
    if big_base {
        for other in [52u64, 54] {
            for c in 0..4u64 {
                r.apply(vec![run(
                    other,
                    (c * 4_000..(c + 1) * 4_000).map(|i| (i, Some(1))),
                )]);
            }
        }
    }
    r.sync();
    if filed_first {
        drain(&mut r);
        assert!(r.shard.pile_stats().unwrap().filed_ents >= live);
        // a cold tree: the merges' lookups miss leaves and repeat their entry once the leaf landed
        crash_remount(&mut r);
    }
    let f0 = r.shard.pile_stats().unwrap().filings;
    for b in 0..batches {
        let (new, old) = (live + b * batch, b * batch);
        r.apply(vec![run(
            id,
            (new..new + batch)
                .map(|i| (key(i), Some(1)))
                .chain((old..old + batch).map(|i| (key(i), None))),
        )]);
        r.sync();
    }
    for _ in 0..10_000 {
        r.clk.t += 1_000_000_000;
        r.pump();
        let s = r.shard.pile_stats().unwrap();
        if r.shard.state().runs.is_empty() && s.merges_started == s.merges {
            break;
        }
    }
    let s0 = r.shard.pile_stats().unwrap();
    assert!(
        r.shard.state().runs.is_empty() && s0.merges_started == s0.merges,
        "every merge finished: {s0:?}"
    );
    assert_eq!(s0.filings, f0, "not filed since");
    assert!(s0.merges > 0, "{s0:?}");
    let (a, b) = (omap_key(id, b""), omap_key(id + 1, b""));
    let want = r.model_range(&a, &b);
    assert_eq!(want.len() as u64, live + extra);
    let mut cur = ScanCursor::new(&a, &b).omap_listing();
    let mut out = Vec::new();
    let mut misses = 0u32;
    loop {
        match r.shard.scan(&mut cur, 1 << 20, usize::MAX, &mut |k, v| {
            out.push((k.to_vec(), v.to_vec()))
        }) {
            Ok(ScanStatus::Done) => break,
            Ok(ScanStatus::More) => {}
            Err(store::error::StoreError::Miss) => {
                misses += 1;
                assert!(misses < 100_000, "scan never completed");
                r.pump();
            }
            Err(e) => panic!("scan failed: {e:?}"),
        }
    }
    assert_eq!(out, want);
    // point reads too (a removed key is absent), and again after a crash and remount
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
    let s = r.shard.pile_stats().unwrap();
    (
        s.scan_pile_ents - s0.scan_pile_ents,
        s.scan_pile_removals - s0.scan_pile_removals,
        s0,
    )
}

/// Without am. 21 a listing of a sliding-window object walks every removal its pile holds.
#[test]
fn a_listing_of_a_sliding_window_object_walks_its_pile_removals() {
    let (walked, removals, s) = sliding_window(false, false, false, false);
    eprintln!("walked {walked}, removals {removals}, merges {}", s.merges);
    assert!(
        s.merge_removals > 0 && s.merge_removals_dropped == 0,
        "{s:?}"
    );
    assert!(
        removals > 0 && walked >= removals + 256,
        "walked {walked}, removals {removals}"
    );
}

/// adr 0815 am. 21: a merge that reads an object's oldest live pile entries drops its removals of keys the tree lacks
/// (here every removal: the object never reached the tree): the listing walks its live keys only.
#[test]
fn merges_drop_the_removals_nothing_older_holds() {
    let (walked_off, removals_off, _) = sliding_window(false, false, false, false);
    let (walked, removals, s) = sliding_window(true, false, false, false);
    eprintln!(
        "off: walked {walked_off} removals {removals_off}; on: walked {walked} removals {removals}; {s:?}"
    );
    assert!(s.merge_removals_dropped > 0, "{s:?}");
    assert!(
        removals * 4 <= removals_off,
        "removals walked: {removals} against {removals_off}"
    );
    assert!(walked < walked_off);
}

/// adr 0815 am. 21: removals of keys the tree holds (filed before) stay; only those of keys that never reached the tree
/// leave. The listing, point reads and a remount agree with the model either way.
#[test]
fn merges_keep_the_removals_of_keys_the_tree_holds() {
    let (_, removals, s) = sliding_window(true, true, false, false);
    eprintln!("removals walked {removals}; {s:?}");
    assert!(
        s.merge_removals_dropped > 0,
        "the batch keys that never reached the tree: {s:?}"
    );
    // the 256 filed keys are all removed by the batches: their removals must still hide the tree's copies (the model
    // checks of `sliding_window` fail otherwise)
    assert!(s.merge_removals >= 1, "{s:?}");
}

/// adr 0815 am. 22: the object's first keys sit in a larger older run shared with two other objects (as the populate run
/// of omap-real dirfrag): its removals of keys put by the batches still leave (no older run may hold them, the tree lacks
/// them); those of its first keys stay hidden. Here the batch keys lie past the first keys, so the fences decide.
#[test]
fn merges_drop_removals_whose_keys_no_older_run_holds() {
    let (walked_off, removals_off, s_off) = sliding_window(false, false, true, false);
    let (walked, removals, s) = sliding_window(true, false, true, false);
    eprintln!(
        "off: walked {walked_off} removals {removals_off} (merges {}); on: walked {walked} removals {removals}, dropped {}, bloom waits {}",
        s_off.merges, s.merge_removals_dropped, s.merge_bloom_waits
    );
    assert!(s.merges > 0, "{s:?}");
    // 40 batches remove 2,560 keys: the first 256 (in the older run) must stay hidden, most others can leave
    assert!(s.merge_removals_dropped >= 1_000, "{s:?}");
    assert!(
        removals >= 1 && removals * 2 <= removals_off,
        "removals walked: {removals} against {removals_off}"
    );
    assert!(walked < walked_off);
}

/// adr 0815 am. 22, hashed names: the batch keys fall between the first keys, so the older run's fences cover every one
/// of them and only its chunk blooms can rule it out. The batch keys are scattered, so each merge reads the base run's
/// bloom pages in several windows; the batch keys' removals leave, the first keys' removals stay hidden (the model checks).
#[test]
fn merges_drop_removals_the_older_runs_blooms_rule_out() {
    let (_, removals_off, _) = sliding_window(false, false, true, true);
    let (_, removals, s) = sliding_window(true, false, true, true);
    eprintln!(
        "off: removals {removals_off}; on: removals {removals}, dropped {}, bloom waits {}",
        s.merge_removals_dropped, s.merge_bloom_waits
    );
    // several read-ahead windows over the base run's chunks of the object
    assert!(
        s.merge_bloom_waits > s.merges,
        "a merge read several windows: {s:?}"
    );
    assert!(s.merge_removals_dropped >= 1_000, "{s:?}");
    assert!(
        removals * 5 <= removals_off * 3,
        "removals walked: {removals} against {removals_off}"
    );
}

/// A filing that starts while a merge reads its object's oldest run and ends before the merge commits (adr 0815 am.
/// 20): its cutoff covers the merge output's section of the object, so a newer tree write of the object (no longer piled)
/// is not hidden by the merged older values, nor overwritten by a later filing of them.
#[test]
fn a_filing_that_ends_inside_a_merge_covers_the_merged_section() {
    let env = env_cfg(64 << 20, |c| {
        c.pile_idle_file = false;
        c.pile_merge_runs = 3;
    });
    let mut r = Rig::new(&env, 54);
    let (x, y) = (61u64, 62u64);
    // four pile runs: the oldest holds x (and y), the others y only; y is large so the merge takes many polls
    for g in 1..=4u64 {
        if g == 1 {
            r.apply(vec![run(x, (0..16u64).map(|i| (i, Some(1))))]);
        }
        for c in 0..6u64 {
            r.apply(vec![run(
                y,
                (c * 5_000..(c + 1) * 5_000).map(|i| (i, Some(g))),
            )]);
        }
        r.sync();
        for _ in 0..200 {
            if r.shard.pile_merging() {
                break;
            }
            r.clk.t += 1_000_000;
            r.pump();
        }
    }
    let mut steps = 0;
    while !r.shard.pile_merging() {
        r.clk.t += 1_000_000;
        r.pump();
        steps += 1;
        assert!(
            steps < 10_000,
            "no merge started: {:?}",
            r.shard.pile_stats()
        );
    }
    assert!(r.shard.pile_live(oid(x)));
    // x's filing starts now (it reads the merge's oldest input) and ends before the merge commits
    r.shard.pile_press(oid(x));
    let f0 = r.shard.pile_stats().unwrap().filings;
    let mut steps = 0;
    while r.shard.pile_live(oid(x)) {
        r.clk.t += 100_000;
        r.pump();
        steps += 1;
        assert!(steps < 100_000, "x never filed");
    }
    assert!(r.shard.pile_stats().unwrap().filings > f0);
    assert!(
        r.shard.pile_merging(),
        "the merge must still run: make y larger"
    );
    // a tree write of x (no longer piled) before the merge commits
    r.apply(vec![Op::Put(ok(x, 3), val(3, 99)), Op::Del(ok(x, 5))]);
    let mut steps = 0;
    while r.shard.pile_merging() {
        r.clk.t += 1_000_000;
        r.pump();
        steps += 1;
        assert!(steps < 100_000, "merge never committed");
    }
    assert_eq!(r.get(&ok(x, 3)), Some(val(3, 99)));
    assert_eq!(r.get(&ok(x, 5)), None);
    check(&mut r);
    drain(&mut r);
    check(&mut r);
    crash_remount(&mut r);
    check(&mut r);
}

/// adr 0815 am. 14: a cold listing of a piled object whose pile runs hold several chunks of it reads the object's next
/// chunks ahead of its windows (`pile_scan_ahead`): the same entries in far fewer miss rounds than one per chunk boundary.
#[test]
fn cold_overlay_listings_read_pile_chunks_ahead() {
    use store::tree::{ScanCursor, ScanStatus};
    let cold = |ahead: usize, end: Option<u64>| {
        let env = env_cfg(64 << 20, |c| {
            c.pile_scan_ahead = ahead;
            c.pile_idle_file = false;
        });
        let mut r = Rig::new(&env, 51);
        let id = 51u64;
        let n = 6000u64;
        // three generations of every key, only in the pile (never filed): the merges leave runs of several chunks each
        for g in 1..=3u64 {
            for c in 0..n.div_ceil(64) {
                r.apply(vec![run(
                    id,
                    (c * 64..(c * 64 + 64).min(n)).map(|i| (i, Some(g))),
                )]);
                r.sync();
            }
        }
        for _ in 0..10_000 {
            r.clk.t += 1_000_000_000;
            r.pump();
            if r.shard.state().runs.is_empty()
                && r.shard.pile_stats().unwrap().merges_started
                    == r.shard.pile_stats().unwrap().merges
            {
                break;
            }
        }
        assert!(r.shard.pile_gauges().unwrap().2 >= 1, "piled");
        assert_eq!(r.shard.pile_stats().unwrap().filings, 0, "never filed");
        let a = omap_key(id, b"");
        let b = end.map_or_else(|| omap_key(id + 1, b""), |e| ok(id, e));
        let want = r.model_range(&a, &b);
        crash_remount(&mut r);
        let t0 = r.clk.t;
        let mut cur = ScanCursor::new(&a, &b).with_readahead(8).omap_listing();
        let (mut out, mut misses) = (Vec::new(), 0u32);
        loop {
            match r.shard.scan(&mut cur, 1 << 20, usize::MAX, &mut |k, v| {
                out.push((k.to_vec(), v.to_vec()))
            }) {
                Ok(ScanStatus::Done) => break,
                Ok(ScanStatus::More) => {}
                Err(store::error::StoreError::Miss) => {
                    misses += 1;
                    assert!(misses < 100_000, "scan never completed");
                    r.pump();
                }
                Err(e) => panic!("scan failed: {e:?}"),
            }
        }
        assert_eq!(out, want, "ahead {ahead}");
        // simulated device time of the listing: overlapped reads land together
        let us = (r.clk.t - t0) / 1000;
        let s = r.shard.pile_stats().unwrap();
        eprintln!(
            "ahead {ahead}: {us} us, {misses} polls, {} chunks read ahead, {} pile reads, runs {:?}",
            s.scan_ahead,
            s.reads,
            r.shard.pile_gauges()
        );
        (us, s.scan_ahead)
    };
    let (slow, none) = cold(0, None);
    let (fast, read) = cold(8, None);
    assert_eq!(none, 0, "no read-ahead when off");
    assert!(read > 0, "chunks read ahead");
    assert!(
        fast * 3 <= slow * 2,
        "read-ahead: {fast} us, without: {slow} us"
    );
    // a listing that ends inside the window's chunks reads nothing ahead past its end
    let (_, past) = cold(8, Some(10));
    assert_eq!(past, 0, "no read-ahead past the end of the scan");
}

/// Mount cost of a run window of many small runs of a few hot objects (omap-real hot index on a pile store, adr 0815
/// am. 13: 1-2-key runs, compacted while logged, not spilled yet; a checkpoint, then one more record so the mount polls)
/// and of the polls that compact the replayed runs back under `run_max` (am. 15: one run per replayed batch). Prints
/// `REPLAY` per size (`REPLAY_RECS`, `REPLAY_OBJS`); the mount should grow linearly with the records.
#[test]
#[ignore = "T4: benchmark: cargo test --release -p store --test it pile::hot_run_replay_cost -- --ignored --nocapture"]
fn hot_run_replay_cost() {
    let sizes: Vec<u64> = std::env::var("REPLAY_RECS")
        .ok()
        .map(|v| v.split(',').filter_map(|x| x.parse().ok()).collect())
        .unwrap_or_else(|| vec![2000, 4000, 8000]);
    for n in sizes {
        OMAP_PILE.set(true);
        let env = make_env(
            1024,
            32768,
            1,
            ShardCfg {
                cache_pages: 512,
                dirty_soft_pages: 96,
                dirty_hard_pages: 800,
                run_soft_bytes: 1 << 30,
                pile_budget_bytes: 1 << 30,
                pile_idle_file: false,
                ..Default::default()
            },
        );
        OMAP_PILE.set(false);
        let objs: u64 = std::env::var("REPLAY_OBJS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4);
        let mut r = Rig::new(&env, 61);
        let mut rng = 0x1234_5678_9abc_def1u64;
        for i in 0..n {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let id = 61 + rng % objs;
            let k = (rng >> 8) % 100_000;
            let ents: Vec<(u64, Option<u64>)> = if rng >> 60 == 0 {
                vec![(k, Some(i)), (k + 1, Some(i))]
            } else {
                vec![(k, Some(i))]
            };
            r.apply(vec![run(id, ents)]);
            if i % 8 == 7 {
                r.pump();
            }
        }
        r.sync();
        // as the lab's exit checkpoint: the run window stays open below it, and a few records land after it (the mount then
        // runs its foreground checkpoint, polling)
        r.checkpoint();
        r.apply(vec![run(61, [(0, Some(n))])]);
        r.sync();
        let runs = r.shard.state().runs.n_runs();
        let img = r.disk.crash_image(CrashPolicy::DROP_ALL);
        r.disk = SimDisk::from_image(&img, r.env.sim.clone());
        let t0 = std::time::Instant::now();
        let (shard, stats) = mount(&r.env, &r.disk, &mut r.clk).unwrap();
        let dt = t0.elapsed();
        let mounted = shard.state().runs.n_runs();
        r.shard = shard;
        r.submitted = 0;
        r.acked = 0;
        // then polls until every object is back under its run cap
        let t1 = std::time::Instant::now();
        let mut polls = 0u32;
        while r.shard.state().runs.n_runs() > objs as usize * 24 && polls < 1_000_000 {
            r.clk.t += 1_000_000;
            r.pump();
            polls += 1;
        }
        let dt1 = t1.elapsed();
        eprintln!(
            "REPLAY recs={n} objs={objs} runs_before={runs} txns={} run_txns={} runs_mounted={mounted} mount {:.1} ms, \
             settle {:.1} ms in {polls} polls to {} runs",
            stats.txns,
            stats.run_txns,
            dt.as_secs_f64() * 1e3,
            dt1.as_secs_f64() * 1e3,
            r.shard.state().runs.n_runs()
        );
    }
}

/// adr 0815 am. 18: an overlay scan window keeps the chunks it decoded in its cursor, so a cold listing progresses even
/// when every retry finds the shared chunk memo emptied (other scans' chunks evicted this one's): exact, bounded.
#[test]
fn a_cold_listing_progresses_whatever_the_memo_keeps() {
    use store::tree::{ScanCursor, ScanStatus};
    let env = env_cfg(64 << 20, |c| {
        c.pile_idle_file = false;
        c.pile_scan_ahead = 0;
    });
    let mut r = Rig::new(&env, 53);
    let id = 53u64;
    let n = 6000u64;
    for g in 1..=3u64 {
        for c in 0..n.div_ceil(64) {
            r.apply(vec![run(
                id,
                (c * 64..(c * 64 + 64).min(n)).map(|i| (i, Some(g))),
            )]);
            r.sync();
        }
    }
    for _ in 0..10_000 {
        r.clk.t += 1_000_000_000;
        r.pump();
        let s = r.shard.pile_stats().unwrap();
        if r.shard.state().runs.is_empty() && s.merges_started == s.merges {
            break;
        }
    }
    assert!(
        r.shard.pile_gauges().unwrap().0 >= 2,
        "two pile runs or more"
    );
    let (a, b) = (omap_key(id, b""), omap_key(id + 1, b""));
    let want = r.model_range(&a, &b);
    crash_remount(&mut r);
    let mut cur = ScanCursor::new(&a, &b).with_readahead(8).omap_listing();
    let mut out = Vec::new();
    let mut misses = 0u32;
    loop {
        match r.shard.scan(&mut cur, 1 << 20, usize::MAX, &mut |k, v| {
            out.push((k.to_vec(), v.to_vec()))
        }) {
            Ok(ScanStatus::Done) => break,
            Ok(ScanStatus::More) => {}
            Err(store::error::StoreError::Miss) => {
                misses += 1;
                assert!(
                    misses < 2_000,
                    "no progress: {misses} misses, {} entries",
                    out.len()
                );
                r.shard.pile_forget_decoded();
                r.pump();
            }
            Err(e) => panic!("scan failed: {e:?}"),
        }
    }
    assert_eq!(out, want);
    assert!(cur.pile_pins.is_empty(), "the pins left with the scan");
}

/// adr 0815 am. 19: an overlay scan that misses pile chunks waits for the request of its last missing chunk (not for any
/// landed pile page of the shard); that request's landing is reported as `Event::PileChunk` with its block, and the scan
/// completes exactly.
#[test]
fn a_scan_waits_for_its_own_pile_request() {
    use store::dev::{BlockDev, Clock};
    use store::shard::Event;
    use store::tree::{ScanCursor, ScanStatus};
    let env = env_cfg(64 << 20, |c| {
        c.pile_idle_file = false;
        c.pile_scan_ahead = 0;
    });
    let mut r = Rig::new(&env, 54);
    let id = 54u64;
    let n = 6000u64;
    for g in 1..=3u64 {
        for c in 0..n.div_ceil(64) {
            r.apply(vec![run(
                id,
                (c * 64..(c * 64 + 64).min(n)).map(|i| (i, Some(g))),
            )]);
            r.sync();
        }
    }
    for _ in 0..10_000 {
        r.clk.t += 1_000_000_000;
        r.pump();
        let s = r.shard.pile_stats().unwrap();
        if r.shard.state().runs.is_empty() && s.merges_started == s.merges {
            break;
        }
    }
    let (a, b) = (omap_key(id, b""), omap_key(id + 1, b""));
    let want = r.model_range(&a, &b);
    crash_remount(&mut r);
    let mut cur = ScanCursor::new(&a, &b).with_readahead(8).omap_listing();
    let mut out = Vec::new();
    let (mut chunk_waits, mut delivered, mut named) = (0u32, 0u32, 0u32);
    for _ in 0..100_000 {
        r.shard.miss_log_clear();
        match r.shard.scan(&mut cur, 1 << 20, usize::MAX, &mut |k, v| {
            out.push((k.to_vec(), v.to_vec()))
        }) {
            Ok(ScanStatus::Done) => break,
            Ok(ScanStatus::More) => {}
            Err(store::error::StoreError::Miss) => {
                if let Some((d, c)) = r.shard.pile_scan_wait() {
                    chunk_waits += 1;
                    assert!(
                        !r.shard.pile_missed(),
                        "a scan's chunk miss names its request"
                    );
                    // the waited request lands and is named
                    let mut seen = false;
                    let mut kinds = Vec::new();
                    for _ in 0..10_000 {
                        let mut ev = Vec::new();
                        r.shard.poll(r.clk.t, &mut ev);
                        for e in &ev {
                            match e {
                                Event::PileChunk(x) => kinds.push(format!("chunk {x}")),
                                Event::Wake => kinds.push("wake".into()),
                                Event::PileRead => kinds.push("pileread".into()),
                                _ => {}
                            }
                        }
                        // named, or many landings in one poll: the wake of every operation (the bounded fallback)
                        let by_name = ev
                            .iter()
                            .any(|e| matches!(e, Event::PileChunk(x) if *x == d || *x == c));
                        named += u32::from(by_name);
                        seen |= by_name || ev.iter().any(|e| matches!(e, Event::Wake));
                        if seen {
                            break;
                        }
                        let h = r.shard.dev().next_deadline();
                        r.clk.idle(h);
                    }
                    assert!(seen, "the request {d}/{c} landed and was named: {kinds:?}");
                    delivered += 1;
                } else {
                    r.pump();
                }
            }
            Err(e) => panic!("scan failed: {e:?}"),
        }
    }
    assert_eq!(out, want);
    assert!(
        chunk_waits > 0 && delivered == chunk_waits,
        "{chunk_waits} waits, {delivered} delivered"
    );
    assert!(
        named > 0,
        "some waits were delivered by name: {named} of {chunk_waits}"
    );
    eprintln!("PILECHUNK {chunk_waits} waits, {named} by name");
}

/// Filing references (adr 0815 am. 26): objects 61 and 62 in three pile runs (three generations of puts and removals over
/// keys `0..300`, spilled at idle; idle filing off, a budget far above, no merges), a checkpoint after the spills, then
/// object 61 alone filed in slices of `pile_file_slice` entries. Returns the chunk extents of the pile runs and the WAL
/// payload bytes the filing logged.
fn filed_after_a_checkpoint(r: &mut Rig) -> (Vec<(u64, u64, u32)>, u64) {
    pile_gens(r, 3);
    r.sync();
    r.checkpoint();
    let ext = r.shard.pile_chunk_extents();
    assert!(!ext.is_empty(), "no pile run");
    let (wal0, recs0) = (
        r.shard.stats.wal_payload,
        r.shard.pile_stats().unwrap().file_records,
    );
    r.shard.pile_press(oid(61));
    for _ in 0..100_000 {
        if !r.shard.pile_live(oid(61)) {
            break;
        }
        r.clk.t += 1_000_000;
        r.pump();
    }
    assert!(!r.shard.pile_live(oid(61)), "object 61 never filed");
    assert!(r.shard.pile_live(oid(62)), "object 62 was filed too");
    r.sync();
    let recs = r.shard.pile_stats().unwrap().file_records - recs0;
    assert!(recs > 2, "{recs} filing records");
    (ext, r.shard.stats.wal_payload - wal0)
}

fn ref_env(slice: usize) -> Env {
    env_cfg(64 << 20, |c| {
        c.pile_idle_file = false;
        c.pile_file_slice = slice;
        c.pile_merge_runs = 64;
    })
}

/// Remount the crash image of `r` (in-flight writes dropped) and return the replay stats.
fn crash_remount_stats(r: &mut Rig) -> store::wal::ReplayStats {
    r.sync();
    let img = r.disk.crash_image(CrashPolicy::DROP_ALL);
    r.disk = SimDisk::from_image(&img, r.env.sim.clone());
    let (shard, stats) = mount(&r.env, &r.disk, &mut r.clk).unwrap();
    r.shard = shard;
    r.submitted = 0;
    r.acked = 0;
    stats
}

/// adr 0815 am. 26: filing records by reference replay from the pile chunks. A crash after a filing and before the next
/// checkpoint re-merges every slice (entry count and crc checked) and the tree holds the filed object; the records log a
/// fraction of the entries' bytes. A pile store formatted without references logs the entries and replays without pile
/// reads.
#[test]
fn filing_references_replay_from_the_pile_chunks() {
    let mut wal = [0u64; 2];
    for (i, copy) in [false, true].into_iter().enumerate() {
        PILE_FILE_COPY.set(copy);
        let env = ref_env(64);
        PILE_FILE_COPY.set(false);
        let mut r = Rig::new(&env, 61);
        wal[i] = filed_after_a_checkpoint(&mut r).1;
        check(&mut r);
        let stats = crash_remount_stats(&mut r);
        if copy {
            assert_eq!(stats.pile_refs, 0, "{stats:?}");
        } else {
            assert!(
                stats.pile_refs > 2 && stats.pile_ref_chunks > 0,
                "{stats:?}"
            );
            assert_eq!(r.shard.pile_stats().unwrap().replayed_refs, stats.pile_refs);
        }
        assert!(!r.shard.pile_live(oid(61)), "the filing came back unfiled");
        check(&mut r);
        drain(&mut r);
        check(&mut r);
    }
    assert!(
        wal[0] * 4 < wal[1],
        "WAL bytes of the filing: by reference {}, with the entries {}",
        wal[0],
        wal[1]
    );
}

/// adr 0815 am. 26: a damaged chunk of a pile run a replayed filing reference names fails the mount as corruption (the
/// run was durable before the filing, so it is never a torn tail to cut); the same image undamaged mounts.
#[test]
fn a_damaged_chunk_under_a_filing_reference_fails_the_mount() {
    let env = ref_env(64);
    let mut r = Rig::new(&env, 62);
    let (ext, _) = filed_after_a_checkpoint(&mut r);
    r.sync();
    let img = r.disk.crash_image(CrashPolicy::DROP_ALL);
    let (_, stats) = mount(
        &env,
        &SimDisk::from_image(&img, env.sim.clone()),
        &mut store::dev::SimClock::default(),
    )
    .expect("the undamaged image mounts");
    assert!(stats.pile_refs > 0, "{stats:?}");
    let lpb = u64::from(store::BLK as u32 / env.sim.lba_size);
    let mut bad = img.clone();
    for &(_, blk, nblk) in &ext {
        for b in 0..u64::from(nblk) {
            bad.corrupt((blk + b) * lpb, 100, 0x40);
        }
    }
    match mount(
        &env,
        &SimDisk::from_image(&bad, env.sim.clone()),
        &mut store::dev::SimClock::default(),
    ) {
        Err(store::StoreError::Corrupt(m)) => {
            assert!(m.contains("pile filing reference"), "{m}");
        }
        other => panic!(
            "mount over a damaged referenced chunk: {:?}",
            other.map(|(_, s)| s)
        ),
    }
}

/// adr 0815 am. 26: a filing of an object with a range cutoff logs the cutoff with its references; replay kills the same
/// entries (else the re-merge differs from the record and the mount fails).
#[test]
fn a_filing_reference_replays_its_range_cutoffs() {
    let env = ref_env(256);
    let mut r = Rig::new(&env, 63);
    let id = 63u64;
    piled(&mut r, id, 5000);
    r.apply(vec![Op::DelRange(ok(id, 100), ok(id, 4900))]);
    assert_eq!(r.shard.pile_stats().unwrap().range_cuts, 1);
    r.sync();
    r.checkpoint();
    r.shard.pile_press(oid(id));
    for _ in 0..100_000 {
        if !r.shard.pile_live(oid(id)) {
            break;
        }
        r.clk.t += 1_000_000;
        r.pump();
    }
    assert!(!r.shard.pile_live(oid(id)), "never filed");
    check(&mut r);
    let stats = crash_remount_stats(&mut r);
    assert!(stats.pile_refs > 0, "{stats:?}");
    assert_eq!(r.get(&ok(id, 2500)), None, "a killed entry came back");
    check(&mut r);
}

/// `gens` generations of puts and removals over keys `0..300` of objects 61 and 62, each spilled at idle (one pile run
/// per generation, or merged once four runs of a tier exist).
fn pile_gens(r: &mut Rig, gens: u64) {
    for g in 0..gens {
        pile_gen(r, g);
    }
}

/// Generation `g` of [`pile_gens`]: its puts and removals, spilled at idle as the `g + 1`-th spill.
fn pile_gen(r: &mut Rig, g: u64) {
    for &id in &[61u64, 62] {
        for c in 0..6u64 {
            r.apply(vec![run(
                id,
                (0..64u64).map(|i| {
                    let k = (i * 11 + c * 17 + g * 3) % 300;
                    (k, (!(k + g).is_multiple_of(5)).then_some(g * 10 + c))
                }),
            )]);
        }
    }
    r.sync();
    r.clk.t += 20_000_000_000;
    spill_until(r, g + 1);
}

/// Press object `id` and pump until it is filed.
fn file_now(r: &mut Rig, id: u64) {
    r.shard.pile_press(oid(id));
    for _ in 0..100_000 {
        if !r.shard.pile_live(oid(id)) {
            return;
        }
        r.clk.t += 1_000_000;
        r.pump();
    }
    panic!("object {id} never filed");
}

/// Pump until every record the shard logged (its own: filings, merges, frees) is durable.
fn all_durable(r: &mut Rig) {
    let last = r.shard.next_lsn() - 1;
    for _ in 0..100_000 {
        if r.shard.durable_lsn() >= last {
            return;
        }
        r.clk.t += 1_000_000;
        r.pump();
    }
    panic!("records never became durable");
}

/// adr 0815 am. 26: references whose sources include a merge output, then the frees of every source later in the same
/// replay window: replay resolves each reference against its runs' `Y R` as of its record (the freed blocks are held
/// until a checkpoint passes the free), then applies the frees; the store matches the model and holds no pile run.
#[test]
fn filing_references_replay_across_merges_and_frees() {
    let env = env_cfg(64 << 20, |c| {
        c.pile_idle_file = false;
        c.pile_file_slice = 64;
    });
    let mut r = Rig::new(&env, 64);
    pile_gens(&mut r, 6);
    for _ in 0..100_000 {
        if !r.shard.pile_merging() {
            break;
        }
        r.clk.t += 1_000_000;
        r.pump();
    }
    let s0 = r.shard.pile_stats().unwrap();
    assert!(s0.merges > 0 && !r.shard.pile_merging(), "{s0:?}");
    r.sync();
    r.checkpoint();
    for id in [61u64, 62] {
        r.shard.pile_press(oid(id));
        for _ in 0..100_000 {
            if !r.shard.pile_live(oid(id)) {
                break;
            }
            r.clk.t += 1_000_000;
            r.pump();
        }
        assert!(!r.shard.pile_live(oid(id)), "object {id} never filed");
    }
    for _ in 0..1000 {
        if r.shard.pile_gauges().unwrap().0 == 0 {
            break;
        }
        r.clk.t += 1_000_000;
        r.pump();
    }
    let s1 = r.shard.pile_stats().unwrap();
    assert_eq!(r.shard.pile_gauges().unwrap().0, 0, "runs left: {s1:?}");
    assert!(s1.freed_runs > s0.freed_runs, "{s1:?}");
    check(&mut r);
    // the shard's own records (the frees) durable too: the crash keeps them in the replay window
    let last = r.shard.next_lsn() - 1;
    for _ in 0..100_000 {
        if r.shard.durable_lsn() >= last {
            break;
        }
        r.clk.t += 1_000_000;
        r.pump();
    }
    assert!(
        r.shard.durable_lsn() >= last,
        "the frees never became durable"
    );
    let stats = crash_remount_stats(&mut r);
    assert!(stats.pile_refs > 2, "{stats:?}");
    assert_eq!(r.shard.pile_gauges().unwrap().0, 0, "a freed run came back");
    check(&mut r);
}

/// adr 0815 am. 26: a merge inside the replay window. After the checkpoint, object 61 is filed from three pile runs
/// (references to them); a fourth run makes four of a tier, and their merge's record deletes and frees the runs it
/// consumed; then object 62 is filed from the merge output (references to it). Replay resolves the first references
/// against the inputs' `Y R`, applies the merge (its frees held until a checkpoint passes it) and resolves the later
/// ones against the output; the merge and everything after it stay in the window.
#[test]
fn filing_references_replay_around_a_merge_in_the_window() {
    let env = env_cfg(64 << 20, |c| {
        c.pile_idle_file = false;
        c.pile_file_slice = 64;
        // the window must hold the whole sequence: checkpoints only when asked
        c.auto_ckpt = false;
    });
    let mut r = Rig::new(&env, 66);
    // three runs of one tier: no merge yet (it needs more than `pile_merge_runs`)
    pile_gens(&mut r, 3);
    let s0 = r.shard.pile_stats().unwrap();
    assert_eq!(s0.merges_started, 0, "{s0:?}");
    r.sync();
    r.checkpoint();
    file_now(&mut r, 61);
    let s1 = r.shard.pile_stats().unwrap();
    // records from here on: the fourth run's, the merge's, object 62's filing
    let merge_from = r.shard.next_lsn();
    assert!(s1.file_records > s0.file_records + 1, "{s1:?}");
    assert_eq!(s1.merges_started, 0, "a merge ran under the filing: {s1:?}");
    pile_gen(&mut r, 3);
    for _ in 0..100_000 {
        if r.shard.pile_stats().unwrap().merges > 0 && !r.shard.pile_merging() {
            break;
        }
        r.clk.t += 1_000_000;
        r.pump();
    }
    let s2 = r.shard.pile_stats().unwrap();
    assert!(s2.merges > 0 && !r.shard.pile_merging(), "no merge: {s2:?}");
    file_now(&mut r, 62);
    let s3 = r.shard.pile_stats().unwrap();
    assert!(s3.file_records > s2.file_records + 1, "{s3:?}");
    check(&mut r);
    all_durable(&mut r);
    // the merge's record and everything after it are in the replay window (a checkpoint the first filing forces may
    // cover its first records)
    let ckpt = r.shard.ckpt_lsn();
    assert!(
        ckpt < merge_from,
        "checkpoint at lsn {ckpt} passed the merge (records from lsn {merge_from})"
    );
    let stats = crash_remount_stats(&mut r);
    // more references replayed than object 62's filing logged: some of object 61's, to the merge's inputs, too
    let recs62 = s3.file_records - s2.file_records;
    assert!(
        stats.pile_refs > recs62,
        "{recs62} records of object 62's filing: {stats:?}"
    );
    assert!(!r.shard.pile_live(oid(62)), "the filing of 62 came back");
    check(&mut r);
    drain(&mut r);
    check(&mut r);
}

/// adr 0815 am. 26: a filing reference the WAL replay would refuse (a source not older than its record, or two sources
/// with one spill cutoff) is refused by the record check before it is logged: logged, it would fail every later mount.
/// The store stays mountable.
#[test]
fn a_reference_the_replay_would_refuse_is_never_logged() {
    let env = ref_env(64);
    let mut r = Rig::new(&env, 65);
    for srcs in [vec![(1u64, u64::MAX - 1)], vec![(1, 5), (2, 5)]] {
        let mut b = RunBuilder::default();
        b.push(&ok(65, 1), &[], &val(1, 0), &[]);
        let fr = store::pile::FileRef::new(b.finish(oid(65)).unwrap(), srcs.clone(), vec![]);
        let mut t: store::shard::Txn<Vec<u8>> = store::shard::Txn::new(1 << 40);
        t.sys = true;
        t.ops = vec![Op::PileFileRef(Box::new(fr))];
        let mut refused = None;
        for _ in 0..10_000 {
            match r.shard.submit(t) {
                Ok(lsn) => panic!("{srcs:?}: logged at lsn {lsn}"),
                Err((
                    store::StoreError::Busy | store::StoreError::Miss | store::StoreError::WalFull,
                    back,
                )) => {
                    t = back;
                    r.pump();
                }
                Err((e, _)) => {
                    refused = Some(e);
                    break;
                }
            }
        }
        let e = refused.expect("never decided");
        assert!(
            matches!(&e, store::StoreError::Invalid(m) if m.contains("replay would refuse")),
            "{srcs:?}: {e:?}"
        );
    }
    crash_remount(&mut r);
    check(&mut r);
}
