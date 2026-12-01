// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Engine tests: property test against a `BTreeMap` reference across flushes and merges (puts, point deletes,
//! range deletes, clears, paging with prefixes; deep enough for partitioned tiers, push-down and in-place merges, so
//! range tombstones and pages cross partition bounds), merge chunk move / drop, and sim-device crash cuts of run
//! writes and manifest commits of flushes, tier-0 merges, partition push-down and in-place merges (torn chunk and
//! torn meta detected by crc). Run: `cargo test -p store --features lab olsm`.

use super::job::{self, Plan};
use super::labdev::{MemBlocks, SimBlocks, WarmMeta};
use super::manifest::{MergePick, Region, RunDesc};
use super::*;
use crate::BLK;
use crate::codec::{self, Dec, Enc};
use crate::dev::{CrashPolicy, SimConfig, SimDisk};
use crate::rng::Rng;
use proptest::prelude::*;
use std::collections::BTreeMap;

type Ref = BTreeMap<(u64, Vec<u8>), Vec<u8>>;

/// Engine + reference driven in lockstep.
pub(super) struct H<D: BlockSink + ChunkRead> {
    pub lsm: Olsm,
    pub dev: D,
    pub r: Ref,
    pub lsn: u64,
    pub freed: Vec<(u64, u32)>,
    pub moved: usize,
    pub dropped: usize,
    /// Partition merges that pushed down / stayed in place; deepest tier seen.
    pub pushed: usize,
    pub stayed: usize,
    pub depth: usize,
}

fn b(v: &[u8]) -> Bytes {
    Bytes::copy_from_slice(v)
}

impl<D: BlockSink + ChunkRead> H<D> {
    pub fn new(dev: D, n0: u64) -> Self {
        H {
            lsm: Olsm::new(Manifest::new(n0)),
            dev,
            r: Ref::new(),
            lsn: 0,
            freed: Vec::new(),
            moved: 0,
            dropped: 0,
            pushed: 0,
            stayed: 0,
            depth: 0,
        }
    }
    fn next(&mut self) -> u64 {
        self.lsn += 1;
        self.lsn
    }
    pub fn put(&mut self, id: u64, k: &[u8], v: &[u8]) {
        let l = self.next();
        self.lsm.active.put(l, OmapId::test(id), b(k), b(v));
        self.r.insert((id, k.to_vec()), v.to_vec());
    }
    pub fn del(&mut self, id: u64, k: &[u8]) {
        let l = self.next();
        self.lsm.active.del(l, OmapId::test(id), b(k));
        self.r.remove(&(id, k.to_vec()));
    }
    pub fn del_range(&mut self, id: u64, first: &[u8], end: Option<&[u8]>) {
        let l = self.next();
        self.lsm
            .active
            .del_range(l, OmapId::test(id), b(first), end.map(b));
        let dead: Vec<_> = self
            .r
            .range((id, first.to_vec())..)
            .take_while(|((i, k), _)| *i == id && end.is_none_or(|e| &k[..] < e))
            .map(|(k, _)| k.clone())
            .collect();
        for k in dead {
            self.r.remove(&k);
        }
    }
    pub fn flush(&mut self) {
        if self.lsm.freeze().is_none() {
            return;
        }
        let f = self.lsm.frozen.clone().unwrap();
        let id = self.lsm.man.alloc_run_id();
        let (run, _) = job::flush(&f, id, &mut self.dev).unwrap().unwrap();
        self.lsm.flush_done(run);
    }
    /// Run merges until the policy picks none; checks the structure bounds of a point get afterwards.
    pub fn merges(&mut self) {
        self.run_merges(false)
    }
    /// [`Self::merges`] restricted to the size-tiered arm (no garbage-driven merge consumes a tombstone first).
    pub fn merges_sized(&mut self) {
        self.run_merges(true)
    }
    fn run_merges(&mut self, sized: bool) {
        while let Some(p) = if sized {
            self.lsm.man.pick_sized()
        } else {
            self.lsm.man.pick_merge(false)
        } {
            let (inputs, src) = (p.inputs.clone(), p.src_tier);
            let out = job::merge(p, &mut self.dev).unwrap();
            self.moved += out.moved;
            self.dropped += out.dropped;
            if src > 0 {
                if out.runs.iter().any(|r| r.place.tier == src) {
                    self.stayed += 1;
                } else {
                    self.pushed += 1;
                }
            }
            self.lsm
                .man
                .install_gc_prefix(&inputs, out.runs, out.residuals);
            self.freed.extend(out.freed);
        }
        let man = &self.lsm.man;
        self.depth = self.depth.max(man.tiers.len());
        assert!(man.top().len() < FAN);
        // a column merge may empty the tiers between its group and its deepest tier; the deepest tier holds data
        assert!(man.tiers.last().is_none_or(|p| !p.is_empty()));
        for parts in &man.tiers {
            for (i, p) in parts.iter().enumerate() {
                assert!(!p.runs.is_empty() && p.runs.len() < FAN);
                assert!(p.runs.windows(2).all(|w| w[0].id > w[1].id));
                if let Some(n) = parts.get(i + 1) {
                    assert!(
                        p.hi.as_ref().is_some_and(|h| *h <= n.lo),
                        "partitions overlap"
                    );
                }
                for r in &p.runs {
                    let (f, l) = r.span();
                    assert!(f.is_none_or(|f| p.holds(f.id, &f.key)));
                    assert!(l.is_none_or(|l| p.holds(l.id, &l.key)));
                    for x in &r.ranges {
                        assert!(p.holds(x.id, &x.first), "range outside its partition");
                    }
                }
            }
        }
    }
    /// Every object, every way of reading it, matches the reference.
    pub fn check(&mut self, rng: &mut Rng) {
        // Every randomly written object, a sample of the append-only ones, one never written.
        let ids: Vec<u64> = {
            let mut v: Vec<u64> = self.r.keys().map(|(i, _)| *i).collect();
            v.dedup();
            let seqs = v.iter().filter(|i| **i >= 100).count().max(1) as u64;
            v.retain(|i| *i < 100 || rng.below(seqs) < 6);
            v.push(9999);
            v
        };
        for id in ids {
            let want: Vec<(Vec<u8>, Vec<u8>)> = self
                .r
                .range((id, vec![])..)
                .take_while(|((i, _), _)| *i == id)
                .map(|((_, k), v)| (k.clone(), v.clone()))
                .collect();
            // Paging with random page sizes.
            let mut got = Vec::new();
            let mut after: Option<Vec<u8>> = None;
            loop {
                let max = 1 + rng.below(17) as usize;
                let (page, more) = self
                    .lsm
                    .list(&mut self.dev, OmapId::test(id), after.as_deref(), b"", max)
                    .unwrap();
                assert!(page.len() <= max);
                got.extend(page.iter().map(|(k, v)| (k.to_vec(), v.to_vec())));
                if !more {
                    break;
                }
                assert_eq!(page.len(), max, "more with a short page");
                after = Some(page.last().unwrap().0.to_vec());
            }
            assert_eq!(got, want, "listing of object {id}");
            // Prefix listing.
            for p in [&b"a/"[..], b"k1", b"zz"] {
                let (page, _) = self
                    .lsm
                    .list(&mut self.dev, OmapId::test(id), None, p, usize::MAX)
                    .unwrap();
                let w: Vec<_> = want
                    .iter()
                    .filter(|(k, _)| k.starts_with(p))
                    .cloned()
                    .collect();
                let g: Vec<_> = page.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
                assert_eq!(g, w, "prefix {p:?} of object {id}");
            }
            // Gets of present and absent keys; by_keys.
            for (k, v) in want.iter().step_by(3) {
                assert_eq!(
                    self.lsm
                        .get(&mut self.dev, OmapId::test(id), k)
                        .unwrap()
                        .as_deref(),
                    Some(&v[..])
                );
            }
            for _ in 0..8 {
                let k = key(rng);
                let w = self.r.get(&(id, k.clone()));
                assert_eq!(
                    self.lsm
                        .get(&mut self.dev, OmapId::test(id), &k)
                        .unwrap()
                        .as_deref(),
                    w.map(|v| &v[..])
                );
            }
            let keys: Vec<Bytes> = (0..6).map(|_| b(&key(rng))).collect();
            let got =
                read::by_keys(&self.lsm.sources(), &mut self.dev, OmapId::test(id), &keys).unwrap();
            let w: Vec<_> = keys
                .iter()
                .filter_map(|k| self.r.get(&(id, k.to_vec())).map(|v| (k.clone(), b(v))))
                .collect();
            assert_eq!(got, w);
        }
    }
}

fn key(rng: &mut Rng) -> Vec<u8> {
    let n = rng.below(400);
    match rng.below(4) {
        0 => format!("a/{n:03}").into_bytes(),
        1 => format!("k{n:03}").into_bytes(),
        _ => format!("m{:03}", n).into_bytes(),
    }
}

fn val(rng: &mut Rng) -> Vec<u8> {
    let n = match rng.below(10) {
        0 => rng.below(9000) as usize,
        1..=3 => 0,
        _ => rng.below(300) as usize,
    };
    let mut v = vec![0u8; n];
    rng.fill(&mut v);
    v
}

/// Merge every tier-0 run into tier 1 at once (test stand-in for a policy pick with fewer than `FAN` runs).
pub(super) fn pick_top(man: &mut Manifest, bottom: bool) -> MergePick {
    let inputs = man.top().to_vec();
    let first_id = man.next_run_id;
    man.next_run_id += 2 * FAN as u64 + 2;
    let input: u64 = inputs.iter().map(|r| r.data_bytes()).sum();
    MergePick {
        inputs,
        bottom,
        src_tier: 0,
        dst_tier: 1,
        regions: vec![Region {
            lo: Gk::MIN,
            hi: None,
            part: None,
        }],
        cut: input.div_ceil(FAN as u64).max(1),
        stay: false,
        first_id,
        end_id: man.next_run_id,
        gc: false,
    }
}

/// `mem`: memtable bytes per flush (small = many flushes = deep partitioned tiers).
fn random_run(seed: u64, ops: usize, mem: usize) -> H<MemBlocks> {
    let mut rng = Rng::new(seed);
    let mut h = H::new(MemBlocks::new(), 24 << 10);
    let mut nobj = 2u64;
    let mut seq = 0u64;
    for i in 0..ops {
        if rng.below(200) == 0 {
            nobj += 1;
        }
        let id = rng.below(nobj);
        match rng.below(100) {
            0..=54 => {
                let (k, v) = (key(&mut rng), val(&mut rng));
                h.put(id, &k, &v);
            }
            55..=74 => {
                let k = key(&mut rng);
                h.del(id, &k);
            }
            75..=81 => {
                let (mut a, mut z) = (key(&mut rng), key(&mut rng));
                if a > z {
                    std::mem::swap(&mut a, &mut z);
                }
                let end = (rng.below(5) != 0).then_some(&z[..]);
                h.del_range(id, &a, end);
            }
            82..=83 => h.del_range(id, b"", None),
            _ => {
                // Append-ordered batch into a fresh object (disjoint chunks: move path).
                let id = 100 + nobj + seq / 64;
                for _ in 0..32 {
                    seq += 1;
                    let mut v = vec![0u8; 1500];
                    rng.fill(&mut v);
                    h.put(id, format!("s{seq:08}").as_bytes(), &v);
                }
            }
        }
        if h.lsm.active.bytes() > mem || rng.below(300) == 0 {
            h.flush();
            h.merges();
            if rng.below(8) == 0 {
                h.check(&mut rng);
            }
        }
        if i % 1999 == 0 {
            h.check(&mut rng);
        }
    }
    h.check(&mut rng);
    h.flush();
    h.merges();
    h.check(&mut rng);
    h
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]
    #[test]
    #[cfg_attr(not(feature = "soak"), ignore = "T4: soak: cargo test -p store --features soak")]
    fn olsm_matches_btreemap(seed in any::<u64>(), small in any::<bool>()) {
        random_run(seed, 3000, if small { 4 << 10 } else { 40 << 10 });
    }
}

#[test]
fn olsm_long_run_moves_chunks() {
    let h = random_run(7, 10_000, 40 << 10);
    println!(
        "moved {} dropped {} runs {}",
        h.moved,
        h.dropped,
        h.lsm.man.runs().count()
    );
    assert!(h.moved > 0, "moved {}", h.moved);
}

#[test]
fn olsm_deep_tiers_push_down_and_stay_in_place() {
    let h = random_run(11, 12_000, 3 << 10);
    println!(
        "depth {} pushed {} stayed {} runs {} moved {}",
        h.depth,
        h.pushed,
        h.stayed,
        h.lsm.man.runs().count(),
        h.moved
    );
    assert!(h.depth >= 2, "depth {}", h.depth);
    assert!(
        h.pushed > 0 && h.stayed > 0,
        "pushed {} stayed {}",
        h.pushed,
        h.stayed
    );
}

#[test]
fn range_tombstone_spans_partitions() {
    // n0 = 128 KiB: the tier-0 merge of ~1 MB cuts flush-sized partitions
    let mut h = H::new(MemBlocks::new(), 128 << 10);
    let mut rng = Rng::new(5);
    // Eight overlapping flushes of one object: the tier-0 merge cuts tier 1 into several partitions.
    for r in 0..FAN as u32 {
        for i in 0..400u32 {
            h.put(1, format!("k{:05}", i * 8 + r).as_bytes(), &[r as u8; 300]);
        }
        h.flush();
    }
    h.merges();
    let parts = h.lsm.man.tiers[0].len();
    assert!(parts >= 4, "partitions {parts}");
    // One range over most partitions, a clear of another object, puts after the range in the same flush.
    h.del_range(1, b"k00100", Some(b"k03000"));
    h.put(1, b"k00200", b"new");
    h.put(2, b"x", b"y");
    h.del_range(2, b"", None);
    h.check(&mut rng);
    // size-tiered push-down cuts the range at the partition bounds (a GC merge would apply and drop it at the bottom)
    for _ in 0..FAN {
        h.put(3, b"z", b"z");
        h.flush();
    }
    h.merges_sized();
    let clipped = h.lsm.man.tiers[0]
        .iter()
        .filter(|p| p.runs[0].ranges.iter().any(|x| x.id == OmapId::test(1)))
        .count();
    assert!(clipped >= 3, "range clipped into {clipped} partitions");
    h.check(&mut rng);
    assert_eq!(
        h.lsm.get(&mut h.dev, OmapId::test(1), b"k00150").unwrap(),
        None
    );
    assert_eq!(
        h.lsm
            .get(&mut h.dev, OmapId::test(1), b"k00200")
            .unwrap()
            .as_deref(),
        Some(&b"new"[..])
    );
    let (page, more) = h
        .lsm
        .list(&mut h.dev, OmapId::test(1), Some(b"k00099"), b"", 3)
        .unwrap();
    assert!(more);
    let keys: Vec<&[u8]> = page.iter().map(|(k, _)| &k[..]).collect();
    assert_eq!(keys, [&b"k00200"[..], b"k03000", b"k03001"]);
    // the full policy (GC merges apply the shadowed partitions) answers the same
    h.merges();
    h.check(&mut rng);
    assert_eq!(
        h.lsm.get(&mut h.dev, OmapId::test(1), b"k00150").unwrap(),
        None
    );
    let (page, more) = h
        .lsm
        .list(&mut h.dev, OmapId::test(1), Some(b"k00099"), b"", 3)
        .unwrap();
    assert!(more);
    let keys: Vec<&[u8]> = page.iter().map(|(k, _)| &k[..]).collect();
    assert_eq!(keys, [&b"k00200"[..], b"k03000", b"k03001"]);
}

#[test]
fn range_tombstones_shadow_older_runs_and_newer_puts_survive() {
    let mut h = H::new(MemBlocks::new(), 1 << 20);
    for i in 0..100u32 {
        h.put(1, format!("k{i:03}").as_bytes(), b"old");
        h.put(2, format!("k{i:03}").as_bytes(), b"two");
    }
    h.flush();
    h.del_range(1, b"k010", Some(b"k020"));
    h.put(1, b"k015", b"new");
    h.flush();
    h.del_range(2, b"", None);
    h.put(2, b"k050", b"after-clear");
    let mut rng = Rng::new(1);
    h.check(&mut rng);
    assert_eq!(
        h.lsm.get(&mut h.dev, OmapId::test(1), b"k012").unwrap(),
        None
    );
    assert_eq!(
        h.lsm
            .get(&mut h.dev, OmapId::test(1), b"k015")
            .unwrap()
            .as_deref(),
        Some(&b"new"[..])
    );
    h.flush();
    h.check(&mut rng);
    // Merge everything into the bottom: tombstones vanish, results stay.
    let p = pick_top(&mut h.lsm.man, true);
    let inputs = p.inputs.clone();
    let out = job::merge(p, &mut h.dev).unwrap();
    assert!(out.runs.iter().all(|r| r.tombs == 0 && r.ranges.is_empty()));
    assert_eq!(
        out.runs.iter().map(|r| r.entries).sum::<u64>(),
        100 - 10 + 1 + 1
    );
    h.lsm
        .man
        .install_gc_prefix(&inputs, out.runs, out.residuals);
    h.check(&mut rng);
}

/// adr 0782 am. 2: a removal of many small objects (one whole-object range each, several objects per chunk) counts the
/// older chunks they cover as garbage, so an idle shard's GC finds them; the merge then removes every covered entry
/// and keeps the objects that were not removed.
#[test]
fn per_object_ranges_count_the_multi_object_chunks_they_cover() {
    let mut h = H::new(MemBlocks::new(), 1 << 20);
    for o in 1..=400u64 {
        for k in 0..4u32 {
            h.put(o, format!("k{k}").as_bytes(), &[7u8; 40]);
        }
    }
    h.flush();
    let older = h.lsm.man.space();
    assert!(older.bytes > 0);
    let multi = h.lsm.man.top()[0].fences.iter().filter(|f| f.first_id != f.last_id).count();
    assert!(multi > 0, "small objects share chunks");
    // remove objects 1..=300 (a deletion's per-object ranges), keep 301..=400
    for o in 1..=300u64 {
        h.del_range(o, b"", None);
    }
    h.flush();
    let s = h.lsm.man.space();
    // the ranges cover about three quarters of the older run's bytes; the chunk straddling objects 300/301 counts nothing
    assert!(
        s.shadow * 100 >= older.bytes * 70 && s.shadow <= older.bytes,
        "shadow {} of {} older bytes",
        s.shadow,
        older.bytes
    );
    assert!(h.lsm.man.garbage_total() >= s.shadow);
    let mut rng = Rng::new(3);
    h.check(&mut rng);
    // a GC merge of both runs keeps exactly the objects that were not removed
    let p = pick_top(&mut h.lsm.man, true);
    let inputs = p.inputs.clone();
    let out = job::merge(p, &mut h.dev).unwrap();
    assert_eq!(out.runs.iter().map(|r| r.entries).sum::<u64>(), 100 * 4);
    h.lsm.man.install_gc_prefix(&inputs, out.runs, out.residuals);
    h.check(&mut rng);
    assert!(h.lsm.get(&mut h.dev, OmapId::test(5), b"k1").unwrap().is_none());
    assert!(h.lsm.get(&mut h.dev, OmapId::test(350), b"k1").unwrap().is_some());
}

/// adr 0782 am. 2, adversarial: every other small object removed. The first/last-key estimate then counts chunks whose
/// interior objects are live; the GC must still converge (no pick after the garbage it chose is gone), write a bounded
/// amount, and keep every surviving object. Pressure picks (the idle and space-pressure target) and routine picks both.
#[test]
fn interleaved_removals_do_not_loop_the_gc() {
    for pressure in [true, false] {
        let mut h = H::new(MemBlocks::new(), 1 << 20);
        let objs = 1200u64;
        // four rounds pushed down by the size-tiered arm: the removal's ranges are not bottommost
        for round in 0..4u64 {
            for o in round * 300 + 1..=(round + 1) * 300 {
                for k in 0..4u32 {
                    h.put(o, format!("k{k}").as_bytes(), &[o as u8; 40]);
                }
            }
            h.flush();
            h.merges_sized();
        }
        let data0 = h.lsm.man.space().bytes;
        for o in (2..=objs).step_by(2) {
            h.del_range(o, b"", None);
        }
        h.flush();
        let est = h.lsm.man.space().shadow;
        let (mut picks, mut written) = (0u32, 0u64);
        while let Some(p) = h.lsm.man.pick_merge(pressure) {
            picks += 1;
            assert!(picks <= 64, "pressure={pressure}: GC keeps picking ({picks} picks, {written} bytes written)");
            let inputs = p.inputs.clone();
            let out = job::merge(p, &mut h.dev).unwrap();
            written += out.runs.iter().map(|r| r.data_bytes()).sum::<u64>();
            h.lsm.man.install_gc_prefix(&inputs, out.runs, out.residuals);
            h.freed.extend(out.freed);
        }
        let mut rng = Rng::new(5);
        h.check(&mut rng);
        for o in [1u64, 2, 599, 600, 1199, 1200] {
            let got = h.lsm.get(&mut h.dev, OmapId::test(o), b"k2").unwrap();
            assert_eq!(got.is_some(), o % 2 == 1, "object {o}");
        }
        eprintln!(
            "pressure={pressure}: data {data0} B, shadow estimate {est} B, {picks} picks, {written} B written, \
             garbage left {} B",
            h.lsm.man.garbage_total()
        );
        assert!(
            written <= 3 * data0,
            "pressure={pressure}: {written} B written for {data0} B of data"
        );
    }
}

/// adr 0782 am. 2, adversarial (batched): every other object removed in six batches with the store's merge loop between
/// them, then unrelated new objects: total GC writes stay bounded, no garbage estimate outlives its data (no extra picks
/// for the new writes beyond the size-tiered ones), and every surviving object stays.
#[test]
fn batched_interleaved_removals_stay_bounded() {
    let mut h = H::new(MemBlocks::new(), 1 << 20);
    let objs = 1200u64;
    for round in 0..4u64 {
        for o in round * 300 + 1..=(round + 1) * 300 {
            for k in 0..4u32 {
                h.put(o, format!("k{k}").as_bytes(), &[o as u8; 40]);
            }
        }
        h.flush();
        h.merges_sized();
    }
    let data0 = h.lsm.man.space().bytes;
    let mut written = 0u64;
    let mut picks = 0u32;
    let drain = |h: &mut H<MemBlocks>, pressure: bool, picks: &mut u32, written: &mut u64| {
        while let Some(p) = h.lsm.man.pick_merge(pressure) {
            *picks += 1;
            assert!(*picks <= 200, "GC keeps picking: {picks} picks, {written} B written");
            let inputs = p.inputs.clone();
            let out = job::merge(p, &mut h.dev).unwrap();
            *written += out.runs.iter().map(|r| r.data_bytes()).sum::<u64>();
            h.lsm.man.install_gc_prefix(&inputs, out.runs, out.residuals);
            h.freed.extend(out.freed);
        }
    };
    let evens: Vec<u64> = (2..=objs).step_by(2).collect();
    for batch in evens.chunks(100) {
        for &o in batch {
            h.del_range(o, b"", None);
        }
        h.flush();
        drain(&mut h, true, &mut picks, &mut written);
    }
    let (gc_picks, gc_written) = (picks, written);
    // unrelated new objects far away in the keyspace: only the size-tiered arm may pick for them
    for o in 10_001..=10_300u64 {
        for k in 0..4u32 {
            h.put(o, format!("k{k}").as_bytes(), &[1u8; 40]);
        }
        if o % 100 == 0 {
            h.flush();
            drain(&mut h, false, &mut picks, &mut written);
        }
    }
    let mut rng = Rng::new(9);
    h.check(&mut rng);
    for o in [1u64, 2, 601, 602, 1199, 1200, 10_150] {
        let got = h.lsm.get(&mut h.dev, OmapId::test(o), b"k3").unwrap();
        assert_eq!(got.is_some(), o % 2 == 1 || o > 10_000, "object {o}");
    }
    eprintln!(
        "batched: data {data0} B; removal phase {gc_picks} picks, {gc_written} B written; total {picks} picks, \
         {written} B written; garbage left {} B",
        h.lsm.man.garbage_total()
    );
    assert!(gc_written <= 4 * data0, "{gc_written} B written in the removal phase for {data0} B of data");
    assert!(h.lsm.man.garbage_total() * 10 <= data0, "garbage estimate outlives its data");
}

/// adr 0782 am. 2, worst case of the estimate: only the objects at chunk boundaries are removed, in rounds (each round the
/// new boundaries), so every multi-object chunk counts whole while little is garbage. The GC must still converge after
/// each round (a bounded number of picks) and keep every surviving object; the bytes it writes per byte reclaimed show
/// the cost of the overcount.
#[test]
fn chunk_boundary_removals_cost_bounded_rewrites() {
    let mut h = H::new(MemBlocks::new(), 1 << 20);
    for round in 0..4u64 {
        for o in round * 300 + 1..=(round + 1) * 300 {
            for k in 0..4u32 {
                h.put(o, format!("k{k}").as_bytes(), &[o as u8; 40]);
            }
        }
        h.flush();
        h.merges_sized();
    }
    let data0 = h.lsm.man.space().bytes;
    let mut removed = std::collections::BTreeSet::new();
    let (mut picks, mut written) = (0u32, 0u64);
    for _ in 0..6 {
        let ends: std::collections::BTreeSet<u64> = h
            .lsm
            .man
            .runs()
            .flat_map(|r| r.fences.iter().filter(|f| f.first_id != f.last_id).flat_map(|f| [f.first_id, f.last_id]))
            .map(|id| id.onode)
            .filter(|o| !removed.contains(o))
            .collect();
        if ends.is_empty() {
            break;
        }
        for &o in &ends {
            h.del_range(o, b"", None);
            removed.insert(o);
        }
        h.flush();
        let mut round_picks = 0u32;
        while let Some(p) = h.lsm.man.pick_merge(true) {
            picks += 1;
            round_picks += 1;
            assert!(round_picks <= 16, "GC keeps picking within one round");
            let inputs = p.inputs.clone();
            let out = job::merge(p, &mut h.dev).unwrap();
            written += out.runs.iter().map(|r| r.data_bytes()).sum::<u64>();
            h.lsm.man.install_gc_prefix(&inputs, out.runs, out.residuals);
            h.freed.extend(out.freed);
        }
    }
    let mut rng = Rng::new(11);
    h.check(&mut rng);
    for o in 1..=1200u64 {
        let got = h.lsm.get(&mut h.dev, OmapId::test(o), b"k0").unwrap();
        assert_eq!(got.is_some(), !removed.contains(&o), "object {o}");
    }
    let reclaimed = data0.saturating_sub(h.lsm.man.space().bytes);
    eprintln!(
        "boundary: data {data0} B, removed {} of 1200 objects, {picks} picks, {written} B written, {reclaimed} B \
         reclaimed, garbage left {} B",
        removed.len(),
        h.lsm.man.garbage_total()
    );
}

/// adr 0782 am. 2 (review): the range-flush probe of a memtable sees a small-object removal's buffered ranges as covering
/// the older multi-object chunks, like the garbage estimate after the flush; a live object at a page boundary or past the
/// removed range keeps its chunk out.
#[test]
fn buffered_per_object_ranges_cover_multi_object_chunks() {
    let mut h = H::new(MemBlocks::new(), 1 << 20);
    for o in 1..=400u64 {
        for k in 0..4u32 {
            h.put(o, format!("k{k}").as_bytes(), &[7u8; 40]);
        }
    }
    h.flush();
    let older = h.lsm.man.space().bytes;
    for o in 1..=300u64 {
        h.del_range(o, b"", None);
    }
    let covered = h.lsm.man.buffered_range_coverage(&h.lsm.active, u64::MAX);
    assert!(
        covered * 100 >= older * 70 && covered <= older,
        "buffered coverage {covered} of {older} older bytes"
    );
}

/// Install cost of a run with very many per-object ranges (adr 0782 am. 2): the flush of 200k whole-object ranges over a
/// run of 200k small objects. Timing only (`--ignored --nocapture`, release).
#[test]
#[ignore]
fn many_range_install_timing() {
    let n = 200_000u64;
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    for o in 1..=n {
        h.put(o, b"k", &[1u8; 64]);
    }
    let t = std::time::Instant::now();
    h.flush();
    let put_flush = t.elapsed();
    for o in 1..=n {
        h.del_range(o, b"", None);
    }
    let t = std::time::Instant::now();
    h.flush();
    let range_flush = t.elapsed();
    let s = h.lsm.man.space();
    eprintln!(
        "{n} objects: put flush {put_flush:?}, range flush+install {range_flush:?}, shadow {} of {} B",
        s.shadow, s.bytes
    );
}

#[test]
fn object_boundary_chunks_and_tiny_objects_roundtrip() {
    for value_len in [64, 9000] {
        let mut dev = MemBlocks::new();
        let mut builder = run::RunBuilder::new();
        // The onode is unchanged: a boundary must compare the entire native identity.
        let ids: Vec<_> = (0..32u32)
            .map(|rank| OmapId::from_parts(1, rank.reverse_bits(), 7))
            .collect();
        let value = vec![42; value_len];
        for &id in &ids {
            builder.push(&mut dev, id, b"key", Some(&value)).unwrap();
        }
        let (run, _) = builder.finish(&mut dev, 1, 1, 1).unwrap();
        if value_len == 64 {
            assert_eq!(run.fences.len(), 1, "tiny objects share a chunk");
            assert_ne!(run.fences[0].first_id, run.fences[0].last_id);
            assert_eq!(
                job::plan(&[Arc::new(run.clone())], false, &[])[0],
                [Plan::Rewrite]
            );
        } else {
            assert_eq!(run.fences.len(), ids.len());
            assert!(run.fences.iter().all(|f| f.first_id == f.last_id));
            assert!(
                job::plan(&[Arc::new(run.clone())], false, &[])[0]
                    .iter()
                    .all(|p| *p == Plan::Move)
            );
        }
        let loaded = run::load_meta(&mut dev, run.meta_blk, run.meta_nblk, run.meta_crc).unwrap();
        for id in ids {
            let ci = loaded.seek_chunk(id, b"key");
            assert_eq!(
                run::get_in_chunk(&mut dev, &loaded, ci, id, b"key").unwrap(),
                Some(Some(Bytes::from(value.clone())))
            );
        }
    }
}

#[test]
fn interleaved_object_tails_move_without_reading_cold_data() {
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    h.put(2, b"cold", &vec![7; 20_000]);
    h.flush();
    h.put(1, b"new", &vec![8; 9000]);
    h.put(3, b"new", &vec![9; 9000]);
    h.flush();
    let p = pick_top(&mut h.lsm.man, false);
    let inputs = p.inputs.clone();
    let mut io = WarmMeta::new(&mut h.dev, inputs.iter().map(|r| (r.meta_blk, r.meta_nblk)));
    let out = job::merge(p, &mut io).unwrap();
    assert_eq!(out.moved, 3);
    assert_eq!(out.rewritten, 0);
    assert_eq!(io.data_read, 0);
    h.lsm
        .man
        .install_gc_prefix(&inputs, out.runs, out.residuals);
    h.check(&mut Rng::new(2));
}

#[test]
fn single_object_tail_preserves_overlap_tombstone_and_bound_rules() {
    let mut dev = MemBlocks::new();
    let id = OmapId::test(1);
    let mut make = |rid, tomb| {
        let mut w = run::RunBuilder::new();
        w.push(&mut dev, id, b"a", Some(&vec![7; 4096])).unwrap();
        w.push(&mut dev, id, b"z", if tomb { None } else { Some(b"value") })
            .unwrap();
        Arc::new(w.finish(&mut dev, rid, rid, rid).unwrap().0)
    };
    let clean = make(1, false);
    let tomb = make(2, true);
    assert_eq!(
        job::plan(std::slice::from_ref(&clean), true, &[])[0],
        [Plan::Move]
    );
    assert_eq!(
        job::plan(std::slice::from_ref(&tomb), false, &[])[0],
        [Plan::Move]
    );
    assert_eq!(
        job::plan(std::slice::from_ref(&tomb), true, &[])[0],
        [Plan::Rewrite]
    );
    assert_eq!(
        job::plan(&[tomb, clean.clone()], false, &[]),
        vec![vec![Plan::Rewrite], vec![Plan::Rewrite]]
    );
    assert_eq!(
        job::plan(std::slice::from_ref(&clean), false, &[Gk::new(id, b"m")])[0],
        [Plan::Rewrite]
    );
    for (first, end, expected) in [
        (b"m".as_slice(), None, Plan::Rewrite),
        (b"".as_slice(), None, Plan::Drop),
    ] {
        let mut m = Memtable::new();
        m.del_range(3, id, b(first), end);
        let newer = Arc::new(job::flush(&m, 3, &mut dev).unwrap().unwrap().0);
        assert_eq!(job::plan(&[newer, clean.clone()], true, &[])[1], [expected]);
    }
}

#[test]
fn merge_moves_disjoint_chunks_and_drops_cleared_ones() {
    // Eight runs, each a fresh object with ~4 full chunks: all chunks disjoint. `clear`: a ninth run clears object 3.
    let setup = |clear: bool| {
        let mut h = H::new(MemBlocks::new(), 1 << 30);
        let val = vec![7u8; 1000];
        for r in 0..8u64 {
            for i in 0..260u32 {
                h.put(r, format!("k{i:05}").as_bytes(), &val);
            }
            h.flush();
        }
        if clear {
            h.del_range(3, b"", None);
            h.flush();
        }
        h
    };
    let mut h = setup(false);
    let plans = job::plan(h.lsm.man.top(), false, &[]);
    let full = plans.iter().flatten().filter(|p| **p == Plan::Move).count();
    assert!(full >= 8 * 3, "{plans:?}");
    let before = h.dev.written;
    let p = pick_top(&mut h.lsm.man, false);
    let inputs = p.inputs.clone();
    let out = job::merge(p, &mut h.dev).unwrap();
    assert_eq!(out.moved, full);
    assert!(out.runs.len() > 1, "output cut into partitions");
    // Disjoint single-object tails move too: only the metas were written.
    assert!(
        h.dev.written - before < (8 * 2 * CHUNK_TARGET) as u64,
        "{}",
        h.dev.written - before
    );
    h.lsm
        .man
        .install_gc_prefix(&inputs, out.runs, out.residuals);
    let mut rng = Rng::new(2);
    h.check(&mut rng);
    // The clearing run is newer: the merge drops object 3's chunks unread.
    let mut h = setup(true);
    let p = pick_top(&mut h.lsm.man, true);
    let inputs = p.inputs.clone();
    let mut io = WarmMeta::new(&mut h.dev, inputs.iter().map(|r| (r.meta_blk, r.meta_nblk)));
    let out = job::merge(p, &mut io).unwrap();
    assert!(out.dropped >= 3, "{out:?}");
    assert!(io.data_read < (2 * CHUNK_TARGET) as u64);
    h.lsm
        .man
        .install_gc_prefix(&inputs, out.runs, out.residuals);
    h.check(&mut rng);
}

#[test]
fn list_page_is_seeked_not_rescanned() {
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    for r in 0..4u32 {
        for i in 0..2000u32 {
            h.put(1, format!("k{:06}", i * 4 + r).as_bytes(), &[1u8; 200]);
        }
        h.flush();
    }
    let before = h.dev.read;
    let (page, more) = h
        .lsm
        .list(&mut h.dev, OmapId::test(1), Some(b"k004000"), b"", 16)
        .unwrap();
    assert!(more);
    assert_eq!(&page[0].0[..], b"k004001");
    // One chunk per run (plus at most one boundary chunk each), not the object.
    assert!(h.dev.read - before <= 4 * 2 * (CHUNK_TARGET as u64 + BLK as u64));
}

/// Object ids are sparse (the object layer allocates `lsn << 12 | seq`): the walk over the ids the runs hold
/// ([`read::next_run_id`], the object-layer check's candidate list) yields exactly the distinct ids of the run entries
/// (values and point tombstones), also where one chunk spans thousands of absent ids, and from every start, in a gap or
/// on an id.
#[test]
fn next_run_id_walks_exactly_the_ids_of_the_runs() {
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    let mut rng = Rng::new(17);
    for round in 0..6u64 {
        for _ in 0..300 {
            let id = (1 + rng.below(400)) << 12 | (1 + rng.below(3));
            let k = key(&mut rng);
            if rng.below(5) == 0 {
                h.del(id, &k);
            } else {
                h.put(id, &k, &[round as u8; 40]);
            }
        }
        h.flush();
        if round % 2 == 1 {
            h.merges();
        }
    }
    let mut want = std::collections::BTreeSet::new();
    let mut wide = false;
    let src = h.lsm.sources();
    for r in src
        .top
        .iter()
        .chain(src.tiers.iter().flatten().flat_map(|p| &p.runs))
    {
        for (i, f) in r.fences.iter().enumerate() {
            wide |= f.last_id.onode - f.first_id.onode > 1 << 12;
            let c = run::load_chunk(&mut h.dev, r, i).unwrap();
            want.extend((0..c.len()).map(|e| c.id(e)));
        }
    }
    assert!(wide, "no chunk spans a gap of absent ids");
    let mut walk = |from| read::next_run_id(&h.lsm.sources(), &mut h.dev, from).unwrap();
    let (mut got, mut from) = (Vec::new(), OmapId::MIN);
    while let Some(id) = walk(from) {
        got.push(id);
        from = id.successor().unwrap();
    }
    assert_eq!(got, want.iter().copied().collect::<Vec<_>>());
    for _ in 0..300 {
        let from = OmapId::test(rng.below(402 << 12));
        assert_eq!(
            walk(from),
            want.range(from..).next().copied(),
            "from {from:?}"
        );
    }
}

#[test]
fn merge_interleaved_full_identities() {
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    let ids = [
        OmapId::MIN,
        OmapId::from_parts(0, 0, u64::MAX),
        OmapId::from_parts(1, 0xabcdef01, 1),
        OmapId::from_parts(1, 0xabcdef01, 2),
        OmapId::from_parts(u64::MAX, u32::MAX, u64::MAX),
    ];
    for generation in 0..FAN {
        for id in ids {
            for key in 0..100u64 {
                let lsn = h.next();
                h.lsm.active.put(
                    lsn,
                    id,
                    Bytes::copy_from_slice(&key.to_be_bytes()),
                    Bytes::from(vec![generation as u8; 100]),
                );
            }
        }
        h.flush();
    }
    h.merges();
    assert!(h.depth > 0);
    for id in ids {
        let (listed, more) = h.lsm.list(&mut h.dev, id, None, b"", 101).unwrap();
        assert!(!more);
        assert_eq!(listed.len(), 100);
        for (n, (key, value)) in listed.iter().enumerate() {
            assert_eq!(&key[..], &(n as u64).to_be_bytes());
            assert_eq!(&value[..], &vec![(FAN - 1) as u8; 100]);
            assert_eq!(
                h.lsm.get(&mut h.dev, id, key).unwrap().as_ref(),
                Some(value)
            );
        }
    }
}

#[test]
fn full_identities_survive_flush_and_remount() {
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    let ids = [
        OmapId::from_parts(1 << 63, u32::MAX, u64::MAX),
        OmapId::from_parts(u64::MAX, 0, u64::MAX),
        OmapId::from_parts(u64::MAX, u32::MAX, u64::MAX),
    ];
    for (i, id) in ids.into_iter().enumerate() {
        let lsn = h.next();
        h.lsm
            .active
            .put(lsn, id, b(b"key"), Bytes::from(vec![i as u8; 2 * BLK]));
    }
    h.flush();
    let lsn = h.next();
    h.lsm.active.del_range(lsn, ids[1], Bytes::new(), None);
    h.flush();

    let records: Vec<_> = h
        .lsm
        .man
        .runs()
        .map(|run| RunDesc::decode(&RunDesc::of(run).encode()).unwrap())
        .collect();
    let manifest =
        Manifest::mount(h.lsm.man.n0, h.lsm.man.flushed_lsn, &records, &mut h.dev).unwrap();
    let lsm = Olsm::new(manifest);
    for (i, id) in ids.into_iter().enumerate() {
        let expected = (i != 1).then(|| Bytes::from(vec![i as u8; 2 * BLK]));
        assert_eq!(lsm.get(&mut h.dev, id, b"key").unwrap(), expected);
        let (listed, more) = lsm.list(&mut h.dev, id, None, b"", 10).unwrap();
        assert!(!more);
        assert_eq!(
            listed,
            expected
                .into_iter()
                .map(|v| (b(b"key"), v))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            read::next_run_id(&lsm.sources(), &mut h.dev, id).unwrap(),
            Some(id)
        );
    }
}

/// Point gets where entries straddle page ends: keys sharing their first 8 bytes (the packed key ties, the get reads
/// the page span), distinct short keys (decided from the packed key), absent keys between them, values up to a few
/// pages. Every present key is found with one read; an absent key never needs more than one.
#[test]
fn point_get_reads_one_span_across_straddling_entries() {
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    let mut rng = Rng::new(9);
    let mut want = Vec::new();
    for i in 0..3000u32 {
        let k = match i % 3 {
            0 => format!("bucket.idx/{i:06}"),
            1 => format!("{i:05}"),
            _ => format!("bucket.idx/{i:06}/long-suffix-to-straddle"),
        };
        let n = match i % 7 {
            0 => 5000 + rng.below(4000) as usize,
            _ => 100 + rng.below(400) as usize,
        };
        let mut v = vec![0u8; n];
        rng.fill(&mut v);
        h.put(1, k.as_bytes(), &v);
        want.push((k, v));
    }
    h.flush();
    let run = h.lsm.man.runs().next().expect("one run").clone();
    // meta pages warm (the run cache): the data reads alone
    let mut rd = WarmMeta::new(&mut h.dev, [(run.meta_blk, run.meta_nblk)]);
    for (k, v) in &want {
        let r0 = rd.data_reads;
        let got = read::probe_run(
            &mut rd,
            &run,
            OmapId::test(1),
            k.as_bytes(),
            bloom::hash(OmapId::test(1), k.as_bytes()),
        );
        assert!(
            matches!(got, Ok(mem::Probe::Hit(Some(ref g))) if g[..] == v[..]),
            "{k}"
        );
        assert_eq!(rd.data_reads - r0, 1, "{k}: one read");
    }
    for (k, _) in &want {
        let absent = format!("{k}~");
        let r0 = rd.data_reads;
        assert_eq!(
            h.lsm
                .get(&mut rd, OmapId::test(1), absent.as_bytes())
                .unwrap(),
            None
        );
        assert!(rd.data_reads - r0 <= 1, "{absent}");
    }
}

#[test]
fn chunk_and_meta_corruption_is_detected() {
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    for i in 0..500u32 {
        h.put(1, format!("k{i:04}").as_bytes(), &[3u8; 300]);
    }
    h.flush();
    let run = h.lsm.man.top()[0].clone();
    // Flip one byte of a page in a copy of the device: chunk loads and point gets of that page fail.
    let mut d = MemBlocks::new();
    for (i, g) in run.fences.iter().enumerate() {
        let mut data = h.dev.read(g.blk, g.nblk).unwrap().to_vec();
        if i == 1 {
            data[BLK + 100] ^= 1;
        }
        d.write(g.blk, data, &[]).unwrap();
    }
    let meta = h.dev.read(run.meta_blk, run.meta_nblk).unwrap();
    d.write(run.meta_blk, meta.to_vec(), &[]).unwrap();
    assert!(matches!(
        run::load_chunk(&mut d, &run, 1),
        Err(StoreError::Corrupt(_))
    ));
    let s = run.page_starts(&mut d, 1).unwrap()[1].clone();
    assert!(matches!(
        run::get_in_chunk(&mut d, &run, 1, s.id, &s.key),
        Err(StoreError::Corrupt(_))
    ));
    assert!(run::load_chunk(&mut d, &run, 0).is_ok());
    let meta = h.dev.read(run.meta_blk, run.meta_nblk).unwrap();
    let mut bad = meta.to_vec();
    bad[40] ^= 0x10;
    let mut d = MemBlocks::new();
    let blk = d.alloc(run.meta_nblk).unwrap();
    d.write(blk, bad, &[]).unwrap();
    assert!(matches!(
        run::load_meta(&mut d, blk, run.meta_nblk, run.meta_crc),
        Err(StoreError::Corrupt(_))
    ));
}

/// The page crcs and bloom words are read from the meta extent on demand (adr 0759):
/// a meta page that rots after the mount fails exactly the reads that need it, with `Corrupt`, never a wrong answer;
/// starts and fences remain resident.
#[test]
fn lazily_read_meta_pages_are_checked_against_the_resident_page_crcs() {
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    for i in 0..30000u32 {
        h.put(1, format!("k{i:05}").as_bytes(), &[5u8; 300]);
    }
    h.flush();
    let run = h.lsm.man.top()[0].clone();
    assert!(
        run.fences.len() > 8 && run.meta_nblk >= 2,
        "{}",
        run.meta_nblk
    );
    // as at a mount: the resident part from the extent, then every key through on-demand meta reads
    let mut m = run::load_meta(&mut h.dev, run.meta_blk, run.meta_nblk, run.meta_crc).unwrap();
    m.place = run.place.clone();
    assert_eq!(m, *run);
    for i in (0..30000u32).step_by(7) {
        let k = format!("k{i:05}");
        let p = read::probe_run(
            &mut h.dev,
            &m,
            OmapId::test(1),
            k.as_bytes(),
            bloom::hash(OmapId::test(1), k.as_bytes()),
        );
        assert!(matches!(p, Ok(mem::Probe::Hit(Some(_)))), "{k}");
    }
    // Resident fences and compact starts remain a small fraction of the data
    assert!(
        (m.ram() as u64) * 50 < m.data_bytes(),
        "resident {} of {} data bytes",
        m.ram(),
        m.data_bytes()
    );
    // rot one byte in a meta page holding a chunk's page CRCs: reads of that chunk fail, others still answer
    let mut d = MemBlocks::new();
    for g in &run.fences {
        d.write(g.blk, h.dev.read(g.blk, g.nblk).unwrap().to_vec(), &[])
            .unwrap();
    }
    let mut meta = h.dev.read(run.meta_blk, run.meta_nblk).unwrap().to_vec();
    let ci = run.fences.len() / 2;
    let (sb, sn) = run.detail_exts(ci)[1];
    let at = (sb - run.meta_blk) as usize * BLK + 7;
    meta[at] ^= 0x40;
    d.write(run.meta_blk, meta, &[]).unwrap();
    assert!(matches!(
        run::load_meta(&mut d, run.meta_blk, run.meta_nblk, run.meta_crc),
        Err(StoreError::Corrupt(_))
    ));
    assert!(matches!(
        run.chunk_crcs(&mut d, ci),
        Err(StoreError::Corrupt(_))
    ));
    let f = &run.fences[ci];
    let p = read::probe_run(
        &mut d,
        &run,
        f.last_id,
        &f.last,
        bloom::hash(f.last_id, &f.last),
    );
    assert!(matches!(p, Err(StoreError::Corrupt(_))), "{p:?}");
    let clean = (0..run.fences.len())
        .find(|&i| {
            run.detail_exts(i)
                .iter()
                .all(|&(b, n)| b + u64::from(n) <= sb || b >= sb + u64::from(sn))
        })
        .expect("a chunk whose meta pages are clean");
    let f = &run.fences[clean];
    let p = read::probe_run(
        &mut d,
        &run,
        f.last_id,
        &f.last,
        bloom::hash(f.last_id, &f.last),
    );
    assert!(matches!(p, Ok(mem::Probe::Hit(Some(_)))), "{p:?}");
}

/// Format pin for flushed and merged runs (including moved chunks).
#[test]
fn format6_meta_extents_are_pinned() {
    let (digest, sketches) = meta_extent_digest();
    assert_eq!(
        // Sub-4KiB tails repack again; this restores the earlier placement digest.
        // The OLSMRUN6 encoding is unchanged.
        digest,
        3_293_454_628,
        "format 6 meta extent bytes changed: encoding or chunk placement"
    );
    assert_eq!(
        sketches, 16,
        "every flushed and merged run carries its sketch"
    );
}

/// Digest of the meta extents of 8 flushed runs and of the merge of the oldest of them (moved chunks included), each
/// read back by the mount; and how many loaded with a sketch.
fn meta_extent_digest() -> (u32, usize) {
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    let val = vec![7u8; 1000];
    for r in 0..8u64 {
        for i in 0..260u32 {
            h.lsm.active.put(
                h.lsn + 1,
                OmapId::from_parts(1 << 54, r as u32, u64::MAX - r),
                Bytes::from(format!("k{i:05}")),
                b(&val),
            );
            h.lsn += 1;
        }
        h.flush();
    }
    let mut digest = 0u32;
    let mut sketches = 0usize;
    let mut fold = |h: &mut H<MemBlocks>, runs: &[std::sync::Arc<RunMeta>]| {
        for r in runs {
            let b = h.dev.read(r.meta_blk, r.meta_nblk).unwrap();
            digest = digest.rotate_left(5) ^ codec::crc(&b);
            // the mount reads it back (resident part), every key through on-demand meta reads
            let m = run::load_meta(&mut h.dev, r.meta_blk, r.meta_nblk, r.meta_crc).unwrap();
            assert_eq!(m.sketch, r.sketch, "the loaded sketch is the written one");
            sketches += usize::from(m.sketch.is_some());
            for f in &m.fences {
                let p = read::probe_run(
                    &mut h.dev,
                    &m,
                    f.last_id,
                    &f.last,
                    bloom::hash(f.last_id, &f.last),
                );
                assert!(matches!(p, Ok(mem::Probe::Hit(Some(_)))));
            }
        }
    };
    let flushed: Vec<_> = h.lsm.man.top().to_vec();
    fold(&mut h, &flushed);
    let p = pick_top(&mut h.lsm.man, false);
    let out = job::merge(p, &mut h.dev).unwrap();
    assert!(out.moved > 0);
    let outs: Vec<_> = out.runs.iter().cloned().map(std::sync::Arc::new).collect();
    fold(&mut h, &outs);
    (digest, sketches)
}

// ------------------------------------------------------------------ sim crash cuts

const MAN_BLK: u64 = 0;
/// Blocks reserved for the test manifest; run blocks start after it.
const MAN_BLKS: u32 = 64;
const SIM_BYTES: u64 = 256 << 20;

/// Test stand-in for the manifest txn (atomic as the real record-only txn): two slots of `MAN_BLKS / 2` blocks, each
/// `len u32 | crc u32 | gen u64 | flushed_lsn u64 | n u32 | (len u16 | desc)*`; a write goes to the slot not holding
/// the newest valid copy, a read takes the newest valid one, so a torn write leaves the previous manifest.
const SLOT_BLKS: u32 = MAN_BLKS / 2;

fn manifest_slot(b: &[u8]) -> Option<(u64, Vec<u8>)> {
    let mut d = Dec::new(b);
    let (len, crc) = (d.u32()? as usize, d.u32()?);
    let p = d.bytes(len)?;
    if len < 8 || codec::crc(p) != crc {
        return None;
    }
    Some((Dec::new(p).u64()?, p[8..].to_vec()))
}

fn newest_slot(s: &mut SimBlocks) -> Result<Option<(u32, u64, Vec<u8>)>, StoreError> {
    let mut best = None;
    for i in 0..2 {
        let b = s.read(MAN_BLK + (i * SLOT_BLKS) as u64, SLOT_BLKS)?;
        if let Some((g, p)) = manifest_slot(&b)
            && best.as_ref().is_none_or(|x: &(u32, u64, Vec<u8>)| g > x.1)
        {
            best = Some((i, g, p));
        }
    }
    Ok(best)
}

fn write_manifest(s: &mut SimBlocks, man: &Manifest) -> Result<(), StoreError> {
    let (slot, generation) = newest_slot(s)?.map_or((0, 1), |(i, g, _)| (1 - i, g + 1));
    let mut p = Enc::new();
    p.u64(generation)
        .u64(man.flushed_lsn)
        .u32(man.runs().count() as u32);
    for r in man.runs() {
        let d = RunDesc::of(r).encode();
        p.u16(d.len() as u16).bytes(&d);
    }
    let mut e = Enc::new();
    e.u32(p.b.len() as u32).u32(codec::crc(&p.b)).bytes(&p.b);
    assert!(
        e.b.len() <= SLOT_BLKS as usize * BLK,
        "test manifest slot too small"
    );
    e.pad_to(SLOT_BLKS as usize * BLK);
    s.write(MAN_BLK + (slot * SLOT_BLKS) as u64, e.b, &[])?;
    s.sync()
}

fn read_manifest(s: &mut SimBlocks, n0: u64) -> Option<Manifest> {
    let (_, _, p) = newest_slot(s).unwrap()?;
    let mut d = Dec::new(&p);
    let flushed = d.u64()?;
    let n = d.u32()?;
    let recs: Vec<RunDesc> = (0..n)
        .map(|_| {
            let l = d.u16().unwrap() as usize;
            RunDesc::decode(d.bytes(l).unwrap()).unwrap()
        })
        .collect();
    Some(Manifest::mount(n0, flushed, &recs, s).expect("a committed manifest must mount"))
}

fn contents(
    lsm: &Olsm,
    rd: &mut impl ChunkRead,
    ids: &[u64],
) -> Result<Vec<(u64, Bytes, Bytes)>, StoreError> {
    let mut v = Vec::new();
    for &id in ids {
        for (k, val) in lsm.list(rd, OmapId::test(id), None, b"", usize::MAX)?.0 {
            v.push((id, k, val));
        }
    }
    Ok(v)
}

/// Fill `h` with one memtable worth of data per call (deterministic).
fn fill(lsm: &mut Olsm, lsn: &mut u64, round: u64) {
    fill_keys(lsm, lsn, round, 600)
}

/// [`fill`] over `keys` keys per object (a large key space grows the data, so partitions outgrow the stay class).
fn fill_keys(lsm: &mut Olsm, lsn: &mut u64, round: u64, keys: u64) {
    let mut rng = Rng::new(round);
    for i in 0..400u64 {
        *lsn += 1;
        let id = i % 3;
        let mut v = vec![0u8; rng.below(700) as usize];
        rng.fill(&mut v);
        lsm.active.put(
            *lsn,
            OmapId::test(id),
            b(format!("k{:04}", rng.below(keys)).as_bytes()),
            Bytes::from(v),
        );
    }
    *lsn += 1;
    lsm.active
        .del_range(*lsn, OmapId::test(2), b(b"k0100"), Some(b(b"k0200")));
}

/// Committed state of a crash phase: `rounds` flushes, tier-0 merges whenever tier 0 is full (`tail`: also after
/// the last flush), manifest written.
fn crash_base(s: &mut SimBlocks, n0: u64, rounds: u64, tail: bool, keys: u64) -> (Olsm, u64) {
    let mut lsm = Olsm::new(Manifest::new(n0));
    let mut lsn = 0;
    for round in 0..rounds {
        fill_keys(&mut lsm, &mut lsn, round, keys);
        lsm.freeze();
        let f = lsm.frozen.clone().unwrap();
        let id = lsm.man.alloc_run_id();
        let (run, _) = job::flush(&f, id, s).unwrap().unwrap();
        lsm.flush_done(run);
        while lsm.man.top().len() >= FAN && (tail || round + 1 < rounds) {
            // the crash matrix below cuts a tier-0 merge, a push-down and an in-place merge at every IO event: it needs
            // that merge type, so it picks the size-tiered arm of the one pick function (a GC pick moves the same data
            // on another path)
            let p = lsm.man.pick_sized().unwrap();
            assert_eq!(p.src_tier, 0);
            let inputs = p.inputs.clone();
            let out = job::merge(p, s).unwrap();
            lsm.man.install_gc_prefix(&inputs, out.runs, out.residuals);
        }
    }
    write_manifest(s, &lsm.man).unwrap();
    (lsm, lsn)
}

/// Phase "column": more flushes over the base (each with point deletes over older data), merges by the policy,
/// until it picks a column merge (inputs from more than one tier, adr 0610 am. 6); the manifest before it committed.
fn column_base(s: &mut SimBlocks, lsm: &mut Olsm, lsn: &mut u64) -> MergePick {
    for round in 200..400 {
        while let Some(p) = lsm.man.pick_merge(false) {
            if p.inputs.iter().any(|r| r.place.tier != p.src_tier) {
                write_manifest(s, &lsm.man).unwrap();
                return p;
            }
            let inputs = p.inputs.clone();
            let out = job::merge(p, s).unwrap();
            lsm.man.install_gc_prefix(&inputs, out.runs, out.residuals);
        }
        fill(lsm, lsn, round);
        // point deletes over older data: tombstones whose shadowed puts sit in deeper tiers
        for i in 0..300u64 {
            *lsn += 1;
            lsm.active
                .del(*lsn, OmapId::test(1), b(format!("k{i:04}").as_bytes()));
        }
        lsm.freeze();
        let f = lsm.frozen.clone().unwrap();
        let id = lsm.man.alloc_run_id();
        let (run, _) = job::flush(&f, id, s).unwrap().unwrap();
        lsm.flush_done(run);
    }
    panic!("no column merge picked");
}

/// Crash at every IO event of a flush, a tier-0 merge, a partition push-down merge, a partition in-place merge and a
/// column merge, each with its manifest commit: after remount the state is exactly the old or the new committed one and every
/// chunk of every committed run verifies.
#[test]
#[cfg_attr(
    not(feature = "soak"),
    ignore = "T4: soak: cargo test -p store --features soak"
)]
fn olsm_crash_cuts_of_flush_merge_and_manifest() {
    let ids = [0u64, 1, 2];
    let cfg = SimConfig::new(SIM_BYTES);
    let end = SIM_BYTES / BLK as u64;
    // (phase, n0, flushes before the cut job)
    for (phase, n0, rounds) in [
        ("flush", 1, 8),
        ("merge", 1, 8),
        ("push", 1, 8 * FAN as u64),
        ("stay", 1 << 40, 8 * FAN as u64),
        ("column", 1, 8 * FAN as u64),
    ] {
        let mut k = 1u64;
        loop {
            let disk = SimDisk::new(cfg.clone());
            let mut s = SimBlocks::new(disk.queue(), MAN_BLKS as u64, end);
            // push: 4x the key space, so the partitions grow above the stay class (adr 0610 am. 6)
            let keys = if phase == "push" { 1 << 20 } else { 600 };
            let (mut lsm, mut lsn) = crash_base(&mut s, n0, rounds, phase != "merge", keys);
            let mut col = (phase == "column").then(|| column_base(&mut s, &mut lsm, &mut lsn));
            let old = contents(&lsm, &mut s, &ids).unwrap();
            if phase == "flush" {
                fill(&mut lsm, &mut lsn, 100);
            }
            // New state: the memtable (if any) over the runs; a merge does not change contents.
            let expect_new = contents(&lsm, &mut s, &ids).unwrap();
            let mut new_lsm = lsm;
            disk.arm_crash(disk.events() + k);
            let res = (|| -> Result<(), StoreError> {
                if phase == "flush" {
                    new_lsm.freeze();
                    let f = new_lsm.frozen.clone().unwrap();
                    let id = new_lsm.man.alloc_run_id();
                    let (run, _) = job::flush(&f, id, &mut s)?.unwrap();
                    new_lsm.flush_done(run);
                } else if let Some(p) = col.take() {
                    let (inputs, dst) = (p.inputs.clone(), p.dst_tier);
                    assert!(p.bottom && dst > p.src_tier, "{p:?}");
                    let out = job::merge(p, &mut s)?;
                    assert!(out.runs.iter().all(|r| r.place.tier == dst));
                    new_lsm
                        .man
                        .install_gc_prefix(&inputs, out.runs, out.residuals);
                } else {
                    // same reason as `crash_base`: this cut must be the phase's merge type
                    let p = new_lsm.man.pick_sized().expect("a merge is due");
                    assert_eq!(p.src_tier, (phase != "merge") as u32, "{phase}");
                    let inputs = p.inputs.clone();
                    let out = job::merge(p, &mut s)?;
                    let tier = (phase != "merge") as u32 + (phase != "stay") as u32;
                    assert!(out.runs.iter().all(|r| r.place.tier == tier), "{phase}");
                    new_lsm
                        .man
                        .install_gc_prefix(&inputs, out.runs, out.residuals);
                }
                write_manifest(&mut s, &new_lsm.man)
            })();
            let crashed = disk.crashed();
            assert!(res.is_ok() || crashed, "{res:?}");
            let img = if crashed {
                disk.crash_image(CrashPolicy::MIXED)
            } else {
                disk.image()
            };
            let disk2 = SimDisk::from_image(&img, cfg.clone());
            let mut s2 = SimBlocks::new(disk2.queue(), MAN_BLKS as u64, end);
            let man = read_manifest(&mut s2, n0)
                .unwrap_or_else(|| panic!("{phase} k {k}: a manifest is always committed"));
            let lsm2 = Olsm::new(man);
            let got = contents(&lsm2, &mut s2, &ids).expect("every committed run verifies");
            assert!(
                got == old || got == expect_new,
                "{phase} cut {k}: neither old nor new state"
            );
            if !crashed {
                assert_eq!(got, expect_new);
                break;
            }
            k += 1;
        }
        assert!(k > 3, "{phase}: crash matrix too short ({k})");
    }
}

/// Merge demand of FIFO set/rm on one hot object (the lab cell "ls", adr 0610 am. 6): `clients` key ranges of one
/// object filled to `live` keys, then rounds in which every client puts its 256 next keys or removes its 256 oldest
/// (alternating). A flush at `n0`; after each flush the merges the policy picks run to quiescence (a merge slot that
/// keeps up: the counts are what the policy asks for).
#[derive(Debug, Default)]
pub(super) struct FifoSim {
    pub flushes: u64,
    pub merges: u64,
    pub gc_merges: u64,
    pub max_merges_per_flush: u64,
    /// Partitions and candidates the selection looked at, and its calls.
    pub visits: u64,
    pub picks: u64,
    pub max_parts: usize,
    /// Key + value bytes put / run bytes written in the churn phase.
    pub user_bytes: u64,
    pub written: u64,
    /// Highest run blocks after a flush's merges, and the live key + value bytes at the end.
    pub peak_bytes: u64,
    pub live_bytes: u64,
}

impl FifoSim {
    pub fn per_flush(&self) -> f64 {
        self.merges as f64 / self.flushes as f64
    }
    pub fn wa(&self) -> f64 {
        self.written as f64 / self.user_bytes as f64
    }
    pub fn peak(&self) -> f64 {
        self.peak_bytes as f64 / self.live_bytes as f64
    }
}

pub(super) fn fifo_sim(n0: u64, clients: u64, live: u64, vlen: usize, rounds: u64) -> FifoSim {
    let mut h = H::new(MemBlocks::new(), n0);
    let mut st = FifoSim::default();
    let key = |c: u64, i: u64| format!("c{c:03}-{i:010}").into_bytes();
    let v = vec![7u8; vlen];
    let kv = (key(0, 0).len() + vlen) as u64;
    let flush = |h: &mut H<MemBlocks>, st: &mut FifoSim| {
        h.flush();
        st.flushes += 1;
        let mut n = 0;
        loop {
            let v0 = h.lsm.man.pick_visits();
            let p = h.lsm.man.pick_merge(false);
            st.visits += h.lsm.man.pick_visits() - v0;
            st.picks += 1;
            let Some(p) = p else { break };
            n += 1;
            st.gc_merges += p.gc as u64;
            let inputs = p.inputs.clone();
            let out = job::merge(p, &mut h.dev).unwrap();
            h.lsm
                .man
                .install_gc_prefix(&inputs, out.runs, out.residuals);
            for (b, nb) in out.freed {
                h.dev.free(b, nb);
            }
        }
        st.merges += n;
        st.max_merges_per_flush = st.max_merges_per_flush.max(n);
        st.max_parts = st
            .max_parts
            .max(h.lsm.man.tiers.iter().map(|t| t.len()).sum());
        st.peak_bytes = st.peak_bytes.max(h.dev.live_blocks * BLK as u64);
        // quiescent: the shard's garbage share is below the routine target (adr 0610 am. 5)
        let (sp, (num, den)) = (h.lsm.man.space(), manifest::GC_AMP);
        let g = h.lsm.man.garbage(&sp);
        assert!(
            g * num < sp.bytes * (num - den) || g == 0,
            "garbage {g} of {sp:?}"
        );
    };
    // per client: next key to put, oldest key present
    let mut cl: Vec<(u64, u64)> = vec![(0, 0); clients as usize];
    for i in 0..live {
        let c = &mut cl[(i % clients) as usize];
        h.put(1, &key(i % clients, c.0), &v);
        c.0 += 1;
        if h.lsm.active.bytes() as u64 >= n0 {
            flush(&mut h, &mut st);
        }
    }
    flush(&mut h, &mut st);
    let w0 = h.dev.written;
    st = FifoSim {
        max_parts: st.max_parts,
        peak_bytes: st.peak_bytes,
        ..FifoSim::default()
    };
    for r in 0..rounds {
        for (c, (next, old)) in cl.iter_mut().enumerate() {
            for _ in 0..256 {
                if r % 2 == 0 {
                    h.put(1, &key(c as u64, *next), &v);
                    st.user_bytes += kv;
                    *next += 1;
                } else {
                    h.del(1, &key(c as u64, *old));
                    *old += 1;
                }
            }
            if h.lsm.active.bytes() as u64 >= n0 {
                flush(&mut h, &mut st);
            }
        }
    }
    st.written = h.dev.written - w0;
    st.live_bytes = cl.iter().map(|(n, o)| n - o).sum::<u64>() * kv;
    let mut rng = Rng::new(1);
    h.check(&mut rng);
    st
}

/// The merge storm of the hot-object cell (adr 0610 am. 6): before, every flush's tombstones made its group look
/// mostly garbage, push-downs reclaimed nothing and cut ever smaller partitions (lab: 1000s of merges per flush, pick
/// scans over 100k runs). Now a merge is picked only where it reclaims or bounds the read cost: merges per flush,
/// the selection's work per pick and the partitions stay bounded, and every quiescent point is below the space
/// target. Release numbers: doc/perf/olsm-pick-20261028.md.
#[test]
fn fifo_hot_object_merges_stay_bounded() {
    // 64 clients, 25k keys of 115 B, n0 = 512 KiB (lab shape: live a few n0)
    let st = fifo_sim(512 << 10, 64, 25_000, 100, 64);
    eprintln!(
        "fifo: merges/flush {:.2} (max {}) gc {} visits/pick {:.1} parts {} WA {:.2} peak/live {:.2} {st:?}",
        st.per_flush(),
        st.max_merges_per_flush,
        st.gc_merges,
        st.visits as f64 / st.picks as f64,
        st.max_parts,
        st.wa(),
        st.peak()
    );
    assert!(st.flushes >= 16, "{st:?}");
    assert!(st.per_flush() <= 2.0, "merges per flush {st:?}");
    assert!(
        st.max_parts as u64 <= 4 * st.live_bytes / (512 << 10) + 8,
        "partitions {st:?}"
    );
    assert!(
        st.visits <= 4 * st.picks * st.max_parts as u64,
        "pick work {st:?}"
    );
    assert!(st.wa() <= 7.0, "WA {st:?}");
}

/// An overwrite replaces the key handle too: the old key slice (of an older WAL record) is released, and the RAM
/// charged stays that of one entry.
#[test]
fn memtable_overwrite_releases_old_key_buffer() {
    let mut m = Memtable::new();
    let old = Bytes::from(b"key1-old-record".to_vec());
    m.put(1, OmapId::test(7), old.slice(..4), b(b"v1"));
    let one = m.bytes();
    let new = Bytes::from(b"key1-new-record".to_vec());
    m.put(2, OmapId::test(7), new.slice(..4), b(b"v2"));
    assert_eq!(m.entries(), 1);
    assert_eq!(m.bytes(), one);
    assert!(
        old.is_unique(),
        "the overwritten entry still pins the old key buffer"
    );
    assert_eq!(
        m.probe(OmapId::test(7), b"key1"),
        mem::Probe::Hit(Some(b(b"v2")))
    );
}

/// Emptiness is content, not lsn: ops applied at lsn 0 (S7 upgrade batch on a fresh store) make the memtable non-empty.
#[test]
fn memtable_with_ops_at_lsn_zero_is_not_empty() {
    let mut m = Memtable::new();
    assert!(m.is_empty());
    m.put(0, OmapId::test(7), b(b"k"), b(b"v"));
    assert!(!m.is_empty());
    m.put(3, OmapId::test(8), b(b"k"), b(b"v"));
    assert_eq!((m.lsn_lo(), m.lsn_hi()), (0, 3));
    let mut r = Memtable::new();
    r.del_range(0, OmapId::test(7), Bytes::new(), None);
    assert!(!r.is_empty(), "a range tombstone is content");
}

/// An event-driven reader: misses queue each range once; a test round explicitly lands them.
struct ScanReader<'a> {
    counts: read::ListCounts,
    dev: &'a mut MemBlocks,
    cache: cache::RunCache,
    wants: Vec<(u64, u64, u32)>,
    hints: Vec<(u64, u32)>,
    enabled: bool,
    chunks: usize,
}

impl<'a> ScanReader<'a> {
    fn new(dev: &'a mut MemBlocks, enabled: bool) -> Self {
        Self {
            dev,
            counts: read::ListCounts::default(),
            cache: cache::RunCache::new(1 << 24),
            wants: Vec::new(),
            hints: Vec::new(),
            enabled,
            chunks: 1,
        }
    }
    fn land(&mut self) {
        for (tok, blk, nblk) in self.wants.drain(..) {
            self.cache
                .done(tok, Some(self.dev.read(blk, nblk).unwrap()));
        }
    }
}

impl ChunkRead for ScanReader<'_> {
    fn list_counts(&mut self, c: read::ListCounts) {
        self.counts.keys += c.keys;
        self.counts.point_tombstones += c.point_tombstones;
        self.counts.shadowed_versions += c.shadowed_versions;
    }
    fn read(&mut self, blk: u64, nblk: u32) -> Result<Bytes, StoreError> {
        if let Some(b) = self.cache.get(blk, nblk) {
            return Ok(b);
        }
        if !self.cache.pending(blk, nblk) {
            let t = self.cache.start(blk, nblk);
            self.wants.push((t, blk, nblk));
        }
        Err(StoreError::Miss)
    }
    fn scan_prefetch(&self) -> bool {
        self.enabled
    }
    fn scan_prefetch_chunks(&self) -> usize {
        self.chunks
    }
    fn prefetch(&mut self, blk: u64, nblk: u32) {
        self.hints.push((blk, nblk));
    }
}

#[test]
fn scan_batches_every_missing_head_before_merging_and_hints_next_fences_once() {
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    for r in 0..3u32 {
        for i in 0..1500u32 {
            h.put(1, format!("k{:06}", i * 3 + r).as_bytes(), &[r as u8; 200]);
        }
        h.flush();
    }
    let src = h.lsm.sources();
    for (enabled, chunks) in [(false, 1), (true, 1), (true, 4)] {
        let mut rd = ScanReader::new(&mut h.dev, enabled);
        rd.chunks = chunks;
        assert!(matches!(
            read::list(&src, &mut rd, OmapId::test(1), None, b"", 16),
            Err(StoreError::Miss)
        ));
        // Each head requests data and CRCs together, with no preceding starts read.
        assert_eq!(rd.wants.len(), if enabled { 6 } else { 2 });
        assert!(
            rd.hints.is_empty(),
            "all demanded heads precede speculation"
        );
        while !rd.wants.is_empty() {
            rd.land();
            match read::list(&src, &mut rd, OmapId::test(1), None, b"", 16) {
                Ok((page, more)) => {
                    assert!(more);
                    assert_eq!(page.len(), 16);
                    assert_eq!(&page[0].0[..], b"k000000");
                    assert_eq!(&page[15].0[..], b"k000015");
                    break;
                }
                Err(StoreError::Miss) => {}
                other => panic!("unexpected listing: {other:?}"),
            }
        }
        let mut expected: Vec<_> = src
            .top
            .iter()
            .flat_map(|r| r.fences.iter().skip(1).take(chunks))
            .map(|f| (f.blk, f.nblk))
            .collect();
        expected.sort_unstable();
        rd.hints.sort_unstable();
        assert_eq!(rd.hints, if enabled { expected } else { vec![] });
    }
}

#[test]
fn scan_batched_paged_prefix_object_boundaries_duplicates_and_range_tombstones() {
    let mut h = H::new(MemBlocks::new(), 128 << 10);
    for round in 0..FAN as u32 {
        for id in 1..=3 {
            for i in 0..500u32 {
                h.put(id, format!("a/{i:06}").as_bytes(), &[round as u8; 200]);
                if i % 7 == 0 {
                    h.put(id, format!("z/{i:06}").as_bytes(), b"other-prefix");
                }
            }
        }
        h.flush();
    }
    h.merges();
    assert!(
        h.lsm.man.tiers[0].len() >= 3,
        "listing crosses partition segments"
    );
    h.del_range(2, b"a/000100", Some(b"a/000400"));
    h.put(2, b"a/000200", b"newer-than-range");
    h.del(2, b"a/000499");
    h.flush();
    for id in [1, 2, 3, 4] {
        for prefix in [b"".as_slice(), b"a/", b"z/", b"none/"] {
            let want: Vec<_> =
                h.r.iter()
                    .filter(|((oid, k), _)| *oid == id && k.starts_with(prefix))
                    .map(|((_, k), v)| (b(k), b(v)))
                    .collect();
            let mut rd = ScanReader::new(&mut h.dev, true);
            rd.chunks = 4;
            let mut got = Vec::new();
            let mut after: Option<Bytes> = None;
            loop {
                let result = loop {
                    match read::list(
                        &h.lsm.sources(),
                        &mut rd,
                        OmapId::test(id),
                        after.as_deref(),
                        prefix,
                        17,
                    ) {
                        Err(StoreError::Miss) => {
                            assert!(!rd.wants.is_empty());
                            rd.land();
                        }
                        r => break r.unwrap(),
                    }
                };
                let (page, more) = result;
                after = page.last().map(|(k, _)| k.clone());
                got.extend(page);
                rd.cache.op_done();
                if !more {
                    break;
                }
                assert!(after.is_some());
            }
            assert_eq!(got, want, "object={id}, prefix={prefix:?}");
        }
    }
}

/// Drive [`read::list_page`] to the end of the object the way the executor does: a visit-budget stop continues at the
/// returned position, a refused read (`Miss`) lands the chunks and continues at the returned position. Checks the
/// position moves forward only and every call's entries ascend past the earlier ones; returns the entries, the calls
/// that ended on the visit budget and the refused calls.
fn list_all(
    h: &mut H<MemBlocks>,
    id: u64,
    from: &[u8],
    prefix: &[u8],
    page: usize,
    visits: usize,
    prefetch: bool,
) -> (Vec<(Bytes, Bytes)>, usize, usize) {
    let src = h.lsm.sources();
    let mut rd = ScanReader::new(&mut h.dev, prefetch);
    let q = read::ListQuery {
        id: OmapId::test(id),
        prefix,
        max: page,
        max_bytes: usize::MAX,
        visits,
    };
    let (mut all, mut resumes, mut misses) = (Vec::new(), 0, 0);
    let mut after: Option<(Bytes, bool)> = None;
    let mut pos = read::ListPos::new(from, false);
    loop {
        let mut out = Vec::new();
        let more = loop {
            let before = pos.clone();
            match read::list_page(&src, &mut rd, &q, &mut pos, &mut out) {
                Ok(read::ListEnd::Done { more }) => break more,
                Ok(read::ListEnd::Resume) => {
                    resumes += 1;
                    assert!(
                        (&pos.from[..], pos.excl) >= (&before.from[..], before.excl),
                        "the position moves forward"
                    );
                }
                Err(StoreError::Miss) => {
                    misses += 1;
                    assert!(!rd.wants.is_empty());
                    rd.land();
                }
                Err(e) => panic!("{e:?}"),
            }
        };
        rd.cache.op_done();
        if let (Some((last, _)), Some((first, _))) = (&after, out.first()) {
            assert!(first > last, "pages ascend");
        }
        all.extend(out.iter().cloned());
        if !more {
            return (all, resumes, misses);
        }
        let last = out.last().expect("a page with more after it").0.clone();
        after = Some((last.clone(), true));
        pos = read::ListPos {
            from: last,
            excl: true,
        };
    }
}

/// A span of deleted keys costs the listing one call per `visits` entries, never one call over the whole span, and the
/// listing in such steps (also with every cold chunk refused) is exactly the unbounded one: puts, point deletes, range
/// deletes and rewrites across runs and partitions, pages cut at every size, from the start and from a key.
#[test]
fn list_page_bounds_work_over_deleted_keys_and_resumes_exactly() {
    let mut h = H::new(MemBlocks::new(), 128 << 10);
    for round in 0..FAN as u32 {
        for id in 1..=2 {
            for i in 0..1200u32 {
                h.put(id, format!("a/{i:06}").as_bytes(), &[round as u8; 120]);
            }
        }
        h.flush();
    }
    h.merges();
    // The first 1000 of object 1's 1200 keys are point-deleted in a newer run, a range of object 2 by a range tombstone.
    for i in 0..1000u32 {
        h.del(1, format!("a/{i:06}").as_bytes());
    }
    h.del_range(2, b"a/000100", Some(b"a/000900"));
    h.flush();
    h.put(2, b"a/000500", b"rewritten");
    h.del(2, b"a/001100");
    h.flush();
    for id in [1u64, 2, 3] {
        for (from, prefix) in [
            (&b""[..], &b""[..]),
            (b"a/000300", b""),
            (b"", b"a/0005"),
            (b"", b"zz"),
        ] {
            let want: Vec<_> =
                h.r.iter()
                    .filter(|((oid, k), _)| *oid == id && &k[..] >= from && k.starts_with(prefix))
                    .map(|((_, k), v)| (b(k), b(v)))
                    .collect();
            for page in [1usize, 17, 4096] {
                for visits in [1usize, 7, 100, usize::MAX] {
                    // with the scan prefetch off a refusal names only the first missing head: the position it
                    // leaves must still cover everything the page already holds
                    for prefetch in [true, false] {
                        let (got, resumes, misses) =
                            list_all(&mut h, id, from, prefix, page, visits, prefetch);
                        assert!(
                            got == want,
                            "object {id} from {from:?} prefix {prefix:?} page {page} visits {visits} prefetch {prefetch}: {} entries, want {}",
                            got.len(),
                            want.len()
                        );
                        assert!(misses > 0 || want.is_empty(), "cold chunks were refused");
                        if visits == usize::MAX {
                            assert_eq!(resumes, 0);
                        }
                    }
                }
            }
        }
    }
    // With 100 visits per call the 1000 deleted keys require repeated budget stops. Cold-read retries can also
    // advance the cursor, so the number of explicit budget stops depends on where chunks and partitions end.
    let (got, resumes, _) = list_all(&mut h, 1, b"", b"", 4096, 100, true);
    assert_eq!(got.len(), 200);
    assert!((9..=11).contains(&resumes), "budget stops: {resumes}");
}

/// With the scan prefetch off a refusal names only the first missing head, and the listing page keeps the entries it
/// merged before it: the position the call leaves has to be where the merge stands, not where the call began, or the
/// retry lists those entries again. Runs of several chunks each, interleaved keys, newer deletes and rewrites.
#[test]
fn list_page_without_prefetch_continues_where_the_refused_merge_stood() {
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    for r in 0..3u32 {
        for i in 0..1500u32 {
            h.put(1, format!("k{:06}", i * 3 + r).as_bytes(), &[r as u8; 200]);
        }
        h.flush();
    }
    for i in (0..4500u32).step_by(7) {
        h.del(1, format!("k{i:06}").as_bytes());
    }
    for i in (3..4500u32).step_by(11) {
        h.put(1, format!("k{i:06}").as_bytes(), &[9; 150]);
    }
    h.flush();
    let want: Vec<_> =
        h.r.iter()
            .filter(|((oid, _), _)| *oid == 1)
            .map(|((_, k), v)| (b(k), b(v)))
            .collect();
    assert!(want.len() > 3000);
    for page in [100usize, 4096] {
        for visits in [50usize, usize::MAX] {
            let (got, _, misses) = list_all(&mut h, 1, b"", b"", page, visits, false);
            assert!(
                got == want,
                "page {page} visits {visits}: {} entries, want {}",
                got.len(),
                want.len()
            );
            assert!(misses > 10, "the runs span many chunks: {misses} refusals");
        }
    }
}

/// A listing segment ends at a deeper tier's partition bound. A newer run's range tombstone that reaches past that bound
/// seeks the older cursors past it; when one of them is refused there, the retry position must stop at the segment end:
/// the keys between the bound and the range end that are newer than the range (here the range's own run's put) belong
/// to the next segment and are not decided yet. (8 x 8 Mi lab, scan after the range-delete mix: such keys went missing
/// from listings while point reads found them.)
#[test]
fn a_refusal_after_a_range_seek_past_the_segment_end_keeps_the_newer_keys_behind_it() {
    let key = |i: u32| format!("a/{i:06}").into_bytes();
    let mut h = H::new(MemBlocks::new(), 128 << 10);
    for round in 0..FAN as u32 {
        for i in 0..3000u32 {
            h.put(1, &key(i), &[round as u8; 120]);
        }
        h.flush();
    }
    h.merges_sized();
    assert!(h.lsm.man.top().is_empty(), "the flushes moved below tier 0");
    let idx = |k: &[u8]| -> u32 { std::str::from_utf8(&k[2..]).unwrap().parse().unwrap() };
    let parts = &h.lsm.man.tiers[0];
    assert!(parts.len() >= 3, "tier 1 is partitioned");
    let bounds: Vec<u32> = parts.iter().skip(1).map(|p| idx(&p.lo.key)).collect();
    // An older tier-0 run spans the bounds with many chunks (another value size: its chunks do not end at the bounds).
    for i in 0..3000u32 {
        h.put(1, &key(i), &[0xaa; 77]);
    }
    h.flush();
    // A bound inside one of that run's chunks (not its first): the range starts in the chunk before, so its seek to the
    // range end needs the cold chunk across the bound, and ends inside that chunk.
    let older = h.lsm.man.top()[0].clone();
    let (bound, chunk) = bounds
        .iter()
        .find_map(|&b| {
            older.fences.iter().skip(1).find_map(|f| {
                (idx(&f.first) + 2 < b && idx(&f.last) > b + 10)
                    .then(|| (b, (idx(&f.first), idx(&f.last))))
            })
        })
        .expect("a partition bound inside a chunk of the older run");
    // The newest run: a range tombstone across the bound, then a put behind the bound inside the range (newer than it).
    let (first, end, fresh) = (chunk.0 - 2, chunk.1, bound + 3);
    h.del_range(1, &key(first), Some(&key(end)));
    h.put(1, &key(fresh), b"newer-than-the-range");
    h.flush();
    assert_eq!(h.lsm.man.top().len(), 2);
    let want: Vec<_> =
        h.r.iter()
            .filter(|((oid, _), _)| *oid == 1)
            .map(|((_, k), v)| (b(k), b(v)))
            .collect();
    assert!(want.iter().any(|(k, _)| k[..] == key(fresh)[..]));
    for prefetch in [true, false] {
        for page in [1usize, 17, 4096] {
            for visits in [7usize, 100, usize::MAX] {
                let (got, _, misses) = list_all(&mut h, 1, b"", b"", page, visits, prefetch);
                let missing: Vec<_> = want
                    .iter()
                    .filter(|w| !got.contains(w))
                    .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
                    .take(4)
                    .collect();
                assert!(
                    got == want,
                    "prefetch {prefetch} page {page} visits {visits}: {} entries, want {}; missing {missing:?}",
                    got.len(),
                    want.len()
                );
                assert!(misses > 0, "cold chunks were refused");
            }
        }
    }
}

/// Fence prefix sums count every entry (puts and point tombstones) and are reconstructed identically by decode and
/// chunk moves.
#[test]
fn range_entry_bound_fence_edges_roundtrip_and_moves() {
    let mut dev = MemBlocks::new();
    let mut w = run::RunBuilder::new();
    w.push(&mut dev, OmapId::test(1), b"aaa", Some(b"v"))
        .unwrap();
    w.seal(&mut dev).unwrap();
    w.push(&mut dev, OmapId::test(1), b"zz", Some(b"v"))
        .unwrap();
    w.push(&mut dev, OmapId::test(2), b"00", None).unwrap();
    w.push(&mut dev, OmapId::test(2), b"aa", Some(b"v"))
        .unwrap();
    w.seal(&mut dev).unwrap();
    w.push(&mut dev, OmapId::test(2), b"bb", Some(b"v"))
        .unwrap();
    w.push(&mut dev, OmapId::test(2), b"cc", Some(b"v"))
        .unwrap();
    w.seal(&mut dev).unwrap();
    w.push(&mut dev, OmapId::test(4), b"\0", Some(b"v"))
        .unwrap();
    w.push(&mut dev, OmapId::test(4), b"\xff", None).unwrap();
    let (m, _) = w.finish(&mut dev, 1, 1, 10).unwrap();
    assert_eq!(m.fences.len(), 4);
    let decoded = run::load_meta(&mut dev, m.meta_blk, m.meta_nblk, m.meta_crc).unwrap();
    assert_eq!(m, decoded, "derived counts survive rebuilding at mount");
    let reads = dev.reads;
    for m in [&m, &decoded] {
        // A whole boundary chunk includes object 1's put and object 2's point tombstone: both are visited.
        assert_eq!(
            m.range_entry_upper_bound(OmapId::test(2), b"aa", b"bb", u64::MAX),
            3
        );
        assert_eq!(
            m.range_entry_upper_bound(OmapId::test(2), b"aa", b"cc", u64::MAX),
            5
        );
        assert_eq!(
            m.range_entry_upper_bound(OmapId::test(2), b"aa", b"cc", 4),
            4
        );
        assert_eq!(
            m.range_entry_upper_bound(OmapId::test(2), b"aa", b"cc", 3),
            3
        );
        assert_eq!(
            m.range_entry_upper_bound(OmapId::test(2), b"bb", b"cc", u64::MAX),
            2
        );
        assert_eq!(
            m.range_entry_upper_bound(OmapId::test(2), b"zz", b"zzz", u64::MAX),
            0
        );
        assert_eq!(
            m.range_entry_upper_bound(OmapId::test(3), b"", b"\xff", u64::MAX),
            0
        );
        assert_eq!(
            m.range_entry_upper_bound(OmapId::test(4), b"\0", b"\xff", u64::MAX),
            2
        );
        assert_eq!(
            m.range_entry_upper_bound(OmapId::test(4), b"\xff", b"\xff\0", u64::MAX),
            2
        );
        assert_eq!(m.range_entry_upper_bound(OmapId::test(2), b"", b"zz", 3), 3);
        assert_eq!(m.range_entry_upper_bound(OmapId::test(2), b"", b"zz", 0), 0);
        assert_eq!(
            m.range_entry_upper_bound(OmapId::test(2), b"aa", b"aa", u64::MAX),
            0
        );
        assert_eq!(
            m.range_entry_upper_bound(OmapId::test(2), b"cc", b"aa", u64::MAX),
            0
        );
    }
    assert_eq!(dev.reads, reads, "no reads during estimation");
    let mut moved = run::RunBuilder::new();
    moved.push_moved(&mut dev, &m, 1).unwrap();
    moved.push_moved(&mut dev, &m, 2).unwrap();
    let (moved, _) = moved.finish(&mut dev, 2, 1, 10).unwrap();
    assert_eq!(
        moved.range_entry_upper_bound(OmapId::test(2), b"aa", b"cc", u64::MAX),
        5
    );
}

/// A span holding only point tombstones has no live key but costs a scan: its bound is the tombstone count, so a
/// positive threshold below it keeps the native range tombstone instead of enumerating.
#[test]
fn range_entry_bound_counts_point_tombstone_spans() {
    let mut dev = MemBlocks::new();
    let mut w = run::RunBuilder::new();
    for i in 0..300u32 {
        w.push(
            &mut dev,
            OmapId::test(5),
            format!("k{i:04}").as_bytes(),
            None,
        )
        .unwrap();
    }
    let (m, _) = w.finish(&mut dev, 1, 1, 10).unwrap();
    assert_eq!(
        m.range_entry_upper_bound(OmapId::test(5), b"k", b"l", u64::MAX),
        300
    );
    assert_eq!(
        m.range_entry_upper_bound(OmapId::test(5), b"k", b"l", 64),
        64
    );
}

#[test]
fn range_entry_bound_counts_memtable_entries_inside_the_range_only() {
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    h.put(1, b"a", b"v");
    h.put(1, b"c", b"v");
    h.put(9, b"b", b"v");
    h.lsm.freeze().unwrap();
    h.put(1, b"b", b"new");
    h.del(1, b"a");
    let mut over = Memtable::new();
    over.put(1, OmapId::test(1), b(b"b"), b(b"newest"));
    over.put(2, OmapId::test(1), b(b"d"), b(b"v"));
    over.del(3, OmapId::test(1), b(b"c"));
    let reads = h.dev.reads;
    let src = h.lsm.sources_over(Some(&over));
    // Only `b` (overlay and active) lies in [b, c); `a`, `c` and `d` elsewhere in the object do not count.
    assert_eq!(
        src.range_entry_upper_bound(OmapId::test(1), b"b", b"c", u64::MAX),
        2
    );
    assert_eq!(
        src.range_entry_upper_bound(OmapId::test(1), b"b", b"c", 1),
        1
    );
    // Point tombstones of the memtables count: [a, d) holds overlay b, c(tomb); active a(tomb), b; frozen a, c.
    assert_eq!(
        src.range_entry_upper_bound(OmapId::test(1), b"a", b"d", u64::MAX),
        6
    );
    assert_eq!(
        src.range_entry_upper_bound(OmapId::test(9), b"a", b"z", u64::MAX),
        1
    );
    assert_eq!(
        src.range_entry_upper_bound(OmapId::test(999), b"a", b"z", u64::MAX),
        0
    );
    assert_eq!(h.dev.reads, reads);
    // The overlay's range hides all older entries, but subtracting them from a bound is unnecessary.
    over.del_range(4, OmapId::test(1), b(b""), None);
    assert_eq!(
        h.lsm.sources_over(Some(&over)).range_entry_upper_bound(
            OmapId::test(1),
            b"a",
            b"z",
            u64::MAX
        ),
        4
    );
}

#[test]
fn range_entry_bound_covers_sparse_skewed_aged_partitioned_sources() {
    let mut h = H::new(MemBlocks::new(), 512);
    for round in 0..12 {
        for id in [1, 3, 19] {
            for i in 0..96u64 {
                // Arbitrary key bytes: most share a long prefix and numeric spacing is intentionally uneven.
                let mut k = b"shared-long-prefix/".to_vec();
                k.extend_from_slice(&(i * i * 65536).to_be_bytes());
                h.put(id, &k, &[round; 24]);
                if (i + u64::from(round)) % 7 == 0 {
                    h.del(id, &k);
                }
            }
            if round % 3 == 1 {
                let a = [b"shared-long-prefix/".as_slice(), &0u64.to_be_bytes()].concat();
                let z = [
                    b"shared-long-prefix/".as_slice(),
                    &(4096u64 * 65536).to_be_bytes(),
                ]
                .concat();
                h.del_range(id, &a, Some(&z));
            }
        }
        h.flush();
        h.merges_sized();
        let reads = h.dev.reads;
        for id in [0, 1, 2, 3, 19, 20] {
            for (a, z) in [
                (b"".as_slice(), b"\xff".as_slice()),
                (b"shared-long-prefix/", b"shared-long-prefix0"),
            ] {
                let exact =
                    h.r.iter()
                        .filter(|((oid, k), _)| *oid == id && &k[..] >= a && &k[..] < z)
                        .count() as u64;
                for cap in [0, 1, 64, 1_048_576, u64::MAX] {
                    let bound =
                        h.lsm
                            .sources()
                            .range_entry_upper_bound(OmapId::test(id), a, z, cap);
                    assert!(
                        bound >= exact.min(cap),
                        "round={round}, id={id}, cap={cap}: {bound} < {exact}"
                    );
                    assert!(bound <= cap);
                }
            }
            for (lo, hi) in [(0, 1), (1, 2), (7, 19), (63, 64), (94, 96), (97, 100)] {
                let a = [
                    b"shared-long-prefix/".as_slice(),
                    &(lo * lo * 65536u64).to_be_bytes(),
                ]
                .concat();
                let z = [
                    b"shared-long-prefix/".as_slice(),
                    &(hi * hi * 65536u64).to_be_bytes(),
                ]
                .concat();
                let exact =
                    h.r.iter()
                        .filter(|((oid, k), _)| *oid == id && k >= &a && k < &z)
                        .count() as u64;
                for cap in [1, 64, u64::MAX] {
                    let bound =
                        h.lsm
                            .sources()
                            .range_entry_upper_bound(OmapId::test(id), &a, &z, cap);
                    assert!(bound >= exact.min(cap), "narrow range: {bound} < {exact}");
                    assert!(bound <= cap);
                }
            }
        }
        assert_eq!(
            h.dev.reads, reads,
            "no data reads for bounds over partitioned tiers"
        );
    }
    assert!(
        h.depth > 0,
        "exercise deeper partitions as well as tier zero"
    );
}

/// Full listing of object `id` at page sizes 1, 2 and unbounded, compared with the reference.
fn assert_listing(h: &mut H<MemBlocks>, id: u64, ctx: &str) {
    let want: Vec<(Vec<u8>, Vec<u8>)> =
        h.r.range((id, vec![])..)
            .take_while(|((i, _), _)| *i == id)
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect();
    for max in [1usize, 2, usize::MAX] {
        let mut got = Vec::new();
        let mut after: Option<Vec<u8>> = None;
        loop {
            let (page, more) = h
                .lsm
                .list(&mut h.dev, OmapId::test(id), after.as_deref(), b"", max)
                .unwrap();
            got.extend(page.iter().map(|(k, v)| (k.to_vec(), v.to_vec())));
            if !more {
                break;
            }
            after = Some(page.last().unwrap().0.to_vec());
        }
        assert_eq!(got, want, "{ctx}: object {id} in pages of {max}");
    }
}

/// Every assignment of absent / put / point delete to each key in each generation. Every generation but the last is
/// flushed to its own run; the last stays in the memtable. Different assignments give different winners, runner-ups
/// and ties across the sources, so the merge loop's fast path, duplicate skip and runner-up refill all run in turn.
fn point_matrix(keys: &[&[u8]], gens: usize) {
    for code in 0..3usize.pow((keys.len() * gens) as u32) {
        let mut h = H::new(MemBlocks::new(), 24 << 10);
        let mut c = code;
        for g in 0..gens {
            for &k in keys {
                match c % 3 {
                    1 => h.put(1, k, &[b'a' + g as u8, k[1]]),
                    2 => h.del(1, k),
                    _ => {}
                }
                c /= 3;
            }
            if g + 1 < gens {
                h.flush();
            }
        }
        assert_listing(&mut h, 1, &format!("point code {code}"));
    }
}

/// [`point_matrix`] with range tombstones as a fourth state: key `i` is covered by `[key i, key i+1)` (open-ended for
/// the last key), so every range end is exactly the next key, which a reseek lands on.
fn range_matrix(keys: &[&[u8]], gens: usize) {
    for code in 0..4usize.pow((keys.len() * gens) as u32) {
        let mut h = H::new(MemBlocks::new(), 24 << 10);
        let mut c = code;
        for g in 0..gens {
            for (i, &k) in keys.iter().enumerate() {
                match c % 4 {
                    1 => h.put(1, k, &[b'a' + g as u8, k[1]]),
                    2 => h.del(1, k),
                    3 => h.del_range(1, k, keys.get(i + 1).copied()),
                    _ => {}
                }
                c /= 4;
            }
            if g + 1 < gens {
                h.flush();
            }
        }
        assert_listing(&mut h, 1, &format!("range code {code}"));
    }
}

#[test]
fn merge_loop_runner_up_and_tie_matrix_matches_reference() {
    point_matrix(&[b"k0", b"k1", b"k2"], 3);
    point_matrix(&[b"k0", b"k1"], 4);
}

#[test]
fn range_tombstone_end_matrix_matches_reference() {
    range_matrix(&[b"k0", b"k1"], 3);
    range_matrix(&[b"k0", b"k1", b"k2"], 2);
}

/// Reseeks that land exactly on a key of a multi-chunk object: range tombstones of 1, 3 and 17 keys start at every key,
/// so their ends fall on existing keys, on chunk starts and on the object end, and puts sit exactly on range ends.
/// An open-ended range ends object 1 and another ends object 2. Listed before and after merges, with a second object
/// behind the first.
#[test]
fn range_reseek_landing_on_exact_bounds_matches_reference() {
    let n = 300usize;
    let k_at = |i: usize| format!("k{i:04}").into_bytes();
    let mut h = H::new(MemBlocks::new(), 24 << 10);
    for i in 0..n {
        h.put(1, &k_at(i), &[i as u8; 700]);
        h.put(2, &k_at(i), &[7u8; 700]);
    }
    h.flush();
    assert!(
        h.lsm.man.top().iter().any(|r| r.fences.len() > 1),
        "object 1 must span several chunks"
    );
    for d in [1usize, 3, 17] {
        for i in 0..n {
            h.del_range(1, &k_at(i), Some(&k_at((i + d).min(n))[..]));
        }
        h.flush();
    }
    h.del_range(1, &k_at(280), None);
    h.del_range(2, &k_at(250), None);
    h.flush();
    for i in (0..n).step_by(7) {
        h.put(1, &k_at(i), &[0xee; 10]);
    }
    h.flush();
    assert_listing(&mut h, 1, "after ranges");
    assert_listing(&mut h, 2, "after ranges");
    h.merges();
    assert_listing(&mut h, 1, "after merges");
    assert_listing(&mut h, 2, "after merges");
    h.check(&mut Rng::new(7));
}

// ------------------------------------------------------------------ overwrite garbage (adr 0782)

/// `flushes` runs of object 1 holding keys `lo..hi` (equal shares), 200 byte values.
fn flush_keys(h: &mut H<MemBlocks>, lo: u32, hi: u32, flushes: u32) {
    let per = (hi - lo) / flushes;
    for f in 0..flushes {
        for i in lo + f * per..lo + (f + 1) * per {
            h.put(1, format!("k{i:08}").as_bytes(), &[9u8; 200]);
        }
        h.flush();
    }
}

/// An update of every key leaves about half of the run bytes as older versions: the estimate sees them. Foreground
/// picks (overwrites not counted) leave them; the idle cleanup's garbage-driven merges at the pressure target (one
/// column each) take them and leave little. Inserting new keys over the same object (disjoint key sets) estimates no
/// garbage and picks no garbage-driven merge.
#[test]
fn an_update_of_every_key_is_garbage_and_new_keys_are_not() {
    let mut h = H::new(MemBlocks::new(), 1 << 20);
    flush_keys(&mut h, 0, 40_000, 8);
    h.merges_sized();
    flush_keys(&mut h, 0, 40_000, 8);
    h.merges_sized();
    let b = h.lsm.man.space().bytes;
    let g = h.lsm.man.garbage_total();
    assert!(g * 100 >= b * 35, "update of every key: garbage {g} of {b}");
    assert!(
        h.lsm.man.pick_merge(true).is_none_or(|p| !p.gc),
        "foreground picks do not count overwrites"
    );
    h.lsm.man.set_overwrites(true);
    let mut picks = 0;
    while let Some(p) = h.lsm.man.pick_merge(true) {
        picks += usize::from(p.gc);
        let inputs = p.inputs.clone();
        let out = job::merge(p, &mut h.dev).unwrap();
        h.lsm
            .man
            .install_gc_prefix(&inputs, out.runs, out.residuals);
        assert!(picks < 64, "cleanup converges");
    }
    assert!(picks > 0, "garbage-driven picks");
    h.merges();
    let (g, b) = (h.lsm.man.garbage_total(), h.lsm.man.space().bytes);
    assert!(g * 100 < b * 10, "after the cleanup: garbage {g} of {b}");
    h.check(&mut Rng::new(11));

    let mut h = H::new(MemBlocks::new(), 1 << 20);
    flush_keys(&mut h, 0, 40_000, 8);
    h.merges_sized();
    flush_keys(&mut h, 40_000, 80_000, 8);
    h.merges_sized();
    let (g, b) = (h.lsm.man.garbage_total(), h.lsm.man.space().bytes);
    assert!(g * 100 < b * 3, "new keys: garbage {g} of {b}");
    h.lsm.man.set_overwrites(true);
    assert!(h.lsm.man.pick_merge(true).is_none_or(|p| !p.gc));
}

/// Chunks taken by reference from runs without a sketch stay out of the output's sketch and its entry count:
/// every output covers at most its rewritten entries, and the moved ones are left out.
#[test]
fn chunks_moved_from_runs_without_a_sketch_stay_out_of_the_output_sketch() {
    let mut h = H::new(MemBlocks::new(), 1 << 30);
    run::OMIT_SKETCH.with(|c| c.set(true));
    for r in 0..8u64 {
        for i in 0..260u32 {
            h.put(r, format!("k{i:05}").as_bytes(), &[7u8; 1000]);
        }
        h.flush();
    }
    run::OMIT_SKETCH.with(|c| c.set(false));
    assert!(h.lsm.man.top().iter().all(|r| r.sketch.is_none()));
    let p = pick_top(&mut h.lsm.man, false);
    let out = job::merge(p, &mut h.dev).unwrap();
    assert!(out.moved > 0);
    let entries: u64 = out.runs.iter().map(|r| r.entries).sum();
    let sketched: u64 = out.runs.iter().map(|r| r.sketch_entries).sum();
    assert!(sketched < entries, "moved chunks' entries are not sketched");
    for r in &out.runs {
        assert!(r.sketch_entries <= r.entries);
        assert_eq!(r.sketch.is_some(), r.sketch_entries > 0);
    }
}

#[test]
fn listing_counts_survive_budget_and_cold_read_retries() {
    let mut h = H::new(MemBlocks::new(), 128 << 10);
    for i in 0..8192 {
        h.put(1, format!("{i:06}").as_bytes(), &[7; 128]);
    }
    h.flush();
    for i in 0..6000 {
        h.del(1, format!("{i:06}").as_bytes());
    }
    h.flush();
    for prefetch in [false, true] {
        let mut rd = ScanReader::new(&mut h.dev, prefetch);
        let mut pos = read::ListPos::new(b"", false);
        let mut out = Vec::new();
        let q = read::ListQuery {
            id: OmapId::test(1),
            prefix: b"",
            max: usize::MAX,
            max_bytes: usize::MAX,
            visits: 127,
        };
        let (mut resumes, mut misses, mut productive_misses) = (0, 0, 0);
        loop {
            let before = rd.counts.keys;
            match read::list_page(&h.lsm.sources(), &mut rd, &q, &mut pos, &mut out) {
                Ok(read::ListEnd::Done { more }) => {
                    assert!(!more);
                    break;
                }
                Ok(read::ListEnd::Resume) => {
                    resumes += 1;
                    assert_eq!(rd.counts.keys - before, 127);
                }
                Err(StoreError::Miss) => {
                    misses += 1;
                    productive_misses += usize::from(rd.counts.keys > before);
                    rd.land();
                }
                Err(e) => panic!("{e:?}"),
            }
        }
        assert!(resumes > 0 && misses > 0 && productive_misses > 0);
        assert_eq!(out.len(), 2192);
        assert_eq!(
            rd.counts,
            read::ListCounts {
                keys: 8192,
                point_tombstones: 6000,
                shadowed_versions: 6000
            }
        );
    }
}

#[test]
fn inventory_resident_counts_picker_and_read_only_snapshot() {
    let mut h = H::new(MemBlocks::new(), 128 << 10);
    for i in 0..100 {
        h.put(1, format!("{i:04}").as_bytes(), &[1; 100]);
    }
    h.flush();
    for i in 0..50 {
        h.del(1, format!("{i:04}").as_bytes());
    }
    h.del_range(2, b"a", Some(b"z"));
    let mem = h.lsm.active.inventory();
    assert_eq!(mem["entries"], 50);
    assert_eq!(mem["point_tombstones"], 50);
    assert_eq!(mem["range_tombstones"], 1);
    assert_eq!(mem["bytes"], h.lsm.active.bytes());
    h.flush();
    let m = &mut h.lsm.man;
    let before = format!("{m:?}");
    let v = m.inventory(true);
    assert_eq!(before, format!("{m:?}"));
    let group = &v["partitions"][0];
    assert_eq!(group["tier"], 0);
    assert_eq!(group["runs"][0]["entries"], 50);
    assert_eq!(group["runs"][0]["point_tombstones"], 50);
    assert_eq!(group["runs"][0]["range_tombstones"], 1);
    assert_eq!(group["runs"][1]["entries"], 100);
    assert_eq!(group["runs"][1]["point_tombstones"], 0);
    assert_eq!(group["runs"][0]["min_entry_key"]["hex"], "30303030");
    for mode in ["idle", "pressure", "routine"] {
        assert_eq!(v["picker"][mode]["would_pick"], true);
    }
    m.set_reservation(Some(Arc::new(m.runs().map(|r| r.id).collect())), false);
    let reserved = format!("{m:?}");
    assert_eq!(m.inventory(true)["picker"], v["picker"]);
    assert_eq!(reserved, format!("{m:?}"));
    m.set_reservation(None, false);
    m.set_max_inputs(1);
    let v = m.inventory(true);
    assert_eq!(v["picker"]["pressure"]["would_pick"], false);
    m.set_max_inputs(100);
    let pick = m.pick_merge(true).unwrap();
    let v = m.inventory(true);
    assert_eq!(v["picker"]["pressure"]["would_pick"], false);
    m.abort_merge(&pick.inputs);
    h.merges();
    let v = h.lsm.man.inventory(true);
    let parts = v["partitions"].as_array().unwrap();
    assert!(parts.iter().any(|p| p["tier"].as_u64().unwrap() > 0));
    let runs: Vec<_> = parts
        .iter()
        .flat_map(|p| p["runs"].as_array().unwrap())
        .collect();
    assert_eq!(
        runs.iter()
            .map(|r| r["entries"].as_u64().unwrap())
            .sum::<u64>(),
        50
    );
    assert!(runs.iter().all(|r| r["point_tombstones"] == 0));
    assert_eq!(v["picker"]["idle"]["would_pick"], false);
}

#[test]
fn tombstone_density_cleanup_is_bounded_and_survives_recovery() {
    let mut h = H::new(MemBlocks::new(), 1 << 20);
    for i in 0..131_072u64 {
        // Half of object 1 will be deleted; object 2 supplies unrelated clean partitions.
        h.put(if i < 16_384 { 1 } else { 2 }, &i.to_be_bytes(), &[7; 32]);
    }
    h.flush();
    let p = pick_top(&mut h.lsm.man, true);
    let inputs = p.inputs.clone();
    let out = job::merge(p, &mut h.dev).unwrap();
    h.lsm.man.install_merge(&inputs, out.runs);
    assert!(h.lsm.man.tiers[0].len() > 1);
    for i in 0..4096u64 {
        h.del(1, &i.to_be_bytes());
    }
    h.flush();
    for i in 4096..8192u64 {
        h.del(1, &i.to_be_bytes());
    }
    assert!(h.lsm.active.tombstone_flush_due());
    // The driver uses this same freeze/flush path under foreground load too.
    h.flush();
    // A newer reinsertion remains above the density merge and must win over its older tombstone.
    h.put(1, &0u64.to_be_bytes(), b"reinserted");
    h.flush();
    assert_eq!(h.lsm.man.debt(), 3, "two tombstone flushes and a put flush");
    let newest = h.lsm.man.top()[0].id;
    let before: Vec<_> = h.lsm.man.runs().map(|r| r.id).collect();
    assert!(h.lsm.man.garbage_total() * 11 < h.lsm.man.space().bytes);
    h.lsm.man.set_tombstone_cleanup(false);
    assert!(
        h.lsm.man.pick_merge(false).is_none(),
        "disabled routine fallback"
    );
    h.lsm.man.set_overwrites(true);
    assert!(h.lsm.man.pick_merge(true).is_none());
    h.lsm.man.set_tombstone_cleanup(true);
    h.lsm.man.set_max_inputs(1);
    assert!(h.lsm.man.pick_merge(true).is_none());
    assert!(
        h.lsm.man.pick_merge(true).is_none(),
        "unmergeable candidate is cached"
    );
    h.lsm.man.set_max_inputs(64);
    assert_eq!(
        h.lsm.man.inventory(true)["picker"]["idle"]["reason"],
        "tombstone density"
    );
    h.lsm.man.set_density_read_allowed(false);
    assert!(h.lsm.man.pick_merge(false).is_none());
    assert!(h.lsm.man.density_read_gated);
    assert!(h.lsm.man.pick_merge(false).is_none());
    assert!(
        !h.lsm.man.density_read_gated,
        "cached rejection is not recounted"
    );
    // The density fallback must do no work even after repeated failed-pick invalidations.
    let visits = h.lsm.man.pick_visits();
    for _ in 0..10 {
        assert!(h.lsm.man.pick_density(false).is_none());
    }
    assert_eq!(h.lsm.man.pick_visits(), visits);
    // Cache invalidation and policy changes do not recount the same closed episode.
    h.lsm.man.set_max_inputs(63);
    assert!(h.lsm.man.pick_merge(false).is_none());
    assert!(!h.lsm.man.density_read_gated);
    h.lsm.man.set_tombstone_cleanup(false);
    assert!(h.lsm.man.pick_merge(false).is_none());
    h.lsm.man.set_tombstone_cleanup(true);
    assert!(h.lsm.man.pick_merge(false).is_none());
    assert!(!h.lsm.man.density_read_gated);
    // Reopening and closing the gate starts a fresh episode.
    h.lsm.man.set_density_read_allowed(true);
    h.lsm.man.set_density_read_allowed(false);
    assert!(h.lsm.man.pick_merge(false).is_none());
    assert!(h.lsm.man.density_read_gated);
    let mut pressure_gated = h.lsm.man.clone();
    assert!(pressure_gated.pick_merge(true).is_some());
    h.lsm.man.set_density_read_allowed(true);
    // Routine cleanup accepts these small dense runs independently of the memtable size floor.
    let mut pressure = h.lsm.man.clone();
    assert!(pressure.pick_merge(true).is_some());
    let p = h.lsm.man.pick_merge(false).unwrap();
    assert!(h.lsm.man.density_picked && p.bottom);
    assert!(p.inputs.iter().all(|r| r.id != newest));
    assert!(
        p.inputs.len() < before.len(),
        "unrelated partitions stay intact"
    );
    let inputs = p.inputs.clone();
    let out = job::merge(p, &mut h.dev).unwrap();
    h.lsm
        .man
        .install_gc_prefix(&inputs, out.runs, out.residuals);
    assert!(h.lsm.man.pick_merge(true).is_none());
    assert_eq!(h.lsm.man.space().tombs, 0);
    assert_eq!(h.lsm.man.debt(), 1, "density removes both tombstone runs");
    let recs: Vec<_> = h.lsm.man.runs().map(|r| RunDesc::of(r)).collect();
    h.lsm = Olsm::new(Manifest::mount(1 << 20, h.lsm.man.flushed_lsn, &recs, &mut h.dev).unwrap());
    assert_eq!(
        h.lsm.man.debt(),
        1,
        "mount reconstructs density output debt"
    );
    struct Count<'a> {
        dev: &'a mut MemBlocks,
        tombs: u64,
    }
    impl ChunkRead for Count<'_> {
        fn read(&mut self, blk: u64, nblk: u32) -> Result<Bytes, StoreError> {
            self.dev.read(blk, nblk)
        }
        fn list_counts(&mut self, c: read::ListCounts) {
            self.tombs += c.point_tombstones;
        }
    }
    let mut rd = Count {
        dev: &mut h.dev,
        tombs: 0,
    };
    let got = contents(&h.lsm, &mut rd, &[1, 2]).unwrap();
    let want: Vec<_> = h.r.iter().map(|((id, k), v)| (*id, b(k), b(v))).collect();
    assert_eq!(got, want);
    assert_eq!(rd.tombs, 0);
    for i in 1..8192u64 {
        assert!(
            h.lsm
                .get(&mut h.dev, OmapId::test(1), &i.to_be_bytes())
                .unwrap()
                .is_none()
        );
    }
}

/// Both candidates are viable on the single merge slot. Size policy wins even
/// above the default hard watermark, independently of the density read gate.
#[test]
fn tombstone_density_yields_to_structural_debt() {
    let mut h = H::new(MemBlocks::new(), 8 << 20);
    for i in 0..131_072u64 {
        h.put(1, &i.to_be_bytes(), &[7; 32]);
    }
    h.flush();
    for i in 0..4096u64 {
        h.del(1, &i.to_be_bytes());
    }
    h.flush();
    for i in 2..32u64 {
        h.put(2, &i.to_be_bytes(), &[8; 32]);
        h.flush();
        assert_eq!(h.lsm.man.debt(), i as usize + 1);
    }
    let mut density = h.lsm.man.clone();
    assert!(density.pick_density(false).is_some(), "viable competitor");
    for pressure in [false, true] {
        for read_allowed in [false, true] {
            let mut man = h.lsm.man.clone();
            man.set_density_read_allowed(read_allowed);
            let pick = man.pick_merge(pressure).unwrap();
            assert!(!man.density_picked);
            assert!(!pick.gc, "size merge wins over the density candidate");
            let inputs = pick.inputs.clone();
            let out = job::merge(pick, &mut h.dev).unwrap();
            man.install_merge(&inputs, out.runs);
            assert!(man.debt() < h.lsm.man.debt());
        }
    }
}

#[test]
fn routine_tombstone_density_count_and_share_boundaries() {
    for (tombs, puts, eligible) in [
        (4095u64, 0u64, false),
        (4096, 4096, true),
        (4096, 4097, false),
    ] {
        let mut h = H::new(MemBlocks::new(), 8 << 20);
        // Keep ordinary garbage and size picks below their thresholds.
        for i in 0..131_072u64 {
            h.put(1, &i.to_be_bytes(), &[7; 32]);
        }
        h.flush();
        for i in 0..tombs {
            h.del(1, &i.to_be_bytes());
        }
        for i in tombs..tombs + puts {
            h.put(1, &i.to_be_bytes(), &[7; 32]);
        }
        h.flush();
        let mut disabled = h.lsm.man.clone();
        disabled.set_tombstone_cleanup(false);
        assert!(disabled.pick_merge(false).is_none());
        assert_eq!(h.lsm.man.pick_merge(false).is_some(), eligible);
        assert_eq!(h.lsm.man.density_picked, eligible);
        if !eligible {
            assert!(h.lsm.man.pick_merge(false).is_none(), "failed pick cached");
        }
    }
}

#[test]
fn tombstone_light_buffers_and_runs_do_not_trigger_density_cleanup() {
    let mut h = H::new(MemBlocks::new(), 1 << 20);
    for i in 0..4095u64 {
        h.del(1, &i.to_be_bytes());
    }
    assert!(
        !h.lsm.active.tombstone_flush_due(),
        "floor applies even to all deletes"
    );
    h.del(1, &4095u64.to_be_bytes());
    assert!(h.lsm.active.tombstone_flush_due());
    for i in 4096..32_768u64 {
        h.put(1, &i.to_be_bytes(), &[7; 32]);
    }
    assert!(!h.lsm.active.tombstone_flush_due(), "light memtable");
    // Add more live data so even the existing pressure byte-share policy stays below threshold.
    for i in 32_768..131_072u64 {
        h.put(1, &i.to_be_bytes(), &[7; 32]);
    }
    h.flush();
    assert!(h.lsm.man.pick_merge(false).is_none(), "light routine run");
    assert!(h.lsm.man.pick_merge(true).is_none(), "light run");
}

#[test]
fn inventory_detail_is_bounded_and_summary_uses_cached_totals() {
    let mut h = H::new(MemBlocks::new(), 128 << 10);
    for i in 0..70u64 {
        h.put(i, b"key", b"value");
        for j in 0..3u64 {
            h.del_range(1000 + i * 3 + j, b"a", Some(b"z"));
        }
        h.flush();
    }
    let m = &h.lsm.man;
    let before = format!("{m:?}");
    let summary = m.inventory_options(false, 64, true);
    assert_eq!(summary["totals"]["runs"], 70);
    assert_eq!(summary["totals"]["range_tombstones"], 210);
    assert!(summary["partitions"].as_array().unwrap().is_empty());
    assert_eq!(
        summary["picker"]["routine"]["reason"],
        "diagnostic probe budget exceeded"
    );
    let detail = m.inventory(true);
    assert_eq!(
        detail["partitions"][0]["runs"].as_array().unwrap().len(),
        64
    );
    assert_eq!(detail["truncated"]["runs"], 6);
    assert_eq!(detail["truncated"]["range_tombstones"], 82);
    assert_eq!(before, format!("{m:?}"));
}

#[test]
fn flush_100k_range_tombstones() {
    for n in [25_000, 50_000, 100_000] {
        let mut h = H::new(MemBlocks::new(), 1 << 30);
        for i in 0..n {
            h.del_range(i + 1, b"a", Some(b"z"));
        }
        let start = std::time::Instant::now();
        h.flush();
        eprintln!("{n} range tombstones flushed in {:?}", start.elapsed());
        assert_eq!(h.lsm.man.top()[0].ranges.len(), n as usize);
    }
}
