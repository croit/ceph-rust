// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! PG split / merge on the NVMe store (adr 0029): differential against `MemStore` (same semantic), same-shard
//! and cross-shard, with a device crash at every IO boundary of the structural transaction. After a crash the
//! state is either the old (parent at E-1: the PG machinery re-submits the same transaction) or the new one;
//! afterwards every object is in exactly the PG its hash selects, fsck and the object layer check are clean.
mod common;
use common::*;
use denc::types::*;
use peering::store::{MemStore, PersistedPg, PgStoreOps, SplitChild, StoreOp, StoreTxn};
use pgwire::{PastIntervals, PgInfo, PgLog, PgMissing, pgmath};
use replwire::txn::*;
use std::panic::{AssertUnwindSafe, catch_unwind};
use store::dev::{CrashPolicy, SimClock, SimDisk};
use store::fsck::fsck;
use store::obj::{StoreCfg, onode::fsck_refs};
use store::rng::Rng;
use store::shard::ShardCfg;

const OLD_EPOCH: u32 = 7;
const NEW_EPOCH: u32 = 8;

fn cfg() -> StoreCfg {
    let mut c = StoreCfg {
        shard: ShardCfg {
            ckpt_wal_pct: 4,
            ..StoreCfg::default().shard
        },
        ..StoreCfg::default()
    };
    if OMAP_LSM.get() {
        // the engine's memtables flush and merge often (adr 0610): the copy crosses runs, not only memtables
        c.shard.cache_pages = 128;
    }
    c
}

struct Obj {
    h: Hobject,
    data: Vec<u8>,
    attrs: Vec<(Vec<u8>, Vec<u8>)>,
    omap: Vec<(Vec<u8>, Vec<u8>)>,
    hdr: Vec<u8>,
}

/// Random objects of a pool (heads, clones sharing the head's hash, namespaces, locator keys, omap, big data).
fn make_objects(pool: i64, n: usize, seed: u64) -> Vec<Obj> {
    let mut r = Rng::new(seed);
    let mut v = Vec::new();
    for i in 0..n {
        let hash = r.next_u64() as u32;
        let nm = format!("rbd_data.{i}.{:08x}", r.next_u64() as u32).into_bytes();
        let ns: &[u8] = if i % 5 == 0 { b"ns" } else { b"" };
        for snap in [SnapId::NOSNAP, SnapId(4)]
            .into_iter()
            .take(1 + (i % 3 == 0) as usize)
        {
            let mut h = Hobject::new(&nm, snap, hash, pool, ns);
            if i % 7 == 3 {
                h.set_key(b"loc");
            }
            let len = match i % 6 {
                0 => 0,
                1 => 100,
                2 => 5000,
                3 => 70_000,
                4 => 9_000,
                _ => 1,
            };
            let mut data = vec![0u8; len];
            r.fill(&mut data);
            if len == 70_000 {
                // holes in the middle and a hole at the end: a cross-shard copy keeps them sparse
                data[8192..40_960].fill(0);
                data[65_536..].fill(0);
            }
            if len == 9_000 && i % 4 == 0 {
                data.fill(0); // nothing but a hole: only the size is copied
            }
            let attrs = vec![
                (b"_".to_vec(), vec![i as u8; 30]),
                (b"user.x".to_vec(), vec![7u8; (i * 13) % 300]),
            ];
            let omap = (0..(i % 5))
                .map(|k| (format!("k{k}").into_bytes(), vec![k as u8; 20 + i]))
                .collect();
            let hdr = if i % 4 == 0 { vec![9u8; 17] } else { vec![] };
            v.push(Obj {
                h,
                data,
                attrs,
                omap,
                hdr,
            });
        }
    }
    v
}

fn put_txn(spg: SpgT, o: &Obj) -> StoreTxn {
    let mut t = Transaction::new();
    let cx = t.coll(&CollT::Pg(spg));
    let g = Ghobject::new(o.h.clone(), Ghobject::NO_GEN, spg.shard);
    let ox = t.obj(&g);
    t.push(cx, TxnOp::Touch { oid: ox });
    if !o.data.is_empty() {
        t.push(
            cx,
            TxnOp::Write {
                oid: ox,
                off: 0,
                data: replwire::Data::new(&o.data),
            },
        );
    }
    for (k, v) in &o.attrs {
        t.push(
            cx,
            TxnOp::SetAttr {
                oid: ox,
                name: k,
                value: v,
            },
        );
    }
    if !o.omap.is_empty() {
        let pairs: Vec<(&[u8], &[u8])> = o.omap.iter().map(|(k, v)| (&k[..], &v[..])).collect();
        t.push(
            cx,
            TxnOp::OmapSetKeys {
                oid: ox,
                pairs: pairs.into(),
            },
        );
    }
    if !o.hdr.is_empty() {
        t.push(
            cx,
            TxnOp::OmapSetHeader {
                oid: ox,
                header: &o.hdr,
            },
        );
    }
    StoreTxn {
        ops: vec![StoreOp::ApplyTxn {
            middle: Default::default(),
            data: t.encode_v9().unwrap().into(),
        }],
    }
}

/// SnapMapper entry of a clone object (clones of `make_objects` carry snap 4 and 3).
fn map_txn(o: &Obj) -> Option<StoreTxn> {
    (o.h.snap != SnapId::NOSNAP).then(|| StoreTxn {
        ops: vec![StoreOp::SnapMap(vec![peering::snaps::MapOp::Set {
            clone: o.h.clone(),
            snaps: vec![o.h.snap.0, o.h.snap.0 - 1],
        }])],
    })
}

fn temp_obj(spg: SpgT) -> Obj {
    Obj {
        h: Hobject::new(
            b"temp_recovering",
            SnapId::NOSNAP,
            spg.pgid.seed,
            Hobject::temp_pool(spg.pgid.pool as i64),
            b"",
        ),
        data: vec![5; 50],
        attrs: vec![],
        omap: vec![],
        hdr: vec![],
    }
}

fn pstate(spg: SpgT, epoch: u32, lu: u64) -> PersistedPg {
    let mut info = PgInfo::new(spg);
    info.last_update = Eversion::new(5, lu);
    info.last_complete = info.last_update;
    info.history.epoch_created = 3;
    PersistedPg {
        info,
        log: PgLog::empty_at(Eversion::new(5, lu)),
        missing: PgMissing {
            may_include_deletes: true,
            ..Default::default()
        },
        past_intervals: PastIntervals::default(),
        epoch,
        bytes_counted: true,
    }
}

fn create_pg_txn(spg: SpgT, lu: u64, epoch: u32) -> StoreTxn {
    StoreTxn {
        ops: vec![
            StoreOp::CreatePg,
            StoreOp::PutInfo(Box::new(pstate(spg, epoch, lu).info)),
            StoreOp::PutEpoch(epoch),
        ],
    }
}

fn create_pg(st: &mut Ad, spg: SpgT, lu: u64, epoch: u32) {
    st.try_submit(
        &store::Mounting::for_tests(),
        spg,
        &create_pg_txn(spg, lu, epoch),
    )
    .unwrap();
}

fn create_pg_mem(st: &mut MemStore, spg: SpgT, lu: u64, epoch: u32) {
    st.submit(spg, &create_pg_txn(spg, lu, epoch));
}

/// The split transaction of PG `parent` for `old_n -> new_n` (children by the pgid math).
fn split_txn(parent: SpgT, old_n: u32, new_n: u32) -> (StoreTxn, Vec<SpgT>) {
    let seed = parent.pgid.seed;
    let kids = pgmath::split_children(seed, old_n, new_n);
    let mut spgs = Vec::new();
    let children = kids
        .iter()
        .map(|c| {
            let cs = spg(parent.pgid.pool, *c);
            spgs.push(cs);
            SplitChild {
                spg: cs,
                bits: pgmath::split_bits(*c, new_n),
                state: Box::new(pstate(cs, NEW_EPOCH, 40 + *c as u64)),
            }
        })
        .collect();
    let t = StoreTxn {
        ops: vec![
            StoreOp::SplitOut {
                parent_bits: pgmath::split_bits(seed, new_n),
                children,
            },
            StoreOp::PutInfo(Box::new(pstate(parent, NEW_EPOCH, 50).info)),
            StoreOp::PutEpoch(NEW_EPOCH),
        ],
    };
    (t, spgs)
}

fn merge_txn(target: SpgT, sources: &[SpgT], new_n: u32) -> StoreTxn {
    StoreTxn {
        ops: vec![
            StoreOp::MergeIn {
                sources: sources.to_vec(),
                bits: pgmath::split_bits(target.pgid.seed, new_n),
            },
            StoreOp::PutInfo(Box::new(pstate(target, NEW_EPOCH, 60).info)),
            StoreOp::PutEpoch(NEW_EPOCH),
        ],
    }
}

fn quiet() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |i| {
            let m = i
                .payload()
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_default();
            if !m.contains(": crash:") && !m.contains("crash: ") {
                prev(i)
            }
        }));
    });
}

/// Compare the adapter with the MemStore model for every PG in `pgs` (state, objects) and list the collections.
fn compare(mem: &MemStore, ad: &Ad, pgs: &[SpgT], gone: &[SpgT], ctx: &str) -> Result<(), String> {
    quiet();
    catch_unwind(AssertUnwindSafe(|| {
        for s in pgs {
            assert_same(mem, ad, *s, ctx);
            assert_same_objects(mem, ad, *s, ctx);
            // the SnapMapper follows its clones: same entries, and none for an object the PG does not hold
            let want = mem.pgs[s].snapmap.all();
            let mut have = ad.map_all(*s);
            have.sort();
            let mut want = want;
            want.sort();
            assert_eq!(have, want, "{ctx}: snap mapper of {s}");
            for (c, _) in &have {
                assert!(
                    mem.objects(*s).contains_key(c),
                    "{ctx}: mapped clone {s} absent"
                );
            }
            // temp objects stay where they were
            assert_eq!(mem.temp_objects(*s), ad.temp_objects(*s), "{ctx}: temp {s}");
            let c = ad
                .with_store(|st| st.coll_stats(&CollT::Pg(*s)))
                .unwrap()
                .unwrap();
            assert_eq!(
                c.nobj as usize,
                mem.objects(*s).len(),
                "{ctx}: collection counter {s}"
            );
        }
        for s in gone {
            assert!(ad.load_pg(*s).is_none(), "{ctx}: {s} should be gone");
            assert!(
                !ad.with_store(|st| st.coll_exists(&CollT::Pg(*s))).unwrap(),
                "{ctx}: collection of {s} left"
            );
        }
        let colls = ad.with_store(|st| st.list_colls()).unwrap();
        for c in colls {
            if let CollT::Pg(s) = c {
                assert!(pgs.contains(&s), "{ctx}: stray collection {s}");
            }
        }
    }))
    .map_err(|e| {
        e.downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default()
    })
}

struct Case {
    shards: u32,
    /// PGs that exist before the structural txn: (pg, objects, epoch).
    pre: Vec<(SpgT, Vec<Obj>)>,
    txn_pg: SpgT,
    txn: StoreTxn,
    /// PGs after (all must exist and equal the model).
    after: Vec<SpgT>,
    /// PGs that must be gone after.
    gone: Vec<SpgT>,
}

fn setup(case: &Case, seed: u64) -> (store::dev::SimConfig, store::dev::SimImage, MemStore) {
    let sim = sim_cfg(64, seed);
    let img = fresh_image(&sim, case.shards, 512);
    let (disk, mut ad) = open(&img, &sim, &cfg());
    let mut mem = MemStore::new();
    for (s, objs) in &case.pre {
        create_pg(&mut ad, *s, 30, OLD_EPOCH);
        create_pg_mem(&mut mem, *s, 30, OLD_EPOCH);
        let mut all: Vec<&Obj> = objs.iter().collect();
        let t = temp_obj(*s);
        all.push(&t);
        for o in all {
            ad.try_submit(&store::Mounting::for_tests(), *s, &put_txn(*s, o))
                .unwrap();
            mem.submit(*s, &put_txn(*s, o));
            if let Some(m) = map_txn(o) {
                ad.try_submit(&store::Mounting::for_tests(), *s, &m)
                    .unwrap();
                mem.submit(*s, &m);
            }
        }
    }
    ad.with_store(|st| st.checkpoint(&store::Mounting::for_tests()).unwrap());
    let base = disk.image();
    drop(ad);
    mem.submit(case.txn_pg, &case.txn);
    (sim, base, mem)
}

/// Crash at device event `k` of the structural txn, remount, finish like the OSD does, compare.
fn scenario(
    case: &Case,
    sim: &store::dev::SimConfig,
    base: &store::dev::SimImage,
    mem: &MemStore,
    k: u64,
    pol: CrashPolicy,
) -> Result<bool, String> {
    let mut s2 = sim.clone();
    s2.seed = 1000 + k;
    let (disk, ad) = open(base, &s2, &cfg());
    disk.arm_crash(disk.events() + k);
    let _ = ad
        .try_submit(&store::Mounting::for_tests(), case.txn_pg, &case.txn)
        .and_then(|()| ad.finish_removals());
    let crashed = disk.crashed();
    disk.crash_now();
    let cimg = disk.crash_image(pol);
    drop(ad);
    {
        let d = SimDisk::from_image(&cimg, sim.clone());
        let mut dev = d.queue();
        let mut clk = SimClock::default();
        fsck(&mut dev, &mut clk, Some(&fsck_refs)).map_err(|e| format!("fsck crash image: {e}"))?;
    }
    let (_d2, ad2) = open(&cimg, sim, &cfg());
    // mount-time recovery: resume the deletions the durable `_remove` markers stand for and run them to completion,
    // like the OSD's removal slices do (a queued deletion is invisible to every read, `load_pg` included)
    ad2.resume_removals().map_err(|e| format!("resume: {e}"))?;
    ad2.finish_removals()
        .map_err(|e| format!("resumed removals: {e}"))?;
    ad2.recover_structural()
        .map_err(|e| format!("recover: {e}"))?;
    // the PG machinery re-advances a PG whose epoch is still the old one: the same transaction again
    let ep = ad2.load_pg(case.txn_pg).map(|p| p.epoch);
    let redo = ep == Some(OLD_EPOCH);
    if redo {
        ad2.try_submit(&store::Mounting::for_tests(), case.txn_pg, &case.txn)
            .map_err(|e| format!("redo: {e}"))?;
    }
    if !redo {
        // the merge target committed but a source survived: the PG machinery finds it past the merge epoch and removes it
        for s in &case.gone {
            if ad2.load_pg(*s).is_some() {
                ad2.try_submit(
                    &store::Mounting::for_tests(),
                    *s,
                    &StoreTxn {
                        ops: vec![StoreOp::RemovePg { pool_gone: false }],
                    },
                )
                .map_err(|e| format!("orphan removal: {e}"))?;
                ad2.finish_removals()
                    .map_err(|e| format!("orphan removal: {e}"))?;
            }
        }
    }
    ad2.gc_orphans().map_err(|e| format!("gc: {e}"))?;
    // the deletions of merged sources and orphans are paced (queued behind their `_remove` markers): run them off
    ad2.finish_removals()
        .map_err(|e| format!("paced removals: {e}"))?;
    let rep = ad2
        .with_store(|st| st.check(true))
        .map_err(|e| format!("check: {e}"))?;
    if !rep.errors.is_empty() {
        return Err(format!("object layer check: {:?}", rep.errors));
    }
    let ctx = format!("k={k} {pol:?} crashed={crashed} redo={redo}");
    compare(mem, &ad2, &case.after, &case.gone, &ctx)?;
    Ok(crashed)
}

fn matrix(case: &Case, seed: u64, stride: u64, pols: &[CrashPolicy]) -> (u64, u64) {
    let (sim, base, mem) = setup(case, seed);
    // dry run: no crash, the result must equal the model; count the events
    let (disk, ad) = open(&base, &sim, &cfg());
    let e0 = disk.events();
    ad.try_submit(&store::Mounting::for_tests(), case.txn_pg, &case.txn)
        .unwrap();
    // a merge acks once the sources' `_remove` markers are durable; their paced deletion is part of the matrix
    ad.finish_removals().unwrap();
    let events = disk.events() - e0;
    compare(&mem, &ad, &case.after, &case.gone, "no crash").unwrap();
    let rep = ad.with_store(|st| st.check(true)).unwrap();
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    drop(ad);
    assert!(events > 5, "{events}");
    let (mut n, mut c) = (0, 0);
    let mut k = 0;
    while k < events {
        for pol in pols {
            match scenario(case, &sim, &base, &mem, k, *pol) {
                Ok(cr) => {
                    n += 1;
                    c += cr as u64;
                }
                Err(e) => panic!("seed {seed} k={k} {pol:?}: {e}"),
            }
        }
        k += stride;
    }
    eprintln!("split/merge crash matrix seed {seed}: {events} events, {n} scenarios, {c} crashed");
    (n, c)
}

const ALL: [CrashPolicy; 3] = [
    CrashPolicy::DROP_ALL,
    CrashPolicy::PERSIST_ALL,
    CrashPolicy::MIXED,
];

fn split_case(shards: u32, pool: u64, old_n: u32, new_n: u32, seed: u32, nobj: usize) -> Case {
    let parent = spg(pool, seed);
    // only objects the parent owns at old_n (hash & mask(bits) == seed)
    let bits = pgmath::split_bits(seed, old_n);
    let mut objs = make_objects(pool as i64, nobj * 3, 11 + seed as u64);
    objs.retain(|o| pgmath::contains(seed, bits, o.h.hash));
    let (txn, kids) = split_txn(parent, old_n, new_n);
    let mut after = vec![parent];
    after.extend(kids);
    Case {
        shards,
        pre: vec![(parent, objs)],
        txn_pg: parent,
        txn,
        after,
        gone: vec![],
    }
}

#[test]
fn split_same_shard_crash_matrix() {
    // one shard: every child is on the parent's shard (objects are re-keyed, not copied)
    let c = split_case(1, 1, 1, 4, 0, 14);
    let (n, cr) = matrix(&c, 1, 1, &ALL);
    assert!(n > 20 && cr > 0);
}

#[test]
fn split_cross_shard_crash_matrix() {
    // 4 shards, pool 1: parent seed 0 on shard 1; children 1,2,3 on shards 2,3,0 (copied)
    let c = split_case(4, 1, 1, 4, 0, 6);
    let (n, cr) = matrix(
        &c,
        2,
        1,
        &[
            CrashPolicy::MIXED,
            CrashPolicy::DROP_ALL,
            CrashPolicy::PERSIST_ALL,
        ],
    );
    assert!(n > 40 && cr > 0);
}

#[test]
fn split_8_children_mixed_shards() {
    // 1 -> 8 on 4 shards: child 4 shares the parent's shard (moved), the others are copied
    let c = split_case(4, 1, 1, 8, 0, 4);
    let (n, _) = matrix(&c, 3, 3, &[CrashPolicy::MIXED, CrashPolicy::DROP_ALL]);
    assert!(n > 20);
}

#[test]
fn split_non_power_of_two() {
    // 12 -> 32 with seed 4 (three children, 3 bits -> 5 bits)
    let c = split_case(4, 2, 12, 32, 4, 5);
    let (n, _) = matrix(&c, 4, 2, &[CrashPolicy::MIXED, CrashPolicy::DROP_ALL]);
    assert!(n > 10);
}

/// Cross-shard split on the omap LSM engine (adr 0610 phase 2b): the copy takes the source object's engine keys into
/// the child's engine, key for key, under the same per-batch transactions.
#[test]
fn split_cross_shard_omap_lsm() {
    with_omap_lsm(|| {
        let c = split_case(4, 1, 1, 4, 0, 6);
        let (sim, base, mem) = setup(&c, 20);
        let (_disk, ad) = open(&base, &sim, &cfg());
        ad.try_submit(&store::Mounting::for_tests(), c.txn_pg, &c.txn)
            .unwrap();
        compare(&mem, &ad, &c.after, &c.gone, "omap lsm split").unwrap();
        let rep = ad.with_store(|st| st.check(true)).unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert!(rep.omap_keys > 0, "the fixture has omap");
    });
}

/// The same crash matrix as [`split_cross_shard_crash_matrix`], with the omap in the engine.
#[test]
fn split_cross_shard_omap_lsm_crash_matrix() {
    with_omap_lsm(|| {
        let c = split_case(4, 1, 1, 4, 0, 4);
        let (n, cr) = matrix(&c, 21, 3, &[CrashPolicy::MIXED, CrashPolicy::DROP_ALL]);
        assert!(n > 10 && cr > 0);
    });
}

/// Cross-shard merge on the omap LSM engine: the target's engine receives every source key, then the source goes.
#[test]
fn merge_cross_shard_omap_lsm_crash_matrix() {
    with_omap_lsm(|| {
        let c = merge_case(4, 1, 4, 3, 1, 4);
        let (n, cr) = matrix(&c, 22, 2, &[CrashPolicy::MIXED, CrashPolicy::PERSIST_ALL]);
        assert!(n > 20 && cr > 0);
    });
}

fn merge_case(shards: u32, pool: u64, old_n: u32, new_n: u32, target: u32, nobj: usize) -> Case {
    let t = spg(pool, target);
    let srcs: Vec<SpgT> = pgmath::merge_sources(target, old_n, new_n)
        .into_iter()
        .map(|s| spg(pool, s))
        .collect();
    let mut pre = Vec::new();
    for (i, s) in std::iter::once(&t).chain(srcs.iter()).enumerate() {
        let bits = pgmath::split_bits(s.pgid.seed, old_n);
        let mut objs = make_objects(
            pool as i64,
            nobj * 4,
            77 + i as u64 * 5 + s.pgid.seed as u64,
        );
        objs.retain(|o| pgmath::contains(s.pgid.seed, bits, o.h.hash));
        objs.truncate(nobj);
        pre.push((*s, objs));
    }
    Case {
        shards,
        pre,
        txn_pg: t,
        txn: merge_txn(t, &srcs, new_n),
        after: vec![t],
        gone: srcs,
    }
}

#[test]
fn merge_same_shard_crash_matrix() {
    let c = merge_case(1, 1, 16, 15, 7, 12);
    let (n, cr) = matrix(&c, 5, 1, &ALL);
    assert!(n > 20 && cr > 0);
}

#[test]
fn merge_cross_shard_crash_matrix() {
    // 4 shards: target 1 (shard 2) and source 3 (shard 0) differ
    let c = merge_case(4, 1, 4, 3, 1, 6);
    let (n, cr) = matrix(&c, 6, 1, &ALL);
    assert!(n > 40 && cr > 0);
}

#[test]
fn merge_multi_source_and_missing_source() {
    // 16 -> 4: target 3 absorbs 7, 11, 15; 11 does not exist locally (placeholder case: just skipped)
    let mut c = merge_case(2, 1, 16, 4, 3, 4);
    let missing = spg(1, 11);
    c.pre.retain(|(s, _)| *s != missing);
    let (n, _) = matrix(&c, 7, 4, &[CrashPolicy::MIXED, CrashPolicy::DROP_ALL]);
    assert!(n >= 8);
}

/// Split and merge place mapper entries by the clone hash in the key, never by decoding the value: a damaged
/// reverse entry travels byte for byte with its clone (with its forward entries), where readers and scrub see it.
#[test]
fn split_and_merge_carry_damaged_reverse_snap_mapping() {
    for shards in [1, 2] {
        for merge in [false, true] {
            let (_disk, mut ad, _) = new_adapter(64, shards, 81);
            let target = spg(1, 0);
            let (holder, dest) = if merge {
                (spg(1, 1), target)
            } else {
                (target, spg(1, 1))
            };
            create_pg(&mut ad, target, 30, OLD_EPOCH);
            if merge {
                create_pg(&mut ad, holder, 30, OLD_EPOCH);
            }
            let clone = Hobject::new(b"clone", SnapId(4), 1, 1, b"");
            let object = Obj {
                h: clone.clone(),
                data: b"snapshot-data".to_vec(),
                attrs: vec![],
                omap: vec![],
                hdr: vec![],
            };
            ad.try_submit(
                &store::Mounting::for_tests(),
                holder,
                &put_txn(holder, &object),
            )
            .unwrap();
            ad.try_submit(
                &store::Mounting::for_tests(),
                holder,
                &map_txn(&object).unwrap(),
            )
            .unwrap();
            let key = peering::snaps::rev_key(&clone);
            let fwd = [4, 3].map(|s| peering::snaps::fwd_key(s, &clone));
            let mut damage = store::obj::OTxn::new();
            damage.omap_set(
                CollT::Pg(holder),
                &storeadapt::snapmap::mapper_obj(holder),
                &key,
                &[0xde, 0xad],
            );
            ad.with_store(|st| st.commit(&store::Mounting::for_tests(), &damage))
                .unwrap();
            let txn = if merge {
                merge_txn(target, &[holder], 1)
            } else {
                split_txn(target, 1, 2).0
            };
            let ctx = format!("shards={shards} merge={merge}");
            ad.try_submit(&store::Mounting::for_tests(), target, &txn)
                .unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
            // a merge acks once the sources' `_remove` markers are durable; their deletion is paced
            ad.finish_removals()
                .unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
            assert_eq!(ad.load_pg(target).unwrap().epoch, NEW_EPOCH, "{ctx}");
            let get = |s: SpgT, k: &[u8]| {
                ad.with_store(|st| {
                    st.omap_get(&CollT::Pg(s), &storeadapt::snapmap::mapper_obj(s), &[k])
                })
                .ok()
                .and_then(|mut m| m.remove(k))
            };
            assert_eq!(get(dest, &key).as_deref(), Some(&[0xde, 0xad][..]), "{ctx}");
            for k in &fwd {
                assert!(get(dest, k).is_some(), "{ctx}: forward entry left behind");
                assert!(
                    get(holder, k).is_none(),
                    "{ctx}: forward entry kept by the source"
                );
            }
            assert!(
                get(holder, &key).is_none(),
                "{ctx}: reverse entry kept by the source"
            );
        }
    }
}

/// A mapper key that names no clone hash cannot be placed: split (and its cross-shard cleanup) leaves it in the
/// parent and notes it, merge carries it; the structural transaction always completes (an error would be redone
/// after every restart and never finish), and a deep scrub's mapper key scan reports the key.
#[test]
fn split_and_merge_complete_with_an_unparseable_snap_mapper_key() {
    let bad = [
        b"c\x00\xff".to_vec(),
        b"s\x00\x00\x00\x00\x00\x00\x00\x04\x07".to_vec(),
    ];
    for shards in [1, 2] {
        for merge in [false, true] {
            let (_disk, mut ad, _) = new_adapter(64, shards, 82);
            let target = spg(1, 0);
            let (holder, dest) = if merge {
                (spg(1, 1), target)
            } else {
                (target, spg(1, 1))
            };
            create_pg(&mut ad, target, 30, OLD_EPOCH);
            if merge {
                create_pg(&mut ad, holder, 30, OLD_EPOCH);
            }
            let mut damage = store::obj::OTxn::new();
            for k in &bad {
                damage.omap_set(
                    CollT::Pg(holder),
                    &storeadapt::snapmap::mapper_obj(holder),
                    k,
                    b"v",
                );
            }
            ad.with_store(|st| st.commit(&store::Mounting::for_tests(), &damage))
                .unwrap();
            let txn = if merge {
                merge_txn(target, &[holder], 1)
            } else {
                split_txn(target, 1, 2).0
            };
            let ctx = format!("shards={shards} merge={merge}");
            ad.try_submit(&store::Mounting::for_tests(), target, &txn)
                .unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
            // a merge acks once the sources' `_remove` markers are durable; their deletion is paced
            ad.finish_removals()
                .unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
            assert_eq!(ad.load_pg(target).unwrap().epoch, NEW_EPOCH, "{ctx}");
            let get = |s: SpgT, k: &[u8]| {
                ad.with_store(|st| {
                    st.omap_get(&CollT::Pg(s), &storeadapt::snapmap::mapper_obj(s), &[k])
                })
                .ok()
                .and_then(|mut m| m.remove(k))
            };
            // merge: the target holds the keys; split: they stay in the parent, the child gets none
            let (has, hasnt) = if merge {
                (dest, None)
            } else {
                (holder, Some(dest))
            };
            for k in &bad {
                assert_eq!(get(has, k).as_deref(), Some(&b"v"[..]), "{ctx}: key lost");
                if let Some(h) = hasnt {
                    assert!(get(h, k).is_none(), "{ctx}: key placed without a hash");
                }
            }
            let notes = ad.take_notes();
            assert_eq!(
                notes
                    .iter()
                    .any(|n| n.contains("2 snap mapper keys unparseable")),
                !merge,
                "{ctx}: {notes:?}"
            );
            let (ops, msgs) = ad
                .snapmap_check(has, &Hobject::MIN(), &Hobject::MAX())
                .expect("scrub store read");
            assert!(ops.is_empty(), "{ctx}: {ops:?}");
            assert!(
                msgs.is_empty(),
                "{ctx}: the per-chunk check never reads the whole mapper: {msgs:?}"
            );
            let msgs = ad.snapmap_key_scan(has).expect("scrub store read");
            assert!(
                msgs.iter()
                    .any(|m| m.starts_with("snap mapper: 2 unparseable keys")),
                "{ctx}: {msgs:?}"
            );
        }
    }
}

#[test]
fn orphan_children_are_collected_but_not_while_a_parent_may_redo() {
    // crash in the middle of a split, then `gc_orphans` BEFORE the redo must keep the half-built children
    let c = split_case(1, 1, 1, 4, 0, 30);
    let (sim, base, mem) = setup(&c, 9);
    let (disk, ad) = open(&base, &sim, &cfg());
    let e0 = disk.events();
    ad.try_submit(&store::Mounting::for_tests(), c.txn_pg, &c.txn)
        .unwrap();
    let events = disk.events() - e0;
    drop(ad);
    let mut kept = 0;
    for k in (1..events).step_by(7) {
        let (disk, ad) = open(&base, &sim, &cfg());
        disk.arm_crash(disk.events() + k);
        let _ = ad.try_submit(&store::Mounting::for_tests(), c.txn_pg, &c.txn);
        disk.crash_now();
        let img = disk.crash_image(CrashPolicy::DROP_ALL);
        drop(ad);
        let (_d, ad2) = open(&img, &sim, &cfg());
        let before = ad2.load_pg(c.txn_pg).map(|p| p.epoch);
        ad2.gc_orphans().unwrap();
        if before == Some(OLD_EPOCH) {
            // the parent is still at the old epoch: nothing may have been collected
            ad2.try_submit(&store::Mounting::for_tests(), c.txn_pg, &c.txn)
                .unwrap();
            kept += 1;
        }
        compare(&mem, &ad2, &c.after, &c.gone, &format!("gc k={k}")).unwrap();
    }
    assert!(kept > 0);
    // a stray collection without any parent is removed
    let (_d, ad) = open(&base, &sim, &cfg());
    ad.with_store(|st| {
        let mut t = store::obj::OTxn::new();
        t.mkcoll(CollT::Pg(spg(9, 5)));
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    });
    assert_eq!(ad.gc_orphans().unwrap(), 1);
}

fn names(ad: &Ad, s: SpgT) -> std::collections::BTreeSet<Hobject> {
    ad.all_object_names(s).into_iter().collect()
}

fn queue_removal_started(ad: &mut Ad, s: SpgT) {
    let rm = StoreTxn {
        ops: vec![StoreOp::RemovePg { pool_gone: false }],
    };
    assert!(matches!(
        ad.queue(s, &rm, 1),
        peering::store::Queued::Pending
    ));
    assert!(ad.step_removals_sync().unwrap(), "deletion only started");
}

#[test]
fn split_and_merge_never_reuse_a_pg_whose_deletion_is_queued() {
    // Review regression (sliced PG deletion): a split child / merge source whose deletion was still queued was taken
    // as existing: the split skipped the child (old state + REMOVE marker kept; the deletion then dropped the new
    // child's objects), the merge moved the deleted source's objects into the target (resurrection).
    let objs = make_objects(1, 40, 77);
    let (p, c) = (spg(1, 0), spg(1, 1));
    let half = |s: SpgT| -> std::collections::BTreeSet<Hobject> {
        objs.iter()
            .filter(|o| o.h.hash & 1 == s.pgid.seed)
            .map(|o| o.h.clone())
            .collect()
    };
    // merge 2 -> 1: the deleted source 1.1 stays deleted
    let (_d, mut ad, _) = new_adapter(64, 1, 3);
    ad.remove_batch.set(2);
    create_pg(&mut ad, p, 10, OLD_EPOCH);
    create_pg(&mut ad, c, 10, OLD_EPOCH);
    for o in &objs {
        let s = if o.h.hash & 1 == 0 { p } else { c };
        ad.try_submit(&store::Mounting::for_tests(), s, &put_txn(s, o))
            .unwrap();
    }
    queue_removal_started(&mut ad, c);
    ad.try_submit(&store::Mounting::for_tests(), p, &merge_txn(p, &[c], 1))
        .unwrap();
    ad.finish_removals().unwrap();
    assert_eq!(names(&ad, p), half(p), "merge target: own objects only");
    assert!(!ad.list_pgs().contains(&c) && ad.pending_removals().unwrap().is_empty());
    // split 1 -> 2 into a child whose old copy is still being deleted: the child gets exactly its split share
    let (_d, mut ad, _) = new_adapter(64, 1, 4);
    ad.remove_batch.set(2);
    create_pg(&mut ad, p, 10, OLD_EPOCH);
    for o in &objs {
        ad.try_submit(&store::Mounting::for_tests(), p, &put_txn(p, o))
            .unwrap();
    }
    create_pg(&mut ad, c, 5, OLD_EPOCH);
    let stale = make_objects(1, 12, 99);
    for o in stale.iter().filter(|o| o.h.hash & 1 == 1) {
        ad.try_submit(&store::Mounting::for_tests(), c, &put_txn(c, o))
            .unwrap();
    }
    queue_removal_started(&mut ad, c);
    let (t, _) = split_txn(p, 1, 2);
    ad.try_submit(&store::Mounting::for_tests(), p, &t).unwrap();
    ad.finish_removals().unwrap();
    assert!(ad.list_pgs().contains(&c), "the split child survives");
    assert_eq!(ad.load_pg(c).unwrap().epoch, NEW_EPOCH);
    assert_eq!(
        names(&ad, c),
        half(c),
        "child: its split share, no stale objects"
    );
    assert_eq!(names(&ad, p), half(p));
}

/// SADAPT-5: a structural txn of an active PG that merges a PG whose re-create waits for space (its old copy's
/// deletion is paused) queues behind that PG's txns instead of failing the store; the paced deletion still frees the
/// space and the merge applies afterwards, in PG order.
#[test]
fn a_merge_from_a_pg_whose_deletion_waits_for_space_is_deferred_not_failed() {
    let objs = make_objects(1, 40, 78);
    let (p, c) = (spg(1, 0), spg(1, 1));
    let half = |s: SpgT| -> std::collections::BTreeSet<Hobject> {
        objs.iter()
            .filter(|o| o.h.hash & 1 == s.pgid.seed)
            .map(|o| o.h.clone())
            .collect()
    };
    let (_d, mut ad, _) = new_adapter(64, 1, 5);
    ad.remove_batch.set(2);
    create_pg(&mut ad, p, 10, OLD_EPOCH);
    create_pg(&mut ad, c, 10, OLD_EPOCH);
    for o in &objs {
        let s = if o.h.hash & 1 == 0 { p } else { c };
        ad.try_submit(&store::Mounting::for_tests(), s, &put_txn(s, o))
            .unwrap();
    }
    // the merge source cannot be deleted and is re-created meanwhile: its txns wait for the deletion
    queue_removal_started(&mut ad, c);
    ad.remove_nospace_from.set(1); // every deletion txn is refused: the deletion backs off and stays queued
    let create_c = StoreTxn {
        ops: vec![StoreOp::CreatePg],
    };
    assert_eq!(
        ad.queue(c, &create_c, 7),
        peering::store::Queued::Pending,
        "the re-create waits for its deletion"
    );
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
    // the target's merge txn touches the waiting source: it queues behind it, the store stays healthy
    let t = merge_txn(p, &[c], 1);
    assert_eq!(
        ad.queue(p, &t, 8),
        peering::store::Queued::Pending,
        "{:?}",
        ad.failure()
    );
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
    assert_eq!(
        ad.load_pg(p).unwrap().epoch,
        OLD_EPOCH,
        "the merge is not applied while the source waits"
    );
    // space again: the paced deletion finishes, the re-create and the merge apply in order
    ad.remove_nospace_from.set(0);
    ad.finish_removals().unwrap();
    let mut out = Vec::new();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !out.iter().any(|(_, t)| *t == 8) {
        assert!(
            end > std::time::Instant::now(),
            "WARNING TIMEOUT deferred merge ack exceeded 10s (pg {p}, failure {:?})",
            ad.failure()
        );
        PgStoreOps::step_removals(&ad, u64::MAX);
        ad.poll_commits(&mut out);
        ad.with_store(|st| st.idle());
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
    assert_eq!(ad.load_pg(p).unwrap().epoch, NEW_EPOCH, "the merge applied");
    assert!(!ad.list_pgs().contains(&c), "the merged source is gone");
    assert_eq!(
        names(&ad, p),
        half(p),
        "target: its own objects, nothing of the deleted source"
    );
}

/// adr 0756 step 4 (plan row 4): structural ops queued while a txn of their shard waits for a pool grant (a closed
/// [`Gate`] at the FIFO head) answer `Pending` without a queue barrier or a wait; the txns of the PGs a split changes
/// wait behind it; once the head goes on every op completes exactly once, each PG's txns in order.
#[test]
fn structural_ops_behind_a_txn_waiting_for_a_pool_grant_complete_once_it_goes_on() {
    let (p, kid) = (spg(1, 0), spg(1, 1));
    let (t, s) = (spg(2, 0), spg(2, 1));
    let (fresh, doomed) = (spg(3, 0), spg(3, 1));
    let (_d, mut ad, _) = new_adapter(64, 1, 6);
    let split_objs = make_objects(1, 30, 81);
    let merge_objs = make_objects(2, 30, 82);
    let side = |pg: SpgT| move |o: &&Obj| o.h.hash & 1 == pg.pgid.seed;
    create_pg(&mut ad, p, 10, OLD_EPOCH);
    for o in &split_objs {
        ad.try_submit(&store::Mounting::for_tests(), p, &put_txn(p, o))
            .unwrap();
    }
    for pg in [t, s] {
        create_pg(&mut ad, pg, 10, OLD_EPOCH);
        for o in merge_objs.iter().filter(side(pg)) {
            ad.try_submit(&store::Mounting::for_tests(), pg, &put_txn(pg, o))
                .unwrap();
        }
    }
    create_pg(&mut ad, doomed, 10, OLD_EPOCH);
    let late = make_objects(1, 8, 83);
    let late_kid = late.iter().find(side(kid)).unwrap();
    let late_p = late.iter().find(side(p)).unwrap();
    let open = park(&ad, CollT::Pg(p));
    let before = barriers_and_clock(&ad);
    let create = StoreTxn {
        ops: vec![
            StoreOp::CreatePg,
            StoreOp::PutInfo(Box::new(pstate(fresh, NEW_EPOCH, 1).info)),
            StoreOp::PutEpoch(NEW_EPOCH),
        ],
    };
    let txns = [
        (fresh, create),
        (fresh, put_txn(fresh, &temp_obj(fresh))),
        (p, split_txn(p, 1, 2).0),
        (t, merge_txn(t, &[s], 1)),
        (
            doomed,
            StoreTxn {
                ops: vec![StoreOp::RemovePg { pool_gone: false }],
            },
        ),
        (kid, put_txn(kid, late_kid)),
        (p, put_txn(p, late_p)),
    ];
    for (tok, (pg, txn)) in (1..).zip(&txns) {
        let q = ad.queue(*pg, txn, tok);
        assert_eq!(q, peering::store::Queued::Pending, "token {tok} ({pg})");
    }
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
    assert_eq!(
        barriers_and_clock(&ad),
        before,
        "queueing took a barrier or waited"
    );
    let mut out = Vec::new();
    for _ in 0..txns.len() {
        ad.poll_commits(&mut out);
    }
    assert!(out.is_empty(), "acked behind the parked head: {out:?}");
    // the split's first step was refused (its parent is parked) and waits for store progress: nothing completed, so the
    // polls did not run it again (a waiting job keeps no loop busy)
    assert_eq!(
        ad.job_runs.get(),
        1,
        "a refused job step re-ran without store progress"
    );
    assert!(
        ad.with_store(|st| st.leases_open()) > 0,
        "a refused split step holds its loads under a residency lease"
    );
    assert_eq!(
        barriers_and_clock(&ad),
        before,
        "polling took a barrier or waited"
    );
    // the grant arrives: the head finishes and everything behind it completes
    open.set(true);
    let a = acks(&mut ad, txns.len());
    let at = |tok: u64| a.iter().position(|(_, k)| *k == tok).unwrap();
    let mut toks: Vec<u64> = a.iter().map(|(_, k)| *k).collect();
    toks.sort_unstable();
    assert_eq!(
        toks,
        (1..=txns.len() as u64).collect::<Vec<_>>(),
        "each op acked once: {a:?}"
    );
    assert!(at(1) < at(2), "write before its PG's create: {a:?}");
    assert!(
        at(3) < at(6) && at(3) < at(7),
        "split PG txns overtook the split: {a:?}"
    );
    // the paced deletions of the merge source and the removed PG end; nothing is acked twice
    ad.finish_removals().unwrap();
    ad.poll_commits(&mut out);
    assert!(out.is_empty(), "acked twice: {out:?}");
    let want =
        |objs: &[Obj], pg: SpgT, extra: Option<&Obj>| -> std::collections::BTreeSet<Hobject> {
            objs.iter()
                .filter(side(pg))
                .chain(extra)
                .map(|o| o.h.clone())
                .collect()
        };
    for pg in [p, kid, t] {
        assert_eq!(ad.load_pg(pg).unwrap().epoch, NEW_EPOCH, "{pg}");
    }
    assert_eq!(names(&ad, p), want(&split_objs, p, Some(late_p)));
    assert_eq!(names(&ad, kid), want(&split_objs, kid, Some(late_kid)));
    let merged: std::collections::BTreeSet<Hobject> =
        merge_objs.iter().map(|o| o.h.clone()).collect();
    assert_eq!(names(&ad, t), merged, "merge target holds both halves");
    assert_eq!(names(&ad, fresh).len(), 1);
    let pgs = ad.list_pgs();
    assert!(
        pgs.contains(&fresh) && !pgs.contains(&s) && !pgs.contains(&doomed),
        "{pgs:?}"
    );
    assert!(ad.pending_removals().unwrap().is_empty());
    assert_eq!(
        ad.with_store(|st| st.leases_open()),
        0,
        "job leases released"
    );
    let rep = ad.with_store(|st| st.check(true)).unwrap();
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
}

/// adr 0756 step 4: the blocking structural entry points are deleted, not bypassed; structural PG work only exists as
/// queued jobs.
#[test]
fn blocking_structural_entry_points_are_gone() {
    let src = [
        include_str!("../src/lib.rs"),
        include_str!("../src/split.rs"),
        include_str!("../src/snapmap.rs"),
        include_str!("../src/migrate.rs"),
        include_str!("../src/meta.rs"),
    ]
    .concat();
    for f in [
        "fn remove_pg(",
        "fn mark_removing(",
        "fn drain_fifo(",
        "fn finish_removals_touched(",
        "fn submit_structural(",
        "fn finish_split_out(",
        "fn map_move(",
    ] {
        assert!(!src.contains(f), "`{f}` is back");
    }
}

/// A merge on a store whose tree pages are all cold (sources on two shards, cache churn on both between the store
/// polls) completes: its presence check reads each source's in-memory collection record (adr 0756 step 13), so it takes
/// no page, and a refused scan holds a residency lease on the shard it reads (adr 0756 form R), so its re-runs keep what
/// the refused runs loaded. A scan reads one source at a time, so the leases of one refusal name one shard.
#[test]
fn a_merge_reading_cold_sources_on_two_shards_leases_what_it_reads_and_completes() {
    let sim = store::dev::SimConfig {
        seed: 21,
        ..store::dev::SimConfig::new(256 << 20)
    };
    let img = fresh_image(&sim, 2, 1024);
    let (disk, mut ad) = open(&img, &sim, &cfg());
    let shard = |ad: &Ad, s: SpgT| ad.with_store(|st| st.shard_of(&CollT::Pg(s)));
    let t = spg(1, 0);
    let srcs = [spg(1, 1), spg(1, 2), spg(1, 3)];
    let mut on: Vec<usize> = srcs.iter().map(|s| shard(&ad, *s)).collect();
    on.sort_unstable();
    on.dedup();
    assert!(on.len() >= 2, "fixture: the sources on two shards");
    let objs = make_objects(1, 200, 91);
    for pg in std::iter::once(&t).chain(&srcs) {
        create_pg(&mut ad, *pg, 10, OLD_EPOCH);
    }
    for o in &objs {
        let pg = spg(1, o.h.hash & 3);
        ad.try_submit(&store::Mounting::for_tests(), pg, &put_txn(pg, o))
            .unwrap();
    }
    // one churn PG per shard, several times the cache in leaves
    let churn: Vec<SpgT> = (0..2)
        .map(|si| {
            (0..)
                .map(|seed| spg(9, seed))
                .find(|c| shard(&ad, *c) == si)
                .unwrap()
        })
        .collect();
    let obj = |i: u32| {
        let h = Hobject::new(format!("churn-{i}").as_bytes(), SnapId::NOSNAP, i, 9, b"");
        Ghobject::new(h, Ghobject::NO_GEN, ShardId::NO_SHARD)
    };
    ad.with_store(|st| {
        for c in &churn {
            let mut tx = store::obj::OTxn::new();
            tx.mkcoll(CollT::Pg(*c));
            st.commit(&store::Mounting::for_tests(), &tx).unwrap();
            for batch in 0..60 {
                let mut tx = store::obj::OTxn::new();
                for i in batch * 100..(batch + 1) * 100 {
                    tx.touch(CollT::Pg(*c), &obj(i));
                }
                st.commit(&store::Mounting::for_tests(), &tx).unwrap();
            }
        }
        st.checkpoint(&store::Mounting::for_tests()).unwrap();
    });
    let img = disk.image();
    drop(ad);
    let mut small = cfg();
    small.shard.cache_pages = 24;
    let (_d, mut ad) = open(&img, &sim, &small);
    assert_eq!(
        ad.queue(t, &merge_txn(t, &srcs, 1), 1),
        peering::store::Queued::Pending
    );
    let mut out = Vec::new();
    let deadline = ad.with_store(|st| st.clk.t) + 600_000_000_000;
    let (mut most, mut round) = (0, 0u32);
    while out.is_empty() {
        ad.poll_commits(&mut out);
        assert!(ad.failure().is_none(), "{:?}", ad.failure());
        most = most.max(ad.with_store(|st| st.leases_open()));
        ad.with_store(|st| {
            st.checkpoint(&store::Mounting::for_tests()).unwrap();
            for c in &churn {
                for j in 0..128 {
                    st.read(&CollT::Pg(*c), &obj((round * 7 + j * 47) % 6000), 0, 1)
                        .unwrap();
                }
            }
            assert!(st.clk.t < deadline, "merge under churn timed out");
            st.idle()
        });
        round += 1;
    }
    assert_eq!(out, vec![(t, 1)]);
    assert!(
        most >= 1,
        "a refused step leased no shard (it reads its source's pages)"
    );
    ad.finish_removals().unwrap();
    let all: std::collections::BTreeSet<Hobject> = objs.iter().map(|o| o.h.clone()).collect();
    assert_eq!(
        names(&ad, t),
        all,
        "the target holds every source's objects"
    );
    let pgs = ad.list_pgs();
    assert!(srcs.iter().all(|s| !pgs.contains(s)), "{pgs:?}");
    assert_eq!(
        ad.with_store(|st| st.leases_open()),
        0,
        "job leases released"
    );
}

/// The synchronous form of a structural op (`try_submit`: mount, tools, tests) returns the store error that stopped its
/// queued job, not a message: a split of a PG the store does not hold is an orphan write.
#[test]
fn a_failed_structural_try_submit_returns_the_store_error() {
    let (_d, ad, _) = new_adapter(64, 1, 9);
    let p = spg(1, 0);
    let r = ad.try_submit(&store::Mounting::for_tests(), p, &split_txn(p, 1, 2).0);
    assert!(
        matches!(
            r,
            Err(store::obj::ObjError::Store(store::StoreError::Invalid(m))) if m.contains("orphan write")
        ),
        "{r:?}"
    );
    assert_eq!(ad.orphan_writes.get(), 1);
}

#[test]
fn split_and_merge_move_linked_objects_without_unref() {
    // dedup linking (doc/spec/dedup-linking.md 8): objects that move between PGs keep their links; only an unlink
    // queues UNREF, a move never does (also the cross-shard copy that removes the source objects)
    use opwire::dedup_link::{LINK_ATTR, LinkAttr};
    let (p, c) = (spg(1, 0), spg(1, 1));
    let mut objs = make_objects(1, 24, 11);
    objs.retain(|o| o.h.snap == SnapId::NOSNAP);
    for (i, o) in objs.iter_mut().enumerate() {
        let v = LinkAttr {
            tier_pool: 7,
            alg: 1,
            digest: vec![i as u8; 32],
            incarnation: 3,
            link_id: i as u64,
            size: o.data.len() as u64,
        };
        o.attrs
            .push((LINK_ATTR.to_vec(), denc::to_vec(&v).unwrap()));
    }
    let unrefs = |ad: &Ad| {
        let (a, b) = store::obj::dedup::unref_range();
        ad.with_store(|st| st.dedup_scan(&a, &b, 1000, false).unwrap().len())
    };
    let linked = |ad: &Ad, s: SpgT| {
        names(ad, s)
            .iter()
            .filter(|h| {
                let g = Ghobject::new((*h).clone(), Ghobject::NO_GEN, s.shard);
                ad.with_store(|st| st.is_linked(&CollT::Pg(s), &g).unwrap() == Some(true))
            })
            .count()
    };
    // two device shards: 1.0 and 1.1 live on different ones (the cross-shard copy path)
    let (_d, mut ad, _) = new_adapter(64, 2, 12);
    create_pg(&mut ad, p, 10, OLD_EPOCH);
    for o in &objs {
        ad.try_submit(&store::Mounting::for_tests(), p, &put_txn(p, o))
            .unwrap();
    }
    let (t, _) = split_txn(p, 1, 2);
    ad.try_submit(&store::Mounting::for_tests(), p, &t).unwrap();
    assert!(linked(&ad, c) > 0, "the child got linked objects");
    assert_eq!(linked(&ad, p) + linked(&ad, c), objs.len());
    assert_eq!(unrefs(&ad), 0, "split");
    ad.try_submit(&store::Mounting::for_tests(), p, &merge_txn(p, &[c], 1))
        .unwrap();
    assert_eq!(linked(&ad, p), objs.len());
    assert_eq!(unrefs(&ad), 0, "merge");
}

/// A resolver completion can still name the parent after its master moved to a child.
#[test]
fn pending_completion_after_cross_shard_split_keeps_live_child_record() {
    use opwire::dedup_link::{ATTR_PEND, encode_ids};
    let (p, c) = (spg(1, 0), spg(1, 1));
    let (_disk, mut ad, _) = new_adapter(64, 2, 12);
    create_pg(&mut ad, p, 10, OLD_EPOCH);
    let master = Obj {
        h: Hobject::new(b"master", SnapId::NOSNAP, 1, 1, b""),
        data: vec![7; 4096],
        attrs: vec![(ATTR_PEND.to_vec(), encode_ids(&[3]))],
        omap: vec![],
        hdr: vec![],
    };
    ad.try_submit(&store::Mounting::for_tests(), p, &put_txn(p, &master))
        .unwrap();
    assert_eq!(ad.pend_del(p, &master.h), Some(false));
    // The resolver starts here; a map splits its PG before its answer arrives.
    ad.try_submit(&store::Mounting::for_tests(), p, &split_txn(p, 1, 2).0)
        .unwrap();
    let (parent_shard, child_shard) = ad.with_store(|st| {
        (
            st.shard_of(&CollT::Pg(p)) as u32,
            st.shard_of(&CollT::Pg(c)) as u32,
        )
    });
    assert_ne!(parent_shard, child_shard);
    assert_eq!(names(&ad, c), [master.h.clone()].into_iter().collect());
    assert_eq!(
        ad.pend_del(p, &master.h),
        Some(false),
        "old completion keeps the live child record"
    );
    let records = ad.pend_scan(None, 10).unwrap();
    assert_eq!(records.len(), 1, "the removed parent's stale record goes");
    assert_eq!(records[0].shard, child_shard);
    assert_eq!(ad.pend_del(c, &master.h), Some(false));
    let mut t = Transaction::new();
    let cx = t.coll(&CollT::Pg(c));
    let oid = t.obj(&Ghobject::new(master.h.clone(), Ghobject::NO_GEN, c.shard));
    t.push(cx, TxnOp::Remove { oid });
    let remove = StoreTxn {
        ops: vec![StoreOp::ApplyTxn {
            middle: Default::default(),
            data: t.encode_v9().unwrap().into(),
        }],
    };
    ad.try_submit(&store::Mounting::for_tests(), c, &remove)
        .unwrap();
    assert_eq!(
        ad.pend_del(p, &master.h),
        Some(true),
        "the child's record is now stale"
    );
    assert!(ad.pend_scan(None, 10).unwrap().is_empty());
}
