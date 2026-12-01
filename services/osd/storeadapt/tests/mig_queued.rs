// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! PG migration between stores without a blocking store call (adr 0756 step 7): the headroom scan and the export are
//! form R reads (refused for a load or a parked txn of the PG, run again once the store moved, under a residency
//! lease), the import is queued store work (one txn in flight per PG instance, outcomes through `mig_poll`, `Ok` once
//! durable), the source copy's deletion is queued. No call takes a queue barrier or waits for the device.
mod common;
use common::*;
use denc::types::*;
use peering::store::{
    ExportCursor, MigError, MigImportError, MigOp, PgListCursor, PgStoreOps, SizeCursor, StoreOp,
    StoreProgress, StoreTxn,
};
use pgwire::LogDup;
use store::dev::{CrashPolicy, SimConfig, SimImage};
use store::obj::{OTxn, StoreCfg, TOp};
use storeadapt::migrate::{MIG_DONE_KEY, MIG_KEY};

const BLK: usize = store::BLK;

/// A user object of PG `s`.
fn uobj(s: SpgT, i: u32) -> Ghobject {
    Ghobject::new(
        Hobject::new(
            format!("obj{i:05}").as_bytes(),
            SnapId::NOSNAP,
            i.wrapping_mul(2_654_435_761),
            s.pgid.pool as i64,
            b"",
        ),
        Ghobject::NO_GEN,
        s.shard,
    )
}

/// Create PG `s` (complete: info, epoch, a log with dups sorting behind `_info`) with `n` objects: data of several
/// blocks, with holes, empty; attrs, omap, headers.
fn populate(ad: &mut Ad, s: SpgT, n: u32) {
    let info = PgGen::new(s, 7).info();
    let dups: Vec<LogDup> = (1..=40)
        .map(|v| LogDup {
            version: Eversion::new(5, v),
            ..Default::default()
        })
        .collect();
    ad.try_submit(
        &store::Mounting::for_tests(),
        s,
        &StoreTxn {
            ops: vec![
                StoreOp::CreatePg,
                StoreOp::PutEpoch(5),
                StoreOp::PutInfo(Box::new(info)),
                StoreOp::LogDups(dups),
            ],
        },
    )
    .unwrap();
    let c = CollT::Pg(s);
    let ids: Vec<u32> = (0..n).collect();
    for chunk in ids.chunks(16) {
        let data: Vec<Vec<u8>> = chunk
            .iter()
            .map(|&i| {
                let len = match i % 4 {
                    0 => 3 * BLK + 123,
                    1 => 700,
                    2 => 0,
                    _ => 4 * BLK,
                };
                let mut d = incompressible(len, u64::from(i) + 1);
                if i % 4 == 3 {
                    d[BLK..3 * BLK].fill(0); // a hole in the middle
                }
                d
            })
            .collect();
        let vals: Vec<Vec<u8>> = chunk
            .iter()
            .map(|&i| incompressible(40 + (i as usize % 7) * 60, u64::from(i) + 1000))
            .collect();
        let keys: Vec<Vec<u8>> = (0..4).map(|k| format!("key{k}").into_bytes()).collect();
        let mut t = OTxn::new();
        for (j, &i) in chunk.iter().enumerate() {
            let o = uobj(s, i);
            if data[j].is_empty() {
                t.touch(c, &o);
            } else {
                t.write(c, &o, 0, &data[j]);
            }
            t.setattr(c, &o, b"_", &vals[j]);
            for k in keys.iter().take(i as usize % 4) {
                t.omap_set(c, &o, k, &vals[j]);
            }
            if i % 5 == 0 {
                t.push(TOp::OmapSetHeader {
                    cid: c,
                    oid: o.clone(),
                    header: store::obj::txn::Bytes::Owned(vec![9; 17]),
                });
            }
        }
        ad.with_store(|st| st.commit(&store::Mounting::for_tests(), &t).unwrap());
    }
}

/// One object of a collection as read back: data, attrs, omap header, omap (pgmeta's migration keys left out).
type ObjDump = (
    Ghobject,
    Vec<u8>,
    std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    Vec<u8>,
    Vec<(Vec<u8>, Vec<u8>)>,
);

/// Every object of `s` in store order (blocking reads: test-side verification only).
fn dump(ad: &Ad, s: SpgT) -> Vec<ObjDump> {
    let c = CollT::Pg(s);
    ad.with_store(|st| {
        let mut out = Vec::new();
        let mut from = Ghobject::MIN();
        loop {
            let (objs, next) = st.list(&c, &from, None, 256).unwrap();
            for o in objs {
                let size = st.stat(&c, &o).unwrap().map_or(0, |x| x.size);
                let data = st.read(&c, &o, 0, size).unwrap();
                let attrs = st.getattrs(&c, &o).unwrap();
                let hdr = st.omap_header(&c, &o).unwrap();
                let mut kv = Vec::new();
                let mut k0 = Vec::new();
                loop {
                    let (page, more) = st.omap_iter(&c, &o, &k0, 512).unwrap();
                    let last = page.last().map(|(k, _)| k.clone());
                    kv.extend(
                        page.into_iter()
                            .filter(|(k, _)| k != MIG_KEY && k != MIG_DONE_KEY),
                    );
                    match (more, last) {
                        (true, Some(mut k)) => {
                            k.push(0);
                            k0 = k;
                        }
                        _ => break,
                    }
                }
                out.push((o, data, attrs, hdr, kv));
            }
            match next {
                Some(n) => from = n,
                None => return out,
            }
        }
    })
}

/// A churn PG holding several times a tiny cache in tree leaves.
fn churn_obj(i: u32) -> Ghobject {
    let h = Hobject::new(format!("churn-{i}").as_bytes(), SnapId::NOSNAP, i, 9, b"");
    Ghobject::new(h, Ghobject::NO_GEN, ShardId::NO_SHARD)
}

fn add_churn(ad: &Ad, c: CollT) {
    ad.with_store(|st| {
        let mut tx = OTxn::new();
        tx.mkcoll(c);
        st.commit(&store::Mounting::for_tests(), &tx).unwrap();
        for batch in 0..60 {
            let mut tx = OTxn::new();
            for i in batch * 100..(batch + 1) * 100 {
                tx.touch(c, &churn_obj(i));
            }
            st.commit(&store::Mounting::for_tests(), &tx).unwrap();
        }
        st.checkpoint(&store::Mounting::for_tests()).unwrap();
    });
}

/// Between two polls: cache churn on the source (blocking reads of another PG, outside the measured calls) and simulated
/// time for both stores.
fn churn_and_idle(src: &Ad, dst: &Ad, churn: CollT, round: u32) {
    src.with_store(|st| {
        st.checkpoint(&store::Mounting::for_tests()).unwrap();
        for j in 0..96 {
            st.read(&churn, &churn_obj((round * 7 + j * 47) % 6000), 0, 1)
                .unwrap();
        }
        st.idle();
    });
    dst.with_store(|st| st.idle());
}

/// A refused step runs again only once the store moved (the OSD's gating, `osd::mig`).
fn may_run(ad: &Ad, waits: Option<StoreProgress>) -> bool {
    waits.is_none_or(|w| w != ad.progress())
}

/// adr 0756 step 7 (plan row 7): a migration whose stores move durability only in `poll` completes with no blocking
/// call. The source is cold (a tiny cache, churn reads of another PG between the polls): its headroom scan and export
/// steps are refused for loads and run again under residency leases, only after store progress. The destination's
/// import is queued (credit window of 3, a batch's credit back once durable) and the last batch's `Ok` makes the copy
/// durable; the source copy's deletion runs in queued steps. No call takes a queue barrier or spends simulated time
/// (only the explicit `idle` between the polls does); the copy is complete and equal to the source.
#[test]
fn a_migration_with_durability_only_in_poll_completes_without_a_blocking_call() {
    let s = spg(4, 3);
    let churn = CollT::Pg(spg(9, 1));
    let sim = SimConfig {
        seed: 31,
        ..SimConfig::new(256 << 20)
    };
    let img = fresh_image(&sim, 1, 1024);
    let (disk, mut ad) = open(&img, &sim, &StoreCfg::default());
    populate(&mut ad, s, 160);
    add_churn(&ad, churn);
    let want_bytes = ad.mig_bytes(s).unwrap();
    let want = dump(&ad, s);
    let img = disk.image();
    drop(ad);
    let mut small = StoreCfg::default();
    small.shard.cache_pages = 24;
    let (sd, mut src) = open(&img, &sim, &small);
    let (_dd, mut dst, _) = new_adapter(256, 1, 32);
    let snap = |src: &Ad, dst: &Ad| (barriers_and_clock(src), barriers_and_clock(dst));
    let mut round = 0u32;
    let mut later = 0u32;
    let mut most_leases = 0;

    // the headroom scan of the live PG: form R steps
    let mut zc = SizeCursor::default();
    let mut waits = None;
    let bytes = loop {
        churn_and_idle(&src, &dst, churn, round);
        round += 1;
        assert!(round < 20_000, "headroom scan made no progress");
        let before = snap(&src, &dst);
        let mut got = None;
        if may_run(&src, waits) {
            match src.mig_size(s, &mut zc, 16 << 10) {
                Ok(Some(b)) => got = Some(b),
                Ok(None) => waits = None,
                Err(MigError::Later) => {
                    later += 1;
                    waits = Some(src.progress());
                }
                Err(MigError::Failed(e)) => panic!("{e}"),
            }
        }
        src.poll_commits(&mut Vec::new());
        most_leases = most_leases.max(src.with_store(|st| st.leases_open()));
        assert_eq!(snap(&src, &dst), before, "round {round}: the scan blocked");
        if let Some(b) = got {
            break b;
        }
    };
    assert_eq!(
        bytes, want_bytes,
        "the stepwise scan sums what the blocking one does"
    );
    assert!(
        later > 0,
        "a cold scan was never refused: the fixture is warm"
    );

    // export (source) and queued import (destination)
    let mut cur = ExportCursor::default();
    let (mut tok, mut in_flight, mut exported, mut acked) = (0u64, 0u32, false, 0u64);
    let mut waits = None;
    let mut outs = Vec::new();
    let refused_before = later;
    loop {
        churn_and_idle(&src, &dst, churn, round);
        round += 1;
        assert!(round < 50_000, "migration made no progress");
        let before = snap(&src, &dst);
        while !exported && in_flight < 3 && may_run(&src, waits) {
            match src.mig_export(s, &mut cur, 32 << 10) {
                Ok((ops, last)) => {
                    waits = None;
                    tok += 1;
                    dst.mig_import(s, ops, tok).unwrap();
                    in_flight += 1;
                    exported = last;
                }
                Err(MigError::Later) => {
                    later += 1;
                    waits = Some(src.progress());
                }
                Err(MigError::Failed(e)) => panic!("{e}"),
            }
        }
        most_leases = most_leases.max(src.with_store(|st| st.leases_open()));
        src.poll_commits(&mut Vec::new());
        dst.poll_commits(&mut Vec::new());
        dst.mig_poll(&mut outs);
        for (spg, t, r) in outs.drain(..) {
            assert_eq!((spg, r), (s, Ok(())), "batch {t}");
            acked += 1;
            assert_eq!(t, acked, "outcomes in queue order");
            in_flight -= 1;
        }
        assert!(src.failure().is_none() && dst.failure().is_none());
        assert_eq!(
            snap(&src, &dst),
            before,
            "round {round}: a migration call blocked"
        );
        if exported && acked == tok {
            break;
        }
    }
    eprintln!("{round} rounds, {later} refused steps, {tok} batches, at most {most_leases} leases");
    assert!(later > refused_before, "a cold export was never refused");
    assert!(
        most_leases > 0,
        "a refused step holds its loads under a lease"
    );
    assert!(tok > 3, "the copy took several batches ({tok})");
    assert_eq!(src.with_store(|st| st.leases_open()), 0, "leases released");
    assert!(
        dst.pg_is_complete(s),
        "the last batch's ack: the copy is complete"
    );
    assert_eq!(dst.mig_gen(s).unwrap(), 1);
    assert_same(&src, &dst, s, "copy");
    let got = dump(&dst, s);
    assert_eq!(got.len(), want.len(), "object count");
    assert!(got == want, "the copy differs from the source");

    // the source copy goes in queued deletion steps
    // the deletion with a cache that can stage its closing txn (a 24-page cache takes no txn over 12 pages)
    src.with_store(|st| st.checkpoint(&store::Mounting::for_tests()).unwrap());
    let img = sd.image();
    drop(src);
    let (_sd, mut src) = open(&img, &sim, &StoreCfg::default());
    let before = snap(&src, &dst);
    src.mig_remove(s).unwrap();
    assert_eq!(snap(&src, &dst), before, "mig_remove blocked");
    while src.removal_progress().0 > 0 {
        churn_and_idle(&src, &dst, churn, round);
        round += 1;
        assert!(round < 80_000, "source deletion made no progress");
        let before = snap(&src, &dst);
        src.step_removals(u64::MAX).unwrap();
        src.poll_commits(&mut Vec::new());
        assert_eq!(snap(&src, &dst), before, "a deletion step blocked");
    }
    assert!(!src.list_pgs().contains(&s));
    for ad in [&src, &dst] {
        let rep = ad.with_store(|st| st.check(true)).unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    }
}

/// Export batches of `s` (blocking reads of a warm source), `budget` bytes each.
fn batches(ad: &Ad, s: SpgT, budget: usize) -> Vec<Vec<MigOp>> {
    let mut cur = ExportCursor::default();
    let mut out = Vec::new();
    loop {
        let (ops, last) = ad.export_chunk(s, &mut cur, budget).unwrap();
        out.push(ops);
        if last {
            return out;
        }
    }
}

/// Queue every batch and poll (idling) until each one's outcome arrived or the adapter failed.
fn import_all(ad: &mut Ad, s: SpgT, copy: &[Vec<MigOp>]) -> Vec<(u64, Result<(), MigImportError>)> {
    for (t, ops) in (1..).zip(copy) {
        if ad.mig_import(s, ops.clone(), t).is_err() {
            break;
        }
    }
    let mut outs = Vec::new();
    let mut got = Vec::new();
    for _ in 0..100_000 {
        ad.poll_commits(&mut Vec::new());
        ad.mig_poll(&mut outs);
        got.extend(outs.drain(..).map(|(_, t, r)| (t, r)));
        if got.len() == copy.len() || ad.failure().is_some() {
            break;
        }
        ad.with_store(|st| st.idle());
    }
    got
}

/// A crash at every IO boundary of a queued import (several batches, one txn in flight at a time): after the restart
/// the destination holds no PG (an incomplete copy never loads: the collection is a leftover a new copy deletes
/// first) or the complete copy, equal to the source; a new import afterwards always ends with exactly the source's copy.
#[test]
fn a_crash_at_every_io_boundary_of_a_queued_import_leaves_no_copy_or_a_complete_one() {
    let s = spg(4, 3);
    let (_sd, mut src, _) = new_adapter(64, 1, 41);
    populate(&mut src, s, 24);
    let copy = batches(&src, s, 8 << 10);
    let want = dump(&src, s);
    assert!(copy.len() > 4, "several batches: {}", copy.len());
    let cfg = StoreCfg {
        shard: store::shard::ShardCfg {
            ckpt_wal_pct: 4,
            ..StoreCfg::default().shard
        },
        ..StoreCfg::default()
    };
    let sim = sim_cfg(64, 42);
    let base: SimImage = fresh_image(&sim, 1, 512);
    let (d0, mut a0) = open(&base, &sim, &cfg);
    let e0 = d0.events();
    let got = import_all(&mut a0, s, &copy);
    assert!(got.iter().all(|(_, r)| r.is_ok()) && got.len() == copy.len());
    let events = d0.events() - e0;
    drop(a0);
    let stride = std::env::var("MIG_CRASH_STRIDE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1u64);
    let (mut none, mut complete) = (0, 0);
    let mut ks: Vec<u64> = (0..=events).step_by(stride as usize).collect();
    if ks.last() != Some(&events) {
        ks.push(events); // past the last ack: the complete copy
    }
    for k in ks {
        let mut s2 = sim.clone();
        s2.seed = 500 + k;
        let (d, mut a) = open(&base, &s2, &cfg);
        d.arm_crash(d.events() + k);
        let _ = import_all(&mut a, s, &copy);
        d.crash_now();
        let img = d.crash_image(CrashPolicy::MIXED);
        drop(a);
        let (_d2, mut a2) = open(&img, &sim, &cfg);
        a2.resume_removals().unwrap();
        if a2.pg_is_complete(s) {
            complete += 1;
            assert!(
                dump(&a2, s) == want,
                "crash at {k}: a complete copy differs"
            );
            assert_same(&src, &a2, s, &format!("crash at {k}"));
        } else {
            none += 1;
            assert!(a2.load_pg(s).is_none(), "crash at {k}: a half copy loads");
        }
        let got = import_all(&mut a2, s, &copy);
        assert!(
            got.len() == copy.len() && got.iter().all(|(_, r)| r.is_ok()),
            "crash at {k}: the new import: {got:?}"
        );
        assert!(a2.pg_is_complete(s));
        assert!(dump(&a2, s) == want, "crash at {k}: the new copy differs");
        let rep = a2.with_store(|st| st.check(true)).unwrap();
        assert!(rep.errors.is_empty(), "crash at {k}: {:?}", rep.errors);
    }
    eprintln!(
        "queued import crash states over {events} events (no copy, complete): ({none}, {complete})"
    );
    assert!(none > 0 && complete > 0);
}

/// A crash at every IO boundary of the source copy's queued deletion (`mig_remove`, after the destination acknowledged):
/// the source copy is intact, or marked as being deleted (the restart finishes it), or gone; never partly deleted and
/// still loadable.
#[test]
fn a_crash_at_every_io_boundary_of_the_source_deletion_never_serves_a_half_copy() {
    let s = spg(4, 3);
    let cfg = StoreCfg {
        shard: store::shard::ShardCfg {
            ckpt_wal_pct: 4,
            ..StoreCfg::default().shard
        },
        ..StoreCfg::default()
    };
    let sim = sim_cfg(64, 43);
    let img = fresh_image(&sim, 1, 512);
    let (disk, mut ad) = open(&img, &sim, &cfg);
    populate(&mut ad, s, 24);
    ad.with_store(|st| st.checkpoint(&store::Mounting::for_tests()).unwrap());
    let want = dump(&ad, s);
    let base = disk.image();
    drop(ad);
    let drive = |ad: &Ad| {
        ad.remove_batch.set(3);
        let _ = PgStoreOps::mig_remove(ad, s);
        for _ in 0..100_000 {
            if ad.removal_progress().0 == 0 || ad.failure().is_some() {
                break;
            }
            let _ = ad.step_removals(u64::MAX);
            let mut v = Vec::new();
            ad.poll_store(&mut v);
            ad.with_store(|st| st.idle());
        }
    };
    let (d0, a0) = open(&base, &sim, &cfg);
    let e0 = d0.events();
    drive(&a0);
    let events = d0.events() - e0;
    assert!(events > 10, "{events}");
    drop(a0);
    let mut states = (0, 0, 0);
    for k in 0..events {
        let mut s2 = sim.clone();
        s2.seed = 700 + k;
        let (d, a) = open(&base, &s2, &cfg);
        d.arm_crash(d.events() + k);
        drive(&a);
        d.crash_now();
        let img = d.crash_image(CrashPolicy::MIXED);
        drop(a);
        let (_d2, a2) = open(&img, &sim, &cfg);
        let listed = a2.list_pgs().contains(&s);
        let pending = a2.pending_removals().unwrap().contains(&s);
        match (listed, pending) {
            (true, false) => {
                states.0 += 1;
                assert!(
                    dump(&a2, s) == want,
                    "crash at {k}: partly deleted, no marker"
                );
            }
            (false, true) => states.1 += 1,
            (false, false) => states.2 += 1,
            (true, true) => panic!("crash at {k}: listed and marked"),
        }
        assert_eq!(a2.resume_removals().unwrap(), usize::from(pending));
        a2.finish_removals().unwrap();
    }
    eprintln!("source deletion crash states (intact, resumed, gone): {states:?}");
    assert!(states.0 > 0 && states.1 > 0);
}

/// An import batch that arrives while the PG's old copy is still queued for deletion waits for it without blocking (the
/// deletion runs unpaced meanwhile) and acks after it; the batches behind it stay in order.
#[test]
fn an_import_behind_a_queued_deletion_of_its_pg_acks_after_it_without_blocking() {
    let s = spg(4, 3);
    let (_sd, mut src, _) = new_adapter(64, 1, 51);
    populate(&mut src, s, 20);
    let copy = batches(&src, s, 8 << 10);
    let (_dd, mut dst, _) = new_adapter(64, 1, 52);
    populate(&mut dst, s, 90); // the old copy
    dst.remove_batch.set(4);
    let before = barriers_and_clock(&dst);
    dst.mig_remove(s).unwrap();
    for (t, ops) in (1..).zip(&copy) {
        dst.mig_import(s, ops.clone(), t).unwrap();
    }
    assert_eq!(barriers_and_clock(&dst), before, "queueing blocked");
    let mut outs = Vec::new();
    let mut acked = 0u64;
    let mut ack_during_removal = false;
    for _ in 0..100_000 {
        let before = barriers_and_clock(&dst);
        let removing = dst.removal_progress().0 > 0;
        dst.poll_commits(&mut Vec::new());
        dst.mig_poll(&mut outs);
        assert_eq!(barriers_and_clock(&dst), before, "a poll blocked");
        for (_, t, r) in outs.drain(..) {
            assert_eq!(r, Ok(()));
            acked += 1;
            assert_eq!(t, acked, "in order");
            ack_during_removal |= removing && dst.removal_progress().0 > 0;
        }
        if acked == copy.len() as u64 {
            break;
        }
        dst.with_store(|st| st.idle());
    }
    assert_eq!(acked, copy.len() as u64);
    assert!(
        !ack_during_removal,
        "a batch acked before the old copy was gone"
    );
    assert!(dst.pg_is_complete(s));
    assert!(dump(&dst, s) == dump(&src, s), "exactly the new copy");
}

/// The deletion an import waits for backs off for lack of space: the copy is refused (`NoSpace` for every batch
/// queued, a later batch refused at once) instead of waiting or failing the store; `mig_remove` drops the import.
#[test]
fn an_import_behind_a_deletion_that_backs_off_is_refused_not_failed() {
    let s = spg(4, 3);
    let (_sd, mut src, _) = new_adapter(64, 1, 53);
    populate(&mut src, s, 12);
    let copy = batches(&src, s, 8 << 10);
    assert!(copy.len() >= 2);
    let (_dd, mut dst, _) = new_adapter(64, 1, 54);
    populate(&mut dst, s, 8);
    dst.remove_nospace_from.set(1); // every deletion txn hits NoSpace: down to one object, then the back-off
    dst.mig_remove(s).unwrap();
    let n = copy.len() as u64 - 1;
    for (t, ops) in (1..=n).zip(&copy) {
        dst.mig_import(s, ops.clone(), t).unwrap();
    }
    let mut outs = Vec::new();
    for _ in 0..10_000 {
        dst.poll_commits(&mut Vec::new());
        dst.mig_poll(&mut outs);
        if outs.len() as u64 == n {
            break;
        }
        dst.with_store(|st| st.idle());
    }
    assert!(dst.failure().is_none(), "{:?}", dst.failure());
    assert_eq!(
        outs.iter()
            .map(|(_, t, r)| (*t, r.clone()))
            .collect::<Vec<_>>(),
        (1..=n)
            .map(|t| (t, Err(MigImportError::NoSpace)))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        dst.mig_import(s, copy[n as usize].clone(), n + 1),
        Err(MigImportError::NoSpace),
        "a refused copy refuses its later batches"
    );
    dst.mig_remove(s).unwrap();
    dst.mig_poll(&mut outs);
    assert_eq!(outs.len() as u64, n, "nothing reported after the drop");
}

/// The export of a PG with a txn still parked in its shard's FIFO (a pool grant, a window) is refused, `Later`, without
/// a barrier or a wait and with its cursor unchanged; it runs again only after store progress and completes once the
/// txn went on. The headroom scan behaves the same.
#[test]
fn an_export_behind_a_parked_txn_of_its_pg_is_refused_then_completes() {
    let s = spg(4, 3);
    let (_sd, mut src, _) = new_adapter(64, 1, 61);
    populate(&mut src, s, 10);
    let want = batches(&src, s, 1 << 20);
    let open_gate = park(&src, CollT::Pg(s));
    let before = barriers_and_clock(&src);
    let mut cur = ExportCursor::default();
    assert_eq!(src.mig_export(s, &mut cur, 1 << 20), Err(MigError::Later));
    assert!(
        cur.phase == peering::store::Phase::Start && cur.lease != 0,
        "cursor unchanged, the refused step holds a lease"
    );
    let mut zc = SizeCursor::default();
    assert_eq!(src.mig_size(s, &mut zc, 1 << 20), Err(MigError::Later));
    let waits = src.progress();
    for _ in 0..4 {
        src.poll_commits(&mut Vec::new());
    }
    assert_eq!(
        src.progress(),
        waits,
        "nothing moved behind the parked head"
    );
    assert_eq!(barriers_and_clock(&src), before, "a refused step blocked");
    open_gate.set(true);
    let mut ops = Vec::new();
    for _ in 0..10_000 {
        src.poll_commits(&mut Vec::new());
        if src.progress() != waits {
            match src.mig_export(s, &mut cur, 1 << 20) {
                Ok((o, last)) => {
                    ops.extend(o);
                    if last {
                        break;
                    }
                }
                Err(MigError::Later) => {}
                Err(MigError::Failed(e)) => panic!("{e}"),
            }
        }
        src.with_store(|st| st.idle());
    }
    let want: Vec<MigOp> = want.into_iter().flatten().collect();
    assert_eq!(ops.len(), want.len(), "the export completed");
    assert!(
        matches!(src.mig_size(s, &mut zc, 1 << 20), Ok(Some(b)) if b == src.mig_bytes(s).unwrap())
    );
    assert_eq!(src.with_store(|st| st.leases_open()), 0, "leases released");
}

/// adr 0756 step 7: the migration paths are queued; their inline queue barriers and blocking waits are deleted, not
/// bypassed (`place`, export, import and the source's sync before the export).
#[test]
fn the_migration_queue_barriers_are_gone() {
    let src = [
        include_str!("../src/lib.rs"),
        include_str!("../src/migrate.rs"),
        include_str!("../src/split.rs"),
        include_str!("../../osd/src/mig.rs"),
        include_str!("../../peering/src/store.rs"),
    ]
    .concat();
    for f in [
        "drain_queued()",
        "fn mig_sync(",
        ".mig_sync()",
        "fn mig_bytes(&self, _spg",
        "fn finish_removal(",
    ] {
        assert!(!src.contains(f), "`{f}` is back");
    }
    let mig = include_str!("../src/migrate.rs");
    assert!(!mig.contains(".commit("), "an import commits inline again");
    // adr 0756 step 13: the round's held-instance scan is a store step (`mig_pgs`), never the blocking listing
    let round = include_str!("../../osd/src/mig.rs");
    for f in [".list_pgs()", ".mig_complete("] {
        assert!(
            !round.contains(f),
            "the round lists PGs blocking again (`{f}`)"
        );
    }
}

/// adr 0756 step 13: the held-instance listing a round's step waits for lists the store's PGs in batches without
/// waiting for the device. A cold collection-index page or a cold PG meta page refuses the batch (`Later`: no simulated
/// time passes, no operator note, nothing derived from the refused run), its re-runs under one residency lease per store
/// shard converge to exactly what the blocking listing answers (`list_pgs` + `mig_complete`), and the leases of a
/// completed batch are released.
#[test]
fn a_cold_held_instance_listing_is_refused_in_batches_and_converges() {
    let sim = sim_cfg(128, 71);
    let img = fresh_image(&sim, 2, 1024);
    let (disk, mut ad) = open(&img, &sim, &StoreCfg::default());
    // two complete PGs (one per store shard) and an incomplete copy: a migration whose last batch never became durable
    let live = [spg(1, 0), spg(1, 3)];
    for s in live {
        populate(&mut ad, s, 3);
    }
    let half = spg(1, 5);
    populate(&mut ad, half, 2);
    let generation = 1u64.to_le_bytes();
    ad.with_store(|st| {
        let mut t = OTxn::new();
        t.omap_set(
            CollT::Pg(half),
            &storeadapt::pgmeta(half),
            MIG_KEY,
            &generation,
        );
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
        st.checkpoint(&store::Mounting::for_tests()).unwrap();
    });
    let mut want: Vec<SpgT> = ad
        .list_pgs()
        .into_iter()
        .filter(|s| ad.mig_complete(*s))
        .collect();
    want.sort();
    assert_eq!(
        want,
        live.to_vec(),
        "the blocking listing answers the complete PGs only"
    );
    drop(ad);
    // a fresh mount: every tree page below the roots is cold
    let (_d, ad) = open(&disk.image(), &sim, &StoreCfg::default());
    let st = ad.shared();
    let mut cur = PgListCursor::default();
    let mut found: Vec<SpgT> = Vec::new();
    let mut later = 0;
    for _ in 0..10_000 {
        let t = st.borrow().clk.t;
        let r = ad.mig_pgs(&mut cur, 1);
        assert_eq!(
            st.borrow().clk.t,
            t,
            "a listing batch never waits for the device"
        );
        match r {
            Ok((chunk, done)) => {
                found.extend(chunk);
                if done {
                    break;
                }
            }
            Err(MigError::Later) => {
                later += 1;
                st.borrow_mut().poll(&mut Vec::new()).unwrap();
                st.borrow_mut().idle();
            }
            Err(MigError::Failed(e)) => panic!("never a failure: {e}"),
        }
    }
    assert!(later > 0, "the cold listing was refused, not waited for");
    found.sort();
    assert_eq!(found, want, "the listing answers the blocking listing");
    assert!(
        cur.leases.is_empty() && st.borrow().leases_open() == 0,
        "a completed batch released its leases"
    );
    assert!(ad.notes.borrow().is_empty(), "a refusal is never damage");
}

/// adr 0756 step 13 am. 22: a refused listing batch resumes at its first unconfirmed collection, not at the batch's
/// start. A cold mount refuses a batch mid-way (the probe of the collection after the last confirmed one): the
/// cursor's position is past the batch's start and the confirmed results are kept in it, the batch's range is kept so
/// a re-run completes the refused batch's own range, and the listing still converges to what the blocking listing
/// answers. Before the fix the cursor never moved until the batch completed, so a listing wider than the run cache
/// re-probed its prefix forever.
#[test]
fn a_refused_batch_resumes_at_its_first_unconfirmed_collection() {
    let sim = sim_cfg(128, 72);
    let img = fresh_image(&sim, 2, 1024);
    let (disk, mut ad) = open(&img, &sim, &StoreCfg::default());
    // six complete PGs across the two store shards: a batch of four runs into the cold meta pages of a new collection
    // after confirming the earlier ones
    let live: Vec<SpgT> = [spg(1, 0), spg(1, 3), spg(1, 5), spg(1, 7), spg(1, 9), spg(1, 11)]
        .into_iter()
        .collect();
    for s in &live {
        populate(&mut ad, *s, 3);
    }
    // durable: a remount reads the PGs' pages from the device, cold below the roots
    ad.with_store(|st| st.checkpoint(&store::Mounting::for_tests()).unwrap());
    drop(ad);
    // a fresh mount: every tree page below the roots is cold
    let (_d, ad) = open(&disk.image(), &sim, &StoreCfg::default());
    let st = ad.shared();
    let mut cur = PgListCursor::default();
    let mut found: Vec<SpgT> = Vec::new();
    let (mut later, mut resumed) = (0, false);
    for _ in 0..10_000 {
        let (start, out) = (cur.at, cur.out.len());
        match ad.mig_pgs(&mut cur, 4) {
            Ok((chunk, done)) => {
                assert_eq!(cur.end, 0, "a completed batch cleared its range");
                assert!(cur.out.is_empty(), "a completed batch returned its results");
                found.extend(chunk);
                if done {
                    break;
                }
            }
            Err(MigError::Later) => {
                later += 1;
                assert!(cur.end > 0, "the refused batch kept its range");
                assert!(cur.at >= start && cur.out.len() >= out);
                if cur.at > start || cur.out.len() > out {
                    resumed = true; // the batch confirmed collections before the one it was refused on
                }
                st.borrow_mut().poll(&mut Vec::new()).unwrap();
                st.borrow_mut().idle();
            }
            Err(MigError::Failed(e)) => panic!("never a failure: {e}"),
        }
    }
    assert!(later > 0, "the cold listing was refused, not waited for");
    assert!(
        resumed,
        "a refused batch resumed at its start, not at its first unconfirmed collection"
    );
    let mut want = live.clone();
    want.sort();
    found.sort();
    assert_eq!(found, want, "the listing answers the blocking listing");
    assert!(
        cur.leases.is_empty() && st.borrow().leases_open() == 0,
        "a completed batch released its leases"
    );
    assert!(ad.notes.borrow().is_empty(), "a refusal is never damage");
}

/// adr 0756 step 13 am. 22: a listing the run cache cannot hold converges by its cursor alone. The omap LSM engine on
/// a DMA-pool device (nothing lent to the run cache: its cap is its own share) with one complete PG per two run
/// blocks - the listing's probes read one cold run block per PG, twice its cap. Before the fix the cursor never moved
/// until the batch completed, so a re-probe rolled the window (every probe's operation ended and un-protected the
/// earlier blocks) and the listing re-probed its prefix forever: 0 of 128. With the cursor resuming at the first
/// unconfirmed collection, a probe is never repeated: the listing walks its collections once and converges to what
/// the blocking listing answers, its pages evicted and reloaded as the cache rolls.
#[test]
fn a_livelocked_olsm_listing_converges_at_its_first_unconfirmed_collection() {
    with_omap_lsm(|| {
        let mut sim = sim_cfg(128, 73);
        sim.ram_reads = false; // a DMA-pool device: the run cache's cap is its own share, nothing borrowed
        let cfg = || {
            let mut c = StoreCfg::default();
            c.shard.cache_pages = 128; // the engine's share: 64 pages of node 8192 = 512 KiB, the cache half of it
            c
        };
        let img = fresh_image(&sim, 1, 1024);
        let (disk, mut ad) = open(&img, &sim, &cfg());
        // 128 complete PGs, each padded one run block away from the next: the listing probes one cold run block per
        // PG, 2x the run cache's own share of 256 KiB
        let n = 128u32;
        for i in 0..n {
            let s = spg(1, i);
            populate(&mut ad, s, 0);
            let pad = incompressible(8 * 1024, u64::from(i) + 1);
            ad.with_store(|st| {
                let mut t = OTxn::new();
                t.omap_set(CollT::Pg(s), &storeadapt::pgmeta(s), MIG_DONE_KEY, &pad);
                st.commit(&store::Mounting::for_tests(), &t).unwrap();
                st.checkpoint(&store::Mounting::for_tests()).unwrap();
            });
        }
        let want: Vec<SpgT> = (0..n).map(|i| spg(1, i)).collect();
        drop(ad);
        // a fresh mount: the run cache is cold, the probes' blocks are in the runs
        let (_d, ad) = open(&disk.image(), &sim, &cfg());
        let st = ad.shared();
        let mut cur = PgListCursor::default();
        let mut found: Vec<SpgT> = Vec::new();
        let mut later = 0;
        let mut done = false;
        let mut seen_refusal = false; // the invariants of a refused batch, checked at the first refusal
        for _ in 0..3_000 {
            match ad.mig_pgs(&mut cur, 256) {
                Ok((chunk, d)) => {
                    found.extend(chunk);
                    if d {
                        done = true;
                        break;
                    }
                }
                Err(MigError::Later) => {
                    later += 1;
                    if !seen_refusal {
                        seen_refusal = true;
                        assert!(
                            cur.end > 0 && !cur.leases.is_empty(),
                            "the refused batch keeps its range and its leases"
                        );
                        assert_eq!(
                            ad.refusal_reasons(),
                            vec![(0, "run miss".to_owned())],
                            "the store names the kind of miss the listing waits on"
                        );
                        let diag = ad.with_store(|st| st.diag());
                        assert!(
                            diag.contains("olsm[runs=") && diag.contains(" borrowed="),
                            "the store's diag carries the run cache's state: {diag}"
                        );
                    }
                    st.borrow_mut().poll(&mut Vec::new()).unwrap();
                    st.borrow_mut().idle();
                }
                Err(MigError::Failed(e)) => panic!("never a failure: {e}"),
            }
        }
        assert!(later > 0, "the cold listing was refused, not waited for");
        assert!(
            done,
            "the listing wider than the run cache did not converge: {} of {n}",
            found.len()
        );
        found.sort();
        assert_eq!(found, want, "the listing answers the blocking listing");
        assert!(
            cur.leases.is_empty() && st.borrow().leases_open() == 0,
            "a completed batch released its leases"
        );
        assert!(ad.notes.borrow().is_empty(), "a refusal is never damage");
    });
}

/// adr 0756 step 13 am. 22: a refused listing and reads of other work share the run cache within its cap. The omap
/// LSM engine on a DMA-pool device, the listing wider than the cache (as the test above): while the listing runs,
/// foreground omap reads of other PGs' pads interleave with its batches - each pulls run blocks the cache must evict
/// for. The cache never grows past its cap (no state of the listing pins what the reads touch), and the listing still
/// converges: the foreground reads roll the window onto its unconfirmed probes, never onto its confirmed prefix.
#[test]
fn interleaved_reads_keep_a_refused_listing_within_the_run_cache_cap() {
    with_omap_lsm(|| {
        let mut sim = sim_cfg(128, 73);
        sim.ram_reads = false; // a DMA-pool device: the run cache's cap is its own share, nothing borrowed
        let cfg = || {
            let mut c = StoreCfg::default();
            c.shard.cache_pages = 128; // the engine's share: 64 pages of node 8192 = 512 KiB, the cache half of it
            c
        };
        let img = fresh_image(&sim, 1, 1024);
        let (disk, mut ad) = open(&img, &sim, &cfg());
        let n = 128u32;
        let mut pads = Vec::new();
        for i in 0..n {
            let s = spg(1, i);
            populate(&mut ad, s, 0);
            let pad = incompressible(8 * 1024, u64::from(i) + 1);
            ad.with_store(|st| {
                let mut t = OTxn::new();
                t.omap_set(CollT::Pg(s), &storeadapt::pgmeta(s), MIG_DONE_KEY, &pad);
                st.commit(&store::Mounting::for_tests(), &t).unwrap();
                st.checkpoint(&store::Mounting::for_tests()).unwrap();
            });
            pads.push((s, pad));
        }
        let want: Vec<SpgT> = (0..n).map(|i| spg(1, i)).collect();
        drop(ad);
        // a fresh mount: the run cache is cold, the pads and the pgmeta pages are in the runs
        let (_d, ad) = open(&disk.image(), &sim, &cfg());
        let st = ad.shared();
        let cap_line = |diag: &str, key: &str| -> usize {
            let line = diag
                .lines()
                .find(|l| l.contains("olsm[runs="))
                .expect("an olsm shard");
            line.split(' ')
                .find(|t| t.starts_with(key))
                .and_then(|t| t[key.len()..].parse().ok())
                .expect("a number in the olsm diag")
        };
        let mut cur = PgListCursor::default();
        let mut found: Vec<SpgT> = Vec::new();
        let (mut later, mut fg) = (0, 0);
        let mut done = false;
        for i in 0..5_000 {
            // a foreground read of another PG's pad: run blocks the cache must evict for
            let (s, pad) = &pads[i % pads.len()];
            let v = ad.with_store(|stq| {
                stq.omap_get(&CollT::Pg(*s), &storeadapt::pgmeta(*s), &[MIG_DONE_KEY])
                    .expect("a foreground read lands")
            });
            assert_eq!(v.get(MIG_DONE_KEY).expect("the pad"), pad);
            fg += 1;
            match ad.mig_pgs(&mut cur, 256) {
                Ok((chunk, d)) => {
                    found.extend(chunk);
                    if d {
                        done = true;
                        break;
                    }
                }
                Err(MigError::Later) => {
                    later += 1;
                    st.borrow_mut().poll(&mut Vec::new()).unwrap();
                    st.borrow_mut().idle();
                }
                Err(MigError::Failed(e)) => panic!("never a failure: {e}"),
            }
            let diag = ad.with_store(|stq| stq.diag());
            let (cache, cap) = (cap_line(&diag, "cache="), cap_line(&diag, "cap="));
            assert!(
                cache <= cap,
                "interleaved reads grew the run cache past its cap ({cache} > {cap}): {diag}"
            );
        }
        assert!(fg > 0, "no foreground read ran");
        assert!(later > 0, "the cold listing was refused, not waited for");
        assert!(
            done,
            "the listing under interleaved reads did not converge: {} of {n}",
            found.len()
        );
        found.sort();
        assert_eq!(found, want, "the listing answers the blocking listing");
        assert!(
            cur.leases.is_empty() && st.borrow().leases_open() == 0,
            "a completed batch released its leases"
        );
        assert!(ad.notes.borrow().is_empty(), "a refusal is never damage");
    });
}
