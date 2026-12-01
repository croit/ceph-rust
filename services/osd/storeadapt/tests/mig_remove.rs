// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! SADAPT-1 / OSD-13: the source copy of a migrated PG is deleted like any other queued PG deletion - the durable
//! REMOVE marker is committed when `mig_remove` returns, the objects go in `step_removals` slices on the source core's
//! loop (adr 0524; deleting them inline blocked the core, and a NoSpace pause of a blocking delete fail-stopped the
//! OSD, which is exactly the state that frees space).
mod common;
use common::*;
use denc::types::*;
use peering::store::{PgStoreOps, StoreOp, StoreTxn};
use store::obj::StoreCfg;
use storeadapt::migrate::ExportCursor;
use storeadapt::pg_coll;

/// A user object of `s`; `tag` keeps the objects of the old and the new copy of a PG apart.
fn obj(s: SpgT, tag: &str, i: u32) -> Ghobject {
    Ghobject::new(
        Hobject::new(
            format!("{tag}{i:06}").as_bytes(),
            SnapId::NOSNAP,
            i,
            s.pgid.pool as i64,
            b"",
        ),
        Ghobject::NO_GEN,
        ShardId::NO_SHARD,
    )
}

/// Fill `s` with `n` objects named `tag`.., `batch` writes per commit.
fn fill(ad: &Ad, s: SpgT, tag: &str, n: u32, batch: u32) {
    let c = CollT::Pg(s);
    if !ad.with_store(|st| st.coll_exists(&c).unwrap()) {
        ad.submit_create(s);
    }
    let data = vec![0x5Au8; 256];
    let mut i = 0;
    while i < n {
        let mut t = store::obj::OTxn::new();
        for k in i..(i + batch).min(n) {
            t.write(c, &obj(s, tag, k), 0, &data);
        }
        ad.with_store(|st| st.commit(&store::Mounting::for_tests(), &t).unwrap());
        i += batch;
    }
}

/// Objects of `s` on disk now (`None` = the collection is gone). `object_stats` answers `(0, 0)` while the PG is
/// queued for deletion, and the point here is what is physically left.
fn objects_on_disk(ad: &Ad, s: SpgT) -> Option<u64> {
    ad.with_store(|st| st.coll_stats(&CollT::Pg(s)).unwrap())
        .map(|st| st.nobj)
}

/// Drive the queued deletions with a fixed iteration cap (a test-only bound, not a product timeout).
fn finish_by_steps(ad: &Ad) -> u32 {
    let mut steps = 0;
    while ad.step_removals_sync().unwrap() {
        steps += 1;
        assert!(steps < 10_000, "deletion made no progress in 10000 steps");
    }
    steps
}

fn export_all(ad: &Ad, s: SpgT) -> Vec<peering::store::MigOp> {
    let mut cur = ExportCursor::default();
    let mut all = Vec::new();
    loop {
        let (ops, last) = ad.export_chunk(s, &mut cur, 1 << 20).unwrap();
        all.extend(ops);
        if last {
            return all;
        }
    }
}

/// A complete copy of `s` carrying `n` objects named `tag`.., exported from its own store (the destination of a
/// migration import is a store, not a synthesized op list).
fn copy_of(s: SpgT, tag: &str, n: u32, seed: u64) -> Vec<peering::store::MigOp> {
    let (_d, src, _sim) = new_adapter(64, 1, seed);
    src.submit_create(s);
    fill(&src, s, tag, n, 8);
    export_all(&src, s)
}

/// `mig_remove` (= `StoreAdapter::remove_pg_async`) commits the durable REMOVE marker and queues the deletion; the
/// objects are still there when it returns and `step_removals` works them off in slices.
#[test]
fn mig_remove_queues_the_deletion_instead_of_deleting_inline() {
    let (_d, ad, _sim) = new_adapter(64, 4, 21);
    let s = spg(1, 0);
    let n = 2_000u32;
    fill(&ad, s, "old", n, 64);
    assert!(objects_on_disk(&ad, s).unwrap() >= u64::from(n));
    ad.remove_batch.set(16);

    PgStoreOps::mig_remove(&ad, s).unwrap();

    assert!(
        objects_on_disk(&ad, s).is_some_and(|left| left >= u64::from(n)),
        "the objects are still on disk: the deletion is queued, not inline"
    );
    assert_eq!(ad.removal_progress().0, 1, "the PG is queued for deletion");
    assert!(ad.pending_removals().unwrap().contains(&s), "marker set");
    assert!(
        !ad.list_pgs().contains(&s),
        "a PG whose deletion is queued is never loaded again"
    );
    assert!(ad.failure().is_none(), "{:?}", ad.failure());

    let steps = finish_by_steps(&ad);
    assert!(steps > 1, "the deletion ran in slices ({steps} steps)");
    assert!(ad.pending_removals().unwrap().is_empty());
    ad.with_store(|st| assert!(st.list_colls().unwrap().is_empty(), "collections left"));
}

/// A re-import of the same PG while its removal is queued waits for the old deletion (queued behind it, which runs
/// unpaced meanwhile), so exactly the new copy's objects are there at the end: none of the old ones survive, none of the
/// new ones is deleted.
#[test]
fn an_import_over_a_pending_migration_removal_keeps_exactly_the_new_copy() {
    let (_d, ad, _sim) = new_adapter(64, 4, 22);
    let s = spg(1, 0);
    fill(&ad, s, "old", 128, 32);
    ad.remove_batch.set(8);
    PgStoreOps::mig_remove(&ad, s).unwrap();
    assert_eq!(ad.removal_progress().0, 1, "the old copy is still queued");

    let ops = copy_of(s, "new", 5, 220);
    ad.import_ops(s, ops).unwrap();

    assert!(
        ad.pending_removals().unwrap().is_empty(),
        "the queued deletion finished before the copy was written"
    );
    let c = CollT::Pg(s);
    ad.with_store(|st| {
        for i in 0..5u32 {
            assert!(
                st.exists(&c, &obj(s, "new", i)).unwrap(),
                "new object {i} lost"
            );
        }
        for i in 0..128u32 {
            assert!(
                !st.exists(&c, &obj(s, "old", i)).unwrap(),
                "old object {i} resurrected"
            );
        }
    });
    assert!(ad.load_pg(s).is_some(), "the imported copy loads");
}

/// A stop between the durable marker and the finished deletion resumes it: the collection is gone afterwards, nothing
/// is left in the removing state.
#[test]
fn a_restart_resumes_the_queued_migration_removal() {
    let (disk, ad, sim) = new_adapter(64, 4, 23);
    let s = spg(1, 0);
    fill(&ad, s, "old", 400, 32);
    ad.remove_batch.set(8);
    PgStoreOps::mig_remove(&ad, s).unwrap();
    for _ in 0..5 {
        assert!(ad.step_removals_sync().unwrap(), "stopped too early");
    }
    assert!(
        ad.step_removals_sync().unwrap(),
        "the collection is not deleted yet when the core stops"
    );
    assert!(
        ad.pending_removals().unwrap().contains(&s),
        "marker durable"
    );
    ad.with_store(|st| st.checkpoint(&store::Mounting::for_tests()).unwrap());
    let img = disk.image();
    drop(ad);

    let (_d2, a2) = open(&img, &sim, &StoreCfg::default());
    assert_eq!(
        a2.resume_removals().unwrap(),
        1,
        "the REMOVE marker of the source copy survives the stop"
    );
    let steps = finish_by_steps(&a2);
    assert!(steps > 0, "the resumed deletion did work");
    assert!(a2.pending_removals().unwrap().is_empty());
    assert!(a2.failure().is_none(), "{:?}", a2.failure());
    a2.with_store(|st| assert!(st.list_colls().unwrap().is_empty(), "collection left"));
}

/// A NoSpace stall of the queued deletion is the state that frees space: the store must not fail, and the deletion
/// completes once there is room again.
#[test]
fn a_nospace_stall_of_the_queued_migration_removal_never_fails_the_store() {
    let (_d, ad, _sim) = new_adapter(64, 1, 24);
    let s = spg(1, 0);
    fill(&ad, s, "old", 200, 32);
    ad.remove_batch.set(16);
    ad.remove_nospace_from.set(1); // every deletion txn is refused for space
    PgStoreOps::mig_remove(&ad, s).unwrap();
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
    // the slice halves down to one object, then its step waits for store progress
    for _ in 0..8 {
        ad.step_removals_sync().unwrap();
    }
    assert!(
        ad.notes.borrow().iter().any(|n| n.contains("ENOSPC")),
        "the stalled deletion, no fail-stop: {:?}",
        ad.notes.borrow()
    );
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
    assert!(
        ad.pending_removals().unwrap().contains(&s),
        "the durable marker keeps the deletion"
    );

    ad.remove_nospace_from.set(0); // room again
    // the stalled step runs once the store moved (a checkpoint is its progress step, no timer)
    ad.with_store(|st| st.checkpoint(&store::Mounting::for_tests()).unwrap());
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while ad.step_removals_sync().unwrap() {
        assert!(
            std::time::Instant::now() < end,
            "WARNING TIMEOUT deletion finish exceeded 10s (migration removal after the stall)"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
    assert!(ad.pending_removals().unwrap().is_empty());
    ad.with_store(|st| assert!(st.list_colls().unwrap().is_empty(), "collections left"));
}

/// The queued deletion keeps routing to the shard that holds its collection: a migrated PG's placement (a shard of
/// the destination core, which the source core does not mount) arrives while the source copy is still being deleted
/// here, and only applies when the deletion finished.
#[test]
fn a_placement_switch_while_the_deletion_runs_stays_on_the_shards_collection() {
    let (_d, ad, _sim) = new_adapter(64, 4, 25);
    let s = spg(1, 0);
    fill(&ad, s, "old", 200, 32);
    ad.remove_batch.set(8);
    PgStoreOps::mig_remove(&ad, s).unwrap();
    let shard = |ad: &Ad| ad.with_store(|st| st.pg_shard(s.pgid.pool, s.pgid.seed));
    let home = shard(&ad);
    let to = (home + 1) % 4;

    PgStoreOps::place(&ad, s.pgid, to);

    assert_eq!(
        shard(&ad),
        home,
        "the pending deletion keeps the shard holding its collection"
    );
    let steps = finish_by_steps(&ad);
    assert!(steps > 0);
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
    ad.with_store(|st| assert!(st.list_colls().unwrap().is_empty(), "collection left"));
    assert_eq!(shard(&ad), to, "the placement applied after the deletion");
    assert!(
        !ad.with_store(|st| st.coll_exists(&pg_coll(s)).unwrap()),
        "the collection of the PG is gone"
    );
}

/// The removal of a PG never blocks on a `StoreTxn` either: `RemovePg` through the queue is the same path.
#[test]
fn a_pg_removal_txn_and_mig_remove_share_the_queued_deletion() {
    let (_d, ad, _sim) = new_adapter(64, 4, 26);
    let s = spg(1, 0);
    fill(&ad, s, "old", 64, 16);
    PgStoreOps::mig_remove(&ad, s).unwrap();
    let rm = StoreTxn {
        ops: vec![StoreOp::RemovePg { pool_gone: false }],
    };
    ad.try_submit(&store::Mounting::for_tests(), s, &rm)
        .unwrap();
    assert_eq!(
        ad.removal_progress().0,
        1,
        "a second removal of the same PG is not queued twice"
    );
    assert!(finish_by_steps(&ad) > 0);
    assert!(ad.pending_removals().unwrap().is_empty());
    ad.with_store(|st| assert!(st.list_colls().unwrap().is_empty(), "collections left"));
}
