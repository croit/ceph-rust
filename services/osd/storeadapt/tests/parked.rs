// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Phase A FIFO: retained wire input, shared-store barriers and deferred error ordering.
mod common;
use common::*;
use denc::types::*;
use peering::WriteErr;
use peering::store::{PgStoreOps, Queued, StoreOp, StoreTxn};
use replwire::txn::{Transaction, TxnOp};
use store::obj::{OTxn, ObjError};

fn object(i: u32) -> Ghobject {
    Ghobject::new(
        Hobject::new(format!("obj-{i}").as_bytes(), SnapId::NOSNAP, i, 1, b""),
        Ghobject::NO_GEN,
        ShardId::NO_SHARD,
    )
}
fn write(s: SpgT, val: u8) -> StoreTxn {
    let data = [val; 4096];
    let mut wire = Transaction::new();
    let c = wire.coll(&CollT::Pg(s));
    let o = wire.obj(&object(500));
    wire.push(
        c,
        TxnOp::Write {
            oid: o,
            off: 0,
            data: data.as_slice().into(),
        },
    );
    StoreTxn {
        ops: vec![StoreOp::ApplyTxn {
            middle: Default::default(),
            data: wire.encode_v9().unwrap().into(),
        }],
    }
}
fn cold() -> (store::dev::SimDisk, Ad, SpgT) {
    let (disk, ad, sim) = new_adapter(64, 1, 850);
    let s = spg(1, 0);
    ad.submit_create(s);
    ad.with_store(|st| {
        // 2000 objects: more tree pages than the 64-page cache holds even with full run pages (adr 0021 am. 35)
        for batch in 0..40 {
            let mut t = OTxn::new();
            for i in batch * 50..(batch + 1) * 50 {
                t.write(CollT::Pg(s), &object(i), 0, &[0x31; 4096]);
            }
            st.commit(&store::Mounting::for_tests(), &t).unwrap();
        }
        st.checkpoint(&store::Mounting::for_tests()).unwrap();
    });
    let img = disk.image();
    drop(ad);
    let (disk, ad) = open(&img, &sim, &Default::default());
    (disk, ad, s)
}

fn congested_shard_fixture() -> (Ad, SpgT, SpgT, Ghobject) {
    let (disk, ad, sim) = new_adapter(128, 2, 851);
    let (a, b) = (spg(1, 0), spg(1, 1));
    ad.submit_create(a);
    ad.submit_create(b);
    let o = object(500);
    ad.with_store(|st| {
        for batch in 0..20 {
            let mut t = OTxn::new();
            for i in batch * 50..(batch + 1) * 50 {
                t.write(CollT::Pg(a), &object(i), 0, &[0x31; 4096]);
            }
            st.commit(&store::Mounting::for_tests(), &t).unwrap();
        }
        let mut t = OTxn::new();
        t.write(CollT::Pg(b), &o, 0, &[0x32; 4096]);
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
        st.checkpoint(&store::Mounting::for_tests()).unwrap();
    });
    let image = disk.image();
    drop(ad);
    let mut cfg = store::obj::StoreCfg::default();
    cfg.shard.cache_pages = 24;
    let (_, mut ad) = open(&image, &sim, &cfg);
    ad.with_store(|st| {
        st.set_queue_limits(16, 1 << 30);
        st.read(&CollT::Pg(b), &o, 0, 4096).unwrap();
    });
    struct Hold;
    impl store::obj::QueueBuilder<store::dev::SimDev, store::dev::SimClock> for Hold {
        fn build(
            &mut self,
            _: &mut store::obj::Store<store::dev::SimDev, store::dev::SimClock>,
        ) -> store::obj::Result<Option<OTxn<'_>>> {
            Err(ObjError::WouldBlock)
        }
        fn retained_bytes(&self) -> usize {
            0
        }
    }
    ad.with_store(|st| {
        st.queue_builder(&[CollT::Pg(a)], u64::MAX, Box::new(Hold), false)
            .unwrap()
    });
    for token in 1..=7 {
        assert_eq!(ad.queue(a, &write(a, 0x41), token), Queued::Pending);
    }
    assert_eq!(ad.with_store(|st| st.queued_count()), 8);
    assert!(!ad.admission_ready());
    (ad, a, b, o)
}

#[test]
fn unrelated_shard_queue_does_not_keep_the_replica_probe_cold() {
    let (adapter, a, b, _) = congested_shard_fixture();
    for _ in 0..300 {
        adapter.probe_cold_for(b);
    }
    assert!(!adapter.probe_cold_for(b));
    assert!(adapter.probe_cold_for(a));
    assert!(!adapter.probe_cold_for(b));
}

#[test]
fn congested_shard_does_not_block_another_shards_warm_read() {
    let (ad, a, b, o) = congested_shard_fixture();
    assert!(!ad.warm(a, &o.hobj, 0, 4096));
    assert!(ad.warm(b, &o.hobj, 0, 4096));
    assert_eq!(ad.with_store(|st| st.queued_count()), 8);
}

fn unrelated_shard_reads_and_durable_writes(n: usize) -> (usize, u128) {
    let (mut ad, a, b, o) = congested_shard_fixture();
    let start = std::time::Instant::now();
    let deadline = start + std::time::Duration::from_secs(10);
    let mut finished = 0;
    let mut done = Vec::new();
    for i in 0..n {
        assert!(
            std::time::Instant::now() < deadline,
            "WARNING TIMEOUT unrelated shard reads and durable writes exceeded 10s ({i}/{n} done)"
        );
        if !ad.warm(b, &o.hobj, 0, 4096) {
            break;
        }
        assert_eq!(
            ad.with_store(|st| st.read(&CollT::Pg(b), &o, 0, 4096).unwrap()),
            vec![0x32; 4096]
        );
        let token = 100 + i as u64;
        assert_eq!(ad.queue(b, &write(b, 0x32), token), Queued::Pending);
        let mut durable = false;
        for _ in 0..10_000 {
            assert!(
                std::time::Instant::now() < deadline,
                "WARNING TIMEOUT unrelated shard reads and durable writes exceeded 10s ({i}/{n} done)"
            );
            ad.poll_store(&mut done);
            if done.iter().any(|&(pg, t)| pg == b && t == token) {
                durable = true;
                break;
            }
            ad.with_store(|st| st.idle());
        }
        assert!(
            durable,
            "B failed to become durable while A remained stalled"
        );
        assert!(!ad.admission_ready_for(a));
        assert_eq!(ad.with_store(|st| st.queued_count()), 8);
        finished += 1;
        done.clear();
    }
    (finished, start.elapsed().as_nanos())
}

#[test]
fn congested_shard_keeps_other_shards_reads_and_writes_running() {
    assert_eq!(unrelated_shard_reads_and_durable_writes(100).0, 100);
}

#[test]
#[ignore = "T4: local destination admission read/write benchmark"]
fn perf_unrelated_shard_reads_and_writes() {
    let (finished, ns) = unrelated_shard_reads_and_durable_writes(1000);
    println!(
        "unrelated_shard_read_write_pairs={finished}/1000 elapsed_ns={ns} pairs_per_sec={}",
        finished as u128 * 1_000_000_000 / ns.max(1)
    );
}

#[test]
#[ignore = "T4: local destination admission benchmark"]
fn perf_unrelated_shard_admission() {
    let (ad, _, b, o) = congested_shard_fixture();
    let start = std::time::Instant::now();
    let mut ready = 0;
    for _ in 0..10_000 {
        ready += usize::from(ad.warm(b, &o.hobj, 0, 4096));
    }
    println!(
        "unrelated_shard_ready={ready}/10000 probe_ns={}",
        start.elapsed().as_nanos() / 10000
    );
}

#[test]
fn shared_metadata_commit_drives_builders_and_preserves_read_context_and_acks() {
    let (_disk, mut ad, s) = cold();
    let st = ad.shared();
    let before = st.borrow().clk.t;
    assert_eq!(ad.queue(s, &write(s, 0x41), 1), Queued::Pending);
    assert_eq!(ad.queue(s, &write(s, 0x42), 2), Queued::Pending);
    assert_eq!(ad.queue(s, &StoreTxn::default(), 3), Queued::Pending);
    assert_eq!(st.borrow().clk.t, before);
    assert!(st.borrow().queued_count() > 0);
    assert!(
        !st.borrow_mut().take_blocked(),
        "builder must not leak WouldBlock into client executor"
    );
    {
        let mut st = st.borrow_mut();
        st.set_nonblock_reads(true);
        assert_eq!(
            st.read(&CollT::Pg(s), &object(500), 0, 4096),
            Err(ObjError::WouldBlock)
        );
        assert!(st.take_blocked());
        st.set_nonblock_reads(false);
        let mut barrier = OTxn::new();
        barrier.write(CollT::Pg(s), &object(500), 0, &[0x43; 4096]);
        st.commit(&store::Mounting::for_tests(), &barrier).unwrap();
        assert_eq!(st.queued_count(), 0);
        assert_eq!(
            st.read(&CollT::Pg(s), &object(500), 0, 4096).unwrap(),
            vec![0x43; 4096]
        );
    }
    let mut acked = Vec::new();
    ad.poll_commits(&mut acked);
    assert_eq!(acked, vec![(s, 1), (s, 2), (s, 3)]);
    assert_eq!(ad.pending(), 0);
    assert!(ad.failed().is_none());
}

#[test]
fn deferred_bad_input_reports_its_token_before_any_later_pg_apply() {
    let (_disk, mut ad, s) = cold();
    let first = ad.with_store(|st| st.shards[0].sh.next_lsn());
    assert_eq!(ad.queue(s, &write(s, 0x41), 1), Queued::Pending);
    let bad = StoreTxn {
        ops: vec![StoreOp::ApplyTxn {
            middle: Default::default(),
            data: bytes::Bytes::from_static(&[0xFF; 16]),
        }],
    };
    assert_eq!(ad.queue(s, &bad, 2), Queued::Pending);
    assert_eq!(ad.queue(s, &write(s, 0x43), 3), Queued::Pending);
    let deadline = ad.with_store(|st| st.clk.t + 30_000_000_000);
    for _ in 0..100_000 {
        ad.poll_commits(&mut Vec::new());
        if ad.failed().is_some() {
            break;
        }
        ad.with_store(|st| {
            assert!(st.clk.t < deadline);
            st.idle();
        });
    }
    assert!(ad.failed().is_some());
    let errors = ad.queue_errors.borrow();
    assert_eq!(errors.len(), 1);
    assert_eq!((errors[0].0, errors[0].1), (s, 2));
    assert!(Ad::is_input_error(&errors[0].2));
    assert_eq!(ad.with_store(|st| st.shards[0].sh.next_lsn()), first + 1);
    assert_eq!(ad.with_store(|st| st.queued_count()), 1);
}

/// adr 0756 step 4: a `CreatePg` queued behind parked input of its shard parks behind it (no queue barrier, no wait);
/// a write to the new PG waits in `deferred` until the create is durable (it must never be staged behind a create the
/// store can refuse) and applies behind it in FIFO order.
#[test]
fn pg_creation_queues_behind_pending_input_without_a_barrier() {
    let (_disk, mut ad, s) = cold();
    assert_eq!(ad.queue(s, &write(s, 0x41), 1), Queued::Pending);
    let before = barriers_and_clock(&ad);
    let child = spg(1, 1);
    let create = StoreTxn {
        ops: vec![StoreOp::CreatePg],
    };
    assert_eq!(ad.queue(child, &create, 2), Queued::Pending);
    assert_eq!(ad.queue(child, &write(child, 0x42), 3), Queued::Pending);
    assert_eq!(
        barriers_and_clock(&ad),
        before,
        "queueing took a barrier or waited"
    );
    // the write of the new PG waits behind the unacked create, not in the shard FIFO
    assert_eq!(ad.with_store(|st| st.queued_count()), 2);
    assert_eq!(acks(&mut ad, 3), vec![(s, 1), (child, 2), (child, 3)]);
    assert_eq!(
        ad.with_store(|st| st.read(&CollT::Pg(child), &object(500), 0, 4096))
            .unwrap(),
        vec![0x42; 4096]
    );
}

/// Big txn of `n` omap keys on one object of `s`: over the store's size floors, so `check_write` runs the exact
/// size pre-flight (`Store::check_txn`).
fn big_omap(s: SpgT, n: usize) -> bytes::Bytes {
    let mut t = Transaction::new();
    let c = t.coll(&CollT::Pg(s));
    let o = t.obj(&object(900));
    let ks: Vec<String> = (0..n).map(|i| format!("key-{i:07}")).collect();
    let v = vec![0x5a; 2000];
    t.push(
        c,
        TxnOp::OmapSetKeys {
            oid: o,
            pairs: ks.iter().map(|k| (k.as_bytes(), v.as_slice())).collect(),
        },
    );
    t.encode_v9().unwrap().into()
}

#[test]
fn writes_of_other_pgs_queue_behind_a_pending_shard_fifo() {
    // No shard write gate (adr 0082 am. 2): a txn parked for PG `s` does not hold the writes of PG `b` (same shard) in
    // the op gate; they queue behind it in the FIFO and complete in FIFO order. Only a big txn's exact size pre-flight
    // waits for the empty FIFO, refused non-blocking (`WriteErr::Blocked`, no simulated time passes).
    let (_disk, mut ad, s) = cold();
    let b = spg(1, 1);
    ad.submit_create(b);
    assert!(ad.warm_log(b, Eversion::default()));
    assert_eq!(ad.queue(s, &write(s, 0x41), 1), Queued::Pending);
    assert!(ad.with_store(|st| st.shard_queued(&CollT::Pg(b))).unwrap());
    let now = ad.with_store(|st| st.clk.t);
    opexec::ObjView::ov_cause_begin(&ad);
    assert!(ad.warm_log(b, Eversion::default()));
    assert_eq!(
        opexec::ObjView::ov_refusal(&ad),
        opexec::view::gate_why::STORE,
        "no refusal recorded"
    );
    let big = big_omap(b, 300);
    let empty = bytes::Bytes::new();
    assert_eq!(ad.check_write(b, &empty, &big), Err(WriteErr::Blocked));
    assert_eq!(
        ad.with_store(|st| st.clk.t),
        now,
        "nothing waited on the PG core"
    );
    assert_eq!(ad.queue(b, &write(b, 0x42), 2), Queued::Pending);
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    let mut a = Vec::new();
    ad.poll_commits(&mut a);
    assert_eq!(a, vec![(s, 1), (b, 2)]);
    assert_eq!(
        ad.with_store(|st| st.read(&CollT::Pg(b), &object(500), 0, 4096))
            .unwrap(),
        vec![0x42; 4096]
    );
    let mut rounds = 0;
    loop {
        match ad.check_write(b, &empty, &big) {
            Ok(()) => break,
            Err(WriteErr::Blocked) => ad.with_store(|st| st.wait_loads()).unwrap(),
            Err(e) => panic!("{e:?}"),
        }
        rounds += 1;
        assert!(
            rounds < 64,
            "the pre-flight passes once the FIFO is empty and its loads are in"
        );
    }
    assert!(ad.failed().is_none());
}

/// OQ 207 (adr 0756 step 4): the shard FIFO cap is admission back-pressure. Admission closes before the cap; input
/// admitted before (here more PG txns of one shard than the cap, like an osdmap persisting many PGs of a shard) is still
/// taken without a queue barrier and without waiting - never refused: the PG logged it, a refusal is fail-stop - and
/// once the device drained the FIFO admission opens again.
#[test]
fn full_shard_fifo_takes_logged_input_and_admission_reopens_after_the_drain() {
    let (_disk, mut ad, s) = cold();
    ad.with_store(|st| st.set_queue_limits(2, 1 << 20));
    let before = barriers_and_clock(&ad);
    assert_eq!(ad.queue(s, &write(s, 0x41), 1), Queued::Pending);
    assert_eq!(ad.queue(s, &write(s, 0x42), 2), Queued::Pending);
    assert!(
        !ad.admission_ready_for(s),
        "admission closes before the cap"
    );
    for tok in 3..=6u64 {
        assert_eq!(
            ad.queue(s, &write(s, 0x40 + tok as u8), tok),
            Queued::Pending
        );
    }
    assert_eq!(ad.with_store(|st| st.queued_count()), 6, "beyond the cap");
    assert_eq!(
        barriers_and_clock(&ad),
        before,
        "queueing took a barrier or waited"
    );
    assert!(ad.failed().is_none());
    assert_eq!(
        acks(&mut ad, 6),
        (1..=6u64).map(|t| (s, t)).collect::<Vec<_>>()
    );
    assert!(
        ad.admission_ready_for(s),
        "admission reopens after the drain"
    );
    assert_eq!(
        ad.with_store(|st| st.read(&CollT::Pg(s), &object(500), 0, 4096))
            .unwrap(),
        vec![0x46; 4096]
    );
}

/// Review 2026-11-03 #10: a PG txn whose PG collection does not exist is dropped by the store; the PG already logged it
/// in memory, so it is a local failure (fail-stop), never `Durable`. An empty txn stays durable at once.
#[test]
fn orphan_write_fails_the_store_and_is_never_durable() {
    let (_d, mut ad, _) = new_adapter(32, 1, 1);
    let o = spg(1, 0);
    assert_eq!(ad.queue(o, &StoreTxn::default(), 1), Queued::Durable);
    assert!(ad.failed().is_none());
    let r = ad.queue(o, &write(o, 0x41), 2);
    assert!(
        matches!(r, Queued::Failed(_)),
        "write to a PG the store does not hold: {r:?}"
    );
    assert_eq!(ad.orphan_writes.get(), 1);
    assert!(ad.failed().is_some());
    assert!(ad.load_pg(o).is_none());
}

/// The same orphan write translated later, from the shard FIFO: its token is never acked, the adapter fails.
#[test]
fn parked_orphan_write_fails_the_store_and_is_never_acked() {
    let (_disk, mut ad, s) = cold();
    let o = spg(1, 1);
    assert_eq!(ad.queue(s, &write(s, 0x41), 1), Queued::Pending);
    assert_eq!(ad.queue(o, &write(o, 0x42), 2), Queued::Pending);
    let deadline = ad.with_store(|st| st.clk.t + 30_000_000_000);
    let mut acked = Vec::new();
    while ad.failed().is_none() && !acked.contains(&(o, 2)) {
        ad.poll_commits(&mut acked);
        ad.with_store(|st| {
            assert!(st.clk.t < deadline, "neither acked nor failed");
            st.idle();
        });
    }
    assert!(
        !acked.contains(&(o, 2)),
        "dropped orphan write acked as durable: {acked:?}"
    );
    assert!(ad.failed().is_some());
    assert_eq!(ad.orphan_writes.get(), 1);
}

/// One stored object in a fresh PG.
fn one_object_pg(ad: &Ad, s: SpgT) {
    ad.submit_create(s);
    ad.with_store(|st| {
        let mut t = OTxn::new();
        t.write(CollT::Pg(s), &object(700), 0, &[0x31; 4096]);
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    });
}

/// SADAPT-6: a txn parked on another shard must not stop a PG deletion. Under sustained write load with parking the
/// deletion is the step that frees space (failsafe fill); only a txn of the removal's own shard may overtake it.
#[test]
fn a_parked_txn_on_another_shard_does_not_starve_a_pg_removal() {
    let (_disk, mut ad, _sim) = new_adapter(256, 2, 852);
    let (victim, busy) = (spg(1, 0), spg(1, 1));
    one_object_pg(&ad, victim);
    one_object_pg(&ad, busy);
    assert_ne!(
        ad.with_store(|st| st.shard_of(&CollT::Pg(victim))),
        ad.with_store(|st| st.shard_of(&CollT::Pg(busy))),
        "fixture needs the removal and the parked txn on different shards"
    );
    ad.remove_pg_async(victim, false).unwrap();
    // the `_remove` marker is queued work too: let it apply before the other shard parks
    acks(&mut ad, 0);
    while ad.with_store(|st| st.queued_count()) > 0 {
        ad.with_store(|st| st.idle());
        acks(&mut ad, 0);
    }
    let open = park(&ad, CollT::Pg(busy));
    assert!(
        ad.with_store(|st| st.shard_queued(&CollT::Pg(busy)))
            .unwrap()
    );
    assert!(
        !ad.with_store(|st| st.shard_queued(&CollT::Pg(victim)))
            .unwrap()
    );
    assert_eq!(ad.with_store(|st| st.queued_count()), 1);

    // the deletion progresses while the other shard's FIFO stays parked
    let mut deleted = 0;
    for _ in 0..16 {
        ad.step_removals_sync().unwrap();
        deleted = ad.removal_progress().1;
        if deleted > 0 {
            break;
        }
    }
    assert!(
        deleted > 0,
        "a txn parked on another shard starved the PG deletion"
    );
    assert_eq!(
        ad.with_store(|st| st.queued_count()),
        1,
        "the other shard's txn must still be parked"
    );

    // once that shard's queue drains the deletion finishes; the other PG is untouched
    open.set(true);
    while ad.step_removals_sync().unwrap() {}
    assert!(!ad.list_pgs().contains(&victim));
    assert!(ad.list_pgs().contains(&busy));
    ad.with_store(|st| assert!(!st.coll_exists(&CollT::Pg(victim)).unwrap()));
    assert!(ad.failed().is_none(), "{:?}", ad.failed());
}

/// The ordering requirement stays: the deletion must not overtake a txn queued on its own shard.
#[test]
fn a_parked_txn_on_the_removals_own_shard_holds_the_removal() {
    let (_disk, ad, _sim) = new_adapter(256, 1, 853);
    let s = spg(1, 0);
    one_object_pg(&ad, s);
    ad.remove_pg_async(s, false).unwrap();
    let open = park(&ad, CollT::Pg(s));
    for _ in 0..8 {
        assert!(
            ad.step_removals_sync().unwrap(),
            "the deletion finished behind a parked txn of its own shard"
        );
    }
    assert_eq!(
        ad.removal_progress().1,
        0,
        "the deletion overtook a queued txn of its own shard"
    );
    open.set(true);
    while ad.step_removals_sync().unwrap() {}
    assert!(!ad.list_pgs().contains(&s));
    ad.with_store(|st| assert!(!st.coll_exists(&CollT::Pg(s)).unwrap()));
    assert!(ad.failed().is_none(), "{:?}", ad.failed());
}

/// A PG write txn: data on `object(500)` plus one omap key on the PG's pgmeta object (the log append).
fn logged_write(s: SpgT, val: u8, key: &str) -> StoreTxn {
    let data = [val; 4096];
    let v = [val];
    let mut wire = Transaction::new();
    let c = wire.coll(&CollT::Pg(s));
    let o = wire.obj(&object(500));
    let m = wire.obj(&storeadapt::pgmeta(s));
    wire.push(
        c,
        TxnOp::Write {
            oid: o,
            off: 0,
            data: data.as_slice().into(),
        },
    );
    wire.push(
        c,
        TxnOp::OmapSetKeys {
            oid: m,
            pairs: vec![(key.as_bytes(), v.as_slice())].into(),
        },
    );
    StoreTxn {
        ops: vec![StoreOp::ApplyTxn {
            middle: Default::default(),
            data: wire.encode_v9().unwrap().into(),
        }],
    }
}

#[test]
fn a_pgs_own_parked_txn_does_not_hold_its_next_log_append() {
    // adr 0082 am. 5: the log-head probe answered "not ready" while the PG's own txn sat in the shard FIFO (the read
    // visibility fence of pgmeta), so a PG had at most one txn in the FIFO and its writes ran one per FIFO turn. The
    // append reads nothing: it queues behind the parked txn, both apply and ack in FIFO order.
    let (_disk, mut ad, s) = cold();
    assert_eq!(
        ad.queue(s, &logged_write(s, 0x41, "k1"), 1),
        Queued::Pending
    );
    assert!(ad.with_store(|st| st.shard_queued(&CollT::Pg(s))).unwrap());
    assert!(
        ad.warm_log(s, Eversion::default()),
        "own parked txn holds the log head"
    );
    assert_eq!(
        ad.queue(s, &logged_write(s, 0x42, "k2"), 2),
        Queued::Pending
    );
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    let mut a = Vec::new();
    ad.poll_commits(&mut a);
    assert_eq!(a, vec![(s, 1), (s, 2)]);
    assert_eq!(
        ad.with_store(|st| st.read(&CollT::Pg(s), &object(500), 0, 4096))
            .unwrap(),
        vec![0x42; 4096]
    );
    let keys = ad
        .with_store(|st| {
            st.omap_get(
                &CollT::Pg(s),
                &storeadapt::pgmeta(s),
                &[b"k1".as_slice(), b"k2"],
            )
        })
        .unwrap();
    assert_eq!(keys.len(), 2);
    assert!(ad.failed().is_none());
}

/// A parked builder txn that waits (`WouldBlock`) until `open`, then builds a write of `put` (or a no-op).
struct Gated {
    open: std::rc::Rc<std::cell::Cell<bool>>,
    put: Option<(CollT, Ghobject)>,
    data: Vec<u8>,
}

impl store::obj::QueueBuilder<store::dev::SimDev, store::dev::SimClock> for Gated {
    fn build(
        &mut self,
        _: &mut store::obj::Store<store::dev::SimDev, store::dev::SimClock>,
    ) -> store::obj::Result<Option<OTxn<'_>>> {
        if !self.open.get() {
            return Err(ObjError::WouldBlock);
        }
        Ok(self.put.as_ref().map(|(c, o)| {
            let mut t = OTxn::new();
            t.write(*c, o, 0, &self.data);
            t
        }))
    }
    fn retained_bytes(&self) -> usize {
        self.data.len()
    }
}

fn park_gated(
    ad: &Ad,
    s: SpgT,
    token: u64,
    put: Option<u32>,
) -> std::rc::Rc<std::cell::Cell<bool>> {
    let open = std::rc::Rc::new(std::cell::Cell::new(false));
    let b = Gated {
        open: open.clone(),
        put: put.map(|i| (CollT::Pg(s), object(i))),
        data: vec![token as u8; 4096],
    };
    ad.with_store(|st| {
        st.queue_builder(&[CollT::Pg(s), CollT::PgTemp(s)], token, Box::new(b), false)
            .unwrap()
    });
    open
}

/// One non-blocking residency probe of `object(i)` of PG `s`: `None` when ready, else what it waits for.
fn probe(ad: &Ad, s: SpgT, i: u32) -> Option<peering::wake::Cause> {
    opexec::ObjView::ov_cause_begin(ad);
    let ok = ad.warm(s, &object(i).hobj, 0, 4096);
    let c = opexec::ObjView::ov_cause_take(ad);
    (!ok).then_some(c)
}

fn wakes(ad: &mut Ad) -> peering::wake::WakeSet {
    let mut ws = peering::wake::WakeSet::default();
    ad.take_wake_set(&mut ws);
    ws
}

/// Store progress, then a store poll: a FIFO head is tried again only after progress of the store, here device reads of
/// a cold object of the fixture's PG `src` (never parked; a blocking read pumps its shard, the FIFO waits for the poll).
fn kick_poll(ad: &mut Ad, src: SpgT, n: u32) {
    ad.with_store(|st| st.read(&CollT::Pg(src), &object(n % 2000), 0, 4096))
        .unwrap();
    let mut acked = Vec::new();
    ad.with_store(|st| st.poll(&mut acked)).unwrap();
}

/// [`kick_poll`] until the FIFO holds `left` txns; the wakes of all these polls.
fn drain_to(ad: &mut Ad, src: SpgT, left: usize) -> peering::wake::WakeSet {
    let mut ws = peering::wake::WakeSet::default();
    for n in 0..200 {
        kick_poll(ad, src, n * 37);
        ws.merge(&wakes(ad));
        if ad.with_store(|st| st.queued_count()) == left {
            return ws;
        }
    }
    panic!("the FIFO never got to {left} txns");
}

/// adr 0082 am. 6 (field report: every FIFO step woke every gated op of the core, `all`): a probe refused at a parked
/// txn's visibility fence is named for that fence. The FIFO step of another PG's txn on the same shard delivers no token
/// it waits for (an engine whose ops all wait so skips the wake: no probe), the step that clears its own PG's fence does;
/// neither is `all`, and each wakes the unnamed waiters of the shard FIFO (`tok_fifo`).
#[test]
fn a_fifo_step_wakes_only_the_probes_its_fence_held() {
    let (_disk, mut ad, src) = cold();
    let (b, c, d) = (spg(1, 1), spg(1, 2), spg(1, 3));
    for s in [b, c, d] {
        ad.submit_create(s);
    }
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    let fence = |s: SpgT| store::toks::tok_park(0, &CollT::Pg(s));
    let open_b = park_gated(&ad, b, 11, None);
    let open_c = park_gated(&ad, c, 12, None);
    let _hold_d = park_gated(&ad, d, 13, None);
    let cause_c = probe(&ad, c, 7).expect("refused at the fence");
    let cause_d = probe(&ad, d, 7).expect("refused at the fence");
    assert_eq!(cause_c.tokens(), [fence(c)]);
    assert_eq!(cause_d.tokens(), [fence(d)]);
    wakes(&mut ad);
    // PG b's txn leaves the FIFO: its fence token and the FIFO token, nothing the probes of c and d wait for
    open_b.set(true);
    let ws = drain_to(&mut ad, src, 2);
    assert!(!ws.all);
    assert!(ws.tokens().contains(&fence(b)));
    assert!(ws.tokens().contains(&store::toks::tok_fifo(0)));
    assert!(
        !ws.hits(&cause_c) && !ws.hits(&cause_d),
        "another PG's FIFO step woke a fenced probe: {:?}",
        ws.tokens()
    );
    assert_eq!(
        probe(&ad, c, 7).map(|x| x.tokens().to_vec()),
        Some(vec![fence(c)])
    );
    // c's own txn leaves: its fence token wakes its probe, which passes the fence now (it may still wait for pages);
    // d's probe stays asleep
    open_c.set(true);
    let ws = drain_to(&mut ad, src, 1);
    assert!(!ws.all);
    assert!(ws.hits(&cause_c));
    assert!(!ws.hits(&cause_d));
    assert!(probe(&ad, c, 7).is_none_or(|x| !x.tokens().contains(&fence(c))));
    assert!(ad.failed().is_none());
}

/// [`cold`] with 300 objects in each of three more PGs of the shard: a parked write to one of them misses tree pages
/// after it built (its fence narrows from the PG to its object while it waits for them).
fn cold_pgs() -> (store::dev::SimDisk, Ad, SpgT, [SpgT; 3]) {
    let (disk, ad, sim) = new_adapter(64, 1, 852);
    let (src, pgs) = (spg(1, 0), [spg(1, 1), spg(1, 2), spg(1, 3)]);
    ad.submit_create(src);
    for s in pgs {
        ad.submit_create(s);
    }
    ad.with_store(|st| {
        for batch in 0..40 {
            let mut t = OTxn::new();
            for i in batch * 50..(batch + 1) * 50 {
                t.write(CollT::Pg(src), &object(i), 0, &[0x31; 4096]);
            }
            st.commit(&store::Mounting::for_tests(), &t).unwrap();
        }
        for s in pgs {
            for batch in 0..6 {
                let mut t = OTxn::new();
                for i in batch * 50..(batch + 1) * 50 {
                    t.write(CollT::Pg(s), &object(i), 0, &[0x32; 4096]);
                }
                st.commit(&store::Mounting::for_tests(), &t).unwrap();
            }
        }
        st.checkpoint(&store::Mounting::for_tests()).unwrap();
    });
    let img = disk.image();
    drop(ad);
    let (disk, ad) = open(&img, &sim, &Default::default());
    (disk, ad, src, pgs)
}

/// No lost wake-up at the store (adr 0082 am. 6): random parked builder txns of three PGs on one shard (no-ops or writes
/// of a cold object, so a txn's fence narrows from its PG to its object when it builds and may stay so while it waits for
/// pages), random openings, FIFO steps and probes of random objects; a refused probe waits for exactly its cause (fence,
/// tree pages, or unknown: admission). After every event the wakes are delivered (a hit probe is probed again); a probe
/// nothing woke must still be refused, and one refused at a fence still at that fence.
#[test]
fn no_probe_refused_by_a_parked_txn_misses_its_wake() {
    for seed in 1..=8u64 {
        let mut r = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut rnd = move || {
            r ^= r << 13;
            r ^= r >> 7;
            r ^= r << 17;
            r
        };
        let (_disk, mut ad, src, pgs) = cold_pgs();
        let mut gates: Vec<std::rc::Rc<std::cell::Cell<bool>>> = Vec::new();
        // (pg, object, cause)
        let mut pending: Vec<(SpgT, u32, peering::wake::Cause)> = Vec::new();
        let fence = |s: SpgT| store::toks::tok_park(0, &CollT::Pg(s));
        let (mut token, mut fenced, mut fence_woken, mut woken) = (100u64, 0u32, 0u32, 0u32);
        let (mut steps, mut tokenized) = (0u32, 0u32);
        for step in 0..400 {
            let queued = ad.with_store(|st| st.queued_count());
            match rnd() % 8 {
                0 | 1 if queued < 6 => {
                    let s = pgs[(rnd() % 3) as usize];
                    let put = (!rnd().is_multiple_of(3)).then(|| (rnd() % 300) as u32);
                    token += 1;
                    gates.push(park_gated(&ad, s, token, put));
                }
                2 => {
                    if let Some(g) = gates.iter().filter(|g| !g.get()).nth((rnd() % 3) as usize) {
                        g.set(true);
                    }
                }
                3 | 4 => {
                    kick_poll(&mut ad, src, rnd() as u32);
                    steps += u32::from(ad.with_store(|st| st.queued_count()) < queued);
                }
                _ => {
                    let (s, i) = (pgs[(rnd() % 3) as usize], (rnd() % 300) as u32);
                    if let Some(c) = probe(&ad, s, i) {
                        fenced += u32::from(c.tokens().contains(&fence(s)));
                        pending.push((s, i, c));
                    }
                }
            }
            let ws = wakes(&mut ad);
            // the step's wake is a token set, not `all`: no gate on the core is walked without a cause naming it
            tokenized += u32::from(!ws.all && ws.tokens().contains(&store::toks::tok_fifo(0)));
            let (hit, rest): (Vec<_>, Vec<_>) = pending.drain(..).partition(|(_, _, c)| ws.hits(c));
            pending = rest;
            for (s, i, c) in hit {
                fence_woken += u32::from(c.tokens().contains(&fence(s)));
                woken += 1;
                if let Some(c) = probe(&ad, s, i) {
                    pending.push((s, i, c));
                }
            }
            for (s, i, c) in &mut pending {
                match probe(&ad, *s, *i) {
                    Some(n)
                        if c.tokens().contains(&fence(*s)) && !n.tokens().contains(&fence(*s)) =>
                    {
                        panic!(
                            "seed {seed} step {step}: probe of {i} in {s} passed its fence, no wake named it"
                        )
                    }
                    Some(n) => *c = n,
                    None => panic!(
                        "seed {seed} step {step}: probe of {i} in {s} ready, no wake named {:?}",
                        c.tokens()
                    ),
                }
            }
        }
        assert!(
            fenced > 20 && fence_woken > 0 && woken > 20 && steps > 10 && tokenized > 10,
            "seed {seed}: {fenced} fenced ({fence_woken} woken), {woken} woken, {steps} FIFO steps, \
             {tokenized} tokenized"
        );
        assert!(ad.failed().is_none());
    }
}
