// SPDX-License-Identifier: LGPL-3.0-only
//! PG wire applies must retain debt admission despite their system reserve privileges.
mod common;
use common::*;
use denc::types::*;
use opexec::ObjView;
use peering::store::{PgStoreOps, Queued, StoreOp, StoreTxn};
use replwire::txn::{Transaction, TxnOp};
use store::debt::Config;

fn mutation(s: SpgT, split: bool, kind: usize) -> StoreTxn {
    let oid = Ghobject::new(
        Hobject::new(b"hot", SnapId::NOSNAP, 7, 1, b""),
        Ghobject::NO_GEN,
        ShardId::NO_SHARD,
    );
    let kv: Vec<_> = (0..1024)
        .map(|i| (format!("key{i:08}").into_bytes(), vec![42; 500]))
        .collect();
    let old: Vec<_> = (0..1024)
        .map(|i| format!("old{i:08}").into_bytes())
        .collect();
    let mut encoded = Vec::new();
    denc::SortedKv::encode_into(
        &mut encoded,
        kv.len(),
        kv.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
    );
    let encoded = bytes::Bytes::from(encoded);
    let denc::KvShape::Sorted(run) = denc::SortedKv::parse(&encoded).unwrap() else {
        panic!("sorted fixture");
    };
    let mut t = Transaction::new();
    let c = t.coll(&CollT::Pg(s));
    let o = t.obj(&oid);
    let data = vec![55; if kind == 7 { 2 << 20 } else { 0 }];
    match kind {
        0 | 7 => {
            t.push(c, TxnOp::Touch { oid: o });
            t.push(
                c,
                TxnOp::OmapSetHeader {
                    oid: o,
                    header: b"header",
                },
            );
            t.push(
                c,
                TxnOp::OmapSetKeys {
                    oid: o,
                    pairs: replwire::OmapKv::Run(run),
                },
            );
            t.push(
                c,
                TxnOp::OmapRmKeys {
                    oid: o,
                    keys: old.iter().map(Vec::as_slice).collect(),
                },
            );
        }
        1 => t.push(
            c,
            TxnOp::OmapRmKeys {
                oid: o,
                keys: vec![b"key00000001"],
            },
        ),
        2 => t.push(
            c,
            TxnOp::OmapRmKeyRange {
                oid: o,
                first: b"key00000001",
                last: b"key00000005",
            },
        ),
        3 => t.push(c, TxnOp::OmapClear { oid: o }),
        4 => t.push(c, TxnOp::Remove { oid: o }),
        5 => t.push(
            c,
            TxnOp::Write {
                oid: o,
                off: 0,
                data: b"data only".as_slice().into(),
            },
        ),
        6 => t.push(
            c,
            TxnOp::OmapSetHeader {
                oid: o,
                header: b"header only",
            },
        ),
        _ => unreachable!(),
    }
    if kind == 7 {
        t.push(
            c,
            TxnOp::Write {
                oid: o,
                off: 0,
                data: data.as_slice().into(),
            },
        );
    }
    let mut txn = StoreTxn {
        ops: vec![if split {
            StoreOp::ApplyTxnSplit {
                skel: t
                    .encode_v9_split(&|i| matches!(t.ops[i].op, TxnOp::OmapSetKeys { .. }))
                    .unwrap()
                    .into(),
                refs: if kind == 0 || kind == 7 {
                    vec![encoded.slice(4..)]
                } else {
                    vec![]
                },
                hints: vec![],
            }
        } else {
            StoreOp::ApplyTxn {
                middle: Default::default(),
                data: t.encode_v9().unwrap().into(),
            }
        }],
    };
    let mut g = PgGen::new(s, 42);
    let entry = g.entry(pgwire::LogOp::MODIFY);
    txn.push(StoreOp::LogAppendFast(vec![peering::EncLogEntry::of(
        &entry,
    )]));
    txn.push(StoreOp::PutInfo(Box::new(g.info())));
    txn
}

fn stats(ad: &Ad) -> store::shard::OlsmStats {
    ad.with_store(|st| st.shards[0].sh.olsm_stats().unwrap())
}

fn tick(ad: &Ad, acks: &mut Vec<(SpgT, u64)>, merge: bool) {
    ad.poll_store(acks);
    ad.with_store(|st| {
        for shard in &mut st.shards {
            let sh = &mut shard.sh;
            for flush in [true, false] {
                if (flush || merge)
                    && let Some(mut job) = sh.take_compaction(flush)
                {
                    while !job.step(4096) {}
                    sh.return_compaction(job, true);
                }
            }
        }
        st.clk.t += 100_000;
    });
}

fn fixture() -> (Ad, SpgT) {
    fixture_shards(1)
}

fn fixture_shards(shards: u32) -> (Ad, SpgT) {
    let (_, mut ad, _) = new_adapter(256, shards, 919);
    let s = spg(1, 0);
    ad.submit_create(s);
    ad.with_store(|st| {
        st.set_olsm_debt(Config {
            enabled: false,
            ..Default::default()
        })
        .unwrap();
        for shard in &mut st.shards {
            shard.sh.compaction_helpers(true, 1);
        }
    });
    seed_debt(&mut ad, s);
    if shards == 2 {
        let other = spg(1, 3);
        ad.submit_create(other);
        seed_debt(&mut ad, other);
    }
    assert!(stats(&ad).debt >= 10, "{:?}", stats(&ad));
    (ad, s)
}

fn seed_debt(ad: &mut Ad, s: SpgT) {
    let mut acks = vec![];
    for token in 1..=10 {
        assert!(matches!(
            ad.queue(s, &mutation(s, token % 2 == 0, 0), token),
            Queued::Pending
        ));
        for _ in 0..10000 {
            tick(ad, &mut acks, false);
            if acks.contains(&(s, token))
                && ad.with_store(|st| st.shards.iter().all(|shard| shard.sh.olsm_flushed()))
            {
                break;
            }
        }
        assert!(acks.contains(&(s, token)));
    }
}

#[test]
fn pg_wire_omap_stops_and_resumes_after_real_merge() {
    with_omap_lsm(|| {
        for split in [false, true] {
            for kind in 0..5 {
                let (mut ad, s) = fixture();
                ad.with_store(|st| {
                    st.set_olsm_debt(Config {
                        resume: 8,
                        soft: 9,
                        hard: 10,
                        ..Default::default()
                    })
                    .unwrap()
                });
                // PG metadata maintenance must still progress under hard debt.
                let maintenance = StoreTxn {
                    ops: vec![StoreOp::PutEpoch(42)],
                };
                let before_meta = stats(&ad);
                assert!(matches!(ad.queue(s, &maintenance, 99), Queued::Pending));
                let mut meta_acks = vec![];
                for _ in 0..10000 {
                    tick(&ad, &mut meta_acks, false);
                    if meta_acks.contains(&(s, 99)) {
                        break;
                    }
                }
                assert!(meta_acks.contains(&(s, 99)));
                assert_eq!(stats(&ad).debt_stopped_txns, before_meta.debt_stopped_txns);
                assert_eq!(
                    stats(&ad).debt_admitted_bytes,
                    before_meta.debt_admitted_bytes
                );
                let before = stats(&ad);
                assert!(matches!(
                    ad.queue(s, &mutation(s, split, kind), 100),
                    Queued::Pending
                ));
                // Exempt metadata retains FIFO order behind the parked client head.
                assert!(matches!(ad.queue(s, &maintenance, 101), Queued::Pending));
                let mut acks = vec![];
                for _ in 0..20 {
                    tick(&ad, &mut acks, false);
                }
                let stopped = stats(&ad);
                assert!(!acks.contains(&(s, 100)));
                assert!(!acks.contains(&(s, 101)));
                assert_eq!(stopped.debt_stopped_txns, before.debt_stopped_txns + 1);
                assert!(stopped.debt_refusals > before.debt_refusals);
                assert_eq!(stopped.debt_admitted_bytes, before.debt_admitted_bytes);
                for _ in 0..100000 {
                    tick(&ad, &mut acks, true);
                    if acks.contains(&(s, 101)) {
                        break;
                    }
                }
                assert_eq!(
                    acks.iter().filter(|x| **x == (s, 100)).count(),
                    1,
                    "{:?}",
                    stats(&ad)
                );
                assert!(acks.contains(&(s, 101)));
                assert!(stats(&ad).debt_wait_ns > before.debt_wait_ns);
                assert!(stats(&ad).debt_admitted_bytes > before.debt_admitted_bytes);
            }
        }
    });
}

#[test]
fn pg_wire_omap_slow_charges_and_delays() {
    with_omap_lsm(|| {
        let (mut ad, s) = fixture();
        let debt = stats(&ad).debt;
        ad.with_store(|st| {
            st.set_olsm_debt(Config {
                resume: 8,
                soft: 9,
                hard: debt as usize + 100,
                max_delay_ms: 1000,
                ..Default::default()
            })
            .unwrap()
        });
        let before = stats(&ad);
        let mut acks = vec![];
        for token in 100..103 {
            assert!(matches!(
                ad.queue(s, &mutation(s, true, 0), token),
                Queued::Pending
            ));
        }
        for _ in 0..100000 {
            tick(&ad, &mut acks, false);
            if acks.len() == 3 {
                break;
            }
        }
        assert_eq!(acks.len(), 3);
        let after = stats(&ad);
        assert!(after.debt_delayed_txns > before.debt_delayed_txns);
        assert!(after.debt_admitted_bytes > before.debt_admitted_bytes);
        assert!(after.debt_wait_ns > before.debt_wait_ns);
        assert_eq!(after.debt_stopped_txns, before.debt_stopped_txns);
    });
}

#[test]
fn composed_exempt_origins_progress_at_hard_stop() {
    with_omap_lsm(|| {
        let (mut ad, s) = fixture();
        ad.with_store(|st| {
            st.set_olsm_debt(Config {
                resume: 8,
                soft: 9,
                hard: 10,
                ..Default::default()
            })
            .unwrap()
        });
        let before = stats(&ad);
        let mut acks = vec![];
        let mut txns = vec![mutation(s, false, 5), mutation(s, true, 6)];
        let mut recovery = mutation(s, false, 0);
        let StoreOp::ApplyTxn { middle, data } = recovery.ops.remove(0) else {
            panic!()
        };
        recovery
            .ops
            .insert(0, StoreOp::RecoveryTxn { middle, data });
        txns.push(recovery);
        let roll = StoreOp::Shard(vec![peering::store::ShardOp::Omap {
            soid: Hobject::new(b"hot", SnapId::NOSNAP, 7, 1, b""),
            generation: Ghobject::NO_GEN,
            omap: ec::moddesc::EcOmap {
                clear: true,
                ups: vec![ec::moddesc::OmapUp::Insert(vec![(
                    b"rolled".to_vec(),
                    b"forward".to_vec(),
                )])],
                ..Default::default()
            },
        }]);
        txns.push(StoreTxn {
            ops: vec![roll.clone()],
        });
        let mut piggyback = mutation(s, false, 5);
        piggyback.push(roll);
        txns.push(piggyback);
        for (i, txn) in txns.iter().enumerate() {
            let token = 200 + i as u64;
            assert!(matches!(ad.queue(s, txn, token), Queued::Pending));
            for _ in 0..10000 {
                tick(&ad, &mut acks, false);
                if acks.contains(&(s, token)) {
                    break;
                }
            }
            assert!(
                acks.contains(&(s, token)),
                "exempt origin {i}: {:?}",
                stats(&ad)
            );
            assert_eq!(stats(&ad).debt_stopped_txns, before.debt_stopped_txns);
            assert_eq!(stats(&ad).debt_admitted_bytes, before.debt_admitted_bytes);
        }
    });
}

#[test]
fn split_copies_omap_and_publishes_child_state_while_stopped() {
    with_omap_lsm(|| {
        let (mut ad, s) = fixture_shards(2);
        // Exercise the split's separate SnapMapper copy path as well as object OMAP.
        let clone = Hobject::new(b"hot", SnapId(1), 7, 1, b"");
        let mut wire = Transaction::new();
        let c = wire.coll(&CollT::Pg(s));
        let o = wire.obj(&Ghobject::head(clone.clone(), s.shard));
        wire.push(c, TxnOp::Touch { oid: o });
        let seed = StoreTxn {
            ops: vec![
                StoreOp::ApplyTxn {
                    middle: Default::default(),
                    data: wire.encode_v9().unwrap().into(),
                },
                StoreOp::SnapMap(vec![peering::snaps::MapOp::Set {
                    clone,
                    snaps: vec![1],
                }]),
            ],
        };
        ad.try_submit(&store::Mounting::for_tests(), s, &seed)
            .unwrap();
        assert!(ad.with_store(|st| st.shards[1].sh.olsm_stats().unwrap().debt) >= 10);
        ad.with_store(|st| {
            st.set_olsm_debt(Config {
                resume: 8,
                soft: 9,
                hard: 10,
                ..Default::default()
            })
            .unwrap()
        });
        let child = spg(1, 1); // hot's hash 7 belongs to the odd child
        let state = peering::store::PersistedPg {
            info: pgwire::PgInfo::new(child),
            log: pgwire::PgLog::empty_at(Eversion::default()),
            missing: Default::default(),
            past_intervals: Default::default(),
            epoch: 42,
            bytes_counted: true,
        };
        let txn = StoreTxn {
            ops: vec![StoreOp::SplitOut {
                parent_bits: 1,
                children: vec![peering::store::SplitChild {
                    spg: child,
                    bits: 1,
                    state: Box::new(state),
                }],
            }],
        };
        let before = stats(&ad);
        let child_before = ad.with_store(|st| st.shards[1].sh.olsm_stats().unwrap());
        assert!(matches!(ad.queue(s, &txn, 300), Queued::Pending));
        let mut acks = vec![];
        for _ in 0..100000 {
            tick(&ad, &mut acks, false);
            if acks.contains(&(s, 300)) {
                break;
            }
        }
        assert!(acks.contains(&(s, 300)), "{:?}", stats(&ad));
        assert_eq!(stats(&ad).debt_stopped_txns, before.debt_stopped_txns);
        assert_eq!(stats(&ad).debt_admitted_bytes, before.debt_admitted_bytes);
        let child_after = ad.with_store(|st| st.shards[1].sh.olsm_stats().unwrap());
        assert_eq!(
            child_after.debt_stopped_txns,
            child_before.debt_stopped_txns
        );
        assert_eq!(
            child_after.debt_admitted_bytes,
            child_before.debt_admitted_bytes
        );
        let h = Hobject::new(b"hot", SnapId::NOSNAP, 7, 1, b"");
        assert_eq!(
            ad.ov_omap_get(child, &h, &[b"key00000001"]).unwrap()[b"key00000001".as_slice()],
            vec![42; 500]
        );
    });
}

#[test]
fn composed_apply_retains_eligibility_across_forced_continuation() {
    with_omap_lsm(|| {
        let (mut ad, s) = fixture();
        ad.with_store(|st| {
            st.set_prep_allowance(Some(std::time::Duration::ZERO));
            st.set_olsm_debt(Config {
                resume: 8,
                soft: 9,
                hard: 10,
                ..Default::default()
            })
            .unwrap();
        });
        let before = stats(&ad);
        assert!(matches!(
            ad.queue(s, &mutation(s, true, 7), 400),
            Queued::Pending
        ));
        let mut acks = vec![];
        let mut continued = false;
        for _ in 0..10000 {
            tick(&ad, &mut acks, false);
            continued |= ad.with_store(|st| st.diag().contains("cpu slice"));
            if stats(&ad).debt_stopped_txns > before.debt_stopped_txns {
                break;
            }
        }
        assert!(
            continued,
            "forced materialisation continuation was not reached"
        );
        assert!(!acks.contains(&(s, 400)));
        assert_eq!(stats(&ad).debt_stopped_txns, before.debt_stopped_txns + 1);
        for _ in 0..100000 {
            tick(&ad, &mut acks, true);
            if acks.contains(&(s, 400)) {
                break;
            }
        }
        assert!(acks.contains(&(s, 400)));
        assert!(stats(&ad).debt_admitted_bytes > before.debt_admitted_bytes);
    });
}

#[test]
fn mixed_origin_charge_excludes_bookkeeping_and_roll_forward() {
    with_omap_lsm(|| {
        let mut charges = vec![];
        for mixed in [false, true] {
            let (mut ad, s) = fixture(); // admission disabled, but successful bytes still counted
            let mut txn = mutation(s, false, 1);
            if mixed {
                let StoreOp::ApplyTxn { middle, data } = mutation(s, false, 0).ops.remove(0) else {
                    panic!("wire fixture");
                };
                txn.ops.insert(0, StoreOp::RecoveryTxn { middle, data });
                txn.push(StoreOp::Shard(vec![peering::store::ShardOp::Omap {
                    soid: Hobject::new(b"hot", SnapId::NOSNAP, 7, 1, b""),
                    generation: Ghobject::NO_GEN,
                    omap: ec::moddesc::EcOmap {
                        clear: true,
                        ..Default::default()
                    },
                }]));
            } else {
                txn.ops.truncate(1); // identical client mutation without PG bookkeeping
            }
            let before = stats(&ad).debt_admitted_bytes;
            assert!(matches!(ad.queue(s, &txn, 500), Queued::Pending));
            let mut acks = vec![];
            for _ in 0..10000 {
                tick(&ad, &mut acks, false);
                if acks.contains(&(s, 500)) {
                    break;
                }
            }
            assert!(acks.contains(&(s, 500)));
            charges.push(stats(&ad).debt_admitted_bytes - before);
        }
        assert!(charges[0] > 0);
        assert_eq!(charges[0], charges[1]);
    });
}

#[test]
fn stopped_head_fences_only_queued_objects_and_preserves_listing_barrier() {
    with_omap_lsm(|| {
        for split in [false, true] {
            for whole in [false, true] {
                let (mut ad, s) = fixture();
                let cold = Hobject::new(b"cold", SnapId::NOSNAP, 7, 1, b"");
                let follower = Hobject::new(b"follower", SnapId::NOSNAP, 7, 1, b"");
                let hot = Hobject::new(b"hot", SnapId::NOSNAP, 7, 1, b"");
                let cid = CollT::Pg(s);
                let mount = store::Mounting::for_tests();
                ad.with_store(|st| {
                    let mut t = store::obj::OTxn::new();
                    let g = Ghobject::head(cold.clone(), s.shard);
                    t.write(cid, &g, 0, b"cold data");
                    t.omap_set(cid, &g, b"key", b"value");
                    t.push(store::obj::TOp::OmapSetHeader {
                        cid,
                        oid: g,
                        header: b"cold header".as_slice().into(),
                    });
                    st.commit(&mount, &t).unwrap();
                    st.checkpoint(&mount).unwrap();
                    st.drop_caches();
                    st.set_olsm_debt(Config {
                        resume: 8,
                        soft: 9,
                        hard: 10,
                        ..Default::default()
                    })
                    .unwrap();
                });
                let mut acks = vec![];
                assert!(matches!(
                    ad.queue(s, &mutation(s, split, 0), 800),
                    Queued::Pending
                ));
                for _ in 0..20 {
                    tick(&ad, &mut acks, false);
                }
                assert!(stats(&ad).debt_stopped_txns > 0);
                assert!(acks.is_empty());

                let mut wire = Transaction::new();
                let c = wire.coll(&cid);
                let g = Ghobject::head(follower.clone(), s.shard);
                let o = wire.obj(&g);
                wire.push(
                    c,
                    TxnOp::Write {
                        oid: o,
                        off: 0,
                        data: b"follower data".as_slice().into(),
                    },
                );
                if whole {
                    wire.push(c, TxnOp::CollSetBits { bits: 1 });
                }
                let mut next = StoreTxn {
                    ops: vec![if split {
                        StoreOp::ApplyTxnSplit {
                            skel: wire.encode_v9_split(&|_| false).unwrap().into(),
                            refs: vec![],
                            hints: vec![],
                        }
                    } else {
                        StoreOp::ApplyTxn {
                            middle: Default::default(),
                            data: wire.encode_v9().unwrap().into(),
                        }
                    }],
                };
                next.push(StoreOp::PutEpoch(43));
                assert!(matches!(ad.queue(s, &next, 801), Queued::Pending));
                ad.ov_nb_begin();
                let named_before = ad.with_store(|st| st.park_named);
                let mut completed = false;
                for _ in 0..10000 {
                    ad.ov_read_session(Some((901, 1)), true);
                    let header = ad.ov_omap_header(s, &cold);
                    let vals = ad.ov_omap_range(s, &cold, None, b"", 10, 4096);
                    let stat = ad.ov_stat(s, &cold);
                    let data = ad.ov_read(s, &cold, 0, 9);
                    let blocked = ad.ov_take_blocked();
                    ad.ov_read_session(None, true);
                    if !blocked {
                        assert!(!whole);
                        assert_eq!(header.unwrap(), b"cold header");
                        assert_eq!(vals.unwrap().0, vec![(b"key".to_vec(), b"value".to_vec())]);
                        assert_eq!(stat.unwrap(), Some(9));
                        assert_eq!(data.unwrap(), b"cold data");
                        completed = true;
                        break;
                    }
                    if whole {
                        break;
                    }
                    tick(&ad, &mut acks, false);
                }
                assert_eq!(stats(&ad).debt_state, store::debt::State::Stopped as u64);
                assert_eq!(completed, !whole);
                assert_eq!(ad.with_store(|st| st.park_named) > named_before, whole);
                assert!(acks.is_empty());
                for h in [&hot, &follower] {
                    assert!(ad.ov_stat(s, h).is_err());
                    assert!(ad.ov_take_blocked());
                    assert!(ad.ov_omap_header(s, h).is_err());
                    assert!(ad.ov_take_blocked());
                }
                // Both the unscoped listing and the per-request barrier include object fences.
                for session in [None, Some((902, 1))] {
                    ad.with_store(|st| {
                        st.read_session(session, true);
                        assert!(matches!(
                            st.list(&cid, &Ghobject::MIN(), None, 100),
                            Err(store::obj::ObjError::WouldBlock)
                        ));
                        st.read_session(None, true);
                    });
                }
                ad.ov_nb_end();
                for _ in 0..100000 {
                    tick(&ad, &mut acks, true);
                    if acks.len() == 2 {
                        break;
                    }
                }
                for _ in 0..20 {
                    tick(&ad, &mut acks, true);
                }
                assert_eq!(acks, vec![(s, 800), (s, 801)]);
                assert_eq!(ad.ov_read(s, &follower, 0, 13).unwrap(), b"follower data");
                ad.with_store(|st| {
                    let (objects, _) = st.list(&cid, &Ghobject::MIN(), None, 100).unwrap();
                    assert!(objects.contains(&Ghobject::head(follower, s.shard)));
                    assert!(objects.contains(&Ghobject::head(cold, s.shard)));
                });
            }
        }
    });
}

#[test]
fn queued_create_is_a_collection_enumeration_barrier() {
    with_omap_lsm(|| {
        let (mut ad, s) = fixture();
        ad.with_store(|st| {
            st.set_olsm_debt(Config {
                resume: 8,
                soft: 9,
                hard: 10,
                ..Default::default()
            })
            .unwrap()
        });
        assert!(matches!(
            ad.queue(s, &mutation(s, false, 0), 900),
            Queued::Pending
        ));
        let mut acks = vec![];
        for _ in 0..20 {
            tick(&ad, &mut acks, false);
        }
        assert_eq!(stats(&ad).debt_state, store::debt::State::Stopped as u64);
        let child = spg(1, 2);
        assert!(matches!(
            ad.queue(
                child,
                &StoreTxn {
                    ops: vec![StoreOp::CreatePg]
                },
                901
            ),
            Queued::Pending
        ));
        ad.ov_nb_begin();
        let named = ad.with_store(|st| st.park_named);
        assert!(matches!(
            ad.list_pgs_later(),
            Err(peering::store::StoreReadError::Later)
        ));
        assert!(ad.with_store(|st| st.park_named) > named);
        ad.ov_nb_end();
        let wakes = ad.with_store(|st| st.park_wakes);
        for _ in 0..100000 {
            tick(&ad, &mut acks, true);
            if acks.len() == 2 {
                break;
            }
        }
        assert_eq!(acks, vec![(s, 900), (child, 901)]);
        assert!(ad.with_store(|st| st.park_wakes) > wakes);
        let mut listed = false;
        for _ in 0..10000 {
            if let Ok(pgs) = ad.list_pgs_later() {
                assert!(pgs.contains(&child));
                listed = true;
                break;
            }
            tick(&ad, &mut acks, true);
        }
        assert!(listed);
    });
}

#[test]
fn backfill_push_producer_bypasses_native_debt_stop() {
    use peering::{Action, Body, Inbound, Pg};
    use pgwire::{MOSDPGLog, PastIntervals, PeeringMsg, PgHistory, PgInfo, PgLog};
    use replwire::{MOSDPGPush, ObjectRecoveryInfo, ObjectRecoveryProgress, PushOp, ReplMsg};
    use std::{collections::BTreeMap, sync::Arc};
    with_omap_lsm(|| {
        let (mut ad, s) = fixture();
        let mut map = peering::synth::SynthMap::new(5)
            .with_pool(1, 2, 1, 1)
            .with_osd(0, 1)
            .with_osd(1, 1);
        map.up_override.insert(s.pgid, vec![0, 1]);
        let history = PgHistory {
            epoch_created: 5,
            same_interval_since: 5,
            same_up_since: 5,
            same_primary_since: 5,
            last_epoch_started: 5,
            last_interval_started: 5,
            epoch_pool_created: 5,
            ..Default::default()
        };
        let mut pg = Pg::create(
            Arc::new(peering::Config::new(1)),
            s,
            map.into_handle(),
            history.clone(),
            PastIntervals::default(),
            0,
        );
        pg.take_actions(); // PG already exists in the native fixture.
        pg.act_map(0, &ad);
        pg.take_actions();
        let mut info = PgInfo::new(s);
        info.history = history;
        info.last_epoch_started = 5;
        pg.handle_msg(
            1,
            Inbound {
                ingress: Default::default(),
                from: 0,
                tid: 1,
                prio: pgwire::msgs::PRIO_DEFAULT,
                body: Box::new(Body::Peering(PeeringMsg::from(MOSDPGLog {
                    epoch: 5,
                    info,
                    log: PgLog::default(),
                    missing: Default::default(),
                    query_epoch: 5,
                    past_intervals: PastIntervals::default(),
                    to: s.shard,
                    from: s.shard,
                    lease: None,
                }))),
            },
            &ad,
        );
        let mut actions: std::collections::VecDeque<_> = pg.take_actions().into();
        while let Some(action) = actions.pop_front() {
            if let Action::Persist { token, txn, .. } = action {
                ad.try_submit(&store::Mounting::for_tests(), s, &txn)
                    .unwrap();
                pg.on_commit(2, token, &ad);
                actions.extend(pg.take_actions());
            }
        }
        assert_eq!(pg.machine_state(), peering::St::ReplicaActive);
        ad.with_store(|st| {
            st.set_olsm_debt(Config {
                resume: 8,
                soft: 9,
                hard: 10,
                ..Default::default()
            })
            .unwrap()
        });
        let oid = Hobject::new(b"recovered", SnapId::NOSNAP, 7, 1, b"");
        let version = Eversion::new(5, 1);
        pg.handle_msg(
            3,
            Inbound {
                ingress: Default::default(),
                from: 0,
                tid: 2,
                prio: pgwire::msgs::PRIO_DEFAULT,
                body: Box::new(Body::Repl(ReplMsg::Push(MOSDPGPush {
                    pgid: s,
                    from: PgShard {
                        osd: 0,
                        shard: s.shard,
                    },
                    map_epoch: 5,
                    min_epoch: 5,
                    pushes: vec![PushOp {
                        soid: oid.clone(),
                        version,
                        data: b"durable".to_vec().into(),
                        data_included: BTreeMap::from([(0, 7)]),
                        recovery_info: ObjectRecoveryInfo {
                            soid: oid.clone(),
                            version,
                            size: 7,
                            copy_subset: BTreeMap::from([(0, 7)]),
                            ..Default::default()
                        },
                        omap_entries: BTreeMap::from([(
                            b"recovered-key".to_vec(),
                            b"value".to_vec(),
                        )]),
                        after_progress: ObjectRecoveryProgress {
                            first: false,
                            data_complete: true,
                            omap_complete: true,
                            data_recovered_to: 7,
                            ..Default::default()
                        },
                        ..Default::default()
                    }],
                    ..Default::default()
                }))),
            },
            &ad,
        );
        let pending: Vec<_> = pg
            .take_actions()
            .into_iter()
            .filter_map(|a| match a {
                Action::Persist { token, txn, .. } => Some((token, txn)),
                _ => None,
            })
            .collect();
        assert!(pending.iter().any(|(_, t)| {
            t.ops
                .iter()
                .any(|o| matches!(o, StoreOp::RecoveryTxn { .. }))
        }));
        assert!(
            !pending
                .iter()
                .any(|(_, t)| t.ops.iter().any(|o| matches!(o, StoreOp::ApplyTxn { .. })))
        );
        let before = stats(&ad);
        assert_eq!(before.debt_state, store::debt::State::Stopped as u64);
        for (token, txn) in &pending {
            assert!(matches!(ad.queue(s, txn, *token), Queued::Pending));
        }
        let mut acks = vec![];
        for _ in 0..10000 {
            tick(&ad, &mut acks, false);
            if acks.len() == pending.len() {
                break;
            }
        }
        assert_eq!(acks.len(), pending.len());
        assert_eq!(stats(&ad).debt_stopped_txns, before.debt_stopped_txns);
        assert_eq!(stats(&ad).debt_admitted_bytes, before.debt_admitted_bytes);
        assert_eq!(
            ad.ov_omap_get(s, &oid, &[b"recovered-key"]).unwrap()[b"recovered-key".as_slice()],
            b"value"
        );
    });
}
