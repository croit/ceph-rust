// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking UNREF queue (doc/spec/dedup-linking.md 8): which PG txns queue UNREF records. Logged op txns (log
//! entries in the txn) and removal steps of a PG whose pool is gone do; recovery pushes (no log entries) and stray
//! removals do not; the pool-gone bit survives a restart in the removal marker.
mod common;
use common::*;
use denc::types::*;
use opwire::dedup_link::{LINK_ATTR, LinkAttr};
use peering::store::{PgStoreOps, StoreOp, StoreTxn};
use pgwire::{LogEntry, LogOp};
use replwire::txn::{Transaction, TxnOp};
use store::dev::CrashPolicy;
use store::obj::StoreCfg;
use store::obj::dedup::{UnrefValue, parse_unref_key, unref_range};

fn h(s: SpgT, name: &str) -> Hobject {
    Hobject::new(
        name.as_bytes(),
        SnapId::NOSNAP,
        s.pgid.seed,
        s.pgid.pool as i64,
        b"",
    )
}

fn link(id: u64) -> Vec<u8> {
    denc::to_vec(&LinkAttr {
        tier_pool: 7,
        alg: 1,
        digest: vec![id as u8; 32],
        incarnation: 3,
        link_id: id,
        size: 4,
    })
    .unwrap()
}

/// One replwire txn of `f`'s ops on PG `s`.
fn txn(
    s: SpgT,
    f: impl FnOnce(&mut Transaction, replwire::Cx, &dyn Fn(&mut Transaction, &str) -> replwire::Ox),
) -> Vec<u8> {
    let mut t = Transaction::new();
    let cx = t.coll(&CollT::Pg(s));
    let ox =
        |t: &mut Transaction, n: &str| t.obj(&Ghobject::new(h(s, n), Ghobject::NO_GEN, s.shard));
    f(&mut t, cx, &ox);
    t.encode_v9().unwrap()
}

fn apply(ad: &Ad, s: SpgT, data: Vec<u8>, logged: bool) {
    let mut ops = vec![StoreOp::ApplyTxn {
        middle: Default::default(),
        data: data.into(),
    }];
    if logged {
        let e = LogEntry::new(
            LogOp::MODIFY,
            h(s, "x"),
            Eversion::new(1, 9),
            Eversion::new(1, 8),
        );
        ops.push(StoreOp::LogAppend(vec![e]));
    }
    ad.try_submit(&store::Mounting::for_tests(), s, &StoreTxn { ops })
        .unwrap();
}

/// PG `s` with linked objects `l0..ln` (link ids 0..n) and a plain object `p`.
fn linked_pg(ad: &Ad, s: SpgT, n: u64) {
    ad.submit_create(s);
    let vals: &'static [Vec<u8>] = (0..n).map(link).collect::<Vec<_>>().leak();
    apply(
        ad,
        s,
        txn(s, |t, cx, ox| {
            for (i, v) in vals.iter().enumerate() {
                let o = ox(t, &format!("l{i}"));
                t.push(cx, TxnOp::Touch { oid: o });
                t.push(
                    cx,
                    TxnOp::SetAttr {
                        oid: o,
                        name: LINK_ATTR,
                        value: v,
                    },
                );
            }
            let p = ox(t, "p");
            t.push(cx, TxnOp::Touch { oid: p });
        }),
        false,
    );
}

/// `(link id, user object)` of every UNREF record.
fn unrefs(ad: &Ad) -> Vec<(u64, Hobject)> {
    let (a, b) = unref_range();
    ad.with_store(|st| st.dedup_scan(&a, &b, 1000, false))
        .unwrap()
        .into_iter()
        .map(|(k, v, _)| {
            let (tier, alg, digest, inc, id) = parse_unref_key(&k).unwrap();
            assert_eq!((alg, digest), (1, &[id as u8; 32][..]));
            assert_eq!((tier, inc), (7, 3));
            let v = UnrefValue::decode(&v).unwrap();
            assert_eq!(v.digest, vec![id as u8; 32]);
            (id, v.oid.hobj)
        })
        .collect()
}

#[test]
fn logged_unlinks_queue_unref_pushes_do_not() {
    let (_disk, ad, _) = new_adapter(64, 1, 31);
    let s = spg(1, 0);
    linked_pg(&ad, s, 4);
    // a recovery push replacing l0 and removing l1: no log entry, no record
    apply(
        &ad,
        s,
        txn(s, |t, cx, ox| {
            let o = ox(t, "l0");
            t.push(
                cx,
                TxnOp::RmAttr {
                    oid: o,
                    name: LINK_ATTR,
                },
            );
            let o = ox(t, "l1");
            t.push(cx, TxnOp::Remove { oid: o });
        }),
        false,
    );
    assert!(unrefs(&ad).is_empty());
    // replicated op txns (promote of l2, delete of l3, delete of the plain object)
    apply(
        &ad,
        s,
        txn(s, |t, cx, ox| {
            let o = ox(t, "l2");
            t.push(
                cx,
                TxnOp::RmAttr {
                    oid: o,
                    name: LINK_ATTR,
                },
            );
            let o = ox(t, "l3");
            t.push(cx, TxnOp::Remove { oid: o });
            let o = ox(t, "p");
            t.push(cx, TxnOp::Remove { oid: o });
        }),
        true,
    );
    assert_eq!(unrefs(&ad), vec![(2, h(s, "l2")), (3, h(s, "l3"))]);
}

fn remove_all(ad: &Ad, s: SpgT, pool_gone: bool) {
    let mut ops = Vec::new();
    ad.queue_txn(
        s,
        &StoreTxn {
            ops: vec![StoreOp::RemovePg { pool_gone }],
        },
        1,
    );
    ad.poll_store(&mut ops);
    while ad.step_removals_sync().unwrap() {}
    assert!(!ad.list_pgs().contains(&s));
}

#[test]
fn pool_gone_removal_queues_unref_stray_removal_does_not() {
    let (_disk, ad, _) = new_adapter(64, 1, 32);
    ad.remove_batch.set(2);
    let stray = spg(1, 0);
    linked_pg(&ad, stray, 3);
    remove_all(&ad, stray, false);
    assert!(
        unrefs(&ad).is_empty(),
        "a stray copy's links are held elsewhere"
    );
    let gone = spg(2, 0);
    linked_pg(&ad, gone, 5);
    remove_all(&ad, gone, true);
    let ids: Vec<u64> = unrefs(&ad).into_iter().map(|(i, _)| i).collect();
    assert_eq!(
        ids,
        vec![0, 1, 2, 3, 4],
        "one record per linked object, none for the plain one"
    );
    assert!(!ad.removal_pool_gone(gone));
    ad.with_store(|st| {
        let r = st.check(true).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    });
}

#[test]
fn restart_mid_removal_keeps_the_pool_gone_bit_in_the_marker() {
    let (disk, ad, sim) = new_adapter(64, 1, 33);
    ad.remove_batch.set(1);
    let gone = spg(2, 0);
    let stray = spg(1, 0);
    linked_pg(&ad, gone, 3);
    linked_pg(&ad, stray, 2);
    ad.remove_pg_async(gone, true).unwrap();
    ad.remove_pg_async(stray, false).unwrap();
    // the `_remove` markers are queued store work (adr 0756 step 4): durable before the OSD stops
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    // one object of the deleted pool's PG is gone (durable), then the OSD stops
    for _ in 0..1000 {
        if ad.removal_progress().1 > 0 {
            break;
        }
        ad.step_removals_sync().unwrap();
    }
    let before = unrefs(&ad).len();
    assert!(before <= 1);
    disk.crash_now();
    let image = disk.crash_image(CrashPolicy::DROP_ALL);
    drop(ad);
    let (_d, ad) = open(&image, &sim, &StoreCfg::default());
    assert_eq!(
        unrefs(&ad).len(),
        before,
        "the first step's record is durable with it"
    );
    assert_eq!(ad.resume_removals().unwrap(), 2);
    assert!(ad.removal_pool_gone(gone));
    assert!(!ad.removal_pool_gone(stray));
    while ad.step_removals_sync().unwrap() {}
    let mut got: Vec<Hobject> = unrefs(&ad).into_iter().map(|(_, o)| o).collect();
    got.sort();
    let mut want: Vec<Hobject> = (0..3).map(|i| h(gone, &format!("l{i}"))).collect();
    want.sort();
    assert_eq!(
        got, want,
        "one record per linked object of the deleted pool, none of the stray"
    );
}

#[test]
fn the_drain_api_lists_and_deletes_records() {
    let (_disk, ad, _) = new_adapter(64, 2, 34);
    ad.remove_batch.set(2);
    assert!(ad.unref_scan(None, 10).unwrap().is_empty());
    assert_eq!(ad.unref_added(), 0);
    let gone = spg(2, 0);
    linked_pg(&ad, gone, 5);
    remove_all(&ad, gone, true);
    assert_eq!(ad.unref_added(), 5, "the drain's trigger moved");
    assert_eq!(drive_dedup_stats(&ad, 0).unref, 5);
    let a = ad.unref_scan(None, 2).unwrap();
    assert_eq!(a.len(), 2);
    let b = ad.unref_scan(Some(&a[1].key), 10).unwrap();
    assert_eq!(
        b.len(),
        3,
        "the rest after the cursor; fewer than asked = the end"
    );
    for (i, r) in a.iter().chain(&b).enumerate() {
        assert_eq!((r.tier_pool, r.incarnation, r.link_id), (7, 3, i as u64));
        let hex: String = std::iter::repeat_n(format!("{i:02x}"), 32).collect();
        assert_eq!(r.master, format!("sha256.{hex}"));
        assert_eq!(r.oid, h(gone, &format!("l{i}")));
    }
    for r in a.iter().chain(&b) {
        assert!(ad.dedup_kv_del(r.shard, &r.key));
    }
    assert!(ad.unref_scan(None, 10).unwrap().is_empty());
    assert_eq!(drive_dedup_stats(&ad, 0).unref, 0);
    ad.poll_store(&mut Vec::new());
    ad.with_store(|st| {
        let r = st.check(true).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    });
}

/// Pending index records (doc/spec/dedup-linking.md 7): setting a master's pending key list stages the record (also a
/// push: any txn), removing the attr deletes it, a removed master's record goes on the resolver's conditional delete,
/// which keeps the record of a master that still lists pending keys.
#[test]
fn pending_index_records_follow_the_pending_key_list() {
    use opwire::dedup_link::{ATTR_PEND, encode_ids};
    let (_disk, ad, _) = new_adapter(64, 1, 35);
    let s = spg(4, 0);
    ad.submit_create(s);
    assert!(ad.pend_scan(None, 10).unwrap().is_empty());
    let pend: &'static [u8] = encode_ids(&[3]).leak();
    for (n, logged) in [("m0", true), ("m1", false), ("m2", true)] {
        apply(
            &ad,
            s,
            txn(s, |t, cx, ox| {
                let o = ox(t, n);
                t.push(cx, TxnOp::Touch { oid: o });
                t.push(
                    cx,
                    TxnOp::SetAttr {
                        oid: o,
                        name: ATTR_PEND,
                        value: pend,
                    },
                );
            }),
            logged,
        );
    }
    assert_eq!(ad.pend_added(), 3, "the resolver's trigger moved");
    let a = ad.pend_scan(None, 2).unwrap();
    let b = ad.pend_scan(Some(&a[1].key), 10).unwrap();
    let all: Vec<Hobject> = a.iter().chain(&b).map(|r| r.oid.clone()).collect();
    assert_eq!(all.len(), 3);
    for n in ["m0", "m1", "m2"] {
        assert!(all.contains(&h(s, n)), "{n}: {all:?}");
    }
    // m0 still lists pending keys: kept; m1 drops its list: its txn deletes the record; m2 is removed: the record stays
    // until the conditional delete finds the master gone
    assert_eq!(ad.pend_del(s, &h(s, "m0")), Some(false));
    apply(
        &ad,
        s,
        txn(s, |t, cx, ox| {
            let o = ox(t, "m1");
            t.push(
                cx,
                TxnOp::RmAttr {
                    oid: o,
                    name: ATTR_PEND,
                },
            );
            let o = ox(t, "m2");
            t.push(cx, TxnOp::Remove { oid: o });
        }),
        true,
    );
    let left = |ad: &Ad| -> Vec<Hobject> {
        ad.pend_scan(None, 10)
            .unwrap()
            .into_iter()
            .map(|r| r.oid)
            .collect()
    };
    let mut l = left(&ad);
    l.sort();
    let mut want = vec![h(s, "m0"), h(s, "m2")];
    want.sort();
    assert_eq!(l, want);
    assert_eq!(ad.pend_del(s, &h(s, "m2")), Some(true));
    assert_eq!(left(&ad), vec![h(s, "m0")]);
    // a record of a PG that is not on this core any more: dropped unconditionally
    let r = ad.pend_scan(None, 10).unwrap();
    assert!(ad.dedup_kv_del(r[0].shard, &r[0].key));
    assert!(left(&ad).is_empty());
    ad.poll_store(&mut Vec::new());
    ad.with_store(|st| {
        let r = st.check(true).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    });
}

/// A master whose PG moved to another store shard (cross-shard split, placement change) leaves its old record behind
/// on the old shard: the new collection staged its own, the source's plain removal keeps the stale one. The conditional
/// delete must clear the stale record of every other shard, keep the live one while the master lists pending keys, and
/// report the key gone once the master is.
#[test]
fn pending_conditional_delete_clears_a_stale_record_on_another_shard() {
    use opwire::dedup_link::{ATTR_PEND, encode_ids};
    let (_disk, ad, _) = new_adapter(64, 2, 36);
    let shard = |s: SpgT| ad.with_store(|st| st.shard_of(&CollT::Pg(s)));
    let old = spg(4, 0);
    let new = (1..64)
        .map(|i| spg(4, i))
        .find(|s| shard(*s) != shard(old))
        .expect("a PG on the other shard");
    ad.submit_create(old);
    ad.submit_create(new);
    let master = h(new, "m");
    let pend: &'static [u8] = encode_ids(&[3]).leak();
    let on = |s: SpgT, f: &dyn Fn(&mut Transaction, replwire::Cx, replwire::Ox)| {
        let mut t = Transaction::new();
        let cx = t.coll(&CollT::Pg(s));
        let o = t.obj(&Ghobject::new(master.clone(), Ghobject::NO_GEN, s.shard));
        f(&mut t, cx, o);
        apply(&ad, s, t.encode_v9().unwrap(), false);
    };
    // the master was set up in the old PG, then moved: the new PG's copy has its own record, the old one is removed
    on(old, &|t, cx, o| {
        t.push(cx, TxnOp::Touch { oid: o });
        t.push(
            cx,
            TxnOp::SetAttr {
                oid: o,
                name: ATTR_PEND,
                value: pend,
            },
        );
    });
    on(new, &|t, cx, o| {
        t.push(cx, TxnOp::Touch { oid: o });
        t.push(
            cx,
            TxnOp::SetAttr {
                oid: o,
                name: ATTR_PEND,
                value: pend,
            },
        );
    });
    on(old, &|t, cx, o| t.push(cx, TxnOp::Remove { oid: o }));
    let shards = |ad: &Ad| -> Vec<u32> {
        let mut v: Vec<u32> = ad
            .pend_scan(None, 10)
            .unwrap()
            .into_iter()
            .map(|r| r.shard)
            .collect();
        v.sort();
        v
    };
    let (so, sn) = (shard(old) as u32, shard(new) as u32);
    let mut both = vec![so, sn];
    both.sort();
    assert_eq!(
        shards(&ad),
        both,
        "the stale record is still on the old shard"
    );
    // the master lists pending keys: kept, and the stale record of the other shard is gone
    assert_eq!(ad.pend_del(new, &master), Some(false));
    assert_eq!(shards(&ad), vec![sn]);
    // the master goes (its record stays, as for any removed master): the conditional delete finds nothing left
    on(new, &|t, cx, o| t.push(cx, TxnOp::Remove { oid: o }));
    assert_eq!(ad.pend_del(new, &master), Some(true));
    assert!(shards(&ad).is_empty());
    // and with the stale record of the old shard still there when the master is gone already
    on(old, &|t, cx, o| {
        t.push(cx, TxnOp::Touch { oid: o });
        t.push(
            cx,
            TxnOp::SetAttr {
                oid: o,
                name: ATTR_PEND,
                value: pend,
            },
        );
    });
    on(old, &|t, cx, o| t.push(cx, TxnOp::Remove { oid: o }));
    assert_eq!(shards(&ad), vec![so]);
    assert_eq!(
        ad.pend_del(new, &master),
        Some(true),
        "stale record cleared"
    );
    assert!(shards(&ad).is_empty());
    ad.poll_store(&mut Vec::new());
    ad.with_store(|st| {
        let r = st.check(true).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
    });
}

/// adr 0777-ec-dedup-source-linking 4: a logged EC txn that renames a linked shard object into a stash generation
/// queues its UNREF; the rename back and an unlogged rename queue nothing.
#[test]
fn stash_rename_of_a_link_queues_unref() {
    use peering::store::ShardOp;
    let (_disk, ad, _) = new_adapter(64, 1, 33);
    let s = SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId(1),
    };
    linked_pg(&ad, s, 2);
    let ren = |name: &str, from_gen: u64, to_gen: u64, logged: bool| {
        let mut ops = vec![StoreOp::Shard(vec![ShardOp::Rename {
            soid: h(s, name),
            from_gen,
            to_gen,
        }])];
        if logged {
            let e = LogEntry::new(
                LogOp::DELETE,
                h(s, name),
                Eversion::new(1, 9),
                Eversion::new(1, 8),
            );
            ops.push(StoreOp::LogAppendKeep(vec![e]));
        }
        ad.try_submit(&store::Mounting::for_tests(), s, &StoreTxn { ops })
            .unwrap();
    };
    ren("l1", Ghobject::NO_GEN, 5, false);
    ren("p", Ghobject::NO_GEN, 5, true);
    assert!(unrefs(&ad).is_empty());
    ren("l0", Ghobject::NO_GEN, 5, true);
    assert_eq!(unrefs(&ad), vec![(0, h(s, "l0"))]);
    ren("l0", 5, Ghobject::NO_GEN, true);
    ren("l1", 5, Ghobject::NO_GEN, true);
    assert_eq!(unrefs(&ad), vec![(0, h(s, "l0"))]);
}

/// `StoreOp::LinkPunch` (adr 0777-ec-dedup-source-linking 5): frees a linked object's data in the txn that carries it,
/// leaves an unlinked one alone; the PG's link counters follow, and a linked push is punched on arrival.
#[test]
fn link_punch_frees_linked_data_only() {
    let (_disk, ad, _) = new_adapter(64, 1, 35);
    let s = spg(1, 0);
    ad.submit_create(s);
    let v: &'static [u8] = link(1).leak();
    let d: &'static [u8] = vec![0x5a; 3 * 4096 + 10].leak();
    let n = d.len() as u64;
    apply(
        &ad,
        s,
        txn(s, |t, cx, ox| {
            for name in ["l", "p"] {
                let o = ox(t, name);
                t.push(
                    cx,
                    TxnOp::Write {
                        oid: o,
                        off: 0,
                        data: replwire::Data::new(d),
                    },
                );
            }
            let o = ox(t, "l");
            t.push(
                cx,
                TxnOp::SetAttr {
                    oid: o,
                    name: LINK_ATTR,
                    value: v,
                },
            );
        }),
        false,
    );
    assert_eq!((ad.link_bytes(s), ad.link_objs(s)), (0, 1));
    let ops = vec![
        StoreOp::LinkPunch(h(s, "l")),
        StoreOp::LinkPunch(h(s, "p")),
        StoreOp::LinkPunch(h(s, "absent")),
    ];
    ad.try_submit(&store::Mounting::for_tests(), s, &StoreTxn { ops })
        .unwrap();
    assert_eq!((ad.link_bytes(s), ad.link_objs(s)), (n, 1));
    let c = CollT::Pg(s);
    let g = |name: &str| Ghobject::new(h(s, name), Ghobject::NO_GEN, s.shard);
    ad.with_store(|st| {
        assert_eq!(st.read(&c, &g("l"), 0, n).unwrap(), vec![0; n as usize]);
        assert_eq!(
            st.span_stats(&c, &g("l"), 0, n).unwrap().unwrap().allocated,
            0
        );
        assert_eq!(st.read(&c, &g("p"), 0, n).unwrap(), d);
        assert_eq!(st.stat(&c, &g("absent")).unwrap(), None);
    });
}

/// A high-seed candidate, a home on the other shard, and many unrelated PGs before the candidate in key order.
fn pending_probe_fixture(old_live: bool, home_live: bool) -> (Ad, SpgT, SpgT, Hobject) {
    use opwire::dedup_link::{ATTR_PEND, encode_ids};
    let (_disk, ad, _) = new_adapter(64, 2, 39);
    let home = spg(4, 0);
    let shard = |s| ad.with_store(|st| st.shard_of(&CollT::Pg(s)));
    let old = (64..128)
        .map(|seed| spg(4, seed))
        .find(|s| shard(*s) != shard(home))
        .unwrap();
    for seed in 0..128 {
        ad.submit_create(spg(4, seed));
    }
    let master = h(old, "master");
    let pend = encode_ids(&[3]);
    for (s, live) in [(old, old_live), (home, home_live)] {
        let mut t = Transaction::new();
        let cx = t.coll(&CollT::Pg(s));
        let o = t.obj(&Ghobject::new(master.clone(), Ghobject::NO_GEN, s.shard));
        t.push(cx, TxnOp::Touch { oid: o });
        t.push(
            cx,
            TxnOp::SetAttr {
                oid: o,
                name: ATTR_PEND,
                value: &pend,
            },
        );
        if !live {
            t.push(cx, TxnOp::Remove { oid: o });
        }
        apply(&ad, s, t.encode_v9().unwrap(), false);
    }
    (ad, home, old, master)
}

fn assert_candidate_probes(ad: &Ad, master: &Hobject) {
    let probes = ad.with_store(|st| st.take_getattr_trace());
    assert!(probes.len() <= 33, "unbounded probes: {}", probes.len());
    for cid in probes {
        let CollT::Pg(s) = cid else {
            panic!("non-PG probe")
        };
        // A seed's smallest possible pg_num family gives its broadest membership.
        let bits = 32 - s.pgid.seed.leading_zeros();
        assert!(
            pgwire::pgmath::contains(s.pgid.seed, bits, master.hash),
            "unrelated probe: {s:?}"
        );
    }
}

#[test]
fn stale_pending_probes_only_candidate_collections() {
    let (ad, home, _, master) = pending_probe_fixture(false, false);
    ad.with_store(|st| st.trace_getattr(None));
    assert_eq!(ad.pend_del(home, &master), Some(true));
    assert_candidate_probes(&ad, &master);
    assert!(ad.pend_scan(None, 10).unwrap().is_empty());
}

#[test]
fn live_candidate_pending_is_kept_with_bounded_probes() {
    let (ad, home, old, master) = pending_probe_fixture(true, false);
    ad.with_store(|st| st.trace_getattr(None));
    assert_eq!(ad.pend_del(home, &master), Some(false));
    assert_candidate_probes(&ad, &master);
    let recs = ad.pend_scan(None, 10).unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(
        recs[0].shard,
        ad.with_store(|st| st.shard_of(&CollT::Pg(old))) as u32
    );
}

#[test]
fn cold_candidate_defers_cleanup_but_keeps_home_resolvable() {
    let (ad, home, old, master) = pending_probe_fixture(false, true);
    ad.with_store(|st| st.trace_getattr(Some(CollT::Pg(old))));
    // Some(false) is PendWalk::start's path to RESOLVE; None would stop it before issuing the call.
    assert_eq!(ad.pend_del(home, &master), Some(false));
    assert_candidate_probes(&ad, &master);
    assert_eq!(
        ad.pend_scan(None, 10).unwrap().len(),
        2,
        "cold stale copy retained"
    );
    assert_eq!(ad.pend_del(home, &master), Some(false));
    assert_eq!(
        ad.pend_scan(None, 10).unwrap().len(),
        1,
        "warm retry cleans stale copy"
    );

    let (ad, home, old, master) = pending_probe_fixture(false, false);
    ad.with_store(|st| st.trace_getattr(Some(CollT::Pg(old))));
    assert_eq!(
        ad.pend_del(home, &master),
        None,
        "without a live home, cold cleanup still defers"
    );
    assert_candidate_probes(&ad, &master);
    assert_eq!(ad.pend_scan(None, 10).unwrap().len(), 1);
}
