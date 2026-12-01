// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! adr 0756 step 3: the store reads of a replica's pull, push and scan handlers never wait for the device on the PG
//! core. A cold read makes the message the held head (`held::Held`): nothing is answered or applied, later data-path
//! messages of the PG queue behind it, and it runs again in order after the store wake under one residency lease.
use crate::recovery_durability_tests::{backfill_target, persists};
use crate::*;
use denc::types::{Eversion, Hobject, PgShard, SnapId};
use replwire::{
    MOSDPGPull, MOSDPGPush, MOSDPGRecoveryDelete, MOSDPGScan, ObjectInfo, ObjectRecoveryInfo,
    ObjectRecoveryProgress, PullOp, PushOp, ReplMsg,
};
use std::collections::BTreeMap;

fn obj(name: &str) -> Hobject {
    Hobject::new(name.as_bytes(), SnapId::NOSNAP, 7, 1, b"")
}

/// Store `oid` holding `data`, its object_info at version `v`.
fn put(store: &mut MemStore, pg: &Pg, oid: &Hobject, data: &[u8], v: Eversion) {
    let oi = ObjectInfo {
        soid: oid.clone(),
        version: v,
        size: data.len() as u64,
        ..Default::default()
    };
    store.pgs.get_mut(&pg.spg).unwrap().objects.insert(
        oid.clone(),
        MemObj {
            data: data.to_vec(),
            xattrs: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
            ..Default::default()
        },
    );
}

/// `body` from the acting primary, through the held queue.
fn deliver(pg: &mut Pg, store: &MemStore, tid: u64, body: ReplMsg) {
    let from = pg.acting_primary;
    pg.handle_msg(
        0,
        Inbound {
            from,
            tid,
            prio: pgwire::msgs::PRIO_DEFAULT,
            ingress: Default::default(),
            body: Box::new(Body::Repl(body)),
        },
        store,
    );
}

fn primary_shard(pg: &Pg) -> PgShard {
    PgShard {
        osd: pg.acting_primary,
        shard: pg.primary_shard(),
    }
}

/// The primary's pull of the whole of `oid` at `v`, first chunk.
fn pull(pg: &Pg, oid: &Hobject, v: Eversion) -> ReplMsg {
    ReplMsg::Pull(MOSDPGPull {
        pgid: pg.spg,
        map_epoch: 5,
        min_epoch: 5,
        cost: 0,
        from: primary_shard(pg),
        pulls: vec![PullOp {
            soid: oid.clone(),
            recovery_info: ObjectRecoveryInfo {
                soid: oid.clone(),
                version: v,
                size: u64::MAX,
                copy_subset: BTreeMap::from([(0, u64::MAX)]),
                ..Default::default()
            },
            recovery_progress: ObjectRecoveryProgress::default(),
        }],
    })
}

fn recovery_delete(pg: &Pg, objects: Vec<(Hobject, Eversion)>) -> ReplMsg {
    ReplMsg::RecoveryDelete(MOSDPGRecoveryDelete {
        from: primary_shard(pg),
        pgid: pg.spg,
        map_epoch: 5,
        min_epoch: 5,
        cost: 0,
        objects,
    })
}

/// Pushes sent (an answered pull): `(object, data)` per chunk.
fn pushes_sent(actions: &[Action]) -> Vec<(Hobject, Vec<u8>)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(s) => match &s.body {
                Body::Repl(ReplMsg::Push(p)) => Some(p.pushes.iter()),
                _ => None,
            },
            _ => None,
        })
        .flatten()
        .map(|op| (op.soid.clone(), op.data.to_vec()))
        .collect()
}

/// Index of the first action that sends a push.
fn push_at(actions: &[Action]) -> Option<usize> {
    actions.iter().position(
        |a| matches!(a, Action::Send(s) if matches!(&s.body, Body::Repl(ReplMsg::Push(_)))),
    )
}
/// Index of the first action that persists a removal of `oid`.
fn removal_at(actions: &[Action], oid: &Hobject) -> Option<usize> {
    actions.iter().position(|a| {
        matches!(a, Action::Persist { txn, .. }
            if txn.ops.iter().any(|o| matches!(o, StoreOp::RemoveObject(h) if h == oid)))
    })
}

/// The plan row of step 3: a pull whose read of our copy needs store loads is held (nothing answered), a recovery
/// delete of the PG queues behind it, and after the store wake the pull is answered first, then the delete applies;
/// the re-run read under the one residency lease the held queue opened, released with the head.
#[test]
fn a_cold_pull_is_held_and_answered_before_the_delete_behind_it() {
    let (mut pg, mut store) = backfill_target(None);
    let (x, gone) = (obj("x"), obj("gone"));
    let (v, del) = (Eversion::new(4, 1), Eversion::new(5, 2));
    put(&mut store, &pg, &x, b"abcd", v);
    pg.info.last_update = del;
    pg.missing.add(gone.clone(), del, Eversion::new(4, 2), true);
    pg.after_event(&store);
    pg.take_actions();

    store.read_waits.set(1);
    let m = pull(&pg, &x, v);
    deliver(&mut pg, &store, 1, m);
    let out = pg.take_actions();
    assert!(pushes_sent(&out).is_empty(), "nothing answered: {out:?}");
    assert_eq!(pg.repops_held(), 1, "the pull is the held head");
    assert_eq!(store.leases.borrow().len(), 1, "its wait holds one lease");

    let m = recovery_delete(&pg, vec![(gone.clone(), del)]);
    deliver(&mut pg, &store, 2, m);
    assert_eq!(pg.repops_held(), 2, "the delete queues behind the pull");
    assert!(removal_at(&pg.take_actions(), &gone).is_none());
    assert!(pg.missing.contains(&gone), "not applied yet");

    // the store wake: the loads are in
    assert!(pg.retry_repops(0, &store));
    let out = pg.take_actions();
    assert_eq!(pushes_sent(&out), vec![(x, b"abcd".to_vec())]);
    assert_eq!(
        store.rec_sessions.take(),
        vec![0, 0, 0],
        "no read session on the replica: the answer sees every txn queued before it"
    );
    let (p, r) = (push_at(&out).unwrap(), removal_at(&out, &gone).unwrap());
    assert!(
        p < r,
        "the pull is answered before the delete behind it applies"
    );
    assert!(!pg.missing.contains(&gone));
    assert_eq!(pg.repops_held(), 0);
    assert!(
        store.leases.borrow().is_empty(),
        "the lease leaves with the head"
    );
    assert!(pg.counters.errors.is_empty(), "{:?}", pg.counters.errors);
    assert!(
        !pg.retry_repops(0, &store),
        "nothing waits: no further replay"
    );
}

/// OQ 208: a full held queue never forces a read head. Past `REPOP_WAIT_MSGS` the pull stays held (no read outside a
/// form R run: `nb_strict`), its lease stays, later messages keep queuing behind it (the ingress pool bounds them); once
/// the loads complete the pull is answered first, then everything behind it runs in order and the lease is released.
#[test]
fn a_forced_replay_never_runs_a_held_read() {
    let (mut pg, mut store) = backfill_target(None);
    let (x, other) = (obj("x"), obj("other"));
    let (v, del) = (Eversion::new(4, 1), Eversion::new(5, 2));
    put(&mut store, &pg, &x, b"abcd", v);
    pg.info.last_update = del;
    pg.missing
        .add(other.clone(), del, Eversion::new(4, 2), true);
    pg.after_event(&store);
    pg.take_actions();
    store.nb_strict.set(true);
    store.read_waits.set(u32::MAX);
    let m = pull(&pg, &x, v);
    deliver(&mut pg, &store, 1, m);
    assert_eq!(pg.repops_held(), 1);
    let n = 2 * crate::held::REPOP_WAIT_MSGS as u64;
    let mut out = pg.take_actions();
    for tid in 2..=n {
        let m = recovery_delete(&pg, vec![(other.clone(), del)]);
        deliver(&mut pg, &store, tid, m);
        out.extend(pg.take_actions());
    }
    assert!(pushes_sent(&out).is_empty(), "a read head is never forced");
    assert_eq!(removal_at(&out, &other), None, "nothing passed the head");
    assert_eq!(pg.repops_held() as u64, n);
    assert_eq!(store.leases.borrow().len(), 1, "the head keeps its lease");
    store.read_waits.set(0);
    let mut out = Vec::new();
    for _ in 0..2 * n {
        if pg.repops_held() == 0 {
            break;
        }
        pg.retry_repops(0, &store);
        out.extend(pg.take_actions());
    }
    assert_eq!(pg.repops_held(), 0, "every message behind the head ran");
    assert_eq!(pushes_sent(&out), vec![(x, b"abcd".to_vec())]);
    let (p, r) = (push_at(&out).unwrap(), removal_at(&out, &other).unwrap());
    assert!(p < r, "answered before the delete behind it applies");
    assert!(!pg.missing.contains(&other));
    assert!(
        store.leases.borrow().is_empty(),
        "the lease left with the head"
    );
}

/// A partial push of an object we hold (first chunk, not complete) keeps the unpushed ranges from our copy: a cold read
/// of it holds the push, the re-run after the store wake applies it with the kept ranges.
#[test]
fn a_cold_partial_push_keeps_the_local_ranges() {
    let (mut pg, mut store) = backfill_target(None);
    let x = obj("x");
    let (old, v) = (Eversion::new(4, 1), Eversion::new(5, 1));
    // our copy is at `old`, the missing item's `have`: the version the primary's copy_subset is based on
    // (spec replication.md 6.4), so the ranges the chunk does not carry may be kept from it
    put(&mut store, &pg, &x, b"abcdefgh", old);
    pg.info.last_update = v;
    pg.missing.add(x.clone(), v, old, false);
    pg.after_event(&store);
    pg.take_actions();
    let push = ReplMsg::Push(MOSDPGPush {
        pgid: pg.spg,
        map_epoch: 5,
        min_epoch: 5,
        from: primary_shard(&pg),
        pushes: vec![PushOp {
            soid: x.clone(),
            version: v,
            data: b"WXYZ".to_vec().into(),
            data_included: BTreeMap::from([(0, 4)]),
            recovery_info: ObjectRecoveryInfo {
                soid: x.clone(),
                version: v,
                size: 8,
                copy_subset: BTreeMap::from([(0, 4)]),
                object_exist: true,
                ..Default::default()
            },
            after_progress: ObjectRecoveryProgress {
                first: false,
                data_recovered_to: 4,
                ..Default::default()
            },
            ..Default::default()
        }],
        ..Default::default()
    });
    store.read_waits.set(1);
    deliver(&mut pg, &store, 1, push);
    assert!(persists(pg.take_actions()).is_empty(), "nothing applied");
    assert_eq!(pg.repops_held(), 1);
    assert_eq!(store.leases.borrow().len(), 1);

    assert!(pg.retry_repops(0, &store));
    for (i, (token, txn)) in persists(pg.take_actions()).into_iter().enumerate() {
        store.submit(pg.spg, &txn);
        pg.on_commit(i as u64 + 1, token, &store);
    }
    let temp: Vec<_> = store.pgs[&pg.spg]
        .objects
        .iter()
        .filter(|(h, _)| h.is_temp())
        .map(|(_, o)| o.data.clone())
        .collect();
    assert_eq!(
        temp,
        vec![b"WXYZefgh".to_vec()],
        "pushed bytes + the kept local range"
    );
    assert_eq!(pg.repops_held(), 0);
    assert!(store.leases.borrow().is_empty());
    assert!(pg.counters.errors.is_empty(), "{:?}", pg.counters.errors);
}

/// A partial push is applied only onto our copy at the version the primary's `copy_subset` is based on, the missing
/// item's `have` (spec replication.md 6.4): the kept ranges would otherwise carry another version's bytes and install
/// silent corruption. A copy at another version is refused like an absent one: nothing applied, no acknowledgement,
/// the missing item stays (fully dirty, so the next peering asks for a full push).
#[test]
fn a_partial_push_onto_a_copy_that_is_not_the_missing_items_have_is_refused() {
    let (mut pg, mut store) = backfill_target(None);
    let x = obj("wrong-base");
    let (have, other, v) = (
        Eversion::new(4, 1),
        Eversion::new(4, 3),
        Eversion::new(5, 1),
    );
    // our copy is at `other`, not at the version the primary computed its copy_subset against
    put(&mut store, &pg, &x, b"abcdefgh", other);
    pg.info.last_update = v;
    pg.missing.add(x.clone(), v, have, false);
    pg.after_event(&store);
    pg.take_actions();
    let push = ReplMsg::Push(MOSDPGPush {
        pgid: pg.spg,
        map_epoch: 5,
        min_epoch: 5,
        from: primary_shard(&pg),
        pushes: vec![PushOp {
            soid: x.clone(),
            version: v,
            data: b"WXYZ".to_vec().into(),
            data_included: BTreeMap::from([(0, 4)]),
            recovery_info: ObjectRecoveryInfo {
                soid: x.clone(),
                version: v,
                size: 8,
                copy_subset: BTreeMap::from([(0, 4)]),
                object_exist: true,
                ..Default::default()
            },
            after_progress: ObjectRecoveryProgress {
                first: false,
                data_recovered_to: 4,
                ..Default::default()
            },
            ..Default::default()
        }],
        ..Default::default()
    });
    deliver(&mut pg, &store, 1, push);
    let actions = pg.take_actions();
    assert!(
        !actions.iter().any(|a| matches!(a, Action::Send(s)
            if matches!(&s.body, Body::Repl(ReplMsg::PushReply(_))))),
        "the refused chunk is not acknowledged"
    );
    assert!(
        persists(actions).iter().all(|(_, txn)| txn
            .ops
            .iter()
            .all(|o| !matches!(o, StoreOp::RecoveryTxn { .. } | StoreOp::RemoveObject(_)))),
        "nothing of the chunk is applied"
    );
    assert!(pg.txn.is_empty(), "no pending ops for the object");
    assert!(pg.missing.contains(&x), "the item stays missing");
    assert_eq!(pg.missing.get(&x).unwrap().have, have, "have unchanged");
    let note = pg
        .notes
        .iter()
        .find(|n| n.contains("WARNING partial push"))
        .expect("a loud refusal line");
    assert!(
        note.contains("wrong-base")
            && note.contains(&format!("local copy at {other}"))
            && note.contains(&format!("expected base {have}")),
        "the line names the object and both versions: {note}"
    );
}

/// A final clone chunk whose SnapSet lacks the clone is mapped from the local head's SnapSet: a cold read of the head
/// holds the push, the re-run installs the mapper entry.
#[test]
fn a_cold_clone_push_maps_from_the_local_head() {
    let head = obj("snapped");
    let clone = Hobject::new(b"snapped", SnapId(5), 7, 1, b"");
    let v = Eversion::new(4, 1);
    let ss = replwire::SnapSet {
        seq: 5,
        clones: vec![SnapId(5)],
        clone_size: BTreeMap::from([(SnapId(5), 4)]),
        clone_snaps: BTreeMap::from([(SnapId(5), vec![SnapId(5)])]),
        ..Default::default()
    };
    let (mut pg, mut store) = backfill_target(None);
    pg.info.last_update = v;
    put(&mut store, &pg, &head, b"head", v);
    store
        .pgs
        .get_mut(&pg.spg)
        .unwrap()
        .objects
        .get_mut(&head)
        .unwrap()
        .xattrs
        .insert(b"snapset".to_vec(), denc::to_vec(&ss).unwrap());
    pg.missing.add(clone.clone(), v, Eversion::default(), false);
    pg.after_event(&store);
    pg.take_actions();
    let oi = ObjectInfo {
        soid: clone.clone(),
        version: v,
        size: 4,
        ..Default::default()
    };
    let push = ReplMsg::Push(MOSDPGPush {
        pgid: pg.spg,
        map_epoch: 5,
        min_epoch: 5,
        from: primary_shard(&pg),
        pushes: vec![PushOp {
            soid: clone.clone(),
            version: v,
            data: b"data".to_vec().into(),
            data_included: BTreeMap::from([(0, 4)]),
            attrset: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
            recovery_info: ObjectRecoveryInfo {
                soid: clone.clone(),
                version: v,
                size: 4,
                copy_subset: BTreeMap::from([(0, 4)]),
                ..Default::default()
            },
            after_progress: ObjectRecoveryProgress {
                first: false,
                data_complete: true,
                omap_complete: true,
                data_recovered_to: 4,
                ..Default::default()
            },
            ..Default::default()
        }],
        ..Default::default()
    });
    store.read_waits.set(1);
    deliver(&mut pg, &store, 1, push);
    assert!(persists(pg.take_actions()).is_empty(), "nothing applied");
    assert_eq!(pg.repops_held(), 1);
    assert!(pg.missing.contains(&clone));

    assert!(pg.retry_repops(0, &store));
    for (i, (token, txn)) in persists(pg.take_actions()).into_iter().enumerate() {
        store.submit(pg.spg, &txn);
        pg.on_commit(i as u64 + 1, token, &store);
    }
    assert_eq!(store.pgs[&pg.spg].snapmap.get(&clone), Some(vec![5]));
    assert!(!pg.missing.contains(&clone));
    assert!(store.leases.borrow().is_empty());
    assert!(pg.counters.errors.is_empty(), "{:?}", pg.counters.errors);
}

/// A backfill scan whose listing needs store loads is held (no digest, no revoke), then answered with the full digest.
#[test]
fn a_cold_scan_listing_is_held_then_answered() {
    let (mut pg, mut store) = backfill_target(None);
    for i in 0..3 {
        put(
            &mut store,
            &pg,
            &obj(&format!("o{i}")),
            b"d",
            Eversion::new(4, i + 1),
        );
    }
    pg.after_event(&store);
    pg.take_actions();
    let scan = ReplMsg::Scan(MOSDPGScan {
        pgid: pg.spg,
        map_epoch: 5,
        query_epoch: 5,
        op: MOSDPGScan::OP_GET_DIGEST,
        begin: Hobject::MIN(),
        end: Hobject::MAX(),
        from: primary_shard(&pg),
        digest: None,
    });
    let digests = |out: &[Action]| -> Vec<usize> {
        out.iter()
            .filter_map(|a| match a {
                Action::Send(s) => match &s.body {
                    Body::Repl(ReplMsg::Scan(m)) if m.op == MOSDPGScan::OP_DIGEST => {
                        m.digest.as_ref().map(Vec::len)
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect()
    };
    store.read_waits.set(1);
    deliver(&mut pg, &store, 1, scan);
    let out = pg.take_actions();
    assert!(digests(&out).is_empty(), "no digest yet");
    assert!(
        !out.iter().any(|a| matches!(a, Action::Send(s)
            if matches!(&s.body, Body::Repl(ReplMsg::BackfillReserve(_))))),
        "a cold listing is no list failure: the slot stays"
    );
    assert_eq!(pg.repops_held(), 1);
    assert_eq!(store.leases.borrow().len(), 1);

    assert!(pg.retry_repops(0, &store));
    assert_eq!(digests(&pg.take_actions()), vec![3]);
    assert_eq!(pg.repops_held(), 0);
    assert!(store.leases.borrow().is_empty());
    assert!(pg.counters.errors.is_empty(), "{:?}", pg.counters.errors);
}

/// An interval change ends the wait of a held pull: the message and its lease are dropped (the primary of the new
/// interval asks again), and a later store wake replays nothing.
#[test]
fn an_interval_change_drops_a_held_pull_and_its_lease() {
    let (mut pg, mut store) = backfill_target(None);
    let x = obj("x");
    let v = Eversion::new(4, 1);
    put(&mut store, &pg, &x, b"abcd", v);
    pg.info.last_update = v;
    pg.after_event(&store);
    pg.take_actions();
    store.read_waits.set(1);
    let m = pull(&pg, &x, v);
    deliver(&mut pg, &store, 1, m);
    assert_eq!(pg.repops_held(), 1);
    assert_eq!(store.leases.borrow().len(), 1);

    let intervals = pg.counters.intervals;
    let mut m = synth::SynthMap::new(pg.map.epoch() + 1)
        .with_pool(1, 2, 1, 1)
        .with_osd(0, 1)
        .with_osd(1, 1)
        .with_osd(2, 1);
    m.osds.get_mut(&pg.acting_primary).unwrap().up = false;
    pg.advance_map(0, m.into_handle(), &store);
    assert!(pg.counters.intervals > intervals, "a new interval");
    assert_eq!(pg.repops_held(), 0, "the held pull is dropped");
    assert!(store.leases.borrow().is_empty(), "its lease is released");
    assert!(
        !pg.retry_repops(0, &store),
        "a later store wake replays nothing"
    );
    assert!(pushes_sent(&pg.take_actions()).is_empty(), "never answered");
}
