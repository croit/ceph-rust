// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Client-blocked object recovery at the PG (spec replication.md 6.7): the object a blocked read or write waits for
//! starts its recovery at once, on the ordinary recovery backend but outside the PG's background round, its gates and
//! its reservation exchange. Frozen time, no sleeps: every step is a call.
use crate::held::Probe;
use crate::pg::{ASt, PSt, Pending, St};
use crate::types::ps;
use crate::*;
use denc::types::{Eversion, Hobject, PgT, ShardId, SnapId, SpgT};
use pgwire::{LogEntry, LogOp, PgInfo, state};
use replwire::{
    MOSDPGPull, MOSDPGPush, MOSDPGPushReply, ObjectRecoveryInfo, ObjectRecoveryProgress, PullOp,
    PushOp, PushReplyOp,
};
use std::collections::BTreeMap;
use std::sync::Arc;

fn test_spg() -> SpgT {
    SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId::NO_SHARD,
    }
}

fn obj(name: &str) -> Hobject {
    Hobject::new(name.as_bytes(), SnapId::NOSNAP, 0, 1, b"")
}

fn version() -> Eversion {
    Eversion::new(4, 1)
}

/// Active primary of a size-3 pool (osd.0 leads, osd.1/osd.2 in the recovery set) with every peer's info known and
/// current, as after an activation. `norecover` holds the background round without holding a direct start.
fn primary(active: ASt, norecover: bool) -> (Pg, MemStore) {
    let spg = test_spg();
    let mut map = synth::SynthMap::new(5).with_pool(1, 3, 2, 1);
    for osd in 0..3 {
        map = map.with_osd(osd, 1);
    }
    map.up_override.insert(spg.pgid, vec![0, 1, 2]);
    map.rb.norecover = norecover;
    let mut pg = Pg::blank(
        Arc::new(Config::new(0)),
        spg,
        map.into_handle(),
        PgInfo::new(spg),
    );
    pg.acting = vec![0, 1, 2];
    pg.up = pg.acting.clone();
    pg.acting_primary = 0;
    pg.up_primary = 0;
    pg.prim.acting_recovery_backfill = [pg.me, ps(1), ps(2)].into_iter().collect();
    for osd in [1, 2] {
        pg.prim.peer_info.insert(
            ps(osd),
            PgInfo {
                last_backfill: Hobject::MAX(),
                last_update: version(),
                last_complete: version(),
                ..PgInfo::new(spg)
            },
        );
    }
    pg.st = St::Primary(PSt::Active(active));
    pg.state = state::ACTIVE | state::PEERED;
    let mut store = MemStore::new();
    store.submit(
        spg,
        &StoreTxn {
            ops: vec![StoreOp::CreatePg],
        },
    );
    (pg, store)
}

/// A replica that holds `oid` in its store and is peered (no reservation).
fn replica(oid: &Hobject) -> (Pg, MemStore) {
    let spg = test_spg();
    let mut map = synth::SynthMap::new(5).with_pool(1, 3, 2, 1);
    for osd in 0..3 {
        map = map.with_osd(osd, 1);
    }
    map.up_override.insert(spg.pgid, vec![0, 1, 2]);
    let mut pg = Pg::blank(
        Arc::new(Config::new(0)),
        spg,
        map.into_handle(),
        PgInfo::new(spg),
    );
    pg.acting = vec![0, 1, 2];
    pg.up = pg.acting.clone();
    pg.acting_primary = 0;
    pg.up_primary = 0;
    pg.st = St::ReplicaActive;
    pg.state = state::ACTIVE | state::PEERED;
    let mut store = MemStore::new();
    store.submit(
        spg,
        &StoreTxn {
            ops: vec![StoreOp::CreatePg],
        },
    );
    put_object(&mut store, spg, oid);
    (pg, store)
}

/// `oid` at `version()`, 32 bytes, in the store: what recovery reads and pushes.
fn put_object(store: &mut MemStore, spg: SpgT, oid: &Hobject) {
    put_object_at(store, spg, oid, version(), 0x5a);
}

/// `oid` at `v`, 32 bytes of `byte`, in the store (an old copy a target still holds).
fn put_object_at(store: &mut MemStore, spg: SpgT, oid: &Hobject, v: Eversion, byte: u8) {
    let mut oi = replwire::ObjectInfo::new(oid.clone());
    oi.version = v;
    oi.size = 32;
    store.pgs.get_mut(&spg).unwrap().objects.insert(
        oid.clone(),
        MemObj {
            data: vec![byte; 32],
            xattrs: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
            ..Default::default()
        },
    );
}

/// One message the PG sent: target OSD, messenger priority, body. The target is the envelope (`Action::Send::to`):
/// a replicated recovery message carries only its shard (`pgid.shard`, NO_SHARD for every peer) and `from` = the
/// sender, so the peer it goes to is not in the body.
type Sent = (i32, u16, replwire::ReplMsg);

/// Every message the PG sent, draining its actions.
fn sends(pg: &mut Pg) -> Vec<Sent> {
    sends_with_tids(pg)
        .into_iter()
        .map(|(_, sent)| sent)
        .collect()
}

fn sends_with_tids(pg: &mut Pg) -> Vec<(u64, Sent)> {
    let mut wire = Vec::new();
    for a in pg.take_actions() {
        match a {
            Action::Send(s) => {
                if let Body::Repl(m) = s.body {
                    wire.push((s.tid, (s.to, s.prio, m)));
                }
            }
            other => pg.out.push(other),
        }
    }
    wire
}

fn pulls(wire: &[Sent]) -> Vec<(i32, u16, &MOSDPGPull)> {
    wire.iter()
        .filter_map(|(to, prio, m)| match m {
            replwire::ReplMsg::Pull(x) => Some((*to, *prio, x)),
            _ => None,
        })
        .collect()
}

fn pushes(wire: &[Sent]) -> Vec<(i32, u16, &MOSDPGPush)> {
    wire.iter()
        .filter_map(|(to, prio, m)| match m {
            replwire::ReplMsg::Push(x) => Some((*to, *prio, x)),
            _ => None,
        })
        .collect()
}

/// No reservation exchange for the PG: neither a recovery nor a backfill reserve request / grant / release.
fn reservations(wire: &[Sent]) -> usize {
    wire.iter()
        .filter(|(_, _, m)| {
            matches!(
                m,
                replwire::ReplMsg::RecoveryReserve(_) | replwire::ReplMsg::BackfillReserve(_)
            )
        })
        .count()
}

/// Apply recovery transactions and their one-time metadata follow-up. Network sends remain queued for the test
/// to deliver explicitly. A commit chain beyond those two stages is a bug, not something to wait for indefinitely.
fn commit(pg: &mut Pg, store: &mut MemStore) {
    let mut other = Vec::new();
    for stage in ["recovery apply", "PG metadata initialization"] {
        let mut queued = Vec::new();
        for a in pg.take_actions() {
            match a {
                Action::Persist { token, txn, .. } => queued.push((token, txn)),
                a => other.push(a),
            }
        }
        if queued.is_empty() {
            pg.out.extend(other);
            return;
        }
        let now = pg.now;
        for (token, txn) in queued {
            store.submit(pg.spg, &txn);
            pg.on_commit(now, token, &*store);
        }
        assert!(
            pg.refuse.is_none(),
            "PG refused during {stage}: {:?}",
            pg.refuse
        );
    }
    assert!(
        !pg.out.iter().any(|a| matches!(a, Action::Persist { .. })),
        "commit chain did not quiesce after recovery and metadata initialization: {:?}",
        pg.out
    );
    pg.out.extend(other);
}

/// The single-chunk answer of a source that holds `oid` at `version()`.
fn pull_answer(oid: &Hobject) -> PushOp {
    let mut oi = replwire::ObjectInfo::new(oid.clone());
    oi.version = version();
    oi.size = 32;
    PushOp {
        soid: oid.clone(),
        version: version(),
        data: vec![0x5a; 32].into(),
        data_included: BTreeMap::from([(0u64, 32u64)]),
        attrset: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
        recovery_info: ObjectRecoveryInfo {
            soid: oid.clone(),
            version: version(),
            size: 32,
            copy_subset: BTreeMap::from([(0u64, 32u64)]),
            oi,
            ..Default::default()
        },
        after_progress: ObjectRecoveryProgress {
            data_complete: true,
            omap_complete: true,
            data_recovered_to: 32,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// A client read blocked on a damaged object (`Pg::local_damage` put it in our missing set) pulls it at once, at
/// HIGH, with no reservation while the background round is held (`norecover`, no budget): the read's object is back
/// although background recovery never progressed.
#[test]
fn blocked_read_pulls_its_object_at_once_without_a_reservation() {
    let (mut pg, mut store) = primary(ASt::Clean, true);
    pg.rec.cap = 0; // no osd_recovery_max_active admission
    let oid = obj("x");
    pg.missing
        .add(oid.clone(), version(), Eversion::default(), false);
    // background work: another missing object the held round may not start either
    let other = obj("y");
    pg.missing
        .add(other.clone(), version(), Eversion::default(), false);
    pg.take_actions();
    pg.start_object_recovery(&store, &oid);
    let mut wire = sends(&mut pg);
    let p = pulls(&wire);
    assert_eq!(p.len(), 1, "the blocked object's pull, and only that one");
    assert_eq!(p[0].2.pulls[0].soid, oid);
    assert_eq!(p[0].1, pgwire::msgs::PRIO_HIGH, "the direct batch is HIGH");
    assert_eq!(p[0].0, 1, "sent to the first known holder");
    assert_eq!(
        pg.st,
        St::Primary(PSt::Active(ASt::Clean)),
        "no recovery substate is entered"
    );
    assert_eq!(pg.rec.pulls.len(), 1, "one per-object entry");
    // the background round starts nothing: norecover holds it and its budget is 0
    pg.recovery_step(&store);
    let bg = sends(&mut pg);
    assert!(bg.is_empty(), "background recovery stayed held: {bg:?}");
    // the replica answers; the object is readable before any background round ran
    let from = ps(p[0].0);
    pg.on_push(
        from.osd,
        7,
        pgwire::msgs::PRIO_HIGH,
        MOSDPGPush {
            pgid: pg.spg,
            map_epoch: pg.map.epoch(),
            min_epoch: pg.last_peering_reset,
            from,
            pushes: vec![pull_answer(&oid)],
            ..Default::default()
        },
        &store,
        &mut Probe::default(),
    );
    wire.extend(sends(&mut pg));
    assert_eq!(reservations(&wire), 0, "no reservation message for the PG");
    commit(&mut pg, &mut store);
    assert!(!pg.read_blocked(&oid), "the blocked read is served");
    assert!(pg.read_blocked(&other), "the held object still waits");
    assert_eq!(store.objects(pg.spg)[&oid].data, vec![0x5a; 32]);
    assert!(pg.rec.direct.is_empty(), "the local-only attempt finished");
    assert_eq!(pg.rec_inflight(), 0);
    assert!(
        pulls(&sends(&mut pg)).is_empty(),
        "no pull is reissued after commit"
    );
}

/// A write-ordered request blocked by an object a peer misses pushes it at once, at HIGH, and the write may run as
/// soon as the replica acknowledged the last chunk.
#[test]
fn blocked_write_pushes_to_the_missing_replica_at_once() {
    let (mut pg, mut store) = primary(ASt::Clean, true);
    pg.rec.cap = 0;
    let oid = obj("w");
    put_object(&mut store, pg.spg, &oid);
    pg.prim
        .peer_missing
        .entry(ps(1))
        .or_insert_with(|| MissingSet::new(true))
        .add(oid.clone(), version(), Eversion::default(), false);
    assert!(
        pg.obj_degraded(&oid),
        "the write waits for the missing copy"
    );
    pg.take_actions();
    pg.start_object_recovery(&store, &oid);
    let wire = sends(&mut pg);
    let p = pushes(&wire);
    assert_eq!(p.len(), 1, "one push message to the peer that misses it");
    assert_eq!(p[0].2.pushes[0].soid, oid);
    assert_eq!(p[0].0, 1, "sent to the peer that misses it");
    assert_eq!(p[0].1, pgwire::msgs::PRIO_HIGH, "the direct batch is HIGH");
    assert_eq!(
        pg.st,
        St::Primary(PSt::Active(ASt::Clean)),
        "no recovery substate is entered"
    );
    assert_eq!(reservations(&wire), 0, "no reservation message for the PG");
    assert!(pg.rec.pushes.contains_key(&(oid.clone(), 1)));
    // the replica acknowledged the chunk: the object is recovered there and the write's gate opens
    pg.on_push_reply(
        1,
        pg.rec.pushes[&(oid.clone(), 1)].tid.unwrap(),
        pgwire::msgs::PRIO_HIGH,
        MOSDPGPushReply {
            pgid: pg.spg,
            map_epoch: pg.map.epoch(),
            replies: vec![PushReplyOp { soid: oid.clone() }],
            cost: 0,
            from: ps(1),
            min_epoch: pg.last_peering_reset,
        },
        &store,
    );
    assert!(pg.rec.pushes.is_empty(), "the push completed");
    assert!(!pg.obj_degraded(&oid), "the blocked write is served");
}

/// TWO clients on the same object: the second one attaches to the one per-object attempt, exactly one Pull goes out.
#[test]
fn two_blocked_clients_share_one_pull() {
    let (mut pg, store) = primary(ASt::Clean, true);
    let oid = obj("x");
    pg.missing
        .add(oid.clone(), version(), Eversion::default(), false);
    pg.take_actions();
    pg.start_object_recovery(&store, &oid);
    pg.start_object_recovery(&store, &oid);
    let wire = sends(&mut pg);
    assert_eq!(pulls(&wire).len(), 1, "exactly one Pull: {wire:?}");
    assert_eq!(pg.rec.pulls.len(), 1);
}

/// A replica serves a Pull although no reservation was ever held for the PG (spec replication.md 6.7 rule 3): no
/// GRANT, no RepRecovering, and the answer echoes the request's priority.
#[test]
fn a_replica_serves_a_pull_without_a_reservation() {
    let oid = obj("s");
    let (mut pg, store) = replica(&oid);
    assert_eq!(pg.rep_res, RepRes::NotRecovering, "no reservation held");
    pg.take_actions();
    let served = pg.on_pull(
        0,
        9,
        pgwire::msgs::PRIO_HIGH,
        MOSDPGPull {
            pgid: pg.spg,
            map_epoch: pg.map.epoch(),
            pulls: vec![PullOp {
                soid: oid.clone(),
                recovery_info: ObjectRecoveryInfo {
                    soid: oid.clone(),
                    version: version(),
                    size: u64::MAX,
                    copy_subset: BTreeMap::from([(0u64, u64::MAX)]),
                    ..Default::default()
                },
                recovery_progress: ObjectRecoveryProgress {
                    first: true,
                    ..Default::default()
                },
            }],
            cost: 0,
            from: ps(0),
            min_epoch: pg.last_peering_reset,
        },
        &store,
        &mut Probe::default(),
    );
    assert!(served.is_none(), "the pull was answered, nothing waits");
    let wire = sends(&mut pg);
    let p = pushes(&wire);
    assert_eq!(p.len(), 1, "the object is answered with a push: {wire:?}");
    assert_eq!(p[0].2.pushes[0].soid, oid);
    assert_eq!(p[0].0, 0, "the answer goes to the puller");
    assert_eq!(
        p[0].1,
        pgwire::msgs::PRIO_HIGH,
        "the answer echoes the request's priority"
    );
    assert_eq!(reservations(&wire), 0, "no reservation exchange");
    assert_eq!(pg.rep_res, RepRes::NotRecovering);
}

/// A zero-version answer invalidates that source for the object: the entry and the accounting go, no replacement Pull
/// is sent from the failure handler, and the next attempt takes the other known source.
#[test]
fn a_blank_pull_answer_invalidates_that_source() {
    let (mut pg, store) = primary(ASt::Clean, true);
    let oid = obj("x");
    pg.missing
        .add(oid.clone(), version(), Eversion::default(), false);
    pg.take_actions();
    pg.start_object_recovery(&store, &oid);
    let first = {
        let wire = sends(&mut pg);
        let p = pulls(&wire);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].0, 1, "first source in acting order");
        ps(p[0].0)
    };
    // the source cannot read its copy: a blank answer (zero version), spec replication.md 6.7 rules 8, 10
    pg.on_push(
        first.osd,
        11,
        pgwire::msgs::PRIO_HIGH,
        MOSDPGPush {
            pgid: pg.spg,
            map_epoch: pg.map.epoch(),
            min_epoch: pg.last_peering_reset,
            from: first,
            pushes: vec![PushOp {
                soid: oid.clone(),
                ..Default::default()
            }],
            ..Default::default()
        },
        &store,
        &mut Probe::default(),
    );
    assert!(
        pg.rec.failed_sources.contains(&(first.osd, oid.clone())),
        "the source is out for this object"
    );
    assert!(
        !pg.rec.pulls.contains_key(&oid),
        "the attempt's entry is gone"
    );
    let wire = sends(&mut pg);
    assert!(
        pulls(&wire).is_empty(),
        "the failure handler sends no replacement pull: {wire:?}"
    );
    // the next attempt picks the other known source
    pg.start_object_recovery(&store, &oid);
    let wire = sends(&mut pg);
    let p = pulls(&wire);
    assert_eq!(p.len(), 1);
    assert_eq!(
        p[0].0, 2,
        "a source that answered blank is out for this object (replication 6.7 rule 10)"
    );
    assert_eq!(p[0].1, pgwire::msgs::PRIO_HIGH);
}

/// An unfound object: no location can supply it, so a blocked client starts no speculative recovery.
#[test]
fn an_unfound_object_starts_nothing() {
    let (mut pg, store) = primary(ASt::Clean, true);
    let oid = obj("x");
    pg.missing
        .add(oid.clone(), version(), Eversion::default(), false);
    for osd in [1, 2] {
        pg.prim
            .peer_missing
            .entry(ps(osd))
            .or_insert_with(|| MissingSet::new(true))
            .add(oid.clone(), version(), Eversion::default(), false);
    }
    assert!(pg.obj_unfound(&oid, version()), "no source holds it");
    pg.take_actions();
    pg.start_object_recovery(&store, &oid);
    pg.start_object_recovery(&store, &oid);
    let wire = sends(&mut pg);
    assert!(wire.is_empty(), "no speculative recovery: {wire:?}");
    assert!(pg.rec.pulls.is_empty() && pg.rec.pushes.is_empty());
}

/// A direct push whose store reads are cold keeps the object's intent across the store wake. The wake must not
/// redirect it through background recovery admission (the background round is held throughout).
#[test]
fn a_cold_client_push_resumes_without_background_admission() {
    let (mut pg, mut store) = primary(ASt::Clean, true);
    pg.rec.cap = 0;
    let oid = obj("cold-direct");
    put_object(&mut store, pg.spg, &oid);
    pg.prim
        .peer_missing
        .entry(ps(1))
        .or_insert_with(|| MissingSet::new(true))
        .add(oid.clone(), version(), Eversion::default(), false);
    pg.take_actions();
    store.read_waits.set(1);
    pg.start_object_recovery(&store, &oid);
    pg.rd_settle(&store);
    assert!(
        pushes(&sends(&mut pg)).is_empty(),
        "cold reads send nothing"
    );
    assert!(pg.rec.pushes.is_empty());
    assert!(
        pg.store_wait(),
        "the direct attempt waits for its store loads"
    );
    assert_eq!(store.leases.borrow().len(), 1);
    assert!(pg.missing.is_empty(), "a cold page is not local damage");

    let now = pg.now;
    assert!(
        pg.retry_repops(now, &store),
        "the store wake resumes the direct attempt"
    );
    let wire = sends(&mut pg);
    let sent = pushes(&wire);
    assert_eq!(sent.len(), 1, "only the blocked object's push starts");
    assert_eq!(sent[0].0, 1);
    assert_eq!(sent[0].1, pgwire::msgs::PRIO_HIGH);
    assert_eq!(sent[0].2.pushes[0].soid, oid);
    assert_eq!(reservations(&wire), 0);
    assert_eq!(pg.st, St::Primary(PSt::Active(ASt::Clean)));
    assert!(
        !pg.store_wait(),
        "the completed read releases the store wait"
    );
    assert!(store.leases.borrow().is_empty());
    assert!(pg.counters.errors.is_empty());
}

/// Recovering a clone needs the primary's head SnapSet. A direct request for the clone starts that missing head
/// even though the blocked object's own pull cannot yet be built.
#[test]
fn a_client_blocked_clone_starts_its_missing_head_first() {
    let (mut pg, store) = primary(ASt::Clean, true);
    pg.rec.cap = 0;
    let head = obj("snap-family");
    let mut clone = head.clone();
    clone.snap = SnapId(1);
    for oid in [&head, &clone] {
        pg.missing
            .add(oid.clone(), version(), Eversion::default(), false);
    }
    pg.take_actions();
    pg.start_object_recovery(&store, &clone);
    let wire = sends(&mut pg);
    let sent = pulls(&wire);
    assert_eq!(
        sent.len(),
        1,
        "the head must be installed before the clone can be pulled"
    );
    assert_eq!(sent[0].2.pulls[0].soid, head);
    assert_eq!(sent[0].1, pgwire::msgs::PRIO_HIGH);
    assert_eq!(reservations(&wire), 0);
    assert!(pg.rec.pulls.contains_key(&head));
    assert!(!pg.rec.pulls.contains_key(&clone));
}

#[test]
fn direct_pull_survives_background_pause_and_shares_its_accounting() {
    let (mut pg, store) = primary(ASt::Recovering, true);
    let oid = obj("direct");
    pg.missing
        .add(oid.clone(), version(), Eversion::default(), false);
    pg.start_object_recovery(&store, &oid);
    assert_eq!(pg.rec_inflight(), 1);
    pg.after_event(&store); // norecover releases the background round
    assert!(pg.rec.pulls.contains_key(&oid));
    assert_eq!(pg.rec_inflight(), 1);
    pg.start_object_recovery(&store, &oid);
    assert_eq!(
        pulls(&sends(&mut pg)).len(),
        1,
        "no duplicate after cancellation"
    );
}

#[test]
fn client_joins_a_background_pull_without_promoting_or_duplicating_it() {
    let (mut pg, store) = primary(ASt::Recovering, false);
    let oid = obj("background");
    pg.missing
        .add(oid.clone(), version(), Eversion::default(), false);
    pg.rec.cap = 1;
    pg.rec.burst = 1;
    pg.recovery_step(&store);
    let wire = sends(&mut pg);
    assert_eq!(pulls(&wire).len(), 1);
    assert_eq!(pulls(&wire)[0].1, pg.recovery_message_priority());
    pg.start_object_recovery(&store, &oid);
    assert!(pulls(&sends(&mut pg)).is_empty());
    assert_eq!(pg.rec_inflight(), 1);
}

#[test]
fn direct_pull_installs_before_onward_push_even_with_background_held() {
    let (mut pg, mut store) = primary(ASt::Clean, true);
    pg.rec.cap = 0;
    let oid = obj("onward");
    pg.missing
        .add(oid.clone(), version(), Eversion::default(), false);
    pg.prim
        .peer_missing
        .entry(ps(2))
        .or_insert_with(|| MissingSet::new(true))
        .add(oid.clone(), version(), Eversion::default(), false);
    pg.start_object_recovery(&store, &oid);
    let wire = sends(&mut pg);
    assert_eq!(pulls(&wire)[0].0, 1);
    pg.on_push(
        1,
        7,
        pgwire::msgs::PRIO_HIGH,
        MOSDPGPush {
            pgid: pg.spg,
            map_epoch: pg.map.epoch(),
            min_epoch: pg.last_peering_reset,
            from: ps(1),
            pushes: vec![pull_answer(&oid)],
            ..Default::default()
        },
        &store,
        &mut Probe::default(),
    );
    pg.after_event(&store);
    assert!(
        pushes(&sends(&mut pg)).is_empty(),
        "no push before local apply"
    );
    commit(&mut pg, &mut store);
    assert_eq!(store.objects(pg.spg)[&oid].data, vec![0x5a; 32]);
    let wire = sends(&mut pg);
    let p = pushes(&wire);
    assert_eq!(p.len(), 1, "onward work bypasses the held background round");
    assert_eq!(p[0].0, 2);
    assert_eq!(p[0].1, pgwire::msgs::PRIO_HIGH);
    assert!(
        pulls(&wire).is_empty(),
        "the installed object is not pulled again"
    );
    pg.after_event(&store);
    let repeated = sends(&mut pg);
    assert!(
        pulls(&repeated).is_empty() && pushes(&repeated).is_empty(),
        "the onward push waits for its ack without starting another stream: {repeated:?}"
    );
    assert!(
        pg.obj_degraded(&oid),
        "writes still wait for the replica ack"
    );
    assert!(
        !store.pgs[&pg.spg].p.missing.missing.contains_key(&oid),
        "own missing removal is durable with the data"
    );
}

#[test]
fn interval_change_cancels_a_direct_pull_and_its_accounting() {
    let (mut pg, store) = primary(ASt::Clean, true);
    let oid = obj("old-interval");
    pg.missing
        .add(oid.clone(), version(), Eversion::default(), false);
    pg.start_object_recovery(&store, &oid);
    assert_eq!(pg.rec_inflight(), 1);
    let mut map = synth::SynthMap::new(6).with_pool(1, 3, 2, 1);
    for osd in 0..3 {
        map = map.with_osd(osd, 1);
    }
    map.up_override.insert(pg.spg.pgid, vec![1, 0, 2]);
    pg.advance_map(pg.now, map.into_handle(), &store);
    assert!(pg.rec.pulls.is_empty());
    assert_eq!(pg.rec_inflight(), 0);
}

#[test]
fn replicated_backfill_counts_its_shared_push_entry_once() {
    let (mut pg, mut store) = primary(ASt::Backfilling, true);
    let oid = obj("shared-backfill");
    put_object(&mut store, pg.spg, &oid);
    pg.prim
        .peer_missing
        .entry(ps(1))
        .or_insert_with(|| MissingSet::new(true))
        .add(oid.clone(), version(), Eversion::default(), false);
    pg.start_object_recovery(&store, &oid);
    // A replicated backfill transfer has both the recovery backend entry and a frontier marker.
    pg.bf.targets.insert(
        ps(1),
        crate::backfill::Bf {
            phase: crate::backfill::BfPhase::Pushing,
            cursor: oid.clone(),
            batch_end: Hobject::MAX(),
            batch_max: None,
            todo: Default::default(),
            pushing: [oid].into_iter().collect(),
            preparing: None,
            digest: None,
        },
    );
    assert_eq!(pg.rec.pushes.len(), 1);
    assert_eq!(
        pg.rec_inflight(),
        1,
        "the frontier marker is not a second transfer"
    );
}

/// Housekeeping at process time zero must reach a fixed point even before a wall-clock anchor is available.
/// This is the frozen-clock condition used by the direct recovery tests; moving the clock would hide the loop.
#[test]
fn frozen_zero_time_commits_do_not_repeat_unset_scrub_stamp_writes() {
    let (mut pg, mut store) = primary(ASt::Clean, true);
    assert_eq!(pg.now, 0);
    assert_eq!(pg.cfg.wall_base_ns, 0);
    pg.after_event(&store);
    commit(&mut pg, &mut store);
    assert_eq!(
        pg.info.history.last_scrub_stamp,
        denc::types::UTime::default()
    );
    assert_eq!(
        pg.info.history.last_deep_scrub_stamp,
        denc::types::UTime::default()
    );
    assert!(!pg.info_dirty);
    pg.after_event(&store);
    assert!(
        !pg.out.iter().any(|a| matches!(a, Action::Persist { .. })),
        "unchanged housekeeping must not queue another commit: {:?}",
        pg.out
    );

    // A real stamp still initializes normally once time is available, and repeated callbacks at that time settle.
    pg.now = crate::types::SEC;
    pg.after_event(&store);
    commit(&mut pg, &mut store);
    let stamp = denc::types::UTime { sec: 1, nsec: 0 };
    assert_eq!(pg.info.history.last_scrub_stamp, stamp);
    assert_eq!(pg.info.history.last_deep_scrub_stamp, stamp);
    assert_eq!(store.pgs[&pg.spg].p.info.history.last_scrub_stamp, stamp);
    pg.after_event(&store);
    assert!(
        !pg.out.iter().any(|a| matches!(a, Action::Persist { .. })),
        "initialized stamps must not be persisted repeatedly: {:?}",
        pg.out
    );
}

/// The refusal is an actual corrupt-base read, not a reservation gate. The old unconditional REVOKE both
/// cancelled WaitRecovery/WaitBackfill and sent an unspecified event to classic primaries without a grant.
#[test]
fn direct_push_refusal_preserves_ungranted_reservations_and_classic_wire() {
    for known_primary in [false, true] {
        for res in [
            RepRes::NotRecovering,
            RepRes::WaitRecovery,
            RepRes::WaitBackfill,
            RepRes::Recovering { backfill: false },
            RepRes::Recovering { backfill: true },
        ] {
            let oid = obj("refusal-reservation");
            let (mut target, mut store) = replica(&oid);
            target.me = ps(1);
            target.rep_res = res;
            target.bf_space = 123;
            if known_primary {
                target.nv_peers = Arc::new([0].into_iter().collect());
            }
            store
                .pgs
                .get_mut(&target.spg)
                .unwrap()
                .objects
                .get_mut(&oid)
                .unwrap()
                .xattrs
                .insert(b"_".to_vec(), vec![0xff]);
            let mut op = pull_answer(&oid);
            op.recovery_info.object_exist = true;
            // a genuine partial push: the kept half must come from the (corrupt) local copy
            op.recovery_info.copy_subset = BTreeMap::from([(0u64, 16u64)]);
            op.data = vec![0x5a; 16].into();
            op.data_included = BTreeMap::from([(0u64, 16u64)]);
            op.after_progress.data_complete = false; // needs the corrupt base for the kept ranges
            op.after_progress.data_recovered_to = 16;
            target.on_push(
                0,
                77,
                pgwire::msgs::PRIO_HIGH,
                MOSDPGPush {
                    pgid: target.spg,
                    map_epoch: 5,
                    min_epoch: target.last_peering_reset,
                    from: ps(0),
                    pushes: vec![op],
                    ..Default::default()
                },
                &store,
                &mut Probe::default(),
            );
            commit(&mut target, &mut store);
            let wire = sends_with_tids(&mut target);
            let withdraw = !known_primary && matches!(res, RepRes::Recovering { .. });
            assert_eq!(
                target.rep_res,
                if withdraw { RepRes::NotRecovering } else { res }
            );
            assert_eq!(target.bf_space, if withdraw { 0 } else { 123 });
            assert_eq!(wire.len(), usize::from(known_primary || withdraw));
            if known_primary {
                assert!(
                    matches!(&wire[0], (77, (0, _, replwire::ReplMsg::PushReply(m))) if m.replies.is_empty())
                );
            } else if withdraw {
                match (&wire[0].1.2, res) {
                    (
                        replwire::ReplMsg::RecoveryReserve(m),
                        RepRes::Recovering { backfill: false },
                    ) => assert_eq!(m.ty, replwire::MRecoveryReserve::REVOKE),
                    (
                        replwire::ReplMsg::BackfillReserve(m),
                        RepRes::Recovering { backfill: true },
                    ) => assert_eq!(m.ty, replwire::MBackfillReserve::REVOKE),
                    other => panic!("wrong withdrawal family: {other:?}"),
                }
            }
            let released = target.out.iter().any(|a| {
                matches!(
                    a,
                    Action::Resv(ResvAction {
                        op: SlotOp::Release,
                        ..
                    })
                )
            });
            assert_eq!(released, withdraw);
            // In particular the queued request must still produce its promised GRANT, without a new REQUEST.
            if matches!(res, RepRes::WaitRecovery | RepRes::WaitBackfill) {
                let backfill = res == RepRes::WaitBackfill;
                target.remote_reserved(0, backfill);
                assert_eq!(target.rep_res, RepRes::Recovering { backfill });
                let grants = sends(&mut target);
                assert_eq!(grants.len(), 1);
                assert!(
                    matches!(&grants[0].2, replwire::ReplMsg::RecoveryReserve(m) if !backfill && m.ty == replwire::MRecoveryReserve::GRANT)
                        || matches!(&grants[0].2, replwire::ReplMsg::BackfillReserve(m) if backfill && m.ty == replwire::MBackfillReserve::GRANT)
                );
            }
        }
    }
}

/// Exercise the full refusal and replacement exchange while a recovery reservation is still queued. Neither side
/// may cancel that exchange or lose its eventual GRANT. Old stream/chunk replies must not advance the replacement.
#[test]
fn refused_direct_push_restarts_without_cancelling_a_queued_reservation() {
    let (mut pg, mut store) = primary(ASt::WaitRemoteRecoveryReserved, false);
    let oid = obj("refused-direct");
    put_object(&mut store, pg.spg, &oid);
    Arc::make_mut(&mut pg.cfg).recovery_max_chunk = 8;
    pg.nv_peers = Arc::new([1].into_iter().collect());
    pg.rec.reserve_cur = Some(1);
    pg.prim
        .peer_missing
        .entry(ps(1))
        .or_insert_with(|| MissingSet::new(true))
        .add(oid.clone(), version(), Eversion::new(3, 1), false);
    let (mut target, mut target_store) = replica(&oid);
    target.me = ps(1);
    target.nv_peers = Arc::new([0].into_iter().collect());
    target.rep_res = RepRes::WaitRecovery;
    target_store
        .pgs
        .get_mut(&target.spg)
        .unwrap()
        .objects
        .get_mut(&oid)
        .unwrap()
        .xattrs
        .insert(b"_".to_vec(), vec![0xff]);
    target
        .missing
        .add(oid.clone(), version(), Eversion::new(3, 1), false);
    pg.start_object_recovery(&store, &oid);
    let first = sends_with_tids(&mut pg).pop().unwrap();
    let (old_tid, (_, prio, replwire::ReplMsg::Push(mut first))) = first else {
        panic!("expected push")
    };
    // a classic sender's partial chunk (its `copy_subset` leaves the rest to our copy): the corrupt base refuses it
    let op = &mut first.pushes[0];
    assert!(op.recovery_info.object_exist);
    op.recovery_info.copy_subset = BTreeMap::from([(0u64, 16u64)]);
    op.data = vec![0x5a; 16].into();
    op.data_included = BTreeMap::from([(0u64, 16u64)]);
    op.after_progress.data_complete = false;
    op.after_progress.data_recovered_to = 16;
    target.on_push(
        0,
        old_tid,
        prio,
        first,
        &target_store,
        &mut Probe::default(),
    );
    commit(&mut target, &mut target_store);
    let (tid, (_, prio, replwire::ReplMsg::PushReply(nack))) =
        sends_with_tids(&mut target).pop().unwrap()
    else {
        panic!("expected refusal")
    };
    assert_eq!(tid, old_tid);
    assert!(nack.replies.is_empty());
    pg.on_push_reply(1, tid, prio, nack, &store);
    assert!(pg.rec.pushes.is_empty());
    assert!(pg.rec.cont_due.is_empty());
    assert_eq!(pg.rec.reserve_cur, Some(1));
    assert!(!pg.rec.slot_lost);
    assert_eq!(target.rep_res, RepRes::WaitRecovery);
    assert!(pg.rec.direct.contains_key(&oid));
    pg.direct_recovery_step(&store);
    let mut previous_tid = old_tid;
    for chunk in 0..4 {
        let wire = sends_with_tids(&mut pg);
        assert_eq!(wire.len(), 1);
        let (tid, (_, prio, replwire::ReplMsg::Push(m))) = wire.into_iter().next().unwrap() else {
            panic!("expected push chunk")
        };
        assert_ne!(tid, previous_tid);
        assert_eq!(prio, pgwire::msgs::PRIO_HIGH);
        let op = &m.pushes[0];
        assert!(!op.recovery_info.object_exist);
        assert_eq!(op.before_progress.first, chunk == 0);
        assert_eq!(op.data_included.keys().next(), Some(&(chunk * 8)));
        // An old positive ack at the SAME interval (including while the final chunk awaits commit) used to
        // match by object alone: it advanced a chunk or falsely cleared missing and unblocked writes.
        let stale = MOSDPGPushReply {
            pgid: pg.spg,
            map_epoch: 5,
            min_epoch: pg.last_peering_reset,
            from: ps(1),
            replies: vec![PushReplyOp { soid: oid.clone() }],
            ..Default::default()
        };
        pg.on_push_reply(1, previous_tid, prio, stale.clone(), &store);
        pg.on_push_reply(
            1,
            old_tid,
            prio,
            MOSDPGPushReply {
                replies: vec![],
                ..stale.clone()
            },
            &store,
        );
        assert_eq!(pg.rec.pushes[&(oid.clone(), 1)].tid, Some(tid));
        assert!(pg.obj_degraded(&oid));
        assert_eq!(pg.info.stats.stats.sum.num_objects_recovered, 0);
        assert!(sends(&mut pg).is_empty());
        target.on_push(0, tid, prio, m, &target_store, &mut Probe::default());
        assert!(sends(&mut target).is_empty(), "ack must wait for commit");
        // The old reply must also be harmless after the new final chunk is queued but not committed.
        pg.on_push_reply(1, old_tid, prio, stale, &store);
        assert!(pg.obj_degraded(&oid));
        commit(&mut target, &mut target_store);
        let (ack_tid, (_, ack_prio, replwire::ReplMsg::PushReply(ack))) =
            sends_with_tids(&mut target).pop().unwrap()
        else {
            panic!("expected committed reply")
        };
        assert_eq!(ack_tid, tid);
        pg.on_push_reply(1, ack_tid, ack_prio, ack, &store);
        previous_tid = tid;
    }
    pg.direct_recovery_step(&store);
    assert!(!pg.obj_degraded(&oid));
    assert!(pg.rec.direct.is_empty());
    assert_eq!(pg.rec_inflight(), 0);
    assert_eq!(pg.info.stats.stats.sum.num_objects_recovered, 1);
    assert!(!target.missing.contains(&oid));
    assert_eq!(target_store.objects(target.spg)[&oid].data, vec![0x5a; 32]);
    target.remote_reserved(0, false);
    let grant = sends(&mut target).pop().unwrap();
    let replwire::ReplMsg::RecoveryReserve(grant) = grant.2 else {
        panic!("expected GRANT")
    };
    pg.on_recovery_reserve(1, grant);
    assert_eq!(pg.rec.reserve_cur, None, "the queued GRANT was not lost");
    assert_eq!(pg.st, St::Primary(PSt::Active(ASt::Recovering)));
    pg.recovery_step(&store);
    assert_ne!(
        pg.st,
        St::Primary(PSt::Active(ASt::Recovering)),
        "all_recovered is no longer blocked"
    );
}

/// If one stream is refused and another finishes before it is rebuilt, the old live-stream-only test counted
/// completion here and again after the replacement. Missing copies must govern global completion.
#[test]
fn refused_target_does_not_count_an_object_twice() {
    let (mut pg, mut store) = primary(ASt::Clean, true);
    let oid = obj("two-targets-one-refused");
    put_object(&mut store, pg.spg, &oid);
    pg.nv_peers = Arc::new([1, 2].into_iter().collect());
    for osd in [1, 2] {
        pg.prim
            .peer_missing
            .entry(ps(osd))
            .or_insert_with(|| MissingSet::new(true))
            .add(oid.clone(), version(), Eversion::new(3, 1), false);
    }
    pg.start_object_recovery(&store, &oid);
    pg.take_actions();
    let reply = |pg: &Pg, from: i32, accepted: bool| MOSDPGPushReply {
        pgid: pg.spg,
        map_epoch: 5,
        min_epoch: pg.last_peering_reset,
        from: ps(from),
        replies: if accepted {
            vec![PushReplyOp { soid: oid.clone() }]
        } else {
            vec![]
        },
        ..Default::default()
    };
    let old_tid = pg.rec.pushes[&(oid.clone(), 1)].tid.unwrap();
    pg.on_push_reply(
        1,
        old_tid,
        pgwire::msgs::PRIO_HIGH,
        reply(&pg, 1, false),
        &store,
    );
    assert!(!pg.rec.pushes.contains_key(&(oid.clone(), 1)));
    let tid = pg.rec.pushes[&(oid.clone(), 2)].tid.unwrap();
    pg.on_push_reply(2, tid, pgwire::msgs::PRIO_HIGH, reply(&pg, 2, true), &store);
    assert_eq!(pg.info.stats.stats.sum.num_objects_recovered, 0);
    assert!(pg.obj_degraded(&oid));
    pg.direct_recovery_step(&store);
    let tid = pg.rec.pushes[&(oid.clone(), 1)].tid.unwrap();
    assert_ne!(tid, old_tid);
    // A probed stray is not a required copy; its missing view must not suppress this object's completion.
    pg.prim.stray_set.insert(ps(3));
    pg.prim
        .peer_missing
        .entry(ps(3))
        .or_insert_with(|| MissingSet::new(true))
        .add(oid.clone(), version(), Eversion::default(), false);
    let ack = reply(&pg, 1, true);
    pg.on_push_reply(1, tid, pgwire::msgs::PRIO_HIGH, ack.clone(), &store);
    pg.on_push_reply(1, tid, pgwire::msgs::PRIO_HIGH, ack, &store); // duplicate final reply
    assert_eq!(pg.info.stats.stats.sum.num_objects_recovered, 1);
    assert_eq!(pg.info.stats.stats.sum.num_bytes_recovered, 32);
    assert!(!pg.obj_degraded(&oid));
}

/// One batch may apply one chunk and refuse another. Only the committed positive list advances streams;
/// omissions from a classic/unknown peer have no negative semantics.
#[test]
fn mixed_push_reply_refuses_only_the_omitted_chunk_from_a_known_peer() {
    let (mut pg, mut store) = primary(ASt::Recovering, false);
    let good = obj("batch-good");
    let bad = obj("batch-bad");
    for oid in [&good, &bad] {
        put_object(&mut store, pg.spg, oid);
        pg.prim
            .peer_missing
            .entry(ps(1))
            .or_insert_with(|| MissingSet::new(true))
            // the target holds exactly the version the primary lists as its have: the base a partial push keeps its
            // ranges from (spec replication.md 6.4)
            .add(oid.clone(), version(), version(), false);
    }
    Arc::make_mut(&mut pg.cfg).recovery_max_chunk = 8;
    pg.nv_peers = Arc::new([1].into_iter().collect());
    pg.rec.cap = 4;
    pg.rec.burst = usize::MAX;
    pg.recovery_step(&store);
    let wire = sends_with_tids(&mut pg);
    assert_eq!(wire.len(), 1);
    let (tid, (_, prio, replwire::ReplMsg::Push(mut m))) = wire.into_iter().next().unwrap() else {
        panic!("expected batch")
    };
    assert_eq!(m.pushes.len(), 2);
    let (mut target, mut target_store) = replica(&good);
    target.me = ps(1);
    target.nv_peers = Arc::new([0].into_iter().collect());
    put_object(&mut target_store, target.spg, &bad);
    // the replica misses both at the pushed version and holds a copy at the version the primary lists (its own missing
    // item's `have`): the base a partial push keeps its ranges from (spec replication.md 6.4)
    for oid in [&good, &bad] {
        target.missing.add(oid.clone(), version(), version(), false);
    }
    target_store
        .pgs
        .get_mut(&target.spg)
        .unwrap()
        .objects
        .get_mut(&bad)
        .unwrap()
        .xattrs
        .insert(b"_".to_vec(), vec![0xff]);
    // a classic sender's partial chunk for `bad`: the kept half would come from our corrupt copy
    let bad_op = m.pushes.iter_mut().find(|op| op.soid == bad).unwrap();
    bad_op.recovery_info.copy_subset = BTreeMap::from([(0u64, 16u64)]);
    target.on_push(0, tid, prio, m, &target_store, &mut Probe::default());
    assert!(sends(&mut target).is_empty());
    commit(&mut target, &mut target_store);
    let replies = sends_with_tids(&mut target);
    assert_eq!(replies.len(), 1);
    let (reply_tid, (_, prio, replwire::ReplMsg::PushReply(m))) =
        replies.into_iter().next().unwrap()
    else {
        panic!("expected mixed reply")
    };
    assert_eq!(tid, reply_tid);
    assert_eq!(m.replies.len(), 1);
    assert_eq!(m.replies[0].soid, good);
    // An unknown sender's omission cannot cancel the bad stream or discard its advertised base.
    pg.nv_peers = Arc::new(Default::default());
    pg.on_push_reply(
        1,
        tid,
        prio,
        MOSDPGPushReply {
            replies: vec![],
            ..m.clone()
        },
        &store,
    );
    assert_eq!(pg.rec.pushes[&(bad.clone(), 1)].tid, Some(tid));
    assert_eq!(
        pg.prim.peer_missing[&ps(1)].get(&bad).unwrap().have,
        version()
    );
    pg.nv_peers = Arc::new([1].into_iter().collect());
    pg.on_push_reply(1, tid, prio, m, &store);
    assert!(!pg.rec.pushes.contains_key(&(bad.clone(), 1)));
    assert_eq!(
        pg.prim.peer_missing[&ps(1)].get(&bad).unwrap().have,
        Eversion::default()
    );
    let good_stream = &pg.rec.pushes[&(good, 1)];
    assert!(good_stream.tid.is_some() && good_stream.tid != Some(tid));
    assert_eq!(good_stream.progress.data_recovered_to, 16);
    assert_eq!(pg.info.stats.stats.sum.num_objects_recovered, 0);
}

/// An async target can record a log-only delete while a push of the previous version is still in flight.
#[test]
fn delayed_push_leaves_newer_delete_pending_on_replica_and_primary() {
    let (mut pg, mut store) = primary(ASt::Recovering, false);
    let oid = obj("deleted-during-push");
    let old = version();
    let zero = Eversion::default();
    let peer = ps(1);
    put_object(&mut store, pg.spg, &oid);
    pg.prim.async_recovery_targets.insert(peer);
    pg.prim
        .peer_missing
        .entry(peer)
        .or_insert_with(|| MissingSet::new(true))
        .add(oid.clone(), old, zero, false);
    pg.rec.cap = 1;
    pg.rec.burst = 1;
    pg.recovery_step(&store);
    let (tid, (to, prio, replwire::ReplMsg::Push(push))) = sends_with_tids(&mut pg)
        .pop()
        .expect("push to async target")
    else {
        panic!("expected push")
    };
    assert_eq!(to, peer.osd);
    assert_eq!(push.pushes[0].version, old);
    assert!(push.pushes[0].after_progress.is_complete());

    let (mut target, mut target_store) = replica(&oid);
    target.me = peer;
    target_store.submit(
        target.spg,
        &StoreTxn {
            ops: vec![StoreOp::RemoveObject(oid.clone())],
        },
    );
    target.missing.add(oid.clone(), old, zero, false);
    let delete = Eversion::new(pg.map.epoch(), old.version + 1);
    let entry = LogEntry::new(LogOp::DELETE, oid.clone(), delete, old);
    assert!(
        pg.async_targets_missing(std::slice::from_ref(&entry))
            .contains(&peer)
    );
    target.append_log(vec![entry], zero, zero, false, false);
    target.flush(Pending::Plain);
    commit(&mut target, &mut target_store);

    assert!(
        target
            .on_push(0, tid, prio, push, &target_store, &mut Probe::default())
            .is_none()
    );
    commit(&mut target, &mut target_store);
    let (reply_tid, (_, prio, replwire::ReplMsg::PushReply(reply))) = sends_with_tids(&mut target)
        .pop()
        .expect("durable push reply")
    else {
        panic!("expected push reply")
    };
    assert_eq!(reply_tid, tid);
    assert_eq!(reply.replies[0].soid, oid);
    pg.on_push_reply(peer.osd, reply_tid, prio, reply, &store);
    assert!(pg.rec.pushes.is_empty(), "the old push completed");
    assert_eq!(target_store.object_version(target.spg, &oid), Ok(old));
    assert_eq!(
        target.missing.get(&oid).map(|i| (i.need, i.is_delete())),
        Some((delete, true)),
        "replica still owes the delete"
    );
    assert_eq!(
        pg.prim.peer_missing[&peer]
            .get(&oid)
            .map(|i| (i.need, i.is_delete())),
        Some((delete, true)),
        "primary still tracks the peer's delete"
    );
    let persisted = target_store.load_pg(target.spg).unwrap();
    assert_eq!(
        persisted.missing.missing.get(&oid),
        target.missing.get(&oid)
    );
}

/// A backfill target that holds an OLD copy of the object but no missing item for it (`have` = 0'0) applies a full
/// two-chunk push: `copy_subset` covers [0, size), so nothing is kept from the local copy (spec replication.md 6.4).
#[test]
fn full_multi_chunk_push_onto_an_old_copy_without_a_missing_item_is_applied() {
    let oid = obj("backfill-old-copy");
    let (mut target, mut store) = replica(&oid);
    target.me = ps(1);
    // the old copy, and the target's missing set does not list the object: the sender knows about the copy from the
    // backfill digest, not from a `have`
    put_object_at(&mut store, target.spg, &oid, Eversion::new(2, 1), 0x77);
    assert!(!target.missing.contains(&oid));
    let new = version();
    let chunk = |first: bool, from: u64, to: u64, last: bool, byte: u8| {
        let mut oi = replwire::ObjectInfo::new(oid.clone());
        oi.version = new;
        oi.size = 32;
        let mut op = PushOp {
            soid: oid.clone(),
            version: new,
            data: vec![byte; (to - from) as usize].into(),
            data_included: BTreeMap::from([(from, to - from)]),
            recovery_info: ObjectRecoveryInfo {
                soid: oid.clone(),
                version: new,
                size: 32,
                copy_subset: BTreeMap::from([(0u64, 32u64)]),
                oi: oi.clone(),
                object_exist: true,
                ..Default::default()
            },
            before_progress: ObjectRecoveryProgress {
                first,
                omap_complete: first,
                data_recovered_to: from,
                ..Default::default()
            },
            after_progress: ObjectRecoveryProgress {
                data_complete: last,
                omap_complete: last,
                data_recovered_to: to,
                ..Default::default()
            },
            ..Default::default()
        };
        if first {
            op.attrset = BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]);
        }
        op
    };
    let deliver = |target: &mut Pg, store: &mut MemStore, op: PushOp| {
        target.on_push(
            0,
            31,
            pgwire::msgs::PRIO_HIGH,
            MOSDPGPush {
                pgid: target.spg,
                map_epoch: 5,
                min_epoch: target.last_peering_reset,
                from: ps(0),
                pushes: vec![op],
                ..Default::default()
            },
            store,
            &mut Probe::default(),
        );
        assert!(
            sends(target).is_empty(),
            "a chunk is acked only after its commit"
        );
        commit(target, store);
        let acks = sends_with_tids(target);
        assert_eq!(acks.len(), 1, "every chunk is acknowledged");
        let (_, (_, _, replwire::ReplMsg::PushReply(m))) = &acks[0] else {
            panic!("expected a push reply")
        };
        assert_eq!(m.replies.len(), 1, "chunk applied, not refused");
        assert_eq!(m.replies[0].soid, oid);
    };
    // first chunk: goes to a temp object, keeps nothing from the old copy
    deliver(&mut target, &mut store, chunk(true, 0, 16, false, 0x11));
    assert_eq!(
        store.objects(target.spg)[&oid].data,
        vec![0x77; 32],
        "the old copy stays until the final chunk"
    );
    assert_eq!(target.temps.len(), 1, "the chunk built a temp object");
    // second chunk: completes, replaces the old copy with the pushed bytes
    deliver(&mut target, &mut store, chunk(false, 16, 32, true, 0x22));
    assert_eq!(
        store.objects(target.spg)[&oid].data,
        [vec![0x11; 16], vec![0x22; 16]].concat()
    );
    assert!(target.temps.is_empty(), "no temp left behind");
    assert!(!target.missing.contains(&oid));
}

/// A partial push whose kept ranges must come from our copy is still refused when the copy is at another version than
/// the missing item's `have`: nothing can fill the unpushed ranges, so no ack and nothing applied (spec 6.4).
#[test]
fn partial_push_onto_a_wrong_base_version_is_refused() {
    let oid = obj("partial-wrong-base");
    let (mut target, mut store) = replica(&oid);
    target.me = ps(1);
    put_object_at(&mut store, target.spg, &oid, Eversion::new(2, 1), 0x77);
    // the primary lists our copy as its base, our local copy is another version
    target.missing.add(oid.clone(), version(), version(), false);
    let mut op = pull_answer(&oid);
    op.recovery_info.object_exist = true;
    op.recovery_info.copy_subset = BTreeMap::from([(0u64, 16u64)]);
    op.after_progress.data_complete = false;
    op.after_progress.data_recovered_to = 16;
    op.data = vec![0x33; 16].into();
    op.data_included = BTreeMap::from([(0u64, 16u64)]);
    op.before_progress.first = true;
    target.on_push(
        0,
        32,
        pgwire::msgs::PRIO_HIGH,
        MOSDPGPush {
            pgid: target.spg,
            map_epoch: 5,
            min_epoch: target.last_peering_reset,
            from: ps(0),
            pushes: vec![op],
            ..Default::default()
        },
        &store,
        &mut Probe::default(),
    );
    assert!(
        sends(&mut target).is_empty(),
        "a refused chunk is never acknowledged"
    );
    commit(&mut target, &mut store);
    assert!(
        sends(&mut target).is_empty(),
        "still nothing sent after the commit"
    );
    assert_eq!(
        store.objects(target.spg)[&oid].data,
        vec![0x77; 32],
        "nothing applied"
    );
    assert!(target.temps.is_empty(), "no temp object was built");
    let item = target.missing.get(&oid).expect("still missing");
    assert_eq!(item.need, version(), "the need is kept");
    assert_eq!(
        item.clean_regions,
        pgwire::ObjectCleanRegions::fully_dirty(),
        "fully dirty: the next push is a full one"
    );
}

/// A COMPLETE single-chunk push may still be partial (`copy_subset` leaves ranges out) and is refused just the same
/// when our copy is at another version than the missing item's `have` (spec 6.4).
#[test]
fn complete_partial_push_onto_a_wrong_base_version_is_refused() {
    let oid = obj("complete-partial-wrong-base");
    let (mut target, mut store) = replica(&oid);
    target.me = ps(1);
    put_object_at(&mut store, target.spg, &oid, Eversion::new(2, 1), 0x77);
    let xattrs = store.objects(target.spg)[&oid].xattrs.clone();
    // the primary lists our copy as its base, our local copy is another version
    target.missing.add(oid.clone(), version(), version(), false);
    let mut op = pull_answer(&oid);
    op.recovery_info.object_exist = true;
    op.recovery_info.copy_subset = BTreeMap::from([(0u64, 16u64)]);
    op.after_progress.data_complete = true;
    op.after_progress.omap_complete = true;
    op.after_progress.data_recovered_to = 16;
    op.data = vec![0x33; 16].into();
    op.data_included = BTreeMap::from([(0u64, 16u64)]);
    op.before_progress.first = true;
    target.on_push(
        0,
        33,
        pgwire::msgs::PRIO_HIGH,
        MOSDPGPush {
            pgid: target.spg,
            map_epoch: 5,
            min_epoch: target.last_peering_reset,
            from: ps(0),
            pushes: vec![op],
            ..Default::default()
        },
        &store,
        &mut Probe::default(),
    );
    assert!(
        sends(&mut target).is_empty(),
        "a refused chunk is never acknowledged"
    );
    commit(&mut target, &mut store);
    assert!(
        sends(&mut target).is_empty(),
        "still nothing sent after the commit"
    );
    assert_eq!(
        store.objects(target.spg)[&oid].data,
        vec![0x77; 32],
        "nothing applied"
    );
    assert_eq!(
        store.objects(target.spg)[&oid].xattrs,
        xattrs,
        "the object_info is unchanged"
    );
    assert!(target.temps.is_empty(), "no temp object was built");
    let item = target.missing.get(&oid).expect("still missing");
    assert_eq!(item.need, version(), "the need is kept");
    assert_eq!(
        item.clean_regions,
        pgwire::ObjectCleanRegions::fully_dirty(),
        "fully dirty: the next push is a full one"
    );
}

/// Push preparation can discover the primary's damage after direct eligibility was checked. With every peer
/// missing too, there is no transfer to account for: leave missing durable and hand off to unfound discovery.
#[test]
fn direct_push_discovering_unfound_local_damage_releases_ownership_and_budget() {
    let (mut pg, mut store) = primary(ASt::Recovering, false);
    let oid = obj("unfound-during-push");
    put_object(&mut store, pg.spg, &oid);
    store
        .pgs
        .get_mut(&pg.spg)
        .unwrap()
        .objects
        .get_mut(&oid)
        .unwrap()
        .xattrs
        .insert(b"_".to_vec(), vec![0xff]);
    for osd in [1, 2] {
        pg.prim
            .peer_missing
            .entry(ps(osd))
            .or_insert_with(|| MissingSet::new(true))
            .add(oid.clone(), version(), Eversion::default(), false);
        pg.rec.reserved.insert(osd);
    }
    pg.start_object_recovery(&store, &oid);
    assert!(pg.missing.contains(&oid));
    assert!(pg.obj_unfound(&oid, version()));
    assert!(
        pg.rec.direct.is_empty(),
        "missing alone is not an active attempt"
    );
    assert!(pg.rec.pulls.is_empty() && pg.rec.pushes.is_empty());
    assert_eq!(pg.rec_inflight(), 0);
    // A retained attempt resumed by housekeeping must reach the same idle verdict as the initial start.
    pg.rec.direct.insert(oid.clone(), pgwire::msgs::PRIO_HIGH);
    assert_eq!(pg.rec_inflight(), 1);
    pg.direct_recovery_step(&store);
    assert!(pg.rec.direct.is_empty());
    assert_eq!(pg.rec_inflight(), 0);
    pg.maybe_unfound_recovery();
    assert!(
        pg.rec.reserved.is_empty(),
        "unfound handling releases the remote slots"
    );
    assert_eq!(pg.st, St::Primary(PSt::Active(ASt::NotRecovering)));
    assert_ne!(pg.state & state::RECOVERY_UNFOUND, 0);
    commit(&mut pg, &mut store);
    assert!(store.pgs[&pg.spg].p.missing.missing.contains_key(&oid));
}

#[test]
fn background_pause_preserves_a_direct_push_waiting_for_its_ack() {
    let (mut pg, mut store) = primary(ASt::Recovering, true);
    let oid = obj("paused-background-direct-push");
    put_object(&mut store, pg.spg, &oid);
    Arc::make_mut(&mut pg.cfg).recovery_max_chunk = 8;
    pg.prim
        .peer_missing
        .entry(ps(1))
        .or_insert_with(|| MissingSet::new(true))
        .add(oid.clone(), version(), Eversion::new(3, 1), false);
    pg.start_object_recovery(&store, &oid);
    assert_eq!(pushes(&sends(&mut pg)).len(), 1);
    pg.rb_step(); // local norecover pause is not a remote refusal
    assert!(pg.rec.pushes.contains_key(&(oid.clone(), 1)));
    assert_eq!(pg.rec_inflight(), 1);
    assert_eq!(
        pg.prim.peer_missing[&ps(1)].get(&oid).unwrap().have,
        Eversion::new(3, 1)
    );
    pg.direct_recovery_step(&store);
    assert!(
        pushes(&sends(&mut pg)).is_empty(),
        "still awaiting the original ack"
    );
}

/// REVOKE describes admission, not refusal of a data chunk. The old handler destroyed the unrelated direct
/// stream, forgot a valid base and exposed its replacement to an old reply.
#[test]
fn remote_preemption_preserves_the_direct_push_stream() {
    for backfill in [false, true] {
        let active = if backfill {
            ASt::Backfilling
        } else {
            ASt::Recovering
        };
        let (mut pg, mut store) = primary(active, false);
        let oid = obj("preempted-background-direct-push");
        put_object(&mut store, pg.spg, &oid);
        let have = Eversion::new(3, 1);
        pg.prim
            .peer_missing
            .entry(ps(1))
            .or_insert_with(|| MissingSet::new(true))
            .add(oid.clone(), version(), have, false);
        if backfill {
            pg.prim.backfill_targets.insert(ps(1));
            pg.bf.reserved.insert(1, ps(1));
        } else {
            pg.rec.reserved.insert(1);
        }
        pg.start_object_recovery(&store, &oid);
        pg.take_actions();
        let tid = pg.rec.pushes[&(oid.clone(), 1)].tid;
        if backfill {
            pg.backfill_revoked(1);
        } else {
            pg.recovery_revoked(1);
        }
        assert_eq!(pg.rec.pushes[&(oid.clone(), 1)].tid, tid);
        assert!(pg.rec.direct.contains_key(&oid));
        assert_eq!(pg.prim.peer_missing[&ps(1)].get(&oid).unwrap().have, have);
        pg.direct_recovery_step(&store);
        assert!(
            pushes(&sends(&mut pg)).is_empty(),
            "still waiting for the same chunk ack"
        );
    }
}
