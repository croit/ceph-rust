// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Recovery source deletion follows the final local durable transaction, including EC reconstruction.
use crate::held::Probe;
use crate::pg::Pending;
use crate::recovery::PullInfo;
use crate::*;
use denc::types::{Eversion, Hobject, PgShard, PgT, ShardId, SnapId, SpgT};
use pgwire::{PeeringMsg, PgInfo, state};
use replwire::{
    MOSDPGBackfill, MOSDPGBackfillRemove, MOSDPGPush, ObjectRecoveryInfo, ObjectRecoveryProgress,
    PushOp,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

fn primary(ec: bool) -> (Pg, MemStore, PgShard) {
    let spg = SpgT {
        pgid: PgT::new(1, 0),
        shard: if ec { ShardId(0) } else { ShardId::NO_SHARD },
    };
    let acting = if ec { vec![0, 1, 2] } else { vec![0] };
    let mut map = synth::SynthMap::new(5).with_pool(1, acting.len() as u32, 1, 1);
    for osd in 0..4 {
        map = map.with_osd(osd, 1);
    }
    map.up_override.insert(spg.pgid, acting.clone());
    if ec {
        let pool = map.pools.get_mut(&1).unwrap();
        pool.is_erasure = true;
        pool.ec = Some(Arc::new(pgwire::EcPoolInfo {
            k: 2,
            m: 1,
            stripe_width: 8192,
            chunk_size: 4096,
            supported: true,
            chunk_mapping: vec![0, 1, 2],
            ..Default::default()
        }));
    }
    let mut pg = Pg::blank(
        Arc::new(Config::new(0)),
        spg,
        map.into_handle(),
        PgInfo::new(spg),
    );
    pg.acting = acting.clone();
    pg.up = acting;
    pg.acting_primary = 0;
    pg.up_primary = 0;
    pg.st = St::Primary(PSt::Active(ASt::Recovering));
    pg.state = state::ACTIVE | state::PEERED | state::RECOVERING;
    let source = PgShard {
        osd: 3,
        shard: spg.shard,
    };
    pg.prim.stray_set.insert(source);
    let mut store = MemStore::new();
    store.submit(
        spg,
        &StoreTxn {
            ops: vec![StoreOp::CreatePg],
        },
    );
    (pg, store, source)
}

fn purges(actions: &[Action]) -> bool {
    actions.iter().any(|a| {
        matches!(a,
            Action::Send(s) if matches!(&s.body, Body::Peering(PeeringMsg::MOSDPGRemove(_)))
        )
    })
}

pub(crate) fn persists(actions: Vec<Action>) -> Vec<(u64, StoreTxn)> {
    actions
        .into_iter()
        .filter_map(|a| match a {
            Action::Persist { token, txn, .. } => Some((token, txn)),
            _ => None,
        })
        .collect()
}

/// A consumed recovery push has no negative acknowledgement. Dropping it at failsafe leaves the sender's
/// recovery op in flight forever if no map interval changes. Classic fail-stops instead.
#[test]
fn failsafe_recovery_push_stops_instead_of_silently_losing_the_op() {
    for ec in [None, Some(false), Some(true)] {
        let (mut pg, store) = backfill_target(ec);
        pg.local_full.failsafe = true;
        pg.take_actions();
        pg.on_push(
            pg.acting_primary,
            1,
            pgwire::msgs::PRIO_DEFAULT,
            MOSDPGPush {
                pgid: pg.spg,
                map_epoch: 5,
                min_epoch: 5,
                from: PgShard {
                    osd: pg.acting_primary,
                    shard: pg.primary_shard(),
                },
                pushes: vec![PushOp {
                    soid: Hobject::new(b"pending-recovery", SnapId::NOSNAP, 7, 1, b""),
                    version: Eversion::new(5, 1),
                    ..Default::default()
                }],
                ..Default::default()
            },
            &store,
            &mut Probe::default(),
        );
        let actions = pg.take_actions();
        assert!(
            actions.iter().any(|a| matches!(a, Action::Fatal { .. })),
            "{ec:?}: {actions:?}"
        );
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, Action::Persist { .. } | Action::Send(_)))
        );
    }
}

#[test]
fn final_recovery_pull_keeps_source_until_local_durable_completion() {
    let (mut pg, mut store, source) = primary(false);
    // scrub stamps of an existing PG: a brand new one writes its first stamps once, a txn after the fence
    pg.info.history.last_scrub_stamp = denc::types::UTime::new(1, 0);
    let oid = Hobject::new(b"last-copy", SnapId::NOSNAP, 7, 1, b"");
    let version = Eversion::new(4, 1);
    pg.info.last_update = version;
    pg.missing
        .add(oid.clone(), version, Eversion::default(), false);
    let info = ObjectRecoveryInfo {
        soid: oid.clone(),
        version,
        size: 7,
        copy_subset: BTreeMap::from([(0, 7)]),
        ..Default::default()
    };
    pg.rec.pulls.insert(
        oid.clone(),
        PullInfo {
            from: source.osd,
            epoch: 5,
            info: info.clone(),
            progress: ObjectRecoveryProgress::default(),
            stat: Default::default(),
        },
    );
    pg.on_push(
        source.osd,
        1,
        pgwire::msgs::PRIO_DEFAULT,
        MOSDPGPush {
            pgid: pg.spg,
            from: source,
            map_epoch: 5,
            min_epoch: 5,
            pushes: vec![PushOp {
                soid: oid.clone(),
                version,
                data: b"durable".to_vec().into(),
                data_included: BTreeMap::from([(0, 7)]),
                recovery_info: info,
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
        },
        &store,
        &mut Probe::default(),
    );
    pg.after_event(&store);
    let actions = pg.take_actions();
    assert!(
        !purges(&actions),
        "source deletion must wait for the recovered data to commit"
    );
    assert_eq!(pg.state_bits() & state::CLEAN, 0);
    let pending = persists(actions);
    assert!(
        pending.len() >= 2,
        "recovery data followed by a nonempty durable fence"
    );
    let last = pending.len() - 1;
    for (i, (token, txn)) in pending.into_iter().enumerate() {
        assert!(!txn.ops.is_empty());
        store.submit(pg.spg, &txn);
        pg.on_commit(i as u64 + 1, token, &store);
        let actions = pg.take_actions();
        if i == last {
            assert!(
                purges(&actions),
                "source can retire after the fence commits"
            );
        } else {
            assert!(!purges(&actions));
        }
    }
    assert_ne!(pg.state_bits() & state::CLEAN, 0);
    assert_eq!(store.objects(pg.spg)[&oid].data, b"durable");
}

#[test]
fn recovery_completion_fence_covers_both_pool_types_and_rejects_old_intervals() {
    for ec in [false, true] {
        for reset in [false, true] {
            let (mut pg, mut store, _) = primary(ec);
            // The local recovery apply is already visible but its durable callback is outstanding.
            pg.txn.push(StoreOp::RemoveObject(Hobject::new(
                b"recovery-temp",
                SnapId::NOSNAP,
                7,
                1,
                b"",
            )));
            pg.flush(Pending::Plain).unwrap();
            pg.all_recovered();
            let actions = pg.take_actions();
            assert!(!purges(&actions), "ec={ec}: purge before local durability");
            assert_eq!(pg.state_bits() & state::CLEAN, 0);
            let pending = persists(actions);
            assert_eq!(pending.len(), 2);
            if reset {
                pg.enter_reset();
                pg.last_peering_reset += 1;
            }
            for (i, (token, txn)) in pending.into_iter().enumerate() {
                store.submit(pg.spg, &txn);
                pg.on_commit(i as u64 + 1, token, &store);
                let actions = pg.take_actions();
                assert_eq!(purges(&actions), i == 1 && !reset, "ec={ec} reset={reset}");
            }
            assert_eq!(pg.state_bits() & state::CLEAN != 0, !reset);
        }
    }
}

#[test]
fn recovery_completion_fence_rejects_a_superseded_round_in_the_same_interval() {
    let (mut pg, mut store, _) = primary(false);
    for name in [b"first".as_slice(), b"second".as_slice()] {
        pg.st = St::Primary(PSt::Active(ASt::Recovering));
        pg.txn.push(StoreOp::RemoveObject(Hobject::new(
            name,
            SnapId::NOSNAP,
            7,
            1,
            b"",
        )));
        pg.flush(Pending::Plain).unwrap();
        pg.all_recovered();
    }
    let actions = pg.take_actions();
    assert!(!purges(&actions));
    let pending = persists(actions);
    assert_eq!(pending.len(), 4);
    for (i, (token, txn)) in pending.into_iter().enumerate() {
        store.submit(pg.spg, &txn);
        pg.on_commit(i as u64 + 1, token, &store);
        let actions = pg.take_actions();
        assert_eq!(
            purges(&actions),
            i == 3,
            "only the latest recovered round may retire sources"
        );
        assert_eq!(pg.state_bits() & state::CLEAN != 0, i == 3);
    }
}

/// `None`: replicated; `Some(optimized)`: legacy or optimized EC. The target is osd.0, led by osd.1.
pub(crate) fn backfill_target(ec: Option<bool>) -> (Pg, MemStore) {
    let spg = SpgT {
        pgid: PgT::new(1, 0),
        shard: if ec.is_some() {
            ShardId(1)
        } else {
            ShardId::NO_SHARD
        },
    };
    let acting = if ec.is_some() {
        vec![1, 0, 2]
    } else {
        vec![1, 0]
    };
    let mut map = synth::SynthMap::new(5).with_pool(1, acting.len() as u32, 1, 1);
    for osd in 0..3 {
        map = map.with_osd(osd, 1);
    }
    map.up_override.insert(spg.pgid, acting);
    if let Some(optimized) = ec {
        let pool = map.pools.get_mut(&1).unwrap();
        pool.is_erasure = true;
        pool.ec = Some(Arc::new(pgwire::EcPoolInfo {
            k: 2,
            m: 1,
            stripe_width: 8192,
            chunk_size: 4096,
            supported: true,
            optimized,
            chunk_mapping: vec![0, 1, 2],
            ..Default::default()
        }));
    }
    let mut info = PgInfo::new(spg);
    info.last_backfill = Hobject::MIN();
    let mut pg = Pg::blank(Arc::new(Config::new(0)), spg, map.into_handle(), info);
    assert!(pg.refusal().is_none());
    assert_eq!(pg.acting_primary, 1);
    pg.st = St::ReplicaActive;
    pg.state = state::ACTIVE | state::PEERED;
    pg.created_in_store = true;
    pg.persisted_epoch = 5;
    let mut store = MemStore::new();
    store.submit(
        spg,
        &StoreTxn {
            ops: vec![
                StoreOp::CreatePg,
                StoreOp::PutInfo(Box::new(pg.info.clone())),
                StoreOp::PutEpoch(5),
            ],
        },
    );
    (pg, store)
}

fn backfill_message(pg: &Pg, op: u32, last_backfill: Hobject) -> MOSDPGBackfill {
    MOSDPGBackfill {
        op,
        map_epoch: pg.map_epoch(),
        query_epoch: pg.last_peering_reset(),
        pgid: pg.spg,
        last_backfill,
        compat_stats: denc::to_vec(&pgwire::ObjectStatCollection::default()).unwrap(),
        stats: denc::to_vec(&pgwire::PgStat::default()).unwrap(),
    }
}

fn finish_acks(actions: &[Action]) -> Vec<(i32, MOSDPGBackfill)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(s) => match &s.body {
                Body::Repl(replwire::ReplMsg::Backfill(m))
                    if m.op == MOSDPGBackfill::OP_FINISH_ACK =>
                {
                    assert_eq!(s.tid, 0);
                    Some((s.to, m.clone()))
                }
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// Replica data and backfill metadata may only be changed by the current acting primary. Exercise the shared
/// handlers for replicated, legacy EC and optimized EC pools, with an authorized control for every message.
#[test]
fn recovery_and_backfill_reject_nonprimary_senders() {
    use replwire::{MOSDPGScan, ReplMsg};

    for ec in [None, Some(false), Some(true)] {
        for kind in 0..5 {
            for sender in [2, 1] {
                let (mut pg, mut store) = backfill_target(ec);
                let oid = Hobject::new(b"acknowledged", SnapId::NOSNAP, 7, 1, b"");
                let mut stored = replwire::ObjectInfo::new(oid.clone());
                stored.version = Eversion::new(5, 1);
                store.pgs.get_mut(&pg.spg).unwrap().objects.insert(
                    oid.clone(),
                    MemObj {
                        data: b"original".to_vec(),
                        xattrs: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&stored).unwrap())]),
                        ..Default::default()
                    },
                );
                let message = match kind {
                    0 => {
                        let v = Eversion::new(5, 1);
                        let oi = replwire::ObjectInfo {
                            soid: oid.clone(),
                            version: v,
                            size: 4,
                            ..Default::default()
                        };
                        ReplMsg::Push(MOSDPGPush {
                            pgid: pg.spg,
                            map_epoch: 5,
                            min_epoch: 5,
                            from: PgShard {
                                osd: sender,
                                shard: pg.primary_shard(),
                            },
                            pushes: vec![PushOp {
                                soid: oid.clone(),
                                version: v,
                                data: b"new!".to_vec().into(),
                                data_included: BTreeMap::from([(0, 4)]),
                                attrset: BTreeMap::from([(
                                    b"_".to_vec(),
                                    denc::to_vec(&oi).unwrap(),
                                )]),
                                recovery_info: ObjectRecoveryInfo {
                                    soid: oid.clone(),
                                    version: v,
                                    size: 4,
                                    oi,
                                    copy_subset: BTreeMap::from([(0, 4)]),
                                    ..Default::default()
                                },
                                before_progress: ObjectRecoveryProgress::default(),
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
                        })
                    }
                    1 | 2 => ReplMsg::Backfill(backfill_message(
                        &pg,
                        if kind == 1 {
                            MOSDPGBackfill::OP_PROGRESS
                        } else {
                            MOSDPGBackfill::OP_FINISH
                        },
                        Hobject::MAX(),
                    )),
                    3 => ReplMsg::BackfillRemove(MOSDPGBackfillRemove {
                        pgid: pg.spg,
                        map_epoch: 5,
                        // the version the target listed: the copy the removal was decided for
                        ls: vec![(oid.clone(), Eversion::new(5, 1))],
                    }),
                    _ => ReplMsg::Scan(MOSDPGScan {
                        pgid: pg.spg,
                        map_epoch: 5,
                        query_epoch: 5,
                        op: MOSDPGScan::OP_GET_DIGEST,
                        begin: Hobject::MIN(),
                        end: Hobject::MAX(),
                        from: PgShard {
                            osd: sender,
                            shard: pg.primary_shard(),
                        },
                        digest: None,
                    }),
                };
                pg.handle_msg(
                    0,
                    Inbound {
                        from: sender,
                        tid: 1,
                        prio: pgwire::msgs::PRIO_DEFAULT,
                        ingress: Default::default(),
                        body: Box::new(Body::Repl(message)),
                    },
                    &store,
                );
                let actions = pg.take_actions();
                if sender == 2 {
                    assert!(
                        persists(actions.clone()).is_empty(),
                        "{ec:?} kind {kind}: unauthorized mutation"
                    );
                    assert!(
                        !actions.iter().any(|a| matches!(a, Action::Send(_))),
                        "{ec:?} kind {kind}: unauthorized reply"
                    );
                    assert_eq!(pg.info.last_backfill, Hobject::MIN());
                } else if kind == 4 {
                    assert!(actions.iter().any(|a| matches!(a, Action::Send(s) if matches!(&s.body, Body::Repl(ReplMsg::Scan(_))))));
                } else {
                    assert!(
                        !persists(actions).is_empty(),
                        "{ec:?} kind {kind}: primary command must persist"
                    );
                }
            }
        }
    }
}

/// A late blank response from a previously cancelled source must not cancel the replacement source's pull.
#[test]
fn blank_pull_reply_only_cancels_its_own_source() {
    let (mut pg, store, source) = primary(false);
    let oid = Hobject::new(b"missing", SnapId::NOSNAP, 7, 1, b"");
    let need = Eversion::new(4, 1);
    pg.missing
        .add(oid.clone(), need, Eversion::default(), false);
    pg.rec.pulls.insert(
        oid.clone(),
        PullInfo {
            from: source.osd,
            epoch: 5,
            info: ObjectRecoveryInfo {
                soid: oid.clone(),
                version: need,
                ..Default::default()
            },
            progress: ObjectRecoveryProgress::default(),
            stat: Default::default(),
        },
    );
    let blank = |from| MOSDPGPush {
        pgid: pg.spg,
        map_epoch: 5,
        min_epoch: 5,
        from: PgShard {
            osd: from,
            shard: pg.spg.shard,
        },
        pushes: vec![PushOp {
            soid: oid.clone(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let foreign = blank(2);
    let own = blank(source.osd);
    pg.on_push(
        2,
        1,
        pgwire::msgs::PRIO_DEFAULT,
        foreign,
        &store,
        &mut Probe::default(),
    );
    assert_eq!(pg.rec.pulls[&oid].from, source.osd);
    assert!(!pg.rec.failed_sources.contains(&(2, oid.clone())));
    assert!(pg.missing.contains(&oid));
    pg.on_push(
        source.osd,
        1,
        pgwire::msgs::PRIO_DEFAULT,
        own,
        &store,
        &mut Probe::default(),
    );
    assert!(!pg.rec.pulls.contains_key(&oid));
    assert!(pg.rec.failed_sources.contains(&(source.osd, oid)));
}

#[test]
fn backfill_finish_ack_waits_for_durable_metadata_and_prior_removals() {
    for ec in [None, Some(false), Some(true)] {
        let (mut pg, mut store) = backfill_target(ec);
        let stale = Hobject::new(b"stale", SnapId::NOSNAP, 7, 1, b"");
        let recovered = Hobject::new(b"recovered", SnapId::NOSNAP, 8, 1, b"");
        let objects = &mut store.pgs.get_mut(&pg.spg).unwrap().objects;
        for oid in [&stale, &recovered] {
            let mut oi = replwire::ObjectInfo::new(oid.clone());
            oi.version = Eversion::new(1, 3);
            objects.insert(
                oid.clone(),
                MemObj {
                    data: b"durable".to_vec(),
                    xattrs: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
                    ..Default::default()
                },
            );
        }
        pg.on_backfill_remove(
            1,
            MOSDPGBackfillRemove {
                pgid: pg.spg,
                map_epoch: 5,
                // the version the target listed: the copy the removal was decided for
                ls: vec![(stale.clone(), Eversion::new(1, 3))],
            },
            &store,
            &mut Probe::default(),
        );
        pg.on_backfill(
            1,
            backfill_message(&pg, MOSDPGBackfill::OP_PROGRESS, recovered.clone()),
            &store,
        );
        pg.on_backfill(
            1,
            backfill_message(&pg, MOSDPGBackfill::OP_FINISH, Hobject::MAX()),
            &store,
        );
        let actions = pg.take_actions();
        assert!(
            finish_acks(&actions).is_empty(),
            "{ec:?}: completion before durable PG info"
        );
        // A crash now retains an incomplete target: the primary must not have been told it is complete.
        assert!(store.load_pg(pg.spg).unwrap().info.is_incomplete());
        let pending = persists(actions);
        assert_eq!(pending.len(), 3);
        for (i, (token, txn)) in pending.into_iter().enumerate() {
            store.submit(pg.spg, &txn);
            pg.on_commit(i as u64 + 1, token, &store);
            let acks = finish_acks(&pg.take_actions());
            if i < 2 {
                assert!(
                    acks.is_empty(),
                    "{ec:?}: earlier transaction cannot acknowledge FINISH"
                );
                assert!(store.load_pg(pg.spg).unwrap().info.is_incomplete());
            } else {
                assert_eq!(acks.len(), 1);
                let (to, ack) = &acks[0];
                assert_eq!(*to, 1);
                assert_eq!(ack.pgid, pg.primary_spg());
                assert_eq!(ack.query_epoch, 5);
                assert_eq!(ack.last_backfill, Hobject::MAX());
                assert!(!store.load_pg(pg.spg).unwrap().info.is_incomplete());
                assert!(store.object(pg.spg, &stale).is_none());
                assert_eq!(store.object(pg.spg, &recovered).unwrap().data, b"durable");
            }
        }
    }
}

#[test]
fn backfill_finish_ack_drops_old_intervals_and_keeps_the_request_epoch() {
    for ec in [None, Some(false), Some(true)] {
        for reset in [false, true] {
            let (mut pg, mut store) = backfill_target(ec);
            let mut finish = backfill_message(&pg, MOSDPGBackfill::OP_FINISH, Hobject::MAX());
            finish.query_epoch = 4;
            pg.on_backfill(1, finish, &store);
            let actions = pg.take_actions();
            assert!(finish_acks(&actions).is_empty());
            let pending = persists(actions);
            assert_eq!(pending.len(), 1);
            if reset {
                pg.enter_reset();
                pg.last_peering_reset += 1;
            }
            let (token, txn) = &pending[0];
            store.submit(pg.spg, txn);
            pg.on_commit(1, *token, &store);
            let acks = finish_acks(&pg.take_actions());
            assert_eq!(acks.len(), usize::from(!reset), "{ec:?} reset={reset}");
            if !reset {
                assert_eq!(acks[0].1.query_epoch, 4);
            }
        }
    }
}

fn queue_recovery_txn(pg: &mut Pg) -> (u64, StoreTxn) {
    pg.txn.push(StoreOp::RemoveObject(Hobject::new(
        b"recovery-temp",
        SnapId::NOSNAP,
        7,
        1,
        b"",
    )));
    pg.flush(Pending::Plain).unwrap();
    persists(pg.take_actions()).remove(0)
}

#[test]
fn activation_after_an_interval_change_fences_a_still_uncommitted_recovery_txn() {
    for ec in [false, true] {
        let (mut pg, mut store, _) = primary(ec);
        // Recovery txn queued, its commit outstanding; the missing sets are already empty.
        let (token, txn) = queue_recovery_txn(&mut pg);
        pg.enter_reset();
        pg.last_peering_reset += 1;
        pg.st = St::Primary(PSt::Active(ASt::Activating));
        pg.on_activate_complete();
        let actions = pg.take_actions();
        assert!(!purges(&actions), "ec={ec}: purge before durability");
        assert_eq!(pg.state_bits() & state::CLEAN, 0, "ec={ec}");
        let fence = persists(actions);
        assert_eq!(fence.len(), 1, "ec={ec}: activation must queue the fence");
        for (i, (t, x)) in [(token, txn)].into_iter().chain(fence).enumerate() {
            store.submit(pg.spg, &x);
            pg.on_commit(i as u64 + 1, t, &store);
        }
        assert_eq!(pg.recovery_writes, pg.recovery_fenced);
        assert_ne!(pg.state_bits() & state::CLEAN, 0, "ec={ec}");
    }
}

#[test]
fn activation_without_recovery_writes_goes_clean_without_a_fence() {
    let (mut pg, _store, _) = primary(false);
    pg.st = St::Primary(PSt::Active(ASt::Activating));
    pg.on_activate_complete();
    let _ = pg.take_actions();
    assert!(pg.prim.recovery_complete.is_none(), "no fence queued");
    assert_ne!(pg.state_bits() & state::CLEAN, 0, "clean at once");
}

/// Replicated primary osd.0 recovering replica osd.1 (acting [0, 1]); `obj` = local copy at that version (if any).
fn recovering_pair(obj: Option<(&Hobject, Eversion)>) -> (Pg, MemStore, PgShard) {
    let spg = SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId::NO_SHARD,
    };
    let acting = vec![0, 1];
    let mut map = synth::SynthMap::new(5).with_pool(1, 2, 1, 1);
    for osd in 0..2 {
        map = map.with_osd(osd, 1);
    }
    map.up_override.insert(spg.pgid, acting.clone());
    let mut pg = Pg::blank(
        Arc::new(Config::new(0)),
        spg,
        map.into_handle(),
        PgInfo::new(spg),
    );
    pg.acting = acting.clone();
    pg.up = acting;
    pg.acting_primary = 0;
    pg.up_primary = 0;
    pg.st = St::Primary(PSt::Active(ASt::Recovering));
    pg.state = state::ACTIVE | state::PEERED | state::RECOVERING;
    let peer = PgShard {
        osd: 1,
        shard: ShardId::NO_SHARD,
    };
    pg.prim.acting_recovery_backfill = [pg.me, peer].into();
    let mut store = MemStore::new();
    store.submit(
        spg,
        &StoreTxn {
            ops: vec![StoreOp::CreatePg],
        },
    );
    if let Some((oid, v)) = obj {
        let oi = replwire::ObjectInfo {
            soid: oid.clone(),
            version: v,
            size: 4,
            ..Default::default()
        };
        store.pgs.get_mut(&spg).unwrap().objects.insert(
            oid.clone(),
            crate::store::MemObj {
                data: b"data".to_vec(),
                xattrs: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
                omap: BTreeMap::new(),
                omap_header: Vec::new(),
            },
        );
        pg.info.last_update = v;
        pg.pg_committed_to = v;
    }
    (pg, store, peer)
}

fn pushes_to(actions: &[Action], osd: i32) -> Vec<(Hobject, Eversion)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(s) if s.to == osd => match &s.body {
                Body::Repl(replwire::ReplMsg::Push(m)) => Some(m),
                _ => None,
            },
            _ => None,
        })
        .flat_map(|m| m.pushes.iter().map(|p| (p.soid.clone(), p.version)))
        .collect()
}

/// P10: the peer's missing item lags our copy (its `need` is older than the version we hold): the current version is
/// pushed (classic pushes the object as it is), never skipped for good with recovery stuck in `recovering`.
#[test]
fn recovery_pushes_the_current_version_when_the_peer_need_lags() {
    let oid = Hobject::new(b"newer", SnapId::NOSNAP, 7, 1, b"");
    let (old, cur) = (Eversion::new(4, 1), Eversion::new(4, 2));
    let (mut pg, store, peer) = recovering_pair(Some((&oid, cur)));
    let mut pm = MissingSet::new(true);
    pm.add(oid.clone(), old, Eversion::default(), false);
    pg.prim.peer_missing.insert(peer, pm);
    pg.rec.cap = 3; // the lease a core's budget would hand out
    pg.rec.burst = usize::MAX;
    pg.recovery_step(&store);
    let actions = pg.take_actions();
    assert_eq!(pushes_to(&actions, 1), vec![(oid, cur)]);
}

/// A clone is pushed with its head's SnapSet (the receiver builds the snap mapper entry from it). While our own head is
/// still missing, that SnapSet is stale or absent: the clone waits until the head is recovered (classic "still missing
/// on primary"); afterwards it goes out.
#[test]
fn a_clone_is_not_pushed_while_its_head_is_missing_on_the_primary() {
    let clone = Hobject::new(b"snapped", SnapId(3), 7, 1, b"");
    let head = Hobject::new(b"snapped", SnapId::NOSNAP, 7, 1, b"");
    let (cv, hv) = (Eversion::new(4, 1), Eversion::new(4, 2));
    let (mut pg, store, peer) = recovering_pair(Some((&clone, cv)));
    pg.info.last_update = hv;
    pg.pg_committed_to = hv;
    pg.missing.add(head.clone(), hv, Eversion::default(), false);
    let mut pm = MissingSet::new(true);
    pm.add(clone.clone(), cv, Eversion::default(), false);
    pg.prim.peer_missing.insert(peer, pm);
    pg.rec.cap = 3;
    pg.rec.burst = usize::MAX;
    pg.recovery_step(&store);
    let actions = pg.take_actions();
    assert!(
        pushes_to(&actions, 1).is_empty(),
        "clone pushed with a stale head SnapSet: {actions:?}"
    );
    pg.missing.got(&head, hv);
    pg.recovery_step(&store);
    let actions = pg.take_actions();
    assert_eq!(pushes_to(&actions, 1), vec![(clone, cv)]);
}

/// Mixed recovery may skip an unchanged omap initially. If data needs a temp, the sender must resend it before
/// the rename; otherwise recovery acknowledges the new data with every unchanged omap key silently deleted.
#[test]
fn clean_omap_survives_multi_chunk_recovery_and_single_chunk_recovery() {
    for budget in [4, 16] {
        let (mut pg, mut target) = backfill_target(None);
        let oid = Hobject::new(b"clean-omap", SnapId::NOSNAP, 7, 1, b"");
        let old = Eversion::new(4, 1);
        let current = Eversion::new(4, 2);
        let keys = BTreeMap::from([(b"key".to_vec(), b"value".to_vec())]);
        let mut oi = replwire::ObjectInfo::new(oid.clone());
        oi.version = old;
        oi.size = 16;
        target.pgs.get_mut(&pg.spg).unwrap().objects.insert(
            oid.clone(),
            crate::store::MemObj {
                data: b"XXXXXXXXXXXXXXXX".to_vec(),
                xattrs: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
                omap: keys.clone(),
                omap_header: b"header".to_vec(),
            },
        );
        let mut source = target.clone();
        oi.version = current;
        let object = source
            .pgs
            .get_mut(&pg.spg)
            .unwrap()
            .objects
            .get_mut(&oid)
            .unwrap();
        object.data = b"0123456789abcdef".to_vec();
        object
            .xattrs
            .insert(b"_".to_vec(), denc::to_vec(&oi).unwrap());
        pg.info.last_update = current;
        pg.missing.add(oid.clone(), current, old, false);
        let info = source.recovery_info(pg.spg, &oid).unwrap();
        let mut progress = ObjectRecoveryProgress {
            omap_complete: true,
            ..Default::default()
        };
        let mut chunks = 0;
        loop {
            let op = source
                .build_push(pg.spg, &info, &progress, budget, 100)
                .unwrap();
            progress = op.after_progress.clone();
            pg.on_push(
                1,
                chunks + 1,
                pgwire::msgs::PRIO_DEFAULT,
                MOSDPGPush {
                    pgid: pg.spg,
                    map_epoch: 5,
                    min_epoch: 5,
                    from: PgShard {
                        osd: 1,
                        shard: ShardId::NO_SHARD,
                    },
                    pushes: vec![op],
                    ..Default::default()
                },
                &target,
                &mut Probe::default(),
            );
            let actions = pg.take_actions();
            assert!(
                !actions.iter().any(|a| matches!(a, Action::Send(s)
                if matches!(&s.body, Body::Repl(replwire::ReplMsg::PushReply(_))))),
                "recovery acknowledgement precedes durability"
            );
            for (token, txn) in persists(actions) {
                target.submit(pg.spg, &txn);
                pg.on_commit(chunks + 1, token, &target);
            }
            pg.take_actions();
            chunks += 1;
            if progress.is_complete() {
                break;
            }
            assert!(chunks < 10);
        }
        let got = &target.objects(pg.spg)[&oid];
        assert_eq!(got.data, b"0123456789abcdef");
        assert_eq!(
            got.omap, keys,
            "budget={budget}: unchanged omap lost during recovery"
        );
        assert_eq!(got.omap_header, b"header");
        assert!(!pg.missing.contains(&oid));
    }
}

/// P10: our copy is absent although our missing set says we have it and the peer needs it: it becomes missing here
/// (classic `primary_error`) and is pulled from a holder, loudly; never a silent skip.
#[test]
fn recovery_turns_an_absent_local_copy_into_a_local_missing_item() {
    let oid = Hobject::new(b"gone", SnapId::NOSNAP, 7, 1, b"");
    let need = Eversion::new(4, 1);
    let (mut pg, store, peer) = recovering_pair(None);
    pg.info.last_update = need;
    pg.pg_committed_to = need;
    let mut pm = MissingSet::new(true);
    pm.add(oid.clone(), need, Eversion::default(), false);
    pg.prim.peer_missing.insert(peer, pm);
    pg.rec.cap = 3; // the lease a core's budget would hand out
    pg.rec.burst = usize::MAX;
    pg.recovery_step(&store);
    let actions = pg.take_actions();
    assert!(pushes_to(&actions, 1).is_empty());
    assert!(pg.missing.contains(&oid), "lost local copy is missing now");
    assert!(
        pg.counters().errors.contains_key(
            "recovery: local copy absent or older than needed, re-pulling from a peer"
        )
    );
}

/// A pulled object is no longer missing once its last chunk arrived, but the store holds it only after that apply: a
/// peer that misses it too is pushed to after the commit, never from an early read that takes the not-yet-applied
/// object for a lost local copy (live, case 21 mixed gate 2026-11-01: a fresh primary + a fresh replica after a remap
/// "repaired" every object it pulled, pulled it twice, OSD_TOO_MANY_REPAIRS). Spec replication.md 6.6.
#[test]
fn a_pulled_object_is_pushed_once_its_local_apply_committed() {
    let oid = Hobject::new(b"pulled", SnapId::NOSNAP, 7, 1, b"");
    let v = Eversion::new(4, 1);
    let (mut pg, mut store, peer) = recovering_pair(None);
    pg.info.last_update = v;
    pg.pg_committed_to = v;
    pg.missing.add(oid.clone(), v, Eversion::default(), false);
    let mut pm = MissingSet::new(true);
    pm.add(oid.clone(), v, Eversion::default(), false);
    pg.prim.peer_missing.insert(peer, pm);
    pg.rec.cap = 3; // the lease a core's budget would hand out
    pg.rec.burst = usize::MAX;
    let source = PgShard {
        osd: 2,
        shard: ShardId::NO_SHARD,
    };
    let oi = replwire::ObjectInfo {
        soid: oid.clone(),
        version: v,
        size: 4,
        ..Default::default()
    };
    let info = ObjectRecoveryInfo {
        soid: oid.clone(),
        version: v,
        size: 4,
        copy_subset: BTreeMap::from([(0, 4)]),
        oi: oi.clone(),
        ..Default::default()
    };
    pg.rec.pulls.insert(
        oid.clone(),
        PullInfo {
            from: source.osd,
            epoch: 5,
            info: info.clone(),
            progress: ObjectRecoveryProgress::default(),
            stat: Default::default(),
        },
    );
    // `Pg::handle_msg`: the pull response, then the event's recovery pass, before the driver queues the txn
    pg.on_push(
        source.osd,
        1,
        pgwire::msgs::PRIO_DEFAULT,
        MOSDPGPush {
            pgid: pg.spg,
            from: source,
            map_epoch: 5,
            min_epoch: 5,
            pushes: vec![PushOp {
                soid: oid.clone(),
                version: v,
                data: b"data".to_vec().into(),
                data_included: BTreeMap::from([(0, 4)]),
                attrset: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
                recovery_info: info,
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
        },
        &store,
        &mut Probe::default(),
    );
    pg.after_event(&store);
    let actions = pg.take_actions();
    assert!(!pg.missing.contains(&oid), "recovered here");
    assert!(
        pg.counters().errors.is_empty(),
        "{:?}",
        pg.counters().errors
    );
    assert!(pg.damaged().next().is_none(), "never taken for damage");
    assert!(
        pushes_to(&actions, 1).is_empty(),
        "nothing pushed before the local apply is in the store"
    );
    for (i, (token, txn)) in persists(actions).into_iter().enumerate() {
        store.submit(pg.spg, &txn);
        pg.on_commit(i as u64 + 1, token, &store);
    }
    let actions = pg.take_actions();
    assert_eq!(pushes_to(&actions, 1), vec![(oid, v)]);
    assert!(
        pg.counters().errors.is_empty(),
        "{:?}",
        pg.counters().errors
    );
    assert_eq!(pg.shards_repaired(), 0);
}

/// R5: a reply's `last_complete_ondisk` is the value taken when its entry was appended, never re-sampled at commit:
/// two log updates appended, the first commits, its reply must not claim the second (not durable yet).
#[test]
fn reply_last_complete_ondisk_is_the_enqueue_value() {
    let (mut pg, store) = backfill_target(None);
    pg.info.last_backfill = Hobject::MAX();
    let oid = Hobject::new(b"err", SnapId::NOSNAP, 7, 1, b"");
    let ulm = |v: u64| replwire::MOSDPGUpdateLogMissing {
        map_epoch: 5,
        pgid: SpgT {
            pgid: PgT::new(1, 0),
            shard: ShardId::NO_SHARD,
        },
        rep_tid: v,
        entries: denc::to_vec(&vec![pgwire::LogEntry {
            op: pgwire::LogOp::ERROR,
            soid: oid.clone(),
            version: Eversion::new(5, v),
            return_code: -2,
            ..Default::default()
        }])
        .unwrap(),
        min_epoch: 5,
        ..Default::default()
    };
    pg.on_update_log_missing(1, 1, ulm(1));
    pg.on_update_log_missing(1, 2, ulm(2));
    let pending = persists(pg.take_actions());
    assert_eq!(pending.len(), 2, "one store txn per update");
    assert_eq!(pg.info.last_complete, Eversion::new(5, 2));
    pg.on_commit(1, pending[0].0, &store);
    let lcod: Vec<Eversion> = pg
        .take_actions()
        .into_iter()
        .filter_map(|a| match a {
            Action::Send(s) => match s.body {
                Body::Repl(replwire::ReplMsg::UpdateLogMissingReply(r)) => {
                    Some(r.last_complete_ondisk)
                }
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(lcod, vec![Eversion::new(5, 1)]);
}

/// Our missing objects start in (kicked first, then needed version, then oid) order, `cap - inflight` per pass; a pass
/// at the cap starts nothing and asks for another pass when an op completes.
#[test]
fn recovery_pulls_start_in_need_order_and_nothing_at_the_cap() {
    let (mut pg, store, peer) = recovering_pair(None);
    let mut pi = PgInfo::new(pg.spg);
    pi.last_update = Eversion::new(4, 9);
    pi.last_backfill = Hobject::MAX();
    pg.prim.peer_info.insert(peer, pi);
    let obj = |n: &str| Hobject::new(n.as_bytes(), SnapId::NOSNAP, 7, 1, b"");
    // oid order a..e, needed versions descending: need order is e, d, c, b, a
    for (i, n) in ["a", "b", "c", "d", "e"].into_iter().enumerate() {
        pg.missing.add(
            obj(n),
            Eversion::new(4, 9 - i as u64),
            Eversion::default(),
            false,
        );
    }
    pg.info.last_update = Eversion::new(4, 9);
    pg.pg_committed_to = Eversion::new(4, 9);
    pg.rec.kick.insert(obj("b")); // a write waits for b: first
    pg.rec.cap = 3;
    pg.rec.burst = usize::MAX;
    pg.rec.wants = false;
    pg.recovery_step(&store);
    let started: BTreeSet<Hobject> = pg.rec.pulls.keys().cloned().collect();
    assert_eq!(started, BTreeSet::from([obj("b"), obj("e"), obj("d")]));
    assert!(
        pg.rec.wants,
        "over the cap: another pass when one completes"
    );
    // at the cap: nothing more starts, a later pass is still requested
    let _ = pg.take_actions();
    pg.rec.wants = false;
    pg.recovery_step(&store);
    assert_eq!(pg.rec.pulls.len(), 3);
    assert!(pg.take_actions().is_empty());
    assert!(pg.rec.wants);
}

/// Micro bench (`cargo test -p peering --release recovery_step_cost -- --ignored --nocapture`): ns per
/// `recovery_step` event with 100k missing objects and cap 10, at the cap and one below it.
#[test]
#[ignore = "T4: micro bench"]
fn recovery_step_cost_with_a_large_missing_set() {
    let (mut pg, store, peer) = recovering_pair(None);
    let mut pi = PgInfo::new(pg.spg);
    pi.last_update = Eversion::new(4, 1);
    pi.last_backfill = Hobject::MAX();
    pg.prim.peer_info.insert(peer, pi);
    for n in 0..100_000u64 {
        let oid = Hobject::new(format!("o{n:06}").as_bytes(), SnapId::NOSNAP, 7, 1, b"");
        pg.missing
            .add(oid, Eversion::new(4, 1), Eversion::default(), false);
    }
    pg.rec.cap = 10;
    pg.rec.burst = usize::MAX;
    pg.recovery_step(&store);
    assert_eq!(pg.rec.pulls.len(), 10);
    let _ = pg.take_actions();
    let t = std::time::Instant::now();
    for _ in 0..20 {
        pg.recovery_step(&store);
    }
    eprintln!("at cap: {} ns/event", t.elapsed().as_nanos() / 20);
    let first = pg.rec.pulls.keys().next().cloned().unwrap();
    let t = std::time::Instant::now();
    for _ in 0..20 {
        pg.rec.pulls.remove(&first);
        pg.recovery_step(&store);
    }
    eprintln!("one below cap: {} ns/event", t.elapsed().as_nanos() / 20);
}

/// A recovery deferred mid-pull (`cancel_inflight`) and granted again starts a new pull of the same object from the same
/// source; a late continuation chunk of the dropped pull must not be taken as a reply of the new one (two streams would
/// interleave in one temp object, and the rename on the old stream's last chunk would install the mix as recovered).
#[test]
fn a_stale_chunk_of_a_cancelled_pull_does_not_join_the_new_pull() {
    let (mut pg, store, source) = primary(false);
    let oid = Hobject::new(b"big", SnapId::NOSNAP, 7, 1, b"");
    let v = Eversion::new(4, 1);
    pg.info.last_update = v;
    pg.missing.add(oid.clone(), v, Eversion::default(), false);
    let info = ObjectRecoveryInfo {
        soid: oid.clone(),
        version: v,
        size: 12,
        copy_subset: BTreeMap::from([(0, 12)]),
        ..Default::default()
    };
    // the new pull: just sent, nothing received yet
    pg.rec.pulls.insert(
        oid.clone(),
        PullInfo {
            from: source.osd,
            epoch: 5,
            info: info.clone(),
            progress: ObjectRecoveryProgress::default(),
            stat: Default::default(),
        },
    );
    let mid = |to: u64| ObjectRecoveryProgress {
        first: false,
        data_recovered_to: to,
        ..Default::default()
    };
    // chunk 2 of the dropped pull (bytes 4..8) arrives first
    pg.on_push(
        source.osd,
        1,
        pgwire::msgs::PRIO_DEFAULT,
        MOSDPGPush {
            pgid: pg.spg,
            from: source,
            map_epoch: 5,
            min_epoch: 5,
            pushes: vec![PushOp {
                soid: oid.clone(),
                version: v,
                data: b"old2".to_vec().into(),
                data_included: BTreeMap::from([(4, 4)]),
                recovery_info: info,
                before_progress: mid(4),
                after_progress: mid(8),
                ..Default::default()
            }],
            ..Default::default()
        },
        &store,
        &mut Probe::default(),
    );
    let actions = pg.take_actions();
    let pulls = actions
        .iter()
        .filter(|a| {
            matches!(a, Action::Send(s) if matches!(&s.body, Body::Repl(replwire::ReplMsg::Pull(_))))
        })
        .count();
    assert_eq!(pulls, 0, "no second pull stream");
    assert_eq!(
        pg.rec.pulls[&oid].progress,
        ObjectRecoveryProgress::default(),
        "the new pull still waits for its first chunk"
    );
    assert!(
        persists(actions).iter().all(|(_, t)| !t
            .ops
            .iter()
            .any(|o| matches!(o, StoreOp::RecoveryTxn { .. }))),
        "nothing of the stale chunk is applied"
    );
    assert!(pg.missing.contains(&oid));
}

/// Object metadata can remain readable while a later data/omap read fails. Both the first push and a continuation
/// must put the primary's copy into recovery, rather than retrying that broken source forever. A version change or a
/// queued removal is no damage and leaves the primary's copy alone.
#[test]
fn recovery_payload_read_failure_pulls_a_healthy_peer() {
    use crate::plog::MissingSet;
    use crate::store::StoreReadError;
    use replwire::{MOSDPGPushReply, PushReplyOp, ReplMsg};

    for continuation in [false, true] {
        for error in [
            StoreReadError::Corrupt,
            StoreReadError::Io,
            StoreReadError::VersionMismatch,
            StoreReadError::NoObject,
        ] {
            let damaged = matches!(error, StoreReadError::Corrupt | StoreReadError::Io);
            let (mut pg, mut store, _) = primary(false);
            let oid = Hobject::new(b"payload-read-error", SnapId::NOSNAP, 7, 1, b"");
            let version = Eversion::new(4, 1);
            let target = PgShard {
                osd: 1,
                shard: ShardId::NO_SHARD,
            };
            let healthy = PgShard {
                osd: 2,
                shard: ShardId::NO_SHARD,
            };
            pg.acting = vec![0, 1, 2];
            pg.up = pg.acting.clone();
            pg.info.last_backfill = Hobject::MAX();
            pg.info.last_update = version;
            pg.prim.acting_recovery_backfill = [pg.me, target, healthy].into_iter().collect();
            for peer in [target, healthy] {
                pg.prim.peer_info.insert(
                    peer,
                    PgInfo {
                        last_update: version,
                        last_backfill: Hobject::MAX(),
                        ..PgInfo::new(pg.spg)
                    },
                );
                pg.prim.peer_missing.insert(peer, MissingSet::new(true));
            }
            pg.prim.peer_missing.get_mut(&target).unwrap().add(
                oid.clone(),
                Eversion::new(3, 1), // sending our current copy is valid even when the target needs an older version
                Eversion::default(),
                false,
            );
            pg.rec.cap = 4;
            pg.rec.burst = usize::MAX;
            Arc::make_mut(&mut pg.cfg).recovery_max_chunk = 4;
            store.pgs.get_mut(&pg.spg).unwrap().objects.insert(
                oid.clone(),
                MemObj {
                    data: b"payload".to_vec(),
                    xattrs: BTreeMap::from([(
                        b"_".to_vec(),
                        denc::to_vec(&replwire::ObjectInfo {
                            soid: oid.clone(),
                            version,
                            size: 7,
                            ..Default::default()
                        })
                        .unwrap(),
                    )]),
                    ..Default::default()
                },
            );
            if continuation {
                pg.recovery_step(&store);
                assert!(pg.rec.pushes.contains_key(&(oid.clone(), target.osd)));
                pg.take_actions();
            }
            *store.push_error.borrow_mut() = Some(error.clone());
            if continuation {
                let interval = pg.last_peering_reset;
                pg.on_push_reply(
                    target.osd,
                    pg.rec.pushes[&(oid.clone(), target.osd)].tid.unwrap(),
                    pgwire::msgs::PRIO_DEFAULT,
                    MOSDPGPushReply {
                        map_epoch: interval,
                        min_epoch: interval,
                        replies: vec![PushReplyOp { soid: oid.clone() }],
                        ..Default::default()
                    },
                    &store,
                );
            } else {
                pg.recovery_step(&store);
            }
            if !damaged {
                // a newer local version or a queued removal is no damage: our copy must not become missing
                assert!(
                    !pg.missing.contains(&oid),
                    "continuation={continuation}, error={error:?}: readable primary marked missing"
                );
                continue;
            }
            assert!(
                pg.missing.contains(&oid),
                "continuation={continuation}, error={error:?}: unreadable primary must become missing"
            );
            assert!(
                pg.prim.peer_missing[&target].contains(&oid),
                "no false completion at the target"
            );
            assert_eq!(pg.missing.get(&oid).unwrap().need, version);
            pg.recovery_step(&store);
            assert_eq!(pg.rec.pulls[&oid].from, healthy.osd);
            assert!(pg.take_actions().iter().any(|a| matches!(a,
                Action::Send(s) if s.to == healthy.osd && matches!(&s.body, Body::Repl(ReplMsg::Pull(m)) if m.pulls.iter().any(|p| p.soid == oid))
            )), "repair must pull the healthy third copy");
        }
    }
}

/// Reservations belong to the acting primary. A different up OSD must neither consume a scarce remote slot nor
/// release the primary's slot/space while its recovery is running. Exercise dispatch and authorized controls.
#[test]
fn recovery_reservations_reject_nonprimary_senders() {
    use crate::pg::RepRes;
    use replwire::{MBackfillReserve, MRecoveryReserve, ReplMsg};

    for ec in [None, Some(false), Some(true)] {
        for backfill in [false, true] {
            for release in [false, true] {
                for sender in [2, 1] {
                    let (mut pg, store) = backfill_target(ec);
                    if release {
                        pg.rep_res = RepRes::Recovering { backfill };
                        pg.bf_space = 8192;
                    }
                    let before_res = pg.rep_res;
                    let before_space = pg.bf_space;
                    let msg = if backfill {
                        let mut m = MBackfillReserve::reply(
                            pg.spg,
                            5,
                            if release {
                                MBackfillReserve::RELEASE
                            } else {
                                MBackfillReserve::REQUEST
                            },
                        );
                        m.primary_num_bytes = 32768;
                        ReplMsg::BackfillReserve(m)
                    } else {
                        ReplMsg::RecoveryReserve(MRecoveryReserve::reply(
                            pg.spg,
                            5,
                            if release {
                                MRecoveryReserve::RELEASE
                            } else {
                                MRecoveryReserve::REQUEST
                            },
                        ))
                    };
                    pg.handle_msg(
                        0,
                        Inbound {
                            from: sender,
                            tid: 0,
                            prio: pgwire::msgs::PRIO_DEFAULT,
                            ingress: Default::default(),
                            body: Box::new(Body::Repl(msg)),
                        },
                        &store,
                    );
                    let actions = pg.take_actions();
                    let slot_action = actions.iter().any(|a| matches!(a, Action::Resv(_)));
                    if sender != pg.acting_primary {
                        assert_eq!(
                            pg.rep_res, before_res,
                            "{ec:?} backfill={backfill} release={release}: foreign request changes slot state"
                        );
                        assert_eq!(
                            pg.bf_space, before_space,
                            "foreign request changes reserved space"
                        );
                        assert!(
                            !slot_action,
                            "foreign request manipulates OSD-wide reserver"
                        );
                    } else {
                        assert!(slot_action, "acting primary must drive the reserver");
                        assert_eq!(
                            pg.rep_res,
                            if release {
                                RepRes::NotRecovering
                            } else if backfill {
                                RepRes::WaitBackfill
                            } else {
                                RepRes::WaitRecovery
                            }
                        );
                        if release {
                            assert_eq!(pg.bf_space, 0);
                        } else if backfill {
                            assert!(pg.bf_space > 0);
                        }
                    }
                }
            }
        }
    }
}

/// NT-deadcode-02: a replica's backfill scan digest lists at most `osd_backfill_scan_max` objects (was a fixed 512).
#[test]
fn backfill_scan_digest_follows_osd_backfill_scan_max() {
    use replwire::{MOSDPGScan, ReplMsg};

    let (mut pg, mut store) = backfill_target(None);
    for i in 0..5 {
        let oid = Hobject::new(format!("o{i}").as_bytes(), SnapId::NOSNAP, i, 1, b"");
        let oi = replwire::ObjectInfo {
            soid: oid.clone(),
            version: Eversion::new(4, u64::from(i) + 1),
            ..Default::default()
        };
        store.pgs.get_mut(&pg.spg).unwrap().objects.insert(
            oid,
            MemObj {
                xattrs: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
                ..Default::default()
            },
        );
    }
    let mut cfg = (*pg.cfg).clone();
    cfg.backfill_scan_min = 1;
    cfg.backfill_scan_max = 2;
    pg.cfg = Arc::new(cfg);
    let scan = MOSDPGScan {
        pgid: pg.spg,
        map_epoch: 5,
        query_epoch: 5,
        op: MOSDPGScan::OP_GET_DIGEST,
        begin: Hobject::MIN(),
        end: Hobject::MAX(),
        from: PgShard {
            osd: 1,
            shard: pg.primary_shard(),
        },
        digest: None,
    };
    pg.handle_msg(
        0,
        Inbound {
            from: 1,
            tid: 1,
            prio: pgwire::msgs::PRIO_DEFAULT,
            ingress: Default::default(),
            body: Box::new(Body::Repl(ReplMsg::Scan(scan))),
        },
        &store,
    );
    let digests: Vec<usize> = pg
        .take_actions()
        .iter()
        .filter_map(|a| match a {
            Action::Send(s) => match &s.body {
                Body::Repl(ReplMsg::Scan(m)) if m.op == MOSDPGScan::OP_DIGEST => {
                    m.digest.as_ref().map(Vec::len)
                }
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(digests, vec![2]);
}

/// A replica whose local listing fails cannot answer a GET_DIGEST (a partial list would make the primary derive
/// removals) and no scan answer carries the reason, so it fail-stops the OSD (adr 0066; classic aborts on its own
/// listing assertion, and a classic primary has no scan deadline to wait out). Nothing is sent for it: no digest, no
/// REVOKE, no REVOKE_TOOFULL, no RELEASE.
#[test]
fn a_failed_scan_fail_stops_the_replica() {
    use crate::pg::RepRes;
    use replwire::{MOSDPGScan, ReplMsg};

    let (mut pg, mut store) = backfill_target(None);
    pg.rep_res = RepRes::Recovering { backfill: true };
    store.pgs.get_mut(&pg.spg).unwrap().objects.insert(
        Hobject::new(b"scan-me", SnapId::NOSNAP, 7, 1, b""),
        MemObj {
            data: b"payload".to_vec(),
            ..Default::default()
        },
    );
    store.list_error = true;
    let scan = MOSDPGScan {
        pgid: pg.spg,
        map_epoch: 5,
        query_epoch: 5,
        op: MOSDPGScan::OP_GET_DIGEST,
        begin: Hobject::MIN(),
        end: Hobject::MAX(),
        from: PgShard {
            osd: 1,
            shard: pg.primary_shard(),
        },
        digest: None,
    };
    pg.handle_msg(
        0,
        Inbound {
            from: 1,
            tid: 1,
            prio: pgwire::msgs::PRIO_DEFAULT,
            ingress: Default::default(),
            body: Box::new(Body::Repl(ReplMsg::Scan(scan))),
        },
        &store,
    );
    let actions = pg.take_actions();
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, Action::Fatal { spg, .. } if *spg == pg.spg)),
        "a failed listing fail-stops the OSD: {actions:?}"
    );
    assert!(
        !actions.iter().any(|a| matches!(a, Action::Send(_))),
        "nothing goes to the primary (no digest, no REVOKE, no REVOKE_TOOFULL, no RELEASE): {actions:?}"
    );
    assert!(
        !actions.iter().any(|a| matches!(a, Action::Resv(_))),
        "no slot traffic: {actions:?}"
    );
    let logged = pg.notes.join("\n");
    assert!(
        logged.contains("FATAL backfill scan list failed") && logged.contains("Io"),
        "the FATAL line names the range and the store error: {logged}"
    );
}

/// Sent `(type, tid, prio)` of the repl messages in `actions`.
fn repl_sends(actions: &[Action]) -> Vec<(u16, u64, u16)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(s) if matches!(s.body, Body::Repl(_)) => {
                Some((s.body.msg_type(), s.tid, s.prio))
            }
            _ => None,
        })
        .collect()
}

/// NT-flags-05: classic answers a recovery request with the request's header priority (push reply, the push serving
/// a pull, a pull continuation, the next push chunk after a push reply); a locally derived class or the default 127
/// would move the work into another classic mclock class.
#[test]
fn recovery_replies_echo_the_request_priority() {
    use replwire::{MOSDPGPull, MOSDPGPushReply, PullOp, PushReplyOp, ty};
    const PRIO: u16 = 10;
    // replica: the durable push reply echoes the push's priority
    let (mut pg, mut target) = backfill_target(None);
    let oid = Hobject::new(b"echo", SnapId::NOSNAP, 7, 1, b"");
    let v = Eversion::new(4, 1);
    let mut oi = replwire::ObjectInfo::new(oid.clone());
    oi.version = v;
    oi.size = 4;
    let mut source = target.clone();
    source.pgs.get_mut(&pg.spg).unwrap().objects.insert(
        oid.clone(),
        crate::store::MemObj {
            data: b"echo".to_vec(),
            xattrs: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
            ..Default::default()
        },
    );
    pg.info.last_update = v;
    pg.missing.add(oid.clone(), v, Eversion::default(), false);
    let info = source.recovery_info(pg.spg, &oid).unwrap();
    let progress = ObjectRecoveryProgress {
        omap_complete: true,
        ..Default::default()
    };
    let op = source
        .build_push(pg.spg, &info, &progress, 1 << 20, 100)
        .unwrap();
    let from = PgShard {
        osd: 1,
        shard: ShardId::NO_SHARD,
    };
    pg.on_push(
        1,
        7,
        PRIO,
        MOSDPGPush {
            pgid: pg.spg,
            map_epoch: 5,
            min_epoch: 5,
            from,
            pushes: vec![op],
            ..Default::default()
        },
        &target,
        &mut Probe::default(),
    );
    let mut sent = Vec::new();
    for (token, txn) in persists(pg.take_actions()) {
        target.submit(pg.spg, &txn);
        pg.on_commit(1, token, &target);
        sent.extend(repl_sends(&pg.take_actions()));
    }
    assert_eq!(sent, vec![(ty::PUSH_REPLY, 7, PRIO)]);
    // the push answering a pull echoes the pull's priority
    pg.on_pull(
        1,
        8,
        PRIO,
        MOSDPGPull {
            pgid: pg.spg,
            map_epoch: 5,
            min_epoch: 5,
            from,
            pulls: vec![PullOp {
                soid: oid.clone(),
                recovery_info: info,
                recovery_progress: progress,
            }],
            ..Default::default()
        },
        &target,
        &mut Probe::default(),
    );
    assert_eq!(repl_sends(&pg.take_actions()), vec![(ty::PUSH, 8, PRIO)]);

    // primary: a new push carries the local class (mclock best effort here), the next chunk the reply's priority
    let oid = Hobject::new(b"chunked", SnapId::NOSNAP, 7, 1, b"");
    let (old, cur) = (Eversion::new(4, 1), Eversion::new(4, 2));
    let (mut pg, store, peer) = recovering_pair(Some((&oid, cur)));
    Arc::make_mut(&mut pg.cfg).recovery_max_chunk = 2;
    let mut pm = MissingSet::new(true);
    pm.add(oid.clone(), old, Eversion::default(), false);
    pg.prim.peer_missing.insert(peer, pm);
    pg.rec.cap = 3;
    pg.rec.burst = usize::MAX;
    pg.recovery_step(&store);
    assert_eq!(
        repl_sends(&pg.take_actions()),
        vec![(
            ty::PUSH,
            pg.rec.pushes[&(oid.clone(), peer.osd)].tid.unwrap(),
            5
        )]
    );
    pg.on_push_reply(
        peer.osd,
        pg.rec.pushes[&(oid.clone(), peer.osd)].tid.unwrap(),
        PRIO,
        MOSDPGPushReply {
            pgid: pg.spg,
            map_epoch: 5,
            min_epoch: 5,
            from: peer,
            replies: vec![PushReplyOp { soid: oid.clone() }],
            ..Default::default()
        },
        &store,
    );
    assert_eq!(
        repl_sends(&pg.take_actions()),
        vec![(
            ty::PUSH,
            pg.rec.pushes[&(oid.clone(), peer.osd)].tid.unwrap(),
            PRIO
        )]
    );
}

/// `osd_recovery_max_single_start` (spec op-qos.md 7.3): one admitted dispatch starts at most its burst of objects, even
/// with lease left; a PG with no burst starts nothing and waits for the scheduler (`rec.wants`).
#[test]
fn a_dispatch_starts_at_most_its_burst_of_objects() {
    let v = Eversion::new(4, 1);
    let oids: Vec<Hobject> = (0..3u32)
        .map(|i| Hobject::new(format!("o{i}").as_bytes(), SnapId::NOSNAP, 7 + i, 1, b""))
        .collect();
    let (mut pg, mut store, peer) = recovering_pair(Some((&oids[0], v)));
    let objs = &mut store.pgs.get_mut(&pg.spg).unwrap().objects;
    let first = objs[&oids[0]].clone();
    for o in &oids[1..] {
        let mut m = first.clone();
        let oi = replwire::ObjectInfo {
            soid: o.clone(),
            version: v,
            size: 4,
            ..Default::default()
        };
        m.xattrs.insert(b"_".to_vec(), denc::to_vec(&oi).unwrap());
        objs.insert(o.clone(), m);
    }
    let mut pm = MissingSet::new(true);
    for o in &oids {
        pm.add(o.clone(), v, Eversion::default(), false);
    }
    pg.prim.peer_missing.insert(peer, pm);
    pg.rec.cap = 3;
    pg.rec.burst = 1;
    pg.recovery_step(&store);
    assert_eq!(pushes_to(&pg.take_actions(), 1).len(), 1);
    assert_eq!(pg.rec.burst, 0);
    assert!(
        pg.rec.wants,
        "work left: the PG waits for its next dispatch"
    );
    pg.rec.wants = false;
    pg.recovery_step(&store);
    assert!(
        pushes_to(&pg.take_actions(), 1).is_empty(),
        "no burst: nothing starts"
    );
    assert!(pg.rec.wants);
    pg.rec.burst = 2;
    pg.recovery_step(&store);
    assert_eq!(pushes_to(&pg.take_actions(), 1).len(), 2);
}

/// A classic replica answering a pull (`handle_pull`): size, copy_subset and oi come from its store, the `ss` is echoed
/// unchanged from the request (classic never fills it from the head).
fn classic_pull_reply(source: &MemStore, spg: SpgT, pull: &replwire::PullOp) -> PushOp {
    let mut ri = source
        .recovery_info(spg, &pull.soid)
        .expect("source holds the object");
    ri.ss = pull.recovery_info.ss.clone();
    source
        .build_push(spg, &ri, &pull.recovery_progress, 1 << 20, 1000)
        .expect("classic push")
}

fn pull_ops(actions: &[Action]) -> Vec<replwire::PullOp> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(s) => match &s.body {
                Body::Repl(replwire::ReplMsg::Pull(m)) => Some(m),
                _ => None,
            },
            _ => None,
        })
        .flat_map(|m| m.pulls.iter().cloned())
        .collect()
}

/// Deliver one pull response, apply and commit it; returns the actions of the passes after the commit.
fn deliver_pull_reply(pg: &mut Pg, store: &mut MemStore, from: PgShard, op: PushOp) -> Vec<Action> {
    pg.on_push(
        from.osd,
        1,
        pgwire::msgs::PRIO_DEFAULT,
        MOSDPGPush {
            pgid: pg.spg,
            map_epoch: 5,
            min_epoch: 5,
            from,
            pushes: vec![op],
            ..Default::default()
        },
        store,
        &mut Probe::default(),
    );
    pg.after_event(store);
    for (i, (token, txn)) in persists(pg.take_actions()).into_iter().enumerate() {
        store.submit(pg.spg, &txn);
        pg.on_commit(i as u64 + 1, token, store);
    }
    pg.take_actions()
}

/// PEER-1: a clone pulled from a classic OSD keeps its snap mapper entry. Classic `handle_pull` echoes the `ss` of the
/// pull unchanged, so the primary attaches its head's SnapSet and the clone waits for that head (also until the head's
/// apply is durable). Without it the clone is mapped to nothing: the snap trimmer never finds it, it stays on disk and
/// the PG still reports the snap purged.
#[test]
fn a_clone_pulled_from_a_classic_source_keeps_its_snap_mapper_entry() {
    let head = Hobject::new(b"snapped", SnapId::NOSNAP, 7, 1, b"");
    let clone = Hobject::new(b"snapped", SnapId(5), 7, 1, b"");
    let v = Eversion::new(4, 1);
    let ss = replwire::SnapSet {
        seq: 5,
        clones: vec![SnapId(5)],
        clone_overlap: BTreeMap::from([(SnapId(5), BTreeMap::new())]),
        clone_size: BTreeMap::from([(SnapId(5), 4)]),
        clone_snaps: BTreeMap::from([(SnapId(5), vec![SnapId(5)])]),
    };
    let (mut pg, mut store, peer) = recovering_pair(None);
    let mut pi = PgInfo::new(pg.spg);
    pi.last_update = v;
    pi.last_backfill = Hobject::MAX();
    pg.prim.peer_info.insert(peer, pi);
    pg.info.last_update = v;
    pg.pg_committed_to = v;
    pg.missing.add(head.clone(), v, Eversion::default(), false);
    pg.missing.add(clone.clone(), v, Eversion::default(), false);
    pg.rec.cap = 3;
    pg.rec.burst = usize::MAX;
    // the classic replica: the head with its SnapSet, and the clone
    let mut source = MemStore::new();
    source.submit(
        pg.spg,
        &StoreTxn {
            ops: vec![StoreOp::CreatePg],
        },
    );
    let oi = |oid: &Hobject| replwire::ObjectInfo {
        soid: oid.clone(),
        version: v,
        size: 4,
        ..Default::default()
    };
    let objs = &mut source.pgs.get_mut(&pg.spg).unwrap().objects;
    objs.insert(
        head.clone(),
        crate::store::MemObj {
            data: b"head".to_vec(),
            xattrs: BTreeMap::from([
                (b"_".to_vec(), denc::to_vec(&oi(&head)).unwrap()),
                (b"snapset".to_vec(), denc::to_vec(&ss).unwrap()),
            ]),
            ..Default::default()
        },
    );
    objs.insert(
        clone.clone(),
        crate::store::MemObj {
            data: b"data".to_vec(),
            xattrs: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi(&clone)).unwrap())]),
            ..Default::default()
        },
    );

    // pass 1: the clone waits for its head, only the head is pulled
    pg.recovery_step(&store);
    let pulls = pull_ops(&pg.take_actions());
    assert_eq!(
        pulls.iter().map(|p| p.soid.clone()).collect::<Vec<_>>(),
        vec![head.clone()]
    );
    // the head's reply, committed: no clone pull before that (its SnapSet is not readable yet)
    let head_op = classic_pull_reply(&source, pg.spg, &pulls[0]);
    let actions = deliver_pull_reply(&mut pg, &mut store, peer, head_op);
    assert!(pg.applying.is_empty(), "the head's apply committed");
    // pass 2: the clone is pulled with the head's SnapSet
    let pulls = pull_ops(&actions);
    assert_eq!(
        pulls.iter().map(|p| p.soid.clone()).collect::<Vec<_>>(),
        vec![clone.clone()]
    );
    assert_eq!(
        pulls[0].recovery_info.ss.clone_snaps.get(&SnapId(5)),
        Some(&vec![SnapId(5)]),
        "the pull carries the head SnapSet"
    );
    // the classic reply echoes it: the clone is applied with its mapper entry
    let clone_op = classic_pull_reply(&source, pg.spg, &pulls[0]);
    assert_eq!(clone_op.recovery_info.ss, pulls[0].recovery_info.ss);
    deliver_pull_reply(&mut pg, &mut store, peer, clone_op);
    assert_eq!(
        store.pgs[&pg.spg].snapmap.get(&clone),
        Some(vec![5]),
        "the clone is mapped to its snaps"
    );
    assert_eq!(
        store.snapmap_next(pg.spg, 5, 8).unwrap(),
        vec![clone.clone()],
        "the snap trimmer finds the clone of snap 5"
    );
    // the trim step of snap 5 removes it (the head SnapSet arrived with the head)
    let (hoi, hss, coi) = {
        let objs = &store.pgs[&pg.spg].objects;
        let raw = |o: &Hobject, n: &[u8]| -> Vec<u8> { objs[o].xattrs[n].clone() };
        let hoi: replwire::ObjectInfo = denc::from_slice(&raw(&head, b"_")).unwrap();
        let hss: replwire::SnapSet = denc::from_slice(&raw(&head, b"snapset")).unwrap();
        let coi: replwire::ObjectInfo = denc::from_slice(&raw(&clone, b"_")).unwrap();
        (hoi, hss, coi)
    };
    let step = opexec::trim::plan_step(&opexec::trim::StepIn {
        head: &head,
        clone: &clone,
        snap: 5,
        queue: &crate::snaps::Ivs::new(),
        head_oi: &hoi,
        ss: &hss,
        clone_oi: &coi,
        now: denc::types::Time::new(1_700_000_000, 0),
        v: Eversion::new(4, 2),
    })
    .expect("trim step of snap 5");
    assert!(step.clone_deleted, "the trim of snap 5 deletes the clone");
}

/// PEER-1 (receive side): a clone pushed with a SnapSet that carries no entry for it (a classic peer that echoed an
/// empty `ss`) is mapped from the local head's SnapSet, never left without a mapper entry.
#[test]
fn a_clone_pushed_without_its_snapset_entry_is_mapped_from_the_local_head() {
    let head = Hobject::new(b"snapped", SnapId::NOSNAP, 7, 1, b"");
    let clone = Hobject::new(b"snapped", SnapId(5), 7, 1, b"");
    let v = Eversion::new(4, 1);
    let ss = replwire::SnapSet {
        seq: 5,
        clones: vec![SnapId(5)],
        clone_size: BTreeMap::from([(SnapId(5), 4)]),
        clone_snaps: BTreeMap::from([(SnapId(5), vec![SnapId(5)])]),
        ..Default::default()
    };
    let (mut pg, mut target) = backfill_target(None);
    pg.info.last_update = v;
    let oi = |oid: &Hobject| replwire::ObjectInfo {
        soid: oid.clone(),
        version: v,
        size: 4,
        ..Default::default()
    };
    target.pgs.get_mut(&pg.spg).unwrap().objects.insert(
        head.clone(),
        crate::store::MemObj {
            data: b"head".to_vec(),
            xattrs: BTreeMap::from([
                (b"_".to_vec(), denc::to_vec(&oi(&head)).unwrap()),
                (b"snapset".to_vec(), denc::to_vec(&ss).unwrap()),
            ]),
            ..Default::default()
        },
    );
    pg.missing.add(clone.clone(), v, Eversion::default(), false);
    let from = PgShard {
        osd: pg.acting_primary,
        shard: ShardId::NO_SHARD,
    };
    pg.on_push(
        from.osd,
        1,
        pgwire::msgs::PRIO_DEFAULT,
        MOSDPGPush {
            pgid: pg.spg,
            map_epoch: 5,
            min_epoch: 5,
            from,
            pushes: vec![PushOp {
                soid: clone.clone(),
                version: v,
                data: b"data".to_vec().into(),
                data_included: BTreeMap::from([(0, 4)]),
                attrset: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi(&clone)).unwrap())]),
                recovery_info: ObjectRecoveryInfo {
                    soid: clone.clone(),
                    version: v,
                    size: 4,
                    copy_subset: BTreeMap::from([(0, 4)]),
                    ss: replwire::SnapSet::default(),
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
        },
        &target,
        &mut Probe::default(),
    );
    pg.after_event(&target);
    for (i, (token, txn)) in persists(pg.take_actions()).into_iter().enumerate() {
        target.submit(pg.spg, &txn);
        pg.on_commit(i as u64 + 1, token, &target);
    }
    assert_eq!(
        target.pgs[&pg.spg].snapmap.get(&clone),
        Some(vec![5]),
        "the mapper entry comes from the local head's SnapSet"
    );
}

/// PEER-1 (review): an unreadable local head SnapSet is never papered over. The pull of a clone waits (no empty
/// `ss` that would leave the clone unmapped), the head is marked damaged for its own repair (see
/// [`a_damaged_head_is_repaired_before_its_clone`]), and a pushed clone without one is refused loudly (no ack, not
/// applied).
#[test]
fn a_clone_without_a_readable_head_snapset_is_never_recovered_unmapped() {
    let head = Hobject::new(b"snapped", SnapId::NOSNAP, 7, 1, b"");
    let clone = Hobject::new(b"snapped", SnapId(5), 7, 1, b"");
    let v = Eversion::new(4, 1);
    let ss = replwire::SnapSet {
        seq: 5,
        clones: vec![SnapId(5)],
        clone_size: BTreeMap::from([(SnapId(5), 4)]),
        clone_snaps: BTreeMap::from([(SnapId(5), vec![SnapId(5)])]),
        ..Default::default()
    };
    let oi = |oid: &Hobject| replwire::ObjectInfo {
        soid: oid.clone(),
        version: v,
        size: 4,
        ..Default::default()
    };
    // pull side: the head is here, its object_info does not decode (no SnapSet to carry)
    let (mut pg, mut store, peer) = recovering_pair(None);
    let mut pi = PgInfo::new(pg.spg);
    pi.last_update = v;
    pi.last_backfill = Hobject::MAX();
    pg.prim.peer_info.insert(peer, pi);
    pg.info.last_update = v;
    pg.pg_committed_to = v;
    pg.missing.add(clone.clone(), v, Eversion::default(), false);
    pg.rec.cap = 3;
    pg.rec.burst = usize::MAX;
    store.pgs.get_mut(&pg.spg).unwrap().objects.insert(
        head.clone(),
        crate::store::MemObj {
            data: b"head".to_vec(),
            xattrs: BTreeMap::from([
                (b"_".to_vec(), vec![0xff]),
                (b"snapset".to_vec(), denc::to_vec(&ss).unwrap()),
            ]),
            ..Default::default()
        },
    );
    pg.recovery_step(&store);
    assert!(
        pull_ops(&pg.take_actions()).is_empty(),
        "no pull of a clone whose head SnapSet is unreadable"
    );
    assert!(pg.rec.pulls.is_empty());
    // the unreadable head is no source of a SnapSet: it is marked damaged (recovered from a peer, then the clone is
    // retried; see `a_damaged_head_is_repaired_before_its_clone`), never skipped silently
    assert!(
        pg.missing().contains(&head),
        "the unreadable head is missing locally"
    );
    assert!(pg.damaged().any(|o| *o == head));
    // receive side: a replica gets a clone whose SnapSet has no entry for it and holds no readable head
    let (mut pg, mut target) = backfill_target(None);
    pg.info.last_update = v;
    pg.missing.add(clone.clone(), v, Eversion::default(), false);
    let from = PgShard {
        osd: pg.acting_primary,
        shard: ShardId::NO_SHARD,
    };
    pg.on_push(
        from.osd,
        1,
        pgwire::msgs::PRIO_DEFAULT,
        MOSDPGPush {
            pgid: pg.spg,
            map_epoch: 5,
            min_epoch: 5,
            from,
            pushes: vec![PushOp {
                soid: clone.clone(),
                version: v,
                data: b"data".to_vec().into(),
                data_included: BTreeMap::from([(0, 4)]),
                attrset: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi(&clone)).unwrap())]),
                recovery_info: ObjectRecoveryInfo {
                    soid: clone.clone(),
                    version: v,
                    size: 4,
                    copy_subset: BTreeMap::from([(0, 4)]),
                    ss: replwire::SnapSet::default(),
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
        },
        &target,
        &mut Probe::default(),
    );
    pg.after_event(&target);
    let actions = pg.take_actions();
    assert!(
        !actions.iter().any(|a| matches!(a, Action::Send(s)
            if matches!(&s.body, Body::Repl(replwire::ReplMsg::PushReply(_))))),
        "a refused chunk is not acknowledged"
    );
    assert!(
        pg.counters()
            .errors
            .contains_key("push: clone's head SnapSet unreadable, push refused"),
        "{:?}",
        pg.counters().errors
    );
    for (i, (token, txn)) in persists(actions).into_iter().enumerate() {
        target.submit(pg.spg, &txn);
        pg.on_commit(i as u64 + 1, token, &target);
    }
    assert!(
        target.object(pg.spg, &clone).is_none(),
        "the clone is not applied without its mapper entry"
    );
    assert!(target.pgs[&pg.spg].snapmap.get(&clone).is_none());
}

/// PEER-1 (review): a head whose object_info does not decode is a permanently unreadable local copy, not a reason to
/// skip its clone forever. The primary marks the head damaged, pulls it from a healthy peer and then pulls the clone
/// with the repaired head's SnapSet (reads of the whole object family stay blocked until then).
#[test]
fn a_damaged_head_is_repaired_before_its_clone() {
    let head = Hobject::new(b"snapped", SnapId::NOSNAP, 7, 1, b"");
    let clone = Hobject::new(b"snapped", SnapId(5), 7, 1, b"");
    let v = Eversion::new(4, 1);
    let ss = replwire::SnapSet {
        seq: 5,
        clones: vec![SnapId(5)],
        clone_size: BTreeMap::from([(SnapId(5), 4)]),
        clone_snaps: BTreeMap::from([(SnapId(5), vec![SnapId(5)])]),
        ..Default::default()
    };
    let oi = |oid: &Hobject| replwire::ObjectInfo {
        soid: oid.clone(),
        version: v,
        size: 4,
        ..Default::default()
    };
    let (mut pg, mut store, peer) = recovering_pair(None);
    let mut pi = PgInfo::new(pg.spg);
    pi.last_update = v;
    pi.last_backfill = Hobject::MAX();
    pg.prim.peer_info.insert(peer, pi);
    pg.info.last_update = v;
    pg.info.last_backfill = Hobject::MAX();
    pg.pg_committed_to = v;
    pg.missing.add(clone.clone(), v, Eversion::default(), false);
    pg.rec.cap = 3;
    pg.rec.burst = usize::MAX;
    // our head is here, its object_info does not decode (the SnapSet xattr is fine: it is the metadata that is broken)
    store.pgs.get_mut(&pg.spg).unwrap().objects.insert(
        head.clone(),
        crate::store::MemObj {
            data: b"head".to_vec(),
            xattrs: BTreeMap::from([
                (b"_".to_vec(), vec![0xff]),
                (b"snapset".to_vec(), denc::to_vec(&ss).unwrap()),
            ]),
            ..Default::default()
        },
    );
    // a healthy peer holds the head and the clone
    let mut source = MemStore::new();
    source.submit(
        pg.spg,
        &StoreTxn {
            ops: vec![StoreOp::CreatePg],
        },
    );
    let objs = &mut source.pgs.get_mut(&pg.spg).unwrap().objects;
    objs.insert(
        head.clone(),
        crate::store::MemObj {
            data: b"head".to_vec(),
            xattrs: BTreeMap::from([
                (b"_".to_vec(), denc::to_vec(&oi(&head)).unwrap()),
                (b"snapset".to_vec(), denc::to_vec(&ss).unwrap()),
            ]),
            ..Default::default()
        },
    );
    objs.insert(
        clone.clone(),
        crate::store::MemObj {
            data: b"data".to_vec(),
            xattrs: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi(&clone)).unwrap())]),
            ..Default::default()
        },
    );

    // pass 1: the unreadable head is marked damaged, the clone is not pulled with a SnapSet we cannot read
    pg.recovery_step(&store);
    assert!(
        pull_ops(&pg.take_actions()).is_empty(),
        "no pull while the head is still unmarked"
    );
    assert!(
        pg.missing().contains(&head),
        "the unreadable head is missing locally now"
    );
    assert!(
        pg.damaged().any(|o| *o == head),
        "the head is marked damaged"
    );
    // pass 2: the head is recovered first, the clone keeps waiting for it
    pg.recovery_step(&store);
    let pulls = pull_ops(&pg.take_actions());
    assert_eq!(
        pulls.iter().map(|p| p.soid.clone()).collect::<Vec<_>>(),
        vec![head.clone()],
        "the damaged head is pulled from the healthy peer"
    );
    // the peer's head reply, applied and committed: the clone is pulled with the head's SnapSet
    let head_op = classic_pull_reply(&source, pg.spg, &pulls[0]);
    let actions = deliver_pull_reply(&mut pg, &mut store, peer, head_op);
    assert!(
        !pg.damaged().any(|o| *o == head),
        "the repaired head is no longer damaged"
    );
    let pulls = pull_ops(&actions);
    assert_eq!(
        pulls.iter().map(|p| p.soid.clone()).collect::<Vec<_>>(),
        vec![clone.clone()],
        "the clone is retried once the head reads again"
    );
    assert_eq!(
        pulls[0].recovery_info.ss.clone_snaps.get(&SnapId(5)),
        Some(&vec![SnapId(5)]),
        "the retried pull carries the repaired head's SnapSet"
    );
    let clone_op = classic_pull_reply(&source, pg.spg, &pulls[0]);
    deliver_pull_reply(&mut pg, &mut store, peer, clone_op);
    assert!(pg.missing().is_empty(), "recovery completed");
    assert!(
        !pg.read_blocked(&head),
        "reads of the object family are served again"
    );
}

/// PushOps the primary sent, in wire order.
fn push_ops(actions: &[Action]) -> Vec<PushOp> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(s) => match &s.body {
                Body::Repl(replwire::ReplMsg::Push(m)) => Some(m),
                _ => None,
            },
            _ => None,
        })
        .flat_map(|m| m.pushes.iter().cloned())
        .collect()
}

/// PEER-5 (review): a push chunk the replica cannot apply (a partial chunk whose local copy is unreadable, an EC shard
/// that fails its hash, a clone without a readable head SnapSet) has no negative acknowledgement on the wire. The
/// replica withdraws the reservation it holds instead (`MRecoveryReserve::REVOKE` / `MBackfillReserve::REVOKE`), so the
/// primary cancels the in-flight push, releases and queues the work again — the push is not left in flight forever (in
/// backfill its batch would block client writes to those objects).
#[test]
fn a_refused_push_withdraws_the_held_reservation() {
    use crate::pg::RepRes;
    let version = Eversion::new(4, 1);
    let oid = Hobject::new(b"refused-push", SnapId::NOSNAP, 7, 1, b"");
    for backfill in [false, true] {
        let (mut pg, mut store) = backfill_target(None);
        pg.rep_res = RepRes::Recovering { backfill };
        pg.missing
            .add(oid.clone(), version, Eversion::default(), false);
        // an older local copy whose object_info does not decode: the partial chunk has to keep the range [4, 7) from it
        store.pgs.get_mut(&pg.spg).unwrap().objects.insert(
            oid.clone(),
            crate::store::MemObj {
                data: b"old".to_vec(),
                ..Default::default()
            },
        );
        let from = PgShard {
            osd: pg.acting_primary,
            shard: ShardId::NO_SHARD,
        };
        pg.on_push(
            from.osd,
            1,
            pgwire::msgs::PRIO_DEFAULT,
            MOSDPGPush {
                pgid: pg.spg,
                map_epoch: 5,
                min_epoch: 5,
                from,
                pushes: vec![PushOp {
                    soid: oid.clone(),
                    version,
                    data: b"new!".to_vec().into(),
                    data_included: BTreeMap::from([(0, 4)]),
                    recovery_info: ObjectRecoveryInfo {
                        soid: oid.clone(),
                        version,
                        size: 7,
                        copy_subset: BTreeMap::from([(0, 4)]),
                        object_exist: true,
                        ..Default::default()
                    },
                    before_progress: ObjectRecoveryProgress {
                        first: true,
                        ..Default::default()
                    },
                    after_progress: ObjectRecoveryProgress {
                        data_recovered_to: 4,
                        ..Default::default()
                    },
                    ..Default::default()
                }],
                ..Default::default()
            },
            &store,
            &mut Probe::default(),
        );
        let actions = pg.take_actions();
        let revoked = actions.iter().any(|a| {
            matches!(a, Action::Send(s) if s.to == from.osd && match &s.body {
                Body::Repl(replwire::ReplMsg::RecoveryReserve(m)) =>
                    !backfill && m.ty == replwire::MRecoveryReserve::REVOKE,
                Body::Repl(replwire::ReplMsg::BackfillReserve(m)) =>
                    backfill && m.ty == replwire::MBackfillReserve::REVOKE,
                _ => false,
            })
        });
        assert!(revoked, "backfill={backfill}: no revoke in {actions:?}");
        assert_eq!(pg.rep_reservation(), RepRes::NotRecovering);
        assert!(
            !actions.iter().any(|a| matches!(a, Action::Send(s)
                if matches!(&s.body, Body::Repl(replwire::ReplMsg::PushReply(_))))),
            "the refused chunk is not acknowledged"
        );
    }
}

/// PEER-5 (review): the primary takes the replica's REVOKE as its answer: the push in flight is dropped, the
/// reservation released and the work queued again. The next pass pushes the object from scratch — a full push, which
/// repairs a copy a partial chunk could not keep (drops the `refused && replies.is_empty()` early return that kept the
/// push in `rec.pushes` until the next peering).
#[test]
fn a_revoked_push_is_dropped_and_re_sent_from_scratch() {
    use crate::plog::MissingSet;
    let (mut pg, mut store, _source) = primary(false);
    let version = Eversion::new(4, 1);
    let oid = Hobject::new(b"revoked-push", SnapId::NOSNAP, 7, 1, b"");
    let target = PgShard {
        osd: 1,
        shard: ShardId::NO_SHARD,
    };
    pg.acting = vec![0, 1];
    pg.up = pg.acting.clone();
    pg.info.last_update = version;
    pg.prim.acting_recovery_backfill = [pg.me, target].into_iter().collect();
    let mut pi = PgInfo::new(pg.spg);
    pi.last_update = version;
    pg.prim.peer_info.insert(target, pi);
    pg.prim.peer_missing.insert(target, MissingSet::new(true));
    pg.prim.peer_missing.get_mut(&target).unwrap().add(
        oid.clone(),
        version,
        Eversion::default(),
        false,
    );
    pg.rec.cap = 4;
    pg.rec.burst = usize::MAX;
    Arc::make_mut(&mut pg.cfg).recovery_max_chunk = 4;
    store.pgs.get_mut(&pg.spg).unwrap().objects.insert(
        oid.clone(),
        crate::store::MemObj {
            data: b"payload".to_vec(),
            xattrs: BTreeMap::from([(
                b"_".to_vec(),
                denc::to_vec(&replwire::ObjectInfo {
                    soid: oid.clone(),
                    version,
                    size: 7,
                    ..Default::default()
                })
                .unwrap(),
            )]),
            ..Default::default()
        },
    );
    // a partial chunk is on its way (the target holds an older copy)
    pg.recovery_step(&store);
    let first = push_ops(&pg.take_actions());
    assert_eq!(first.len(), 1, "one push is in flight");
    assert!(pg.rec.pushes.contains_key(&(oid.clone(), target.osd)));
    // the replica cannot keep it and withdraws its recovery reservation
    pg.rec.reserved.insert(target.osd);
    let revoke =
        replwire::MRecoveryReserve::reply(pg.primary_spg(), 5, replwire::MRecoveryReserve::REVOKE);
    pg.on_recovery_reserve(target.osd, revoke);
    assert!(
        pg.rec.pushes.is_empty(),
        "the in-flight push is cancelled: {:?}",
        pg.rec.pushes
    );
    assert!(pg.rec.reserved.is_empty(), "the reservation is released");
    assert_eq!(
        pg.st,
        St::Primary(PSt::Active(ASt::WaitLocalRecoveryReserved)),
        "the work is queued again"
    );
    // granted again: the object is pushed again, from its first byte (a full push, not the refused chunk)
    pg.st = St::Primary(PSt::Active(ASt::Recovering));
    pg.state |= state::RECOVERING;
    pg.rec.reserved.insert(target.osd);
    pg.rec.cap = 4;
    pg.rec.burst = usize::MAX;
    pg.take_actions();
    pg.recovery_step(&store);
    let again = push_ops(&pg.take_actions());
    let op = again
        .iter()
        .find(|o| o.soid == oid)
        .expect("the object is pushed again");
    assert!(op.before_progress.first, "from the start, not a resume");
    assert_eq!(
        op.data_included.keys().next(),
        Some(&0),
        "the push covers the object from offset 0"
    );
}

/// SR-4: a push of X to T is cancelled by an interval change; X (by now a newer version) is pushed again in the new
/// interval. The delayed ack of the cancelled push must not complete the new push: the target would count as holding
/// the newer version although only the cancelled chunk landed (a hole the scrub finds, or data loss on failover).
#[test]
fn a_push_ack_of_a_cancelled_instance_does_not_complete_the_new_push() {
    use crate::plog::MissingSet;
    use replwire::{MOSDPGPushReply, PushReplyOp};
    let (mut pg, mut store, _) = primary(false);
    let (old, new) = (Eversion::new(4, 1), Eversion::new(4, 2));
    let oid = Hobject::new(b"cancelled-push", SnapId::NOSNAP, 7, 1, b"");
    let target = PgShard {
        osd: 1,
        shard: ShardId::NO_SHARD,
    };
    let spg = pg.spg;
    Arc::make_mut(&mut pg.cfg).recovery_max_chunk = 8; // one chunk: the first ack completes the push
    let put = |store: &mut MemStore, data: &[u8], version: Eversion| {
        store.pgs.get_mut(&spg).unwrap().objects.insert(
            oid.clone(),
            crate::store::MemObj {
                data: data.to_vec(),
                xattrs: BTreeMap::from([(
                    b"_".to_vec(),
                    denc::to_vec(&replwire::ObjectInfo {
                        soid: oid.clone(),
                        version,
                        size: data.len() as u64,
                        ..Default::default()
                    })
                    .unwrap(),
                )]),
                ..Default::default()
            },
        );
    };
    let arm = |pg: &mut Pg, need: Eversion| {
        pg.acting = vec![0, 1];
        pg.up = pg.acting.clone();
        pg.info.last_update = new;
        pg.prim.acting_recovery_backfill = [pg.me, target].into_iter().collect();
        let mut pi = PgInfo::new(spg);
        pi.last_update = new;
        pg.prim.peer_info.insert(target, pi);
        let mut pm = MissingSet::new(true);
        pm.add(oid.clone(), need, Eversion::default(), false);
        pg.prim.peer_missing.insert(target, pm);
        pg.rec.cap = 4;
        pg.rec.burst = usize::MAX;
    };
    // interval 5: the target misses the old version, its push goes out
    put(&mut store, b"old!", old);
    arm(&mut pg, old);
    pg.recovery_step(&store);
    assert!(
        pg.rec.pushes.contains_key(&(oid.clone(), target.osd)),
        "the old push is in flight"
    );
    pg.take_actions();
    // interval change: the push is cancelled, a client write lands (new version), the target still misses the object
    pg.enter_reset();
    pg.last_peering_reset += 1;
    pg.st = St::Primary(PSt::Active(ASt::Recovering));
    pg.state |= state::RECOVERING;
    put(&mut store, b"new!", new);
    arm(&mut pg, old);
    pg.recovery_step(&store);
    assert!(
        pg.rec.pushes.contains_key(&(oid.clone(), target.osd)),
        "the object is pushed again in the new interval"
    );
    pg.take_actions();
    // the delayed ack of the cancelled push: it acknowledges an instance of interval 5, not the one in flight
    let epoch = pg.last_peering_reset;
    let reply = |min_epoch: u32| MOSDPGPushReply {
        pgid: spg,
        map_epoch: epoch,
        min_epoch,
        from: target,
        replies: vec![PushReplyOp { soid: oid.clone() }],
        ..Default::default()
    };
    pg.on_push_reply(
        target.osd,
        pg.rec.pushes[&(oid.clone(), target.osd)].tid.unwrap(),
        pgwire::msgs::PRIO_DEFAULT,
        reply(5),
        &store,
    );
    assert!(
        pg.rec.pushes.contains_key(&(oid.clone(), target.osd)),
        "the new push is still in flight"
    );
    assert!(
        pg.prim.peer_missing[&target].contains(&oid),
        "no false completion: the target still misses the object"
    );
    assert_eq!(pg.info.stats.stats.sum.num_objects_recovered, 0);
    // its own ack completes it
    pg.on_push_reply(
        target.osd,
        pg.rec.pushes[&(oid.clone(), target.osd)].tid.unwrap(),
        pgwire::msgs::PRIO_DEFAULT,
        reply(6),
        &store,
    );
    assert!(pg.rec.pushes.is_empty(), "the new push is acknowledged");
    assert!(!pg.prim.peer_missing[&target].contains(&oid));
    assert_eq!(pg.info.stats.stats.sum.num_objects_recovered, 1);
}

#[test]
fn a_classic_push_ack_after_preemption_does_not_complete_the_replacement() {
    use replwire::{MOSDPGPushReply, PushReplyOp, ty};

    let oid = Hobject::new(b"preempted-push", SnapId::NOSNAP, 7, 1, b"");
    let v = Eversion::new(4, 1);
    let (mut pg, store, peer) = recovering_pair(Some((&oid, v)));
    pg.prim
        .peer_missing
        .entry(peer)
        .or_default()
        .add(oid.clone(), v, Eversion::default(), false);
    let cfg = Arc::make_mut(&mut pg.cfg);
    cfg.recovery_max_chunk = 8; // one chunk
    cfg.recovery_mclock = false;
    cfg.recovery_op_priority = 3;
    pg.rec.cap = 4;
    pg.rec.burst = usize::MAX;
    pg.recovery_step(&store);
    let (msg_type, _, prio) = repl_sends(&pg.take_actions())[0];
    assert_eq!((msg_type, prio), (ty::PUSH, 3));

    pg.local_preempted(SEC, false);
    assert!(pg.rec.pushes.is_empty());
    pg.take_actions();
    pg.st = St::Primary(PSt::Active(ASt::Recovering)); // reservation granted again
    pg.rec.cap = 4;
    pg.rec.burst = usize::MAX;
    Arc::make_mut(&mut pg.cfg).recovery_op_priority = 9;
    pg.recovery_step(&store);
    let replacement = repl_sends(&pg.take_actions());
    assert_eq!(replacement.len(), 1);

    let reply = MOSDPGPushReply {
        pgid: pg.spg,
        map_epoch: pg.map.epoch(),
        min_epoch: pg.last_peering_reset,
        from: peer,
        replies: vec![PushReplyOp { soid: oid.clone() }],
        ..Default::default()
    };
    pg.on_push_reply(peer.osd, 0, prio, reply.clone(), &store);
    assert!(pg.prim.peer_missing[&peer].contains(&oid));
    assert_eq!(pg.info.stats.stats.sum.num_objects_recovered, 0);
    assert_eq!(
        replacement[0].2, prio,
        "keep wire order across a priority change"
    );
    pg.on_push_reply(peer.osd, 0, prio, reply, &store);
    assert!(!pg.prim.peer_missing[&peer].contains(&oid));
    assert_eq!(pg.info.stats.stats.sum.num_objects_recovered, 1);
}

#[test]
fn classic_push_acks_follow_a_pg_moved_between_cores_in_the_same_epoch() {
    use replwire::{MOSDPGPushReply, PushReplyOp, ty};

    let oid = Hobject::new(b"moving-push", SnapId::NOSNAP, 7, 1, b"");
    let v = Eversion::new(4, 1);
    let (template, mut src_store, peer) = recovering_pair(Some((&oid, v)));
    let spg = template.spg;
    let epoch = template.map_epoch();
    let mut dst_store = MemStore::new();
    let mut cfg = Config::new(0);
    cfg.owner = Some(Owner {
        core: 1,
        cores: 2,
        shards: 2,
    });
    cfg.recovery_max_chunk = 8;
    cfg.recovery_mclock = false;
    cfg.recovery_op_priority = 3;
    let mut src = PgSet::new(cfg.clone());
    cfg.owner.as_mut().unwrap().core = 0;
    cfg.recovery_op_priority = 9;
    let mut dst = PgSet::new(cfg);
    src.note_loaded();
    dst.note_loaded();
    src.handle_map(0, template.map_handle(), &src_store);
    dst.handle_map(0, template.map_handle(), &dst_store);
    assert_eq!(src.core_of(spg.pgid), 1);
    src_store.submit(
        spg,
        &StoreTxn {
            ops: vec![
                StoreOp::PutInfo(Box::new(template.info.clone())),
                StoreOp::PutEpoch(epoch),
            ],
        },
    );
    src.adopt(0, spg, &src_store);
    let push = |pg: &mut Pg, store: &MemStore| {
        // Peer info and reservations have been obtained again.
        pg.st = St::Primary(PSt::Active(ASt::Recovering));
        pg.state = state::ACTIVE | state::PEERED | state::RECOVERING;
        pg.prim.acting_recovery_backfill = [pg.me, peer].into();
        pg.prim.peer_missing.entry(peer).or_default().add(
            oid.clone(),
            v,
            Eversion::default(),
            false,
        );
        pg.pg_committed_to = v;
        pg.rec.cap = 4;
        pg.rec.burst = usize::MAX;
        pg.recovery_step(store);
        let sends = repl_sends(&pg.take_actions());
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0].0, ty::PUSH);
        (sends[0].1, sends[0].2)
    };
    let pg = src.pg_mut(spg).unwrap();
    pg.write_tid = 40;
    let (first, prio) = push(pg, &src_store);
    pg.local_preempted(SEC, false);
    pg.take_actions();
    let (second, _) = push(pg, &src_store);
    assert!(second > first);
    let min_epoch = pg.last_peering_reset();
    src.detach(SEC, spg, &src_store);
    assert!(src.pg(spg).is_none());

    // Simulate the durable copy and the in-process handoff. One classic reply arrives before adoption.
    dst_store
        .pgs
        .insert(spg, src_store.pgs.remove(&spg).unwrap());
    dst.set_placement(spg.pgid, 0, &dst_store);
    assert_eq!(dst.core_of(spg.pgid), 0);
    dst.keep_unloaded(spg, &dst_store);
    dst.restore_unloaded_push_acks(src.take_unloaded_push_acks(spg.pgid));
    assert!(src.take_unloaded_push_acks(spg.pgid).is_empty());
    let reply = MOSDPGPushReply {
        pgid: spg,
        map_epoch: epoch,
        min_epoch,
        from: peer,
        replies: vec![PushReplyOp { soid: oid.clone() }],
        ..Default::default()
    };
    dst.handle_msg(
        SEC,
        Inbound {
            from: peer.osd,
            tid: 0,
            prio,
            body: Box::new(Body::Repl(reply.clone().into())),
            ingress: Default::default(),
        },
        &dst_store,
    );
    dst.adopt(SEC, spg, &dst_store);
    let pg = dst.pg_mut(spg).unwrap();
    assert_eq!(pg.map_epoch(), epoch);
    assert_eq!(pg.last_peering_reset(), min_epoch);
    let (replacement, replacement_prio) = push(pg, &dst_store);
    assert!(replacement > second);
    assert_eq!(replacement_prio, prio);

    // The second source reply arrives after the replacement was sent. Its ACK must leave the target missing.
    pg.on_push_reply(peer.osd, 0, prio, reply.clone(), &dst_store);
    assert!(pg.prim.peer_missing[&peer].contains(&oid));
    assert_eq!(pg.info.stats.stats.sum.num_objects_recovered, 0);
    pg.on_push_reply(peer.osd, 0, prio, reply, &dst_store);
    assert!(!pg.prim.peer_missing[&peer].contains(&oid));
    assert_eq!(pg.info.stats.stats.sum.num_objects_recovered, 1);
}

/// adr 0756 form R: a recovery read that needs store loads stops the pass with nothing sent, no error and no damage
/// (the local copy is not re-pulled); the PG waits in the store-wait set under one residency lease, and the pass after
/// the store wake sends the push. A continuation chunk whose reads need loads stays due and goes out after the wake with
/// the reply's priority. The re-runs read in the read session of the wait's lease (adr 0756 amendment 2). A pass that is no longer due, or an interval change, ends the wait and its lease.
#[test]
fn a_cold_recovery_read_waits_for_the_store_wake() {
    use crate::plog::MissingSet;
    use replwire::{MOSDPGPushReply, PushReplyOp, ty};
    const PRIO: u16 = 10;
    let oid = Hobject::new(b"cold", SnapId::NOSNAP, 7, 1, b"");
    let (old, cur) = (Eversion::new(4, 1), Eversion::new(4, 2));
    let (mut pg, store, peer) = recovering_pair(Some((&oid, cur)));
    Arc::make_mut(&mut pg.cfg).recovery_max_chunk = 1; // 4 chunks
    let mut pm = MissingSet::new(true);
    pm.add(oid.clone(), old, Eversion::default(), false);
    pg.prim.peer_missing.insert(peer, pm);
    pg.rec.cap = 3;
    pg.rec.burst = usize::MAX;
    let waiting = |pg: &Pg, store: &MemStore| (pg.store_wait(), store.leases.borrow().len());

    // first push: two passes refused (one load each), the third sends it
    store.read_waits.set(2);
    pg.after_event(&store);
    assert!(
        pushes_to(&pg.take_actions(), 1).is_empty(),
        "nothing sent while its reads wait"
    );
    assert_eq!(
        waiting(&pg, &store),
        (true, 1),
        "waits under one residency lease"
    );
    assert!(pg.rec.pushes.is_empty());
    assert!(
        pg.counters.errors.is_empty(),
        "a refusal is no error: {:?}",
        pg.counters.errors
    );
    assert!(
        pg.missing.is_empty(),
        "never damage: the local copy is not re-pulled"
    );
    let lease = *store.leases.borrow().keys().next().unwrap();
    let now = pg.now;
    assert!(
        pg.retry_repops(now, &store),
        "the store wake runs the pass again"
    );
    assert!(pushes_to(&pg.take_actions(), 1).is_empty());
    assert_eq!(
        waiting(&pg, &store),
        (true, 1),
        "the same lease, still waiting"
    );
    assert!(pg.retry_repops(now, &store));
    assert_eq!(pushes_to(&pg.take_actions(), 1), vec![(oid.clone(), cur)]);
    assert_eq!(
        store.rec_sessions.take(),
        vec![0, lease, lease, lease],
        "the first run has no lease yet; the re-runs (info, info + first chunk) read in its session"
    );
    assert_eq!(
        waiting(&pg, &store),
        (false, 0),
        "the wait and its lease end with the read"
    );
    assert!(
        !pg.retry_repops(now, &store),
        "a store wake no longer concerns the PG"
    );

    // continuation: the chunk after the reply waits for its loads, then goes out with the reply's priority
    let reply = |pg: &Pg| MOSDPGPushReply {
        pgid: pg.spg,
        map_epoch: 5,
        min_epoch: 5,
        from: peer,
        replies: vec![PushReplyOp { soid: oid.clone() }],
        ..Default::default()
    };
    store.read_waits.set(1);
    let m = reply(&pg);
    let tid = pg.rec.pushes[&(oid.clone(), peer.osd)].tid.unwrap();
    pg.on_push_reply(peer.osd, tid, PRIO, m.clone(), &store);
    // Consuming the identity must precede the cold continuation read. The old handler let a duplicate ack
    // enter again and overwrite the due chunk's priority while its reads were waiting for the store wake.
    pg.on_push_reply(peer.osd, tid, PRIO + 1, m, &store);
    assert_eq!(pg.rec.pushes[&(oid.clone(), peer.osd)].tid, None);
    assert_eq!(pg.rec.cont_due[&(oid.clone(), peer.osd)], PRIO);
    pg.rd_settle(&store); // the end of `handle_msg`'s `after_event`
    assert!(
        pushes_to(&pg.take_actions(), 1).is_empty(),
        "the next chunk waits"
    );
    assert_eq!(waiting(&pg, &store), (true, 1));
    assert_eq!(pg.rec.cont_due.len(), 1);
    let lease = *store.leases.borrow().keys().next().unwrap();
    assert!(pg.retry_repops(now, &store));
    assert_eq!(
        repl_sends(&pg.take_actions()),
        vec![(
            ty::PUSH,
            pg.rec.pushes[&(oid.clone(), peer.osd)].tid.unwrap(),
            PRIO
        )]
    );
    assert_eq!(
        store.rec_sessions.take(),
        vec![0, lease],
        "the chunk re-run reads in the session"
    );
    assert_eq!(waiting(&pg, &store), (false, 0));
    assert!(pg.rec.cont_due.is_empty());

    // a pass that is no longer due ends the wait
    store.read_waits.set(1);
    let m = reply(&pg);
    pg.on_push_reply(
        peer.osd,
        pg.rec.pushes[&(oid.clone(), peer.osd)].tid.unwrap(),
        PRIO,
        m,
        &store,
    );
    pg.rd_settle(&store);
    assert_eq!(waiting(&pg, &store), (true, 1));
    pg.rec.cont_due.clear();
    pg.st = St::Primary(PSt::Active(ASt::NotRecovering));
    pg.after_event(&store);
    assert_eq!(
        waiting(&pg, &store),
        (false, 0),
        "not recovering: the wait ends"
    );

    // an interval change releases the lease of a waiting read
    pg.st = St::Primary(PSt::Active(ASt::Recovering));
    pg.rec.pushes.clear();
    store.read_waits.set(1);
    pg.after_event(&store);
    assert_eq!(waiting(&pg, &store), (true, 1));
    pg.release_leases(&store);
    assert_eq!(waiting(&pg, &store), (false, 0));
}

/// A link whose omap spans several chunks (classic and optimized-EC receivers): the link attr is in the first chunk
/// only, the punch comes with the completing chunk, once, after the temp object became the object (never with a chunk
/// that only fills the temp, and never missing).
#[test]
fn a_multi_chunk_link_push_is_punched_with_its_completing_chunk() {
    for ec in [None, Some(true)] {
        let (mut pg, mut target) = backfill_target(ec);
        let oid = Hobject::new(b"linked-omap", SnapId::NOSNAP, 7, 1, b"");
        let v = Eversion::new(4, 2);
        let mut oi = replwire::ObjectInfo::new(oid.clone());
        oi.version = v;
        oi.size = 16384;
        let attrs = BTreeMap::from([
            (b"_".to_vec(), denc::to_vec(&oi).unwrap()),
            (denc::dedup::LINK_ATTR.to_vec(), vec![0x4c; 40]),
        ]);
        let info = ObjectRecoveryInfo {
            soid: oid.clone(),
            version: v,
            size: oi.size,
            copy_subset: BTreeMap::from([(0, oi.size)]),
            oi: oi.clone(),
            ..Default::default()
        };
        pg.info.last_update = v;
        pg.missing.add(oid.clone(), v, Eversion::default(), false);
        let mut ops = Vec::new();
        let chunks = 4u64;
        for i in 0..chunks {
            let last = i + 1 == chunks;
            ops.push(PushOp {
                soid: oid.clone(),
                version: v,
                // the link: one hole, no data on the wire; the omap in pieces
                omap_entries: BTreeMap::from([(format!("k{i}").into_bytes(), vec![i as u8])]),
                attrset: if i == 0 {
                    attrs.clone()
                } else {
                    BTreeMap::new()
                },
                recovery_info: info.clone(),
                before_progress: ObjectRecoveryProgress {
                    first: i == 0,
                    data_complete: i > 0,
                    data_recovered_to: if i > 0 { oi.size } else { 0 },
                    omap_recovered_to: if i > 0 {
                        format!("k{}", i - 1).into_bytes()
                    } else {
                        Vec::new()
                    },
                    omap_complete: false,
                },
                after_progress: ObjectRecoveryProgress {
                    first: false,
                    data_complete: true,
                    data_recovered_to: oi.size,
                    omap_recovered_to: format!("k{i}").into_bytes(),
                    omap_complete: last,
                },
                ..Default::default()
            });
        }
        let mut punched_at = Vec::new();
        let mut applied = 0;
        for (n, op) in ops.into_iter().enumerate() {
            pg.on_push(
                1,
                n as u64 + 1,
                pgwire::msgs::PRIO_DEFAULT,
                MOSDPGPush {
                    pgid: pg.spg,
                    map_epoch: 5,
                    min_epoch: 5,
                    from: PgShard {
                        osd: 1,
                        shard: ShardId::NO_SHARD,
                    },
                    pushes: vec![op],
                    ..Default::default()
                },
                &target,
                &mut Probe::default(),
            );
            for (token, txn) in persists(pg.take_actions()) {
                for o in &txn.ops {
                    match o {
                        StoreOp::RecoveryTxn { .. } => applied += 1,
                        StoreOp::LinkPunch(h) if *h == oid => punched_at.push(applied),
                        _ => {}
                    }
                }
                target.submit(pg.spg, &txn);
                pg.on_commit(n as u64 + 1, token, &target);
            }
            pg.take_actions();
        }
        assert!(!pg.missing.contains(&oid), "ec {ec:?}: recovered");
        assert_eq!(
            punched_at,
            vec![chunks],
            "ec {ec:?}: one punch, after the last chunk's apply"
        );
        assert!(pg.link_pushes.is_empty(), "ec {ec:?}: nothing remembered");
        assert_eq!(target.punches(pg.spg), vec![oid.clone()], "ec {ec:?}");
        assert_eq!(target.objects(pg.spg)[&oid].omap.len(), chunks as usize);
    }
}

/// One unreadable copy never vetoes the other objects of a BACKFILL_REMOVE: each object is decided on its own. The
/// unreadable copy stays (adr 0042: never delete on doubt) with one loud line naming the PG and the object, an absent
/// one has nothing to remove, and a newer acknowledged version is kept.
#[test]
fn backfill_remove_decides_per_object_and_keeps_only_the_unreadable_copy() {
    for ec in [None, Some(false), Some(true)] {
        let (mut pg, mut store) = backfill_target(ec);
        let h = |n: &[u8]| Hobject::new(n, SnapId::NOSNAP, 7, 1, b"");
        let (stale_a, stale_b) = (h(b"stale-a"), h(b"stale-b"));
        let newer = h(b"newer");
        let absent = h(b"absent");
        let bad = h(b"bad-copy");
        let listed = Eversion::new(1, 3);
        {
            let objects = &mut store.pgs.get_mut(&pg.spg).unwrap().objects;
            for oid in [&stale_a, &stale_b, &newer] {
                let mut oi = replwire::ObjectInfo::new(oid.clone());
                oi.version = if *oid == newer {
                    Eversion::new(1, 4)
                } else {
                    listed
                };
                objects.insert(
                    oid.clone(),
                    MemObj {
                        data: b"durable".to_vec(),
                        xattrs: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
                        ..Default::default()
                    },
                );
            }
            // present, but its object_info is gone: the version read answers Corrupt
            objects.insert(
                bad.clone(),
                MemObj {
                    data: b"durable".to_vec(),
                    ..Default::default()
                },
            );
        }
        pg.on_backfill_remove(
            1,
            MOSDPGBackfillRemove {
                pgid: pg.spg,
                map_epoch: 5,
                ls: vec![
                    (stale_a.clone(), listed),
                    (stale_b.clone(), listed),
                    (newer.clone(), listed),
                    (absent.clone(), listed),
                    (bad.clone(), listed),
                ],
            },
            &store,
            &mut Probe::default(),
        );
        let removed: Vec<Hobject> = pg
            .out
            .iter()
            .filter_map(|a| match a {
                Action::Persist { txn, .. } => Some(txn.ops.iter()),
                _ => None,
            })
            .flatten()
            .chain(pg.txn.iter())
            .filter_map(|o| match o {
                StoreOp::RemoveObject(o) => Some(o.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            removed,
            vec![stale_a.clone(), stale_b.clone()],
            "{ec:?}: exactly the copies at the listed version are removed"
        );
        let objects = &store.pgs[&pg.spg].objects;
        assert!(objects.contains_key(&newer), "{ec:?}: newer copy stays");
        assert!(objects.contains_key(&bad), "{ec:?}: unreadable copy stays");
        assert!(
            pg.notes
                .iter()
                .any(|n| n.contains("WARNING backfill remove")
                    && n.contains(&format!("pg {}", pg.spg))
                    && n.contains("version of bad-copy unreadable")),
            "{ec:?}: one loud line names the PG and the object: {:?}",
            pg.notes
        );
    }
}
