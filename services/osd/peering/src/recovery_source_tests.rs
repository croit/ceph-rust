// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Recovery sources that leave the interval (review rev6 PEER-1/PEER-4): a probe or a pull to a peer that went down or
//! restarted is forgotten on the map advance (`check_recovery_sources`), so the peer is asked again and an unfound
//! recovery finishes instead of holding its reservations for a reply that never comes.
use crate::recovery::PullInfo;
use crate::*;
use denc::types::{Eversion, Hobject, PgShard, PgT, ShardId, SnapId, SpgT};
use pgwire::{PeeringMsg, PgInfo, QueryType, state};
use replwire::{MRecoveryReserve, ObjectRecoveryInfo, ObjectRecoveryProgress, ReplMsg};
use std::sync::Arc;

const EPOCH: u32 = 10;

fn spg() -> SpgT {
    SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId::NO_SHARD,
    }
}

fn shard(osd: i32) -> PgShard {
    PgShard {
        osd,
        shard: ShardId::NO_SHARD,
    }
}

/// Size-2 pool, every OSD up, the PG placed on osd.0/osd.1 (osd.2/osd.3 are free to be strays).
fn base_map() -> synth::SynthMap {
    let mut m = synth::SynthMap::new(EPOCH)
        .with_pool(1, 2, 1, 1)
        .with_osd(0, 1)
        .with_osd(1, 1)
        .with_osd(2, 1)
        .with_osd(3, 1);
    m.up_override.insert(spg().pgid, vec![0, 1]);
    m
}

/// Active/Recovering primary of the size-2 PG where osd.1 misses `unfound` as well: no acting member can supply it.
fn base_pg() -> (Pg, PgShard, Hobject, MemStore) {
    let spg = spg();
    let peer = shard(1);
    let mut pg = Pg::blank(
        Arc::new(Config::new(0)),
        spg,
        base_map().into_handle(),
        PgInfo::new(spg),
    );
    let me = pg.me;
    pg.acting = vec![0, 1];
    pg.up = pg.acting.clone();
    pg.acting_primary = 0;
    pg.up_primary = 0;
    pg.st = St::Primary(PSt::Active(ASt::Recovering));
    pg.state = state::ACTIVE | state::PEERED | state::RECOVERING;
    pg.prim.acting_recovery_backfill = [me, peer].into_iter().collect();
    let oid = Hobject::new(b"unfound", SnapId::NOSNAP, 7, 1, b"");
    pg.missing
        .add(oid.clone(), need(), Eversion::default(), false);
    let mut pm = MissingSet::new(true);
    pm.add(oid.clone(), need(), Eversion::default(), false);
    pg.prim.peer_info.insert(peer, info(spg));
    pg.prim.peer_missing.insert(peer, pm);
    // the recovery reservation we hold on the peer, to watch it go back
    pg.rec.reserved.insert(peer.osd);
    let mut store = MemStore::new();
    store.submit(
        spg,
        &StoreTxn {
            ops: vec![StoreOp::CreatePg],
        },
    );
    (pg, peer, oid, store)
}

fn need() -> Eversion {
    Eversion::new(3, 1)
}

/// Info of a peer that is current up to `need` (a real PG, not the DNE reply).
fn info(spg: SpgT) -> PgInfo {
    let mut i = PgInfo::new(spg);
    i.last_update = need();
    i.history.epoch_created = EPOCH;
    i
}

/// Active/Recovering primary of the size-2 PG: osd.1 misses `unfound` as well (no acting member can supply it), osd.2
/// is a stray that may hold it (its missing set was never fetched).
fn unfound_pg() -> (Pg, PgShard, PgShard, MemStore) {
    let (mut pg, peer, _oid, store) = base_pg();
    let stray = shard(2);
    pg.prim.peer_info.insert(stray, info(spg()));
    pg.prim.might_have_unfound.insert(stray);
    pg.prim.stray_set.insert(stray);
    (pg, peer, stray, store)
}

/// Active/Recovering primary pulling `unfound` from the first of `sources` (strays whose missing set is known and empty,
/// so each of them is a holder).
fn pulling_pg(sources: &[i32]) -> (Pg, PgShard, Hobject, MemStore) {
    let (mut pg, peer, oid, store) = base_pg();
    for osd in sources {
        let p = shard(*osd);
        pg.prim.peer_info.insert(p, info(spg()));
        pg.prim.peer_missing.insert(p, MissingSet::new(true));
        pg.prim.might_have_unfound.insert(p);
        pg.prim.stray_set.insert(p);
    }
    // the pull in flight to the first source, sent at EPOCH
    pg.rec.pulls.insert(
        oid.clone(),
        PullInfo {
            from: sources[0],
            epoch: EPOCH,
            info: ObjectRecoveryInfo {
                soid: oid.clone(),
                version: need(),
                ..Default::default()
            },
            progress: ObjectRecoveryProgress::default(),
            stat: Default::default(),
        },
    );
    // room to re-issue the pull in the same event
    pg.rec.cap = 4;
    pg.rec.burst = 4;
    (pg, peer, oid, store)
}

/// FULLLOG queries the primary sent, as `(to, epoch_sent)`.
fn full_log_queries(pg: &Pg) -> Vec<(PgShard, u32)> {
    pg.out
        .iter()
        .filter_map(|a| match a {
            Action::Send(s) => match &s.body {
                Body::Peering(PeeringMsg::MOSDPGQuery2(q)) if q.query.ty == QueryType::FULLLOG => {
                    Some((
                        PgShard {
                            osd: s.to,
                            shard: q.spgid.shard,
                        },
                        q.query.epoch_sent,
                    ))
                }
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// Recovery reservations released to `peer`.
fn releases(pg: &Pg, peer: PgShard) -> usize {
    pg.out
        .iter()
        .filter(|a| {
            matches!(a, Action::Send(s) if s.to == peer.osd
                && matches!(&s.body, Body::Repl(ReplMsg::RecoveryReserve(m))
                    if m.ty == MRecoveryReserve::RELEASE))
        })
        .count()
}

/// PEER-1: an unfound recovery probes a stray and waits for its log. The map then shows the stray down — same interval,
/// it is not in up/acting, so no new peering round resets anything. The probe is forgotten, no probe is outstanding any
/// more, and the PG leaves Recovering for `recovery_unfound` with its reservations given back instead of holding them
/// until an unrelated interval change.
#[test]
fn a_probe_to_a_stray_that_went_down_is_forgotten_and_frees_the_unfound_hold() {
    let (mut pg, peer, stray, store) = unfound_pg();
    pg.maybe_unfound_recovery();
    assert_eq!(
        full_log_queries(&pg),
        vec![(stray, EPOCH)],
        "the stray is asked"
    );
    assert_eq!(pg.st, St::Primary(PSt::Active(ASt::Recovering)));
    assert_eq!(pg.rec.reserved.len(), 1);
    pg.take_actions();

    let mut m = base_map();
    m.epoch = EPOCH + 1;
    m.osds.get_mut(&stray.osd).unwrap().up = false;
    pg.advance_map(10 * SEC, m.into_handle(), &store);

    assert!(
        pg.prim.peer_missing_requested.is_empty(),
        "the probe of a peer that is gone is still waited for: {:?}",
        pg.prim.peer_missing_requested
    );
    assert_eq!(
        pg.st,
        St::Primary(PSt::Active(ASt::NotRecovering)),
        "the PG waits in recovery_unfound instead of Recovering"
    );
    assert_ne!(pg.state & state::RECOVERY_UNFOUND, 0);
    assert_eq!(pg.state & state::RECOVERING, 0);
    assert!(
        pg.rec.reserved.is_empty(),
        "the recovery reservations are released"
    );
    assert_eq!(releases(&pg, peer), 1, "the peer got its reservation back");
}

/// PEER-1: the stray comes back as another instance (`up_from` past the epoch the query went out at). Its answer is gone
/// with the old one, so the probe is dropped and the new incarnation is asked again — never skipped as "already
/// requested".
#[test]
fn a_probe_to_a_restarted_stray_is_asked_again() {
    let (mut pg, _peer, stray, store) = unfound_pg();
    pg.maybe_unfound_recovery();
    assert_eq!(full_log_queries(&pg), vec![(stray, EPOCH)]);
    pg.take_actions();

    // down and up between two maps the PG sees (one batched epoch): the same up/acting set, a new incarnation
    let mut m = base_map();
    m.epoch = EPOCH + 1;
    m.osds.get_mut(&stray.osd).unwrap().up = true;
    m.osds.get_mut(&stray.osd).unwrap().up_from = EPOCH + 1;
    pg.advance_map(10 * SEC, m.into_handle(), &store);

    assert_eq!(
        full_log_queries(&pg),
        vec![(stray, EPOCH + 1)],
        "the new incarnation of the stray is probed"
    );
    assert!(pg.prim.peer_missing_requested.contains(&stray));
}

/// Pull requests the primary sent, as `(to, object)`.
fn pulls_sent(pg: &Pg) -> Vec<(i32, Hobject)> {
    let mut v = Vec::new();
    for a in &pg.out {
        if let Action::Send(s) = a
            && let Body::Repl(ReplMsg::Pull(m)) = &s.body
        {
            v.extend(m.pulls.iter().map(|p| (s.to, p.soid.clone())));
        }
    }
    v
}

/// PEER-4: the objects live on strays only and the primary pulls from the first of them. That stray goes down (same
/// interval: it is not in up/acting, so no new peering round resets the pull). The pull is given up and re-issued to the
/// holder that is left, instead of blocking recovery — and its slots — for the rest of the interval.
#[test]
fn a_pull_from_a_stray_that_went_down_is_re_issued_to_another_holder() {
    let (mut pg, _peer, oid, store) = pulling_pg(&[2, 3]);
    pg.take_actions();
    let mut m = base_map();
    m.epoch = EPOCH + 1;
    m.osds.get_mut(&2).unwrap().up = false;
    pg.advance_map(10 * SEC, m.into_handle(), &store);

    assert_eq!(
        pulls_sent(&pg),
        vec![(3, oid.clone())],
        "the pull went to the holder that is left"
    );
    assert_eq!(pg.rec.pulls[&oid].from, 3);
    assert_eq!(pg.st, St::Primary(PSt::Active(ASt::Recovering)));
}

/// PEER-4: the source comes back as another instance (`up_from` past the epoch the pull went out at): the reply is gone
/// with the old one, so the pull is given up and asked again at the new epoch instead of waiting for a chunk that will
/// never arrive.
#[test]
fn a_pull_from_a_restarted_stray_is_asked_again() {
    let (mut pg, _peer, oid, store) = pulling_pg(&[2, 3]);
    pg.take_actions();
    let mut m = base_map();
    m.epoch = EPOCH + 1;
    m.osds.get_mut(&2).unwrap().up_from = EPOCH + 1;
    pg.advance_map(10 * SEC, m.into_handle(), &store);

    assert_eq!(
        pulls_sent(&pg),
        vec![(2, oid.clone())],
        "the new incarnation is asked again"
    );
    assert_eq!(pg.rec.pulls[&oid].from, 2);
    assert_eq!(pg.rec.pulls[&oid].epoch, EPOCH + 1, "a fresh pull");
}

/// PEER-4: no other holder is left. The pull is dropped, the object is unfound, and the PG reaches `recovery_unfound`
/// with its recovery reservations given back instead of holding the last copy's slot forever.
#[test]
fn a_pull_from_a_stray_that_went_down_leaves_the_object_unfound_and_frees_the_slots() {
    let (mut pg, peer, oid, store) = pulling_pg(&[2]);
    pg.take_actions();
    let mut m = base_map();
    m.epoch = EPOCH + 1;
    m.osds.get_mut(&2).unwrap().up = false;
    pg.advance_map(10 * SEC, m.into_handle(), &store);

    assert!(
        pg.rec.pulls.is_empty(),
        "the pull of the dead source is gone"
    );
    assert!(
        pulls_sent(&pg).is_empty(),
        "no pull to a source that is gone"
    );
    assert!(pg.missing.contains(&oid), "the object is still missing");
    assert_eq!(
        pg.st,
        St::Primary(PSt::Active(ASt::NotRecovering)),
        "the PG waits in recovery_unfound"
    );
    assert_ne!(pg.state & state::RECOVERY_UNFOUND, 0);
    assert_eq!(pg.state & state::RECOVERING, 0);
    assert!(pg.rec.reserved.is_empty(), "the recovery slots are back");
    assert_eq!(releases(&pg, peer), 1);
}
