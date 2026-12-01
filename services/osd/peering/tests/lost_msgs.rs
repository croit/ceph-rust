// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Peering messages lost with a msgr session (adr 0071): redrive on fault/connect, per-peer back-off; a silent loss
//! (peer restart) is left to the new interval.
mod common;
use common::*;
use denc::types::PgT;
use peering::{Mono, PEER_BACKOFF_MAX, PEER_BACKOFF_MIN, SEC};
use pgwire::ty;

const OSDS: [i32; 3] = [0, 1, 2];

fn drop_first(s: &mut Sim, types: &[u16]) {
    for a in OSDS {
        for b in OSDS {
            if a != b {
                for t in types {
                    s.drop_next.push((a, b, *t));
                }
            }
        }
    }
}

fn pool_active(s: &Sim, pool: u64) -> bool {
    let map = s.map();
    let Some(pp) = map.pools.get(&pool) else {
        return false;
    };
    (0..pp.pg_num).all(|seed| {
        let mp = peering::PgMapView::pg_mapping(&*map, PgT::new(pool, seed));
        mp.acting_primary >= 0
            && s.pg(mp.acting_primary, s.lead_spg(pool, seed))
                .is_some_and(|p| p.state_bits() & pgwire::state::ACTIVE != 0)
    })
}

fn redrives(s: &Sim) -> u64 {
    s.nodes
        .values()
        .map(|n| n.set.peer_stats.redriven_msgs)
        .sum()
}

fn new_pool_with_losses(seed: u64, types: &[u16], faults: bool) -> Sim {
    let mut s = cluster(seed, &OSDS, 1, 3, 2, 4);
    // all croit-flashstore-osd: activations are redriven too (never to classic peers)
    for o in OSDS {
        s.call(o, |set, _, _| {
            set.set_flashstore_peers(OSDS.into_iter().collect())
        });
    }
    s.drop_faults = faults;
    drop_first(&mut s, types);
    s.create_pool(2, 3, 2, 8);
    s
}

/// The first query between every pair is lost and the msgr reports the fault: the PGs go active+clean without a repeer.
#[test]
fn lost_query_on_link_fault_is_redriven() {
    let mut s = new_pool_with_losses(71, &[ty::PG_QUERY2], true);
    let t0 = s.now;
    s.run_until(5_000 * MS, "pool clean after lost queries", |s| {
        s.pool_clean(2)
    });
    assert!(s.dropped_lost > 0, "nothing was dropped");
    assert!(redrives(&s) > 0);
    assert!(s.now - t0 < 5_000 * MS);
    s.assert_no_roundtrip_mismatch();
}

/// A lossless cluster session loses frames only with the peer's process (adr 0071 am. 2): a silent loss is a peer that
/// restarted. Its new incarnation is a new interval for every PG it is in, peering starts over and the PGs go clean
/// without any timer (none exists: a loss nothing reports is left to the map).
#[test]
fn query_lost_with_a_restarting_peer_is_covered_by_the_new_interval() {
    let mut s = new_pool_with_losses(72, &[ty::PG_QUERY2], false);
    s.run_for(3_000 * MS);
    assert!(s.dropped_lost > 0, "nothing was dropped");
    assert!(!s.pool_clean(2), "lost queries: peering cannot complete");
    assert_eq!(redrives(&s), 0, "no fault was reported: nothing to redrive");
    // every pair lost a query: each OSD restarts once (a new interval for every PG), nothing else is lost
    s.drop_next.clear();
    for o in OSDS {
        s.kill(o);
        s.run_for(200 * MS);
        s.restart(o);
        s.run_for(200 * MS);
    }
    s.run_until(60_000 * MS, "pool clean after the restarts", |s| {
        s.pool_clean(2)
    });
    s.assert_persisted_consistent();
}

/// Lost answers (notify, log) and lost activations / activation acks (log, info) are covered by the same redrive.
#[test]
fn lost_answers_and_activation_are_redriven() {
    let mut s = new_pool_with_losses(73, &[ty::PG_NOTIFY2, ty::PG_LOG, ty::PG_INFO2], true);
    s.run_until(60_000 * MS, "pool clean after lost answers", |s| {
        s.pool_clean(2)
    });
    assert!(s.dropped_lost > 0);
    s.assert_persisted_consistent();
}

/// A cluster whose session osd.0 -> osd.1 faulted once at `t0` (the probe that loss triggers at once is the second
/// fault, its deadline is `t0 + PEER_BACKOFF_MIN`) and whose pool is created while the peer is lost. Nothing from
/// osd.1 reaches osd.0 (`peer_heard` would reset the back-off).
fn faulted_link_and_a_new_pool(seed: u64) -> (Sim, Mono) {
    let mut s = Sim::new(seed);
    for o in OSDS {
        s.add_osd(o);
    }
    s.run_for(50 * MS);
    let t0 = s.now;
    s.link_now(0, 1, false);
    s.partition(0, 1);
    s.create_pool(1, 3, 2, 8);
    s.run_for(100 * MS);
    (s, t0)
}

/// Number of MOSDPGQuery2 of `from` to `to` that reached the messenger (a partitioned message counts: it is queued for
/// the peer, not held in the PG set).
fn sent_queries(s: &Sim, from: i32, to: i32) -> u64 {
    s.sent.get(&(from, to, ty::PG_QUERY2)).copied().unwrap_or(0)
}

/// PEER-3: a session that reaches READY redrives the queries at once, whatever fault count preceded it.
#[test]
fn connect_redrives_queries_at_once_after_a_fault() {
    let (mut s, t0) = faulted_link_and_a_new_pool(77);
    let stats = |s: &Sim| s.nodes[&0].set.peer_stats;
    assert_eq!(stats(&s).faults, 1);
    assert_eq!(stats(&s).redrives, 1, "the first loss probes at once");
    assert!(
        s.now < t0 + PEER_BACKOFF_MIN,
        "the setup must stay inside the back-off"
    );
    s.link_now(0, 1, true);
    assert_eq!(
        stats(&s).redrives,
        2,
        "READY must redrive now, not at the back-off deadline"
    );
    assert!(
        sent_queries(&s, 0, 1) > 0,
        "the query goes out when the session is back"
    );
}

/// A peer that flaps is not hammered: the fault count keeps growing across a connect, so a fault right after one
/// backs off `backoff(faults)` again instead of being redriven at once.
#[test]
fn fault_right_after_a_connect_keeps_the_backoff_growing() {
    let (mut s, _) = faulted_link_and_a_new_pool(78);
    let redrives = |s: &Sim| s.nodes[&0].set.peer_stats.redrives;
    s.link_now(0, 1, true);
    let r = redrives(&s);
    s.link_now(0, 1, false);
    assert_eq!(s.nodes[&0].set.peer_stats.faults, 2);
    assert_eq!(redrives(&s), r, "a fault is not redriven immediately");
    s.run_for(PEER_BACKOFF_MIN + PEER_BACKOFF_MIN / 2);
    assert_eq!(
        redrives(&s),
        r,
        "the third fault backs off 2 x PEER_BACKOFF_MIN"
    );
    s.run_for(PEER_BACKOFF_MIN);
    assert!(redrives(&s) > r, "the back-off deadline probes the peer");
}

/// A query to a peer whose cluster session is lost goes to the messenger at once: a lossless session wakes on a queued
/// message and re-dials, so a reachable peer answers without waiting for the back-off. Setup: osd.0's empty session to
/// osd.1 faults at `t0` — nothing is queued, so no peering message can be lost — and the pair is partitioned so that no
/// message from osd.1 ends the back-off (`peer_heard` resets it). The empty session is then probed again 1, 3, 7, 15
/// and 31 s later (`peer_stats.redrives`); the next probe is at `t0 + 61 s`. New peering work at `t0 + 32 s` must not
/// wait for it: the queries reach the messenger inside the next 100 ms, with no probe in that window (no READY is
/// injected) and no back-off round. The partition is healed only after that: the query it queued then reaches osd.1 and
/// the pool goes clean well before `t0 + 61 s`. On a held query nothing would leave the PG set (no `Action::Send`, no
/// transport demand), the query would sit until the 61 s probe and the pool could not be clean in time.
#[test]
fn query_after_a_fault_goes_out_at_once_when_the_peer_is_reachable() {
    let mut s = Sim::new(90);
    for o in OSDS {
        s.add_osd(o);
    }
    s.run_for(50 * MS);
    let t0 = s.now;
    s.link_now(0, 1, false);
    s.partition(0, 1);
    s.run_for(32 * SEC);
    let rounds = s.nodes[&0].set.peer_stats.redrives;
    assert!(
        rounds >= 5,
        "the empty session must be probed several times first: {:?}",
        s.nodes[&0].set.peer_stats
    );
    assert!(
        s.now < t0 + 61 * SEC,
        "the next probe must still be ahead of the new work"
    );
    s.create_pool(1, 3, 2, 8);
    let before = sent_queries(&s, 0, 1);
    s.run_for(100 * MS);
    assert_eq!(
        s.nodes[&0].set.peer_stats.redrives, rounds,
        "the query must not come from a back-off probe"
    );
    assert!(
        sent_queries(&s, 0, 1) > before,
        "no query left for osd.1 within 100 ms of the new interval: a held query wakes no session"
    );
    s.heal_link(0, 1);
    s.run_until(
        25 * SEC,
        "pool clean before the back-off would probe again",
        |s| s.pool_clean(1),
    );
    s.assert_no_roundtrip_mismatch();
}

/// A restarted peer is a new incarnation: the lost entry of the old one holds nothing (no hold, no back-off of the old
/// entry), so the new interval's queries go out at once instead of waiting for the old deadline. Setup: osd.0's empty
/// session to osd.1 is lost (back-off at `t0`), osd.1 restarts before that deadline, then a pool is created. The
/// load-bearing observable is the query at once; the round check is only a guard, because `peer_due` already skips an
/// entry whose `up_from` differs from the map's (the old deadline runs no round either way). The partition keeps every
/// message of osd.1 away from osd.0 (`peer_heard` would end the back-off) and is healed after the check: the queued
/// query then reaches osd.1 and the pool goes clean.
#[test]
fn a_stale_lost_entry_does_not_hold_the_restarted_peers_queries() {
    let mut s = Sim::new(91);
    for o in OSDS {
        s.add_osd(o);
    }
    s.run_for(50 * MS);
    s.link_now(0, 1, false);
    s.partition(0, 1);
    let rounds = s.nodes[&0].set.peer_stats.redrives;
    // the peer restarts before the old entry's back-off deadline (t0 + PEER_BACKOFF_MIN)
    s.kill(1);
    s.run_for(20 * MS);
    s.restart(1);
    s.run_for(50 * MS);
    s.create_pool(1, 3, 2, 8);
    let before = sent_queries(&s, 0, 1);
    s.run_for(100 * MS);
    assert!(
        sent_queries(&s, 0, 1) > before,
        "the lost entry of the old incarnation still holds the new interval's queries"
    );
    // the old deadline passes: the stale entry has nothing left to redrive
    s.run_for(2 * SEC);
    assert_eq!(
        s.nodes[&0].set.peer_stats.redrives, rounds,
        "a redrive round of the lost entry of the old incarnation"
    );
    s.heal_link(0, 1);
    s.run_until(60 * SEC, "pool clean after the peer restart", |s| {
        s.pool_clean(1)
    });
    s.assert_persisted_consistent();
}

/// A peer that is up in the map (nodown) but unreachable: every peering message to it (queries, redriven activations)
/// is bounded by the per-peer back-off, and nothing is queried once the map marks it down.
#[test]
fn messages_to_an_unreachable_peer_are_bounded() {
    let mut s = cluster(75, &OSDS, 1, 3, 2, 8);
    for o in OSDS {
        s.call(o, |set, _, _| {
            set.set_flashstore_peers(OSDS.into_iter().collect())
        });
    }
    s.unreachable.insert(2);
    s.mark_out(2); // new interval; osd.2 stays up (prior set, pg_temp keeps it acting): peering waits for it
    let to_dead = |s: &Sim, t: Option<u16>| -> u64 {
        s.sent
            .iter()
            .filter(|((f, to, ty), _)| *f != 2 && *to == 2 && t.is_none_or(|t| t == *ty))
            .map(|(_, n)| *n)
            .sum()
    };
    let start = to_dead(&s, None);
    let dur = 600_000 * MS;
    s.run_for(dur);
    let sent = to_dead(&s, None) - start;
    let rounds: u64 = s.nodes.values().map(|n| n.set.peer_stats.redrives).sum();
    assert!(rounds > 0, "nothing probed the peer");
    // per sender: 8 PGs x (one probe per back-off step 0, 1, 2, ... capped at PEER_BACKOFF_MAX + slack)
    let steps = 8 + dur / PEER_BACKOFF_MAX;
    assert!(
        sent <= 2 * 8 * (steps + 4),
        "{sent} messages to the unreachable peer in {} s: {:?}",
        dur / 1_000 / MS,
        s.sent
    );
    assert!(
        to_dead(&s, Some(ty::PG_NOTIFY2)) < 100,
        "stray notifies repeated per inbound message"
    );
    // the map marks it down: nothing is queried any more, the pool goes active without it
    s.mark_down(2);
    s.run_until(30_000 * MS, "active without osd.2", |s| pool_active(s, 1));
    let after = to_dead(&s, Some(ty::PG_QUERY2));
    s.run_for(300_000 * MS);
    assert_eq!(
        to_dead(&s, Some(ty::PG_QUERY2)),
        after,
        "queries to a peer the map marks down"
    );
}
