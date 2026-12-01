// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking classic OSD guard, last line (doc/spec/dedup-linking.md 10): a PG of a linked pool with an OSD without
//! the link feature bit in its up/acting set is fully passive on croit-flashstore-osd (forgotten in memory, no message names it,
//! never active) and serves again once that OSD left or the pool is no longer linked.
mod common;
use common::*;
use denc::types::PgT;
use peering::body_spgs;
use std::collections::BTreeSet;

const POOL: u64 = 1;
const MASK: u64 = 1 << 55 | 1 << 57;
const CLASSIC: i32 = 3;

fn linked(s: &mut Sim, pools: &[u64]) {
    let set: BTreeSet<u64> = pools.iter().copied().collect();
    for o in 0..4 {
        let p = set.clone();
        s.call(o, move |ps, now, st| ps.set_dedup_linked(now, p, st));
    }
}

/// A linked pool with every OSD advertising the bit, clean; then OSD 3 loses the bit (a classic OSD).
fn setup(seed: u64) -> (Sim, Vec<PgT>) {
    // the real store shows queued txns to loads at once: a PG forgotten with persists in flight reloads complete
    let mut s = Sim::new(seed);
    s.read_after_queue = true;
    for o in 0..4 {
        s.add_osd(o);
    }
    s.run_for(50 * MS);
    s.create_pool(POOL, 3, 2, 8);
    s.run_until(60_000 * MS, "pool clean", |s| s.pool_clean(POOL));
    s.new_epoch(|m| {
        for o in 0..4 {
            m.features.insert(o, MASK);
        }
    });
    s.run_for(100 * MS);
    linked(&mut s, &[POOL]);
    s.run_until(60_000 * MS, "linked pool clean", |s| s.pool_clean(POOL));
    s.new_epoch(|m| {
        m.features.remove(&CLASSIC);
    });
    let held: Vec<PgT> = (0..8)
        .map(|seed| PgT::new(POOL, seed))
        .filter(|pg| s.up_of(*pg).contains(&CLASSIC) || s.acting_of(*pg).contains(&CLASSIC))
        .collect();
    assert!(!held.is_empty() && held.len() < 8, "{held:?}");
    (s, held)
}

fn assert_passive(s: &mut Sim, held: &[PgT]) {
    s.run_for(300 * MS);
    s.capture = true;
    s.captured.clear();
    s.run_for(5_000 * MS);
    let named: Vec<String> = s
        .captured
        .iter()
        .filter(|(_, _, b)| body_spgs(b).iter().any(|g| held.contains(&g.pgid)))
        .map(|(f, t, b)| format!("{f}->{t} type {}", b.msg_type()))
        .collect();
    assert!(named.is_empty(), "messages of held PGs: {named:?}");
    s.capture = false;
    for pg in held {
        for o in 0..4 {
            let spg = spg(pg.pool, pg.seed);
            assert!(s.pg(o, spg).is_none(), "osd.{o} still hosts held {pg}");
        }
        let members: BTreeSet<i32> = s.up_of(*pg).into_iter().chain(s.acting_of(*pg)).collect();
        for o in members {
            assert!(
                s.nodes[&o].set.guard_parked().any(|x| x.pgid == *pg),
                "osd.{o}: {pg} not parked"
            );
        }
    }
    // PGs without the classic OSD are unaffected
    for seed in 0..8 {
        let pg = PgT::new(POOL, seed);
        if held.contains(&pg) {
            continue;
        }
        let p = s.pg(s.primary_of(pg), spg(POOL, seed)).expect("primary");
        assert!(
            p.state_bits() & pgwire::state::ACTIVE != 0,
            "{pg}: {}",
            p.state_string()
        );
    }
}

#[test]
fn classic_member_makes_linked_pg_passive_until_it_leaves() {
    let (mut s, held) = setup(11);
    assert_passive(&mut s, &held);
    s.mark_out(CLASSIC);
    s.run_until(60_000 * MS, "clean without the classic OSD", |s| {
        s.pool_clean(POOL)
    });
    assert!(
        s.nodes
            .values()
            .all(|n| n.set.guard_parked().next().is_none())
    );
}

#[test]
fn unlinking_the_pool_releases_the_guard_at_the_next_interval() {
    let (mut s, held) = setup(12);
    assert_passive(&mut s, &held);
    // unlinked without an interval change: still passive (a reload mid-interval would rejoin peers mid-peering)
    linked(&mut s, &[]);
    assert_passive(&mut s, &held);
    // the classic OSD goes and comes back: the PGs it rejoins are not held any more
    s.mark_down(CLASSIC);
    s.run_for(2_000 * MS);
    s.mark_up(CLASSIC);
    s.run_until(60_000 * MS, "clean with the classic OSD", |s| {
        s.pool_clean(POOL)
    });
    assert!(
        s.nodes
            .values()
            .all(|n| n.set.guard_parked().next().is_none())
    );
    assert!(held.iter().all(|pg| s.acting_of(*pg).contains(&CLASSIC)));
}
