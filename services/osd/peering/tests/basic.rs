// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
mod common;
use common::*;

fn run_clean(osds: &[i32], size: u32, min: u32, pgs: u32, seed: u64) -> Sim {
    let s = cluster(seed, osds, 1, size, min, pgs);
    s.assert_no_roundtrip_mismatch();
    s
}

#[test]
fn size1_converges() {
    let s = run_clean(&[0], 1, 1, 4, 1);
    for st in s.pool_state_strings(1) {
        assert_eq!(st, "active+clean");
    }
}

#[test]
fn size2_converges() {
    let s = run_clean(&[0, 1], 2, 1, 8, 2);
    for st in s.pool_state_strings(1) {
        assert_eq!(st, "active+clean");
    }
}

#[test]
fn size3_converges() {
    let s = run_clean(&[0, 1, 2], 3, 2, 8, 3);
    for st in s.pool_state_strings(1) {
        assert_eq!(st, "active+clean");
    }
    s.assert_persisted_consistent();
}

#[test]
fn dump_size3() {
    let s = run_clean(&[0, 1, 2], 3, 2, 2, 3);
    println!("{}\nmsgs by type: {:?}", s.dump(), s.stats.msgs_by_type);
}

/// Review regression (adr 0064 am. 1): a runtime wall re-anchor reached only the PgSet; every loaded PG kept its own copy
/// of the old base (PG stat stamps, scrub stamps and schedule lagged).
#[test]
fn wall_base_change_reaches_loaded_pgs() {
    let mut s = run_clean(&[0], 1, 1, 2, 7);
    let pg = spg(1, 0);
    let base = 1_700_000_000_000_000_000u64;
    let step = 40_000_000_000u64;
    let n = s.nodes.get_mut(&0).unwrap();
    n.set.set_wall_base(base);
    let st = n.store.clone();
    let a = n.set.pg_mut(pg).unwrap().build_pg_stat(&st).last_fresh;
    n.set.set_wall_base(base + step);
    let b = n.set.pg_mut(pg).unwrap().build_pg_stat(&st).last_fresh;
    let ns = |t: denc::types::UTime| u64::from(t.sec) * 1_000_000_000 + u64::from(t.nsec);
    assert_eq!(ns(b) - ns(a), step, "{a:?} -> {b:?}");
}

/// `flashstore_peering_trace_ms`: a primary whose peering took at least that long notes the time per phase; off by default.
#[test]
fn peering_trace_notes_slow_peerings() {
    let mut s = cluster_cfg(31, &[0, 1, 2], 1, 3, 2, 4, |c| c.peer_trace_ns = 1);
    let mut s0 = cluster(31, &[0, 1, 2], 1, 3, 2, 4);
    let notes = |s: &mut Sim| -> Vec<String> {
        s.nodes
            .values_mut()
            .flat_map(|n| n.set.take_notices())
            .filter(|n| n.contains(" peering "))
            .collect()
    };
    assert!(notes(&mut s0).is_empty(), "off by default");
    let n = notes(&mut s);
    assert!(!n.is_empty());
    assert!(
        n.iter()
            .all(|l| l.contains(" ms (e") && l.contains("GetInfo")),
        "{n:?}"
    );
}

/// The fan-out member set of a replicated write is the acting set minus the primary (one repop per peer, none to an
/// OSD outside the acting set). `send_repops` builds that list in an inline vector now: the tracked set is unchanged.
#[test]
fn a_replicated_write_sends_one_repop_per_acting_peer() {
    let mut s = cluster(21, &[0, 1, 2, 3], 1, 3, 2, 2);
    let lead = s.lead_spg(1, 0);
    let primary = s.primary_of(lead.pgid);
    let acting = s.acting_of(lead.pgid);
    let sent = s.sent.clone();
    let data: Vec<u8> = (0..(4 << 10)).map(|i| (i * 7) as u8).collect();
    let tid = s
        .write_ops(
            1,
            0,
            "fanout",
            &[EcOp::Touch, EcOp::Write(0, data.clone())],
            Some(data.len() as u64),
        )
        .expect("write accepted");
    s.wait_writes(&[tid], lead);
    let repops = |to: i32| {
        s.sent
            .get(&(primary, to, replwire::msgs::ty::REPOP))
            .copied()
            .unwrap_or(0)
            - sent
                .get(&(primary, to, replwire::msgs::ty::REPOP))
                .copied()
                .unwrap_or(0)
    };
    for osd in 1..=4 {
        let want = u64::from(acting.contains(&osd) && osd != primary);
        assert_eq!(
            repops(osd),
            want,
            "osd.{osd}: one repop per acting peer, none outside"
        );
    }
}

/// The 1 s PG timer sweep counts the PGs whose timer was already due while no core-loop deadline pass (`tick_due`) had
/// been offered them since their deadline was set (only the sweep moved them: a lost timer wake-up). A PG the deadline
/// pass ran is not counted.
#[test]
fn pg_sweep_counts_only_pgs_the_deadline_pass_skipped() {
    let mut s = cluster(23, &[0, 1, 2], 1, 3, 2, 2);
    let pg = spg(1, 0);
    // the OSD that is primary for `pg`: a primary's PG always has a deadline (its 5 s stats publish timer, and the
    // scrub scheduler's next target), while a replica PG in this fixture has none
    let osd = s.primary_of(pg.pgid);
    let now = s.now;
    let n = s.nodes.get_mut(&osd).unwrap();
    // the deadline pass runs at `now`, then the full sweep: nothing it ran is due any more
    let _ = n.set.tick_due(n.clock(now), &n.store);
    let _ = n.set.tick(n.clock(now), &n.store);
    assert_eq!(
        n.set.sweep_rescues(),
        0,
        "a PG the core-loop deadline pass ran is not a rescue"
    );
    // the primary's deadline after that pass: the sweep at `now` ran its timers, so a deadline it reached moved ahead;
    // the one left is strictly after `now`, i.e. no deadline pass has been offered it when the sweep runs at `d`
    let d = n
        .set
        .pg(pg)
        .expect("the primary holds its PG")
        .next_deadline()
        .expect("a primary PG's timer is armed");
    assert!(
        d > n.clock(now),
        "the deadline lies after the last deadline pass"
    );
    let _ = n.set.tick(n.clock(d), &n.store);
    assert!(
        n.set.sweep_rescues() >= 1,
        "a PG whose deadline arrived is only moved by the sweep"
    );
    // that sweep ran every due PG: the next sweep at the same time finds nothing
    let _ = n.set.tick(n.clock(d), &n.store);
    assert_eq!(n.set.sweep_rescues(), 0, "the sweep ran them");
}
