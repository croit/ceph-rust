// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Primary recovery reads that need store loads never wait on the PG core (adr 0756 form R): the pass stops at the
//! cold read with nothing pushed, the PG keeps serving client writes, and the push goes out after the store wake.
mod common;
use common::*;
use std::collections::BTreeMap;

fn write_all(s: &mut Sim, model: &mut BTreeMap<String, Vec<u8>>, tag: &str, n: usize) {
    let tids: Vec<u64> = (0..n)
        .map(|i| {
            let (name, d) = (format!("{tag}{i}"), vec![i as u8; 100 + i * 13]);
            let t = s.write_obj(1, 0, &name, &d).expect("write accepted");
            model.insert(name, d);
            t
        })
        .collect();
    s.wait_writes(&tids, spg(1, 0));
}

#[test]
fn a_cold_recovery_push_waits_while_the_pg_serves_writes() {
    let mut s = cluster(301, &[0, 1, 2], 1, 3, 2, 1);
    let pg = spg(1, 0);
    let prim = s.primary_of(pg.pgid);
    let victim = s.acting_of(pg.pgid)[2];
    let mut model = BTreeMap::new();
    write_all(&mut s, &mut model, "a", 4);
    s.kill(victim);
    s.run_for(500 * MS);
    write_all(&mut s, &mut model, "b", 6);
    // the primary's recovery reads need loads that do not complete
    s.nodes[&prim].store.read_waits.set(u32::MAX);
    s.restart(victim);
    s.run_until(60_000 * MS, "the recovery read waits", |s| {
        s.nodes[&prim].set.repops_waiting()
    });
    s.run_for(2_000 * MS);
    assert_eq!(
        s.contents(victim, 1, 0).len(),
        4,
        "nothing pushed while the reads wait"
    );
    assert!(
        s.nodes[&prim].set.repops_waiting(),
        "still waiting for a store wake"
    );
    assert_eq!(
        s.nodes[&prim].store.leases.borrow().len(),
        1,
        "the re-runs read under one residency lease"
    );
    // the PG serves client writes meanwhile
    write_all(&mut s, &mut model, "c", 2);
    // the loads complete: recovery goes on from the waiting read
    s.nodes[&prim].store.read_waits.set(0);
    s.run_until(60_000 * MS, "clean", |s| s.pool_clean(1));
    s.assert_replicas_equal(1, 0, &model);
    // the push the wake released is counted (OSD perf counter `recovery_pushes`)
    assert!(
        s.pg(prim, pg).unwrap().counters().recovery_pushes > 0,
        "the recovery push is counted"
    );
    assert!(
        s.nodes[&prim].store.leases.borrow().is_empty(),
        "the lease ends with the wait"
    );
    assert!(!s.nodes[&prim].set.repops_waiting());
    assert!(s.classic_violations().is_empty());
}

/// adr 0756 step 3 (replica side): a pull whose read of the replica's copy needs store loads is held, the PG's later
/// repops wait behind it, and after the store wake the pull is answered first, from the state of every write acked
/// before it, then the repops apply. Per-PG order as the primary sees it is unchanged.
#[test]
fn a_cold_pull_is_answered_in_order_before_later_repops() {
    use denc::types::{PgShard, ShardId};
    use peering::Body;
    use replwire::{MOSDPGPull, ObjectRecoveryInfo, ObjectRecoveryProgress, PullOp, ReplMsg};
    let mut s = cluster(302, &[0, 1, 2], 1, 3, 2, 1);
    let pg = spg(1, 0);
    let prim = s.primary_of(pg.pgid);
    let rep = s.acting_of(pg.pgid)[1];
    let t = s.write_obj(1, 0, "x", b"acked").unwrap();
    s.wait_writes(&[t], pg);
    s.nodes[&rep].store.read_waits.set(u32::MAX);
    s.capture = true;
    let mark = s.captured.len();
    let pull = MOSDPGPull {
        pgid: pg,
        map_epoch: s.epoch(),
        min_epoch: s.epoch(),
        cost: 0,
        from: PgShard {
            osd: prim,
            shard: ShardId::NO_SHARD,
        },
        pulls: vec![PullOp {
            soid: hobj(1, "x"),
            recovery_info: ObjectRecoveryInfo {
                soid: hobj(1, "x"),
                size: u64::MAX,
                copy_subset: BTreeMap::from([(0, u64::MAX)]),
                ..Default::default()
            },
            recovery_progress: ObjectRecoveryProgress::default(),
        }],
    };
    s.inject(prim, rep, Body::Repl(ReplMsg::Pull(pull)));
    s.run_until(10_000 * MS, "the pull is held", |s| {
        s.pg(rep, pg).unwrap().repops_held() == 1
    });
    let later = s.write_obj(1, 0, "x", b"later").unwrap();
    s.run_for(2_000 * MS);
    assert!(
        s.pg(rep, pg).unwrap().repops_held() >= 2,
        "the repop waits behind the pull"
    );
    assert!(!s.is_acked(pg, later), "not applied on the replica");
    assert_eq!(s.nodes[&rep].store.leases.borrow().len(), 1);
    // the loads complete
    s.nodes[&rep].store.read_waits.set(0);
    s.wait_writes(&[later], pg);
    let sent: Vec<&Body> = s.captured[mark..]
        .iter()
        .filter(|(from, to, _)| *from == rep && *to == prim)
        .map(|(_, _, b)| b)
        .collect();
    let push = sent
        .iter()
        .position(|b| matches!(b, Body::Repl(ReplMsg::Push(_))))
        .expect("the pull is answered");
    let reply = sent
        .iter()
        .position(|b| matches!(b, Body::Repl(ReplMsg::RepOpReply(_))))
        .expect("the repop is acknowledged");
    assert!(
        push < reply,
        "the answer leaves before the later repop's ack"
    );
    let Body::Repl(ReplMsg::Push(p)) = sent[push] else {
        unreachable!()
    };
    assert_eq!(
        p.pushes[0].data.to_vec(),
        b"acked".to_vec(),
        "the state of the writes acked before the pull"
    );
    assert_eq!(s.pg(rep, pg).unwrap().repops_held(), 0);
    assert!(s.nodes[&rep].store.leases.borrow().is_empty());
    s.run_until(60_000 * MS, "clean", |s| s.pool_clean(1));
}
