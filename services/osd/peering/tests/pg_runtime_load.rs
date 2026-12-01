// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! A PG the set takes over at runtime (a migration import, the dedup guard release, a pool served again) loads its
//! stored state as queued store work (adr 0756 step 13): the core does not wait in the store, the PG stays loading and
//! its messages wait in the pending path until the load completes on the store wake.
mod common;
use common::*;
use peering::{Body, MemStore, PgStoreOps};
use pgwire::{MOSDPGQuery2, PeeringMsg, PgHistory, PgQuery, QueryType};

const POOL: u64 = 1;

fn setup(seed: u64) -> Sim {
    let mut s = cluster(seed, &[0, 1, 2], POOL, 3, 2, 1);
    s.classic_all();
    s
}

#[test]
fn a_runtime_pg_load_with_cold_metadata_does_not_block_and_its_messages_run_after() {
    let mut s = setup(4100);
    let pg = spg(POOL, 0);
    let prim = s.primary_of(pg.pgid);
    let peer = s
        .acting_of(pg.pgid)
        .into_iter()
        .find(|o| *o != prim)
        .unwrap();
    // the copy leaves the core in memory, its stored state stays: the destination of a migration import
    s.call(prim, |set, now, st| set.detach(now, pg, st));
    assert!(s.pg(prim, pg).is_none(), "the copy is not hosted any more");
    // cold metadata and the strict store: the blocking load of it panics ("blocking pg load"), so a core that reads it
    // in the blocking form fails loudly here instead of waiting for the device
    s.nodes.get_mut(&prim).unwrap().store.load_waits.set(1);
    s.call(prim, |set, now, st| set.adopt(now, pg, st));
    assert!(
        s.pg(prim, pg).is_none(),
        "the runtime load is queued, the PG is not hosted yet"
    );
    assert!(
        s.nodes[&prim].set.loads_waiting(),
        "the load waits for the store"
    );
    assert_eq!(
        s.nodes[&prim].store.load_refusals.get(),
        1,
        "the load was refused once (its metadata pages are being loaded)"
    );
    // a message for the loading PG waits in the pending path instead of answering for the PG (no DNE, no create)
    s.capture = true;
    s.captured.clear();
    let q = MOSDPGQuery2 {
        spgid: pg,
        query: PgQuery {
            ty: QueryType::INFO,
            since: Default::default(),
            history: PgHistory::default(),
            epoch_sent: s.epoch(),
            to: pg.shard,
            from: pg.shard,
        },
    };
    s.inject(peer, prim, Body::Peering(q.into()));
    s.run_for(200 * MS);
    assert!(
        s.nodes[&prim].set.parked_msgs().1 >= 1,
        "the message waits for the loading PG"
    );
    assert!(
        !s.captured
            .iter()
            .any(|(_, to, b)| *to == peer
                && matches!(b, Body::Peering(PeeringMsg::MOSDPGInfo2(_)))),
        "nothing is answered for a PG that is still loading"
    );
    // the store wake: the queued load runs again, completes, and the waiting message runs on the loaded PG
    s.call(prim, |set, now, st| set.retry_loads(now, st));
    assert!(s.pg(prim, pg).is_some(), "the PG is hosted after the wake");
    assert!(!s.nodes[&prim].set.loads_waiting());
    assert_eq!(
        s.nodes[&prim].set.parked_msgs().1,
        0,
        "the message left the pending path"
    );
    s.run_until(1000 * MS, "the query answered by the loaded PG", |s| {
        s.captured.iter().any(|(from, to, b)| {
            *from == prim && *to == peer && matches!(b, Body::Peering(PeeringMsg::MOSDPGInfo2(_)))
        })
    });
    s.capture = false;
}

/// The gate of the test above: the strict store of the simulations panics when the blocking form reads cold metadata
/// (the queued form answers [`StoreReadError::Later`] and submits the load instead).
#[test]
#[should_panic(expected = "blocking pg load")]
fn the_strict_store_panics_on_a_blocking_load_of_cold_metadata() {
    let st = MemStore::new();
    st.set_nb_strict(true);
    st.load_waits.set(1);
    let _ = PgStoreOps::load_pg(&st, spg(POOL, 0));
}

/// A runtime load that ends without hosting the PG (nothing stored here) routes the messages parked behind it again:
/// they get the ordinary absent-PG handling. The query is answered with the does-not-exist notify (instead of staying
/// parked forever); a message that must wait for the PG to be created stays parked, as it would without the load.
#[test]
fn a_load_that_ends_without_hosting_the_pg_routes_its_parked_messages_again() {
    let mut s = setup(4101);
    let pg = spg(POOL, 0);
    let prim = s.primary_of(pg.pgid);
    let peer = s
        .acting_of(pg.pgid)
        .into_iter()
        .find(|o| *o != prim)
        .unwrap();
    s.call(prim, |set, now, st| set.detach(now, pg, st));
    assert!(s.pg(prim, pg).is_none());
    s.nodes.get_mut(&prim).unwrap().store.load_waits.set(1);
    s.call(prim, |set, now, st| set.adopt(now, pg, st));
    assert!(s.pg(prim, pg).is_none(), "the load is queued, not hosted");
    assert!(
        s.nodes[&prim].set.loads_waiting(),
        "the load waits for the store"
    );
    // a query for the loading PG waits in the pending path
    s.capture = true;
    s.captured.clear();
    let q = MOSDPGQuery2 {
        spgid: pg,
        query: PgQuery {
            ty: QueryType::INFO,
            since: Default::default(),
            history: PgHistory::default(),
            epoch_sent: s.epoch(),
            to: pg.shard,
            from: pg.shard,
        },
    };
    s.inject(peer, prim, Body::Peering(q.into()));
    s.run_for(200 * MS);
    assert!(
        s.nodes[&prim].set.parked_msgs().1 >= 1,
        "the query waits for the loading PG"
    );
    assert!(
        !s.captured
            .iter()
            .any(|(_, to, b)| *to == peer && matches!(b, Body::Peering(PeeringMsg::MOSDPGInfo2(_)))),
        "nothing is answered while the load runs"
    );
    // the stored copy is gone: the queued load ends without hosting a PG here
    s.nodes.get_mut(&prim).unwrap().store.pgs.remove(&pg);
    let parked = s.nodes[&prim].set.parked_msgs().1;
    s.call(prim, |set, now, st| set.retry_loads(now, st));
    assert!(s.pg(prim, pg).is_none(), "still nothing to host");
    assert!(!s.nodes[&prim].set.loads_waiting(), "the load ended");
    assert!(
        s.nodes[&prim].set.parked_msgs().1 < parked,
        "the parked query stayed parked instead of being routed again"
    );
    assert!(
        s.captured.iter().any(|(from, to, b)| *from == prim
            && *to == peer
            && matches!(b, Body::Peering(PeeringMsg::MOSDPGNotify2(n)) if n.notify.info.dne_flag())),
        "the parked query got the does-not-exist answer: {:?}",
        s.captured
    );
    s.capture = false;
}
