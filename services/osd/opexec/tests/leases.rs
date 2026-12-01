// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Residency leases of refused ops (adr 0756 step 6): an op refused by a cold store read runs again under the lease its
//! first refusal opened, so it completes however small the cache is, never by a blocking run (the test env panics on a
//! store read outside a non-blocking run); the lease goes when the op leaves the refusal cycle.
mod common;
use common::*;
use denc::types::EntityAddr;
use opexec::{ClientReq, Engine, Out};
use opwire::{OsdOp, errno};
use std::collections::BTreeMap;

const IP: [u8; 4] = [10, 0, 0, 9];

fn req(tid: u64, oid: &str, ops: Vec<OsdOp>) -> ClientReq {
    ClientReq {
        placement_read: None,
        conn: 1,
        caps: None,
        tid,
        op: Box::new(mkop(oid.as_bytes(), ops)),
        who: client(7),
        addr: EntityAddr::v4(EntityAddr::TYPE_MSGR2, 9, IP, 0),
        peer_addr: EntityAddr::v4(EntityAddr::TYPE_MSGR2, 9, IP, 0),
        features: 0,
    }
}

fn scan(tid: u64, oid: &str) -> ClientReq {
    req(tid, oid, vec![OsdOp::omap_get_vals(b"", 100, b"")])
}

fn read(tid: u64, oid: &str) -> ClientReq {
    req(tid, oid, vec![OsdOp::read(0, 8)])
}

/// Replies (tid, result) to connection 1.
fn replies(outs: &[Out]) -> Vec<(u64, i32)> {
    outs.iter()
        .filter_map(|o| match o {
            Out::Reply {
                conn: 1,
                tid,
                reply,
                ..
            } => Some((*tid, reply.result)),
            _ => None,
        })
        .collect()
}

/// Object `oid` with one omap entry (and 8 data bytes).
fn seed(pg: &mut TPg, eng: &mut Engine, tid: u64, oid: &str) {
    let kv = BTreeMap::from([(b"k".to_vec(), b"v".to_vec())]);
    eng.on_op(
        pg,
        req(
            tid,
            oid,
            vec![OsdOp::write(0, vec![1; 8]), OsdOp::omap_set_vals(&kv)],
        ),
    );
    assert_eq!(replies(&settle(pg, eng)), [(tid, 0)]);
}

/// Deliver the page cache's wakes until `want` replies arrived (at most `max` wakes): the replies and the wakes taken.
fn run_to_replies(pg: &mut TPg, eng: &mut Engine, want: usize, max: u32) -> (Vec<(u64, i32)>, u32) {
    let mut got = replies(&settle(pg, eng));
    let mut wakes = 0;
    while got.len() < want {
        assert!(wakes < max, "no completion after {wakes} wakes: {got:?}");
        pg.cache_wake(eng);
        wakes += 1;
        got.extend(replies(&settle(pg, eng)));
    }
    (got, wakes)
}

#[test]
fn an_omap_scan_larger_than_the_cache_completes_by_leased_reruns() {
    // 8 pages to walk, 2 unpinned pages of cache: without a lease every load evicts a page the run needs again (the
    // retired fallback ran such an op blocking); under its lease each refused run pins the page it missed, so the run
    // after the 8th load completes, loading no page twice
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    seed(&mut pg, &mut eng, 1, "a");
    *pg.cache.borrow_mut() = Some(PageCache::new(2, 8, 4));
    eng.on_op(&mut pg, scan(10, "a"));
    let (got, wakes) = run_to_replies(&mut pg, &mut eng, 1, 100);
    assert_eq!(got, [(10, 0)]);
    assert_eq!(wakes, 8, "one refusal per page");
    assert_eq!(eng.c.parked_scan, 8);
    let cache = pg.cache.borrow();
    let c = cache.as_ref().unwrap();
    assert_eq!(c.loads, 8, "no page loaded twice");
    assert_eq!(
        c.peak, 7,
        "the pages after the first one, pinned past cap and budget"
    );
    assert_eq!(c.pinned, 0);
    let l = pg.leases.borrow();
    assert_eq!(l.last, 1, "one lease, opened at the first refusal");
    assert!(l.open.is_empty(), "released at the reply");
    assert!(!eng.has_parked());
}

#[test]
fn two_big_scans_with_a_tiny_cache_both_complete_under_the_lease_cap() {
    // 6 pages each, 1 unpinned page of cache, 3 pages of lease budget: the engine's first lease pins past the budget and
    // completes; the second, refused room, pins nothing and waits for the lease token instead of reloading pages that
    // get evicted; the first lease's release wakes it, it is first then and completes too
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    seed(&mut pg, &mut eng, 1, "a");
    seed(&mut pg, &mut eng, 2, "b");
    *pg.cache.borrow_mut() = Some(PageCache::new(1, 6, 3));
    eng.on_op(&mut pg, scan(10, "a"));
    eng.on_op(&mut pg, scan(11, "b"));
    let (got, _) = run_to_replies(&mut pg, &mut eng, 2, 100);
    assert_eq!(got, [(10, 0), (11, 0)], "the first lease completes first");
    let cache = pg.cache.borrow();
    let c = cache.as_ref().unwrap();
    assert!(c.starves > 0, "the second lease was refused room");
    assert!(
        c.peak <= 3 + 6,
        "pinned at most the budget plus the first op's working set: {}",
        c.peak
    );
    assert_eq!(c.pinned, 0);
    let l = pg.leases.borrow();
    assert_eq!(l.last, 2);
    assert!(l.open.is_empty());
    assert!(!eng.has_parked());
}

#[test]
fn a_warm_op_opens_no_lease() {
    // the hot path: an op whose reads are served at once costs no lease call
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    seed(&mut pg, &mut eng, 1, "a");
    eng.on_op(&mut pg, read(2, "a"));
    eng.on_op(&mut pg, scan(3, "a"));
    assert_eq!(replies(&settle(&mut pg, &mut eng)), [(2, 0), (3, 0)]);
    assert_eq!(pg.leases.borrow().last, 0);
}

/// A gated read of "a" (tid 2) refused once: it holds lease 1.
fn refused_once(pg: &mut TPg, eng: &mut Engine) {
    seed(pg, eng, 1, "a");
    pg.refuse_runs.set(1);
    eng.on_op(pg, read(2, "a"));
    assert!(replies(&settle(pg, eng)).is_empty());
    assert_eq!(
        pg.leases.borrow().open.iter().copied().collect::<Vec<_>>(),
        [1]
    );
}

#[test]
fn the_lease_goes_when_the_op_is_dropped() {
    // blocklisted client: the gated op is answered EBLOCKLISTED
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    refused_once(&mut pg, &mut eng);
    pg.blocklist.borrow_mut().push(IP);
    eng.check_blocklist(&mut pg);
    assert_eq!(replies(&eng.take_out()), [(2, -errno::EBLOCKLISTED)]);
    assert_eq!(pg.leases.borrow().released, [1]);
    assert!(pg.leases.borrow().open.is_empty());

    // a map that makes the op stale: dropped at its re-run, the client resends
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    refused_once(&mut pg, &mut eng);
    pg.split_epoch = u32::MAX;
    eng.retry_woken(&mut pg, &peering::wake::WakeSet::ALL);
    assert!(replies(&settle(&mut pg, &mut eng)).is_empty());
    assert_eq!(pg.leases.borrow().released, [1]);
    assert!(pg.leases.borrow().open.is_empty());
}

#[test]
fn the_lease_goes_at_an_interval_change_and_at_teardown() {
    // new interval: the op is re-queued without its lease and answers in the next one
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    refused_once(&mut pg, &mut eng);
    pg.active = false;
    pg.epoch += 1;
    eng.reset(released(&pg), |_| {});
    assert_eq!(pg.leases.borrow().released, [1]);
    pg.active = true;
    eng.retry_woken(&mut pg, &peering::wake::WakeSet::ALL);
    assert_eq!(replies(&settle(&mut pg, &mut eng)), [(2, 0)]);
    assert_eq!(
        pg.leases.borrow().last,
        1,
        "not refused again: no new lease"
    );
    assert!(pg.leases.borrow().open.is_empty());

    // not primary any more: the engine goes, so do its leases
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    refused_once(&mut pg, &mut eng);
    let _ = eng.teardown(released(&pg), |_| {});
    assert_eq!(pg.leases.borrow().released, [1]);
    assert!(pg.leases.borrow().open.is_empty());
}

#[test]
fn the_lease_goes_when_the_connection_closes() {
    // the op keeps its place and runs (nobody gets the reply); it would lease again at its next refusal
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    refused_once(&mut pg, &mut eng);
    eng.conn_closed(9, pg.now, released(&pg), |_| {});
    assert!(pg.leases.borrow().released.is_empty(), "another connection");
    eng.conn_closed(1, pg.now, released(&pg), |_| {});
    assert_eq!(pg.leases.borrow().released, [1]);
    eng.retry_woken(&mut pg, &peering::wake::WakeSet::ALL);
    assert_eq!(replies(&settle(&mut pg, &mut eng)), [(2, 0)]);
    assert!(pg.leases.borrow().open.is_empty());
}

/// The refused op's read session goes with its lease when its connection closes (`Engine::conn_closed`): a session left
/// behind would hold one of the store's `ROLLING_READS` slots and its place in the slot queue until the prefetch TTL,
/// starving later requests of that PG.
#[test]
fn the_read_session_goes_when_the_connection_closes() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    refused_once(&mut pg, &mut eng);
    let mut sessions: Vec<(u64, u64)> = Vec::new();
    eng.conn_closed(9, pg.now, released(&pg), |k| sessions.push(k));
    assert!(sessions.is_empty(), "another connection");
    eng.conn_closed(1, pg.now, released(&pg), |k| sessions.push(k));
    assert_eq!(sessions, [(1, 2)], "the refused op's read session");
}

/// A snapshot READ of an EC object whose object state (its attribute map) spans more tree pages than the cache holds:
/// the probe runs at lease 0 first, and the store's poll evicts what the waiting op did not pin (another op's loads
/// churn the cache). The first refused probe opens the op's client lease like a refused run does (adr 0756 step 6), so
/// the probes that follow pin the pages they miss and the read completes; unleased, every probe reloads the map from
/// its first page and never converges.
#[test]
fn an_ec_snap_read_probe_converges_under_cache_eviction() {
    let mut pg = TPg::new();
    pg.ec = true;
    let mut eng = engine(&pg);
    seed(&mut pg, &mut eng, 1, "o");
    *pg.cache.borrow_mut() = Some(PageCache::new(2, 1, 4));
    // the head's attribute map of a cold object: 6 tree pages, three times the cache
    pg.ec_state_pages.set(6);
    let mut rd = read(2, "o");
    rd.op.snapid = 3;
    eng.on_op(&mut pg, rd);
    let mut got = replies(&settle(&mut pg, &mut eng));
    let mut wakes = 0;
    while got.is_empty() {
        wakes += 1;
        assert!(
            wakes < 32,
            "the snapshot read did not converge after {wakes} polls: its probe reloads the state from the start"
        );
        // another op of the core loads its own cold pages: the store evicts what this op did not pin
        pg.cache_churn(1 << 40, 2);
        pg.cache_wake(&mut eng);
        got.extend(replies(&settle(&mut pg, &mut eng)));
    }
    assert_eq!(got, [(2, 0)]);
    assert_eq!(
        pg.leases.borrow().last,
        1,
        "one lease, opened at the first refused probe"
    );
    assert!(pg.leases.borrow().open.is_empty(), "released at the reply");
    let c = pg.cache.borrow();
    assert_eq!(
        c.as_ref().unwrap().pins_of(1),
        0,
        "the released lease pins nothing"
    );
}
