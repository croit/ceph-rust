// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Backfill must never derive a removal from a local read problem (review finding: errors conflated with "absent").
//! Backfill must push or remove every object a write reached log-only while the scan was in flight (review 2026-11-03 #1).
mod common;
use common::*;
use peering::Body;
use replwire::ReplMsg;
use std::collections::BTreeMap;

fn payload(i: usize, len: usize) -> Vec<u8> {
    (0..len).map(|j| ((i * 131 + j * 7) % 251) as u8).collect()
}

fn small_logs(c: &mut peering::Config) {
    c.min_pg_log_entries = 10;
    c.pg_log_trim_min = 1;
    c.pg_log_trim_max = 50;
    c.log_dups_tracked = 20;
}

fn fill(s: &mut Sim, n: usize, tag: &str) -> BTreeMap<String, Vec<u8>> {
    let mut model = BTreeMap::new();
    let mut tids = vec![];
    for i in 0..n {
        let name = format!("{tag}{i}");
        let d = payload(i, 100 + i * 13);
        tids.push(s.write_obj(1, 0, &name, &d).expect("write accepted"));
        model.insert(name, d);
        s.run_for(MS / 2);
    }
    s.wait_writes(&tids, spg(1, 0));
    model
}

/// Names removed by every captured MOSDPGBackfillRemove.
fn removed_names(s: &Sim) -> Vec<String> {
    s.captured
        .iter()
        .filter_map(|(_, _, b)| match b {
            Body::Repl(ReplMsg::BackfillRemove(m)) => Some(m),
            _ => None,
        })
        .flat_map(|m| {
            m.ls.iter()
                .map(|(h, _)| String::from_utf8_lossy(&h.oid).into_owned())
        })
        .collect()
}

/// Primary's object_info of `a3` is damaged while replica osd `victim` (which holds `a3`) is backfilled: the damaged
/// local object must not make the primary delete the replica's copy.
#[test]
fn corrupt_primary_object_never_removes_peer_copy() {
    let mut s = cluster_cfg(71, &[0, 1, 2], 1, 3, 2, 1, small_logs);
    let pg = spg(1, 0);
    let mut model = fill(&mut s, 8, "a");
    let acting = s.acting_of(pg.pgid);
    let (primary, victim) = (acting[0], acting[2]);
    s.kill(victim);
    s.run_for(300 * MS);
    model.extend(fill(&mut s, 40, "b"));
    // damage a3 on the primary (garbage object_info), after everything else settled
    let h = hobj(1, "a3");
    s.nodes
        .get_mut(&primary)
        .unwrap()
        .store
        .pgs
        .get_mut(&pg)
        .unwrap()
        .objects
        .get_mut(&h)
        .unwrap()
        .xattrs
        .insert(b"_".to_vec(), vec![0xff; 3]);
    s.capture = true;
    s.restart(victim);
    s.run_for(30_000 * MS);
    let removed = removed_names(&s);
    assert!(
        !removed.iter().any(|n| n == "a3"),
        "damaged local object a3 must not be removed from the peer: {removed:?}"
    );
    let vobjs = s.nodes[&victim].store.objects(pg);
    assert!(vobjs.contains_key(&h), "replica copy of a3 survived");
    let _ = model;
}

/// A backfill pass that meets an object whose client write is still in flight (its log entry is not committed yet)
/// holds that object instead of pushing an older copy (spec replication.md 6.6), and counts the wait: the
/// backfill-of-hot-objects cell proves the overlap ran with `recovery_waiting_for_write`.
#[test]
fn a_backfill_pass_holds_an_object_whose_write_is_in_flight() {
    let mut s = Sim::new(80);
    for o in 0..3 {
        s.add_osd_cfg(o, |c| {
            small_logs(c);
            // the pass walks the whole batch instead of stopping at the first push in flight
            c.recovery_max_active = 8;
        });
    }
    s.run_for(50 * MS);
    s.create_pool(1, 3, 2, 1);
    s.run_until(60_000 * MS, "pool clean", |s| s.pool_clean(1));
    let pg = spg(1, 0);
    let mut model = fill(&mut s, 20, "a");
    let acting = s.acting_of(pg.pgid);
    let (primary, other, victim) = (acting[0], acting[1], acting[2]);
    s.kill(victim);
    s.run_for(300 * MS);
    model.extend(fill(&mut s, 30, "b"));
    s.restart(victim);
    s.run_until(60_000 * MS, "the victim backfills", |s| {
        s.pg(primary, pg)
            .is_some_and(|p| p.state_string().contains("backfilling"))
    });
    // the other replica answers nothing (the link is dead, the map does not know): a write to an object the victim
    // misses never commits, so it stays `write_in_flight` for the rest of the backfill
    s.partition(other, primary);
    let data = payload(9500, 33);
    let late = s.write_obj(1, 0, "b7", &data).expect("write accepted");
    model.insert("b7".to_owned(), data);
    s.run_for(200 * MS);
    assert!(
        !s.is_acked(pg, late),
        "the write cannot commit while the other replica is away"
    );
    let c = s.pg(primary, pg).unwrap().counters();
    assert!(
        c.backfill_pushes > 0,
        "the backfill pushed its other objects: {c:?}"
    );
    assert!(
        c.recovery_waiting_for_write > 0,
        "the pump held b7, whose write is in flight: {c:?}"
    );
    // the replica is back: the held object is pushed and the pool converges
    s.heal_link(other, primary);
    s.wait_writes(&[late], pg);
    s.run_until(120_000 * MS, "clean", |s| s.pool_clean(1));
    s.assert_replicas_equal(1, 0, &model);
}

/// An unreadable local store (listing fails) aborts the backfill comparison: no removal, no push, PG not completed
/// (and no panic); the error is counted.
#[test]
fn unreadable_primary_listing_aborts_backfill_without_removals() {
    let mut s = cluster_cfg(72, &[0, 1, 2], 1, 3, 2, 1, small_logs);
    let pg = spg(1, 0);
    fill(&mut s, 8, "a");
    let acting = s.acting_of(pg.pgid);
    let (primary, victim) = (acting[0], acting[2]);
    s.kill(victim);
    s.run_for(300 * MS);
    fill(&mut s, 40, "b");
    s.nodes.get_mut(&primary).unwrap().store.list_error = true;
    s.capture = true;
    s.restart(victim);
    s.run_for(30_000 * MS);
    assert!(
        removed_names(&s).is_empty(),
        "no removal from a failed listing"
    );
    let p = s.pg(primary, pg).unwrap();
    assert!(
        p.counters()
            .errors
            .keys()
            .any(|k| k.contains("listing failed")),
        "error counted: {:?}",
        p.counters().errors
    );
    assert!(
        s.pg(victim, pg).unwrap().info().last_backfill != denc::types::Hobject::MAX(),
        "backfill must not be reported complete"
    );
}

fn bf_release_count(s: &Sim) -> usize {
    s.captured
        .iter()
        .filter(|(_, _, b)| {
            matches!(b, Body::Repl(ReplMsg::BackfillReserve(m)) if m.ty == replwire::MBackfillReserve::RELEASE)
        })
        .count()
}

/// A stalled backfill (local read error) must not hold reservations forever: they are released, the PG shows
/// backfill_unfound, and the backfill is retried (and completes) once the error is gone.
#[test]
fn stalled_backfill_releases_reservations_and_retries() {
    let mut s = cluster_cfg(75, &[0, 1, 2], 1, 3, 2, 1, small_logs);
    let pg = spg(1, 0);
    fill(&mut s, 8, "a");
    let acting = s.acting_of(pg.pgid);
    let (primary, victim) = (acting[0], acting[2]);
    s.kill(victim);
    s.run_for(300 * MS);
    fill(&mut s, 40, "b");
    s.nodes.get_mut(&primary).unwrap().store.list_error = true;
    s.capture = true;
    s.restart(victim);
    s.run_for(5_000 * MS);
    let st = s.pg(primary, pg).unwrap().state_string();
    assert!(st.contains("backfill_unfound"), "{st}");
    assert!(bf_release_count(&s) > 0, "reservations released");
    s.nodes.get_mut(&primary).unwrap().store.list_error = false;
    s.run_until(120_000 * MS, "backfill retried", |s| s.pool_clean(1));
}

/// A replica that cannot list its collection cannot answer the GET_DIGEST (a partial list would make the primary
/// derive removals) and no scan answer can carry the reason, so it fail-stops its OSD (adr 0066, as classic's own
/// listing assertion does). The primary never gets a partial digest and does not stay stuck on the failed peer: the
/// OSD is marked down, the PG serves from the remaining copies, and it completes once the target is back.
#[test]
fn replica_scan_failure_fail_stops_the_replica() {
    let mut s = cluster_cfg(76, &[0, 1, 2], 1, 3, 2, 1, small_logs);
    let pg = spg(1, 0);
    let mut model = fill(&mut s, 8, "a");
    let acting = s.acting_of(pg.pgid);
    let (primary, victim) = (acting[0], acting[2]);
    s.kill(victim);
    s.run_for(300 * MS);
    model.extend(fill(&mut s, 40, "b"));
    s.nodes.get_mut(&victim).unwrap().store.list_error = true;
    s.restart(victim);
    s.run_until(30_000 * MS, "the failed scan fail-stops the target", |s| {
        !s.fatals.is_empty()
    });
    assert_eq!(
        s.fatals,
        vec![(victim, pg, "backfill scan: local list failed")],
        "the replica fail-stops instead of answering the scan"
    );
    assert_eq!(
        s.sent.get(&(primary, victim, 94)).copied().unwrap_or(0),
        1,
        "exactly one scan to the target, no retry"
    );
    assert_eq!(
        s.sent.get(&(victim, primary, 94)).copied().unwrap_or(0),
        0,
        "no digest at all (never a partial list)"
    );
    // the failed peer is down, not silently waited for: the PG serves on with the remaining copies
    s.run_until(
        60_000 * MS,
        "the primary serves without the failed target",
        |s| {
            s.pg(primary, pg).is_some_and(|p| {
                let st = p.state_string();
                st.contains("active") && !st.contains("backfill") && !st.contains("peering")
            })
        },
    );
    let d = payload(77, 60);
    let tid = s.write_obj(1, 0, "after", &d).expect("write accepted");
    model.insert("after".into(), d);
    s.wait_writes(&[tid], pg);
    // the target comes back healthy: the PG completes
    s.nodes.get_mut(&victim).unwrap().store.list_error = false;
    s.restart(victim);
    s.run_until(120_000 * MS, "clean after the target recovered", |s| {
        s.pool_clean(1)
    });
    s.assert_replicas_equal(1, 0, &model);
}

/// Writes `n` objects of pool `pool` / seed 0 and waits for their acks.
fn fill_pg(s: &mut Sim, pool: u64, n: usize, tag: &str) {
    let mut tids = vec![];
    for i in 0..n {
        let d = payload(i, 100 + i * 13);
        tids.push(
            s.write_obj(pool, 0, &format!("{tag}{i}"), &d)
                .expect("write accepted"),
        );
        s.run_for(MS / 2);
    }
    s.wait_writes(&tids, spg(pool, 0));
}

/// A backfill target's OSD-wide remote reserver preempts a granted slot for a strictly higher priority request while
/// the primary's GET_DIGEST is still open (the target's listing read waits for the store). Classic `DeferBackfill`
/// (peering.md 4.4, replication.md 7.3): the slot is withdrawn without a failure, the primary releases and queues the
/// reservation again at once. It must not stall the batch for `osd_backfill_retry_interval` as for a scan the target
/// could not answer.
#[test]
fn backfill_target_preempted_during_scan_resumes_without_retry_wait() {
    let mut s = cluster_cfg(83, &[0, 1, 2], 1, 3, 2, 1, small_logs);
    // a second pool over the same OSDs: its higher `recovery_priority` makes its backfill request outrank the first one
    s.create_pool(2, 3, 2, 1);
    let (a, b) = (spg(1, 0), spg(2, 0));
    // both PGs act on all three OSDs, led by different primaries: one local reserver must not serialize the requests
    s.set_up_override(a.pgid, vec![0, 1, 2]);
    s.set_up_override(b.pgid, vec![1, 0, 2]);
    s.new_epoch(|m| m.pools.get_mut(&2).unwrap().recovery_priority = 10);
    s.run_until(30_000 * MS, "both pools clean", |s| {
        s.pool_clean(1) && s.pool_clean(2)
    });
    let (prim_a, prim_b) = (s.primary_of(a.pgid), s.primary_of(b.pgid));
    let victim = s
        .acting_of(a.pgid)
        .into_iter()
        .find(|o| *o != prim_a && *o != prim_b)
        .expect("a shared target OSD");
    fill_pg(&mut s, 1, 8, "a");
    fill_pg(&mut s, 2, 8, "a");
    s.kill(victim);
    s.run_for(300 * MS);
    // both logs trim past the divergence: both PGs need a backfill
    fill_pg(&mut s, 1, 40, "b");
    fill_pg(&mut s, 2, 40, "b");
    // the second primary reaches the target only once the first one holds the slot
    s.blocked.insert((prim_b, victim));
    s.capture = true;
    s.restart(victim);
    s.run_until(5_000 * MS, "the first PG backfills", |s| {
        s.pg(prim_a, a)
            .is_some_and(|p| p.state_string().contains("backfilling"))
    });
    // the target's listing read waits for the store: its digest to the open scan stays unsent
    s.nodes
        .get_mut(&victim)
        .unwrap()
        .store
        .read_waits
        .set(u32::MAX);
    s.heal_link(prim_b, victim);
    s.run_for(200 * MS);
    assert!(
        s.captured.iter().any(|(f, to, body)| *f == victim
            && *to == prim_a
            && matches!(body, Body::Repl(ReplMsg::BackfillReserve(m))
                if m.ty == replwire::MBackfillReserve::REVOKE)),
        "the target's reserver withdrew the granted slot"
    );
    assert_eq!(
        s.sent.get(&(victim, prim_a, 94)).copied().unwrap_or(0),
        0,
        "the withdrawn scan is still open (no digest sent)"
    );
    let st = s.pg(prim_a, a).unwrap().state_string();
    assert!(!st.contains("backfill_unfound"), "{st}");
    // the store answers again: the open scan is answered, the batch resumes without the retry interval
    s.nodes.get_mut(&victim).unwrap().store.read_waits.set(0);
    let end = s.now + 10_000 * MS;
    while !(s.pool_clean(1) && s.pool_clean(2)) && s.now < end {
        s.run_for(MS);
        let st = s
            .pg(prim_a, a)
            .map(|p| p.state_string())
            .unwrap_or_default();
        assert!(
            !st.contains("backfill_unfound"),
            "resumed without the retry wait: {st}"
        );
    }
    assert!(s.pool_clean(1) && s.pool_clean(2), "{}", s.dump());
    let notes = s
        .nodes
        .get_mut(&prim_a)
        .unwrap()
        .set
        .take_notices()
        .join("\n");
    assert!(!notes.contains("scan reply revoked"), "{notes}");
}

/// The first BackfillRemove `from` sent to `to` (captured; the test dropped it on the wire to hold it back).
fn captured_removal(s: &Sim, from: i32, to: i32) -> replwire::MOSDPGBackfillRemove {
    s.captured
        .iter()
        .find_map(|(f, t, b)| match b {
            Body::Repl(ReplMsg::BackfillRemove(m)) if (*f, *t) == (from, to) => Some(m.clone()),
            _ => None,
        })
        .expect("backfill removal captured")
}

/// SR-2: a BackfillRemove is decided against the copy the target listed. A write to the same object acknowledged after
/// that decision (its repop overtakes the removal: the removal travels at the recovery priority, the repop at the
/// default one) must survive when the queued removal is delivered later.
#[test]
fn a_queued_removal_never_deletes_a_newer_acknowledged_write() {
    let mut s = cluster_cfg(79, &[0, 1, 2], 1, 3, 2, 1, small_logs);
    let pg = spg(1, 0);
    let mut model = fill(&mut s, 8, "a");
    // "stale": the target keeps it, the primary deletes it while the target is down
    let stale = payload(900, 70);
    let tid = s.write_obj(1, 0, "stale", &stale).expect("write accepted");
    s.wait_writes(&[tid], pg);
    model.insert("stale".into(), stale);
    let acting = s.acting_of(pg.pgid);
    let (primary, victim) = (acting[0], acting[2]);
    s.kill(victim);
    s.run_for(300 * MS);
    let tid = s.delete_obj(1, 0, "stale").expect("delete accepted");
    s.wait_writes(&[tid], pg);
    model.remove("stale");
    model.extend(fill(&mut s, 40, "b"));
    // the target's backfill removal for "stale" is held back on the wire (a reordered / replayed delivery)
    s.capture = true;
    s.drop_next.push((primary, victim, 96));
    s.restart(victim);
    s.run_until(60_000 * MS, "removal held", |s| s.dropped_lost > 0);
    let removal = captured_removal(&s, primary, victim);
    assert!(
        removal.ls.iter().any(|(h, _)| h.oid == b"stale"),
        "the removal is the one for the stale copy: {removal:?}"
    );
    s.capture = false;
    // a newer write to the same object is acknowledged on the acting set while the queued removal is held back; the
    // target is a backfill target of the batch, so it gets the full transaction and applies it
    let newer = payload(901, 96);
    let tid = s.write_obj(1, 0, "stale", &newer).expect("create accepted");
    s.wait_writes(&[tid], pg);
    model.insert("stale".into(), newer.clone());
    assert_eq!(
        s.nodes[&victim]
            .store
            .objects(pg)
            .get(&hobj(1, "stale"))
            .map(|o| o.data.clone()),
        Some(newer.clone()),
        "the target applied the acknowledged write"
    );
    // the held removal is delivered: it was decided for the old copy, the acknowledged one must survive
    s.inject(
        primary,
        victim,
        Body::Repl(ReplMsg::BackfillRemove(removal)),
    );
    s.run_for(50 * MS);
    assert!(
        !s.nodes[&victim]
            .store
            .pgs
            .get(&pg)
            .unwrap()
            .removals
            .iter()
            .any(|(n, _)| n == b"stale"),
        "the queued removal deleted the newer acknowledged object on the target"
    );
    assert_eq!(
        s.nodes[&victim]
            .store
            .objects(pg)
            .get(&hobj(1, "stale"))
            .map(|o| o.data.clone()),
        Some(newer),
        "the newer acknowledged object survived on the target"
    );
    s.run_until(120_000 * MS, "clean after the backfill", |s| {
        s.pool_clean(1)
    });
    s.assert_replicas_equal(1, 0, &model);
}

/// EC sibling of [`a_queued_removal_never_deletes_a_newer_acknowledged_write`]: the backfilled shard's removal carries
/// the version the shard listed, so the newer acknowledged write to the object survives it too.
#[test]
fn ec_queued_removal_never_deletes_a_newer_acknowledged_write() {
    let (k, m, chunk) = (2u32, 1u32, 32u32);
    let mut s = Sim::new(533);
    for o in 0..3 {
        s.add_osd_cfg(o, |c| {
            c.ec_enable = ec::EcEnable::All;
            c.ec_primary = true;
            small_logs(c);
        });
    }
    s.run_for(50 * MS);
    s.create_pool_ec(1, k, m, chunk, true, 1);
    s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(1));
    let lead = s.lead_spg(1, 0);
    let primary = s.primary_of(lead.pgid);
    let acting = s.acting_of(lead.pgid);
    let victim = *acting.iter().rev().find(|o| **o != primary).unwrap();
    let put = |s: &mut Sim, name: &str, d: Vec<u8>| {
        s.write_ops(
            1,
            0,
            name,
            &[EcOp::Touch, EcOp::Write(0, d.clone())],
            Some(d.len() as u64),
        )
        .expect("write accepted")
    };
    // "stale": the target shard keeps it, the acting set deletes it while the target is down
    let stale = payload(930, 60);
    let tid = put(&mut s, "stale", stale);
    s.wait_writes(&[tid], lead);
    s.kill(victim);
    s.run_for(300 * MS);
    let tid = s
        .write_ops(1, 0, "stale", &[EcOp::Remove], None)
        .expect("delete accepted");
    s.wait_writes(&[tid], lead);
    let mut tids = vec![];
    for i in 0..30 {
        tids.push(put(&mut s, &format!("b{i}"), payload(100 + i, 90 + i * 7)));
        s.run_for(MS / 2);
    }
    s.wait_writes(&tids, lead);
    // the target shard's backfill removal for "stale" is held back on the wire
    s.capture = true;
    s.drop_next.push((primary, victim, 96));
    s.restart(victim);
    s.run_until(60_000 * MS, "removal held", |s| s.dropped_lost > 0);
    let removal = captured_removal(&s, primary, victim);
    assert!(
        removal.ls.iter().any(|(h, _)| h.oid == b"stale"),
        "the removal is the one for the stale shard: {removal:?}"
    );
    s.capture = false;
    // a newer write to the object is acknowledged while the queued removal is held back; the target shard applies it
    let newer = payload(931, 64);
    let tid = put(&mut s, "stale", newer);
    s.wait_writes(&[tid], lead);
    // the target shard the victim holds (it is not in the acting set of the temp map)
    let shard = *s.nodes[&victim]
        .store
        .pgs
        .keys()
        .find(|k| k.pgid == lead.pgid && k.shard.0 >= 0)
        .expect("victim shard");
    assert!(
        s.nodes[&victim]
            .store
            .objects(shard)
            .contains_key(&hobj(1, "stale")),
        "the target shard applied the acknowledged write"
    );
    s.inject(
        primary,
        victim,
        Body::Repl(ReplMsg::BackfillRemove(removal)),
    );
    s.run_for(50 * MS);
    assert!(
        !s.nodes[&victim]
            .store
            .pgs
            .get(&shard)
            .unwrap()
            .removals
            .iter()
            .any(|(n, _)| n == b"stale"),
        "the queued removal deleted the newer acknowledged object on the target shard"
    );
    assert!(
        s.nodes[&victim]
            .store
            .objects(shard)
            .contains_key(&hobj(1, "stale")),
        "the newer acknowledged object survived on the target shard"
    );
    s.run_until(120_000 * MS, "clean after the backfill", |s| {
        s.pool_clean(1)
    });
}

/// The first DIGEST `from` sent to `to` (captured; the test dropped it on the wire to hold it back).
fn captured_digest(s: &Sim, from: i32, to: i32) -> replwire::MOSDPGScan {
    s.captured
        .iter()
        .find_map(|(f, t, b)| match b {
            Body::Repl(ReplMsg::Scan(m))
                if (*f, *t) == (from, to) && m.op == replwire::MOSDPGScan::OP_DIGEST =>
            {
                Some(m.clone())
            }
            _ => None,
        })
        .expect("digest captured")
}

/// Review 2026-11-03 #1: the target's digest predates writes of the batch range, which reach the target log-only (the
/// scan is in flight, nothing is behind its cursor). Writes that committed before the primary compares the batch
/// (create, overwrite, delete) and writes still in flight then (overwrite, create, delete; they commit after the
/// comparison) must each be pushed or removed before the batch advances `last_backfill`; otherwise the target ends
/// complete with an absent or stale copy. Both store models: a queued txn visible to reads at once (storeadapt) and
/// visible only at commit.
#[test]
fn backfill_covers_writes_committed_around_the_digest() {
    for (seed, read_after_queue) in [(77u64, false), (78, true)] {
        let mut s = Sim::new(seed);
        s.read_after_queue = read_after_queue;
        for o in 0..3 {
            // one push at a time: the batch is still pushing when the writes in flight at the comparison commit
            s.add_osd_cfg(o, |c| {
                small_logs(c);
                c.recovery_max_active = 1;
            });
        }
        s.run_for(50 * MS);
        s.create_pool(1, 3, 2, 1);
        s.run_until(60_000 * MS, "pool clean", |s| s.pool_clean(1));
        let pg = spg(1, 0);
        let mut model = fill(&mut s, 20, "a");
        let acting = s.acting_of(pg.pgid);
        let (primary, other, victim) = (acting[0], acting[1], acting[2]);
        s.kill(victim);
        s.run_for(300 * MS);
        model.extend(fill(&mut s, 30, "b"));
        // the victim's log is trimmed past: it is backfilled; its first digest is held back (dropped, re-sent below)
        s.capture = true;
        s.drop_next.push((victim, primary, 94));
        s.restart(victim);
        s.run_until(60_000 * MS, "digest held", |s| s.dropped_lost > 0);
        let digest = captured_digest(&s, victim, primary);
        s.capture = false;
        let st = s.pg(primary, pg).unwrap().state_string();
        assert!(st.contains("backfilling"), "{st}");
        // committed before the primary compares the batch
        let mut tids = vec![];
        for (name, d) in [("a5", payload(905, 77)), ("b7", payload(907, 333))] {
            tids.push(s.write_obj(1, 0, name, &d).expect("overwrite accepted"));
            model.insert(name.into(), d);
        }
        for i in 0..6 {
            let (name, d) = (format!("c{i}"), payload(910 + i, 50 + i * 9));
            tids.push(s.write_obj(1, 0, &name, &d).expect("create accepted"));
            model.insert(name, d);
        }
        tids.push(s.delete_obj(1, 0, "a9").expect("delete accepted"));
        model.remove("a9");
        s.wait_writes(&tids, pg);
        // in flight when the primary compares the batch: the primary's own commits and the other replica's replies are
        // held (with visible-at-commit the listing does not show them yet)
        s.pg_commit_hold = Some((primary, pg, s.now + 40 * MS));
        s.blocked.insert((other, primary));
        let mut late = vec![];
        for (name, d) in [("a11", payload(920, 91)), ("d0", payload(921, 64))] {
            late.push(s.write_obj(1, 0, name, &d).expect("write accepted"));
            model.insert(name.into(), d);
        }
        late.push(s.delete_obj(1, 0, "a13").expect("delete accepted"));
        model.remove("a13");
        s.run_for(20 * MS);
        assert!(
            late.iter().all(|t| !s.is_acked(pg, *t)),
            "writes still in flight"
        );
        // the digest is older than all of them (the victim missed every b*): no c*/d0, a9 and a13 still listed
        let theirs: BTreeMap<String, denc::types::Eversion> = digest
            .digest
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|(h, v)| (String::from_utf8_lossy(&h.oid).into_owned(), v))
            .collect();
        assert!(!theirs.contains_key("c0") && !theirs.contains_key("d0"));
        assert!(theirs.contains_key("a9") && theirs.contains_key("a13"));
        s.inject(victim, primary, Body::Repl(ReplMsg::Scan(digest)));
        s.run_for(20 * MS);
        s.heal_link(other, primary);
        s.wait_writes(&late, pg);
        s.run_until(120_000 * MS, "clean after the backfill", |s| {
            s.pool_clean(1)
        });
        s.run_for(500 * MS);
        // the held digest was the one compared (one scan of the whole PG, no retry after a discard or deadline)
        assert_eq!(s.sent.get(&(primary, victim, 94)), Some(&1), "scans sent");
        assert!(s.acting_of(pg.pgid).contains(&victim));
        // the backfill pushed the objects the victim missed (OSD perf counter `backfill_pushes`)
        let c = s.pg(primary, pg).unwrap().counters();
        assert!(c.backfill_pushes > 0, "backfill pushes counted");
        s.assert_replicas_equal(1, 0, &model);
        s.assert_persisted_consistent();
    }
}

/// Every acting shard holds exactly the model's objects, each the encoding of its data (EC pool 1, pg 0).
fn assert_ec_shards(s: &Sim, be: &ecback::Backend, model: &BTreeMap<String, Vec<u8>>) {
    let pg = denc::types::PgT::new(1, 0);
    let names: Vec<String> = model.keys().cloned().collect();
    for (sh, osd) in s.acting_of(pg).iter().enumerate() {
        let objs = s.nodes[osd].store.objects(s.spg_on(*osd, 1, 0));
        let mut have: Vec<String> = objs
            .keys()
            .map(|h| String::from_utf8_lossy(&h.oid).into_owned())
            .collect();
        have.sort();
        assert_eq!(have, names, "shard {sh} on osd.{osd}: object set");
        for (name, data) in model {
            let mut padded = data.clone();
            padded.resize(data.len().div_ceil(be.s as usize) * be.s as usize, 0);
            let want = &be.encode_stripes(&padded)[sh];
            assert!(
                &objs[&hobj(1, name)].data == want,
                "{name}: shard {sh} on osd.{osd} differs"
            );
        }
    }
}

/// EC sibling of [`backfill_covers_writes_committed_around_the_digest`] (adr 0049 am. 8, `ec_writes_in_flight_in`):
/// the backfilled shard's digest predates creates, overwrites and deletes that commit before the primary compares the
/// batch, and others that are queued (RMW read held) or uncommitted then. Each must reach the target shard.
#[test]
fn ec_backfill_covers_writes_committed_around_the_digest() {
    use peering::Body;
    let (k, m, chunk) = (2u32, 1u32, 32u32);
    let be = ecback::Backend::from_parts(
        "isa",
        "reed_sol_van",
        (k, m),
        (k * chunk, chunk),
        (0..k + m).collect(),
        true,
    )
    .unwrap();
    for (seed, read_after_queue) in [(531u64, false), (532, true)] {
        let mut s = Sim::new(seed);
        s.read_after_queue = read_after_queue;
        for o in 0..3 {
            s.add_osd_cfg(o, |c| {
                c.ec_enable = ec::EcEnable::All;
                c.ec_primary = true;
                small_logs(c);
                c.recovery_max_active = 1;
            });
        }
        s.run_for(50 * MS);
        s.create_pool_ec(1, k, m, chunk, true, 1);
        s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(1));
        let lead = s.lead_spg(1, 0);
        let primary = s.primary_of(lead.pgid);
        let acting = s.acting_of(lead.pgid);
        let victim = *acting.iter().rev().find(|o| **o != primary).unwrap();
        let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let put = |s: &mut Sim, model: &mut BTreeMap<String, Vec<u8>>, name: &str, d: Vec<u8>| {
            let tid = s
                .write_ops(
                    1,
                    0,
                    name,
                    &[EcOp::Touch, EcOp::Write(0, d.clone())],
                    Some(d.len() as u64),
                )
                .expect("accepted");
            model.insert(name.into(), d);
            tid
        };
        let mut tids = vec![];
        for i in 0..20 {
            tids.push(put(
                &mut s,
                &mut model,
                &format!("a{i}"),
                payload(i, 100 + i * 13),
            ));
            s.run_for(MS / 2);
        }
        s.wait_writes(&tids, s.lead_spg(1, 0));
        s.kill(victim);
        s.run_for(300 * MS);
        let mut tids = vec![];
        for i in 0..30 {
            tids.push(put(
                &mut s,
                &mut model,
                &format!("b{i}"),
                payload(100 + i, 90 + i * 7),
            ));
            s.run_for(MS / 2);
        }
        s.wait_writes(&tids, s.lead_spg(1, 0));
        // the victim's log is trimmed past: its shard is backfilled; its first digest is held back (re-sent below)
        s.capture = true;
        s.drop_next.push((victim, primary, 94));
        s.restart(victim);
        s.run_until(60_000 * MS, "digest held", |s| s.dropped_lost > 0);
        let digest = captured_digest(&s, victim, primary);
        s.capture = false;
        let st = s.pg(primary, lead).unwrap().state_string();
        assert!(st.contains("backfilling"), "{st}");
        // committed before the primary compares the batch (overwrites keep the length: the model is the new data)
        let mut tids = vec![];
        for (name, tag) in [("a5", 905usize), ("b7", 907)] {
            let d = payload(tag, model[name].len());
            tids.push(
                s.write_ops(
                    1,
                    0,
                    name,
                    &[EcOp::Write(0, d.clone())],
                    Some(d.len() as u64),
                )
                .expect("overwrite accepted"),
            );
            model.insert(name.into(), d);
        }
        for i in 0..6 {
            tids.push(put(
                &mut s,
                &mut model,
                &format!("c{i}"),
                payload(910 + i, 50 + i * 9),
            ));
        }
        tids.push(
            s.write_ops(1, 0, "a9", &[EcOp::Remove], None)
                .expect("delete accepted"),
        );
        model.remove("a9");
        s.wait_writes(&tids, lead);
        // sent (log-only to the target) but uncommitted when the primary compares the batch: the primary's own shard
        // commits are held (with visible-at-commit its listing does not show them yet)
        s.pg_commit_hold = Some((primary, lead, s.now + 40 * MS));
        let mut late = vec![];
        {
            // partial overwrite: read-modify-write of the stripe
            let mut d = model["a11"].clone();
            let patch = payload(920, 40);
            d[10..50].copy_from_slice(&patch);
            late.push(
                s.write_ops(1, 0, "a11", &[EcOp::Write(10, patch)], Some(d.len() as u64))
                    .expect("overwrite accepted"),
            );
            model.insert("a11".into(), d);
        }
        late.push(put(&mut s, &mut model, "d0", payload(921, 64)));
        late.push(
            s.write_ops(1, 0, "a13", &[EcOp::Remove], None)
                .expect("delete accepted"),
        );
        model.remove("a13");
        s.run_for(20 * MS);
        assert!(
            late.iter().all(|t| !s.is_acked(lead, *t)),
            "writes still in flight"
        );
        let theirs: Vec<String> = digest
            .digest
            .clone()
            .unwrap_or_default()
            .into_iter()
            .map(|(h, _)| String::from_utf8_lossy(&h.oid).into_owned())
            .collect();
        assert!(!theirs.iter().any(|n| n == "c0" || n == "d0"), "{theirs:?}");
        assert!(theirs.iter().any(|n| n == "a9") && theirs.iter().any(|n| n == "a13"));
        s.inject(victim, primary, Body::Repl(ReplMsg::Scan(digest)));
        s.wait_writes(&late, lead);
        s.run_until(120_000 * MS, "clean after the backfill", |s| {
            s.pool_clean(1)
        });
        s.run_for(500 * MS);
        assert_eq!(s.sent.get(&(primary, victim, 94)), Some(&1), "scans sent");
        assert!(s.acting_of(lead.pgid).contains(&victim));
        assert_ec_shards(&s, &be, &model);
    }
}

#[test]
fn replicated_wal_tail_loss_with_a_current_head_still_backfills() {
    use denc::types::Hobject;

    let mut s = cluster(821, &[0, 1], 1, 2, 1, 1);
    let pg = spg(1, 0);
    let model = fill(&mut s, 3, "wal");
    let victim = s.primary_of(pg.pgid);
    s.kill(victim);
    let store = &mut s.nodes.get_mut(&victim).unwrap().store;
    let head = store.pgs[&pg].p.info.last_update;
    // Model an affected copy whose recorded head still matches its peers.
    store
        .pgs
        .get_mut(&pg)
        .unwrap()
        .objects
        .remove(&hobj(1, "wal2"));
    store.wal_tail_loss.insert(pg);

    s.capture = true;
    s.restart(victim);
    assert_eq!(
        s.pg(victim, pg).unwrap().info().last_backfill,
        Hobject::MIN()
    );
    assert_eq!(s.pg(victim, pg).unwrap().info().last_update, head);
    s.run_until(60_000 * MS, "marked copy backfilled", |s| {
        s.pool_clean(1) && !s.nodes[&victim].store.wal_tail_loss.contains(&pg)
    });
    assert!(s.captured.iter().any(|(_, to, msg)| *to == victim
        && matches!(msg, Body::Repl(ReplMsg::Backfill(m)) if m.op == replwire::MOSDPGBackfill::OP_FINISH)));
    assert!(s.captured.iter().any(|(from, _, msg)| *from == victim
        && matches!(msg, Body::Repl(ReplMsg::Backfill(m)) if m.op == replwire::MOSDPGBackfill::OP_FINISH_ACK)));
    s.assert_replicas_equal(1, 0, &model);
}

#[test]
fn legacy_ec_wal_tail_loss_cannot_roll_back_the_healthy_shards() {
    ec_wal_tail_loss_preserves_the_healthy_shards(false);
}

#[test]
fn optimized_ec_wal_tail_loss_cannot_roll_back_the_healthy_shards() {
    ec_wal_tail_loss_preserves_the_healthy_shards(true);
}

fn ec_wal_tail_loss_preserves_the_healthy_shards(optimized: bool) {
    let (k, m, chunk) = (2, 1, 4096);
    let mut s = Sim::new(825);
    for o in 0..3 {
        s.add_osd_cfg(o, |cfg| {
            cfg.ec_enable = ec::EcEnable::All;
            cfg.ec_primary = true;
            if optimized {
                cfg.ec_enable_optimized = ec::EcEnable::All;
                cfg.ec_opt_primary = true;
            }
        });
    }
    s.run_for(50 * MS);
    if optimized {
        s.create_pool_ec_opt(1, k, m, chunk, true, 1);
    } else {
        s.create_pool_ec(1, k, m, chunk, true, 1);
    }
    s.run_until(60_000 * MS, "EC pool clean", |s| s.pool_clean(1));

    let pg = s.lead_spg(1, 0);
    let lead = s.primary_of(pg.pgid);
    let victim = *s
        .acting_of(pg.pgid)
        .iter()
        .rev()
        .find(|o| **o != lead)
        .unwrap();
    let local = s.spg_on(victim, 1, 0);
    let prefix = s.nodes[&victim].store.pgs[&local].clone();
    let data = payload(19, (3 * k * chunk) as usize);
    let tid = s
        .write_ops(
            1,
            0,
            "acked",
            &[EcOp::Touch, EcOp::Write(0, data.clone())],
            Some(data.len() as u64),
        )
        .unwrap();
    s.wait_writes(&[tid], pg);
    s.run_for(100 * MS);
    let healthy: Vec<_> = s
        .acting_of(pg.pgid)
        .into_iter()
        .filter(|&osd| osd != victim)
        .map(|osd| {
            let spg = s.spg_on(osd, 1, 0);
            (osd, spg, s.pg(osd, spg).unwrap().info().last_update)
        })
        .collect();

    s.kill(victim);
    let store = &mut s.nodes.get_mut(&victim).unwrap().store;
    store.pgs.insert(local, prefix);
    store.wal_tail_loss.insert(local);
    s.capture = true;
    s.restart(victim);
    assert!(s.pg(victim, local).unwrap().info().is_incomplete());
    s.run_until(
        60_000 * MS,
        "EC tail backfilled without losing the acked write",
        |s| s.pool_clean(1) && !s.nodes[&victim].store.wal_tail_loss.contains(&local),
    );
    let be = ecback::Backend::from_parts(
        "isa",
        "reed_sol_van",
        (k, m),
        (k * chunk, chunk),
        (0..k + m).collect(),
        true,
    )
    .unwrap();
    assert_ec_shards(&s, &be, &BTreeMap::from([("acked".into(), data)]));
    assert!(!s.pg(victim, local).unwrap().info().is_incomplete());
    assert!(s.captured.iter().any(|(from, _, msg)| *from == victim
        && matches!(msg, Body::Repl(ReplMsg::Backfill(m)) if m.op == replwire::MOSDPGBackfill::OP_FINISH_ACK)));
    for (osd, spg, head) in healthy {
        assert_eq!(s.pg(osd, spg).unwrap().info().last_update, head);
    }
    s.assert_no_roundtrip_mismatch();
}

#[test]
fn size_one_pg_load_keeps_the_replayed_prefix_and_the_pending_incident() {
    use denc::types::Hobject;

    let mut s = cluster(826, &[0], 1, 1, 1, 1);
    let pg = spg(1, 0);
    let model = fill(&mut s, 2, "prefix");
    s.kill(0);
    s.nodes.get_mut(&0).unwrap().store.wal_tail_loss.insert(pg);
    s.restart(0);
    s.run_until(60_000 * MS, "size-one prefix is serving", |s| {
        s.pool_clean(1)
    });
    assert_eq!(s.pg(0, pg).unwrap().info().last_backfill, Hobject::MAX());
    assert!(s.nodes[&0].store.wal_tail_loss.contains(&pg));
    s.assert_replicas_equal(1, 0, &model);
}
