// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Snap trimmer: a clone whose own object refuses the step (degraded on a peer, or a failed write of its head still in
//! flight) waits for that object only; the other clones of the same snap are independent (rev6 OPEX-5). A round that
//! starts nothing waits for its blocking event (activation, the store load, recovery progress, the head's drain), never
//! for a retry timer.
mod common;
use common::*;
use denc::types::{Hobject, SnapId};
use opwire::{OsdOp, errno};
use peering::TrimPoll;
use peering::snaps::iv_from_pairs;

fn obj(oid: &str, snap: SnapId) -> Hobject {
    let mut h = Hobject::new(oid.as_bytes(), snap, 0x1234_5678, POOL as i64, b"");
    h.set_key(b"");
    h
}

fn head(oid: &str) -> Hobject {
    obj(oid, SnapId::NOSNAP)
}

/// Write once, then write again under snap 5: the head keeps the second write, clone 5 holds the first.
fn with_clone(pg: &mut TPg, eng: &mut opexec::Engine, oid: &str, tid: u64) {
    for (t, data, snap) in [(tid, &b"AAAA"[..], None), (tid + 1, &b"B"[..], Some(5))] {
        let mut op = mkop(oid.as_bytes(), vec![OsdOp::write(0, data.to_vec())]);
        if let Some(s) = snap {
            op.snap_seq = s;
            op.snaps = vec![s].into();
        }
        let mut outs = run(pg, eng, 1, t, client(7), op);
        assert_eq!(reply_of(&mut outs, 1, t).expect("reply").result, 0);
    }
}

#[test]
fn snap_trim_refuses_incomplete_snapset_without_submitting_a_write() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    // Clone 4 shares all its data with clone 8, which shares none with the head.
    for (tid, snaps, write) in [
        (1, &[][..], OsdOp::writefull(b"AAAA".to_vec())),
        (2, &[4][..], OsdOp::setxattr(b"tag", b"value")),
        (3, &[8, 4][..], OsdOp::writefull(b"BBBB".to_vec())),
    ] {
        let mut op = mkop(b"a", vec![write]);
        op.snap_seq = snaps.first().copied().unwrap_or(0);
        op.snaps = snaps.to_vec().into();
        let mut outs = run(&mut pg, &mut eng, 1, tid, client(7), op);
        assert_eq!(reply_of(&mut outs, 1, tid).expect("reply").result, 0);
    }
    let h = head("a");
    let clone = obj("a", SnapId(8));
    let objects = pg.store.objects(pg.spg);
    let attr = b"snapset".as_slice();
    let ss: replwire::SnapSet = denc::from_slice(&objects[&h].xattrs[attr]).unwrap();
    assert_eq!(ss.clones, [SnapId(4), SnapId(8)]);
    assert_eq!(ss.clone_overlap[&SnapId(4)], iv_from_pairs(&[(0, 4)]));
    assert!(ss.clone_overlap[&SnapId(8)].is_empty());
    assert_eq!(ss.clone_snaps[&SnapId(8)], [SnapId(8)]);

    let mut missing_overlap = ss.clone();
    missing_overlap.clone_overlap.remove(&SnapId(8));
    let mut missing_size = ss;
    missing_size.clone_size.remove(&SnapId(4));
    for (field, ss) in [
        ("clone_overlap", missing_overlap),
        ("clone_size", missing_size),
    ] {
        let objects = &mut pg.store.pgs.get_mut(&pg.spg).unwrap().objects;
        objects
            .get_mut(&h)
            .unwrap()
            .xattrs
            .insert(attr.to_vec(), denc::to_vec(&ss).unwrap());
        let before = pg.store.objects(pg.spg);
        let mut eng = engine(&pg);
        pg.removed = iv_from_pairs(&[(8, 1)]);
        pg.trim = Some((8, vec![clone.clone()]));
        let logged = pg.entries.len();
        pg.trim_stops.clear();
        pg.trim_notes.clear();

        eng.trim_kick(&mut pg);

        assert_eq!(
            pg.entries.len(),
            logged,
            "trim submitted with missing {field}"
        );
        assert_eq!(pg.store.objects(pg.spg), before);
        assert_eq!(pg.trim, Some((8, vec![clone.clone()])));
        assert_eq!(pg.trim_done, 0);
        assert_eq!(pg.trim_stops, [true]);
        assert!(
            pg.trim_notes
                .iter()
                .any(|n| n.contains(field) && n.contains("repair needed")),
            "{:?}",
            pg.trim_notes
        );
    }
}

/// Three clones of snap 5: the middle one is refused for its own object only. The later clone is submitted in the same
/// round, the blocked one stays in the mapper (the snap is not declared done) and trims on its next wake.
#[test]
fn snap_trim_skips_blocked_clone_and_resumes() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    for (i, n) in ["a", "b", "c"].iter().enumerate() {
        with_clone(&mut pg, &mut eng, n, 1 + 2 * i as u64);
    }
    let clones: Vec<Hobject> = ["a", "b", "c"].iter().map(|n| obj(n, SnapId(5))).collect();
    for c in &clones {
        assert!(pg.store.objects(pg.spg).contains_key(c), "{c:?}");
    }
    pg.removed = iv_from_pairs(&[(5, 1)]);
    pg.trim = Some((5, clones.clone()));
    pg.trim_max = 3; // all three clones in one round
    // the middle clone's own object is degraded on a peer: its step is refused per object
    pg.degraded.insert(head("b"));
    pg.hold = true;
    let logged = pg.entries.len();
    eng.trim_kick(&mut pg);
    let soids: Vec<Hobject> = pg.entries[logged..]
        .iter()
        .map(|e| e.soid.clone())
        .collect();
    assert_eq!(pg.held_tids().len(), 2, "A and C in one round: {soids:?}");
    assert!(
        soids.contains(&clones[0]) && soids.contains(&clones[2]),
        "{soids:?}"
    );
    assert!(
        !soids.contains(&clones[1]),
        "blocked clone B was submitted: {soids:?}"
    );
    // both steps finish: B stays in the mapper and the snap is not declared done
    for t in pg.held_tids() {
        pg.release(&mut eng, t, 0);
    }
    assert_eq!(pg.trim_done, 0, "snap finished with a clone left");
    assert!(pg.trim.is_some(), "mapper emptied with a clone left");
    assert!(pg.store.objects(pg.spg).contains_key(&clones[1]));
    assert!(!pg.store.objects(pg.spg).contains_key(&clones[0]));
    assert!(!pg.store.objects(pg.spg).contains_key(&clones[2]));
    assert!(
        pg.trim_notes
            .iter()
            .any(|n| n.contains("degraded") && n.contains("b:5")),
        "{:?}",
        pg.trim_notes
    );
    // still blocked: the PG's kick (or any store wake) re-checks the round, nothing is submitted and no note repeats
    let notes = pg.trim_notes.len();
    eng.trim_kick(&mut pg);
    assert_eq!(pg.trim_notes.len(), notes, "the wait was reported twice");
    assert!(pg.held_tids().is_empty());
    // the peer recovers: the next event trims B and the snap completes
    pg.degraded.clear();
    pg.hold = false;
    pg.now += 2 * peering::SEC;
    eng.trim_kick(&mut pg);
    settle(&mut pg, &mut eng);
    assert_eq!(pg.trim_done, 1, "snap not finished");
    assert!(pg.trim.is_none());
    for c in &clones {
        assert!(!pg.store.objects(pg.spg).contains_key(c), "{c:?}");
    }
}

/// One clone of snap 5, snap removed: the trimmer may run.
fn trimming(oid: &str) -> (TPg, opexec::Engine, Hobject) {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    with_clone(&mut pg, &mut eng, oid, 1);
    let clone = obj(oid, SnapId(5));
    pg.removed = iv_from_pairs(&[(5, 1)]);
    pg.trim = Some((5, vec![clone.clone()]));
    (pg, eng, clone)
}

/// The round records its wait, not a retry deadline: neither the clock nor a pass without the event drives it.
fn no_timer_wake(pg: &mut TPg, eng: &mut opexec::Engine, logged: usize) {
    pg.now += peering::SEC;
    let now = pg.now;
    eng.tick(pg, now);
    assert_eq!(pg.entries.len(), logged, "resumed on a timer");
}

/// PG not active: the step is refused PG-wide. Activation (the PG kicks the trimmer) resumes the round, not the clock.
#[test]
fn snap_trim_waits_for_activation_not_a_poll() {
    let (mut pg, mut eng, clone) = trimming("a");
    pg.active = false;
    let logged = pg.entries.len();
    eng.trim_kick(&mut pg);
    assert_eq!(pg.entries.len(), logged, "step submitted while not active");
    assert!(
        pg.trim_notes.iter().any(|n| n.contains("PG not active")),
        "{:?}",
        pg.trim_notes
    );
    // the PG activates: a timer would now let the round run, the clock alone must not
    pg.active = true;
    no_timer_wake(&mut pg, &mut eng, logged);
    // the activation event itself (the PG's kick) resumes the round
    eng.trim_kick(&mut pg);
    settle(&mut pg, &mut eng);
    assert_eq!(pg.trim_done, 1, "snap not finished after activation");
    assert!(!pg.store.objects(pg.spg).contains_key(&clone));
}

/// Store pages loading (`WriteErr::Blocked`): the store wake of the load the refused step waited for resumes the round.
#[test]
fn snap_trim_waits_for_the_store_wake_not_a_poll() {
    let (mut pg, mut eng, clone) = trimming("a");
    pg.check_blocks = 1; // the step's size check finds a metadata page loading
    let logged = pg.entries.len();
    eng.trim_kick(&mut pg);
    assert_eq!(pg.entries.len(), logged, "step submitted while pages load");
    assert!(
        pg.trim_notes
            .iter()
            .any(|n| n.contains("store pages loading")),
        "{:?}",
        pg.trim_notes
    );
    // a pass with no completed store load is not the event
    eng.retry_woken(&mut pg, &peering::wake::WakeSet::default());
    assert_eq!(pg.entries.len(), logged, "resumed without a store wake");
    // the store accepts again: a timer would now let the round run, the clock alone must not
    no_timer_wake(&mut pg, &mut eng, logged);
    // the page load completes
    eng.retry_woken(&mut pg, &peering::wake::WakeSet::ALL);
    settle(&mut pg, &mut eng);
    assert_eq!(pg.trim_done, 1, "snap not finished after the store wake");
    assert!(!pg.store.objects(pg.spg).contains_key(&clone));
}

/// The clone's own object is degraded on a peer: recovery progress (the PG's kick) resumes the round, not the clock.
#[test]
fn snap_trim_waits_for_recovery_not_a_poll() {
    let (mut pg, mut eng, clone) = trimming("a");
    pg.degraded.insert(head("a"));
    let logged = pg.entries.len();
    eng.trim_kick(&mut pg);
    assert_eq!(
        pg.entries.len(),
        logged,
        "step submitted for a degraded object"
    );
    assert!(
        pg.trim_notes.iter().any(|n| n.contains("degraded")),
        "{:?}",
        pg.trim_notes
    );
    // the peer recovered: a timer would now let the round run, the clock alone must not
    pg.degraded.clear();
    no_timer_wake(&mut pg, &mut eng, logged);
    // recovery progress (the PG's kick) resumes the round
    eng.trim_kick(&mut pg);
    settle(&mut pg, &mut eng);
    assert_eq!(pg.trim_done, 1, "snap not finished after recovery");
    assert!(!pg.store.objects(pg.spg).contains_key(&clone));
}

/// A failed write of the head dropped its projected state while a later one is in flight: the round resumes when that
/// head's writes drain (their completion), not on the clock.
#[test]
fn snap_trim_waits_for_the_head_drain_not_a_poll() {
    let (mut pg, mut eng, clone) = trimming("a");
    pg.hold = true; // two writes of the head in flight, completed by hand
    for (tid, data) in [(101u64, &b"B"[..]), (102, &b"C"[..])] {
        let out = run(
            &mut pg,
            &mut eng,
            1,
            tid,
            client(7),
            mkop(b"a", vec![OsdOp::write(0, data.to_vec())]),
        );
        assert!(out.is_empty(), "held write answered");
    }
    let held = pg.held_tids();
    assert_eq!(held.len(), 2, "{held:?}");
    // the first fails: the state it projected never happened, the second is still in flight
    pg.release(&mut eng, held[0], -errno::EIO);
    let logged = pg.entries.len();
    eng.trim_kick(&mut pg);
    assert_eq!(
        pg.entries.len(),
        logged,
        "step planned from a head with writes in flight"
    );
    assert!(
        pg.trim_notes
            .iter()
            .any(|n| n.contains("writes of the head in flight")),
        "{:?}",
        pg.trim_notes
    );
    no_timer_wake(&mut pg, &mut eng, logged);
    // the last write of the head drains: its completion resumes the round
    pg.hold = false;
    let mut out = pg.release(&mut eng, held[1], 0);
    assert_eq!(reply_of(&mut out, 1, 102).expect("W2 reply").result, 0);
    assert_eq!(pg.trim_done, 1, "snap not finished after the head drained");
    assert!(!pg.store.objects(pg.spg).contains_key(&clone));
}

/// adr 0756 am. 10: the round's residency lease must survive the trim-slot reservation wait. A round whose state read
/// was refused starts nothing: it stops the PG trim run and waits for the store wake. Its re-run asks the PG again
/// first (`TrimPoll::Wait`: the run left `Trimming`, the slot is requested anew) and only the grant's kick lets it
/// trim (`Go`). Releasing the lease inside that wait starts every re-run cold: with the store evicting what the
/// refused pass loaded, the round never gets a load further and the trim livelocks.
///
/// The PG side is the real reservation state machine (`TPg::trim_phase`, the phases of `peering::Pg::trim_poll`):
/// `Wait` while the slot is requested, `Go` only after the grant.
#[test]
fn snap_trim_round_keeps_its_lease_across_the_reservation_wait() {
    let (mut pg, mut eng, clone) = trimming("a");
    pg.trim_phase = Some(TrimPhase::Idle);
    pg.cold_attr.set(1); // one cold attribute page of the head / clone state
    pg.evict_unpinned.set(true); // and the store drops what a refused pass loaded unless a lease pins it
    let logged = pg.entries.len();
    // the PG kicks the trimmer: it requests the trim slot and waits, no step may run
    eng.trim_kick(&mut pg);
    assert_eq!(pg.trim_polls, [TrimPoll::Wait]);
    assert_eq!(pg.trim_phase, Some(TrimPhase::WaitResv));
    assert_eq!(
        pg.entries.len(),
        logged,
        "step submitted before the slot was granted"
    );
    // the set grants the slot: the run's first state read is refused, it starts nothing, opens its residency lease and
    // stops the PG trim run for the store wake
    pg.trim_grant();
    eng.trim_kick(&mut pg);
    assert_eq!(pg.trim_polls.last(), Some(&TrimPoll::Go(5)));
    assert_eq!(
        pg.entries.len(),
        logged,
        "step submitted while its state read is cold"
    );
    assert_eq!(
        pg.lease_ids(),
        [1],
        "the refused pass holds the round's lease"
    );
    assert_eq!(
        pg.trim_stops,
        [false],
        "the waiting round stopped the trim run"
    );
    assert_eq!(pg.trim_phase, Some(TrimPhase::Idle));
    // each store wake re-runs the round: it requests the slot again and waits, the lease it opened stays with it
    let mut wakes = 0;
    while pg.trim_done == 0 {
        assert!(wakes < 4, "no trim after {wakes} store wakes");
        eng.retry_woken(&mut pg, &peering::wake::WakeSet::ALL);
        assert_eq!(
            pg.trim_polls.last(),
            Some(&TrimPoll::Wait),
            "the re-run does not wait for the slot"
        );
        assert_eq!(pg.trim_phase, Some(TrimPhase::WaitResv));
        assert_eq!(
            pg.lease_ids(),
            [1],
            "the reservation wait released the lease the re-run needs (wake {wakes})"
        );
        pg.trim_grant();
        eng.trim_kick(&mut pg);
        settle(&mut pg, &mut eng);
        wakes += 1;
    }
    assert_eq!(
        wakes, 2,
        "one unleased load, one in its lease, then the step runs"
    );
    assert!(!pg.store.objects(pg.spg).contains_key(&clone));
    assert!(
        pg.lease_ids().is_empty(),
        "the round kept its lease after its step ran"
    );
    assert_eq!(pg.leases.borrow().released, [1]);
}

/// adr 0756 am. 10: a trim step's object-state read is cold and the store evicts what a refused run loaded unless a
/// residency lease pins it. The round's wait holds one lease, so each wake gets a load further and the snap trims in a
/// bounded number of wakes; unleased the step reloads its state from the start at every wake and never submits.
#[test]
fn snap_trim_step_holds_its_lease_across_eviction_between_wakes() {
    let (mut pg, mut eng, clone) = trimming("a");
    pg.cold_attr.set(1); // one cold attribute page of the head / clone state
    pg.evict_unpinned.set(true);
    let logged = pg.entries.len();
    eng.trim_kick(&mut pg);
    assert_eq!(
        pg.entries.len(),
        logged,
        "step submitted while its state read is cold"
    );
    assert_eq!(
        pg.leases.borrow().open.iter().copied().collect::<Vec<_>>(),
        [1],
        "the waiting round holds one residency lease"
    );
    let mut wakes = 0;
    while pg.trim_done == 0 {
        assert!(wakes < 4, "no trim after {wakes} store wakes");
        eng.retry_woken(&mut pg, &peering::wake::WakeSet::ALL);
        settle(&mut pg, &mut eng);
        wakes += 1;
    }
    assert_eq!(
        wakes, 2,
        "one unleased load, one in its lease, then the step runs"
    );
    assert!(!pg.store.objects(pg.spg).contains_key(&clone));
    assert!(
        pg.leases.borrow().open.is_empty(),
        "the round released its lease when its step ran"
    );
    assert_eq!(pg.leases.borrow().released, [1]);
}
