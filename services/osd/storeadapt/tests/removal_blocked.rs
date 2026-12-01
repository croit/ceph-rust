// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! A one-object deletion batch the store refuses as TooLarge cannot be made smaller: the store frees every extent of an
//! object in one txn (`Store::remove_obj`) and has no bounded way to free a fragmented one yet (OQ 283). The PG deletion is
//! then blocked - one loud line - and never fails the core (adr 0524 am. 6). A blocked PG moves behind the other queued
//! removals, and its retry waits for store progress, never a timer (review 9d F2/F3).
mod common;
use common::*;
use denc::types::*;
use peering::PgStoreOps;

#[test]
fn an_irreducible_removal_blocks_with_one_warning_and_never_fails_the_core() {
    let (_disk, ad, _sim) = new_adapter(64, 1, 47);
    let s = spg(1, 0);
    ad.submit_create(s);
    put_objects(&ad, s, 4);
    ad.remove_toolarge_from.set(1); // no removal txn fits, not even the one of a single object
    ad.remove_pg_async(s, false).unwrap();
    // the first refusals halve the batch to one object without a wait; the blocked retry then waits for store progress
    for _ in 0..64 {
        ad.step_removals_sync().unwrap();
        assert!(
            ad.rm_blocked_warned.get() <= 1,
            "the blocked line repeated: {}",
            ad.rm_blocked_warned.get()
        );
        if ad.rm_blocked_warned.get() == 1 {
            break;
        }
    }
    assert_eq!(ad.rm_blocked_warned.get(), 1, "no blocked line");
    // the deletion waits for the store: still queued, no failed core, nothing removed
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
    assert_eq!(ad.pending_removals().unwrap(), vec![s]);
    assert_eq!(ad.removal_progress().1, 0);
}

/// Review 9d F2/F3: a removal blocked on one object does not hold the queue. It moves behind the other queued
/// removals, which keep deleting, while its own retry waits for store progress (no timer).
#[test]
fn a_blocked_removal_does_not_hold_the_queue() {
    let (_disk, ad, _sim) = new_adapter(64, 1, 48);
    let (a, b) = (spg(1, 0), spg(2, 0));
    ad.submit_create(a);
    ad.submit_create(b);
    put_objects(&ad, a, 2);
    put_objects(&ad, b, 2);
    ad.remove_toolarge_from.set(1); // A's deletion cannot be made smaller than one object
    ad.remove_pg_async(a, false).unwrap();
    ad.remove_pg_async(b, false).unwrap();
    // A halves down to one object, is blocked and moves behind B
    for _ in 0..16 {
        ad.step_removals_sync().unwrap();
        if ad.rm_blocked_warned.get() == 1 {
            break;
        }
    }
    assert_eq!(ad.rm_blocked_warned.get(), 1, "no blocked line");
    assert!(
        ad.pending_removals().unwrap().contains(&a),
        "A still waits for store progress"
    );
    // only A's object size blocks: B behind it is deleted while A stays queued
    ad.remove_toolarge_from.set(0);
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while ad.pending_removals().unwrap().contains(&b) {
        assert!(
            std::time::Instant::now() < end,
            "WARNING TIMEOUT removal of B exceeded 10s (pending {:?}, failure {:?})",
            ad.pending_removals().unwrap(),
            ad.failure()
        );
        ad.step_removals_sync().unwrap();
    }
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
    assert!(
        ad.pending_removals().unwrap().contains(&a),
        "the blocked PG is still queued"
    );
    assert!(!ad.list_pgs().contains(&b), "B is gone");
    assert!(
        !ad.with_store(|st| st.list_colls().unwrap().contains(&CollT::Pg(b))),
        "B's collection is gone"
    );
}

/// Review 9d F2/F3 (OQ 283): a removal stalled by TooLarge is not helped by store progress - no write can change the
/// object while its PG is being deleted. It must not be re-planned (listing + staging a txn that can never fit) on
/// every IO completion, while the removal queued behind it still completes.
#[test]
fn a_too_large_stall_is_not_retried_on_store_progress() {
    let (_disk, ad, _sim) = new_adapter(64, 1, 49);
    let (a, b) = (spg(1, 0), spg(2, 0));
    ad.submit_create(a);
    ad.submit_create(b);
    put_objects(&ad, a, 2);
    ad.remove_toolarge_from.set(1); // A's one-object deletion can never fit
    ad.remove_pg_async(a, false).unwrap();
    ad.remove_pg_async(b, false).unwrap(); // B is empty: its closing txn still fits
    // A halves down to one object and stalls behind B; B is removed
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while ad.pending_removals().unwrap().contains(&b) {
        assert!(
            std::time::Instant::now() < end,
            "WARNING TIMEOUT removal of B exceeded 10s (pending {:?}, failure {:?})",
            ad.pending_removals().unwrap(),
            ad.failure()
        );
        ad.step_removals_sync().unwrap();
    }
    assert_eq!(ad.rm_blocked_warned.get(), 1, "one blocked line for A");
    assert!(
        ad.pending_removals().unwrap().contains(&a),
        "A waits for its unremovable object"
    );
    // continuous unrelated store progress: A must not be planned again
    let stuck = ad.rm_steps.get();
    for i in 0..20 {
        ad.submit_create(spg(100 + i, 0));
        ad.step_removals_sync().unwrap();
        assert_eq!(
            ad.rm_steps.get(),
            stuck,
            "the TooLarge removal was re-planned on store progress (pass {i}, failure {:?})",
            ad.failure()
        );
    }
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
    assert_eq!(
        ad.rm_blocked_warned.get(),
        1,
        "still one blocked line for A"
    );
    assert!(
        ad.pending_removals().unwrap().contains(&a),
        "A stays queued"
    );
}
