// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! A bounded deletion step sizes its batch from a cost model with a fixed and a per-object part (adr 0524 am. 6): the
//! fixed part of a step (collection lookups, the listing that finds the batch) is never charged per object, so one
//! expensive step cannot ratchet the batch down to a single object. A deletion txn refused as TooLarge (the shard txn
//! page budget) halves the batch like a NoSpace refusal and doubles back on success.
mod common;
use common::*;
use peering::store::PgStoreOps;
use storeadapt::REMOVE_BATCH;

/// The OSD's bound of one deletion step (`osd/src/xcore.rs` `SLICE_NS`).
const SLICE_NS: u64 = 100_000;

/// Objects the adapter deleted so far.
fn done(ad: &Ad) -> u64 {
    ad.removal_progress().1
}

/// Drive bounded deletion steps: the objects each batch removed (0 = a batch that removed nothing, e.g. the closing
/// txn). A step refused for a cold page or a parked txn made no progress and is retried.
fn drive(ad: &Ad, bound_ns: u64) -> Vec<u64> {
    let mut batches = Vec::new();
    for _ in 0..10_000 {
        let before = done(ad);
        let more = ad.step_removals_bound_sync(bound_ns).unwrap();
        let d = done(ad) - before;
        if d > 0 || !more {
            batches.push(d);
        }
        if !more {
            return batches;
        }
    }
    panic!("the deletion made no progress");
}

/// A step that spends 90 % of its slice before it stages anything still removes objects: the learned fixed cost caps
/// the object part of the batch, it never charges itself per object.
#[test]
fn a_high_fixed_step_cost_does_not_ratchet_the_batch_to_one() {
    let (_disk, ad, _sim) = new_adapter(64, 1, 29);
    let s = spg(1, 0);
    ad.submit_create(s);
    put_objects(&ad, s, 4 * REMOVE_BATCH as u32);
    ad.remove_cost_ns.set(Some((90_000, 10)));
    ad.remove_pg_async(s, false).unwrap();
    let batches = drive(&ad, SLICE_NS);
    let mut want = vec![REMOVE_BATCH as u64; 4];
    want.push(0); // the closing txn
    assert_eq!(batches, want);
    assert!(!ad.list_pgs().contains(&s));
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
}

/// The start batch is the batch the OSD installs from `osd_target_transaction_size` (`StoreAdapter::remove_batch`): a
/// step that spends most of its slice before the first object and almost nothing per object removes the whole start
/// batch, and the closing txn follows with the batch at that size (adr 0524 am. 6, am. 7: the fixed part is never
/// charged per object, and one object per step is never the steady state).
#[test]
fn a_bounded_step_starts_at_the_configured_target_transaction_size() {
    let (_disk, ad, _sim) = new_adapter(64, 1, 37);
    let s = spg(1, 0);
    ad.submit_create(s);
    let target = 12; // what `pg_apply_scrub_cfg` sets from `osd_target_transaction_size`
    ad.remove_batch.set(target);
    put_objects(&ad, s, 3 * target as u32);
    // 90 % of the slice before the first object ("finding the batch"), 10 ns per object
    ad.remove_cost_ns.set(Some((90_000, 10)));
    ad.remove_pg_async(s, false).unwrap();
    assert_eq!(drive(&ad, SLICE_NS), vec![12, 12, 12, 0]);
    assert!(!ad.list_pgs().contains(&s));
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
}

/// A removal txn the shard refuses as TooLarge halves the batch, and the batch doubles back once it fits again.
#[test]
fn a_too_large_removal_txn_halves_the_batch_and_recovers() {
    let (_disk, ad, _sim) = new_adapter(64, 1, 31);
    let s = spg(1, 0);
    ad.submit_create(s);
    put_objects(&ad, s, 8 * REMOVE_BATCH as u32);
    // every removal txn of 20 objects or more does not fit the shard's txn page budget
    ad.remove_toolarge_from.set(20);
    ad.remove_pg_async(s, false).unwrap();
    let mut batches = Vec::new();
    let mut refused = 0;
    for _ in 0..10_000 {
        let before = done(&ad);
        let more = ad.step_removals_bound_sync(u64::MAX).unwrap();
        let d = done(&ad) - before;
        if d > 0 {
            batches.push(d);
            if batches.len() == 2 {
                // the batch fits again: it doubles back on every success
                ad.remove_toolarge_from.set(0);
            }
        } else if more {
            refused += 1;
            assert!(refused < 10, "a refused batch never made progress");
            continue;
        }
        if !more {
            break;
        }
    }
    let mut want = vec![REMOVE_BATCH as u64 / 2, REMOVE_BATCH as u64 / 2];
    while want.iter().sum::<u64>() < 8 * REMOVE_BATCH as u64 {
        want.push(REMOVE_BATCH as u64);
    }
    assert_eq!(batches, want);
    assert!(!ad.list_pgs().contains(&s), "the deletion never finished");
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
}
