// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! A deletion step resumes its listing after the last object of the previous batch (adr 0524 am. 6): every object of a
//! PG is listed once, and the closing txn removes the retained pgmeta / SnapMapper pair and the collections.
mod common;
use common::*;
use denc::types::*;
use peering::store::PgStoreOps;

#[test]
fn a_deletion_lists_each_object_once_and_the_closing_txn_ends_the_pg() {
    const N: u32 = 40;
    let (_disk, ad, _sim) = new_adapter(64, 1, 37);
    let s = spg(1, 0);
    ad.submit_create(s);
    put_objects(&ad, s, N);
    ad.remove_batch.set(1); // one object per step: every step must resume after the previous one
    ad.remove_pg_async(s, false).unwrap();
    let mut batches = Vec::new();
    for _ in 0..10_000 {
        let before = ad.removal_progress().1;
        let more = ad.step_removals_sync().unwrap();
        let d = ad.removal_progress().1 - before;
        if d > 0 || !more {
            batches.push(d);
        }
        if !more {
            break;
        }
    }
    assert_eq!(batches.len(), N as usize + 1, "batches {batches:?}");
    assert!(batches[..N as usize].iter().all(|d| *d == 1), "{batches:?}");
    assert_eq!(batches[N as usize], 0, "the closing txn: {batches:?}");
    // every object listed exactly once, plus the retained pgmeta/SnapMapper pair and the closing confirmation pass
    assert!(
        ad.rm_listed.get() <= u64::from(N) + 8,
        "listed {} objects for {N}",
        ad.rm_listed.get()
    );
    assert!(!ad.list_pgs().contains(&s));
    ad.with_store(|st| assert!(!st.coll_exists(&CollT::Pg(s)).unwrap()));
    assert!(ad.failure().is_none(), "{:?}", ad.failure());
}
