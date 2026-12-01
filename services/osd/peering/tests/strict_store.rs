// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The test store (`MemStore::set_nb_strict`, on for every simulated node) panics on a store read that would wait for
//! the device outside a form R scope (adr 0756 step 9). Every scrub and snap trim read of the PG core is reachable only
//! through [`PgStoreOps::reads_later`], so the simulations of the scrub and snap trim paths (`scrub_primary.rs`,
//! `ec_primary.rs`, `snaptrim.rs`) fail loudly if one of them ever blocks the core again.
mod common;
use common::*;
use denc::types::Hobject;
use peering::{MemStore, PgStoreOps, StoreReadError};

fn strict() -> MemStore {
    let st = MemStore::new();
    st.set_nb_strict(true);
    st
}

#[test]
#[should_panic(expected = "blocking scrub / snap trim store read")]
fn a_scrub_slice_outside_a_form_r_scope_panics() {
    let st = strict();
    let _ = st.build_scrub_map(
        spg(1, 0),
        &Hobject::MIN(),
        &Hobject::MAX(),
        false,
        4,
        u64::MAX,
    );
}

#[test]
#[should_panic(expected = "blocking scrub / snap trim store read")]
fn a_mapper_check_outside_a_form_r_scope_panics() {
    let st = strict();
    let _ = st.snapmap_check(spg(1, 0), &Hobject::MIN(), &Hobject::MAX());
}

#[test]
#[should_panic(expected = "blocking scrub / snap trim store read")]
fn a_trim_rounds_mapper_read_outside_a_form_r_scope_panics() {
    let st = strict();
    let _ = st.snapmap_next(spg(1, 0), 2, 4);
}

#[test]
#[should_panic(expected = "blocking purged-snaps mapper scan")]
fn a_purged_mapper_scan_outside_a_form_r_scope_panics() {
    let st = strict();
    let _ = st.snapmap_scan(spg(1, 0), &[], 4);
}

/// The same reads are served inside the scope, and a cold one refuses ([`StoreReadError::Later`], never damage):
/// the scope is the whole gate, so a scrub or trim read that misses a load is a wait for the PG, not a core stall.
#[test]
fn the_same_reads_run_in_a_form_r_scope_and_refuse_cold() {
    let st = strict();
    let pg = spg(1, 0);
    let all = || (Hobject::MIN(), Hobject::MAX());
    let (lo, hi) = all();
    assert!(
        st.reads_later(0, || st.build_scrub_map(pg, &lo, &hi, false, 4, u64::MAX))
            .is_ok(),
        "the scope is the gate"
    );
    assert!(
        st.reads_later(0, || st.snapmap_check(pg, &lo, &hi)).is_ok(),
        "the scope is the gate"
    );
    assert!(
        st.reads_later(0, || st.snapmap_next(pg, 2, 4)).is_ok(),
        "the scope is the gate"
    );
    assert!(
        st.reads_later(0, || st.snapmap_scan(pg, &[], 4)).is_ok(),
        "the purged-snaps walk's scan runs in the same gate (adr 0756 step 10)"
    );
    // cold: refused, and the refusal is the store's `Later` (no error, no damage, no partial answer)
    st.read_waits.set(u32::MAX);
    assert!(matches!(
        st.reads_later(0, || st.build_scrub_map(pg, &lo, &hi, false, 4, u64::MAX)),
        Err(StoreReadError::Later)
    ));
    assert!(matches!(
        st.reads_later(0, || st.snapmap_check(pg, &lo, &hi)),
        Err(StoreReadError::Later)
    ));
    assert!(matches!(
        st.reads_later(0, || st.snapmap_next(pg, 2, 4)),
        Err(StoreReadError::Later)
    ));
    assert!(matches!(
        st.reads_later(0, || st.snapmap_scan(pg, &[], 4)),
        Err(StoreReadError::Later)
    ));
    // the loads completed: served again under the same gate
    st.read_waits.set(0);
    assert!(
        st.reads_later(0, || st.build_scrub_map(pg, &lo, &hi, false, 4, u64::MAX))
            .is_ok()
    );
    assert!(st.reads_later(0, || st.snapmap_next(pg, 2, 4)).is_ok());
    assert!(st.reads_later(0, || st.snapmap_scan(pg, &[], 4)).is_ok());
}
