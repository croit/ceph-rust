// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `_numbytes` on the pgmeta object (adr 0781): a `pg_info` written by this build carries the marker, one written
//! before the logical byte counter does not and loads with its stats marked invalid, so the next scrub recounts them.
mod common;
use common::*;
use denc::types::*;
use peering::store::{PgStoreOps, StoreOp, StoreTxn};
use pgwire::PgInfo;
use replwire::pgmeta::{INFO_KEY, NB_COUNTED_KEY, NB_COUNTED_RULE};
use store::obj::{TOp, txn::Bytes as TxnBytes};

/// The pgmeta omap of `s` on `ad`.
fn keys_of(ad: &Ad, s: SpgT) -> std::collections::BTreeMap<Vec<u8>, Vec<u8>> {
    ad.with_store(|st| {
        st.omap_all(&storeadapt::pg_coll(s), &storeadapt::pgmeta(s))
            .unwrap()
    })
}

/// Rewrite the stored `_info` of `s` the way a build before adr 0781 left it: a `num_bytes` that was never counted and
/// no marker. `_info` is written raw because `StoreOp::PutInfo` adds the marker.
fn store_old_build_info(ad: &Ad, s: SpgT, num_bytes: i64) {
    let mut info: PgInfo = ad.load_pg(s).unwrap().info;
    info.stats.stats.sum.num_bytes = num_bytes;
    let blob = denc::to_vec(&info).unwrap();
    let (c, g) = (storeadapt::pg_coll(s), storeadapt::pgmeta(s));
    ad.with_store(|st| {
        let mut t = store::obj::OTxn::new();
        t.push(TOp::OmapSetKeys {
            cid: c,
            oid: g.clone(),
            pairs: vec![(TxnBytes::Owned(INFO_KEY.into()), TxnBytes::Owned(blob))],
        });
        t.push(TOp::OmapRmKeys {
            cid: c,
            oid: g,
            keys: vec![TxnBytes::Owned(NB_COUNTED_KEY.into())],
        });
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    });
}

#[test]
fn an_uncounted_pg_info_loads_with_invalid_stats() {
    let (_disk, ad, _sim) = new_adapter(64, 1, 7);
    let s = spg(1, 0);
    let mut t = StoreTxn::default();
    t.push(StoreOp::CreatePg);
    ad.try_submit(&store::Mounting::for_tests(), s, &t).unwrap();
    // a fresh PG's `num_bytes` is 0, i.e. counted: created with the marker and loading clean
    assert_eq!(
        keys_of(&ad, s).get(NB_COUNTED_KEY.as_bytes()),
        Some(&vec![NB_COUNTED_RULE])
    );
    let fresh = ad.load_pg(s).unwrap();
    assert!(fresh.bytes_counted && !fresh.info.stats.stats_invalid);

    // an old build's state: 8192 for a head and a full-size clone, and no marker
    store_old_build_info(&ad, s, 8192);
    assert!(!keys_of(&ad, s).contains_key(NB_COUNTED_KEY.as_bytes()));
    let old = ad.load_pg(s).unwrap();
    assert!(old.info.stats.stats_invalid, "never counted: invalid");
    assert!(
        old.bytes_counted,
        "flagged once, the next info write carries it"
    );
    assert_eq!(
        old.info.stats.stats.sum.num_bytes, 8192,
        "the stored value is kept until the recount"
    );

    // the flag is persisted with the value and the marker on the next info write: a later load stays clean-flagged
    // (no scrub loop) and carries the marker
    let mut t = StoreTxn::default();
    t.push(StoreOp::PutInfo(Box::new(old.info.clone())));
    ad.try_submit(&store::Mounting::for_tests(), s, &t).unwrap();
    assert_eq!(
        keys_of(&ad, s).get(NB_COUNTED_KEY.as_bytes()),
        Some(&vec![NB_COUNTED_RULE]),
        "every info write carries the marker"
    );
    let reloaded = ad.load_pg(s).unwrap();
    assert!(reloaded.bytes_counted);
    assert_eq!(reloaded.info.stats.stats.sum.num_bytes, 8192);
}
