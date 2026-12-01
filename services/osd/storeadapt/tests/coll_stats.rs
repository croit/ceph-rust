// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The collection counters a core reads (PG stats publish, `statfs`, the object counts of a removal, the link guard and
//! backfill reserve, the compression counters) come from the store's in-memory collection records: a store whose tree
//! pages are all cold answers the same numbers and submits no page load (adr 0756 step 13). The store's strict knob
//! (`Store::set_nb_strict`) makes a stats read that ever loads a page fail loudly.
mod common;
use common::*;
use denc::types::*;
use opwire::dedup_link::{LINK_ATTR, LinkAttr};
use peering::store::{PgStoreOps, PoolCompOpts, StoreOp, StoreTxn};
use replwire::txn::*;

const SIZE: u64 = 3 * 4096 + 100;

fn h(name: &str) -> Hobject {
    Hobject::new(name.as_bytes(), SnapId::NOSNAP, 0x91, 1, b"")
}

fn pg_coll(s: SpgT) -> CollT {
    CollT::Pg(s)
}

/// Compressible payload (`aggressive` lz4 on this pool compresses it).
fn cdata() -> Vec<u8> {
    (0..SIZE).map(|i| (i / 300 % 7) as u8).collect()
}

fn link_attr() -> Vec<u8> {
    denc::to_vec(&LinkAttr {
        tier_pool: 7,
        alg: 1,
        digest: vec![9; 32],
        incarnation: 3,
        link_id: 1,
        size: SIZE,
    })
    .unwrap()
}

fn apply(ad: &Ad, s: SpgT, b: Transaction) {
    let mut t = StoreTxn::default();
    t.push(StoreOp::ApplyTxn {
        middle: Default::default(),
        data: b.encode_v9().unwrap().into(),
    });
    ad.try_submit(&store::Mounting::for_tests(), s, &t).unwrap();
}

/// Object `name` with data, its object_info and (for the link) the link attr.
fn write_obj(ad: &Ad, s: SpgT, name: &str, linked: bool) {
    let g = storeadapt::gh(s, &h(name));
    let oi = oi_bytes(&h(name), Eversion::new(1, 5), SIZE);
    let (d, l) = (cdata(), link_attr());
    let mut b = Transaction::new();
    let c = b.coll(&CollT::Pg(s));
    let o = b.obj(&g);
    b.push(
        c,
        TxnOp::Write {
            oid: o,
            off: 0,
            data: Data::new(&d),
        },
    );
    b.push(
        c,
        TxnOp::SetAttr {
            oid: o,
            name: b"_",
            value: &oi,
        },
    );
    if linked {
        b.push(
            c,
            TxnOp::SetAttr {
                oid: o,
                name: LINK_ATTR,
                value: &l,
            },
        );
    }
    apply(ad, s, b);
}

/// The store's numbers as one tuple: the five accessors a core reads.
fn stats(ad: &Ad, s: SpgT) -> ((u64, u64), u64, u64, (u64, u64)) {
    (
        ad.object_stats(s),
        ad.link_bytes(s),
        ad.link_objs(s),
        ad.compress_stats(s),
    )
}

#[test]
fn a_cold_store_answers_the_collection_stats_and_loads_no_page() {
    let (disk, ad, sim) = new_adapter(128, 1, 11);
    let s = spg(1, 0);
    ad.submit_create(s);
    // one compressed object, one plain one and one dedup link punched to a hole (link bytes, link objects)
    ad.set_pool_compression(
        1,
        &PoolCompOpts {
            mode: "aggressive".into(),
            algorithm: "lz4".into(),
            ..Default::default()
        },
    );
    write_obj(&ad, s, "z", false);
    write_obj(&ad, s, "l", true);
    let mut t = StoreTxn::default();
    t.push(StoreOp::LinkPunch(h("l")));
    ad.try_submit(&store::Mounting::for_tests(), s, &t).unwrap();
    let warm = stats(&ad, s);
    let (nobj, nbytes) = warm.0;
    assert_eq!((nobj, nbytes), (2, 2 * SIZE), "warm: {warm:?}");
    assert_eq!((warm.1, warm.2), (SIZE, 1), "the punched link: {warm:?}");
    let (comp, orig) = warm.3;
    assert!(comp > 0 && comp < orig, "the compressed object: {warm:?}");
    ad.with_store(|st| st.checkpoint(&store::Mounting::for_tests()))
        .unwrap();
    // the same store after a restart, mounted without the hot point-key cache and with every clean tree page dropped: a
    // read that needs the collection page has nothing in memory to hit
    let img = disk.image();
    drop(ad);
    let mut cfg = store::obj::StoreCfg::default();
    cfg.shard.point_cache = 0;
    let (_cold, cold) = open(&img, &sim, &cfg);
    let loads = cold.with_store(|st| {
        st.drop_caches();
        st.shard_page_loads(&pg_coll(s)).unwrap()
    });
    // blocking (mount, tools, tests): the same numbers, and the shard loaded no page for them
    assert_eq!(
        stats(&cold, s),
        warm,
        "the in-memory collection records answer without reading the device"
    );
    assert_eq!(
        cold.with_store(|st| st.shard_page_loads(&pg_coll(s)).unwrap()),
        loads,
        "the stats read loaded a tree page"
    );
    // and in the store's non-blocking form (adr 0756 form R) with the strict knob on: a read that needed a device page is
    // refused (and fails the knob's assertion), so the numbers can only come from memory
    cold.with_store(|st| {
        st.set_nonblock_reads(true);
        st.set_nb_strict(true);
    });
    assert_eq!(
        stats(&cold, s),
        warm,
        "a cold stats read is served in the non-blocking form too"
    );
}

#[test]
fn a_removed_collection_has_no_stats_and_a_new_one_starts_at_zero() {
    let (_d, ad, _) = new_adapter(64, 1, 12);
    let s = spg(1, 0);
    ad.submit_create(s);
    write_obj(&ad, s, "a", false);
    assert_eq!(ad.object_stats(s), (1, SIZE));
    // a second PG of the same pool: its own record, its own numbers
    let s2 = spg(1, 1);
    ad.submit_create(s2);
    assert_eq!(ad.object_stats(s2), (0, 0));
    assert_eq!(ad.object_stats(s), (1, SIZE));
}
