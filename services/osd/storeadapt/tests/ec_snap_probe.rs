// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! EC snapshot read probes on a tiny tree cache (adr 0756 step 6): the probe of a snapshot READ reads only the head's
//! `snapset`, so an object whose attribute set is larger than the shard's tree cache cannot keep the probe reloading.
//! The loop below is the executor's probe retry: the store's device progresses between polls, and the probe must return
//! within a bounded number of them. A probe that scans the whole attribute map needs one refusal per attribute leaf
//! (one cold page per pass), the snapset alone the pages of the object's name, onode and attribute-tree path.
mod common;
use common::*;
use denc::types::*;
use peering::Pg;
use peering::store::StoreReadError;
use pgwire::{PastIntervals, PgHistory};
use replwire::SnapSet;
use replwire::txn::{Transaction, TxnOp};
use std::sync::Arc;
use store::obj::StoreCfg;

const ME: i32 = 3;
const POOL: u64 = 7;
const SHARD: i8 = 0;

fn ec_map(epoch: u32) -> peering::MapHandle {
    let mut m = peering::synth::SynthMap::new(epoch);
    for o in 0..4 {
        m = m.with_osd(o, 1);
    }
    m = m.with_pool(POOL, 4, 3, 1);
    let p = m.pools.get_mut(&POOL).unwrap();
    p.is_erasure = true;
    p.ec = Some(Arc::new(pgwire::EcPoolInfo {
        supported: true,
        k: 2,
        m: 2,
        stripe_width: 8192,
        chunk_size: 4096,
        plugin: "isa".into(),
        technique: "reed_sol_van".into(),
        sub_chunks: 1,
        chunk_mapping: (0..4).collect(),
        ..Default::default()
    }));
    // this OSD leads the one PG as its shard 0
    m.up_override.insert(PgT::new(POOL, 0), vec![ME, 2, 0, 1]);
    m.into_handle()
}

fn obj(name: &str, snap: SnapId) -> Hobject {
    Hobject::new(name.as_bytes(), snap, 0x11, POOL as i64, b"")
}

/// Write `h` with `data` and `attrs` (one txn, blocking: test setup).
fn put(ad: &Ad, s: SpgT, h: &Hobject, data: &[u8], attrs: &[(Vec<u8>, Vec<u8>)]) {
    let o = Ghobject::new(h.clone(), Ghobject::NO_GEN, s.shard);
    let mut t = Transaction::new();
    let c = t.coll(&CollT::Pg(s));
    let ox = t.obj(&o);
    t.push(c, TxnOp::Touch { oid: ox });
    t.push(
        c,
        TxnOp::Write {
            oid: ox,
            off: 0,
            data: data.into(),
        },
    );
    let oi = oi_bytes(h, Eversion::new(1, 5), data.len() as u64);
    t.push(
        c,
        TxnOp::SetAttr {
            oid: ox,
            name: b"_",
            value: &oi,
        },
    );
    for (n, v) in attrs {
        t.push(
            c,
            TxnOp::SetAttr {
                oid: ox,
                name: n,
                value: v,
            },
        );
    }
    let txn = peering::store::StoreTxn {
        ops: vec![peering::store::StoreOp::ApplyTxn {
            middle: Default::default(),
            data: t.encode_v9().unwrap().into(),
        }],
    };
    ad.try_submit(&store::Mounting::for_tests(), s, &txn)
        .unwrap();
}

#[test]
fn an_ec_snap_probe_converges_with_more_attributes_than_the_cache() {
    // A tree cache of 8 pages: the head's attribute map is 100+ pages (one refusal per page when a probe scans it, 170
    // measured), the snapset read a handful (22 measured).
    let sim = sim_cfg(64, 7);
    let img = fresh_image(&sim, 1, 1024);
    let mut cfg = StoreCfg::default();
    cfg.shard.cache_pages = 8;
    let (disk, ad) = open(&img, &sim, &cfg);
    let s = SpgT {
        pgid: PgT::new(POOL, 0),
        shard: ShardId(SHARD),
    };
    ad.submit_create(s);
    let head = obj("o", SnapId::NOSNAP);
    let clone = obj("o", SnapId(3));
    // 4000 small attributes (800 KiB) against a 64 KiB tree cache
    let attrs: Vec<(Vec<u8>, Vec<u8>)> = (0..4000)
        .map(|i| (format!("x{i:04}").into_bytes(), vec![i as u8; 200]))
        .collect();
    let mut ss = SnapSet {
        seq: 5,
        clones: vec![SnapId(3)],
        ..Default::default()
    };
    ss.clone_size.insert(SnapId(3), 8192);
    put(&ad, s, &head, &[0; 8192], &attrs);
    let mut ss_attrs = attrs.clone();
    ss_attrs.push((b"snapset".to_vec(), denc::to_vec(&ss).unwrap()));
    put(&ad, s, &head, &[0; 8192], &ss_attrs);
    put(&ad, s, &clone, &[7; 8192], &[]);
    ad.with_store(|st| st.checkpoint(&store::Mounting::for_tests()))
        .unwrap();
    drop(ad);
    // a fresh mount whose clean tree pages are dropped: the probe starts cold
    let (_d, ad) = open(&disk.image(), &sim, &cfg);
    ad.with_store(|st| st.drop_caches());

    let mut pg = Pg::create(
        Arc::new(peering::Config::new(ME)),
        s,
        ec_map(5),
        PgHistory::default(),
        PastIntervals::default(),
        0,
    );
    let st = ad.shared();
    let mut refused = 0;
    let r = loop {
        match pg.ec_wait_snap(&head, 3, 0, 8, &ad) {
            Ok(v) => break v,
            Err(StoreReadError::Later) => refused += 1,
            Err(e) => panic!("never damage: {e:?}"),
        }
        assert!(
            refused < 32,
            "the probe did not converge on the snapset: {refused} cold pages (a full attribute scan needs one per page)"
        );
        // the store wake: device completions reaped, the poll evicts the unpinned pages, the clock moves on
        ad.poll_store(&mut Vec::new());
        st.borrow_mut().idle();
    };
    assert!(refused > 0, "the probe met cold pages");
    assert!(r.is_none(), "the snapshot read is ready after the probe");
    assert!(ad.notes.borrow().is_empty(), "a refusal is never damage");
}
