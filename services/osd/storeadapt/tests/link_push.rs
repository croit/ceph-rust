// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Recovery pushes of dedup-linked objects on the real store (doc/spec/dedup-linking.md 8): `build_push` of a linked
//! object reads no data (one sparse hole, the link attr in the attrs, omap as usual) and matches the reference store;
//! the target txn shape of such a push (peering `push_txn`: truncate to the size, zero the hole, attrs) leaves an
//! object without data blocks, with `F_LINK`, of the same size; an unlinked push over a stale linked copy drops the
//! link without an UNREF record. EC shards (adr 0777-ec-dedup-source-linking 6): the link push shape of peering
//! `push_txn_ec` plus its `LinkPunch` leaves a shard object with `F_LINK` and `F_LINKP`, no blocks, the shard size.
mod common;
use common::*;
use denc::types::*;
use opwire::dedup_link::{LINK_ATTR, LinkAttr};
use peering::store::{MemStore, PgStoreOps, StoreOp, StoreTxn};
use replwire::ObjectRecoveryProgress;
use replwire::txn::{Transaction, TxnOp};
use store::obj::dedup::unref_range;

const SIZE: u64 = 3 * 4096 + 100;

fn h(name: &str) -> Hobject {
    Hobject::new(name.as_bytes(), SnapId::NOSNAP, 0x77, 1, b"")
}

fn link() -> Vec<u8> {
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

fn data() -> Vec<u8> {
    (0..SIZE).map(|i| (i % 251) as u8 | 1).collect()
}

fn apply(mem: Option<&mut MemStore>, ad: &Ad, s: SpgT, d: Vec<u8>) {
    let t = StoreTxn {
        ops: vec![StoreOp::ApplyTxn {
            middle: Default::default(),
            data: d.into(),
        }],
    };
    if let Some(m) = mem {
        m.submit(s, &t);
    }
    ad.try_submit(&store::Mounting::for_tests(), s, &t).unwrap();
}

/// Object `name` with data, oi, two omap keys and (`linked`) the link attr. The data blocks are kept on purpose: a
/// push that read them would carry non-zero bytes.
fn obj_txn(s: SpgT, name: &str, linked: bool) -> Vec<u8> {
    let mut t = Transaction::new();
    let cx = t.coll(&CollT::Pg(s));
    let o = t.obj(&Ghobject::new(h(name), Ghobject::NO_GEN, s.shard));
    let oi = oi_bytes(&h(name), Eversion::new(1, 5), SIZE);
    let (d, l) = (data(), link());
    t.push(cx, TxnOp::Touch { oid: o });
    t.push(
        cx,
        TxnOp::Write {
            oid: o,
            off: 0,
            data: replwire::Data::new(&d),
        },
    );
    t.push(
        cx,
        TxnOp::SetAttr {
            oid: o,
            name: b"_",
            value: &oi,
        },
    );
    if linked {
        t.push(
            cx,
            TxnOp::SetAttr {
                oid: o,
                name: LINK_ATTR,
                value: &l,
            },
        );
    }
    t.push(
        cx,
        TxnOp::OmapSetKeys {
            oid: o,
            pairs: [(&b"k1"[..], &b"v1"[..]), (b"k2", b"v2")]
                .into_iter()
                .collect(),
        },
    );
    t.encode_v9().unwrap()
}

fn pg(seed: u64) -> (store::dev::SimDisk, Ad, MemStore, SpgT) {
    let (disk, ad, _) = new_adapter(64, 1, seed);
    let s = spg(1, 0);
    let mut mem = MemStore::new();
    mem.submit(
        s,
        &StoreTxn {
            ops: vec![StoreOp::CreatePg],
        },
    );
    ad.submit_create(s);
    (disk, ad, mem, s)
}

/// `(linked, allocated bytes, size, link attr)` of `name` on the real store.
fn on_disk(ad: &Ad, s: SpgT, name: &str) -> (bool, u64, u64, Option<Vec<u8>>) {
    let (c, g) = (
        CollT::Pg(s),
        Ghobject::new(h(name), Ghobject::NO_GEN, s.shard),
    );
    ad.with_store(|st| {
        let linked = st.is_linked(&c, &g).unwrap().unwrap();
        let span = st.span_stats(&c, &g, 0, 1 << 20).unwrap().unwrap();
        let size = st.stat(&c, &g).unwrap().unwrap().size;
        let attr = st.getattr(&c, &g, LINK_ATTR).unwrap();
        (linked, span.allocated, size, attr)
    })
}

fn unrefs(ad: &Ad) -> usize {
    let (a, b) = unref_range();
    ad.with_store(|st| st.dedup_scan(&a, &b, 1000, false))
        .unwrap()
        .len()
}

#[test]
fn a_linked_object_is_pushed_without_reading_its_data() {
    let (_d, ad, mut mem, s) = pg(41);
    apply(Some(&mut mem), &ad, s, obj_txn(s, "l", true));
    let ri = ad.recovery_info_checked(s, &h("l")).unwrap();
    assert_eq!(ri, mem.recovery_info_checked(s, &h("l")).unwrap());
    for (budget, omapn) in [(1 << 20, 100), (100, 1)] {
        let mut p = ObjectRecoveryProgress::default();
        let mut n = 0;
        loop {
            let op = ad.build_push(s, &ri, &p, budget, omapn).unwrap();
            assert_eq!(op, mem.build_push(s, &ri, &p, budget, omapn).unwrap());
            assert!(op.data.is_empty() && op.data_included.is_empty(), "{op:?}");
            assert_eq!(op.after_progress.data_recovered_to, SIZE);
            assert!(op.after_progress.data_complete);
            if p.first {
                assert_eq!(op.attrset.get(LINK_ATTR), Some(&link()));
                assert!(op.attrset.contains_key(&b"_"[..]));
            }
            n += op.omap_entries.len();
            p = op.after_progress.clone();
            if p.is_complete() {
                break;
            }
        }
        assert_eq!(n, 2, "omap travels as usual");
    }
    // a plain object still carries its data
    apply(Some(&mut mem), &ad, s, obj_txn(s, "p", false));
    let ri = ad.recovery_info_checked(s, &h("p")).unwrap();
    let op = ad
        .build_push(s, &ri, &ObjectRecoveryProgress::default(), 1 << 20, 100)
        .unwrap();
    assert_eq!(&op.data[..], &data()[..]);
}

/// The txn peering's `push_txn` builds for a complete one-chunk push onto an existing object: attrs replaced, omap
/// cleared, truncated to the size, the hole zeroed (`linked`) or the data written, omap and attrs set.
fn push_apply_txn(s: SpgT, name: &str, linked: bool) -> Vec<u8> {
    let mut t = Transaction::new();
    let cx = t.coll(&CollT::Pg(s));
    let o = t.obj(&Ghobject::new(h(name), Ghobject::NO_GEN, s.shard));
    let oi = oi_bytes(&h(name), Eversion::new(1, 9), SIZE);
    let (d, l) = (data(), link());
    t.push(cx, TxnOp::RmAttrs { oid: o });
    t.push(cx, TxnOp::OmapClear { oid: o });
    t.push(cx, TxnOp::Truncate { oid: o, size: SIZE });
    if linked {
        t.push(
            cx,
            TxnOp::Zero {
                oid: o,
                off: 0,
                len: SIZE,
            },
        );
    } else {
        t.push(
            cx,
            TxnOp::Write {
                oid: o,
                off: 0,
                data: replwire::Data::new(&d),
            },
        );
    }
    t.push(
        cx,
        TxnOp::OmapSetKeys {
            oid: o,
            pairs: [(&b"k1"[..], &b"v1"[..])].into_iter().collect(),
        },
    );
    let mut attrs: Vec<(&[u8], &[u8])> = vec![(b"_", &oi)];
    if linked {
        attrs.push((LINK_ATTR, &l));
    }
    t.push(cx, TxnOp::SetAttrs { oid: o, attrs });
    t.encode_v9().unwrap()
}

#[test]
fn a_linked_push_leaves_no_data_blocks_and_an_unlinked_one_drops_a_stale_link() {
    let (_d, ad, _mem, s) = pg(42);
    // stale plain copy, then the linked object pushed over it: no data blocks, F_LINK, same size
    apply(None, &ad, s, obj_txn(s, "a", false));
    assert!(on_disk(&ad, s, "a").1 > 0);
    apply(None, &ad, s, push_apply_txn(s, "a", true));
    assert_eq!(on_disk(&ad, s, "a"), (true, 0, SIZE, Some(link())));
    // stale linked copy, then an unlinked (promoted) object pushed over it: the link is gone, no UNREF record
    apply(None, &ad, s, obj_txn(s, "b", true));
    apply(None, &ad, s, push_apply_txn(s, "b", false));
    let (linked, alloc, size, attr) = on_disk(&ad, s, "b");
    assert_eq!((linked, size, attr), (false, SIZE, None));
    assert!(alloc >= SIZE);
    assert_eq!(unrefs(&ad), 0, "pushes queue no UNREF");
}

/// The txn peering's `push_txn_ec` builds for a complete one-chunk EC push (optimized pool, shard `s.shard`): the
/// object recreated, `data` written at 0, attrs set, the file truncated to the shard size `ss`.
fn ec_push_apply_txn(
    s: SpgT,
    name: &str,
    data: &[u8],
    attrs: &[(&[u8], &[u8])],
    ss: u64,
) -> Vec<u8> {
    let mut t = Transaction::new();
    let cx = t.coll(&CollT::Pg(s));
    let o = t.obj(&Ghobject::new(h(name), Ghobject::NO_GEN, s.shard));
    t.push(cx, TxnOp::Remove { oid: o });
    t.push(cx, TxnOp::Touch { oid: o });
    if !data.is_empty() {
        t.push(
            cx,
            TxnOp::Write {
                oid: o,
                off: 0,
                data: replwire::Data::new(data),
            },
        );
    }
    t.push(
        cx,
        TxnOp::SetAttrs {
            oid: o,
            attrs: attrs.to_vec(),
        },
    );
    t.push(cx, TxnOp::Truncate { oid: o, size: ss });
    t.encode_v9().unwrap()
}

#[test]
fn an_ec_link_push_leaves_a_punched_shard_and_an_unlinked_one_drops_the_link() {
    let (_disk, ad, _) = new_adapter(64, 1, 43);
    let s = SpgT {
        pgid: PgT::new(2, 0),
        shard: ShardId(1),
    };
    ad.submit_create(s);
    let ss = 2 * 4096 + 100;
    let oi = oi_bytes(&h("l"), Eversion::new(1, 9), SIZE);
    let (d, l) = (data(), link());
    let shard_data = &d[..ss as usize];
    // stale plain shard with blocks, then the link pushed over it (nonprimary shard: `_` and `dedup_link`)
    apply(
        None,
        &ad,
        s,
        ec_push_apply_txn(s, "l", shard_data, &[(b"_", &oi)], ss),
    );
    assert!(on_disk(&ad, s, "l").1 > 0);
    let t = StoreTxn {
        ops: vec![
            StoreOp::ApplyTxn {
                middle: Default::default(),
                data: ec_push_apply_txn(s, "l", &[], &[(b"_", &oi), (LINK_ATTR, &l)], ss).into(),
            },
            StoreOp::LinkPunch(h("l")),
        ],
    };
    ad.try_submit(&store::Mounting::for_tests(), s, &t).unwrap();
    assert_eq!(on_disk(&ad, s, "l"), (true, 0, ss, Some(l.clone())));
    assert_eq!(
        (ad.link_bytes(s), ad.link_objs(s)),
        (ss, 1),
        "F_LINK and F_LINKP"
    );
    // the promoted object pushed over the linked shard: data back, link and F_LINKP gone, no UNREF record
    apply(
        None,
        &ad,
        s,
        ec_push_apply_txn(s, "l", shard_data, &[(b"_", &oi)], ss),
    );
    let (linked, alloc, size, attr) = on_disk(&ad, s, "l");
    assert_eq!((linked, size, attr), (false, ss, None));
    assert!(alloc >= ss);
    assert_eq!((ad.link_bytes(s), ad.link_objs(s)), (0, 0));
    assert_eq!(unrefs(&ad), 0, "pushes queue no UNREF");
}

/// A link whose omap needs several chunks (peering `push_txn` / `push_txn_ec`): the first chunk builds a temp object
/// with the link attr, the next ones add omap keys, the completing chunk renames the temp over the object, and the
/// receiver punches the renamed object (`LinkPunch`, queued with the completing chunk only). Real store: the result
/// holds `F_LINK` and `F_LINKP` (counted in the link bytes), no data blocks, the whole omap; no fsck complaint.
#[test]
fn a_multi_chunk_link_push_ends_punched_on_the_real_store() {
    let (_d, ad, _mem, s) = pg(44);
    let oi = oi_bytes(&h("l"), Eversion::new(1, 9), SIZE);
    let l = link();
    let ghost = |name: &str| Ghobject::new(h(name), Ghobject::NO_GEN, s.shard);
    let chunk = |i: usize, first: bool, last: bool| {
        let mut t = Transaction::new();
        let cx = t.coll(&CollT::Pg(s));
        let tmp = t.obj(&ghost("l_tmp"));
        if first {
            t.push(cx, TxnOp::Remove { oid: tmp });
            t.push(cx, TxnOp::Touch { oid: tmp });
            t.push(
                cx,
                TxnOp::Truncate {
                    oid: tmp,
                    size: SIZE,
                },
            );
            t.push(
                cx,
                TxnOp::SetAttrs {
                    oid: tmp,
                    attrs: vec![(b"_", &oi), (LINK_ATTR, &l)],
                },
            );
        }
        let (k, v) = (format!("k{i}"), vec![i as u8; 8]);
        t.push(
            cx,
            TxnOp::OmapSetKeys {
                oid: tmp,
                pairs: [(k.as_bytes(), v.as_slice())].into_iter().collect(),
            },
        );
        if last {
            let fin = t.obj(&ghost("l"));
            t.push(cx, TxnOp::Remove { oid: fin });
            t.push(
                cx,
                TxnOp::CollMoveRename {
                    oid: tmp,
                    dest_cid: cx,
                    dest_oid: fin,
                },
            );
        }
        t.encode_v9().unwrap()
    };
    // a stale plain copy with blocks is replaced
    apply(None, &ad, s, obj_txn(s, "l", false));
    assert!(on_disk(&ad, s, "l").1 > 0);
    let n = 4;
    for i in 0..n {
        let mut ops = vec![StoreOp::ApplyTxn {
            middle: Default::default(),
            data: chunk(i, i == 0, i + 1 == n).into(),
        }];
        if i + 1 == n {
            ops.push(StoreOp::LinkPunch(h("l")));
        }
        ad.try_submit(&store::Mounting::for_tests(), s, &StoreTxn { ops })
            .unwrap();
    }
    assert_eq!(on_disk(&ad, s, "l"), (true, 0, SIZE, Some(l.clone())));
    assert_eq!(
        (ad.link_bytes(s), ad.link_objs(s)),
        (SIZE, 1),
        "F_LINK and F_LINKP"
    );
    let omap = ad.with_store(|st| st.omap_all(&CollT::Pg(s), &ghost("l")).unwrap());
    assert_eq!(omap.len(), n);
    assert_eq!(unrefs(&ad), 0);
}
