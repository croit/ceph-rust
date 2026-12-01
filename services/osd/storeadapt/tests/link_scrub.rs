// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Deep scrub of dedup links and masters on the real store (doc/spec/dedup-linking.md 9): a linked object is scrubbed
//! without reading its data (no data digest, no media read; the link attr in the map, omap as usual) like the reference
//! store, collection skips it; a master in a tier pool is checked on its deep read (SHA-256 of the data, or `ecsha256`
//! F with `dedup_ecp`, = the name's digest, `dedup_count` = omap keys), a mismatch flags `read_error` with a cluster
//! log note.
mod common;
use common::*;
use denc::types::*;
use opwire::dedup_link::{
    ATTR_COUNT, ATTR_ECP, ATTR_INC, ATTR_NEXT, ATTR_PEND, KEY_ACTIVE, KEY_PENDING, LINK_ATTR,
    LinkAttr, encode_ids, master_name,
};
use peering::store::{DedupListReq, MemStore, PgStoreOps, StoreOp, StoreTxn, merge_dedup_parts};
use replwire::scrubmsgs::ScrubObject;
use replwire::txn::{Data, Transaction, TxnOp};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};

const SIZE: u64 = 5 * 4096 + 100;

fn h(name: &[u8]) -> Hobject {
    Hobject::new(name, SnapId::NOSNAP, 0x77, 1, b"")
}

fn data(seed: u8) -> Vec<u8> {
    (0..SIZE).map(|i| ((i % 251) as u8 ^ seed) | 1).collect()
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

/// Object `name` with `d`, oi, the system attrs `attrs` and `keys` omap keys (u64 BE link ids). The data blocks of a
/// linked object are kept on purpose: a scrub that read them would digest non-zero bytes.
fn put(
    mem: Option<&mut MemStore>,
    ad: &Ad,
    s: SpgT,
    name: &[u8],
    d: &[u8],
    attrs: &[(&[u8], Vec<u8>)],
    keys: u64,
) {
    let kv: Vec<(u64, u8)> = (1..=keys).map(|k| (k, KEY_ACTIVE)).collect();
    put_keys(mem, ad, s, name, d, attrs, &kv);
}

/// [`put`] with link keys `(id, state)`.
fn put_keys(
    mem: Option<&mut MemStore>,
    ad: &Ad,
    s: SpgT,
    name: &[u8],
    d: &[u8],
    attrs: &[(&[u8], Vec<u8>)],
    keys: &[(u64, u8)],
) {
    let mut t = Transaction::new();
    let cx = t.coll(&CollT::Pg(s));
    let o = t.obj(&Ghobject::new(h(name), Ghobject::NO_GEN, s.shard));
    let oi = oi_bytes(&h(name), Eversion::new(1, 5), d.len() as u64);
    let kv: Vec<([u8; 8], [u8; 1])> = keys.iter().map(|(k, v)| (k.to_be_bytes(), [*v])).collect();
    t.push(cx, TxnOp::Touch { oid: o });
    t.push(
        cx,
        TxnOp::Write {
            oid: o,
            off: 0,
            data: Data::new(d),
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
    for (n, v) in attrs {
        t.push(
            cx,
            TxnOp::SetAttr {
                oid: o,
                name: n,
                value: v,
            },
        );
    }
    t.push(
        cx,
        TxnOp::OmapSetKeys {
            oid: o,
            pairs: kv.iter().map(|(k, v)| (&k[..], &v[..])).collect(),
        },
    );
    let st = StoreTxn {
        ops: vec![StoreOp::ApplyTxn {
            middle: Default::default(),
            data: t.encode_v9().unwrap().into(),
        }],
    };
    if let Some(m) = mem {
        m.submit(s, &st);
    }
    ad.try_submit(&store::Mounting::for_tests(), s, &st)
        .unwrap();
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

fn step(ad: &Ad) {
    let mut done = Vec::new();
    ad.poll_store(&mut done);
    ad.with_store(|st| st.idle());
}

/// Whole deep scrub map of the PG and the notes of its slices.
fn deep_scrub(ad: &Ad, s: SpgT) -> (BTreeMap<Hobject, ScrubObject>, Vec<String>) {
    let (objects, notes, _) = deep_scrub_evidence(ad, s);
    (objects, notes)
}

fn deep_scrub_evidence(
    ad: &Ad,
    s: SpgT,
) -> (
    BTreeMap<Hobject, ScrubObject>,
    Vec<String>,
    BTreeSet<Hobject>,
) {
    let (mut objs, mut notes) = (BTreeMap::new(), Vec::new());
    let mut evidence = BTreeSet::new();
    let mut start = Hobject::MIN();
    for _ in 0..10_000 {
        step(ad);
        // refused for store loads (form R): the same slice runs again after the store moved
        let Ok(p) = ad.scrub_slice(s, &start, &Hobject::MAX(), true, 64, 1 << 20) else {
            continue;
        };
        assert!(p.error.is_none(), "{:?}", p.error);
        evidence.extend(p.dedup_mismatches);
        objs.extend(p.objects);
        notes.extend(p.notes);
        match p.next {
            Some(n) => start = n,
            None => {
                ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
                    .unwrap();
                return (objs, notes, evidence);
            }
        }
    }
    panic!("scrub did not finish");
}

/// The media blocks the next deep scrub reads.
fn scrub_reads(
    disk: &store::dev::SimDisk,
    ad: &Ad,
    s: SpgT,
) -> (u64, BTreeMap<Hobject, ScrubObject>) {
    let before = disk.stats().read_lbas;
    let (m, _) = deep_scrub(ad, s);
    (disk.stats().read_lbas - before, m)
}

#[test]
fn a_linked_object_is_scrubbed_without_its_data() {
    let (disk, ad, mut mem, s) = pg(51);
    put(
        Some(&mut mem),
        &ad,
        s,
        b"l",
        &data(0),
        &[(LINK_ATTR, link())],
        2,
    );
    let (reads_l, m) = scrub_reads(&disk, &ad, s);
    let o = &m[&h(b"l")];
    assert!(!o.digest_present && !o.read_error, "{o:?}");
    assert_eq!(o.size, SIZE);
    assert_eq!(
        o.attrs.get(LINK_ATTR),
        Some(&link()),
        "link attr in the map"
    );
    assert!(o.omap_digest_present);
    assert_eq!(o.object_omap_keys, 2);
    // the reference store builds the same map
    let r = mem.scrub_part(s, &Hobject::MIN(), &Hobject::MAX(), true, 64, 1 << 20);
    assert_eq!(&r.objects[&h(b"l")], o);
    // a plain object of the same shape is read (its data blocks); the link was not
    put(Some(&mut mem), &ad, s, b"p", &data(0), &[], 2);
    let (reads_lp, m) = scrub_reads(&disk, &ad, s);
    let p = &m[&h(b"p")];
    assert!(p.digest_present);
    assert_eq!(p.digest, crc::crc32c(0xFFFF_FFFF, &data(0)));
    assert!(
        reads_lp >= reads_l + SIZE.div_ceil(4096),
        "link read no data: {reads_l} vs {reads_lp}"
    );
}

/// Optimized-EC deep scrub map of the whole shard.
fn deep_scrub_ec(ad: &Ad, s: SpgT) -> BTreeMap<Hobject, ScrubObject> {
    let (mut objs, mut start) = (BTreeMap::new(), Hobject::MIN());
    for _ in 0..10_000 {
        step(ad);
        let p = ad
            .build_scrub_map_ec(
                s,
                &start,
                &Hobject::MAX(),
                true,
                64,
                1 << 20,
                replwire::ecscrub::EcScrubMode::Optimized,
                4096,
            )
            .expect("scrub chunk");
        assert!(p.error.is_none(), "{:?}", p.error);
        objs.extend(p.objects);
        match p.next {
            Some(n) => start = n,
            None => return objs,
        }
    }
    panic!("scrub did not finish");
}

/// A shard object with `dedup_link` is a link on EC too (adr 0777-ec-dedup-source-linking 7): no media read and no data
/// digest (`ec_deep_finish` keeps it absent), the link attr and the omap digest in the map; an unlinked shard of the
/// same shape is read and digested.
#[test]
fn a_linked_ec_shard_is_scrubbed_without_its_data() {
    let (disk, ad, _mem, _) = pg(53);
    let s = SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId(1),
    };
    ad.submit_create(s);
    put(None, &ad, s, b"l", &data(0), &[(LINK_ATTR, link())], 2);
    let before = disk.stats().read_lbas;
    let m = deep_scrub_ec(&ad, s);
    let reads_l = disk.stats().read_lbas - before;
    let o = &m[&h(b"l")];
    assert!(!o.digest_present && !o.read_error, "{o:?}");
    assert!(!o.ec_hash_mismatch && !o.ec_size_mismatch);
    assert_eq!(o.attrs.get(LINK_ATTR), Some(&link()));
    assert!(o.omap_digest_present);
    assert_eq!(o.object_omap_keys, 2);
    put(None, &ad, s, b"p", &data(0), &[], 2);
    let before = disk.stats().read_lbas;
    let m = deep_scrub_ec(&ad, s);
    let reads_lp = disk.stats().read_lbas - before;
    let p = &m[&h(b"p")];
    assert!(p.digest_present);
    assert_eq!(p.digest, crc::crc32c(0xFFFF_FFFF, &data(0)));
    assert!(
        reads_lp >= reads_l + SIZE.div_ceil(4096),
        "link read no data: {reads_l} vs {reads_lp}"
    );
}

/// Every collection record of pool 1.
fn records(ad: &Ad) -> usize {
    let mut n = 0;
    for shard in 0..32 {
        let r = DedupListReq {
            primary_pgs: vec![true].into(),
            pool: 1,
            shard,
            shard_bits: 5,
            after: Vec::new(),
            max: 1000,
            retrieve_after_ns: 0,
            remove_before_ns: 0,
            max_duration_s: 0.0,
            max_examined: 0,
        };
        let part = ad.dedup_list(&r).unwrap().unwrap();
        n += merge_dedup_parts(vec![part], 1000).0.len();
    }
    n
}

#[test]
fn collection_skips_links() {
    let (_d, ad, _mem, s) = pg(52);
    ad.set_pool_reformat(1, "collect_csum");
    ad.scrub_role(s, true);
    put(None, &ad, s, b"l", &data(1), &[(LINK_ATTR, link())], 0);
    put(None, &ad, s, b"p", &data(2), &[], 0);
    deep_scrub(&ad, s);
    assert_eq!(records(&ad), 1, "only the plain object is recorded");
}

fn master(d: &[u8]) -> Vec<u8> {
    master_name(1, &sha2::Sha256::digest(d)).unwrap()
}

fn master_attrs(count: u64) -> Vec<(&'static [u8], Vec<u8>)> {
    vec![
        (ATTR_INC, 9u64.to_le_bytes().to_vec()),
        (ATTR_COUNT, count.to_le_bytes().to_vec()),
        (ATTR_NEXT, (count + 1).to_le_bytes().to_vec()),
    ]
}

#[test]
fn masters_are_checked_on_deep_scrub() {
    let (_d, ad, _mem, s) = pg(53);
    ad.set_dedup_tiers(BTreeSet::from([1]));
    let good = master(&data(3));
    put(None, &ad, s, &good, &data(3), &master_attrs(2), 2);
    // data that does not hash to the name
    let bad_data = master(&data(4));
    put(None, &ad, s, &bad_data, &data(8), &master_attrs(1), 1);
    // count != keys
    let bad_count = master(&data(6));
    put(None, &ad, s, &bad_count, &data(6), &master_attrs(3), 2);
    // a master attr on a name that is no master name
    put(None, &ad, s, b"plain", &data(7), &master_attrs(0), 0);
    let (m, notes, evidence) = deep_scrub_evidence(&ad, s);
    let g = &m[&h(&good)];
    assert!(!g.read_error && g.digest_present, "{g:?}");
    assert_eq!(
        g.attrs.get(ATTR_COUNT),
        Some(&2u64.to_le_bytes().to_vec()),
        "master attrs in the map"
    );
    for (n, what) in [
        (&bad_data, "data hash"),
        (&bad_count, "dedup_count 3 != 2"),
        (&b"plain".to_vec(), "not a master name"),
    ] {
        assert!(
            m[&h(n)].read_error,
            "{} {notes:?} {:?}",
            String::from_utf8_lossy(n),
            m[&h(n)]
        );
        let name = String::from_utf8_lossy(n).into_owned();
        assert!(
            notes
                .iter()
                .any(|x| x.contains(&name) && x.contains(what) && x.contains("pool 1")),
            "{name}: {notes:?}"
        );
    }
    assert_eq!(notes.len(), 3, "{notes:?}");
    assert_eq!(evidence, BTreeSet::from([h(&bad_data)]));
    // not a tier pool: no master check
    ad.set_dedup_tiers(BTreeSet::new());
    let (m, notes) = deep_scrub(&ad, s);
    assert!(notes.is_empty() && m.values().all(|o| !o.read_error));
}

#[test]
fn ecsha256_masters_are_checked_with_their_ec_geometry() {
    let (_d, ad, _mem, s) = pg(55);
    ad.set_dedup_tiers(BTreeSet::from([1]));
    let ef = |d: &[u8], k: u32, c: u32| {
        let mut f = peering::ecfp::LogicalFp::new(k, c, d.len() as u64).unwrap();
        f.update(d);
        master_name(2, &f.finish()).unwrap()
    };
    let with_ecp = |k: u32, c: u32| {
        let mut a = master_attrs(1);
        a.push((ATTR_ECP, denc::dedup::encode_ecp(k, c)));
        a
    };
    // F of the data with the stored geometry: clean
    let good = ef(&data(1), 4, 4096);
    put(None, &ad, s, &good, &data(1), &with_ecp(4, 4096), 1);
    // the name's F was taken with another geometry than the stored one: a data mismatch
    let other = ef(&data(2), 2, 4096);
    put(None, &ad, s, &other, &data(2), &with_ecp(4, 4096), 1);
    // no geometry: reported, no data evidence
    let none = ef(&data(3), 4, 4096);
    put(None, &ad, s, &none, &data(3), &master_attrs(1), 1);
    let (m, notes, evidence) = deep_scrub_evidence(&ad, s);
    assert!(!m[&h(&good)].read_error, "{notes:?}");
    assert_eq!(
        m[&h(&good)].attrs.get(ATTR_ECP),
        Some(&denc::dedup::encode_ecp(4, 4096)),
        "dedup_ecp is scrub-visible"
    );
    assert!(m[&h(&other)].read_error && m[&h(&none)].read_error);
    let note = |n: &[u8], what: &str| {
        let name = String::from_utf8_lossy(n).into_owned();
        notes.iter().any(|x| x.contains(&name) && x.contains(what))
    };
    assert!(note(&other, "data hash"), "{notes:?}");
    assert!(note(&none, "dedup_ecp missing"), "{notes:?}");
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert_eq!(evidence, BTreeSet::from([h(&other)]));
}

#[test]
fn master_pending_list_and_next_id_are_checked_on_deep_scrub() {
    let (_d, ad, _mem, s) = pg(54);
    ad.set_dedup_tiers(BTreeSet::from([1]));
    let attrs = |count: u64, next: u64, pend: &[u64]| {
        let mut a: Vec<(&'static [u8], Vec<u8>)> = vec![
            (ATTR_INC, 9u64.to_le_bytes().to_vec()),
            (ATTR_COUNT, count.to_le_bytes().to_vec()),
            (ATTR_NEXT, next.to_le_bytes().to_vec()),
        ];
        if !pend.is_empty() {
            a.push((ATTR_PEND, encode_ids(pend)));
        }
        a
    };
    let keys = [(1, KEY_ACTIVE), (2, KEY_PENDING), (4, KEY_PENDING)];
    let mut names = Vec::new();
    for (i, (a, what)) in [
        (attrs(3, 5, &[2, 4]), None),
        (
            attrs(3, 5, &[2]),
            Some("dedup_pend lists 1 ids, 2 pending keys"),
        ),
        (
            attrs(3, 5, &[2, 3]),
            Some("pending key 4 not in dedup_pend"),
        ),
        (attrs(3, 5, &[]), Some("pending key 2 not in dedup_pend")),
        (attrs(3, 4, &[2, 4]), Some("link id 4 >= dedup_next 4")),
    ]
    .into_iter()
    .enumerate()
    {
        let d = data(40 + 2 * i as u8);
        let n = master(&d);
        put_keys(None, &ad, s, &n, &d, &a, &keys);
        names.push((n, what));
    }
    // a pending list naming an active key
    let d = data(60);
    let n = master(&d);
    put_keys(
        None,
        &ad,
        s,
        &n,
        &d,
        &attrs(2, 3, &[1]),
        &[(1, KEY_ACTIVE), (2, KEY_ACTIVE)],
    );
    names.push((n, Some("dedup_pend lists 1 ids, 0 pending keys")));
    let (m, notes) = deep_scrub(&ad, s);
    for (n, what) in &names {
        let name = String::from_utf8_lossy(n).into_owned();
        match what {
            None => assert!(!m[&h(n)].read_error, "{name}: {notes:?}"),
            Some(w) => {
                assert!(m[&h(n)].read_error, "{name}: {notes:?}");
                assert!(
                    notes.iter().any(|x| x.contains(&name) && x.contains(w)),
                    "{name} {w}: {notes:?}"
                );
            }
        }
    }
    assert_eq!(notes.len(), names.len() - 1, "{notes:?}");
}

/// The system mark is part of the ordinary object attrs and WAL replay, not volatile scrub state.
#[test]
fn quarantined_master_remains_an_error_after_remount() {
    let (disk, ad, _, s) = pg(91);
    ad.set_dedup_tiers(BTreeSet::from([1]));
    let d = data(11);
    let name = master(&d);
    let mut attrs = master_attrs(2);
    attrs.push((opwire::dedup_link::ATTR_BROKEN, 7u64.to_le_bytes().to_vec()));
    put(None, &ad, s, &name, &d, &attrs, 2);
    let image = disk.image();
    drop(ad);
    let (_disk, ad) = open(&image, &sim_cfg(64, 91), &store::obj::StoreCfg::default());
    ad.set_dedup_tiers(BTreeSet::from([1]));
    let (map, notes, evidence) = deep_scrub_evidence(&ad, s);
    let o = &map[&h(&name)];
    assert_eq!(
        o.attrs.get(opwire::dedup_link::ATTR_BROKEN),
        Some(&7u64.to_le_bytes().to_vec())
    );
    assert!(o.read_error);
    assert!(
        evidence.is_empty(),
        "the mark is an error even when the content hashes correctly"
    );
    assert!(notes.iter().any(|n| n.contains("quarantined")), "{notes:?}");
}
