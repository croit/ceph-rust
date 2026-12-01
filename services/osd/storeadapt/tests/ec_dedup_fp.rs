// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! EC source fingerprints over the NVMe store (doc/spec/dedup-collection.md 12.3, 12.5, 12.6): a data shard hashes its
//! canonical stream in the deep read, the acting primary publishes the record against the data state its own read
//! captured, a data change of its shard deletes it, an attr-only change leaves it.
mod common;
use common::*;
use denc::types::*;
use peering::ecfp::EcFpRole;
use peering::store::{DedupListReq, PgStoreOps, StoreOp, StoreTxn};
use replwire::ecscrub::EcScrubMode;
use replwire::txn::*;
use sha2::{Digest, Sha256};

const POOL: u64 = 2;
const K: u32 = 2;
const C: usize = 4096;

fn ec_spg(shard: i8) -> SpgT {
    SpgT {
        pgid: PgT::new(POOL, 0),
        shard: ShardId(shard),
    }
}

fn hobj(name: &str) -> Hobject {
    Hobject::new(name.as_bytes(), SnapId::NOSNAP, 0x11, POOL as i64, b"")
}

fn ev(v: u64) -> Eversion {
    Eversion::new(5, v)
}

fn logical(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 7 + 3) % 251) as u8 | 1).collect()
}

/// Shard file of data chunk `j` of `data` (stripe `s` at `s * C`), the padding bytes `pad`.
fn shard_file(data: &[u8], j: usize, pad: u8) -> Vec<u8> {
    let w = K as usize * C;
    let mut f = Vec::new();
    for s in 0..data.len().div_ceil(w) {
        let from = (s * w + j * C).min(data.len());
        let to = (from + C).min(data.len());
        f.extend_from_slice(&data[from..to]);
        f.resize((s + 1) * C, pad);
    }
    f
}

/// SHA-256 of data stream `j` of `data`, by slicing the logical bytes.
fn stream_hash(data: &[u8], j: usize) -> ([u8; 32], u64) {
    let (mut stream, mut off) = (Vec::new(), j * C);
    while off < data.len() {
        stream.extend_from_slice(&data[off..(off + C).min(data.len())]);
        off += K as usize * C;
    }
    (Sha256::digest(&stream).into(), stream.len() as u64)
}

fn put_op(spg: SpgT, h: &Hobject, file: &[u8], size: u64, v: u64) -> StoreTxn {
    let g = storeadapt::gh(spg, h);
    let oi = oi_bytes(h, ev(v), size);
    let mut t = Transaction::new();
    let c = t.coll(&CollT::Pg(spg));
    let o = t.obj(&g);
    t.push(c, TxnOp::Touch { oid: o });
    t.push(
        c,
        TxnOp::Write {
            oid: o,
            off: 0,
            data: Data::new(file),
        },
    );
    t.push(
        c,
        TxnOp::SetAttr {
            oid: o,
            name: b"_",
            value: &oi,
        },
    );
    StoreTxn {
        ops: vec![StoreOp::ApplyTxn {
            middle: Default::default(),
            data: t.encode_v9().unwrap().into(),
        }],
    }
}

/// Deep scrub of the whole PG as EC shard, in slices.
fn scrub(ad: &Ad, spg: SpgT) {
    ad.reset_scrub(spg);
    let mut cursor = Hobject::MIN();
    for _ in 0..10_000 {
        ad.poll_store(&mut Vec::new());
        ad.with_store(|st| st.idle());
        let p = ad.build_scrub_map_ec(
            spg,
            &cursor,
            &Hobject::MAX(),
            true,
            64,
            1 << 20,
            EcScrubMode::Overwrites,
            C as u32,
        );
        // refused for store loads (form R): the same slice runs again after the store moved
        let Ok(p) = p else {
            continue;
        };
        assert!(p.error.is_none());
        match p.next {
            Some(n) => cursor = n,
            None => return,
        }
    }
    panic!("scrub did not finish");
}

fn adapter() -> Ad {
    let (_d, ad, _) = new_adapter(256, 1, 31);
    // the disk must outlive the adapter: leak it for the test
    std::mem::forget(_d);
    ad
}

fn entries_of(ad: &Ad, spg: SpgT) -> Vec<(String, u8, u64, [u8; 32], bool, Eversion)> {
    ad.scrub_ec_fp_take(spg)
        .into_iter()
        .map(|e| {
            (
                String::from_utf8(e.oid.oid).unwrap(),
                e.j,
                e.len,
                e.hash,
                e.zero,
                e.version,
            )
        })
        .collect()
}

/// The shard hashes its canonical stream (padding ignored, a short shard file read as zeros),.
#[test]
fn shard_stream_hash_matches_the_logical_bytes_and_the_reference_store() {
    let sizes = [1usize, C, 2 * C, 2 * C + 1, 5 * C + 77];
    for j in 0..K as usize {
        let spg = ec_spg(j as i8);
        let ad = adapter();
        ad.submit_create(spg);
        assert!(ad.set_pool_reformat(POOL, "collect_csum").is_empty());
        ad.set_dedup_min_object(1);
        let mut want = Vec::new();
        for (i, n) in sizes.iter().enumerate() {
            let data = logical(*n);
            let h = hobj(&format!("o{i}"));
            let file = shard_file(&data, j, 0xAA);
            ad.try_submit(
                &store::Mounting::for_tests(),
                spg,
                &put_op(spg, &h, &file, *n as u64, 3 + i as u64),
            )
            .unwrap();
            let (hash, len) = stream_hash(&data, j);
            // an empty stream (no byte of the object on this chunk) is all zero
            want.push((
                format!("o{i}"),
                j as u8,
                len,
                hash,
                len == 0,
                ev(3 + i as u64),
            ));
        }
        ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
            .unwrap();
        ad.scrub_role(spg, false);
        ad.scrub_ec_fp(
            spg,
            Some(EcFpRole {
                j: Some(j as u8),
                k: K,
                chunk: C as u32,
            }),
        );
        scrub(&ad, spg);
        let mut got = entries_of(&ad, spg);
        got.sort();
        want.sort();
        assert_eq!(got, want, "shard {j}");
        assert_eq!(ad.dedup_skipped().ec_hashed, want.len() as u64);
        // taken: a second take is empty; a shard that is not primary keeps no data state
        assert!(ad.scrub_ec_fp_take(spg).is_empty());
        // no role: nothing is hashed
        ad.scrub_ec_fp(spg, None);
        scrub(&ad, spg);
        assert!(ad.scrub_ec_fp_take(spg).is_empty());
    }
}

/// The acting primary records against the data state its own read captured; the record is a listed alg-2 record with the
/// eversion; a data change of the object deletes it, an attr-only change leaves it.
#[test]
fn primary_publishes_the_ec_record_and_data_changes_delete_it() {
    let spg = ec_spg(1);
    let ad = adapter();
    ad.submit_create(spg);
    assert!(ad.set_pool_reformat(POOL, "collect_csum").is_empty());
    let (a, b) = (hobj("a"), hobj("b"));
    let data = logical(2 * C + 5);
    ad.try_submit(
        &store::Mounting::for_tests(),
        spg,
        &put_op(spg, &a, &shard_file(&data, 1, 0), data.len() as u64, 7),
    )
    .unwrap();
    ad.try_submit(
        &store::Mounting::for_tests(),
        spg,
        &put_op(spg, &b, &shard_file(&data, 1, 0), data.len() as u64, 8),
    )
    .unwrap();
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    ad.scrub_role(spg, true);
    ad.scrub_ec_fp(
        spg,
        Some(EcFpRole {
            j: Some(1),
            k: K,
            chunk: C as u32,
        }),
    );
    scrub(&ad, spg);
    assert_eq!(entries_of(&ad, spg).len(), 2);
    let f = [9u8; 32];
    ad.dedup_record_ec(spg, &a, &f, false, ev(7));
    // an object the chunk did not read, and an all-zero stream (zero objects are off)
    ad.dedup_record_ec(spg, &hobj("never"), &f, false, ev(1));
    ad.dedup_record_ec(spg, &b, &f, true, ev(8));
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    let c = ad.dedup_skipped();
    assert_eq!((c.ec_recorded, c.zero), (1, 1));
    let list = |ad: &Ad| {
        ad.dedup_list(&DedupListReq {
            primary_pgs: vec![true].into(),
            pool: POOL as i64,
            shard: 0,
            shard_bits: 0,
            after: vec![],
            max: 100,
            retrieve_after_ns: 0,
            remove_before_ns: 0,
            max_duration_s: 0.0,
            max_examined: 0,
        })
        .unwrap()
        .unwrap()
        .entries
    };
    let l = list(&ad);
    assert_eq!(l.len(), 1);
    assert_eq!((l[0].digest_alg, l[0].digest.clone()), (2, f.to_vec()));
    let key = [&[store::obj::dedup::T_DEDUP][..], &l[0].key].concat();
    let rec = store::obj::dedup::RecordValue::decode(&ad.dedup_record(spg, &key).unwrap().unwrap())
        .unwrap();
    assert_eq!(rec.ev, (5, 7));
    // an attr-only change leaves the record (its eversion is older than the object's from now on)
    {
        let g = storeadapt::gh(spg, &a);
        let mut t = Transaction::new();
        let cx = t.coll(&CollT::Pg(spg));
        let o = t.obj(&g);
        t.push(
            cx,
            TxnOp::SetAttr {
                oid: o,
                name: b"_user",
                value: b"x",
            },
        );
        ad.try_submit(
            &store::Mounting::for_tests(),
            spg,
            &StoreTxn {
                ops: vec![StoreOp::ApplyTxn {
                    middle: Default::default(),
                    data: t.encode_v9().unwrap().into(),
                }],
            },
        )
        .unwrap();
    }
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    assert_eq!(list(&ad).len(), 1);
    // a data write deletes it
    ad.try_submit(
        &store::Mounting::for_tests(),
        spg,
        &put_op(spg, &a, &shard_file(&data, 1, 0), data.len() as u64, 9),
    )
    .unwrap();
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    assert!(list(&ad).is_empty());
    // rescrub and record again: a new record at the new eversion
    scrub(&ad, spg);
    ad.dedup_record_ec(spg, &a, &f, false, ev(9));
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    assert_eq!(list(&ad).len(), 1);
}

/// A parity primary hashes nothing but keeps the data state for its record; a shard that is no primary cannot record.
#[test]
fn parity_primary_records_a_replica_cannot() {
    let spg = ec_spg(2);
    let ad = adapter();
    ad.submit_create(spg);
    assert!(ad.set_pool_reformat(POOL, "collect_csum").is_empty());
    let h = hobj("p");
    ad.try_submit(
        &store::Mounting::for_tests(),
        spg,
        &put_op(spg, &h, &[1; 2 * C], 2 * C as u64, 4),
    )
    .unwrap();
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    let role = Some(EcFpRole {
        j: None,
        k: K,
        chunk: C as u32,
    });
    ad.scrub_role(spg, true);
    ad.scrub_ec_fp(spg, role);
    scrub(&ad, spg);
    assert!(
        ad.scrub_ec_fp_take(spg).is_empty(),
        "parity: nothing to send"
    );
    ad.dedup_record_ec(spg, &h, &[3; 32], false, ev(4));
    assert_eq!(ad.dedup_skipped().ec_recorded, 1);
    // not the primary: no data state, the record is dropped
    ad.scrub_role(spg, false);
    scrub(&ad, spg);
    ad.dedup_record_ec(spg, &h, &[4; 32], false, ev(4));
    assert_eq!(ad.dedup_skipped().ec_recorded, 1);
}

/// Engines off: the pool does not collect; size rules; clones and an undecodable `_` start nothing.
#[test]
fn gate_and_eligibility() {
    let spg = ec_spg(0);
    let ad = adapter();
    ad.submit_create(spg);
    assert!(!ad.dedup_ec_enabled(POOL));
    assert!(ad.set_pool_reformat(POOL, "collect_csum").is_empty());
    assert!(ad.dedup_ec_enabled(POOL));
    ad.set_dedup_min_object(100);
    assert!(!ad.dedup_ec_eligible(0, true) && !ad.dedup_ec_eligible(99, false));
    assert!(ad.dedup_ec_eligible(100, true));
    assert!(!ad.dedup_ec_eligible((64 << 20) + 1, false));
    assert!(ad.dedup_ec_eligible(64 << 20, true));
    let c = ad.dedup_skipped();
    assert_eq!((c.small, c.large), (0, 0), "silent checks count nothing");
    assert!(!ad.dedup_ec_eligible(99, true) && !ad.dedup_ec_eligible((64 << 20) + 1, true));
    let c = ad.dedup_skipped();
    assert_eq!((c.small, c.large), (1, 1));
    // an undecodable `_`
    let h = hobj("bad");
    ad.try_submit(
        &store::Mounting::for_tests(),
        spg,
        &put_op(spg, &h, &[1; 200], 200, 1),
    )
    .unwrap();
    let g = storeadapt::gh(spg, &h);
    let mut tx = Transaction::new();
    let cx = tx.coll(&CollT::Pg(spg));
    let o = tx.obj(&g);
    tx.push(
        cx,
        TxnOp::SetAttr {
            oid: o,
            name: b"_",
            value: b"junk",
        },
    );
    ad.try_submit(
        &store::Mounting::for_tests(),
        spg,
        &StoreTxn {
            ops: vec![StoreOp::ApplyTxn {
                middle: Default::default(),
                data: tx.encode_v9().unwrap().into(),
            }],
        },
    )
    .unwrap();
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    ad.scrub_role(spg, false);
    ad.scrub_ec_fp(
        spg,
        Some(EcFpRole {
            j: Some(0),
            k: K,
            chunk: C as u32,
        }),
    );
    scrub(&ad, spg);
    assert!(ad.scrub_ec_fp_take(spg).is_empty());
    // pool engines off again: nothing is hashed
    assert!(ad.set_pool_reformat(POOL, "").is_empty());
    assert!(!ad.dedup_ec_enabled(POOL));
}

/// A record value of the refused version 1 is skipped by a listing and deleted as it passes; PROBE's record read does not
/// decode it (doc/spec/dedup-collection.md 12.6).
#[test]
fn listing_deletes_version_1_records() {
    let spg = ec_spg(1);
    let ad = adapter();
    ad.submit_create(spg);
    assert!(ad.set_pool_reformat(POOL, "collect_csum").is_empty());
    let h = hobj("a");
    let data = logical(2 * C);
    ad.try_submit(
        &store::Mounting::for_tests(),
        spg,
        &put_op(spg, &h, &shard_file(&data, 1, 0), data.len() as u64, 7),
    )
    .unwrap();
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    ad.scrub_role(spg, true);
    ad.scrub_ec_fp(
        spg,
        Some(EcFpRole {
            j: Some(1),
            k: K,
            chunk: C as u32,
        }),
    );
    scrub(&ad, spg);
    ad.dedup_record_ec(spg, &h, &[5; 32], false, ev(7));
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    let req = DedupListReq {
        primary_pgs: vec![true].into(),
        pool: POOL as i64,
        shard: 0,
        shard_bits: 0,
        after: vec![],
        max: 100,
        retrieve_after_ns: 0,
        remove_before_ns: 0,
        max_duration_s: 0.0,
        max_examined: 0,
    };
    let e = ad.dedup_list(&req).unwrap().unwrap().entries;
    assert_eq!(e.len(), 1);
    let key = [&[store::obj::dedup::T_DEDUP][..], &e[0].key].concat();
    // rewrite its value as version 1 (no eversion)
    ad.with_store(|st| {
        let cid = storeadapt::pg_coll(spg);
        let mut v = st.dedup_get(&cid, &key).unwrap().unwrap();
        v[0] = 1;
        v.drain(33..45);
        assert!(store::obj::dedup::RecordValue::decode(&v).is_none());
        let mut t = store::obj::OTxn::new();
        t.push(store::obj::TOp::DedupKv {
            shard: st.shard_of(&cid) as u32,
            puts: vec![(key.clone(), v)],
            dels: vec![],
            del_range: None,
        });
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    });
    assert_eq!(drive_dedup_stats(&ad, POOL as i64).entries, 1);
    let part = ad.dedup_list(&req).unwrap().unwrap();
    assert!(
        part.entries.is_empty() && part.completed,
        "skipped, not listed"
    );
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    assert_eq!(
        drive_dedup_stats(&ad, POOL as i64).entries,
        0,
        "deleted as the listing passed"
    );
    assert_eq!(ad.dedup_counters().pruned.get(), 1);
}

/// Real simulated-store holes, short files and different optimized shard lengths; `_` is installed as a classic
/// primary's transaction would install it. This tests the media read path, not classic-primary emission.
#[test]
fn classic_shaped_short_sparse_truncated_shards_hash_like_written_zeros() {
    for j in 0..K as usize {
        let spg = ec_spg(j as i8);
        let ad = adapter();
        ad.submit_create(spg);
        assert!(ad.set_pool_reformat(POOL, "collect_csum").is_empty());
        ad.set_dedup_min_object(1);
        let mut expected = Vec::new();
        for size in [1usize, C + 17, 2 * C + 1, 5 * C + 77] {
            let mut data = logical(size);
            // Middle hole and missing trailing bytes, including a completely empty later data stream.
            for (at, b) in data.iter_mut().enumerate() {
                let local = (at / (K as usize * C)) * C + at % C;
                if (100..C - 100).contains(&local) || local >= C + 9 {
                    *b = 0;
                }
            }
            let file = shard_file(&data, j, 0xAA);
            let (_, len) = stream_hash(&data, j);
            for variant in ["whole", "short", "sparse", "truncated"] {
                let name = format!("{size}-{variant}");
                let h = hobj(&name);
                let physical = if variant == "short" {
                    &file[..(len as usize).min(C + 9)]
                } else {
                    &file[..]
                };
                ad.try_submit(
                    &store::Mounting::for_tests(),
                    spg,
                    &put_op(spg, &h, physical, size as u64, 7),
                )
                .unwrap();
                if matches!(variant, "sparse" | "truncated") {
                    let g = storeadapt::gh(spg, &h);
                    let mut t = Transaction::new();
                    let cx = t.coll(&CollT::Pg(spg));
                    let ox = t.obj(&g);
                    t.push(
                        cx,
                        TxnOp::Zero {
                            oid: ox,
                            off: 100,
                            len: (C - 200) as u64,
                        },
                    );
                    if variant == "truncated" {
                        t.push(
                            cx,
                            TxnOp::Truncate {
                                oid: ox,
                                size: (len as usize).min(C + 9) as u64,
                            },
                        );
                        t.push(cx, TxnOp::Truncate { oid: ox, size: len });
                    } else if len > (C + 9) as u64 {
                        // Recreate the tail by a write beyond EOF, leaving an interior hole.
                        t.push(
                            cx,
                            TxnOp::Truncate {
                                oid: ox,
                                size: (C + 9) as u64,
                            },
                        );
                        t.push(
                            cx,
                            TxnOp::Write {
                                oid: ox,
                                off: len - 1,
                                data: Data::new(&[0]),
                            },
                        );
                    }
                    ad.try_submit(
                        &store::Mounting::for_tests(),
                        spg,
                        &StoreTxn {
                            ops: vec![StoreOp::ApplyTxn {
                                middle: Default::default(),
                                data: t.encode_v9().unwrap().into(),
                            }],
                        },
                    )
                    .unwrap();
                }
                let (hash, len) = stream_hash(&data, j);
                expected.push((name, j as u8, len, hash, len == 0, ev(7)));
            }
        }
        ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
            .unwrap();
        for (name, _, len, hash, _, _) in &expected {
            let (mut bytes, _) = ad.ec_read(spg, &hobj(name), 0, *len).unwrap();
            bytes.resize(*len as usize, 0);
            assert_eq!(
                <[u8; 32]>::from(Sha256::digest(&bytes)),
                *hash,
                "read {name}, shard {j}"
            );
        }
        ad.scrub_role(spg, false);
        ad.scrub_ec_fp(
            spg,
            Some(EcFpRole {
                j: Some(j as u8),
                k: K,
                chunk: C as u32,
            }),
        );
        scrub(&ad, spg);
        let mut got = entries_of(&ad, spg);
        got.sort();
        expected.sort();
        assert_eq!(got, expected, "shard {j}");
    }
}
