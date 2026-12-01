// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! EC source fingerprints (doc/spec/dedup-collection.md 12): the data shards hash their canonical streams during a
//! deep scrub, the primary combines them under the chunk write block and publishes one record per object, on the
//! deterministic simulator (all OSDs advertise the link feature unless a test says otherwise).
mod common;
use common::*;
use peering::PgStoreOps;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const POOL: u64 = 1;
const MASK: u64 = messages::FEATUREMASK_OSD_DEDUP_LINK;
const FP_MSG: u16 = 0x4e06;

fn payload(i: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|j| ((i * 131 + j * 7) % 251) as u8 | 1)
        .collect()
}

/// `F` of logical content `data` (12.2), computed by slicing the logical bytes: nothing of the implementation.
fn logical_f(data: &[u8], k: usize, c: usize) -> [u8; 32] {
    let mut enc = b"flstore-ecfp-v1\0".to_vec();
    enc.extend((k as u32).to_le_bytes());
    enc.extend((c as u32).to_le_bytes());
    enc.extend((data.len() as u64).to_le_bytes());
    for j in 0..k {
        let mut stream = Vec::new();
        let mut off = j * c;
        while off < data.len() {
            stream.extend_from_slice(&data[off..(off + c).min(data.len())]);
            off += k * c;
        }
        enc.extend((j as u32).to_le_bytes());
        enc.extend((stream.len() as u64).to_le_bytes());
        enc.extend(Sha256::digest(&stream));
    }
    Sha256::digest(&enc).into()
}

fn cfg(c: &mut peering::Config, opt: bool) {
    c.ec_enable = ec::EcEnable::All;
    c.ec_primary = true;
    if opt {
        c.ec_enable_optimized = ec::EcEnable::All;
        c.ec_opt_primary = true;
    }
    c.scrub.chunk_min = 64;
    c.scrub.chunk_max = 64;
}

/// `osds.len()` OSDs, pool 1 `k+m` with chunk `chunk`; `featured` advertise the link feature.
fn cluster(
    seed: u64,
    osds: &[i32],
    (k, m, chunk): (u32, u32, u32),
    opt: bool,
    featured: &[i32],
    f: impl Fn(&mut peering::Config),
) -> Sim {
    let mut s = Sim::new(seed);
    for o in osds {
        s.add_osd_cfg(*o, |c| {
            cfg(c, opt);
            f(c);
        });
    }
    s.run_for(50 * MS);
    s.new_epoch(|map| {
        for o in featured {
            map.features.insert(*o, MASK);
        }
    });
    add_pool(&mut s, POOL, (k, m, chunk), opt);
    s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(POOL));
    s
}

fn add_pool(s: &mut Sim, pool: u64, (k, m, chunk): (u32, u32, u32), opt: bool) {
    if opt {
        s.create_pool_ec_opt(pool, k, m, chunk, true, 1);
    } else {
        s.create_pool_ec(pool, k, m, chunk, true, 1);
    }
    s.run_for(2000 * MS);
    s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(pool));
}

fn all(n: i32) -> Vec<i32> {
    (0..n).collect()
}

/// Write `ops` to `name`; the object ends `size` bytes long.
fn put(s: &mut Sim, pool: u64, name: &str, mut ops: Vec<EcOp>, size: u64) {
    if !s
        .contents(s.primary_of(s.lead_spg(pool, 0).pgid), pool, 0)
        .contains_key(name.as_bytes())
    {
        ops.push(EcOp::Attr(
            "snapset",
            denc::to_vec(&replwire::SnapSet::default()).unwrap(),
        ));
    }
    let lead = s.lead_spg(pool, 0);
    let t = s
        .write_ops(pool, 0, name, &ops, Some(size))
        .expect("accepted");
    s.wait_writes(&[t], lead);
    s.run_for(60 * MS);
}

fn put_full(s: &mut Sim, pool: u64, name: &str, data: &[u8]) {
    put(
        s,
        pool,
        name,
        vec![EcOp::Touch, EcOp::Write(0, data.to_vec())],
        data.len() as u64,
    );
}

/// Deep scrub of the PG of `pool`, until it finished (the PG need not be clean).
fn scrub(s: &mut Sim, pool: u64) {
    let lead = s.lead_spg(pool, 0);
    let prim = s.primary_of(lead.pgid);
    let before = s.pg(prim, lead).unwrap().scrub_counts().0;
    s.call(prim, |set, now, st| {
        set.request_scrub(now, lead, true, false, st)
    });
    s.run_until(60_000 * MS, "scrub finished", move |s| {
        let p = s.pg(prim, lead).unwrap();
        p.scrub_counts().0 > before && !p.scrub_running()
    });
    s.run_for(100 * MS);
}

/// The records of `pool`'s PG by object, from every OSD (a record on a non-primary is a failure the caller checks).
fn records(
    s: &Sim,
    pool: u64,
) -> BTreeMap<denc::types::Hobject, (i32, [u8; 32], denc::types::Eversion)> {
    let mut out = BTreeMap::new();
    for (osd, n) in &s.nodes {
        for r in n
            .store
            .ec_records
            .borrow()
            .iter()
            .filter(|r| r.spg.pgid.pool == pool)
        {
            assert!(
                out.insert(r.oid.clone(), (*osd, r.f, r.version)).is_none(),
                "{:?}: two records",
                r.oid
            );
        }
    }
    out
}

fn stats(s: &Sim, osd: i32) -> peering::store::DedupSkipped {
    s.nodes[&osd].store.dedup_skipped()
}

fn sent_fp(s: &Sim) -> u64 {
    s.sent
        .iter()
        .filter(|((_, _, t), _)| *t == FP_MSG)
        .map(|(_, n)| n)
        .sum()
}

/// 4+2 and 2+1, append-only (L1) and optimized: one record per object, equal to `F` of the logical bytes, only on the
/// primary; every data shard hashed every object, parity shards nothing.
#[test]
fn records_equal_the_logical_fingerprint_only_on_the_primary() {
    for (seed, (k, m), opt) in [
        (1, (4, 2), false),
        (2, (2, 1), false),
        (3, (4, 2), true),
        (4, (2, 1), true),
    ] {
        let chunk = 64usize;
        let w = k as usize * chunk;
        let mut s = cluster(
            seed,
            &all(k as i32 + m as i32),
            (k, m, chunk as u32),
            opt,
            &all(k as i32 + m as i32),
            |_| {},
        );
        let sizes = [1, chunk, w, w + 1, 3 * w - 5, 5 * w + 17, 2 * chunk + 3];
        let mut model = BTreeMap::new();
        for (i, n) in sizes.iter().enumerate() {
            let d = payload(i, *n);
            put_full(&mut s, POOL, &format!("o{i}"), &d);
            model.insert(format!("o{i}"), d);
        }
        scrub(&mut s, POOL);
        let prim = s.primary_of(s.lead_spg(POOL, 0).pgid);
        let recs = records(&s, POOL);
        assert_eq!(recs.len(), model.len(), "k {k} m {m} opt {opt}: {recs:?}");
        for (name, d) in &model {
            let (osd, f, version) = &recs[&hobj(POOL, name)];
            assert_eq!(*osd, prim, "{name}: record on a non-primary");
            assert_eq!(
                *f,
                logical_f(d, k as usize, chunk),
                "{name} k {k} m {m} opt {opt}"
            );
            let oi = s.nodes[&prim]
                .store
                .object_version(s.lead_spg(POOL, 0), &hobj(POOL, name))
                .unwrap();
            assert_eq!(*version, oi, "{name}: record version is oi.version");
        }
        let st = stats(&s, prim);
        assert_eq!(st.ec_recorded, model.len() as u64);
        assert_eq!(
            (st.ec_incomplete, st.ec_version_mismatch, st.ecfp_dropped),
            (0, 0, 0)
        );
        // every data shard hashed every object, the parity shards none
        let hashed: u64 = s.nodes.keys().map(|o| stats(&s, *o).ec_hashed).sum();
        assert_eq!(hashed, (k as usize * model.len()) as u64);
        // a second scrub replaces the records: one per object, same content, same F
        scrub(&mut s, POOL);
        let again = records(&s, POOL);
        assert_eq!(
            again
                .iter()
                .map(|(n, r)| (n.clone(), r.1))
                .collect::<Vec<_>>(),
            recs.iter()
                .map(|(n, r)| (n.clone(), r.1))
                .collect::<Vec<_>>()
        );
    }
}

fn f_of(s: &Sim, pool: u64, name: &str) -> Option<[u8; 32]> {
    records(s, pool).get(&hobj(pool, name)).map(|r| r.1)
}

/// The same content in two pools with equal (k, C) and different m has the same `F`; another C another `F`.
#[test]
fn fingerprint_depends_on_content_k_and_chunk_size_only() {
    let mut s = cluster(11, &all(6), (4, 2, 64), true, &all(6), |_| {});
    add_pool(&mut s, 2, (4, 1, 64), true);
    add_pool(&mut s, 3, (4, 2, 128), true);
    let d = payload(7, 1000);
    for pool in [1, 2, 3] {
        put_full(&mut s, pool, "x", &d);
        scrub(&mut s, pool);
    }
    let f1 = f_of(&s, 1, "x").expect("pool 1 record");
    assert_eq!(f1, logical_f(&d, 4, 64));
    assert_eq!(f_of(&s, 2, "x"), Some(f1), "m does not matter");
    let f3 = f_of(&s, 3, "x").expect("pool 3 record");
    assert_eq!(f3, logical_f(&d, 4, 128));
    assert_ne!(f3, f1, "another chunk size is another content stream");
}

/// An object written whole and the same content built from many partial writes (optimized EC leaves some shards'
/// `_` behind) have the same `F`.
#[test]
fn full_write_and_partial_writes_give_the_same_fingerprint() {
    for opt in [true, false] {
        let mut s = cluster(12, &all(5), (3, 2, 64), opt, &all(5), |_| {});
        let d = payload(3, 3 * 64 * 2 + 40);
        put_full(&mut s, POOL, "whole", &d);
        let mut at = 0usize;
        for (i, n) in [10usize, 70, 5, 64, 100, 47]
            .into_iter()
            .chain([d.len()])
            .enumerate()
        {
            let n = n.min(d.len() - at);
            if n == 0 {
                continue;
            }
            let ops = if at == 0 {
                vec![EcOp::Touch, EcOp::Write(0, d[..n].to_vec())]
            } else {
                vec![EcOp::Write(at as u64, d[at..at + n].to_vec())]
            };
            put(&mut s, POOL, "parts", ops, (at + n) as u64);
            at += n;
            let _ = i;
        }
        assert_eq!(at, d.len());
        scrub(&mut s, POOL);
        let want = logical_f(&d, 3, 64);
        assert_eq!(f_of(&s, POOL, "whole"), Some(want), "opt {opt}");
        assert_eq!(f_of(&s, POOL, "parts"), Some(want), "opt {opt}");
        assert_eq!(
            stats(&s, s.primary_of(s.lead_spg(POOL, 0).pgid)).ec_version_mismatch,
            0
        );
    }
}

/// An optimized partial write that skips a data shard leaves that shard's `_` at the older version; the primary's
/// object_info names it in `shard_versions`, the version check accepts it and the record is made.
#[test]
fn partial_write_skipping_a_data_shard_still_records() {
    let (k, chunk) = (3usize, 64usize);
    let mut s = cluster(13, &all(5), (3, 2, 64), true, &all(5), |_| {});
    let mut d = payload(1, k * chunk);
    put_full(&mut s, POOL, "p", &d);
    // rewrite 10 bytes inside chunk 1 only: shards 0 and 2 hold no new data
    d[chunk + 5..chunk + 15].copy_from_slice(&[0xEE; 10]);
    put(
        &mut s,
        POOL,
        "p",
        vec![EcOp::Write((chunk + 5) as u64, vec![0xEE; 10])],
        d.len() as u64,
    );
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(lead.pgid);
    let acting = s.acting_of(lead.pgid);
    let head = s.nodes[&prim]
        .store
        .object_version(lead, &hobj(POOL, "p"))
        .unwrap();
    let stale = (0..k)
        .filter(|j| {
            let o = acting[*j];
            s.nodes[&o]
                .store
                .object_version(s.spg_on(o, POOL, 0), &hobj(POOL, "p"))
                .unwrap()
                != head
        })
        .count();
    assert!(stale > 0, "the partial write skipped a data shard");
    scrub(&mut s, POOL);
    let r = records(&s, POOL);
    assert_eq!(r[&hobj(POOL, "p")].1, logical_f(&d, k, chunk));
    assert_eq!(r[&hobj(POOL, "p")].2, head);
    assert_eq!(stats(&s, prim).ec_version_mismatch, 0);
}

/// A shard that reports another version than the primary's object_info assigns to it: no record, counted.
#[test]
fn a_shard_with_another_version_gives_no_record() {
    let mut s = cluster(14, &all(6), (4, 2, 64), false, &all(6), |_| {});
    put_full(&mut s, POOL, "a", &payload(1, 500));
    put_full(&mut s, POOL, "b", &payload(2, 500));
    let prim = s.primary_of(s.lead_spg(POOL, 0).pgid);
    let victim = s.acting_of(s.lead_spg(POOL, 0).pgid)[1];
    s.nodes[&victim].store.ec_fp_skew.set(true);
    scrub(&mut s, POOL);
    assert!(records(&s, POOL).is_empty());
    assert_eq!(stats(&s, prim).ec_version_mismatch, 2);
    s.nodes[&victim].store.ec_fp_skew.set(false);
    scrub(&mut s, POOL);
    assert_eq!(records(&s, POOL).len(), 2);
}

/// A lost fingerprint message: the objects of its chunk miss a data shard, nothing is recorded; the next scrub does.
#[test]
fn a_lost_message_gives_no_record() {
    let mut s = cluster(15, &all(6), (4, 2, 64), false, &all(6), |_| {});
    put_full(&mut s, POOL, "a", &payload(1, 500));
    put_full(&mut s, POOL, "b", &payload(2, 700));
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(lead.pgid);
    let from = s
        .acting_of(lead.pgid)
        .into_iter()
        .find(|o| *o != prim)
        .unwrap();
    // an OSD holding a parity shard sends none: take a data shard that is not the primary
    let from = s.acting_of(lead.pgid)[..4]
        .iter()
        .copied()
        .find(|o| *o != prim)
        .unwrap_or(from);
    s.drop_next.push((from, prim, FP_MSG));
    scrub(&mut s, POOL);
    assert_eq!(s.dropped_lost, 1);
    assert!(records(&s, POOL).is_empty());
    assert_eq!(stats(&s, prim).ec_incomplete, 2);
    scrub(&mut s, POOL);
    assert_eq!(records(&s, POOL).len(), 2);
}

/// A classic OSD (no link feature) in the acting set: the PG's collection is passive, no member hashes or sends, no record.
#[test]
fn a_member_without_the_feature_makes_the_collection_passive() {
    for featured in [vec![0, 1, 2, 3, 4], vec![], vec![1, 2, 3, 4, 5]] {
        let mut s = cluster(16, &all(6), (4, 2, 64), true, &featured, |_| {});
        put_full(&mut s, POOL, "a", &payload(1, 500));
        scrub(&mut s, POOL);
        assert_eq!(sent_fp(&s), 0, "featured {featured:?}");
        assert!(records(&s, POOL).is_empty());
        for o in s.nodes.keys() {
            assert_eq!(stats(&s, *o), Default::default(), "osd.{o}");
        }
        // the PG itself is unaffected: clean scrub
        let lead = s.lead_spg(POOL, 0);
        let p = s.pg(s.primary_of(lead.pgid), lead).unwrap();
        assert_eq!(p.info().stats.stats.sum.num_scrub_errors, 0);
    }
}

/// Skip rules: empty, all-zero (until zero objects are kept), small and large objects, objects written to a clone key.
#[test]
fn skip_rules() {
    let mut s = cluster(17, &all(6), (4, 2, 64), true, &all(6), |_| {});
    for n in s.nodes.values() {
        n.store.ec_fp_min.set(100);
        n.store.ec_fp_max.set(2000);
    }
    put(&mut s, POOL, "empty", vec![EcOp::Touch], 0);
    put_full(&mut s, POOL, "zero", &vec![0; 500]);
    put_full(&mut s, POOL, "small", &payload(1, 99));
    put_full(&mut s, POOL, "large", &payload(2, 2001));
    put_full(&mut s, POOL, "ok", &payload(3, 1000));
    let prim = s.primary_of(s.lead_spg(POOL, 0).pgid);
    // a snapshot clone of "ok" on every shard (same bytes and attrs under the clone's key)
    let mut clone = hobj(POOL, "ok");
    clone.snap = denc::types::SnapId(2);
    let spgs: Vec<_> = s
        .nodes
        .keys()
        .map(|o| (*o, s.spg_on(*o, POOL, 0)))
        .collect();
    for (osd, spg) in spgs {
        let pg = s
            .nodes
            .get_mut(&osd)
            .unwrap()
            .store
            .pgs
            .get_mut(&spg)
            .unwrap();
        let o = pg.objects[&hobj(POOL, "ok")].clone();
        pg.objects.insert(clone.clone(), o);
    }
    scrub(&mut s, POOL);
    let r = records(&s, POOL);
    assert_eq!(r.keys().collect::<Vec<_>>(), [&hobj(POOL, "ok")]);
    let st = stats(&s, prim);
    assert_eq!(
        (st.zero, st.small, st.large),
        (1, 1, 1),
        "counted once, by the primary"
    );
    // zero objects kept
    for n in s.nodes.values() {
        n.store.ec_fp_zero.set(true);
    }
    scrub(&mut s, POOL);
    let r = records(&s, POOL);
    assert_eq!(r.len(), 2);
    assert_eq!(r[&hobj(POOL, "zero")].1, logical_f(&vec![0; 500], 4, 64));
}

/// Writes preempt a chunk: nothing of the dropped chunk is recorded (the fingerprint messages already on their way are
/// dropped and counted), the rescrubbed objects carry the new content.
#[test]
fn preemption_drops_the_chunk() {
    let names: Vec<String> = (0..8).map(|i| format!("o{i}")).collect();
    let mut s = cluster(18, &all(6), (4, 2, 64), false, &all(6), |c| {
        c.scrub.chunk_min = 2;
        c.scrub.chunk_max = 3;
        c.scrub.max_preemptions = 2;
        c.scrub.slice_bytes = 1;
    });
    let mut data: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (i, n) in names.iter().enumerate() {
        let d = payload(i, 300 + i * 10);
        put_full(&mut s, POOL, n, &d);
        data.insert(n.clone(), d);
    }
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(lead.pgid);
    s.call(prim, |set, now, st| {
        set.request_scrub(now, lead, true, false, st)
    });
    let mut tids = Vec::new();
    for round in 0..4000 {
        s.run_for(MS / 4);
        let Some((start, end)) = s.pg(prim, lead).unwrap().scrub_range() else {
            continue;
        };
        let Some(n) = names.iter().find(|n| {
            let h = hobj(POOL, n);
            h >= start && (end.max || h < end)
        }) else {
            continue;
        };
        if s.pg(prim, lead).unwrap().scrub_preempted() >= 1 {
            break;
        }
        let d = payload(100 + round, 333);
        let ops = vec![EcOp::Write(0, d.clone())];
        if let Ok(t) = s.write_ops(POOL, 0, n, &ops, Some(333)) {
            let mut full = d.clone();
            full.resize(333, 0);
            data.insert(n.clone(), full);
            tids.push(t);
        }
    }
    assert_eq!(s.pg(prim, lead).unwrap().scrub_preempted(), 1);
    s.wait_writes(&tids, lead);
    s.run_until(60_000 * MS, "scrub finished", |s| {
        !s.pg(prim, lead).unwrap().scrub_running()
    });
    s.run_for(300 * MS);
    for (n, d) in &data {
        if let Some(f) = f_of(&s, POOL, n) {
            assert_eq!(f, logical_f(d, 4, 64), "{n}: a record of stale content");
        }
    }
    assert!(stats(&s, prim).ecfp_dropped >= 1, "{:?}", stats(&s, prim));
}

/// EC sibling of `scrub_primary.rs::a_stalled_chunk_releases_writes`: a chunk that only waits for one shard's scrub map
/// releases a client write into its range at once (no preemption, no abandonment), skips the written object and the
/// strict re-scrub covers it; the scrub ends without an abort.
#[test]
fn stalled_ec_chunk_releases_writes() {
    let names: Vec<String> = (0..8).map(|i| format!("o{i}")).collect();
    let mut s = cluster(21, &all(6), (4, 2, 64), false, &all(6), |c| {
        c.scrub.chunk_min = 2;
        c.scrub.chunk_max = 3;
        c.scrub.max_preemptions = 1;
        c.scrub.slice_bytes = 1;
    });
    for (i, n) in names.iter().enumerate() {
        put_full(&mut s, POOL, n, &payload(i, 300 + i * 10));
    }
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(lead.pgid);
    s.call(prim, |set, now, st| {
        set.request_scrub(now, lead, true, false, st)
    });
    // the first write into the chunk's build phase spends the budget: the chunk is preempted
    let mut tids = Vec::new();
    for _ in 0..8000 {
        s.run_for(MS / 4);
        if s.pg(prim, lead).unwrap().scrub_preempted() >= 1 {
            break;
        }
        let Some((start, end)) = s.pg(prim, lead).unwrap().scrub_range() else {
            continue;
        };
        let Some(n) = names.iter().find(|n| {
            let h = hobj(POOL, n);
            h >= start && (end.max || h < end)
        }) else {
            continue;
        };
        let ops = vec![EcOp::Write(0, payload(50, 333))];
        match s.write_ops(POOL, 0, n, &ops, Some(333)) {
            Ok(t) => tids.push(t),
            Err(peering::WriteErr::Degraded(_)) => {}
            Err(e) => panic!("{e:?}"),
        }
    }
    assert_eq!(s.pg(prim, lead).unwrap().scrub_preempted(), 1);
    // the retried chunk waits only for the withheld shard's map
    s.run_until(60_000 * MS, "the preempted range is scrubbed again", |s| {
        s.pg(prim, lead).unwrap().scrub_range().is_some()
    });
    let r = s
        .acting_of(lead.pgid)
        .into_iter()
        .find(|o| *o != prim)
        .expect("a non-primary shard");
    s.withhold_scrub_maps(r);
    s.run_until(
        60_000 * MS,
        "the chunk waits only for the withheld shard map",
        |s| s.pg(prim, lead).unwrap().scrub_stalled(),
    );
    let (start, end) = s.pg(prim, lead).unwrap().scrub_range().unwrap();
    let n = names
        .iter()
        .find(|n| {
            let h = hobj(POOL, n);
            h >= start && (end.max || h < end)
        })
        .unwrap();
    let before = s.now;
    let ops = vec![EcOp::Write(0, payload(60, 333))];
    let tid = match s.write_ops(POOL, 0, n, &ops, Some(333)) {
        Ok(t) => t,
        Err(e) => panic!("a write into the replica-wait phase of an EC chunk must pass: {e:?}"),
    };
    assert_eq!(s.now, before, "the write advanced sim time");
    tids.push(tid);
    s.wait_writes(&tids, lead);
    s.release_scrub_maps(r);
    // the interrupted chunk completes and the strict re-scrub of the written object starts in the same step
    s.run_until(
        120_000 * MS,
        "the strict re-scrub of the written object",
        |s| {
            let p = s.pg(prim, lead).unwrap();
            p.scrub_strict()
                && p.scrub_range()
                    .is_some_and(|(start, _)| start == hobj(POOL, n))
        },
    );
    s.run_until(120_000 * MS, "the ec scrub finishes", |s| {
        s.pg(prim, lead).unwrap().scrub_counts().0 >= 1
    });
    assert_eq!(s.pg(prim, lead).unwrap().scrub_counts().1, 0, "no abort");
    assert_eq!(s.pg(prim, lead).unwrap().scrub_preempted(), 1);
    assert_eq!(
        s.pg(prim, lead)
            .unwrap()
            .info()
            .stats
            .stats
            .sum
            .num_scrub_errors,
        0
    );
}

/// An interval change in the middle of a chunk: no partial publication; the next scrub records everything.
#[test]
fn interval_change_drops_the_chunk() {
    let names: Vec<String> = (0..6).map(|i| format!("o{i}")).collect();
    let mut s = cluster(19, &all(6), (4, 2, 64), false, &all(6), |c| {
        c.scrub.chunk_min = 6;
        c.scrub.chunk_max = 6;
        c.scrub.slice_bytes = 1;
    });
    for (i, n) in names.iter().enumerate() {
        put_full(&mut s, POOL, n, &payload(i, 400));
    }
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(lead.pgid);
    let victim = s
        .acting_of(lead.pgid)
        .into_iter()
        .find(|o| *o != prim)
        .unwrap();
    s.call(prim, |set, now, st| {
        set.request_scrub(now, lead, true, false, st)
    });
    s.run_until(5_000 * MS, "chunk started", |s| {
        s.pg(prim, lead).unwrap().scrub_range().is_some()
    });
    s.kill(victim);
    s.run_for(2000 * MS);
    assert!(
        records(&s, POOL).is_empty(),
        "no record of the interrupted chunk"
    );
    s.restart(victim);
    s.run_until(60_000 * MS, "clean", |s| s.pool_clean(POOL));
    scrub(&mut s, POOL);
    assert_eq!(records(&s, POOL).len(), names.len());
}

/// An object missing on a data shard (scrub runs on clean PGs only, so a missing shard shows up as a missing object) is
/// a comparison error and is not recorded; the others are.
#[test]
fn an_object_missing_on_a_data_shard_gives_no_record() {
    let mut s = cluster(20, &all(6), (4, 2, 64), false, &all(6), |_| {});
    for i in 0..3 {
        put_full(&mut s, POOL, &format!("o{i}"), &payload(i, 400));
    }
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(lead.pgid);
    let victim = s.acting_of(lead.pgid)[..4]
        .iter()
        .copied()
        .find(|o| *o != prim)
        .unwrap();
    let vspg = s.spg_on(victim, POOL, 0);
    s.nodes
        .get_mut(&victim)
        .unwrap()
        .store
        .pgs
        .get_mut(&vspg)
        .unwrap()
        .objects
        .remove(&hobj(POOL, "o1"));
    scrub(&mut s, POOL);
    let r = records(&s, POOL);
    assert_eq!(
        r.keys().cloned().collect::<Vec<_>>(),
        [hobj(POOL, "o0"), hobj(POOL, "o2")]
    );
}

/// The receiver drops (counts, never answers) a fingerprint message outside an open deep scrub chunk, from the wrong
/// OSD for its shard, for another chunk, or with entries that name a raw index of another shard.
#[test]
fn the_receiver_drops_what_does_not_belong_to_the_open_chunk() {
    use denc::types::{Eversion, ShardId};
    use replwire::{EcFpEntry, MOSDDedupEcFp, ReplMsg};
    let mut s = cluster(21, &all(6), (4, 2, 64), false, &all(6), |c| {
        c.scrub.chunk_min = 6;
        c.scrub.chunk_max = 6;
        c.scrub.slice_bytes = 1;
    });
    for i in 0..6 {
        put_full(&mut s, POOL, &format!("o{i}"), &payload(i, 400));
    }
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(lead.pgid);
    let acting = s.acting_of(lead.pgid);
    let from_shard = acting.iter().position(|o| *o != prim).unwrap();
    let from = acting[from_shard];
    let epoch = s.epoch();
    let msg = |start, end, shard: usize, j: u8| {
        peering::Body::Repl(ReplMsg::DedupEcFp(MOSDDedupEcFp {
            map_epoch: epoch,
            pgid: lead,
            from_shard: ShardId(shard as i8),
            start,
            end,
            entries: vec![EcFpEntry {
                oid: hobj(POOL, "o0"),
                j,
                len: 100,
                hash: [1; 32],
                zero: false,
                version: Eversion::default(),
            }],
        }))
    };
    // no chunk open
    let (a, b) = (hobj(POOL, "a"), denc::types::Hobject::MAX());
    let m = msg(a.clone(), b.clone(), from_shard, from_shard as u8);
    s.inject(from, prim, m);
    s.run_for(10 * MS);
    assert_eq!(stats(&s, prim).ecfp_dropped, 1);
    // an open chunk
    s.call(prim, |set, now, st| {
        set.request_scrub(now, lead, true, false, st)
    });
    s.run_until(5_000 * MS, "chunk started", |s| {
        s.pg(prim, lead).unwrap().scrub_range().is_some()
    });
    let (start, end) = s.pg(prim, lead).unwrap().scrub_range().unwrap();
    let wrong_osd = acting
        .iter()
        .copied()
        .find(|o| *o != prim && *o != from)
        .unwrap();
    let bad = [
        (
            wrong_osd,
            msg(start.clone(), end.clone(), from_shard, from_shard as u8),
        ),
        (from, msg(a, b, from_shard, from_shard as u8)),
        (from, msg(start.clone(), end.clone(), from_shard, 4)),
        (
            from,
            msg(
                start.clone(),
                end.clone(),
                from_shard,
                (from_shard as u8 + 1) % 4,
            ),
        ),
    ];
    for (osd, m) in bad {
        s.inject(osd, prim, m);
    }
    s.run_for(5 * MS);
    assert_eq!(stats(&s, prim).ecfp_dropped, 5);
    assert!(
        s.pg(prim, lead).unwrap().scrub_range().is_some(),
        "the chunk was still open"
    );
    s.run_until(60_000 * MS, "scrub finished", |s| {
        !s.pg(prim, lead).unwrap().scrub_running()
    });
    // the chunk's own, real fingerprints were unharmed
    assert_eq!(records(&s, POOL).len(), 6);
}

fn shard_oi(s: &Sim, osd: i32, name: &str) -> replwire::ObjectInfo {
    let spg = s.spg_on(osd, POOL, 0);
    denc::from_slice(
        &s.nodes[&osd].store.pgs[&spg].objects[&hobj(POOL, name)].xattrs[b"_".as_slice()],
    )
    .unwrap()
}

/// The harness supplies the op layer's new OI. Exercise its preservation and fan-out by the optimized generator,
/// including metadata-only transactions. This does not independently test the client op executor's version allocator.
#[test]
fn optimized_mutations_advance_primary_and_match_every_shard_version() {
    let mut s = cluster(71, &all(5), (3, 2, 4096), true, &all(5), |_| {});
    let mut d = payload(9, 3 * 4096 + 23);
    put_full(&mut s, POOL, "versions", &d);
    let prim = s.primary_of(s.lead_spg(POOL, 0).pgid);
    let mut previous = shard_oi(&s, prim, "versions").version;
    for step in 0..7 {
        // Scrub before each mutation: the saved record must become stale even when the local payload is unchanged.
        scrub(&mut s, POOL);
        let old_record = records(&s, POOL)[&hobj(POOL, "versions")].2;
        assert_eq!(old_record, previous);
        let ops = match step {
            0 => {
                d[4096 + 7..4096 + 17].fill(0xEE);
                vec![EcOp::Write(4103, vec![0xEE; 10])]
            }
            1 => {
                let at = d.len();
                d.extend_from_slice(&[0xAB; 19]);
                vec![EcOp::Write(at as u64, vec![0xAB; 19])]
            }
            2 => {
                d.truncate(d.len() - 11);
                vec![EcOp::Trunc(d.len() as u64)]
            }
            3 => {
                d[4096..8192].fill(0);
                vec![EcOp::Zero(4096, 4096)]
            }
            4 => {
                d[8200..8219].fill(0);
                vec![EcOp::Zero(8200, 19)]
            }
            5 => vec![EcOp::Attr("_user", b"changed".to_vec())],
            _ => vec![EcOp::OmapSet(vec![(b"key".to_vec(), b"value".to_vec())])],
        };
        put(&mut s, POOL, "versions", ops, d.len() as u64);
        let oi = shard_oi(&s, prim, "versions");
        assert!(oi.version > previous, "step {step}");
        assert_ne!(
            old_record, oi.version,
            "old record fails the eversion equality check"
        );
        for (j, osd) in s.acting_of(s.lead_spg(POOL, 0).pgid).iter().enumerate() {
            assert_eq!(
                ecback::version_for_shard(&oi, j as u32),
                shard_oi(&s, *osd, "versions").version,
                "step {step}, shard {j}"
            );
        }
        if matches!(step, 0 | 3 | 4 | 5 | 6) {
            assert!(
                !oi.shard_versions.is_empty(),
                "step {step} skips an NP data shard"
            );
        }
        scrub(&mut s, POOL);
        let r = records(&s, POOL)[&hobj(POOL, "versions")];
        assert_eq!(
            (r.1, r.2),
            (logical_f(&d, 3, 4096), oi.version),
            "step {step}"
        );
        assert_eq!(stats(&s, prim).ec_version_mismatch, 0);
        previous = oi.version;
    }
}

/// Same logical bytes built through actual sparse writes / zero / truncate-extension on the optimized primary.
#[test]
fn optimized_sparse_zero_and_truncate_extend_group_with_whole_write() {
    let mut s = cluster(72, &all(5), (3, 2, 4096), true, &all(5), |_| {});
    for size in [1usize, 4096 + 17, 3 * 4096 + 29, 7 * 4096 + 5] {
        let mut d = vec![0; size];
        d[0] = 37;
        d[size - 1] = 91;
        let whole = format!("whole{size}");
        let sparse = format!("sparse{size}");
        let trunc = format!("trunc{size}");
        let zero = format!("zero{size}");
        put_full(&mut s, POOL, &whole, &d);
        put(
            &mut s,
            POOL,
            &sparse,
            vec![EcOp::Touch, EcOp::Write(0, vec![d[0]])],
            1,
        );
        put(
            &mut s,
            POOL,
            &sparse,
            vec![EcOp::Write((size - 1) as u64, vec![91])],
            size as u64,
        );
        put_full(&mut s, POOL, &trunc, &payload(2, size + 8192));
        put(
            &mut s,
            POOL,
            &trunc,
            vec![EcOp::Trunc(1), EcOp::Write(0, vec![d[0]])],
            1,
        );
        put(
            &mut s,
            POOL,
            &trunc,
            vec![
                EcOp::Trunc(size as u64),
                EcOp::Write((size - 1) as u64, vec![91]),
            ],
            size as u64,
        );
        put_full(&mut s, POOL, &zero, &payload(4, size));
        put(
            &mut s,
            POOL,
            &zero,
            vec![
                EcOp::Zero(0, size as u64),
                EcOp::Write(0, vec![d[0]]),
                EcOp::Write((size - 1) as u64, vec![91]),
            ],
            size as u64,
        );
        scrub(&mut s, POOL);
        let want = logical_f(&d, 3, 4096);
        for name in [&whole, &sparse, &trunc, &zero] {
            assert_eq!(f_of(&s, POOL, name), Some(want), "{name}");
        }
    }
}

/// Install the on-disk result specified for a classic optimized partial write (ec-optimized 3, 4.4): current OI on
/// PC shards, older `_` on skipped NP shards, version overrides only on PC OI. No classic code or wire oracle runs.
#[test]
fn classic_shaped_optimized_state_records_and_rejects_mismatched_reports() {
    let mut s = cluster(73, &all(5), (3, 2, 4096), true, &all(5), |_| {});
    let d = payload(5, 3 * 4096 + 17);
    put_full(&mut s, POOL, "classic", &d);
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(lead.pgid);
    let acting = s.acting_of(lead.pgid);
    let old = shard_oi(&s, acting[1], "classic").version;
    put(
        &mut s,
        POOL,
        "classic",
        vec![EcOp::Attr("_user", b"classic mutation".to_vec())],
        d.len() as u64,
    );
    let head = shard_oi(&s, prim, "classic").version;
    assert!(head > old);
    for (j, osd) in acting.iter().enumerate() {
        let spg = s.spg_on(*osd, POOL, 0);
        let mut oi = shard_oi(&s, *osd, "classic");
        if j == 1 || j == 2 {
            oi.version = old;
            oi.shard_versions.clear();
        } else {
            oi.prior_version = old;
            oi.shard_versions.insert(denc::types::ShardId(1), old);
            oi.shard_versions.insert(denc::types::ShardId(2), old);
        }
        s.nodes
            .get_mut(osd)
            .unwrap()
            .store
            .pgs
            .get_mut(&spg)
            .unwrap()
            .objects
            .get_mut(&hobj(POOL, "classic"))
            .unwrap()
            .xattrs
            .insert(b"_".to_vec(), denc::to_vec(&oi).unwrap());
    }
    // The corresponding log state uses {raw 0, parity} as written_shards and sparse NP logs (4.4-4.5).
    let log = &s.nodes[&prim].store.pgs[&lead].p.log;
    let entry = log.log.iter().find(|e| e.version == head).unwrap();
    for shard in 0..5 {
        assert_eq!(
            ecback::shard_set_contains(&entry.written_shards, shard),
            !matches!(shard, 1 | 2)
        );
    }
    for osd in &acting[1..3] {
        let spg = s.spg_on(*osd, POOL, 0);
        assert_eq!(s.nodes[osd].store.pgs[&spg].p.log.head, old);
    }
    // Rebuild the primary's PgSet from the installed disk state (simulator only); no warm extent cache survives.
    s.restart(prim);
    s.run_until(60_000 * MS, "classic-shaped state activated", |s| {
        s.pool_clean(POOL)
    });
    assert_eq!(s.primary_of(lead.pgid), prim);
    let oi = shard_oi(&s, prim, "classic");
    for (j, osd) in acting.iter().enumerate() {
        assert_eq!(
            ecback::version_for_shard(&oi, j as u32),
            shard_oi(&s, *osd, "classic").version
        );
    }
    scrub(&mut s, POOL);
    assert_eq!(
        records(&s, POOL)[&hobj(POOL, "classic")].1,
        logical_f(&d, 3, 4096)
    );
    assert_eq!(stats(&s, prim).ec_version_mismatch, 0);
    // Keep the ordinary scrub map consistent; only the fingerprint report carries the wrong eversion.
    for n in s.nodes.values() {
        n.store.ec_records.borrow_mut().clear();
    }
    s.nodes[&acting[1]].store.ec_fp_skew.set(true);
    scrub(&mut s, POOL);
    assert!(records(&s, POOL).is_empty());
    assert_eq!(stats(&s, prim).ec_version_mismatch, 1);
    s.nodes[&acting[1]].store.ec_fp_skew.set(false);
    // A subsequent croit-flashstore-osd partial write preserves the skipped versions of the classic-shaped object.
    put(
        &mut s,
        POOL,
        "classic",
        vec![EcOp::Attr("_user", b"new primary".to_vec())],
        d.len() as u64,
    );
    assert!(shard_oi(&s, prim, "classic").version > head);
    scrub(&mut s, POOL);
    assert_eq!(f_of(&s, POOL, "classic"), Some(logical_f(&d, 3, 4096)));
}
