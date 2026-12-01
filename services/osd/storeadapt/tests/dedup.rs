// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup info collection over the NVMe store (adr 0593-dedup-deep-scrub-reformat, doc/spec/dedup-collection.md 9): records
//! from the primary's deep scrub only, digests over multi-read objects, no record for an object changed during its read,
//! sharded listing, prune, all-zero objects, clear and stats.
mod common;
use common::*;
use denc::types::*;
use peering::store::{DedupEntry, DedupListReq, PgStoreOps, StoreOp, StoreTxn, merge_dedup_parts};
use replwire::txn::*;
use sha2::Digest;
use std::collections::BTreeMap;
use store::obj::{OTxn, StoreCfg, TOp, dedup::RecordValue};

fn hobj(s: SpgT, name: &str, hash: u32) -> Hobject {
    Hobject::new(
        name.as_bytes(),
        SnapId::NOSNAP,
        hash,
        s.pgid.pool as i64,
        b"",
    )
}

fn ticket(h: &Hobject, ev: Eversion, len: usize) -> peering::store::DedupTicket {
    use std::hash::{Hash, Hasher};
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    h.hash(&mut hash);
    ev.hash(&mut hash);
    let mut ticket = peering::store::DedupTicket::new(len as u64);
    ticket.id = hash.finish();
    ticket
}

fn write(ad: &mut Ad, s: SpgT, h: &Hobject, off: u64, d: &[u8]) {
    write_at(ad, s, h, off, d, Eversion::new(7, 19));
}

fn write_at(ad: &mut Ad, s: SpgT, h: &Hobject, off: u64, d: &[u8], ver: Eversion) {
    let cache = ad.dedup_write_cfg(s).is_some() && off == 0;
    write_cached_at(ad, s, h, off, d, ver, cache);
}

fn write_cached_at(
    ad: &mut Ad,
    s: SpgT,
    h: &Hobject,
    off: u64,
    d: &[u8],
    ver: Eversion,
    cache: bool,
) {
    let g = storeadapt::gh(s, h);
    let mut b = Transaction::new();
    let c = b.coll(&CollT::Pg(s));
    let o = b.obj(&g);
    b.push(
        c,
        TxnOp::Write {
            oid: o,
            off,
            data: Data::new(d),
        },
    );
    let size = opexec::ObjView::ov_stat(ad, s, h)
        .unwrap()
        .unwrap_or(0)
        .max(off + d.len() as u64);
    // Keep the fixture's PG version fixed so the mid-read write case exercises the store-local DataVersion guard.
    let oi = oi_bytes(h, ver, size);
    b.push(
        c,
        TxnOp::SetAttr {
            oid: o,
            name: b"_",
            value: &oi,
        },
    );
    let mut t = StoreTxn::default();
    t.ops.push(StoreOp::ApplyTxn {
        middle: Default::default(),
        data: b.encode_v9().unwrap().into(),
    });
    if cache {
        t.ops.push(StoreOp::CacheWrite {
            soid: h.clone(),
            id: ticket(h, ver, d.len()).id,
        });
    }
    ad.try_submit(&store::Mounting::for_tests(), s, &t).unwrap();
}

fn step(ad: &Ad) {
    let mut done = Vec::new();
    ad.poll_store(&mut done);
    ad.with_store(|st| st.idle());
}

/// `bluestore dedup stats` of this core driven to its answer: the scan's steps and the store's polls (the command's
/// driver path, adr 0756 step 10).
fn stats(ad: &Ad, pool: i64) -> (u64, u64) {
    let mut s = peering::store::DedupStats::default();
    for _ in 0..10_000 {
        match ad.dedup_stats_step(pool, &mut s).expect("stats scan") {
            true => {
                ad.dedup_stats_end(&mut s);
                return (s.bytes, s.entries);
            }
            false => step(ad),
        }
    }
    panic!("the stats scan did not finish");
}

/// `bluestore dedup clear` of this core driven to its queued txns' durable ack (adr 0756 step 10, form Q).
fn clear(ad: &Ad, pool: i64) -> Result<(), String> {
    let Some(id) = ad.dedup_clear_start(pool) else {
        return Ok(());
    };
    for _ in 0..10_000 {
        step(ad);
        if let Some((t, r)) = ad.dedup_clear_poll() {
            assert_eq!(t, id, "one clear started");
            return r;
        }
    }
    panic!("the clear did not finish");
}

fn deep_scrub(
    ad: &Ad,
    s: SpgT,
    primary: bool,
) -> BTreeMap<Hobject, replwire::scrubmsgs::ScrubObject> {
    ad.scrub_role(s, primary);
    let mut start = Hobject::MIN();
    let mut objects = BTreeMap::new();
    for _ in 0..10_000 {
        step(ad);
        let p = ad
            .scrub_slice(s, &start, &Hobject::MAX(), true, 64, 1 << 20)
            .expect("scrub slice");
        objects.extend(p.objects);
        match p.next {
            Some(n) => start = n,
            None => {
                ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
                    .unwrap();
                return objects;
            }
        }
    }
    panic!("scrub did not finish");
}

/// Every record of `pool`: each of 32 digest shards listed one record per call, like the fork's test.
fn records(ad: &Ad, pool: i64, retrieve_after_ns: u64, remove_before_ns: u64) -> Vec<DedupEntry> {
    let mut all = Vec::new();
    for shard in 0..32 {
        let mut after = Vec::new();
        for _ in 0..1000 {
            let r = DedupListReq {
                primary_pgs: vec![true].into(),
                pool,
                shard,
                shard_bits: 5,
                after: after.clone(),
                max: 1,
                retrieve_after_ns,
                remove_before_ns,
                max_duration_s: 0.0,
                max_examined: 0,
            };
            let part = ad.dedup_list(&r).unwrap().unwrap();
            let (entries, next, done) = merge_dedup_parts(vec![part], 1);
            for e in &entries {
                assert_eq!(
                    (e.digest[0] >> 3) as u32,
                    shard,
                    "the record belongs to its shard"
                );
            }
            all.extend(entries);
            if done {
                break;
            }
            after = next;
        }
    }
    all
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

#[test]
fn primary_records_digests_and_listing_groups_duplicates() {
    let (_d, mut ad, _) = new_adapter(256, 1, 21);
    let s = spg(1, 0);
    ad.submit_create(s);
    assert!(ad.set_pool_reformat(1, "collect_csum").is_empty());
    let a = vec![b'a'; 500 << 10];
    let a3 = vec![b'a'; (500 << 10) / 3];
    let (h1, h2, h3) = (
        hobj(s, "obj", 0x11),
        hobj(s, "obj2", 0x22),
        hobj(s, "obj3", 0x33),
    );
    write(&mut ad, s, &h1, 0, &a);
    write(&mut ad, s, &h2, 0, &a);
    write(&mut ad, s, &h3, 0, &a3);
    // tracking was switched on with the engines: the first scrub records every object
    deep_scrub(&ad, s, true);
    assert_eq!(records(&ad, 1, 0, 0).len(), 3);
    clear(&ad, 1).unwrap();
    // The session cutoff must use the very same clock as collected records.
    let t0 = ad
        .dedup_wall_ns()
        .expect("dedup collector supplies its wall clock");
    // a replica's map never records
    deep_scrub(&ad, s, false);
    assert!(records(&ad, 1, 0, 0).is_empty());
    deep_scrub(&ad, s, true);
    let r = records(&ad, 1, t0, 0);
    assert_eq!(r.len(), 3);
    let mut by_digest: BTreeMap<Vec<u8>, Vec<u32>> = BTreeMap::new();
    for e in &r {
        assert_eq!(e.digest.len(), 32, "SHA-256");
        assert_eq!(e.digest_alg, 1, "SHA-256 code");
        assert_eq!(e.key[8 + 1 + 32], 1, "the algorithm code after the digest");
        by_digest
            .entry(e.digest.clone())
            .or_default()
            .push(e.hash_key.reverse_bits());
    }
    assert_eq!(by_digest.len(), 2);
    let dup = &by_digest[&sha2::Sha256::digest(&a).to_vec()];
    let mut dup = dup.clone();
    dup.sort();
    assert_eq!(dup, [0x11, 0x22]);
    assert_eq!(by_digest[&sha2::Sha256::digest(&a3).to_vec()], [0x33]);
    // nothing newer than now
    assert!(records(&ad, 1, now_ns(), 0).is_empty());
    // other pools see nothing
    assert!(records(&ad, 2, 0, 0).is_empty());
    // stats and clear
    let (bytes, n) = stats(&ad, 1);
    assert!(n == 3 && bytes > 3 * 40, "{bytes} {n}");
    clear(&ad, 1).unwrap();
    let (pointer_bytes, records_left) = stats(&ad, 1);
    assert_eq!(records_left, 0);
    assert!(pointer_bytes > 0, "clear leaves pointers counted in bytes");
    assert!(records(&ad, 1, 0, 0).is_empty());
}

#[test]
fn rescrub_skips_current_records_and_rehashes_changed_data() {
    let (_d, mut ad, _) = new_adapter(256, 1, 24);
    let s = spg(1, 0);
    let c = CollT::Pg(s);
    let h = hobj(s, "obj", 0x11);
    let (a, b) = (vec![b'a'; 1500 << 10], vec![b'b'; 1500 << 10]);
    ad.submit_create(s);
    ad.set_pool_reformat(1, "collect_csum");
    write(&mut ad, s, &h, 0, &a);
    let check_crc = |objects: &BTreeMap<Hobject, replwire::scrubmsgs::ScrubObject>, data| {
        let o = &objects[&h];
        assert!(o.digest_present && !o.read_error);
        assert_eq!(
            o.digest,
            replwire::scrubmsgs::data_digest_update(replwire::scrubmsgs::DIGEST_SEED, data)
        );
    };
    let first = deep_scrub(&ad, s, true);
    check_crc(&first, &a);
    let record = |ad: &Ad| {
        let entries = records(ad, 1, 0, 0);
        assert_eq!(entries.len(), 1);
        let mut key = vec![store::obj::dedup::T_DEDUP];
        key.extend_from_slice(&entries[0].key);
        let value = ad.dedup_record(s, &key).unwrap().unwrap();
        (key, value)
    };
    let old = record(&ad);
    let cutoff = ad.dedup_wall_ns().unwrap();
    assert_eq!(deep_scrub(&ad, s, true), first);
    let (key, value) = record(&ad);
    assert_eq!(key, old.0);
    let mut expected = RecordValue::decode(&old.1).unwrap();
    assert!(expected.ts_ns < cutoff);
    let refreshed = RecordValue::decode(&value).unwrap();
    assert!(refreshed.ts_ns >= cutoff);
    expected.ts_ns = refreshed.ts_ns;
    assert_eq!(value, expected.encode());

    let listed = records(&ad, 1, cutoff, 0);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].key, key[1..]);
    assert_eq!(listed[0].ts_ns, refreshed.ts_ns);
    // Suppress returns so take-before-remove cannot mask an erroneous prune.
    assert!(records(&ad, 1, u64::MAX, cutoff).is_empty());
    assert_eq!(record(&ad), (key, value));
    assert_eq!(ad.dedup_counters().current_skipped.get(), 1);
    assert_eq!(ad.dedup_counters().recorded.get(), 2);

    write(&mut ad, s, &h, 0, &b);
    assert!(
        records(&ad, 1, 0, 0).is_empty(),
        "mutation removes the record"
    );
    let changed = deep_scrub(&ad, s, true);
    check_crc(&changed, &b);
    assert_eq!(changed, deep_scrub(&ad, s, false));
    assert_eq!(ad.dedup_counters().recorded.get(), 3);
    assert_eq!(
        records(&ad, 1, 0, 0)[0].digest,
        sha2::Sha256::digest(&b).to_vec()
    );

    // Keep the pointer and place the older data state at its key to simulate a stale record.
    let (key, value) = record(&ad);
    let old = RecordValue::decode(&old.1).unwrap();
    let current = RecordValue::decode(&value).unwrap();
    assert_eq!(old.dv_gen, current.dv_gen);
    assert_ne!(old.dv, current.dv);
    let stale = RecordValue {
        dv: old.dv,
        ..current.clone()
    };
    ad.with_store(|st| {
        let mut t = OTxn::new();
        t.push(TOp::DedupKv {
            shard: st.shard_of(&c) as u32,
            puts: vec![(key.clone(), stale.encode())],
            dels: Vec::new(),
            del_range: None,
        });
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    });
    assert_eq!(deep_scrub(&ad, s, true), changed);
    assert_eq!(ad.dedup_counters().current_skipped.get(), 1);
    assert_eq!(ad.dedup_counters().recorded.get(), 4);
    let (new_key, value) = record(&ad);
    assert_eq!(new_key, key);
    assert_eq!(RecordValue::decode(&value).unwrap().dv, current.dv);
}

/// Data version tracking follows the pool's engines: enabling switches the existing PGs of the pool on at once (no scrub
/// needed), a PG created later tracks from its creation, disabling switches the PGs off again.
#[test]
fn tracking_follows_the_pool_engines_without_a_scrub() {
    let (_d, mut ad, _) = new_adapter(256, 1, 31);
    let (s0, s1, s2) = (spg(1, 0), spg(1, 1), spg(1, 2));
    let tracking = |ad: &Ad, s: SpgT| ad.with_store(|st| st.coll_dv_on(&CollT::Pg(s))).unwrap();
    ad.submit_create(s0);
    let a = vec![b'a'; 64 << 10];
    write(&mut ad, s0, &hobj(s0, "o1", 0x11), 0, &a);
    write(&mut ad, s0, &hobj(s0, "o2", 0x22), 0, &a);
    assert_eq!(tracking(&ad, s0), Some(false));
    assert!(ad.set_pool_reformat(1, "collect_csum").is_empty());
    // the store's first switch-on queues FEAT_DEDUP (adr 0756 step 11): the switch txn applies once the bit is durable,
    // no scrub needed
    for _ in 0..100 {
        if tracking(&ad, s0) == Some(true) {
            break;
        }
        step(&ad);
    }
    assert_eq!(
        tracking(&ad, s0),
        Some(true),
        "switched on with the engines"
    );
    // one deep scrub of a PG that never had one records every object
    deep_scrub(&ad, s0, true);
    assert_eq!(records(&ad, 1, 0, 0).len(), 2);
    // a PG created after enabling tracks from its creation and records on its first scrub
    ad.submit_create(s1);
    assert_eq!(tracking(&ad, s1), Some(true));
    write(&mut ad, s1, &hobj(s1, "p1", 0x33), 0, &a);
    deep_scrub(&ad, s1, true);
    assert_eq!(records(&ad, 1, 0, 0).len(), 3);
    // other pools are not switched
    ad.submit_create(spg(2, 0));
    assert_eq!(tracking(&ad, spg(2, 0)), Some(false));
    // disabling switches every PG of the pool off, PGs created afterwards do not track
    assert!(ad.set_pool_reformat(1, "").is_empty());
    assert_eq!(tracking(&ad, s0), Some(false));
    assert_eq!(tracking(&ad, s1), Some(false));
    ad.submit_create(s2);
    assert_eq!(tracking(&ad, s2), Some(false));
}

/// The first engines push after a restart reconciles tracking both ways: a collection left tracking by a pool disabled
/// while the OSD was down switches off, one of a pool enabled while down switches on.
#[test]
fn restart_reconciles_tracking_with_the_engines_it_finds() {
    let (disk, ad, sim) = new_adapter(256, 1, 37);
    let (s_off, s_on) = (spg(1, 0), spg(2, 0));
    ad.submit_create(s_off);
    ad.submit_create(s_on);
    assert!(ad.set_pool_reformat(1, "collect_csum").is_empty());
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    drop(ad);
    // pool 1 is disabled and pool 2 enabled while the OSD is down: the restart pushes those engines
    let (_d, ad) = open(&disk.image(), &sim, &StoreCfg::default());
    let tracking = |ad: &Ad, s: SpgT| ad.with_store(|st| st.coll_dv_on(&CollT::Pg(s))).unwrap();
    assert_eq!(
        tracking(&ad, s_off),
        Some(true),
        "tracking survives the restart"
    );
    assert_eq!(tracking(&ad, s_on), Some(false));
    assert!(ad.set_pool_reformat(1, "").is_empty());
    assert!(ad.set_pool_reformat(2, "collect_csum").is_empty());
    assert_eq!(
        tracking(&ad, s_off),
        Some(false),
        "disabled while down: switched off"
    );
    assert_eq!(
        tracking(&ad, s_on),
        Some(true),
        "enabled while down: switched on"
    );
}

#[test]
fn multi_read_objects_and_changes_during_the_read() {
    let (_d, mut ad, _) = new_adapter(256, 1, 23);
    let s = spg(1, 0);
    ad.submit_create(s);
    ad.set_pool_reformat(1, "collect_csum");
    // 3 MiB: three 1 MiB scrub slices
    let big: Vec<u8> = (0..3u32 << 20)
        .map(|i| b'a' + (i / 4096 % 26) as u8)
        .collect();
    let h = hobj(s, "big", 0x44);
    write(&mut ad, s, &h, 0, &big);
    deep_scrub(&ad, s, true);
    let r = records(&ad, 1, 0, 0);
    assert_eq!(r.len(), 1);
    assert_eq!(
        r[0].digest,
        sha2::Sha256::digest(&big).to_vec(),
        "digest of the whole object"
    );
    clear(&ad, 1).unwrap();
    deep_scrub(&ad, s, true);
    assert_eq!(records(&ad, 1, 0, 0).len(), 1);
    clear(&ad, 1).unwrap();
    // a write lands between the first and the second slice of the object: no record
    ad.scrub_role(s, true);
    let mut p = ad
        .scrub_slice(s, &Hobject::MIN(), &Hobject::MAX(), true, 64, 1 << 20)
        .expect("scrub slice");
    assert!(p.objects.is_empty(), "parked inside the object");
    write(&mut ad, s, &h, 1 << 20, &[b'x'; 4096]);
    let mut start = p.next.take().unwrap();
    loop {
        step(&ad);
        let q = ad
            .scrub_slice(s, &start, &Hobject::MAX(), true, 64, 1 << 20)
            .expect("scrub slice");
        match q.next {
            Some(n) => start = n,
            None => break,
        }
    }
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    assert!(records(&ad, 1, 0, 0).is_empty());
    assert!(ad.dedup_counters().dropped.get() >= 1);
    // empty objects are never recorded
    let e = hobj(s, "empty", 0x55);
    write(&mut ad, s, &e, 0, &[]);
    deep_scrub(&ad, s, true);
    let r = records(&ad, 1, 0, 0);
    assert!(r.iter().all(|x| x.hash_key.reverse_bits() != 0x55));
}

#[test]
fn all_zero_objects_are_recorded_only_when_enabled() {
    let (_d, mut ad, _) = new_adapter(256, 1, 29);
    let s = spg(1, 0);
    ad.submit_create(s);
    ad.set_pool_reformat(1, "collect_csum");
    let n = 300 << 10;
    let mut tail = vec![0u8; n];
    tail[n - 1] = 1;
    let (hz, hs, ht, hd) = (
        hobj(s, "zeros", 0x71),
        hobj(s, "sparse", 0x72),
        hobj(s, "tail", 0x73),
        hobj(s, "data", 0x74),
    );
    write(&mut ad, s, &hz, 0, &vec![0u8; n]);
    // only the last byte written: the rest reads back as zeros (holes), the object is all zero
    write(&mut ad, s, &hs, (n - 1) as u64, &[0]);
    write(&mut ad, s, &ht, 0, &tail);
    write(&mut ad, s, &hd, 0, &vec![b'x'; n]);
    let hashes = |ad: &Ad| {
        let mut v: Vec<u32> = records(ad, 1, 0, 0)
            .iter()
            .map(|e| e.hash_key.reverse_bits())
            .collect();
        v.sort();
        v
    };
    assert!(!ad.dedup_zero_objects(), "off by default");
    deep_scrub(&ad, s, true);
    clear(&ad, 1).unwrap();
    let skipped = ad.dedup_counters().zero_skipped.get();
    deep_scrub(&ad, s, true);
    assert_eq!(
        hashes(&ad),
        vec![0x73, 0x74],
        "one non-zero byte at the end is enough"
    );
    assert_eq!(ad.dedup_counters().zero_skipped.get() - skipped, 2);
    clear(&ad, 1).unwrap();
    ad.set_dedup_zero_objects(true);
    deep_scrub(&ad, s, true);
    assert_eq!(hashes(&ad), vec![0x71, 0x72, 0x73, 0x74]);
    let r = records(&ad, 1, 0, 0);
    let zd = |h: u32| {
        r.iter()
            .find(|e| e.hash_key.reverse_bits() == h)
            .unwrap()
            .digest
            .clone()
    };
    assert_eq!(
        zd(0x71),
        zd(0x72),
        "written zeros and holes are the same content"
    );
    assert_eq!(zd(0x71), sha2::Sha256::digest(vec![0u8; n]).to_vec());

    let cutoff = ad.dedup_wall_ns().unwrap();
    ad.set_dedup_zero_objects(false);
    deep_scrub(&ad, s, true);
    let refreshed = records(&ad, 1, cutoff, 0);
    assert_eq!(refreshed.len(), 2);
    assert!(refreshed.iter().all(|e| e.hash_key.reverse_bits() >= 0x73));
    for e in records(&ad, 1, 0, 0)
        .iter()
        .filter(|e| e.hash_key.reverse_bits() <= 0x72)
    {
        assert_eq!(e, r.iter().find(|old| old.key == e.key).unwrap());
    }
    assert_eq!(hashes(&ad), vec![0x71, 0x72, 0x73, 0x74]);
    assert_eq!(ad.dedup_counters().current_skipped.get(), 2);
    assert_eq!(ad.dedup_counters().zero_skipped.get() - skipped, 4);

    let cutoff = ad.dedup_wall_ns().unwrap();
    ad.set_dedup_min_object(n as u64 + 1);
    deep_scrub(&ad, s, true);
    assert!(records(&ad, 1, cutoff, 0).is_empty());
    assert_eq!(ad.dedup_counters().small_skipped.get(), 4);
}

#[test]
fn listing_is_bounded_and_resumes() {
    let (_d, mut ad, _) = new_adapter(256, 1, 27);
    let s = spg(1, 0);
    ad.submit_create(s);
    ad.set_pool_reformat(1, "collect_csum");
    for i in 0..40u32 {
        write(
            &mut ad,
            s,
            &hobj(s, &format!("o{i}"), i),
            0,
            &(i + 1).to_le_bytes().repeat(1024), // never all zero (not recorded by default)
        );
    }
    deep_scrub(&ad, s, true);
    clear(&ad, 1).unwrap();
    deep_scrub(&ad, s, true);
    // one pass over the whole pool (0 shard bits), 7 per call: every record exactly once, in key order
    let mut after = Vec::new();
    let mut seen = Vec::new();
    loop {
        let part = ad
            .dedup_list(&DedupListReq {
                primary_pgs: vec![true].into(),
                pool: 1,
                after: after.clone(),
                max: 7,
                ..Default::default()
            })
            .unwrap()
            .unwrap();
        let (e, next, done) = merge_dedup_parts(vec![part], 7);
        assert!(e.len() <= 7);
        seen.extend(e.into_iter().map(|x| x.key));
        if done {
            break;
        }
        after = next;
    }
    assert_eq!(seen.len(), 40);
    assert!(seen.windows(2).all(|w| w[0] < w[1]));
}

/// `bluestore dedup stats` (adr 0756 step 10, form R) over an index many times the metadata cache: the residency leases
/// that pin a batch's index pages end with the batch that consumed them, so a scan of a large index never keeps the
/// pages of every earlier batch pinned (they could not be evicted: memory would grow with the index size).
#[test]
fn stats_scan_releases_each_batchs_residency_leases() {
    use peering::store::StoreReadError;
    use store::obj::dedup::{DigestAlg, RecordValue, key};
    use store::obj::{OTxn, StoreCfg, TOp};

    // far more records than one STATS_BATCH (1024) and many times the cache below
    const N: u64 = 8000;
    let sim = sim_cfg(256, 37);
    let img = fresh_image(&sim, 1, 1024);
    let (disk, ad) = open(&img, &sim, &StoreCfg::default());
    let s = spg(1, 0);
    let recs: Vec<(Vec<u8>, Vec<u8>)> = (0..N)
        .map(|i| {
            let mut d = [0u8; 32];
            d[..8].copy_from_slice(&i.to_be_bytes());
            d[8..].fill(0x5a);
            let val = RecordValue {
                incarnation: i,
                ts_ns: i,
                dv_gen: 1,
                dv: i,
                ev: (0, 0),
                oid: storeadapt::gh(s, &hobj(s, &format!("o{i}"), i as u32)),
            };
            (key(1, DigestAlg::Sha256, &d, i as u32, i), val.encode())
        })
        .collect();
    let want_bytes: u64 = recs.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum();
    ad.submit_create(s);
    ad.with_store(|st| {
        // data version tracking on first: it makes FEAT_DEDUP durable, which the records need
        let mut t = OTxn::new();
        t.push(TOp::SetCollDvTrack {
            cid: CollT::Pg(s),
            on: true,
        });
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
        for c in recs.chunks(500) {
            let mut t = OTxn::new();
            t.push(TOp::DedupKv {
                shard: 0,
                puts: c.to_vec(),
                dels: Vec::new(),
                del_range: None,
            });
            st.commit(&store::Mounting::for_tests(), &t).unwrap();
        }
        st.checkpoint(&store::Mounting::for_tests()).unwrap();
    });
    let img = disk.image();
    drop(ad);
    // remount with a metadata cache far smaller than the index: most of its pages are cold
    let mut cfg = StoreCfg::default();
    cfg.shard.cache_pages = 24;
    let (_d, ad) = open(&img, &sim, &cfg);
    assert_eq!(
        ad.with_store(|st| st.dedup_shards()),
        vec![0],
        "the index shard is mounted"
    );
    let pinned = |ad: &Ad| {
        ad.with_store(|st| {
            st.shards
                .iter()
                .map(|sh| sh.sh.pinned_pages())
                .sum::<usize>()
        })
    };

    // (pinned pages, open leases) left behind by each completed batch, and the peak while a batch waits for its pages
    let mut after: Vec<(usize, usize)> = Vec::new();
    let mut refusals = 0u32;
    let mut peak = 0usize;
    let mut scan = peering::store::DedupStats::default();
    let mut finished = false;
    for _ in 0..100_000u32 {
        match ad.dedup_stats_step(1, &mut scan) {
            Ok(true) => {
                ad.dedup_stats_end(&mut scan);
                finished = true;
                break;
            }
            Ok(false) => {
                after.push((pinned(&ad), ad.with_store(|st| st.leases_open())));
                step(&ad);
            }
            Err(StoreReadError::Later) => {
                refusals += 1;
                peak = peak.max(pinned(&ad));
                step(&ad);
            }
            Err(e) => panic!("stats scan: {e:?}"),
        }
    }
    assert!(finished, "the stats scan did not finish");
    assert_eq!(scan.entries, N, "every record counted");
    assert_eq!(scan.bytes, want_bytes, "every record's bytes counted");
    assert!(
        after.len() >= 4,
        "the scan ran several batches ({})",
        after.len()
    );
    assert!(
        refusals >= after.len() as u32,
        "{refusals} refusals for {} batches: the index was cold",
        after.len()
    );
    assert!(
        peak > 0,
        "a refused batch pins the index pages it waits for"
    );
    assert_eq!(
        after.iter().copied().max(),
        Some((0, 0)),
        "a completed batch keeps its index pages pinned / its leases open: {after:?}"
    );
}

#[test]
fn a_core_that_examines_nothing_keeps_the_cursor() {
    let (_d, ad, _) = new_adapter(256, 1, 29);
    let after = vec![0x80, 0, 0, 0, 0, 0, 0, 1, b':', 0x55];
    // an empty store: completed, and the cursor is the request's
    let part = ad
        .dedup_list(&DedupListReq {
            primary_pgs: vec![true].into(),
            pool: 1,
            after: after.clone(),
            max: 10,
            ..Default::default()
        })
        .unwrap()
        .unwrap();
    assert!(part.completed);
    assert_eq!(part.examined, after);
    // merged with an incomplete core that stopped at the same cursor: the global cursor does not move back
    let stalled = peering::store::DedupListPart {
        examined: after.clone(),
        ..Default::default()
    };
    let (_, next, done) = merge_dedup_parts(vec![part, stalled], 10);
    assert_eq!((next, done), (after, false));
}

#[test]
fn listing_examined_budget_bounds_filtered_and_prune_only_pages() {
    let (_d, mut ad, _) = new_adapter(256, 1, 47);
    let s = spg(1, 0);
    ad.set_pool_reformat(1, "collect_csum");
    ad.submit_create(s);
    for i in 0..18 {
        write(
            &mut ad,
            s,
            &hobj(s, &format!("bounded-{i}"), i + 1),
            0,
            &vec![i as u8 + 1; 4096],
        );
    }
    deep_scrub(&ad, s, true);
    assert_eq!(records(&ad, 1, 0, 0).len(), 18);
    for prune in [false, true] {
        let mut after = Vec::new();
        let mut calls = 0;
        loop {
            let part = ad
                .dedup_list(&DedupListReq {
                    primary_pgs: vec![true].into(),
                    pool: 1,
                    after: after.clone(),
                    max: 1000,
                    max_examined: 3,
                    retrieve_after_ns: u64::MAX,
                    remove_before_ns: if prune { u64::MAX } else { 0 },
                    ..Default::default()
                })
                .unwrap()
                .unwrap();
            ad.with_store(|s| s.sync(&store::Mounting::for_tests()))
                .unwrap();
            calls += 1;
            assert!(part.entries.is_empty());
            assert!(
                part.examined > after,
                "filtered page must make cursor progress"
            );
            assert_eq!(stats(&ad, 1).1, if prune { 18 - 3 * calls } else { 18 });
            if part.completed {
                break;
            }
            after = part.examined;
            assert!(calls < 10);
        }
        assert_eq!(calls, 6);
    }
}

#[test]
fn writes_replace_records_and_prune_uses_value_time_leaving_lazy_pointers() {
    let (_disk, mut ad, _) = new_adapter(256, 1, 43);
    let s = spg(1, 0);
    ad.submit_create(s);
    ad.set_pool_reformat(1, "collect_csum");
    let a = hobj(s, "a", 1);
    let b = hobj(s, "b", 2);
    write(&mut ad, s, &a, 0, &[1; 8192]);
    write(&mut ad, s, &b, 0, &[2; 8192]);
    deep_scrub(&ad, s, true);
    let old = records(&ad, 1, 0, 0);
    let old_a = old
        .iter()
        .find(|e| e.hash_key == a.hash.reverse_bits())
        .unwrap();
    // Tracking off still invalidates: a former primary can receive replicated writes after collection is disabled.
    ad.set_pool_reformat(1, "");
    write(&mut ad, s, &a, 0, &[3; 8192]);
    step(&ad);
    assert_eq!(records(&ad, 1, 0, 0).len(), 1);
    ad.set_pool_reformat(1, "collect_csum");
    deep_scrub(&ad, s, true);
    let fresh = records(&ad, 1, 0, 0);
    let fresh_a = fresh
        .iter()
        .find(|e| e.hash_key == a.hash.reverse_bits())
        .unwrap();
    assert_eq!(fresh_a.onode_id, old_a.onode_id);
    assert_ne!(fresh_a.incarnation, old_a.incarnation);
    assert!(!fresh.iter().any(|e| e.key == old_a.key));
    // Read times from values, independent of key order. Retrieve the newer record and prune only the older one.
    let cutoff = fresh.iter().map(|e| e.ts_ns).max().unwrap();
    let selected = records(&ad, 1, cutoff, cutoff);
    assert_eq!(selected.len(), 1);
    step(&ad);
    let kept = records(&ad, 1, 0, 0);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].key, selected[0].key);
    assert_eq!(ad.dedup_counters().pruned.get(), 1);
    let (bytes, n) = stats(&ad, 1);
    assert_eq!(n, 1);
    clear(&ad, 1).unwrap();
    let (pointer_bytes, n) = stats(&ad, 1);
    assert_eq!(n, 0);
    assert!(pointer_bytes > 0 && pointer_bytes < bytes);
    assert!(
        ad.with_store(|st| st.check(true))
            .unwrap()
            .errors
            .is_empty()
    );
    // The next data writes delete even dangling pointers/flags.
    ad.set_pool_reformat(1, "");
    write(&mut ad, s, &a, 0, &[4; 8192]);
    write(&mut ad, s, &b, 0, &[5; 8192]);
    step(&ad);
    assert_eq!(stats(&ad, 1), (0, 0));
}

#[test]
fn record_fence_is_pending_until_store_reports_durability() {
    let (_disk, mut ad, _) = new_adapter(256, 1, 47);
    let s = spg(1, 0);
    ad.submit_create(s);
    ad.set_pool_reformat(1, "collect_csum");
    write(&mut ad, s, &hobj(s, "o", 1), 0, &[7; 8192]);
    deep_scrub(&ad, s, true);
    let e = records(&ad, 1, 0, 0).pop().unwrap();
    let key = [b"D".as_slice(), &e.key].concat();
    assert!(ad.dedup_record_del(s, &key, e.incarnation));
    assert!(
        ad.dedup_record_pending(s, &key),
        "staging is not durability"
    );
    assert!(ad.dedup_record(s, &key).unwrap().is_none());
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    step(&ad);
    assert!(!ad.dedup_record_pending(s, &key));
}

#[test]
fn oversized_objects_are_not_collected_even_when_zero_collection_is_enabled() {
    let (_d, mut ad, _) = new_adapter(256, 1, 39);
    let s = spg(1, 0);
    ad.submit_create(s);
    ad.set_pool_reformat(1, "collect_csum");
    ad.set_dedup_zero_objects(true);
    let h = hobj(s, "large", 0x79);
    write(&mut ad, s, &h, opwire::dedup_link::DEDUP_MAX_OBJECT, &[1]);
    deep_scrub(&ad, s, true);
    assert_eq!(ad.dedup_counters().large_skipped.get(), 1);
    assert_eq!(ad.dedup_counters().recorded.get(), 0);
    assert_eq!(ad.dedup_counters().zero_skipped.get(), 0);
    assert!(records(&ad, 1, 0, 0).is_empty());
}

#[test]
fn snapshot_clones_are_not_collected() {
    let (_d, mut ad, _) = new_adapter(256, 1, 39);
    let s = spg(1, 0);
    ad.submit_create(s);
    ad.set_pool_reformat(1, "collect_csum");
    let head = hobj(s, "snapped", 0x7d);
    let mut clone = head.clone();
    clone.snap = SnapId(5);
    // same content: only the head may be offered for linking (clones are never linked)
    write(&mut ad, s, &head, 0, &[4; 8192]);
    write(&mut ad, s, &clone, 0, &[4; 8192]);
    deep_scrub(&ad, s, true);
    assert_eq!(ad.dedup_counters().recorded.get(), 1);
    let recs = records(&ad, 1, 0, 0);
    assert_eq!(recs.len(), 1);
}

#[test]
fn objects_below_the_minimum_size_are_not_collected() {
    let (_d, mut ad, _) = new_adapter(256, 1, 39);
    let s = spg(1, 0);
    ad.submit_create(s);
    ad.set_pool_reformat(1, "collect_csum");
    // default: one allocation unit
    write(&mut ad, s, &hobj(s, "small", 0x7a), 0, &[1; 4095]);
    write(&mut ad, s, &hobj(s, "unit", 0x7b), 0, &[2; 4096]);
    deep_scrub(&ad, s, true);
    assert_eq!(ad.dedup_counters().small_skipped.get(), 1);
    assert_eq!(ad.dedup_counters().recorded.get(), 1);
    assert_eq!(ad.dedup_skipped().small, 1);
    // configurable down to any size: the next scrub records the small objects too
    ad.set_dedup_min_object(1);
    write(&mut ad, s, &hobj(s, "tiny", 0x7c), 0, &[3; 100]);
    deep_scrub(&ad, s, true);
    assert_eq!(ad.dedup_counters().small_skipped.get(), 1);
    assert_eq!(records(&ad, 1, 0, 0).len(), 3);
}

#[test]
fn listing_primary_filter_counts_skipped_records_and_resumes() {
    let (_d, mut ad, _) = new_adapter(256, 1, 53);
    ad.set_pool_reformat(1, "collect_csum");
    // pg_num=3: hash 3 folds to PG 1 (stable_mod, not hash % pg_num).
    for (seed, hashes) in [(0, [0, 4, 8]), (1, [1, 3, 7])] {
        let s = spg(1, seed);
        ad.submit_create(s);
        for hash in hashes {
            write(
                &mut ad,
                s,
                &hobj(s, &format!("h{hash}"), hash),
                0,
                &[9; 4096],
            );
        }
        deep_scrub(&ad, s, true);
    }
    let all = records(&ad, 1, 0, 0);
    assert_eq!(all.len(), 6);
    for max in [1, 2] {
        let mut req = DedupListReq {
            pool: 1,
            primary_pgs: vec![false, true, false].into(),
            max,
            max_examined: 2,
            ..Default::default()
        };
        let mut position = 0;
        let mut returned = Vec::new();
        while position < all.len() {
            let part = ad.dedup_list(&req).unwrap().unwrap();
            let mut expected = Vec::new();
            for _ in 0..req.max_examined {
                let e = &all[position];
                position += 1;
                if pgwire::pgmath::object_pg(e.hash_key.reverse_bits(), 3) == 1 {
                    expected.push(e.clone());
                }
                if expected.len() == max || position == all.len() {
                    break;
                }
            }
            assert_eq!(part.entries, expected);
            assert_eq!(part.examined, all[position - 1].key);
            assert_eq!(part.completed, position == all.len());
            returned.extend(part.entries);
            req.after = part.examined;
        }
        let mut hashes: Vec<_> = returned.iter().map(|e| e.hash_key.reverse_bits()).collect();
        hashes.sort();
        assert_eq!(hashes, [1, 3, 7]);
    }
    // Absent pool/map: examine all records, return none, retain them.
    let part = ad
        .dedup_list(&DedupListReq {
            pool: 1,
            max: 10,
            ..Default::default()
        })
        .unwrap()
        .unwrap();
    assert!(part.entries.is_empty());
    assert!(part.completed);
    assert_eq!(part.examined, all.last().unwrap().key);
    assert_eq!(records(&ad, 1, 0, 0), all);
    // Ownership does not suppress the existing timestamp pruning rule.
    ad.dedup_list(&DedupListReq {
        pool: 1,
        max: 10,
        retrieve_after_ns: u64::MAX,
        remove_before_ns: u64::MAX,
        ..Default::default()
    })
    .unwrap()
    .unwrap();
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    assert_eq!(stats(&ad, 1).1, 0);
}

#[test]
fn listing_legacy_pruning_obeys_examined_budget_without_ownership() {
    let (_d, mut ad, _) = new_adapter(256, 1, 59);
    let s = spg(1, 0);
    ad.submit_create(s);
    ad.set_pool_reformat(1, "collect_csum");
    for hash in [1, 2] {
        write(
            &mut ad,
            s,
            &hobj(s, &format!("legacy-{hash}"), hash),
            0,
            &[7; 4096],
        );
    }
    deep_scrub(&ad, s, true);
    let all = records(&ad, 1, 0, 0);
    assert_eq!(all.len(), 2);
    ad.with_store(|st| {
        let cid = CollT::Pg(s);
        let mut puts = Vec::new();
        for e in &all {
            let key = [b"D".as_slice(), &e.key].concat();
            let mut value = st.dedup_get(&cid, &key).unwrap().unwrap();
            value[0] = 1;
            value.drain(33..45); // version 1 has no eversion
            puts.push((key, value));
        }
        let mut txn = store::obj::OTxn::new();
        txn.push(store::obj::TOp::DedupKv {
            shard: st.shard_of(&cid) as u32,
            puts,
            dels: Vec::new(),
            del_range: None,
        });
        st.commit(&store::Mounting::for_tests(), &txn).unwrap();
    });
    let mut req = DedupListReq {
        pool: 1,
        max: 10,
        max_examined: 1,
        ..Default::default()
    };
    for (i, e) in all.iter().enumerate() {
        let part = ad.dedup_list(&req).unwrap().unwrap();
        assert!(part.entries.is_empty());
        assert_eq!(part.examined, e.key);
        assert_eq!(part.completed, i == all.len() - 1);
        req.after = part.examined;
        ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
            .unwrap();
        assert_eq!(stats(&ad, 1).1, (all.len() - i - 1) as u64);
    }
}

#[test]
fn replicated_records_capture_eversion_and_skip_undecodable_object_info() {
    let (_d, mut ad, _) = new_adapter(64, 1, 83);
    let s = spg(1, 0);
    ad.submit_create(s);
    ad.set_pool_reformat(1, "collect_csum");
    let h = hobj(s, "versioned", 0x33);
    write(&mut ad, s, &h, 0, &[1; 8192]);
    deep_scrub(&ad, s, true);
    let r = records(&ad, 1, 0, 0);
    assert_eq!(r.len(), 1);
    let key = [b"D".as_slice(), &r[0].key].concat();
    let value = ad.dedup_record(s, &key).unwrap().unwrap();
    let value = store::obj::dedup::RecordValue::decode(&value).unwrap();
    assert_eq!(value.ev, (7, 19));
    assert_eq!(
        opexec::ObjView::ov_dedup_record(&ad, s, &key)
            .unwrap()
            .unwrap()
            .version,
        Eversion::new(7, 19)
    );
    clear(&ad, 1).unwrap();
    for oi in [Some(b"bad".as_slice()), None] {
        let mut t = Transaction::new();
        let c = t.coll(&CollT::Pg(s));
        let o = t.obj(&storeadapt::gh(s, &h));
        t.push(
            c,
            match oi {
                Some(value) => TxnOp::SetAttr {
                    oid: o,
                    name: b"_",
                    value,
                },
                None => TxnOp::RmAttr { oid: o, name: b"_" },
            },
        );
        ad.try_submit(
            &store::Mounting::for_tests(),
            s,
            &StoreTxn {
                ops: vec![StoreOp::ApplyTxn {
                    middle: Default::default(),
                    data: t.encode_v9().unwrap().into(),
                }],
            },
        )
        .unwrap();
        let dropped = ad.dedup_counters().dropped.get();
        deep_scrub(&ad, s, true);
        assert!(records(&ad, 1, 0, 0).is_empty());
        assert_eq!(ad.dedup_counters().dropped.get(), dropped + 1);
    }
}

// ---- deferred write-time records (doc/spec/dedup-collection.md 13, adr 0593 am. 5) ------------------------------------

const WV: Eversion = Eversion::new(7, 19);

/// An adapter with a collected pool 1 and a record budget of `budget` bytes.
fn wrec_adapter(seed: u64, budget: u64) -> (store::dev::SimDisk, Ad, SpgT) {
    let (d, ad, _) = new_adapter(256, 1, seed);
    let s = spg(1, 0);
    ad.submit_create(s);
    assert!(ad.set_pool_reformat(1, "collect_csum").is_empty());
    ad.set_dedup_write_budget(budget);
    (d, ad, s)
}

/// Offer `h` as the candidate of the write that made it (`ev`), with a copy of `d`.
fn offer(ad: &Ad, s: SpgT, h: &Hobject, ev: Eversion, d: &[u8]) -> bool {
    let Some(mut data) = ad.dedup_admit(d) else {
        return false;
    };
    data.id = ticket(h, ev, d.len()).id;
    ad.dedup_cand_push(
        s,
        0,
        peering::store::DedupCand {
            soid: h.clone(),
            ev,
            data,
        },
    );
    true
}

/// The job to the end while it makes progress: the number of calls that did.
fn drain(ad: &Ad) -> usize {
    let mut n = 0;
    for _ in 0..100_000 {
        step(ad);
        if !ad.dedup_write_run(false, &|_, _| true) {
            if ad.wrec_counters().depth == 0 {
                break;
            }
            continue;
        }
        n += 1;
    }
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    n
}

#[test]
fn evicted_candidates_back_off_without_copying_then_admission_resumes() {
    for handoff_first in [false, true] {
        let (_d, mut ad, s) = wrec_adapter(77, 64 << 20);
        let h = hobj(s, "backoff", 0x11);
        let a = vec![5; 8192];
        assert!(ad.dedup_admit(&a).is_some());
        write(&mut ad, s, &h, 0, &a);
        ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
            .unwrap();
        let push = |ad: &Ad| {
            ad.dedup_cand_push(
                s,
                0,
                peering::store::DedupCand {
                    soid: h.clone(),
                    ev: WV,
                    data: ticket(&h, WV, a.len()),
                },
            )
        };
        if handoff_first {
            push(&ad);
        }
        ad.set_dedup_write_budget(0);
        if handoff_first {
            assert!(ad.dedup_write_run(false, &|_, _| true));
        } else {
            // Eviction may precede the durable handoff too.
            push(&ad);
        }
        let at = ad.with_store(|st| st.clk.t);
        ad.set_dedup_write_budget(64 << 20);
        let copied = ad.wrec_counters().copied_bytes;
        for elapsed in [0, storeadapt::wrec::EVICTION_BACKOFF_NS - 1] {
            ad.with_store(|st| st.clk.t = at + elapsed);
            let admitted = ad.dedup_admit(&a).is_some();
            assert!(!admitted);
            write_cached_at(&mut ad, s, &h, 0, &a, WV, admitted);
            assert_eq!(ad.wrec_counters().copied_bytes, copied);
            ended(&ad);
        }
        ad.with_store(|st| st.clk.t = at + storeadapt::wrec::EVICTION_BACKOFF_NS);
        assert!(ad.dedup_admit(&a).is_some());
        write(&mut ad, s, &h, 0, &a);
        push(&ad);
        drain(&ad);
        let w = ad.wrec_counters();
        assert_eq!(
            (w.dropped_busy, w.dropped_evicted, w.recorded, w.depth),
            (2, 1, 1, 0)
        );
        assert_eq!(w.hashed_bytes, a.len() as u64);
        ended(&ad);
    }
}

#[test]
fn the_deferred_record_is_the_one_a_deep_scrub_makes() {
    let (_d, mut ad, s) = wrec_adapter(61, 64 << 20);
    // the pool collects only with a budget: cfg gates the write path
    assert!(ad.dedup_write_cfg(s).is_some());
    let h = hobj(s, "obj", 0x11);
    let a: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    write(&mut ad, s, &h, 0, &a);
    assert!(offer(&ad, s, &h, WV, &a));
    let w = ad.wrec_counters();
    assert_eq!(
        (w.queued, w.copied_bytes, w.depth),
        (
            1,
            a.len().div_ceil(store::BLK) as u64 * store::BLK as u64,
            1
        )
    );
    assert_eq!(
        w.budget_used,
        a.len().div_ceil(store::BLK) as u64 * store::BLK as u64
    );
    // client work first: nothing runs, nothing is lost
    assert!(!ad.dedup_write_run(true, &|_, _| true));
    assert_eq!(ad.wrec_counters().depth, 1);
    assert!(records(&ad, 1, 0, 0).is_empty());
    // hashed in slices of at most SLICE bytes, a record at the end
    let slices = a.len().div_ceil(storeadapt::wrec::SLICE);
    let mut calls = 0;
    let mut last = 0;
    loop {
        step(&ad);
        if !ad.dedup_write_run(false, &|_, _| true) {
            break;
        }
        calls += 1;
        let h = ad.wrec_counters().hashed_bytes;
        assert!(h - last <= storeadapt::wrec::SLICE as u64);
        last = h;
    }
    assert_eq!(
        calls,
        slices + 1,
        "a call per slice and the one that records"
    );
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    let w = ad.wrec_counters();
    assert_eq!(
        (w.recorded, w.hashed_bytes, w.depth),
        (1, a.len() as u64, 0)
    );
    assert!(
        w.budget_used > 0,
        "the data cache keeps the write for readers"
    );
    let got = records(&ad, 1, 0, 0);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].digest, sha2::Sha256::digest(&a).to_vec());
    // a deep scrub of the same state makes the very same record
    deep_scrub(&ad, s, true);
    let scrubbed = records(&ad, 1, 0, 0);
    assert_eq!(scrubbed.len(), 1);
    let id = |e: &DedupEntry| {
        (
            e.key.clone(),
            e.digest.clone(),
            e.digest_alg,
            e.onode_id,
            e.incarnation,
            e.hash_key,
        )
    };
    assert_eq!(
        id(&scrubbed[0]),
        id(&got[0]),
        "same key and incarnation; only the stamp is newer"
    );
}

#[test]
fn an_overwrite_or_a_deletion_between_queue_and_hash_leaves_no_record() {
    let (_d, mut ad, s) = wrec_adapter(62, 64 << 20);
    let (h1, h2, h3) = (hobj(s, "a", 0x11), hobj(s, "b", 0x22), hobj(s, "c", 0x33));
    let a = vec![b'a'; 20_000];
    for h in [&h1, &h2, &h3] {
        write(&mut ad, s, h, 0, &a);
        assert!(offer(&ad, s, h, WV, &a));
    }
    // h1: a newer version of the object; h2: an overwrite of the data under the same size; h3 stays
    write_at(
        &mut ad,
        s,
        &h1,
        0,
        &vec![b'x'; 20_000],
        Eversion::new(7, 20),
    );
    write_at(&mut ad, s, &h2, 0, &vec![b'y'; 20_000], Eversion::new(8, 1));
    drain(&ad);
    let w = ad.wrec_counters();
    assert_eq!((w.recorded, w.dropped_stale), (1, 2), "{w:?}");
    // Stale jobs do not own cache memory. The cache keeps any surviving runs.
    let r = records(&ad, 1, 0, 0);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].digest, sha2::Sha256::digest(&a).to_vec());
    assert_eq!(r[0].hash_key, 0x33u32.reverse_bits());
    // a deleted object
    let h4 = hobj(s, "d", 0x44);
    write(&mut ad, s, &h4, 0, &a);
    assert!(offer(&ad, s, &h4, WV, &a));
    let mut t = StoreTxn::default();
    t.ops.push(StoreOp::RemoveObject(h4.clone()));
    ad.try_submit(&store::Mounting::for_tests(), s, &t).unwrap();
    drain(&ad);
    let w = ad.wrec_counters();
    assert_eq!(w.dropped_stale, 3);
    // every queued candidate ended in exactly one counter
    assert_eq!(
        w.queued,
        w.recorded
            + w.dropped_evicted
            + w.dropped_stale
            + w.dropped_retry_exhausted
            + w.dropped_error
            + w.dropped_primary
            + w.dropped_zero
            + w.dropped_off
            + w.depth
    );
}

#[test]
fn candidates_of_a_pg_that_is_no_longer_primary_are_dropped() {
    let (_d, mut ad, s) = wrec_adapter(63, 64 << 20);
    let h = hobj(s, "a", 0x11);
    let a = vec![b'a'; 20_000];
    write(&mut ad, s, &h, 0, &a);
    assert!(offer(&ad, s, &h, WV, &a));
    step(&ad);
    assert!(ad.dedup_write_run(false, &|_, _| false), "ended: progress");
    let w = ad.wrec_counters();
    assert_eq!((w.dropped_primary, w.recorded, w.depth), (1, 0, 0));
    assert!(records(&ad, 1, 0, 0).is_empty());
}

#[test]
fn the_budget_the_object_size_and_the_queue_are_bounded_and_counted() {
    // budget 128 KiB: objects up to 16 KiB are copied, eight of them fill it
    let sim = sim_cfg(256, 64);
    let img = fresh_image(&sim, 1, 1024);
    let mut cfg = StoreCfg::default();
    cfg.shard.data_floor_blocks = (128 << 20) / store::BLK as u64;
    let (_d, mut ad) = open(&img, &sim, &cfg);
    let s = spg(1, 0);
    ad.submit_create(s);
    assert!(ad.set_pool_reformat(1, "collect_csum").is_empty());
    ad.set_dedup_write_budget(128 << 10);
    assert!(
        ad.dedup_admit(&vec![1; 16 << 10])
            .is_some_and(|c| c.len == 16 << 10)
    );
    assert!(ad.dedup_admit(&vec![1; (16 << 10) + 1]).is_none());
    // A ticket reserves hashing work. Cache occupancy starts when the write is copied.
    assert!(ad.dedup_admit(&[3; 16]).is_some());
    assert_eq!(ad.wrec_counters().budget_used, 0);
    // no budget, no candidates
    ad.set_dedup_write_budget(0);
    assert!(ad.dedup_write_cfg(s).is_none());
    // Admission stops copying at half a queue; in-flight handoffs can still fill the queue.
    ad.set_dedup_write_budget(64 << 20);
    let h = hobj(s, "q", 0x11);
    write(&mut ad, s, &h, 0, &[5; 4096]);
    let before = ad.wrec_counters();
    for _ in 0..storeadapt::wrec::QUEUE_MAX + 3 {
        offer(&ad, s, &h, WV, &[5; 4096]);
    }
    let w = ad.wrec_counters();
    assert_eq!(
        (w.queued, w.dropped_busy, w.dropped_queue),
        (
            storeadapt::wrec::QUEUE_MAX as u64 / 2,
            storeadapt::wrec::QUEUE_MAX as u64 / 2 + 3,
            0
        )
    );
    assert_eq!(w.budget_used, 4096);
    ended(&ad);
    assert_eq!(w.offered - before.offered, 8195);
    assert_eq!(w.queued - before.queued, 4096);
    assert_eq!(w.dropped_busy - before.dropped_busy, 4099);
    assert!(ad.dedup_write_run(false, &|_, _| true));
    assert_eq!(ad.wrec_counters().depth, 4096);
    assert!(ad.dedup_admit(&[5; 4096]).is_none());
    ended(&ad);
    drain(&ad);
    assert!(ad.wrec_counters().recorded > 0);
    // Refill without admission to model durable handoffs already in flight.
    write(&mut ad, s, &h, 0, &[5; 8192]);
    for _ in 0..storeadapt::wrec::QUEUE_MAX + 3 {
        ad.dedup_cand_push(
            s,
            0,
            peering::store::DedupCand {
                soid: h.clone(),
                ev: WV,
                data: ticket(&h, WV, 8192),
            },
        );
    }
    let w = ad.wrec_counters();
    assert_eq!((w.depth, w.dropped_queue), (8192, 3));
    ended(&ad);
    // turned off: the queue and its copies go
    ad.set_dedup_write_records(false);
    let w = ad.wrec_counters();
    assert_eq!(w.depth, 0);
    assert_eq!(w.dropped_off, storeadapt::wrec::QUEUE_MAX as u64);
    assert!(ad.dedup_write_cfg(s).is_none());
    ad.set_dedup_write_records(true);
    assert!(ad.dedup_write_cfg(s).is_some());
}

#[test]
fn write_record_admission_reserves_unhashed_bytes_through_durability() {
    use storeadapt::wrec::SLICE;

    let (_d, mut ad, s) = wrec_adapter(75, 2 << 20);
    let bound = ad.wrec_counters().budget as usize / 2;
    let data = vec![5; bound / 4];
    assert!(data.len() > SLICE);
    let h = hobj(s, "byte-bound", 0x11);
    write(&mut ad, s, &h, 0, &data);
    assert!(offer(&ad, s, &h, WV, &data));

    let pending: Vec<_> = (0..3).map(|_| ad.dedup_admit(&data).unwrap()).collect();
    assert_eq!(ad.wrec_counters().unhashed_bytes, bound as u64);
    assert!(ad.dedup_admit(&[5; SLICE]).is_none());
    let refused = ad.wrec_counters();
    assert_eq!(refused.dropped_busy, 1);
    assert_eq!(refused.copied_bytes, data.len() as u64);

    assert!(ad.dedup_write_run(false, &|_, _| true));
    assert_eq!(ad.wrec_counters().unhashed_bytes, (bound - SLICE) as u64);
    let replacement = ad.dedup_admit(&[5; SLICE]).unwrap();
    assert!(ad.dedup_admit(&[5; SLICE]).is_none());

    // Abandon an in-flight ticket and the partially hashed candidate.
    drop(replacement);
    ad.set_dedup_write_records(false);
    assert_eq!(ad.wrec_counters().unhashed_bytes, (3 * data.len()) as u64);
    ad.set_dedup_write_records(true);
    let replacement = ad.dedup_admit(&data).unwrap();
    drop((replacement, pending));
    assert_eq!(ad.wrec_counters().unhashed_bytes, 0);
    ended(&ad);
}

#[test]
fn eligibility_follows_the_pool_collection_and_zero_objects() {
    let (_d, ad, s) = wrec_adapter(65, 64 << 20);
    let cfg = ad.dedup_write_cfg(s).unwrap();
    assert_eq!((cfg.min, cfg.max), (4096, 64 << 20));
    assert!(ad.set_pool_reformat(1, "").is_empty());
    assert!(ad.dedup_write_cfg(s).is_none(), "pool without collection");
    assert!(ad.set_pool_reformat(1, "collect_csum").is_empty());
    // an all-zero object is hashed but not recorded (zero objects are off)
    let mut ad = ad;
    let h = hobj(s, "z", 0x11);
    let z = vec![0u8; 8192];
    write(&mut ad, s, &h, 0, &z);
    assert!(offer(&ad, s, &h, WV, &z));
    drain(&ad);
    assert!(records(&ad, 1, 0, 0).is_empty());
    let w = ad.wrec_counters();
    assert_eq!((w.recorded, w.dropped_zero), (0, 1));
}

/// Every offered candidate is pending or has exactly one outcome.
fn ended(ad: &Ad) {
    let w = ad.wrec_counters();
    if w.depth == 0 {
        assert_eq!(w.unhashed_bytes, 0);
    }
    assert_eq!(
        w.offered,
        w.recorded
            + w.dropped_queue
            + w.dropped_budget_full
            + w.dropped_too_large
            + w.dropped_busy
            + w.dropped_evicted
            + w.dropped_stale
            + w.dropped_retry_exhausted
            + w.dropped_error
            + w.dropped_primary
            + w.dropped_zero
            + w.dropped_off
            + w.depth,
        "{w:?}"
    );
}

#[test]
fn a_stale_candidate_never_replaces_the_record_of_a_newer_write() {
    let (w1, w2) = (vec![b'1'; 20_000], vec![b'2'; 20_000]);
    let (e1, e2) = (Eversion::new(7, 19), Eversion::new(7, 20));
    let d2 = sha2::Sha256::digest(&w2).to_vec();
    let only_w2 = |ad: &Ad| {
        let r = records(ad, 1, 0, 0);
        assert_eq!(r.len(), 1, "exactly one record");
        assert_eq!(r[0].digest, d2, "of the newer write");
        r
    };
    for variant in [
        "both",
        "c1-first",
        "c2-dropped",
        "c2-after-scrub",
        "scrub-first",
    ] {
        let (_d, mut ad, s) = wrec_adapter(70, 64 << 20);
        let h = hobj(s, "o", 0x11);
        write_at(&mut ad, s, &h, 0, &w1, e1);
        if variant == "c1-first" {
            // C1 queued right after W1 (its data state is W1's), then W2 and C2
            assert!(offer(&ad, s, &h, e1, &w1));
        }
        if variant != "c2-dropped" {
            assert!(ad.dedup_admit(&w2).is_some());
        }
        write_at(&mut ad, s, &h, 0, &w2, e2);
        match variant {
            // both candidates are queued after both writes were staged: C1 sees W2's data state but W1's version
            "both" | "c2-dropped" | "c2-after-scrub" | "scrub-first" => {
                assert!(offer(&ad, s, &h, e1, &w1));
            }
            _ => {}
        }
        if variant != "c2-dropped" {
            // W2 was admitted before staging; C1's lost receipt must not refuse its durable handoff.
            ad.dedup_cand_push(
                s,
                0,
                peering::store::DedupCand {
                    soid: h.clone(),
                    ev: e2,
                    data: ticket(&h, e2, w2.len()),
                },
            );
        }
        // the deep scrub after W2 records D(hash(W2)) bound to W2's data state
        deep_scrub(&ad, s, true);
        let before = only_w2(&ad);
        // the job: C1 is stale, C2 (if any) records the same record again
        drain(&ad);
        let w = ad.wrec_counters();
        assert_eq!(
            w.dropped_stale + w.dropped_evicted,
            1,
            "{variant}: C1 {w:?}"
        );
        assert_eq!(w.recorded, u64::from(variant != "c2-dropped"), "{variant}");
        let after = only_w2(&ad);
        let id = |e: &DedupEntry| (e.key.clone(), e.digest.clone(), e.onode_id, e.incarnation);
        assert_eq!(
            id(&after[0]),
            id(&before[0]),
            "{variant}: same key, same incarnation"
        );
        ended(&ad);
    }
}

#[test]
fn a_recreated_object_or_a_tracking_switch_makes_the_candidate_stale() {
    let (_d, mut ad, s) = wrec_adapter(71, 64 << 20);
    let a = vec![b'a'; 20_000];
    let ev = Eversion::new(7, 19);
    // delete + recreate with the same bytes and the same version: a new onode id
    let h = hobj(s, "r", 0x11);
    write_at(&mut ad, s, &h, 0, &a, ev);
    assert!(offer(&ad, s, &h, ev, &a));
    let mut t = StoreTxn::default();
    t.ops.push(StoreOp::RemoveObject(h.clone()));
    ad.try_submit(&store::Mounting::for_tests(), s, &t).unwrap();
    write_at(&mut ad, s, &h, 0, &a, ev);
    drain(&ad);
    let w = ad.wrec_counters();
    assert_eq!((w.recorded, w.dropped_stale), (0, 1), "{w:?}");
    assert!(records(&ad, 1, 0, 0).is_empty());
    // tracking off and on again: a new generation
    let h2 = hobj(s, "t", 0x22);
    write_at(&mut ad, s, &h2, 0, &a, ev);
    assert!(offer(&ad, s, &h2, ev, &a));
    assert!(ad.set_pool_reformat(1, "").is_empty());
    assert!(ad.set_pool_reformat(1, "collect_csum").is_empty());
    drain(&ad);
    let w = ad.wrec_counters();
    assert_eq!((w.recorded, w.dropped_stale), (0, 2), "{w:?}");
    assert!(records(&ad, 1, 0, 0).is_empty());
    // A new write captures the new generation; re-offering the old write cannot rebind it.
    write_at(&mut ad, s, &h2, 0, &a, ev);
    assert!(offer(&ad, s, &h2, ev, &a));
    drain(&ad);
    assert_eq!(ad.wrec_counters().recorded, 1);
    ended(&ad);
}

#[test]
fn cold_write_record_metadata_never_uses_blocking_reads() {
    let (_d, mut ad, s) = wrec_adapter(72, 64 << 20);
    let h = hobj(s, "cold", 0x11);
    let data = vec![7; 8192];
    write(&mut ad, s, &h, 0, &data);
    let ident = ad.with_store(|st| {
        st.sync(&store::Mounting::for_tests()).unwrap();
        let ident = st
            .data_version(&CollT::Pg(s), &storeadapt::gh(s, &h))
            .unwrap()
            .unwrap();
        st.checkpoint(&store::Mounting::for_tests()).unwrap();
        assert!(st.drop_metadata_caches() > 0);
        st.set_nb_strict(true);
        st.trace_getattr(Some(CollT::Pg(s)));
        ident
    });
    assert!(offer(&ad, s, &h, WV, &data));
    assert_eq!(
        ad.wrec_counters().depth,
        1,
        "cold push retains the staged identity"
    );
    ad.with_store(|st| {
        assert!(
            st.take_getattr_trace().is_empty(),
            "push must not probe metadata"
        )
    });
    // Cold checks retry; busy iterations must not consume the bounded retry allowance.
    ad.with_store(|st| st.trace_getattr(Some(CollT::Pg(s))));
    for _ in 0..8 {
        assert!(!ad.dedup_write_run(false, &|_, _| true));
        for _ in 0..20 {
            assert!(!ad.dedup_write_run(true, &|_, _| true));
        }
        step(&ad);
    }
    ad.with_store(|st| {
        st.take_getattr_trace();
    });
    drain(&ad);
    let w = ad.wrec_counters();
    assert_eq!(
        (w.recorded, w.dropped_stale, w.dropped_retry_exhausted),
        (1, 0, 0),
        "{w:?}"
    );
    ad.with_store(|st| {
        st.set_nb_strict(false);
        assert_eq!(
            st.data_version(&CollT::Pg(s), &storeadapt::gh(s, &h))
                .unwrap(),
            Some(ident)
        );
        let old = st.begin_nonblock();
        assert!(!old.0, "previous blocking mode restored");
        st.end_nonblock(old);
    });
    ended(&ad);
}

#[test]
fn three_hundred_whole_writes_on_one_core_record_when_idle() {
    let (_d, mut ad, s) = wrec_adapter(73, 64 << 20);
    let data = vec![9; 8192];
    for i in 0..300 {
        let h = hobj(s, &format!("batch-{i}"), i);
        write(&mut ad, s, &h, 0, &data);
        ad.with_store(|st| {
            st.checkpoint(&store::Mounting::for_tests()).unwrap();
            assert!(st.drop_metadata_caches() > 0);
            st.set_nb_strict(true);
        });
        assert!(offer(&ad, s, &h, WV, &data));
        assert!(!ad.dedup_write_run(true, &|_, _| true));
        ad.with_store(|st| st.set_nb_strict(false));
    }
    ad.with_store(|st| st.set_nb_strict(true));
    drain(&ad);
    assert_eq!(ad.wrec_counters().recorded, 300, "{:?}", ad.wrec_counters());
    ad.with_store(|st| st.set_nb_strict(false));
    assert_eq!(records(&ad, 1, 0, 0).len(), 300);
    ended(&ad);
}

#[test]
fn refused_write_record_loads_exhaust_retries_without_becoming_stale() {
    let (_d, mut ad, s) = wrec_adapter(74, 64 << 20);
    let h = hobj(s, "refused", 0x11);
    let data = vec![7; 8192];
    write(&mut ad, s, &h, 0, &data);
    assert!(offer(&ad, s, &h, WV, &data));
    ad.with_store(|st| {
        st.set_nb_strict(true);
        st.trace_getattr(Some(CollT::Pg(s)));
    });
    drain(&ad);
    let w = ad.wrec_counters();
    assert_eq!(
        (w.recorded, w.dropped_stale, w.dropped_retry_exhausted),
        (0, 0, 1),
        "{w:?}"
    );
    ad.with_store(|st| {
        st.take_getattr_trace();
        st.set_nb_strict(false);
    });
    ended(&ad);
}

fn cache_counter(ad: &Ad, name: &str) -> u64 {
    ad.with_store(|st| {
        st.perf_counters()
            .into_iter()
            .find(|c| c.0 == name)
            .unwrap()
            .2
    })
}

#[test]
fn written_data_serves_read_after_write_and_hash_without_device_reads() {
    let (disk, mut ad, s) = wrec_adapter(180, 64 << 20);
    let h = hobj(s, "cache", 0x11);
    let data = incompressible(300_001, 1);
    write(&mut ad, s, &h, 0, &data);
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    assert!(offer(&ad, s, &h, WV, &data));
    let before = disk.stats().reads;
    let hits = cache_counter(&ad, "data_cache_hits");
    ad.with_store(|st| {
        let parts = st
            .read_shared(&CollT::Pg(s), &storeadapt::gh(s, &h), 0, data.len() as u64)
            .unwrap();
        assert_eq!(
            parts
                .into_iter()
                .flat_map(|p| p.0.to_vec())
                .collect::<Vec<_>>(),
            data
        );
    });
    assert_eq!(disk.stats().reads, before);
    assert!(cache_counter(&ad, "data_cache_hits") > hits);
    let promotions = cache_counter(&ad, "data_cache_promotions");
    drain(&ad);
    assert_eq!(disk.stats().reads, before, "hashing never reads data back");
    assert_eq!(
        cache_counter(&ad, "data_cache_promotions"),
        promotions,
        "hashing is not a client read"
    );
    assert_eq!(ad.wrec_counters().recorded, 1);
    ended(&ad);
}

#[test]
fn cache_eviction_before_or_during_hash_is_counted_without_readback() {
    for started in [false, true] {
        let (disk, mut ad, s) = wrec_adapter(181, 64 << 20);
        let h = hobj(s, "evicted", 0x11);
        let data = incompressible(300_001, 2);
        write(&mut ad, s, &h, 0, &data);
        ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
            .unwrap();
        assert!(offer(&ad, s, &h, WV, &data));
        if started {
            assert!(ad.dedup_write_run(false, &|_, _| true));
        }
        // Shrinking the written ceiling evicts runs without making identity metadata cold.
        ad.set_dedup_write_budget(0);
        let before = disk.stats().reads;
        drain(&ad);
        assert_eq!(disk.stats().reads, before);
        let c = ad.wrec_counters();
        assert_eq!(
            (c.recorded, c.dropped_evicted, c.depth, c.budget_used),
            (0, 1, 0, 0)
        );
        assert_eq!(
            c.hashed_bytes,
            if started {
                storeadapt::wrec::SLICE as u64
            } else {
                0
            }
        );
        ended(&ad);
    }
}

#[test]
fn written_cache_churn_does_not_displace_a_read_hot_object() {
    let (disk, mut ad, s) = wrec_adapter(182, 128 << 10);
    let hot = hobj(s, "hot", 0x11);
    let data = incompressible(8192, 3);
    write(&mut ad, s, &hot, 0, &data);
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    ad.with_store(|st| st.read_shared(&CollT::Pg(s), &storeadapt::gh(s, &hot), 0, 8192))
        .unwrap();
    let evictions = cache_counter(&ad, "data_cache_evictions");
    for i in 0..64 {
        let h = hobj(s, &format!("cold{i}"), i + 100);
        write(&mut ad, s, &h, 0, &data);
        assert!(offer(&ad, s, &h, WV, &data));
        drain(&ad);
    }
    ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
        .unwrap();
    let before = disk.stats().reads;
    let hits = cache_counter(&ad, "data_cache_hits");
    ad.with_store(|st| st.read_shared(&CollT::Pg(s), &storeadapt::gh(s, &hot), 0, 8192))
        .unwrap();
    assert_eq!(disk.stats().reads, before);
    assert!(cache_counter(&ad, "data_cache_hits") > hits);
    assert!(cache_counter(&ad, "data_cache_evictions") > evictions);
    assert_eq!(ad.wrec_counters().recorded, 64);
    ended(&ad);
}

#[test]
fn compressed_candidates_hash_logical_cached_data_without_readback() {
    for alg in ["lz4", "zstd"] {
        let (disk, mut ad, s) = wrec_adapter(183, 64 << 20);
        ad.set_pool_compression(
            1,
            &peering::store::PoolCompOpts {
                mode: "force".into(),
                algorithm: alg.into(),
                ..Default::default()
            },
        );
        let h = hobj(s, "compressed", 0x11);
        let data: Vec<u8> = (0..300_001).map(|i| (i / 300 % 7) as u8).collect();
        write(&mut ad, s, &h, 0, &data);
        ad.with_store(|st| st.sync(&store::Mounting::for_tests()))
            .unwrap();
        assert!(offer(&ad, s, &h, WV, &data));
        let copied = ad.wrec_counters().copied_bytes;
        assert!(
            copied > 0 && copied < data.len() as u64,
            "physical compressed bytes {alg}: {copied}"
        );
        let before = disk.stats().reads;
        drain(&ad);
        assert_eq!(disk.stats().reads, before, "{alg}");
        assert_eq!(ad.wrec_counters().recorded, 1, "{alg}");
        let rec = records(&ad, 1, 0, 0);
        assert_eq!(rec[0].digest, sha2::Sha256::digest(&data).to_vec());
        ended(&ad);
    }
}
