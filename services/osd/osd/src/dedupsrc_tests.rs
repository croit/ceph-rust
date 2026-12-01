// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking source side (dedupsrc.rs, doc/spec/dedup-linking.md 6) on two OSDs (size 2): records come from the
//! primary's deep scrub (`collect_csum`), a fake `osd.N` peer link sends PROBE / CONVERT / RESOLVE to osd.0.

use super::*;
use denc::types::{Hobject, SnapId};
use messages::{
    AnyMessage, MOSDDedupConvert, MOSDDedupConvertReply, MOSDDedupProbe, MOSDDedupProbeReply,
    MOSDDedupResolve, MOSDDedupResolveReply, Message, RecordRef,
};
use peering::PgStoreOps;
use peering::store::DedupListReq;

pub(super) const POOL: i64 = 1;
pub(super) const ESTALE: i32 = -116;

/// A pair whose OSDs serve dedup linking and collect digests of pool 1.
pub(super) fn pair() -> Pair {
    let mut p = Pair::new(2, 2);
    for who in [0, 1] {
        for o in &mut p.node(who).osds {
            o.conf
                .set(
                    crate::config::Level::Override,
                    "flashstore_dedup_link",
                    "true",
                )
                .unwrap();
            o.conf
                .set(
                    crate::config::Level::Override,
                    "flashstore_deep_scrub_reformat",
                    "1=collect_csum",
                )
                .unwrap();
        }
    }
    p.up();
    p
}

/// An object of pool 1 whose primary is osd.0: `(name, pg, raw hash)`.
pub(super) struct Obj {
    pub(super) name: String,
    pub(super) spg: SpgT,
    pub(super) hash: u32,
}

pub(super) fn objects(p: &Pair, n: usize) -> Vec<Obj> {
    let map = p.a.osds[0].osdmap().unwrap().clone();
    (0..)
        .map(|i| format!("dd{i}"))
        .filter_map(|name| {
            let raw = map
                .object_to_raw_pg(POOL, name.as_bytes(), b"", b"", -1)
                .unwrap();
            let pgid = PgT::new(POOL as u64, pgwire::pgmath::object_pg(raw.seed, 32));
            (map.pg_to_up_acting(pgid).acting_primary == 0).then_some(Obj {
                name,
                spg: SpgT {
                    pgid,
                    shard: denc::types::ShardId::NO_SHARD,
                },
                hash: raw.seed,
            })
        })
        .take(n)
        .collect()
}

pub(super) fn data(seed: u8) -> Vec<u8> {
    (0..3 * 4096 + 100)
        .map(|i| (i % 251) as u8 ^ seed)
        .collect()
}

pub(super) fn client_op(p: &mut Pair, tid: u64, op: MOSDOp) -> MOSDOpReply {
    let cl = p.a.client(0);
    let mut r = p.a.call(0, cl, tid, op);
    p.settle();
    r.extend(p.a.replies(0, cl));
    assert_eq!(r.len(), 1, "one reply");
    r.remove(0).1
}

pub(super) fn write(p: &mut Pair, o: &Obj, d: &[u8], tid: u64) {
    let op = p.a.op(POOL, &o.name, vec![OsdOp::writefull(d.to_vec())]);
    assert_eq!(client_op(p, tid, op).result, 0);
}

/// `(size, user_version)` of the object as a client sees it.
pub(super) fn stat(p: &mut Pair, o: &Obj, tid: u64) -> (u64, u64) {
    let op = p.a.op(POOL, &o.name, vec![OsdOp::stat()]);
    let r = client_op(p, tid, op);
    assert_eq!(r.result, 0);
    let s: opwire::StatOut = denc::from_slice(&r.ops[0].outdata).unwrap();
    (s.size, r.user_version)
}

/// Deep-scrub `spg` on osd.0 as its primary.
pub(super) fn deep_scrub(p: &mut Pair, spg: SpgT) {
    let c = p.a.owner(spg.pgid.pool, spg.pgid.seed);
    p.a.osds[c].pg.store.scrub_role(spg, true);
    let mut start = denc::types::Hobject::MIN();
    for _ in 0..1000 {
        let part = p.a.osds[c].pg.store.scrub_slice(
            spg,
            &start,
            &denc::types::Hobject::MAX(),
            true,
            64,
            1 << 20,
        );
        p.settle();
        // refused for store loads (form R): the same slice runs again after the store moved
        let Ok(part) = part else {
            continue;
        };
        match part.next {
            Some(n) => start = n,
            None => break,
        }
    }
}

/// The record osd.0 holds for object `o`, if any.
pub(super) fn record(p: &Pair, o: &Obj) -> Option<RecordRef> {
    let c = p.a.owner(o.spg.pgid.pool, o.spg.pgid.seed);
    let part = p.a.osds[c]
        .pg
        .store
        .dedup_list(&DedupListReq {
            primary_pgs: vec![true].into(),
            pool: POOL,
            shard: 0,
            shard_bits: 0,
            after: Vec::new(),
            max: 10_000,
            retrieve_after_ns: 0,
            remove_before_ns: 0,
            max_duration_s: 0.0,
            max_examined: 0,
        })
        .unwrap()
        .unwrap();
    part.entries
        .iter()
        .find(|e| e.hash_key == o.hash.reverse_bits())
        .map(|e| RecordRef {
            pool: POOL,
            alg: e.digest_alg,
            digest: e.digest.clone(),
            incarnation: e.incarnation,
            onode_id: e.onode_id,
            hash: o.hash,
        })
}

/// Send `m` on a fake link of entity `who` accepted by osd.0 core 1; the answer frame `(type, segments)`.
fn ask(p: &mut Pair, who: EntityName, tid: u64, m: AnyMessage) -> (u16, messages::Segments) {
    let link = p.a.client_as(1, who);
    p.a.osds[1].on_link_message(link, crate::osd::Purpose::Accepted, tid, m);
    p.settle();
    let out = std::mem::take(&mut p.a.osds[1].t.out);
    let (mine, rest): (Vec<_>, Vec<_>) = out.into_iter().partition(|f| f.0 == link && f.1 == tid);
    p.a.osds[1].t.out = rest;
    assert_eq!(mine.len(), 1, "one answer on the link");
    let f = mine.into_iter().next().unwrap();
    (f.2.0, f.3)
}

fn osd1() -> EntityName {
    EntityName::osd(1)
}

pub(super) fn probe(
    p: &mut Pair,
    rec: &RecordRef,
    want_data: bool,
    tid: u64,
) -> MOSDDedupProbeReply {
    let m = MOSDDedupProbe {
        epoch: p.a.epoch,
        rec: rec.clone(),
        want_data,
    };
    let (ty, s) = ask(p, osd1(), tid, m.into());
    assert_eq!(ty, MOSDDedupProbeReply::MSG_TYPE);
    MOSDDedupProbeReply::decode(1, &s.front, &[], &s.data).unwrap()
}

pub(super) fn convert(p: &mut Pair, m: MOSDDedupConvert, tid: u64) -> i32 {
    let (ty, s) = ask(p, osd1(), tid, m.into());
    assert_eq!(ty, MOSDDedupConvertReply::MSG_TYPE);
    MOSDDedupConvertReply::decode(1, &s.front, &[], &[])
        .unwrap()
        .r
}

fn resolve(p: &mut Pair, m: MOSDDedupResolve, tid: u64) -> i32 {
    let (ty, s) = ask(p, osd1(), tid, m.into());
    assert_eq!(ty, MOSDDedupResolveReply::MSG_TYPE);
    MOSDDedupResolveReply::decode(1, &s.front, &[], &[])
        .unwrap()
        .r
}

/// CONVERT sent at map epoch 10 (the pair's map, `Pair::up`).
pub(super) fn convert_msg(rec: &RecordRef, link_id: u64, size: u64) -> MOSDDedupConvert {
    MOSDDedupConvert {
        epoch: 10,
        rec: rec.clone(),
        tier_pool: 4,
        incarnation: 77,
        link_id,
        master_size: size,
    }
}

/// The link attr of `o` in osd `who`'s store and the bytes it still allocates there.
pub(super) fn stored(
    p: &mut Pair,
    who: i32,
    o: &Obj,
) -> (Option<opwire::dedup_link::LinkAttr>, u64) {
    let n = p.node(who);
    let c = n.owner(o.spg.pgid.pool, o.spg.pgid.seed);
    let h = denc::types::Hobject::new(
        o.name.as_bytes(),
        denc::types::SnapId::NOSNAP,
        o.hash,
        POOL,
        b"",
    );
    let g = storeadapt::gh(o.spg, &h);
    let cid = storeadapt::pg_coll(o.spg);
    n.osds[c].pg.store.with_store(|st| {
        let attr = st
            .getattr(&cid, &g, opwire::dedup_link::LINK_ATTR)
            .unwrap()
            .map(|v| denc::from_slice(&v).unwrap());
        let span = st.span_stats(&cid, &g, 0, 1 << 20).unwrap().unwrap();
        assert_eq!(st.is_linked(&cid, &g).unwrap(), Some(attr.is_some()));
        (attr, span.allocated)
    })
}

#[test]
fn probe_answers_valid_records_with_the_data_and_stale_ones_without() {
    let mut p = pair();
    let o = objects(&p, 2);
    let d = data(1);
    write(&mut p, &o[0], &d, 1);
    write(&mut p, &o[1], &data(2), 2);
    deep_scrub(&mut p, o[0].spg);
    deep_scrub(&mut p, o[1].spg);
    let rec = record(&p, &o[0]).expect("the deep scrub recorded the object");
    let r = probe(&mut p, &rec, true, 10);
    assert_eq!((r.r, r.size), (0, d.len() as u64));
    assert_eq!(&r.data[..], &d[..]);
    let r = probe(&mut p, &rec, false, 11);
    assert_eq!((r.r, r.size, r.data.len()), (0, d.len() as u64, 0));
    // a record of another time stamp does not exist
    let r = probe(
        &mut p,
        &RecordRef {
            incarnation: rec.incarnation + 1,
            ..rec.clone()
        },
        true,
        12,
    );
    assert_eq!((r.r, r.data.len()), (ESTALE, 0));
    // the object changed since the record was taken: stale
    write(&mut p, &o[0], &data(3), 3);
    let r = probe(&mut p, &rec, true, 13);
    assert_eq!((r.r, r.size, r.data.len()), (ESTALE, 0, 0));
    // the replica (osd.1) is not the acting primary: stale
    let rec1 = record(&p, &o[1]).unwrap();
    let link = p.b.client_as(0, EntityName::osd(0));
    let m = MOSDDedupProbe {
        epoch: p.b.epoch,
        rec: rec1.clone(),
        want_data: true,
    };
    p.b.osds[0].on_link_message(link, crate::osd::Purpose::Accepted, 14, m.into());
    p.settle();
    let f = p.b.osds[0]
        .t
        .out
        .iter()
        .find(|f| f.0 == link && f.1 == 14)
        .expect("answer from the replica");
    let r = MOSDDedupProbeReply::decode(1, &f.3.front, &[], &f.3.data).unwrap();
    assert_eq!(r.r, ESTALE);
    assert!(p.a.osds.iter().all(|o| o.pg.dcalls.is_empty()));
}

#[test]
fn calls_from_clients_or_with_linking_off_are_refused() {
    let mut p = pair();
    let o = objects(&p, 1);
    write(&mut p, &o[0], &data(1), 1);
    deep_scrub(&mut p, o[0].spg);
    let rec = record(&p, &o[0]).unwrap();
    let m = MOSDDedupProbe {
        epoch: p.a.epoch,
        rec: rec.clone(),
        want_data: true,
    };
    let (_, s) = ask(&mut p, EntityName::client(4242), 20, m.clone().into());
    assert_eq!(
        MOSDDedupProbeReply::decode(1, &s.front, &[], &s.data)
            .unwrap()
            .r,
        -1
    );
    // the second refusal on that link is answered too, logged once
    for o in &mut p.a.osds {
        o.conf
            .set(
                crate::config::Level::Override,
                "flashstore_dedup_link",
                "false",
            )
            .unwrap();
    }
    let (_, s) = ask(&mut p, osd1(), 21, m.into());
    assert_eq!(
        MOSDDedupProbeReply::decode(1, &s.front, &[], &s.data)
            .unwrap()
            .r,
        -95
    );
    let (_, s) = ask(&mut p, osd1(), 22, convert_msg(&rec, 1, 0).into());
    assert_eq!(
        MOSDDedupConvertReply::decode(1, &s.front, &[], &[])
            .unwrap()
            .r,
        -95
    );
    assert!(stored(&mut p, 0, &o[0]).0.is_none());
    // the internal op codes are not a client's
    let op =
        p.a.op(POOL, &o[0].name, vec![OsdOp::new(opwire::op::LINK_PROBE)]);
    assert_eq!(client_op(&mut p, 23, op).result, -95);
}

#[test]
fn convert_links_on_the_acting_set_and_is_idempotent() {
    let mut p = pair();
    let o = objects(&p, 3);
    let d = data(5);
    for (i, x) in o.iter().enumerate() {
        write(&mut p, x, &d, 1 + i as u64);
        deep_scrub(&mut p, x.spg);
    }
    let size = d.len() as u64;
    let before = stat(&mut p, &o[0], 10);
    assert_eq!(before.0, size);
    for who in [0, 1] {
        let (attr, alloc) = stored(&mut p, who, &o[0]);
        assert!(attr.is_none() && alloc >= size, "osd.{who}: {alloc}");
    }
    let rec = record(&p, &o[0]).unwrap();
    // size mismatch, CONVERT older than the PG's interval: stale, nothing written
    assert_eq!(convert(&mut p, convert_msg(&rec, 1, size + 1), 11), ESTALE);
    let old = MOSDDedupConvert {
        epoch: 1,
        ..convert_msg(&rec, 1, size)
    };
    assert_eq!(convert(&mut p, old, 12), ESTALE);
    assert!(stored(&mut p, 0, &o[0]).0.is_none());
    // the conversion: link attr on primary and replica, data freed, size and user version unchanged, record gone
    assert_eq!(convert(&mut p, convert_msg(&rec, 1, size), 13), 0);
    for who in [0, 1] {
        let (attr, alloc) = stored(&mut p, who, &o[0]);
        let a = attr.unwrap_or_else(|| panic!("osd.{who} holds the link"));
        assert_eq!(
            (
                a.tier_pool,
                a.alg,
                &a.digest,
                a.incarnation,
                a.link_id,
                a.size
            ),
            (4, rec.alg, &rec.digest, 77, 1, size)
        );
        assert_eq!(alloc, 0, "osd.{who}: the data is freed");
    }
    assert_eq!(stat(&mut p, &o[0], 14), before);
    assert!(record(&p, &o[0]).is_none(), "the record is deleted");
    // the same link again: 0 without a write; another link: stale
    assert_eq!(convert(&mut p, convert_msg(&rec, 1, size), 15), 0);
    assert_eq!(convert(&mut p, convert_msg(&rec, 2, size), 16), ESTALE);
    assert_eq!(stat(&mut p, &o[0], 17), before);
    // a client cannot see or change the link attr
    let op =
        p.a.op(POOL, &o[0].name, vec![OsdOp::getxattr(b"dedup_link")]);
    assert_eq!(client_op(&mut p, 18, op).result, -61);
    // PROBE of a linked object: stale
    let rec2 = record(&p, &o[1]).unwrap();
    assert_eq!(convert(&mut p, convert_msg(&rec2, 9, size), 19), 0);
    assert_eq!(probe(&mut p, &rec2, false, 20).r, ESTALE);
    assert!(p.a.osds.iter().all(|o| o.pg.dcalls.is_empty()));
}

#[test]
fn resolve_answers_linked_or_fences_the_record() {
    let mut p = pair();
    let o = objects(&p, 2);
    let d = data(9);
    let size = d.len() as u64;
    for (i, x) in o.iter().enumerate() {
        write(&mut p, x, &d, 1 + i as u64);
        deep_scrub(&mut p, x.spg);
    }
    let (r0, r1) = (record(&p, &o[0]).unwrap(), record(&p, &o[1]).unwrap());
    let res = |rec: &RecordRef, link_id: u64| MOSDDedupResolve {
        epoch: 10,
        rec: rec.clone(),
        tier_pool: 4,
        incarnation: 77,
        link_id,
    };
    // linked (the record is gone: the object is found by its hash)
    assert_eq!(convert(&mut p, convert_msg(&r0, 3, size), 10), 0);
    assert_eq!(resolve(&mut p, res(&r0, 3), 11), 0);
    assert_eq!(resolve(&mut p, res(&r0, 4), 12), ESTALE);
    // never converted: fenced, the record is deleted, a delayed CONVERT is stale
    assert_eq!(resolve(&mut p, res(&r1, 5), 13), ESTALE);
    assert!(record(&p, &o[1]).is_none(), "the fence deleted the record");
    assert_eq!(convert(&mut p, convert_msg(&r1, 5, size), 14), ESTALE);
    assert!(stored(&mut p, 0, &o[1]).0.is_none());
    // Recollection at the same key has a new incarnation. The fenced attempt stays stale.
    deep_scrub(&mut p, o[1].spg);
    let fresh = record(&p, &o[1]).unwrap();
    assert_eq!(fresh.onode_id, r1.onode_id);
    assert_ne!(fresh.incarnation, r1.incarnation);
    assert_eq!(probe(&mut p, &r1, false, 21).r, ESTALE);
    assert_eq!(convert(&mut p, convert_msg(&r1, 5, size), 22), ESTALE);
    assert_eq!(resolve(&mut p, res(&r1, 5), 23), ESTALE);
    assert_eq!(
        record(&p, &o[1]),
        Some(fresh.clone()),
        "old fence preserves new incarnation"
    );
    assert_eq!(probe(&mut p, &fresh, false, 24).r, 0);
    // osd.1 is not the acting primary: ask again elsewhere
    let link = p.b.client_as(0, EntityName::osd(0));
    p.b.osds[0].on_link_message(link, crate::osd::Purpose::Accepted, 15, res(&r0, 3).into());
    p.settle();
    let f = p.b.osds[0]
        .t
        .out
        .iter()
        .find(|f| f.0 == link && f.1 == 15)
        .expect("answer from the replica");
    assert_eq!(
        MOSDDedupResolveReply::decode(1, &f.3.front, &[], &[])
            .unwrap()
            .r,
        -11
    );
}

#[test]
fn boot_advertises_dedup_link_only_when_enabled() {
    let mut mc = Mc::new(1);
    mc.up();
    for on in [false, true] {
        let o = &mut mc.osds[0];
        o.conf
            .set(
                crate::config::Level::Override,
                "flashstore_dedup_link",
                if on { "true" } else { "false" },
            )
            .unwrap();
        o.t.sent.clear();
        o.send_boot();
        let f =
            o.t.sent
                .iter()
                .find_map(|m| match m {
                    messages::AnyMessage::MOSDBoot(b) => Some(b.osd_features),
                    _ => None,
                })
                .expect("MOSDBoot sent");
        let mask = messages::FEATUREMASK_OSD_DEDUP_LINK;
        assert_eq!(f & mask == mask, on);
        assert_eq!(f & !mask, crate::release::CLAIMED_FEATURES & !mask);
    }
}

#[test]
fn boot_advertises_dedup_ec_link_only_with_linking_on() {
    let mut mc = Mc::new(1);
    mc.up();
    for (link, ec, want) in [
        (false, false, false),
        (false, true, false),
        (true, false, false),
        (true, true, true),
    ] {
        let o = &mut mc.osds[0];
        for (k, v) in [
            ("flashstore_dedup_link", link),
            ("flashstore_dedup_ec_link", ec),
        ] {
            o.conf
                .set(
                    crate::config::Level::Override,
                    k,
                    if v { "true" } else { "false" },
                )
                .unwrap();
        }
        o.t.sent.clear();
        o.send_boot();
        let f =
            o.t.sent
                .iter()
                .find_map(|m| match m {
                    messages::AnyMessage::MOSDBoot(b) => Some(b.osd_features),
                    _ => None,
                })
                .expect("MOSDBoot sent");
        let mask = messages::FEATUREMASK_OSD_DEDUP_ECLINK;
        assert_eq!(f & mask == mask, want, "link {link} ec {ec}");
        assert_eq!(f & messages::FEATURE_OSD_DEDUP_ECLINK != 0, want);
    }
}

#[test]
fn probe_refuses_an_oversized_source_without_returning_data() {
    let mut p = pair();
    let o = objects(&p, 1).remove(0);
    let op = p.a.op(
        POOL,
        &o.name,
        vec![OsdOp::write(opwire::dedup_link::DEDUP_MAX_OBJECT, vec![1])],
    );
    assert_eq!(client_op(&mut p, 1, op).result, 0);
    let c = p.a.owner(o.spg.pgid.pool, o.spg.pgid.seed);
    let h = Hobject::new(o.name.as_bytes(), SnapId::NOSNAP, o.hash, POOL, b"");
    let g = storeadapt::gh(o.spg, &h);
    let cid = storeadapt::pg_coll(o.spg);
    // Inject a record that current collection deliberately cannot produce (old / malformed hint).
    p.a.osds[c].pg.store.with_store(|st| {
        let expect = st.data_version(&cid, &g).unwrap().unwrap();
        let mut t = store::obj::OTxn::new();
        t.push(store::obj::TOp::DedupRecord {
            cid,
            oid: g.clone(),
            alg: store::obj::dedup::DigestAlg::CURRENT,
            digest: vec![7; 32],
            ts_ns: 1,
            ev: {
                let b = st.getattr(&cid, &g, b"_").unwrap().unwrap();
                let oi: replwire::ObjectInfo = denc::from_slice(&b).unwrap();
                (oi.version.epoch, oi.version.version)
            },
            expect,
        });
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    });
    let rec = record(&p, &o).unwrap();
    for (tid, want_data) in [(10, false), (11, true)] {
        let r = probe(&mut p, &rec, want_data, tid);
        assert_eq!(r.r, -opwire::errno::EFBIG);
        assert!(r.data.is_empty());
    }
}

/// A record value of the refused version 1 (before the eversion field) is no record: PROBE answers stale, with or without
/// data (doc/spec/dedup-collection.md 12.6).
#[test]
fn probe_answers_stale_for_a_version_1_record() {
    let mut p = pair();
    let o = objects(&p, 1).remove(0);
    write(&mut p, &o, &data(1), 1);
    deep_scrub(&mut p, o.spg);
    let rec = record(&p, &o).expect("the deep scrub recorded the object");
    assert_eq!(probe(&mut p, &rec, true, 10).r, 0);
    let c = p.a.owner(o.spg.pgid.pool, o.spg.pgid.seed);
    let key = crate::dedupsrc::record_key(&rec).unwrap();
    p.a.osds[c].pg.store.with_store(|st| {
        let cid = storeadapt::pg_coll(o.spg);
        let mut v = st.dedup_get(&cid, &key).unwrap().unwrap();
        v[0] = 1;
        v.drain(33..45);
        let mut t = store::obj::OTxn::new();
        t.push(store::obj::TOp::DedupKv {
            shard: st.shard_of(&cid) as u32,
            puts: vec![(key.clone(), v)],
            dels: vec![],
            del_range: None,
        });
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    });
    for (tid, want_data) in [(11, false), (12, true)] {
        let r = probe(&mut p, &rec, want_data, tid);
        assert_eq!((r.r, r.data.len()), (ESTALE, 0));
    }
    assert_eq!(
        convert(&mut p, convert_msg(&rec, 1, data(1).len() as u64), 13),
        ESTALE
    );
}

/// An EC source fingerprint (algorithm 2) names sources of EC pools only: a call naming one in a replicated pool finds no
/// record and is stale.
#[test]
fn ecsha256_call_on_a_replicated_pool_is_stale() {
    let mut p = pair();
    let o = objects(&p, 1).remove(0);
    write(&mut p, &o, &data(1), 1);
    deep_scrub(&mut p, o.spg);
    let rec = record(&p, &o).expect("the deep scrub recorded the object");
    let ec = RecordRef {
        alg: denc::dedup::ECSHA256.code,
        ..rec
    };
    assert!(crate::dedupsrc::record_key(&ec).is_some());
    for (tid, want_data) in [(10, false), (11, true)] {
        let r = probe(&mut p, &ec, want_data, tid);
        assert_eq!((r.r, r.data.len()), (ESTALE, 0));
    }
}

/// Both source operations check the record's object info version, even when metadata-only changes keep its data state.
#[test]
fn probe_and_convert_require_current_nonzero_eversion() {
    for change in ["none", "write", "xattr", "omap", "zero", "epoch", "version"] {
        let mut p = pair();
        let o = objects(&p, 1).remove(0);
        let d = data(9);
        write(&mut p, &o, &d, 1);
        deep_scrub(&mut p, o.spg);
        let rec = record(&p, &o).unwrap();
        let c = p.a.owner(o.spg.pgid.pool, o.spg.pgid.seed);
        let h = Hobject::new(o.name.as_bytes(), SnapId::NOSNAP, o.hash, POOL, b"");
        let g = storeadapt::gh(o.spg, &h);
        let cid = storeadapt::pg_coll(o.spg);
        let key = crate::dedupsrc::record_key(&rec).unwrap();
        let before = p.a.osds[c].pg.store.with_store(|st| {
            let v = st.dedup_get(&cid, &key).unwrap().unwrap();
            let v = store::obj::dedup::RecordValue::decode(&v).unwrap();
            let oi: replwire::ObjectInfo =
                denc::from_slice(&st.getattr(&cid, &g, b"_").unwrap().unwrap()).unwrap();
            assert_eq!(v.ev, (oi.version.epoch, oi.version.version));
            (v, st.data_version(&cid, &g).unwrap())
        });
        match change {
            "write" => write(&mut p, &o, &data(10), 2),
            "xattr" | "omap" => {
                let ops = if change == "xattr" {
                    vec![OsdOp::setxattr(b"key", b"value")]
                } else {
                    vec![OsdOp::omap_set_vals(
                        &[(b"key".to_vec(), b"value".to_vec())].into(),
                    )]
                };
                let op = p.a.op(POOL, &o.name, ops);
                assert_eq!(client_op(&mut p, 2, op).result, 0);
                p.a.osds[c].pg.store.with_store(|st| {
                    assert_eq!(st.data_version(&cid, &g).unwrap(), before.1);
                    let v = st.dedup_get(&cid, &key).unwrap().unwrap();
                    assert_eq!(
                        store::obj::dedup::RecordValue::decode(&v).unwrap(),
                        before.0
                    );
                });
            }
            "zero" | "epoch" | "version" => {
                p.a.osds[c].pg.store.with_store(|st| {
                    let mut v = before.0.clone();
                    match change {
                        "zero" => v.ev = (0, 0),
                        "epoch" => v.ev.0 += 1,
                        _ => v.ev.1 += 1,
                    }
                    let mut t = store::obj::OTxn::new();
                    t.push(store::obj::TOp::DedupKv {
                        shard: st.shard_of(&cid) as u32,
                        puts: vec![(key.clone(), v.encode())],
                        dels: Vec::new(),
                        del_range: None,
                    });
                    st.commit(&store::Mounting::for_tests(), &t).unwrap();
                });
            }
            _ => {}
        }
        let expected = if change == "none" { 0 } else { ESTALE };
        for (tid, want_data) in [(10, false), (11, true)] {
            assert_eq!(probe(&mut p, &rec, want_data, tid).r, expected, "{change}");
        }
        assert_eq!(
            convert(&mut p, convert_msg(&rec, 1, d.len() as u64), 12),
            expected,
            "{change}"
        );
        if matches!(change, "xattr" | "omap") {
            deep_scrub(&mut p, o.spg);
            let refreshed = record(&p, &o).unwrap();
            assert_ne!(refreshed.incarnation, rec.incarnation);
            assert_eq!(probe(&mut p, &refreshed, false, 13).r, 0, "{change}");
            assert_eq!(
                convert(&mut p, convert_msg(&refreshed, 1, d.len() as u64), 14),
                0,
                "{change}"
            );
        }
    }
}
