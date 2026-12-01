// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking master side (dedupmaster.rs, opexec engine/dedup.rs, doc/spec/dedup-linking.md 7) on two OSDs (size
//! 2): user pool 1 (records of osd.0's deep scrub), tier pool 4 (`flashstore_dedup_tier` = `1=4`); the master's primary is
//! osd.0 (source calls without a link) or osd.1 (source calls over the client link to osd.0).

use super::dedupsrc_tests::{
    Obj, POOL, client_op, data, deep_scrub, objects, pair, record, stat, stored, write,
};
use super::*;
use denc::types::{CollT, Ghobject, Hobject, SnapId};
use messages::{Message, RecordRef};
use opwire::dedup_link::{
    self as dl, DEDUP_LINKED, DEDUP_PENDING, DEDUP_STALE, DedupReq, DedupResult, DedupSource,
    UnrefReq,
};
use peering::PgStoreOps;
use sha2::Digest;

const TIER: i64 = 4;

/// The source pair with every OSD of the map advertising the link feature, then the tier mapping (the classic guard:
/// a mapping seen while an OSD lacks the bit holds the PGs passive until their next interval).
fn tier_pair() -> Pair {
    let mut p = pair();
    let mut m = p.map(11, [10, 10]);
    for x in m.osd_xinfo.iter_mut() {
        x.features |= messages::FEATUREMASK_OSD_DEDUP_LINK;
    }
    p.deliver(m);
    set_tier(&mut p, "1=4");
    p
}

/// `flashstore_dedup_tier` on every core of both OSDs.
fn set_tier(p: &mut Pair, v: &str) {
    for who in [0, 1] {
        for o in &mut p.node(who).osds {
            o.conf
                .set(crate::config::Level::Override, "flashstore_dedup_tier", v)
                .unwrap();
            o.refresh_obs_conf();
        }
    }
    p.settle();
}

fn master_name(d: &[u8]) -> String {
    String::from_utf8(dl::master_name(1, &sha2::Sha256::digest(d)).unwrap()).unwrap()
}

/// Content whose master's primary is `who`.
fn content_at(p: &Pair, who: i32) -> Vec<u8> {
    let map = p.a.osds[0].osdmap().unwrap().clone();
    (1u8..)
        .map(data)
        .find(|d| {
            let n = master_name(d);
            let raw = map
                .object_to_raw_pg(TIER, n.as_bytes(), b"", b"", -1)
                .unwrap();
            let pg = PgT::new(TIER as u64, pgwire::pgmath::object_pg(raw.seed, 32));
            map.pg_to_up_acting(pg).acting_primary == who
        })
        .unwrap()
}

/// `op` from a client of OSD `who` (core 0); its one reply.
fn op_at(p: &mut Pair, who: i32, tid: u64, op: MOSDOp) -> MOSDOpReply {
    let cl = p.node(who).client(0);
    op_on(p, who, cl, tid, op)
}

fn op_on(p: &mut Pair, who: i32, cl: u64, tid: u64, op: MOSDOp) -> MOSDOpReply {
    let mut r = p.node(who).call(0, cl, tid, op);
    p.settle();
    r.extend(p.node(who).replies(0, cl));
    assert_eq!(r.len(), 1, "one reply");
    r.remove(0).1
}

fn dedup_op(p: &Pair, d: &[u8], srcs: &[&RecordRef]) -> MOSDOp {
    let mut o = OsdOp::new(opwire::op::DEDUP);
    o.indata = denc::to_vec(&DedupReq {
        user_pool: POOL,
        alg: 1,
        digest: sha2::Sha256::digest(d).to_vec(),
        sources: srcs
            .iter()
            .map(|r| DedupSource {
                osd: 0,
                incarnation: r.incarnation,
                onode_id: r.onode_id,
                hash: r.hash,
            })
            .collect(),
    })
    .unwrap()
    .into();
    p.a.op(TIER, &master_name(d), vec![o])
}

fn results(r: &MOSDOpReply) -> Vec<u8> {
    assert_eq!(r.result, 0, "{r:?}");
    denc::from_slice::<DedupResult>(&r.ops[0].outdata)
        .unwrap()
        .results
        .iter()
        .map(|x| x.result)
        .collect()
}

/// Objects of pool 1 holding `d`, recorded by osd.0's deep scrub.
fn sources(p: &mut Pair, o: &[Obj], d: &[u8], tid: u64) -> Vec<RecordRef> {
    for (i, x) in o.iter().enumerate() {
        write(p, x, d, tid + i as u64);
        deep_scrub(p, x.spg);
    }
    o.iter().map(|x| record(p, x).expect("recorded")).collect()
}

/// `(active keys, pending keys)` of master `n` as a client reads it; `None` = no master.
fn master_keys(p: &mut Pair, at: i32, n: &str, tid: u64) -> Option<(usize, usize)> {
    let op = p.a.op(TIER, n, vec![OsdOp::omap_get_vals(b"", 1000, b"")]);
    let r = op_at(p, at, tid, op);
    if r.result == -2 {
        return None;
    }
    assert_eq!(r.result, 0);
    let vals: opwire::OmapValsOut = denc::from_slice(&r.ops[0].outdata).unwrap();
    let states: Vec<u8> = vals.vals.values().map(|v| v[0]).collect();
    Some((
        states.iter().filter(|s| **s == dl::KEY_ACTIVE).count(),
        states.iter().filter(|s| **s == dl::KEY_PENDING).count(),
    ))
}

fn read_master(p: &mut Pair, at: i32, n: &str, tid: u64) -> MOSDOpReply {
    let op = p.a.op(TIER, n, vec![OsdOp::read(0, 0)]);
    op_at(p, at, tid, op)
}

fn unref(p: &mut Pair, at: i32, n: &str, inc: u64, link_id: u64, tid: u64) -> i32 {
    let mut o = OsdOp::new(opwire::op::UNREF);
    o.indata = denc::to_vec(&UnrefReq {
        incarnation: inc,
        link_id,
    })
    .unwrap()
    .into();
    let op = p.a.op(TIER, n, vec![o]);
    let requester = p.node(at).client_as(0, EntityName::osd(0));
    op_on(p, at, requester, tid, op).result
}

fn linked_master(p: &mut Pair, at: i32) {
    let o = objects(p, 4);
    let d = content_at(p, at);
    let n = master_name(&d);
    let size = d.len() as u64;
    let recs = sources(p, &o[..2], &d, 1);
    let before = stat(p, &o[0], 10);
    let r = op_at(p, at, 11, dedup_op(p, &d, &[&recs[0], &recs[1]]));
    assert_eq!(results(&r), vec![DEDUP_LINKED, DEDUP_LINKED]);
    // both sources hold their link on both OSDs, their data is freed, size and user version stay
    let mut inc = 0;
    for (i, x) in o[..2].iter().enumerate() {
        for who in [0, 1] {
            let (attr, alloc) = stored(p, who, x);
            let a = attr.unwrap_or_else(|| panic!("osd.{who} {}: linked", x.name));
            assert_eq!(
                (a.tier_pool, a.link_id, a.size, alloc),
                (TIER, 1 + i as u64, size, 0)
            );
            inc = a.incarnation;
        }
        assert!(record(p, x).is_none());
    }
    assert_eq!(stat(p, &o[0], 12), before);
    // the master holds the content and two active keys; clients cannot change it
    assert_eq!(&read_master(p, at, &n, 13).ops[0].outdata[..], &d[..]);
    assert_eq!(master_keys(p, at, &n, 14), Some((2, 0)));
    let w = p.a.op(TIER, &n, vec![OsdOp::writefull(b"x".to_vec())]);
    assert_eq!(op_at(p, at, 15, w).result, -1);
    // a third copy joins the existing master (no PROBE); a stale one is refused by the source
    let more = sources(p, &o[2..], &d, 20);
    write(p, &o[3], &data(99), 30);
    let r = op_at(p, at, 31, dedup_op(p, &d, &[&more[0], &more[1]]));
    assert_eq!(results(&r), vec![DEDUP_LINKED, DEDUP_STALE]);
    assert_eq!(
        stored(p, 0, &o[2]).0.map(|a| (a.incarnation, a.link_id)),
        Some((inc, 3))
    );
    assert!(stored(p, 0, &o[3]).0.is_none());
    assert_eq!(
        master_keys(p, at, &n, 32),
        Some((3, 0)),
        "the stale key is gone"
    );
    // a client without caps on the user pool
    let cl = p.node(at).client(0);
    let tier_name = p.a.osds[0].osdmap().unwrap().pool_name[&TIER].clone();
    let caps = Arc::new(Caps::parse(&format!("allow rw pool={tier_name}")).unwrap());
    let osd = &mut p.node(at).osds[0];
    let l = osd.links.get_mut(&cl).unwrap();
    l.caps = Some(caps.clone());
    let i = l.info.as_ref().unwrap();
    l.info = Some(Arc::new(ConnInfo {
        who: i.who,
        features: i.features,
        addr: i.addr,
        peer_addr: i.peer_addr,
        caps: Some(caps),
    }));
    let recs3 = sources(p, &o[3..], &d, 40);
    let op = dedup_op(p, &d, &[&recs3[0]]);
    assert_eq!(op_on(p, at, cl, 41, op).result, -1);
    // UNREF of every link: the last one removes the master
    for (i, id) in [1u64, 2, 3].into_iter().enumerate() {
        assert_eq!(unref(p, at, &n, inc, id, 50 + i as u64), 0);
        assert_eq!(unref(p, at, &n, inc, id, 60 + i as u64), 0, "idempotent");
    }
    assert_eq!(read_master(p, at, &n, 70).result, -2);
    assert!(
        p.a.osds
            .iter()
            .chain(&p.b.osds)
            .all(|o| o.pg.calls.is_empty())
    );
}

#[test]
fn dedup_on_a_remote_master_links_its_sources_and_unref_removes_it() {
    let mut p = tier_pair();
    linked_master(&mut p, 1);
}

#[test]
fn dedup_on_a_local_master_links_its_sources_and_unref_removes_it() {
    let mut p = tier_pair();
    linked_master(&mut p, 0);
}

#[test]
fn linking_needs_the_tier_mapping_and_the_feature() {
    let mut p = pair();
    let o = objects(&p, 2);
    let d = content_at(&p, 1);
    let recs = sources(&mut p, &o, &d, 1);
    // no tier mapping: refused
    let op = dedup_op(&p, &d, &[&recs[0], &recs[1]]);
    assert_eq!(op_at(&mut p, 1, 10, op).result, -22);
    // mapped, but the OSDs do not advertise the feature in the map: the classic guard holds every PG of the user pool
    // passive on both OSDs (doc/spec/dedup-linking.md 10); the tier pool is not guarded, its master PG refuses the
    // DEDUP (-EOPNOTSUPP: an acting member lacks the feature)
    set_tier(&mut p, "1=4");
    let parked = |p: &mut Pair, who: i32| -> usize {
        p.node(who)
            .osds
            .iter()
            .map(|x| x.pg.set.guard_parked().count())
            .sum()
    };
    assert!(parked(&mut p, 0) > 0 && parked(&mut p, 1) > 0);
    let op = dedup_op(&p, &d, &[&recs[0], &recs[1]]);
    let cl = p.node(1).client(0);
    let mut r = p.node(1).call(0, cl, 11, op);
    p.settle();
    r.extend(p.node(1).replies(0, cl));
    assert_eq!(
        r.iter().map(|(_, m)| m.result).collect::<Vec<_>>(),
        vec![-95],
        "{r:?}"
    );
    assert!(stored(&mut p, 0, &o[0]).0.is_none());
    // every OSD advertises the feature and osd.1 restarts (an interval change): the PGs serve again (the master's PG
    // answers a read: no master)
    osd1_down(&mut p);
    osd1_back(&mut p, None);
    assert_eq!(parked(&mut p, 0) + parked(&mut p, 1), 0);
    let mut op = p.a.op(TIER, &master_name(&d), vec![OsdOp::read(0, 0)]);
    op.osdmap_epoch = 13;
    assert_eq!(op_at(&mut p, 1, 12, op).result, -2);
}

/// Placement (doc/spec/dedup-linking.md 10): both OSDs of the acting sets advertise the feature, but the CRUSH rule of
/// the pools can also select osd.2 (exists, down, weight 0) that does not: DEDUP refused -EOPNOTSUPP, nothing linked;
/// osd.2 advertising it too lets the DEDUP run.
#[test]
fn dedup_is_refused_while_the_rule_can_select_an_osd_without_the_feature() {
    let mut p = pair();
    let mut m = p.map(11, [10, 10]);
    for x in m.osd_xinfo.iter_mut().take(2) {
        x.features |= messages::FEATUREMASK_OSD_DEDUP_LINK;
    }
    p.deliver(m);
    set_tier(&mut p, "1=4");
    let o = objects(&p, 2);
    let d = content_at(&p, 1);
    let recs = sources(&mut p, &o, &d, 1);
    let op = dedup_op(&p, &d, &[&recs[0], &recs[1]]);
    assert_eq!(op_at(&mut p, 1, 10, op).result, -95);
    assert!(stored(&mut p, 0, &o[0]).0.is_none());
    let mut m = p.map(12, [10, 10]);
    for x in m.osd_xinfo.iter_mut() {
        x.features |= messages::FEATUREMASK_OSD_DEDUP_LINK;
    }
    p.deliver(m);
    let op = dedup_op(&p, &d, &[&recs[0], &recs[1]]);
    assert_eq!(
        results(&op_at(&mut p, 1, 11, op)),
        vec![DEDUP_LINKED, DEDUP_LINKED]
    );
}

/// Lines of osd.0's control core log that name the classic guard check.
fn guard_lines(p: &mut Pair) -> usize {
    let o = &mut p.a.osds[0];
    std::iter::from_fn(|| o.poll_log())
        .filter(|l| l.contains("dedup classic guard"))
        .count()
}

/// Continuous check (doc/spec/dedup-linking.md 10): osd.2 (under the pools' rule) lacks the feature: the health alert
/// names it with the fix for the user pool (the tier pool is not guarded), one error line per pool and verdict per
/// hour (another map repeats nothing), cleared once osd.2 advertises the feature.
#[test]
fn the_continuous_check_raises_and_clears_the_classic_osd_alert() {
    let mut p = pair();
    let mut m = p.map(11, [10, 10]);
    for x in m.osd_xinfo.iter_mut().take(2) {
        x.features |= messages::FEATUREMASK_OSD_DEDUP_LINK;
    }
    p.deliver(m.clone());
    assert!(
        !p.a.osds[0]
            .os_alerts()
            .contains_key(crate::dedupguard::ALERT)
    );
    guard_lines(&mut p);
    set_tier(&mut p, "1=4");
    let a = p.a.osds[0].os_alerts();
    let t = a.get(crate::dedupguard::ALERT).expect("alert raised");
    assert!(
        t.contains("pool 1 (") && !t.contains("pool 4 (") && t.contains("osd.2"),
        "{t}"
    );
    assert!(t.contains("ceph osd crush rm-device-class osd.N"), "{t}");
    assert_eq!(guard_lines(&mut p), 1, "one line per guarded pool");
    m.epoch = 12;
    p.deliver(m.clone());
    assert_eq!(guard_lines(&mut p), 0, "rate limited");
    assert!(
        p.a.osds[0]
            .os_alerts()
            .contains_key(crate::dedupguard::ALERT)
    );
    m.epoch = 13;
    m.osd_xinfo[2].features |= messages::FEATUREMASK_OSD_DEDUP_LINK;
    p.deliver(m);
    assert!(
        !p.a.osds[0]
            .os_alerts()
            .contains_key(crate::dedupguard::ALERT)
    );
}

/// Settle the pair, dropping the first CONVERT osd.1 sends and every resend of it (no answer ever arrives).
fn settle_dropping_converts(p: &mut Pair, drop: &mut Option<u64>) {
    settle_keeping(p, |who, f| {
        who != 1 || f.2.0 != messages::MOSDDedupConvert::MSG_TYPE || *drop.get_or_insert(f.1) != f.1
    });
}

/// Settle the pair, dropping what OSD `who` sends unless `keep(who, frame)`. Re-dialed client links (idle close) are
/// marked up before the filter, so a resend on them is filtered as well.
fn settle_keeping(p: &mut Pair, mut keep: impl FnMut(i32, &crate::osd::TestFrame) -> bool) {
    for _ in 0..10_000 {
        p.a.settle();
        p.b.settle();
        for who in [0, 1] {
            p.clients_up(who);
            for o in &mut p.node(who).osds {
                o.t.out.retain(|f| keep(who, f));
            }
        }
        let peers = p.exchange();
        let clients = p.exchange_clients();
        if !peers && !clients {
            return;
        }
    }
    panic!("pair did not settle");
}

#[test]
fn a_convert_without_answer_stays_pending_and_the_master_primary_resolves_it() {
    let mut p = tier_pair();
    let o = objects(&p, 3);
    let d = content_at(&p, 1);
    let n = master_name(&d);
    let recs = sources(&mut p, &o, &d, 1);
    let cl = p.b.client(0);
    let op = dedup_op(&p, &d, &[&recs[0], &recs[1]]);
    let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
    let t = p.b.t;
    p.b.osds[0].set_now(t);
    p.b.osds[0].on_unknown_message(cl, 10, ty, ver, &segs);
    let mut drop = None;
    settle_dropping_converts(&mut p, &mut drop);
    assert!(drop.is_some());
    assert!(
        p.b.replies(0, cl).is_empty(),
        "the DEDUP waits for its CONVERT"
    );
    // the call ends at its age limit (loud): its key stays pending
    let end = p.a.t + std::time::Duration::from_secs(160);
    let mut got = Vec::new();
    while p.a.t < end && got.is_empty() {
        tick(&mut p, 500);
        settle_dropping_converts(&mut p, &mut drop);
        got = p.b.replies(0, cl);
    }
    assert_eq!(got.len(), 1, "answered after the age limit");
    let res = results(&got[0].1);
    assert_eq!(
        res.iter().filter(|r| **r == DEDUP_PENDING).count(),
        1,
        "{res:?}"
    );
    assert_eq!(
        res.iter().filter(|r| **r == DEDUP_LINKED).count(),
        1,
        "{res:?}"
    );
    let pend = res.iter().position(|r| *r == DEDUP_PENDING).unwrap();
    assert!(
        stored(&mut p, 0, &o[pend]).0.is_none(),
        "no CONVERT arrived"
    );
    // the master primary's resolver (its pending index record) fences the key without another DEDUP: the record of
    // the source is deleted, the key goes
    for _ in 0..4 {
        tick(&mut p, 1000);
        settle_dropping_converts(&mut p, &mut drop);
    }
    // the record the DEDUP named is fenced (deleted); a deep scrub in the meantime may record the still unlinked
    // object anew (spec 6: new timestamp, new key)
    assert!(
        record(&p, &o[pend]).is_none_or(|r| r.incarnation != recs[pend].incarnation),
        "fenced"
    );
    assert_eq!(master_keys(&mut p, 1, &n, 20), Some((1, 0)));
    assert!(pend_recs(&mut p, 0).is_empty() && pend_recs(&mut p, 1).is_empty());
    assert!(resolvers_idle(&p));
    // the next DEDUP links its own source
    let op = dedup_op(&p, &d, &[&recs[2]]);
    let r = op_at(&mut p, 1, 21, op);
    assert_eq!(results(&r), vec![DEDUP_LINKED]);
    assert!(stored(&mut p, 0, &o[pend]).0.is_none());
    assert_eq!(master_keys(&mut p, 1, &n, 22), Some((2, 0)));
}

/// Advance both nodes' clocks by `ms` and run due timers.
fn tick(p: &mut Pair, ms: u64) {
    for n in [&mut p.a, &mut p.b] {
        n.t += std::time::Duration::from_millis(ms);
        let t = n.t;
        for x in &mut n.osds {
            if x.next_timer().is_some_and(|y| y <= t) {
                x.on_timer(t);
            }
        }
    }
}

/// `f` over every core of OSD `who`, concatenated.
fn cores<T>(p: &mut Pair, who: i32, f: impl Fn(&Osd<B>) -> Vec<T>) -> Vec<T> {
    p.node(who).osds.iter().flat_map(f).collect()
}

/// Every core of both OSDs is `idle`.
fn all_idle(p: &Pair, idle: impl Fn(&Osd<B>) -> bool) -> bool {
    p.a.osds.iter().chain(&p.b.osds).all(idle)
}

/// Pending index records of OSD `who` (every core).
fn pend_recs(p: &mut Pair, who: i32) -> Vec<peering::store::PendRec> {
    cores(p, who, |o| o.pg.store.pend_scan(None, 1000).unwrap())
}

fn resolvers_idle(p: &Pair) -> bool {
    all_idle(p, |o| o.pg.pend.w.is_idle())
}

/// Settle the pair, dropping every message of a type in `from_a` that osd.0 sends and in `from_b` that osd.1 sends.
fn settle_dropping(p: &mut Pair, from_a: &[u16], from_b: &[u16]) {
    settle_keeping(p, |who, f| {
        !if who == 0 { from_a } else { from_b }.contains(&f.2.0)
    });
}

/// A DEDUP of two sources on a master whose primary is osd.1, with osd.1's RESOLVEs and the messages of `from_a` /
/// `from_b` dropped: both keys stay pending (answered after the CONVERT age limit). `(sources, their records, master
/// name, content)`.
fn two_pending(
    p: &mut Pair,
    from_a: &[u16],
    from_b: &[u16],
) -> (Vec<Obj>, Vec<RecordRef>, String, Vec<u8>) {
    let o = objects(p, 2);
    let d = content_at(p, 1);
    let n = master_name(&d);
    let recs = sources(p, &o, &d, 1);
    let cl = p.b.client(0);
    let op = dedup_op(p, &d, &[&recs[0], &recs[1]]);
    let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
    let t = p.b.t;
    p.b.osds[0].set_now(t);
    p.b.osds[0].on_unknown_message(cl, 10, ty, ver, &segs);
    let end = p.a.t + std::time::Duration::from_secs(160);
    let mut got = Vec::new();
    while p.a.t < end && got.is_empty() {
        settle_dropping(p, from_a, from_b);
        tick(p, 500);
        got = p.b.replies(0, cl);
    }
    assert_eq!(got.len(), 1, "answered after the age limit");
    assert_eq!(results(&got[0].1), vec![DEDUP_PENDING, DEDUP_PENDING]);
    // osd.1 cannot resolve them (its RESOLVEs get no answer): they stay pending, every member keeps the index record
    for _ in 0..5 {
        tick(p, 1000);
        settle_dropping(p, from_a, from_b);
    }
    assert_eq!(master_keys(p, 1, &n, 20), Some((0, 2)));
    assert_eq!(pend_recs(p, 0).len(), 1);
    assert_eq!(pend_recs(p, 1).len(), 1);
    (o, recs, n, d)
}

#[test]
fn a_new_master_primary_fences_unanswered_keys_and_the_last_one_removes_the_master() {
    let mut p = tier_pair();
    let resolve = messages::MOSDDedupResolve::MSG_TYPE;
    let convert = messages::MOSDDedupConvert::MSG_TYPE;
    let (o, recs, n, _) = two_pending(&mut p, &[], &[convert, resolve]);
    // osd.1 fails: osd.0 is the master's primary and resolves on activation, no DEDUP comes
    osd1_down(&mut p);
    assert_eq!(
        read_master(&mut p, 0, &n, 30).result,
        -2,
        "both fenced: master gone"
    );
    for (x, r) in o.iter().zip(&recs) {
        assert_ne!(record(&p, x).as_ref(), Some(r), "fenced: the record went");
        assert!(stored(&mut p, 0, x).0.is_none(), "never linked");
    }
    assert!(pend_recs(&mut p, 0).is_empty());
}

#[test]
fn a_new_master_primary_activates_keys_whose_convert_committed() {
    let mut p = tier_pair();
    let resolve = messages::MOSDDedupResolve::MSG_TYPE;
    let reply = messages::MOSDDedupConvertReply::MSG_TYPE;
    let (o, _, n, d) = two_pending(&mut p, &[reply], &[resolve]);
    for x in &o {
        assert!(stored(&mut p, 0, x).0.is_some(), "the CONVERT committed");
    }
    osd1_down(&mut p);
    assert_eq!(master_keys(&mut p, 0, &n, 30), Some((2, 0)), "both active");
    assert!(pend_recs(&mut p, 0).is_empty());
    let r = read_obj(&mut p, 0, &o[0], 31);
    assert_eq!((r.result, &r.ops[0].outdata[..]), (0, &d[..]));
}

// ---------------------------------------------------------------------------------- UNREF drain (unrefdrain.rs)

/// Two objects of pool 1 linked to a master whose primary is `at`: `(objects, master name, incarnation)`.
fn link_two(p: &mut Pair, at: i32) -> (Vec<Obj>, String, u64) {
    let o = objects(p, 2);
    let d = content_at(p, at);
    let recs = sources(p, &o, &d, 1);
    let r = op_at(p, at, 11, dedup_op(p, &d, &[&recs[0], &recs[1]]));
    assert_eq!(results(&r), vec![DEDUP_LINKED, DEDUP_LINKED]);
    let inc = stored(p, 0, &o[0]).0.expect("linked").incarnation;
    let n = master_name(&d);
    assert_eq!(master_keys(p, at, &n, 12), Some((2, 0)));
    (o, n, inc)
}

/// UNREF queue records of OSD `who` (every core).
fn unref_recs(p: &mut Pair, who: i32) -> Vec<peering::store::UnrefRec> {
    cores(p, who, |o| o.pg.store.unref_scan(None, 1000).unwrap())
}

/// Records staged by OSD `who`'s stores since mount.
fn unref_added(p: &mut Pair, who: i32) -> u64 {
    cores(p, who, |o| vec![o.pg.store.unref_added()])
        .iter()
        .sum()
}

fn drains_idle(p: &Pair) -> bool {
    all_idle(p, |o| o.pg.calls.is_empty() && o.pg.unref.is_idle())
}

/// Apply `t` (after `f` filled it) to the store of the core owning `o`'s PG on OSD `who`, marked as an unlink.
fn store_unlink(
    p: &mut Pair,
    who: i32,
    o: &Obj,
    f: impl FnOnce(&mut store::obj::OTxn, CollT, Ghobject),
) {
    let n = p.node(who);
    let c = n.owner(o.spg.pgid.pool, o.spg.pgid.seed);
    let h = Hobject::new(o.name.as_bytes(), SnapId::NOSNAP, o.hash, POOL, b"");
    let g = storeadapt::gh(o.spg, &h);
    let cid = storeadapt::pg_coll(o.spg);
    n.osds[c].pg.store.with_store(|st| {
        let mut t = store::obj::OTxn::new();
        t.unref = true;
        f(&mut t, cid, g);
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    });
}

fn rm_link(t: &mut store::obj::OTxn, cid: CollT, g: Ghobject) {
    t.push(store::obj::TOp::RmAttr {
        cid,
        oid: g,
        name: dl::LINK_ATTR.to_vec().into(),
    });
}

#[test]
fn deleting_linked_objects_releases_their_links_and_the_last_one_removes_the_master() {
    let mut p = tier_pair();
    let (o, n, _) = link_two(&mut p, 1);
    let del = |p: &mut Pair, x: &Obj, tid: u64| {
        let op = p.a.op(POOL, &x.name, vec![OsdOp::delete()]);
        assert_eq!(client_op(p, tid, op).result, 0);
        p.settle();
    };
    del(&mut p, &o[0], 20);
    // the primary and the replica each queued one record (log-driven unlink); both drained: LINK_HELD finds no
    // object, UNREF releases the key (the second UNREF finds none)
    assert_eq!((unref_added(&mut p, 0), unref_added(&mut p, 1)), (1, 1));
    assert!(unref_recs(&mut p, 0).is_empty() && unref_recs(&mut p, 1).is_empty());
    assert_eq!(master_keys(&mut p, 1, &n, 21), Some((1, 0)));
    del(&mut p, &o[1], 22);
    assert!(unref_recs(&mut p, 0).is_empty() && unref_recs(&mut p, 1).is_empty());
    assert_eq!(
        read_master(&mut p, 1, &n, 23).result,
        -2,
        "the last link removed the master"
    );
    assert!(drains_idle(&p));
}

#[test]
fn deleting_the_user_pool_releases_its_links_through_the_unref_drain() {
    let mut p = tier_pair();
    let (_o, n, _) = link_two(&mut p, 0);
    let mut m = p.map(12, [10, 10]);
    m.pools.remove(&POOL);
    m.pool_name.remove(&POOL);
    for x in m.osd_xinfo.iter_mut() {
        x.features |= messages::FEATUREMASK_OSD_DEDUP_LINK;
    }
    p.deliver(m);
    p.settle();
    // both OSDs removed the pool's PGs as of a deleted pool: one record per linked object each, drained without a
    // LINK_HELD (no user pool) by UNREF x2 per link
    assert_eq!((unref_added(&mut p, 0), unref_added(&mut p, 1)), (2, 2));
    assert!(unref_recs(&mut p, 0).is_empty() && unref_recs(&mut p, 1).is_empty());
    assert_eq!(
        read_master(&mut p, 0, &n, 30).result,
        -2,
        "both links released"
    );
    assert!(drains_idle(&p));
}

#[test]
fn a_record_whose_link_is_still_held_is_dropped_without_unref() {
    // an unlink that never committed (a divergent entry peering rolled back): the replica's record must not release
    // the link the primary's object still holds
    let mut p = tier_pair();
    let (o, n, _) = link_two(&mut p, 1);
    store_unlink(&mut p, 1, &o[0], rm_link);
    p.settle();
    assert_eq!(unref_added(&mut p, 1), 1);
    assert!(unref_recs(&mut p, 1).is_empty(), "dropped");
    assert!(
        stored(&mut p, 0, &o[0]).0.is_some(),
        "the primary's copy holds the link"
    );
    assert_eq!(master_keys(&mut p, 1, &n, 40), Some((2, 0)), "no UNREF");
    assert!(drains_idle(&p));
}

#[test]
fn a_record_whose_tier_pool_is_gone_is_deleted_without_a_call() {
    let mut p = tier_pair();
    let o = objects(&p, 1);
    write(&mut p, &o[0], &data(3), 1);
    // a link to a master in pool 9 (not in the map), then its unlink
    let v = denc::to_vec(&dl::LinkAttr {
        tier_pool: 9,
        alg: 1,
        digest: vec![5; 32],
        incarnation: 2,
        link_id: 1,
        size: 0,
    })
    .unwrap();
    store_unlink(&mut p, 0, &o[0], |t, cid, g| {
        t.push(store::obj::TOp::SetAttrs {
            cid,
            oid: g,
            attrs: vec![(dl::LINK_ATTR.to_vec().into(), v.clone().into())],
        });
    });
    assert_eq!(unref_added(&mut p, 0), 0, "a set link queues nothing");
    store_unlink(&mut p, 0, &o[0], rm_link);
    assert_eq!(unref_recs(&mut p, 0).len(), 1);
    // with no tier pool there is no UNREF to build: only the tier check deletes the record
    p.settle();
    assert!(unref_recs(&mut p, 0).is_empty());
    assert!(drains_idle(&p));
}

// ---- pool deletion with calls in flight (clientop.rs `POOL_GONE`)

const OSD_OP: u16 = opwire::MOSDOp::MSG_TYPE;

/// Map `epoch` of the pair without the pools in `gone` (every OSD advertises the link feature).
fn map_without(p: &Pair, epoch: u32, gone: &[i64]) -> OsdMap {
    let mut m = p.map(epoch, [10, 10]);
    for x in m.osd_xinfo.iter_mut() {
        x.features |= messages::FEATUREMASK_OSD_DEDUP_LINK;
    }
    for g in gone {
        m.pools.remove(g);
        m.pool_name.remove(g);
    }
    m
}

/// Settle the pair, dropping every MOSDOp the OSDs send to each other (calls stay in flight).
fn settle_dropping_ops(p: &mut Pair) {
    settle_keeping(p, |_, f| f.2.0 != OSD_OP);
}

/// Deliver map `m` to both OSDs and settle with their MOSDOps dropped.
fn deliver_dropping_ops(p: &mut Pair, m: OsdMap) {
    p.a.deliver(m.clone());
    p.b.deliver(m);
    settle_dropping_ops(p);
}

/// Some core of the pair has a client op facility call in flight.
fn calls_in_flight(p: &Pair) -> bool {
    !all_idle(p, |o| o.pg.calls.is_empty())
}

/// Log lines of both OSDs (every core) that report a facility timeout.
fn timeout_lines(p: &mut Pair) -> usize {
    p.a.osds
        .iter_mut()
        .chain(p.b.osds.iter_mut())
        .map(|o| {
            std::iter::from_fn(|| o.poll_log())
                .filter(|l| l.text.contains("WARNING TIMEOUT osd client op"))
                .count()
        })
        .sum()
}

#[test]
fn a_tier_pool_deleted_while_unref_calls_are_in_flight_ends_them_on_the_map() {
    let mut p = tier_pair();
    let (_o, n, _) = link_two(&mut p, 1);
    // the user pool goes first (records of both links on both OSDs: UNREF only), the UNREFs to the master's
    // primary never get there
    let m = map_without(&p, 12, &[POOL]);
    deliver_dropping_ops(&mut p, m);
    let _ = n;
    assert!(calls_in_flight(&p), "UNREF calls wait for their answer");
    assert!(!unref_recs(&mut p, 0).is_empty());
    // a map that deletes nothing leaves them (an unrelated change: no resend either)
    let mut m = map_without(&p, 13, &[POOL]);
    let extra = m.pools[&TIER].clone();
    m.pools.insert(7, extra);
    m.pool_name.insert(7, "other".into());
    deliver_dropping_ops(&mut p, m);
    assert!(
        calls_in_flight(&p),
        "calls of the tier pool are not touched"
    );
    // the tier pool is deleted right after: no resend, no timeout, the records are deleted on the map
    p.deliver(map_without(&p, 14, &[POOL, TIER]));
    assert!(!calls_in_flight(&p), "the calls ended with the map");
    // a record delete that would wait for a tree page is retried by the walk
    p.run_for(std::time::Duration::from_secs(10));
    assert!(unref_recs(&mut p, 0).is_empty() && unref_recs(&mut p, 1).is_empty());
    assert!(drains_idle(&p));
    assert_eq!(timeout_lines(&mut p), 0);
}

#[test]
fn a_user_pool_deleted_while_link_held_is_in_flight_lets_the_drain_proceed_to_unref() {
    let mut p = tier_pair();
    let (o, n, _) = link_two(&mut p, 0);
    let op = |p: &mut Pair, x: &Obj, tid: u64| {
        let cl = p.a.client(0);
        let op = p.a.op(POOL, &x.name, vec![OsdOp::delete()]);
        let _ = p.a.call(0, cl, tid, op);
    };
    // the replica's (osd.1) LINK_HELD to the user object's primary (osd.0, master there too) never gets there
    op(&mut p, &o[0], 20);
    settle_dropping_ops(&mut p);
    op(&mut p, &o[1], 21);
    settle_dropping_ops(&mut p);
    assert!(calls_in_flight(&p), "LINK_HELD waits for its answer");
    p.deliver(map_without(&p, 12, &[POOL]));
    assert!(
        drains_idle(&p),
        "the held calls ended, UNREF released the links"
    );
    assert!(unref_recs(&mut p, 0).is_empty() && unref_recs(&mut p, 1).is_empty());
    assert_eq!(
        read_master(&mut p, 0, &n, 30).result,
        -2,
        "both links released"
    );
    assert_eq!(timeout_lines(&mut p), 0);
}

#[test]
fn a_link_fetch_whose_tier_pool_vanished_is_answered_eio_at_once() {
    let mut p = tier_pair();
    let (o, _n, _) = link_two(&mut p, 1);
    let cl = p.a.client(0);
    let op = p.a.op(POOL, &o[0].name, vec![OsdOp::read(0, 0)]);
    let mut r = p.a.call(0, cl, 20, op);
    settle_dropping_ops(&mut p);
    r.extend(p.a.replies(0, cl));
    assert!(r.is_empty(), "the master fetch is in flight");
    assert!(calls_in_flight(&p));
    p.deliver(map_without(&p, 12, &[TIER]));
    r.extend(p.a.replies(0, cl));
    assert_eq!(r.len(), 1, "answered with the map");
    assert_eq!(r[0].1.result, -5);
    assert!(!calls_in_flight(&p));
    assert_eq!(timeout_lines(&mut p), 0);
}

// ---------------------------------------------------------------------------------- serving links (opexec linkserve.rs)

/// The whole data of `o` as a client of OSD `who` reads it.
fn read_obj(p: &mut Pair, who: i32, o: &Obj, tid: u64) -> MOSDOpReply {
    let op = p.a.op(POOL, &o.name, vec![OsdOp::read(0, 0)]);
    op_at(p, who, tid, op)
}

#[test]
fn linked_objects_read_their_master_data_and_a_write_promotes_one() {
    let mut p = tier_pair();
    let (o, n, _) = link_two(&mut p, 1);
    let d = content_at(&p, 1);
    // both read the original bytes from the master on the other OSD; their own data stays freed
    for (i, x) in o.iter().enumerate() {
        let r = read_obj(&mut p, 0, x, 20 + i as u64);
        assert_eq!((r.result, &r.ops[0].outdata[..]), (0, &d[..]));
        assert_eq!(stored(&mut p, 0, x).1, 0);
    }
    let before = stat(&mut p, &o[0], 22);
    // a partial overwrite promotes o[0] first (master data back on both OSDs, link gone), then writes
    let w =
        p.a.op(POOL, &o[0].name, vec![OsdOp::write(1, b"xyz".to_vec())]);
    assert_eq!(client_op(&mut p, 23, w).result, 0);
    p.settle();
    let mut want = d.clone();
    want[1..4].copy_from_slice(b"xyz");
    assert_eq!(
        &read_obj(&mut p, 0, &o[0], 24).ops[0].outdata[..],
        &want[..]
    );
    for who in [0, 1] {
        assert!(
            stored(&mut p, who, &o[0]).0.is_none(),
            "osd.{who}: promoted"
        );
    }
    let after = stat(&mut p, &o[0], 25);
    assert_eq!(after.0, before.0);
    assert!(after.1 > before.1);
    // the promote queued the UNREF on both members: the master keeps one link
    assert!(unref_recs(&mut p, 0).is_empty() && unref_recs(&mut p, 1).is_empty());
    assert_eq!(master_keys(&mut p, 1, &n, 26), Some((1, 0)));
    assert_eq!(&read_obj(&mut p, 0, &o[1], 27).ops[0].outdata[..], &d[..]);
    // deleting the other one releases the last link: the master goes
    let del = p.a.op(POOL, &o[1].name, vec![OsdOp::delete()]);
    assert_eq!(client_op(&mut p, 28, del).result, 0);
    p.settle();
    assert_eq!(read_master(&mut p, 1, &n, 29).result, -2);
    assert_eq!(
        &read_obj(&mut p, 0, &o[0], 30).ops[0].outdata[..],
        &want[..]
    );
    assert!(drains_idle(&p));
}

#[test]
fn reads_of_a_linked_object_stay_correct_after_the_primary_fails_over() {
    let mut p = tier_pair();
    let (o, _n, _) = link_two(&mut p, 0);
    let d = content_at(&p, 0);
    assert_eq!(&read_obj(&mut p, 0, &o[0], 20).ops[0].outdata[..], &d[..]);
    // osd.0 dies: osd.1 leads the user PG and the master's PG with what peering gave it
    let mut m = p.map(12, [10, 10]);
    for x in m.osd_xinfo.iter_mut() {
        x.features |= messages::FEATUREMASK_OSD_DEDUP_LINK;
    }
    m.osd_info[1].up_thru = 12;
    m.osd_state[0] = osd_state::EXISTS;
    m.osd_info[0].down_at = 12;
    p.b.deliver(m);
    p.b.run_for(std::time::Duration::from_secs(30)); // incl. the read lease of the old interval
    for (i, x) in o.iter().enumerate() {
        let mut op = p.a.op(POOL, &x.name, vec![OsdOp::read(0, 0)]);
        op.osdmap_epoch = 12; // a client that knows the new primary
        let r = op_at(&mut p, 1, 30 + i as u64, op);
        assert_eq!((r.result, &r.ops[0].outdata[..]), (0, &d[..]), "{}", x.name);
        assert!(stored(&mut p, 1, x).0.is_some(), "still linked");
    }
}

// ---------------------------------------------------------------------------------- recovery / backfill of links

/// Map `epoch` of the tier pair with the link feature on both OSDs; osd.1 is up since `osd1_up` (down from 12 to
/// 13 when that is 13), `osd0_down`: osd.0 is down since this epoch.
fn tier_map(p: &Pair, epoch: u32, osd1_up: u32, osd0_down: bool) -> OsdMap {
    let mut m = p.map(epoch, [10, osd1_up]);
    for x in m.osd_xinfo.iter_mut() {
        x.features |= messages::FEATUREMASK_OSD_DEDUP_LINK;
    }
    if osd1_up > 10 {
        m.osd_info[1].down_at = 12;
    }
    if osd0_down {
        m.osd_state[0] = osd_state::EXISTS;
        m.osd_info[0].down_at = epoch;
    }
    m
}

/// osd.1 crashes and is marked down at map 12: osd.0 runs the PGs alone.
fn osd1_down(p: &mut Pair) {
    let mut m = tier_map(p, 12, 10, false);
    m.osd_state[1] = osd_state::EXISTS;
    m.osd_info[1].down_at = 12;
    p.a.deliver(m);
    p.a.run_for(std::time::Duration::from_secs(30)); // incl. the read lease of the old interval
}

/// osd.1 restarts and is up again at map 13: log recovery to it runs; `backfill`: that PG needs a backfill (the mon,
/// i.e. the test, grants osd.0's pg_temp at 14 and drops it at 15). The map epoch reached.
fn osd1_back(p: &mut Pair, backfill: Option<PgT>) -> u32 {
    let mut m12 = tier_map(p, 12, 10, false);
    m12.osd_state[1] = osd_state::EXISTS;
    m12.osd_info[1].down_at = 12;
    p.b.restart();
    p.w.forget(1);
    p.b.deliver(m12);
    let m = tier_map(p, 13, 13, false);
    p.deliver(m);
    p.run_for(std::time::Duration::from_secs(10));
    let Some(pg) = backfill else {
        return 13;
    };
    let mut m = tier_map(p, 14, 13, false);
    m.pg_temp.insert(pg, vec![0]);
    p.deliver(m);
    p.run_for(std::time::Duration::from_secs(30));
    let m = tier_map(p, 15, 13, false);
    p.deliver(m);
    p.run_for(std::time::Duration::from_secs(30));
    15
}

/// osd.0 goes down after map `epoch`: osd.1 leads with what recovery gave it. The new epoch.
fn osd0_down(p: &mut Pair, epoch: u32) -> u32 {
    let m = tier_map(p, epoch + 1, 13, true);
    p.b.deliver(m);
    p.b.run_for(std::time::Duration::from_secs(30));
    epoch + 1
}

/// `x` read by a client of osd.1 that knows map `epoch`.
fn read_at_osd1(p: &mut Pair, x: &Obj, epoch: u32, tid: u64) -> MOSDOpReply {
    let mut op = p.a.op(POOL, &x.name, vec![OsdOp::read(0, 0)]);
    op.osdmap_epoch = epoch;
    op_at(p, 1, tid, op)
}

/// `n` objects of one PG of pool 1 (primary osd.0).
fn same_pg(p: &Pair, n: usize) -> Vec<Obj> {
    let mut all = objects(p, 512);
    let spg = all[0].spg;
    all.retain(|o| o.spg == spg);
    assert!(all.len() >= n);
    all.truncate(n);
    all
}

/// Link `o` (master primary osd.0) while osd.1 is down: `o[0]` had a plain copy on osd.1 before, the others none.
fn link_while_osd1_down(p: &mut Pair, o: &[Obj]) -> Vec<u8> {
    let d = content_at(p, 0);
    write(p, &o[0], &data(200), 1);
    osd1_down(p);
    let recs = sources(p, o, &d, 2);
    let refs: Vec<&RecordRef> = recs.iter().collect();
    let r = op_at(p, 0, 20, dedup_op(p, &d, &refs));
    assert_eq!(results(&r), vec![DEDUP_LINKED; o.len()]);
    d
}

/// osd.1 recovered the links: no data blocks, the link attr, no UNREF record; then (osd.0 down after `epoch`) it
/// serves them from the master.
fn recovered_links_serve(p: &mut Pair, o: &[Obj], d: &[u8], epoch: u32) {
    for x in o {
        let (attr, alloc) = stored(p, 1, x);
        assert!(attr.is_some(), "osd.1 {}: linked", x.name);
        assert_eq!(alloc, 0, "osd.1 {}: no data blocks", x.name);
    }
    assert_eq!(unref_added(p, 1), 0, "pushes queue no UNREF");
    assert!(unref_recs(p, 1).is_empty());
    let e = osd0_down(p, epoch);
    for (i, x) in o.iter().enumerate() {
        let r = read_at_osd1(p, x, e, 40 + i as u64);
        assert_eq!((r.result, &r.ops[0].outdata[..]), (0, d), "{}", x.name);
        assert_eq!(stored(p, 1, x).1, 0, "{}: still no data blocks", x.name);
    }
}

#[test]
fn recovery_copies_links_without_data_and_the_recovered_osd_serves_them() {
    let mut p = tier_pair();
    let o = same_pg(&p, 2);
    let d = link_while_osd1_down(&mut p, &o);
    let e = osd1_back(&mut p, None);
    recovered_links_serve(&mut p, &o, &d, e);
}

#[test]
fn backfill_copies_links_without_data_and_the_backfilled_osd_serves_them() {
    let mut p = tier_pair();
    let o = same_pg(&p, 2);
    let d = link_while_osd1_down(&mut p, &o);
    // trim the PG log past osd.1's head (osd_min_pg_log_entries 250): osd.1 needs a backfill
    let fill = objects(&p, 512)
        .into_iter()
        .find(|x| x.spg == o[0].spg && o.iter().all(|y| y.name != x.name))
        .unwrap();
    for i in 0..400u64 {
        write(&mut p, &fill, &[i as u8; 512], 100 + i);
    }
    let c = p.a.owner(o[0].spg.pgid.pool, o[0].spg.pgid.seed);
    let tail = p.a.osds[c].pg.set.pg(o[0].spg).unwrap().log().tail();
    let c1 = p.b.owner(o[0].spg.pgid.pool, o[0].spg.pgid.seed);
    let head1 = p.b.osds[c1].pg.set.pg(o[0].spg).unwrap().info().last_update;
    assert!(
        tail > head1,
        "log trimmed past osd.1: tail {tail} head {head1}"
    );
    let e = osd1_back(&mut p, Some(o[0].spg.pgid));
    recovered_links_serve(&mut p, &o, &d, e);
}

#[test]
fn a_promote_while_a_replica_was_down_replaces_its_stale_linked_copy() {
    let mut p = tier_pair();
    let (o, n, _) = link_two(&mut p, 0);
    let d = content_at(&p, 0);
    osd1_down(&mut p);
    // the primary promotes o[0] (partial overwrite) and drains its UNREF alone
    let w =
        p.a.op(POOL, &o[0].name, vec![OsdOp::write(1, b"xyz".to_vec())]);
    assert_eq!(client_op(&mut p, 30, w).result, 0);
    p.settle();
    assert_eq!(master_keys(&mut p, 0, &n, 31), Some((1, 0)));
    let mut want = d.clone();
    want[1..4].copy_from_slice(b"xyz");
    let e = osd1_back(&mut p, None);
    // osd.1's stale linked copy of o[0] was replaced by the promoted object: no link attr, data, no UNREF record
    let (attr, alloc) = stored(&mut p, 1, &o[0]);
    assert!(attr.is_none(), "stale link gone");
    assert!(alloc > 0);
    assert!(stored(&mut p, 1, &o[1]).0.is_some(), "o[1] still linked");
    assert_eq!(unref_added(&mut p, 1), 0, "pushes queue no UNREF");
    assert!(unref_recs(&mut p, 1).is_empty());
    let e = osd0_down(&mut p, e);
    let r = read_at_osd1(&mut p, &o[0], e, 40);
    assert_eq!((r.result, &r.ops[0].outdata[..]), (0, &want[..]));
    let r = read_at_osd1(&mut p, &o[1], e, 41);
    assert_eq!((r.result, &r.ops[0].outdata[..]), (0, &d[..]));
}

// ---------------------------------------------------------------------------------- deep scrub of links and masters

/// The master of `d` as an object of the tier pool.
fn master_obj(p: &Pair, d: &[u8]) -> Obj {
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let name = master_name(d);
    let raw = map
        .object_to_raw_pg(TIER, name.as_bytes(), b"", b"", -1)
        .unwrap();
    let pgid = PgT::new(TIER as u64, pgwire::pgmath::object_pg(raw.seed, 32));
    Obj {
        name,
        spg: SpgT {
            pgid,
            shard: denc::types::ShardId::NO_SHARD,
        },
        hash: raw.seed,
    }
}

/// Apply `f`'s ops to OSD `who`'s copy of `o` (pool `pool`) behind the PG's back (an unmarked store txn).
fn corrupt(
    p: &mut Pair,
    who: i32,
    pool: i64,
    o: &Obj,
    f: impl FnOnce(&mut store::obj::OTxn, CollT, Ghobject),
) {
    let n = p.node(who);
    let c = n.owner(o.spg.pgid.pool, o.spg.pgid.seed);
    let h = Hobject::new(o.name.as_bytes(), SnapId::NOSNAP, o.hash, pool, b"");
    let g = storeadapt::gh(o.spg, &h);
    let cid = storeadapt::pg_coll(o.spg);
    n.osds[c].pg.store.with_store(|st| {
        let mut t = store::obj::OTxn::new();
        f(&mut t, cid, g);
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    });
}

/// Data of OSD `who`'s copy of master `m`.
fn master_data(p: &mut Pair, who: i32, m: &Obj) -> Vec<u8> {
    let n = p.node(who);
    let c = n.owner(m.spg.pgid.pool, m.spg.pgid.seed);
    let h = Hobject::new(m.name.as_bytes(), SnapId::NOSNAP, m.hash, TIER, b"");
    let g = storeadapt::gh(m.spg, &h);
    let cid = storeadapt::pg_coll(m.spg);
    n.osds[c]
        .pg
        .store
        .with_store(|st| st.read(&cid, &g, 0, 1 << 20).unwrap())
}

/// Deep scrub (`repair`: repair, with its verification scrub) of `spg` by its primary osd.0, run to the end:
/// `(scrub errors, inconsistent)`.
fn scrub_pg(p: &mut Pair, spg: SpgT, repair: bool) -> (i64, bool) {
    let pgid = format!("{}.{:x}", spg.pgid.pool, spg.pgid.seed);
    let c = p.a.owner(spg.pgid.pool, spg.pgid.seed);
    let (r, _) = p.a.osds[c].pg_scrub_tell(true, repair, Some(&pgid));
    assert_eq!(r, 0);
    p.run_for(std::time::Duration::from_secs(60));
    let pg = p.a.osds[c].pg.set.pg(spg).unwrap();
    (
        pg.info().stats.stats.sum.num_scrub_errors,
        pg.state_bits() & pgwire::state::INCONSISTENT != 0,
    )
}

#[test]
fn deep_scrub_reports_a_tied_link_attr_and_repairs_master_data() {
    let mut p = tier_pair();
    let (o, _n, _) = link_two(&mut p, 0);
    let d = content_at(&p, 0);
    let m = master_obj(&p, &d);
    // linked objects and their master scrub clean (no data digest for links, master digest and count match)
    assert_eq!(scrub_pg(&mut p, o[0].spg, false), (0, false));
    assert_eq!(scrub_pg(&mut p, m.spg, false), (0, false));
    // osd.1's link attr of o[0] names another link id: an attr mismatch between the two copies of a size-2 pool. Nothing
    // breaks the tie (same version, no digest of an attr, one vote each), so the object has no authoritative copy (adr
    // 0821): scrub reports it and repair writes neither copy
    let good = stored(&mut p, 0, &o[0]).0.unwrap();
    let mut bad = good.clone();
    bad.link_id += 100;
    let set_link = |p: &mut Pair, osd: i32, link: &dl::LinkAttr| {
        let v = denc::to_vec(link).unwrap();
        corrupt(p, osd, POOL, &o[0], |t, cid, oid| {
            t.push(store::obj::TOp::SetAttrs {
                cid,
                oid,
                attrs: vec![(dl::LINK_ATTR.to_vec().into(), v.clone().into())],
            });
        });
    };
    set_link(&mut p, 1, &bad);
    let (errs, inc) = scrub_pg(&mut p, o[0].spg, false);
    assert!(errs > 0 && inc, "link attr mismatch found: {errs} {inc}");
    let (errs, inc) = scrub_pg(&mut p, o[0].spg, true);
    assert!(
        errs > 0 && inc,
        "a tie is not repaired (adr 0821): {errs} {inc}"
    );
    assert_eq!(
        stored(&mut p, 0, &o[0]),
        (Some(good.clone()), 0),
        "osd.0 keeps its copy"
    );
    assert_eq!(
        stored(&mut p, 1, &o[0]).0,
        Some(bad),
        "osd.1 keeps its copy"
    );
    // the operator restores the copy known to be right; the PG scrubs clean again
    set_link(&mut p, 1, &good);
    assert_eq!(scrub_pg(&mut p, o[0].spg, false), (0, false));
    assert_eq!(
        stored(&mut p, 1, &o[0]),
        (Some(good), 0),
        "osd.1 holds the link again"
    );
    assert_eq!(&read_obj(&mut p, 0, &o[0], 40).ops[0].outdata[..], &d[..]);
    // osd.1's copy of the master holds other data: digest mismatch, repaired from osd.0's copy
    corrupt(&mut p, 1, TIER, &m, |t, cid, oid| {
        t.push(store::obj::TOp::Write {
            cid,
            oid,
            off: 5,
            data: b"garbage".to_vec().into(),
        });
    });
    assert_ne!(master_data(&mut p, 1, &m), d);
    let (errs, inc) = scrub_pg(&mut p, m.spg, false);
    assert!(
        errs > 0 && inc,
        "master digest mismatch found: {errs} {inc}"
    );
    assert_eq!(scrub_pg(&mut p, m.spg, true), (0, false));
    assert_eq!(master_data(&mut p, 1, &m), d, "osd.1's master repaired");
    // the primary's copy is the corrupt one: the replica's copy is authoritative
    corrupt(&mut p, 0, TIER, &m, |t, cid, oid| {
        t.push(store::obj::TOp::Write {
            cid,
            oid,
            off: 0,
            data: b"garbage".to_vec().into(),
        });
    });
    let (errs, inc) = scrub_pg(&mut p, m.spg, false);
    assert!(
        errs > 0 && inc,
        "primary master digest mismatch found: {errs} {inc}"
    );
    assert_eq!(scrub_pg(&mut p, m.spg, true), (0, false));
    assert_eq!(master_data(&mut p, 0, &m), d, "osd.0's master repaired");
    assert_eq!(
        p.a.osds
            .iter()
            .map(|o| o.perf.op.dedup_master_quarantined)
            .sum::<u64>(),
        0
    );
    for (i, x) in o.iter().enumerate() {
        let r = read_obj(&mut p, 0, x, 50 + i as u64);
        assert_eq!((r.result, &r.ops[0].outdata[..]), (0, &d[..]));
    }
}

/// No authoritative data remains: mark both copies durably; reads and promoting writes fail, overwrite unlinks.
#[test]
fn deep_scrub_quarantines_every_bad_master_copy_and_writefull_releases_links() {
    let mut p = tier_pair();
    let (o, n, _) = link_two(&mut p, 0);
    let d = content_at(&p, 0);
    let m = master_obj(&p, &d);
    for who in [0, 1] {
        corrupt(&mut p, who, TIER, &m, |t, cid, oid| {
            t.push(store::obj::TOp::Write {
                cid,
                oid,
                off: 5,
                data: b"garbage".to_vec().into(),
            });
        });
    }
    let (errors, inconsistent) = scrub_pg(&mut p, m.spg, false);
    assert!(errors > 0 && inconsistent);
    let mark = |p: &mut Pair, who| {
        let n = p.node(who);
        let c = n.owner(m.spg.pgid.pool, m.spg.pgid.seed);
        let h = Hobject::new(m.name.as_bytes(), SnapId::NOSNAP, m.hash, TIER, b"");
        n.osds[c].pg.store.with_store(|st| {
            st.getattr(
                &storeadapt::pg_coll(m.spg),
                &storeadapt::gh(m.spg, &h),
                dl::ATTR_BROKEN,
            )
            .unwrap()
        })
    };
    let first = mark(&mut p, 0).expect("primary quarantined");
    assert_eq!(mark(&mut p, 1), Some(first.clone()), "ordinary repop");
    assert_eq!(read_obj(&mut p, 0, &o[0], 900).result, -opwire::errno::EIO);
    let promoting =
        p.a.op(POOL, &o[0].name, vec![OsdOp::write(0, b"x".to_vec())]);
    assert_eq!(op_at(&mut p, 0, 901, promoting).result, -opwire::errno::EIO);
    let extra = objects(&p, 3).pop().unwrap();
    let recs = sources(&mut p, std::slice::from_ref(&extra), &d, 880);
    let join = dedup_op(&p, &d, &[&recs[0]]);
    assert_eq!(op_at(&mut p, 0, 902, join).result, -opwire::errno::EIO);
    assert!(
        stored(&mut p, 0, &extra).0.is_none(),
        "new duplicate is not converted"
    );
    let (errors, inconsistent) = scrub_pg(&mut p, m.spg, true);
    assert!(errors > 0 && inconsistent, "pg repair keeps health visible");
    assert_eq!(mark(&mut p, 0), Some(first), "not re-marked");
    assert_eq!(
        p.a.osds
            .iter()
            .map(|o| o.perf.op.dedup_master_quarantined)
            .sum::<u64>(),
        1
    );
    for (i, x) in o.iter().enumerate() {
        let full = p.a.op(
            POOL,
            &x.name,
            vec![OsdOp::writefull(b"replacement".to_vec())],
        );
        assert_eq!(op_at(&mut p, 0, 910 + i as u64, full).result, 0);
        assert!(stored(&mut p, 0, x).0.is_none());
    }
    p.run_for(std::time::Duration::from_secs(5));
    assert_eq!(
        master_keys(&mut p, 0, &n, 920),
        None,
        "last UNREF deletes broken master"
    );
}

/// Content of 9 MiB + 100 bytes (more than two 4 MiB chunks) whose master's primary is `who`.
fn big_content_at(p: &Pair, who: i32) -> Vec<u8> {
    let map = p.a.osds[0].osdmap().unwrap().clone();
    (1u8..)
        .map(|s| {
            (0..(9usize << 20) + 100)
                .map(|i| (i % 253) as u8 ^ s)
                .collect::<Vec<u8>>()
        })
        .find(|d| {
            let n = master_name(d);
            let raw = map
                .object_to_raw_pg(TIER, n.as_bytes(), b"", b"", -1)
                .unwrap();
            let pg = PgT::new(TIER as u64, pgwire::pgmath::object_pg(raw.seed, 32));
            map.pg_to_up_acting(pg).acting_primary == who
        })
        .unwrap()
}

#[test]
fn a_write_to_a_big_linked_object_promotes_it_through_a_temp_object() {
    let mut p = tier_pair();
    let o = objects(&p, 2);
    let d = big_content_at(&p, 1);
    let n = master_name(&d);
    let recs = sources(&mut p, &o, &d, 1);
    let op = dedup_op(&p, &d, &[&recs[0], &recs[1]]);
    let r = op_at(&mut p, 1, 11, op);
    assert_eq!(results(&r), vec![DEDUP_LINKED, DEDUP_LINKED]);
    let before = stat(&mut p, &o[0], 12);
    // the promote stages three chunks in a temp object on both members, then takes them into the head in one txn
    let w =
        p.a.op(POOL, &o[0].name, vec![OsdOp::write(5, b"xyz".to_vec())]);
    assert_eq!(client_op(&mut p, 13, w).result, 0);
    p.settle();
    let mut want = d.clone();
    want[5..8].copy_from_slice(b"xyz");
    let r = read_obj(&mut p, 0, &o[0], 14);
    assert!(
        r.result == 0 && r.ops[0].outdata[..] == want[..],
        "promoted data + write"
    );
    let after = stat(&mut p, &o[0], 15);
    assert_eq!(after.0, before.0, "size unchanged");
    assert!(after.1 > before.1);
    for who in [0, 1] {
        let (attr, alloc) = stored(&mut p, who, &o[0]);
        assert!(attr.is_none(), "osd.{who}: promoted");
        assert!(alloc > 0, "osd.{who}: data back");
        let node = p.node(who);
        let c = node.owner(o[0].spg.pgid.pool, o[0].spg.pgid.seed);
        assert!(
            node.osds[c].pg.store.list_temps(o[0].spg).is_empty(),
            "osd.{who}: the temp object went with the promote"
        );
    }
    // the promote's UNREF released its key; the other object still reads the master
    assert!(drains_idle(&p));
    assert_eq!(master_keys(&mut p, 1, &n, 16), Some((1, 0)));
    let r = read_obj(&mut p, 0, &o[1], 17);
    assert!(r.result == 0 && r.ops[0].outdata[..] == d[..]);
}

/// `(data_stored, allocated)` OSD `who` reports for `pool` in its pool statfs (every core) and the bytes of `spg` in the
/// store's own counter (`object_stats`; `data_stored` itself comes from the PG's logical count, adr 0781).
fn space(p: &mut Pair, who: i32, pool: i64, spg: SpgT) -> ((i64, i64), u64) {
    let n = p.node(who);
    let f = n
        .osds
        .iter()
        .flat_map(|o| o.pg_pool_bytes_local())
        .filter(|b| b.0 == pool)
        .fold((0, 0), |a, b| {
            let s = crate::pgs::pool_statfs(b.1, b.2, b.3, b.4, b.6);
            (a.0 + s.data_stored, a.1 + s.allocated)
        });
    let c = n.owner(spg.pgid.pool, spg.pgid.seed);
    (f, n.osds[c].pg.store.object_stats(spg).1)
}

#[test]
fn links_count_their_logical_size_as_stored_and_allocate_nothing_masters_count_both() {
    let mut p = tier_pair();
    let o = same_pg(&p, 2);
    let d = content_at(&p, 1);
    let size = d.len() as i64;
    let recs = sources(&mut p, &o, &d, 1);
    let m = master_obj(&p, &d);
    let before: Vec<_> = [0, 1].map(|w| space(&mut p, w, POOL, o[0].spg)).into();
    let tier_before: Vec<_> = [0, 1].map(|w| space(&mut p, w, TIER, m.spg)).into();
    let op = dedup_op(&p, &d, &[&recs[0], &recs[1]]);
    assert_eq!(
        results(&op_at(&mut p, 1, 11, op)),
        vec![DEDUP_LINKED, DEDUP_LINKED]
    );
    for w in [0, 1] {
        let b = &before[w as usize];
        let ((stored, alloc), logical) = space(&mut p, w, POOL, o[0].spg);
        assert_eq!(logical, b.1, "osd.{w}: PG stats keep the logical size");
        assert_eq!(stored, b.0.0, "osd.{w}: STORED keeps the logical size");
        assert_eq!(alloc, b.0.1 - 2 * size, "osd.{w}: links allocate nothing");
        // the master: an ordinary object of the tier pool (stored and allocated)
        let t = &tier_before[w as usize];
        let ((stored, alloc), logical) = space(&mut p, w, TIER, m.spg);
        assert_eq!(stored, t.0.0 + size, "osd.{w}: master stored");
        assert_eq!(alloc, t.0.1 + size, "osd.{w}: master allocated");
        assert_eq!(logical, t.1 + size as u64, "osd.{w}: master logical");
    }
    // a promote allocates the data again; stored and logical unchanged
    let w =
        p.a.op(POOL, &o[0].name, vec![OsdOp::write(0, b"q".to_vec())]);
    assert_eq!(client_op(&mut p, 12, w).result, 0);
    p.settle();
    for w in [0, 1] {
        let b = &before[w as usize];
        let ((stored, alloc), logical) = space(&mut p, w, POOL, o[0].spg);
        assert_eq!((logical, stored), (b.1, b.0.0));
        assert_eq!(alloc, b.0.1 - size, "osd.{w}: one link left");
    }
    // fsck: the collection counters (logical and linked bytes) match a recount
    for who in [0, 1] {
        for x in &p.node(who).osds {
            x.pg.store.with_store(|st| {
                let r = st.check(false).unwrap();
                assert!(r.errors.is_empty(), "osd.{who}: {:?}", r.errors);
            });
        }
    }
}

/// A call held before session establishment must keep the deciding epoch.
fn start_source_call(p: &mut Pair, kind: opexec::engine::SrcKind) {
    let epoch = p.b.osds[0].osdmap().unwrap().epoch;
    let hash = objects(p, 1)[0].hash;
    let call = opexec::engine::SrcCall {
        epoch,
        src: dl::PendingSource {
            user_pool: POOL,
            osd: 0,
            rec: RecordRef {
                pool: POOL,
                alg: 1,
                digest: vec![7; 32],
                incarnation: 1,
                onode_id: 1,
                hash,
            },
        },
        kind,
    };
    p.b.osds[1].call_start(
        crate::clientop::Origin::Pg(SpgT {
            pgid: PgT::new(POOL as u64, 0),
            shard: denc::types::ShardId::NO_SHARD,
        }),
        987,
        crate::clientop::CallMsg::Src(call),
    );
}

fn queued_source_call(p: &mut Pair, kind: opexec::engine::SrcKind) -> (usize, u64) {
    start_source_call(p, kind);
    p.b.settle();
    p.b.osds
        .iter()
        .enumerate()
        .find_map(|(core, o)| {
            o.pg.calls
                .unready()
                .into_iter()
                .find(|(osd, _)| *osd == 0)
                .map(|(_, link)| (core, link))
        })
        .expect("source call queued before session up")
}

#[test]
fn queued_source_call_keeps_creation_epoch_across_map_changes() {
    use opexec::engine::SrcKind;
    for kind in [
        SrcKind::Probe { want_data: false },
        SrcKind::Convert {
            tier_pool: TIER,
            incarnation: 1,
            link_id: 1,
            master_size: 1,
        },
        SrcKind::Resolve {
            tier_pool: TIER,
            incarnation: 1,
            link_id: 1,
        },
    ] {
        let mut p = tier_pair();
        let epoch = p.b.osds[0].osdmap().unwrap().epoch;
        let (core, link) = queued_source_call(&mut p, kind.clone());
        for o in &mut p.b.osds {
            let mut map = o.osdmap().unwrap().clone();
            map.epoch += 1;
            o.map = Some(std::sync::Arc::new(map));
        }
        p.b.osds[core].client_link_ready(0, link);
        let frame = p.b.osds[core]
            .t
            .out
            .iter()
            .find(|f| matches!(f.2.0, 0x4e00 | 0x4e02 | 0x4e04))
            .expect("source frame");
        let front = frame.3.front_bytes().unwrap();
        assert_eq!(u32::from_le_bytes(front[..4].try_into().unwrap()), epoch);
    }
}

#[test]
fn cancelling_source_call_removes_remote_link_queue_and_ignores_late_answer() {
    let mut p = tier_pair();
    let (core, link) = queued_source_call(
        &mut p,
        opexec::engine::SrcKind::Convert {
            tier_pool: TIER,
            incarnation: 1,
            link_id: 1,
            master_size: 1,
        },
    );
    p.b.osds[1].call_cancel(
        crate::clientop::Origin::Pg(SpgT {
            pgid: PgT::new(POOL as u64, 0),
            shard: denc::types::ShardId::NO_SHARD,
        }),
        Some(987),
    );
    p.b.settle();
    assert_ne!(core, 1, "queue lives on another core");
    assert_eq!(p.b.osds[core].pg.calls.link_state(0).unwrap().1, 0);
    p.b.osds[core].client_link_ready(0, link);
    assert!(
        !p.b.osds[core]
            .t
            .out
            .iter()
            .any(|f| f.2.0 == messages::MOSDDedupConvert::MSG_TYPE)
    );
    p.b.osds[core].client_link_answer(0, 1, crate::clientop::CallRep::Src(Default::default()));
    p.b.settle();
    assert!(p.b.osds[1].pg.calls.is_empty());
}

#[test]
fn queued_private_source_calls_are_never_sent_after_feature_loss() {
    use opexec::engine::SrcKind;
    for kind in [
        SrcKind::Probe { want_data: false },
        SrcKind::Convert {
            tier_pool: TIER,
            incarnation: 1,
            link_id: 1,
            master_size: 1,
        },
        SrcKind::Resolve {
            tier_pool: TIER,
            incarnation: 1,
            link_id: 1,
        },
    ] {
        let mut p = tier_pair();
        let (core, link) = queued_source_call(&mut p, kind);
        for o in &mut p.b.osds {
            let mut map = o.osdmap().unwrap().clone();
            // Includes the current RESOLVE primary regardless of placement.
            for info in &mut map.osd_xinfo {
                info.features = 0;
            }
            o.map = Some(std::sync::Arc::new(map));
        }
        p.b.osds[core].client_link_ready(0, link);
        p.b.settle();
        assert!(!p.b.osds.iter().any(|o| {
            o.t.out
                .iter()
                .any(|f| matches!(f.2.0, 0x4e00 | 0x4e02 | 0x4e04))
        }));
        assert_eq!(p.b.osds[core].pg.calls.link_state(0).unwrap().1, 0);
    }
}

#[test]
fn cancelled_on_wire_source_answer_is_ignored() {
    let mut p = tier_pair();
    let (core, link) =
        queued_source_call(&mut p, opexec::engine::SrcKind::Probe { want_data: false });
    p.b.osds[core].client_link_ready(0, link);
    let tid = p.b.osds[core]
        .t
        .out
        .iter()
        .find(|f| f.2.0 == messages::MOSDDedupProbe::MSG_TYPE)
        .unwrap()
        .1;
    p.b.osds[1].call_cancel(
        crate::clientop::Origin::Pg(SpgT {
            pgid: PgT::new(POOL as u64, 0),
            shard: denc::types::ShardId::NO_SHARD,
        }),
        Some(987),
    );
    p.b.settle();
    p.b.osds[core].client_link_answer(0, tid, crate::clientop::CallRep::Src(Default::default()));
    p.b.settle();
    assert!(p.b.osds[1].pg.calls.is_empty());
    assert_eq!(p.b.osds[core].pg.calls.link_state(0).unwrap().1, 0);
}

#[test]
fn cancellation_is_ordered_after_cross_core_call_out() {
    let mut p = tier_pair();
    start_source_call(&mut p, opexec::engine::SrcKind::Probe { want_data: false });
    // Both CallOut and CallForget are still in the origin's outbox.
    p.b.osds[1].call_cancel(
        crate::clientop::Origin::Pg(SpgT {
            pgid: PgT::new(POOL as u64, 0),
            shard: denc::types::ShardId::NO_SHARD,
        }),
        Some(987),
    );
    p.b.settle();
    let (osd, link) = p.b.osds[0].pg.calls.unready()[0];
    assert_eq!(osd, 0);
    assert_eq!(p.b.osds[0].pg.calls.link_state(0).unwrap().1, 0);
    p.b.osds[0].client_link_ready(0, link);
    assert!(
        !p.b.osds[0]
            .t
            .out
            .iter()
            .any(|f| f.2.0 == messages::MOSDDedupProbe::MSG_TYPE)
    );
}

/// A finished call forgets the link copy on that link's core only (review 9d S2): the copy can live nowhere else, so a
/// broadcast to every other core is wasted cross-core traffic. Three cores on the caller's OSD make the broadcast
/// (cores 0 and 2) distinguishable from the one targeted message (core 0, osd.0's link core).
#[test]
fn a_finished_call_forgets_only_its_link_core() {
    let mut p = Pair::new(2, 3);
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
    let mut m = p.map(11, [10, 10]);
    for x in m.osd_xinfo.iter_mut() {
        x.features |= messages::FEATUREMASK_OSD_DEDUP_LINK;
    }
    p.deliver(m);
    start_source_call(&mut p, opexec::engine::SrcKind::Probe { want_data: false });
    // `start_source_call` issues on node b's core 1; osd.0's link lives on core 0
    let origin = 1;
    let id = p.b.osds[origin].pg.calls.last_id();
    p.b.settle();
    let (slot, due, _) = p.b.osds[origin]
        .pg
        .calls
        .call_state(id, p.b.t)
        .expect("call in flight");
    assert!(slot && !due, "sent, waiting for the answer");
    let link_core = p.b.osds[origin].cl.spec.peer_core(0);
    assert_eq!(link_core, 0);
    p.b.osds[origin].call_back(id, Ok(crate::clientop::CallRep::Src(Default::default())));
    let mut forgot = Vec::new();
    while let Some((dst, m)) = p.b.osds[origin].poll_xmsg() {
        if matches!(m, XMsg::CallForget { .. }) {
            forgot.push(dst);
        }
    }
    assert_eq!(forgot, vec![link_core], "one targeted forget, no broadcast");
}

#[test]
fn source_route_refuses_non_feature_recording_osd_and_resolve_primary() {
    use opexec::engine::SrcKind;
    for kind in [
        SrcKind::Probe { want_data: false },
        SrcKind::Convert {
            tier_pool: TIER,
            incarnation: 1,
            link_id: 1,
            master_size: 1,
        },
        SrcKind::Resolve {
            tier_pool: TIER,
            incarnation: 1,
            link_id: 1,
        },
    ] {
        let mut p = tier_pair();
        for o in &mut p.b.osds {
            let mut map = o.osdmap().unwrap().clone();
            for info in &mut map.osd_xinfo {
                info.features = 0;
            }
            o.map = Some(std::sync::Arc::new(map));
        }
        start_source_call(&mut p, kind);
        p.b.settle();
        assert!(p.b.osds.iter().all(|o| o.pg.calls.unready().is_empty()));
        assert!(p.b.osds[1].pg.calls.is_empty());
    }
}

/// Run the master verification of `m` on osd.0 (its primary) and return osd.0's `(verified, errors, bytes)`.
fn verify_master(p: &mut Pair, m: &Obj) -> (u64, u64, u64) {
    let c = p.a.owner(m.spg.pgid.pool, m.spg.pgid.seed);
    let h = Hobject::new(m.name.as_bytes(), SnapId::NOSNAP, m.hash, TIER, b"");
    p.a.osds[c].verify_start(m.spg, h, None);
    p.settle();
    let o = &p.a.osds[c].perf.op;
    (
        o.dedup_master_verified,
        o.dedup_master_verify_errors,
        o.dedup_master_verify_bytes,
    )
}

/// The OSD side of the EC tier master verification (dedupverify.rs; the call path is pool-type independent): a clean
/// master counts verified with its bytes, damaged attrs or data are errors, a master that is gone is dropped, a
/// cancelled or failed one never counts clean.
#[test]
fn the_master_verification_reads_the_master_through_the_engine() {
    let mut p = tier_pair();
    let (_o, _n, _) = link_two(&mut p, 0);
    let d = content_at(&p, 0);
    let m = master_obj(&p, &d);
    assert_eq!(verify_master(&mut p, &m), (1, 0, d.len() as u64), "clean");
    // dedup_count behind the master path
    let set_count = |p: &mut Pair, v: u64| {
        corrupt(p, 0, TIER, &m, |t, cid, oid| {
            t.push(store::obj::TOp::SetAttrs {
                cid,
                oid,
                attrs: vec![(
                    dl::ATTR_COUNT.to_vec().into(),
                    v.to_le_bytes().to_vec().into(),
                )],
            });
        });
    };
    set_count(&mut p, 7);
    assert_eq!(verify_master(&mut p, &m).1, 1, "dedup_count != keys");
    assert_eq!(
        p.a.osds
            .iter()
            .map(|o| o.perf.op.dedup_master_quarantined)
            .sum::<u64>(),
        0,
        "key mismatch is not quarantined"
    );
    set_count(&mut p, 2);
    assert_eq!(verify_master(&mut p, &m).0, 2, "clean again");
    // data
    corrupt(&mut p, 0, TIER, &m, |t, cid, oid| {
        t.push(store::obj::TOp::Write {
            cid,
            oid,
            off: 5,
            data: b"garbage".to_vec().into(),
        });
    });
    let before = verify_master(&mut p, &m);
    assert_eq!(
        (before.0, before.1),
        (2, 2),
        "data hash differs from the name"
    );
    assert_eq!(
        p.a.osds
            .iter()
            .map(|o| o.perf.op.dedup_master_quarantined)
            .sum::<u64>(),
        1,
        "verification durably quarantines a data mismatch"
    );
    // no such master: dropped, nothing counted
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let gone = (50u8..)
        .map(|s| master_obj(&p, &data(s)))
        .find(|m| map.pg_to_up_acting(m.spg.pgid).acting_primary == 0)
        .unwrap();
    assert_eq!(verify_master(&mut p, &gone), before);
    // a master whose primary is osd.1 (the call crosses the link: pending until the answer arrives): cancelled, no
    // answer, no count, no call left
    let far = (50u8..)
        .map(|s| master_obj(&p, &data(s)))
        .find(|m| map.pg_to_up_acting(m.spg.pgid).acting_primary == 1)
        .unwrap();
    let cf = p.a.owner(far.spg.pgid.pool, far.spg.pgid.seed);
    let hf = Hobject::new(far.name.as_bytes(), SnapId::NOSNAP, far.hash, TIER, b"");
    let e0 = p.a.osds[cf].perf.op.dedup_master_verify_errors;
    p.a.osds[cf].verify_start(far.spg, hf.clone(), None);
    assert_eq!(p.a.osds[cf].pg.verify.ids().len(), 1, "waits for osd.1");
    p.a.osds[cf].verify_cancel(far.spg);
    assert!(p.a.osds[cf].pg.verify.ids().is_empty());
    p.settle();
    assert!(p.a.osds[cf].pg.calls.is_empty());
    assert_eq!(verify_master(&mut p, &gone), before);
    // the facility gave up (WARNING TIMEOUT) or the read failed: one error each
    for r in [Err(opwire::errno::ETIMEDOUT), Ok(-opwire::errno::EIO)] {
        p.a.osds[cf].verify_start(far.spg, hf.clone(), None);
        let id = p.a.osds[cf].pg.verify.ids()[0];
        let r = r.map(|rc| {
            crate::clientop::CallRep::Op(Box::new(MOSDOpReply {
                result: rc,
                ..Default::default()
            }))
        });
        p.a.osds[cf].verify_answer(id, r);
        p.a.osds[cf].verify_cancel(far.spg);
    }
    assert_eq!(p.a.osds[cf].perf.op.dedup_master_verify_errors, e0 + 2);
}

#[test]
fn dedup_listing_follows_primary_change_without_deleting_former_record() {
    let mut p = pair();
    let o = objects(&p, 1).remove(0);
    write(&mut p, &o, &data(1), 9100);
    deep_scrub(&mut p, o.spg);
    assert!(record(&p, &o).is_some());
    let list = |p: &mut Pair| {
        let mut sources = Vec::new();
        for who in [0, 1] {
            for osd in &mut p.node(who).osds {
                let (r, part) = osd
                    .query_local_ext(
                        "bluestore dedup list",
                        &serde_json::json!({
                            "pool": POOL, "max": 100, "max_duration": 0
                        }),
                    )
                    .unwrap();
                assert_eq!(r, 0);
                assert!(part["completed"].as_bool().unwrap());
                for e in part["entries"].as_array().unwrap() {
                    assert_eq!(
                        e["hash_key"].as_u64().unwrap(),
                        u64::from(o.hash.reverse_bits())
                    );
                    sources.push(who);
                }
            }
        }
        sources
    };
    assert_eq!(list(&mut p), [0]);
    let mut map = p.map(11, [10, 10]);
    map.pg_temp.insert(o.spg.pgid, vec![1, 0]);
    p.deliver(map);
    assert!(!p.a.osds[0].dedup_primary_pgs(POOL)[o.spg.pgid.seed as usize]);
    assert!(p.b.osds[0].dedup_primary_pgs(POOL)[o.spg.pgid.seed as usize]);
    assert!(
        record(&p, &o).is_some(),
        "former primary still holds the record"
    );
    assert!(list(&mut p).is_empty(), "new primary has not collected yet");
    let core = p.b.owner(o.spg.pgid.pool, o.spg.pgid.seed);
    p.b.osds[core].pg.store.scrub_role(o.spg, true);
    let mut start = Hobject::MIN();
    loop {
        let part =
            p.b.osds[core]
                .pg
                .store
                .scrub_slice(o.spg, &start, &Hobject::MAX(), true, 64, 1 << 20);
        p.settle();
        // refused for store loads (form R): the same slice runs again after the store moved
        let Ok(part) = part else {
            continue;
        };
        match part.next {
            Some(next) => start = next,
            None => break,
        }
    }
    assert_eq!(list(&mut p), [1]);
    assert!(
        record(&p, &o).is_some(),
        "listing must not delete former-primary records"
    );
    assert!(p.a.osds[0].dedup_primary_pgs(999).is_empty());
}

#[test]
fn dedup_listing_ec_filter_uses_acting_primary_on_nonzero_shard() {
    let mut p = pair();
    let mut map = p.map(11, [10, 10]);
    map.pools.get_mut(&POOL).unwrap().ptype = osdmap::pool::TYPE_ERASURE;
    let pg = PgT::new(POOL as u64, 3);
    map.pg_temp.insert(pg, vec![0, 1]);
    map.primary_temp.insert(pg, 1);
    let mapping = map.pg_to_up_acting(pg);
    assert_eq!(mapping.acting, [0, 1]);
    assert_eq!(mapping.acting_primary, 1);
    // Exercise filter construction without activating an EC PG in the replicated Pair.
    for who in [0, 1] {
        for osd in &mut p.node(who).osds {
            osd.map = Some(Arc::new(map.clone()));
            let filter = osd.dedup_primary_pgs(POOL);
            assert_eq!(filter.len(), map.pool(POOL).unwrap().pg_num as usize);
            assert_eq!(filter[pg.seed as usize], who == 1);
            assert!(osd.dedup_primary_pgs(999).is_empty());
            osd.map = None;
            assert!(osd.dedup_primary_pgs(POOL).is_empty());
        }
    }
}

#[test]
fn dedup_listing_primary_memo_reuses_pool_epoch() {
    let mut p = pair();
    let pg = PgT::new(POOL as u64, 3);
    let mut map = p.map(11, [10, 10]);
    map.pg_temp.insert(pg, vec![0, 1]);
    let osd = &mut p.a.osds[0];
    osd.map = Some(Arc::new(map.clone()));
    let first = osd.dedup_primary_pgs(POOL);
    assert!(first[pg.seed as usize]);
    assert!(Arc::ptr_eq(&first, &osd.dedup_primary_pgs(POOL)));

    map.epoch += 1;
    map.pg_temp.insert(pg, vec![1, 0]);
    osd.map = Some(Arc::new(map));
    let next = osd.dedup_primary_pgs(POOL);
    assert!(!Arc::ptr_eq(&first, &next));
    assert!(!next[pg.seed as usize]);
    assert!(
        first[pg.seed as usize],
        "in-flight snapshots stay unchanged"
    );
    assert!(Arc::ptr_eq(&next, &osd.dedup_primary_pgs(POOL)));

    let absent = osd.dedup_primary_pgs(999);
    assert!(absent.is_empty());
    assert!(Arc::ptr_eq(&absent, &osd.dedup_primary_pgs(999)));
    let restored = osd.dedup_primary_pgs(POOL);
    assert!(!Arc::ptr_eq(&next, &restored));
    assert_eq!(restored, next);

    osd.map = None;
    assert!(osd.dedup_primary_pgs(POOL).is_empty());
    assert!(osd.dedup_primary_memo.is_none());
}

#[path = "dedupmaster_tests/split_fetch.rs"]
mod split_fetch;

#[path = "dedupmaster_tests/convert_fence.rs"]
mod convert_fence;
