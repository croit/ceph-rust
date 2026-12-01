// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking, master side (doc/spec/dedup-linking.md 7): DEDUP runs on a master of the test PG (the tier pool),
//! source calls answered by the test, UNREF, master protection.
mod common;
use common::*;
use denc::types::{EntityAddr, Hobject, SnapId};
use opexec::engine::{SrcCall, SrcKind, SrcReply};
use opexec::{ClientReq, Engine, ObjView, Out};
use opwire::dedup_link::{
    self as dl, DEDUP_FULL, DEDUP_LINKED, DEDUP_PENDING, DEDUP_REFUSED, DEDUP_SINGLE, DEDUP_STALE,
    DedupReq, DedupResult, DedupSource, KeyVal, SourceResult, UnrefReq,
};
use opwire::{MOSDOp, MOSDOpReply, OsdOp, errno, op as code};
use sha2::Digest;
use std::sync::Arc;

const USER: i64 = 3;
const ESTALE: i32 = -errno::ESTALE;

fn data(seed: u8) -> Vec<u8> {
    pattern(10_000, seed)
}

fn digest(d: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(d).to_vec()
}

fn name(d: &[u8]) -> Vec<u8> {
    dl::master_name(1, &digest(d)).unwrap()
}

fn tier() -> TPg {
    let mut pg = TPg::new();
    pg.dedup = Some(TDedup {
        user_pool: USER,
        apps: Default::default(),
        topology: Ok(()),
        features: true,
        link_max: 0,
        min_refs: 2,
        ec_src: None,
    });
    pg
}

fn src(osd: i32, n: u32) -> DedupSource {
    DedupSource {
        onode_id: 0,
        osd,
        incarnation: 1000 + u64::from(n),
        hash: n,
    }
}

fn dedup_op(d: &[u8], sources: Vec<DedupSource>) -> MOSDOp {
    let mut o = OsdOp::new(code::DEDUP);
    o.indata = denc::to_vec(&DedupReq {
        user_pool: USER,
        alg: 1,
        digest: digest(d),
        sources,
    })
    .unwrap()
    .into();
    mkop(&name(d), vec![o])
}

fn send(
    pg: &mut TPg,
    eng: &mut Engine,
    conn: u64,
    tid: u64,
    op: MOSDOp,
    caps: Option<&str>,
) -> Vec<Out> {
    submit(pg, eng, conn, tid, op, caps);
    settle(pg, eng)
}

/// [`send`] without running the writes to completion.
fn submit(pg: &mut TPg, eng: &mut Engine, conn: u64, tid: u64, op: MOSDOp, caps: Option<&str>) {
    let req = ClientReq {
        placement_read: None,
        conn,
        caps: caps.map(|c| Arc::new(opexec::caps::Caps::parse(c).unwrap())),
        tid,
        op: Box::new(op),
        who: client(7),
        addr: EntityAddr::default(),
        peer_addr: EntityAddr::default(),
        features: 0x3f17_ffff_fffd_ffff,
    };
    eng.on_op(pg, req);
}

/// The source calls among `outs` (taken out).
fn calls(outs: &mut Vec<Out>) -> Vec<(u64, SrcCall)> {
    let mut v = Vec::new();
    outs.retain(|o| match o {
        Out::SrcCall { step, call, .. } => {
            v.push((*step, (**call).clone()));
            false
        }
        _ => true,
    });
    v
}

fn answer(pg: &mut TPg, eng: &mut Engine, step: u64, r: Result<SrcReply, i32>) -> Vec<Out> {
    eng.on_src_reply(pg, step, r);
    settle(pg, eng)
}

fn ok(size: u64, data: Option<&[u8]>) -> Result<SrcReply, i32> {
    Ok(SrcReply {
        r: 0,
        size,
        data: data
            .map(|d| vec![bytes::Bytes::copy_from_slice(d)])
            .unwrap_or_default(),
    })
}

fn stale() -> Result<SrcReply, i32> {
    Ok(SrcReply {
        r: ESTALE,
        ..Default::default()
    })
}

fn results(rep: &MOSDOpReply) -> Vec<(u8, i32)> {
    assert_eq!(rep.result, 0, "{rep:?}");
    denc::from_slice::<DedupResult>(&rep.ops[0].outdata)
        .unwrap()
        .results
        .into_iter()
        .map(|SourceResult { result, reason }| (result, reason))
        .collect()
}

fn u64_attr(pg: &TPg, n: &[u8], a: &[u8]) -> Option<u64> {
    pg.store
        .ov_getattr(pg.spg, &head(n), a)
        .ok()
        .flatten()
        .map(|b| u64::from_le_bytes(b[..8].try_into().unwrap()))
}

/// `(inc, next, count)` of master `n`; `None` = no such object.
fn master(pg: &TPg, n: &[u8]) -> Option<(u64, u64, u64)> {
    pg.store.ov_getattr(pg.spg, &head(n), b"_").ok().flatten()?;
    Some((
        u64_attr(pg, n, dl::ATTR_INC).unwrap_or(0),
        u64_attr(pg, n, dl::ATTR_NEXT).unwrap_or(0),
        u64_attr(pg, n, dl::ATTR_COUNT).unwrap_or(0),
    ))
}

fn key(pg: &TPg, n: &[u8], id: u64) -> Option<KeyVal> {
    let k = id.to_be_bytes();
    pg.store
        .ov_omap_get(pg.spg, &head(n), &[&k[..]])
        .unwrap()
        .get(&k[..])
        .map(|v| KeyVal::decode(v).unwrap())
}

fn pend_list(pg: &TPg, n: &[u8]) -> Vec<u64> {
    pg.store
        .ov_getattr(pg.spg, &head(n), dl::ATTR_PEND)
        .ok()
        .flatten()
        .map(|b| dl::decode_ids(&b).unwrap())
        .unwrap_or_default()
}

fn read_all(pg: &mut TPg, eng: &mut Engine, n: &[u8], tid: u64) -> MOSDOpReply {
    let mut outs = run(pg, eng, 1, tid, client(7), mkop(n, vec![OsdOp::read(0, 0)]));
    reply_of(&mut outs, 1, tid).unwrap()
}

/// A new master of `d` with links 1 and 2 (sources (0, 1) and (1, 2)); its incarnation.
fn create(pg: &mut TPg, eng: &mut Engine, d: &[u8], tid: u64) -> u64 {
    let size = d.len() as u64;
    let mut outs = send(
        pg,
        eng,
        1,
        tid,
        dedup_op(d, vec![src(0, 1), src(1, 2)]),
        None,
    );
    let c = calls(&mut outs);
    assert_eq!(c.len(), 2, "PROBE of both sources: {outs:?}");
    assert!(c.iter().all(|(_, call)| call.epoch == pg.epoch));
    assert!(matches!(c[0].1.kind, SrcKind::Probe { want_data: true }));
    assert!(matches!(c[1].1.kind, SrcKind::Probe { want_data: false }));
    assert_eq!(
        (
            c[0].1.src.osd,
            c[0].1.src.rec.incarnation,
            c[0].1.src.rec.hash
        ),
        (0, 1001, 1)
    );
    assert!(
        reply_of(&mut outs, 1, tid).is_none(),
        "no reply before the run ends"
    );
    answer(pg, eng, c[0].0, ok(size, Some(d)));
    let mut outs = answer(pg, eng, c[1].0, ok(size, None));
    let conv = calls(&mut outs);
    assert_eq!(conv.len(), 2, "CONVERT of both sources: {outs:?}");
    assert!(conv.iter().all(|(_, call)| call.epoch == pg.epoch));
    let (inc, next, count) = master(pg, &name(d)).expect("the master exists before CONVERT");
    assert_eq!((next, count), (3, 2));
    assert_eq!(pend_list(pg, &name(d)), vec![1, 2]);
    for (i, (_, c)) in conv.iter().enumerate() {
        assert_eq!(
            c.kind,
            SrcKind::Convert {
                tier_pool: POOL as i64,
                incarnation: inc,
                link_id: 1 + i as u64,
                master_size: size
            }
        );
    }
    answer(pg, eng, conv[0].0, ok(0, None));
    let mut outs = answer(pg, eng, conv[1].0, ok(0, None));
    let rep = reply_of(&mut outs, 1, tid).expect("the DEDUP answered");
    assert_eq!(results(&rep), vec![(DEDUP_LINKED, 0), (DEDUP_LINKED, 0)]);
    inc
}

#[test]
fn a_new_master_holds_the_data_and_both_links() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let d = data(1);
    let inc = create(&mut pg, &mut eng, &d, 1);
    let n = name(&d);
    assert_eq!(master(&pg, &n), Some((inc, 3, 2)));
    assert!(pend_list(&pg, &n).is_empty());
    assert_eq!(key(&pg, &n, 1), Some(KeyVal::Active));
    assert_eq!(key(&pg, &n, 2), Some(KeyVal::Active));
    let r = read_all(&mut pg, &mut eng, &n, 2);
    assert_eq!(&r.ops[0].outdata[..], &d[..]);
    // a second DEDUP adds a source to the existing master without PROBE
    let mut outs = send(&mut pg, &mut eng, 1, 3, dedup_op(&d, vec![src(2, 3)]), None);
    let c = calls(&mut outs);
    assert_eq!(c.len(), 1);
    assert!(matches!(c[0].1.kind, SrcKind::Convert { link_id: 3, .. }));
    let mut outs = answer(&mut pg, &mut eng, c[0].0, ok(0, None));
    assert_eq!(
        results(&reply_of(&mut outs, 1, 3).unwrap()),
        vec![(DEDUP_LINKED, 0)]
    );
    assert_eq!(master(&pg, &n), Some((inc, 4, 3)));
    assert_eq!(eng.c.dedup_sources_linked, 3);
}

#[test]
fn a_resend_waits_for_the_run_and_gets_the_logged_result() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let d = data(2);
    let size = d.len() as u64;
    let op = dedup_op(&d, vec![src(0, 1), src(1, 2)]);
    let mut outs = send(&mut pg, &mut eng, 1, 9, op.clone(), None);
    let c = calls(&mut outs);
    // same reqid (client 7, tid 9) on another connection while the run is at PROBE: it waits
    let mut outs2 = send(&mut pg, &mut eng, 2, 9, op.clone(), None);
    assert!(calls(&mut outs2).is_empty() && reply_of(&mut outs2, 2, 9).is_none());
    answer(&mut pg, &mut eng, c[0].0, ok(size, Some(&d)));
    let mut outs = answer(&mut pg, &mut eng, c[1].0, stale());
    // one valid source: single, nothing written, the waiting resend runs again (no state changed)
    let first = results(&reply_of(&mut outs, 1, 9).unwrap());
    assert_eq!(first, vec![(DEDUP_SINGLE, 0), (DEDUP_STALE, 0)]);
    assert!(master(&pg, &name(&d)).is_none());
    let c = calls(&mut outs);
    assert_eq!(c.len(), 2, "the resend probes again");
    answer(&mut pg, &mut eng, c[0].0, ok(size, Some(&d)));
    let mut outs = answer(&mut pg, &mut eng, c[1].0, ok(size, None));
    let conv = calls(&mut outs);
    // a third copy arrives while CONVERT runs: it waits, then gets the logged result
    let mut outs3 = send(&mut pg, &mut eng, 3, 9, op.clone(), None);
    assert!(reply_of(&mut outs3, 3, 9).is_none());
    answer(&mut pg, &mut eng, conv[0].0, ok(0, None));
    let mut outs = answer(&mut pg, &mut eng, conv[1].0, ok(0, None));
    let r2 = reply_of(&mut outs, 2, 9).unwrap();
    assert_eq!(results(&r2), vec![(DEDUP_LINKED, 0), (DEDUP_LINKED, 0)]);
    let r3 = reply_of(&mut outs, 3, 9).expect("the waiting resend is answered from the log");
    assert_eq!(results(&r3), results(&r2));
    assert_eq!(r3.replay_version, r2.replay_version);
    assert!(calls(&mut outs).is_empty());
    // later resends too
    let mut outs = send(&mut pg, &mut eng, 4, 9, op, None);
    assert_eq!(results(&reply_of(&mut outs, 4, 9).unwrap()), results(&r2));
}

#[test]
fn results_cover_duplicates_cap_bad_data_and_pending() {
    let mut pg = tier();
    pg.dedup.as_mut().unwrap().link_max = 2;
    let mut eng = engine(&pg);
    let d = data(3);
    let size = d.len() as u64;
    // dup of the first, a bad entry, two in the cap room, one beyond it
    let op = dedup_op(
        &d,
        vec![src(0, 1), src(0, 1), src(-1, 5), src(1, 2), src(1, 3)],
    );
    let mut outs = send(&mut pg, &mut eng, 1, 1, op, None);
    let c = calls(&mut outs);
    assert_eq!(c.len(), 2);
    // the first source's data does not hash to the digest: refused; the other alone is single
    answer(&mut pg, &mut eng, c[0].0, ok(size, Some(&data(4))));
    let mut outs = answer(&mut pg, &mut eng, c[1].0, ok(size, None));
    let c = calls(&mut outs);
    assert!(c.is_empty(), "no other valid source to fetch from: {c:?}");
    assert_eq!(
        results(&reply_of(&mut outs, 1, 1).unwrap()),
        vec![
            (DEDUP_REFUSED, -errno::EBADMSG),
            (DEDUP_REFUSED, -errno::EEXIST),
            (DEDUP_REFUSED, -errno::EINVAL),
            (DEDUP_SINGLE, 0),
            (DEDUP_FULL, 0)
        ]
    );
    assert!(master(&pg, &name(&d)).is_none());
    // the data source went stale: the data comes from the next valid source
    pg.dedup.as_mut().unwrap().link_max = 0;
    let mut outs = send(
        &mut pg,
        &mut eng,
        1,
        2,
        dedup_op(&d, vec![src(0, 1), src(1, 2), src(1, 3)]),
        None,
    );
    let c = calls(&mut outs);
    answer(&mut pg, &mut eng, c[0].0, stale());
    answer(&mut pg, &mut eng, c[1].0, ok(size, None));
    let mut outs = answer(&mut pg, &mut eng, c[2].0, ok(size, None));
    let f = calls(&mut outs);
    assert_eq!(f.len(), 1);
    assert_eq!(
        (f[0].1.src.rec.hash, &f[0].1.kind),
        (2, &SrcKind::Probe { want_data: true })
    );
    let mut outs = answer(&mut pg, &mut eng, f[0].0, ok(size, Some(&d)));
    let conv = calls(&mut outs);
    assert_eq!(conv.len(), 2);
    // one CONVERT gets no answer (age limit): the key stays pending
    answer(&mut pg, &mut eng, conv[0].0, ok(0, None));
    let mut outs = answer(&mut pg, &mut eng, conv[1].0, Err(errno::ETIMEDOUT));
    assert_eq!(
        results(&reply_of(&mut outs, 1, 2).unwrap()),
        vec![(DEDUP_STALE, 0), (DEDUP_LINKED, 0), (DEDUP_PENDING, 0)]
    );
    let n = name(&d);
    let (inc, _, count) = master(&pg, &n).unwrap();
    assert_eq!(count, 2);
    assert_eq!(pend_list(&pg, &n), vec![2]);
    assert!(matches!(key(&pg, &n, 2), Some(KeyVal::Pending(s)) if s.rec.hash == 3 && s.osd == 1));
    // the next DEDUP resolves it first (here: fenced, the key goes), then links its own source
    let mut outs = send(&mut pg, &mut eng, 1, 3, dedup_op(&d, vec![src(0, 7)]), None);
    let c = calls(&mut outs);
    assert_eq!(c.len(), 1);
    assert_eq!(
        c[0].1.kind,
        SrcKind::Resolve {
            tier_pool: POOL as i64,
            incarnation: inc,
            link_id: 2
        }
    );
    assert_eq!(c[0].1.src.rec.hash, 3);
    let mut outs = answer(&mut pg, &mut eng, c[0].0, stale());
    let conv = calls(&mut outs);
    assert!(matches!(
        conv[0].1.kind,
        SrcKind::Convert { link_id: 3, .. }
    ));
    let mut outs = answer(&mut pg, &mut eng, conv[0].0, ok(0, None));
    assert_eq!(
        results(&reply_of(&mut outs, 1, 3).unwrap()),
        vec![(DEDUP_LINKED, 0)]
    );
    assert_eq!(master(&pg, &n), Some((inc, 4, 2)));
    assert!(key(&pg, &n, 2).is_none() && pend_list(&pg, &n).is_empty());
}

#[test]
fn every_converted_source_stale_rolls_the_creation_back() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let d = data(5);
    let size = d.len() as u64;
    let mut outs = send(
        &mut pg,
        &mut eng,
        1,
        1,
        dedup_op(&d, vec![src(0, 1), src(1, 2)]),
        None,
    );
    let c = calls(&mut outs);
    answer(&mut pg, &mut eng, c[0].0, ok(size, Some(&d)));
    let mut outs = answer(&mut pg, &mut eng, c[1].0, ok(size, None));
    let conv = calls(&mut outs);
    answer(&mut pg, &mut eng, conv[0].0, stale());
    let mut outs = answer(&mut pg, &mut eng, conv[1].0, stale());
    assert_eq!(
        results(&reply_of(&mut outs, 1, 1).unwrap()),
        vec![(DEDUP_STALE, 0), (DEDUP_STALE, 0)]
    );
    assert!(
        master(&pg, &name(&d)).is_none(),
        "count 0 removes the master"
    );
}

#[test]
fn step_one_refuses_without_state_change() {
    let d = data(6);
    let good = dedup_op(&d, vec![src(0, 1), src(1, 2)]);
    let with_digest = |alg: u8, dg: Vec<u8>| {
        let mut op = good.clone();
        op.ops[0].indata = denc::to_vec(&DedupReq {
            user_pool: USER,
            alg,
            digest: dg,
            sources: vec![src(0, 1)],
        })
        .unwrap()
        .into();
        op
    };
    let mut two = good.clone();
    two.ops.push(OsdOp::read(0, 1));
    let mut nsp = good.clone();
    nsp.oloc.nspace = b"ns".to_vec();
    let mut other_pool = good.clone();
    other_pool.ops[0].indata = denc::to_vec(&DedupReq {
        user_pool: 9,
        alg: 1,
        digest: digest(&d),
        sources: vec![],
    })
    .unwrap()
    .into();
    type Setup = fn(&mut TPg);
    let cases: Vec<(&str, MOSDOp, Setup, Option<&str>, i32)> = vec![
        (
            "linking off",
            good.clone(),
            |pg| pg.dedup = None,
            None,
            errno::EOPNOTSUPP,
        ),
        ("no such user pool", other_pool, |_| {}, None, errno::ENOENT),
        (
            "no caps on the user pool",
            good.clone(),
            |_| {},
            Some("allow rw pool=testpool"),
            errno::EPERM,
        ),
        (
            "user pool empty namespace is not pool-wide",
            good.clone(),
            |_| {},
            Some("allow rw pool=testpool; allow rw pool=userpool namespace=\"\""),
            errno::EPERM,
        ),
        (
            "read-only on the tier pool",
            good.clone(),
            |_| {},
            Some("allow r"),
            errno::EPERM,
        ),
        (
            "not the user pool's tier",
            good.clone(),
            |pg| pg.dedup.as_mut().unwrap().topology = Err(errno::EINVAL),
            None,
            errno::EINVAL,
        ),
        (
            "ecsha256 of a replicated user pool",
            with_digest(2, digest(&d)),
            |_| {},
            None,
            errno::EINVAL,
        ),
        (
            "sha256 of an EC user pool",
            good.clone(),
            |pg| pg.dedup.as_mut().unwrap().ec_src = Some((2, 4096)),
            None,
            errno::EINVAL,
        ),
        (
            "digest of another content",
            with_digest(1, digest(b"x")),
            |_| {},
            None,
            errno::EINVAL,
        ),
        ("namespace", nsp, |_| {}, None, errno::EINVAL),
        ("two ops", two, |_| {}, None, errno::EINVAL),
        (
            "an acting OSD without the feature",
            good.clone(),
            |pg| pg.dedup.as_mut().unwrap().features = false,
            None,
            errno::EOPNOTSUPP,
        ),
    ];
    for (what, op, setup, caps, err) in cases {
        let mut pg = tier();
        setup(&mut pg);
        let mut eng = engine(&pg);
        let mut outs = send(&mut pg, &mut eng, 1, 1, op, caps);
        assert!(calls(&mut outs).is_empty(), "{what}");
        let r = reply_of(&mut outs, 1, 1).unwrap_or_else(|| panic!("{what}: answered"));
        assert_eq!(r.result, -err, "{what}");
        assert!(master(&pg, &name(&d)).is_none(), "{what}");
        assert!(pg.entries.is_empty(), "{what}: nothing logged");
    }
    // full caps pass step 1; so does the every-namespace glob on the user pool (`namespace=""*` covers every
    // namespace, `Caps::allows_whole_pool`), unlike the default namespace alone above
    for caps in [
        "allow rw",
        "allow rw pool=testpool; allow rw pool=userpool namespace=\"\"*",
    ] {
        let mut pg = tier();
        let mut eng = engine(&pg);
        let mut outs = send(&mut pg, &mut eng, 1, 1, good.clone(), Some(caps));
        assert_eq!(calls(&mut outs).len(), 2, "{caps}");
    }
}

#[test]
fn masters_change_only_through_dedup_and_unref() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let d = data(7);
    let inc = create(&mut pg, &mut eng, &d, 1);
    let n = name(&d);
    let writes = vec![
        OsdOp::write(0, b"x".to_vec()),
        OsdOp::writefull(b"x".to_vec()),
        OsdOp::truncate(1),
        OsdOp::setxattr(b"a", b"b"),
        OsdOp::new(code::DELETE),
        OsdOp::omap_set_vals(&std::collections::BTreeMap::from([(
            b"k".to_vec(),
            b"v".to_vec(),
        )])),
    ];
    for (i, w) in writes.into_iter().enumerate() {
        let tid = 10 + i as u64;
        let mut outs = run(&mut pg, &mut eng, 1, tid, client(7), mkop(&n, vec![w]));
        assert_eq!(
            reply_of(&mut outs, 1, tid).unwrap().result,
            -errno::EPERM,
            "op {i}"
        );
    }
    assert_eq!(
        &read_all(&mut pg, &mut eng, &n, 20).ops[0].outdata[..],
        &d[..]
    );
    assert_eq!(master(&pg, &n), Some((inc, 3, 2)));
    // the internal ops are not a client's
    for c in [code::DEDUP_READ, code::DEDUP_APPLY] {
        let mut outs = run(
            &mut pg,
            &mut eng,
            1,
            21,
            client(7),
            mkop(&n, vec![OsdOp::new(c)]),
        );
        assert_eq!(
            reply_of(&mut outs, 1, 21).unwrap().result,
            -errno::EOPNOTSUPP
        );
    }
    // an object of a master's name written by a client is no master: writable, and DEDUP refuses it
    let d2 = data(8);
    let n2 = name(&d2);
    let mut outs = run(
        &mut pg,
        &mut eng,
        1,
        22,
        client(7),
        mkop(&n2, vec![OsdOp::writefull(b"y".to_vec())]),
    );
    assert_eq!(reply_of(&mut outs, 1, 22).unwrap().result, 0);
    let mut outs = send(
        &mut pg,
        &mut eng,
        1,
        23,
        dedup_op(&d2, vec![src(0, 1), src(1, 2)]),
        None,
    );
    assert!(calls(&mut outs).is_empty());
    assert_eq!(reply_of(&mut outs, 1, 23).unwrap().result, -errno::EEXIST);
}

fn unref(pg: &mut TPg, eng: &mut Engine, n: &[u8], inc: u64, link_id: u64, tid: u64) -> i32 {
    let mut o = OsdOp::new(code::UNREF);
    o.indata = denc::to_vec(&UnrefReq {
        incarnation: inc,
        link_id,
    })
    .unwrap()
    .into();
    let mut outs = run(
        pg,
        eng,
        1,
        tid,
        denc::types::EntityName::osd(1),
        mkop(n, vec![o]),
    );
    reply_of(&mut outs, 1, tid).unwrap().result
}

#[test]
fn unref_rejects_ordinary_clients_even_with_tier_pool_rw() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let d = data(9);
    let inc = create(&mut pg, &mut eng, &d, 1);
    let n = name(&d);
    for (tid, caps) in [(2, Some("allow rw pool=testpool")), (3, Some("allow *"))] {
        let mut o = OsdOp::new(code::UNREF);
        o.indata = denc::to_vec(&UnrefReq {
            incarnation: inc,
            link_id: 1,
        })
        .unwrap()
        .into();
        let mut outs = send(&mut pg, &mut eng, 1, tid, mkop(&n, vec![o]), caps);
        assert_eq!(reply_of(&mut outs, 1, tid).unwrap().result, -errno::EPERM);
        assert_eq!(master(&pg, &n), Some((inc, 3, 2)));
        assert!(key(&pg, &n, 1).is_some());
    }
    assert_eq!(unref(&mut pg, &mut eng, &n, inc, 1, 4), 0);
}

#[test]
fn unref_drops_one_key_once_and_the_last_removes_the_master() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let d = data(9);
    let inc = create(&mut pg, &mut eng, &d, 1);
    let n = name(&d);
    assert_eq!(unref(&mut pg, &mut eng, &n, inc, 1, 2), 0);
    assert_eq!(master(&pg, &n), Some((inc, 3, 1)));
    assert!(key(&pg, &n, 1).is_none());
    let logged = pg.entries.len();
    // Again, another incarnation, an unknown link, no such object: 0, log-only dup-detection entries.
    assert_eq!(unref(&mut pg, &mut eng, &n, inc, 1, 3), 0);
    assert_eq!(unref(&mut pg, &mut eng, &n, inc + 1, 2, 4), 0);
    assert_eq!(unref(&mut pg, &mut eng, &n, inc, 9, 5), 0);
    assert_eq!(unref(&mut pg, &mut eng, b"nosuch", inc, 2, 6), 0);
    assert_eq!(pg.entries.len(), logged + 4);
    for entry in &pg.entries[logged..] {
        assert_eq!((entry.op, entry.return_code), (pgwire::LogOp::ERROR, 0));
    }
    assert_eq!(master(&pg, &n), Some((inc, 3, 1)));
    assert!(key(&pg, &n, 1).is_none() && key(&pg, &n, 2).is_some());
    assert_eq!(unref(&mut pg, &mut eng, &n, inc, 2, 7), 0);
    assert!(
        master(&pg, &n).is_none(),
        "the last link removes the master"
    );
}

#[test]
fn unref_is_ordered_behind_a_running_dedup() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let d = data(10);
    let inc = create(&mut pg, &mut eng, &d, 1);
    let n = name(&d);
    let mut outs = send(&mut pg, &mut eng, 1, 2, dedup_op(&d, vec![src(2, 3)]), None);
    let c = calls(&mut outs);
    let mut o = OsdOp::new(code::UNREF);
    o.indata = denc::to_vec(&UnrefReq {
        incarnation: inc,
        link_id: 1,
    })
    .unwrap()
    .into();
    let mut outs = run(
        &mut pg,
        &mut eng,
        1,
        3,
        denc::types::EntityName::osd(1),
        mkop(&n, vec![o]),
    );
    assert!(
        reply_of(&mut outs, 1, 3).is_none(),
        "UNREF waits for the DEDUP"
    );
    let mut outs = answer(&mut pg, &mut eng, c[0].0, ok(0, None));
    assert!(reply_of(&mut outs, 1, 2).is_some() && reply_of(&mut outs, 1, 3).is_some());
    assert_eq!(master(&pg, &n), Some((inc, 4, 2)));
    assert!(key(&pg, &n, 1).is_none() && key(&pg, &n, 3).is_some());
}

fn held(
    pg: &mut TPg,
    eng: &mut Engine,
    who: denc::types::EntityName,
    link_id: u64,
    tid: u64,
) -> i32 {
    let mut o = OsdOp::new(code::LINK_HELD);
    o.indata = denc::to_vec(&dl::LinkHeldReq {
        tier_pool: 7,
        alg: 1,
        digest: vec![1; 32],
        incarnation: 3,
        link_id,
    })
    .unwrap()
    .into();
    let mut outs = run(pg, eng, 1, tid, who, mkop(b"o", vec![o]));
    reply_of(&mut outs, 1, tid).unwrap().result
}

#[test]
fn link_held_answers_osd_requesters_from_the_link_attr() {
    // the UNREF drain's question (doc/spec/dedup-linking.md 8): does the user object still hold the link
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let osd = denc::types::EntityName::osd(1);
    assert_eq!(held(&mut pg, &mut eng, osd, 1, 1), -errno::ENOENT);
    let w = mkop(b"o", vec![OsdOp::writefull(b"x".to_vec())]);
    let mut outs = run(&mut pg, &mut eng, 1, 2, client(7), w);
    assert_eq!(reply_of(&mut outs, 1, 2).unwrap().result, 0);
    assert_eq!(held(&mut pg, &mut eng, osd, 1, 3), ESTALE, "not linked");
    // link 1 set by a CONVERT (here: straight into the store)
    let v = denc::to_vec(&dl::LinkAttr {
        tier_pool: 7,
        alg: 1,
        digest: vec![1; 32],
        incarnation: 3,
        link_id: 1,
        size: 1,
    })
    .unwrap();
    let g = denc::types::Ghobject::new(
        Hobject::new(b"o", SnapId::NOSNAP, 0x1234_5678, POOL as i64, b""),
        denc::types::Ghobject::NO_GEN,
        denc::types::ShardId::NO_SHARD,
    );
    let mut t = replwire::Transaction::new();
    let cx = t.coll(&denc::types::CollT::Pg(pg.spg));
    let ox = t.obj(&g);
    t.push(
        cx,
        replwire::TxnOp::SetAttr {
            oid: ox,
            name: dl::LINK_ATTR,
            value: &v,
        },
    );
    let spg = pg.spg;
    pg.store.submit(
        spg,
        &peering::StoreTxn {
            ops: vec![peering::StoreOp::ApplyTxn {
                middle: Default::default(),
                data: t.encode_v9().unwrap().into(),
            }],
        },
    );
    pg.foreign(); // the store changed behind the engine (its object-state cache holds the link)
    assert_eq!(held(&mut pg, &mut eng, osd, 1, 4), 0, "held");
    assert_eq!(held(&mut pg, &mut eng, osd, 2, 5), ESTALE, "another link");
    // Another master PG may use the same incarnation/link id: it is not this link.
    let mut op = OsdOp::with_input(
        code::LINK_HELD,
        &dl::LinkHeldReq {
            tier_pool: 7,
            alg: 1,
            digest: vec![2; 32],
            incarnation: 3,
            link_id: 1,
        },
    )
    .unwrap();
    let mut outs = run(&mut pg, &mut eng, 1, 7, osd, mkop(b"o", vec![op.clone()]));
    assert_eq!(reply_of(&mut outs, 1, 7).unwrap().result, ESTALE);
    op.indata = denc::to_vec(&dl::LinkHeldReq {
        tier_pool: 7,
        alg: 2,
        digest: vec![1; 32],
        incarnation: 3,
        link_id: 1,
    })
    .unwrap()
    .into();
    let mut outs = run(&mut pg, &mut eng, 1, 8, osd, mkop(b"o", vec![op]));
    assert_eq!(reply_of(&mut outs, 1, 8).unwrap().result, ESTALE);
    // clients never see the link attr
    assert_eq!(held(&mut pg, &mut eng, client(7), 1, 6), -errno::EPERM);
}

/// A master of `d` with link 1 active and link 2 pending (its CONVERT got no answer); its incarnation.
fn create_with_pending(pg: &mut TPg, eng: &mut Engine, d: &[u8], tid: u64) -> u64 {
    let size = d.len() as u64;
    let mut outs = send(
        pg,
        eng,
        1,
        tid,
        dedup_op(d, vec![src(0, 1), src(1, 2)]),
        None,
    );
    let c = calls(&mut outs);
    answer(pg, eng, c[0].0, ok(size, Some(d)));
    let mut outs = answer(pg, eng, c[1].0, ok(size, None));
    let conv = calls(&mut outs);
    answer(pg, eng, conv[0].0, ok(0, None));
    let mut outs = answer(pg, eng, conv[1].0, Err(errno::ETIMEDOUT));
    assert_eq!(
        results(&reply_of(&mut outs, 1, tid).unwrap()),
        vec![(DEDUP_LINKED, 0), (DEDUP_PENDING, 0)]
    );
    let (inc, next, count) = master(pg, &name(d)).unwrap();
    assert_eq!((next, count), (3, 2));
    assert_eq!(pend_list(pg, &name(d)), vec![2]);
    inc
}

/// The pending resolver's DEDUP (an `osd.N` requester, no sources) on master `d`.
fn resolver(pg: &mut TPg, eng: &mut Engine, d: &[u8], tid: u64) -> Vec<Out> {
    let req = ClientReq {
        placement_read: None,
        conn: 9,
        caps: None,
        tid,
        op: Box::new(dedup_op(d, Vec::new())),
        who: denc::types::EntityName::osd(0),
        addr: EntityAddr::default(),
        peer_addr: EntityAddr::default(),
        features: 0x3f17_ffff_fffd_ffff,
    };
    eng.on_op(pg, req);
    settle(pg, eng)
}

#[test]
fn a_resolver_run_with_a_stale_view_never_moves_next_back() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let d = data(11);
    let n = name(&d);
    let inc = create_with_pending(&mut pg, &mut eng, &d, 1);
    // the resolver reads the master (next 3) and asks RESOLVE of key 2; it holds no master
    let mut outs = resolver(&mut pg, &mut eng, &d, 2);
    let rc = calls(&mut outs);
    assert_eq!(rc.len(), 1);
    // meanwhile a client DEDUP resolves key 2 itself and links a new source as id 3 (next 4)
    let mut outs = send(&mut pg, &mut eng, 1, 3, dedup_op(&d, vec![src(2, 3)]), None);
    let c = calls(&mut outs);
    assert!(matches!(c[0].1.kind, SrcKind::Resolve { link_id: 2, .. }));
    let mut outs = answer(&mut pg, &mut eng, c[0].0, stale());
    let conv = calls(&mut outs);
    assert!(matches!(
        conv[0].1.kind,
        SrcKind::Convert { link_id: 3, .. }
    ));
    let mut outs = answer(&mut pg, &mut eng, conv[0].0, ok(0, None));
    assert_eq!(
        results(&reply_of(&mut outs, 1, 3).unwrap()),
        vec![(DEDUP_LINKED, 0)]
    );
    assert_eq!(master(&pg, &n), Some((inc, 4, 2)));
    // the resolver's answer arrives last: its txn is computed from the master as it is now (key 2 already gone,
    // next stays 4)
    let mut outs = answer(&mut pg, &mut eng, rc[0].0, stale());
    assert_eq!(reply_of(&mut outs, 9, 2).unwrap().result, 0);
    assert_eq!(master(&pg, &n), Some((inc, 4, 2)), "next never moves back");
    // the next source gets a fresh id; count equals the keys
    let mut outs = send(&mut pg, &mut eng, 1, 4, dedup_op(&d, vec![src(3, 4)]), None);
    let conv = calls(&mut outs);
    assert!(
        matches!(conv[0].1.kind, SrcKind::Convert { link_id: 4, .. }),
        "{conv:?}"
    );
    let mut outs = answer(&mut pg, &mut eng, conv[0].0, ok(0, None));
    assert!(reply_of(&mut outs, 1, 4).is_some());
    assert_eq!(master(&pg, &n), Some((inc, 5, 3)));
    for id in [1, 3, 4] {
        assert_eq!(key(&pg, &n, id), Some(KeyVal::Active));
    }
    assert!(key(&pg, &n, 2).is_none());
}

#[test]
fn a_dropped_internal_op_ends_only_its_own_run_without_a_reply() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let (da, db) = (data(12), data(13));
    let size = da.len() as u64;
    // run A: txn 1 committed, CONVERTs outstanding
    let mut outs = send(
        &mut pg,
        &mut eng,
        1,
        1,
        dedup_op(&da, vec![src(0, 1), src(1, 2)]),
        None,
    );
    let c = calls(&mut outs);
    answer(&mut pg, &mut eng, c[0].0, ok(size, Some(&da)));
    let mut outs = answer(&mut pg, &mut eng, c[1].0, ok(size, None));
    let conv_a = calls(&mut outs);
    assert_eq!(conv_a.len(), 2);
    // run B on another master: its txn 1 in flight (not completed yet)
    let mut outs = send(
        &mut pg,
        &mut eng,
        2,
        2,
        dedup_op(&db, vec![src(0, 3), src(1, 4)]),
        None,
    );
    let c = calls(&mut outs);
    answer(&mut pg, &mut eng, c[0].0, ok(size, Some(&db)));
    eng.on_src_reply(&mut pg, c[1].0, ok(size, None));
    assert!(
        calls(&mut eng.take_out()).is_empty(),
        "B waits for its txn 1"
    );
    let _ = eng.take_dropped();
    // a PG split: A's txn 2 is dropped by the engine
    pg.split_epoch = pg.epoch + 1;
    eng.on_src_reply(&mut pg, conv_a[0].0, ok(0, None));
    eng.on_src_reply(&mut pg, conv_a[1].0, ok(0, None));
    let mut outs = eng.take_out();
    assert!(
        reply_of(&mut outs, 1, 1).is_none(),
        "A's request is dropped without a reply"
    );
    assert!(reply_of(&mut outs, 2, 2).is_none(), "B is not touched");
    assert!(
        eng.take_dropped().iter().any(|d| d.conn == 1),
        "A's client learns the map"
    );
    // B goes on once its txn 1 completes
    pg.split_epoch = 0;
    let mut outs = settle(&mut pg, &mut eng);
    let conv_b = calls(&mut outs);
    assert_eq!(conv_b.len(), 2, "B converts: {outs:?}");
    answer(&mut pg, &mut eng, conv_b[0].0, ok(0, None));
    let mut outs = answer(&mut pg, &mut eng, conv_b[1].0, ok(0, None));
    assert_eq!(
        results(&reply_of(&mut outs, 2, 2).unwrap()),
        vec![(DEDUP_LINKED, 0), (DEDUP_LINKED, 0)]
    );
    // A's keys stay pending (resolved by the resend or the pending resolver)
    assert_eq!(pend_list(&pg, &name(&da)), vec![1, 2]);
}

/// Set link 1 (tier pool 7, incarnation 3) on `o` straight in the store (what a committing CONVERT leaves).
fn store_link(pg: &mut TPg, o: &[u8]) {
    let v = denc::to_vec(&dl::LinkAttr {
        tier_pool: 7,
        alg: 1,
        digest: vec![1; 32],
        incarnation: 3,
        link_id: 1,
        size: 1,
    })
    .unwrap();
    let spg = pg.spg;
    pg.store
        .pgs
        .get_mut(&spg)
        .unwrap()
        .objects
        .get_mut(&Hobject::new(
            o,
            SnapId::NOSNAP,
            0x1234_5678,
            POOL as i64,
            b"",
        ))
        .unwrap()
        .xattrs
        .insert(dl::LINK_ATTR.to_vec(), v);
    pg.foreign();
}

#[test]
fn link_find_waits_for_the_writes_in_flight_on_its_hash() {
    // RESOLVE of a source whose record is gone asks LINK_FIND (doc/spec/dedup-linking.md 6): a CONVERT executed but
    // not committed must not be missed
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let w = mkop(b"o", vec![OsdOp::writefull(b"x".to_vec())]);
    let mut outs = run(&mut pg, &mut eng, 1, 1, client(7), w);
    assert_eq!(reply_of(&mut outs, 1, 1).unwrap().result, 0);
    // a write of `o` in flight (stands for the CONVERT txn)
    eng.on_op(
        &mut pg,
        ClientReq {
            placement_read: None,
            conn: 1,
            caps: None,
            tid: 2,
            op: Box::new(mkop(b"o", vec![OsdOp::setxattr(b"u", b"1")])),
            who: client(7),
            addr: EntityAddr::default(),
            peer_addr: EntityAddr::default(),
            features: 0x3f17_ffff_fffd_ffff,
        },
    );
    let _ = eng.take_out();
    let conn = opexec::link::LINK_CALL | 1;
    let mut o = OsdOp::new(code::LINK_FIND);
    o.indata = denc::to_vec(&opexec::link::LinkIn {
        hash: 0x1234_5678,
        link: dl::LinkAttr {
            tier_pool: 7,
            alg: 1,
            digest: vec![1; 32],
            incarnation: 3,
            link_id: 1,
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap()
    .into();
    let mut find = mkop(b"", vec![o]);
    find.oid.clear();
    eng.on_op(
        &mut pg,
        ClientReq {
            placement_read: None,
            conn,
            caps: None,
            tid: 3,
            op: Box::new(find),
            who: denc::types::EntityName::osd(1),
            addr: EntityAddr::default(),
            peer_addr: EntityAddr::default(),
            features: 0x3f17_ffff_fffd_ffff,
        },
    );
    let mut outs = eng.take_out();
    assert!(
        reply_of(&mut outs, conn, 3).is_none(),
        "LINK_FIND waits for the write in flight"
    );
    // the write commits (here: the link it carried lands with it)
    store_link(&mut pg, b"o");
    let mut outs = settle(&mut pg, &mut eng);
    assert!(reply_of(&mut outs, 1, 2).is_some());
    let r = reply_of(&mut outs, conn, 3).expect("answered once the write committed");
    assert_eq!((r.result, r.ops[0].rval), (0, 0), "linked");
}

#[test]
fn a_link_fetch_passes_the_dedup_hold_and_the_writes_queued_behind_it() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let d = data(14);
    let n = name(&d);
    let inc = create(&mut pg, &mut eng, &d, 1);
    // a DEDUP holds the master (CONVERT outstanding), an UNREF of the drain queues behind it
    let mut outs = send(&mut pg, &mut eng, 1, 2, dedup_op(&d, vec![src(2, 3)]), None);
    let c = calls(&mut outs);
    let mut o = OsdOp::new(code::UNREF);
    o.indata = denc::to_vec(&UnrefReq {
        incarnation: inc,
        link_id: 1,
    })
    .unwrap()
    .into();
    let osd = denc::types::EntityName::osd(1);
    let mut outs = run(&mut pg, &mut eng, 5, 3, osd, mkop(&n, vec![o]));
    assert!(
        reply_of(&mut outs, 5, 3).is_none(),
        "UNREF waits for the DEDUP"
    );
    // another OSD's link fetch is served at once
    let fetch = mkop(
        &n,
        vec![
            OsdOp::getxattr(dl::ATTR_INC),
            OsdOp::stat(),
            OsdOp::read(0, d.len() as u64),
        ],
    );
    let mut outs = run(&mut pg, &mut eng, 6, 4, osd, fetch);
    let r = reply_of(&mut outs, 6, 4).expect("the link fetch is not held");
    assert_eq!(r.result, 0);
    assert_eq!(&r.ops[0].outdata[..], &inc.to_le_bytes()[..]);
    assert_eq!(&r.ops[2].outdata[..], &d[..]);
    // a client read still queues behind the UNREF (ordering of client ops unchanged)
    let mut outs = run(
        &mut pg,
        &mut eng,
        7,
        5,
        client(7),
        mkop(&n, vec![OsdOp::read(0, 0)]),
    );
    assert!(reply_of(&mut outs, 7, 5).is_none());
    let mut outs = answer(&mut pg, &mut eng, c[0].0, ok(0, None));
    assert!(reply_of(&mut outs, 5, 3).is_some() && reply_of(&mut outs, 7, 5).is_some());
}

#[test]
fn source_identity_includes_hash_onode_and_incarnation() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let a = src(0, 1);
    let sources = vec![
        a.clone(),
        DedupSource {
            hash: a.hash + 1,
            ..a.clone()
        },
        DedupSource {
            onode_id: a.onode_id + 1,
            ..a.clone()
        },
        DedupSource {
            incarnation: a.incarnation + 1,
            ..a.clone()
        },
        a,
    ];
    let mut out = send(&mut pg, &mut eng, 1, 1, dedup_op(&data(3), sources), None);
    assert_eq!(
        calls(&mut out).len(),
        4,
        "only the exact duplicate is refused"
    );
}

#[test]
fn oversized_sources_are_refused_without_creating_a_master() {
    for scenario in 0..3 {
        let mut pg = tier();
        let mut eng = engine(&pg);
        let d = data(3);
        let mut outs = send(
            &mut pg,
            &mut eng,
            1,
            1,
            dedup_op(&d, vec![src(0, 1), src(1, 2)]),
            None,
        );
        let c = calls(&mut outs);
        assert_eq!(c.len(), 2);
        for (step, _) in c {
            let rep = match scenario {
                0 => Err(errno::EFBIG),
                1 => ok(dl::DEDUP_MAX_OBJECT + 1, Some(&d)),
                _ => Ok(SrcReply {
                    r: 0,
                    size: d.len() as u64,
                    data: vec![bytes::Bytes::from(vec![
                        0;
                        dl::DEDUP_MAX_OBJECT as usize + 1
                    ])],
                }),
            };
            outs = answer(&mut pg, &mut eng, step, rep);
        }
        assert_eq!(
            results(&reply_of(&mut outs, 1, 1).unwrap()),
            vec![(DEDUP_REFUSED, -errno::EFBIG); 2]
        );
        assert!(calls(&mut outs).is_empty());
        assert!(master(&pg, &name(&d)).is_none());
        assert!(pg.entries.is_empty(), "no partial master txn");
    }
}

/// Master creation needs `min_refs` valid sources (spec 12.2): fewer are single and create nothing; with enough the
/// data comes from the first source and every valid source gets a link key. A source of another size is not valid.
#[test]
fn a_new_master_needs_min_refs_valid_sources() {
    let d = data(5);
    let size = d.len() as u64;
    // 3 sources, min_refs 4: no data is fetched, every valid source is single
    let mut pg = tier();
    pg.dedup.as_mut().unwrap().min_refs = 4;
    let mut eng = engine(&pg);
    let srcs = vec![src(0, 1), src(1, 2), src(2, 3)];
    let mut outs = send(&mut pg, &mut eng, 1, 1, dedup_op(&d, srcs), None);
    let c = calls(&mut outs);
    assert_eq!(c.len(), 3);
    assert!(
        c.iter()
            .all(|(_, c)| matches!(c.kind, SrcKind::Probe { want_data: false })),
        "no master can come out: no data asked"
    );
    for (step, _) in &c {
        outs = answer(&mut pg, &mut eng, *step, ok(size, None));
    }
    assert!(calls(&mut outs).is_empty());
    assert_eq!(
        results(&reply_of(&mut outs, 1, 1).unwrap()),
        vec![(DEDUP_SINGLE, 0); 3]
    );
    assert!(master(&pg, &name(&d)).is_none());
    assert!(pg.entries.is_empty());

    // min_refs 3: three candidates, the second one stale -> two valid, still no master (the stale one is stale)
    let mut pg = tier();
    pg.dedup.as_mut().unwrap().min_refs = 3;
    let mut eng = engine(&pg);
    let srcs = vec![src(0, 1), src(1, 2), src(2, 3)];
    let mut outs = send(&mut pg, &mut eng, 1, 2, dedup_op(&d, srcs), None);
    let c = calls(&mut outs);
    assert!(matches!(c[0].1.kind, SrcKind::Probe { want_data: true }));
    answer(&mut pg, &mut eng, c[0].0, ok(size, Some(&d)));
    answer(&mut pg, &mut eng, c[1].0, stale());
    let mut outs = answer(&mut pg, &mut eng, c[2].0, ok(size, None));
    assert!(calls(&mut outs).is_empty(), "two valid < min_refs 3");
    assert_eq!(
        results(&reply_of(&mut outs, 1, 2).unwrap()),
        vec![(DEDUP_SINGLE, 0), (DEDUP_STALE, 0), (DEDUP_SINGLE, 0)]
    );
    assert!(master(&pg, &name(&d)).is_none());

    // min_refs 3 with three valid sources: the master with three keys
    let mut pg = tier();
    pg.dedup.as_mut().unwrap().min_refs = 3;
    let mut eng = engine(&pg);
    let srcs = vec![src(0, 1), src(1, 2), src(2, 3)];
    let mut outs = send(&mut pg, &mut eng, 1, 3, dedup_op(&d, srcs), None);
    let c = calls(&mut outs);
    answer(&mut pg, &mut eng, c[0].0, ok(size, Some(&d)));
    answer(&mut pg, &mut eng, c[1].0, ok(size, None));
    let mut outs = answer(&mut pg, &mut eng, c[2].0, ok(size, None));
    let conv = calls(&mut outs);
    assert_eq!(conv.len(), 3);
    let (_, next, count) = master(&pg, &name(&d)).unwrap();
    assert_eq!((next, count), (4, 3));

    // an existing master takes a single source whatever min_refs says
    for (step, _) in conv {
        outs = answer(&mut pg, &mut eng, step, ok(0, None));
    }
    assert!(reply_of(&mut outs, 1, 3).is_some());
    pg.dedup.as_mut().unwrap().min_refs = 9;
    let mut outs = send(&mut pg, &mut eng, 1, 4, dedup_op(&d, vec![src(3, 4)]), None);
    let c = calls(&mut outs);
    assert!(matches!(c[0].1.kind, SrcKind::Convert { link_id: 4, .. }));
}

/// EC tier PG (spec 12.2): the master's key reads and txns wait at the gate for the writes in flight on the master,
/// like omap reads: the EC omap lags them, a stale key set would lose a link key.
#[test]
fn ec_master_ops_wait_for_the_writes_in_flight() {
    let mut pg = tier();
    pg.ec = true;
    let mut eng = engine(&pg);
    let d = data(11);
    let inc = create(&mut pg, &mut eng, &d, 1);
    let n = name(&d);
    let unref_req = |n: &[u8], inc: u64, tid: u64, link_id: u64| {
        let mut o = OsdOp::new(code::UNREF);
        o.indata = denc::to_vec(&UnrefReq {
            incarnation: inc,
            link_id,
        })
        .unwrap()
        .into();
        ClientReq::internal(1, tid, denc::types::EntityName::osd(1), mkop(n, vec![o]))
    };
    // UNREF of link 1 is in flight (submitted, not settled): a second UNREF asks the EC gate and waits
    eng.on_op(&mut pg, unref_req(&n, inc, 2, 1));
    assert_eq!(master(&pg, &n), Some((inc, 3, 1)), "applied, not committed");
    // The named EC cause is probed only on its wake, matching the current omap gate tests.
    pg.ec_cold.set(1);
    let before = pg.ec_waits.get();
    eng.on_op(&mut pg, unref_req(&n, inc, 3, 2));
    assert!(pg.ec_waits.get() > before, "UNREF asked the EC gate");
    assert_eq!(master(&pg, &n), Some((inc, 3, 1)), "the second UNREF waits");
    let mut outs = settle(&mut pg, &mut eng);
    assert!(reply_of(&mut outs, 1, 2).is_some());
    eng.retry_woken(&mut pg, &peering::wake::WakeSet::ALL);
    let mut outs = settle(&mut pg, &mut eng);
    assert_eq!(reply_of(&mut outs, 1, 3).unwrap().result, 0);
    assert!(master(&pg, &n).is_none(), "the last link removed it");

    // a DEDUP behind a write in flight: its first key read waits at the gate
    let d = data(12);
    let inc = create(&mut pg, &mut eng, &d, 4);
    let n = name(&d);
    eng.on_op(&mut pg, unref_req(&n, inc, 5, 1));
    submit(&mut pg, &mut eng, 1, 6, dedup_op(&d, vec![src(2, 3)]), None);
    assert!(
        calls(&mut eng.take_out()).is_empty(),
        "waits for the UNREF in flight"
    );
    pg.ec_cold.set(1);
    let before = pg.ec_waits.get();
    eng.retry_woken(&mut pg, &peering::wake::WakeSet::ALL);
    let mut outs = settle(&mut pg, &mut eng);
    assert!(pg.ec_waits.get() > before, "the key read asked the EC gate");
    assert!(calls(&mut outs).is_empty(), "gate closed once");
    eng.retry_woken(&mut pg, &peering::wake::WakeSet::ALL);
    let mut outs = settle(&mut pg, &mut eng);
    let c = calls(&mut outs);
    assert_eq!(c.len(), 1, "{outs:?}");
    assert!(matches!(c[0].1.kind, SrcKind::Convert { .. }));
}

/// `DEDUP_VERIFY` (spec 12.4): engine-internal (a client gets -EOPNOTSUPP), answers the master's attrs and a page of
/// its link keys; the verification of an OSD call (`VERIFY_CALL`) may send it.
#[test]
fn dedup_verify_pages_the_master_and_is_internal() {
    use opwire::dedup_link::{VerifyIn, VerifyOut};
    let mut pg = tier();
    let mut eng = engine(&pg);
    let d = data(13);
    let inc = create(&mut pg, &mut eng, &d, 1);
    let n = name(&d);
    let verify = |after: &[u8]| {
        let mut o = OsdOp::new(code::DEDUP_VERIFY);
        o.indata = denc::to_vec(&VerifyIn {
            after: after.to_vec(),
        })
        .unwrap()
        .into();
        mkop(&n, vec![o])
    };
    // a client (or any non-internal requester) is refused
    let mut outs = run(&mut pg, &mut eng, 1, 2, client(7), verify(b""));
    assert_eq!(
        reply_of(&mut outs, 1, 2).unwrap().result,
        -errno::EOPNOTSUPP
    );
    let mut outs = run(
        &mut pg,
        &mut eng,
        1,
        3,
        denc::types::EntityName::osd(1),
        verify(b""),
    );
    assert_eq!(
        reply_of(&mut outs, 1, 3).unwrap().result,
        -errno::EOPNOTSUPP,
        "an osd.N peer is no verification call either"
    );
    // the OSD's verification call
    let conn = opexec::engine::VERIFY_CALL | 1 << 61 | 1;
    let page = |pg: &mut TPg, eng: &mut Engine, tid: u64, after: &[u8]| -> VerifyOut {
        let mut outs = run(
            pg,
            eng,
            conn,
            tid,
            denc::types::EntityName::osd(1),
            verify(after),
        );
        let rep = reply_of(&mut outs, conn, tid).unwrap();
        assert_eq!(rep.result, 0, "{rep:?}");
        denc::from_slice(&rep.ops[0].outdata).unwrap()
    };
    let o = page(&mut pg, &mut eng, 4, b"");
    assert_eq!(
        (o.inc, o.size, o.next, o.count),
        (inc, d.len() as u64, 3, 2)
    );
    assert_eq!((o.keys, o.bad_keys, o.above_next, o.more), (2, 0, 0, false));
    assert!(o.pending.is_empty() && o.pend_attr.is_empty());
    assert_eq!(o.last, 2u64.to_be_bytes());
    // keys after the cursor only
    let o = page(&mut pg, &mut eng, 5, &1u64.to_be_bytes());
    assert_eq!(o.keys, 1);
    // damage behind the master path: a short key, one above next, an undecodable value
    let spg = pg.spg;
    let h = head(&n);
    {
        let m = &mut pg
            .store
            .pgs
            .get_mut(&spg)
            .unwrap()
            .objects
            .get_mut(&h)
            .unwrap();
        m.omap.insert(vec![1, 2], KeyVal::Active.encode());
        m.omap
            .insert(9u64.to_be_bytes().to_vec(), KeyVal::Active.encode());
        m.omap.insert(7u64.to_be_bytes().to_vec(), vec![0xee]);
    }
    pg.foreign();
    let o = page(&mut pg, &mut eng, 6, b"");
    assert_eq!((o.keys, o.bad_keys, o.above_next), (5, 2, 2));
    // not a master: inc 0, nothing else
    let mut outs = run(
        &mut pg,
        &mut eng,
        1,
        7,
        client(7),
        mkop(b"plain", vec![OsdOp::writefull(b"x".to_vec())]),
    );
    assert_eq!(reply_of(&mut outs, 1, 7).unwrap().result, 0);
    let mut o2 = OsdOp::new(code::DEDUP_VERIFY);
    o2.indata = denc::to_vec(&VerifyIn::default()).unwrap().into();
    let mut outs = run(
        &mut pg,
        &mut eng,
        conn,
        8,
        denc::types::EntityName::osd(1),
        mkop(b"plain", vec![o2]),
    );
    let rep = reply_of(&mut outs, conn, 8).unwrap();
    assert_eq!(
        denc::from_slice::<VerifyOut>(&rep.ops[0].outdata).unwrap(),
        VerifyOut::default()
    );
}

/// A master with more keys than one page: `DEDUP_VERIFY` pages of `VERIFY_PAGE` keys chain through `last` / `more`.
#[test]
fn dedup_verify_pages_chain_over_many_keys() {
    use opwire::dedup_link::{VERIFY_PAGE, VerifyIn, VerifyOut};
    let mut pg = tier();
    let mut eng = engine(&pg);
    let d = data(14);
    create(&mut pg, &mut eng, &d, 1);
    let n = name(&d);
    let spg = pg.spg;
    let total = VERIFY_PAGE + 76;
    {
        let m = &mut pg
            .store
            .pgs
            .get_mut(&spg)
            .unwrap()
            .objects
            .get_mut(&head(&n))
            .unwrap();
        for id in 10..10 + total as u64 - 2 {
            m.omap
                .insert(id.to_be_bytes().to_vec(), KeyVal::Active.encode());
        }
    }
    pg.foreign();
    let conn = opexec::engine::VERIFY_CALL | 1 << 61 | 1;
    let (mut after, mut seen, mut tid) = (Vec::new(), 0u32, 2);
    loop {
        let mut o = OsdOp::new(code::DEDUP_VERIFY);
        o.indata = denc::to_vec(&VerifyIn {
            after: after.clone(),
        })
        .unwrap()
        .into();
        let mut outs = run(
            &mut pg,
            &mut eng,
            conn,
            tid,
            denc::types::EntityName::osd(1),
            mkop(&n, vec![o]),
        );
        let rep = reply_of(&mut outs, conn, tid).unwrap();
        let p: VerifyOut = denc::from_slice(&rep.ops[0].outdata).unwrap();
        seen += p.keys;
        assert!(p.keys as usize <= VERIFY_PAGE);
        tid += 1;
        if !p.more {
            break;
        }
        assert_eq!(p.keys as usize, VERIFY_PAGE, "a full page");
        after = p.last;
    }
    assert_eq!(seen as usize, total);
    assert_eq!(tid, 4, "two pages");
}

/// Quarantine uses an ordinary attr txn, is incarnation-fenced and idempotent, and does not disable UNREF.
#[test]
fn quarantine_is_internal_fenced_and_idempotent_and_unref_still_removes_it() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let d = data(19);
    let inc = create(&mut pg, &mut eng, &d, 1);
    let n = name(&d);
    let conn = opexec::engine::VERIFY_CALL | 1 << 61 | 1;
    let mark = |inc| {
        mkop(
            &n,
            vec![OsdOp::with_input(code::DEDUP_QUARANTINE, &inc).unwrap()],
        )
    };
    let mut out = run(&mut pg, &mut eng, 1, 2, client(7), mark(inc));
    assert_eq!(reply_of(&mut out, 1, 2).unwrap().result, -errno::EOPNOTSUPP);
    let mut out = run(
        &mut pg,
        &mut eng,
        conn,
        3,
        denc::types::EntityName::osd(0),
        mark(inc + 1),
    );
    assert_eq!(reply_of(&mut out, conn, 3).unwrap().result, -errno::ESTALE);
    for (tid, changed) in [(4, 1), (5, 0)] {
        let mut out = run(
            &mut pg,
            &mut eng,
            conn,
            tid,
            denc::types::EntityName::osd(0),
            mark(inc),
        );
        let r = reply_of(&mut out, conn, tid).unwrap();
        assert_eq!(r.result, 0, "{r:?}");
        assert_eq!(&r.ops[0].outdata[..], &[changed]);
    }
    let mut out = run(
        &mut pg,
        &mut eng,
        conn,
        6,
        denc::types::EntityName::osd(0),
        mkop(&n, vec![OsdOp::getxattr(dl::ATTR_INC), OsdOp::read(0, 0)]),
    );
    let r = reply_of(&mut out, conn, 6).unwrap();
    assert_eq!(r.result, -errno::EIO);
    assert!(r.ops.iter().all(|o| o.outdata.is_empty()));
    assert_eq!(unref(&mut pg, &mut eng, &n, inc, 1, 7), 0);
    assert_eq!(unref(&mut pg, &mut eng, &n, inc, 2, 8), 0);
    assert!(!pg.store.pgs[&pg.spg].objects.contains_key(&head(&n)));
}

#[test]
fn quarantine_keeps_pending_resolution_and_last_unref_working() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let d = data(23);
    let inc = create_with_pending(&mut pg, &mut eng, &d, 1);
    let n = name(&d);
    let conn = opexec::engine::VERIFY_CALL | 1 << 61 | 1;
    let mark = mkop(
        &n,
        vec![OsdOp::with_input(code::DEDUP_QUARANTINE, &inc).unwrap()],
    );
    let mut out = run(
        &mut pg,
        &mut eng,
        conn,
        2,
        denc::types::EntityName::osd(0),
        mark,
    );
    assert_eq!(reply_of(&mut out, conn, 2).unwrap().result, 0);
    let mut out = resolver(&mut pg, &mut eng, &d, 3);
    let pending = calls(&mut out);
    assert_eq!(pending.len(), 1, "quarantine must not strand pending keys");
    assert!(matches!(
        pending[0].1.kind,
        SrcKind::Resolve { link_id: 2, .. }
    ));
    let mut out = answer(&mut pg, &mut eng, pending[0].0, stale());
    assert_eq!(reply_of(&mut out, 9, 3).unwrap().result, 0);
    assert_eq!(master(&pg, &n), Some((inc, 3, 1)));
    assert_eq!(unref(&mut pg, &mut eng, &n, inc, 1, 4), 0);
    assert!(master(&pg, &n).is_none());
}

/// `F` of `d` in an EC pool of `k` data chunks of `c` bytes (doc/spec/dedup-collection.md 12.2).
fn ec_f(d: &[u8], k: u32, c: u32) -> Vec<u8> {
    let mut f = peering::ecfp::LogicalFp::new(k, c, d.len() as u64).unwrap();
    f.update(d);
    f.finish().to_vec()
}

/// A DEDUP of `ecsha256` digest `f` from the EC user pool.
fn ec_dedup_op(f: &[u8], sources: Vec<DedupSource>) -> MOSDOp {
    let mut o = OsdOp::new(code::DEDUP);
    o.indata = denc::to_vec(&DedupReq {
        user_pool: USER,
        alg: denc::dedup::ECSHA256.code,
        digest: f.to_vec(),
        sources,
    })
    .unwrap()
    .into();
    mkop(&dl::master_name(2, f).unwrap(), vec![o])
}

/// The tier of an EC user pool of geometry `ecp`.
fn ec_tier(ecp: (u32, u32)) -> TPg {
    let mut pg = tier();
    pg.dedup.as_mut().unwrap().ec_src = Some(ecp);
    pg
}

/// An `ecsha256` master is created only from data whose `F` with the user pool's geometry equals the digest; it keeps
/// that geometry in `dedup_ecp` and takes no source of another geometry.
#[test]
fn ecsha256_masters_verify_f_and_keep_their_geometry() {
    let d = data(11);
    let size = d.len() as u64;
    let f = ec_f(&d, 2, 4096);
    let n = dl::master_name(2, &f).unwrap();
    for (what, ecp, data_of_source, refused) in [
        ("other data", (2, 4096), data(12), true),
        ("F of another k", (4, 4096), d.clone(), true),
        ("F of another stripe unit", (2, 8192), d.clone(), true),
        ("matching", (2, 4096), d.clone(), false),
    ] {
        let mut pg = ec_tier(ecp);
        let mut eng = engine(&pg);
        let mut outs = send(
            &mut pg,
            &mut eng,
            1,
            1,
            ec_dedup_op(&f, vec![src(0, 1), src(1, 2)]),
            None,
        );
        let c = calls(&mut outs);
        assert_eq!(c.len(), 2, "{what}");
        answer(&mut pg, &mut eng, c[0].0, ok(size, Some(&data_of_source)));
        let mut outs = answer(&mut pg, &mut eng, c[1].0, ok(size, None));
        if refused {
            // the only other valid source is asked for its data: the same bytes, refused again
            let f2 = calls(&mut outs);
            if let Some((step, _)) = f2.first() {
                outs = answer(&mut pg, &mut eng, *step, ok(size, Some(&data_of_source)));
            }
            let r = results(&reply_of(&mut outs, 1, 1).expect(what));
            assert_eq!(r[0], (DEDUP_REFUSED, -errno::EBADMSG), "{what}");
            assert!(master(&pg, &n).is_none(), "{what}");
            continue;
        }
        let conv = calls(&mut outs);
        assert_eq!(conv.len(), 2, "{what}");
        answer(&mut pg, &mut eng, conv[0].0, ok(0, None));
        let mut outs = answer(&mut pg, &mut eng, conv[1].0, ok(0, None));
        assert_eq!(
            results(&reply_of(&mut outs, 1, 1).unwrap()),
            vec![(DEDUP_LINKED, 0), (DEDUP_LINKED, 0)]
        );
        assert_eq!(
            pg.store
                .ov_getattr(pg.spg, &head(&n), dl::ATTR_ECP)
                .unwrap(),
            Some(denc::dedup::encode_ecp(2, 4096))
        );
        assert_eq!(
            &read_all(&mut pg, &mut eng, &n, 2).ops[0].outdata[..],
            &d[..]
        );
        // a source of a pool with another geometry: refused, nothing written
        let n0 = pg.entries.len();
        pg.dedup.as_mut().unwrap().ec_src = Some((4, 4096));
        let mut outs = send(
            &mut pg,
            &mut eng,
            1,
            3,
            ec_dedup_op(&f, vec![src(2, 3)]),
            None,
        );
        assert!(calls(&mut outs).is_empty());
        assert_eq!(
            results(&reply_of(&mut outs, 1, 3).unwrap()),
            vec![(DEDUP_REFUSED, -errno::EINVAL)]
        );
        assert_eq!(pg.entries.len(), n0);
        // the same geometry joins without a PROBE
        pg.dedup.as_mut().unwrap().ec_src = Some((2, 4096));
        let mut outs = send(
            &mut pg,
            &mut eng,
            1,
            4,
            ec_dedup_op(&f, vec![src(2, 3)]),
            None,
        );
        let c = calls(&mut outs);
        assert!(matches!(c[0].1.kind, SrcKind::Convert { link_id: 3, .. }));
        let mut outs = answer(&mut pg, &mut eng, c[0].0, ok(0, None));
        assert_eq!(
            results(&reply_of(&mut outs, 1, 4).unwrap()),
            vec![(DEDUP_LINKED, 0)]
        );
    }
}

#[path = "dedup/full_admission.rs"]
mod full_admission;

#[path = "dedup/probe_budget.rs"]
mod probe_budget;
