// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking of EC sources on the primary (doc/spec/dedup-linking.md 13): the source checks of `LINK_PROBE` /
//! `LINK_CONVERT`, CONVERT without data change behind the reads in flight, the EC-link feature gate and one data PROBE
//! warming the decoded cache per PG.
mod common;
use common::*;
use denc::types::{EntityAddr, EntityName, Eversion, Ghobject};
use opexec::link::{LINK_CALL, LinkIn};
use opexec::view::{DataState, DedupRecord};
use opexec::{ClientReq, Engine, Out};
use opwire::dedup_link::{LINK_ATTR, LinkAttr};
use opwire::{MOSDOp, OsdOp, errno, op as code};
use peering::wake::WakeSet;

const SIZE: usize = 10_000;
const KEY: &[u8] = b"Dkey";
const INC: u64 = 42;

fn ws(toks: &[u64]) -> WakeSet {
    let mut w = WakeSet::default();
    for &t in toks {
        w.push(t);
    }
    w
}

/// A PG (EC when `ec`) with object `name` of `SIZE` bytes and a record of it (key [`KEY`] + name) at its current
/// version; the record's data state differs from the store's (an EC primary's shard state proves nothing).
fn pg_with(ec: bool, names: &[&str]) -> (TPg, Engine) {
    let mut pg = TPg::new();
    pg.ec = ec;
    let mut eng = engine(&pg);
    for (i, n) in names.iter().enumerate() {
        let mut outs = run(
            &mut pg,
            &mut eng,
            1,
            1 + i as u64,
            client(1),
            mkop(
                n.as_bytes(),
                vec![OsdOp::writefull(pattern(SIZE, i as u8 + 1))],
            ),
        );
        assert_eq!(reply_of(&mut outs, 1, 1 + i as u64).unwrap().result, 0);
        record(&mut pg, n);
    }
    pg.data_state = Some(DataState {
        id: 1,
        dv_gen: 1,
        dv: 1,
    });
    (pg, eng)
}

/// (Re-)record object `name` at its current version.
fn record(pg: &mut TPg, name: &str) {
    let oi: replwire::ObjectInfo =
        denc::from_slice(&pg.store.objects(pg.spg)[&head(name)].xattrs[b"_".as_slice()]).unwrap();
    pg.records.insert(
        [KEY, name.as_bytes()].concat(),
        DedupRecord {
            incarnation: INC,
            version: oi.version,
            state: DataState {
                id: 9,
                dv_gen: 9,
                dv: 9,
            },
            oid: Ghobject::new(head(name), Ghobject::NO_GEN, pg.spg.shard),
        },
    );
}

fn link(size: u64) -> LinkAttr {
    LinkAttr {
        tier_pool: 4,
        alg: denc::dedup::ECSHA256.code,
        digest: vec![3; 32],
        incarnation: 5,
        link_id: 1,
        size,
    }
}

/// A link call `opc` on `name` (conn `LINK_CALL | tid`), not run yet.
fn call(eng: &mut Engine, pg: &mut TPg, tid: u64, name: &str, opc: u16, want_data: bool) {
    let mut o = OsdOp::new(opc);
    o.indata = denc::to_vec(&LinkIn {
        key: [KEY, name.as_bytes()].concat(),
        record_incarnation: INC,
        hash: 0x1234_5678,
        epoch: pg.epoch,
        want_data,
        link: link(SIZE as u64),
    })
    .unwrap()
    .into();
    let mut op: MOSDOp = mkop(name.as_bytes(), vec![o]);
    if opc == code::LINK_CONVERT {
        op.flags = opwire::flag::ONDISK | opwire::flag::WRITE;
    }
    eng.on_op(
        pg,
        ClientReq {
            placement_read: None,
            conn: LINK_CALL | tid,
            caps: None,
            tid,
            op: Box::new(op),
            who: EntityName::osd(1),
            addr: EntityAddr::default(),
            peer_addr: EntityAddr::default(),
            features: u64::MAX,
        },
    );
}

/// Run link call `opc` to its reply: `(result, outdata length)`.
fn answer(
    pg: &mut TPg,
    eng: &mut Engine,
    tid: u64,
    name: &str,
    opc: u16,
    want_data: bool,
) -> (i32, usize) {
    call(eng, pg, tid, name, opc, want_data);
    let mut outs = settle(pg, eng);
    let r = reply_of(&mut outs, LINK_CALL | tid, tid).expect("answered");
    (r.result, r.ops[0].outdata.len())
}

#[test]
fn ec_source_checks_skip_the_data_state_and_need_an_optimized_non_empty_object() {
    // replicated: the record's data state must equal the store's
    let (mut pg, mut eng) = pg_with(false, &["o"]);
    assert_eq!(
        answer(&mut pg, &mut eng, 1, "o", code::LINK_PROBE, false).0,
        -errno::ESTALE
    );
    // EC: the eversion and identity decide
    let (mut pg, mut eng) = pg_with(true, &["o"]);
    assert_eq!(
        answer(&mut pg, &mut eng, 1, "o", code::LINK_PROBE, true),
        (0, SIZE)
    );
    // another incarnation or an older version: stale
    pg.records
        .get_mut(&[KEY, b"o"].concat())
        .unwrap()
        .incarnation = INC + 1;
    assert_eq!(
        answer(&mut pg, &mut eng, 2, "o", code::LINK_PROBE, false).0,
        -errno::ESTALE
    );
    record(&mut pg, "o");
    pg.records.get_mut(&[KEY, b"o"].concat()).unwrap().version = Eversion::new(1, 1);
    assert_eq!(
        answer(&mut pg, &mut eng, 3, "o", code::LINK_PROBE, false).0,
        -errno::ESTALE
    );
    record(&mut pg, "o");
    // a record of another shard object
    pg.records.get_mut(&[KEY, b"o"].concat()).unwrap().oid.shard = denc::types::ShardId(2);
    assert_eq!(
        answer(&mut pg, &mut eng, 4, "o", code::LINK_PROBE, false).0,
        -errno::ESTALE
    );
    record(&mut pg, "o");
    // a pool without optimizations
    pg.ec_caps.allows_optimizations = false;
    assert_eq!(
        answer(&mut pg, &mut eng, 5, "o", code::LINK_PROBE, false).0,
        -errno::ESTALE
    );
    pg.ec_caps.allows_optimizations = true;
    // an empty object
    let mut outs = run(
        &mut pg,
        &mut eng,
        1,
        10,
        client(1),
        mkop(b"o", vec![OsdOp::truncate(0)]),
    );
    assert_eq!(reply_of(&mut outs, 1, 10).unwrap().result, 0);
    record(&mut pg, "o");
    assert_eq!(
        answer(&mut pg, &mut eng, 6, "o", code::LINK_PROBE, false).0,
        -errno::ESTALE
    );
}

#[test]
fn ec_convert_sets_the_attr_keeps_the_data_and_needs_the_ec_link_feature() {
    let (mut pg, mut eng) = pg_with(true, &["o"]);
    let before = pg.store.objects(pg.spg)[&head("o")].data.clone();
    // an OSD of the PG without the EC link feature: refused before any txn
    pg.ec_link_peers = false;
    let n0 = pg.entries.len();
    assert_eq!(
        answer(&mut pg, &mut eng, 1, "o", code::LINK_CONVERT, false).0,
        -errno::EOPNOTSUPP
    );
    assert_eq!(pg.entries.len(), n0, "no log entry");
    assert!(
        !pg.store.objects(pg.spg)[&head("o")]
            .xattrs
            .contains_key(LINK_ATTR)
    );
    pg.ec_link_peers = true;
    assert_eq!(
        answer(&mut pg, &mut eng, 2, "o", code::LINK_CONVERT, false).0,
        0
    );
    let o = &pg.store.objects(pg.spg)[&head("o")];
    assert_eq!(
        o.xattrs.get(LINK_ATTR),
        Some(&denc::to_vec(&link(SIZE as u64)).unwrap())
    );
    assert_eq!(
        o.data, before,
        "EC: the data stays (the PG punches it later)"
    );
    // the same link again: 0, nothing changes
    assert_eq!(
        answer(&mut pg, &mut eng, 3, "o", code::LINK_CONVERT, false).0,
        0
    );
    assert_eq!(pg.store.objects(pg.spg)[&head("o")].data, before);
    // replicated: the data is zeroed in the CONVERT txn
    let (mut pg, mut eng) = pg_with(false, &["o"]);
    pg.data_state = Some(DataState {
        id: 9,
        dv_gen: 9,
        dv: 9,
    });
    assert_eq!(
        answer(&mut pg, &mut eng, 1, "o", code::LINK_CONVERT, false).0,
        0
    );
    assert!(
        pg.store.objects(pg.spg)[&head("o")]
            .data
            .iter()
            .all(|b| *b == 0)
    );
}

#[test]
fn ec_convert_waits_for_the_client_reads_in_flight_on_its_object() {
    let (mut pg, mut eng) = pg_with(true, &["o"]);
    let tok = peering::wake::ec_rd_tok(7);
    pg.ec_rd_busy
        .borrow_mut()
        .insert((b"o".to_vec(), 4096), tok);
    call(&mut eng, &mut pg, 1, "o", code::LINK_CONVERT, false);
    let mut outs = settle(&mut pg, &mut eng);
    assert!(
        reply_of(&mut outs, LINK_CALL | 1, 1).is_none(),
        "waits for the read"
    );
    assert!(
        !pg.store.objects(pg.spg)[&head("o")]
            .xattrs
            .contains_key(LINK_ATTR)
    );
    pg.ec_rd_busy.borrow_mut().clear();
    eng.retry_woken(&mut pg, &ws(&[tok]));
    let mut outs = settle(&mut pg, &mut eng);
    assert_eq!(
        reply_of(&mut outs, LINK_CALL | 1, 1)
            .expect("answered")
            .result,
        0
    );
    assert!(
        pg.store.objects(pg.spg)[&head("o")]
            .xattrs
            .contains_key(LINK_ATTR)
    );
}

#[test]
fn one_ec_data_probe_warms_the_whole_object_at_a_time() {
    let (mut pg, mut eng) = pg_with(true, &["a", "b"]);
    pg.ec_wait_ranges.borrow_mut().clear();
    // the first PROBE's decode read is in flight (its object's token)
    pg.ec_busy_objs.borrow_mut().insert(b"a".to_vec());
    call(&mut eng, &mut pg, 1, "a", code::LINK_PROBE, true);
    assert_eq!(
        *pg.ec_wait_ranges.borrow(),
        vec![(0, SIZE as u64)],
        "warms [0, S)"
    );
    // a second PROBE with data waits for the slot: no decode read of its own yet
    call(&mut eng, &mut pg, 2, "b", code::LINK_PROBE, true);
    assert_eq!(pg.ec_wait_ranges.borrow().len(), 1);
    let mut outs = settle(&mut pg, &mut eng);
    assert!(reply_of(&mut outs, LINK_CALL | 1, 1).is_none());
    assert!(reply_of(&mut outs, LINK_CALL | 2, 2).is_none());
    // the first one's data is in: it answers, then the second one warms and answers
    pg.ec_busy_objs.borrow_mut().clear();
    eng.retry_woken(&mut pg, &ws(&[peering::wake::ec_tok(&head("a"))]));
    let mut outs: Vec<Out> = settle(&mut pg, &mut eng);
    let r1 = reply_of(&mut outs, LINK_CALL | 1, 1).expect("first answered");
    assert_eq!((r1.result, r1.ops[0].outdata.len()), (0, SIZE));
    let r2 = reply_of(&mut outs, LINK_CALL | 2, 2).expect("second answered");
    assert_eq!((r2.result, r2.ops[0].outdata.len()), (0, SIZE));
    let ranges = pg.ec_wait_ranges.borrow().clone();
    assert!(ranges.iter().all(|r| *r == (0, SIZE as u64)), "{ranges:?}");
}

/// A data PROBE that found the warm slot taken waits for the slot itself (`EC_SLOT_TOK`), not for some unrelated
/// event: it runs in the same retry that finishes the holder, also when it waits ahead of the holder in the gate.
#[test]
fn a_probe_waiting_for_the_slot_runs_when_the_holder_finishes() {
    const TOK: u64 = 0x77;
    let (mut pg, mut eng) = pg_with(true, &["a", "b"]);
    // gate order: a write of b (cold store page), P2 on b behind it, P1 on a
    pg.active = false;
    let mut outs = run(
        &mut pg,
        &mut eng,
        1,
        50,
        client(1),
        mkop(b"b", vec![OsdOp::writefull(pattern(SIZE, 9))]),
    );
    assert!(reply_of(&mut outs, 1, 50).is_none());
    call(&mut eng, &mut pg, 2, "b", code::LINK_PROBE, true);
    call(&mut eng, &mut pg, 1, "a", code::LINK_PROBE, true);
    pg.active = true;
    pg.cold_objs.borrow_mut().push(b"b".to_vec());
    pg.clog.borrow_mut().push(TOK);
    pg.ec_busy_objs.borrow_mut().insert(b"a".to_vec());
    // the write waits for its page, P2 behind it, P1 takes the slot and waits for a's decode read
    eng.retry(&mut pg);
    let mut outs = settle(&mut pg, &mut eng);
    assert!(reply_of(&mut outs, 1, 50).is_none());
    // the page is in: the write runs, P2 finds the slot taken and waits, now ahead of P1
    pg.cold_objs.borrow_mut().clear();
    pg.clog.borrow_mut().clear();
    eng.retry_woken(&mut pg, &ws(&[TOK]));
    let mut outs = settle(&mut pg, &mut eng);
    assert_eq!(reply_of(&mut outs, 1, 50).expect("write").result, 0);
    assert!(
        reply_of(&mut outs, LINK_CALL | 2, 2).is_none(),
        "slot taken"
    );
    assert!(reply_of(&mut outs, LINK_CALL | 1, 1).is_none());
    record(&mut pg, "b");
    // a's data is in: P1 answers, the slot's release runs P2; no other event
    pg.ec_busy_objs.borrow_mut().clear();
    eng.retry_woken(&mut pg, &ws(&[peering::wake::ec_tok(&head("a"))]));
    let mut outs = settle(&mut pg, &mut eng);
    let r1 = reply_of(&mut outs, LINK_CALL | 1, 1).expect("holder answered");
    assert_eq!((r1.result, r1.ops[0].outdata.len()), (0, SIZE));
    let r2 = reply_of(&mut outs, LINK_CALL | 2, 2).expect("slot waiter answered");
    assert_eq!((r2.result, r2.ops[0].outdata.len()), (0, SIZE));
}

/// An EC user PG with object `o` of `SIZE` bytes linked (the attr on the head, its data kept: the PG punches later).
fn ec_linked() -> (TPg, Engine) {
    let (mut pg, eng) = pg_with(true, &["o"]);
    pg.remote = Some(denc::types::SpgT {
        pgid: denc::types::PgT::new(4, 0),
        shard: denc::types::ShardId::NO_SHARD,
    });
    pg.store
        .pgs
        .get_mut(&pg.spg)
        .unwrap()
        .objects
        .get_mut(&head("o"))
        .unwrap()
        .xattrs
        .insert(
            LINK_ATTR.to_vec(),
            denc::to_vec(&link(SIZE as u64)).unwrap(),
        );
    pg.foreign();
    (pg, eng)
}

/// The master reads among `outs` (taken out).
fn master_reads(outs: &mut Vec<Out>) -> Vec<(u64, MOSDOp)> {
    let mut v = Vec::new();
    outs.retain(|o| match o {
        Out::ClientOp { step, op, .. } => {
            v.push((*step, (**op).clone()));
            false
        }
        _ => true,
    });
    v
}

/// The master's answer to read `op`: incarnation and size of [`link`], data from `buf`.
fn master_answer(op: &MOSDOp, buf: &[u8]) -> opwire::MOSDOpReply {
    let mut rep = opwire::MOSDOpReply::for_request_ops(op, 10, Vec::new());
    for o in &op.ops {
        let mut r = o.echo();
        r.outdata = match o.op {
            code::GETXATTR => 5u64.to_le_bytes().to_vec().into(),
            code::STAT => denc::to_vec(&opwire::StatOut {
                size: SIZE as u64,
                ..Default::default()
            })
            .unwrap()
            .into(),
            code::READ => {
                let e = o.extent();
                buf[e.offset as usize..(e.offset + e.length) as usize]
                    .to_vec()
                    .into()
            }
            x => panic!("unexpected master op {x:#x}"),
        };
        rep.ops.push(r);
    }
    rep
}

/// EC: no room for the promote refuses the write -ENOSPC before any master read, the head stays linked and unchanged
/// and is not held; with room back the same write promotes.
#[test]
fn ec_no_room_refuses_a_promote_before_any_master_read() {
    let (mut pg, mut eng) = ec_linked();
    let obj = |pg: &TPg| {
        let o = &pg.store.objects(pg.spg)[&head("o")];
        (o.data.clone(), o.xattrs.clone())
    };
    let before = obj(&pg);
    let (n0, objs0) = (pg.entries.len(), pg.store.objects(pg.spg).len());
    pg.room = false;
    let w = || mkop(b"o", vec![OsdOp::write(0, b"abc".to_vec())]);
    let mut outs = run(&mut pg, &mut eng, 2, 60, client(2), w());
    assert!(master_reads(&mut outs).is_empty(), "no master read");
    assert_eq!(reply_of(&mut outs, 2, 60).unwrap().result, -errno::ENOSPC);
    assert_eq!(obj(&pg), before, "data, link attr, object info unchanged");
    assert_eq!(pg.entries.len(), n0, "no log entry");
    assert_eq!(pg.store.objects(pg.spg).len(), objs0);
    assert_eq!(pg.store.temp_objects(pg.spg), 0);
    assert_eq!(eng.c.dedup_promotes, 0);
    assert!(eng.is_idle(), "not held");
    // room back: the same write promotes
    pg.room = true;
    let src = pattern(SIZE, 1);
    let mut outs = run(&mut pg, &mut eng, 2, 60, client(2), w());
    let reads = master_reads(&mut outs);
    assert_eq!(reads.len(), 1);
    eng.on_client_reply(&mut pg, reads[0].0, Ok(master_answer(&reads[0].1, &src)));
    let mut outs = settle(&mut pg, &mut eng);
    assert_eq!(reply_of(&mut outs, 2, 60).unwrap().result, 0);
    assert_eq!(eng.c.dedup_promotes, 1);
    let o = &pg.store.objects(pg.spg)[&head("o")];
    assert!(!o.xattrs.contains_key(LINK_ATTR), "promoted");
    let mut want = src;
    want[..3].copy_from_slice(b"abc");
    assert_eq!(o.data, want);
}

/// TMAP is unsupported on EC pools: a refused TMAPUP / TMAPPUT / TMAPGET answers -EOPNOTSUPP without any master read or
/// promote, the linked head stays untouched.
#[test]
fn ec_tmap_ops_on_a_linked_head_are_refused_before_link_planning() {
    for op in [code::TMAPUP, code::TMAPPUT, code::TMAPGET] {
        let (mut pg, mut eng) = ec_linked();
        let before = pg.store.objects(pg.spg)[&head("o")].clone();
        let n0 = pg.entries.len();
        let mut o = OsdOp::new(op);
        o.indata = vec![0, 0, 0, 0, 0, 0, 0, 0].into();
        let mut outs = run(&mut pg, &mut eng, 2, 70, client(2), mkop(b"o", vec![o]));
        assert!(
            master_reads(&mut outs).is_empty(),
            "op {op:#x}: no master read"
        );
        assert_eq!(
            reply_of(&mut outs, 2, 70).unwrap().result,
            -errno::EOPNOTSUPP,
            "op {op:#x}"
        );
        assert_eq!(eng.c.dedup_promotes, 0);
        let after = &pg.store.objects(pg.spg)[&head("o")];
        assert_eq!((&after.data, &after.xattrs), (&before.data, &before.xattrs));
        assert_eq!(pg.entries.len(), n0 + usize::from(op != code::TMAPGET));
        assert!(eng.is_idle());
    }
}
