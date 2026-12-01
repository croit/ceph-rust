// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! TMAP ops at the engine (spec doc/spec/osd-tmap.md s12): TMAPUP fast/slow path, TMAPPUT, TMAPGET, the EC gate,
//! atomicity and caps. Hex vectors are the ones of s11.
mod common;
use common::*;
use denc::types::{Hobject, SnapId};
use opexec::caps::Caps;
use opexec::{ClientReq, Engine, Limits};
use opwire::{OsdOp, errno, op as code};
use std::sync::Arc;

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(|b| b.is_ascii_hexdigit())
        .map(|b| (b as char).to_digit(16).expect("hex digit") as u8)
        .collect();
    digits.chunks(2).map(|p| p[0] << 4 | p[1]).collect()
}

fn head(oid: &str) -> Hobject {
    let mut h = Hobject::new(
        oid.as_bytes(),
        SnapId::NOSNAP,
        0x1234_5678,
        POOL as i64,
        b"",
    );
    h.set_key(b"");
    h
}

fn go(pg: &mut TPg, eng: &mut Engine, tid: u64, ops: Vec<OsdOp>) -> opwire::MOSDOpReply {
    go_msg(pg, eng, tid, mkop(b"o", ops))
}

fn go_msg(pg: &mut TPg, eng: &mut Engine, tid: u64, op: opwire::MOSDOp) -> opwire::MOSDOpReply {
    let mut outs = run(pg, eng, 1, tid, client(7), op);
    reply_of(&mut outs, 1, tid).expect("reply")
}

fn go_caps(pg: &mut TPg, eng: &mut Engine, tid: u64, ops: Vec<OsdOp>, caps: &str) -> i32 {
    let req = ClientReq {
        placement_read: None,
        conn: 1,
        caps: Some(Arc::new(Caps::parse(caps).expect("caps"))),
        tid,
        op: Box::new(mkop(b"o", ops)),
        who: client(7),
        addr: Default::default(),
        peer_addr: Default::default(),
        features: 0,
    };
    eng.on_op(pg, req);
    let mut outs = settle(pg, eng);
    reply_of(&mut outs, 1, tid).expect("reply").result
}

fn tmapup(cmds: &str) -> OsdOp {
    let mut o = OsdOp::new(code::TMAPUP);
    o.indata = hex(cmds).into();
    o
}

fn tmapput(data: &str) -> OsdOp {
    let mut o = OsdOp::new(code::TMAPPUT);
    o.indata = hex(data).into();
    o
}

fn tmapget() -> OsdOp {
    OsdOp::new(code::TMAPGET)
}

/// The object's data, `None` = absent.
fn data(pg: &TPg) -> Option<Vec<u8>> {
    pg.store
        .objects(pg.spg)
        .get(&head("o"))
        .map(|o| o.data.clone())
}

fn oi(pg: &TPg) -> replwire::ObjectInfo {
    let objs = pg.store.objects(pg.spg);
    let o = objs.get(&head("o")).expect("object");
    denc::from_slice(o.xattrs.get(b"_".as_slice()).expect("oi")).expect("oi decodes")
}

/// Write `bytes` with a plain WRITEFULL (the start object of a case).
fn seed(pg: &mut TPg, eng: &mut Engine, tid: u64, bytes: &[u8]) -> i32 {
    go(pg, eng, tid, vec![OsdOp::writefull(bytes.to_vec())]).result
}

const V1: &str = "000000000100000004000000696d673100000000";

#[test]
fn tmapup_empty_stream_is_a_noop_write() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let r = go(&mut pg, &mut eng, 1, vec![tmapup("")]);
    assert_eq!(r.result, 0);
    assert_eq!(data(&pg), None, "the object is not created");
    assert_eq!(r.user_version, 0, "no user_version bump");
    // log-only entry with return code 0 (dup detection), nothing else
    assert_eq!(pg.entries.len(), 1);
    let e = pg.entries.last().expect("entry");
    assert_eq!(e.op, pgwire::LogOp::ERROR);
    assert_eq!(e.return_code, 0);
}

#[test]
fn tmapup_sets_on_missing_object() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let r = go(
        &mut pg,
        &mut eng,
        1,
        vec![tmapup("7304000000696d673100000000")],
    );
    assert_eq!(r.result, 0);
    assert_eq!(data(&pg).expect("created"), hex(V1));
    assert_eq!(oi(&pg).size, 20);
    assert_eq!(r.user_version, 1);
    // omap and user xattrs are untouched
    let objs = pg.store.objects(pg.spg);
    let o = objs.get(&head("o")).expect("object");
    assert!(o.omap.is_empty());
    let keys: Vec<&[u8]> = o.xattrs.keys().map(|k| k.as_slice()).collect();
    assert_eq!(keys, vec![b"_".as_slice(), b"snapset".as_slice()]);
}

#[test]
fn tmapup_fast_path_remove_then_set() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    assert_eq!(
        seed(
            &mut pg,
            &mut eng,
            1,
            &hex("000000000100000001000000610100000031")
        ),
        0
    );
    let r = go(
        &mut pg,
        &mut eng,
        2,
        vec![tmapup("72010000006173010000006200000000")],
    );
    assert_eq!(r.result, 0);
    assert_eq!(
        data(&pg).expect("object"),
        hex("0000000001000000010000006200000000")
    );
    assert_eq!(r.user_version, 2);
}

#[test]
fn tmapup_create_existing_is_eexist_and_changes_nothing() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let start = hex("0000000001000000010000006b00000000");
    assert_eq!(seed(&mut pg, &mut eng, 1, &start), 0);
    let r = go(&mut pg, &mut eng, 2, vec![tmapup("63010000006b00000000")]);
    assert_eq!(r.result, -errno::EEXIST);
    assert_eq!(data(&pg).expect("object"), start);
    assert_eq!(r.user_version, 1, "no bump on a failed op");
    assert_eq!(
        pg.entries.last().expect("entry").return_code,
        -errno::EEXIST
    );
}

#[test]
fn tmapup_remove_missing_is_enoent_and_changes_nothing() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let start = hex("0000000001000000010000006b00000000");
    assert_eq!(seed(&mut pg, &mut eng, 1, &start), 0);
    let r = go(&mut pg, &mut eng, 2, vec![tmapup("72010000007a")]);
    assert_eq!(r.result, -errno::ENOENT);
    assert_eq!(data(&pg).expect("object"), start);
    assert_eq!(r.user_version, 1);
    assert_eq!(
        pg.entries.last().expect("entry").return_code,
        -errno::ENOENT
    );
}

#[test]
fn tmapup_unsorted_stream_uses_the_map_path() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    assert_eq!(
        seed(
            &mut pg,
            &mut eng,
            1,
            &hex("0100000048020000000100000061010000003101000000630100000033")
        ),
        0
    );
    let r = go(
        &mut pg,
        &mut eng,
        2,
        vec![tmapup("73010000006301000000397301000000620100000032")],
    );
    assert_eq!(r.result, 0);
    assert_eq!(
        data(&pg).expect("object"),
        hex("010000004803000000010000006101000000310100000062010000003201000000630100000039")
    );
}

#[test]
fn tmapup_header_only_keeps_entries() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    assert_eq!(
        seed(
            &mut pg,
            &mut eng,
            1,
            &hex("0200000048310100000001000000610100000031")
        ),
        0
    );
    let r = go(&mut pg, &mut eng, 2, vec![tmapup("68020000004832")]);
    assert_eq!(r.result, 0);
    assert_eq!(
        data(&pg).expect("object"),
        hex("0200000048320100000001000000610100000031")
    );
    assert_eq!(r.user_version, 2);
}

#[test]
fn tmapup_header_only_creates_an_empty_object() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let r = go(&mut pg, &mut eng, 1, vec![tmapup("6800000000")]);
    assert_eq!(r.result, 0);
    assert_eq!(data(&pg).expect("created"), hex("0000000000000000"));
    assert_eq!(oi(&pg).size, 8);
    assert_eq!(r.user_version, 1);
}

#[test]
fn tmapup_create_on_missing_key() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let r = go(&mut pg, &mut eng, 1, vec![tmapup("63010000006100000000")]);
    assert_eq!(r.result, 0);
    assert_eq!(
        data(&pg).expect("created"),
        hex("0000000001000000010000006100000000")
    );
}

#[test]
fn tmapup_sloppy_remove_is_a_noop_but_rewrites() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let start = hex("0000000001000000010000006b00000000");
    assert_eq!(seed(&mut pg, &mut eng, 1, &start), 0);
    let r = go(&mut pg, &mut eng, 2, vec![tmapup("52010000007a")]);
    assert_eq!(r.result, 0);
    assert_eq!(data(&pg).expect("object"), start, "bytes unchanged");
    assert_eq!(r.user_version, 2, "but the object was rewritten");
}

#[test]
fn tmapup_duplicate_set_stays_on_the_fast_path() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    assert_eq!(
        seed(
            &mut pg,
            &mut eng,
            1,
            &hex("000000000100000001000000610100000031")
        ),
        0
    );
    let r = go(
        &mut pg,
        &mut eng,
        2,
        vec![tmapup("73010000006101000000787301000000610100000079")],
    );
    assert_eq!(r.result, 0);
    assert_eq!(
        data(&pg).expect("object"),
        hex("00000000020000000100000061010000007801000000610100000079")
    );
    // the same commands with a preceding out-of-order key fall back to the map path: one entry, last value wins
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    assert_eq!(
        seed(
            &mut pg,
            &mut eng,
            1,
            &hex("000000000100000001000000610100000031")
        ),
        0
    );
    let r = go(
        &mut pg,
        &mut eng,
        2,
        vec![tmapup(
            "73010000007a0000000073010000006101000000787301000000610100000079",
        )],
    );
    assert_eq!(r.result, 0);
    assert_eq!(
        data(&pg).expect("object"),
        hex("000000000200000001000000610100000079010000007a00000000")
    );
}

#[test]
fn tmapup_set_on_stored_duplicates_drops_only_the_first() {
    // V20: a stored object with two entries of one key (V11) and `s a z`: classic drops only the first equal entry,
    // the second stays in the stream (before the fix both were dropped and the object lost `a=y`).
    let start = hex("00000000020000000100000061010000007801000000610100000079");
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    assert_eq!(seed(&mut pg, &mut eng, 1, &start), 0);
    let r = go(&mut pg, &mut eng, 2, vec![tmapup("730100000061010000007a")]);
    assert_eq!(r.result, 0);
    assert_eq!(
        data(&pg).expect("object"),
        hex("00000000020000000100000061010000007a01000000610100000079")
    );
}

#[test]
fn tmapup_remove_on_stored_duplicates_drops_only_the_first() {
    // V20b: `r a` on the same stored object removes one `a`; the second one stays (classic: `-ENOENT` only when no
    // equal entry exists at all).
    let start = hex("00000000020000000100000061010000007801000000610100000079");
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    assert_eq!(seed(&mut pg, &mut eng, 1, &start), 0);
    let r = go(&mut pg, &mut eng, 2, vec![tmapup("720100000061")]);
    assert_eq!(r.result, 0);
    assert_eq!(
        data(&pg).expect("object"),
        hex("000000000100000001000000610100000079")
    );
}

#[test]
fn tmapup_create_on_stored_duplicates_is_eexist() {
    // V20c: `c a` on the same stored object: `a` exists, so `-EEXIST` and the object is unchanged.
    let start = hex("00000000020000000100000061010000007801000000610100000079");
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    assert_eq!(seed(&mut pg, &mut eng, 1, &start), 0);
    let r = go(&mut pg, &mut eng, 2, vec![tmapup("6301000000610100000079")]);
    assert_eq!(r.result, -errno::EEXIST);
    assert_eq!(data(&pg).expect("object"), start);
    assert_eq!(r.user_version, 1, "no write on -EEXIST");
}

#[test]
fn tmapup_malformed_streams_are_einval() {
    for cmds in [
        "7304000000696d67",                   // V12: truncated key
        "780100000061",                       // V13: unknown command
        "7301000000410000000068020000004832", // V14: h not first
        "7301000000610200000078",             // truncated value
        "68040000004832",                     // truncated header
    ] {
        let mut pg = TPg::new();
        let mut eng = engine(&pg);
        let r = go(&mut pg, &mut eng, 1, vec![tmapup(cmds)]);
        assert_eq!(r.result, -errno::EINVAL, "{cmds}");
        assert_eq!(data(&pg), None, "{cmds}: nothing is created");
    }
}

#[test]
fn tmapup_header_in_the_middle_is_slow_path_dependent() {
    // the fast path decodes the header's first length as a key and hits the unknown command
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let r = go(
        &mut pg,
        &mut eng,
        1,
        vec![tmapup("7301000000410000000068020000004832")],
    );
    assert_eq!(r.result, -errno::EINVAL);
    assert_eq!(data(&pg), None);
    // a pseudo-key below the last command key falls back to the map path, where the same `h` is honoured
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let r = go(
        &mut pg,
        &mut eng,
        1,
        vec![tmapup("73010000007a0000000068020000004832")],
    );
    assert_eq!(r.result, 0);
    assert_eq!(
        data(&pg).expect("object"),
        hex("02000000483201000000010000007a00000000")
    );
}

#[test]
fn tmapup_undecodable_stored_object_is_einval_not_a_crash() {
    // 2-byte object: the header length does not fit
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    assert_eq!(seed(&mut pg, &mut eng, 1, &hex("0100")), 0);
    let r = go(&mut pg, &mut eng, 2, vec![tmapup("73010000006100000000")]);
    assert_eq!(r.result, -errno::EINVAL);
    assert_eq!(data(&pg).expect("object"), hex("0100"));
    assert_eq!(r.user_version, 1);
    // a map path object with trailing bytes does not decode exactly
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let start = hex("0000000001000000010000006100000000ff");
    assert_eq!(seed(&mut pg, &mut eng, 1, &start), 0);
    let r = go(
        &mut pg,
        &mut eng,
        2,
        vec![tmapup("73010000007a0000000073010000006100000000")],
    );
    assert_eq!(r.result, -errno::EINVAL);
    assert_eq!(data(&pg).expect("object"), start);
}

#[test]
fn tmapup_efbig_when_the_result_exceeds_osd_max_object_size() {
    let mut pg = TPg::new();
    let mut eng = Engine::new(
        pg.spg,
        Limits {
            max_object_size: 20,
            ..Limits::default()
        },
        opexec::clsx::ClassPolicy::default(),
    );
    let start = hex(V1);
    assert_eq!(seed(&mut pg, &mut eng, 1, &start), 0);
    let r = go(&mut pg, &mut eng, 2, vec![tmapup("7302000000626200000000")]);
    assert_eq!(
        r.result,
        -errno::EFBIG,
        "classic discards this, we report it"
    );
    assert_eq!(data(&pg).expect("object"), start, "object unchanged");
    assert_eq!(r.user_version, 1);
}

#[test]
fn tmap_ops_on_ec_pool_are_eopnotsupp() {
    let mut pg = TPg::new();
    pg.ec = true;
    let mut eng = engine(&pg);
    assert_eq!(
        go(
            &mut pg,
            &mut eng,
            1,
            vec![tmapup("7304000000696d673100000000")]
        )
        .result,
        -errno::EOPNOTSUPP
    );
    assert_eq!(
        go(&mut pg, &mut eng, 2, vec![tmapput(V1)]).result,
        -errno::EOPNOTSUPP
    );
    // the read-only ENOENT guard runs before the EC gate: a missing object is ENOENT, an existing one EOPNOTSUPP
    assert_eq!(
        go(&mut pg, &mut eng, 3, vec![tmapget()]).result,
        -errno::ENOENT
    );
    assert_eq!(data(&pg), None, "no state change");
    assert_eq!(pg.entries.len(), 2, "the two writes logged their failure");
    pg.ec = false;
    assert_eq!(seed(&mut pg, &mut eng, 4, &hex(V1)), 0);
    pg.ec = true;
    assert_eq!(
        go(&mut pg, &mut eng, 5, vec![tmapget()]).result,
        -errno::EOPNOTSUPP
    );
}

#[test]
fn tmapup_clone_before_write() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let old = hex(V1);
    assert_eq!(
        go(
            &mut pg,
            &mut eng,
            1,
            vec![tmapup("7304000000696d673100000000")]
        )
        .result,
        0
    );
    let mut w = mkop(b"o", vec![tmapup("73010000006200000000")]);
    w.snap_seq = 3;
    w.snaps = vec![3].into();
    let r = go_msg(&mut pg, &mut eng, 2, w);
    assert_eq!(r.result, 0);
    let new = hex("000000000200000001000000620000000004000000696d673100000000");
    assert_eq!(data(&pg).expect("head"), new);
    let objs = pg.store.objects(pg.spg);
    let mut clone = head("o");
    clone.snap = SnapId(3);
    assert_eq!(objs.get(&clone).expect("clone").data, old);
    let oi = oi(&pg);
    assert_eq!(oi.size, new.len() as u64);
    let ss: replwire::SnapSet = denc::from_slice(
        objs.get(&head("o"))
            .expect("head")
            .xattrs
            .get(b"snapset".as_slice())
            .expect("ss"),
    )
    .expect("snapset");
    assert_eq!(ss.clones, vec![SnapId(3)]);
    assert_eq!(ss.clone_size[&SnapId(3)], old.len() as u64);
    // a TMAPGET on the clone answers the clone's bytes
    let mut g = mkop(b"o", vec![tmapget()]);
    g.snapid = 3;
    let r = go_msg(&mut pg, &mut eng, 3, g);
    assert_eq!(r.result, 0);
    assert_eq!(r.ops[0].outdata, &old[..]);
}

#[test]
fn tmapget_returns_the_object_bytes() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let start = hex(V1);
    assert_eq!(seed(&mut pg, &mut eng, 1, &start), 0);
    let r = go(&mut pg, &mut eng, 2, vec![tmapget()]);
    assert_eq!(r.result, 0);
    assert_eq!(r.ops[0].outdata, &start[..]);
    // a read op: no version change, no user_version bump
    assert_eq!(r.user_version, 1);
    assert_eq!(r.replay_version, denc::types::Eversion::default());
}

#[test]
fn tmapget_missing_is_enoent() {
    // V19 + V19b (live classic, case 47): the read-only ENOENT guard refuses the whole message, alone or with another read op
    for ops in [vec![tmapget()], vec![tmapget(), OsdOp::read(0, 0)]] {
        let mut pg = TPg::new();
        let mut eng = engine(&pg);
        let r = go(&mut pg, &mut eng, 1, ops);
        assert_eq!(r.result, -errno::ENOENT);
        assert!(r.ops.iter().all(|o| o.outdata.is_empty()));
        assert_eq!(r.user_version, 0);
        assert_eq!(data(&pg), None, "a read creates nothing");
        assert!(
            pg.entries.is_empty(),
            "the guard is a plain reply, no log entry"
        );
    }
}

#[test]
fn tmapput_sorted_verbatim_and_unsorted_normalised() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let r = go(&mut pg, &mut eng, 1, vec![tmapput(V1)]);
    assert_eq!(r.result, 0);
    assert_eq!(data(&pg).expect("object"), hex(V1));
    assert_eq!(r.user_version, 1);
    // unsorted -> sorted map, duplicates collapsed
    let r = go(
        &mut pg,
        &mut eng,
        2,
        vec![tmapput(
            "00000000020000000100000062010000003201000000610100000031",
        )],
    );
    assert_eq!(r.result, 0);
    assert_eq!(
        data(&pg).expect("object"),
        hex("00000000020000000100000061010000003101000000620100000032")
    );
    // a count of 0 with one pair is still sorted: the bytes are written verbatim, count not validated
    let raw = "0000000000000000010000006100000000";
    let r = go(&mut pg, &mut eng, 3, vec![tmapput(raw)]);
    assert_eq!(r.result, 0);
    assert_eq!(data(&pg).expect("object"), hex(raw));
}

#[test]
fn tmapput_truncated_is_einval() {
    for raw in [
        "0000000005000000",           // V17: count without entries
        "00000000010000000100000061", // value missing
        "",                           // the decode needs the header length
    ] {
        let mut pg = TPg::new();
        let mut eng = engine(&pg);
        let r = go(&mut pg, &mut eng, 1, vec![tmapput(raw)]);
        assert_eq!(r.result, -errno::EINVAL, "{raw}");
        assert_eq!(data(&pg), None);
    }
    // an unsorted input with trailing bytes does not decode exactly
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let r = go(
        &mut pg,
        &mut eng,
        1,
        vec![tmapput(
            "0000000002000000010000006200000000010000006100000000ff",
        )],
    );
    assert_eq!(r.result, -errno::EINVAL);
    assert_eq!(data(&pg), None);
}

#[test]
fn tmapup_in_a_compound_with_a_failing_later_op_applies_nothing() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let r = go(
        &mut pg,
        &mut eng,
        1,
        vec![
            tmapup("7304000000696d673100000000"),
            OsdOp::new(code::TMAP2OMAP),
        ],
    );
    assert_eq!(r.result, -errno::EOPNOTSUPP);
    assert_eq!(r.ops[0].rval, 0, "the tmapup itself succeeded");
    assert_eq!(r.ops[1].rval, -errno::EOPNOTSUPP);
    assert_eq!(data(&pg), None, "the message applied nothing");
    assert_eq!(r.user_version, 0);
    assert_eq!(
        pg.entries.last().expect("entry").return_code,
        -errno::EOPNOTSUPP
    );
}

#[test]
fn tmap_caps_are_rw_w_and_r() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let set = || vec![tmapup("7304000000696d673100000000")];
    // tmapup is RMW: both r and w are required
    assert_eq!(go_caps(&mut pg, &mut eng, 1, set(), "allow rw"), 0);
    assert_eq!(
        go_caps(&mut pg, &mut eng, 2, set(), "allow w"),
        -errno::EPERM
    );
    assert_eq!(
        go_caps(&mut pg, &mut eng, 3, set(), "allow r"),
        -errno::EPERM
    );
    // tmapput is a write, tmapget a read
    assert_eq!(
        go_caps(&mut pg, &mut eng, 4, vec![tmapput(V1)], "allow r"),
        -errno::EPERM
    );
    assert_eq!(
        go_caps(&mut pg, &mut eng, 5, vec![tmapput(V1)], "allow w"),
        0
    );
    assert_eq!(
        go_caps(&mut pg, &mut eng, 6, vec![tmapget()], "allow w"),
        -errno::EPERM
    );
    assert_eq!(go_caps(&mut pg, &mut eng, 7, vec![tmapget()], "allow r"), 0);
}
