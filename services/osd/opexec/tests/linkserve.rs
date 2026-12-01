// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Serving dedup links (engine/linkserve.rs, doc/spec/dedup-linking.md 8): reads of a linked head are served from its
//! master (fetched through `Out::ClientOp`, answered by the test), modifying ops promote it first.
mod common;
use common::*;
use denc::types::{Hobject, PgT, ShardId, SnapId, SpgT};
use opexec::{Engine, Out};
use opwire::dedup_link::{self as dl, LINK_ATTR, LinkAttr};
use opwire::{MOSDOp, MOSDOpReply, OsdOp, errno, op as code};

const TIER: u64 = 4;
const SIZE: usize = 10_000;
const INC: u64 = 77;

fn data() -> Vec<u8> {
    data_of(SIZE)
}

fn data_of(n: usize) -> Vec<u8> {
    pattern(n, 0x5a)
}

fn link_of(n: usize) -> LinkAttr {
    LinkAttr {
        tier_pool: TIER as i64,
        alg: dl::ALG_SHA256,
        digest: vec![7; 32],
        incarnation: INC,
        link_id: 3,
        size: n as u64,
    }
}

/// The user PG with object `o` holding `data()`, then linked (link attr set, its stored data zeros like the store's
/// freed blocks).
fn linked() -> (TPg, Engine) {
    linked_of(SIZE)
}

/// [`linked`] with an object of `n` bytes.
fn linked_of(n: usize) -> (TPg, Engine) {
    linked_with(data_of(n))
}

/// [`linked`] with an object holding `content`.
fn linked_with(content: Vec<u8>) -> (TPg, Engine) {
    let n = content.len();
    let mut pg = TPg::new();
    pg.remote = Some(SpgT {
        pgid: PgT::new(TIER, 0),
        shard: ShardId::NO_SHARD,
    });
    let mut eng = engine(&pg);
    let mut outs = run(
        &mut pg,
        &mut eng,
        1,
        1,
        client(1),
        mkop(b"o", vec![OsdOp::writefull(content)]),
    );
    assert_eq!(reply_of(&mut outs, 1, 1).unwrap().result, 0);
    let o = pg
        .store
        .pgs
        .get_mut(&pg.spg)
        .unwrap()
        .objects
        .get_mut(&head("o"))
        .unwrap();
    o.xattrs
        .insert(LINK_ATTR.to_vec(), denc::to_vec(&link_of(n)).unwrap());
    o.data = vec![0; n];
    pg.foreign();
    (pg, eng)
}

fn link_attr(pg: &TPg) -> Option<Vec<u8>> {
    pg.store.objects(pg.spg)[&head("o")]
        .xattrs
        .get(LINK_ATTR)
        .cloned()
}

fn stored(pg: &TPg, oid: &Hobject) -> Vec<u8> {
    pg.store.objects(pg.spg)[oid].data.clone()
}

/// The master reads among `outs` (taken out): `(step, op)`.
fn master_reads(outs: &mut Vec<Out>) -> Vec<(u64, MOSDOp)> {
    let mut v = Vec::new();
    outs.retain(|o| match o {
        Out::ClientOp { step, op, spg, .. } => {
            assert_eq!(spg.pgid.pool, TIER);
            v.push((*step, (**op).clone()));
            false
        }
        _ => true,
    });
    v
}

/// The master's answer to `op` from `master` (its data, incarnation and size), each READ by reference into `buf`.
fn answer(op: &MOSDOp, buf: &bytes::Bytes, inc: u64, size: u64) -> MOSDOpReply {
    let name = dl::master_name(dl::ALG_SHA256, &[7; 32]).unwrap();
    assert_eq!(op.oid, name);
    assert_eq!(op.oloc.pool, TIER as i64);
    let mut rep = MOSDOpReply::for_request_ops(op, 10, Vec::new());
    for o in &op.ops {
        let mut r = o.echo();
        match o.op {
            code::GETXATTR => {
                assert_eq!(o.xattr_name_value().unwrap().0, dl::ATTR_INC);
                r.outdata = inc.to_le_bytes().to_vec().into();
            }
            code::STAT => {
                r.outdata = denc::to_vec(&opwire::StatOut {
                    size,
                    ..Default::default()
                })
                .unwrap()
                .into()
            }
            code::READ => {
                let e = o.extent();
                let end = (e.offset + e.length).min(buf.len() as u64);
                r.outdata = buf.slice(e.offset as usize..end as usize);
            }
            x => panic!("unexpected master op {x:#x}"),
        }
        rep.ops.push(r);
    }
    rep
}

fn the_reply(outs: &mut Vec<Out>, conn: u64, tid: u64) -> MOSDOpReply {
    let i = outs
        .iter()
        .position(|o| matches!(o, Out::Reply { conn: c, tid: t, .. } if *c == conn && *t == tid))
        .unwrap_or_else(|| panic!("no reply: {outs:?}"));
    match outs.remove(i) {
        Out::Reply { reply, .. } => *reply,
        _ => unreachable!(),
    }
}

/// Send `op` as client 2 (conn 2): the master read it causes is answered from `buf`; the client's reply.
fn served(pg: &mut TPg, eng: &mut Engine, tid: u64, op: MOSDOp, buf: &bytes::Bytes) -> MOSDOpReply {
    let mut outs = run(pg, eng, 2, tid, client(2), op);
    let reads = master_reads(&mut outs);
    assert_eq!(reads.len(), 1, "one master read: {outs:?}");
    let (step, m) = &reads[0];
    pg.now += 123_000;
    eng.on_client_reply(pg, *step, Ok(answer(m, buf, INC, SIZE as u64)));
    outs.extend(settle(pg, eng));
    assert!(master_reads(&mut outs).is_empty());
    the_reply(&mut outs, 2, tid)
}

#[test]
fn a_read_is_proxied_to_the_master_and_answered_from_its_buffers() {
    let (mut pg, mut eng) = linked();
    let buf = bytes::Bytes::from(data());
    let op = mkop(
        b"o",
        vec![OsdOp::stat(), OsdOp::read(100, 5000), OsdOp::read(9000, 0)],
    );
    let mut outs = run(&mut pg, &mut eng, 2, 5, client(2), op);
    let reads = master_reads(&mut outs);
    assert_eq!(reads.len(), 1);
    let m = &reads[0].1;
    // the incarnation and size along with exactly the ranges the client reads
    let shape: Vec<(u16, u64, u64)> = m
        .ops
        .iter()
        .map(|o| (o.op, o.extent().offset, o.extent().length))
        .collect();
    assert_eq!(
        &shape[2..],
        &[(code::READ, 100, 5000), (code::READ, 9000, 1000)]
    );
    assert_eq!((m.ops[0].op, m.ops[1].op), (code::GETXATTR, code::STAT));
    assert!(outs.iter().all(|o| !matches!(o, Out::Reply { .. })), "held");
    eng.on_client_reply(&mut pg, reads[0].0, Ok(answer(m, &buf, INC, SIZE as u64)));
    outs.extend(settle(&mut pg, &mut eng));
    let r = the_reply(&mut outs, 2, 5);
    assert_eq!(r.result, 0);
    assert_eq!(
        denc::from_slice::<opwire::StatOut>(&r.ops[0].outdata)
            .unwrap()
            .size,
        SIZE as u64
    );
    assert_eq!(&r.ops[1].outdata[..], &data()[100..5100]);
    assert_eq!(&r.ops[2].outdata[..], &data()[9000..]);
    assert_eq!(eng.c.dedup_master_reads, 1);
    assert_eq!(eng.c.dedup_master_read_bytes, 6000);
    assert_eq!(eng.c.dedup_promotes, 0);
    // zero copy: the reply carries the master reply's buffers
    assert_eq!(r.ops[1].outdata.as_ptr(), buf[100..].as_ptr());
    assert_eq!(r.ops[2].outdata.as_ptr(), buf[9000..].as_ptr());
    // the object stays linked, nothing was written
    assert!(link_attr(&pg).is_some());
    assert_eq!(stored(&pg, &head("o")), vec![0; SIZE]);
    // beyond the size: nothing to fetch, the plain answer
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        6,
        client(2),
        mkop(b"o", vec![OsdOp::read(20_000, 10)]),
    );
    assert!(master_reads(&mut outs).is_empty());
    let r = reply_of(&mut outs, 2, 6).unwrap();
    assert_eq!((r.result, r.ops[0].outdata.len()), (0, 0));
}

#[test]
fn a_sparse_read_reports_the_master_bytes_as_one_extent() {
    let (mut pg, mut eng) = linked();
    let buf = bytes::Bytes::from(data());
    let mut sr = OsdOp::new(code::SPARSE_READ);
    sr.set_extent(opwire::Extent {
        offset: 4096,
        length: 1 << 20,
        truncate_size: 0,
        truncate_seq: 0,
    });
    let r = served(&mut pg, &mut eng, 7, mkop(b"o", vec![sr]), &buf);
    assert_eq!(r.result, 0);
    let mut out = Vec::new();
    out.extend_from_slice(&r.ops[0].outdata);
    for (b, _) in &r.ops[0].outdata_more {
        out.extend_from_slice(b);
    }
    let n = (SIZE - 4096) as u64;
    let mut want = Vec::new();
    want.extend_from_slice(&1u32.to_le_bytes());
    want.extend_from_slice(&4096u64.to_le_bytes());
    want.extend_from_slice(&n.to_le_bytes());
    want.extend_from_slice(&(n as u32).to_le_bytes());
    want.extend_from_slice(&data()[4096..]);
    assert_eq!(out, want);
}

#[test]
fn checksum_cmpext_copy_get_and_cls_reads_see_the_master_data() {
    let (mut pg, mut eng) = linked();
    let buf = bytes::Bytes::from(data());
    // checksum (crc32c of the whole object)
    let mut ck = OsdOp::new(code::CHECKSUM);
    ck.set_checksum(opwire::Checksum {
        offset: 0,
        length: 0,
        chunk_size: 0,
        ty: opwire::consts::csum::CRC32C,
    });
    ck.indata = (!0u32).to_le_bytes().to_vec().into();
    let r = served(&mut pg, &mut eng, 10, mkop(b"o", vec![ck]), &buf);
    let c = opwire::ChecksumOut::decode(opwire::consts::csum::CRC32C, &r.ops[0].outdata).unwrap();
    assert_eq!(c.values, vec![u64::from(crc::crc32c(!0, &data()))]);
    // cmpext: equal, then a mismatch at byte 3
    let mut ce = OsdOp::new(code::CMPEXT);
    ce.set_extent(opwire::Extent {
        offset: 50,
        length: 8,
        truncate_size: 0,
        truncate_seq: 0,
    });
    ce.indata = data()[50..58].to_vec().into();
    let r = served(&mut pg, &mut eng, 11, mkop(b"o", vec![ce.clone()]), &buf);
    assert_eq!(r.result, 0);
    let mut bad = data()[50..58].to_vec();
    bad[3] ^= 1;
    ce.indata = bad.into();
    let r = served(&mut pg, &mut eng, 12, mkop(b"o", vec![ce]), &buf);
    assert_eq!(r.result, errno::cmpext_mismatch(3));
    // copy-get (the source side of a copy-from with a linked source)
    let g = OsdOp::copy_get_req(&opwire::CopyCursor::default(), 1 << 20);
    let mut r = served(&mut pg, &mut eng, 13, mkop(b"o", vec![g]), &buf);
    assert_eq!(r.result, 0);
    // the chunk's payload goes by reference (the encoder splices the pieces)
    r.ops[0].flatten_outdata();
    let cd: opwire::CopyData = denc::from_slice(&r.ops[0].outdata).unwrap();
    assert_eq!((cd.size, &cd.data[..]), (SIZE as u64, &data()[..]));
    assert!(
        !cd.attrs.contains_key(LINK_ATTR) && !cd.attrs.contains_key(&b"dedup_link"[..]),
        "the link attr is not copied"
    );
    // a cls method that reads data
    let call = OsdOp::call(b"hello", b"replay", b"");
    let r = served(&mut pg, &mut eng, 14, mkop(b"o", vec![call]), &buf);
    assert_eq!(r.result, 0, "{r:?}");
    assert_eq!(&r.ops[0].outdata[..], &data()[..1100]);
    assert!(link_attr(&pg).is_some());
}

#[test]
fn a_write_promotes_the_head_in_its_own_txn_first() {
    let (mut pg, mut eng) = linked();
    let buf = bytes::Bytes::from(data());
    let uv0 = pg.luv;
    let entries0 = pg.entries.len();
    let r = served(
        &mut pg,
        &mut eng,
        20,
        mkop(b"o", vec![OsdOp::write(0, b"abc".to_vec())]),
        &buf,
    );
    assert_eq!(r.result, 0);
    assert_eq!(eng.c.dedup_promotes, 1);
    assert_eq!(eng.c.dedup_promote_bytes, SIZE as u64);
    assert_eq!(eng.c.dedup_promote_ns, 123_000);
    assert_eq!(eng.c.dedup_master_reads, 0);
    // two log entries: the promote (no user modify: user version unchanged) then the client's write
    let new = &pg.entries[entries0..];
    assert_eq!(new.len(), 2, "{new:?}");
    assert_eq!(new[0].user_version, uv0);
    assert_eq!(new[0].reqid.name, denc::types::EntityName::osd(3));
    assert!(new[1].user_version > uv0);
    assert_eq!(new[1].reqid.name, client(2));
    let mut want = data();
    want[..3].copy_from_slice(b"abc");
    assert_eq!(stored(&pg, &head("o")), want);
    assert!(link_attr(&pg).is_none(), "promoted");
    // later reads are plain reads of the store
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        21,
        client(2),
        mkop(b"o", vec![OsdOp::read(0, 0)]),
    );
    assert!(master_reads(&mut outs).is_empty());
    assert_eq!(
        &reply_of(&mut outs, 2, 21).unwrap().ops[0].outdata[..],
        &want[..]
    );
}

#[test]
fn a_newer_snap_context_clones_the_promoted_head_never_the_linked_one() {
    let (mut pg, mut eng) = linked();
    let buf = bytes::Bytes::from(data());
    let entries0 = pg.entries.len();
    // an xattr change alone needs no data, but it would clone the head
    let mut op = mkop(b"o", vec![OsdOp::setxattr(b"k", b"v")]);
    op.snap_seq = 5;
    op.snaps = vec![5].into();
    let r = served(&mut pg, &mut eng, 30, op, &buf);
    assert_eq!(r.result, 0);
    let new = &pg.entries[entries0..];
    assert_eq!(
        new[0].op,
        pgwire::LogOp::MODIFY,
        "the promote clones nothing"
    );
    assert!(
        new.iter().skip(1).any(|e| e.op == pgwire::LogOp::CLONE),
        "{new:?}"
    );
    let mut clone = head("o");
    clone.snap = SnapId(5);
    assert_eq!(
        stored(&pg, &clone),
        data(),
        "the clone holds the promoted data"
    );
    let objs = pg.store.objects(pg.spg);
    assert!(!objs[&clone].xattrs.contains_key(LINK_ATTR));
    assert!(!objs[&head("o")].xattrs.contains_key(LINK_ATTR));
    assert_eq!(stored(&pg, &head("o")), data());
}

#[test]
fn writefull_drops_the_link_in_its_own_txn_without_a_master_read() {
    let (mut pg, mut eng) = linked();
    let entries0 = pg.entries.len();
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        40,
        client(2),
        mkop(b"o", vec![OsdOp::writefull(b"new".to_vec())]),
    );
    assert!(master_reads(&mut outs).is_empty());
    assert_eq!(reply_of(&mut outs, 2, 40).unwrap().result, 0);
    assert_eq!(pg.entries.len(), entries0 + 1);
    assert_eq!(stored(&pg, &head("o")), b"new");
    assert!(link_attr(&pg).is_none());
}

#[test]
fn xattr_changes_and_delete_do_not_promote() {
    let (mut pg, mut eng) = linked();
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        50,
        client(2),
        mkop(b"o", vec![OsdOp::setxattr(b"k", b"v")]),
    );
    assert!(master_reads(&mut outs).is_empty());
    assert_eq!(reply_of(&mut outs, 2, 50).unwrap().result, 0);
    assert!(link_attr(&pg).is_some(), "still linked");
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        51,
        client(2),
        mkop(b"o", vec![OsdOp::delete()]),
    );
    assert!(master_reads(&mut outs).is_empty());
    assert_eq!(reply_of(&mut outs, 2, 51).unwrap().result, 0);
    assert!(!pg.store.objects(pg.spg).contains_key(&head("o")));
}

#[test]
fn a_master_that_does_not_match_fails_the_read_with_eio_never_zeros() {
    let (mut pg, mut eng) = linked();
    let buf = bytes::Bytes::from(data());
    type Answer<'a> = Box<dyn Fn(&MOSDOp) -> Result<MOSDOpReply, i32> + 'a>;
    let cases: [(&str, Answer); 5] = [
        (
            "incarnation",
            Box::new(|m| Ok(answer(m, &buf, INC + 1, SIZE as u64))),
        ),
        ("size", Box::new(|m| Ok(answer(m, &buf, INC, 4096)))),
        (
            "missing",
            Box::new(|m| {
                let mut r = MOSDOpReply::for_request_ops(m, 10, Vec::new());
                r.result = -errno::ENOENT;
                Ok(r)
            }),
        ),
        // the tier pool was deleted (the facility's POOL_GONE reaches the engine as ENOENT)
        ("pool gone", Box::new(|_| Err(errno::ENOENT))),
        // a read that returns fewer bytes than asked
        (
            "short read",
            Box::new(|m| Ok(answer(m, &buf.slice(..50), INC, SIZE as u64))),
        ),
    ];
    for (i, (what, f)) in cases.iter().enumerate() {
        let tid = 60 + i as u64;
        let mut outs = run(
            &mut pg,
            &mut eng,
            2,
            tid,
            client(2),
            mkop(b"o", vec![OsdOp::read(0, 100)]),
        );
        let reads = master_reads(&mut outs);
        eng.on_client_reply(&mut pg, reads[0].0, f(&reads[0].1));
        outs.extend(settle(&mut pg, &mut eng));
        let r = the_reply(&mut outs, 2, tid);
        assert_eq!(r.result, -errno::EIO, "{what}");
        assert!(r.ops.iter().all(|o| o.outdata.is_empty()), "{what}");
    }
    assert_eq!(eng.c.dedup_master_reads, 0);
    assert_eq!(eng.c.dedup_master_read_bytes, 0);
    assert_eq!(eng.c.dedup_promotes, 0);
    // a write that needs a promote fails the same way and changes nothing
    let entries0 = pg.entries.len();
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        70,
        client(2),
        mkop(b"o", vec![OsdOp::write(0, b"x".to_vec())]),
    );
    let reads = master_reads(&mut outs);
    eng.on_client_reply(
        &mut pg,
        reads[0].0,
        Ok(answer(&reads[0].1, &buf, INC + 1, SIZE as u64)),
    );
    outs.extend(settle(&mut pg, &mut eng));
    assert_eq!(the_reply(&mut outs, 2, 70).result, -errno::EIO);
    assert_eq!(pg.entries.len(), entries0);
    assert!(link_attr(&pg).is_some());
    assert!(eng.is_idle() || eng.parked_len() == 0);
}

#[test]
fn ops_on_a_linked_head_wait_while_its_data_is_fetched() {
    let (mut pg, mut eng) = linked();
    let buf = bytes::Bytes::from(data());
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        80,
        client(2),
        mkop(b"o", vec![OsdOp::read(0, 10)]),
    );
    let reads = master_reads(&mut outs);
    // a write behind the read queues (it would promote): no second fetch, no reply yet
    let mut more = run(
        &mut pg,
        &mut eng,
        2,
        81,
        client(2),
        mkop(b"o", vec![OsdOp::writefull(b"w".to_vec())]),
    );
    assert!(master_reads(&mut more).is_empty());
    assert!(more.iter().all(|o| !matches!(o, Out::Reply { .. })));
    eng.on_client_reply(
        &mut pg,
        reads[0].0,
        Ok(answer(&reads[0].1, &buf, INC, SIZE as u64)),
    );
    let mut outs = settle(&mut pg, &mut eng);
    assert_eq!(
        &the_reply(&mut outs, 2, 80).ops[0].outdata[..],
        &data()[..10]
    );
    assert_eq!(the_reply(&mut outs, 2, 81).result, 0);
    assert_eq!(stored(&pg, &head("o")), b"w");
}

// ---------------------------------------------------------------------------------- chunked fetches

/// Chunk of one master read (the copy-from chunk, `osd_copyfrom_max_chunk`).
const CHUNK: u64 = 4 << 20;
/// An object of two whole chunks and a partial third.
const BIG: usize = 2 * CHUNK as usize + 1000;

/// Send `op` as client 2: every master read it causes (one after the other) is answered from `buf`, the reads with
/// index in `bad_inc` with another incarnation; the reads seen and the client's reply.
fn served_chunked(
    pg: &mut TPg,
    eng: &mut Engine,
    tid: u64,
    op: MOSDOp,
    buf: &bytes::Bytes,
    bad_inc: Option<usize>,
) -> (Vec<MOSDOp>, MOSDOpReply) {
    let mut outs = run(pg, eng, 2, tid, client(2), op);
    let mut seen = Vec::new();
    loop {
        let reads = master_reads(&mut outs);
        if reads.is_empty() {
            break;
        }
        assert_eq!(reads.len(), 1, "one master read in flight");
        let (step, m) = &reads[0];
        let inc = if bad_inc == Some(seen.len()) {
            INC + 1
        } else {
            INC
        };
        eng.on_client_reply(pg, *step, Ok(answer(m, buf, inc, buf.len() as u64)));
        seen.push(m.clone());
        outs.extend(settle(pg, eng));
    }
    (seen, the_reply(&mut outs, 2, tid))
}

/// Every read asks for the incarnation and size, and at most one chunk; together they cover `[0, size)` in order.
fn chunked_whole(reads: &[MOSDOp], size: u64) {
    let mut at = 0;
    for m in reads {
        assert_eq!(m.ops[0].op, code::GETXATTR);
        assert_eq!(m.ops[1].op, code::STAT);
        let mut bytes = 0;
        for o in &m.ops[2..] {
            assert_eq!(o.op, code::READ);
            let e = o.extent();
            assert_eq!(e.offset, at);
            at += e.length;
            bytes += e.length;
        }
        assert!(bytes <= CHUNK, "{bytes}");
    }
    assert_eq!(at, size);
}

#[test]
fn a_promote_of_an_object_bigger_than_one_chunk_fetches_it_chunk_by_chunk() {
    let (mut pg, mut eng) = linked_of(BIG);
    let buf = bytes::Bytes::from(data_of(BIG));
    let (reads, r) = served_chunked(
        &mut pg,
        &mut eng,
        30,
        mkop(b"o", vec![OsdOp::write(5, b"abc".to_vec())]),
        &buf,
        None,
    );
    assert_eq!(r.result, 0);
    assert_eq!(reads.len(), 3);
    chunked_whole(&reads, BIG as u64);
    let mut want = data_of(BIG);
    want[5..8].copy_from_slice(b"abc");
    assert!(stored(&pg, &head("o")) == want, "promoted data + write");
    assert!(link_attr(&pg).is_none(), "promoted");
}

#[test]
fn a_cls_read_of_an_object_bigger_than_one_chunk_sees_all_chunks() {
    let (mut pg, mut eng) = linked_of(BIG);
    let buf = bytes::Bytes::from(data_of(BIG));
    // checksum of the whole object (one range over three chunks) and a cls method that reads
    let mut ck = OsdOp::new(code::CHECKSUM);
    ck.set_checksum(opwire::Checksum {
        offset: 0,
        length: 0,
        chunk_size: 0,
        ty: opwire::consts::csum::CRC32C,
    });
    ck.indata = (!0u32).to_le_bytes().to_vec().into();
    let (reads, r) = served_chunked(&mut pg, &mut eng, 31, mkop(b"o", vec![ck]), &buf, None);
    assert_eq!(reads.len(), 3);
    chunked_whole(&reads, BIG as u64);
    let c = opwire::ChecksumOut::decode(opwire::consts::csum::CRC32C, &r.ops[0].outdata).unwrap();
    assert_eq!(c.values, vec![u64::from(crc::crc32c(!0, &data_of(BIG)))]);
    let call = OsdOp::call(b"hello", b"replay", b"");
    let (reads, r) = served_chunked(&mut pg, &mut eng, 32, mkop(b"o", vec![call]), &buf, None);
    assert_eq!(r.result, 0, "{r:?}");
    chunked_whole(&reads, BIG as u64);
    assert_eq!(&r.ops[0].outdata[..], &data_of(BIG)[..1100]);
    assert!(link_attr(&pg).is_some(), "reads keep the link");
}

#[test]
fn a_master_incarnation_change_between_chunks_fails_the_op_with_eio() {
    let (mut pg, mut eng) = linked_of(BIG);
    let buf = bytes::Bytes::from(data_of(BIG));
    let (reads, r) = served_chunked(
        &mut pg,
        &mut eng,
        33,
        mkop(b"o", vec![OsdOp::write(0, b"x".to_vec())]),
        &buf,
        Some(1),
    );
    assert_eq!(reads.len(), 2, "the run stops at the bad chunk");
    assert_eq!(r.result, -errno::EIO);
    assert!(link_attr(&pg).is_some(), "not promoted");
    assert!(stored(&pg, &head("o")).iter().all(|b| *b == 0));
}

/// Answer the master read in `outs` (exactly one) from `buf`; the outputs that follow.
fn answer_one(pg: &mut TPg, eng: &mut Engine, outs: &mut Vec<Out>, buf: &bytes::Bytes) -> Vec<Out> {
    let reads = master_reads(outs);
    assert_eq!(reads.len(), 1, "one master read in flight: {outs:?}");
    let (step, m) = &reads[0];
    eng.on_client_reply(pg, *step, Ok(answer(m, buf, INC, buf.len() as u64)));
    settle(pg, eng)
}

/// An object of three whole chunks and a partial fourth.
const HUGE: usize = 3 * CHUNK as usize + 4096 + 17;

#[test]
fn a_promote_over_one_chunk_uses_one_txn_by_reference() {
    let (mut pg, mut eng) = linked_of(HUGE);
    let buf = bytes::Bytes::from(data_of(HUGE));
    let (uv0, n0) = (pg.luv, pg.entries.len());
    let size0 = pg.store.objects(pg.spg)[&head("o")].data.len();
    let info: replwire::ObjectInfo =
        denc::from_slice(&pg.store.objects(pg.spg)[&head("o")].xattrs[b"_".as_slice()]).unwrap();
    let mtime0 = info.mtime;
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        40,
        client(2),
        mkop(b"o", vec![OsdOp::write(9, b"abc".to_vec())]),
    );
    let mut reads = 0;
    while outs.iter().any(|o| matches!(o, Out::ClientOp { .. })) {
        outs = answer_one(&mut pg, &mut eng, &mut outs, &buf);
        reads += 1;
        if reads < 4 {
            // While fetching, no txn runs and the head keeps its link.
            assert_eq!(pg.store.temp_objects(pg.spg), 0);
            assert!(link_attr(&pg).is_some());
            assert!(stored(&pg, &head("o")).iter().all(|b| *b == 0));
            assert_eq!(pg.entries.len(), n0, "no txn before the whole fetch");
        }
    }
    assert_eq!(reads, 4);
    assert_eq!(the_reply(&mut outs, 2, 40).result, 0);
    // two log entries: the promote (user version unchanged) and the write
    let new = &pg.entries[n0..];
    assert_eq!(new.len(), 2, "{new:?}");
    assert_eq!(new[0].user_version, uv0);
    assert_eq!(new[0].mtime, mtime0);
    assert_eq!(pg.store.objects(pg.spg)[&head("o")].data.len(), size0);
    let mut want = data_of(HUGE);
    want[9..12].copy_from_slice(b"abc");
    assert!(stored(&pg, &head("o")) == want, "promoted data + write");
    assert_eq!(size0, HUGE);
    assert!(link_attr(&pg).is_none(), "promoted");
    assert_eq!(
        pg.store.temp_objects(pg.spg),
        0,
        "promote creates no temp object"
    );
    // no clone: the PG holds the head only
    assert_eq!(pg.store.objects(pg.spg).len(), 1);
    assert!(eng.is_idle());
}

#[test]
fn a_failing_fetch_chunk_keeps_the_link_without_writing() {
    let (mut pg, mut eng) = linked_of(HUGE);
    let buf = bytes::Bytes::from(data_of(HUGE));
    let n0 = pg.entries.len();
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        41,
        client(2),
        mkop(b"o", vec![OsdOp::write(0, b"x".to_vec())]),
    );
    let mut outs = answer_one(&mut pg, &mut eng, &mut outs, &buf);
    assert_eq!(pg.store.temp_objects(pg.spg), 0);
    // the second chunk: the master is gone
    let reads = master_reads(&mut outs);
    let (step, m) = &reads[0];
    let mut gone = MOSDOpReply::for_request_ops(m, 10, Vec::new());
    gone.result = -errno::ENOENT;
    eng.on_client_reply(&mut pg, *step, Ok(gone));
    let mut outs = settle(&mut pg, &mut eng);
    assert_eq!(the_reply(&mut outs, 2, 41).result, -errno::EIO);
    assert_eq!(pg.store.temp_objects(pg.spg), 0, "temp object removed");
    assert!(link_attr(&pg).is_some(), "still linked");
    assert_eq!(pg.entries.len(), n0);
    assert!(eng.is_idle());
}

#[test]
fn an_interval_change_mid_fetch_keeps_the_link_and_the_promote_starts_over() {
    let (mut pg, mut eng) = linked_of(HUGE);
    let buf = bytes::Bytes::from(data_of(HUGE));
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        42,
        client(2),
        mkop(b"o", vec![OsdOp::write(0, b"x".to_vec())]),
    );
    let mut outs2 = answer_one(&mut pg, &mut eng, &mut outs, &buf);
    let stale = master_reads(&mut outs2);
    assert_eq!(pg.store.temp_objects(pg.spg), 0);
    // New interval: the run is dropped and its message re-queued.
    eng.reset(released(&pg), |_| {});
    assert!(link_attr(&pg).is_some(), "the head keeps its link");
    let (step, m) = &stale[0];
    eng.on_client_reply(&mut pg, *step, Ok(answer(m, &buf, INC, HUGE as u64)));
    let mut outs = settle(&mut pg, &mut eng);
    assert!(
        master_reads(&mut outs).is_empty(),
        "the late answer is ignored"
    );
    assert_eq!(pg.store.temp_objects(pg.spg), 0);
    // active again: the promote runs from the start
    eng.retry(&mut pg);
    let mut outs = settle(&mut pg, &mut eng);
    while outs.iter().any(|o| matches!(o, Out::ClientOp { .. })) {
        outs = answer_one(&mut pg, &mut eng, &mut outs, &buf);
    }
    assert_eq!(the_reply(&mut outs, 2, 42).result, 0);
    let mut want = data_of(HUGE);
    want[0] = b'x';
    assert!(stored(&pg, &head("o")) == want);
    assert!(link_attr(&pg).is_none());
    assert_eq!(pg.store.temp_objects(pg.spg), 0);
}

#[test]
fn a_dropped_promote_txn_ends_only_its_own_run_without_a_reply() {
    let (mut pg, mut eng) = linked();
    let buf = bytes::Bytes::from(data());
    // a second linked head `p`
    let mut outs = run(
        &mut pg,
        &mut eng,
        1,
        2,
        client(1),
        mkop(b"p", vec![OsdOp::writefull(data())]),
    );
    assert_eq!(reply_of(&mut outs, 1, 2).unwrap().result, 0);
    let o = pg
        .store
        .pgs
        .get_mut(&pg.spg)
        .unwrap()
        .objects
        .get_mut(&head("p"))
        .unwrap();
    o.xattrs
        .insert(LINK_ATTR.to_vec(), denc::to_vec(&link_of(SIZE)).unwrap());
    o.data = vec![0; SIZE];
    pg.foreign();
    // writes to both promote: o (a client of the old map) and p (a client that has the new map)
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        10,
        client(2),
        mkop(b"o", vec![OsdOp::write(0, b"a".to_vec())]),
    );
    let ro = master_reads(&mut outs);
    let mut wp = mkop(b"p", vec![OsdOp::write(0, b"b".to_vec())]);
    wp.osdmap_epoch = pg.epoch + 1;
    let mut outs = run(&mut pg, &mut eng, 3, 11, client(3), wp);
    let rp = master_reads(&mut outs);
    assert_eq!((ro.len(), rp.len()), (1, 1));
    // p's promote txn goes in flight
    eng.on_client_reply(
        &mut pg,
        rp[0].0,
        Ok(answer(&rp[0].1, &buf, INC, SIZE as u64)),
    );
    let _ = eng.take_out();
    let _ = eng.take_dropped();
    // a PG split: o's promote txn is dropped by the engine
    pg.split_epoch = pg.epoch + 1;
    eng.on_client_reply(
        &mut pg,
        ro[0].0,
        Ok(answer(&ro[0].1, &buf, INC, SIZE as u64)),
    );
    let mut outs = eng.take_out();
    assert!(
        reply_of(&mut outs, 2, 10).is_none(),
        "o's message gets no reply"
    );
    let dropped = eng.take_dropped();
    assert!(
        dropped.iter().any(|d| d.conn == 2),
        "o's client learns the map: {dropped:?}"
    );
    assert!(
        !dropped.iter().any(|d| d.conn == 3),
        "p is not touched: {dropped:?}"
    );
    // p's promote completes and its write runs on the unlinked head
    let mut outs = settle(&mut pg, &mut eng);
    assert_eq!(the_reply(&mut outs, 3, 11).result, 0);
    let mut want = data();
    want[0] = b'b';
    assert_eq!(stored(&pg, &head("p")), want);
    // o keeps its link (its promote never ran)
    assert!(link_attr(&pg).is_some());
}

#[test]
fn an_oversized_link_cannot_be_promoted() {
    let (mut pg, mut eng) = linked_of(dl::DEDUP_MAX_OBJECT as usize + 1);
    let n = pg.entries.len();
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        90,
        client(2),
        mkop(b"o", vec![OsdOp::write(0, vec![1])]),
    );
    assert_eq!(the_reply(&mut outs, 2, 90).result, -errno::EIO);
    assert!(master_reads(&mut outs).is_empty());
    assert!(link_attr(&pg).is_some());
    assert_eq!(pg.entries.len(), n);
    assert_eq!(pg.link_warnings.len(), 1);
    assert!(pg.link_warnings[0].contains("67108865"));
    assert!(pg.link_warnings[0].contains("object o"));
    assert!(pg.link_warnings[0].contains(&format!("pg {}", pg.spg)));
}

#[test]
fn a_large_promote_preserves_data_size_version_and_mtime_before_a_refused_write() {
    let (mut pg, mut eng) = linked_of(HUGE);
    let buf = bytes::Bytes::from(data_of(HUGE));
    let before: replwire::ObjectInfo =
        denc::from_slice(&pg.store.objects(pg.spg)[&head("o")].xattrs[b"_".as_slice()]).unwrap();
    let n0 = pg.entries.len();
    let (reads, rep) = served_chunked(
        &mut pg,
        &mut eng,
        91,
        mkop(b"o", vec![OsdOp::write(u64::MAX, vec![1])]),
        &buf,
        None,
    );
    assert_eq!(rep.result, -errno::EFBIG);
    chunked_whole(&reads, HUGE as u64);
    let after: replwire::ObjectInfo =
        denc::from_slice(&pg.store.objects(pg.spg)[&head("o")].xattrs[b"_".as_slice()]).unwrap();
    assert_eq!(
        (after.size, after.user_version, after.mtime),
        (before.size, before.user_version, before.mtime)
    );
    assert_eq!(stored(&pg, &head("o")), buf);
    assert!(link_attr(&pg).is_none());
    assert_eq!(pg.store.temp_objects(pg.spg), 0);
    // One promote plus the client's error log entry; no unlogged staging writes.
    assert_eq!(pg.entries.len() - n0, 2);
    assert_eq!(pg.entries[n0].user_version, before.user_version);
}

/// An EC promote reserves `S * (k + m) / k` of the copy budget (parity and sub-write buffers of its write) and keeps it
/// until the write completed (doc/spec/dedup-linking.md 13); a fetch for a read reserves `S`.
#[test]
fn an_ec_promote_reserves_its_write_until_it_completed() {
    let (mut pg, mut eng) = linked();
    pg.ec = true;
    pg.ec_caps.k = 4;
    pg.ec_caps.m = 2;
    let budget = opexec::engine::CopyBudget::new(1 << 30);
    eng.set_copy_budget(budget.clone());
    let buf = bytes::Bytes::from(data());
    // a read: the fetched bytes only
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        50,
        client(2),
        mkop(b"o", vec![OsdOp::read(0, 0)]),
    );
    assert_eq!(budget.used(), SIZE as u64);
    outs = answer_one(&mut pg, &mut eng, &mut outs, &buf);
    assert_eq!(the_reply(&mut outs, 2, 50).result, 0);
    assert_eq!(budget.used(), 0);
    // a write promotes: 10000 * 6 / 4
    pg.hold = true;
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        51,
        client(2),
        mkop(b"o", vec![OsdOp::write(0, b"abc".to_vec())]),
    );
    assert_eq!(budget.used(), 15_000);
    let _ = answer_one(&mut pg, &mut eng, &mut outs, &buf);
    let promote = pg.held_tids();
    assert_eq!(promote.len(), 1, "the promote write is in flight");
    assert_eq!(budget.used(), 15_000, "held while the EC write runs");
    let mut outs = pg.release(&mut eng, promote[0], 0);
    for t in pg.held_tids() {
        outs.extend(pg.release(&mut eng, t, 0));
    }
    assert_eq!(the_reply(&mut outs, 2, 51).result, 0);
    assert_eq!(budget.used(), 0);
    assert!(link_attr(&pg).is_none(), "promoted");
}

/// What a refused promote must leave untouched: object info (size, user version, version, mtime), stored data, link
/// attr, log entries of `o`, temp objects, object count.
type OiShape = (u64, u64, denc::types::Eversion, denc::types::UTime);
type Shape = (OiShape, Vec<u8>, Option<Vec<u8>>, usize, usize, usize);

fn shape(pg: &TPg) -> Shape {
    let oi: replwire::ObjectInfo =
        denc::from_slice(&pg.store.objects(pg.spg)[&head("o")].xattrs[b"_".as_slice()]).unwrap();
    (
        (oi.size, oi.user_version, oi.version, oi.mtime),
        stored(pg, &head("o")),
        link_attr(pg),
        pg.entries.iter().filter(|e| e.soid == head("o")).count(),
        pg.store.temp_objects(pg.spg),
        pg.store.objects(pg.spg).len(),
    )
}

/// A read of the linked head is served from the master (the head is not held).
fn read_served(pg: &mut TPg, eng: &mut Engine, tid: u64, buf: &bytes::Bytes) {
    let r = served(pg, eng, tid, mkop(b"o", vec![OsdOp::read(0, 0)]), buf);
    assert_eq!(r.result, 0, "{r:?}");
    assert_eq!(&r.ops[0].outdata[..], &buf[..]);
}

/// No room for the promote: the write is answered -ENOSPC before any master read, nothing changes, the head is not
/// held; with room back the same write promotes.
#[test]
fn no_room_refuses_a_promote_before_any_master_read() {
    let (mut pg, mut eng) = linked();
    let budget = opexec::engine::CopyBudget::new(1 << 30);
    eng.set_copy_budget(budget.clone());
    let buf = bytes::Bytes::from(data());
    let before = shape(&pg);
    pg.room = false;
    let w = || mkop(b"o", vec![OsdOp::write(0, b"abc".to_vec())]);
    let mut outs = run(&mut pg, &mut eng, 2, 60, client(2), w());
    assert!(master_reads(&mut outs).is_empty(), "no master read");
    assert_eq!(the_reply(&mut outs, 2, 60).result, -errno::ENOSPC);
    assert_eq!(shape(&pg), before);
    assert!(link_attr(&pg).is_some());
    assert_eq!(budget.used(), 0);
    assert_eq!(eng.c.dedup_promotes, 0);
    assert_eq!(pg.link_warnings.len(), 1);
    assert!(
        pg.link_warnings[0].contains("-28"),
        "{:?}",
        pg.link_warnings
    );
    assert!(eng.is_idle());
    // the head is not held: a read is served (reads need no room)
    read_served(&mut pg, &mut eng, 61, &buf);
    // room back: the same write promotes
    pg.room = true;
    let r = served(&mut pg, &mut eng, 60, w(), &buf);
    assert_eq!(r.result, 0);
    assert_eq!(eng.c.dedup_promotes, 1);
    let mut want = data();
    want[..3].copy_from_slice(b"abc");
    assert_eq!(stored(&pg, &head("o")), want);
    assert!(link_attr(&pg).is_none());
    assert_eq!(budget.used(), 0);
}

/// Room lost while the master data is fetched: the check before the promote txn answers -ENOSPC, the head stays
/// linked, the budget is released.
#[test]
fn room_lost_during_the_fetch_refuses_the_promote_txn() {
    let (mut pg, mut eng) = linked();
    let budget = opexec::engine::CopyBudget::new(1 << 30);
    eng.set_copy_budget(budget.clone());
    let buf = bytes::Bytes::from(data());
    let before = shape(&pg);
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        62,
        client(2),
        mkop(b"o", vec![OsdOp::write(0, b"abc".to_vec())]),
    );
    let reads = master_reads(&mut outs);
    assert_eq!(reads.len(), 1, "room at the start: the fetch runs");
    assert_eq!(budget.used(), SIZE as u64);
    // room for small writes only (the promote txn's own message would pass its admission check)
    pg.room_bytes = Some(SIZE - 1);
    eng.on_client_reply(
        &mut pg,
        reads[0].0,
        Ok(answer(&reads[0].1, &buf, INC, SIZE as u64)),
    );
    let mut outs = settle(&mut pg, &mut eng);
    assert_eq!(the_reply(&mut outs, 2, 62).result, -errno::ENOSPC);
    assert_eq!(shape(&pg), before);
    assert_eq!(budget.used(), 0, "budget released");
    assert_eq!(eng.c.dedup_promotes, 0);
    assert!(eng.is_idle());
    read_served(&mut pg, &mut eng, 63, &buf);
}

/// A linked head `o` and a plain head `u` of the same data.
fn linked_and_plain() -> (TPg, Engine) {
    let (mut pg, mut eng) = linked();
    let mut outs = run(
        &mut pg,
        &mut eng,
        1,
        2,
        client(1),
        mkop(b"u", vec![OsdOp::writefull(data())]),
    );
    assert_eq!(reply_of(&mut outs, 1, 2).unwrap().result, 0);
    let _ = eng.take_dropped();
    (pg, eng)
}

/// Run `op` as client 2: no master read may start; `Some(result)` = answered, `None` = dropped without a reply.
fn refused_or_run(pg: &mut TPg, eng: &mut Engine, tid: u64, op: MOSDOp) -> Option<i32> {
    let mut outs = run(pg, eng, 2, tid, client(2), op);
    assert!(
        master_reads(&mut outs).is_empty(),
        "no master read: {outs:?}"
    );
    let r = reply_of(&mut outs, 2, tid).map(|r| r.result);
    let dropped = eng
        .take_dropped()
        .iter()
        .any(|d| d.conn == 2 && d.tid == tid);
    assert_eq!(r.is_none(), dropped, "answered xor dropped");
    r
}

fn with_flags(mut m: MOSDOp, f: u32) -> MOSDOp {
    m.flags |= f;
    m
}

/// #11 (op sent before the pool was marked full) drops before link planning, as for a plain head.
#[test]
fn an_op_older_than_the_full_mark_is_dropped_before_link_planning() {
    let (mut pg, mut eng) = linked_and_plain();
    let before = shape(&pg);
    pg.marked_full = 11;
    for (tid, oid) in [(70, b"u"), (71, b"o")] {
        let w = mkop(oid, vec![OsdOp::write(0, b"abc".to_vec())]);
        assert_eq!(refused_or_run(&mut pg, &mut eng, tid, w), None);
    }
    assert_eq!(eng.c.full_drops, 2);
    assert_eq!(shape(&pg), before);
    assert!(eng.is_idle());
}

/// Pool FULL / FULL_QUOTA: a write that needs a promote is growth (client-ops 5.7 step 5, doc/spec/dedup-linking.md 8):
/// an in-place overwrite of a linked head is refused like a growing write (dropped for a plain client, ENOSPC / EDQUOT
/// with FULL_TRY), before any master read; a plain head's overwrite still passes; FULL_FORCE promotes.
#[test]
fn a_full_pool_refuses_a_write_that_needs_a_promote_as_growth() {
    let (mut pg, mut eng) = linked_and_plain();
    let buf = bytes::Bytes::from(data());
    let before = shape(&pg);
    let ow = |oid: &[u8]| mkop(oid, vec![OsdOp::write(0, b"abc".to_vec())]);
    let grow = |oid: &[u8]| mkop(oid, vec![OsdOp::append(b"zz".to_vec())]);
    let try_ = opwire::flag::FULL_TRY;
    let mut tid = 100;
    let mut next = || {
        tid += 1;
        tid
    };
    for (quota, err) in [(false, -errno::ENOSPC), (true, -errno::EDQUOT)] {
        pg.full = (true, quota);
        // plain head: unchanged (overwrite passes, growth refused)
        assert_eq!(refused_or_run(&mut pg, &mut eng, next(), ow(b"u")), Some(0));
        assert_eq!(refused_or_run(&mut pg, &mut eng, next(), grow(b"u")), None);
        let t = next();
        assert_eq!(
            refused_or_run(&mut pg, &mut eng, t, with_flags(grow(b"u"), try_)),
            Some(err)
        );
        // linked head: overwrite and growth refused alike
        assert_eq!(refused_or_run(&mut pg, &mut eng, next(), ow(b"o")), None);
        assert_eq!(refused_or_run(&mut pg, &mut eng, next(), grow(b"o")), None);
        let t = next();
        assert_eq!(
            refused_or_run(&mut pg, &mut eng, t, with_flags(ow(b"o"), try_)),
            Some(err)
        );
        let t = next();
        assert_eq!(
            refused_or_run(&mut pg, &mut eng, t, with_flags(grow(b"o"), try_)),
            Some(err)
        );
        assert_eq!(shape(&pg), before, "still linked, nothing written");
        assert!(eng.is_idle(), "not held");
    }
    assert_eq!(eng.c.dedup_promotes, 0);
    // FULL_FORCE passes: the promote runs
    let r = served(
        &mut pg,
        &mut eng,
        next(),
        with_flags(ow(b"o"), opwire::flag::FULL_FORCE),
        &buf,
    );
    assert_eq!(r.result, 0);
    assert_eq!(eng.c.dedup_promotes, 1);
    assert!(link_attr(&pg).is_none());
}

/// WRITEFULL drops the link without a promote: a normal write for the full checks (same size: no growth).
#[test]
fn a_full_pool_lets_a_writefull_of_a_linked_head_through_like_a_plain_one() {
    let (mut pg, mut eng) = linked_and_plain();
    pg.full = (true, false);
    for (tid, oid) in [(110, b"u"), (111, b"o")] {
        let w = mkop(oid, vec![OsdOp::writefull(data_of(SIZE))]);
        assert_eq!(refused_or_run(&mut pg, &mut eng, tid, w), Some(0));
    }
    assert!(link_attr(&pg).is_none());
    assert_eq!(eng.c.dedup_promotes, 0);
}

/// The pool fills while the master data is fetched: the full checks run again before the promote txn; the message is
/// dropped (plain client), the head keeps its link.
#[test]
fn a_pool_full_during_the_fetch_refuses_the_promote_txn() {
    let (mut pg, mut eng) = linked();
    let buf = bytes::Bytes::from(data());
    let before = shape(&pg);
    let _ = eng.take_dropped();
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        120,
        client(2),
        mkop(b"o", vec![OsdOp::write(0, b"abc".to_vec())]),
    );
    let reads = master_reads(&mut outs);
    assert_eq!(reads.len(), 1);
    pg.full = (true, false);
    eng.on_client_reply(
        &mut pg,
        reads[0].0,
        Ok(answer(&reads[0].1, &buf, INC, SIZE as u64)),
    );
    let mut outs = settle(&mut pg, &mut eng);
    assert!(reply_of(&mut outs, 2, 120).is_none());
    assert!(eng.take_dropped().iter().any(|d| d.tid == 120));
    assert_eq!(shape(&pg), before);
    assert_eq!(eng.c.full_drops, 1);
    assert!(eng.is_idle());
}

/// Failsafe: a pure shrink passes (rule 12 deviation), but a TRUNCATE / ZERO of a linked head needs a promote: no pure
/// shrink, dropped before any master read; a plain head's truncate is unchanged.
#[test]
fn a_shrink_that_needs_a_promote_is_dropped_at_failsafe() {
    let (mut pg, mut eng) = linked_and_plain();
    let before = shape(&pg);
    pg.failsafe = true;
    let t = |oid: &[u8]| mkop(oid, vec![OsdOp::truncate(100)]);
    assert_eq!(refused_or_run(&mut pg, &mut eng, 130, t(b"u")), Some(0));
    assert_eq!(refused_or_run(&mut pg, &mut eng, 131, t(b"o")), None);
    let z = mkop(b"o", vec![OsdOp::zero(0, 10)]);
    assert_eq!(refused_or_run(&mut pg, &mut eng, 132, z), None);
    assert_eq!(shape(&pg), before);
    assert_eq!(eng.c.dedup_promotes, 0);
    assert!(eng.is_idle());
}

/// Failsafe full: a client write is dropped before link planning; failsafe reached during the fetch ends the run before
/// the promote txn (full checks again), the client message is dropped without a reply, the head stays linked and is
/// not held; after failsafe clears the resend promotes.
#[test]
fn failsafe_full_drops_the_promote_and_its_message_and_keeps_the_link() {
    let (mut pg, mut eng) = linked();
    let budget = opexec::engine::CopyBudget::new(1 << 30);
    eng.set_copy_budget(budget.clone());
    let buf = bytes::Bytes::from(data());
    let before = shape(&pg);
    let w = || mkop(b"o", vec![OsdOp::write(0, b"abc".to_vec())]);
    let _ = eng.take_dropped();
    // failsafe already: the client message is fenced, no master read
    pg.failsafe = true;
    let mut outs = run(&mut pg, &mut eng, 2, 90, client(2), w());
    assert!(master_reads(&mut outs).is_empty());
    assert!(reply_of(&mut outs, 2, 90).is_none());
    assert!(
        eng.take_dropped()
            .iter()
            .any(|d| d.conn == 2 && d.tid == 90)
    );
    pg.failsafe = false;
    // failsafe reached while the master data is fetched
    let mut outs = run(&mut pg, &mut eng, 2, 90, client(2), w());
    let reads = master_reads(&mut outs);
    assert_eq!(reads.len(), 1);
    pg.failsafe = true;
    eng.on_client_reply(
        &mut pg,
        reads[0].0,
        Ok(answer(&reads[0].1, &buf, INC, SIZE as u64)),
    );
    let mut outs = settle(&mut pg, &mut eng);
    assert!(reply_of(&mut outs, 2, 90).is_none(), "no reply");
    let d = eng.take_dropped();
    assert!(d.iter().any(|d| d.conn == 2 && d.tid == 90), "{d:?}");
    assert_eq!(shape(&pg), before);
    assert_eq!(budget.used(), 0);
    assert_eq!(eng.c.dedup_promotes, 0);
    assert!(eng.is_idle(), "the run ended");
    // not held: a read is served at failsafe
    read_served(&mut pg, &mut eng, 91, &buf);
    // failsafe clears: the resend promotes
    pg.failsafe = false;
    let r = served(&mut pg, &mut eng, 90, w(), &buf);
    assert_eq!(r.result, 0);
    assert_eq!(eng.c.dedup_promotes, 1);
    assert!(link_attr(&pg).is_none());
}

/// A FULL_TRY write passes the failsafe fence; its promote carries FULL_TRY and is not dropped by it.
#[test]
fn a_full_try_write_at_failsafe_promotes() {
    let (mut pg, mut eng) = linked();
    let buf = bytes::Bytes::from(data());
    pg.failsafe = true;
    let mut m = mkop(b"o", vec![OsdOp::write(0, b"abc".to_vec())]);
    m.flags |= opwire::flag::FULL_TRY;
    let r = served(&mut pg, &mut eng, 95, m, &buf);
    assert_eq!(r.result, 0);
    assert_eq!(eng.c.dedup_promotes, 1);
    assert!(link_attr(&pg).is_none());
    assert!(eng.take_dropped().is_empty());
}

/// A shrink that leaves the linked head empty (TRUNCATE to 0, ZERO of `[0, >= size)`) needs no data: no master read,
/// no promote, its own txn drops the link; a pure shrink, so it passes the local failsafe and a full pool.
#[test]
fn a_shrink_that_empties_a_linked_head_unlinks_without_a_master_read() {
    let ops = [
        ("truncate 0", OsdOp::truncate(0)),
        ("zero whole", OsdOp::zero(0, SIZE as u64)),
        ("zero beyond", OsdOp::zero(0, 2 * SIZE as u64)),
    ];
    for (what, op) in ops {
        for (cond, failsafe, full) in [
            ("plain", false, (false, false)),
            ("failsafe", true, (false, false)),
            ("pool full", false, (true, false)),
            ("quota", false, (true, true)),
        ] {
            let (mut pg, mut eng) = linked();
            let _ = eng.take_dropped();
            pg.failsafe = failsafe;
            pg.full = full;
            let n0 = shape(&pg).3;
            let r = refused_or_run(&mut pg, &mut eng, 140, mkop(b"o", vec![op.clone()]));
            assert_eq!(r, Some(0), "{what} / {cond}");
            assert!(link_attr(&pg).is_none(), "{what} / {cond}: unlinked");
            let s = shape(&pg);
            assert_eq!(s.0.0, 0, "{what} / {cond}: empty");
            assert!(s.1.is_empty(), "{what} / {cond}");
            assert_eq!(s.3, n0 + 1, "{what} / {cond}: one log entry, no promote");
            assert_eq!(eng.c.dedup_promotes, 0);
            assert!(eng.is_idle());
        }
    }
}

/// DELETE of a linked head removes it without a promote (the removal queues the UNREF): it passes the local failsafe
/// and a full pool, so space can be freed.
#[test]
fn a_delete_of_a_linked_head_passes_failsafe_and_a_full_pool() {
    for (cond, failsafe, full) in [
        ("failsafe", true, (false, false)),
        ("pool full", false, (true, false)),
        ("quota", false, (true, true)),
    ] {
        let (mut pg, mut eng) = linked();
        let _ = eng.take_dropped();
        pg.failsafe = failsafe;
        pg.full = full;
        let r = refused_or_run(&mut pg, &mut eng, 150, mkop(b"o", vec![OsdOp::delete()]));
        assert_eq!(r, Some(0), "{cond}");
        assert!(
            !pg.store.objects(pg.spg).contains_key(&head("o")),
            "{cond}: removed with its link"
        );
        assert_eq!(eng.c.dedup_promotes, 0);
        assert!(eng.is_idle());
    }
}

// ---- TMAP ops on a linked head: the same result as on the unlinked object

fn hex(s: &str) -> Vec<u8> {
    let d: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|b| (b as char).to_digit(16).unwrap() as u8)
        .collect();
    d.chunks(2).map(|p| p[0] << 4 | p[1]).collect()
}

/// A tmap with one entry `a` = "1" (header empty).
const TMAP_A: &str = "000000000100000001000000610100000031";
/// TMAPUP stream: remove `a`, set `b` = "" (spec doc/spec/osd-tmap.md s11).
const UP_RM_A_SET_B: &str = "72010000006173010000006200000000";

fn tmap_op(op: u16, indata: Vec<u8>) -> OsdOp {
    let mut o = OsdOp::new(op);
    o.indata = indata.into();
    o
}

/// What a client sees of `op` on `content`: the reply result and outdata, the stored data, the user version.
type Seen = (i32, Vec<u8>, Vec<u8>, u64);

fn seen(pg: &TPg, mut r: MOSDOpReply) -> Seen {
    r.ops[0].flatten_outdata();
    (
        r.result,
        r.ops[0].outdata.to_vec(),
        pg.store.objects(pg.spg)[&head("o")].data.clone(),
        r.user_version,
    )
}

fn on_plain(content: &[u8], op: OsdOp) -> Seen {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let mut outs = run(
        &mut pg,
        &mut eng,
        1,
        1,
        client(1),
        mkop(b"o", vec![OsdOp::writefull(content.to_vec())]),
    );
    assert_eq!(reply_of(&mut outs, 1, 1).unwrap().result, 0);
    let mut outs = run(&mut pg, &mut eng, 2, 2, client(2), mkop(b"o", vec![op]));
    let r = reply_of(&mut outs, 2, 2).unwrap();
    seen(&pg, r)
}

/// `op` on the linked head holding `content`: the master reads (0 or 1) are answered from `content`.
fn on_linked(content: &[u8], op: OsdOp) -> (Seen, usize, TPg, Engine) {
    let (mut pg, mut eng) = linked_with(content.to_vec());
    let buf = bytes::Bytes::from(content.to_vec());
    let mut outs = run(&mut pg, &mut eng, 2, 2, client(2), mkop(b"o", vec![op]));
    let reads = master_reads(&mut outs);
    assert!(reads.len() <= 1);
    for (step, m) in &reads {
        eng.on_client_reply(
            &mut pg,
            *step,
            Ok(answer(m, &buf, INC, content.len() as u64)),
        );
        outs.extend(settle(&mut pg, &mut eng));
    }
    let r = the_reply(&mut outs, 2, 2);
    // the linked head's stored bytes are zeros until it is promoted or replaced: compare the logical content
    let s = seen(&pg, r);
    (s, reads.len(), pg, eng)
}

#[test]
fn tmapget_of_a_linked_head_reads_the_master_like_the_plain_object() {
    let c = hex(TMAP_A);
    let plain = on_plain(&c, OsdOp::new(code::TMAPGET));
    assert_eq!((plain.0, &plain.1[..]), (0, &c[..]));
    let ((res, out, _, uv), reads, pg, _) = on_linked(&c, OsdOp::new(code::TMAPGET));
    assert_eq!((res, &out[..], uv), (plain.0, &plain.1[..], plain.3));
    assert_eq!(reads, 1, "one master read of the whole object");
    assert!(link_attr(&pg).is_some(), "a read keeps the link");
    assert_eq!(stored(&pg, &head("o")), vec![0; c.len()]);
}

#[test]
fn tmapup_of_a_linked_head_promotes_then_updates_the_master_content() {
    let c = hex(TMAP_A);
    let plain = on_plain(&c, tmap_op(code::TMAPUP, hex(UP_RM_A_SET_B)));
    assert_eq!(plain.0, 0);
    assert_ne!(plain.2, c);
    let (got, reads, pg, eng) = on_linked(&c, tmap_op(code::TMAPUP, hex(UP_RM_A_SET_B)));
    assert_eq!(reads, 1, "the whole master data is fetched for the promote");
    // the client sees what it sees on the plain object, the update is built on the master's content, not zeros
    assert_eq!(got.0, plain.0);
    assert_eq!(got.2, plain.2);
    assert_eq!(eng.c.dedup_promotes, 1);
    assert!(
        link_attr(&pg).is_none(),
        "promoted: the write is not under a kept link"
    );
}

#[test]
fn tmapup_with_an_empty_stream_changes_nothing_and_keeps_the_link() {
    let c = hex(TMAP_A);
    let (got, reads, pg, eng) = on_linked(&c, tmap_op(code::TMAPUP, Vec::new()));
    assert_eq!((got.0, reads, eng.c.dedup_promotes), (0, 0, 0));
    assert!(link_attr(&pg).is_some());
}

#[test]
fn tmapput_of_a_linked_head_replaces_the_content_and_drops_the_link_without_a_master_read() {
    let c = hex(TMAP_A);
    let new = hex("0000000001000000010000006200000000");
    let plain = on_plain(&c, tmap_op(code::TMAPPUT, new.clone()));
    assert_eq!((plain.0, &plain.2[..]), (0, &new[..]));
    let (got, reads, pg, eng) = on_linked(&c, tmap_op(code::TMAPPUT, new.clone()));
    assert_eq!(reads, 0, "the fold needs no master data");
    assert_eq!((got.0, got.2), (plain.0, plain.2));
    assert_eq!(eng.c.dedup_promotes, 0);
    assert!(
        link_attr(&pg).is_none(),
        "the fold unlinks: the new data is the object"
    );
}

#[test]
fn a_failing_tmapput_keeps_the_linked_head_untouched() {
    let c = hex(TMAP_A);
    // truncated stream: -EINVAL like on the plain object, no unlink
    let bad = vec![1, 2, 3];
    let plain = on_plain(&c, tmap_op(code::TMAPPUT, bad.clone()));
    assert!(plain.0 < 0);
    let (got, _, pg, _) = on_linked(&c, tmap_op(code::TMAPPUT, bad));
    assert_eq!(got.0, plain.0);
    assert!(link_attr(&pg).is_some());
    assert_eq!(stored(&pg, &head("o")), vec![0; c.len()]);
}

// ---- tier unavailability: no answer is no failure (doc/spec/dedup-linking.md 8, adr 0774 am. 3)

#[test]
fn a_fetch_without_an_answer_is_fetched_again_until_the_tier_answers() {
    let (mut pg, mut eng) = linked();
    let buf = bytes::Bytes::from(data());
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        90,
        client(2),
        mkop(b"o", vec![OsdOp::read(0, 100)]),
    );
    // the facility ends the call with ETIMEDOUT after its age limit, three times in a row
    for _ in 0..3 {
        let reads = master_reads(&mut outs);
        assert_eq!(reads.len(), 1, "one fetch in flight: {outs:?}");
        eng.on_client_reply(&mut pg, reads[0].0, Err(errno::ETIMEDOUT));
        outs = settle(&mut pg, &mut eng);
        assert!(
            outs.iter().all(|o| !matches!(o, Out::Reply { .. })),
            "no answer is no EIO: {outs:?}"
        );
    }
    // the client's message is still the engine's, visible as in flight
    assert!(!eng.is_idle());
    // the tier answers again: the read completes with the master's bytes
    let reads = master_reads(&mut outs);
    assert_eq!(reads.len(), 1);
    eng.on_client_reply(
        &mut pg,
        reads[0].0,
        Ok(answer(&reads[0].1, &buf, INC, SIZE as u64)),
    );
    outs.extend(settle(&mut pg, &mut eng));
    let r = the_reply(&mut outs, 2, 90);
    assert_eq!(r.result, 0);
    assert_eq!(&r.ops[0].outdata[..], &data()[..100]);
    assert!(link_attr(&pg).is_some());
    assert!(eng.is_idle());
}

#[test]
fn a_promote_whose_fetch_times_out_midway_starts_over_and_completes() {
    let (mut pg, mut eng) = linked_of(HUGE);
    let buf = bytes::Bytes::from(data_of(HUGE));
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        91,
        client(2),
        mkop(b"o", vec![OsdOp::write(0, b"x".to_vec())]),
    );
    let mut outs = answer_one(&mut pg, &mut eng, &mut outs, &buf);
    // the second chunk gets no answer: the run starts over from the first chunk
    let reads = master_reads(&mut outs);
    eng.on_client_reply(&mut pg, reads[0].0, Err(errno::ETIMEDOUT));
    let mut outs = settle(&mut pg, &mut eng);
    assert!(outs.iter().all(|o| !matches!(o, Out::Reply { .. })));
    assert!(link_attr(&pg).is_some(), "nothing written");
    let first = master_reads(&mut outs);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].1.ops[2].extent().offset, 0, "from the start");
    let mut cur = first;
    let mut outs;
    loop {
        for (step, m) in &cur {
            eng.on_client_reply(&mut pg, *step, Ok(answer(m, &buf, INC, HUGE as u64)));
        }
        outs = settle(&mut pg, &mut eng);
        cur = master_reads(&mut outs);
        if cur.is_empty() {
            break;
        }
    }
    assert_eq!(the_reply(&mut outs, 2, 91).result, 0);
    assert!(link_attr(&pg).is_none(), "promoted");
    assert_eq!(stored(&pg, &head("o"))[0], b'x');
    assert!(eng.is_idle());
}

#[test]
fn a_held_fetch_follows_an_interval_change() {
    let (mut pg, mut eng) = linked();
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        92,
        client(2),
        mkop(b"o", vec![OsdOp::read(0, 100)]),
    );
    let reads = master_reads(&mut outs);
    eng.on_client_reply(&mut pg, reads[0].0, Err(errno::ETIMEDOUT));
    let mut outs = settle(&mut pg, &mut eng);
    let again = master_reads(&mut outs);
    assert_eq!(again.len(), 1);
    // a new interval ends the run and re-queues its message like any held op; a late timeout of the old call is ignored
    eng.reset(released(&pg), |_| {});
    eng.on_client_reply(&mut pg, again[0].0, Err(errno::ETIMEDOUT));
    let mut outs = settle(&mut pg, &mut eng);
    assert!(master_reads(&mut outs).is_empty());
    assert!(outs.iter().all(|o| !matches!(o, Out::Reply { .. })));
}

#[test]
fn a_timed_out_fetch_keeps_the_messages_place_before_the_queued_followers() {
    let (mut pg, mut eng) = linked();
    let buf = bytes::Bytes::from(data());
    // APPEND needs the promote; WRITEFULL and a READ queue behind it while the master is fetched
    let mut outs = run(
        &mut pg,
        &mut eng,
        2,
        100,
        client(2),
        mkop(b"o", vec![OsdOp::append(b"A".to_vec())]),
    );
    outs.extend(run(
        &mut pg,
        &mut eng,
        2,
        101,
        client(2),
        mkop(b"o", vec![OsdOp::writefull(b"B".to_vec())]),
    ));
    outs.extend(run(
        &mut pg,
        &mut eng,
        2,
        102,
        client(2),
        mkop(b"o", vec![OsdOp::read(0, 100)]),
    ));
    for _ in 0..2 {
        let reads = master_reads(&mut outs);
        assert_eq!(reads.len(), 1, "only the APPEND's fetch: {outs:?}");
        eng.on_client_reply(&mut pg, reads[0].0, Err(errno::ETIMEDOUT));
        outs = settle(&mut pg, &mut eng);
        assert!(
            outs.iter().all(|o| !matches!(o, Out::Reply { .. })),
            "{outs:?}"
        );
    }
    let reads = master_reads(&mut outs);
    assert_eq!(reads.len(), 1);
    eng.on_client_reply(
        &mut pg,
        reads[0].0,
        Ok(answer(&reads[0].1, &buf, INC, SIZE as u64)),
    );
    outs.extend(settle(&mut pg, &mut eng));
    for tid in [100, 101, 102] {
        assert_eq!(the_reply(&mut outs, 2, tid).result, 0, "tid {tid}");
    }
    // client order: APPEND, WRITEFULL, READ
    assert_eq!(stored(&pg, &head("o")), b"B");
    assert!(link_attr(&pg).is_none());
}

#[test]
fn ec_tmapget_failok_then_read_fetches_linked_data() {
    let (mut pg, mut eng) = linked();
    pg.ec = true;
    let mut tmap = OsdOp::new(code::TMAPGET);
    tmap.flags |= opwire::opflag::FAILOK;
    let r = served(
        &mut pg,
        &mut eng,
        200,
        mkop(b"o", vec![tmap, OsdOp::read(0, 100)]),
        &bytes::Bytes::from(data()),
    );
    assert_eq!(r.result, 0);
    assert_eq!(r.ops[0].rval, -errno::EOPNOTSUPP);
    assert_eq!(&r.ops[1].outdata[..], &data()[..100]);
    assert!(link_attr(&pg).is_some());
    assert_eq!(eng.c.dedup_promotes, 0);
}

#[test]
fn ec_tmapput_failok_then_write_promotes_linked_data() {
    let (mut pg, mut eng) = linked();
    pg.ec = true;
    let mut tmap = tmap_op(code::TMAPPUT, hex(TMAP_A));
    tmap.flags |= opwire::opflag::FAILOK;
    let r = served(
        &mut pg,
        &mut eng,
        201,
        mkop(b"o", vec![tmap, OsdOp::write(0, b"abc".to_vec())]),
        &bytes::Bytes::from(data()),
    );
    assert_eq!(r.result, 0);
    assert_eq!(r.ops[0].rval, -errno::EOPNOTSUPP);
    let mut expected = data();
    expected[..3].copy_from_slice(b"abc");
    assert_eq!(stored(&pg, &head("o")), expected);
    assert!(link_attr(&pg).is_none());
    assert_eq!(eng.c.dedup_promotes, 1);
}

#[test]
fn ec_refused_tmap_writes_with_new_snap_context_leave_link_unchanged() {
    for code in [code::TMAPPUT, code::TMAPUP] {
        let (mut pg, mut eng) = linked();
        pg.ec = true;
        let mut before = shape(&pg);
        // Refused write messages record an error log entry without changing the object.
        before.3 += 1;
        let attrs = pg.store.objects(pg.spg)[&head("o")].xattrs.clone();
        let mut op = mkop(b"o", vec![tmap_op(code, hex(TMAP_A))]);
        op.snap_seq = 5;
        op.snaps = vec![5].into();
        let mut outs = run(&mut pg, &mut eng, 2, 202, client(2), op);
        assert!(
            master_reads(&mut outs).is_empty(),
            "refused op must not fetch"
        );
        assert_eq!(the_reply(&mut outs, 2, 202).result, -errno::EOPNOTSUPP);
        assert_eq!(eng.c.dedup_promotes, 0);
        assert_eq!(shape(&pg), before);
        assert_eq!(pg.store.objects(pg.spg)[&head("o")].xattrs, attrs);
        assert!(eng.is_idle());
    }
}
