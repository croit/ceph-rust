// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! OOB delivery at the OSD (adr 0808 P1, spec ceph-oob-rdma-delivery.md 2.4, 3.3, 3.4, 3.5): this phase has no OOB
//! executor, so a read that carries a descriptor is served inline and its result is DECLINED, while a pull has no data
//! source at all and fails -EOPNOTSUPP before the store is touched. Requests without descriptors are unchanged.
//! Child of `xcore_tests` (uses its multi-core harness).
use super::*;
use opwire::Extent;

fn descriptor(token: &[u8], base_offset: u64, flags: u32) -> opwire::DeliveryDescriptor {
    opwire::DeliveryDescriptor {
        token: token.to_vec(),
        base_offset,
        flags,
    }
}

fn declined() -> opwire::OobResult {
    opwire::OobResult {
        flags: opwire::res_flag::DECLINED,
        ..Default::default()
    }
}

/// The one reply to `op` on the client link.
fn call(mc: &mut Mc, client: u64, tid: u64, op: MOSDOp) -> MOSDOpReply {
    let mut r = mc.call(0, client, tid, op);
    assert_eq!(r.len(), 1, "the OSD answers the op");
    r.remove(0).1
}

/// The PG that owns `oid` in `pool`, as [`Mc::op`] resolves it.
fn spg_of(mc: &Mc, pool: i64, oid: &str) -> SpgT {
    let map = mc.osds[0].osdmap().unwrap();
    let raw = map
        .object_to_raw_pg(pool, oid.as_bytes(), b"", b"", -1)
        .unwrap();
    let n = map.pool(pool).unwrap().pg_num;
    SpgT {
        pgid: PgT::new(pool as u64, pgwire::pgmath::object_pg(raw.seed, n)),
        shard: denc::types::ShardId::NO_SHARD,
    }
}

/// `(head, tail, entries)` of the PG log that owns `oid`.
fn log_state(mc: &Mc, spg: SpgT) -> (denc::types::Eversion, denc::types::Eversion, usize) {
    let pg = mc.osds[0].pg.set.pg(spg).expect("the PG is live");
    (pg.log().head(), pg.log().tail(), pg.log().len())
}

#[test]
fn descriptors_are_served_inline_and_error_replies_report_declined() {
    let mut mc = Mc::new(1);
    mc.up();
    let client = mc.client(0);

    let payload = vec![0x5a; 512];
    let op = mc.op(1, "oob-object", vec![OsdOp::write(0, payload.clone())]);
    assert_eq!(call(&mut mc, client, 90, op).result, 0);

    // A read with a descriptor (spec 3.3): no executor, so the data stays inline and the result is DECLINED.
    let mut op = mc.op(1, "oob-object", vec![OsdOp::read(0, 512)]);
    op.delivery = vec![descriptor(
        b"3f0000000000:1000:ofi1:rxm.1:0200:1",
        0,
        opwire::req_flag::CRC64NVME | opwire::req_flag::CRC32C,
    )];
    let r = call(&mut mc, client, 91, op);
    assert_eq!(r.result, 0);
    assert_eq!(&r.ops[0].outdata[..], &payload[..]);
    assert_eq!(r.results, vec![declined()]);

    // The same request without a descriptor carries no results tail at all (spec 2.4).
    let op = mc.op(1, "oob-object", vec![OsdOp::read(0, 512)]);
    let r = call(&mut mc, client, 92, op);
    assert_eq!(r.result, 0);
    assert_eq!(&r.ops[0].outdata[..], &payload[..]);
    assert!(r.results.is_empty());
    let stat = mc.op(1, "oob-other", vec![OsdOp::stat()]);
    let r = call(&mut mc, client, 93, stat);
    assert_eq!(r.result, -opwire::errno::ENOENT);
    assert!(r.results.is_empty());

    // An error reply produced before the read executes still reports DECLINED for the descriptor it carried (spec 3.4),
    // so the client need not fence.
    let mut op = mc.op(1, "oob-missing", vec![OsdOp::read(0, 16)]);
    op.delivery = vec![descriptor(b"tok", 0, 0)];
    let r = call(&mut mc, client, 94, op);
    assert_eq!(r.result, -opwire::errno::ENOENT);
    assert_eq!(r.results, vec![declined()]);
}

#[test]
fn a_pulled_write_is_refused_and_leaves_the_object_and_log_untouched() {
    let mut mc = Mc::new(1);
    mc.up();
    let name = EntityName::client(4700);
    let client = mc.client_as(0, name);

    let payload = vec![0x5a; 512];
    let op = mc.op(1, "oob-pull-object", vec![OsdOp::write(0, payload.clone())]);
    let written = call(&mut mc, client, 90, op);
    assert_eq!(written.result, 0);

    let spg = spg_of(&mc, 1, "oob-pull-object");
    let log_before = log_state(&mc, spg);
    let before_op = mc.op(1, "oob-pull-object", vec![OsdOp::read(0, 512)]);
    let object_before = call(&mut mc, client, 91, before_op);

    // A pulled write (spec 3.5, steps 5 and 9): no executor can pull, so the request fails -EOPNOTSUPP with DECLINED
    // for its descriptor and nothing pulled or written.
    let mut pulled = OsdOp::write(0, vec![]);
    pulled.set_extent(Extent {
        offset: 0,
        length: 64,
        ..Default::default()
    });
    let mut op = mc.op(1, "oob-pull-object", vec![pulled]);
    op.delivery = vec![descriptor(b"tok", 0, opwire::req_flag::PULL)];
    let r = call(&mut mc, client, 92, op);
    assert_eq!(r.result, -opwire::errno::EOPNOTSUPP);
    assert_eq!(r.ops.len(), 1);
    assert_eq!(r.ops[0].rval, 0);
    assert!(r.ops[0].outdata.is_empty());
    assert_eq!(r.results, vec![declined()]);

    // The object is unchanged: same bytes over the whole range, same user version.
    let after_op = mc.op(1, "oob-pull-object", vec![OsdOp::read(0, 512)]);
    let after = call(&mut mc, client, 93, after_op);
    assert_eq!(after.result, 0);
    assert_eq!(&after.ops[0].outdata[..], &payload[..]);
    assert_eq!(after.user_version, object_before.user_version);

    // No PG log entry was written for the refused request either (spec 3.5: nothing pulled, nothing logged).
    let pg = mc.osds[0].pg.set.pg(spg).expect("the PG is live");
    assert_eq!(
        (pg.log().head(), pg.log().tail(), pg.log().len()),
        log_before
    );
    assert!(
        pg.log()
            .find_reqid(&denc::types::OsdReqId {
                name,
                tid: 92,
                inc: 0,
            })
            .is_none(),
        "the refused pull left no PG log entry"
    );

    // A pulled write to an absent object creates nothing.
    let mut pulled = OsdOp::write(0, vec![]);
    pulled.set_extent(Extent {
        length: 16,
        ..Default::default()
    });
    let mut op = mc.op(1, "oob-pull-absent", vec![pulled]);
    op.delivery = vec![descriptor(b"tok", 0, opwire::req_flag::PULL)];
    let r = call(&mut mc, client, 94, op);
    assert_eq!(r.result, -opwire::errno::EOPNOTSUPP);
    assert_eq!(r.results, vec![declined()]);
    let stat = mc.op(1, "oob-pull-absent", vec![OsdOp::stat()]);
    assert_eq!(
        call(&mut mc, client, 95, stat).result,
        -opwire::errno::ENOENT
    );
}

#[test]
fn a_pull_without_the_write_flag_is_invalid() {
    let mut mc = Mc::new(1);
    mc.up();
    let client = mc.client(0);

    let mut pulled = OsdOp::write(0, vec![]);
    pulled.set_extent(Extent {
        length: 16,
        ..Default::default()
    });
    let mut op = mc.op(1, "oob-object", vec![pulled]);
    op.flags &= !opwire::flag::WRITE;
    op.delivery = vec![descriptor(b"tok", 0, opwire::req_flag::PULL)];
    let r = call(&mut mc, client, 95, op);
    assert_eq!(r.result, -opwire::errno::EINVAL);
    assert_eq!(r.results, vec![declined()]);
}
