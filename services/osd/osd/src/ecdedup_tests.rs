// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! EC tier pool of dedup linking (adr 0776-ec-dedup stage A, doc/spec/dedup-linking.md 12.3): the OSD-level callers
//! (UNREF drain, pending resolver, copy-from) address the master PG of an EC pool at its acting primary's shard, also
//! after the primary moved to another shard. One OSD holds the shards of an EC pool 4 (isa k=2 m=1); `pg_temp` moves
//! its position.

use super::*;
use crate::clientop::{CallMsg, Origin};
use denc::types::{Hobject, ShardId, SnapId};
use opwire::dedup_link as dl;
use peering::store::{PendRec, UnrefRec};

/// osd.0 up with EC pool 4 (its PG instances come up as shard 0).
fn ec_mc() -> Mc {
    let mut mc = Mc::new(1);
    mc.ec4 = true;
    mc.up();
    mc
}

/// The next epoch with `pg_temp` for pool 4's PG `seed` naming osd.0 at position `pos`.
fn move_primary(mc: &mut Mc, seed: u32, pos: usize) {
    let mut m = mc.map(mc.epoch + 1, 10);
    let mut acting = vec![pgwire::NONE_OSD; 3];
    acting[pos] = 0;
    m.pg_temp.insert(PgT::new(4, seed), acting);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(1));
}

fn master() -> (String, Vec<u8>) {
    let digest = vec![7u8; 32];
    (
        String::from_utf8(dl::master_name(1, &digest).unwrap()).unwrap(),
        digest,
    )
}

/// The master object's hash and PG in pool 4.
fn master_pg(map: &OsdMap, name: &str) -> (u32, PgT) {
    let raw = map
        .object_to_raw_pg(4, name.as_bytes(), b"", b"", -1)
        .unwrap();
    (raw.seed, map.pool(4).unwrap().raw_pg_to_pg(raw))
}

fn unref_rec(name: &str, digest: Vec<u8>) -> UnrefRec {
    UnrefRec {
        key: vec![],
        shard: 0,
        tier_pool: 4,
        incarnation: 1,
        link_id: 1,
        master: name.to_string(),
        alg: 1,
        digest,
        oid: Hobject::new(b"user", SnapId::NOSNAP, 1, 1, b""),
    }
}

fn unref_for(mc: &mut Mc, rec: &UnrefRec) -> MOSDOp {
    let o = &mut mc.osds[0];
    let map = o.osdmap().unwrap().clone();
    let reqid = o.walk_reqid();
    crate::unrefdrain::unref_op(&o.pg.set, &map, rec, reqid, o.wall().to_wire())
        .expect("tier pool exists")
}

/// UNREF to an EC master: the pgid names the acting primary's shard (a `NO_SHARD` pgid names no EC PG), and a replicated
/// pool's stays `NO_SHARD`.
#[test]
fn unref_addresses_the_acting_primary_shard_of_an_ec_master() {
    let mut mc = ec_mc();
    let (name, digest) = master();
    let (hash, pg) = master_pg(&mc.osds[0].osdmap().unwrap().clone(), &name);
    let rec = unref_rec(&name, digest);
    let op = unref_for(&mut mc, &rec);
    assert_eq!(
        op.pgid,
        SpgT {
            pgid: pg,
            shard: ShardId(0)
        }
    );
    assert_eq!(op.hash, hash);
    move_primary(&mut mc, pg.seed, 1);
    let op = unref_for(&mut mc, &rec);
    assert_eq!(op.pgid.shard, ShardId(1), "the primary moved to shard 1");
    // a replicated tier pool: no shard
    let mut map = mc.osds[0].osdmap().unwrap().clone();
    map.pools.get_mut(&4).unwrap().ptype = osdmap::pool::TYPE_REPLICATED;
    let o = &mut mc.osds[0];
    let reqid = o.walk_reqid();
    let op = crate::unrefdrain::unref_op(&o.pg.set, &map, &rec, reqid, o.wall().to_wire()).unwrap();
    assert_eq!(op.pgid.shard, ShardId::NO_SHARD);
}

/// An op call created before a primary change is addressed to the new primary's shard when it is sent again (UNREF
/// drain / resolver origin, and a PG engine's call: copy-from with an EC source takes the same path).
#[test]
fn a_resent_call_names_the_current_primary_shard() {
    for from_pg in [false, true] {
        let mut mc = ec_mc();
        let (name, digest) = master();
        let (_, pg) = master_pg(&mc.osds[0].osdmap().unwrap().clone(), &name);
        let mut op = unref_for(&mut mc, &unref_rec(&name, digest));
        // a stale shard, as an engine builds it from the map of its creation
        op.pgid.shard = ShardId(2);
        let origin = if from_pg {
            Origin::Pg(SpgT {
                pgid: PgT::new(1, 0),
                shard: ShardId::NO_SHARD,
            })
        } else {
            Origin::Unref
        };
        mc.osds[0].call_start(origin, 1, CallMsg::Op(Box::new(op)));
        assert_eq!(
            mc.osds[0].pg.calls.op_pgids(),
            vec![SpgT {
                pgid: pg,
                shard: ShardId(0)
            }],
            "the first send takes the shard of the current mapping"
        );
        move_primary(&mut mc, pg.seed, 1);
        mc.run_for(Duration::from_secs(5));
        let now = mc.osds[0].pg.calls.op_pgids();
        assert!(
            now.iter().all(|s| *s
                == SpgT {
                    pgid: pg,
                    shard: ShardId(1)
                }),
            "from_pg {from_pg}: resent to shard 1: {now:?}"
        );
    }
}

fn pend_rec(oid: Hobject, shard: ShardId) -> PendRec {
    PendRec {
        key: vec![],
        shard: 0,
        oid,
        pg_shard: shard,
    }
}

/// The resolver's PG of a record: the PG of the master's hash with the record's shard; nonprimary data shards of an
/// optimized pool, shards of a replicated pool's records and unknown pools drop the record.
#[test]
fn a_pending_record_names_its_pg_and_shard() {
    let mc = ec_mc();
    let mut map = mc.osds[0].osdmap().unwrap().clone();
    let (name, _) = master();
    let (hash, pg) = master_pg(&map, &name);
    let oid = |pool: i64| Hobject::new(name.as_bytes(), SnapId::NOSNAP, hash, pool, b"");
    let spg = |p: &PendRec| crate::pendresolve::pend_spg(&map, p);
    assert_eq!(
        spg(&pend_rec(oid(4), ShardId(1))),
        Some(SpgT {
            pgid: pg,
            shard: ShardId(1)
        }),
        "EC: the record's own shard"
    );
    assert_eq!(
        spg(&pend_rec(oid(4), ShardId::NO_SHARD)),
        None,
        "EC without a shard"
    );
    assert_eq!(spg(&pend_rec(oid(9), ShardId(0))), None, "no such pool");
    let rpg = map.pool(1).unwrap().raw_pg_to_pg(PgT::new(1, hash));
    assert_eq!(
        spg(&pend_rec(oid(1), ShardId::NO_SHARD)),
        Some(SpgT {
            pgid: rpg,
            shard: ShardId::NO_SHARD
        }),
    );
    // optimized pool: shard 1 is a nonprimary data shard (never primary, no attr-only sub-writes)
    let p = map.pools.get_mut(&4).unwrap();
    p.flags |= osdmap::pool::flags::EC_OPTIMIZATIONS;
    p.nonprimary_shards.insert(1);
    let spg = |p: &PendRec| crate::pendresolve::pend_spg(&map, p);
    assert_eq!(
        spg(&pend_rec(oid(4), ShardId(1))),
        None,
        "nonprimary shard: dropped"
    );
    assert_eq!(
        spg(&pend_rec(oid(4), ShardId(0))),
        Some(SpgT {
            pgid: pg,
            shard: ShardId(0)
        }),
        "the primary-capable shard stays"
    );
    assert_eq!(
        spg(&pend_rec(oid(4), ShardId(2))),
        Some(SpgT {
            pgid: pg,
            shard: ShardId(2)
        }),
        "a parity shard is primary-capable"
    );
}
