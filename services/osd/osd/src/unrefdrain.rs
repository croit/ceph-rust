// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! OSD-level UNREF drain (adr 0774-dedup-linking "Unlink", doc/spec/dedup-linking.md 8). Every core drains the UNREF
//! queue records (`U`) of the store shards it owns: one record = one link (tier pool, algorithm, digest, incarnation, link id) of a master
//! `<alg>.<hex>` that an unlink of a user object released. Per record:
//! 1. Tier pool absent from the current map: its masters are gone, the record is deleted.
//! 2. User pool present: `LINK_HELD` on the user object at its primary (a read: it waits for the writes in flight, so it
//!    answers from committed state). Held = the unlink that queued the record never committed (a divergent entry that
//!    peering rolled back): the record is deleted, no UNREF. Not held / no object: step 3. A user pool absent from the
//!    map (deleted) holds no link any more: straight to step 3.
//! 3. UNREF on the master (op 0x22f1, idempotent; FULL_TRY: it only ever frees space); answered 0 = the record is deleted
//!    (store-local txn; a crash before it is durable sends the UNREF again).
//!
//! Calls go through the OSD client op facility (clientop.rs, [`crate::clientop`] origin `Unref`): routing, resend on
//! link loss / map change, -EAGAIN pacing, loud WARNING TIMEOUT at its age limit; a call whose pool was deleted meanwhile ends on the map (`POOL_GONE`: LINK_HELD -> step 3, UNREF -> record deleted). Any other answer leaves the record
//! for a later pass (paced like the facility's resends, [`crate::clientop::CALL_PACING`]). At most [`DEPTH`] records
//! per core are in progress. The walk (walker.rs): a pass starts at boot, when the store staged new records
//! (`PgStoreOps::unref_added`), and at the retry time; between passes nothing runs. The drain runs whether
//! `flashstore_dedup_link` is on or off: records exist only if linking was used, and a leaked key would hold its master
//! forever.

use crate::backend::Backend;
use crate::clientop::{CallMsg, CallRep, Origin};
use crate::osd::Osd;
use crate::walker::{Keyed, Walk, Walker};
use denc::types::{ObjectLocator, OsdReqId, PgT, ShardId, SpgT};
use opwire::dedup_link::{LinkHeldReq, UnrefReq};
use opwire::{MOSDOp, OsdOp, errno, flag as mflag, op as code};
use peering::PgStoreOps;
use peering::store::{UnrefRec, UnrefScanErr};

/// Records one core works on at once (one call in flight each): bounds the load a pool deletion puts on the tier pool.
const DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Held,
    Unref,
}

pub(crate) struct Item {
    rec: UnrefRec,
    phase: Phase,
}

impl Keyed for Item {
    fn key(&self) -> &[u8] {
        &self.rec.key
    }
}

/// The drain state of one core.
pub(crate) type Drain = Walker<Item>;

impl Default for Drain {
    fn default() -> Drain {
        Walker::new(
            DEPTH,
            crate::clientop::CALL_PACING,
            std::time::Duration::ZERO,
        )
    }
}

/// The UNREF drain as a walk (walker.rs).
pub(crate) struct UnrefWalk;

impl<B: Backend> Walk<B> for UnrefWalk {
    const NAME: &'static str = "UNREF drain";
    type Rec = UnrefRec;
    type Item = Item;
    fn state(o: &mut Osd<B>) -> &mut Drain {
        &mut o.pg.unref
    }
    fn added(o: &Osd<B>) -> u64 {
        o.pg.store.unref_added()
    }
    fn scan(o: &Osd<B>, after: Option<&[u8]>, max: usize) -> Result<Vec<UnrefRec>, UnrefScanErr> {
        o.pg.store.unref_scan(after, max)
    }
    fn start(o: &mut Osd<B>, map: &osdmap::OsdMap, rec: UnrefRec) {
        if map.pool(rec.tier_pool).is_none() {
            // the tier pool was deleted: its masters with it
            return o.unref_done(rec);
        }
        // LINK_HELD at the user object's acting primary (replicated or EC user pool); a user pool absent from the map
        // (deleted) holds no link any more
        let phase = if map.pool(rec.oid.pool).is_some() {
            Phase::Held
        } else {
            Phase::Unref
        };
        let id = o.pg.unref.start(Item { rec, phase });
        o.unref_send(id, map);
    }
}

impl<B: Backend> Osd<B> {
    /// Send the call of record `id`'s phase.
    fn unref_send(&mut self, id: u64, map: &osdmap::OsdMap) {
        let Some(phase) = self.pg.unref.get(id).map(|it| it.phase) else {
            return;
        };
        let reqid = (phase == Phase::Unref).then(|| self.walk_reqid());
        let mtime = self.wall().to_wire();
        let Some(it) = self.pg.unref.get(id) else {
            return;
        };
        let op = match reqid {
            None => held_op(map, &it.rec),
            Some(reqid) => unref_op(&self.pg.set, map, &it.rec, reqid, mtime),
        };
        match op {
            Some(op) => self.call_start(Origin::Unref, id, CallMsg::Op(Box::new(op))),
            // the pool went away between the map check and here: the next pass decides again
            None => self.unref_failed(id, -errno::ENOENT),
        }
    }

    /// Answer of record `id`'s call (clientop.rs `call_finish`).
    pub(crate) fn unref_answer(&mut self, id: u64, r: Result<CallRep, i32>) {
        if matches!(r, Err(crate::clientop::POOL_GONE)) {
            // the call's pool was deleted meanwhile: the same decision as at the start of the record
            return self.unref_pool_gone(id);
        }
        let r = CallRep::op_result(r);
        let Some(phase) = self.pg.unref.get(id).map(|i| i.phase) else {
            return;
        };
        match (phase, r) {
            (Phase::Held, 0) => {
                let it = self.pg.unref.end(id).expect("live record");
                self.logl(
                    1,
                    format!(
                        "dedup UNREF drain: {:?} still holds link {}/{}/{} of {}: its unlink never committed, record dropped",
                        it.rec.oid, it.rec.tier_pool, it.rec.incarnation, it.rec.link_id, it.rec.master
                    ),
                );
                self.unref_done(it.rec);
            }
            (Phase::Held, r) if r == -errno::ESTALE || r == -errno::ENOENT => {
                if let Some(it) = self.pg.unref.get_mut(id) {
                    it.phase = Phase::Unref;
                }
                let Some(map) = self.map.clone() else {
                    return self.unref_failed(id, -errno::EAGAIN);
                };
                self.unref_send(id, &map);
            }
            (Phase::Unref, 0) => {
                let it = self.pg.unref.end(id).expect("live record");
                self.unref_done(it.rec);
            }
            (_, r) => self.unref_failed(id, r),
        }
    }

    /// Record `id`'s call ended with its pool gone: LINK_HELD's user pool holds no link any more (UNREF follows, or
    /// the record goes when the tier pool is gone too), UNREF's tier pool took its masters with it (record deleted).
    fn unref_pool_gone(&mut self, id: u64) {
        let Some(it) = self.pg.unref.get(id) else {
            return;
        };
        let (phase, tier) = (it.phase, it.rec.tier_pool);
        let Some(map) = self.map.clone() else {
            return self.unref_failed(id, -errno::EAGAIN);
        };
        if phase == Phase::Unref || map.pool(tier).is_none() {
            let it = self.pg.unref.end(id).expect("live record");
            return self.unref_done(it.rec);
        }
        if let Some(it) = self.pg.unref.get_mut(id) {
            it.phase = Phase::Unref;
        }
        self.unref_send(id, &map);
    }

    /// The record's link is released (or needs no release): delete it.
    fn unref_done(&mut self, rec: UnrefRec) {
        if self.pg.store.dedup_kv_del(rec.shard, &rec.key) {
            self.pg.unref.ok();
        } else {
            // the shard has parked txns: a later pass asks again (the calls are idempotent)
            self.walk_later::<UnrefWalk>();
        }
    }

    /// Record `id`'s attempt ended without a result: it stays for a later pass.
    fn unref_failed(&mut self, id: u64, r: i32) {
        let Some(it) = self.pg.unref.end(id) else {
            return;
        };
        self.logl(
            5,
            format!(
                "dedup UNREF drain: link {}/{}/{} of {} ({:?}): {r}, retried later",
                it.rec.tier_pool, it.rec.incarnation, it.rec.link_id, it.rec.master, it.rec.oid
            ),
        );
        self.walk_later::<UnrefWalk>();
    }
}

/// `LINK_HELD` on the user object `rec.oid` (`None`: its pool is gone). An EC user pool's op gets the acting primary's
/// shard when it is sent (clientop.rs `call_send`).
fn held_op(map: &osdmap::OsdMap, rec: &UnrefRec) -> Option<MOSDOp> {
    let o = &rec.oid;
    let pgid = SpgT {
        pgid: map
            .pool(o.pool)?
            .raw_pg_to_pg(PgT::new(o.pool as u64, o.hash)),
        shard: ShardId::NO_SHARD,
    };
    let op = OsdOp::with_input(
        code::LINK_HELD,
        &LinkHeldReq {
            tier_pool: rec.tier_pool,
            alg: rec.alg,
            digest: rec.digest.clone(),
            incarnation: rec.incarnation,
            link_id: rec.link_id,
        },
    )
    .ok()?;
    let oloc = ObjectLocator {
        pool: o.pool,
        key: o.key.clone(),
        nspace: o.nspace.clone(),
        ..Default::default()
    };
    Some(MOSDOp::single(
        pgid,
        o.hash,
        map.epoch,
        mflag::READ | mflag::ONDISK,
        o.oid.clone(),
        oloc,
        vec![op],
    ))
}

/// UNREF of the record's link on its master (`None`: the tier pool is gone). The master's PG is addressed like any
/// client op does: an EC tier pool's op names the acting primary's shard (`pgs::primary_spg`).
pub(crate) fn unref_op(
    set: &peering::PgSet,
    map: &osdmap::OsdMap,
    rec: &UnrefRec,
    reqid: OsdReqId,
    mtime: denc::types::UTime,
) -> Option<MOSDOp> {
    let raw = map
        .object_to_raw_pg(rec.tier_pool, rec.master.as_bytes(), b"", b"", -1)
        .ok()?;
    let pgid = crate::pgs::primary_spg(set, map, rec.tier_pool, raw.seed)?;
    let op = OsdOp::with_input(
        code::UNREF,
        &UnrefReq {
            incarnation: rec.incarnation,
            link_id: rec.link_id,
        },
    )
    .ok()?;
    let oloc = ObjectLocator {
        pool: rec.tier_pool,
        ..Default::default()
    };
    Some(MOSDOp {
        reqid,
        mtime,
        ..MOSDOp::single(
            pgid,
            raw.seed,
            map.epoch,
            // UNREF only ever frees space (a key, the master): it runs on a full cluster too
            mflag::WRITE | mflag::ONDISK | mflag::FULL_TRY,
            rec.master.as_bytes().to_vec(),
            oloc,
            vec![op],
        )
    })
}
