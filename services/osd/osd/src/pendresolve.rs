// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! OSD-level pending resolver (adr 0774-dedup-linking "DEDUP on the master primary", doc/spec/dedup-linking.md 7): a
//! master whose CONVERT got no answer keeps a pending key (its `count` holds the master) until a RESOLVE decides it.
//! Every txn that sets a master's pending key list (`dedup_pend`) stages a pending index record (`P`) of that master in
//! the store shard of the txn, on every member (client txn, recovery push, migration import); removing the list deletes
//! it. Every core works through the records of the store shards it owns. Per record (master `oid`):
//! 1. Pool absent from the map, or its PG not on this core (removed, moved): the record goes.
//! 2. Conditional delete in the PG's collection (`PgStoreOps::pend_del`): a master gone or without pending keys loses
//!    its record; otherwise it is kept.
//! 3. Kept and this OSD is the acting primary of the PG: a DEDUP without sources on the master (reqid `osd.N`): the
//!    engine runs only its step 2 (RESOLVE every pending key, then one master txn: linked keys active, fenced ones
//!    removed, the last key removes the master). Then step 2 again: still kept = a later pass (paced).
//!
//! Replicas keep their records (no call) and act once they are primary. The walk (walker.rs): a pass starts at boot,
//! [`PACING`]`.step` after the store staged new records (`PgStoreOps::pend_added`; a DEDUP clears its own pending keys
//! with its txn 2 meanwhile), on a new map that made this OSD the acting primary of a PG whose records a replica pass
//! kept, or that moved / removed such a PG (a new primary resolves on activation; its DEDUP waits at the PG gate until
//! the PG is active), and at the retry time ([`PACING`]; a new map brings a waiting retry forward). At most [`DEPTH`]
//! masters per core are resolved at once; calls go through the OSD client op facility (clientop.rs origin `Pend`).
//! Runs only while `flashstore_dedup_link` is on (RESOLVE needs it on the sources).

use crate::backend::Backend;
use crate::clientop::{CallMsg, CallRep, Origin};
use crate::osd::Osd;
use crate::walker::{Keyed, Pacing, Walk, Walker};
use denc::types::{ObjectLocator, OsdReqId, PgT, ShardId, SpgT};
use opwire::dedup_link::{DedupReq, parse_master_name};
use opwire::{MOSDOp, OsdOp, flag as mflag, op as code};
use peering::PgStoreOps;
use peering::store::{PendRec, UnrefScanErr};
use std::collections::BTreeMap;
use std::time::Duration;

/// Masters one core resolves at once (one DEDUP in flight each; each fans out one RESOLVE per pending key).
const DEPTH: usize = 8;
/// Pause before new records are taken up; retries of kept masters (pending keys left) or a busy scan wait `step` times
/// the consecutive failures, at most 60 s.
const PACING: Pacing = Pacing {
    step: Duration::from_secs(1),
    max: 60,
};

pub(crate) struct Item {
    rec: PendRec,
}

impl Keyed for Item {
    fn key(&self) -> &[u8] {
        &self.rec.key
    }
}

/// The resolver state of one core.
pub(crate) struct Resolver {
    pub(crate) w: Walker<Item>,
    /// PGs whose records the last passes kept as a replica, with their pool's `pg_num` then: a new map starts a pass
    /// only when this OSD became the acting primary of one of them, one left this core or its pool split / merged.
    kept: BTreeMap<SpgT, u32>,
}

impl Default for Resolver {
    fn default() -> Resolver {
        Resolver {
            w: Walker::new(DEPTH, PACING, PACING.step),
            kept: BTreeMap::new(),
        }
    }
}

/// The pending resolver as a walk (walker.rs).
pub(crate) struct PendWalk;

impl<B: Backend> Walk<B> for PendWalk {
    const NAME: &'static str = "pending resolver";
    type Rec = PendRec;
    type Item = Item;
    fn state(o: &mut Osd<B>) -> &mut Walker<Item> {
        &mut o.pg.pend.w
    }
    fn enabled(o: &Osd<B>) -> bool {
        o.pg.dedup.link
    }
    fn added(o: &Osd<B>) -> u64 {
        o.pg.store.pend_added()
    }
    fn scan(o: &Osd<B>, after: Option<&[u8]>, max: usize) -> Result<Vec<PendRec>, UnrefScanErr> {
        o.pg.store.pend_scan(after, max)
    }
    fn on_pass(o: &mut Osd<B>) {
        // the pass looks at every record again
        o.pg.pend.kept.clear();
    }
    fn start(o: &mut Osd<B>, map: &osdmap::OsdMap, rec: PendRec) {
        let Some(spg) = pend_spg(map, &rec) else {
            return o.pend_drop(rec);
        };
        if o.pg.set.pg(spg).is_none() {
            // the PG is not on this core (removed, moved: its objects went with it, a move recorded them anew)
            return o.pend_drop(rec);
        }
        match o.pg.store.pend_del(spg, &rec.oid) {
            Some(true) => return,
            Some(false) => {}
            None => return o.walk_later::<PendWalk>(),
        }
        if !o.pend_primary(map, spg) {
            // a replica keeps its record for the day it is primary
            let pg_num = map.pool(spg.pgid.pool as i64).map_or(0, |p| p.pg_num);
            o.pg.pend.kept.insert(spg, pg_num);
            return;
        }
        let reqid = o.walk_reqid();
        // not a master name: nothing resolves it (fsck / scrub report such an object); kept
        let Some(op) = resolve_op(map, spg, &rec, reqid, o.wall().to_wire()) else {
            return;
        };
        let id = o.pg.pend.w.start(Item { rec });
        o.call_start(Origin::Pend, id, CallMsg::Op(Box::new(op)));
    }
}

impl<B: Backend> Osd<B> {
    fn pend_primary(&self, map: &osdmap::OsdMap, spg: SpgT) -> bool {
        crate::pgs::cur_mapping(&self.pg.set, map, spg.pgid).acting_primary == self.id.whoami
    }

    /// New map: a waiting retry runs now; a pass runs when this OSD became the primary of a PG whose records were kept,
    /// such a PG left this core (its records go) or its pool's `pg_num` changed (the records belong to other PGs now).
    /// O(kept PGs), nothing when none were kept.
    pub(crate) fn pend_after_map(&mut self) {
        let now = self.now;
        self.pg.pend.w.after_map(now);
        if self.pg.pend.kept.is_empty() {
            return;
        }
        let Some(map) = self.map.clone() else { return };
        let moved = self.pg.pend.kept.iter().any(|(s, n)| {
            map.pool(s.pgid.pool as i64).map(|p| p.pg_num) != Some(*n)
                || self.pg.set.pg(*s).is_none()
                || self.pend_primary(&map, *s)
        });
        if moved {
            self.pg.pend.w.at(now);
        }
    }

    /// Answer of master `id`'s resolve (clientop.rs `call_finish`): its record goes unless pending keys are left.
    pub(crate) fn pend_answer(&mut self, id: u64, r: Result<CallRep, i32>) {
        let Some(Item { rec }) = self.pg.pend.w.end(id) else {
            return;
        };
        if matches!(r, Err(crate::clientop::POOL_GONE)) {
            // the master's pool was deleted meanwhile: the record goes with it
            return self.pend_drop(rec);
        }
        // The call survives map changes: a split may have moved the master to another PG and store shard.
        let Some(map) = self.map.as_ref() else {
            return self.walk_later::<PendWalk>();
        };
        let Some(spg) = pend_spg(map, &rec) else {
            return self.pend_drop(rec);
        };
        if self.pg.set.pg(spg).is_none() {
            return self.pend_drop(rec);
        }
        let r = CallRep::op_result(r);
        match self.pg.store.pend_del(spg, &rec.oid) {
            Some(true) => self.pg.pend.w.ok(),
            kept => {
                self.logl(
                    5,
                    format!(
                        "dedup pending resolver: {:?}: {r}, pending keys left{}, retried later",
                        rec.oid,
                        if kept.is_none() { " (store busy)" } else { "" }
                    ),
                );
                self.walk_later::<PendWalk>();
            }
        }
    }

    /// The record's master is gone with its PG (or the pool): delete it.
    fn pend_drop(&mut self, rec: PendRec) {
        if !self.pg.store.dedup_kv_del(rec.shard, &rec.key) {
            self.walk_later::<PendWalk>();
        }
    }
}

/// The PG collection of `rec` on this OSD: the PG of the master's hash and, in an EC pool, the shard the record names.
/// `None` (the record goes): the pool is gone, or the record sits on a nonprimary data shard of an optimized EC pool:
/// that position never becomes primary and gets no attr-only sub-writes, so its `dedup_pend` may be stale.
pub(crate) fn pend_spg(map: &osdmap::OsdMap, rec: &PendRec) -> Option<SpgT> {
    let pool = map.pool(rec.oid.pool)?;
    let pgid = pool.raw_pg_to_pg(PgT::new(rec.oid.pool as u64, rec.oid.hash));
    let shard = if pool.is_erasure() {
        usize::try_from(rec.pg_shard.0)
            .ok()
            .filter(|s| !pool.nonprimary_shards.contains(*s))?;
        rec.pg_shard
    } else {
        ShardId::NO_SHARD
    };
    Some(SpgT { pgid, shard })
}

/// DEDUP without sources on master `rec.oid` in PG `spg` (`None`: not a master name).
fn resolve_op(
    map: &osdmap::OsdMap,
    spg: SpgT,
    rec: &PendRec,
    reqid: OsdReqId,
    mtime: denc::types::UTime,
) -> Option<MOSDOp> {
    let (alg, digest) = parse_master_name(&rec.oid.oid)?;
    let op = OsdOp::with_input(
        code::DEDUP,
        &DedupReq {
            user_pool: -1,
            alg,
            digest,
            sources: Vec::new(),
        },
    )
    .ok()?;
    let oloc = ObjectLocator {
        pool: rec.oid.pool,
        ..Default::default()
    };
    Some(MOSDOp {
        reqid,
        mtime,
        ..MOSDOp::single(
            spg,
            rec.oid.hash,
            map.epoch,
            // it only ever frees space (keys, the master): runs on a full cluster too
            mflag::WRITE | mflag::ONDISK | mflag::FULL_TRY,
            rec.oid.oid.clone(),
            oloc,
            vec![op],
        )
    })
}
