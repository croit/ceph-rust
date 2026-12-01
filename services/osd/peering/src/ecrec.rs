// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! EC recovery as primary (spec ec.md 13, doc/ec-phase-b.md B7): rebuild the shard of every target that misses an
//! object from k surviving shards and push it (or apply it locally when we miss it ourselves). One [`RecOp`] per
//! object: attrs (from our shard, or from a source when we miss it), then chunks of whole stripes: read -> decode ->
//! re-encode -> one push per target shard -> wait for the acks -> next chunk.

use crate::ecprim::{Asked, Purpose, source_version};
use crate::pg::{ASt, PSt, Pending, Pg, St};
use crate::plog::{MissingSet, recompute_last_complete};
use crate::store::{PgStoreOps, StoreOp};
use crate::strays::SourceGeneration;
use crate::types::*;
use denc::dedup::LINK_ATTR;
use denc::types::{Eversion, Hobject, PgShard, ShardId, SpgT};
use ecwire::{ECSubRead, MOSDECSubOpRead, MOSDECSubOpReadReply};
use replwire::{MOSDPGPushReply, ObjectRecoveryInfo, ObjectRecoveryProgress, PushOp};
use std::collections::BTreeMap;

/// Wait before a failed object is tried again.
const RETRY: Mono = 3 * SEC;

/// Mode O omap recovery of one object (spec ec-optimized.md 10.1): one batch of entries per push round, after the last
/// pushed key, until the omap is exhausted; data and omap completion are independent.
#[derive(Debug, Default)]
struct OmapRec {
    /// Every entry was pushed (`omap_complete`).
    done: bool,
    /// Last key pushed (`omap_recovered_to`); `None` before the first entry.
    after: Option<Vec<u8>>,
    /// We miss the object: the primary-capable source shard's omap, one page at a time.
    src: Option<OmapSrc>,
    /// Batch of the current round, built before its data read; the push commits it.
    batch: Option<OmapBatch>,
    /// Entries pushed so far (`num_keys_recovered`, `ObjectRecoveryInfo::num_omap_keys`).
    keys: u64,
}

/// Omap of a remote source shard (we miss the object): its header and the fetched, not yet pushed entries.
#[derive(Debug)]
struct OmapSrc {
    /// Instance the pages come from (a member or a stray, spec missing-loc.md 6).
    from: PgShard,
    header: Vec<u8>,
    /// Source entries after `OmapRec::after` up to `cursor`: every source key in that range is here.
    buf: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Last key fetched (`None`: no page yet): the next page starts strictly after it. Never the empty key while the
    /// source is not `done` (a page that is not the last ends at a non-empty key, `ecopt::omap_batch`), so the wire
    /// start key ([`crate::ecopt::omap_wire_after`]) can express it.
    cursor: Option<Vec<u8>>,
    /// The source has no entries after `cursor`.
    done: bool,
}

/// The omap part of one push round.
#[derive(Debug)]
struct OmapBatch {
    /// First round only: the header primary-capable targets get.
    header: Option<Vec<u8>>,
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    /// `OmapRec::after` / `done` once this batch is pushed.
    after: Option<Vec<u8>>,
    done: bool,
}

/// Where a recovery op is.
#[derive(Debug, PartialEq, Eq)]
enum RecState {
    /// Waiting for the object attributes from a source shard (we miss the object ourselves).
    /// No timer: given up only when a map shows the source down (`ec_recov_src_check`).
    NeedAttrs(Asked),
    /// Mode O (omap pool): next page of a source shard's omap (we miss the object ourselves).
    NeedOmap(Asked),
    Reading,
    /// The round's local store reads (mode O: the omap batch from our shard) wait for store loads (adr 0756 step 8): it
    /// starts again after the store wake ([`Pg::ec_recov_resume`]).
    Later,
    /// Pushes of the current chunk in flight to these targets (by pg_shard: one OSD may hold two, adr 0049 am. 3).
    Pushing(BTreeMap<PgShard, u64>),
}

/// Why the attributes, object_info or recovery info of our own shard could not be read for a recovery
/// ([`Pg::ec_recov_local`]). `damaged`: the stored shard object itself is unreadable or its object_info does not decode,
/// so rebuilding the shard from the peers cures it; otherwise the copy is readable and only its recovery info cannot be
/// built here (a clone's head SnapSet is damaged), which a rebuild of this object does not fix.
#[derive(Debug)]
struct LocalUnusable {
    damaged: bool,
    why: &'static str,
}

type LocalCopy = (BTreeMap<Vec<u8>, Vec<u8>>, ObjectRecoveryInfo);

enum LocalReadError {
    VersionMismatch(Eversion),
    Unusable(LocalUnusable),
}

impl From<LocalUnusable> for LocalReadError {
    fn from(value: LocalUnusable) -> Self {
        Self::Unusable(value)
    }
}

/// Recovery of one object to its target shards.
#[derive(Debug)]
pub(crate) struct RecOp {
    version: Eversion,
    size: u64,
    attrs: BTreeMap<Vec<u8>, Vec<u8>>,
    ri: ObjectRecoveryInfo,
    /// Target shards (possibly including ourselves) and whether they hold an older copy.
    targets: Vec<(PgShard, bool)>,
    next_stripe: u64,
    nstripes: u64,
    first: bool,
    state: RecState,
    /// Targets that asked while chunks were already out (backfill of an object also being recovered): a fresh op after this one.
    joiners: Vec<(PgShard, bool)>,
    /// Mode O omap pool, object with omap: its omap recovery (`None`: no omap to push).
    omap: Option<OmapRec>,
    /// A clay repair read failed for this object: whole-chunk reads from now on.
    no_repair: bool,
    /// Id of the chunk read this op waits for (`EcRd::id`, set when the read is registered): any other completion of the
    /// object is a leftover of a cancelled op.
    pub(crate) read: Option<u64>,
}

impl RecOp {
    /// The object_info used by this rebuild after its generation is bound.
    pub(crate) fn bound_info(&self) -> &replwire::ObjectInfo {
        &self.ri.oi
    }

    /// Exact version of a source shard in this rebuild's bound object generation.
    pub(crate) fn source_version(&self, shard: u32, optimized: bool) -> Eversion {
        debug_assert_eq!(self.version, self.ri.oi.version);
        source_version(self.bound_info(), shard, optimized)
    }
}

/// Outcome of [`Pg::ec_backfill_punch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Punch {
    /// The punch-only push is out (tracked like a one-chunk push).
    Sent,
    /// No push needed (a zero-size shard).
    Nothing,
    /// Not applicable: the full push.
    Full,
}

/// Recovery bookkeeping of the EC primary.
#[derive(Debug, Default)]
pub(crate) struct EcRecov {
    pub(crate) ops: BTreeMap<Hobject, RecOp>,
    /// Objects whose last attempt failed (sources gone, version not there yet): retried at the given time.
    failed: BTreeMap<Hobject, Mono>,
}

impl EcRecov {
    /// Version recovery needs of `soid` (`None`: no recovery op of it).
    pub(crate) fn need(&self, soid: &Hobject) -> Option<Eversion> {
        self.ops.get(soid).map(|o| o.version)
    }

    /// The op that owns this chunk read. A cancelled read cannot validate against or report damage for a later op.
    pub(crate) fn chunk(&self, soid: &Hobject, id: u64) -> Option<&RecOp> {
        self.ops.get(soid).filter(|o| o.read == Some(id))
    }

    /// Forget the work in flight (reservations released, backfill stopped); failed objects keep their retry time.
    pub(crate) fn cancel(&mut self) {
        self.ops.clear();
    }
}

/// Whole stripes one EC recovery read covers: the byte budget rounded UP to the stripe width, at least one
/// (classic `ECCommon.h` recovery read sizing, spec peering.md 13.4).
fn rec_stripes(budget: u64, stripe: u64) -> u64 {
    budget.div_ceil(stripe.max(1)).max(1)
}

impl Pg {
    /// The object's next version is being written right now: a client write of ours is queued or uncommitted
    /// ([`Pg::ec_write_in_flight`]), or a recovery apply here has not committed. Its commit runs recovery again on the
    /// version it writes (spec replication.md 6.6); a version check against the stored copy would race it.
    fn ec_version_in_flight(&self, soid: &Hobject) -> bool {
        self.ec_write_in_flight(soid) || self.applying.contains_key(soid)
    }

    /// Drive recovery of an EC PG: our own missing objects, then the peers'.
    pub(crate) fn ec_recovery_step(&mut self, store: &impl PgStoreOps) {
        if self.st != St::Primary(PSt::Active(ASt::Recovering)) || self.recovery_blocked() {
            return;
        }
        let peers: Vec<PgShard> = self
            .prim
            .acting_recovery_backfill
            .iter()
            .copied()
            .filter(|p| *p != self.me && !self.prim.backfill_targets.contains(p))
            .collect();
        let peers_done = peers
            .iter()
            .all(|p| self.prim.peer_missing.get(p).is_none_or(|m| m.is_empty()));
        if self.missing.is_empty()
            && peers_done
            && self.ep.recov.ops.is_empty()
            && self.rec.deletes.is_empty()
        {
            self.all_recovered();
            return;
        }
        let mut inflight = self.ep.recov.ops.len() + self.rec.deletes.len();
        let started_from = inflight;
        let max = self.rec_start_max(inflight);
        let any_unfound = self.may_be_unfound();
        // 1. our own missing objects
        let mine: Vec<(Eversion, Hobject, bool)> = if inflight >= max {
            // at the cap nothing starts: skip collecting and ordering the missing set
            self.rec.wants |= !self.missing.is_empty();
            Vec::new()
        } else {
            let mut mine: Vec<_> = self
                .missing
                .iter()
                .map(|(o, i)| (i.need, o.clone(), i.is_delete()))
                .collect();
            // stable sort of an oid-ordered list: ties stay in oid order
            mine.sort_by_cached_key(|(need, oid, _)| self.rec.order(*need, oid));
            mine
        };
        let mut dirty = false;
        // a start whose local reads wait for store loads ends the pass (adr 0756 step 8): the pass after the store wake
        // goes on from there, in the same order
        let mut waits = false;
        for (need, oid, is_delete) in mine {
            if inflight >= max {
                self.rec.wants = true;
                break;
            }
            if self.ep.recov.ops.contains_key(&oid)
                || self
                    .ep
                    .recov
                    .failed
                    .get(&oid)
                    .is_some_and(|t| *t > self.now)
            {
                continue;
            }
            if is_delete {
                self.txn.push(StoreOp::RemoveObject(oid.clone()));
                self.missing.got_delete(&oid, need);
                dirty = true;
                continue;
            }
            if any_unfound && self.obj_unfound(&oid, need) {
                continue; // waits for a source or mark_unfound_lost (lost.rs)
            }
            if self.ec_version_in_flight(&oid) {
                // the object's next version is being written here: its commit runs recovery again
                continue;
            }
            if self.clone_waits_for_head(&oid) {
                continue;
            }
            if !self.ec_recov_start(oid.clone(), need, vec![(self.me, false)], store) {
                waits = true;
                break;
            }
            inflight += 1;
            if self.ec_recov_later(&oid) {
                waits = true;
                break;
            }
        }
        if dirty {
            recompute_last_complete(&self.log, &mut self.info, &self.missing);
            self.info_dirty = true;
        }
        // 2. the peers' objects, grouped per object so one read serves every target
        let mut want: BTreeMap<Hobject, (Eversion, Vec<(PgShard, bool)>)> = BTreeMap::new();
        let max_objects = self.cfg.max_push_objects.max(1);
        for p in peers.iter().filter(|_| !waits) {
            let Some(pm) = self.prim.peer_missing.get(p) else {
                continue;
            };
            if inflight >= max {
                // at the cap nothing starts: skip collecting and ordering the peer's missing set
                // (no clones); the probe stops at the first entry neither in flight nor cooling down
                self.rec.wants |= pm.iter().any(|(o, _)| {
                    !self.ep.recov.ops.contains_key(o)
                        && self.ep.recov.failed.get(o).is_none_or(|t| *t <= self.now)
                });
                continue;
            }
            let items: Vec<(Eversion, Hobject, Eversion, bool)> = pm
                .iter()
                .map(|(o, i)| (i.need, o.clone(), i.have, i.is_delete()))
                .collect();
            let mut deletes: Vec<(Hobject, Eversion)> = Vec::new();
            for (need, oid, have, is_delete) in items {
                // A recovery delete must follow every in-flight rebuild of this object.
                if self.ep.recov.ops.contains_key(&oid)
                    || self.rec.deletes.contains(&(oid.clone(), *p))
                {
                    continue;
                }
                if is_delete {
                    if inflight >= max {
                        self.rec.wants = true;
                        continue;
                    }
                    self.rec.deletes.insert((oid.clone(), *p));
                    deletes.push((oid, need));
                    inflight += 1;
                    if deletes.len() >= max_objects {
                        self.flush_recovery_deletes(*p, &mut deletes);
                    }
                    continue;
                }
                if self.missing.contains(&oid)
                    || self.ec_version_in_flight(&oid)
                    || self
                        .ep
                        .recov
                        .failed
                        .get(&oid)
                        .is_some_and(|t| *t > self.now)
                {
                    // Recover our copy first, wait for a local commit (spec replication.md 6.6), or let the retry cool down.
                    continue;
                }
                let e = want.entry(oid).or_insert((need, Vec::new()));
                if e.0 == need {
                    e.1.push((*p, have != Eversion::default()));
                }
            }
            self.flush_recovery_deletes(*p, &mut deletes);
        }
        let mut want: Vec<_> = want
            .into_iter()
            .filter(|(oid, (need, _))| !any_unfound || !self.obj_unfound(oid, *need))
            .collect();
        // stable sort of an oid-ordered list: ties stay in oid order
        want.sort_by_cached_key(|(oid, (need, _))| self.rec.order(*need, oid));
        for (oid, (need, targets)) in want {
            if inflight >= max {
                self.rec.wants = true;
                break;
            }
            if self.clone_waits_for_head(&oid) {
                continue;
            }
            if !self.ec_recov_start(oid.clone(), need, targets, store) {
                break;
            }
            inflight += 1;
            if self.ec_recov_later(&oid) {
                break;
            }
        }
        self.rec_started(inflight - started_from);
        self.maybe_unfound_recovery();
    }

    /// Recovery needs a backfill target's object: same machinery, called by the backfill driver. `false`: the local
    /// reads of the start wait for store loads (nothing started, [`Pg::ec_recov_start`]).
    pub(crate) fn ec_backfill_push(
        &mut self,
        target: PgShard,
        oid: Hobject,
        need: Eversion,
        exists: bool,
        store: &impl PgStoreOps,
    ) -> bool {
        if let Some(op) = self.ep.recov.ops.get_mut(&oid) {
            let known = op
                .targets
                .iter()
                .chain(op.joiners.iter())
                .any(|(p, _)| *p == target);
            if !known {
                if op.first {
                    op.targets.push((target, exists));
                } else {
                    op.joiners.push((target, exists));
                }
            }
            return true;
        }
        self.ec_recov_start(oid, need, vec![(target, exists)], store)
    }

    /// The backfill target `p` takes punch-only pushes: optimized EC pool and an OSD advertising the EC link feature
    /// (adr 0777-ec-dedup-source-linking 6, am. 1). The guard keeps every OSD of a PG with links on that feature; the
    /// test here keeps the wire rule local.
    pub(crate) fn ec_punch_peer(&self, p: PgShard) -> bool {
        let mask = messages::FEATUREMASK_OSD_DEDUP_ECLINK;
        self.pool
            .ec
            .as_ref()
            .is_some_and(|e| e.supported && e.optimized)
            && self.map.osd_features(p.osd) & mask == mask
    }

    /// Backfill of a link that `target` holds at `v` (its digest; adr 0777-ec-dedup-source-linking 6, am. 1): one push
    /// without data, attrs or omap whose attrset is only [`denc::dedup::LINK_PUNCH_PUSH`] = our link attr. The target
    /// applies it only when its copy is at `v` and holds that link (else it refuses, drops its copy and the backfill
    /// restarts with a full push). [`Punch::Full`]: our copy changed or another push of the object runs.
    pub(crate) fn ec_backfill_punch(
        &mut self,
        target: PgShard,
        oid: &Hobject,
        v: Eversion,
        store: &impl PgStoreOps,
    ) -> Punch {
        let Some(e) = self
            .pool
            .ec
            .as_ref()
            .filter(|e| e.supported && e.optimized)
            .cloned()
        else {
            return Punch::Full;
        };
        if !self.ec_punch_peer(target)
            || crate::snaps::is_clone(oid)
            || self.missing.contains(oid)
            || self.ep.recov.ops.contains_key(oid)
        {
            return Punch::Full;
        }
        let Ok(attrs) = store.ec_getattrs(self.spg, oid) else {
            return Punch::Full;
        };
        let Some(oi) = crate::ecopt::attrs_oi(&attrs) else {
            return Punch::Full;
        };
        let Some(link) = attrs.get(LINK_ATTR) else {
            return Punch::Full;
        };
        if oi.version != v {
            return Punch::Full;
        }
        let sh = target.shard.0 as usize;
        let raw = e
            .chunk_mapping
            .iter()
            .position(|x| *x as usize == sh)
            .unwrap_or(sh) as u32;
        let lim = ec::geom::opt_shard_size(
            oi.size,
            u64::from(e.stripe_width),
            u64::from(e.chunk_size),
            e.k,
            raw,
        );
        if lim == 0 {
            // a zero-size shard holds neither data nor the link: at equal versions it is current
            return Punch::Nothing;
        }
        let push = PushOp {
            soid: oid.clone(),
            version: v,
            attrset: BTreeMap::from([(denc::dedup::LINK_PUNCH_PUSH.to_vec(), link.clone())]),
            recovery_info: ObjectRecoveryInfo {
                soid: oid.clone(),
                version: oi.version,
                size: oi.size,
                object_exist: true,
                ..Default::default()
            },
            after_progress: ObjectRecoveryProgress {
                first: false,
                data_complete: true,
                data_recovered_to: lim,
                omap_recovered_to: Vec::new(),
                omap_complete: true,
            },
            before_progress: ObjectRecoveryProgress {
                first: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let tid = self.send_ec_push(target, push);
        self.ep.recov.failed.remove(oid);
        self.ep.recov.ops.insert(
            oid.clone(),
            RecOp {
                version: oi.version,
                // nothing is read or recovered but the punch
                size: 0,
                attrs: BTreeMap::new(),
                ri: ObjectRecoveryInfo::default(),
                targets: vec![(target, true)],
                next_stripe: 0,
                nstripes: 0,
                first: false,
                state: RecState::Pushing(BTreeMap::from([(target, tid)])),
                joiners: Vec::new(),
                omap: None,
                no_repair: false,
                read: None,
            },
        );
        self.counters.backfill_pushes += 1;
        Punch::Sent
    }

    fn ec_recov_drop(&mut self, soid: &Hobject, backfill_reason: &'static str) {
        let op = self.ep.recov.ops.remove(soid);
        // Backfill waits for the push to finish before advancing its cursor. Restart it if the rebuild is dropped.
        if let Some(p) = op
            .iter()
            .flat_map(|o| o.targets.iter().chain(o.joiners.iter()))
            .map(|(p, _)| *p)
            .find(|p| self.bf.targets.contains_key(p))
        {
            self.backfill_stall(p, backfill_reason);
        }
    }

    fn ec_recov_fail(&mut self, soid: &Hobject, why: &str) {
        self.ec_recov_drop(soid, "backfill: EC rebuild of an object failed");
        let first = self
            .ep
            .recov
            .failed
            .insert(soid.clone(), self.now + RETRY)
            .is_none();
        self.error("ec recovery failed");
        if first {
            self.notes.push(format!(
                "pg {}: EC recovery of {} failed: {why} (retrying)",
                self.spg,
                String::from_utf8_lossy(&soid.oid)
            ));
        }
    }

    /// A holder was just recorded as missing for `soid` ([`Pg::ec_recov_shard_damaged`]), so the failed attempt is not
    /// a dead end: the next attempt has a different source and runs at once, without the per-object cooldown.
    fn ec_recov_fail_excluded(&mut self, soid: &Hobject, why: &str) {
        self.ec_recov_fail(soid, why);
        // the holder this attempt failed on is out of the source list: a cooldown (of this or an earlier failure)
        // would only hold back a step this failure made possible
        self.ep.recov.failed.remove(soid);
        self.rec.wants = true;
    }

    /// `p` is recorded as missing `soid` already: a failure on it excludes nothing new, and an immediate retry would
    /// pick the same holder again and repeat the same attempt. Such a failure keeps the cooldown.
    fn ec_recov_holder_marked(&self, p: PgShard, soid: &Hobject) -> bool {
        if p == self.me {
            self.missing.contains(soid)
        } else {
            self.prim
                .peer_missing
                .get(&p)
                .is_some_and(|m| m.contains(soid))
        }
    }

    /// A shard could not serve `soid` while recovery read it (unreadable data, attributes or omap, or a copy at a
    /// version the recovery cannot use, `why`): its copy is lost for this object although its own missing set never
    /// knew. Record the object as missing at `need` on that shard, the bookkeeping scrub repair uses
    /// ([`crate::scrubp`]): recovery then rebuilds the object there from the healthy shards instead of reading around
    /// the broken shard, which would let the PG go clean with a silently unreadable copy behind. An object whose every
    /// holder is recorded that way ends up unfound ([`crate::lost`]) instead of being retried forever.
    pub(crate) fn ec_recov_shard_damaged(
        &mut self,
        p: PgShard,
        soid: &Hobject,
        need: Eversion,
        why: &str,
    ) {
        if p == self.me {
            if self.missing.contains(soid) {
                return;
            }
            self.missing
                .add(soid.clone(), need, Eversion::default(), false);
            recompute_last_complete(&self.log, &mut self.info, &self.missing);
            self.info_dirty = true;
            self.error("ec recovery: own copy unusable");
            self.notes.push(format!(
                "pg {}: ERROR own copy of {} cannot serve recovery ({why}): marked missing, rebuilding it from the \
                 peers",
                self.spg,
                String::from_utf8_lossy(&soid.oid)
            ));
            self.flush(Pending::Plain);
            // the object may be damaged while the PG is clean (a repair that adds an item starts recovery, like
            // `local_damage`)
            self.kick_recovery(soid);
        } else {
            let pm = self
                .prim
                .peer_missing
                .entry(p)
                .or_insert_with(|| MissingSet::new(true));
            if pm.contains(soid) {
                return;
            }
            pm.add(soid.clone(), need, Eversion::default(), false);
            self.error("ec recovery: source copy unusable");
            self.notes.push(format!(
                "pg {}: ERROR copy of {} on osd.{}({}) cannot serve recovery ({why}): marked missing, rebuilding it \
                 from the healthy shards",
                self.spg,
                String::from_utf8_lossy(&soid.oid),
                p.osd,
                p.shard.0
            ));
        }
    }

    /// A source shard could not serve the attributes, object_info or omap of `soid`
    /// ([`Pg::ec_recov_shard_damaged`]): mark its copy missing and fail this attempt, so the retry asks another source
    /// instead of asking the same broken shard again and again.
    fn ec_recov_src_damaged(&mut self, soid: &Hobject, from: PgShard, why: &str) {
        let Some(need) = self.ep.recov.need(soid) else {
            return self.ec_recov_fail(soid, why);
        };
        if self.ec_recov_holder_marked(from, soid) {
            // recorded already: this failure excludes nothing, so it keeps the cooldown instead of re-asking the same
            // holder at once
            return self.ec_recov_fail(soid, why);
        }
        self.ec_recov_shard_damaged(from, soid, need, why);
        self.ec_recov_fail_excluded(soid, why);
    }

    /// Map change in the interval: attribute / omap reads whose source went down fail their object (retried from another
    /// source). A source that is up is waited for.
    pub(crate) fn ec_recov_src_check(&mut self, _store: &impl PgStoreOps) {
        let gone: Vec<Hobject> = self
            .ep
            .recov
            .ops
            .iter()
            .filter(|(_, o)| matches!(&o.state, RecState::NeedAttrs(src) | RecState::NeedOmap(src) if self.ec_src_gone(src)))
            .map(|(s, _)| s.clone())
            .collect();
        for s in gone {
            self.ec_recov_fail(&s, "attributes source went down");
        }
    }

    /// A new source appeared (a stray, spec missing-loc.md 4.3): failed objects are tried again at once.
    pub(crate) fn ec_recov_retry_now(&mut self, now: Mono) {
        for t in self.ep.recov.failed.values_mut() {
            *t = (*t).min(now);
        }
    }

    /// Earliest runnable retry (timer for `Pg::next_deadline`). Reservation and
    /// budget changes wake suspended work; a cooldown must not spin their wait, and an
    /// object whose next version is in flight is woken by that commit alone.
    pub(crate) fn ec_recov_next_retry(&self) -> Option<Mono> {
        if self.ep.recov.failed.is_empty()
            || self.st != St::Primary(PSt::Active(ASt::Recovering))
            || self.recovery_blocked()
        {
            return None;
        }
        // At the lease, an op completion or the lease grant (`rec.wants`) runs the PG again.
        // An idle PG gave its lease back (`OpsLease::sync`: cap 0, no wish yet): only the
        // cooldown wakes its recovery pass, which then asks for units.
        let inflight = self.rec_inflight();
        if (inflight >= self.rec.cap || self.rec.burst == 0) && (inflight > 0 || self.rec.wants) {
            return None;
        }
        let sleep_until = if self.recovery_sleep() > 0 {
            self.cfg
                .rec_sched
                .load(std::sync::atomic::Ordering::Relaxed)
        } else {
            0
        };
        let any_unfound = self.may_be_unfound();
        self.ep
            .recov
            .failed
            .iter()
            .filter_map(|(oid, at)| {
                // Reads, pushes and local apply completions own these wakes; so does a write of
                // ours that owns the object's next version (its commit runs recovery again): an
                // expired cooldown kept as the deadline would only wake a pass that skips the
                // object. Old cooldowns for removed/unfound objects cannot start recovery work.
                if self.ep.recov.ops.contains_key(oid) || self.ec_version_in_flight(oid) {
                    return None;
                }
                let missing = self.missing.get(oid).or_else(|| {
                    self.prim
                        .acting_recovery_backfill
                        .iter()
                        .filter(|p| **p != self.me && !self.prim.backfill_targets.contains(p))
                        .find_map(|p| self.prim.peer_missing.get(p).and_then(|m| m.get(oid)))
                })?;
                (!any_unfound || !self.obj_unfound(oid, missing.need)).then_some(*at)
            })
            .min()
            .map(|at| at.max(sleep_until))
    }

    /// Start the recovery of `soid` (`version`) to `targets`. `false`: nothing started — its local store reads wait for
    /// store loads (adr 0756 step 8, [`Pg::rd_run`]), or a write of ours owns the object's next version and its commit
    /// runs the caller again. The caller's pass stops; the object stays queued.
    fn ec_recov_start(
        &mut self,
        soid: Hobject,
        version: Eversion,
        targets: Vec<(PgShard, bool)>,
        store: &impl PgStoreOps,
    ) -> bool {
        if self.ecb().is_none() {
            return true;
        }
        // This attempt owns the wake from now on; a failure installs a fresh
        // cooldown. Keeping the expired timestamp would spin the due-PG timer.
        self.ep.recov.failed.remove(&soid);
        let mut op = RecOp {
            version,
            size: 0,
            attrs: BTreeMap::new(),
            ri: ObjectRecoveryInfo::default(),
            targets,
            next_stripe: 0,
            nstripes: 0,
            first: true,
            state: RecState::Reading,
            joiners: Vec::new(),
            omap: None,
            no_repair: false,
            read: None,
        };
        if !self.missing.contains(&soid) {
            // our shard is current: attrs, object_info and recovery info are local
            let Ok(local) =
                self.rd_run(store, &soid, |pg| pg.ec_recov_local(&soid, version, store))
            else {
                return false;
            };
            let (attrs, ri) = match local {
                Ok(l) => l,
                Err(LocalReadError::VersionMismatch(local)) => {
                    let current = self.log.existing_version(&soid);
                    let required = current.map_or(version, |v| v.max(version));
                    let why = format!(
                        "local version {local:?} differs from needed {version:?}; authoritative log {current:?}",
                    );
                    if local < required {
                        if self.ec_version_in_flight(&soid) {
                            return false;
                        }
                        // An older source cannot serve this generation; mark it missing.
                        self.ec_recov_shard_damaged(self.me, &soid, required, &why);
                        self.ec_recov_fail_excluded(&soid, &why);
                    } else {
                        // A newer but unproven generation is not automatically damaged.
                        self.ec_recov_fail(&soid, &why);
                    }
                    return true;
                }
                Err(LocalReadError::Unusable(u)) => {
                    if u.damaged && !self.ec_recov_holder_marked(self.me, &soid) {
                        // our own copy is marked missing: the next attempt rebuilds it from the peers, at once
                        self.ec_recov_shard_damaged(self.me, &soid, version, u.why);
                        self.ec_recov_fail_excluded(&soid, u.why);
                    } else {
                        self.ec_recov_fail(&soid, u.why);
                    }
                    return true;
                }
            };
            // `oi.version >= version`: a newer copy serves the recovery; a peer whose need is behind gets the current
            // version, as a replicated push sends it (replication.md 6.2)
            let oi = &ri.oi;
            op.version = oi.version;
            op.size = oi.size;
            op.attrs = attrs;
            op.nstripes = oi.size.div_ceil(self.ecb().map_or(1, |b| b.s));
            op.omap = (self.ec_omap_ok() && oi.flags & replwire::oi::flag::OMAP != 0)
                .then(OmapRec::default);
            op.ri = ri;
            self.ep.recov.ops.insert(soid.clone(), op);
            self.ec_recov_chunk(&soid, store);
        } else {
            // a clone travels with its head's SnapSet: every receiver derives the clone's snap mapper entry from it, and
            // the source shard's clone attributes hold none. Our head is recovered first (see `ec_recovery_step`) and its
            // SnapSet keeps the clone's entry until a snap trim (only in a clean PG): read here, in the pass (form R)
            if crate::snaps::is_clone(&soid) {
                let head = crate::recovery::head_of(&soid);
                match self.rd_run(store, &soid, |pg| {
                    store.recovery_info_checked(pg.spg, &head)
                }) {
                    Ok(Ok(h)) => op.ri.ss = h.ss,
                    Ok(Err(_)) => {
                        self.ec_recov_fail(&soid, "head SnapSet of the clone unreadable");
                        return true;
                    }
                    Err(_) => return false,
                }
            }
            // we miss it: ask one source shard for the attributes first
            let (avail, src) = self.ec_sources(&soid, SourceGeneration::Discover(version));
            // attrs (and the omap of an omap pool) come from a primary-capable shard: a nonprimary shard holds no omap and
            // its object_info lags behind writes that did not touch it (shard_versions). Without FLAG_OMAP (a tentacle
            // cluster) a lagging nonprimary source failed the version check forever (object stuck unfound).
            let omap = self.ec_omap_ok();
            let np = |s: u32| self.pool.ec.as_ref().is_some_and(|e| e.is_nonprimary(s));
            let Some((sh, osd)) = avail.into_iter().filter(|s| !np(*s)).find_map(|sh| {
                let osd = src
                    .get(&sh)
                    .copied()
                    .or_else(|| self.ec_osd_holding(&soid, sh))?;
                let holder = PgShard {
                    osd,
                    shard: ShardId(sh as i8),
                };
                (holder != self.me).then_some((sh, osd))
            }) else {
                self.ec_recov_fail(&soid, "no source shard");
                return true;
            };
            self.write_tid += 1;
            let tid = self.write_tid;
            let mut sr = ECSubRead {
                from: self.me,
                tid,
                ..Default::default()
            };
            sr.attrs_to_read.insert(soid.clone());
            if omap {
                // the shard answers "complete" at once for an object whose object_info has no omap
                sr.omap_headers_to_read.insert(soid.clone());
                sr.omap_read_from
                    .insert(soid.clone(), (Vec::new(), self.cfg.recovery_max_chunk));
            }
            let m = MOSDECSubOpRead {
                pgid: SpgT {
                    pgid: self.spg.pgid,
                    shard: ShardId(sh as i8),
                },
                map_epoch: self.map.epoch(),
                op: sr,
                min_epoch: self.last_peering_reset,
                trace: [0; 3],
                cost: 1000,
            };
            // recovery sub-reads carry the recovery message priority: a classic mclock shard schedules a read at or
            // below the forced class as background work, anything above as immediate (spec replication.md 6.1)
            let prio = self.recovery_message_priority();
            self.send_prio(osd, Body::Ec(ecwire::EcMsg::from(m)), tid, prio);
            let src = Asked {
                tid,
                osd,
                shard: ShardId(sh as i8),
                epoch: self.map.epoch(),
            };
            op.state = RecState::NeedAttrs(src);
            self.ep.recov.ops.insert(soid, op);
        }
        true
    }

    /// The attributes must agree with the retained object generation and cover the target need.
    /// With trimmed history, the target need and the source's actual version bind the rebuild.
    fn ec_recov_version_ok(&self, soid: &Hobject, need: Eversion, have: Eversion) -> bool {
        have >= need
            && match self.log.window_version(soid) {
                Some(Some(current)) => have == current,
                Some(None) => false,
                None => have == need || need == crate::damage::NEED_ANY || have <= self.log.tail(),
            }
    }

    /// The local reads of a recovery whose source is our own current shard ([`Pg::ec_recov_start`], one form R run):
    /// attributes, object_info and recovery info. A trimmed-history need may use
    /// NEED_ANY; its source's actual version becomes the exact rebuild generation.
    fn ec_recov_local(
        &self,
        soid: &Hobject,
        version: Eversion,
        store: &impl PgStoreOps,
    ) -> Result<LocalCopy, LocalReadError> {
        let attrs = store
            .ec_getattrs(self.spg, soid)
            .map_err(|_| LocalUnusable {
                damaged: true,
                why: "local attributes unreadable",
            })?;
        let oi = crate::ecopt::attrs_oi(&attrs).ok_or(LocalUnusable {
            damaged: true,
            why: "local object_info unreadable",
        })?;
        if !self.ec_recov_version_ok(soid, version, oi.version) {
            return Err(LocalReadError::VersionMismatch(oi.version));
        }
        // Reuse the head's attrs. A clone needs its head's SnapSet, read under the same recovery session.
        let bad_info = || LocalUnusable {
            damaged: false,
            why: "local recovery info unreadable",
        };
        let ss = if crate::snaps::is_clone(soid) {
            store
                .recovery_info_checked(self.spg, soid)
                .map_err(|_| bad_info())?
                .ss
        } else {
            attrs
                .get(b"snapset".as_slice())
                .map(|b| denc::from_slice::<replwire::SnapSet>(b))
                .transpose()
                .map_err(|_| bad_info())?
                .unwrap_or_default()
        };
        let ri = ObjectRecoveryInfo {
            soid: soid.clone(),
            version: oi.version,
            size: oi.size,
            copy_subset: BTreeMap::from([(0, oi.size)]),
            object_exist: true,
            oi,
            ss,
            ..Default::default()
        };
        Ok((attrs, ri))
    }

    /// Start again the push rounds whose local store reads waited for store loads ([`RecState::Later`]), in object order,
    /// up to the first that waits again (every event of an active primary, like the replicated push continuations).
    pub(crate) fn ec_recov_resume(&mut self, store: &impl PgStoreOps) {
        let later: Vec<Hobject> = self
            .ep
            .recov
            .ops
            .iter()
            .filter(|(_, o)| o.state == RecState::Later)
            .map(|(s, _)| s.clone())
            .collect();
        for soid in later {
            self.ec_recov_chunk(&soid, store);
            if self.ec_recov_later(&soid) {
                return;
            }
        }
    }

    /// The recovery of `soid` waits for its round's local store reads ([`RecState::Later`]).
    fn ec_recov_later(&self, soid: &Hobject) -> bool {
        self.ep
            .recov
            .ops
            .get(soid)
            .is_some_and(|o| o.state == RecState::Later)
    }

    /// Attributes of the source arrived (we miss the object): size, object_info, then the first chunk.
    pub(crate) fn ec_recov_attrs(
        &mut self,
        from: i32,
        tid: u64,
        m: MOSDECSubOpReadReply,
        store: &impl PgStoreOps,
    ) -> bool {
        let Some((soid, asked)) = self.ep.recov.ops.iter().find_map(|(s, o)| match &o.state {
            RecState::NeedAttrs(a) | RecState::NeedOmap(a) if a.tid == tid && a.osd == from => {
                Some((s.clone(), *a))
            }
            _ => None,
        }) else {
            return false;
        };
        if m.op.from
            != (PgShard {
                osd: from,
                shard: asked.shard,
            })
        {
            // the reply is stamped with a shard (or an OSD) we did not ask: never take its bytes as that shard's answer
            // and never mark the healthy asked shard missing because of it
            self.error("ec recovery: reply from an unasked shard, ignored");
            self.notes.push(format!(
                "pg {}: WARNING EC recovery reply for {}: from osd.{}({}), asked osd.{}({}): ignored",
                self.spg,
                String::from_utf8_lossy(&soid.oid),
                m.op.from.osd,
                m.op.from.shard.0,
                asked.osd,
                asked.shard.0
            ));
            return true;
        }
        let src_from = PgShard {
            osd: from,
            shard: asked.shard,
        };
        if self
            .ep
            .recov
            .ops
            .get(&soid)
            .is_some_and(|o| matches!(o.state, RecState::NeedOmap(_)))
        {
            self.ec_recov_omap_page(&soid, &m, store);
            return true;
        }
        let Some(a) = m.op.attrs_read.get(&soid) else {
            self.ec_recov_src_damaged(&soid, src_from, "source attributes unreadable");
            return true;
        };
        let attrs: BTreeMap<Vec<u8>, Vec<u8>> =
            a.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let Some(oi) = crate::ecopt::attrs_oi(&attrs) else {
            self.ec_recov_src_damaged(&soid, src_from, "source object_info unreadable");
            return true;
        };
        // A copy behind the authoritative generation cannot serve recovery. Exclude the source
        // so recovery can use another holder or account for the object as unfound.
        let need = self.ep.recov.ops.get(&soid).map(|o| o.version);
        if let Some(need) = need
            && !self.ec_recov_version_ok(&soid, need, oi.version)
        {
            let why = format!(
                "source shard {} is at version {:?}, need {need:?}",
                src_from.shard.0, oi.version
            );
            let required = self
                .log
                .existing_version(&soid)
                .map_or(need, |v| v.max(need));
            if oi.version >= required {
                self.ec_recov_fail(&soid, &why);
                return true;
            }
            if self.ec_version_in_flight(&soid) {
                // a write of this object owns its next version: its commit runs recovery again, with the source at
                // that version
                self.ec_recov_fail(&soid, &why);
                return true;
            }
            self.ec_recov_src_damaged(&soid, src_from, &why);
            return true;
        }
        let s = self.ecb().map_or(1, |b| b.s);
        // the omap comes from the same primary-capable instance, page by page with the push rounds
        let omap =
            (self.ec_omap_ok() && oi.flags & replwire::oi::flag::OMAP != 0).then(|| OmapRec {
                src: Some(OmapSrc {
                    from: src_from,
                    header: Vec::new(),
                    buf: BTreeMap::new(),
                    cursor: None,
                    done: false,
                }),
                ..Default::default()
            });
        if let Some(op) = self.ep.recov.ops.get_mut(&soid) {
            // a clone's head SnapSet, read when the op started (`ec_recov_start`)
            let ss = std::mem::take(&mut op.ri.ss);
            let mut ri = ObjectRecoveryInfo {
                soid: soid.clone(),
                version: oi.version,
                size: oi.size,
                copy_subset: BTreeMap::from([(0, oi.size)]),
                object_exist: false,
                ss,
                ..Default::default()
            };
            ri.oi = oi.clone();
            op.version = oi.version;
            op.size = oi.size;
            op.attrs = attrs;
            op.ri = ri;
            op.nstripes = oi.size.div_ceil(s);
            op.omap = omap;
            op.state = RecState::Reading;
        }
        self.ec_recov_omap_page(&soid, &m, store);
        true
    }

    /// Mode O, we miss the object: a page of the source shard's omap arrived (the first reply also carries the
    /// attributes and the header); the round that waited for it goes on.
    fn ec_recov_omap_page(
        &mut self,
        soid: &Hobject,
        m: &MOSDECSubOpReadReply,
        store: &impl PgStoreOps,
    ) {
        let Some(src_from) = self.ep.recov.ops.get(soid).map(|o| {
            o.omap
                .as_ref()
                .and_then(|om| om.src.as_ref())
                .map(|s| s.from)
        }) else {
            return; // the op is gone (cancelled)
        };
        if m.op.errors.contains_key(soid) {
            // the source shard's omap errored: its copy is damaged, rebuild it there
            return match src_from {
                Some(from) => self.ec_recov_src_damaged(soid, from, "source omap unreadable"),
                None => self.ec_recov_fail(soid, "source omap unreadable"),
            };
        }
        let Some(op) = self.ep.recov.ops.get_mut(soid) else {
            return;
        };
        op.state = RecState::Reading;
        let Some(src) = op.omap.as_mut().and_then(|o| o.src.as_mut()) else {
            return self.ec_recov_chunk(soid, store);
        };
        if let Some(h) = m.op.omap_headers_read.get(soid) {
            src.header = h.clone();
        }
        let page = m.op.omap_entries_read.get(soid);
        src.done = m.op.omaps_complete.get(soid).copied().unwrap_or(false);
        match page.and_then(|e| e.last_key_value()) {
            // a page that is not the last must move the cursor to a key the next request can start after
            Some((k, _))
                if !src.done && (k.is_empty() || src.cursor.as_ref().is_some_and(|c| k <= c)) =>
            {
                return match src_from {
                    // a page that cannot be continued is no usable answer: that shard's copy is damaged
                    Some(from) => {
                        self.ec_recov_src_damaged(soid, from, "source omap pages without progress")
                    }
                    None => self.ec_recov_fail(soid, "source omap pages without progress"),
                };
            }
            Some((k, _)) => src.cursor = Some(k.clone()),
            None if !src.done => {
                return match src_from {
                    Some(from) => {
                        self.ec_recov_src_damaged(soid, from, "source omap pages without progress")
                    }
                    None => self.ec_recov_fail(soid, "source omap pages without progress"),
                };
            }
            None => {}
        }
        if let Some(e) = page {
            src.buf
                .extend(e.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        self.ec_recov_chunk(soid, store);
    }

    /// Ask the omap source for its page after `cursor` (`None`: from the first key); the round waits in `NeedOmap`.
    fn ec_recov_omap_fetch(&mut self, soid: &Hobject, from: PgShard, cursor: Option<Vec<u8>>) {
        if !self.map.is_up(from.osd) {
            return self.ec_recov_fail(soid, "omap source gone");
        }
        self.write_tid += 1;
        let tid = self.write_tid;
        let mut sr = ECSubRead {
            from: self.me,
            tid,
            ..Default::default()
        };
        sr.omap_read_from.insert(
            soid.clone(),
            (cursor.unwrap_or_default(), self.cfg.recovery_max_chunk),
        );
        let msg = MOSDECSubOpRead {
            pgid: SpgT {
                pgid: self.spg.pgid,
                shard: from.shard,
            },
            map_epoch: self.map.epoch(),
            op: sr,
            min_epoch: self.last_peering_reset,
            trace: [0; 3],
            cost: 1000,
        };
        let prio = self.recovery_message_priority();
        self.send_prio(from.osd, Body::Ec(ecwire::EcMsg::from(msg)), tid, prio);
        if let Some(op) = self.ep.recov.ops.get_mut(soid) {
            op.state = RecState::NeedOmap(Asked {
                tid,
                osd: from.osd,
                shard: from.shard,
                epoch: self.map.epoch(),
            });
        }
    }

    /// Mode O: build the omap batch of the next push round (spec ec-optimized.md 10.1) unless it is built or the omap
    /// is done. Entries after the last pushed key of the source (our shard's store, or the fetched pages of a source
    /// shard) under the net effect of the object's pending EC_OMAP records (`ecomap::Overlay`; applying a record twice
    /// is harmless, so the whole log history since the object was last created is used), at most
    /// `recovery_max_omap_entries` and about `budget` bytes, at least one entry. `Ok(false)`: a source page was
    /// requested first (or the source is gone and the object failed).
    fn ec_recov_omap_prepare(
        &mut self,
        soid: &Hobject,
        budget: u64,
        store: &impl PgStoreOps,
    ) -> Result<bool, LocalUnusable> {
        let wanted = self
            .ep
            .recov
            .ops
            .get(soid)
            .and_then(|o| o.omap.as_ref())
            .is_some_and(|o| !o.done && o.batch.is_none());
        if !wanted {
            return Ok(true);
        }
        let recs = crate::ecomap::pending(self.log.entries(), soid).ok_or(LocalUnusable {
            // our own log, not the shard's copy: a rebuild does not cure it
            damaged: false,
            why: "omap records unreadable",
        })?;
        let ov = crate::ecomap::Overlay::of(&recs);
        let (spg, max) = (self.spg, self.cfg.recovery_max_omap_entries.max(1));
        let max_bytes = usize::try_from(budget).unwrap_or(usize::MAX);
        let Some(op) = self.ep.recov.ops.get_mut(soid) else {
            return Ok(true);
        };
        let first = op.first;
        let Some(om) = op.omap.as_mut() else {
            return Ok(true);
        };
        let fetch = loop {
            if let Some(src) = &om.src
                && src.buf.is_empty()
                && !src.done
            {
                break Some((src.from, src.cursor.clone()));
            }
            let (mut rows, mut more) = match &om.src {
                Some(src) => ov.range(
                    |after, n| {
                        let lo =
                            after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
                        let mut it = src.buf.range::<[u8], _>((lo, std::ops::Bound::Unbounded));
                        let v: Vec<_> = it
                            .by_ref()
                            .take(n)
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect();
                        Ok((v, it.next().is_some()))
                    },
                    om.after.as_deref(),
                    b"",
                    max,
                    max_bytes,
                ),
                None => ov.range(
                    |after, n| match store.ec_omap_read(spg, soid, after, budget, n) {
                        Ok((v, done)) => Ok((v, !done)),
                        Err(-2) => Ok((Vec::new(), false)),
                        Err(e) => Err(e),
                    },
                    om.after.as_deref(),
                    b"",
                    max,
                    max_bytes,
                ),
            }
            .map_err(|_| LocalUnusable {
                damaged: true,
                why: "omap unreadable",
            })?;
            if let Some(src) = om.src.as_mut().filter(|s| !s.done) {
                // only the fetched range is known: entries past its last key wait for the next page
                let keep =
                    rows.partition_point(|(k, _)| src.cursor.as_ref().is_some_and(|c| k <= c));
                if keep == 0 {
                    // nothing of the fetched range survives the pending records
                    om.after.clone_from(&src.cursor);
                    src.buf.clear();
                    continue;
                }
                rows.truncate(keep);
                more = true;
            }
            let header = if !first {
                None
            } else if let Some(src) = &om.src {
                Some(ov.header(src.header.clone()))
            } else if ov.cleared() {
                Some(ov.header(Vec::new()))
            } else {
                match store.ec_omap_header(spg, soid) {
                    Ok(h) => Some(ov.header(h)),
                    Err(-2) => Some(ov.header(Vec::new())),
                    Err(_) => {
                        return Err(LocalUnusable {
                            damaged: true,
                            why: "local omap header unreadable",
                        });
                    }
                }
            };
            let after = rows
                .last()
                .map(|(k, _)| k.clone())
                .or_else(|| om.after.clone());
            om.batch = Some(OmapBatch {
                header,
                entries: rows.into_iter().collect(),
                after,
                done: !more,
            });
            break None;
        };
        if let Some((from, cursor)) = fetch {
            self.ec_recov_omap_fetch(soid, from, cursor);
            return Ok(false);
        }
        Ok(true)
    }

    /// Start the next push round: its omap batch (mode O), then the read of its chunk of whole stripes; a round past the
    /// data (a 0-byte object, or omap left after the last stripe) pushes no data.
    fn ec_recov_chunk(&mut self, soid: &Hobject, store: &impl PgStoreOps) {
        let Some(be) = self.ecb().cloned() else {
            return;
        };
        let Some(op) = self.ep.recov.ops.get(soid) else {
            return;
        };
        let per = rec_stripes(self.cfg.recovery_max_chunk, be.s);
        let s0 = op.next_stripe;
        let s1 = (s0 + per).min(op.nstripes);
        // one recovery chunk per round, data first, the rest for omap (at least one entry)
        let data = ((s1 - s0) * be.s).min(op.size.saturating_sub(s0 * be.s));
        let budget = self.cfg.recovery_max_chunk.saturating_sub(data);
        // our shard's omap reads are one form R run (adr 0756 step 8): refused, the round starts again after the wake
        match self.rd_run(store, soid, |pg| {
            pg.ec_recov_omap_prepare(soid, budget, store)
        }) {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => return,
            Ok(Err(u)) => {
                if u.damaged
                    && let Some(need) = self.ep.recov.need(soid)
                    && !self.ec_recov_holder_marked(self.me, soid)
                {
                    // our own shard's omap is unreadable: mark it missing, the next attempt rebuilds it from the peers
                    self.ec_recov_shard_damaged(self.me, soid, need, u.why);
                    return self.ec_recov_fail_excluded(soid, u.why);
                }
                return self.ec_recov_fail(soid, u.why);
            }
            Err(_) => {
                if let Some(op) = self.ep.recov.ops.get_mut(soid) {
                    op.state = RecState::Later;
                }
                return;
            }
        }
        let Some(op) = self.ep.recov.ops.get_mut(soid) else {
            return;
        };
        if s0 >= op.nstripes {
            return self.ec_recov_push(soid.clone(), Vec::new(), store);
        }
        if self.pool.ec.as_ref().is_some_and(|e| e.optimized) && op.attrs.contains_key(LINK_ATTR) {
            // a link (adr 0777-ec-dedup-source-linking 6): nothing is read or decoded, every target gets its shard as one
            // hole in a single push
            let n = op.nstripes - op.next_stripe;
            return self.ec_recov_push_bufs(soid.clone(), vec![Vec::new(); be.n()], n, store);
        }
        op.state = RecState::Reading;
        // clay, one lost shard: sub-chunk repair reads (fewer bytes than decoding whole chunks)
        if be.sub_chunks() > 1 && !op.no_repair && op.targets.len() == 1 {
            let lost = op.targets[0].0.shard.0 as u32;
            if self.ec_repair_begin(soid, (s0, s1), lost, store) {
                return;
            }
        }
        let raw: Vec<usize> = (0..be.k).collect();
        if self
            .ec_read_begin(
                Purpose::Recov,
                None,
                soid.clone(),
                (s0 * be.s, s1 * be.s),
                raw,
                store,
            )
            .is_err()
        {
            let why = format!(
                "not enough shards to decode (usable members {:?}, missing on {:?}, backfill {:?}, up {:?})",
                self.ec_avail(soid),
                self.prim
                    .peer_missing
                    .iter()
                    .filter(|(_, m)| m.contains(soid))
                    .map(|(p, _)| p.osd)
                    .collect::<Vec<_>>(),
                self.prim
                    .backfill_targets
                    .iter()
                    .map(|p| p.osd)
                    .collect::<Vec<_>>(),
                self.acting
            );
            self.ec_recov_fail(soid, &why);
        }
    }

    /// Is read `id` the one the recovery op of `soid` waits for? A read is tied to its op by id: one that `cancel_inflight`
    /// left running (deferred / preempted recovery) can finish after a new op of the same object started, even over the
    /// same stripes (the object may have changed meanwhile), and must not be taken for that op's chunk. Consumes the id.
    fn ec_recov_reads(&mut self, soid: &Hobject, id: u64) -> bool {
        let ok = match self.ep.recov.ops.get_mut(soid) {
            Some(o) if o.state == RecState::Reading && o.read == Some(id) => {
                o.read = None;
                true
            }
            _ => false,
        };
        if !ok {
            self.discard("ec recovery read of a cancelled op");
        }
        ok
    }

    /// The chunk read `id` finished (`Purpose::Recov`).
    pub(crate) fn ec_recov_read_done(
        &mut self,
        soid: Hobject,
        id: u64,
        r: Result<Vec<u8>, i32>,
        store: &impl PgStoreOps,
    ) {
        if !self.ec_recov_reads(&soid, id) {
            return;
        }
        match r {
            Ok(logical) => self.ec_recov_push(soid, logical, store),
            Err(_) => self.ec_recov_fail(&soid, "decode read failed"),
        }
    }

    /// Re-encode `logical` (whole stripes of the current chunk) and deliver one chunk to every target.
    fn ec_recov_push(&mut self, soid: Hobject, logical: Vec<u8>, store: &impl PgStoreOps) {
        let Some(be) = self.ecb().cloned() else {
            return;
        };
        let bufs = if logical.is_empty() {
            vec![Vec::new(); be.n()]
        } else {
            be.encode_stripes(&logical)
        };
        let nstr = (logical.len() as u64) / be.s;
        self.ec_recov_push_bufs(soid, bufs, nstr, store);
    }

    /// A clay repair read finished: the lost shard's chunks of the current span (`Err`: whole-chunk reads next).
    pub(crate) fn ec_recov_repair_done(
        &mut self,
        soid: Hobject,
        lost: u32,
        id: u64,
        r: Result<Vec<u8>, i32>,
        store: &impl PgStoreOps,
    ) {
        if !self.ec_recov_reads(&soid, id) {
            return;
        }
        let Some(be) = self.ecb().cloned() else {
            return;
        };
        match r {
            Ok(chunks) => {
                let mut bufs = vec![Vec::new(); be.n()];
                let nstr = chunks.len() as u64 / be.c;
                bufs[lost as usize] = chunks;
                self.ec_recov_push_bufs(soid, bufs, nstr, store);
            }
            Err(_) => {
                if let Some(op) = self.ep.recov.ops.get_mut(&soid) {
                    op.no_repair = true;
                }
                self.ec_recov_chunk(&soid, store);
            }
        }
    }

    /// Deliver `nstr` stripes of per-shard chunk bytes to every target.
    fn ec_recov_push_bufs(
        &mut self,
        soid: Hobject,
        bufs: Vec<Vec<u8>>,
        nstr: u64,
        store: &impl PgStoreOps,
    ) {
        let Some(be) = self.ecb().cloned() else {
            return;
        };
        let Some(op) = self.ep.recov.ops.get_mut(&soid) else {
            return;
        };
        // A log-only write can advance an async target's need while the rebuild reads the previous generation.
        // The preceding round, if any, is already acked. Drop this attempt so recovery can plan from the new need.
        if self.missing.get(&soid).is_some_and(|i| i.need > op.version)
            || op.targets.iter().any(|(p, _)| {
                self.prim
                    .peer_missing
                    .get(p)
                    .and_then(|m| m.get(&soid))
                    .is_some_and(|i| i.need > op.version)
            })
        {
            self.ec_recov_drop(&soid, "backfill: EC rebuild superseded by a newer version");
            self.rec.wants = true;
            return;
        }
        // one buffer per shard, shared by every target holding that shard id (moving a `Vec` into `Bytes` does not copy;
        // a per-target truncation below is a slice of it)
        let bufs: Vec<bytes::Bytes> = bufs.into_iter().map(bytes::Bytes::from).collect();
        let (s0, s1) = (op.next_stripe, op.next_stripe + nstr);
        let (omap_before, omap_was_done) = op.omap.as_ref().map_or((Vec::new(), true), |o| {
            (o.after.clone().unwrap_or_default(), o.done)
        });
        // commit the round's omap batch: the cursor moves past it, the source keeps only what follows
        let batch = op.omap.as_mut().and_then(|o| {
            let b = o.batch.take()?;
            o.after.clone_from(&b.after);
            o.done = b.done;
            o.keys += b.entries.len() as u64;
            if let (Some(src), Some(a)) = (o.src.as_mut(), &b.after) {
                src.buf.retain(|k, _| k > a);
            }
            Some(b)
        });
        let (omap_after, omap_done, omap_keys) =
            op.omap.as_ref().map_or((Vec::new(), true, 0), |o| {
                (o.after.clone().unwrap_or_default(), o.done, o.keys)
            });
        let before = ObjectRecoveryProgress {
            first: op.first,
            data_complete: !op.first && s0 >= op.nstripes,
            data_recovered_to: (s0 * be.s).min(op.size),
            omap_recovered_to: omap_before,
            omap_complete: omap_was_done,
        };
        let after = ObjectRecoveryProgress {
            first: false,
            data_complete: s1 >= op.nstripes,
            data_recovered_to: (s1 * be.s).min(op.size),
            omap_recovered_to: omap_after,
            omap_complete: omap_done,
        };
        let op_size = op.size;
        let attrs_all = op.attrs.clone();
        let first = op.first;
        let attrs = if first {
            op.attrs.clone()
        } else {
            BTreeMap::new()
        };
        let targets = op.targets.clone();
        let (version, mut ri) = (op.version, op.ri.clone());
        ri.num_omap_keys = omap_keys;
        op.first = false;
        op.next_stripe = s1;
        let opt = self
            .pool
            .ec
            .as_ref()
            .filter(|e| e.supported && e.optimized)
            .cloned();
        let oi: Option<replwire::ObjectInfo> = opt
            .as_ref()
            .and_then(|_| crate::ecopt::attrs_oi(&attrs_all));
        let linked = opt.is_some() && attrs_all.contains_key(LINK_ATTR);
        let mut waiting = BTreeMap::new();
        for (t, exists) in &targets {
            let sh = t.shard.0 as usize;
            let mut data = bufs[sh].clone();
            let mut attrs = attrs.clone();
            let mut version = version;
            let mut after = after.clone();
            if let Some(e) = &opt {
                // mode O (prim D.2): per-shard size, NP targets get only `_` at their shard version, no hinfo
                let raw = e
                    .chunk_mapping
                    .iter()
                    .position(|x| *x as usize == sh)
                    .unwrap_or(sh) as u32;
                let lim = ec::geom::opt_shard_size(
                    op_size,
                    u64::from(e.stripe_width),
                    u64::from(e.chunk_size),
                    e.k,
                    raw,
                );
                let keep = lim.saturating_sub(s0 * be.c).min(data.len() as u64) as usize;
                data.truncate(keep);
                attrs.remove(ec::HINFO_KEY.as_bytes());
                if let Some(oi) = &oi {
                    version = ecback::version_for_shard(oi, sh as u32);
                    if e.is_nonprimary(sh as u32) && first {
                        // current shard: the OI bytes unchanged; stale shard: OI at its version, no shard_versions
                        let mut o = oi.clone();
                        if version == oi.version {
                            attrs = attrs_all
                                .get(b"_".as_slice())
                                .map(|b| BTreeMap::from([(b"_".to_vec(), b.clone())]))
                                .unwrap_or_default();
                        } else {
                            o.version = version;
                            o.shard_versions.clear();
                            attrs = BTreeMap::from([(
                                b"_".to_vec(),
                                denc::to_vec(&o).unwrap_or_default(),
                            )]);
                        }
                    }
                }
                if linked {
                    // the link on every Z+ shard (nonprimary too), never on a zero-size one; the shard is one hole
                    after.data_recovered_to = lim;
                    match attrs_all.get(LINK_ATTR) {
                        Some(l) if lim > 0 && first => {
                            attrs.insert(LINK_ATTR.to_vec(), l.clone());
                        }
                        _ => {
                            attrs.remove(LINK_ATTR);
                        }
                    }
                }
            }
            // primary-capable targets only (a nonprimary shard holds no omap)
            let pc_omap = batch
                .as_ref()
                .filter(|_| !opt.as_ref().is_some_and(|e| e.is_nonprimary(sh as u32)));
            let mut ri = ri.clone();
            ri.object_exist = *exists;
            let included = if data.is_empty() {
                BTreeMap::new()
            } else {
                BTreeMap::from([(s0 * be.c, data.len() as u64)])
            };
            let push = PushOp {
                soid: soid.clone(),
                version,
                data,
                data_included: included,
                omap_header: pc_omap.and_then(|o| o.header.clone()).unwrap_or_default(),
                omap_entries: pc_omap.map(|o| o.entries.clone()).unwrap_or_default(),
                attrset: attrs.clone(),
                recovery_info: ri,
                after_progress: after,
                before_progress: before.clone(),
            };
            if *t == self.me {
                self.ec_recov_apply_local(&push);
            } else {
                let tid = self.send_ec_push(*t, push);
                self.counters.recovery_pushes += 1;
                waiting.insert(*t, tid);
            }
        }
        if waiting.is_empty() {
            self.ec_recov_chunk_acked(&soid, store);
        } else if let Some(op) = self.ep.recov.ops.get_mut(&soid) {
            op.state = RecState::Pushing(waiting);
        }
    }

    /// Our own shard gets its chunk (we missed the object): the same apply as a push target.
    fn ec_recov_apply_local(&mut self, op: &PushOp) {
        // the local shard (object_info, size) changes outside the write pipeline: no decoded read of the old state survives
        self.ec_invalidate(&op.soid);
        let bytes = match self.push_txn_ec(op) {
            Ok(b) => b,
            Err(why) => {
                self.error("ec recovery: rebuilt local shard fails its hinfo hash");
                self.ec_recov_fail(&op.soid, &format!("rebuilt shard rejected: {why}"));
                return;
            }
        };
        self.txn.push(StoreOp::RecoveryTxn {
            middle: bytes::Bytes::new(),
            data: bytes.into(),
        });
        if self.link_push_done(op) {
            // a link arrives without data: the store marks it punched (adr 0777-ec-dedup-source-linking 6)
            self.txn.push(StoreOp::LinkPunch(op.soid.clone()));
        }
        if op.after_progress.data_complete && op.after_progress.omap_complete {
            let got_v = op.recovery_info.version.max(op.version);
            self.missing.got(&op.soid, got_v);
            self.mark_applying(&op.soid);
            let to = got_v.min(self.log.head());
            if to > self.log.log.can_rollback_to {
                self.ec_roll_forward_to(to);
            }
            if crate::snaps::is_clone(&op.soid) {
                self.txn.push(StoreOp::SnapMap(crate::snaps::push_ops(
                    &op.soid,
                    &op.recovery_info.ss,
                )));
            }
        }
        recompute_last_complete(&self.log, &mut self.info, &self.missing);
        self.info_dirty = true;
        self.flush(Pending::Plain);
    }

    /// Every push of the chunk was acked (or there were none): next chunk, or finished.
    fn ec_recov_chunk_acked(&mut self, soid: &Hobject, store: &impl PgStoreOps) {
        let Some(op) = self.ep.recov.ops.get(soid) else {
            return;
        };
        if op.next_stripe < op.nstripes || op.omap.as_ref().is_some_and(|o| !o.done) {
            return self.ec_recov_chunk(soid, store);
        }
        let Some(op) = self.ep.recov.ops.remove(soid) else {
            return;
        };
        self.ep.recov.failed.remove(soid);
        // once per object: its logical size and the omap entries recovery read (spec pg-io-stats.md 2)
        self.object_recovered(crate::recovery::RecStat {
            bytes: op.size,
            keys: op.omap.as_ref().map_or(0, |o| o.keys),
        });
        for (p, _) in &op.targets {
            if *p == self.me {
                continue;
            }
            self.backfill_push_done(*p, soid);
            if let Some(pm) = self.prim.peer_missing.get_mut(p) {
                pm.got(soid, op.version);
                let empty = pm.is_empty();
                if let Some(i) = self.prim.peer_info.get_mut(p)
                    && empty
                {
                    i.last_complete = i.last_update;
                }
            }
        }
        // targets that joined while the chunks were already out get their own pass
        if !op.joiners.is_empty() {
            self.ec_recov_start(soid.clone(), op.version, op.joiners, store);
        }
    }

    /// A target acked a push chunk.
    pub(crate) fn ec_on_push_reply(
        &mut self,
        from: i32,
        tid: u64,
        m: MOSDPGPushReply,
        store: &impl PgStoreOps,
    ) {
        let from = PgShard {
            osd: from,
            shard: m.from.shard,
        };
        for r in m.replies {
            let ack = self.take_push_ack(from, &r.soid, tid);
            let Some(op) = self.ep.recov.ops.get_mut(&r.soid) else {
                self.discard("push reply for unknown push");
                continue;
            };
            let RecState::Pushing(w) = &mut op.state else {
                self.discard("push reply for a recovery not pushing");
                continue;
            };
            if ack.is_none() || w.get(&from).copied() != ack {
                self.discard("push reply of a cancelled or already acknowledged chunk");
                continue;
            }
            w.remove(&from);
            if w.is_empty() {
                self.ec_recov_chunk_acked(&r.soid, store);
            }
        }
    }
}

#[cfg(test)]
mod recov_tests {
    use super::*;
    use crate::map::synth::SynthMap;
    use crate::store::{MemObj, StoreTxn};
    use crate::{Config, MemStore, WriteEntry, WriteReq};
    use denc::types::{CollT, Ghobject, PgT, SnapId};
    use pgwire::{PgInfo, PoolParams};
    use replwire::{Data, ReplMsg, Transaction, TxnOp};
    use std::rc::Rc;
    use std::sync::Arc;

    /// Acting primary (osd.0, shard 0) of a 2+1 isa pool, Recovering; `optimized` = mode O pool with omap.
    fn pg_with(optimized: bool) -> Pg {
        pg_with_features(optimized, &[])
    }

    fn pg_with_features(optimized: bool, features: &[(i32, u64)]) -> Pg {
        let mut map = SynthMap::new(5)
            .with_osd(0, 1)
            .with_osd(1, 1)
            .with_osd(2, 1);
        map.features.extend(features.iter().copied());
        let ec = pgwire::EcPoolInfo {
            k: 2,
            m: 1,
            stripe_width: 8192,
            chunk_size: 4096,
            overwrites: true,
            supported: true,
            plugin: "isa".into(),
            technique: "reed_sol_van".into(),
            chunk_mapping: vec![0, 1, 2],
            sub_chunks: 1,
            primary_ok: true,
            optimized,
            omap: optimized,
            nonprimary: if optimized { vec![1] } else { Vec::new() },
            ..Default::default()
        };
        map.pools.insert(
            1,
            PoolParams {
                size: 3,
                min_size: 2,
                pg_num: 1,
                pg_num_pending: 1,
                is_erasure: true,
                ec_k: 2,
                ec: Some(Arc::new(ec)),
                ..Default::default()
            },
        );
        let spg = SpgT {
            pgid: PgT::new(1, 0),
            shard: ShardId(0),
        };
        map.up_override.insert(spg.pgid, vec![0, 1, 2]);
        let mut pg = Pg::blank(
            Arc::new(Config::new(0)),
            spg,
            Rc::new(map),
            PgInfo::new(spg),
        );
        pg.acting = vec![0, 1, 2];
        pg.up = vec![0, 1, 2];
        pg.acting_primary = 0;
        pg.up_primary = 0;
        pg.refresh_ecb();
        assert!(pg.ecb().is_some(), "code available");
        pg.st = St::Primary(PSt::Active(ASt::Recovering));
        pg
    }

    fn pg() -> Pg {
        pg_with(false)
    }

    /// Our copy is older than the version a target needs and no write of ours is in flight: it cannot serve the
    /// recovery and never will, so it is lost here (classic `primary_error`): recorded missing at `need`, counted, and
    /// the next attempt goes to the peers at once instead of retrying the same unservable copy every cooldown.
    #[test]
    fn our_copy_behind_the_needed_version_is_marked_missing_not_retried() {
        let mut pg = pg();
        let mut cfg = (*pg.cfg).clone();
        cfg.stats_interval = 0;
        pg.cfg = Arc::new(cfg);
        pg.rec.cap = 2;
        pg.rec.burst = usize::MAX;
        pg.now = SEC;
        all_members(&mut pg);
        let soid = Hobject::new(b"retry", SnapId::NOSNAP, 7, 1, b"");
        let v = Eversion::new(4, 1);
        let peer = PgShard {
            osd: 1,
            shard: ShardId(1),
        };
        pg.prim.peer_missing.entry(peer).or_default().add(
            soid.clone(),
            v,
            Eversion::default(),
            false,
        );
        let mut store = store_of(&pg);
        let old = replwire::ObjectInfo {
            version: Eversion::new(3, 7),
            ..Default::default()
        };
        store
            .pgs
            .get_mut(&pg.spg)
            .unwrap()
            .objects
            .insert(soid.clone(), memobj(&old, &[]));
        assert!(pg.ec_recov_start(soid.clone(), v, vec![(peer, false)], &store));
        let item = pg.missing.get(&soid).expect("our copy is recorded missing");
        assert_eq!(item.need, v, "missing at the version the target needs");
        assert_eq!(
            pg.counters().errors.get("ec recovery failed"),
            Some(&1),
            "the failed attempt is counted"
        );
        assert_eq!(
            pg.counters().errors.get("ec recovery: own copy unusable"),
            Some(&1)
        );
        assert!(
            !pg.ep.recov.ops.contains_key(&soid),
            "nothing is pushed from the stale copy"
        );
        assert!(
            pg.ep.recov.failed.is_empty(),
            "the repair from the peers runs at once, without a cooldown"
        );
        assert!(pg.rec.wants);
        assert!(pg.next_deadline().is_none_or(|d| d > pg.now));
    }

    /// Our copy is newer than the version a target needs: it serves the recovery at its own version, like a replicated
    /// push that sends the current object (replication.md 6.2), instead of failing the attempt forever.
    #[test]
    fn our_copy_ahead_of_the_needed_version_is_pushed_at_its_version() {
        let mut pg = pg();
        let mut cfg = (*pg.cfg).clone();
        cfg.stats_interval = 0;
        pg.cfg = Arc::new(cfg);
        pg.rec.cap = 2;
        pg.rec.burst = usize::MAX;
        pg.now = SEC;
        all_members(&mut pg);
        let soid = Hobject::new(b"ahead", SnapId::NOSNAP, 7, 1, b"");
        let need = Eversion::new(4, 1);
        let ahead = Eversion::new(4, 2);
        // The newer source is the authoritative generation for this object.
        pg.log.append(pgwire::LogEntry::new(
            pgwire::LogOp::MODIFY,
            soid.clone(),
            ahead,
            need,
        ));
        let peer = PgShard {
            osd: 1,
            shard: ShardId(1),
        };
        pg.prim.peer_missing.entry(peer).or_default().add(
            soid.clone(),
            need,
            Eversion::default(),
            false,
        );
        let mut store = store_of(&pg);
        let oi = replwire::ObjectInfo {
            version: ahead,
            ..Default::default()
        };
        store
            .pgs
            .get_mut(&pg.spg)
            .unwrap()
            .objects
            .insert(soid.clone(), memobj(&oi, &[]));
        pg.ec_recov_start(soid.clone(), need, vec![(peer, false)], &store);
        let (pushes, _) = drive(&mut pg, &store, &soid, None);
        let (_, push) = pushes
            .iter()
            .find(|(t, _)| *t == peer)
            .expect("the push to the missing peer");
        assert_eq!(push.version, ahead, "pushed at the version we hold");
        assert_eq!(push.recovery_info.version, ahead);
        assert!(
            !pg.prim.peer_missing[&peer].contains(&soid),
            "the acked push clears the target's item"
        );
        assert!(pg.ep.recov.failed.is_empty(), "no failure, no cooldown");
    }

    /// A newer copy with real data serves the recovery of a peer that needs an older version: the
    /// push carries our shard's bytes at the version we hold. The target is a backfill target of
    /// our own position, so it holds the same shard id and receives exactly the bytes of our copy.
    #[test]
    fn a_newer_copy_with_data_is_pushed_at_its_version_with_our_bytes() {
        let mut pg = pg();
        let mut cfg = (*pg.cfg).clone();
        cfg.stats_interval = 0;
        pg.cfg = Arc::new(cfg);
        pg.rec.cap = 2;
        pg.rec.burst = usize::MAX;
        pg.now = SEC;
        all_members(&mut pg);
        let be = pg.ecb().cloned().expect("EC code");
        let (s, c) = (be.s as usize, be.c as usize);
        let soid = Hobject::new(b"ahead-data", SnapId::NOSNAP, 7, 1, b"");
        let need = Eversion::new(4, 1);
        let ahead = Eversion::new(4, 2);
        // The newer source is the authoritative generation for this object.
        pg.log.append(pgwire::LogEntry::new(
            pgwire::LogOp::MODIFY,
            soid.clone(),
            ahead,
            need,
        ));
        let size = 2 * s as u64;
        // our copy's chunk of two stripes, and the logical data a read of them returns
        let ours: Vec<u8> = (0..2 * c).map(|i| (i % 251) as u8 + 1).collect();
        let mut logical = vec![0x5au8; size as usize];
        for st in 0..2 {
            logical[st * s..st * s + c].copy_from_slice(&ours[st * c..(st + 1) * c]);
        }
        assert_eq!(be.encode_stripes(&logical)[0], ours, "shard 0 of the code");
        let target = PgShard {
            osd: 2,
            shard: ShardId(0),
        };
        pg.prim.peer_missing.entry(target).or_default().add(
            soid.clone(),
            need,
            Eversion::default(),
            false,
        );
        let mut store = store_of(&pg);
        let oi = replwire::ObjectInfo {
            version: ahead,
            size,
            ..Default::default()
        };
        let mut obj = memobj(&oi, &[]);
        obj.data = ours.clone();
        store
            .pgs
            .get_mut(&pg.spg)
            .unwrap()
            .objects
            .insert(soid.clone(), obj);
        assert!(pg.ec_recov_start(soid.clone(), need, vec![(target, false)], &store));
        let id = pg.ep.recov.ops[&soid].read.expect("the open chunk read");
        pg.ec_recov_read_done(soid.clone(), id, Ok(logical), &store);
        let pushes_of = |pg: &Pg| -> Vec<PushOp> {
            pg.out
                .iter()
                .filter_map(|a| match a {
                    Action::Send(s) => match &s.body {
                        Body::Repl(ReplMsg::Push(m)) => Some(m.pushes.clone()),
                        _ => None,
                    },
                    _ => None,
                })
                .flatten()
                .collect()
        };
        let pushed = pushes_of(&pg);
        assert_eq!(pushed.len(), 1, "one push to the target");
        assert_eq!(pushed[0].version, ahead, "pushed at our version");
        assert_eq!(pushed[0].recovery_info.version, ahead);
        assert_eq!(pushed[0].data.as_ref(), &ours[..], "our copy's bytes");
    }

    /// A source shard answers its object_info at a version behind the one recovery needs: it cannot serve the
    /// recovery, so its copy is recorded missing there (rebuilt from the healthy shards), counted, and the next attempt
    /// asks another source at once instead of this one every cooldown.
    #[test]
    fn a_source_behind_the_needed_version_is_marked_missing_not_retried() {
        let mut pg = pg();
        let mut cfg = (*pg.cfg).clone();
        cfg.stats_interval = 0;
        pg.cfg = Arc::new(cfg);
        pg.rec.cap = 2;
        pg.rec.burst = usize::MAX;
        pg.now = SEC;
        all_members(&mut pg);
        let soid = Hobject::new(b"stale-src", SnapId::NOSNAP, 7, 1, b"");
        let need = Eversion::new(4, 2);
        // we miss the object ourselves: the attributes come from a source shard
        pg.missing
            .add(soid.clone(), need, Eversion::default(), false);
        let src = PgShard {
            osd: 1,
            shard: ShardId(1),
        };
        let src_oi = replwire::ObjectInfo {
            version: Eversion::new(4, 1),
            ..Default::default()
        };
        let omap = BTreeMap::new();
        let store = store_of(&pg);
        pg.ec_recov_start(soid.clone(), need, vec![(src, false)], &store);
        let (pushes, _) = drive(&mut pg, &store, &soid, Some((&src_oi, b"", &omap)));
        assert!(pushes.is_empty(), "nothing is pushed from a stale source");
        let pm = pg
            .prim
            .peer_missing
            .get(&src)
            .expect("the stale source is recorded missing");
        assert!(pm.contains(&soid));
        assert_eq!(pm.get(&soid).unwrap().need, need);
        assert_eq!(
            pg.counters().errors.get("ec recovery failed"),
            Some(&1),
            "the failed attempt is counted"
        );
        assert_eq!(
            pg.counters()
                .errors
                .get("ec recovery: source copy unusable"),
            Some(&1)
        );
        assert!(
            pg.ep.recov.failed.is_empty(),
            "another source is asked at once, without a cooldown"
        );
        assert!(pg.rec.wants);
    }

    /// Cooldowns retained across cancellation cannot schedule work while slots or
    /// a reservation are unavailable. The sleep cadence owns the wake while paced.
    #[test]
    fn recovery_retry_deadline_waits_for_its_scheduler() {
        let mut pg = pg();
        let mut cfg = (*pg.cfg).clone();
        cfg.stats_interval = 0;
        cfg.recovery_sleep = SEC;
        cfg.recovery_sleep_degraded = SEC;
        pg.cfg = Arc::new(cfg);
        pg.now = SEC;
        pg.rec.cap = 1;
        pg.rec.burst = usize::MAX;
        let soid = Hobject::new(b"retry", SnapId::NOSNAP, 7, 1, b"");
        all_members(&mut pg);
        pg.prim
            .peer_missing
            .entry(PgShard {
                osd: 1,
                shard: ShardId(1),
            })
            .or_default()
            .add(
                soid.clone(),
                Eversion::new(4, 1),
                Eversion::default(),
                false,
            );
        pg.prim
            .peer_missing
            .entry(PgShard {
                osd: 2,
                shard: ShardId(2),
            })
            .or_default();
        pg.ep.recov.failed.insert(soid.clone(), 2 * SEC);
        for state in [
            ASt::WaitLocalRecoveryReserved,
            ASt::WaitRemoteRecoveryReserved,
            ASt::NotRecovering,
            ASt::Backfilling,
            ASt::Recovered,
        ] {
            pg.st = St::Primary(PSt::Active(state));
            assert!(
                pg.next_deadline().is_none_or(|at| at > 2 * SEC),
                "state {state:?}"
            );
        }
        pg.st = St::Primary(PSt::Active(ASt::Recovering));
        pg.rec.cap = 0;
        pg.rec.burst = usize::MAX;
        pg.rec.wants = true;
        assert!(
            pg.next_deadline().is_none_or(|at| at > 2 * SEC),
            "the lease grant owns the wake"
        );
        pg.rec.wants = false;
        assert!(
            pg.next_deadline().is_some_and(|at| at <= 2 * SEC),
            "an idle PG without a lease wakes on its cooldown"
        );
        pg.rec.cap = 1;
        pg.rec.burst = usize::MAX;
        pg.cfg
            .rec_sched
            .store(3 * SEC, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            pg.next_deadline(),
            Some(3 * SEC),
            "sleep wins over cooldown"
        );
        pg.prim.peer_missing.clear();
        assert!(
            pg.next_deadline().is_none_or(|at| at > 3 * SEC),
            "removed work has no retry wake"
        );
    }

    /// A client write of the object is in flight, so its next version is not decided: the expired
    /// cooldown must not be the PG's deadline (the commit runs recovery again). Once the write has
    /// committed everywhere, the same cooldown is due and its pass pushes the object to the peer
    /// that misses it.
    #[test]
    fn an_expired_cooldown_does_not_wake_while_a_write_is_in_flight() {
        let mut pg = pg();
        let mut cfg = (*pg.cfg).clone();
        cfg.stats_interval = 0;
        pg.cfg = Arc::new(cfg);
        pg.rec.cap = 2;
        pg.rec.burst = usize::MAX;
        pg.now = SEC;
        pg.state = pgwire::state::ACTIVE;
        pg.ec_lead_cfg = true;
        all_members(&mut pg);
        let soid = Hobject::new(b"inflight", SnapId::NOSNAP, 7, 1, b"");
        let v = Eversion::new(4, 1);
        let peer = PgShard {
            osd: 1,
            shard: ShardId(1),
        };
        // This target can miss the object while the write proceeds. It gets a log-only sub-write.
        pg.acting[1] = pgwire::NONE_OSD;
        pg.prim.async_recovery_targets.insert(peer);
        pg.prim.peer_missing.entry(peer).or_default().add(
            soid.clone(),
            v,
            Eversion::default(),
            false,
        );
        pg.log.append(pgwire::LogEntry::new(
            pgwire::LogOp::MODIFY,
            soid.clone(),
            v,
            Eversion::default(),
        ));
        pg.info.last_update = v;
        pg.info.last_complete = v;
        pg.pg_committed_to = v;
        let mut store = store_of(&pg);
        let oi = replwire::ObjectInfo {
            soid: soid.clone(),
            version: v,
            size: 8192,
            ..Default::default()
        };
        let mut hinfo = ec::HashInfo::new(3);
        hinfo.clear_hashes(4096);
        let mut obj = memobj(&oi, &[(ec::HINFO_KEY.as_bytes(), hinfo.encode())]);
        obj.data.truncate(4096);
        let stored_pg = store.pgs.get_mut(&pg.spg).unwrap();
        stored_pg.p.log = pg.log.log.clone();
        stored_pg.objects.insert(soid.clone(), obj);
        // a client write of the object is accepted and not committed yet: it owns the next version
        let nv = pg.next_version();
        let payload = [0x5au8; 8192];
        let new_oi = replwire::ObjectInfo {
            soid: soid.clone(),
            version: nv,
            size: 8192,
            user_version: nv.version,
            ..Default::default()
        };
        let attrs = denc::to_vec(&new_oi).unwrap();
        let mut t = Transaction::new();
        let cx = t.coll(&CollT::Pg(pg.spg));
        let ox = t.obj(&Ghobject::head(soid.clone(), pg.spg.shard));
        t.push(
            cx,
            TxnOp::Write {
                oid: ox,
                off: 0,
                data: Data::new(&payload),
            },
        );
        t.push(
            cx,
            TxnOp::SetAttr {
                oid: ox,
                name: b"_",
                value: &attrs,
            },
        );
        let req = WriteReq {
            entries: vec![WriteEntry {
                op: pgwire::LogOp::MODIFY,
                soid: soid.clone(),
                user_version: nv.version,
                mtime: Default::default(),
                snaps: vec![],
                return_code: 0,
                op_returns: vec![],
                prior: None,
            }],
            txn_data: t.encode_v9().unwrap().into(),
            ..Default::default()
        };
        let tid = pg.submit_write(pg.now, req, &store).expect("accepted");
        assert!(pg.ec_write_in_flight(&soid));
        // the write's store txn (our shard) and one sub-write per other shard
        let mut local = Vec::new();
        let mut shards: Vec<PgShard> = Vec::new();
        for a in std::mem::take(&mut pg.out) {
            match a {
                Action::Persist { token, txn, .. } => local.push((token, txn)),
                Action::Send(s) => {
                    let to = s.to;
                    if let Body::Ec(ecwire::EcMsg::Write(m)) = s.body {
                        let p = PgShard {
                            osd: to,
                            shard: m.pgid.shard,
                        };
                        assert_eq!(m.op.backfill_or_async_recovery, p == peer);
                        shards.push(p);
                    }
                }
                _ => {}
            }
        }
        let [(token, txn)] = <[_; 1]>::try_from(local).expect("one store txn for the write");
        assert_eq!(shards.len(), 2, "one sub-write per other shard");
        assert_eq!(pg.prim.peer_missing[&peer].get(&soid).unwrap().need, nv);
        // the last recovery attempt failed and its cooldown has expired
        pg.ep.recov.failed.insert(soid.clone(), pg.now);
        assert!(
            pg.next_deadline().is_none_or(|at| at > pg.now),
            "no due wake"
        );
        // the write commits everywhere: our shard's txn, then every sub-write
        store.submit(pg.spg, &txn);
        assert_eq!(store.object_version(pg.spg, &soid), Ok(nv));
        pg.on_commit(pg.now, token, &store);
        assert!(
            !pg.ep.recov.ops.contains_key(&soid),
            "still awaiting peer commits"
        );
        for p in shards {
            let reply = ecwire::MOSDECSubOpWriteReply {
                pgid: pg.spg,
                map_epoch: pg.map.epoch(),
                op: ecwire::ECSubWriteReply {
                    from: p,
                    tid,
                    committed: true,
                    ..Default::default()
                },
                ..Default::default()
            };
            pg.on_ec_write_reply(p.osd, reply);
        }
        assert!(!pg.ec_version_in_flight(&soid), "the write committed");
        // nothing owns the version any more: the cooldown is due again and the pass recovers it
        assert!(
            pg.next_deadline().is_some_and(|at| at <= pg.now),
            "due again"
        );
        pg.ec_recovery_step(&store);
        assert!(pg.ep.recov.ops.contains_key(&soid), "recovery runs now");
        let [read] = <[_; 1]>::try_from(take_subreads(&mut pg)).expect("surviving parity sub-read");
        assert_eq!((read.0, read.1.pgid.shard), (2, ShardId(2)));
        let encoded = pg.ecb().unwrap().encode_stripes(&payload);
        answer_subread(&mut pg, read, &new_oi, Some(encoded[2].clone()), &store);
        let (pushes, _) = drive(&mut pg, &store, &soid, None);
        let [(target, push)] = <[_; 1]>::try_from(pushes).expect("one recovery push");
        assert_eq!(target, peer);
        assert_eq!(push.version, nv);
        assert_eq!(push.data.as_ref(), encoded[1].as_slice());
        assert!(pg.prim.peer_missing[&peer].is_empty(), "the item clears");
    }

    /// Micro bench (`cargo test -p peering --release ec_recovery_step_cost -- --ignored --nocapture`): ns per
    /// `ec_recovery_step` event at the cap with 100k objects missing on a peer.
    #[test]
    #[ignore = "T4: micro bench"]
    fn ec_recovery_step_cost_with_a_large_peer_missing_set() {
        let mut pg = pg();
        all_members(&mut pg);
        let pm = pg
            .prim
            .peer_missing
            .entry(PgShard {
                osd: 1,
                shard: ShardId(1),
            })
            .or_default();
        for n in 0..100_000u64 {
            let oid = Hobject::new(format!("o{n:06}").as_bytes(), SnapId::NOSNAP, 7, 1, b"");
            pm.add(oid, Eversion::new(4, 1), Eversion::default(), false);
        }
        let store = store_of(&pg);
        pg.rec.cap = 0;
        pg.rec.burst = usize::MAX;
        let t = std::time::Instant::now();
        for _ in 0..20 {
            pg.rec.wants = false;
            pg.ec_recovery_step(&store);
            assert!(pg.rec.wants);
        }
        eprintln!("at cap: {} ns/event", t.elapsed().as_nanos() / 20);
    }

    /// One object of the PG's collection with its `_` (object_info) attribute.
    fn memobj(oi: &replwire::ObjectInfo, xattrs: &[(&[u8], Vec<u8>)]) -> MemObj {
        let mut a = BTreeMap::from([(b"_".to_vec(), denc::to_vec(oi).unwrap())]);
        for (k, v) in xattrs {
            a.insert(k.to_vec(), v.clone());
        }
        MemObj {
            data: vec![0u8; oi.size as usize],
            xattrs: a,
            omap: BTreeMap::new(),
            omap_header: Vec::new(),
        }
    }

    /// A store holding the PG (and whatever the test puts into it).
    fn store_of(pg: &Pg) -> MemStore {
        let mut store = MemStore::new();
        store.submit(
            pg.spg,
            &StoreTxn {
                ops: vec![StoreOp::CreatePg],
            },
        );
        store
    }

    /// Punch-only backfill pushes (adr 0777-ec-dedup-source-linking 6, am. 1) go only to a target with the EC link
    /// feature, only for our link at the digest version; a zero-size target shard needs nothing.
    #[test]
    fn a_punch_only_push_needs_the_feature_the_version_and_the_link() {
        let ecl = messages::FEATUREMASK_OSD_DEDUP_ECLINK;
        let t2 = PgShard {
            osd: 2,
            shard: ShardId(2),
        };
        let soid = Hobject::new(b"l", denc::types::SnapId::NOSNAP, 7, 1, b"");
        let v = Eversion::new(3, 1);
        let oi = replwire::ObjectInfo {
            soid: soid.clone(),
            version: v,
            size: 3 * 4096,
            ..Default::default()
        };
        let link = vec![0x4c; 40];
        let punches = |pg: &Pg| -> Vec<PushOp> {
            pg.out
                .iter()
                .filter_map(|a| match a {
                    Action::Send(s) => match &s.body {
                        Body::Repl(ReplMsg::Push(m)) => Some(m.pushes.clone()),
                        _ => None,
                    },
                    _ => None,
                })
                .flatten()
                .collect()
        };
        // no EC link feature on the target: full push
        let mut pg = pg_with_features(true, &[(2, messages::FEATUREMASK_OSD_DEDUP_LINK)]);
        let mut store = store_of(&pg);
        store
            .pgs
            .get_mut(&pg.spg)
            .unwrap()
            .objects
            .insert(soid.clone(), memobj(&oi, &[(LINK_ATTR, link.clone())]));
        assert!(!pg.ec_punch_peer(t2));
        assert_eq!(pg.ec_backfill_punch(t2, &soid, v, &store), Punch::Full);
        // the feature, but another version or no link: full push
        let mut pg = pg_with_features(true, &[(2, ecl)]);
        assert!(pg.ec_punch_peer(t2));
        assert_eq!(
            pg.ec_backfill_punch(t2, &soid, Eversion::new(2, 1), &store),
            Punch::Full
        );
        let mut plain = store_of(&pg);
        plain
            .pgs
            .get_mut(&pg.spg)
            .unwrap()
            .objects
            .insert(soid.clone(), memobj(&oi, &[]));
        assert_eq!(pg.ec_backfill_punch(t2, &soid, v, &plain), Punch::Full);
        assert!(punches(&pg).is_empty());
        // version and link: one punch-only push, tracked as a one-chunk recovery op
        assert_eq!(pg.ec_backfill_punch(t2, &soid, v, &store), Punch::Sent);
        let ps = punches(&pg);
        assert_eq!(ps.len(), 1);
        assert_eq!(
            ps[0].attrset,
            BTreeMap::from([(denc::dedup::LINK_PUNCH_PUSH.to_vec(), link.clone())])
        );
        assert!(ps[0].data.is_empty() && ps[0].omap_entries.is_empty());
        assert!(ps[0].after_progress.is_complete() && ps[0].before_progress.first);
        assert!(
            matches!(&pg.ep.recov.ops[&soid].state, RecState::Pushing(w) if w.contains_key(&t2))
        );
        // a second push of the same object while one runs: full (joins the op)
        assert_eq!(pg.ec_backfill_punch(t2, &soid, v, &store), Punch::Full);
        let punch_tid = |pg: &mut Pg| {
            pg.take_actions()
                .into_iter()
                .find_map(|a| match a {
                    Action::Send(s) if matches!(s.body, Body::Repl(ReplMsg::Push(_))) => {
                        Some(s.tid)
                    }
                    _ => None,
                })
                .expect("a punch-only push")
        };
        let cancelled = punch_tid(&mut pg);
        pg.stop_backfill();
        assert_eq!(pg.ec_backfill_punch(t2, &soid, v, &store), Punch::Sent);
        let replacement = punch_tid(&mut pg);
        let reply = MOSDPGPushReply {
            pgid: pg.spg,
            map_epoch: pg.map.epoch(),
            from: t2,
            min_epoch: pg.last_peering_reset,
            replies: vec![replwire::PushReplyOp { soid: soid.clone() }],
            ..Default::default()
        };
        pg.on_push_reply(t2.osd, cancelled, 0, reply.clone(), &store);
        assert!(pg.ep.recov.ops.contains_key(&soid));
        pg.on_push_reply(t2.osd, replacement, 0, reply, &store);
        assert!(!pg.ep.recov.ops.contains_key(&soid));
        // a zero-size target shard (raw 1 of a one-chunk object): nothing to push
        let mut pg = pg_with_features(true, &[(1, ecl)]);
        let small = replwire::ObjectInfo {
            size: 100,
            ..oi.clone()
        };
        let mut st = store_of(&pg);
        st.pgs
            .get_mut(&pg.spg)
            .unwrap()
            .objects
            .insert(soid.clone(), memobj(&small, &[(LINK_ATTR, link)]));
        let t1 = PgShard {
            osd: 1,
            shard: ShardId(1),
        };
        assert_eq!(pg.ec_backfill_punch(t1, &soid, v, &st), Punch::Nothing);
        assert!(punches(&pg).is_empty());
    }

    #[test]
    fn unknown_and_older_needs_rebuild_at_the_proven_source_generation() {
        for optimized in [false, true] {
            for remote in [false, true] {
                for need in [crate::damage::NEED_ANY, Eversion::new(4, 1)] {
                    let mut pg = pg_with(optimized);
                    all_members(&mut pg);
                    let oid = Hobject::new(b"generation", SnapId::NOSNAP, 7, 1, b"");
                    let version = Eversion::new(4, 2);
                    pg.log.append(pgwire::LogEntry::new(
                        pgwire::LogOp::MODIFY,
                        oid.clone(),
                        version,
                        Eversion::new(4, 1),
                    ));
                    pg.info.last_update = version;
                    let target = PgShard {
                        osd: 1,
                        shard: ShardId(1),
                    };
                    if !remote {
                        pg.prim.peer_missing.entry(target).or_default().add(
                            oid.clone(),
                            need,
                            Eversion::default(),
                            false,
                        );
                    }
                    let oi = replwire::ObjectInfo {
                        soid: oid.clone(),
                        version,
                        size: 8192,
                        ..Default::default()
                    };
                    let mut store = store_of(&pg);
                    let mut targets = vec![(target, false)];
                    if remote {
                        pg.missing
                            .add(oid.clone(), need, Eversion::default(), false);
                        targets = vec![(pg.me, false)];
                    } else {
                        let mut obj = memobj(&oi, &[]);
                        obj.data.truncate(4096);
                        store
                            .pgs
                            .get_mut(&pg.spg)
                            .unwrap()
                            .objects
                            .insert(oid.clone(), obj);
                    }
                    assert!(pg.ec_recov_start(oid.clone(), need, targets, &store));
                    let (pushes, _, persisted) = drive_full(
                        &mut pg,
                        &store,
                        &oid,
                        Some((&oi, b"", &BTreeMap::new())),
                        &[],
                    );
                    if remote {
                        store.submit(pg.spg, &StoreTxn { ops: persisted });
                        assert_eq!(store.object_version(pg.spg, &oid), Ok(version));
                    } else {
                        let [(p, push)] = <[_; 1]>::try_from(pushes).unwrap_or_else(|_| {
                            panic!(
                                "expected a push, optimized={optimized} need={need:?}: {:?}",
                                pg.notes
                            )
                        });
                        assert_eq!(p, target);
                        assert_eq!(push.version, version);
                        assert_eq!(push.recovery_info.version, version);
                    }
                    assert!(
                        pg.prim
                            .peer_missing
                            .get(&target)
                            .is_none_or(|m| m.is_empty())
                    );
                    assert!(pg.missing.is_empty());
                    assert!(!pg.ep.recov.ops.contains_key(&oid));
                    assert!(!pg.ep.recov.failed.contains_key(&oid));
                }
            }
        }
    }

    fn activate_stray(pg: &mut Pg, stray: PgShard, head: Eversion) {
        let mut info = PgInfo::new(SpgT {
            shard: stray.shard,
            ..pg.spg
        });
        info.last_update = head;
        info.last_complete = head;
        pg.prim.peer_info.insert(stray, info);
        pg.prim.peer_missing.insert(stray, MissingSet::new(true));
        pg.prim.stray_src.insert(stray);
    }

    fn take_subreads(pg: &mut Pg) -> Vec<(i32, MOSDECSubOpRead)> {
        pg.out.extract_if(.., |a| matches!(a, Action::Send(s) if matches!(s.body, Body::Ec(ecwire::EcMsg::Read(_)))))
            .map(|a| match a {
                Action::Send(s) => match s.body {
                    Body::Ec(ecwire::EcMsg::Read(m)) => (s.to, m),
                    _ => unreachable!(),
                },
                _ => unreachable!(),
            })
            .collect()
    }

    fn answer_subread(
        pg: &mut Pg,
        (osd, read): (i32, MOSDECSubOpRead),
        oi: &replwire::ObjectInfo,
        data: Option<Vec<u8>>,
        store: &MemStore,
    ) {
        let mut op = ecwire::ECSubReadReply {
            tid: read.op.tid,
            from: PgShard {
                osd,
                shard: read.pgid.shard,
            },
            ..Default::default()
        };
        if read.op.attrs_to_read.contains(&oi.soid) {
            op.attrs_read.insert(
                oi.soid.clone(),
                BTreeMap::from([(b"_".to_vec(), denc::to_vec(oi).unwrap())]),
            );
        }
        if let Some(data) = data {
            op.buffers_read
                .insert(oi.soid.clone(), vec![(0, data.into())]);
        }
        pg.on_ec_read_reply(
            osd,
            MOSDECSubOpReadReply {
                pgid: pg.spg,
                map_epoch: read.map_epoch,
                min_epoch: read.min_epoch,
                op,
                trace: [0; 3],
            },
            store,
        );
    }

    /// Shard 0 changed at v10, shard 1 is missing, and shard 2's old holder is now a stray.
    /// The stray's PG may have advanced through unrelated objects without updating this parity.
    fn degraded_with_stray(
        optimized: bool,
        head: Eversion,
    ) -> (Pg, MemStore, replwire::ObjectInfo, Vec<u8>, Vec<u8>) {
        let old = Eversion::new(4, 5);
        let current = Eversion::new(4, 10);
        let mut pg = pg_with(optimized);
        all_members(&mut pg);
        pg.state |= pgwire::state::ACTIVE;
        let oid = Hobject::new(b"stray-parity", SnapId::NOSNAP, 7, 1, b"");
        let data = PgShard {
            osd: 1,
            shard: ShardId(1),
        };
        pg.prim.peer_missing.entry(data).or_default().add(
            oid.clone(),
            old,
            Eversion::default(),
            false,
        );
        // The write gate allows writes to continue while an async target misses the object.
        pg.prim.async_recovery_targets.insert(data);
        let stray = PgShard {
            osd: 2,
            shard: ShardId(2),
        };
        pg.acting[2] = pgwire::NONE_OSD;
        pg.up[2] = pgwire::NONE_OSD;
        pg.prim.acting_recovery_backfill.remove(&stray);
        activate_stray(&mut pg, stray, head);

        let mut entry = pgwire::LogEntry::new(pgwire::LogOp::MODIFY, oid.clone(), current, old);
        let mut oi = replwire::ObjectInfo::new(oid.clone());
        oi.version = current;
        oi.size = 8192;
        if optimized {
            entry.written_shards.0[0] = 0b101;
            oi.shard_versions.insert(data.shard, old);
        }
        pg.log.append(entry);
        pg.info.last_update = current;

        let mut logical = vec![0x42; 8192];
        logical[..4096].fill(0x11);
        let old_parity = pg.ecb().unwrap().encode_stripes(&logical).pop().unwrap();
        logical[..4096].fill(0x99);
        let shards = pg.ecb().unwrap().encode_stripes(&logical);
        assert_ne!(old_parity, shards[2]);
        let mut store = store_of(&pg);
        let mut obj = memobj(&oi, &[]);
        if !optimized {
            // A legacy overwrite-capable shard keeps hinfo with its size and no hashes.
            let mut hinfo = ec::HashInfo::new(3);
            hinfo.clear_hashes(shards[0].len() as u64);
            obj.xattrs
                .insert(ec::HINFO_KEY.as_bytes().to_vec(), hinfo.encode());
        }
        obj.data.clone_from(&shards[0]);
        store.pgs.get_mut(&pg.spg).unwrap().objects.insert(oid, obj);
        (pg, store, oi, old_parity, shards[2].clone())
    }

    #[test]
    fn degraded_client_read_rejects_stale_stray_parity() {
        for optimized in [false, true] {
            for stale in [true, false] {
                let (mut pg, store, oi, old_parity, current_parity) =
                    degraded_with_stray(optimized, Eversion::new(4, 10));
                assert!(pg.ec_wait(&oi.soid, 4096, 4096, &store).unwrap().is_some());
                let [read] = <[_; 1]>::try_from(take_subreads(&mut pg)).expect("parity sub-read");
                assert_eq!((read.0, read.1.pgid.shard), (2, ShardId(2)));
                let mut parity_oi = oi.clone();
                if stale {
                    parity_oi.version = Eversion::new(4, 5);
                }
                let parity = if stale { old_parity } else { current_parity };
                answer_subread(&mut pg, read, &parity_oi, Some(parity), &store);
                let r = pg.ec_cache_read(&oi.soid, 4096, 4096, oi.size);
                if stale {
                    assert_eq!(r.err(), Some(5), "the mixed decode must fail");
                } else {
                    assert_eq!(r.unwrap(), vec![0x42; 4096]);
                }
            }
        }
    }

    #[test]
    fn client_read_accepts_an_unchanged_optimized_shard() {
        for degraded in [true, false] {
            let (mut pg, store, oi, _, _) = degraded_with_stray(true, Eversion::new(4, 10));
            let data = PgShard {
                osd: 1,
                shard: ShardId(1),
            };
            let version = oi.shard_versions[&data.shard];
            assert!(
                pg.prim
                    .peer_missing
                    .get_mut(&data)
                    .unwrap()
                    .got(&oi.soid, version)
            );
            if !degraded {
                pg.acting[2] = 2;
                pg.prim.acting_recovery_backfill.insert(PgShard {
                    osd: 2,
                    shard: ShardId(2),
                });
            }

            assert!(pg.ec_wait(&oi.soid, 4096, 4096, &store).unwrap().is_some());
            let [read] = <[_; 1]>::try_from(take_subreads(&mut pg)).expect("data sub-read");
            assert_eq!((read.0, read.1.pgid.shard), (data.osd, data.shard));
            assert_eq!(read.1.op.attrs_to_read.contains(&oi.soid), degraded);
            let shard_oi = replwire::ObjectInfo {
                version,
                ..oi.clone()
            };
            answer_subread(&mut pg, read, &shard_oi, Some(vec![0x42; 4096]), &store);
            assert_eq!(
                pg.ec_cache_read(&oi.soid, 4096, 4096, oi.size).unwrap(),
                vec![0x42; 4096]
            );
        }
    }

    #[test]
    fn degraded_rmw_rejects_stale_stray_parity_before_writing() {
        for optimized in [false, true] {
            let (mut pg, store, oi, old_parity, _) =
                degraded_with_stray(optimized, Eversion::new(4, 10));
            // The fixture skips primary_start, which latches the EC role for ec_pump.
            pg.ec_lead_cfg = true;
            let mut new_oi = oi.clone();
            new_oi.version = pg.next_version();
            let attrs = denc::to_vec(&new_oi).unwrap();
            let mut t = Transaction::new();
            let cx = t.coll(&CollT::Pg(pg.spg));
            let ox = t.obj(&Ghobject::head(oi.soid.clone(), pg.spg.shard));
            t.push(
                cx,
                TxnOp::Write {
                    oid: ox,
                    off: 4097,
                    data: Data::new(b"x"),
                },
            );
            t.push(
                cx,
                TxnOp::SetAttr {
                    oid: ox,
                    name: b"_",
                    value: &attrs,
                },
            );
            let req = WriteReq {
                entries: vec![WriteEntry {
                    op: pgwire::LogOp::MODIFY,
                    soid: oi.soid.clone(),
                    user_version: new_oi.version.version,
                    mtime: Default::default(),
                    snaps: vec![],
                    return_code: 0,
                    op_returns: vec![],
                    prior: None,
                }],
                txn_data: t.encode_v9().unwrap().into(),
                ..Default::default()
            };
            let tid = pg
                .submit_write(pg.now, req, &store)
                .expect("async target permits RMW");
            let [read] = <[_; 1]>::try_from(take_subreads(&mut pg)).unwrap_or_else(|reads| {
                panic!("expected one parity sub-read with optimized={optimized}, got {reads:?}")
            });
            assert_eq!((read.0, read.1.pgid.shard), (2, ShardId(2)));
            assert!(read.1.op.attrs_to_read.contains(&oi.soid));
            assert_eq!(
                read.1.op.to_read[&oi.soid],
                [(0, old_parity.len() as u64, 0)]
            );
            let parity_oi = replwire::ObjectInfo {
                version: Eversion::new(4, 5),
                ..oi.clone()
            };
            answer_subread(&mut pg, read, &parity_oi, Some(old_parity), &store);
            pg.ec_pump(&store);
            assert!(
                pg.out.iter().any(
                    |a| matches!(a, Action::WriteDone { tid: t, result: -5, .. } if *t == tid)
                )
            );
            assert_eq!(pg.log.existing_version(&oi.soid), Some(oi.version));
            assert!(!pg.out.iter().any(|a| matches!(a, Action::Send(s) if matches!(s.body, Body::Ec(ecwire::EcMsg::Write(_))))));
        }
    }

    #[test]
    fn unfound_excludes_stale_stray_parity() {
        let old = Eversion::new(4, 5);
        let current = Eversion::new(4, 10);
        for optimized in [false, true] {
            let (pg, _, oi, _, _) = degraded_with_stray(optimized, Eversion::new(4, 7));
            assert!(
                pg.obj_unfound(&oi.soid, old),
                "the stray head is behind the parity generation"
            );

            let (mut pg, store, oi, old_parity, _) = degraded_with_stray(optimized, current);
            assert!(
                !pg.obj_unfound(&oi.soid, old),
                "peering makes the stray a candidate"
            );
            assert!(pg.ec_wait(&oi.soid, 4096, 4096, &store).unwrap().is_some());
            let [read] = <[_; 1]>::try_from(take_subreads(&mut pg)).expect("parity sub-read");
            let parity_oi = replwire::ObjectInfo {
                version: old,
                ..oi.clone()
            };
            answer_subread(&mut pg, read, &parity_oi, Some(old_parity), &store);
            assert!(
                pg.obj_unfound(&oi.soid, old),
                "the observed version rules the stray out"
            );
        }
    }

    #[test]
    fn rebuild_rejects_stray_parity_from_an_older_generation() {
        let old = Eversion::new(4, 5);
        let current = Eversion::new(4, 10);
        for optimized in [false, true] {
            for need in [old, crate::damage::NEED_ANY] {
                for (head, have) in [
                    (Eversion::new(4, 7), old),
                    (current, old),
                    (current, current),
                ] {
                    let mut pg = pg_with(optimized);
                    all_members(&mut pg);
                    let oid = Hobject::new(b"mixed-generation", SnapId::NOSNAP, 7, 1, b"");
                    let mut entry =
                        pgwire::LogEntry::new(pgwire::LogOp::MODIFY, oid.clone(), current, old);
                    let mut oi = replwire::ObjectInfo::new(oid.clone());
                    oi.version = current;
                    oi.size = 8192;
                    if optimized {
                        // A partial overwrite writes shard 0 and parity. The target NP shard still needs v5.
                        entry.written_shards.0[0] = 0b101;
                        oi.shard_versions.insert(ShardId(1), old);
                    }
                    pg.log.append(entry);
                    pg.info.last_update = current;
                    let target = PgShard {
                        osd: 1,
                        shard: ShardId(1),
                    };
                    pg.prim.peer_missing.entry(target).or_default().add(
                        oid.clone(),
                        need,
                        Eversion::default(),
                        false,
                    );
                    let stray = PgShard {
                        osd: 2,
                        shard: ShardId(2),
                    };
                    pg.acting[2] = pgwire::NONE_OSD;
                    pg.up[2] = pgwire::NONE_OSD;
                    pg.prim.acting_recovery_backfill.remove(&stray);
                    activate_stray(&mut pg, stray, head);

                    let shards = pg.ecb().unwrap().encode_stripes(&[0x5a; 8192]);
                    let mut store = store_of(&pg);
                    let mut obj = memobj(&oi, &[]);
                    obj.data.clone_from(&shards[0]);
                    store
                        .pgs
                        .get_mut(&pg.spg)
                        .unwrap()
                        .objects
                        .insert(oid.clone(), obj);
                    assert!(pg.ec_recov_start(oid.clone(), need, vec![(target, false)], &store));
                    let reads = take_subreads(&mut pg);
                    if head < current {
                        assert!(
                            reads.is_empty(),
                            "stray behind bound generation was asked (need {need:?})"
                        );
                    } else {
                        let [read] = <[_; 1]>::try_from(reads).expect("one parity sub-read");
                        assert_eq!((read.0, read.1.pgid.shard), (stray.osd, stray.shard));
                        let parity_oi = replwire::ObjectInfo {
                            version: have,
                            ..oi
                        };
                        let data = if have == current {
                            shards[2].clone()
                        } else {
                            vec![0x3c; 4096]
                        };
                        answer_subread(&mut pg, read, &parity_oi, Some(data), &store);
                    }
                    let push = pg.out.iter().find_map(|a| match a {
                        Action::Send(s) => match &s.body {
                            Body::Repl(ReplMsg::Push(m)) => m.pushes.first(),
                            _ => None,
                        },
                        _ => None,
                    });
                    if have == current {
                        let push = push.expect("current parity completes the rebuild");
                        assert_eq!(push.data.as_ref(), shards[1].as_slice());
                        assert_eq!(push.version, if optimized { old } else { current });
                    } else {
                        assert!(push.is_none(), "stale parity was decoded and pushed");
                        assert!(pg.prim.peer_missing[&target].contains(&oid));
                    }
                }
            }
        }
    }

    #[test]
    fn rebuild_uses_attributes_from_a_remote_holder_of_its_own_position() {
        let mut pg = pg_with(true);
        all_members(&mut pg);
        let oid = Hobject::new(b"remote-shard-zero", SnapId::NOSNAP, 7, 1, b"");
        let old = Eversion::new(4, 5);
        let current = Eversion::new(4, 10);
        let mut entry = pgwire::LogEntry::new(pgwire::LogOp::MODIFY, oid.clone(), current, old);
        entry.written_shards.0[0] = 0b101;
        pg.log.append(entry);
        pg.info.last_update = current;
        pg.missing
            .add(oid.clone(), current, Eversion::default(), false);
        pg.prim.acting_recovery_backfill.remove(&PgShard {
            osd: 2,
            shard: ShardId(2),
        });
        let stray = PgShard {
            osd: 2,
            shard: ShardId(0),
        };
        activate_stray(&mut pg, stray, current);
        let mut oi = replwire::ObjectInfo::new(oid.clone());
        oi.version = current;
        oi.size = 8192;
        oi.shard_versions.insert(ShardId(1), old);
        let shards = pg.ecb().unwrap().encode_stripes(&[0x5a; 8192]);
        let mut store = store_of(&pg);

        assert!(pg.ec_recov_start(oid.clone(), current, vec![(pg.me, false)], &store));
        let [read] = <[_; 1]>::try_from(take_subreads(&mut pg)).expect("one attribute sub-read");
        assert_eq!((read.0, read.1.pgid.shard), (stray.osd, stray.shard));
        assert!(read.1.op.attrs_to_read.contains(&oid));
        answer_subread(&mut pg, read, &oi, None, &store);
        let reads = take_subreads(&mut pg);
        assert_eq!(reads.len(), 2);
        for read in reads {
            let sh = read.1.pgid.shard.0 as usize;
            let oi = if sh == 0 {
                oi.clone()
            } else {
                // The nonprimary shard still holds its older generation and has no shard_versions of its own.
                replwire::ObjectInfo {
                    version: old,
                    shard_versions: BTreeMap::new(),
                    ..oi.clone()
                }
            };
            answer_subread(&mut pg, read, &oi, Some(shards[sh].clone()), &store);
        }
        assert!(
            !pg.missing.contains(&oid),
            "the two expected shard generations are compatible"
        );
        for a in std::mem::take(&mut pg.out) {
            if let Action::Persist { txn, .. } = a {
                store.submit(pg.spg, &txn);
            }
        }
        assert_eq!(store.object_version(pg.spg, &oid), Ok(current));
        assert_eq!(store.ec_read(pg.spg, &oid, 0, 4096).unwrap().0, shards[0]);
    }

    #[test]
    fn a_version_mismatch_is_visible_and_never_pushes_an_unproven_generation() {
        for (need, have, head) in [
            (
                crate::damage::NEED_ANY,
                Eversion::new(4, 1),
                Eversion::new(4, 2),
            ),
            (
                Eversion::new(4, 2),
                Eversion::new(4, 1),
                Eversion::new(4, 2),
            ),
            (
                Eversion::new(4, 1),
                Eversion::new(4, 1),
                Eversion::new(4, 2),
            ),
            (
                Eversion::new(4, 1),
                Eversion::new(4, 3),
                Eversion::new(4, 2),
            ),
        ] {
            let mut pg = pg_with(true);
            let oid = Hobject::new(b"mismatch", SnapId::NOSNAP, 7, 1, b"");
            pg.log.append(pgwire::LogEntry::new(
                pgwire::LogOp::MODIFY,
                oid.clone(),
                head,
                Eversion::default(),
            ));
            let mut store = store_of(&pg);
            let oi = replwire::ObjectInfo {
                version: have,
                ..Default::default()
            };
            store
                .pgs
                .get_mut(&pg.spg)
                .unwrap()
                .objects
                .insert(oid.clone(), memobj(&oi, &[]));
            let target = PgShard {
                osd: 1,
                shard: ShardId(1),
            };
            pg.ec_recov_start(oid.clone(), need, vec![(target, false)], &store);
            assert!(!pg.ep.recov.ops.contains_key(&oid));
            if have < head {
                assert_eq!(
                    pg.missing.get(&oid).expect("older source is missing").need,
                    head
                );
                assert!(
                    pg.ep.recov.failed.is_empty(),
                    "retry another source immediately"
                );
                assert!(pg.rec.wants);
            } else {
                assert!(pg.ep.recov.failed.contains_key(&oid));
                assert!(
                    !pg.missing.contains(&oid),
                    "an unproven newer copy is not marked damaged"
                );
            }
            assert_eq!(pg.counters.errors.get("ec recovery failed"), Some(&1));
            assert!(pg.notes.iter().any(|n| n.contains("mismatch")
                && n.contains("local version")
                && n.contains("needed")));
            assert!(!pg.out.iter().any(
                |a| matches!(a, Action::Send(s) if matches!(s.body, Body::Repl(ReplMsg::Push(_))))
            ));
        }
    }

    #[test]
    fn activation_reconciliation_persists_a_phantom_need_for_full_recovery() {
        let mut pg = pg_with(true);
        let oid = Hobject::new(b"persisted", SnapId::NOSNAP, 7, 1, b"");
        let version = Eversion::new(4, 1);
        pg.log.append(pgwire::LogEntry::new(
            pgwire::LogOp::MODIFY,
            oid.clone(),
            version,
            Eversion::default(),
        ));
        pg.info.last_update = version;
        pg.missing
            .add(oid.clone(), Eversion::new(4, 2), Eversion::new(4, 2), false);
        let mut store = store_of(&pg);
        let mut initial = Vec::new();
        pg.missing.take_ops(&mut initial);
        store.submit(pg.spg, &StoreTxn { ops: initial });
        assert!(!pg.missing.is_dirty());
        pg.ec_reconcile_missing();
        assert!(
            pg.missing.is_dirty(),
            "a loaded item needs a fresh persistence delta"
        );
        pg.flush(Pending::Plain);
        let mut durable = false;
        for action in std::mem::take(&mut pg.out) {
            if let Action::Persist { txn, .. } = action {
                store.submit(pg.spg, &txn);
                durable = true;
            }
        }
        assert!(durable);
        let item = &store.pgs[&pg.spg].p.missing.missing[&oid];
        assert_eq!((item.need, item.have), (version, Eversion::default()));
        assert!(
            pg.missing.contains(&oid),
            "repair does not claim the shard is already recovered"
        );
    }

    #[test]
    fn info_only_activation_repairs_a_persisted_np_missing_entry() {
        let base = pg_with(true);
        let spg = SpgT {
            shard: ShardId(1),
            ..base.spg
        };
        let mut cfg = Config::new(1);
        cfg.ec_enable = ec::EcEnable::All;
        let mut pg = Pg::blank(Arc::new(cfg), spg, base.map.clone(), PgInfo::new(spg));
        pg.acting = vec![0, 1, 2];
        pg.up = pg.acting.clone();
        pg.acting_primary = 0;
        pg.up_primary = 0;
        pg.refresh_ecb();
        pg.st = St::Stray;
        let oid = Hobject::new(b"info-only", SnapId::NOSNAP, 7, 1, b"");
        let version = Eversion::new(4, 1);
        pg.log.append(pgwire::LogEntry::new(
            pgwire::LogOp::MODIFY,
            oid.clone(),
            version,
            Eversion::default(),
        ));
        pg.info.last_update = version;
        pg.missing
            .add(oid.clone(), Eversion::new(4, 2), Eversion::default(), false);
        let mut info = pg.info.clone();
        info.last_complete = version;
        let message = pgwire::MOSDPGInfo2 {
            spgid: spg,
            epoch_sent: 5,
            min_epoch: 5,
            info,
            lease: None,
            lease_ack: None,
        };
        let mut store = store_of(&pg);
        let mut initial = Vec::new();
        pg.missing.take_ops(&mut initial);
        store.submit(pg.spg, &StoreTxn { ops: initial });
        assert!(!pg.missing.is_dirty());
        pg.handle_msg(
            SEC,
            Inbound {
                ingress: Default::default(),
                from: 0,
                tid: 1,
                prio: 0,
                body: Box::new(Body::Peering(message.into())),
            },
            &store,
        );
        assert_eq!(pg.st, St::ReplicaActive);
        assert_eq!(pg.missing.get(&oid).unwrap().need, version);
        for action in std::mem::take(&mut pg.out) {
            if let Action::Persist { token, txn, .. } = action {
                store.submit(pg.spg, &txn);
                pg.on_commit(SEC, token, &store);
            }
        }
        assert_eq!(store.pgs[&spg].p.missing.missing[&oid].need, version);
        // The primary sends its actual authoritative object. The replica must
        // durably clear the repaired missing entry before acknowledging the push.
        let mut source = base;
        all_members(&mut source);
        source.log.append(pgwire::LogEntry::new(
            pgwire::LogOp::MODIFY,
            oid.clone(),
            version,
            Eversion::default(),
        ));
        source.info.last_update = version;
        let target = pg.me;
        source.prim.peer_missing.entry(target).or_default().add(
            oid.clone(),
            version,
            Eversion::default(),
            false,
        );
        let mut source_store = store_of(&source);
        let oi = replwire::ObjectInfo {
            version,
            ..Default::default()
        };
        source_store
            .pgs
            .get_mut(&source.spg)
            .unwrap()
            .objects
            .insert(oid.clone(), memobj(&oi, &[]));
        source.ec_recov_start(oid.clone(), version, vec![(target, false)], &source_store);
        let (tid, prio, push) = std::mem::take(&mut source.out)
            .into_iter()
            .find_map(|a| {
                if let Action::Send(s) = a
                    && let Body::Repl(ReplMsg::Push(m)) = s.body
                {
                    Some((s.tid, s.prio, m))
                } else {
                    None
                }
            })
            .expect("authoritative push");
        pg.handle_msg(
            SEC,
            Inbound {
                ingress: Default::default(),
                from: 0,
                tid,
                prio,
                body: Box::new(Body::Repl(ReplMsg::Push(push))),
            },
            &store,
        );
        for _ in 0..10 {
            if pg.out.is_empty() {
                break;
            }
            for action in std::mem::take(&mut pg.out) {
                match action {
                    Action::Persist { token, txn, .. } => {
                        store.submit(pg.spg, &txn);
                        pg.on_commit(SEC, token, &store);
                    }
                    Action::Send(s) => {
                        if let Body::Repl(ReplMsg::PushReply(reply)) = s.body {
                            source.on_push_reply(1, s.tid, s.prio, reply, &source_store);
                        }
                    }
                    _ => {}
                }
            }
        }
        assert!(!store.pgs[&spg].p.missing.missing.contains_key(&oid));
        let restored: replwire::ObjectInfo =
            denc::from_slice(&store.pgs[&spg].objects[&oid].xattrs[b"_".as_slice()]).unwrap();
        assert_eq!(restored.version, version);
        assert!(source.prim.peer_missing[&target].is_empty());
        assert!(!source.ep.recov.ops.contains_key(&oid));
        assert!(!source.needs_recovery());
        source.ec_recovery_step(&source_store);
        assert_eq!(source.st, St::Primary(PSt::Active(ASt::Recovered)));
        // Clean is published only after its ordered recovery-complete fence.
        for action in std::mem::take(&mut source.out) {
            if let Action::Persist { token, txn, .. } = action {
                source_store.submit(source.spg, &txn);
                source.on_commit(SEC, token, &source_store);
            }
        }
        assert_eq!(source.st, St::Primary(PSt::Active(ASt::Clean)));
    }

    fn op(state: RecState) -> RecOp {
        RecOp {
            version: Eversion::new(4, 1),
            size: 0,
            attrs: BTreeMap::new(),
            ri: ObjectRecoveryInfo::default(),
            targets: vec![(
                PgShard {
                    osd: 0,
                    shard: ShardId(0),
                },
                false,
            )],
            next_stripe: 0,
            nstripes: 0,
            first: true,
            state,
            joiners: Vec::new(),
            omap: None,
            no_repair: false,
            read: None,
        }
    }

    /// A recovery deferred while its chunk read was in flight (`cancel_inflight` drops the op, not the read) and started
    /// again for the same object: the late read must not be taken as the new op's chunk. Here the new op still waits
    /// for the attributes of a source (size 0, no object_info): taking the stripes would install them as the complete
    /// object without attributes and mark it recovered.
    #[test]
    fn a_late_read_of_a_cancelled_recovery_is_not_the_new_ops_chunk() {
        let mut pg = pg();
        let store = MemStore::new();
        let soid = Hobject::new(b"obj", SnapId::NOSNAP, 7, 1, b"");
        let v = Eversion::new(4, 1);
        pg.missing.add(soid.clone(), v, Eversion::default(), false);
        let asked = Asked {
            tid: 9,
            osd: 1,
            shard: ShardId(1),
            epoch: 5,
        };
        pg.ep
            .recov
            .ops
            .insert(soid.clone(), op(RecState::NeedAttrs(asked)));
        // the old op's read #2
        pg.ec_recov_read_done(soid.clone(), 2, Ok(vec![7u8; 2 * 8192]), &store);
        assert!(pg.missing.contains(&soid), "not recovered by a stale read");
        assert!(
            !pg.txn
                .iter()
                .any(|o| matches!(o, StoreOp::RecoveryTxn { .. })),
            "nothing applied"
        );
        assert_eq!(pg.ep.recov.ops[&soid].state, RecState::NeedAttrs(asked));
        // the new op reads the same span (object changed meanwhile) with its own read #3: the old read and a late error
        // of it are no replies to it
        {
            let o = pg.ep.recov.ops.get_mut(&soid).unwrap();
            o.state = RecState::Reading;
            o.read = Some(3);
        }
        pg.ec_recov_read_done(soid.clone(), 2, Ok(vec![7u8; 2 * 8192]), &store);
        pg.ec_recov_read_done(soid.clone(), 2, Err(5), &store);
        pg.ec_recov_repair_done(soid.clone(), 0, 2, Ok(vec![7u8; 4096]), &store);
        assert_eq!(pg.ep.recov.ops[&soid].state, RecState::Reading);
        assert_eq!(pg.ep.recov.ops[&soid].read, Some(3));
        assert!(pg.missing.contains(&soid));
        // its own read is taken, once
        pg.ec_recov_read_done(soid.clone(), 3, Err(5), &store);
        assert!(pg.ep.recov.ops.get(&soid).is_none_or(|o| o.read != Some(3)));
    }

    #[test]
    fn cancelled_ec_push_replies_do_not_advance_restarted_recovery() {
        for (optimized, echoes_tid) in [(false, false), (false, true), (true, false), (true, true)]
        {
            let mut pg = pg_with(optimized);
            all_members(&mut pg);
            let stripe = pg.ecb().unwrap().s;
            Arc::make_mut(&mut pg.cfg).recovery_max_chunk = stripe;
            let soid = Hobject::new(b"two-chunk", SnapId::NOSNAP, 7, 1, b"");
            let target = PgShard {
                osd: 1,
                shard: ShardId(1),
            };
            if echoes_tid {
                pg.nv_peers = Arc::new([target.osd].into_iter().collect());
            }
            let v = Eversion::new(4, 1);
            pg.prim.peer_missing.entry(target).or_default().add(
                soid.clone(),
                v,
                Eversion::default(),
                false,
            );
            let mut store = store_of(&pg);
            let oi = replwire::ObjectInfo {
                soid: soid.clone(),
                version: v,
                size: 2 * stripe,
                ..Default::default()
            };
            store
                .pgs
                .get_mut(&pg.spg)
                .unwrap()
                .objects
                .insert(soid.clone(), memobj(&oi, &[]));
            let finish_read = |pg: &mut Pg| {
                // Supply the decoded stripe as in `drive_full`. Hold the outgoing push's reply until requested.
                let id = pg.ep.recov.ops[&soid].read.expect("reading a stripe");
                pg.ec_recov_read_done(soid.clone(), id, Ok(vec![0; stripe as usize]), &store);
                pg.take_actions()
                    .into_iter()
                    .find_map(|a| {
                        let Action::Send(s) = a else { return None };
                        let Body::Repl(ReplMsg::Push(m)) = s.body else {
                            return None;
                        };
                        assert_eq!(s.to, target.osd);
                        assert_eq!(m.pgid.shard, target.shard);
                        Some((s.tid, s.prio, m))
                    })
                    .expect("a remote push")
            };
            let acknowledge = |pg: &mut Pg, (tid, prio, m): (u64, u16, replwire::MOSDPGPush)| {
                pg.on_push_reply(
                    target.osd,
                    if echoes_tid { tid } else { 0 },
                    prio,
                    MOSDPGPushReply {
                        pgid: pg.spg,
                        map_epoch: m.map_epoch,
                        min_epoch: m.min_epoch,
                        from: target,
                        replies: vec![replwire::PushReplyOp { soid: soid.clone() }],
                        ..Default::default()
                    },
                    &store,
                );
            };

            assert!(pg.ec_recov_start(soid.clone(), v, vec![(target, false)], &store));
            let cancelled = finish_read(&mut pg);
            pg.local_preempted(SEC, false);
            assert!(!pg.ep.recov.ops.contains_key(&soid));
            pg.st = St::Primary(PSt::Active(ASt::Recovering)); // reservation granted again
            assert!(pg.ec_recov_start(soid.clone(), v, vec![(target, false)], &store));
            let first = finish_read(&mut pg);
            assert_eq!(first.2.min_epoch, cancelled.2.min_epoch);
            assert!(first.2.pushes[0].before_progress.first);
            assert!(!first.2.pushes[0].after_progress.is_complete());

            acknowledge(&mut pg, cancelled);
            assert!(
                matches!(pg.ep.recov.ops[&soid].state, RecState::Pushing(_)),
                "the cancelled acknowledgement cannot advance the replacement's first chunk"
            );
            acknowledge(&mut pg, first.clone());
            let final_chunk = finish_read(&mut pg);
            assert!(final_chunk.2.pushes[0].after_progress.is_complete());
            if echoes_tid {
                acknowledge(&mut pg, first); // a reply for the previous chunk of this attempt
            }
            pg.ec_recovery_step(&store);
            assert!(pg.prim.peer_missing[&target].contains(&soid));
            assert_eq!(pg.st, St::Primary(PSt::Active(ASt::Recovering)));

            acknowledge(&mut pg, final_chunk);
            assert!(!pg.prim.peer_missing[&target].contains(&soid));
            assert!(!pg.ep.recov.ops.contains_key(&soid));
        }
    }

    #[test]
    fn classic_ec_push_replies_survive_pool_disable_and_reload() {
        use crate::pgset::PgSet;

        enum OldAck {
            AfterRestart,
            WhileUnloaded,
            HeldBeforeUnload,
        }

        for delivery in [
            OldAck::AfterRestart,
            OldAck::WhileUnloaded,
            OldAck::HeldBeforeUnload,
        ] {
            let fixture = pg();
            let spg = fixture.spg;
            let epoch = fixture.map.epoch();
            let stripe = fixture.ecb().unwrap().s;
            let oid = Hobject::new(b"reload-push", SnapId::NOSNAP, 7, 1, b"");
            let v = Eversion::new(4, 1);
            let target = PgShard {
                osd: 1,
                shard: ShardId(1),
            };
            let mut store = store_of(&fixture);
            let disk = store.pgs.get_mut(&spg).unwrap();
            disk.p.epoch = epoch;
            disk.objects.insert(
                oid.clone(),
                memobj(
                    &replwire::ObjectInfo {
                        soid: oid.clone(),
                        version: v,
                        size: 2 * stripe,
                        ..Default::default()
                    },
                    &[],
                ),
            );
            let mut cfg = Config::new(0);
            cfg.ec_enable = ec::EcEnable::All;
            cfg.ec_primary = true;
            cfg.recovery_max_chunk = stripe;
            cfg.recovery_mclock = false;
            cfg.recovery_op_priority = 3;
            cfg.skip_past_bounds_check = true;
            let mut set = PgSet::new(cfg);
            set.add_map(fixture.map_handle());
            let _ = set.load_pgs(0, &store);

            let start = |set: &mut PgSet| {
                let pg = set.pg_mut(spg).unwrap();
                // Supply the result of peering and reservation again after the actual reload.
                pg.st = St::Primary(PSt::Active(ASt::Recovering));
                all_members(pg);
                pg.prim.peer_missing.entry(target).or_default().add(
                    oid.clone(),
                    v,
                    Eversion::default(),
                    false,
                );
                assert!(pg.ec_recov_start(oid.clone(), v, vec![(target, false)], &store));
            };
            let send_chunk = |set: &mut PgSet| {
                let (_, actions) = set
                    .with_pg(0, spg, &store, |pg| {
                        let id = pg.ep.recov.ops[&oid].read.expect("reading a stripe");
                        pg.ec_recov_read_done(
                            oid.clone(),
                            id,
                            Ok(vec![0; stripe as usize]),
                            &store,
                        );
                    })
                    .unwrap();
                actions
                    .into_iter()
                    .find_map(|a| {
                        let Action::Send(s) = a else { return None };
                        let Body::Repl(ReplMsg::Push(m)) = s.body else {
                            return None;
                        };
                        assert_eq!(s.to, target.osd);
                        assert_eq!(m.pgid.shard, target.shard);
                        (m.pushes[0].soid == oid).then_some((s.tid, s.prio, m))
                    })
                    .expect("a recovery push")
            };
            let reply = |prio, m: &replwire::MOSDPGPush| Inbound {
                ingress: Default::default(),
                from: target.osd,
                tid: 0,
                prio,
                body: Box::new(Body::Repl(ReplMsg::PushReply(MOSDPGPushReply {
                    pgid: spg,
                    map_epoch: m.map_epoch,
                    min_epoch: m.min_epoch,
                    from: target,
                    replies: vec![replwire::PushReplyOp { soid: oid.clone() }],
                    ..Default::default()
                }))),
            };

            start(&mut set);
            let (old_tid, old_prio, old) = send_chunk(&mut set);
            assert_eq!(old_prio, 3);
            let old_instance = set.pg(spg).unwrap().counters.work_generation;
            set.pg_mut(spg).unwrap().local_preempted(0, false);
            if matches!(delivery, OldAck::HeldBeforeUnload) {
                set.pg_mut(spg)
                    .unwrap()
                    .hold_released(reply(old_prio, &old));
            }
            let _ = set.set_ec_enable(0, ec::EcEnable::Off, &store);
            assert!(set.pg(spg).is_none(), "the old PG was unloaded");
            if matches!(delivery, OldAck::WhileUnloaded) {
                let _ = set.handle_msg(0, reply(old_prio, &old), &store);
            }
            set.set_recovery_message_priority(false, 9);
            let _ = set.set_ec_enable(0, ec::EcEnable::All, &store);
            assert_ne!(set.pg(spg).unwrap().counters.work_generation, old_instance);
            start(&mut set);
            let (first_tid, first_prio, first) = send_chunk(&mut set);
            assert_eq!(first.min_epoch, old.min_epoch);
            assert!(first.pushes[0].before_progress.first);
            assert!(!first.pushes[0].after_progress.is_complete());
            if matches!(delivery, OldAck::AfterRestart) {
                let _ = set.handle_msg(0, reply(old_prio, &old), &store);
                assert!(
                    matches!(
                        &set.pg(spg).unwrap().ep.recov.ops[&oid].state,
                        RecState::Pushing(pending) if pending.get(&target) == Some(&first_tid)
                    ),
                    "the old ack must leave the replacement's first chunk outstanding"
                );
            }
            let expected_prio = if matches!(delivery, OldAck::AfterRestart) {
                old_prio
            } else {
                9
            };
            assert_eq!(first_prio, expected_prio);
            assert_ne!(first_tid, old_tid);
            let _ = set.handle_msg(0, reply(first_prio, &first), &store);
            let (_, final_prio, final_chunk) = send_chunk(&mut set);
            assert!(final_chunk.pushes[0].after_progress.is_complete());
            assert!(set.pg(spg).unwrap().prim.peer_missing[&target].contains(&oid));
            let _ = set.handle_msg(0, reply(final_prio, &final_chunk), &store);
            assert!(!set.pg(spg).unwrap().prim.peer_missing[&target].contains(&oid));
        }
    }

    #[test]
    fn recovery_delete_waits_for_a_superseded_ec_rebuild() {
        let mut pg = pg();
        pg.state = pgwire::state::ACTIVE;
        pg.ec_lead_cfg = true;
        pg.rec.cap = 2;
        pg.rec.burst = 2;
        all_members(&mut pg);
        let target_shard = PgShard {
            osd: 1,
            shard: ShardId(1),
        };
        let source_shard = PgShard {
            osd: 2,
            shard: ShardId(2),
        };
        let replica = |p: PgShard| {
            let spg = SpgT {
                shard: p.shard,
                ..pg.spg
            };
            let mut replica = Pg::blank(
                Arc::new(Config::new(p.osd)),
                spg,
                pg.map.clone(),
                PgInfo::new(spg),
            );
            replica.acting_primary = pg.me.osd;
            replica.st = St::ReplicaActive;
            replica
        };
        let mut target = replica(target_shard);
        let mut source = replica(source_shard);
        pg.prim.async_recovery_targets.insert(target_shard);

        let soid = Hobject::new(b"delete-during-rebuild", SnapId::NOSNAP, 7, 1, b"");
        let have = Eversion::new(4, 1);
        let old = Eversion::new(4, 2);
        pg.log.append(pgwire::LogEntry::new(
            pgwire::LogOp::MODIFY,
            soid.clone(),
            old,
            have,
        ));
        pg.info.last_update = old;
        pg.prim
            .peer_missing
            .entry(target_shard)
            .or_insert_with(|| MissingSet::new(true))
            .add(soid.clone(), old, have, false);
        target.missing.add(soid.clone(), old, have, false);

        let be = pg.ecb().unwrap();
        let mut store = MemStore::new();
        let shard_data = vec![0; be.c as usize];
        let mut hinfo = ec::HashInfo::new(be.n());
        hinfo.append(0, &[shard_data.as_slice(); 3]).unwrap();
        let attrs = [(ec::HINFO_KEY.as_bytes(), hinfo.encode())];
        for (spg, v) in [(pg.spg, old), (source.spg, old), (target.spg, have)] {
            store.submit(
                spg,
                &StoreTxn {
                    ops: vec![StoreOp::CreatePg],
                },
            );
            let mut oi = replwire::ObjectInfo::new(soid.clone());
            oi.version = v;
            oi.size = be.s;
            let mut obj = memobj(&oi, &attrs);
            obj.data.clone_from(&shard_data);
            store
                .pgs
                .get_mut(&spg)
                .unwrap()
                .objects
                .insert(soid.clone(), obj);
        }
        let take_send = |pg: &mut Pg, to, matches_body: fn(&Body) -> bool| {
            pg.out
                .extract_if(
                    ..,
                    |a| matches!(a, Action::Send(s) if s.to == to && matches_body(&s.body)),
                )
                .find_map(|a| match a {
                    Action::Send(s) => Some(s),
                    _ => None,
                })
                .expect("expected outbound message")
        };

        // Read the old bytes on the surviving shard now, then hold its reply across the delete.
        pg.ec_recovery_step(&store);
        let primary = pg.me.osd;
        let read = take_send(&mut pg, source.me.osd, |b| {
            matches!(b, Body::Ec(ecwire::EcMsg::Read(_)))
        });
        let Body::Ec(ecwire::EcMsg::Read(read)) = read.body else {
            unreachable!()
        };
        let rebuild = &pg.ep.recov.ops[&soid];
        assert_eq!(rebuild.version, old);
        let read_id = rebuild.read.expect("read in flight");
        let mut probe = crate::held::Probe::default();
        assert!(
            source
                .on_ec_read(primary, read, &store, &mut probe)
                .is_none()
        );
        let delayed = take_send(&mut source, primary, |b| {
            matches!(b, Body::Ec(ecwire::EcMsg::ReadReply(_)))
        });
        let Body::Ec(ecwire::EcMsg::ReadReply(delayed)) = delayed.body else {
            unreachable!()
        };
        assert!(
            delayed.op.buffers_read.contains_key(&soid),
            "source read the old shard"
        );

        let mut txn = Transaction::new();
        let cx = txn.coll(&CollT::Pg(pg.spg));
        let ox = txn.obj(&Ghobject::head(soid.clone(), pg.spg.shard));
        txn.push(cx, TxnOp::Remove { oid: ox });
        let req = WriteReq {
            entries: vec![WriteEntry {
                op: pgwire::LogOp::DELETE,
                soid: soid.clone(),
                user_version: 0,
                mtime: Default::default(),
                snaps: vec![],
                return_code: 0,
                op_returns: vec![],
                prior: None,
            }],
            txn_data: txn.encode_v9().unwrap().into(),
            ..Default::default()
        };
        let tid = pg.submit_write(SEC, req, &store).expect("delete accepted");
        let delete = pg.log.head();
        assert!(delete > old);
        let write = take_send(&mut pg, target.me.osd, |b| {
            matches!(b, Body::Ec(ecwire::EcMsg::Write(_)))
        });
        let Body::Ec(ecwire::EcMsg::Write(write)) = write.body else {
            unreachable!()
        };
        assert!(write.op.backfill_or_async_recovery);
        assert!(
            target
                .on_ec_write(primary, tid, write, &store, &mut probe)
                .is_none()
        );
        let commit = |pg: &mut Pg, store: &mut MemStore| {
            for a in std::mem::take(&mut pg.out) {
                if let Action::Persist { token, txn, .. } = a {
                    store.submit(pg.spg, &txn);
                    pg.on_commit(SEC, token, store);
                }
            }
        };
        commit(&mut target, &mut store);
        let pending_delete = |item: &pgwire::MissingItem| (item.need, item.is_delete());
        assert_eq!(
            target.missing.get(&soid).map(pending_delete),
            Some((delete, true))
        );
        assert_eq!(store.object_version(target.spg, &soid), Ok(have));

        assert!(pg.rec_start_max(1) > 1, "room for the delete in this pass");
        pg.ec_recovery_step(&store);
        assert!(
            pg.rec.deletes.is_empty()
                && !pg.out.iter().any(|a| matches!(
                    a, Action::Send(s) if matches!(s.body, Body::Repl(ReplMsg::RecoveryDelete(_)))
                )),
            "delete waits for the rebuild"
        );
        assert_eq!(pg.ep.recov.ops[&soid].read, Some(read_id));
        pg.on_ec_read_reply(source.me.osd, delayed, &store);
        assert!(
            !pg.ep.recov.ops.contains_key(&soid),
            "superseded rebuild dropped"
        );
        assert!(
            !pg.out.iter().any(|a| matches!(
                a, Action::Send(s) if matches!(s.body, Body::Repl(ReplMsg::Push(_)))
            )),
            "no stale push"
        );
        assert_eq!(
            pg.prim.peer_missing[&target_shard]
                .get(&soid)
                .map(pending_delete),
            Some((delete, true))
        );
        assert_eq!(
            target.missing.get(&soid).map(pending_delete),
            Some((delete, true))
        );

        pg.ec_recovery_step(&store);
        let remove = take_send(&mut pg, target.me.osd, |b| {
            matches!(b, Body::Repl(ReplMsg::RecoveryDelete(_)))
        });
        let Body::Repl(ReplMsg::RecoveryDelete(msg)) = remove.body else {
            unreachable!()
        };
        assert_eq!(msg.objects, vec![(soid.clone(), delete)]);
        target.on_recovery_delete(primary, remove.tid, remove.prio, msg.objects, msg.min_epoch);
        commit(&mut target, &mut store);
        let reply = take_send(&mut target, primary, |b| {
            matches!(b, Body::Repl(ReplMsg::RecoveryDeleteReply(_)))
        });
        let Body::Repl(ReplMsg::RecoveryDeleteReply(reply)) = reply.body else {
            unreachable!()
        };
        assert!(pg.prim.peer_missing[&target_shard].contains(&soid));
        pg.on_recovery_delete_reply(target.me.osd, reply.from.shard, reply.objects);
        assert!(pg.rec.deletes.is_empty());
        assert!(!pg.prim.peer_missing[&target_shard].contains(&soid));
        assert!(!target.missing.contains(&soid));
        assert!(!store.pgs[&target.spg].p.missing.missing.contains_key(&soid));
        assert!(!store.objects(target.spg).contains_key(&soid));
    }

    /// A local copy whose recovery info does not decode (here a clone whose head snapset is garbage) fails the object:
    /// a default `ObjectRecoveryInfo` would push an empty snap set and recovery would install a wrong snap mapping.
    #[test]
    fn a_corrupt_local_recovery_info_fails_the_object() {
        let mut pg = pg();
        let mut store = store_of(&pg);
        let v = Eversion::new(4, 1);
        let head = Hobject::new(b"obj", SnapId::NOSNAP, 7, 1, b"");
        let clone = Hobject::new(b"obj", SnapId(3), 7, 1, b"");
        let oi = replwire::ObjectInfo {
            version: v,
            size: 0,
            ..Default::default()
        };
        let p = store.pgs.get_mut(&pg.spg).unwrap();
        p.objects
            .insert(head.clone(), memobj(&oi, &[(b"snapset", vec![0xff; 16])]));
        p.objects.insert(clone.clone(), memobj(&oi, &[]));
        // the peer shard 1 needs this object: our shard is current, so the push is built from the local copy
        let peer = PgShard {
            osd: 1,
            shard: ShardId(1),
        };
        pg.ec_recov_start(clone.clone(), v, vec![(peer, false)], &store);
        assert!(
            pg.ep.recov.ops.is_empty(),
            "a damaged local copy is not pushed"
        );
        assert!(
            !pg.out.iter().any(|a| matches!(a, Action::Send(s)
                if matches!(&s.body, Body::Repl(ReplMsg::Push(_))))),
            "no push for a damaged local copy"
        );
        assert!(
            pg.ep.recov.failed.contains_key(&clone),
            "retried, not silently recovered"
        );
        assert_eq!(
            pg.counters.errors.get("ec recovery failed").copied(),
            Some(1)
        );
    }

    /// A clone we miss is rebuilt from the shards; its snap mapper entry (here and on every target) comes from the
    /// SnapSet pushed with it, which only the head holds. A default SnapSet maps no snap: snap trimming would never find
    /// the clone (space leak, the snapshot data stays forever). The head's SnapSet travels with the push; while our head
    /// is missing too the clone waits for it.
    #[test]
    fn a_rebuilt_clone_carries_its_heads_snapset() {
        let mut pg = pg();
        all_members(&mut pg);
        let mut store = store_of(&pg);
        let v = Eversion::new(4, 2);
        let head = Hobject::new(b"snapped", SnapId::NOSNAP, 7, 1, b"");
        let clone = Hobject::new(b"snapped", SnapId(3), 7, 1, b"");
        let ss = replwire::SnapSet {
            seq: 5,
            clones: vec![SnapId(3)],
            clone_snaps: BTreeMap::from([(SnapId(3), vec![SnapId(3), SnapId(2)])]),
            ..Default::default()
        };
        let hoi = replwire::ObjectInfo {
            version: Eversion::new(4, 3),
            size: 0,
            ..Default::default()
        };
        store.pgs.get_mut(&pg.spg).unwrap().objects.insert(
            head.clone(),
            memobj(&hoi, &[(b"snapset", denc::to_vec(&ss).unwrap())]),
        );
        pg.missing.add(clone.clone(), v, Eversion::default(), false);
        let coi = replwire::ObjectInfo {
            version: v,
            size: 0,
            ..Default::default()
        };
        let me = pg.me;
        let pc = PgShard {
            osd: 2,
            shard: ShardId(2),
        };
        pg.ec_recov_start(clone.clone(), v, vec![(me, false), (pc, false)], &store);
        let (pushes, _) = drive(&mut pg, &store, &clone, Some((&coi, b"", &BTreeMap::new())));
        assert!(!pg.missing.contains(&clone), "{:?}", pg.notes);
        let snaps = pushes
            .iter()
            .map(|(_, p)| p.recovery_info.ss.clone_snaps.clone())
            .next()
            .expect("a push");
        assert_eq!(snaps, ss.clone_snaps, "the push maps the clone's snaps");
    }

    /// Our head is missing too: its SnapSet is stale or absent, the clone waits until the head is recovered.
    #[test]
    fn a_clone_waits_for_the_missing_head_of_the_primary() {
        let mut pg = pg();
        all_members(&mut pg);
        let store = store_of(&pg);
        let v = Eversion::new(4, 2);
        let head = Hobject::new(b"snapped", SnapId::NOSNAP, 7, 1, b"");
        let clone = Hobject::new(b"snapped", SnapId(3), 7, 1, b"");
        pg.missing.add(clone.clone(), v, Eversion::default(), false);
        pg.missing.add(
            head.clone(),
            Eversion::new(4, 3),
            Eversion::default(),
            false,
        );
        pg.rec.cap = 8;
        pg.rec.burst = usize::MAX;
        pg.ec_recovery_step(&store);
        assert!(
            !pg.ep.recov.ops.contains_key(&clone),
            "the clone is rebuilt before its head"
        );
        assert!(pg.ep.recov.ops.contains_key(&head), "the head goes first");
    }

    /// Drive recovery with zero-filled peer shards and ack every push. Data replies carry `src`'s object_info,
    /// or the local copy's attributes when all shards share its generation. Metadata-only reads use `src`
    /// (`oi`, header, entries), with omap paged as a source serves it. Returns the pushes and omap start keys in order.
    #[expect(clippy::type_complexity)]
    fn drive(
        pg: &mut Pg,
        store: &MemStore,
        soid: &Hobject,
        src: Option<(&replwire::ObjectInfo, &[u8], &BTreeMap<Vec<u8>, Vec<u8>>)>,
    ) -> (Vec<(PgShard, PushOp)>, Vec<Vec<u8>>) {
        let (pushes, starts, _) = drive_full(pg, store, soid, src, &[]);
        (pushes, starts)
    }

    /// [`drive`] with `extra` attrs on the source shard's attribute reply (besides `_`), also returning the store ops our
    /// own shard's local applies persisted.
    #[expect(clippy::type_complexity)]
    fn drive_full(
        pg: &mut Pg,
        store: &MemStore,
        soid: &Hobject,
        src: Option<(&replwire::ObjectInfo, &[u8], &BTreeMap<Vec<u8>, Vec<u8>>)>,
        extra: &[(&[u8], Vec<u8>)],
    ) -> (
        Vec<(PgShard, PushOp)>,
        Vec<Vec<u8>>,
        Vec<crate::store::StoreOp>,
    ) {
        let (mut pushes, mut starts, mut persisted) = (Vec::new(), Vec::new(), Vec::new());
        for _ in 0..10_000 {
            if !pg.ep.recov.ops.contains_key(soid) {
                for a in &pg.out {
                    if let Action::Persist { txn, .. } = a {
                        persisted.extend(txn.ops.iter().cloned());
                    }
                }
                return (pushes, starts, persisted);
            }
            let mut acted = false;
            for a in std::mem::take(&mut pg.out) {
                if let Action::Persist { txn, .. } = &a {
                    persisted.extend(txn.ops.iter().cloned());
                }
                let Action::Send(s) = a else {
                    continue;
                };
                if matches!(
                    s.body,
                    Body::Repl(ReplMsg::Push(_)) | Body::Ec(ecwire::EcMsg::Read(_))
                ) {
                    // NT-flags-04: recovery pushes and sub-reads carry the recovery class, never 127 ("immediate")
                    assert_eq!(s.prio, pg.recovery_message_priority(), "{:?}", s.body);
                }
                match s.body {
                    Body::Repl(ReplMsg::Push(m)) => {
                        let from = PgShard {
                            osd: s.to,
                            shard: m.pgid.shard,
                        };
                        pushes.extend(m.pushes.into_iter().map(|p| (from, p)));
                        let reply = MOSDPGPushReply {
                            pgid: m.pgid,
                            map_epoch: m.map_epoch,
                            replies: vec![replwire::PushReplyOp { soid: soid.clone() }],
                            cost: 0,
                            from,
                            min_epoch: m.min_epoch,
                        };
                        pg.on_push_reply(s.to, s.tid, s.prio, reply, store);
                        acted = true;
                    }
                    Body::Ec(ecwire::EcMsg::Read(m))
                        if m.op.to_read.contains_key(soid)
                            || m.op.attrs_to_read.contains(soid)
                            || m.op.omap_read_from.contains_key(soid) =>
                    {
                        let ranges = m.op.to_read.get(soid);
                        let mut r = ecwire::ECSubReadReply {
                            from: PgShard {
                                osd: s.to,
                                shard: m.pgid.shard,
                            },
                            tid: m.op.tid,
                            ..Default::default()
                        };
                        if m.op.attrs_to_read.contains(soid) {
                            let mut a = if let Some((oi, ..)) = src {
                                BTreeMap::from([(b"_".to_vec(), denc::to_vec(oi).unwrap())])
                            } else {
                                assert!(
                                    ranges.is_some(),
                                    "attribute discovery needs a remote source"
                                );
                                store
                                    .ec_getattrs(pg.spg, soid)
                                    .expect("local source attributes")
                            };
                            a.extend(extra.iter().map(|(k, v)| (k.to_vec(), v.clone())));
                            r.attrs_read.insert(soid.clone(), a);
                        }
                        if let Some(ranges) = ranges {
                            r.buffers_read.insert(
                                soid.clone(),
                                ranges
                                    .iter()
                                    .map(|&(off, len, _)| (off, vec![0; len as usize].into()))
                                    .collect(),
                            );
                        }
                        if m.op.omap_headers_to_read.contains(soid) {
                            let (_, hdr, _) = src.expect("a remote omap source");
                            r.omap_headers_read.insert(soid.clone(), hdr.to_vec());
                        }
                        if let Some((start, max_bytes)) = m.op.omap_read_from.get(soid) {
                            let (_, _, kv) = src.expect("a remote omap source");
                            starts.push(start.clone());
                            let lo = crate::ecopt::omap_wire_after(start)
                                .map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
                            let rest = kv
                                .range::<[u8], _>((lo, std::ops::Bound::Unbounded))
                                .map(|(k, v)| (k.clone(), v.clone()));
                            let (page, done) = crate::ecopt::omap_batch(
                                rest,
                                *max_bytes,
                                pg.cfg.recovery_max_omap_entries,
                            );
                            r.omap_entries_read
                                .insert(soid.clone(), page.into_iter().collect());
                            r.omaps_complete.insert(soid.clone(), done);
                        }
                        let reply = MOSDECSubOpReadReply {
                            pgid: pg.spg,
                            map_epoch: m.map_epoch,
                            op: r,
                            min_epoch: m.min_epoch,
                            trace: [0; 3],
                        };
                        if ranges.is_some() {
                            pg.on_ec_read_reply(s.to, reply, store);
                        } else {
                            assert!(pg.ec_recov_attrs(s.to, m.op.tid, reply, store));
                        }
                        acted = true;
                    }
                    _ => {}
                }
            }
            assert!(acted, "recovery of {soid:?} stalled");
        }
        panic!("recovery of {soid:?} did not finish");
    }

    /// Every shard of the PG is a recovery source (the tests keep no peer missing sets).
    fn all_members(pg: &mut Pg) {
        pg.prim.acting_recovery_backfill = (0..3)
            .map(|i| PgShard {
                osd: i,
                shard: ShardId(i as i8),
            })
            .collect();
    }

    /// `n` omap entries of 1 MiB each: together larger than one push (`osd_recovery_max_chunk` 8 MiB).
    fn big_omap(n: u32) -> BTreeMap<Vec<u8>, Vec<u8>> {
        (0..n)
            .map(|i| (format!("k{i:02}").into_bytes(), vec![0x5a; 1 << 20]))
            .collect()
    }

    /// Mode O, our shard is current: an omap larger than one push (here 40 MiB) streams in batches of about one recovery
    /// chunk, after the data; header in the first push, entries to primary-capable targets only, the same progress for
    /// every target, the object complete only with both data and omap (spec ec-optimized.md 10.1).
    #[test]
    fn recovery_streams_an_omap_larger_than_one_push() {
        let mut pg = pg_with(true);
        assert!(pg.ec_omap_ok(), "mode O pool with omap");
        all_members(&mut pg);
        let mut store = store_of(&pg);
        let soid = Hobject::new(b"large-omap", SnapId::NOSNAP, 7, 1, b"");
        let v = Eversion::new(4, 1);
        let oi = replwire::ObjectInfo {
            version: v,
            size: 3 * 8192,
            flags: replwire::oi::flag::OMAP,
            ..Default::default()
        };
        let omap = big_omap(40);
        let mut obj = memobj(&oi, &[]);
        obj.omap = omap.clone();
        obj.omap_header = b"hdr".to_vec();
        store
            .pgs
            .get_mut(&pg.spg)
            .unwrap()
            .objects
            .insert(soid.clone(), obj);
        let pc = PgShard {
            osd: 2,
            shard: ShardId(2),
        };
        let np = PgShard {
            osd: 1,
            shard: ShardId(1),
        };
        pg.ec_recov_start(soid.clone(), v, vec![(pc, false), (np, false)], &store);
        let (pushes, _) = drive(&mut pg, &store, &soid, None);
        assert!(
            !pg.ep.recov.failed.contains_key(&soid),
            "recovery failed: {:?}",
            pg.notes
        );
        let to = |t: PgShard| -> Vec<&PushOp> {
            pushes
                .iter()
                .filter(|(p, _)| *p == t)
                .map(|(_, o)| o)
                .collect()
        };
        let (pcs, nps) = (to(pc), to(np));
        assert!(pcs.len() >= 5, "{} pushes", pcs.len());
        assert_eq!(pcs.len(), nps.len());
        let mut got = BTreeMap::new();
        for (i, (a, b)) in pcs.iter().zip(&nps).enumerate() {
            assert_eq!(a.before_progress, b.before_progress, "push {i}");
            assert_eq!(a.after_progress, b.after_progress, "push {i}");
            assert!(
                b.omap_entries.is_empty() && b.omap_header.is_empty(),
                "NP push {i}"
            );
            let bytes: usize = a.omap_entries.iter().map(|(k, v)| k.len() + v.len()).sum();
            assert!(
                bytes <= (8 << 20) + (1 << 20) + 3,
                "push {i}: {bytes} omap bytes"
            );
            assert_eq!(a.before_progress.first, i == 0);
            assert_eq!(
                a.omap_header.is_empty(),
                i > 0,
                "header in the first push only"
            );
            let p = &a.after_progress;
            assert_eq!(
                p.data_complete && p.omap_complete,
                i + 1 == pcs.len(),
                "push {i}"
            );
            if i > 0 {
                assert_eq!(
                    a.before_progress.omap_recovered_to,
                    pcs[i - 1].after_progress.omap_recovered_to
                );
            }
            got.extend(a.omap_entries.clone());
        }
        let p0 = &pcs[0].after_progress;
        assert!(
            p0.data_complete && !p0.omap_complete,
            "data and omap complete independently"
        );
        assert_eq!(pcs[0].omap_header, b"hdr");
        assert_eq!(got, omap);
        assert_eq!(pg.info.stats.stats.sum.num_keys_recovered, 40);
    }

    /// Mode O, we miss the object: the source shard's omap arrives page by page with the push rounds (each page after the
    /// last key of the one before) and the pending EC_OMAP records of the object lay over it; a page that the records
    /// remove completely moves on to the next one, an inserted key past the fetched pages waits for them.
    #[test]
    fn recovery_from_a_source_shard_pages_its_omap_under_the_pending_records() {
        let mut pg = pg_with(true);
        all_members(&mut pg);
        let store = store_of(&pg);
        let soid = Hobject::new(b"large-omap", SnapId::NOSNAP, 7, 1, b"");
        let v = Eversion::new(4, 2);
        pg.missing.add(soid.clone(), v, Eversion::default(), false);
        let rec = |r: ec::moddesc::EcOmap| {
            let mut b = ec::moddesc::ModDescBuilder::new();
            b.ec_omap(&r);
            b.finish().0
        };
        let up = |n: u64, bl: Vec<u8>| pgwire::LogEntry {
            op: pgwire::LogOp::MODIFY,
            soid: soid.clone(),
            version: Eversion::new(4, n),
            mod_desc: pgwire::ObjectModDesc {
                bl,
                can_local_rollback: true,
                ..Default::default()
            },
            ..Default::default()
        };
        use ec::moddesc::{EcOmap, OmapUp};
        pg.log.append_keep(up(
            1,
            rec(EcOmap {
                clear: false,
                header: Some(b"new".to_vec()),
                ups: vec![
                    OmapUp::RemoveRange(b"k00".to_vec(), b"k10".to_vec()),
                    OmapUp::Remove(vec![b"k20".to_vec()]),
                ],
            }),
        ));
        pg.log.append_keep(up(
            2,
            rec(EcOmap {
                clear: false,
                header: None,
                ups: vec![OmapUp::Insert(vec![
                    (b"k15x".to_vec(), b"a".to_vec()),
                    (b"zz".to_vec(), b"b".to_vec()),
                ])],
            }),
        ));
        let oi = replwire::ObjectInfo {
            version: v,
            size: 0,
            flags: replwire::oi::flag::OMAP,
            ..Default::default()
        };
        let src = big_omap(40);
        let pc = PgShard {
            osd: 2,
            shard: ShardId(2),
        };
        // we and the source shard's position both miss it (the source serves its pages all the same)
        let me = pg.me;
        pg.ec_recov_start(soid.clone(), v, vec![(me, false), (pc, false)], &store);
        let (pushes, starts) = drive(&mut pg, &store, &soid, Some((&oi, b"old", &src)));
        assert!(!pg.missing.contains(&soid), "our shard recovered");
        assert!(pg.temps.is_empty(), "the temp object became the object");
        assert!(
            !pg.ep.recov.failed.contains_key(&soid),
            "recovery failed: {:?}",
            pg.notes
        );
        let mut want = src.clone();
        want.retain(|k, _| {
            !(k.as_slice() >= b"k00".as_slice() && k.as_slice() < b"k10".as_slice())
        });
        want.remove(b"k20".as_slice());
        want.insert(b"k15x".to_vec(), b"a".to_vec());
        want.insert(b"zz".to_vec(), b"b".to_vec());
        let mut got = BTreeMap::new();
        let mut last: Option<Vec<u8>> = None;
        for (_, p) in &pushes {
            for k in p.omap_entries.keys() {
                assert!(
                    last.as_ref().is_none_or(|l| l < k),
                    "ascending, each key once"
                );
                last = Some(k.clone());
            }
            got.extend(p.omap_entries.clone());
        }
        assert_eq!(got, want);
        assert_eq!(pushes[0].1.omap_header, b"new");
        let fin = &pushes.last().unwrap().1.after_progress;
        assert!(fin.data_complete && fin.omap_complete);
        // pages within 8 MiB (7 entries), each after the last key of the page before; the first page (all removed by
        // the records) is followed by the next one before any entry is pushed
        assert_eq!(
            starts,
            [b"".as_slice(), b"k06", b"k13", b"k20", b"k27", b"k34"]
                .map(<[u8]>::to_vec)
                .to_vec()
        );
        assert_eq!(
            pg.info.stats.stats.sum.num_keys_recovered,
            want.len() as i64
        );
    }

    /// Runs a recovery test on its own thread: a recovery that loops inside one call (the `drive` bound never sees it)
    /// fails loudly after `limit` instead of hanging the test run.
    fn bounded(
        name: &'static str,
        limit: std::time::Duration,
        f: impl FnOnce() + std::marker::Send + 'static,
    ) {
        let (tx, rx) = std::sync::mpsc::channel();
        let h = std::thread::spawn(move || {
            f();
            let _ = tx.send(());
        });
        match rx.recv_timeout(limit) {
            Ok(()) => h.join().unwrap(),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                std::panic::resume_unwind(h.join().unwrap_err())
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                eprintln!(
                    "WARNING TIMEOUT {name} exceeded {:.3}s (recovery loops without progress)",
                    limit.as_secs_f64()
                );
                panic!(
                    "{name}: recovery did not return within {}s",
                    limit.as_secs()
                );
            }
        }
    }

    /// Mode O pg whose recovery pushes at most `n` omap entries per round (`osd_recovery_max_omap_entries_per_chunk`).
    fn pg_omap_entries(n: usize) -> Pg {
        let mut pg = pg_with(true);
        let mut cfg = (*pg.cfg).clone();
        cfg.recovery_max_omap_entries = n;
        pg.cfg = Arc::new(cfg);
        all_members(&mut pg);
        pg
    }

    /// Store with our shard's copy of `soid` (`size` bytes, `omap`).
    fn store_with(
        pg: &Pg,
        soid: &Hobject,
        oi: &replwire::ObjectInfo,
        omap: &[(&[u8], &[u8])],
    ) -> MemStore {
        let mut store = store_of(pg);
        let mut obj = memobj(oi, &[]);
        obj.omap = omap.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        store
            .pgs
            .get_mut(&pg.spg)
            .unwrap()
            .objects
            .insert(soid.clone(), obj);
        store
    }

    /// Omap entries the pushes to `t` carry, checked ascending and each key once.
    fn pushed_omap(pushes: &[(PgShard, PushOp)], t: PgShard) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let mut got = BTreeMap::new();
        let mut last: Option<Vec<u8>> = None;
        for (_, p) in pushes.iter().filter(|(p, _)| *p == t) {
            for (k, v) in &p.omap_entries {
                assert!(
                    last.as_ref().is_none_or(|l| l < k),
                    "ascending, each key once"
                );
                last = Some(k.clone());
                got.insert(k.clone(), v.clone());
            }
        }
        got
    }

    const PC: PgShard = PgShard {
        osd: 2,
        shard: ShardId(2),
    };

    /// Mode O, our shard is current, the first round's data fills the whole recovery chunk (omap budget 0, one entry
    /// at least) and a pending EC_OMAP record removes the empty key: the local omap read after the empty key must start
    /// strictly after it, not from the first key again (an empty cursor read as "from the start" looped forever on the
    /// PG core before any push).
    #[test]
    fn recovery_after_a_removed_empty_omap_key_makes_progress() {
        bounded(
            "recovery_after_a_removed_empty_omap_key_makes_progress",
            std::time::Duration::from_secs(120),
            || {
                let mut pg = pg_with(true);
                all_members(&mut pg);
                let soid = Hobject::new(b"empty-key", SnapId::NOSNAP, 7, 1, b"");
                let v = Eversion::new(4, 1);
                let oi = replwire::ObjectInfo {
                    version: v,
                    size: pg.cfg.recovery_max_chunk,
                    flags: replwire::oi::flag::OMAP,
                    ..Default::default()
                };
                let store = store_with(&pg, &soid, &oi, &[(b"", b"v"), (b"a", b"v")]);
                let mut b = ec::moddesc::ModDescBuilder::new();
                b.ec_omap(&ec::moddesc::EcOmap {
                    clear: false,
                    header: None,
                    ups: vec![ec::moddesc::OmapUp::Remove(vec![Vec::new()])],
                });
                pg.log.append_keep(pgwire::LogEntry {
                    op: pgwire::LogOp::MODIFY,
                    soid: soid.clone(),
                    version: v,
                    mod_desc: pgwire::ObjectModDesc {
                        bl: b.finish().0,
                        can_local_rollback: true,
                        ..Default::default()
                    },
                    ..Default::default()
                });
                pg.ec_recov_start(soid.clone(), v, vec![(PC, false)], &store);
                let (pushes, _) = drive(&mut pg, &store, &soid, None);
                assert!(!pg.ep.recov.failed.contains_key(&soid), "{:?}", pg.notes);
                assert_eq!(
                    pushed_omap(&pushes, PC),
                    BTreeMap::from([(b"a".to_vec(), b"v".to_vec())])
                );
                let fin = &pushes.last().unwrap().1.after_progress;
                assert!(fin.data_complete && fin.omap_complete);
            },
        );
    }

    /// Mode O, one omap entry per round: the empty key is pushed once (from the first key) and the next round starts
    /// strictly after it, from our shard's store and from a source shard's pages alike (a source page that is not the
    /// last never ends at the empty key, the wire start key cannot say "after it").
    #[test]
    fn recovery_pushes_an_empty_omap_key_once() {
        bounded(
            "recovery_pushes_an_empty_omap_key_once",
            std::time::Duration::from_secs(120),
            || {
                let omap: [(&[u8], &[u8]); 3] = [(b"", b"e"), (b"a", b"1"), (b"b", b"2")];
                let want: BTreeMap<Vec<u8>, Vec<u8>> =
                    omap.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
                let soid = Hobject::new(b"empty-key", SnapId::NOSNAP, 7, 1, b"");
                let v = Eversion::new(4, 1);
                let oi = replwire::ObjectInfo {
                    version: v,
                    size: 0,
                    flags: replwire::oi::flag::OMAP,
                    ..Default::default()
                };
                // our shard is the source
                let mut pg = pg_omap_entries(1);
                let store = store_with(&pg, &soid, &oi, &omap);
                pg.ec_recov_start(soid.clone(), v, vec![(PC, false)], &store);
                let (pushes, _) = drive(&mut pg, &store, &soid, None);
                assert!(!pg.ep.recov.failed.contains_key(&soid), "{:?}", pg.notes);
                assert_eq!(pushed_omap(&pushes, PC), want);
                // a source shard's pages
                let mut pg = pg_omap_entries(1);
                let store = store_of(&pg);
                pg.missing.add(soid.clone(), v, Eversion::default(), false);
                let me = pg.me;
                pg.ec_recov_start(soid.clone(), v, vec![(me, false), (PC, false)], &store);
                let (pushes, starts) = drive(&mut pg, &store, &soid, Some((&oi, b"", &want)));
                assert!(!pg.ep.recov.failed.contains_key(&soid), "{:?}", pg.notes);
                assert!(!pg.missing.contains(&soid), "our shard recovered");
                assert_eq!(pushed_omap(&pushes, PC), want);
                assert_eq!(starts, [b"".to_vec(), b"a".to_vec()]);
            },
        );
    }

    /// Mode O, our own shard is missing a dedup link whose omap spans several rounds: the link attr travels in the first
    /// push only, and the local apply punches the object once, with the round that completes data and omap (not with
    /// the first round, which only fills the temp object).
    #[test]
    fn a_multi_round_link_recovery_punches_our_shard_once_at_the_end() {
        let omap: Vec<(Vec<u8>, Vec<u8>)> = (0..5)
            .map(|i| (format!("k{i}").into_bytes(), vec![i as u8]))
            .collect();
        let want: BTreeMap<Vec<u8>, Vec<u8>> = omap.into_iter().collect();
        let soid = Hobject::new(b"linked-omap", SnapId::NOSNAP, 7, 1, b"");
        let v = Eversion::new(4, 1);
        let oi = replwire::ObjectInfo {
            version: v,
            size: 3 * 8192,
            flags: replwire::oi::flag::OMAP,
            ..Default::default()
        };
        let mut pg = pg_omap_entries(2);
        let store = store_of(&pg);
        pg.missing.add(soid.clone(), v, Eversion::default(), false);
        let me = pg.me;
        pg.ec_recov_start(soid.clone(), v, vec![(me, false), (PC, false)], &store);
        let link = (denc::dedup::LINK_ATTR, vec![0x4c; 40]);
        let (pushes, _, persisted) =
            drive_full(&mut pg, &store, &soid, Some((&oi, b"", &want)), &[link]);
        assert!(!pg.ep.recov.failed.contains_key(&soid), "{:?}", pg.notes);
        assert!(!pg.missing.contains(&soid), "our shard recovered");
        let to_pc: Vec<_> = pushes.iter().filter(|(t, _)| *t == PC).collect();
        assert!(to_pc.len() > 2, "several rounds: {}", to_pc.len());
        assert!(
            to_pc[0].1.attrset.contains_key(denc::dedup::LINK_ATTR)
                && to_pc[1..].iter().all(|(_, p)| p.attrset.is_empty()),
            "the link attr travels in the first push only"
        );
        let punches = persisted
            .iter()
            .filter(|o| matches!(o, crate::store::StoreOp::LinkPunch(h) if *h == soid))
            .count();
        assert_eq!(punches, 1, "punched once, by the completing round");
        // the punch comes after the apply that completes the object (the last RecoveryTxn), not before
        let last_apply = persisted
            .iter()
            .rposition(|o| matches!(o, crate::store::StoreOp::RecoveryTxn { .. }))
            .unwrap();
        let punch_at = persisted
            .iter()
            .position(|o| matches!(o, crate::store::StoreOp::LinkPunch(_)))
            .unwrap();
        assert!(punch_at > last_apply);
    }

    /// Two targets holding the same shard id (an acting member and a backfill target of its position) share the chunk
    /// buffer of that shard: a recovery chunk is not copied once per target.
    #[test]
    fn recovery_chunk_buffers_are_shared_between_targets_of_one_shard() {
        let mut pg = pg();
        let store = store_of(&pg);
        let soid = Hobject::new(b"obj", SnapId::NOSNAP, 7, 1, b"");
        let mut o = op(RecState::Reading);
        o.size = 8192;
        o.nstripes = 1;
        o.targets = vec![
            (
                PgShard {
                    osd: 1,
                    shard: ShardId(1),
                },
                false,
            ),
            (
                PgShard {
                    osd: 2,
                    shard: ShardId(1),
                },
                true,
            ),
        ];
        pg.ep.recov.ops.insert(soid.clone(), o);
        let bufs = vec![vec![1u8; 4096], vec![2u8; 4096], vec![3u8; 4096]];
        pg.ec_recov_push_bufs(soid.clone(), bufs, 1, &store);
        let pushes: Vec<&replwire::MOSDPGPush> = pg
            .out
            .iter()
            .filter_map(|a| match a {
                Action::Send(s) => match &s.body {
                    Body::Repl(ReplMsg::Push(m)) => Some(m),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        assert_eq!(pushes.len(), 2);
        let (a, b) = (&pushes[0].pushes[0], &pushes[1].pushes[0]);
        assert_eq!(a.data.as_ref(), &[2u8; 4096], "shard 1 bytes");
        assert_eq!(
            a.data.as_ptr(),
            b.data.as_ptr(),
            "one buffer for both targets of shard 1"
        );
    }

    /// A recovery reply stamped with a shard we did not ask is a protocol error: its bytes are never taken for the
    /// asked shard, and the healthy asked shard is not marked missing because of it (only the shard that was asked can
    /// be recorded damaged). The op keeps waiting for the asked shard's answer.
    #[test]
    fn a_reply_from_an_unasked_shard_is_ignored() {
        let mut pg = pg();
        all_members(&mut pg);
        let store = store_of(&pg);
        let soid = Hobject::new(b"unasked", SnapId::NOSNAP, 7, 1, b"");
        let v = Eversion::new(4, 1);
        pg.missing.add(soid.clone(), v, Eversion::default(), false);
        let peer = PgShard {
            osd: 2,
            shard: ShardId(2),
        };
        pg.ec_recov_start(soid.clone(), v, vec![(pg.me, false), (peer, false)], &store);
        // the attributes sub-read we sent: its osd, tid and the shard that was asked
        let (to, tid, asked) = pg
            .out
            .iter()
            .find_map(|a| match a {
                Action::Send(s) => match &s.body {
                    Body::Ec(ecwire::EcMsg::Read(m)) if m.op.attrs_to_read.contains(&soid) => {
                        Some((s.to, m.op.tid, m.pgid.shard))
                    }
                    _ => None,
                },
                _ => None,
            })
            .expect("the attributes sub-read");
        let oi = replwire::ObjectInfo {
            soid: soid.clone(),
            version: v,
            ..Default::default()
        };
        let (spg, epoch, min_epoch) = (pg.spg, pg.map_epoch(), pg.last_peering_reset);
        let reply = |shard: ShardId| {
            let mut r = ecwire::ECSubReadReply {
                from: PgShard { osd: to, shard },
                tid,
                ..Default::default()
            };
            r.attrs_read.insert(
                soid.clone(),
                BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
            );
            MOSDECSubOpReadReply {
                pgid: spg,
                map_epoch: epoch,
                op: r,
                min_epoch,
                trace: [0; 3],
            }
        };
        let wrong = ShardId(if asked.0 == 1 { 2 } else { 1 });
        assert!(
            pg.ec_recov_attrs(to, tid, reply(wrong), &store),
            "the reply is matched to the op (by tid and osd)"
        );
        assert!(
            pg.prim.peer_missing.values().all(|m| !m.contains(&soid)),
            "a healthy shard was marked missing: {:?}",
            pg.prim.peer_missing
        );
        match &pg.ep.recov.ops[&soid].state {
            RecState::NeedAttrs(a) => {
                assert_eq!(a.shard, asked, "still waiting for the asked shard")
            }
            s => panic!("the reply moved the op on: {s:?}"),
        }
        assert!(
            pg.ep.recov.ops[&soid].attrs.is_empty(),
            "nothing of the reply was taken"
        );
        assert!(
            pg.notes
                .iter()
                .any(|n| n.contains("WARNING EC recovery reply") && n.contains(": ignored")),
            "no loud line for the ignored reply: {:?}",
            pg.notes
        );
        // the answer of the asked shard is taken
        assert!(pg.ec_recov_attrs(to, tid, reply(asked), &store));
        assert!(
            pg.ep
                .recov
                .ops
                .get(&soid)
                .is_none_or(|o| !matches!(o.state, RecState::NeedAttrs(_))),
            "the asked shard's answer moved the op on"
        );
    }
}

#[cfg(test)]
mod rec_stripe_tests {
    use super::rec_stripes;

    /// H-1: the EC recovery read budget is logical bytes rounded UP to whole stripes, at least one stripe.
    #[test]
    fn ec_recovery_read_budget_rounds_up_to_whole_stripes() {
        let mib = 1 << 20;
        assert_eq!(rec_stripes(10 * mib, 3 * mib), 4);
        assert_eq!(rec_stripes(6 * mib, 3 * mib), 2);
        assert_eq!(rec_stripes(1, 3 * mib), 1);
    }
}
