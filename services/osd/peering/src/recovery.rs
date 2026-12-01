// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Log-based recovery data plane: push apply (temp object then rename), pull serving, the
//! primary's pull/push engine, recovery deletes, reservations (replica grant side, primary
//! request side) and the replica side of backfill messages (spec replication.md 6, 7; peering.md
//! 4.4, 5.2). Primary-side backfill: `backfill.rs`.

use crate::held::{Probe, WaitOn};
use crate::pg::*;
use crate::plog::recompute_last_complete;
use crate::store::StoreReadError;
use crate::store::{PgStoreOps, StoreOp, run_reads};
use crate::types::*;
use denc::types::{CollT, Eversion, Ghobject, Hobject, PgShard, ShardId, SpgT};
use pgwire::state as pgs;
use pgwire::{MOSDPGTrim, PeeringMsg};
use replwire::interval::intersect_range;
use replwire::{
    IntervalSet, MBackfillReserve, MOSDPGBackfill, MOSDPGBackfillRemove, MOSDPGPull, MOSDPGPush,
    MOSDPGPushReply, MOSDPGRecoveryDelete, MOSDPGRecoveryDeleteReply, MOSDPGScan, MRecoveryReserve,
    ObjectRecoveryInfo, ObjectRecoveryProgress, PullOp, PushOp, PushReplyOp, ReplMsg, Transaction,
    TxnOp,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};

#[derive(Debug, Clone)]
pub(crate) struct PullInfo {
    pub from: i32,
    /// Map epoch the pull was sent at: a map that shows the source down or restarted since loses the pull
    /// ([`Pg::recovery_sources_check`]).
    pub epoch: u32,
    pub info: ObjectRecoveryInfo,
    pub progress: ObjectRecoveryProgress,
    /// What the pull moved so far.
    pub stat: RecStat,
}

/// Data bytes and omap keys one object's recovery moved to one target (spec pg-io-stats.md 2): added to the PG's
/// `num_bytes_recovered` / `num_keys_recovered` once the object is recovered everywhere.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RecStat {
    pub bytes: u64,
    pub keys: u64,
}

impl RecStat {
    pub(crate) fn of(op: &PushOp) -> Self {
        Self {
            bytes: op.data.len() as u64,
            keys: op.omap_entries.len() as u64,
        }
    }
    pub(crate) fn plus(self, op: &PushOp) -> Self {
        let o = Self::of(op);
        Self {
            bytes: self.bytes + o.bytes,
            keys: self.keys + o.keys,
        }
    }
}

/// Running hinfo check of one EC shard push in flight (`Pg::ec_push_verify`).
#[derive(Debug, Clone)]
pub(crate) struct PushVerify {
    pub(crate) expect: u32,
    pub(crate) total: u64,
    pub(crate) crc: u32,
    pub(crate) next: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct PushInfo {
    /// Header tid of the outstanding chunk. Consumed once; each replacement and continuation gets a fresh tid.
    pub tid: Option<u64>,
    pub info: ObjectRecoveryInfo,
    pub progress: ObjectRecoveryProgress,
    /// What the pushes to this target moved so far.
    pub stat: RecStat,
}

/// Sent chunks outlive cancellation of their recovery op. Classic peers return only the object in each reply
/// op, so keep the older identities in wire order until their replies arrive.
#[derive(Debug)]
struct PushAcks {
    latest: u64,
    earlier: VecDeque<u64>,
    prio: u16,
    echoes_tid: bool,
}

/// Sent chunks keyed by object, target shard and push `min_epoch`. The epoch in the key lets a PG
/// reload from an older map and replay forward without confusing or dropping the saved stream.
#[derive(Debug, Default)]
pub(crate) struct PushAckLedger(BTreeMap<(Hobject, PgShard, u32), PushAcks>);

impl PushAckLedger {
    pub(crate) fn keep_classic(&mut self) {
        self.0.retain(|_, stream| !stream.echoes_tid);
    }

    pub(crate) fn retire_before(&mut self, min_epoch: u32) {
        self.0.retain(|(_, _, epoch), _| *epoch >= min_epoch);
    }

    pub(crate) fn drain_inbound(&mut self, map: &dyn crate::map::PgMapView, m: &Inbound) {
        if let Body::Repl(ReplMsg::PushReply(reply)) = &*m.body
            && map.is_up(m.from)
            && map.up_from(m.from) <= reply.map_epoch
        {
            self.drain_reply(m.from, m.tid, reply);
        }
    }

    /// Consume a reply when it cannot drive an active push, including while the PG is unloaded.
    fn drain_reply(&mut self, from: i32, tid: u64, reply: &MOSDPGPushReply) {
        if reply.min_epoch > reply.map_epoch {
            return;
        }
        let peer = PgShard {
            osd: from,
            shard: if reply.pgid.shard == ShardId::NO_SHARD {
                ShardId::NO_SHARD
            } else {
                reply.from.shard
            },
        };
        for op in &reply.replies {
            self.take(peer, &op.soid, reply.min_epoch, tid, false);
        }
    }

    fn take(
        &mut self,
        from: PgShard,
        oid: &Hobject,
        min_epoch: u32,
        tid: u64,
        echoes_tid: bool,
    ) -> Option<u64> {
        let Entry::Occupied(mut e) = self.0.entry((oid.clone(), from, min_epoch)) else {
            return None;
        };
        let p = e.get_mut();
        p.echoes_tid |= echoes_tid;
        if p.echoes_tid {
            if p.latest != tid {
                return None;
            }
        } else if let Some(tid) = p.earlier.pop_front() {
            return Some(tid);
        }
        Some(e.remove().latest)
    }
}

/// The candidate for a deferred dedup record of a replicated object the primary pulled whole in one chunk (doc/spec/
/// dedup-collection.md 13): the push carries every byte of `[0, size)` (no sparse range, nothing cloned from a local
/// copy), the object is a head without clones, no link and no master, and its size passes the collection filters.
/// Submit caches its device runs; the ticket retains no push buffer. The background job detects zeros.
fn pulled_cand(
    op: &PushOp,
    complete: bool,
    cfg: &crate::store::DedupWriteCfg,
    store: &impl PgStoreOps,
) -> Option<crate::store::DedupCand> {
    let ri = &op.recovery_info;
    let size = ri.size;
    if !(complete && op.before_progress.first)
        || op.soid.snap != denc::types::SnapId::NOSNAP
        || size == 0
        || size < cfg.min
        || size > cfg.max
        || op.data.len() as u64 != size
        || op.data_included.len() != 1
        || op.data_included.get(&0) != Some(&size)
        || !ri.clone_subset.is_empty()
        || !ri.ss.clones.is_empty()
        || op.attrset.contains_key(denc::dedup::LINK_ATTR)
        || denc::dedup::master_name_alg(&op.soid.oid).is_some()
    {
        return None;
    }
    let oi: replwire::ObjectInfo = denc::from_slice(op.attrset.get(b"_".as_slice())?).ok()?;
    if oi.is_whiteout() || oi.size != size {
        return None;
    }
    Some(crate::store::DedupCand {
        soid: op.soid.clone(),
        ev: oi.version,
        data: store.dedup_admit(&op.data)?,
    })
}

/// PushOps of one `MOSDPGPush` message: at most `osd_max_push_objects` objects and below `osd_max_push_cost`
/// accumulated cost (spec replication.md 6.3). One message carries what was built up to that cut.
#[derive(Default)]
pub(crate) struct PushBatch {
    ops: Vec<PushOp>,
    cost: u64,
}

impl PushBatch {
    pub(crate) fn add(&mut self, op: PushOp) {
        self.cost += op.cost(REC_MSG_COST);
        self.ops.push(op);
    }
    /// The batch reached its object count or its cost: send it now.
    pub(crate) fn at_limit(&self, cfg: &Config) -> bool {
        self.ops.len() >= cfg.max_push_objects.max(1) || self.cost >= cfg.max_push_cost
    }
    fn take(&mut self) -> Vec<PushOp> {
        self.cost = 0;
        std::mem::take(&mut self.ops)
    }
}

/// Recovery bookkeeping (cleared at interval start).
#[derive(Debug, Default)]
pub(crate) struct RecoveryState {
    /// Peers we asked for a reservation and still await.
    pub reserve_wait: BTreeSet<i32>,
    pub reserve_cur: Option<i32>,
    /// `reserve_cur` was asked for but we no longer want it (flag, revoke): the replica cannot take a RELEASE before it
    /// granted (classic aborts on RecoveryDone in RepWaitRecoveryReserved, nor a second REQUEST), so we wait for the
    /// GRANT and release it right away.
    pub cur_cancelled: bool,
    pub reserved: BTreeSet<i32>,
    pub pulls: BTreeMap<Hobject, PullInfo>,
    /// Client-started attempts share the ordinary pull/push/delete entries. Keep their ownership through read waits
    /// and the local install commit, so background admission and cancellation cannot take over the attempt.
    /// The response priority is retained for onward pushes. Cleared with the interval, on source failure, or when
    /// an attempt becomes unfound with no transfer, local apply or resumable read left.
    pub direct: BTreeMap<Hobject, u16>,
    /// By `(object, target OSD)`: "pushed to every target" is a range over the object.
    pub pushes: BTreeMap<(Hobject, i32), PushInfo>,
    /// Pushes whose target acked a chunk: the next chunk is built by the event's recovery reads
    /// ([`Pg::push_continue_due`]), with the reply's priority.
    pub cont_due: BTreeMap<(Hobject, i32), u16>,
    /// By `(object, pg_shard)` (EC: one OSD may hold two positions, adr 0049 am. 3).
    pub deletes: BTreeSet<(Hobject, PgShard)>,
    pub failed_sources: BTreeSet<(i32, Hobject)>,
    /// Damaged local objects repaired from a peer in this interval (adr 0065): a second fault of the same object is
    /// answered EIO instead of repaired again (no repair loop on a fault that a fresh copy does not cure).
    pub dmg_repaired: BTreeSet<Hobject>,
    /// Replica: objects were recovered here, tell the primary once complete.
    pub had_missing: bool,
    pub reported: bool,
    /// Primary: when a refused (too full) backfill is tried again; 0 = not armed.
    pub retry_at: Mono,
    /// Primary: the last target OSD (id, map epoch) whose recovery / backfill reservation was refused because it is
    /// full (`backfill_toofull` / `recovery_toofull`). Operator-facing (`pg query`, the note); cleared when a
    /// reservation succeeds. Bounded: one entry.
    pub refused_by_full: Option<(i32, u32)>,
    /// Primary: the OSD-wide recovery pace holds this PG back until then (`osd_recovery_sleep*`); 0 = not armed.
    pub sleep_at: Mono,
    /// Primary: missing objects a client write waits for (parked as degraded): recovered first (classic
    /// `maybe_kick_recovery`). Cleared with the interval; stale names cost nothing.
    pub kick: BTreeSet<Hobject>,
    /// OSD-wide recovery-op budget (`osd_recovery_max_active`, adr 0031 am. 10): the ops this PG may have in flight at
    /// once. Handed out by the core's [`crate::recops::OpsLease`] (the PG starts an op only below it); 0 = none yet.
    pub cap: usize,
    /// The last recovery / backfill pass stopped at `cap` or at `burst` with work left: the PG waits for more.
    pub wants: bool,
    /// Objects this PG may still start before its next QoS dispatch (`osd_recovery_max_single_start` per admitted
    /// dispatch, `crate::qos`, adr 0752-op-qos-behaviour); 0 = it waits for one.
    pub burst: usize,
    /// A slot was taken while the remote requests were pending (the local reserver preempted us, or a replica REVOKEd
    /// its recovery slot): go back to the queue as soon as they are answered (classic runs on without the slot; a stale
    /// GRANT would also reach a primary that moved on, which a classic primary there treats as an invalid event).
    pub slot_lost: bool,
    /// Primary: recovery stopped because everything left is unfound (classic UnfoundRecovery, spec ec-unfound-lost.md
    /// 1.7): NotRecovering without a retry timer until something becomes recoverable again (a marking, a new source).
    pub unfound_hold: bool,
    /// Cached answer of [`Pg::only_unfound_left`] with the [`Pg::unfound_key`] it was computed from: the predicate walks
    /// every missing object, the PG asks it after every event (a client op, a peer message, a tick) while a PG waits.
    pub unfound_verdict: Option<(u64, bool)>,
    /// Times the predicate walked the recovery set (tests: a held PG must not re-walk it per event).
    #[cfg(test)]
    pub unfound_walks: u64,
}

impl RecoveryState {
    /// Recovery order: objects a write waits for first, then by needed version.
    pub(crate) fn order(&self, need: Eversion, oid: &Hobject) -> (bool, Eversion) {
        (!self.kick.contains(oid), need)
    }
}

/// A primary recovery pass or push continuation stopped at a store read that needs loads (adr 0756 form R): the PG is in
/// the store-wait set ([`Pg::store_wait`]) and runs the pass again after a store wake (`PgSet::retry_repops`). No time or
/// retry bound: the re-runs read under a residency lease, so each one gets further.
#[derive(Debug, Default)]
pub(crate) struct ReadWait {
    /// Residency lease of the re-runs (0 = none: the first refusal opens it, [`Pg::lease_open`]).
    lease: u64,
    /// The object of the last refused read (the complaint names it).
    obj: Option<Hobject>,
    /// Since when the PG waits (None = it does not).
    held: HeldComplaint,
    /// This event: a read scope ran ([`Pg::rec_reads`]) / a read in it was refused ([`Pg::rd_later`]).
    ran: bool,
    refused: bool,
}

/// The local reads of one push chunk ([`Pg::push_reads`]), `None` = the chunk needs no such read.
#[derive(Debug, Default)]
struct PushReads {
    /// The local head of a final clone chunk whose SnapSet has no entry for the clone (its snap mapper entry).
    head: Option<Result<ObjectRecoveryInfo, StoreReadError>>,
    /// Our copy, for a partial push of an existing object (the ranges it keeps).
    local: Option<Result<ObjectRecoveryInfo, StoreReadError>>,
    /// A punch-only backfill push (EC link): `Ok` = our copy matches it; `Err((why, exists))` = it does not (`exists`:
    /// we hold an object of that name).
    punch: Option<Result<(), (&'static str, bool)>>,
}

/// Resting recovery band and its maximum after the pool-option shift (spec replication.md 11.1).
const RECOVERY_PRIO: u32 = 180;
const RECOVERY_BAND_MAX: u32 = 219;
/// Recovery band of a PG whose known copies cannot satisfy `min_size` (deficit added to 220).
const RECOVERY_PRIO_INACTIVE: u32 = 220;
const INACTIVE_BAND_MAX: u32 = 253;
/// Reservation priority of a forced PG (spec force-recovery.md 5): above every computed value (<= 253).
const RECOVERY_PRIO_FORCED: u32 = 255;
/// Per-object cost added to the messenger throttle cost of a recovery message (classic charges every object op).
pub(crate) const REC_MSG_COST: u64 = 1000;

pub(crate) fn head_of(clone: &Hobject) -> Hobject {
    Hobject {
        snap: denc::types::SnapId::NOSNAP,
        ..clone.clone()
    }
}

fn temp_of(h: &Hobject) -> Hobject {
    Hobject {
        pool: Hobject::temp_pool(h.pool),
        ..h.clone()
    }
}

impl Pg {
    /// A clone travels with its head's SnapSet (every receiver derives the clone's snap mapper entry from it). While our
    /// own head is missing, or recovered here but not durable yet (its apply is in flight: a store read may not see it),
    /// its SnapSet is stale or absent (it would map the wrong snaps or none: a clone that snap trimming never finds), so
    /// the clone is recovered after the head. Classic skips it the same way ("still missing on primary").
    pub(crate) fn clone_waits_for_head(&self, oid: &Hobject) -> bool {
        if !crate::snaps::is_clone(oid) {
            return false;
        }
        let head = head_of(oid);
        self.missing.contains(&head) || self.applying.contains_key(&head)
    }

    /// Header classes recognized by classic mclock; WPQ uses pool/OSD policy instead.
    pub(crate) fn recovery_message_priority(&self) -> u16 {
        if !self.cfg.recovery_mclock {
            return self
                .pool
                .recovery_op_priority
                .unwrap_or(self.cfg.recovery_op_priority);
        }
        if self.state & (pgs::FORCED_RECOVERY | pgs::FORCED_BACKFILL) != 0 {
            20
        } else if self.state & pgs::UNDERSIZED != 0 {
            15
        } else if self.state & pgs::DEGRADED != 0 {
            10
        } else {
            5
        }
    }

    /// Pause before the next recovery/backfill invocation (`osd_recovery_sleep*`; the DEGRADED bit selects the
    /// degraded variant, spec peering.md 13.1).
    pub(crate) fn recovery_sleep(&self) -> Mono {
        if self.state & pgs::DEGRADED != 0 {
            self.cfg.recovery_sleep_degraded
        } else {
            self.cfg.recovery_sleep
        }
    }

    /// The OSD-wide pace holds this recovery/backfill invocation back: a previous invocation started work inside the
    /// current sleep interval (classic `do_recovery` needs-sleep flag).
    pub(crate) fn recovery_sleep_hold(&self) -> bool {
        matches!(
            self.st,
            St::Primary(PSt::Active(ASt::Recovering | ASt::Backfilling))
        ) && self.recovery_sleep() > 0
            && self.now
                < self
                    .cfg
                    .rec_sched
                    .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Operator deferral of recovery and backfill starts (`set_recovery_delay`, `osd_recovery_delay_start`): no round
    /// starts before this monotonic time (0 = none).
    pub(crate) fn recovery_delay_deadline(&self) -> Mono {
        self.cfg
            .rec_delay
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// A recovery or backfill round may not start yet: the operator deferral still runs. A deliberate pause, not a
    /// timeout (no WARNING TIMEOUT line).
    pub(crate) fn recovery_delayed(&self) -> bool {
        self.now < self.recovery_delay_deadline()
    }

    // ---- reservations: replica side -----------------------------------------------------------------

    pub(crate) fn on_recovery_reserve(&mut self, from: i32, m: MRecoveryReserve) {
        if let St::Primary(PSt::Active(_)) = self.st {
            match m.ty {
                MRecoveryReserve::GRANT => self.primary_granted(from),
                MRecoveryReserve::REVOKE => self.recovery_revoked(from),
                _ => self.discard("recovery reserve at primary"),
            }
            return;
        }
        if self.st != St::ReplicaActive {
            self.discard("recovery reserve in non-active state");
            return;
        }
        if from != self.acting_primary {
            self.discard("recovery reserve from non-primary");
            return;
        }
        match m.ty {
            MRecoveryReserve::REQUEST => {
                if self.rep_res == RepRes::NotRecovering {
                    self.rep_res = RepRes::WaitRecovery;
                    self.slot_ask(
                        SlotPool::Resv {
                            local: false,
                            backfill: false,
                        },
                        SlotOp::Request {
                            immediate: false,
                            prio: m.priority,
                        },
                    );
                }
            }
            MRecoveryReserve::RELEASE => self.rep_release(),
            _ => self.discard("recovery reserve type"),
        }
    }

    /// Withdraw the backfill slot this replica holds because it is above backfillfull: send the primary a
    /// `REVOKE_TOOFULL` and give the slot back. `true` if it held one (else nothing is sent).
    pub(crate) fn revoke_backfill_toofull(&mut self) -> bool {
        if self.rep_res != (RepRes::Recovering { backfill: true }) {
            return false;
        }
        let m = MBackfillReserve::reply(
            self.primary_spg(),
            self.map.epoch(),
            MBackfillReserve::REVOKE_TOOFULL,
        );
        self.send_repl(self.acting_primary, m, 0);
        self.rep_release();
        true
    }

    /// Shard bytes this PG expects to hold once a backfill from a primary with `primary_bytes` completes (classic
    /// `try_reserve_recovery_space`): EC = the primary's logical bytes / k plus one chunk per object we know of (a stripe
    /// overestimate per object). 0 = nothing to reserve.
    fn bf_projected(&self, primary_bytes: i64) -> u64 {
        let pb = primary_bytes.max(0) as u64;
        if pb == 0 {
            return 0;
        }
        match self.ec_ctx() {
            Some(e) if e.k > 0 => {
                let objs = self.info.stats.stats.sum.num_objects.max(0) as u64;
                pb / u64::from(e.k) + e.chunk.saturating_mul(objs)
            }
            _ => pb,
        }
    }

    /// Bytes the backfill reservation this replica holds (pending or granted) still expects: projected shard bytes
    /// minus what the shard holds now (it shrinks as pushes land and stale objects go). 0 without a reservation.
    /// The store counter is the right number here: it is what the shard's device really holds, and a clone is a full
    /// object there (only the PG's logical `num_bytes` counts it at its unique bytes, spec replication.md 5.4).
    pub fn backfill_held(&self, store: &impl PgStoreOps) -> u64 {
        if self.bf_space == 0
            || self.st != St::ReplicaActive
            || !matches!(
                self.rep_res,
                RepRes::WaitBackfill | RepRes::Recovering { backfill: true }
            )
        {
            return 0;
        }
        self.bf_space.saturating_sub(store.object_stats(self.spg).1)
    }

    pub(crate) fn on_backfill_reserve(
        &mut self,
        from: i32,
        m: MBackfillReserve,
        store: &impl PgStoreOps,
    ) {
        if matches!(self.st, St::Primary(_))
            && matches!(
                m.ty,
                MBackfillReserve::REJECT_TOOFULL | MBackfillReserve::REVOKE_TOOFULL
            )
        {
            self.bf_scan_answered(from, None); // its full event ran (the answer IS the reaction)
        }
        if let St::Primary(PSt::Active(_)) = self.st {
            match m.ty {
                MBackfillReserve::GRANT => self.backfill_granted(from),
                MBackfillReserve::REJECT_TOOFULL | MBackfillReserve::REVOKE_TOOFULL => {
                    self.backfill_toofull(from);
                }
                MBackfillReserve::REVOKE => self.backfill_revoked(from),
                _ => self.discard("backfill reserve type at primary"),
            }
            return;
        }
        if self.st != St::ReplicaActive {
            self.discard("backfill reserve in non-active state");
            return;
        }
        if from != self.acting_primary {
            self.discard("backfill reserve from non-primary");
            return;
        }
        // classic `try_reserve_recovery_space`: judge the fill as if the backfill data were already here
        let projected = if m.ty == MBackfillReserve::REQUEST {
            self.bf_projected(m.primary_num_bytes)
        } else {
            0
        };
        let pending = projected.saturating_sub(store.object_stats(self.spg).1);
        match m.ty {
            MBackfillReserve::REQUEST if self.local_full.backfillfull_with(pending) => {
                // no room for the backfill data, stay RepNotRecovering
                self.error(
                    "backfill reservation rejected: backfillfull with the pending backfill bytes",
                );
                let m = MBackfillReserve::reply(
                    self.primary_spg(),
                    m.query_epoch,
                    MBackfillReserve::REJECT_TOOFULL,
                );
                self.send_repl(from, m, 0);
                self.rep_release();
            }
            MBackfillReserve::REQUEST => {
                if self.rep_res == RepRes::NotRecovering {
                    self.rep_res = RepRes::WaitBackfill;
                    // held (and counted in this OSD's fill) until release, preemption or the end of the interval
                    self.bf_space = projected;
                    self.slot_ask(
                        SlotPool::Resv {
                            local: false,
                            backfill: true,
                        },
                        SlotOp::Request {
                            immediate: false,
                            prio: m.priority,
                        },
                    );
                }
            }
            MBackfillReserve::RELEASE => self.rep_release(),
            _ => self.discard("backfill reserve type"),
        }
    }

    fn rep_release(&mut self) {
        self.bf_space = 0;
        if self.rep_res != RepRes::NotRecovering {
            self.slot_release_remote();
            self.rep_res = RepRes::NotRecovering;
        }
    }

    /// Tell the primary that the remote reserver granted (`grant`) or preempted the slot of kind `backfill`.
    fn remote_resv_reply(&mut self, backfill: bool, grant: bool) {
        let (pgid, epoch, to) = (self.primary_spg(), self.map.epoch(), self.acting_primary);
        if backfill {
            let ty = if grant {
                MBackfillReserve::GRANT
            } else {
                MBackfillReserve::REVOKE
            };
            self.send_repl(to, MBackfillReserve::reply(pgid, epoch, ty), 0);
        } else {
            let ty = if grant {
                MRecoveryReserve::GRANT
            } else {
                MRecoveryReserve::REVOKE
            };
            self.send_repl(to, MRecoveryReserve::reply(pgid, epoch, ty), 0);
        }
    }

    /// The OSD-wide remote reserver granted our slot.
    pub fn remote_reserved(&mut self, now: Mono, backfill: bool) {
        self.now = now;
        let matches_state = matches!(
            (self.rep_res, backfill),
            (RepRes::WaitRecovery, false) | (RepRes::WaitBackfill, true)
        );
        if self.st != St::ReplicaActive || !matches_state {
            // stale grant: give the slot back
            self.slot_release_remote();
            return;
        }
        self.rep_res = RepRes::Recovering { backfill };
        self.remote_resv_reply(backfill, true);
    }

    /// The OSD-wide remote reserver took our granted slot for a higher priority request (its slot is free already): tell
    /// the primary (REVOKE) and stay as we are; the primary answers with RELEASE (classic `RepRecovering` on
    /// `Remote{Recovery,Backfill}Preempted`).
    pub fn remote_preempted(&mut self, now: Mono, backfill: bool) {
        self.now = now;
        if self.st != St::ReplicaActive || self.rep_res != (RepRes::Recovering { backfill }) {
            return;
        }
        // classic gives the reserved space back at once (the slot is gone; RELEASE follows)
        self.bf_space = 0;
        self.remote_resv_reply(backfill, false);
    }

    // ---- reservations: primary side -----------------------------------------------------------------------

    /// Ask the OSD-wide LOCAL reserver for a recovery slot (like classic's local reserver: bounds the PGs of this OSD
    /// that recover at once); the remote requests follow on the grant ([`Pg::local_reserved`]).
    pub(crate) fn start_recovery_reservation(&mut self) {
        if self.recovery_blocked() || self.recovery_delayed() {
            self.hold_recovery();
            return;
        }
        self.set_st(St::Primary(PSt::Active(ASt::WaitLocalRecoveryReserved)));
        self.state |= pgs::RECOVERY_WAIT;
        self.slot_ask(
            SlotPool::Resv {
                local: true,
                backfill: false,
            },
            SlotOp::Request {
                immediate: false,
                prio: self.recovery_priority(),
            },
        );
    }

    /// Reservation priority of recovery now (spec force-recovery.md 5, replication.md 11.1): re-evaluated at every use,
    /// so a flag or pool-option change reaches the requests issued after it.
    pub(crate) fn recovery_priority(&self) -> u32 {
        if self.state & pgs::FORCED_RECOVERY != 0 {
            return RECOVERY_PRIO_FORCED;
        }
        let avail = self.avail_no_missing();
        if self.state & pgs::DEGRADED != 0 && avail < self.pool.min_size {
            let v = RECOVERY_PRIO_INACTIVE + (self.pool.min_size - avail);
            self.pool_priority(v, INACTIVE_BAND_MAX)
        } else {
            self.pool_priority(RECOVERY_PRIO, RECOVERY_BAND_MAX)
        }
    }

    /// Acting shards (primary included) whose missing set is empty: the copies known to satisfy reads
    /// (classic `avail_no_missing`, spec replication.md 11.1).
    fn avail_no_missing(&self) -> u32 {
        let mut n = u32::from(self.missing.is_empty());
        for p in &self.prim.acting_recovery_backfill {
            if p.osd != self.me.osd
                && self.acting.contains(&p.osd)
                && self.prim.peer_missing.get(p).is_none_or(|m| m.is_empty())
            {
                n += 1;
            }
        }
        n
    }

    /// Apply the pool option `recovery_priority` to a band value: the option is clamped to its documented range,
    /// the +10 shifts the band so an unset option sends 10 above the bare base, then the band maximum caps the
    /// result (spec replication.md 11.1).
    pub(crate) fn pool_priority(&self, base: u32, band_max: u32) -> u32 {
        let v = i64::from(base) + i64::from(self.pool.recovery_priority) + 10;
        v.clamp(0, i64::from(band_max)) as u32
    }

    /// The local reserver granted our slot of that kind (the PG waits for it: `PgSet` delivers nothing else): go on with
    /// the remote requests.
    pub fn local_reserved(&mut self, now: Mono, backfill: bool) {
        self.now = now;
        if self.local_wait().is_none_or(|w| w.0 != backfill) {
            return;
        }
        if backfill {
            self.start_backfill_remote();
        } else if self.recovery_set_full() {
            self.recovery_toofull();
        } else {
            self.start_recovery_remote();
        }
    }

    /// Classic `OSDMap::check_full(acting_recovery_backfill)`: a member the mon flagged FULL. Recovery would push into
    /// it, and a classic replica aborts on a push at its failsafe ratio (it never refuses log recovery itself).
    fn recovery_set_full(&self) -> bool {
        self.prim
            .acting_recovery_backfill
            .iter()
            .any(|p| self.map.is_full(p.osd))
    }

    /// A member of the recovery set is full: give the slots back, show `recovery_toofull`, try again after
    /// `osd_recovery_retry_interval` (classic `RecoveryTooFull`).
    fn recovery_toofull(&mut self) {
        self.release_recovery_reservations();
        self.cancel_inflight();
        self.set_st(St::Primary(PSt::Active(ASt::NotRecovering)));
        self.state &= !(pgs::RECOVERY_WAIT | pgs::RECOVERING);
        self.state |= pgs::RECOVERY_TOOFULL;
        self.rec.retry_at = self.now + self.cfg.recovery_retry;
        let who = self
            .prim
            .acting_recovery_backfill
            .iter()
            .find(|p| self.map.is_full(p.osd))
            .map(|p| p.osd);
        if let Some(osd) = who {
            self.rec.refused_by_full = Some((osd, self.map.epoch()));
            self.notes.push(format!(
                "pg {}: recovery held: osd.{} is full, retry in {}s",
                self.spg,
                osd,
                self.cfg.recovery_retry / crate::types::SEC
            ));
        } else {
            self.notes.push(format!(
                "pg {}: recovery held: a member of the recovery set is full, retry in {}s",
                self.spg,
                self.cfg.recovery_retry / crate::types::SEC
            ));
        }
    }

    /// Waiting for a local slot: `(backfill, priority)`.
    pub fn local_wait(&self) -> Option<(bool, u32)> {
        match self.st {
            St::Primary(PSt::Active(ASt::WaitLocalRecoveryReserved)) => {
                Some((false, self.recovery_priority()))
            }
            St::Primary(PSt::Active(ASt::WaitLocalBackfillReserved)) => {
                Some((true, self.backfill_priority()))
            }
            _ => None,
        }
    }

    /// `ceph pg force-recovery|force-backfill|cancel-*` (MOSDForceRecovery, spec force-recovery.md 3): only a primary
    /// acts. Setting needs the PG degraded, waiting or running that kind of work; cancelling works whenever the flag is
    /// set. The in-memory flag shows in the state string and re-prioritises the local reservation.
    pub fn force_recovery(
        &mut self,
        now: Mono,
        backfill: bool,
        cancel: bool,
        store: &impl PgStoreOps,
    ) {
        self.now = now;
        if !self.is_primary() {
            self.discard("force recovery at non-primary");
            return;
        }
        let (flag, work) = if backfill {
            (
                pgs::FORCED_BACKFILL,
                pgs::DEGRADED | pgs::BACKFILL_WAIT | pgs::BACKFILLING,
            )
        } else {
            (
                pgs::FORCED_RECOVERY,
                pgs::DEGRADED | pgs::RECOVERY_WAIT | pgs::RECOVERING,
            )
        };
        let forced = self.state & flag != 0;
        if cancel != forced || (!cancel && self.state & work == 0) {
            return; // set twice, cancel of an unset flag, or nothing to force
        }
        self.state ^= flag;
        // classic re-prioritises with the priority of the flag's own kind whichever phase the PG is in
        let prio = if backfill {
            self.backfill_priority()
        } else {
            self.recovery_priority()
        };
        match self.local_resv_needed() {
            (false, false) => {}
            (rec, _) => self.slot_ask(
                SlotPool::Resv {
                    local: true,
                    backfill: !rec,
                },
                SlotOp::Request {
                    immediate: false,
                    prio,
                },
            ),
        }
        self.after_event(store);
    }

    /// Which local slots this PG's state justifies: `(recovery, backfill)`. `PgSet` gives back anything else (safety
    /// net for interval changes, removal and every path that resets the PG without saying so).
    pub fn local_resv_needed(&self) -> (bool, bool) {
        use ASt::*;
        match self.st {
            St::Primary(PSt::Active(
                WaitLocalRecoveryReserved | WaitRemoteRecoveryReserved | Recovering,
            )) => (true, false),
            St::Primary(PSt::Active(
                WaitLocalBackfillReserved | WaitRemoteBackfillReserved | Backfilling,
            )) => (false, true),
            _ => (false, false),
        }
    }

    fn start_recovery_remote(&mut self) {
        self.set_st(St::Primary(PSt::Active(ASt::WaitRemoteRecoveryReserved)));
        let peers: Vec<PgShard> = self
            .prim
            .acting_recovery_backfill
            .iter()
            .copied()
            .filter(|p| *p != self.me && !self.prim.backfill_targets.contains(p))
            .filter(|p| self.prim.peer_missing.get(p).is_some_and(|m| !m.is_empty()))
            .collect();
        if peers.is_empty() {
            self.begin_recovering();
            return;
        }
        // Slots are requested one at a time in ascending OSD order: ordered acquisition rules out
        // AB-BA deadlocks between PGs that need the same set of remote slots.
        self.rec.reserve_wait = peers.iter().map(|p| p.osd).collect();
        self.rec_request_next();
    }

    fn rec_request_next(&mut self) {
        if self.rec.reserve_cur.is_some() {
            return;
        }
        let Some(o) = self.rec.reserve_wait.iter().next().copied() else {
            self.begin_recovering();
            return;
        };
        self.rec.reserve_wait.remove(&o);
        self.rec.reserve_cur = Some(o);
        let epoch = self.map.epoch();
        let prio = self.recovery_priority();
        self.send_repl(
            o,
            MRecoveryReserve {
                pgid: self.spg_of(o),
                query_epoch: epoch,
                ty: MRecoveryReserve::REQUEST,
                priority: prio,
            },
            0,
        );
    }

    pub(crate) fn spg_of(&self, osd: i32) -> SpgT {
        SpgT {
            pgid: self.spg.pgid,
            shard: self.pshard(osd).shard,
        }
    }

    /// `osd` holds or is asked for our recovery slot.
    pub(crate) fn rec_engaged(&self, osd: i32) -> bool {
        self.rec.reserved.contains(&osd) || self.rec.reserve_cur == Some(osd)
    }

    /// `osd` holds or is asked for our backfill slot.
    pub(crate) fn bf_engaged(&self, osd: i32) -> bool {
        self.bf.reserved.contains_key(&osd) || self.bf.reserve_cur.is_some_and(|p| p.osd == osd)
    }

    fn primary_granted(&mut self, from: i32) {
        if self.rec.reserve_cur == Some(from) {
            self.rec.reserve_cur = None;
            if std::mem::take(&mut self.rec.cur_cancelled) {
                let epoch = self.map.epoch();
                self.send_repl(
                    from,
                    MRecoveryReserve::reply(self.spg_of(from), epoch, MRecoveryReserve::RELEASE),
                    0,
                );
                if self.st == St::Primary(PSt::Active(ASt::WaitRemoteRecoveryReserved)) {
                    self.rec_request_next();
                }
                return;
            }
            self.rec.reserved.insert(from);
            if self.st == St::Primary(PSt::Active(ASt::WaitRemoteRecoveryReserved)) {
                self.rec_request_next();
            }
        } else if !self.rec.reserved.contains(&from) && !self.bf_engaged(from) {
            // stale grant (a duplicated request re-reserved the slot after our release): give it back, unless the
            // peer holds / is asked for our BACKFILL slot: RELEASE frees whatever slot the replica holds (classic RRC
            // RecoveryDone -> RepNotRecovering; ours `rep_release`)
            let epoch = self.map.epoch();
            self.send_repl(
                from,
                MRecoveryReserve::reply(self.spg_of(from), epoch, MRecoveryReserve::RELEASE),
                0,
            );
        } else if !self.rec.reserved.contains(&from) {
            self.discard("stale recovery grant, peer busy with backfill");
        }
    }

    fn begin_recovering(&mut self) {
        if self.rec.slot_lost {
            return self.defer_recovery();
        }
        self.set_st(St::Primary(PSt::Active(ASt::Recovering)));
        self.state &= !pgs::RECOVERY_WAIT;
        self.state |= pgs::RECOVERING;
        self.rec.refused_by_full = None;
    }

    pub(crate) fn release_recovery_reservations(&mut self) {
        self.slot_release(SlotPool::Resv {
            local: true,
            backfill: false,
        });
        let peers: Vec<i32> = std::mem::take(&mut self.rec.reserved).into_iter().collect();
        self.rec.cur_cancelled = self.rec.reserve_cur.is_some();
        let epoch = self.map.epoch();
        for o in peers {
            self.send_repl(
                o,
                MRecoveryReserve::reply(self.spg_of(o), epoch, MRecoveryReserve::RELEASE),
                0,
            );
        }
        self.rec.reserve_wait.clear();
    }

    // ---- flags and refused / revoked reservations (primary; spec peering.md 4.4, 5.3, 9.4) ---------------------

    fn degraded_now(&self) -> bool {
        self.state & (pgs::DEGRADED | pgs::UNDERSIZED) != 0
    }

    /// NORECOVER / PAUSEREC hold log-based recovery; NOREBALANCE holds it unless the PG is degraded.
    pub(crate) fn recovery_blocked(&self) -> bool {
        let f = self.map.rb_flags();
        f.norecover || f.pauserec || (f.norebalance && !self.degraded_now())
    }

    /// NORECOVER and PAUSEREC also hold backfill; NOBACKFILL; NOREBALANCE unless the PG is degraded.
    pub(crate) fn backfill_blocked(&self) -> bool {
        let f = self.map.rb_flags();
        f.norecover || f.pauserec || f.nobackfill || (f.norebalance && !self.degraded_now())
    }

    /// Flag-held start of recovery: no reservation traffic, the PG shows `recovery_wait`.
    pub(crate) fn hold_recovery(&mut self) {
        self.set_st(St::Primary(PSt::Active(ASt::NotRecovering)));
        self.state &= !pgs::RECOVERING;
        self.state |= pgs::RECOVERY_WAIT;
    }

    /// Flag-held start of backfill: no reservation traffic, the PG shows `backfill_wait`.
    pub(crate) fn hold_backfill(&mut self) {
        self.set_st(St::Primary(PSt::Active(ASt::NotBackfilling)));
        self.state &= !pgs::BACKFILLING;
        self.state |= pgs::BACKFILL_WAIT;
    }

    /// A replica refused (REJECT_TOOFULL) or withdrew (REVOKE_TOOFULL) its backfill slot: release everything, show
    /// `backfill_toofull`, try again after `osd_backfill_retry_interval`.
    pub(crate) fn backfill_toofull(&mut self, from: i32) {
        if !self.bf_reservation_live(from) {
            self.discard("backfill toofull outside a reservation");
            return;
        }
        self.stop_backfill();
        self.state &= !(pgs::BACKFILL_WAIT | pgs::BACKFILLING);
        self.state |= pgs::BACKFILL_TOOFULL;
        self.set_st(St::Primary(PSt::Active(ASt::NotBackfilling)));
        self.rec.retry_at = self.now + self.cfg.backfill_retry;
        self.rec.refused_by_full = Some((from, self.map.epoch()));
        self.notes.push(format!(
            "pg {}: backfill held: osd.{} is backfillfull, retry in {}s",
            self.spg,
            from,
            self.cfg.backfill_retry / crate::types::SEC
        ));
    }

    /// A replica withdrew our backfill slot: its reserver preempted it for a higher priority request (or, toward
    /// classic, a push it refused came back as the specified withdrawal). Classic `DeferBackfill` (peering.md 4.4,
    /// 5.2): stop, release, queue the reservation again at once. Never a scan failure — a target whose scan listing
    /// fails fail-stops (spec replication.md 7.2, adr 0595 am. 1), and an unanswered GET_DIGEST stalls at its deadline.
    pub(crate) fn backfill_revoked(&mut self, from: i32) {
        if !self.bf_reservation_live(from) {
            self.discard("backfill revoke outside a reservation");
            return;
        }
        self.defer_backfill();
    }

    /// Stop, release, queue again (a preempted backfill: classic `DeferBackfill` / `RemoteReservationRevoked`).
    pub(crate) fn defer_backfill(&mut self) {
        self.rec.slot_lost = false;
        self.stop_backfill();
        self.state &= !(pgs::BACKFILL_WAIT | pgs::BACKFILLING);
        self.start_backfill_reservation();
    }

    /// The OSD-wide local reserver took our granted slot for a higher priority request (its slot is free already): give
    /// the remote slots back and queue again with the same priority rules as after a replica's REVOKE (classic
    /// `DeferRecovery` / `DeferBackfill` with delay 0). While the remote requests are pending the PG finishes that
    /// exchange first (classic ignores the preemption there and runs on without the slot, outside the budget): it defers
    /// when the last grant arrived.
    pub fn local_preempted(&mut self, now: Mono, backfill: bool) {
        self.now = now;
        use ASt::*;
        match (self.st, backfill) {
            (St::Primary(PSt::Active(Backfilling)), true) => self.defer_backfill(),
            (St::Primary(PSt::Active(Recovering)), false) => self.defer_recovery(),
            (St::Primary(PSt::Active(WaitRemoteBackfillReserved)), true)
            | (St::Primary(PSt::Active(WaitRemoteRecoveryReserved)), false) => {
                self.rec.slot_lost = true;
            }
            _ => {}
        }
    }

    /// Stop, release, queue again (a preempted recovery).
    pub(crate) fn defer_recovery(&mut self) {
        self.rec.slot_lost = false;
        self.release_recovery_reservations();
        self.cancel_inflight();
        self.state &= !(pgs::RECOVERY_WAIT | pgs::RECOVERING);
        self.start_recovery_reservation();
    }

    /// A replica preempted our recovery slot: stop, release, queue again (once pending requests are answered).
    pub(crate) fn recovery_revoked(&mut self, from: i32) {
        let live = matches!(
            self.st,
            St::Primary(PSt::Active(
                ASt::WaitRemoteRecoveryReserved | ASt::Recovering
            ))
        ) && (self.rec.reserved.contains(&from)
            || (self.rec.reserve_cur == Some(from) && !self.rec.cur_cancelled));
        if !live {
            self.discard("recovery revoke outside a reservation");
            return;
        }
        // While requests are pending, finish that exchange first (as for a local preemption): deferring now would let
        // the GRANT of the request in flight reach a primary in WaitLocalRecoveryReserved (classic ignores the REVOKE
        // there and never sees such a GRANT).
        if self.st == St::Primary(PSt::Active(ASt::WaitRemoteRecoveryReserved)) {
            self.rec.slot_lost = true;
            return;
        }
        self.defer_recovery();
    }

    fn bf_reservation_live(&self, from: i32) -> bool {
        matches!(
            self.st,
            St::Primary(PSt::Active(
                ASt::WaitRemoteBackfillReserved | ASt::Backfilling
            ))
        ) && self.prim.backfill_targets.iter().any(|p| p.osd == from)
    }

    /// Same-interval map change: a peer that went down or came back since we asked it answers nothing (its reply is
    /// gone with the message). Forget the stray FULLLOG probes we wait for (`peer_missing_requested`) and the pulls in
    /// flight to such a source, so `probe_strays` asks the new incarnation and the next recovery pass picks another
    /// holder — or the object turns unfound. A PG that waits for an answer nobody will send stays Recovering with its
    /// recovery reservations held forever (classic drops such peers' requested-missing on advmap,
    /// `check_recovery_sources`; spec missing-loc.md 5). EC sub-reads use the same [`Pg::src_gone`] predicate in
    /// `ec_tick`. `true` = something was dropped.
    pub(crate) fn recovery_sources_check(&mut self) -> bool {
        let probes: Vec<PgShard> = self
            .prim
            .peer_missing_requested
            .iter()
            .copied()
            .filter(|p| self.src_gone(p.osd, self.prim.queries.get(p).map(|q| q.epoch_sent)))
            .collect();
        for p in &probes {
            self.prim.peer_missing_requested.remove(p);
        }
        let pulls: Vec<Hobject> = self
            .rec
            .pulls
            .iter()
            .filter(|(_, i)| self.src_gone(i.from, Some(i.epoch)))
            .map(|(o, _)| o.clone())
            .collect();
        for o in &pulls {
            self.rec.pulls.remove(o);
            self.rec.direct.remove(o);
        }
        !probes.is_empty() || !pulls.is_empty()
    }

    /// A refused chunk cannot use the target's advertised base. Forget only this stream and its base, retaining
    /// direct ownership/priority so the next local recovery step builds a full push without background admission.
    fn invalidate_push(&mut self, oid: &Hobject, from: i32) {
        self.rec.pushes.remove(&(oid.clone(), from));
        self.rec.cont_due.remove(&(oid.clone(), from));
        let peer = self.pshard(from);
        if let Some(pm) = self.prim.peer_missing.get_mut(&peer) {
            pm.forget_have(oid);
        }
    }

    /// Classic has no negative PushReply. Only a granted slot can be withdrawn (peering.md 5.2): a REVOKE
    /// without one has unspecified effects at a classic primary, and releasing a queued slot loses its GRANT.
    /// Reservation-free refusals to classic stay unacknowledged until a new interval; never invent success.
    fn revoke_refused_push(&mut self) {
        if let RepRes::Recovering { backfill } = self.rep_res {
            self.remote_resv_reply(backfill, false);
            self.rep_release();
        }
    }

    /// Stop background work when its reservation or admission is lost. A direct attempt owns no reservation and
    /// remains live. Keep the sent-chunk identities so replies can be matched after cancellation.
    fn cancel_inflight(&mut self) {
        let direct = &self.rec.direct;
        self.rec.pulls.retain(|o, _| direct.contains_key(o));
        self.rec.pushes.retain(|(o, _), _| direct.contains_key(o));
        self.rec.cont_due.retain(|(o, _), _| direct.contains_key(o));
        self.rec.deletes.retain(|(o, _)| direct.contains_key(o));
        self.ep.recov.cancel();
    }

    pub(crate) fn stop_backfill(&mut self) {
        self.leave_backfilling();
        self.release_backfill_reservations();
        self.bf.targets.clear();
        self.bf.punch.clear();
        self.cancel_inflight();
    }

    /// Every exit from `Backfilling` (finish, preemption, too full, error) clears both forced flags (spec
    /// force-recovery.md 6.4).
    pub(crate) fn leave_backfilling(&mut self) {
        if self.st == St::Primary(PSt::Active(ASt::Backfilling)) {
            self.state &= !(pgs::FORCED_RECOVERY | pgs::FORCED_BACKFILL);
        }
    }

    /// Resume work that flags or a retry timer held back. Runs at the start of every housekeeping pass.
    pub(crate) fn rb_step(&mut self) {
        self.bf_scan_deadlines();
        self.damage_settle();
        // a flag set while work is in progress: like classic, defer and RELEASE the reservations (other PGs may
        // need the slots), wait in the held state, re-request when the flag clears
        match self.st {
            St::Primary(PSt::Active(
                ASt::WaitLocalRecoveryReserved | ASt::WaitRemoteRecoveryReserved | ASt::Recovering,
            )) if self.recovery_blocked() => {
                self.release_recovery_reservations();
                self.cancel_inflight();
                self.hold_recovery();
            }
            St::Primary(PSt::Active(
                ASt::WaitLocalBackfillReserved | ASt::WaitRemoteBackfillReserved | ASt::Backfilling,
            )) if self.backfill_blocked() => {
                self.stop_backfill();
                self.hold_backfill();
            }
            _ => {}
        }
        if self.rec.unfound_hold {
            if self.st != St::Primary(PSt::Active(ASt::NotRecovering)) {
                // recovery restarted by another path: the hold is over
                self.rec.unfound_hold = false;
                self.state &= !pgs::RECOVERY_UNFOUND;
            } else {
                // classic DoRecovery after UnfoundRecovery: a marking committed or a source turned up
                if self.unfound_resume_due() {
                    self.rec.unfound_hold = false;
                    self.state &= !pgs::RECOVERY_UNFOUND;
                    self.on_activate_complete();
                }
                return;
            }
        }
        match self.st {
            St::Primary(PSt::Active(ASt::NotRecovering))
                if !self.recovery_blocked()
                    && (self.rec.retry_at == 0 || self.now >= self.rec.retry_at) =>
            {
                self.rec.retry_at = 0;
                self.state &= !(pgs::RECOVERY_WAIT | pgs::RECOVERY_TOOFULL);
                self.on_activate_complete();
            }
            St::Primary(PSt::Active(ASt::NotBackfilling))
                if !self.backfill_blocked()
                    && (self.rec.retry_at == 0 || self.now >= self.rec.retry_at) =>
            {
                self.rec.retry_at = 0;
                self.state &= !(pgs::BACKFILL_WAIT | pgs::BACKFILL_TOOFULL | pgs::BACKFILL_UNFOUND);
                self.on_activate_complete();
            }
            _ => {}
        }
    }
    // ---- primary engine ---------------------------------------------------------------------------------------

    /// Recovery / backfill ops this PG has in flight (pull, push, delete: one per object), the units of the OSD-wide
    /// `osd_recovery_max_active` budget. Counted from the state, so an op cleared by an interval change or a cancel
    /// frees its unit with no bookkeeping of its own. A client-blocked start outside the background round counts too
    /// (spec replication.md 6.7 rule 6: it bypasses admission but not the accounting).
    pub(crate) fn rec_inflight(&self) -> usize {
        let rec = || {
            self.rec.pulls.len()
                + self.rec.pushes.len()
                + self.rec.deletes.len()
                + self
                    .rec
                    .direct
                    .keys()
                    .filter(|o| {
                        !self.rec.pulls.contains_key(*o)
                            && !self.rec.pushes.keys().any(|(x, _)| x == *o)
                            && !self.rec.deletes.iter().any(|(x, _)| x == *o)
                    })
                    .count()
        };
        match self.st {
            // Replicated backfill pushes already live in rec.pushes; counting the frontier's pushing markers
            // as well would charge each transfer twice. EC backfill retains its existing shard accounting.
            St::Primary(PSt::Active(ASt::Backfilling)) if self.pool.is_erasure => {
                self.bf.targets.values().map(|b| b.pushing.len()).sum()
            }
            St::Primary(PSt::Active(_)) if self.pool.is_erasure => {
                self.ep.recov.ops.len() + self.rec.deletes.len()
            }
            St::Primary(PSt::Active(_)) => rec(),
            _ => 0,
        }
    }

    /// Objects the next pass may start with `inflight` running: up to the lease and the dispatch burst.
    pub(crate) fn rec_start_max(&self, inflight: usize) -> usize {
        self.rec.cap.min(inflight + self.rec.burst)
    }

    /// `n` objects started: they use up the dispatch burst.
    pub(crate) fn rec_started(&mut self, n: usize) {
        self.rec.burst = self.rec.burst.saturating_sub(n);
    }

    /// QoS inputs of the next recovery / backfill dispatch: the PG's reservation priority (its class, spec op-qos.md
    /// 2) and the average object size of its published stats (the mclock cost per object, at least 1).
    pub(crate) fn rec_qos(&self) -> (u32, u64) {
        let prio = if self.st == St::Primary(PSt::Active(ASt::Backfilling)) {
            self.backfill_priority()
        } else {
            self.recovery_priority()
        };
        (prio, self.avg_object_size())
    }

    /// Average object size of the published PG stats, at least 1 (the mclock cost of one object, spec op-qos.md 2.1
    /// note 3).
    pub(crate) fn avg_object_size(&self) -> u64 {
        let s = &self.info.stats.stats.sum;
        ((s.num_bytes.max(0) as u64) / (s.num_objects.max(1) as u64)).max(1)
    }

    /// The budget changed (a lease was granted): run the recovery / backfill pass again.
    pub(crate) fn rec_kick(&mut self, now: Mono, store: &impl PgStoreOps) {
        self.now = now;
        self.after_event(store);
    }

    /// Drive pulls and pushes while Recovering. Replicated: the store reads do not wait for the device
    /// ([`Pg::rec_reads`]); a read that needs loads ends the pass, the pass after the store wake goes on from there.
    pub(crate) fn recovery_step(&mut self, store: &impl PgStoreOps) {
        if self.pool.is_erasure {
            return self.ec_recovery_step(store);
        }
        self.rec_reads(store, |pg| pg.rep_recovery_pass(store, None));
    }

    /// Run the recovery store reads of `f` without waiting for the device (adr 0756 form R,
    /// [`PgStoreOps::reads_later`]). A read answered [`StoreReadError::Later`] calls [`Pg::rd_later`] and its pass stops;
    /// [`Pg::rd_settle`] at the end of the event starts, keeps or ends the wait.
    pub(crate) fn rec_reads(&mut self, store: &impl PgStoreOps, f: impl FnOnce(&mut Self)) {
        let before = std::mem::take(&mut self.rd_wait.refused);
        self.rd_wait.ran = true;
        store.reads_later(self.rd_wait.lease, || f(self));
        self.rd_wait.refused |= before;
    }

    /// One store read of a [`Pg::rec_reads`] pass as one run of the read session of the wait's lease
    /// ([`PgStoreOps::lease_session`], like [`Pg::bf_read`]; adr 0756 amendment 2): a re-run of a refused read waits
    /// only for the writes queued before its first run under the lease, so a stream of the PG's writes (each parked
    /// write refuses every object read of the PG outside a session) cannot starve it. A read may thus miss a write to
    /// its object queued later. Never one that matters: the push group reads no object with a write in flight
    /// (`write_in_flight` / `applying`, checked in the same step), a revert reads an object missing here (client writes
    /// to it wait as degraded), a clone's head SnapSet keeps the clone's entry until a snap trim (only in a clean PG),
    /// and a continuation chunk of the version before a write is never taken for the newer version (`MissingSet::got`
    /// needs `need <= version`): the object is pushed again.
    fn rec_read<R>(
        &self,
        store: &impl PgStoreOps,
        f: impl FnOnce() -> Result<R, StoreReadError>,
    ) -> Result<R, StoreReadError> {
        store.lease_session(self.rd_lease(), f)
    }

    /// A recovery read of `oid` needs store loads (submitted by the store): the pass stops at it.
    fn rd_later(&mut self, oid: &Hobject) {
        self.rd_wait.refused = true;
        self.rd_wait.obj = Some(oid.clone());
    }

    /// One store read of a primary pass in form R ([`Pg::rec_reads`] for a single read, so reads that are not converted
    /// yet stay outside the non-blocking scope): [`StoreReadError::Later`] marks the wait on `oid` ([`Pg::rd_later`]); the
    /// caller keeps its work item and stops, the pass after the store wake runs it again.
    pub(crate) fn rd_read<R>(
        &mut self,
        store: &impl PgStoreOps,
        oid: &Hobject,
        f: impl FnOnce() -> Result<R, StoreReadError>,
    ) -> Result<R, StoreReadError> {
        self.rd_wait.ran = true;
        let r = store.reads_later(self.rd_wait.lease, f);
        if matches!(r, Err(StoreReadError::Later)) {
            self.rd_later(oid);
        }
        r
    }

    /// [`Pg::rd_read`] of EC store reads, which answer errnos (adr 0756 step 8): `f` is one [`run_reads`] run in the read
    /// session of the wait's lease (the [`Pg::rec_read`] rules: the reads are of objects missing on a peer or here, whose
    /// client writes wait as degraded, and of a clone's head SnapSet), refused as a whole.
    pub(crate) fn rd_run<R>(
        &mut self,
        store: &impl PgStoreOps,
        oid: &Hobject,
        f: impl FnOnce(&mut Self) -> R,
    ) -> Result<R, StoreReadError> {
        self.rd_wait.ran = true;
        let lease = self.rd_wait.lease;
        let r = run_reads(store, lease, true, || f(self));
        if r.is_err() {
            self.rd_later(oid);
        }
        r
    }

    /// The recovery and backfill passes of this event run (not held by the recovery sleep): a wait that none of them
    /// renews ends ([`Pg::rd_settle`]), also when the pass that waited reads nothing any more (its backfill stopped, an
    /// EC pass whose reads are not form R yet).
    pub(crate) fn rd_passes_ran(&mut self) {
        self.rd_wait.ran = true;
    }

    /// The lease of the recovery read wait (0 = none yet: the first refusal opens it, [`Pg::rd_settle`]).
    pub(crate) fn rd_lease(&self) -> u64 {
        self.rd_wait.lease
    }

    /// Does a recovery read wait for store loads?
    pub(crate) fn rd_waiting(&self) -> bool {
        self.rd_wait.held.since().is_some()
    }

    /// End of an event's recovery reads: a refusal starts or keeps the wait (the re-runs read under a residency lease; a
    /// wait older than `REPOP_HELD_COMPLAINT_NS` is reported once per period, it goes on); a read scope that ran without
    /// one ends it. No scope ran (the pass is paced by the recovery sleep): unchanged.
    pub(crate) fn rd_settle(&mut self, store: &impl PgStoreOps) {
        let ran = std::mem::take(&mut self.rd_wait.ran);
        if std::mem::take(&mut self.rd_wait.refused) {
            if self.rd_wait.lease == 0 {
                self.rd_wait.lease = self.lease_open(store);
            }
            let (now, spg) = (self.now, self.spg);
            let w = &mut self.rd_wait;
            w.held.hold(now);
            let obj = w
                .obj
                .as_ref()
                .map(|o| String::from_utf8_lossy(&o.oid).into_owned());
            w.held.warn(now, "recovery read", |secs| {
                format!(
                    "pg {spg}, object {}, waits {secs} s for store loads; still waiting",
                    obj.unwrap_or_default()
                )
            });
        } else if ran && (self.rd_wait.lease != 0 || self.rd_waiting()) {
            self.rd_end(store);
        }
    }

    /// The recovery read wait ends (its pass is done or no longer due): release its lease.
    pub(crate) fn rd_end(&mut self, store: &impl PgStoreOps) {
        let lease = std::mem::take(&mut self.rd_wait).lease;
        self.lease_release(store, lease);
    }

    /// Replicated [`Pg::recovery_step`]; runs inside [`Pg::rec_reads`]. `only`: the one object a blocked client waits
    /// for ([`Pg::start_object_recovery`]), started outside the PG's background round; `None`: the background round.
    fn rep_recovery_pass(&mut self, store: &impl PgStoreOps, only: Option<&Hobject>) {
        let bg = only.is_none();
        if !matches!(self.st, St::Primary(PSt::Active(_))) {
            return;
        }
        if bg && (self.st != St::Primary(PSt::Active(ASt::Recovering)) || self.recovery_blocked()) {
            return;
        }
        // A client-blocked start runs at the fixed messenger priority HIGH and pays no background gate: not
        // `osd_recovery_sleep*`, not `osd_recovery_max_single_start`, not `osd_recovery_max_active`, not norecover /
        // nobackfill / rebalance / the pause (spec replication.md 6.7 rules 4, 6, 7). It still arrives at a started
        // PG as one more op of the same per-object bookkeeping (`rec.pulls` / `rec.pushes` / `rec.deletes`).
        let prio = only
            .and_then(|o| self.rec.direct.get(o).copied())
            .unwrap_or_else(|| self.recovery_message_priority());
        let peers = only.map_or_else(|| self.recovery_peers(), |o| self.direct_recovery_peers(o));
        if bg {
            let peers_done = peers
                .iter()
                .all(|p| self.prim.peer_missing.get(p).is_none_or(|m| m.is_empty()));
            if self.missing.is_empty()
                && peers_done
                && self.rec.pulls.is_empty()
                && self.rec.pushes.is_empty()
                && self.rec.deletes.is_empty()
            {
                self.all_recovered();
                return;
            }
        }
        let mut inflight = self.rec_inflight();
        let started_from = inflight;
        let max = if bg {
            self.rec_start_max(inflight)
        } else {
            usize::MAX
        };
        // 1. our own missing objects: pull
        let mut dirty = false;
        let mine: Vec<(Eversion, Hobject, bool)> = match only {
            // still missing here (`is_delete`: the needed version is a removal) and not already recovering
            Some(o) => self
                .missing
                .get(o)
                .map(|i| (i.need, o.clone(), i.is_delete()))
                .into_iter()
                .collect(),
            None if inflight >= max => {
                // at the cap nothing starts: skip collecting and ordering the missing set
                self.rec.wants |= !self.missing.is_empty();
                Vec::new()
            }
            None => {
                let mut mine: Vec<_> = self
                    .missing
                    .iter()
                    .map(|(o, i)| (i.need, o.clone(), i.is_delete()))
                    .collect();
                // stable sort of an oid-ordered list: ties stay in oid order
                mine.sort_by_cached_key(|(need, oid, _)| self.rec.order(*need, oid));
                mine
            }
        };
        for (need, oid, is_delete) in mine {
            if inflight >= max {
                self.rec.wants = true;
                break;
            }
            if self.rd_wait.refused {
                break;
            }
            if self.rec.pulls.contains_key(&oid) || (bg && self.rec.direct.contains_key(&oid)) {
                continue;
            }
            if is_delete {
                self.txn.push(StoreOp::RemoveObject(oid.clone()));
                self.missing.got_delete(&oid, need);
                dirty = true;
                continue;
            }
            // LOST_REVERT (mark_unfound_lost): the data wanted is an older version, held by us or by a peer
            let revert = self.revert_of(&oid, need);
            if let Some(old) = revert
                && self.missing.get(&oid).is_some_and(|i| i.have == old)
                && self.revert_in_place(store, &oid, need, old)
            {
                dirty = true;
                continue;
            }
            if self.rd_wait.refused {
                break;
            }
            // A clone travels with its head's SnapSet: every receiver derives the clone's mapper entry from it.
            // Classic `prepare_pull` requires the head to be recovered first and takes the SnapSet from it; a
            // classic source only echoes the `ss` we send (`handle_pull` fills size, copy_subset and oi), so the
            // clone waits for our head and carries the SnapSet of that head. A head whose SnapSet cannot be read
            // (absent or damaged) is no source either: the clone waits, like for a missing head, and the next pass
            // retries instead of sending an empty SnapSet that would leave the clone unmapped.
            if self.clone_waits_for_head(&oid) {
                continue;
            }
            let ss = if crate::snaps::is_clone(&oid) {
                let head = head_of(&oid);
                match self.rec_read(store, || store.recovery_info_checked(self.spg, &head)) {
                    Ok(h) => h.ss,
                    Err(StoreReadError::Later) => {
                        self.rd_later(&head);
                        break;
                    }
                    // Permanent (adr 0756 form R: only Later is not damage): our head is unusable here, so the clone
                    // can never carry its SnapSet. Skipping it silently would stall recovery forever (the clone stays
                    // in the missing set, reads of the object family stay blocked). Mark the head damaged instead: it is
                    // pulled from a healthy peer, `clone_waits_for_head` holds the clone until then and the next pass
                    // retries it with the repaired head.
                    Err(_) => {
                        self.local_damage(&head, None);
                        continue;
                    }
                }
            } else {
                Default::default()
            };
            let src = self.pull_source(&peers, &oid, need);
            let Some(src) = src else {
                continue; // unfound (lost.rs): waits for a source or mark_unfound_lost
            };
            let ri = ObjectRecoveryInfo {
                soid: oid.clone(),
                version: match revert {
                    Some(old)
                        if self
                            .prim
                            .peer_missing
                            .get(&src)
                            .is_some_and(|m| m.contains(&oid)) =>
                    {
                        old
                    }
                    // damaged object older than the log: the source answers with its own version
                    _ if need == crate::damage::NEED_ANY => Eversion::default(),
                    _ => need,
                },
                size: u64::MAX,
                copy_subset: BTreeMap::from([(0, u64::MAX)]),
                object_exist: false,
                ss,
                ..Default::default()
            };
            let prog = ObjectRecoveryProgress::default();
            self.rec.pulls.insert(
                oid.clone(),
                PullInfo {
                    from: src.osd,
                    epoch: self.map.epoch(),
                    info: ri.clone(),
                    progress: prog.clone(),
                    stat: RecStat::default(),
                },
            );
            self.send_pull(src, ri, prog, prio);
            inflight += 1;
        }
        if dirty {
            recompute_last_complete(&self.log, &mut self.info, &self.missing);
            self.info_dirty = true;
        }
        // 2. pushes to peers
        for p in &peers {
            if self.rd_wait.refused {
                break;
            }
            let Some(pm) = self.prim.peer_missing.get(p) else {
                continue;
            };
            // the client-blocked start takes only the object the op waits for, and only from the peers that miss it
            if let Some(o) = only
                && !pm.contains(o)
            {
                continue;
            }
            if inflight >= max {
                if !pm.is_empty() {
                    self.rec.wants = true;
                }
                continue;
            }
            let mut items: Vec<(Eversion, Hobject, Eversion, bool)> = pm
                .iter()
                .filter(|(o, _)| only.is_none_or(|x| *o == x))
                .map(|(o, i)| (i.need, o.clone(), i.have, i.is_delete()))
                .collect();
            items.sort_by_cached_key(|(need, oid, ..)| self.rec.order(*need, oid));
            let mut pushes = PushBatch::default();
            let mut deletes: Vec<(Hobject, Eversion)> = Vec::new();
            for (need, oid, have, is_delete) in items {
                if inflight >= max {
                    self.rec.wants = true;
                    break;
                }
                if (bg && self.rec.direct.contains_key(&oid))
                    || self.rec.pushes.contains_key(&(oid.clone(), p.osd))
                    || self.rec.deletes.contains(&(oid.clone(), *p))
                {
                    continue;
                }
                if is_delete {
                    self.rec.deletes.insert((oid.clone(), *p));
                    deletes.push((oid, need));
                    inflight += 1;
                    if deletes.len() >= self.cfg.max_push_objects.max(1) {
                        self.flush_recovery_deletes_at(*p, &mut deletes, prio);
                    }
                    continue;
                }
                if self.missing.contains(&oid) {
                    continue; // we have to pull it first
                }
                if self.clone_waits_for_head(&oid) {
                    continue;
                }
                let write_in_flight = self.write_in_flight(&oid);
                if write_in_flight || self.applying.contains_key(&oid) {
                    // its commit runs recovery again, on the version it wrote / just recovered here (a store read before
                    // that commit may not see it yet: spec replication.md 6.6)
                    if write_in_flight {
                        self.counters.recovery_waiting_for_write += 1;
                    }
                    continue;
                }
                // Never skip silently (recovery would never finish): a local copy that is absent, older than the
                // version the peer needs, damaged or unreadable although our missing set says we have it is lost here
                // (classic `primary_error`): it becomes missing and is pulled from a peer that has it. Count it.
                // Both reads are one session run (`Pg::rec_read`): a refused push build re-reads the info under the
                // same barrier. `Ok(Err(why))`: the copy is lost; `Ok(Ok((ri, built)))`: its push, or why it failed.
                let (spg, object_exist) = (self.spg, have != Eversion::default());
                let (max_chunk, max_omap) = (
                    self.cfg.recovery_max_chunk,
                    self.cfg.recovery_max_omap_entries,
                );
                let read = self.rec_read(store, || {
                    let mut ri = match store.recovery_info_checked(spg, &oid) {
                        Err(StoreReadError::Later) => return Err(StoreReadError::Later),
                        // NEED_ANY: a replica's damaged copy older than its log (adr 0065), our current version is it
                        Ok(ri) if ri.version >= need || need == crate::damage::NEED_ANY => ri,
                        Ok(_) | Err(StoreReadError::NoObject) => {
                            return Ok(Err(
                                "recovery: local copy absent or older than needed, re-pulling from a peer",
                            ));
                        }
                        Err(_) => {
                            return Ok(Err(
                                "recovery: local copy unreadable, re-pulling from a peer",
                            ));
                        }
                    };
                    // newer than `need`: push the object as it is (classic pushes the current version); `got` takes it
                    ri.object_exist = object_exist;
                    let prog = ObjectRecoveryProgress::default();
                    match store.build_push(spg, &ri, &prog, max_chunk, max_omap) {
                        Err(StoreReadError::Later) => Err(StoreReadError::Later),
                        built => Ok(Ok((ri, built))),
                    }
                });
                let (ri, built) = match read {
                    Err(_) => {
                        self.rd_later(&oid);
                        break;
                    }
                    Ok(Err(why)) => {
                        self.error(why);
                        self.local_damage(&oid, Some(need));
                        continue;
                    }
                    Ok(Ok(r)) => r,
                };
                match built {
                    Ok(op) => {
                        let after = op.after_progress.clone();
                        self.rec.pushes.insert(
                            (oid.clone(), p.osd),
                            PushInfo {
                                tid: None,
                                info: ri,
                                progress: after,
                                stat: RecStat::of(&op),
                            },
                        );
                        pushes.add(op);
                        self.counters.recovery_pushes += 1;
                        inflight += 1;
                        if pushes.at_limit(&self.cfg) {
                            self.flush_push_batch_at(*p, &mut pushes, prio);
                        }
                    }
                    Err(e) => {
                        self.error("build_push failed");
                        // Readable object_info does not establish that its payload/omap is readable. Like an
                        // info-read failure above, recover our copy before trying to send it to the missing peer.
                        if matches!(e, StoreReadError::Corrupt | StoreReadError::Io) {
                            self.local_damage(&oid, Some(ri.version));
                        }
                    }
                }
            }
            self.flush_push_batch_at(*p, &mut pushes, prio);
            self.flush_recovery_deletes_at(*p, &mut deletes, prio);
        }
        if bg {
            self.rec_started(inflight - started_from);
            self.maybe_unfound_recovery();
        }
    }

    /// Client-blocked object recovery (spec replication.md 6.7): a client read or write waits for `head` (or for one of
    /// its clones), start that object's recovery now instead of at the PG's next background round. A direct per-object
    /// start on the ordinary recovery backend and missing bookkeeping: it enters none of the PG's recovery substates
    /// (`WaitLocalRecoveryReserved` -> `WaitRemoteRecoveryReserved` -> `Recovering`), asks for no reservation and sends
    /// at priority HIGH (`Pg::rep_recovery_pass`, `only`).
    ///
    /// Nothing happens when the object needs no recovery, is already recovering (one entry per object is shared with
    /// the background round), is unfound (no speculative recovery) or lies beyond a backfill frontier (no such
    /// item is in our missing sets). Immediate means an immediate attempt, not a guaranteed completion.
    pub fn start_object_recovery(&mut self, store: &impl PgStoreOps, head: &Hobject) {
        if self.pool.is_erasure
            || self.refuse.is_some()
            || !matches!(self.st, St::Primary(PSt::Active(_)))
        {
            return;
        }
        // The engine may report damage to a clone. Its dependency and the wait queues belong to the head family.
        let head = head_of(head);
        // A clone may depend on its head's SnapSet; start both through the same deduplicated backend.
        self.start_direct_object(store, &head);
        if let Some(oid) = self.missing_family(&head)
            && oid != head
        {
            self.start_direct_object(store, &oid);
        }
        // A direct delete/revert (or damage found while building a push) can mutate missing state without a message.
        // Persist it now; this hook need not be followed by a PG event before the client parks.
        if !self.txn.is_empty() || self.missing.is_dirty() || self.info_dirty {
            self.flush(Pending::Plain);
        }
        self.rd_settle(store);
    }

    /// Backfill targets are eligible only for an explicit missing item at or behind their known frontier. Merely
    /// lying beyond that frontier does not qualify an object for the client shortcut.
    fn direct_recovery_peers(&self, oid: &Hobject) -> Vec<PgShard> {
        self.prim
            .acting_recovery_backfill
            .iter()
            .copied()
            .filter(|p| {
                *p != self.me
                    && (!self.prim.backfill_targets.contains(p)
                        || (self
                            .prim
                            .peer_info
                            .get(p)
                            .is_some_and(|i| oid <= &i.last_backfill)
                            && self
                                .prim
                                .peer_missing
                                .get(p)
                                .is_some_and(|m| m.contains(oid))))
            })
            .collect()
    }

    fn start_direct_object(&mut self, store: &impl PgStoreOps, oid: &Hobject) {
        // Attaching a client never promotes or restarts an existing background attempt.
        if self.rec.direct.contains_key(oid)
            || self.rec.pulls.contains_key(oid)
            || self.rec.pushes.keys().any(|(o, _)| o == oid)
            || self.rec.deletes.iter().any(|(o, _)| o == oid)
            || self.applying.contains_key(oid)
        {
            return;
        }
        let peers = self.direct_recovery_peers(oid);
        if let Some(item) = self.missing.get(oid) {
            if !item.is_delete() && self.pull_source(&peers, oid, item.need).is_none() {
                return; // unfound: discovery and the client's existing wait/backoff policy remain in charge
            }
        } else if !peers.iter().any(|p| {
            self.prim
                .peer_missing
                .get(p)
                .is_some_and(|m| m.contains(oid))
        }) {
            return;
        }
        self.rec.direct.insert(oid.clone(), pgwire::msgs::PRIO_HIGH);
        self.rec_reads(store, |pg| pg.rep_recovery_pass(store, Some(oid)));
        self.release_unfound_direct(oid);
        if crate::snaps::is_clone(oid) {
            // Building the clone pull may discover a damaged head even when it was not missing at entry.
            self.start_direct_object(store, &head_of(oid));
        }
    }

    /// Resume a direct attempt after a store wake or its local install commit. This is ordinary local recovery work,
    /// independent of the background start gates; each outgoing batch retains the attempt's response priority.
    pub(crate) fn direct_recovery_step(&mut self, store: &impl PgStoreOps) {
        if self.pool.is_erasure || !matches!(self.st, St::Primary(PSt::Active(_))) {
            return;
        }
        let objects: Vec<_> = self.rec.direct.keys().cloned().collect();
        for oid in objects {
            if self.applying.contains_key(&oid) {
                continue; // install the pull result durably before reading it for onward pushes
            }
            let needed = self.missing.contains(&oid)
                || self.direct_recovery_peers(&oid).iter().any(|p| {
                    self.prim
                        .peer_missing
                        .get(p)
                        .is_some_and(|m| m.contains(&oid))
                });
            if !needed {
                self.rec.direct.remove(&oid);
                // Read waiters use the head family. Once this dependency is restored, advance to the next missing
                // member even while the background round remains held.
                if let Some(next) = self.missing_family(&head_of(&oid)) {
                    self.start_direct_object(store, &next);
                }
                continue;
            }
            self.rec_reads(store, |pg| pg.rep_recovery_pass(store, Some(&oid)));
            self.release_unfound_direct(&oid);
            if crate::snaps::is_clone(&oid) {
                // A resumed metadata read can discover head damage too, after the initial direct attempt waited.
                self.start_direct_object(store, &head_of(&oid));
            }
            if self.rd_wait.refused {
                break;
            }
        }
    }

    /// Missing state alone does not own recovery budget. Push preparation can discover local damage with no
    /// remaining source. Release that idle attempt to ordinary unfound discovery, while preserving actual work.
    fn release_unfound_direct(&mut self, oid: &Hobject) {
        if self.missing.get(oid).is_some_and(|item| {
            !item.is_delete()
                && self
                    .pull_source(&self.direct_recovery_peers(oid), oid, item.need)
                    .is_none()
        }) && !self.rec.pulls.contains_key(oid)
            && !self.rec.pushes.keys().any(|(o, _)| o == oid)
            && !self.rec.deletes.iter().any(|(o, _)| o == oid)
            && !self.applying.contains_key(oid)
            && !(self.rd_wait.refused && self.rd_wait.obj.as_ref() == Some(oid))
        {
            self.rec.direct.remove(oid);
        }
    }

    /// Where can we get `oid` at `need` or newer: acting members that do not miss it first, then
    /// strays whose info says they have it (spec 6.4 missing_loc; strays are valid sources).
    fn pull_source(
        &self,
        acting_peers: &[PgShard],
        oid: &Hobject,
        need: Eversion,
    ) -> Option<PgShard> {
        self.holders(acting_peers, oid, need).first().copied()
    }

    /// LOST_REVERT, the old version is on our own disk: stamp it with the revert entry's version (object_info only, the
    /// data is already right). `false` = the local copy is not at that version (pull it from a peer), or its read waits for
    /// store loads ([`Pg::rd_later`]).
    fn revert_in_place(
        &mut self,
        store: &impl PgStoreOps,
        oid: &Hobject,
        need: Eversion,
        old: Eversion,
    ) -> bool {
        let local = match self.rec_read(store, || store.recovery_info_checked(self.spg, oid)) {
            Ok(l) => l,
            Err(StoreReadError::Later) => {
                self.rd_later(oid);
                return false;
            }
            Err(_) => return false,
        };
        if local.version != old {
            return false;
        }
        self.txn.push(StoreOp::RecoveryTxn {
            middle: bytes::Bytes::new(),
            data: self.revert_stamp_txn(oid, local.oi, need),
        });
        self.missing.got(oid, need);
        self.mark_applying(oid);
        true
    }

    /// Transaction that rewrites the object_info of `oid` so it carries version `v` (prior = the version it had).
    fn revert_stamp_txn(
        &self,
        oid: &Hobject,
        mut oi: replwire::ObjectInfo,
        v: Eversion,
    ) -> bytes::Bytes {
        oi.prior_version = oi.version;
        oi.version = v;
        let b = denc::to_vec(&oi).expect("encode object_info");
        let mut t = Transaction::new();
        let cx = t.coll(&CollT::Pg(self.spg));
        let ox = t.obj(&Ghobject::head(oid.clone(), self.spg.shard));
        t.push(
            cx,
            TxnOp::SetAttr {
                oid: ox,
                name: b"_",
                value: &b,
            },
        );
        t.encode_v9().expect("encode revert txn").into()
    }

    /// `prio`: the recovery message priority for a new pull, the pull response's priority for its continuation
    /// (classic echoes it, spec replication.md 6.1).
    fn send_pull(
        &mut self,
        src: PgShard,
        ri: ObjectRecoveryInfo,
        prog: ObjectRecoveryProgress,
        prio: u16,
    ) {
        let m = MOSDPGPull {
            pgid: SpgT {
                pgid: self.spg.pgid,
                shard: src.shard,
            },
            map_epoch: self.map.epoch(),
            pulls: vec![PullOp {
                soid: ri.soid.clone(),
                recovery_info: ri,
                recovery_progress: prog,
            }],
            cost: REC_MSG_COST,
            from: self.me,
            min_epoch: self.last_peering_reset,
        };
        self.send_prio(src.osd, Body::Repl(m.into()), 0, prio);
    }

    /// Send the pushes of `batch` to `to` as one `MOSDPGPush` (nothing when empty).
    pub(crate) fn flush_push_batch(&mut self, to: PgShard, batch: &mut PushBatch) {
        let prio = self.recovery_message_priority();
        self.flush_push_batch_at(to, batch, prio);
    }

    /// [`Pg::flush_push_batch`] at an explicit messenger priority: the PG's background recovery priority, or HIGH for
    /// a client-blocked start (spec replication.md 6.7).
    fn flush_push_batch_at(&mut self, to: PgShard, batch: &mut PushBatch, prio: u16) {
        let pushes = batch.take();
        if !pushes.is_empty() {
            self.send_pushes(to, pushes, prio);
        }
    }

    fn push_msg(&self, to: PgShard, pushes: Vec<PushOp>) -> MOSDPGPush {
        let cost = pushes.iter().map(|op| op.cost(REC_MSG_COST)).sum();
        MOSDPGPush {
            pgid: SpgT {
                pgid: self.spg.pgid,
                shard: to.shard,
            },
            map_epoch: self.map.epoch(),
            pushes,
            cost,
            from: self.me,
            min_epoch: self.last_peering_reset,
            is_repair: false,
        }
    }

    /// The next chunk of a push, with the acknowledging reply's priority (classic echoes it, spec replication.md 6.1).
    fn send_push(&mut self, to: PgShard, op: PushOp, prio: u16) {
        self.send_pushes(to, vec![op], prio);
    }

    fn send_pushes(&mut self, to: PgShard, mut pushes: Vec<PushOp>, prio: u16) {
        // A replacement must not overtake an older send of the same object in the messenger priority queue.
        // Keep the normal batch together and split off objects whose predecessor used a different priority.
        let different_priority: Vec<_> = pushes
            .extract_if(.., |op| {
                self.push_stream_priority(to, &op.soid, prio) != prio
            })
            .collect();
        for op in different_priority {
            let prio = self.push_stream_priority(to, &op.soid, prio);
            self.send_recovery_pushes(to, vec![op], prio);
        }
        if !pushes.is_empty() {
            self.send_recovery_pushes(to, pushes, prio);
        }
    }

    pub(crate) fn send_ec_push(&mut self, to: PgShard, op: PushOp) -> u64 {
        let prio = self.push_stream_priority(to, &op.soid, self.recovery_message_priority());
        self.send_recovery_pushes(to, vec![op], prio)
    }

    fn push_stream_priority(&self, to: PgShard, oid: &Hobject, prio: u16) -> u16 {
        self.push_acks
            .0
            .get(&(oid.clone(), to, self.last_peering_reset))
            .map_or(prio, |p| p.prio)
    }

    fn push_reply_echoes_tid(&self, osd: i32) -> bool {
        // The link feature also identifies Flashstore peers before their OSD metadata has arrived.
        let mask = messages::link_feature_mask(self.pool.is_erasure);
        self.nv_peers.contains(&osd) || self.map.osd_features(osd) & mask == mask
    }

    fn send_recovery_pushes(&mut self, to: PgShard, pushes: Vec<PushOp>, prio: u16) -> u64 {
        self.write_tid += 1;
        let tid = self.write_tid;
        let echoes_tid = self.push_reply_echoes_tid(to.osd);
        for op in &pushes {
            if let Some(pi) = self.rec.pushes.get_mut(&(op.soid.clone(), to.osd)) {
                pi.tid = Some(tid);
            }
            match self
                .push_acks
                .0
                .entry((op.soid.clone(), to, self.last_peering_reset))
            {
                Entry::Occupied(mut e) => {
                    let p = e.get_mut();
                    p.echoes_tid |= echoes_tid;
                    if p.echoes_tid {
                        p.earlier.clear();
                    } else {
                        p.earlier.push_back(p.latest);
                    }
                    p.latest = tid;
                }
                Entry::Vacant(e) => {
                    e.insert(PushAcks {
                        latest: tid,
                        earlier: VecDeque::new(),
                        prio,
                        echoes_tid,
                    });
                }
            }
        }
        let m = self.push_msg(to, pushes);
        self.send_prio(to.osd, Body::Repl(m.into()), tid, prio);
        tid
    }

    /// Resolve the reply to its sent chunk before consulting live recovery work. Even a reply for a cancelled
    /// op must consume its own position in a classic stream.
    pub(crate) fn take_push_ack(&mut self, from: PgShard, oid: &Hobject, tid: u64) -> Option<u64> {
        let echoes_tid = self.push_reply_echoes_tid(from.osd);
        self.push_acks
            .take(from, oid, self.last_peering_reset, tid, echoes_tid)
    }

    /// One `MOSDPGRecoveryDelete` for `objects` (spec replication.md 6.5: at most `osd_max_push_objects` per message).
    pub(crate) fn flush_recovery_deletes(
        &mut self,
        to: PgShard,
        objects: &mut Vec<(Hobject, Eversion)>,
    ) {
        let prio = self.recovery_message_priority();
        self.flush_recovery_deletes_at(to, objects, prio);
    }

    /// [`Pg::flush_recovery_deletes`] at an explicit messenger priority (see [`Pg::flush_push_batch_at`]).
    fn flush_recovery_deletes_at(
        &mut self,
        to: PgShard,
        objects: &mut Vec<(Hobject, Eversion)>,
        prio: u16,
    ) {
        let objects = std::mem::take(objects);
        if objects.is_empty() {
            return;
        }
        let m = MOSDPGRecoveryDelete {
            from: self.me,
            pgid: SpgT {
                pgid: self.spg.pgid,
                shard: to.shard,
            },
            map_epoch: self.map.epoch(),
            min_epoch: self.last_peering_reset,
            cost: REC_MSG_COST * objects.len() as u64,
            objects,
        };
        self.send_prio(to.osd, Body::Repl(m.into()), 0, prio);
    }

    /// Primary: a replica acked a push chunk.
    pub(crate) fn on_push_reply(
        &mut self,
        from: i32,
        tid: u64,
        prio: u16,
        m: MOSDPGPushReply,
        store: &impl PgStoreOps,
    ) {
        if !matches!(self.st, St::Primary(PSt::Active(_))) {
            self.push_acks.drain_reply(from, tid, &m);
            self.discard("push reply at non-primary");
            return;
        }
        if m.min_epoch != self.last_peering_reset {
            self.push_acks.drain_reply(from, tid, &m);
            self.discard("push reply of a cancelled interval");
            return;
        }
        if self.pool.is_erasure {
            return self.ec_on_push_reply(from, tid, m, store);
        }
        // A client-blocked push also runs outside the background round (spec replication.md 6.7).
        let p = self.pshard(from);
        // Croit-only refusal (replication.md 6.7): a matching reply lists exactly the applied chunks. Omitted
        // objects were refused, including an empty reply when none applied. Never infer this from a classic peer.
        let mut continue_pushes = false;
        let mut refused: BTreeSet<_> = self
            .rec
            .pushes
            .iter()
            .filter(|((_, to), pi)| {
                *to == from && pi.tid == Some(tid) && self.nv_peers.contains(&from)
            })
            .map(|((oid, _), _)| oid.clone())
            .collect();
        for r in m.replies {
            let ack = self.take_push_ack(p, &r.soid, tid);
            let key = (r.soid.clone(), from);
            let Some(pi) = self.rec.pushes.get_mut(&key) else {
                self.discard("push reply for unknown push");
                continue;
            };
            if ack.is_none() || pi.tid != ack {
                self.discard("push reply of a cancelled or already acknowledged chunk");
                continue;
            }
            pi.tid = None; // consume before a continuation's reads can wait; duplicate replies cannot advance it
            refused.remove(&r.soid);
            if !pi.progress.is_complete() {
                self.rec.cont_due.insert(key, prio); // built below
                continue_pushes = true;
                continue;
            }
            let Some(pi) = self.rec.pushes.remove(&key) else {
                continue;
            };
            self.backfill_push_done(p, &r.soid);
            let v = pi.info.version;
            if let Some(pm) = self.prim.peer_missing.get_mut(&p) {
                pm.got(&r.soid, v);
                let empty = pm.is_empty();
                if let Some(i) = self.prim.peer_info.get_mut(&p)
                    && empty
                {
                    i.last_complete = i.last_update;
                }
            }
            // A refused target still has a missing item even when its stream was removed. Count only after the
            // last required copy completes, never merely because the other live streams have disappeared.
            if !self.missing.contains(&r.soid)
                && !self.prim.acting_recovery_backfill.iter().any(|p| {
                    self.prim
                        .peer_missing
                        .get(p)
                        .is_some_and(|m| m.contains(&r.soid))
                })
                && !self
                    .rec
                    .pushes
                    .range((r.soid.clone(), i32::MIN)..)
                    .next()
                    .is_some_and(|((o, _), _)| *o == r.soid)
            {
                self.object_recovered(pi.stat);
            }
        }
        let mut restart_backfill = false;
        for oid in refused {
            if self.take_push_ack(p, &oid, tid) != Some(tid) {
                continue;
            }
            restart_backfill |=
                self.bf.targets.contains_key(&p) && !self.rec.direct.contains_key(&oid);
            self.invalidate_push(&oid, from);
        }
        if restart_backfill {
            // A backfill refusal needs a new digest (e.g. a punch-only mismatch). Release the still-held slot
            // through the ordinary exchange before re-entering backfill; direct entries survive that cancellation.
            self.defer_backfill();
        }
        if continue_pushes && !self.rec.cont_due.is_empty() {
            self.rec_reads(store, |pg| pg.push_continue_due(store));
        }
    }

    /// Build and send the next chunks of the acked pushes ([`RecoveryState::cont_due`]) without waiting for the device
    /// (inside [`Pg::rec_reads`]): from the reply (classic sends them there, not paced by the recovery sleep), and again
    /// from `after_event` after a store wake for a chunk whose reads needed loads (it stays due with the ones after it).
    pub(crate) fn push_continue_due(&mut self, store: &impl PgStoreOps) {
        if !matches!(self.st, St::Primary(PSt::Active(_))) {
            // like a reply that arrives outside an active primary
            self.rec.cont_due.clear();
            return;
        }
        while !self.rd_wait.refused
            && let Some((key, prio)) = self.rec.cont_due.pop_first()
        {
            let Some(pi) = self.rec.pushes.get(&key) else {
                continue; // cancelled since its reply
            };
            let p = self.pshard(key.1);
            match self.rec_read(store, || {
                store.build_push(
                    self.spg,
                    &pi.info,
                    &pi.progress,
                    self.cfg.recovery_max_chunk,
                    self.cfg.recovery_max_omap_entries,
                )
            }) {
                Ok(op) => {
                    if let Some(pi) = self.rec.pushes.get_mut(&key) {
                        pi.progress = op.after_progress.clone();
                        pi.stat = pi.stat.plus(&op);
                    }
                    self.send_push(p, op, prio);
                }
                Err(StoreReadError::Later) => {
                    self.rd_later(&key.0);
                    self.rec.cont_due.insert(key, prio);
                }
                Err(e) => {
                    let version = pi.info.version;
                    self.rec.pushes.remove(&key);
                    // Only an unreadable copy is damage: a newer version (a write to an async-recovery target's
                    // object between chunks) or a queued removal is not, the next recovery pass pushes again.
                    let damaged = matches!(e, StoreReadError::Corrupt | StoreReadError::Io);
                    if self.bf.targets.contains_key(&p) {
                        // A failed chunk is still in the batch's pushing set. Cancel the whole batch without
                        // advancing its cursor, like an initial push failure; releasing only this marker would
                        // falsely complete the batch, while retaining it would block writes forever.
                        // A media failure is a damaged local copy (adr 0065): the repair stops the batch
                        // (`stop_backfill`), pulls the object from a peer and the backfill resumes behind it, in
                        // this same step. Only when no repair is possible does the stall with its retry stay.
                        if damaged && self.local_damage(&key.0, Some(version)) {
                            return;
                        }
                        self.backfill_stall(
                            p,
                            "backfill: build_push continuation failed (local object unreadable or corrupt)",
                        );
                        return;
                    }
                    self.error("build_push (continue) failed");
                    if damaged {
                        self.local_damage(&key.0, Some(version));
                    }
                }
            }
        }
    }

    /// One object recovered on every target (classic `object_recovered` from `on_global_recover`, spec
    /// pg-io-stats.md 2): the recovery counters of the PG's stats; repaired too while the PG repairs.
    pub(crate) fn object_recovered(&mut self, s: RecStat) {
        let repair = self.state & pgs::REPAIR != 0;
        let sum = &mut self.info.stats.stats.sum;
        sum.num_objects_recovered += 1;
        sum.num_bytes_recovered += s.bytes as i64;
        sum.num_keys_recovered += s.keys as i64;
        if repair {
            sum.num_objects_repaired += 1;
        }
    }

    pub(crate) fn on_recovery_delete_reply(
        &mut self,
        from: i32,
        shard: denc::types::ShardId,
        objects: Vec<(Hobject, Eversion)>,
    ) {
        // the reply names the replier's shard: one OSD may hold two EC positions (adr 0049 am. 3)
        let p = if self.pool.is_erasure {
            PgShard { osd: from, shard }
        } else {
            ps(from)
        };
        for (o, v) in objects {
            let ours = self.rec.deletes.remove(&(o.clone(), p));
            if let Some(pm) = self.prim.peer_missing.get_mut(&p) {
                pm.got_delete(&o, v);
            }
            // a recovered delete counts as one object, no bytes (spec pg-io-stats.md 2)
            let first = (
                o.clone(),
                PgShard {
                    osd: i32::MIN,
                    shard: denc::types::ShardId(i8::MIN),
                },
            );
            if ours
                && !self
                    .rec
                    .deletes
                    .range(first..)
                    .next()
                    .is_some_and(|(x, _)| *x == o)
            {
                self.object_recovered(RecStat::default());
            }
        }
    }

    /// EC L0 push verification (ec.md 4.6, 7.7): the first chunk carries `hinfo_key`; when it holds the cumulative
    /// hashes, the pushed shard bytes (contiguous from offset 0) must reproduce `hashes[our shard]` and
    /// `total_chunk_size` at the last chunk. No hashes (L1 after overwrites, mode O, no hinfo): nothing to verify.
    fn ec_push_verify(&mut self, op: &PushOp) -> Result<(), String> {
        let first = op.before_progress.first;
        let complete = op.after_progress.data_complete && op.after_progress.omap_complete;
        if first {
            self.push_verify.remove(&op.soid);
            if let Some(b) = op.attrset.get(ec::HINFO_KEY.as_bytes())
                && let Ok(h) = ec::HashInfo::decode(b)
                && let Some(&expect) = h.hashes.get(self.spg.shard.0 as usize)
            {
                self.push_verify.insert(
                    op.soid.clone(),
                    PushVerify {
                        expect,
                        total: h.total_chunk_size,
                        crc: u32::MAX,
                        next: 0,
                    },
                );
            }
        }
        let Some(v) = self.push_verify.get_mut(&op.soid) else {
            return Ok(());
        };
        let mut pos = 0usize;
        let mut contiguous = true;
        for (s, l) in &op.data_included {
            let end = (pos + *l as usize).min(op.data.len());
            if *s != v.next {
                contiguous = false;
                break;
            }
            v.crc = crc::crc32c(v.crc, &op.data[pos..end]);
            v.next += (end - pos) as u64;
            pos = end;
        }
        if !contiguous {
            // sparse or reordered push: the cumulative hash cannot be checked incrementally
            self.push_verify.remove(&op.soid);
            return Ok(());
        }
        if !complete {
            return Ok(());
        }
        let v = self.push_verify.remove(&op.soid).expect("present");
        if v.next != v.total {
            return Err(format!(
                "pushed {} shard bytes, hinfo total_chunk_size {}",
                v.next, v.total
            ));
        }
        if v.crc != v.expect {
            return Err(format!(
                "shard crc32c {:#010x} != hinfo hash {:#010x}",
                v.crc, v.expect
            ));
        }
        Ok(())
    }

    // ---- push apply (replica / pulling primary) ------------------------------------------------------------

    /// EC shard push chunk (ec.md 7.3): `data_included` is in SHARD offsets and the shard file is already a stripe
    /// multiple, so unlike the replicated push there is no truncate, zero fill, clone subset or omap. The first chunk
    /// of a multi-chunk object goes to a temp object that replaces the live one on the last chunk.
    pub(crate) fn push_txn_ec(&mut self, op: &PushOp) -> Result<Vec<u8>, String> {
        self.ec_push_verify(op)?;
        let first = op.before_progress.first;
        let complete = op.after_progress.data_complete && op.after_progress.omap_complete;
        let oneshot = first && complete;
        let final_o = op.soid.clone();
        let temp_o = temp_of(&final_o);
        let target = if oneshot {
            final_o.clone()
        } else {
            temp_o.clone()
        };
        let shard = self.spg.shard;
        let mut t = Transaction::new();
        let cx = t.coll(&CollT::Pg(self.spg));
        let tgt = t.obj(&Ghobject::head(target.clone(), shard));
        if first {
            t.push(cx, TxnOp::Remove { oid: tgt });
            t.push(cx, TxnOp::Touch { oid: tgt });
            if !oneshot {
                self.temps.insert(temp_o.clone());
            }
        }
        let mut pos = 0usize;
        for (s, l) in &op.data_included {
            let end = pos + *l as usize;
            t.push(
                cx,
                TxnOp::Write {
                    oid: tgt,
                    off: *s,
                    data: replwire::Data::new(&op.data[pos..end.min(op.data.len())]),
                },
            );
            pos = end;
        }
        if first && !op.attrset.is_empty() {
            t.push(
                cx,
                TxnOp::SetAttrs {
                    oid: tgt,
                    attrs: op
                        .attrset
                        .iter()
                        .map(|(k, v)| (k.as_slice(), v.as_slice()))
                        .collect(),
                },
            );
        }
        if self.ec_ctx().is_some_and(|c| c.opt && !c.np) {
            // mode O, primary-capable shard: omap header + entries travel with the push (spec 10, 12.5)
            if first {
                t.push(cx, TxnOp::OmapClear { oid: tgt });
                t.push(
                    cx,
                    TxnOp::OmapSetHeader {
                        oid: tgt,
                        header: &op.omap_header,
                    },
                );
            }
            if !op.omap_entries.is_empty() {
                t.push(
                    cx,
                    TxnOp::OmapSetKeys {
                        oid: tgt,
                        pairs: op
                            .omap_entries
                            .iter()
                            .map(|(k, v)| (k.as_slice(), v.as_slice()))
                            .collect(),
                    },
                );
            }
        }
        if complete && let Some(c) = self.ec_ctx().filter(|c| c.opt) {
            // mode O (spec 10): a sparse push leaves the file short; it ends at the O shard size of the object
            t.push(
                cx,
                TxnOp::Truncate {
                    oid: tgt,
                    size: c.shard_size(op.recovery_info.size),
                },
            );
        }
        if self.cfg.ec_trace {
            let s = format!(
                "push {} v {} first {first} complete {complete} size {} data {:?}",
                crate::ecprim::tname(&final_o),
                op.version,
                op.recovery_info.size,
                op.data_included
            );
            self.ec_trace(|| s);
        }
        if complete && !oneshot {
            let fin = t.obj(&Ghobject::head(final_o.clone(), shard));
            t.push(cx, TxnOp::Remove { oid: fin });
            t.push(
                cx,
                TxnOp::CollMoveRename {
                    oid: tgt,
                    dest_cid: cx,
                    dest_oid: fin,
                },
            );
            self.temps.remove(&temp_o);
        }
        Ok(t.encode_v9().expect("encode push txn"))
    }

    /// Note one push / pull chunk of a link and say whether it completes a link object, which the receiver then punches.
    /// The link attr travels in the first chunk only, so a push of several chunks (an omap past one chunk) remembers it
    /// from the first (`link_pushes`); a first chunk without the attr, or the completing chunk, forgets it.
    pub(crate) fn link_push_done(&mut self, op: &PushOp) -> bool {
        let complete = op.after_progress.data_complete && op.after_progress.omap_complete;
        let linked = if op.before_progress.first {
            op.attrset.contains_key(denc::dedup::LINK_ATTR)
        } else {
            self.link_pushes.contains(&op.soid)
        };
        if linked && !complete {
            self.link_pushes.insert(op.soid.clone());
        } else {
            self.link_pushes.remove(&op.soid);
        }
        linked && complete
    }

    /// Does this chunk keep ranges from our local copy (spec replication.md 6.4)? The sender believes we hold the
    /// object and `copy_subset` leaves part of `[0, size)` unsent, complete chunk or not: only that part comes from our
    /// copy and must be readable at the missing item's `have`. A full push over the whole object (`copy_subset` covers
    /// `[0, size)`, an empty set covers a size of 0) keeps nothing and reads no local copy.
    fn keeps_local_ranges(op: &PushOp) -> bool {
        let ri = &op.recovery_info;
        op.before_progress.first
            && ri.object_exist
            && !subtract_set(&BTreeMap::from([(0u64, ri.size)]), &ri.copy_subset).is_empty()
    }

    /// Translate one push chunk into transaction ops (spec replication.md 6.4). `local`: the read of our copy a partial
    /// push of an existing object keeps ranges from ([`PushReads`], `None` = not such a push).
    ///
    /// `None` = the chunk cannot be applied: a push that keeps ranges from our copy found no usable local copy (absent,
    /// another version than the missing item's `have`, unreadable or damaged). Applying it would leave those ranges
    /// zeroed (temp path) or hold another version's bytes in place (complete chunk), both silent data loss: nothing is
    /// applied or acknowledged, and our missing item turns fully dirty so the next peering asks for a FULL push.
    fn push_txn(
        &mut self,
        op: &PushOp,
        local: Option<Result<ObjectRecoveryInfo, StoreReadError>>,
    ) -> Option<Vec<u8>> {
        if self.ec_ctx().is_some() {
            return match self.push_txn_ec(op) {
                Ok(b) => Some(b),
                Err(why) => {
                    // a wrong shard (e.g. decoded by a faulty classic OSD, tracker 74943) is never stored: no ack,
                    // the object stays missing and the next peering asks for a fresh push from the then-current sources
                    self.error("ec push: shard data fails its hinfo hash, refused");
                    self.notes.push(format!(
                        "pg {}: WARNING EC push of {} refused: {why}",
                        self.spg,
                        String::from_utf8_lossy(&op.soid.oid)
                    ));
                    None
                }
            };
        }
        let ri = &op.recovery_info;
        let before = &op.before_progress;
        let after = &op.after_progress;
        let first = before.first;
        let complete = after.data_complete && after.omap_complete;
        // The sender says we hold the base object and leaves ranges unsent: every range this chunk does not carry
        // belongs to our copy. The primary computed `copy_subset` (the ranges it sends) against the version it
        // believes we hold, our missing item's `have`: only a readable copy AT THAT VERSION makes those ranges valid.
        // Any other copy = nothing they can come from; applying the chunk would install zeros or another version's
        // bytes for them and acknowledge them as recovered (silent data loss). A complete chunk can leave ranges out
        // just the same.
        let keeps_local = Self::keeps_local_ranges(op);
        debug_assert_eq!(local.is_some(), keeps_local);
        let have = self.missing.get(&op.soid).map(|i| i.have);
        let local = match local {
            Some(Ok(l)) if Some(l.version) == have => Some(l),
            read if keeps_local => {
                self.error("push: no usable local copy for a partial push, refused");
                let found = match &read {
                    Some(Ok(l)) => format!("local copy at {}", l.version),
                    Some(Err(_)) => "local copy unreadable or corrupt".to_string(),
                    None => "no local copy".to_string(),
                };
                let expect = have.map_or("no missing item".to_string(), |h| h.to_string());
                let why = format!("{found}, expected base {expect}");
                self.notes.push(format!(
                    "pg {}: WARNING partial push of {} refused: {why} (full push needed)",
                    self.spg,
                    String::from_utf8_lossy(&op.soid.oid),
                ));
                let need = self.missing.get(&op.soid).map_or(op.version, |i| i.need);
                self.missing.revise_need(op.soid.clone(), need, false);
                self.info_dirty = true;
                return None;
            }
            _ => None,
        };
        let clear_omap = !before.omap_complete;
        let final_o = op.soid.clone();
        let temp_o = temp_of(&final_o);
        let use_temp = !(first && complete);
        let target = if use_temp {
            temp_o.clone()
        } else {
            final_o.clone()
        };
        let shard = self.spg.shard;
        let mut t = Transaction::new();
        let cx = t.coll(&CollT::Pg(self.spg));
        let tgt = t.obj(&Ghobject::head(target.clone(), shard));
        if first {
            if !complete {
                t.push(cx, TxnOp::Remove { oid: tgt });
                t.push(cx, TxnOp::Touch { oid: tgt });
                self.temps.insert(temp_o.clone());
            } else {
                if !ri.object_exist {
                    t.push(cx, TxnOp::Remove { oid: tgt });
                    t.push(cx, TxnOp::Touch { oid: tgt });
                }
                t.push(cx, TxnOp::RmAttrs { oid: tgt });
                if clear_omap {
                    t.push(cx, TxnOp::OmapClear { oid: tgt });
                }
            }
            t.push(
                cx,
                TxnOp::Truncate {
                    oid: tgt,
                    size: ri.size,
                },
            );
            if !op.omap_header.is_empty() {
                t.push(
                    cx,
                    TxnOp::OmapSetHeader {
                        oid: tgt,
                        header: &op.omap_header,
                    },
                );
            }
            // The kept ranges are cloned only into the temp object: a complete chunk writes in place and the ranges it
            // does not carry are the target's own bytes (nothing is removed).
            if !complete && let Some(local) = &local {
                let lim = ri.size.min(local.size);
                let keep = subtract_set(&BTreeMap::from([(0u64, lim)]), &ri.copy_subset);
                let src = t.obj(&Ghobject::head(final_o.clone(), shard));
                for (s, l) in keep {
                    t.push(
                        cx,
                        TxnOp::CloneRange2 {
                            oid: src,
                            dest_oid: tgt,
                            src_off: s,
                            len: l,
                            dest_off: s,
                        },
                    );
                }
            }
        }
        // sparse zero ranges, then data
        let z = BTreeMap::from([(
            before.data_recovered_to,
            after
                .data_recovered_to
                .saturating_sub(before.data_recovered_to),
        )]);
        let zr = subtract_set(&intersect_set(&z, &ri.copy_subset), &op.data_included);
        for (s, l) in zr {
            t.push(
                cx,
                TxnOp::Zero {
                    oid: tgt,
                    off: s,
                    len: l,
                },
            );
        }
        let mut pos = 0usize;
        for (s, l) in &op.data_included {
            let end = pos + *l as usize;
            t.push(
                cx,
                TxnOp::Write {
                    oid: tgt,
                    off: *s,
                    data: replwire::Data::new(&op.data[pos..end.min(op.data.len())]),
                },
            );
            pos = end;
        }
        if !op.omap_entries.is_empty() {
            t.push(
                cx,
                TxnOp::OmapSetKeys {
                    oid: tgt,
                    pairs: op
                        .omap_entries
                        .iter()
                        .map(|(k, v)| (k.as_slice(), v.as_slice()))
                        .collect(),
                },
            );
        }
        if !op.attrset.is_empty() {
            t.push(
                cx,
                TxnOp::SetAttrs {
                    oid: tgt,
                    attrs: op
                        .attrset
                        .iter()
                        .map(|(k, v)| (k.as_slice(), v.as_slice()))
                        .collect(),
                },
            );
        }
        if complete {
            if use_temp {
                let fin = t.obj(&Ghobject::head(final_o.clone(), shard));
                t.push(cx, TxnOp::Remove { oid: fin });
                t.push(
                    cx,
                    TxnOp::CollMoveRename {
                        oid: tgt,
                        dest_cid: cx,
                        dest_oid: fin,
                    },
                );
                self.temps.remove(&temp_o);
            }
            // `clone_subset` names other local objects (a clone's sources), never ranges of our base copy: it needs no
            // base copy and is unaffected by [`Self::keeps_local_ranges`].
            for (src, ranges) in &ri.clone_subset {
                let so = t.obj(&Ghobject::head(src.clone(), shard));
                let fin = t.obj(&Ghobject::head(final_o.clone(), shard));
                for (s, l) in ranges {
                    t.push(
                        cx,
                        TxnOp::CloneRange2 {
                            oid: so,
                            dest_oid: fin,
                            src_off: *s,
                            len: *l,
                            dest_off: *s,
                        },
                    );
                }
            }
        }
        Some(t.encode_v9().expect("encode push txn"))
    }

    /// Replica (push target) or primary (pull response).
    /// `prio`: the push's header priority; the reply and a pull continuation echo it (spec replication.md 6.1).
    /// `Some` = a read of our copy waits for store loads ([`PushReads`]): nothing applied or answered, the held queue
    /// runs the push again after the store wake (adr 0756 step 3).
    pub(crate) fn on_push(
        &mut self,
        from: i32,
        tid: u64,
        prio: u16,
        m: MOSDPGPush,
        store: &impl PgStoreOps,
        probe: &mut Probe,
    ) -> Option<(MOSDPGPush, WaitOn)> {
        let is_pull_resp = matches!(self.st, St::Primary(PSt::Active(_)));
        if !is_pull_resp && self.st != St::ReplicaActive {
            self.discard("push in wrong state");
            return None;
        }
        if !is_pull_resp && from != self.acting_primary {
            self.discard("push from non-primary");
            return None;
        }
        if self.local_full.failsafe {
            // Classic aborts here. There is no negative PushReply: consuming a log-recovery push without applying
            // or acknowledging it strands the sender's in-flight op, even after local space returns. Fail-stop so
            // the monitor's down/up interval makes recovery start again; never apply into NoSpace or falsely ack.
            self.fatal("push refused: local fill above failsafe");
            return None;
        }
        let reads = match held_reads(store, probe, is_pull_resp, || {
            m.pushes
                .iter()
                .map(|op| self.push_reads(op, store))
                .collect::<Result<Vec<_>, _>>()
        }) {
            Ok(r) => r,
            Err(_) => return Some((m, WaitOn::Reads)),
        };
        self.push_apply(from, tid, prio, &m, reads, store);
        None
    }

    /// A mode O nonprimary shard can legitimately still be at generation 0'0 (the primary's shard_versions
    /// records that no write touched it). Its backfill push carries the authoritative nonzero generation in
    /// recovery_info, even in continuation chunks without attrs. Only a pulling primary interprets a zero
    /// generation as a missing-source response; other replica roles retain that blank-push behavior too.
    fn push_is_blank(&self, op: &PushOp) -> bool {
        op.version == Eversion::default()
            && !(self.st == St::ReplicaActive
                && self.ec_ctx().is_some_and(|c| c.opt && c.np)
                && op.recovery_info.version != Eversion::default())
    }

    /// The store reads a push chunk needs, all before anything of the push is applied (a refused run changes nothing):
    /// the local head's SnapSet of a final clone chunk without its own entry, our copy when the chunk keeps ranges from
    /// it ([`Self::keeps_local_ranges`]). `Err` only [`StoreReadError::Later`].
    fn push_reads(
        &self,
        op: &PushOp,
        store: &impl PgStoreOps,
    ) -> Result<PushReads, StoreReadError> {
        let later = |r: Result<ObjectRecoveryInfo, StoreReadError>| match r {
            Err(StoreReadError::Later) => Err(StoreReadError::Later),
            r => Ok(Some(r)),
        };
        let mut r = PushReads::default();
        if self.push_is_blank(op) {
            return Ok(r); // blank: nothing to apply
        }
        let complete = op.after_progress.data_complete && op.after_progress.omap_complete;
        if complete
            && crate::snaps::is_clone(&op.soid)
            && !op.recovery_info.ss.clone_snaps.contains_key(&op.soid.snap)
        {
            r.head = later(store.recovery_info_checked(self.spg, &head_of(&op.soid)))?;
        }
        if self.ec_ctx().is_none() && Self::keeps_local_ranges(op) {
            r.local = later(store.recovery_info_checked(self.spg, &op.soid))?;
        }
        if op.attrset.contains_key(denc::dedup::LINK_PUNCH_PUSH)
            && !matches!(self.st, St::Primary(PSt::Active(_)))
        {
            r.punch = Some(self.link_punch_check(op, store)?);
        }
        Ok(r)
    }

    /// [`Pg::on_push`] with the store reads done.
    fn push_apply(
        &mut self,
        from: i32,
        tid: u64,
        prio: u16,
        m: &MOSDPGPush,
        reads: Vec<PushReads>,
        store: &impl PgStoreOps,
    ) {
        let is_pull_resp = matches!(self.st, St::Primary(PSt::Active(_)));
        let wrec = if is_pull_resp {
            store.dedup_write_cfg(self.spg)
        } else {
            None
        };
        let mut replies = Vec::new();
        let mut any_recovered = false;
        let mut refused = false;
        let mut cont_pulls: Vec<(PgShard, ObjectRecoveryInfo, ObjectRecoveryProgress)> = Vec::new();
        for (op, rd) in m.pushes.iter().zip(reads) {
            if self.push_is_blank(op) {
                // blank = the source does not have it
                if is_pull_resp {
                    if !self.rec.pulls.get(&op.soid).is_some_and(|p| p.from == from) {
                        self.discard("blank push for unknown pull source");
                        continue;
                    }
                    // that source is out for this object and version (spec replication.md 6.7 rule 10): the entry goes,
                    // so a later attempt takes another known source, and recovery is queued again. No replacement pull
                    // from here: a failed source must never look like progress, and the next attempt picks the source.
                    self.rec.pulls.remove(&op.soid);
                    self.rec.direct.remove(&op.soid);
                    self.rec.failed_sources.insert((from, op.soid.clone()));
                    self.damage_kick_recovery();
                }
                continue;
            }
            if !op.data_consistent() {
                self.fatal("push: data/data_included mismatch");
                return;
            }
            let mut pulled = RecStat::default();
            if is_pull_resp {
                match self.rec.pulls.get_mut(&op.soid) {
                    // a reply continues exactly the pull in flight: same version, and its `before_progress` is the progress we
                    // asked with (a stale first chunk of the same version carries the same bytes at the same place)
                    Some(p) if p.from == from && p.progress == op.before_progress => {
                        p.stat = p.stat.plus(op);
                        pulled = p.stat;
                    }
                    Some(p) if p.from == from => {
                        // a late chunk of a pull that `cancel_inflight` dropped (deferred / preempted recovery) must not
                        // join a new pull of the same object: two streams would interleave in one temp object and its
                        // rename would install the mix as recovered
                        self.discard("pull reply out of sequence (stale chunk)");
                        continue;
                    }
                    _ => {
                        self.discard("push for unknown pull");
                        continue;
                    }
                }
            }
            // The clone's mapper entry comes from the head SnapSet the sender attached. A classic sender echoes the
            // `ss` of the pull unchanged, so when it carries no entry for this clone derive it from our local head
            // (recovered before the clone, see `clone_waits_for_head`). No readable head SnapSet = no mapping to
            // install: applying the clone anyway would hide it from the snap trimmer, so the chunk is refused like
            // any other local store read failure (never a successful ack of unapplied data).
            let complete = op.after_progress.data_complete && op.after_progress.omap_complete;
            if !is_pull_resp && op.attrset.contains_key(denc::dedup::LINK_PUNCH_PUSH) {
                // punch-only backfill push of a link we hold at this version (adr 0777-ec-dedup-source-linking 6,
                // am. 1); the checks were read with the chunk ([`Pg::push_reads`])
                match rd.punch {
                    Some(Ok(())) => self.txn.push(StoreOp::LinkPunch(op.soid.clone())),
                    Some(Err((why, exists))) => {
                        self.punch_refused(op, exists, why);
                        refused = true;
                        continue;
                    }
                    None => {
                        refused = true;
                        continue;
                    }
                }
            } else {
                let clone_ss = if complete && crate::snaps::is_clone(&op.soid) {
                    if op.recovery_info.ss.clone_snaps.contains_key(&op.soid.snap) {
                        Some(op.recovery_info.ss.clone())
                    } else {
                        match rd.head {
                            Some(Ok(h)) => Some(h.ss),
                            _ => {
                                self.error("push: clone's head SnapSet unreadable, push refused");
                                self.notes.push(format!(
                                "pg {}: WARNING push of {} refused: head SnapSet unreadable (no snap mapper entry)",
                                self.spg,
                                String::from_utf8_lossy(&op.soid.oid)
                            ));
                                refused = true;
                                continue;
                            }
                        }
                    }
                } else {
                    None
                };
                let Some(bytes) = self.push_txn(op, rd.local) else {
                    refused = true;
                    continue;
                };
                self.txn.push(StoreOp::RecoveryTxn {
                    middle: bytes::Bytes::new(),
                    data: bytes.into(),
                });
                if let Some(cfg) = &wrec
                    && let Some(c) = pulled_cand(op, complete, cfg, store)
                {
                    // a complete object pulled by its primary: its candidate, queued when this txn is durable
                    self.stage_dedup_cand(c);
                }
                if self.link_push_done(op) {
                    // a link arrives without data: the store marks it punched (adr 0777-ec-dedup-source-linking 6)
                    self.txn.push(StoreOp::LinkPunch(op.soid.clone()));
                }
                if let Some(ss) = clone_ss {
                    // the clone now exists at the pushed version: its mapper entry, from the SnapSet above
                    self.txn
                        .push(StoreOp::SnapMap(crate::snaps::push_ops(&op.soid, &ss)));
                }
            }
            if complete {
                let mut got_v = op.recovery_info.version.max(op.version);
                if is_pull_resp
                    && let Some(need) = self.missing.get(&op.soid).map(|i| i.need)
                    && self.revert_of(&op.soid, need) == Some(op.recovery_info.version)
                {
                    // the old version a LOST_REVERT wanted arrived: it becomes the object at the revert entry's version
                    let b = self.revert_stamp_txn(&op.soid, op.recovery_info.oi.clone(), need);
                    self.txn.push(StoreOp::RecoveryTxn {
                        middle: bytes::Bytes::new(),
                        data: b,
                    });
                    got_v = need;
                }
                self.missing.got(&op.soid, got_v);
                self.mark_applying(&op.soid);
                self.damage_repaired(&op.soid);
                if self.ec_ctx().is_some() {
                    // `recover_got`: a recovered object has no rollback info; entries up to its version roll forward
                    let to = got_v.min(self.log.head());
                    if to > self.log.log.can_rollback_to {
                        self.ec_roll_forward_to(to);
                    }
                }
                self.rec.had_missing = true;
                any_recovered = true;
                if is_pull_resp {
                    self.failed_pull_sources_miss(&op.soid, got_v);
                    if let Some(priority) = self.rec.direct.get_mut(&op.soid) {
                        *priority = prio;
                    }
                    self.rec.pulls.remove(&op.soid);
                    // recovered here; peers still missing it count it with their pushes (spec pg-io-stats.md 2)
                    if !self
                        .prim
                        .peer_missing
                        .values()
                        .any(|m| m.get(&op.soid).is_some())
                    {
                        self.object_recovered(pulled);
                    }
                }
            } else if is_pull_resp {
                let mut ri = op.recovery_info.clone();
                ri.object_exist = false;
                if let Some(p) = self.rec.pulls.get_mut(&op.soid) {
                    p.info = ri.clone();
                    p.progress = op.after_progress.clone();
                }
                cont_pulls.push((self.pshard(from), ri, op.after_progress.clone()));
            }
            replies.push(PushReplyOp {
                soid: op.soid.clone(),
            });
        }
        recompute_last_complete(&self.log, &mut self.info, &self.missing);
        self.info_dirty = true;
        for (src, ri, prog) in cont_pulls {
            self.send_pull(src, ri, prog, prio);
        }
        if is_pull_resp {
            // a pulling primary needs no reply
            self.flush(Pending::Plain);
            return;
        }
        // The ordinary format has no negative result. Only toward a known flashstore primary, a reply's omitted
        // objects mean refusal of those chunks at this tid (6.7). Classic sees only successful replies and, if we
        // hold a granted reservation, its specified withdrawal. Neither path cancels a queued reservation.
        let refusal_reply = refused && !self.pool.is_erasure && self.nv_peers.contains(&from);
        if refused && !refusal_reply {
            self.revoke_refused_push();
        }
        if replies.is_empty() && !refusal_reply {
            // Nothing was applied and there is no safe reservation-free negative reply to a classic primary.
            self.flush(Pending::Plain);
            return;
        }
        let reply = MOSDPGPushReply {
            pgid: SpgT {
                pgid: self.spg.pgid,
                shard: m.from.shard,
            },
            map_epoch: self.map.epoch(),
            replies,
            cost: m.cost,
            from: self.me,
            min_epoch: m.min_epoch,
        };
        let interval = self.last_peering_reset;
        self.flush(Pending::PushReply {
            interval,
            to: from,
            tid,
            prio,
            reply,
            recovered: any_recovered.then_some(self.info.last_complete),
        });
    }

    /// A source that answered one of our pulls blank cannot read its copy (adr 0065 am. 3): it misses the object at the
    /// version recovered here, in its peer missing set. That is the ordinary push's input, so the pass pushes the object
    /// to it once the local transaction that installs it has completed (spec replication.md 6.6), and the reply clears
    /// the item ([`Pg::on_push_reply`]). Only peers the pass pushes to: a stray is not part of the recovery set and gets
    /// the object at the next peering.
    fn failed_pull_sources_miss(&mut self, oid: &Hobject, v: Eversion) {
        for p in self.recovery_peers() {
            if !self.rec.failed_sources.contains(&(p.osd, oid.clone())) {
                continue;
            }
            if let Some(pm) = self.prim.peer_missing.get_mut(&p)
                && !pm.contains(oid)
            {
                pm.add(oid.clone(), v, Eversion::default(), false);
            }
        }
    }

    /// A punch-only push (adr 0777-ec-dedup-source-linking 6, am. 1) applies only to an optimized EC shard, a head beyond
    /// our `last_backfill`, at exactly the pushed version and holding exactly the pushed link; the push itself carries
    /// nothing else.
    fn link_punch_check(
        &self,
        op: &PushOp,
        store: &impl PgStoreOps,
    ) -> Result<Result<(), (&'static str, bool)>, StoreReadError> {
        let exists = || match store.object_version(self.spg, &op.soid) {
            Err(StoreReadError::Later) => Err(StoreReadError::Later),
            Err(StoreReadError::NoObject) => Ok(false),
            _ => Ok(true),
        };
        let Some(link) = op.attrset.get(denc::dedup::LINK_PUNCH_PUSH) else {
            return Ok(Err(("no link", exists()?)));
        };
        if !self.ec_ctx().is_some_and(|c| c.opt) {
            return Ok(Err(("not an optimized EC shard", exists()?)));
        }
        if op.attrset.len() != 1
            || !op.data.is_empty()
            || !op.data_included.is_empty()
            || !op.omap_entries.is_empty()
            || !op.omap_header.is_empty()
            || !op.before_progress.first
            || !op.after_progress.is_complete()
        {
            return Ok(Err(("malformed punch-only push", exists()?)));
        }
        if crate::snaps::is_clone(&op.soid) || op.soid <= self.info.last_backfill {
            return Ok(Err(("object outside the backfill range", false)));
        }
        match store.object_version(self.spg, &op.soid) {
            Ok(v) if v == op.version => {}
            Ok(_) => return Ok(Err(("other version", true))),
            Err(StoreReadError::Later) => return Err(StoreReadError::Later),
            Err(StoreReadError::NoObject) => return Ok(Err(("no object", false))),
            Err(_) => return Ok(Err(("object unreadable", true))),
        }
        let link_attr = store
            .reads_refusable(|| store.ec_getattr(self.spg, &op.soid, denc::dedup::LINK_ATTR))?;
        Ok(match link_attr {
            Ok(Some(l)) if l == *link => Ok(()),
            Ok(Some(_)) => Err(("other link", true)),
            Ok(None) => Err(("no link", true)),
            Err(_) => Err(("link attr unreadable", true)),
        })
    }

    /// A punch-only push that does not match our copy: our copy (beyond `last_backfill`, never read) goes, and the
    /// refusal withdraws the backfill slot. The primary restarts the backfill; its next scan finds the object absent
    /// here and sends it in full. `exists`: we hold an object of that name (read with the chunk).
    fn punch_refused(&mut self, op: &PushOp, exists: bool, why: &'static str) {
        self.error("punch-only push does not match the local copy, refused");
        self.notes.push(format!(
            "pg {}: punch-only push of {} refused: {why} (full push follows)",
            self.spg,
            String::from_utf8_lossy(&op.soid.oid)
        ));
        if op.soid > self.info.last_backfill && !crate::snaps::is_clone(&op.soid) && exists {
            self.txn.push(StoreOp::RemoveObject(op.soid.clone()));
        }
    }

    /// After a push commit: once nothing is missing tell the primary our durable last_complete
    /// (MOSDPGTrim, peering.md 4.2).
    pub(crate) fn maybe_report_recovered(&mut self, last_complete: Eversion) {
        if self.st == St::ReplicaActive
            && self.missing.is_empty()
            && self.rec.had_missing
            && !self.rec.reported
        {
            self.rec.reported = true;
            let to = self.acting_primary;
            if to >= 0 {
                self.send_peering(
                    to,
                    PeeringMsg::MOSDPGTrim(MOSDPGTrim {
                        epoch: self.map.epoch(),
                        pgid: self.spg.pgid,
                        trim_to: last_complete,
                        shard: self.primary_shard(),
                    }),
                );
            }
        }
    }

    // ---- pull serving -------------------------------------------------------------------------------------------

    /// `prio`: the pull's header priority; the answering push echoes it (spec replication.md 6.1). `Some` = a read of our
    /// copy waits for store loads: nothing answered or marked damaged, the held queue runs the pull again after the store
    /// wake (adr 0756 step 3).
    pub(crate) fn on_pull(
        &mut self,
        from: i32,
        tid: u64,
        prio: u16,
        m: MOSDPGPull,
        store: &impl PgStoreOps,
        probe: &mut Probe,
    ) -> Option<(MOSDPGPull, WaitOn)> {
        if matches!(self.st, St::Reset | St::ToDelete) {
            self.discard("pull in wrong state");
            return None;
        }
        if self.pool.is_erasure {
            // EC recovery never pulls (the primary reads k shards itself)
            self.discard("pull in an erasure pool");
            return None;
        }
        let answers = match held_reads(store, probe, false, || {
            m.pulls
                .iter()
                .map(|pull| self.pull_answer(pull, store))
                .collect::<Result<Vec<_>, _>>()
        }) {
            Ok(a) => a,
            Err(_) => return Some((m, WaitOn::Reads)),
        };
        let mut pushes = Vec::with_capacity(answers.len());
        for (pull, (op, damaged)) in m.pulls.iter().zip(answers) {
            if damaged {
                self.replica_damage(&pull.soid);
            }
            pushes.push(op);
        }
        let cost = pushes.iter().map(|p| p.cost(REC_MSG_COST)).sum();
        let reply = MOSDPGPush {
            pgid: SpgT {
                pgid: self.spg.pgid,
                shard: m.from.shard,
            },
            map_epoch: self.map.epoch(),
            pushes,
            cost,
            from: self.me,
            min_epoch: m.min_epoch,
            is_repair: false,
        };
        self.send_prio(from, Body::Repl(reply.into()), tid, prio);
        None
    }

    /// The push that answers `pull` from our copy (store reads only: a refused run changes nothing); `true` = a read of
    /// our copy failed, it is damaged (adr 0065: the caller marks it missing, the puller gets "not here"). `Err` only
    /// [`StoreReadError::Later`].
    fn pull_answer(
        &self,
        pull: &PullOp,
        store: &impl PgStoreOps,
    ) -> Result<(PushOp, bool), StoreReadError> {
        let blank = || PushOp {
            soid: pull.soid.clone(),
            ..Default::default()
        };
        let mut ri = pull.recovery_info.clone();
        let local = match store.recovery_info_checked(self.spg, &pull.soid) {
            Ok(l) => l,
            Err(StoreReadError::Later) => return Err(StoreReadError::Later),
            Err(e) => {
                let damaged = !matches!(
                    e,
                    StoreReadError::NoObject | StoreReadError::VersionMismatch
                );
                return Ok((blank(), damaged));
            }
        };
        // the puller does not know the version (damaged object older than its log): serve ours
        if ri.version == Eversion::default() && self.missing.get(&pull.soid).is_none() {
            ri.version = local.version;
        }
        // missing here: only the old version a LOST_REVERT primary asks for (the version we hold) can be served
        if self.missing.get(&pull.soid).is_some_and(|i| {
            i.have == Eversion::default()
                || i.have != pull.recovery_info.version
                || local.version != i.have
        }) {
            return Ok((blank(), false));
        }
        if pull.recovery_progress.first && ri.size == u64::MAX {
            ri.size = local.size;
            ri.copy_subset = intersect_range(&ri.copy_subset, 0, local.size);
            ri.oi = local.oi.clone();
            ri.ss = local.ss.clone();
        }
        match store.build_push(
            self.spg,
            &ri,
            &pull.recovery_progress,
            self.cfg.recovery_max_chunk,
            self.cfg.recovery_max_omap_entries,
        ) {
            Ok(op) => Ok((op, false)),
            Err(StoreReadError::Later) => Err(StoreReadError::Later),
            // a data / omap read of our copy failed: damaged like an unreadable object_info
            Err(e) => Ok((
                blank(),
                matches!(e, StoreReadError::Corrupt | StoreReadError::Io),
            )),
        }
    }

    // ---- recovery delete (replica) ----------------------------------------------------------------------------------

    /// MOSDPGRecoveryDelete (replication.md 6.5). The dispatch already dropped one older than this interval
    /// (`stale_floor` = its `map_epoch`); here only the acting primary may delete. A removal applies when a delete
    /// is pending or the removal version covers the missing version. Already recovered objects are acknowledged too.
    pub(crate) fn on_recovery_delete(
        &mut self,
        from: i32,
        tid: u64,
        prio: u16,
        objects: Vec<(Hobject, Eversion)>,
        min_epoch: u32,
    ) {
        if self.st != St::ReplicaActive {
            self.discard("recovery delete in wrong state");
            return;
        }
        if from != self.acting_primary {
            self.error("recovery delete from non-primary");
            return;
        }
        // Three kinds of item: missing here and satisfied by removal, not missing (recovered by an earlier
        // delete: acknowledged again), and still owed as a NEWER update. The last one is never acknowledged: the
        // primary would count the object recovered on this replica while it is not (a false clean). There is no
        // negative reply, so the reservation is withdrawn instead (as for a refused push): the primary cancels and
        // re-derives the work.
        let mut removed = Vec::new();
        let mut owed = false;
        let mut objects = objects;
        objects.retain(|(o, v)| {
            if self.missing.got_delete(o, *v) {
                removed.push(o.clone());
                true
            } else if self.missing.contains(o) {
                owed = true;
                false
            } else {
                true
            }
        });
        if owed {
            self.error("recovery delete of an object owed here at a newer version");
            self.revoke_refused_push();
        }
        if objects.is_empty() {
            return;
        }
        let reply = MOSDPGRecoveryDeleteReply {
            pgid: self.primary_spg(),
            map_epoch: self.map.epoch(),
            min_epoch,
            objects,
            from: self.me,
        };
        if !removed.is_empty() {
            self.txn
                .extend(removed.iter().map(|o| StoreOp::RemoveObject(o.clone())));
            recompute_last_complete(&self.log, &mut self.info, &self.missing);
            self.info_dirty = true;
        }
        // the reply leaves after everything before it is durable (also an acknowledgement of an earlier removal)
        let interval = self.last_peering_reset;
        self.flush(Pending::DeleteReply {
            interval,
            to: from,
            tid,
            prio,
            reply,
        });
    }

    // ---- backfill: replica side (spec 7.2) -------------------------------------------------------------------------------

    /// Primary: a target's digest. Replica: the digest of the primary's GET_DIGEST; `Some` = its listing waits for store
    /// loads: nothing sent, the held queue runs the scan again after the store wake (adr 0756 step 3).
    pub(crate) fn on_scan(
        &mut self,
        from: i32,
        m: MOSDPGScan,
        store: &impl PgStoreOps,
        probe: &mut Probe,
    ) -> Option<(MOSDPGScan, WaitOn)> {
        if let St::Primary(sub) = self.st {
            if m.op == MOSDPGScan::OP_DIGEST {
                // by pg_shard: one OSD may hold two targets (adr 0049 am. 3)
                if m.from.osd != from
                    || !(self.bf.scan_wait.contains_key(&m.from)
                        || self.bf.targets.contains_key(&m.from))
                {
                    self.discard("digest from another shard");
                    return None;
                }
                if matches!(sub, PSt::Active(_)) && self.digest_rejected(&m) {
                    // the deadline of the scan keeps running: the target is stalled and retried there
                    self.discard("unexpected digest");
                    return None;
                }
                self.bf_scan_answered(from, Some(m.from.shard));
                if matches!(sub, PSt::Active(_)) {
                    self.backfill_on_digest(from, m, store);
                }
            }
            return None;
        }
        if self.st != St::ReplicaActive || m.op != MOSDPGScan::OP_GET_DIGEST {
            self.discard("scan in wrong state");
            return None;
        }
        if from != self.acting_primary {
            self.discard("scan from non-primary");
            return None;
        }
        if self.local_full.backfillfull_with(0) && self.revoke_backfill_toofull() {
            // classic `do_scan`: BackfillTooFull instead of a digest; the primary stops and retries later
            self.error("backfill revoked: local fill above backfillfull");
            return None;
        }
        // Damaged objects are left out of the digest (the primary then re-pushes them, which repairs the copy).
        // A listing failure yields no digest at all: the primary must never compare against a partial list, and no
        // scan answer can carry the reason and still mean "keep going" (REVOKE is a withdrawal, REVOKE_TOOFULL only
        // fullness). The peer cannot wait this out either: a classic primary waits on `waiting_on_backfill` with no
        // scan deadline. So a local listing failure fail-stops this OSD (adr 0066), as classic's own listing
        // assertion does; the listing can only answer Io (or another listing error) here, `Later` is the cold read.
        let (min, max) = (self.cfg.backfill_scan_min, self.cfg.backfill_scan_max);
        let l = match held_reads(store, probe, false, || {
            store.list_objects(self.spg, &m.begin, min, max)
        }) {
            Ok(l) => l,
            Err(StoreReadError::Later) => return Some((m, WaitOn::Reads)),
            Err(e) => {
                self.notes.push(format!(
                    "pg {}: FATAL backfill scan list failed: scan [{:?}..{:?}) of epoch {} (scan min {}, max {}) \
                     from osd.{}: {e:?}; fail-stop",
                    self.spg,
                    m.begin,
                    m.end,
                    m.map_epoch,
                    min,
                    max,
                    from
                ));
                self.fatal("backfill scan: local list failed");
                return None;
            }
        };
        let (list, end) = (l.objs, l.next);
        let reply = MOSDPGScan {
            op: MOSDPGScan::OP_DIGEST,
            map_epoch: self.map.epoch(),
            query_epoch: m.query_epoch,
            pgid: self.primary_spg(),
            begin: m.begin,
            end,
            from: self.me,
            digest: Some(list),
        };
        self.send_repl(from, reply, 0);
        None
    }

    pub(crate) fn on_backfill(&mut self, from: i32, m: MOSDPGBackfill, store: &impl PgStoreOps) {
        if let St::Primary(PSt::Active(_)) = self.st {
            if m.op == MOSDPGBackfill::OP_FINISH_ACK {
                self.backfill_on_finish_ack(from);
            }
            return;
        }
        if self.st != St::ReplicaActive {
            self.discard("backfill msg in wrong state");
            return;
        }
        if from != self.acting_primary {
            self.discard("backfill msg from non-primary");
            return;
        }
        match m.op {
            MOSDPGBackfill::OP_PROGRESS | MOSDPGBackfill::OP_FINISH => {
                self.info.last_backfill = m.last_backfill.clone();
                match denc::from_slice::<pgwire::PgStat>(&m.stats) {
                    Ok(st) => {
                        let keep = self.info.stats.stats.sum.num_bytes;
                        self.info.stats = st;
                        if m.op == MOSDPGBackfill::OP_PROGRESS {
                            self.info.stats.stats.sum.num_bytes = keep;
                        }
                    }
                    // the primary retries the progress; zeroed or stale stats would be worse than none
                    Err(_) => self.error("backfill progress: peer stats undecodable"),
                }
                self.info_dirty = true;
                let pending = if m.op == MOSDPGBackfill::OP_FINISH {
                    if (self.pool.is_erasure || self.pool.size >= 2)
                        && self.info.last_backfill == Hobject::MAX()
                        && store.wal_tail_loss_pending(self.spg)
                    {
                        self.txn.push(crate::store::StoreOp::WalTailLossComplete);
                    }
                    let ack = MOSDPGBackfill {
                        op: MOSDPGBackfill::OP_FINISH_ACK,
                        map_epoch: self.map.epoch(),
                        query_epoch: m.query_epoch,
                        pgid: self.primary_spg(),
                        last_backfill: m.last_backfill,
                        // default values: no vectors or lengths, the encodes cannot fail
                        compat_stats: denc::to_vec(&pgwire::ObjectStatCollection::default())
                            .expect("encode object stat collection"),
                        stats: denc::to_vec(&pgwire::PgStat::default()).expect("encode pg stats"),
                    };
                    Pending::BackfillFinishAck {
                        interval: self.last_peering_reset,
                        to: from,
                        reply: ack,
                    }
                } else {
                    Pending::Plain
                };
                self.flush(pending);
            }
            _ => self.discard("backfill op"),
        }
    }

    /// BACKFILL_REMOVE: the objects the primary decided the target must not keep. Every entry carries the version the
    /// target listed in its digest, the copy the decision was made for: only that copy is removed. A write
    /// acknowledged after the decision leaves a newer version behind (its repop overtakes the removal: the removal
    /// travels at the recovery priority, the repop at the default one, spec replication.md 3.4) and is kept. A copy
    /// whose version cannot be read is kept too (adr 0042: never delete on doubt); it alone, the other objects of the
    /// message are still removed.
    pub(crate) fn on_backfill_remove(
        &mut self,
        from: i32,
        m: MOSDPGBackfillRemove,
        store: &impl PgStoreOps,
        probe: &mut Probe,
    ) -> Option<(MOSDPGBackfillRemove, WaitOn)> {
        if self.st != St::ReplicaActive {
            self.discard("backfill remove in wrong state");
            return None;
        }
        if from != self.acting_primary {
            self.discard("backfill remove from non-primary");
            return None;
        }
        let spg = self.spg;
        // One decision per object: an unreadable copy of one object never vetoes the others.
        let versions: Vec<Result<Eversion, StoreReadError>> =
            match held_reads(store, probe, false, || {
                let mut reads = Vec::with_capacity(m.ls.len());
                for (o, _) in &m.ls {
                    match store.object_version(spg, o) {
                        Err(StoreReadError::Later) => return Err(StoreReadError::Later),
                        r => reads.push(r),
                    }
                }
                Ok(reads)
            }) {
                Ok(v) => v,
                Err(StoreReadError::Later) => return Some((m, WaitOn::Reads)),
                Err(e) => {
                    // The per-object read errors are in `Ok`: a run refused for store loads answers `Later`, so any
                    // other error is a store contract violation. Keep every copy (adr 0042: never delete on doubt).
                    self.error("backfill remove: local object version read failed");
                    self.notes.push(format!(
                        "pg {}: backfill remove: version read failed ({e:?}), copies kept",
                        self.spg
                    ));
                    return None;
                }
            };
        for ((o, version), read) in m.ls.into_iter().zip(versions) {
            match read {
                Ok(local) if local == version => self.txn.push(StoreOp::RemoveObject(o)),
                // a different version is a newer acknowledged create: the newer copy stays
                Ok(_) => {}
                // absent: nothing to remove
                Err(StoreReadError::NoObject) => {}
                Err(e) => {
                    // an unreadable local copy is never removed: the copy stays (counted), the next backfill lists
                    // it again
                    self.error("backfill remove: local object version unreadable");
                    self.notes.push(format!(
                        "pg {}: WARNING backfill remove: version of {} unreadable ({e:?}), copy kept",
                        self.spg,
                        String::from_utf8_lossy(&o.oid)
                    ));
                }
            }
        }
        self.flush(Pending::Plain);
        None
    }
}

fn intersect_set(a: &IntervalSet, b: &IntervalSet) -> IntervalSet {
    let mut out = IntervalSet::new();
    for (s, l) in a {
        for (x, y) in intersect_range(b, *s, s.saturating_add(*l)) {
            out.insert(x, y);
        }
    }
    out
}

/// `a \ b`.
fn subtract_set(a: &IntervalSet, b: &IntervalSet) -> IntervalSet {
    let mut out = IntervalSet::new();
    for (s, l) in a {
        let (mut cur, end) = (*s, s.saturating_add(*l));
        for (bs, bl) in b.range(..end) {
            let be = bs.saturating_add(*bl);
            if be <= cur {
                continue;
            }
            if *bs > cur {
                out.insert(cur, bs - cur);
            }
            cur = cur.max(be);
            if cur >= end {
                break;
            }
        }
        if cur < end {
            out.insert(cur, end - cur);
        }
    }
    out
}

#[cfg(test)]
mod priority_tests {
    use super::*;
    use crate::pg::{ASt, PSt, St};
    use crate::plog::MissingSet;
    use crate::synth::SynthMap;
    use denc::types::{PgT, ShardId, SnapId};
    use pgwire::PgInfo;
    use replwire::ReplMsg;
    use std::sync::Arc;

    fn pg(size: u32, min_size: u32, acting: &[i32]) -> Pg {
        let spg = SpgT {
            pgid: PgT::new(1, 0),
            shard: ShardId::NO_SHARD,
        };
        let mut map = SynthMap::new(3).with_pool(1, size, min_size, 1);
        for o in 0..4 {
            map = map.with_osd(o, 1);
        }
        let mut pg = Pg::blank(
            Arc::new(Config::new(0)),
            spg,
            map.into_handle(),
            PgInfo::new(spg),
        );
        pg.acting = acting.to_vec();
        pg.up = acting.to_vec();
        pg.acting_primary = acting[0];
        pg.up_primary = acting[0];
        pg.st = St::Primary(PSt::Active(ASt::Recovering));
        pg.state = pgs::ACTIVE | pgs::RECOVERING;
        pg
    }

    fn missing() -> MissingSet {
        let mut m = MissingSet::default();
        m.add(
            Hobject::new(b"o", SnapId::NOSNAP, 1, 1, b""),
            Eversion::new(1, 1),
            Eversion::default(),
            false,
        );
        m
    }

    #[test]
    fn recovery_requests_use_scheduler_classes_instead_of_default_priority() {
        let mut p = pg(3, 2, &[0, 1, 2]);
        for (flags, expected) in [
            (0, 5),
            (pgs::DEGRADED, 10),
            (pgs::DEGRADED | pgs::UNDERSIZED, 15),
            (pgs::FORCED_RECOVERY, 20),
            (pgs::FORCED_BACKFILL, 20),
        ] {
            p.state = pgs::ACTIVE | flags;
            p.send_repl(1, ReplMsg::Pull(MOSDPGPull::default()), 0);
            let Action::Send(s) = p.out.pop().unwrap() else {
                panic!("expected recovery request");
            };
            assert_eq!(s.prio, expected, "flags={flags}");
        }
    }

    #[test]
    fn recovery_message_priority_honors_wpq_pool_and_osd_options() {
        let mut p = pg(3, 2, &[0, 1, 2]);
        Arc::make_mut(&mut p.cfg).recovery_mclock = false;
        Arc::make_mut(&mut p.cfg).recovery_op_priority = 7;
        assert_eq!(p.recovery_message_priority(), 7);
        p.pool.recovery_op_priority = Some(11);
        assert_eq!(p.recovery_message_priority(), 11);
        p.state |= pgs::FORCED_RECOVERY;
        assert_eq!(
            p.recovery_message_priority(),
            11,
            "WPQ keeps configured priority"
        );
        Arc::make_mut(&mut p.cfg).recovery_mclock = true;
        assert_eq!(
            p.recovery_message_priority(),
            20,
            "mclock ignores the pool option"
        );
        for body in [
            ReplMsg::Push(MOSDPGPush::default()),
            ReplMsg::Pull(MOSDPGPull::default()),
            ReplMsg::RecoveryDelete(MOSDPGRecoveryDelete::default()),
            ReplMsg::Scan(MOSDPGScan {
                op: MOSDPGScan::OP_GET_DIGEST,
                ..Default::default()
            }),
            ReplMsg::Backfill(MOSDPGBackfill::default()),
            ReplMsg::BackfillRemove(MOSDPGBackfillRemove::default()),
        ] {
            p.send_repl(1, body, 0);
            let Action::Send(s) = p.out.pop().unwrap() else {
                panic!("expected request")
            };
            assert_eq!(s.prio, 20, "type={}", s.body.msg_type());
        }
        // a replica's digest answers with the default priority, like classic
        p.send_repl(
            1,
            MOSDPGScan {
                op: MOSDPGScan::OP_DIGEST,
                ..Default::default()
            },
            0,
        );
        let Action::Send(s) = p.out.pop().unwrap() else {
            panic!("expected digest")
        };
        assert_eq!(s.prio, pgwire::msgs::PRIO_DEFAULT);
    }

    /// PG-L2: recovery bands, the deficit term and the `avail_no_missing` boost (spec replication.md 11.1).
    #[test]
    fn recovery_priority_follows_the_bands_and_deficit() {
        let mut p = pg(3, 2, &[0, 1, 2]);
        assert_eq!(p.recovery_priority(), 190, "resting band +10");
        p.state |= pgs::DEGRADED;
        p.prim.acting_recovery_backfill = [p.me, ps(1), ps(2)].into_iter().collect();
        assert_eq!(p.recovery_priority(), 190, "full copies satisfy min_size");
        p.prim.peer_missing.insert(ps(1), missing());
        p.prim.peer_missing.insert(ps(2), missing());
        assert_eq!(
            p.recovery_priority(),
            231,
            "one copy left: 220 + (min_size - 1) + 10"
        );
        p.pool.recovery_priority = 5;
        assert_eq!(p.recovery_priority(), 236, "pool option shifts by 5");
        p.state |= pgs::FORCED_RECOVERY;
        assert_eq!(p.recovery_priority(), 255, "forced has no pool term");
    }

    /// PG-L2: backfill bands (inactive, undersized, degraded full, plain) with the option shift and band caps.
    #[test]
    fn backfill_priority_follows_the_bands_and_clamps() {
        let mut p = pg(3, 2, &[0, 1, 2]);
        assert_eq!(p.backfill_priority(), 110, "plain band +10");
        p.state |= pgs::DEGRADED;
        assert_eq!(p.backfill_priority(), 150, "degraded full acting set");
        p.acting = vec![0, 1];
        assert_eq!(p.backfill_priority(), 151, "undersized deficit");
        p.acting = vec![0];
        assert_eq!(p.backfill_priority(), 231, "below min_size deficit");
        p.pool.recovery_priority = 5;
        assert_eq!(p.backfill_priority(), 236);
        p.pool.recovery_priority = 10;
        let mut q = pg(20, 20, &[0, 1]);
        q.pool.recovery_priority = 10;
        assert_eq!(q.backfill_priority(), 253, "band maximum caps the shift");
        p.state |= pgs::FORCED_BACKFILL;
        assert_eq!(p.backfill_priority(), 254, "forced has no pool term");
    }
}

#[cfg(test)]
mod batching_tests {
    use super::*;
    use crate::map::synth::SynthMap;
    use crate::store::{MemObj, MemStore};
    use denc::types::{PgT, ShardId, SnapId};
    use std::sync::Arc;

    /// Replicated size-2 primary of `osd.0` in Recovering, one replica `osd.1`, budget for everything.
    fn recovery_pg() -> (Pg, PgShard, MemStore) {
        let spg = SpgT {
            pgid: PgT::new(1, 0),
            shard: ShardId::NO_SHARD,
        };
        let peer = PgShard {
            osd: 1,
            shard: ShardId::NO_SHARD,
        };
        let map = SynthMap::new(4)
            .with_pool(1, 2, 1, 1)
            .with_osd(0, 1)
            .with_osd(1, 1)
            .into_handle();
        let mut pg = Pg::blank(Arc::new(Config::new(0)), spg, map, pgwire::PgInfo::new(spg));
        pg.acting = vec![0, 1];
        pg.up = pg.acting.clone();
        pg.acting_primary = 0;
        pg.up_primary = 0;
        pg.prim.acting_recovery_backfill = [pg.me, peer].into_iter().collect();
        pg.prim.peer_info.insert(
            peer,
            pgwire::PgInfo {
                last_backfill: Hobject::MAX(),
                last_update: Eversion::new(1, 1),
                ..pgwire::PgInfo::new(spg)
            },
        );
        pg.st = St::Primary(PSt::Active(ASt::Recovering));
        pg.state = pgs::ACTIVE | pgs::RECOVERING;
        pg.rec.cap = 64;
        pg.rec.burst = usize::MAX;
        let mut store = MemStore::new();
        store.submit(
            spg,
            &crate::StoreTxn {
                ops: vec![crate::StoreOp::CreatePg],
            },
        );
        (pg, peer, store)
    }

    fn obj(name: &str) -> Hobject {
        Hobject::new(name.as_bytes(), SnapId::NOSNAP, 0, 1, b"")
    }

    fn put_object(store: &mut MemStore, spg: SpgT, oid: &Hobject) {
        let mut oi = replwire::ObjectInfo::new(oid.clone());
        oi.version = Eversion::new(1, 1);
        oi.size = 32;
        store.pgs.get_mut(&spg).unwrap().objects.insert(
            oid.clone(),
            MemObj {
                data: vec![0x5a; 32],
                xattrs: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
                ..Default::default()
            },
        );
    }

    #[test]
    fn pulled_zero_candidate_is_filtered_only_by_the_background_job() {
        let size = 8192;
        let soid = obj("zero");
        let mut oi = replwire::ObjectInfo::new(soid.clone());
        oi.size = size;
        oi.version = Eversion::new(1, 1);
        let mut op = PushOp {
            soid,
            data: vec![0; size as usize].into(),
            attrset: BTreeMap::from([(b"_".to_vec(), denc::to_vec(&oi).unwrap())]),
            ..Default::default()
        };
        op.recovery_info.size = size;
        op.before_progress.first = true;
        op.data_included.insert(0, size);
        let store = MemStore {
            dedup_budget: Some(64 << 20),
            ..Default::default()
        };
        let cfg = crate::store::DedupWriteCfg {
            min: 4096,
            max: 64 << 20,
        };
        let cand = pulled_cand(&op, true, &cfg, &store).expect("zeros reach copy admission");
        assert_eq!(cand.data.len, op.data.len() as u64);
    }

    fn repl_sends(pg: &mut Pg) -> Vec<replwire::ReplMsg> {
        pg.take_actions()
            .into_iter()
            .filter_map(|a| match a {
                Action::Send(s) => match s.body {
                    Body::Repl(m) => Some(m),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }

    /// One `MOSDPGPush` carries `osd_max_push_objects` objects (spec replication.md 6.3): 25 small objects are 3
    /// messages of 10/10/5 ops, not 25 messages (R4).
    #[test]
    fn recovery_pushes_go_out_in_batches() {
        let (mut pg, peer, mut store) = recovery_pg();
        let pm = pg
            .prim
            .peer_missing
            .entry(peer)
            .or_insert_with(|| crate::plog::MissingSet::new(true));
        for i in 0..25 {
            let oid = obj(&format!("obj{i}"));
            put_object(&mut store, pg.spg, &oid);
            pm.add(oid, Eversion::new(1, 1), Eversion::default(), false);
        }
        pg.recovery_step(&store);
        let sizes: Vec<usize> = repl_sends(&mut pg)
            .into_iter()
            .filter_map(|m| match m {
                replwire::ReplMsg::Push(m) => Some(m.pushes.len()),
                _ => None,
            })
            .collect();
        assert_eq!(sizes, [10, 10, 5], "one message per osd_max_push_objects");
        assert_eq!(pg.rec.pushes.len(), 25);
    }

    /// Same for the recovered deletes (spec replication.md 6.5): 25 delete items are 3 messages.
    #[test]
    fn recovery_deletes_go_out_in_batches() {
        let (mut pg, peer, store) = recovery_pg();
        let pm = pg
            .prim
            .peer_missing
            .entry(peer)
            .or_insert_with(|| crate::plog::MissingSet::new(true));
        for i in 0..25 {
            pm.add(
                obj(&format!("del{i}")),
                Eversion::new(1, 1),
                Eversion::default(),
                true,
            );
        }
        pg.recovery_step(&store);
        let sizes: Vec<usize> = repl_sends(&mut pg)
            .into_iter()
            .filter_map(|m| match m {
                replwire::ReplMsg::RecoveryDelete(m) => Some(m.objects.len()),
                _ => None,
            })
            .collect();
        assert_eq!(sizes, [10, 10, 5]);
        assert_eq!(pg.rec.deletes.len(), 25);
    }

    /// A backfill progress whose stats do not decode is reported and leaves the replica's stats alone (R10).
    #[test]
    fn undecodable_backfill_stats_are_reported_and_not_applied() {
        let spg = SpgT {
            pgid: PgT::new(1, 0),
            shard: ShardId::NO_SHARD,
        };
        let map = SynthMap::new(4)
            .with_pool(1, 2, 1, 1)
            .with_osd(0, 1)
            .with_osd(1, 1)
            .into_handle();
        let mut pg = Pg::blank(Arc::new(Config::new(0)), spg, map, pgwire::PgInfo::new(spg));
        pg.acting_primary = 0;
        pg.st = St::ReplicaActive;
        pg.info.stats.stats.sum.num_objects = 5;
        let last_backfill = obj("b");
        pg.on_backfill(
            0,
            MOSDPGBackfill {
                op: MOSDPGBackfill::OP_PROGRESS,
                map_epoch: pg.map.epoch(),
                query_epoch: pg.last_peering_reset,
                pgid: pg.primary_spg(),
                last_backfill: last_backfill.clone(),
                compat_stats: Vec::new(),
                stats: vec![0xff],
            },
            &crate::store::MemStore::default(),
        );
        assert_eq!(
            pg.counters.errors["backfill progress: peer stats undecodable"],
            1
        );
        assert_eq!(pg.info.stats.stats.sum.num_objects, 5, "stale stats kept");
        assert_eq!(
            pg.info.last_backfill, last_backfill,
            "the cursor still moves"
        );
    }
}

/// Operator deferral of recovery and backfill starts (`set_recovery_delay`, `osd_recovery_delay_start`): a primary
/// starts no round before the deadline, starts at it, and 0 clears a pending deferral. Simulated time, nothing sleeps;
/// the deadline is re-checked by the ordinary tick (`rb_step` runs at every PG event).
#[cfg(test)]
mod delay_tests {
    use super::*;
    use crate::pg::{ASt, PSt, St};
    use crate::synth::SynthMap;
    use denc::types::{PgT, ShardId, SnapId};
    use pgwire::PgInfo;
    use std::sync::Arc;

    /// Active primary of a size-2 pool (osd.0/osd.1) that misses one object: the next pass asks for the local
    /// recovery slot, which is where a round starts.
    fn degraded() -> Pg {
        let spg = SpgT {
            pgid: PgT::new(1, 0),
            shard: ShardId::NO_SHARD,
        };
        let mut map = SynthMap::new(3).with_pool(1, 2, 1, 1);
        for o in 0..2 {
            map = map.with_osd(o, 1);
        }
        map.up_override.insert(spg.pgid, vec![0, 1]);
        let mut pg = Pg::blank(
            Arc::new(Config::new(0)),
            spg,
            map.into_handle(),
            PgInfo::new(spg),
        );
        pg.acting = vec![0, 1];
        pg.up = pg.acting.clone();
        pg.acting_primary = 0;
        pg.up_primary = 0;
        pg.st = St::Primary(PSt::Active(ASt::NotRecovering));
        pg.state = pgs::ACTIVE | pgs::PEERED;
        pg.missing.add(
            Hobject::new(b"o", SnapId::NOSNAP, 1, 1, b""),
            Eversion::new(1, 1),
            Eversion::default(),
            false,
        );
        pg
    }

    /// One housekeeping pass; true when it asked for the local recovery slot (the round started).
    fn starts(pg: &mut Pg) -> bool {
        pg.rb_step();
        pg.take_actions()
            .iter()
            .any(|a| matches!(a, Action::Resv(_)))
    }

    fn defer(pg: &mut Pg, at: Mono) {
        pg.cfg
            .rec_delay
            .store(at, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn a_round_starts_only_once_the_deferral_has_passed() {
        let mut pg = degraded();
        pg.now = 10 * SEC;
        defer(&mut pg, 20 * SEC);
        assert!(!starts(&mut pg), "no round starts before the deadline");
        assert_eq!(pg.st, St::Primary(PSt::Active(ASt::NotRecovering)));
        // the next ordinary pass after the deadline starts the round
        pg.now = 20 * SEC;
        assert!(starts(&mut pg), "the round starts at the deadline");
        assert_eq!(
            pg.st,
            St::Primary(PSt::Active(ASt::WaitLocalRecoveryReserved))
        );
    }

    #[test]
    fn zero_clears_a_pending_deferral() {
        let mut pg = degraded();
        pg.now = 10 * SEC;
        defer(&mut pg, 20 * SEC);
        assert!(!starts(&mut pg));
        defer(&mut pg, 0);
        assert!(starts(&mut pg), "cleared: the round starts at once");
        assert_eq!(
            pg.st,
            St::Primary(PSt::Active(ASt::WaitLocalRecoveryReserved))
        );
    }

    /// `osd_recovery_delay_start` at OSD start: the deadline is start + N seconds, so no round starts before it and
    /// the round starts at it (the boot wiring arms `rec_delay` that way).
    #[test]
    fn a_boot_deferral_holds_rounds_until_its_deadline() {
        let mut pg = degraded();
        pg.now = 0; // OSD start
        defer(&mut pg, 30 * SEC);
        pg.now = 29 * SEC;
        assert!(
            !starts(&mut pg),
            "nothing starts before osd_recovery_delay_start"
        );
        pg.now = 30 * SEC;
        assert!(
            starts(&mut pg),
            "the round starts when the boot deferral ends"
        );
    }
}
