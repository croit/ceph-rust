// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! OSD client ops (adr 0057 4-5, adr 0774-dedup-linking "OSD as client"): an MOSDOp the OSD itself issues on an
//! object of any pool (today: the source reads of copy-from, `Out::ClientOp` of a PG engine). This routes it to the
//! primary PG of its target (this core, another core, or another OSD) and brings the answer back to its [`Origin`].
//!
//! A call in flight is a [`Pend`] on the core that issued it. Same-OSD targets: its engine request carries a pseudo
//! connection id ([`CALL_BIT`] | origin core << 40 | id), never a link: the target engine's replies / backoffs / drops
//! for it are caught in `pg_send_outs` / `pg_run`, never encoded. Other-OSD targets: the op goes as an MOSDOp over a
//! client link (public messenger, entity `osd.N`, like classic's objecter) owned by the core `peer_core(osd)`; wire
//! tid = origin core << 40 | id. Anything that is not a clean answer (target PG not primary there any more, backoff,
//! dropped as stale, link lost, primary moved) is re-sent after a short pause with the then-current map. A call whose
//! engine run ended without it (interval change or teardown of the origin PG, a failed or timed-out run:
//! `Out::CallCancel`) is forgotten at once ([`Osd::call_cancel`]); a call that was sent and got no answer for
//! [`PEND_MAX_AGE`] ends with ETIMEDOUT (loud, the last guard). The age counts the time since the call was first sent,
//! never time spent waiting for a slot. A call whose target pool is not in the map (deleted) ends at once on the send or on
//! the next map ([`POOL_GONE`], no resend, no timeout).
//!
//! At most [`INFLIGHT`] calls per core hold a slot; later ones wait in FIFO order ([`Gate`]). The calls a client message
//! waits on (link fetches of linked heads, copy-from source reads: [`Class::Serving`]) have reserved capacity: bulk
//! calls (DEDUP source calls, RESOLVE, the UNREF drain, the resolver, verification) never hold more than [`BULK_SLOTS`]
//! of the slots and wait in their own FIFO, so a bulk backlog cannot delay a client read. A call parked for a retry
//! (`call_later`) holds no slot; it asks for one again when it is sent again.
//!
//! A call is an MOSDOp ([`CallMsg::Op`]) or a dedup linking source call ([`CallMsg::Src`], adr 0774-dedup-linking: an
//! OSD-addressed MOSDDedupProbe / Convert / Resolve on the same client link; same tid on every resend). PROBE and
//! CONVERT go to the recording OSD (a PROBE to a down or non-feature OSD is stale, a CONVERT is unanswered); RESOLVE
//! goes to the current acting primary of the source object's PG and is re-targeted on every send (an -EAGAIN answer
//! is sent again with the call's retry pacing). Every source target must advertise the complete dedup feature mask;
//! an unreachable RESOLVE retains pending state. CONVERT takes its epoch at first send and keeps it on retries. A call to this
//! OSD itself runs through dedupsrc.rs without a link.
//!
//! A new consumer: an engine one is a step kind of the engine (opexec engine/client.rs), nothing here; an OSD-level
//! one (no origin PG) is one [`Origin`] variant + one arm in `call_finish` (today: the UNREF drain, unrefdrain.rs, and
//! the pending resolver, pendresolve.rs, and the master verification of an EC tier PG's deep scrub, dedupverify.rs).

use crate::backend::Backend;
use crate::osd::{MON_BASE, MsgrId, Osd, Purpose};
use crate::xcore::XMsg;
use denc::types::{EntityAddrVec, EntityName, PgT, SpgT};
use opexec::ClientReq;
use opexec::engine::{SrcCall, SrcKind, SrcReply};
use opwire::{ClientMsg, MOSDBackoff, MOSDOp, MOSDOpReply, errno};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

/// Marks a pseudo connection id (link ids are `core << 48 | counter`, the mon's carry [`MON_BASE`]): the engine's
/// `COPY_BIT`, so the engine's `is_internal_conn` covers these ids (a request with such a conn has no client session).
pub(crate) const CALL_BIT: u64 = opexec::engine::COPY_BIT;
const ORIGIN_SHIFT: u32 = 40;
const ID_MASK: u64 = (1 << ORIGIN_SHIFT) - 1;
/// Pause before a call is sent again: 100 ms times its tries, at most 2 s (also the UNREF drain's retry pacing).
pub(crate) const CALL_PACING: crate::walker::Pacing = crate::walker::Pacing {
    step: Duration::from_millis(100),
    max: 20,
};
/// The answer (`Err`) of a call whose target pool is not in the current map (deleted): no resend, no timeout. Each
/// origin maps it like its own "pool absent" decision (unrefdrain.rs, pendresolve.rs, dedupverify.rs); an engine origin
/// gets -ENOENT.
pub(crate) const POOL_GONE: i32 = errno::ENXIO;
/// A call older than this ends with ETIMEDOUT (copy-from's engine timed its copy out long before).
const PEND_MAX_AGE: Duration = Duration::from_secs(150);
/// A client link without calls for this long is closed.
const LINK_IDLE: Duration = Duration::from_secs(60);
/// Calls in flight per core. = the copies one OSD process runs at most (one source read each), so copy-from never
/// waits here; with 8 cores per OSD it is classic's per-OSD objecter bound (`objecter_inflight_ops` = 1024).
const INFLIGHT: usize = opexec::engine::COPY_SLOTS;
/// Slots bulk calls may hold at most; the rest of [`INFLIGHT`] is reserved for [`Class::Serving`] calls.
pub(crate) const BULK_SLOTS: usize = INFLIGHT * 3 / 4;

#[inline]
pub(crate) fn is_call_conn(conn: u64) -> bool {
    conn & CALL_BIT != 0 && conn & MON_BASE == 0
}

#[inline]
fn origin_of(x: u64) -> usize {
    ((x >> ORIGIN_SHIFT) & 0xff) as usize
}

/// What a call sends.
#[derive(Debug, Clone)]
pub enum CallMsg {
    /// An MOSDOp for the primary of its PG.
    Op(Box<MOSDOp>),
    /// A dedup linking source call.
    Src(SrcCall),
}

/// The answer of a call.
#[derive(Debug)]
pub enum CallRep {
    /// Boxed: a reply carries the per-op results tail (opwire spec ceph-oob-rdma-delivery.md 2.4) and would otherwise
    /// dominate every call answer, as [`CallMsg::Op`] does for the request side.
    Op(Box<MOSDOpReply>),
    Src(SrcReply),
}

impl CallRep {
    /// The result of an op call's answer `r` (positive errno when it was not delivered) as a negative errno or the
    /// first op's rval ([`MOSDOpReply::first_result`]); a source-call answer to an op call is -EIO.
    pub(crate) fn op_result(r: Result<CallRep, i32>) -> i32 {
        match r {
            Ok(CallRep::Op(rep)) => rep.first_result(),
            Ok(CallRep::Src(_)) => -errno::EIO,
            Err(e) => -e,
        }
    }
}

impl CallMsg {
    /// The PG whose backoff holds this call on a link (source calls: none).
    fn pgid(&self) -> Option<SpgT> {
        match self {
            CallMsg::Op(o) => Some(o.pgid),
            CallMsg::Src(_) => None,
        }
    }
}

/// What a send of a call comes to ([`Osd::call_route`]).
#[derive(Debug)]
enum Route {
    /// The message goes to this OSD.
    To(i32),
    /// No target in this map (no acting primary): sent again after a pause.
    Wait,
    /// Answered -ESTALE without a message (a source call that cannot hold).
    Stale,
    /// The op's target pool is not in the map: ends with [`POOL_GONE`].
    Gone,
    /// No answer possible (CONVERT / RESOLVE to a down or non-feature OSD): ENOTCONN.
    Unreachable,
}

/// Who is told the answer of a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    /// The engine of this PG (`Engine::on_client_reply`).
    Pg(SpgT),
    /// The UNREF drain of this core (unrefdrain.rs; `step` = its record id).
    Unref,
    /// The pending resolver of this core (pendresolve.rs; `step` = its record id).
    Pend,
    /// The master verification of this EC tier PG's deep scrub (dedupverify.rs; `step` = its run id).
    Verify(SpgT),
}

/// One call in flight (on the core of its origin).
pub(crate) struct Pend {
    origin: Origin,
    /// The origin's id of the call (an engine's step).
    step: u64,
    /// The op or message, kept for re-sending.
    msg: CallMsg,
    class: Class,
    /// The call holds an in-flight slot (admitted and sent / waiting for its answer). False while it waits in the
    /// [`Gate`] and while it is parked for a retry.
    slot: bool,
    /// Time the call was active (sent, or parked after a send) before `since`: its age without the time it waited for
    /// a slot.
    spent: Duration,
    /// Start of the running active span (`None` while the call waits for a slot).
    since: Option<Duration>,
    /// Re-send at this time (None = sent, waiting for the answer).
    due: Option<Duration>,
    tries: u32,
    /// OSD the call went to last (`None`: none yet, or waiting in the [`Gate`]).
    target: Option<i32>,
    /// CONVERT gets its interval fence on its first send, then preserves it across retries.
    sent: bool,
}

impl Pend {
    /// Time since the call was first sent, without any time it waited for a slot.
    fn age(&self, now: Duration) -> Duration {
        self.spent + self.since.map_or(Duration::ZERO, |s| now.saturating_sub(s))
    }

    /// The call starts waiting for a slot: the running span goes into `spent`.
    fn stop_clock(&mut self, now: Duration) {
        if let Some(s) = self.since.take() {
            self.spent += now.saturating_sub(s);
        }
    }

    /// The step the call is in right now, for the stall warning ([`pend_timeout_line`]): sent to its target and
    /// waiting for the answer, or parked for another try.
    fn step_name(&self) -> &'static str {
        if self.due.is_some() {
            "resend due"
        } else if !self.slot {
            "waiting for a slot"
        } else {
            "waiting answer"
        }
    }
}

/// Client link to another OSD (on the core that owns links to it).
struct ClientLink {
    link: u64,
    addrs: EntityAddrVec,
    ready: bool,
    /// Calls not answered yet by wire tid; `unsent` = those not on the wire (yet or again).
    out: BTreeMap<u64, CallMsg>,
    unsent: BTreeSet<u64>,
    /// Backoffs the peer holds on this session: `(pg, backoff id)`. Calls of a blocked PG stay here unsent (the peer
    /// drops ops inside a backoff) until its UNBLOCK.
    blocked: Vec<(SpgT, u64)>,
    used: Duration,
}

/// Which slots a call may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// A client message waits on it (link fetch, copy-from source read): may use every slot.
    Serving,
    /// Background work (DEDUP source calls, RESOLVE, UNREF drain, resolver, verification): at most [`BULK_SLOTS`].
    Bulk,
}

impl Class {
    fn ix(self) -> usize {
        self as usize
    }

    /// The class of a call of `origin` with step `step`.
    fn of(origin: Origin, step: u64) -> Class {
        match origin {
            Origin::Pg(_) if opexec::engine::step_serves_client(step) => Class::Serving,
            _ => Class::Bulk,
        }
    }
}

/// Per-core bound on calls in flight: `cap` slots, of which bulk calls take at most `bulk_cap`; calls beyond that wait,
/// in FIFO order per class (serving first), until a slot frees. Every call holds a slot, waits, or is parked for a
/// retry (neither: it asks again when sent again).
struct Gate {
    cap: usize,
    bulk_cap: usize,
    live: [usize; 2],
    wait: [VecDeque<u64>; 2],
}

impl Gate {
    fn new(cap: usize, bulk_cap: usize) -> Gate {
        Gate {
            cap,
            bulk_cap,
            live: [0; 2],
            wait: [VecDeque::new(), VecDeque::new()],
        }
    }

    fn fits(&self, c: Class) -> bool {
        self.live[0] + self.live[1] < self.cap
            && (c == Class::Serving || self.live[1] < self.bulk_cap)
    }

    /// Call `id` asks for a slot: true = it holds one and is sent now, false = it waits (behind earlier calls of its
    /// class).
    fn admit(&mut self, c: Class, id: u64) -> bool {
        if self.wait[c.ix()].is_empty() && self.fits(c) {
            self.live[c.ix()] += 1;
            true
        } else {
            self.wait[c.ix()].push_back(id);
            false
        }
    }

    /// A waiting call `id` is given up: it leaves the queue.
    fn leave(&mut self, c: Class, id: u64) {
        self.wait[c.ix()].retain(|w| *w != id);
    }

    /// A call of class `c` gives its slot back: the waiting call that takes it, to be sent now (serving calls first).
    fn free(&mut self, c: Class) -> Option<u64> {
        self.live[c.ix()] -= 1;
        for n in [Class::Serving, Class::Bulk] {
            if self.fits(n)
                && let Some(id) = self.wait[n.ix()].pop_front()
            {
                self.live[n.ix()] += 1;
                return Some(id);
            }
        }
        None
    }
}

pub(crate) struct Routes {
    next: u64,
    pend: BTreeMap<u64, Pend>,
    gate: Gate,
    /// Calls that took a freed slot and are not sent yet, and whether `call_slot_to` is sending them.
    ready: VecDeque<u64>,
    pumping: bool,
    links: BTreeMap<i32, ClientLink>,
}

impl Default for Routes {
    fn default() -> Routes {
        Routes {
            next: 0,
            pend: BTreeMap::new(),
            gate: Gate::new(INFLIGHT, BULK_SLOTS),
            ready: VecDeque::new(),
            pumping: false,
            links: BTreeMap::new(),
        }
    }
}

impl Routes {
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.pend.is_empty()
    }
    /// Client links whose session the test harness has not marked up yet: `(osd, link)`.
    #[cfg(test)]
    pub(crate) fn unready(&self) -> Vec<(i32, u64)> {
        self.links
            .iter()
            .filter(|(_, l)| !l.ready)
            .map(|(o, l)| (*o, l.link))
            .collect()
    }
    /// `(link, calls held, calls on the wire, backoffs)` of the client link to `osd`.
    #[cfg(test)]
    pub(crate) fn link_state(&self, osd: i32) -> Option<(u64, usize, usize, usize)> {
        self.links.get(&osd).map(|l| {
            (
                l.link,
                l.out.len(),
                l.out.len() - l.unsent.len(),
                l.blocked.len(),
            )
        })
    }
    /// The PG every op call in flight is addressed to.
    #[cfg(test)]
    pub(crate) fn op_pgids(&self) -> Vec<SpgT> {
        self.pend.values().filter_map(|p| p.msg.pgid()).collect()
    }
    /// `(slots held, calls waiting for one)` per class (serving, bulk).
    #[cfg(test)]
    pub(crate) fn gate_state(&self) -> ([usize; 2], [usize; 2]) {
        (
            self.gate.live,
            [self.gate.wait[0].len(), self.gate.wait[1].len()],
        )
    }
    /// Call `id`: `(holds a slot, parked for a retry, age at `now`)`.
    #[cfg(test)]
    pub(crate) fn call_state(&self, id: u64, now: Duration) -> Option<(bool, bool, Duration)> {
        self.pend
            .get(&id)
            .map(|p| (p.slot, p.due.is_some(), p.age(now)))
    }
    #[cfg(test)]
    pub(crate) fn last_id(&self) -> u64 {
        self.next & ID_MASK
    }
    pub(crate) fn next_due(&self) -> Option<Duration> {
        self.pend.values().filter_map(|p| p.due).min()
    }
}

/// Private source messages require the complete feature mask in the current map.
fn source_target_supported(map: &osdmap::OsdMap, osd: i32) -> bool {
    map.is_up(osd) && crate::dedupmaster::acting_has_feature(map, &[osd])
}

impl<B: Backend> Osd<B> {
    /// Route `msg` for `origin` (now, or once the per-core bound admits it).
    pub(crate) fn call_start(&mut self, origin: Origin, step: u64, msg: CallMsg) {
        self.pg.calls.next += 1;
        let id = self.pg.calls.next & ID_MASK;
        let class = Class::of(origin, step);
        self.pg.calls.pend.insert(
            id,
            Pend {
                origin,
                step,
                msg,
                class,
                slot: false,
                spent: Duration::ZERO,
                since: None,
                due: None,
                tries: 0,
                target: None,
                sent: false,
            },
        );
        self.call_admit(id);
    }

    /// Call `id` (new, or parked and due) asks for a slot: sent now, or it waits (its age does not run meanwhile).
    fn call_admit(&mut self, id: u64) {
        let now = self.now;
        let Some(p) = self.pg.calls.pend.get_mut(&id) else {
            return;
        };
        if self.pg.calls.gate.admit(p.class, id) {
            p.slot = true;
            p.since.get_or_insert(now);
            self.call_send(id);
        } else {
            p.due = None;
            p.stop_clock(now);
        }
    }

    /// A slot freed: the waiting call that takes it (`next`, its slot already counted by the gate) is sent. Iterative:
    /// sending a call can end or park it (no route, answered at once), which frees its slot for the next waiter; a
    /// freed slot only queues its call here and the outermost invocation sends them in order, so a backlog of any size
    /// never nests (stack depth stays constant).
    fn call_slot_to(&mut self, next: Option<u64>) {
        let now = self.now;
        if let Some(id) = next
            && let Some(p) = self.pg.calls.pend.get_mut(&id)
        {
            p.slot = true;
            p.since.get_or_insert(now);
            self.pg.calls.ready.push_back(id);
        } else {
            debug_assert!(next.is_none(), "a waiting call is gone");
        }
        if self.pg.calls.pumping {
            return;
        }
        self.pg.calls.pumping = true;
        while let Some(id) = self.pg.calls.ready.pop_front() {
            // a call cancelled while it waited here gave its slot back already (`call_leave`)
            if self.pg.calls.pend.get(&id).is_some_and(|p| p.slot) {
                self.call_send(id);
            }
        }
        self.pg.calls.pumping = false;
    }

    /// Call `p` (already removed) leaves: its slot goes to the next waiting call, or it leaves the queue.
    fn call_leave(&mut self, id: u64, p: &Pend) {
        if p.slot {
            let next = self.pg.calls.gate.free(p.class);
            self.call_slot_to(next);
        } else {
            self.pg.calls.gate.leave(p.class, id);
        }
    }

    fn wire_tid(&self, id: u64) -> u64 {
        ((self.cl.spec.id as u64) << ORIGIN_SHIFT) | id
    }

    /// What sending call `msg` in `map` comes to: the primary of an op's PG, the recording OSD of a PROBE / CONVERT,
    /// the current acting primary of a RESOLVE's source object; or an answer without a message.
    fn call_route(&self, map: &osdmap::OsdMap, msg: &CallMsg) -> Route {
        let pg = match msg {
            CallMsg::Op(o) => match map.pool(o.oloc.pool) {
                Some(pool) => pool.raw_pg_to_pg(PgT::new(o.oloc.pool as u64, o.hash)),
                None => return Route::Gone,
            },
            CallMsg::Src(c) => match c.kind {
                // a RESOLVE goes to the acting primary of the object's PG, replicated or EC (the source picks the
                // primary's shard); its user pool gone: no object can hold the link any more (pool ids are never
                // reused, a CONVERT never commits in a deleted pool): fenced
                SrcKind::Resolve { .. } => match map.pool(c.src.user_pool) {
                    Some(p) => p.raw_pg_to_pg(PgT::new(c.src.user_pool as u64, c.src.rec.hash)),
                    None => return Route::Stale,
                },
                // A down or non-feature recording OSD cannot serve the PROBE; a CONVERT may have committed
                // before (no definitive answer: the master retains and resolves the pending link).
                SrcKind::Probe { .. } if !source_target_supported(map, c.src.osd) => {
                    return Route::Stale;
                }
                _ if !source_target_supported(map, c.src.osd) => return Route::Unreachable,
                _ => return Route::To(c.src.osd),
            },
        };
        match crate::pgs::cur_mapping(&self.pg.set, map, pg).acting_primary {
            p if p >= 0 => {
                if matches!(msg, CallMsg::Src(_)) && !source_target_supported(map, p) {
                    Route::Unreachable
                } else {
                    Route::To(p)
                }
            }
            _ => Route::Wait,
        }
    }

    /// (Re)send pending call `id` to its target.
    fn call_send(&mut self, id: u64) {
        let Some(p) = self.pg.calls.pend.get(&id) else {
            return;
        };
        debug_assert!(p.slot, "sending a call without an admission slot");
        if !p.slot {
            return;
        }
        let Some(map) = self.map.clone() else {
            return self.call_later(id);
        };
        let tid = self.wire_tid(id);
        if let Some(target) = self.pg.calls.pend.get(&id).and_then(|p| p.target) {
            self.call_cancel_target(id, target);
        }
        let Some(p) = self.pg.calls.pend.get_mut(&id) else {
            return;
        };
        p.due = None;
        if let CallMsg::Op(op) = &mut p.msg {
            op.osdmap_epoch = map.epoch;
            if let Some(pool) = map.pool(op.oloc.pool) {
                // hash is the raw object hash carried by the op, including explicit locator hashes.
                op.pgid.pgid = pool.raw_pg_to_pg(PgT::new(op.oloc.pool as u64, op.hash));
            }
            // an EC pool's op names the acting primary's shard of the current map (it moves with every primary change)
            op.pgid.shard = crate::pgs::primary_shard(&self.pg.set, &map, op.pgid.pgid);
        }
        let route = self.call_route(&map, &self.pg.calls.pend[&id].msg);
        let primary = match route {
            Route::Stale => {
                let r = SrcReply {
                    r: -errno::ESTALE,
                    ..Default::default()
                };
                return self.call_finish(id, Ok(CallRep::Src(r)));
            }
            Route::Unreachable => return self.call_finish(id, Err(errno::ENOTCONN)),
            Route::Gone => return self.call_finish(id, Err(POOL_GONE)),
            Route::Wait => {
                if let Some(p) = self.pg.calls.pend.get_mut(&id) {
                    p.target = None;
                }
                return self.call_later(id);
            }
            Route::To(o) => o,
        };
        let Some(p) = self.pg.calls.pend.get_mut(&id) else {
            return;
        };
        if !p.sent
            && let CallMsg::Src(c) = &mut p.msg
            && matches!(c.kind, SrcKind::Convert { .. })
        {
            c.epoch = map.epoch;
        }
        p.sent = true;
        p.target = Some(primary);
        let msg = p.msg.clone();
        if primary != self.id.whoami {
            let lc = self.cl.spec.peer_core(primary);
            if lc == self.cl.spec.id {
                self.call_out(primary, tid, msg);
            } else {
                self.xsend(
                    lc,
                    XMsg::CallOut {
                        osd: primary,
                        tid,
                        msg: Box::new(msg),
                    },
                );
            }
            return;
        }
        let op = match msg {
            CallMsg::Op(op) => *op,
            CallMsg::Src(c) => {
                let call = crate::dedupsrc::LinkCall::of(&c);
                return self.dedup_call_local(tid, call);
            }
        };
        // the verification's engine-internal op needs the marked pseudo connection
        let verify = matches!(
            self.pg.calls.pend.get(&id).map(|p| p.origin),
            Some(Origin::Verify(_))
        );
        let conn = CALL_BIT
            | tid
            | if verify {
                opexec::engine::VERIFY_CALL
            } else {
                0
            };
        if self.pg.set.core_of(op.pgid.pgid) == self.cl.spec.id && !self.mig_busy(op.pgid.pgid) {
            self.call_exec(conn, op);
        } else {
            self.pg_item(
                None,
                XMsg::CallExec {
                    conn,
                    op: Box::new(op),
                },
            );
        }
    }

    /// Send again after a pause (bounded by the age limit). The call parks without its slot: a call that waits for
    /// its retry blocks nobody; it asks for a slot again when it is due. A call that holds no slot (already parked,
    /// or still waiting for one) is not sent: a late answer of an earlier send changes nothing.
    fn call_later(&mut self, id: u64) {
        let now = self.now;
        let Some(p) = self.pg.calls.pend.get_mut(&id).filter(|p| p.slot) else {
            return;
        };
        p.tries += 1;
        if p.age(now) > PEND_MAX_AGE {
            return self.call_expire(id);
        }
        p.due = Some(now + CALL_PACING.after(p.tries));
        p.slot = false;
        let class = p.class;
        let next = self.pg.calls.gate.free(class);
        self.call_slot_to(next);
    }

    /// Call `id` got no answer within [`PEND_MAX_AGE`]: it ends with ETIMEDOUT.
    fn call_expire(&mut self, id: u64) {
        if let Some(p) = self.pg.calls.pend.get(&id) {
            let msg = pend_timeout_line(p);
            self.logl(0, msg);
        }
        self.call_finish(id, Err(errno::ETIMEDOUT));
    }

    /// PG core of the target: run the op on its engine; whatever cannot run here goes back as EAGAIN (re-sent).
    pub(crate) fn call_exec(&mut self, conn: u64, op: MOSDOp) {
        let spg = op.pgid;
        let ready = !self.pg.dead
            && self
                .pg
                .set
                .pg(spg)
                .is_some_and(|p| p.is_primary() && p.refusal().is_none());
        if !ready {
            return self.call_answer(conn & !CALL_BIT, Err(errno::EAGAIN));
        }
        let req = ClientReq {
            features: denc::features::ALL,
            ..ClientReq::internal(
                conn,
                conn & ID_MASK,
                EntityName::osd(i64::from(self.id.whoami)),
                op,
            )
        };
        self.pg_run(spg, move |e, env| e.on_op(env, req));
        self.pg_post();
    }

    /// Answer for call `tid` (a pseudo connection id or a wire tid; origin core in the bits above the id) from the
    /// executing core (this one or another).
    pub(crate) fn call_answer(&mut self, tid: u64, r: Result<CallRep, i32>) {
        let (origin, id) = (origin_of(tid), tid & ID_MASK);
        if origin == self.cl.spec.id {
            return self.call_back(id, r);
        }
        self.xsend(
            origin,
            XMsg::CallReply {
                id,
                r: r.map(Box::new),
            },
        );
    }

    /// Origin core: the executing engine / remote OSD answered (or could not run the op).
    pub(crate) fn call_back(&mut self, id: u64, r: Result<CallRep, i32>) {
        match r {
            // not runnable there right now (a RESOLVE: not the acting primary there): ask again with the current map
            Err(e) if e == errno::EAGAIN => self.call_later(id),
            Ok(CallRep::Src(s)) if s.r == -errno::EAGAIN => self.call_later(id),
            r => self.call_finish(id, r),
        }
    }

    /// Hand the final answer to the origin; a waiting call takes the freed slot.
    fn call_finish(&mut self, id: u64, r: Result<CallRep, i32>) {
        let Some(p) = self.pg.calls.pend.remove(&id) else {
            return;
        };
        self.call_leave(id, &p);
        // Only the link core of the call's target can hold a copy (a retarget already sent its precise cancel): forget
        // there, never on every other core.
        match p.target {
            Some(t) if t != self.id.whoami => self.call_cancel_target(id, t),
            _ => self.call_forget(self.wire_tid(id)),
        }
        let step = p.step;
        match p.origin {
            Origin::Pg(spg) => {
                let r = r.map_err(|e| if e == POOL_GONE { errno::ENOENT } else { e });
                // an answer of the other kind cannot come (tids are per call): -EIO
                if matches!(p.msg, CallMsg::Src(_)) {
                    let r = r.and_then(|c| match c {
                        CallRep::Src(x) => Ok(x),
                        CallRep::Op(_) => Err(errno::EIO),
                    });
                    self.pg_run(spg, move |e, env| e.on_src_reply(env, step, r));
                } else {
                    let r = r.and_then(|c| match c {
                        CallRep::Op(x) => Ok(*x),
                        CallRep::Src(_) => Err(errno::EIO),
                    });
                    self.pg_run(spg, move |e, env| e.on_client_reply(env, step, r));
                }
                self.pg_post();
            }
            Origin::Unref => self.unref_answer(step, r),
            Origin::Pend => self.pend_answer(step, r),
            Origin::Verify(_) => self.verify_answer(step, r),
        }
    }

    /// Forget the calls of `origin` (`step`: only that one) without an answer: their run ended (interval change,
    /// teardown, a failed or timed-out run); their in-flight slots go to waiting calls. An answer that still comes is
    /// ignored like that of an expired call.
    pub(crate) fn call_cancel(&mut self, origin: Origin, step: Option<u64>) {
        if self.pg.calls.pend.is_empty() {
            return;
        }
        let ids: Vec<u64> = self
            .pg
            .calls
            .pend
            .iter()
            .filter(|(_, p)| p.origin == origin && step.is_none_or(|s| s == p.step))
            .map(|(id, _)| *id)
            .collect();
        // waiting calls leave their queues first: a freed slot must not go to a call that is cancelled too
        let gone: Vec<(u64, Pend)> = ids
            .into_iter()
            .filter_map(|id| self.pg.calls.pend.remove(&id).map(|p| (id, p)))
            .collect();
        for (id, p) in &gone {
            self.call_forget_all(*id);
            if !p.slot {
                self.pg.calls.gate.leave(p.class, *id);
            }
        }
        for (id, p) in gone {
            if p.slot {
                self.call_leave(id, &p);
            }
        }
    }

    /// Retire the link owner's retained copy of call `id` when it changes targets. Cancellation uses the same
    /// cross-core FIFO as `CallOut`, so it cannot overtake an earlier send or remove a later resend.
    fn call_cancel_target(&mut self, id: u64, target: i32) {
        if target < 0 || target == self.id.whoami {
            return;
        }
        let tid = self.wire_tid(id);
        let core = self.cl.spec.peer_core(target);
        if core == self.cl.spec.id {
            self.call_forget(tid);
        } else {
            self.xsend(core, XMsg::CallForget { tid });
        }
    }

    /// Link core: remove all queued copies; an on-wire answer then has no matching call.
    pub(crate) fn call_forget(&mut self, tid: u64) {
        for link in self.pg.calls.links.values_mut() {
            link.out.remove(&tid);
            link.unsent.remove(&tid);
        }
    }

    fn call_forget_all(&mut self, id: u64) {
        let tid = self.wire_tid(id);
        self.call_forget(tid);
        for core in 0..self.cores() {
            if core != self.core_id() {
                self.xsend(core, XMsg::CallForget { tid });
            }
        }
    }

    /// Timer: re-send calls that are due, end ancient ones, close idle client links.
    pub(crate) fn call_tick(&mut self) {
        let now = self.now;
        let old: Vec<u64> = self
            .pg
            .calls
            .pend
            .iter()
            .filter(|(_, p)| p.age(now) > PEND_MAX_AGE)
            .map(|(id, _)| *id)
            .collect();
        for id in old {
            self.call_expire(id);
        }
        let due: Vec<u64> = self
            .pg
            .calls
            .pend
            .iter()
            .filter(|(_, p)| p.due.is_some_and(|d| d <= now))
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            // parked calls ask for a slot again
            self.call_admit(id);
        }
        let idle: Vec<i32> = self
            .pg
            .calls
            .links
            .iter()
            .filter(|(_, l)| now.saturating_sub(l.used) > LINK_IDLE)
            .map(|(o, _)| *o)
            .collect();
        for o in idle {
            // also a link whose calls were re-routed elsewhere (primary moved) or that waits for an UNBLOCK for long:
            // what is still on it is asked for again (stale origins ignore the answer)
            self.link_drop(o, true);
        }
    }

    /// New map: calls whose target pool is gone end with [`POOL_GONE`]; calls whose target primary moved are sent to the new one (the old one drops them silently).
    pub(crate) fn call_after_map(&mut self) {
        let Some(map) = self.map.clone() else { return };
        // target pool deleted: ends at once (also calls waiting for a retry or for a slot)
        let gone: Vec<u64> = self
            .pg
            .calls
            .pend
            .iter()
            .filter(|(_, p)| matches!(self.call_route(&map, &p.msg), Route::Gone))
            .map(|(id, _)| *id)
            .collect();
        for id in gone {
            self.call_finish(id, Err(POOL_GONE));
        }
        let moved: Vec<u64> = self
            .pg
            .calls
            .pend
            .iter()
            .filter(|(_, p)| {
                // sent and its route changed (also: a source call's recording OSD went down, answered at its send)
                p.slot
                    && p.due.is_none()
                    && (p.target.is_some_and(
                        |t| !matches!(self.call_route(&map, &p.msg), Route::To(x) if x == t),
                    ) || matches!(&p.msg, CallMsg::Op(o) if map.pool(o.oloc.pool).is_some_and(|pool|
                        pool.raw_pg_to_pg(PgT::new(o.oloc.pool as u64, o.hash)) != o.pgid.pgid)))
            })
            .map(|(id, _)| *id)
            .collect();
        for id in moved {
            // An earlier send can synchronously replace a link and park a later call in this snapshot.
            if self
                .pg
                .calls
                .pend
                .get(&id)
                .is_some_and(|p| p.slot && p.due.is_none())
            {
                self.call_send(id);
            }
        }
    }

    // ---------------------------------------------------------------------------- client links to other OSDs

    /// Link core: put call `tid` on the client link to OSD `osd` (dialed on demand).
    pub(crate) fn call_out(&mut self, osd: i32, tid: u64, msg: CallMsg) {
        let Some(map) = self.map.clone() else {
            return self.call_answer(tid, Err(errno::EAGAIN));
        };
        let addrs = map
            .client_addrs
            .get(osd as usize)
            .cloned()
            .unwrap_or_default();
        if !map.is_up(osd) || addrs.v2().is_none() {
            return self.call_answer(tid, Err(errno::EAGAIN));
        }
        // the OSD restarted (new address): the old link is for a dead incarnation
        if self
            .pg
            .calls
            .links
            .get(&osd)
            .is_some_and(|l| l.addrs != addrs)
        {
            self.link_drop(osd, true);
        }
        if !self.pg.calls.links.contains_key(&osd) {
            let Some(link) = self.dial(MsgrId::Public, Purpose::Copy(osd), EntityName::OSD, &addrs)
            else {
                return self.call_answer(tid, Err(errno::EAGAIN));
            };
            self.pg.calls.links.insert(
                osd,
                ClientLink {
                    link,
                    addrs,
                    ready: false,
                    out: BTreeMap::new(),
                    unsent: BTreeSet::new(),
                    blocked: Vec::new(),
                    used: self.now,
                },
            );
        }
        if let Some(l) = self.pg.calls.links.get_mut(&osd) {
            l.out.insert(tid, msg);
            l.unsent.insert(tid);
            l.used = self.now;
        }
        self.link_flush(osd);
    }

    /// Put every call of the link to `osd` that is not on the wire yet on the wire (once the session is up; calls of a
    /// PG the peer holds a backoff on stay until its UNBLOCK).
    fn link_flush(&mut self, osd: i32) {
        let Some(l) = self.pg.calls.links.get_mut(&osd) else {
            return;
        };
        if !l.ready {
            return;
        }
        let link = l.link;
        let mut todo = Vec::new();
        l.unsent.retain(|t| {
            let o = &l.out[t];
            if l.blocked.iter().any(|(pg, _)| Some(*pg) == o.pgid()) {
                return true;
            }
            todo.push((*t, o.clone()));
            false
        });
        let feats = self.link_features(link);
        for (tid, msg) in todo {
            if matches!(msg, CallMsg::Src(_))
                && !self.map.as_ref().is_some_and(
                    |m| matches!(self.call_route(m, &msg), Route::To(target) if target == osd),
                )
            {
                self.call_forget(tid);
                self.call_answer(tid, Err(errno::EAGAIN));
                continue;
            }
            let op = match msg {
                CallMsg::Op(op) => *op,
                CallMsg::Src(c) => {
                    let m = crate::dedupsrc::LinkCall::of(&c).into_message();
                    self.send_link_tid(link, tid, m);
                    continue;
                }
            };
            match ClientMsg::Op(op).encode(feats) {
                Ok((ty, v, c, segs)) => {
                    self.send_raw(link, tid, 0, (ty, v, c), segs);
                }
                Err(e) => {
                    self.log(format!("client op: encode: {e}"));
                    if let Some(l) = self.pg.calls.links.get_mut(&osd) {
                        l.out.remove(&tid);
                    }
                    self.call_answer(tid, Err(errno::EIO));
                }
            }
        }
    }

    pub(crate) fn client_link_ready(&mut self, osd: i32, id: u64) {
        if let Some(l) = self.pg.calls.links.get_mut(&osd)
            && l.link == id
        {
            l.ready = true;
            self.link_flush(osd);
        }
    }

    /// The link closed: whatever was on it is asked for again (new link, current map).
    pub(crate) fn client_link_gone(&mut self, osd: i32, id: u64) {
        if self.pg.calls.links.get(&osd).is_some_and(|l| l.link == id) {
            self.link_drop(osd, false);
        }
    }

    /// Forget the client link to `osd` (closing it when `close`): whatever was on it is asked for again (stale origins
    /// ignore the answer).
    fn link_drop(&mut self, osd: i32, close: bool) {
        let Some(l) = self.pg.calls.links.remove(&osd) else {
            return;
        };
        if close {
            self.close_link(l.link);
        }
        for t in l.out.into_keys() {
            self.call_answer(t, Err(errno::EAGAIN));
        }
    }

    /// A message on the client link to `osd`: an answer, or a backoff.
    pub(crate) fn client_link_message(
        &mut self,
        id: u64,
        osd: i32,
        tid: u64,
        ty: u16,
        version: u16,
        segs: &messages::Segments,
    ) {
        if let Some(r) = crate::dedupsrc::src_reply(ty, version, segs) {
            return self.client_link_answer(osd, tid, CallRep::Src(r));
        }
        match opwire::decode_client(ty, version, segs) {
            Ok(ClientMsg::OpReply(r)) => {
                self.client_link_answer(osd, tid, CallRep::Op(Box::new(r)))
            }
            Ok(ClientMsg::Backoff(b)) if b.op == opwire::consts::backoff::BLOCK => {
                // the PG cannot serve right now: acknowledge and hold its calls until the UNBLOCK (the peer drops
                // every op of this session inside the backoff, a re-send would be lost; classic objecter semantics)
                let ack = MOSDBackoff {
                    op: opwire::consts::backoff::ACK_BLOCK,
                    ..b.clone()
                };
                if let Ok((ty, v, c, segs)) = ClientMsg::Backoff(ack).encode(self.link_features(id))
                {
                    self.send_raw(id, 0, 0, (ty, v, c), segs);
                }
                if let Some(l) = self.pg.calls.links.get_mut(&osd)
                    && l.link == id
                {
                    l.used = self.now;
                    if !l.blocked.contains(&(b.pgid, b.id)) {
                        l.blocked.push((b.pgid, b.id));
                    }
                    // what is on the wire for that PG was dropped over there: send it again after the UNBLOCK
                    let held: Vec<u64> = l
                        .out
                        .iter()
                        .filter(|(_, o)| o.pgid() == Some(b.pgid))
                        .map(|(t, _)| *t)
                        .collect();
                    l.unsent.extend(held);
                }
            }
            Ok(ClientMsg::Backoff(b)) if b.op == opwire::consts::backoff::UNBLOCK => {
                if let Some(l) = self.pg.calls.links.get_mut(&osd)
                    && l.link == id
                {
                    l.used = self.now;
                    l.blocked.retain(|x| *x != (b.pgid, b.id));
                }
                self.link_flush(osd);
            }
            Ok(_) => {}
            Err(e) => self.log(format!("client link {id}: bad message type {ty}: {e}")),
        }
    }

    /// The answer of call `tid` on the client link to `osd` (an unknown tid: an answer to a call given up).
    pub(crate) fn client_link_answer(&mut self, osd: i32, tid: u64, r: CallRep) {
        let known = self.pg.calls.links.get_mut(&osd).is_some_and(|l| {
            l.unsent.remove(&tid);
            l.used = self.now;
            l.out.remove(&tid).is_some()
        });
        if known {
            self.call_answer(tid, Ok(r));
        }
    }
}

/// The stall warning of a call ([`Osd::call_expire`]): what it asks (an op's target PG and object, a source call's
/// kind and source), its tries and step, the OSD it went to last and its origin. The part up to the opening
/// parenthesis is what scripts and logs grep ([`PEND_MAX_AGE`]); everything the diagnosis needs follows inside it.
fn pend_timeout_line(p: &Pend) -> String {
    let what = match &p.msg {
        CallMsg::Op(op) => format!("pg {}, oid {}", op.pgid, opexec::engine::oid_show(&op.oid)),
        CallMsg::Src(c) => format!(
            "dedup {:?}, pool {} hash {:#x} recorded on osd.{}",
            c.kind, c.src.user_pool, c.src.rec.hash, c.src.osd
        ),
    };
    format!(
        "WARNING TIMEOUT osd client op exceeded {:.3}s ({what}, {} tries, step {}, last osd {:?}, origin {:?})",
        PEND_MAX_AGE.as_secs_f64(),
        p.tries,
        p.step_name(),
        p.target,
        p.origin
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use denc::types::PgT;

    /// An op call `due` (parked for another try) or waiting for its answer, to `src`.
    fn pend(src: SpgT, oid: &[u8], due: Option<Duration>) -> Pend {
        Pend {
            origin: Origin::Pg(SpgT {
                pgid: PgT::new(3, 1),
                ..Default::default()
            }),
            step: (1 << 62) | 4,
            msg: CallMsg::Op(Box::new(MOSDOp {
                pgid: src,
                oid: oid.to_vec(),
                ..Default::default()
            })),
            class: Class::Serving,
            slot: due.is_none(),
            spent: Duration::ZERO,
            since: Some(Duration::ZERO),
            due,
            tries: 3,
            target: Some(1),
            sent: true,
        }
    }

    fn source() -> SpgT {
        SpgT {
            pgid: PgT::new(2, 0xa),
            ..Default::default()
        }
    }

    #[test]
    fn call_pend_timeout_line_names_step_and_source() {
        let line = pend_timeout_line(&pend(source(), b"rbd_data.abc", None));
        assert!(
            line.starts_with("WARNING TIMEOUT osd client op exceeded 150.000s (pg "),
            "{line}"
        );
        assert!(
            line.contains("(pg 2.a, oid rbd_data.abc, 3 tries, step waiting answer, last osd Some(1), origin Pg("),
            "{line}"
        );
    }

    #[test]
    fn call_pend_timeout_line_names_a_resend_and_cuts_a_long_oid() {
        let line = pend_timeout_line(&pend(
            source(),
            &[b'a'; 70],
            Some(Duration::from_millis(100)),
        ));
        assert!(line.contains(", step resend due, "), "{line}");
        // the oid is shown to 64 bytes, a cut one carries the marker
        assert!(
            line.contains(&format!("oid {}..., ", "a".repeat(64))),
            "{line}"
        );
    }

    #[test]
    fn the_gate_queues_calls_over_its_bound_and_admits_them_in_order() {
        use Class::{Bulk, Serving};
        let mut g = Gate::new(2, 2);
        assert!(g.admit(Bulk, 1) && g.admit(Bulk, 2));
        assert!(!g.admit(Bulk, 3) && !g.admit(Bulk, 4) && !g.admit(Bulk, 5));
        // a waiting call that is given up leaves the queue without taking a slot
        g.leave(Bulk, 4);
        // every free slot admits the oldest waiting call
        assert_eq!(g.free(Bulk), Some(3));
        assert_eq!(g.free(Bulk), Some(5));
        assert_eq!(g.free(Bulk), None);
        assert_eq!(g.free(Bulk), None);
        assert!(g.admit(Serving, 6) && g.admit(Serving, 7) && !g.admit(Serving, 8));
        assert_eq!((g.live, g.wait[0].len()), ([2, 0], 1));
    }

    #[test]
    fn bulk_calls_leave_reserved_slots_to_serving_calls_and_serving_waiters_go_first() {
        use Class::{Bulk, Serving};
        let mut g = Gate::new(4, 3);
        assert!(g.admit(Bulk, 1) && g.admit(Bulk, 2) && g.admit(Bulk, 3));
        // the bulk bound holds although a slot is free
        assert!(!g.admit(Bulk, 4));
        // the reserved slot serves at once
        assert!(g.admit(Serving, 10));
        assert!(!g.admit(Serving, 11) && !g.admit(Bulk, 5));
        // a bulk slot freed goes to the serving waiter first, then the bulk ones in order
        assert_eq!(g.free(Bulk), Some(11));
        assert_eq!(g.free(Serving), Some(4));
        assert_eq!(g.free(Bulk), Some(5));
    }
}
