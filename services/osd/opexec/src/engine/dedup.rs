// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! DEDUP on the master primary (adr 0774-dedup-linking "DEDUP on the master primary", doc/spec/dedup-linking.md 7).
//!
//! A DEDUP message holds its master object for its whole run (like copy-from's destination): later ops on it, a
//! resend of the same request and UNREF included, queue behind it and run once it answered; a resend then finds the
//! final master txn in the PG log (it carries the request's reqid and the encoded result). The run:
//! 1. Validation without state change ([`Env::dedup_master`], caps on the user pool, master name, feature bits).
//! 2. `DEDUP_READ` (internal op on the master): attrs and pending keys; RESOLVE every pending key.
//! 3. Filter the sources (bad entry / duplicate: refused; beyond the cap room: full).
//! 4. Master missing: PROBE all (the first with data), verify the data's digest (`ecsha256`: the EC fingerprint with the
//!    EC user pool's `(k, stripe_unit)`, stored as `dedup_ecp`), fetch from another valid source when needed; fewer than
//!    `min_refs` valid sources: no write (`single` / `stale`). Master present: no PROBE; an `ecsha256` master of
//!    another geometry refuses every source (-EINVAL).
//! 5. Master txn 1 (`DEDUP_APPLY`, + WRITEFULL of the data on creation): resolve outcomes, new pending keys.
//! 6. CONVERT every new key's source, then master txn 2: linked keys active, stale ones removed (`count == 0` removes
//!    the master). 7. No answer: the key stays pending, the source reports `pending`.
//!
//! The internal ops run through the engine's own op path from the pseudo connection [`DEDUP_CONN`] (gate, non-blocking
//! store reads, replicated writes); their replies are diverted when pushed and taken by [`Engine::dedup_poll`] (runs
//! indexed by tid / step). Source calls go out as [`Out::SrcCall`] and come back through [`Engine::on_src_reply`].

use super::copy::{BUDGET_RETRY, Hold};
use super::*;
use crate::caps::Peer;
use crate::master::{ApplyIn, MasterView};
use opwire::dedup_link::{
    self as dl, DEDUP_FULL, DEDUP_LINKED, DEDUP_PENDING, DEDUP_REFUSED, DEDUP_SINGLE, DEDUP_STALE,
    DedupReq, DedupResult, KeyVal, PendingSource, SourceResult,
};
use std::collections::BTreeSet;

/// Pseudo connection of the internal ops of DEDUP runs (never replied to outside the engine).
pub const DEDUP_CONN: u64 = u64::MAX - 2;
pub use opwire::dedup_link::MAX_SOURCES;
/// Pending keys a master holds at most (the pending list attr); sources beyond the room answer `full`.
pub const MAX_PENDING: usize = 4096;
/// Bound the entire pre-creation PROBE stage, including busy rounds and budget waits.
/// Matches the source-call facility's 150 second age limit, which individual busy replies bypass.
const PROBE_MAX_AGE: Mono = 150_000_000_000;

/// A source call of a master primary (an OSD-addressed message, doc/spec/dedup-linking.md 2, 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SrcKind {
    Probe {
        want_data: bool,
    },
    Convert {
        tier_pool: i64,
        incarnation: u64,
        link_id: u64,
        master_size: u64,
    },
    /// To the current acting primary of the source object's PG (user pool + raw hash), not the recording OSD.
    Resolve {
        tier_pool: i64,
        incarnation: u64,
        link_id: u64,
    },
}

/// Target and record of a source call: `src.osd` = the recording OSD (PROBE / CONVERT target).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrcCall {
    /// Creation epoch; the facility stamps CONVERT at first send, then preserves its interval fence.
    pub epoch: u32,
    pub src: PendingSource,
    pub kind: SrcKind,
}

/// Answer of a source call: `r` (0, -ESTALE, PROBE -EFBIG / -EBUSY; RESOLVE -EAGAIN is retried by the OSD), the object size and, for a PROBE
/// with data, the data pieces (by reference).
#[derive(Debug, Clone, Default)]
pub struct SrcReply {
    pub r: i32,
    pub size: u64,
    pub data: Vec<bytes::Bytes>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Phase {
    #[default]
    Read,
    Resolve,
    Probe,
    Fetch,
    Txn1,
    Convert,
    Txn2,
}

#[derive(Debug, Clone, Copy)]
enum Call {
    Resolve(u64),
    Probe(usize),
    Convert(usize, u64),
}

/// PROBE state of a candidate source: `size` = valid (answered 0) with that object size; `tried` = asked for the data.
#[derive(Debug, Default, Clone, Copy)]
struct Probe {
    size: Option<u64>,
    tried: bool,
}

/// One DEDUP in progress.
pub(super) struct DedupRun {
    req: ClientReq,
    head: Hobject,
    /// The run holds its master against later writes; the pending resolver's run (no sources, `osd.N`) does not: it only
    /// resolves pending keys and applies the outcome leniently, so a source that does not answer never blocks the
    /// master.
    hold: bool,
    inp: DedupReq,
    link_max: u64,
    /// Valid sources a new master needs (`DedupMaster::min_refs`).
    min_refs: u32,
    /// `(k, stripe_unit)` of an EC user pool (`DedupMaster::ec_src`): the geometry of `ecsha256` digests.
    ec_src: Option<(u32, u32)>,
    /// The internal op in flight: its tid on [`DEDUP_CONN`], the key of its [`Engine::dedup_steps`] entry (removed with
    /// the run).
    op_tid: u64,
    /// Retry time while waiting for PROBE memory or a busy source.
    pub(super) wake: Mono,
    /// Covers the data reply and its master creation txn until commit; Drop covers every run exit.
    budget: Option<Hold>,
    probe_deadline: Option<Mono>,
    s: Steps,
}

/// Progress of a DEDUP run.
#[derive(Default)]
struct Steps {
    phase: Phase,
    view: MasterView,
    res: Vec<Option<SourceResult>>,
    calls: BTreeMap<u64, Call>,
    /// Keys the next master txn activates / removes: the pending keys resolved linked / stale (step 2) for txn 1, the
    /// CONVERT answers (step 6) for txn 2.
    activate: Vec<u64>,
    rm: Vec<u64>,
    /// Sources taking part after the filter, in request order.
    cand: Vec<usize>,
    /// PROBE state by source (request order).
    probes: BTreeMap<usize, Probe>,
    data: Option<Vec<bytes::Bytes>>,
    /// Keys added by txn 1: `(link id, source)`.
    keys: Vec<(u64, usize)>,
    inc: u64,
    master_size: u64,
}

impl Steps {
    /// Valid PROBE answers in request order.
    fn valid(&self) -> impl Iterator<Item = usize> + '_ {
        self.probes
            .iter()
            .filter(|(_, p)| p.size.is_some())
            .map(|(i, _)| *i)
    }
}

fn sr(result: u8, reason: i32) -> Option<SourceResult> {
    Some(SourceResult { result, reason })
}

impl Engine {
    /// A DEDUP message on its master (execute_req, after dup detection: a resend of a finished DEDUP never gets here).
    pub(super) fn dedup_start<E: Env>(&mut self, env: &mut E, req: ClientReq, head: Hobject) {
        let inp = match self.dedup_validate(env, &req) {
            Ok(i) => i,
            Err(e) => {
                self.c.errors += 1;
                return self.reply_plain(env, &req, -e);
            }
        };
        let id = self.call_step(client::CallKind::Dedup);
        let n = inp.req.sources.len();
        let hold = !inp.resolve_only;
        if hold {
            self.objs.entry(head.clone()).or_default().dedup = true;
        }
        self.dedups.insert(
            id,
            DedupRun {
                req,
                head,
                hold,
                link_max: inp.link_max,
                min_refs: inp.min_refs,
                ec_src: inp.ec_src,
                inp: inp.req,
                op_tid: 0,
                wake: 0,
                budget: None,
                probe_deadline: None,
                s: Steps {
                    res: vec![None; n],
                    ..Steps::default()
                },
            },
        );
        self.dedup_op(
            env,
            id,
            vec![OsdOp::new(if hold {
                code::DEDUP_READ
            } else {
                code::DEDUP_PENDING
            })],
            None,
        );
    }

    /// Step 1 (no state change on refusal). Errors are positive errno.
    fn dedup_validate<E: Env>(&self, env: &E, req: &ClientReq) -> Result<Validated, i32> {
        let op = &req.op;
        let [o] = op.ops.as_slice() else {
            return Err(errno::EINVAL);
        };
        let inp: DedupReq = o.indata_as().map_err(|_| errno::EINVAL)?;
        if inp.sources.is_empty() && req.who.ty == EntityName::OSD {
            // the master primary's own pending resolver (doc/spec/dedup-linking.md 7): step 2 only, whatever the user
            // pool (each pending key names its own); linking must be on
            if let Err(e @ errno::EOPNOTSUPP) = env.dedup_master(inp.user_pool) {
                return Err(e);
            }
            let name = dl::master_name(inp.alg, &inp.digest).ok_or(errno::EINVAL)?;
            if op.oid != name || !op.oloc.nspace.is_empty() {
                return Err(errno::EINVAL);
            }
            return Ok(Validated {
                link_max: 0,
                min_refs: 0,
                ec_src: None,
                req: inp,
                resolve_only: true,
            });
        }
        let m = env.dedup_master(inp.user_pool)?;
        if let Some(c) = &req.caps
            && !c.is_allow_all()
        {
            // the sources may live in any namespace of the user pool: rw on every namespace and key of it
            if !c.allows_whole_pool(
                m.user_name,
                m.user_apps,
                Peer::from_addr(&req.peer_addr),
                true,
            ) {
                return Err(errno::EPERM);
            }
        }
        m.topology?;
        let name = dl::master_name(inp.alg, &inp.digest).ok_or(errno::EINVAL)?;
        // an EC fingerprint names content only together with the source pool's geometry
        if (inp.alg == denc::dedup::ECSHA256.code) != m.ec_src.is_some() {
            return Err(errno::EINVAL);
        }
        if op.oid != name
            || !op.oloc.nspace.is_empty()
            || !(op.oloc.key.is_empty() || op.oloc.key == op.oid)
            || inp.sources.len() > MAX_SOURCES
        {
            return Err(errno::EINVAL);
        }
        if !m.features {
            return Err(errno::EOPNOTSUPP);
        }
        Ok(Validated {
            link_max: m.link_max,
            min_refs: m.min_refs,
            ec_src: m.ec_src,
            req: inp,
            resolve_only: false,
        })
    }

    /// Run internal op `ops` of run `id` on its master; `apply` = a master txn (`result`: the final one).
    fn dedup_op<E: Env>(&mut self, env: &mut E, id: u64, ops: Vec<OsdOp>, reqid: Option<OsdReqId>) {
        let tid = self.call_step(client::CallKind::Dedup);
        let Some(r) = self.dedups.get_mut(&id) else {
            return;
        };
        r.op_tid = tid;
        self.dedup_steps.insert(tid, id);
        let write = ops.iter().any(|o| opwire::classify::modifies(o.op));
        let flags = mflag::ONDISK
            | if write { mflag::WRITE } else { mflag::READ }
            | (r.req.op.flags & (mflag::FULL_TRY | mflag::FULL_FORCE));
        let op = MOSDOp {
            mtime: r.req.op.mtime,
            // the final master txn carries the client's reqid (dup detection of a resend); the others a name no
            // client op carries
            reqid: reqid.unwrap_or(OsdReqId::osd(env.whoami(), DEDUP_CONN ^ tid, 0)),
            ..MOSDOp::single(
                r.req.op.pgid,
                r.req.op.hash,
                env.epoch(),
                flags,
                r.req.op.oid.clone(),
                r.req.op.oloc.clone(),
                ops,
            )
        };
        let req = ClientReq::internal(DEDUP_CONN, tid, EntityName::osd(env.whoami()), op);
        let head = r.head.clone();
        self.process(env, req, head);
    }

    /// Continue the runs whose internal ops answered or were dropped (every entry point ends in `copy_poll`, which
    /// calls this). The replies were diverted when pushed (`Engine::push_reply`): nothing to take costs one check.
    /// `true` = a run moved on.
    pub(super) fn dedup_poll<E: Env>(&mut self, env: &mut E) -> bool {
        if self.in_dedup_poll || self.dedup_in.is_empty() {
            return false;
        }
        let mut moved = false;
        self.in_dedup_poll = true;
        loop {
            let RunInbox { got, dropped } = std::mem::take(&mut self.dedup_in);
            if got.is_empty() && dropped.is_empty() {
                break;
            }
            if !moved {
                env.settle(); // the next internal ops read the store: a held-back local txn applies first
            }
            moved = true;
            // an internal op dropped by the engine (PG split before a reset): only its own run ends
            for tid in dropped {
                if let Some(id) = self.dedup_steps.remove(&tid) {
                    self.dedup_drop(env, id);
                }
            }
            for (tid, rep) in got {
                if let Some(id) = self.dedup_steps.remove(&tid) {
                    self.dedup_op_done(env, id, *rep);
                }
            }
        }
        self.in_dedup_poll = false;
        moved
    }

    fn dedup_op_done<E: Env>(&mut self, env: &mut E, id: u64, rep: MOSDOpReply) {
        let Some(r) = self.dedups.get_mut(&id) else {
            return;
        };
        r.op_tid = 0;
        let rv = rep.first_result();
        // a read of an object that does not exist answers -ENOENT (the engine's guard): no master
        let missing = r.s.phase == Phase::Read && rv == -errno::ENOENT;
        if rv < 0 && !missing {
            return self.dedup_fail(env, id, rv);
        }
        if r.s.phase == Phase::Txn1 {
            r.s.data = None;
            r.budget = None; // the creation txn committed: it no longer retains PROBE data
        }
        match r.s.phase {
            Phase::Read => {
                let v = if missing {
                    MasterView::default()
                } else {
                    match rep
                        .ops
                        .first()
                        .and_then(|o| denc::from_slice::<MasterView>(&o.outdata).ok())
                    {
                        Some(v) => v,
                        None => return self.dedup_fail(env, id, -errno::EIO),
                    }
                };
                // an object of the master's name that is no master (written by a client)
                if v.exists && v.inc == 0 {
                    return self.dedup_fail(env, id, -errno::EEXIST);
                }
                let tier_pool = r.head.pool;
                let calls: Vec<(u64, PendingSource)> = v.pend.clone();
                let inc = v.inc;
                r.s.view = v;
                if calls.is_empty() {
                    return self.dedup_select(env, id);
                }
                r.s.phase = Phase::Resolve;
                for (link_id, src) in calls {
                    let step = self.call_step(client::CallKind::Dedup);
                    self.dedup_track(id, step, Call::Resolve(link_id));
                    self.src_call(
                        env.epoch(),
                        step,
                        src,
                        SrcKind::Resolve {
                            tier_pool,
                            incarnation: inc,
                            link_id,
                        },
                    );
                }
            }
            Phase::Txn1 => {
                // A successful APPLY must return the durable master's nonzero incarnation.
                let Some(inc) = rep
                    .ops
                    .first()
                    .and_then(|o| o.outdata.get(..8))
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                    .filter(|inc| *inc != 0)
                else {
                    return self.dedup_fail(env, id, -errno::EIO);
                };
                r.s.inc = inc;
                if r.s.keys.is_empty() {
                    return self.dedup_reply(env, id, Some(&rep));
                }
                r.s.phase = Phase::Convert;
                let (tier_pool, inc, size) = (r.head.pool, r.s.inc, r.s.master_size);
                let keys = r.s.keys.clone();
                for (link_id, i) in keys {
                    let step = self.call_step(client::CallKind::Dedup);
                    let src = self.dedup_source(id, i);
                    self.dedup_track(id, step, Call::Convert(i, link_id));
                    self.src_call(
                        env.epoch(),
                        step,
                        src,
                        SrcKind::Convert {
                            tier_pool,
                            incarnation: inc,
                            link_id,
                            master_size: size,
                        },
                    );
                }
            }
            Phase::Txn2 => self.dedup_reply(env, id, Some(&rep)),
            _ => {}
        }
    }

    /// The pending source of request source `i` of run `id`.
    fn dedup_source(&self, id: u64, i: usize) -> PendingSource {
        let r = &self.dedups[&id];
        let s = &r.inp.sources[i];
        PendingSource {
            user_pool: r.inp.user_pool,
            osd: s.osd,
            rec: dl::RecordRef {
                pool: r.inp.user_pool,
                alg: r.inp.alg,
                digest: r.inp.digest.clone(),
                incarnation: s.incarnation,
                onode_id: s.onode_id,
                hash: s.hash,
            },
        }
    }

    /// Source call `step` of run `id` is in flight.
    fn dedup_track(&mut self, id: u64, step: u64, call: Call) {
        if let Some(r) = self.dedups.get_mut(&id) {
            r.s.calls.insert(step, call);
            self.dedup_steps.insert(step, id);
        }
    }

    /// Take run `id` out, with its step index entries.
    fn dedup_take(&mut self, id: u64) -> Option<DedupRun> {
        let r = self.dedups.remove(&id)?;
        self.dedup_steps.remove(&r.op_tid);
        for step in r.s.calls.keys() {
            self.dedup_steps.remove(step);
            // a source call still out (the run failed meanwhile): nobody waits for its answer
            self.out.push(Out::CallCancel {
                origin: self.spg,
                step: *step,
            });
        }
        Some(r)
    }

    fn src_call(&mut self, epoch: u32, step: u64, src: PendingSource, kind: SrcKind) {
        self.out.push(Out::SrcCall {
            origin: self.spg,
            step,
            call: Box::new(SrcCall { epoch, src, kind }),
        });
    }

    /// Answer of source call `step` (or an errno when it could not be delivered / timed out).
    pub(super) fn dedup_src_done<E: Env>(
        &mut self,
        env: &mut E,
        step: u64,
        rep: Result<SrcReply, i32>,
    ) {
        let Some(id) = self.dedup_steps.remove(&step) else {
            return; // a run that ended (reset, failure)
        };
        let Some(r) = self.dedups.get(&id) else {
            return;
        };
        if !r.s.calls.contains_key(&step) {
            return;
        }
        if self.dedup_probe_expired(env, id, env.mono()) {
            return;
        }
        // the content hash of the master's name: SHA-256, or the EC fingerprint with the source pool's geometry
        let digest_ok =
            |data: &[bytes::Bytes], alg: u8, ecp: Option<(u32, u32)>, size: u64, digest: &[u8]| {
                let Some(mut h) = peering::ecfp::MasterHash::new(alg, ecp, size) else {
                    return false;
                };
                for d in data {
                    h.update(d);
                }
                h.finish()[..] == *digest
            };
        let r = self.dedups.get_mut(&id).unwrap();
        let call = r.s.calls.remove(&step).unwrap();
        // no answer (age limit, undeliverable) and every errno but the documented ones: not valid / not known
        let (rv, size, data) = match rep {
            Ok(x) => (x.r, x.size, x.data),
            Err(e) => (-e.abs(), 0, Vec::new()),
        };
        if matches!(call, Call::Probe(_)) && rv == -errno::EBUSY {
            // A source held by a copy / promotion cannot wait for our budget reservation.
            // Abandon the whole round, including any results/data already received, and admit
            // it again after the budget retry delay. Late replies belong to the canceled round.
            for step in std::mem::take(&mut r.s.calls).into_keys() {
                self.dedup_steps.remove(&step);
                self.out.push(Out::CallCancel {
                    origin: self.spg,
                    step,
                });
            }
            r.s.probes.clear();
            r.s.data = None;
            for i in &r.s.cand {
                r.s.res[*i] = None;
            }
            r.budget = None;
            r.s.phase = Phase::Probe;
            r.wake = env.mono() + BUDGET_RETRY;
            return;
        }
        match call {
            Call::Resolve(link) => match rv {
                0 => r.s.activate.push(link),
                x if x == -errno::ESTALE => r.s.rm.push(link),
                _ => {} // stays pending
            },
            Call::Probe(i) => {
                let p = r.s.probes.entry(i).or_default();
                if rv == -errno::EFBIG
                    || rv == 0
                        && (size > opwire::dedup_link::DEDUP_MAX_OBJECT
                            || data.iter().map(|d| d.len() as u64).sum::<u64>()
                                > opwire::dedup_link::DEDUP_MAX_OBJECT)
                {
                    p.size = None;
                    r.s.res[i] = sr(DEDUP_REFUSED, -errno::EFBIG);
                } else if rv == 0 {
                    p.size = Some(size);
                    if p.tried && r.s.data.is_none() {
                        let len: u64 = data.iter().map(|d| d.len() as u64).sum();
                        if len == size && digest_ok(&data, r.inp.alg, r.ec_src, size, &r.inp.digest)
                        {
                            r.s.data = Some(data);
                        } else {
                            // the data does not hash to the digest: this source never links
                            r.s.res[i] = sr(DEDUP_REFUSED, -errno::EBADMSG);
                            p.size = None;
                        }
                    }
                } else {
                    p.size = None;
                    r.s.res[i] = sr(DEDUP_STALE, 0);
                }
            }
            Call::Convert(i, link) => match rv {
                0 => {
                    self.c.dedup_sources_linked += 1;
                    r.s.activate.push(link);
                    r.s.res[i] = sr(DEDUP_LINKED, 0);
                }
                x if x == -errno::ESTALE => {
                    r.s.rm.push(link);
                    r.s.res[i] = sr(DEDUP_STALE, 0);
                }
                _ => r.s.res[i] = sr(DEDUP_PENDING, 0),
            },
        }
        if !r.s.calls.is_empty() {
            return;
        }
        match r.s.phase {
            Phase::Resolve => self.dedup_select(env, id),
            Phase::Probe | Phase::Fetch => self.dedup_probed(env, id),
            Phase::Convert => {
                let r = self.dedups.get_mut(&id).unwrap();
                r.s.phase = Phase::Txn2;
                let a = ApplyIn {
                    expect_inc: r.s.inc,
                    create: false,
                    add: Vec::new(),
                    activate: std::mem::take(&mut r.s.activate),
                    rm: std::mem::take(&mut r.s.rm),
                    next: r
                        .s
                        .view
                        .next
                        .max(r.s.keys.iter().map(|k| k.0 + 1).max().unwrap_or(0)),
                    result: Vec::new(),
                    ecp: None,
                };
                self.dedup_apply(env, id, a, None);
            }
            _ => {}
        }
    }

    /// Steps 3-4 after the pending keys were resolved.
    fn dedup_select<E: Env>(&mut self, env: &mut E, id: u64) {
        let r = self.dedups.get_mut(&id).unwrap();
        let pend_left: Vec<&PendingSource> =
            r.s.view
                .pend
                .iter()
                .filter(|(k, _)| !r.s.activate.contains(k) && !r.s.rm.contains(k))
                .map(|(_, s)| s)
                .collect();
        let count1 = r.s.view.count.saturating_sub(r.s.rm.len() as u64);
        let mut seen: BTreeSet<(i32, u32, u64, u64)> = pend_left
            .iter()
            .filter(|s| s.user_pool == r.inp.user_pool && s.rec.alg == r.inp.alg)
            .map(|s| (s.osd, s.rec.hash, s.rec.onode_id, s.rec.incarnation))
            .collect();
        let pend_n = pend_left.len();
        let mut room = if r.link_max == 0 {
            u64::MAX
        } else {
            r.link_max.saturating_sub(count1)
        }
        .min(MAX_PENDING.saturating_sub(pend_n) as u64);
        // an existing `ecsha256` master takes only sources of its own geometry
        let master = r.s.view.inc != 0 && count1 > 0;
        let geometry_ok =
            !master || r.inp.alg != denc::dedup::ECSHA256.code || r.s.view.ecp == r.ec_src;
        for (i, s) in r.inp.sources.iter().enumerate() {
            if s.osd < 0 || !geometry_ok {
                r.s.res[i] = sr(DEDUP_REFUSED, -errno::EINVAL);
            } else if !seen.insert((s.osd, s.hash, s.onode_id, s.incarnation)) {
                r.s.res[i] = sr(DEDUP_REFUSED, -errno::EEXIST);
            } else if room == 0 {
                r.s.res[i] = sr(DEDUP_FULL, 0);
            } else {
                room -= 1;
                r.s.cand.push(i);
            }
        }
        if r.s.cand.is_empty() {
            return self.dedup_txn1(env, id);
        }
        if master {
            // master present: no PROBE, every candidate gets a key
            let next = r.s.view.next.max(1);
            r.s.keys =
                r.s.cand
                    .iter()
                    .enumerate()
                    .map(|(j, i)| (next + j as u64, *i))
                    .collect();
            r.s.master_size = r.s.view.size;
            return self.dedup_txn1(env, id);
        }
        // master missing: PROBE every candidate, only the first carries want_data.
        r.s.phase = Phase::Probe;
        r.probe_deadline = Some(env.mono().saturating_add(PROBE_MAX_AGE));
        self.dedup_probe_start(env, id);
    }

    fn dedup_probe_start<E: Env>(&mut self, env: &mut E, id: u64) {
        let r = self.dedups.get_mut(&id).unwrap();
        let cand = r.s.cand.clone();
        let want = cand.len() >= r.min_refs as usize;
        if want {
            // The first PROBE learns the size and carries data in the same reply. Reserve its maximum
            // possible payload before sending, so even simultaneous replies stay within the shared budget.
            let Some(hold) = Hold::sized(&self.copy_budget, dl::DEDUP_MAX_OBJECT) else {
                r.wake = env.mono() + BUDGET_RETRY;
                return;
            };
            r.budget = Some(hold);
            r.s.probes.entry(cand[0]).or_default().tried = true;
        }
        r.wake = 0;
        for (j, i) in cand.into_iter().enumerate() {
            let step = self.call_step(client::CallKind::Dedup);
            let src = self.dedup_source(id, i);
            self.dedup_track(id, step, Call::Probe(i));
            self.src_call(
                env.epoch(),
                step,
                src,
                SrcKind::Probe {
                    want_data: want && j == 0,
                },
            );
        }
    }

    /// Earliest PROBE wake, including the deadline while a source call is in flight.
    pub(super) fn dedup_deadline(r: &DedupRun) -> Option<Mono> {
        r.probe_deadline
            .into_iter()
            .chain((r.wake != 0).then_some(r.wake))
            .min()
    }

    fn dedup_probe_expired<E: Env>(&mut self, env: &mut E, id: u64, now: Mono) -> bool {
        let Some(r) = self.dedups.get(&id) else {
            return false;
        };
        if !r.probe_deadline.is_some_and(|d| now >= d) {
            return false;
        }
        env.link_warn(format!(
            "DEDUP PROBE deadline exhausted (150s): pg={} master={} conn={} tid={}; returning -EAGAIN",
            self.spg, copy::oid_show(&r.head.oid), r.req.conn, r.req.tid
        ));
        self.dedup_fail(env, id, -errno::EAGAIN);
        true
    }

    /// Timer retries budget waiters in run order; no source data is requested before admission.
    pub(super) fn dedup_retry_wait<E: Env>(&mut self, env: &mut E, now: Mono) {
        let ids: Vec<u64> = self
            .dedups
            .iter()
            .filter(|(_, r)| Self::dedup_deadline(r).is_some_and(|d| d <= now))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if !self.dedup_probe_expired(env, id, now) {
                self.dedup_probe_start(env, id);
            }
        }
    }

    /// PROBE round done: fetch the data from the next valid source, or decide.
    fn dedup_probed<E: Env>(&mut self, env: &mut E, id: u64) {
        let r = self.dedups.get_mut(&id).unwrap();
        let fetch = if r.s.valid().count() >= r.min_refs as usize && r.s.data.is_none() {
            r.s.valid().find(|i| !r.s.probes[i].tried)
        } else {
            None
        };
        if let Some(i) = fetch {
            r.s.phase = Phase::Fetch;
            r.s.probes.entry(i).or_default().tried = true;
            let step = self.call_step(client::CallKind::Dedup);
            let src = self.dedup_source(id, i);
            self.dedup_track(id, step, Call::Probe(i));
            return self.src_call(env.epoch(), step, src, SrcKind::Probe { want_data: true });
        }
        let r = self.dedups.get_mut(&id).unwrap();
        let data_len =
            r.s.data
                .as_ref()
                .map(|d| d.iter().map(|b| b.len() as u64).sum::<u64>());
        // valid sources of another size can not hold this content: CONVERT would refuse them anyway
        if let Some(len) = data_len {
            for (i, p) in r.s.probes.iter_mut() {
                if p.size.is_some_and(|z| z != len) {
                    r.s.res[*i] = sr(DEDUP_STALE, 0);
                    p.size = None;
                }
            }
        }
        let valid: Vec<usize> = r.s.valid().collect();
        if valid.len() < r.min_refs as usize || data_len.is_none() {
            // no master (fewer valid sources than `min_refs`, or no data): the valid sources are single, the rest stale
            for i in r.s.cand.clone() {
                if r.s.res[i].is_none() {
                    r.s.res[i] = if valid.contains(&i) {
                        sr(DEDUP_SINGLE, 0)
                    } else {
                        sr(DEDUP_STALE, 0)
                    };
                }
            }
            r.s.data = None;
            r.budget = None;
            return self.dedup_txn1(env, id);
        }
        r.s.keys = valid
            .into_iter()
            .enumerate()
            .map(|(j, i)| (1 + j as u64, i))
            .collect();
        r.s.master_size = data_len.unwrap_or(0);
        self.dedup_txn1(env, id)
    }

    /// Master txn 1: resolve outcomes, creation (with data), new pending keys. Final when it adds no key; nothing to
    /// write at all: answer.
    fn dedup_txn1<E: Env>(&mut self, env: &mut E, id: u64) {
        let r = self.dedups.get_mut(&id).unwrap();
        r.probe_deadline = None;
        let create = r.s.data.is_some() && !r.s.keys.is_empty();
        if r.s.keys.is_empty() && r.s.activate.is_empty() && r.s.rm.is_empty() {
            return self.dedup_reply(env, id, None);
        }
        r.s.phase = Phase::Txn1;
        let add: Vec<(u64, KeyVal)> =
            r.s.keys
                .clone()
                .into_iter()
                .map(|(k, i)| (k, KeyVal::Pending(self.dedup_source(id, i))))
                .collect();
        let r = self.dedups.get_mut(&id).unwrap();
        let next = r.s.keys.last().map_or(r.s.view.next, |k| k.0 + 1);
        if create {
            r.s.activate.clear();
            r.s.rm.clear();
        }
        let a = ApplyIn {
            expect_inc: r.s.view.inc,
            create,
            add,
            // a re-created master drops the old one's keys with it; txn 2 collects the CONVERT answers in their place
            activate: std::mem::take(&mut r.s.activate),
            rm: std::mem::take(&mut r.s.rm),
            next,
            result: Vec::new(),
            ecp: if create {
                r.ec_src.filter(|_| r.inp.alg == denc::dedup::ECSHA256.code)
            } else {
                None
            },
        };
        let data = if create { r.s.data.take() } else { None };
        let fin = r.s.keys.is_empty();
        self.dedup_apply_with(env, id, a, data, fin);
    }

    fn dedup_apply<E: Env>(
        &mut self,
        env: &mut E,
        id: u64,
        a: ApplyIn,
        data: Option<Vec<bytes::Bytes>>,
    ) {
        self.dedup_apply_with(env, id, a, data, true);
    }

    /// Submit one master txn; the final one carries the request's reqid and result.
    fn dedup_apply_with<E: Env>(
        &mut self,
        env: &mut E,
        id: u64,
        mut a: ApplyIn,
        data: Option<Vec<bytes::Bytes>>,
        fin: bool,
    ) {
        let Some(r) = self.dedups.get(&id) else {
            return;
        };
        let reqid = fin.then(|| r.req.op.effective_reqid(r.req.who, r.req.tid));
        if fin {
            a.result = denc::to_vec(&Self::dedup_result(r)).unwrap_or_default();
        }
        let mut ops = vec![{
            let mut o = OsdOp::new(code::DEDUP_APPLY);
            o.indata = denc::to_vec(&a).unwrap_or_default().into();
            o
        }];
        if let Some(d) = data {
            // one received piece goes through by reference; several (a local source read) are joined once
            let b = if d.len() == 1 {
                d.into_iter().next().unwrap_or_default()
            } else {
                d.concat().into()
            };
            ops.push(OsdOp::writefull_bytes(b));
        }
        self.dedup_op(env, id, ops, reqid);
    }

    fn dedup_result(r: &DedupRun) -> DedupResult {
        DedupResult {
            results: r
                .s
                .res
                .iter()
                .map(|x| {
                    x.clone().unwrap_or(SourceResult {
                        result: DEDUP_STALE,
                        reason: 0,
                    })
                })
                .collect(),
        }
    }

    /// The run ends with its result; `fin` = the reply of its final master txn (versions).
    fn dedup_reply<E: Env>(&mut self, env: &mut E, id: u64, fin: Option<&MOSDOpReply>) {
        let Some(r) = self.dedup_take(id) else {
            return;
        };
        let mut rep = MOSDOpReply::for_request(&r.req.op, env.epoch());
        rep.result = 0;
        if let Some(f) = fin {
            rep.set_versions(f.replay_version, f.user_version);
        }
        if let Some(o) = rep.ops.first_mut() {
            o.rval = 0;
            o.outdata = denc::to_vec(&Self::dedup_result(&r))
                .unwrap_or_default()
                .into();
        }
        self.push_reply(&r.req, Box::new(rep));
        self.dedup_release(env, &r);
    }

    /// The run failed (an internal op error): plain error; pending keys it wrote are resolved by the next DEDUP.
    fn dedup_fail<E: Env>(&mut self, env: &mut E, id: u64, err: i32) {
        let Some(mut r) = self.dedup_take(id) else {
            return;
        };
        self.c.errors += 1;
        self.reply_plain(env, &r.req, err);
        r.budget = None;
        self.dedup_release(env, &r);
    }

    /// Run `id`'s internal op was dropped (PG split): the run ends and its request is dropped without a reply, like a
    /// client op of the old interval (the client resends after the map change). A final txn that committed answered
    /// already; keys an earlier txn wrote are pending and resolved by the resend or the pending resolver.
    fn dedup_drop<E: Env>(&mut self, env: &mut E, id: u64) {
        let Some(r) = self.dedup_take(id) else {
            return;
        };
        self.c.stale += 1;
        self.note_dropped_reason(&r.req, DropReason::Stale);
        self.dedup_release(env, &r);
    }

    fn dedup_release<E: Env>(&mut self, env: &mut E, r: &DedupRun) {
        if !r.hold {
            return;
        }
        if let Some(e) = self.objs.get_mut(&r.head) {
            e.dedup = false;
        }
        self.drain_obj(env, &r.head, false);
    }

    /// Requests held by DEDUP runs (reset: re-run from the start; teardown: dropped).
    pub(super) fn dedup_reqs(&mut self) -> Vec<ClientReq> {
        self.dedup_in = RunInbox::default();
        self.dedup_steps.clear();
        std::mem::take(&mut self.dedups)
            .into_values()
            .map(|r| r.req)
            .collect()
    }

    pub(super) fn dedup_held(&self) -> impl Iterator<Item = &ClientReq> {
        self.dedups.values().map(|r| &r.req)
    }
}

/// Step-1 outcome.
struct Validated {
    link_max: u64,
    min_refs: u32,
    ec_src: Option<(u32, u32)>,
    req: DedupReq,
    /// The pending resolver's request: step 2 only, without holding the master.
    resolve_only: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pseudo_conns_differ() {
        assert_ne!(DEDUP_CONN, COPY_CONN);
        assert_ne!(DEDUP_CONN, INTERNAL_CONN);
        assert!(!crate::link::is_link_call(DEDUP_CONN));
        assert_eq!(Origin::of(DEDUP_CONN), Origin::DedupRun);
        assert_eq!(Origin::of(COPY_CONN), Origin::Copy);
        assert_eq!(Origin::of(LINK_CONN), Origin::LinkRun);
        assert_eq!(Origin::of(crate::link::LINK_CALL | 7), Origin::LinkCall);
        assert_eq!(Origin::of(INTERNAL_CONN), Origin::Client);
        assert_eq!(Origin::of(7), Origin::Client);
    }
}

#[cfg(test)]
mod apply_reply_tests;
