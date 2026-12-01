// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! PG split and merge on the NVMe store (adr 0029, spec split-merge.md 5, 7).
//!
//! Objects keep their onode; a split or merge only re-keys them to the other collection (`MoveRename`, no data
//! copy) when both collections live on the same engine shard, and copies them (data, xattrs, omap) when the
//! shards differ (`(pool + seed) mod S` puts a child on another shard than its parent for small pg_nums).
//!
//! A split or merge is queued store work (adr 0756 step 4): `queue_txn` turns it into a [`Job`] and answers `Pending`;
//! the store polls drive it one step at a time (`drive_jobs`), every step at most one queued txn, the next step only
//! after its ack, every read non-blocking (a refused read runs again at the next poll). The PGs of a job take no other
//! txn until it is done (they wait in `deferred`, in order); its token is reported once, when the last step is durable.
//!
//! Crash safety without one giant transaction: every step is idempotent and the order makes the durable
//! prefix always redoable from the unchanged parent state (map epoch E-1):
//! 1. children: create the collection, move/copy objects in batches (each batch is one atomic txn);
//! 2. children: write the complete PG state (`_info` ... ) in one txn: from here the child EXISTS;
//! 3. parent: ONE txn with the rewritten log/missing/info/epoch, the new collection bits and (cross-shard only) a
//!    `_splitout` marker naming the children whose objects the parent still holds a copy of;
//! 4. cross-shard: delete the parent's copies (batches), clear the marker. Resumed at mount by
//!    [`StoreAdapter::recover_structural`].
//!
//! A step is queued only once the previous one is durable, so the durable prefix follows this order across shards. A
//! crash before step 3 leaves the parent at E-1: the PG machinery re-advances and repeats the split; a child that
//! exists already keeps its own state, objects already moved are simply not found in the parent again. Merge is the
//! mirror image: move/copy the sources' objects into the target, commit the target's state in one txn, then the
//! sources' `_remove` markers (their deletion is paced and resumed at mount). Collections without PG state that are
//! left over (crash during step 1, parent gone) are removed by [`StoreAdapter::gc_orphans`].

use crate::snapmap::MapAt;
use crate::{StoreAdapter, key_after, meta, orphan_write, pg_coll, pgmeta};
use denc::types::{CollT, Ghobject, PgT, SpgT};
use peering::store::{PersistedPg, SplitChild, StoreOp, StoreTxn};
use std::time::{Duration, Instant};
use store::dev::{BlockDev, Clock};
use store::obj::txn::Bytes as TxnBytes;
use store::obj::{OTxn, ObjError, TOp};

/// Objects moved per transaction.
pub const MOVE_BATCH: usize = 256;
/// Objects listed per scan step.
const LIST_PAGE: usize = 512;
/// Bytes copied per transaction when an object has to cross shards.
const COPY_CHUNK: u64 = 4 << 20;
const COPY_OMAP_BATCH: usize = 1024;
/// pgmeta omap key: children (seed, bits) whose objects the parent still has to drop.
pub const SPLITOUT_KEY: &[u8] = b"_splitout";

/// `StoreOp`s that recreate a PG from its persisted state (child of a split).
pub fn state_ops(p: &PersistedPg) -> Vec<StoreOp> {
    let mut v = vec![
        StoreOp::CreatePg,
        StoreOp::LogReplace(Box::new(p.log.clone())),
        StoreOp::MissingClear {
            may_include_deletes: p.missing.may_include_deletes,
        },
    ];
    if !p.missing.missing.is_empty() {
        v.push(StoreOp::Missing(
            p.missing
                .missing
                .iter()
                .map(|(h, it)| (h.clone(), Some(it.clone())))
                .collect(),
        ));
    }
    v.push(StoreOp::PutInfo(Box::new(p.info.clone())));
    v.push(StoreOp::PutPastIntervals(Box::new(
        p.past_intervals.clone(),
    )));
    v.push(StoreOp::PutEpoch(p.epoch));
    v
}

/// Block size for hole detection while copying.
const HOLE_BLOCK: usize = 4096;
static ZEROS: [u8; HOLE_BLOCK] = [0; HOLE_BLOCK];

/// Maximal runs of blocks of `data` (logical offset `base`) that are not all zero.
pub(crate) fn nonzero_runs(data: &[u8], base: u64) -> Vec<(u64, &[u8])> {
    let mut runs: Vec<(u64, &[u8])> = Vec::new();
    let mut start: Option<usize> = None;
    let mut i = 0;
    while i < data.len() {
        let end = (i + HOLE_BLOCK).min(data.len());
        // memcmp against zeros: vectorized, no byte loop
        let zero = data[i..end] == ZEROS[..end - i];
        match (zero, start) {
            (false, None) => start = Some(i),
            (true, Some(s)) => {
                runs.push((base + s as u64, &data[s..i]));
                start = None;
            }
            _ => {}
        }
        i = end;
    }
    if let Some(s) = start {
        runs.push((base + s as u64, &data[s..]));
    }
    runs
}

fn movable(g: &Ghobject) -> bool {
    !g.is_pgmeta() && !g.hobj.is_temp()
}

fn enc_marker(v: &[(u32, u32)]) -> Vec<u8> {
    v.iter()
        .flat_map(|(s, b)| s.to_le_bytes().into_iter().chain(b.to_le_bytes()))
        .collect()
}

fn dec_marker(b: &[u8]) -> Vec<(u32, u32)> {
    b.as_chunks::<8>()
        .0
        .iter()
        .map(|c| {
            (
                u32::from_le_bytes(c[..4].try_into().unwrap()),
                u32::from_le_bytes(c[4..].try_into().unwrap()),
            )
        })
        .collect()
}

/// A listing position: objects from `at` on, `at` itself skipped when `past` (handled already).
#[derive(Clone, Debug)]
struct Pos {
    at: Ghobject,
    past: bool,
}

impl Pos {
    fn start() -> Self {
        Pos {
            at: Ghobject::MIN(),
            past: false,
        }
    }
    fn after(g: Ghobject) -> Self {
        Pos { at: g, past: true }
    }
}

/// The part of a cross-shard object copy that comes next.
#[derive(Clone, Debug)]
enum CopyPart {
    /// Replaces any partial copy of an interrupted attempt: the object with its xattrs and omap header.
    Head,
    /// Omap keys from this key on.
    Omap(Vec<u8>),
    /// Data from this offset on.
    Data(u64),
}

/// Whose snap mapper keys a `Phase::Map` carries.
#[derive(Clone, Copy, Debug)]
enum MapSel {
    /// Split: the parent's keys of new child `i` (`Job::todo`).
    Child(usize),
    /// Merge: every key of source `i` (`Job::present`).
    Source(usize),
}

/// The next step of a [`Job`].
#[derive(Clone, Debug)]
enum Phase {
    /// The parent / target must exist (else the txn is an orphan write).
    Start,
    /// Split: create child `i`'s collection unless the child is complete (a redo keeps its state and objects).
    Kid(usize),
    /// Objects of the split parent (`None`) or of merge source `i` from `Pos` on go to their target.
    Scan(Option<usize>, Pos),
    /// Cross-shard copy of object `g` (`size` bytes) of the scan `src` into `to`.
    Copy {
        src: Option<usize>,
        g: Ghobject,
        to: CollT,
        size: u64,
        part: CopyPart,
    },
    /// Snap mapper keys follow their clones.
    Map(MapSel, MapAt),
    /// Split: the complete state of new child `i`; from here the child exists.
    State(usize),
    /// Merge: find the sources held here.
    Sources,
    /// The parent / target commit: the other ops, the collection bits, the `_splitout` marker.
    Commit,
    /// Cross-shard split after the commit: drop the parent's mapper keys and copies of the children, then the marker.
    DropMap(MapAt),
    DropScan(Pos),
    DropMarker,
    /// Merge: the `_remove` marker of source `i` (its deletion is booked when the marker is queued).
    Remove(usize),
    Done,
}

impl Phase {
    fn name(&self) -> &'static str {
        match self {
            Phase::Start => "start",
            Phase::Kid(_) => "create child",
            Phase::Scan(..) => "move objects",
            Phase::Copy { .. } => "copy object",
            Phase::Map(..) => "snap mapper",
            Phase::State(_) => "child state",
            Phase::Sources => "sources",
            Phase::Commit => "commit",
            Phase::DropMap(_) | Phase::DropScan(_) | Phase::DropMarker => "drop copies",
            Phase::Remove(_) => "remove sources",
            Phase::Done => "done",
        }
    }
}

/// A split or merge queued as store work (adr 0756 step 4, module doc), or the cleanup of a cross-shard split resumed
/// at mount.
pub(crate) struct Job {
    pub(crate) spg: SpgT,
    /// Caller token, reported once when the last step is durable (`None`: a mount recovery).
    token: Option<u64>,
    /// The PGs it holds: their other txns wait until it is done (`StoreAdapter::queue_txn`).
    pub(crate) pgs: Vec<SpgT>,
    split: Option<(u32, Vec<SplitChild>)>,
    merge: Option<(Vec<SpgT>, u32)>,
    /// The other ops of the txn: applied by the parent / target commit.
    rest: Vec<StoreOp>,
    phase: Phase,
    /// Store token of the step txn in flight: one at a time, the next step reads what it wrote and steps on different
    /// shards become durable in order.
    pub(crate) flight: Option<u64>,
    /// Split: the children not complete when the job reached them, and the children on another shard (`_splitout`).
    todo: Vec<SplitChild>,
    cross: Vec<(u32, u32)>,
    /// Merge: the sources held here.
    present: Vec<SpgT>,
    /// Mapper keys naming no clone left in the parent (count, first key), noted once.
    unplaced: Option<(u64, Vec<u8>)>,
    /// Read session of its non-blocking reads.
    id: u64,
    /// Residency leases of a refused step (adr 0756 form R), one per shard the step reads: opened at its first refusal,
    /// released when a run of the step succeeds or the job ends; its re-runs keep the loads of the refused runs.
    leases: Vec<u64>,
    /// Store progress at the refusal of the step: it runs again only when the store moved (a txn completion, a page
    /// load, a FIFO step), not at every poll.
    waits: Option<store::obj::Progress>,
    t0: Instant,
    moved: u64,
    copied: u64,
    copied_bytes: u64,
    /// Last progress and last stall report.
    seen: Instant,
    warned: Option<Instant>,
}

impl Job {
    fn what(&self) -> &'static str {
        if self.split.is_some() {
            "split"
        } else if self.merge.is_some() {
            "merge"
        } else {
            "split cleanup"
        }
    }

    fn after_sources(&self, i: usize) -> Phase {
        if i < self.present.len() {
            Phase::Scan(Some(i), Pos::start())
        } else {
            Phase::Commit
        }
    }

    fn removes_from(&self, i: usize) -> Phase {
        if i < self.present.len() {
            Phase::Remove(i)
        } else {
            Phase::Done
        }
    }

    /// The PGs whose shards the next step reads.
    fn reads(&self) -> Vec<SpgT> {
        let kids = self.split.as_ref().map_or(&[][..], |(_, k)| k.as_slice());
        match &self.phase {
            Phase::Kid(i) => vec![kids.get(*i).map_or(self.spg, |c| c.spg)],
            Phase::Scan(Some(i), _)
            | Phase::Copy { src: Some(i), .. }
            | Phase::Map(MapSel::Source(i), _) => vec![self.present[*i]],
            Phase::Sources => self.merge.as_ref().map_or(Vec::new(), |(s, _)| s.clone()),
            _ => vec![self.spg],
        }
    }

    /// The step can run: no txn of it in flight and, after a refusal, the store moved since.
    pub(crate) fn runnable(&self, now: impl FnOnce() -> store::obj::Progress) -> bool {
        self.flight.is_none() && self.waits.is_none_or(|p| p != now())
    }

    fn picks_cross(&self, h: u32) -> bool {
        self.cross
            .iter()
            .any(|(seed, bits)| h & pgwire::pgmath::bits_mask(*bits) == *seed)
    }
}

/// What a step queues.
enum Out<'a> {
    None,
    Txn(OTxn<'a>),
    /// The `_remove` marker of a merge source (`StoreAdapter::queue_marker`).
    Marker(SpgT),
}

/// One step of a job: what it queues and how the job moves on once that is queued.
struct Plan<'a> {
    out: Out<'a>,
    next: Phase,
    /// `Kid`: the child is created by this job.
    todo: Option<SplitChild>,
    /// `Sources`: the sources held here.
    present: Option<Vec<SpgT>>,
    /// `State`: the child exists from this txn on.
    created: Option<SpgT>,
    moved: u64,
    copied: (u64, u64),
    kept: Option<(u64, Vec<u8>)>,
}

impl<'a> Plan<'a> {
    fn to(next: Phase) -> Self {
        Plan {
            out: Out::None,
            next,
            todo: None,
            present: None,
            created: None,
            moved: 0,
            copied: (0, 0),
            kept: None,
        }
    }
    fn txn(t: OTxn<'a>, next: Phase) -> Self {
        Plan {
            out: Out::Txn(t),
            ..Plan::to(next)
        }
    }
}

/// Where a scan goes on after a page: `cut` = the page was cut short behind `last` (the last object handled), `more` =
/// the listing's continuation. `None` = the scan is done.
fn scan_next(cut: bool, last: Option<Ghobject>, more: Option<Ghobject>) -> Option<Pos> {
    if !cut && more.is_none() {
        return None;
    }
    match last {
        Some(l) => Some(Pos::after(l)),
        None => more.map(|at| Pos { at, past: false }),
    }
}

/// `t` without borrowed bytes (the child state of a split is translated from ops built for the step).
fn owned(t: OTxn<'_>) -> OTxn<'static> {
    let mut o = OTxn::internal();
    o.sys = t.sys;
    o.debt_ops = t.debt_ops;
    o.frees = t.frees;
    o.comp = t.comp;
    o.ops = t.ops.into_iter().map(|op| op.into_owned()).collect();
    o
}

impl<D: BlockDev, C: Clock> StoreAdapter<D, C> {
    fn shard_of_pg(&self, s: SpgT) -> usize {
        self.st.borrow().shard_of(&pg_coll(s))
    }

    fn child_spg(parent: SpgT, seed: u32) -> SpgT {
        SpgT {
            pgid: PgT::new(parent.pgid.pool, seed),
            shard: parent.shard,
        }
    }

    /// Does the PG exist completely (collection and `_info`)?
    fn pg_complete(&self, spg: SpgT) -> Result<bool, ObjError> {
        Ok(meta::stored_epoch(self, spg)?.is_some())
    }

    /// The job of structural txn `txn` of `spg` (`queue_txn`; `token` = the caller's).
    pub(crate) fn new_job(&self, spg: SpgT, txn: &StoreTxn, token: Option<u64>) -> Job {
        let (mut split, mut merge, mut rest) = (None, None, Vec::new());
        for op in &txn.ops {
            match op {
                StoreOp::SplitOut {
                    parent_bits,
                    children,
                } => split = Some((*parent_bits, children.clone())),
                StoreOp::MergeIn { sources, bits } => merge = Some((sources.clone(), *bits)),
                o => rest.push(o.clone()),
            }
        }
        let cross = split.as_ref().map_or(Vec::new(), |(_, kids)| {
            kids.iter()
                .filter(|c| self.shard_of_pg(c.spg) != self.shard_of_pg(spg))
                .map(|c| (c.spg.pgid.seed, c.bits))
                .collect()
        });
        let mut j = self.job(spg, crate::pgs_of(spg, txn), token, Phase::Start, cross);
        (j.split, j.merge, j.rest) = (split, merge, rest);
        j
    }

    fn job(
        &self,
        spg: SpgT,
        pgs: Vec<SpgT>,
        token: Option<u64>,
        phase: Phase,
        cross: Vec<(u32, u32)>,
    ) -> Job {
        let now = Instant::now();
        Job {
            spg,
            token,
            pgs,
            split: None,
            merge: None,
            rest: Vec::new(),
            phase,
            flight: None,
            todo: Vec::new(),
            cross,
            present: Vec::new(),
            unplaced: None,
            id: self.take_tok(),
            leases: Vec::new(),
            waits: None,
            t0: now,
            moved: 0,
            copied: 0,
            copied_bytes: 0,
            seen: now,
            warned: None,
        }
    }

    /// Work off the queued jobs, oldest first, one step per call (every store poll): a step reads without blocking
    /// (a refused read runs again at the next poll), queues at most one txn and waits for its ack. A store error fails
    /// the adapter (the PG logged the txn: fail-stop, adr 0066).
    pub(crate) fn drive_jobs(&self) {
        loop {
            let Some(mut job) = self.jobs.borrow_mut().pop_front() else {
                return;
            };
            if job.flight.is_none() && matches!(job.phase, Phase::Done) {
                self.job_done(job);
                continue;
            }
            if job.runnable(|| self.st.borrow().progress()) && !self.job_run(&mut job) {
                return; // failed: the adapter stops
            }
            let period = Duration::from_nanos(store::obj::STALL_NS);
            let now = Instant::now();
            if crate::removal_stall_due(job.seen, job.warned, now, period) {
                eprintln!(
                    "WARNING TIMEOUT pg {} exceeded {}s (pg {}, step {}, {} objects moved, {} copied, still waiting)",
                    job.what(),
                    period.as_secs(),
                    job.spg,
                    job.phase.name(),
                    job.moved,
                    job.copied
                );
                job.warned = Some(now);
            }
            self.jobs.borrow_mut().push_front(job);
            return;
        }
    }

    /// The store acked `tok`: the step in flight of the running job is durable.
    pub(crate) fn job_acked(&self, tok: u64) -> bool {
        let mut jobs = self.jobs.borrow_mut();
        match jobs.front_mut() {
            Some(j) if j.flight == Some(tok) => {
                j.flight = None;
                true
            }
            _ => false,
        }
    }

    /// The store refused `tok` while staging it: fail-stop like any refused txn of a PG (adr 0066 am. 4).
    pub(crate) fn job_refused(&self, tok: u64, e: &ObjError) -> bool {
        let front = self
            .jobs
            .borrow()
            .front()
            .filter(|j| j.flight == Some(tok))
            .map(|j| (j.spg, j.what()));
        let Some((spg, what)) = front else {
            return false;
        };
        self.jobs.borrow_mut().pop_front();
        self.fail(&format!("pg {spg}: {what}"), e);
        true
    }

    /// Run the next step of `job`. False = the store failed (the job is dropped, the adapter is failed).
    fn job_run(&self, job: &mut Job) -> bool {
        self.job_runs.set(self.job_runs.get() + 1);
        let old = {
            let mut st = self.st.borrow_mut();
            st.job_session(job.id);
            st.lease_use_all(&job.leases);
            st.begin_nonblock()
        };
        let r = self.job_step(job);
        {
            let mut st = self.st.borrow_mut();
            st.end_nonblock(old);
            st.lease_use(0);
            st.read_session(None, matches!(r, Err(ObjError::WouldBlock)));
        }
        let plan = match r {
            Ok(p) => p,
            Err(ObjError::WouldBlock) => {
                let mut st = self.st.borrow_mut();
                // a lease on every shard the step reads (one is enough per shard); a shard of another core has none
                job.leases.retain(|l| st.lease_held(*l));
                for pg in job.reads() {
                    let c = pg_coll(pg);
                    let si = st.shard_of(&c);
                    let held = job.leases.iter().any(|l| st.lease_shard(*l) == Some(si));
                    if !held && let Ok(l) = st.lease_open(&c) {
                        job.leases.push(l);
                    }
                }
                // nothing in flight could move the store: run again at the next poll (never wait for nothing)
                job.waits = (!st.quiet()).then(|| st.progress());
                return true;
            }
            Err(e) => {
                self.job_release(job);
                self.fail(&format!("pg {}: {}", job.spg, job.what()), &e);
                return false;
            }
        };
        let Plan {
            out,
            next,
            todo,
            present,
            created,
            moved,
            copied,
            kept,
        } = plan;
        let queued = match out {
            Out::Txn(t) if !t.is_empty() => {
                let tok = self.take_tok();
                let result = self.st.borrow_mut().queue(&t, tok);
                if result.is_ok() {
                    self.track_tail_changes(tok, &t);
                }
                result.map(|_| Some(tok))
            }
            Out::None | Out::Txn(_) => Ok(None),
            Out::Marker(s) => self.queue_marker(s, false).map(Some),
        };
        self.job_release(job); // the step's reads succeeded
        let tok = match queued {
            Ok(t) => t,
            // the shard FIFO is at its cap (a step is not logged input): the same step runs again once the FIFO moved
            Err(ObjError::WouldBlock) => {
                let st = self.st.borrow();
                job.waits = (!st.quiet()).then(|| st.progress());
                return true;
            }
            Err(e) => {
                self.fail(&format!("pg {}: {}", job.spg, job.what()), &e);
                return false;
            }
        };
        job.todo.extend(todo);
        if let Some(p) = present {
            job.present = p;
        }
        if let Some(c) = created {
            self.leftover.borrow_mut().remove(&c);
        }
        if let Some((n, k)) = kept {
            job.unplaced.get_or_insert((0, k)).0 += n;
        }
        job.moved += moved;
        job.copied += copied.0;
        job.copied_bytes += copied.1;
        self.sm_moved.set(self.sm_moved.get() + moved);
        self.sm_copied.set(self.sm_copied.get() + copied.0);
        self.sm_copied_bytes
            .set(self.sm_copied_bytes.get() + copied.1);
        job.phase = next;
        job.flight = tok;
        job.seen = Instant::now();
        job.warned = None;
        true
    }

    /// Release the residency leases of `job`'s refused step; the next step runs at once.
    fn job_release(&self, job: &mut Job) {
        job.waits = None;
        let mut st = self.st.borrow_mut();
        for l in job.leases.drain(..) {
            st.lease_release(l);
        }
    }

    /// The last step of `job` is durable: note it, report its token.
    fn job_done(&self, job: Job) {
        let ms = job.t0.elapsed().as_millis();
        if job.token.is_some() && (ms >= 200 || job.copied > 0) {
            self.notes.borrow_mut().push(format!(
                "pg {}: {} took {ms} ms (moved {} objects, copied {} objects / {} bytes)",
                job.spg,
                job.what(),
                job.moved,
                job.copied,
                job.copied_bytes
            ));
        }
        if let Some((n, k)) = &job.unplaced {
            self.note_damage(format!(
                "pg {}: {n} snap mapper keys unparseable, left in place (first {k:02x?})",
                job.spg
            ));
        }
        if let Some(t) = job.token {
            self.deferred_done.borrow_mut().push((job.spg, t));
        }
        self.jobs_done.set(self.jobs_done.get() + 1);
    }

    /// The next step of `job` (non-blocking reads: `Err(WouldBlock)` = run it again later).
    fn job_step<'a>(&self, job: &'a Job) -> Result<Plan<'a>, ObjError> {
        let pc = pg_coll(job.spg);
        Ok(match &job.phase {
            Phase::Start => {
                if !self.st.borrow_mut().coll_exists(&pc)? {
                    return Err(orphan_write(&self.orphan_writes));
                }
                Plan::to(if job.split.is_some() {
                    Phase::Kid(0)
                } else {
                    Phase::Sources
                })
            }
            Phase::Kid(i) => {
                let kids = job.split.as_ref().map_or(&[][..], |(_, k)| k.as_slice());
                let Some(c) = kids.get(*i) else {
                    return Ok(Plan::to(if job.todo.is_empty() {
                        Phase::Sources
                    } else {
                        Phase::Scan(None, Pos::start())
                    }));
                };
                if self.pg_complete(c.spg)? {
                    return Ok(Plan::to(Phase::Kid(i + 1)));
                }
                let mut t = OTxn::internal();
                t.push(TOp::MkColl {
                    cid: pg_coll(c.spg),
                    bits: c.bits,
                    exist_ok: true,
                });
                Plan {
                    todo: Some(c.clone()),
                    ..Plan::txn(t, Phase::Kid(i + 1))
                }
            }
            Phase::Scan(src, pos) => self.scan_step(job, *src, pos)?,
            Phase::Copy {
                src,
                g,
                to,
                size,
                part,
            } => {
                let from = pg_coll(src.map_or(job.spg, |i| job.present[i]));
                self.copy_step(*src, from, g, *to, *size, part)?
            }
            Phase::Map(sel, at) => {
                let (b, next_sel) = match *sel {
                    MapSel::Child(i) => {
                        let c = &job.todo[i];
                        let (mask, seed) = (pgwire::pgmath::bits_mask(c.bits), c.spg.pgid.seed);
                        let same = self.shard_of_pg(c.spg) == self.shard_of_pg(job.spg);
                        let b = self.map_step(
                            job.spg,
                            Some(c.spg),
                            &|h| h.is_some_and(|h| h & mask == seed),
                            same,
                            at,
                        )?;
                        let next = if i + 1 < job.todo.len() {
                            Phase::Map(MapSel::Child(i + 1), MapAt::default())
                        } else {
                            Phase::State(0)
                        };
                        (b, next)
                    }
                    // picks every key: nothing is kept
                    MapSel::Source(i) => (
                        self.map_step(job.present[i], Some(job.spg), &|_| true, false, at)?,
                        job.after_sources(i + 1),
                    ),
                };
                Plan {
                    out: b.t.map_or(Out::None, Out::Txn),
                    // keys naming no clone stay in the parent in every child's pass: counted in the first one
                    kept: b.kept.filter(|_| matches!(sel, MapSel::Child(0))),
                    ..Plan::to(b.next.map_or(next_sel, |at| Phase::Map(*sel, at)))
                }
            }
            Phase::State(i) => {
                let c = &job.todo[*i];
                let ops = state_ops(&c.state);
                let mut t = OTxn::internal();
                {
                    let mut store = self.st.borrow_mut();
                    let mut tr = meta::Translator::new(&mut store, c.spg, false);
                    for op in &ops {
                        tr.op(op, &mut t)?;
                    }
                }
                self.tail_move(job.spg, c.spg, &mut t);
                let next = if i + 1 < job.todo.len() {
                    Phase::State(i + 1)
                } else {
                    Phase::Sources
                };
                Plan {
                    created: Some(c.spg),
                    ..Plan::txn(owned(t), next)
                }
            }
            Phase::Sources => {
                let Some((sources, _)) = &job.merge else {
                    return Ok(Plan::to(Phase::Commit));
                };
                let mut present = Vec::new();
                for &s in sources {
                    let c = pg_coll(s);
                    // a source whose collection lives on a store shard of another core is not here (never held, or
                    // stranded there waiting for room to move, adr 0031 am. 4): the target merges without it, like an
                    // absent one
                    let mut st = self.st.borrow_mut();
                    if s == job.spg || !st.has_shard(st.shard_of(&c)) || !st.coll_exists(&c)? {
                        continue;
                    }
                    present.push(s);
                }
                let next = if present.is_empty() {
                    Phase::Commit
                } else {
                    Phase::Scan(Some(0), Pos::start())
                };
                Plan {
                    present: Some(present),
                    ..Plan::to(next)
                }
            }
            Phase::Commit => {
                let mut t = OTxn::internal();
                {
                    let mut store = self.st.borrow_mut();
                    let mut tr = meta::Translator::new(&mut store, job.spg, true);
                    for op in &job.rest {
                        tr.op(op, &mut t)?;
                    }
                }
                for &source in &job.present {
                    self.tail_move(source, job.spg, &mut t);
                }
                if let Some(b) = job
                    .merge
                    .as_ref()
                    .map(|m| m.1)
                    .or(job.split.as_ref().map(|s| s.0))
                {
                    t.push(TOp::SetCollBits { cid: pc, bits: b });
                }
                let next = if job.cross.is_empty() {
                    job.removes_from(0)
                } else {
                    t.push(TOp::OmapSetKeys {
                        cid: pc,
                        oid: pgmeta(job.spg),
                        pairs: vec![(
                            TxnBytes::Borrowed(SPLITOUT_KEY),
                            TxnBytes::Owned(enc_marker(&job.cross)),
                        )],
                    });
                    Phase::DropMap(MapAt::default())
                };
                Plan::txn(t, next)
            }
            Phase::DropMap(at) => {
                // keys without a hash were noted by the split itself
                let b = self.map_step(
                    job.spg,
                    None,
                    &|h| h.is_some_and(|h| job.picks_cross(h)),
                    true,
                    at,
                )?;
                Plan {
                    out: b.t.map_or(Out::None, Out::Txn),
                    ..Plan::to(b.next.map_or(Phase::DropScan(Pos::start()), Phase::DropMap))
                }
            }
            Phase::DropScan(pos) => {
                let (objs, more) = self.st.borrow_mut().list(&pc, &pos.at, None, LIST_PAGE)?;
                let mut t = OTxn::internal();
                let mut last = None;
                let mut cut = false;
                for g in objs {
                    if pos.past && g == pos.at {
                        continue;
                    }
                    if movable(&g) && job.picks_cross(g.hobj.hash) {
                        if t.ops.len() >= MOVE_BATCH {
                            cut = true;
                            break;
                        }
                        t.push(TOp::Remove {
                            cid: pc,
                            oid: g.clone(),
                        });
                    }
                    last = Some(g);
                }
                Plan::txn(
                    t,
                    scan_next(cut, last, more).map_or(Phase::DropMarker, Phase::DropScan),
                )
            }
            Phase::DropMarker => {
                let mut t = OTxn::internal();
                t.push(TOp::OmapRmKeys {
                    cid: pc,
                    oid: pgmeta(job.spg),
                    keys: vec![TxnBytes::Borrowed(SPLITOUT_KEY)],
                });
                Plan::txn(t, job.removes_from(0))
            }
            Phase::Remove(i) => Plan {
                out: Out::Marker(job.present[*i]),
                ..Plan::to(job.removes_from(i + 1))
            },
            Phase::Done => unreachable!("a done job is not stepped"),
        })
    }

    /// The target of object `g` in the scan `src` (split parent: the new child it hashes to; merge: the target).
    fn scan_dest(job: &Job, src: Option<usize>, g: &Ghobject) -> Option<SpgT> {
        if src.is_some() {
            return Some(job.spg);
        }
        job.todo
            .iter()
            .find(|c| g.hobj.hash & pgwire::pgmath::bits_mask(c.bits) == c.spg.pgid.seed)
            .map(|c| c.spg)
    }

    /// One page of the scan `src` from `pos`: a batch of same-shard moves to one target (`MOVE_BATCH`), or the start of a
    /// cross-shard copy, or nothing to do in this page.
    fn scan_step<'a>(
        &self,
        job: &Job,
        src: Option<usize>,
        pos: &Pos,
    ) -> Result<Plan<'a>, ObjError> {
        let from = src.map_or(job.spg, |i| job.present[i]);
        let fc = pg_coll(from);
        let (objs, more) = self.st.borrow_mut().list(&fc, &pos.at, None, LIST_PAGE)?;
        let mut batch: Vec<Ghobject> = Vec::new();
        let mut to: Option<SpgT> = None;
        let mut last = None;
        let mut cut = false;
        for g in objs {
            if pos.past && g == pos.at {
                continue;
            }
            let dest = if movable(&g) {
                Self::scan_dest(job, src, &g)
            } else {
                None
            };
            let Some(d) = dest else {
                last = Some(g);
                continue;
            };
            if self.shard_of_pg(from) != self.shard_of_pg(d) {
                if batch.is_empty() {
                    return Ok(Plan::to(Phase::Copy {
                        src,
                        g,
                        to: pg_coll(d),
                        size: 0,
                        part: CopyPart::Head,
                    }));
                }
                cut = true;
                break;
            }
            if to.is_some_and(|t| t != d) || batch.len() >= MOVE_BATCH {
                cut = true;
                break;
            }
            to = Some(d);
            batch.push(g.clone());
            last = Some(g);
        }
        let next = match scan_next(cut, last, more) {
            Some(p) => Phase::Scan(src, p),
            None => Phase::Map(
                src.map_or(MapSel::Child(0), MapSel::Source),
                MapAt::default(),
            ),
        };
        let Some(to) = to else {
            return Ok(Plan::to(next));
        };
        let tc = pg_coll(to);
        let moved = batch.len() as u64;
        let mut t = OTxn::internal();
        for g in batch {
            t.push(TOp::MoveRename {
                cid: fc,
                oid: g.clone(),
                dcid: tc,
                doid: g,
            });
        }
        Ok(Plan {
            moved,
            ..Plan::txn(t, next)
        })
    }

    /// One part of the cross-shard copy of `g` from `from` into `to` (data, xattrs, omap header + keys). The head part
    /// replaces any partial copy of an interrupted earlier attempt.
    fn copy_step<'a>(
        &self,
        src: Option<usize>,
        from: CollT,
        g: &Ghobject,
        to: CollT,
        size: u64,
        part: &CopyPart,
    ) -> Result<Plan<'a>, ObjError> {
        let back = || Phase::Scan(src, Pos::after(g.clone()));
        let at = |size: u64, part: CopyPart| Phase::Copy {
            src,
            g: g.clone(),
            to,
            size,
            part,
        };
        Ok(match part {
            CopyPart::Head => {
                let (size, attrs, hdr) = {
                    let mut st = self.st.borrow_mut();
                    let Some(stat) = st.stat(&from, g)? else {
                        return Ok(Plan::to(back()));
                    };
                    (stat.size, st.getattrs(&from, g)?, st.omap_header(&from, g)?)
                };
                let mut t = OTxn::internal();
                t.push(TOp::Remove {
                    cid: to,
                    oid: g.clone(),
                });
                t.push(TOp::Touch {
                    cid: to,
                    oid: g.clone(),
                });
                if !attrs.is_empty() {
                    t.push(TOp::SetAttrs {
                        cid: to,
                        oid: g.clone(),
                        attrs: attrs
                            .into_iter()
                            .map(|(k, v)| (TxnBytes::Owned(k), TxnBytes::Owned(v)))
                            .collect(),
                    });
                }
                if !hdr.is_empty() {
                    t.push(TOp::OmapSetHeader {
                        cid: to,
                        oid: g.clone(),
                        header: TxnBytes::Owned(hdr),
                    });
                }
                Plan {
                    copied: (1, size),
                    ..Plan::txn(t, at(size, CopyPart::Omap(Vec::new())))
                }
            }
            CopyPart::Omap(key) => {
                let (kv, more) = self
                    .st
                    .borrow_mut()
                    .omap_iter(&from, g, key, COPY_OMAP_BATCH)?;
                let next = match (more, kv.last()) {
                    (true, Some((k, _))) => at(size, CopyPart::Omap(key_after(k.clone()))),
                    _ => at(size, CopyPart::Data(0)),
                };
                let mut t = OTxn::internal();
                if !kv.is_empty() {
                    t.push(TOp::OmapSetKeys {
                        cid: to,
                        oid: g.clone(),
                        pairs: kv
                            .into_iter()
                            .map(|(k, v)| (TxnBytes::Owned(k), TxnBytes::Owned(v)))
                            .collect(),
                    });
                }
                Plan::txn(t, next)
            }
            CopyPart::Data(off) => {
                // all-zero blocks stay holes (a sparse object must not become allocated zeros) and the size is fixed
                // with a truncate, so holes at the end survive too
                let off = *off;
                if off >= size {
                    return Ok(Plan::to(back()));
                }
                let len = COPY_CHUNK.min(size - off);
                let data = bytes::Bytes::from(self.read_copy(&from, g, off, len)?);
                let end = off + data.len() as u64;
                let mut t = OTxn::internal();
                let runs = nonzero_runs(&data, off);
                let ends_at_size = runs
                    .last()
                    .is_some_and(|(o, r)| *o + r.len() as u64 == size);
                for (o, run) in runs {
                    let rel = (o - off) as usize;
                    t.push(TOp::Write {
                        cid: to,
                        oid: g.clone(),
                        off: o,
                        data: TxnBytes::Shared(data.slice(rel..rel + run.len())),
                    });
                }
                if end == size && !ends_at_size {
                    // trailing hole: only the size is left to set, in the last chunk's transaction
                    t.push(TOp::Truncate {
                        cid: to,
                        oid: g.clone(),
                        size,
                    });
                }
                Plan::txn(
                    t,
                    if end >= size {
                        back()
                    } else {
                        at(size, CopyPart::Data(end))
                    },
                )
            }
        })
    }

    // ---- recovery at mount -------------------------------------------------------------------------------

    /// Finish what a crash interrupted after the parent/target commit: cross-shard copies still to be dropped. Mount
    /// only (blocking): the same steps as the cleanup of a running split, driven to completion.
    pub fn recover_structural(&self) -> Result<usize, ObjError> {
        let colls = self.st.borrow_mut().list_colls()?;
        let mut n = 0;
        for c in colls {
            let CollT::Pg(s) = c else {
                continue;
            };
            let marker =
                match self
                    .st
                    .borrow_mut()
                    .omap_get(&pg_coll(s), &pgmeta(s), &[SPLITOUT_KEY])
                {
                    Ok(mut m) => m.remove(SPLITOUT_KEY),
                    Err(ObjError::NoEnt) => None,
                    Err(e) => return Err(e),
                };
            let Some(marker) = marker else {
                continue;
            };
            let job = self.job(
                s,
                vec![s],
                None,
                Phase::DropMap(MapAt::default()),
                dec_marker(&marker),
            );
            self.jobs.borrow_mut().push_back(job);
            self.run_jobs_blocking()?;
            n += 1;
        }
        Ok(n)
    }

    /// Remove PG collections that have no PG state (crash while a split was moving objects and the parent is not
    /// coming back, deleted pool). Skipped while a possible parent (same pool, ancestor seed) is in the store: its
    /// redo would complete the child. Call after the PGs were loaded and advanced; the deletion is queued (marker,
    /// paced slices), like any PG deletion.
    pub fn gc_orphans(&self) -> Result<usize, ObjError> {
        let colls = self.st.borrow_mut().list_colls()?;
        let all: Vec<SpgT> = colls
            .iter()
            .filter_map(|c| match c {
                CollT::Pg(s) => Some(*s),
                _ => None,
            })
            .collect();
        let mut n = 0;
        for s in &all {
            if self.removal_queued(*s)
                || self.job_holds(*s)
                || self.pg_complete(*s)?
                || self.is_removing(*s)?
            {
                continue;
            }
            let mut anc = s.pgid.seed;
            let mut has_parent = false;
            while anc > 0 {
                anc = pgwire::pgmath::parent(anc);
                let p = Self::child_spg(*s, anc);
                if all.contains(&p) && self.pg_complete(p)? {
                    has_parent = true;
                    break;
                }
            }
            if has_parent {
                continue;
            }
            self.remove_pg_async(*s, false)?;
            n += 1;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonzero_runs_skip_holes() {
        let mut d = vec![0u8; 5 * HOLE_BLOCK + 10];
        d[HOLE_BLOCK] = 1; // block 1
        d[2 * HOLE_BLOCK + 5] = 2; // block 2 (adjacent: one run)
        d[5 * HOLE_BLOCK + 3] = 3; // tail block
        let r = nonzero_runs(&d, 100);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].0, 100 + HOLE_BLOCK as u64);
        assert_eq!(r[0].1.len(), 2 * HOLE_BLOCK);
        assert_eq!(r[1].0, 100 + 5 * HOLE_BLOCK as u64);
        assert_eq!(r[1].1.len(), 10);
        assert!(nonzero_runs(&[0u8; 9000], 0).is_empty());
    }
}
