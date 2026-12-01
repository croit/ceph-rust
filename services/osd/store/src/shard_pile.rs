// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Shard side of the omap pile tier (adr 0815): spills instead of run merges, the filing driver (pile reads, sorted tree
//! batches), frees of filed runs, and the gates that keep an object's versions in order (tree < pile < runs).
//!
//! Every pile record is a sys txn of the run maintenance class (`MERGE_TOKEN`). A spill is built over several polls of the
//! owner core (adr 0815 am. 10) and submitted once built; a kill or drop of a run entry meanwhile aborts the build (an
//! entry built may be older than the tree now). A refused spill returns its leased blocks and is rebuilt after a backoff.
//! A refused pile record never fails the shard: it is retried (a filing slice too large for one txn is split).

use super::*;
use crate::obj::keys::{OMAP_PREFIX_LEN, OmapId};
use crate::pile::{Desc, LeaseSink, MStep, PRun, SpillJob, Step, cut_key, obj_range, run_key};
use crate::runs::{Hit, is_tomb, omap_id};
use bytes::Bytes;

/// Device reads of pile blocks (id = read token).
pub(super) const K_PREAD: u64 = 13 << 56;
/// Most blocks of one leased piece of a spill.
const SPILL_PIECE: u32 = 4096;
/// Filing records per poll.
const FILE_RECORDS_PER_POLL: usize = 8;
/// Pile runs freed per poll.
const FREES_PER_POLL: usize = 4;
/// Longest backoff of a refused spill, in polls.
const SPILL_BACKOFF_MAX: u32 = 256;
/// Spill builds aborted in a row (a kill or drop of a run entry while one ran) before the next is built in one step
/// (adr 0815 am. 10).
const SPILL_ABORTS_MAX: u32 = 4;
/// A range removal the write gate admits with a range cutoff (adr 0815 am. 12): the object, the range's tree keys.
type GateRange = (OmapId, Vec<u8>, Vec<u8>);
/// Read token bit of point-read pages (the filing's reads have it clear).
const GET_TOKEN: u64 = 1 << 54;
/// Read token bit of a merge's pages.
const MERGE_READ: u64 = 1 << 53;
/// Most keys a range removal of a piled object may hold to become run removals in the write gate (adr 0815 am. 2);
/// above, the object is filed first.
const GATE_RANGE_KEYS: usize = 4096;
/// Device writes of merge output blocks.
pub(super) const K_PWRITE: u64 = 14 << 56;
/// Merge entries per poll.
const MERGE_ENTS_PER_POLL: usize = 8192;
/// Idle filing (adr 0815 am. 4): quiet time (no client txn, read or object-layer device read) before an idle shard files
/// piled objects below the budget; the LSM idle cleanup's period (adr 0782).
pub(super) const PILE_IDLE_NS: u64 = super::olsm_drv::IDLE_GC_NS;

impl<D: BlockDev> Shard<D> {
    /// The shard runs the pile tier.
    pub fn pile_on(&self) -> bool {
        self.pile.is_some()
    }

    /// Cutoff (order lsn) of the spill under way, 0 without one: every run at or below it goes into the spill.
    pub(super) fn pile_spill_upto(&self) -> u64 {
        self.pile
            .as_ref()
            .and_then(|p| p.spill.as_ref())
            .map_or(0, |j| j.upto)
    }

    /// Smallest omap batch that becomes a run (adr 0815 am. 13): `ShardCfg::pile_run_min` on a pile store, `None`
    /// without the pile (the stage's own `run_min`).
    pub fn pile_run_min(&self) -> Option<usize> {
        self.pile.as_ref().map(|_| self.cfg.pile_run_min.max(1))
    }

    /// Exit checkpoint (adr 0815 am. 15): spill the in-RAM runs to the pile before the final checkpoint, so it closes the
    /// run window (the runs live only in the WAL until spilled; a mount replays every record from the oldest run on).
    /// `true` while a spill is still due or under way. Stores without the pile have nothing to do.
    pub fn exit_spill_pending(&mut self) -> bool {
        if self.pile.is_none() {
            return false;
        }
        self.exit_spill = true;
        !self.state.runs.is_empty() || self.pile.as_ref().is_some_and(|p| p.spill.is_some())
    }

    /// The exit spill phase ended (spilled, or its time ran out): later runs spill on the usual triggers again.
    pub fn exit_spill_end(&mut self) {
        self.exit_spill = false;
    }

    /// Forget every decoded pile chunk of the overlay scans' memo, as other scans' chunks evict them (tests of scans that
    /// must progress whatever the memo keeps, adr 0815 am. 18).
    #[doc(hidden)]
    pub fn pile_forget_decoded(&mut self) {
        if let Some(p) = &mut self.pile {
            p.memo = Default::default();
        }
    }

    /// Queue the filing of object `id` (tests of filings that interleave with a merge).
    #[doc(hidden)]
    pub fn pile_press(&mut self, id: OmapId) {
        if let Some(p) = &mut self.pile {
            p.press(id);
        }
    }

    /// A tiered merge is under way (picked, not committed).
    #[doc(hidden)]
    pub fn pile_merging(&self) -> bool {
        self.pile.as_ref().is_some_and(|p| p.merge.is_some())
    }

    /// Object `id` has live pile entries (its omap writes stage runs of any size, adr 0815).
    pub fn pile_live(&self, id: OmapId) -> bool {
        self.pile.as_ref().is_some_and(|p| p.live(id))
    }

    /// Counters of the pile tier (`None` without it).
    pub fn pile_stats(&self) -> Option<crate::pile::Stats> {
        self.pile.as_ref().map(|p| {
            let mut s = p.stats;
            s.gcache_clears = p.gcache.clears;
            s.gcache_evicted = p.gcache.evicted;
            s.gcache_refetched = p.gcache.refetched;
            s.gcache_stale = p.gcache.stale_landed;
            s
        })
    }

    /// Pile runs, their data bytes and the objects with waiting entries (`None` without the tier).
    pub fn pile_gauges(&self) -> Option<(usize, u64, usize)> {
        self.pile
            .as_ref()
            .map(|p| (p.runs.len(), p.bytes, p.waiting.len()))
    }

    /// Chunk extents of the live pile runs: `(run, block, blocks)` (inspection and fault injection; empty without the
    /// tier).
    pub fn pile_chunk_extents(&self) -> Vec<(u64, u64, u32)> {
        self.pile.as_ref().map_or_else(Vec::new, |p| {
            p.runs
                .values()
                .flat_map(|r| r.meta.fences.iter().map(|f| (r.desc.run, f.blk, f.nblk)))
                .collect()
        })
    }

    /// Work left for the next poll (keeps the shard active).
    pub(super) fn pile_busy(&self) -> bool {
        self.pile.as_ref().is_some_and(|p| {
            p.busy()
                || p.gc_dirty
                || !p.cache.inflight.is_empty()
                || !p.cache.wanted.is_empty()
                || !p.gcache.inflight.is_empty()
                || !p.gcache.wanted.is_empty()
                || p.wake_at.is_some()
        }) || self.pile.is_some() && (self.pile_spill_due() || self.pile_idle_due())
    }

    /// Foreground signature of idle filing (adr 0815 am. 4): client txns, shard reads, object-layer device reads.
    fn pile_fg_sig(&self) -> [u64; 3] {
        [self.fg_txns, self.fg_reads, self.fg_dev_reads]
    }

    /// An idle filing can start (adr 0815 am. 4): enabled, no filing runs, the foreground signature unchanged for
    /// [`PILE_IDLE_NS`], an object worth it. The device's quiet is checked when it starts ([`Shard::pile_idle_mark`]).
    fn pile_idle_due(&self) -> bool {
        self.cfg.pile_idle_file
            && self.pile.as_ref().is_some_and(|p| {
                p.filing.is_none()
                    && p.idle_sig == self.pile_fg_sig()
                    && self.poll_now.saturating_sub(p.idle_since) >= PILE_IDLE_NS
                    && p.idle_pick().is_some()
            })
    }

    /// Idle bookkeeping of every poll, before its quiescent return (adr 0815 am. 4; a mark taken only in [`Shard::pile_step`]
    /// would never see the period end on a shard that nothing else wakes): a changed foreground signature restarts the
    /// quiet period; the pile may pick an idle filing once the period is long enough and the device's other shards are
    /// quiet too (a shard that pauses while they serve a load waits another period, as the LSM idle cleanup does).
    pub(super) fn pile_idle_mark(&mut self) {
        let sig = self.pile_fg_sig();
        let now = self.poll_now;
        let p = self.pile.as_mut().expect("pile store");
        if p.idle_sig != sig {
            p.idle_sig = sig;
            p.idle_since = now;
        }
        let ripe = self.cfg.pile_idle_file
            && p.filing.is_none()
            && now.saturating_sub(p.idle_since) >= PILE_IDLE_NS;
        let quiet = ripe && self.dev_quiet(now);
        let p = self.pile.as_mut().expect("pile store");
        if ripe && !quiet {
            p.idle_since = now;
        }
        p.idle = quiet;
    }

    /// The pile step of a poll (in place of the run merge, adr 0815).
    pub(super) fn pile_step(&mut self) {
        if self.failed.is_some() {
            return;
        }
        if let Some(e) = self.pile.as_mut().and_then(|p| p.err.take()) {
            self.fail(e);
            return;
        }
        if self.pile.as_ref().is_some_and(|p| p.spill.is_some()) {
            // a spill under way continues (adr 0815 am. 10)
            self.pile_spill();
        } else if self.pile_spill_due() {
            let p = self.pile.as_mut().expect("pile store");
            if p.spill_wait > 0 {
                p.spill_wait -= 1;
            } else {
                self.pile_spill();
            }
        }
        // point reads waiting for a spill to become durable retry now
        let durable = self.durable_lsn;
        if let Some(p) = &mut self.pile
            && p.wake_at.is_some_and(|l| durable >= l)
        {
            p.wake_at = None;
            self.wake = true;
        }
        self.pile_issue_reads();
        self.pile_file();
        self.pile_merge();
        self.pile_free();
    }

    /// The runs leave now: pressed as a merge would be (soft size, ring floor, ring threshold, a page charge, a drain),
    /// idle, or the exit checkpoint asks for it (am. 15).
    fn pile_spill_due(&self) -> bool {
        !self.state.runs.is_empty()
            && (self.exit_spill || self.merge_pressed() || self.idle_obj().is_some())
    }

    fn pile_spill_refused(&mut self) {
        if let Some(p) = &mut self.pile {
            p.stats.spill_refused += 1;
            p.spill_backoff = (p.spill_backoff * 2).clamp(1, SPILL_BACKOFF_MAX);
            p.spill_wait = p.spill_backoff;
        }
    }

    /// The spill (adr 0815 am. 10): every live run entry of the shard up to the newest order lsn at its start goes into
    /// one pile run, built `pile_spill_slice` entries per poll; its record (manifest puts, `Op::PileSpill`) is submitted
    /// once it is built. A kill or drop of a run entry since the start (a tree op of an object with runs, a removal of its
    /// omap) aborts the build: an entry already built may be older than the tree's value now. After
    /// [`SPILL_ABORTS_MAX`] aborts in a row the next spill is built in one step, as before am. 10.
    fn pile_spill(&mut self) {
        if self.pile.as_ref().expect("pile store").spill.is_none() && !self.pile_spill_start() {
            return;
        }
        let mut job = self
            .pile
            .as_mut()
            .expect("pile store")
            .spill
            .take()
            .expect("spill under way");
        if job.cuts != self.state.runs.cuts() {
            self.pile_spill_drop(job);
            let p = self.pile.as_mut().expect("pile store");
            p.stats.spill_aborts += 1;
            p.spill_aborts_row += 1;
            return;
        }
        self.pile.as_mut().expect("pile store").stats.spill_slices += 1;
        match self.pile_spill_build(&mut job) {
            Some(false) => {
                self.pile.as_mut().expect("pile store").spill = Some(job);
            }
            Some(true) => self.pile_spill_submit(job),
            None => {
                // short of blocks: the leases go back, the backoff retries
                self.pile_spill_drop(job);
                self.pile_spill_refused();
            }
        }
    }

    /// Start a spill: cheap refusals first, then the cutoff (newest order lsn), the objects holding runs and a run id.
    fn pile_spill_start(&mut self) -> bool {
        let Some(upto) = self.state.runs.newest_any() else {
            return false;
        };
        if self.state.tree.dirty_pages() >= self.cfg.dirty_hard_pages {
            self.force_ckpt();
            self.pile_spill_refused();
            return false;
        }
        let todo: Vec<OmapId> = self.state.runs.obj_ids().collect();
        let cuts = self.state.runs.cuts();
        let slice = self.cfg.pile_spill_slice;
        let p = self.pile.as_mut().expect("pile store");
        let budget = if slice == 0 || p.spill_aborts_row >= SPILL_ABORTS_MAX {
            usize::MAX
        } else {
            slice
        };
        let id = p.next_id;
        p.next_id += 1;
        p.spill = Some(SpillJob::new(id, upto, budget, todo, cuts));
        true
    }

    /// Lease at least `nblk` blocks more for a spill (`false`: no space).
    fn pile_spill_lease(&mut self, sink: &mut LeaseSink, nblk: u32) -> bool {
        let mut got = 0u32;
        while got < nblk {
            match self.alloc_sys_upto(crate::olsm::CHUNK_MIN, SPILL_PIECE) {
                Ok((b, n)) => {
                    sink.pieces.push_back((b, n));
                    got += n;
                }
                Err(_) => return false,
            }
        }
        true
    }

    /// One slice of the spill build: up to `job.budget` entries, then the run's meta once every object is done.
    /// `Some(true)`: built; `Some(false)`: more slices; `None`: no blocks (or the shard failed).
    fn pile_spill_build(&mut self, job: &mut SpillJob) -> Option<bool> {
        let max = crate::olsm::CHUNK_MAX;
        let mut left = job.budget;
        loop {
            // room for two full chunks before pushing (the builder seals a chunk into leased blocks)
            let room: u64 = job.sink.pieces.iter().map(|p| u64::from(p.1)).sum();
            if room < 2 * u64::from(max) && !self.pile_spill_lease(&mut job.sink, 2 * max) {
                return None;
            }
            if job.at == job.todo.len() {
                loop {
                    match job.b.finish(&mut job.sink, job.id, 0, job.upto) {
                        Ok((m, _)) => {
                            job.meta = Some(m);
                            return Some(true);
                        }
                        Err(StoreError::Busy) => {
                            let need = job.sink.need.max(max);
                            if !self.pile_spill_lease(&mut job.sink, need) {
                                return None;
                            }
                        }
                        Err(e) => {
                            self.fail(e);
                            return None;
                        }
                    }
                }
            }
            if left == 0 {
                return Some(false);
            }
            let obj = job.todo[job.at];
            let (lo, hi) = crate::obj::keys::omap_range(obj);
            let (mut n, mut short, mut done) = (0usize, false, true);
            if let Some(o) = self.state.runs.obj(obj) {
                let from = job.last.clone().unwrap_or(lo);
                let mut last: Option<(u32, u32)> = None;
                for (j, i) in self.state.runs.merge_ix(obj, job.upto, &from, &hi) {
                    let (k, v) = o.runs[j as usize].blob.entry(i as usize);
                    if job.last.as_deref() == Some(k) {
                        continue;
                    }
                    if n == left {
                        done = false;
                        break;
                    }
                    if job
                        .b
                        .push(
                            &mut job.sink,
                            obj,
                            &k[OMAP_PREFIX_LEN..],
                            (!is_tomb(v)).then_some(v),
                        )
                        .is_err()
                    {
                        // the sink is short: lease, then the same entry again (nothing advanced)
                        short = true;
                        done = false;
                        break;
                    }
                    match job.objs.last_mut() {
                        Some((x, c)) if *x == obj => *c += 1,
                        _ => job.objs.push((obj, 1)),
                    }
                    n += 1;
                    last = Some((j, i));
                }
                if let Some((j, i)) = last {
                    job.last = Some(o.runs[j as usize].blob.entry(i as usize).0.to_vec());
                }
            }
            job.ents += n as u64;
            left -= n.min(left);
            if short {
                let need = job.sink.need.max(max);
                if !self.pile_spill_lease(&mut job.sink, need) {
                    return None;
                }
            } else if done {
                job.at += 1;
                job.last = None;
            }
        }
    }

    /// Return the leases and written blocks of a spill that is not submitted.
    fn pile_spill_drop(&mut self, mut job: SpillJob) {
        self.pile_unlease(&mut job.sink);
    }

    /// Submit a built spill: its blocks as txn data, the manifest puts and `Op::PileSpill`.
    fn pile_spill_submit(&mut self, mut job: SpillJob) {
        let meta = job.meta.take().expect("built spill");
        // leased blocks the build did not take go back now
        for (blk, n) in std::mem::take(&mut job.sink.pieces) {
            if n > 0 {
                self.unreserve(blk, n);
            }
        }
        let mut t: Txn<D::Buf> = Txn::new(MERGE_TOKEN);
        t.sys = true;
        let mut bytes = 0u64;
        let step = self.max_xfer_blk.max(1) as u32;
        for (blk, data, crcs) in std::mem::take(&mut job.sink.out) {
            bytes += data.len() as u64;
            let src = Bytes::from(data);
            let n = (src.len() / BLK) as u32;
            let mut at = 0u32;
            while at < n {
                let m = step.min(n - at);
                t.copies.push(CopyRun {
                    blk: blk + u64::from(at),
                    src: src.slice(at as usize * BLK..(at + m) as usize * BLK),
                    crcs: crcs[at as usize..(at + m) as usize]
                        .iter()
                        .copied()
                        .collect(),
                    tail: false,
                });
                at += m;
            }
        }
        let (ents, upto) = (job.ents, job.upto);
        let desc = Desc {
            run: job.id,
            upto,
            meta_blk: meta.meta_blk,
            meta_nblk: meta.meta_nblk,
            meta_crc: meta.meta_crc,
            entries: ents,
            bytes,
            objs: std::mem::take(&mut job.objs),
        };
        t.ops = desc.puts();
        t.ops.push(Op::PileSpill { upto });
        match self.submit(t) {
            Ok(lsn) => {
                self.mg_want = false;
                self.mg_drain = false;
                self.wake = true;
                let p = self.pile.as_mut().expect("pile store");
                p.stats.spills += 1;
                p.stats.spilled_ents += ents;
                p.stats.spilled_bytes += bytes;
                p.spill_backoff = 0;
                p.spill_aborts_row = 0;
                // am. 23: an object written since restarts its listing count (a written object is not filed for its
                // listings, am. 17)
                for (id, _) in &desc.objs {
                    p.scan_walk.remove(id);
                }
                p.add_run(PRun { desc, meta, lsn });
            }
            Err((_, t)) => {
                // refused (backpressure, ring, space, record size): the blocks go back, the backoff retries; the runs
                // stay in RAM and on the WAL floor, nothing was changed
                for c in &t.copies {
                    self.unreserve(c.blk, (c.src.len() / BLK) as u32);
                }
                self.pile_spill_refused();
            }
        }
    }

    /// Return the unused leases and the written blocks of a spill that is not submitted.
    fn pile_unlease(&mut self, sink: &mut LeaseSink) {
        for (blk, n) in std::mem::take(&mut sink.pieces) {
            if n > 0 {
                self.unreserve(blk, n);
            }
        }
        for (blk, data, _) in std::mem::take(&mut sink.out) {
            self.unreserve(blk, (data.len() / BLK) as u32);
        }
    }

    /// Advance the filing: reads, merge, records. A slice holds at most a quarter of the txn page budget of entries
    /// (each may touch its own leaf) and an eighth of the WAL ring of bytes; it waits at the dirty soft mark unless a read
    /// or a tree op waits for it (then at the hard mark, forcing the checkpoint). With `pile_file_slice` (adr 0815
    /// am. 11) a slice holds at most that many entries and one is submitted per poll: building and applying a record is
    /// owner-core work proportional to its entries.
    fn pile_file(&mut self) {
        let max_ents = (self.state.tree.txn_page_budget() / 4)
            .saturating_sub(self.state.tree.height() as usize + 2)
            .max(1);
        let (max_ents, records) = match self.cfg.pile_file_slice {
            0 => (max_ents, FILE_RECORDS_PER_POLL),
            n => (max_ents.min(n), 1),
        };
        let max_bytes = (self.dir.wal_blocks as usize * BLK / 8).max(64 << 10);
        for _ in 0..records {
            let durable = self.durable_lsn;
            let p = self.pile.as_mut().expect("pile store");
            if p.filing.is_none() && !p.start(durable) {
                return;
            }
            match p.step(max_ents, max_bytes) {
                Step::Reads => {
                    p.stats.file_wait_reads += 1;
                    self.pile_issue_reads();
                    return;
                }
                Step::Idle => return,
                Step::Record => {
                    let pressed = p.filing.as_ref().is_some_and(|f| f.pressed);
                    let mark = if pressed {
                        self.cfg.dirty_hard_pages
                    } else if p.bytes > p.budget + p.budget / 2 {
                        // well over the budget: up to halfway to the hard mark (the checkpoint that started at the
                        // soft mark runs meanwhile; client txns keep the upper half)
                        (self.cfg.dirty_soft_pages + self.cfg.dirty_hard_pages) / 2
                    } else {
                        self.cfg.dirty_soft_pages
                    };
                    if self.state.tree.dirty_pages() >= mark {
                        p.stats.file_wait_dirty += 1;
                        if pressed {
                            self.force_ckpt();
                        }
                        return;
                    }
                    let p = self.pile.as_mut().expect("pile store");
                    let ops = p
                        .filing
                        .as_ref()
                        .and_then(|f| f.ready.front().cloned())
                        .expect("ready record");
                    let mut t: Txn<D::Buf> = Txn::new(MERGE_TOKEN);
                    t.sys = true;
                    t.ops = ops;
                    match self.submit(t) {
                        Ok(_) => {
                            self.wake = true;
                            self.pile.as_mut().expect("pile store").submitted();
                        }
                        Err((StoreError::TxnTooLarge, _)) => {
                            let p = self.pile.as_mut().expect("pile store");
                            p.stats.file_refused += 1;
                            if !p.filing.as_mut().is_some_and(|f| f.split_front()) {
                                // one entry that no txn takes: the store cannot make progress on this object
                                self.fail(StoreError::Corrupt(
                                    "pile: a filing entry does not fit one txn".into(),
                                ));
                            }
                            return;
                        }
                        Err((StoreError::Busy, _)) => {
                            // dirty pages or meta room: the checkpoint frees both
                            let p = self.pile.as_mut().expect("pile store");
                            p.stats.file_refused += 1;
                            p.stats.file_refused_busy += 1;
                            if self.state.tree.dirty_pages() > 0 {
                                self.force_ckpt();
                            }
                            return;
                        }
                        Err((StoreError::Invalid(why), _)) => {
                            // the record itself is wrong (e.g. a reference the WAL replay would refuse): retrying it
                            // never succeeds, and logging it was refused before it could fail a later mount
                            self.fail(StoreError::Corrupt(format!(
                                "pile: a filing record was refused: {why}"
                            )));
                            return;
                        }
                        Err((e, _)) => {
                            // a page miss (reads queued), the ring or space: retried at a later poll
                            let p = self.pile.as_mut().expect("pile store");
                            p.stats.file_refused += 1;
                            if e == StoreError::Miss {
                                p.stats.file_refused_miss += 1;
                            } else {
                                p.stats.file_refused_other += 1;
                            }
                            return;
                        }
                    }
                }
            }
        }
    }

    /// Issue the queued pile reads of the filing, of point reads and of the merge, up to [`crate::pile::MAX_READS`] in
    /// flight each, oldest request first (a chunk the merge waits for before its read-ahead).
    fn pile_issue_reads(&mut self) {
        for kind in 0..3u8 {
            loop {
                let p = self.pile.as_mut().expect("pile store");
                let Some(c) = cache_of(p, kind) else {
                    break;
                };
                if c.inflight.len() >= crate::pile::MAX_READS {
                    break;
                }
                // demand requests first, read-ahead after them (adr 0815 am. 14)
                let Some((blk, nblk)) = c.next_request() else {
                    break;
                };
                let len = nblk as usize * BLK;
                let buf = if self.dev.ram_reads() {
                    Some(self.dev.alloc_buf_ram_uninit(len))
                } else {
                    self.dev.try_alloc_buf_uninit(len)
                };
                let p = self.pile.as_mut().unwrap();
                let c = cache_of(p, kind).expect("still there");
                let Some(buf) = buf else {
                    c.wanted.insert(0, (blk, nblk));
                    return;
                };
                let bit = [0, GET_TOKEN, MERGE_READ][kind as usize];
                let token = (c.next_token & !(K_MASK | GET_TOKEN | MERGE_READ)) | bit;
                c.next_token = c.next_token.wrapping_add(1);
                match self.dev.submit_read(blk * self.lpb, buf, K_PREAD | token) {
                    Ok(()) => {
                        let p = self.pile.as_mut().unwrap();
                        cache_of(p, kind)
                            .expect("still there")
                            .inflight
                            .insert(token, (blk, nblk));
                        p.stats.reads += 1;
                        p.stats.read_bytes += len as u64;
                        self.dev_note();
                    }
                    Err(_) => {
                        let p = self.pile.as_mut().unwrap();
                        cache_of(p, kind)
                            .expect("still there")
                            .wanted
                            .insert(0, (blk, nblk));
                        return;
                    }
                }
            }
        }
    }

    /// A pile read landed. A point read's page wakes the readers (they retry); its cache evicts its oldest pages to stay
    /// under [`crate::pile::GET_CACHE_BYTES`] (am. 16). A merge's read of a merge that ended meanwhile is dropped.
    pub(super) fn pile_read_done(&mut self, id: u64, buf: D::Buf) {
        if let Some(p) = &mut self.pile {
            let b = Bytes::copy_from_slice(buf.as_slice());
            if id & GET_TOKEN != 0 {
                // a landing dropped as stale evicts nothing
                if !p.gcache.is_stale(id) {
                    p.gcache.make_room(b.len(), crate::pile::GET_CACHE_BYTES);
                }
                if let Some(r) = p.gcache.landed_read(id, b) {
                    // am. 19: the overlay scans waiting for this request run again, not every scan of the shard
                    self.pile_landed_reqs.push(r.0);
                }
                // only the ops that missed a pile page run again (adr 0815 am. 3), not every parked op
                self.pile_landed = true;
            } else if id & MERGE_READ != 0 {
                if let Some(m) = &mut p.merge {
                    m.cache.landed_read(id, b);
                }
            } else {
                p.cache.landed_read(id, b);
            }
        }
    }

    /// Free the runs no object holds live entries in: manifest delete (descriptor, object records, cutoffs of objects no
    /// other run holds) and frees, one record each. Looks again only after a cutoff, filing or free changed things.
    fn pile_free(&mut self) {
        let dead = match &mut self.pile {
            Some(p) if p.gc_dirty => {
                p.gc_dirty = false;
                p.dead_runs()
            }
            _ => return,
        };
        let more = dead.len() > FREES_PER_POLL;
        for run in dead.into_iter().take(FREES_PER_POLL) {
            let p = self.pile.as_ref().unwrap();
            let r = &p.runs[&run];
            let frees: Vec<(u64, u32)> = r.meta.extents().collect();
            // cutoffs no other run needs any more (a later run of the object is newer than any cutoff)
            let lone: Vec<OmapId> = r
                .desc
                .objs
                .iter()
                .map(|&(id, _)| id)
                .filter(|&id| {
                    p.runs.values().all(|o| {
                        o.desc.run == run || o.desc.objs.binary_search_by_key(&id, |x| x.0).is_err()
                    })
                })
                .collect();
            let (a, b) = obj_range(run);
            let mut t: Txn<D::Buf> = Txn::new(MERGE_TOKEN);
            t.sys = true;
            t.ops = vec![Op::Del(run_key(run)), Op::DelRange(a, b)];
            t.ops.extend(lone.iter().map(|&id| Op::Del(cut_key(id))));
            // and the range cutoffs (am. 12): no run of the object is left for them
            for &id in &lone {
                let (ra, rb) = crate::pile::rcut_range(id);
                t.ops.push(Op::DelRange(ra, rb));
            }
            t.frees = frees;
            match self.submit(t) {
                Ok(_) => {
                    let p = self.pile.as_mut().unwrap();
                    p.drop_run(run);
                    // its blocks may be reused: no point-read page of them may answer later
                    p.gcache.clear();
                    // the dropped requests never land: their readers run again now and ask again
                    self.wake = true;
                    for id in lone {
                        p.cuts.remove(&id);
                        p.rcuts.remove(&id);
                    }
                }
                Err(_) => {
                    // retried at a later poll
                    self.pile.as_mut().unwrap().gc_dirty = true;
                    return;
                }
            }
        }
        if more {
            self.pile.as_mut().unwrap().gc_dirty = true;
        }
    }

    /// Read gate: a key of an object with live pile entries is answered by its runs, else by its pile runs (overlay
    /// read: fence, bloom, one page; `Miss` while the pages are read), else by the tree. `None`: the tree path answers.
    pub(super) fn pile_get(&mut self, key: &[u8], out: &mut Vec<u8>) -> Option<Result<bool>> {
        let p = self.pile.as_mut()?;
        let id = omap_id(key)?;
        if !p.live(id) {
            return None;
        }
        match self.state.runs.get(key) {
            Hit::Live(v) => {
                out.extend_from_slice(v);
                return Some(Ok(true));
            }
            Hit::Gone => return Some(Ok(false)),
            Hit::Dead | Hit::None => {}
        }
        p.dur_miss = false;
        match p.get(id, &key[OMAP_PREFIX_LEN..], self.durable_lsn) {
            Ok(Some(Some(v))) => {
                out.extend_from_slice(&v);
                Some(Ok(true))
            }
            Ok(Some(None)) => Some(Ok(false)),
            Ok(None) => None,
            Err(StoreError::Miss) => {
                // a page read: woken by its landing (adr 0815 am. 3); a spill not durable yet: by the wake at its commit
                self.pile_missed |= !self.pile.as_ref().is_some_and(|p| p.dur_miss);
                self.pile_issue_reads();
                Some(Err(StoreError::Miss))
            }
            Err(e) => Some(Err(e)),
        }
    }

    /// A scan of `[a, b)` meets an object with live pile entries.
    pub(super) fn pile_scan_due(&self, a: &[u8], b: &[u8]) -> bool {
        self.pile
            .as_ref()
            .is_some_and(|p| !p.waiting.is_empty() && !p.live_in(a, b).is_empty())
    }

    /// Overlay scan (adr 0815): the part of the range before the first object with pile entries takes the plain path;
    /// inside that object the scan goes window by window. A window ends where the shortest loaded pile chunk of the
    /// object ends (every pile run is complete below that key): its pile entries (newest pile run per key) are merged
    /// with the tree and run entries of the window (runs decide the keys they hold; a pile removal hides the tree's
    /// value), cut to the budget. `Miss` while pile pages or tree leaves are read (the step is repeated).
    pub(super) fn pile_scan(
        &mut self,
        cur: &mut ScanCursor,
        max_entries: usize,
        max_bytes: usize,
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<ScanStatus> {
        let Some(x) = self
            .pile
            .as_ref()
            .and_then(|p| p.live_in(&cur.next, &cur.end).first().copied())
        else {
            return self.scan_inner(cur, max_entries, max_bytes, f);
        };
        let lo = crate::pile::omap_prefix(x).to_vec();
        let mut hi = lo.clone();
        hi[OMAP_PREFIX_LEN - 1] += 1;
        if cur.next.as_slice() < lo.as_slice() {
            // the keys before the object: the plain path, stopped at the object
            let stop = lo.clone().min(cur.end.clone());
            let end = std::mem::replace(&mut cur.end, stop);
            let r = self.scan_inner(cur, max_entries, max_bytes, f);
            cur.end = end;
            return match r {
                Ok(ScanStatus::Done) => {
                    cur.next = lo.min(cur.end.clone());
                    cur.done = cur.next >= cur.end;
                    Ok(if cur.done {
                        ScanStatus::Done
                    } else {
                        ScanStatus::More
                    })
                }
                r => r,
            };
        }
        // windows until the budget is spent or the object ends; a window's entries go out only once it is complete, so a
        // miss in a later window repeats that window alone (the cursor stands at the end of the last complete one)
        let (mut ne, mut nb) = (0usize, 0usize);
        let ahead = self.cfg.pile_scan_ahead;
        loop {
            // entries the scan returned before this window (am. 23 counts the removals of windows that return fewer)
            let ne0 = ne;
            // the window's pile chunks, oldest pile run first
            let ukey = cur.next[OMAP_PREFIX_LEN..].to_vec();
            let durable = self.durable_lsn;
            let p = self.pile.as_mut().expect("pile store");
            let cut = p.cut(x);
            let mut runs: Vec<&PRun> = p
                .runs
                .values()
                .filter(|r| {
                    r.desc.upto > cut && r.desc.objs.binary_search_by_key(&x, |o| o.0).is_ok()
                })
                .collect();
            runs.sort_by_key(|r| r.desc.upto);
            let mut srcs = Vec::with_capacity(runs.len());
            // each chunk's run cutoff, for the object's range cutoffs (am. 12)
            let mut ups = Vec::with_capacity(runs.len());
            let rc: Vec<crate::pile::RangeCut> = p.rcuts.get(&x).cloned().unwrap_or_default();
            let mut bound: Option<Vec<u8>> = None;
            let mut need = false;
            // the window's chunk of each pile run holding the object (the read-ahead starts after it)
            let mut held_at: Vec<(&PRun, usize)> = Vec::new();
            let mut used: Vec<(u64, usize)> = Vec::new();
            let mut last_miss: Option<(u64, u64)> = None;
            for r in runs {
                if r.lsn > durable {
                    if p.wake_at.is_none_or(|w| w < r.lsn) {
                        p.wake_at = Some(r.lsn);
                    }
                    p.stats.scan_miss_durable += 1;
                    return Err(StoreError::Miss);
                }
                let fs = &r.meta.fences;
                let i = r.meta.seek_chunk(x, &ukey);
                if i >= fs.len() || fs[i].first_id > x {
                    continue;
                }
                held_at.push((r, i));
                if fs[i].last_id == x
                    && bound
                        .as_ref()
                        .is_none_or(|b| fs[i].last.as_ref() < b.as_slice())
                {
                    bound = Some(fs[i].last.to_vec());
                }
                // am. 18: the window's chunks this cursor holds already (decoded before a miss of another run's chunk)
                let key = (r.desc.run, i);
                used.push(key);
                if let Some((_, c)) = cur.pile_pins.iter().find(|(k, _)| *k == key) {
                    srcs.push(c.clone());
                    ups.push(r.desc.upto);
                    continue;
                }
                if let Some(c) = p.memo.get(r.desc.run, i) {
                    cur.pile_pins.push((key, c.clone()));
                    srcs.push(c);
                    ups.push(r.desc.upto);
                    continue;
                }
                // whole chunks: one fixed request per chunk (cached), decoded once into the memo
                let fe = &fs[i];
                p.gcache.want(fe.blk, fe.nblk);
                let (cb, cn) = r.meta.crcs_ext(i);
                p.gcache.want(cb, cn);
                match crate::olsm::run::load_chunk(&mut p.gcache, &r.meta, i) {
                    Ok(c) => {
                        p.gcache.forget(fe.blk, fe.nblk);
                        let c = std::sync::Arc::new(c);
                        p.memo.put(r.desc.run, i, c.clone());
                        cur.pile_pins.push((key, c.clone()));
                        srcs.push(c);
                        ups.push(r.desc.upto);
                    }
                    Err(StoreError::Miss) => {
                        need = true;
                        // am. 19: the scan waits for its last missing chunk (requested last, it lands last as a rule)
                        last_miss = Some((fe.blk, cb));
                    }
                    Err(e) => return Err(e),
                }
            }
            // the cursor holds this window's chunks only
            cur.pile_pins.retain(|(k, _)| used.contains(k));
            if need {
                p.stats.scan_miss_chunk += 1;
                // am. 14: a window that reads also reads ahead: the object's next chunks of each pile run, up to `ahead`
                // per run, about the entries the budget still takes and not past the scan's end, in the same round
                // (one device round trip per window was the cost of a cold listing). Read-ahead queues behind every
                // demand request and stays within half the point-read cache counting what landed, is in flight or is
                // queued: the cache evicts its oldest pages at its cap, and read-ahead must not evict the pages other reads
                // wait for.
                let room = max_entries.saturating_sub(ne).max(1) as u64;
                let end_u = (cur.end.as_slice() < hi.as_slice())
                    .then(|| cur.end.get(OMAP_PREFIX_LEN..).map(<[u8]>::to_vec))
                    .flatten();
                let mut left = (crate::pile::GET_CACHE_BYTES / 2)
                    .saturating_sub(p.gcache.committed_bytes(BLK));
                if ahead > 0 {
                    'runs: for &(r, i) in &held_at {
                        let fs = &r.meta.fences;
                        let mut ents = u64::from(fs[i].n);
                        for (j, fe) in fs.iter().enumerate().take(i + 1 + ahead).skip(i + 1) {
                            if fe.first_id != x
                                || ents >= room
                                || end_u.as_deref().is_some_and(|e| fe.first.as_ref() >= e)
                            {
                                break;
                            }
                            ents += u64::from(fe.n);
                            if p.memo.contains(r.desc.run, j)
                                || p.gcache.landed.contains_key(&(fe.blk, fe.nblk))
                            {
                                continue;
                            }
                            let (cb, cn) = r.meta.crcs_ext(j);
                            let bytes = (fe.nblk + cn) as usize * BLK;
                            if bytes > left {
                                break 'runs;
                            }
                            left -= bytes;
                            let fresh = p.gcache.want_ahead(fe.blk, fe.nblk);
                            p.gcache.want_ahead(cb, cn);
                            if fresh {
                                p.stats.scan_ahead += 1;
                            }
                        }
                    }
                }
                self.pile_issue_reads();
                // a pile chunk: woken by the landing of its request (adr 0815 am. 19; am. 3: any landing)
                match last_miss {
                    Some(w) => self.pile_scan_wait = Some(w),
                    None => self.pile_missed = true,
                }
                return Err(StoreError::Miss);
            }
            // window [next, wend): every user key <= bound (or the whole object)
            let wend = match &bound {
                Some(b) => {
                    let mut w = lo.clone();
                    w.extend_from_slice(b);
                    w.push(0);
                    w
                }
                None => hi.clone(),
            }
            .min(cur.end.clone());
            // the window streams (adr 0815 am. 1): the tree and run entries in key order (`scan_inner`), the pile entries
            // merged in between, each emitted once straight from its leaf or chunk; nothing is collected per window
            let mut pm = PileMerge::new(&srcs, &ups, &rc, x, &ukey);
            // the runs are newer than the pile: they decide the keys they hold (live or removed); their keys of the
            // window, sorted (the runs of a piled object hold few)
            let held: Vec<Vec<u8>> = if self.state.runs.any_in(&cur.next, &wend) {
                self.state
                    .runs
                    .scan(&cur.next, &wend)
                    .map(|(k, _)| k.to_vec())
                    .collect()
            } else {
                Vec::new()
            };
            let mut hp = 0usize;
            // pile entries walked, removals among them
            let (mut walked, mut removals) = (0u64, 0u64);
            let mut kb = lo.clone();
            let budget = (
                max_entries.saturating_sub(ne).max(1),
                max_bytes.saturating_sub(nb).max(1),
            );
            // `cut`: the budget is full, resume after this key; `more`: an entry past it exists
            let (mut cut, mut more): (Option<Vec<u8>>, bool) = (None, false);
            let mut emit = |k: &[u8], v: &[u8], cut: &mut Option<Vec<u8>>, more: &mut bool| {
                if cut.is_some() {
                    *more = true;
                    return;
                }
                f(k, v);
                ne += 1;
                nb += k.len() + v.len();
                if ne >= max_entries || nb >= max_bytes {
                    *cut = Some(k.to_vec());
                }
            };
            // the pile's next entry below `bound` (full key in `kb`), unless the runs hold its key: emitted (a removal
            // hides the key); `upto`: also the entry at `bound` itself is taken (returned true when it was there)
            let mut pile_to = |bound: &[u8],
                               upto: bool,
                               kb: &mut Vec<u8>,
                               cut: &mut Option<Vec<u8>>,
                               more: &mut bool,
                               emit: &mut Emit<'_>|
             -> bool {
                while !*more && let Some(ord) = pm.peek_cmp(&lo, bound) {
                    if ord == std::cmp::Ordering::Greater
                        || (ord == std::cmp::Ordering::Equal && !upto)
                    {
                        return false;
                    }
                    let (key, val) = pm.pop();
                    walked += 1;
                    removals += u64::from(val.is_none());
                    kb.truncate(lo.len());
                    kb.extend_from_slice(key);
                    while hp < held.len() && held[hp].as_slice() < kb.as_slice() {
                        hp += 1;
                    }
                    let in_runs = hp < held.len() && held[hp] == *kb;
                    if ord == std::cmp::Ordering::Equal {
                        // the tree/run entry at `bound` is replaced by the pile's unless the runs hold the key
                        if !in_runs && let Some(v) = val {
                            emit(kb, v, cut, more);
                        }
                        return !in_runs;
                    }
                    if !in_runs && let Some(v) = val {
                        emit(kb, v, cut, more);
                    }
                }
                false
            };
            // the tree side walks the request's own cursor (its read-ahead window carries over windows and requests),
            // stopped at the window's end while reading ahead to the range's end
            let range_end = std::mem::replace(&mut cur.end, wend.clone());
            let ra_end = std::mem::replace(&mut cur.ra_end, range_end.clone());
            let r = self.scan_inner(cur, budget.0, budget.1, &mut |tk, tv| {
                if more {
                    return;
                }
                // pile entries below the tree key go out first; one at the key replaces it (or removes it)
                if pile_to(tk, true, &mut kb, &mut cut, &mut more, &mut emit) {
                    return;
                }
                emit(tk, tv, &mut cut, &mut more);
            });
            cur.end = range_end;
            cur.ra_end = ra_end;
            // every tree key below `hi` was emitted by this step: the pile entries below it go out too
            let wdone = matches!(r, Ok(ScanStatus::Done));
            let reach = match &r {
                Ok(ScanStatus::Done) => wend.clone(),
                Ok(ScanStatus::More) | Err(StoreError::Miss) => cur.next.clone(),
                Err(_) => return r,
            };
            pile_to(&reach, false, &mut kb, &mut cut, &mut more, &mut emit);
            // am. 23: a client listing window that walked more removals than it returned entries counts them towards a
            // filing of the object, unless the object is being written (a run of it in RAM: a filing would rewrite leaves
            // the next writes pile up again, am. 17); other scans (the write gate's range count, checks) do not count
            let dead = self.cfg.pile_scan_file
                && cur.measure
                && removals > (ne - ne0) as u64
                && !self.state.runs.any_in(&lo, &hi);
            if let Some(p) = &mut self.pile {
                p.stats.scan_pile_ents += walked;
                p.stats.scan_pile_removals += removals;
                if dead {
                    p.scan_walked(x, removals);
                }
            }
            if more {
                // budget: resume right after the last emitted key (entries past it are scanned again)
                let mut l = cut.expect("a cut precedes more");
                l.push(0);
                cur.next = l;
                cur.done = false;
                return Ok(ScanStatus::More);
            }
            if !wdone {
                // a leaf miss or the tree's budget: the cursor stands where the tree stopped, everything below it is out
                if matches!(r, Err(StoreError::Miss)) {
                    self.pile.as_mut().expect("pile store").stats.scan_miss_tree += 1;
                }
                cur.done = cur.next >= cur.end;
                return r;
            }
            cur.next = wend;
            cur.done = cur.next >= cur.end;
            if cur.done {
                cur.pile_pins.clear();
                return Ok(ScanStatus::Done);
            }
            if cur.next >= hi {
                // past the object: its chunks are not needed again
                cur.pile_pins.clear();
                return Ok(ScanStatus::More);
            }
            if ne >= max_entries || nb >= max_bytes {
                return Ok(ScanStatus::More);
            }
        }
    }

    /// Write gate of a record (before its validation): a tree op of an object with live pile entries waits for the
    /// object's filing (`Miss`), except the removal of its whole omap, which files it as removed: its cutoff becomes the
    /// record's lsn - 1 (pile runs spilled before the record die; runs the record itself logs are newer than the cutoff,
    /// and the removal kills every older run entry of the object before any later spill).
    ///
    /// Only client records pass the gate (`client`): the records of the run and pile maintenance (sys, `MERGE_TOKEN`:
    /// relogs, spills, filings, merges, frees) carry their own cutoffs. A filing's last record can hold its object's
    /// cutoff alone (nothing left to file after the last slice); stripped here as a retried client cutoff, the filing
    /// would be filed in RAM only and the object's pile sections would come back after a crash.
    pub(super) fn pile_gate(&mut self, rec: &mut Record, client: bool) -> Result<()> {
        let Some(p) = self.pile.as_mut() else {
            return Ok(());
        };
        // every record clears what an earlier refused attempt left (`pile_submitted` applies them after any submit)
        p.pending_cuts.clear();
        p.pending_rcuts.clear();
        if !client
            || rec.ops.iter().any(|o| {
                matches!(
                    o,
                    Op::PileSpill { .. } | Op::PileFile(_) | Op::PileFileRef(_)
                )
            })
        {
            return Ok(());
        }
        // a retried record carries the cutoffs of its earlier attempt: they are set again below when still due
        let is_cut = |k: &[u8]| k.len() == 2 + OmapId::LEN && k[..2] == cut_key(OmapId::MIN)[..2];
        rec.ops
            .retain(|o| !matches!(o, Op::Put(k, _) if is_cut(k) || crate::pile::is_rcut_key(k)));
        if p.waiting.is_empty() {
            return Ok(());
        }
        // adr 0815 am. 2: the tree ops of piled objects become runs of the record where they can (no filing first);
        // am. 12: a range removal holding too many keys for that becomes a range cutoff instead
        let ranges = self.pile_ops_to_runs(rec)?;
        let p = self.pile.as_mut().expect("pile store");
        let (mut press, mut clears) = (Vec::new(), Vec::new());
        for op in &rec.ops {
            match op {
                Op::Put(k, _) | Op::Del(k) => {
                    if let Some(id) = omap_id(k)
                        && p.live(id)
                    {
                        press.push(id);
                    }
                }
                Op::DelRange(a, b) => {
                    for id in p.live_in(a, b) {
                        let lo = crate::pile::omap_prefix(id);
                        let mut hi = lo;
                        hi[OMAP_PREFIX_LEN - 1] += 1;
                        if a.as_slice() <= lo.as_slice() && b.as_slice() >= hi.as_slice() {
                            clears.push(id);
                        } else if !ranges.iter().any(|(r, x, y)| *r == id && x == a && y == b) {
                            press.push(id);
                        }
                    }
                }
                _ => {}
            }
        }
        if !press.is_empty() {
            for id in press {
                p.press(id);
            }
            return Err(StoreError::Miss);
        }
        if !clears.is_empty() {
            clears.sort_unstable();
            clears.dedup();
            let at = rec
                .ops
                .iter()
                .position(|o| matches!(o, Op::RunPut(..)))
                .unwrap_or(rec.ops.len());
            let cut = rec.lsn - 1;
            for (i, &id) in clears.iter().enumerate() {
                rec.ops
                    .insert(at + i, Op::Put(cut_key(id), cut.to_le_bytes().to_vec()));
                p.pending_cuts.push((id, cut));
            }
        }
        // am. 12: the range removals left as tree ops record their range cutoffs (the record's lsn - 1: pile runs spilled
        // before the record die in the range; its own runs and every later write are newer). An object cleared whole by
        // the record needs none.
        if !ranges.is_empty() {
            let at = rec
                .ops
                .iter()
                .position(|o| matches!(o, Op::RunPut(..)))
                .unwrap_or(rec.ops.len());
            let cut = rec.lsn - 1;
            let mut n = 0;
            for (id, a, b) in ranges {
                if clears.contains(&id) {
                    continue;
                }
                let lo = crate::pile::omap_prefix(id);
                let mut hi = lo;
                hi[OMAP_PREFIX_LEN - 1] += 1;
                let rc = crate::pile::RangeCut {
                    a: a.get(OMAP_PREFIX_LEN..).unwrap_or_default().to_vec(),
                    b: (b.as_slice() < hi.as_slice()).then(|| b[OMAP_PREFIX_LEN..].to_vec()),
                    cut,
                };
                rec.ops
                    .insert(at + n, Op::Put(crate::pile::rcut_key(id, cut), rc.encode()));
                n += 1;
                p.pending_rcuts.push((id, rc));
            }
        }
        Ok(())
    }

    /// adr 0815 am. 2: the tree ops of an object with live pile entries become one run of the record (the record's runs are
    /// newer than the pile, so the object needs no filing first): puts of inline values, removals, and range removals
    /// inside the object's omap (the keys the range holds now, read with the overlay scan, at most `GATE_RANGE_KEYS`).
    /// Per object, in record order: its tree ops, then its run of the record (newer, it wins), folded into one run that
    /// goes after the record's tree ops. An object with any other op on its omap (a value outside the record, a range
    /// beyond its omap, a removal of its whole omap, a range holding more keys) keeps the old path: its filing first.
    /// A record of run re-logs is left alone. The keys a range holds change only by client records, which are admitted
    /// in order: a record refused later (and so retried) carries its runs, still exact. `Miss`: a leaf or a pile chunk
    /// the scan needs is read first.
    fn pile_ops_to_runs(&mut self, rec: &mut Record) -> Result<Vec<GateRange>> {
        use crate::obj::onode::{V_CINL, V_INLINE};
        use std::collections::{BTreeMap, HashMap};
        if rec
            .ops
            .iter()
            .any(|o| matches!(o, Op::RunPut(r) if r.ord() != 0))
        {
            return Ok(Vec::new());
        }
        let p = self.pile.as_ref().expect("pile store");
        let (mut ids, mut keep_path) = (Vec::new(), Vec::new());
        for op in &rec.ops {
            match op {
                Op::Put(k, v) => {
                    if let Some(id) = omap_id(k)
                        && p.live(id)
                    {
                        ids.push(id);
                        if !matches!(v.first(), Some(&V_INLINE) | Some(&V_CINL)) {
                            keep_path.push(id);
                        }
                    }
                }
                Op::Del(k) => {
                    if let Some(id) = omap_id(k)
                        && p.live(id)
                    {
                        ids.push(id);
                    }
                }
                Op::DelRange(a, b) => {
                    for id in p.live_in(a, b) {
                        ids.push(id);
                        let lo = crate::pile::omap_prefix(id);
                        let mut hi = lo;
                        hi[OMAP_PREFIX_LEN - 1] += 1;
                        let inside = a.as_slice() >= lo.as_slice() && b.as_slice() <= hi.as_slice();
                        let whole = a.as_slice() <= lo.as_slice() && b.as_slice() >= hi.as_slice();
                        if !inside || whole {
                            keep_path.push(id);
                        }
                    }
                }
                _ => {}
            }
        }
        keep_path.sort_unstable();
        keep_path.dedup();
        ids.sort_unstable();
        ids.dedup();
        ids.retain(|id| keep_path.binary_search(id).is_err());
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        // the keys each range removal of a converted object holds now (state before the record)
        let mut ranged: HashMap<usize, Vec<Vec<u8>>> = HashMap::new();
        let mut too_many = Vec::new();
        for (i, op) in rec.ops.iter().enumerate() {
            let Op::DelRange(a, b) = op else { continue };
            let Some(id) = omap_id(a).filter(|id| ids.binary_search(id).is_ok()) else {
                continue;
            };
            let mut keys = Vec::new();
            let mut cur = ScanCursor::new(a, b);
            while !cur.done && keys.len() <= GATE_RANGE_KEYS {
                let left = GATE_RANGE_KEYS + 1 - keys.len();
                if self.scan(&mut cur, left, usize::MAX, &mut |k, _| {
                    keys.push(k.to_vec())
                })? == ScanStatus::Done
                {
                    break;
                }
            }
            if keys.len() > GATE_RANGE_KEYS {
                too_many.push(id);
            }
            ranged.insert(i, keys);
        }
        // am. 12: a range removal holding too many keys, the only omap op of its object in the record, becomes a range
        // cutoff of the gate instead of a filing first (no other op of the object needs ordering against it)
        let mut ranges = Vec::new();
        for op in &rec.ops {
            let Op::DelRange(a, b) = op else { continue };
            let Some(id) = omap_id(a).filter(|id| too_many.contains(id)) else {
                continue;
            };
            let n = rec
                .ops
                .iter()
                .filter(|o| match o {
                    Op::Put(k, _) | Op::Del(k) => omap_id(k) == Some(id),
                    Op::DelRange(x, _) => omap_id(x) == Some(id),
                    Op::RunPut(r) => r.id() == id,
                    _ => false,
                })
                .count();
            if n == 1 {
                ranges.push((id, a.clone(), b.clone()));
            }
        }
        ids.retain(|id| !too_many.contains(id));
        if ids.is_empty() {
            return Ok(ranges);
        }
        let mut fold: BTreeMap<OmapId, BTreeMap<Vec<u8>, Option<Vec<u8>>>> = BTreeMap::new();
        let mut keep = Vec::with_capacity(rec.ops.len());
        for (i, op) in std::mem::take(&mut rec.ops).into_iter().enumerate() {
            let id = match &op {
                Op::Put(k, _) | Op::Del(k) => omap_id(k),
                Op::DelRange(a, _) => omap_id(a),
                Op::RunPut(r) => Some(r.id()),
                _ => None,
            }
            .filter(|id| ids.binary_search(id).is_ok());
            let Some(id) = id else {
                keep.push(op);
                continue;
            };
            let f = fold.entry(id).or_default();
            match op {
                Op::Put(k, v) => {
                    f.insert(k, Some(v));
                }
                Op::Del(k) => {
                    f.insert(k, None);
                }
                Op::DelRange(a, b) => {
                    // the keys the record put earlier in the range, and the ones the state holds there
                    let mine: Vec<Vec<u8>> = f.range(a..b).map(|(k, _)| k.clone()).collect();
                    for k in mine
                        .into_iter()
                        .chain(ranged.remove(&i).unwrap_or_default())
                    {
                        f.insert(k, None);
                    }
                }
                Op::RunPut(r) => {
                    for j in 0..r.len() {
                        let (k, v) = r.entry(j);
                        f.insert(k.to_vec(), (!is_tomb(v)).then(|| v.to_vec()));
                    }
                }
                _ => unreachable!("only omap ops of converted objects are folded"),
            }
        }
        rec.ops = keep;
        for (id, f) in fold {
            let bytes = f
                .iter()
                .map(|(k, v)| k.len() + v.as_ref().map_or(0, Vec::len))
                .sum();
            let mut b = crate::runs::RunBuilder::with_capacity(f.len(), bytes);
            for (k, v) in &f {
                b.push(k, &[], v.as_deref().unwrap_or(&[]), &[]);
            }
            if let Some(r) = b.finish(id) {
                rec.ops.push(Op::RunPut(r));
            }
        }
        self.pile.as_mut().expect("pile store").stats.gate_runs += 1;
        Ok(ranges)
    }

    /// The record the gate passed was submitted: its whole-omap removals file their objects as removed, its range removals
    /// set their range cutoffs (am. 12).
    pub(super) fn pile_submitted(&mut self) {
        if let Some(p) = &mut self.pile {
            for (id, lsn) in std::mem::take(&mut p.pending_cuts) {
                p.set_cut(id, lsn);
            }
            for (id, rc) in std::mem::take(&mut p.pending_rcuts) {
                p.add_rcut(id, rc);
            }
        }
    }

    /// Advance the tiered merge (adr 0815): pick, lease, step, write, commit.
    fn pile_merge(&mut self) {
        let (durable, min_runs) = (self.durable_lsn, self.cfg.pile_merge_runs);
        let p = self.pile.as_mut().expect("pile store");
        if p.merge.is_none() && !p.merge_pick(durable, min_runs) {
            return;
        }
        // keep at least two full chunks of room leased
        while self.pile.as_ref().unwrap().merge.as_ref().unwrap().room()
            < 2 * u64::from(crate::olsm::CHUNK_MAX)
        {
            match self.alloc_sys_upto(crate::olsm::CHUNK_MIN, SPILL_PIECE) {
                Ok((b, n)) => self
                    .pile
                    .as_mut()
                    .unwrap()
                    .merge
                    .as_mut()
                    .unwrap()
                    .sink
                    .pieces
                    .push_back((b, n)),
                Err(_) => break,
            }
        }
        // am. 21: the merge asks the tree whether a removal still hides a key
        let (mut kb, mut out) = (Vec::new(), Vec::new());
        let tree = &mut self.state.tree;
        let mut has = |id: OmapId, k: &[u8]| {
            kb.clear();
            kb.extend_from_slice(&crate::pile::omap_prefix(id));
            kb.extend_from_slice(k);
            out.clear();
            tree.get(&kb, &mut out)
        };
        let drop_removals = self.cfg.pile_merge_drop_removals;
        let r = self
            .pile
            .as_mut()
            .unwrap()
            .merge_step(MERGE_ENTS_PER_POLL, drop_removals.then_some(&mut has));
        match r {
            Ok(MStep::Reads) => self.pile_issue_reads(),
            Ok(MStep::Lease(n)) => {
                if let Ok(b) = self.alloc_sys(n) {
                    self.pile
                        .as_mut()
                        .unwrap()
                        .merge
                        .as_mut()
                        .unwrap()
                        .sink
                        .pieces
                        .push_front((b, n));
                }
            }
            Ok(MStep::Done) => {}
            Err(e) => {
                self.fail(e);
                return;
            }
        }
        self.pile_pump_writes();
        // commit: output complete and landed, no filing reads an input
        let p = self.pile.as_ref().unwrap();
        let m = p.merge.as_ref().unwrap();
        if m.meta.is_none()
            || !m.writes.is_empty()
            || m.inflight > 0
            || p.filing
                .as_ref()
                .is_some_and(|f| f.srcs.iter().any(|s| m.inputs.contains(&s.run)))
        {
            return;
        }
        let desc = m.desc().expect("finished");
        let mut t: Txn<D::Buf> = Txn::new(MERGE_TOKEN);
        t.sys = true;
        t.ops = desc.puts();
        let mut frees = Vec::new();
        for &i in &m.inputs {
            t.ops.push(Op::Del(run_key(i)));
            let (a, b) = obj_range(i);
            t.ops.push(Op::DelRange(a, b));
            frees.extend(p.runs[&i].meta.extents());
        }
        t.frees = frees;
        t.olsm = Some(m.written.clone());
        match self.submit(t) {
            Ok(lsn) => {
                let p = self.pile.as_mut().unwrap();
                let left: Vec<(u64, u32)> =
                    p.merge.as_mut().unwrap().sink.pieces.drain(..).collect();
                p.merge_committed(lsn);
                for (b, n) in left {
                    if n > 0 {
                        self.unreserve(b, n);
                    }
                }
                self.wake = true;
            }
            Err(_) => {
                // retried at a later poll (the written blocks stay reserved)
                self.pile.as_mut().unwrap().stats.merge_refused += 1;
            }
        }
    }

    /// Queue the merge's sealed blocks to the device (above the data floor, like data writes).
    fn pile_pump_writes(&mut self) {
        let floor = self.data_floor();
        let step = self.max_xfer_blk.max(1);
        loop {
            if self.dev.queue_space() <= floor {
                return;
            }
            let Some(m) = self.pile.as_mut().and_then(|p| p.merge.as_mut()) else {
                return;
            };
            let Some((blk, data, crcs)) = m.writes.pop_front() else {
                return;
            };
            let n = data.len() / BLK;
            let take = n.min(step);
            if take < n {
                // a piece of one device write now, the rest stays queued
                m.writes.push_front((
                    blk + take as u64,
                    data.slice(take * BLK..),
                    crcs[take..].to_vec(),
                ));
            }
            let Some(mut buf) = self.dev.try_alloc_io_uninit(take * BLK) else {
                let m = self.pile.as_mut().unwrap().merge.as_mut().unwrap();
                if take < n {
                    m.writes.pop_front();
                }
                m.writes.push_front((blk, data, crcs));
                return;
            };
            buf.copy_from_slice(&data[..take * BLK]);
            match self.dev.submit_write(blk * self.lpb, buf, K_PWRITE) {
                Ok(()) => {
                    let m = self.pile.as_mut().unwrap().merge.as_mut().unwrap();
                    m.inflight += 1;
                    m.written.push(crate::state::Extent {
                        blk,
                        nblk: take as u32,
                        crcs: crcs[..take].iter().copied().collect(),
                    });
                    self.dev_note();
                }
                Err(_) => {
                    let m = self.pile.as_mut().unwrap().merge.as_mut().unwrap();
                    if take < n {
                        m.writes.pop_front();
                    }
                    m.writes.push_front((blk, data, crcs));
                    return;
                }
            }
        }
    }

    /// A merge write landed.
    pub(super) fn pile_write_done(&mut self) {
        if let Some(m) = self.pile.as_mut().and_then(|p| p.merge.as_mut()) {
            m.inflight -= 1;
        }
    }
}

/// The read cache of a pile read kind: 0 the filing, 1 point reads, 2 the merge (if one runs).
fn cache_of(p: &mut crate::pile::Pile, kind: u8) -> Option<&mut crate::pile::ReadCache> {
    match kind {
        0 => Some(&mut p.cache),
        1 => Some(&mut p.gcache),
        _ => p.merge.as_mut().map(|m| &mut m.cache),
    }
}

/// The overlay scan's emitter: an entry, the budget cut (resume after this key) and whether an entry past it exists.
type Emit<'e> = dyn FnMut(&[u8], &[u8], &mut Option<Vec<u8>>, &mut bool) + 'e;

/// Merge of one object's entries over the loaded pile chunks of an overlay window (oldest pile run first, adr 0815 am. 1):
/// ascending user keys, per key the newest run's entry (`None` value: a removal). A min-heap of the chunks' heads. An
/// entry a range cutoff kills in its run (am. 12) reads as a removal: the tree took the range removal, and any later
/// write of the key is in a newer run.
struct PileMerge<'a> {
    srcs: &'a [std::sync::Arc<crate::olsm::run::Chunk>],
    /// Spill cutoff of each source's run, and the object's range cutoffs.
    ups: &'a [u64],
    rc: &'a [crate::pile::RangeCut],
    id: OmapId,
    pos: Vec<usize>,
    heap: std::collections::BinaryHeap<std::cmp::Reverse<(&'a [u8], usize)>>,
}

impl<'a> PileMerge<'a> {
    fn new(
        srcs: &'a [std::sync::Arc<crate::olsm::run::Chunk>],
        ups: &'a [u64],
        rc: &'a [crate::pile::RangeCut],
        id: OmapId,
        from: &[u8],
    ) -> Self {
        debug_assert_eq!(srcs.len(), ups.len());
        let mut m = PileMerge {
            srcs,
            ups,
            rc,
            id,
            pos: srcs.iter().map(|c| c.seek(id, from, false)).collect(),
            heap: Default::default(),
        };
        for j in 0..srcs.len() {
            m.push(j);
        }
        m
    }

    /// Queue chunk `j`'s entry at its position (when it is still of the object).
    fn push(&mut self, j: usize) {
        let c: &'a crate::olsm::run::Chunk = &self.srcs[j];
        let i = self.pos[j];
        if i < c.len() && c.id(i) == self.id {
            self.heap.push(std::cmp::Reverse((c.key(i), j)));
        }
    }

    /// The next entry's full key (`lo` + user key) against `bound`; `None` when the object's entries are out.
    fn peek_cmp(&self, lo: &[u8], bound: &[u8]) -> Option<std::cmp::Ordering> {
        let std::cmp::Reverse((k, _)) = self.heap.peek()?;
        Some(cmp_cat(lo, k, bound))
    }

    /// Take the next key: the newest chunk holding it decides; every chunk at the key moves on.
    fn pop(&mut self) -> (&'a [u8], Option<&'a [u8]>) {
        let std::cmp::Reverse((k, j0)) = self.heap.pop().expect("peeked");
        let mut newest = j0;
        let mut step = vec![j0];
        while let Some(std::cmp::Reverse((k2, j))) = self.heap.peek()
            && *k2 == k
        {
            newest = newest.max(*j);
            step.push(*j);
            self.heap.pop();
        }
        let c: &'a crate::olsm::run::Chunk = &self.srcs[newest];
        let up = self.ups[newest];
        let v = if self.rc.iter().any(|r| r.kills(k, up)) {
            None
        } else {
            c.val_slice(self.pos[newest])
        };
        for j in step {
            self.pos[j] += 1;
            self.push(j);
        }
        (k, v)
    }
}

/// `a ++ b` against `bound`, without building the concatenation.
fn cmp_cat(a: &[u8], b: &[u8], bound: &[u8]) -> std::cmp::Ordering {
    let n = a.len().min(bound.len());
    match a[..n].cmp(&bound[..n]) {
        std::cmp::Ordering::Equal if a.len() <= bound.len() => b.cmp(&bound[a.len()..]),
        std::cmp::Ordering::Equal => std::cmp::Ordering::Greater,
        o => o,
    }
}
