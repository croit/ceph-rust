// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Shard side of the omap LSM engine (adr 0610 phase 2a, am. 3 helper jobs): mount (manifest load, WAL replay into the
//! memtable), the flush / merge driver, run block reads through the [`RunCache`], the manifest txn and the reads the
//! object layer makes.
//!
//! Jobs: one flush and one merge may be in progress at once (slots [`FLUSH`], [`MERGE`]; the flush is started and
//! handed out first). A job is an [`OlsmJob`]: a [`Task`] with its [`Ctx`] (leased blocks, written blocks, supplied input
//! chunks). The owner prepares a round (queues the blocks written so far for its device, leases blocks, reads the
//! chunk the merge missed and the read-ahead), then the round runs on a helper core (multi-core OSD: the job crosses the
//! adr 0534 completion-mesh lane, [`Shard::olsm_take`] / [`Shard::olsm_return`]) or on the owner in bounded steps per
//! poll (single core, helpers stopping). The owner keeps allocation, device IO, the manifest txn and the engine state;
//! the helper does the CPU work (entry encoding, crcs, blooms, page index, k-way merge, chunk checks).
//!
//! Durability: an omap op is durable with its WAL record. The WAL floor ([`Shard::wal_floor`]) stays at the oldest op
//! still only in a memtable, so a checkpoint never releases it. A flush or merge writes its run blocks into reserved
//! extents (nothing references them: a crash leaves free space), waits until every write landed, then submits ONE
//! manifest txn: run records (tree tag [`T_LSM`]), `flushed_lsn`, the written extents (`Txn::olsm`, reserved ->
//! allocated with their block crcs) and the freed merge inputs (`frees`: held until a checkpoint passed them and every
//! reader epoch older than the free ended). The engine state switches at that submit (state is visible from apply):
//! the frozen memtable leaves only once its run is in the manifest record of the same lsn order, so the checkpoint
//! that releases the ring below the new floor always carries the manifest record. Where a round runs changes none of
//! this: the helper never touches the device or the allocator.
//!
//! Memory (adr 0175): the active memtable freezes at `mt_soft` bytes or when the floor it holds pins the checkpoint
//! ring share; while one frozen memtable is in flight and the active one reached `mt_soft`, records with omap ops are
//! refused `Busy` (the caller parks them like any backpressure and retries on store progress; nothing fails or times
//! out). Space debt parks records only while a merge runs and physical headroom is low or a lease has waited
//! since the last GC pick (proposed ADR 0662-omap-physical-pressure-admission). Routine GC still follows its
//! logical space target. The
//! frozen memtable stays in the engine while its flush is away. A job away holds at most its lease of written
//! blocks and its read-ahead of input chunks ([`OlsmDrv::lease_blocks`], [`OlsmDrv::ahead`]).

use super::*;
use crate::olsm::cache::{CheckedStats, RunCache};
use crate::olsm::job::MergeJob;
use crate::olsm::manifest::{KeySpan, ManualPick, RunDesc};
use crate::olsm::manual::{ManualCompactStatus, ManualCompaction};
use crate::olsm::remote::{Ctx, Stop, Task};
use crate::olsm::{ChunkRead, ExtMap, ExtSet, Manifest, Olsm};
use bytes::Bytes;
use std::sync::Arc;

/// Device writes of run blocks (id = job slot).
pub(super) const K_OLSM: u64 = 10 << 56;
/// Device reads of run blocks (id = read part, see [`OlsmDrv::parts`]).
pub(super) const K_OREAD: u64 = 11 << 56;

/// Tree tag of the manifest records: `l R <run id be64>` = [`RunDesc`], `l F` = `flushed_lsn` (le64). Outside the object
/// layer's key space (its tags are listed in `obj::keys`).
pub const T_LSM: u8 = b'l';
const SUB_RUN: u8 = b'R';
const SUB_FLUSHED: u8 = b'F';

/// Key prefix of the run records (`+ run id be64`).
pub const LSM_RUN_PREFIX: [u8; 2] = [T_LSM, SUB_RUN];

fn run_key(id: u64) -> Vec<u8> {
    let mut k = LSM_RUN_PREFIX.to_vec();
    k.extend_from_slice(&id.to_be_bytes());
    k
}

pub(super) const FLUSHED_KEY: [u8; 2] = [T_LSM, SUB_FLUSHED];

/// Job slots.
const FLUSH: usize = 0;
const MERGE: usize = 1;

/// Blocks of one bounded free-space walk per driver pass (`olsm_frag_holes_lt16`; 64 allocator words).
const FRAG_WINDOW: u64 = 4096;

/// A shard without omap writes and engine reads for this long cleans up garbage at the tighter target (adr 0782).
pub(super) const IDLE_GC_NS: u64 = 500_000_000;
/// Minimum start spacing for routine density merges; idle and pressure retain their existing policy.
const DENSITY_GC_INTERVAL_NS: u64 = 1_000_000_000;

/// Current and previous one-second buckets: listing work expires after 1–2 seconds.
const DENSITY_READ_BUCKET_NS: u64 = 1_000_000_000;
const DENSITY_READ_MIN_SKIPPED: u64 = 4096;
/// At least half of visited keys must be point tombstones.
const DENSITY_READ_SHARE_DENOMINATOR: u64 = 2;

#[derive(Debug, Default, Clone, Copy)]
struct DensityReads {
    epoch: u64,
    current: [u64; 2], // visited, skipped
    previous: [u64; 2],
}

impl DensityReads {
    fn advance(&mut self, now: u64) {
        let epoch = now / DENSITY_READ_BUCKET_NS;
        if epoch != self.epoch {
            self.previous = if epoch == self.epoch.saturating_add(1) {
                self.current
            } else {
                [0; 2]
            };
            self.current = [0; 2];
            self.epoch = epoch;
        }
    }

    fn counts(mut self, now: u64) -> [u64; 2] {
        self.advance(now);
        std::array::from_fn(|i| self.current[i].saturating_add(self.previous[i]))
    }

    fn allowed(self, now: u64) -> bool {
        let [visited, skipped] = self.counts(now);
        skipped >= DENSITY_READ_MIN_SKIPPED
            && skipped.saturating_mul(DENSITY_READ_SHARE_DENOMINATOR) >= visited
    }

    fn record(&mut self, now: u64, visited: u64, skipped: u64) {
        self.advance(now);
        self.current[0] = self.current[0].saturating_add(visited);
        self.current[1] = self.current[1].saturating_add(skipped);
    }
}

/// A flush or merge of one shard as it crosses cores (adr 0534 lane): no store, allocator or device handle inside.
#[derive(Debug)]
pub struct OlsmJob {
    id: CompactionId,
    slot: u8,
    task: Task,
    cx: Ctx,
    /// A store error of the round (corrupt input chunk); the owner fails the shard with it.
    err: Option<StoreError>,
}

impl OlsmJob {
    fn new(id: CompactionId, slot: u8, task: Task) -> OlsmJob {
        OlsmJob {
            id,
            slot,
            task,
            cx: Ctx::default(),
            err: None,
        }
    }

    pub fn id(&self) -> CompactionId {
        self.id
    }

    /// One bounded slice of the round (at most one output chunk sealed or moved). `true` = the round ended (finished,
    /// or the owner must lease blocks / supply a chunk): send the job back.
    pub fn step(&mut self) -> bool {
        if self.err.is_some() {
            return true;
        }
        match self.task.round(&mut self.cx, 1) {
            Ok(Stop::Budget) => false,
            Ok(Stop::Done | Stop::Owner) => true,
            Err(e) => {
                self.err = Some(e);
                true
            }
        }
    }
}

/// A run block read in flight, in parts of at most the device transfer size.
#[derive(Debug)]
struct Rd {
    blk: u64,
    nblk: u32,
    /// Parts of at most the transfer size; `sent` of them are submitted.
    n: usize,
    sent: usize,
    left: usize,
    /// One part: its buffer, zero-copy. More parts: each is copied into `asm` as it lands and its DMA buffer freed, so
    /// a read never holds more than one transfer of in-flight IO memory while it waits for the next (adr 0175 am. 4).
    one: Option<Bytes>,
    asm: Vec<u8>,
    epoch: u64,
    to: ReadTo,
}

/// Where a completed run block read goes.
#[derive(Clone, Copy, Debug)]
enum ReadTo {
    /// The run cache (object layer reads), with the cache token.
    Cache(u64),
    /// Speculative cache read, retaining the slot accounting until the last part lands.
    Prefetch(u64),
    /// A job's input chunk: the slot, the job and the extent. A completion after the job left the slot is dropped (the
    /// extent may be freed and rewritten by then).
    Job(usize, CompactionId, (u64, u32)),
}

/// Counters (`ShardStats::olsm`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OlsmStats {
    pub merge_counts: crate::olsm::job::MergeCounts,
    pub debt_mergeable_groups: u64,
    pub debt_candidate_bytes: u64,
    pub debt_locked_groups: u64,
    pub debt_locked_bytes: u64,

    pub debt: u64,
    pub debt_tier0: u64,
    pub debt_excess: u64,
    pub debt_tiers: u64,
    pub debt_state: u64,
    pub debt_deadline_ns: u64,
    pub debt_unit_delay_ns: u64,
    pub debt_transitions: u64,
    pub debt_delayed_txns: u64,
    pub debt_stopped_txns: u64,
    pub debt_refusals: u64,
    pub debt_slow_ns: u64,
    pub debt_stopped_ns: u64,
    pub debt_wait_ns: u64,
    pub debt_no_merge_ns: u64,
    pub debt_admitted_bytes: u64,

    pub list: crate::olsm::read::ListCounts,
    pub flushes: u64,
    pub merges: u64,
    pub written_blocks: u64,
    pub freed_blocks: u64,
    /// Lease attempts that found no space (below the sys floor or held for a checkpoint).
    pub alloc_waits: u64,
    /// Manifest txns refused (Busy / WalFull / Miss) and resubmitted.
    pub man_retries: u64,
    pub man_wal_full: u64,
    pub man_busy: u64,
    pub man_miss: u64,
    pub man_oldest_ns: u64,
    pub floor_pinned_blocks: u64,
    pub floor_credit_blocks: u64,
    pub floor_credit_used: u64,
    /// Records with omap ops refused while the memtables were full (`busy[10]`).
    pub throttled: u64,
    /// Omap records refused under physical pressure while space debt and a merge were present (`busy[10]`).
    pub space_throttled: u64,
    pub reads: u64,
    pub read_blocks: u64,
    /// Run block cache lookups classified for the checked-page rate ([`CheckedStats`]).
    pub checked: CheckedStats,
    /// Job rounds handed to a helper core / run on the owner.
    pub helper_rounds: u64,
    pub inline_rounds: u64,
    /// Garbage-driven merges installed and the fence-only garbage they rewrote away.
    pub gc_merges: u64,
    /// Garbage-driven jobs that atomically installed a bounded prefix and retained suffix runs.
    pub gc_prefixes: u64,
    /// Finished merges whose manifest txn the store refused as too large: dropped unpublished (run set unchanged),
    /// later merges take at most half its inputs, none when even a one-run merge did not fit ([`Shard::olsm_refused`]).
    pub merges_refused: u64,
    /// Unpublished merge outputs discarded for allocation exhaustion.
    pub merge_discards: u64,
    /// Garbage-driven merges picked because the shard was idle (adr 0782): no omap write or engine read for
    /// [`IDLE_GC_NS`], tighter target [`crate::olsm::manifest::GC_AMP_PRESSURE`].
    pub idle_gc_picks: u64,
    pub idle_tombstone_flushes: u64,
    pub density_gc_picks: u64,
    pub tombstone_flushes_foreground: u64,
    pub density_gc_picks_routine: u64,
    /// Gate-closed episodes per shard that suppressed a viable routine density pick, counted once.
    pub density_gc_routine_gated: u64,
    pub tombstone_flush_quiescent: u64,
    /// Memtable generations with an eligible size-floor flush suppressed by the read gate, counted once
    /// without another flush trigger due.
    pub tombstone_flush_gated: u64,
    pub gc_bytes_reclaimed: u64,
    /// Chunks shorter than [`crate::olsm::CHUNK_MAX`] blocks written by flush/merge (the chunk-to-extent path).
    pub chunks_lt16: u64,
    /// Gauges of the last driver pass.
    pub space_live_bytes: u64,
    pub space_used_bytes: u64,
    pub space_garbage_bytes: u64,
    pub frag_holes_lt16: u64,
    pub runs: u64,
    pub mem_bytes: u64,
    /// Partitions and candidates the merge selection looked at (adr 0610 am. 6): the owner's pick cost.
    pub pick_visits: u64,
    pub scan_prefetch: crate::olsm::cache::PrefetchStats,
    pub scan_prefetch_inflight_slots: u64,
    /// Mode gauges (0 or 1 per shard). Store counters sum fixed/adaptive shard counts and logical
    /// future-chunk windows across shards; disabled shards contribute zero. Grow/shrink counts are actual changes.
    pub scan_prefetch_fixed: u64,
    pub scan_prefetch_adaptive: u64,
    pub scan_prefetch_window: u64,
    pub scan_prefetch_grows: u64,
    pub scan_prefetch_shrinks: u64,
}

/// One job slot.
#[derive(Debug, Default)]
struct Slot {
    manual: bool,
    /// Drain output IO before releasing an unpublished manual merge's extents.
    no_space: bool,
    lease_no_space: bool,
    manifest_bytes: Option<usize>,
    blocked_since: Option<u64>,
    blocked_logged: bool,
    /// The job while on the owner (`None` while away or when the slot is free).
    job: Option<Box<OlsmJob>>,
    /// The job is on a helper core.
    away: Option<CompactionId>,
    /// The round is prepared (lease and needed chunk present): hand it out or step it.
    ready: bool,
    /// Something changed for the job on the owner (new, returned, a chunk read completed, a lease or read waits for
    /// room, helpers switched): prepare it at the next driver pass.
    wake: bool,
    /// Extents the job wrote (for its manifest txn).
    written: Vec<Extent>,
    /// Writes of the job in the driver queue / in flight.
    queued: usize,
    w_inflight: usize,
    /// Input chunk reads in flight, and completed ones not handed to the job yet.
    reads: ExtSet,
    pre: ExtMap<Bytes>,
    /// Reused supply scratch. Keep `want` in miss/read-ahead order for queue admission.
    want: Vec<(u64, u32)>,
    keep: ExtSet,
    /// Blocks the job has leased (gauge `olsm_space_used_bytes`; the helper never allocates, so this stays the value of
    /// the last owner-side prepare).
    lease: u32,
    /// Heap bytes of the job's output builders ([`Task::meta_bytes`]) at the last owner-side prepare.
    meta: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lease {
    Ready,
    Wait,
    NoSpace,
}

impl Slot {
    fn free(&self) -> bool {
        self.job.is_none() && self.away.is_none()
    }
    /// The job in the slot, on the owner or away.
    fn id(&self) -> Option<CompactionId> {
        self.job.as_ref().map(|j| j.id).or(self.away)
    }
    fn landed(&self) -> bool {
        self.queued == 0 && self.w_inflight == 0
    }
}

#[derive(Debug)]
pub(super) struct OlsmDrv {
    pub(super) debt: crate::debt::Controller,
    manual: Option<ManualCompaction>,
    slots: [Slot; 2],
    /// Run block writes not submitted yet (each at most the device transfer size), with their slot.
    wq: VecDeque<(u64, Bytes, usize)>,
    pub(super) write_wait: Option<WriteWait>,
    pub(super) cache: RunCache,
    /// The run cache's own share of the shard's cache budget (`mem / 2`); it may borrow more from the tree budget.
    own_cap: usize,
    /// The unused memtable reserve and data cache floor the run cache may borrow, as of the last fit (am. 6).
    slack: usize,
    /// Reads not started yet (no device queue room for all their parts), in order: `(blk, nblk, to, reader pin)`, sent
    /// at a later driver pass ([`Shard::olsm_send`]).
    unsent: VecDeque<(u64, u32, ReadTo, u64)>,
    /// Reads in flight by read id.
    rds: HashMap<u64, Rd>,
    /// The read whose parts are being submitted, one DMA buffer each ([`Shard::olsm_send`]).
    sending: Option<u64>,
    next_rd: u64,
    /// Read part tag -> (read id, part index).
    parts: HashMap<u64, (u64, usize)>,
    next_part: u64,
    prefetch_slots: usize,
    /// Actual outstanding speculative parts; admission retains all parts until the whole chunk lands.
    prefetch_pending_parts: usize,
    adaptive: crate::olsm::cache::AdaptivePrefetch,
    /// Freeze size of the active memtable (bytes, [`Memtable::bytes`]).
    pub(super) mt_soft: usize,
    /// Admission refused a record for ring room while a memtable holds the WAL floor: freeze it at the next driver pass
    /// (one pass: refused records ask again every poll).
    pub(super) want_freeze: bool,
    pub(super) mount_flush: bool,
    /// Rounds go to helper cores (set per poll by the OSD: more than one core, not stopping).
    helpers: bool,
    /// `alloc_waits` at the last space-pressure GC pick (`alloc_waits` grew => pressure).
    gc_wait_mark: u64,
    /// After a space discard, retry ordinary merges only once pressure subsides.
    merge_space_backoff: bool,
    /// Inputs a merge takes at most since a manifest txn was refused as too large (`usize::MAX`: none was;
    /// [`Shard::olsm_refused`]). `0`: even a one-run merge is too large, so merging stopped (reported once).
    refused_inputs: usize,
    /// Blocks of the largest demand chunk read refused for queue room since the last wake (0: none): its reader waits in
    /// `miss_wait` with no read of its own in flight, so the first driver pass with that room wakes the shard.
    room_wait: u32,
    /// A demand chunk read was started since [`Shard::olsm_take_demand_read`]: a refused engine call that started none
    /// only waits for reads an earlier call issued.
    demand_read: bool,
    /// Cursor and accumulator of the bounded free-run walk behind `olsm_frag_holes_lt16`.
    frag_cursor: u64,
    frag_acc: u64,
    /// Engine reads of the object layer ([`Shard::olsm_with`] calls): with the newest omap LSN, the foreground
    /// signature of the idle cleanup (adr 0782).
    fg_reads: u64,
    /// Foreground signature last seen by the driver ([`Shard::olsm_fg_sig`]) and since when; `None` until the first
    /// driver pass after mount, so the idle period starts there, not at the clock's origin.
    idle_sig: Option<[u64; 4]>,
    idle_since: u64,
    /// Reporting only: the active memtable has already counted a suppressed size-floor flush.
    tombstone_flush_gated: bool,
    density_reads: DensityReads,
    read_consolidation: crate::olsm::consolidation::ReadConsolidation,
    density_next_ns: u64,
    /// Bounded range-coverage probes and flush starts are at least one second apart.
    range_probe_next_ns: u64,
    range_probe_bytes: u64,
    range_probe_lsn: u64,
    /// Revisit the fallback once its deadline expires, even if foreground reads all hit cache.
    density_waiting: bool,
    /// An idle garbage-driven pick was tried since the signature or the run set last changed.
    pub(super) idle_tried: bool,
    pub(super) stats: OlsmStats,
}

impl OlsmDrv {
    /// Bytes the run cache holds above its own share and the borrowed unused shares of the memtables and the data cache
    /// floor (am. 6): what it takes of the lendable tree budget, the data cache's competitor for that budget.
    pub(super) fn borrowed(&self) -> u64 {
        self.cache.bytes().saturating_sub(self.own_cap + self.slack) as u64
    }

    /// Size the run block cache from `lend` bytes of the tree page budget (adr 0633 am. 5) and `slack` bytes of shares
    /// their owners do not use now (am. 6: the memtables' room below their reserve, the data cache's unused floor): a
    /// smaller share evicts at once, so an idle read-hot cache gives its borrow back. Returns whether it evicted.
    fn fit_cache(&mut self, lend: u64, slack: u64) -> bool {
        let before = self.cache.bytes();
        self.slack = slack as usize;
        self.cache
            .set_cap(self.own_cap + lend as usize + slack as usize);
        self.cache.bytes() != before
    }

    /// `mem` = bytes for both memtables and the run block cache: each memtable up to a quarter, the cache a half.
    pub(super) fn new(mem: usize, wal_bytes: usize) -> OlsmDrv {
        OlsmDrv {
            debt: Default::default(),
            manual: None,
            slots: Default::default(),
            wq: VecDeque::new(),
            write_wait: None,
            cache: RunCache::new(mem / 2),
            own_cap: mem / 2,
            slack: 0,
            unsent: VecDeque::new(),
            rds: HashMap::new(),
            sending: None,
            next_rd: 0,
            parts: HashMap::new(),
            next_part: 0,
            prefetch_slots: 0,
            prefetch_pending_parts: 0,
            adaptive: Default::default(),
            // the memtable's ops sit in the ring: a quarter of it leaves room for the frozen one and other records
            mt_soft: (mem / 4).min(wal_bytes / 4).max(1),
            want_freeze: false,
            mount_flush: false,
            helpers: false,
            gc_wait_mark: 0,
            merge_space_backoff: false,
            refused_inputs: usize::MAX,
            room_wait: 0,
            demand_read: false,
            frag_cursor: 0,
            frag_acc: 0,
            fg_reads: 0,
            idle_sig: None,
            idle_since: 0,
            tombstone_flush_gated: false,
            density_reads: Default::default(),
            read_consolidation: Default::default(),
            density_next_ns: 0,
            range_probe_next_ns: 0,
            range_probe_bytes: 0,
            range_probe_lsn: 0,
            density_waiting: false,
            idle_tried: false,
            stats: OlsmStats::default(),
        }
    }

    /// Blocks leased to a job per round: the chunks the device queue takes above the WAL floor (what one inline step
    /// wrote at most before), so a round's written blocks go out in about one queue fill; at most one flush unit
    /// (`mt_soft` = n0): the engine's space slack holds about one n0 per job in flight (adr 0610 am. 5), and a
    /// reservation larger than the job's output only takes space from the shard.
    fn lease_blocks<D: BlockDev>(&self, sh: &Shard<D>) -> u32 {
        let chunks = sh.dev.queue_depth().saturating_sub(sh.data_floor()).max(1);
        let queue = chunks * crate::olsm::CHUNK_TARGET / BLK;
        queue
            .min(self.mt_soft.div_ceil(BLK))
            .max(crate::olsm::CHUNK_MAX as usize) as u32
    }

    /// Read-ahead per merge input (chunks): the same queue share split over the inputs.
    fn ahead<D: BlockDev>(sh: &Shard<D>, inputs: usize) -> usize {
        (sh.dev.queue_depth().saturating_sub(sh.data_floor()) / inputs.max(1)).max(1)
    }
}

/// Object layer reads through the run cache (a miss queues the read).
struct Io<'a, D: BlockDev> {
    sh: &'a mut Shard<D>,
    d: &'a mut OlsmDrv,
}

impl<D: BlockDev> ChunkRead for Io<'_, D> {
    fn list_read(&mut self, id: crate::obj::keys::OmapId, key: &Bytes, keys: u64) {
        if self.sh.cfg.olsm_read_consolidation {
            self.d
                .read_consolidation
                .record(self.sh.poll_now, id, key, keys);
            if self.d.read_consolidation.due(self.sh.poll_now) {
                self.sh.wake = true;
            }
        }
    }

    fn list_counts(&mut self, counts: crate::olsm::read::ListCounts) {
        let was_allowed = self.d.density_reads.allowed(self.sh.poll_now);
        self.d
            .density_reads
            .record(self.sh.poll_now, counts.keys, counts.point_tombstones);
        if !was_allowed && self.d.density_reads.allowed(self.sh.poll_now) {
            // Cached listings must wake a picker whose failed pick was cached with the gate closed.
            self.sh.wake = true;
        }
        self.d.stats.list.keys += counts.keys;
        self.d.stats.list.point_tombstones += counts.point_tombstones;
        self.d.stats.list.shadowed_versions += counts.shadowed_versions;
    }
    fn scan_prefetch(&self) -> bool {
        self.sh.cfg.omap_scan_prefetch
    }
    fn scan_prefetch_chunks(&self) -> usize {
        if self.sh.cfg.omap_scan_prefetch_adaptive {
            self.d.adaptive.window
        } else {
            self.sh.cfg.omap_scan_prefetch_chunks
        }
    }
    fn prefetch(&mut self, blk: u64, nblk: u32) {
        self.adapt();
        if !self.scan_prefetch() || self.d.cache.overlaps(blk, nblk) {
            return;
        }
        if !self.sh.olsm_prefetch_room(self.d, nblk) {
            self.d.cache.prefetch_stats.throttled += 1;
            return;
        }
        if let Some(tok) = self.d.cache.start_prefetch(blk, nblk) {
            self.d.prefetch_slots += nblk.div_ceil(self.sh.max_xfer_blk as u32) as usize;
            self.sh.olsm_read(self.d, blk, nblk, ReadTo::Prefetch(tok));
        }
    }
    fn read(&mut self, blk: u64, nblk: u32) -> Result<Bytes> {
        self.read_checked(blk, nblk).map(|(b, _)| b)
    }
    fn checked(&mut self, blk: u64, nblk: u32) {
        self.d.cache.checked(blk, nblk);
    }
    fn read_checked(&mut self, blk: u64, nblk: u32) -> Result<(Bytes, bool)> {
        if let Some(hit) = self.d.cache.get_checked(blk, nblk) {
            self.adapt();
            return Ok(hit);
        }
        Err(self.miss(blk, nblk))
    }
    fn with_checked<R>(
        &mut self,
        blk: u64,
        nblk: u32,
        f: impl FnOnce(&[u8], bool) -> R,
    ) -> Result<R> {
        if let Some(r) = self.d.cache.with_checked(blk, nblk, f) {
            self.adapt();
            return Ok(r);
        }
        Err(self.miss(blk, nblk))
    }
}

impl<D: BlockDev> Io<'_, D> {
    /// A cache miss on `[blk, blk + nblk)`: wait for its read-ahead or start the demand read.
    fn miss(&mut self, blk: u64, nblk: u32) -> StoreError {
        self.d.cache.prefetch_wait(blk, nblk);
        self.adapt();
        if !self.d.cache.pending(blk, nblk) {
            if self.sh.olsm_read_room(nblk) {
                let tok = self.d.cache.start(blk, nblk);
                self.sh.olsm_read(self.d, blk, nblk, ReadTo::Cache(tok));
                self.d.demand_read = true;
            } else {
                self.d.room_wait = self.d.room_wait.max(nblk);
            }
        }
        StoreError::Miss
    }
}

impl<D: BlockDev> Io<'_, D> {
    fn adapt(&mut self) {
        if !self.sh.cfg.omap_scan_prefetch || !self.sh.cfg.omap_scan_prefetch_adaptive {
            return;
        }
        let demand = crate::olsm::CHUNK_MAX.div_ceil(self.sh.max_xfer_blk as u32) as usize;
        // Discount our outstanding hints: their own half-share exhaustion is admission, not global pressure.
        let io_pressure = self
            .sh
            .dev
            .queue_space()
            .saturating_add(self.d.prefetch_pending_parts)
            < self.sh.data_floor() + demand;
        let memory_pressure = self.d.cache.demand_pressure(crate::olsm::CHUNK_TARGET);
        self.d.adaptive.observe(
            self.d.cache.prefetch_stats,
            self.sh.cfg.omap_scan_prefetch_max_chunks,
            self.sh.read_admission_waiting || io_pressure || memory_pressure,
        );
    }
}

/// Blocking run reads (mount, fsck).
pub(crate) struct SioRead<'a, 'b, D: BlockDev, C: Clock>(pub &'a mut Sio<'b, D, C>);

impl<D: BlockDev, C: Clock> ChunkRead for SioRead<'_, '_, D, C> {
    fn read(&mut self, blk: u64, nblk: u32) -> Result<Bytes> {
        self.0.read_one(blk, nblk).map(Bytes::from)
    }
}

/// Mount: the manifest records of the tree and the engine with the replayed ops above `flushed_lsn`.
pub(super) fn mount_olsm<D: BlockDev, C: Clock>(
    io: &mut Sio<D, C>,
    state: &mut State,
    n0: u64,
) -> Result<Olsm> {
    let ops = state.olsm_replay.take().unwrap_or_default();
    let (lo, hi) = ([T_LSM], [T_LSM + 1]);
    let mut cur = ScanCursor::new(&lo, &hi);
    let (mut descs, mut flushed, mut bad) = (Vec::new(), 0u64, false);
    loop {
        let r = state.tree.scan(
            &mut cur,
            1 << 16,
            usize::MAX,
            &mut |k, v| match (k.get(1), k.len()) {
                (Some(&SUB_RUN), 10) => match RunDesc::decode(v) {
                    Ok(d) if d.id.to_be_bytes() == k[2..] => descs.push(d),
                    _ => bad = true,
                },
                (Some(&SUB_FLUSHED), 2) if v.len() == 8 => {
                    flushed = u64::from_le_bytes(v.try_into().expect("8 bytes"))
                }
                _ => bad = true,
            },
        );
        match r {
            Ok(ScanStatus::Done) => break,
            Ok(ScanStatus::More) => {}
            Err(StoreError::Miss) => crate::state::fill_blocking(&mut state.tree, io)?,
            Err(e) => return Err(e),
        }
    }
    if bad {
        return Err(StoreError::Corrupt(
            "olsm: malformed manifest record".into(),
        ));
    }
    let man = Manifest::mount(n0, flushed, &descs, &mut SioRead(io))?;
    let mut o = Olsm::new(man);
    for (lsn, op) in ops.iter().filter(|(l, _)| *l > flushed) {
        op.apply(&mut o.active, *lsn);
    }
    state.tree.shrink();
    Ok(o)
}

impl<D: BlockDev> Shard<D> {
    /// Capture only owner-resident generation boundaries. The poll driver scans
    /// the manifest and hands normal flush and merge rounds to helpers.
    pub(crate) fn olsm_start_manual(&mut self, job_id: u64, spans: Arc<[KeySpan]>) {
        let (Some(d), Some(o)) = (&mut self.ol, &self.state.olsm) else {
            unreachable!("manual compaction requires a native omap mount");
        };
        debug_assert!(!d.manual.as_ref().is_some_and(ManualCompaction::is_active));
        let flush_lsn = std::iter::once(&o.active)
            .chain(o.frozen.as_deref())
            .filter(|m| spans.iter().any(|span| m.may_overlap(span)))
            .map(crate::olsm::Memtable::lsn_hi)
            .max();
        let frontier = if spans.is_empty() {
            0
        } else {
            o.man.next_run_id - 1
        };
        let mut manual = ManualCompaction::new(job_id, self.dir.shard, spans, frontier, flush_lsn);
        if let Some(e) = &self.failed {
            manual.fail(e.to_string());
        } else if self.read_only {
            manual.fail("read-only mount".into());
        } else if frontier == 0 {
            manual.advance(self.durable_lsn);
        }
        d.manual = Some(manual);
        self.wake = true;
    }

    pub(crate) fn olsm_manual_status(&self) -> Option<ManualCompactStatus> {
        self.ol
            .as_ref()?
            .manual
            .as_ref()
            .map(ManualCompaction::status)
    }

    pub(crate) fn olsm_manual_active(&self) -> bool {
        self.ol
            .as_ref()
            .and_then(|d| d.manual.as_ref())
            .is_some_and(ManualCompaction::is_active)
    }

    pub(crate) fn olsm_manual_fail(&mut self, error: &StoreError) {
        if let Some(m) = self.ol.as_mut().and_then(|d| d.manual.as_mut()) {
            m.fail(error.to_string());
        }
    }

    /// Lsn of the oldest omap op only in a memtable or not yet published by an
    /// external engine (`None`: nothing buffered).
    pub(super) fn olsm_floor(&self) -> Option<u64> {
        #[cfg(feature = "splinterdb")]
        if let Some(mem) = &self.state.splinter_mem {
            let floor = mem.floor();
            // A pipelined flush drops its frozen table when applied, before its
            // durability barrier: until published, the marker holds the ring.
            return if self
                .splinter
                .as_ref()
                .is_some_and(|s| s.client.flushed.is_some() || s.client.durable_pending())
            {
                let marker = self
                    .state
                    .olsm
                    .as_ref()
                    .expect("SplinterDB manifest")
                    .man
                    .flushed_lsn;
                Some(floor.unwrap_or(u64::MAX).min(marker.saturating_add(1)))
            } else {
                floor
            };
        }
        #[cfg(feature = "rocksdb")]
        if let Some(mem) = &self.state.rocks_mem {
            let floor = mem.floor();
            // Applied batches leave the frozen table before they are persisted
            // (ADR 0747): until published, the marker holds the ring.
            return if self
                .rocks
                .as_ref()
                .is_some_and(|r| r.client.flushed.is_some() || r.client.unpersisted())
            {
                let marker = self
                    .state
                    .olsm
                    .as_ref()
                    .expect("RocksDB manifest")
                    .man
                    .flushed_lsn;
                Some(floor.unwrap_or(u64::MAX).min(marker.saturating_add(1)))
            } else {
                floor
            };
        }
        self.state.olsm.as_ref().and_then(olsm_floor_of)
    }

    /// Something to drive: a job on the owner, writes, reads (in flight, waiting for queue room or DMA memory)
    /// or a due freeze.
    pub(super) fn olsm_busy(&self) -> bool {
        #[cfg(feature = "splinterdb")]
        if self.splinter.is_some() {
            return self.splinter_busy();
        }
        #[cfg(feature = "rocksdb")]
        if self.rocks.is_some() {
            return self.rocks_busy();
        }
        let (Some(d), Some(o)) = (&self.ol, &self.state.olsm) else {
            return false;
        };
        d.slots.iter().any(|s| {
            s.wake
                || !s.landed()
                || !s.reads.is_empty()
                || s.job.as_ref().is_some_and(|j| j.task.done())
        }) || d.manual.as_ref().is_some_and(ManualCompaction::is_active)
            || !d.rds.is_empty()
            || !d.unsent.is_empty()
            || d.room_wait > 0
            || self.olsm_freeze_due(d, o)
            || self.olsm_idle_gc_due(d, o)
            || self.olsm_range_probe_due(d, o)
            || self.olsm_read_consolidation_due(d, o)
            || d.debt.transition_pending
                && d.debt
                    .last_log
                    .is_none_or(|t| self.poll_now.saturating_sub(t) >= 1_000_000_000)
            || d.debt.state == crate::debt::State::Stopped
                && d.debt
                    .last_log
                    .is_none_or(|t| self.poll_now.saturating_sub(t) >= 30_000_000_000)
            || (self.cfg.olsm_tombstone_cleanup
                && d.density_waiting
                && d.slots[MERGE].free()
                && self.poll_now >= d.density_next_ns)
    }

    /// Foreground activity of the shard: newest omap LSN, engine reads, client txns, object-layer device reads.
    fn olsm_fg_sig(&self, d: &OlsmDrv, o: &Olsm) -> [u64; 4] {
        [
            o.active.lsn_hi(),
            d.fg_reads,
            self.fg_txns,
            self.fg_dev_reads,
        ]
    }

    /// Idle cleanup (adr 0782): the shard took no client txn, omap write, engine read or object-layer device read for
    /// [`IDLE_GC_NS`], no job
    /// runs, and no garbage-driven pick was tried since: the next driver pass picks at the space-pressure target (the
    /// tighter [`crate::olsm::manifest::GC_AMP_PRESSURE`]). One try per idle period and per installed merge, so an idle
    /// shard with nothing due returns to its quiescent poll.
    pub(super) fn olsm_idle_gc_due(&self, d: &OlsmDrv, o: &Olsm) -> bool {
        !d.idle_tried
            && d.slots.iter().all(|s| s.free())
            && o.frozen.is_none()
            && d.idle_sig == Some(self.olsm_fg_sig(d, o))
            && self.poll_now.saturating_sub(d.idle_since) >= IDLE_GC_NS
    }

    fn olsm_read_consolidation_due(&self, d: &OlsmDrv, o: &Olsm) -> bool {
        self.cfg.olsm_read_consolidation
            && d.slots[MERGE].free()
            && !d.manual.as_ref().is_some_and(ManualCompaction::is_active)
            && d.debt.state == crate::debt::State::Normal
            && d.stats.alloc_waits == d.gc_wait_mark
            && self.state.alloc.n_free() * BLK as u64 >= o.man.slack()
            && d.read_consolidation.due(self.poll_now)
    }

    fn olsm_range_probe_due(&self, d: &OlsmDrv, o: &Olsm) -> bool {
        self.cfg.olsm_tombstone_cleanup
            && o.frozen.is_none()
            && d.slots[FLUSH].free()
            && self.poll_now >= d.range_probe_next_ns
            && o.active.ranges_quiescent(self.poll_now)
    }

    fn olsm_range_flush_target(d: &OlsmDrv) -> u64 {
        (d.mt_soft as u64 / 4).max(8 << 20)
    }

    pub(super) fn olsm_freeze_due(&self, d: &OlsmDrv, o: &Olsm) -> bool {
        o.frozen.is_none()
            && !o.active.is_empty()
            && (o.active.bytes() >= d.mt_soft
                || d.manual.as_ref().and_then(|m| m.flush_lsn).is_some_and(|lsn| o.active.lsn_lo() <= lsn)
                || (self.cfg.olsm_tombstone_cleanup
                    && o.active.foreground_tombstone_flush(d.mt_soft, self.poll_now, d.density_reads.allowed(self.poll_now)).is_some())
                || d.want_freeze
                // `o` is the engine itself: during a driver step it is detached from the state, so `olsm_floor` and
                // `wal_floor` cannot see it
                || olsm_floor_of(o).is_some_and(|f| {
                    self.state.runs.floor().is_none_or(|r| r >= f)
                        && self.floor_blocks_at(f) * 100
                            >= self.dir.wal_blocks * self.cfg.ckpt_wal_pct as u64
                }))
    }

    /// Admission (`validate`): omap records wait for a full active plus frozen memtable, or for a running merge
    /// with logical space debt under physical pressure. `Some(false)` identifies the memory refusal;
    /// `Some(true)` identifies the space refusal. Logical debt alone remains a background-GC trigger.
    pub(super) fn olsm_throttled(&self, rec: &Record) -> Option<bool> {
        let (Some(d), Some(o)) = (&self.ol, &self.state.olsm) else {
            return None;
        };
        if !rec.ops.iter().any(|x| matches!(x, Op::Omap(_))) {
            return None;
        }
        #[cfg(feature = "splinterdb")]
        if let Some(mem) = &self.state.splinter_mem {
            return (mem.frozen.is_some() && mem.active.bytes() >= d.mt_soft).then_some(false);
        }
        #[cfg(feature = "rocksdb")]
        if let Some(mem) = &self.state.rocks_mem {
            return (mem.frozen.is_some() && mem.active.bytes() >= d.mt_soft).then_some(false);
        }
        if o.frozen.is_some() && o.active.bytes() >= d.mt_soft {
            return Some(false);
        }
        // Protect two slack units for foreground admission; the GC urgency arm below uses one. This earlier
        // admission boundary leaves another slack unit for work already admitted and reclamation in flight.
        // A lease wait since the last GC pick also establishes pressure. See the proposed physical-pressure ADR.
        let short = d.stats.alloc_waits > d.gc_wait_mark
            || self.state.alloc.n_free() * (BLK as u64) < 2 * o.man.slack();
        (short && !d.slots[MERGE].free() && o.man.space_debt(d.stats.space_used_bytes))
            .then_some(true)
    }

    /// Ring pressure (`validate`): the memtables hold the floor the ring needs moved, so the holder is flushed (a flush
    /// frees what it waits for: its manifest txn takes the room admission keeps for it).
    pub(super) fn olsm_ring_pressure(&mut self) {
        if self.olsm_floor().is_some()
            && let Some(d) = &mut self.ol
        {
            d.want_freeze = true;
        }
    }

    pub(super) fn olsm_note_throttle(&mut self, space: bool) {
        if let Some(d) = &mut self.ol {
            if space {
                d.stats.space_throttled += 1;
            } else {
                d.stats.throttled += 1;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn set_scan_prefetch_for_test(&mut self, enabled: bool) {
        self.cfg.omap_scan_prefetch = enabled;
    }

    /// What the run cache may borrow now beyond its own share and the lendable tree budget (tests, am. 6).
    #[cfg(test)]
    pub(crate) fn olsm_slack_for_test(&self) -> u64 {
        let mt = self.state.olsm.as_ref().map_or(0, Self::olsm_mt_bytes);
        self.ol
            .as_ref()
            .map_or(0, |d| Self::olsm_slack(d, mt, self.dc_floor_free, self.dev.ram_reads()))
    }

    /// Run block cache bytes, its own share and its cap (tests: the borrowed cache envelope, adr 0633 am. 5).
    #[cfg(test)]
    pub(crate) fn run_cache_for_test(&self) -> Option<(usize, usize, usize)> {
        self.ol
            .as_ref()
            .map(|d| (d.cache.bytes(), d.own_cap, d.cache.cap()))
    }

    /// Fill the run block cache with `n` one-block extents (tests: the borrowed cache envelope).
    #[cfg(test)]
    pub(crate) fn fill_run_cache_for_test(&mut self, n: usize) {
        let Some(d) = &mut self.ol else { return };
        for i in 0..n as u64 {
            let t = d.cache.start(i, 1);
            assert!(d.cache.done(t, Some(Bytes::from(vec![0u8; BLK]))));
            d.cache.op_done();
        }
    }

    /// A successful foreground read can leave look-ahead I/O behind; the object store keeps
    /// this shard active until those completions release their buffers and reader epochs. Reads waiting for queue room
    /// ([`OlsmDrv::unsent`]) or DMA memory (adr 0175 am. 4) hold a reader epoch too: they are sent at a later poll.
    pub(crate) fn olsm_reads_pending(&self) -> bool {
        #[cfg(feature = "splinterdb")]
        if self.splinter.is_some() {
            return self.splinter_needs_poll();
        }
        self.ol
            .as_ref()
            .is_some_and(|d| !d.rds.is_empty() || !d.unsent.is_empty())
    }

    /// Operator cache drop: the clean run block cache goes (memtables hold unflushed data and stay). Bytes dropped.
    pub fn olsm_drop_cache(&mut self) -> u64 {
        self.ol.as_mut().map_or(0, |d| d.cache.clear() as u64)
    }

    /// One line of the omap LSM engine's state for [`Store::diag`] (None: this shard has no LSM): the run block
    /// cache's bytes, cap, own share and borrowed envelope, and the runs of the last census.
    pub fn olsm_run_diag(&self) -> Option<String> {
        let d = self.ol.as_ref()?;
        Some(format!(
            " olsm[runs={} cache={} cap={} own={} borrowed={}]",
            d.stats.runs,
            d.cache.bytes(),
            d.cache.cap(),
            d.own_cap,
            d.borrowed()
        ))
    }

    /// Size the omap run block cache from the lendable tree budget and the data cache's held bytes (adr 0633 am. 5):
    /// a smaller share evicts at once. The store sweep calls it after the data cache's fit, so an idle shard (no driver
    /// pass) keeps no borrow either.
    pub(crate) fn olsm_fit_cache(&mut self) {
        let lend = Self::lend_share(self.lendable(), self.dc_held);
        let mt = self.state.olsm.as_ref().map_or(0, Self::olsm_mt_bytes);
        let Some(d) = &mut self.ol else { return };
        let slack = Self::olsm_slack(d, mt, self.dc_floor_free, self.dev.ram_reads());
        if d.fit_cache(lend, slack) {
            self.trim_ram();
        }
    }

    /// Bytes both memtables hold now.
    fn olsm_mt_bytes(o: &Olsm) -> u64 {
        o.active.bytes() as u64 + o.frozen.as_ref().map_or(0, |f| f.bytes() as u64)
    }

    /// Shares the run block cache may borrow while their owners leave them unused (adr 0633 am. 6): the memtables' reserve
    /// (an active and a frozen memtable of `mt_soft` each) above what they hold, and the data cache's unused floor. A
    /// memtable that grows or a data cache that fills its floor takes it back at the next fit (each driver pass and
    /// store sweep): the cache evicts at once, the overshoot is bounded by the growth between two passes.
    /// Only a device whose reads land in RAM buffers lends (`ram_reads`, like [`Shard::lendable`]): on a DMA-pool device
    /// the run cache holds DMA buffers, and the pool's bound budget is not the memtables' or the data cache's to lend.
    fn olsm_slack(d: &OlsmDrv, mt_bytes: u64, dc_floor_free: u64, ram_reads: bool) -> u64 {
        if !ram_reads {
            return 0;
        }
        (2 * d.mt_soft as u64).saturating_sub(mt_bytes) + dc_floor_free
    }

    /// Runs on the owning shard core, between driver steps; helpers cannot mutate this state.
    pub fn olsm_inventory(&self) -> Option<serde_json::Value> {
        self.olsm_inventory_detail(false)
    }

    pub fn olsm_inventory_detail(&self, detail: bool) -> Option<serde_json::Value> {
        let (Some(d), Some(o)) = (&self.ol, &self.state.olsm) else {
            return None;
        };
        let mut v = o.man.inventory_options(
            detail,
            self.olsm_max_inputs(d),
            self.cfg.olsm_tombstone_cleanup,
        );
        let merge_free = d.slots[MERGE].free();
        let device_quiet = self.dev_view.clone().quiet(
            &self.dev_idle,
            self.dir.shard as usize,
            self.poll_now,
            BG_BUSY_GAP_NS,
        );
        let idle_due = self.olsm_idle_gc_due(d, o) && device_quiet;
        v["gates"] = serde_json::json!({"merge_slot_free": merge_free,
            "flush_slot_free": d.slots[FLUSH].free(), "idle_due": idle_due,
            "idle_tried": d.idle_tried, "frozen_memtable": o.frozen.is_some(),
            "foreground_signature_unchanged": d.idle_sig == Some(self.olsm_fg_sig(d, o)),
            "pressure_now": d.stats.alloc_waits > d.gc_wait_mark
                || self.state.alloc.n_free() * (BLK as u64) < o.man.slack(),
            "idle_elapsed_ns": self.poll_now.saturating_sub(d.idle_since),
            "idle_required_ns": IDLE_GC_NS, "device_quiet": device_quiet});
        for mode in ["idle", "pressure", "routine"] {
            let p = &mut v["picker"][mode];
            let rate_limited = mode == "routine"
                && self.poll_now < d.density_next_ns
                && p["reason"] == "tombstone density";
            let read_gated = mode == "routine"
                && !d.density_reads.allowed(self.poll_now)
                && p["reason"] == "tombstone density";
            p["mode"] = serde_json::json!(mode);
            p["would_schedule_if_mode_active"] =
                serde_json::json!(p["would_pick"].as_bool().map(|would_pick| would_pick
                    && merge_free
                    && !rate_limited
                    && !read_gated
                    && (mode != "idle" || idle_due)));
            p["scheduling_reason"] = serde_json::json!(if !merge_free {
                "no job slot"
            } else if read_gated {
                "density read gate"
            } else if rate_limited {
                "density rate limit"
            } else if mode == "idle" && !idle_due {
                "idle gates not satisfied"
            } else {
                "see picker verdict"
            });
        }
        let [visited, skipped] = d.density_reads.counts(self.poll_now);
        v["density_read_gate"] = serde_json::json!({
            "visited": visited, "skipped": skipped,
            "bucket_ns": DENSITY_READ_BUCKET_NS, "window_max_ns": 2 * DENSITY_READ_BUCKET_NS,
            "min_skipped": DENSITY_READ_MIN_SKIPPED,
            "share_denominator": DENSITY_READ_SHARE_DENOMINATOR,
            "routine_allowed": d.density_reads.allowed(self.poll_now),
            "enabled": self.cfg.olsm_tombstone_cleanup});
        v["density_rate_limit"] = serde_json::json!({
            "routine_interval_ns": DENSITY_GC_INTERVAL_NS, "next_allowed_ns": d.density_next_ns,
            "now_ns": self.poll_now, "routine_allowed": self.poll_now >= d.density_next_ns,
            "deadline_pending": d.density_waiting,
            "merge_in_flight": !merge_free, "enabled": self.cfg.olsm_tombstone_cleanup});
        v["read_consolidation"] = d.read_consolidation.inventory(self.poll_now);
        v["read_consolidation"]["enabled"] = serde_json::json!(self.cfg.olsm_read_consolidation);
        v["read_consolidation"]["driver_eligible"] =
            serde_json::json!(self.olsm_read_consolidation_due(d, o));
        v["active_memtable"] = o.active.inventory();
        v["active_memtable"]["foreground_flush"] = serde_json::json!({
            "would_schedule": self.cfg.olsm_tombstone_cleanup && d.slots[FLUSH].free()
                && o.frozen.is_none() && o.active.foreground_tombstone_flush_eligibility(d.mt_soft, self.poll_now, d.density_reads.allowed(self.poll_now)).is_some(),
            "threshold_reached": o.active.foreground_tombstone_flush_eligibility(d.mt_soft, self.poll_now, true).is_some(),
            "read_allowed": d.density_reads.allowed(self.poll_now),
            "reason": o.active.foreground_tombstone_flush_eligibility(d.mt_soft, self.poll_now, d.density_reads.allowed(self.poll_now)),
            "size_floor_tombstones": crate::olsm::mem::tombstone_size_floor(d.mt_soft),
            "quiescence_ns": crate::olsm::mem::TOMBSTONE_QUIET_NS,
            "enabled": self.cfg.olsm_tombstone_cleanup});
        v["active_memtable"]["range_flush"] = serde_json::json!({
            "enabled": self.cfg.olsm_tombstone_cleanup,
            "quiescent": o.active.ranges_quiescent(self.poll_now),
            "probe_due": self.olsm_range_probe_due(d, o),
            "next_probe_ns": d.range_probe_next_ns,
            "full_target_bytes": Self::olsm_range_flush_target(d),
            "target_bytes": o.active.range_coverage_target(Self::olsm_range_flush_target(d)),
            "last_probe_covered_bytes": d.range_probe_bytes,
            "last_probe_lsn": d.range_probe_lsn,
            "active_lsn": o.active.lsn_hi()});
        v["active_memtable"]["idle_flush"] = serde_json::json!({
            "would_schedule": idle_due && self.cfg.olsm_tombstone_cleanup && o.active.tombstone_flush_due(),
            "reason": "idle tombstone flush", "enabled": self.cfg.olsm_tombstone_cleanup,
            "threshold_reached": o.active.tombstone_flush_due()});
        v["frozen_memtable"] = o
            .frozen
            .as_ref()
            .map(|m| m.inventory())
            .unwrap_or(serde_json::Value::Null);
        Some(v)
    }

    pub fn olsm_stats(&self) -> Option<OlsmStats> {
        #[cfg(feature = "splinterdb")]
        if self.splinter.is_some() {
            return None;
        }
        #[cfg(feature = "rocksdb")]
        if self.rocks.is_some() {
            return None;
        }
        self.ol.as_ref().map(|d| {
            let mut stats = d.stats;
            if let Some(o) = &self.state.olsm {
                (
                    stats.debt_mergeable_groups,
                    stats.debt_candidate_bytes,
                    stats.debt_locked_groups,
                    stats.debt_locked_bytes,
                ) = o.man.debt_candidates();
                stats.debt = o.man.debt() as u64;
                stats.debt_tier0 = o.man.top().len() as u64;
                stats.debt_excess = (o.man.debt() - o.man.top().len()) as u64;
                stats.debt_tiers = o.man.tiers.len() as u64;
                stats.debt_state = d.debt.state as u64;
                stats.debt_deadline_ns = d.debt.deadline.unwrap_or(0);
                stats.debt_unit_delay_ns = d.debt.unit_delay(d.mt_soft);
                stats.debt_transitions = d.debt.stats.transitions;
                stats.debt_delayed_txns = d.debt.stats.delayed;
                stats.debt_stopped_txns = d.debt.stats.stopped;
                stats.debt_refusals = d.debt.stats.refusals;
                stats.debt_slow_ns = d.debt.stats.slow_ns
                    + if d.debt.state == crate::debt::State::Slow {
                        d.debt.elapsed(self.poll_now)
                    } else {
                        0
                    };
                stats.debt_stopped_ns = d.debt.stats.stopped_ns
                    + if d.debt.state == crate::debt::State::Stopped {
                        d.debt.elapsed(self.poll_now)
                    } else {
                        0
                    };
                stats.debt_wait_ns = d.debt.stats.wait_ns;
                stats.debt_no_merge_ns = d.debt.stats.no_merge_ns
                    + if d.debt.state == crate::debt::State::Stopped && d.debt.no_merge {
                        d.debt.elapsed(self.poll_now)
                    } else {
                        0
                    };
                stats.debt_admitted_bytes = d.debt.stats.admitted_bytes;
            }
            // Sample current state, not the beginning of the last driver pass: a
            // completed publication must clear its age/credit even on an idle shard.
            // Keep diagnostics out of the manifest retry loop.
            stats.floor_credit_blocks = self
                .state
                .olsm
                .as_ref()
                .map_or(0, |o| self.olsm_credit(o, false));
            stats.floor_pinned_blocks = self.olsm_floor().map_or(0, |f| self.floor_blocks_at(f));
            stats.man_oldest_ns = d
                .slots
                .iter()
                .filter_map(|s| s.blocked_since)
                .map(|t| self.poll_now.saturating_sub(t))
                .max()
                .unwrap_or(0);
            stats.scan_prefetch = d.cache.prefetch_stats;
            stats.checked = d.cache.checked_stats;
            stats.scan_prefetch_inflight_slots = d.prefetch_slots as u64;
            if self.cfg.omap_scan_prefetch {
                stats.scan_prefetch_adaptive = u64::from(self.cfg.omap_scan_prefetch_adaptive);
                stats.scan_prefetch_fixed = u64::from(!self.cfg.omap_scan_prefetch_adaptive);
                stats.scan_prefetch_window = if self.cfg.omap_scan_prefetch_adaptive {
                    d.adaptive.window
                } else {
                    self.cfg.omap_scan_prefetch_chunks
                } as u64;
            }
            stats.scan_prefetch_grows = d.adaptive.grows;
            stats.scan_prefetch_shrinks = d.adaptive.shrinks;
            stats
        })
    }

    /// Rounds go to helper cores (`true`) or run on this core. Set by the OSD before each poll.
    pub(super) fn olsm_helpers(&mut self, on: bool) {
        if let Some(d) = &mut self.ol
            && d.helpers != on
        {
            d.helpers = on;
            for s in &mut d.slots {
                s.wake |= s.job.is_some();
            }
        }
    }

    /// A prepared round for a helper core: the flush slot (`flush`) or the merge slot.
    pub(super) fn olsm_take(&mut self, flush: bool) -> Option<Box<OlsmJob>> {
        let d = self.ol.as_mut()?;
        let s = &mut d.slots[if flush { FLUSH } else { MERGE }];
        if !d.helpers || !s.ready {
            return None;
        }
        let j = s.job.take()?;
        s.ready = false;
        s.away = Some(j.id);
        d.stats.helper_rounds += 1;
        Some(j)
    }

    /// A round came back from a helper (any state: finished, waiting for the owner, or declined unstepped). `false` = not
    /// this shard's job of this mount (dropped).
    pub(super) fn olsm_return(&mut self, j: Box<OlsmJob>) -> bool {
        let Some(d) = &mut self.ol else {
            return false;
        };
        let s = &mut d.slots[j.slot as usize];
        if s.away != Some(j.id) {
            return false;
        }
        s.away = None;
        s.job = Some(j);
        s.wake = true;
        self.wake = true;
        true
    }

    /// The queue has room for a read of `nblk` blocks above the WAL floor; otherwise the next poll asks again. No wake on
    /// refusal: room frees only on a device completion, and a spurious wake would make `miss_wait` return before `idle`
    /// advances the clock, so the completions that free the queue never land. A refused demand read is recorded in
    /// [`OlsmDrv::room_wait`] instead; the driver pass that sees the room wakes its reader.
    fn olsm_read_room(&mut self, nblk: u32) -> bool {
        let n = nblk.div_ceil(self.max_xfer_blk as u32) as usize;
        self.failed.is_none() && self.dev.queue_space() >= n + self.data_floor()
    }

    /// Speculation takes at most half the queue above the WAL floor and leaves at least one full target chunk
    /// demand read (split by the device transfer limit) free. Queued ordinary data-read batches take
    /// priority: they may need more than one target chunk, so their all-or-nothing admission must
    /// accumulate every freed slot without fresh hints passing them. Shallow queues decline hints.
    fn olsm_prefetch_room(&self, d: &OlsmDrv, nblk: u32) -> bool {
        let n = nblk.div_ceil(self.max_xfer_blk as u32) as usize;
        let demand = crate::olsm::CHUNK_MAX.div_ceil(self.max_xfer_blk as u32) as usize;
        let floor = self.data_floor();
        self.failed.is_none()
            && !self.read_admission_waiting
            && d.prefetch_slots + n <= self.dev.queue_depth().saturating_sub(floor) / 2
            && self.dev.queue_space() >= n + floor + demand
    }

    /// Read `[blk, blk + nblk)` in parts of at most the transfer size (room checked by the caller). The blocks are pinned
    /// now; its parts go out as the DMA budget gives each its buffer (in-flight IO memory, adr 0175 am. 4): at once, or
    /// at later driver passes ([`Shard::olsm_send`]). Its waiter is woken by its completion either way.
    fn olsm_read(&mut self, d: &mut OlsmDrv, blk: u64, nblk: u32, to: ReadTo) {
        let n = nblk.div_ceil(self.max_xfer_blk as u32) as usize;
        if matches!(to, ReadTo::Prefetch(_)) {
            d.prefetch_pending_parts += n;
        }
        let epoch = self.read_pin();
        d.unsent.push_back((blk, nblk, to, epoch));
        self.olsm_send(d);
    }

    /// Submit the reads of [`OlsmDrv::unsent`] in order while the queue has room. Each part takes its own DMA buffer
    /// right before its submit (in-flight IO memory, at most one transfer, adr 0175 am. 4); a refused part waits in
    /// [`OlsmDrv::sending`] for a later pass while the parts already sent complete, so a read longer than D/4 still
    /// completes.
    fn olsm_send(&mut self, d: &mut OlsmDrv) {
        let mx = self.max_xfer_blk as u32;
        loop {
            if let Some(rid) = d.sending {
                let rd = d.rds.get_mut(&rid).expect("sending read");
                if rd.sent == rd.n {
                    d.sending = None;
                    continue;
                }
                if self.failed.is_some() || self.dev.queue_space() <= self.data_floor() {
                    return;
                }
                let i = rd.sent;
                let c = mx.min(rd.nblk - i as u32 * mx);
                // bytes that stay in the run cache of a store whose device reads into ordinary memory are read into it
                // (the cache may grow beyond the bounded in-flight IO memory, like the data cache)
                let buf = if rd.n == 1 && !matches!(rd.to, ReadTo::Job(..)) && self.dev.ram_reads()
                {
                    Some(self.dev.alloc_buf_ram_uninit(c as usize * BLK))
                } else {
                    self.dev.try_alloc_io_uninit(c as usize * BLK)
                };
                let Some(buf) = buf else {
                    return;
                };
                rd.sent += 1;
                let b = rd.blk + (i as u32 * mx) as u64;
                d.next_part = (d.next_part + 1) & !K_MASK;
                d.parts.insert(d.next_part, (rid, i));
                if self
                    .dev
                    .submit_read(b * self.lpb, buf, K_OREAD | d.next_part)
                    .is_err()
                {
                    self.fail(StoreError::Io(IoError::Aborted));
                    return;
                }
                self.dev_note();
                continue;
            }
            let Some(&(blk, nblk, _, _)) = d.unsent.front() else {
                return;
            };
            if !self.olsm_read_room(nblk) {
                return;
            }
            let (_, _, to, epoch) = d.unsent.pop_front().expect("front");
            let n = nblk.div_ceil(mx) as usize;
            d.next_rd += 1;
            let rid = d.next_rd;
            d.rds.insert(
                rid,
                Rd {
                    blk,
                    nblk,
                    n,
                    sent: 0,
                    left: n,
                    one: None,
                    asm: if n > 1 {
                        vec![0; nblk as usize * BLK]
                    } else {
                        Vec::new()
                    },
                    epoch,
                    to,
                },
            );
            d.stats.reads += 1;
            d.stats.read_blocks += nblk as u64;
            d.sending = Some(rid);
        }
    }

    /// Completion of a read part.
    pub(super) fn olsm_read_done(&mut self, part: u64, buf: D::Buf) {
        let Some(mut d) = self.ol.take() else {
            return;
        };
        if let Some((rid, i)) = d.parts.remove(&part)
            && let Some(rd) = d.rds.get_mut(&rid)
        {
            if matches!(rd.to, ReadTo::Prefetch(_)) {
                d.prefetch_pending_parts -= 1;
            }
            if rd.n == 1 {
                rd.one = Some(buf.into_shared());
            } else {
                // a read longer than one transfer (a chunk of one large entry): assembled as its parts land, each DMA
                // buffer freed at once
                let off = i * self.max_xfer_blk * BLK;
                rd.asm[off..off + buf.len()].copy_from_slice(buf.as_slice());
            }
            rd.left -= 1;
            if rd.left == 0 {
                let rd = d.rds.remove(&rid).expect("present");
                let read_parts = rd.n;
                let data = if read_parts == 1 {
                    rd.one
                } else {
                    Some(Bytes::from(rd.asm))
                };
                match rd.to {
                    ReadTo::Cache(tok) | ReadTo::Prefetch(tok) => {
                        if matches!(rd.to, ReadTo::Prefetch(_)) {
                            d.prefetch_slots -= read_parts;
                        }
                        let data = if d.cache.forgotten(tok) { None } else { data };
                        d.cache.done(tok, data);
                        // extents it evicted: their idle cache chunks go back (the driver is taken out of `self`,
                        // so its cap and its borrow of the lendable — the data cache's competitor — come from the
                        // local one: the budget is the same as with the driver in place)
                        let budget = self.cache_budget(Some(&d));
                        self.dev.trim_ram(self.shard, budget);
                    }
                    ReadTo::Job(s, id, ext) => {
                        let s = &mut d.slots[s];
                        if s.id() == Some(id)
                            && s.reads.remove(&ext)
                            && let Some(b) = data
                        {
                            s.pre.insert(ext, b);
                            s.wake = true;
                        }
                    }
                }
                self.read_unpin(rd.epoch);
                self.wake = true;
            }
        }
        self.ol = Some(d);
    }

    pub(super) fn olsm_write_done(&mut self, slot: u64) {
        if let Some(d) = &mut self.ol {
            d.slots[slot as usize].w_inflight -= 1;
        }
    }

    /// Queued run writes into the device queue (above the WAL floor, like data writes).
    fn olsm_pump(&mut self, d: &mut OlsmDrv) {
        if d.write_wait.as_ref().is_some_and(|wait| !wait.ready(self)) {
            return;
        }
        d.write_wait = None;
        let floor = self.data_floor();
        while self.failed.is_none() {
            let space = self.dev.queue_space();
            if space <= floor {
                break;
            }
            let Some((blk, data, s)) = d.wq.pop_front() else {
                break;
            };
            // a copy is store metadata IO of the DMA budget (adr 0175 am. 4): refused = the write waits for the next pass
            let buf = match self.view_buf(&data) {
                Some(b) => b,
                None => match self.dev.try_alloc_io_uninit(data.len()) {
                    Some(mut b) => {
                        b.copy_from_slice(&data);
                        b
                    }
                    None => {
                        d.wq.push_front((blk, data, s));
                        break;
                    }
                },
            };
            if let Err(rejected) = self
                .dev
                .submit_write(blk * self.lpb, buf, K_OLSM | s as u64)
            {
                if let Some(wait) =
                    WriteWait::for_rejection(rejected.err, self.stats.io_completions, space)
                    && rejected.buf.is_some()
                {
                    d.wq.push_front((blk, data, s));
                    d.write_wait = Some(wait);
                    break;
                }
                self.fail(StoreError::Io(IoError::Aborted));
                return;
            }
            d.slots[s].queued -= 1;
            d.slots[s].w_inflight += 1;
            self.dev_note();
        }
    }

    /// One driver pass (from `poll`): pump writes, start jobs when due, prepare (and on a single core step) their
    /// rounds, submit the manifest txn of a finished job once its writes landed.
    pub(super) fn olsm_step(&mut self) {
        #[cfg(feature = "rocksdb")]
        if self.rocks.is_some() {
            self.rocks_step();
            return;
        }
        #[cfg(feature = "splinterdb")]
        if self.splinter.is_some() {
            self.splinter_step();
            return;
        }
        if self.failed.is_some() {
            return;
        }
        let (Some(mut d), Some(mut o)) = (self.ol.take(), self.state.olsm.take()) else {
            return;
        };
        self.olsm_drive(&mut d, &mut o);
        if let Some(m) = d.manual.as_mut().filter(|m| m.is_active()) {
            if let Some(e) = &self.failed {
                m.fail(e.to_string());
            } else {
                m.advance(self.durable_lsn);
            }
        }
        let no_merge = d.slots[MERGE].free();
        d.debt
            .update(self.cfg.olsm_debt, o.man.debt(), self.poll_now, no_merge);
        let changed = d.debt.transition_pending;
        let prolonged = d.debt.state == crate::debt::State::Stopped
            && d.debt
                .stopped_since
                .is_some_and(|t| self.poll_now.saturating_sub(t) >= 30_000_000_000);
        if (changed || prolonged)
            && d.debt.last_log.is_none_or(|t| {
                self.poll_now.saturating_sub(t)
                    >= if changed {
                        1_000_000_000
                    } else {
                        30_000_000_000
                    }
            })
        {
            eprintln!(
                "olsm debt shard={} state={:?} debt={} tier0={} maxima={:?} resume={} soft={} hard={} merge_active={} active={} frozen={} wal_free={} no_eligible_merge={} max_inputs={} stop_ns={} admitted_bytes={}",
                self.dir.shard,
                d.debt.state,
                o.man.debt(),
                o.man.top().len(),
                o.man.tier_maxima().collect::<Vec<_>>(),
                self.cfg.olsm_debt.resume,
                self.cfg.olsm_debt.soft,
                self.cfg.olsm_debt.hard,
                !no_merge,
                o.active.bytes(),
                o.frozen.as_ref().map_or(0, |m| m.bytes()),
                self.dir.wal_blocks.saturating_sub(self.ring_used),
                no_merge && d.debt.state == crate::debt::State::Stopped,
                self.olsm_max_inputs(&d),
                if d.debt.state == crate::debt::State::Stopped {
                    d.debt
                        .stopped_since
                        .map_or(0, |t| self.poll_now.saturating_sub(t))
                } else {
                    d.debt.stop_duration
                },
                d.debt.stats.admitted_bytes
            );
            d.debt.last_log = Some(self.poll_now);
            d.debt.transition_pending = false;
        }
        self.state.olsm = Some(o);
        self.ol = Some(d);
    }

    /// Park `task` in `slot` as a fresh job and wake the slot.
    fn olsm_start(&mut self, d: &mut OlsmDrv, slot: usize, task: Task) {
        d.slots[slot].manual = false;
        d.slots[slot].no_space = false;
        d.slots[slot].lease_no_space = false;
        d.slots[slot].manifest_bytes = None;
        d.slots[slot].blocked_since = None;
        d.slots[slot].blocked_logged = false;
        d.slots[slot].wake = true;
        d.slots[slot].job = Some(Box::new(OlsmJob::new(
            self.next_compaction_id(),
            slot as u8,
            task,
        )));
    }

    /// Return whether the automatic policy can use the merge slot this pass.
    fn olsm_manual_pick(&mut self, d: &mut OlsmDrv, man: &mut Manifest) -> bool {
        let max_inputs = self.olsm_input_budget();
        let Some(m) = d.manual.as_mut().filter(|m| m.is_active()) else {
            return true;
        };
        let scanned = m.scan(man);
        m.advance(self.durable_lsn);
        if !scanned {
            return false;
        }
        if m.flush_lsn.is_some() || !m.has_pending() || std::mem::take(&mut m.background_turn) {
            return true;
        }
        let Some(id) = m.next_seed() else {
            m.fail("selected runs cannot be compacted within the manifest input budget".into());
            return true;
        };
        let Some(seed) = man.run_by_id(id).cloned() else {
            m.fail("tracked run missing from the manifest".into());
            return true;
        };
        man.set_max_inputs(max_inputs.min(m.input_limit));
        match man.pick_manual(&seed, &mut m.top_scan) {
            ManualPick::Ready(pick) => {
                m.background_turn = true;
                self.olsm_start(d, MERGE, Task::merge(MergeJob::new(pick)));
                d.slots[MERGE].manual = true;
            }
            ManualPick::Scanning | ManualPick::Busy => {}
            ManualPick::Budget => m.skip_budget(id),
        }
        false
    }

    fn olsm_drive(&mut self, d: &mut OlsmDrv, o: &mut Olsm) {
        // the run cache borrows the tree page budget the tree has not allocated, as the data cache does; a smaller
        // share evicts at once and the device's idle cache chunks go back
        let slack = Self::olsm_slack(d, Self::olsm_mt_bytes(o), self.dc_floor_free, self.dev.ram_reads());
        d.fit_cache(Self::lend_share(self.lendable(), self.dc_held), slack);
        // the budget update of every pass (adr 0633 am. 7): not only when the fit evicted — B-phase invalidation
        // frees run cache extents no cap change sees, and the fold alone is O(1) while the device trims only when
        // the summed budgets leave it over its envelope. The driver is taken out of `self`, so its cap and its
        // borrow of the lendable — the data cache's competitor — come from the local one: the budget is the same
        // as with the driver in place.
        let budget = self.cache_budget(Some(d));
        self.dev.trim_ram(self.shard, budget);
        self.olsm_pump(d);
        self.olsm_send(d);
        // a demand read refused for queue room: the completions that freed the room woke nobody else
        if d.room_wait > 0 && self.olsm_read_room(d.room_wait) {
            d.room_wait = 0;
            self.wake = true;
        }
        self.olsm_space(d, o);
        // foreground signature of the idle cleanup: a new omap write or engine read restarts the idle period
        let sig = Some(self.olsm_fg_sig(d, o));
        if sig != d.idle_sig {
            d.idle_sig = sig;
            d.idle_since = self.poll_now;
            d.idle_tried = false;
        }
        let tombstone_flush =
            self.cfg.olsm_tombstone_cleanup && o.frozen.is_none() && o.active.tombstone_flush_due();
        let idle_flush =
            tombstone_flush && self.olsm_idle_gc_due(d, o) && self.dev_quiet(self.poll_now);
        let reason = o.active.foreground_tombstone_flush(
            d.mt_soft,
            self.poll_now,
            d.density_reads.allowed(self.poll_now),
        );
        let range_flush = if self.olsm_range_probe_due(d, o) {
            d.range_probe_next_ns = self.poll_now.saturating_add(DENSITY_GC_INTERVAL_NS);
            d.range_probe_lsn = o.active.lsn_hi();
            let target = o
                .active
                .range_coverage_target(Self::olsm_range_flush_target(d));
            d.range_probe_bytes = o.man.buffered_range_coverage(&o.active, target);
            d.range_probe_bytes >= target
        } else {
            false
        };
        let due = self.olsm_freeze_due(d, o) || idle_flush || range_flush;
        if !due
            && !d.tombstone_flush_gated
            && self.cfg.olsm_tombstone_cleanup
            && o.frozen.is_none()
            && d.slots[FLUSH].free()
            && reason.is_none()
            && o.active
                .foreground_tombstone_flush(d.mt_soft, self.poll_now, true)
                == Some("size floor")
        {
            d.stats.tombstone_flush_gated += 1;
            d.tombstone_flush_gated = true;
        }
        d.want_freeze = false;
        if due && d.slots[FLUSH].free() {
            if idle_flush {
                d.idle_tried = true;
                d.stats.idle_tombstone_flushes += 1;
            } else if self.cfg.olsm_tombstone_cleanup && (reason.is_some() || range_flush) {
                d.stats.tombstone_flushes_foreground += 1;
                d.stats.tombstone_flush_quiescent += u64::from(reason == Some("quiescent"));
            }
            let manual = d
                .manual
                .as_ref()
                .and_then(|m| m.flush_lsn)
                .is_some_and(|lsn| o.active.lsn_lo() <= lsn);
            let mem = o.freeze().expect("freeze due");
            d.tombstone_flush_gated = false;
            let run = o.man.alloc_run_id();
            self.olsm_start(d, FLUSH, Task::flush(mem, run));
            d.slots[FLUSH].manual = manual;
        }
        if d.slots[MERGE].free() {
            o.man.set_max_inputs(self.olsm_max_inputs(d));
        }
        if d.slots[MERGE].free() && self.olsm_manual_pick(d, &mut o.man) {
            // space-pressure arm: a lease found no space since the last GC pick, or the free space no longer holds the
            // engine's own in-flight slack (adr 0610 am. 5); an idle shard cleans up at the same target (adr 0782)
            let mut idle = self.olsm_idle_gc_due(d, o);
            // the whole device must be quiet too (adr 0533 table): a shard that pauses while the device's other shards
            // serve a load waits another idle period instead of rewriting columns next to their foreground I/O
            if idle && !self.dev_quiet(self.poll_now) {
                d.idle_since = self.poll_now;
                idle = false;
            }
            if idle {
                d.idle_tried = true;
            }
            // Only idle cleanup counts overwrites; density cleanup is a separate fallback (adr 0782).
            o.man.set_overwrites(idle);
            let pressure = d.stats.alloc_waits > d.gc_wait_mark
                || self.state.alloc.n_free() * (BLK as u64) < o.man.slack();
            // A policy transition invalidates a cached failed pick, including at the deadline.
            d.density_waiting = self.cfg.olsm_tombstone_cleanup
                && !pressure
                && !idle
                && self.poll_now < d.density_next_ns;
            o.man
                .set_tombstone_cleanup(self.cfg.olsm_tombstone_cleanup && !d.density_waiting);
            o.man
                .set_density_read_allowed(d.density_reads.allowed(self.poll_now));
            let mut read_pick = false;
            o.man
                .set_reservation(d.manual.as_ref().and_then(|m| m.reservation()), pressure);
            // A discard backs off to pressure GC until a merge output fits again: released by the room above the
            // system txn floor, not by the lease-wait latch (`gc_wait_mark` only resets on a GC pick, which
            // insert-mostly load never yields, so the latch would stop size-tiered merges for good).
            let sys_floor = self.data_reserve / 3 + self.mig_hold;
            let room = self.state.alloc.n_free().saturating_sub(sys_floor) * (BLK as u64);
            d.merge_space_backoff &= room < 2 * o.man.slack();
            let mut pick = if d.merge_space_backoff {
                o.man.pick_pressure_gc()
            } else {
                o.man.pick_merge(pressure || idle)
            };
            if pick.is_none() && !d.merge_space_backoff && self.olsm_read_consolidation_due(d, o) {
                let budget = d.read_consolidation.input_budget(self.poll_now);
                d.read_consolidation.probed(self.poll_now);
                pick = d
                    .read_consolidation
                    .candidates(self.poll_now)
                    .find_map(|(id, key)| o.man.pick_read_consolidation(id, key, budget));
                read_pick = pick.is_some();
            }
            d.stats.density_gc_routine_gated += u64::from(o.man.density_read_gated);
            if let Some(p) = pick {
                if read_pick {
                    let bytes = p.inputs.iter().map(|r| r.data_bytes()).sum();
                    d.read_consolidation.started(self.poll_now, bytes);
                }
                if o.man.density_picked {
                    d.stats.density_gc_picks += 1;
                    d.density_next_ns = self.poll_now.saturating_add(DENSITY_GC_INTERVAL_NS);
                    d.density_waiting = true;
                    if !pressure && !idle {
                        d.stats.density_gc_picks_routine += 1;
                    }
                }
                if p.gc {
                    d.gc_wait_mark = d.stats.alloc_waits;
                    if idle && !pressure {
                        d.stats.idle_gc_picks += 1;
                    }
                }
                self.olsm_start(d, MERGE, Task::merge(MergeJob::new(p)));
            }
        }
        for s in [FLUSH, MERGE] {
            if d.slots[s].no_space
                || d.slots[s].job.is_none()
                || !std::mem::take(&mut d.slots[s].wake)
            {
                continue;
            }
            self.olsm_prepare(d, s);
            if !d.helpers && d.slots[s].ready {
                // the next pass continues the round
                self.olsm_inline(d, s);
                self.olsm_prepare(d, s);
                d.slots[s].wake = true;
            }
            if self.failed.is_some() {
                return;
            }
        }
        self.olsm_pump(d);
        for s in [FLUSH, MERGE] {
            let sl = &d.slots[s];
            if sl.no_space && sl.landed() {
                let manual = sl.manual;
                d.merge_space_backoff |= !manual;
                d.stats.merge_discards += 1;
                self.olsm_discard_merge(d, o, s);
                if manual && let Some(m) = &mut d.manual {
                    m.fail("insufficient shard space for manual merge output".into());
                }
                continue;
            }
            if !(sl.landed() && sl.job.as_ref().is_some_and(|j| j.task.done())) {
                continue;
            }
            match self.olsm_manifest(d, o, s) {
                Ok(()) => {}
                Err(e @ (StoreError::Busy | StoreError::WalFull | StoreError::Miss)) => {
                    d.stats.man_retries += 1;
                    match e {
                        StoreError::WalFull => d.stats.man_wal_full += 1,
                        StoreError::Busy => d.stats.man_busy += 1,
                        StoreError::Miss => d.stats.man_miss += 1,
                        _ => unreachable!(),
                    }
                    d.slots[s].blocked_since.get_or_insert(self.poll_now);
                    // A ready flush retains priority even if it waits for tree IO or queue room.
                    if s == FLUSH {
                        break;
                    }
                }
                Err(e) => return self.fail(e),
            }
        }
    }

    /// Space gauges of the driver pass: live (manifest + both memtables), used (run blocks + leased blocks), the
    /// fence-only garbage estimate, run count and resident RAM, plus one bounded window of the free-run walk. The
    /// manifest keeps the sums (adr 0610 am. 5): the pass reads them, it does not walk the runs.
    fn olsm_space(&mut self, d: &mut OlsmDrv, o: &Olsm) {
        let space = o.man.space();
        let mem = o.active.bytes() as u64 + o.frozen.as_ref().map_or(0, |f| f.bytes() as u64);
        let leased: u64 = d.slots.iter().map(|s| u64::from(s.lease)).sum();
        d.stats.space_live_bytes = space.bytes + mem;
        d.stats.space_used_bytes = (space.blocks + leased) * BLK as u64;
        d.stats.space_garbage_bytes = o.man.garbage_total();
        d.stats.runs = space.runs;
        // resident run metadata and the jobs' output builders come out of the run cache's share (adr 0175)
        let builders: usize = d.slots.iter().map(|s| s.meta).sum();
        d.stats.mem_bytes = space.ram + builders as u64;
        d.cache.set_reserve(d.stats.mem_bytes as usize);
        d.stats.pick_visits = o.man.pick_visits();
        let a = &self.state.alloc;
        let n = a.len();
        if n == 0 {
            return;
        }
        let from = d.frag_cursor.min(n);
        let mut holes = 0u64;
        a.for_each_free_in(from, FRAG_WINDOW, |_, blocks| {
            if blocks < u64::from(crate::olsm::CHUNK_MAX) {
                holes += 1;
            }
        });
        d.frag_acc += holes;
        d.frag_cursor = from + FRAG_WINDOW;
        if d.frag_cursor >= n {
            d.stats.frag_holes_lt16 = d.frag_acc;
            d.frag_acc = 0;
            d.frag_cursor = 0;
        }
    }

    /// Owner side of a round boundary for the job in slot `s`: queue its written blocks, then (unfinished) lease blocks
    /// and supply input chunks; the slot is `ready` when the round can run.
    fn olsm_prepare(&mut self, d: &mut OlsmDrv, s: usize) {
        let mut j = d.slots[s].job.take().expect("job on the owner");
        j.cx.drain_out(self.max_xfer_blk, |blk, data, crcs| {
            d.wq.push_back((blk, data, s));
            d.slots[s].queued += 1;
            d.slots[s].written.push(Extent {
                blk,
                nblk: crcs.len() as u32,
                crcs: crcs.into(),
            });
        });
        let ready = match j.err.take() {
            Some(e) => {
                self.fail(e);
                false
            }
            None if j.task.done() => {
                for (b, n) in std::mem::take(&mut j.cx.lease) {
                    self.unreserve(b, n);
                }
                j.cx.chunks.clear();
                d.slots[s].pre.clear();
                d.slots[s].reads.clear();
                false
            }
            None => {
                let lease = self.olsm_lease(d, &mut j.cx);
                d.slots[s].lease_no_space = lease == Lease::NoSpace;
                match lease {
                    Lease::Ready => self.olsm_supply(d, s, &mut j),
                    Lease::NoSpace => {
                        if s == MERGE
                            && ((d.slots[s].manual
                                && (d.slots[FLUSH].free() || d.slots[FLUSH].lease_no_space))
                                || (d.slots[FLUSH].lease_no_space
                                    && matches!(&j.task, Task::Merge { job, .. } if !job.has_prefix_budget())))
                        {
                            d.slots[s].no_space = true;
                        }
                        if s == FLUSH
                            && let Some(m) = d
                                .manual
                                .as_mut()
                                .filter(|m| m.is_active() && m.flush_lsn.is_some())
                        {
                            m.fail("insufficient shard space for manual boundary flush".into());
                        }
                        false
                    }
                    Lease::Wait => false,
                }
            }
        };
        // waiting for space or queue room (not for a read in flight): ask again next pass
        let sl = &mut d.slots[s];
        sl.wake |= !sl.no_space
            && !ready
            && !j.task.done()
            && (j.cx.lease.is_empty()
                || j.cx.need > 0
                || j.cx.missed.iter().any(|m| !sl.reads.contains(m)));
        sl.ready = ready;
        sl.lease = j.cx.lease.iter().map(|x| x.1).sum();
        sl.meta = if j.task.done() {
            0
        } else {
            j.task.meta_bytes()
        };
        sl.job = Some(j);
    }

    /// The job has blocks for its next request. When it ran out (or a request did not fit) the rest of its lease is
    /// given back and it gets a fresh one: [`OlsmDrv::lease_blocks`] in pieces of the longest free run of
    /// [`crate::olsm::CHUNK_MIN`]..=[`crate::olsm::CHUNK_MAX`] blocks (adr 0610 am. 5) plus one exact extent of the
    /// request that did not fit when a minimum piece may not hold it (a run's meta, a large entry). A partial lease is
    /// kept; none at all = wait for space.
    fn olsm_lease(&mut self, d: &mut OlsmDrv, cx: &mut Ctx) -> Lease {
        if cx.need == 0 && !cx.lease.is_empty() {
            return Lease::Ready;
        }
        for (b, n) in std::mem::take(&mut cx.lease) {
            self.unreserve(b, n);
        }
        // a request a minimum piece may not hold (a run's meta, a large entry) gets one exact extent
        let mut waiting = false;
        if cx.need > crate::olsm::CHUNK_MIN {
            match self.alloc_sys(cx.need) {
                Ok(b) => cx.lease.push((b, cx.need)),
                Err(StoreError::Busy) => waiting = true,
                Err(StoreError::NoSpace) => {}
                Err(e) => {
                    self.fail(e);
                    return Lease::Wait;
                }
            }
        }
        let target = d.lease_blocks(self);
        let mut have: u32 = cx.lease.iter().map(|x| x.1).sum();
        // pieces are the longest free run in CHUNK_MIN..=CHUNK_MAX blocks: a fragmented region still leases 16 KiB
        while have < target {
            match self.alloc_sys_upto(crate::olsm::CHUNK_MIN, crate::olsm::CHUNK_MAX) {
                Ok((b, n)) => {
                    cx.lease.push((b, n));
                    have += n;
                }
                Err(StoreError::Busy) => {
                    waiting = true;
                    break;
                }
                Err(StoreError::NoSpace) => break,
                Err(e) => {
                    self.fail(e);
                    return Lease::Wait;
                }
            }
        }
        if cx.lease.iter().all(|x| x.1 < cx.need.max(1)) {
            d.stats.alloc_waits += 1;
            return if waiting { Lease::Wait } else { Lease::NoSpace };
        }
        cx.need = 0;
        Lease::Ready
    }

    /// Hand the merge its input extents (chunks, meta pages): the ones it missed and the read-ahead, from completed job
    /// reads or the run cache, else read. Extents it no longer wants are dropped (supplied or completed). `true` = every
    /// missed extent is there.
    fn olsm_supply(&mut self, d: &mut OlsmDrv, s: usize, j: &mut OlsmJob) -> bool {
        let inputs = match &j.task {
            Task::Merge { job, .. } => job.inputs().len(),
            Task::Flush { .. } => return true,
        };
        let mut want = std::mem::take(&mut d.slots[s].want);
        want.clear();
        want.extend_from_slice(&j.cx.missed);
        j.task.next_reads(OlsmDrv::ahead(self, inputs), &mut want);
        let sl = &mut d.slots[s];
        sl.keep.clear();
        sl.keep.extend(want.iter().copied());
        j.cx.chunks.retain(|e, _| sl.keep.contains(e));
        sl.pre.retain(|e, _| sl.keep.contains(e));
        for &ext in &want {
            if j.cx.chunks.contains_key(&ext) {
                continue;
            }
            let b = match d.slots[s].pre.remove(&ext) {
                Some(b) => Some((b, false)),
                None => d.cache.get_checked(ext.0, ext.1),
            };
            match b {
                Some(b) => {
                    j.cx.chunks.insert(ext, b);
                }
                None if !d.slots[s].reads.contains(&ext) && self.olsm_read_room(ext.1) => {
                    d.slots[s].reads.insert(ext);
                    self.olsm_read(d, ext.0, ext.1, ReadTo::Job(s, j.id, ext));
                }
                None => {}
            }
        }
        want.clear();
        d.slots[s].want = want;
        j.cx.missed.retain(|m| !j.cx.chunks.contains_key(m));
        j.cx.missed.is_empty()
    }

    /// Step the prepared round of slot `s` on this core: at most the chunks the device queue takes now above the WAL
    /// floor (a step never queues more writes than that).
    fn olsm_inline(&mut self, d: &mut OlsmDrv, s: usize) {
        let budget = self
            .dev
            .queue_space()
            .saturating_sub(self.data_floor() + d.wq.len());
        if budget == 0 {
            return;
        }
        let j = d.slots[s].job.as_mut().expect("job on the owner");
        d.stats.inline_rounds += 1;
        for _ in 0..budget {
            if j.step() {
                break;
            }
        }
    }

    // A flush writes one default-place descriptor and FLUSHED_KEY, no freed ranges.
    // For N point entries and M charged memtable bytes, data plus metadata is bounded
    // by 5*M + 4352*N + 4096 bytes: <=45 header bytes per entry including all three ID
    // fields, at most one padded
    // chunk per entry, <=one page-start/key and fence/key per entry, page CRCs,
    // bloom words and range endpoints (already charged in M), plus fixed headers/sketch.
    // Even splitting every output block into its own extent costs only 16 bytes/block
    // in wal.rs (12 extent + 4 CRC). 4096 + 32*N + ceil(M/32) therefore bounds the
    // complete encoded manifest, including its two Put headers/keys/values. No flush
    // frees are encoded. Keep this bound in sync with RunBuilder and wal::encode_record.
    fn flush_manifest_bound(bytes: usize, entries: usize) -> usize {
        4096usize
            .saturating_add(entries.saturating_mul(32))
            .saturating_add(bytes.div_ceil(32))
    }

    pub(super) fn mem_credit(&self, bytes: usize, entries: usize) -> u64 {
        if bytes == 0 {
            return 0;
        }
        let mub = u64::from(self.cfg.max_unit_blocks);
        // Admission already leaves 2*mub beyond this reserve, covering the accepted
        // transaction's open unit and PAD. Once that unit seals, this entire credit
        // remains. It covers flush admission: 2*mub for a single unit, or the full
        // multipart chain plus 2*mub. The latter includes the ring-end PAD. A flush
        // retains the active generation's credit even if both share a WAL unit.
        self.multi_blocks(Self::flush_manifest_bound(bytes, entries)) + 2 * mub
    }

    /// The intrinsic publication limit of the omap LSM: the flush manifest credit of a memtable (see
    /// [`Self::mem_credit`]) must fit half the ring, so that its flush can be published whatever else the ring
    /// holds. Nothing the memtables currently hold lowers the credit of a txn's own growth, so growth above the
    /// limit can never be published. Shared by admission ([`Self::olsm_wal_res`]) and the pre-log preflight
    /// ([`Shard::check_record_fits`]).
    pub(super) fn olsm_publication_over_limit(&self, credit: u64) -> bool {
        credit > 2 * u64::from(self.cfg.max_unit_blocks) && credit > self.dir.wal_blocks / 2
    }

    /// Wire bytes of omap key payload up to which [`Self::olsm_publication_over_limit`] cannot bind (see
    /// [`Self::olsm_publication_budget`]). The size preflight judges the two txn parts (`txn_middle`, `txn_data`)
    /// against separate floors, so each may reach half of it: their sum stays covered.
    pub(crate) fn omap_publication_bytes(&self) -> usize {
        self.omap_pub_bytes
    }

    /// The largest omap key payload whose worst-case growth still publishes on this ring: the size preflight must
    /// send everything above it through the real record check ([`Shard::check_record_fits`]). Mount-time, from the
    /// ring and unit geometry; `usize::MAX` without an omap engine (nothing charges memtables), 0 when the ring
    /// cannot publish any omap txn (every one is checked).
    pub(super) fn olsm_publication_budget(&self) -> usize {
        if self.state.olsm.is_none() {
            return usize::MAX;
        }
        let fits = |wire: usize| {
            let (bytes, entries) = Self::olsm_worst_growth(wire);
            !self.olsm_publication_over_limit(self.mem_credit(bytes, entries))
        };
        // `fits` is monotone in `wire`: binary search the largest payload the ring can still publish
        let cap = usize::try_from(self.ring_bytes()).unwrap_or(usize::MAX);
        let (mut lo, mut hi) = (0usize, cap);
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if fits(mid) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        lo
    }

    /// The worst case of [`Self::olsm_op_charge`] for `wire` key payload bytes: one op whose keys are the shortest
    /// the wire encoding can carry (a length prefix, no key bytes, no values). Its entry count drives
    /// [`Self::flush_manifest_bound`] harder than any other shape of the same payload.
    fn olsm_worst_growth(wire: usize) -> (usize, usize) {
        Self::olsm_op_charge(wire, wire / size_of::<u32>())
    }

    /// Memtable charge of one omap op: `wire` = its key/value bytes ([`crate::olsm::wire::OOp::wal_bytes`]),
    /// `entries` = its keys.
    fn olsm_op_charge(wire: usize, entries: usize) -> (usize, usize) {
        (
            wire.saturating_mul(2)
                .saturating_add(entries.saturating_mul(crate::olsm::mem::ENTRY_RAM))
                .saturating_add(crate::olsm::mem::OBJ_RAM + 2 * size_of::<crate::olsm::RangeT>()),
            entries,
        )
    }

    fn olsm_credit(&self, o: &Olsm, flush: bool) -> u64 {
        self.mem_credit(o.active.bytes(), o.active.entries())
            + if flush {
                0
            } else {
                o.frozen
                    .as_ref()
                    .map_or(0, |m| self.mem_credit(m.bytes(), m.entries()))
            }
    }

    /// Conservative growth shared by WAL credit and byte pacing, including range endpoints.
    pub(super) fn olsm_growth(rec: &Record) -> (usize, usize) {
        Self::olsm_ops_growth(rec.ops.iter())
    }

    fn olsm_ops_growth<'a>(ops: impl Iterator<Item = &'a Op>) -> (usize, usize) {
        let (mut bytes, mut entries) = (0usize, 0usize);
        for op in ops {
            if let Op::Omap(op) = op {
                use crate::olsm::wire::OOp;
                let n = match op {
                    OOp::Put { .. } | OOp::CheckedPut(_) => {
                        op.put().expect("put fields").1 as usize
                    }
                    OOp::Del { blob, .. } => crate::olsm::wire::DelIter::new(blob).count(),
                    OOp::Range { .. } => 0,
                };
                let (b, e) = Self::olsm_op_charge(op.wal_bytes(), n);
                bytes = bytes.saturating_add(b);
                entries = entries.saturating_add(e);
            }
        }
        (bytes, entries)
    }

    pub(super) fn olsm_debt_check(
        &mut self,
        txn: &mut Txn<D::Buf>,
        rec: &Record,
    ) -> Option<crate::debt::AdmissionReason> {
        txn.debt_wait.reason = None;
        if !txn.debt_eligible() || !rec.ops.iter().any(|op| matches!(op, Op::Omap(_))) {
            return None;
        }
        let (Some(d), Some(o)) = (&mut self.ol, &self.state.olsm) else {
            return None;
        };
        d.debt.update(
            self.cfg.olsm_debt,
            o.man.debt(),
            self.poll_now,
            d.slots[MERGE].free(),
        );
        d.debt.check(&mut txn.debt_wait, self.poll_now, d.mt_soft)
    }

    /// The shard's omap LSM has headroom for background work that adds to its debt (adr 0524 am. 8): the merge debt
    /// is below half the soft admission threshold (`olsm_debt` soft; the half leaves the other half to a client burst
    /// that follows). A shard without an LSM is always calm.
    pub fn olsm_bg_calm(&self) -> bool {
        match (&self.ol, &self.state.olsm) {
            (Some(_), Some(o)) => o.man.debt().saturating_mul(2) < self.cfg.olsm_debt.soft.max(2),
            _ => true,
        }
    }

    pub fn olsm_debt_config(&self) -> crate::debt::Config {
        self.cfg.olsm_debt
    }

    pub fn set_olsm_debt(&mut self, cfg: crate::debt::Config) -> Result<()> {
        cfg.validate()?;
        self.cfg.olsm_debt = cfg;
        if let (Some(d), Some(o)) = (&mut self.ol, &self.state.olsm) {
            d.debt
                .update(cfg, o.man.debt(), self.poll_now, d.slots[MERGE].free());
            self.wake = true;
        }
        Ok(())
    }

    /// Per-tier maxima for per-shard diagnostics; no partition traversal.
    pub fn olsm_debt_tier_maxima(&self) -> Vec<usize> {
        self.state.olsm.as_ref().map_or_else(Vec::new, |o| {
            o.man.tier_maxima().take(o.man.tiers.len()).collect()
        })
    }

    pub fn olsm_admission_epoch(&self) -> u64 {
        self.ol.as_ref().map_or(0, |d| d.debt.epoch)
    }
    pub fn olsm_admission_deadline(&self) -> Option<u64> {
        self.ol.as_ref().and_then(|d| d.debt.deadline)
    }

    pub(super) fn olsm_wal_res(
        &mut self,
        txn: &mut Txn<D::Buf>,
        rec: &crate::state::Record,
    ) -> Result<u64> {
        match txn.class() {
            super::TxnClass::FloorFlush | super::TxnClass::OlsmMerge => {
                // The detached driver supplies the credit of all generations that
                // this publication does not release. No other class can spend it.
                return Ok(txn.manifest_admission.expect("manifest admission").1);
            }
            super::TxnClass::Foreground
            | super::TxnClass::System
            | super::TxnClass::RunMaintenance => {}
        }
        let Some(o) = &self.state.olsm else {
            return Ok(0);
        };
        let (mut bytes, mut entries) = (o.active.bytes(), o.active.entries());
        let (growth, count) = Self::olsm_growth(rec);
        txn.debt_wait.bytes = txn.debt_ops.as_ref().map_or(growth, |indices| {
            Self::olsm_ops_growth(indices.iter().map(|i| &rec.ops[*i])).0
        });
        bytes = bytes.saturating_add(growth);
        entries = entries.saturating_add(count);
        let active = self.mem_credit(bytes, entries);
        let frozen = o
            .frozen
            .as_ref()
            .map_or(0, |m| self.mem_credit(m.bytes(), m.entries()));
        // Never admit growth whose eventual publication exceeds the record limit.
        // Flush existing growth first; an intrinsically oversized first batch is refused.
        if self.olsm_publication_over_limit(active) {
            if o.active.is_empty() {
                return Err(StoreError::TxnTooLarge);
            }
            self.olsm_ring_pressure();
            self.force_ckpt();
            return Err(StoreError::WalFull);
        }
        Ok(active + frozen)
    }

    // Publication runs with both engine fields detached. Request the floor holder
    // directly: foreground throttling can prevent validate from ever doing this.
    fn olsm_manifest_pressure(&mut self, d: &mut OlsmDrv, o: &Olsm) {
        if o.frozen.is_none() && !o.active.is_empty() {
            d.want_freeze = true;
            self.wake = true;
        }
        self.force_ckpt();
    }

    /// Admission state that can improve an offline upgrade's WAL headroom.
    pub(crate) fn olsm_upgrade_headroom(&self) -> i128 {
        // Preserve improvements even while free space is below the legacy reserve.
        let legacy = if self.state.runs.is_empty() {
            0
        } else {
            2 * u64::from(self.cfg.max_unit_blocks) + self.relog_blocks(0)
        };
        i128::from(self.dir.wal_blocks - self.ring_used) - i128::from(legacy)
    }

    /// The manifest txn of the finished job in slot `s`; on success the engine switches to the new run set.
    ///
    /// A job whose `Task::done` (`out.is_some`) does not hold has no output to publish; the drivers check it before
    /// they call this, so the state is an engine bug. Nothing of the txn is submitted: the caller fails the shard
    /// ([`Shard::fail`]) instead of this path panicking in a release build.
    fn olsm_manifest(&mut self, d: &mut OlsmDrv, o: &mut Olsm, s: usize) -> Result<()> {
        let keep = self.olsm_credit(o, s == FLUSH);
        if let Some(len) = d.slots[s].manifest_bytes {
            let mub = u64::from(self.cfg.max_unit_blocks);
            let open = self
                .pipeline
                .back()
                .is_some_and(|u| u.st == super::UState::Open);
            let multi = self.multi_blocks(len);
            let legacy = if self.state.runs.is_empty() {
                0
            } else {
                2 * mub + self.relog_blocks(0)
            };
            let need = multi + 2 * mub + keep + legacy + if open { 2 * mub } else { 0 };
            let free = self.dir.wal_blocks - self.ring_used;
            // A Busy/Miss may have preceded validate's record-size guard. Never
            // turn a permanently oversized manifest into an endless WAL wait:
            // let submit report TxnTooLarge so the merge fallback can run.
            let limit = if s == FLUSH && d.mount_flush {
                self.dir.wal_blocks
            } else {
                self.dir.wal_blocks / 2
            };
            let oversized = multi > 0 && multi + 2 * mub > limit;
            if !oversized && free < need {
                if !d.slots[s].blocked_logged {
                    let (owner, lsn) = o
                        .frozen
                        .as_ref()
                        .map_or(("active", o.active.lsn_lo()), |m| ("frozen", m.lsn_lo()));
                    if o.frozen.is_some() || !o.active.is_empty() {
                        eprintln!(
                            "manifest blocked: need {need} WAL blocks, free {free}, floor pinned by {owner} lsn {lsn}"
                        );
                    } else {
                        eprintln!(
                            "manifest blocked: need {need} WAL blocks, free {free}, no memtable floor"
                        );
                    }
                    d.slots[s].blocked_logged = true;
                }
                self.olsm_manifest_pressure(d, o);
                return Err(StoreError::WalFull);
            }
        }
        let j = d.slots[s].job.as_ref().expect("finished job");
        let mut t: Txn<D::Buf> = Txn::new(MERGE_TOKEN);
        t.manifest_admission = Some((
            if s == FLUSH {
                super::TxnClass::FloorFlush
            } else {
                super::TxnClass::OlsmMerge
            },
            keep,
        ));
        t.replay_flush = s == FLUSH && d.mount_flush;
        t.sys = true;
        t.olsm = Some(d.slots[s].written.clone());
        match &j.task {
            Task::Flush { out, mem, .. } => {
                let Some(m) = out.as_ref() else {
                    return Err(StoreError::Invalid("manifest txn of an unfinished job"));
                };
                t.ops.push(Op::Put(run_key(m.id), RunDesc::of(m).encode()));
                t.ops.push(Op::Put(
                    FLUSHED_KEY.to_vec(),
                    mem.lsn_hi().to_le_bytes().to_vec(),
                ));
            }
            Task::Merge { job, out } => {
                let Some(out) = out.as_ref() else {
                    return Err(StoreError::Invalid("manifest txn of an unfinished job"));
                };
                for r in job.inputs() {
                    t.ops.push(Op::Del(run_key(r.id)));
                }
                for m in out.runs.iter().chain(&out.residuals) {
                    t.ops.push(Op::Put(run_key(m.id), RunDesc::of(m).encode()));
                }
                t.frees = out.freed.clone();
            }
        }
        let len = crate::wal::REC_HDR_LEN
            + t.ops
                .iter()
                .map(|op| match op {
                    Op::Put(k, v) => 7 + k.len() + v.len(),
                    Op::Del(k) => 3 + k.len(),
                    _ => unreachable!("manifest op"),
                })
                .sum::<usize>()
            + d.slots[s]
                .written
                .iter()
                .map(|e| 12 + 4 * e.crcs.len())
                .sum::<usize>()
            + 12 * t.frees.len();
        d.slots[s].manifest_bytes = Some(len);
        if let Task::Flush { mem, .. } = &j.task {
            assert!(
                len <= Self::flush_manifest_bound(mem.bytes(), mem.entries()),
                "flush manifest credit bound"
            );
        }
        debug_assert!(matches!(
            t.class(),
            super::TxnClass::FloorFlush | super::TxnClass::OlsmMerge
        ));
        let lsn = match self.submit(t) {
            Ok(lsn) => lsn,
            Err((e, _)) => {
                if e == StoreError::WalFull {
                    self.olsm_manifest_pressure(d, o);
                }
                let merge = match &d.slots[s].job.as_ref().expect("finished job").task {
                    Task::Merge { out, .. } => {
                        Some(out.as_ref().is_some_and(|o| o.prefix_end.is_some()))
                    }
                    Task::Flush { .. } => None,
                };
                match (&e, merge) {
                    (StoreError::TxnTooLarge, Some(true)) => self.olsm_restart_full(d, s),
                    (StoreError::TxnTooLarge, Some(false)) => self.olsm_refused(d, o, s),
                    _ => return Err(e),
                }
                return Ok(());
            }
        };
        let sl = &mut d.slots[s];
        let blocks: u64 = sl.written.drain(..).map(|x| x.nblk as u64).sum();
        d.stats.written_blocks += blocks;
        let j = sl.job.take().expect("finished job");
        sl.ready = false;
        sl.manifest_bytes = None;
        sl.blocked_since = None;
        sl.blocked_logged = false;
        d.stats.chunks_lt16 += j.cx.short_chunks;
        match j.task {
            Task::Flush { out, .. } => {
                let run = out.expect("done");
                if let Some(m) = d.manual.as_mut().filter(|m| m.is_active()) {
                    m.flushed(&run, lsn, sl.manual);
                }
                o.flush_done(run);
                // Logical publication blocks paid by the credit (including unit headers).
                d.stats.floor_credit_used += self
                    .multi_blocks(len)
                    .max((crate::wal::HDR_LEN + len).div_ceil(BLK) as u64);
                d.stats.flushes += 1;
                d.idle_tried = false;
            }
            Task::Merge { job, out } => {
                let out = out.expect("done");
                if let Some(m) = d.manual.as_mut().filter(|m| m.is_active()) {
                    m.merged(job.inputs(), &out, job.bottom(), lsn, sl.manual);
                }
                d.stats.merge_counts.add(&out.counts);
                d.cache.forget(&out.freed);
                d.stats.freed_blocks += out.freed.iter().map(|f| f.1 as u64).sum::<u64>();
                if job.gc() {
                    d.stats.gc_merges += 1;
                    let input: u64 = job.inputs().iter().map(|r| r.data_bytes()).sum();
                    let output: u64 = out
                        .runs
                        .iter()
                        .chain(&out.residuals)
                        .map(|r| r.data_bytes())
                        .sum();
                    d.stats.gc_bytes_reclaimed += input.saturating_sub(output);
                }
                if out.prefix_end.is_some() {
                    d.stats.gc_prefixes += 1;
                }
                o.man
                    .install_gc_prefix(job.inputs(), out.runs, out.residuals);
                d.stats.merges += 1;
                // the run set changed: an idle shard looks for the next garbage-driven merge at once
                d.idle_tried = false;
            }
        }
        Ok(())
    }

    /// A partial manifest exceeded the same hard record/page limits as an ordinary submission. `submit` returned
    /// without applying it and retained its reservations; all writes are already landed. Discard only the new output
    /// extents, leaving the original run set, read epochs and manifest locks unchanged, then retry the original GC.
    fn olsm_restart_full(&mut self, d: &mut OlsmDrv, s: usize) {
        let sl = &mut d.slots[s];
        debug_assert!(sl.landed());
        let old = sl.job.take().expect("finished prefix job");
        debug_assert!(old.cx.lease.is_empty() && old.cx.out.is_empty());
        d.stats.chunks_lt16 += old.cx.short_chunks;
        let Task::Merge { job, .. } = old.task else {
            unreachable!("only a GC prefix can restart as a complete merge")
        };
        for e in sl.written.drain(..) {
            d.stats.written_blocks += u64::from(e.nblk);
            self.unreserve(e.blk, e.nblk);
        }
        sl.pre.clear();
        sl.reads.clear();
        sl.ready = false;
        sl.manifest_bytes = None;
        sl.blocked_since = None;
        sl.blocked_logged = false;
        sl.lease = 0;
        sl.wake = true;
        sl.job = Some(Box::new(OlsmJob::new(
            self.next_compaction_id(),
            s as u8,
            Task::merge(job.restart_full()),
        )));
        d.stats.man_retries += 1;
    }

    /// Inputs one merge may take ([`crate::olsm::Manifest::set_max_inputs`]), from the tree's per-txn page budget (the
    /// distinct pages a txn probes): one leaf per input descriptor, one leaf for all output descriptors, the interior
    /// pages of one shared root-to-leaf path (the descriptor keys are one contiguous key range: `height - 1` pages) and
    /// one page a split of that range may add before the install: `inputs + height + 1` pages. Below that, the ceiling a
    /// refused manifest set ([`Shard::olsm_refused`]).
    fn olsm_max_inputs(&self, d: &OlsmDrv) -> usize {
        self.olsm_input_budget().min(d.refused_inputs)
    }

    fn olsm_input_budget(&self) -> usize {
        let fixed = self.state.tree.height() as usize + 1;
        self.txn_page_budget().saturating_sub(fixed)
    }

    /// Discard an unpublished merge after all its writes have landed. Input reads
    /// retain their pins until completion and are matched against the old job ID.
    fn olsm_discard_merge(&mut self, d: &mut OlsmDrv, o: &mut Olsm, s: usize) -> (usize, bool) {
        let sl = &mut d.slots[s];
        debug_assert!(sl.landed());
        let old = sl.job.take().expect("merge job on the owner");
        debug_assert!(old.cx.out.is_empty());
        for (blk, nblk) in old.cx.lease {
            self.unreserve(blk, nblk);
        }
        d.stats.chunks_lt16 += old.cx.short_chunks;
        let Task::Merge { job, .. } = old.task else {
            unreachable!("only a merge is refused without failing the shard")
        };
        for e in sl.written.drain(..) {
            d.stats.written_blocks += u64::from(e.nblk);
            self.unreserve(e.blk, e.nblk);
        }
        sl.pre.clear();
        sl.reads.clear();
        sl.ready = false;
        sl.manifest_bytes = None;
        sl.blocked_since = None;
        sl.blocked_logged = false;
        sl.lease = 0;
        sl.meta = 0;
        sl.wake = false;
        sl.no_space = false;
        o.man.abort_merge(job.inputs());
        (job.inputs().len(), std::mem::take(&mut sl.manual))
    }

    /// Narrow the policy that picked an oversized manifest, leaving the input
    /// runs and their age order in place for the retry.
    fn olsm_refused(&mut self, d: &mut OlsmDrv, o: &mut Olsm, s: usize) {
        let (inputs, manual) = self.olsm_discard_merge(d, o, s);
        let narrower = match inputs {
            1 => 0,
            2 => 1,
            n => (n / 2).max(2),
        };
        d.stats.merges_refused += 1;
        if manual {
            if let Some(m) = &mut d.manual {
                m.refused(narrower);
            }
            return;
        }
        // Later merges take at most half this one's runs, never below two while narrowing (a three-run refusal retries
        // with two). A refused merge of two retries with one, the narrowest job `Manifest::pick` takes (a single run
        // moving down). A refused merge of one proves that no merge fits the per-txn limits - a wider one writes more
        // ops and probes more pages - so merging stops (0) and the line below says so; nothing is picked afterwards,
        // which makes it the one report.
        d.refused_inputs = d.refused_inputs.min(narrower);
        if d.refused_inputs == 0 {
            eprintln!(
                "WARNING olsm: the manifest txn of a merge of one run exceeds the per-txn limits: no narrower merge \
                 exists, omap merging stops on this shard"
            );
        } else {
            eprintln!(
                "WARNING olsm: the manifest txn of a merge of {inputs} runs exceeds the per-txn limits: dropped \
                 unpublished, merges now take at most {} runs",
                d.refused_inputs
            );
        }
    }

    /// Run `f` with the engine and a reader over the run cache (object layer reads). `Miss`: a read was queued (or the
    /// queue was full); the shard wakes the caller when it completes.
    fn olsm_with<T>(&mut self, f: impl FnOnce(&Olsm, &mut Io<'_, D>) -> Result<T>) -> Result<T> {
        let (Some(mut d), Some(o)) = (self.ol.take(), self.state.olsm.take()) else {
            return Err(StoreError::Invalid("store without the omap LSM engine"));
        };
        let r = f(
            &o,
            &mut Io {
                sh: self,
                d: &mut d,
            },
        );
        if !matches!(r, Err(StoreError::Miss)) {
            d.cache.op_done();
        }
        // a foreground read restarts the idle period of the cleanup (adr 0782)
        d.fg_reads += 1;
        d.idle_sig = Some(self.olsm_fg_sig(&d, &o));
        d.idle_since = self.poll_now;
        d.idle_tried = false;
        self.state.olsm = Some(o);
        self.ol = Some(d);
        r
    }

    /// Whether an engine call started a demand chunk read since the last call of this (then cleared). The read of a
    /// refused listing pass that started none is still in flight from an earlier pass.
    pub(crate) fn olsm_take_demand_read(&mut self) -> bool {
        self.ol
            .as_mut()
            .is_some_and(|d| std::mem::take(&mut d.demand_read))
    }

    /// The LSN of the newest omap op the engine holds (memtables and runs): unchanged by flushes and merges, which
    /// move data without changing it, so a key-position continuation of an enumeration stays exact while it holds.
    pub(crate) fn olsm_generation(&self) -> u64 {
        self.state.olsm.as_ref().map_or(0, |o| {
            let frozen = o.frozen.as_ref().map_or(0, |f| f.lsn_hi());
            o.active.lsn_hi().max(frozen).max(o.man.flushed_lsn)
        })
    }

    /// Whether metadata alone bounds the entries a point removal of `[first, end)` would visit (puts and point
    /// tombstones, so both its live keys and its enumeration work) below the configured threshold. Zero selects native
    /// range removal without inspecting any sources.
    pub(crate) fn olsm_point_remove_range(
        &self,
        over: Option<&crate::olsm::Memtable>,
        id: OmapId,
        first: &[u8],
        end: &[u8],
    ) -> Option<usize> {
        #[cfg(feature = "splinterdb")]
        if self.splinter.is_some() {
            return None;
        }
        #[cfg(feature = "rocksdb")]
        if self.rocks.is_some() {
            // Native source metadata cannot bound keys already materialized in
            // the external DB. Preserve RocksDB's logical range operation.
            return None;
        }
        let threshold = self.cfg.omap_delete_range_threshold;
        if threshold == 0 {
            return None;
        }
        let limit = usize::try_from(threshold).ok()?;
        let o = self.state.olsm.as_ref()?;
        (with_over(o, over).range_entry_upper_bound(id, first, end, threshold) < threshold)
            .then_some(limit)
    }

    /// Exact live keys of `[from, end)` (`excl`: strictly after `from`), at most `max`.
    /// Unlike an unrestricted listing, neither demand reads nor prefetch advance past `end`.
    pub(crate) fn olsm_range_keys(
        &mut self,
        over: Option<&crate::olsm::Memtable>,
        id: OmapId,
        from: &[u8],
        excl: bool,
        end: &[u8],
        max: usize,
    ) -> Result<(Vec<Bytes>, bool)> {
        self.olsm_with(|o, io| {
            crate::olsm::read::list_range_keys(&with_over(o, over), io, id, from, excl, end, max)
        })
    }

    /// Omap value of `key` of object `id`; `over` = newer ops not committed yet (a txn's own ops), read first.
    pub fn olsm_get(
        &mut self,
        over: Option<&crate::olsm::Memtable>,
        id: OmapId,
        key: &[u8],
    ) -> Result<Option<Bytes>> {
        #[cfg(feature = "splinterdb")]
        if self.splinter.is_some() {
            if over.is_some() {
                return Err(StoreError::Invalid("native overlay on SplinterDB"));
            }
            return self.splinter_get(None, id.onode, key);
        }
        self.olsm_with(|o, io| crate::olsm::read::get(&with_over(o, over), io, id, key))
    }

    /// Up to `max` omap entries of object `id` from `from` (`excl`: after it) whose keys start with `prefix`; `true` =
    /// more follow. `over` as for [`Shard::olsm_get`].
    pub fn olsm_list(
        &mut self,
        over: Option<&crate::olsm::Memtable>,
        id: OmapId,
        from: &[u8],
        excl: bool,
        prefix: &[u8],
        max: usize,
    ) -> Result<(Vec<(Bytes, Bytes)>, bool)> {
        #[cfg(feature = "splinterdb")]
        if self.splinter.is_some() {
            if over.is_some() {
                return Err(StoreError::Invalid("native overlay on SplinterDB"));
            }
            return self.splinter_list(None, id.onode, from, excl, prefix, max);
        }
        self.olsm_with(|o, io| {
            crate::olsm::read::list_from(&with_over(o, over), io, id, from, excl, prefix, max)
        })
    }

    /// Smallest object id `>= from` with an entry in a run (object-layer check: the walk over the ids the runs hold,
    /// see [`crate::olsm::read::next_run_id`]).
    pub(crate) fn olsm_next_run_id(&mut self, from: OmapId) -> Result<Option<OmapId>> {
        self.olsm_with(|o, io| crate::olsm::read::next_run_id(&with_over(o, None), io, from))
    }

    /// One bounded step of an omap listing ([`crate::olsm::read::list_page`]): `pos` and `out` carry the progress, also
    /// across a [`StoreError::Miss`]. `over` as for [`Shard::olsm_get`].
    pub fn olsm_list_page(
        &mut self,
        over: Option<&crate::olsm::Memtable>,
        q: &crate::olsm::read::ListQuery,
        pos: &mut crate::olsm::read::ListPos,
        out: &mut Vec<(Bytes, Bytes)>,
    ) -> Result<crate::olsm::read::ListEnd> {
        self.olsm_with(|o, io| crate::olsm::read::list_page(&with_over(o, over), io, q, pos, out))
    }

    /// Values of `keys` of object `id` (present keys only, in the given order): one engine pass (see
    /// [`crate::olsm::read::by_keys`]). `over` as for [`Shard::olsm_get`].
    pub fn olsm_by_keys(
        &mut self,
        over: Option<&crate::olsm::Memtable>,
        id: OmapId,
        keys: &[Bytes],
    ) -> Result<Vec<(Bytes, Bytes)>> {
        #[cfg(feature = "splinterdb")]
        if self.splinter.is_some() {
            if over.is_some() {
                return Err(StoreError::Invalid("native overlay on SplinterDB"));
            }
            return self.splinter_by_keys(None, id.onode, keys);
        }
        self.olsm_with(|o, io| crate::olsm::read::by_keys(&with_over(o, over), io, id, keys))
    }

    /// Format upgrade S7 (adr 0611): `batch` (omap entries read from the tree, `(object id, key, value)` in keyspace
    /// order) becomes the active memtable at the shard's last lsn and is frozen at the next driver pass; the normal flush
    /// writes it as one run and its manifest txn installs it. Only while the engine buffers nothing
    /// ([`Shard::olsm_flushed`]): the upgrade waits for the install between batches.
    pub fn olsm_upgrade_batch(&mut self, batch: Vec<(OmapId, Bytes, Bytes)>) -> Result<()> {
        let mut mem = crate::olsm::Memtable::new();
        for (id, k, v) in batch {
            mem.put(self.next_lsn - 1, id, k, v);
        }
        self.olsm_upgrade_mem(&mut mem)
    }

    pub(crate) fn olsm_upgrade_mem(&mut self, mem: &mut crate::olsm::Memtable) -> Result<()> {
        #[cfg(feature = "splinterdb")]
        if self.splinter.is_some() {
            return Err(StoreError::Invalid(
                "SplinterDB engine conversion is not an LSM format upgrade",
            ));
        }
        #[cfg(feature = "rocksdb")]
        if self.rocks.is_some() {
            return Err(StoreError::Invalid(
                "RocksDB engine conversion is not an LSM format upgrade",
            ));
        }
        let legacy = if self.state.runs.is_empty() {
            0
        } else {
            2 * u64::from(self.cfg.max_unit_blocks) + self.relog_blocks(0)
        };
        let (Some(d), Some(o)) = (&mut self.ol, &mut self.state.olsm) else {
            return Err(StoreError::Invalid("store without the omap LSM engine"));
        };
        if !o.active.is_empty() || o.frozen.is_some() {
            return Err(StoreError::Invalid(
                "upgrade batch while the engine buffers ops",
            ));
        }
        let mub = u64::from(self.cfg.max_unit_blocks);
        let len = Self::flush_manifest_bound(mem.bytes(), mem.entries());
        let mp = self.cfg.max_unit_blocks as usize * BLK - crate::wal::HDR_LEN;
        // No foreground admission precedes an upgrade batch, so also cover an
        // outstanding open unit and PAD here.
        let credit = if len <= mp {
            2 * mub
        } else {
            (len.div_ceil(mp) as u64 + 2) * mub
        };
        if len > mp && credit > self.dir.wal_blocks / 2 {
            return Err(StoreError::TxnTooLarge);
        }
        if self.dir.wal_blocks - self.ring_used < credit + legacy + 2 * mub {
            self.force_ckpt();
            return Err(StoreError::WalFull);
        }
        o.active = std::mem::take(mem);
        d.want_freeze = true;
        self.wake = true;
        Ok(())
    }

    /// Request materialization of the active foreign overlay without changing native sync/ACK semantics.
    #[cfg(feature = "splinterdb")]
    pub(crate) fn request_omap_flush(&mut self) {
        if self
            .state
            .splinter_mem
            .as_ref()
            .is_some_and(|o| !o.active.is_empty())
            && let Some(d) = &mut self.ol
        {
            d.want_freeze = true;
            self.wake = true;
        }
    }

    #[cfg(test)]
    pub(crate) fn olsm_flush_for_test(&mut self) {
        self.ol.as_mut().expect("native driver").want_freeze = true;
    }

    /// The engine buffers no op: every memtable is flushed and installed (`true` also without the engine).
    pub fn olsm_flushed(&self) -> bool {
        #[cfg(feature = "splinterdb")]
        if let Some(mem) = &self.state.splinter_mem {
            return mem.is_empty();
        }
        #[cfg(feature = "rocksdb")]
        if let Some(mem) = &self.state.rocks_mem {
            return mem.is_empty();
        }
        self.state
            .olsm
            .as_ref()
            .is_none_or(|o| o.active.is_empty() && o.frozen.is_none())
    }

    /// Freeze size of the active memtable (`mt_soft`, bytes): the batch size of the S7 upgrade (adr 0611).
    pub fn olsm_batch_bytes(&self) -> Option<usize> {
        self.ol.as_ref().map(|d| d.mt_soft)
    }

    /// Bytes of the engine's omap on this shard: device blocks of the live runs (chunks and meta, tier 0 and every
    /// partition) plus the keys and values buffered in both memtables. `None` = store without the engine.
    pub fn olsm_bytes(&self) -> Option<u64> {
        #[cfg(feature = "rocksdb")]
        if let Some(r) = &self.rocks {
            let mem = self
                .state
                .rocks_mem
                .as_ref()
                .expect("RocksDB buffers")
                .bytes();
            return Some(r.client.allocated_bytes().saturating_add(mem as u64));
        }
        let o = self.state.olsm.as_ref()?;
        let mem = o.active.bytes() + o.frozen.as_ref().map_or(0, |f| f.bytes());
        #[cfg(feature = "splinterdb")]
        if let Some(r) = &self.splinter {
            let mem = self
                .state
                .splinter_mem
                .as_ref()
                .expect("SplinterDB buffers")
                .bytes();
            return Some(r.client.allocated_bytes().saturating_add(mem as u64));
        }
        Some(o.man.space().blocks * BLK as u64 + mem as u64)
    }
}

/// The engine's sources with `over` as the newest memtable.
fn with_over<'a>(
    o: &'a Olsm,
    over: Option<&'a crate::olsm::Memtable>,
) -> crate::olsm::read::Sources<'a> {
    o.sources_over(over)
}

/// Lsn of the oldest omap op only in a memtable of `o` (`None`: nothing buffered).
fn olsm_floor_of(o: &Olsm) -> Option<u64> {
    match &o.frozen {
        Some(f) => Some(f.lsn_lo()),
        None => (!o.active.is_empty()).then(|| o.active.lsn_lo()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::EncryptedDev;
    use crate::dev::encrypted::tests::TestDev;
    use crate::dev::{SimClock, SimConfig, SimDev, SimDisk};
    use crate::layout::{MkfsParams, mkfs};

    fn mounted() -> Shard<SimDev> {
        mounted_with(false)
    }

    // Saturate the deferrable class and leave one in-flight buffer at the size of the test writes.
    fn staging_pressure_shard(epoch: Option<u64>) -> (SimClock, Shard<EncryptedDev<TestDev>>) {
        let mut sim = SimConfig::new(64 << 20);
        sim.jitter_ns = 0;
        sim.max_xfer_lbas = 2;
        let disk = SimDisk::new(sim);
        let mut clk = SimClock::default();
        let params = MkfsParams {
            shards: 1,
            wal_blocks: 512,
            align_blocks: 1,
            cell_pages: 128,
            omap_lsm: true,
            root_secret: Some(crate::encrypt::RootSecret::new((0..128).collect())),
            ..Default::default()
        };
        let (sb, dirs) = mkfs(&mut disk.queue(), &mut clk, &params).unwrap();
        let key = crate::encrypt::mount_key(&sb, params.root_secret.as_ref())
            .unwrap()
            .unwrap();
        let dev = EncryptedDev::new(
            TestDev::with_epoch(&disk, epoch),
            crate::encrypt::queue_cipher(&key).unwrap(),
        );
        let cfg = ShardCfg {
            ckpt_interval_ns: u64::MAX,
            ..Default::default()
        };
        let (mut sh, _) = Shard::mount(dev, &mut clk, &sb, &dirs[0], cfg, false).unwrap();
        sh.dev.inner_mut().limit_staging(2 * BLK);
        (clk, sh)
    }

    #[test]
    fn encrypted_data_backlog_waits_for_staging_release_before_ack() {
        let (clk, mut sh) = staging_pressure_shard(Some(0));
        let mut txn = Txn::new(7);
        txn.put(b"data", b"pending");
        let writes = [1, 2];
        for byte in writes {
            let blk = sh.alloc(2).unwrap();
            let data = Bytes::from(vec![byte; 2 * BLK]);
            txn.data.push((blk, sh.view_buf(&data).unwrap()));
        }
        sh.submit(txn).unwrap();
        assert_eq!(sh.data_backlog.0.len(), 1);
        assert_eq!(sh.data_backlog.1, super::super::Stop::Dma);
        assert_eq!(sh.dev.inner().staging_refusals, 1);
        assert_eq!(sh.adm.inflight, 2 * BLK as u64);
        assert_eq!(sh.dev_idle.admit.outstanding(), 4 * BLK as u64);

        let mut out = Vec::new();
        sh.poll(clk.t, &mut out);
        sh.end_pass();
        sh.poll(clk.t, &mut out);
        assert!(
            out.iter()
                .all(|e| !matches!(e, Event::Acked(_) | Event::Failed(_)))
        );
        assert_eq!(sh.dev.inner().staging_refusals, 1, "no release yet");
        assert_eq!(sh.data_backlog.0.len(), 1);
        for _ in 0..writes.len() + 1 {
            let Some(at) = sh.dev.next_deadline() else {
                break;
            };
            sh.poll(at, &mut out);
        }
        assert!(sh.failed.is_none());
        assert!(sh.data_backlog.0.is_empty());
        assert!(out.iter().any(|e| matches!(e, Event::Acked(7))));
        assert_eq!(sh.adm.inflight, 0);
        assert_eq!(sh.dev_idle.admit.outstanding(), 0);
    }

    fn data_backlog_without_local_io(epoch: Option<u64>) {
        let (clk, mut sh) = staging_pressure_shard(epoch);
        sh.dev.inner_mut().block_staging();
        let blk = sh.alloc(2).unwrap();
        let data = Bytes::from(vec![1; 2 * BLK]);
        let mut txn = Txn::new(7);
        txn.put(b"data", b"pending");
        txn.data.push((blk, sh.view_buf(&data).unwrap()));
        sh.submit(txn).unwrap();
        assert_eq!(sh.data_backlog.0.len(), 1);
        assert_eq!(sh.dev.inner().staging_refusals, 1);

        let mut out = Vec::new();
        let mut now = clk.t;
        // Drain the WAL write first. The later staging release has no local completion to drive it.
        for _ in 0..4 {
            let Some(at) = sh.dev.next_deadline() else {
                break;
            };
            now = at;
            sh.poll(now, &mut out);
        }
        assert_eq!(sh.dev.in_flight(), 0);
        assert_eq!(sh.data_backlog.0.len(), 1);
        if epoch.is_some() {
            assert_eq!(sh.dev.inner().staging_refusals, 1);
        }
        assert!(out.iter().all(|e| !matches!(e, Event::Acked(7))));
        sh.dev.inner_mut().release_staging();
        sh.poll(now, &mut out);
        assert!(sh.data_backlog.0.is_empty());
        for _ in 0..4 {
            let Some(at) = sh.dev.next_deadline() else {
                break;
            };
            sh.poll(at, &mut out);
        }
        assert!(sh.failed.is_none());
        assert!(out.iter().any(|e| matches!(e, Event::Acked(7))));
    }

    #[test]
    fn encrypted_data_backlog_resumes_after_cross_core_release() {
        data_backlog_without_local_io(Some(0));
    }

    #[test]
    fn encrypted_data_backlog_retries_without_release_epoch() {
        data_backlog_without_local_io(None);
    }

    #[test]
    fn encrypted_olsm_pump_waits_for_staging_release() {
        let (clk, mut sh) = staging_pressure_shard(Some(0));
        let blocks = [sh.alloc(2).unwrap(), sh.alloc(2).unwrap()];
        let d = sh.ol.as_mut().unwrap();
        for blk in blocks {
            d.wq.push_back((blk, Bytes::from(vec![9; 2 * BLK]), FLUSH));
        }
        d.slots[FLUSH].queued = 2;
        let mut out = Vec::new();
        sh.poll(clk.t, &mut out);
        sh.poll(clk.t, &mut out);
        assert!(sh.failed.is_none());
        assert_eq!(sh.dev.inner().staging_refusals, 1, "no release yet");
        let d = sh.ol.as_ref().unwrap();
        assert_eq!(d.wq.front().unwrap().0, blocks[1]);
        assert_eq!((d.slots[FLUSH].queued, d.slots[FLUSH].w_inflight), (1, 1));

        let at = sh.dev.next_deadline().unwrap();
        sh.poll(at, &mut out);
        let d = sh.ol.as_ref().unwrap();
        assert!(d.wq.is_empty());
        assert_eq!((d.slots[FLUSH].queued, d.slots[FLUSH].w_inflight), (0, 1));
        let at = sh.dev.next_deadline().unwrap();
        sh.poll(at, &mut out);
        assert!(sh.ol.as_ref().unwrap().slots[FLUSH].landed());
        assert!(sh.failed.is_none());
    }

    /// The run cache and the data cache share the tree budget the tree has not allocated: each may take the other's
    /// unused part, never less than half.
    #[test]
    fn lend_share_takes_the_unused_part_and_keeps_half() {
        let f = Shard::<SimDev>::lend_share;
        assert_eq!(f(100, 0), 100);
        assert_eq!(f(100, 30), 70);
        assert_eq!(f(100, 50), 50);
        assert_eq!(f(100, 100), 50);
        assert_eq!(f(101, 101), 51);
        assert_eq!(f(0, 7), 0);
    }

    #[test]
    fn checked_put_preserves_floor_credit_and_eligible_byte_charge() {
        use crate::olsm::wire::OOp;
        let mut sh = mounted_with(true);
        let mut ops = pressure_put(1, b"key", b"value").ops;
        let Op::Omap(plain) = &ops[0] else {
            panic!("native put");
        };
        let (id, n, blob) = plain.put().unwrap();
        let mut encoded = n.to_le_bytes().to_vec();
        encoded.extend_from_slice(blob);
        let run = crate::obj::KvRunData::from_encoding(Bytes::from(encoded)).unwrap();
        let checked = OOp::from_run(id, &run);
        assert!(matches!(checked, OOp::CheckedPut(_)));
        let expected = Shard::<SimDev>::olsm_ops_growth(ops.iter());
        ops[0] = Op::Omap(checked);
        assert_eq!(Shard::<SimDev>::olsm_ops_growth(ops.iter()), expected);
        // A large exempt bookkeeping put reserves WAL credit but is not paced.
        ops.extend(pressure_put(2, b"metadata", &[7; 4096]).ops);
        let rec = Record {
            lsn: 1,
            ops,
            data: vec![],
            frees: vec![],
        };
        let mut txn = Txn::new(1);
        txn.debt_ops = Some(vec![0]);
        let checked_credit = sh.olsm_wal_res(&mut txn, &rec).unwrap();
        assert_eq!(txn.debt_wait.bytes, expected.0);
        let mut plain_rec = rec.clone();
        plain_rec.ops[0] = pressure_put(1, b"key", b"value").ops.remove(0);
        assert_eq!(
            sh.olsm_wal_res(&mut txn, &plain_rec).unwrap(),
            checked_credit
        );
        assert_eq!(txn.debt_wait.bytes, expected.0);
    }

    /// A store with the omap engine: the run cache's capacity follows the tree budget the tree has not allocated, plus
    /// the slack of the memtables' reserve (am. 6; an empty engine: both memtables' `mt_soft`).
    #[test]
    fn run_cache_borrows_the_unallocated_tree_budget() {
        let mut sh = mounted_with(true);
        let own = sh.ol.as_ref().expect("engine").own_cap;
        let mt = 2 * sh.ol.as_ref().expect("engine").mt_soft;
        sh.olsm_step();
        let lend = sh.lendable() as usize;
        assert!(lend > 0);
        let cap = sh.ol.as_ref().expect("engine").cache.cap();
        assert_eq!(
            cap,
            own + Shard::<SimDev>::lend_share(lend as u64, 0) as usize + mt
        );
        // the data cache reports what it holds above its floor: the run cache keeps at least half
        sh.set_data_cache_held(lend as u64);
        sh.olsm_step();
        let cap = sh.ol.as_ref().expect("engine").cache.cap();
        assert_eq!(cap, own + (lend - lend / 2) + mt);
    }

    /// adr 0633 am. 6: the run cache borrows the memtables' unused reserve and the data cache's unused floor, and gives
    /// them back at the next fit once the memtables hold bytes or the data cache fills its floor.
    #[test]
    fn run_cache_borrows_unused_memtable_reserve_and_data_floor() {
        let mut sh = mounted_with(true);
        let (own, mt_soft) = {
            let d = sh.ol.as_ref().expect("engine");
            (d.own_cap, d.mt_soft)
        };
        sh.set_data_cache_floor_free(1 << 20);
        sh.olsm_fit_cache();
        let l = Shard::<SimDev>::lend_share(sh.lendable(), 0) as usize;
        let cap = |sh: &Shard<SimDev>| sh.ol.as_ref().expect("engine").cache.cap();
        assert_eq!(cap(&sh), own + l + 2 * mt_soft + (1 << 20));
        // the data cache filled its floor: that part goes back
        sh.set_data_cache_floor_free(0);
        sh.olsm_fit_cache();
        assert_eq!(cap(&sh), own + l + 2 * mt_soft);
        // a slack never exceeds the reserve: memtables at or above it lend nothing
        assert_eq!(
            Shard::<SimDev>::olsm_slack(sh.ol.as_ref().unwrap(), 3 * mt_soft as u64, 0, true),
            0
        );
        assert_eq!(
            Shard::<SimDev>::olsm_slack(sh.ol.as_ref().unwrap(), mt_soft as u64, 7, true),
            mt_soft as u64 + 7
        );
        // a DMA-pool device (reads not in RAM buffers) lends nothing (review: the pool's budget is bound)
        assert_eq!(
            Shard::<SimDev>::olsm_slack(sh.ol.as_ref().unwrap(), 0, 1 << 20, false),
            0
        );
        // the borrowed slack is not the data cache's competitor for the lendable tree budget: a run cache holding its
        // own share plus the slack leaves the data cache the whole lendable budget
        sh.set_data_cache_floor_free(1 << 20);
        sh.olsm_fit_cache();
        let lendable = sh.lendable();
        let blocks = (own + 2 * mt_soft + (1 << 20)) / BLK;
        sh.fill_run_cache_for_test(blocks);
        assert!(sh.ol.as_ref().unwrap().cache.bytes() >= own + 2 * mt_soft);
        assert_eq!(sh.ol.as_ref().unwrap().borrowed(), 0);
        assert_eq!(sh.data_cache_lend(), lendable);
    }

    /// adr 0633 am. 7: the trim names this shard as the consumer of the device's registered cache memory and its
    /// budget is the combined cap of the caches that fill it — the run block cache's cap (the one the driver's fit
    /// set) plus the data cache's floor and its lend share of the tree budget the run cache has not borrowed (the
    /// numbers the fit and [`ShardStore::dc_cap`] use). The driver pass computes it with the driver taken out of
    /// `self` exactly as with it in place: the run cache's borrow is the data cache's competitor for the lendable
    /// budget, and the full `lendable` standing in for the share would inflate the budget by the borrow. The device
    /// sums the budgets of its shards and demotes its cache chunks above the sum; every driver pass repeats the
    /// call, and the budget follows the caps as the memtables and the caches borrow and give back.
    #[test]
    fn trim_ram_passes_the_combined_cache_caps() {
        let mut sh = mounted_with(true);
        let shard = sh.shard;
        let budget = |sh: &Shard<SimDev>| {
            let d = sh.ol.as_ref().expect("engine");
            let rc = d.cache.cap() as u64;
            let lend = Shard::<SimDev>::lend_share(sh.lendable(), d.borrowed());
            (sh.data_floor_blocks() + lend / BLK as u64) * BLK as u64 + rc
        };
        assert!(sh.lendable() > 0, "the fresh tree has not allocated its budget");
        assert!(sh.dev.recorded_trims().is_empty(), "nothing trimmed yet");
        sh.trim_ram();
        assert_eq!(sh.dev.recorded_trims(), vec![(shard, budget(&sh))]);
        // the data cache reported a free floor: the run cache's cap — and the budget with it — grew
        sh.set_data_cache_floor_free(1 << 20);
        let (mut d, mut o) = (sh.ol.take().expect("engine"), sh.state.olsm.take().expect("engine"));
        sh.olsm_drive(&mut d, &mut o);
        (sh.ol, sh.state.olsm) = (Some(d), Some(o));
        let trims = sh.dev.recorded_trims();
        assert_eq!(trims.len(), 2, "the driver pass trimmed");
        assert_eq!(trims[1], (shard, budget(&sh)));
        assert!(trims[1].1 > trims[0].1, "the borrowed floor grew the budget");
        // the run cache filled to its cap: it borrows the lendable budget, so the data cache's share — the
        // budget's lend — falls to the run cache's competitor boundary (at most half of it)
        let (cap, bytes) = {
            let d = sh.ol.as_ref().expect("engine");
            (d.cache.cap(), d.cache.bytes())
        };
        sh.fill_run_cache_for_test((cap - bytes) / BLK);
        assert!(
            sh.ol.as_ref().expect("engine").borrowed() > 0,
            "the run cache borrows the lendable budget"
        );
        let (mut d, mut o) = (sh.ol.take().expect("engine"), sh.state.olsm.take().expect("engine"));
        sh.olsm_drive(&mut d, &mut o);
        (sh.ol, sh.state.olsm) = (Some(d), Some(o));
        let trims = sh.dev.recorded_trims();
        assert_eq!(trims.len(), 3, "the driver pass trimmed with the borrow in place");
        assert_eq!(trims[2], (shard, budget(&sh)));
        assert!(
            trims[2].1 < trims[1].1,
            "the run cache's borrow shrank the data cache's lend share and the budget with it"
        );
        // a write fills the active memtable: its room below the reserve shrinks and the budget follows it down
        let mut clk = SimClock::default();
        pressure_submit(&mut sh, &mut clk, pressure_put(1, b"key", b"value"));
        let mt = |sh: &Shard<SimDev>| sh.state.olsm.as_ref().unwrap().active.bytes();
        for _ in 0..1000 {
            pressure_poll(&mut sh, &mut clk);
            if mt(&sh) > 0 {
                break;
            }
        }
        assert!(mt(&sh) > 0, "the write landed in the active memtable");
        sh.trim_ram();
        let trims = sh.dev.recorded_trims();
        assert_eq!(*trims.last().unwrap(), (shard, budget(&sh)));
        assert!(
            trims.last().unwrap().1 < trims[1].1,
            "the memtable grew into its reserve: the budget shrank"
        );
    }

    fn mounted_with(omap_lsm: bool) -> Shard<SimDev> {
        mounted_on(&SimDisk::new(SimConfig::new(64 << 20)), omap_lsm)
    }

    fn mounted_on(disk: &SimDisk, omap_lsm: bool) -> Shard<SimDev> {
        let mut dev = disk.queue();
        let mut clk = SimClock::default();
        let (sb, dirs) = mkfs(
            &mut dev,
            &mut clk,
            &MkfsParams {
                shards: 1,
                wal_blocks: 512,
                align_blocks: 1,
                cell_pages: 128,
                omap_lsm,
                ..Default::default()
            },
        )
        .unwrap();
        Shard::mount(dev, &mut clk, &sb, &dirs[0], ShardCfg::default(), false)
            .unwrap()
            .0
    }

    fn pressure_poll(sh: &mut Shard<SimDev>, clk: &mut SimClock) {
        let mut events = Vec::new();
        sh.poll(clk.t, &mut events);
        assert!(sh.failed.is_none(), "{:?}", sh.failed);
        clk.idle(sh.dev.next_deadline());
    }

    fn pressure_submit(sh: &mut Shard<SimDev>, clk: &mut SimClock, mut t: Txn<Vec<u8>>) {
        for _ in 0..10_000 {
            match sh.submit(t) {
                Ok(_) => return,
                Err((StoreError::Busy | StoreError::WalFull | StoreError::Miss, back)) => {
                    t = back;
                    pressure_poll(sh, clk);
                }
                Err((e, _)) => panic!("unexpected submit error {e:?}"),
            }
        }
        panic!("admission did not resume");
    }

    fn pressure_put(token: u64, key: &[u8], value: &[u8]) -> Txn<Vec<u8>> {
        use crate::olsm::wire::{OOp, put_blob};
        let (n, blob) = put_blob(&[(key.to_vec(), value.to_vec())]);
        let mut t = Txn::new(token);
        t.ops.push(Op::Omap(OOp::Put {
            id: OmapId::test(1),
            n,
            blob,
        }));
        t
    }

    #[test]
    fn manual_key_range_waits_for_existing_merge_while_new_writes_continue() {
        use crate::olsm::manual::ManualCompactPhase;

        let mut sh = mounted_with(true);
        let mut clk = SimClock::default();
        sh.olsm_helpers(true);
        let mut held = None;
        for i in 0..crate::olsm::FAN as u64 {
            pressure_submit(&mut sh, &mut clk, pressure_put(i + 1, b"m", &[i as u8]));
            sh.olsm_flush_for_test();
            for _ in 0..1000 {
                pressure_poll(&mut sh, &mut clk);
                if let Some(mut job) = sh.take_compaction(true) {
                    while !job.step(1) {}
                    assert!(sh.return_compaction(job, true));
                }
                if sh.olsm_flushed() {
                    break;
                }
            }
            assert!(sh.olsm_flushed());
        }
        for _ in 0..1000 {
            pressure_poll(&mut sh, &mut clk);
            if let Some(job) = sh.take_compaction(false) {
                held = Some(job);
                break;
            }
        }
        let held = held.expect("an automatic merge was sent to a helper");
        let id = OmapId::test(1);
        let span = KeySpan::in_object(id, b"m", Some(b"n"));
        sh.olsm_start_manual(11, Arc::from([span]));
        for i in 0..4 {
            pressure_submit(&mut sh, &mut clk, pressure_put(100 + i, b"m", b"post"));
            pressure_poll(&mut sh, &mut clk);
            assert!(sh.olsm_manual_status().unwrap().phase.is_active());
        }
        assert!(sh.return_compaction(held, true));
        // The helper is stopping. The returned automatic job and the manual job
        // keep progressing inline while newer generations keep being flushed.
        sh.olsm_helpers(false);
        let mut last = 0;
        for i in 0..10_000u64 {
            if i % 16 == 0 {
                pressure_submit(
                    &mut sh,
                    &mut clk,
                    pressure_put(200 + i, b"m", &i.to_le_bytes()),
                );
                sh.olsm_flush_for_test();
                last = i;
            }
            pressure_poll(&mut sh, &mut clk);
            if !sh.olsm_manual_status().unwrap().phase.is_active() {
                break;
            }
        }
        let status = sh.olsm_manual_status().unwrap();
        assert_eq!(status.phase, ManualCompactPhase::Completed, "{status:?}");
        assert_eq!(status.counters.flushes, 0);
        assert!(status.counters.merges >= 1);
        assert!(sh.olsm_stats().unwrap().inline_rounds > 0);
        loop {
            match sh.olsm_get(None, id, b"m") {
                Ok(v) => {
                    assert_eq!(v.unwrap().as_ref(), &last.to_le_bytes());
                    break;
                }
                Err(StoreError::Miss) => pressure_poll(&mut sh, &mut clk),
                Err(e) => panic!("{e}"),
            }
        }
    }

    #[test]
    fn manual_compaction_budget_failure_leaves_inputs_available_for_retry() {
        use crate::olsm::manual::ManualCompactPhase;

        let mut sh = mounted_with(true);
        let mut clk = SimClock::default();
        pressure_submit(&mut sh, &mut clk, pressure_put(1, b"key", b"value"));
        sh.ol.as_mut().unwrap().refused_inputs = 0;
        sh.olsm_start_manual(11, Arc::from([KeySpan::whole()]));
        sh.ol.as_mut().unwrap().manual.as_mut().unwrap().input_limit = 0;
        for _ in 0..1000 {
            pressure_poll(&mut sh, &mut clk);
            if !sh.olsm_manual_status().unwrap().phase.is_active() {
                break;
            }
        }
        let status = sh.olsm_manual_status().unwrap();
        assert_eq!(status.phase, ManualCompactPhase::Failed);
        assert!(status.error.unwrap().contains("manifest input budget"));
        assert_eq!(sh.state.olsm.as_ref().unwrap().man.top().len(), 1);
        sh.olsm_start_manual(12, Arc::from([KeySpan::whole()]));
        for _ in 0..1000 {
            pressure_poll(&mut sh, &mut clk);
            if !sh.olsm_manual_status().unwrap().phase.is_active() {
                break;
            }
        }
        let done = sh.olsm_manual_status().unwrap();
        assert_eq!(done.phase, ManualCompactPhase::Completed, "{done:?}");
        assert_eq!(done.counters.merges, 1);
    }

    #[test]
    fn manual_compaction_reports_flush_io_failure() {
        use crate::olsm::manual::ManualCompactPhase;

        let sim = SimConfig::new(64 << 20);
        let disk = SimDisk::new(sim);
        let mut sh = mounted_on(&disk, true);
        let mut clk = SimClock::default();
        pressure_submit(&mut sh, &mut clk, pressure_put(1, b"key", b"value"));
        disk.fail_writes(sh.dir.data_start, sh.dir.data_blocks);
        sh.olsm_start_manual(11, Arc::from([KeySpan::whole()]));
        for _ in 0..1000 {
            sh.poll(clk.t, &mut Vec::new());
            clk.idle(sh.dev.next_deadline());
            if sh.is_failed() {
                break;
            }
        }
        let status = sh.olsm_manual_status().unwrap();
        assert_eq!(status.phase, ManualCompactPhase::Failed);
        assert_eq!(status.error, sh.failed.as_ref().map(ToString::to_string));
        assert_eq!(status.counters.flushes, 0);
    }

    #[test]
    fn manual_partial_merge_releases_output_for_starved_frozen_flush() {
        full_merge_releases_output_for_starved_frozen_flush(true);
    }

    #[test]
    fn restarted_gc_releases_output_for_starved_frozen_flush() {
        full_merge_releases_output_for_starved_frozen_flush(false);
    }

    fn full_merge_releases_output_for_starved_frozen_flush(manual: bool) {
        use crate::olsm::manual::ManualCompactPhase;
        for helpers in [false, true] {
            let mut sh = mounted_with(true);
            let mut clk = SimClock::default();
            for i in 1..=3 {
                let mut txn = Txn::new(i);
                for k in 0..96u32 {
                    txn.ops
                        .extend(pressure_put(i, &k.to_be_bytes(), &[i as u8; 1024]).ops);
                }
                pressure_submit(&mut sh, &mut clk, txn);
                sh.olsm_flush_for_test();
                for _ in 0..1000 {
                    pressure_poll(&mut sh, &mut clk);
                    if sh.olsm_flushed() {
                        break;
                    }
                }
                assert!(sh.olsm_flushed());
            }
            // Put the flushed runs in one shared partition, then force the same partial-partition
            // closure used when a manual job exceeds its input budget.
            let man = &mut sh.state.olsm.as_mut().unwrap().man;
            let inputs = man.top().to_vec();
            let placed = inputs
                .iter()
                .map(|r| {
                    let mut r = (**r).clone();
                    r.place.tier = 1;
                    r
                })
                .collect();
            man.install_merge(&inputs, placed);
            sh.olsm_start_manual(20, Arc::from([KeySpan::whole()]));
            let mut d = sh.ol.take().unwrap();
            let mut o = sh.state.olsm.take().unwrap();
            assert!(d.manual.as_mut().unwrap().scan(&o.man));
            o.man.set_max_inputs(2);
            let seed = o.man.run_by_id(3).unwrap().clone();
            let ManualPick::Ready(mut pick) = o.man.pick_manual(&seed, &mut None) else {
                panic!("partial partition pick");
            };
            assert!(!pick.gc);
            let job = if manual {
                MergeJob::new(pick)
            } else {
                pick.gc = true;
                d.manual = None;
                MergeJob::new(pick).restart_full()
            };
            sh.olsm_start(&mut d, MERGE, Task::merge(job));
            d.slots[MERGE].manual = manual;
            // Limit each lease to one chunk so the partial merge must request more output space.
            d.mt_soft = crate::olsm::CHUNK_TARGET;
            sh.ol = Some(d);
            sh.state.olsm = Some(o);
            sh.olsm_helpers(true);
            for _ in 0..1000 {
                pressure_poll(&mut sh, &mut clk);
                if !sh.ol.as_ref().unwrap().slots[MERGE].written.is_empty() {
                    break;
                }
                if helpers {
                    if let Some(mut j) = sh.take_compaction(false) {
                        while !j.step(1) {}
                        sh.return_compaction(j, true);
                    }
                } else {
                    let mut d = sh.ol.take().unwrap();
                    if d.slots[MERGE].ready {
                        sh.olsm_inline(&mut d, MERGE);
                        sh.olsm_prepare(&mut d, MERGE);
                        d.slots[MERGE].wake = true;
                    }
                    sh.ol = Some(d);
                }
            }
            let output = sh.ol.as_ref().unwrap().slots[MERGE].written.clone();
            assert!(
                !output.is_empty(),
                "merge must hold real unpublished output"
            );
            assert!(
                !sh.ol.as_ref().unwrap().slots[MERGE]
                    .job
                    .as_ref()
                    .unwrap()
                    .task
                    .done()
            );
            pressure_submit(&mut sh, &mut clk, pressure_put(10, b"later", b"frozen"));
            sh.olsm_flush_for_test();
            pressure_poll(&mut sh, &mut clk);
            assert!(sh.state.olsm.as_ref().unwrap().frozen.is_some());
            // Return any prefetched leases before exhausting the allocator, leaving the frozen
            // flush occupied rather than treating a free FLUSH slot as the escape hatch.
            let mut d = sh.ol.take().unwrap();
            for sl in &mut d.slots {
                if let Some(j) = &mut sl.job {
                    for (blk, n) in std::mem::take(&mut j.cx.lease) {
                        sh.unreserve(blk, n);
                    }
                }
                sl.ready = false;
                sl.wake = true;
            }
            sh.ol = Some(d);
            let held = pressure_reserve_to(&mut sh, 0);
            sh.olsm_helpers(helpers);
            for _ in 0..1000 {
                pressure_poll(&mut sh, &mut clk);
                if helpers && let Some(mut j) = sh.take_compaction(true) {
                    while !j.step(4096) {}
                    sh.return_compaction(j, true);
                }
                if output
                    .iter()
                    .all(|e| !sh.state.alloc.is_reserved(e.blk, e.nblk))
                {
                    break;
                }
            }
            if manual {
                let status = sh.olsm_manual_status().unwrap();
                assert_eq!(
                    status.phase,
                    ManualCompactPhase::Failed,
                    "helpers={helpers}: {status:?}"
                );
            }
            assert!(sh.ol.as_ref().unwrap().slots[MERGE].free());
            assert!(
                output
                    .iter()
                    .all(|e| !sh.state.alloc.is_reserved(e.blk, e.nblk))
            );
            for (blk, n) in held {
                sh.unreserve(blk, n);
            }
            sh.olsm_helpers(false);
            for _ in 0..1000 {
                pressure_poll(&mut sh, &mut clk);
                if sh.olsm_flushed() {
                    break;
                }
            }
            assert!(sh.olsm_flushed());
            sh.olsm_start_manual(21, Arc::from([KeySpan::whole()]));
            for _ in 0..1000 {
                pressure_poll(&mut sh, &mut clk);
                if !sh.olsm_manual_status().unwrap().phase.is_active() {
                    break;
                }
            }
            assert_eq!(
                sh.olsm_manual_status().unwrap().phase,
                ManualCompactPhase::Completed
            );
            assert_eq!(
                pressure_value(&mut sh, &mut clk, b"later"),
                Some(Bytes::from_static(b"frozen"))
            );
            assert_eq!(
                pressure_value(&mut sh, &mut clk, &0u32.to_be_bytes()),
                Some(Bytes::from(vec![3; 1024]))
            );
        }
    }

    #[test]
    fn missing_manual_input_fails_instead_of_panicking() {
        let mut sh = mounted_with(true);
        let mut clk = SimClock::default();
        pressure_submit(&mut sh, &mut clk, pressure_put(1, b"key", b"value"));
        sh.olsm_flush_for_test();
        for _ in 0..1000 {
            pressure_poll(&mut sh, &mut clk);
            if sh.olsm_flushed() {
                break;
            }
        }
        sh.olsm_start_manual(10, Arc::from([KeySpan::whole()]));
        let mut d = sh.ol.take().unwrap();
        let mut o = sh.state.olsm.take().unwrap();
        let m = d.manual.as_mut().unwrap();
        assert!(m.scan(&o.man));
        m.background_turn = false;
        let inputs = o.man.top().to_vec();
        o.man.install_merge(&inputs, vec![]);
        assert!(sh.olsm_manual_pick(&mut d, &mut o.man));
        assert!(!d.manual.as_ref().unwrap().is_active());
        sh.ol = Some(d);
        sh.state.olsm = Some(o);
        assert!(
            sh.olsm_manual_status()
                .unwrap()
                .error
                .unwrap()
                .contains("missing")
        );
    }

    #[test]
    fn manual_boundary_flush_nospace_fails_and_recovers() {
        use crate::olsm::manual::ManualCompactPhase;
        let mut sh = mounted_with(true);
        let mut clk = SimClock::default();
        pressure_submit(&mut sh, &mut clk, pressure_put(1, b"key", b"value"));
        for _ in 0..100 {
            pressure_poll(&mut sh, &mut clk);
        }
        let reserve = sh.data_reserve;
        sh.data_reserve = sh.state.alloc.n_free() * 6;
        sh.olsm_start_manual(10, Arc::from([KeySpan::whole()]));
        for _ in 0..1000 {
            pressure_poll(&mut sh, &mut clk);
            if !sh.olsm_manual_status().unwrap().phase.is_active() {
                break;
            }
        }
        let status = sh.olsm_manual_status().unwrap();
        assert_eq!(status.phase, ManualCompactPhase::Failed, "{status:?}");
        assert!(status.error.unwrap().contains("boundary flush"));
        assert!(sh.ol.as_ref().unwrap().slots[MERGE].free());
        sh.data_reserve = reserve;
        for _ in 0..1000 {
            pressure_poll(&mut sh, &mut clk);
            if sh.olsm_flushed() {
                break;
            }
        }
        assert!(sh.olsm_flushed());
        sh.olsm_start_manual(11, Arc::from([KeySpan::whole()]));
        for _ in 0..1000 {
            pressure_poll(&mut sh, &mut clk);
            if !sh.olsm_manual_status().unwrap().phase.is_active() {
                break;
            }
        }
        assert_eq!(
            sh.olsm_manual_status().unwrap().phase,
            ManualCompactPhase::Completed
        );
    }

    #[test]
    fn manual_merge_discards_unpublished_work_when_output_cannot_be_leased() {
        use crate::olsm::manual::ManualCompactPhase;

        let mut sh = mounted_with(true);
        let mut clk = SimClock::default();
        pressure_submit(&mut sh, &mut clk, pressure_put(1, b"key", b"value"));
        sh.olsm_flush_for_test();
        for _ in 0..1000 {
            pressure_poll(&mut sh, &mut clk);
            if sh.olsm_flushed() {
                break;
            }
        }
        assert!(sh.olsm_flushed());
        let reserve = sh.data_reserve;
        sh.data_reserve = sh.state.alloc.n_free() * 6;
        sh.olsm_start_manual(11, Arc::from([KeySpan::whole()]));
        for _ in 0..1000 {
            pressure_poll(&mut sh, &mut clk);
            if !sh.olsm_manual_status().unwrap().phase.is_active() {
                break;
            }
        }
        let failed = sh.olsm_manual_status().unwrap();
        assert_eq!(failed.phase, ManualCompactPhase::Failed, "{failed:?}");
        assert!(failed.error.unwrap().contains("insufficient shard space"));
        assert!(sh.ol.as_ref().unwrap().slots[MERGE].free());
        assert_eq!(sh.ol.as_ref().unwrap().stats.merge_discards, 1);
        assert_eq!(sh.state.olsm.as_ref().unwrap().man.top().len(), 1);
        sh.data_reserve = reserve;
        sh.olsm_start_manual(12, Arc::from([KeySpan::whole()]));
        for _ in 0..1000 {
            pressure_poll(&mut sh, &mut clk);
            if !sh.olsm_manual_status().unwrap().phase.is_active() {
                break;
            }
        }
        let done = sh.olsm_manual_status().unwrap();
        assert_eq!(done.phase, ManualCompactPhase::Completed, "{done:?}");
        assert_eq!(done.counters.merges, 1);
    }

    #[test]
    fn automatic_merge_keeps_output_until_flush_starves_and_backs_off() {
        let mut sh = mounted_with(true);
        let mut clk = SimClock::default();
        pressure_submit(&mut sh, &mut clk, pressure_put(1, b"key", b"value"));
        sh.olsm_flush_for_test();
        for _ in 0..1000 {
            pressure_poll(&mut sh, &mut clk);
            if sh.olsm_flushed() {
                break;
            }
        }
        assert!(sh.olsm_flushed());
        let mut d = sh.ol.take().unwrap();
        let mut o = sh.state.olsm.take().unwrap();
        // A non-GC output has no prefix budget, just like a size-tiered pick.
        let seed = o.man.top()[0].clone();
        let ManualPick::Ready(mut pick) = o.man.pick_manual(&seed, &mut None) else {
            panic!("pick");
        };
        pick.gc = false;
        sh.olsm_start(&mut d, MERGE, Task::merge(MergeJob::new(pick)));
        sh.data_reserve = sh.state.alloc.n_free() * 6;
        sh.olsm_prepare(&mut d, MERGE);
        assert!(d.slots[MERGE].lease_no_space);
        assert!(!d.slots[MERGE].no_space);
        assert!(d.slots[FLUSH].free());
        o.active.put(
            2,
            OmapId::test(2),
            Bytes::from_static(b"k"),
            Bytes::from_static(b"v"),
        );
        let mem = o.freeze().unwrap();
        let run_id = o.man.alloc_run_id();
        sh.olsm_start(&mut d, FLUSH, Task::flush(mem, run_id));
        sh.olsm_prepare(&mut d, FLUSH);
        assert!(d.slots[FLUSH].lease_no_space);
        sh.olsm_prepare(&mut d, MERGE);
        assert!(d.slots[MERGE].no_space);
        sh.olsm_drive(&mut d, &mut o);
        assert_eq!(d.stats.merge_discards, 1);
        assert!(d.merge_space_backoff);
        assert!(d.slots[MERGE].free());
        // Make a size pick eligible without garbage. Backoff must prevent re-picking it.
        let run = (*seed).clone();
        // tier 0 is ordered by LSN: each copy needs a range newer than the current top run
        let mut lsn = o.man.top().first().map_or(1, |r| r.lsn_hi + 1);
        for _ in 0..crate::olsm::FAN {
            let mut run = run.clone();
            run.id = o.man.alloc_run_id();
            run.lsn_lo = lsn;
            run.lsn_hi = lsn;
            lsn += 1;
            o.man.install_flush(Arc::new(run), lsn - 1);
        }
        let mut probe = o.man.clone();
        assert!(probe.pick_sized().is_some());
        for _ in 0..100 {
            sh.olsm_drive(&mut d, &mut o);
            assert!(d.slots[MERGE].free());
        }
        assert_eq!(d.stats.merge_discards, 1);
        // Space returns (the lease-wait latch stays set: no GC pick has run): the size pick resumes.
        assert!(d.stats.alloc_waits > d.gc_wait_mark);
        sh.data_reserve = 0;
        sh.olsm_drive(&mut d, &mut o);
        assert!(!d.merge_space_backoff);
        assert!(
            !d.slots[MERGE].free(),
            "the size-tiered merge restarts once space is back"
        );
    }

    #[test]
    fn commit_state_initializes_empty_wal_capacity() {
        let sh = mounted_with(true);
        let mut state = super::super::CommitState::default();
        sh.commit_state(&mut state);
        assert_eq!(state.wal_cap, 512);
        assert!(!state.to_string().contains("wal n/a"));
    }

    #[test]
    fn flush_manifest_bound_covers_fragmented_outputs() {
        #[derive(Default)]
        struct Sink {
            blocks: u64,
            extents: Vec<Extent>,
        }
        impl crate::olsm::BlockSink for Sink {
            fn alloc(&mut self, n: u32) -> Result<u64> {
                let b = self.blocks + 1;
                self.blocks += u64::from(n);
                Ok(b)
            }
            fn write(&mut self, blk: u64, _: Vec<u8>, crcs: &[u32]) -> Result<()> {
                // Worst extent fragmentation: preserve the real builder's CRCs but
                // encode one extent record for each output block.
                self.extents
                    .extend(crcs.iter().enumerate().map(|(i, &crc)| Extent {
                        blk: blk + i as u64,
                        nblk: 1,
                        crcs: smallvec::smallvec![crc],
                    }));
                Ok(())
            }
            fn sync(&mut self) -> Result<()> {
                Ok(())
            }
            fn room(&self) -> u32 {
                1
            }
        }
        let mut cases = Vec::new();
        for (key_bytes, value_bytes, count) in [
            (0, 0, 1000),
            (8, 0, 1000),
            (4096, 0, 1000),
            (8, 16384, 1000),
            (8, BLK - 32, 33),
            (8, BLK, 33),
            (8, BLK + 1, 33),
            (8, crate::olsm::CHUNK_TARGET - 32, 17),
            (8, crate::olsm::CHUNK_TARGET, 17),
            (8, crate::olsm::CHUNK_TARGET + 1, 17),
            // Near the maximum record payload admitted by a 512-block ring
            // with two-block units (the key/value limit is WAL-geometry dependent).
            ((1 << 20) - 8 * BLK, 0, 1),
            (8, (1 << 20) - 8 * BLK, 1),
        ] {
            let mut mem = crate::olsm::Memtable::new();
            let id = OmapId::from_parts(u64::MAX, u32::MAX, u64::MAX);
            for i in 0..count as u64 {
                let mut key = i.to_be_bytes().to_vec();
                key.resize(8 + key_bytes, 5);
                if value_bytes == 0 {
                    mem.del(1, id, Bytes::from(key));
                } else {
                    mem.put(1, id, Bytes::from(key), Bytes::from(vec![7; value_bytes]));
                }
            }
            mem.del_range(
                1,
                OmapId::test(2),
                Bytes::from(vec![1; 4096]),
                Some(Bytes::from(vec![2; 4096])),
            );
            cases.push(mem);
        }
        for ranges_only in [false, true] {
            let mut mem = crate::olsm::Memtable::new();
            for id in 0..4096 {
                mem.del_range(
                    1,
                    OmapId::test(id),
                    Bytes::from(vec![1; 4096]),
                    Some(Bytes::from(vec![2; 4096])),
                );
                if !ranges_only {
                    mem.put(
                        1,
                        OmapId::test(id),
                        Bytes::from_static(b"point"),
                        Bytes::from_static(b"value"),
                    );
                }
            }
            cases.push(mem);
        }
        // Exact maximum one-entry key/value for this supported WAL geometry.
        // There is no smaller fixed native key/value cap: the record-size guard
        // is the limit. Prove that adding one byte crosses that guard.
        let mut sh = mounted_with(true);
        sh.cfg.max_unit_blocks = 2;
        let record = |key: &[u8], value: &[u8]| Record {
            lsn: 1,
            ops: pressure_put(1, key, value).ops,
            data: vec![],
            frees: vec![],
        };
        let mut enc = crate::codec::Enc::new();
        crate::wal::encode_record(&record(b"", b""), &mut enc);
        let max_payload =
            ((sh.dir.wal_blocks / 2 - 4) / 2) as usize * (2 * BLK - crate::wal::HDR_LEN);
        let n = max_payload - enc.b.len();
        for large_key in [false, true] {
            let large = vec![7; n];
            let rec = if large_key {
                record(&large, b"")
            } else {
                record(b"", &large)
            };
            assert!(sh.check_record_fits(&rec).is_ok());
            let mut mem = crate::olsm::Memtable::new();
            for op in rec.ops {
                if let Op::Omap(op) = op {
                    op.apply(&mut mem, 1);
                }
            }
            cases.push(mem);
            let too_large = vec![7; n + 1];
            let rec = if large_key {
                record(&too_large, b"")
            } else {
                record(b"", &too_large)
            };
            assert_eq!(sh.check_record_fits(&rec), Err(StoreError::TxnTooLarge));
        }
        for mem in cases {
            let mut sink = Sink::default();
            let (run, _) = crate::olsm::job::flush(&mem, 1, &mut sink)
                .unwrap()
                .unwrap();
            let rec = crate::state::Record {
                lsn: 2,
                ops: vec![
                    Op::Put(run_key(1), RunDesc::of(&run).encode()),
                    Op::Put(FLUSHED_KEY.to_vec(), 1u64.to_le_bytes().to_vec()),
                ],
                data: sink.extents,
                frees: Vec::new(),
            };
            let mut encoded = crate::codec::Enc::new();
            crate::wal::encode_record(&rec, &mut encoded);
            assert!(
                encoded.b.len()
                    <= Shard::<SimDev>::flush_manifest_bound(mem.bytes(), mem.entries())
            );
        }
    }

    /// The intrinsic publication limit (the flush manifest bound of the txn's own omap growth, including the
    /// half-ring budget) must be judged by the pre-log preflight, not only by admission after the PG log claimed
    /// the txn: a txn that can never be published otherwise becomes a fail-stop of the whole OSD instead of a
    /// too-large refusal of the client write.
    #[test]
    fn preflight_refuses_txn_over_intrinsic_publication_limit() {
        use crate::olsm::wire::{OOp, del_blob};
        let mut sh = mounted_with(true);
        // One removal of 40,000 distinct 8-byte keys: the delete blob (~480 KiB) fits the record limit of a
        // 512-block ring, but the flush manifest of the memtable growth it charges does not fit its half.
        let keys: Vec<[u8; 8]> = (0..40_000u64).map(u64::to_be_bytes).collect();
        let rec = Record {
            lsn: 1,
            ops: vec![Op::Omap(OOp::Del {
                id: OmapId::test(1),
                blob: del_blob(&keys),
            })],
            data: vec![],
            frees: vec![],
        };
        let (growth, count) = Shard::<SimDev>::olsm_growth(&rec);
        assert!(sh.mem_credit(growth, count) > sh.dir.wal_blocks / 2);
        // Admission refuses it permanently once nothing is buffered (a full memtable would only delay this by a
        // flush) ...
        let mut txn = Txn::new(1);
        assert_eq!(
            sh.olsm_wal_res(&mut txn, &rec),
            Err(StoreError::TxnTooLarge)
        );
        // ... so the preflight must refuse it before the PG log is written.
        assert_eq!(sh.check_record_fits(&rec), Err(StoreError::TxnTooLarge));
    }

    #[test]
    fn wal_floor_credit_large_combined_replay() {
        for prefix in [false, true] {
            let disk = SimDisk::new(SimConfig::new(128 << 20));
            let mut sh = mounted_on(&disk, true);
            sh.cfg.max_unit_blocks = 2;
            sh.cfg.ckpt_wal_pct = 100;
            sh.cfg.ckpt_interval_ns = u64::MAX;
            let cfg = sh.cfg.clone();
            let dir = sh.dir.clone();
            let mut clk = SimClock::default();
            // Seed older values so losing replay tombstones would resurrect data.
            pressure_submit(
                &mut sh,
                &mut clk,
                pressure_put(10, &0u32.to_be_bytes(), b"old"),
            );
            pressure_submit(
                &mut sh,
                &mut clk,
                pressure_put(11, &39_999u32.to_be_bytes(), b"old"),
            );
            sh.ol.as_mut().unwrap().want_freeze = true;
            for _ in 0..1000 {
                pressure_poll(&mut sh, &mut clk);
            }
            assert!(sh.olsm_flushed());
            sh.olsm_helpers(true);
            sh.ol.as_mut().unwrap().mt_soft = 64 << 20;
            if prefix {
                // Durable tree-only prefix below the first native floor. A mount
                // checkpoint may reclaim it even while replay publication is pending.
                for i in 0..40 {
                    let mut t = Txn::new(1000 + i);
                    for k in 0..3 {
                        t.ops
                            .push(Op::Put(format!("prefix-{k}").into_bytes(), vec![3; 2000]));
                    }
                    pressure_submit(&mut sh, &mut clk, t);
                    for _ in 0..10 {
                        pressure_poll(&mut sh, &mut clk);
                    }
                }
            }
            for generation in 0..2u32 {
                for batch in 0..20u32 {
                    let keys: Vec<_> = (0..1000u32)
                        .map(|k| (generation * 20_000 + batch * 1000 + k).to_be_bytes())
                        .collect();
                    let mut t = Txn::new(2000 + u64::from(generation * 20 + batch));
                    t.ops.push(Op::Omap(crate::olsm::wire::OOp::Del {
                        id: OmapId::test(1),
                        blob: crate::olsm::wire::del_blob(&keys),
                    }));
                    pressure_submit(&mut sh, &mut clk, t);
                    for _ in 0..10 {
                        pressure_poll(&mut sh, &mut clk);
                    }
                }
                if generation == 0 {
                    sh.ol.as_mut().unwrap().want_freeze = true;
                    for _ in 0..100 {
                        pressure_poll(&mut sh, &mut clk);
                    }
                    assert!(sh.state.olsm.as_ref().unwrap().frozen.is_some());
                }
            }
            let o = sh.state.olsm.as_ref().unwrap();
            let f = o.frozen.as_ref().unwrap();
            assert_eq!(f.entries(), 20_000);
            assert_eq!(o.active.entries(), 20_000);
            assert!(sh.mem_credit(f.bytes(), f.entries()) <= 256);
            assert!(sh.mem_credit(o.active.bytes(), o.active.entries()) <= 256);
            assert!(sh.mem_credit(f.bytes() + o.active.bytes(), 40_000) > 256);
            let last = sh.next_lsn - 1;
            assert_eq!(sh.durable_lsn, last);
            let crash = SimDisk::from_image(&disk.image(), disk.config());
            let (sb, _) = crate::layout::read_super(&mut crash.queue(), &mut clk).unwrap();
            let before = crash.image();
            let (read_only, _) =
                Shard::mount(crash.queue(), &mut clk, &sb, &dir, cfg.clone(), true).unwrap();
            let combined = &read_only.state.olsm.as_ref().unwrap().active;
            assert_eq!(combined.entries(), 40_000);
            assert!(read_only.mem_credit(combined.bytes(), combined.entries()) > 256);
            assert!(before.written_lbas().eq(crash.image().written_lbas()));
            drop(read_only);
            let (mut replay, _) =
                Shard::mount(crash.queue(), &mut clk, &sb, &dir, cfg.clone(), false).unwrap();
            assert!(replay.olsm_flushed(), "mount publishes both generations");
            assert!(replay.state.olsm.as_ref().unwrap().man.flushed_lsn >= last);
            assert!(replay.ring_used < sh.ring_used);
            assert_eq!(
                pressure_value(&mut replay, &mut clk, &0u32.to_be_bytes()),
                None
            );
            assert_eq!(
                pressure_value(&mut replay, &mut clk, &39_999u32.to_be_bytes()),
                None
            );
            pressure_submit(
                &mut replay,
                &mut clk,
                pressure_put(9000, b"after", b"mount"),
            );
            for _ in 0..100 {
                pressure_poll(&mut replay, &mut clk);
            }
            let again = SimDisk::from_image(&crash.image(), crash.config());
            let (mut replay, _) =
                Shard::mount(again.queue(), &mut clk, &sb, &dir, cfg, false).unwrap();
            assert_eq!(
                pressure_value(&mut replay, &mut clk, b"after"),
                Some(Bytes::from_static(b"mount"))
            );
        }
    }

    #[test]
    fn wal_floor_credit_mount_publication_uses_physical_limit() {
        let disk = SimDisk::new(SimConfig::new(128 << 20));
        let mut sh = mounted_on(&disk, true);
        sh.cfg.max_unit_blocks = 2;
        let cfg = sh.cfg.clone();
        let dir = sh.dir.clone();
        let mut clk = SimClock::default();
        // Exercise the mount-only size exception even if real output is much
        // smaller than the conservative bound. Repeated puts keep tree work small.
        let mut t = Txn::new(MERGE_TOKEN);
        for _ in 0..550 {
            t.ops
                .push(Op::Put(b"z-large-publication".to_vec(), vec![7; 2000]));
        }
        t.sys = true;
        t.manifest_admission = Some((crate::shard::TxnClass::FloorFlush, 0));
        let (e, mut t) = sh.submit(t).unwrap_err();
        assert_eq!(e, StoreError::TxnTooLarge);
        t.replay_flush = true;
        let used = sh.ring_used;
        sh.ring_used = 256;
        let (e, t) = sh.submit(t).unwrap_err();
        assert_eq!(
            e,
            StoreError::WalFull,
            "mount still requires physical space"
        );
        sh.ring_used = used;
        pressure_submit(&mut sh, &mut clk, t);
        for _ in 0..1000 {
            pressure_poll(&mut sh, &mut clk);
        }
        let crash = SimDisk::from_image(&disk.image(), disk.config());
        let (sb, _) = crate::layout::read_super(&mut crash.queue(), &mut clk).unwrap();
        let (replay, _) = Shard::mount(crash.queue(), &mut clk, &sb, &dir, cfg, false).unwrap();
        assert!(replay.failed.is_none());
    }

    #[test]
    fn wal_floor_credit_replay_reclaims_prefix() {
        let disk = SimDisk::new(SimConfig::new(128 << 20));
        let mut sh = mounted_on(&disk, true);
        sh.cfg.max_unit_blocks = 2;
        sh.cfg.ckpt_wal_pct = 100;
        sh.cfg.ckpt_interval_ns = u64::MAX;
        let cfg = sh.cfg.clone();
        let dir = sh.dir.clone();
        let mut clk = SimClock::default();
        sh.olsm_helpers(true);
        sh.ol.as_mut().unwrap().mt_soft = 64 << 20;
        for i in 0..180 {
            let mut t = Txn::new(1000 + i);
            for k in 0..3 {
                t.ops
                    .push(Op::Put(format!("prefix-{k}").into_bytes(), vec![3; 2000]));
            }
            pressure_submit(&mut sh, &mut clk, t);
            for _ in 0..10 {
                pressure_poll(&mut sh, &mut clk);
            }
        }
        for batch in 0..20u32 {
            let keys: Vec<_> = (0..1000u32)
                .map(|k| (batch * 1000 + k).to_be_bytes())
                .collect();
            let mut t = Txn::new(2000 + u64::from(batch));
            t.ops.push(Op::Omap(crate::olsm::wire::OOp::Del {
                id: OmapId::test(1),
                blob: crate::olsm::wire::del_blob(&keys),
            }));
            // Emulate an older writer's missing credit reservation. This image
            // is healthy: its large prefix is reclaimable, not pinned by omap.
            t.manifest_admission = Some((crate::shard::TxnClass::OlsmMerge, 0));
            pressure_submit(&mut sh, &mut clk, t);
            for _ in 0..10 {
                pressure_poll(&mut sh, &mut clk);
            }
        }
        let o = sh.state.olsm.as_ref().unwrap();
        assert!(
            sh.mem_credit(o.active.bytes(), o.active.entries()) > sh.dir.wal_blocks - sh.ring_used
        );
        assert!(sh.olsm_floor().unwrap() > 180);
        let crash = SimDisk::from_image(&disk.image(), disk.config());
        let (sb, _) = crate::layout::read_super(&mut crash.queue(), &mut clk).unwrap();
        let (mut replay, _) = Shard::mount(crash.queue(), &mut clk, &sb, &dir, cfg, false).unwrap();
        assert!(replay.olsm_flushed());
        assert_eq!(replay.ring_used, 0);
        assert_eq!(
            pressure_value(&mut replay, &mut clk, &19_999u32.to_be_bytes()),
            None
        );
    }

    #[test]
    fn wal_floor_credit_upgrade_quiescent_refusal_is_bounded() {
        let mut sh = mounted_with(true);
        sh.cfg.max_unit_blocks = 2;
        // Inject persistent admission refusal, with no commands or reclaimable
        // units. Completed checkpoint attempts cannot change this headroom.
        sh.ring_used = sh.dir.wal_blocks;
        let mut mem = crate::olsm::Memtable::new();
        mem.put(
            sh.next_lsn - 1,
            OmapId::test(1),
            Bytes::from_static(b"key"),
            Bytes::from_static(b"value"),
        );
        let mut clk = SimClock::default();
        let mut shards = vec![crate::obj::ShardStore::new(sh, 0)];
        let mut sweep = 0;
        let (s, mut core) = crate::obj::CoreClk::split(&mut shards, &mut clk, &mut sweep, 0);
        assert_eq!(s.sh.dev().in_flight(), 0);
        let err = s.upgrade_admit(&mut core, &mut mem).unwrap_err();
        assert!(
            err.to_string()
                .contains("three completed checkpoint attempts"),
            "{err}"
        );
        assert_eq!(mem.entries(), 1, "refusal retains the prepared batch");
        assert!(s.sh.olsm_flushed());
        assert_eq!(s.sh.dev().in_flight(), 0);
    }

    #[test]
    fn wal_floor_credit_upgrade_retries_boundary() {
        let mut sh = mounted_with(true);
        sh.cfg.max_unit_blocks = 2;
        sh.cfg.ckpt_wal_pct = 100;
        sh.cfg.ckpt_interval_ns = u64::MAX;
        let mut clk = SimClock::default();
        let mut t = Txn::new(1);
        t.ops.push(Op::Put(
            crate::obj::keys::omap_key(OmapId::test(1), b"upgrade"),
            b"\0kept".to_vec(),
        ));
        pressure_submit(&mut sh, &mut clk, t);
        for i in 0..2000 {
            let mut t = Txn::new(2 + i);
            for k in 0..3 {
                t.ops
                    .push(Op::Put(format!("z-filler-{k}").into_bytes(), vec![3; 2000]));
            }
            match sh.submit(t) {
                Ok(_) => {
                    for _ in 0..10 {
                        pressure_poll(&mut sh, &mut clk);
                    }
                }
                Err((StoreError::WalFull, _)) => break,
                Err((e, _)) => panic!("{e:?}"),
            }
        }
        let batch = vec![(
            OmapId::test(1),
            Bytes::from_static(b"upgrade"),
            Bytes::from_static(b"kept"),
        )];
        assert_eq!(sh.olsm_upgrade_batch(batch), Err(StoreError::WalFull));
        let mut shards = vec![crate::obj::ShardStore::new(sh, 0)];
        let mut sweep = 0;
        let (s, mut core) = crate::obj::CoreClk::split(&mut shards, &mut clk, &mut sweep, 0);
        let mut converted = 0;
        s.upgrade_omap_convert(&mut core, |n, _| converted += n)
            .unwrap();
        assert_eq!(converted, 1);
        assert!(s.sh.stats.checkpoints > 0);
        assert_eq!(
            pressure_value(&mut shards[0].sh, &mut clk, b"upgrade"),
            Some(Bytes::from_static(b"kept"))
        );
    }

    #[test]
    fn wal_floor_credit_progress() {
        floor_credit_case(false, false, false, false);
    }

    #[test]
    fn wal_floor_credit_shared_unit_generations() {
        floor_credit_case(true, false, false, false);
    }

    #[test]
    fn wal_floor_credit_multipart_flush() {
        floor_credit_case(false, true, false, false);
    }

    #[test]
    fn wal_floor_credit_blocked_merge_freezes_active() {
        floor_credit_case(false, false, true, false);
    }

    #[test]
    fn wal_floor_credit_debt_stopped_generations() {
        floor_credit_case(true, false, false, true);
    }
    #[test]
    fn wal_floor_credit_debt_stopped_active_holder() {
        floor_credit_case(false, false, true, true);
    }
    #[test]
    fn wal_floor_credit_debt_stopped_multipart() {
        floor_credit_case(false, true, false, true);
    }

    fn floor_credit_case(shared: bool, multipart: bool, active_holder: bool, debt_stop: bool) {
        let disk = SimDisk::new(SimConfig::new(128 << 20));
        let mut dev = disk.queue();
        let mut clk = SimClock::default();
        let (sb, dirs) = mkfs(
            &mut dev,
            &mut clk,
            &MkfsParams {
                shards: 1,
                wal_blocks: if multipart { 4096 } else { 512 },
                align_blocks: 1,
                cell_pages: 128,
                omap_lsm: true,
                ..Default::default()
            },
        )
        .unwrap();
        let cfg = ShardCfg {
            olsm_debt: crate::debt::Config {
                enabled: false,
                ..Default::default()
            },
            max_unit_blocks: if active_holder { 1 } else { 2 },
            ..Default::default()
        };
        let (mut sh, _) = Shard::mount(dev, &mut clk, &sb, &dirs[0], cfg.clone(), false).unwrap();
        sh.olsm_helpers(true);
        let mut clk = SimClock::default();
        sh.ol.as_mut().unwrap().mt_soft = 8 << 20;
        sh.state.olsm.as_mut().unwrap().man = Manifest::new(8 << 20);
        let mut token = 0;
        for _ in 0..32 {
            idle_fixture_flush(&mut sh, &mut clk, &mut token, 0, 1024);
        }
        sh.olsm_helpers(true);
        if multipart {
            // Odd alignment forces a PAD when the multipart flush crosses ring end.
            for i in 0..5000 {
                if sh.head_pos == 322 && sh.pipeline.is_empty() {
                    break;
                }
                let mut t = Txn::new(50_000 + i);
                t.ops.push(Op::Put(b"z-position".to_vec(), vec![1]));
                pressure_submit(&mut sh, &mut clk, t);
                for _ in 0..100 {
                    pressure_poll(&mut sh, &mut clk);
                }
            }
            assert_eq!(sh.head_pos, 322);
        }
        let mut pinned = pressure_put(100, b"pinned", b"durable");
        pinned.ops.push(Op::Omap(crate::olsm::wire::OOp::Del {
            id: OmapId::test(1),
            blob: crate::olsm::wire::del_blob(
                &(0..128u64).map(u64::to_be_bytes).collect::<Vec<_>>(),
            ),
        }));
        pressure_submit(&mut sh, &mut clk, pinned);
        if multipart {
            use crate::olsm::wire::{OOp, put_blob};
            sh.ol.as_mut().unwrap().mt_soft = 16 << 20;
            for batch in 0..32u64 {
                let pairs: Vec<_> = (0..64u64)
                    .map(|k| {
                        (
                            format!("wide-{:08}", batch * 64 + k).into_bytes(),
                            vec![3; 4096],
                        )
                    })
                    .collect();
                let (n, blob) = put_blob(&pairs);
                let mut t = Txn::new(200 + batch);
                t.ops.push(Op::Omap(OOp::Put {
                    id: OmapId::test(1),
                    n,
                    blob,
                }));
                pressure_submit(&mut sh, &mut clk, t);
                for _ in 0..10 {
                    pressure_poll(&mut sh, &mut clk);
                }
            }
        }
        if shared {
            let mut d = sh.ol.take().unwrap();
            let mut o = sh.state.olsm.take().unwrap();
            let mem = o.freeze().unwrap();
            let run = o.man.alloc_run_id();
            sh.olsm_start(&mut d, FLUSH, Task::flush(mem, run));
            sh.ol = Some(d);
            sh.state.olsm = Some(o);
            sh.submit(pressure_put(101, b"active", b"second generation"))
                .unwrap();
            assert!(
                sh.pipeline.back().unwrap().ntxn >= 2,
                "generations share an open WAL unit"
            );
        }
        if active_holder {
            sh.cfg.ckpt_wal_pct = 100;
        } else {
            sh.ol.as_mut().unwrap().want_freeze = true;
            for _ in 0..100 {
                pressure_poll(&mut sh, &mut clk);
            }
            assert!(sh.state.olsm.as_ref().unwrap().frozen.is_some());
        }
        // Helpers hold compaction work until the active-only scenario fills the ring.
        if active_holder {
            sh.ol.as_mut().unwrap().want_freeze = false;
        }
        for i in 0..5000u64 {
            let mut t = Txn::new(1000 + i);
            for k in 0..3 {
                t.ops
                    .push(Op::Put(format!("z-filler-{k}").into_bytes(), vec![1; 2000]));
            }
            match sh.submit(t) {
                Ok(_) => {
                    for _ in 0..10 {
                        pressure_poll(&mut sh, &mut clk);
                    }
                }
                Err((StoreError::WalFull, _)) => break,
                Err((e, _)) => panic!("filler {e:?}"),
            }
        }
        if active_holder {
            let mut d = sh.ol.take().unwrap();
            d.want_freeze = false;
            let o = sh.state.olsm.as_ref().unwrap();
            assert!(o.frozen.is_none());
            assert!(o.active.bytes() < d.mt_soft);
            assert!(!sh.olsm_freeze_due(&d, o));
            sh.ol = Some(d);
        }
        if debt_stop {
            sh.set_olsm_debt(crate::debt::Config {
                resume: 8,
                soft: 10,
                hard: 12,
                ..Default::default()
            })
            .unwrap();
            let rec = Record {
                lsn: sh.next_lsn,
                ops: pressure_put(99_999, b"blocked", b"debt").ops,
                data: vec![],
                frees: vec![],
            };
            let mut txn = Txn::new(99_999);
            assert_eq!(
                sh.olsm_debt_check(&mut txn, &rec),
                Some(crate::debt::AdmissionReason::OmapDebtHard)
            );
            for class in [
                crate::shard::TxnClass::System,
                crate::shard::TxnClass::RunMaintenance,
                crate::shard::TxnClass::FloorFlush,
                crate::shard::TxnClass::OlsmMerge,
            ] {
                txn.manifest_admission = Some((class, 0));
                assert_eq!(sh.olsm_debt_check(&mut txn, &rec), None);
            }
        }
        let mut checked_active_refusal = false;
        let floor = sh.olsm_floor();
        let checkpoints = sh.stats.checkpoints;
        let prepares_before_competition = sh.stats.prepares;
        for _ in 0..2000 {
            pressure_poll(&mut sh, &mut clk);
            if let Some(mut j) = sh.take_compaction(false) {
                while !j.step(4096) {}
                if active_holder
                    && let HelperJob::Olsm(job) = &mut j
                    && let Task::Merge { out: Some(out), .. } = &mut job.task
                {
                    // A legally fragmented free list makes this a multipart
                    // publication without changing the blocks freed by the job.
                    out.freed = out
                        .freed
                        .iter()
                        .flat_map(|&(b, n)| (0..n).map(move |i| (b + u64::from(i), 1)))
                        .collect();
                }
                sh.return_compaction(j, true);
            }
            let mut d = sh.ol.take().unwrap();
            let mut o = sh.state.olsm.take().unwrap();
            if d.slots[MERGE].free()
                && let Some(p) = o.man.pick_merge(true)
            {
                sh.olsm_start(&mut d, MERGE, Task::merge(MergeJob::new(p)));
            }
            if active_holder && d.want_freeze && o.frozen.is_none() {
                assert!(
                    sh.multi_blocks(d.slots[MERGE].manifest_bytes.unwrap()) > 0,
                    "active holder blocks a multipart merge, len={}",
                    d.slots[MERGE].manifest_bytes.unwrap()
                );
                // The first submission requested a freeze. Clear it and exercise
                // the cached retry with the driver still detached.
                d.want_freeze = false;
                assert_eq!(
                    sh.olsm_manifest(&mut d, &mut o, MERGE),
                    Err(StoreError::WalFull)
                );
                assert!(d.want_freeze);
                d.stats.alloc_waits = d.gc_wait_mark + 1;
                d.stats.space_used_bytes = u64::MAX / 2;
                sh.ol = Some(d);
                sh.state.olsm = Some(o);
                let rec = Record {
                    lsn: sh.next_lsn,
                    ops: pressure_put(9000, b"blocked", b"value").ops,
                    data: vec![],
                    frees: vec![],
                };
                assert_eq!(sh.olsm_throttled(&rec), Some(true));
                assert!(matches!(
                    sh.submit(pressure_put(9000, b"blocked", b"value")),
                    Err((StoreError::Busy, _))
                ));
                checked_active_refusal = true;
            } else {
                sh.ol = Some(d);
                sh.state.olsm = Some(o);
            }
        }
        assert!(!active_holder || checked_active_refusal);
        assert!(
            sh.olsm_stats().unwrap().man_wal_full > 0,
            "merge competes for credit"
        );
        assert!(
            sh.stats.prepares - prepares_before_competition < 64,
            "WAL-blocked manifests skip preparation"
        );
        sh.request_checkpoint();
        for _ in 0..100 {
            pressure_poll(&mut sh, &mut clk);
        }
        assert_eq!(
            sh.olsm_floor(),
            floor,
            "completed checkpoints retain the frozen floor"
        );
        assert!(sh.stats.checkpoints >= checkpoints);
        if !multipart {
            assert!(
                sh.ol.as_ref().unwrap().slots[MERGE]
                    .manifest_bytes
                    .is_some(),
                "merge publication ready while flush is held"
            );
        }
        assert!(
            sh.ckpt_lsn >= floor.unwrap(),
            "checkpoint completed above the still-pinned floor"
        );
        if shared {
            let o = sh.state.olsm.as_ref().unwrap();
            assert!(o.frozen.is_some() && !o.active.is_empty());
            let crash = SimDisk::from_image(&disk.image(), disk.config());
            let (mut replay, _) =
                Shard::mount(crash.queue(), &mut clk, &sb, &dirs[0], cfg.clone(), false).unwrap();
            assert_eq!(
                pressure_value(&mut replay, &mut clk, b"pinned"),
                Some(Bytes::from_static(b"durable"))
            );
            assert_eq!(
                pressure_value(&mut replay, &mut clk, b"active"),
                Some(Bytes::from_static(b"second generation"))
            );
            replay.ol.as_mut().unwrap().want_freeze = true;
            for _ in 0..2000 {
                pressure_poll(&mut replay, &mut clk);
            }
            assert!(replay.olsm_flushed());
        }
        if multipart {
            for i in 0..32 {
                if sh.head_pos == sh.dir.wal_blocks - 1 {
                    break;
                }
                let mut t = Txn::new(60_000 + i);
                t.ops
                    .push(Op::Put(b"z-align-publication".to_vec(), vec![1]));
                sh.submit(t).unwrap();
                for _ in 0..100 {
                    pressure_poll(&mut sh, &mut clk);
                }
            }
            assert_eq!(sh.head_pos, sh.dir.wal_blocks - 1);
        }
        let critical_pads = sh.stats.pads;
        let critical_flushes = sh.olsm_stats().unwrap().flushes;
        let critical_merges = sh.olsm_stats().unwrap().merges;
        let mut critical_published = false;
        let prepares = sh.stats.prepares;
        let before = (
            sh.next_lsn,
            sh.ring_used,
            sh.olsm_stats().unwrap().man_retries,
        );
        for _ in 0..2000 {
            pressure_poll(&mut sh, &mut clk);
            if multipart
                && !critical_published
                && sh.olsm_stats().unwrap().flushes > critical_flushes
            {
                assert!(
                    sh.stats.pads > critical_pads,
                    "held flush publication must insert ring-end PAD"
                );
                critical_published = true;
            }
            if let Some(mut j) = sh.take_compaction(true) {
                while !j.step(4096) {}
                sh.return_compaction(j, true);
            }
        }
        eprintln!(
            "floor probe before={before:?} after={:?} frozen={}",
            (
                sh.next_lsn,
                sh.ring_used,
                sh.olsm_stats().unwrap().man_retries
            ),
            sh.state.olsm.as_ref().unwrap().frozen.is_some()
        );
        assert!(
            sh.state.olsm.as_ref().unwrap().frozen.is_none(),
            "flush publication wedged"
        );
        assert!(
            sh.ring_used < before.1,
            "checkpoint reclaimed the pinned WAL"
        );
        assert!(
            sh.stats.prepares - prepares < 32,
            "blocked retries do not prepare records"
        );
        if multipart {
            assert!(
                sh.olsm_stats().unwrap().floor_credit_used > 34,
                "multipart flush published"
            );
        }
        assert!(
            !active_holder || sh.olsm_stats().unwrap().merges > critical_merges,
            "blocked merge must publish"
        );
        if debt_stop {
            sh.olsm_helpers(false);
            for _ in 0..100_000 {
                pressure_poll(&mut sh, &mut clk);
                if sh.ol.as_ref().unwrap().debt.state != crate::debt::State::Stopped {
                    break;
                }
            }
            assert_ne!(
                sh.ol.as_ref().unwrap().debt.state,
                crate::debt::State::Stopped
            );
        }
        pressure_submit(
            &mut sh,
            &mut clk,
            pressure_put(9999, b"later", b"committed"),
        );
        for _ in 0..100 {
            pressure_poll(&mut sh, &mut clk);
        }
        assert!(sh.pipeline.is_empty());
        let pads = sh.stats.pads;
        drop(sh);
        let (mut sh, _) = Shard::mount(disk.queue(), &mut clk, &sb, &dirs[0], cfg, false).unwrap();
        assert_eq!(
            pressure_value(&mut sh, &mut clk, b"pinned"),
            Some(Bytes::from_static(b"durable"))
        );
        assert_eq!(
            pressure_value(&mut sh, &mut clk, b"later"),
            Some(Bytes::from_static(b"committed"))
        );
        for i in 0..1024u64 {
            assert_eq!(
                pressure_value(&mut sh, &mut clk, &i.to_be_bytes()),
                (i >= 128).then(|| Bytes::from(vec![7; 256]))
            );
        }
        if shared {
            assert_eq!(
                pressure_value(&mut sh, &mut clk, b"active"),
                Some(Bytes::from_static(b"second generation"))
            );
        }
        if multipart {
            for i in 0..2048 {
                assert_eq!(
                    pressure_value(&mut sh, &mut clk, format!("wide-{i:08}").as_bytes()),
                    Some(Bytes::from(vec![3; 4096]))
                );
            }
        }
        assert!(active_holder || pads > 0, "ring-end PAD exercised");
        assert!(!multipart || critical_published);
    }

    /// Hunt keys in the lab client's form: 64 lowercase hex digits, so nearly all keys share their first bytes (every
    /// packed 8-byte key comparison ties and falls back to the full key).
    fn hunt_key(k: u64) -> Vec<u8> {
        format!("{k:064x}").into_bytes()
    }

    /// Reference model of the scan-mismatch hunt: object -> key -> generation.
    type ModelMap = std::collections::BTreeMap<u64, std::collections::BTreeMap<u64, u32>>;

    fn model_value(id: u64, key: u64, generation: u32, len: usize) -> Vec<u8> {
        let mut v = format!("{id}:{key:x}:{generation}:").into_bytes();
        v.resize(len.max(v.len()), b'v');
        v
    }

    /// Fixed helper service budget below foreground demand. Flushes run every tick;
    /// the single merge slot receives one round every 256 ticks. No random timing.
    #[test]
    fn debt_stall_sustained_churn_envelope_and_exactly_once() {
        use crate::olsm::wire::{OOp, del_blob, put_blob};
        use std::collections::{BTreeMap, BTreeSet};
        fn run(enabled: bool, queue_depth: usize) -> (usize, usize, crate::debt::Stats) {
            let mut sim = SimConfig::new(128 << 20);
            sim.queue_depth = queue_depth;
            let disk = SimDisk::new(sim);
            let mut sh = mounted_on(&disk, true);
            sh.set_olsm_debt(crate::debt::Config {
                enabled,
                resume: 8,
                soft: 10,
                hard: 14,
                max_delay_ms: 8,
            })
            .unwrap();
            sh.ol.as_mut().unwrap().mt_soft = 8192;
            sh.state.olsm.as_mut().unwrap().man = Manifest::new(8192);
            sh.olsm_helpers(true);
            let mut clk = SimClock::default();
            let mut model = BTreeMap::new();
            let mut accepted = BTreeSet::new();
            let mut acked = BTreeSet::new();
            let cold: Vec<_> = (0..8u64)
                .map(|k| (k.to_be_bytes().to_vec(), vec![42; 512]))
                .collect();
            let (n, blob) = put_blob(&cold);
            let mut seed = Txn::new(0);
            seed.ops.push(Op::Omap(OOp::Put {
                id: OmapId::test(2),
                n,
                blob,
            }));
            sh.submit(seed).unwrap();
            accepted.insert(0);
            let mut pending = None;
            let mut token = 0u64;
            let mut peak = 0;
            let mut midpoint = 0;
            let mut stopped = false;
            for tick in 0..6000 {
                clk.t += 1_000_000;
                let mut events = Vec::new();
                sh.poll(clk.t, &mut events);
                for e in events {
                    if let Event::Acked(token) = e {
                        assert!(acked.insert(token), "duplicate acknowledgement");
                    }
                }
                for flush in [true, false] {
                    if (flush || tick % 256 == 0)
                        && let Some(mut job) = sh.take_compaction(flush)
                    {
                        while !job.step(4096) {}
                        sh.return_compaction(job, true);
                    }
                }
                let debt = sh.state.olsm.as_ref().unwrap().man.debt();
                peak = peak.max(debt);
                if enabled {
                    let man = &sh.state.olsm.as_ref().unwrap().man;
                    let sources = man.top().len() + man.tier_maxima().sum::<usize>();
                    assert!(sources <= 40, "fixture read-source envelope {sources}");
                    assert!(man.space().runs <= 48, "fixture total-run envelope");
                }
                if tick == 3000 {
                    midpoint = debt;
                }
                let state = sh.ol.as_ref().unwrap().debt.state;
                if stopped && state != crate::debt::State::Stopped {
                    assert!(debt <= 8, "resume requires low watermark");
                }
                stopped = state == crate::debt::State::Stopped;
                if pending.is_none() {
                    token += 1;
                    let key = (token % 16).to_be_bytes().to_vec();
                    let value = (!token.is_multiple_of(3)).then(|| vec![token as u8; 2048]);
                    let op = match &value {
                        Some(v) => {
                            let (n, blob) = put_blob(&[(key.clone(), v.clone())]);
                            OOp::Put {
                                id: OmapId::test(1),
                                n,
                                blob,
                            }
                        }
                        None => OOp::Del {
                            id: OmapId::test(1),
                            blob: del_blob(std::slice::from_ref(&key)),
                        },
                    };
                    let mut txn = Txn::new(token);
                    txn.ops.push(Op::Omap(op));
                    pending = Some((txn, key, value));
                }
                let (txn, key, value) = pending.take().unwrap();
                match sh.submit(txn) {
                    Ok(_) => {
                        assert!(accepted.insert(token));
                        if let Some(v) = value {
                            model.insert(key, Bytes::from(v));
                        } else {
                            model.remove(&key);
                        }
                    }
                    Err((StoreError::Busy | StoreError::WalFull | StoreError::Miss, txn)) => {
                        pending = Some((txn, key, value))
                    }
                    Err((e, _)) => panic!("{e:?}"),
                }
                if tick % 500 == 499 {
                    // Cold object and hot object reads while helpers retain their fixed budget.
                    for id in [1, 2] {
                        let got = loop {
                            match sh.olsm_list(None, OmapId::test(id), b"", false, b"", usize::MAX)
                            {
                                Ok(v) => break v,
                                Err(StoreError::Miss) => {
                                    clk.t += 1000;
                                    let mut events = Vec::new();
                                    sh.poll(clk.t, &mut events);
                                    for e in events {
                                        if let Event::Acked(token) = e {
                                            assert!(acked.insert(token));
                                        }
                                    }
                                }
                                Err(e) => panic!("{e:?}"),
                            }
                        };
                        let expected: Vec<_> = if id == 1 {
                            model
                                .iter()
                                .map(|(k, v)| (Bytes::copy_from_slice(k), v.clone()))
                                .collect()
                        } else {
                            cold.iter()
                                .map(|(k, v)| {
                                    (Bytes::copy_from_slice(k), Bytes::copy_from_slice(v))
                                })
                                .collect()
                        };
                        assert_eq!(got.0, expected);
                        assert!(!got.1);
                    }
                }
            }
            let end = sh.state.olsm.as_ref().unwrap().man.debt();
            let stats = sh.ol.as_ref().unwrap().debt.stats;
            // Accepted tail drains with inline service, independent of the unaccepted head.
            sh.olsm_helpers(false);
            for _ in 0..20000 {
                clk.t += 1_000_000;
                let mut events = Vec::new();
                sh.poll(clk.t, &mut events);
                for e in events {
                    if let Event::Acked(token) = e {
                        assert!(acked.insert(token));
                    }
                }
                if sh.pipeline.is_empty() {
                    break;
                }
            }
            assert_eq!(acked, accepted);
            if enabled {
                assert!(stats.slow_ns > 0 && stats.stopped_ns > 0, "{stats:?}");
                assert!(stats.delayed > 0 && stats.stopped > 0, "{stats:?}");
                // One active and one frozen publication plus redistribution in this fixture.
                assert!(peak <= 24, "fixture publication tail exceeded: {peak}");
            } else {
                assert!(
                    end > midpoint + 10,
                    "disabled backlog must grow: {midpoint} -> {end}"
                );
            }
            (peak, end, stats)
        }
        let disabled = run(false, 128);
        let enabled = run(true, 128);
        run(true, 8);
        assert!(disabled.0 > enabled.0 * 2, "{disabled:?} {enabled:?}");
    }

    #[test]
    fn debt_stopped_without_eligible_merge_is_observable() {
        let mut sh = mounted_with(true);
        for id in 1..=32 {
            let mut run = crate::olsm::RunMeta::default();
            run.id = id;
            run.lsn_lo = id;
            run.lsn_hi = id;
            sh.state
                .olsm
                .as_mut()
                .unwrap()
                .man
                .install_flush(std::sync::Arc::new(run), id);
        }
        sh.ol.as_mut().unwrap().refused_inputs = 0;
        sh.wake = true;
        sh.poll(1, &mut Vec::new());
        assert_eq!(
            sh.olsm_stats().unwrap().debt_state,
            crate::debt::State::Stopped as u64
        );
        assert!(sh.ol.as_ref().unwrap().slots[MERGE].free());
        sh.poll(31_000_000_001, &mut Vec::new());
        let stats = sh.olsm_stats().unwrap();
        assert!(stats.debt_no_merge_ns >= 31_000_000_000);
        assert!(sh.failed.is_none());
        let (error, txn) = sh
            .submit(pressure_put(999, b"blocked", b"value"))
            .unwrap_err();
        assert_eq!(error, StoreError::Busy);
        assert_eq!(
            txn.debt_wait.reason,
            Some(crate::debt::AdmissionReason::OmapDebtHard)
        );
    }

    /// Shape of one hunt run.
    #[derive(Clone, Copy, Debug)]
    struct HuntCfg {
        objects: u64,
        keys: u64,
        mix_batches: u64,
        /// Memtable soft limit and flush unit (the partition cut is at least one chunk).
        mt: usize,
        value: usize,
        /// Keys per put / delete batch.
        batch: usize,
        /// A range delete covers this many consecutive live keys (`span_fixed`), else 1..=`span`.
        span: usize,
        span_fixed: bool,
        /// Mixed batches between listings of the touched object.
        check_every: u64,
    }

    impl HuntCfg {
        fn small(objects: u64, keys: u64, mix_batches: u64) -> HuntCfg {
            HuntCfg {
                objects,
                keys,
                mix_batches,
                mt: 24 << 10,
                value: 80,
                batch: 16,
                span: 16,
                span_fixed: false,
                check_every: 97,
            }
        }
    }

    /// One shard driven like an OSD core with helper cores: flush and merge rounds are taken by "helpers", held while
    /// the shard takes txns and serves listings, stepped and returned later (as the lab's 4-core OSD does).
    struct Hunt {
        sh: Shard<SimDev>,
        clk: SimClock,
        rng: crate::rng::Rng,
        away: Vec<HelperJob>,
        token: u64,
        value: usize,
    }

    impl Hunt {
        /// A driver pass plus helper traffic: take a round now and then, return a held one now and then.
        fn poll(&mut self) {
            pressure_poll(&mut self.sh, &mut self.clk);
            if self.away.len() < 3 && self.rng.pct(60) {
                let flush = self.rng.pct(50);
                if let Some(j) = self
                    .sh
                    .take_compaction(flush)
                    .or_else(|| self.sh.take_compaction(!flush))
                {
                    self.away.push(j);
                }
            }
            if !self.away.is_empty() && self.rng.pct(35) {
                let i = self.rng.below(self.away.len() as u64) as usize;
                let mut j = self.away.swap_remove(i);
                for _ in 0..1_000_000 {
                    if j.step(4096) {
                        break;
                    }
                }
                self.sh.return_compaction(j, true);
            }
        }

        fn submit(&mut self, op: crate::olsm::wire::OOp) {
            self.token += 1;
            let mut t = Txn::new(self.token);
            t.ops.push(Op::Omap(op));
            for _ in 0..200_000 {
                match self.sh.submit(t) {
                    Ok(_) => return,
                    Err((StoreError::Busy | StoreError::WalFull | StoreError::Miss, back)) => {
                        t = back;
                        self.poll();
                    }
                    Err((e, _)) => panic!("unexpected submit error {e:?}"),
                }
            }
            panic!("admission did not resume");
        }

        /// Every submitted txn applied and acked (the model holds them).
        fn settle(&mut self) {
            for _ in 0..1_000_000 {
                if self.sh.pipeline.is_empty() {
                    return;
                }
                self.poll();
            }
            panic!("txns did not drain");
        }

        /// The object's listing as the object layer pages it: small pages and visit budgets, `Resume` and `Miss`
        /// continued from the returned position, driver passes and helper rounds (flush and merge installs) between
        /// the calls.
        fn list(&mut self, id: u64, page_max: usize, visits: usize) -> Vec<(Bytes, Bytes)> {
            self.list_with(id, page_max, visits, false)
        }

        /// [`Hunt::list`]; `quiet`: driver passes only (reads complete, no helper round is taken or returned), so the
        /// run set stays as it is during the listing.
        fn list_with(
            &mut self,
            id: u64,
            page_max: usize,
            visits: usize,
            quiet: bool,
        ) -> Vec<(Bytes, Bytes)> {
            use crate::olsm::read::{ListEnd, ListPos, ListQuery};
            let mut all = Vec::new();
            let mut after: Option<Bytes> = None;
            loop {
                let mut pos = match &after {
                    Some(a) => ListPos::new(a, true),
                    None => ListPos::new(b"", false),
                };
                let q = ListQuery {
                    id: OmapId::test(id),
                    prefix: b"",
                    max: page_max,
                    max_bytes: usize::MAX,
                    visits,
                };
                let mut page = Vec::new();
                let more = loop {
                    match self.sh.olsm_list_page(None, &q, &mut pos, &mut page) {
                        Ok(ListEnd::Done { more }) => break more,
                        Ok(ListEnd::Resume) | Err(StoreError::Miss) => self.step(quiet),
                        Err(e) => panic!("listing failed: {e:?}"),
                    }
                };
                after = page.last().map(|(k, _)| k.clone());
                all.extend(page);
                if !more {
                    return all;
                }
                self.step(quiet);
            }
        }

        fn step(&mut self, quiet: bool) {
            if quiet {
                pressure_poll(&mut self.sh, &mut self.clk);
            } else {
                self.poll();
            }
        }

        /// Every source that holds or covers `key` of object `id` or whose chunk spans it, newest first.
        fn sources_of(&mut self, id: u64, key: u64) -> String {
            use crate::olsm::mem::Probe;
            let id = OmapId::test(id);
            let k = hunt_key(key);
            let hex = |b: &[u8]| {
                std::str::from_utf8(b)
                    .ok()
                    .and_then(|s| u64::from_str_radix(s, 16).ok())
                    .map_or_else(|| format!("{b:?}"), |v| format!("{v:#x}"))
            };
            let gk = |g: &crate::olsm::Gk| format!("{}/{}", g.id.onode, hex(&g.key));
            let probe = |p: Probe| match p {
                Probe::Hit(Some(v)) => {
                    format!("put({})", String::from_utf8_lossy(&v[..v.len().min(24)]))
                }
                Probe::Hit(None) => "tomb".to_string(),
                Probe::Covered => "range".to_string(),
                Probe::Pass => "pass".to_string(),
            };
            loop {
                let r = self.sh.olsm_with(|o, io| {
                    let src = with_over(o, None);
                    let mut s = Vec::new();
                    for (i, m) in src.mems.iter().enumerate() {
                        if let Some(m) = m {
                            let p = m.probe(id, &k);
                            if !matches!(p, Probe::Pass) {
                                s.push(format!("mem{i}:{}", probe(p)));
                            }
                        }
                    }
                    let h = crate::olsm::bloom::hash(id, &k);
                    let mut runs: Vec<(String, &crate::olsm::RunMeta)> =
                        src.top.iter().map(|r| ("t0".to_string(), &**r)).collect();
                    for (t, parts) in src.tiers.iter().enumerate() {
                        for p in parts {
                            for r in &p.runs {
                                let place = format!(
                                    "t{}[{}..{}]",
                                    t + 1,
                                    gk(&p.lo),
                                    p.hi.as_ref().map_or("end".into(), gk)
                                );
                                runs.push((place, &**r));
                            }
                        }
                    }
                    for (place, r) in runs {
                        let p = crate::olsm::read::probe_run(io, r, id, &k, h)?;
                        let ci = r.seek_chunk(id, &k);
                        let span = r
                            .fences
                            .get(ci)
                            .filter(|f| f.first_id == id || f.last_id == id)
                            .map(|f| {
                                format!(
                                    "chunk {ci}/{} [{}/{}..{}/{}]",
                                    r.fences.len(),
                                    f.first_id.onode,
                                    hex(&f.first),
                                    f.last_id.onode,
                                    hex(&f.last)
                                )
                            });
                        let spans = r.fences.get(ci).is_some_and(|f| {
                            crate::olsm::cmp_gk(f.first_id, &f.first, id, &k)
                                != std::cmp::Ordering::Greater
                        });
                        if !matches!(p, Probe::Pass) || spans {
                            s.push(format!(
                                "run {} {place} lsn {}..{}: {} {}",
                                r.id,
                                r.lsn_lo,
                                r.lsn_hi,
                                probe(p),
                                span.unwrap_or_default()
                            ));
                        }
                    }
                    Ok(s.join("; "))
                });
                match r {
                    Err(StoreError::Miss) => pressure_poll(&mut self.sh, &mut self.clk),
                    r => return r.expect("source dump"),
                }
            }
        }

        /// Point read of `key` of object `id` (a `Miss` is polled and retried).
        fn get(&mut self, id: u64, key: u64) -> Option<Bytes> {
            loop {
                match self.sh.olsm_get(None, OmapId::test(id), &hunt_key(key)) {
                    Err(StoreError::Miss) => self.poll(),
                    r => return r.expect("point read"),
                }
            }
        }

        /// The listings of the objects of `m` equal the model; on a difference: the first differing entry, what the
        /// model expects there, what came back, and whether point reads still find the keys the listing skipped.
        fn check(&mut self, m: &ModelMap, what: &str, page_max: usize, visits: usize) {
            for (&id, keys) in m {
                let got = self.list(id, page_max, visits);
                let want: Vec<(u64, u32)> = keys.iter().map(|(&k, &g)| (k, g)).collect();
                let n = got.len().min(want.len());
                let first_bad = (0..n).find(|&i| {
                    got[i].0[..] != hunt_key(want[i].0)[..]
                        || got[i].1[..] != model_value(id, want[i].0, want[i].1, self.value)[..]
                });
                if first_bad.is_none() && got.len() == want.len() {
                    continue;
                }
                let i = first_bad.unwrap_or(n);
                let key_of = |k: &Bytes| {
                    std::str::from_utf8(k)
                        .ok()
                        .and_then(|s| u64::from_str_radix(s, 16).ok())
                        .unwrap_or(0)
                };
                let got_key = got.get(i).map(|(k, _)| key_of(k));
                let skipped: Vec<u64> = want[i..]
                    .iter()
                    .take_while(|(k, _)| got_key.is_none_or(|g| *k < g))
                    .take(8)
                    .map(|(k, _)| *k)
                    .collect();
                let reads: Vec<String> = skipped
                    .iter()
                    .map(|&k| {
                        let found = self.get(id, k).is_some();
                        format!("{k:#x}: {}", if found { "present" } else { "ABSENT" })
                    })
                    .collect();
                // Re-list the frozen run set: same paging, unbounded, and both without scan prefetch.
                let probe_key = skipped.first().copied();
                let mut relists = Vec::new();
                for (name, pf, pm, vis) in [
                    ("paged", true, page_max, visits),
                    ("unbounded", true, usize::MAX, usize::MAX),
                    ("paged-noprefetch", false, page_max, visits),
                    ("unbounded-noprefetch", false, usize::MAX, usize::MAX),
                ] {
                    self.sh.set_scan_prefetch_for_test(pf);
                    let l = self.list_with(id, pm, vis, true);
                    let has = probe_key.is_some_and(|k| {
                        let hk = hunt_key(k);
                        l.iter().any(|(x, _)| x[..] == hk[..])
                    });
                    relists.push(format!(
                        "{name}: {} entries, skipped key listed {has}",
                        l.len()
                    ));
                }
                self.sh.set_scan_prefetch_for_test(true);
                let dump = probe_key
                    .map(|k| self.sources_of(id, k))
                    .unwrap_or_default();
                let next_dump = got_key.map(|k| self.sources_of(id, k)).unwrap_or_default();
                panic!(
                    "{what}: object {id}: listing differs at entry {i} of {} (model {}): model {:?}, listing {:?}; \
                     skipped keys by point read: [{}]\nrelists (frozen run set): {}\nsources of the skipped key: \
                     {dump}\nsources of the listed key: {next_dump}\nstats {:?}",
                    got.len(),
                    want.len(),
                    want.get(i).map(|(k, g)| (format!("{k:#x}"), *g)),
                    got.get(i).map(|(k, v)| (
                        format!("{:#x}", key_of(k)),
                        String::from_utf8_lossy(&v[..v.len().min(40)]).into_owned()
                    )),
                    reads.join(", "),
                    relists.join("; "),
                    self.sh.olsm_stats()
                );
            }
        }
    }

    /// One seeded run of the hunt: the lab's cell sequence scaled down (prefill, delete half, insert, update every key,
    /// mixed point deletes / inserts / updates / point reads, mixed range deletes / inserts / updates / point reads),
    /// small memtables and flush units so flushes, size-tiered and garbage-driven merges (GC prefixes included) run
    /// throughout on "helper cores", a full check of every object after each phase and listings of a random object
    /// while flushes and merges are away.
    fn model_hunt(seed: u64, cfg: HuntCfg) {
        let HuntCfg {
            objects,
            keys,
            mix_batches,
            mt,
            value,
            batch,
            span,
            span_fixed,
            check_every,
        } = cfg;
        use crate::olsm::wire::{OOp, del_blob, put_blob};
        use crate::rng::Rng;
        // room for the runs, their garbage and the merges in flight at the larger scales
        let disk_mb = (64 + objects * keys * (value as u64 + 64) / 30_000).next_power_of_two();
        let mut sh = mounted_on(&SimDisk::new(SimConfig::new(disk_mb << 20)), true);
        sh.ol.as_mut().unwrap().mt_soft = mt;
        sh.state.olsm.as_mut().unwrap().man = Manifest::new(mt as u64);
        sh.olsm_helpers(true);
        let mut h = Hunt {
            sh,
            clk: SimClock::default(),
            rng: Rng::new(seed ^ 0x5eed),
            away: Vec::new(),
            token: 0,
            value,
        };
        let mut rng = Rng::new(seed);
        let mut m: ModelMap = (1..=objects).map(|id| (id, Default::default())).collect();
        let fresh = |rng: &mut Rng| rng.next_u64() & ((1 << 40) - 1);
        let put = |m: &mut ModelMap, id: u64, ks: &[u64], bump: bool| -> OOp {
            let obj = m.get_mut(&id).unwrap();
            let pairs: Vec<(Vec<u8>, Vec<u8>)> = ks
                .iter()
                .map(|&k| {
                    let g = obj.get(&k).map_or(0, |g| if bump { g + 1 } else { *g });
                    obj.insert(k, g);
                    (hunt_key(k), model_value(id, k, g, value))
                })
                .collect();
            let (n, blob) = put_blob(&pairs);
            OOp::Put {
                id: OmapId::test(id),
                n,
                blob,
            }
        };
        // prefill
        for id in 1..=objects {
            let mut ks: Vec<u64> = (0..keys).map(|_| fresh(&mut rng)).collect();
            ks.sort_unstable();
            ks.dedup();
            for c in ks.chunks(batch) {
                let op = put(&mut m, id, c, false);
                h.submit(op);
            }
        }
        h.settle();
        h.check(&m, &format!("seed {seed} prefill"), 97, 113);
        // delete half
        for id in 1..=objects {
            let gone: Vec<u64> = m[&id].keys().copied().filter(|_| rng.pct(50)).collect();
            for c in gone.chunks(batch) {
                for k in c {
                    m.get_mut(&id).unwrap().remove(k);
                }
                let keys: Vec<Vec<u8>> = c.iter().map(|k| hunt_key(*k)).collect();
                h.submit(OOp::Del {
                    id: OmapId::test(id),
                    blob: del_blob(&keys),
                });
            }
        }
        h.settle();
        h.check(&m, &format!("seed {seed} delete-half"), 97, 113);
        // insert fresh keys, then update every key
        for id in 1..=objects {
            let mut ks: Vec<u64> = (0..keys / 2).map(|_| fresh(&mut rng)).collect();
            ks.sort_unstable();
            ks.dedup();
            for c in ks.chunks(batch) {
                let op = put(&mut m, id, c, false);
                h.submit(op);
            }
        }
        for id in 1..=objects {
            let all: Vec<u64> = m[&id].keys().copied().collect();
            for c in all.chunks(batch) {
                let op = put(&mut m, id, c, true);
                h.submit(op);
            }
        }
        h.settle();
        h.check(&m, &format!("seed {seed} update-all"), 97, 113);
        // mixed phases: point deletes / inserts / updates / point reads, then range deletes instead of point deletes
        for phase in ["mix-delete", "mix-range"] {
            for b in 0..mix_batches {
                let id = 1 + rng.below(objects);
                let live: Vec<u64> = m[&id].keys().copied().collect();
                let op = match rng.below(5) {
                    0 if !live.is_empty() && phase == "mix-delete" => {
                        let mut ks: Vec<u64> = (0..batch)
                            .map(|_| live[rng.below(live.len() as u64) as usize])
                            .collect();
                        ks.sort_unstable();
                        ks.dedup();
                        for k in &ks {
                            m.get_mut(&id).unwrap().remove(k);
                        }
                        let keys: Vec<Vec<u8>> = ks.iter().map(|k| hunt_key(*k)).collect();
                        OOp::Del {
                            id: OmapId::test(id),
                            blob: del_blob(&keys),
                        }
                    }
                    0 if live.len() > 2 * span => {
                        // range delete over a run of live keys: [first, last + 1)
                        let a = rng.below((live.len() - span) as u64) as usize;
                        let w = if span_fixed {
                            span - 1
                        } else {
                            rng.below(span as u64) as usize
                        };
                        let (first, last) = (live[a], live[a + w]);
                        m.get_mut(&id)
                            .unwrap()
                            .retain(|k, _| *k < first || *k > last);
                        OOp::Range {
                            id: OmapId::test(id),
                            first: Bytes::copy_from_slice(&hunt_key(first)),
                            end: Some(Bytes::copy_from_slice(&hunt_key(last + 1))),
                        }
                    }
                    1 | 0 => {
                        let mut ks: Vec<u64> = (0..batch).map(|_| fresh(&mut rng)).collect();
                        ks.sort_unstable();
                        ks.dedup();
                        put(&mut m, id, &ks, false)
                    }
                    2 if !live.is_empty() => {
                        // point reads: every model key must be found with its value
                        for _ in 0..8 {
                            let k = live[rng.below(live.len() as u64) as usize];
                            let g = m[&id][&k];
                            let v = h.get(id, k);
                            assert_eq!(
                                v.as_deref(),
                                Some(&model_value(id, k, g, value)[..]),
                                "seed {seed} {phase} batch {b}: point read of object {id} key {k:#x}"
                            );
                        }
                        continue;
                    }
                    _ if !live.is_empty() => {
                        let mut ks: Vec<u64> = (0..batch)
                            .map(|_| live[rng.below(live.len() as u64) as usize])
                            .collect();
                        ks.sort_unstable();
                        ks.dedup();
                        put(&mut m, id, &ks, true)
                    }
                    _ => continue,
                };
                h.submit(op);
                if b % check_every == 0 {
                    // a listing while flushes and merges are away on helpers
                    h.settle();
                    if rng.pct(30) {
                        h.sh.olsm_drop_cache();
                    }
                    let pick: ModelMap = [(id, m[&id].clone())].into();
                    h.check(&pick, &format!("seed {seed} {phase} batch {b}"), 97, 113);
                }
            }
            h.settle();
            for _ in 0..2_000 {
                h.poll();
            }
            h.sh.olsm_drop_cache();
            h.check(&m, &format!("seed {seed} after {phase}"), 1024, 4096);
        }
        // return every round still away so the shard ends with no job outstanding
        while let Some(mut j) = h.away.pop() {
            while !j.step(4096) {}
            h.sh.return_compaction(j, true);
        }
        let st = h.sh.olsm_stats().expect("engine on");
        eprintln!(
            "HUNT seed {seed}: flushes {} merges {} gc {} gc_prefixes {} helper_rounds {} runs {}",
            st.flushes, st.merges, st.gc_merges, st.gc_prefixes, st.helper_rounds, st.runs
        );
        assert!(
            st.helper_rounds > 0 && st.merges > 0,
            "seed {seed}: helper rounds and merges ran: {st:?}"
        );
    }

    /// Scan-mismatch hunt (8 x 8 Mi lab: scan-3 after the range-delete mix lists two fresh keys short): small seeded
    /// runs on every test pass.
    #[test]
    #[cfg_attr(
        not(feature = "soak"),
        ignore = "T4: soak: cargo test -p store --features soak"
    )]
    fn listings_match_a_model_under_range_deletes_reinserts_and_merges() {
        for seed in 1..=4 {
            model_hunt(seed, HuntCfg::small(3, 3_000, 3_000));
        }
    }

    /// The same hunt at a larger scale and over more seeds. Environment (defaults in brackets): `OLSM_HUNT_SEEDS` [16],
    /// `OLSM_HUNT_SEED0` first seed [1], `OLSM_HUNT_OBJECTS` [4], `OLSM_HUNT_KEYS` [20000], `OLSM_HUNT_MIX` mixed
    /// batches per phase [keys], `OLSM_HUNT_MT` flush unit bytes [24 KiB], `OLSM_HUNT_VALUE` [80], `OLSM_HUNT_BATCH`
    /// [16], `OLSM_HUNT_SPAN` range width in live keys [16, random; fixed with `OLSM_HUNT_SPAN_FIXED=1`],
    /// `OLSM_HUNT_CHECK` mixed batches between listings [97]. Lab shape: MT=1048576 VALUE=256 BATCH=64 SPAN=64
    /// SPAN_FIXED=1 (multi-chunk runs and partitions).
    #[test]
    #[ignore = "T4: soak: scan-mismatch hunt at scale, run with --release"]
    fn listings_match_a_model_at_scale() {
        let env = |name: &str, def: u64| -> u64 {
            std::env::var(name)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(def)
        };
        let keys = env("OLSM_HUNT_KEYS", 20_000);
        let cfg = HuntCfg {
            objects: env("OLSM_HUNT_OBJECTS", 4),
            keys,
            mix_batches: env("OLSM_HUNT_MIX", keys),
            mt: env("OLSM_HUNT_MT", 24 << 10) as usize,
            value: env("OLSM_HUNT_VALUE", 80) as usize,
            batch: env("OLSM_HUNT_BATCH", 16) as usize,
            span: env("OLSM_HUNT_SPAN", 16) as usize,
            span_fixed: env("OLSM_HUNT_SPAN_FIXED", 0) == 1,
            check_every: env("OLSM_HUNT_CHECK", 97).max(1),
        };
        eprintln!("HUNT cfg {cfg:?}");
        let seed0 = env("OLSM_HUNT_SEED0", 1);
        for seed in seed0..seed0 + env("OLSM_HUNT_SEEDS", 16) {
            model_hunt(seed, cfg);
        }
    }

    /// Real WAL puts of keys `lo..hi` of object 1 (128 per txn), then one flush of them.
    fn idle_fixture_flush(
        sh: &mut Shard<SimDev>,
        clk: &mut SimClock,
        token: &mut u64,
        lo: u64,
        hi: u64,
    ) {
        use crate::olsm::wire::{OOp, put_blob};
        let mut k = lo;
        while k < hi {
            let pairs: Vec<_> = (k..hi.min(k + 128))
                .map(|i| (i.to_be_bytes().to_vec(), vec![7; 256]))
                .collect();
            let (n, blob) = put_blob(&pairs);
            *token += 1;
            let mut t = Txn::new(*token);
            t.ops.push(Op::Omap(OOp::Put {
                id: OmapId::test(1),
                n,
                blob,
            }));
            pressure_submit(sh, clk, t);
            k += 128;
        }
        let flushes = sh.olsm_stats().unwrap().flushes;
        sh.ol.as_mut().unwrap().want_freeze = true;
        for _ in 0..10_000 {
            pressure_poll(sh, clk);
            if let Some(mut j) = sh.take_compaction(true) {
                while !j.step(4096) {}
                sh.return_compaction(j, true);
            }
            if sh.olsm_stats().unwrap().flushes > flushes {
                return;
            }
        }
        panic!("flush did not install");
    }

    #[test]
    fn list_consolidation_uses_real_read_heat_and_preserves_recovery() {
        use crate::olsm::wire::{OOp, put_blob};
        for enabled in [false, true] {
            let disk = SimDisk::new(SimConfig::new(64 << 20));
            let mut sh = mounted_on(&disk, true);
            sh.cfg.olsm_read_consolidation = enabled;
            sh.ol.as_mut().unwrap().mt_soft = 16 << 20;
            let mut clk = SimClock::default();
            let mut token = 0;
            for group in 0..3u64 {
                for batch in 0..8u64 {
                    let pairs: Vec<_> = (batch * 128..(batch + 1) * 128)
                        .map(|i| ((i * 3 + group).to_be_bytes().to_vec(), vec![7; 256]))
                        .collect();
                    let (n, blob) = put_blob(&pairs);
                    token += 1;
                    let mut txn = Txn::new(token);
                    txn.ops.push(Op::Omap(OOp::Put {
                        id: OmapId::test(1),
                        n,
                        blob,
                    }));
                    pressure_submit(&mut sh, &mut clk, txn);
                }
                // Apply the last submitted txn before requesting its flush.
                while !sh.pipeline.is_empty() {
                    pressure_poll(&mut sh, &mut clk);
                }
                let before = sh.olsm_stats().unwrap().flushes;
                sh.ol.as_mut().unwrap().want_freeze = true;
                for _ in 0..10000 {
                    pressure_poll(&mut sh, &mut clk);
                    if let Some(mut j) = sh.take_compaction(true) {
                        while !j.step(4096) {}
                        sh.return_compaction(j, true);
                    }
                    if sh.olsm_stats().unwrap().flushes > before {
                        break;
                    }
                }
                assert_eq!(sh.olsm_stats().unwrap().flushes, before + 1);
            }
            assert_eq!(sh.state.olsm.as_ref().unwrap().man.top().len(), 3);
            let mut h = Hunt {
                sh,
                clk,
                rng: crate::rng::Rng::new(1),
                away: Vec::new(),
                token,
                value: 256,
            };
            let first = h.clk.t;
            for epoch in 0..5 {
                h.clk.t = first + epoch * 1_000_000_000;
                for _ in 0..25 {
                    let got = h.list_with(1, 256, 2048, false);
                    assert_eq!(got.len(), 3072);
                    for (i, (k, v)) in got.iter().enumerate() {
                        assert_eq!(k.as_ref(), &(i as u64).to_be_bytes());
                        assert_eq!(v.as_ref(), &[7; 256]);
                    }
                }
            }
            for _ in 0..10000 {
                h.poll();
            }
            assert_eq!(
                h.sh.ol.as_ref().unwrap().read_consolidation.starts,
                u64::from(enabled)
            );
            assert_eq!(
                h.sh.state.olsm.as_ref().unwrap().man.top().len(),
                if enabled { 0 } else { 3 }
            );
            let recovered = SimDisk::from_image(&disk.image(), SimConfig::new(64 << 20));
            let mut dev = recovered.queue();
            let (sb, dirs) = crate::layout::read_super(&mut dev, &mut h.clk).unwrap();
            let (mut restored, _) =
                Shard::mount(dev, &mut h.clk, &sb, &dirs[0], ShardCfg::default(), false).unwrap();
            for key in [0u64, 1023, 2048, 3071] {
                assert_eq!(
                    pressure_value(&mut restored, &mut h.clk, &key.to_be_bytes()),
                    Some(Bytes::from(vec![7; 256]))
                );
            }
        }
    }

    #[test]
    fn range_coverage_flush_batches_and_respects_disable() {
        use crate::olsm::wire::OOp;
        for (enabled, end, points) in [
            (true, 65536u64, 0u64),
            (false, 65536, 0),
            (true, 1024, 0),
            (true, 16384, 2048),
            (true, 8192, 2048),
            (false, 16384, 2048),
        ] {
            let disk = SimDisk::new(SimConfig::new(64 << 20));
            let mut sh = mounted_on(&disk, true);
            sh.cfg.olsm_tombstone_cleanup = enabled;
            let mut clk = SimClock::default();
            let mut token = 0;
            idle_fixture_flush(&mut sh, &mut clk, &mut token, 0, 65536);
            sh.ol.as_mut().unwrap().mt_soft = 32 << 20;
            let baseline = sh.olsm_stats().unwrap().tombstone_flushes_foreground;
            token += 1;
            let mut txn = Txn::new(token);
            txn.ops.push(Op::Omap(OOp::Range {
                id: OmapId::test(1),
                first: Bytes::new(),
                end: Some(Bytes::copy_from_slice(&end.to_be_bytes())),
            }));
            pressure_submit(&mut sh, &mut clk, txn);
            if points != 0 {
                token += 1;
                let keys: Vec<_> = (32768..32768 + points).map(u64::to_be_bytes).collect();
                let mut txn = Txn::new(token);
                txn.ops.push(Op::Omap(OOp::Del {
                    id: OmapId::test(1),
                    blob: crate::olsm::wire::del_blob(&keys),
                }));
                pressure_submit(&mut sh, &mut clk, txn);
            }
            let observed = clk.t;
            for _ in 0..100 {
                sh.fg_txns += 1;
                pressure_poll(&mut sh, &mut clk);
            }
            assert_eq!(
                sh.olsm_stats().unwrap().tombstone_flushes_foreground,
                baseline
            );
            assert!(clk.t < observed + crate::olsm::mem::TOMBSTONE_QUIET_NS);
            // Continuous foreground activity must not prevent a quiet range flush.
            for _ in 0..4000 {
                sh.fg_txns += 1;
                clk.t += 1_000_000;
                pressure_poll(&mut sh, &mut clk);
                if let Some(mut j) = sh.take_compaction(true) {
                    while !j.step(4096) {}
                    sh.return_compaction(j, true);
                }
            }
            let expected = enabled && (end == 65536 || end == 16384 && points == 2048);
            assert_eq!(
                sh.olsm_stats().unwrap().tombstone_flushes_foreground - baseline,
                u64::from(expected),
                "enabled={enabled}, end={end}, points={points}"
            );
            assert_eq!(
                sh.state.olsm.as_ref().unwrap().active.ranges().count(),
                usize::from(!expected)
            );
            let recovered = SimDisk::from_image(&disk.image(), SimConfig::new(64 << 20));
            let mut dev = recovered.queue();
            let (sb, dirs) = crate::layout::read_super(&mut dev, &mut clk).unwrap();
            let (mut restored, _) =
                Shard::mount(dev, &mut clk, &sb, &dirs[0], ShardCfg::default(), false).unwrap();
            for key in [0u64, end - 1, end, 32768, 32768 + points, 65535] {
                let expected =
                    (key >= end && key < 65536 && !(32768..32768 + points).contains(&key))
                        .then(|| Bytes::from(vec![7; 256]));
                assert_eq!(
                    pressure_value(&mut restored, &mut clk, &key.to_be_bytes()),
                    expected
                );
            }
        }
    }

    #[test]
    fn foreground_tombstone_flush_respects_floor_and_disable() {
        use crate::olsm::wire::{OOp, del_blob};
        for (enabled, read_allowed) in [(false, false), (false, true), (true, false), (true, true)]
        {
            let disk = SimDisk::new(SimConfig::new(64 << 20));
            let mut sh = mounted_on(&disk, true);
            sh.cfg.olsm_tombstone_cleanup = enabled;
            sh.ol.as_mut().unwrap().mt_soft = 4096 * crate::olsm::mem::ENTRY_RAM * 4;
            if read_allowed {
                sh.ol.as_mut().unwrap().density_reads.record(0, 4096, 4096);
            }
            let mut clk = SimClock::default();
            for batch in 0..32u64 {
                let keys: Vec<_> = (batch * 128..(batch + 1) * 128)
                    .map(u64::to_be_bytes)
                    .collect();
                let mut t = Txn::new(batch + 1);
                t.ops.push(Op::Omap(OOp::Del {
                    id: OmapId::test(1),
                    blob: del_blob(&keys),
                }));
                pressure_submit(&mut sh, &mut clk, t);
            }
            pressure_submit(&mut sh, &mut clk, pressure_put(33, b"survivor", b"live"));
            for _ in 0..100 {
                pressure_poll(&mut sh, &mut clk);
            }
            assert_eq!(sh.olsm_stats().unwrap().idle_tombstone_flushes, 0);
            pressure_submit(&mut sh, &mut clk, pressure_put(34, b"survivor", b"live"));
            // Keep the shard busy beyond the idle period. A small remainder must never flush again.
            for _ in 0..4000 {
                sh.fg_txns += 1;
                clk.t += 1_000_000;
                pressure_poll(&mut sh, &mut clk);
            }
            assert_eq!(sh.olsm_stats().unwrap().idle_tombstone_flushes, 0);
            assert_eq!(
                sh.olsm_stats().unwrap().tombstone_flushes_foreground,
                u64::from(enabled)
            );
            assert_eq!(sh.olsm_stats().unwrap().flushes, u64::from(enabled));
            assert_eq!(
                sh.state.olsm.as_ref().unwrap().active.entries(),
                if enabled {
                    usize::from(read_allowed)
                } else {
                    4097
                }
            );
            assert_eq!(
                sh.olsm_stats().unwrap().tombstone_flush_quiescent,
                u64::from(enabled && !read_allowed)
            );
            assert_eq!(
                sh.olsm_stats().unwrap().tombstone_flush_gated,
                u64::from(enabled && !read_allowed)
            );
            check_idle_recovery(&disk);
        }
    }

    #[test]
    fn steady_small_delete_batches_with_live_listing_do_not_flush() {
        use crate::olsm::wire::{OOp, del_blob};
        let disk = SimDisk::new(SimConfig::new(64 << 20));
        let mut sh = mounted_on(&disk, true);
        sh.ol.as_mut().unwrap().mt_soft = 4096 * crate::olsm::mem::ENTRY_RAM * 4;
        let mut clk = SimClock::default();
        for batch in 0..100u64 {
            // Repeated deletes still reset quiescence, even when the census does not change.
            let lo = (batch % 32) * 128;
            let keys: Vec<_> = (lo..lo + 128).map(u64::to_be_bytes).collect();
            let mut t = pressure_put(batch + 1, b"survivor", b"live");
            t.ops.push(Op::Omap(OOp::Del {
                id: OmapId::test(1),
                blob: del_blob(&keys),
            }));
            pressure_submit(&mut sh, &mut clk, t);
            let q = crate::olsm::read::ListQuery {
                id: OmapId::test(1),
                prefix: b"survivor",
                max: 1,
                max_bytes: usize::MAX,
                visits: usize::MAX,
            };
            let mut pos = crate::olsm::read::ListPos::new(b"survivor", false);
            let mut page = Vec::new();
            assert!(matches!(
                sh.olsm_list_page(None, &q, &mut pos, &mut page),
                Ok(crate::olsm::read::ListEnd::Done { .. })
            ));
            assert_eq!(page.len(), 1);
            for _ in 0..100 {
                sh.fg_txns += 1;
                clk.t += 1_000_000;
                pressure_poll(&mut sh, &mut clk);
            }
            assert_eq!(sh.olsm_stats().unwrap().tombstone_flushes_foreground, 0);
            assert_eq!(sh.olsm_stats().unwrap().flushes, 0);
        }
        assert!(sh.state.olsm.as_ref().unwrap().active.tombstone_flush_due());
        assert_eq!(sh.olsm_stats().unwrap().tombstone_flush_gated, 1);
        assert_eq!(sh.olsm_stats().unwrap().list.point_tombstones, 0);
        // Cached reads keep the shard busy; deadline alone must wake the flush.
        for _ in 0..1100 {
            sh.fg_txns += 1;
            sh.wake = false;
            clk.t += 1_000_000;
            pressure_poll(&mut sh, &mut clk);
        }
        assert_eq!(sh.olsm_stats().unwrap().tombstone_flush_quiescent, 1);
        assert_eq!(sh.olsm_stats().unwrap().tombstone_flushes_foreground, 1);
        // A replacement generation independently counts one suppression.
        for batch in 0..32u64 {
            let keys: Vec<_> = (batch * 128..(batch + 1) * 128)
                .map(u64::to_be_bytes)
                .collect();
            let mut t = Txn::new(101 + batch);
            t.ops.push(Op::Omap(OOp::Del {
                id: OmapId::test(1),
                blob: del_blob(&keys),
            }));
            pressure_submit(&mut sh, &mut clk, t);
        }
        for _ in 0..100 {
            sh.fg_txns += 1;
            pressure_poll(&mut sh, &mut clk);
        }
        assert_eq!(sh.olsm_stats().unwrap().tombstone_flush_gated, 2);
        assert_eq!(sh.olsm_stats().unwrap().tombstone_flushes_foreground, 1);
        check_idle_recovery(&disk);
    }

    #[test]
    fn density_read_window_boundaries_and_expiry() {
        let mut w = DensityReads::default();
        w.record(0, 8190, 4095);
        assert!(!w.allowed(0));
        w.record(0, 2, 1);
        assert!(w.allowed(0));
        assert!(w.allowed(DENSITY_READ_BUCKET_NS));
        assert!(!w.allowed(2 * DENSITY_READ_BUCKET_NS));
        w.record(DENSITY_READ_BUCKET_NS, 1, 0);
        assert!(!w.allowed(DENSITY_READ_BUCKET_NS));
        w.record(3 * DENSITY_READ_BUCKET_NS, 4096, 4096);
        assert_eq!(w.counts(3 * DENSITY_READ_BUCKET_NS), [4096, 4096]);
        assert!(w.allowed(3 * DENSITY_READ_BUCKET_NS));
    }

    #[test]
    fn busy_density_cleanup_rate_limit_listing_and_recovery() {
        use crate::olsm::wire::{OOp, del_blob};
        let disk = SimDisk::new(SimConfig::new(64 << 20));
        let mut sh = mounted_on(&disk, true);
        let mut clk = SimClock::default();
        let mut token = 0;
        sh.ol.as_mut().unwrap().mt_soft = 4096 * crate::olsm::mem::ENTRY_RAM * 4;
        sh.state.olsm.as_mut().unwrap().man = Manifest::new(2 << 20);
        idle_fixture_flush(&mut sh, &mut clk, &mut token, 0, 32768);
        for _ in 0..4000 {
            sh.fg_txns += 1;
            pressure_poll(&mut sh, &mut clk);
        }
        let initial = sh.olsm_stats().unwrap().tombstone_flushes_foreground;
        for round in 0..2u64 {
            for batch in 0..32u64 {
                let lo = round * 4096 + batch * 128;
                let keys: Vec<_> = (lo..lo + 128).map(u64::to_be_bytes).collect();
                token += 1;
                let mut t = Txn::new(token);
                t.ops.push(Op::Omap(OOp::Del {
                    id: OmapId::test(1),
                    blob: del_blob(&keys),
                }));
                pressure_submit(&mut sh, &mut clk, t);
            }
            for _ in 0..10000 {
                sh.fg_txns += 1;
                pressure_poll(&mut sh, &mut clk);
            }
            assert_eq!(
                sh.olsm_stats().unwrap().tombstone_flushes_foreground,
                // Round two still has recent evidence from the first purge listing.
                initial + if round == 0 { 0 } else { 2 }
            );
            if round == 0 {
                // Dense memtables alone, point reads and listings of live keys do not qualify.
                assert_eq!(sh.olsm_stats().unwrap().density_gc_picks_routine, 0);
                assert_eq!(sh.olsm_stats().unwrap().tombstone_flush_gated, 1);
                assert_eq!(pressure_value(&mut sh, &mut clk, &0u64.to_be_bytes()), None);
                let live = 32767u64.to_be_bytes();
                assert!(pressure_value(&mut sh, &mut clk, &live).is_some());
                let q = crate::olsm::read::ListQuery {
                    id: OmapId::test(1),
                    prefix: &live,
                    max: 1,
                    max_bytes: usize::MAX,
                    visits: usize::MAX,
                };
                let mut pos = crate::olsm::read::ListPos::new(&live, false);
                let mut page = Vec::new();
                loop {
                    match sh.olsm_list_page(None, &q, &mut pos, &mut page) {
                        Ok(crate::olsm::read::ListEnd::Done { .. }) => break,
                        Ok(crate::olsm::read::ListEnd::Resume) | Err(StoreError::Miss) => {
                            sh.fg_txns += 1;
                            pressure_poll(&mut sh, &mut clk);
                        }
                        Err(e) => panic!("listing failed: {e:?}"),
                    }
                }
                assert_eq!(page.len(), 1);
                assert_eq!(
                    sh.olsm_inventory().unwrap()["density_read_gate"]["skipped"],
                    0
                );
                for _ in 0..100 {
                    sh.fg_txns += 1;
                    pressure_poll(&mut sh, &mut clk);
                }
                assert_eq!(sh.olsm_stats().unwrap().density_gc_picks_routine, 0);
                assert_eq!(
                    sh.olsm_inventory().unwrap()["active_memtable"]["foreground_flush"]["would_schedule"],
                    false
                );
            }
            // The first page pays for the deleted prefix, opening the read gate without idle time.
            let q = crate::olsm::read::ListQuery {
                id: OmapId::test(1),
                prefix: b"",
                max: 1,
                max_bytes: usize::MAX,
                visits: usize::MAX,
            };
            let mut pos = crate::olsm::read::ListPos::new(b"", false);
            let mut page = Vec::new();
            loop {
                match sh.olsm_list_page(None, &q, &mut pos, &mut page) {
                    Ok(crate::olsm::read::ListEnd::Done { .. }) => break,
                    Ok(crate::olsm::read::ListEnd::Resume) | Err(StoreError::Miss) => {
                        sh.fg_txns += 1;
                        pressure_poll(&mut sh, &mut clk);
                    }
                    Err(e) => panic!("listing failed: {e:?}"),
                }
            }
            assert!(sh.ol.as_ref().unwrap().density_reads.allowed(clk.t));
            for _ in 0..10000 {
                sh.fg_txns += 1;
                pressure_poll(&mut sh, &mut clk);
            }
            assert_eq!(
                sh.olsm_stats().unwrap().tombstone_flushes_foreground,
                initial + round + 1
            );
            assert_eq!(sh.olsm_stats().unwrap().density_gc_picks_routine, 1);
            assert!(sh.ol.as_ref().unwrap().slots[MERGE].free());
            if round == 0 {
                assert_eq!(sh.state.olsm.as_ref().unwrap().man.space().tombs, 0);
            }
        }
        let deadline = sh.ol.as_ref().unwrap().density_next_ns;
        assert!(clk.t < deadline, "fixture must finish within one interval");
        clk.t = deadline - 1;
        sh.fg_txns += 1;
        pressure_poll(&mut sh, &mut clk);
        assert_eq!(sh.olsm_stats().unwrap().density_gc_picks_routine, 1);
        let inv = sh.olsm_inventory().unwrap();
        assert_eq!(
            inv["picker"]["routine"]["scheduling_reason"],
            "density rate limit"
        );
        clk.t = deadline;
        sh.fg_txns += 1;
        // Deadline expiry must wake even a shard whose foreground reads need no device I/O.
        sh.wake = false;
        pressure_poll(&mut sh, &mut clk);
        assert_eq!(sh.olsm_stats().unwrap().density_gc_picks_routine, 2);
        for _ in 0..10000 {
            sh.fg_txns += 1;
            pressure_poll(&mut sh, &mut clk);
        }
        assert_eq!(sh.olsm_stats().unwrap().idle_gc_picks, 0);
        assert_eq!(sh.state.olsm.as_ref().unwrap().man.space().tombs, 0);
        // Compare paged listings to the complete model before and after a real WAL/manifest mount.
        for restart in [false, true] {
            if restart {
                let recovered = SimDisk::from_image(&disk.image(), SimConfig::new(64 << 20));
                let mut dev = recovered.queue();
                let (sb, dirs) = crate::layout::read_super(&mut dev, &mut clk).unwrap();
                sh = Shard::mount(dev, &mut clk, &sb, &dirs[0], ShardCfg::default(), false)
                    .unwrap()
                    .0;
            }
            let before = sh.olsm_stats().unwrap().list.point_tombstones;
            let mut h = Hunt {
                sh,
                clk,
                rng: crate::rng::Rng::new(1),
                away: Vec::new(),
                token,
                value: 256,
            };
            let got = h.list_with(1, 128, 512, true);
            let want: Vec<_> = (8192..32768u64)
                .map(|i| {
                    (
                        Bytes::copy_from_slice(&i.to_be_bytes()),
                        Bytes::from(vec![7; 256]),
                    )
                })
                .collect();
            assert_eq!(got, want);
            assert_eq!(h.sh.olsm_stats().unwrap().list.point_tombstones - before, 0);
            sh = h.sh;
            clk = h.clk;
        }
    }

    fn check_idle_recovery(disk: &SimDisk) {
        let recovered = SimDisk::from_image(&disk.image(), SimConfig::new(64 << 20));
        let mut dev = recovered.queue();
        let mut clk = SimClock::default();
        let (sb, dirs) = crate::layout::read_super(&mut dev, &mut clk).unwrap();
        let (mut sh, _) =
            Shard::mount(dev, &mut clk, &sb, &dirs[0], ShardCfg::default(), false).unwrap();
        assert_eq!(
            pressure_value(&mut sh, &mut clk, b"survivor"),
            Some(Bytes::from_static(b"live"))
        );
        for i in 0..4096u64 {
            assert_eq!(pressure_value(&mut sh, &mut clk, &i.to_be_bytes()), None);
        }
    }

    /// Adr 0782: overwrites below the routine GC target (here about 18 % of the runs) are no foreground merge; a shard
    /// without omap writes and engine reads for `IDLE_GC_NS` picks one garbage-driven merge at the tighter target, after
    /// which the overwrites are gone, and it does not pick again while nothing is due.
    #[test]
    fn an_idle_shard_cleans_up_overwrites_below_the_routine_target() {
        let mut sh = mounted_with(true);
        let mut clk = SimClock::default();
        // freezes only when asked: three tier-0 runs, no size-tiered merge
        sh.ol.as_mut().unwrap().mt_soft = 8 << 20;
        sh.state.olsm.as_mut().unwrap().man = Manifest::new(8 << 20);
        let mut token = 0;
        idle_fixture_flush(&mut sh, &mut clk, &mut token, 0, 1024);
        idle_fixture_flush(&mut sh, &mut clk, &mut token, 1024, 2048);
        // overwrite 30 % of the keys
        idle_fixture_flush(&mut sh, &mut clk, &mut token, 0, 614);
        let st = sh.olsm_stats().unwrap();
        assert_eq!((st.gc_merges, st.idle_gc_picks), (0, 0), "{st:?}");
        let o = sh.state.olsm.as_ref().unwrap();
        let (g, b) = (o.man.garbage_total(), o.man.space().bytes);
        assert!(
            g * 100 >= b * 12 && g * 100 < b * 23,
            "overwrite garbage {g} of {b}"
        );
        // busy: polls within the idle period pick nothing
        let start = clk.t;
        while clk.t < start + IDLE_GC_NS / 2 {
            pressure_poll(&mut sh, &mut clk);
            clk.t += 10_000_000;
        }
        assert_eq!(sh.olsm_stats().unwrap().idle_gc_picks, 0);
        // idle: one pick, the merge installs, the garbage is gone
        for _ in 0..20_000 {
            pressure_poll(&mut sh, &mut clk);
            clk.t += 1_000_000;
            if sh.olsm_stats().unwrap().gc_merges > 0 {
                break;
            }
        }
        let st = sh.olsm_stats().unwrap();
        assert_eq!((st.idle_gc_picks, st.gc_merges), (1, 1), "{st:?}");
        let o = sh.state.olsm.as_ref().unwrap();
        assert!(o.man.garbage_total() * 100 < o.man.space().bytes * 5);
        // nothing due: the shard goes quiescent and picks no more
        for _ in 0..2_000 {
            pressure_poll(&mut sh, &mut clk);
            clk.t += 1_000_000;
        }
        assert_eq!(sh.olsm_stats().unwrap().idle_gc_picks, 1);
        assert!(
            !sh.olsm_busy(),
            "an idle shard with nothing due is quiescent"
        );
        // every key reads back with its newest value
        for i in [0u64, 613, 614, 2047] {
            let v = loop {
                match sh.olsm_get(None, OmapId::test(1), &i.to_be_bytes()) {
                    Err(StoreError::Miss) => pressure_poll(&mut sh, &mut clk),
                    r => break r.unwrap(),
                }
            };
            assert_eq!(v.as_deref(), Some(&[7u8; 256][..]), "key {i}");
        }
    }

    /// Real WAL puts, flushes and point tombstones create the debt and GC job. Nothing replaces the space
    /// predicate or fabricates its live/used gauges. Stop polling while a real merge owns its input runs.
    fn pressure_debt_fixture() -> (Shard<SimDev>, SimClock) {
        use crate::olsm::wire::{OOp, del_blob, put_blob};
        let mut sh = mounted_with(true);
        let mut clk = SimClock::default();
        sh.ol.as_mut().unwrap().mt_soft = 32 << 10;
        sh.state.olsm.as_mut().unwrap().man = Manifest::new(32 << 10);
        for batch in 0u64..16 {
            let pairs: Vec<_> = (batch * 128..(batch + 1) * 128)
                .map(|i| (i.to_be_bytes().to_vec(), vec![7; 256]))
                .collect();
            let (n, blob) = put_blob(&pairs);
            let mut t = Txn::new(batch + 1);
            t.ops.push(Op::Omap(OOp::Put {
                id: OmapId::test(1),
                n,
                blob,
            }));
            pressure_submit(&mut sh, &mut clk, t);
            for _ in 0..20 {
                pressure_poll(&mut sh, &mut clk);
            }
        }
        sh.ol.as_mut().unwrap().want_freeze = true;
        for _ in 0..2000 {
            pressure_poll(&mut sh, &mut clk);
        }
        let mut t = Txn::new(100);
        t.ops.push(Op::Omap(OOp::Del {
            id: OmapId::test(1),
            blob: del_blob(
                &(0u64..1024)
                    .map(|i| i.to_be_bytes().to_vec())
                    .collect::<Vec<_>>(),
            ),
        }));
        pressure_submit(&mut sh, &mut clk, t);
        sh.ol.as_mut().unwrap().want_freeze = true;
        for _ in 0..10_000 {
            pressure_poll(&mut sh, &mut clk);
            let d = sh.ol.as_ref().unwrap();
            let o = sh.state.olsm.as_ref().unwrap();
            if !d.slots[MERGE].free() && o.man.space_debt(d.stats.space_used_bytes) {
                assert!(sh.state.alloc.n_free() * BLK as u64 >= 2 * o.man.slack());
                assert_eq!(d.stats.alloc_waits, d.gc_wait_mark);
                assert!(o.frozen.is_none());
                return (sh, clk);
            }
        }
        panic!("real flushed deletes did not produce debt with an active merge");
    }

    fn pressure_value(sh: &mut Shard<SimDev>, clk: &mut SimClock, key: &[u8]) -> Option<Bytes> {
        for _ in 0..10_000 {
            match sh.olsm_get(None, OmapId::test(1), key) {
                Ok(value) => return value,
                Err(StoreError::Miss) => pressure_poll(sh, clk),
                Err(e) => panic!("read {e:?}"),
            }
        }
        panic!("read did not complete");
    }

    fn pressure_reserve_to(sh: &mut Shard<SimDev>, remaining: u64) -> Vec<(u64, u32)> {
        let mut held = Vec::new();
        while sh.state.alloc.n_free() > remaining {
            let want = (sh.state.alloc.n_free() - remaining) as u32;
            held.push(
                sh.state
                    .alloc
                    .reserve_upto(1, want)
                    .expect("test free blocks"),
            );
        }
        held
    }

    #[test]
    fn physical_pressure_admission_debt_with_headroom_keeps_real_omap_writable() {
        let (mut sh, mut clk) = pressure_debt_fixture();
        assert!(sh.state.olsm.as_ref().unwrap().man.debt() < sh.cfg.olsm_debt.soft);
        assert_eq!(sh.olsm_stats().unwrap().debt_refusals, 0);
        let refused = sh.ol.as_ref().unwrap().stats.space_throttled;
        sh.submit(pressure_put(101, b"foreground", b"accepted during GC"))
            .unwrap();
        assert_eq!(sh.ol.as_ref().unwrap().stats.space_throttled, refused);
        assert_eq!(
            pressure_value(&mut sh, &mut clk, b"foreground"),
            Some(Bytes::from_static(b"accepted during GC"))
        );
        assert_eq!(pressure_value(&mut sh, &mut clk, &0u64.to_be_bytes()), None);
        assert_eq!(
            pressure_value(&mut sh, &mut clk, &2047u64.to_be_bytes()),
            Some(Bytes::from(vec![7; 256]))
        );
    }

    #[test]
    fn physical_pressure_admission_low_free_parks_transaction_until_headroom_returns() {
        let (mut sh, mut clk) = pressure_debt_fixture();
        let threshold = 2 * sh.state.olsm.as_ref().unwrap().man.slack();
        let free_at_boundary = threshold.div_ceil(BLK as u64);
        let held = pressure_reserve_to(&mut sh, free_at_boundary - 1);
        let free = sh.state.alloc.n_free() * BLK as u64;
        assert!(free < threshold);
        assert!(
            free >= sh.state.olsm.as_ref().unwrap().man.slack(),
            "admission must protect two slack units while urgent GC still uses one"
        );
        let lsn = sh.next_lsn;
        let refused = sh.ol.as_ref().unwrap().stats.space_throttled;
        let (error, retry) = sh
            .submit(pressure_put(101, b"parked", b"exactly once"))
            .unwrap_err();
        assert_eq!(error, StoreError::Busy);
        assert_eq!(sh.next_lsn, lsn);
        assert_eq!(sh.ol.as_ref().unwrap().stats.space_throttled, refused + 1);
        assert_eq!(pressure_value(&mut sh, &mut clk, b"parked"), None);
        for (blk, n) in held {
            sh.unreserve(blk, n);
        }
        pressure_submit(&mut sh, &mut clk, retry);
        assert_eq!(
            pressure_value(&mut sh, &mut clk, b"parked"),
            Some(Bytes::from_static(b"exactly once"))
        );
    }

    #[test]
    fn physical_pressure_admission_failed_real_lease_parks_until_gc_progress() {
        let (mut sh, mut clk) = pressure_debt_fixture();
        let held = pressure_reserve_to(&mut sh, 0);
        let mut d = sh.ol.take().unwrap();
        let before = d.stats.alloc_waits;
        assert!(sh.olsm_lease(&mut d, &mut Ctx::default()) != Lease::Ready);
        assert_eq!(d.stats.alloc_waits, before + 1);
        sh.ol = Some(d);
        for (blk, n) in held {
            sh.unreserve(blk, n);
        }
        // Even after physical room returns, the failed lease remains a pressure signal until a GC pick.
        let (error, retry) = sh
            .submit(pressure_put(101, b"lease-wait", b"resumed"))
            .unwrap_err();
        assert_eq!(error, StoreError::Busy);
        pressure_submit(&mut sh, &mut clk, retry);
        assert_eq!(
            pressure_value(&mut sh, &mut clk, b"lease-wait"),
            Some(Bytes::from_static(b"resumed"))
        );
    }

    #[test]
    fn physical_pressure_admission_full_memtables_still_park_with_headroom() {
        let (mut sh, mut clk) = pressure_debt_fixture();
        let soft = sh.ol.as_ref().unwrap().mt_soft;
        sh.submit(pressure_put(101, b"frozen", &vec![3; soft]))
            .unwrap();
        pressure_poll(&mut sh, &mut clk);
        assert!(sh.state.olsm.as_ref().unwrap().frozen.is_some());
        sh.submit(pressure_put(102, b"active", &vec![4; soft]))
            .unwrap();
        let memory = sh.ol.as_ref().unwrap().stats.throttled;
        let space = sh.ol.as_ref().unwrap().stats.space_throttled;
        let (error, retry) = sh
            .submit(pressure_put(103, b"blocked", b"memory guard"))
            .unwrap_err();
        assert_eq!(error, StoreError::Busy);
        assert_eq!(sh.ol.as_ref().unwrap().stats.throttled, memory + 1);
        assert_eq!(sh.ol.as_ref().unwrap().stats.space_throttled, space);
        pressure_submit(&mut sh, &mut clk, retry);
        assert_eq!(
            pressure_value(&mut sh, &mut clk, b"blocked"),
            Some(Bytes::from_static(b"memory guard"))
        );
        assert_eq!(
            pressure_value(&mut sh, &mut clk, b"frozen"),
            Some(Bytes::from(vec![3; soft]))
        );
        assert_eq!(
            pressure_value(&mut sh, &mut clk, b"active"),
            Some(Bytes::from(vec![4; soft]))
        );
    }

    #[test]
    fn gc_prefix_ring_fallback_returns_only_unpublished_reservations() {
        use crate::olsm::manifest::{MergePick, Region};
        use crate::olsm::remote::Task;
        use crate::olsm::{Gk, Place, RunMeta};
        use std::sync::Arc;

        let mut sh = mounted_with(true);
        let mut sentinel = Txn::new(17);
        sentinel
            .ops
            .push(Op::Put(b"sentinel".to_vec(), b"unchanged".to_vec()));
        sh.submit(sentinel).unwrap();
        let lsn_before = sh.next_lsn;
        let input_block = sh.alloc_sys(1).unwrap();
        let output_block = sh.alloc_sys(1).unwrap();
        let free_before = sh.state.alloc.n_free();
        let mut input = RunMeta::default();
        input.id = 1;
        input.lsn_lo = 1;
        input.lsn_hi = 1;
        input.meta_blk = input_block;
        input.meta_nblk = 1;
        let input = Arc::new(input);
        let pick = MergePick {
            inputs: vec![input.clone()],
            bottom: true,
            src_tier: 0,
            dst_tier: 1,
            regions: vec![Region {
                lo: Gk::MIN,
                hi: None,
                part: None,
            }],
            cut: crate::olsm::CHUNK_TARGET as u64,
            stay: false,
            first_id: 10,
            end_id: 20,
            gc: true,
        };
        let mut d = sh.ol.take().unwrap();
        let mut o = sh.state.olsm.take().unwrap();
        let old_id = sh.next_compaction_id();
        // Force the actual encoded-record/ring guard with an oversized descriptor. No test hook changes the limit.
        let mut oversized = RunMeta::default();
        oversized.id = 1;
        oversized.meta_blk = output_block;
        oversized.meta_nblk = 1;
        oversized.place = Place {
            tier: 1,
            lo: Gk {
                id: OmapId::test(1),
                key: Bytes::from(vec![b'x'; sh.ring_bytes() as usize]),
            },
            hi: None,
        };
        d.slots[MERGE].job = Some(Box::new(OlsmJob::new(
            old_id,
            MERGE as u8,
            Task::Merge {
                job: Box::new(MergeJob::new(pick)),
                out: Some(crate::olsm::job::MergeOut {
                    residuals: vec![oversized],
                    prefix_end: Some(Gk::new(OmapId::test(1), b"cut")),
                    freed: vec![(input_block, 1)],
                    ..Default::default()
                }),
            },
        )));
        d.slots[MERGE].written.push(Extent {
            blk: output_block,
            nblk: 1,
            crcs: smallvec::smallvec![0],
        });
        // A transient refusal can precede the size check. The cached oversized
        // length must still reach TxnTooLarge on retry, rather than wait forever
        // for more ring room than this ring can ever contain.
        let dirty_hard = sh.cfg.dirty_hard_pages;
        sh.cfg.dirty_hard_pages = 0;
        assert_eq!(
            sh.olsm_manifest(&mut d, &mut o, MERGE),
            Err(StoreError::Busy)
        );
        sh.cfg.dirty_hard_pages = dirty_hard;
        sh.olsm_manifest(&mut d, &mut o, MERGE).unwrap();
        assert!(
            d.slots[MERGE].manifest_bytes.is_none(),
            "restarted full merge must not reuse the oversized prefix length"
        );
        assert!(d.slots[MERGE].blocked_since.is_none());

        assert!(sh.failed.is_none());
        assert_eq!(
            sh.next_lsn, lsn_before,
            "rejected prefix must not apply a record"
        );
        assert_eq!(sh.state.alloc.n_free(), free_before + 1);
        assert!(
            sh.state.alloc.is_reserved(input_block, 1),
            "original input stays held"
        );
        assert!(
            !sh.state.alloc.is_reserved(output_block, 1),
            "new output returned exactly once"
        );
        let slot = &d.slots[MERGE];
        assert!(slot.written.is_empty() && slot.pre.is_empty() && slot.reads.is_empty());
        assert!(slot.wake && !slot.ready);
        let restarted = slot.job.as_ref().unwrap();
        assert_ne!(
            restarted.id(),
            old_id,
            "late reads must not attach to the new job"
        );
        let Task::Merge { job, out } = &restarted.task else {
            panic!("merge restarted as flush")
        };
        assert!(job.gc() && out.is_none());
        assert_eq!(job.inputs()[0].id, input.id);
        assert_eq!(job.inputs()[0].meta_blk, input.meta_blk);
        assert_eq!(d.stats.man_retries, 1);
        let mut actual = Vec::new();
        assert!(sh.get(b"sentinel", &mut actual).unwrap());
        assert_eq!(actual, b"unchanged");
        assert!(
            !sh.get(&run_key(1), &mut Vec::new()).unwrap(),
            "no suffix descriptor was published"
        );
    }

    /// `olsm_manifest` runs only for a job whose `Task::done` holds (`out.is_some`), which both callers check. A job
    /// without its output is an engine bug: the manifest txn is refused with an error (nothing is submitted, so no
    /// state can be corrupted and the driver fails the shard) instead of a release-build panic.
    #[test]
    fn manifest_of_an_unfinished_job_is_refused_not_panicked() {
        use crate::olsm::manifest::{MergePick, Region};
        use crate::olsm::remote::Task;
        use crate::olsm::{Gk, RunMeta};
        use std::sync::Arc;

        let mut sh = mounted_with(true);
        let mut input = RunMeta::default();
        input.id = 1;
        input.lsn_lo = 1;
        input.lsn_hi = 1;
        let pick = MergePick {
            inputs: vec![Arc::new(input)],
            bottom: true,
            src_tier: 0,
            dst_tier: 1,
            regions: vec![Region {
                lo: Gk::MIN,
                hi: None,
                part: None,
            }],
            cut: crate::olsm::CHUNK_TARGET as u64,
            stay: false,
            first_id: 10,
            end_id: 20,
            gc: false,
        };
        let mut d = sh.ol.take().unwrap();
        let mut o = sh.state.olsm.take().unwrap();
        d.slots[MERGE].job = Some(Box::new(OlsmJob::new(
            sh.next_compaction_id(),
            MERGE as u8,
            Task::Merge {
                job: Box::new(MergeJob::new(pick)),
                out: None,
            },
        )));
        assert_eq!(
            sh.olsm_manifest(&mut d, &mut o, MERGE),
            Err(StoreError::Invalid("manifest txn of an unfinished job"))
        );
        d.slots[FLUSH].job = Some(Box::new(OlsmJob::new(
            sh.next_compaction_id(),
            FLUSH as u8,
            Task::flush(Arc::new(crate::olsm::Memtable::new()), 1),
        )));
        assert_eq!(
            sh.olsm_manifest(&mut d, &mut o, FLUSH),
            Err(StoreError::Invalid("manifest txn of an unfinished job"))
        );
        sh.state.olsm = Some(o);
        sh.ol = Some(d);
    }

    /// A finished (non-prefix) merge whose manifest txn exceeds the store's per-txn limits never fails the shard: its
    /// unpublished output goes back, its locks go, the run set and the WAL stay unchanged and later picks stay within
    /// half its inputs (before: `olsm_drive` failed the shard and every parked txn returned `TooLarge`).
    #[test]
    fn oversized_merge_manifest_is_dropped_without_failing_the_shard() {
        use crate::olsm::manifest::{MergePick, Region};
        use crate::olsm::remote::Task;
        use crate::olsm::{Gk, Place, RunMeta};
        use std::sync::Arc;

        let mut sh = mounted_with(true);
        let mut sentinel = Txn::new(17);
        sentinel
            .ops
            .push(Op::Put(b"sentinel".to_vec(), b"unchanged".to_vec()));
        sh.submit(sentinel).unwrap();
        let lsn_before = sh.next_lsn;
        let input_block = sh.alloc_sys(1).unwrap();
        let output_block = sh.alloc_sys(1).unwrap();
        let free_before = sh.state.alloc.n_free();
        let mut input = RunMeta::default();
        input.id = 1;
        input.lsn_lo = 1;
        input.lsn_hi = 1;
        input.meta_blk = input_block;
        input.meta_nblk = 1;
        let input = Arc::new(input);
        let pick = MergePick {
            inputs: vec![input.clone()],
            bottom: true,
            src_tier: 0,
            dst_tier: 1,
            regions: vec![Region {
                lo: Gk::MIN,
                hi: None,
                part: None,
            }],
            cut: crate::olsm::CHUNK_TARGET as u64,
            stay: false,
            first_id: 10,
            end_id: 20,
            gc: false,
        };
        let mut d = sh.ol.take().unwrap();
        let mut o = sh.state.olsm.take().unwrap();
        // The real encoded-record/ring guard refuses an oversized output descriptor; no test hook changes the limit.
        let mut oversized = RunMeta::default();
        oversized.id = 10;
        oversized.meta_blk = output_block;
        oversized.meta_nblk = 1;
        oversized.place = Place {
            tier: 1,
            lo: Gk {
                id: OmapId::test(1),
                key: Bytes::from(vec![b'x'; sh.ring_bytes() as usize]),
            },
            hi: None,
        };
        d.slots[MERGE].job = Some(Box::new(OlsmJob::new(
            sh.next_compaction_id(),
            MERGE as u8,
            Task::Merge {
                job: Box::new(MergeJob::new(pick)),
                out: Some(crate::olsm::job::MergeOut {
                    runs: vec![oversized],
                    freed: vec![(input_block, 1)],
                    ..Default::default()
                }),
            },
        )));
        d.slots[MERGE].written.push(Extent {
            blk: output_block,
            nblk: 1,
            crcs: smallvec::smallvec![0],
        });
        sh.olsm_manifest(&mut d, &mut o, MERGE).unwrap();
        assert!(sh.failed.is_none());
        assert_eq!(
            sh.next_lsn, lsn_before,
            "refused manifest applies no record"
        );
        assert_eq!(sh.state.alloc.n_free(), free_before + 1);
        assert!(
            sh.state.alloc.is_reserved(input_block, 1),
            "original input stays held"
        );
        assert!(
            !sh.state.alloc.is_reserved(output_block, 1),
            "new output returned exactly once"
        );
        let slot = &d.slots[MERGE];
        assert!(
            slot.free() && slot.written.is_empty() && slot.pre.is_empty() && slot.reads.is_empty()
        );
        assert_eq!(d.stats.merges_refused, 1);
        assert_eq!(d.stats.merges, 0);
        assert_eq!(
            d.refused_inputs, 0,
            "a merge of one run did not fit: none does"
        );
        assert_eq!(sh.olsm_max_inputs(&d), 0);
        let mut actual = Vec::new();
        assert!(sh.get(b"sentinel", &mut actual).unwrap());
        assert_eq!(actual, b"unchanged");
        assert!(
            !sh.get(&run_key(10), &mut Vec::new()).unwrap(),
            "no output descriptor was published"
        );
        sh.state.olsm = Some(o);
        sh.ol = Some(d);
        for id in 100..132 {
            let mut run = crate::olsm::RunMeta::default();
            run.id = id;
            run.lsn_lo = id;
            run.lsn_hi = id;
            sh.state
                .olsm
                .as_mut()
                .unwrap()
                .man
                .install_flush(Arc::new(run), id);
        }
        sh.poll(1, &mut Vec::new());
        sh.poll(31_000_000_001, &mut Vec::new());
        let before = sh.olsm_stats().unwrap().debt_no_merge_ns;
        assert!(before >= 31_000_000_000);
        for token in 500..510 {
            sh.poll_now += 1_000_000;
            let scraped = sh.olsm_stats().unwrap().debt_no_merge_ns;
            let (error, txn) = sh
                .submit(pressure_put(token, b"blocked", b"value"))
                .unwrap_err();
            assert_eq!(error, StoreError::Busy);
            assert_eq!(
                txn.debt_wait.reason,
                Some(crate::debt::AdmissionReason::OmapDebtHard)
            );
            assert!(sh.olsm_stats().unwrap().debt_no_merge_ns >= scraped);
        }
        assert_eq!(sh.olsm_stats().unwrap().debt, 32);
        assert!(sh.ol.as_ref().unwrap().slots[MERGE].free());
    }

    /// A refused merge of one run is the end of the line: no narrower merge exists, so omap merging stops and the
    /// shard says so once. The stop is a state an operator must see (`refused_inputs` 0, `max_inputs` 0 in the debt
    /// line), not a ceiling that silently went to zero. Runs the fixture above in a child: libtest captures the line
    /// itself otherwise, and the many polls after the refusal must not repeat it.
    #[test]
    fn merging_stop_after_a_one_run_refusal_is_reported_once() {
        const CHILD: &str = "FLASHSTORE_TEST_OLSM_MERGE_STOP_CHILD";
        if std::env::var_os(CHILD).is_some() {
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "oversized_merge_manifest_is_dropped_without_failing_the_shard",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("1 passed"),
            "the fixture ran: {out:?}"
        );
        assert_eq!(
            err.matches("omap merging stops on this shard").count(),
            1,
            "one loud report, none on the later polls: {err}"
        );
    }

    /// No queue room for a run-chunk read: `olsm_read_room` must refuse without waking the shard. A wake on refusal made
    /// `miss_wait` return before `idle` advanced the clock, so the in-flight ops that free the queue never completed and
    /// the read was retried forever.
    #[test]
    fn olsm_no_room_read_does_not_wake_shard() {
        let mut sh = mounted();
        // fill the device queue with in-flight writes: no room for a read above the data floor
        while sh.dev.queue_space() > 0 {
            assert!(sh.dev.submit_write(0, vec![0; 4096], 0).is_ok());
        }
        assert_eq!(sh.dev.queue_space(), 0);
        assert!(!sh.olsm_read_room(4), "expected no room for the read");
        assert!(!sh.wake, "a refused read must not set the shard wake");
    }

    /// A demand chunk read refused for queue room parks its reader with no read of its own in flight (`miss_wait`): the
    /// refusal does not wake, the first poll whose completions free the room does (before: the reader waited forever
    /// when the IO that held the queue was not an engine read).
    #[test]
    fn olsm_no_room_read_is_woken_when_room_frees() {
        let mut sh = mounted_with(true);
        // queue held by IO that is not an engine read (a pad write of no pipeline unit: its completion wakes nobody)
        while sh.dev.queue_space() > 0 {
            assert!(
                sh.dev
                    .submit_write(0, vec![0; 4096], super::super::K_PAD)
                    .is_ok()
            );
        }
        let mut d = sh.ol.take().expect("engine on");
        let r = Io {
            sh: &mut sh,
            d: &mut d,
        }
        .read_checked(64, 4);
        assert!(matches!(r, Err(StoreError::Miss)));
        assert_eq!(d.room_wait, 4);
        assert!(d.rds.is_empty() && d.unsent.is_empty(), "no read started");
        sh.ol = Some(d);
        assert!(!sh.wake, "a refused read must not set the shard wake");
        assert!(sh.olsm_busy(), "a room waiter keeps the driver polled");
        let mut clk = SimClock::default();
        let mut woke = false;
        for _ in 0..100 {
            let mut ev = Vec::new();
            sh.poll(clk.t, &mut ev);
            if ev.iter().any(|e| matches!(e, Event::Wake)) {
                woke = true;
                break;
            }
            clk.idle(sh.dev.next_deadline());
        }
        assert!(woke, "the reader was never woken");
        assert_eq!(sh.ol.as_ref().unwrap().room_wait, 0);
        assert!(sh.olsm_read_room(4));
    }

    /// A cold omap read whose buffer the DMA budget refused (in-flight IO memory, adr 0175 am. 4) waits in
    /// [`OlsmDrv::sending`] with no part sent, holding its reader pin: the shard counts as busy (else an idle poll would never retry it) and as having reads
    /// pending, a later poll sends it, it lands in the cache and the pin goes.
    #[test]
    fn olsm_read_refused_dma_memory_is_sent_by_a_later_poll() {
        // a device that reads only into its DMA pool (no ordinary-memory cache reads)
        let disk = SimDisk::new(SimConfig {
            ram_reads: false,
            ..SimConfig::new(64 << 20)
        });
        let mut sh = mounted_on(&disk, true);
        let mut d = sh.ol.take().expect("engine on");
        disk.refuse_io_bufs(1);
        let tok = d.cache.start(64, 1);
        sh.olsm_read(&mut d, 64, 1, ReadTo::Cache(tok));
        let rid = d.sending.expect("refused: it waits for memory");
        assert_eq!(d.rds[&rid].sent, 0);
        assert!(d.unsent.is_empty() && d.parts.is_empty());
        assert!(!sh.readers.is_empty(), "the waiting read pins its epoch");
        sh.ol = Some(d);
        assert!(sh.olsm_busy() && sh.olsm_reads_pending());
        let mut clk = SimClock::default();
        for _ in 0..100 {
            sh.poll(clk.t, &mut Vec::new());
            if !sh.olsm_reads_pending() {
                break;
            }
            clk.idle(sh.dev.next_deadline());
        }
        let d = sh.ol.as_mut().unwrap();
        assert!(d.sending.is_none() && d.rds.is_empty(), "never sent");
        assert!(d.cache.get(64, 1).is_some(), "the read landed");
        assert!(sh.readers.is_empty(), "the read kept its reader pin");
        assert_eq!(disk.stats().refused_io_bufs, 1);
    }

    /// A cold read longer than one transfer (a chunk of one large entry) under a DMA budget that admits one part per
    /// poll: each part takes its own buffer right before its submit and lands in the assembly while the next waits, so
    /// the read completes, byte-exact and in order (adr 0175 am. 4). Before, all parts were allocated before the first
    /// submit and a refusal dropped the set: such a read never went out.
    #[test]
    fn olsm_read_longer_than_the_budget_admits_completes_part_by_part() {
        let disk = SimDisk::new(SimConfig::new(64 << 20));
        let mut sh = mounted_on(&disk, true);
        let mx = sh.max_xfer_blk as u32;
        let (blk, nblk) = (12_000u64, 4 * mx);
        let mut q = disk.queue();
        let mut t = 0;
        let want: Vec<u8> = (0..nblk as usize * BLK)
            .map(|i| (i / BLK) as u8 ^ (i as u8))
            .collect();
        let mut b = q.alloc_buf_uninit(want.len().min(mx as usize * BLK));
        for p in 0..4usize {
            let len = mx as usize * BLK;
            b.copy_from_slice(&want[p * len..(p + 1) * len]);
            assert!(
                q.submit_write((blk + (p * mx as usize) as u64) * sh.lpb, b, 1)
                    .is_ok()
            );
            let mut out = Vec::new();
            while out.is_empty() {
                t = q.next_deadline().unwrap_or(t + 1).max(t);
                q.poll(t, &mut out);
            }
            b = out.pop().unwrap().buf.unwrap();
        }
        let mut d = sh.ol.take().expect("engine on");
        disk.refuse_io_bufs_after(1, 1);
        let tok = d.cache.start(blk, nblk);
        sh.olsm_read(&mut d, blk, nblk, ReadTo::Cache(tok));
        assert!(
            d.unsent.is_empty() && d.sending.is_some(),
            "first part sent, the second waits for memory"
        );
        sh.ol = Some(d);
        let mut clk = SimClock { t };
        for _ in 0..200 {
            // every pass admits one more buffer, then refuses one
            disk.refuse_io_bufs_after(1, 1);
            sh.poll(clk.t, &mut Vec::new());
            if !sh.olsm_reads_pending() {
                break;
            }
            clk.idle(sh.dev.next_deadline());
        }
        disk.clear_faults();
        let d = sh.ol.as_mut().unwrap();
        assert!(d.rds.is_empty() && d.sending.is_none(), "never completed");
        assert_eq!(
            d.cache.get(blk, nblk).as_deref(),
            Some(&want[..]),
            "assembled in order"
        );
        assert!(disk.stats().refused_io_bufs >= 3);
    }

    /// A finished task (stand-in for a merge: only the slot's job identity matters here).
    fn done_task() -> Task {
        let mem = std::sync::Arc::new(crate::olsm::Memtable::new());
        Task::Flush {
            job: Box::new(crate::olsm::job::FlushJob::new(&mem, 1)),
            mem,
            out: Some(crate::olsm::RunMeta::default()),
        }
    }

    /// An input chunk read of a job that finished completes after the next job started in the slot and asked for the same
    /// extent: it must not land in the new job's prefetch (the extent may hold other data by the time the new job wants
    /// it), and the read's reader pin is released; the new job's own read then lands.
    #[test]
    fn olsm_late_job_read_does_not_feed_next_job() {
        let mut sh = mounted_with(true);
        let mut d = sh.ol.take().expect("engine on");
        let ext = (64u64, 1u32);
        let read = |sh: &mut Shard<SimDev>, d: &mut OlsmDrv| {
            let id = d.slots[MERGE].id().expect("job");
            d.slots[MERGE].reads.insert(ext);
            sh.olsm_read(d, ext.0, ext.1, ReadTo::Job(MERGE, id, ext));
            d.next_part
        };
        sh.olsm_start(&mut d, MERGE, done_task());
        let old = read(&mut sh, &mut d);
        // the job finishes (done branch of the prepare) and leaves the slot with its manifest txn
        sh.olsm_prepare(&mut d, MERGE);
        assert!(d.slots[MERGE].reads.is_empty());
        d.slots[MERGE].job = None;
        assert!(d.slots[MERGE].free());
        sh.olsm_start(&mut d, MERGE, done_task());
        let new = read(&mut sh, &mut d);
        sh.ol = Some(d);
        let buf = sh.dev.alloc_buf_uninit(BLK);
        sh.olsm_read_done(old, buf);
        let d = sh.ol.as_ref().unwrap();
        assert!(
            d.slots[MERGE].pre.is_empty(),
            "a finished job's read landed in the next job's prefetch"
        );
        assert!(d.slots[MERGE].reads.contains(&ext));
        let buf = sh.dev.alloc_buf_uninit(BLK);
        sh.olsm_read_done(new, buf);
        let d = sh.ol.as_ref().unwrap();
        assert!(d.slots[MERGE].pre.contains_key(&ext));
        assert!(d.slots[MERGE].reads.is_empty() && d.rds.is_empty());
        assert!(sh.readers.is_empty(), "a read kept its reader pin");
    }

    #[test]
    fn scan_prefetch_defaults_are_adaptive_and_master_disable_wins() {
        let mut sh = mounted_with(true);
        let s = sh.olsm_stats().unwrap();
        assert_eq!(
            (
                s.scan_prefetch_fixed,
                s.scan_prefetch_adaptive,
                s.scan_prefetch_window
            ),
            (0, 1, 1)
        );
        sh.cfg.omap_scan_prefetch = false;
        for adaptive in [true, false] {
            sh.cfg.omap_scan_prefetch_adaptive = adaptive;
            let s = sh.olsm_stats().unwrap();
            assert_eq!(
                (
                    s.scan_prefetch_fixed,
                    s.scan_prefetch_adaptive,
                    s.scan_prefetch_window
                ),
                (0, 0, 0)
            );
            let mut d = sh.ol.take().unwrap();
            Io {
                sh: &mut sh,
                d: &mut d,
            }
            .prefetch(1000, 1);
            assert_eq!(d.cache.prefetch_stats.submitted, 0);
            sh.ol = Some(d);
        }
    }

    #[test]
    fn scan_prefetch_reserves_split_demand_slots_and_releases_forgotten_reader_pins() {
        let mut sh = mounted_with(true);
        sh.cfg.omap_scan_prefetch = true;
        sh.cfg.omap_scan_prefetch_chunks = 4;
        sh.cfg.omap_scan_prefetch_adaptive = false;
        sh.max_xfer_blk = 1; // every block occupies one queue slot
        let mut d = OlsmDrv::new(1 << 20, 1 << 20);
        // A partly full cold cache may be reclaimed, but still cannot enlarge the speculative share.
        let cold = d.cache.start(2000, 120);
        d.cache.done(cold, Some(Bytes::from(vec![0; 120 * BLK])));
        d.cache.op_done();
        {
            let mut io = Io {
                sh: &mut sh,
                d: &mut d,
            };
            io.prefetch(1000, 16);
            io.prefetch(1100, 16);
            io.prefetch(1200, 16); // half-share exhausted, despite enough total queue room
            io.prefetch(1400, 16);
            assert_eq!(io.scan_prefetch_chunks(), 4);
            assert_eq!(io.d.prefetch_slots, 32);
            assert_eq!(io.d.cache.prefetch_stats.submitted, 2);
            assert_eq!(io.d.cache.prefetch_stats.throttled, 2);
            assert!(io.sh.dev.queue_space() >= io.sh.data_floor() + 16);
            assert!(matches!(io.read(1300, 16), Err(StoreError::Miss)));
            assert!(
                io.d.cache.pending(1300, 16),
                "full split demand admitted beside hints"
            );
            io.d.cache.forget(&[(1000, 16), (1100, 16)]);
            assert_eq!(
                io.d.prefetch_slots, 32,
                "pins and slots held until actual I/O completion"
            );
        }
        assert!(!sh.readers.is_empty());
        sh.ol = Some(d);
        // Deliver all but one part of the first split hint: reservation stays conservative, pressure discount follows parts.
        let tags: Vec<_> = sh
            .ol
            .as_ref()
            .unwrap()
            .parts
            .iter()
            .filter_map(|(tag, (rid, _))| (*rid == 1).then_some(*tag))
            .take(15)
            .collect();
        for tag in tags {
            let buf = sh.dev.alloc_buf_uninit(BLK);
            sh.olsm_read_done(tag, buf);
        }
        assert_eq!(sh.ol.as_ref().unwrap().prefetch_slots, 32);
        assert_eq!(sh.ol.as_ref().unwrap().prefetch_pending_parts, 17);
        let mut clk = SimClock::default();
        for _ in 0..100 {
            clk.idle(sh.dev.next_deadline());
            sh.poll(clk.t, &mut Vec::new());
            if sh.ol.as_ref().unwrap().rds.is_empty() {
                break;
            }
        }
        let d = sh.ol.as_mut().unwrap();
        assert!(d.rds.is_empty());
        assert_eq!(d.prefetch_slots, 0);
        assert_eq!(d.cache.prefetch_stats.inflight_bytes, 0);
        assert_eq!(d.cache.prefetch_stats.unused, 2);
        assert!(d.cache.get(1000, 16).is_none());
        assert!(d.cache.get(1300, 16).is_some());
        assert!(
            sh.readers.is_empty(),
            "late speculative completions released all epoch pins"
        );
    }

    #[test]
    fn scan_prefetch_shallow_queue_never_uses_demand_or_wal_floor() {
        let mut sh = mounted_with(true);
        sh.cfg.omap_scan_prefetch = true;
        sh.cfg.omap_scan_prefetch_chunks = 4;
        sh.cfg.omap_scan_prefetch_adaptive = false;
        // Occupy all but the reserved demand share and WAL floor.
        let reserve = sh.data_floor() + 1;
        while sh.dev.queue_space() > reserve {
            sh.dev.submit_write(0, vec![0; BLK], 0).unwrap();
        }
        let mut d = OlsmDrv::new(1 << 20, 1 << 20);
        let mut io = Io {
            sh: &mut sh,
            d: &mut d,
        };
        for blk in 1000..1004 {
            io.prefetch(blk, 1);
        }
        assert_eq!(io.d.prefetch_slots, 0);
        assert_eq!(io.d.cache.prefetch_stats.throttled, 4);
        assert!(matches!(io.read(1000, 1), Err(StoreError::Miss)));
        assert!(io.d.cache.pending(1000, 1));
        assert!(io.sh.dev.queue_space() >= io.sh.data_floor());
    }
    #[test]
    fn scan_prefetch_adaptive_survives_rebuilt_readers_and_ignores_own_admission() {
        let mut sh = mounted_with(true);
        sh.cfg.omap_scan_prefetch = true;
        sh.cfg.omap_scan_prefetch_adaptive = true;
        sh.cfg.omap_scan_prefetch_max_chunks = 3;
        let mut d = OlsmDrv::new(1 << 20, 1 << 20);
        for i in 0..16 {
            let blk = 1000 + i * 16;
            let token = d.cache.start_prefetch(blk, 16).unwrap();
            d.cache.prefetch_wait(blk, 16);
            d.cache.done(token, Some(Bytes::from(vec![0; 16 * BLK])));
            // New Io each time, as on a listing retry; promotion feeds the persistent shard controller.
            let mut io = Io {
                sh: &mut sh,
                d: &mut d,
            };
            assert!(io.read(blk, 16).is_ok());
            io.d.cache.op_done();
        }
        assert_eq!((d.adaptive.window, d.adaptive.grows), (3, 2));
        sh.max_xfer_blk = 1;
        {
            let mut io = Io {
                sh: &mut sh,
                d: &mut d,
            };
            for blk in [2000, 2100, 2200, 2300] {
                io.prefetch(blk, 16);
            }
            assert_eq!(
                io.d.adaptive.shrinks, 0,
                "own speculative half-share is admission only"
            );
        }
        // Demand protection, not our quota, triggers one pressure decrease despite overlap retries.
        let demand = d.cache.start(3000, 128);
        d.cache.done(demand, Some(Bytes::from(vec![0; 128 * BLK])));
        for _ in 0..20 {
            let mut io = Io {
                sh: &mut sh,
                d: &mut d,
            };
            io.prefetch(2000, 16);
        }
        assert_eq!((d.adaptive.window, d.adaptive.shrinks), (1, 1));
        sh.cfg.omap_scan_prefetch_adaptive = false;
        sh.cfg.omap_scan_prefetch_chunks = 4;
        assert_eq!(
            Io {
                sh: &mut sh,
                d: &mut d
            }
            .scan_prefetch_chunks(),
            4
        );
    }
    #[test]
    fn scan_prefetch_adaptive_pressure_discounts_only_uncompleted_parts() {
        let mut sh = mounted_with(true);
        sh.cfg.omap_scan_prefetch = true;
        sh.cfg.omap_scan_prefetch_adaptive = true;
        sh.max_xfer_blk = 1;
        let demand = crate::olsm::CHUNK_MAX as usize;
        // Independent writes leave less than one demand read, even discounting the last speculative part.
        while sh.dev.queue_space() > sh.data_floor() + demand - 2 {
            sh.dev.submit_write(0, vec![0; BLK], 0).unwrap();
        }
        let mut d = OlsmDrv::new(1 << 20, 1 << 20);
        d.adaptive.window = 8;
        d.prefetch_slots = 16; // split read reservation, fifteen parts already completed
        d.prefetch_pending_parts = 1;
        for _ in 0..20 {
            Io {
                sh: &mut sh,
                d: &mut d,
            }
            .adapt();
        }
        assert_eq!((d.adaptive.window, d.adaptive.shrinks), (4, 1));
    }

    /// A queued data read may need more slots than the target-chunk reserve. Until its complete batch
    /// fits, repeated listing retries must yield newly freed slots; admission resumes after it leaves.
    #[test]
    fn scan_prefetch_yields_to_waiting_client_read_batch() {
        use crate::obj::ShardStore;
        let mut ss = ShardStore::new(mounted_with(true), 0);
        ss.sh.cfg.omap_scan_prefetch = true;
        let mut d = OlsmDrv::new(1 << 20, 1 << 20);
        let mut clk = SimClock::default();
        let batch = 80; // larger than the reserved target demand chunk
        let mut token = 0;
        while ss.sh.dev.queue_space() > 24 {
            token += 1;
            ss.sh.submit_read(64, 1, token, false).unwrap();
        }
        ss.lease_open(1, false);
        ss.lease = 1;
        ss.pf_admit(batch as u64, batch);
        assert_eq!(ss.pf_waiters(), 1);
        assert!(ss.sh.read_admission_waiting);
        for blk in 1000..1016 {
            Io {
                sh: &mut ss.sh,
                d: &mut d,
            }
            .prefetch(blk, 1);
        }
        assert_eq!(d.cache.prefetch_stats.submitted, 0);
        assert_eq!(d.cache.prefetch_stats.throttled, 16);
        for _ in 0..ss.sh.dev.queue_depth() {
            clk.idle(ss.sh.dev.next_deadline());
            ss.pump(&mut clk).unwrap();
            Io {
                sh: &mut ss.sh,
                d: &mut d,
            }
            .prefetch(2000, 1);
            assert_eq!(
                d.cache.prefetch_stats.submitted, 0,
                "waiter owns freed slots"
            );
            if ss.sh.dev.queue_space() == ss.sh.dev.queue_depth() {
                break;
            }
        }
        assert!(
            ss.sh.readers.is_empty(),
            "all queued reads released their epoch pins"
        );
        ss.pf_admit(batch as u64, batch);
        assert_eq!(ss.pf_waiters(), 0);
        assert!(!ss.sh.read_admission_waiting);
        // Submit the real admitted batch before another listing can consume the queue.
        for blk in 64..64 + batch as u64 {
            assert!(ss.pf_submit(blk, 1, 64));
        }
        Io {
            sh: &mut ss.sh,
            d: &mut d,
        }
        .prefetch(3000, 1);
        assert_eq!(d.cache.prefetch_stats.submitted, 1);
        ss.lease_release(1);
    }

    #[test]
    fn scan_prefetch_waiter_guard_tracks_leased_admission_only() {
        use crate::obj::ShardStore;
        let mut ss = ShardStore::new(mounted_with(true), 0);
        let mut token = 0;
        while ss.sh.dev.queue_space() > 24 {
            token += 1;
            ss.sh.submit_read(64, 1, token, false).unwrap();
        }
        // An unleased speculative probe owns no queue position or hint guard.
        ss.pf_admit(80, 80);
        assert_eq!(ss.pf_waiters(), 0);
        assert!(!ss.sh.read_admission_waiting);
        ss.lease_open(7, false);
        ss.lease = 7;
        ss.pf_admit(80, 80);
        assert_eq!(ss.pf_waiters(), 1);
        assert!(ss.sh.read_admission_waiting);
        ss.woke = false;
        ss.wtoks.clear();
        ss.pump_at(10_000_000_000).unwrap();
        assert!(!ss.woke);
        assert_eq!(ss.wtoks.as_slice(), [crate::toks::tok_admit(0, 7)]);
        assert!(ss.sh.read_admission_waiting, "waiters do not expire");
        assert!(
            ss.sh.readers.is_empty(),
            "completed reads released every epoch pin"
        );
        ss.lease_release(7);
        assert_eq!(ss.pf_waiters(), 0);
        assert!(!ss.sh.read_admission_waiting);
    }
}
