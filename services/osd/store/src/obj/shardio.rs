// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! One shard + the blocking glue the object layer needs: event pump, waits, tree get/scan with miss
//! handling, device reads, "written but not yet durable" tracking.

use super::keys::{OmapId, T_COLL, T_LNAME, T_NAME, T_ONODE};
use super::{ObjError, Result, STALL_NS};
use crate::BLK;
use crate::codec::blk_seed;
use crate::dev::{BlockDev, Clock, IoBuf, IoError, OldestIo, Op};
use crate::error::StoreError;
use crate::fx::{FxMap, FxSet};
use crate::shard::{Event, PF_TOKEN, Shard};
use crate::sio::{Stall, Wait, note_wait};
use crate::tree::{ScanCursor, ScanStatus};
use bytes::Bytes;
use std::collections::{BTreeMap, VecDeque};
use std::mem::MaybeUninit;

pub(crate) struct CacheWrite {
    pba: u64,
    data: Bytes,
    crcs: Vec<u32>,
    written: Option<(u64, std::sync::Arc<super::datacache::WriteReceipt>)>,
    reservation: Option<super::datacache::WriteReservation>,
}

impl CacheWrite {
    pub(crate) fn is_written(&self) -> bool {
        self.written.is_some()
    }
}

/// A piece of a shared read result ([`ShardStore::read_runs_shared`]): blocks `[dst, dst + data.len() / BLK)` of the read
/// (the runs' destination numbering), device block `pba` first; their crcs sit at `ci..` of the returned crc vector.
#[derive(Clone, Debug)]
pub struct Seg {
    pub dst: usize,
    pub pba: u64,
    pub ci: usize,
    pub data: Bytes,
}

/// Destination of a device read ([`ShardStore::read_runs_into`] / [`ShardStore::read_runs_shared`]).
pub(crate) enum Out<'a> {
    /// One buffer, run data at `dst_blk * BLK` (copied, fused with the block crcs).
    Flat(&'a mut [MaybeUninit<u8>]),
    /// Segments: immutable whole device buffers or exact slices of retained prefetch buffers.
    Shared(&'a mut Vec<Seg>),
}

impl Out<'_> {
    fn sink(&mut self, dst: usize, n: usize, ci: usize) -> Sink<'_> {
        match self {
            Out::Flat(o) => Sink::Copy(&mut o[dst * BLK..(dst + n) * BLK]),
            Out::Shared(segs) => Sink::Share { segs, dst, ci },
        }
    }
}

/// Where the blocks of one device command / prefetch run go.
pub(crate) enum Sink<'a> {
    /// Copied into this slice, fused with the block crcs.
    Copy(&'a mut [MaybeUninit<u8>]),
    /// Appended as a [`Seg`] at block `dst` (crc index `ci`).
    Share {
        segs: &'a mut Vec<Seg>,
        dst: usize,
        ci: usize,
    },
}

impl Sink<'_> {
    fn part(&mut self, off: usize, n: usize) -> Sink<'_> {
        match self {
            Sink::Copy(out) => Sink::Copy(&mut out[off * BLK..(off + n) * BLK]),
            Sink::Share { segs, dst, ci } => Sink::Share {
                segs,
                dst: *dst + off,
                ci: *ci + off,
            },
        }
    }

    /// Deliver bytes that are exactly this command's / run's blocks: shared by reference (block crcs computed in place,
    /// no copy) or copied into the flat destination.
    fn whole(self, data: Bytes, pba: u64, known: Option<&[u32]>, crcs: &mut [u32]) {
        match self {
            Sink::Copy(d) => fill(&data, pba, d, known, crcs),
            Sink::Share { segs, dst, ci } => {
                match known {
                    Some(k) => crcs.copy_from_slice(k),
                    None => crc_in_place(&data, pba, crcs),
                }
                segs.push(Seg { dst, pba, ci, data });
            }
        }
    }

    /// [`Sink::whole`] for a completed device buffer: it becomes the shared bytes only when shared.
    fn buf<B: IoBuf + Send + 'static>(self, b: B, pba: u64, crcs: &mut [u32]) {
        match self {
            Sink::Copy(d) => crc_copy(b.as_slice(), pba, d, crcs),
            s => s.whole(b.into_shared(), pba, None, crcs),
        }
    }
}

/// `src` into `dst` and its block crcs into `crcs`: `known` (computed when the device read completed) are taken over, else
/// the crcs come from the copy pass.
fn fill(
    src: &[u8],
    pba: u64,
    dst: &mut [MaybeUninit<u8>],
    known: Option<&[u32]>,
    crcs: &mut [u32],
) {
    match known {
        None => crc_copy(src, pba, dst, crcs),
        Some(k) => {
            // SAFETY: `MaybeUninit<u8>` has the layout of `u8`; the shared view is only read.
            let s = unsafe { &*(std::ptr::from_ref(src) as *const [MaybeUninit<u8>]) };
            dst.copy_from_slice(s);
            crcs.copy_from_slice(k);
        }
    }
}

/// Block crcs (seeded with the engine block address, `codec::blk_crc`) of `src` from device block `pba` on, copied to `dst`
/// in the same pass.
fn crc_copy(src: &[u8], pba: u64, dst: &mut [MaybeUninit<u8>], crcs: &mut [u32]) {
    let d = dst.as_chunks_mut::<BLK>().0.iter_mut();
    for (i, (s, d)) in src.as_chunks::<BLK>().0.iter().zip(d).enumerate() {
        crcs[i] = crc::crc32c_copy_uninit(blk_seed(pba + i as u64), s, d);
    }
}

/// Block crcs of `data` (from device block `pba` on) without moving it.
fn crc_in_place(data: &[u8], pba: u64, crcs: &mut [u32]) {
    for (i, b) in data.as_chunks::<BLK>().0.iter().enumerate() {
        crcs[i] = crc::crc32c(blk_seed(pba + i as u64), b);
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ObjStats {
    pub txns: u64,
    pub read_ios: u64,
    pub read_blocks: u64,
    pub crc_errors: u64,
    pub durable_waits: u64,
    /// Objects whose data was written inline into the tree (adr 0021 am. 14) / inline objects that outgrew the threshold.
    pub inline_writes: u64,
    /// Omap / xattr / header values written as data blocks (adr 0021 am. 46).
    pub ext_values: u64,
    /// User omap values (counted objects; not PG logs) stored compressed (adr 0021 am. 58) and the bytes that saved.
    pub val_comp: u64,
    pub val_comp_saved: u64,
    pub inline_promotions: u64,
    /// Compression (adr 0059 am. 1): chunks stored compressed / rejected (ratio or no room) / decompressed on read.
    pub comp_ok: u64,
    pub comp_rejected: u64,
    /// Chunks skipped by the incompressibility sample (no full compress run).
    pub comp_sampled_out: u64,
    /// Windows of compressed chunks rewritten by the chunk space rule (adr 0059 am. 4; BlueStore `gc_merged`).
    pub comp_gc: u64,
    /// Compressed records cut into windows (adr 0059 am. 4).
    pub comp_windows: u64,
    pub decomp: u64,
    /// Time spent compressing (samples included) / decompressing, ns.
    pub comp_ns: u64,
    pub decomp_ns: u64,
    /// Clones that shared the source's extents instead of copying (adr 0021 am. 32).
    pub shared_clones: u64,
    /// `clone_range` ops that shared the aligned middle instead of copying (adr 0021 am. 38).
    pub shared_ranges: u64,
    /// Bytes copied/CRCed into new device data buffers during staging (including preflight).
    pub staged_data_bytes: u64,
    /// Payload bytes written to the device by reference (zero copy, adr 0061 am. 4).
    pub zc_data_bytes: u64,
    /// Data bytes staged as deferred copies ([`crate::shard::CopyRun`]): the DMA budget refused the staging copy, the
    /// shard copies them right before their device write (adr 0175 am. 4).
    pub deferred_copy_bytes: u64,
    /// Data bytes whose block crcs came from the receive pass (no crc pass, adr 0061 am. 4).
    pub crc_reused_bytes: u64,
    /// Placement bytes covered by a shifted receipt CRC grid.
    pub placement_crc_reblocked_bytes: u64,
    /// Source bytes newly hashed to construct shifted receipt CRCs.
    pub placement_crc_hashed_bytes: u64,
    /// Omap batches staged as runs (adr 0476), and queued txns that waited for run room (a compaction or run merges).
    pub run_puts: u64,
    pub run_waits: u64,
    /// Of `run_puts`: removal batches staged as runs of removals (adr 0647-omap-blind-removals).
    pub run_rms: u64,
    /// Listing passes of executor requests (adr 0021 S8) that continued a scan memo after a refusal or a slice, and passes
    /// that ended in a slice (budget used, the request runs again at the next poll).
    pub scan_resumes: u64,
    pub scan_slices: u64,
    /// Wake checks of an executor listing parked on a cold leaf that kept it parked: less than half of its read-ahead
    /// had loaded (`ShardStore::listing_ready`, adr 0818).
    pub scan_wake_holds: u64,
    /// Listing passes of an executor request that continued its memo without loading the object's onode again (adr 0818).
    pub scan_quick_resumes: u64,
    /// Synchronous read fallbacks (`read_runs_inner`): calls, blocks, wall ns waiting for the device (the process-wide
    /// `dbg::SYNC_*` lab counters, per shard for `perf dump`).
    pub sync_calls: u64,
    pub sync_blocks: u64,
    pub sync_ns: u64,
    /// Prefetch admission refusals no capacity can ever fit (`PF_MAX_BLOCKS`, the device queue share, adr 0043):
    /// the read stays synchronous (`dbg::PF_SKIP`).
    pub pf_skips: u64,
}

/// What an operator cache drop released ([`ShardStore::drop_caches`]); also its running total (`dropped`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CacheDropped {
    /// Clean tree pages evicted / pages that had to stay (dirty, in flight, held by a checkpoint, pinned; of the last drop,
    /// not summed).
    pub tree_pages: u64,
    pub tree_kept: u64,
    pub tree_bytes: u64,
    /// Data cache runs and their bytes.
    pub data_runs: u64,
    pub data_bytes: u64,
    /// Decoded compressed chunks and their bytes.
    pub decomp_entries: u64,
    pub decomp_bytes: u64,
    /// Bytes of the clean omap run cache.
    pub omap_run_bytes: u64,
}

impl CacheDropped {
    pub(crate) fn add(&mut self, o: &CacheDropped) {
        self.tree_pages += o.tree_pages;
        self.tree_bytes += o.tree_bytes;
        self.data_runs += o.data_runs;
        self.data_bytes += o.data_bytes;
        self.decomp_entries += o.decomp_entries;
        self.decomp_bytes += o.decomp_bytes;
        self.omap_run_bytes += o.omap_run_bytes;
    }
}

/// The clock every blocking wait of the object store runs on (adr 0754-store-waits-drive-the-core): its idle round
/// drives the core's whole device-level store work, not only the waiting shard. Only [`CoreClk`] implements it, so a
/// blocking wait (and a [`super::stage::Stage`], which may wait) cannot be entered with a bare [`Clock`].
pub trait CoreClock: Clock {
    /// The core's other shards for a stall report (formatted only when printed).
    fn others(&self) -> &dyn std::fmt::Display;
}

/// Clock of a blocking operation on one shard of a per-core store: the core's other mounted shards (`lo`, `hi`: those
/// before and after it) get a round of their own IO ([`ShardStore::drive`]) in every idle round of any wait inside the
/// operation, and their store sweep every `SWEEP_NS`. Waits depend on shared device resources (the admission window,
/// adr 0643; the DMA budget, adr 0175 am. 4; the tree page budget, adr 0062 am. 3) that only the holder's reap or sweep
/// gives back: a wait that pumps one shard of a core that owns several never ends once another shard of the same core
/// holds them (the 2-shards-per-core field stall). Their FIFOs, background work and elastic pool stay with the core's
/// next poll, which visits every shard (`sweep_due` cleared).
pub struct CoreClk<'a, D: BlockDev, C: Clock> {
    clk: &'a mut C,
    lo: &'a mut [ShardStore<D>],
    hi: &'a mut [ShardStore<D>],
    /// The store's next sweep time: 0 after a round, so the next poll visits (and merges the events of) every shard.
    sweep_due: &'a mut u64,
    /// Next sweep of the other shards inside this operation.
    next_sweep: u64,
}

impl<D: BlockDev, C: Clock> std::fmt::Debug for CoreClk<'_, D, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreClk")
            .field("others", &(self.lo.len() + self.hi.len()))
            .field("next_sweep", &self.next_sweep)
            .finish()
    }
}

impl<'a, D: BlockDev, C: Clock> CoreClk<'a, D, C> {
    /// Shard `si` of a store's `shards` and the clock of an operation on it (the store's `clk` and `next_sweep`).
    pub(crate) fn split(
        shards: &'a mut [ShardStore<D>],
        clk: &'a mut C,
        sweep_due: &'a mut u64,
        si: usize,
    ) -> (&'a mut ShardStore<D>, Self) {
        let (lo, rest) = shards.split_at_mut(si);
        let (s, hi) = rest.split_first_mut().expect("shard index of this store");
        let c = CoreClk {
            clk,
            lo,
            hi,
            sweep_due,
            next_sweep: 0,
        };
        (s, c)
    }
}

/// Store sweep period of a core's shards (poll and [`CoreClk`]).
pub(crate) const SWEEP_NS: u64 = 1_000_000;

impl<D: BlockDev, C: Clock> Clock for CoreClk<'_, D, C> {
    fn now(&mut self) -> crate::dev::Nanos {
        self.clk.now()
    }
    fn idle(&mut self, hint: Option<crate::dev::Nanos>) {
        let now = self.clk.now();
        let sweep = now >= self.next_sweep;
        if sweep {
            self.next_sweep = now + SWEEP_NS;
        }
        let mut hint = hint;
        let mut events = false;
        for s in self.lo.iter_mut().chain(self.hi.iter_mut()) {
            events |= s.drive(now);
            if sweep {
                s.sweep(now);
            }
            hint = match (hint, s.sh.dev().next_deadline()) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
        if !self.lo.is_empty() || !self.hi.is_empty() {
            *self.sweep_due = 0;
        }
        // an event of another shard may have freed what the wait needs: look again at once
        self.clk.idle(if events { Some(now) } else { hint });
    }
    fn wall_time(&self) -> bool {
        self.clk.wall_time()
    }
}

impl<D: BlockDev, C: Clock> CoreClock for CoreClk<'_, D, C> {
    fn others(&self) -> &dyn std::fmt::Display {
        self
    }
}

/// The core's other shards (stall reports).
impl<D: BlockDev, C: Clock> std::fmt::Display for CoreClk<'_, D, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "other shards of the core:")?;
        for s in self.lo.iter().chain(self.hi.iter()) {
            write!(f, " [shard {}: {}]", s.idx, s.sh.wait_state())?;
        }
        Ok(())
    }
}

/// Cadence of the device-stall check ([`ShardStore::dev_stall`]): one look at the shard's oldest in-flight command per
/// second. The age reported is the device's own, so the cadence only bounds how late the line may appear.
const DEV_STALL_CHECK_NS: u64 = 1_000_000_000;

/// Device-stall report state of one shard (diagnostics only, nothing fails or retries): when the shard's device next
/// looks at its oldest in-flight command, which command that was, and when it printed its last line.
#[derive(Default)]
struct DevStall {
    /// Next time [`DevStall::due`] lets a check run.
    next_check: u64,
    /// Identity of the oldest command the last check saw: queue, op, LBA and device issue stamp.
    seen: Option<(u32, Op, u64, u64)>,
    /// Store time of the check that first saw `seen` as the oldest command: the age it is judged by starts there.
    first_seen: u64,
    /// Store time of the last line that named `seen` (`None` = not reported since it became the oldest).
    reported_at: Option<u64>,
    /// Identity of the command the slow-IO check is judging and whether it counted it already.
    slow_id: Option<(u32, Op, u64, u64)>,
    slow_counted: bool,
}

impl DevStall {
    /// Whether a check of the device runs at `now`: at most one per [`DEV_STALL_CHECK_NS`].
    fn due(&mut self, now: u64) -> bool {
        if now < self.next_check {
            return false;
        }
        self.next_check = now.saturating_add(DEV_STALL_CHECK_NS);
        true
    }

    /// Forget the oldest command (nothing is in flight): the next one starts its own stretch.
    fn forget(&mut self) {
        self.seen = None;
        self.reported_at = None;
        self.slow_id = None;
        self.slow_counted = false;
    }

    /// `(op, lba, judged age)` of the oldest in-flight command `o` once, when the shard's device has held it for at
    /// least `slow_ns` (`0` = off): age is measured from actual submission on the backend's clock, so even the
    /// first scan can report a hung command. Backends exclude unsubmitted/already-reaped commands.
    fn slow(&mut self, o: OldestIo, _now: u64, slow_ns: u64) -> Option<(Op, u64, u64)> {
        let id = (o.queue, o.op, o.lba, o.issued_ns);
        if self.slow_id != Some(id) {
            self.slow_id = Some(id);
            self.slow_counted = false;
        }
        let age_ns = o.age_ns;
        if slow_ns == 0 || age_ns < slow_ns || self.slow_counted {
            return None;
        }
        self.slow_counted = true;
        Some((o.op, o.lba, age_ns))
    }

    /// The line of the oldest in-flight command `o` of `shard` at `now`: `None` while its judged age `min(o.age_ns,
    /// now - first_seen)` is under [`STALL_NS`], and while it is the command the last line named less than another
    /// [`STALL_NS`] ago (one line per stalled command per period). A new oldest command (identity from its device
    /// issue stamp) starts its own stretch at `now`, so a stale device stamp on a command a long-idle shard just
    /// submitted never reports an age the store did not see pass.
    fn line(&mut self, shard: u32, o: OldestIo, now: u64) -> Option<String> {
        let id = (o.queue, o.op, o.lba, o.issued_ns);
        if self.seen != Some(id) {
            self.seen = Some(id);
            self.first_seen = now;
            self.reported_at = None;
        }
        let age_ns = o.age_ns.min(now.saturating_sub(self.first_seen));
        if age_ns < STALL_NS {
            return None;
        }
        if let Some(at) = self.reported_at
            && now.saturating_sub(at) < STALL_NS
        {
            return None;
        }
        self.reported_at = Some(now);
        Some(device_stall_line(shard, o, age_ns))
    }
}

/// The `WARNING TIMEOUT` line of a device command judged stalled: the command (`queue`, `op`, `lba`) did not complete,
/// `age_ns` whole seconds since the store first saw it as the oldest. Diagnostics only: the command stays in flight.
fn device_stall_line(shard: u32, o: OldestIo, age_ns: u64) -> String {
    format!(
        "WARNING TIMEOUT device command exceeded {}s (shard {shard}, queue {}, op {:?}, lba {}, age {}s, still in flight)",
        STALL_NS / 1_000_000_000,
        o.queue,
        o.op,
        o.lba,
        age_ns / 1_000_000_000
    )
}

/// One collection's record in memory, the shard's copy of the tree entry (adr 0756 step 13): the counters reads
/// ([`super::Store::coll_stats`]) and the staging runs ([`super::stage::Stage::coll_ent`]) answer from it, so no core
/// waits for the collection page. Loaded by [`super::Store::load_coll_stats`] at mount, updated where [`super::stage::Stage`]
/// stages the record's new value onto a committed txn.
#[derive(Clone, Debug)]
pub(crate) enum CollRec {
    /// The record as the tree holds it (or will hold it once the staging txn is submitted).
    Info(super::onode::CollInfo),
    /// The tree holds a record that does not decode: a load reports it as the on-demand read did, the counters are none.
    Bad,
}

pub struct ShardStore<D: BlockDev> {
    pub sh: Shard<D>,
    pub idx: u32,
    /// Error a [`CoreClk`] round met on this shard while the core waited on another one: returned by its next pump.
    fault: Option<ObjError>,
    /// This shard's collection records, keyed by collection (`None` for the shard: no such collection).
    colls: FxMap<denc::types::CollT, CollRec>,
    /// Capacity of the device when the shard was opened (compared with the size mkfs recorded, [`Store::size_mismatch`]).
    pub dev_bytes: u64,
    pub(crate) tok: u64,
    pub(crate) acked: Vec<u64>,
    pub(crate) reads: FxMap<u64, std::result::Result<D::Buf, IoError>>,
    /// Sync read tokens whose wait gave up (`read_runs_inner`): their completions are dropped on arrival.
    abandoned: std::collections::HashSet<u64, crate::fx::FxBuild>,
    rolling: Vec<RollingRead>,
    rolling_tokens: FxMap<u64, usize>,
    read_session: Option<(u64, u64)>,
    /// TEST ONLY (`test-knobs`, [`crate::obj::Store::set_nb_session_strict`]): a non-blocking rolling read without a read
    /// session panics (its result is consumed on the first hit, so a re-run reads it again).
    #[cfg(feature = "test-knobs")]
    pub(crate) nb_session_strict: bool,
    /// Sessions a nested run opened over ([`ShardStore::read_session`]): the request's session is restored, with its
    /// per-run state, when the nested run ends.
    outer: smallvec::SmallVec<[SessionFrame; 2]>,
    /// Requests waiting for a rolling read slot, in arrival order ([`ShardStore::rolling_room`]).
    slot_waiters: VecDeque<(u64, u64)>,
    wake: bool,
    pub(crate) released: u64,
    /// onode id -> LSN of its newest (possibly not yet durable) data write.
    wlsn: FxMap<u64, u64>,
    wq: VecDeque<(u64, u64)>,
    /// A `warm_data` refused an op because its object has an undurable write: wake the gate when writes become durable.
    wl_wait: bool,
    pub max_xfer_blk: usize,
    /// Largest object (bytes) whose data is kept inline in the tree; 0 = off (store without `FEAT_INLINE_DATA`).
    pub inline_max: usize,
    /// Omap / xattr / header values of at least this many bytes go to data blocks (adr 0021 am. 46); 0 = never (store without
    /// `FEAT_EXT_VALUE` or the setting off).
    pub val_ext_min: usize,
    /// User omap values (counted objects; not PG logs) of at least this many bytes are tried for inline zstd compression (adr 0021 am. 58; store with
    /// `FEAT_VAL_COMP`); 0 = off.
    pub val_comp_min: usize,
    /// Samples a class collects before its dictionary is trained.
    pub val_dict_samples: usize,
    /// Adaptive sampling of the attempts per value class.
    pub vc: super::onode::VcAdapt,
    /// Classes whose dictionary is known absent from the tree (bit per class; only this shard installs them).
    pub vc_absent: u64,
    /// Training samples per value class (up to `DICT_SAMPLES`), and the dictionaries trained from them that the tree does not hold yet.
    pub vc_samples: Vec<Vec<Vec<u8>>>,
    pub vc_trained: Vec<Option<std::sync::Arc<super::onode::ZDict>>>,
    /// Omap keys live in the shard's LSM engine (store with `FEAT_OMAP_LSM`, adr 0610); the header stays in the tree.
    pub omap_lsm: bool,
    /// Client omap batches of pool objects may be logged as runs (store with `FEAT_OMAP_RUNS`, not with the LSM engine,
    /// `ShardCfg::run_soft_bytes` > 0; adr 0476), batches of at least `run_min` keys.
    pub omap_runs: bool,
    pub run_min: usize,
    /// Names too long for the `N` index go to `L` (store with `FEAT_LONG_NAME`, adr 0021 am. 30); without it they are refused.
    pub long_names: bool,
    /// Compressed extents may be written: `FEAT_COMPRESSION` is durable in the superblock. Until then a chunk that would
    /// compress is stored raw and sets `comp_wanted` (the store makes the bit durable and stages the txn again).
    pub compression: bool,
    pub(crate) comp_wanted: bool,
    /// Setting the bit failed (device error, drain timeout): stay raw until the next mount.
    pub(crate) comp_off: bool,
    /// `FEAT_DEDUP` is durable (adr 0593-dedup-deep-scrub-reformat): data version tracking and dedup records may be written.
    pub dedup: bool,
    /// Pools whose PG collections are created with data version tracking on (`Store::set_pool_dv`; their deep-scrub engines
    /// need it). Stored with `FEAT_DEDUP` only.
    pub(crate) dv_pools: Vec<u64>,
    /// UNREF index puts made visible by accepted submissions since mount: preparation and rejected submissions do
    /// not notify. The OSD's UNREF drain scans when this moves ([`super::Store::unref_added`]).
    pub(crate) unref_added: u64,
    /// Pending index puts made visible by accepted submissions since mount: the pending resolver scans when this moves
    /// ([`super::Store::pend_added`]).
    pub(crate) pend_added: u64,
    /// The store has `FEAT_SHARED_EXT` (adr 0021 am. 32; mkfs). Without it clones copy eagerly.
    pub shared_ext: bool,
    /// `ShardCfg::shared_clone` off, or the store lacks `FEAT_SHARED_EXT`: clones copy eagerly.
    pub(crate) share_off: bool,
    /// `ShardCfg::pf_retain`: runs that served a read whole stay in the data cache (`dc`, adr 0043 "Data cache").
    pub(crate) pf_retain: bool,
    pub(crate) cache_only: bool,
    /// Decompressed chunks of recent reads (adr 0059 am. 1).
    pub(crate) dcache: crate::compress::DecompCache,
    pub(crate) codec: crate::compress::SoftCodec,
    pub(crate) cbuf: Vec<u8>,
    pub(crate) pbuf: Vec<u8>,
    pub(crate) decbuf: Vec<u8>,
    /// The `L` index of this shard is known to be empty (one probe; cleared when a txn stages an `L` key): list and rmcoll skip it.
    pub(crate) long_none: bool,
    pub stats: ObjStats,
    pub(crate) scratch: super::stage::Scratch,
    /// Data prefetch table (client reads, ADR 0021 am. 9), keyed by first device block.
    pf: BTreeMap<u64, Pf<D::Buf>>,
    /// Time of the last `pump_at`.
    now: u64,
    /// Device-stall diagnostic ([`DevStall`]): check cadence and the command the last line named.
    stall_diag: DevStall,
    /// Blocks held by `pf` entries (leased ready runs excepted: `pf_leased`).
    pf_blocks: u64,
    /// Completed prefetch errors still awaiting a reader; avoids scanning healthy reads.
    pf_errors: usize,
    /// Ready runs a residency lease holds (adr 0043 am. 18): (entries, blocks). They wait for their op, not for capacity,
    /// so they never count against the admission caps (a held op never blocks the admission of another).
    pf_leased: (usize, u64),
    /// Generation of the next `pf` entry (a lease names the entry it holds, not a later one at the same block).
    pf_gen: u64,
    /// Residency leases of ops that wait for their loads (adr 0043 am. 18): what each one pins.
    leases: FxMap<u64, Lease>,
    /// Lease of the probe in progress (0 = none, [`super::Store::lease_use`]).
    pub(crate) lease: u64,
    /// The lease in progress is a client lease that pins past the budget ([`super::Store::lease_use_client`]).
    pub(crate) lease_first: bool,
    /// Pages pinned and blocks held by the client leases of this shard (adr 0756 step 6): a client lease that is not its
    /// engine's first pins or holds only while they stay within [`ShardStore::client_lease_budget`].
    client_leased: (usize, u64),
    /// The probe or run in progress was refused room under the client lease budget: its cause is the shard's lease token
    /// (`toks::tok_lease`), not the loads it submitted (it waits for room, not for them).
    lease_starved: bool,
    /// The lease refused prefetch admission in the probe or run in progress (0 = none, reset by
    /// [`ShardStore::cause_begin`]): a later sub-probe of the same request that fits keeps that lease's place
    /// (`PfWait::admitted` is set only while no sub-probe of the request is refused).
    pf_refused: u64,
    /// An op waits for room under the client lease budget: the next release of a client lease of the shard wakes it.
    lease_waiters: bool,
    /// Miss buffer of the leased probes, reused (`Shard::pin_log`).
    pub(crate) pin_scratch: Vec<u64>,
    /// Data cache (pinless, invalidated by frees): runs that served a read. Capacity [`ShardStore::dc_cap`]: the floor
    /// plus the unused tree page budget (adr 0633-data-cache-envelope), shared with `pf`; evicted first when an admission
    /// needs the room.
    pub(crate) dc: super::datacache::DataCache,
    /// Running total of the operator cache drops.
    pub(crate) dropped: CacheDropped,
    /// Operator cache drops run.
    pub(crate) drops: u64,
    /// The probe of the client read that runs next, when it found the whole range in `dc` (single use, see [`HotProbe`]).
    pub(crate) hot: Option<super::stage::HotProbe>,
    /// Prefetch admission queue: ops denied capacity, in first-denial order (`pf_admit`).
    pf_q: VecDeque<PfWait>,
    /// Read-admission counters of this shard (`pf_admit` / `pf_freed`; `perf dump`).
    pf_adm: PfAdm,
    /// An unleased probe refused admission; opening its lease schedules its leased probe.
    pf_unleased: bool,
    /// Commands still in flight per submission batch (`Pf::batch`): the batch wakes its ops once, when the last one completes.
    pf_batch: FxMap<u64, u32>,
    /// Reused event buffer of `pump_at`.
    evbuf: Vec<Event<D::Buf>>,
    /// Non-blocking mode ([`Store::warm`]): a tree miss returns `WouldBlock` instead of spinning (ADR 0021 am. 8).
    pub(crate) nonblock: bool,
    /// A blocking queue barrier (`Store::drain_queued`) holds the core: a parked txn takes the tree path instead of waiting
    /// for run room, since nothing else runs on the core while it waits.
    pub(crate) barrier: bool,
    /// Explicit media verification: bypass client prefetch and decompressed cache.
    pub(crate) media: bool,
    /// A page load finished since `Store::poll` last looked (parked ops may run).
    pub(crate) woke: bool,
    /// Specific wakes since `Store::poll` last looked: tree pages loaded, prefetch runs completed (adr 0043 am. 9).
    pub(crate) wtoks: crate::toks::Toks<32>,
    /// Prefetch runs the current probe waits on or submitted (see [`ShardStore::cause_begin`]).
    clog: std::cell::Cell<crate::toks::Toks<8>>,
    /// A refused run made progress since `Store::take_rm_progress` last looked (listing slice, data admission).
    pub(crate) rm_progress: bool,
    /// A refused read waits for a read credit another request of this core holds ([`ShardStore::omap_miss_wait`]).
    #[cfg(any(feature = "splinterdb", feature = "rocksdb"))]
    pub(crate) local_wait: bool,
    /// Listings of executor requests in progress (adr 0021 S8), at most one per (request, object, scan).
    pub(crate) memos: Vec<ScanMemo>,
    #[cfg(feature = "rocksdb")]
    pub(crate) rocks_memos: Vec<RocksScanMemo>,
    /// Key enumerations of the FIFO head's point range removals stopped by cold reads ([`RangeMemo`]), at most one per
    /// (staging session, operation).
    range_memos: Vec<RangeMemo>,
    #[cfg(feature = "splinterdb")]
    pub(crate) splinter_memos: Vec<SplinterScanMemo>,
    /// Sequence of listing slices: wake token of the next slice (`toks::tok_slice`).
    slice_seq: u64,
    /// Objects listed by the current run of an executor request (object listings slice on it, adr 0021 S8).
    pub(crate) pass_listed: usize,
    /// The current run of an executor request lists without CPU slice ([`crate::obj::Store::list_whole`]); every run
    /// starts sliced.
    pub(crate) list_whole: bool,
    /// Park barriers of listing requests `(session, last park seq when it first listed, touched)` (`Store::list`).
    list_barriers: Vec<((u64, u64), u64, u64)>,
    /// An op was refused a rolling slot (all `ROLLING_READS` sessions busy): the next release wakes the gate. Releases wake
    /// nobody else: a wake probes every parked op, O(runs) each, so one per finished read was quadratic in the readers.
    rolling_wait: bool,
    /// Device reads of the FIFO head's own sessions completed: progress of a parked head (`Store::resume_queue` stall
    /// clock).
    pub(crate) head_reads: u64,
    /// Tree pages loaded (`Event::Page`).
    pub(crate) pages_loaded: u64,
    /// Origin of the last `WouldBlock` this shard returned (diagnostics: `tell dump_pgs` store_diag of a parked FIFO head).
    pub(crate) wb_why: &'static str,
    /// The omap run admission (object, WAL op bytes) of the last `WouldBlock` when it came from run room
    /// ([`Shard::run_admit_blocks`]); `None` for every other origin.
    pub(crate) wb_run: Option<(OmapId, usize)>,
    /// Free-space defragmentation (adr 0021 am. 33): switch and sweep state.
    pub defrag: bool,
    pub(crate) df: super::defrag::Defrag<D::Buf>,
    /// Idle recompaction and extent census (adr 0533).
    pub(crate) rc: super::recompact::Rc,
}

/// Owned worker output across fair owner slices, never a live database iterator.
#[cfg(feature = "rocksdb")]
pub(crate) struct EnginePage {
    entries: crate::rocks_omap::PageEntries,
    next: usize,
    pub end: crate::rocks_omap::PageEnd,
    charge: usize,
}
#[cfg(feature = "rocksdb")]
impl EnginePage {
    pub fn new(entries: crate::rocks_omap::PageEntries, end: crate::rocks_omap::PageEnd) -> Self {
        let charge = entries
            .bytes()
            .saturating_add(128)
            .saturating_add(match &end {
                crate::rocks_omap::PageEnd::Next(k) => k.len().saturating_add(32),
                _ => 0,
            });
        Self {
            entries,
            next: 0,
            end,
            charge,
        }
    }
    pub fn peek(&self) -> Option<(&[u8], &[u8])> {
        self.entries.get(self.next)
    }
    pub fn last(&self) -> bool {
        self.next + 1 == self.entries.len()
    }
    pub fn advance(&mut self) {
        self.next += 1;
    }
}

#[cfg(all(test, feature = "rocksdb"))]
#[test]
fn engine_page_retains_full_backing_charge_through_consumption() {
    let entries = crate::rocks_omap::PageEntries::test_from_pairs(&[
        (b"one", &[1; 1024]),
        (b"two", &[2; 2048]),
    ]);
    let backing = entries.bytes();
    let mut page = EnginePage::new(
        entries,
        crate::rocks_omap::PageEnd::Next(Bytes::from_static(b"three")),
    );
    let expected = backing + 128 + 5 + 32;
    for (index, key) in [b"one", b"two"].into_iter().enumerate() {
        assert_eq!(page.peek().unwrap().0, key);
        assert_eq!(page.last(), index == 1);
        page.advance();
        assert_eq!(page.charge, expected);
    }
    assert!(page.peek().is_none());
    assert_eq!(page.charge, expected);
}

/// Identity of a point range removal's key enumeration inside a staging session: the removal of `[first, last)` of
/// object `id` that is operation `seq` of the transaction. The operation index is the same on every retry whatever
/// strategy earlier operations select, so a saved enumeration is only ever continued by the operation that started it.
pub(crate) struct RangeKey<'a> {
    pub session: (u64, u64),
    pub seq: u32,
    pub id: OmapId,
    pub first: &'a [u8],
    pub last: &'a [u8],
}

/// Progress of a point range removal's key enumeration (adr 0660 am. 2): the shard FIFO head stages without blocking,
/// a cold run chunk refuses the whole transaction, and its retry re-applies every operation. The keys found so far and
/// the resume position survive here, so the retry continues the enumeration instead of rescanning the range. Valid
/// only while the engine's newest omap op is unchanged (`generation`): flushes and merges move data without changing it, so a
/// key-position continuation stays exact across them. The memo also carries the point-path decision: a retry under the
/// same `threshold` reuses it instead of recomputing the resident upper bound on every attempt.
pub(crate) struct RangeMemo {
    pub session: (u64, u64),
    pub seq: u32,
    pub id: OmapId,
    pub first: Bytes,
    pub last: Bytes,
    pub generation: u64,
    /// `flashstore_omap_delete_range_threshold` the point path was selected under (also its key limit).
    pub threshold: u64,
    pub keys: Vec<Bytes>,
    pub key_bytes: u64,
    pub cur: Bytes,
    pub excl: bool,
}

/// What one executor request's omap listing (adr 0021 S8) admitted so far and where it continues: a refused (cold leaf)
/// or sliced pass keeps it, the next run of the request continues it instead of starting over. The request is identified
/// by its read session (`(conn, tid)`, [`ShardStore::read_session`]) and the scan's parameters. Dropped when the request
/// ends (session closed without `keep`), by any mutation of the object ([`ShardStore::memo_drop`]), or after
/// `PF_TTL_NS` untouched (request dropped while parked).
pub(crate) struct ScanMemo {
    pub session: (u64, u64),
    pub id: u64,
    /// The scan: first key, prefix, entry and byte budget, mode (stage `OmapScanMode`).
    pub from: Vec<u8>,
    pub prefix: Vec<u8>,
    pub max: usize,
    pub max_bytes: usize,
    pub mode: u8,
    /// Reserved bytes in front of the listing (`Stage::scan_omap_enc`).
    pub head: usize,
    pub cur: ScanCursor,
    /// Omap LSM engine listing (`cur` unused): the key it continues at ([`crate::olsm::read::ListPos`]).
    pub lsm: Option<crate::olsm::read::ListPos>,
    /// Admitted entries, encoded (`head` reserved bytes, then `le32 len, key [, le32 len, value]` per entry).
    pub enc: Vec<u8>,
    /// Entries in `enc`.
    pub n: usize,
    /// Admitted entries whose value is read at the end (fragment / data-block / slow-path forms): position in `enc`
    /// where the value goes (right after its key), key length.
    pub holes: Vec<(usize, u32)>,
    /// Values of `holes` read so far, in order.
    pub hole_vals: Vec<Vec<u8>>,
    pub bytes: usize,
    /// The key walk ended (`Some(next)`): only the values of `holes` are left to read.
    pub walked: Option<Option<Vec<u8>>>,
    pub touched: u64,
    /// The last pass ended on a cold leaf (not a slice): the shard's tree load count at which half of the read-ahead it
    /// had requested has loaded (`ShardStore::listing_ready`, adr 0818); 0 = none.
    pub ready_at: u64,
}
#[cfg(feature = "rocksdb")]
pub(crate) struct RocksScanMemo {
    pub scan: ScanMemo,
    /// Complete immutable listing reply with exact-length backing. Writable
    /// listing callers keep using `scan.enc`.
    pub reply: Option<Bytes>,
    pub engine_page: Option<EnginePage>,
    pub engine_cursor: Option<(Bytes, bool)>,
    pub engine_revision: u64,
}

#[cfg(feature = "splinterdb")]
pub(crate) struct SplinterScanMemo {
    pub scan: ScanMemo,
    pub engine_cursor: Option<(Bytes, bool)>,
    pub engine_revision: u64,
}
#[cfg(feature = "splinterdb")]
impl std::ops::Deref for SplinterScanMemo {
    type Target = ScanMemo;
    fn deref(&self) -> &ScanMemo {
        &self.scan
    }
}
#[cfg(feature = "splinterdb")]
impl std::ops::DerefMut for SplinterScanMemo {
    fn deref_mut(&mut self) -> &mut ScanMemo {
        &mut self.scan
    }
}
#[cfg(feature = "splinterdb")]
impl SplinterScanMemo {
    pub(crate) fn engine_charge(&self) -> usize {
        if self.engine_cursor.is_none() {
            return 0;
        }
        self.enc
            .capacity()
            .saturating_mul(4)
            .saturating_add(self.n.saturating_mul(128))
            .saturating_add(self.from.len() + self.prefix.len() + 256)
    }
}
#[cfg(feature = "rocksdb")]
impl std::ops::Deref for RocksScanMemo {
    type Target = ScanMemo;
    fn deref(&self) -> &ScanMemo {
        &self.scan
    }
}
#[cfg(feature = "rocksdb")]
impl std::ops::DerefMut for RocksScanMemo {
    fn deref_mut(&mut self) -> &mut ScanMemo {
        &mut self.scan
    }
}
#[cfg(feature = "rocksdb")]
impl RocksScanMemo {
    pub(crate) fn engine_charge(&self) -> usize {
        if self.engine_cursor.is_none() {
            return 0;
        }
        // Retained encoding, return clone/decoded output, and allocation growth.
        self.enc
            .capacity()
            .saturating_add(self.reply.as_ref().map_or(0, Bytes::len))
            .saturating_mul(4)
            .saturating_add(self.n.saturating_mul(128))
            .saturating_add(self.engine_page.as_ref().map_or(0, |p| p.charge))
            .saturating_add(self.from.len() + self.prefix.len() + 256)
            .saturating_add(
                self.walked
                    .as_ref()
                    .and_then(|k| k.as_ref())
                    .map_or(0, |k| k.capacity().saturating_mul(4)),
            )
    }
}

impl<D: BlockDev> std::fmt::Debug for ShardStore<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ShardStore#{}", self.idx)
    }
}

impl<D: BlockDev> ShardStore<D> {
    pub fn new(sh: Shard<D>, idx: u32) -> ShardStore<D> {
        let mut sh = sh;
        sh.enable_point_cache(&[T_COLL, T_NAME, T_LNAME, T_ONODE]);
        let g = sh.dev().geometry();
        let dev_bytes = g.capacity_bytes();
        ShardStore {
            idx,
            fault: None,
            colls: FxMap::default(),
            dev_bytes,
            tok: 0,
            acked: Vec::new(),
            reads: FxMap::default(),
            abandoned: Default::default(),
            rolling: Vec::new(),
            rolling_tokens: Default::default(),
            read_session: None,
            #[cfg(feature = "test-knobs")]
            nb_session_strict: false,
            outer: Default::default(),
            slot_waiters: VecDeque::new(),
            wake: false,
            released: 0,
            wlsn: FxMap::default(),
            wl_wait: false,
            wq: VecDeque::new(),
            max_xfer_blk: crate::dev::max_xfer_blks(&g) as usize,
            inline_max: 0,
            val_ext_min: 0,
            val_comp_min: 0,
            val_dict_samples: super::onode::DICT_SAMPLES,
            vc: super::onode::VcAdapt::default(),
            vc_absent: 0,
            vc_samples: vec![Vec::new(); super::onode::DICT_CLASSES],
            vc_trained: vec![None; super::onode::DICT_CLASSES],
            omap_lsm: false,
            omap_runs: false,
            run_min: 64,
            long_names: false,
            compression: false,
            comp_wanted: false,
            comp_off: false,
            shared_ext: false,
            share_off: false,
            pf_retain: false,
            cache_only: false,
            dcache: Default::default(),
            codec: Default::default(),
            cbuf: Vec::new(),
            pbuf: Vec::new(),
            decbuf: Vec::new(),
            long_none: false,
            stats: ObjStats::default(),
            scratch: Default::default(),
            evbuf: Vec::new(),
            pf: BTreeMap::new(),
            now: 0,
            stall_diag: DevStall::default(),
            pf_blocks: 0,
            pf_errors: 0,
            pf_leased: (0, 0),
            pf_gen: 0,
            leases: Default::default(),
            lease: 0,
            lease_first: false,
            client_leased: (0, 0),
            lease_starved: false,
            pf_refused: 0,
            lease_waiters: false,
            pin_scratch: Vec::new(),
            dc: Default::default(),
            dropped: CacheDropped::default(),
            drops: 0,
            hot: None,
            pf_q: VecDeque::new(),
            pf_adm: PfAdm::default(),
            pf_unleased: false,
            pf_batch: Default::default(),
            nonblock: false,
            barrier: false,
            media: false,
            woke: false,
            wtoks: Default::default(),
            clog: Default::default(),
            rm_progress: false,
            #[cfg(any(feature = "splinterdb", feature = "rocksdb"))]
            local_wait: false,
            memos: Vec::new(),
            #[cfg(feature = "rocksdb")]
            rocks_memos: Vec::new(),
            range_memos: Vec::new(),
            #[cfg(feature = "splinterdb")]
            splinter_memos: Vec::new(),
            slice_seq: 0,
            pass_listed: 0,
            list_whole: false,
            list_barriers: Vec::new(),
            rolling_wait: false,
            head_reads: 0,
            pages_loaded: 0,
            wb_why: "",
            wb_run: None,
            defrag: false,
            df: Default::default(),
            rc: Default::default(),
            dedup: false,
            dv_pools: Vec::new(),
            unref_added: 0,
            pend_added: 0,
            sh,
        }
    }

    /// The collection record in memory (`None`: this shard has no such collection, see [`CollRec`]).
    pub(crate) fn coll_rec(&self, cid: &denc::types::CollT) -> Option<&CollRec> {
        self.colls.get(cid)
    }

    /// The counters of `cid` from the in-memory record: `None` for a collection this shard does not have and for one
    /// whose record does not decode (both answer no counters, as the on-demand read of the record did).
    pub(crate) fn coll_rec_stats(&self, cid: &denc::types::CollT) -> Option<super::CollStats> {
        match self.colls.get(cid)? {
            CollRec::Info(i) => Some(super::CollStats {
                bits: i.bits,
                nobj: i.nobj.max(0) as u64,
                nbytes: i.nbytes.max(0) as u64,
                comp: i.comp.max(0) as u64,
                comp_orig: i.comp_orig.max(0) as u64,
                link_bytes: i.link_bytes.max(0) as u64,
                link_objs: i.link_objs.max(0) as u64,
            }),
            CollRec::Bad => None,
        }
    }

    /// Install the records a submitting txn staged ([`super::stage::Built::colls`], the same values its tree puts carry):
    /// the in-memory copy moves with the persisted record, so a read after the ack sees the value the tree holds.
    /// `None` drops the record of a removed collection.
    pub(crate) fn coll_recs_put(
        &mut self,
        recs: Vec<(denc::types::CollT, Option<super::onode::CollInfo>)>,
    ) {
        for (c, i) in recs {
            match i {
                Some(i) => {
                    self.colls.insert(c, CollRec::Info(i));
                }
                None => {
                    self.colls.remove(&c);
                }
            }
        }
    }

    /// Replace the records of the shard (mount, and the offline repair after it rewrote them).
    pub(crate) fn coll_recs_set(&mut self, recs: FxMap<denc::types::CollT, CollRec>) {
        self.colls = recs;
    }

    /// Install one collection's record as an accepted txn wrote it ([`CollRec::Bad`] for a value that does not decode).
    /// The repair path writes its correction records as raw tree puts, so it hands each one here right after the shard
    /// accepted it, independent of what the rest of the repair does.
    pub(crate) fn coll_rec_set(&mut self, cid: denc::types::CollT, rec: CollRec) {
        self.colls.insert(cid, rec);
    }

    /// One poll: reaps device completions and shard events (acks go to the ack list).
    /// Poll the shard; true when it reported an event.
    pub fn pump<C: Clock>(&mut self, clk: &mut C) -> Result<bool> {
        let now = clk.now();
        self.pump_at(now)
    }

    /// [`ShardStore::pump`] with the caller-supplied time (one clock read for all shards of a `Store::poll`).
    pub fn pump_at(&mut self, now: u64) -> Result<bool> {
        if let Some(e) = self.fault.take() {
            return Err(e);
        }
        self.now = now;
        let mut ev = std::mem::take(&mut self.evbuf);
        let reaped = self.sh.stats.io_completions;
        self.sh.poll(now, &mut ev);
        self.dev_stall(now);
        let events = !ev.is_empty();
        // every reaped device command frees a queue slot, also those that report no event (trims, WAL, checkpoint)
        let freed = self.sh.stats.io_completions != reaped;
        for e in ev.drain(..) {
            match e {
                // defrag moves (adr 0021 am. 33) are the store's own txns: never reported
                Event::Acked(t) if t & super::defrag::DF_ACK != 0 => {}
                Event::Acked(t) => self.acked.push(t),
                Event::Read { token, result } if token & PF_TOKEN != 0 => {
                    self.pf_done(token & !PF_TOKEN, result);
                }
                Event::Read { token, result } => {
                    if self.rolling_tokens.remove(&token).is_some() {
                        self.rolling_done(token, result);
                    } else if !self.abandoned.remove(&token) {
                        self.reads.insert(token, result);
                    }
                }
                Event::Wake => {
                    self.sh.state_mut().tree.dependencies.invalidate();
                    self.wake = true;
                    self.woke = true;
                }
                Event::Page(a) => {
                    self.pages_loaded += 1;
                    let tree = &mut self.sh.state_mut().tree;
                    if tree.dependencies.active() {
                        let failed = tree.is_bad(a);
                        tree.dependencies.page(a, failed, now);
                    }
                    self.wake = true;
                    self.wtoks.push(crate::toks::tok_page(self.idx as usize, a));
                }
                Event::PileRead => {
                    // pile point-read pages landed: the ops that missed one run again (adr 0815 am. 3)
                    self.wake = true;
                    self.wtoks.push(crate::toks::tok_pile(self.idx as usize));
                }
                Event::PileChunk(b) => {
                    // a pile request landed: the overlay scans waiting for it run again (adr 0815 am. 19)
                    self.wake = true;
                    self.wtoks
                        .push(crate::toks::tok_pile_req(self.idx as usize, b));
                }
                Event::Released { .. } => self.released += 1,
                Event::Failed(f) => return Err(f.into()),
            }
        }
        self.evbuf = ev;
        self.rolling_progress();
        let d = self.sh.durable_lsn();
        let mut durable_moved = false;
        while self.wq.front().is_some_and(|&(l, _)| l <= d) {
            durable_moved = true;
            let (l, id) = self.wq.pop_front().unwrap();
            if self.wlsn.get(&id) == Some(&l) {
                self.wlsn.remove(&id);
            }
        }
        if durable_moved && self.wl_wait {
            self.wl_wait = false;
            self.woke = true;
        }
        if events || freed {
            self.pf_freed(); // completions also free device queue slots
        }
        if self.sh.is_failed() {
            return Err(StoreError::Failed.into());
        }
        if self.sh.dev().is_dead() {
            return Err(ObjError::Eio("device dead".into()));
        }
        Ok(events)
    }

    /// One device-stall check ([`DEV_STALL_CHECK_NS`] cadence, [`DevStall`]): the shard's oldest command in flight,
    /// judged by the age the store itself saw pass (never by a stale device stamp alone), is reported at
    /// [`STALL_NS`] (`WARNING TIMEOUT device command ...`, once per command per period). Separately, it counts once
    /// as slow when its proven device age from submission reaches `flashstore_slow_io_ms` (adr 0785). Called from
    /// [`ShardStore::pump_at`], the path every shard poll takes. Diagnostics only: nothing fails, nothing is retried,
    /// nothing changes.
    fn dev_stall(&mut self, now: u64) {
        if !self.stall_diag.due(now) {
            return;
        }
        let Some(o) = self.sh.dev().oldest_in_flight() else {
            // nothing in flight: the command the last line named completed
            self.stall_diag.forget();
            return;
        };
        // a command still in flight at the slow threshold counts before it completes (one compare per check)
        let slow_ns = self.sh.slow_io_ns();
        if let Some((op, lba, age_ns)) = self.stall_diag.slow(o, now, slow_ns) {
            self.sh.stats.slow_io.note(op, lba, age_ns, now);
        }
        if let Some(line) = self.stall_diag.line(self.idx, o, now) {
            eprintln!("{line}");
        }
    }

    /// [`pump`](Self::pump) inside a bounded wait: a device completion, a submit or a shard event is progress for
    /// `stall`. A stretch without any is reported (`WARNING TIMEOUT`, see [`Stall`], naming the wait, this shard's state
    /// and the core's other shards); it fails the wait only with device IO in flight (nothing completed or submitted
    /// for the whole stretch while IO was outstanding: a device stall). With nothing in flight the shard waits for
    /// memory (DMA budget refusals, adr 0175 am. 4: the IO that frees it runs on other cores) or for another core:
    /// pressure throttles, it never fails the op, so the wait goes on and the next stretch starts.
    fn pump_bounded<C: CoreClock>(
        &mut self,
        clk: &mut C,
        stall: &mut Stall,
        what: Wait,
    ) -> Result<()> {
        let ios = self.sh.stats.io_completions;
        let busy = self.in_flight();
        // without a completion, more IO in flight than before means a submit
        if self.pump(clk)? || self.sh.stats.io_completions != ios || self.in_flight() > busy {
            stall.progress();
        } else if stall.expired(format_args!(
            "{}, shard {}: {}; {}",
            what.name(),
            self.idx,
            self.sh.wait_state(),
            clk.others()
        )) {
            if self.in_flight() > 0 {
                return Err(ObjError::Invalid("wait timed out".into()));
            }
            stall.progress();
        }
        Ok(())
    }

    /// Device commands of this shard in flight.
    fn in_flight(&mut self) -> usize {
        self.sh.dev().in_flight()
    }

    /// One idle round of a blocking wait: this thread's parked DMA buffers go back when another core ran short (the
    /// sweep the core's loop would run), then the clock drives the core's other shards and sleeps until a deadline.
    pub fn idle<C: CoreClock>(&mut self, clk: &mut C) {
        self.sh.release_pooled();
        let h = self.sh.dev().next_deadline();
        clk.idle(h);
    }

    /// One round of this shard's IO while its core blocks in a wait on another shard ([`CoreClk`]): completions, the
    /// data backlog under the device window, group commit and doorbell (`pump_at`); true on an event. An error stays
    /// on the shard for its next pump (the core's next poll fails its queued txns).
    fn drive(&mut self, now: u64) -> bool {
        if self.fault.is_some() {
            return false;
        }
        self.pump_at(now).unwrap_or_else(|e| {
            self.fault = Some(e);
            false
        })
    }

    /// The store sweep of one shard (every `SWEEP_NS`, between operations): tree page budget exchange (adr 0062 am.
    /// 3), idle prefetch expiry, the run cache's share (adr 0633 am. 5), parked DMA buffers (adr 0175 am. 4).
    pub(crate) fn sweep(&mut self, now: u64) {
        self.sh.page_exchange(now);
        self.pf_expire(now);
        self.sh.olsm_fit_cache();
        self.sh.release_pooled();
    }

    /// One round of a synchronous read's wait for a device queue slot or in-flight IO memory (adr 0175 am. 4), holding
    /// no memory of its own read: polls completions (IO in flight returns its buffers) and expires idle prefetch runs of
    /// this shard, while every other core's store sweep gives back parked memory. Memory held without IO in flight stays
    /// within the read gate, so a refused request has IO in flight ahead of it; on the SPDK tier every shard has a core
    /// of its own (`croit-flashstore-osd` refuses to start otherwise), so that IO completes while this core waits. A stretch of
    /// `stall` without progress is reported (`WARNING TIMEOUT`, once per stretch) and the wait goes on: pressure never
    /// fails the read.
    fn short_wait<C: CoreClock>(&mut self, clk: &mut C, stall: &mut Stall) -> Result<()> {
        let _note = note_wait(Wait::ReadSlot);
        let ios = self.sh.stats.io_completions;
        // no progress for a stretch: reported, and the next stretch starts
        if self.pump(clk)?
            || self.sh.stats.io_completions != ios
            || stall.expired(format_args!(
                "{}, shard {}: {}; {}",
                Wait::ReadSlot.name(),
                self.idx,
                self.sh.wait_state(),
                clk.others()
            ))
        {
            stall.progress();
        }
        self.pf_expire(clk.now());
        self.idle(clk);
        Ok(())
    }

    /// Pump until `f` holds; bounded by [`Stall`]. `what` names the wait (stall report, liveness slot); every idle
    /// round drives the core's other shards ([`CoreClk`]).
    pub fn wait<C: CoreClock>(
        &mut self,
        clk: &mut C,
        what: Wait,
        mut f: impl FnMut(&mut Self) -> bool,
    ) -> Result<()> {
        let _note = note_wait(what);
        let mut stall = Stall::new("store wait");
        loop {
            if f(self) {
                return Ok(());
            }
            self.pump_bounded(clk, &mut stall, what)?;
            if f(self) {
                return Ok(());
            }
            self.idle(clk);
        }
    }

    /// Force a checkpoint covering everything submitted so far and wait for it.
    pub fn checkpoint<C: CoreClock>(&mut self, clk: &mut C) -> Result<()> {
        if self.sh.read_only() {
            return Err(StoreError::Invalid("read-only mount: checkpoint refused").into());
        }
        #[cfg(feature = "splinterdb")]
        if self.sh.splinter_selected() {
            self.sh.request_omap_flush();
            self.wait(clk, Wait::OmapFlush, |s| s.sh.splinter_drained())?;
            // Publication submission clears the overlay; make that native record durable
            // before declaring the explicit checkpoint/drain complete.
            let target = self.sh.next_lsn() - 1;
            self.wait(clk, Wait::Durable, |s| s.sh.durable_lsn() >= target)?;
        }
        let target = self.sh.next_lsn() - 1;
        // background merges (adr 0021 am. 33) need a checkpoint even with nothing logged: wait for one that starts now
        let bg = self.sh.bg_dirty();
        if self.sh.ckpt_lsn() >= target && !bg {
            return Ok(());
        }
        let n = self.sh.stats.checkpoints + u64::from(self.sh.ckpt_active());
        self.sh.request_checkpoint();
        self.wait(clk, Wait::Checkpoint, |s| {
            s.sh.ckpt_lsn() >= target && (!bg || s.sh.stats.checkpoints > n)
        })
    }

    /// One round of a blocking caller's backpressure wait (allocation or submit retry after `Busy`/`WalFull`): the
    /// next shard event round. `stall` fails a device stall only with IO outstanding.
    /// A quiescent admission retry needs its own progress bound (as in omap upgrade).
    pub(crate) fn backpressure_round<C: CoreClock>(
        &mut self,
        clk: &mut C,
        stall: &mut Stall,
    ) -> Result<()> {
        if self.nonblock {
            self.wb_why = "backpressure";
            return Err(ObjError::WouldBlock);
        }
        // a blocking caller (mount, replay, an offline tool) at the allocation gate with the pool open: nobody pumps the
        // pool request here, and the store's queued form (which parks and is retried after the grant) is not in play
        // either (adr 0756 step 11): the shard has no space now
        if self.sh.lend.want {
            return Err(ObjError::NoSpace);
        }
        let _note = note_wait(Wait::Backpressure);
        self.pump_bounded(clk, stall, Wait::Backpressure)?;
        self.idle(clk);
        Ok(())
    }

    pub fn miss_wait<C: CoreClock>(&mut self, clk: &mut C) -> Result<()> {
        if self.nonblock {
            self.wb_why = TREE_MISS;
            return Err(ObjError::WouldBlock);
        }
        self.wake = false;
        #[cfg(feature = "lab")]
        let t0 = std::time::Instant::now();
        let r = self.wait(clk, Wait::PageMiss, |s| s.wake);
        #[cfg(feature = "lab")]
        crate::dbg::miss_wait_done(t0);
        r
    }

    /// The refusal of a read that waits for a credit another request of this core holds: a local wait, an unnamed
    /// wake (the release), no page token and no scan progress.
    #[cfg(any(feature = "splinterdb", feature = "rocksdb"))]
    fn local_credit_wait(&mut self) -> ObjError {
        self.local_wait = true;
        let mut cause = self.clog.get();
        cause.set_overflow(); // Local release is an unnamed wake, not a page token.
        self.clog.set(cause);
        self.wb_why = "foreign read credit";
        ObjError::WouldBlock
    }

    /// Foreign read credit is released by another request on this same core.
    /// Never pump/block waiting for it, even if the executor selected IO fallback.
    /// Other engines and genuine independent IO misses retain miss_wait policy.
    pub(crate) fn omap_miss_wait<C: CoreClock>(&mut self, clk: &mut C) -> Result<()> {
        #[cfg(feature = "splinterdb")]
        if self.sh.splinter_credit_blocked() {
            return Err(self.local_credit_wait());
        }
        #[cfg(feature = "rocksdb")]
        if self.sh.rocks_credit_blocked() {
            return Err(self.local_credit_wait());
        }
        #[cfg(feature = "splinterdb")]
        if self.sh.splinter_independent_reads() {
            // A cold FIFO visibility barrier cannot run an executor owner. Only
            // foreign worker reads are synchronous here; native allocation and
            // page admission keep their existing nonblocking preparation policy.
            self.wake = false;
            return self.wait(clk, Wait::PageMiss, |s| s.wake);
        }
        if self.nonblock {
            // The label names what the refused read waits on: the LSM engine's run cache (`run miss`), or another
            // engine's (RocksDB, SplinterDB) demand read in flight, a tree miss - a parked head's stall clock and
            // page-DMA gate treat the two alike.
            self.wb_why = RUN_MISS;
            #[cfg(feature = "rocksdb")]
            if self.sh.rocks_selected() {
                self.wb_why = TREE_MISS;
            }
            #[cfg(feature = "splinterdb")]
            if self.sh.splinter_selected() {
                self.wb_why = TREE_MISS;
            }
            return Err(ObjError::WouldBlock);
        }
        self.miss_wait(clk)
    }

    pub fn tget<C: CoreClock>(
        &mut self,
        clk: &mut C,
        key: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<bool> {
        loop {
            match self.sh.get(key, out) {
                Err(StoreError::Miss) => {
                    out.clear();
                    crate::dbg::miss_tag(key.first().copied().unwrap_or(2));
                    self.miss_wait(clk)?;
                }
                r => return r.map_err(Into::into),
            }
        }
    }

    /// Scan step with the engine's budget; retries misses. Returns whether the range is exhausted.
    pub fn tscan<C: CoreClock>(
        &mut self,
        clk: &mut C,
        cur: &mut ScanCursor,
        max_entries: usize,
        f: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool> {
        // the budget is per call, not per retry: entries emitted before a miss stay emitted (the cursor moved past
        // them), so a retry may only emit what is left. Before this a cold scan restarted its budget after every
        // missing leaf and walked the whole rest of the range (O(keys) page loads and memory for a 1024-entry page).
        let mut emitted = 0usize;
        loop {
            let left = max_entries.saturating_sub(emitted);
            if left == 0 {
                return Ok(false);
            }
            let r = self.sh.scan(cur, left, usize::MAX, &mut |k, v| {
                emitted += 1;
                f(k, v)
            });
            match r {
                Err(StoreError::Miss) => self.miss_wait(clk)?,
                Ok(ScanStatus::Done) => return Ok(true),
                Ok(ScanStatus::More) => return Ok(false),
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Load the tree pages of `[a, b)` (parallel reads); the later point lookups then hit the cache.
    pub fn tprefetch<C: CoreClock>(&mut self, clk: &mut C, a: &[u8], b: &[u8]) -> Result<()> {
        loop {
            match self.sh.prefetch_counted(a, b) {
                (Err(StoreError::Miss), asked) => self.prefetch_wait(clk, asked)?,
                (r, _) => return r.map_err(Into::into),
            }
        }
    }

    /// The wait of [`Self::tprefetch`] after a walk that asked for `asked` page reads: until half as many pages have
    /// loaded (or no page read is pending), not just the next one. Every wake walks the whole range again, so a wait
    /// per completed read made a cold range cost its pages once per read; halving keeps it to a few walks per level.
    fn prefetch_wait<C: CoreClock>(&mut self, clk: &mut C, asked: usize) -> Result<()> {
        if self.nonblock || asked < 2 {
            return self.miss_wait(clk);
        }
        let target = self.sh.tree_stats().loads + (asked / 2) as u64;
        self.wake = false;
        self.wait(clk, Wait::PageMiss, |s| {
            s.wake && (s.sh.tree_stats().loads >= target || !s.sh.loads_pending())
        })
    }

    /// Whether the current request uses the soft listing slice (adr 0021 S8).
    /// `list_whole` exempts this soft slice; native LSM walks independently enforce their hard visit quantum.
    pub(crate) fn list_sliced(&self) -> bool {
        self.memo_session().is_some() && !self.list_whole
    }

    /// The executor request a listing pass belongs to: only non-blocking runs of a request can continue a listing
    /// later (a blocking run finishes it in one go).
    pub(crate) fn memo_session(&self) -> Option<(u64, u64)> {
        if self.nonblock {
            self.read_session
        } else {
            None
        }
    }

    /// The memo of this request's scan of `id` that `same` accepts (the scan's parameters; taken out, `memo_put` returns
    /// it).
    pub(crate) fn memo_take(
        &mut self,
        session: (u64, u64),
        id: u64,
        same: impl Fn(&ScanMemo) -> bool,
    ) -> Option<ScanMemo> {
        let i = self
            .memos
            .iter()
            .position(|m| m.session == session && m.id == id && same(m))?;
        self.stats.scan_resumes += 1;
        Some(self.memos.swap_remove(i))
    }

    pub(crate) fn memo_put(&mut self, mut m: ScanMemo) {
        m.touched = self.now;
        self.memos.push(m);
    }

    /// May the listing of request `session` parked on a cold leaf run again (adr 0818)? Not before half of the read-ahead
    /// its pass had requested has loaded, unless no tree read that can wake it is left (an evicted or dropped want).
    /// The shard's load count includes other requests' loads: the check can only end the wait early. A listing that
    /// ended in a slice, or has no memo here, is ready.
    pub(crate) fn listing_ready(&mut self, session: (u64, u64)) -> bool {
        if self.memos.is_empty() {
            return true;
        }
        let loads = self.sh.tree_stats().loads;
        let held = self
            .memos
            .iter()
            .any(|m| m.session == session && m.ready_at > loads)
            && self.sh.wake_loads_pending();
        self.stats.scan_wake_holds += u64::from(held);
        !held
    }

    #[cfg(feature = "rocksdb")]
    pub(crate) fn rocks_memo_take(
        &mut self,
        session: (u64, u64),
        id: u64,
        same: impl Fn(&RocksScanMemo) -> bool,
    ) -> Option<RocksScanMemo> {
        let i = self
            .rocks_memos
            .iter()
            .position(|m| m.session == session && m.id == id && same(m))?;
        self.stats.scan_resumes += 1;
        Some(self.rocks_memos.swap_remove(i))
    }

    #[cfg(feature = "rocksdb")]
    pub(crate) fn rocks_memo_put(&mut self, mut m: RocksScanMemo) {
        m.touched = self.now;
        self.rocks_memos.push(m);
    }

    #[cfg(feature = "splinterdb")]
    pub(crate) fn splinter_memo_take(
        &mut self,
        session: (u64, u64),
        id: u64,
        same: impl Fn(&SplinterScanMemo) -> bool,
    ) -> Option<SplinterScanMemo> {
        let i = self
            .splinter_memos
            .iter()
            .position(|m| m.session == session && m.id == id && same(m))?;
        self.stats.scan_resumes += 1;
        Some(self.splinter_memos.swap_remove(i))
    }
    #[cfg(feature = "splinterdb")]
    pub(crate) fn splinter_memo_put(&mut self, mut m: SplinterScanMemo) {
        m.touched = self.now;
        self.splinter_memos.push(m);
    }

    /// The park barrier of listing request `session`: `now` (the shard's last park sequence) at its first listing.
    pub(crate) fn list_barrier(&mut self, session: (u64, u64), now: u64) -> u64 {
        let t = self.now;
        match self.list_barriers.iter_mut().find(|b| b.0 == session) {
            Some(b) => {
                b.2 = t;
                b.1
            }
            None => {
                self.list_barriers.push((session, now, t));
                now
            }
        }
    }

    /// The saved enumeration of operation `key.seq` of this staging session, if it is that removal's and still
    /// describes the engine (`generation`: `Shard::olsm_generation`). Enumerations of other operations of the session
    /// stay for their own turn; those of other sessions are discarded (only the shard FIFO head stages, and a session's
    /// enumerations are released when its staging ends, [`ShardStore::range_memo_release`]).
    pub(crate) fn range_memo_take(
        &mut self,
        key: RangeKey<'_>,
        generation: u64,
    ) -> Option<RangeMemo> {
        self.range_memos.retain(|m| m.session == key.session);
        let i = self.range_memos.iter().position(|m| m.seq == key.seq)?;
        let m = self.range_memos.swap_remove(i);
        let same = m.id == key.id
            && m.first[..] == *key.first
            && m.last[..] == *key.last
            && m.generation == generation;
        if same {
            self.stats.scan_resumes += 1;
        }
        same.then_some(m)
    }

    /// Keep a point range removal's enumeration for the retry of its transaction after a cold read refused it.
    pub(crate) fn range_memo_put(&mut self, m: RangeMemo) {
        self.range_memos
            .retain(|o| o.session != m.session || o.seq != m.seq);
        self.range_memos.push(m);
    }

    /// The staging of `session` ended (prepared, failed or abandoned): its saved enumerations describe no future retry.
    pub(crate) fn range_memo_release(&mut self, session: (u64, u64)) {
        if !self.range_memos.is_empty() {
            self.range_memos.retain(|m| m.session != session);
        }
    }

    /// A mutation of object `id` is being staged: its listings in progress no longer describe it (they start over).
    #[inline]
    pub(crate) fn memo_drop(&mut self, id: u64) {
        #[cfg(feature = "splinterdb")]
        if self.sh.splinter_selected() {
            self.splinter_memos.retain(|m| m.id != id);
            return;
        }
        #[cfg(feature = "rocksdb")]
        if self.sh.rocks_selected() {
            self.rocks_memos.retain(|m| m.id != id);
            return;
        }
        if !self.memos.is_empty() {
            self.memos.retain(|m| m.id != id);
        }
    }

    #[cfg(feature = "rocksdb")]
    pub(crate) fn memo_drop_planning(&mut self, id: u64) {
        if !self.sh.rocks_selected() {
            self.memo_drop(id);
            return;
        }
        let session = self.read_session;
        self.rocks_memos
            .retain(|m| m.id != id || Some(m.session) == session);
    }

    /// End a listing pass early (CPU slice, adr 0021 S8): the request is refused and named for the wake that the next poll
    /// delivers, so it continues after the other ops of the core had their turn. The caller reports the progress it made
    /// (a slice that ended with nothing kept would otherwise look like progress forever).
    pub(crate) fn scan_slice(&mut self) {
        self.slice_seq += 1;
        let t = crate::toks::tok_slice(self.idx as usize, self.slice_seq);
        let mut c = self.clog.get();
        c.push(t);
        self.clog.set(c);
        self.wtoks.push(t);
        self.stats.scan_slices += 1;
    }

    /// Wait until the data of onode `id` is durable (reads must not race the data write of an unacked txn).
    pub fn wait_durable<C: CoreClock>(&mut self, clk: &mut C, id: u64) -> Result<()> {
        if let Some(&l) = self.wlsn.get(&id)
            && l > self.sh.durable_lsn()
        {
            self.stats.durable_waits += 1;
            if self.nonblock {
                self.wl_wait = true;
                self.wb_why = "data durable";
                return Err(ObjError::WouldBlock);
            }
            self.wait(clk, Wait::DataDurable, |s| s.sh.durable_lsn() >= l)?;
        }
        Ok(())
    }

    pub fn note_write(&mut self, id: u64, lsn: u64) {
        self.wlsn.insert(id, lsn);
        self.wq.push_back((lsn, id));
    }

    /// Read `(pba, nblk)` from the device (split at the transfer limit). No crc check. Deep check and repair only:
    /// verify media, never a client prefetch/result cache.
    pub fn read_run<C: CoreClock>(&mut self, clk: &mut C, pba: u64, n: u32) -> Result<Vec<u8>> {
        let len = n as usize * BLK;
        let mut flat: Vec<u8> = Vec::with_capacity(len);
        self.read_runs_into(
            clk,
            &[(pba, n, 0)],
            &mut flat.spare_capacity_mut()[..len],
            true,
        )?;
        // SAFETY: the run covers every block of `flat` and the read returned Ok.
        unsafe { flat.set_len(len) };
        Ok(flat)
    }

    /// Read `(pba, nblk, dst_blk)` runs from the device straight into `out` (run data lands at block `dst_blk` of
    /// `out`; concurrent, split at the transfer limit). One pass per block: DMA buffer -> `out` fused with the block
    /// crc (`codec::blk_crc` of the engine block address). Returns the crcs of all blocks in run order. No crc check.
    /// `media` bypasses prefetch and retained request results (scrub/deep check must verify device bytes).
    pub fn read_runs_into<C: CoreClock>(
        &mut self,
        clk: &mut C,
        runs: &[(u64, u32, usize)],
        out: &mut [MaybeUninit<u8>],
        media: bool,
    ) -> Result<crate::state::Crcs> {
        self.read_runs_inner(clk, runs, Out::Flat(out), media, false)
    }

    /// [`ShardStore::read_runs_into`] without the payload copy (client reads): device buffers become immutable
    /// `Bytes`; partial prefetch coverage retains exact slices of the same backing. Block crcs are computed in place
    /// or reused from the exact physical range. `segs` gets the pieces in completion order (sort by `dst`), together
    /// covering every run block once.
    /// Returns the block crcs in run order. No crc check.
    ///
    /// `media`: bypass the data cache and prefetch table. Set for the RDMA placement read, whose pieces are handed to
    /// the transport for an RMA WRITE: only device buffers come from the registered buffer arena, a piece served from
    /// the cache region or a retained request result would be outside it and the transport would have to refuse the
    /// placement (spec rdma-placement-runtime.md). Ordinary reads pass false and keep cache and prefetch.
    pub fn read_runs_shared<C: CoreClock>(
        &mut self,
        clk: &mut C,
        runs: &[(u64, u32, usize)],
        segs: &mut Vec<Seg>,
        media: bool,
    ) -> Result<crate::state::Crcs> {
        self.read_runs_inner(clk, runs, Out::Shared(segs), media, false)
    }

    /// Retain completed physical results until the whole compressed read has finished.
    pub(crate) fn read_runs_kept<C: CoreClock>(
        &mut self,
        clk: &mut C,
        runs: &[(u64, u32, usize)],
        out: &mut [MaybeUninit<u8>],
        media: bool,
    ) -> Result<crate::state::Crcs> {
        self.read_runs_inner(clk, runs, Out::Flat(out), media, true)
    }

    fn read_runs_inner<C: CoreClock>(
        &mut self,
        clk: &mut C,
        runs: &[(u64, u32, usize)],
        mut out: Out<'_>,
        media: bool,
        keep: bool,
    ) -> Result<crate::state::Crcs> {
        if self.cache_only {
            let mut crcs = vec![0; runs.iter().map(|r| r.1 as usize).sum()];
            let mut at = 0;
            for &(pba, n, dst) in runs {
                let mut off = 0;
                while off < n {
                    let pba = pba + u64::from(off);
                    let c = self.dc.prefix(pba, n - off).ok_or(ObjError::NoEnt)?;
                    let (data, known) = self.dc.peek(pba, c).ok_or(ObjError::NoEnt)?;
                    out.sink(dst + off as usize, c as usize, at).whole(
                        data,
                        pba,
                        Some(known),
                        &mut crcs[at..at + c as usize],
                    );
                    at += c as usize;
                    off += c;
                }
            }
            return Ok(crcs.into());
        }
        let media = media || self.media;
        // Prefetch is the first device read of this operation, not a speculative
        // error that may be hidden by issuing the same command again. Check
        // overlaps too: a later read may request a larger range than its probe.
        if self.pf_errors > 0 {
            for &(pba, n, _) in runs {
                let end = pba + u64::from(n);
                let failed = self
                    .pf
                    .range_mut(..end)
                    .rev()
                    .take_while(|(k, e)| **k + u64::from(e.n) > pba)
                    .find_map(|(&k, e)| {
                        e.failed.map(|error| {
                            let held = e.holders > 0;
                            e.served |= held;
                            (k, error, held)
                        })
                    });
                if let Some((k, error, held)) = failed {
                    if !held {
                        self.pf_drop(k);
                    }
                    return Err(ObjError::Eio(format!(
                        "device prefetch read at block {k}: {error:?}"
                    )));
                }
            }
        }
        let shape = Shape::of(&out);
        if self.nonblock {
            if media {
                return self.rolling_read(runs, out, true, keep);
            }
            let retained = self
                .rolling
                .iter()
                .any(|r| r.session == self.read_session && r.runs == runs && r.shape == shape);
            let (mut prefetched, mut inflight) = (true, false);
            for &(pba, n, _) in runs {
                for off in (0..n as usize).step_by(self.max_xfer_blk) {
                    let (pba, c) = (pba + off as u64, (n as usize - off).min(self.max_xfer_blk));
                    if self.dc.covers(pba, c as u32) {
                        continue;
                    }
                    match self
                        .pf
                        .range(..=pba)
                        .next_back()
                        .filter(|(k, e)| *k + e.n as u64 >= pba + c as u64)
                    {
                        Some((_, e)) if e.buf.is_some() => {}
                        // a prefetch of this range is in flight (this op's own, woken by a part of its causes, or
                        // another op's): wait for it, a rolling read would read the same blocks a second time
                        Some((_, e)) if e.failed.is_none() => {
                            inflight = true;
                            self.cause_pf(e.batch);
                        }
                        _ => prefetched = false,
                    }
                }
            }
            if !retained && inflight {
                self.rm_progress = true; // completion-driven data wait, not a failed metadata scan attempt
                self.wb_why = "prefetch in flight";
                return Err(ObjError::WouldBlock);
            }
            if retained || !prefetched {
                return self.rolling_read(runs, out, false, keep);
            }
        }
        struct Job {
            run: usize,
            off: usize,
            pba: u64,
            n: u32,
            tok: u64,
        }
        // one- and two-run reads (a 4K read is one run, one job) stay on the stack: no descriptor or result vector in
        // the heap for them
        let mut jobs: smallvec::SmallVec<[Job; 2]> = smallvec::SmallVec::new();
        let mut base: smallvec::SmallVec<[usize; 2]> =
            smallvec::SmallVec::with_capacity(runs.len());
        let mut nb = 0usize;
        for (i, &(pba, n, _)) in runs.iter().enumerate() {
            base.push(nb);
            nb += n as usize;
            let mut off = 0usize;
            while off < n as usize {
                let c = (n as usize - off).min(self.max_xfer_blk);
                self.tok += 1;
                jobs.push(Job {
                    run: i,
                    off,
                    pba: pba + off as u64,
                    n: c as u32,
                    tok: self.tok & (PF_TOKEN - 1),
                });
                off += c;
            }
        }
        let mut crcs = crate::state::Crcs::from_elem(0, nb);
        // runs in the data cache or read ahead by a client op's `warm_data`: no device wait
        if !media && (!self.pf.is_empty() || self.dc.len() > 0) {
            jobs.retain(|j| {
                let d0 = runs[j.run].2 + j.off;
                let c0 = base[j.run] + j.off;
                let n = j.n as usize;
                !self.serve_ready(j.pba, j.n, out.sink(d0, n, c0), &mut crcs[c0..c0 + n])
            });
        }
        if !jobs.is_empty() {
            use std::sync::atomic::Ordering::Relaxed;
            let blocks: u64 = jobs.iter().map(|j| u64::from(j.n)).sum();
            crate::dbg::SYNC_CALLS.fetch_add(1, Relaxed);
            crate::dbg::SYNC_BLOCKS.fetch_add(blocks, Relaxed);
            self.stats.sync_calls += 1;
            self.stats.sync_blocks += blocks;
        }
        // clock only for a synchronous read (diagnostics): a read served from the prefetch table (the common case) reads
        // none (adr 0043: one clock read per loop iteration)
        let sync_t0 = (!jobs.is_empty()).then(std::time::Instant::now);
        let mut next = 0;
        while next < jobs.len() {
            // every submitted job's completion is consumed, also after an error (it holds a device buffer): the first
            // error is returned once the batch is drained
            let mut err: Option<ObjError> = None;
            let mut sent = 0;
            'submit: for j in &jobs[next..jobs.len().min(next + 16)] {
                // a job's buffer is in-flight IO memory (adr 0175 am. 4). `Busy`: a full device queue or no buffer within
                // the DMA budget now. With jobs of the batch in flight, the batch ends here: they are waited for and
                // consumed (their buffers return), the rest follows in the next batch. With none, the core waits holding
                // nothing of this read but data already sunk (shared within the read gate, or copied)
                let mut stall = Stall::new("sync read submit");
                loop {
                    match self.sh.submit_io_read(j.pba, j.n, j.tok) {
                        Ok(()) => break,
                        Err(StoreError::Busy) if sent > 0 => break 'submit,
                        Err(StoreError::Busy) => {
                            if let Err(e) = self.short_wait(clk, &mut stall) {
                                err = Some(e);
                                break 'submit;
                            }
                        }
                        Err(e) => {
                            err = Some(e.into());
                            break 'submit;
                        }
                    }
                }
                sent += 1;
                self.stats.read_ios += 1;
                self.stats.read_blocks += j.n as u64;
            }
            let batch = &jobs[next..next + sent];
            next += sent;
            let mut toks = [0u64; 16];
            for (t, j) in toks.iter_mut().zip(batch) {
                *t = j.tok;
            }
            let toks = &toks[..batch.len()];
            if let Err(e) = self.wait(clk, Wait::ReadData, |s| {
                toks.iter().all(|t| s.reads.contains_key(t))
            }) {
                err.get_or_insert(e);
            }
            for j in batch {
                match self.reads.remove(&j.tok) {
                    Some(Ok(b)) if err.is_none() => {
                        let (d0, c0, n) =
                            (runs[j.run].2 + j.off, base[j.run] + j.off, j.n as usize);
                        out.sink(d0, n, c0).buf(b, j.pba, &mut crcs[c0..c0 + n]);
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        err.get_or_insert_with(|| {
                            ObjError::Eio(format!("device read at block {}: {e:?}", j.pba))
                        });
                    }
                    // the wait gave up: the completion is dropped when it arrives
                    None => {
                        self.abandoned.insert(j.tok);
                    }
                }
            }
            if let Some(e) = err {
                self.sync_time(sync_t0);
                return Err(e);
            }
        }
        self.sync_time(sync_t0);
        Ok(crcs)
    }

    /// The time of a synchronous read (`None`: it read nothing from the device), failed ones too, into `sync_ns`.
    fn sync_time(&mut self, t0: Option<std::time::Instant>) {
        if let Some(t0) = t0 {
            let ns = t0.elapsed().as_nanos() as u64;
            crate::dbg::SYNC_NS.fetch_add(ns, std::sync::atomic::Ordering::Relaxed);
            self.stats.sync_ns += ns;
        }
    }
}

// ------------------------------------------------------------------ data prefetch (ADR 0043)

/// Ready prefetched runs older than this are dropped (their reader pin delays block reuse).
const PF_TTL_NS: u64 = 200_000_000;
/// Device queue slots a prefetch admission leaves free for synchronous reads and writes (of queue depth `depth`).
fn pf_q_keep(depth: usize) -> usize {
    (depth / 16).max(8)
}
/// Cap on prefetch entries per shard; beyond it reads stay synchronous.
const PF_MAX: usize = 1024;
/// Cap on prefetched blocks per shard (reads in flight or waiting for their op); beyond it reads stay synchronous.
const PF_MAX_BLOCKS: u64 = 8192;

/// At most four request sessions with rolling reads per shard (plus the FIFO head's own, [`fifo_session`]), and 32 MiB
/// of rolling DMA in total. Result storage is proportional to the admitted read ranges (already required by the read
/// API), never to device depth.
const ROLLING_READS: usize = 4;
const ROLLING_BLOCKS: usize = 8192;

/// Read-session namespaces of the store's own readers (`(namespace, id)`); executor requests use `(conn, tid)` and
/// `u64::MAX - 1` is the executor's internal copy connection. FIFO head preparation, keyed by its token.
pub(crate) const STAGE_SESSION: u64 = u64::MAX;
/// FIFO head translation ([`crate::obj::QueueBuilder`]), keyed by its token.
pub(crate) const BUILD_SESSION: u64 = u64::MAX - 2;
/// Idle recompaction (adr 0533), keyed by the shard.
pub(crate) const RC_SESSION: u64 = u64::MAX - 3;
/// Scrub media reads (`Store::read_media_async`), keyed by the scrub session.
pub(crate) const MEDIA_SESSION: u64 = u64::MAX - 4;
/// Listings of a PG's primary passes that wait for store loads (`Store::lease_session`, adr 0756), keyed by the pass's
/// residency lease.
pub(crate) const LEASE_SESSION: u64 = u64::MAX - 5;
/// Reads of a store user's background job (`Store::job_session`: a queued PG split or merge, adr 0756 step 4), keyed by
/// the job.
pub(crate) const JOB_SESSION: u64 = u64::MAX - 6;

/// `ShardStore::wb_why` of a tree page miss (the parked head's stall clock counts page loads while it waits for the
/// pages of a tree or a run miss).
pub(crate) const TREE_MISS: &str = "tree miss";

/// `ShardStore::wb_why` of an omap run block miss (the omap LSM engine's run cache, a `run miss` reader): distinct
/// from [`TREE_MISS`], so a form R read that made no progress names the kind of page it waits on. Another engine's
/// omap miss (RocksDB, SplinterDB: a demand read in flight) carries [`TREE_MISS`], which names its wait.
pub(crate) const RUN_MISS: &str = "run miss";

/// The shard FIFO head's own reads (its preparation and translation) never wait for a session slot: executor requests
/// keep their completed reads while they wait at the visibility fence for that head, so a head refused a slot waited
/// for itself (the shard livelocked, lab case 36). One head per shard: at most its two sessions beyond
/// `ROLLING_READS` (a former head's leftovers expire after `PF_TTL_NS`).
fn fifo_session(s: Option<(u64, u64)>) -> bool {
    matches!(s, Some((STAGE_SESSION | BUILD_SESSION, _)))
}

/// A session of the store itself (its own namespaces above, and the executor's internal requests, which use
/// `u64::MAX`): never a client request's session. Such a session is never counted as a leaked request session.
fn own_session(s: Option<(u64, u64)>) -> bool {
    matches!(s, Some((conn, _)) if conn >= JOB_SESSION)
}

/// Runs of one read as `(first block, blocks)` sorted by block (disjoint inside one read).
fn by_pba(runs: &[(u64, u32, usize)]) -> smallvec::SmallVec<[(u64, u32); 2]> {
    let mut v: smallvec::SmallVec<[(u64, u32); 2]> = runs.iter().map(|&(b, n, _)| (b, n)).collect();
    v.sort_unstable();
    v
}

struct ReadJob {
    tok: u64,
    pba: u64,
    n: usize,
    dst: usize,
    crc: usize,
}

/// Result form of a read; a parked read resumes only into the same form.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Shape {
    /// One buffer of this many bytes.
    Flat(usize),
    /// Segments ([`Seg`]).
    Shared,
}

impl Shape {
    fn of(out: &Out<'_>) -> Shape {
        match out {
            Out::Flat(o) => Shape::Flat(o.len()),
            Out::Shared(_) => Shape::Shared,
        }
    }
}

/// A session a nested run opened over ([`ShardStore::outer`]): the request's session, with the per-run state its own run
/// had, is restored when the nested run ends.
struct SessionFrame {
    session: Option<(u64, u64)>,
    pass_listed: usize,
    list_whole: bool,
}

struct RollingRead {
    session: Option<(u64, u64)>,
    media: bool,
    /// Read by the request's latest run: its decoded chunk goes to the client cache when the request ends.
    used: bool,
    runs: Vec<(u64, u32, usize)>,
    /// `(first block, blocks)` of `runs` ordered by block: [`ShardStore::rolling_covers`] is asked once per piece of every
    /// object read (900 for a fragmented 4 MiB object) and must not scan the runs of every read in flight.
    by_pba: smallvec::SmallVec<[(u64, u32); 2]>,
    shape: Shape,
    /// `Shape::Flat`: the result buffer.
    data: Vec<MaybeUninit<u8>>,
    /// `Shape::Shared`: the pieces read so far (immutable: a retained read hands out clones on every retry).
    segs: Vec<Seg>,
    crcs: crate::state::Crcs,
    run: usize,
    off: usize,
    base: usize,
    jobs: smallvec::SmallVec<[ReadJob; 2]>,
    error: Option<String>,
    epoch: u64,
    touched: u64,
    /// Request-owned decoded chunk; never reused outside its pinned read/session.
    decoded: Option<(u32, bytes::Bytes)>,
    /// An op returned `WouldBlock` on this read and waits: woken once when the whole read completes (not per command).
    waiting: bool,
}

impl<D: BlockDev> ShardStore<D> {
    /// A resumable read already owns this immutable extent snapshot. The actual non-blocking
    /// read will consume/resume it; the gate must not prefetch its prefix again on every retry.
    pub(crate) fn rolling_resumes(&self, runs: &[(u64, u32, usize)]) -> bool {
        self.rolling.iter().any(|r| !r.media && r.runs == runs)
    }

    /// A rolling read of another op holds a run containing `[pba, pba+n)` (compressed chunks: one run per read).
    pub(crate) fn rolling_covers(&self, pba: u64, n: u32) -> bool {
        let end = pba + u64::from(n);
        self.rolling.iter().any(|r| {
            let i = r.by_pba.partition_point(|&(b, _)| b <= pba);
            !r.media && i > 0 && end <= r.by_pba[i - 1].0 + u64::from(r.by_pba[i - 1].1)
        })
    }

    fn rolling_read(
        &mut self,
        runs: &[(u64, u32, usize)],
        out: Out<'_>,
        media: bool,
        keep: bool,
    ) -> Result<crate::state::Crcs> {
        let shape = Shape::of(&out);
        let pos = self.rolling.iter().position(|r| {
            r.session == self.read_session && r.media == media && r.runs == runs && r.shape == shape
        });
        let i = match pos {
            Some(i) => i,
            None => {
                // TEST ONLY (`test-knobs`, [`Store::set_nb_session_strict`]): a non-blocking read outside a request's
                // read session is consumed by its first hit, so a later read of the same range submits it again and a
                // request that reads one value twice per run (a `V_EXT` SnapSet: state load, then the clone's size check)
                // never finishes. A sibling that reintroduces such a read fails the simulations loudly.
                #[cfg(feature = "test-knobs")]
                assert!(
                    !(self.nb_session_strict && self.read_session.is_none()),
                    "non-blocking read without a read session (its result is lost on the first hit)"
                );
                if !self.rolling_room() {
                    self.rm_progress = true; // data admission waits must never fall back to a blocking scan
                    self.rolling_wait = true;
                    self.wb_why = "rolling slot";
                    return Err(ObjError::WouldBlock);
                }
                let len = match shape {
                    Shape::Flat(n) => n,
                    Shape::Shared => 0,
                };
                let mut data = Vec::with_capacity(len);
                // SAFETY: MaybeUninit has no initialization requirement. Only completed run ranges
                // are copied to the caller; holes are never inspected.
                unsafe { data.set_len(len) };
                self.rolling.push(RollingRead {
                    session: self.read_session,
                    media,
                    used: true,
                    runs: runs.to_vec(),
                    by_pba: by_pba(runs),
                    shape,
                    data,
                    segs: Vec::new(),
                    crcs: crate::state::Crcs::from_elem(0, runs.iter().map(|r| r.1 as usize).sum()),
                    run: 0,
                    off: 0,
                    base: 0,
                    jobs: smallvec::SmallVec::new(),
                    error: None,
                    epoch: self.sh.read_pin(),
                    touched: self.now,
                    decoded: None,
                    waiting: false,
                });
                self.head_reads += u64::from(fifo_session(self.read_session));
                self.rolling.len() - 1
            }
        };
        self.rolling[i].touched = self.now;
        self.rolling[i].used = true;
        self.rolling_progress();
        let r = &mut self.rolling[i];
        if !r.jobs.is_empty() || (r.error.is_none() && r.run < r.runs.len()) {
            r.waiting = true;
            let key = r.runs[0].0;
            self.cause_pf(key); // the op is woken by this read's completion token, not by every wake
            self.rm_progress = true; // completion-driven data wait, not a failed metadata scan attempt
            self.wb_why = "rolling read";
            return Err(ObjError::WouldBlock);
        }
        if let Some(e) = &r.error {
            let e = e.clone();
            if self.read_session.is_none() {
                let r = self.rolling.remove(i);
                self.sh.read_unpin(r.epoch);
                self.rolling_freed();
            }
            return Err(ObjError::Eio(e));
        }
        match out {
            // Holes are initialized by read_committed. Never copy an uninitialized hole over a
            // compressed caller's initialized destination.
            Out::Flat(out) => {
                for &(_, n, dst) in &r.runs {
                    out[dst * BLK..(dst + n as usize) * BLK]
                        .copy_from_slice(&r.data[dst * BLK..(dst + n as usize) * BLK]);
                }
            }
            Out::Shared(segs) => segs.extend(r.segs.iter().cloned()),
        }
        let crcs = r.crcs.clone();
        // Executor retries must be able to read earlier ranges again when a later range parks.
        // Direct callers have no session and consume the result immediately.
        if self.read_session.is_none() && !keep {
            let r = self.rolling.remove(i);
            self.sh.read_unpin(r.epoch);
            self.rolling_freed();
        }
        Ok(crcs)
    }

    /// The current session may take a rolling read slot: a FIFO head session always, a session that holds one already
    /// (it may add reads), else a free slot for the request that has waited longest: a request without a read is queued
    /// ([`ShardStore::slot_waiters`]) and served before every request that was refused after it, so a freed slot goes to
    /// the oldest refused request (the first of the engine's residency leases, like its tree-page lease) and no request
    /// starves. A request that finds no room is refused ([`ShardStore::rolling_wait`], woken by the next release) and runs
    /// again after it. Deadlock-free: a holder always has room, so it never waits for a slot, and a waiter holds no read,
    /// so it cannot delay a release.
    fn rolling_room(&mut self) -> bool {
        let cur = self.read_session;
        if fifo_session(cur) || self.rolling.iter().any(|r| r.session == cur) {
            return true;
        }
        if let Some(cur) = cur
            && !self.slot_waiters.contains(&cur)
        {
            self.slot_waiters.push_back(cur);
        }
        if let Some(cur) = cur
            && self.slot_waiters.front() != Some(&cur)
        {
            return false; // a request refused before it holds the next free slot
        }
        let mut seen = [None; ROLLING_READS];
        let mut n = 0;
        for r in self.rolling.iter().filter(|r| !fifo_session(r.session)) {
            if !seen[..n].contains(&Some(r.session)) {
                if n == ROLLING_READS {
                    return false;
                }
                seen[n] = Some(r.session);
                n += 1;
            }
        }
        // every slot is held: the waiter stays at the front of the queue and is served by the next release
        if n == ROLLING_READS {
            return false;
        }
        if cur.is_some() {
            self.slot_waiters.pop_front();
        }
        true
    }

    /// `Some`: a run of request `session` begins. `None`: the current run ends; `keep` = it was refused and the request
    /// runs again: every read of the request stays, also those this run did not reach (it stopped at an earlier refusal,
    /// e.g. at a listing that starts over: dropping them made every retry re-read one value and drop the next, a request
    /// that never finished). Reads a retry no longer asks for (relocated extents) expire after `PF_TTL_NS` idle; `!keep`
    /// (the request ended) releases all of them.
    ///
    /// One executor request keeps one session from its state load through its write's checks and plan (adr 0756 am. 21):
    /// a value block it read on an earlier run (a `V_EXT` SnapSet, an attribute page) is served from the retained result
    /// instead of being read again, and a sessionless read would consume it on the first hit
    /// ([`ShardStore::rolling_read`]). A nested run (the FIFO head's preparation and translation, a residency lease's
    /// reads, a job) restores the session it runs over when it ends, so a request's session stays reachable across it.
    pub(crate) fn read_session(&mut self, session: Option<(u64, u64)>, keep: bool) {
        #[cfg(feature = "rocksdb")]
        if self.sh.rocks_selected() {
            self.sh.rocks_session(session, keep);
        }
        #[cfg(feature = "splinterdb")]
        self.sh.splinter_session(session, keep);
        match session {
            Some(s) => {
                // always a frame: every `Some` is closed by one `None`, so a nested
                // run of the same session restores it like any other
                self.outer.push(SessionFrame {
                    session: self.read_session,
                    pass_listed: self.pass_listed,
                    list_whole: self.list_whole,
                });
                self.read_session = Some(s);
                self.list_whole = false;
                self.pass_listed = 0; // a new run of a request
                // a wake target describes the run that set it: a run refused before its walk (a parked txn ahead,
                // admission) must not be held for an earlier run's read-ahead (adr 0818)
                for m in &mut self.memos {
                    if m.session == s {
                        m.ready_at = 0;
                    }
                }
                for r in &mut self.rolling {
                    if r.session == Some(s) {
                        r.used = false;
                    }
                }
            }
            None => {
                if let Some(cur) = self.read_session
                    && !keep
                {
                    self.session_drop(cur); // the request is done: its listings, memos and reads with it
                }
                let frame = self.outer.pop();
                self.read_session = frame.as_ref().map(|f| f.session).unwrap_or(None);
                if let Some(f) = frame {
                    self.pass_listed = f.pass_listed;
                    self.list_whole = f.list_whole;
                } else {
                    self.list_whole = false;
                }
            }
        }
        self.sync_session();
        #[cfg(feature = "rocksdb")]
        if self.sh.rocks_selected() {
            self.sh.rocks_scan_charge(
                self.rocks_memos
                    .iter()
                    .map(RocksScanMemo::engine_charge)
                    .sum(),
            );
        }
        #[cfg(feature = "splinterdb")]
        self.sh.splinter_scan_charge(
            self.splinter_memos
                .iter()
                .map(SplinterScanMemo::engine_charge)
                .sum(),
        );
    }

    /// Release everything session `key` left in this shard, also when it is not the current session: a refused request
    /// that leaves the refusal cycle without a run (dropped, parked elsewhere, interval change, teardown) must give its
    /// rolling read slot and its retained reads back at once, not at the `PF_TTL_NS` expiry.
    pub(crate) fn session_release(&mut self, key: (u64, u64)) {
        // Releasing resources never closes a run: its matching `None` still owns the stack pop. Invalidate every
        // saved reference too, or a nested run would resurrect the released request when it returns.
        if self.read_session == Some(key) {
            self.read_session = None;
            self.pass_listed = 0;
            self.list_whole = false;
        }
        for frame in &mut self.outer {
            if frame.session == Some(key) {
                frame.session = None;
                frame.pass_listed = 0;
                frame.list_whole = false;
            }
        }
        self.session_drop(key);
        // Backend credit windows can belong to a suspended request too. End that tag explicitly, then restore the
        // surviving run below; dropping only the decoded scan memos would leave its engine credits admitted.
        #[cfg(feature = "rocksdb")]
        {
            self.sh.rocks_session(Some(key), true);
            self.sh.rocks_session(None, false);
        }
        #[cfg(feature = "splinterdb")]
        {
            self.sh.splinter_session(Some(key), true);
            self.sh.splinter_session(None, false);
        }
        self.sync_session();
    }

    /// Request sessions this shard still holds: a retained rolling read or a slot ticket of a session that is not one of
    /// the store's own namespaces ([`own_session`]).
    /// The keys of [`ShardStore::client_sessions`] (diagnostics: which request left its session behind).
    pub(crate) fn client_session_keys(&self) -> Vec<(u64, u64)> {
        let mut v: Vec<(u64, u64)> = self
            .rolling
            .iter()
            .filter_map(|r| r.session.filter(|s| !own_session(Some(*s))))
            .collect();
        v.extend(self.slot_waiters.iter().filter(|s| !own_session(Some(**s))));
        v
    }

    pub(crate) fn client_sessions(&self) -> usize {
        self.rolling
            .iter()
            .filter(|r| r.session.is_some() && !own_session(r.session))
            .count()
            + self
                .slot_waiters
                .iter()
                .filter(|s| !own_session(Some(**s)))
                .count()
    }

    /// Drop what session `s` holds: its retained reads (their decoded chunks go to the client cache), its listings,
    /// range memos, barriers and its slot ticket.
    fn session_drop(&mut self, s: (u64, u64)) {
        #[cfg(feature = "rocksdb")]
        if self.sh.rocks_selected() {
            self.rocks_memos.retain(|m| m.session != s);
        }
        #[cfg(feature = "splinterdb")]
        self.splinter_memos.retain(|m| m.session != s);
        if !self.memos.is_empty() {
            self.memos.retain(|m| m.session != s);
        }
        self.range_memo_release(s);
        self.list_barriers.retain(|b| b.0 != s);
        let was_head = self.slot_waiters.front() == Some(&s);
        self.slot_waiters.retain(|k| *k != s);
        if was_head {
            // A ticket can be cancelled without releasing a read. Its successor still needs a wake.
            self.woke = true;
        }
        let mut i = 0;
        while i < self.rolling.len() {
            if self.rolling[i].session == Some(s) {
                let mut r = self.rolling.remove(i);
                if !r.jobs.is_empty() || (r.error.is_none() && r.run < r.runs.len()) {
                    // the read was in flight: its completion no longer finds the entry, so wake the gate here (the
                    // request runs again and submits its read anew, whose completion wakes it)
                    self.woke = true;
                }
                self.cache_decoded(&mut r);
                self.sh.read_unpin(r.epoch);
                self.rolling_freed();
            } else {
                i += 1;
            }
        }
    }

    pub(crate) fn session_context(&self) -> Option<(u64, u64)> {
        self.read_session
    }
    /// Backends have a single current-session field; restore it from the same stack as the rolling reads.
    fn sync_session(&mut self) {
        #[cfg(feature = "rocksdb")]
        self.sh.rocks_session(self.read_session, true);
        #[cfg(feature = "splinterdb")]
        self.sh.splinter_session(self.read_session, true);
    }

    fn cache_decoded(&mut self, r: &mut RollingRead) {
        if !r.media
            && r.used
            && let Some((crc, data)) = r.decoded.take()
        {
            let (pba, n, _) = r.runs[0];
            self.dcache.put(pba, n, crc, data);
        }
    }

    /// The decoded chunk a completed window of this request holds (by reference, no copy): completed chunks belong to
    /// this request, not the client cache (also valid for fresh media verification).
    pub(crate) fn retained_decoded(
        &mut self,
        pba: u64,
        n: u32,
        crc: u32,
        raw_len: usize,
        media: bool,
    ) -> Option<bytes::Bytes> {
        let r = self.rolling.iter_mut().find(|r| {
            r.session == self.read_session
                && r.media == media
                && r.runs == [(pba, n, 0)]
                && r.decoded
                    .as_ref()
                    .is_some_and(|(c, d)| *c == crc && d.len() == raw_len)
        })?;
        r.used = true;
        r.touched = self.now;
        r.decoded.as_ref().map(|(_, d)| d.clone())
    }

    /// Keep a decoded chunk for the rest of this request (a retry finds it again) and, at the end, the client cache.
    pub(crate) fn keep_decoded(
        &mut self,
        pba: u64,
        n: u32,
        crc: u32,
        data: bytes::Bytes,
        media: bool,
    ) {
        if let Some(r) = self
            .rolling
            .iter_mut()
            .find(|r| r.session == self.read_session && r.media == media && r.runs == [(pba, n, 0)])
        {
            r.decoded = Some((crc, data));
            return;
        }
        // A prefetched chunk needs decoded ownership, but no additional physical buffer or copy.
        if self.rolling_room() {
            self.rolling.push(RollingRead {
                session: self.read_session,
                media,
                used: true,
                runs: vec![(pba, n, 0)],
                by_pba: smallvec::smallvec![(pba, n)],
                shape: Shape::Flat(0),
                data: Vec::new(),
                segs: Vec::new(),
                crcs: crate::state::Crcs::new(),
                run: 1,
                off: 0,
                base: 0,
                jobs: smallvec::SmallVec::new(),
                error: None,
                epoch: self.sh.read_pin(),
                touched: self.now,
                decoded: Some((crc, data)),
                waiting: false,
            });
        } else if !media {
            self.dcache.put(pba, n, crc, data);
        }
    }

    /// Direct blocking/nonblocking callers have no executor session to release their completed window.
    pub(crate) fn release_kept(&mut self, runs: &[(u64, u32, usize)], cache: bool) {
        if self.read_session.is_some() {
            return;
        }
        let mut i = 0;
        while i < self.rolling.len() {
            if self.rolling[i].session.is_none() && self.rolling[i].runs == runs {
                let mut r = self.rolling.remove(i);
                if cache {
                    self.cache_decoded(&mut r);
                }
                self.sh.read_unpin(r.epoch);
                self.rolling_freed();
            } else {
                i += 1;
            }
        }
    }

    fn rolling_done(&mut self, tok: u64, result: std::result::Result<D::Buf, IoError>) {
        for r in &mut self.rolling {
            let Some(i) = r.jobs.iter().position(|j| j.tok == tok) else {
                continue;
            };
            let j = r.jobs.swap_remove(i);
            match result {
                Ok(b) => {
                    let crcs = &mut r.crcs[j.crc..j.crc + j.n];
                    match r.shape {
                        Shape::Shared => Sink::Share {
                            segs: &mut r.segs,
                            dst: j.dst,
                            ci: j.crc,
                        }
                        .buf(b, j.pba, crcs),
                        Shape::Flat(_) => Sink::Copy(&mut r.data[j.dst * BLK..(j.dst + j.n) * BLK])
                            .buf(b, j.pba, crcs),
                    }
                }
                Err(e) => r.error = Some(format!("device read at block {}: {e:?}", j.pba)),
            }
            r.touched = self.now;
            self.head_reads += u64::from(fifo_session(r.session));
            return;
        }
        // An expired/cancelled continuation: the ordinary read pin ended at completion.
    }

    /// A rolling read ended (result taken, released or expired): wake the gate only when an op waits for a slot.
    fn rolling_freed(&mut self) {
        self.released += 1;
        if std::mem::take(&mut self.rolling_wait) {
            self.woke = true;
        }
    }

    fn rolling_progress(&mut self) {
        let mut rolling = std::mem::take(&mut self.rolling);
        // Includes commands of expired continuations until their completion is reaped.
        let mut blocks: usize = self.rolling_tokens.values().sum();
        for r in &mut rolling {
            while r.error.is_none() && r.run < r.runs.len() {
                let (pba, n, dst) = r.runs[r.run];
                let n = n as usize;
                if r.off == n {
                    r.base += n;
                    r.run += 1;
                    r.off = 0;
                    continue;
                }
                let c = (n - r.off).min(self.max_xfer_blk).min(ROLLING_BLOCKS);
                let (pba, dst, ci) = (pba + r.off as u64, dst + r.off, r.base + r.off);
                let sink = match r.shape {
                    Shape::Shared => Sink::Share {
                        segs: &mut r.segs,
                        dst,
                        ci,
                    },
                    Shape::Flat(_) => Sink::Copy(&mut r.data[dst * BLK..(dst + c) * BLK]),
                };
                if !r.media && self.serve_ready(pba, c as u32, sink, &mut r.crcs[ci..ci + c]) {
                    r.off += c;
                    continue;
                }
                // Leave admitted prefetch alone until it completes; do not issue a duplicate.
                if !r.media && matches!(self.pf_state(pba, c as u32), PfState::InFlight) {
                    break;
                }
                let (space, depth) = self.sh.read_queue();
                let keep = (depth / 16).clamp(1, 8).min(depth.saturating_sub(1));
                if blocks + c > ROLLING_BLOCKS || space <= keep {
                    break;
                }
                self.tok += 1;
                let tok = self.tok & (PF_TOKEN - 1);
                match self.sh.submit_read(pba, c as u32, tok, false) {
                    Ok(()) => {}
                    Err(StoreError::Busy) => break,
                    Err(e) => {
                        r.error = Some(format!("device read at block {pba}: {e:?}"));
                        break;
                    }
                }
                self.rolling_tokens.insert(tok, c);
                r.jobs.push(ReadJob {
                    tok,
                    pba,
                    n: c,
                    dst,
                    crc: ci,
                });
                r.off += c;
                blocks += c;
                self.stats.read_ios += 1;
                self.stats.read_blocks += c as u64;
            }
        }
        // the op of a read that returned WouldBlock is woken once, when the read is whole (a retry probes every run)
        for r in &mut rolling {
            if r.waiting && r.jobs.is_empty() && (r.error.is_some() || r.run >= r.runs.len()) {
                r.waiting = false;
                self.wtoks
                    .push(crate::toks::tok_pf(self.idx as usize, r.runs[0].0));
                self.rm_progress = true; // completed IO is progress, not an executor scan retry
            }
        }
        self.rolling = rolling;
    }
}

/// A completed prefetch remains device-owned until a shared reader needs it.
/// Partial sharing keeps the full immutable owner in the entry for later reads.
enum PfBuf<B> {
    Device(B),
    Shared(Bytes),
}

impl<B: IoBuf> PfBuf<B> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Device(b) => b.as_slice(),
            Self::Shared(b) => b,
        }
    }

    fn into_shared(self) -> Bytes
    where
        B: Send + 'static,
    {
        match self {
            Self::Device(b) => b.into_shared(),
            Self::Shared(b) => b,
        }
    }
}

/// Device run `[key, key + n)` read ahead of its client op. The reader pin of the read stays held while the entry
/// holds data, so the blocks cannot be freed and reused under it: the content always matches what the (COW) tree
/// addresses name.
pub(crate) struct Pf<B> {
    n: u32,
    /// Submit time while in flight, completion time once ready/failed (TTL base).
    t: u64,
    /// Original device backing, retained immutably after its first shared consumer.
    buf: Option<PfBuf<B>>,
    /// Block crcs of `buf`, computed when the read completed (the core waits for the rest of the op's reads meanwhile; the
    /// serving pass takes them over instead of reading the cold data again).
    crcs: Vec<u32>,
    /// The device read failed: counts as ready; the real read consumes the error, never retries the IO.
    /// Retains its reader pin until consumed/expired, so the error cannot name a recycled block.
    failed: Option<IoError>,
    /// A free of its blocks was submitted while the run was out (its reader pin keeps the blocks unreused until it goes;
    /// the data cache holds no pin): never moved into the data cache.
    freed: bool,
    /// Submission batch (key of the first run of the admission): the op waits for the batch, not for each run.
    batch: u64,
    /// Entry generation (`ShardStore::pf_gen`).
    ver: u64,
    /// Leases holding the run: it neither expires nor leaves the table when read until the last one is released.
    holders: u32,
    /// Its blocks count in `pf_leased` (ready while held), not in `pf_blocks`.
    leased: bool,
    /// Read whole while held: on the last release it goes like a consumed run (into the data cache).
    served: bool,
}

/// What a residency lease pins: prefetch runs `(key, ver)` and tree page addresses.
#[derive(Default)]
struct Lease {
    runs: Vec<(u64, u64)>,
    pages: FxSet<u64>,
    /// A client op's lease (adr 0756 step 6): its pages and the blocks of its runs (`blocks`) count in `client_leased`.
    client: bool,
    blocks: u64,
}

impl<D: BlockDev> ShardStore<D> {
    /// Remember that a parked op waits for write durability (the next durable advance wakes the gate).
    pub(crate) fn wl_park(&mut self) {
        self.wl_wait = true;
    }

    /// Is a write of onode `id` still short of durable (reads must then wait: `wait_durable`)?
    pub(crate) fn wlsn_pending(&self, id: u64) -> bool {
        self.wlsn
            .get(&id)
            .is_some_and(|&l| l > self.sh.durable_lsn())
    }

    /// Start collecting what a probe waits on (adr 0043 am. 9): tree pages it misses and prefetch runs in flight.
    pub(crate) fn cause_begin(&mut self) {
        #[cfg(any(feature = "splinterdb", feature = "rocksdb"))]
        {
            self.local_wait = false;
        }
        self.sh.miss_log_clear();
        self.clog.set(Default::default());
        self.lease_starved = false;
        self.pf_refused = 0;
    }

    /// Add the causes collected since [`ShardStore::cause_begin`] to `out` (shard-prefixed tokens). A run refused room
    /// under the client lease budget waits for the shard's lease token only: its loads may be evicted before it runs
    /// again, a re-run on their wakes would load them again without end.
    pub(crate) fn cause_collect(&self, out: &mut crate::toks::Toks<8>) {
        if self.lease_starved {
            out.push(crate::toks::tok_lease(self.idx as usize));
            return;
        }
        for &a in self.sh.miss_log().as_slice() {
            out.push(crate::toks::tok_page(self.idx as usize, a));
        }
        if self.sh.pile_missed() {
            out.push(crate::toks::tok_pile(self.idx as usize));
        }
        if let Some((a, b)) = self.sh.pile_scan_wait() {
            // the data or the crc page of the scan's last missing chunk (adr 0815 am. 19)
            out.push(crate::toks::tok_pile_req(self.idx as usize, a));
            out.push(crate::toks::tok_pile_req(self.idx as usize, b));
        }
        if self.sh.miss_log().overflowed() {
            out.set_overflow();
        }
        out.merge(&self.clog.get());
    }

    fn cause_pf(&self, key: u64) {
        self.cause_push(crate::toks::tok_pf(self.idx as usize, key));
    }

    /// Log that the current probe waits for token `t` (one the store delivers when what refused it ends).
    pub(crate) fn cause_push(&self, t: u64) {
        let mut c = self.clog.get();
        c.push(t);
        self.clog.set(c);
    }

    /// State of the device run `[pba, pba+n)` in the prefetch table.
    pub(crate) fn pf_state(&self, pba: u64, n: u32) -> PfState {
        if self.dc.covers(pba, n) {
            return PfState::Ready;
        }
        if let Some((&k, e)) = self.pf.range(..=pba).next_back()
            && k + e.n as u64 >= pba + n as u64
        {
            return if e.buf.is_some() || e.failed.is_some() {
                PfState::Ready
            } else {
                self.cause_pf(e.batch);
                PfState::InFlight
            };
        }
        // an entry overlapping the range or an address the token cannot carry: the real read goes synchronous. The table
        // keeps its runs disjoint (`forget_freed` walks back from the last run before a free and stops at the first run
        // ending before it; the lookups above take the last run starting at or before an address): a run admitted over a
        // shorter one inside it would escape the free marking and carry freed blocks into the data cache. With disjoint
        // runs only the last run starting before the end can reach into the range.
        let end = pba + u64::from(n);
        if pba >= PF_TOKEN
            || self
                .pf
                .range(..end)
                .next_back()
                .is_some_and(|(&k, e)| k + u64::from(e.n) > pba)
        {
            PfState::Ready
        } else {
            PfState::Absent
        }
    }

    /// Admission of one op's missing runs (`blocks` blocks in `runs` runs) into the
    /// prefetch table, all or nothing (an op never holds capacity it cannot complete with: no partial-hold
    /// livelock) and in first-denial order (`pf_q`: a later op only passes when the free capacity also covers every
    /// op queued before it, so the oldest waiter is never starved by younger ones). `No` = wait for a named
    /// admission wake, `Skip` = never fits (the read stays synchronous).
    /// A leased op (`self.lease`) keeps its place until it is admitted or its lease is released (it is never dropped as
    /// gone: [`ShardStore::pf_freed`] wakes it when capacity frees).
    pub(crate) fn pf_admit(&mut self, blocks: u64, runs: usize) -> PfAdmit {
        // device queue slots: one command per run; a share stays free for the WAL writes (acks of writes must not queue
        // behind a full queue of reads), and an op is admitted only when ALL its commands fit now (a half submitted op
        // holds ready data that expires before its rest is read: thrash)
        let (q_space, q_depth) = self.sh.read_queue();
        let q_keep = pf_q_keep(q_depth);
        let q_room = q_depth.saturating_sub(q_keep);
        if runs > q_room {
            crate::dbg::PF_SKIP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.stats.pf_skips += 1;
            return PfAdmit::Skip;
        }
        let free_q = q_space.saturating_sub(q_keep);
        if blocks > PF_MAX_BLOCKS || runs > PF_MAX {
            crate::dbg::PF_SKIP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.stats.pf_skips += 1;
            return PfAdmit::Skip;
        }
        let (now, lease) = (self.now, self.lease);
        let (mut ab, mut ar, mut pos) = (0u64, 0usize, None);
        for (i, w) in self.pf_q.iter().enumerate() {
            debug_assert_ne!(w.lease, 0);
            if lease != 0 && w.lease == lease {
                pos = Some(i);
                break;
            }
            if !w.starved && !w.admitted {
                ab += w.blocks;
                ar += w.runs;
            }
        }
        // cached runs never cost an admission its room
        self.dc_fit(self.pf_blocks + self.pf_leased.1 + ab + blocks);
        let free_b = PF_MAX_BLOCKS.saturating_sub(self.pf_blocks);
        let free_r = PF_MAX.saturating_sub(self.pf.len() - self.pf_leased.0);
        if free_b >= ab + blocks && free_r >= ar + runs && free_q >= ar + runs {
            // A sub-probe of a request refused earlier in this probe keeps the place it waits on. A delivered
            // admission wake (`notified`) proves a new probe: a caller that probes again without
            // `cause_begin` (a stale `pf_refused`) is admitted on it; un-notified it stays a waiter, and the next
            // `pf_freed` notifies it (a delay, never a lost wake).
            if let Some(i) = pos
                && !self.pf_q[i].admitted
                && (self.pf_refused != lease || self.pf_q[i].notified)
            {
                self.pf_q[i].admitted = true;
                let t0 = self.pf_q[i].t0;
                self.pf_wait_end(t0);
                self.pf_waiting_note();
            }
            crate::dbg::PF_YES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return PfAdmit::Yes;
        }
        // First probes (including EC warm-ahead) have no lease yet. They never join the FIFO. The owner opens
        // a lease on refusal and re-probes; lease_open delivers the bootstrap token if that is deferred.
        self.cause_push(crate::toks::tok_admit(self.idx as usize, lease));
        if lease == 0 {
            self.pf_unleased = true;
            return PfAdmit::No;
        }
        debug_assert_ne!(lease, 0);
        debug_assert!(self.leases.contains_key(&lease));
        // this probe was refused room under the client lease budget (a run hold above): it waits for the lease token,
        // and reserves nothing meanwhile (client leases are the engine's, whose probes all start at `cause_begin`)
        let starved = self.lease_starved && self.leases.get(&lease).is_some_and(|l| l.client);
        self.pf_refused = lease;
        match pos {
            Some(i) => {
                let w = &mut self.pf_q[i];
                (w.blocks, w.runs, w.notified, w.starved) = (blocks, runs, false, starved);
                if w.admitted {
                    // a new wait of the request, from its old place
                    (w.admitted, w.t0) = (false, now);
                }
            }
            None => {
                self.pf_q.push_back(PfWait {
                    blocks,
                    runs,
                    t0: now,
                    lease,
                    notified: false,
                    starved,
                    admitted: false,
                });
                self.pf_adm.max = self.pf_adm.max.max(self.pf_q.len() as u64);
            }
        }
        self.pf_waiting_note();
        if starved {
            self.pf_freed(); // a reservation this waiter held is free for the waiters behind it
        }
        PfAdmit::No
    }

    /// Submit the read of `[pba, pba+n)` into the prefetch table (admitted by `pf_admit`). False = the device queue
    /// is full or its DMA budget has no buffer to spare now (nothing submitted: the op waits for the prefetch reads in
    /// flight, else the real read goes synchronous).
    pub(crate) fn pf_submit(&mut self, pba: u64, n: u32, batch: u64) -> bool {
        match self.sh.submit_read(pba, n, PF_TOKEN | pba, self.pf_retain) {
            Ok(()) => {
                self.cause_pf(batch);
                *self.pf_batch.entry(batch).or_insert(0) += 1;
                crate::dbg::PF_SUBMIT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.stats.read_ios += 1;
                self.stats.read_blocks += n as u64;
                self.pf_blocks += n as u64;
                self.pf_gen += 1;
                self.pf.insert(
                    pba,
                    Pf {
                        n,
                        t: self.now,
                        buf: None,
                        crcs: Vec::new(),
                        failed: None,
                        freed: false,
                        batch,
                        ver: self.pf_gen,
                        holders: 0,
                        leased: false,
                        served: false,
                    },
                );
                self.pf_hold(pba, n);
                true
            }
            Err(_) => {
                crate::dbg::PF_BUSY.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                false
            }
        }
    }

    /// No client read in progress: no prefetch run in the table and no rolling read of a session outside namespace
    /// `own` (idle recompaction, adr 0533).
    pub(crate) fn reads_idle(&self, own: u64) -> bool {
        self.pf.is_empty()
            && self
                .rolling
                .iter()
                .all(|r| r.session.is_some_and(|s| s.0 == own))
    }

    /// Prefetch admission waiters queued (tests, diagnostics).
    pub fn pf_waiters(&self) -> usize {
        self.pf_q.iter().filter(|w| !w.admitted).count()
    }

    /// Tell the shard whether a waiter that is not yet admitted is queued (hints must not take its device slots).
    fn pf_waiting_note(&mut self) {
        let waiting = self.pf_q.iter().any(|w| !w.admitted);
        self.sh.set_read_admission_waiting(waiting);
    }

    /// Read-admission counters of this shard (`perf dump`, tests).
    pub(crate) fn pf_adm(&self) -> &PfAdm {
        &self.pf_adm
    }

    /// A probe left its resolved read for the read that follows (see [`ShardStore::hot`]).
    pub fn hot_probe_pending(&self) -> bool {
        self.hot.is_some()
    }

    /// Data cache use: (entries, blocks); shares [`ShardStore::dc_cap`] with the prefetch table (tests, diagnostics).
    pub fn data_cache_usage(&self) -> (usize, u64) {
        (self.dc.len(), self.dc.blocks())
    }

    /// Blocks the data cache and the prefetch table may hold together (adr 0633-data-cache-envelope): the floor
    /// (`ShardCfg::data_floor_blocks`) plus the part of the shard's tree page budget the tree has not allocated ([`Shard::data_cache_lend`]; 0 on a device
    /// that reads only into a DMA pool). The tree grows on demand and keeps its pages: the data cache gives the memory
    /// back as it does (metadata first), down to the floor.
    pub fn dc_cap(&self) -> u64 {
        self.sh.data_floor_blocks() + self.sh.data_cache_lend() / BLK as u64
    }

    /// Take the capacity from the envelope and evict down to it, leaving `pf` blocks for the prefetch table (its current
    /// and admitted runs). O(1) per evicted run. The held bytes the run cache's share reads are the ones left after the
    /// eviction, so the two caches converge in one pass instead of a pass later.
    fn dc_fit(&mut self, pf: u64) {
        let floor = self.sh.data_floor_blocks();
        let cap = self.dc_cap();
        self.dc.set_cap(cap);
        self.dc
            .evict_to(cap.saturating_sub(pf + self.dc.pending_blocks()));
        let used = self.dc.blocks() + pf + self.dc.pending_blocks();
        self.sh
            .set_data_cache_held(used.saturating_sub(floor) * BLK as u64);
        self.sh
            .set_data_cache_floor_free(floor.saturating_sub(used) * BLK as u64);
        self.sh.trim_ram();
    }

    /// Operator cache drop (`ceph tell osd.N cache drop`): every clean cached item of this shard goes: data cache runs,
    /// decoded-chunk entries, clean tree pages (dirty, in-flight, checkpoint-held and pinned pages stay: they carry
    /// changes or leases) and the clean omap run cache; the memory of all of it returns to the allocator. The prefetch
    /// table is request state (reads in progress) and is not touched. Call between operations only. The next read of
    /// anything dropped is a cache miss and reads the device.
    pub fn drop_caches(&mut self) -> CacheDropped {
        // the probe of a pending read resolved its range against the cache being dropped
        self.hot = None;
        let (data_runs, data_blocks) = self.dc.clear();
        let (decomp_entries, decomp_bytes) = self.dcache.clear();
        let psz = self.sh.tree_psz() as u64;
        let (tree_pages, tree_kept) = self.sh.drop_tree_clean();
        let omap_run_bytes = self.sh.olsm_drop_cache();
        self.sh.trim_ram();
        let d = CacheDropped {
            tree_pages,
            tree_kept,
            tree_bytes: tree_pages * psz,
            data_runs,
            data_bytes: data_blocks * BLK as u64,
            decomp_entries,
            decomp_bytes,
            omap_run_bytes,
        };
        self.dropped.add(&d);
        self.drops += 1;
        d
    }

    /// Prefetch table use: (entries, blocks) — bounded by `PF_MAX` / `PF_MAX_BLOCKS` (tests, diagnostics).
    pub fn pf_usage(&self) -> (usize, u64) {
        (self.pf.len(), self.pf_blocks)
    }

    /// Continuation result bytes and DMA blocks, including expired requests' outstanding IO.
    pub fn rolling_usage(&self) -> (usize, usize) {
        (
            self.rolling
                .iter()
                .map(|r| r.data.len() + r.segs.iter().map(|s| s.data.len()).sum::<usize>())
                .sum(),
            self.rolling_tokens.values().sum(),
        )
    }

    /// Any prefetch read still on the device (its completion will wake the waiting ops)?
    pub(crate) fn pf_has_inflight(&self) -> bool {
        self.pf
            .values()
            .any(|p| p.buf.is_none() && p.failed.is_none())
    }

    /// Notify the fitting FIFO prefix once, reserving its cumulative blocks, entries and commands until probed.
    ///
    /// A waiter starved under the client lease budget (`PfWait::starved`) is skipped: it reserves nothing and is not
    /// notified (it waits for the shard's lease token). Progress with the client lease budget held: a probe pins its
    /// pages before it asks for admission, so the budget can be held by waiters queued behind the head while the head
    /// cannot pin. Were the head's reservation kept, they would wait for it and it for them. Skipped, every
    /// non-starved waiter has its pages (or is its engine's first lease, which pins past the budget) and needs only
    /// table and queue room, which in-flight runs, consumes, the TTL of unheld runs and lease releases free; the oldest
    /// of them is admitted, its op runs and its lease release returns budget and wakes the starved ones
    /// (`toks::tok_lease`). Regression: `tests::pf_admission_starved_head_reserves_nothing`.
    pub(crate) fn pf_freed(&mut self) {
        if self.pf_q.is_empty() {
            return;
        }
        let (space, depth) = self.sh.read_queue();
        let (mut blocks, mut runs) = (0, 0);
        let free_q = space.saturating_sub(pf_q_keep(depth));
        let free_b = PF_MAX_BLOCKS.saturating_sub(self.pf_blocks);
        let free_r = PF_MAX.saturating_sub(self.pf.len() - self.pf_leased.0);
        for w in &mut self.pf_q {
            debug_assert_ne!(w.lease, 0);
            if w.starved || w.admitted {
                continue;
            }
            blocks += w.blocks;
            runs += w.runs;
            if blocks > free_b || runs > free_r || runs > free_q {
                break;
            }
            if !w.notified {
                w.notified = true;
                self.wtoks
                    .push(crate::toks::tok_admit(self.idx as usize, w.lease));
            }
        }
    }

    /// Serve `[pba, pba+n)` from the data cache or a ready prefetch entry into `dst` with the block crcs. False = in
    /// neither.
    fn serve_ready(&mut self, pba: u64, n: u32, mut dst: Sink<'_>, crcs: &mut [u32]) -> bool {
        if !self.dc.covers(pba, n) {
            return self.pf_serve(pba, n, dst, crcs);
        }
        let mut off = 0;
        while off < n {
            let pba = pba + u64::from(off);
            let c = self.dc.prefix(pba, n - off).unwrap();
            let (data, known) = self.dc.get(pba, c).unwrap();
            dst.part(off as usize, c as usize).whole(
                data,
                pba,
                Some(known),
                &mut crcs[off as usize..(off + c) as usize],
            );
            off += c;
        }
        true
    }

    /// Serve `[pba, pba+n)` from a ready prefetch entry with its physical block crcs. Shared destinations retain
    /// the original backing, including partial coverage; copying destinations copy directly. False = not there.
    /// A run served whole leaves the table (its reader pin goes); with `pf_retain` its bytes and crcs move into
    /// the data cache (no copy) unless a free of its blocks was submitted meanwhile.
    pub(crate) fn pf_serve(&mut self, pba: u64, n: u32, dst: Sink<'_>, crcs: &mut [u32]) -> bool {
        let Some((&k, e)) = self.pf.range_mut(..=pba).next_back() else {
            return false;
        };
        let (off, en) = ((pba - k) as usize, e.n);
        if k + (en as u64) < pba + n as u64 {
            return false;
        }
        // a held run stays for its lease (`served`: it is cached when the last holder releases it)
        let held = e.holders > 0;
        e.served |= held && off == 0 && n == en;
        let whole = off == 0 && n == en && !held;
        let Some(b) = e.buf.take() else {
            return false;
        };
        let range = off * BLK..(off + n as usize) * BLK;
        let known = &e.crcs[off..off + n as usize];
        let shared = match dst {
            Sink::Copy(d) => {
                fill(&b.as_slice()[range], pba, d, Some(known), crcs);
                e.buf = Some(b);
                None
            }
            s @ Sink::Share { .. } => {
                let data = b.into_shared();
                s.whole(data.slice(range), pba, Some(known), crcs);
                if !whole {
                    // Keep all prefetched blocks and their physical reader pin;
                    // subsequent ordinary/compressed/shared readers use this owner.
                    e.buf = Some(PfBuf::Shared(data));
                    return true;
                }
                Some(data)
            }
        };
        self.pf_consumed(k, whole, Cached::Plain(shared));
        true
    }

    /// Run `f` on the bytes and block crcs of a ready prefetch entry that holds `[pba, pba+n)`, in place (nothing is
    /// copied out; the codec and the counters come along for the callee). The entry is consumed as [`Self::pf_serve`]
    /// consumes a whole run. `None` = not (yet) there: the caller reads through [`Self::read_runs_kept`].
    pub(crate) fn pf_with<R>(
        &mut self,
        pba: u64,
        n: u32,
        f: impl FnOnce(&[u8], &[u32], &mut crate::compress::SoftCodec, &mut ObjStats) -> R,
    ) -> Option<R> {
        let (&k, e) = self.pf.range_mut(..=pba).next_back()?;
        let (off, en) = ((pba - k) as usize, e.n);
        if k + (en as u64) < pba + n as u64 {
            return None;
        }
        let b = e.buf.as_ref()?;
        let r = f(
            &b.as_slice()[off * BLK..(off + n as usize) * BLK],
            &e.crcs[off..off + n as usize],
            &mut self.codec,
            &mut self.stats,
        );
        // a compressed chunk: its decoded form is what the decompressed-chunk cache keeps, the physical bytes are not
        // cached a second time; a held run stays for its lease (dropped on the last release)
        let whole = off == 0 && n == en && self.pf.get(&k).is_some_and(|e| e.holders == 0);
        self.pf_consumed(k, whole, Cached::No);
        Some(r)
    }

    /// A ready prefetch entry was read: a whole run is done with. It leaves the table (its reader pin goes); with
    /// `pf_retain` and `Cached::Plain` its bytes (`Some` = already shared by the reader, else the device buffer the entry
    /// still holds) and block crcs move into the data cache, unless a free of its blocks was submitted meanwhile.
    fn pf_consumed(&mut self, k: u64, whole: bool, cache: Cached) {
        if !whole {
            return;
        }
        crate::dbg::PF_SERVED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let put = match (cache, self.pf.get_mut(&k)) {
            (Cached::Plain(shared), Some(e)) if self.pf_retain && !e.freed => {
                let data = shared.or_else(|| e.buf.take().map(PfBuf::into_shared));
                data.map(|d| (e.n, d, std::mem::take(&mut e.crcs)))
            }
            _ => None,
        };
        self.pf_drop(k);
        if let Some((n, data, crcs)) = put {
            self.dc.put(k, n, data, crcs);
        }
    }

    /// Remove entry `k` (its pin goes) and wake the admission waiters.
    fn pf_drop(&mut self, k: u64) {
        if let Some(e) = self.pf.remove(&k) {
            self.pf_unacct(&e);
            self.sh.read_release(PF_TOKEN | k);
        }
        self.pf_freed();
    }

    /// The blocks of a removed entry leave their counter.
    fn pf_unacct(&mut self, e: &Pf<D::Buf>) {
        self.pf_errors -= usize::from(e.failed.is_some());
        if e.leased {
            self.pf_leased.0 -= 1;
            self.pf_leased.1 -= e.n as u64;
        } else {
            self.pf_blocks -= e.n as u64;
        }
    }

    /// A held entry that is ready moves to `pf_leased` (its admission capacity frees: waiters retry).
    fn pf_lease_acct(&mut self, k: u64) {
        let Some(e) = self.pf.get_mut(&k) else {
            return;
        };
        if e.holders > 0 && !e.leased && (e.buf.is_some() || e.failed.is_some()) {
            e.leased = true;
            self.pf_blocks -= e.n as u64;
            self.pf_leased.0 += 1;
            self.pf_leased.1 += e.n as u64;
            self.pf_freed();
        }
    }

    /// An entry the last lease let go counts as an unheld ready run again (its TTL runs from now).
    fn pf_unlease_acct(&mut self, k: u64) {
        let now = self.now;
        let Some(e) = self.pf.get_mut(&k) else {
            return;
        };
        if e.leased {
            e.leased = false;
            e.t = now;
            self.pf_leased.0 -= 1;
            self.pf_leased.1 -= e.n as u64;
            self.pf_blocks += e.n as u64;
        }
    }

    /// The probe's lease (`self.lease`, none = no-op) holds the prefetch run covering `[pba, pba+n)`, if there is one:
    /// it stays until the lease is released (no TTL expiry, no drop when another reader consumes it).
    pub(crate) fn pf_hold(&mut self, pba: u64, n: u32) {
        let lease = self.lease;
        if lease == 0 {
            return;
        }
        let Some((&k, e)) = self.pf.range_mut(..=pba).next_back() else {
            return;
        };
        if k + (e.n as u64) < pba + n as u64 {
            return;
        }
        let Some(l) = self.leases.get_mut(&lease) else {
            return;
        };
        if l.runs.contains(&(k, e.ver)) {
            return;
        }
        let n = u64::from(e.n);
        if l.client {
            if !self.lease_first && self.client_leased.1 + n > PF_MAX_BLOCKS / 2 {
                self.lease_starve(lease);
                return;
            }
            l.blocks += n;
            self.client_leased.1 += n;
        }
        l.runs.push((k, e.ver));
        e.holders += 1;
        self.pf_lease_acct(k);
    }

    /// Open lease `id` (no pins yet); `client`: a client op's lease, bounded by the client lease budget.
    pub(crate) fn lease_open(&mut self, id: u64, client: bool) {
        debug_assert_ne!(id, 0);
        if std::mem::take(&mut self.pf_unleased) {
            self.wtoks
                .push(crate::toks::tok_admit(self.idx as usize, 0));
        }
        self.leases.insert(
            id,
            Lease {
                client,
                ..Lease::default()
            },
        );
    }

    /// Pin the tree pages a leased probe missed (`addrs`, from [`crate::shard::Shard::pin_log`]). A client lease that is
    /// not its engine's first pins them only while the client leases stay within the page budget; else none (the run
    /// waits for a client lease release, `lease_starve`).
    pub(crate) fn lease_pin_pages(&mut self, id: u64, addrs: &[u64]) {
        let budget = self.client_lease_budget().0;
        let Some(l) = self.leases.get_mut(&id) else {
            return;
        };
        if l.client && !self.lease_first {
            let new = addrs.iter().filter(|a| !l.pages.contains(*a)).count();
            if new > 0 && self.client_leased.0 + new > budget {
                self.lease_starve(id);
                return;
            }
        }
        for &a in addrs {
            if l.pages.insert(a) {
                self.sh.pin_page(a);
                if l.client {
                    self.client_leased.0 += 1;
                }
            }
        }
    }

    /// Release lease `id`: its pages may be evicted again, its runs expire / leave the table as unheld runs do (one read
    /// whole meanwhile goes as consumed), its admission waiter leaves the queue.
    pub(crate) fn lease_release(&mut self, id: u64) {
        let Some(l) = self.leases.remove(&id) else {
            return;
        };
        if l.client {
            self.client_leased.0 -= l.pages.len();
            self.client_leased.1 -= l.blocks;
            if std::mem::take(&mut self.lease_waiters) {
                self.wtoks.push(crate::toks::tok_lease(self.idx as usize));
            }
        }
        for a in l.pages {
            self.sh.unpin_page(a);
        }
        for (k, ver) in l.runs {
            let Some(e) = self.pf.get_mut(&k) else {
                continue;
            };
            if e.ver != ver {
                continue;
            }
            e.holders -= 1;
            if e.holders > 0 {
                continue;
            }
            let served = std::mem::take(&mut e.served);
            self.pf_unlease_acct(k);
            if served {
                self.pf_consumed(k, true, Cached::Plain(None));
            }
        }
        if let Some(i) = self.pf_q.iter().position(|w| w.lease == id) {
            let w = self.pf_q.remove(i).expect("waiter of the released lease");
            if w.admitted {
                return; // its request was admitted: nothing waits on the place
            }
            self.pf_wait_end(w.t0);
            self.pf_waiting_note();
            // its op may still be gated (connection loss, an order hold): it waits for this lease's admission token,
            // which no admission delivers any more; this wake makes it probe again (and lease again if still refused)
            self.wtoks
                .push(crate::toks::tok_admit(self.idx as usize, id));
            self.pf_freed(); // the waiters behind it may fit now
        }
    }

    /// Waiter `w` left the admission queue (admitted, or its lease released): its wait into the counters.
    fn pf_wait_end(&mut self, t0: u64) {
        let wait = self.now.saturating_sub(t0);
        let a = &mut self.pf_adm;
        a.wait_ns += wait;
        a.wait_max_ns = a.wait_max_ns.max(wait);
        a.wait_n += 1;
    }

    /// Snapshot candidate device runs and ordinary partial tails before submit consumes them. Reuse staging CRCs;
    /// reservations charge snapshots to the data cache while a refused submit retries. Empty unless `pf_retain`.
    pub(crate) fn tail_blocks(&mut self, txn: &crate::shard::Txn<D::Buf>) -> Vec<CacheWrite> {
        if !self.pf_retain {
            return Vec::new();
        }
        self.dc_fit(self.pf_blocks + self.pf_leased.1);
        let available = self
            .dc_cap()
            .saturating_sub(self.pf_blocks + self.pf_leased.1);
        let mut written = std::collections::HashMap::new();
        let mut blocks = std::collections::HashMap::<_, (u64, u64)>::new();
        for &(id, pba, n, ident) in &txn.written {
            written.insert((pba, n), (id, ident));
            blocks.entry(id).or_default().0 += u64::from(n);
        }
        let tails: std::collections::HashSet<_> = txn.tails.iter().copied().collect();
        let mut out = Vec::new();
        let data = txn.data.iter().enumerate().filter_map(|(i, (pba, b))| {
            Some((
                *pba,
                b.as_slice(),
                &txn.data_crcs.get(i)?[..],
                tails.contains(&(i as u32)),
            ))
        });
        let copies = txn
            .copies
            .iter()
            .map(|r| (r.blk, &r.src[..], &r.crcs[..], r.tail));
        let pre = txn.pre.iter().filter_map(|r| {
            Some((
                r.blk,
                self.sh.pre_bytes(r.id)?.get(..r.nblk as usize * BLK)?,
                &r.crcs[..],
                false,
            ))
        });
        let runs = data.chain(copies).chain(pre);
        // Check that every hint has bytes before reserving space for the whole candidate.
        if !written.is_empty() {
            for (pba, bytes, _, _) in runs.clone() {
                let n = (bytes.len() / BLK) as u32;
                if let Some(&(id, _)) = written.get(&(pba, n)) {
                    blocks.get_mut(&id).unwrap().1 += u64::from(n);
                }
            }
        }
        let mut receipts = std::collections::HashMap::new();
        for (pba, bytes, crcs, tail) in runs {
            let n = (bytes.len() / BLK) as u32;
            if let Some(&(id, ident)) = written.get(&(pba, n)) {
                let mut reservation = None;
                let receipt = receipts.entry(id).or_insert_with(|| {
                    let (expected, present) = blocks[&id];
                    if expected == present {
                        reservation = self.dc.reserve_write(expected, available);
                    }
                    reservation
                        .as_ref()
                        .map(|_| std::sync::Arc::new(super::datacache::WriteReceipt::new(ident)))
                });
                let Some(receipt) = receipt else { continue };
                out.push(CacheWrite {
                    pba,
                    data: Bytes::copy_from_slice(bytes),
                    crcs: crcs.to_vec(),
                    written: Some((id, receipt.clone())),
                    reservation,
                });
            } else if tail && n > 0 {
                out.push(CacheWrite {
                    pba: pba + u64::from(n) - 1,
                    data: Bytes::copy_from_slice(&bytes[(n as usize - 1) * BLK..]),
                    crcs: vec![crcs[n as usize - 1]],
                    written: None,
                    reservation: None,
                });
            }
        }
        out
    }

    /// Install accepted writes using staging CRCs, then fit the shared envelope including in-flight prefetches.
    pub(crate) fn cache_tails(&mut self, mut writes: Vec<CacheWrite>) {
        self.dc_fit(self.pf_blocks + self.pf_leased.1);
        // Reservations cover whole candidates and may span several runs in this batch.
        for w in &mut writes {
            drop(w.reservation.take());
        }
        for w in writes {
            let n = (w.data.len() / BLK) as u32;
            if let Some((id, receipt)) = w.written {
                self.dc.put_written(id, w.pba, n, w.data, w.crcs, receipt);
            } else {
                self.dc.put(w.pba, n, w.data, w.crcs);
            }
        }
        self.dc_fit(self.pf_blocks + self.pf_leased.1);
    }

    /// Leased ready runs: (entries, blocks) (tests, diagnostics).
    pub fn pf_leased_usage(&self) -> (usize, u64) {
        self.pf_leased
    }

    /// Pages pinned and blocks held by the client leases (tests, diagnostics).
    pub fn client_leased_usage(&self) -> (usize, u64) {
        self.client_leased
    }

    /// The client lease budget of the shard (adr 0756 step 6): `(pages, blocks)`, half its tree page share and half the
    /// prefetch block cap, so client ops waiting for their loads never pin the whole cache. Each engine's first lease is
    /// not bounded by it (its op must complete however small the cache is, and releases what it holds then).
    ///
    /// Fixed at mount: the tree's own share (`cfg.cache_pages`), not the page pool's cap, which the pool rebalances at
    /// run time. Room under it therefore grows only by a client lease release, the one place that raises
    /// `toks::tok_lease` ([`ShardStore::lease_release`]); a budget that could grow would need that wake too.
    /// Regression: `tests::client_lease_budget_ignores_the_pool_cap`.
    pub(crate) fn client_lease_budget(&self) -> (usize, u64) {
        (self.sh.txn_page_budget(), PF_MAX_BLOCKS / 2)
    }

    /// Client lease `id` was refused room under the budget: its run waits for a client lease release, and its admission
    /// waiter (if queued) reserves nothing meanwhile ([`ShardStore::pf_freed`]).
    fn lease_starve(&mut self, id: u64) {
        self.lease_starved = true;
        self.lease_waiters = true;
        if let Some(w) = self
            .pf_q
            .iter_mut()
            .find(|w| w.lease == id && !w.starved && !w.admitted)
        {
            (w.starved, w.notified) = (true, false);
            self.pf_freed(); // the waiters behind it may fit now
        }
    }

    /// The blocks of `frees` are freed by a txn being submitted: the caches drop them (no copy may outlive the free), runs
    /// still out in the prefetch table are never cached (their pin keeps the old bytes valid for the reads that resolved
    /// them before the free).
    pub(crate) fn forget_freed(&mut self, frees: &[(u64, u32)]) {
        self.dcache.forget(frees);
        self.dc.forget(frees);
        if self.pf.is_empty() {
            return;
        }
        for &(pba, n) in frees {
            let end = pba + u64::from(n);
            // disjoint runs sorted by start: walk back from the last one starting before `end` while they reach `pba`
            for (&k, e) in self.pf.range_mut(..end).rev() {
                if k + u64::from(e.n) <= pba {
                    break;
                }
                e.freed = true;
            }
        }
    }

    fn pf_done(&mut self, key: u64, result: std::result::Result<D::Buf, IoError>) {
        let batch = match (self.pf.get_mut(&key), result) {
            // the TTL runs from completion: a slow device (queueing > TTL) must not expire a run before its op got
            // the wake, or a multi-run op would re-read forever
            (Some(e), Ok(b)) => {
                e.crcs = vec![0; e.n as usize];
                crc_in_place(b.as_slice(), key, &mut e.crcs);
                e.buf = Some(PfBuf::Device(b));
                e.t = self.now;
                let batch = e.batch;
                self.pf_lease_acct(key);
                batch
            }
            (Some(e), Err(error)) => {
                e.failed = Some(error);
                self.pf_errors += 1;
                e.t = self.now;
                let batch = e.batch;
                self.pf_lease_acct(key);
                batch
            }
            (None, _) => {
                self.sh.read_release(PF_TOKEN | key);
                key
            }
        };
        // an op with N runs in flight waits for the last of them: one wake and one retry instead of N (each retry
        // probes every run of the object)
        match self.pf_batch.get_mut(&batch) {
            Some(n) if *n > 1 => *n -= 1,
            Some(_) => {
                self.pf_batch.remove(&batch);
                self.wtoks
                    .push(crate::toks::tok_pf(self.idx as usize, batch));
            }
            None => self
                .wtoks
                .push(crate::toks::tok_pf(self.idx as usize, batch)),
        }
    }

    /// Drop ready/failed entries nobody claimed (op gone, partial overlap, ...).
    pub(crate) fn pf_expire(&mut self, now: u64) {
        // the tree grew since the last admission: the data cache gives its memory back without waiting for a read
        self.dc_fit(self.pf_blocks + self.pf_leased.1);
        if !self.memos.is_empty() {
            self.memos
                .retain(|m| now.saturating_sub(m.touched) <= PF_TTL_NS);
        }
        #[cfg(feature = "rocksdb")]
        if self.sh.rocks_selected() && !self.rocks_memos.is_empty() {
            let sh = &self.sh;
            self.rocks_memos.retain(|m| {
                sh.rocks_session_admitted(m.session) || now.saturating_sub(m.touched) <= PF_TTL_NS
            });
        }
        #[cfg(feature = "splinterdb")]
        if self.sh.splinter_selected() {
            let sh = &self.sh;
            self.splinter_memos.retain(|m| {
                sh.splinter_session_admitted(m.session)
                    || now.saturating_sub(m.touched) <= PF_TTL_NS
            });
        }
        self.list_barriers
            .retain(|b| now.saturating_sub(b.2) <= PF_TTL_NS);
        let mut i = 0;
        while i < self.rolling.len() {
            // In-flight reads have their own pins; drop only the snapshot/result pin here. A read with runs left to
            // submit is not idle: it waits for room (device queue, rolling window, DMA budget), resumes at a pump and
            // expires once read; its op waits for its completion.
            let r = &self.rolling[i];
            if r.jobs.is_empty()
                && (r.error.is_some() || r.run >= r.runs.len())
                && now.saturating_sub(r.touched) > PF_TTL_NS
            {
                let r = self.rolling.remove(i);
                self.sh.read_unpin(r.epoch);
                self.rolling_freed();
            } else {
                i += 1;
            }
        }
        if self.pf.is_empty() {
            return;
        }
        let old: Vec<u64> = self
            .pf
            .iter()
            .filter(|(_, e)| {
                e.holders == 0
                    && (e.buf.is_some() || e.failed.is_some())
                    && now.saturating_sub(e.t) > PF_TTL_NS
            })
            .map(|(&k, _)| k)
            .collect();
        for k in old {
            crate::dbg::PF_EXPIRED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(e) = self.pf.remove(&k) {
                self.pf_unacct(&e);
            }
            self.sh.read_release(PF_TOKEN | k);
        }
        self.pf_freed();
    }
}

/// What a consumed prefetch run leaves for the data cache ([`ShardStore::pf_consumed`]).
enum Cached {
    /// Plain data: cache it (`Some` = the bytes the reader already shares).
    Plain(Option<Bytes>),
    /// A compressed chunk (cached decoded by the decompressed-chunk cache): nothing.
    No,
}

/// Result of [`ShardStore::pf_state`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PfState {
    Absent,
    InFlight,
    Ready,
}

/// Result of [`ShardStore::pf_admit`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PfAdmit {
    Yes,
    No,
    Skip,
}

/// An op waiting for prefetch capacity.
pub(crate) struct PfWait {
    blocks: u64,
    runs: usize,
    /// First denial (admission wait time from here).
    t0: u64,
    /// Residency lease of the op; never zero.
    lease: u64,
    /// Its fitting-prefix wake has been delivered.
    notified: bool,
    /// Its last probe was refused room under the client lease budget (`lease_starve`): it keeps its place but reserves
    /// nothing until it probes again (see [`ShardStore::pf_freed`]).
    starved: bool,
    /// Every sub-probe of its request fitted: it reserves nothing and is not notified, but the place stays the lease's
    /// until its release, so a later refused sub-probe of the request waits from it again (one owner of the place: a
    /// sub-probe that fits never drops the place another sub-probe of the request still waits on).
    admitted: bool,
}

/// Read-admission queue maximum and wait times (`Store::perf_counters`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PfAdm {
    /// Most ops the queue ever held.
    pub max: u64,
    /// Admission wait of the waiters that left the queue, admitted or by their lease's release: sum, max, count (ns,
    /// from the first denial).
    pub wait_ns: u64,
    pub wait_max_ns: u64,
    pub wait_n: u64,
}

impl PfAdm {
    /// Fold another shard's counters in (sums; `max` = the fullest shard).
    pub(crate) fn merge(&mut self, o: &PfAdm) {
        self.max = self.max.max(o.max);
        self.wait_ns += o.wait_ns;
        self.wait_max_ns = self.wait_max_ns.max(o.wait_max_ns);
        self.wait_n += o.wait_n;
    }
}

impl<D: BlockDev> ShardStore<D> {
    /// One line of wake / prefetch / durability state for `tell dump_pgs` (a parked op that never wakes).
    pub(crate) fn diag(&self) -> String {
        let rolling: Vec<String> = self
            .rolling
            .iter()
            .take(8)
            .map(|r| {
                format!(
                    "{:?}/{}/{}/{}/{}of{}/{}",
                    r.session,
                    u8::from(r.media),
                    u8::from(r.used),
                    r.jobs.len(),
                    r.run,
                    r.runs.len(),
                    u8::from(r.waiting)
                )
            })
            .collect();
        format!(
            "woke={} wl_wait={} pf_q={} pf={} pf_blocks={} wq={} wlsn={} durable_lsn={} rolling={}[{}] rwait={} \
             run_waits={} released={} {}",
            self.woke,
            self.wl_wait,
            self.pf_q.len(),
            self.pf.len(),
            self.pf_blocks,
            self.wq.len(),
            self.wlsn.len(),
            self.sh.durable_lsn(),
            self.rolling.len(),
            rolling.join(" "),
            self.rolling_wait,
            self.stats.run_waits,
            self.released,
            self.sh.run_diag(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{DEV_STALL_CHECK_NS, DevStall, STALL_NS, ShardStore, device_stall_line};
    use crate::dev::{OldestIo, Op, SimClock, SimConfig, SimDev, SimDisk};
    use crate::layout::{MkfsParams, mkfs, read_super};
    use crate::obj::{OTxn, Store, StoreCfg};
    use bytes::Bytes;
    use denc::types::{CollT, Ghobject, Hobject, PgT, ShardId, SnapId, SpgT};

    /// NVME-5: the stall line names the command and its judged age in whole seconds.
    #[test]
    fn the_device_stall_line_names_the_command_and_its_age() {
        let o = OldestIo {
            queue: 0,
            op: Op::Read,
            lba: 4096,
            age_ns: STALL_NS + 1_500_000_000,
            issued_ns: 7,
        };
        assert_eq!(
            device_stall_line(3, o, o.age_ns),
            "WARNING TIMEOUT device command exceeded 30s (shard 3, queue 0, op Read, lba 4096, age 31s, still in flight)"
        );
    }

    /// NVME-5: a command is judged by the age the store saw pass, not by a stale device stamp: the huge device age of a
    /// command first seen late reports only after a full `STALL_NS` of the store's own time, and the line names that
    /// judged age.
    #[test]
    fn a_stale_device_stamp_is_judged_from_the_first_sighting() {
        let mut d = DevStall::default();
        let o = OldestIo {
            queue: 0,
            op: Op::Read,
            lba: 4096,
            age_ns: 1_000 * STALL_NS,
            issued_ns: 7,
        };
        let at = 10 * STALL_NS;
        assert_eq!(d.line(0, o, at), None, "first sighting reports nothing");
        assert_eq!(d.line(0, o, at + STALL_NS - 1), None);
        let line = d.line(0, o, at + STALL_NS).expect("a full period seen");
        assert!(line.ends_with("age 30s, still in flight)"), "{line}");
    }

    /// NVME-5: one line per stalled command per period: a second check inside the period prints nothing, a check after
    /// another full period prints again; a new oldest command starts its own stretch.
    #[test]
    fn the_device_stall_line_repeats_once_per_period() {
        let mut d = DevStall::default();
        let o = OldestIo {
            queue: 1,
            op: Op::Write,
            lba: 64,
            age_ns: STALL_NS,
            issued_ns: 3,
        };
        assert_eq!(d.line(0, o, 10 * STALL_NS), None, "first sighting");
        assert!(d.line(0, o, 11 * STALL_NS).is_some(), "one full period");
        let later = OldestIo {
            age_ns: o.age_ns + DEV_STALL_CHECK_NS,
            ..o
        };
        assert_eq!(d.line(0, later, 11 * STALL_NS + DEV_STALL_CHECK_NS), None);
        let again = OldestIo {
            age_ns: o.age_ns + STALL_NS,
            ..o
        };
        assert!(
            d.line(0, again, 12 * STALL_NS).is_some(),
            "another full period"
        );
        // a different oldest command (another issue stamp) is judged from the check that first saw it
        let next = OldestIo {
            lba: 128,
            issued_ns: 4,
            ..o
        };
        assert_eq!(d.line(0, next, 13 * STALL_NS), None);
        assert!(d.line(0, next, 14 * STALL_NS).is_some());
    }

    /// NVME-5: the check runs at most once per `DEV_STALL_CHECK_NS`, whatever the poll rate.
    #[test]
    fn a_device_stall_check_runs_once_per_second() {
        let mut d = DevStall::default();
        assert!(d.due(0));
        assert!(!d.due(DEV_STALL_CHECK_NS - 1));
        assert!(d.due(DEV_STALL_CHECK_NS));
    }

    /// Review (adr 0175 am. 4): a blocking wait past its stall bound with nothing in flight waits for memory or
    /// another core (DMA budget refusals): reported, never failed, and its next stretch starts. With IO in flight and no
    /// completion for the whole stretch it is a device stall and fails.
    #[test]
    fn a_stalled_wait_fails_only_with_device_io_in_flight() {
        use nvme::BlockDev;
        let disk = SimDisk::new(SimConfig::new(64 << 20));
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 1024,
            align_blocks: 1,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
        let (mut st, _) =
            Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default()).unwrap();
        let (sh, mut clk) =
            super::CoreClk::split(&mut st.shards, &mut st.clk, &mut st.next_sweep, 0);
        // nothing in flight, every in-flight IO buffer refused: no progress, the wait goes on
        disk.refuse_io_bufs(u64::MAX);
        let mut stall = crate::sio::Stall::aged("test wait");
        assert!(
            sh.pump_bounded(&mut clk, &mut stall, crate::sio::Wait::Backpressure)
                .is_ok()
        );
        assert!(
            sh.pump_bounded(&mut clk, &mut stall, crate::sio::Wait::Backpressure)
                .is_ok(),
            "the next stretch started"
        );
        disk.clear_faults();
        // a read in flight whose completion does not come within the stretch: a device stall
        let buf = sh.sh.dev().alloc_buf_uninit(4096);
        assert!(sh.sh.dev().submit_read(0, buf, u64::MAX >> 8).is_ok());
        let mut stall = crate::sio::Stall::aged("test wait");
        assert!(
            sh.pump_bounded(&mut clk, &mut stall, crate::sio::Wait::ReadData)
                .is_err()
        );
    }

    /// Review: a stretch that waited for memory with nothing in flight ends with the round that finally submits
    /// (a checkpoint whose buffers the budget refused until now): the submit is progress, the new IO starts a fresh
    /// stretch, so the wait does not fail although no completion came yet.
    #[test]
    fn a_submit_after_a_refused_stretch_is_progress() {
        use nvme::BlockDev;
        let disk = SimDisk::new(SimConfig::new(64 << 20));
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 1024,
            align_blocks: 1,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
        let (mut st, _) =
            Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default()).unwrap();
        // something logged for the checkpoint to write
        let c = CollT::Pg(SpgT {
            pgid: PgT::new(1, 0),
            shard: ShardId::NO_SHARD,
        });
        let o = Ghobject::new(
            Hobject::new(b"o", SnapId::NOSNAP, 1, 1, b""),
            Ghobject::NO_GEN,
            ShardId::NO_SHARD,
        );
        let mut t = OTxn::new();
        t.mkcoll(c);
        t.write(c, &o, 0, &[7; 4096]);
        st.commit(&crate::Mounting::for_tests(), &t).unwrap();
        let (sh, mut clk) =
            super::CoreClk::split(&mut st.shards, &mut st.clk, &mut st.next_sweep, 0);
        disk.refuse_io_bufs(u64::MAX);
        sh.sh.request_checkpoint();
        // the checkpoint runs up to its first write, refused: nothing in flight
        for _ in 0..1000 {
            if disk.stats().refused_io_bufs > 0 && sh.sh.dev().in_flight() == 0 {
                break;
            }
            let mut stall = crate::sio::Stall::new("test wait");
            assert!(
                sh.pump_bounded(&mut clk, &mut stall, crate::sio::Wait::Backpressure)
                    .is_ok()
            );
            sh.idle(&mut clk);
        }
        let dev = sh.sh.dev();
        assert_eq!(dev.in_flight(), 0, "refused: nothing in flight");
        assert!(disk.stats().refused_io_bufs > 0);
        // memory back: this round submits the checkpoint at the end of an aged stretch, no completion yet
        disk.clear_faults();
        let mut stall = crate::sio::Stall::aged("test wait");
        assert!(
            sh.pump_bounded(&mut clk, &mut stall, crate::sio::Wait::Backpressure)
                .is_ok()
        );
        let dev = sh.sh.dev();
        assert!(dev.in_flight() > 0, "the checkpoint went out");
    }

    /// L2 / M1 (store reviews): a synchronous read batch whose first job fails must not leave the completions (device
    /// buffers) of the other jobs of the batch behind.
    #[test]
    fn failed_sync_read_batch_leaves_no_completions() {
        let disk = SimDisk::new(SimConfig::new(64 << 20));
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 1024,
            align_blocks: 1,
            meta_pct: 8,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
        let (_, dirs) = read_super(&mut disk.queue(), &mut SimClock::default()).unwrap();
        let c = CollT::Pg(SpgT {
            pgid: PgT::new(1, 0),
            shard: ShardId::NO_SHARD,
        });
        let obj = |n: &[u8]| {
            Ghobject::new(
                Hobject::new(n, SnapId::NOSNAP, 1, 1, b""),
                Ghobject::NO_GEN,
                ShardId::NO_SHARD,
            )
        };
        let (a, b) = (obj(b"small"), obj(b"big"));
        let big: Vec<u8> = (0..1 << 20).map(|i| (i % 251) as u8).collect();
        {
            let (mut st, _) =
                Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default()).unwrap();
            let mut t = OTxn::new();
            t.mkcoll(c);
            t.write(c, &a, 0, &[1; 4096]);
            t.write(c, &b, 0, &big);
            st.commit(&crate::Mounting::for_tests(), &t).unwrap();
            st.checkpoint(&crate::Mounting::for_tests()).unwrap();
        }
        let (mut st, _) =
            Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default()).unwrap();
        // tree pages resident; then every data block read fails (media error)
        assert_eq!(st.read(&c, &a, 0, 4096).unwrap(), vec![1; 4096]);
        let d = &dirs[0];
        disk.fail_reads(d.data_start, d.data_blocks);
        for _ in 0..3 {
            assert!(st.read(&c, &b, 0, big.len() as u64).is_err());
            assert!(
                st.shards[0].reads.is_empty(),
                "{} orphaned read completions",
                st.shards[0].reads.len()
            );
        }
        disk.clear_faults();
        assert_eq!(st.read(&c, &b, 0, big.len() as u64).unwrap(), big);
    }

    /// The prefetch table keeps its runs disjoint: a read whose range only overlaps a run in the table (a 64-block read
    /// of an extent after a 5-block read inside it) is no new run, so a free of a block of the larger range is never
    /// missed by `forget_freed` (it would carry the freed block into the data cache when the run is consumed).
    #[test]
    fn prefetch_runs_stay_disjoint_and_frees_mark_them() {
        use super::PfState;
        let disk = SimDisk::new(SimConfig::new(64 << 20));
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 1024,
            align_blocks: 1,
            meta_pct: 8,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
        let (_, dirs) = read_super(&mut disk.queue(), &mut SimClock::default()).unwrap();
        let (mut st, _) =
            Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default()).unwrap();
        let s = &mut st.shards[0];
        let b = dirs[0].data_start;
        assert_eq!(s.pf_state(b + 5, 5), PfState::Absent);
        assert!(s.pf_submit(b + 5, 5, b + 5));
        assert_eq!(s.pf_state(b + 5, 5), PfState::InFlight);
        // overlapping, not covered: never a second run over the first
        assert_eq!(s.pf_state(b, 64), PfState::Ready);
        assert_eq!(s.pf_state(b + 8, 8), PfState::Ready);
        assert_eq!(s.pf_state(b, 6), PfState::Ready);
        // disjoint neighbours are runs of their own
        assert_eq!(s.pf_state(b, 5), PfState::Absent);
        assert_eq!(s.pf_state(b + 10, 54), PfState::Absent);
        assert!(s.pf_submit(b + 10, 54, b + 10));
        s.forget_freed(&[(b + 50, 1)]);
        assert!(
            s.pf[&(b + 10)].freed,
            "the run holding the freed block is marked"
        );
        assert!(!s.pf[&(b + 5)].freed);
    }

    fn admission_store() -> (Store<SimDev, SimClock>, u64) {
        let disk = SimDisk::new(SimConfig::new(64 << 20));
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 1024,
            align_blocks: 1,
            meta_pct: 8,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
        let (_, dirs) = read_super(&mut disk.queue(), &mut SimClock::default()).unwrap();
        let (st, _) =
            Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default()).unwrap();
        (st, dirs[0].data_start)
    }

    #[test]
    fn pf_admission_fifo_has_no_expiry_and_wakes_only_the_fitting_head() {
        use super::{PF_MAX_BLOCKS, PfAdmit};
        let (mut st, b) = admission_store();
        let s = &mut st.shards[0];
        assert!(s.pf_submit(b, 64, b));
        s.lease_open(1, false);
        s.lease = 1;
        assert_eq!(s.pf_admit(PF_MAX_BLOCKS - 32, 1), PfAdmit::No);
        s.lease_open(2, false);
        s.lease = 2;
        assert_eq!(s.pf_admit(64, 1), PfAdmit::No);
        let t0 = s.now;
        s.now += 10_000_000_000;
        s.pf_expire(s.now);
        assert_eq!(s.pf_q.iter().map(|w| w.lease).collect::<Vec<_>>(), [1, 2]);
        s.woke = false;
        s.wtoks.clear();
        s.pf_drop(b);
        assert_eq!(s.wtoks.as_slice(), [crate::toks::tok_admit(0, 1)]);
        assert!(!s.woke);
        s.pf_freed();
        assert_eq!(s.wtoks.as_slice().len(), 1, "no repeated notification");
        // The younger op still cannot take the room reserved for the head.
        assert_eq!(s.pf_admit(64, 1), PfAdmit::No);
        s.lease = 1;
        assert_eq!(s.pf_admit(PF_MAX_BLOCKS - 32, 1), PfAdmit::Yes);
        assert_eq!(s.pf_adm().wait_n, 1);
        assert_eq!(s.pf_adm().wait_ns, s.now - t0);
        assert_eq!(s.pf_adm().max, 2);
        s.lease_release(1);
        s.lease_release(2);
        assert_eq!(s.pf_waiters(), 0);
    }

    /// A released waiter leaves the queue with its own admission wake first (its op may still be gated: connection
    /// loss, an order hold; it must probe again, not wait for a token no admission delivers), its wait is counted, and
    /// the waiters behind it that fit now are notified.
    #[test]
    fn pf_admission_releasing_head_or_middle_wakes_the_next_fitting_waiter() {
        use super::{PF_MAX_BLOCKS, PfAdmit};
        for released in [1, 2] {
            let (mut st, b) = admission_store();
            let s = &mut st.shards[0];
            assert!(s.pf_submit(b, 64, b));
            for (id, blocks) in [(1, PF_MAX_BLOCKS - 32), (2, 32), (3, 1)] {
                s.lease_open(id, false);
                s.lease = id;
                assert_eq!(s.pf_admit(blocks, 1), PfAdmit::No);
            }
            if released == 2 {
                s.pf_drop(b); // the head and middle fit, the tail does not
            }
            s.wtoks.clear();
            s.woke = false;
            let waits = s.pf_adm().wait_n;
            s.lease_release(released);
            assert_eq!(
                s.pf_adm().wait_n,
                waits + 1,
                "a wait ended by release counts"
            );
            let expected = if released == 1 {
                vec![1, 2, 3]
            } else {
                vec![2, 3]
            };
            assert_eq!(
                s.wtoks.as_slice(),
                expected
                    .iter()
                    .map(|id| crate::toks::tok_admit(0, *id))
                    .collect::<Vec<_>>()
            );
            assert!(!s.woke);
            assert!(s.pf_q.iter().all(|w| w.lease != released && w.lease != 0));
            for id in 1..=3 {
                s.lease_release(id);
            }
            assert_eq!(s.pf_waiters(), 0);
        }
    }

    #[test]
    fn pf_admission_unleased_probe_never_queues_and_opening_its_lease_wakes_it() {
        use super::{PF_MAX_BLOCKS, PfAdmit};
        let (mut st, b) = admission_store();
        let s = &mut st.shards[0];
        assert!(s.pf_submit(b, 64, b));
        s.cause_begin();
        assert_eq!(s.pf_admit(PF_MAX_BLOCKS, 1), PfAdmit::No);
        assert_eq!(s.pf_waiters(), 0);
        let mut causes = crate::toks::Toks::new();
        s.cause_collect(&mut causes);
        assert_eq!(causes.as_slice(), [crate::toks::tok_admit(0, 0)]);
        s.wtoks.clear();
        s.lease_open(1, false);
        assert_eq!(s.wtoks.as_slice(), [crate::toks::tok_admit(0, 0)]);
        s.lease = 1;
        assert_eq!(s.pf_admit(PF_MAX_BLOCKS, 1), PfAdmit::No);
        assert_eq!(s.pf_q.front().unwrap().lease, 1);
        s.lease_release(1);
        assert_eq!(s.pf_waiters(), 0);
    }

    /// Medium 3 of the FIFO review: a device command whose completion reports no shard event (trim, WAL, checkpoint,
    /// superblock) frees a queue slot too; a waiter that needs it is notified by that completion, not by unrelated
    /// later activity.
    #[test]
    fn pf_admission_completion_without_event_wakes_the_head() {
        use super::{PfAdmit, pf_q_keep};
        let (mut st, _) = admission_store();
        let s = &mut st.shards[0];
        let (space, depth) = s.sh.read_queue();
        assert_eq!(space, depth, "nothing in flight after mount");
        let room = depth - pf_q_keep(depth);
        assert!(s.sh.super_read(None, 0), "one command without an event");
        s.lease_open(1, false);
        s.lease = 1;
        assert_eq!(s.pf_admit(room as u64, room), PfAdmit::No);
        s.lease = 0;
        s.wtoks.clear();
        let mut now = s.now;
        for _ in 0..1000 {
            if s.sh.read_queue().0 == depth {
                break;
            }
            now += 1_000_000;
            s.pump_at(now).unwrap();
        }
        assert_eq!(s.sh.read_queue().0, depth, "the command completed");
        assert_eq!(s.wtoks.as_slice(), [crate::toks::tok_admit(0, 1)]);
        s.lease = 1;
        s.cause_begin();
        assert_eq!(s.pf_admit(room as u64, room), PfAdmit::Yes);
        s.lease = 0;
        s.lease_release(1);
    }

    /// Codex round 3: one request probes a refused read part, then a write tail that fits (and whose submission may
    /// fail without IO in flight). The fitting sub-probe must not drop the place the refused part waits on: the next
    /// completion notifies it. Once every sub-probe of a probe fits, the place stays the lease's (`admitted`, reserving
    /// nothing); a later refusal of the request waits from it again, ahead of younger waiters.
    #[test]
    fn pf_admission_a_fitting_subprobe_keeps_the_place_a_refused_one_waits_on() {
        use super::{PfAdmit, pf_q_keep};
        let mut sim = SimConfig::new(64 << 20);
        (sim.queue_depth, sim.jitter_ns) = (16, 0);
        let disk = SimDisk::new(sim);
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 1024,
            align_blocks: 1,
            meta_pct: 8,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
        let (_, dirs) = read_super(&mut disk.queue(), &mut SimClock::default()).unwrap();
        let (mut st, _) =
            Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default()).unwrap();
        let b = dirs[0].data_start;
        let s = &mut st.shards[0];
        let (space, depth) = s.sh.read_queue();
        assert_eq!(space, depth);
        // room for one more command
        let busy = depth - pf_q_keep(depth) - 1;
        for i in 0..busy as u64 {
            assert!(s.pf_submit(b + i, 1, b + i));
        }
        s.lease_open(1, false);
        s.lease = 1;
        s.cause_begin();
        assert_eq!(s.pf_admit(2, 2), PfAdmit::No, "the read part waits");
        assert_eq!(s.pf_admit(1, 1), PfAdmit::Yes, "the write tail fits");
        assert_eq!(s.pf_waiters(), 1, "the read part keeps its place");
        s.lease = 0;
        s.wtoks.clear();
        let mut now = s.now;
        for _ in 0..1000 {
            if s.in_flight() == 0 {
                break;
            }
            now += 1_000_000;
            s.pump_at(now).unwrap();
        }
        assert!(s.wtoks.as_slice().contains(&crate::toks::tok_admit(0, 1)));
        // the request probes again and fits whole: its place reserves nothing, a younger waiter is not held by it
        s.lease = 1;
        s.cause_begin();
        assert_eq!(s.pf_admit(2, 2), PfAdmit::Yes);
        assert_eq!(s.pf_admit(1, 1), PfAdmit::Yes);
        assert_eq!(s.pf_waiters(), 0);
        s.lease_open(2, false);
        s.lease = 2;
        s.cause_begin();
        let room = depth - pf_q_keep(depth);
        assert_eq!(s.pf_admit(room as u64, room), PfAdmit::Yes);
        // a later refusal of request 1 waits from its old place, ahead of the younger request 2
        assert!(s.pf_submit(b + 100, 1, b + 100));
        s.cause_begin();
        assert_eq!(s.pf_admit(room as u64, room), PfAdmit::No);
        s.lease = 1;
        s.cause_begin();
        assert_eq!(s.pf_admit(room as u64, room), PfAdmit::No);
        assert_eq!(s.pf_q.iter().map(|w| w.lease).collect::<Vec<_>>(), [1, 2]);
        s.lease = 0;
        s.lease_release(1);
        s.lease_release(2);
        assert!(s.pf_q.is_empty());
    }

    /// Kernel-tier queues on one thread share its ring (`BlockDev::queue_space` is capped by its SQE headroom): a
    /// sibling shard's completion makes room for a waiter on a shard with nothing of its own in flight, whose own
    /// completion count never moves. The store poll re-checks every shard's waiters when any shard reaped a command.
    #[test]
    fn pf_admission_sibling_completion_on_a_shared_ring_wakes_the_waiter() {
        use super::{PfAdmit, pf_q_keep};
        use nvme::BlockDev as _;
        let mut sim = SimConfig::new(64 << 20);
        (sim.queue_depth, sim.ring_sqes, sim.jitter_ns) = (16, 16, 0);
        let disk = SimDisk::new(sim);
        let p = MkfsParams {
            shards: 2,
            wal_blocks: 1024,
            align_blocks: 1,
            meta_pct: 8,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
        let (mut st, _) =
            Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default()).unwrap();
        let mut acked = Vec::new();
        let idle = |st: &mut Store<SimDev, SimClock>| {
            st.shards.iter_mut().all(|s| s.sh.dev().in_flight() == 0)
        };
        for _ in 0..1000 {
            if idle(&mut st) {
                break;
            }
            st.clk.t += 1_000_000;
            st.poll(&mut acked).unwrap();
        }
        assert!(idle(&mut st), "mount IO settled");
        let (space, depth) = st.shards[0].sh.read_queue();
        assert_eq!(space, depth);
        let room = depth - pf_q_keep(depth);
        assert!(
            st.shards[1].sh.super_read(None, 0),
            "the sibling holds one ring entry"
        );
        assert_eq!(
            st.shards[0].sh.read_queue().0,
            depth - 1,
            "capped by the shared ring"
        );
        let s = &mut st.shards[0];
        s.lease_open(1, false);
        s.lease = 1;
        assert_eq!(s.pf_admit(room as u64, room), PfAdmit::No);
        s.lease = 0;
        let (mut toks, mut all) = (crate::toks::Toks::new(), false);
        st.take_wake_set(&mut toks, &mut all);
        toks.clear();
        for _ in 0..1000 {
            if st.shards[1].sh.dev().in_flight() == 0 {
                break;
            }
            st.clk.t += 1_000_000;
            st.poll(&mut acked).unwrap();
        }
        assert_eq!(
            st.shards[1].sh.dev().in_flight(),
            0,
            "the sibling command completed"
        );
        assert_eq!(
            st.shards[0].sh.dev().in_flight(),
            0,
            "the waiting shard had nothing of its own"
        );
        st.take_wake_set(&mut toks, &mut all);
        assert!(toks.as_slice().contains(&crate::toks::tok_admit(0, 1)));
        let s = &mut st.shards[0];
        s.lease = 1;
        s.cause_begin();
        assert_eq!(s.pf_admit(room as u64, room), PfAdmit::Yes);
        s.lease = 0;
        s.lease_release(1);
    }

    /// Medium 5 of the FIFO review: a head refused room under the client lease budget (the budget held by waiters
    /// queued behind it) keeps its place but reserves nothing, so the waiter behind it is notified and admitted; its
    /// next probe that is not starved reserves again.
    #[test]
    fn pf_admission_starved_head_reserves_nothing() {
        use super::{PF_MAX_BLOCKS, PfAdmit};
        let (mut st, b) = admission_store();
        let s = &mut st.shards[0];
        assert!(s.pf_submit(b, 64, b));
        let head = PF_MAX_BLOCKS - 64 + 1; // never fits while the 64 blocks are in flight
        for (id, blocks) in [(1, head), (2, 32)] {
            s.lease_open(id, true);
            s.lease = id;
            s.cause_begin();
            assert_eq!(s.pf_admit(blocks, 1), PfAdmit::No);
        }
        s.wtoks.clear();
        // the head probes again and cannot pin its pages: the budget is full
        s.client_leased.0 = s.client_lease_budget().0;
        s.lease = 1;
        s.cause_begin();
        s.lease_pin_pages(1, &[1]);
        assert!(s.lease_starved);
        assert_eq!(s.wtoks.as_slice(), [crate::toks::tok_admit(0, 2)]);
        s.lease = 2;
        s.cause_begin();
        assert_eq!(
            s.pf_admit(32, 1),
            PfAdmit::Yes,
            "the starved head reserves nothing"
        );
        // the budget frees: the head probes, pins and reserves its place again
        s.client_leased.0 = 0;
        s.lease = 1;
        s.cause_begin();
        assert_eq!(s.pf_admit(head, 1), PfAdmit::No);
        assert!(s.pf_q.iter().all(|w| !w.starved));
        s.lease = 0;
        s.lease_release(1);
        s.lease_release(2);
        assert_eq!(s.pf_waiters(), 0);
    }

    /// A run starved under the client lease budget waits for `toks::tok_lease`, raised only by a client lease release:
    /// the budget must not move with the page pool's cap (a pool grant would add room without that wake).
    #[test]
    fn client_lease_budget_ignores_the_pool_cap() {
        let (mut st, _) = admission_store();
        let s = &mut st.shards[0];
        let budget = s.client_lease_budget();
        let cap = s.sh.state_mut().tree.cap();
        for c in [budget.0, 4 * cap] {
            s.sh.state_mut().tree.set_cap(c);
            assert_eq!(s.client_lease_budget(), budget, "cap {c}");
        }
        s.sh.state_mut().tree.set_cap(cap);
    }

    #[test]
    fn pf_admission_collection_teardown_removes_all_waiters() {
        use super::{PF_MAX_BLOCKS, PfAdmit};
        let (mut st, b) = admission_store();
        let cid = denc::types::CollT::Meta;
        let ids: Vec<_> = (0..3).map(|_| st.lease_open(&cid).unwrap()).collect();
        let s = &mut st.shards[0];
        assert!(s.pf_submit(b, 64, b));
        for id in ids {
            s.lease = id;
            assert_eq!(s.pf_admit(PF_MAX_BLOCKS, 1), PfAdmit::No);
        }
        st.lease_release_coll(&cid);
        assert_eq!(st.shards[0].pf_waiters(), 0);
        assert_eq!(st.leases_open(), 0);
    }

    /// The run cache and the data cache each borrow the tree page budget the tree has not allocated, at least half
    /// each (adr 0633 am. 5): after the other cache filled, and again after the tree grew into the budget, both give an
    /// overshoot back at the next sweep / driver pass, without an insertion of their own.
    #[test]
    fn borrowed_cache_shares_converge_without_insertions() {
        let disk = SimDisk::new(SimConfig::new(256 << 20));
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 1024,
            align_blocks: 1,
            omap_lsm: true,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
        let mut cfg = StoreCfg::default();
        cfg.shard.cache_pages = 1024;
        cfg.shard.data_floor_blocks = 64;
        let (mut st, _) = Store::mount(|| disk.queue(), SimClock::default(), cfg).unwrap();
        let blk = crate::BLK as u64;
        let floor = st.shards[0].sh.data_floor_blocks() * blk;
        // the first pass sizes the run cache from the lendable tree budget
        let mut acked = Vec::new();
        st.clk.t += 10_000_000;
        st.poll(&mut acked).unwrap();
        let run = |s: &ShardStore<SimDev>| {
            let (b, own, cap) = s.sh.run_cache_for_test().expect("omap engine");
            (b as u64, own as u64, cap as u64)
        };
        let dc = |s: &ShardStore<SimDev>| (s.dc.blocks() * blk).saturating_sub(floor);
        // the run cache's borrow of shares their owners leave unused (adr 0633 am. 6: memtable reserve, data floor) is
        // on top of the tree budget the two caches share: the convergence below is about the tree budget only
        let sl = |s: &ShardStore<SimDev>| s.sh.olsm_slack_for_test();
        // the run cache fills its cap: its own plus the whole lendable budget (the data cache holds nothing)
        let l = st.shards[0].sh.lendable();
        assert!(l > 16 * blk, "lendable {l}");
        let (bytes, own, cap) = run(&st.shards[0]);
        assert_eq!(cap, own + l + sl(&st.shards[0]));
        st.shards[0]
            .sh
            .fill_run_cache_for_test((cap - bytes) as usize / crate::BLK);
        assert_eq!(run(&st.shards[0]).0, cap);
        // the data cache fills its share (the run cache's lend falls to half)
        let n = st.shards[0].sh.data_floor_blocks() + st.shards[0].sh.data_cache_lend() / blk;
        for i in 0..n {
            st.shards[0]
                .dc
                .put(i, 1, bytes::Bytes::from(vec![0u8; crate::BLK]), vec![0]);
        }
        assert_eq!(dc(&st.shards[0]), st.shards[0].sh.data_cache_lend());
        assert!(
            (run(&st.shards[0]).0 - own).saturating_sub(sl(&st.shards[0])) + dc(&st.shards[0]) > l,
            "the shares overshoot before the pass"
        );
        // one sweep re-fits the data cache, then the run cache from the bytes it leaves
        st.clk.t += 10_000_000;
        st.poll(&mut acked).unwrap();
        let (l, rb, db) = (
            st.shards[0].sh.lendable(),
            (run(&st.shards[0]).0 - own).saturating_sub(sl(&st.shards[0])),
            dc(&st.shards[0]),
        );
        assert!(rb + db <= l, "run {rb} + data {db} over the lendable {l}");
        assert!(db <= st.shards[0].sh.data_cache_lend());
        assert!(rb <= run(&st.shards[0]).2 - own - sl(&st.shards[0]));
        // the tree grows into the lendable part (a smaller page budget under the same held pages): the sweep's two
        // fits follow it, the data cache first, the run cache from the bytes it leaves (the page exchange would
        // restore the budget here, so the fits run without it)
        let psz = st.shards[0].sh.tree_psz() as u64;
        let cap = st.shards[0].sh.state().tree.cap();
        st.shards[0]
            .sh
            .state_mut()
            .tree
            .set_cap(cap - (l / 2 / psz) as usize);
        let l2 = st.shards[0].sh.lendable();
        assert!(l2 < l);
        st.shards[0].pf_expire(st.clk.t + 10_000_000);
        st.shards[0].sh.olsm_fit_cache();
        let (rb, db) = (
            (run(&st.shards[0]).0 - own).saturating_sub(sl(&st.shards[0])),
            dc(&st.shards[0]),
        );
        assert!(rb + db <= l2, "run {rb} + data {db} over the lendable {l2}");
        assert!(db <= st.shards[0].sh.data_cache_lend());
        assert!(rb <= run(&st.shards[0]).2 - own - sl(&st.shards[0]));
    }

    /// A one-block read keeps its job, its run base and its result crcs on the stack: the ready-data path of
    /// `read_runs_inner` allocates no container for a 4K read and submits no device job for it. The device jobs are
    /// counted in the shard's own `stats` (`dbg::SYNC_CALLS` is a process-wide lab counter that the other test threads
    /// move as well); the last read below is outside the cache and must move the same counter by one, so the assertion
    /// above fails if the cached read ever turns into a device wait.
    #[test]
    fn a_one_block_read_allocates_no_containers() {
        let disk = SimDisk::new(SimConfig::new(64 << 20));
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 1024,
            align_blocks: 1,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
        let (_, dirs) = read_super(&mut disk.queue(), &mut SimClock::default()).unwrap();
        let (mut st, _) =
            Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default()).unwrap();
        let pba = dirs[0].data_start;
        let data = Bytes::from(vec![0x5au8; crate::BLK]);
        let crc = crate::codec::blk_crc(pba, &data);
        st.shards[0].dc.put(pba, 1, data, vec![crc]);
        let (sh, mut clk) =
            super::CoreClk::split(&mut st.shards, &mut st.clk, &mut st.next_sweep, 0);
        let mut out = [std::mem::MaybeUninit::<u8>::new(0); crate::BLK];
        let ios = sh.stats.read_ios;
        let n = crate::test_alloc::allocations(|| {
            let got = sh
                .read_runs_into(&mut clk, &[(pba, 1, 0)], &mut out, false)
                .unwrap();
            assert_eq!(got[..], [crc][..]);
        });
        assert_eq!(
            sh.stats.read_ios, ios,
            "the cached one-block read waited for the device"
        );
        // the descriptor and the check results are inline; at most one allocation (the served buffer) may remain
        assert!(n <= 1, "a one-block read allocated {n} times");
        // the same counter counts the device job of a read the cache cannot serve
        let mut cold = [std::mem::MaybeUninit::<u8>::new(0); crate::BLK];
        sh.read_runs_into(&mut clk, &[(pba + 64, 1, 0)], &mut cold, false)
            .unwrap();
        assert_eq!(
            sh.stats.read_ios,
            ios + 1,
            "a device read did not count as one"
        );
    }

    /// A tail entry shorter than one block (no producer makes one; sio refuses partial lengths) is dropped instead of
    /// underflowing `(n - 1) * BLK`; a tail of whole blocks still yields its last block.
    #[test]
    fn a_sub_block_tail_entry_is_dropped() {
        let disk = SimDisk::new(SimConfig::new(64 << 20));
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 1024,
            align_blocks: 1,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
        let (mut st, _) =
            Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default()).unwrap();
        let s = &mut st.shards[0];
        s.pf_retain = true;
        let mut t: crate::shard::Txn<Vec<u8>> = crate::shard::Txn::new(0);
        t.data.push((10, vec![7u8; 2 * crate::BLK]));
        t.data_crcs.push(smallvec::smallvec![1, 0x5a5a]);
        t.tails.push(0);
        t.data.push((20, vec![9u8; 100])); // shorter than one block
        t.data_crcs.push(smallvec::smallvec![2]);
        t.tails.push(1);
        assert_eq!(
            s.tail_blocks(&t)
                .into_iter()
                .map(|w| (w.pba, w.data, w.crcs[0]))
                .collect::<Vec<_>>(),
            vec![(11, Bytes::from(vec![7u8; crate::BLK]), 0x5a5a)]
        );
    }
}

#[cfg(test)]
mod slot_tests {
    //! The rolling read slot table: `ROLLING_READS` request sessions hold reads, the next one is refused (also when
    //! exactly `ROLLING_READS` are held, never `ROLLING_READS + 1`) and the first freed slot goes to the oldest waiter.
    use super::*;
    use crate::dev::SimClock;
    use crate::dev::sim::{SimConfig, SimDev, SimDisk};
    use crate::layout::{MkfsParams, mkfs};
    use crate::obj::StoreCfg;

    type S = ShardStore<SimDev>;

    fn shard() -> S {
        let mut sim = SimConfig::new(64 << 20);
        sim.jitter_ns = 0;
        let disk = SimDisk::new(sim);
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 256,
            align_blocks: 1,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
        let (mut st, _) =
            crate::obj::Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default())
                .unwrap();
        st.shards.remove(0)
    }

    /// `session` holds one completed, retained read (no device IO: nothing left to submit).
    fn retain(s: &mut S, session: (u64, u64)) {
        s.rolling.push(RollingRead {
            session: Some(session),
            media: false,
            used: true,
            runs: vec![(0, 1, 0)],
            by_pba: smallvec::smallvec![(0, 1)],
            shape: Shape::Flat(0),
            data: Vec::new(),
            segs: Vec::new(),
            crcs: crate::state::Crcs::new(),
            run: 1,
            off: 0,
            base: 0,
            jobs: smallvec::SmallVec::new(),
            error: None,
            epoch: s.sh.read_pin(),
            touched: s.now,
            decoded: None,
            waiting: false,
        });
    }

    /// `session` starts a run and takes a slot.
    fn hold(s: &mut S, session: (u64, u64)) {
        s.read_session(Some(session), true);
        assert!(s.rolling_room(), "session {session:?} takes a slot");
        retain(s, session);
    }

    fn queue(s: &S) -> Vec<(u64, u64)> {
        s.slot_waiters.iter().copied().collect()
    }

    /// Sessions that hold a rolling read (a slot), store-internal ones excluded.
    fn holders(s: &S) -> usize {
        s.rolling.iter().filter(|r| !own_session(r.session)).count()
    }

    #[test]
    fn a_full_table_refuses_the_next_session_and_serves_waiters_in_order() {
        let mut s = shard();
        for i in 0..ROLLING_READS {
            hold(&mut s, (10, i as u64));
        }
        assert_eq!(holders(&s), ROLLING_READS);
        assert_eq!(s.client_sessions(), ROLLING_READS, "no ticket yet");
        // the table is full: the next request is refused, not admitted as slot ROLLING_READS + 1
        let w1 = (20, 1);
        s.read_session(Some(w1), true);
        assert!(!s.rolling_room(), "a full table refuses a new session");
        assert_eq!(queue(&s), vec![w1], "the refused request waits in line");
        let w2 = (20, 2);
        s.read_session(Some(w2), true);
        assert!(
            !s.rolling_room(),
            "the second waiter waits behind the first"
        );
        assert_eq!(queue(&s), vec![w1, w2]);
        assert_eq!(
            s.client_sessions(),
            ROLLING_READS + 2,
            "the holders and both tickets"
        );
        // one holder goes: the slot goes to the oldest waiter, the other keeps waiting
        s.session_release((10, 0));
        assert_eq!(holders(&s), ROLLING_READS - 1);
        s.read_session(Some(w1), true);
        assert!(s.rolling_room(), "the freed slot goes to the first waiter");
        assert_eq!(queue(&s), vec![w2]);
        retain(&mut s, w1);
        s.read_session(Some(w2), true);
        assert!(!s.rolling_room(), "the table is full again");
        assert_eq!(queue(&s), vec![w2]);
        s.session_release((10, 1));
        s.read_session(Some(w2), true);
        assert!(s.rolling_room(), "the second waiter is served next");
        assert!(queue(&s).is_empty());
    }

    #[test]
    fn cancelling_the_head_ticket_wakes_its_successor_without_a_read_release() {
        let mut s = shard();
        // A free slot exists but w2 cannot overtake w1. Cancelling w1 must provide the wake even with no IO in flight.
        let w1 = (20, 1);
        let w2 = (20, 2);
        s.slot_waiters.extend([w1, w2]);
        s.read_session(Some(w2), true);
        assert!(!s.rolling_room());
        s.read_session(None, true);
        s.woke = false;
        s.session_release(w1);
        assert!(s.woke);
        s.read_session(Some(w2), true);
        assert!(s.rolling_room());
        s.read_session(None, false);
        assert!(s.slot_waiters.is_empty());
    }

    #[test]
    fn releasing_an_outer_request_does_not_close_or_resurrect_a_nested_run() {
        let mut s = shard();
        let request = (20, 1);
        let nested = (STAGE_SESSION, 7);
        s.read_session(Some(request), true);
        s.list_whole = true;
        s.pass_listed = 17;
        retain(&mut s, request);
        s.read_session(Some(nested), true);
        s.session_release(request);
        assert_eq!(s.session_context(), Some(nested));
        s.read_session(None, false);
        assert_eq!(s.session_context(), None);
        assert!(!s.list_whole);
        assert_eq!(s.pass_listed, 0);
        s.read_session(None, false); // close the released request's run
        assert!(s.outer.is_empty());
        assert_eq!(s.client_sessions(), 0);
    }

    #[test]
    fn releasing_the_current_request_keeps_its_matching_stack_pop() {
        let mut s = shard();
        let outer = (STAGE_SESSION, 7);
        let request = (20, 1);
        s.read_session(Some(outer), true);
        s.list_whole = true;
        s.pass_listed = 17;
        s.read_session(Some(request), true);
        s.session_release(request);
        s.read_session(None, false);
        assert_eq!(s.session_context(), Some(outer));
        assert!(s.list_whole);
        assert_eq!(s.pass_listed, 17);
        s.read_session(None, false);
        assert!(s.outer.is_empty());
    }

    /// A holder may add reads while the table is full (it owns a slot); a FIFO head's own session never waits.
    #[test]
    fn a_holder_and_the_fifo_head_are_never_refused() {
        let mut s = shard();
        for i in 0..ROLLING_READS {
            hold(&mut s, (10, i as u64));
        }
        s.read_session(Some((10, 0)), true);
        assert!(s.rolling_room(), "a session that holds a read may add one");
        s.read_session(Some((STAGE_SESSION, 7)), true);
        assert!(s.rolling_room(), "the FIFO head's own session never waits");
    }
}

#[cfg(test)]
#[path = "slowio_tests.rs"]
mod slowio_tests;
