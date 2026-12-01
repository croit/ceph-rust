// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Local persistence seam: typed store mutations emitted by the PG machinery, the abstract
//! [`PgStoreOps`] trait the NVMe store implements, and an in-memory implementation ([`MemStore`])
//! used by tests and dev tools (adr 0008: info + log + missing + data change commit atomically).

use denc::types::{CollT, Eversion, Ghobject, Hobject, PgT, SpgT};
use pgwire::{LogDup, LogEntry, MissingItem, PastIntervals, PgInfo, PgLog, PgMissing};
use replwire::{
    ObjectInfo, ObjectRecoveryInfo, ObjectRecoveryProgress, PushOp, SnapSet, Transaction, TxnOp,
};
use std::collections::{BTreeMap, BTreeSet};

/// One mutation of a PG's local durable state. A [`StoreTxn`] applies all-or-nothing.
#[derive(Debug, Clone, PartialEq)]
pub enum StoreOp {
    /// Cache the device runs of this candidate at submit; local hint, never replicated.
    CacheWrite {
        soid: Hobject,
        id: u64,
    },
    /// Create the PG collection + pgmeta (idempotent).
    CreatePg,
    /// Remove every object, the pgmeta and the collection of the PG. `pool_gone`: the PG's pool was deleted (its
    /// objects exist nowhere else): the removal releases their dedup links (UNREF queue, doc/spec/dedup-linking.md 8).
    /// A stray PG (the objects live elsewhere) or a merge source removes with `false`.
    RemovePg {
        pool_gone: bool,
    },
    /// Last map epoch this PG processed (boot-time map selection).
    PutEpoch(u32),
    /// Full `pg_info_t` (incl. history, stats).
    PutInfo(Box<PgInfo>),
    /// Clear local WAL tail incidents with the committed backfill finish.
    WalTailLossComplete,
    PutPastIntervals(Box<PastIntervals>),
    /// Append entries to the log (ascending, newer than head). Head := last entry version.
    LogAppend(Vec<LogEntry>),
    /// [`StoreOp::LogAppend`] of a replicated client write: the entries only; the persisted `_loghead` is NOT touched (the
    /// PG writes it with a [`StoreOp::LogSetHead`] whenever it writes `info`, see `Pg::info_adv`; `PersistedPg::normalize`
    /// and `meta::load` derive a stale head from the newest entry).
    LogAppendFast(Vec<EncLogEntry>),
    /// Trim the log to `to`: tail := max(tail, to); the entries `<= to` become dup records (their own and one per extra
    /// request id, [`LogEntry::dups`]) and every dup record below `dups_from` is dropped (`None`: all). `skipped` = the
    /// version range of the trimmed entries that did NOT become dup records ([`crate::plog::Trimmed::skipped`]): not a
    /// dup, so a store that keeps trimmed entries as its dup source drops that key range. The persisted form is up to the
    /// store: the PG sends no dup records, a store keeps the trimmed entries as the dup source.
    LogTrim {
        to: Eversion,
        dups_from: Option<Eversion>,
        skipped: Option<(Eversion, Eversion)>,
        /// `to` is above the persisted tail (a PG trims forward only): the store sets the tail without reading it.
        tail_up: bool,
    },
    /// Remove entries with `version.version > to.version`; head := `to`; rollback bounds clamped.
    LogRewind {
        to: Eversion,
    },
    /// Set the log head (and the rollback bounds) without touching entries: the head may be newer than the last
    /// entry (after a PG split the head is the parent's, the entries only those of the child).
    LogSetHead(Eversion),
    /// EC: set the log head only; `can_rollback_to` / `rollback_info_trimmed_to` stay as persisted (the persisted crt
    /// equals the PG's in-memory one, adr 0777-ec-dedup-source-linking 5).
    LogSetHeadKeep(Eversion),
    /// Replace the whole log (claim / backfill reset).
    LogReplace(Box<PgLog>),
    /// Replace the dup list.
    LogDups(Vec<LogDup>),
    /// Missing-set delta: `Some(item)` = set, `None` = remove.
    Missing(Vec<(Hobject, Option<MissingItem>)>),
    /// Drop the whole missing set; `may_include_deletes` flag stored.
    MissingClear {
        may_include_deletes: bool,
    },
    /// Apply a primary client write or replica repop (debt-eligible client OMAP operations).
    /// Object-store transaction (replwire wire form: v9 in `data` with empty `middle`,
    /// or v10 `middle`+`data`). Collection ids inside refer to this PG.
    ApplyTxn {
        middle: bytes::Bytes,
        data: bytes::Bytes,
    },
    /// Recovery/backfill/repair materialisation: exempt from new-client debt admission.
    RecoveryTxn {
        middle: bytes::Bytes,
        data: bytes::Bytes,
    },
    /// Receive-pass block crcs of the `data` of the `ApplyTxn` right before (a replica's repop blob, grid at the
    /// payload, adr 0061 am. 7): the store reuses them instead of a crc pass. Purely a hint; ignored by every apply.
    TxnHint(crc::CrcHint),
    /// Same as `ApplyTxn` for the LOCAL skeleton form of a client write (`replwire::Transaction::encode_v9_split`):
    /// `skel` has the large write payloads out of line in `refs` (op order). Never goes on a wire.
    ApplyTxnSplit {
        skel: bytes::Bytes,
        refs: Vec<bytes::Bytes>,
        /// Known crcs of `refs` (receive-pass block crcs, adr 0061 am. 4): the store reuses them instead of a crc pass.
        /// May be empty or cover only some refs.
        hints: Vec<crc::CrcHint>,
    },
    /// Remove one object (head or clone or temp) if present. A clone also leaves the SnapMapper.
    RemoveObject(Hobject),
    /// Free the data of the PG's live object (EC: this shard's) when it holds the dedup link attr
    /// (`denc::dedup::LINK_ATTR`), decided on the state the txn left so far: every data block goes, the size stays, the
    /// store marks it punched (adr 0777-ec-dedup-source-linking 5, 6; store `TOp::LinkPunch`). Otherwise (no object, no
    /// link attr) nothing.
    LinkPunch(Hobject),
    /// SnapMapper mutations (spec snaptrim 4), applied in the same txn as the object change they belong to.
    SnapMap(Vec<crate::snaps::MapOp>),
    /// PG split, executed FIRST (whatever its position in the txn): carve every child out of this PG's
    /// collection (objects with `hash & (2^bits-1) == child seed`, temp objects stay), create the child PGs with
    /// their complete persisted state, and set this collection's bits. A child that already exists (redo after a
    /// crash) is left untouched; only the parent's copies of its objects are dropped. Idempotent.
    SplitOut {
        /// `split_bits(parent, new pg_num)` for the parent collection.
        parent_bits: u32,
        children: Vec<SplitChild>,
    },
    /// EC: append entries like `LogAppend` but leave `can_rollback_to` / `rollback_info_trimmed_to` untouched (head :=
    /// last entry). Replicated pools never use this (adr 0040).
    LogAppendKeep(Vec<LogEntry>),
    /// EC: set BOTH rollback cursors absolutely (`can_rollback_to`, `rollback_info_trimmed_to`); head unchanged. Later
    /// ops of the same txn win. The stash cleanup itself is a [`StoreOp::Shard`] in the same txn.
    LogCursors {
        can_rollback_to: Eversion,
        rollback_info_trimmed_to: Eversion,
    },
    /// EC hint, no write: the persisted `_loghead` (head, `can_rollback_to`, `rollback_info_trimmed_to`) at this point of
    /// the txn equals this triple (the PG's in-memory log). Lets the store skip the `_loghead` read-back of a later
    /// `LogAppendKeep` / `LogCursors` (adr 0160 am. 2). Ignored when the store already knows the value from an earlier
    /// op of the txn; debug builds check it against the stored value.
    LogHeadIs(Eversion, Eversion, Eversion),
    /// EC: shard-object mutations (stash/rollback), see [`ShardOp`]. Objects are `ghobject{soid, gen, shard of the PG}`.
    Shard(Vec<ShardOp>),
    /// PG merge (this PG is the target), executed FIRST: absorb every object of each source PG collection (absent
    /// source = skipped), then remove the sources completely (after this txn is durable), set the collection bits.
    /// Idempotent.
    MergeIn {
        sources: Vec<SpgT>,
        bits: u32,
    },
}

impl StoreOp {
    /// May change an object of the PG (data, attrs, omap, existence): everything but the PG's own metadata (info,
    /// log, missing set, SnapMapper). Unknown = yes (adr 0160 D5: an object-state cache is dropped on these).
    pub fn touches_objects(&self) -> bool {
        !matches!(
            self,
            StoreOp::CacheWrite { .. }
                | StoreOp::CreatePg
                | StoreOp::PutEpoch(_)
                | StoreOp::PutInfo(_)
                | StoreOp::WalTailLossComplete
                | StoreOp::PutPastIntervals(_)
                | StoreOp::LogAppend(_)
                | StoreOp::LogAppendFast(_)
                | StoreOp::LogTrim { .. }
                | StoreOp::LogRewind { .. }
                | StoreOp::LogSetHead(_)
                | StoreOp::LogSetHeadKeep(_)
                | StoreOp::LogReplace(_)
                | StoreOp::LogDups(_)
                | StoreOp::Missing(_)
                | StoreOp::MissingClear { .. }
                | StoreOp::TxnHint(_)
                | StoreOp::SnapMap(_)
                | StoreOp::LogAppendKeep(_)
                | StoreOp::LogCursors { .. }
                | StoreOp::LogHeadIs(..)
        )
    }
}

/// Deferred write-time dedup records of a PG (doc/spec/dedup-collection.md 13): present when the pool collects and the
/// store takes candidates; the size window of collection. Zero filtering belongs to the background job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DedupWriteCfg {
    /// `flashstore_dedup_min_object_size`.
    pub min: u64,
    /// The linkable cap.
    pub max: u64,
}

/// Admission ticket for a whole-object write. Contains no payload and pins no ingress or cache memory.
#[derive(Debug, Clone)]
pub struct DedupTicket {
    pub id: u64,
    pub len: u64,
    reservation: Option<std::sync::Arc<DedupReservation>>,
}

impl DedupTicket {
    pub fn new(len: u64) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Self {
            id: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            len,
            reservation: None,
        }
    }

    pub fn reserve(len: u64, unhash: &std::sync::Arc<std::sync::atomic::AtomicU64>) -> Self {
        use std::sync::atomic::Ordering::Relaxed;
        let mut ticket = Self::new(len);
        unhash.fetch_add(len, Relaxed);
        ticket.reservation = Some(std::sync::Arc::new(DedupReservation {
            unhash: unhash.clone(),
            remaining: len.into(),
        }));
        ticket
    }

    pub fn hashed(&self, len: u64) {
        if let Some(r) = &self.reservation {
            r.release(len);
        }
    }
}

impl PartialEq for DedupTicket {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && self.len == other.len
    }
}

impl Eq for DedupTicket {}

/// A write may be abandoned before its durable handoff. The last owner releases its remaining charge.
#[derive(Debug)]
struct DedupReservation {
    unhash: std::sync::Arc<std::sync::atomic::AtomicU64>,
    remaining: std::sync::atomic::AtomicU64,
}

impl DedupReservation {
    fn release(&self, len: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        let remaining = self.remaining.fetch_sub(len, Relaxed);
        let total = self.unhash.fetch_sub(len, Relaxed);
        debug_assert!(remaining >= len && total >= len);
    }
}

impl Drop for DedupReservation {
    fn drop(&mut self) {
        let remaining = *self.remaining.get_mut();
        if remaining != 0 {
            self.release(remaining);
        }
    }
}

/// Largest admitted object, also limited to one eighth of the configured written-cache ceiling.
pub const DEDUP_COPY_MAX: u64 = 4 << 20;

/// A candidate for a deferred dedup record (doc/spec/dedup-collection.md 13): the whole object a primary wrote or pulled,
/// its `oi.version` and its cache admission ticket. The record is made only if the object still is this version when cached bytes are hashed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupCand {
    pub soid: Hobject,
    pub ev: Eversion,
    pub data: DedupTicket,
}

/// Mutation of one shard object of an EC PG at a generation (`generation == u64::MAX` = the live object, otherwise a stash).
/// All ops are no-ops on a missing source (never an error: rollback must be re-runnable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShardOp {
    Remove {
        soid: Hobject,
        generation: u64,
    },
    /// Rename inside the PG collection (replaces an existing destination).
    Rename {
        soid: Hobject,
        from_gen: u64,
        to_gen: u64,
    },
    Truncate {
        soid: Hobject,
        generation: u64,
        size: u64,
    },
    /// `None` value = remove the attribute.
    SetAttrs {
        soid: Hobject,
        generation: u64,
        attrs: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    },
    /// Copy `[off, off+len)` (same offsets) from one generation of the object to another; the destination is created
    /// when absent.
    CloneRange {
        soid: Hobject,
        from_gen: u64,
        to_gen: u64,
        off: u64,
        len: u64,
    },
    /// Mode O EC_OMAP roll-forward (ec-optimized.md 12.2) on one generation: header, clear, then updates in order.
    /// No-op when that generation does not exist (crash re-run, object removed meanwhile).
    Omap {
        soid: Hobject,
        generation: u64,
        omap: ec::moddesc::EcOmap,
    },
}

/// One child of a [`StoreOp::SplitOut`].
#[derive(Debug, Clone, PartialEq)]
pub struct SplitChild {
    pub spg: SpgT,
    /// `split_bits(child, new pg_num)`: the child owns objects with `hash & (2^bits-1) == child seed`.
    pub bits: u32,
    /// Complete durable state of the child at the split epoch.
    pub state: Box<PersistedPg>,
}

/// Ordered mutations applied atomically.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StoreTxn {
    pub ops: Vec<StoreOp>,
}
impl StoreTxn {
    pub fn push(&mut self, op: StoreOp) {
        self.ops.push(op);
    }
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
    pub fn take(&mut self) -> StoreTxn {
        StoreTxn {
            ops: std::mem::take(&mut self.ops),
        }
    }
}

/// Everything a PG reloads at boot.
#[derive(Debug, Clone, PartialEq)]
pub struct PersistedPg {
    pub info: PgInfo,
    pub log: PgLog,
    pub missing: PgMissing,
    pub past_intervals: PastIntervals,
    /// Last map epoch the PG processed.
    pub epoch: u32,
    /// The stored `info`'s `num_bytes` is the PG's logical count (head sizes + clone unique bytes, adr 0781). Absent
    /// in state written by a build that never maintained the counter.
    pub bytes_counted: bool,
}

/// A log entry as the store writes it: its version (the key) and its encoding (`denc` of the `LogEntry`, the value).
/// Built once by the PG (a replica keeps the bytes of the repop, the primary those it sends): the store copies no entry
/// and encodes none.
#[derive(Debug, Clone, PartialEq)]
pub struct EncLogEntry {
    pub version: Eversion,
    pub bl: bytes::Bytes,
}

impl EncLogEntry {
    pub fn of(e: &LogEntry) -> EncLogEntry {
        EncLogEntry {
            version: e.version,
            bl: denc::to_vec(e).expect("log entry encodes").into(),
        }
    }
    pub fn entry(&self) -> denc::Result<LogEntry> {
        denc::from_slice(&self.bl)
    }
}

impl PersistedPg {
    /// Bring the head and the log-progress fields of `info` up to the log. On a store with lazy PG info a client write
    /// persists its log entries in its own txn but neither `_loghead` nor `_info` (`Pg::info_adv`): after a crash both may
    /// lag the log by the writes since their last write (every other info change is written with its txn).
    /// `last_update` is the log head, `last_user_version` the newest of the entries, `log_tail` the log's, `last_complete`
    /// the last update when nothing is missing (a PG with missing objects always persists `info` with the write).
    pub fn normalize(&mut self) {
        // `_loghead` lags the entries of `LogAppendFast`: the head is the newest entry (replicated appends: rollback bounds =
        // head); a log trimmed empty ends at its tail
        let l = &mut self.log;
        let h = l.log.back().map_or(l.tail, |e| e.version);
        if h > l.head {
            (l.head, l.can_rollback_to, l.rollback_info_trimmed_to) = (h, h, h);
        }
        if self.log.head > self.info.last_update {
            self.info.last_update = self.log.head;
            // the stats of the writes since the last info write are not in `_info` (a replica takes them from the repops):
            // marked like a split child, the next scrub recounts them; a classic primary adopting this info as authoritative
            // then knows they are approximate
            self.info.stats.stats_invalid = true;
        }
        if self.log.tail > self.info.log_tail {
            self.info.log_tail = self.log.tail;
        }
        if let Some(uv) = self.log.log.iter().map(|e| e.user_version).max() {
            self.info.last_user_version = self.info.last_user_version.max(uv);
        }
        if self.missing.missing.is_empty() && self.info.last_complete < self.info.last_update {
            self.info.last_complete = self.info.last_update;
        }
        // A stored info without the counted marker (a build before adr 0781) carries a `num_bytes` that was never the
        // logical count (the store's onode-size sum, a full clone each): marked invalid so the next scrub recounts it.
        // The marker rides on every info write, so the flag is raised once per stored state and then persisted with the
        // value instead of being re-derived on every load.
        if !self.bytes_counted {
            self.info.stats.stats_invalid = true;
            self.bytes_counted = true;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreReadError {
    /// Object absent.
    NoObject,
    /// Object present but its object_info / SnapSet / index entry is missing or undecodable (local damage).
    Corrupt,
    /// Version on disk differs from the requested one.
    VersionMismatch,
    /// The store failed to read (EIO, checksum, ...).
    Io,
    /// Not an error: the read needs store loads, submitted now (a cold page or block, a parked txn or unacked data of the
    /// object). Only inside [`PgStoreOps::reads_later`]: the caller keeps its work and runs it again after a store wake
    /// (adr 0756 form R). Never damage, never absent.
    Later,
}

/// Result of [`PgStoreOps::list_objects`]: absent, corrupt and unreadable are distinct (never conflate them: a
/// listing is the base of backfill removal decisions, adr 0042 / peering.md 7.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObjListing {
    /// Healthy objects with their version.
    pub objs: Vec<(Hobject, Eversion)>,
    /// Objects present in the store whose object_info is damaged: never pushed, never counted as absent.
    pub corrupt: Vec<Hobject>,
    /// Next unlisted object (`Hobject::MAX()` = exhausted).
    pub next: Hobject,
}

impl ObjListing {
    pub fn empty() -> Self {
        ObjListing {
            next: Hobject::MAX(),
            ..Default::default()
        }
    }
    /// Highest object of the listing, healthy or corrupt.
    pub fn last(&self) -> Option<&Hobject> {
        match (self.objs.last(), self.corrupt.last()) {
            (Some((a, _)), Some(b)) => Some(a.max(b)),
            (Some((a, _)), None) => Some(a),
            (None, b) => b,
        }
    }
    /// All names in order (healthy + corrupt).
    pub fn names(&self) -> Vec<Hobject> {
        let mut v: Vec<Hobject> = self
            .objs
            .iter()
            .map(|(h, _)| h.clone())
            .chain(self.corrupt.iter().cloned())
            .collect();
        v.sort();
        v
    }
}

/// The NVMe store as seen by the PG machinery. Reads are synchronous queries (the real store
/// serves them from its caches/index or the driver wraps its async reads); writes arrive as
/// `Action::Persist` and are applied by [`PgStoreOps::submit`].
/// Pool options `compression_*` (pool_opts keys 6..10); empty string / 0 = unset (the OSD default applies).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PoolCompOpts {
    pub mode: String,
    pub algorithm: String,
    pub required_ratio: f64,
    pub min_blob: u64,
    pub max_blob: u64,
}

/// A piece of a still arriving payload written ahead ([`PgStoreOps::pre_write`], adr 0477): opaque store handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreTicket {
    pub shard: u32,
    pub id: u64,
}

/// Run the `warm*` probes `f` under residency lease `lease` (0 = none, run as is).
pub(crate) fn with_lease<R>(store: &impl PgStoreOps, lease: u64, f: impl FnOnce() -> R) -> R {
    if lease == 0 {
        return f();
    }
    store.lease_use(lease);
    let r = f();
    store.lease_use(0);
    r
}

/// Run the EC store reads of `f` in form R (adr 0756 step 8): without waiting for the device under residency lease
/// `lease` ([`PgStoreOps::reads_later`]), as one run of the lease's read session when `session`
/// ([`PgStoreOps::lease_session`]; a lease of 0 has none), refused as a whole ([`PgStoreOps::reads_refusable`]).
pub(crate) fn run_reads<S: PgStoreOps, R>(
    store: &S,
    lease: u64,
    session: bool,
    f: impl FnOnce() -> R,
) -> Result<R, StoreReadError> {
    store.reads_later(lease, || {
        if session {
            store.lease_session(lease, || store.reads_refusable(f))
        } else {
            store.reads_refusable(f)
        }
    })
}

pub trait PgStoreOps {
    /// Receiver-side pre-write (adr 0477): write `piece` (whole 4 KiB blocks of a large write payload for `spg` that is
    /// still arriving, memory nobody writes again) to free blocks now. A later txn of `spg` whose data run starts at the
    /// piece's first byte takes those blocks instead of writing; an unclaimed piece is returned when that txn stages or
    /// by [`pre_release`](Self::pre_release). Nothing references the blocks before such a txn commits. `None` = not
    /// written ahead (default: stores without it).
    fn pre_write(&self, _spg: SpgT, _piece: &bytes::Bytes) -> Option<PreTicket> {
        None
    }
    /// Bytes of a pre-write piece (one store data run: a txn claims a piece cut on its grid whole); 0 = this store
    /// does not write ahead.
    fn pre_piece(&self) -> usize {
        0
    }
    /// A write of `pool` stores its payload raw, so a piece written ahead can be claimed (a compressing pool stores
    /// through the codec: nothing would claim it). Default false: stores without pre-write.
    fn pre_pool(&self, _pool: u64) -> bool {
        false
    }
    /// Count of pieces that stopped being open (taken by a txn or released) so far: while it does not move, every
    /// open ticket is still open.
    fn pre_closed(&self) -> u64 {
        0
    }
    /// The piece of `t` is still open: not taken by a txn, not released (its holder must release it when its frame is
    /// gone). False for stale tickets.
    fn pre_open(&self, _t: PreTicket) -> bool {
        false
    }
    /// The frame of a pre-written piece is gone (crc failure, connection loss, op dropped or done): return the piece's
    /// blocks unless a txn claimed them. Stale tickets are ignored.
    fn pre_release(&self, _t: PreTicket) {}
    /// The loaded PG has an unresolved WAL tail incident.
    fn wal_tail_loss_pending(&self, _spg: SpgT) -> bool {
        false
    }
    fn list_pgs(&self) -> Vec<SpgT>;
    /// [`Self::list_pgs`] as queued work for a runtime caller (adr 0756 step 13): run inside
    /// [`Self::reads_later`], `Later` = a store load of the collection index was submitted, call again after a store
    /// wake. Boot keeps the blocking form.
    fn list_pgs_later(&self) -> Result<Vec<SpgT>, StoreReadError> {
        Ok(self.list_pgs())
    }
    fn load_pg(&self, spg: SpgT) -> Option<PersistedPg>;
    /// [`Self::load_pg`] as queued work for a runtime caller (adr 0756 step 13): the PG set queues the load of a PG it
    /// adopts on a map change (a migration import, a dedup guard release, a pool served again); `Later` = a metadata
    /// page load was submitted, the PG stays in its loading state and its messages wait until a store wake runs the
    /// load again. Boot and mount keep the blocking form.
    fn load_pg_later(&self, spg: SpgT) -> Result<Option<PersistedPg>, StoreReadError> {
        Ok(self.load_pg(spg))
    }
    /// [`Self::list_temps`] as queued work (adr 0756 step 13), same contract as [`Self::load_pg_later`].
    fn list_temps_later(&self, spg: SpgT) -> Result<Vec<Hobject>, StoreReadError> {
        Ok(self.list_temps(spg))
    }
    /// Fully decode a duplicate boot candidate without poisoning the store on a bad copy.
    /// The caller retains the result and arbitrates only after every candidate core has replied.
    fn boot_load_pg(&self, spg: SpgT) -> Result<Option<PersistedPg>, String> {
        Ok(self.load_pg(spg))
    }
    /// Metadata completeness and epoch of a stored PG. This does not validate its log.
    /// A store can read only the completeness keys; boot must fully load duplicate candidates before deletion.
    fn pg_epoch(&self, spg: SpgT) -> Option<u32> {
        self.load_pg(spg).map(|p| p.epoch)
    }
    /// Size + object_info + snapset of an object for building recovery pushes. Errors are typed: `NoObject` (absent),
    /// `Corrupt` (present, damaged oi/snapset), `Io` (read failed).
    fn recovery_info_checked(
        &self,
        spg: SpgT,
        soid: &Hobject,
    ) -> Result<ObjectRecoveryInfo, StoreReadError>;
    /// [`Self::recovery_info`] collapsed to "usable copy or not": ONLY for callers where every failure means "cannot
    /// push this object" (never derive a deletion or an absence from `None`).
    fn recovery_info(&self, spg: SpgT, soid: &Hobject) -> Option<ObjectRecoveryInfo> {
        self.recovery_info_checked(spg, soid).ok()
    }
    /// Does the object hold MORE than `limit` omap keys? (`Err` = unknown: absent, unreadable, or
    /// [`StoreReadError::Later`] inside [`PgStoreOps::reads_later`].) Omap keys are not counted (adr 0610): the store
    /// answers by a bounded cursor scan of at most `limit + 1` keys. Backfill uses it to give heavy objects (a push of
    /// more than one chunk) a batch of their own.
    fn omap_keys_over(&self, spg: SpgT, soid: &Hobject, limit: u64)
    -> Result<bool, StoreReadError>;
    /// Next push chunk of `ri` after `before` (spec replication.md 6.3). `ri.size` is final.
    fn build_push(
        &self,
        spg: SpgT,
        ri: &ObjectRecoveryInfo,
        before: &ObjectRecoveryProgress,
        max_chunk: u64,
        max_omap_entries: usize,
    ) -> Result<PushOp, StoreReadError>;
    /// Objects of the PG in hobject order starting at `begin` (inclusive), skipping pgmeta and
    /// temp objects: at least `min` (if available) and at most `max`; returns the list and the
    /// next unlisted object (`Hobject::MAX()` when exhausted). Objects with a damaged object_info are reported in
    /// `corrupt`; a read error is `Err` (never a partial list).
    fn list_objects(
        &self,
        spg: SpgT,
        begin: &Hobject,
        min: usize,
        max: usize,
    ) -> Result<ObjListing, StoreReadError>;
    /// Temp objects of the PG (recovery / copy staging) the store still holds: leftovers of a crash. The PG removes
    /// them at its first interval, like the temps it made itself.
    fn list_temps(&self, _spg: SpgT) -> Vec<Hobject> {
        Vec::new()
    }
    /// Version (oi.version) of an object. Typed: `NoObject` = absent (a new object), `Corrupt` / `Io` = unknown
    /// (never treat as absent: a write must not log prior version 0'0 for an object that exists).
    fn object_version(&self, spg: SpgT, soid: &Hobject) -> Result<Eversion, StoreReadError>;
    /// Local copy placement of an object, for the lab `object_blocks` command (adr 0787-lab-object-blocks, TEST ONLY):
    /// its size and either the inline-data marker or its data extents with the device identity and block addresses.
    /// `Ok(None)` = no such object on this OSD. [`StoreReadError::Later`] = a metadata page was loaded (its read is
    /// submitted): ask again after a store wake; the call itself never waits. Default: `Ok(None)` (stores without
    /// extents).
    #[cfg(feature = "lab-object-blocks")]
    fn object_blocks(
        &self,
        _spg: SpgT,
        _soid: &Hobject,
    ) -> Result<Option<ObjectBlocks>, StoreReadError> {
        Ok(None)
    }
    /// Logical bytes of the punched dedup links among `object_stats` bytes (their data lives in a master: nothing allocated here;
    /// pool statfs `allocated` excludes them, `data_stored` and PG stats keep them). Default: none.
    fn link_bytes(&self, _spg: SpgT) -> u64 {
        0
    }
    /// Objects of the PG that are dedup links, punched or not (the PG holds links while non-zero). Default: none.
    fn link_objs(&self, _spg: SpgT) -> u64 {
        0
    }
    /// May any PG of this store hold links (`false`: [`Self::link_objs`] is 0 for every PG; a cheap check before a
    /// sweep). Default: no links.
    fn may_hold_links(&self) -> bool {
        false
    }
    /// `(num_objects, num_bytes)` for stats.
    fn object_stats(&self, _spg: SpgT) -> (u64, u64) {
        (0, 0)
    }
    /// `(physical bytes, logical bytes)` of the PG's compressed extents (adr 0059 am. 1; statfs `data_compressed*`).
    fn compress_stats(&self, _spg: SpgT) -> (u64, u64) {
        (0, 0)
    }
    /// Start a fresh scrub chunk, discarding any abandoned digest/media continuation.
    fn reset_scrub(&self, _spg: SpgT) {}

    /// One slice of the replica scrub map over `[start, end)` (spec scrub.md 3): at most `max_objects` objects, and
    /// (deep) stop after about `max_bytes` of object data (at least one object per slice). `next` continues. A form R
    /// read (adr 0756 step 9): [`StoreReadError::Later`] = refused for a store load (the caller keeps its chunk cursor
    /// and runs the slice again after a store wake); a slice never answers a refusal as `part.error` / `stat_error`.
    fn build_scrub_map(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
        deep: bool,
        max_objects: usize,
        max_bytes: u64,
    ) -> Result<crate::scrub::ScrubPart, StoreReadError>;
    /// EC sub-read: bytes `[off, off+len)` of the LIVE shard object (short read at EOF, empty past EOF) and the stored
    /// object size. `Err` = negative errno (-2 absent, -5 I/O).
    fn ec_read(
        &self,
        _spg: SpgT,
        _soid: &Hobject,
        _off: u64,
        _len: u64,
    ) -> Result<(Vec<u8>, u64), i32> {
        Err(-95)
    }
    /// [`Self::ec_read`] plus `crc32c(!0, bytes)` when the store knows it without a pass (whole verified blocks).
    fn ec_read_crc(
        &self,
        spg: SpgT,
        soid: &Hobject,
        off: u64,
        len: u64,
    ) -> Result<(Vec<u8>, u64, Option<u32>), i32> {
        self.ec_read(spg, soid, off, len).map(|(d, s)| (d, s, None))
    }
    /// [`Self::ec_read_crc`] as pieces in order (their concatenation is the data), each with `crc32c(!0, piece)` when the
    /// store knows it without a pass. A store that holds verified device / prefetch buffers hands them by reference (no
    /// copy; the replicated read path does the same, adr 0043 am. 13). Default: the one copied buffer.
    #[expect(clippy::type_complexity)]
    fn ec_read_shared(
        &self,
        spg: SpgT,
        soid: &Hobject,
        off: u64,
        len: u64,
    ) -> Result<(Vec<(bytes::Bytes, Option<u32>)>, u64), i32> {
        self.ec_read_crc(spg, soid, off, len).map(|(d, s, c)| {
            let p = if d.is_empty() {
                Vec::new()
            } else {
                vec![(bytes::Bytes::from(d), c)]
            };
            (p, s)
        })
    }
    /// EC sub-read: every xattr of the live shard object (names as stored). `Err` = negative errno.
    fn ec_getattrs(&self, _spg: SpgT, _soid: &Hobject) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, i32> {
        Err(-95)
    }
    /// One xattr of the live shard object (`Ok(None)` = attr absent). Default: from [`Self::ec_getattrs`].
    fn ec_getattr(&self, spg: SpgT, soid: &Hobject, name: &[u8]) -> Result<Option<Vec<u8>>, i32> {
        self.ec_getattrs(spg, soid).map(|mut a| a.remove(name))
    }
    /// Mode O sub-read (ec-optimized.md 12.3): omap header of the live shard object.
    fn ec_omap_header(&self, _spg: SpgT, _soid: &Hobject) -> Result<Vec<u8>, i32> {
        Err(-95)
    }
    /// Mode O sub-read: omap entries after the cursor (ascending) until `max_entries` or about `max_bytes`
    /// ([`crate::ecopt::omap_batch`]); `true` = no more entries follow. `after`: `None` = from the first key (the empty
    /// key included), `Some(k)` = keys strictly greater than `k` (`Some(b"")` skips only the empty key).
    #[expect(clippy::type_complexity)]
    fn ec_omap_read(
        &self,
        _spg: SpgT,
        _soid: &Hobject,
        _after: Option<&[u8]>,
        _max_bytes: u64,
        _max_entries: usize,
    ) -> Result<(Vec<(Vec<u8>, Vec<u8>)>, bool), i32> {
        Err(-95)
    }
    /// EC: one batch of the stash objects `(hobject, generation)` of the PG (generation != NO_GEN), the input of the
    /// stash GC at activation (adr 0040): from where `cur` stopped, at most `batch` objects, and whether the listing
    /// ended (adr 0756 step 13, form R like [`Self::mig_pgs`]). [`StoreReadError::Later`] = refused for a store load,
    /// `cur` keeps its place and the batch runs again after a store wake (under the residency lease of the run,
    /// [`Self::reads_later`], the pages it missed stay); a store error ends the listing with what the batch read, as
    /// the blocking listing did (only stash objects no log entry accounts for are removed, so a short listing deletes
    /// less, never more). Default: no stash.
    fn ec_list_stash(
        &self,
        _spg: SpgT,
        _cur: &mut StashCursor,
        _batch: usize,
    ) -> Result<(Vec<(Hobject, u64)>, bool), StoreReadError> {
        Ok((Vec::new(), true))
    }
    /// Scrub map slice of an EC shard (adr 0039): like `build_scrub_map` with the shard digest rules of ec.md 7.7.
    /// `mode` = L0 (hinfo hash check), L1 (digest 0) or O (whole-file crc), `chunk` = chunk size.
    #[expect(clippy::too_many_arguments)]
    fn build_scrub_map_ec(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
        deep: bool,
        max_objects: usize,
        max_bytes: u64,
        _mode: replwire::ecscrub::EcScrubMode,
        _chunk: u32,
    ) -> Result<crate::scrub::ScrubPart, StoreReadError> {
        self.build_scrub_map(spg, start, end, deep, max_objects, max_bytes)
    }
    /// Apply a PG transaction atomically, non-blocking (adr 0008 / M2.4, adr 0756 Decision 8): apply or park `txn`
    /// (fence reads until applied) and report durability through [`PgStoreOps::poll_commits`] under `token`.
    fn queue(&mut self, spg: SpgT, txn: &StoreTxn, token: u64) -> Queued;
    /// Append `(pg, token)` of every queued txn that became durable since the last call (in order per PG).
    fn poll_commits(&mut self, _out: &mut Vec<(SpgT, u64)>) {}
    /// End of the driver loop's pass (receive, cross-core pump, timers): the store may now group-commit what the pass
    /// queued (adr 0021 am. 67). Default: nothing to do.
    fn end_pass(&mut self) {}
    /// Transient staging backpressure; transport retains input before PG/log mutation.
    fn admission_ready(&self) -> bool {
        true
    }
    /// Destination-specific admission; stores without independent shards retain their global gate.
    fn admission_ready_for(&self, _spg: SpgT) -> bool {
        self.admission_ready()
    }
    /// Background work ns of the store's last poll (no message caused it; kept out of the core's message-cost learning).
    fn bg_ns(&self) -> u64 {
        0
    }
    /// Background PG deletion progress of this store (zeros when none ever ran).
    fn removal_progress(&self) -> RemovalProgress {
        RemovalProgress::default()
    }
    /// Cumulative inline-compression counters of this store (zeros when it never compresses).
    fn comp_perf(&self) -> CompPerf {
        CompPerf::default()
    }
    /// One non-blocking step of the queued PG deletions (queues the next deletion txn, never waits): the objects of the
    /// txn this call queued (progress; the closing txn of a PG counts 1). 0: nothing to do now (none pending, one in
    /// flight, a cold page loading, paused): the driver goes on with the store's own I/O.
    /// `bound_ns` caps the CPU time of the step while client work waits on the core (`u64::MAX`: no client work).
    fn step_removals(&self, _bound_ns: u64) -> u64 {
        0
    }
    /// Admission preflight for a client write of about `bytes` payload at PG `spg` (ADR 0021 amendment 6): false = the
    /// store has no room beyond its reserves, the op must not start (no log entry, no repop).
    fn write_room(&self, _spg: SpgT, _bytes: u64, _entries: u64) -> bool {
        true
    }
    /// Space preflight for a txn this OSD applies without a client admission of its own (replica write, EC sub-write,
    /// recovery push) of about `bytes` payload setting or removing `entries` tree entries (adr 0021 S4): false = the
    /// PG's store shard is at its system floor, applying it now would end in NoSpace (fail-stop). The caller holds the
    /// message (nothing applied, nothing logged) and asks again after store progress.
    fn apply_room(&self, _spg: SpgT, _bytes: u64, _entries: u64) -> bool {
        true
    }
    /// Ask for this core's exit checkpoint (adr 0756 step 12): the store targets the newest record submitted now and its
    /// own polls ([`Self::exit_checkpoint`]) drive the checkpoint. Never waits. `Err` = it can never finish (read-only
    /// mount, failed store): the core reports the checkpoint skipped. Once per shutdown.
    fn request_exit_checkpoint(&mut self) -> Result<(), String> {
        Ok(())
    }
    /// One step of the exit checkpoint requested by [`Self::request_exit_checkpoint`]: start what is due and answer
    /// `true` once every shard checkpointed its target and none is active. Device progress only: no load, no wait.
    fn exit_checkpoint(&mut self) -> Result<bool, String> {
        Ok(true)
    }
    /// Size pre-flight of the transaction a client write ships (`middle`/`data` = the wire form): `Err(TooBig(errno))` = the
    /// store could never apply it (record larger than the WAL ring allows, more tree pages than the txn budget, ...): the
    /// write must be refused with that errno BEFORE any log entry or repop exists (a txn the store refuses after
    /// the log append would fail the PG). `Err(Blocked)` = the check needs metadata pages that are loading (it never waits
    /// for them on the PG core): submit again after the wake. Called for every write, implementations return at once for
    /// small ones.
    fn check_write(
        &self,
        _spg: SpgT,
        _middle: &bytes::Bytes,
        _data: &bytes::Bytes,
    ) -> Result<(), crate::WriteErr> {
        Ok(())
    }
    /// [`PgStoreOps::check_write`] for the local skeleton form (`WriteReq::txn_refs` non-empty): `skel` + out-of-line payloads.
    fn check_write_split(
        &self,
        _spg: SpgT,
        _skel: &bytes::Bytes,
        _refs: &[bytes::Bytes],
    ) -> Result<(), crate::WriteErr> {
        Ok(())
    }
    /// Non-blocking readiness of the store pages a client op on `soid` over `[off, off+len)` walks (ADR 0021 am. 8):
    /// false = reads were submitted, park the op until [`PgStoreOps::take_wake`]. Default: always ready.
    fn warm(&self, _spg: SpgT, _soid: &Hobject, _off: u64, _len: u64) -> bool {
        true
    }
    /// Non-blocking data prefetch for a client READ of `soid` over `[off, off+len)` (after `warm` said ready,
    /// ADR 0043): false = device reads in flight, park until [`PgStoreOps::take_wake`]. Default: ready.
    fn warm_data(&self, _spg: SpgT, _soid: &Hobject, _off: u64, _len: u64) -> bool {
        true
    }
    /// [`PgStoreOps::warm_data`] for the source of an EC stash `clone_range` of `[off, off+len)` (same offset): a store
    /// that shares the range (adr 0021 am. 38) needs no data. Default: `warm_data`.
    fn warm_clone_src(&self, spg: SpgT, soid: &Hobject, off: u64, len: u64) -> bool {
        self.warm_data(spg, soid, off, len)
    }
    /// Like [`PgStoreOps::warm`] for the removal of `soid`: every page the remove visits (adr 0021 am. 33). Default: ready.
    fn warm_rm(&self, _spg: SpgT, _soid: &Hobject) -> bool {
        true
    }
    /// Open a residency lease for an op of `spg` that waits for its store loads (adr 0043 am. 18; 0 = the store needs
    /// none). The `warm*` probes run under it ([`PgStoreOps::lease_use`]) keep what they loaded resident (pages pinned,
    /// prefetch runs held: no eviction, no expiry) until [`PgStoreOps::lease_release`]; a refused prefetch admission
    /// keeps its queue place and is woken when capacity frees. The waiting op releases it once it consumed the data (or
    /// is dropped); [`PgStoreOps::lease_release_pg`] releases the rest at an interval change or PG teardown.
    fn lease_open(&self, _spg: SpgT) -> u64 {
        0
    }
    /// The lease of the `warm*` probes that follow (0 = none).
    fn lease_use(&self, _lease: u64) {}
    /// [`PgStoreOps::lease_open`] for a client op of the PG executor that waits for its loads (adr 0756 step 6): the
    /// store bounds what client leases pin ([`PgStoreOps::lease_use_client`]). Default: none.
    fn lease_open_client(&self, _spg: SpgT) -> u64 {
        0
    }
    /// The client lease of the probes and non-blocking reads that follow (0 = none). `first`: the oldest lease of its PG
    /// engine, which pins past the store's client lease budget; any other refused room under the budget pins nothing and
    /// waits for a client lease release (its cause names that wake). Default: [`PgStoreOps::lease_use`].
    fn lease_use_client(&self, lease: u64, _first: bool) {
        self.lease_use(lease)
    }
    /// Run the store reads of `f` without waiting for the device (adr 0756 form R): a read that needs a store load
    /// submits it and returns [`StoreReadError::Later`]; the caller keeps its work item and runs it again after a store
    /// wake ([`PgStoreOps::take_wake_set`]). Under residency lease `lease` ([`PgStoreOps::lease_open`]; 0 = the lease
    /// in use, if any: an EC run inside a client op's probes, adr 0756 step 8) the tree pages and prefetch runs a refused
    /// read loaded stay resident until the lease is released, so every re-run gets further (no retry bound, no blocking
    /// fallback). Reads outside such a scope wait for the device (mount, tools and the call sites the ADR's plan has not
    /// converted yet). Default: runs `f` (a store that never waits).
    fn reads_later<R>(&self, _lease: u64, f: impl FnOnce() -> R) -> R
    where
        Self: Sized,
    {
        f()
    }
    /// Run the store reads of `f` as one refusable run (adr 0756 step 8): any of them that needs a store load submits it
    /// and the run answers [`StoreReadError::Later`], whatever `f` made of that read's error (the EC reads answer
    /// errnos), so nothing of a refused run may be kept. The residency lease in use stays ([`PgStoreOps::reads_later`],
    /// [`PgStoreOps::lease_use_client`]). Default: runs `f` (a store that never waits).
    fn reads_refusable<R>(&self, f: impl FnOnce() -> R) -> Result<R, StoreReadError>
    where
        Self: Sized,
    {
        Ok(f())
    }
    /// Run the reads of `f` (inside [`PgStoreOps::reads_later`]) as one run of the read session of residency lease
    /// `lease` (adr 0756 step 2; 0 = no session, `f` runs as is): its listings and object reads wait only for the writes
    /// queued before the session's first wait, so writes queued while it waits for loads cannot starve it. A read may
    /// thus miss a write queued later: only for a caller that accounts for its uncommitted writes itself. A run answered
    /// [`StoreReadError::Later`] keeps the session for its re-run; any other answer ends it. Never inside another read
    /// session (the executor's sessions bracket its own runs). Default: runs `f`.
    fn lease_session<R>(
        &self,
        _lease: u64,
        f: impl FnOnce() -> Result<R, StoreReadError>,
    ) -> Result<R, StoreReadError>
    where
        Self: Sized,
    {
        f()
    }
    fn lease_release(&self, _lease: u64) {}
    fn lease_release_pg(&self, _spg: SpgT) {}
    /// No device IO in flight and nothing queued: a driver may sleep until the next timer / network event instead of
    /// polling for completions (the store needs no poll before its next periodic sweep). Default false (poll).
    fn io_quiet(&self) -> bool {
        false
    }
    /// The driver's core wake: the store calls it, from any thread, after publishing work completed off the owner thread
    /// (RocksDB OMAP workers), so an idle owner need not wait out its sleep cap. Default: ignored.
    fn set_owner_wake(&mut self, _w: std::sync::Arc<dyn Fn() + Send + Sync>) {}
    /// Work completed off the owner thread waits for the next poll: the driver's idle re-check after it announced its sleep
    /// (pairs with [`Self::set_owner_wake`]). Default false.
    fn handed_completion(&self) -> bool {
        false
    }
    /// Store not quiet ([`Self::io_quiet`] false) and the driver idle: time until a polled device may complete a command
    /// (`Some(0)` = due, poll), from the devices' learned service times (adr 0004 am. 1). `None` = no estimate: the
    /// driver keeps its own wait policy. Default `None`.
    fn io_wait_hint(&mut self) -> Option<std::time::Duration> {
        None
    }
    /// Diagnostic line (wake / prefetch state) for `tell dump_pgs`. Default empty.
    fn diag(&self) -> String {
        String::new()
    }
    /// Inline compression options of a pool as the osdmap carries them (adr 0059 am. 1); called on every map for every pool.
    /// Default: the store does not compress (the options are ignored).
    fn set_pool_compression(&self, _pool: u64, _o: &PoolCompOpts) {}
    /// Dedup info collection records all-zero objects too (`flashstore_dedup_zero_objects`). Default: ignored.
    fn set_dedup_zero_objects(&self, _on: bool) {}
    /// Deep scrub reads: object data in reads of `stride` bytes (`osd_deep_scrub_stride`), omap in pages of `keys` keys
    /// (`osd_deep_scrub_keys`). The digests do not depend on either. Default: ignored (the store reads as it likes).
    fn set_deep_scrub_reads(&self, _stride: u64, _keys: u64) {}
    /// Scrub store ops at or above `ns` are slow (`bluestore_log_scrub_op_age`, 0 = off). Default: ignored (the store
    /// keeps no scrub-op timing).
    fn set_scrub_op_age(&self, _ns: u64) {}
    /// Device commands at or above `ms` latency are slow (`flashstore_slow_io_ms`, 0 = off, adr 0785). Default: ignored
    /// (the store keeps no device timing).
    fn set_slow_io_ms(&self, _ms: u64) {}
    /// The core loop's clock for the pass that starts now (the store's devices stamp this pass's commands with it).
    /// Default: ignored.
    fn note_pass(&self, _now: u64) {}
    /// Slow device commands since the last call and the worst latency seen: `(count, ns)`, drained by the OSD's
    /// `FLASHSTORE_SLOW_IO` alert path. Default: none.
    fn take_slow_io(&self) -> (u64, u64) {
        (0, 0)
    }
    /// The store has headroom for background work that adds to its deferred work (merge debt of an LSM; adr 0524 am. 8):
    /// an idle core may then run its PG deletion beyond the best-effort limit. Default: calm.
    fn bg_calm(&self) -> bool {
        true
    }
    /// Slow scrub store ops since the last call: `(count, worst age ns)`, drained by the OSD's slow-op path. Default:
    /// none.
    fn take_slow_scrub_ops(&self) -> (u64, u64) {
        (0, 0)
    }
    /// Dedup info collection skips objects smaller than `bytes` (`flashstore_dedup_min_object_size`). Default: ignored.
    fn set_dedup_min_object(&self, _bytes: u64) {}
    /// Deferred write-time records (doc/spec/dedup-collection.md 13): `Some` when a whole object of this replicated PG,
    /// written or pulled by its primary, is to be cached for its record ([`Self::dedup_admit`]). Default: no.
    fn dedup_write_cfg(&self, _spg: SpgT) -> Option<DedupWriteCfg> {
        None
    }
    /// Admit an eligible whole object (no payload retained). `None` = too large or busy; deep scrub covers it.
    fn dedup_admit(&self, _bytes: &[u8]) -> Option<DedupTicket> {
        None
    }
    /// A candidate whose write is durable, in peering interval `interval` of `spg`. Bounded queue, never blocks;
    /// a full queue or cold identity metadata drops the candidate (without pinning cache bytes). Default: dropped.
    fn dedup_cand_push(&self, _spg: SpgT, _interval: u32, _cand: DedupCand) {}
    /// Are deferred write records waiting on this core?
    fn dedup_write_pending(&self) -> bool {
        false
    }

    /// One slice of the deferred hashing job of this core, only when the core has spare capacity: `client_busy` = the
    /// client activity or QoS blocks the job (then nothing runs), `live(spg, interval)` = the PG is
    /// still primary and active in that interval here. Returns whether it made progress. Default: nothing queued.
    fn dedup_write_run(&self, _client_busy: bool, _live: &dyn Fn(SpgT, u32) -> bool) -> bool {
        false
    }
    /// Optional per-core byte ceiling for written data-cache entries (also capped at one quarter of cache capacity).
    /// `u64::MAX` = cache fraction alone, 0 = disabled. Default: ignored.
    fn set_dedup_write_budget(&self, _bytes: u64) {}
    /// Maximum bytes hashed per deferred record slice.
    fn set_dedup_write_slice(&self, _bytes: usize) {}
    /// `flashstore_dedup_write_records`: take candidates for deferred records (off: the queue is emptied).
    fn set_dedup_write_records(&self, _on: bool) {}
    /// This core's part of a dedup info listing (adr 0593-dedup-deep-scrub-reformat, dedup-collection.md 6); prunes on the
    /// way. `None`: the store keeps no dedup info; `Some(Err)`: the store failed to read its records.
    fn dedup_list(&self, _r: &DedupListReq) -> Option<Result<DedupListPart, String>> {
        None
    }
    /// One step of this core's `bluestore dedup stats` scan (adr 0756 step 10, form R): reads the records of `pool`
    /// after the scan's cursor, in non-blocking mode under the scan's residency leases, and advances the cursor.
    /// `Ok(true)` = the range is done, `Ok(false)` = more follows; a store load the step needs answers
    /// [`StoreReadError::Later`] (the scan keeps its cursor and runs again after the store wake), any other error = the
    /// store failed to read its index. Default: done at once, no records (the store keeps no dedup info).
    fn dedup_stats_step(&self, _pool: i64, _s: &mut DedupStats) -> Result<bool, StoreReadError> {
        Ok(true)
    }
    /// End a [`PgStoreOps::dedup_stats_step`] scan: release its residency leases.
    fn dedup_stats_end(&self, _s: &mut DedupStats) {}
    /// Queue this core's `bluestore dedup clear` of `pool` as queued del-range txns (adr 0756 step 10, form Q, one per
    /// dedup shard): the store takes them without waiting and the command answers when the last one is durable
    /// ([`PgStoreOps::dedup_clear_poll`]). `None`: the store keeps no dedup info (the command answers at once).
    fn dedup_clear_start(&self, _pool: i64) -> Option<u64> {
        None
    }
    /// OSD-wide collection skips since mount. Stores without collection report zero.
    fn dedup_skipped(&self) -> DedupSkipped {
        DedupSkipped::default()
    }
    /// Outcomes of [`PgStoreOps::dedup_clear_start`] completed since the last call, in completion order.
    fn dedup_clear_poll(&self) -> Option<(u64, Result<(), String>)> {
        None
    }
    /// Current unix nanoseconds from the clock that timestamps collected dedup records.
    /// Used once at deep-scrub session start so its cutoff shares the records' wall
    /// domain even after a backward clock correction. `None`: no dedup clock;
    /// simulations fall back to the PG's injected wall time.
    fn dedup_wall_ns(&self) -> Option<u64> {
        None
    }
    /// A deletion of this record key is staged but not durable. Source fences wait for it before answering.
    fn dedup_record_pending(&self, _spg: SpgT, _key: &[u8]) -> bool {
        false
    }
    /// Delete the named incarnation and its matching pointer now (dedup-linking.md 6), durable later, never parked.
    /// `false` = cannot stage now. A newer record is preserved. Default: no dedup info, nothing to delete.
    fn dedup_record_del(&self, _spg: SpgT, _key: &[u8], _incarnation: u64) -> bool {
        true
    }
    /// UNREF index puts (dedup linking, doc/spec/dedup-linking.md 8) this store made visible since mount (monotonic): a
    /// change tells the OSD's UNREF drain that new records may exist. Default: the store keeps no such records.
    fn unref_added(&self) -> u64 {
        0
    }
    /// Up to `max` UNREF queue records of this store after key `after` (`None`: from the first), in key order, without
    /// waiting for a tree page. Fewer than `max` = the queue ends there. Default: none.
    fn unref_scan(
        &self,
        _after: Option<&[u8]>,
        _max: usize,
    ) -> Result<Vec<UnrefRec>, UnrefScanErr> {
        Ok(Vec::new())
    }
    /// Delete UNREF queue record or pending index record `key` of device shard `shard` now (staged, durable later; a
    /// crash before then leaves the record: the UNREF drain sends its UNREF again (idempotent), the pending resolver
    /// looks at the master again). `false` = not possible right now (the shard has parked txns): the caller retries
    /// later. Default: nothing to delete.
    fn dedup_kv_del(&self, _shard: u32, _key: &[u8]) -> bool {
        true
    }
    /// Pending index puts (dedup linking, doc/spec/dedup-linking.md 7) this store made visible since mount (monotonic): a
    /// change tells the OSD's pending resolver that new masters with pending keys may exist. Default: none.
    fn pend_added(&self) -> u64 {
        0
    }
    /// Up to `max` pending index records of this store after key `after` (`None`: from the first), in key order, without
    /// waiting for a tree page. Fewer than `max` = the records end there. Default: none.
    fn pend_scan(&self, _after: Option<&[u8]>, _max: usize) -> Result<Vec<PendRec>, UnrefScanErr> {
        Ok(Vec::new())
    }
    /// Delete the pending index record of `oid` unless the object holds its pending key list in `spg`'s collection (a
    /// missing object or collection: deleted), decided and staged at once. `Some(true)` = the record is gone, `Some(false)`
    /// = kept (the master lists pending keys), `None` = not decided right now (parked txns, a loading tree page): retry
    /// later. Default: no records.
    fn pend_del(&self, _spg: SpgT, _oid: &Hobject) -> Option<bool> {
        Some(true)
    }
    /// Whose scrub map of `spg` the next `build_scrub_map*` calls build: the PG primary's own (`true`) or a replica's map for
    /// the primary. Dedup info is collected only from the primary's own reads (adr 0593-dedup-deep-scrub-reformat). Default:
    /// ignored.
    fn scrub_role(&self, _spg: SpgT, _primary: bool) {}
    /// Does `pool`'s dedup info collection run on this store (`collect_csum`, doc/spec/dedup-collection.md 12.1)? Default:
    /// no.
    fn dedup_ec_enabled(&self, _pool: u64) -> bool {
        false
    }
    /// The role of `spg` for the EC source fingerprints of its next scrub slices (12.3): `None` hashes nothing. Set before
    /// every `build_scrub_map_ec` call of a chunk; `reset_scrub` forgets what the chunk collected. Default: ignored.
    fn scrub_ec_fp(&self, _spg: SpgT, _role: Option<crate::ecfp::EcFpRole>) {}
    /// The fingerprints of the data shard streams `spg`'s chunk build collected so far (12.3), by object. The store keeps
    /// the acting primary's per-object data state for [`PgStoreOps::dedup_record_ec`] until the next `reset_scrub`.
    fn scrub_ec_fp_take(&self, _spg: SpgT) -> Vec<replwire::EcFpEntry> {
        Vec::new()
    }
    /// Is an EC object of logical size `size` collected at all (12.5 step 1: not empty, at least
    /// `flashstore_dedup_min_object_size`, at most the linkable cap)? `count`: the skips of the last two are counted (once
    /// per object, by the primary's combination; the shards' check is silent). Default: no.
    fn dedup_ec_eligible(&self, _size: u64, _count: bool) -> bool {
        false
    }
    /// Publish the fingerprint `f` of head object `oid` of the acting primary's `spg` with the object's `oi.version`
    /// (12.5 step 5): refused when every stream is all zero (`all_zero`) and zero objects are not collected, staged as a
    /// `DedupRecord` against the data state the chunk's own read captured, never parked (dropped when it cannot be
    /// staged now or the object changed). Default: ignored.
    fn dedup_record_ec(
        &self,
        _spg: SpgT,
        _oid: &Hobject,
        _f: &[u8; 32],
        _all_zero: bool,
        _version: Eversion,
    ) {
    }
    /// Count an EC fingerprint event the PG decided (`bluestore dedup stats`). Default: ignored.
    fn dedup_ec_event(&self, _e: EcFpEvent) {}
    /// Deep-scrub reformat engine list of a pool (adr 0593-dedup-deep-scrub-reformat, grammar of dedup-reformat.md 2; empty =
    /// none); called on every map for every pool. Returns the unknown engine names for the caller to log. Default: no
    /// engines (the list is ignored).
    fn set_pool_reformat(&self, _pool: u64, _engines: &str) -> Vec<String> {
        Vec::new()
    }
    /// Dedup tier pools of the current map (pools some user pool maps to: pool option 20 / `flashstore_dedup_tier`,
    /// doc/spec/dedup-linking.md 7); called on every map and config change. A deep scrub checks the masters of these
    /// pools (digest vs name, count vs keys, spec 9). Default: ignored.
    fn set_dedup_tiers(&self, _pools: BTreeSet<u64>) {}
    /// Is `pool` a dedup tier pool ([`Self::set_dedup_tiers`])? Default: no.
    fn is_dedup_tier(&self, _pool: u64) -> bool {
        false
    }
    /// May client writes leave `_info` / `_loghead` behind the log (`StoreOp::LogAppendFast`, rebuilt by
    /// `PersistedPg::normalize` at load)? Only a store an older build refuses to mount (`FEAT_LAZY_PGINFO`). Default: no.
    fn lazy_info(&self) -> bool {
        false
    }
    /// Should a write to `spg` probe [`PgStoreOps::warm`] before it is applied (adaptive per physical shard: false while
    /// that shard's cache is warm)?
    fn probe_cold_for(&self, _spg: SpgT) -> bool {
        true
    }
    /// Non-blocking readiness of the pgmeta pages the next log entry of `spg` is appended to (the head of the sliding PG log,
    /// `head` = last entry version). `false` = their loads were submitted: park the write like a cold object (adr 0021
    /// am. 30). Default: ready.
    fn warm_log(&self, _spg: SpgT, _head: Eversion) -> bool {
        true
    }
    /// A store page load finished since the last call (parked ops may be ready).
    fn take_wake(&mut self) -> bool {
        false
    }
    /// Elastic pool (adr 0021 am. 53): messages this store wants delivered to other cores (requests to the pool owner core,
    /// answers to the cores of the borrowing shards). Appended in emission order. Default: none.
    fn pool_take(&self, _out: &mut Vec<PoolMsg>) {}
    /// Elastic pool: a message from another core, delivered exactly once. Default: ignored.
    fn pool_in(&self, _m: PoolMsg) {}
    /// [`PgStoreOps::take_wake`] with the specific part (adr 0043 am. 9): adds the tokens of the page loads and prefetch
    /// runs that completed to `ws`; `ws.all` when anything else woke. Default: every wake is `all`.
    fn take_wake_set(&mut self, ws: &mut crate::wake::WakeSet) -> bool {
        let w = self.take_wake();
        ws.all |= w;
        w
    }
    /// Sticky local failure (EIO/ENOSPC on commit, dead device): the OSD must stop serving and exit.
    fn failed(&self) -> Option<String> {
        None
    }
    /// Notes about slow / large structural operations for the operator log.
    fn take_notes(&mut self) -> Vec<String> {
        Vec::new()
    }
    /// After the PGs were loaded and advanced at start: drop collections that hold no PG (interrupted split).
    fn gc_orphans_after_load(&mut self) {}
    /// Operator `flush_journal`: ask for a checkpoint of every shard this handle owns (does not wait).
    fn request_checkpoint(&mut self) {}
    /// Operator `dump_mempools`: RAM consumers of the store as `(pool name, items, bytes)`; empty = not accounted.
    fn mem_pools(&self) -> Vec<(&'static str, u64, u64)> {
        Vec::new()
    }
    /// `perf dump` store section (adr 0021 am. 43): checkpoint / back-pressure counters `(name, gauge, value)` of the shards
    /// this handle owns. Default: none.
    fn store_counters(&self) -> Vec<(&'static str, bool, u64)> {
        Vec::new()
    }
    /// Resident native omap inventory as a JSON array of owned shards; unsupported engines return an empty array.
    fn olsm_inventory(&self, _detail: bool) -> String {
        "[]".into()
    }
    /// Operator `store census` (adr 0533): extent census of the last complete idle sweep of the shards
    /// this handle owns as `(name, value)`; `request` = walk every collection in the next sweep. Default: none.
    fn store_census(&mut self, _request: bool) -> Vec<(&'static str, u64)> {
        Vec::new()
    }
    /// Operator `cache status`: cache counters and gauges `(name, value)` of the shards this handle owns. Default: none.
    fn cache_status(&self) -> Vec<(&'static str, u64)> {
        Vec::new()
    }
    /// Operator `cache drop`: drop every clean cache of the shards this handle owns; `(name, bytes or entries)` of what
    /// went. Default: nothing cached.
    fn drop_caches(&mut self) -> Vec<(&'static str, u64)> {
        Vec::new()
    }
    /// Operator allocator reports: `(data capacity bytes, free runs as (first block, blocks))` of the shards this
    /// handle owns; None = not a device store. Scans the allocation bitmaps (operator command, not a hot path).
    fn free_report(&self) -> Option<(u64, Vec<(u64, u64)>)> {
        None
    }
    /// Capacity of the part of the device this store handle covers (a per-core store covers its own shards only;
    /// the OSD sums the cores). None = not a device store.
    fn space(&self) -> Option<Space> {
        None
    }
    /// Per-shard fullness inputs for periodic capacity reporting. Default: this store has no device shards.
    fn space_shards(&self) -> Vec<ShardSpace> {
        Vec::new()
    }
    /// Store shards of the mounted device (adr 0021): the OSD's input lanes and windows are indexed by them. 1 = this
    /// store has no shards.
    fn shards(&self) -> u32 {
        1
    }
    /// Multi-core: PG `pgid` lives on store shard `shard` (collections are created / found there). Called before
    /// the first transaction of a PG that does not sit on its hash shard (split children, migrated PGs).
    fn place(&self, _pgid: PgT, _shard: u32) {}
    /// The store shard `pgid` lives on (None = the store has no shards).
    fn shard_of_pg(&self, _pgid: PgT) -> Option<u32> {
        None
    }
    /// Migration (adr 0031): next ops of the export of `spg`, about `budget` bytes, `true` = last batch. A form R read
    /// (adr 0756 step 7): [`MigError::Later`] = refused for a store load or a txn of the PG still queued, `cur` is
    /// unchanged and the caller runs it again once [`PgStoreOps::progress`] moved; the residency lease in `cur` keeps what
    /// the refused runs loaded (release it with [`PgStoreOps::lease_release`] when the export is dropped).
    fn mig_export(
        &self,
        _spg: SpgT,
        _cur: &mut ExportCursor,
        _budget: usize,
    ) -> Result<(Vec<MigOp>, bool), MigError> {
        Err(MigError::Failed(
            "migration unsupported by this store".into(),
        ))
    }
    /// Queue a batch of exported ops for import (the PG was `place`d here), as ONE atomic txn (adr 0756 step 7): returns
    /// at once. The batches of one PG instance apply in queue order, one store txn in flight, behind a queued deletion of
    /// the PG; the outcome of each arrives through [`PgStoreOps::mig_poll`] under `token`, `Ok` once the batch is
    /// durable (so the last batch's `Ok` makes the whole copy durable). `Err` = refused now (nothing queued).
    fn mig_import(&self, _spg: SpgT, _ops: Vec<MigOp>, _token: u64) -> Result<(), MigImportError> {
        Err(MigImportError::Failed(
            "migration unsupported by this store".into(),
        ))
    }
    /// Append `(pg instance, token, outcome)` of every import batch ([`PgStoreOps::mig_import`]) that became durable or
    /// was refused since the last call, in completion order.
    fn mig_poll(&self, _out: &mut Vec<(SpgT, u64, Result<(), MigImportError>)>) {}
    /// How often `spg` was migrated into this store (the higher generation wins a duplicate); a read error is an error.
    fn mig_gen(&self, _spg: SpgT) -> Result<u64, String> {
        Ok(0)
    }
    /// Is the PG complete in this store (has its state)?
    fn mig_complete(&self, _spg: SpgT) -> bool {
        false
    }
    /// One batch of the held-instance listing of a migration round (adr 0756 step 13, form R): the PG instances this
    /// store holds completely ([`Self::list_pgs`] taken together with [`Self::mig_complete`]), from where `cur` left
    /// off, at most `batch` of the store's PG collections per run, and whether the listing ended. A form R read like
    /// [`Self::mig_export`]: [`MigError::Later`] = refused for a store load, `cur` keeps its confirmed collections
    /// (the batch resumes at the first unconfirmed one, its results so far kept in `cur`) and the residency leases it
    /// opened stay (one per store shard, released when a batch completes; see [`Self::mig_pgs_release`]).
    /// Default: this store's own reads, taken in one batch.
    fn mig_pgs(&self, cur: &mut PgListCursor, batch: usize) -> Result<(Vec<SpgT>, bool), MigError> {
        if cur.colls.is_empty() {
            cur.colls = self.list_pgs();
        }
        let end = (cur.at + batch.max(1)).min(cur.colls.len());
        let out: Vec<SpgT> = cur.colls[cur.at.min(end)..end]
            .iter()
            .copied()
            .filter(|s| self.mig_complete(*s))
            .collect();
        cur.at = end;
        Ok((out, cur.at == cur.colls.len()))
    }
    /// Release the residency leases a held-instance listing's refused batch holds ([`Self::mig_pgs`]: its no-progress
    /// bound fired - the pins are dropped once, the episode's next refused batch re-takes them - or the core is going
    /// down): the listing's cursor and results stay - it is NOT re-opened, it
    /// resumes at its first unconfirmed collection. Default: nothing to release.
    fn mig_pgs_release(&self, _cur: &mut PgListCursor) {}
    /// The last refusal reason every store shard recorded, as `Vec<(shard, reason)>` (a store's `wb_why` step: a tree
    /// page miss, an omap run block miss, backpressure, a foreign read credit): what a form R read that made no
    /// progress waits on. Default: none.
    fn refusal_reasons(&self) -> Vec<(u32, String)> {
        Vec::new()
    }
    /// Delete the PG's collections (after the destination acknowledged its copy, or an undone import): queued, never
    /// inline - the REMOVE marker is queued before this returns, the objects go in the store's `step_removals` slices.
    /// Import batches of `spg` not yet applied are dropped.
    fn mig_remove(&self, _spg: SpgT) -> Result<(), String> {
        Err("migration unsupported by this store".into())
    }
    /// Migration headroom (adr 0031 am. 4, 5): bytes a copy of `spg` needs at its destination, from the stored
    /// collection itself (data, objects, exact omap bytes), summed in steps of about `budget` bytes of omap read. A form R
    /// read like [`PgStoreOps::mig_export`]: `Ok(None)` = more to scan (call again), `Ok(Some(bytes))` = done.
    /// Default: no capacity accounting.
    fn mig_size(
        &self,
        _spg: SpgT,
        _cur: &mut SizeCursor,
        _budget: usize,
    ) -> Result<Option<u64>, MigError> {
        Ok(Some(0))
    }
    /// Fingerprint of store progress (adr 0756 step 4): a background item refused with [`MigError::Later`] runs again
    /// only once this changed (no busy loop; no lost wake: whatever a refusal waits for moves it). Default: constant (a
    /// store that never refuses).
    fn progress(&self) -> StoreProgress {
        StoreProgress::default()
    }
    /// Reserve `bytes` on device shard `shard` for PG `pgid` moving in; false = no room now, nothing held.
    fn mig_reserve(&self, _pgid: PgT, _shard: u32, _bytes: u64) -> bool {
        true
    }
    /// The moves into this store ended: give back the headroom left.
    fn mig_release_all(&self) {}
    /// `(device shard, bytes a copy could still reserve)` of the shards this handle owns.
    fn mig_rooms(&self) -> Vec<(u32, u64)> {
        Vec::new()
    }
    /// Elastic pool: `bytes` the deferred moves into device shard `shard` need (0 = none); the shard borrows for them.
    fn mig_want(&self, _shard: u32, _bytes: u64) {}
    /// SnapMapper (spec snaptrim 4): up to `max` clones mapped to `snap`, ascending key order. Reads see queued txns.
    /// `Ok(empty)` = the index has no clone of `snap`; an unreadable / undecodable index is `Err` (never "empty"). A
    /// form R read inside a [`PgStoreOps::reads_later`] scope: [`StoreReadError::Later`] = refused for a store load.
    fn snapmap_next(
        &self,
        _spg: SpgT,
        _snap: u64,
        _max: usize,
    ) -> Result<Vec<Hobject>, StoreReadError> {
        Ok(Vec::new())
    }
    /// SnapMapper, pre-slot batch (spec snaptrim 7.3, adr 0037 am. 3): the smallest snap `>= snap` with any clone
    /// mapped to it in this PG, `None` = no mapped snap at or above `snap`. One ordered-prefix seek (the forward keys
    /// are ordered by snap id), not a scan. An unreadable / undecodable index is `Err`, never `None`: the caller purges
    /// every snap below the answer. A form R read like [`PgStoreOps::snapmap_next`].
    fn snapmap_seek_snap(&self, _spg: SpgT, _snap: u64) -> Result<Option<u64>, StoreReadError> {
        Ok(None)
    }
    /// Snapshot mapping for rollback bookkeeping. Read/corruption errors must not become an absent old mapping.
    fn snapmap_get_checked(
        &self,
        spg: SpgT,
        clone: &Hobject,
    ) -> Result<Option<Vec<u64>>, StoreReadError>;
    /// Walk the forward index (`snap`, clone) from key `from` (inclusive; start with [`crate::snaps::fwd_prefix`]): up to
    /// `max` entries as their snaps (one per entry, ascending) and, when entries remain, the key to continue from.
    /// Cost = entries read, whatever the id range. An unreadable / undecodable index is `Err`.
    fn snapmap_scan(
        &self,
        _spg: SpgT,
        _from: &[u8],
        _max: usize,
    ) -> Result<(Vec<u64>, Option<Vec<u8>>), StoreReadError> {
        Ok((Vec::new(), None))
    }
    /// Scrub of the mapper over the clones in `[start, end)` against the SnapSets of their heads (spec snaptrim 8.2):
    /// the repairing mutations plus operator messages. Read-only; the caller submits the mutations. A form R read
    /// (adr 0756 step 9): [`StoreReadError::Later`] = refused for a store load (nothing derived from the run), never a
    /// [`SNAPMAP_READ_ERR`] finding.
    fn snapmap_check(
        &self,
        _spg: SpgT,
        _start: &Hobject,
        _end: &Hobject,
    ) -> Result<(Vec<crate::snaps::MapOp>, Vec<String>), StoreReadError> {
        Ok((Vec::new(), Vec::new()))
    }
    /// Deep scrub, first chunk: operator messages for mapper keys that name no clone (one walk of the whole mapper;
    /// such a key belongs to no chunk of [`PgStoreOps::snapmap_check`]). A form R read like
    /// [`PgStoreOps::snapmap_check`].
    fn snapmap_key_scan(&self, _spg: SpgT) -> Result<Vec<String>, StoreReadError> {
        Ok(Vec::new())
    }
}

/// Prefix of a [`PgStoreOps::snapmap_check`] message that reports an INCOMPLETE check (a read failed): the PG counts it
/// as an error and says so in the cluster log, it is never a repair finding.
pub const SNAPMAP_READ_ERR: &str = "snapmap check incomplete: ";

fn clone_name(c: &Hobject) -> String {
    format!("{}:{:x}", String::from_utf8_lossy(&c.oid), c.snap.0)
}

/// Shared mapper check: `clones` = `(clone, mapped snaps)` for every clone object of the chunk, `head_ss` = SnapSet of
/// the head of a clone (None = no head / unreadable: skip, scrub reports the SnapSet problem).
pub fn snapmap_check_with(
    clones: Vec<(Hobject, Option<Vec<u64>>)>,
    mut head_ss: impl FnMut(&Hobject) -> Option<SnapSet>,
) -> (Vec<crate::snaps::MapOp>, Vec<String>) {
    let (mut ops, mut msgs) = (Vec::new(), Vec::new());
    for (c, have) in clones {
        let mut head = c.clone();
        head.snap = denc::types::SnapId::NOSNAP;
        let Some(ss) = head_ss(&head) else { continue };
        let Some(want) = ss.clone_snaps.get(&c.snap) else {
            continue;
        };
        let mut want: Vec<u64> = want.iter().map(|s| s.0).collect();
        want.sort_unstable();
        want.dedup();
        if want.is_empty() || have.as_ref() == Some(&want) {
            continue;
        }
        msgs.push(match have {
            None => format!("snaps missing in mapper for {}, repaired", clone_name(&c)),
            Some(_) => format!("snap mapper error on {}, repaired", clone_name(&c)),
        });
        ops.push(crate::snaps::MapOp::Set {
            clone: c,
            snaps: want,
        });
    }
    (ops, msgs)
}

/// Capacity numbers of one store handle (see [`PgStoreOps::space`]), the fields of `StoreStatfs` that add up.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Space {
    pub total: u64,
    /// Capacity available after the store's fullness charge; metadata pressure may withhold additional space.
    pub available: u64,
    /// Physical object-data bytes, excluding metadata and withheld capacity (Ceph DATA).
    pub allocated: u64,
    pub internal_metadata: u64,
    /// The elastic pool is in use (adr 0021 am. 53): the pool's free chunks are counted by the owner's handle only.
    pub pooled: bool,
    /// Fill (0..=1) of the fullest shard of this handle against what it can still get (its capacity plus, pooled, the
    /// pool it may borrow; `StoreStatfs::fullest_shard_pct`): the OSD's fullness is never below it (adr 0021 S4).
    pub fullest: f64,
}

/// Periodic capacity and fullness inputs for one physical store shard.
#[derive(Debug, Clone, PartialEq)]
pub struct ShardSpace {
    pub shard: u32,
    pub space: Space,
    pub data_used_bytes: u64,
    pub data_held_bytes: u64,
    pub data_reserved_bytes: u64,
    pub data_reserve_bytes: u64,
    pub meta_used_pages: u64,
    pub meta_cell_used_pages: u64,
    pub meta_base_pages: u64,
    pub meta_cell_blocks: u64,
    pub meta_blocks_per_page: u64,
    pub meta_dirty_pages: u64,
    pub meta_run_pages: u64,
    pub meta_usable_pages: u64,
    pub meta_grow_blocked: bool,
    pub elastic: bool,
    pub meta_growth_failure: Option<MetaGrowthFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Store-adapter form of the last actual metadata-growth failure for one shard.
///
/// This diagnostic remains present after the shard recovers and changes only on a later failure that blocks growth.
pub struct MetaGrowthFailure {
    /// One-based failure count for the mounted shard, saturating at `u64::MAX`.
    pub sequence: u64,
    /// Stable reason string: `image_limit`, `insufficient_free_blocks`, or `no_contiguous_run`.
    pub reason: &'static str,
    /// UTC Unix wall-clock timestamp at capture, in nanoseconds.
    pub unix_time_ns: u64,
    /// Store driver's most recent poll timestamp, in nanoseconds; zero means no poll has run yet.
    pub store_poll_time_ns: u64,
    /// Free meta pages requested by the growth attempt.
    pub requested_free_pages: u64,
    /// Free meta pages observed at the failure.
    pub free_meta_pages: u64,
    /// Metadata cell size in store blocks.
    pub cell_blocks: u64,
    /// Tree pages in one metadata cell.
    pub pages_per_cell: u64,
    /// Allocator-free data blocks observed by the attempt.
    pub free_data_blocks: u64,
    /// Data blocks held until checkpoint/readers release them.
    pub held_data_blocks: u64,
    /// Allocator-reserved data blocks.
    pub reserved_data_blocks: u64,
    /// Reserve argument applied to this growth attempt.
    pub reserve_data_blocks: u64,
    /// Current elastic metadata image bytes.
    pub image_bytes: u64,
    /// Bytes reserved for image extension sections.
    pub image_reserve_bytes: u64,
    /// Bytes required by cells pending the active freeze.
    pub deferred_image_bytes: u64,
    /// Projected image size after adding one cell.
    pub image_needed_bytes: u64,
    /// Maximum image size indexable by the configured page size.
    pub image_limit_bytes: u64,
    /// Entirely free allocator windows (an O(1) counter).
    pub free_windows: u64,
}

/// Result of [`PgStoreOps::queue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Queued {
    /// Applied and already durable.
    Durable,
    /// Applied (or, for a PG re-created while its old copy's deletion waits for space, applied in order once that
    /// deletion is done; the PG cannot activate before), durability reported later by `poll_commits`.
    Pending,
    /// The transaction itself is malformed (remote input): nothing applied, store healthy. Log + drop.
    Rejected(String),
    /// Local store failure: the store is now failed (`failed()`), nothing more will be accepted.
    Failed(String),
}

// ---- in-memory implementation ----------------------------------------------------------------

/// The dedup link attr (doc/spec/dedup-linking.md 4): [`MemStore`] pushes an object holding it without data.
pub(crate) use denc::dedup::LINK_ATTR as MEM_LINK_ATTR;

/// In-memory object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemObj {
    pub data: Vec<u8>,
    pub xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
    pub omap: BTreeMap<Vec<u8>, Vec<u8>>,
    pub omap_header: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct MemPg {
    pub p: PersistedPg,
    pub objects: BTreeMap<Hobject, MemObj>,
    /// EC stash objects `(hobject, generation != NO_GEN)` (invisible to listing, scrub, recovery).
    pub stash: BTreeMap<(Hobject, u64), MemObj>,
    /// Debug: object removals `(name, how)`.
    pub removals: Vec<(Vec<u8>, &'static str)>,
    /// Debug: objects a `StoreOp::LinkPunch` punched (the link attr was present), in order.
    pub punches: Vec<Hobject>,
    /// SnapMapper index of the PG.
    pub snapmap: crate::snaps::MemMap,
}

/// Plain in-memory store. `submit` applies immediately (the simulator decides when).
#[derive(Debug, Clone, Default)]
pub struct MemStore {
    /// Simulated unresolved cuts, cleared with the same transaction as backfill completion.
    #[cfg(feature = "test-knobs")]
    pub wal_tail_loss: BTreeSet<SpgT>,
    #[cfg(feature = "test-knobs")]
    pub admission_paused: std::cell::Cell<bool>,
    pub pgs: BTreeMap<SpgT, MemPg>,
    /// Debug: mutations addressed to a PG that does not exist.
    pub orphan_writes: u64,
    pub orphan_ops: Vec<String>,
    /// Tests: [`PgStoreOps::dedup_write_cfg`] of every PG, its written-cache ceiling, and the candidates queued.
    pub dedup_write: Option<DedupWriteCfg>,
    pub dedup_budget: Option<u64>,
    pub dedup_cands: std::cell::RefCell<Vec<(SpgT, u32, DedupCand)>>,
    /// Tests: the `client_busy` of every [`PgStoreOps::dedup_write_run`] call.
    pub dedup_runs: std::cell::RefCell<Vec<bool>>,
    /// Malformed transactions rejected (nothing applied).
    pub bad_txns: u64,
    pub last_bad_txn: Option<String>,
    /// Fault injection (tests): `list_objects` fails like an unreadable store.
    pub list_error: bool,
    /// Fault injection (tests): the `omap_keys_over` probe cannot answer (store read error).
    pub omap_probe_error: bool,
    /// Fault injection: the next recovery push build fails without failing the store.
    #[cfg(any(test, feature = "test-knobs"))]
    pub push_error: std::cell::RefCell<Option<StoreReadError>>,
    /// Fault injection: the next recovery push build of this object that continues an earlier chunk
    /// (`before.first == false`: a payload or omap continuation) fails. [`Self::push_error`] fails the next build of
    /// any object, so it cannot target a later chunk of a multi-chunk push.
    #[cfg(any(test, feature = "test-knobs"))]
    pub push_continue_error: std::cell::RefCell<Option<(Hobject, StoreReadError)>>,
    /// Fault injection (tests): the next reads inside a [`PgStoreOps::reads_later`] scope (`recovery_info_checked`,
    /// `build_push`, `list_objects`, `object_version`, `omap_keys_over`, `snapmap_get_checked`) answer
    /// [`StoreReadError::Later`] this many times (store loads submitted).
    #[cfg(feature = "test-knobs")]
    pub read_waits: std::cell::Cell<u32>,
    /// Fault injection (tests): the next `omap_keys_over` probes inside a `reads_later` scope answer `Later` this many
    /// times (the listing before them is warm).
    #[cfg(feature = "test-knobs")]
    pub probe_waits: std::cell::Cell<u32>,
    /// The lease of the running `reads_later` scope (None = no scope; tests).
    #[cfg(feature = "test-knobs")]
    pub read_scope: std::cell::Cell<Option<u64>>,
    /// The lease of the running [`PgStoreOps::lease_session`] run (0 = none) and, per `list_objects` call / per
    /// `recovery_info_checked` or `build_push` call inside a `reads_later` scope, the session it ran in (tests).
    #[cfg(feature = "test-knobs")]
    pub session: std::cell::Cell<u64>,
    #[cfg(feature = "test-knobs")]
    pub list_sessions: std::cell::RefCell<Vec<u64>>,
    #[cfg(feature = "test-knobs")]
    pub rec_sessions: std::cell::RefCell<Vec<u64>>,
    /// Fault injection (tests): the next EC shard reads (`ec_read*`, `ec_getattr(s)`, `ec_omap_*`) inside a
    /// [`PgStoreOps::reads_refusable`] run are refused this many times (`-EIO`; the run answers `Later`).
    #[cfg(feature = "test-knobs")]
    pub ec_waits: std::cell::Cell<u32>,
    /// A [`PgStoreOps::reads_refusable`] run is open / one of its reads was refused (tests).
    #[cfg(feature = "test-knobs")]
    pub refusable: std::cell::Cell<bool>,
    #[cfg(feature = "test-knobs")]
    pub refused: std::cell::Cell<bool>,
    /// Tests: an EC shard read outside a `reads_refusable` run, or a `recovery_info_checked` outside a `reads_later`
    /// scope, panics: the daemon's store would wait for the device there (adr 0756 step 8).
    #[cfg(feature = "test-knobs")]
    pub nb_strict: std::cell::Cell<bool>,
    /// Fault injection (tests): the metadata of the next runtime PG loads (`load_pg_later`, `list_temps_later`,
    /// `list_pgs_later`) is cold this many times: the queued load answers `Later` and submits its load, while the
    /// blocking form of the same read panics on a strict store (adr 0756 step 13).
    #[cfg(feature = "test-knobs")]
    pub load_waits: std::cell::Cell<u32>,
    /// Runtime PG loads refused since creation (tests: the wake cycles of a queued load).
    #[cfg(feature = "test-knobs")]
    pub load_refusals: std::cell::Cell<u32>,
    /// Fault injection (tests): the next `warm` probes answer "cold" this many times (cold tree pages).
    #[cfg(feature = "test-knobs")]
    pub warm_waits: std::cell::Cell<u32>,
    /// `warm` probes answered since creation (tests).
    #[cfg(feature = "test-knobs")]
    pub warm_calls: std::cell::Cell<u32>,
    /// Residency leases open (tests: id -> PG) and the last id given.
    #[cfg(feature = "test-knobs")]
    pub leases: std::cell::RefCell<BTreeMap<u64, SpgT>>,
    #[cfg(feature = "test-knobs")]
    pub lease_next: std::cell::Cell<u64>,
    /// Fault injection (tests): what a refused scrub / snap trim read loaded stays resident only under a residency
    /// lease. Without one the store evicts it before the next wake, so an item that waits unleased starts over at
    /// every wake and never finishes (adr 0756 am. 10).
    #[cfg(feature = "test-knobs")]
    pub evict_unpinned: std::cell::Cell<bool>,
    /// Refused scrub / snap trim store reads since creation (tests: the bounded wake cycles of a waiting item).
    #[cfg(feature = "test-knobs")]
    pub scrub_refusals: std::cell::Cell<u32>,
    /// Fault injection (tests): the next `warm_data` probes answer "device reads in flight" this many times.
    #[cfg(feature = "test-knobs")]
    pub data_waits: std::cell::Cell<u32>,
    /// `warm_data` probes answered since creation (tests).
    #[cfg(feature = "test-knobs")]
    pub data_calls: std::cell::Cell<u32>,
    /// Every range a `warm_data` probe asked for, i.e. whose device reads it started (tests: `(object, off, len)`).
    #[cfg(feature = "test-knobs")]
    pub data_probed: std::cell::RefCell<std::collections::BTreeSet<(Hobject, u64, u64)>>,
    /// Fault injection (tests): the next `warm_log` probes answer "cold" this many times (cold PG log head leaf).
    #[cfg(feature = "test-knobs")]
    pub log_waits: std::cell::Cell<u32>,
    /// `warm_log` probes answered since creation (tests).
    #[cfg(feature = "test-knobs")]
    pub log_calls: std::cell::Cell<u32>,
    /// The store does not take lazy PG info (an old-format store, `PgStoreOps::lazy_info` false): every client write
    /// persists `_info` and `_loghead`. Default false = lazy, like a store made by mkfs.
    pub eager_info: bool,
    /// Fault injection (tests): the SnapMapper index cannot be read (`snapmap_next`, `snapmap_check`).
    pub snapmap_error: bool,
    /// Dedup tier pools ([`PgStoreOps::set_dedup_tiers`]).
    pub dedup_tiers: std::cell::RefCell<BTreeSet<u64>>,
    /// The store keeps no EC dedup info (`collect_csum` off; default false = collecting).
    pub ec_fp_off: bool,
    /// Smallest / largest object size EC dedup collection takes (0 = no limit) and whether all-zero objects are kept
    /// (the adapter's `flashstore_dedup_min_object_size`, linkable cap, `flashstore_dedup_zero_objects`).
    pub ec_fp_min: std::cell::Cell<u64>,
    pub ec_fp_max: std::cell::Cell<u64>,
    pub ec_fp_zero: std::cell::Cell<bool>,
    /// EC fingerprint state per PG (the roles and what the chunk collected) and the records published, for tests.
    pub ec_fp: std::cell::RefCell<BTreeMap<SpgT, MemEcFp>>,
    pub ec_records: std::cell::RefCell<Vec<MemEcRecord>>,
    /// Fault injection (tests): the shard reports its object version one higher in its fingerprints.
    #[cfg(feature = "test-knobs")]
    pub ec_fp_skew: std::cell::Cell<bool>,
    /// EC fingerprint counters (what the adapter reports in `bluestore dedup stats`).
    pub ec_stats: std::cell::Cell<DedupSkipped>,
}

/// EC fingerprint state of one PG of a [`MemStore`].
#[derive(Debug, Clone, Default)]
pub struct MemEcFp {
    pub role: Option<crate::ecfp::EcFpRole>,
    pub entries: BTreeMap<Hobject, replwire::EcFpEntry>,
    /// Objects of the chunk the acting primary may record (it began them under its role).
    pub captured: BTreeSet<Hobject>,
}

/// A record [`MemStore`] published through `dedup_record_ec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemEcRecord {
    pub spg: SpgT,
    pub oid: Hobject,
    pub f: [u8; 32],
    pub version: Eversion,
}

impl MemStore {
    /// Make an EC shard read outside a refusable run panic (`nb_strict`, adr 0756 step 8). A no-op without the
    /// `test-knobs` feature, so shared test code compiled by other crates builds either way.
    pub fn set_nb_strict(&self, on: bool) {
        #[cfg(feature = "test-knobs")]
        self.nb_strict.set(on);
        #[cfg(not(feature = "test-knobs"))]
        let _ = on;
    }

    pub fn new() -> Self {
        Self::default()
    }
    /// Test knob `read_waits`: a read inside a `reads_later` scope answers `Later` while it lasts.
    #[cfg(feature = "test-knobs")]
    fn read_refused(&self) -> Result<(), StoreReadError> {
        let w = self.read_waits.get();
        if self.read_scope.get().is_none() || w == 0 {
            return Ok(());
        }
        self.read_waits.set(w - 1);
        self.refused.set(true);
        Err(StoreReadError::Later)
    }
    /// [`MemStore::read_refused`] of a runtime PG load (adr 0756 step 13): a cold load needs the store's loads, so it
    /// runs in a [`PgStoreOps::reads_later`] scope and answers `Later` (the blocking form of the same cold read panics
    /// on the strict store).
    #[cfg(feature = "test-knobs")]
    fn load_refused(&self) -> Result<(), StoreReadError> {
        assert!(
            !self.nb_strict.get() || self.read_scope.get().is_some(),
            "blocking pg load"
        );
        let w = self.load_waits.get();
        if self.read_scope.get().is_none() || w == 0 {
            return Ok(());
        }
        self.load_waits.set(w - 1);
        self.load_refusals.set(self.load_refusals.get() + 1);
        Err(StoreReadError::Later)
    }
    /// The blocking form of a runtime PG load of cold metadata would wait for the device: the strict store panics. Boot
    /// loads a mounted store's metadata with no cold knob set, so only a runtime caller that skipped
    /// [`PgStoreOps::load_pg_later`] trips it.
    #[cfg(feature = "test-knobs")]
    fn blocking_pg_load_ok(&self, what: &str) {
        assert!(
            !self.nb_strict.get() || self.load_waits.get() == 0,
            "blocking {what}"
        );
    }
    /// The stored state [`PgStoreOps::load_pg`] answers, without the blocking check.
    fn load_pg_state(&self, spg: SpgT) -> Option<PersistedPg> {
        self.pgs.get(&spg).map(|p| {
            let mut p = p.p.clone();
            p.normalize();
            p
        })
    }
    /// [`MemStore::read_refused`] of a recovery read (`recovery_info_checked`, `build_push`), recording its session.
    #[cfg(feature = "test-knobs")]
    fn rec_read_refused(&self) -> Result<(), StoreReadError> {
        assert!(
            !self.nb_strict.get() || self.read_scope.get().is_some(),
            "blocking recovery info read"
        );
        if self.read_scope.get().is_some() {
            self.rec_sessions.borrow_mut().push(self.session.get());
        }
        self.read_refused()
    }
    /// [`MemStore::read_refused`] of a scrub / snap trim store read (adr 0756 step 9): it runs in a `reads_later`
    /// scope and the [`MemStore::nb_strict`] store panics outside one. With `evict_unpinned` the store drops what a
    /// run loaded unless a residency lease pins it: a refusal outside a lease session (the wait has none yet) keeps
    /// its load count, so the item re-runs cold at every wake.
    #[cfg(feature = "test-knobs")]
    fn scrub_refused(&self) -> Result<(), StoreReadError> {
        assert!(
            !self.nb_strict.get() || self.read_scope.get().is_some(),
            "blocking scrub / snap trim store read"
        );
        if self.evict_unpinned.get() && self.read_scope.get().is_some() && self.session.get() == 0 {
            if self.read_waits.get() == 0 {
                return Ok(());
            }
            self.refused.set(true);
            self.scrub_refusals.set(self.scrub_refusals.get() + 1);
            return Err(StoreReadError::Later);
        }
        let r = self.read_refused();
        if r.is_err() {
            self.scrub_refusals.set(self.scrub_refusals.get() + 1);
        }
        r
    }
    /// [`MemStore::scrub_refused`] of the `scrub_purged_snaps` walk's mapper scan (adr 0756 step 10): it runs in a
    /// `reads_later` scope and the strict store panics outside one.
    #[cfg(feature = "test-knobs")]
    fn purged_refused(&self) -> Result<(), StoreReadError> {
        assert!(
            !self.nb_strict.get() || self.read_scope.get().is_some(),
            "blocking purged-snaps mapper scan"
        );
        self.read_refused()
    }
    /// [`MemStore::scrub_refused`] of the activation's EC stash listing (adr 0756 step 13): it runs in a `reads_later`
    /// scope and the strict store panics outside one.
    #[cfg(feature = "test-knobs")]
    fn stash_refused(&self) -> Result<(), StoreReadError> {
        assert!(
            !self.nb_strict.get() || self.read_scope.get().is_some(),
            "blocking EC stash listing"
        );
        self.read_refused()
    }
    /// Test knobs `ec_waits` / `nb_strict` for an EC shard read.
    #[cfg(feature = "test-knobs")]
    fn ec_refused(&self) -> Result<(), i32> {
        if !self.refusable.get() {
            assert!(!self.nb_strict.get(), "blocking EC shard read");
            return Ok(());
        }
        let w = self.ec_waits.get();
        if w == 0 {
            return Ok(());
        }
        self.ec_waits.set(w - 1);
        self.refused.set(true);
        Err(-5)
    }

    pub(crate) fn ec_stat(&self, f: impl FnOnce(&mut DedupSkipped)) {
        let mut s = self.ec_stats.get();
        f(&mut s);
        self.ec_stats.set(s);
    }
    /// Objects `StoreOp::LinkPunch` punched in a PG, in order (a test checks a recovered link was punched).
    pub fn punches(&self, spg: SpgT) -> Vec<Hobject> {
        self.pgs
            .get(&spg)
            .map(|p| p.punches.clone())
            .unwrap_or_default()
    }
    /// Non-temp object map of a PG (for convergence checks).
    pub fn objects(&self, spg: SpgT) -> BTreeMap<Hobject, MemObj> {
        self.pgs
            .get(&spg)
            .map(|p| {
                p.objects
                    .iter()
                    .filter(|(h, _)| !h.is_temp())
                    .map(|(h, o)| (h.clone(), o.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }
    /// One object (temp objects included) of a PG, for tests.
    pub fn object(&self, spg: SpgT, h: &Hobject) -> Option<MemObj> {
        self.pgs.get(&spg).and_then(|p| p.objects.get(h).cloned())
    }
    fn temp_list(&self, spg: SpgT) -> Vec<Hobject> {
        self.pgs
            .get(&spg)
            .map(|p| p.objects.keys().filter(|h| h.is_temp()).cloned().collect())
            .unwrap_or_default()
    }
    pub fn temp_objects(&self, spg: SpgT) -> usize {
        self.pgs
            .get(&spg)
            .map_or(0, |p| p.objects.keys().filter(|h| h.is_temp()).count())
    }
    /// EC stash objects of a PG (generation != NO_GEN), for tests.
    pub fn stash(&self, spg: SpgT) -> BTreeMap<(Hobject, u64), MemObj> {
        self.pgs
            .get(&spg)
            .map(|p| p.stash.clone())
            .unwrap_or_default()
    }
}

fn empty_persisted(spg: SpgT) -> PersistedPg {
    PersistedPg {
        info: PgInfo::new(spg),
        log: PgLog::default(),
        missing: PgMissing {
            may_include_deletes: true,
            ..Default::default()
        },
        past_intervals: PastIntervals::default(),
        epoch: 0,
        bytes_counted: true,
    }
}

/// Largest object `MemStore` will materialize (remote input must not be able to ask for more memory).
pub const MEM_MAX_OBJECT: u64 = 128 << 20;

/// Object key inside a [`MemPg`]: live objects are `(hobject, u64::MAX)`, stash generations `(hobject, gen)`.
type GKey = (Hobject, u64);

fn gkey(g: &Ghobject) -> GKey {
    (g.hobj.clone(), g.generation)
}

impl MemPg {
    fn gget(&self, k: &GKey) -> Option<&MemObj> {
        if k.1 == Ghobject::NO_GEN {
            self.objects.get(&k.0)
        } else {
            self.stash.get(k)
        }
    }
    fn gget_mut(&mut self, k: &GKey) -> Option<&mut MemObj> {
        if k.1 == Ghobject::NO_GEN {
            self.objects.get_mut(&k.0)
        } else {
            self.stash.get_mut(k)
        }
    }
    fn gentry(&mut self, k: &GKey) -> &mut MemObj {
        if k.1 == Ghobject::NO_GEN {
            self.objects.entry(k.0.clone()).or_default()
        } else {
            self.stash.entry(k.clone()).or_default()
        }
    }
    fn gtake(&mut self, k: &GKey) -> Option<MemObj> {
        if k.1 == Ghobject::NO_GEN {
            self.objects.remove(&k.0)
        } else {
            self.stash.remove(k)
        }
    }
    fn gput(&mut self, k: &GKey, o: MemObj) {
        if k.1 == Ghobject::NO_GEN {
            self.objects.insert(k.0.clone(), o);
        } else {
            self.stash.insert(k.clone(), o);
        }
    }
}

/// Validate a decoded transaction against the current PG state before anything is applied: size
/// bounds and the spec'd source-existence rules (Clone/CloneRange2 of a missing source fails the
/// whole transaction; Truncate/rename/remove-style ops on missing objects are no-ops). Generations are
/// distinct objects; every object must carry the PG's own shard.
fn precheck_txn(pg: &MemPg, spg: SpgT, t: &Transaction<'_>) -> Result<(), String> {
    let mut ex: BTreeMap<GKey, bool> = BTreeMap::new();
    let exists = |ex: &BTreeMap<GKey, bool>, k: &GKey| {
        ex.get(k).copied().unwrap_or_else(|| pg.gget(k).is_some())
    };
    let lim = |a: u64, b: u64| -> Result<(), String> {
        match a.checked_add(b) {
            Some(e) if e <= MEM_MAX_OBJECT => Ok(()),
            _ => Err(format!("range {a}+{b} exceeds object limit")),
        }
    };
    for c in &t.colls {
        if !matches!(c, CollT::Pg(s) | CollT::PgTemp(s) if *s == spg) {
            return Err(format!("collection {c} outside pg {spg}"));
        }
    }
    for op in &t.ops {
        if matches!(op.op, TxnOp::Nop) {
            continue;
        }
        let o = |x: replwire::Ox| t.objs.get(x.0 as usize).map(gkey);
        let bad = || "object index out of range".to_string();
        match &op.op {
            TxnOp::Create { oid } | TxnOp::Touch { oid } | TxnOp::TouchTemp { oid, .. } => {
                ex.insert(o(*oid).ok_or_else(bad)?, true);
            }
            TxnOp::Write { oid, off, data } => {
                lim(*off, data.len() as u64)?;
                ex.insert(o(*oid).ok_or_else(bad)?, true);
            }
            TxnOp::Zero { oid, off, len } => {
                lim(*off, *len)?;
                ex.insert(o(*oid).ok_or_else(bad)?, true);
            }
            TxnOp::Truncate { size, .. } => lim(*size, 0)?,
            TxnOp::Remove { oid } => {
                ex.insert(o(*oid).ok_or_else(bad)?, false);
            }
            TxnOp::SetAttr { oid, .. }
            | TxnOp::SetAttrs { oid, .. }
            | TxnOp::OmapSetKeys { oid, .. }
            | TxnOp::OmapSetHeader { oid, .. } => {
                ex.insert(o(*oid).ok_or_else(bad)?, true);
            }
            TxnOp::Clone { oid, dest_oid } => {
                let (s, d) = (o(*oid).ok_or_else(bad)?, o(*dest_oid).ok_or_else(bad)?);
                if !exists(&ex, &s) {
                    return Err("clone of missing source".to_string());
                }
                ex.insert(d, true);
            }
            TxnOp::CloneRange2 {
                oid,
                dest_oid,
                src_off,
                len,
                dest_off,
            } => {
                let (s, d) = (o(*oid).ok_or_else(bad)?, o(*dest_oid).ok_or_else(bad)?);
                lim(*src_off, *len)?;
                lim(*dest_off, *len)?;
                if !exists(&ex, &s) {
                    return Err("clone_range of missing source".into());
                }
                ex.insert(d, true);
            }
            TxnOp::CollMoveRename { oid, dest_oid, .. } | TxnOp::TryRename { oid, dest_oid } => {
                let (s, d) = (o(*oid).ok_or_else(bad)?, o(*dest_oid).ok_or_else(bad)?);
                if exists(&ex, &s) {
                    ex.insert(s, false);
                    ex.insert(d, true);
                }
            }
            _ => {}
        }
    }
    for g in &t.objs {
        if g.shard != spg.shard && !g.is_pgmeta() {
            return Err(format!("object of shard {} in pg {spg}", g.shard.0));
        }
    }
    Ok(())
}

fn apply_txn(pg: &mut MemPg, spg: SpgT, middle: &[u8], data: &[u8]) -> Result<(), String> {
    let t = Transaction::decode(middle, data, replwire::DEFAULT_PAGE)
        .map_err(|e| format!("transaction decode: {e}"))?;
    precheck_txn(pg, spg, &t)?;
    for op in &t.ops {
        let o = |x: replwire::Ox| gkey(t.get_obj(x));
        match &op.op {
            TxnOp::Nop => {}
            TxnOp::Create { oid } | TxnOp::Touch { oid } | TxnOp::TouchTemp { oid, .. } => {
                pg.gentry(&o(*oid));
            }
            TxnOp::Write { oid, off, data } => {
                let ob = pg.gentry(&o(*oid));
                let end = *off as usize + data.len();
                if ob.data.len() < end {
                    ob.data.resize(end, 0);
                }
                // copy the payload parts into place (no staging copy per write)
                let mut at = *off as usize;
                for p in data.parts() {
                    ob.data[at..at + p.len()].copy_from_slice(p);
                    at += p.len();
                }
            }
            TxnOp::Zero { oid, off, len } => {
                let ob = pg.gentry(&o(*oid));
                let end = (*off + *len) as usize;
                if ob.data.len() < end {
                    ob.data.resize(end, 0);
                }
                ob.data[*off as usize..end].fill(0);
            }
            TxnOp::Truncate { oid, size } => {
                // no-op on a missing object (replication.md 1.6)
                if let Some(ob) = pg.gget_mut(&o(*oid)) {
                    ob.data.resize(*size as usize, 0);
                }
            }
            TxnOp::Remove { oid } => {
                let k = o(*oid);
                if pg.gtake(&k).is_some() && k.1 == Ghobject::NO_GEN {
                    pg.removals.push((k.0.oid, "TxnRemove"));
                }
            }
            TxnOp::SetAttr { oid, name, value } => {
                pg.gentry(&o(*oid))
                    .xattrs
                    .insert(name.to_vec(), value.to_vec());
            }
            TxnOp::SetAttrs { oid, attrs } => {
                let ob = pg.gentry(&o(*oid));
                for (k, v) in attrs {
                    ob.xattrs.insert(k.to_vec(), v.to_vec());
                }
            }
            TxnOp::RmAttr { oid, name } => {
                if let Some(ob) = pg.gget_mut(&o(*oid)) {
                    ob.xattrs.remove(*name);
                }
            }
            TxnOp::RmAttrs { oid } => {
                if let Some(ob) = pg.gget_mut(&o(*oid)) {
                    ob.xattrs.clear();
                }
            }
            TxnOp::Clone { oid, dest_oid } => {
                if let Some(src) = pg.gget(&o(*oid)).cloned() {
                    pg.gput(&o(*dest_oid), src);
                }
            }
            TxnOp::CloneRange2 {
                oid,
                dest_oid,
                src_off,
                len,
                dest_off,
            } => {
                // source existence was checked by precheck; bytes past the source size read as zeros
                // (same as the engine: the range is always fully written)
                let Some(src) = pg.gget(&o(*oid)) else {
                    continue;
                };
                let (s, l) = (*src_off as usize, *len as usize);
                let mut chunk = vec![0u8; l];
                let avail = src.data.len().saturating_sub(s).min(l);
                if avail > 0 {
                    chunk[..avail].copy_from_slice(&src.data[s..s + avail]);
                }
                let d = pg.gentry(&o(*dest_oid));
                let end = *dest_off as usize + l;
                if d.data.len() < end {
                    d.data.resize(end, 0);
                }
                d.data[*dest_off as usize..end].copy_from_slice(&chunk);
            }
            TxnOp::CollMoveRename { oid, dest_oid, .. } | TxnOp::TryRename { oid, dest_oid } => {
                // missing source: no-op; existing destination: replaced
                if let Some(src) = pg.gtake(&o(*oid)) {
                    pg.gput(&o(*dest_oid), src);
                }
            }
            TxnOp::OmapClear { oid } => {
                if let Some(ob) = pg.gget_mut(&o(*oid)) {
                    ob.omap.clear();
                    ob.omap_header.clear();
                }
            }
            TxnOp::OmapSetKeys { oid, pairs } => {
                let ob = pg.gentry(&o(*oid));
                for (k, v) in pairs {
                    ob.omap.insert(k.to_vec(), v.to_vec());
                }
            }
            TxnOp::OmapRmKeys { oid, keys } => {
                if let Some(ob) = pg.gget_mut(&o(*oid)) {
                    for k in keys {
                        ob.omap.remove(*k);
                    }
                }
            }
            TxnOp::OmapRmKeyRange { oid, first, last } => {
                if let Some(ob) = pg.gget_mut(&o(*oid)) {
                    ob.omap
                        .retain(|k, _| !(k.as_slice() >= *first && k.as_slice() < *last));
                }
            }
            TxnOp::OmapSetHeader { oid, header } => {
                pg.gentry(&o(*oid)).omap_header = header.to_vec();
            }
            // hints / collection management: nothing to do in memory
            _ => {}
        }
    }
    Ok(())
}

/// `ShardOp`s on the in-memory PG (rollback / stash cleanup): no-ops on a missing source.
fn apply_shard_ops(pg: &mut MemPg, ops: &[ShardOp]) {
    let k = |h: &Hobject, g: u64| -> GKey { (h.clone(), g) };
    for op in ops {
        match op {
            ShardOp::Remove { soid, generation } => {
                pg.gtake(&k(soid, *generation));
            }
            ShardOp::Rename {
                soid,
                from_gen,
                to_gen,
            } => {
                if from_gen != to_gen
                    && let Some(o) = pg.gtake(&k(soid, *from_gen))
                {
                    pg.gput(&k(soid, *to_gen), o);
                }
            }
            ShardOp::Truncate {
                soid,
                generation,
                size,
            } => {
                if let Some(o) = pg.gget_mut(&k(soid, *generation)) {
                    o.data.resize(*size as usize, 0);
                }
            }
            ShardOp::SetAttrs {
                soid,
                generation,
                attrs,
            } => {
                if let Some(o) = pg.gget_mut(&k(soid, *generation)) {
                    for (n, v) in attrs {
                        match v {
                            Some(v) => {
                                o.xattrs.insert(n.clone(), v.clone());
                            }
                            None => {
                                o.xattrs.remove(n);
                            }
                        }
                    }
                }
            }
            ShardOp::CloneRange {
                soid,
                from_gen,
                to_gen,
                off,
                len,
            } => {
                let Some(src) = pg.gget(&k(soid, *from_gen)) else {
                    continue;
                };
                let (s, l) = (*off as usize, *len as usize);
                let mut chunk = vec![0u8; l];
                let avail = src.data.len().saturating_sub(s).min(l);
                if avail > 0 {
                    chunk[..avail].copy_from_slice(&src.data[s..s + avail]);
                }
                let d = pg.gentry(&k(soid, *to_gen));
                if d.data.len() < s + l {
                    d.data.resize(s + l, 0);
                }
                d.data[s..s + l].copy_from_slice(&chunk);
            }
            ShardOp::Omap {
                soid,
                generation,
                omap,
            } => {
                use ec::moddesc::OmapUp;
                let Some(o) = pg.gget_mut(&k(soid, *generation)) else {
                    continue;
                };
                if let Some(h) = &omap.header {
                    o.omap_header = h.clone();
                }
                if omap.clear {
                    o.omap.clear();
                    o.omap_header.clear();
                }
                for u in &omap.ups {
                    match u {
                        OmapUp::Insert(kv) => {
                            for (a, b) in kv {
                                o.omap.insert(a.clone(), b.clone());
                            }
                        }
                        OmapUp::Remove(keys) => {
                            for a in keys {
                                o.omap.remove(a);
                            }
                        }
                        OmapUp::RemoveRange(a, z) => {
                            o.omap.retain(|key, _| !(key >= a && key < z));
                        }
                    }
                }
            }
        }
    }
}

impl MemStore {
    fn split_out(&mut self, parent: SpgT, children: &[SplitChild]) {
        let Some(par) = self.pgs.get_mut(&parent) else {
            self.orphan_writes += 1;
            return;
        };
        let mut made = Vec::new();
        for c in children {
            let mask = pgwire::pgmath::bits_mask(c.bits);
            let keys: Vec<Hobject> = par
                .objects
                .keys()
                .filter(|h| !h.is_temp() && h.hash & mask == c.spg.pgid.seed)
                .cloned()
                .collect();
            let objs: BTreeMap<Hobject, MemObj> = keys
                .into_iter()
                .filter_map(|k| par.objects.remove(&k).map(|o| (k, o)))
                .collect();
            let skeys: Vec<(Hobject, u64)> = par
                .stash
                .keys()
                .filter(|(h, _)| h.hash & mask == c.spg.pgid.seed)
                .cloned()
                .collect();
            let stash: BTreeMap<(Hobject, u64), MemObj> = skeys
                .into_iter()
                .filter_map(|k| par.stash.remove(&k).map(|o| (k, o)))
                .collect();
            let moved: Vec<(Hobject, Vec<u64>)> = par
                .snapmap
                .all()
                .into_iter()
                .filter(|(h, _)| h.hash & mask == c.spg.pgid.seed)
                .collect();
            for (h, _) in &moved {
                par.snapmap
                    .apply(&crate::snaps::MapOp::Remove { clone: h.clone() });
            }
            made.push((c, objs, stash, moved));
        }
        for (c, objs, stash, moved) in made {
            // a child that exists already (redo) keeps its own state and objects
            self.pgs.entry(c.spg).or_insert_with(|| MemPg {
                p: (*c.state).clone(),
                objects: objs,
                removals: vec![],
                punches: vec![],
                stash,
                snapmap: {
                    let mut m = crate::snaps::MemMap::default();
                    for (clone, snaps) in moved {
                        m.apply(&crate::snaps::MapOp::Set { clone, snaps });
                    }
                    m
                },
            });
        }
    }

    fn merge_in(&mut self, target: SpgT, sources: &[SpgT]) {
        let mut objs = Vec::new();
        let mut maps = Vec::new();
        for s in sources {
            if let Some(mp) = self.pgs.remove(s) {
                maps.extend(mp.snapmap.all());
                objs.extend(mp.objects.into_iter().filter(|(h, _)| !h.is_temp()));
            }
        }
        let Some(t) = self.pgs.get_mut(&target) else {
            self.orphan_writes += 1;
            return;
        };
        t.objects.extend(objs);
        for (clone, snaps) in maps {
            t.snapmap.apply(&crate::snaps::MapOp::Set { clone, snaps });
        }
    }

    fn apply_op(&mut self, spg: SpgT, op: &StoreOp) {
        if matches!(op, StoreOp::CreatePg) {
            self.pgs.entry(spg).or_insert_with(|| MemPg {
                p: empty_persisted(spg),
                objects: BTreeMap::new(),
                removals: vec![],
                punches: vec![],
                stash: BTreeMap::new(),
                snapmap: Default::default(),
            });
            return;
        }
        if matches!(op, StoreOp::RemovePg { .. }) {
            self.pgs.remove(&spg);
            return;
        }
        #[cfg(feature = "test-knobs")]
        if matches!(op, StoreOp::WalTailLossComplete) {
            self.wal_tail_loss.remove(&spg);
        }
        // Every PG starts with `CreatePg`; a write to a PG that does not exist is a bug of the
        // caller (e.g. a write after deletion): count it and ignore it.
        let Some(pg) = self.pgs.get_mut(&spg) else {
            self.orphan_writes += 1;
            self.orphan_ops
                .push(format!("{spg}: {:?}", op).chars().take(80).collect());
            return;
        };
        match op {
            StoreOp::SplitOut { .. } | StoreOp::MergeIn { .. } => unreachable!("handled by submit"),
            StoreOp::CreatePg | StoreOp::RemovePg { .. } => unreachable!(),
            StoreOp::CacheWrite { .. } | StoreOp::WalTailLossComplete => {}
            StoreOp::PutEpoch(e) => pg.p.epoch = *e,
            StoreOp::PutInfo(i) => {
                pg.p.info = (**i).clone();
                pg.p.bytes_counted = true;
            }
            StoreOp::PutPastIntervals(pi) => pg.p.past_intervals = (**pi).clone(),
            // like the real store: the fast form leaves the persisted head behind (`PersistedPg::normalize` at load)
            StoreOp::LogAppendFast(es) => {
                pg.p.log
                    .log
                    .extend(es.iter().map(|e| e.entry().expect("encoded log entry")))
            }
            StoreOp::LogAppend(es) => {
                for e in es {
                    pg.p.log.head = e.version;
                    pg.p.log.can_rollback_to = e.version;
                    pg.p.log.rollback_info_trimmed_to = e.version;
                    pg.p.log.log.push_back(e.clone());
                }
            }
            StoreOp::LogTrim {
                to,
                dups_from,
                skipped,
                ..
            } => {
                let l = &mut pg.p.log;
                let n = l.log.partition_point(|e| e.version <= *to);
                for e in l.log.drain(..n) {
                    // the trimmed entries at or above `dups_from` become the dup records, the ones in `skipped` are
                    // below the dup window and are not (the store adapters drop their key range the same way)
                    if dups_from.is_some_and(|f| e.version >= f)
                        && !skipped.is_some_and(|(lo, hi)| e.version >= lo && e.version <= hi)
                    {
                        l.dups.extend(e.dups());
                    }
                }
                if *to > l.tail {
                    l.tail = *to;
                }
                match dups_from {
                    Some(f) => l.dups.retain(|d| d.version >= *f),
                    None => l.dups.clear(),
                }
            }
            StoreOp::LogAppendKeep(es) => {
                for e in es {
                    pg.p.log.head = e.version;
                    pg.p.log.log.push_back(e.clone());
                }
            }
            StoreOp::LogCursors {
                can_rollback_to,
                rollback_info_trimmed_to,
            } => {
                pg.p.log.can_rollback_to = *can_rollback_to;
                pg.p.log.rollback_info_trimmed_to = *rollback_info_trimmed_to;
            }
            StoreOp::LogHeadIs(h, c, r) => {
                let l = &pg.p.log;
                debug_assert_eq!(
                    (l.head, l.can_rollback_to, l.rollback_info_trimmed_to),
                    (*h, *c, *r),
                    "LogHeadIs hint differs from the stored log head"
                );
            }
            StoreOp::Shard(ops) => apply_shard_ops(pg, ops),
            StoreOp::LogRewind { to } => {
                let l = &mut pg.p.log;
                l.log.retain(|e| e.version.version <= to.version);
                l.head = *to;
                l.can_rollback_to = l.can_rollback_to.min(*to);
                l.rollback_info_trimmed_to = l.rollback_info_trimmed_to.min(*to);
            }
            StoreOp::LogSetHead(h) => {
                let l = &mut pg.p.log;
                l.head = *h;
                l.can_rollback_to = *h;
                l.rollback_info_trimmed_to = *h;
            }
            StoreOp::LogSetHeadKeep(h) => pg.p.log.head = *h,
            StoreOp::LinkPunch(soid) => {
                // no blocks to free here: the punched object reads zeros at its size, like the store's
                if let Some(o) = pg.objects.get_mut(soid)
                    && o.xattrs.contains_key(denc::dedup::LINK_ATTR)
                {
                    o.data.fill(0);
                    pg.punches.push(soid.clone());
                }
            }
            StoreOp::LogReplace(l) => pg.p.log = (**l).clone(),
            StoreOp::LogDups(d) => pg.p.log.dups = d.iter().cloned().collect(),
            StoreOp::Missing(ch) => {
                for (k, v) in ch {
                    match v {
                        Some(it) => {
                            pg.p.missing.missing.insert(k.clone(), it.clone());
                        }
                        None => {
                            pg.p.missing.missing.remove(k);
                        }
                    }
                }
            }
            StoreOp::MissingClear {
                may_include_deletes,
            } => {
                pg.p.missing.missing.clear();
                pg.p.missing.may_include_deletes = *may_include_deletes;
            }
            StoreOp::ApplyTxn { middle, data } | StoreOp::RecoveryTxn { middle, data } => {
                if let Err(e) = apply_txn(pg, spg, middle, data) {
                    self.bad_txns += 1;
                    self.last_bad_txn = Some(e);
                }
            }
            StoreOp::TxnHint(_) => {}
            StoreOp::ApplyTxnSplit { skel, refs, .. } => {
                let r = Transaction::decode_split(skel, refs, replwire::DEFAULT_PAGE)
                    .and_then(|t| t.encode_v9())
                    .map_err(|e| format!("transaction decode: {e}"))
                    .and_then(|blob| apply_txn(pg, spg, &[], &blob));
                if let Err(e) = r {
                    self.bad_txns += 1;
                    self.last_bad_txn = Some(e);
                }
            }
            StoreOp::RemoveObject(h) => {
                if pg.objects.remove(h).is_some() {
                    pg.removals.push((h.oid.clone(), "RemoveObject"));
                }
                if crate::snaps::is_clone(h) {
                    pg.snapmap
                        .apply(&crate::snaps::MapOp::Remove { clone: h.clone() });
                }
            }
            StoreOp::SnapMap(ops) => {
                for o in ops {
                    pg.snapmap.apply(o);
                }
            }
        }
    }
}

impl MemStore {
    /// Apply `txn` now: the in-memory store's synchronous form for its tests and tools (the `PgStoreOps` face is `queue`,
    /// which every store implements directly; adr 0756 step 13).
    pub fn submit(&mut self, spg: SpgT, txn: &StoreTxn) {
        self.apply(spg, txn);
    }

    /// Apply every op of `txn`: split / merge first, whatever their position. A bad op is counted (`bad_txns`).
    fn apply(&mut self, spg: SpgT, txn: &StoreTxn) {
        for op in txn
            .ops
            .iter()
            .filter(|o| matches!(o, StoreOp::SplitOut { .. } | StoreOp::MergeIn { .. }))
        {
            match op {
                StoreOp::SplitOut { children, .. } => self.split_out(spg, children),
                StoreOp::MergeIn { sources, .. } => self.merge_in(spg, sources),
                _ => {}
            }
        }
        for op in txn
            .ops
            .iter()
            .filter(|o| !matches!(o, StoreOp::SplitOut { .. } | StoreOp::MergeIn { .. }))
        {
            self.apply_op(spg, op);
        }
    }
}

impl PgStoreOps for MemStore {
    #[cfg(feature = "test-knobs")]
    fn wal_tail_loss_pending(&self, spg: SpgT) -> bool {
        self.wal_tail_loss.contains(&spg)
    }

    fn dedup_write_cfg(&self, _spg: SpgT) -> Option<DedupWriteCfg> {
        self.dedup_write
    }

    fn dedup_admit(&self, bytes: &[u8]) -> Option<DedupTicket> {
        (bytes.len() as u64 <= DEDUP_COPY_MAX.min(self.dedup_budget? / 8))
            .then(|| DedupTicket::new(bytes.len() as u64))
    }

    fn dedup_cand_push(&self, spg: SpgT, interval: u32, cand: DedupCand) {
        self.dedup_cands.borrow_mut().push((spg, interval, cand));
    }

    fn dedup_write_run(&self, client_busy: bool, _live: &dyn Fn(SpgT, u32) -> bool) -> bool {
        self.dedup_runs.borrow_mut().push(client_busy);
        false
    }

    fn set_dedup_tiers(&self, pools: BTreeSet<u64>) {
        *self.dedup_tiers.borrow_mut() = pools;
    }

    fn is_dedup_tier(&self, pool: u64) -> bool {
        self.dedup_tiers.borrow().contains(&pool)
    }

    fn admission_ready(&self) -> bool {
        #[cfg(feature = "test-knobs")]
        {
            !self.admission_paused.get()
        }
        #[cfg(not(feature = "test-knobs"))]
        {
            true
        }
    }
    fn lazy_info(&self) -> bool {
        !self.eager_info
    }
    fn list_temps(&self, spg: SpgT) -> Vec<Hobject> {
        #[cfg(feature = "test-knobs")]
        self.blocking_pg_load_ok("pg temps listing");
        self.temp_list(spg)
    }
    #[cfg(feature = "test-knobs")]
    fn list_temps_later(&self, spg: SpgT) -> Result<Vec<Hobject>, StoreReadError> {
        self.load_refused()?;
        Ok(self.temp_list(spg))
    }
    #[cfg(feature = "test-knobs")]
    fn lease_open(&self, spg: SpgT) -> u64 {
        let id = self.lease_next.get() + 1;
        self.lease_next.set(id);
        self.leases.borrow_mut().insert(id, spg);
        id
    }
    #[cfg(feature = "test-knobs")]
    fn lease_release(&self, lease: u64) {
        self.leases.borrow_mut().remove(&lease);
    }
    #[cfg(feature = "test-knobs")]
    fn reads_later<R>(&self, lease: u64, f: impl FnOnce() -> R) -> R
    where
        Self: Sized,
    {
        let outer = self.read_scope.replace(Some(lease));
        let r = f();
        self.read_scope.set(outer);
        r
    }
    #[cfg(feature = "test-knobs")]
    fn reads_refusable<R>(&self, f: impl FnOnce() -> R) -> Result<R, StoreReadError>
    where
        Self: Sized,
    {
        let outer = (self.refusable.replace(true), self.refused.replace(false));
        let r = f();
        let refused = self.refused.replace(outer.1);
        self.refusable.set(outer.0);
        if refused {
            Err(StoreReadError::Later)
        } else {
            Ok(r)
        }
    }
    #[cfg(feature = "test-knobs")]
    fn lease_session<R>(
        &self,
        lease: u64,
        f: impl FnOnce() -> Result<R, StoreReadError>,
    ) -> Result<R, StoreReadError>
    where
        Self: Sized,
    {
        let outer = self.session.replace(lease);
        let r = f();
        self.session.set(outer);
        r
    }
    #[cfg(feature = "test-knobs")]
    fn lease_release_pg(&self, spg: SpgT) {
        self.leases.borrow_mut().retain(|_, s| *s != spg);
    }
    #[cfg(feature = "test-knobs")]
    fn warm(&self, _spg: SpgT, _soid: &Hobject, _off: u64, _len: u64) -> bool {
        self.warm_calls.set(self.warm_calls.get() + 1);
        let w = self.warm_waits.get();
        if w == 0 {
            return true;
        }
        self.warm_waits.set(w - 1);
        false
    }
    #[cfg(feature = "test-knobs")]
    fn warm_data(&self, _spg: SpgT, soid: &Hobject, off: u64, len: u64) -> bool {
        self.data_calls.set(self.data_calls.get() + 1);
        self.data_probed
            .borrow_mut()
            .insert((soid.clone(), off, len));
        let w = self.data_waits.get();
        if w == 0 {
            return true;
        }
        self.data_waits.set(w - 1);
        false
    }
    #[cfg(feature = "test-knobs")]
    fn warm_log(&self, _spg: SpgT, _head: Eversion) -> bool {
        self.log_calls.set(self.log_calls.get() + 1);
        let w = self.log_waits.get();
        if w == 0 {
            return true;
        }
        self.log_waits.set(w - 1);
        false
    }
    fn list_pgs(&self) -> Vec<SpgT> {
        #[cfg(feature = "test-knobs")]
        self.blocking_pg_load_ok("pg listing");
        self.pgs.keys().copied().collect()
    }
    #[cfg(feature = "test-knobs")]
    fn list_pgs_later(&self) -> Result<Vec<SpgT>, StoreReadError> {
        self.load_refused()?;
        Ok(self.pgs.keys().copied().collect())
    }
    fn load_pg(&self, spg: SpgT) -> Option<PersistedPg> {
        #[cfg(feature = "test-knobs")]
        self.blocking_pg_load_ok("pg load");
        self.load_pg_state(spg)
    }
    #[cfg(feature = "test-knobs")]
    fn load_pg_later(&self, spg: SpgT) -> Result<Option<PersistedPg>, StoreReadError> {
        self.load_refused()?;
        Ok(self.load_pg_state(spg))
    }
    fn queue(&mut self, spg: SpgT, txn: &StoreTxn, _token: u64) -> Queued {
        // every op applies now, so the txn is durable when this returns; a bad op is reported as rejected
        let before = self.bad_txns;
        self.apply(spg, txn);
        match (self.bad_txns > before, &self.last_bad_txn) {
            (true, Some(e)) => Queued::Rejected(e.clone()),
            _ => Queued::Durable,
        }
    }
    fn recovery_info_checked(
        &self,
        spg: SpgT,
        soid: &Hobject,
    ) -> Result<ObjectRecoveryInfo, StoreReadError> {
        #[cfg(feature = "test-knobs")]
        self.rec_read_refused()?;
        let ob = self
            .pgs
            .get(&spg)
            .and_then(|p| p.objects.get(soid))
            .ok_or(StoreReadError::NoObject)?;
        let oi = denc::from_slice::<ObjectInfo>(
            ob.xattrs
                .get(b"_".as_slice())
                .ok_or(StoreReadError::Corrupt)?,
        )
        .map_err(|_| StoreReadError::Corrupt)?;
        // a clone carries its head's SnapSet (spec replication 6.2): the receiver derives the mapper entry from it
        let src = if crate::snaps::is_clone(soid) {
            let mut h = soid.clone();
            h.snap = denc::types::SnapId::NOSNAP;
            self.pgs.get(&spg).and_then(|p| p.objects.get(&h))
        } else {
            Some(ob)
        };
        let ss = match src.and_then(|o| o.xattrs.get(b"snapset".as_slice())) {
            Some(b) => denc::from_slice::<SnapSet>(b).map_err(|_| StoreReadError::Corrupt)?,
            None => SnapSet::default(),
        };
        Ok(ObjectRecoveryInfo {
            soid: soid.clone(),
            version: oi.version,
            size: ob.data.len() as u64,
            copy_subset: BTreeMap::from([(0, ob.data.len() as u64)]),
            clone_subset: BTreeMap::new(),
            object_exist: true,
            // omap keys are not counted (adr 0610); the field stays on the wire for classic peers
            num_omap_keys: 0,
            oi,
            ss,
        })
    }
    fn build_push(
        &self,
        spg: SpgT,
        ri: &ObjectRecoveryInfo,
        before: &ObjectRecoveryProgress,
        max_chunk: u64,
        max_omap_entries: usize,
    ) -> Result<PushOp, StoreReadError> {
        #[cfg(any(test, feature = "test-knobs"))]
        if let Some(e) = self.push_error.take() {
            return Err(e);
        }
        #[cfg(any(test, feature = "test-knobs"))]
        if !before.first
            && self
                .push_continue_error
                .borrow()
                .as_ref()
                .is_some_and(|(o, _)| *o == ri.soid)
        {
            let (_, e) = self
                .push_continue_error
                .borrow_mut()
                .take()
                .expect("armed continuation failure");
            return Err(e);
        }
        #[cfg(feature = "test-knobs")]
        self.rec_read_refused()?;
        let ob = self
            .pgs
            .get(&spg)
            .and_then(|p| p.objects.get(&ri.soid))
            .ok_or(StoreReadError::NoObject)?;
        let oi = denc::from_slice::<ObjectInfo>(
            ob.xattrs
                .get(b"_".as_slice())
                .ok_or(StoreReadError::NoObject)?,
        )
        .map_err(|_| StoreReadError::NoObject)?;
        if oi.version != ri.version {
            return Err(StoreReadError::VersionMismatch);
        }
        let mut after = before.clone();
        let mut budget = max_chunk;
        let mut op = PushOp {
            soid: ri.soid.clone(),
            version: ri.version,
            recovery_info: ri.clone(),
            before_progress: before.clone(),
            ..Default::default()
        };
        if before.first {
            op.omap_header = ob.omap_header.clone();
            for (k, v) in &ob.xattrs {
                op.attrset.insert(k.clone(), v.clone());
            }
            after.first = false;
        }
        if !before.omap_complete {
            let mut stopped = false;
            for (n, (k, v)) in ob
                .omap
                .range(before.omap_recovered_to.clone()..)
                .enumerate()
            {
                let sz = (k.len() + v.len()) as u64;
                if n > 0 && (n >= max_omap_entries || sz >= budget) {
                    after.omap_recovered_to = k.clone();
                    stopped = true;
                    break;
                }
                op.omap_entries.insert(k.clone(), v.clone());
                budget = budget.saturating_sub(sz);
            }
            if !stopped {
                after.omap_complete = true;
            }
        }
        let range_end = ri.copy_subset.iter().map(|(s, l)| s + l).max().unwrap_or(0);
        if ob.xattrs.contains_key(MEM_LINK_ATTR) {
            // linked (doc/spec/dedup-linking.md 8): the data range goes as one sparse hole, like the real store
            after.data_recovered_to = range_end;
        } else if budget > 0 && !ri.copy_subset.is_empty() {
            // single contiguous span from data_recovered_to
            let start = before.data_recovered_to;
            let end = (start + budget).min(range_end).min(ob.data.len() as u64);
            if end > start {
                op.data = ob.data[start as usize..end as usize].to_vec().into();
                op.data_included = BTreeMap::from([(start, end - start)]);
            }
            after.data_recovered_to = if start + budget >= range_end {
                range_end
            } else {
                end
            };
        } else if ri.copy_subset.is_empty() {
            after.data_recovered_to = 0;
        }
        let done_data = after.data_recovered_to >= range_end;
        if done_data {
            after.data_complete = true;
        }
        // A multi-chunk receiver builds a fresh temp object: even clean omap must
        // be sent before that temp can replace the live copy (replication.md 6.3).
        if before.first && before.omap_complete && !after.data_complete {
            after.omap_complete = false;
        }
        op.after_progress = after;
        Ok(op)
    }
    fn list_objects(
        &self,
        spg: SpgT,
        begin: &Hobject,
        _min: usize,
        max: usize,
    ) -> Result<ObjListing, StoreReadError> {
        if self.list_error {
            return Err(StoreReadError::Io);
        }
        #[cfg(feature = "test-knobs")]
        if self.read_scope.get().is_some() {
            self.list_sessions.borrow_mut().push(self.session.get());
            self.read_refused()?;
        }
        Ok(self.list_objects_impl(spg, begin, max))
    }
    fn omap_keys_over(
        &self,
        spg: SpgT,
        soid: &Hobject,
        limit: u64,
    ) -> Result<bool, StoreReadError> {
        if self.omap_probe_error {
            return Err(StoreReadError::Io);
        }
        #[cfg(feature = "test-knobs")]
        {
            self.read_refused()?;
            let w = self.probe_waits.get();
            if self.read_scope.get().is_some() && w > 0 {
                self.probe_waits.set(w - 1);
                return Err(StoreReadError::Later);
            }
        }
        self.pgs
            .get(&spg)
            .and_then(|p| p.objects.get(soid))
            .map(|o| o.omap.len() as u64 > limit)
            .ok_or(StoreReadError::NoObject)
    }
    fn object_version(&self, spg: SpgT, soid: &Hobject) -> Result<Eversion, StoreReadError> {
        #[cfg(feature = "test-knobs")]
        self.read_refused()?;
        let ob = self
            .pgs
            .get(&spg)
            .and_then(|p| p.objects.get(soid))
            .ok_or(StoreReadError::NoObject)?;
        let b = ob
            .xattrs
            .get(b"_".as_slice())
            .ok_or(StoreReadError::Corrupt)?;
        denc::from_slice::<ObjectInfo>(b)
            .map(|oi| oi.version)
            .map_err(|_| StoreReadError::Corrupt)
    }
    fn build_scrub_map(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
        deep: bool,
        max_objects: usize,
        max_bytes: u64,
    ) -> Result<crate::scrub::ScrubPart, StoreReadError> {
        #[cfg(feature = "test-knobs")]
        self.scrub_refused()?;
        Ok(self.scrub_part(spg, start, end, deep, max_objects, max_bytes))
    }
    fn build_scrub_map_ec(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
        deep: bool,
        max_objects: usize,
        max_bytes: u64,
        mode: replwire::ecscrub::EcScrubMode,
        chunk: u32,
    ) -> Result<crate::scrub::ScrubPart, StoreReadError> {
        #[cfg(feature = "test-knobs")]
        self.scrub_refused()?;
        Ok(self.scrub_part_ec(spg, start, end, deep, max_objects, max_bytes, mode, chunk))
    }
    fn reset_scrub(&self, spg: SpgT) {
        if let Some(f) = self.ec_fp.borrow_mut().get_mut(&spg) {
            f.entries.clear();
            f.captured.clear();
        }
    }
    fn dedup_ec_enabled(&self, _pool: u64) -> bool {
        !self.ec_fp_off
    }
    fn scrub_ec_fp(&self, spg: SpgT, role: Option<crate::ecfp::EcFpRole>) {
        self.ec_fp.borrow_mut().entry(spg).or_default().role = role;
    }
    fn scrub_ec_fp_take(&self, spg: SpgT) -> Vec<replwire::EcFpEntry> {
        self.ec_fp
            .borrow()
            .get(&spg)
            .map(|f| f.entries.values().cloned().collect())
            .unwrap_or_default()
    }
    fn dedup_ec_eligible(&self, size: u64, count: bool) -> bool {
        let (small, large) = (
            size < self.ec_fp_min.get(),
            self.ec_fp_max.get() != 0 && size > self.ec_fp_max.get(),
        );
        if count {
            self.ec_stat(|s| {
                s.small += u64::from(small && size > 0);
                s.large += u64::from(large);
            });
        }
        size > 0 && !small && !large
    }
    fn dedup_record_ec(
        &self,
        spg: SpgT,
        oid: &Hobject,
        f: &[u8; 32],
        all_zero: bool,
        version: Eversion,
    ) {
        if all_zero && !self.ec_fp_zero.get() {
            self.ec_stat(|s| s.zero += 1);
            return;
        }
        if !self
            .ec_fp
            .borrow()
            .get(&spg)
            .is_some_and(|p| p.captured.contains(oid))
        {
            return;
        }
        self.ec_stat(|s| s.ec_recorded += 1);
        // one record per object: a rescrub replaces it
        let mut recs = self.ec_records.borrow_mut();
        recs.retain(|r| !(r.spg == spg && r.oid == *oid));
        recs.push(MemEcRecord {
            spg,
            oid: oid.clone(),
            f: *f,
            version,
        });
    }
    fn dedup_ec_event(&self, e: EcFpEvent) {
        self.ec_stat(|s| match e {
            EcFpEvent::Incomplete => s.ec_incomplete += 1,
            EcFpEvent::VersionMismatch => s.ec_version_mismatch += 1,
            EcFpEvent::Dropped => s.ecfp_dropped += 1,
        });
    }
    fn dedup_skipped(&self) -> DedupSkipped {
        self.ec_stats.get()
    }
    fn ec_read(
        &self,
        spg: SpgT,
        soid: &Hobject,
        off: u64,
        len: u64,
    ) -> Result<(Vec<u8>, u64), i32> {
        #[cfg(feature = "test-knobs")]
        self.ec_refused()?;
        let o = self
            .pgs
            .get(&spg)
            .and_then(|p| p.objects.get(soid))
            .ok_or(-2)?;
        let size = o.data.len() as u64;
        let s = (off.min(size)) as usize;
        let e = off.saturating_add(len).min(size) as usize;
        Ok((o.data[s..e].to_vec(), size))
    }
    fn ec_getattrs(&self, spg: SpgT, soid: &Hobject) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, i32> {
        #[cfg(feature = "test-knobs")]
        self.ec_refused()?;
        self.pgs
            .get(&spg)
            .and_then(|p| p.objects.get(soid))
            .map(|o| o.xattrs.clone())
            .ok_or(-2)
    }
    fn ec_omap_header(&self, spg: SpgT, soid: &Hobject) -> Result<Vec<u8>, i32> {
        #[cfg(feature = "test-knobs")]
        self.ec_refused()?;
        self.pgs
            .get(&spg)
            .and_then(|p| p.objects.get(soid))
            .map(|o| o.omap_header.clone())
            .ok_or(-2)
    }
    fn ec_omap_read(
        &self,
        spg: SpgT,
        soid: &Hobject,
        after: Option<&[u8]>,
        max_bytes: u64,
        max_entries: usize,
    ) -> Result<(Vec<(Vec<u8>, Vec<u8>)>, bool), i32> {
        #[cfg(feature = "test-knobs")]
        self.ec_refused()?;
        let o = self
            .pgs
            .get(&spg)
            .and_then(|p| p.objects.get(soid))
            .ok_or(-2)?;
        Ok(crate::ecopt::omap_batch(
            o.omap
                .range::<[u8], _>((
                    after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded),
                    std::ops::Bound::Unbounded,
                ))
                .map(|(k, v)| (k.clone(), v.clone())),
            max_bytes,
            max_entries,
        ))
    }
    fn ec_list_stash(
        &self,
        spg: SpgT,
        _cur: &mut StashCursor,
        _batch: usize,
    ) -> Result<(Vec<(Hobject, u64)>, bool), StoreReadError> {
        #[cfg(feature = "test-knobs")]
        self.stash_refused()?;
        // in memory: one batch answers the whole listing (no loads, so no cursor and no refusal of its own)
        Ok((
            self.pgs
                .get(&spg)
                .map(|p| p.stash.keys().cloned().collect())
                .unwrap_or_default(),
            true,
        ))
    }
    fn link_objs(&self, spg: SpgT) -> u64 {
        self.pgs.get(&spg).map_or(0, |p| {
            p.objects
                .iter()
                .filter(|(h, o)| !h.is_temp() && o.xattrs.contains_key(denc::dedup::LINK_ATTR))
                .count() as u64
        })
    }
    fn may_hold_links(&self) -> bool {
        true
    }
    fn object_stats(&self, spg: SpgT) -> (u64, u64) {
        self.pgs.get(&spg).map_or((0, 0), |p| {
            let v = p.objects.iter().filter(|(h, _)| !h.is_temp());
            let (n, b) = v.fold((0u64, 0u64), |(n, b), (_, o)| {
                (n + 1, b + o.data.len() as u64)
            });
            (n, b)
        })
    }
    fn snapmap_next(
        &self,
        spg: SpgT,
        snap: u64,
        max: usize,
    ) -> Result<Vec<Hobject>, StoreReadError> {
        #[cfg(feature = "test-knobs")]
        self.scrub_refused()?;
        if self.snapmap_error {
            return Err(StoreReadError::Io);
        }
        match self.pgs.get(&spg) {
            Some(p) => p.snapmap.next(snap, max),
            None => Ok(Vec::new()),
        }
    }
    fn snapmap_get_checked(
        &self,
        spg: SpgT,
        clone: &Hobject,
    ) -> Result<Option<Vec<u64>>, StoreReadError> {
        #[cfg(feature = "test-knobs")]
        self.read_refused()?;
        if self.snapmap_error {
            return Err(StoreReadError::Io);
        }
        Ok(self.pgs.get(&spg).and_then(|p| p.snapmap.get(clone)))
    }
    fn snapmap_seek_snap(&self, spg: SpgT, snap: u64) -> Result<Option<u64>, StoreReadError> {
        #[cfg(feature = "test-knobs")]
        self.scrub_refused()?;
        if self.snapmap_error {
            return Err(StoreReadError::Io);
        }
        match self.pgs.get(&spg) {
            Some(p) => p.snapmap.seek_snap(snap),
            None => Ok(None),
        }
    }
    fn snapmap_scan(
        &self,
        spg: SpgT,
        from: &[u8],
        max: usize,
    ) -> Result<(Vec<u64>, Option<Vec<u8>>), StoreReadError> {
        #[cfg(feature = "test-knobs")]
        self.purged_refused()?;
        if self.snapmap_error {
            return Err(StoreReadError::Io);
        }
        match self.pgs.get(&spg) {
            Some(p) => p.snapmap.scan(from, max),
            None => Ok((Vec::new(), None)),
        }
    }
    fn snapmap_check(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
    ) -> Result<(Vec<crate::snaps::MapOp>, Vec<String>), StoreReadError> {
        #[cfg(feature = "test-knobs")]
        self.scrub_refused()?;
        if self.snapmap_error {
            return Ok((
                Vec::new(),
                vec![format!("{SNAPMAP_READ_ERR}listing the clones failed")],
            ));
        }
        let Some(p) = self.pgs.get(&spg) else {
            return Ok(Default::default());
        };
        let clones = p
            .objects
            .range(start.clone()..)
            .take_while(|(h, _)| *h < end)
            .filter(|(h, _)| crate::snaps::is_clone(h))
            .map(|(h, _)| (h.clone(), p.snapmap.get(h)))
            .collect();
        Ok(snapmap_check_with(clones, |h| {
            p.objects
                .get(h)
                .and_then(|o| o.xattrs.get(b"snapset".as_slice()))
                .and_then(|b| denc::from_slice::<SnapSet>(b).ok())
        }))
    }
    fn snapmap_key_scan(&self, _spg: SpgT) -> Result<Vec<String>, StoreReadError> {
        #[cfg(feature = "test-knobs")]
        self.scrub_refused()?;
        Ok(Vec::new())
    }
}

impl MemStore {
    /// [`PgStoreOps::list_objects`] body: one slice of at most `max`, exactly what is present; `min` is ignored (a real
    /// store only needs it for its read amortization).
    fn list_objects_impl(&self, spg: SpgT, begin: &Hobject, max: usize) -> ObjListing {
        let Some(p) = self.pgs.get(&spg) else {
            return ObjListing::empty();
        };
        let mut out = ObjListing::empty();
        for (h, o) in p.objects.range(begin.clone()..) {
            if h.is_temp() {
                continue;
            }
            if out.objs.len() + out.corrupt.len() >= max {
                out.next = h.clone();
                break;
            }
            match o
                .xattrs
                .get(b"_".as_slice())
                .and_then(|b| denc::from_slice::<ObjectInfo>(b).ok())
            {
                Some(oi) => out.objs.push((h.clone(), oi.version)),
                None => out.corrupt.push(h.clone()),
            }
        }
        out
    }
}

// ---------------------------------------------------------------- PG migration between cores (adr 0031)

use std::collections::VecDeque;

/// Why a migration import batch was not applied (adr 0031 am. 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigImportError {
    /// The store has no room for the batch: nothing of it was applied, the store keeps serving (the move is undone
    /// and deferred, never a store failure).
    NoSpace,
    /// Any other failure (the store is broken).
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigOp {
    /// Create the collection.
    Coll { bits: u32 },
    /// (Re)create an object with its xattrs and omap header.
    Obj {
        oid: Ghobject,
        attrs: Vec<(Vec<u8>, Vec<u8>)>,
        hdr: Vec<u8>,
    },
    /// Omap keys of an object.
    Omap {
        oid: Ghobject,
        kv: Vec<(Vec<u8>, Vec<u8>)>,
    },
    /// A non-zero run of object data.
    Data {
        oid: Ghobject,
        off: u64,
        data: Vec<u8>,
    },
    /// Final size of an object (also creates trailing holes).
    Size { oid: Ghobject, size: u64 },
    /// Local store metadata, copied with the last batch of a PG migration.
    WalTailLoss { key: Vec<u8> },
}

impl MigOp {
    /// Payload bytes (flow control).
    pub fn bytes(&self) -> usize {
        match self {
            MigOp::Data { data, .. } => data.len(),
            MigOp::WalTailLoss { key } => key.len(),
            MigOp::Omap { kv, .. } => kv.iter().map(|(k, v)| k.len() + v.len()).sum(),
            MigOp::Obj { attrs, hdr, .. } => {
                hdr.len() + attrs.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>()
            }
            _ => 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ObjPos {
    pub oid: Ghobject,
    pub size: u64,
    pub off: u64,
    pub omap_from: Option<Vec<u8>>,
    pub omap_done: bool,
    pub started: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Start,
    Objects,
    Meta,
    Done,
}

/// Where an export stopped.
#[derive(Debug, Clone)]
pub struct ExportCursor {
    pub list: Ghobject,
    pub listed_all: bool,
    pub queue: VecDeque<Ghobject>,
    pub cur: Option<ObjPos>,
    pub phase: Phase,
    pub generation: u64,
    /// Residency lease of a refused step (adr 0756 form R; 0 = none): opened at its first refusal, released when a step
    /// succeeds or the export is dropped.
    pub lease: u64,
}

impl Default for ExportCursor {
    fn default() -> Self {
        ExportCursor {
            list: Ghobject::MIN(),
            listed_all: false,
            queue: VecDeque::new(),
            cur: None,
            phase: Phase::Start,
            generation: 0,
            lease: 0,
        }
    }
}

/// Where the held-instance listing ([`PgStoreOps::mig_pgs`], adr 0756 step 13) stopped.
#[derive(Debug, Clone, Default)]
pub struct PgListCursor {
    /// The store's PG collections as the listing took them (empty: not taken yet).
    pub colls: Vec<SpgT>,
    /// Position in `colls`: the collections before it are confirmed; a refused batch resumes at the first
    /// unconfirmed one (the probe that was refused, not the batch's start).
    pub at: usize,
    /// Residency leases of the batch in flight, one per store shard (as [`ExportCursor::lease`]; empty: none).
    pub leases: Vec<u64>,
    /// End of the batch in flight (`cur.at`'s original range, 0: none in flight): a re-run completes the refused
    /// batch's own range, so one run lists at most `batch` collections however many times it was refused.
    pub end: usize,
    /// The refused batch's confirmed results so far: a re-run returns them with the rest (a probed collection is
    /// confirmed - probed once, listed once, never probed again by this listing).
    pub out: Vec<SpgT>,
}

/// Where the EC stash listing ([`PgStoreOps::ec_list_stash`], adr 0756 step 13) stopped.
#[derive(Debug, Clone, Default)]
pub struct StashCursor {
    /// The first stash object the next batch lists (`None`: from the start of the collection).
    pub after: Option<Ghobject>,
}

/// Where a headroom scan ([`PgStoreOps::mig_size`]) stopped.
#[derive(Debug, Clone, Default)]
pub struct SizeCursor {
    /// Listing position (`None`: the scan has not started).
    pub list: Option<Ghobject>,
    pub listed_all: bool,
    /// Listed objects whose omap is not summed yet; the omap position of the first.
    pub queue: VecDeque<Ghobject>,
    pub omap_from: Vec<u8>,
    /// Data and object bytes from the collection counters, omap bytes so far.
    pub base: u64,
    pub omap: u64,
    /// Residency lease of a refused step (as [`ExportCursor::lease`]).
    pub lease: u64,
}

/// Why a migration read step returned no result (adr 0756 step 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigError {
    /// Not an error: the step needs store loads (submitted) or waits for a txn of the PG; run it again once
    /// [`PgStoreOps::progress`] moved.
    Later,
    /// The store failed (fail-stop).
    Failed(String),
}

/// [`PgStoreOps::progress`]: equal values = the store did not move in between.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreProgress(pub [u64; 5]);

/// Placement of an object's local copy on this OSD's device for the lab `object_blocks` command
/// (adr 0787-lab-object-blocks, TEST ONLY): its size and either the inline-data marker or its data extents with the
/// device identity and block addresses.
#[cfg(feature = "lab-object-blocks")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectBlocks {
    /// Object size (logical bytes).
    pub size: u64,
    /// The data lives inline in the tree (no device blocks).
    pub inline: bool,
    /// Device identity as the backend names it (block node, `spdk`, lab file name).
    pub device: String,
    /// That device's LBA size in bytes.
    pub lba_size: u32,
    /// Data extents in logical order (empty for an inline object).
    pub extents: Vec<ObjectExtent>,
}

/// One data extent of a local object copy: its logical range and the device run behind it.
#[cfg(feature = "lab-object-blocks")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectExtent {
    /// Logical byte offset of the extent's first byte.
    pub offset: u64,
    /// Logical bytes of the object in the extent (its device run is whole blocks, so the object's last extent can be
    /// shorter; of a compressed extent: the bytes its chunk stands for).
    pub length: u64,
    /// First device block (engine blocks of 4 KiB).
    pub pba: u64,
    /// Device blocks of the extent (physical).
    pub blocks: u32,
    /// The blocks are a compressed chunk standing for `length` logical bytes.
    pub compressed: bool,
    /// The blocks may be shared with a clone or dedup link (refcounted).
    pub shared: bool,
    /// Recorded crc32c of the extent's first device block (salted with its block address).
    pub crc: u32,
}

/// Inline-compression counters ([`PgStoreOps::comp_perf`]), cumulative; times in ns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompPerf {
    pub ok: u64,
    pub rejected: u64,
    pub sampled_out: u64,
    /// Compressed chunk windows rewritten by the chunk space rule (adr 0059 am. 4).
    pub gc_merged: u64,
    pub decomp: u64,
    pub comp_ns: u64,
    pub decomp_ns: u64,
    /// Data staging (adr 0061 am. 4): bytes copied into device buffers / written by reference (zero copy) / whose
    /// block crcs came from the receive pass.
    pub staged_bytes: u64,
    pub zc_bytes: u64,
    pub crc_reused_bytes: u64,
    /// Placement bytes covered by a shifted receipt CRC grid.
    pub placement_crc_reblocked_bytes: u64,
    /// Source bytes newly hashed to construct shifted receipt CRCs.
    pub placement_crc_hashed_bytes: u64,
    /// Store residency probes of the op gate (`warm*`) refused: shard admission headroom / object metadata page loading
    /// (or the object is written by a parked txn) / PG log page loading (or the PG has a parked txn) / data block read
    /// (`opexec::view::gate_why`).
    pub probe_refused_admission: u64,
    pub probe_refused_obj: u64,
    pub probe_refused_log: u64,
    pub probe_refused_data: u64,
}

/// Background PG deletion progress ([`PgStoreOps::removal_progress`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RemovalProgress {
    /// PGs queued for deletion.
    pub pgs: u32,
    /// Objects deleted since mount.
    pub objs_done: u64,
    /// Estimated objects left in the queued PGs (their object counts at queue time minus what was deleted since).
    pub objs_left: u64,
}

/// Cross-core message of the elastic shard pool (adr 0021 am. 52/53); mirrors the store's `LendMsg` so this crate stays
/// free of the store. The OSD moves it over its core lanes; shards are device-wide ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolMsg {
    /// Borrower -> pool owner core: `shard` wants a chunk (`short`: its allocation failed, it may wait for a return).
    Request { shard: u32, short: bool },
    /// Owner -> borrower core, after the table write is durable.
    Grant {
        shard: u32,
        slot: u32,
        phys: u64,
        pool: u64,
    },
    /// Owner -> borrower core: the pool is empty.
    Deny { shard: u32, pool: u64 },
    /// Borrower -> pool owner core (adr 0021 am. 57): slot `slot` of `shard` at engine block `phys` is a hole, write the free entry.
    Return { shard: u32, slot: u32, phys: u64 },
    /// Owner -> core of a shard denied earlier: the pool grew (`pool` free blocks).
    Grew { shard: u32, pool: u64 },
    /// Owner -> core of `shard`: free pool blocks now and the owner's view of `shard` (spare of the others, returns
    /// asked of it, progress for a waiter; after mount and every change).
    Size {
        shard: u32,
        pool: u64,
        spare: u64,
        target: u64,
        prog: u64,
    },
    /// Borrower -> pool owner core: chunks `shard` could give back on demand, its evacuation progress.
    Spare { shard: u32, chunks: u64, prog: u64 },
}

/// One UNREF queue record of a store (dedup linking, doc/spec/dedup-linking.md 5, 8): link `link_id` of incarnation
/// `incarnation` of master `master` (object name `<alg>.<hex digest>`) in `tier_pool`, released by an unlink of `oid`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnrefRec {
    /// The record key (scan cursor, delete) and its device shard.
    pub key: Vec<u8>,
    pub shard: u32,
    pub tier_pool: i64,
    pub incarnation: u64,
    pub link_id: u64,
    pub master: String,
    pub alg: u8,
    pub digest: Vec<u8>,
    pub oid: Hobject,
}

/// One pending index record of a store (dedup linking, doc/spec/dedup-linking.md 7): master `oid` holds (or held)
/// pending link keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendRec {
    /// The record key (scan cursor) and its device shard.
    pub key: Vec<u8>,
    pub shard: u32,
    pub oid: Hobject,
    /// The EC shard the record's PG collection holds on this OSD (`NO_SHARD`: replicated PG).
    pub pg_shard: denc::types::ShardId,
}

/// Why [`PgStoreOps::unref_scan`] / [`PgStoreOps::pend_scan`] returned no records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnrefScanErr {
    /// A tree page is loading (its read was submitted): scan again later.
    Busy,
    /// The store could not read its records.
    Failed(String),
}

/// One core's dedup info listing request (adr 0593-dedup-deep-scrub-reformat, dedup-collection.md 6): digest shard `shard`
/// of `2^shard_bits` of `pool`, after the raw record key `after` (the fork's key bytes, empty = from the start), at most
/// `max` records with time `>= retrieve_after_ns`; records older than `remove_before_ns` are deleted on the way;
/// `max_duration_s` > 0 bounds the iteration (at least one record per call).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DedupListReq {
    pub pool: i64,
    /// Current acting-primary ownership indexed by PG seed; length = pool pg_num.
    /// Shared with the per-core memo so listing parts do not copy the vector.
    /// Empty (including an absent pool/map) returns no records; pruning still runs.
    pub primary_pgs: std::sync::Arc<[bool]>,
    pub shard: u32,
    pub shard_bits: u32,
    pub after: Vec<u8>,
    pub max: usize,
    pub retrieve_after_ns: u64,
    pub remove_before_ns: u64,
    pub max_duration_s: f64,
    /// Maximum examined records, including skipped/pruned ones (0 = unlimited).
    pub max_examined: usize,
}

/// An EC source fingerprint outcome the PG decides (doc/spec/dedup-collection.md 12.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcFpEvent {
    /// An object lacks a data shard's fingerprint (degraded PG, classic member, lost or preempted message).
    Incomplete,
    /// A shard reported another version or length than the primary's object_info implies.
    VersionMismatch,
    /// A fingerprint message was dropped (not expected, bad content).
    Dropped,
}

/// Objects dedup info collection skipped since mount (`bluestore dedup stats`), and the EC source fingerprint counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DedupSkipped {
    /// Shard objects hashed (12.3).
    pub ec_hashed: u64,
    /// EC records staged (12.5).
    pub ec_recorded: u64,
    /// [`EcFpEvent::Incomplete`].
    pub ec_incomplete: u64,
    /// [`EcFpEvent::VersionMismatch`].
    pub ec_version_mismatch: u64,
    /// [`EcFpEvent::Dropped`].
    pub ecfp_dropped: u64,
    /// All-zero objects (`flashstore_dedup_zero_objects` false).
    pub zero: u64,
    /// Objects below `flashstore_dedup_min_object_size`.
    pub small: u64,
    /// Objects above the linkable cap (`opwire::dedup_link::DEDUP_MAX_OBJECT`).
    pub large: u64,
    /// Objects with a current dedup record.
    pub current: u64,
    /// Deferred write-time records (doc/spec/dedup-collection.md 13).
    pub wrec: WriteRecCounters,
}

/// Counters of the deferred write-time records of one core (the budget gauges are of the whole OSD).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WriteRecCounters {
    /// Offers at durable handoff plus refused copy attempts.
    pub offered: u64,
    /// Candidates admitted.
    pub queued: u64,
    /// Physical bytes copied by candidate writes, including block padding and abandoned snapshots.
    pub copied_bytes: u64,
    /// Admission drops: budget full, object too large, recent eviction or hasher backlog, queue full. Admitted candidates
    /// end as recorded or stale (the object changed), retry exhausted, store error, evicted, no longer primary, all zero,
    /// or option off.
    pub dropped_budget_full: u64,
    pub dropped_too_large: u64,
    pub dropped_busy: u64,
    pub dropped_queue: u64,
    pub dropped_stale: u64,
    pub dropped_retry_exhausted: u64,
    pub dropped_error: u64,
    pub dropped_evicted: u64,
    pub dropped_primary: u64,
    /// All-zero objects (zero objects are not collected).
    pub dropped_zero: u64,
    /// Candidates cleared when disabled or handed off while disabled.
    pub dropped_off: u64,
    /// Records made, bytes hashed for them, nanoseconds of hashing.
    pub recorded: u64,
    pub hashed_bytes: u64,
    pub hash_ns: u64,
    /// Candidates waiting now (gauge).
    pub depth: u64,
    /// Admitted bytes still to hash, including tickets awaiting durable handoff.
    pub unhashed_bytes: u64,
    /// Unread written cache occupancy, peak and effective ceiling (OSD gauges).
    pub budget_used: u64,
    pub budget_peak: u64,
    pub budget: u64,
}

/// One record of a listing: its raw key and fields; `digest_alg` = the store's digest algorithm code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DedupEntry {
    pub key: Vec<u8>,
    pub digest: Vec<u8>,
    pub digest_alg: u8,
    pub ts_ns: u64,
    pub onode_id: u64,
    pub incarnation: u64,
    /// Object hash in bitwise-key form.
    pub hash_key: u32,
}

/// One core's listing result: records in key order, the last key it examined (taken, skipped or pruned; empty = none) and
/// whether it reached the end of the shard range.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DedupListPart {
    pub entries: Vec<DedupEntry>,
    pub examined: Vec<u8>,
    pub completed: bool,
}

/// The state of one `bluestore dedup stats` scan of a core (adr 0756 step 10, [`PgStoreOps::dedup_stats_step`]): the
/// index position, the totals so far and the residency leases of the dedup shards: opened at the refusal of the batch in
/// flight so its re-runs get further, released when that batch completes (a scan pins only the pages of its batch).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DedupStats {
    /// Next index key to read (`None` = the range start).
    pub from: Option<Vec<u8>>,
    /// Record bytes and entries counted so far (bytes include the pool's pointer records).
    pub bytes: u64,
    pub entries: u64,
    /// The range the scan is in: 0 the pool's records, 1 its pointer records (bytes only), 2 the OSD-wide UNREF queue of
    /// dedup linking (counted in `unref`).
    pub phase: u8,
    /// UNREF queue records counted so far (any pool, doc/spec/dedup-linking.md 8).
    pub unref: u64,
    /// Residency leases of the scanned dedup shards while a batch waits for its index pages (empty = none held).
    pub leases: Vec<u64>,
}

/// Merge the parts of all cores into one listing of at most `max` records: (records, cursor, completed). The cursor is the
/// last key every core has examined up to (records past it are dropped and come again with the next call), so no record
/// is skipped; `completed` = every core reached its range end and nothing was dropped.
pub fn merge_dedup_parts(
    parts: Vec<DedupListPart>,
    max: usize,
) -> (Vec<DedupEntry>, Vec<u8>, bool) {
    // the lowest key an incomplete core stopped at bounds what is known to be complete
    let bound = parts
        .iter()
        .filter(|p| !p.completed)
        .map(|p| p.examined.clone())
        .min();
    let mut all: Vec<DedupEntry> = parts.into_iter().flat_map(|p| p.entries).collect();
    all.sort_unstable_by(|a, b| a.key.cmp(&b.key));
    if let Some(b) = &bound {
        all.retain(|e| e.key <= *b);
    }
    let truncated = all.len() > max;
    all.truncate(max);
    let next = match (truncated, &bound) {
        (true, _) => all.last().map(|e| e.key.clone()).unwrap_or_default(),
        (false, Some(b)) => b.clone(),
        (false, None) => all.last().map(|e| e.key.clone()).unwrap_or_default(),
    };
    let completed = bound.is_none() && !truncated;
    (all, next, completed)
}

#[cfg(test)]
mod dedup_merge_tests {
    use super::*;

    fn e(k: u8) -> DedupEntry {
        DedupEntry {
            onode_id: 0,
            incarnation: 0,
            key: vec![k],
            digest: vec![k],
            digest_alg: 1,
            ts_ns: 0,
            hash_key: 0,
        }
    }
    fn part(keys: &[u8], examined: u8, completed: bool) -> DedupListPart {
        DedupListPart {
            entries: keys.iter().map(|k| e(*k)).collect(),
            examined: vec![examined],
            completed,
        }
    }

    #[test]
    fn merge_never_skips_a_record() {
        // core A took 1,4,7 (max 3, stopped at 7), core B took 2,3 and finished: 4 is listed, 7 waits for the next call
        let (r, next, done) =
            merge_dedup_parts(vec![part(&[1, 4, 7], 7, false), part(&[2, 3], 9, true)], 4);
        assert_eq!(r.iter().map(|x| x.key[0]).collect::<Vec<_>>(), [1, 2, 3, 4]);
        assert_eq!((next, done), (vec![4], false));
        // both complete and everything fits: completed, cursor at the last record
        let (r, next, done) = merge_dedup_parts(vec![part(&[1], 1, true), part(&[2], 5, true)], 10);
        assert_eq!((r.len(), next, done), (2, vec![2], true));
        // an incomplete core that took nothing (time limit) bounds the cursor below the other core's records
        let (r, next, done) =
            merge_dedup_parts(vec![part(&[], 3, false), part(&[2, 5], 5, true)], 10);
        assert_eq!(r.iter().map(|x| x.key[0]).collect::<Vec<_>>(), [2]);
        assert_eq!((next, done), (vec![3], false));
        // nothing anywhere
        let (r, next, done) = merge_dedup_parts(
            vec![DedupListPart {
                completed: true,
                ..Default::default()
            }],
            10,
        );
        assert_eq!((r.len(), next.len(), done), (0, 0, true));
    }
}
