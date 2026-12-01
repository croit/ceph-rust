// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Test PG: a `peering::MemStore` behind the engine's `Env`, with an in-memory pg log (versions, reqids, dups) and
//! synchronous "replication" (writes are applied at submit, completion is reported on request).
#![allow(clippy::allow_attributes, dead_code)]

#[macro_use]
mod env_noop;
use denc::types::{
    EntityAddr, EntityName, Eversion, Hobject, ObjectLocator, OsdReqId, PgT, ShardId, SnapId, SpgT,
    Time, UTime,
};
use opexec::{ClientReq, Engine, Env, Limits, ObjView, Out};
use opwire::{ClientMsg, MOSDOp, MOSDOpReply, OsdOp};
use peering::{MemStore, StoreOp, StoreTxn, WriteErr, WriteReq};
use pgwire::LogEntry;
use std::collections::BTreeSet;

pub const POOL: u64 = 1;

/// Pending pages per `(object name, offset / 4096)`.
pub type SlotPages = std::collections::BTreeMap<(Vec<u8>, u64), Vec<u64>>;

/// Residency leases of [`TPg`] (`Env::lease_open` / `lease_use` / `lease_release`, adr 0756 step 6).
#[derive(Debug, Default)]
pub struct Leases {
    /// Last lease id handed out.
    pub last: u64,
    /// Open leases.
    pub open: BTreeSet<u64>,
    /// Lease of the probe or run in progress and whether it is its engine's first.
    pub cur: (u64, bool),
    /// Released leases, in release order.
    pub released: Vec<u64>,
}

/// Wake token of room under the lease budget of [`PageCache`] (the store's `toks::tok_lease`).
pub const LEASE_TOK: u64 = 1 << 60;

/// Prefetch admission model: 4 MiB per request, a fitting FIFO prefix, lease-owned waiters and named wakes.
#[derive(Debug, Default)]
pub struct ReadAdmission {
    pub cap: usize,
    pub queue: std::collections::VecDeque<u64>,
    flight: BTreeSet<u64>,
    ready: BTreeSet<u64>,
    notified: BTreeSet<u64>,
    pub admitted: Vec<u64>,
    /// Admission wakes of released waiters (the store wakes the op whose queued lease was released).
    released: Vec<u64>,
}

impl ReadAdmission {
    pub fn token(lease: u64) -> u64 {
        (1 << 56) | lease
    }
    fn data_token(lease: u64) -> u64 {
        (2 << 62) | lease
    }

    fn probe(&mut self, lease: u64) -> Result<(), u64> {
        if lease == 0 {
            return Err(Self::token(0));
        }
        if self.ready.contains(&lease) {
            return Ok(());
        }
        if self.flight.contains(&lease) {
            return Err(Self::data_token(lease));
        }
        let pos = self
            .queue
            .iter()
            .position(|id| *id == lease)
            .unwrap_or_else(|| {
                self.queue.push_back(lease);
                self.queue.len() - 1
            });
        if pos < self.cap.saturating_sub(self.flight.len()) {
            self.queue.remove(pos);
            self.notified.remove(&lease);
            self.flight.insert(lease);
            self.admitted.push(lease);
            Err(Self::data_token(lease))
        } else {
            Err(Self::token(lease))
        }
    }

    pub fn wakes(&mut self) -> peering::wake::WakeSet {
        let mut w = peering::wake::WakeSet::NONE;
        for id in self
            .queue
            .iter()
            .take(self.cap.saturating_sub(self.flight.len()))
        {
            assert_ne!(*id, 0);
            if self.notified.insert(*id) {
                w.push(Self::token(*id));
            }
        }
        assert!(!w.all);
        w
    }

    pub fn complete(&mut self) -> Option<peering::wake::WakeSet> {
        let id = self.flight.pop_first()?;
        self.ready.insert(id);
        let mut w = self.wakes();
        w.push(Self::data_token(id));
        Some(w)
    }

    /// The wakes [`Self::release`] delivered since the last call.
    pub fn take_released(&mut self) -> peering::wake::WakeSet {
        let mut w = peering::wake::WakeSet::NONE;
        for t in self.released.drain(..) {
            w.push(t);
        }
        w
    }

    fn release(&mut self, lease: u64) {
        if self.queue.contains(&lease) {
            self.released.push(Self::token(lease));
        }
        self.queue.retain(|id| *id != lease);
        self.notified.remove(&lease);
        self.flight.remove(&lease);
        self.ready.remove(&lease);
    }
}

/// Store wake token of the load a refused EC object-state read submitted ([`TPg::ec_refused`]).
pub const EC_STATE_LOAD: u64 = 0xec5;

/// Wake token of page `p` of [`PageCache`] (the store's `toks::tok_page`).
pub fn page_tok(p: u64) -> u64 {
    (1 << 62) | p
}

/// Page-cache model of the leased-run tests (adr 0756 step 6). An omap scan of an object walks its `ws` pages and is
/// refused at the first one not resident: the page's load is queued and its token is the cause. A page a leased run
/// missed lands pinned to the lease and stays until the lease's release; unpinned pages fill at most `cap` slots
/// (oldest evicted first). Leases other than their engine's first pin only while all leases pin at most `budget`
/// pages: refused room, a run pins nothing and waits for [`LEASE_TOK`], which the next lease release delivers.
#[derive(Debug, Default)]
pub struct PageCache {
    pub cap: usize,
    pub ws: u64,
    pub budget: usize,
    /// Resident pages, oldest first.
    lru: std::collections::VecDeque<u64>,
    /// Pin count per page.
    pins: std::collections::BTreeMap<u64, u32>,
    /// Pages per lease.
    leased: std::collections::BTreeMap<u64, Vec<u64>>,
    /// Pages all leases pin.
    pub pinned: usize,
    /// Most pages all leases pinned at once.
    pub peak: usize,
    /// Page loads in flight.
    loading: BTreeSet<u64>,
    /// A run was refused room: the next lease release wakes it.
    starved: bool,
    /// Runs refused room so far.
    pub starves: u32,
    /// Wake tokens not yet delivered ([`PageCache::land`]).
    woke: Vec<u64>,
    /// Page loads queued so far.
    pub loads: u32,
}

impl PageCache {
    pub fn new(cap: usize, ws: u64, budget: usize) -> Self {
        PageCache {
            cap,
            ws,
            budget,
            ..PageCache::default()
        }
    }

    /// Walk pages `[base, base + ws)` under `lease`: `Err(cause)` at the first page not resident.
    fn walk(&mut self, base: u64, lease: (u64, bool)) -> Result<(), u64> {
        self.walk_n(base, self.ws, lease)
    }

    /// [`PageCache::walk`] over `n` pages of one read (an EC object-state read spans as many tree pages as its
    /// attribute map holds).
    fn walk_n(&mut self, base: u64, n: u64, lease: (u64, bool)) -> Result<(), u64> {
        let Some(p) = (base..base + n).find(|p| !self.lru.contains(p)) else {
            for p in base..base + n {
                self.touch(p);
            }
            return Ok(());
        };
        if self.loading.insert(p) {
            self.loads += 1;
        }
        if lease.0 == 0 || self.leased.get(&lease.0).is_some_and(|l| l.contains(&p)) {
            return Err(page_tok(p));
        }
        if !lease.1 && self.pinned + 1 > self.budget {
            self.starved = true;
            self.starves += 1;
            return Err(LEASE_TOK);
        }
        self.leased.entry(lease.0).or_default().push(p);
        *self.pins.entry(p).or_default() += 1;
        self.pinned += 1;
        self.peak = self.peak.max(self.pinned);
        Err(page_tok(p))
    }

    fn touch(&mut self, p: u64) {
        if let Some(i) = self.lru.iter().position(|&q| q == p) {
            self.lru.remove(i);
            self.lru.push_back(p);
        }
    }

    /// Queue the loads of `n` pages at `base` (another op's cold pages: the churn that evicts what a waiting op did not
    /// pin). They land with the next [`PageCache::land`].
    fn load(&mut self, base: u64, n: u64) {
        for p in base..base + n {
            if !self.lru.contains(&p) && self.loading.insert(p) {
                self.loads += 1;
            }
        }
    }

    /// Unpinned pages beyond `cap` leave, oldest first.
    fn evict(&mut self) {
        let mut unpinned = self
            .lru
            .iter()
            .filter(|p| !self.pins.contains_key(p))
            .count();
        let mut i = 0;
        while unpinned > self.cap && i < self.lru.len() {
            if self.pins.contains_key(&self.lru[i]) {
                i += 1;
            } else {
                self.lru.remove(i);
                unpinned -= 1;
            }
        }
    }

    fn release(&mut self, lease: u64) {
        for p in self.leased.remove(&lease).unwrap_or_default() {
            self.pinned -= 1;
            let n = self.pins.get_mut(&p).expect("pinned page");
            *n -= 1;
            if *n == 0 {
                self.pins.remove(&p);
            }
        }
        if std::mem::take(&mut self.starved) {
            self.woke.push(LEASE_TOK);
        }
        self.evict();
    }

    /// The queued loads land: their pages become resident (evicting the oldest unpinned beyond `cap`). The store's
    /// wake: the tokens of the landed pages and of the lease releases since the last call.
    pub fn land(&mut self) -> peering::wake::WakeSet {
        for p in std::mem::take(&mut self.loading) {
            if !self.lru.contains(&p) {
                self.lru.push_back(p);
            }
            self.woke.push(page_tok(p));
        }
        self.evict();
        let mut w = peering::wake::WakeSet::default();
        for t in self.woke.drain(..) {
            w.push(t);
        }
        w
    }

    /// Pages of `lease`.
    pub fn pins_of(&self, lease: u64) -> usize {
        self.leased.get(&lease).map_or(0, Vec::len)
    }
}

pub struct TPg {
    pub spg: SpgT,
    pub store: MemStore,
    pub head: Eversion,
    pub entries: Vec<LogEntry>,
    pub luv: u64,
    pub epoch: u32,
    pub done: Vec<(u64, Eversion)>,
    pub tid: u64,
    pub missing: BTreeSet<Hobject>,
    /// Objects missing on a peer (`submit_write` answers `Degraded`, reads are served here).
    pub degraded: BTreeSet<Hobject>,
    /// `Env::is_unfound`: missing here with no location to recover from.
    pub unfound: BTreeSet<Hobject>,
    /// `Env::kick_recovery` calls (an object-level backoff kicks recovery).
    pub kicked: Vec<Hobject>,
    /// `Env::start_object_recovery` calls (a blocked client op starts its object's recovery first).
    pub started: Vec<Hobject>,
    /// Missing objects whose recovery is a delete (still in the store, hidden from listings).
    pub missing_del: BTreeSet<Hobject>,
    /// Objects in the chunk a scrub holds (`Pg::scrub_blocks_write`): `submit_write` answers `Degraded`, reads pass.
    pub scrub: BTreeSet<Hobject>,
    pub active: bool,
    pub readable: bool,
    /// `Env::removed_snaps`: the pool's removed-snap intervals (any-match over the one list).
    pub removed: peering::snaps::Ivs,
    /// `Env::removed_snaps` calls so far (the view is asked for only where it is read).
    pub removed_calls: std::cell::Cell<u32>,
    pub now: u64,
    /// `Env::wall` (the PG's wall clock).
    pub wall: Time,
    pub notifies: Vec<Out>,
    pub blocked: bool,
    /// `last_epoch_split`: ops sent before this epoch are stale.
    pub split_epoch: u32,
    pub apps: opexec::caps::AppMeta,
    /// Local store has room (`Env::write_room`).
    pub room: bool,
    /// Maximum payload bytes admitted by the local store (None = unlimited).
    pub room_bytes: Option<usize>,
    /// Maximum omap / xattr entries admitted by the local store (None = unlimited).
    pub room_entries: Option<usize>,
    /// `Env::ec_pool` (an EC pool led here).
    pub ec: bool,
    /// `Env::ec_caps` (EC pool op-layer capabilities, client-ops 16.4).
    pub ec_caps: opexec::EcCaps,
    /// `require_osd_release` of the client's map (client-ops 16.5); default = the release this build tracks.
    pub release: u8,
    /// Osdmap values classes read (`Env::cls_map`).
    pub cls_map: opexec::ClsMap,
    /// `Env::ec_wait` names the object's token this many more times (EC decoded cache not filled yet); calls so far.
    pub ec_cold: std::cell::Cell<u32>,
    pub ec_waits: std::cell::Cell<u32>,
    /// `Env::ec_wait` answers `Err(Later)` this many more times (a refused store read of the object state), logging
    /// [`EC_STATE_LOAD`] as the cause.
    pub ec_refused: std::cell::Cell<u32>,
    /// `Env::ec_wait` reads the head's object state: the walk spans this many tree pages of [`PageCache`] (an EC object
    /// whose attribute map is larger than the cache, adr 0756 step 8); 0 = off.
    pub ec_state_pages: std::cell::Cell<u64>,
    /// EC: objects whose primary read / write is in flight (`ec_wait` names the object's token, on top of `ec_cold`);
    /// every `ec_wait` call records its object in `ec_wait_calls`.
    pub ec_busy_objs: std::cell::RefCell<std::collections::BTreeSet<Vec<u8>>>,
    pub ec_wait_calls: std::cell::RefCell<Vec<Vec<u8>>>,
    /// `(off, len)` of every `ec_wait` call.
    pub ec_wait_ranges: std::cell::RefCell<Vec<(u64, u64)>>,
    /// EC: client shard reads in flight, (object, logical offset) -> read token: a read at that offset waits for it.
    pub ec_rd_busy: std::cell::RefCell<std::collections::BTreeMap<(Vec<u8>, u64), u64>>,
    /// `Env::ec_link_peers` (every up / acting OSD has the EC link feature).
    pub ec_link_peers: bool,
    /// Dedup records (`ObjView::ov_dedup_record`) by key, and the data state `ov_data_state` reports for every object.
    pub records: std::collections::BTreeMap<Vec<u8>, opexec::view::DedupRecord>,
    pub data_state: Option<opexec::view::DataState>,
    /// `Env::pool_full()` = (FULL, FULL_QUOTA) and `history.last_epoch_marked_full`.
    pub full: (bool, bool),
    pub pool_eio: bool,
    pub failsafe: bool,
    pub marked_full: u32,
    /// `Env::pool_snapc()`: the pool is in pool-snap mode with this snap context.
    pub pool_snaps: Option<replwire::SnapContext>,
    /// Pool of a second test PG `Env::locate` knows (copy-from across PGs).
    pub remote: Option<SpgT>,
    /// `Env::warm` answers false this many more times (cold store pages).
    pub cold: std::cell::Cell<u32>,
    /// `Env::warm` answers false for these object names until removed (per-object cold pages), recording the refusal
    /// `gate_why::OBJ` for `ObjView::ov_refusal`.
    pub cold_objs: std::cell::RefCell<Vec<Vec<u8>>>,
    pub refusal: std::cell::Cell<u8>,
    /// `Env::gate_in` reasons, in call order.
    pub gated: Vec<u8>,
    /// Pending store pages per object name (adr 0043 am. 9): `Env::warm` answers false while the list is non-empty and logs the
    /// pages as its cause (store wake tokens) unless the name is in `untracked_objs`. `warm_calls` records every `warm`.
    pub obj_pages: std::cell::RefCell<std::collections::BTreeMap<Vec<u8>, Vec<u64>>>,
    /// Same per `(object, offset / 4096)`: ops of one object that wait for different pages.
    pub slot_pages: std::cell::RefCell<SlotPages>,
    pub untracked_objs: std::cell::RefCell<BTreeSet<Vec<u8>>>,
    pub clog: std::cell::RefCell<Vec<u64>>,
    pub warm_calls: std::cell::RefCell<Vec<Vec<u8>>>,
    /// `Env::warm_data` answers false this many more times (cold object data); every probe is recorded in `probes`.
    /// `Env::probe_meta` answers false (warm tree cache: the metadata probe is skipped, `warm` is not asked).
    pub quiet_cache: bool,
    /// `Env::warm_log` answers false this many more times (cold PG log head leaf).
    pub cold_log: std::cell::Cell<u32>,
    pub admission_paused: bool,
    pub cold_data: std::cell::Cell<u32>,
    pub probes: std::cell::RefCell<Vec<(u64, u64)>>,
    /// Largest shipped txn (bytes) the store would take; bigger ones are refused like `PgStoreOps::check_write`.
    pub max_txn: Option<usize>,
    /// The next this many submitted writes are refused by the store's size check while its pages load
    /// (`WriteErr::Blocked`, adr 0021 S8): nothing logged.
    pub check_blocks: u32,
    /// The next this many copy temp-object discards (`WriteReq::discard_temp`) are refused with `WriteErr::Blocked`.
    pub discard_blocks: u32,
    /// `ObjView::ov_refusal` of a write the store refuses (`check_blocks`, `discard_blocks`), like the adapter's
    /// `check_write` records it (`gate_why::STORE` = it named none).
    pub check_why: std::cell::Cell<u8>,
    /// Longest omap key / attr store key the store accepts (`ObjView::ov_max_item_key`).
    pub max_item_key: usize,
    /// Names over `max_item_key` use a long-name index: 0 = store refuses them, 1 = store takes them but a replica
    /// cannot, 2 = everybody takes them.
    pub long_names: u8,
    /// Non-blocking omap range reads are refused this many more times (cold tree pages, adr 0021 am. 11).
    pub cold_scan: std::cell::Cell<u32>,
    /// A complete immutable view reply, used only to witness executor ownership.
    pub immutable_listing: Option<bytes::Bytes>,
    /// Those refusals made progress (a listing that continues where it stopped, adr 0021 S8).
    pub scan_progress: std::cell::Cell<bool>,
    /// Non-blocking object listings (`ov_list`) are refused this many more times, each time after the first call of a
    /// run (a run lists one batch, then hits a cold leaf); `ov_list` calls so far.
    pub cold_list: std::cell::Cell<u32>,
    pub list_calls: std::cell::Cell<u32>,
    /// Missing object handles cloned into listing runs (bounded work proof).
    pub missing_listed: std::cell::Cell<usize>,
    run_lists: std::cell::Cell<u32>,
    /// Non-blocking `ov_getattr` calls are refused this many more times (cold onode / attribute page).
    pub cold_attr: std::cell::Cell<u32>,
    /// Fault injection: what a refused non-blocking run loaded stays resident only under a residency lease. Without
    /// one the store evicts it before the next wake (the `cold_attr` count does not fall), so an item that waits
    /// unleased starts over at every wake and never finishes (adr 0756 am. 10).
    pub evict_unpinned: std::cell::Cell<bool>,
    pub nb: std::cell::Cell<bool>,
    /// Non-blocking op runs are refused this many more times (cold store page somewhere in the run).
    pub refuse_runs: std::cell::Cell<u32>,
    /// Those refusals claim progress (a data wait, a listing slice): not counted against the engine's try bound.
    pub refuse_progress: std::cell::Cell<bool>,
    pub refused: std::cell::Cell<bool>,
    /// `ov_loads_pending`: page loads of the refused reads are still in flight.
    pub pending: std::cell::Cell<bool>,
    /// `ov_listing_ready` answers "not yet" this many more times (a listing parked on a cold leaf whose read-ahead has
    /// not half loaded, adr 0818); the keys it was asked for.
    pub list_unready: std::cell::Cell<u32>,
    pub list_ready_asked: std::cell::RefCell<Vec<(u64, u64)>>,
    /// `ov_omap_range` calls so far.
    pub scan_runs: std::cell::Cell<u32>,
    /// `ov_take_progress`: set by a refusal that claims progress (`refuse_progress`, `scan_progress`), cleared when taken.
    pub rm_progress: std::cell::Cell<bool>,
    /// Enable a single listing credit, acquired by the first range read (not by opening its session).
    pub credit_enabled: std::cell::Cell<bool>,
    pub credit_owner: std::cell::Cell<Option<(u64, u64)>>,
    pub credit_session: std::cell::Cell<Option<(u64, u64)>>,
    credit_outer: std::cell::RefCell<Vec<Option<(u64, u64)>>>,
    credit_releases: std::rc::Rc<std::cell::RefCell<Vec<(u64, u64)>>>,
    pub credit_slices: std::cell::Cell<u32>,
    /// Residency leases (`Env::lease_open`): a lease used or released while not open panics.
    pub leases: std::cell::RefCell<Leases>,
    /// Page-cache model of the leased-run tests (`None` = off): `ov_omap_range` walks the object's pages through it.
    pub cache: std::cell::RefCell<Option<PageCache>>,
    pub read_admission: std::cell::RefCell<Option<ReadAdmission>>,
    /// Writes are logged and applied by the backend later (EC pipeline): `submit_write` neither logs nor applies, the
    /// test completes them with `on_write_done`.
    pub deferred: bool,
    /// With `deferred`: log the entries at submit (the EC primary logs at generation), so dups are found after a reset.
    pub deferred_log: bool,
    /// Blocklisted client ips (`Env::blocklisted`, ip match only).
    pub blocklist: std::cell::RefCell<Vec<[u8; 4]>>,
    /// `Env::local_damage` accepts (replicated active primary): the object goes missing, `damaged` records it.
    pub repair: bool,
    pub damaged: Vec<Hobject>,
    /// Plain v9 blobs of the submitted writes (`txn_data`; split skeletons are not recorded).
    pub txns: Vec<bytes::Bytes>,
    pub link_warnings: Vec<String>,
    /// Logical byte delta of the PG's `num_bytes` each submitted write carried (`WriteReq::bytes`, spec
    /// replication.md 5.4), in submission order.
    pub bytes: Vec<i64>,
    /// Same for `num_object_clones` (`WriteReq::stat.clones`).
    pub clones: Vec<i64>,
    /// `Env::obj_cache`: object-state generation (bump with [`TPg::foreign`] after changing the store behind the
    /// engine) and capacity (small: eviction runs in every test; 0 = off). EC / deferred PGs never cache.
    pub obj_gen: u64,
    pub obj_cap: usize,
    /// Client io the engine counted (`Env::note_io`), summed.
    pub io: pgwire::IoCount,
    /// Writes stay in flight until [`TPg::release`]: logged at submit, the store txn applied only on success (a
    /// backend that completes later, possibly with an error).
    pub hold: bool,
    /// Held writes: (tid, version, store txn).
    pub held: Vec<(u64, Eversion, StoreTxn)>,
    /// Snap trimmer: the snap `trim_poll` offers and the clones the mapper lists for it (`None` = nothing to trim).
    pub trim: Option<(u64, Vec<Hobject>)>,
    /// Reservation phase of the trimmer (`None` = the poll offers its snap directly, the tests from before the
    /// reservation model): with it `trim_poll` mirrors `peering::Pg::trim_poll` — `Idle` requests the trim slot and
    /// answers `Wait`, the grant ([`TPg::trim_grant`]) starts the run and the next kick answers `Go`, a stop (nothing
    /// started, error) drops back to `Idle`, like the PG's `Phase`.
    pub trim_phase: Option<TrimPhase>,
    /// Answers of [`TPg::trim_poll`] (`Env::trim_poll`) with `trim_phase`: the reservation phase of each call.
    pub trim_polls: Vec<peering::TrimPoll>,
    /// Clones per trim round (`TrimCfg::max_concurrent`, default [`opexec::trim::TrimCfg::default`]).
    pub trim_max: usize,
    /// `Env::trim_snap_done` calls.
    pub trim_done: u32,
    /// `Env::trim_stop` calls (`true` = SNAPTRIM_ERROR).
    pub trim_stops: Vec<bool>,
    /// Operator notes of the trimmer (`Env::trim_note`).
    pub trim_notes: Vec<String>,
    /// `Env::dedup_master`: `None` = linking off.
    pub dedup: Option<TDedup>,
}

/// What `Env::dedup_master` answers: the user pool it knows (others: ENOENT) and the step-1 verdicts.
pub struct TDedup {
    pub user_pool: i64,
    pub apps: opexec::caps::AppMeta,
    pub topology: Result<(), i32>,
    pub features: bool,
    pub link_max: u64,
    pub min_refs: u32,
    pub ec_src: Option<(u32, u32)>,
}

/// Reservation phase of [`TPg`]'s trimmer: the three states of `peering::Pg::trim_poll`'s `Phase`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrimPhase {
    /// Not trimming: the next poll requests the slot.
    Idle,
    /// Slot requested, no step may run: the poll answers `Wait` until [`TPg::trim_grant`].
    WaitResv,
    /// Slot held: the poll offers the next queued snap.
    Run,
}

impl TPg {
    pub fn new() -> Self {
        Self::in_pool(POOL)
    }

    /// A PG of pool `pool` (cross-PG copy tests).
    pub fn in_pool(pool: u64) -> Self {
        let spg = SpgT {
            pgid: PgT::new(pool, 0),
            shard: ShardId::NO_SHARD,
        };
        let mut store = MemStore::new();
        store.submit(
            spg,
            &StoreTxn {
                ops: vec![StoreOp::CreatePg],
            },
        );
        TPg {
            spg,
            store,
            head: Eversion::new(10, 0),
            entries: Vec::new(),
            luv: 0,
            epoch: 10,
            done: Vec::new(),
            tid: 0,
            missing: BTreeSet::new(),
            degraded: BTreeSet::new(),
            unfound: BTreeSet::new(),
            kicked: Vec::new(),
            started: Vec::new(),
            missing_del: BTreeSet::new(),
            scrub: BTreeSet::new(),
            active: true,
            readable: true,
            removed: peering::snaps::Ivs::new(),
            removed_calls: std::cell::Cell::new(0),
            now: 1_000_000_000,
            wall: Time::new(1_700_000_000, 0),
            notifies: Vec::new(),
            blocked: false,
            split_epoch: 0,
            apps: Default::default(),
            room: true,
            room_bytes: None,
            room_entries: None,
            ec: false,
            // an EC pool with optimizations and overwrites: existing EC tests are not restricted; the append-only form
            // is set per test
            ec_caps: opexec::EcCaps {
                allows_optimizations: true,
                requires_aligned_append: false,
                required_alignment: 0,
                k: 3,
                m: 2,
            },
            release: cls::release::UMBRELLA,
            cls_map: opexec::ClsMap::default(),
            ec_cold: Default::default(),
            ec_refused: Default::default(),
            ec_state_pages: Default::default(),
            ec_waits: Default::default(),
            ec_busy_objs: Default::default(),
            ec_wait_calls: Default::default(),
            ec_wait_ranges: Default::default(),
            ec_rd_busy: Default::default(),
            ec_link_peers: true,
            records: Default::default(),
            data_state: None,
            full: (false, false),
            pool_eio: false,
            failsafe: false,
            marked_full: 0,
            pool_snaps: None,
            remote: None,
            cold: std::cell::Cell::new(0),
            cold_objs: Default::default(),
            refusal: Default::default(),
            gated: Vec::new(),
            obj_pages: Default::default(),
            slot_pages: Default::default(),
            untracked_objs: Default::default(),
            clog: Default::default(),
            warm_calls: Default::default(),
            quiet_cache: false,
            cold_log: Default::default(),
            admission_paused: false,
            cold_data: Default::default(),
            probes: Default::default(),
            max_txn: None,
            check_blocks: 0,
            discard_blocks: 0,
            check_why: Default::default(),
            max_item_key: usize::MAX,
            long_names: 0,
            cold_scan: std::cell::Cell::new(0),
            immutable_listing: None,
            scan_progress: std::cell::Cell::new(false),
            cold_list: Default::default(),
            list_calls: Default::default(),
            missing_listed: Default::default(),
            run_lists: Default::default(),
            cold_attr: Default::default(),
            evict_unpinned: Default::default(),
            nb: std::cell::Cell::new(false),
            refuse_runs: Default::default(),
            refuse_progress: Default::default(),
            refused: std::cell::Cell::new(false),
            pending: std::cell::Cell::new(false),
            list_unready: std::cell::Cell::new(0),
            list_ready_asked: std::cell::RefCell::new(Vec::new()),
            scan_runs: std::cell::Cell::new(0),
            rm_progress: std::cell::Cell::new(false),
            credit_enabled: Default::default(),
            credit_owner: std::cell::Cell::new(None),
            credit_session: std::cell::Cell::new(None),
            credit_outer: Default::default(),
            credit_releases: Default::default(),
            credit_slices: std::cell::Cell::new(0),
            leases: Default::default(),
            cache: Default::default(),
            read_admission: Default::default(),
            deferred: false,
            deferred_log: false,
            blocklist: Default::default(),
            repair: false,
            damaged: Vec::new(),
            txns: Vec::new(),
            link_warnings: Vec::new(),
            bytes: Vec::new(),
            clones: Vec::new(),
            obj_gen: 1,
            obj_cap: 8,
            io: Default::default(),
            hold: false,
            held: Vec::new(),
            trim: None,
            trim_phase: None,
            trim_polls: Vec::new(),
            trim_max: opexec::trim::TrimCfg::default().max_concurrent,
            trim_done: 0,
            trim_stops: Vec::new(),
            trim_notes: Vec::new(),
            dedup: None,
        }
    }
}

impl TPg {
    /// The store changed behind the engine (recovery, repair, a test fixture): what the PG does for such txns.
    pub fn foreign(&mut self) {
        self.obj_gen += 1;
    }

    /// The set granted the trim slot (`peering::Pg::trim_granted`, with `trim_phase`): the run starts, its kick is the
    /// next event the test drives.
    pub fn trim_grant(&mut self) {
        assert_eq!(
            self.trim_phase,
            Some(TrimPhase::WaitResv),
            "no trim slot requested"
        );
        self.trim_phase = Some(TrimPhase::Run);
    }

    /// Ids of the residency leases open on this env, in id order.
    pub fn lease_ids(&self) -> Vec<u64> {
        self.leases.borrow().open.iter().copied().collect()
    }

    /// Tids of the held writes, in submit order.
    pub fn held_tids(&self) -> Vec<u64> {
        self.held.iter().map(|(t, _, _)| *t).collect()
    }

    /// Complete held write `tid` with `result` (0 = its store txn is applied); returns the engine's outputs.
    pub fn release(&mut self, eng: &mut Engine, tid: u64, result: i32) -> Vec<Out> {
        let i = self
            .held
            .iter()
            .position(|(t, _, _)| *t == tid)
            .expect("held write");
        let (_, v, txn) = self.held.remove(i);
        if result == 0 {
            self.store.submit(self.spg, &txn);
        }
        eng.on_write_done(self, tid, v, result);
        settle(self, eng)
    }
}

impl Default for TPg {
    fn default() -> Self {
        Self::new()
    }
}

macro_rules! delegate_view {
    ($($f:ident($($a:ident: $t:ty),*) -> $r:ty;)*) => {
        $(fn $f(&self, spg: SpgT $(, $a: $t)*) -> $r { self.nb_read(); self.store.$f(spg $(, $a)*) })*
    };
}

impl TPg {
    fn assert_read_admitted(&self) {
        if let Some(a) = self.read_admission.borrow().as_ref() {
            let lease = self.leases.borrow().cur.0;
            assert!(
                a.ready.contains(&lease),
                "read ran before its admission and IO wake: lease {lease}"
            );
        }
    }

    /// Every store read of the engine is non-blocking (adr 0756 step 6): one outside `ov_nb_begin` / `ov_nb_end` would
    /// wait for the device with the PG core.
    fn nb_read(&self) {
        self.release_read_sessions();
        assert!(self.nb.get(), "store read outside a non-blocking run");
    }

    /// Like `StoreAdapter::with_store`, drain structural releases before the next store access.
    fn release_read_sessions(&self) {
        for key in self.credit_releases.borrow_mut().drain(..) {
            self.release_read_session(key);
        }
    }

    /// Like `ShardStore::session_release`, invalidate suspended references without closing their runs.
    fn release_read_session(&self, key: (u64, u64)) {
        if self.credit_owner.get() == Some(key) {
            self.credit_owner.set(None);
        }
        if self.credit_session.get() == Some(key) {
            self.credit_session.set(None);
        }
        for frame in self.credit_outer.borrow_mut().iter_mut() {
            if *frame == Some(key) {
                *frame = None;
            }
        }
    }

    /// First page of object `soid` in [`PageCache`].
    fn page_base(soid: &Hobject) -> u64 {
        soid.oid
            .iter()
            .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(*b)))
            << 16
    }

    /// The loads of [`PageCache`] land: the store's wake goes to `eng`.
    pub fn cache_wake(&mut self, eng: &mut Engine) {
        let w = self.cache.borrow_mut().as_mut().expect("page cache").land();
        eng.retry_woken(self, &w);
    }

    /// Another op of the core loads `n` pages at `base` (churn: the store evicts what a waiting op did not pin); they
    /// land with the next [`TPg::cache_wake`].
    pub fn cache_churn(&self, base: u64, n: u64) {
        self.cache
            .borrow_mut()
            .as_mut()
            .expect("page cache")
            .load(base, n);
    }
}

impl ObjView for TPg {
    fn ov_read_shared_verified(
        &self,
        spg: SpgT,
        soid: &Hobject,
        off: u64,
        len: u64,
    ) -> Result<opexec::view::VerifiedRead, i32> {
        self.nb_read();
        self.assert_read_admitted();
        let data = self.store.ov_read(spg, soid, off, len)?;
        let block_crcs = data
            .chunks(4096)
            .map(|block| crc::crc32c(0, block))
            .collect();
        Ok(opexec::view::VerifiedRead {
            parts: vec![(data.into(), None)],
            block_crcs: Some(block_crcs),
        })
    }
    fn ov_read(&self, spg: SpgT, soid: &Hobject, off: u64, len: u64) -> Result<Vec<u8>, i32> {
        self.nb_read();
        self.assert_read_admitted();
        self.store.ov_read(spg, soid, off, len)
    }
    fn ov_max_item_key(&self) -> usize {
        self.max_item_key
    }
    fn ov_dedup_record(
        &self,
        _spg: SpgT,
        key: &[u8],
    ) -> Result<Option<opexec::view::DedupRecord>, i32> {
        Ok(self.records.get(key).cloned())
    }
    fn ov_data_state(
        &self,
        _spg: SpgT,
        _soid: &Hobject,
    ) -> Result<Option<opexec::view::DataState>, i32> {
        Ok(self.data_state)
    }
    fn ov_name_fits(&self, _spg: SpgT, soid: &Hobject) -> bool {
        soid.oid.len() <= self.max_item_key || self.long_names != 0
    }
    fn ov_name_repl_ok(&self, _spg: SpgT, soid: &Hobject) -> bool {
        self.long_names != 1 || soid.oid.len() <= self.max_item_key
    }
    fn ov_nb_begin(&self) {
        assert!(!self.nb.get(), "nested non-blocking run");
        self.nb.set(true);
        self.run_lists.set(0);
        let n = self.refuse_runs.get();
        if n > 0 {
            self.refuse_runs.set(n - 1);
            self.refused.set(true);
            if self.refuse_progress.get() {
                self.rm_progress.set(true);
            }
        }
    }
    fn ov_nb_end(&self) {
        self.nb.set(false);
        self.run_lists.set(0);
    }
    fn ov_take_blocked(&self) -> bool {
        self.refused.replace(false)
    }
    fn ov_read_session(&self, session: Option<(u64, u64)>, keep: bool) {
        self.release_read_sessions();
        // `ShardStore::read_session`: each Some opens a frame; its matching None restores the outer run.
        if let Some(key) = session {
            self.credit_outer
                .borrow_mut()
                .push(self.credit_session.get());
            self.credit_session.set(Some(key));
        } else {
            if !keep && self.credit_session.get() == self.credit_owner.get() {
                self.credit_owner.set(None);
            }
            self.credit_session
                .set(self.credit_outer.borrow_mut().pop().flatten());
        }
    }
    fn ov_read_session_owner(
        &self,
        key: (u64, u64),
    ) -> Option<std::rc::Rc<opexec::view::ReadSessionOwner>> {
        let releases = self.credit_releases.clone();
        Some(std::rc::Rc::new(opexec::view::ReadSessionOwner::new(
            move || {
                releases.borrow_mut().push(key);
            },
        )))
    }
    fn ov_read_session_release(&self, key: (u64, u64)) {
        self.release_read_sessions();
        self.release_read_session(key);
    }
    fn ov_loads_pending(&self) -> bool {
        self.pending.get()
    }
    fn ov_listing_ready(&self, key: (u64, u64)) -> bool {
        self.list_ready_asked.borrow_mut().push(key);
        let n = self.list_unready.get();
        self.list_unready.set(n.saturating_sub(1));
        n == 0
    }
    fn ov_cause_begin(&self) {
        self.clog.borrow_mut().clear();
        self.refusal.set(opexec::view::gate_why::STORE);
    }
    fn ov_refusal(&self) -> u8 {
        self.refusal.get()
    }
    fn ov_cause_take(&self) -> peering::wake::Cause {
        let l = self.clog.borrow();
        peering::wake::Cause::from_tokens(&l, false)
    }
    fn ov_take_progress(&self) -> bool {
        self.rm_progress.replace(false)
    }
    fn ov_omap_list_reply(
        &self,
        spg: SpgT,
        soid: &Hobject,
        after: Option<&[u8]>,
        prefix: &[u8],
        max: usize,
        max_bytes: usize,
        values: bool,
    ) -> Result<bytes::Bytes, i32> {
        if let Some(reply) = &self.immutable_listing {
            self.nb_read();
            return Ok(reply.clone());
        }
        self.ov_omap_list(spg, soid, after, prefix, max, max_bytes, values)
            .map(|(enc, n, more)| opwire::omap_list_out(enc, n, more).into())
    }

    fn ov_omap_range(
        &self,
        spg: SpgT,
        soid: &Hobject,
        after: Option<&[u8]>,
        prefix: &[u8],
        max: usize,
        max_bytes: usize,
    ) -> Result<(Vec<opexec::view::Kv>, bool), i32> {
        self.nb_read();
        self.scan_runs.set(self.scan_runs.get() + 1);
        if self.credit_enabled.get() {
            // RocksDB `claim_scan` / SplinterDB `admit_scan`: admission belongs to a read, so an empty probe cannot
            // acquire or release the credit a later listing will need.
            let session = self.credit_session.get().expect("listing read session");
            let owner = self.credit_owner.get().unwrap_or(session);
            self.credit_owner.set(Some(owner));
            if session != owner {
                self.refused.set(true);
                return Err(5);
            }
            if self.credit_slices.get() != 0 {
                self.credit_slices.set(self.credit_slices.get() - 1);
                self.refused.set(true);
                self.rm_progress.set(true);
                return Err(5);
            }
        }
        if self.cold_scan.get() > 0 {
            self.cold_scan.set(self.cold_scan.get() - 1);
            self.refused.set(true);
            if self.scan_progress.get() {
                self.rm_progress.set(true);
            }
            return Err(5);
        }
        if let Some(c) = self.cache.borrow_mut().as_mut()
            && let Err(cause) = c.walk(Self::page_base(soid), self.leases.borrow().cur)
        {
            self.clog.borrow_mut().push(cause);
            self.refused.set(true);
            return Err(5);
        }
        self.store
            .ov_omap_range(spg, soid, after, prefix, max, max_bytes)
    }
    delegate_view! {
        ov_stat(soid: &Hobject) -> Result<Option<u64>, i32>;
        ov_getattrs(soid: &Hobject) -> Result<std::collections::BTreeMap<Vec<u8>, Vec<u8>>, i32>;
        ov_omap_header(soid: &Hobject) -> Result<Vec<u8>, i32>;
        ov_omap_get(soid: &Hobject, keys: &[&[u8]]) -> Result<std::collections::BTreeMap<Vec<u8>, Vec<u8>>, i32>;
    }
    fn ov_getattr(&self, spg: SpgT, soid: &Hobject, name: &[u8]) -> Result<Option<Vec<u8>>, i32> {
        self.nb_read();
        if self.cold_attr.get() > 0 {
            // the cold attribute page: a refused run under its residency lease pins what it loaded (the count falls,
            // the next re-run finds it); unleased the store evicts it before the next wake (adr 0756 am. 10)
            if !self.evict_unpinned.get() || self.leases.borrow().cur.0 != 0 {
                self.cold_attr.set(self.cold_attr.get() - 1);
            }
            self.refused.set(true);
            return Err(5);
        }
        self.store.ov_getattr(spg, soid, name)
    }
    fn ov_list(
        &self,
        spg: SpgT,
        begin: &Hobject,
        max: usize,
    ) -> Result<(Vec<Hobject>, Hobject), i32> {
        self.nb_read();
        self.list_calls.set(self.list_calls.get() + 1);
        self.run_lists.set(self.run_lists.get() + 1);
        if self.cold_list.get() > 0 && self.run_lists.get() > 1 {
            self.cold_list.set(self.cold_list.get() - 1);
            self.refused.set(true);
            return Err(5);
        }
        self.store.ov_list(spg, begin, max)
    }
}

impl Env for TPg {
    env_noop!(
        eio_clear,
        interval_since,
        dedup_record_del,
        list_ran,
        list_turn,
        run_start,
        scrub_ls,
        send_first,
        settle,
        trim_admit,
        trim_counted,
        trim_seek,
        warm_rm,
    );
    fn gate_in(&mut self, _r: &OsdReqId, why: u8) {
        self.gated.push(why);
    }
    fn note_io(&mut self, io: &pgwire::IoCount) {
        self.io.rd += io.rd;
        self.io.rd_kb += io.rd_kb;
        self.io.wr += io.wr;
        self.io.wr_kb += io.wr_kb;
    }
    fn link_warn(&mut self, msg: String) {
        self.link_warnings.push(msg);
    }
    fn admission_ready(&self) -> bool {
        !self.admission_paused
    }
    fn trim_cfg(&self) -> opexec::trim::TrimCfg {
        opexec::trim::TrimCfg {
            max_concurrent: self.trim_max,
            ..Default::default()
        }
    }
    fn spg(&self) -> SpgT {
        self.spg
    }
    fn epoch(&self) -> u32 {
        self.epoch
    }
    fn require_osd_release(&self) -> u8 {
        self.release
    }
    fn wall(&self) -> Time {
        self.wall
    }
    fn mono(&self) -> u64 {
        self.now
    }
    fn is_active(&self) -> bool {
        self.active
    }
    fn is_readable(&self) -> bool {
        self.readable
    }
    fn next_version(&self) -> Eversion {
        Eversion::new(self.epoch, self.head.version + 1)
    }
    fn last_update(&self) -> Eversion {
        self.head
    }
    fn last_user_version(&self) -> u64 {
        self.luv
    }
    fn find_reqid(&self, r: &OsdReqId) -> Option<(Eversion, u64, i32)> {
        self.entries
            .iter()
            .rev()
            .find(|e| e.reqid == *r)
            .map(|e| (e.version, e.user_version, e.return_code))
    }
    fn dup_op_returns(&self, r: &OsdReqId) -> Vec<pgwire::LogOpReturnItem> {
        self.entries
            .iter()
            .rev()
            .find(|e| e.reqid == *r)
            .map(|e| e.op_returns.clone())
            .unwrap_or_default()
    }
    fn is_missing(&self, soid: &Hobject) -> bool {
        // like the PG (`Pg::read_blocked`): the head or one of its clones
        self.missing.iter().any(|o| {
            let mut h = o.clone();
            h.snap = SnapId::NOSNAP;
            h == *soid
        })
    }
    fn missing_range(&self, from: &Hobject, to: &Hobject, max: usize) -> Vec<(Hobject, bool)> {
        let mut v: Vec<(Hobject, bool)> = self
            .missing
            .range(from.clone()..to.clone())
            .take(max)
            .map(|o| (o.clone(), false))
            .chain(
                self.missing_del
                    .range(from.clone()..to.clone())
                    .take(max)
                    .map(|o| (o.clone(), true)),
            )
            .collect();
        v.sort();
        v.truncate(max);
        self.missing_listed.set(self.missing_listed.get() + v.len());
        v
    }
    fn write_degraded(&self, head: &Hobject) -> bool {
        self.missing.contains(head) || self.degraded.contains(head)
    }
    fn is_unfound(&self, head: &Hobject) -> bool {
        self.unfound.contains(head)
    }
    fn kick_recovery(&mut self, head: &Hobject) {
        self.kicked.push(head.clone());
    }
    fn start_object_recovery(&mut self, oid: &Hobject) {
        self.started.push(oid.clone());
    }
    fn local_damage(&mut self, soid: &Hobject, _known: Option<Eversion>) -> bool {
        if !self.repair {
            return false;
        }
        self.missing.insert(soid.clone());
        self.damaged.push(soid.clone());
        true
    }
    fn probe_meta(&self) -> bool {
        !self.quiet_cache
    }
    fn warm_log(&self) -> bool {
        let n = self.cold_log.get();
        self.cold_log.set(n.saturating_sub(1));
        n == 0
    }
    fn warm(&self, head: &Hobject, off: u64, _len: u64) -> bool {
        self.warm_calls.borrow_mut().push(head.oid.to_vec());
        if let Some(p) = self
            .slot_pages
            .borrow()
            .get(&(head.oid[..].to_vec(), off / 4096))
            .filter(|p| !p.is_empty())
        {
            self.clog.borrow_mut().extend(p.iter().copied());
            return false;
        }
        if let Some(p) = self
            .obj_pages
            .borrow()
            .get(&head.oid[..].to_vec())
            .filter(|p| !p.is_empty())
        {
            if !self
                .untracked_objs
                .borrow()
                .contains(&head.oid[..].to_vec())
            {
                self.clog.borrow_mut().extend(p.iter().copied());
            }
            return false;
        }
        if self
            .cold_objs
            .borrow()
            .iter()
            .any(|n| n[..] == head.oid[..])
        {
            self.refusal.set(opexec::view::gate_why::OBJ);
            return false;
        }
        let n = self.cold.get();
        self.cold.set(n.saturating_sub(1));
        n == 0
    }
    fn lease_open(&self) -> u64 {
        let mut l = self.leases.borrow_mut();
        l.last += 1;
        let id = l.last;
        l.open.insert(id);
        id
    }
    fn lease_use(&self, lease: u64, first: bool) {
        let mut l = self.leases.borrow_mut();
        assert!(
            lease == 0 || l.open.contains(&lease),
            "lease {lease} used while not open"
        );
        assert!(
            lease == 0 || l.cur.0 == 0,
            "lease {lease} used inside the use of {}",
            l.cur.0
        );
        l.cur = (lease, first);
    }
    fn lease_release(&self, lease: u64) {
        let mut l = self.leases.borrow_mut();
        assert!(
            l.open.remove(&lease),
            "lease {lease} released while not open"
        );
        assert_ne!(l.cur.0, lease, "lease {lease} released while in use");
        l.released.push(lease);
        if let Some(c) = self.cache.borrow_mut().as_mut() {
            c.release(lease);
        }
        if let Some(a) = self.read_admission.borrow_mut().as_mut() {
            a.release(lease);
        }
    }
    fn warm_data(&self, _head: &Hobject, off: u64, len: u64) -> bool {
        self.probes.borrow_mut().push((off, len));
        if let Some(a) = self.read_admission.borrow_mut().as_mut() {
            assert_eq!(len, 4 << 20);
            return match a.probe(self.leases.borrow().cur.0) {
                Ok(()) => true,
                Err(t) => {
                    self.clog.borrow_mut().push(t);
                    false
                }
            };
        }
        let n = self.cold_data.get();
        self.cold_data.set(n.saturating_sub(1));
        n == 0
    }
    fn write_room(&self, bytes: usize, entries: usize) -> bool {
        self.room
            && self.room_bytes.is_none_or(|limit| bytes <= limit)
            && self.room_entries.is_none_or(|limit| entries <= limit)
    }
    fn obj_cache(&self) -> Option<(u64, usize)> {
        (!self.ec && !self.deferred).then_some((self.obj_gen, self.obj_cap))
    }
    fn ec_pool(&self) -> bool {
        self.ec
    }
    fn ec_caps(&self) -> opexec::EcCaps {
        self.ec_caps
    }
    fn copy_stripe_width(&self) -> u64 {
        if self.ec { 3 * 8192 } else { 1 }
    }
    fn ec_wait(
        &mut self,
        head: &Hobject,
        _snapid: u64,
        off: u64,
        len: u64,
    ) -> Result<Option<u64>, peering::StoreReadError> {
        self.ec_waits.set(self.ec_waits.get() + 1);
        self.ec_wait_calls.borrow_mut().push(head.oid.to_vec());
        self.ec_wait_ranges.borrow_mut().push((off, len));
        // the object-state read of a cold EC object: its tree pages, more than the cache holds
        let pages = self.ec_state_pages.get();
        if pages > 0
            && let Some(c) = self.cache.borrow_mut().as_mut()
            && let Err(cause) = c.walk_n(Self::page_base(head) + 1, pages, self.leases.borrow().cur)
        {
            self.clog.borrow_mut().push(cause);
            return Err(peering::StoreReadError::Later);
        }
        let r = self.ec_refused.get();
        self.ec_refused.set(r.saturating_sub(1));
        if r > 0 {
            self.clog.borrow_mut().push(EC_STATE_LOAD);
            return Err(peering::StoreReadError::Later);
        }
        let n = self.ec_cold.get();
        self.ec_cold.set(n.saturating_sub(1));
        if n > 0 || self.ec_busy_objs.borrow().contains(&head.oid) {
            return Ok(Some(peering::wake::ec_tok(head)));
        }
        Ok(self
            .ec_rd_busy
            .borrow()
            .get(&(head.oid.to_vec(), off))
            .copied())
    }
    fn ec_read_on(&self, head: &Hobject) -> Option<u64> {
        self.ec_rd_busy
            .borrow()
            .iter()
            .find(|((o, _), _)| *o == head.oid)
            .map(|(_, t)| *t)
    }
    fn ec_link_peers(&self) -> bool {
        self.ec && self.ec_link_peers
    }
    fn pool_full(&self) -> (bool, bool) {
        self.full
    }
    fn pool_eio(&self) -> bool {
        self.pool_eio
    }
    fn failsafe_full(&self) -> bool {
        self.failsafe
    }
    fn cls_map(&self) -> opexec::ClsMap {
        self.cls_map
    }
    fn locate(&self, _name: &[u8], oloc: &denc::types::ObjectLocator) -> Option<(SpgT, u32)> {
        // Honor explicit locator hashes; otherwise use the placement hash `mkop` assigns.
        let h = if oloc.hash >= 0 {
            oloc.hash as u32
        } else {
            0x1234_5678
        };
        if oloc.pool == self.spg.pgid.pool as i64 {
            return Some((self.spg, h));
        }
        self.remote
            .filter(|r| oloc.pool == r.pgid.pool as i64)
            .map(|r| (r, h))
    }
    fn marked_full_epoch(&self) -> u32 {
        self.marked_full
    }
    fn pool_snapc(&self) -> Option<replwire::SnapContext> {
        self.pool_snaps.clone()
    }
    fn submit_write(&mut self, w: WriteReq) -> Result<u64, WriteErr> {
        if !self.active {
            return Err(WriteErr::NotActive);
        }
        for we in &w.entries {
            if self.missing.contains(&we.soid)
                || self.degraded.contains(&we.soid)
                || self.scrub.contains(&we.soid)
            {
                return Err(WriteErr::Degraded(we.soid.clone()));
            }
        }
        if let Some(m) = self.max_txn
            && w.txn_data.len()
                + w.txn_middle.len()
                + w.txn_refs.iter().map(|r| r.len()).sum::<usize>()
                > m
        {
            return Err(WriteErr::TooBig(opwire::errno::EMSGSIZE));
        }
        if w.discard_temp.is_some() && self.discard_blocks > 0 {
            self.discard_blocks -= 1;
            self.refusal.set(self.check_why.get());
            return Err(WriteErr::Blocked);
        }
        if self.check_blocks > 0 {
            self.check_blocks -= 1;
            self.refusal.set(self.check_why.get());
            return Err(WriteErr::Blocked);
        }
        self.bytes.push(w.stat.bytes);
        self.clones.push(w.stat.clones);
        if self.deferred && self.deferred_log {
            let mut last = self.head;
            for we in &w.entries {
                last = Eversion::new(self.epoch, last.version + 1);
                let mut e = LogEntry::new(we.op, we.soid.clone(), last, Eversion::default());
                e.reqid = w.reqid;
                e.user_version = we.user_version;
                e.return_code = we.return_code;
                self.luv = self.luv.max(e.user_version);
                self.entries.push(e);
            }
            self.head = last;
            self.tid += 1;
            self.done.push((self.tid, last));
            return Ok(self.tid);
        }
        if self.deferred {
            self.tid += 1;
            self.done
                .push((self.tid, Eversion::new(self.epoch, self.head.version + 1)));
            return Ok(self.tid);
        }
        if w.txn_refs.is_empty() {
            self.txns.push(w.txn_data.clone());
        }
        let mut last = self.head;
        for we in &w.entries {
            last = Eversion::new(self.epoch, last.version + 1);
            let mut e = LogEntry::new(we.op, we.soid.clone(), last, Eversion::default());
            e.reqid = w.reqid;
            e.user_version = we.user_version;
            e.mtime = we.mtime;
            e.snaps = we.snaps.clone();
            e.return_code = we.return_code;
            e.op_returns = we.op_returns.clone();
            self.luv = self.luv.max(e.user_version);
            self.entries.push(e);
        }
        self.head = last;
        let txn = StoreTxn {
            ops: vec![if w.txn_refs.is_empty() {
                StoreOp::ApplyTxn {
                    middle: w.txn_middle,
                    data: w.txn_data,
                }
            } else {
                StoreOp::ApplyTxnSplit {
                    skel: w.txn_data,
                    refs: w.txn_refs,
                    hints: w.txn_ref_crcs,
                }
            }],
        };
        self.tid += 1;
        if self.hold {
            self.held.push((self.tid, last, txn));
            return Ok(self.tid);
        }
        self.store.submit(self.spg, &txn);
        self.done.push((self.tid, last));
        Ok(self.tid)
    }
    fn pg_blocked(&self) -> bool {
        self.blocked
    }
    fn op_stale(&self, op_epoch: u32) -> bool {
        op_epoch < self.split_epoch
    }
    fn pool_caps_info(&self) -> (&[u8], Option<&opexec::caps::AppMeta>) {
        self.pool_caps_info_of(self.spg.pgid.pool as i64)
    }
    fn pool_caps_info_of(&self, pool: i64) -> (&[u8], Option<&opexec::caps::AppMeta>) {
        // the test pools are named by id: a copy-from source may live in another one
        match pool {
            1 => (b"testpool", Some(&self.apps)),
            2 => (b"otherpool", Some(&self.apps)),
            _ => (b"", None),
        }
    }
    fn pg_num(&self) -> u32 {
        1
    }
    fn blocklisted(&self, a: &denc::types::EntityAddr) -> bool {
        a.ipv4()
            .is_some_and(|i| self.blocklist.borrow().contains(&i))
    }
    fn removed_snaps(&self) -> opexec::snap::RemovedSnaps<'_> {
        self.removed_calls.set(self.removed_calls.get() + 1);
        opexec::snap::RemovedSnaps::of(Some(&self.removed), None)
    }
    fn trim_poll(&mut self, _in_flight: bool) -> peering::TrimPoll {
        let Some((snap, _)) = &self.trim else {
            if self.trim_phase.is_some() {
                self.trim_phase = Some(TrimPhase::Idle);
            }
            self.trim_polls.push(peering::TrimPoll::No);
            return peering::TrimPoll::No;
        };
        let snap = *snap;
        let p = match self.trim_phase {
            None => peering::TrimPoll::Go(snap),
            Some(TrimPhase::Idle) => {
                // the slot is requested: no step may run until the set grants it (`peering::Pg::trim_poll`)
                self.trim_phase = Some(TrimPhase::WaitResv);
                peering::TrimPoll::Wait
            }
            Some(TrimPhase::WaitResv) => peering::TrimPoll::Wait,
            Some(TrimPhase::Run) => peering::TrimPoll::Go(snap),
        };
        self.trim_polls.push(p);
        p
    }
    fn snap_mapper_next(
        &mut self,
        snap: u64,
        max: usize,
    ) -> Result<Vec<Hobject>, peering::StoreReadError> {
        Ok(match &self.trim {
            Some((s, clones)) if *s == snap => clones.iter().take(max).cloned().collect(),
            _ => Vec::new(),
        })
    }
    fn trim_snap_done(&mut self, _snap: u64) {
        self.trim_done += 1;
        self.trim = None;
        if self.trim_phase.is_some() {
            self.trim_phase = Some(TrimPhase::Idle);
        }
    }
    fn trim_stop(&mut self, error: bool) {
        self.trim_stops.push(error);
        if self.trim_phase.is_some() {
            self.trim_phase = Some(TrimPhase::Idle);
        }
    }
    fn trim_unmap(&mut self, clone: &Hobject) {
        if let Some((_, clones)) = &mut self.trim {
            clones.retain(|c| c != clone);
        }
    }
    fn trim_note(&mut self, msg: String) {
        self.trim_notes.push(msg);
    }
    fn dedup_master(&self, user_pool: i64) -> Result<opexec::engine::DedupMaster<'_>, i32> {
        let d = self.dedup.as_ref().ok_or(opwire::errno::EOPNOTSUPP)?;
        if d.user_pool != user_pool {
            return Err(opwire::errno::ENOENT);
        }
        Ok(opexec::engine::DedupMaster {
            user_name: b"userpool",
            user_apps: Some(&d.apps),
            topology: d.topology,
            features: d.features,
            link_max: d.link_max,
            min_refs: d.min_refs,
            ec_src: d.ec_src,
        })
    }
    fn whoami(&self) -> i64 {
        3
    }
}

/// Head object `oid` of [`POOL`] (fixed hash, empty namespace and key).
pub fn head(oid: impl AsRef<[u8]>) -> Hobject {
    Hobject::new(oid.as_ref(), SnapId::NOSNAP, 0x1234_5678, POOL as i64, b"")
}

/// `n` bytes of a pattern that differs per `seed` (no block repeats within 251 bytes).
pub fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n as u32).map(|i| (i % 251) as u8 ^ seed).collect()
}

pub fn client(n: i64) -> EntityName {
    EntityName::client(n)
}

pub fn mkop(oid: &[u8], ops: Vec<OsdOp>) -> MOSDOp {
    mkop_in(POOL, oid, ops)
}

/// [`mkop`] in pool `pool`.
pub fn mkop_in(pool: u64, oid: &[u8], ops: Vec<OsdOp>) -> MOSDOp {
    let has_wr = ops.iter().any(|o| o.op & 0x2000 != 0);
    let mut flags = opwire::flag::ONDISK | opwire::flag::KNOWN_REDIR;
    flags |= if has_wr {
        opwire::flag::WRITE
    } else {
        opwire::flag::READ
    };
    MOSDOp {
        pgid: SpgT {
            pgid: PgT::new(pool, 0),
            shard: ShardId::NO_SHARD,
        },
        hash: 0x1234_5678,
        osdmap_epoch: 10,
        flags,
        oloc: ObjectLocator {
            pool: pool as i64,
            key: vec![],
            nspace: vec![],
            hash: -1,
        },
        oid: oid.to_vec(),
        ops,
        mtime: UTime::new(1_700_000_001, 5),
        ..Default::default()
    }
}

/// Feed the engine and complete writes; returns the reply to (conn, tid) if produced.
pub fn run(
    pg: &mut TPg,
    eng: &mut Engine,
    conn: u64,
    tid: u64,
    who: EntityName,
    op: MOSDOp,
) -> Vec<Out> {
    let req = ClientReq {
        placement_read: None,
        conn,
        caps: None,
        tid,
        op: Box::new(op),
        who,
        addr: EntityAddr::default(),
        peer_addr: EntityAddr::default(),
        features: 0x3f17_ffff_fffd_ffff,
    };
    eng.on_op(pg, req);
    settle(pg, eng)
}

/// Complete every submitted write, return all outputs.
pub fn settle(pg: &mut TPg, eng: &mut Engine) -> Vec<Out> {
    let mut outs = eng.take_out();
    loop {
        let done = std::mem::take(&mut pg.done);
        if done.is_empty() {
            break;
        }
        for (tid, v) in done {
            eng.on_write_done(pg, tid, v, 0);
        }
        outs.extend(eng.take_out());
    }
    outs
}

pub fn reply_of(outs: &mut Vec<Out>, conn: u64, tid: u64) -> Option<MOSDOpReply> {
    let i = outs
        .iter()
        .position(|o| matches!(o, Out::Reply { conn: c, tid: t, .. } if *c == conn && *t == tid))?;
    match outs.remove(i) {
        Out::Reply { reply, .. } => {
            // through the wire like a client would see it
            let (ty, v, _c, segs) = ClientMsg::OpReply(*reply).encode(u64::MAX).ok()?;
            match opwire::decode_client(ty, v, &segs).ok()? {
                ClientMsg::OpReply(r) => Some(r),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The lease release an engine's `reset` / `teardown` / `conn_closed` hands its residency leases to.
pub fn released(pg: &TPg) -> impl FnMut(u64) + '_ {
    move |l| Env::lease_release(pg, l)
}

/// An engine with its own copy budget: the default is the process-wide one, which the tests of a binary running in
/// parallel threads would share (a DEDUP reserves 64 MiB of it per PROBE, so a busy run starves others and their ops
/// wait for a budget retry the test clock never reaches).
pub fn engine(pg: &TPg) -> Engine {
    let mut eng = Engine::new(
        pg.spg,
        Limits::default(),
        opexec::clsx::ClassPolicy::default(),
    );
    eng.set_copy_budget(opexec::engine::CopyBudget::new(
        opexec::engine::COPY_MEM_BUDGET,
    ));
    eng
}
