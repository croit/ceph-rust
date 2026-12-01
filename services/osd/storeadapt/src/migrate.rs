// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Moving a whole PG collection between two stores (cores) of one OSD (adr 0031): the source side walks the
//! collection and produces [`MigOp`]s, the destination applies them. Nothing here talks to another thread; the OSD
//! moves the ops over its mesh with a credit window.
//!
//! Nothing here blocks the core (adr 0756 step 7). The headroom scan ([`StoreAdapter::mig_size_r`]) and the export
//! ([`StoreAdapter::mig_export_r`]) are form R reads: a step refused for a store load or a parked txn of the PG leaves
//! its cursor unchanged and runs again once the store moved, under a residency lease that keeps what the refused runs
//! loaded. The import is queued store work: the batches of a PG instance apply in arrival order as one store txn each,
//! one in flight ([`ImportQ`]), behind a queued deletion of the PG; their outcomes arrive through
//! [`PgStoreOps::mig_poll`](peering::PgStoreOps::mig_poll), `Ok` once durable.
//!
//! Crash safety: the destination collection is incomplete until the pgmeta object carries `_mig_done` (pgmeta is the
//! LAST object copied, `_mig_in` generation first; `_mig_done` is the last op of the last batch, a batch is one
//! atomic txn and a batch is queued only once the one before it is durable, so a refused batch can never be skipped).
//! `meta::load` treats a collection with `_mig_in` but without `_mig_done` as absent (keys sorting behind `_info` may
//! still be missing), so it is garbage (`gc_orphans`). The source copy is deleted only after the destination
//! acknowledged the complete copy, durable. A crash in between leaves two complete copies; the one with the higher
//! `_mig_in` generation wins among copies whose full PG state (including the log) validates on their owning cores
//! before boot permits duplicate deletion ([`StoreAdapter::mig_gen`]). The export may copy metadata of a txn of the PG that is
//! staged but not durable yet (its data is refused until durable): the source's deletion marker queues behind that txn
//! in the same shard's WAL order, so a crash that loses it at the source keeps the source copy complete and the
//! destination's (higher generation) wins.

use crate::{StoreAdapter, key_after, pg_coll, pgmeta};
use denc::types::{CollT, Ghobject, PgT, SpgT};
pub use peering::store::{
    ExportCursor, MigError, MigImportError, MigOp, ObjPos, PgListCursor, Phase, SizeCursor,
};
use std::collections::VecDeque;
use store::dev::{BlockDev, Clock};
use store::obj::txn::Bytes as TxnBytes;
use store::obj::{OTxn, ObjError, Store, TOp};

/// pgmeta omap key: how many times the PG was migrated into this shard (generation).
pub const MIG_KEY: &[u8] = b"_mig_in";
/// pgmeta omap key: written by the last op of the last batch; a migrated copy without it is incomplete.
pub const MIG_DONE_KEY: &[u8] = b"_mig_done";
const CHUNK: u64 = 1 << 20;
const OMAP_BATCH: usize = 512;
/// Objects per listing page of the headroom scan.
const SIZE_PAGE: usize = 256;

/// The import batches of one PG instance (adr 0756 step 7): applied in arrival order, one store txn in flight.
#[derive(Debug, Default)]
pub(crate) struct ImportQ {
    /// Batches not queued in the store yet: (caller token, ops).
    pub(crate) batches: VecDeque<(u64, Vec<MigOp>)>,
    /// Store token of the batch in flight.
    pub(crate) flight: Option<u64>,
    /// A batch was refused for lack of room: every later one is refused too (a copy never skips a batch) until
    /// `mig_remove` drops the instance.
    pub(crate) dead: bool,
}

/// Does the batch start a copy (`Coll` is the first op of an export)?
fn starts(ops: &[MigOp]) -> bool {
    ops.iter().any(|o| matches!(o, MigOp::Coll { .. }))
}

/// Does the batch complete a copy (`_mig_done`, the last op of the last batch)?
fn completes(ops: &[MigOp]) -> bool {
    ops.iter().any(|o| {
        matches!(o, MigOp::Omap { kv, .. } if kv.iter().any(|(k, _)| k.as_slice() == MIG_DONE_KEY))
    })
}

impl<D: BlockDev, C: Clock> StoreAdapter<D, C> {
    /// Migration generation of PG `spg` in this store (0 = never migrated here). An absent key or pgmeta is 0; every
    /// other failure is an error: the generation decides which of two complete copies survives at boot and how the
    /// next export is numbered, so a failed read must never look like generation 0 (the stale copy would win).
    pub fn mig_gen(&self, spg: SpgT) -> Result<u64, ObjError> {
        let (c, g) = (pg_coll(spg), pgmeta(spg));
        let mut m = match self.st.borrow_mut().omap_get(&c, &g, &[MIG_KEY]) {
            Ok(m) => m,
            Err(ObjError::NoEnt) => return Ok(0),
            Err(e) => return Err(e),
        };
        let Some(v) = m.remove(MIG_KEY) else {
            return Ok(0);
        };
        let b: [u8; 8] = v.try_into().map_err(|v: Vec<u8>| {
            ObjError::Eio(format!(
                "pgmeta _mig_in: {} bytes, not a u64 generation",
                v.len()
            ))
        })?;
        Ok(u64::from_le_bytes(b))
    }

    /// Run `f` as a form R step (adr 0756): its reads do not block, a refused one returns `WouldBlock`. A refused run
    /// opens residency lease `*lease` on `c` (none on a shard of another core); the re-runs use it and its read session,
    /// so they keep what the refused runs loaded (cache churn cannot refuse the step forever) and wait only for the txns
    /// of `c` parked before the session's first run. Any other outcome releases the lease.
    fn form_r<R>(
        &self,
        c: &CollT,
        lease: &mut u64,
        f: impl FnOnce() -> Result<R, ObjError>,
    ) -> Result<R, ObjError> {
        let old = {
            let mut st = self.st.borrow_mut();
            if *lease != 0 && !st.lease_held(*lease) {
                *lease = 0; // released with the collection (`queue_marker`)
            }
            if *lease != 0 {
                st.lease_session(*lease);
            }
            st.lease_use(*lease);
            st.begin_nonblock()
        };
        let r = f();
        let refused = matches!(r, Err(ObjError::WouldBlock));
        let mut st = self.st.borrow_mut();
        st.end_nonblock(old);
        st.lease_use(0);
        if *lease != 0 {
            st.read_session(None, refused);
        }
        if refused {
            if *lease == 0 {
                *lease = st.lease_open(c).unwrap_or(0);
            }
        } else if *lease != 0 {
            st.lease_release(*lease);
            *lease = 0;
        }
        r
    }

    /// Store progress a refused migration step waits for ([`PgStoreOps::progress`](peering::PgStoreOps::progress)):
    /// the store's own, and the deletions and jobs finished (what an export of a PG that is not settled waits for).
    pub fn mig_progress(&self) -> peering::store::StoreProgress {
        let w = self.st.borrow().progress().words();
        let done = self.removals_done.get().wrapping_add(self.jobs_done.get());
        peering::store::StoreProgress([w[0], w[1], w[2], w[3], w[4] | (done << 1)])
    }

    /// Migration headroom of a copy of `spg` (adr 0031 am. 4, 5), read from the collection itself: data rounded
    /// up to whole blocks per object plus one metadata block per object, and the EXACT omap bytes of every object
    /// (pgmeta with the PG log included) twice (keys + tree pages), summed by a key-cursor scan of every object (omap is
    /// not counted, adr 0610; the copy reads the same bytes again). Never PG statistics (scrub-updated, may be stale).
    /// One step of about `budget` omap bytes, form R ([`Self::form_r`]: the PG is live, its session keeps its write
    /// stream from starving the scan): `Ok(None)` = more to scan, [`MigError::Later`] = refused, `cur` unchanged.
    pub fn mig_size_r(
        &self,
        spg: SpgT,
        cur: &mut SizeCursor,
        budget: usize,
    ) -> Result<Option<u64>, MigError> {
        if let Some(m) = self.failed.borrow().clone() {
            return Err(MigError::Failed(m));
        }
        let save = cur.clone();
        let mut lease = cur.lease;
        let r = self.form_r(&pg_coll(spg), &mut lease, || {
            self.size_step(spg, cur, budget)
        });
        if r.is_err() {
            *cur = save;
        }
        cur.lease = lease;
        r.map_err(|e| match e {
            ObjError::WouldBlock => MigError::Later,
            e => MigError::Failed(format!("size of pg {spg}: {e}")),
        })
    }

    /// One step of the headroom scan (reads in the caller's mode). The data and object part comes from the collection
    /// counters at the first step; a listed object deleted before its omap is read counts nothing.
    fn size_step(
        &self,
        spg: SpgT,
        cur: &mut SizeCursor,
        budget: usize,
    ) -> Result<Option<u64>, ObjError> {
        let blk = store::BLK as u64;
        let c = pg_coll(spg);
        if cur.list.is_none() {
            let stats = self.st.borrow_mut().coll_stats(&c)?;
            let (nobj, nbytes) = stats.map_or((0, 0), |s| (s.nobj, s.nbytes));
            // pgmeta + SnapMapper object travel too
            cur.base = nbytes + (nobj + 2) * 2 * blk;
            cur.list = Some(Ghobject::MIN());
        }
        let mut read = 0usize;
        loop {
            if read >= budget.max(1) {
                return Ok(None);
            }
            let Some(o) = cur.queue.front().cloned() else {
                if cur.listed_all {
                    return Ok(Some(cur.base + 2 * cur.omap));
                }
                let from = cur.list.clone().unwrap_or_else(Ghobject::MIN);
                let (objs, next) = self.st.borrow_mut().list(&c, &from, None, SIZE_PAGE)?;
                read += objs.len();
                cur.queue.extend(objs);
                match next {
                    Some(n) => cur.list = Some(n),
                    None => cur.listed_all = true,
                }
                continue;
            };
            let got = self
                .st
                .borrow_mut()
                .omap_iter(&c, &o, &cur.omap_from, OMAP_BATCH);
            let (kv, more) = match got {
                Ok(r) => r,
                Err(ObjError::NoEnt) => (Vec::new(), false),
                Err(e) => return Err(e),
            };
            let n: u64 = kv.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum();
            cur.omap += n;
            read += n as usize + 1;
            match (more, kv.last()) {
                (true, Some((k, _))) => cur.omap_from = key_after(k.clone()),
                _ => {
                    cur.queue.pop_front();
                    cur.omap_from.clear();
                }
            }
        }
    }

    /// [`Self::mig_size_r`] to the end, blocking reads (tests).
    #[cfg(any(test, feature = "test-knobs"))]
    pub fn mig_bytes(&self, spg: SpgT) -> Result<u64, ObjError> {
        let mut cur = SizeCursor::default();
        loop {
            if let Some(b) = self.size_step(spg, &mut cur, usize::MAX)? {
                return Ok(b);
            }
        }
    }

    /// One batch of the held-instance listing (adr 0756 step 13, form R): the PGs [`PgStoreOps::list_pgs`] lists and
    /// [`Self::pg_is_complete`] confirms, `batch` collections per run, read without waiting for the device. The list of
    /// the store's PG collections is taken once per listing (the re-runs of a refused batch keep it); a refusal keeps
    /// the cursor's confirmed collections (the batch resumes at the first unconfirmed one, its results so far in
    /// `cur`) and the residency leases the batch opened (one per store shard, released when a batch completes; a
    /// refusal re-opens the leases the bound's release dropped - the re-run needs them pinned to converge).
    pub fn mig_pgs_r(
        &self,
        cur: &mut PgListCursor,
        batch: usize,
    ) -> Result<(Vec<SpgT>, bool), MigError> {
        if let Some(m) = self.failed.borrow().clone() {
            // the store failed: a batch refused before it may still hold leases
            self.mig_pgs_release(cur);
            return Err(MigError::Failed(m));
        }
        #[cfg(feature = "test-knobs")]
        if self.mig_pgs_waits.get() > 0 {
            self.mig_pgs_waits.set(self.mig_pgs_waits.get() - 1);
            return Err(MigError::Later);
        }
        let r = self.pgs_batch(cur, batch);
        let mut st = self.st.borrow_mut();
        match r {
            Ok(v) => {
                for id in std::mem::take(&mut cur.leases) {
                    st.lease_release(id);
                }
                Ok(v)
            }
            Err(ObjError::WouldBlock) => {
                if cur.leases.is_empty() {
                    cur.leases = Self::list_leases(&mut st);
                }
                Err(MigError::Later)
            }
            Err(e) => {
                for id in std::mem::take(&mut cur.leases) {
                    st.lease_release(id);
                }
                Err(MigError::Failed(format!("pg listing: {e}")))
            }
        }
    }

    /// Release the residency leases the listing's refused batch holds (its no-progress bound fired, adr 0756 step 13,
    /// or this store failed, or the core is going down): the listing's cursor and results stay - it is NOT re-opened,
    /// it resumes at its first unconfirmed collection. A release at the bound drops the pins once: the episode's next
    /// refused batch re-takes them (the batch's working set must stay pinned to converge).
    pub fn mig_pgs_release(&self, cur: &mut PgListCursor) {
        let mut st = self.st.borrow_mut();
        for id in std::mem::take(&mut cur.leases) {
            st.lease_release(id);
        }
    }

    /// The reads of one listing batch, in the store's non-blocking mode under the batch's leases ([`Self::mig_pgs_r`]).
    fn pgs_batch(
        &self,
        cur: &mut PgListCursor,
        batch: usize,
    ) -> Result<(Vec<SpgT>, bool), ObjError> {
        let old = {
            let mut st = self.st.borrow_mut();
            if !cur.leases.is_empty() {
                st.lease_use_all(&cur.leases);
            }
            st.begin_nonblock()
        };
        let r = self.pgs_batch_body(cur, batch);
        let mut st = self.st.borrow_mut();
        st.end_nonblock(old);
        st.lease_use(0);
        r
    }

    /// One batch over the listing's collections: a PG whose removal is queued ([`Self::is_removing`]) stays out, so
    /// does one the store does not hold completely. The first run takes the listing's snapshot of the collections (a
    /// collection created while the listing runs is missed, as the blocking listing misses one created after its call);
    /// the confirmation reads of every batch are fresh. A collection the probe refused is probed again by the batch's
    /// re-run from where it stopped: the confirmed results are kept in `cur`, and `cur.end` keeps the batch's range so
    /// one run lists at most `batch` collections however many times the batch was refused.
    fn pgs_batch_body(
        &self,
        cur: &mut PgListCursor,
        batch: usize,
    ) -> Result<(Vec<SpgT>, bool), ObjError> {
        if cur.colls.is_empty() {
            let colls = self.st.borrow_mut().list_colls()?;
            cur.colls = colls
                .into_iter()
                .filter_map(|c| match c {
                    CollT::Pg(s) => Some(s),
                    _ => None,
                })
                .collect();
            cur.at = 0;
        }
        if cur.end <= cur.at {
            cur.end = (cur.at + batch.max(1)).min(cur.colls.len());
        }
        while cur.at < cur.end {
            let s = cur.colls[cur.at];
            if !self.is_removing(s)? && self.pg_complete_in_listing(s)? {
                cur.out.push(s);
            }
            cur.at += 1;
        }
        cur.end = 0;
        Ok((std::mem::take(&mut cur.out), cur.at == cur.colls.len()))
    }

    /// [`Self::pg_is_complete`] inside a form R listing (adr 0756 step 13): a read that had to submit its loads refuses
    /// the batch instead of answering "not complete"; any other failure answers "not complete", as
    /// [`Self::pg_is_complete`] does.
    fn pg_complete_in_listing(&self, spg: SpgT) -> Result<bool, ObjError> {
        match crate::meta::stored_epoch(self, spg) {
            Ok(e) => Ok(e.is_some()),
            Err(ObjError::WouldBlock) => Err(ObjError::WouldBlock),
            Err(_) => Ok(false),
        }
    }

    /// One residency lease per store shard this mount holds: the listing reads the collection index and the PGs' meta
    /// of every shard, and a lease pins the pages its shard missed ([`Store::lease_open_shard`]).
    fn list_leases(st: &mut Store<D, C>) -> Vec<u64> {
        let mut ids = Vec::new();
        for shard in 0..st.nshards() as u32 {
            if st.has_shard(shard as usize)
                && let Ok(id) = st.lease_open_shard(shard)
            {
                ids.push(id);
            }
        }
        ids
    }

    /// Batch share of the headroom (same rule as [`Self::mig_size_r`]).
    fn batch_bytes(ops: &[MigOp]) -> u64 {
        let blk = store::BLK as u64;
        ops.iter()
            .map(|op| match op {
                MigOp::Data { data, .. } => (data.len() as u64).div_ceil(blk) * blk,
                MigOp::Obj { .. } => 2 * blk,
                MigOp::Omap { kv, .. } => {
                    (2 * kv
                        .iter()
                        .map(|(k, v)| (k.len() + v.len()) as u64)
                        .sum::<u64>())
                    .div_ceil(blk)
                        * blk
                }
                MigOp::Coll { .. } | MigOp::Size { .. } | MigOp::WalTailLoss { .. } => 0,
            })
            .sum()
    }

    /// Reserve `bytes` of headroom on device shard `shard` for PG `pgid` moving in. False = no room now: nothing held.
    pub fn mig_reserve(&self, pgid: PgT, shard: u32, bytes: u64) -> bool {
        // whole blocks, like the batch shares taken out of it (no rounding drift between PGs of one shard)
        let bytes = bytes.div_ceil(store::BLK as u64) * store::BLK as u64;
        if !self.st.borrow_mut().mig_hold(shard, bytes) {
            return false;
        }
        let mut h = self.mig_holds.borrow_mut();
        let e = h.entry(pgid).or_insert((shard, 0));
        e.1 += bytes;
        true
    }

    /// The moves into this store ended: give back every headroom left.
    pub fn mig_release_all(&self) {
        let holds = std::mem::take(&mut *self.mig_holds.borrow_mut());
        let mut st = self.st.borrow_mut();
        for (shard, left) in holds.into_values() {
            st.mig_unhold(shard, left);
        }
    }

    /// Does the PG exist completely (collection with `_info`, and for a migrated copy `_mig_done`)?
    pub fn pg_is_complete(&self, spg: SpgT) -> bool {
        crate::meta::stored_epoch(self, spg).is_ok_and(|e| e.is_some())
    }

    /// Is every txn the PG layer gave for `spg` in the store queue (none waits in `deferred` or behind a job)? The
    /// export reads the store; a txn not queued yet would be missing from the copy.
    fn pg_settled(&self, spg: SpgT) -> bool {
        !self.deferred_pgs.borrow().contains(&spg) && !self.job_holds(spg)
    }

    /// Next ops of the export of `spg`, about `budget` bytes of work (read data, metadata payload and op storage);
    /// holes consume read work even though they emit no payload. `true` = that was the last batch. The caller detached
    /// the PG (no new txn of it). Form R ([`Self::form_r`]): [`MigError::Later`] = a read was refused (a store load, a
    /// txn of the PG still parked, data not durable yet) or a txn of the PG is not queued yet; `cur` is unchanged.
    pub fn mig_export_r(
        &self,
        spg: SpgT,
        cur: &mut ExportCursor,
        budget: usize,
    ) -> Result<(Vec<MigOp>, bool), MigError> {
        if let Some(m) = self.failed.borrow().clone() {
            return Err(MigError::Failed(m));
        }
        if !self.pg_settled(spg) {
            return Err(MigError::Later);
        }
        let save = cur.clone();
        let mut lease = cur.lease;
        let r = self.form_r(&pg_coll(spg), &mut lease, || {
            self.export_step(spg, cur, budget)
        });
        if r.is_err() {
            *cur = save;
        }
        cur.lease = lease;
        r.map_err(|e| match e {
            ObjError::WouldBlock => MigError::Later,
            e => MigError::Failed(format!("export of pg {spg}: {e}")),
        })
    }

    /// [`Self::mig_export_r`] with blocking reads (tests).
    #[cfg(any(test, feature = "test-knobs"))]
    pub fn export_chunk(
        &self,
        spg: SpgT,
        cur: &mut ExportCursor,
        budget: usize,
    ) -> Result<(Vec<MigOp>, bool), ObjError> {
        self.export_step(spg, cur, budget)
    }

    /// One export step (reads in the caller's mode). Every cursor move follows the read it rests on.
    fn export_step(
        &self,
        spg: SpgT,
        cur: &mut ExportCursor,
        budget: usize,
    ) -> Result<(Vec<MigOp>, bool), ObjError> {
        let c = pg_coll(spg);
        let pm = pgmeta(spg);
        let mut ops = Vec::new();
        let mut bytes = 0usize;
        loop {
            if bytes >= budget {
                return Ok((ops, false));
            }
            match cur.phase {
                Phase::Start => {
                    let bits = self.st.borrow_mut().coll_stats(&c)?.map_or(0, |s| s.bits);
                    cur.generation = self.mig_gen(spg)? + 1;
                    ops.push(MigOp::Coll { bits });
                    cur.phase = Phase::Objects;
                }
                Phase::Objects => {
                    if cur.cur.is_none() {
                        if cur.queue.is_empty() && !cur.listed_all {
                            let (objs, next) =
                                self.st.borrow_mut().list(&c, &cur.list, None, 128)?;
                            // the SnapMapper object travels like a user object, before pgmeta
                            let mapper = match next {
                                Some(_) => None,
                                None => {
                                    let mo = crate::snapmap::mapper_obj(spg);
                                    self.st.borrow_mut().stat(&c, &mo)?.map(|_| mo)
                                }
                            };
                            cur.queue.extend(
                                objs.into_iter()
                                    .filter(|g| !g.is_pgmeta() && !g.hobj.is_temp()),
                            );
                            match next {
                                Some(n) => cur.list = n,
                                None => cur.listed_all = true,
                            }
                            cur.queue.extend(mapper);
                        }
                        match cur.queue.front().cloned() {
                            Some(oid) => {
                                cur.cur = Some(self.obj_pos(&c, oid)?);
                                cur.queue.pop_front();
                            }
                            None if cur.listed_all => cur.phase = Phase::Meta,
                            None => {}
                        }
                        continue;
                    }
                    bytes += self.export_obj(&c, cur, spg, &mut ops, budget - bytes)?;
                }
                Phase::Meta => {
                    if cur.cur.is_none() {
                        cur.cur = Some(self.obj_pos(&c, pm.clone())?);
                    }
                    bytes += self.export_obj(&c, cur, spg, &mut ops, budget - bytes)?;
                    if cur.cur.is_none() {
                        cur.phase = Phase::Done;
                    }
                }
                Phase::Done => {
                    ops.extend(
                        self.tail_entries(spg)
                            .into_iter()
                            .map(|e| MigOp::WalTailLoss { key: e.key() }),
                    );
                    ops.push(MigOp::Omap {
                        oid: pm.clone(),
                        kv: vec![(MIG_DONE_KEY.to_vec(), vec![1])],
                    });
                    return Ok((ops, true));
                }
            }
        }
    }

    fn obj_pos(&self, c: &CollT, oid: Ghobject) -> Result<ObjPos, ObjError> {
        let size = self.st.borrow_mut().stat(c, &oid)?.map_or(0, |s| s.size);
        Ok(ObjPos {
            oid,
            size,
            off: 0,
            omap_from: Some(Vec::new()),
            omap_done: false,
            started: false,
        })
    }

    /// Emit (part of) the current object; clears `cur.cur` when it is complete. Returns work bytes consumed,
    /// including examined zeros and op storage so sparse and empty objects cannot bypass the slice budget.
    fn export_obj(
        &self,
        c: &CollT,
        cur: &mut ExportCursor,
        spg: SpgT,
        ops: &mut Vec<MigOp>,
        budget: usize,
    ) -> Result<usize, ObjError> {
        let Some(p) = cur.cur.as_mut() else {
            return Ok(0);
        };
        let is_meta = p.oid == pgmeta(spg);
        let mut emitted = 0usize;
        if !p.started {
            let (attrs, hdr) = {
                let mut st = self.st.borrow_mut();
                (st.getattrs(c, &p.oid)?, st.omap_header(c, &p.oid)?)
            };
            let op = MigOp::Obj {
                oid: p.oid.clone(),
                attrs: attrs.into_iter().collect(),
                hdr,
            };
            emitted += op.bytes() + std::mem::size_of::<MigOp>();
            ops.push(op);
            if is_meta {
                // generation first; the completion marker `_mig_done` follows the last batch
                ops.push(MigOp::Omap {
                    oid: p.oid.clone(),
                    kv: vec![(MIG_KEY.to_vec(), cur.generation.to_le_bytes().to_vec())],
                });
            }
            p.started = true;
        }
        while !p.omap_done && emitted < budget.max(1) {
            let from = p.omap_from.clone().unwrap_or_default();
            let (kv, more) = self
                .st
                .borrow_mut()
                .omap_iter(c, &p.oid, &from, OMAP_BATCH)?;
            let last = kv.last().map(|(k, _)| k.clone());
            let kv: Vec<(Vec<u8>, Vec<u8>)> = kv
                .into_iter()
                .filter(|(k, _)| !(is_meta && (k == MIG_KEY || k == MIG_DONE_KEY)))
                .collect();
            if !kv.is_empty() {
                let op = MigOp::Omap {
                    oid: p.oid.clone(),
                    kv,
                };
                emitted += op.bytes() + std::mem::size_of::<MigOp>();
                ops.push(op);
            }
            match (more, last) {
                (true, Some(k)) => p.omap_from = Some(key_after(k)),
                _ => p.omap_done = true,
            }
        }
        if !p.omap_done {
            return Ok(emitted);
        }
        while p.off < p.size && emitted < budget.max(1) {
            let left = p.size - p.off;
            let mut len = CHUNK.min(left).min((budget.max(1) - emitted) as u64);
            if len < left {
                // end the chunk on a block boundary: an unaligned `off` shifts the hole grid of every later read (real
                // holes come out as zeros and lose their sparseness) and turns each later Data op into a partial-block
                // write at the destination (read-modify-write). The budget is soft at one block, like elsewhere; a
                // chunk that ends at the object size (an object smaller than one block) needs no rounding.
                let blk = store::BLK as u64;
                len = ((len.max(blk) / blk) * blk).min(left);
            }
            let data = self.read_copy(c, &p.oid, p.off, len)?;
            emitted += data.len();
            for (o, run) in crate::split::nonzero_runs(&data, p.off) {
                ops.push(MigOp::Data {
                    oid: p.oid.clone(),
                    off: o,
                    data: run.to_vec(),
                });
            }
            p.off += data.len() as u64;
        }
        if p.off >= p.size {
            ops.push(MigOp::Size {
                oid: p.oid.clone(),
                size: p.size,
            });
            cur.cur = None;
        }
        Ok(emitted)
    }

    /// Queue a batch of [`MigOp`]s for import into this store (the PG was `place`d here) as ONE atomic system txn,
    /// without waiting (adr 0756 step 7): the batches of `spg` apply in arrival order, one store txn in flight, behind a
    /// queued deletion of the PG (its old copy, or the leftover of an interrupted copy a new one starts over), behind a
    /// placement that waits for one, and behind a split or merge holding it. The outcome arrives under `token` in
    /// `imported` (`mig_poll`): `Ok` once durable. `Err(NoSpace)` = refused now: a batch of this copy was refused
    /// before, nothing is queued.
    pub fn import_queue(&self, spg: SpgT, ops: Vec<MigOp>, token: u64) -> Result<(), ObjError> {
        if let Some(m) = self.failed.borrow().clone() {
            return Err(self.failure_err(m));
        }
        #[cfg(feature = "test-knobs")]
        match self.import_nospace_after.get() {
            Some(0) => {
                self.import_nospace_after.set(None);
                return Err(ObjError::NoSpace);
            }
            Some(k) => self.import_nospace_after.set(Some(k - 1)),
            None => {}
        }
        {
            let mut im = self.imports.borrow_mut();
            let q = im.entry(spg).or_default();
            if q.dead {
                return Err(ObjError::NoSpace);
            }
            q.batches.push_back((token, ops));
        }
        self.drive_import(spg);
        Ok(())
    }

    /// Queue the next import batch of every PG instance that may go on (`poll_store`).
    pub(crate) fn drive_imports(&self) {
        if self.imports.borrow().is_empty() {
            return;
        }
        let spgs: Vec<SpgT> = self.imports.borrow().keys().copied().collect();
        for spg in spgs {
            if self.failed.borrow().is_some() {
                return;
            }
            self.drive_import(spg);
        }
    }

    /// Queue the next import batch of `spg` if none is in flight and nothing holds it.
    fn drive_import(&self, spg: SpgT) {
        let behind_removal =
            self.removal_queued(spg) || self.pending_place.borrow().contains_key(&spg.pgid);
        let held = behind_removal || self.job_holds(spg);
        let leftover = self.leftover.borrow().contains(&spg);
        let next = {
            let mut im = self.imports.borrow_mut();
            let Some(q) = im.get_mut(&spg) else {
                return;
            };
            if q.flight.is_some() || q.dead || q.batches.is_empty() {
                return;
            }
            if held {
                if behind_removal && self.removal_stalled(spg) {
                    // the deletion it waits for waits on store progress: the copy finds no room now (the OSD
                    // undoes it and defers the move; never a fail-stop, adr 0175)
                    q.dead = true;
                    let mut out = self.imported.borrow_mut();
                    for (t, _) in q.batches.drain(..) {
                        out.push((spg, t, Err(MigImportError::NoSpace)));
                    }
                }
                return;
            }
            if leftover && q.batches.front().is_some_and(|(_, ops)| starts(ops)) {
                // a new copy starts over a collection without complete PG state, the leftover of an interrupted copy
                // (before its pgmeta, `gc_orphans` cannot tell it from a split child): importing over it would keep
                // its objects deleted at the source since. Delete it first; the batch waits for the deletion.
                None
            } else {
                q.batches.pop_front()
            }
        };
        match next {
            Some((token, ops)) => self.import_apply(spg, token, ops),
            None => {
                if let Err(e) = self.remove_pg_async(spg, false) {
                    self.import_failed(spg, &e);
                }
            }
        }
    }

    /// Queue import batch `token` of `spg` as one store txn. The batch first takes its share out of the headroom
    /// reserved for the PG (adr 0031 am. 4: nothing else could use that space, so the copy fits); the WAL cost is per
    /// batch, not per op.
    fn import_apply(&self, spg: SpgT, token: u64, ops: Vec<MigOp>) {
        let (first, done) = (starts(&ops), completes(&ops));
        if let Some(e) = self.mig_holds.borrow_mut().get_mut(&spg.pgid) {
            let take = Self::batch_bytes(&ops).min(e.1);
            e.1 -= take;
            self.st.borrow_mut().mig_unhold(e.0, take);
        }
        let shard = self.st.borrow().shard_of(&pg_coll(spg)) as u32;
        let t = match Self::import_txn(spg, shard, ops) {
            Ok(t) => t,
            Err(e) => {
                self.import_failed(spg, &e);
                return;
            }
        };
        if first {
            // until its `_mig_done` the copy is a leftover (`queue_txn` deletes it under a `CreatePg`)
            self.leftover.borrow_mut().insert(spg);
        }
        if t.is_empty() {
            self.import_done(spg, token, done);
            return;
        }
        let tok = self.take_tok();
        match self.st.borrow_mut().queue_logged(&t, tok) {
            Ok(_) => {
                if done {
                    self.track_tail_changes(tok, &t);
                }
                if let Some(q) = self.imports.borrow_mut().get_mut(&spg) {
                    q.flight = Some(tok);
                }
                self.import_toks
                    .borrow_mut()
                    .insert(tok, (spg, token, done));
            }
            Err(ObjError::NoSpace) => self.import_refused(spg, token),
            Err(e) => self.import_failed(spg, &e),
        }
    }

    /// The txn of one import batch.
    fn import_txn(spg: SpgT, shard: u32, ops: Vec<MigOp>) -> Result<OTxn<'static>, ObjError> {
        let c = pg_coll(spg);
        let mut t = OTxn::internal();
        t.sys = true;
        for op in ops {
            match op {
                MigOp::Coll { bits } => {
                    t.push(TOp::MkColl {
                        cid: c,
                        bits,
                        exist_ok: true,
                    });
                }
                MigOp::Obj { oid, attrs, hdr } => {
                    t.push(TOp::Remove {
                        cid: c,
                        oid: oid.clone(),
                    });
                    t.push(TOp::Touch {
                        cid: c,
                        oid: oid.clone(),
                    });
                    if !attrs.is_empty() {
                        t.push(TOp::SetAttrs {
                            cid: c,
                            oid: oid.clone(),
                            attrs: attrs
                                .into_iter()
                                .map(|(k, v)| (TxnBytes::Owned(k), TxnBytes::Owned(v)))
                                .collect(),
                        });
                    }
                    if !hdr.is_empty() {
                        t.push(TOp::OmapSetHeader {
                            cid: c,
                            oid,
                            header: TxnBytes::Owned(hdr),
                        });
                    }
                }
                MigOp::Omap { oid, kv } => {
                    t.push(TOp::OmapSetKeys {
                        cid: c,
                        oid,
                        pairs: kv
                            .into_iter()
                            .map(|(k, v)| (TxnBytes::Owned(k), TxnBytes::Owned(v)))
                            .collect(),
                    });
                }
                MigOp::Data { oid, off, data } => {
                    t.push(TOp::Write {
                        cid: c,
                        oid,
                        off,
                        data: TxnBytes::Owned(data),
                    });
                }
                MigOp::WalTailLoss { key } => {
                    let entry = store::wal_tail_loss::Entry::decode(shard, &key)
                        .filter(|e| e.pending_pg == spg)
                        .ok_or_else(|| {
                            ObjError::Invalid("invalid migrated WAL tail loss entry".into())
                        })?;
                    t.push(TOp::WalTailLoss {
                        shard,
                        changes: vec![store::wal_tail_loss::Change::Put(entry)],
                    });
                }
                MigOp::Size { oid, size } => {
                    t.push(TOp::Truncate { cid: c, oid, size });
                }
            }
        }
        Ok(t)
    }

    /// Import batch `token` of `spg` is durable (or had nothing to write).
    fn import_done(&self, spg: SpgT, token: u64, done: bool) {
        {
            let mut im = self.imports.borrow_mut();
            if let Some(q) = im.get_mut(&spg) {
                q.flight = None;
                if q.batches.is_empty() && !q.dead {
                    im.remove(&spg);
                }
            }
        }
        if done {
            self.leftover.borrow_mut().remove(&spg);
        }
        self.imported.borrow_mut().push((spg, token, Ok(())));
    }

    /// Import batch `token` of `spg` found no room: it and every later batch of the copy are refused.
    fn import_refused(&self, spg: SpgT, token: u64) {
        let mut im = self.imports.borrow_mut();
        let mut out = self.imported.borrow_mut();
        out.push((spg, token, Err(MigImportError::NoSpace)));
        if let Some(q) = im.get_mut(&spg) {
            q.flight = None;
            q.dead = true;
            for (t, _) in q.batches.drain(..) {
                out.push((spg, t, Err(MigImportError::NoSpace)));
            }
        }
    }

    /// A local store failure while importing `spg`: the adapter fails (fail-stop).
    fn import_failed(&self, spg: SpgT, e: &ObjError) {
        self.fail(&format!("pg {spg}: migration import"), e);
        if let Some(q) = self.imports.borrow_mut().get_mut(&spg) {
            q.flight = None;
            q.dead = true;
            q.batches.clear();
        }
    }

    /// The store acked or refused store token `tok` of an import batch (`poll_store`); a batch of an instance dropped
    /// since (`mig_remove`) reports nothing. True = `tok` was an import batch.
    pub(crate) fn import_reaped(&self, tok: u64, err: Option<&ObjError>) -> bool {
        let Some((spg, token, done)) = self.import_toks.borrow_mut().remove(&tok) else {
            return false;
        };
        let live = self
            .imports
            .borrow()
            .get(&spg)
            .is_some_and(|q| q.flight == Some(tok));
        match err {
            None if live => self.import_done(spg, token, done),
            None => {}
            Some(ObjError::NoSpace) if live => self.import_refused(spg, token),
            Some(ObjError::NoSpace) => {}
            Some(e) => self.import_failed(spg, e),
        }
        true
    }

    /// Drop the import of `spg` (`mig_remove`): its batches not queued yet and the outcomes not taken yet; the batch in
    /// flight completes in the store (the deletion marker queues behind it) and reports nothing.
    pub(crate) fn import_drop(&self, spg: SpgT) {
        self.imports.borrow_mut().remove(&spg);
        self.imported.borrow_mut().retain(|(s, _, _)| *s != spg);
    }

    /// [`Self::import_queue`] and wait until the batch is durable (tests).
    #[cfg(any(test, feature = "test-knobs"))]
    pub fn import_ops(&self, spg: SpgT, ops: Vec<MigOp>) -> Result<(), ObjError> {
        let token = u64::MAX - 1;
        self.import_queue(spg, ops, token)?;
        let mut got = None;
        self.wait_until(|_| {
            let mut im = self.imported.borrow_mut();
            if let Some(i) = im.iter().position(|(s, t, _)| *s == spg && *t == token) {
                got = Some(im.remove(i).2);
            }
            got.is_some()
        })?;
        match got {
            Some(Ok(())) => Ok(()),
            Some(Err(MigImportError::NoSpace)) => Err(ObjError::NoSpace),
            Some(Err(MigImportError::Failed(m))) => Err(ObjError::Invalid(m)),
            None => Err(ObjError::Invalid(format!(
                "pg {spg}: import without an outcome"
            ))),
        }
    }
}
