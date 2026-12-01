// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Replica side of scrub (spec scrub.md 4): reservation requests (the slots: [`crate::slots`]), chunk requests (wait
//! for earlier transactions, build the [`ScrubMap`] in slices, reply), abort on interval change. The primary role is
//! [`crate::scrubp`].

use crate::pg::{Pg, St};
use crate::store::{MEM_LINK_ATTR, MemStore, PgStoreOps, StoreReadError};
use crate::types::*;
use denc::types::{Hobject, SpgT};
use replwire::scrubmsgs::{
    DIGEST_SEED, MOSDRepScrub, MOSDRepScrubMap, MOSDScrubReserve, OmapDigest, ScrubMap,
    ScrubObject, attr_visible, data_digest_update,
};
use std::collections::BTreeMap;

/// Objects per slice of a shallow build.
pub const SLICE_OBJECTS: usize = 64;
/// Bytes of object data per slice of a deep build (at least one object is always processed). 1 MiB (was 8): Ice Lake VMs, deep
/// scrub under rep3 4K writes: longest core iteration 64-112 -> 14 ms, write max 3.0-4.5 -> 1.0-2.4 s (tail-latency-20261015.md).
pub const SLICE_BYTES: u64 = 1 << 20;
/// Read stride of the data digest (osd_deep_scrub_stride).
pub const STRIDE: u64 = 4 << 20;
/// Omap keys per read (osd_deep_scrub_keys).
pub const OMAP_BATCH: usize = 1024;

/// One slice of a chunk build.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubPart {
    pub objects: BTreeMap<Hobject, ScrubObject>,
    /// Complete replicated master data was hashed and differs from its valid name; private evidence, never ScrubMap.
    pub dedup_mismatches: Vec<Hobject>,
    /// First unprocessed object of the range; `None` = the range is done.
    pub next: Option<Hobject>,
    /// Enumeration failed: this slice must never be used as a complete scrub map.
    pub error: Option<String>,
    /// Object errors found by the store's own checks (dedup master digest / count, doc/spec/dedup-linking.md 9): cluster
    /// log error lines; the object is flagged in its map entry.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Resv {
    #[default]
    None,
    Pending {
        nonce: u32,
        epoch: u32,
    },
    Granted,
}

#[derive(Debug)]
struct Chunk {
    req: MOSDRepScrub,
    /// Highest pending store token at the first step; `None` until then.
    barrier: Option<u64>,
    building: bool,
    cursor: Hobject,
    /// The listing reached `req.end`: only the mapper check of the range is left.
    listed: bool,
    map: ScrubMap,
    mismatches: Vec<Hobject>,
}

/// Per-PG replica scrub state.
#[derive(Debug, Default)]
pub(crate) struct ScrubReplica {
    resv: Resv,
    chunk: Option<Chunk>,
    pub served: u64,
}

/// A read of the scrub machine or of the snap trimmer that waits for store loads (adr 0756 step 9). The work items are
/// the chunk listing, one chunk slice, the mapper check of a finished chunk and a trim round's mapper listing: each runs
/// in form R ([`PgStoreOps::reads_later`]), a refusal ([`StoreReadError::Later`]) keeps the item unchanged and stops the
/// pass, and the item runs again after a store wake ([`Pg::store_wait`], `PgSet::retry_repops`). No time, no retry
/// bound.
#[derive(Debug, Default)]
pub(crate) struct ScrubStoreWait {
    /// Residency lease of the re-runs (0 = none). The first refusal of the item opens it (a trim round's mapper read
    /// too, adr 0756 am. 10), a run answered without a refusal releases it.
    lease: u64,
    /// Since when the pass waits (None = it does not).
    held: crate::pg::HeldComplaint,
    /// The waiting item is a snap trim round's mapper read (else a scrub pass).
    trim: bool,
}

/// The store read of the `scrub_purged_snaps` walk of a PG (adr 0756 step 10): the mapper scan of one step, in form R
/// under a lease of its own, so a walk and a running scrub never take each other's lease or end each other's wait.
#[derive(Debug, Default)]
pub(crate) struct PurgedStoreWait {
    /// Residency lease of the re-runs (0 = none).
    lease: u64,
    /// Since when the walk waits (None = it does not).
    held: crate::pg::HeldComplaint,
}

impl Pg {
    /// One step of the purged-snaps walk's mapper read in form R ([`Pg::scrub_read`]'s rules, adr 0756 step 10): a
    /// refusal ([`StoreReadError::Later`]) keeps the walk's cursor, opens the wait's lease at its first refusal and stops
    /// the step; the walk runs again after the store wake. A run without a refusal ends the wait and releases the lease.
    pub(crate) fn purged_read<R>(
        &mut self,
        store: &impl PgStoreOps,
        what: &str,
        f: impl FnOnce() -> Result<R, StoreReadError>,
    ) -> Result<R, StoreReadError> {
        let lease = self.purged_wait.lease;
        let r = store.reads_later(lease, || store.lease_session(lease, f));
        if matches!(r, Err(StoreReadError::Later)) {
            if self.purged_wait.lease == 0 {
                self.purged_wait.lease = self.lease_open(store);
            }
            let (now, spg) = (self.now, self.spg);
            let w = &mut self.purged_wait;
            w.held.hold(now);
            w.held.warn(now, "purged_snaps scan", |secs| {
                format!("pg {spg}, {what} waits {secs} s for store loads; still waiting")
            });
        } else {
            self.purged_wait_end(store);
        }
        r
    }

    /// Does the purged-snaps walk wait for store loads? (The PG is in the store-wait set.)
    pub(crate) fn purged_waiting(&self) -> bool {
        self.purged_wait.held.since().is_some()
    }

    /// The walk's wait ends (step done, or the walk is gone): release its lease.
    pub(crate) fn purged_wait_end(&mut self, store: &impl PgStoreOps) {
        let lease = std::mem::take(&mut self.purged_wait.lease);
        self.purged_wait = Default::default();
        self.lease_release(store, lease);
    }
}

impl Pg {
    /// One run of the store reads of a scrub pass (chunk listing, one slice, the chunk's mapper check) in form R
    /// (adr 0756 step 9): [`PgStoreOps::reads_later`] in the read session of the wait's lease
    /// ([`PgStoreOps::lease_session`]: the re-runs wait only for the writes of the PG queued before the pass's first
    /// run, so a write stream cannot starve it), the read set resident under one lease until the item completes.
    /// `what` names the item in the loud complaint.
    pub(crate) fn scrub_read<R>(
        &mut self,
        store: &impl PgStoreOps,
        what: &str,
        f: impl FnOnce() -> Result<R, StoreReadError>,
    ) -> Result<R, StoreReadError> {
        self.bg_read(store, false, what, f)
    }

    /// One run of a snap trim round's mapper read ([`Pg::scrub_read`]). Also leased: the round re-runs after a store
    /// wake, and under cache churn only a lease keeps the mapper pages its refused run loaded (adr 0756 am. 10).
    pub(crate) fn trim_read<R>(
        &mut self,
        store: &impl PgStoreOps,
        what: &str,
        f: impl FnOnce() -> Result<R, StoreReadError>,
    ) -> Result<R, StoreReadError> {
        self.bg_read(store, true, what, f)
    }

    /// The [`Pg::scrub_read`] / [`Pg::trim_read`] body. A refused run opens the wait's lease (once) and stops the pass:
    /// nothing of it may be used. Any other answer ends the wait (the item consumed what the lease held) and releases
    /// it.
    fn bg_read<R>(
        &mut self,
        store: &impl PgStoreOps,
        trim: bool,
        what: &str,
        f: impl FnOnce() -> Result<R, StoreReadError>,
    ) -> Result<R, StoreReadError> {
        let lease = self.scrub_wait.lease;
        let r = store.reads_later(lease, || store.lease_session(lease, f));
        if matches!(r, Err(StoreReadError::Later)) {
            if self.scrub_wait.lease == 0 {
                self.scrub_wait.lease = self.lease_open(store);
            }
            let (now, spg) = (self.now, self.spg);
            let w = &mut self.scrub_wait;
            w.trim = trim;
            w.held.hold(now);
            w.held.warn(now, "scrub read", |secs| {
                format!("pg {spg}, {what} waits {secs} s for store loads; still waiting")
            });
        } else {
            self.scrub_wait_end(store);
        }
        r
    }

    /// Does a scrub / snap trim read wait for store loads? (The PG is in the store-wait set.)
    pub(crate) fn scrub_waiting(&self) -> bool {
        self.scrub_wait.held.since().is_some()
    }

    /// The wait ends (its item is done, no longer due, or the PG left the role): release its lease.
    pub(crate) fn scrub_wait_end(&mut self, store: &impl PgStoreOps) {
        let lease = std::mem::take(&mut self.scrub_wait.lease);
        self.scrub_wait = Default::default();
        self.lease_release(store, lease);
    }

    /// End of an event: the item the wait belongs to is gone (scrub aborted, the trim queue drained), so the wait and
    /// its lease end here instead of at the next interval change. An item that is still due keeps waiting (a store wake
    /// runs it).
    pub(crate) fn scrub_settle(&mut self, store: &impl PgStoreOps) {
        if !self.scrub_waiting() {
            return;
        }
        let due = if self.scrub_wait.trim {
            !self.trim.q.is_empty()
        } else {
            self.sp_session_active() || self.scrub.chunk.is_some()
        };
        if !due {
            self.scrub_wait_end(store);
        }
    }
}

impl Pg {
    /// Chunk served so far on this PG instance (tests/diagnostics).
    pub fn scrub_chunks_served(&self) -> u64 {
        self.scrub.served
    }
    /// Is a replica scrub reservation held or pending? (diagnostics)
    pub fn scrub_reserved(&self) -> bool {
        self.scrub.resv != Resv::None
    }
    pub(crate) fn scrub_replica_debug(&self) -> String {
        format!("{:?}", self.scrub.resv)
    }
    pub fn scrub_chunk_active(&self) -> bool {
        self.scrub.chunk.is_some()
    }
    /// A slice is ready to run: `tick` should be called without delay. A pass that waits for store loads is no such
    /// slice (adr 0756 step 9): no tick until the store wake.
    pub(crate) fn scrub_busy(&self) -> bool {
        !self.scrub_waiting()
            && (self.scrub.chunk.as_ref().is_some_and(|c| c.building) || self.sp_busy())
    }

    /// New interval / leaving the replica role: drop reservation and chunk, send nothing.
    pub(crate) fn scrub_reset(&mut self) {
        self.sp_reset();
        if self.scrub.resv != Resv::None {
            self.slot_release(SlotPool::ScrubReplica);
        }
        self.scrub = ScrubReplica {
            served: self.scrub.served,
            ..Default::default()
        };
    }

    fn scrub_reply_reserve(&mut self, ty: i32, epoch: u32, nonce: u32) {
        let to = self.acting_primary;
        if to < 0 {
            return;
        }
        let m = MOSDScrubReserve {
            pgid: self.primary_spg(),
            map_epoch: epoch,
            ty,
            from: self.me,
            nonce,
            wait_for_resources: false,
        };
        self.send_repl(to, m, 0);
    }

    pub(crate) fn on_scrub_reserve(&mut self, from: i32, m: MOSDScrubReserve) {
        if matches!(self.st, St::Primary(_)) {
            return self.sp_on_reserve_reply(from, m);
        }
        if self.st != St::ReplicaActive || from != self.acting_primary {
            self.discard("scrub reserve in wrong role");
            return;
        }
        match m.ty {
            MOSDScrubReserve::REQUEST => {
                if self.scrub.resv != Resv::None {
                    self.error("scrub: unexpected reservation request");
                    self.slot_release(SlotPool::ScrubReplica);
                }
                self.scrub.resv = Resv::Pending {
                    nonce: m.nonce,
                    epoch: m.map_epoch,
                };
                // osd_scrub_disable_reservation_queuing: answer GRANT or REJECT at once instead of queueing a
                // request whose primary asked to wait (spec scrub.md 4.1, 11)
                self.slot_ask(
                    SlotPool::ScrubReplica,
                    SlotOp::Request {
                        immediate: !m.wait_for_resources
                            || self.cfg.scrub.disable_reservation_queuing,
                        prio: 0,
                    },
                );
            }
            MOSDScrubReserve::RELEASE => {
                if self.scrub.resv == Resv::None {
                    self.error("scrub: release without reservation");
                } else {
                    self.slot_release(SlotPool::ScrubReplica);
                    self.scrub.resv = Resv::None;
                }
            }
            _ => self.discard("scrub reserve grant/reject on replica"),
        }
    }

    /// The OSD-wide limiter granted our slot.
    pub(crate) fn scrub_granted(&mut self) {
        if let Resv::Pending { nonce, epoch } = self.scrub.resv {
            self.scrub.resv = Resv::Granted;
            self.scrub_reply_reserve(MOSDScrubReserve::GRANT, epoch, nonce);
        } else {
            // canceled meanwhile: pass the slot on
            self.slot_release(SlotPool::ScrubReplica);
        }
    }

    /// Immediate-mode request found no slot.
    pub(crate) fn scrub_rejected(&mut self) {
        if let Resv::Pending { nonce, epoch } = self.scrub.resv {
            self.scrub.resv = Resv::None;
            self.scrub_reply_reserve(MOSDScrubReserve::REJECT, epoch, nonce);
        }
    }

    pub(crate) fn on_rep_scrub(&mut self, from: i32, m: MOSDRepScrub) {
        if self.st != St::ReplicaActive || from != self.acting_primary {
            self.discard("rep scrub in wrong role");
            return;
        }
        if m.map_epoch < self.info.history.same_interval_since {
            self.discard("rep scrub from old interval");
            return;
        }
        if self.scrub.chunk.is_some() {
            self.error("scrub: new chunk request while handling previous one");
        }
        if matches!(self.scrub.resv, Resv::Pending { .. }) {
            self.error("scrub: chunk request while waiting for reservation");
            self.slot_release(SlotPool::ScrubReplica);
            self.scrub.resv = Resv::None;
        }
        let cursor = m.start.clone();
        self.scrub.chunk = Some(Chunk {
            req: m,
            barrier: None,
            building: false,
            cursor,
            listed: false,
            map: ScrubMap::default(),
            mismatches: Vec::new(),
        });
    }

    /// Advance the chunk machine by at most one slice. Runs at the end of every public entry point
    /// (after the PG's own transactions were flushed). The slice, the listing and the mapper check are form R reads
    /// (adr 0756 step 9): a refusal keeps the chunk where it is and the chunk goes on after the store wake.
    pub(crate) fn scrub_step(&mut self, store: &impl PgStoreOps) {
        self.sp_step(store);
        let role = if self.scrub.chunk.as_ref().is_some_and(|c| c.req.deep) {
            self.ecfp_role(store, false)
        } else {
            None
        };
        let Some(c) = self.scrub.chunk.as_mut() else {
            return;
        };
        if !c.building {
            // all transactions queued so far (repops, pushes, deletes) must be applied
            let barrier = *c
                .barrier
                .get_or_insert_with(|| self.pending.keys().next_back().copied().unwrap_or(0));
            if self.pending.range(..=barrier).next().is_some() {
                return;
            }
            store.reset_scrub(self.spg);
            c.building = true;
            c.map.valid_through = self.info.last_update;
        }
        if !self.scrub.chunk.as_ref().is_some_and(|c| c.listed) {
            let (cursor, end, deep) = {
                let c = self.scrub.chunk.as_ref().expect("chunk");
                (c.cursor.clone(), c.req.end.clone(), c.req.deep)
            };
            let (max_obj, max_bytes) = if deep {
                (SLICE_OBJECTS, self.cfg.scrub.slice_bytes)
            } else {
                (SLICE_OBJECTS, u64::MAX)
            };
            let (spg, ecp) = (
                self.spg,
                self.pool
                    .ec
                    .as_ref()
                    .filter(|e| e.supported)
                    .map(|e| (crate::ecopt::scrub_mode(e), e.chunk_size)),
            );
            store.scrub_role(spg, false);
            store.scrub_ec_fp(spg, role);
            let what = format!("chunk at {}", crate::scrubcmp::hobj_str(&cursor));
            let part = self.scrub_read(store, &what, || match ecp {
                Some((mode, chunk)) => store
                    .build_scrub_map_ec(spg, &cursor, &end, deep, max_obj, max_bytes, mode, chunk),
                None => store.build_scrub_map(spg, &cursor, &end, deep, max_obj, max_bytes),
            });
            // a refusal (`Later`): the same slice runs again after the store wake, nothing of it is kept
            let Ok(part) = part else {
                return;
            };
            for n in &part.notes {
                self.notes.push(format!("ERROR {} {n}", self.spg));
            }
            if let Some(error) = part.error {
                self.notes.push(format!("pg {}: {error}", self.spg));
                let c = self.scrub.chunk.take().expect("chunk");
                let reply = MOSDRepScrubMap {
                    pgid: self.primary_spg(),
                    map_epoch: c.req.min_epoch,
                    from: self.me,
                    preempted: true,
                    map: Default::default(),
                };
                self.send_repl(self.acting_primary, reply, 0);
                return;
            }
            let (kt, bt) = (
                self.cfg.scrub.large_omap_keys,
                self.cfg.scrub.large_omap_bytes,
            );
            let c = self.scrub.chunk.as_mut().expect("chunk");
            c.mismatches.extend(part.dedup_mismatches);
            c.map
                .objects
                .extend(part.objects.into_iter().map(|(h, mut o)| {
                    o.apply_large_omap(kt, bt);
                    (h, o)
                }));
            match part.next {
                Some(n) => {
                    c.cursor = n;
                    return;
                }
                None => c.listed = true,
            }
        }
        let (s, e, deep) = {
            let c = self.scrub.chunk.as_ref().expect("chunk");
            (c.req.start.clone(), c.req.end.clone(), c.req.deep)
        };
        // the mapper check of the finished chunk reads the store too: refused, the chunk stay sends nothing
        if self.snapmap_scrub(store, &s, &e, deep).is_err() {
            return;
        }
        let c = self.scrub.chunk.take().expect("chunk");
        self.scrub.served += 1;
        let to = self.acting_primary;
        if to < 0 {
            return;
        }
        // the data shards' source fingerprints go right before the map, on the same session (doc/spec/dedup-collection.md 12.3)
        if let Some(fp) = self.ecfp_message(store, &c.req) {
            self.send_repl(to, fp, 0);
        }
        if c.req.deep && self.dedup_mismatch_enabled() && !c.mismatches.is_empty() {
            self.send_repl(
                to,
                replwire::MOSDDedupMismatch {
                    map_epoch: c.req.map_epoch,
                    pgid: self.primary_spg(),
                    from: self.me,
                    start: c.req.start.clone(),
                    end: c.req.end.clone(),
                    objects: c.mismatches,
                },
                0,
            );
        }
        let reply = MOSDRepScrubMap {
            pgid: self.primary_spg(),
            map_epoch: c.req.min_epoch,
            from: self.me,
            preempted: false,
            map: c.map,
        };
        self.send_repl(to, reply, 0);
    }
}

// ---- in-memory builder --------------------------------------------------------------------------

impl MemStore {
    /// The source fingerprint of head object `h` (doc/spec/dedup-collection.md 12.3) from its shard bytes `data`.
    fn ec_fp_collect(
        &self,
        spg: SpgT,
        h: &Hobject,
        attrs: &BTreeMap<Vec<u8>, Vec<u8>>,
        data: &[u8],
    ) {
        let mut fps = self.ec_fp.borrow_mut();
        let Some(f) = fps.get_mut(&spg) else { return };
        let Some(role) = f.role else { return };
        if self.ec_fp_off || h.snap != denc::types::SnapId::NOSNAP {
            return;
        }
        let Some(b) = crate::ecfp::begin(&role, attrs, |s| self.dedup_ec_eligible(s, false)) else {
            return;
        };
        f.captured.insert(h.clone());
        if let Some(mut hs) = b.hasher {
            hs.update(data);
            #[cfg_attr(not(feature = "test-knobs"), expect(unused_mut))]
            let mut e = hs.finish(h.clone());
            #[cfg(feature = "test-knobs")]
            if self.ec_fp_skew.get() {
                e.version.version += 1;
            }
            f.entries.insert(h.clone(), e);
            self.ec_stat(|s| s.ec_hashed += 1);
        }
    }

    /// EC shard variant of [`MemStore::scrub_part`] (ec.md 7.7): shard file size, all xattrs, shard digest rules.
    #[expect(clippy::too_many_arguments)]
    pub fn scrub_part_ec(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
        deep: bool,
        max_objects: usize,
        max_bytes: u64,
        mode: replwire::ecscrub::EcScrubMode,
        chunk: u32,
    ) -> ScrubPart {
        let mut part = ScrubPart::default();
        let Some(pg) = self.pgs.get(&spg) else {
            return part;
        };
        let mut spent = 0u64;
        for (h, o) in pg.objects.range(start.clone()..) {
            if h.is_temp() {
                continue;
            }
            if !end.max && h >= end {
                break;
            }
            if part.objects.len() >= max_objects || (spent >= max_bytes && !part.objects.is_empty())
            {
                part.next = Some(h.clone());
                return part;
            }
            let mut so = ScrubObject {
                size: o.data.len() as u64,
                attrs: o.xattrs.clone(),
                ..Default::default()
            };
            if deep {
                // a link's data is not read (adr 0777-ec-dedup-source-linking 7, like storeadapt scrub.rs)
                let linked = o.xattrs.contains_key(MEM_LINK_ATTR);
                let crc = if linked {
                    DIGEST_SEED
                } else {
                    spent += so.size;
                    self.ec_fp_collect(spg, h, &o.xattrs, &o.data);
                    data_digest_update(DIGEST_SEED, &o.data)
                };
                replwire::ecscrub::ec_deep_finish(
                    &mut so,
                    spg.shard.0.max(0) as usize,
                    mode,
                    chunk,
                    crc,
                    o.data.len() as u64,
                );
                if mode == replwire::ecscrub::EcScrubMode::Optimized
                    && !so.read_error
                    && !so.ec_hash_mismatch
                    && !so.ec_size_mismatch
                {
                    let mut d = OmapDigest::default();
                    d.header(&o.omap_header);
                    for (k, v) in &o.omap {
                        d.entry(k, v);
                    }
                    spent += d.key_bytes + d.bytes;
                    so.set_omap_stats(&d);
                }
            }
            part.objects.insert(h.clone(), so);
        }
        part
    }

    /// Slice of a scrub map over the in-memory PG (reference for the NVMe adapter).
    pub fn scrub_part(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
        deep: bool,
        max_objects: usize,
        max_bytes: u64,
    ) -> ScrubPart {
        let mut part = ScrubPart::default();
        let Some(pg) = self.pgs.get(&spg) else {
            return part;
        };
        let mut spent = 0u64;
        for (h, o) in pg.objects.range(start.clone()..) {
            if h.is_temp() {
                continue;
            }
            if !end.max && h >= end {
                break;
            }
            if part.objects.len() >= max_objects || (spent >= max_bytes && !part.objects.is_empty())
            {
                part.next = Some(h.clone());
                return part;
            }
            let mut so = ScrubObject {
                size: o.data.len() as u64,
                ..Default::default()
            };
            for (k, v) in &o.xattrs {
                if attr_visible(k) {
                    so.attrs.insert(k.clone(), v.clone());
                }
            }
            if deep {
                // a dedup link has no data here (its data is the master's): no data digest
                if !o.xattrs.contains_key(MEM_LINK_ATTR) {
                    spent += so.size;
                    so.digest = data_digest_update(DIGEST_SEED, &o.data);
                    so.digest_present = true;
                }
                let mut d = OmapDigest::default();
                d.header(&o.omap_header);
                for (k, v) in &o.omap {
                    d.entry(k, v);
                }
                so.set_omap(&d);
            }
            part.objects.insert(h.clone(), so);
        }
        part
    }
}

#[cfg(test)]
mod mismatch_tests {
    use super::*;
    use crate::{Action, Body, Config, MemStore};
    use denc::types::{PgT, ShardId, SnapId};
    use replwire::ReplMsg;
    use std::sync::Arc;

    #[test]
    fn replica_sends_nonempty_private_evidence_immediately_before_map_only_with_all_features() {
        // All feature-capable, classic primary, classic sibling, empty evidence, shallow scrub.
        for case in 0..5 {
            let spg = SpgT {
                pgid: PgT::new(1, 0),
                shard: ShardId::NO_SHARD,
            };
            let mut map = crate::synth::SynthMap::new(5).with_pool(1, 3, 2, 1);
            for osd in 0..3 {
                map = map.with_osd(osd, 1);
                map.features.insert(
                    osd,
                    if (case == 1 && osd == 0) || (case == 2 && osd == 2) {
                        0
                    } else {
                        messages::FEATUREMASK_OSD_DEDUP_LINK
                    },
                );
            }
            map.up_override.insert(spg.pgid, vec![0, 1, 2]);
            let mut pg = Pg::blank(
                Arc::new(Config::new(1)),
                spg,
                map.into_handle(),
                pgwire::PgInfo::new(spg),
            );
            pg.acting = vec![0, 1, 2];
            pg.acting_primary = 0;
            let h = Hobject::new(b"master", SnapId::NOSNAP, 0, 1, b"");
            pg.scrub.chunk = Some(Chunk {
                req: MOSDRepScrub {
                    pgid: spg,
                    map_epoch: 5,
                    min_epoch: 5,
                    start: Hobject::MIN(),
                    end: Hobject::MAX(),
                    deep: case != 4,
                    ..Default::default()
                },
                barrier: Some(0),
                building: true,
                cursor: Hobject::MIN(),
                listed: false,
                map: ScrubMap::default(),
                mismatches: if case == 3 { vec![] } else { vec![h.clone()] },
            });
            pg.scrub_step(&MemStore::new());
            let sent: Vec<_> = pg
                .out
                .iter()
                .filter_map(|a| match a {
                    Action::Send(s) => Some(s),
                    _ => None,
                })
                .collect();
            assert!(matches!(
                sent.last().unwrap().body,
                Body::Repl(ReplMsg::RepScrubMap(_))
            ));
            assert_eq!(sent.len(), if case == 0 { 2 } else { 1 });
            if case == 0 {
                let Body::Repl(ReplMsg::DedupMismatch(m)) = &sent[0].body else {
                    panic!("evidence must precede map")
                };
                assert_eq!((sent[0].to, sent[1].to), (0, 0));
                assert_eq!((m.map_epoch, m.pgid, m.from), (5, spg, pg.me));
                assert_eq!(m.objects, [h]);
                assert_eq!((&m.start, &m.end), (&Hobject::MIN(), &Hobject::MAX()));
            }
        }
    }
}
