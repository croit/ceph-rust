// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup info collection (adr 0593-dedup-deep-scrub-reformat, doc/spec/dedup-collection.md): the `collect_csum` engine
//! digests eligible objects or reuses their current digest while the PG primary deep-scrubs them. The digest runs in
//! the object's scrub session (its reads come in order, from offset 0, one object at a time), so it is never built
//! from two data states. The record (`store::obj::dedup`) is written only if the object's data state at the end
//! equals the one taken before its first byte was read. Records are hints written without waiting: a busy shard
//! drops one, the next deep scrub makes it again. Listing, stats and clear serve the admin commands and the OSD listing
//! request per core; the OSD merges the cores ([`peering::store::merge_dedup_parts`]).

use crate::{StoreAdapter, key_after};
use denc::types::{CollT, Ghobject, Hobject, ShardId, SnapId, SpgT};
use peering::ecfp::{self, EcFpRole, StreamHasher};
use peering::store::{
    DedupEntry, DedupListPart, DedupListReq, DedupStats, PendRec, PgStoreOps, StoreReadError,
    UnrefRec, UnrefScanErr,
};
use replwire::EcFpEntry;
use sha2::Digest;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use store::dev::{BlockDev, Clock};
use store::obj::dedup::{self, DigestAlg, RecordValue};
use store::obj::{DataVersion, OTxn, ObjError, Store, TOp};

/// Default of `flashstore_dedup_min_object_size`: one allocation unit; smaller data (inline in the tree up to 2 KiB) saves
/// nothing worth a record and a linked read's extra hop.
pub const DEDUP_MIN_OBJECT_DEFAULT: u64 = 4096;

/// Incremental SHA-256 of one object, and whether every byte so far was zero (tracked only while all-zero objects are
/// kept out of collection, `flashstore_dedup_zero_objects` false), with `oi.version` captured at read-session start.
#[derive(Clone, Debug)]
pub(crate) struct Hasher {
    h: sha2::Sha256,
    zero: bool,
    version: denc::types::Eversion,
}

/// `b` has no non-zero byte. Ends at the first non-zero 64-byte block, so ordinary data costs one block.
fn all_zero(b: &[u8]) -> bool {
    let (blocks, rest) = b.as_chunks::<64>();
    blocks
        .iter()
        .all(|w| w.iter().fold(0u8, |a, &x| a | x) == 0)
        && rest.iter().all(|&x| x == 0)
}

impl Hasher {
    /// `track_zero`: find out whether the object is all zero.
    pub(crate) fn new(track_zero: bool, version: denc::types::Eversion) -> Hasher {
        Hasher {
            h: sha2::Sha256::new(),
            zero: track_zero,
            version,
        }
    }
    pub(crate) fn update(&mut self, b: &[u8]) {
        if self.zero && !all_zero(b) {
            self.zero = false;
        }
        self.h.update(b);
    }
    pub(crate) fn finish(self) -> Vec<u8> {
        self.h.finalize().to_vec()
    }
    /// Every byte so far was zero (tracked only when all-zero objects are kept out of collection).
    pub(crate) fn is_zero(&self) -> bool {
        self.zero
    }
}

/// Dedup digest for the current deep-scrub read.
#[derive(Debug)]
pub(crate) enum CollectDigest {
    Hash(Hasher),
    Current {
        digest: Vec<u8>,
        ev: (u32, u64),
        zero: bool,
    },
}

impl CollectDigest {
    pub(crate) fn update(&mut self, b: &[u8]) {
        match self {
            Self::Hash(h) => h.update(b),
            Self::Current { zero, .. } => *zero = *zero && all_zero(b),
        }
    }

    fn is_zero(&self) -> bool {
        match self {
            Self::Hash(h) => h.is_zero(),
            Self::Current { zero, .. } => *zero,
        }
    }
}

/// Collection counters.
#[derive(Debug, Default)]
pub struct DedupCounters {
    /// Records written.
    pub recorded: Cell<u64>,
    /// Digests not recorded: the object changed during its read, its object info did not decode, or the shard was busy.
    pub dropped: Cell<u64>,
    /// Records deleted by listings (older than the prune age).
    pub pruned: Cell<u64>,
    /// All-zero objects not recorded (`flashstore_dedup_zero_objects` false).
    pub zero_skipped: Cell<u64>,
    /// Eligible objects below `flashstore_dedup_min_object_size`: no hash or record.
    pub small_skipped: Cell<u64>,
    /// Eligible objects above the fixed linkable cap: no hash or record.
    pub large_skipped: Cell<u64>,
    /// Eligible objects whose record was refreshed using its current digest.
    pub current_skipped: Cell<u64>,
    /// EC source fingerprints (doc/spec/dedup-collection.md 12.8): shard objects hashed, records staged, the PG's own
    /// events (objects without every data shard's fingerprint, a shard with another version or length, dropped messages).
    pub ec_hashed: Cell<u64>,
    pub ec_recorded: Cell<u64>,
    pub ec_incomplete: Cell<u64>,
    pub ec_version_mismatch: Cell<u64>,
    pub ecfp_dropped: Cell<u64>,
}

/// EC source fingerprint state of one PG (doc/spec/dedup-collection.md 12.3): its role for the next slices and, by object, what
/// the chunk's deep reads collected: the data shard's fingerprint and (acting primary) the data state captured before the
/// object's first byte was read.
#[derive(Debug, Default)]
pub(crate) struct EcFpPg {
    role: Option<EcFpRole>,
    entries: std::collections::BTreeMap<Hobject, (Option<EcFpEntry>, Option<DataVersion>)>,
}

/// The fingerprint of one object's deep read in progress.
#[derive(Debug)]
pub(crate) struct EcFpRead {
    pub(crate) hasher: Option<StreamHasher>,
    before: Option<DataVersion>,
}

pub(crate) fn inc(c: &Cell<u64>, n: u64) {
    c.set(c.get() + n);
}

pub(crate) fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

impl<D: BlockDev, C: Clock> StoreAdapter<D, C> {
    pub fn dedup_counters(&self) -> &DedupCounters {
        &self.dd_stats
    }

    /// All-zero objects are recorded too (`flashstore_dedup_zero_objects`).
    pub fn dedup_zero_objects(&self) -> bool {
        self.dd_zero.get()
    }

    pub(crate) fn set_scrub_primary(&self, spg: denc::types::SpgT, primary: bool) {
        let mut s = self.scrub_primary.borrow_mut();
        if primary {
            s.insert(spg);
        } else {
            s.remove(&spg);
        }
    }

    /// A current digest or hasher for the deep read of `g` that is starting, or `None` when this read does not collect:
    /// the pool has no `collect_csum`, this is not the primary's own map, an EC shard, a snapshot clone (never linked),
    /// an empty object, one below the minimum size or above the linkable cap, no data state (`before`), or undecodable
    /// object info (`_`).
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn collect_begin(
        &self,
        st: &mut Store<D, C>,
        c: &CollT,
        g: &Ghobject,
        size: u64,
        ec: bool,
        before: Option<&DataVersion>,
        attrs: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> Option<CollectDigest> {
        let CollT::Pg(spg) = c else { return None };
        let before = before?;
        if !(self.reformat_engines(spg.pgid.pool).collect_csum
            && self.scrub_primary.borrow().contains(spg)
            && !ec
            && spg.shard == ShardId::NO_SHARD
            && g.hobj.snap == SnapId::NOSNAP
            && size > 0)
        {
            return None;
        }
        if size < self.dd_min.get() {
            inc(&self.dd_stats.small_skipped, 1);
            return None;
        }
        if size > opwire::dedup_link::DEDUP_MAX_OBJECT {
            inc(&self.dd_stats.large_skipped, 1);
            return None;
        }
        let oi = attrs
            .get(b"_".as_slice())
            .and_then(|b| denc::from_slice::<replwire::ObjectInfo>(b).ok());
        let Some(oi) = oi else {
            inc(&self.dd_stats.dropped, 1);
            return None;
        };
        let track_zero = !self.dd_zero.get();
        if let Ok(Some((key, value))) = st.dedup_get_by_object(c, g.hobj.pool, before.id)
            && let Some(key) = dedup::parse_key(&key)
            && key.pool == g.hobj.pool
            && key.id == before.id
            && key.hash_key == g.hobj.hash.reverse_bits()
            && key.alg == DigestAlg::CURRENT
            && let Some(record) = RecordValue::decode(&value)
            && record.oid == *g
            && record.dv_gen == before.dv_gen
            && record.dv == before.dv
            && record.ev == (oi.version.epoch, oi.version.version)
        {
            return Some(CollectDigest::Current {
                digest: key.digest.to_vec(),
                ev: record.ev,
                zero: track_zero,
            });
        }
        Some(CollectDigest::Hash(Hasher::new(track_zero, oi.version)))
    }

    /// The fingerprint of EC head object `h` whose deep read of this shard is starting, or `None` when this PG has no role
    /// (not a data shard, not collecting), the pool has no `collect_csum`, the object is a clone, its `_` does not decode
    /// or it is not eligible. The acting primary also needs the data state `before` for its record (none: not tracking,
    /// nothing is recorded).
    pub(crate) fn ecfp_begin(
        &self,
        spg: SpgT,
        h: &Hobject,
        attrs: &BTreeMap<Vec<u8>, Vec<u8>>,
        before: Option<DataVersion>,
    ) -> Option<EcFpRead> {
        let role = self.ecfp.borrow().get(&spg)?.role?;
        if !self.reformat_engines(spg.pgid.pool).collect_csum || h.snap != SnapId::NOSNAP {
            return None;
        }
        let primary = self.scrub_primary.borrow().contains(&spg);
        if primary && before.is_none() {
            return None;
        }
        let b = ecfp::begin(&role, attrs, |s| self.ec_eligible(s, false))?;
        Some(EcFpRead {
            hasher: b.hasher,
            before: before.filter(|_| primary),
        })
    }

    /// The deep read of EC shard object `h` is complete: keep its fingerprint for the chunk.
    pub(crate) fn ecfp_finish(&self, spg: SpgT, h: &Hobject, f: EcFpRead) {
        let entry = f.hasher.map(|hs| {
            inc(&self.dd_stats.ec_hashed, 1);
            hs.finish(h.clone())
        });
        self.ecfp
            .borrow_mut()
            .entry(spg)
            .or_default()
            .entries
            .insert(h.clone(), (entry, f.before));
    }

    /// [`peering::store::PgStoreOps::dedup_ec_eligible`].
    pub(crate) fn ec_eligible(&self, size: u64, count: bool) -> bool {
        let (small, large) = (
            size < self.dd_min.get(),
            size > opwire::dedup_link::DEDUP_MAX_OBJECT,
        );
        if count {
            inc(&self.dd_stats.small_skipped, u64::from(small && size > 0));
            inc(&self.dd_stats.large_skipped, u64::from(large));
        }
        size > 0 && !small && !large
    }

    /// [`peering::store::PgStoreOps::scrub_ec_fp`].
    pub(crate) fn ecfp_set_role(&self, spg: SpgT, role: Option<EcFpRole>) {
        let mut m = self.ecfp.borrow_mut();
        match (m.get_mut(&spg), role) {
            (Some(s), _) => s.role = role,
            (None, Some(_)) => m.entry(spg).or_default().role = role,
            (None, None) => {}
        }
        if role.is_none() && m.get(&spg).is_some_and(|s| s.entries.is_empty()) {
            m.remove(&spg);
        }
    }

    /// A chunk starts: forget what the last one collected.
    pub(crate) fn ecfp_reset(&self, spg: SpgT) {
        if let Some(s) = self.ecfp.borrow_mut().get_mut(&spg) {
            s.entries.clear();
        }
    }

    /// [`peering::store::PgStoreOps::scrub_ec_fp_take`]: the shard fingerprints leave, the primary's data states stay.
    pub(crate) fn ecfp_take(&self, spg: SpgT) -> Vec<EcFpEntry> {
        let mut m = self.ecfp.borrow_mut();
        let Some(s) = m.get_mut(&spg) else {
            return Vec::new();
        };
        let out = s.entries.values_mut().filter_map(|e| e.0.take()).collect();
        s.entries.retain(|_, e| e.1.is_some());
        out
    }

    /// [`peering::store::PgStoreOps::dedup_record_ec`].
    pub(crate) fn ecfp_record(
        &self,
        spg: SpgT,
        oid: &Hobject,
        f: &[u8; 32],
        all_zero: bool,
        version: denc::types::Eversion,
    ) {
        if all_zero && !self.dd_zero.get() {
            inc(&self.dd_stats.zero_skipped, 1);
            return;
        }
        let before = self
            .ecfp
            .borrow_mut()
            .get_mut(&spg)
            .and_then(|s| s.entries.remove(oid))
            .and_then(|e| e.1);
        let Some(before) = before else {
            inc(&self.dd_stats.dropped, 1);
            return;
        };
        let mut t = OTxn::internal();
        t.push(TOp::DedupRecord {
            cid: crate::pg_coll(spg),
            oid: crate::gh(spg, oid),
            alg: DigestAlg::EcSha256,
            digest: f.to_vec(),
            ts_ns: now_ns(),
            ev: (version.epoch, version.version),
            expect: before,
        });
        let tok = self.take_tok();
        match self.st.borrow_mut().try_local(&t, tok) {
            Ok(true) => inc(&self.dd_stats.ec_recorded, 1),
            _ => inc(&self.dd_stats.dropped, 1),
        }
    }

    /// The deep read of `g` is complete: record its digest if the object is still in the state `before`.
    pub(crate) fn collect_finish(
        &self,
        st: &mut Store<D, C>,
        c: &CollT,
        g: &Ghobject,
        digest: CollectDigest,
        before: DataVersion,
    ) {
        let CollT::Pg(_) = c else { return };
        if st.data_version(c, g).ok().flatten() != Some(before) {
            inc(&self.dd_stats.dropped, 1);
            return;
        }
        if digest.is_zero() {
            inc(&self.dd_stats.zero_skipped, 1);
            return;
        }
        let (digest, ev, reused) = match digest {
            CollectDigest::Hash(hasher) => {
                let ev = (hasher.version.epoch, hasher.version.version);
                (hasher.finish(), ev, false)
            }
            CollectDigest::Current { digest, ev, .. } => (digest, ev, true),
        };
        let mut t = OTxn::internal();
        t.push(TOp::DedupRecord {
            cid: *c,
            oid: g.clone(),
            alg: DigestAlg::CURRENT,
            ev,
            digest,
            ts_ns: now_ns(),
            expect: before,
        });
        let tok = self.take_tok();
        match st.try_local(&t, tok) {
            Ok(true) => {
                inc(&self.dd_stats.recorded, 1);
                inc(&self.dd_stats.current_skipped, u64::from(reused));
            }
            _ => inc(&self.dd_stats.dropped, 1),
        }
    }

    /// This core's part of a listing (dedup-collection.md 6, merged by the OSD): records of every digest algorithm in the
    /// digest shard after `r.after`, in key order, restricted to `r.primary_pgs`; old records are pruned on the way.
    pub fn dedup_list_local(&self, r: &DedupListReq) -> Result<DedupListPart, String> {
        let mut st = self.st.borrow_mut();
        let (lo, hi) = dedup::shard_range(r.pool, r.shard, r.shard_bits);
        let mut start = lo;
        if !r.after.is_empty() {
            // strictly after the cursor
            start = start.max(key_after([&[dedup::T_DEDUP][..], &r.after].concat()));
        }
        let t0 = Instant::now();
        // nothing examined: the cursor stays where the request started (never back to the range start)
        let mut out = DedupListPart {
            examined: r.after.clone(),
            ..Default::default()
        };
        // Selected keys per store shard; timestamps are values, so pruning is point-wise.
        let mut prune: std::collections::BTreeMap<u32, Vec<Vec<u8>>> = Default::default();
        let mut examined = 0;
        'scan: loop {
            // never waits on the core for a tree page: a miss ends this part early (the load is submitted)
            let take = if r.max_examined == 0 {
                256
            } else {
                256.min(r.max_examined - examined)
            };
            let batch = match st.dedup_scan(&start, &hi, take, true) {
                Ok(b) => b,
                Err(ObjError::WouldBlock) => break,
                Err(e) => return Err(e.to_string()),
            };
            if batch.is_empty() {
                out.completed = true;
                break;
            }
            for (k, v, shard) in &batch {
                let Some(p) = dedup::parse_key(k) else {
                    return Err("bad dedup record key".into());
                };
                // a version 1 value (before the eversion field) is refused: deleted as the listing passes
                if RecordValue::is_legacy(v) {
                    prune.entry(*shard).or_default().push(k.clone());
                } else {
                    let v = RecordValue::decode(v).ok_or("bad dedup record value")?;
                    if v.ts_ns < r.retrieve_after_ns && v.ts_ns < r.remove_before_ns {
                        prune.entry(*shard).or_default().push(k.clone());
                    } else if v.ts_ns >= r.retrieve_after_ns
                        && r.primary_pgs
                            .get(pgwire::pgmath::object_pg(
                                p.hash_key.reverse_bits(),
                                r.primary_pgs.len() as u32,
                            ) as usize)
                            .copied()
                            .unwrap_or(false)
                    {
                        out.entries.push(DedupEntry {
                            key: k[1..].to_vec(),
                            digest: p.digest.to_vec(),
                            digest_alg: p.alg as u8,
                            ts_ns: v.ts_ns,
                            hash_key: p.hash_key,
                            onode_id: p.id,
                            incarnation: v.incarnation,
                        });
                    }
                }
                out.examined = k[1..].to_vec();
                examined += 1;
                if out.entries.len() >= r.max
                    || r.max_examined > 0 && examined >= r.max_examined
                    || r.max_duration_s > 0.0 && t0.elapsed().as_secs_f64() > r.max_duration_s
                {
                    break 'scan;
                }
            }
            start = key_after(batch.last().unwrap().0.clone());
        }
        // the range may have ended exactly at the record that filled the reply
        if !out.completed {
            let a = key_after([&[dedup::T_DEDUP][..], &out.examined].concat());
            out.completed = match st.dedup_scan(&a, &hi, 1, true) {
                Ok(rest) => rest.is_empty(),
                Err(ObjError::WouldBlock) => false,
                Err(e) => return Err(e.to_string()),
            };
        }
        for (shard, dels) in prune {
            let n = dels.len() as u64;
            let mut t = OTxn::internal();
            t.push(TOp::DedupKv {
                shard,
                puts: Vec::new(),
                dels,
                del_range: None,
            });
            let tok = self.take_tok();
            if st.try_local(&t, tok).unwrap_or(false) {
                inc(&self.dd_stats.pruned, n);
            }
        }
        Ok(out)
    }

    /// One step of this core's `bluestore dedup stats` scan (adr 0756 step 10, form R): up to [`STATS_BATCH`] keys from
    /// the scan's cursor, read in the store's non-blocking mode. The scan walks `pool`'s records (bytes and entries),
    /// then its pointer records (bytes only), then the OSD-wide UNREF queue (count only, doc/spec/dedup-linking.md 8). A cold index page is
    /// [`StoreReadError::Later`]: the scan opened one residency lease per dedup shard at its first refusal, so its re-run
    /// reads further; the leases end with the batch that consumed their pages (a long scan pins only its batch in
    /// flight). `Ok(true)` = the range is done.
    pub fn dedup_stats_step_local(
        &self,
        pool: i64,
        s: &mut DedupStats,
    ) -> Result<bool, StoreReadError> {
        let (lo, hi) = match s.phase {
            0 => dedup::shard_range(pool, 0, 0),
            1 => dedup::pointer_range(pool),
            _ => dedup::unref_range(),
        };
        let from = s.from.clone().unwrap_or(lo);
        let r = PgStoreOps::reads_later(self, 0, || {
            let mut st = self.st.borrow_mut();
            st.lease_use_all(&s.leases);
            let r = st.dedup_scan(&from, &hi, STATS_BATCH, true);
            st.lease_use(0);
            r
        });
        match r {
            Ok(b) => {
                // the batch consumed its read set: its pages may be evicted again, the next batch opens its own leases
                self.dedup_stats_release_local(s);
                let bytes = b
                    .iter()
                    .map(|(k, v, _)| (k.len() + v.len()) as u64)
                    .sum::<u64>();
                match s.phase {
                    0 => {
                        s.bytes += bytes;
                        s.entries += b.len() as u64;
                    }
                    1 => s.bytes += bytes,
                    _ => s.unref += b.len() as u64,
                }
                let end = b.len() < STATS_BATCH;
                s.from = b
                    .last()
                    .filter(|_| !end)
                    .map(|last| key_after(last.0.clone()));
                if !end {
                    return Ok(false);
                }
                if s.phase < 2 {
                    // the next range starts with the next step
                    s.phase += 1;
                    return Ok(false);
                }
                Ok(true)
            }
            Err(ObjError::WouldBlock) => {
                if s.leases.is_empty() {
                    let mut st = self.st.borrow_mut();
                    s.leases = st
                        .dedup_shards()
                        .into_iter()
                        .filter_map(|shard| st.lease_open_shard(shard).ok())
                        .collect();
                }
                Err(StoreReadError::Later)
            }
            Err(_) => Err(StoreReadError::Io),
        }
    }

    /// The dedup record `key` of PG `spg` (its store shard) for dedup linking (doc/spec/dedup-linking.md 6). Honors the
    /// store's non-blocking read mode like the object reads.
    pub fn dedup_record(&self, spg: SpgT, key: &[u8]) -> Result<Option<Vec<u8>>, ObjError> {
        self.st.borrow_mut().dedup_get(&crate::pg_coll(spg), key)
    }

    /// Delete incarnation `incarnation` of record `key` and its matching pointer (staged, durable later); `false` = the shard has parked txns or the
    /// shard is not ours (nothing staged; the caller retries after a store wake). A record that does not exist is
    /// deleted as well (a no-op).
    pub fn dedup_record_del_local(&self, spg: SpgT, key: &[u8], incarnation: u64) -> bool {
        let shard = self.st.borrow().shard_of(&crate::pg_coll(spg)) as u32;
        let mut t = OTxn::internal();
        t.push(TOp::DedupRecordDel {
            shard,
            key: key.to_vec(),
            incarnation,
        });
        let tok = self.take_tok();
        if self.st.borrow_mut().try_local(&t, tok).unwrap_or(false) {
            self.dd_fences.borrow_mut().insert(tok, (spg, key.to_vec()));
            true
        } else {
            false
        }
    }

    /// Delete dedup key `key` (a record, an UNREF queue or pending index record) of device shard `shard` now (staged,
    /// durable later); `false` = the shard has parked txns or is not ours (nothing staged).
    pub fn dedup_kv_del_local(&self, shard: u32, key: &[u8]) -> bool {
        let mut t = OTxn::internal();
        t.push(TOp::DedupKv {
            shard,
            puts: Vec::new(),
            dels: vec![key.to_vec()],
            del_range: None,
        });
        let tok = self.take_tok();
        self.st.borrow_mut().try_local(&t, tok).unwrap_or(false)
    }

    /// Up to `max` decoded keys of this core's store in `[lo, hi)` after key `after` (`None`: from `lo`), never waiting
    /// for a tree page; `dec` skips keys that do not decode (fsck reports them). Fewer than `max` = the range ends there.
    fn scan_after<T>(
        &self,
        (lo, hi): (Vec<u8>, Vec<u8>),
        after: Option<&[u8]>,
        max: usize,
        mut dec: impl FnMut(Vec<u8>, &[u8], u32) -> Option<T>,
    ) -> Result<Vec<T>, UnrefScanErr> {
        let mut st = self.st.borrow_mut();
        let mut start = after.map_or(lo, |k| [k, &[0]].concat());
        let mut out = Vec::new();
        while out.len() < max {
            let want = max - out.len();
            let batch = match st.dedup_scan(&start, &hi, want, true) {
                Ok(b) => b,
                Err(ObjError::WouldBlock) => return Err(UnrefScanErr::Busy),
                Err(e) => return Err(UnrefScanErr::Failed(e.to_string())),
            };
            let end = batch.len() < want;
            if let Some((k, _, _)) = batch.last() {
                start = [&k[..], &[0]].concat();
            }
            out.extend(
                batch
                    .into_iter()
                    .filter_map(|(key, v, shard)| dec(key, &v, shard)),
            );
            if end {
                break;
            }
        }
        Ok(out)
    }

    /// Up to `max` UNREF queue records of this core's store after key `after` (doc/spec/dedup-linking.md 8), never
    /// waiting for a tree page. Records that do not decode are skipped (fsck reports them; the master keeps the key: a
    /// leak, never a wrong release).
    pub fn unref_scan_local(
        &self,
        after: Option<&[u8]>,
        max: usize,
    ) -> Result<Vec<UnrefRec>, UnrefScanErr> {
        self.scan_after(dedup::unref_range(), after, max, |key, v, shard| {
            let (tier_pool, alg, digest, incarnation, link_id) = dedup::parse_unref_key(&key)?;
            let v = dedup::UnrefValue::decode(v)?;
            if v.alg != alg || v.digest != digest {
                return None;
            }
            Some(UnrefRec {
                master: v.master_name()?,
                alg,
                digest: v.digest,
                oid: v.oid.hobj,
                key,
                shard,
                tier_pool,
                incarnation,
                link_id,
            })
        })
    }

    /// Up to `max` pending index records of this core's store after key `after` (doc/spec/dedup-linking.md 7), never
    /// waiting for a tree page. Records that do not decode are skipped (fsck reports them).
    pub fn pend_scan_local(
        &self,
        after: Option<&[u8]>,
        max: usize,
    ) -> Result<Vec<PendRec>, UnrefScanErr> {
        self.scan_after(dedup::pend_range(), after, max, |key, _, shard| {
            let g = dedup::parse_pend_key(&key)?;
            Some(PendRec {
                key,
                shard,
                oid: g.hobj,
                pg_shard: g.shard,
            })
        })
    }

    /// [`PgStoreOps::pend_del`]: the store-local conditional delete (`TOp::PendDel`) in `spg`'s collection, then whether
    /// the record is still there (a non-blocking lookup of its key).
    ///
    /// The record of a master sits in the store shard of the collection that held the master when its attr was set. A
    /// PG that crossed shards since (cross-shard split, placement change: the destination stages its own record, the
    /// source's copy goes with a plain removal that leaves the record) can leave a stale record of the same key on its
    /// old shard. `PendDel` only reaches the shard of `spg`'s collection, so those stale records are deleted here,
    /// per shard, after checking its collections for a live pending master. A resolver completion can name the old
    /// parent PG after a split, so a different shard alone does not make a record stale. A live home record answers
    /// `Some(false)` even if stale cleanup is cold: the resolver can issue RESOLVE, then retry cleanup on completion.
    pub fn pend_del_local(&self, spg: SpgT, oid: &Hobject) -> Option<bool> {
        let g = crate::gh(spg, oid);
        let c = crate::pg_coll(spg);
        let mut t = OTxn::internal();
        t.push(TOp::PendDel {
            cid: c,
            oid: g.clone(),
        });
        let tok = self.take_tok();
        let home = {
            let mut st = self.st.borrow_mut();
            if !st.try_local(&t, tok).unwrap_or(false) {
                return None;
            }
            st.shard_of(&c) as u32
        };
        let k = dedup::pend_key(&g);
        let end = [&k[..], &[0]].concat();
        // one entry per shard that holds the key
        let n = self.st.borrow().dedup_shards().len().max(1);
        let found = self.st.borrow_mut().dedup_scan(&k, &end, n, true).ok()?;
        let home_live = found.iter().any(|(_, _, shard)| *shard == home);
        let mut kept = home_live;
        for (key, _, shard) in found {
            if shard == home {
                kept = true;
            } else {
                let live = {
                    let mut st = self.st.borrow_mut();
                    let old = st.begin_nonblock();
                    let r = (|| {
                        // Listing collections scans the tree. Instead enumerate the at most 33
                        // seeds whose low bits can match this hash, including old split/merge
                        // ancestors. Every stable_mod family uses either k or k-1 low bits;
                        // power-of-two families therefore cover all possible PG owners.
                        let mut seeds: Vec<_> = (0..32)
                            .map(|bits| pgwire::pgmath::object_pg(g.hobj.hash, 1 << bits))
                            .chain(std::iter::once(g.hobj.hash))
                            .collect();
                        seeds.dedup();
                        for seed in seeds {
                            let cid = crate::pg_coll(SpgT {
                                pgid: denc::types::PgT::new(spg.pgid.pool, seed),
                                shard: g.shard,
                            });
                            if st.shard_of(&cid) as u32 == shard {
                                match st.getattr(&cid, &g, store::obj::onode::PEND_ATTR) {
                                    Ok(Some(_)) => return Some(true),
                                    Ok(None) | Err(ObjError::NoEnt | ObjError::NoColl) => {}
                                    Err(_) => return None,
                                }
                            }
                        }
                        Some(false)
                    })();
                    st.end_nonblock(old);
                    match r {
                        Some(live) => live,
                        // A cold stale copy must not hold up RESOLVE of the live home
                        // master. Its completion retries cleanup while pending keys remain.
                        None if home_live => continue,
                        None => return None,
                    }
                };
                if live {
                    kept = true;
                } else if !self.dedup_kv_del_local(shard, &key) && !home_live {
                    return None;
                }
            }
        }
        Some(!kept)
    }

    /// End a [`StoreAdapter::dedup_stats_step_local`] scan: release the leases that pinned its index pages (a scan that
    /// ended on a refusal, e.g. an aborted command, still holds the batch in flight's).
    pub fn dedup_stats_end_local(&self, s: &mut DedupStats) {
        self.dedup_stats_release_local(s);
    }

    /// Release the residency leases of a [`StoreAdapter::dedup_stats_step_local`] scan: the pages they pinned may be
    /// evicted again.
    fn dedup_stats_release_local(&self, s: &mut DedupStats) {
        let mut st = self.st.borrow_mut();
        for lease in s.leases.drain(..) {
            st.lease_release(lease);
        }
    }

    /// Start this core's `bluestore dedup clear` of `pool` (adr 0756 step 10, form Q): a del-range txn per dedup shard,
    /// queued without waiting; the answer is due once the last one is durable (`StoreAdapter::dedup_clear_poll`).
    /// `None`: this store holds no dedup records.
    pub fn dedup_clear_start_local(&self, pool: i64) -> Option<u64> {
        let todo = self.st.borrow().dedup_shards();
        if todo.is_empty() {
            return None;
        }
        self.dd_next.set(self.dd_next.get() + 1);
        let id = self.dd_next.get();
        self.dd_clear.borrow_mut().insert(
            id,
            DedupClear {
                pool,
                todo,
                left: 0,
                waits: None,
                failed: None,
            },
        );
        self.dedup_clear_drive();
        Some(id)
    }

    /// Outcome of a finished `bluestore dedup clear`, in completion order.
    pub fn dedup_clear_poll_local(&self) -> Option<(u64, Result<(), String>)> {
        self.dd_clear_done.borrow_mut().pop_front()
    }

    /// Queue the del-range txn of every dedup shard a clear still has and finish the clears whose last txn became
    /// durable. A txn the store refuses (the shard FIFO is at its cap) is queued after the store moved, never waited for
    /// (adr 0756 form Q).
    pub(crate) fn dedup_clear_drive(&self) {
        let ids: Vec<u64> = self.dd_clear.borrow().keys().copied().collect();
        for id in ids {
            let progress = PgStoreOps::progress(self);
            let failed = self.failed.borrow().clone();
            let mut outcome = None;
            {
                let mut clears = self.dd_clear.borrow_mut();
                let Some(c) = clears.get_mut(&id) else {
                    continue;
                };
                if let Some(e) = failed {
                    c.failed.get_or_insert(e);
                }
                if c.failed.is_none() && c.waits.is_some_and(|p| p == progress) {
                    continue;
                }
                while c.failed.is_none()
                    && let Some(shard) = c.todo.pop()
                {
                    let (lo, hi) = dedup::shard_range(c.pool, 0, 0);
                    let mut t = OTxn::internal();
                    t.push(TOp::DedupKv {
                        shard,
                        puts: Vec::new(),
                        dels: Vec::new(),
                        del_range: Some((lo, hi)),
                    });
                    let tok = self.take_tok();
                    match self.st.borrow_mut().queue(&t, tok) {
                        Ok(_) => {
                            self.dd_clear_tok.borrow_mut().insert(tok, id);
                            c.left += 1;
                        }
                        Err(ObjError::WouldBlock) => {
                            c.todo.push(shard);
                            c.waits = Some(progress);
                            break;
                        }
                        Err(e) => {
                            c.failed = Some(e.to_string());
                        }
                    }
                }
                if c.left == 0 {
                    if let Some(e) = &c.failed {
                        outcome = Some(Err(e.clone()));
                    } else if c.todo.is_empty() {
                        outcome = Some(Ok(()));
                    }
                }
            }
            if let Some(r) = outcome {
                self.dd_clear.borrow_mut().remove(&id);
                self.dd_clear_done.borrow_mut().push_back((id, r));
            }
        }
    }

    /// `tok` acked: it was a del-range txn of a clear, which is one durable step closer to its answer. `false` = another
    /// txn's token.
    pub(crate) fn dedup_clear_acked(&self, tok: u64) -> bool {
        let Some(id) = self.dd_clear_tok.borrow_mut().remove(&tok) else {
            return false;
        };
        if let Some(c) = self.dd_clear.borrow_mut().get_mut(&id) {
            c.left = c.left.saturating_sub(1);
        }
        self.dedup_clear_drive();
        true
    }

    /// `tok` was refused while staging: a clear cannot complete, its command answers the error. `false` = another txn's
    /// token.
    pub(crate) fn dedup_clear_refused(&self, tok: u64, e: &ObjError) -> bool {
        let Some(id) = self.dd_clear_tok.borrow_mut().remove(&tok) else {
            return false;
        };
        if let Some(c) = self.dd_clear.borrow_mut().get_mut(&id) {
            c.left = c.left.saturating_sub(1);
            c.failed.get_or_insert_with(|| e.to_string());
        }
        self.dedup_clear_drive();
        true
    }
}

/// One queued `bluestore dedup clear` (adr 0756 step 10, form Q): the pool, the dedup shards whose del-range txn is not
/// queued yet, the txns queued and not yet durable, and the store progress at which a txn was refused.
pub(crate) struct DedupClear {
    pool: i64,
    todo: Vec<u32>,
    left: usize,
    waits: Option<peering::store::StoreProgress>,
    failed: Option<String>,
}

/// Records one `bluestore dedup stats` step reads (one form R run): bounded, so a huge index never holds the core.
const STATS_BATCH: usize = 1024;
