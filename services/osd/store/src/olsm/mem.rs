// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The shard's omap write buffer (adr 0610 (1)): per object an ordered map key -> value / point tombstone plus the
//! object's range tombstones (sorted, disjoint). Keys and values are [`Bytes`] slices of the caller's buffers.
//!
//! Ops must be applied in LSN order (WAL order); a later op overrides an earlier one. A range tombstone drops the
//! object's covered entries when applied, so every entry left in the memtable is newer than every range tombstone
//! of the memtable covering it (module invariant of [`crate::olsm`]).

use super::{Gk, RangeT, Val, key_prefix, manifest::KeySpan, ranges_add, ranges_find};
use crate::obj::keys::OmapId;
use bytes::Bytes;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering};

/// Foreground cleanup requires 25% of the configured memtable limit in count-equivalent RAM.
/// Use the fixed map-entry charge per tombstone; key bytes and object overhead are excluded.
pub const TOMBSTONE_SIZE_DENOMINATOR: usize = 4;
/// Quiet delete stream grace period on the driver's monotonic clock.
pub const TOMBSTONE_QUIET_NS: u64 = 1_000_000_000;

pub fn tombstone_size_floor(limit: usize) -> usize {
    limit
        .div_ceil(TOMBSTONE_SIZE_DENOMINATOR)
        .div_ceil(ENTRY_RAM)
}

/// RAM charged per entry on top of its key and value bytes: the map slot (key + value handles); B-tree leaves are
/// about two thirds full on average, hence the factor 3/2.
pub const ENTRY_RAM: usize = (size_of::<MKey>() + size_of::<Val>()) * 3 / 2;

/// Memtable key: the key bytes (a slice of the caller's buffer) plus its first 8 bytes inline, so most comparisons
/// of a map descent stay in the map node instead of dereferencing the key buffer. Orders exactly like the bytes.
#[derive(Clone, Debug)]
pub struct MKey {
    pre: u64,
    pub key: Bytes,
}

impl MKey {
    pub fn new(key: Bytes) -> MKey {
        MKey {
            pre: key_prefix(&key),
            key,
        }
    }
}

impl PartialEq for MKey {
    fn eq(&self, o: &Self) -> bool {
        self.pre == o.pre && self.key == o.key
    }
}
impl Eq for MKey {}
impl PartialOrd for MKey {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for MKey {
    #[inline]
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        // Zero padding makes equal prefixes ambiguous ("a" vs "a\0"): the byte comparison decides then.
        self.pre
            .cmp(&o.pre)
            .then_with(|| self.key[..].cmp(&o.key[..]))
    }
}
impl std::borrow::Borrow<[u8]> for MKey {
    fn borrow(&self) -> &[u8] {
        &self.key
    }
}
/// RAM charged per object: its map header, range list and hash slot.
pub const OBJ_RAM: usize = size_of::<OmapId>() + size_of::<ObjMem>() + size_of::<usize>();

/// Objects of one memtable keyed by object id: the id comes from the client, so the map uses a randomly seeded fast
/// hasher (no fixed seed, no SipHash cost).
type ObjMap = HashMap<OmapId, ObjMem, foldhash::fast::RandomState>;

/// One object's buffered omap ops.
#[derive(Debug, Default)]
pub struct ObjMem {
    pub map: BTreeMap<MKey, Val>,
    /// Range tombstones of this object, sorted, disjoint.
    pub ranges: Vec<RangeT>,
}

/// Answer of one source for one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// The source holds an entry (value or point tombstone): it decides.
    Hit(Val),
    /// A range tombstone of the source covers the key: absent.
    Covered,
    /// Ask the next older source.
    Pass,
}

/// Active or frozen memtable of one shard.
#[derive(Debug, Default)]
pub struct Memtable {
    objs: ObjMap,
    bytes: usize,
    entries: usize,
    point_tombs: usize,
    range_tombs: usize,
    last_tombstone_insert_ns: AtomicU64,
    lsn_lo: u64,
    lsn_hi: u64,
    objects: Option<(OmapId, OmapId)>,
}

fn ent_ram(k: &[u8], v: &Val) -> usize {
    k.len() + v.as_ref().map_or(0, |v| v.len()) + ENTRY_RAM
}

fn range_ram(r: &RangeT) -> usize {
    r.first.len() + r.end.as_ref().map_or(0, |e| e.len()) + size_of::<RangeT>()
}

impl Memtable {
    /// Resident-only census from the counters the mutations maintain (no walk of the buffered entries, no device
    /// reads).
    pub fn inventory(&self) -> serde_json::Value {
        serde_json::json!({"entries": self.entries, "bytes": self.bytes,
            "point_tombstones": self.point_tombs,
            "range_tombstones": self.range_tombs,
            "last_tombstone_insert_ns": self.last_tombstone_insert_ns.load(Ordering::Relaxed).checked_sub(1),
            "bytes_kind": "charged RAM"})
    }

    /// Constant-time census, maintained by mutations. Require a useful batch and a heavy delete share.
    pub fn tombstone_flush_due(&self) -> bool {
        const MIN_TOMBSTONES: usize = 4096;
        const SHARE_DENOMINATOR: usize = 4; // at least 25% of buffered entries and ranges
        let tombs = self.point_tombs + self.range_tombs;
        tombs >= MIN_TOMBSTONES && tombs * SHARE_DENOMINATOR >= self.entries + self.range_tombs
    }

    /// Mutations invalidate the timestamp; the first driver observation timestamps the insert
    /// conservatively (never earlier than application). Replay likewise starts a fresh grace period.
    /// Listing evidence gates only the size floor; quiescence remains independently eligible.
    pub fn foreground_tombstone_flush(
        &self,
        limit: usize,
        now: u64,
        read_allowed: bool,
    ) -> Option<&'static str> {
        // Zero means an unobserved insert; otherwise encode timestamp + 1. Only the owning
        // driver updates it; atomic storage preserves Sync for frozen memtables sent to helpers.
        self.observe_tombstone_insert(now);
        self.foreground_tombstone_flush_eligibility(limit, now, read_allowed)
    }

    pub fn observe_tombstone_insert(&self, now: u64) {
        if self.last_tombstone_insert_ns.load(Ordering::Relaxed) == 0 {
            self.last_tombstone_insert_ns
                .store(now.saturating_add(1), Ordering::Relaxed);
        }
    }

    /// Pure observation: an insertion not yet seen by the driver cannot be quiescent.
    pub fn foreground_tombstone_flush_eligibility(
        &self,
        limit: usize,
        now: u64,
        read_allowed: bool,
    ) -> Option<&'static str> {
        let last = self
            .last_tombstone_insert_ns
            .load(Ordering::Relaxed)
            .checked_sub(1);
        let tombs = self.point_tombs + self.range_tombs;
        if tombs * 4 < self.entries + self.range_tombs {
            return None;
        }
        if read_allowed && tombs >= tombstone_size_floor(limit) {
            Some("size floor")
        } else if self.tombstone_flush_due()
            && last.is_some_and(|last| now.saturating_sub(last) >= TOMBSTONE_QUIET_NS)
        {
            Some("quiescent")
        } else {
            None
        }
    }

    /// Reads and puts do not extend the delete batching window.
    pub(crate) fn ranges_quiescent(&self, now: u64) -> bool {
        self.range_tombs != 0
            && self
                .last_tombstone_insert_ns
                .load(Ordering::Relaxed)
                .checked_sub(1)
                .is_some_and(|last| now.saturating_sub(last) >= TOMBSTONE_QUIET_NS)
    }

    /// Combine the existing quiet point-delete floor with range coverage. Only
    /// density-eligible point deletes receive credit; ranges are valued by bytes.
    pub(crate) fn range_coverage_target(&self, full_target: u64) -> u64 {
        let points = if self.point_tombs * 4 >= self.entries + self.range_tombs {
            self.point_tombs.min(4096) as u64
        } else {
            0
        };
        full_target - (u128::from(full_target) * u128::from(points) / 4096) as u64
    }

    pub(crate) fn ranges(&self) -> impl Iterator<Item = &RangeT> {
        self.objs.values().flat_map(|o| o.ranges.iter())
    }

    /// A buffered range of object `id` covers its key `key`.
    pub(crate) fn range_covers(&self, id: OmapId, key: &[u8]) -> bool {
        self.objs
            .get(&id)
            .is_some_and(|o| o.ranges.iter().any(|r| r.covers(id, key)))
    }

    /// Object `id` is removed whole in this memtable: a range without bounds and nothing buffered after it
    /// (adr 0782 am. 2 coverage estimate of the range-flush probe).
    pub(crate) fn removes_whole(&self, id: OmapId) -> bool {
        self.objs.get(&id).is_some_and(|o| {
            o.map.is_empty() && o.ranges.iter().any(|r| r.first.is_empty() && r.end.is_none())
        })
    }

    pub fn new() -> Memtable {
        Memtable::default()
    }
    /// No op applied (every op leaves its object's entry; lsn 0 is a valid lsn: S7 upgrade batch on a fresh store).
    pub fn is_empty(&self) -> bool {
        self.objs.is_empty()
    }
    /// RAM charged (keys, values, map slots, ranges, objects).
    pub fn bytes(&self) -> usize {
        self.bytes
    }
    pub fn entries(&self) -> usize {
        self.entries
    }
    /// Oldest / newest LSN applied (0 = none).
    pub fn lsn_lo(&self) -> u64 {
        self.lsn_lo
    }
    pub fn lsn_hi(&self) -> u64 {
        self.lsn_hi
    }
    /// The object envelope is conservative at both ends. A flush cannot separate
    /// matching keys from the rest of the generation without breaking the WAL floor.
    pub(crate) fn may_overlap(&self, span: &KeySpan) -> bool {
        self.objects.is_some_and(|(first, last)| {
            span.lo.id <= last
                && span.hi.as_ref().is_none_or(|end| {
                    Gk {
                        id: first,
                        key: Bytes::new(),
                    } < *end
                })
        })
    }
    pub fn obj(&self, id: OmapId) -> Option<&ObjMem> {
        self.objs.get(&id)
    }
    /// Object ids in ascending order (flush order).
    pub fn sorted_ids(&self) -> Vec<OmapId> {
        let mut v: Vec<OmapId> = self.objs.keys().copied().collect();
        v.sort_unstable();
        v
    }

    fn obj_mut(&mut self, lsn: u64, id: OmapId) -> &mut ObjMem {
        debug_assert!(
            lsn >= self.lsn_hi,
            "memtable ops out of LSN order: {lsn} < {}",
            self.lsn_hi
        );
        if self.objs.is_empty() {
            self.lsn_lo = lsn;
        }
        self.lsn_hi = lsn;
        let bytes = &mut self.bytes;
        let objects = &mut self.objects;
        self.objs.entry(id).or_insert_with(|| {
            *bytes += OBJ_RAM;
            *objects = Some(objects.map_or((id, id), |(lo, hi)| (lo.min(id), hi.max(id))));
            ObjMem::default()
        })
    }

    /// Insert into one object's map; returns RAM delta, whether the key is new, and point-tombstone delta.
    #[inline]
    fn set(o: &mut ObjMem, key: Bytes, val: Val, source: Option<&Bytes>) -> (isize, bool, isize) {
        let add = ent_ram(&key, &val) as isize;
        let tomb = val.is_none() as isize;
        // A blob-backed batch can reconstruct an incoming key only on overwrite. New keys
        // move straight into the map, avoiding a clone/drop pair per entry. `source` is
        // supplied only by put_run's PutIter over that exact buffer.
        let (addr, len) = (key.as_ptr() as usize, key.len());
        let backup = if source.is_none() {
            key.clone()
        } else {
            Bytes::new()
        };
        match o.map.entry(MKey::new(key)) {
            Entry::Vacant(e) => {
                e.insert(val);
                (add, true, tomb)
            }
            // an overwrite replaces the key handle too (the map keeps its own): it may slice an older WAL record
            Entry::Occupied(e) => {
                let (k, v) = e.remove_entry();
                let key = source.map_or(backup, |b| {
                    if len == 0 {
                        Bytes::new()
                    } else {
                        let start = addr - b.as_ptr() as usize;
                        b.slice(start..start + len)
                    }
                });
                o.map.insert(MKey::new(key), val);
                (
                    add - ent_ram(&k.key, &v) as isize,
                    false,
                    tomb - v.is_none() as isize,
                )
            }
        }
    }

    fn apply(&mut self, lsn: u64, id: OmapId, kvs: impl IntoIterator<Item = (Bytes, Val)>) {
        self.apply_from(lsn, id, kvs, None);
    }

    fn apply_from(
        &mut self,
        lsn: u64,
        id: OmapId,
        kvs: impl IntoIterator<Item = (Bytes, Val)>,
        source: Option<&Bytes>,
    ) {
        let mut inserted_tombstone = false;
        let o = self.obj_mut(lsn, id);
        let (mut d, mut n, mut tombs) = (0isize, 0usize, 0isize);
        for (k, v) in kvs {
            inserted_tombstone |= v.is_none();
            let (dd, new, dt) = Self::set(o, k, v, source);
            tombs += dt;
            d += dd;
            n += new as usize;
        }
        if inserted_tombstone {
            *self.last_tombstone_insert_ns.get_mut() = 0;
        }
        self.bytes = self.bytes.wrapping_add_signed(d);
        self.entries += n;
        self.point_tombs = self.point_tombs.wrapping_add_signed(tombs);
    }

    /// Put one key.
    pub fn put(&mut self, lsn: u64, id: OmapId, key: Bytes, val: Bytes) {
        self.apply(lsn, id, [(key, Some(val))]);
    }

    /// Put a batch of one op (keys in any order).
    pub fn put_batch(
        &mut self,
        lsn: u64,
        id: OmapId,
        kvs: impl IntoIterator<Item = (Bytes, Bytes)>,
    ) {
        self.apply(lsn, id, kvs.into_iter().map(|(k, v)| (k, Some(v))));
    }

    /// Blob-backed put batch: keep the source available to reconstruct overwritten key handles.
    pub(crate) fn put_run(&mut self, lsn: u64, id: OmapId, blob: &Bytes) {
        self.apply_from(
            lsn,
            id,
            super::wire::PutIter::new(blob).map(|(k, v)| (k, Some(v))),
            Some(blob),
        );
    }

    /// Point delete (tombstone).
    pub fn del(&mut self, lsn: u64, id: OmapId, key: Bytes) {
        self.apply(lsn, id, [(key, None)]);
    }

    /// Range delete `[first, end)` of object `id` (`end = None`: to the last key; `first` empty + `None` = clear).
    pub fn del_range(&mut self, lsn: u64, id: OmapId, first: Bytes, end: Option<Bytes>) {
        let o = self.obj_mut(lsn, id);
        let mut freed = 0usize;
        let mut gone = 0usize;
        let mut tombs = 0usize;
        let ranges_before = o.ranges.len();
        if first.is_empty() && end.is_none() {
            gone = o.map.len();
            tombs = o.map.values().filter(|v| v.is_none()).count();
            freed = o.map.iter().map(|(k, v)| ent_ram(&k.key, v)).sum();
            o.map.clear();
        } else {
            let dead: Vec<MKey> = match &end {
                Some(e) => o
                    .map
                    .range::<[u8], _>((Bound::Included(&first[..]), Bound::Excluded(&e[..]))),
                None => o
                    .map
                    .range::<[u8], _>((Bound::Included(&first[..]), Bound::Unbounded)),
            }
            .map(|(k, _)| k.clone())
            .collect();
            for k in dead {
                if let Some(v) = o.map.remove(&k) {
                    tombs += usize::from(v.is_none());
                    freed += ent_ram(&k.key, &v);
                    gone += 1;
                }
            }
        }
        let before: usize = o.ranges.iter().map(range_ram).sum();
        ranges_add(&mut o.ranges, RangeT { id, first, end });
        let after: usize = o.ranges.iter().map(range_ram).sum();
        let ranges_after = o.ranges.len();
        *self.last_tombstone_insert_ns.get_mut() = 0;
        self.range_tombs = self.range_tombs + ranges_after - ranges_before;
        self.point_tombs -= tombs;
        self.bytes = self.bytes + after - before - freed;
        self.entries -= gone;
    }

    /// What this memtable says about `(id, key)`.
    pub fn probe(&self, id: OmapId, key: &[u8]) -> Probe {
        let Some(o) = self.objs.get(&id) else {
            return Probe::Pass;
        };
        if let Some(v) = o.map.get(key) {
            return Probe::Hit(v.clone());
        }
        if ranges_find(&o.ranges, id, key).is_some() {
            return Probe::Covered;
        }
        Probe::Pass
    }
}

#[cfg(test)]
mod isolation_tests {
    use super::*;

    #[test]
    fn mixed_delete_credit_keeps_point_density_and_rounds_conservatively() {
        let mut m = Memtable::new();
        let id = OmapId::test(1);
        for i in 0..2048u64 {
            m.del(i, id, Bytes::copy_from_slice(&i.to_be_bytes()));
        }
        m.del_range(2048, OmapId::test(2), Bytes::new(), None);
        assert_eq!(m.range_coverage_target(9), 5);
        assert_eq!(m.range_coverage_target(8 << 20), 4 << 20);
        for i in 2049..10241u64 {
            m.put(
                i,
                id,
                Bytes::copy_from_slice(&i.to_be_bytes()),
                Bytes::new(),
            );
        }
        assert_eq!(m.range_coverage_target(8 << 20), 8 << 20);
    }

    #[test]
    fn range_quiescence_restarts_on_coalesced_delete_but_not_put() {
        let mut m = Memtable::new();
        let id = OmapId::test(1);
        m.del_range(1, id, Bytes::new(), None);
        assert!(!m.ranges_quiescent(10 * TOMBSTONE_QUIET_NS));
        m.observe_tombstone_insert(10);
        assert!(!m.ranges_quiescent(10 + TOMBSTONE_QUIET_NS - 1));
        m.put(2, id, Bytes::from_static(b"a"), Bytes::from_static(b"new"));
        assert!(m.ranges_quiescent(10 + TOMBSTONE_QUIET_NS));
        m.del_range(3, id, Bytes::new(), None);
        assert_eq!(m.ranges().count(), 1);
        assert!(!m.ranges_quiescent(10 + 2 * TOMBSTONE_QUIET_NS));
        m.observe_tombstone_insert(10 + 2 * TOMBSTONE_QUIET_NS);
        assert!(m.ranges_quiescent(10 + 3 * TOMBSTONE_QUIET_NS));
        assert!(!Memtable::new().ranges_quiescent(u64::MAX));
    }

    #[test]
    fn foreground_size_and_quiescence_boundaries() {
        let mut m = Memtable::new();
        for i in 0..4096u64 {
            m.del(i, OmapId::test(1), Bytes::copy_from_slice(&i.to_be_bytes()));
        }
        let limit = 8 << 20;
        assert_eq!(m.foreground_tombstone_flush(limit, 10, true), None);
        assert_eq!(
            m.foreground_tombstone_flush(limit, 10 + TOMBSTONE_QUIET_NS - 1, true),
            None
        );
        m.put(
            4096,
            OmapId::test(2),
            Bytes::from_static(b"live"),
            Bytes::new(),
        );
        assert_eq!(
            m.foreground_tombstone_flush(limit, 10 + TOMBSTONE_QUIET_NS, true),
            Some("quiescent")
        );
        m.del(
            4097,
            OmapId::test(1),
            Bytes::copy_from_slice(&0u64.to_be_bytes()),
        );
        assert_eq!(
            m.foreground_tombstone_flush(limit, 2 * TOMBSTONE_QUIET_NS, true),
            None
        );
        assert_eq!(
            m.foreground_tombstone_flush(4096 * ENTRY_RAM * 4, 2 * TOMBSTONE_QUIET_NS, true),
            Some("size floor")
        );
        assert_eq!(
            m.foreground_tombstone_flush(4096 * ENTRY_RAM * 4 + 1, 2 * TOMBSTONE_QUIET_NS, true),
            None
        );
        assert_eq!(
            m.foreground_tombstone_flush(4096 * ENTRY_RAM * 4, 2 * TOMBSTONE_QUIET_NS, false),
            None
        );
        assert_eq!(
            m.foreground_tombstone_flush(4096 * ENTRY_RAM * 4, 3 * TOMBSTONE_QUIET_NS, false),
            Some("quiescent")
        );
        m.del_range(4098, OmapId::test(3), Bytes::new(), None);
        assert_eq!(
            m.foreground_tombstone_flush(limit, 3 * TOMBSTONE_QUIET_NS, true),
            None
        );
        assert_eq!(
            m.foreground_tombstone_flush(limit, 4 * TOMBSTONE_QUIET_NS, true),
            Some("quiescent")
        );
        // A new generation cannot inherit the expired deadline.
        assert_eq!(
            Memtable::new().foreground_tombstone_flush(limit, 5 * TOMBSTONE_QUIET_NS, true),
            None
        );
    }

    #[test]
    fn tombstone_census_tracks_overwrites_and_range_coalescing() {
        let mut mem = Memtable::new();
        let check = |m: &Memtable| {
            assert_eq!(
                m.point_tombs,
                m.objs
                    .values()
                    .flat_map(|o| o.map.values())
                    .filter(|v| v.is_none())
                    .count()
            );
            assert_eq!(
                m.range_tombs,
                m.objs.values().map(|o| o.ranges.len()).sum::<usize>()
            );
        };
        for i in 0..4096u64 {
            mem.del(i, OmapId::test(1), Bytes::copy_from_slice(&i.to_be_bytes()));
        }
        assert!(mem.tombstone_flush_due());
        mem.del(
            4096,
            OmapId::test(1),
            Bytes::copy_from_slice(&0u64.to_be_bytes()),
        );
        check(&mem);
        mem.put(
            4097,
            OmapId::test(1),
            Bytes::copy_from_slice(&0u64.to_be_bytes()),
            Bytes::new(),
        );
        assert!(!mem.tombstone_flush_due());
        check(&mem);
        for (lsn, lo, hi) in [(4098, 10u64, 20u64), (4099, 30, 40), (4100, 10, 40)] {
            mem.del_range(
                lsn,
                OmapId::test(1),
                Bytes::copy_from_slice(&lo.to_be_bytes()),
                Some(Bytes::copy_from_slice(&hi.to_be_bytes())),
            );
            check(&mem);
        }
        mem.del_range(4101, OmapId::test(1), Bytes::new(), None);
        check(&mem);
        assert!(!mem.tombstone_flush_due());
    }

    #[test]
    fn inventory_renders_the_maintained_tombstone_counters() {
        fn assert_exact(m: &Memtable) {
            let points = m
                .objs
                .values()
                .flat_map(|o| o.map.values())
                .filter(|v| v.is_none())
                .count();
            let ranges = m.objs.values().map(|o| o.ranges.len()).sum::<usize>();
            let v = m.inventory();
            assert_eq!(v["point_tombstones"], points);
            assert_eq!(v["range_tombstones"], ranges);
            assert_eq!(v["entries"], m.entries());
            assert_eq!(v["bytes"], m.bytes());
        }
        let key = |i: u64| Bytes::copy_from_slice(&i.to_be_bytes());
        let mut m = Memtable::new();
        // puts, then point deletes over live values, over already deleted keys and over fresh keys
        for i in 0..32u64 {
            m.put(i, OmapId::test(1), key(i), Bytes::from_static(b"value"));
        }
        assert_exact(&m);
        m.del(32, OmapId::test(1), key(3));
        m.del(33, OmapId::test(1), key(3));
        m.del(34, OmapId::test(1), key(99));
        assert_exact(&m);
        // overwrites: tombstone -> value and value -> value keep the count, value -> tombstone raises it
        m.put(35, OmapId::test(1), key(3), Bytes::from_static(b"back"));
        m.put(36, OmapId::test(1), key(4), Bytes::from_static(b"newer"));
        m.put(37, OmapId::test(1), key(5), Bytes::from_static(b"back"));
        m.del(38, OmapId::test(1), key(5));
        assert_exact(&m);
        // range deletes: fresh ranges, a coalescing neighbour, a range covering live and deleted point entries
        m.del_range(39, OmapId::test(1), key(10), Some(key(20)));
        assert_exact(&m);
        m.del_range(40, OmapId::test(1), key(20), Some(key(30)));
        assert_exact(&m);
        m.del_range(41, OmapId::test(2), key(0), Some(key(10)));
        m.del_range(42, OmapId::test(2), key(2), Some(key(4)));
        assert_exact(&m);
        // clear drops the covered point tombstones and leaves one whole-object range
        m.del_range(43, OmapId::test(1), Bytes::new(), None);
        assert_exact(&m);
        // a fresh object after the clear starts its own counters again
        m.put(44, OmapId::test(3), key(0), Bytes::from_static(b"value"));
        m.del(45, OmapId::test(3), key(0));
        assert_exact(&m);
    }

    #[test]
    fn native_memtable_owns_objects_even_with_rocksdb_compiled() {
        let mut mem = Memtable::new();
        mem.put(
            1,
            OmapId::test(9),
            Bytes::from_static(b"key"),
            Bytes::from_static(b"value"),
        );
        let object = mem.objs.remove(&OmapId::test(9)).unwrap();
        assert_eq!(
            std::any::type_name_of_val(&object),
            std::any::type_name::<ObjMem>(),
            "native LSM must not acquire RocksDB snapshot ownership"
        );
        assert_eq!(
            size_of::<ObjMem>(),
            size_of::<BTreeMap<MKey, Val>>() + size_of::<Vec<RangeT>>(),
            "native objects must not carry RocksDB revision fields"
        );
        assert_eq!(
            size_of::<Memtable>(),
            size_of::<ObjMap>()
                + 4 * size_of::<usize>()
                + 2 * size_of::<u64>()
                + size_of::<AtomicU64>()
                + size_of::<Option<(OmapId, OmapId)>>(),
            "native memtables must not carry RocksDB identity/stamp fields"
        );
    }
}

#[cfg(test)]
mod map_bench {
    use super::*;
    use std::hint::black_box;
    use std::time::{Duration, Instant};

    const LOOKS: usize = 1_000_000;

    fn ns(d: Duration, n: usize) -> f64 {
        d.as_secs_f64() * 1e9 / n as f64
    }

    /// std `HashMap` (SipHash, randomized) vs the memtable's hasher and key type (foldhash, randomized), keyed by the
    /// object ids a client picks. The memtable looks an object up on every op.
    #[test]
    #[ignore = "T3: microbench std SipHash vs foldhash on client object ids (ns/op)"]
    fn microbench_object_id_map() {
        // The memtable's map: same hasher and key, a slot-sized value instead of the object's B-tree.
        type ObjKeyMap = HashMap<OmapId, usize, foldhash::fast::RandomState>;
        for n in [1usize, 1024] {
            // Client object ids: the low ids an RBD/MDS workload names, one per object.
            let ids: Vec<_> = (1..=n as u64).map(OmapId::test).collect();
            let mut sip: HashMap<OmapId, usize> = HashMap::with_capacity(ids.len());
            let mut obj: ObjKeyMap =
                HashMap::with_capacity_and_hasher(ids.len(), Default::default());
            let ins_sip = Instant::now();
            for (i, &id) in ids.iter().enumerate() {
                sip.insert(id, i);
            }
            let ins_sip = ins_sip.elapsed();
            let ins_obj = Instant::now();
            for (i, &id) in ids.iter().enumerate() {
                obj.insert(id, i);
            }
            let ins_obj = ins_obj.elapsed();
            let get_sip = Instant::now();
            let mut a = 0usize;
            for i in 0..LOOKS {
                a += sip.get(&ids[i % ids.len()]).copied().unwrap_or(0);
            }
            let get_sip = get_sip.elapsed();
            let get_obj = Instant::now();
            let mut b = 0usize;
            for i in 0..LOOKS {
                b += obj.get(&ids[i % ids.len()]).copied().unwrap_or(0);
            }
            let get_obj = get_obj.elapsed();
            black_box((a, b));
            assert_eq!(sip.len(), ids.len());
            assert_eq!(obj.len(), ids.len());
            println!(
                "map_bench entries={} insert: sip={:.1}ns foldhash={:.1}ns | lookup: sip={:.1}ns foldhash={:.1}ns",
                ids.len(),
                ns(ins_sip, ids.len()),
                ns(ins_obj, ids.len()),
                ns(get_sip, LOOKS),
                ns(get_obj, LOOKS),
            );
        }
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    use crate::olsm::wire::{PutIter, put_blob};

    #[test]
    fn blob_batch_matches_generic_accounting_and_replaces_key_owners() {
        let mut batch = Memtable::new();
        let mut generic = Memtable::new();
        for lsn in 1..=4 {
            let (_, blob) = put_blob(&[
                (b"".as_slice(), vec![lsn as u8; 3]),
                (b"a", vec![lsn as u8; lsn as usize]),
                (b"b", vec![]),
            ]);
            batch.put_run(lsn, OmapId::test(7), &blob);
            generic.put_batch(lsn, OmapId::test(7), PutIter::new(&blob));
            assert_eq!(batch.bytes(), generic.bytes());
            assert_eq!(batch.entries(), generic.entries());
            assert_eq!(batch.point_tombs, generic.point_tombs);
            assert_eq!(batch.range_tombs, generic.range_tombs);
            assert_eq!(
                (batch.lsn_lo(), batch.lsn_hi()),
                (generic.lsn_lo(), generic.lsn_hi())
            );
            for (k, v) in PutIter::new(&blob) {
                assert_eq!(batch.probe(OmapId::test(7), &k), Probe::Hit(Some(v)));
                if !k.is_empty() {
                    let (stored, _) = batch
                        .obj(OmapId::test(7))
                        .unwrap()
                        .map
                        .get_key_value(&k[..])
                        .unwrap();
                    assert_eq!(
                        stored.key.as_ptr(),
                        k.as_ptr(),
                        "overwrite must release the old key buffer"
                    );
                }
            }
            if lsn == 1 {
                batch.del(1, OmapId::test(7), Bytes::from_static(b"a"));
                generic.del(1, OmapId::test(7), Bytes::from_static(b"a"));
            } else if lsn == 2 {
                batch.del_range(2, OmapId::test(7), Bytes::new(), None);
                generic.del_range(2, OmapId::test(7), Bytes::new(), None);
            }
        }
    }
}

#[cfg(test)]
mod observation_tests {
    use super::*;

    #[test]
    fn eligibility_does_not_stamp_unobserved_insertion() {
        let mut m = Memtable::new();
        m.del(1, OmapId::test(1), bytes::Bytes::from_static(b"key"));
        let before = m.inventory();
        m.foreground_tombstone_flush_eligibility(1 << 20, 10 * TOMBSTONE_QUIET_NS, false);
        assert_eq!(m.inventory(), before);
        m.observe_tombstone_insert(10 * TOMBSTONE_QUIET_NS);
        assert_ne!(m.inventory(), before);
    }
}
