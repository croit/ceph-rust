// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Immutable sorted run: on-disk format, resident metadata, builder and chunk / page decoding (adr 0610 (2), (5)).
//!
//! Data: chunks (the write and allocation unit, target [`super::CHUNK_TARGET`]), each starting on a block boundary
//! and zero padded to whole [`BLK`] pages. A chunk payload is one stream of entries in ascending `(id, key)` order:
//! `identity | varint klen | varint vtag | key | value`. Identity is a one-byte tag:
//! 0 = previous identity (1 byte); 1 = same pool/hash plus unsigned varint onode delta (2..11 bytes);
//! 2 = full varint pool, reversed hash, onode (4..26 bytes). Every page start uses tag 2,
//! resetting the identity base; subsequent entries carry the decoded identity forward.
//! With `vtag = 0` for a point tombstone, else `vlen + 1`.
//! Entries may straddle page boundaries (no padding inside a chunk). Reads are page granular: every page has its own
//! crc32c (seed [`codec::blk_seed`] of the page's block, over the whole padded page) and the resident index holds,
//! per page in which an entry starts, the first such entry's key and byte offset and the packed key of the last entry
//! starting in the page ([`PageStart`]). A cold point get reads one page; only when the probed key's packed form equals
//! that of an entry straddling the page end does it read the following pages too, in the same read (a key past the
//! straddling entry is absent without a read).
//! Page crcs live in the meta extent, not in the chunk, so a stale chunk at the same address fails too.
//!
//! Meta extent (one write after all chunks): scalar fields are little endian, 20-byte object identities big endian.
//! `magic u64 | run id u64 | lsn_lo u64 | lsn_hi u64 | chunks u32 | starts u32 | pages u32 | ranges u32 |
//! bloom words u32 | entries u64 | tombstones u64`, then per chunk `blk u64 | nblk u32 | len u32 | n u32 | tombs u32 |
//! bloom_off u32 | bloom_nw u32 | st_off u32 | st_n u32 | crc_off u32 | last id [20] | last klen u32 | last`, then per
//! page start `page u32 | off u16 | id [20] | klen u32 | key | last id [20] | last key prefix u64` (the packed last key),
//! then one crc u32 per page, then per range tombstone `id [20] | flen u32 | first | has_end u8 | elen u32 | end`, then
//! the bloom words (u64 each), then `sketched entries u64 | sketch registers` ([`sketch::REGS`]
//! bytes, all zero when no entry is sketched).
//! The payload is zero padded; the last 16 bytes of the extent are the trailer
//! `payload len u32 | payload crc u32 (seed blk_seed(meta blk)) | magic u32 | crc32c of the previous 12 bytes`.
//! The manifest record of the run carries the payload crc as well (a stale meta extent fails against it).
//!
//! Residency (adr 0759): the fence index (one [`Fence`] per chunk), the range tombstones and the
//! crc of every meta extent page and decoded page starts stay resident and are charged ([`RunMeta::ram`]). Page crcs
//! and bloom words stay on the device in the meta extent; a reader fetches the meta pages holding them through its
//! [`ChunkRead`] (the run cache: evictable, charged inside the cache share, like the index and filter blocks of an LSM
//! block cache) and checks them against the resident meta page crcs. The builder appends every chunk's page starts,
//! crcs and bloom words in chunk order, so each chunk's part of a section is one contiguous byte range.

use super::sketch::{self, Sketch};
use super::{Gk, Place, RangeT, Val, bloom, cmp_gk, key_prefix, ranges_find};
use crate::codec::{self, Dec, Enc};
use crate::obj::keys::OmapId;
use crate::{BLK, StoreError};
use bytes::Bytes;
use std::cmp::Ordering;
use std::sync::Arc;

/// Format 6 compresses entry identities within each page-start segment.
const META_MAGIC: u64 = u64::from_le_bytes(*b"OLSMRUN6");
const ID_LEN: usize = OmapId::LEN;
const SKETCH_SECTION: usize = 8 + sketch::REGS;

#[cfg(test)]
thread_local! {
    /// Builders created on this thread omit key sampling to exercise merges with unsketched chunks.
    pub static OMIT_SKETCH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
const TRAILER_MAGIC: u32 = u32::from_le_bytes(*b"OLTR");
const TRAILER: usize = 16;

/// Where a flush or merge writes its blocks: extents leased by the owner (the allocator stays owner-only).
pub trait BlockSink {
    /// Lease `nblk` contiguous blocks.
    fn alloc(&mut self, nblk: u32) -> Result<u64, StoreError>;
    /// Write `data` (whole blocks) at leased block `blk`; `crcs` = the per-block crcs of `data`
    /// ([`crate::codec::blk_crc`], computed by the builder anyway: the store records them for the extent without a second
    /// pass). Durable once [`BlockSink::sync`] returned.
    fn write(&mut self, blk: u64, data: Vec<u8>, crcs: &[u32]) -> Result<(), StoreError>;
    /// Wait until every write issued so far is durable.
    fn sync(&mut self) -> Result<(), StoreError>;
    /// Blocks of the largest contiguous extent the sink can still lease (adr 0610 am. 5): the builder seals a chunk
    /// before it would need more than this. Default: no limit below [`super::CHUNK_TARGET`].
    fn room(&self) -> u32 {
        super::CHUNK_MAX
    }
    /// A chunk of `nblk` blocks was sealed (counter hook; the lease admits chunks shorter than [`super::CHUNK_MAX`]).
    fn chunk(&mut self, _nblk: u32) {}
}

/// Read access to run blocks (any sub-range of a written extent). A cache front may answer [`StoreError::Miss`]
/// (read queued, retry after wake).
pub trait ChunkRead {
    /// Completed listing work, flushed once per call even on an error.
    fn list_counts(&mut self, _counts: super::read::ListCounts) {}
    /// Object-local LIST work; point gets never contribute consolidation heat.
    fn list_read(&mut self, _id: OmapId, _key: &Bytes, _keys: u64) {}
    fn read(&mut self, blk: u64, nblk: u32) -> Result<Bytes, StoreError>;
    /// Enable batched listing demand reads and next-fence hints. Default: legacy serial reads.
    fn scan_prefetch(&self) -> bool {
        false
    }
    /// Number of logical next fences to consider once per consumed chunk. Default: one.
    /// Foreground shard configuration accepts 1 through 16; cache and device budgets may decline any hint.
    fn scan_prefetch_chunks(&self) -> usize {
        1
    }
    /// Best-effort nonblocking hint for one future run chunk. Never changes demand read semantics.
    /// Blocking mount/fsck readers and lab backends ignore hints by default.
    fn prefetch(&mut self, _blk: u64, _nblk: u32) {}
    /// [`ChunkRead::read`] and whether every page of the result already passed its crc check in an earlier read
    /// (a cache front keeps the marks of [`ChunkRead::checked`]). Default: never.
    fn read_checked(&mut self, blk: u64, nblk: u32) -> Result<(Bytes, bool), StoreError> {
        self.read(blk, nblk).map(|b| (b, false))
    }
    /// The pages `[blk, blk + nblk)` just read passed their crc check. Default: not remembered.
    fn checked(&mut self, _blk: u64, _nblk: u32) {}
    /// [`ChunkRead::read_checked`] lent to `f` (a cache front answers from its cached extent without taking a
    /// reference: the per-run filter probe of a point get).
    fn with_checked<R>(
        &mut self,
        blk: u64,
        nblk: u32,
        f: impl FnOnce(&[u8], bool) -> R,
    ) -> Result<R, StoreError> {
        self.read_checked(blk, nblk).map(|(b, ok)| f(&b, ok))
    }
}

fn corrupt(what: &str) -> StoreError {
    StoreError::Corrupt(format!("olsm: {what}"))
}

#[inline]
fn put_var(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline]
fn var_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

#[inline]
fn get_var(b: &[u8], pos: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    let mut shift = 0;
    loop {
        let x = *b.get(*pos)?;
        *pos += 1;
        if shift == 63 && x > 1 {
            return None;
        }
        v |= ((x & 0x7f) as u64) << shift;
        if x & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

/// Upper bound on encoded size of one entry (full identity).
#[inline]
pub fn entry_len(id: OmapId, key: &[u8], val: Option<&[u8]>) -> usize {
    entry_len_for_lengths(id, key.len(), val.map(|v| v.len() as u64)) as usize
}

/// Select the representation; sorted entries only need nonnegative onode deltas.
fn identity_tag(id: OmapId, base: Option<OmapId>) -> u8 {
    match base {
        Some(b) if b == id => 0,
        Some(b) if b.pool == id.pool && b.hash == id.hash && b.onode <= id.onode => 1,
        _ => 2,
    }
}

fn identity_len(id: OmapId, base: Option<OmapId>) -> usize {
    1 + match identity_tag(id, base) {
        0 => 0,
        1 => var_len(id.onode - base.unwrap().onode),
        _ => var_len(id.pool) + var_len(u64::from(id.hash)) + var_len(id.onode),
    }
}

fn put_identity(out: &mut Vec<u8>, id: OmapId, base: Option<OmapId>) {
    let tag = identity_tag(id, base);
    out.push(tag);
    match tag {
        0 => {}
        1 => put_var(out, id.onode - base.unwrap().onode),
        _ => {
            put_var(out, id.pool);
            put_var(out, u64::from(id.hash));
            put_var(out, id.onode);
        }
    }
}

/// Full-identity upper bound from lengths alone, for the tree-to-LSM upgrade survey.
#[inline]
pub(crate) fn entry_len_for_lengths(id: OmapId, key_len: usize, val_len: Option<u64>) -> u64 {
    let vtag = val_len.map_or(0, |len| len + 1);
    let header = 1
        + var_len(id.pool)
        + var_len(u64::from(id.hash))
        + var_len(id.onode)
        + var_len(key_len as u64)
        + var_len(vtag);
    header as u64 + key_len as u64 + val_len.unwrap_or(0)
}

/// The first entry starting in a page of a chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageStart {
    /// Page index inside the chunk.
    pub page: u32,
    /// Byte offset of the entry inside the page.
    pub off: u16,
    pub id: OmapId,
    pub key: Bytes,
    /// [`pack`] of the last entry starting in the page (the one that may straddle the page end).
    pub last: KeyPrefix,
}

/// Resident index entry of one chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fence {
    pub first_id: OmapId,
    pub first: Bytes,
    pub last_id: OmapId,
    pub last: Bytes,
    pub blk: u64,
    pub nblk: u32,
    /// Payload bytes.
    pub len: u32,
    /// Entries and point tombstones in the chunk.
    pub n: u32,
    pub tombs: u32,
    /// The chunk's bloom filter: `bloom[off..off + nw]` of the run.
    pub bloom_off: u32,
    pub bloom_nw: u32,
    /// The chunk's page starts: `starts[st_off..st_off + st_n]` of the run.
    pub st_off: u32,
    pub st_n: u32,
    /// The chunk's page crcs: `page_crcs[crc_off..crc_off + nblk]` of the run.
    pub crc_off: u32,
}

impl Fence {
    /// `first <= (id, key)`: with `last >= (id, key)` known, the chunk spans it.
    fn starts_by(&self, id: OmapId, key: &[u8]) -> bool {
        cmp_gk(self.first_id, &self.first, id, key) != Ordering::Greater
    }
}

/// Object identity and the first 8 key bytes (zero-padded). Equal prefixes need a full key comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyPrefix(u128, u128);

impl KeyPrefix {
    #[inline]
    fn new(id: OmapId, prefix: u64) -> Self {
        let (hi, lo) = id.packed();
        Self(hi, ((lo as u128) << 64) | prefix as u128)
    }

    fn id(self) -> OmapId {
        OmapId {
            pool: (self.0 >> 64) as u64,
            hash: (self.0 >> 32) as u32,
            onode: ((self.0 as u64) << 32) | (self.1 >> 64) as u64,
        }
    }

    fn prefix(self) -> u64 {
        self.1 as u64
    }
}

#[inline]
fn pack(id: OmapId, key: &[u8]) -> KeyPrefix {
    KeyPrefix::new(id, key_prefix(key))
}

/// Decode a full object identity from a checked slice.
fn read_id(bytes: &[u8]) -> Option<OmapId> {
    Some(OmapId::from_be_bytes(bytes.get(..ID_LEN)?.try_into().ok()?))
}

/// Encode an identity relative to the first entry in the same fence.
fn put_resident_id(out: &mut Vec<u8>, id: OmapId, base: OmapId) {
    if id == base {
        out.push(0);
        return;
    }
    let base = base.to_be_bytes();
    let bytes = id.to_be_bytes();
    let shared = bytes
        .iter()
        .zip(base)
        .take_while(|(a, b)| **a == *b)
        .count();
    out.push((ID_LEN - shared) as u8);
    out.extend_from_slice(&bytes[shared..]);
}

fn get_resident_id(bytes: &[u8], p: &mut usize, base: OmapId) -> OmapId {
    let suffix = bytes[*p] as usize;
    *p += 1;
    if suffix == 0 {
        return base;
    }
    let mut id = base.to_be_bytes();
    id[ID_LEN - suffix..].copy_from_slice(&bytes[*p..*p + suffix]);
    *p += suffix;
    OmapId::from_be_bytes(id)
}

/// The crc of every 4 KiB page of `data` stored from block `blk`.
fn page_crcs(blk: u64, data: &[u8]) -> impl Iterator<Item = u32> + '_ {
    data.chunks(BLK)
        .enumerate()
        .map(move |(k, pg)| codec::blk_crc(blk + k as u64, pg))
}

/// Resident metadata of one run (fence index, range tombstones, meta page crcs and section offsets; adr 0175 charged
/// by [`RunMeta::ram`]). Decoded page starts are resident; page crcs and bloom words are read on demand
/// ([`RunMeta::chunk_bloom`], [`RunMeta::chunk_crcs`]). The resident part lives in a
/// shared, immutable [`RunBody`]: a GC prefix keeps an untouched input as a residual with a new place only, so its
/// copy costs a reference, not the metadata size.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunMeta {
    pub id: u64,
    pub lsn_lo: u64,
    pub lsn_hi: u64,
    body: Arc<RunBody>,
    pub meta_blk: u64,
    pub meta_nblk: u32,
    pub meta_crc: u32,
    /// Manifest position (from the run's manifest record; not in the meta extent).
    pub place: Place,
}

/// The decoded meta extent of a run; immutable once the run is finished or loaded.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RunBody {
    pub fences: Vec<Fence>,
    /// Packed last key of every chunk, parallel to `fences` ([`pack`]): the chunk search reads this array only and
    /// compares full keys only on a prefix tie. Derived, not in the meta extent.
    lasts: Vec<KeyPrefix>,
    /// Inclusive prefix sums of chunk entries (`n`: puts and point tombstones), derived with `lasts`. Never encoded.
    entry_prefix: Vec<u64>,
    /// Flat decoded starts, indexed by Fence::st_off/st_n, with one owned key buffer.
    starts: Vec<ResidentStart>,
    start_keys: Vec<u8>,
    /// Byte ranges of original encoded starts in the meta extent, for fsck and moved chunks only.
    start_parts: Vec<(u32, u32)>,
    /// Sorted, disjoint.
    pub ranges: Vec<RangeT>,
    /// Payload byte offsets of the page crc and bloom sections of the meta extent.
    crc_base: u32,
    bloom_base: u32,
    /// Crc ([`codec::blk_crc`]) of every page of the meta extent: a page read on demand is checked against it (the
    /// manifest's payload crc covers the whole extent only).
    meta_crcs: Vec<u32>,
    pub entries: u64,
    pub tombs: u64,
    /// Distinct-key sketch of `sketch_entries` of the run's entries (adr 0782); `None` for a run all of
    /// whose chunks were moved from runs without one (their keys are unknown).
    pub sketch: Option<Sketch>,
    /// Entries the sketch covers: pushed entries and the entries of chunks moved from runs with a sketch.
    pub sketch_entries: u64,
}

impl RunMeta {
    /// Both describe the same decoded metadata allocation (a residual kept by reference).
    #[cfg(test)]
    pub fn shares_body(&self, other: &RunMeta) -> bool {
        Arc::ptr_eq(&self.body, &other.body)
    }
}

impl std::ops::Deref for RunMeta {
    type Target = RunBody;
    fn deref(&self) -> &RunBody {
        &self.body
    }
}

impl RunBody {
    /// Resident RAM of the decoded body: the allocated capacity of every vector plus the key bytes the fences and
    /// ranges own.
    pub fn ram(&self) -> usize {
        self.ram_with_keys(
            self.fences
                .iter()
                .map(|f| f.first.len() + f.last.len())
                .sum(),
            self.range_key_bytes(),
        )
    }

    fn ram_with_keys(&self, fence_keys: usize, range_keys: usize) -> usize {
        size_of::<RunBody>()
            + self.fences.capacity() * size_of::<Fence>()
            + self.lasts.capacity() * size_of::<KeyPrefix>()
            + self.entry_prefix.capacity() * size_of::<u64>()
            + self.meta_crcs.capacity() * size_of::<u32>()
            + self.starts.capacity() * size_of::<ResidentStart>()
            + self.start_keys.capacity()
            + self.start_parts.capacity() * size_of::<(u32, u32)>()
            + self.ranges.capacity() * size_of::<RangeT>()
            + fence_keys
            + range_keys
            + self.sketch.as_ref().map_or(0, |_| sketch::REGS)
    }
    fn range_key_bytes(&self) -> usize {
        self.ranges
            .iter()
            .map(|r| r.first.len() + r.end.as_ref().map_or(0, |e| e.len()))
            .sum()
    }

    /// Drop spare capacity of the resident vectors (a finished or loaded run never grows).
    fn shrink(&mut self) {
        self.fences.shrink_to_fit();
        self.lasts.shrink_to_fit();
        self.entry_prefix.shrink_to_fit();
        self.ranges.shrink_to_fit();
        self.meta_crcs.shrink_to_fit();
        self.starts.shrink_to_fit();
        self.start_keys.shrink_to_fit();
        self.start_parts.shrink_to_fit();
    }
    fn push_fence(&mut self, f: Fence) {
        self.lasts.push(pack(f.last_id, &f.last));
        self.entry_prefix.push(
            self.entry_prefix
                .last()
                .copied()
                .unwrap_or(0)
                .saturating_add(u64::from(f.n)),
        );
        self.fences.push(f);
    }
}

impl RunMeta {
    /// Payload bytes of all chunks (size class input of the merge policy).
    pub fn data_bytes(&self) -> u64 {
        self.fences.iter().map(|f| f.len as u64).sum()
    }
    /// Device blocks owned by the run (chunks + meta).
    pub fn blocks(&self) -> u64 {
        self.fences.iter().map(|f| f.nblk as u64).sum::<u64>() + self.meta_nblk as u64
    }
    /// Resident RAM ([`RunBody::ram`] plus the record itself).
    pub fn ram(&self) -> usize {
        size_of::<RunMeta>() + self.body.ram()
    }
    /// Index of the first chunk whose last key is `>= (id, key)` (the chunk a seek to `(id, key)` starts in).
    pub fn seek_chunk(&self, id: OmapId, key: &[u8]) -> usize {
        debug_assert_eq!(self.lasts.len(), self.fences.len());
        // Sorted fences prove that every entry has this identity. Hoist the identity
        // comparison out of the binary search for runs belonging to one object.
        if self.fences.first().is_some_and(|f| f.first_id == id)
            && self.fences.last().is_some_and(|f| f.last_id == id)
        {
            let prefix = key_prefix(key);
            let (mut lo, mut hi) = (0, self.lasts.len());
            while lo < hi {
                let mid = (lo + hi) / 2;
                let below = match self.lasts[mid].prefix().cmp(&prefix) {
                    Ordering::Equal => self.fences[mid].last.as_ref() < key,
                    order => order == Ordering::Less,
                };
                if below {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            return lo;
        }
        let q = pack(id, key);
        let (mut lo, mut hi) = (0, self.lasts.len());
        while lo < hi {
            let mid = (lo + hi) / 2;
            let below = match self.lasts[mid].cmp(&q) {
                Ordering::Equal => {
                    let f = &self.fences[mid];
                    cmp_gk(f.last_id, &f.last, id, key) == Ordering::Less
                }
                o => o == Ordering::Less,
            };
            if below {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }
    /// Upper bound on the entries (puts and point tombstones) a listing of `[first, end)` of one object visits in this
    /// run, capped at `cap`. It bounds the live keys of the range and the enumeration work of a point removal alike: a
    /// span of point tombstones costs a scan although it holds no live key. Both boundaries include their whole
    /// chunk, so entries of other objects may overestimate. Fence metadata alone answers two binary searches and a
    /// prefix subtraction: no chunk access or allocation. A saturated prefix returns `cap` rather than undercounting.
    pub(super) fn range_entry_upper_bound(
        &self,
        id: OmapId,
        first: &[u8],
        end: &[u8],
        cap: u64,
    ) -> u64 {
        if first >= end || cap == 0 {
            return 0;
        }
        debug_assert_eq!(self.entry_prefix.len(), self.fences.len());
        let lo = self.seek_chunk(id, first);
        let hi = self
            .fences
            .partition_point(|f| cmp_gk(f.first_id, &f.first, id, end) == Ordering::Less);
        if lo >= hi {
            return 0;
        }
        let total = self.entry_prefix[hi - 1];
        if total == u64::MAX {
            return cap;
        }
        let before = lo.checked_sub(1).map_or(0, |i| self.entry_prefix[i]);
        (total - before).min(cap)
    }
    /// The chunk that may hold `(id, key)`.
    #[inline]
    pub fn find_chunk(&self, id: OmapId, key: &[u8]) -> Option<usize> {
        let i = self.seek_chunk(id, key);
        // `seek_chunk` found the first chunk with `last >= (id, key)`
        (i < self.fences.len() && self.fences[i].starts_by(id, key)).then_some(i)
    }
    /// Meta extent pages `(blk, nblk)` holding payload bytes `[off, off + len)` (the read a section part needs; the
    /// same request for the same part, so a supplier keyed by extent finds it).
    fn meta_ext(&self, off: u32, len: u32) -> (u64, u32) {
        let (p0, p1) = (
            off as usize / BLK,
            (off as usize + len as usize).div_ceil(BLK),
        );
        // both fit: p1 - p0 <= one meta extent of <= u32::MAX bytes / BLK pages, well below u32::MAX
        (self.meta_blk + p0 as u64, (p1 - p0) as u32)
    }
    fn bloom_part(&self, i: usize) -> (u32, u32) {
        let f = &self.fences[i];
        (self.bloom_base + f.bloom_off * 8, f.bloom_nw * 8)
    }
    fn crcs_part(&self, i: usize) -> (u32, u32) {
        let f = &self.fences[i];
        (self.crc_base + f.crc_off * 4, f.nblk * 4)
    }
    /// Meta pages of chunk `i`'s bloom words, page crcs and original starts (moved-chunk read-ahead).
    pub fn detail_exts(&self, i: usize) -> [(u64, u32); 3] {
        let e = |(o, l)| self.meta_ext(o, l);
        [
            e(self.bloom_part(i)),
            e(self.crcs_part(i)),
            e(self.start_parts[i]),
        ]
    }
    /// Meta pages of chunk `i`'s page crcs (merge read-ahead of a rewritten chunk).
    pub fn crcs_ext(&self, i: usize) -> (u64, u32) {
        let (o, l) = self.crcs_part(i);
        self.meta_ext(o, l)
    }
    /// Payload bytes `[off, off + len)` of the meta extent through `rd`, the pages checked against [`RunMeta`]'s meta
    /// page crcs unless `rd` answers them as checked before.
    fn meta_bytes(
        &self,
        rd: &mut impl ChunkRead,
        (off, len): (u32, u32),
    ) -> Result<Bytes, StoreError> {
        let (blk, n) = self.meta_ext(off, len);
        let (b, ok) = rd.read_checked(blk, n)?;
        self.meta_check(blk, n, &b, ok)?;
        if !ok {
            rd.checked(blk, n);
        }
        let s = off as usize - (blk - self.meta_blk) as usize * BLK;
        Ok(b.slice(s..s + len as usize))
    }
    /// Meta pages `b` read as `[blk, blk + n)`: their length, and unless `ok` (checked before) their crcs against
    /// the resident meta page crcs.
    fn meta_check(&self, blk: u64, n: u32, b: &[u8], ok: bool) -> Result<(), StoreError> {
        let p0 = (blk - self.meta_blk) as usize;
        if b.len() != n as usize * BLK || p0 + n as usize > self.meta_crcs.len() {
            return Err(corrupt("meta page read length"));
        }
        if !ok {
            for (k, pg) in b.chunks(BLK).enumerate() {
                let at = blk + k as u64;
                if codec::blk_crc(at, pg) != self.meta_crcs[p0 + k] {
                    return Err(corrupt(&format!("meta page crc mismatch at blk {at}")));
                }
            }
        }
        Ok(())
    }
    /// The meta pages `(block, blocks)` holding chunk `i`'s bloom words: the request [`RunMeta::bloom_maybe`] reads.
    pub fn bloom_ext(&self, i: usize) -> (u64, u32) {
        let (off, len) = self.bloom_part(i);
        self.meta_ext(off, len)
    }
    /// Whether chunk `i`'s bloom filter may hold hash `h` ([`bloom::maybe`]), its meta pages lent by `rd`.
    pub fn bloom_maybe(
        &self,
        rd: &mut impl ChunkRead,
        i: usize,
        h: u64,
    ) -> Result<bool, StoreError> {
        let (off, len) = self.bloom_part(i);
        let (blk, n) = self.meta_ext(off, len);
        let s = off as usize - (blk - self.meta_blk) as usize * BLK;
        let (maybe, verified) = rd.with_checked(blk, n, |b, ok| {
            self.meta_check(blk, n, b, ok)
                .map(|()| (bloom::maybe(&b[s..s + len as usize], h), !ok))
        })??;
        if verified {
            rd.checked(blk, n);
        }
        Ok(maybe)
    }
    /// Chunk `i`'s bloom words (little endian u64, [`bloom::maybe`]).
    pub fn chunk_bloom(&self, rd: &mut impl ChunkRead, i: usize) -> Result<Bytes, StoreError> {
        self.meta_bytes(rd, self.bloom_part(i))
    }
    fn start_for(&self, i: usize, id: OmapId, key: &[u8]) -> (&ResidentStart, Option<usize>) {
        let f = &self.fences[i];
        let starts = &self.starts[f.st_off as usize..(f.st_off + f.st_n) as usize];
        let at = starts
            .partition_point(|s| {
                let (sid, shared, suffix) = s.separator(&self.start_keys, f);
                sid.cmp(&id).then_with(|| {
                    let n = shared.min(key.len());
                    f.first[..n].cmp(&key[..n]).then_with(|| {
                        if key.len() < shared {
                            Ordering::Greater
                        } else {
                            suffix.cmp(&key[shared..])
                        }
                    })
                }) != Ordering::Greater
            })
            .saturating_sub(1);
        (&starts[at], starts.get(at + 1).map(|s| s.pos as usize))
    }
    /// Chunk `i`'s page crcs (little endian u32 per page).
    pub fn chunk_crcs(&self, rd: &mut impl ChunkRead, i: usize) -> Result<Bytes, StoreError> {
        self.meta_bytes(rd, self.crcs_part(i))
    }
    /// Original page starts from CRC-verified metadata (fsck/tests, never scan seeks).
    pub fn page_starts(
        &self,
        rd: &mut impl ChunkRead,
        i: usize,
    ) -> Result<Vec<PageStart>, StoreError> {
        let b = self.meta_bytes(rd, self.start_parts[i])?;
        StartRecs(&b)
            .map(|r| {
                r.map(|r| PageStart {
                    page: r.page,
                    off: r.off,
                    id: r.id,
                    key: Bytes::copy_from_slice(r.key),
                    last: r.last,
                })
            })
            .collect()
    }
    /// Objects at the page boundaries of chunk `i` from the resident page starts (no IO): per page the identity of its
    /// search separator (at or below its first entry, above the previous page's last) and of its last entry. Every
    /// object of the chunk with an entry outside a page's interior appears here (adr 0782 am. 2 coverage estimate).
    pub fn page_boundary_ids(&self, i: usize) -> impl Iterator<Item = OmapId> + '_ {
        let f = &self.fences[i];
        self.starts[f.st_off as usize..(f.st_off + f.st_n) as usize]
            .iter()
            .flat_map(move |s| {
                let first = s.separator(&self.start_keys, f).0;
                let last = s.last(&self.start_keys, f).id();
                [first, last]
            })
    }
    /// Range tombstone of this run covering `(id, key)`.
    pub fn range_cover(&self, id: OmapId, key: &[u8]) -> Option<&RangeT> {
        ranges_find(&self.ranges, id, key)
    }
    /// Key span `(first, last)` of the run's entries (`None` for a run of range tombstones only).
    pub fn span(&self) -> (Option<Gk>, Option<Gk>) {
        (
            self.fences.first().map(|f| Gk {
                id: f.first_id,
                key: f.first.clone(),
            }),
            self.fences.last().map(|f| Gk {
                id: f.last_id,
                key: f.last.clone(),
            }),
        )
    }
    /// Data and meta extents `(blk, nblk)`.
    pub fn extents(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        self.fences
            .iter()
            .map(|f| (f.blk, f.nblk))
            .chain(std::iter::once((self.meta_blk, self.meta_nblk)))
    }
}

/// One encoded page start record (`page u32 | off u16 | id [20] | klen u32 | key | last id [20] | last key prefix u64`).
#[derive(Clone, Copy, Debug)]
pub struct StartRec<'a> {
    pub page: u32,
    pub off: u16,
    pub id: OmapId,
    pub key: &'a [u8],
    pub last: KeyPrefix,
}

impl StartRec<'_> {
    fn pos(&self) -> usize {
        self.page as usize * BLK + self.off as usize
    }
}

// Fixed bytes of each metadata record, excluding its key bytes.
const FENCE_FIXED: usize = 8 + 9 * 4 + ID_LEN + 4;
const RANGE_FIXED: usize = ID_LEN + 4 + 1 + 4;
const START_KEY: usize = 4 + 2 + ID_LEN + 4;
const START_LAST: usize = ID_LEN + 8;
const START_FIXED: usize = START_KEY + START_LAST;

fn le_u32(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes(b[p..p + 4].try_into().expect("4 bytes"))
}

fn le_u64(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes(b[p..p + 8].try_into().expect("8 bytes"))
}

/// The page start records of an encoded record list, in order; a truncated record is `Corrupt`.
#[derive(Debug)]
pub struct StartRecs<'a>(pub &'a [u8]);

impl<'a> Iterator for StartRecs<'a> {
    type Item = Result<StartRec<'a>, StoreError>;
    fn next(&mut self) -> Option<Self::Item> {
        let b = self.0;
        if b.is_empty() {
            return None;
        }
        if b.len() < START_FIXED {
            self.0 = &[];
            return Some(Err(corrupt("page start record")));
        }
        let klen = le_u32(b, START_KEY - 4) as usize;
        let end = START_FIXED + klen;
        if end > b.len() {
            self.0 = &[];
            return Some(Err(corrupt("page start record")));
        }
        let k = START_KEY + klen;
        let r = StartRec {
            page: le_u32(b, 0),
            off: u16::from_le_bytes([b[4], b[5]]),
            id: read_id(&b[6..]).expect("start id"),
            key: &b[START_KEY..k],
            last: KeyPrefix::new(
                read_id(&b[k..]).expect("start last id"),
                le_u64(b, k + ID_LEN),
            ),
        };
        self.0 = &b[end..];
        Some(Ok(r))
    }
}

/// Twelve fixed bytes, no padding. The variable data contains the two identity suffixes
/// relative to the fence's first identity, the separator key shared-prefix length and suffix, and last-key prefix XOR.
#[derive(Debug, PartialEq, Eq)]
struct ResidentStart {
    pos: u32,
    key_off: u32,
    key_end: u32,
}

impl ResidentStart {
    fn pos(&self) -> usize {
        self.pos as usize
    }
    /// Decode only for point gets with a straddling span; listing seeks need just the position.
    fn last(&self, bytes: &[u8], f: &Fence) -> KeyPrefix {
        let mut p = self.key_end as usize;
        let id = get_resident_id(bytes, &mut p, f.first_id);
        let prefix = key_prefix(&f.first) ^ get_var(bytes, &mut p).expect("resident last prefix");
        KeyPrefix::new(id, prefix)
    }
    fn separator<'a>(&self, bytes: &'a [u8], f: &Fence) -> (OmapId, usize, &'a [u8]) {
        let mut p = self.key_off as usize;
        let id = get_resident_id(bytes, &mut p, f.first_id);
        let shared = get_var(bytes, &mut p).expect("resident prefix") as usize;
        (id, shared, &bytes[p..self.key_end as usize])
    }
}

impl RunBody {
    /// A separator may move the search into the next page only above the previous page's
    /// last entry. The disk stores just its packed prefix: on a tie retain the full first
    /// key; otherwise its shortest prefix above that bound is safe. A common fence prefix
    /// is borrowed, so even the full-key fallback is small for rgw-style shared prefixes.
    fn push_start(&mut self, f: &Fence, r: StartRec<'_>, previous: Option<KeyPrefix>) {
        let len = match previous {
            None => r.key.len(),
            Some(last) if last.id() != r.id => 0,
            Some(last) => (1..=r.key.len().min(8))
                .find(|&n| pack(r.id, &r.key[..n]) > last)
                .unwrap_or(r.key.len()),
        };
        let key = &r.key[..len];
        let shared = key
            .iter()
            .zip(f.first.iter())
            .take_while(|(a, b)| a == b)
            .count();
        // table offsets of the meta payload: `finish` refuses a payload above u32::MAX
        let key_off = self.start_keys.len() as u32;
        put_resident_id(&mut self.start_keys, r.id, f.first_id);
        put_var(&mut self.start_keys, shared as u64);
        self.start_keys.extend_from_slice(&key[shared..]);
        let key_end = self.start_keys.len() as u32;
        put_resident_id(&mut self.start_keys, r.last.id(), f.first_id);
        put_var(&mut self.start_keys, r.last.prefix() ^ key_prefix(&f.first));
        // the position of a page start inside its chunk: the chunk is sealed at CHUNK_TARGET (64 KiB) plus at most one
        // entry, and `Fence::len` (u32) holds it on disk; the read path checks `r.pos() <= f.len` first
        self.starts.push(ResidentStart {
            pos: r.pos() as u32,
            key_off,
            key_end,
        });
    }
}

#[derive(Clone, Copy, Debug)]
struct Ent {
    /// Index of the identity segment in `Chunk::ids`.
    id: u32,
    koff: u32,
    klen: u32,
    voff: u32,
    /// `u32::MAX` = point tombstone.
    vlen: u32,
}

/// Parse an entry, updating the identity only when its tag changes it. Return the key
/// offset, key length, value tag (zero for a tombstone), and end offset. Keeping the
/// identity in the caller avoids copying it into and out of every parsed header.
#[inline]
fn parse_ent(
    b: &[u8],
    p: usize,
    base: &mut Option<OmapId>,
) -> Option<(usize, usize, usize, usize)> {
    let mut q = p + 1;
    match *b.get(p)? {
        0 => {
            base.as_ref()?;
        }
        1 => {
            let id = base.as_mut()?;
            id.onode = id.onode.checked_add(get_var(b, &mut q)?)?;
        }
        2 => {
            *base = Some(OmapId {
                pool: get_var(b, &mut q)?,
                hash: u32::try_from(get_var(b, &mut q)?).ok()?,
                onode: get_var(b, &mut q)?,
            });
        }
        _ => return None,
    }
    let klen = get_var(b, &mut q)? as usize;
    let vtag = get_var(b, &mut q)? as usize;
    let vl = vtag.saturating_sub(1);
    let end = q.checked_add(klen)?.checked_add(vl)?;
    (end <= b.len()).then_some((q, klen, vtag, end))
}

/// Decoded entries of a contiguous part of a chunk; keys and values are slices of the read buffer.
#[derive(Debug, Clone)]
pub struct Chunk {
    buf: Bytes,
    ents: Vec<Ent>,
    ids: Vec<OmapId>,
}

#[cfg(test)]
impl Chunk {
    /// A chunk without entries (cache tests).
    pub(crate) fn empty_for_tests() -> Chunk {
        Chunk {
            buf: Bytes::new(),
            ents: Vec::new(),
            ids: Vec::new(),
        }
    }
}

/// Verify the crcs of pages `first..` of chunk `i` (`crcs`: the chunk's page crcs) against `blocks`.
fn verify_pages(
    run: &RunMeta,
    i: usize,
    crcs: &[u8],
    first: usize,
    n: u32,
    blocks: &[u8],
) -> Result<(), StoreError> {
    let f = &run.fences[i];
    if blocks.len() != n as usize * BLK || (first + n as usize) * 4 > crcs.len() {
        return Err(corrupt("page read length"));
    }
    for (k, pg) in blocks.chunks(BLK).enumerate() {
        let b = f.blk + (first + k) as u64;
        if codec::blk_crc(b, pg) != le_u32(crcs, (first + k) * 4) {
            return Err(corrupt(&format!("page crc mismatch at blk {b}")));
        }
    }
    Ok(())
}

/// Pages `first..first + n` of chunk `i`, crcs verified unless the reader answers them as checked before. A data miss
/// requests the chunk's crc page in the same pass (both reads in flight at once).
fn read_pages(
    rd: &mut impl ChunkRead,
    run: &RunMeta,
    i: usize,
    first: usize,
    n: u32,
) -> Result<Bytes, StoreError> {
    let blk = run.fences[i].blk + first as u64;
    let (b, ok) = match rd.read_checked(blk, n) {
        Err(StoreError::Miss) => {
            // the verification after the data read needs them: request them now (a hit or a second queued read)
            let _ = run.chunk_crcs(rd, i);
            return Err(StoreError::Miss);
        }
        r => r?,
    };
    if b.len() != n as usize * BLK {
        return Err(corrupt("page read length"));
    }
    if !ok {
        let crcs = run.chunk_crcs(rd, i)?;
        verify_pages(run, i, &crcs, first, n, &b)?;
        rd.checked(blk, n);
    }
    Ok(b)
}

impl Chunk {
    /// Parse the entries of `buf[from..to]` up to and including the first one at or past `stop` (`(id, key)`): a
    /// bounded cursor ends on that entry and never looks further, so decoding the rest of the chunk is wasted work.
    /// `true` = every entry up to `to` was parsed.
    fn parse_until(
        buf: Bytes,
        from: usize,
        to: usize,
        stop: Option<(OmapId, &[u8])>,
    ) -> Result<(Chunk, bool), StoreError> {
        let mut ents = Vec::new();
        let mut ids = Vec::new();
        let mut p = from;
        let b = &buf[..to];
        let mut base = None;
        let mut page = from / BLK;
        while p < to {
            if p / BLK != page {
                base = None;
                page = p / BLK;
            }
            let (ko, kl, vtag, end) =
                parse_ent(b, p, &mut base).ok_or_else(|| corrupt("chunk entry"))?;
            let id = base.as_ref().expect("parsed identity");
            // offsets inside one chunk: it is sealed at CHUNK_TARGET (64 KiB) plus at most one entry, so all four are far
            // below u32::MAX (a chunk's length is the fence's u32 `len`)
            if b[p] != 0 && ids.last() != Some(id) {
                ids.push(*id);
            }
            ents.push(Ent {
                id: (ids.len() - 1) as u32,
                koff: ko as u32,
                klen: kl as u32,
                voff: (ko + kl) as u32,
                vlen: if vtag == 0 {
                    u32::MAX
                } else {
                    (vtag - 1) as u32
                },
            });
            p = end;
            if stop.is_some_and(|(sid, skey)| {
                cmp_gk(*id, &b[ko..ko + kl], sid, skey) != Ordering::Less
            }) {
                break;
            }
        }
        let complete = p >= to;
        Ok((Chunk { buf, ents, ids }, complete))
    }
    pub fn len(&self) -> usize {
        self.ents.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ents.is_empty()
    }
    #[inline]
    pub fn id(&self, i: usize) -> OmapId {
        *self.id_ref(i)
    }
    #[inline]
    pub fn same_id(&self, a: usize, b: usize) -> bool {
        self.ents[a].id == self.ents[b].id
    }
    #[inline]
    pub fn id_ref(&self, i: usize) -> &OmapId {
        &self.ids[self.ents[i].id as usize]
    }
    #[inline]
    pub fn key(&self, i: usize) -> &[u8] {
        let e = &self.ents[i];
        &self.buf[e.koff as usize..(e.koff + e.klen) as usize]
    }
    pub fn key_bytes(&self, i: usize) -> Bytes {
        let e = &self.ents[i];
        self.buf.slice(e.koff as usize..(e.koff + e.klen) as usize)
    }
    #[inline]
    pub fn is_tomb(&self, i: usize) -> bool {
        self.ents[i].vlen == u32::MAX
    }
    pub fn val_slice(&self, i: usize) -> Option<&[u8]> {
        let e = &self.ents[i];
        (e.vlen != u32::MAX).then(|| &self.buf[e.voff as usize..(e.voff + e.vlen) as usize])
    }
    pub fn val(&self, i: usize) -> Val {
        let e = &self.ents[i];
        (e.vlen != u32::MAX).then(|| self.buf.slice(e.voff as usize..(e.voff + e.vlen) as usize))
    }
    /// First index with `(id, key) >= target` (`excl`: `>`).
    pub fn seek(&self, id: OmapId, key: &[u8], excl: bool) -> usize {
        self.ents.partition_point(|e| {
            let c = cmp_gk(
                self.ids[e.id as usize],
                &self.buf[e.koff as usize..(e.koff + e.klen) as usize],
                id,
                key,
            );
            c == Ordering::Less || (excl && c == Ordering::Equal)
        })
    }
}

/// Read and decode all of chunk `i` of `run` (merge input), verifying every page crc and the entry count.
pub fn load_chunk(rd: &mut impl ChunkRead, run: &RunMeta, i: usize) -> Result<Chunk, StoreError> {
    load_chunk_until(rd, run, i, None)
}

/// [`load_chunk`] for a bounded cursor: every page crc is verified, entries are decoded only up to the first one at
/// or past `stop` ([`Chunk::parse_until`]); the entry count is checked when the whole chunk was decoded.
pub fn load_chunk_until(
    rd: &mut impl ChunkRead,
    run: &RunMeta,
    i: usize,
    stop: Option<(OmapId, &[u8])>,
) -> Result<Chunk, StoreError> {
    let f = &run.fences[i];
    let b = read_pages(rd, run, i, 0, f.nblk)?;
    let (c, complete) = Chunk::parse_until(b, 0, f.len as usize, stop)?;
    if complete && c.len() != f.n as usize {
        return Err(corrupt("chunk entry count"));
    }
    Ok(c)
}

/// Read chunk `i` from its last page start `<= (id, key)` to the chunk end (a listing seek: pages before the start are
/// not read) and decode it up to the first entry at or past `stop` ([`Chunk::parse_until`]; `None`: to the chunk end).
pub fn load_from(
    rd: &mut impl ChunkRead,
    run: &RunMeta,
    i: usize,
    id: OmapId,
    key: &[u8],
    stop: Option<(OmapId, &[u8])>,
) -> Result<Chunk, StoreError> {
    let f = &run.fences[i];
    let (st, _) = run.start_for(i, id, key);
    let pg = st.pos() / BLK;
    if pg >= f.nblk as usize || st.pos() > f.len as usize {
        return Err(corrupt("page start beyond the chunk"));
    }
    let b = read_pages(rd, run, i, pg, f.nblk - pg as u32)?;
    Ok(Chunk::parse_until(b, st.pos() % BLK, f.len as usize - pg * BLK, stop)?.0)
}

/// Point lookup of `(id, key)` in chunk `i`: one read of the page of the last page start `<= key`. The last entry
/// starting in that page may straddle its end; its packed key ([`PageStart::last`]) decides before the read whether the
/// key lies before it (the page alone), may be it (the pages up to the next page start) or lies after it (absent: the
/// next page start's key is greater). `Some(val)` = the run holds an entry (value or point tombstone).
pub fn get_in_chunk(
    rd: &mut impl ChunkRead,
    run: &RunMeta,
    i: usize,
    id: OmapId,
    key: &[u8],
) -> Result<Option<Val>, StoreError> {
    let f = &run.fences[i];
    let (st, next) = run.start_for(i, id, key);
    let pg = st.pos() / BLK;
    let span_end = next.unwrap_or(f.len as usize);
    if pg >= f.nblk as usize || span_end < pg * BLK + st.pos() % BLK || span_end > f.len as usize {
        return Err(corrupt("page start beyond the chunk"));
    }
    // Byte span (relative to the page) of the entries from this page start up to the next one.
    let span = span_end - pg * BLK;
    let mut end = span;
    if span > BLK {
        match pack(id, key).cmp(&st.last(&run.start_keys, f)) {
            Ordering::Less => end = BLK,
            Ordering::Greater => return Ok(None),
            Ordering::Equal => {}
        }
    }
    let b = read_pages(rd, run, i, pg, end.div_ceil(BLK) as u32)?;
    let bb = &b[..end];
    let mut p = st.pos() % BLK;
    if bb.get(p) != Some(&2) {
        return Err(corrupt("page start identity"));
    }
    let mut base = None;
    while p < end {
        let Some((ko, kl, vtag, next)) = parse_ent(bb, p, &mut base) else {
            // a one-page read ends inside the straddling entry, which is greater than the key
            return if end < span {
                Ok(None)
            } else {
                Err(corrupt("page span entry"))
            };
        };
        match cmp_gk(base.expect("parsed identity"), &bb[ko..ko + kl], id, key) {
            Ordering::Less => p = next,
            Ordering::Equal => {
                return Ok(Some(
                    (vtag != 0).then(|| b.slice(ko + kl..ko + kl + vtag - 1)),
                ));
            }
            Ordering::Greater => return Ok(None),
        }
    }
    Ok(None)
}

/// Streaming run writer shared by flush and merge: entries in ascending order, sealed chunk by chunk (one chunk of
/// staging), moved chunks by reference, range tombstones; [`RunBuilder::finish`] writes the meta extent.
///
/// Memory: besides the open chunk the builder holds the run's page start records, page crcs and bloom words until the
/// finish writes them ([`RunBuilder::meta_bytes`], charged against the run cache share by the owner).
#[derive(Debug)]
pub struct RunBuilder {
    cur: Vec<u8>,
    cur_n: u32,
    cur_tombs: u32,
    cur_last: (OmapId, usize, usize),
    /// The open chunk's page start records begin at `starts[cur_st..]`; `cur_st_n` of them; the `last` field of the
    /// newest one is at `starts[cur_last_at..]`.
    cur_st: usize,
    cur_st_n: u32,
    cur_last_at: usize,
    /// Page of the newest page start of the open chunk (`u32::MAX`: none yet).
    cur_page: u32,
    cur_hashes: Vec<u64>,
    /// CRC state of `cur_last.0`, reused within an object.
    cur_seed: u32,
    last: Option<(OmapId, Bytes)>,
    meta: RunBody,
    /// Incremental fence key RAM, avoiding a scan of all output chunks each owner round.
    fence_keys: usize,
    range_keys: usize,
    /// Encoded page start records of the sealed and moved chunks (and the open one), page crcs, bloom words.
    starts: Vec<u8>,
    n_starts: u32,
    page_crcs: Vec<u32>,
    bloom: Vec<u64>,
    /// Payload bytes of the sealed and moved chunks.
    sealed: u64,
    /// Blocks written by this builder (moved chunks excluded).
    pub written_blocks: u64,
    /// Sketch of the entries pushed so far, with the sketches of the runs chunks were moved from (a superset of the
    /// moved chunks' keys: distinct keys are overstated, overwrites understated), covering `sk_entries` entries; a chunk
    /// moved from a run without a sketch is left out of both.
    sk: Sketch,
    sk_entries: u64,
    /// Test coverage for chunks with no sampled keys.
    #[cfg(test)]
    omit_sketch: bool,
}

impl Default for RunBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl RunBuilder {
    pub fn new() -> RunBuilder {
        RunBuilder {
            cur: Vec::with_capacity(super::CHUNK_TARGET + BLK),
            cur_n: 0,
            cur_tombs: 0,
            cur_last: (OmapId::MIN, 0, 0),
            cur_st: 0,
            cur_st_n: 0,
            cur_last_at: 0,
            cur_page: u32::MAX,
            cur_hashes: Vec::new(),
            cur_seed: 0,
            last: None,
            meta: RunBody::default(),
            fence_keys: 0,
            range_keys: 0,
            starts: Vec::new(),
            n_starts: 0,
            page_crcs: Vec::new(),
            bloom: Vec::new(),
            sealed: 0,
            written_blocks: 0,
            sk: Sketch::default(),
            sk_entries: 0,
            #[cfg(test)]
            omit_sketch: OMIT_SKETCH.with(|c| c.get()),
        }
    }

    fn check_order(&self, id: OmapId, key: &[u8]) {
        debug_assert!(
            self.last
                .as_ref()
                .is_none_or(|(li, lk)| cmp_gk(*li, lk, id, key) == Ordering::Less),
            "run entries out of order"
        );
    }

    /// Heap bytes the builder holds: the open chunk, the run's page starts, crcs and bloom words, its fences.
    pub fn meta_bytes(&self) -> usize {
        self.cur.capacity()
            + self.cur_hashes.capacity() * 8
            + self.starts.capacity()
            + self.page_crcs.capacity() * 4
            + self.bloom.capacity() * 8
            + self.meta.ram_with_keys(self.fence_keys, self.range_keys)
            + sketch::REGS
    }

    /// Append one entry (strictly ascending).
    pub fn push(
        &mut self,
        sink: &mut impl BlockSink,
        id: OmapId,
        key: &[u8],
        val: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let base = (self.cur_page == (self.cur.len() / BLK) as u32).then_some(self.cur_last.0);
        let mut need = identity_len(id, base)
            + var_len(key.len() as u64)
            + var_len(val.map_or(0, |v| v.len() as u64 + 1))
            + key.len()
            + val.map_or(0, |v| v.len());
        // Cut at object boundaries after 4 KiB of payload. Smaller objects may share a chunk, avoiding
        // one allocation/fence per tiny object; larger tails stop spanning unrelated cold objects.
        let object_cut = self.cur_last.0 != id && self.cur.len() >= super::CHUNK_TARGET / 16;
        // Seal when the chunk would exceed the target or no longer fit the largest extent the sink can lease: a
        // fragmented region yields 4..16-block chunks instead of failing the 16-block request (adr 0610 am. 5).
        let blocks_after = (self.cur.len() + need).div_ceil(BLK) as u32;
        if self.cur_n > 0
            && (object_cut
                || self.cur.len() + need > super::CHUNK_TARGET
                || blocks_after > sink.room())
        {
            self.seal(sink)?;
            // A new chunk starts with a full identity, even when the old page used a delta.
            need += identity_len(id, None) - identity_len(id, base);
        }
        if cfg!(debug_assertions) {
            self.check_order(id, key);
            self.last = Some((id, Bytes::copy_from_slice(key)));
        }
        let pos = self.cur.len();
        let page = (pos / BLK) as u32;
        let base = (self.cur_page == page).then_some(self.cur_last.0);
        if self.cur_page != page {
            self.cur_page = page;
            let s = &mut self.starts;
            s.extend_from_slice(&page.to_le_bytes());
            s.extend_from_slice(&((pos % BLK) as u16).to_le_bytes());
            s.extend_from_slice(&id.to_be_bytes());
            s.extend_from_slice(&(key.len() as u32).to_le_bytes());
            s.extend_from_slice(key);
            self.cur_last_at = s.len();
            s.extend_from_slice(&[0; START_LAST]);
            self.cur_st_n += 1;
        }
        let prefix = key_prefix(key);
        let at = self.cur_last_at;
        // The page's last identity only changes on an object boundary (or a new page).
        if base != Some(id) {
            self.starts[at..at + ID_LEN].copy_from_slice(&id.to_be_bytes());
        }
        self.starts[at + ID_LEN..at + START_LAST].copy_from_slice(&prefix.to_le_bytes());
        let c = &mut self.cur;
        put_identity(c, id, base);
        put_var(c, key.len() as u64);
        put_var(c, val.map_or(0, |v| v.len() as u64 + 1));
        let ko = c.len();
        c.extend_from_slice(key);
        if let Some(v) = val {
            c.extend_from_slice(v);
        } else {
            self.cur_tombs += 1;
        }
        debug_assert_eq!(c.len() - pos, need);
        if self.cur_n == 0 || self.cur_last.0 != id {
            self.cur_seed = bloom::seed(id);
            self.cur_last.0 = id;
        }
        self.cur_last.1 = ko;
        self.cur_last.2 = key.len();
        self.cur_n += 1;
        let h = bloom::hash_seeded(self.cur_seed, key);
        self.cur_hashes.push(h);
        self.sk.add(h);
        self.sk_entries += 1;
        Ok(())
    }

    /// Seal the open chunk (if any).
    pub fn seal(&mut self, sink: &mut impl BlockSink) -> Result<(), StoreError> {
        if self.cur_n == 0 {
            return Ok(());
        }
        let (lid, lo, ll) = self.cur_last;
        let len = self.cur.len();
        let nblk = len.div_ceil(BLK) as u32;
        let blk = sink.alloc(nblk)?;
        let mut data =
            std::mem::replace(&mut self.cur, Vec::with_capacity(super::CHUNK_TARGET + BLK));
        let last = Bytes::copy_from_slice(&data[lo..lo + ll]);
        data.resize(nblk as usize * BLK, 0);
        let crc_off = self.page_crcs.len() as u32;
        self.page_crcs.extend(page_crcs(blk, &data));
        let nw = bloom::words_for(self.cur_n as usize);
        let off = self.bloom.len();
        self.bloom.resize(off + nw, 0);
        for h in self.cur_hashes.drain(..) {
            bloom::add(&mut self.bloom[off..off + nw], h);
        }
        let first = StartRecs(&self.starts[self.cur_st..])
            .next()
            .expect("an open chunk has a page start")
            .expect("own record");
        let (first_id, first) = (first.id, Bytes::copy_from_slice(first.key));
        self.fence_keys += first.len() + last.len();
        self.meta.push_fence(Fence {
            first_id,
            first,
            last_id: lid,
            last,
            blk,
            nblk,
            len: len as u32,
            n: self.cur_n,
            tombs: self.cur_tombs,
            bloom_off: off as u32,
            bloom_nw: nw as u32,
            st_off: self.n_starts,
            st_n: self.cur_st_n,
            crc_off,
        });
        self.n_starts += self.cur_st_n;
        self.cur_st = self.starts.len();
        self.cur_st_n = 0;
        self.cur_page = u32::MAX;
        self.sealed += len as u64;
        self.meta.entries += self.cur_n as u64;
        self.meta.tombs += self.cur_tombs as u64;
        sink.write(blk, data, &self.page_crcs[crc_off as usize..])?;
        sink.chunk(nblk);
        self.written_blocks += nblk as u64;
        self.cur_n = 0;
        self.cur_tombs = 0;
        Ok(())
    }

    /// Append chunk `i` of `src` by reference (no rewrite): fetch original starts, bloom words and page crcs
    /// from `src`'s meta extent (a [`StoreError::Miss`] leaves the builder as it was after the seal of the open
    /// chunk; retry). Ascending order with the entries around it.
    pub fn push_moved(
        &mut self,
        sink: &mut (impl BlockSink + ChunkRead),
        src: &RunMeta,
        i: usize,
    ) -> Result<(), StoreError> {
        self.seal(sink)?;
        // All requested before any error returns, so a supplier gets every missing part in one round.
        let bl = src.chunk_bloom(sink, i);
        let cr = src.chunk_crcs(sink, i);
        let starts = src.meta_bytes(sink, src.start_parts[i]);
        let (bl, cr, starts) = (bl?, cr?, starts?);
        let mut f = src.fences[i].clone();
        if cfg!(debug_assertions) {
            self.check_order(f.first_id, &f.first);
            self.last = Some((f.last_id, f.last.clone()));
        }
        f.bloom_off = self.bloom.len() as u32;
        self.bloom
            .extend(bl.as_chunks::<8>().0.iter().map(|w| u64::from_le_bytes(*w)));
        f.st_off = self.n_starts;
        self.starts.extend_from_slice(&starts);
        self.n_starts += f.st_n;
        self.cur_st = self.starts.len();
        f.crc_off = self.page_crcs.len() as u32;
        self.page_crcs
            .extend(cr.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)));
        self.meta.entries += f.n as u64;
        self.meta.tombs += f.tombs as u64;
        self.sealed += f.len as u64;
        let n = f.n;
        self.fence_keys += f.first.len() + f.last.len();
        self.meta.push_fence(f);
        // the moved chunk's keys are not read: take its whole source run's sketch (union is idempotent); a source without
        // one leaves the chunk out of the sketch and its count
        if let Some(o) = &src.sketch {
            self.sk.union(o);
            self.sk_entries += u64::from(n);
        }
        Ok(())
    }

    /// Add a range tombstone (any order; coalesced).
    pub fn add_range(&mut self, r: RangeT) {
        let (removed, added) = super::ranges_add_delta(&mut self.meta.ranges, r);
        self.range_keys = self.range_keys - removed + added;
    }

    /// Payload bytes pushed or moved so far.
    pub fn bytes(&self) -> u64 {
        self.sealed + self.cur.len() as u64
    }

    /// Chunks sealed or moved so far.
    pub fn chunks(&self) -> usize {
        self.meta.fences.len()
    }

    /// Nothing pushed, moved or added.
    pub fn is_empty(&self) -> bool {
        self.cur_n == 0 && self.meta.fences.is_empty() && self.meta.ranges.is_empty()
    }

    /// Seal, write the meta extent, wait for durability; returns the run's resident metadata and the blocks written.
    ///
    /// A failed allocation leaves the builder unchanged (the caller may retry the finish).
    pub fn finish(
        &mut self,
        sink: &mut impl BlockSink,
        run_id: u64,
        lsn_lo: u64,
        lsn_hi: u64,
    ) -> Result<(RunMeta, u64), StoreError> {
        self.seal(sink)?;
        let m = &self.meta;
        let fence_bytes: usize = m.fences.iter().map(|f| FENCE_FIXED + f.last.len()).sum();
        let range_bytes: usize = m
            .ranges
            .iter()
            .map(|r| RANGE_FIXED + r.first.len() + r.end.as_ref().map_or(0, |e| e.len()))
            .sum();
        let plen = 68
            + fence_bytes
            + self.starts.len()
            + self.page_crcs.len() * 4
            + range_bytes
            + self.bloom.len() * 8
            + SKETCH_SECTION;
        // The trailer's payload length and every table offset in it are u32 in the format: a run whose metadata
        // outgrows that cannot be encoded (the tables would be written truncated), so refuse it instead.
        if plen > u32::MAX as usize {
            return Err(StoreError::Invalid(
                "run meta exceeds the format's u32 tables",
            ));
        }
        let nblk = (plen + TRAILER).div_ceil(BLK) as u32;
        let blk = sink.alloc(nblk)?;
        let mut e = Enc::new();
        e.b.reserve_exact(nblk as usize * BLK);
        e.u64(META_MAGIC)
            .u64(run_id)
            .u64(lsn_lo)
            .u64(lsn_hi)
            .u32(m.fences.len() as u32)
            .u32(self.n_starts)
            .u32(self.page_crcs.len() as u32)
            .u32(m.ranges.len() as u32)
            .u32(self.bloom.len() as u32)
            .u64(m.entries)
            .u64(m.tombs);
        for f in &m.fences {
            e.u64(f.blk)
                .u32(f.nblk)
                .u32(f.len)
                .u32(f.n)
                .u32(f.tombs)
                .u32(f.bloom_off)
                .u32(f.bloom_nw)
                .u32(f.st_off)
                .u32(f.st_n)
                .u32(f.crc_off)
                .bytes(&f.last_id.to_be_bytes())
                .u32(f.last.len() as u32)
                .bytes(&f.last);
        }
        let start_base = e.b.len() as u32;
        e.bytes(&self.starts);
        let crc_base = e.b.len() as u32;
        for c in &self.page_crcs {
            e.u32(*c);
        }
        for r in &m.ranges {
            e.bytes(&r.id.to_be_bytes())
                .u32(r.first.len() as u32)
                .bytes(&r.first);
            match &r.end {
                Some(x) => e.u8(1).u32(x.len() as u32).bytes(x),
                None => e.u8(0).u32(0),
            };
        }
        let bloom_base = e.b.len() as u32;
        for w in &self.bloom {
            e.u64(*w);
        }
        // a copy: a refused write leaves the builder as it was for a retried finish
        let sk = self.sk_entries > 0;
        #[cfg(test)]
        let sk = sk && !self.omit_sketch;
        let sk = sk.then(|| self.sk.clone());
        match &sk {
            Some(s) => e.u64(self.sk_entries).bytes(s.bytes()),
            None => e.u64(0).bytes(&[0; sketch::REGS]),
        };
        debug_assert_eq!(e.b.len(), plen);
        let pcrc = codec::blk_crc(blk, &e.b);
        e.pad_to(nblk as usize * BLK - TRAILER);
        let t0 = e.b.len();
        e.u32(plen as u32).u32(pcrc).u32(TRAILER_MAGIC);
        let tcrc = codec::crc(&e.b[t0..]);
        e.u32(tcrc);
        let crcs: Vec<u32> = page_crcs(blk, &e.b).collect();
        sink.write(blk, e.b, &crcs)?;
        sink.sync()?;
        let mut body = std::mem::take(&mut self.meta);
        self.fence_keys = 0;
        self.range_keys = 0;
        let mut recs = StartRecs(&self.starts);
        for i in 0..body.fences.len() {
            let f = body.fences[i].clone();
            let begin = self.starts.len() - recs.0.len();
            let mut previous = None;
            for _ in 0..f.st_n {
                let r = recs.next().expect("builder start")?;
                body.push_start(&f, r, previous);
                previous = Some(r.last);
            }
            body.start_parts.push((
                start_base + begin as u32,
                (self.starts.len() - recs.0.len() - begin) as u32,
            ));
        }
        // CRCs and bloom stay on demand; encoded starts are replaced by the compact decoded table.
        self.starts = Vec::new();
        self.page_crcs = Vec::new();
        self.bloom = Vec::new();
        self.n_starts = 0;
        self.cur_st = 0;
        body.crc_base = crc_base;
        body.bloom_base = bloom_base;
        body.meta_crcs = crcs;
        body.sketch_entries = if sk.is_some() { self.sk_entries } else { 0 };
        body.sketch = sk;
        self.sk = Sketch::default();
        self.sk_entries = 0;
        body.shrink();
        let m = RunMeta {
            id: run_id,
            lsn_lo,
            lsn_hi,
            body: Arc::new(body),
            meta_blk: blk,
            meta_nblk: nblk,
            meta_crc: pcrc,
            place: Place::default(),
        };
        Ok((m, self.written_blocks + nblk as u64))
    }
}

/// Mount: read and verify the meta extent of a run described by the manifest (`meta_crc` must match); the resident
/// starts are decoded once from this CRC-verified buffer; crcs and bloom words stay on demand.
pub fn load_meta(
    rd: &mut impl ChunkRead,
    blk: u64,
    nblk: u32,
    meta_crc: u32,
) -> Result<RunMeta, StoreError> {
    let b = rd.read(blk, nblk)?;
    if b.len() != nblk as usize * BLK || b.len() < TRAILER {
        return Err(corrupt("meta extent length"));
    }
    let t = &b[b.len() - TRAILER..];
    let mut d = Dec::new(t);
    let (plen, pcrc, magic, tcrc) = (
        d.u32().unwrap() as usize,
        d.u32().unwrap(),
        d.u32().unwrap(),
        d.u32().unwrap(),
    );
    if magic != TRAILER_MAGIC || codec::crc(&t[..12]) != tcrc || plen > b.len() - TRAILER {
        return Err(corrupt(&format!("meta trailer at blk {blk}")));
    }
    let p = &b[..plen];
    if codec::blk_crc(blk, p) != pcrc || pcrc != meta_crc {
        return Err(corrupt(&format!("meta crc at blk {blk}")));
    }
    let bad = || corrupt("meta decode");
    let mut d = Dec::new(p);
    if d.u64().ok_or_else(bad)? != META_MAGIC {
        return Err(bad());
    }
    let (id, lsn_lo, lsn_hi) = (
        d.u64().ok_or_else(bad)?,
        d.u64().ok_or_else(bad)?,
        d.u64().ok_or_else(bad)?,
    );
    let mut m = RunBody::default();
    let nf = d.u32().ok_or_else(bad)? as usize;
    let ns = d.u32().ok_or_else(bad)? as usize;
    let nc = d.u32().ok_or_else(bad)? as usize;
    let nr = d.u32().ok_or_else(bad)? as usize;
    let nw = d.u32().ok_or_else(bad)? as usize;
    m.entries = d.u64().ok_or_else(bad)?;
    m.tombs = d.u64().ok_or_else(bad)?;
    let key = |d: &mut Dec| -> Result<Bytes, StoreError> {
        let n = d.u32().ok_or_else(bad)? as usize;
        Ok(Bytes::copy_from_slice(d.bytes(n).ok_or_else(bad)?))
    };
    m.fences.reserve_exact(nf.min(plen / FENCE_FIXED));
    // every chunk's part of a section follows the previous chunk's (the builder appends in chunk order)
    let (mut st_at, mut crc_at, mut bloom_at) = (0u32, 0u32, 0u32);
    for _ in 0..nf {
        let blk = d.u64().ok_or_else(bad)?;
        let mut v = [0u32; 9];
        for x in &mut v {
            *x = d.u32().ok_or_else(bad)?;
        }
        let last_id = read_id(d.bytes(ID_LEN).ok_or_else(bad)?).ok_or_else(bad)?;
        let last = key(&mut d)?;
        let f = Fence {
            first_id: OmapId::MIN,
            first: Bytes::new(),
            last_id,
            last,
            blk,
            nblk: v[0],
            len: v[1],
            n: v[2],
            tombs: v[3],
            bloom_off: v[4],
            bloom_nw: v[5],
            st_off: v[6],
            st_n: v[7],
            crc_off: v[8],
        };
        if f.st_off != st_at
            || f.crc_off != crc_at
            || f.bloom_off != bloom_at
            || f.st_n == 0
            || f.nblk == 0
            || f.bloom_nw == 0
            || !(f.bloom_nw as usize).is_multiple_of(bloom::BLOCK_WORDS)
            || f.tombs > f.n
            || f.len as usize > f.nblk as usize * BLK
        {
            return Err(bad());
        }
        st_at = st_at.checked_add(f.st_n).ok_or_else(bad)?;
        crc_at = crc_at.checked_add(f.nblk).ok_or_else(bad)?;
        bloom_at = bloom_at.checked_add(f.bloom_nw).ok_or_else(bad)?;
        m.push_fence(f);
    }
    if st_at as usize != ns || crc_at as usize != nc || bloom_at as usize != nw {
        return Err(bad());
    }
    // Decode starts from the payload checked above against the manifest CRC, retaining no slices of it.
    let st_base = d.pos as u32;
    let starts = d.bytes(p.len() - d.pos).ok_or_else(bad)?;
    let mut at = 0usize;
    for i in 0..m.fences.len() {
        let mut f = m.fences[i].clone();
        let begin = at;
        let mut previous = None;
        let mut recs = StartRecs(&starts[at..]);
        for k in 0..f.st_n {
            let before = recs.0.len();
            let r = recs.next().ok_or_else(bad)??;
            if r.page >= f.nblk || r.off as usize >= BLK || r.pos() > f.len as usize {
                return Err(bad());
            }
            if k == 0 {
                f.first_id = r.id;
                f.first = Bytes::copy_from_slice(r.key);
            }
            m.push_start(&f, r, previous);
            previous = Some(r.last);
            at += before - recs.0.len();
        }
        m.start_parts
            .push((st_base + begin as u32, (at - begin) as u32));
        m.fences[i] = f;
    }
    let mut d = Dec::new(&p[st_base as usize + at..]);
    m.crc_base = st_base + at as u32;
    d.bytes(nc * 4).ok_or_else(bad)?;
    for _ in 0..nr {
        let id = read_id(d.bytes(ID_LEN).ok_or_else(bad)?).ok_or_else(bad)?;
        let first = key(&mut d)?;
        let has = d.u8().ok_or_else(bad)?;
        let end = key(&mut d)?;
        m.ranges.push(RangeT {
            id,
            first,
            end: (has == 1).then_some(end),
        });
    }
    m.bloom_base = (plen - d.left()) as u32;
    if d.left() != nw * 8 + SKETCH_SECTION {
        return Err(bad());
    }
    d.bytes(nw * 8).ok_or_else(bad)?;
    let n = d.u64().ok_or_else(bad)?;
    let regs = d.bytes(sketch::REGS).ok_or_else(bad)?;
    if n > m.entries {
        return Err(bad());
    }
    m.sketch = match n {
        0 if regs.iter().all(|&r| r == 0) => None,
        0 => return Err(bad()),
        _ => Some(Sketch::from_bytes(regs).ok_or_else(bad)?),
    };
    m.sketch_entries = n;
    m.meta_crcs = page_crcs(blk, &b).collect();
    m.shrink();
    Ok(RunMeta {
        id,
        lsn_lo,
        lsn_hi,
        body: Arc::new(m),
        meta_blk: blk,
        meta_nblk: nblk,
        meta_crc,
        place: Place::default(),
    })
}

#[cfg(test)]
mod range_bound_tests {
    #[test]
    fn packed_order_matches_fields() {
        assert!(size_of::<super::Ent>() <= 24);
        use super::*;
        let mut ids = Vec::new();
        for pool in [0, 1, u64::MAX] {
            for hash in [0, 1, u32::MAX] {
                for onode in [0, 1, u32::MAX as u64, 1 << 32, u64::MAX] {
                    ids.push(OmapId { pool, hash, onode });
                }
            }
        }
        let mut seed = 42u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..256 {
            ids.push(OmapId {
                pool: next(),
                hash: next() as u32,
                onode: next(),
            });
        }
        let keys: &[&[u8]] = &[
            b"",
            b"a",
            b"a\0",
            b"abcdefgh",
            b"abcdefgh\0",
            b"abcdefghz",
            b"abcdefgi",
            b"\xff",
        ];
        for &a in &ids {
            for &b in &ids {
                let expected = (a.pool, a.hash, a.onode).cmp(&(b.pool, b.hash, b.onode));
                assert_eq!(a.cmp(&b), expected);
                for &ak in keys {
                    for &bk in keys {
                        let want = expected.then_with(|| ak.cmp(bk));
                        let packed = pack(a, ak);
                        assert_eq!(packed.id(), a);
                        assert_eq!(packed.prefix(), key_prefix(ak));
                        assert_eq!(packed.cmp(&pack(b, bk)).then_with(|| ak.cmp(bk)), want);
                        assert_eq!(cmp_gk(a, ak, b, bk), want);
                    }
                }
            }
        }
    }

    use super::*;
    use crate::olsm::labdev::MemBlocks;

    #[test]
    fn identity_tags_round_trip_and_reject_corruption() {
        let ids = [
            OmapId::MIN,
            OmapId::MIN,
            OmapId::from_parts(0, 0, 127),
            OmapId::from_parts(0, 0, u64::MAX),
            OmapId::from_parts(0, 1, 0),
            OmapId::from_parts(u64::MAX, u32::MAX, u64::MAX),
        ];
        let mut base = None;
        for id in ids {
            let mut b = Vec::new();
            put_identity(&mut b, id, base);
            assert_eq!(b.len(), identity_len(id, base));
            b.extend_from_slice(&[1, 2, b'k', b'v']);
            let (ko, kl, vtag, end) = parse_ent(&b, 0, &mut base).unwrap();
            let got = base.unwrap();
            assert_eq!((got, kl, vtag, end), (id, 1, 2, b.len()));
            assert_eq!(b[ko], b'k');
        }
        for tag in 3..=255 {
            assert!(parse_ent(&[tag, 0, 0], 0, &mut base).is_none());
        }
        for bytes in [&[0, 0, 0][..], &[1, 1, 0, 0][..]] {
            assert!(parse_ent(bytes, 0, &mut None).is_none());
        }
        assert!(
            parse_ent(&[1, 1, 0, 0], 0, &mut base).is_none(),
            "delta overflow"
        );
        assert!(parse_ent(&[2, 128], 0, &mut None).is_none());
    }

    #[test]
    fn checked_reads_reject_short_buffers_and_page_start_deltas() {
        struct BadRead<'a> {
            dev: &'a mut MemBlocks,
            tag: Option<u8>,
            short: bool,
        }
        impl ChunkRead for BadRead<'_> {
            fn read(&mut self, blk: u64, n: u32) -> Result<Bytes, StoreError> {
                self.dev.read(blk, n)
            }
            fn read_checked(&mut self, blk: u64, n: u32) -> Result<(Bytes, bool), StoreError> {
                let mut b = self.dev.read(blk, n)?.to_vec();
                if self.short {
                    b.truncate(b.len() - BLK);
                }
                if let Some(tag) = self.tag {
                    b[0] = tag;
                }
                Ok((b.into(), true))
            }
        }
        let mut dev = MemBlocks::new();
        let mut w = RunBuilder::new();
        let id = OmapId::test(1);
        w.push(&mut dev, id, b"a", Some(&vec![7; BLK * 2])).unwrap();
        let (run, _) = w.finish(&mut dev, 1, 1, 1).unwrap();
        for (tag, short) in [(Some(0), false), (Some(1), false), (None, true)] {
            let mut rd = BadRead {
                dev: &mut dev,
                tag,
                short,
            };
            assert!(matches!(
                get_in_chunk(&mut rd, &run, 0, id, b""),
                Err(StoreError::Corrupt(_))
            ));
        }
    }

    #[test]
    fn object_cut_minimum_is_encoded_payload() {
        let minimum = super::super::CHUNK_TARGET / 16;
        for payload in [minimum - 1, minimum] {
            let mut d = MemBlocks::new();
            let mut w = RunBuilder::new();
            let first = OmapId::test(1);
            // One-byte key and a two-byte encoded value length at this size.
            let overhead = identity_len(first, None) + 1 + 2 + 1;
            w.push(&mut d, first, b"a", Some(&vec![7; payload - overhead]))
                .unwrap();
            assert_eq!(w.cur.len(), payload);
            w.push(&mut d, OmapId::test(2), b"b", Some(b"v")).unwrap();
            let (run, _) = w.finish(&mut d, 1, 1, 1).unwrap();
            assert_eq!(run.fences.len(), if payload < minimum { 1 } else { 2 });
        }
    }

    #[test]
    fn builder_fence_ram_matches_full_scan_after_seals_and_moves() {
        let mut d = MemBlocks::new();
        let mut w = RunBuilder::new();
        let check = |w: &RunBuilder| {
            assert_eq!(
                w.meta.ram_with_keys(w.fence_keys, w.range_keys),
                w.meta.ram()
            );
        };
        check(&w);
        for i in 0..24u64 {
            w.push(&mut d, OmapId::test(1), &i.to_be_bytes(), Some(&[7; BLK]))
                .unwrap();
            w.seal(&mut d).unwrap();
            check(&w);
        }
        for (first, end) in [
            (b"a".as_slice(), Some(b"c".as_slice())),
            (b"b", Some(b"d".as_slice())),
            (b"z", None),
            (b"c", Some(b"zz".as_slice())), // Replace multiple ranges, including unbounded end.
            (b"b", Some(b"c".as_slice())),  // Fully contained.
            (b"", None),                    // Extend merged range to whole object.
        ] {
            w.add_range(super::super::RangeT {
                id: OmapId::test(2),
                first: Bytes::copy_from_slice(first),
                end: end.map(Bytes::copy_from_slice),
            });
            check(&w);
        }
        let (run, _) = w.finish(&mut d, 1, 1, 1).unwrap();
        check(&w);
        let mut moved = RunBuilder::new();
        for i in 0..run.fences.len() {
            moved.push_moved(&mut d, &run, i).unwrap();
            check(&moved);
        }
    }

    #[test]
    fn page_boundary_identity_changes_and_straddles() {
        for size in [BLK - 9, BLK - 8, BLK - 7, BLK - 6, BLK - 5, BLK * 2 + 17] {
            let mut d = MemBlocks::new();
            let mut w = RunBuilder::new();
            for n in 0..40 {
                let id = OmapId::from_parts(n / 8, (n / 4) as u32, n);
                w.push(&mut d, id, b"k", Some(&vec![n as u8; size]))
                    .unwrap();
            }
            let (m, _) = w.finish(&mut d, 1, 1, 1).unwrap();
            for i in 0..m.fences.len() {
                let c = load_chunk(&mut d, &m, i).unwrap();
                for j in 0..c.len() {
                    assert_eq!(
                        get_in_chunk(&mut d, &m, i, c.id(j), c.key(j)).unwrap(),
                        Some(c.val(j))
                    );
                }
                for r in m.page_starts(&mut d, i).unwrap() {
                    let tail = load_from(&mut d, &m, i, r.id, &r.key, None).unwrap();
                    assert_eq!(tail.id(0), r.id);
                    assert_eq!(tail.key(0), r.key);
                    let bytes = d.read(m.fences[i].blk + u64::from(r.page), 1).unwrap();
                    assert_eq!(bytes[r.off as usize], 2);
                }
            }
        }
    }

    #[test]
    fn resident_starts_are_charged_and_seeks_only_read_data_and_crcs() {
        struct Reads<'a> {
            dev: &'a mut MemBlocks,
            reads: Vec<(u64, u32)>,
        }
        impl ChunkRead for Reads<'_> {
            fn read(&mut self, blk: u64, nblk: u32) -> Result<Bytes, StoreError> {
                self.reads.push((blk, nblk));
                self.dev.read(blk, nblk)
            }
        }
        let mut d = MemBlocks::new();
        let mut w = RunBuilder::new();
        for i in 0..3000u64 {
            w.push(&mut d, OmapId::test(1), &i.to_be_bytes(), Some(&[5; 300]))
                .unwrap();
        }
        let (built, _) = w.finish(&mut d, 1, 1, 1).unwrap();
        let loaded = load_meta(&mut d, built.meta_blk, built.meta_nblk, built.meta_crc).unwrap();
        assert_eq!(built, loaded);
        for mut m in [built, loaded] {
            for i in 0..m.fences.len() {
                let records = m.page_starts(&mut d, i).unwrap();
                for (j, r) in records.iter().enumerate() {
                    // Before the first, at each page boundary, and past a boundary (prefix ties included).
                    for key in [Vec::new(), r.key.to_vec(), [&r.key[..], &[0]].concat()] {
                        let expected = records
                            .iter()
                            .rposition(|r| {
                                cmp_gk(r.id, &r.key, OmapId::test(1), &key) != Ordering::Greater
                            })
                            .unwrap_or(0);
                        assert!(
                            m.start_for(i, OmapId::test(1), &key).0.pos()
                                >= records[expected].page as usize * BLK
                                    + records[expected].off as usize
                        );
                    }
                    let mut rd = Reads {
                        dev: &mut d,
                        reads: Vec::new(),
                    };
                    let c = load_from(&mut rd, &m, i, r.id, &r.key, None).unwrap();
                    assert_eq!(c.key(0), r.key);
                    assert_eq!(c.ids.len(), 1);
                    assert_eq!(
                        rd.reads,
                        vec![
                            (
                                m.fences[i].blk + u64::from(r.page),
                                m.fences[i].nblk - r.page
                            ),
                            m.crcs_ext(i),
                        ]
                    );
                    rd.reads.clear();
                    assert!(
                        get_in_chunk(&mut rd, &m, i, r.id, &r.key)
                            .unwrap()
                            .is_some()
                    );
                    assert_eq!(rd.reads.len(), 2, "start {j}: no start metadata read");
                    assert_eq!(rd.reads[1], m.crcs_ext(i));
                }
            }
            let bytes = m.starts.capacity() * size_of::<ResidentStart>() + m.start_keys.capacity();
            assert_eq!(size_of::<ResidentStart>(), 12);
            eprintln!(
                "resident starts: {} records, {} bytes / {} keys = {:.3} B/key",
                m.starts.len(),
                bytes,
                m.entries,
                bytes as f64 / m.entries as f64
            );
            let ram = m.ram();
            let body = Arc::get_mut(&mut m.body).unwrap();
            body.starts = Vec::new();
            body.start_keys = Vec::new();
            assert_eq!(ram - m.ram(), bytes);
        }
    }

    #[test]
    fn single_object_fence_search_matches_full_order() {
        let id = OmapId::from_parts(17, 0x12345678, u64::MAX - 1);
        let mut d = MemBlocks::new();
        let mut w = RunBuilder::new();
        // Every chunk fence ties in its packed key prefix. Include prefix-of-key
        // queries and identities on either side to exercise both search paths.
        let keys: Vec<_> = (0..240u32)
            .map(|i| [b"shared-prefix/".as_slice(), &i.to_be_bytes()].concat())
            .collect();
        let value = vec![7; BLK];
        for key in &keys {
            w.push(&mut d, id, key, Some(&value)).unwrap();
        }
        let (run, _) = w.finish(&mut d, 1, 1, 1).unwrap();
        assert!(run.fences.len() > 2);
        let loaded = load_meta(&mut d, run.meta_blk, run.meta_nblk, run.meta_crc).unwrap();
        for r in [&run, &loaded] {
            for query_id in [OmapId::MIN, id, id.successor().unwrap()] {
                for key in &keys {
                    for query in [
                        key.clone(),
                        key[..8].to_vec(),
                        [key.as_slice(), &[0]].concat(),
                    ] {
                        let expected = r
                            .fences
                            .iter()
                            .position(|f| {
                                cmp_gk(f.last_id, &f.last, query_id, &query) != Ordering::Less
                            })
                            .unwrap_or(r.fences.len());
                        assert_eq!(r.seek_chunk(query_id, &query), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn compact_starts_randomized_seek_and_get_match_linear_chunks() {
        let mut seed = 0x451df730dac9u64;
        let mut random = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut entries = std::collections::BTreeMap::new();
        for n in 0..2400 {
            let id = match n % 5 {
                0 => OmapId::MIN,
                1 => OmapId::from_parts(1 << 55, 0x1111, 1),
                2 => OmapId::from_parts(1 << 55, 0x1112, (1 << 40) + random() % 40),
                _ => OmapId::from_parts(u64::MAX, u32::MAX, u64::MAX - random() % 40),
            };
            let mut key = if n % 3 == 0 {
                vec![b'a'; 40]
            } else {
                Vec::new()
            };
            for _ in 0..random() % 80 {
                key.push(random() as u8);
            }
            let val = (n % 7 != 0).then(|| {
                vec![
                    n as u8;
                    if n % 37 == 0 {
                        BLK * 3 + 13
                    } else {
                        (random() % 600) as usize
                    }
                ]
            });
            entries.insert((id, key), val);
        }
        // Prefix-of-another, zero suffixes, long keys, and very wide id gaps.
        for key in [vec![], vec![0], vec![0, 0], vec![255], vec![255; 70_000]] {
            entries.insert((OmapId::test(17), key), Some(vec![9; 300]));
        }
        let mut d = MemBlocks::new();
        let mut w = RunBuilder::new();
        for ((id, key), val) in &entries {
            w.push(&mut d, *id, key, val.as_deref()).unwrap();
        }
        let (built, _) = w.finish(&mut d, 1, 1, 1).unwrap();
        let loaded = load_meta(&mut d, built.meta_blk, built.meta_nblk, built.meta_crc).unwrap();
        assert_eq!(built, loaded);
        for m in [&built, &loaded] {
            for i in 0..m.fences.len() {
                let full = load_chunk(&mut d, m, i).unwrap();
                let records = m.page_starts(&mut d, i).unwrap();
                let f = &m.fences[i];
                for (n, original) in records.iter().enumerate() {
                    let start = &m.starts[f.st_off as usize + n];
                    assert_eq!(start.last(&m.start_keys, f), original.last);
                    let (id, shared, suffix) = start.separator(&m.start_keys, f);
                    let separator = [&f.first[..shared], suffix].concat();
                    assert!(
                        cmp_gk(id, &separator, original.id, &original.key) != Ordering::Greater
                    );
                    let first = full.seek(original.id, &original.key, false);
                    if first > 0 {
                        assert_eq!(
                            cmp_gk(full.id(first - 1), full.key(first - 1), id, &separator),
                            Ordering::Less
                        );
                    } else {
                        assert!(suffix.is_empty(), "first start borrows fence key");
                    }
                }
                for j in 0..full.len() {
                    let id = full.id(j);
                    let k = full.key(j);
                    for key in [k.to_vec(), [k, &[0]].concat(), k[..k.len() / 2].to_vec()] {
                        let expected = (0..full.len())
                            .find(|&x| cmp_gk(full.id(x), full.key(x), id, &key) != Ordering::Less);
                        let tail = load_from(&mut d, m, i, id, &key, None).unwrap();
                        let got = tail.seek(id, &key, false);
                        assert_eq!(
                            expected.map(|x| (full.id(x), full.key(x))),
                            (got < tail.len()).then(|| (tail.id(got), tail.key(got)))
                        );
                        let hit = expected.filter(|&x| full.id(x) == id && full.key(x) == key);
                        assert_eq!(
                            get_in_chunk(&mut d, m, i, id, &key).unwrap(),
                            hit.map(|x| full.val(x))
                        );
                        // Existing entries must select exactly the same page as full starts.
                        if key == k {
                            let old = records
                                .iter()
                                .rfind(|r| cmp_gk(r.id, &r.key, id, &key) != Ordering::Greater)
                                .unwrap();
                            assert_eq!(
                                m.start_for(i, id, &key).0.pos(),
                                old.page as usize * BLK + old.off as usize
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn compact_starts_size_shared_prefixes() {
        for key_len in [8, 48] {
            let mut d = MemBlocks::new();
            let mut w = RunBuilder::new();
            for n in 0..3000u64 {
                let mut key = vec![b'x'; key_len - 8];
                key.extend_from_slice(&n.to_be_bytes());
                w.push(&mut d, OmapId::test(1), &key, Some(&[5; 300]))
                    .unwrap();
            }
            let (mut m, _) = w.finish(&mut d, 1, 1, 1).unwrap();
            let bytes = m.starts.capacity() * size_of::<ResidentStart>()
                + m.start_keys.capacity()
                + m.start_parts.capacity() * size_of::<(u32, u32)>();
            eprintln!(
                "compact starts ({key_len}-byte keys): {} records, {bytes} bytes / {} keys = {:.3} B/key",
                m.starts.len(),
                m.entries,
                bytes as f64 / m.entries as f64
            );
            assert!(bytes < 3 * m.entries as usize);
            let ram = m.ram();
            let body = Arc::get_mut(&mut m.body).unwrap();
            body.starts = Vec::new();
            body.start_keys = Vec::new();
            body.start_parts = Vec::new();
            assert_eq!(ram - m.ram(), bytes);
        }
    }

    #[test]
    fn derived_entry_prefix_capacity_is_charged_to_resident_ram() {
        let mut d = MemBlocks::new();
        let mut w = RunBuilder::new();
        for i in 0..5u64 {
            w.push(&mut d, OmapId::test(1), &i.to_be_bytes(), Some(b"v"))
                .unwrap();
            w.seal(&mut d).unwrap();
        }
        let (mut m, _) = w.finish(&mut d, 1, 1, 1).unwrap();
        let prefix_bytes = m.entry_prefix.capacity() * size_of::<u64>();
        let charged = m.ram();
        Arc::get_mut(&mut m.body).expect("unshared").entry_prefix = Vec::new();
        assert_eq!(charged - m.ram(), prefix_bytes);
    }
}
