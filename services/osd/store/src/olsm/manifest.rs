// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Run set of one shard (adr 0610 (2)-(4), am. 2 partitioned tiers): the tiers, the merge policy and the manifest
//! record of one run.
//!
//! Shape:
//! - Tier 0: flush runs, unpartitioned (each may span the whole keyspace), newest first, with disjoint LSN ranges.
//! - Tier `t >= 1`: disjoint key-range partitions `[lo, hi)`; a partition holds up to [`FAN`] runs (newest first,
//!   each inside the partition's range). Only partitions holding a run exist; a key outside every partition of a
//!   tier (a gap) has no data in that tier.
//! - Age order of the sources of one key: memtables, tier-0 runs, then per tier the runs of the one partition
//!   holding the key. Inside tier 0 and inside a partition the run id orders by age (a higher id is newer).
//!
//! Merges (one policy, no size switches):
//! - Tier 0 holding [`FAN`] runs: its oldest [`FAN`] runs merge into tier 1.
//! - A partition holding [`FAN`] runs: all of them merge into the next tier (push-down). A bottom merge (no
//!   deeper tier holds data in the partition's range) whose output stays below the next size class (`tier(out, n0)
//!   == 0`: mostly shadowed or deleted data) stays in its tier instead (in-place), so overwrite and append+trim
//!   loads do not deepen the structure.
//! - The output is split by the target tier's partitions inside the source range: data inside an existing
//!   partition becomes one new run of it; data in a gap is cut into new partitions of `cut = input bytes / FAN`
//!   (guards = the first key of each piece, chosen from the data), so partitions keep about the size of one
//!   flush. A run moves down once per tier: write amplification as size-tiered (WAL + flush + one rewrite per tier).
//! - Merges in flight lock their source and target `(tier, range)`; a merge that would overlap a lock is not
//!   picked. So arrivals into one partition are installed in pick order and the run id orders them by age.

#[path = "inventory.rs"]
mod inventory;

use super::run::{ChunkRead, RunMeta, load_meta};
use super::sketch::{self, Sketch};
use super::{FAN, Gk, Place, RangeT, below};
use crate::StoreError;
use crate::codec::{Dec, Enc};
use crate::obj::keys::OmapId;
use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::Arc;

/// Space target of the routine GC arm, `used / live` as `(num, den)` = 1.3 (adr 0610 am. 5). A group (tier 0 or one
/// partition) is merged once its estimated garbage `g` reaches `1 - den/num` of its bytes `b` (`g * num >= b * (num -
/// den)`, here 3/13): every group below that share keeps the shard at `used <= live * num / den` (the sum of the
/// groups' garbage is at most `(num - den) / num` of all run bytes). Rewriting a group at the threshold costs
/// `den / (num - den)` = 3.3 device bytes per reclaimed byte.
pub const GC_AMP: (u64, u64) = (13, 10);
/// Space target of the space-pressure arm (the shard is short of space, see [`Manifest::pick_merge`]): 1.1, the
/// BlueStore space parity target of adr 0610 am. 5 (`used <= 1.1 x live`); at most 10 device bytes per reclaimed
/// byte.
pub const GC_AMP_PRESSURE: (u64, u64) = (11, 10);

/// Defines [`Space`] and its `+=` / `-=` from one field list, so a new field cannot miss either.
macro_rules! space {
    ($(#[$sm:meta])* struct { $($(#[$m:meta])* $f:ident),* $(,)? }) => {
        $(#[$sm])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct Space {
            $($(#[$m])* pub $f: u64,)*
        }

        impl std::ops::AddAssign for Space {
            fn add_assign(&mut self, o: Space) {
                $(self.$f += o.$f;)*
            }
        }

        impl std::ops::SubAssign for Space {
            fn sub_assign(&mut self, o: Space) {
                $(self.$f -= o.$f;)*
            }
        }
    };
}

space! {
    /// The sums of one run or of a run group (tier 0, one partition, the whole shard), maintained as runs are installed
    /// and removed (adr 0610 am. 5): the space gauges and the GC arms read them without a pass over the runs.
    ///
    /// Garbage estimate ([`Manifest::garbage`]), from the run meta only (no IO): a point tombstone is garbage itself and
    /// shadows about one older put of the shard's average put size (`tomb_bytes + tombs x put_bytes / puts` over the
    /// whole shard); a range tombstone shadows the older chunks it covers whole (`shadow`, fixed when the run is
    /// installed). Overwrites (a put shadowing an older put) are not additive: a group's are estimated from the union of
    /// its runs' key sketches when it is looked at ([`overwritten`], adr 0782), not kept here.
    struct {
        /// Payload bytes.
        bytes,
        /// Device blocks (chunks and metas).
        blocks,
        /// Resident RAM of the run metas.
        ram,
        runs,
        /// Point tombstones and their payload share (a mixed chunk splits its bytes by entry count).
        tombs,
        tomb_bytes,
        range_tombs,
        /// Puts and their payload share.
        puts,
        put_bytes,
        /// Payload bytes of older chunks wholly covered by the range tombstones.
        shadow,
    }
}

/// Payload bytes of `s`'s chunks covered by the range tombstone `x` (chunks [`super::job::plan`] drops), plus the chunks
/// of several objects that the ranges of the same run (`all`, sorted and disjoint) cover as far as the resident metadata
/// shows: `x` covers the chunk's first key, a range covers its last key, and every object at a page boundary of the chunk
/// ([`RunMeta::page_boundary_ids`]) is removed whole (adr 0782 am. 2).
///
/// The second kind is an estimate: an object with every entry inside one page, between two removed ones, is not seen.
/// A removal of consecutive objects (a PG removal, a bulk object deletion) covers such chunks exactly; an adversarial
/// pattern can hide at most the interior of a page per live object. A wrong guess only makes a GC merge read the chunk
/// and keep its live entries (the merge applies the ranges entry by entry); such a chunk is never dropped unread
/// ([`super::job::plan`] keeps the single-object rule), so nothing live can be lost.
fn covered(s: &RunMeta, x: &RangeT, all: &[RangeT]) -> u64 {
    let mut b = 0u64;
    let i0 = s.seek_chunk(x.id, &x.first);
    for (i, f) in s.fences[i0..].iter().enumerate() {
        if f.first_id > x.id
            || f.first_id == x.id && f.first[..] >= x.first[..] && !x.covers(f.first_id, &f.first)
        {
            break;
        }
        if f.first_id == f.last_id {
            if x.covers_span(f.first_id, &f.first, &f.last) {
                b += u64::from(f.len);
            }
        } else if x.covers(f.first_id, &f.first)
            && covers_key(all, f.last_id, &f.last)
            && s
                .page_boundary_ids(i0 + i)
                .filter(|id| *id != f.first_id && *id != f.last_id)
                .all(|id| removes_whole(all, id))
        {
            b += u64::from(f.len);
        }
    }
    b
}

/// One of the sorted, disjoint ranges `all` covers key `key` of object `id` (binary search on the range starts).
fn covers_key(all: &[RangeT], id: OmapId, key: &[u8]) -> bool {
    let i = all.partition_point(|r| (r.id, &r.first[..]) <= (id, key));
    i > 0 && all[i - 1].covers(id, key)
}

/// One of the ranges `all` removes every key of object `id` (a whole-object removal: empty first key, no end).
fn removes_whole(all: &[RangeT], id: OmapId) -> bool {
    let i = all.partition_point(|r| r.id < id);
    all.get(i).is_some_and(|r| r.id == id && r.first.is_empty() && r.end.is_none())
}

/// Older versions in the run group `runs` (adr 0782): the entries its runs' key sketches cover less the distinct
/// keys of their sketches' union ([`sketch::overwritten`]). Runs without a sketch add nothing (their overwrites stay
/// unestimated, as before); one run holds every key once.
fn overwritten<'a>(runs: impl IntoIterator<Item = &'a Arc<RunMeta>>) -> u64 {
    let (mut u, mut n, mut k) = (None::<Sketch>, 0u64, 0usize);
    for r in runs {
        if let Some(s) = &r.sketch {
            n += r.sketch_entries;
            k += 1;
            match &mut u {
                Some(x) => x.union(s),
                None => u = Some(s.clone()),
            }
        }
    }
    match u {
        Some(u) if k > 1 => sketch::overwritten(n, &u),
        _ => 0,
    }
}

/// `g / b` reaches `1 - den / num` (see [`GC_AMP`]); `b = 0` with garbage (a run of range tombstones only) does.
fn gc_due(g: u64, b: u64, (num, den): (u64, u64)) -> bool {
    g > 0 && u128::from(g) * u128::from(num) >= u128::from(b) * u128::from(num - den)
}

/// Estimated garbage `g` of `b` payload bytes (a GC candidate), ordered by the share `g / b` (cross-multiplied, no
/// division; `b = 0` orders as one byte).
#[derive(Clone, Copy, Debug)]
struct Share {
    g: u64,
    b: u64,
}

impl Share {
    fn due(self, amp: (u64, u64)) -> bool {
        gc_due(self.g, self.b, amp)
    }
}

impl Ord for Share {
    fn cmp(&self, o: &Share) -> Ordering {
        (u128::from(self.g) * u128::from(o.b.max(1)))
            .cmp(&(u128::from(o.g) * u128::from(self.b.max(1))))
    }
}

impl PartialOrd for Share {
    fn partial_cmp(&self, o: &Share) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl PartialEq for Share {
    fn eq(&self, o: &Share) -> bool {
        self.cmp(o) == Ordering::Equal
    }
}

impl Eq for Share {}

/// Manifest record value of one run (tree record `l R <run id be64>`, adr 0610 am. 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunDesc {
    pub id: u64,
    pub lsn_lo: u64,
    pub lsn_hi: u64,
    pub meta_blk: u64,
    pub meta_nblk: u32,
    pub meta_crc: u32,
    pub chunks: u32,
    pub entries: u64,
    pub tombs: u64,
    pub data_bytes: u64,
    pub place: Place,
}

/// Record format version (3: 160-bit identities in the run's place).
const DESC_V: u8 = 3;

impl RunDesc {
    pub fn of(m: &RunMeta) -> RunDesc {
        RunDesc {
            id: m.id,
            lsn_lo: m.lsn_lo,
            lsn_hi: m.lsn_hi,
            meta_blk: m.meta_blk,
            meta_nblk: m.meta_nblk,
            meta_crc: m.meta_crc,
            chunks: m.fences.len() as u32,
            entries: m.entries,
            tombs: m.tombs,
            data_bytes: m.data_bytes(),
            place: m.place.clone(),
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.u8(DESC_V)
            .u64(self.id)
            .u64(self.lsn_lo)
            .u64(self.lsn_hi)
            .u64(self.meta_blk)
            .u32(self.meta_nblk)
            .u32(self.meta_crc)
            .u32(self.chunks)
            .u64(self.entries)
            .u64(self.tombs)
            .u64(self.data_bytes)
            .u32(self.place.tier);
        let p = &self.place;
        e.bytes(&p.lo.id.to_be_bytes())
            .u32(p.lo.key.len() as u32)
            .bytes(&p.lo.key);
        match &p.hi {
            Some(h) => e
                .u8(1)
                .bytes(&h.id.to_be_bytes())
                .u32(h.key.len() as u32)
                .bytes(&h.key),
            None => e.u8(0),
        };
        e.b
    }
    pub fn decode(b: &[u8]) -> Result<RunDesc, StoreError> {
        let bad = || StoreError::Corrupt("olsm: run record".into());
        let mut d = Dec::new(b);
        if d.u8().ok_or_else(bad)? != DESC_V {
            return Err(bad());
        }
        let mut r = RunDesc {
            id: d.u64().ok_or_else(bad)?,
            lsn_lo: d.u64().ok_or_else(bad)?,
            lsn_hi: d.u64().ok_or_else(bad)?,
            meta_blk: d.u64().ok_or_else(bad)?,
            meta_nblk: d.u32().ok_or_else(bad)?,
            meta_crc: d.u32().ok_or_else(bad)?,
            chunks: d.u32().ok_or_else(bad)?,
            entries: d.u64().ok_or_else(bad)?,
            tombs: d.u64().ok_or_else(bad)?,
            data_bytes: d.u64().ok_or_else(bad)?,
            place: Place::default(),
        };
        r.place.tier = d.u32().ok_or_else(bad)?;
        let gk = |d: &mut Dec| -> Result<Gk, StoreError> {
            let id =
                OmapId::from_be_bytes(d.bytes(OmapId::LEN).ok_or_else(bad)?.try_into().unwrap());
            let n = d.u32().ok_or_else(bad)? as usize;
            Ok(Gk::new(id, d.bytes(n).ok_or_else(bad)?))
        };
        r.place.lo = gk(&mut d)?;
        r.place.hi = match d.u8().ok_or_else(bad)? {
            0 => None,
            1 => Some(gk(&mut d)?),
            _ => return Err(bad()),
        };
        let ok_range = r.place.hi.as_ref().is_none_or(|h| *h > r.place.lo);
        let ok_top = r.place.tier != 0 || (r.place.lo == Gk::MIN && r.place.hi.is_none());
        if d.left() != 0 || !ok_range || !ok_top {
            return Err(bad());
        }
        Ok(r)
    }
    /// Mount: load the run's resident metadata and check it against this record.
    pub fn load(&self, rd: &mut impl ChunkRead) -> Result<RunMeta, StoreError> {
        let mut m = load_meta(rd, self.meta_blk, self.meta_nblk, self.meta_crc)?;
        m.place = self.place.clone();
        if RunDesc::of(&m) != *self {
            return Err(StoreError::Corrupt(format!(
                "olsm: run {} meta differs from its record",
                self.id
            )));
        }
        Ok(m)
    }
}

/// Size class of `bytes` payload bytes: classes centred on `n0 x FAN^t` (geometric midpoints as bounds). Class 0
/// (below `n0 x sqrt(FAN)`) decides that a bottom partition merge stays in its tier.
pub fn tier(bytes: u64, n0: u64) -> u32 {
    // Smallest t with bytes < n0 x FAN^(t + 1/2), i.e. bytes^2 < n0^2 x FAN^(2t + 1).
    let b2 = bytes as u128 * bytes as u128;
    let mut lim = n0.max(1) as u128 * n0.max(1) as u128 * FAN as u128;
    let mut t = 0;
    while b2 >= lim {
        t += 1;
        lim = lim.saturating_mul((FAN * FAN) as u128);
    }
    t
}

/// One partition of a tier `t >= 1`.
#[derive(Debug, Clone)]
pub struct Part {
    pub lo: Gk,
    pub hi: Option<Gk>,
    /// Newest first; never empty.
    pub runs: Vec<Arc<RunMeta>>,
    /// The sums of each run as installed (parallel to `runs`): a merge of the oldest runs subtracts exactly what
    /// their install added.
    spaces: Vec<Space>,
    /// The sum of the partition's runs.
    sum: Space,
}

impl Part {
    /// The partition holds `(id, key)`.
    pub fn holds(&self, id: OmapId, key: &[u8]) -> bool {
        self.lo.cmp_at(id, key) != Ordering::Greater && below(self.hi.as_ref(), id, key)
    }
}

/// Index of the partition of `parts` holding `(id, key)`, else `Err(i)` = index of the next partition (gap).
pub fn part_at(parts: &[Part], id: OmapId, key: &[u8]) -> Result<usize, usize> {
    let i = parts.partition_point(|p| p.lo.cmp_at(id, key) != Ordering::Greater);
    match i.checked_sub(1) {
        Some(j) if below(parts[j].hi.as_ref(), id, key) => Ok(j),
        _ => Err(i),
    }
}

/// `[a_lo, a_hi)` and `[b_lo, b_hi)` intersect.
fn overlaps(a_lo: &Gk, a_hi: Option<&Gk>, b_lo: &Gk, b_hi: Option<&Gk>) -> bool {
    below(a_hi, b_lo.id, &b_lo.key) && below(b_hi, a_lo.id, &a_lo.key)
}

/// One part of a merge's source range: an existing partition of the target tier (`part` = its range: the output
/// there joins it as its newest run) or a gap (new partitions are cut from the output). `lo`/`hi` are clipped to the
/// source range; the regions of a merge cover the source range in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    pub lo: Gk,
    pub hi: Option<Gk>,
    pub part: Option<(Gk, Option<Gk>)>,
}

/// A keyspace interval `[lo, hi)` restricting merge picks to the partitions it overlaps (manual range compaction).
/// `hi = None`: to the end of the keyspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySpan {
    pub lo: Gk,
    pub hi: Option<Gk>,
}

impl KeySpan {
    /// The complete omap keyspace.
    pub fn whole() -> KeySpan {
        KeySpan {
            lo: Gk::MIN,
            hi: None,
        }
    }

    /// All omap keys in a pool.
    pub fn in_pool(pool: u64) -> KeySpan {
        let (lo, mut hi) = OmapId::pool_bounds(pool);
        if pool == u64::MAX {
            hi = Some(lo); // reserved Meta prefix is never a data-pool scope
        }
        KeySpan {
            lo: Gk::new(lo, b""),
            hi: hi.map(|id| Gk::new(id, b"")),
        }
    }

    /// All omap keys whose raw hash has the PG seed in its low `bits` bits.
    pub fn in_pg(pool: u64, seed: u32, bits: u32) -> KeySpan {
        if pool == u64::MAX {
            return Self::in_pool(pool);
        }
        let (lo, hi) = OmapId::pg_bounds(pool, seed, bits);
        KeySpan {
            lo: Gk::new(lo, b""),
            hi: hi.map(|id| Gk::new(id, b"")),
        }
    }

    /// The keys `[begin, end)` of object `id`; `end = None` = to the object's last key.
    pub fn in_object(id: OmapId, begin: &[u8], end: Option<&[u8]>) -> KeySpan {
        KeySpan {
            lo: Gk::new(id, begin),
            hi: end
                .map(|e| Gk::new(id, e))
                .or_else(|| id.successor().map(|next| Gk::new(next, b""))),
        }
    }

    /// Could the run hold keys or range tombstones in this interval? Use resident metadata, including each
    /// chunk's fences, so sparse files are skipped across known gaps without reading device data.
    pub fn overlaps_run(&self, run: &RunMeta) -> bool {
        if self.hi.as_ref().is_some_and(|hi| *hi <= self.lo) {
            return false;
        }
        let ci = run.seek_chunk(self.lo.id, &self.lo.key);
        if run
            .fences
            .get(ci)
            .is_some_and(|f| below(self.hi.as_ref(), f.first_id, &f.first))
        {
            return true;
        }
        let ri = run.ranges.partition_point(|r| {
            r.id < self.lo.id
                || (r.id == self.lo.id && r.end.as_ref().is_some_and(|end| *end <= self.lo.key))
        });
        run.ranges
            .get(ri)
            .is_some_and(|r| below(self.hi.as_ref(), r.id, &r.first))
    }

    fn extend(&mut self, other: KeySpan) {
        if other.lo < self.lo {
            self.lo = other.lo;
        }
        self.hi = self.hi.take().zip(other.hi).map(|(a, b)| a.max(b));
    }
}

/// `span` (if any) overlaps the partition `[lo, hi)`.
fn in_span(span: Option<&KeySpan>, lo: &Gk, hi: Option<&Gk>) -> bool {
    span.is_none_or(|s| overlaps(lo, hi, &s.lo, s.hi.as_ref()))
}

/// Bounds of all entries and tombstones in a run, independent of the requested scope.
fn run_span(r: &RunMeta) -> Option<KeySpan> {
    let (lo, last) = r.span();
    let points = lo.zip(last).map(|(lo, last)| {
        // An appended zero gives the exclusive successor of an arbitrary byte-string key.
        let mut key = last.key.to_vec();
        key.push(0);
        KeySpan {
            lo,
            hi: Some(Gk {
                id: last.id,
                key: key.into(),
            }),
        }
    });
    let Some((first, last)) = r.ranges.first().zip(r.ranges.last()) else {
        return points;
    };
    let mut ranges = KeySpan {
        lo: Gk {
            id: first.id,
            key: first.first.clone(),
        },
        hi: match &last.end {
            Some(key) => Some(Gk {
                id: last.id,
                key: key.clone(),
            }),
            None => last.id.successor().map(|id| Gk::new(id, b"")),
        },
    };
    if let Some(points) = points {
        ranges.extend(points);
    }
    Some(ranges)
}

type Column = (Gk, Option<Gk>, u32);

/// A merge chosen by the policy.
#[derive(Debug, Clone)]
pub struct MergePick {
    /// Newest first within the source tier, including every older source run that can affect a selected key.
    /// A column merge adds all runs of every deeper partition of the column, tier by tier.
    pub inputs: Vec<Arc<RunMeta>>,
    /// No older data than the inputs in the source range: tombstones vanish.
    pub bottom: bool,
    /// Tier of the newest inputs (the picked group).
    pub src_tier: u32,
    /// Tier of the output (`src_tier + 1` for a push-down; the column's deepest tier for a column merge); a bottom
    /// partition merge may stay in `src_tier` instead (see `stay`).
    pub dst_tier: u32,
    pub regions: Vec<Region>,
    /// Piece size of new partitions cut in gaps (payload bytes).
    pub cut: u64,
    /// A bottom partition merge: its output stays in `src_tier` when below size class 1 of `cut` (the smallest
    /// partition, so a partition that holds no more than about one cut stays).
    pub stay: bool,
    /// Run ids `first_id..end_id` reserved for the output runs.
    pub first_id: u64,
    pub end_id: u64,
    /// Use the garbage-collection planner and its prefix budget, including for manual bottom merges.
    pub gc: bool,
}

/// Selection of a forced merge for one live run. A transient lock and a column beyond the manifest budget
/// need different handling by the driver's manual job.
#[derive(Debug)]
pub(crate) enum ManualPick {
    Ready(MergePick),
    Scanning,
    Busy,
    Budget,
}

/// Incremental tier-zero age closure. A flush can add younger runs while this
/// scan is suspended, so the cursor refers to a run ID rather than an index.
#[derive(Debug)]
pub(crate) struct ManualTopScan {
    seed: u64,
    after: u64,
    limit: usize,
    bounds: KeySpan,
    inputs: Vec<Arc<RunMeta>>,
    oldest: Arc<RunMeta>,
    total: usize,
}

/// A `(tier, range)` held by a merge in flight (`owner` = the id of its newest input).
#[derive(Debug, Clone)]
struct Lock {
    owner: u64,
    tier: u32,
    lo: Gk,
    hi: Option<Gk>,
}

/// The run set of one shard.
#[derive(Debug, Clone)]
pub struct Manifest {
    /// Tier 0, newest first.
    top: Vec<Arc<RunMeta>>,
    /// Live run IDs in allocation order. Manual work can advance a bounded snapshot cursor even if a
    /// concurrent flush or merge changes the grouping before its next poll.
    by_id: BTreeMap<u64, Arc<RunMeta>>,
    /// Cached partition-count histograms; admission never walks partitions.
    counts: Vec<BTreeMap<usize, usize>>,
    debt: usize,
    /// `tiers[i]` = tier `i + 1`: partitions sorted by `lo`, disjoint.
    pub tiers: Vec<Vec<Part>>,
    /// Every omap op with LSN <= this is in a run (WAL floor input, replay start).
    pub flushed_lsn: u64,
    pub next_run_id: u64,
    /// Flush unit / size class base.
    pub n0: u64,
    locks: Vec<Lock>,
    /// The sums of each tier-0 run (parallel to `top`).
    top_spaces: Vec<Space>,
    /// The sums of all runs.
    total: Space,
    /// The last [`Manifest::pick_merge`] found nothing at this pressure and the run set and locks did not change
    /// since: the next call answers `None` without looking at a candidate.
    idle: Option<bool>,
    /// Partitions holding [`FAN`] runs or more (size-tiered merge due), in pick order (tier, then key).
    full: BTreeSet<(u32, Gk)>,
    /// Partitions that gained a run since the last pick: the next pick re-estimates their columns.
    dirty: Vec<(u32, Gk)>,
    /// GC candidates (adr 0610 am. 6): the column share of every partition whose column reached
    /// [`GC_AMP_PRESSURE`] when it was last estimated, best first from the back; `due_of` keys it by partition.
    due: BTreeSet<(Share, u32, Gk)>,
    due_of: BTreeMap<(u32, Gk), Share>,
    /// Partitions and candidates the merge selection looked at (column walks, candidate checks): the owner's pick
    /// cost (`olsm_pick_visits`).
    visits: Cell<u64>,
    /// Inputs one merge may take ([`Manifest::set_max_inputs`]), so its manifest txn fits the store's per-txn limits.
    max_inputs: usize,
    reservation: Option<Arc<BTreeSet<u64>>>,
    reservation_pressure: bool,
    /// Overwritten entries of the whole run set ([`overwritten`]), computed on first use after the run set changed.
    total_dup: Cell<Option<u64>>,
    /// The garbage-driven picks count overwrites ([`Manifest::set_overwrites`]): the idle cleanup's picks only.
    overwrites: bool,
    tombstone_cleanup: bool,
    /// Whether the last successful pick used the density fallback (diagnostics and driver counters).
    pub density_picked: bool,
    density_read_allowed: bool,
    /// Reporting only: this gate-closed episode has already counted a suppressed candidate.
    density_read_gate_counted: bool,
    /// This pick first suppressed a viable routine density candidate in the gate-closed episode.
    pub density_read_gated: bool,
}

impl Manifest {
    pub fn new(n0: u64) -> Manifest {
        Manifest {
            top: Vec::new(),
            by_id: BTreeMap::new(),
            counts: Vec::new(),
            debt: 0,
            tiers: Vec::new(),
            flushed_lsn: 0,
            next_run_id: 1,
            n0,
            locks: Vec::new(),
            top_spaces: Vec::new(),
            total: Space::default(),
            idle: None,
            full: BTreeSet::new(),
            dirty: Vec::new(),
            due: BTreeSet::new(),
            due_of: BTreeMap::new(),
            visits: Cell::new(0),
            max_inputs: usize::MAX,
            reservation: None,
            reservation_pressure: false,
            total_dup: Cell::new(None),
            overwrites: false,
            tombstone_cleanup: true,
            density_picked: false,
            density_read_allowed: true,
            density_read_gated: false,
            density_read_gate_counted: false,
        }
    }

    /// Shard-local listing evidence; transitions invalidate the failed-pick cache.
    pub fn set_density_read_allowed(&mut self, allowed: bool) {
        if allowed {
            self.density_read_gate_counted = false;
        }
        if self.density_read_allowed != allowed {
            self.density_read_allowed = allowed;
            self.idle = None;
        }
    }

    /// Enable the density fallback; changing policy invalidates a cached failed pick.
    pub fn set_tombstone_cleanup(&mut self, on: bool) {
        if self.tombstone_cleanup != on {
            self.tombstone_cleanup = on;
            self.idle = None;
        }
    }

    pub fn debt(&self) -> usize {
        self.debt
    }

    pub fn tier_maxima(&self) -> impl Iterator<Item = usize> + '_ {
        self.counts
            .iter()
            .map(|h| h.last_key_value().map_or(0, |(&n, _)| n))
    }

    /// Diagnostic snapshot of size groups, counted once each. Locked groups are separate;
    /// bytes are candidate inputs, not an estimate of all future compaction work.
    pub fn debt_candidates(&self) -> (u64, u64, u64, u64) {
        let mut out = (0, 0, 0, 0);
        let mut add = |bytes, locked| {
            if locked {
                out.2 += 1;
                out.3 += bytes;
            } else {
                out.0 += 1;
                out.1 += bytes;
            }
        };
        if self.top.len() >= FAN {
            add(
                self.top_spaces.iter().map(|s| s.bytes).sum::<u64>(),
                self.locked(0, &Gk::MIN, None) || self.locked(1, &Gk::MIN, None),
            );
        }
        for (t, lo) in &self.full {
            if let Some(i) = self.find(*t, lo) {
                let p = &self.tiers[*t as usize - 1][i];
                add(
                    p.sum.bytes,
                    self.locked(*t, &p.lo, p.hi.as_ref())
                        || self.locked(t + 1, &p.lo, p.hi.as_ref()),
                );
            }
        }
        out
    }

    fn count_change(&mut self, tier: usize, old: usize, new: usize) {
        self.counts
            .resize_with(self.tiers.len().max(tier), BTreeMap::new);
        let h = &mut self.counts[tier - 1];
        let before = h
            .last_key_value()
            .map_or(0, |(&n, _)| n)
            .saturating_sub(FAN - 1);
        if old != 0 {
            let n = h.get_mut(&old).expect("partition count");
            *n -= 1;
            if *n == 0 {
                h.remove(&old);
            }
        }
        if new != 0 {
            *h.entry(new).or_default() += 1;
        }
        let after = h
            .last_key_value()
            .map_or(0, |(&n, _)| n)
            .saturating_sub(FAN - 1);
        self.debt = self.debt - before + after;
    }

    /// Whether the garbage-driven picks count overwrites (adr 0782): on for the idle cleanup's picks, off for the
    /// foreground (routine and space-pressure) picks, which keep the tombstone-only estimate so a busy shard rewrites
    /// no more than before. A change re-estimates every partition's column at the next pick (the candidate set holds
    /// the shares of the mode they were taken in).
    pub fn set_overwrites(&mut self, on: bool) {
        if on == self.overwrites {
            return;
        }
        self.overwrites = on;
        self.idle = None;
        for (t, parts) in self.tiers.iter().enumerate() {
            self.dirty
                .extend(parts.iter().map(|p| (t as u32 + 1, p.lo.clone())));
        }
    }

    /// The input runs one merge may take, so its manifest txn fits the store's per-txn limits: the txn deletes one
    /// descriptor per input (keys spread over the descriptor key range: about one tree leaf each; a GC prefix's
    /// residual descriptors reuse those keys) and puts the outputs under the fresh ids [`Manifest::reserve_ids`]
    /// reserved (consecutive keys no other key lies between: one leaf for all). A size-tiered pick of a larger group
    /// merges its oldest runs; a garbage-driven group or column beyond it is not picked. The store derives it from its
    /// per-txn page budget.
    pub fn set_max_inputs(&mut self, n: usize) {
        if n != self.max_inputs {
            self.max_inputs = n;
            self.idle = None;
        }
    }

    /// Drop a pick whose manifest txn the store refused: its locks go, the run set is unchanged (its outputs were
    /// never published) and the next [`Manifest::pick_merge`] looks again.
    pub fn abort_merge(&mut self, inputs: &[Arc<RunMeta>]) {
        let owner = inputs[0].id;
        self.locks.retain(|l| l.owner != owner);
        self.idle = None;
    }

    /// Mount: rebuild from the manifest records and `flushed_lsn`.
    pub fn mount(
        n0: u64,
        flushed_lsn: u64,
        recs: &[RunDesc],
        rd: &mut impl ChunkRead,
    ) -> Result<Manifest, StoreError> {
        let bad = |w: &str| StoreError::Corrupt(format!("olsm: manifest: {w}"));
        let mut man = Manifest::new(n0);
        man.next_run_id = recs.iter().map(|r| r.id + 1).max().unwrap_or(1);
        man.flushed_lsn = flushed_lsn;
        let mut runs = recs
            .iter()
            .map(|r| r.load(rd).map(Arc::new))
            .collect::<Result<Vec<_>, _>>()?;
        // oldest first, so every insert below is the newest of its place
        runs.sort_by_key(|r| r.id);
        for r in runs {
            if r.place.tier == 0 {
                if man.top.first().is_some_and(|n| n.lsn_hi >= r.lsn_lo) {
                    return Err(bad("tier 0 lsn ranges overlap"));
                }
                man.place(r, Space::default());
                continue;
            }
            let (first, last) = r.span();
            let inside = |p: &Place| {
                first.as_ref().is_none_or(|f| p.lo <= *f)
                    && last
                        .as_ref()
                        .is_none_or(|l| below(p.hi.as_ref(), l.id, &l.key))
            };
            if !inside(&r.place) {
                return Err(bad("run outside its partition"));
            }
            let t = r.place.tier as usize;
            if man.tiers.len() < t {
                man.tiers.resize(t, Vec::new());
            }
            let parts = &man.tiers[t - 1];
            match parts.binary_search_by(|p| p.lo.cmp(&r.place.lo)) {
                Ok(i) if parts[i].hi == r.place.hi => {}
                Ok(_) => return Err(bad("partition bounds differ")),
                Err(i) => {
                    let prev_ok =
                        i == 0 || !below(parts[i - 1].hi.as_ref(), r.place.lo.id, &r.place.lo.key);
                    let next_ok = parts
                        .get(i)
                        .is_none_or(|n| !below(r.place.hi.as_ref(), n.lo.id, &n.lo.key));
                    if !prev_ok || !next_ok {
                        return Err(bad("partitions overlap"));
                    }
                }
            }
            man.place(r, Space::default());
        }
        man.rebuild_sums();
        Ok(man)
    }

    pub fn alloc_run_id(&mut self) -> u64 {
        self.next_run_id += 1;
        self.next_run_id - 1
    }

    /// Install a flushed run (newest of tier 0) and advance `flushed_lsn`.
    pub fn install_flush(&mut self, run: Arc<RunMeta>, flush_lsn: u64) {
        debug_assert!(self.top.first().is_none_or(|r| r.lsn_hi < run.lsn_lo));
        debug_assert_eq!(run.place, Place::default());
        self.insert(run);
        self.flushed_lsn = flush_lsn;
    }

    /// Lower bound on installed chunk bytes covered by buffered ranges. This is a
    /// scheduling estimate, not proof that every byte is reclaimable (new puts may
    /// overlap). Bound both metadata traversal and range/run pairs; never issue IO.
    pub(crate) fn buffered_range_coverage(&self, mem: &super::mem::Memtable, target: u64) -> u64 {
        let mut bytes = 0u64;
        let mut pairs = 4096usize;
        let mut fences = 65536usize;
        for range in mem.ranges() {
            for run in self.runs() {
                if pairs == 0 {
                    return bytes;
                }
                pairs -= 1;
                let i0 = run.seek_chunk(range.id, &range.first);
                for (i, fence) in run.fences[i0..].iter().enumerate() {
                    if fences == 0 {
                        return bytes;
                    }
                    fences -= 1;
                    if fence.first_id > range.id
                        || fence.first_id == range.id
                            && fence.first[..] >= range.first[..]
                            && !range.covers(fence.first_id, &fence.first)
                    {
                        break;
                    }
                    // a chunk of one object covered by this range, or (adr 0782 am. 2, the same estimate as the
                    // installed garbage) a chunk of several objects whose first key this range covers, whose last key a
                    // buffered range covers and whose page boundary objects are removed whole here
                    let whole = if fence.first_id == fence.last_id {
                        range.covers_span(fence.first_id, &fence.first, &fence.last)
                    } else {
                        range.covers(fence.first_id, &fence.first)
                            && mem.range_covers(fence.last_id, &fence.last)
                            && run
                                .page_boundary_ids(i0 + i)
                                .filter(|id| *id != fence.first_id && *id != fence.last_id)
                                .all(|id| mem.removes_whole(id))
                    };
                    if whole {
                        bytes = bytes.saturating_add(u64::from(fence.len));
                        if bytes >= target {
                            return bytes;
                        }
                    }
                }
            }
            // Also bound empty-manifest/range traversal.
            if pairs == 0 {
                return bytes;
            }
            pairs -= 1;
        }
        bytes
    }

    /// Tier-0 runs, newest first.
    pub fn top(&self) -> &[Arc<RunMeta>] {
        &self.top
    }

    /// Every run (tier 0, then the partitions tier by tier).
    pub fn runs(&self) -> impl Iterator<Item = &Arc<RunMeta>> {
        self.top
            .iter()
            .chain(self.tiers.iter().flatten().flat_map(|p| p.runs.iter()))
    }

    /// Live runs in `(after, through]`, in ID order.
    pub(crate) fn runs_by_id(
        &self,
        after: u64,
        through: u64,
    ) -> impl Iterator<Item = &Arc<RunMeta>> {
        self.by_id
            .range((Bound::Excluded(after), Bound::Included(through.max(after))))
            .map(|(_, run)| run)
    }

    pub(crate) fn run_by_id(&self, id: u64) -> Option<&Arc<RunMeta>> {
        self.by_id.get(&id)
    }

    /// See [`Manifest::visits`].
    pub fn pick_visits(&self) -> u64 {
        self.visits.get()
    }

    /// The sums of all runs ([`Manifest::garbage`] of it = the shard's garbage estimate).
    pub fn space(&self) -> Space {
        self.total
    }

    fn locked(&self, tier: u32, lo: &Gk, hi: Option<&Gk>) -> bool {
        self.locks
            .iter()
            .any(|l| l.tier == tier && overlaps(&l.lo, l.hi.as_ref(), lo, hi))
    }

    /// Some tier deeper than `tier` holds data in `[lo, hi)`.
    fn data_below(&self, tier: u32, lo: &Gk, hi: Option<&Gk>) -> bool {
        self.tiers.iter().skip(tier as usize).any(|parts| {
            let i = match part_at(parts, lo.id, &lo.key) {
                Ok(i) | Err(i) => i,
            };
            parts
                .get(i)
                .is_some_and(|p| overlaps(&p.lo, p.hi.as_ref(), lo, hi))
        })
    }

    /// Regions of `[lo, hi)` against the partitions of tier `tier` (gaps and partitions in order).
    fn regions(&self, tier: u32, lo: &Gk, hi: Option<&Gk>) -> Vec<Region> {
        let parts: &[Part] = self.tiers.get(tier as usize - 1).map_or(&[], |v| &v[..]);
        let mut out = Vec::new();
        let mut cur = lo.clone();
        let start = match part_at(parts, lo.id, &lo.key) {
            Ok(i) | Err(i) => i,
        };
        for p in &parts[start..] {
            if !below(hi, p.lo.id, &p.lo.key) {
                break;
            }
            if p.lo > cur {
                out.push(Region {
                    lo: cur,
                    hi: Some(p.lo.clone()),
                    part: None,
                });
                cur = p.lo.clone();
            }
            let end = match (&p.hi, hi) {
                (Some(a), Some(b)) => Some(a.min(b).clone()),
                (Some(a), None) => Some(a.clone()),
                (None, b) => b.cloned(),
            };
            out.push(Region {
                lo: cur,
                hi: end.clone(),
                part: Some((p.lo.clone(), p.hi.clone())),
            });
            match end {
                Some(e) => cur = e,
                None => return out,
            }
        }
        if below(hi, cur.id, &cur.key) {
            out.push(Region {
                lo: cur,
                hi: hi.cloned(),
                part: None,
            });
        }
        out
    }

    /// Piece size of new partitions cut in gaps: one flush unit, at least one chunk (adr 0610 am. 6). A smaller
    /// partition pays a merge's fixed cost (run meta, manifest record, pick) for less data than a flush carries, and
    /// below one chunk its chunks are short and rewritten by every merge; a size-tiered merge of `FAN` flush-sized
    /// runs cuts `FAN` pieces. A cut relative to the input would let garbage merges of small groups cut `FAN` ever
    /// smaller partitions, tier by tier.
    fn cut(&self) -> u64 {
        self.n0.max(super::CHUNK_TARGET as u64)
    }

    /// Reserve the output run ids of a merge of `input` payload bytes into `regions` regions: one per partition
    /// region, per gap at most one piece more than its share of `input / cut` pieces.
    fn reserve_ids(&mut self, input: u64, regions: usize) -> (u64, u64) {
        let first_id = self.next_run_id;
        self.next_run_id += regions as u64 + input.div_ceil(self.cut()) + 1;
        (first_id, self.next_run_id)
    }

    /// A push-down (or in-place bottom merge) of one group (`group`: tier 0's oldest [`FAN`] runs or all runs of a
    /// partition, newest first). A size-tiered pick takes at most [`Manifest::set_max_inputs`] of the group's oldest
    /// runs; a part of a partition always moves down (its output holds older data than the runs staying, so it may not
    /// stay in their tier with a newer id). A garbage-driven pick takes the whole group or nothing (`None`).
    fn pick(&mut self, group: Vec<Arc<RunMeta>>, src: Place, gc: bool) -> Option<MergePick> {
        let dst = src.tier + 1;
        let (lo, hi) = (src.lo, src.hi);
        let k = group.len().min(self.max_inputs);
        if k == 0 || gc && k < group.len() {
            return None;
        }
        let whole = k == group.len();
        let mut inputs = group;
        inputs.drain(..inputs.len() - k);
        if self.reserved(&inputs, gc) {
            return None;
        }
        let regions = self.regions(dst, &lo, hi.as_ref());
        let bottom = !self.data_below(src.tier, &lo, hi.as_ref());
        let input: u64 = inputs.iter().map(|r| r.data_bytes()).sum();
        let (first_id, end_id) = self.reserve_ids(input, regions.len());
        let owner = inputs[0].id;
        for tier in [src.tier, dst] {
            self.locks.push(Lock {
                owner,
                tier,
                lo: lo.clone(),
                hi: hi.clone(),
            });
        }
        Some(MergePick {
            inputs,
            bottom,
            src_tier: src.tier,
            dst_tier: dst,
            regions,
            cut: self.cut(),
            stay: src.tier > 0 && bottom && whole,
            first_id,
            end_id,
            gc,
        })
    }

    /// A column merge (adr 0610 am. 6): the group `src` and every deeper partition of its column `[lo, hi)` merge
    /// into new partitions of the column's deepest tier `dst` (a bottom merge: tombstones and what they shadow
    /// vanish). The group and the column's range in every tier below it stay locked until the install. `None`: the
    /// column takes more inputs than one manifest txn holds ([`Manifest::set_max_inputs`]); a column is merged whole or
    /// not at all.
    fn pick_col(
        &mut self,
        inputs: Vec<Arc<RunMeta>>,
        src: Place,
        (lo, hi, dst): Column,
    ) -> Option<MergePick> {
        if inputs.len() > self.max_inputs || self.reserved(&inputs, true) {
            return None;
        }
        let input: u64 = inputs.iter().map(|r| r.data_bytes()).sum();
        let (first_id, end_id) = self.reserve_ids(input, 1);
        let owner = inputs[0].id;
        self.locks.push(Lock {
            owner,
            tier: src.tier,
            lo: src.lo,
            hi: src.hi,
        });
        for tier in src.tier + 1..=dst {
            self.locks.push(Lock {
                owner,
                tier,
                lo: lo.clone(),
                hi: hi.clone(),
            });
        }
        Some(MergePick {
            inputs,
            bottom: true,
            src_tier: src.tier,
            dst_tier: dst,
            regions: vec![Region { lo, hi, part: None }],
            cut: self.cut(),
            stay: false,
            first_id,
            end_id,
            gc: true,
        })
    }

    /// Force a bottom merge around a run selected by the manual job. Whole lower partitions in the resulting
    /// column preserve the versions of keys outside the original scope as well as the selected keys.
    ///
    /// Tier zero takes the seed and its older overlapping runs. An oversized tier-zero column can use a
    /// bounded push-down of its oldest dependency. A tiered partition takes as many oldest runs as its
    /// lower closure leaves room for; a partial group moves down to stay older than its retained runs.
    pub(crate) fn pick_manual(
        &mut self,
        seed: &Arc<RunMeta>,
        top_scan: &mut Option<ManualTopScan>,
    ) -> ManualPick {
        // Reservations exclude automatic picks, not the manual job that owns them. Keep the
        // automatic idle cache intact while temporarily bypassing its reservation filter.
        let reservation = self.reservation.take();
        let pick = self.pick_manual_unreserved(seed, top_scan);
        self.reservation = reservation;
        pick
    }

    fn pick_manual_unreserved(
        &mut self,
        seed: &Arc<RunMeta>,
        top_scan: &mut Option<ManualTopScan>,
    ) -> ManualPick {
        let src = seed.place.clone();
        let t = src.tier;
        if self.locked(t, &src.lo, src.hi.as_ref()) {
            return ManualPick::Busy;
        }
        let Some(budget) = self.max_inputs.checked_sub(1) else {
            return ManualPick::Budget;
        };
        if t == 0 {
            return self.pick_manual_top(seed, budget, top_scan);
        }
        let i = self.find(t, &src.lo).expect("live manual seed partition");
        let group = &self.tiers[t as usize - 1][i].runs;
        let Some((col, older)) = self.manual_column(t, &src.lo, src.hi.as_ref(), budget) else {
            return ManualPick::Budget;
        };
        let take = group.len().min(self.max_inputs - older.len());
        let mut inputs = group[group.len() - take..].to_vec();
        inputs.extend(older);
        let partial_partition = take < group.len();
        self.pick_manual_bottom(inputs, src, col, partial_partition)
    }

    fn pick_manual_bottom(
        &mut self,
        inputs: Vec<Arc<RunMeta>>,
        src: Place,
        mut col: Column,
        partial_partition: bool,
    ) -> ManualPick {
        let t = src.tier;
        col.2 = col.2.max(t + u32::from(t == 0 || partial_partition));
        if (t + 1..=col.2).any(|tier| self.locked(tier, &col.0, col.1.as_ref())) {
            return ManualPick::Busy;
        }
        let mut pick = self
            .pick_col(inputs, src, col)
            .expect("manual input budget");
        // A prefix install advances residual partition bounds. If the source keeps any newer runs,
        // their original partition would then overlap the advanced residual partition.
        pick.gc = !partial_partition;
        ManualPick::Ready(pick)
    }

    /// Walk older tier-0 runs in age order. A skipped run cannot touch the newer inputs currently selected
    /// and keeps priority over any subsequently selected older inputs. Only use the selected tier-0
    /// coverage for these checks; a lower partition may spread wider without changing tier-0 precedence.
    fn pick_manual_top(
        &mut self,
        seed: &Arc<RunMeta>,
        budget: usize,
        top_scan: &mut Option<ManualTopScan>,
    ) -> ManualPick {
        const RUNS_PER_POLL: usize = 32;
        let mut scan = top_scan
            .take()
            .filter(|scan| scan.seed == seed.id)
            .unwrap_or_else(|| ManualTopScan {
                seed: seed.id,
                after: seed.id,
                limit: self.max_inputs,
                bounds: run_span(seed).unwrap_or_else(KeySpan::whole),
                inputs: vec![seed.clone()],
                oldest: seed.clone(),
                total: 1,
            });
        let start = self.top.partition_point(|r| r.id >= scan.after);
        let end = (start + RUNS_PER_POLL).min(self.top.len());
        for r in &self.top[start..end] {
            scan.after = r.id;
            if scan.bounds.overlaps_run(r) {
                let r_bounds = run_span(r).expect("overlapping run has bounds");
                scan.bounds.extend(r_bounds);
                scan.total += 1;
                if scan.inputs.len() < scan.limit {
                    scan.inputs.push(Arc::clone(r));
                }
                scan.oldest = r.clone();
            }
        }
        if end < self.top.len() {
            *top_scan = Some(scan);
            return ManualPick::Scanning;
        }
        let ManualTopScan {
            bounds,
            mut inputs,
            oldest,
            total,
            limit,
            ..
        } = scan;
        if let Some((col, lower)) = self
            .max_inputs
            .min(limit)
            .checked_sub(total)
            .and_then(|remaining| self.manual_column(0, &bounds.lo, bounds.hi.as_ref(), remaining))
        {
            inputs.extend(lower);
            return self.pick_manual_bottom(inputs, Place::default(), col, false);
        }
        // If the full column is over budget, an oldest dependency can safely compact alone with its
        // lower closure: there were no older tier-zero overlaps after the last run added above.
        let Some(bounds) = run_span(&oldest) else {
            return ManualPick::Budget;
        };
        if oldest.id != seed.id
            && let Some((col, lower)) =
                self.manual_column(0, &bounds.lo, bounds.hi.as_ref(), budget)
        {
            inputs.clear();
            inputs.push(oldest);
            inputs.extend(lower);
            return self.pick_manual_bottom(inputs, Place::default(), col, false);
        }
        self.pick_manual_pushdown(oldest, bounds, budget)
    }

    /// Existing tier-one boundaries can break up a wide root, or let one group consolidate with an
    /// already deeper column. Never push from a tiered source here, so the fallback cannot cycle.
    fn pick_manual_pushdown(
        &mut self,
        root: Arc<RunMeta>,
        bounds: KeySpan,
        budget: usize,
    ) -> ManualPick {
        const MAX_TARGET_PARTS: usize = 32;
        let Some(parts) = self.tiers.first().filter(|_| budget > 0) else {
            return ManualPick::Budget;
        };
        let (Ok(start) | Err(start)) = part_at(parts, bounds.lo.id, &bounds.lo.key);
        let parts = &parts[start..];
        let n = parts.partition_point(|p| below(bounds.hi.as_ref(), p.lo.id, &p.lo.key));
        if n == 0 || n > MAX_TARGET_PARTS {
            return ManualPick::Budget;
        }
        let p = &parts[0];
        let contained = n == 1
            && p.lo <= bounds.lo
            && p.hi
                .as_ref()
                .is_none_or(|end| bounds.hi.as_ref().is_some_and(|hi| hi <= end));
        if contained
            && !self
                .manual_column(1, &p.lo, p.hi.as_ref(), budget)
                .is_some_and(|(col, _)| col.2 > 1)
        {
            return ManualPick::Budget;
        }
        if self.locked(1, &bounds.lo, bounds.hi.as_ref()) {
            return ManualPick::Busy;
        }
        let src = Place {
            tier: 0,
            lo: bounds.lo,
            hi: bounds.hi,
        };
        ManualPick::Ready(
            self.pick(vec![root], src, false)
                .expect("one manual input fits"),
        )
    }

    fn manual_column(
        &self,
        tier: u32,
        lo: &Gk,
        hi: Option<&Gk>,
        budget: usize,
    ) -> Option<(Column, Vec<Arc<RunMeta>>)> {
        let mut runs = Vec::new();
        let col = self.column_while(tier, lo, hi, |t, i| {
            let group = &self.tiers[t as usize - 1][i].runs;
            if group.len() > budget - runs.len() {
                return false;
            }
            runs.extend(group.iter().cloned());
            true
        })?;
        Some((col, runs))
    }
    /// Reserve manual inputs before selection, so rejected candidates consume no IDs or locks.
    pub(crate) fn set_reservation(
        &mut self,
        reservation: Option<Arc<BTreeSet<u64>>>,
        pressure: bool,
    ) {
        if self.reservation != reservation
            || (reservation.is_some() && self.reservation_pressure != pressure)
        {
            self.idle = None;
        }
        self.reservation = reservation;
        self.reservation_pressure = pressure;
    }

    fn reserved(&self, inputs: &[Arc<RunMeta>], gc: bool) -> bool {
        !(gc && self.reservation_pressure)
            && self
                .reservation
                .as_ref()
                .is_some_and(|ids| inputs.iter().any(|r| ids.contains(&r.id)))
    }

    /// The next merge by the policy (its inputs and targets stay locked until [`Manifest::install_merge`]), in this
    /// order (adr 0610 am. 5, am. 6):
    /// - `pressure` (the shard is short of space): garbage-driven at [`GC_AMP_PRESSURE`];
    /// - the size-tiered policy ([`Manifest::pick_sized`]): it keeps the run count per group below [`FAN`] (the read
    ///   bound), so garbage-driven merges never starve it;
    /// - routine GC at [`GC_AMP`].
    ///
    /// A garbage-driven merge is a column merge ([`Manifest::pick_col`]): a group with its column, the data its
    /// tombstones can shadow, so the garbage it is chosen for vanishes in this merge (a push-down only carries
    /// tombstones one tier closer and reclaims nothing). It is chosen when the column's garbage share reaches the
    /// arm's target, i.e. when the live bytes it rewrites per reclaimed byte stay within the target's bound: best
    /// share first among the partitions' columns, else the oldest tier-0 runs and their remaining column once the
    /// shard as a whole is at its target. A completed prefix outside those runs' key/range coverage is left alone.
    /// The garbage leaves with the merge; a column is picked again only
    /// after new runs brought new garbage.
    ///
    /// Cost per call: the size-tiered candidates and the GC candidates are kept sorted as runs are installed and
    /// removed (O(log n) per call); a partition's column is re-estimated once after it gained a run (charged to that
    /// install) and once more when it reaches the front.
    pub fn pick_merge(&mut self, pressure: bool) -> Option<MergePick> {
        self.pick_merge_in(pressure, None)
    }

    /// [`Manifest::pick_merge`] restricted to the partitions overlapping `span` (`None` = the whole keyspace). A
    /// restricted pick never reads or sets the idle cache: "nothing in this span" says nothing about the rest.
    pub fn pick_merge_in(&mut self, pressure: bool, span: Option<&KeySpan>) -> Option<MergePick> {
        self.density_picked = false;
        self.density_read_gated = false;
        if span.is_some() {
            return pressure
                .then(|| self.pick_gc_in(GC_AMP_PRESSURE, span))
                .flatten()
                .or_else(|| self.pick_sized_in(span))
                .or_else(|| self.pick_gc_in(GC_AMP, span));
        }
        if self.idle == Some(pressure) {
            return None;
        }
        let p = pressure
            .then(|| self.pick_gc(GC_AMP_PRESSURE))
            .flatten()
            .or_else(|| self.pick_sized())
            .or_else(|| self.pick_gc(GC_AMP))
            .or_else(|| {
                let p = self
                    .tombstone_cleanup
                    .then(|| self.pick_density(pressure))
                    .flatten();
                self.density_picked = p.is_some();
                p
            });
        if p.is_none() {
            self.idle = Some(pressure);
        }
        p
    }

    /// Density fallback uses the existing whole-partition downward closure. Ranking charges every byte
    /// actually rewritten, rather than unrelated bytes elsewhere in the shard. Tier zero takes a suffix of its oldest
    /// fanout group so no omitted older tier-zero value can survive a dropped tombstone.
    pub(super) fn pick_density(&mut self, pressure: bool) -> Option<MergePick> {
        const MIN_TOMBSTONES: u64 = 4096;
        const DENSITY_DENOMINATOR: u128 = 2; // at least 50% point tombstones
        let dense = |s: &Space| {
            s.tombs >= MIN_TOMBSTONES
                && u128::from(s.tombs) * DENSITY_DENOMINATOR
                    >= u128::from(s.puts) + u128::from(s.tombs)
        };
        let gated = !pressure && !self.density_read_allowed;
        if gated && self.density_read_gate_counted {
            return None;
        }
        let start = self.top.len().saturating_sub(FAN);
        let candidates = self
            .top_spaces
            .iter()
            .enumerate()
            .skip(start)
            .filter(|(_, s)| dense(s))
            .map(|(i, _)| (0, i))
            .chain(self.tiers.iter().enumerate().flat_map(|(t, parts)| {
                parts
                    .iter()
                    .enumerate()
                    .filter(|(_, p)| p.spaces.iter().any(dense))
                    .map(move |(i, _)| (t as u32 + 1, i))
            }));
        let mut best = None;
        for (t, i) in candidates {
            self.visits.set(self.visits.get() + 1);
            let (inputs, mut sum, src) = if t == 0 {
                let mut sum = Space::default();
                for s in &self.top_spaces[i..] {
                    sum += *s;
                }
                (&self.top[i..], sum, Place::default())
            } else {
                let p = &self.tiers[t as usize - 1][i];
                (
                    p.runs.as_slice(),
                    p.sum,
                    Place {
                        tier: t,
                        lo: p.lo.clone(),
                        hi: p.hi.clone(),
                    },
                )
            };
            let (lo, hi) = if t == 0 {
                let span = inputs
                    .iter()
                    .filter_map(|r| run_span(r))
                    .reduce(|mut a, b| {
                        a.extend(b);
                        a
                    })?;
                (span.lo, span.hi)
            } else {
                (src.lo.clone(), src.hi.clone())
            };
            let mut parts = Vec::new();
            let mut col = self.column(t, &lo, hi.as_ref(), |k, j| parts.push((k, j)));
            col.2 = col.2.max(t + 1);
            if self.locked(t, &src.lo, src.hi.as_ref())
                || (t + 1..=col.2).any(|k| self.locked(k, &col.0, col.1.as_ref()))
            {
                continue;
            }
            for &(k, j) in &parts {
                sum += self.tiers[k as usize - 1][j].sum;
            }
            if self.reserved(inputs, true)
                || parts
                    .iter()
                    .any(|&(k, j)| self.reserved(&self.tiers[k as usize - 1][j].runs, true))
            {
                continue;
            }
            if sum.runs > self.max_inputs as u64 {
                continue;
            }
            if gated {
                self.density_read_gated = true;
                self.density_read_gate_counted = true;
                return None;
            }
            // Strict improvement preserves the old stable sort's first-candidate tie break.
            if best.as_ref().is_none_or(|(tombs, bytes, _, _, _)| {
                (sum.tombs as u128) * (*bytes as u128) > (*tombs as u128) * (sum.bytes as u128)
            }) {
                best = Some((sum.tombs, sum.bytes, (t, i, parts), src, col));
            }
        }
        let (_, _, (t, i, parts), src, col) = best?;
        let mut inputs = if t == 0 {
            self.top[i..].to_vec()
        } else {
            self.tiers[t as usize - 1][i].runs.clone()
        };
        for (k, j) in parts {
            inputs.extend(self.tiers[k as usize - 1][j].runs.iter().cloned());
        }
        self.pick_col(inputs, src, col)
    }

    /// Index of the partition of tier `t >= 1` starting at `lo`.
    fn find(&self, t: u32, lo: &Gk) -> Option<usize> {
        self.tiers
            .get(t as usize - 1)?
            .binary_search_by(|p| p.lo.cmp(lo))
            .ok()
    }

    /// The size-tiered policy alone: tier 0 holding [`FAN`] runs merges its oldest [`FAN`] runs, a partition holding
    /// [`FAN`] runs merges all of them (tier 0 first, then the partitions tier by tier). The crash matrix picks it to
    /// cut a known merge type.
    pub fn pick_sized(&mut self) -> Option<MergePick> {
        self.pick_sized_in(None)
    }

    /// [`Manifest::pick_sized`] over the partitions overlapping `span` (tier 0 covers the whole keyspace, so its rule
    /// is unchanged).
    fn pick_sized_in(&mut self, span: Option<&KeySpan>) -> Option<MergePick> {
        let whole = Place::default();
        if self.top.len() >= FAN
            && !self.locked(0, &whole.lo, None)
            && !self.locked(1, &whole.lo, None)
        {
            let inputs = self.top[self.top.len() - FAN..].to_vec();
            if let Some(p) = self.pick(inputs, whole, false) {
                return Some(p);
            }
        }
        let mut after: Option<(u32, Gk)> = None;
        loop {
            let (t, i) = self
                .full
                .range((
                    after
                        .as_ref()
                        .map_or(Bound::Unbounded, |a| Bound::Excluded(a.clone())),
                    Bound::Unbounded,
                ))
                .find_map(|(t, lo)| {
                    self.visits.set(self.visits.get() + 1);
                    let i = self.find(*t, lo)?;
                    let p = &self.tiers[*t as usize - 1][i];
                    (!self.locked(*t, &p.lo, p.hi.as_ref())
                        && !self.locked(t + 1, &p.lo, p.hi.as_ref())
                        && in_span(span, &p.lo, p.hi.as_ref()))
                    .then_some((*t, i))
                })?;
            let p = &self.tiers[t as usize - 1][i];
            let src = Place {
                tier: t,
                lo: p.lo.clone(),
                hi: p.hi.clone(),
            };
            after = Some((t, p.lo.clone()));
            let inputs = p.runs.clone();
            if let Some(m) = self.pick(inputs, src, false) {
                return Some(m);
            }
        }
    }

    /// Read-driven fallback: consolidate a group contributing multiple data
    /// sources at a hot LIST position. Reuse normal age ordering, locks and
    /// publication. Shared groups may contain cold data; charge their full bytes.
    pub(crate) fn pick_read_consolidation(
        &mut self,
        id: OmapId,
        key: &[u8],
        budget: u64,
    ) -> Option<MergePick> {
        let data_at = |r: &Arc<RunMeta>| {
            r.fences.get(r.seek_chunk(id, key)).is_some_and(|f| {
                super::cmp_gk(f.first_id, &f.first, id, key) != Ordering::Greater
                    && super::cmp_gk(f.last_id, &f.last, id, key) != Ordering::Less
            })
        };
        let count = |rs: &[Arc<RunMeta>]| rs.iter().filter(|r| data_at(r)).count();
        let sources = count(&self.top)
            + self
                .tiers
                .iter()
                .filter_map(|parts| part_at(parts, id, key).ok().map(|i| count(&parts[i].runs)))
                .sum::<usize>();
        if sources < 3 {
            return None;
        }
        let fits = |rs: &[Arc<RunMeta>]| {
            !self.reserved(rs, false)
                && rs.len() >= 2
                && rs.len() <= self.max_inputs
                && count(rs) >= 2
                && rs.iter().map(|r| r.data_bytes()).sum::<u64>() <= budget
        };
        let whole = Place::default();
        if fits(&self.top) && !self.locked(0, &whole.lo, None) && !self.locked(1, &whole.lo, None) {
            return self.pick(self.top.clone(), whole, false);
        }
        for (ti, parts) in self.tiers.iter().enumerate() {
            let Ok(i) = part_at(parts, id, key) else {
                continue;
            };
            let p = &parts[i];
            let t = ti as u32 + 1;
            if fits(&p.runs)
                && !self.locked(t, &p.lo, p.hi.as_ref())
                && !self.locked(t + 1, &p.lo, p.hi.as_ref())
            {
                let inputs = p.runs.clone();
                let src = Place {
                    tier: t,
                    lo: p.lo.clone(),
                    hi: p.hi.clone(),
                };
                return self.pick(inputs, src, false);
            }
        }
        None
    }

    /// Device bytes of one flush output: `1.05 x n0` (format overhead 5 %, adr 0610 phase 0).
    pub fn flush_out(&self) -> u64 {
        self.n0 * 21 / 20
    }

    /// Space the engine needs free beside its runs (adr 0610 am. 5): one flush output, one merge output and the
    /// inputs a merge freed that stay held until the next checkpoint, one [`Manifest::flush_out`] each. Free space below
    /// it is space pressure.
    pub fn slack(&self) -> u64 {
        3 * self.flush_out()
    }

    /// Accounted run/lease bytes exceed the routine GC target: `GC_AMP x live + slack - 2 x flush_out`, where live
    /// is run payload less estimated garbage. Foreground admission combines this debt with physical pressure and an
    /// active merge; debt alone does not stop writes or guarantee a hard used/live bound while they continue.
    /// The two possible memtable flush outputs retain their allowance within the engine's slack.
    pub fn space_debt(&self, used: u64) -> bool {
        let t = &self.total;
        let live = t.bytes - self.garbage(t).min(t.bytes);
        let (num, den) = GC_AMP;
        let room = self.slack() - 2 * self.flush_out();
        u128::from(used) * u128::from(den)
            > u128::from(live) * u128::from(num) + u128::from(room) * u128::from(den)
    }

    /// Estimated garbage bytes of `s` (see [`Space`]): its tombstones, the puts they shadow at the shard's average put
    /// size, and the chunks its range tombstones cover.
    pub fn garbage(&self, s: &Space) -> u64 {
        self.garbage_with(s, 0)
    }

    /// [`Manifest::garbage`] of a group with `dup` overwritten entries ([`overwritten`], adr 0782). The puts shadowed by
    /// the group's point tombstones are older versions too, so the larger of both counts applies, not their sum.
    fn garbage_with(&self, s: &Space, dup: u64) -> u64 {
        let t = &self.total;
        let at_mean =
            |n: u64| (u128::from(n) * u128::from(t.put_bytes) / u128::from(t.puts.max(1))) as u64;
        s.tomb_bytes + at_mean(s.tombs.max(dup)) + s.shadow
    }

    /// Estimated garbage of the whole run set, overwrites included: the space gauge (`olsm_space_garbage_bytes`).
    pub fn garbage_total(&self) -> u64 {
        let dup = match self.total_dup.get() {
            Some(d) => d,
            None => {
                let d = overwritten(
                    self.top
                        .iter()
                        .chain(self.tiers.iter().flatten().flat_map(|p| p.runs.iter())),
                );
                self.total_dup.set(Some(d));
                d
            }
        };
        self.garbage_with(&self.total, dup)
    }

    /// The column of the range `[lo, hi)` of a group of tier `tier`: every deeper partition overlapping the range,
    /// closed downwards (a partition taken at one tier widens the range the deeper tiers are matched against, so the
    /// column holds every older version of every key it holds). `f(tier, index)` sees each partition taken, tier by
    /// tier in key order. Returns the closed range and the deepest tier taken (`tier` itself: nothing deeper overlaps,
    /// the group is at the bottom). Partitions of one tier above that are not taken hold newer data than the column's
    /// output at its deepest tier, so the age order of every key holds after the install.
    fn column(&self, tier: u32, lo: &Gk, hi: Option<&Gk>, mut f: impl FnMut(u32, usize)) -> Column {
        self.column_while(tier, lo, hi, |t, i| {
            f(t, i);
            true
        })
        .expect("unlimited column")
    }

    /// Walk a column, returning early if the visitor cannot take the next partition.
    fn column_while(
        &self,
        tier: u32,
        lo: &Gk,
        hi: Option<&Gk>,
        mut take: impl FnMut(u32, usize) -> bool,
    ) -> Option<Column> {
        let (mut lo, mut hi) = (lo.clone(), hi.cloned());
        let mut deepest = tier;
        for (ti, parts) in self.tiers.iter().enumerate().skip(tier as usize) {
            let t = ti as u32 + 1;
            let mut i = match part_at(parts, lo.id, &lo.key) {
                Ok(i) | Err(i) => i,
            };
            while let Some(p) = parts.get(i) {
                if !below(hi.as_ref(), p.lo.id, &p.lo.key) {
                    break;
                }
                if p.lo < lo {
                    lo = p.lo.clone();
                }
                hi = match (hi, &p.hi) {
                    (Some(a), Some(b)) => Some(a.max(b.clone())),
                    _ => None,
                };
                self.visits.set(self.visits.get() + 1);
                if !take(t, i) {
                    return None;
                }
                deepest = t;
                i += 1;
            }
        }
        Some((lo, hi, deepest))
    }

    /// Garbage share of the column of partition `i` of tier `t`, overwrites within the column included.
    fn col_share(&self, t: u32, i: usize) -> Share {
        self.col_share_dup(t, i).0
    }

    /// [`Manifest::col_share`] and the column's overwritten entries.
    fn col_share_dup(&self, t: u32, i: usize) -> (Share, u64) {
        let p = &self.tiers[t as usize - 1][i];
        let mut s = p.sum;
        let mut runs: Vec<&Arc<RunMeta>> = p.runs.iter().collect();
        self.column(t, &p.lo, p.hi.as_ref(), |k, j| {
            let q = &self.tiers[k as usize - 1][j];
            s += q.sum;
            runs.extend(q.runs.iter());
        });
        let dup = if self.overwrites {
            overwritten(runs)
        } else {
            0
        };
        (
            Share {
                g: self.garbage_with(&s, dup),
                b: s.bytes,
            },
            dup,
        )
    }

    /// Garbage share of the shard's column: tier 0's oldest [`FAN`] runs (the newer ones may not move below them)
    /// and every partition.
    fn shard_share(&self) -> Share {
        let newer = self.top.len().saturating_sub(FAN);
        let mut s = self.total;
        for x in &self.top_spaces[..newer] {
            s -= *x;
        }
        let dup = if self.overwrites {
            overwritten(
                self.top[newer..]
                    .iter()
                    .chain(self.tiers.iter().flatten().flat_map(|p| p.runs.iter())),
            )
        } else {
            0
        };
        Share {
            g: self.garbage_with(&s, dup),
            b: s.bytes,
        }
    }

    /// Record the column share of partition `(t, lo)` as a GC candidate (`None`: not one).
    fn set_due(&mut self, t: u32, lo: &Gk, share: Option<Share>) {
        if let Some(old) = self.due_of.remove(&(t, lo.clone())) {
            self.due.remove(&(old, t, lo.clone()));
        }
        if let Some(sh) = share {
            self.due.insert((sh, t, lo.clone()));
            self.due_of.insert((t, lo.clone()), sh);
        }
    }

    /// Re-estimate the columns of the partitions that gained a run. A partition without garbage of its own and without
    /// overwrites in its column is no candidate: its column adds only its own bytes to the columns of the partitions
    /// below it. Overwrites count for the newer partition, whose column holds the versions it shadows (adr 0782).
    fn refresh_due(&mut self) {
        let mut dirty = std::mem::take(&mut self.dirty);
        dirty.sort();
        dirty.dedup();
        for (t, lo) in dirty {
            let share = self.find(t, &lo).and_then(|i| {
                let own = self.garbage(&self.tiers[t as usize - 1][i].sum);
                let (sh, dup) = self.col_share_dup(t, i);
                (own > 0 || dup > 0).then_some(sh)
            });
            let share = share.filter(|sh| sh.due(GC_AMP_PRESSURE));
            self.set_due(t, &lo, share);
        }
    }

    /// The column merge of partition `i` of tier `t` (a plain bottom merge when nothing deeper overlaps it); `None`
    /// while a merge holds a part of it.
    fn pick_part_col(&mut self, t: u32, i: usize) -> Option<MergePick> {
        let p = &self.tiers[t as usize - 1][i];
        let src = Place {
            tier: t,
            lo: p.lo.clone(),
            hi: p.hi.clone(),
        };
        let mut taken = Vec::new();
        let col = self.column(t, &src.lo, src.hi.as_ref(), |k, j| taken.push((k, j)));
        if self.locked(t, &src.lo, src.hi.as_ref())
            || (t + 1..=col.2.max(t + 1)).any(|k| self.locked(k, &col.0, col.1.as_ref()))
        {
            return None;
        }
        let mut inputs = p.runs.clone();
        if col.2 == t {
            return self.pick(inputs, src, true);
        }
        for (k, j) in taken {
            inputs.extend(self.tiers[k as usize - 1][j].runs.iter().cloned());
        }
        self.pick_col(inputs, src, col)
    }

    /// The shard's whole column, including tier-only garbage or garbage before tier 0's remaining coverage.
    fn pick_whole_shard_col(&mut self) -> Option<MergePick> {
        let whole = Place::default();
        let deepest = self.tiers.len() as u32;
        if (0..=deepest.max(1)).any(|k| self.locked(k, &whole.lo, None)) {
            return None;
        }
        let mut inputs = self.top[self.top.len().saturating_sub(FAN)..].to_vec();
        if deepest == 0 {
            return (!inputs.is_empty())
                .then(|| self.pick(inputs, whole, true))
                .flatten();
        }
        for p in self.tiers.iter().flatten() {
            inputs.extend(p.runs.iter().cloned());
        }
        self.pick_col(inputs, whole, (Gk::MIN, None, deepest))
    }

    /// The oldest tier-0 runs' remaining column. A prefix already reclaimed by an earlier GC cannot be shadowed by
    /// these inputs once both their entries and range tombstones start later. Excluding that prefix avoids moving
    /// its unchanged runs and rebuilding their metadata again at every subsequent prefix install.
    fn pick_shard_col(&mut self, amp: (u64, u64)) -> Option<MergePick> {
        let start = self.top.len().saturating_sub(FAN);
        let mut inputs = self.top[start..].to_vec();
        let first = inputs
            .iter()
            .flat_map(|r| {
                r.fences
                    .first()
                    .map(|f| Gk {
                        id: f.first_id,
                        key: f.first.clone(),
                    })
                    .into_iter()
                    .chain(r.ranges.first().map(|x| Gk {
                        id: x.id,
                        key: x.first.clone(),
                    }))
            })
            .min();
        let Some(first) = first else {
            return self.pick_whole_shard_col();
        };
        let whole = Place::default();
        if self.locked(0, &whole.lo, None) {
            return None;
        }
        let mut parts = Vec::new();
        let mut col = self.column(0, &first, None, |t, i| parts.push((t, i)));
        let mut sum = Space::default();
        for s in &self.top_spaces[start..] {
            sum += *s;
        }
        for &(t, i) in &parts {
            sum += self.tiers[t as usize - 1][i].sum;
        }
        let dup = if self.overwrites {
            overwritten(
                inputs.iter().chain(
                    parts
                        .iter()
                        .flat_map(|&(t, i)| self.tiers[t as usize - 1][i].runs.iter()),
                ),
            )
        } else {
            0
        };
        if !(Share {
            g: self.garbage_with(&sum, dup),
            b: sum.bytes,
        })
        .due(amp)
        {
            // The coarse shard-wide eligibility may come from garbage outside this coverage. Keep the original
            // whole-column fallback so trimming does not lose that GC work or incorrectly cache the shard as idle.
            return self.pick_whole_shard_col();
        }
        // No deeper partition may overlap these tier-0 keys even when lower tiers contain an earlier clean prefix.
        // Such a bottom merge still writes tier 1, never tier 0 with a non-default place or overlapping LSN ranges.
        col.2 = col.2.max(1);
        if (1..=col.2).any(|t| self.locked(t, &col.0, col.1.as_ref())) {
            return None;
        }
        for (t, i) in parts {
            inputs.extend(self.tiers[t as usize - 1][i].runs.iter().cloned());
        }
        self.pick_col(inputs, whole, col)
    }

    /// After an output-space discard, avoid ordinary picks until pressure subsides.
    pub(crate) fn pick_pressure_gc(&mut self) -> Option<MergePick> {
        self.density_picked = false;
        self.density_read_gated = false;
        self.pick_gc(GC_AMP_PRESSURE)
    }

    /// Garbage-driven pick at `amp` (see [`Manifest::pick_merge`]): the partition column with the highest share at or
    /// above `amp` that no merge holds, else the shard's column when its share is.
    fn pick_gc(&mut self, amp: (u64, u64)) -> Option<MergePick> {
        self.pick_gc_in(amp, None)
    }

    /// [`Manifest::pick_gc`] over the partitions overlapping `span`; a partition outside it is skipped like a held one.
    fn pick_gc_in(&mut self, amp: (u64, u64), span: Option<&KeySpan>) -> Option<MergePick> {
        self.refresh_due();
        // candidates found held by a merge in this call
        let mut held: Vec<(u32, Gk)> = Vec::new();
        loop {
            let next = self
                .due
                .iter()
                .rev()
                .take_while(|(sh, ..)| sh.due(amp))
                .find(|(_, t, lo)| !held.iter().any(|(ht, hl)| ht == t && hl == lo))
                .map(|(_, t, lo)| (*t, lo.clone()));
            let Some((t, lo)) = next else { break };
            self.visits.set(self.visits.get() + 1);
            let Some(i) = self.find(t, &lo) else {
                self.set_due(t, &lo, None);
                continue;
            };
            let part = &self.tiers[t as usize - 1][i];
            if !in_span(span, &part.lo, part.hi.as_ref()) {
                held.push((t, lo.clone()));
                continue;
            }
            // the columns below may have changed since the estimate: the pick uses the current one
            let sh = self.col_share(t, i);
            if !sh.due(amp) {
                self.set_due(t, &lo, sh.due(GC_AMP_PRESSURE).then_some(sh));
                continue;
            }
            match self.pick_part_col(t, i) {
                Some(p) => return Some(p),
                None => held.push((t, lo)),
            }
        }
        if self.shard_share().due(amp) {
            return self.pick_shard_col(amp);
        }
        None
    }

    /// The sums of `run` as a new run of its place: counts from its fences, `shadow` against the runs older than it
    /// (older runs of its group, every deeper tier).
    fn run_space(&self, run: &RunMeta) -> Space {
        let mut s = Space {
            blocks: run.blocks(),
            ram: run.ram() as u64,
            runs: 1,
            range_tombs: run.ranges.len() as u64,
            ..Space::default()
        };
        for f in &run.fences {
            let (len, n, tombs) = (u64::from(f.len), u64::from(f.n), u64::from(f.tombs));
            let tb = len * tombs / n.max(1);
            s.bytes += len;
            s.tombs += tombs;
            s.tomb_bytes += tb;
            s.puts += n - tombs;
            s.put_bytes += len - tb;
        }
        if run.ranges.is_empty() {
            return s;
        }
        let t = run.place.tier as usize;
        let older: &[Arc<RunMeta>] = if t == 0 {
            &self.top
        } else {
            match self.tiers[t - 1].binary_search_by(|p| p.lo.cmp(&run.place.lo)) {
                Ok(i) => &self.tiers[t - 1][i].runs,
                Err(_) => &[],
            }
        };
        for x in &run.ranges {
            for o in older.iter().filter(|o| o.id < run.id) {
                s.shadow += covered(o, x, &run.ranges);
            }
            for parts in self.tiers.iter().skip(t) {
                let i = match part_at(parts, x.id, &x.first) {
                    Ok(i) | Err(i) => i,
                };
                for p in parts[i..].iter().take_while(|p| match &x.end {
                    Some(e) => p.lo.cmp_at(x.id, e) == Ordering::Less,
                    None => p.lo.id <= x.id,
                }) {
                    for o in &p.runs {
                        s.shadow += covered(o, x, &run.ranges);
                    }
                }
            }
        }
        s
    }

    /// Insert `run` by age in its place (creating its partition) with its sums. A GC prefix retains the original
    /// IDs of its suffix runs, so they may precede neither concurrent younger flushes nor another newer residual.
    fn insert(&mut self, run: Arc<RunMeta>) {
        let s = self.run_space(&run);
        self.place(run, s);
    }

    fn place(&mut self, run: Arc<RunMeta>, s: Space) {
        let old = self.by_id.insert(run.id, Arc::clone(&run));
        debug_assert!(old.is_none(), "a live run ID is unique");
        self.idle = None;
        self.total_dup.set(None);
        self.total += s;
        let t = run.place.tier as usize;
        if t == 0 {
            let i = self.top.partition_point(|r| r.id > run.id);
            debug_assert!(self.top.get(i).is_none_or(|r| r.id != run.id));
            self.debt += 1;
            self.top.insert(i, run);
            self.top_spaces.insert(i, s);
            return;
        }
        if self.tiers.len() < t {
            self.tiers.resize(t, Vec::new());
        }
        let parts = &mut self.tiers[t - 1];
        let i = match parts.binary_search_by(|p| p.lo.cmp(&run.place.lo)) {
            Ok(i) => {
                debug_assert_eq!(parts[i].hi, run.place.hi);
                i
            }
            Err(i) => {
                parts.insert(
                    i,
                    Part {
                        lo: run.place.lo.clone(),
                        hi: run.place.hi.clone(),
                        runs: Vec::new(),
                        spaces: Vec::new(),
                        sum: Space::default(),
                    },
                );
                i
            }
        };
        let p = &mut parts[i];
        let at = p.runs.partition_point(|r| r.id > run.id);
        debug_assert!(p.runs.get(at).is_none_or(|r| r.id != run.id));
        p.runs.insert(at, run);
        p.spaces.insert(at, s);
        p.sum += s;
        let (lo, n) = (p.lo.clone(), p.runs.len());
        if n >= FAN {
            self.full.insert((t as u32, lo.clone()));
        }
        self.dirty.push((t as u32, lo));
        self.count_change(t, n - 1, n);
    }

    /// Mount: the sums of every run against the complete run set (the runs were placed without them).
    fn rebuild_sums(&mut self) {
        let mut total = Space::default();
        let mut top = Space::default();
        let spaces: Vec<Space> = self.top.iter().map(|r| self.run_space(r)).collect();
        for s in &spaces {
            top += *s;
        }
        total += top;
        self.top_spaces = spaces;
        for t in 0..self.tiers.len() {
            for i in 0..self.tiers[t].len() {
                let spaces: Vec<Space> = self.tiers[t][i]
                    .runs
                    .iter()
                    .map(|r| self.run_space(r))
                    .collect();
                let mut sum = Space::default();
                for s in &spaces {
                    sum += *s;
                }
                total += sum;
                self.tiers[t][i].spaces = spaces;
                self.tiers[t][i].sum = sum;
            }
        }
        self.total = total;
        self.total_dup.set(None);
    }

    /// Replace the inputs of a finished merge by its output runs and release its locks.
    pub fn install_merge(&mut self, inputs: &[Arc<RunMeta>], out: Vec<RunMeta>) {
        self.install_gc_prefix(inputs, out, Vec::new());
    }

    /// Install a completed key prefix and the unconsumed suffixes of its original inputs, releasing the pick's locks.
    /// The record-only manifest transaction must replace all input descriptors, including same-ID suffix descriptors,
    /// atomically before calling this method. The existing descriptor codec stores each suffix's new metadata pointer
    /// and clipped partition bounds; no replay format changes are needed.
    ///
    /// Suffix runs retain input IDs and LSN ranges. Their tier-0 places stay whole; tiered suffix partitions start at
    /// the cut (or their original lower bound if later). Runs flushed since the pick remain younger than every suffix.
    /// `residuals` may be empty, in which case this is an ordinary completed merge.
    pub fn install_gc_prefix(
        &mut self,
        inputs: &[Arc<RunMeta>],
        out: Vec<RunMeta>,
        mut residuals: Vec<RunMeta>,
    ) {
        self.idle = None;
        self.total_dup.set(None);
        let owner = inputs[0].id;
        self.locks.retain(|l| l.owner != owner);
        for r in inputs {
            let old = self.by_id.remove(&r.id);
            debug_assert!(old.is_some(), "removed input was live");
        }
        let mut gone = Space::default();
        let ntop = inputs.iter().take_while(|r| r.place.tier == 0).count();
        if ntop > 0 {
            let start = self.top.len() - ntop;
            self.debt -= ntop;
            if self.top[start..]
                .iter()
                .zip(inputs)
                .all(|(a, b)| a.id == b.id)
            {
                self.top.truncate(start);
                for s in self.top_spaces.drain(start..) {
                    gone += s;
                }
            } else {
                // Manual picks can leave older, disjoint tier-zero runs in place.
                for r in inputs[..ntop].iter().rev() {
                    let i = self.top.partition_point(|x| x.id > r.id);
                    assert_eq!(self.top[i].id, r.id, "merge's tier-zero input");
                    self.top.remove(i);
                    gone += self.top_spaces.remove(i);
                }
            }
        }
        let mut k = ntop;
        while k < inputs.len() {
            let pl = &inputs[k].place;
            debug_assert!(pl.tier > 0, "tier-0 inputs come first");
            let i = self.find(pl.tier, &pl.lo).expect("merge source partition");
            // the inputs of one partition: its oldest runs (all of them, or the oldest that fit one manifest txn)
            let n = inputs[k..]
                .iter()
                .take_while(|r| r.place.tier == pl.tier && r.place.lo == pl.lo)
                .count();
            let parts = &mut self.tiers[pl.tier as usize - 1];
            let p = &mut parts[i];
            let keep = p.runs.len() - n;
            debug_assert!(
                p.runs[keep..]
                    .iter()
                    .zip(&inputs[k..])
                    .all(|(a, b)| a.id == b.id),
                "a merge takes the oldest runs of a partition"
            );
            k += n;
            let (t, lo) = (pl.tier, p.lo.clone());
            if keep == 0 {
                gone += parts.remove(i).sum;
                self.full.remove(&(t, lo.clone()));
                self.set_due(t, &lo, None);
                self.count_change(t as usize, n, 0);
                continue;
            }
            p.runs.truncate(keep);
            for s in p.spaces.drain(keep..) {
                p.sum -= s;
                gone += s;
            }
            if keep < FAN {
                self.full.remove(&(t, lo.clone()));
            }
            self.dirty.push((t, lo));
            self.count_change(t as usize, keep + n, keep);
        }
        self.total -= gone;
        // Oldest first: range-shadow sums see their older inputs already installed. Placement still sorts by ID,
        // retaining concurrent younger tier-0 flushes in front of the old-ID residuals.
        residuals.sort_unstable_by_key(|r| r.id);
        for r in residuals {
            self.insert(Arc::new(r));
        }
        for r in out {
            self.insert(Arc::new(r));
        }
        while self.tiers.last().is_some_and(|p| p.is_empty()) {
            self.tiers.pop();
        }
    }
}

#[cfg(test)]
mod gc_prefix_tests {
    use super::*;
    use crate::olsm::labdev::MemBlocks;
    use crate::olsm::read::{self, Sources};
    use crate::olsm::run::RunBuilder;

    fn run(
        dev: &mut MemBlocks,
        id: u64,
        lsn: (u64, u64),
        place: Place,
        entries: &[(&[u8], &[u8])],
        ranges: &[(&[u8], Option<&[u8]>)],
    ) -> RunMeta {
        let mut b = RunBuilder::new();
        for (key, value) in entries {
            b.push(dev, OmapId::test(1), key, Some(value)).unwrap();
        }
        for (first, end) in ranges {
            b.add_range(RangeT {
                id: OmapId::test(1),
                first: bytes::Bytes::copy_from_slice(first),
                end: end.map(bytes::Bytes::copy_from_slice),
            });
        }
        let (mut run, _) = b.finish(dev, id, lsn.0, lsn.1).unwrap();
        run.place = place;
        run
    }

    fn place(tier: u32, lo: Gk, hi: Option<Gk>) -> Place {
        Place { tier, lo, hi }
    }

    fn contents(man: &Manifest, dev: &mut MemBlocks) -> Vec<(Vec<u8>, Vec<u8>)> {
        let src = Sources {
            mems: [None; 3],
            top: man.top(),
            tiers: &man.tiers,
        };
        let (rows, more) = read::list(&src, dev, OmapId::test(1), None, b"", usize::MAX).unwrap();
        assert!(!more);
        rows.into_iter()
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .collect()
    }

    fn remount(man: &Manifest, dev: &mut MemBlocks) -> Manifest {
        let descs: Vec<_> = man
            .runs()
            .map(|r| RunDesc::decode(&RunDesc::of(r).encode()).unwrap())
            .collect();
        Manifest::mount(man.n0, man.flushed_lsn, &descs, dev).unwrap()
    }

    #[test]
    fn read_consolidation_obeys_overlap_budget_locks_and_preserves_data() {
        use crate::olsm::job;
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(1 << 20);
        for (i, keys) in [b"adg", b"beh", b"cfi"].iter().enumerate() {
            let entries: Vec<_> = keys
                .iter()
                .map(|k| (std::slice::from_ref(k), b"value".as_slice()))
                .collect();
            man.install_flush(
                Arc::new(run(
                    &mut dev,
                    i as u64 + 1,
                    (i as u64 + 1, i as u64 + 1),
                    Place::default(),
                    &entries,
                    &[],
                )),
                i as u64 + 1,
            );
        }
        man.next_run_id = 4;
        let want = contents(&man, &mut dev);
        let bytes = man.top.iter().map(|r| r.data_bytes()).sum::<u64>();
        assert!(
            man.pick_merge(false).is_none(),
            "ordinary policies leave clean sub-fanout groups alone"
        );
        assert!(
            man.pick_read_consolidation(OmapId::test(2), b"e", bytes)
                .is_none()
        );
        assert!(
            man.pick_read_consolidation(OmapId::test(1), b"a", bytes)
                .is_none(),
            "one source at this key"
        );
        assert!(
            man.pick_read_consolidation(OmapId::test(1), b"e", bytes - 1)
                .is_none()
        );
        man.set_max_inputs(2);
        assert!(
            man.pick_read_consolidation(OmapId::test(1), b"e", bytes)
                .is_none()
        );
        man.set_max_inputs(usize::MAX);
        let p = man
            .pick_read_consolidation(OmapId::test(1), b"e", bytes)
            .unwrap();
        assert!(!p.gc);
        assert_eq!(p.inputs.len(), 3);
        assert!(
            man.pick_read_consolidation(OmapId::test(1), b"e", bytes)
                .is_none(),
            "locked inputs"
        );
        let inputs = p.inputs.clone();
        let out = job::merge(p, &mut dev).unwrap();
        man.install_merge(&inputs, out.runs);
        assert_eq!(contents(&man, &mut dev), want);
        assert_eq!(contents(&remount(&man, &mut dev), &mut dev), want);
        assert!(
            man.pick_read_consolidation(OmapId::test(1), b"e", bytes)
                .is_none(),
            "already consolidated"
        );
    }

    #[test]
    fn buffered_range_coverage_counts_only_wholly_covered_chunks() {
        let mut dev = MemBlocks::default();
        let mut man = Manifest::new(1 << 20);
        let run = Arc::new(run(
            &mut dev,
            1,
            (1, 1),
            Place::default(),
            &[(b"a", b"value"), (b"z", b"value")],
            &[],
        ));
        let bytes: u64 = run.fences.iter().map(|f| u64::from(f.len)).sum();
        man.install_flush(run, 1);
        let mut mem = super::super::mem::Memtable::new();
        mem.del_range(2, OmapId::test(2), bytes::Bytes::new(), None);
        assert_eq!(man.buffered_range_coverage(&mem, u64::MAX), 0);
        mem.del_range(
            3,
            OmapId::test(1),
            bytes::Bytes::new(),
            Some(bytes::Bytes::from_static(b"z")),
        );
        assert_eq!(man.buffered_range_coverage(&mem, u64::MAX), 0);
        mem.del_range(4, OmapId::test(1), bytes::Bytes::new(), None);
        assert_eq!(man.buffered_range_coverage(&mem, u64::MAX), bytes);
        assert!(man.buffered_range_coverage(&mem, 1) >= 1);
    }

    fn assert_contents(man: &Manifest, dev: &mut MemBlocks, expect: &[(&[u8], &[u8])]) {
        let expected: Vec<_> = expect
            .iter()
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .collect();
        assert_eq!(contents(man, dev), expected);
        let mounted = remount(man, dev);
        assert_eq!(contents(&mounted, dev), expected);
        assert_eq!(mounted.space(), man.space());
        assert_debt(man);
        assert_debt(&mounted);
    }

    fn assert_debt(man: &Manifest) {
        let maxima: Vec<_> = man
            .tiers
            .iter()
            .map(|t| t.iter().map(|p| p.runs.len()).max().unwrap_or(0))
            .collect();
        assert_eq!(
            man.tier_maxima().take(maxima.len()).collect::<Vec<_>>(),
            maxima
        );
        assert_eq!(
            man.debt(),
            man.top.len()
                + maxima
                    .iter()
                    .map(|n| n.saturating_sub(FAN - 1))
                    .sum::<usize>()
        );
    }

    #[test]
    fn structural_debt_disjoint_partitions_mount_and_partial_removal() {
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        let mut id = 0;
        for part in 0..64u64 {
            let lo = Gk {
                id: OmapId::test(1),
                key: bytes::Bytes::from(format!("{part:04}")),
            };
            let hi = Gk {
                id: OmapId::test(1),
                key: bytes::Bytes::from(format!("{:04}", part + 1)),
            };
            for _ in 0..FAN - 1 {
                id += 1;
                man.insert(Arc::new(run(
                    &mut dev,
                    id,
                    (id, id),
                    place(1, lo.clone(), Some(hi.clone())),
                    &[(lo.key.as_ref(), b"value")],
                    &[],
                )));
            }
        }
        assert_debt(&man);
        assert_eq!(man.debt(), 0, "many healthy partitions do not stall");
        for _ in 0..40 {
            id += 1;
            man.insert(Arc::new(run(
                &mut dev,
                id,
                (id, id),
                place(
                    1,
                    Gk {
                        id: OmapId::test(1),
                        key: bytes::Bytes::from_static(b"0000"),
                    },
                    Some(Gk {
                        id: OmapId::test(1),
                        key: bytes::Bytes::from_static(b"0001"),
                    }),
                ),
                &[(b"0000", b"new")],
                &[],
            )));
        }
        assert_eq!(man.debt(), 40);
        assert_debt(&man);
        let mounted = remount(&man, &mut dev);
        assert_eq!(mounted.debt(), 40);
        assert_debt(&mounted);
        man.set_max_inputs(8);
        let pick = man.pick_merge(false).unwrap();
        man.install_merge(&pick.inputs, vec![]);
        assert_eq!(man.debt(), 32);
        assert_debt(&man);
    }

    #[test]
    fn gc_prefix_manifest_keeps_concurrent_flush_and_range_suffix() {
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        man.insert(Arc::new(run(
            &mut dev,
            1,
            (1, 1),
            place(2, Gk::MIN, None),
            &[
                (b"a", b"A"),
                (b"b", b"B"),
                (b"c", b"C"),
                (b"d", b"D"),
                (b"e", b"E"),
                (b"f", b"F"),
            ],
            &[],
        )));
        man.insert(Arc::new(run(
            &mut dev,
            2,
            (2, 2),
            place(1, Gk::MIN, None),
            &[(b"b", b"B1"), (b"e", b"E1")],
            &[],
        )));
        man.install_flush(
            Arc::new(run(
                &mut dev,
                3,
                (3, 3),
                Place::default(),
                &[(b"f", b"F3")],
                &[(b"b", Some(b"e"))],
            )),
            3,
        );
        man.install_flush(
            Arc::new(run(
                &mut dev,
                4,
                (4, 4),
                Place::default(),
                &[(b"c", b"C4")],
                &[],
            )),
            4,
        );
        man.next_run_id = 5;
        let pick = man.pick_whole_shard_col().unwrap();
        let younger = man.alloc_run_id();
        man.install_flush(
            Arc::new(run(
                &mut dev,
                younger,
                (5, 5),
                Place::default(),
                &[(b"a", b"A5"), (b"f", b"F5")],
                &[],
            )),
            5,
        );
        let expected: &[(&[u8], &[u8])] =
            &[(b"a", b"A5"), (b"c", b"C4"), (b"e", b"E1"), (b"f", b"F5")];
        assert_contents(&man, &mut dev, expected);
        let cut = Gk::new(OmapId::test(1), b"d");
        let prefix = run(
            &mut dev,
            pick.first_id,
            (1, 4),
            place(2, Gk::MIN, Some(cut.clone())),
            &[(b"a", b"A"), (b"c", b"C4")],
            &[],
        );
        let residuals = vec![
            run(
                &mut dev,
                3,
                (3, 3),
                Place::default(),
                &[(b"f", b"F3")],
                &[(b"d", Some(b"e"))],
            ),
            run(
                &mut dev,
                2,
                (2, 2),
                place(1, cut.clone(), None),
                &[(b"e", b"E1")],
                &[],
            ),
            run(
                &mut dev,
                1,
                (1, 1),
                place(2, cut.clone(), None),
                &[(b"d", b"D"), (b"e", b"E"), (b"f", b"F")],
                &[],
            ),
        ];
        man.install_gc_prefix(&pick.inputs, vec![prefix], residuals);
        assert_contents(&man, &mut dev, expected);
        assert_eq!(
            man.runs_by_id(1, younger).map(|r| r.id).collect::<Vec<_>>(),
            [2, 3, pick.first_id, younger]
        );
        assert!(man.run_by_id(4).is_none());
        assert_eq!(man.run_by_id(2).unwrap().place.lo, cut);
        assert_eq!(
            man.top.iter().map(|r| r.id).collect::<Vec<_>>(),
            [younger, 3]
        );
        assert_eq!((man.top[1].lsn_lo, man.top[1].lsn_hi), (3, 3));
        assert_eq!(man.top[1].ranges[0].first.as_ref(), b"d");
        assert_eq!(man.tiers[1].len(), 2);
        assert_eq!(man.tiers[1][0].hi.as_ref(), Some(&cut));
        assert_eq!(man.tiers[1][1].lo, cut);
        assert!(man.locks.is_empty());
    }

    #[test]
    fn gc_prefix_manifest_preserves_residual_age_inside_a_partition() {
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        for id in [1, 2] {
            let value: &[u8] = if id == 1 { b"old" } else { b"new" };
            man.insert(Arc::new(run(
                &mut dev,
                id,
                (id, id),
                place(1, Gk::MIN, None),
                &[(b"a", value), (b"z", value)],
                &[],
            )));
        }
        man.next_run_id = 3;
        let pick = man.pick_whole_shard_col().unwrap();
        let cut = Gk::new(OmapId::test(1), b"m");
        let prefix = run(
            &mut dev,
            pick.first_id,
            (1, 2),
            place(1, Gk::MIN, Some(cut.clone())),
            &[(b"a", b"new")],
            &[],
        );
        // Deliberately newest first: retaining IDs must not depend on the job's result ordering.
        let residuals = vec![
            run(
                &mut dev,
                2,
                (2, 2),
                place(1, cut.clone(), None),
                &[(b"z", b"new")],
                &[],
            ),
            run(
                &mut dev,
                1,
                (1, 1),
                place(1, cut, None),
                &[(b"z", b"old")],
                &[],
            ),
        ];
        man.install_gc_prefix(&pick.inputs, vec![prefix], residuals);
        assert_contents(&man, &mut dev, &[(b"a", b"new"), (b"z", b"new")]);
        assert_eq!(
            man.tiers[0][1]
                .runs
                .iter()
                .map(|r| r.id)
                .collect::<Vec<_>>(),
            [2, 1]
        );
    }

    #[test]
    fn gc_prefix_manifest_accepts_an_empty_reclaimed_prefix() {
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        man.insert(Arc::new(run(
            &mut dev,
            1,
            (1, 1),
            place(1, Gk::MIN, None),
            &[(b"a", b"old"), (b"z", b"live")],
            &[],
        )));
        man.install_flush(
            Arc::new(run(
                &mut dev,
                2,
                (2, 2),
                Place::default(),
                &[],
                &[(b"a", Some(b"m"))],
            )),
            2,
        );
        man.next_run_id = 3;
        let pick = man.pick_whole_shard_col().unwrap();
        let expected: &[(&[u8], &[u8])] = &[(b"z", b"live")];
        assert_contents(&man, &mut dev, expected);
        let suffix = run(
            &mut dev,
            1,
            (1, 1),
            place(1, Gk::new(OmapId::test(1), b"m"), None),
            &[(b"z", b"live")],
            &[],
        );
        man.install_gc_prefix(&pick.inputs, Vec::new(), vec![suffix]);
        assert_contents(&man, &mut dev, expected);
        assert!(man.top.is_empty());
        assert!(man.locks.is_empty());
        assert_eq!(man.flushed_lsn, 2);
    }

    fn tomb_run(dev: &mut MemBlocks, id: u64, keys: &[&[u8]]) -> RunMeta {
        let mut b = RunBuilder::new();
        for key in keys {
            b.push(dev, OmapId::test(1), key, None).unwrap();
        }
        b.finish(dev, id, id, id).unwrap().0
    }

    #[test]
    fn gc_prefix_manifest_frontier_excludes_completed_prefixes_after_every_mount() {
        use crate::olsm::job;
        use std::collections::BTreeMap;

        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(crate::olsm::CHUNK_TARGET as u64);
        let value = vec![7; 512];
        let keys: Vec<_> = (0..2048).map(|i| format!("k{i:06}").into_bytes()).collect();
        let mut b = RunBuilder::new();
        for key in &keys {
            b.push(&mut dev, OmapId::test(1), key, Some(&value))
                .unwrap();
        }
        let mut base = b.finish(&mut dev, 1, 1, 1).unwrap().0;
        base.place = place(1, Gk::MIN, None);
        man.insert(Arc::new(base));
        let dead: Vec<_> = keys.iter().step_by(2).map(Vec::as_slice).collect();
        man.install_flush(Arc::new(tomb_run(&mut dev, 2, &dead)), 2);
        man.next_run_id = 3;
        let expected: Vec<_> = keys
            .iter()
            .skip(1)
            .step_by(2)
            .map(|k| (k.clone(), value.clone()))
            .collect();
        let mut completed = BTreeMap::new();
        let mut frontier = None;
        let mut prefixes = 0;
        for _ in 0..128 {
            if man.top.is_empty() {
                assert!(prefixes > 2);
                return;
            }
            let pick = man
                .pick_shard_col(GC_AMP)
                .expect("dirty suffix still needs GC");
            assert!(
                pick.inputs.iter().all(|r| !completed.contains_key(&r.id)),
                "GC selected a completed clean prefix"
            );
            if let Some(previous) = &frontier {
                assert!(pick.regions[0].lo >= *previous);
            }
            let inputs = pick.inputs.clone();
            let out = job::merge(pick, &mut dev).unwrap();
            if let Some(end) = &out.prefix_end {
                assert!(frontier.as_ref().is_none_or(|p| p < end));
                frontier = Some(end.clone());
                prefixes += 1;
            }
            for r in &out.runs {
                completed.insert(r.id, (r.meta_blk, r.meta_crc));
            }
            let frees = out.freed;
            man.install_gc_prefix(&inputs, out.runs, out.residuals);
            for (blk, nblk) in frees {
                dev.free(blk, nblk);
            }
            assert_eq!(contents(&man, &mut dev), expected);
            man = remount(&man, &mut dev);
            assert_eq!(contents(&man, &mut dev), expected);
            for r in man.runs() {
                if let Some(ptr) = completed.get(&r.id) {
                    assert_eq!(
                        (r.meta_blk, r.meta_crc),
                        *ptr,
                        "an installed prefix changed"
                    );
                }
            }
        }
        panic!("WARNING TIMEOUT GC frontier progress exceeded 128 prefixes");
    }

    #[test]
    fn gc_prefix_manifest_frontier_includes_range_start_before_first_entry() {
        use crate::olsm::job;

        for with_point in [false, true] {
            let mut dev = MemBlocks::new();
            let mut man = Manifest::new(64 << 10);
            let old = vec![1; 512];
            let new = vec![2; 512];
            man.insert(Arc::new(run(
                &mut dev,
                1,
                (1, 1),
                place(1, Gk::MIN, Some(Gk::new(OmapId::test(1), b"m"))),
                &[(b"a", &old)],
                &[],
            )));
            man.insert(Arc::new(run(
                &mut dev,
                2,
                (2, 2),
                place(1, Gk::new(OmapId::test(1), b"m"), None),
                &[(b"z", &old)],
                &[],
            )));
            let entries: &[(&[u8], &[u8])] = if with_point { &[(b"z", &new)] } else { &[] };
            man.install_flush(
                Arc::new(run(
                    &mut dev,
                    3,
                    (3, 3),
                    Place::default(),
                    entries,
                    &[(b"a", Some(b"b"))],
                )),
                3,
            );
            man.next_run_id = 4;
            let pick = man.pick_shard_col(GC_AMP).unwrap();
            assert!(
                pick.inputs.iter().any(|r| r.id == 1),
                "range-only coverage must include the old prefix"
            );
            let inputs = pick.inputs.clone();
            let newer = man.alloc_run_id();
            man.install_flush(
                Arc::new(run(
                    &mut dev,
                    newer,
                    (4, 4),
                    Place::default(),
                    &[(b"0", b"concurrent")],
                    &[],
                )),
                4,
            );
            let out = job::merge(pick, &mut dev).unwrap();
            man.install_gc_prefix(&inputs, out.runs, out.residuals);
            assert_contents(
                &man,
                &mut dev,
                &[
                    (b"0", b"concurrent"),
                    (b"z", if with_point { &new } else { &old }),
                ],
            );
            assert_eq!(man.top[0].id, newer);
        }
    }

    #[test]
    fn gc_prefix_manifest_frontier_beyond_all_deeper_partitions_still_targets_tier_one() {
        use crate::olsm::job;

        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        let value = vec![1; 512];
        man.insert(Arc::new(run(
            &mut dev,
            1,
            (1, 1),
            place(1, Gk::MIN, Some(Gk::new(OmapId::test(1), b"m"))),
            &[(b"a", &value)],
            &[],
        )));
        let mut b = RunBuilder::new();
        b.push(&mut dev, OmapId::test(1), b"y", Some(&value))
            .unwrap();
        b.push(&mut dev, OmapId::test(1), b"z", None).unwrap();
        man.install_flush(Arc::new(b.finish(&mut dev, 2, 2, 2).unwrap().0), 2);
        man.next_run_id = 3;
        let pick = man.pick_shard_col(GC_AMP).unwrap();
        assert_eq!(pick.inputs.len(), 1);
        assert!(pick.bottom && pick.dst_tier == 1);
        assert_eq!(pick.regions[0].lo, Gk::new(OmapId::test(1), b"y"));
        let inputs = pick.inputs.clone();
        let out = job::merge(pick, &mut dev).unwrap();
        assert!(out.runs.iter().all(|r| r.place.tier == 1));
        man.install_gc_prefix(&inputs, out.runs, out.residuals);
        assert_contents(&man, &mut dev, &[(b"a", &value), (b"y", &value)]);
    }

    #[test]
    fn gc_prefix_manifest_frontier_expands_downward_without_hiding_newer_upper_prefix() {
        use crate::olsm::job;

        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        let old = vec![1; 512];
        let new = vec![2; 512];
        man.insert(Arc::new(run(
            &mut dev,
            1,
            (1, 1),
            place(2, Gk::new(OmapId::test(1), b"a"), None),
            &[(b"b", &old), (b"h", &old), (b"k", &old), (b"y", &old)],
            &[],
        )));
        man.insert(Arc::new(run(
            &mut dev,
            2,
            (2, 2),
            place(1, Gk::MIN, Some(Gk::new(OmapId::test(1), b"g"))),
            &[(b"b", &new)],
            &[],
        )));
        man.insert(Arc::new(run(
            &mut dev,
            3,
            (3, 3),
            place(1, Gk::new(OmapId::test(1), b"g"), None),
            &[(b"h", &new), (b"k", &new), (b"y", &new)],
            &[],
        )));
        man.install_flush(Arc::new(tomb_run(&mut dev, 4, &[b"k", b"y"])), 4);
        man.next_run_id = 5;
        let pick = man.pick_shard_col(GC_AMP).unwrap();
        assert_eq!(pick.regions[0].lo, Gk::new(OmapId::test(1), b"a"));
        assert!(
            !pick.inputs.iter().any(|r| r.id == 2),
            "a newer upper prefix remains outside the column"
        );
        let inputs = pick.inputs.clone();
        let out = job::merge(pick, &mut dev).unwrap();
        man.install_gc_prefix(&inputs, out.runs, out.residuals);
        assert_contents(&man, &mut dev, &[(b"b", &new), (b"h", &new)]);
    }

    #[test]
    fn gc_prefix_manifest_frontier_keeps_whole_fallback_for_garbage_before_tier_zero() {
        use crate::olsm::job;

        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        let old = vec![1; 512];
        let new = vec![2; 512];
        man.insert(Arc::new(run(
            &mut dev,
            1,
            (1, 1),
            place(1, Gk::MIN, Some(Gk::new(OmapId::test(1), b"m"))),
            &[(b"a", &old)],
            &[],
        )));
        let mut tomb = tomb_run(&mut dev, 2, &[b"a"]);
        tomb.place = place(1, Gk::MIN, Some(Gk::new(OmapId::test(1), b"m")));
        man.insert(Arc::new(tomb));
        man.insert(Arc::new(run(
            &mut dev,
            3,
            (3, 3),
            place(1, Gk::new(OmapId::test(1), b"m"), None),
            &[(b"z", &old)],
            &[],
        )));
        let mut tier_only = remount(&man, &mut dev);
        man.install_flush(
            Arc::new(run(
                &mut dev,
                4,
                (4, 4),
                Place::default(),
                &[(b"z", &new)],
                &[],
            )),
            4,
        );
        man.next_run_id = 5;
        let pick = man.pick_shard_col(GC_AMP).unwrap();
        assert_eq!(pick.regions[0].lo, Gk::MIN);
        assert!(
            pick.inputs.iter().any(|r| r.id == 2),
            "trimmed clean suffix must not hide earlier garbage"
        );
        let inputs = pick.inputs.clone();
        let out = job::merge(pick, &mut dev).unwrap();
        man.install_gc_prefix(&inputs, out.runs, out.residuals);
        assert_contents(&man, &mut dev, &[(b"z", &new)]);
        // No tier-0 data: retain the original coverage for garbage in the tiered runs themselves.
        assert!(tier_only.top.is_empty());
        let pick = tier_only.pick_shard_col(GC_AMP).unwrap();
        assert_eq!(pick.regions[0].lo, Gk::MIN);
        assert!(pick.inputs.iter().any(|r| r.id == 2));
        let inputs = pick.inputs.clone();
        let out = job::merge(pick, &mut dev).unwrap();
        tier_only.install_gc_prefix(&inputs, out.runs, out.residuals);
        assert_contents(&tier_only, &mut dev, &[(b"z", &old)]);
    }

    #[test]
    fn reservation_changes_invalidate_idle_but_equal_sets_preserve_it() {
        let mut man = Manifest::new(64 << 10);
        let ids = || Some(Arc::new(BTreeSet::from([1, 2])));
        man.set_reservation(ids(), false);
        man.idle = Some(false);
        man.set_reservation(ids(), false);
        assert_eq!(man.idle, Some(false));
        man.set_reservation(ids(), true);
        assert_eq!(man.idle, None);
        man.idle = Some(true);
        man.set_reservation(Some(Arc::new(BTreeSet::from([2]))), true);
        assert_eq!(man.idle, None);
        man.idle = Some(true);
        man.set_reservation(None, false);
        assert_eq!(man.idle, None);
        man.idle = Some(false);
        man.set_reservation(None, false);
        assert_eq!(man.idle, Some(false));
        man.set_reservation(None, true);
        assert_eq!(man.idle, Some(false));
    }

    #[test]
    fn automatic_pick_skips_manual_reserved_partition() {
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        let cut = Gk::new(OmapId::test(1), b"m");
        for i in 1..=16u64 {
            let (lo, hi, key) = if i <= 8 {
                (Gk::MIN, Some(cut.clone()), &b"a"[..])
            } else {
                (cut.clone(), None, &b"z"[..])
            };
            man.insert(Arc::new(run(
                &mut dev,
                i,
                (i, i),
                place(1, lo, hi),
                &[(key, b"value")],
                &[],
            )));
        }
        man.next_run_id = 17;
        let mut manual = super::super::manual::ManualCompaction::new(
            1,
            0,
            Arc::from([KeySpan {
                lo: Gk::MIN,
                hi: Some(cut),
            }]),
            16,
            None,
        );
        assert!(manual.scan(&man));
        assert!(manual.is_active());
        man.set_reservation(manual.reservation(), false);
        let pick = man.pick_merge(false).unwrap();
        assert!(pick.inputs.iter().all(|r| r.id > 8));
        assert_eq!(pick.first_id, 17, "skipped candidate must not consume IDs");
        man.abort_merge(&pick.inputs);
        let seed = man.run_by_id(1).unwrap().clone();
        let ManualPick::Ready(pick) = man.pick_manual(&seed, &mut None) else {
            panic!("manual owner must bypass its own reservation");
        };
        assert!(man.reservation.is_some());
        man.abort_merge(&pick.inputs);
        man.set_reservation(None, false);
        assert!(
            man.pick_merge(false)
                .unwrap()
                .inputs
                .iter()
                .all(|r| r.id <= 8)
        );
    }

    #[test]
    fn meta_prefix_is_excluded_from_data_pool_scopes() {
        let meta = Gk::new(OmapId::from_parts(u64::MAX, 0, 1), b"a");
        for pool in [0, u64::MAX - 1, u64::MAX] {
            let span = KeySpan::in_pool(pool);
            assert!(!(span.lo <= meta && span.hi.as_ref().is_none_or(|hi| meta < *hi)));
        }
        assert_eq!(
            KeySpan::in_pool(u64::MAX).lo,
            KeySpan::in_pool(u64::MAX).hi.unwrap()
        );
    }

    /// A partition holding more runs than one manifest txn can replace (runs pile up while merges lag foreground
    /// writes, adr 0662) merges at most [`Manifest::set_max_inputs`] of its oldest runs and moves them down; the
    /// newer runs stay in the partition, its sums stay exact and a remount sees the same keys.
    #[test]
    fn oversized_partition_merges_its_oldest_runs_within_the_manifest_limit() {
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        let values: Vec<Vec<u8>> = (1..=12u8).map(|i| vec![b'v', i]).collect();
        let uniques: Vec<Vec<u8>> = (1..=12u8).map(|i| vec![b'u', i]).collect();
        for i in 1..=12u64 {
            let (v, u) = (&values[i as usize - 1], &uniques[i as usize - 1]);
            man.insert(Arc::new(run(
                &mut dev,
                i,
                (i, i),
                place(1, Gk::MIN, None),
                &[(&b"k"[..], &v[..]), (&u[..], &b"U"[..])],
                &[],
            )));
        }
        man.next_run_id = 13;
        let mut expected: Vec<(&[u8], &[u8])> = vec![(&b"k"[..], &values[11][..])];
        expected.extend(uniques.iter().map(|u| (&u[..], &b"U"[..])));
        assert_contents(&man, &mut dev, &expected);
        // unlimited: the whole bottom partition, in place
        let whole = man.clone().pick_sized().unwrap();
        assert_eq!(whole.inputs.len(), 12);
        assert!(whole.stay);
        man.set_max_inputs(5);
        let pick = man.pick_sized().unwrap();
        let ids: Vec<u64> = pick.inputs.iter().map(|r| r.id).collect();
        assert_eq!(ids, [5, 4, 3, 2, 1], "the oldest runs, newest first");
        assert!(
            !pick.stay,
            "older data may not stay beside newer runs with a newer id"
        );
        assert_eq!(pick.dst_tier, 2);
        let inputs = pick.inputs.clone();
        let out = crate::olsm::job::merge(pick, &mut dev).unwrap();
        man.install_gc_prefix(&inputs, out.runs, out.residuals);
        let left: Vec<u64> = man.tiers[0][0].runs.iter().map(|r| r.id).collect();
        assert_eq!(left, [12, 11, 10, 9, 8, 7, 6]);
        assert_eq!(man.tiers.len(), 2);
        assert_contents(&man, &mut dev, &expected);
        assert!(
            man.pick_sized().is_none(),
            "seven runs left: below FAN, no longer due"
        );
    }

    /// Two tier-1 partitions, `[MIN, (1,"m"))` with runs 1..=FAN and `[(1,"m"), end)` with runs 100..: a span picks
    /// only from the partitions it overlaps; the unrestricted pick is unchanged.
    #[test]
    fn range_pick_is_restricted_to_overlapping_partitions() {
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        let split = Gk::new(OmapId::test(1), b"m");
        for i in 1..=FAN as u64 {
            let (v, k) = (vec![b'v', i as u8], vec![b'a', i as u8]);
            man.insert(Arc::new(run(
                &mut dev,
                i,
                (i, i),
                place(1, Gk::MIN, Some(split.clone())),
                &[(&k[..], &v[..])],
                &[],
            )));
        }
        for i in 1..=FAN as u64 {
            let (v, k) = (vec![b'w', i as u8], vec![b'x', i as u8]);
            man.insert(Arc::new(run(
                &mut dev,
                100 + i,
                (100 + i, 100 + i),
                place(1, split.clone(), None),
                &[(&k[..], &v[..])],
                &[],
            )));
        }
        man.next_run_id = 200;
        let ids = |p: &MergePick| -> Vec<u64> {
            let mut v: Vec<u64> = p.inputs.iter().map(|r| r.id).collect();
            v.sort_unstable();
            v
        };
        // before any pick locks a partition: the unrestricted pick takes a due partition
        let unrestricted = man
            .clone()
            .pick_merge(false)
            .expect("some partition is due");
        assert!(
            ids(&unrestricted)[0] <= 100,
            "unrestricted pick takes the first due partition"
        );
        let low = KeySpan::in_object(OmapId::test(0), b"", Some(b"~"));
        let high = KeySpan::in_object(OmapId::test(2), b"", None);
        let p = man
            .pick_merge_in(false, Some(&low))
            .expect("low partition is due");
        assert_eq!(ids(&p), (1..=FAN as u64).collect::<Vec<_>>());
        let p = man
            .pick_merge_in(false, Some(&high))
            .expect("high partition is due");
        assert_eq!(ids(&p), (101..=100 + FAN as u64).collect::<Vec<_>>());
        // (1,"zz") lies in the high partition, whose runs the pick above holds until installed: nothing else is picked
        let inside = KeySpan::in_object(OmapId::test(1), b"zz", Some(b"zzz"));
        assert!(
            man.pick_merge_in(false, Some(&inside)).is_none(),
            "the high partition is locked by the pick above"
        );
    }

    #[test]
    fn key_span_overlap_follows_partition_bounds() {
        let part = (
            Gk::new(OmapId::test(1), b"c"),
            Some(Gk::new(OmapId::test(1), b"f")),
        );
        let span = |b: &[u8], e: Option<&[u8]>| KeySpan::in_object(OmapId::test(1), b, e);
        assert!(in_span(
            Some(&span(b"a", Some(b"d"))),
            &part.0,
            part.1.as_ref()
        ));
        assert!(in_span(Some(&span(b"e", None)), &part.0, part.1.as_ref()));
        assert!(
            !in_span(Some(&span(b"f", Some(b"g"))), &part.0, part.1.as_ref()),
            "hi is exclusive"
        );
        assert!(
            !in_span(Some(&span(b"a", Some(b"c"))), &part.0, part.1.as_ref()),
            "end at lo is empty"
        );
        assert!(in_span(None, &part.0, part.1.as_ref()));
    }

    #[test]
    fn manual_run_overlap_uses_half_open_fences_and_range_tombstones() {
        let mut dev = MemBlocks::new();
        let r = run(
            &mut dev,
            1,
            (1, 1),
            Place::default(),
            &[(b"b", b"put")],
            &[(b"d", Some(b"f")), (b"x", None)],
        );
        let id = OmapId::test(1);
        let overlaps =
            |start: &[u8], end: Option<&[u8]>| KeySpan::in_object(id, start, end).overlaps_run(&r);
        assert!(KeySpan::whole().overlaps_run(&r));
        assert!(!overlaps(b"a", Some(b"b")));
        assert!(overlaps(b"b", Some(b"c")));
        assert!(!overlaps(b"b", Some(b"b")));
        assert!(!overlaps(b"c", Some(b"d")));
        assert!(overlaps(b"e", Some(b"f")));
        assert!(!overlaps(b"f", Some(b"x")));
        assert!(overlaps(b"z", None));
        assert!(!KeySpan::in_object(OmapId::test(2), b"", None).overlaps_run(&r));
        assert!(
            KeySpan {
                lo: Gk::new(id, b"z"),
                hi: None
            }
            .overlaps_run(&r)
        );
    }

    #[test]
    fn manual_tier_zero_age_scan_resumes_across_younger_flushes() {
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        for id in 1..=66 {
            let key = if id == 1 || id == 66 { b"m" } else { b"z" };
            let r = run(
                &mut dev,
                id,
                (id, id),
                Place::default(),
                &[(key, b"value")],
                &[],
            );
            man.install_flush(Arc::new(r), id);
        }
        man.next_run_id = 67;
        man.set_max_inputs(4);
        let seed = man.run_by_id(66).unwrap().clone();
        let mut scan = None;
        assert!(matches!(
            man.pick_manual(&seed, &mut scan),
            ManualPick::Scanning
        ));

        let r = run(
            &mut dev,
            67,
            (67, 67),
            Place::default(),
            &[(b"m", b"young")],
            &[],
        );
        man.install_flush(Arc::new(r), 67);
        man.next_run_id = 68;
        man.set_max_inputs(3);
        assert!(matches!(
            man.pick_manual(&seed, &mut scan),
            ManualPick::Scanning
        ));
        let ManualPick::Ready(pick) = man.pick_manual(&seed, &mut scan) else {
            panic!("the third slice reaches the last older dependency")
        };
        assert!(scan.is_none());
        assert_eq!(
            pick.inputs.iter().map(|r| r.id).collect::<Vec<_>>(),
            [66, 1]
        );
    }

    #[test]
    fn manual_column_reaches_older_overlaps_and_leaves_younger_flushes() {
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        let key = |k| Gk::new(OmapId::test(1), k);
        for (id, p, data) in [
            (
                1,
                place(1, Gk::MIN, Some(key(b"a"))),
                vec![(&b"0"[..], &b"neighbor"[..])],
            ),
            (
                2,
                place(2, key(b"x"), None),
                vec![(&b"z"[..], &b"deep"[..]), (b"zz", b"deep neighbor")],
            ),
            (
                3,
                place(1, key(b"a"), Some(key(b"y"))),
                vec![(&b"a"[..], &b"left"[..]), (b"m", b"old"), (b"x", b"right")],
            ),
            (4, Place::default(), vec![(&b"z"[..], &b"older top"[..])]),
            (5, Place::default(), vec![(&b"m"[..], &b"manual"[..])]),
            (6, Place::default(), vec![(&b"m"[..], &b"younger"[..])]),
        ] {
            man.insert(Arc::new(run(&mut dev, id, (id, id), p, &data, &[])));
        }
        man.next_run_id = 7;
        assert!(man.pick_merge(false).is_none(), "automatic thresholds");
        let seed = Arc::clone(man.run_by_id(5).unwrap());
        let ManualPick::Ready(pick) = man.pick_manual(&seed, &mut None) else {
            panic!("manual column")
        };
        assert!(pick.bottom);
        assert_eq!(
            pick.inputs.iter().map(|r| r.id).collect::<Vec<_>>(),
            [5, 3, 2]
        );
        assert!(matches!(
            man.pick_manual(&seed, &mut None),
            ManualPick::Busy
        ));
        let inputs = pick.inputs.clone();
        let out = crate::olsm::job::merge(pick, &mut dev).unwrap();
        man.install_gc_prefix(&inputs, out.runs, out.residuals);
        assert!(man.run_by_id(1).is_some());
        assert!(man.run_by_id(5).is_none());
        assert_eq!(man.top().iter().map(|r| r.id).collect::<Vec<_>>(), [6, 4]);
        assert_contents(
            &man,
            &mut dev,
            &[
                (b"0", b"neighbor"),
                (b"a", b"left"),
                (b"m", b"younger"),
                (b"x", b"right"),
                (b"z", b"older top"),
                (b"zz", b"deep neighbor"),
            ],
        );
    }

    #[test]
    fn manual_column_narrows_oldest_group_and_exposes_budget_failure() {
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        let key = |k| Gk::new(OmapId::test(1), k);
        man.insert(Arc::new(run(
            &mut dev,
            1,
            (1, 1),
            place(1, key(b"b"), Some(key(b"c"))),
            &[(b"b", b"old")],
            &[],
        )));
        man.insert(Arc::new(tomb_run(&mut dev, 2, &[b"a"])));
        man.insert(Arc::new(run(
            &mut dev,
            3,
            (3, 3),
            Place::default(),
            &[(b"a", b"left"), (b"b", b"new")],
            &[],
        )));
        man.next_run_id = 4;
        let seed = Arc::clone(man.run_by_id(3).unwrap());

        man.set_max_inputs(2);
        let ManualPick::Ready(pick) = man.pick_manual(&seed, &mut None) else {
            panic!("oldest run fits")
        };
        assert_eq!(pick.inputs.iter().map(|r| r.id).collect::<Vec<_>>(), [2]);
        let inputs = pick.inputs.clone();
        let out = crate::olsm::job::merge(pick, &mut dev).unwrap();
        man.install_gc_prefix(&inputs, out.runs, out.residuals);

        man.set_max_inputs(1);
        let frontier = man.next_run_id;
        assert!(matches!(
            man.pick_manual(&seed, &mut None),
            ManualPick::Budget
        ));
        assert_eq!(man.next_run_id, frontier, "a failed pick reserves nothing");

        man.set_max_inputs(2);
        let ManualPick::Ready(pick) = man.pick_manual(&seed, &mut None) else {
            panic!("remaining column fits")
        };
        assert_eq!(pick.inputs.iter().map(|r| r.id).collect::<Vec<_>>(), [3, 1]);
        let inputs = pick.inputs.clone();
        let out = crate::olsm::job::merge(pick, &mut dev).unwrap();
        man.install_gc_prefix(&inputs, out.runs, out.residuals);
        assert_contents(&man, &mut dev, &[(b"a", b"left"), (b"b", b"new")]);
    }

    #[test]
    fn manual_partial_partition_keeps_newer_runs_in_place() {
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        for (id, t, v) in [(1, 2, b"1"), (2, 1, b"2"), (3, 1, b"3"), (4, 1, b"4")] {
            man.insert(Arc::new(run(
                &mut dev,
                id,
                (id, id),
                place(t, Gk::MIN, None),
                &[(b"k", v)],
                &[],
            )));
        }
        man.next_run_id = 5;
        man.set_max_inputs(3);
        let seed = Arc::clone(man.run_by_id(4).unwrap());
        let ManualPick::Ready(pick) = man.pick_manual(&seed, &mut None) else {
            panic!("oldest suffix fits")
        };
        assert_eq!(
            pick.inputs.iter().map(|r| r.id).collect::<Vec<_>>(),
            [3, 2, 1]
        );
        assert!(
            !pick.gc,
            "a partial source retains the original partition bounds"
        );
        assert_eq!(pick.dst_tier, 2);
        let inputs = pick.inputs.clone();
        let out = crate::olsm::job::merge(pick, &mut dev).unwrap();
        man.install_gc_prefix(&inputs, out.runs, out.residuals);
        assert_eq!(man.tiers[0][0].runs[0].id, 4);
        assert_contents(&man, &mut dev, &[(b"k", b"4")]);
        let ManualPick::Ready(pick) = man.pick_manual(&seed, &mut None) else {
            panic!("whole column now fits")
        };
        assert_eq!(pick.inputs.len(), 2);
        let inputs = pick.inputs.clone();
        let out = crate::olsm::job::merge(pick, &mut dev).unwrap();
        man.install_gc_prefix(&inputs, out.runs, out.residuals);
        assert_contents(&man, &mut dev, &[(b"k", b"4")]);
    }

    #[test]
    fn manual_wide_top_root_pushes_into_smaller_columns() {
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        let key = |k| Gk::new(OmapId::test(1), k);
        for (id, lo, hi, k) in [
            (1, Gk::MIN, Some(key(b"m")), &b"a"[..]),
            (2, key(b"m"), Some(key(b"z")), &b"m"[..]),
            (3, key(b"z"), None, &b"z"[..]),
        ] {
            man.insert(Arc::new(run(
                &mut dev,
                id,
                (id, id),
                place(1, lo, hi),
                &[(k, b"old")],
                &[],
            )));
        }
        man.insert(Arc::new(run(
            &mut dev,
            4,
            (4, 4),
            Place::default(),
            &[(b"zz", b"untouched")],
            &[],
        )));
        man.insert(Arc::new(run(
            &mut dev,
            5,
            (5, 5),
            Place::default(),
            &[(b"a", b"new"), (b"z", b"new")],
            &[(b"m", Some(b"n"))],
        )));
        man.next_run_id = 6;
        man.set_max_inputs(2);
        let seed = Arc::clone(man.run_by_id(5).unwrap());
        let ManualPick::Ready(pick) = man.pick_manual(&seed, &mut None) else {
            panic!("wide root fits through the tier-one boundaries")
        };
        assert_eq!(pick.inputs.iter().map(|r| r.id).collect::<Vec<_>>(), [5]);
        assert_eq!(pick.regions.len(), 3);
        assert_eq!(pick.dst_tier, 1);
        assert!(!pick.bottom, "the push-down must carry the range tombstone");
        let inputs = pick.inputs.clone();
        let out = crate::olsm::job::merge(pick, &mut dev).unwrap();
        let descendants: Vec<_> = out.runs.iter().map(|r| r.id).collect();
        assert_eq!(descendants.len(), 3);
        man.install_merge(&inputs, out.runs);
        let expected: &[(&[u8], &[u8])] = &[(b"a", b"new"), (b"z", b"new"), (b"zz", b"untouched")];
        assert_contents(&man, &mut dev, expected);
        for id in descendants {
            let seed = Arc::clone(man.run_by_id(id).unwrap());
            let ManualPick::Ready(pick) = man.pick_manual(&seed, &mut None) else {
                panic!("each descendant now fits its column")
            };
            assert!(pick.bottom);
            assert_eq!(pick.inputs.len(), 2);
            let inputs = pick.inputs.clone();
            let out = crate::olsm::job::merge(pick, &mut dev).unwrap();
            man.install_merge(&inputs, out.runs);
        }
        assert_eq!(man.top()[0].id, 4);
        assert_contents(&man, &mut dev, expected);
    }

    #[test]
    fn pool_and_pg_spans_use_half_open_identity_bounds() {
        let pool = 1 << 60;
        let whole = KeySpan::in_pool(pool);
        assert_eq!(whole.lo, Gk::new(OmapId::from_parts(pool, 0, 0), b""));
        assert_eq!(
            whole.hi,
            Some(Gk::new(OmapId::from_parts(pool + 1, 0, 0), b""))
        );
        assert_eq!(KeySpan::in_pg(pool, 0, 0), whole);

        // Low raw hash bits 01 become the high reversed hash bits 10.
        let pg = KeySpan::in_pg(pool, 1, 2);
        for raw_hash in [0, 1, 2, 3, 5, 8, u32::MAX - 2, u32::MAX] {
            let id = OmapId::from_parts(pool, raw_hash, u64::MAX);
            assert_eq!(
                pg.lo.cmp_at(id, b"k") != Ordering::Greater && below(pg.hi.as_ref(), id, b"k"),
                raw_hash & 3 == 1
            );
        }
        assert_eq!(KeySpan::in_pg(pool, 3, 2).hi, whole.hi);
        assert_eq!(
            KeySpan::in_pool(u64::MAX).hi,
            Some(KeySpan::in_pool(u64::MAX).lo)
        );
        assert_eq!(
            KeySpan::in_pg(u64::MAX, u32::MAX, 32),
            KeySpan::in_pool(u64::MAX)
        );

        let last_in_pg = OmapId::from_parts(pool, u32::MAX - 2, u64::MAX);
        let object = KeySpan::in_object(last_in_pg, b"a", None);
        assert_eq!(
            object.hi, pg.hi,
            "object end carries into the following hash"
        );
        let last = OmapId::from_parts(u64::MAX, u32::MAX, u64::MAX);
        assert!(KeySpan::in_object(last, b"", None).hi.is_none());
    }

    /// A garbage column of more inputs than [`Manifest::set_max_inputs`] is not picked (it is merged whole or not at
    /// all) and leaves no lock behind.
    #[test]
    fn a_column_beyond_the_manifest_limit_is_not_picked() {
        let mut dev = MemBlocks::new();
        let mut man = Manifest::new(64 << 10);
        man.insert(Arc::new(run(
            &mut dev,
            1,
            (1, 1),
            place(1, Gk::MIN, None),
            &[(b"a", b"A"), (b"b", b"B")],
            &[],
        )));
        for i in 2..=3u64 {
            man.install_flush(Arc::new(tomb_run(&mut dev, i, &[b"a"])), i);
        }
        man.next_run_id = 4;
        man.set_max_inputs(2);
        assert!(man.pick_whole_shard_col().is_none());
        man.set_max_inputs(3);
        let pick = man.pick_whole_shard_col().expect("fits now, no lock left");
        assert_eq!(pick.inputs.len(), 3);
    }
}
