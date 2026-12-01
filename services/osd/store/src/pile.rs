// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Omap pile tier (adr 0815, store feature `FEAT_OMAP_PILE`): the omap runs of a shard (adr 0476) leave RAM and the WAL
//! as one spilled sorted run on disk (the 0610 run file format, used as a library: [`crate::olsm::run`]) instead of a
//! merge into the tree at a low keys-per-leaf density; an object's pile entries are filed into the tree later, all at
//! once, in key order (one leaf write per many keys).
//!
//! Order of an object's versions: tree < pile runs (by spill cutoff) < in-RAM runs. While an object has live pile
//! entries no tree op of its omap is admitted (`Shard::validate` refuses with `Miss` and presses its filing), except a
//! removal of its whole omap, which also sets its filed cutoff, and a range removal too large to become run removals,
//! which sets a range cutoff (am. 12); reads the runs do not answer press its filing too.
//!
//! Manifest (tree keys, tag [`T_PILE`]): `Y R <run id be64>` = [`Desc`] (meta extent, spill cutoff, per-object entry
//! counts); `Y C <omap id, 20 bytes be>` = filed cutoff (le64): the object's entries in runs with cutoff `<=` it are
//! dead; `Y D <omap id> <cutoff be64>` = a [`RangeCut`]: the same for the entries of one key range.

use crate::error::StoreError;
use crate::obj::keys::{OMAP_PREFIX_LEN, OmapId};
use crate::olsm::run::{BlockSink, Chunk, ChunkRead, RunMeta};
use crate::runs::RunBlob;
use bytes::Bytes;
use std::collections::{BTreeMap, HashMap, VecDeque};

/// Tree key tag of the pile manifest.
pub const T_PILE: u8 = b'Y';
const SUB_RUN: u8 = b'R';
/// Key prefix of the pile run records (`Y R <run id>`): fsck accounts their blocks.
pub const PILE_RUN_PREFIX: [u8; 2] = [T_PILE, SUB_RUN];
const SUB_CUT: u8 = b'C';
const SUB_OBJ: u8 = b'S';
const SUB_RCUT: u8 = b'D';
const DESC_V: u8 = 1;
/// `Y C <omap id>`, `Y S <run id> <omap id>` and `Y D <omap id> <cutoff be64>` key lengths.
const CUT_KEY_LEN: usize = 2 + OmapId::LEN;
const OBJ_KEY_LEN: usize = 2 + 8 + OmapId::LEN;
const RCUT_KEY_LEN: usize = 2 + OmapId::LEN + 8;

/// A range cutoff of one object (adr 0815 am. 12): its pile entries with user keys in `[a, b)` (`b` `None`: to the
/// object's end) in runs with spill cutoff `<= cut` are dead. A range removal of a piled object records one instead of
/// filing the object first: the tree takes the removal at once, and the older pile entries of the range would otherwise
/// shadow it. Persisted as `Y D <omap id> <cut be64>` = `a_len le32 | a | has_b u8 | b`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeCut {
    pub a: Vec<u8>,
    pub b: Option<Vec<u8>>,
    pub cut: u64,
}

impl RangeCut {
    pub fn covers(&self, key: &[u8]) -> bool {
        key >= self.a.as_slice() && self.b.as_deref().is_none_or(|b| key < b)
    }

    /// An entry of `key` in a run with spill cutoff `upto` is dead.
    pub fn kills(&self, key: &[u8], upto: u64) -> bool {
        upto <= self.cut && self.covers(key)
    }

    /// Length of [`RangeCut::encode`].
    pub fn enc_len(&self) -> usize {
        5 + self.a.len() + self.b.as_ref().map_or(0, Vec::len)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(9 + self.a.len() + self.b.as_ref().map_or(0, Vec::len));
        v.extend_from_slice(&(self.a.len() as u32).to_le_bytes());
        v.extend_from_slice(&self.a);
        match &self.b {
            Some(b) => {
                v.push(1);
                v.extend_from_slice(b);
            }
            None => v.push(0),
        }
        v
    }

    pub fn decode(cut: u64, v: &[u8]) -> Option<RangeCut> {
        let n = u32::from_le_bytes(v.get(..4)?.try_into().ok()?) as usize;
        let a = v.get(4..4 + n)?.to_vec();
        let b = match *v.get(4 + n)? {
            0 if v.len() == 5 + n => None,
            1 => Some(v[5 + n..].to_vec()),
            _ => return None,
        };
        Some(RangeCut { a, b, cut })
    }
}

/// `Y D <omap id> <cutoff>`: a range cutoff of the object (adr 0815 am. 12).
pub fn rcut_key(obj: OmapId, cut: u64) -> Vec<u8> {
    let mut k = vec![T_PILE, SUB_RCUT];
    k.extend_from_slice(&obj.to_be_bytes());
    k.extend_from_slice(&cut.to_be_bytes());
    k
}

/// The `Y D` records of object `obj`: `[a, b)`.
pub fn rcut_range(obj: OmapId) -> (Vec<u8>, Vec<u8>) {
    let mut a = vec![T_PILE, SUB_RCUT];
    a.extend_from_slice(&obj.to_be_bytes());
    let mut b = a.clone();
    b.extend_from_slice(&[0xff; 9]);
    (a, b)
}

/// A `Y D` key (any object).
pub fn is_rcut_key(k: &[u8]) -> bool {
    k.len() == RCUT_KEY_LEN && k[0] == T_PILE && k[1] == SUB_RCUT
}

/// Most entries per filing record (one sorted tree batch; at the target density a few hundred leaves). The shard caps
/// it further by its txn page budget and record size.
pub const FILE_ENTS: usize = 4096;
/// Landed point-read pages kept at most (the oldest leave first, am. 16).
pub const GET_CACHE_BYTES: usize = 32 << 20;
/// Device reads a filing keeps in flight.
pub const MAX_READS: usize = 128;
/// Chunks a filing reads ahead over all its inputs (one to four per input; 16 MiB at 64 KiB chunks).
pub const READ_AHEAD_CHUNKS: usize = 256;
/// Idle filing (adr 0815 am. 4) takes an object only when its waiting entries are at least this share (1/n) of the
/// budget: an idle shard does not rewrite leaves for a few keys.
pub const IDLE_FILE_SHARE: u64 = 64;
/// Listings queue an object for filing (adr 0815 am. 23) once they walked at least this many of its removals and as many
/// as it has waiting entries.
pub const SCAN_FILE_MIN: u64 = 4096;
/// Objects listings queue for filing at most (adr 0815 am. 23); more wait until one is filed.
pub const SCAN_FILE_QUEUE: usize = 64;

pub fn run_key(id: u64) -> Vec<u8> {
    let mut k = vec![T_PILE, SUB_RUN];
    k.extend_from_slice(&id.to_be_bytes());
    k
}

pub fn cut_key(obj: OmapId) -> Vec<u8> {
    let mut k = vec![T_PILE, SUB_CUT];
    k.extend_from_slice(&obj.to_be_bytes());
    k
}

/// `Y S <run id> <object id>`: entries of the object in the run (le32). One record per object keeps every manifest value
/// within a tree entry whatever the number of objects a spill takes.
pub fn obj_key(run: u64, obj: OmapId) -> Vec<u8> {
    let mut k = vec![T_PILE, SUB_OBJ];
    k.extend_from_slice(&run.to_be_bytes());
    k.extend_from_slice(&obj.to_be_bytes());
    k
}

/// The `Y S` records of run `run`: `[a, b)`.
pub fn obj_range(run: u64) -> (Vec<u8>, Vec<u8>) {
    let mut a = vec![T_PILE, SUB_OBJ];
    a.extend_from_slice(&run.to_be_bytes());
    let mut b = vec![T_PILE, SUB_OBJ];
    b.extend_from_slice(&(run + 1).to_be_bytes());
    (a, b)
}

/// Tree key prefix of object `id`'s omap keys (`o | id (20 bytes) | S_OMAP`).
pub fn omap_prefix(id: OmapId) -> [u8; OMAP_PREFIX_LEN] {
    crate::obj::keys::omap_key_arr(id)
}

/// Manifest record of one pile run.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Desc {
    pub run: u64,
    /// Spill cutoff: the newest order lsn of the runs it took.
    pub upto: u64,
    pub meta_blk: u64,
    pub meta_nblk: u32,
    pub meta_crc: u32,
    pub entries: u64,
    pub bytes: u64,
    /// Objects of the run with their entry counts, ascending ids (persisted as the `Y S` records, not in the
    /// descriptor value).
    pub objs: Vec<(OmapId, u32)>,
}

impl Desc {
    /// The descriptor value (fixed size; the objects are separate records).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(49);
        v.push(DESC_V);
        for x in [self.run, self.upto, self.meta_blk] {
            v.extend_from_slice(&x.to_le_bytes());
        }
        v.extend_from_slice(&self.meta_nblk.to_le_bytes());
        v.extend_from_slice(&self.meta_crc.to_le_bytes());
        v.extend_from_slice(&self.entries.to_le_bytes());
        v.extend_from_slice(&self.bytes.to_le_bytes());
        v
    }

    /// Manifest puts of a new run: the descriptor and one record per object.
    pub fn puts(&self) -> Vec<crate::state::Op> {
        let mut ops = Vec::with_capacity(1 + self.objs.len());
        ops.push(crate::state::Op::Put(run_key(self.run), self.encode()));
        for &(id, n) in &self.objs {
            ops.push(crate::state::Op::Put(
                obj_key(self.run, id),
                n.to_le_bytes().to_vec(),
            ));
        }
        ops
    }

    pub fn decode(b: &[u8]) -> Option<Desc> {
        let mut d = crate::codec::Dec::new(b);
        if d.u8()? != DESC_V || b.len() != 49 {
            return None;
        }
        let (run, upto, meta_blk) = (d.u64()?, d.u64()?, d.u64()?);
        let (meta_nblk, meta_crc) = (d.u32()?, d.u32()?);
        let (entries, bytes) = (d.u64()?, d.u64()?);
        if meta_nblk == 0 {
            return None;
        }
        Some(Desc {
            run,
            upto,
            meta_blk,
            meta_nblk,
            meta_crc,
            entries,
            bytes,
            objs: Vec::new(),
        })
    }
}

/// Blocks of a spill: extents leased by the owner before the build (the allocator stays owner-only), bump-allocated
/// by the builder; the written blocks become the spill txn's data.
#[derive(Default, Debug)]
pub struct LeaseSink {
    /// `(next block, blocks left)`, in lease order.
    pub pieces: VecDeque<(u64, u32)>,
    /// Written blocks: `(block, bytes, block crcs)`.
    pub out: Vec<(u64, Vec<u8>, Vec<u32>)>,
    /// Blocks the last refused allocation needed.
    pub need: u32,
}

impl BlockSink for LeaseSink {
    fn alloc(&mut self, nblk: u32) -> Result<u64, StoreError> {
        while let Some(p) = self.pieces.front_mut() {
            if p.1 >= nblk {
                let b = p.0;
                p.0 += u64::from(nblk);
                p.1 -= nblk;
                return Ok(b);
            }
            if self.pieces.iter().any(|q| q.1 >= nblk) {
                // a later piece fits: rotate the too-small front behind it (kept for smaller chunks)
                let p = self.pieces.pop_front().unwrap();
                self.pieces.push_back(p);
                continue;
            }
            break;
        }
        self.need = nblk;
        Err(StoreError::Busy)
    }
    fn write(&mut self, blk: u64, data: Vec<u8>, crcs: &[u32]) -> Result<(), StoreError> {
        self.out.push((blk, data, crcs.to_vec()));
        Ok(())
    }
    fn sync(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
    fn room(&self) -> u32 {
        self.pieces
            .iter()
            .map(|p| p.1)
            .max()
            .unwrap_or(0)
            .clamp(crate::olsm::CHUNK_MIN, crate::olsm::CHUNK_MAX)
    }
}

/// A spill under way (adr 0815 am. 10): the live run entries of the shard up to order lsn `upto` (the newest at its start),
/// object by object in key order, `budget` entries per poll, into pile run `id`; submitted once [`SpillJob::meta`] is set.
#[derive(Debug)]
pub struct SpillJob {
    pub id: u64,
    pub upto: u64,
    /// Entries per poll (`usize::MAX`: the whole spill in one step).
    pub budget: usize,
    pub b: crate::olsm::run::RunBuilder,
    pub sink: LeaseSink,
    /// Objects holding runs at the start (ascending), the next one to build and the last key built of it.
    pub todo: Vec<OmapId>,
    pub at: usize,
    pub last: Option<Vec<u8>>,
    /// Entries per object, and in all.
    pub objs: Vec<(OmapId, u32)>,
    pub ents: u64,
    /// [`crate::runs::RunSet::cuts`] at the start: the build is stale once it moved.
    pub cuts: u64,
    /// The run's metadata once built.
    pub meta: Option<RunMeta>,
}

impl SpillJob {
    pub fn new(id: u64, upto: u64, budget: usize, todo: Vec<OmapId>, cuts: u64) -> SpillJob {
        SpillJob {
            id,
            upto,
            budget,
            b: crate::olsm::run::RunBuilder::new(),
            sink: LeaseSink::default(),
            todo,
            at: 0,
            last: None,
            objs: Vec::new(),
            ents: 0,
            cuts,
            meta: None,
        }
    }
}

/// One pile run of the shard.
#[derive(Debug)]
pub struct PRun {
    pub desc: Desc,
    pub meta: RunMeta,
    /// Lsn of the spill record: the run's blocks are readable once the shard is durable to it.
    pub lsn: u64,
}

/// Landed device reads of pile blocks, by exact `(block, blocks)` request; a miss queues the request.
#[derive(Default, Debug)]
pub struct ReadCache {
    pub landed: HashMap<(u64, u32), Bytes>,
    /// Token -> request in flight.
    pub inflight: HashMap<u64, (u64, u32)>,
    /// Requests not yet issued.
    pub wanted: Vec<(u64, u32)>,
    /// Read-ahead requests not yet issued (adr 0815 am. 14): issued only while no demand request waits; a demand
    /// [`ReadCache::want`] of one moves it to `wanted`.
    pub ahead: Vec<(u64, u32)>,
    pub next_token: u64,
    /// Bytes of the landed pages.
    pub held: usize,
    /// Tokens in flight whose result is dropped ([`ReadCache::clear`]).
    pub stale: std::collections::HashSet<u64>,
    /// Landed requests whose pages passed their crc check ([`ChunkRead::checked`]): later reads of the same cached copy
    /// skip it (pile pages never change while their run lives; a freed run's requests leave the cache with it).
    pub checked: std::collections::HashSet<(u64, u32)>,
    /// Landing order (oldest first) with each landing's number: [`ReadCache::make_room`] evicts from the front, skipping
    /// entries whose request was forgotten or landed again since (review 2026-11-28: a stale entry evicted the fresh
    /// copy of a chunk read twice).
    pub order: VecDeque<((u64, u32), u64)>,
    /// Number of the current landing of each landed request.
    pub landing: HashMap<(u64, u32), u64>,
    pub next_landing: u64,
    /// Requests that landed (or were in flight) and left unread by eviction or a whole drop: asked again, they count as
    /// refetched (bounded: forgotten wholesale at [`GONE_CAP`]).
    pub gone: std::collections::HashSet<(u64, u32)>,
    /// Landed requests evicted at the cap, demand requests asked again after they left, landings dropped as stale,
    /// whole drops ([`ReadCache::clear`]).
    pub evicted: u64,
    pub refetched: u64,
    pub stale_landed: u64,
    pub clears: u64,
}

/// Bound of [`ReadCache::gone`].
const GONE_CAP: usize = 1 << 16;

impl ReadCache {
    /// Evict the oldest landed requests until `bytes` more fit under `cap` (adr 0815 am. 16: the point-read cache was
    /// dropped whole at its cap, and concurrent listings of deep objects lost the pages they had just read before their
    /// retry: some re-ran thousands of times).
    pub fn make_room(&mut self, bytes: usize, cap: usize) {
        while self.held + bytes > cap {
            let Some((r, n)) = self.order.pop_front() else {
                break;
            };
            if self.landing.get(&r) == Some(&n) {
                self.forget(r.0, r.1);
                self.evicted += 1;
                self.note_gone(r);
            }
        }
    }
    fn note_gone(&mut self, r: (u64, u32)) {
        if self.gone.len() >= GONE_CAP {
            self.gone.clear();
        }
        self.gone.insert(r);
    }
    /// Drop the stale landing-order entries once they outnumber the landed requests four to one.
    fn compact_order(&mut self) {
        if self.order.len() > 4 * self.landed.len().max(64) {
            let landing = &self.landing;
            self.order.retain(|(r, n)| landing.get(r) == Some(n));
        }
    }
    /// Queued or in flight. A read in flight across a whole drop ([`ReadCache::clear`]) does not count: its landing is
    /// dropped and wakes no waiter of the request, so a reader asking after the drop needs a fresh request (else an
    /// overlay scan parked on the stale request waits until something else wakes it).
    fn queued(&self, r: (u64, u32)) -> bool {
        self.wanted.contains(&r)
            || self
                .inflight
                .iter()
                .any(|(t, &x)| x == r && !self.stale.contains(t))
    }
    /// A read of `token` in flight whose landing is dropped ([`ReadCache::clear`]).
    pub fn is_stale(&self, token: u64) -> bool {
        self.stale.contains(&token)
    }
    /// Ask for `(blk, nblk)` unless it landed or is queued (a queued read-ahead becomes a demand request).
    pub fn want(&mut self, blk: u64, nblk: u32) {
        let r = (blk, nblk);
        if let Some(i) = self.ahead.iter().position(|&x| x == r) {
            self.ahead.swap_remove(i);
            self.wanted.push(r);
        } else if !self.landed.contains_key(&r) && !self.queued(r) {
            if self.gone.remove(&r) {
                self.refetched += 1;
            }
            self.wanted.push(r);
        }
    }
    /// Read ahead `(blk, nblk)` unless it landed or is queued either way; `true`: newly queued.
    pub fn want_ahead(&mut self, blk: u64, nblk: u32) -> bool {
        let r = (blk, nblk);
        if self.landed.contains_key(&r) || self.queued(r) || self.ahead.contains(&r) {
            return false;
        }
        self.ahead.push(r);
        true
    }
    /// Bytes landed, in flight and queued (demand and read-ahead).
    pub fn committed_bytes(&self, blk_bytes: usize) -> usize {
        let n: usize = self
            .inflight
            .values()
            .chain(&self.wanted)
            .chain(&self.ahead)
            .map(|&(_, n)| n as usize)
            .sum();
        self.held + n * blk_bytes
    }
    /// The next request to issue: demand first, then read-ahead.
    pub fn next_request(&mut self) -> Option<(u64, u32)> {
        if !self.wanted.is_empty() {
            Some(self.wanted.remove(0))
        } else if !self.ahead.is_empty() {
            Some(self.ahead.remove(0))
        } else {
            None
        }
    }
    /// A read landed: kept unless its request was dropped meanwhile. The request kept (`None`: dropped or unknown).
    pub fn landed_read(&mut self, token: u64, b: Bytes) -> Option<(u64, u32)> {
        if let Some(r) = self.inflight.remove(&token)
            && !self.stale.remove(&token)
        {
            self.held += b.len();
            // a fresh copy: checked again by its first reader
            self.checked.remove(&r);
            if let Some(old) = self.landed.insert(r, b) {
                self.held -= old.len();
            }
            self.next_landing += 1;
            self.landing.insert(r, self.next_landing);
            self.order.push_back((r, self.next_landing));
            self.compact_order();
            return Some(r);
        }
        self.stale_landed += 1;
        None
    }
    /// Ask for `(blk, nblk)` as [`ReadCache::want`] does; `true`: a new request was queued (not landed, queued or in flight).
    pub fn want_new(&mut self, blk: u64, nblk: u32) -> bool {
        let r = (blk, nblk);
        let fresh = !self.landed.contains_key(&r) && !self.queued(r) && !self.ahead.contains(&r);
        self.want(blk, nblk);
        fresh
    }
    /// No longer needed: forgotten if landed, unqueued if queued; a read in flight is no longer tracked, so its landing is
    /// dropped as unknown and a later [`ReadCache::want`] of the same pages queues them again.
    pub fn cancel(&mut self, blk: u64, nblk: u32) {
        let r = (blk, nblk);
        self.forget(blk, nblk);
        self.wanted.retain(|&x| x != r);
        self.ahead.retain(|&x| x != r);
        self.inflight.retain(|_, x| *x != r);
    }
    /// Drop one landed request.
    pub fn forget(&mut self, blk: u64, nblk: u32) {
        self.checked.remove(&(blk, nblk));
        self.landing.remove(&(blk, nblk));
        if let Some(b) = self.landed.remove(&(blk, nblk)) {
            self.held -= b.len();
        }
    }
    /// Drop what landed (keep the requests queued and in flight).
    pub fn drop_landed(&mut self) {
        self.landed.clear();
        self.checked.clear();
        self.order.clear();
        self.landing.clear();
        self.held = 0;
    }
    /// Drop what landed and what is queued; reads in flight are dropped when they land (their blocks may be freed and
    /// reused meanwhile).
    pub fn clear(&mut self) {
        self.clears += 1;
        let lost: Vec<(u64, u32)> = self
            .landed
            .keys()
            .chain(self.inflight.values())
            .copied()
            .collect();
        for r in lost {
            self.note_gone(r);
        }
        self.drop_landed();
        self.wanted.clear();
        self.ahead.clear();
        self.stale.extend(self.inflight.keys().copied());
    }
}

impl ChunkRead for ReadCache {
    fn read(&mut self, blk: u64, nblk: u32) -> Result<Bytes, StoreError> {
        if let Some(b) = self.landed.get(&(blk, nblk)) {
            return Ok(b.clone());
        }
        self.want(blk, nblk);
        Err(StoreError::Miss)
    }
    fn read_checked(&mut self, blk: u64, nblk: u32) -> Result<(Bytes, bool), StoreError> {
        let b = self.read(blk, nblk)?;
        Ok((b, self.checked.contains(&(blk, nblk))))
    }
    fn checked(&mut self, blk: u64, nblk: u32) {
        if self.landed.contains_key(&(blk, nblk)) {
            self.checked.insert((blk, nblk));
        }
    }
    fn with_checked<R>(
        &mut self,
        blk: u64,
        nblk: u32,
        f: impl FnOnce(&[u8], bool) -> R,
    ) -> Result<R, StoreError> {
        match self.landed.get(&(blk, nblk)) {
            Some(b) => Ok(f(b, self.checked.contains(&(blk, nblk)))),
            None => {
                self.want(blk, nblk);
                Err(StoreError::Miss)
            }
        }
    }
}

/// One input of a filing: the chunks of one pile run that hold the object.
#[derive(Debug)]
pub struct Src {
    pub run: u64,
    pub upto: u64,
    pub chunks: Vec<usize>,
    pub ci: usize,
    pub chunk: Option<Chunk>,
    pub pos: usize,
    pub done: bool,
}

/// Filing of one object: its pile entries, merged newest first, into the tree in sorted slices.
#[derive(Debug)]
pub struct Filing {
    pub obj: OmapId,
    /// Cutoff of the newest pile run taken: the object's filed cutoff once the last slice is in.
    pub cut: u64,
    /// Inputs, oldest run first.
    pub srcs: Vec<Src>,
    /// Slice being built.
    pub out: crate::runs::RunBuilder,
    /// Records ready to submit, in order (refused submits keep them here; the last one carries the cutoff).
    pub ready: VecDeque<Vec<crate::state::Op>>,
    /// The last record (with the cutoff) was built.
    pub last: bool,
    pub ents: u64,
    /// Encoded bytes of the slice being built (the record size bound).
    pub out_bytes: usize,
    /// A read or a tree op waits for this filing (it may use the dirty pages up to the hard mark).
    pub pressed: bool,
}

impl Filing {
    /// The front record was too large for one txn: split its slice in two (`false`: a single entry, cannot split). A
    /// slice logged by reference splits into two references to the same sources and range cutoffs.
    pub fn split_front(&mut self) -> bool {
        let Some(front) = self.ready.front() else {
            return false;
        };
        let (blob, by_ref) = match front.first() {
            Some(crate::state::Op::PileFile(blob)) => (blob, None),
            Some(crate::state::Op::PileFileRef(r)) => match &r.blob {
                Some(blob) => (blob, Some((r.srcs.clone(), r.rcuts.clone()))),
                None => return false,
            },
            _ => return false,
        };
        let n = blob.len();
        if n < 2 {
            return false;
        }
        let (id, half) = (blob.id(), n / 2);
        let mut a = crate::runs::RunBuilder::default();
        let mut b = crate::runs::RunBuilder::default();
        for i in 0..n {
            let (k, v) = blob.entry(i);
            if i < half { &mut a } else { &mut b }.push(k, &[], v, &[]);
        }
        let op = |blob: RunBlob| match &by_ref {
            Some((srcs, rcuts)) => crate::state::Op::PileFileRef(Box::new(FileRef::new(
                blob,
                srcs.clone(),
                rcuts.clone(),
            ))),
            None => crate::state::Op::PileFile(blob),
        };
        let (a, b) = (
            op(a.finish(id).expect("non-empty half")),
            op(b.finish(id).expect("non-empty half")),
        );
        let mut rec = self.ready.pop_front().expect("front");
        let tail: Vec<crate::state::Op> = rec.drain(1..).collect();
        let mut second = vec![b];
        second.extend(tail);
        self.ready.push_front(second);
        self.ready.push_front(vec![a]);
        true
    }
}

/// A filing slice logged by reference (adr 0815 am. 26, store with `FEAT_PILE_FILE_REF`): the slice is the newest-first
/// merge of the object's entries with user keys in `[first, last]` from the pile runs `srcs` (`(run, spill cutoff)`,
/// oldest first), less the entries the range cutoffs `rcuts` kill. Replay re-merges it from the runs' chunks and checks
/// `n` and `crc` (codec crc of the encoded entries): a run a filing reads is freed only by a later record, and freed
/// blocks are held until a checkpoint passes their record (adr 0021), so the chunks are intact whenever the record
/// replays. `blob` holds the entries (built by the filing, resolved at replay); it is not logged, and equality ignores
/// it.
#[derive(Clone, Debug)]
pub struct FileRef {
    pub obj: OmapId,
    pub first: Vec<u8>,
    pub last: Vec<u8>,
    pub srcs: Vec<(u64, u64)>,
    pub rcuts: Vec<RangeCut>,
    pub n: u32,
    pub crc: u32,
    pub blob: Option<RunBlob>,
}

impl PartialEq for FileRef {
    fn eq(&self, o: &FileRef) -> bool {
        (
            self.obj,
            &self.first,
            &self.last,
            &self.srcs,
            &self.rcuts,
            self.n,
            self.crc,
        ) == (o.obj, &o.first, &o.last, &o.srcs, &o.rcuts, o.n, o.crc)
    }
}

impl Eq for FileRef {}

impl FileRef {
    /// The reference of a built slice (its entries are tree keys of one object, in key order).
    pub fn new(blob: RunBlob, srcs: Vec<(u64, u64)>, rcuts: Vec<RangeCut>) -> FileRef {
        let user = |k: &[u8]| k[OMAP_PREFIX_LEN..].to_vec();
        FileRef {
            obj: blob.id(),
            first: user(blob.first()),
            last: user(blob.last()),
            srcs,
            rcuts,
            n: blob.len() as u32,
            crc: crate::codec::crc(blob.raw()),
            blob: Some(blob),
        }
    }

    /// The WAL decoder takes this reference back in a record of lsn `lsn` (the same rules as its decoding): entries,
    /// sources older than the record in strictly ascending spill cutoffs, bounds in order and of encodable length, and
    /// the count of the built entries. A record it would refuse could never be replayed: it is not logged.
    pub fn replayable(&self, lsn: u64) -> bool {
        self.n > 0
            && !self.srcs.is_empty()
            && self.first <= self.last
            && self.first.len() <= usize::from(u16::MAX)
            && self.last.len() <= usize::from(u16::MAX)
            && self.srcs.iter().all(|&(_, upto)| upto < lsn)
            && self.srcs.windows(2).all(|w| w[0].1 < w[1].1)
            && self
                .blob
                .as_ref()
                .is_none_or(|b| b.len() == self.n as usize)
    }
}

/// The record op of a filing slice: a reference on a `FEAT_PILE_FILE_REF` store (adr 0815 am. 26), else the entries.
/// A reference the WAL could not take back is logged with its entries instead (`Stats::ref_fallbacks`; a bug).
fn file_op(
    by_ref: bool,
    srcs: &[Src],
    rcuts: &[RangeCut],
    blob: RunBlob,
    stats: &mut Stats,
) -> crate::state::Op {
    if !by_ref {
        return crate::state::Op::PileFile(blob);
    }
    let srcs = srcs.iter().map(|s| (s.run, s.upto)).collect();
    let mut r = FileRef::new(blob, srcs, rcuts.to_vec());
    // the sources are durable runs, older than any record still to be logged: only the shape is checked here
    if r.replayable(u64::MAX) {
        return crate::state::Op::PileFileRef(Box::new(r));
    }
    debug_assert!(false, "unreplayable pile filing reference: {r:?}");
    stats.ref_fallbacks += 1;
    crate::state::Op::PileFile(r.blob.take().expect("built entries"))
}

/// What a filing step needs next.
#[derive(Debug)]
pub enum Step {
    /// Device reads are queued (issue them) or in flight: wait.
    Reads,
    /// A record is ready ([`Filing::ready`]).
    Record,
    /// Nothing to do.
    Idle,
}

/// The pile index of a shard.
#[derive(Default)]
pub struct Pile {
    pub runs: BTreeMap<u64, PRun>,
    /// Filed cutoffs.
    pub cuts: HashMap<OmapId, u64>,
    /// Range cutoffs by object (adr 0815 am. 12), each still newer than the object's filed cutoff.
    pub rcuts: HashMap<OmapId, Vec<RangeCut>>,
    /// Live entries per object (sections of runs past its cutoff).
    pub waiting: BTreeMap<OmapId, u64>,
    pub next_id: u64,
    /// Data bytes of the runs held.
    pub bytes: u64,
    /// Filing starts above this many bytes of runs.
    pub budget: u64,
    /// Objects a read or a tree op waits for (filed first).
    pub want: VecDeque<OmapId>,
    /// Members of [`Pile::want`] (O(1) dedup: a scan over many piled objects presses all of them per retry).
    pub wanted_set: std::collections::HashSet<OmapId>,
    pub filing: Option<Filing>,
    /// A tiered merge of pile runs in progress.
    pub merge: Option<PMerge>,
    /// The next merge read token (adr 0815 am. 22 review): tokens go on across merges, so a read a committed merge left in
    /// flight never lands as a request of the next one (it is dropped as unknown).
    pub merge_token: u64,
    pub cache: ReadCache,
    /// Pages of point reads through the pile (adr 0815 overlay reads): kept apart from the filing's reads, the oldest
    /// evicted above [`GET_CACHE_BYTES`] (am. 16).
    pub gcache: ReadCache,
    /// Decoded chunks of overlay scans.
    pub memo: ChunkMemo,
    /// Whole-omap removals of the txn being validated: `(object, lsn)`, applied once it is submitted.
    pub pending_cuts: Vec<(OmapId, u64)>,
    /// Range cutoffs of the txn being validated (adr 0815 am. 12), applied once it is submitted.
    pub pending_rcuts: Vec<(OmapId, RangeCut)>,
    pub stats: Stats,
    /// A point read waits for a spill to become durable: wake the readers once the shard is durable to this lsn.
    pub wake_at: Option<u64>,
    /// The last [`Pile::get`] missed for a spill not durable yet (woken by the wake at its commit, not by a page).
    pub dur_miss: bool,
    /// A damaged pile run met by a filing: the shard fails with it.
    pub err: Option<StoreError>,
    /// A cutoff, a filing or a free changed which runs are dead: look again ([`Pile::dead_runs`] walks every run).
    pub gc_dirty: bool,
    /// Polls a refused spill waits before it is built again (doubles per refusal, reset by a submitted spill).
    pub spill_wait: u32,
    pub spill_backoff: u32,
    /// The spill under way (adr 0815 am. 10: built over several polls) and the builds aborted in a row since the last
    /// submitted spill.
    pub spill: Option<SpillJob>,
    pub spill_aborts_row: u32,
    /// Idle filing (adr 0815 am. 4): the shard's foreground signature at the start of the current quiet period, its
    /// start, and whether the period is long enough (set by the shard each poll).
    pub idle_sig: [u64; 3],
    pub idle_since: u64,
    pub idle: bool,
    /// Removals of each piled object that client listings walked in removal-dominated windows since its last spill,
    /// queueing or cutoff (adr 0815 am. 23); objects that left the pile drop out at the next recount.
    pub scan_walk: HashMap<OmapId, u64>,
    /// Objects listings queued for filing (adr 0815 am. 23), filed unpressed after the pressed ones and the budget's.
    pub scan_want: VecDeque<OmapId>,
    /// Filing slices are logged by reference (`FEAT_PILE_FILE_REF`, adr 0815 am. 26), set at mount.
    pub file_ref: bool,
}

#[derive(Default, Debug, Clone, Copy)]
pub struct Stats {
    /// Filings started by idle filing (adr 0815 am. 4), part of `filings`.
    pub idle_filings: u64,
    /// Filing records by reference (adr 0815 am. 26) this mount's WAL replay re-merged from their pile chunks.
    pub replayed_refs: u64,
    /// Filing slices of a reference store logged with their entries because their reference would not replay.
    pub ref_fallbacks: u64,
    pub spills: u64,
    pub spilled_ents: u64,
    pub spilled_bytes: u64,
    pub spill_refused: u64,
    /// Spill builds aborted by a kill or drop of a run entry while they ran, and spill build slices (adr 0815 am. 10).
    pub spill_aborts: u64,
    pub spill_slices: u64,
    pub filings: u64,
    pub filed_ents: u64,
    pub file_records: u64,
    pub file_refused: u64,
    pub reads: u64,
    pub read_bytes: u64,
    pub pressed: u64,
    pub freed_runs: u64,
    pub aborted: u64,
    /// Filing steps by what held them: the dirty mark, a refused record (busy, page miss, other), pile reads in flight,
    /// a spill not durable yet.
    pub file_wait_dirty: u64,
    pub file_refused_busy: u64,
    pub file_refused_miss: u64,
    pub file_refused_other: u64,
    pub file_wait_reads: u64,
    pub file_wait_durable: u64,
    /// Tiered merges started / committed, their output entries and the filed entries they dropped.
    pub merges_started: u64,
    pub merges: u64,
    pub merged_ents: u64,
    pub merge_dropped: u64,
    pub merge_refused: u64,
    /// Point reads answered by a pile run.
    pub pile_gets: u64,
    /// Records whose tree ops of piled objects became runs in the write gate (adr 0815 am. 2).
    pub gate_runs: u64,
    /// Range removals of piled objects recorded as range cutoffs instead of filing the object first (adr 0815 am. 12).
    pub range_cuts: u64,
    /// Pile chunks an overlay scan read ahead of its window (adr 0815 am. 14).
    pub scan_ahead: u64,
    /// Point-read cache ([`Pile::gcache`]): whole drops, landed requests evicted at the cap, demand requests asked again
    /// after they left unread, landings dropped as stale (filled in by `Shard::pile_stats`).
    pub gcache_clears: u64,
    pub gcache_evicted: u64,
    pub gcache_refetched: u64,
    pub gcache_stale: u64,
    /// Overlay scan steps that missed: a window chunk not read yet, a pile run not durable yet, a tree leaf.
    pub scan_miss_chunk: u64,
    pub scan_miss_durable: u64,
    pub scan_miss_tree: u64,
    /// Polls whose many landed requests woke every operation instead of their waiting scans (adr 0815 am. 19).
    pub chunk_wake_all: u64,
    /// Pile entries an overlay scan walked, those of them removals; removals a merge wrote to its output.
    pub scan_pile_ents: u64,
    pub scan_pile_removals: u64,
    pub merge_removals: u64,
    /// Removals merges left out: nothing older held their keys (adr 0815 am. 21).
    pub merge_removals_dropped: u64,
    /// Merge steps that waited for older runs' bloom pages (adr 0815 am. 22).
    pub merge_bloom_waits: u64,
    /// Objects queued for filing because client listings walked as many of their removals as they have waiting entries
    /// (adr 0815 am. 23).
    pub scan_filings_queued: u64,
}

impl Pile {
    pub fn new(budget: u64) -> Pile {
        Pile {
            budget,
            next_id: 1,
            ..Default::default()
        }
    }

    /// Point lookup of omap key `key` of object `obj` in its live pile runs, newest first (adr 0815 overlay read):
    /// `Some(Some(v))` its newest pile value, `Some(None)` removed in the pile, `None` the pile does not hold it (the tree
    /// decides), `Err(Miss)` pages queued ([`Pile::gcache`]) or a spill not durable yet. A run is probed through its
    /// fence (resident), then its chunk's bloom (one meta page), then the one page of the chunk that can hold the key.
    pub fn get(
        &mut self,
        obj: OmapId,
        key: &[u8],
        durable_lsn: u64,
    ) -> Result<Option<Option<Bytes>>, StoreError> {
        // a range cutoff of the key's range hides the older runs as the filed cutoff does (am. 12)
        let cut = self.cut(obj).max(self.rcut_at(obj, key));
        let h = crate::olsm::bloom::hash(obj, key);
        let mut order: Vec<&PRun> = self
            .runs
            .values()
            .filter(|r| {
                r.desc.upto > cut && r.desc.objs.binary_search_by_key(&obj, |x| x.0).is_ok()
            })
            .collect();
        order.sort_by_key(|r| std::cmp::Reverse(r.desc.upto));
        for r in order {
            let Some(i) = r.meta.find_chunk(obj, key) else {
                continue;
            };
            if r.lsn > durable_lsn && self.wake_at.is_none_or(|w| w < r.lsn) {
                self.wake_at = Some(r.lsn);
            }
            if r.lsn > durable_lsn {
                // its blocks may not have landed yet: the read waits for the spill's commit
                self.dur_miss = true;
                return Err(StoreError::Miss);
            }
            if !r.meta.bloom_maybe(&mut self.gcache, i, h)? {
                continue;
            }
            if let Some(v) = crate::olsm::run::get_in_chunk(&mut self.gcache, &r.meta, i, obj, key)?
            {
                self.stats.pile_gets += 1;
                return Ok(Some(v));
            }
        }
        Ok(None)
    }

    pub fn cut(&self, obj: OmapId) -> u64 {
        self.cuts.get(&obj).copied().unwrap_or(0)
    }

    /// The newest range cutoff of `obj` covering user key `key` (0: none, adr 0815 am. 12).
    pub fn rcut_at(&self, obj: OmapId, key: &[u8]) -> u64 {
        self.rcuts.get(&obj).map_or(0, |v| {
            v.iter()
                .filter(|r| r.covers(key))
                .map(|r| r.cut)
                .max()
                .unwrap_or(0)
        })
    }

    /// An entry of `obj` with user key `key` in a run with spill cutoff `upto` is dead by a range cutoff.
    pub fn rdead(&self, obj: OmapId, key: &[u8], upto: u64) -> bool {
        self.rcuts
            .get(&obj)
            .is_some_and(|v| v.iter().any(|r| r.kills(key, upto)))
    }

    /// A range removal of `obj` was submitted (adr 0815 am. 12): its older pile entries in the range die. A filing of the
    /// object under way is dropped (its records not yet submitted were built from those entries); it starts again later
    /// and skips them.
    pub fn add_rcut(&mut self, obj: OmapId, r: RangeCut) {
        if r.cut <= self.cut(obj) {
            return;
        }
        self.rcuts.entry(obj).or_default().push(r);
        self.stats.range_cuts += 1;
        if self.filing.as_ref().is_some_and(|f| f.obj == obj) {
            self.filing = None;
            self.cache.clear();
            self.stats.aborted += 1;
        }
    }

    /// The object has live pile entries.
    pub fn live(&self, obj: OmapId) -> bool {
        self.waiting.contains_key(&obj)
    }

    /// Objects with live pile entries whose omap key space meets `[a, b)`.
    pub fn live_in(&self, a: &[u8], b: &[u8]) -> Vec<OmapId> {
        use crate::obj::keys::T_OMAP;
        // the id order is the order of its big-endian bytes: a short key bounds it with zero padding
        let id_at = |k: &[u8]| -> OmapId {
            let mut x = [0u8; OmapId::LEN];
            let n = k.len().saturating_sub(1).min(OmapId::LEN);
            x[..n].copy_from_slice(&k[1..1 + n]);
            OmapId::from_be_bytes(x)
        };
        let lo = match a.first() {
            None => OmapId::MIN,
            Some(&t) if t < T_OMAP => OmapId::MIN,
            Some(&T_OMAP) => id_at(a),
            Some(_) => return Vec::new(),
        };
        self.waiting
            .range(lo..)
            .map(|(&id, _)| id)
            .take_while(|&id| omap_prefix(id).as_slice() < b)
            .filter(|&id| {
                let mut hi = omap_prefix(id);
                hi[OMAP_PREFIX_LEN - 1] += 1;
                hi.as_slice() > a
            })
            .collect()
    }

    /// Press the filing of `obj` (a read or a tree op waits for it).
    pub fn press(&mut self, obj: OmapId) {
        if let Some(f) = self.filing.as_mut().filter(|f| f.obj == obj) {
            // a filing under way (the budget's or an idle one) is pressed now: it may use the dirty pages up
            // to the hard mark and force the checkpoint, as a pressed one does (review 2026-11-28)
            f.pressed = true;
            return;
        }
        if self.wanted_set.contains(&obj) {
            return;
        }
        self.stats.pressed += 1;
        self.want.push_back(obj);
        self.wanted_set.insert(obj);
    }

    /// A client omap listing window of `obj` walked `removals` removals, more than the entries it returned, and no run of
    /// the object is in RAM (adr 0815 am. 23). An object below the budget and the idle filing share stays piled, and every
    /// listing over its removals walks them again (the tree still holds the keys they hide). Once such windows since the
    /// object's last spill, queueing or cutoff walked as many removals as it has waiting entries (at least
    /// [`SCAN_FILE_MIN`]), it is queued for filing ([`Pile::scan_want`], at most [`SCAN_FILE_QUEUE`] objects): a filing
    /// costs about its entries, so the listings pay at most that much again before the tree drops the keys.
    pub fn scan_walked(&mut self, obj: OmapId, removals: u64) {
        if removals == 0 {
            return;
        }
        let waiting = self.waiting.get(&obj).copied().unwrap_or(0);
        let n = self.scan_walk.entry(obj).or_insert(0);
        *n += removals;
        if *n < waiting.max(SCAN_FILE_MIN) {
            return;
        }
        self.scan_walk.remove(&obj);
        // a filing of the object under way or due anyway needs no queueing
        if self.filing.as_ref().is_some_and(|f| f.obj == obj)
            || self.wanted_set.contains(&obj)
            || self.scan_want.contains(&obj)
            || self.scan_want.len() >= SCAN_FILE_QUEUE
        {
            return;
        }
        self.stats.scan_filings_queued += 1;
        self.scan_want.push_back(obj);
    }

    /// Something to do at the next poll (keeps the shard active).
    pub fn busy(&self) -> bool {
        self.filing.is_some()
            || self.spill.is_some()
            || self.merge.is_some()
            || !self.want.is_empty()
            || self.bytes > self.budget
    }

    /// Register a run (mount, or a submitted spill), counting the sections past the objects' cutoffs.
    pub fn add_run(&mut self, r: PRun) {
        self.next_id = self.next_id.max(r.desc.run + 1);
        self.bytes += r.desc.bytes;
        for &(id, n) in &r.desc.objs {
            if r.desc.upto > self.cut(id) {
                *self.waiting.entry(id).or_insert(0) += u64::from(n);
            }
        }
        self.runs.insert(r.desc.run, r);
        self.gc_dirty = true;
    }

    /// Object `obj` is filed (or its omap removed) through cutoff `cut`: its sections up to it die.
    pub fn set_cut(&mut self, obj: OmapId, cut: u64) {
        let old = self.cut(obj);
        if cut <= old {
            return;
        }
        self.cuts.insert(obj, cut);
        self.scan_walk.remove(&obj);
        // range cutoffs the filed cutoff passes say nothing more (their `Y D` records go with the object's last run)
        if let Some(v) = self.rcuts.get_mut(&obj) {
            v.retain(|r| r.cut > cut);
            if v.is_empty() {
                self.rcuts.remove(&obj);
            }
        }
        let mut left = 0u64;
        for r in self.runs.values() {
            if r.desc.upto > cut
                && let Ok(i) = r.desc.objs.binary_search_by_key(&obj, |x| x.0)
            {
                left += u64::from(r.desc.objs[i].1);
            }
        }
        if left == 0 {
            self.waiting.remove(&obj);
        } else {
            self.waiting.insert(obj, left);
        }
        self.gc_dirty = true;
        if self
            .filing
            .as_ref()
            .is_some_and(|f| f.obj == obj && f.cut <= cut)
        {
            // the omap went away under the filing (a whole-omap removal; its last record may be built and refused):
            // its records not yet submitted would write older values over the removal
            self.filing = None;
            self.cache.clear();
            self.stats.aborted += 1;
        }
    }

    /// Runs none of whose objects has a live section: their blocks can be freed.
    pub fn dead_runs(&self) -> Vec<u64> {
        self.runs
            .values()
            .filter(|r| {
                self.merge
                    .as_ref()
                    .is_none_or(|m| !m.inputs.contains(&r.desc.run))
            })
            .filter(|r| {
                r.desc
                    .objs
                    .iter()
                    .all(|&(id, _)| self.cut(id) >= r.desc.upto)
            })
            .filter(|r| {
                self.filing
                    .as_ref()
                    .is_none_or(|f| f.srcs.iter().all(|s| s.run != r.desc.run))
            })
            .map(|r| r.desc.run)
            .collect()
    }

    pub fn drop_run(&mut self, run: u64) -> Option<PRun> {
        let r = self.runs.remove(&run)?;
        self.memo.forget_run(run);
        self.bytes -= r.desc.bytes;
        self.stats.freed_runs += 1;
        Some(r)
    }

    /// The next object to file, whether it is pressed and whether it is an idle filing: a pressed one, else (over the
    /// budget) the one with the most waiting entries, else one listings queued (adr 0815 am. 23, unpressed), else (an
    /// idle shard, adr 0815 am. 4) the one with the most waiting entries among those holding at least
    /// [`IDLE_FILE_SHARE`] of the budget.
    fn pick(&mut self) -> Option<(OmapId, bool, bool)> {
        while let Some(o) = self.want.pop_front() {
            self.wanted_set.remove(&o);
            if self.live(o) {
                return Some((o, true, false));
            }
        }
        if self.bytes > self.budget {
            return self
                .waiting
                .iter()
                .max_by_key(|&(_, &n)| n)
                .map(|(&id, _)| (id, false, false));
        }
        while let Some(o) = self.scan_want.pop_front() {
            if self.live(o) {
                return Some((o, false, false));
            }
        }
        if self.idle
            && let Some(id) = self.idle_pick()
        {
            return Some((id, false, true));
        }
        None
    }

    /// The object idle filing takes next (adr 0815 am. 4): the most waiting entries, at least the entries of
    /// [`IDLE_FILE_SHARE`] of the budget at the mean spilled entry size (bytes over entries of the spills since the mount;
    /// before the first one, the data bytes held over the live entries). The spill mean does not grow with filed
    /// sections not freed yet. `None`: nothing worth a filing.
    pub fn idle_pick(&self) -> Option<OmapId> {
        let (&id, &n) = self.waiting.iter().max_by_key(|&(_, &n)| n)?;
        let mean = self
            .stats
            .spilled_bytes
            .checked_div(self.stats.spilled_ents)
            .unwrap_or_else(|| self.bytes / self.waiting.values().sum::<u64>().max(1));
        let floor = (self.budget / IDLE_FILE_SHARE) / mean.max(1);
        (n >= floor.max(1)).then_some(id)
    }

    /// Start a filing when none runs and one is due; every pile run holding the object must be durable.
    pub fn start(&mut self, durable_lsn: u64) -> bool {
        if self.filing.is_some() {
            return false;
        }
        let Some((obj, pressed, idle)) = self.pick() else {
            return false;
        };
        let cut0 = self.cut(obj);
        let mut srcs = Vec::new();
        let mut cut = cut0;
        for r in self.runs.values() {
            if r.desc.upto <= cut0 || r.desc.objs.binary_search_by_key(&obj, |x| x.0).is_err() {
                continue;
            }
            if r.lsn > durable_lsn && self.wake_at.is_none_or(|w| w < r.lsn) {
                self.wake_at = Some(r.lsn);
            }
            if r.lsn > durable_lsn {
                // its spill is not durable yet: retry later (a pressed object stays wanted)
                self.stats.file_wait_durable += 1;
                if pressed {
                    self.want.push_front(obj);
                    self.wanted_set.insert(obj);
                }
                return false;
            }
            let f = &r.meta.fences;
            let c0 = r.meta.seek_chunk(obj, b"");
            let chunks: Vec<usize> = (c0..f.len())
                .take_while(|&c| f[c].first_id <= obj)
                .collect();
            cut = cut.max(r.desc.upto);
            srcs.push(Src {
                run: r.desc.run,
                upto: r.desc.upto,
                done: chunks.is_empty(),
                chunks,
                ci: 0,
                chunk: None,
                pos: 0,
            });
        }
        srcs.sort_by_key(|s| s.upto);
        // a merge under way reads some of these runs: its output will hold the object's section as of the merge's cutoff,
        // newer than the inputs. Every run of the object up to that cutoff is a source here (the inputs are consecutive
        // and older than this start, the runs before them too), so the filing covers the merge's cutoff: else the output
        // would revive the filed section over newer tree writes once the object is no longer piled (adr 0815 am. 20).
        if let Some(m) = &self.merge
            && srcs.iter().any(|s| m.inputs.contains(&s.run))
        {
            cut = cut.max(m.upto);
        }
        self.stats.filings += 1;
        self.stats.idle_filings += u64::from(idle);
        self.filing = Some(Filing {
            obj,
            cut,
            srcs,
            out: crate::runs::RunBuilder::default(),
            ready: VecDeque::new(),
            last: false,
            ents: 0,
            pressed,
            out_bytes: 0,
        });
        true
    }

    /// Advance the filing: load chunks, merge, build a record. `Idle` without a filing.
    pub fn step(&mut self, max_ents: usize, max_bytes: usize) -> Step {
        // the object's range cutoffs (am. 12): an entry they kill is not filed (the tree took the range removal)
        let rc: Vec<RangeCut> = self
            .filing
            .as_ref()
            .and_then(|f| self.rcuts.get(&f.obj))
            .cloned()
            .unwrap_or_default();
        let file_ref = self.file_ref;
        let Some(f) = self.filing.as_mut() else {
            return Step::Idle;
        };
        if !f.ready.is_empty() {
            return Step::Record;
        }
        if f.last {
            return Step::Idle;
        }
        let obj = f.obj;
        let prefix = omap_prefix(obj);
        // read-ahead per input: about `READ_AHEAD_CHUNKS` chunks over all inputs (one to four each)
        let ra = (READ_AHEAD_CHUNKS / f.srcs.len().max(1)).clamp(1, 4);
        'outer: loop {
            // every input with entries left has its chunk; its next chunks are asked for ahead
            let mut need = false;
            for s in f.srcs.iter_mut().filter(|s| !s.done && s.chunk.is_none()) {
                let r = &self.runs[&s.run];
                for &j in s.chunks.iter().skip(s.ci).take(1 + ra) {
                    let fe = &r.meta.fences[j];
                    self.cache.want(fe.blk, fe.nblk);
                    let (cb, cn) = r.meta.crcs_ext(j);
                    self.cache.want(cb, cn);
                }
                let i = s.chunks[s.ci];
                let fe = &r.meta.fences[i];
                match crate::olsm::run::load_chunk(&mut self.cache, &r.meta, i) {
                    Ok(c) => {
                        self.cache.forget(fe.blk, fe.nblk);
                        s.pos = c.seek(obj, b"", false);
                        s.chunk = Some(c);
                    }
                    Err(StoreError::Miss) => need = true,
                    Err(e) => {
                        // a damaged pile run: the shard fails (the entries are not recoverable elsewhere)
                        f.ready.clear();
                        return self.corrupt(e);
                    }
                }
            }
            if need {
                return Step::Reads;
            }
            {
                // retire exhausted chunks; an input whose chunk ran out loads its next one first (the merge below only
                // leaves through a record or `continue 'outer`: this block runs once per outer pass)
                let mut blocked = false;
                for s in f.srcs.iter_mut().filter(|s| !s.done) {
                    let c = s.chunk.as_ref().unwrap();
                    if s.pos < c.len() && c.id(s.pos) == obj {
                        continue;
                    }
                    if s.pos < c.len() || s.ci + 1 >= s.chunks.len() {
                        // past the object (or its last chunk ended)
                        s.done = true;
                        s.chunk = None;
                    } else {
                        s.ci += 1;
                        s.chunk = None;
                        blocked = true;
                    }
                }
                if blocked {
                    // the next chunk may have landed already (read-ahead)
                    continue 'outer;
                }
                // min-heap of the heads (key, input): one compare chain per key instead of a pass over every input
                let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(Vec<u8>, usize)>> = f
                    .srcs
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| !s.done)
                    .map(|(j, s)| {
                        std::cmp::Reverse((s.chunk.as_ref().unwrap().key(s.pos).to_vec(), j))
                    })
                    .collect();
                loop {
                    let Some(std::cmp::Reverse((min, j0))) = heap.pop() else {
                        // every input is done: the last record carries the cutoff
                        f.last = true;
                        let mut ops = Vec::new();
                        if !f.out.is_empty() {
                            let b = std::mem::take(&mut f.out);
                            if let Some(blob) = b.finish(obj) {
                                ops.push(file_op(file_ref, &f.srcs, &rc, blob, &mut self.stats));
                            }
                        }
                        ops.push(crate::state::Op::Put(
                            cut_key(obj),
                            f.cut.to_le_bytes().to_vec(),
                        ));
                        f.ready.push_back(ops);
                        return Step::Record;
                    };
                    let mut holders = vec![j0];
                    while heap
                        .peek()
                        .is_some_and(|std::cmp::Reverse((k, _))| *k == min)
                    {
                        holders.push(heap.pop().expect("peeked").0.1);
                    }
                    // inputs are oldest first: the newest holder (largest index) decides; a range cutoff of its run
                    // kills the key in every holder (the older ones have older cutoffs)
                    let w = *holders.iter().max().expect("one holder");
                    let dead = rc.iter().any(|r| r.kills(&min, f.srcs[w].upto));
                    let val = {
                        let s = &f.srcs[w];
                        s.chunk
                            .as_ref()
                            .unwrap()
                            .val_slice(s.pos)
                            .map(<[u8]>::to_vec)
                    };
                    let mut blocked = false;
                    for &j in &holders {
                        let s = &mut f.srcs[j];
                        s.pos += 1;
                        let c = s.chunk.as_ref().unwrap();
                        if s.pos < c.len() && c.id(s.pos) == obj {
                            heap.push(std::cmp::Reverse((c.key(s.pos).to_vec(), j)));
                        } else if s.pos < c.len() || s.ci + 1 >= s.chunks.len() {
                            // past the object (or its last chunk ended)
                            s.done = true;
                            s.chunk = None;
                        } else {
                            s.ci += 1;
                            s.chunk = None;
                            blocked = true;
                        }
                    }
                    let vlen = val.as_ref().map_or(0, Vec::len);
                    if !dead {
                        match val {
                            Some(v) => f.out.push(&prefix, &min, &[], &v),
                            None => f.out.push(&prefix, &min, &[], &[]),
                        }
                        f.ents += 1;
                        f.out_bytes += 6 + prefix.len() + min.len() + vlen;
                    }
                    if !dead
                        && (f.out.len() >= max_ents.clamp(1, FILE_ENTS) || f.out_bytes >= max_bytes)
                    {
                        f.out_bytes = 0;
                        let b = std::mem::take(&mut f.out);
                        if let Some(blob) = b.finish(obj) {
                            f.ready.push_back(vec![file_op(
                                file_ref,
                                &f.srcs,
                                &rc,
                                blob,
                                &mut self.stats,
                            )]);
                            return Step::Record;
                        }
                    }
                    if blocked {
                        // a holder's chunk ran out: its next chunk before the next key
                        continue 'outer;
                    }
                }
            }
        }
    }

    fn corrupt(&mut self, e: StoreError) -> Step {
        self.filing = None;
        self.cache.clear();
        self.stats.aborted += 1;
        self.err = Some(e);
        Step::Idle
    }

    /// The front record built by [`Pile::step`] was submitted.
    pub fn submitted(&mut self) {
        let Some(f) = self.filing.as_mut() else {
            return;
        };
        f.ready.pop_front();
        self.stats.file_records += 1;
        if f.last && f.ready.is_empty() {
            let (obj, cut, ents) = (f.obj, f.cut, f.ents);
            self.filing = None;
            self.cache.clear();
            self.stats.filed_ents += ents;
            self.set_cut(obj, cut);
        }
    }
}

/// Blocking pile reads at mount.
struct SioRead<'a, 'b, D: crate::dev::BlockDev, C: crate::dev::Clock>(
    &'a mut crate::sio::Sio<'b, D, C>,
);

impl<D: crate::dev::BlockDev, C: crate::dev::Clock> ChunkRead for SioRead<'_, '_, D, C> {
    fn read(&mut self, blk: u64, nblk: u32) -> Result<Bytes, StoreError> {
        self.0.read_one(blk, nblk).map(Bytes::from)
    }
}

/// A run's identity in its descriptor: meta extent (block, blocks), meta crc, spill cutoff.
type MetaId = (u64, u32, u32, u64);

/// Filing references during one WAL replay (adr 0815 am. 26): the metas of the runs met (from their `Y R` records in
/// the replayed tree, under their descriptor's meta extent, crc and spill cutoff), the last chunk read of each run
/// (consecutive slices share one).
#[derive(Default)]
pub struct RefReplay {
    metas: HashMap<u64, (MetaId, RunMeta)>,
    last: HashMap<u64, (usize, Chunk)>,
    /// Records resolved and chunks read.
    pub records: u64,
    pub chunks: u64,
}

impl std::fmt::Debug for RefReplay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefReplay")
            .field("runs", &self.metas.len())
            .field("records", &self.records)
            .field("chunks", &self.chunks)
            .finish()
    }
}

impl RefReplay {
    /// Resolve the filing references of `rec` (replayed past the checkpoint) in place.
    pub fn resolve_record<D: crate::dev::BlockDev, C: crate::dev::Clock>(
        &mut self,
        io: &mut crate::sio::Sio<D, C>,
        tree: &mut crate::tree::Tree,
        rec: &mut crate::state::Record,
    ) -> Result<(), StoreError> {
        for op in &mut rec.ops {
            if let crate::state::Op::PileFileRef(f) = op
                && f.blob.is_none()
            {
                let blob = self.resolve(io, tree, f).map_err(|e| match e {
                    StoreError::Corrupt(m) => StoreError::Corrupt(format!("lsn {}: {m}", rec.lsn)),
                    e => e,
                })?;
                f.blob = Some(blob);
            }
        }
        Ok(())
    }

    /// The entries of `fr`, a filing record replayed past the checkpoint: its slice re-merged from its pile runs as of
    /// the record (the tree holds their `Y R` records: a run is dropped only by a later record) and checked against the
    /// record's entry count and crc. Any difference, a missing run or a damaged chunk is corruption, never a torn tail:
    /// the runs were durable before the filing started.
    pub fn resolve<D: crate::dev::BlockDev, C: crate::dev::Clock>(
        &mut self,
        io: &mut crate::sio::Sio<D, C>,
        tree: &mut crate::tree::Tree,
        fr: &FileRef,
    ) -> Result<RunBlob, StoreError> {
        let bad = |m: String| StoreError::Corrupt(format!("pile filing reference: {m}"));
        let ctx = |run: u64| {
            move |e: StoreError| match e {
                StoreError::Corrupt(m) => {
                    StoreError::Corrupt(format!("pile filing reference to run {run}: {m}"))
                }
                e => e,
            }
        };
        // per user key the newest source's entry (sources are oldest first) and that source's index
        let mut m = SliceEnts::new();
        for (j, &(run, upto)) in fr.srcs.iter().enumerate() {
            // the run's descriptor as of this record, for every record: run ids are unique within a mount only, so one
            // replay window can name two runs of one id (a mount that spilled and crashed before its checkpoint landed)
            let mut v = Vec::new();
            let found = loop {
                match tree.get(&run_key(run), &mut v) {
                    Err(StoreError::Miss) => crate::state::fill_blocking(tree, io)?,
                    r => break r?,
                }
            };
            let d = found
                .then(|| Desc::decode(&v))
                .flatten()
                .ok_or_else(|| bad(format!("run {run} is not in the manifest")))?;
            if d.upto != upto {
                return Err(bad(format!(
                    "run {run} has spill cutoff {}, the record names {upto}",
                    d.upto
                )));
            }
            let id = (d.meta_blk, d.meta_nblk, d.meta_crc, d.upto);
            if self.metas.get(&run).is_none_or(|(x, _)| *x != id) {
                let meta = crate::olsm::run::load_meta(
                    &mut SioRead(io),
                    d.meta_blk,
                    d.meta_nblk,
                    d.meta_crc,
                )
                .map_err(ctx(run))?;
                self.metas.insert(run, (id, meta));
                self.last.remove(&run);
            }
            let meta = &self.metas[&run].1;
            let mut c = meta.seek_chunk(fr.obj, &fr.first);
            while c < meta.fences.len() {
                let f = &meta.fences[c];
                if (f.first_id, f.first.as_ref()) > (fr.obj, fr.last.as_slice()) {
                    break;
                }
                if self.last.get(&run).is_none_or(|(i, _)| *i != c) {
                    let ch = crate::olsm::run::load_chunk(&mut SioRead(io), meta, c)
                        .map_err(ctx(run))?;
                    self.chunks += 1;
                    self.last.insert(run, (c, ch));
                }
                let ch = &self.last[&run].1;
                let mut i = ch.seek(fr.obj, &fr.first, false);
                while i < ch.len() && ch.id(i) == fr.obj && ch.key(i) <= fr.last.as_slice() {
                    m.insert(ch.key(i).to_vec(), (j, ch.val_slice(i).map(<[u8]>::to_vec)));
                    i += 1;
                }
                if i < ch.len() {
                    // past the slice or the object
                    break;
                }
                c += 1;
            }
        }
        let blob = merged_slice(fr, &m)?;
        self.records += 1;
        Ok(blob)
    }
}

/// Entries of a filing slice by user key: the newest source's index and value (`None`: a removal).
type SliceEnts = BTreeMap<Vec<u8>, (usize, Option<Vec<u8>>)>;

/// The slice of `fr` from the newest source entry per user key in its bounds (`m`: key -> (source index, value; `None` =
/// removal)), less the entries its range cutoffs kill, checked against the record's entry count and crc.
fn merged_slice(fr: &FileRef, m: &SliceEnts) -> Result<RunBlob, StoreError> {
    let bad = |m: String| StoreError::Corrupt(format!("pile filing reference: {m}"));
    let prefix = omap_prefix(fr.obj);
    let mut b = crate::runs::RunBuilder::default();
    for (k, (j, v)) in m {
        if !fr.rcuts.iter().any(|r| r.kills(k, fr.srcs[*j].1)) {
            b.push(&prefix, k, &[], v.as_deref().unwrap_or_default());
        }
    }
    let blob = b
        .finish(fr.obj)
        .ok_or_else(|| bad("the slice re-merges to no entry".into()))?;
    if blob.len() != fr.n as usize || crate::codec::crc(blob.raw()) != fr.crc {
        return Err(bad(format!(
            "the slice re-merges to {} entries (crc {:#x}), the record has {} (crc {:#x})",
            blob.len(),
            crate::codec::crc(blob.raw()),
            fr.n,
            fr.crc
        )));
    }
    Ok(blob)
}

/// One record of the pile manifest (a `Y` key of the tree).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestRec {
    /// `Y R`: a run's descriptor (its key names the run).
    Run(Desc),
    /// `Y C`: an object's filed cutoff.
    Cut(OmapId, u64),
    /// `Y D`: a range cutoff of an object (am. 12).
    RangeCut(OmapId, RangeCut),
    /// `Y S`: (run, object, entries of the object in the run).
    Obj(u64, OmapId, u32),
}

/// Decode one manifest record as the mount reads it (`None`: malformed).
pub fn manifest_rec(k: &[u8], v: &[u8]) -> Option<ManifestRec> {
    if k.first() != Some(&T_PILE) {
        return None;
    }
    match (k.get(1), k.len()) {
        (Some(&SUB_RUN), 10) => Desc::decode(v)
            .filter(|d| d.run.to_be_bytes() == k[2..])
            .map(ManifestRec::Run),
        (Some(&SUB_CUT), CUT_KEY_LEN) if v.len() == 8 => Some(ManifestRec::Cut(
            OmapId::from_be_bytes(k[2..].try_into().ok()?),
            u64::from_le_bytes(v.try_into().ok()?),
        )),
        (Some(&SUB_RCUT), RCUT_KEY_LEN) => {
            let obj = OmapId::from_be_bytes(k[2..2 + OmapId::LEN].try_into().ok()?);
            let cut = u64::from_be_bytes(k[2 + OmapId::LEN..].try_into().ok()?);
            RangeCut::decode(cut, v).map(|r| ManifestRec::RangeCut(obj, r))
        }
        (Some(&SUB_OBJ), OBJ_KEY_LEN) if v.len() == 4 => Some(ManifestRec::Obj(
            u64::from_be_bytes(k[2..10].try_into().ok()?),
            OmapId::from_be_bytes(k[10..].try_into().ok()?),
            u32::from_le_bytes(v.try_into().ok()?),
        )),
        _ => None,
    }
}

/// The mount's checks of a whole manifest, for fsck: every record decodes ([`manifest_rec`]) and every object record
/// belongs to a run of the manifest.
pub fn check_manifest<'a>(
    recs: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
) -> Result<(), String> {
    let (mut runs, mut objs) = (std::collections::BTreeSet::new(), Vec::new());
    for (k, v) in recs {
        match manifest_rec(k, v) {
            Some(ManifestRec::Run(d)) => {
                runs.insert(d.run);
            }
            Some(ManifestRec::Obj(run, ..)) => objs.push(run),
            Some(_) => {}
            None => return Err(format!("malformed omap pile manifest record {k:02x?}")),
        }
    }
    match objs.into_iter().find(|r| !runs.contains(r)) {
        Some(r) => Err(format!("omap pile object record of an unknown run {r}")),
        None => Ok(()),
    }
}

/// Mount: the pile manifest of the replayed tree and the runs' metas (each checked against its record's crc).
pub fn mount<D: crate::dev::BlockDev, C: crate::dev::Clock>(
    io: &mut crate::sio::Sio<D, C>,
    state: &mut crate::state::State,
    budget: u64,
) -> Result<Pile, StoreError> {
    use crate::tree::{ScanCursor, ScanStatus};
    let (lo, hi) = ([T_PILE], [T_PILE + 1]);
    let mut cur = ScanCursor::new(&lo, &hi);
    let (mut descs, mut cuts, mut bad) = (Vec::new(), Vec::new(), false);
    let mut rcuts: Vec<(OmapId, RangeCut)> = Vec::new();
    let mut objs: BTreeMap<u64, Vec<(OmapId, u32)>> = BTreeMap::new();
    loop {
        let r = state.tree.scan(
            &mut cur,
            1 << 16,
            usize::MAX,
            &mut |k, v| match manifest_rec(k, v) {
                Some(ManifestRec::Run(d)) => descs.push(d),
                Some(ManifestRec::Cut(obj, cut)) => cuts.push((obj, cut)),
                Some(ManifestRec::RangeCut(obj, r)) => rcuts.push((obj, r)),
                // keys ascend: each run's objects come in ascending order
                Some(ManifestRec::Obj(run, obj, n)) => objs.entry(run).or_default().push((obj, n)),
                None => bad = true,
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
            "pile: malformed manifest record".into(),
        ));
    }
    // every object record belongs to a run of the manifest
    if objs.keys().any(|r| !descs.iter().any(|d| d.run == *r)) {
        return Err(StoreError::Corrupt(
            "pile: object record of an unknown run".into(),
        ));
    }
    let mut p = Pile::new(budget);
    p.cuts.extend(cuts);
    // range cutoffs a later filed cutoff passed are stale (their records wait for the object's last run)
    for (obj, r) in rcuts {
        if r.cut > p.cut(obj) {
            p.rcuts.entry(obj).or_default().push(r);
        }
    }
    for mut d in descs {
        d.objs = objs.remove(&d.run).unwrap_or_default();
        let meta =
            crate::olsm::run::load_meta(&mut SioRead(io), d.meta_blk, d.meta_nblk, d.meta_crc)?;
        p.add_run(PRun {
            desc: d,
            meta,
            lsn: 0,
        });
    }
    state.tree.shrink();
    Ok(p)
}

impl std::fmt::Debug for Pile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pile")
            .field("runs", &self.runs.len())
            .field("bytes", &self.bytes)
            .field("waiting", &self.waiting.len())
            .field("filing", &self.filing.as_ref().map(|f| f.obj))
            .field("stats", &self.stats)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// adr 0815 am. 14: read-ahead requests issue only after every demand request; a demand for a queued read-ahead
    /// moves it ahead; nothing is queued twice; the committed bytes count landed, in-flight and queued requests.
    #[test]
    fn read_ahead_queues_behind_demand_requests() {
        let mut c = ReadCache::default();
        assert!(c.want_ahead(10, 2));
        assert!(!c.want_ahead(10, 2), "queued once");
        assert!(c.want_ahead(20, 1));
        c.want(30, 1);
        c.want(20, 1); // a demand for a queued read-ahead
        assert!(!c.want_ahead(30, 1), "queued as demand");
        assert_eq!(c.committed_bytes(4096), (2 + 1 + 1) * 4096);
        c.inflight.insert(1, (40, 4));
        c.held = 100;
        assert_eq!(c.committed_bytes(4096), 100 + (2 + 1 + 1 + 4) * 4096);
        assert_eq!(c.next_request(), Some((30, 1)));
        assert_eq!(c.next_request(), Some((20, 1)));
        assert_eq!(c.next_request(), Some((10, 2)));
        assert_eq!(c.next_request(), None);
        assert!(!c.want_ahead(40, 4), "in flight");
        c.want_ahead(50, 1);
        c.clear();
        assert_eq!(c.next_request(), None, "clear drops read-ahead too");
    }

    const fn o(onode: u64) -> OmapId {
        OmapId::test(onode)
    }

    /// adr 0815 am. 16: the point-read cache evicts its oldest landed pages to make room, never the whole cache; a page
    /// forgotten and landed again is the newest (its stale order entry does not evict it).
    #[test]
    fn the_point_read_cache_evicts_its_oldest_pages() {
        let mut c = ReadCache::default();
        for (t, blk) in [(1u64, 10u64), (2, 20), (3, 30), (4, 40)] {
            c.want(blk, 1);
            c.inflight.insert(t, (blk, 1));
            c.wanted.retain(|&r| r != (blk, 1));
            c.make_room(100, 300);
            c.landed_read(t, Bytes::from(vec![0u8; 100]));
        }
        assert_eq!(c.held, 300);
        assert!(!c.landed.contains_key(&(10, 1)), "the oldest left");
        for blk in [20, 30, 40] {
            assert!(c.landed.contains_key(&(blk, 1)), "block {blk} kept");
        }
        c.forget(30, 1);
        c.make_room(150, 300);
        assert!(c.held + 150 <= 300);
        assert!(c.landed.contains_key(&(40, 1)), "the newest kept");
        // a page decoded and forgotten, then read again: its stale order entry does not evict the fresh copy
        let mut c = ReadCache::default();
        let land = |c: &mut ReadCache, t: u64, blk: u64| {
            c.inflight.insert(t, (blk, 1));
            c.make_room(100, 300);
            c.landed_read(t, Bytes::from(vec![0u8; 100]));
        };
        land(&mut c, 1, 10);
        c.forget(10, 1);
        land(&mut c, 2, 20);
        land(&mut c, 3, 30);
        land(&mut c, 4, 10); // again: the newest now
        land(&mut c, 5, 40); // one must leave: the oldest live landing, 20
        assert!(c.landed.contains_key(&(10, 1)), "the fresh copy kept");
        assert!(!c.landed.contains_key(&(20, 1)), "the oldest landing left");
        assert_eq!(c.held, 300);
    }

    /// The point-read cache counts the requests asked again after they left unread (evicted, or dropped whole with the
    /// reads in flight), not a request read and forgotten on purpose.
    #[test]
    fn the_point_read_cache_counts_refetches() {
        let mut c = ReadCache::default();
        let land = |c: &mut ReadCache, t: u64, blk: u64| {
            c.want(blk, 1);
            c.wanted.retain(|&r| r != (blk, 1));
            c.inflight.insert(t, (blk, 1));
            c.make_room(100, 200);
            c.landed_read(t, Bytes::from(vec![0u8; 100]));
        };
        land(&mut c, 1, 10);
        land(&mut c, 2, 20);
        land(&mut c, 3, 30); // 10 is evicted
        assert_eq!((c.evicted, c.refetched), (1, 0));
        c.forget(20, 1); // decoded: not a refetch when asked again
        c.want(20, 1);
        c.want(10, 1);
        assert_eq!(c.refetched, 1, "only the evicted request");
        // a whole drop: the landed request and the one in flight are refetches when asked again; the stale landing counts
        c.wanted.clear();
        c.inflight.insert(4, (40, 1));
        c.clear();
        assert_eq!(c.clears, 1);
        assert!(c.landed_read(4, Bytes::from(vec![0u8; 100])).is_none());
        assert_eq!(c.stale_landed, 1);
        c.want(30, 1);
        c.want(40, 1);
        assert_eq!(c.refetched, 3);
    }

    /// A read in flight across a whole drop does not hold a later request back (review 2026-11-30): asked again after the
    /// drop, the request is queued anew, so the reader is woken by the fresh landing (the stale one is dropped and wakes
    /// no waiter of the request); before the drop a request in flight is not queued twice.
    #[test]
    fn a_request_in_flight_across_a_drop_is_asked_again() {
        let mut c = ReadCache::default();
        c.inflight.insert(7, (40, 1));
        c.want(40, 1);
        assert_eq!(c.next_request(), None, "in flight: not queued twice");
        c.clear();
        assert!(c.is_stale(7));
        c.want(40, 1);
        assert_eq!(
            c.next_request(),
            Some((40, 1)),
            "a fresh request after the drop"
        );
        c.inflight.insert(8, (40, 1));
        assert_eq!(
            c.landed_read(7, Bytes::from(vec![1u8; 8])),
            None,
            "stale landing dropped"
        );
        assert!(!c.is_stale(7));
        assert_eq!(c.landed_read(8, Bytes::from(vec![2u8; 8])), Some((40, 1)));
        assert_eq!(c.landed[&(40, 1)].as_ref(), &[2u8; 8][..]);
    }

    /// adr 0815 am. 16: the chunk memo evicts the least recently used chunk; a use refreshes it.
    #[test]
    fn the_chunk_memo_keeps_recently_used_chunks() {
        let chunk = || std::sync::Arc::new(Chunk::empty_for_tests());
        let mut m = ChunkMemo::default();
        for i in 0..MEMO_CHUNKS {
            m.put(1, i, chunk());
        }
        // chunk 0 is the oldest put, but used now: chunk 1 leaves instead
        assert!(m.get(1, 0).is_some());
        assert!(m.contains(1, 1));
        m.put(2, 0, chunk());
        assert_eq!(m.len(), MEMO_CHUNKS);
        assert!(m.contains(1, 0), "recently used kept");
        assert!(!m.contains(1, 1), "least recently used left");
        // many uses keep the stamp queue bounded
        for _ in 0..10 * MEMO_CHUNKS {
            m.get(1, 0);
        }
        assert!(m.order.len() <= 4 * MEMO_CHUNKS + 1);
        m.forget_run(1);
        assert_eq!(m.len(), 1);
    }

    /// A landed request is unchecked until a reader verified it; a fresh copy of it (landed again), a forget and a drop
    /// of the landed pages forget the mark; a request that did not land takes none.
    #[test]
    fn the_read_cache_remembers_verified_pages() {
        let mut c = ReadCache::default();
        assert!(matches!(c.read_checked(7, 1), Err(StoreError::Miss)));
        c.checked(7, 1); // not landed: no mark
        let land = |c: &mut ReadCache| {
            let r = c.wanted.pop().expect("wanted");
            c.next_token += 1;
            c.inflight.insert(c.next_token, r);
            c.landed_read(c.next_token, Bytes::from_static(&[1u8; 4096]));
        };
        land(&mut c);
        assert!(!c.read_checked(7, 1).unwrap().1, "unchecked when landed");
        assert!(!c.with_checked(7, 1, |_, ok| ok).unwrap());
        c.checked(7, 1);
        assert!(c.read_checked(7, 1).unwrap().1);
        assert!(c.with_checked(7, 1, |b, ok| ok && b.len() == 4096).unwrap());
        // landed again (a re-read): checked again by its first reader
        c.want(7, 2);
        c.wanted.retain(|&r| r == (7, 2));
        c.wanted.push((7, 1));
        land(&mut c);
        assert!(
            !c.read_checked(7, 1).unwrap().1,
            "a fresh copy is unchecked"
        );
        c.checked(7, 1);
        c.forget(7, 1);
        assert!(!c.checked.contains(&(7, 1)));
        land(&mut c); // (7, 2)
        c.checked(7, 2);
        c.drop_landed();
        assert!(c.checked.is_empty() && c.landed.is_empty() && c.held == 0);
    }
    use crate::state::Op;

    fn filing(obj: OmapId, cut: u64, last: bool, ready: Vec<Vec<Op>>) -> Filing {
        Filing {
            obj,
            cut,
            srcs: Vec::new(),
            out: crate::runs::RunBuilder::default(),
            ready: ready.into(),
            last,
            ents: 0,
            pressed: false,
            out_bytes: 0,
        }
    }

    fn slice(obj: OmapId, n: u64) -> Op {
        let mut b = crate::runs::RunBuilder::default();
        for i in 0..n {
            b.push(
                &omap_prefix(obj),
                format!("k{i:04}").as_bytes(),
                &[],
                &[0, i as u8],
            );
        }
        Op::PileFile(b.finish(obj).unwrap())
    }

    /// A whole-omap removal (a cutoff past the filing's) drops the filing even when its last record is built and waits
    /// (review finding 2): submitting it later would write older values over the removal.
    #[test]
    fn a_cutoff_aborts_a_filing_with_its_last_record_pending() {
        let mut p = Pile::new(0);
        let last = vec![
            slice(o(5), 3),
            Op::Put(cut_key(o(5)), 7u64.to_le_bytes().to_vec()),
        ];
        p.filing = Some(filing(o(5), 7, true, vec![last]));
        p.set_cut(o(5), 9);
        assert!(p.filing.is_none());
        assert_eq!(p.stats.aborted, 1);
        // a cutoff of another object leaves it
        p.filing = Some(filing(o(5), 7, false, Vec::new()));
        p.set_cut(o(6), 9);
        assert!(p.filing.is_some());
    }

    /// A record too large for one txn splits into two slices in key order; the cutoff stays with the second.
    #[test]
    fn split_front_halves_a_slice_and_keeps_the_cutoff_last() {
        let cutp = Op::Put(cut_key(o(5)), 7u64.to_le_bytes().to_vec());
        let mut f = filing(o(5), 7, true, vec![vec![slice(o(5), 9), cutp.clone()]]);
        assert!(f.split_front());
        assert_eq!(f.ready.len(), 2);
        let (a, b) = (&f.ready[0], &f.ready[1]);
        let (Op::PileFile(x), Op::PileFile(y)) = (&a[0], &b[0]) else {
            panic!("slices");
        };
        assert_eq!((x.len(), y.len(), a.len(), b.len()), (4, 5, 1, 2));
        assert!(x.key(x.len() - 1) < y.key(0));
        assert_eq!(b[1], cutp);
        let mut one = filing(o(5), 7, false, vec![vec![slice(o(5), 1)]]);
        assert!(!one.split_front());
    }

    /// adr 0815 am. 26: a reference too large for its txn splits into two references to the same sources and range
    /// cutoffs, each with its half's bounds, count and crc (each re-merges to its half); the cutoff stays last.
    #[test]
    fn split_front_halves_a_reference_with_its_sources() {
        let cutp = Op::Put(cut_key(o(5)), 7u64.to_le_bytes().to_vec());
        let Op::PileFile(blob) = slice(o(5), 9) else {
            unreachable!()
        };
        let rc = RangeCut {
            a: b"x".to_vec(),
            b: None,
            cut: 3,
        };
        let srcs = vec![(2, 3), (4, 7)];
        let fr = FileRef::new(blob, srcs.clone(), vec![rc.clone()]);
        let mut f = filing(
            o(5),
            7,
            true,
            vec![vec![Op::PileFileRef(Box::new(fr)), cutp.clone()]],
        );
        assert!(f.split_front());
        let (a, b) = (&f.ready[0], &f.ready[1]);
        let (Op::PileFileRef(x), Op::PileFileRef(y)) = (&a[0], &b[0]) else {
            panic!("references");
        };
        assert_eq!((x.n, y.n, a.len(), b.len()), (4, 5, 1, 2));
        assert_eq!(
            (x.first.as_slice(), x.last.as_slice()),
            (&b"k0000"[..], &b"k0003"[..])
        );
        assert_eq!(
            (y.first.as_slice(), y.last.as_slice()),
            (&b"k0004"[..], &b"k0008"[..])
        );
        for h in [x, y] {
            assert_eq!((&h.srcs, &h.rcuts), (&srcs, &vec![rc.clone()]));
            let blob = h.blob.as_ref().unwrap();
            assert_eq!(h.crc, crate::codec::crc(blob.raw()));
            // its half re-merges from the newer source
            let m: SliceEnts = (0..blob.len())
                .map(|i| {
                    let (k, v) = blob.entry(i);
                    (k[OMAP_PREFIX_LEN..].to_vec(), (1, Some(v.to_vec())))
                })
                .collect();
            assert_eq!(merged_slice(h, &m).unwrap().raw(), blob.raw());
            // each half is a record the WAL replay takes back (after its newest source)
            assert!(h.replayable(8), "{h:?}");
        }
        // the halves cover the slice without overlap, in order
        assert!(x.last < y.first);
        assert_eq!(x.n + y.n, 9);
        assert_eq!(b[1], cutp);
    }

    /// adr 0815 am. 26: a slice whose reference the WAL replay could not take back (two sources with one spill cutoff)
    /// is never built as a reference: debug builds stop at it, release logs its entries and counts the fallback.
    #[test]
    #[should_panic(expected = "unreplayable pile filing reference")]
    fn an_unreplayable_reference_is_not_built() {
        let Op::PileFile(blob) = slice(o(5), 3) else {
            unreachable!()
        };
        let src = |run| Src {
            run,
            upto: 7,
            chunks: vec![],
            ci: 0,
            chunk: None,
            pos: 0,
            done: true,
        };
        let _ = file_op(true, &[src(2), src(4)], &[], blob, &mut Stats::default());
    }

    /// adr 0815 am. 26: a replayed filing reference re-merges to exactly the logged slice (newest source per key, range
    /// cutoffs applied) or fails as corruption: another value, a killed entry kept or a cutoff missing is caught by the
    /// entry count or the crc.
    #[test]
    fn a_filing_reference_checks_its_re_merge() {
        let obj = OmapId::from_parts(1, 0, 7);
        let pfx = omap_prefix(obj);
        let mut want = crate::runs::RunBuilder::default();
        want.push(&pfx, b"k0", &[], &[0, 1]);
        want.push(&pfx, b"k1", &[], &[0, 2]);
        want.push(&pfx, b"k3", &[], &[]);
        // k2 only in the older run (cutoff 5), under the range cutoff [k2, k3) at 5: dead
        let rc = RangeCut {
            a: b"k2".to_vec(),
            b: Some(b"k3".to_vec()),
            cut: 5,
        };
        let fr = FileRef::new(want.finish(obj).unwrap(), vec![(1, 5), (2, 9)], vec![rc]);
        type Ent<'a> = (&'a [u8], usize, Option<&'a [u8]>);
        let m = |e: &[Ent<'_>]| -> SliceEnts {
            e.iter()
                .map(|&(k, j, v)| (k.to_vec(), (j, v.map(<[u8]>::to_vec))))
                .collect()
        };
        let good = m(&[
            (b"k0", 1, Some(&[0, 1])),
            (b"k1", 0, Some(&[0, 2])),
            (b"k2", 0, Some(&[0, 3])),
            (b"k3", 1, None),
        ]);
        let blob = merged_slice(&fr, &good).expect("the logged slice");
        assert_eq!(blob.raw(), fr.blob.as_ref().unwrap().raw());
        for bad in [
            // another value
            m(&[
                (b"k0", 1, Some(&[0, 9])),
                (b"k1", 0, Some(&[0, 2])),
                (b"k3", 1, None),
            ]),
            // k2 from the newer run: not under the cutoff, kept
            m(&[
                (b"k0", 1, Some(&[0, 1])),
                (b"k1", 0, Some(&[0, 2])),
                (b"k2", 1, Some(&[0, 3])),
                (b"k3", 1, None),
            ]),
            // a removal lost
            m(&[(b"k0", 1, Some(&[0, 1])), (b"k1", 0, Some(&[0, 2]))]),
        ] {
            assert!(matches!(
                merged_slice(&fr, &bad),
                Err(StoreError::Corrupt(_))
            ));
        }
        // without its range cutoff the record would keep k2
        let no_cut = FileRef {
            rcuts: Vec::new(),
            ..fr.clone()
        };
        assert!(matches!(
            merged_slice(&no_cut, &good),
            Err(StoreError::Corrupt(_))
        ));
    }

    #[test]
    fn manifest_records_round_trip() {
        let d = Desc {
            run: 4,
            upto: 77,
            meta_blk: 900,
            meta_nblk: 3,
            meta_crc: 5,
            entries: 12,
            bytes: 4096,
            objs: vec![(o(1), 5), (o(9), 7)],
        };
        let mut back = Desc::decode(&d.encode()).unwrap();
        assert!(back.objs.is_empty());
        back.objs = d.objs.clone();
        assert_eq!(back, d);
        let puts = d.puts();
        assert_eq!(puts.len(), 3);
        assert!(
            matches!(&puts[1], Op::Put(k, v) if *k == obj_key(4, o(1)) && *v == 5u32.to_le_bytes())
        );
        let (a, b) = obj_range(4);
        assert!(
            a.as_slice() < obj_key(4, o(0)).as_slice()
                && obj_key(4, OmapId::from_parts(u64::MAX, u32::MAX, u64::MAX)).as_slice()
                    < b.as_slice()
        );
        assert!(Desc::decode(&[1, 2, 3]).is_none());
    }
}

/// Runs a shard keeps before a merge of the same size tier is due.
pub const MERGE_FAN: usize = 4;
/// Size tier base: tier `t` holds runs of `[BASE * 4^t, BASE * 4^(t+1))` data bytes.
const TIER_BASE: u64 = 16 << 20;
/// Above this many runs the four newest consecutive runs not under a filing merge whatever their tiers.
pub const MERGE_FORCE_RUNS: usize = 24;

fn tier(bytes: u64) -> u32 {
    let mut t = 0;
    let mut b = TIER_BASE * 4;
    while bytes >= b && t < 16 {
        t += 1;
        b = b.saturating_mul(4);
    }
    t
}

/// One input of a merge: all chunks of one pile run, in order.
#[derive(Debug)]
pub struct MSrc {
    pub run: u64,
    pub upto: u64,
    pub ci: usize,
    pub nch: usize,
    pub chunk: Option<Chunk>,
    pub pos: usize,
    pub done: bool,
}

/// A tiered merge of consecutive pile runs (adr 0815): k-way, newest input per (object, key), removals kept (the tree
/// below may hold the key), sections of objects filed past their input dropped. Output chunks are written as they are
/// sealed; the manifest record (new run, inputs deleted and freed, the written extents) is submitted once every write
/// landed. Pure state: the shard leases blocks, issues reads and writes, and submits.
#[derive(Debug)]
pub struct PMerge {
    pub id: u64,
    pub inputs: Vec<u64>,
    pub upto: u64,
    pub srcs: Vec<MSrc>,
    pub builder: crate::olsm::run::RunBuilder,
    pub sink: LeaseSink,
    /// Sealed blocks to write: `(block, bytes, block crcs)`.
    pub writes: VecDeque<(u64, Bytes, Vec<u32>)>,
    /// Writes in flight, and the extents written (for the record's `Txn::olsm`).
    pub inflight: usize,
    pub written: Vec<crate::state::Extent>,
    pub objs: Vec<(OmapId, u32)>,
    pub ents: u64,
    pub dropped: u64,
    pub meta: Option<RunMeta>,
    pub cache: ReadCache,
    /// The runs older than the inputs at the pick (adr 0815 am. 22): a removal hides nothing once none of them may hold
    /// its key (fence, then chunk bloom) above the object's cutoff and the tree lacks it.
    pub older: Vec<u64>,
    /// The last object asked (the merge walks object by object).
    pub older_of: Option<OlderOf>,
    /// Per older run, the bloom pages read for its chunks `(chunk, pages)`, ascending by chunk: read ahead from the chunk
    /// a removal misses, cancelled once the walk passed their chunk (chunks ascend with (object, key), so across objects
    /// too).
    pub bloom: HashMap<u64, BloomPages>,
}

/// Bloom pages a merge read for one older run: `(chunk, pages)`, ascending by chunk (adr 0815 am. 22).
pub type BloomPages = VecDeque<(usize, (u64, u32))>;

/// The runs older than a merge's inputs holding one object above its cutoff (adr 0815 am. 22).
#[derive(Debug)]
pub struct OlderOf {
    pub id: OmapId,
    pub holders: Vec<u64>,
}

/// Chunks of an object whose bloom pages a merge reads per older run from the one a removal misses (one round trip).
pub const MERGE_BLOOM_AHEAD: usize = 8;

/// Is a key of an object in the tree (adr 0815 am. 21)? `Err(Miss)`: a leaf is being read (the removal is kept).
pub type TreeHas<'a> = &'a mut dyn FnMut(OmapId, &[u8]) -> Result<bool, StoreError>;

/// What a merge step needs next.
#[derive(Debug)]
pub enum MStep {
    /// Pile reads queued or in flight.
    Reads,
    /// The sink needs at least this many contiguous blocks.
    Lease(u32),
    /// The output is complete: its writes are queued or in flight, or (none left) the record is due.
    Done,
}

impl Pile {
    /// Start a merge when none runs and more than `min_runs` runs are held (adr 0815 am. 5): four consecutive runs (by
    /// spill cutoff) of one size tier, the newest such window, or (above `max(`[`MERGE_FORCE_RUNS`]`, 2 * min_runs)`
    /// runs) the four newest consecutive runs; never a run a filing reads.
    pub fn merge_pick(&mut self, durable_lsn: u64, min_runs: usize) -> bool {
        if self.merge.is_some() || self.runs.len() < MERGE_FAN || self.runs.len() <= min_runs {
            return false;
        }
        let force = MERGE_FORCE_RUNS.max(2 * min_runs);
        // a run whose spill is not durable yet may not have its blocks on the device: never an input before
        let busy = |r: &PRun| {
            r.lsn > durable_lsn
                || self
                    .filing
                    .as_ref()
                    .is_some_and(|f| f.srcs.iter().any(|s| s.run == r.desc.run))
        };
        let mut order: Vec<&PRun> = self.runs.values().collect();
        order.sort_by_key(|r| r.desc.upto);
        let mut pick = None;
        for w in (0..=order.len() - MERGE_FAN).rev() {
            let win = &order[w..w + MERGE_FAN];
            if win.iter().any(|r| busy(r)) {
                continue;
            }
            let t = tier(win[0].desc.bytes);
            if win.iter().all(|r| tier(r.desc.bytes) == t) {
                pick = Some(w);
                break;
            }
        }
        if pick.is_none() && order.len() > force {
            pick = (0..=order.len() - MERGE_FAN)
                .rev()
                .find(|&w| !order[w..w + MERGE_FAN].iter().any(|r| busy(r)));
        }
        let Some(w) = pick else {
            return false;
        };
        let win = &order[w..w + MERGE_FAN];
        let srcs: Vec<MSrc> = win
            .iter()
            .map(|r| MSrc {
                run: r.desc.run,
                upto: r.desc.upto,
                ci: 0,
                nch: r.meta.fences.len(),
                chunk: None,
                pos: 0,
                done: r.meta.fences.is_empty(),
            })
            .collect();
        let inputs = srcs.iter().map(|s| s.run).collect();
        // am. 22: the runs older than the inputs (consecutive by spill cutoff, so those before the window; a run a filing
        // reads is among them while that filing runs), probed per removal
        let older: Vec<u64> = order[..w].iter().map(|r| r.desc.run).collect();
        let upto = win.iter().map(|r| r.desc.upto).max().unwrap_or(0);
        let id = self.next_id;
        self.next_id += 1;
        self.stats.merges_started += 1;
        self.merge = Some(PMerge {
            id,
            inputs,
            upto,
            srcs,
            builder: crate::olsm::run::RunBuilder::new(),
            sink: LeaseSink::default(),
            writes: VecDeque::new(),
            inflight: 0,
            written: Vec::new(),
            objs: Vec::new(),
            ents: 0,
            dropped: 0,
            meta: None,
            cache: ReadCache {
                next_token: self.merge_token,
                ..Default::default()
            },
            older,
            older_of: None,
            bloom: HashMap::new(),
        });
        true
    }

    /// Advance the merge by up to `budget` entries.
    /// With `tree_has` (adr 0815 am. 21/22) a removal is dropped when no run of [`PMerge::older`] may hold its key above
    /// the object's cutoff (fence, chunk bloom) and the tree lacks it. Bloom pages not landed yet are queued and the step
    /// returns `Reads` before anything advanced; a tree leaf miss or any error keeps the removal.
    pub fn merge_step(
        &mut self,
        budget: usize,
        mut tree_has: Option<TreeHas<'_>>,
    ) -> Result<MStep, StoreError> {
        let Some(m) = self.merge.as_mut() else {
            return Ok(MStep::Done);
        };
        if m.meta.is_some() {
            return Ok(MStep::Done);
        }
        let mut left = budget;
        'outer: loop {
            let mut need = false;
            for s in m.srcs.iter_mut().filter(|s| !s.done && s.chunk.is_none()) {
                let r = &self.runs[&s.run];
                for j in s.ci..(s.ci + 3).min(s.nch) {
                    let fe = &r.meta.fences[j];
                    m.cache.want(fe.blk, fe.nblk);
                    let (cb, cn) = r.meta.crcs_ext(j);
                    m.cache.want(cb, cn);
                }
                match crate::olsm::run::load_chunk(&mut m.cache, &r.meta, s.ci) {
                    Ok(c) => {
                        let fe = &r.meta.fences[s.ci];
                        m.cache.forget(fe.blk, fe.nblk);
                        s.pos = 0;
                        s.chunk = Some(c);
                    }
                    Err(StoreError::Miss) => need = true,
                    Err(e) => return Err(e),
                }
            }
            if need {
                return Ok(MStep::Reads);
            }
            const { assert!(MERGE_FAN <= 32) };
            loop {
                if left == 0 {
                    return Ok(MStep::Reads);
                }
                // [`MERGE_FAN`] inputs: one pass over the heads, the smallest (object, key) borrowed (no key copies) and
                // the inputs holding it as a bit set
                let mut min: Option<(OmapId, &[u8])> = None;
                let mut holders = 0u32;
                for (j, s) in m.srcs.iter().enumerate().filter(|(_, s)| !s.done) {
                    let c = s.chunk.as_ref().unwrap();
                    let h = (c.id(s.pos), c.key(s.pos));
                    match min.map(|b| h.cmp(&b)) {
                        Some(std::cmp::Ordering::Greater) => {}
                        Some(std::cmp::Ordering::Equal) => holders |= 1 << j,
                        _ => {
                            min = Some(h);
                            holders = 1 << j;
                        }
                    }
                }
                let Some((id, key)) = min else {
                    // every input is done: the meta extent
                    match m.builder.finish(&mut m.sink, m.id, 0, m.upto) {
                        Ok((meta, _)) => {
                            m.meta = Some(meta);
                            drain_sink(m);
                            return Ok(MStep::Done);
                        }
                        Err(StoreError::Busy) => return Ok(MStep::Lease(m.sink.need)),
                        Err(e) => return Err(e),
                    }
                };
                // inputs are oldest first: the newest holder decides; a section filed past its newest holder is dead
                let w = 31 - holders.leading_zeros() as usize;
                // ... and a range cutoff of its run kills it (am. 12; the output's cutoff is newer, so it must not
                // carry the entry)
                let live = m.srcs[w].upto > self.cuts.get(&id).copied().unwrap_or(0)
                    && !self
                        .rcuts
                        .get(&id)
                        .is_some_and(|v| v.iter().any(|r| r.kills(key, m.srcs[w].upto)));
                // am. 21/22: a removal hides nothing once no older run may hold its key above the object's cutoff
                // (fence, then chunk bloom: no false "no") and the tree lacks it. A bloom page not landed is queued with
                // those of the object's next chunks in that run (`MERGE_BLOOM_AHEAD`) and the step ends before anything
                // advanced until they landed; pages of chunks the walk passed are cancelled. A maybe, any error or a tree
                // leaf miss (its read is queued) keeps the removal: the merge never waits for the tree.
                let mut gone = false;
                if live
                    && let Some(th) = tree_has.as_mut()
                    && m.srcs[w]
                        .chunk
                        .as_ref()
                        .unwrap()
                        .val_slice(m.srcs[w].pos)
                        .is_none()
                {
                    if m.older_of.as_ref().is_none_or(|o| o.id != id) {
                        let cut = self.cuts.get(&id).copied().unwrap_or(0);
                        let holders: Vec<u64> = m
                            .older
                            .iter()
                            .copied()
                            .filter(|r| {
                                self.runs.get(r).is_some_and(|r| {
                                    r.desc.upto > cut
                                        && r.desc.objs.binary_search_by_key(&id, |x| x.0).is_ok()
                                })
                            })
                            .collect();
                        m.older_of = Some(OlderOf { id, holders });
                    }
                    let o = m.older_of.as_ref().expect("set above");
                    let h = crate::olsm::bloom::hash(id, key);
                    let (mut maybe, mut wait, mut queued) = (false, false, false);
                    let mut probes = 0usize;
                    for run in &o.holders {
                        // a run freed meanwhile held no live entry
                        let Some(r) = self.runs.get(run) else {
                            continue;
                        };
                        let Some(i) = r.meta.find_chunk(id, key) else {
                            continue;
                        };
                        probes += 1;
                        let e = r.meta.bloom_ext(i);
                        let q = m.bloom.entry(*run).or_default();
                        // the pages of chunks the walk passed (this or an earlier object), unless this chunk shares them
                        while let Some(&(j, pe)) = q.front()
                            && j < i
                        {
                            q.pop_front();
                            if pe != e && !q.iter().any(|(_, x)| *x == pe) {
                                m.cache.cancel(pe.0, pe.1);
                            }
                        }
                        if m.cache.landed.contains_key(&e) {
                            // tracked, so it is cancelled once passed (it may have landed for another chunk)
                            if q.front().is_none_or(|&(j, _)| j != i) {
                                q.push_front((i, e));
                            }
                            if !matches!(r.meta.bloom_maybe(&mut m.cache, i, h), Ok(false)) {
                                maybe = true;
                                break;
                            }
                            continue;
                        }
                        // not landed: this chunk's page and the object's next chunks' pages in this run, each asked
                        // again if listed but not landed (nothing listed is ever left unasked)
                        wait = true;
                        for (j, f) in r
                            .meta
                            .fences
                            .iter()
                            .enumerate()
                            .skip(i)
                            .take(MERGE_BLOOM_AHEAD)
                        {
                            if f.first_id > id {
                                break;
                            }
                            let pe = r.meta.bloom_ext(j);
                            let at = q.partition_point(|&(k, _)| k < j);
                            if q.get(at).is_none_or(|&(k, _)| k != j) {
                                q.insert(at, (j, pe));
                            }
                            if !m.cache.landed.contains_key(&pe) {
                                queued |= m.cache.want_new(pe.0, pe.1);
                            }
                        }
                    }
                    // probes and the tree read count against the step's budget (shard-thread time)
                    left = left.saturating_sub(probes + 1).max(1);
                    if !maybe && wait {
                        // nothing advanced: the same entry once the pages landed
                        if queued {
                            self.stats.merge_bloom_waits += 1;
                        }
                        return Ok(MStep::Reads);
                    }
                    if !maybe && matches!(th(id, key), Ok(false)) {
                        gone = true;
                        self.stats.merge_removals_dropped += 1;
                    }
                }
                if gone {
                    // neither a filed section nor a dead entry: counted apart (`merge_removals_dropped`)
                } else if live {
                    let c = m.srcs[w].chunk.as_ref().unwrap();
                    let v = c.val_slice(m.srcs[w].pos);
                    if m.builder.push(&mut m.sink, id, key, v).is_err() {
                        // the sink is short: lease, then the same key again (nothing advanced)
                        return Ok(MStep::Lease(m.sink.need.max(crate::olsm::CHUNK_MAX)));
                    }
                    match m.objs.last_mut() {
                        Some((o, n)) if *o == id => *n += 1,
                        _ => m.objs.push((id, 1)),
                    }
                    m.ents += 1;
                    if v.is_none() {
                        self.stats.merge_removals += 1;
                    }
                } else {
                    m.dropped += 1;
                }
                drain_sink(m);
                left -= 1;
                let mut blocked = false;
                while holders != 0 {
                    let j = holders.trailing_zeros() as usize;
                    holders &= holders - 1;
                    let s = &mut m.srcs[j];
                    s.pos += 1;
                    // still in its chunk, the next head joins the next pass
                    if s.pos >= s.chunk.as_ref().unwrap().len() {
                        s.chunk = None;
                        if s.ci + 1 >= s.nch {
                            s.done = true;
                        } else {
                            s.ci += 1;
                            blocked = true;
                        }
                    }
                }
                if blocked {
                    continue 'outer;
                }
            }
        }
    }

    /// The merge record was submitted (lsn `lsn`): the output replaces the inputs.
    pub fn merge_committed(&mut self, lsn: u64) {
        let Some(m) = self.merge.take() else {
            return;
        };
        self.merge_token = m.cache.next_token;
        for r in &m.inputs {
            self.drop_run(*r);
            self.stats.freed_runs -= 1; // a merged input is not a freed (filed) run
        }
        self.stats.merges += 1;
        self.stats.merged_ents += m.ents;
        self.stats.merge_dropped += m.dropped;
        let bytes = m
            .written
            .iter()
            .map(|e| u64::from(e.nblk) * crate::BLK as u64)
            .sum();
        let meta = m.meta.expect("finished merge");
        // the waiting counts follow the new run (sections past the cutoffs only)
        for &(id, _) in &m.objs {
            self.waiting.remove(&id);
        }
        let desc = Desc {
            run: m.id,
            upto: m.upto,
            meta_blk: meta.meta_blk,
            meta_nblk: meta.meta_nblk,
            meta_crc: meta.meta_crc,
            entries: m.ents,
            bytes,
            objs: m.objs,
        };
        self.add_run(PRun { desc, meta, lsn });
        self.recount();
        // objects the merge dropped entirely left the pile without a cutoff (am. 21)
        let waiting = &self.waiting;
        self.scan_walk.retain(|id, _| waiting.contains_key(id));
        self.gcache.clear();
    }

    /// Recompute the waiting counts from the runs and cutoffs.
    pub fn recount(&mut self) {
        let mut w: BTreeMap<OmapId, u64> = BTreeMap::new();
        for r in self.runs.values() {
            for &(id, n) in &r.desc.objs {
                if r.desc.upto > self.cut(id) {
                    *w.entry(id).or_insert(0) += u64::from(n);
                }
            }
        }
        self.waiting = w;
    }
}

/// Move the sink's sealed blocks to the merge's write queue.
fn drain_sink(m: &mut PMerge) {
    for (blk, data, crcs) in std::mem::take(&mut m.sink.out) {
        m.writes.push_back((blk, Bytes::from(data), crcs));
    }
}

impl PMerge {
    /// The manifest descriptor of the finished output.
    pub fn desc(&self) -> Option<Desc> {
        let meta = self.meta.as_ref()?;
        Some(Desc {
            run: self.id,
            upto: self.upto,
            meta_blk: meta.meta_blk,
            meta_nblk: meta.meta_nblk,
            meta_crc: meta.meta_crc,
            entries: self.ents,
            bytes: self
                .written
                .iter()
                .map(|e| u64::from(e.nblk) * crate::BLK as u64)
                .sum(),
            objs: self.objs.clone(),
        })
    }
    /// Blocks the sink can still hand out.
    pub fn room(&self) -> u64 {
        self.sink.pieces.iter().map(|p| u64::from(p.1)).sum()
    }
}

/// Decoded pile chunks of overlay scans (adr 0815), by (run, chunk): a chunk is read and decoded once while scans pass
/// through it, not once per window. Least recently used first out at [`MEMO_CHUNKS`] (am. 16: oldest first out let
/// concurrent listings of deep objects evict each other's chunks between their retries); a run's chunks leave with the
/// run. Uses are stamped: `order` holds `(key, stamp)` per use, a stale stamp is skipped (and the queue compacted).
#[derive(Debug, Default)]
pub struct ChunkMemo {
    map: HashMap<(u64, usize), (std::sync::Arc<Chunk>, u64)>,
    order: VecDeque<((u64, usize), u64)>,
    stamp: u64,
}

/// Decoded chunks an overlay scan keeps (32 MiB at 64 KiB chunks).
pub const MEMO_CHUNKS: usize = 512;

impl ChunkMemo {
    /// The chunk, now the most recently used.
    pub fn get(&mut self, run: u64, i: usize) -> Option<std::sync::Arc<Chunk>> {
        let e = self.map.get_mut(&(run, i))?;
        self.stamp += 1;
        e.1 = self.stamp;
        let c = e.0.clone();
        self.order.push_back(((run, i), self.stamp));
        self.compact();
        Some(c)
    }
    /// Held (no use recorded: a read-ahead check).
    pub fn contains(&self, run: u64, i: usize) -> bool {
        self.map.contains_key(&(run, i))
    }
    pub fn put(&mut self, run: u64, i: usize, c: std::sync::Arc<Chunk>) {
        while self.map.len() >= MEMO_CHUNKS {
            let Some((k, s)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&k).is_some_and(|e| e.1 == s) {
                self.map.remove(&k);
            }
        }
        self.stamp += 1;
        self.map.insert((run, i), (c, self.stamp));
        self.order.push_back(((run, i), self.stamp));
        self.compact();
    }
    pub fn forget_run(&mut self, run: u64) {
        self.map.retain(|k, _| k.0 != run);
        self.order.retain(|(k, _)| k.0 != run);
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    /// Drop the stale stamps once they outnumber the chunks four to one.
    fn compact(&mut self) {
        if self.order.len() > 4 * MEMO_CHUNKS.max(self.map.len()) {
            let map = &self.map;
            self.order
                .retain(|(k, s)| map.get(k).is_some_and(|e| e.1 == *s));
        }
    }
}
