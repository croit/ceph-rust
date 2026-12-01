// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! L2 key space (design 2.3). One ordered KV per shard; first byte = tag. `id` = u64 BE.
//!
//! | Tag | Key | Value |
//! |---|---|---|
//! | `C` | coll key | coll id, bits, object/byte counters |
//! | `N` | coll id, ghobject sort key | onode id |
//! | `L` | coll id, long-name key (names whose `N` key exceeds the tree key limit, adr 0021 am. 30) | onode id |
//! | `n` | id, 0x00 | onode |
//! | `a` | id, 0x01, name | xattr value (inline or fragment marker) |
//! | `h` | id, 0x02 | omap header |
//! | `e` | id, 0x03, lblk u32 BE | extent run |
//! | `o` | pool u64 BE, reversed hash u32 BE, id, 0x04, key | omap value (inline or fragment marker) |
//! | `p` | id, 0x05, ty, key, frag u32 BE | fragments of values that do not fit a tree entry |
//! | `d` | id | inline data of a small object (onode flag `F_INLINE`, adr 0021 am. 14) |
//! | `r` | first data block u64 BE | refcount of shared blocks: run length, owners >= 2 (adr 0021 am. 32) |
//! | `Z` | class u8 | value-compression template of the class (adr 0021 am. 58) |
//! | `c` | id | omap counter delta resolved from omap runs: keys i64 LE, bytes i64 LE (adr 0476) |
//! | `m/wal-tail-loss/` | cut fence, origin, scope, PG and report rows | ADR 0828 shard metadata |
//! | `f` | chunk | engine (data bitmap), never touched here |

use denc::types::{CollT, Ghobject, Hobject, PgT, ShardId, SpgT};

pub const T_COLL: u8 = b'C';
pub const T_NAME: u8 = b'N';
pub const T_ONODE: u8 = b'n';
pub const T_ATTR: u8 = b'a';
pub const T_HDR: u8 = b'h';
pub const T_EXT: u8 = b'e';
pub const T_OMAP: u8 = b'o';
pub const T_FRAG: u8 = b'p';
pub const T_INL: u8 = b'd';
/// Name index of names whose `N` key exceeds the tree key limit (adr 0021 am. 30).
pub const T_LNAME: u8 = b'L';
/// Refcount records of shared data blocks (adr 0021 am. 32).
pub const T_REF: u8 = b'r';
/// Value-compression templates (adr 0021 am. 58): `Z` + class -> template bytes. Immutable once written, never deleted.
pub const T_DICT: u8 = b'Z';

/// Omap counter deltas of earlier builds (adr 0476 before adr 0647-omap-blind-removals): `c` + id. No longer written or
/// read; the mount removes what an earlier build left (`Store::drop_counter_records`).
pub const T_OPEND: u8 = b'c';

/// `r` key of the refcount run starting at data block `pba`.
pub fn ref_key(pba: u64) -> [u8; 9] {
    let mut k = [0u8; 9];
    k[0] = T_REF;
    k[1..].copy_from_slice(&pba.to_be_bytes());
    k
}

pub const S_ONODE: u8 = 0;
pub const S_ATTR: u8 = 1;
pub const S_HDR: u8 = 2;
pub const S_EXT: u8 = 3;
pub const S_OMAP: u8 = 4;
pub const S_FRAG: u8 = 5;

/// Fragment owner type.
pub const FT_ATTR: u8 = 1;
pub const FT_OMAP: u8 = 2;

/// Native omap identity, in the same order as its big-endian encoding.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OmapId {
    pub(crate) pool: u64,
    /// Object hash with its bits reversed, so low PG membership bits sort first.
    pub(crate) hash: u32,
    pub(crate) onode: u64,
}

impl PartialOrd for OmapId {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OmapId {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.packed().cmp(&other.packed())
    }
}

impl OmapId {
    /// Unsigned integer order is exactly (pool, reversed hash, onode).
    #[inline]
    pub(crate) const fn packed(self) -> (u128, u32) {
        (
            ((self.pool as u128) << 64)
                | ((self.hash as u128) << 32)
                | ((self.onode >> 32) as u128),
            self.onode as u32,
        )
    }

    pub const LEN: usize = 20;
    pub const MIN: Self = Self::from_parts(0, 0, 0);

    pub const fn from_parts(pool: u64, object_hash: u32, onode: u64) -> Self {
        Self {
            pool,
            hash: object_hash.reverse_bits(),
            onode,
        }
    }

    /// PG temp collections use the owning pool, including when the object's pool has a temp marker.
    /// Meta uses the reserved u64::MAX pool prefix. Onode IDs are unique in the shard.
    pub(crate) fn new(coll: &CollT, object: &Ghobject, onode: u64) -> Self {
        let pool = match coll {
            CollT::Pg(pg) | CollT::PgTemp(pg) => pg.pgid.pool,
            CollT::Meta => u64::MAX,
        };
        Self::from_parts(pool, object.hobj.hash, onode)
    }

    pub fn to_be_bytes(self) -> [u8; Self::LEN] {
        let mut bytes = [0; Self::LEN];
        bytes[..8].copy_from_slice(&self.pool.to_be_bytes());
        bytes[8..12].copy_from_slice(&self.hash.to_be_bytes());
        bytes[12..].copy_from_slice(&self.onode.to_be_bytes());
        bytes
    }

    pub fn from_be_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self {
            pool: u64::from_be_bytes(bytes[..8].try_into().unwrap()),
            hash: u32::from_be_bytes(bytes[8..12].try_into().unwrap()),
            onode: u64::from_be_bytes(bytes[12..].try_into().unwrap()),
        }
    }

    pub(crate) fn successor(self) -> Option<Self> {
        if let Some(onode) = self.onode.checked_add(1) {
            Some(Self { onode, ..self })
        } else {
            Self::hash_bound(self.pool, u64::from(self.hash) + 1)
        }
    }

    /// Half-open identity range for every object in the pool.
    pub fn pool_bounds(pool: u64) -> (Self, Option<Self>) {
        (Self { pool, ..Self::MIN }, Self::hash_bound(pool, 1 << 32))
    }

    /// Prefix width of a PG under stable-mod placement, including non-power-of-two pools.
    pub fn pg_hash_bits(seed: u32, pg_num: u32) -> u32 {
        if pg_num <= 1 {
            return 0;
        }
        let bits = 32 - (pg_num - 1).leading_zeros();
        let half = 1u32 << (bits - 1);
        bits - u32::from(seed < half && (seed | half) >= pg_num)
    }

    /// Half-open identity range for a PG whose seed owns `bits` low bits of the object hash.
    /// The caller supplies the PG's current prefix width, which may vary across PGs of one pool.
    pub fn pg_bounds(pool: u64, seed: u32, bits: u32) -> (Self, Option<Self>) {
        assert!(bits <= 32 && u64::from(seed) < 1u64 << bits);
        let hash = seed.reverse_bits();
        let end = u64::from(hash) + (1u64 << (32 - bits));
        (
            Self {
                pool,
                hash,
                onode: 0,
            },
            Self::hash_bound(pool, end),
        )
    }

    /// A hash bound can carry into the next pool, or be unbounded at the end of the keyspace.
    fn hash_bound(pool: u64, hash: u64) -> Option<Self> {
        match u32::try_from(hash) {
            Ok(hash) => Some(Self {
                pool,
                hash,
                onode: 0,
            }),
            Err(_) => pool.checked_add(1).map(|pool| Self { pool, ..Self::MIN }),
        }
    }

    #[cfg(test)]
    pub(crate) const fn test(onode: u64) -> Self {
        Self::from_parts(0, 0, onode)
    }
}

fn flip64(v: i64) -> [u8; 8] {
    ((v as u64) ^ (1 << 63)).to_be_bytes()
}

fn unflip64(b: &[u8]) -> i64 {
    (u64::from_be_bytes(b.try_into().unwrap()) ^ (1 << 63)) as i64
}

/// Memcomparable string: 0x00 -> 0x00 0xFF, terminator 0x00 0x01.
fn esc(out: &mut Vec<u8>, s: &[u8]) {
    if !s.contains(&0) {
        out.extend_from_slice(s);
        out.extend_from_slice(&[0, 1]);
        return;
    }
    for &c in s {
        out.push(c);
        if c == 0 {
            out.push(0xFF);
        }
    }
    out.push(0);
    out.push(1);
}

/// Inverse of [`esc`]: the string at `pos` (moved past its terminator). Copies runs between zero bytes in one piece (a
/// name without a zero byte: one allocation of its exact size, one copy).
fn unesc(b: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    loop {
        let rest = b.get(*pos..)?;
        let z = rest.iter().position(|&c| c == 0)?;
        let run = &rest[..z];
        match *rest.get(z + 1)? {
            1 => {
                *pos += z + 2;
                return Some(match out {
                    None => run.to_vec(),
                    Some(mut o) => {
                        o.extend_from_slice(run);
                        o
                    }
                });
            }
            0xFF => {
                *pos += z + 2;
                let o = out.get_or_insert_with(Vec::new);
                o.extend_from_slice(run);
                o.push(0);
            }
            _ => return None,
        }
    }
}

/// The head of a decoded name: the vectors move in (no second copy); the locator key is stored empty when it equals
/// the oid (as [`Hobject::set_key`]).
fn hobj_of(
    oid: Vec<u8>,
    eff: Vec<u8>,
    nspace: Vec<u8>,
    snap: u64,
    hash: u32,
    pool: i64,
    max: bool,
) -> Hobject {
    let key = if eff == oid { Vec::new() } else { eff };
    Hobject {
        key,
        oid,
        snap: denc::types::SnapId(snap),
        hash,
        max,
        nspace,
        pool,
    }
}

/// Collection key (`C` + type + pool + seed + shard); not order-critical but stable and decodable.
pub fn coll_key(c: &CollT) -> Vec<u8> {
    let mut b = [0u8; COLL_KEY_MAX];
    b[0] = T_COLL;
    let n = match c {
        CollT::Meta => {
            b[1] = 0;
            2
        }
        CollT::Pg(s) | CollT::PgTemp(s) => {
            b[1] = if matches!(c, CollT::Pg(_)) { 1 } else { 2 };
            b[2..10].copy_from_slice(&s.pgid.pool.to_be_bytes());
            b[10..14].copy_from_slice(&s.pgid.seed.to_be_bytes());
            b[14] = s.shard.0 as u8 ^ 0x80;
            15
        }
    };
    b[..n].to_vec()
}

pub fn decode_coll_key(k: &[u8]) -> Option<CollT> {
    if k.first() != Some(&T_COLL) {
        return None;
    }
    match *k.get(1)? {
        0 if k.len() == 2 => Some(CollT::Meta),
        t @ (1 | 2) if k.len() == 15 => {
            let spg = SpgT {
                pgid: PgT::new(
                    u64::from_be_bytes(k[2..10].try_into().unwrap()),
                    u32::from_be_bytes(k[10..14].try_into().unwrap()),
                ),
                shard: ShardId((k[14] ^ 0x80) as i8),
            };
            Some(if t == 1 {
                CollT::Pg(spg)
            } else {
                CollT::PgTemp(spg)
            })
        }
        _ => None,
    }
}

/// Bytes of a collection prefix ([`name_prefix`], [`long_prefix`]).
const NAME_PREFIX_LEN: usize = 9;

/// Prefix of all `N` keys of a collection.
pub fn name_prefix(coll: u64) -> [u8; NAME_PREFIX_LEN] {
    let mut k = [0u8; NAME_PREFIX_LEN];
    k[0] = T_NAME;
    k[1..].copy_from_slice(&coll.to_be_bytes());
    k
}

/// End (exclusive) of a collection's `N` range.
pub fn name_end(coll: u64) -> [u8; NAME_PREFIX_LEN] {
    name_prefix(coll + 1)
}

/// `N` key of `g` in collection `coll`, built in one allocation.
pub fn name_key_of(coll: u64, g: &Ghobject) -> Vec<u8> {
    let h = &g.hobj;
    let mut k = crate::vpool::take(64 + 2 * h.oid.len() + h.nspace.len() + h.key.len());
    k.extend_from_slice(&name_prefix(coll));
    sort_key_into(&mut k, g);
    k
}

pub fn name_key(coll: u64, sk: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(NAME_PREFIX_LEN + sk.len());
    k.extend_from_slice(&name_prefix(coll));
    k.extend_from_slice(sk);
    k
}

/// Bytes [`esc`] appends for `s`.
fn esc_len(s: &[u8]) -> usize {
    s.len() + s.iter().filter(|&&c| c == 0).count() + 2
}

/// Bytes of [`sort_key`] without building it (parked-txn cost accounting, the name-limit checks of `check`).
pub fn sort_key_len(g: &Ghobject) -> usize {
    let h = &g.hobj;
    let eff: &[u8] = if h.key.is_empty() { &h.oid } else { &h.key };
    // fixed head: max, shard, hobject max, pool, hash
    15 + esc_len(&h.nspace)
        + esc_len(eff)
        + esc_len(&h.oid)
        // snap and generation
        + 16
}

/// Bytes of [`name_key_of`] for any collection.
pub fn name_key_len(g: &Ghobject) -> usize {
    NAME_PREFIX_LEN + sort_key_len(g)
}

/// Memcomparable ghobject key following Ceph's order (encoding.md 8.5/8.6): ghobject max, shard (signed),
/// hobject max, pool (signed), bit-reversed hash, nspace, effective key, oid, snap, generation.
/// The effective key (locator, or oid when none) is always encoded: for two objects without locator this
/// reduces to comparing oids, so the rule "compare keys only if one side has one" holds.
pub fn sort_key(g: &Ghobject) -> Vec<u8> {
    let h = &g.hobj;
    let mut k = Vec::with_capacity(48 + 2 * h.oid.len() + h.nspace.len() + h.key.len());
    sort_key_into(&mut k, g);
    k
}

/// Fixed leading fields of every name key (15 bytes after the collection prefix).
fn fixed_into(k: &mut Vec<u8>, g: &Ghobject) {
    let h = &g.hobj;
    k.push(g.max as u8);
    k.push(g.shard.0 as u8 ^ 0x80);
    k.push(h.max as u8);
    k.extend_from_slice(&flip64(h.pool));
    k.extend_from_slice(&h.hash.reverse_bits().to_be_bytes());
}

/// Append the sort key of `g` to `k`.
pub fn sort_key_into(k: &mut Vec<u8>, g: &Ghobject) {
    let h = &g.hobj;
    fixed_into(k, g);
    esc(k, &h.nspace);
    esc(k, if h.key.is_empty() { &h.oid } else { &h.key });
    esc(k, &h.oid);
    k.extend_from_slice(&h.snap.0.to_be_bytes());
    k.extend_from_slice(&g.generation.to_be_bytes());
}

pub fn decode_sort_key(b: &[u8]) -> Option<Ghobject> {
    if b.len() < 3 + 8 + 4 {
        return None;
    }
    let (gmax, shard, hmax) = (b[0] != 0, ShardId((b[1] ^ 0x80) as i8), b[2] != 0);
    let pool = unflip64(&b[3..11]);
    let hash = u32::from_be_bytes(b[11..15].try_into().unwrap()).reverse_bits();
    let mut pos = 15;
    let nspace = unesc(b, &mut pos)?;
    let eff = unesc(b, &mut pos)?;
    let oid = unesc(b, &mut pos)?;
    if b.len() != pos + 16 {
        return None;
    }
    let snap = u64::from_be_bytes(b[pos..pos + 8].try_into().unwrap());
    let generation = u64::from_be_bytes(b[pos + 8..].try_into().unwrap());
    Some(Ghobject {
        hobj: hobj_of(oid, eff, nspace, snap, hash, pool, hmax),
        generation,
        shard,
        max: gmax,
    })
}

/// Prefix of all `L` keys of a collection.
pub fn long_prefix(coll: u64) -> [u8; NAME_PREFIX_LEN] {
    let mut k = name_prefix(coll);
    k[0] = T_LNAME;
    k
}

/// End (exclusive) of a collection's `L` range.
pub fn long_end(coll: u64) -> [u8; NAME_PREFIX_LEN] {
    long_prefix(coll + 1)
}

/// Class of the oid against the effective key: 0 below, 1 equal (every locator-less name), 2 above.
fn cls_of(eff: &[u8], oid: &[u8]) -> u8 {
    match oid.cmp(eff) {
        std::cmp::Ordering::Less => 0,
        std::cmp::Ordering::Equal => 1,
        std::cmp::Ordering::Greater => 2,
    }
}

/// `L` key of `g` in collection `coll` (adr 0021 am. 30): the sort key with the oid replaced by its class against the
/// effective key (stored once for a locator-less name). Orders like [`sort_key`] among `L` keys; valid for any ghobject
/// (also as a scan bound).
pub fn long_key_of(coll: u64, g: &Ghobject) -> Vec<u8> {
    let h = &g.hobj;
    let eff: &[u8] = if h.key.is_empty() { &h.oid } else { &h.key };
    let cls = cls_of(eff, &h.oid);
    let mut k = Vec::with_capacity(
        48 + eff.len() + h.nspace.len() + if cls == 1 { 0 } else { h.oid.len() },
    );
    k.extend_from_slice(&long_prefix(coll));
    fixed_into(&mut k, g);
    esc(&mut k, &h.nspace);
    esc(&mut k, eff);
    k.push(cls);
    if cls != 1 {
        esc(&mut k, &h.oid);
    }
    k.extend_from_slice(&h.snap.0.to_be_bytes());
    k.extend_from_slice(&g.generation.to_be_bytes());
    k
}

/// Decode the part of an `L` key after the 9-byte prefix.
pub fn decode_long_key(b: &[u8]) -> Option<Ghobject> {
    if b.len() < 3 + 8 + 4 {
        return None;
    }
    let (gmax, shard, hmax) = (b[0] != 0, ShardId((b[1] ^ 0x80) as i8), b[2] != 0);
    let pool = unflip64(&b[3..11]);
    let hash = u32::from_be_bytes(b[11..15].try_into().unwrap()).reverse_bits();
    let mut pos = 15;
    let nspace = unesc(b, &mut pos)?;
    let eff = unesc(b, &mut pos)?;
    let cls = *b.get(pos)?;
    pos += 1;
    let oid = match cls {
        1 => eff.clone(),
        0 | 2 => unesc(b, &mut pos)?,
        _ => return None,
    };
    if cls_of(&eff, &oid) != cls || b.len() != pos + 16 {
        return None;
    }
    let snap = u64::from_be_bytes(b[pos..pos + 8].try_into().unwrap());
    let generation = u64::from_be_bytes(b[pos + 8..].try_into().unwrap());
    Some(Ghobject {
        hobj: hobj_of(oid, eff, nspace, snap, hash, pool, hmax),
        generation,
        shard,
        max: gmax,
    })
}

fn idkey(tag: u8, id: u64, sub: u8, extra: usize) -> Vec<u8> {
    let mut k = crate::vpool::take(10 + extra);
    k.push(tag);
    k.extend_from_slice(&id.to_be_bytes());
    k.push(sub);
    k
}

/// Onode ID of a native omap or other id-keyed record.
#[inline]
pub fn onode_id_of(k: &[u8]) -> Option<u64> {
    if k.first() == Some(&T_OMAP) {
        return parse_omap_key(k).map(|(id, _)| id.onode);
    }
    k.get(1..9)
        .map(|b| u64::from_be_bytes(b.try_into().unwrap()))
}

pub fn onode_key(id: u64) -> Vec<u8> {
    idkey(T_ONODE, id, S_ONODE, 0)
}
pub fn attr_key(id: u64, name: &[u8]) -> Vec<u8> {
    let mut k = idkey(T_ATTR, id, S_ATTR, name.len());
    k.extend_from_slice(name);
    k
}
pub fn hdr_key(id: u64) -> Vec<u8> {
    idkey(T_HDR, id, S_HDR, 0)
}
pub fn ext_key(id: u64, lblk: u32) -> Vec<u8> {
    let mut k = idkey(T_EXT, id, S_EXT, 4);
    k.extend_from_slice(&lblk.to_be_bytes());
    k
}
pub const OMAP_PREFIX_LEN: usize = 1 + OmapId::LEN + 1;

pub fn omap_key_arr(id: OmapId) -> [u8; OMAP_PREFIX_LEN] {
    let mut k = [0; OMAP_PREFIX_LEN];
    k[0] = T_OMAP;
    k[1..1 + OmapId::LEN].copy_from_slice(&id.to_be_bytes());
    k[OMAP_PREFIX_LEN - 1] = S_OMAP;
    k
}

pub fn omap_key(id: OmapId, key: &[u8]) -> Vec<u8> {
    let mut k = crate::vpool::take(OMAP_PREFIX_LEN + key.len());
    k.extend_from_slice(&omap_key_arr(id));
    k.extend_from_slice(key);
    k
}

pub fn parse_omap_key(k: &[u8]) -> Option<(OmapId, &[u8])> {
    let (prefix, key) = k.split_at_checked(OMAP_PREFIX_LEN)?;
    if prefix[0] != T_OMAP || prefix[OMAP_PREFIX_LEN - 1] != S_OMAP {
        return None;
    }
    let id = OmapId::from_be_bytes(prefix[1..1 + OmapId::LEN].try_into().unwrap());
    Some((id, key))
}

/// Half-open B-tree range for an omap identity interval, bounded to the omap tag.
pub fn omap_identity_range((lo, hi): (OmapId, Option<OmapId>)) -> (Vec<u8>, Vec<u8>) {
    (
        omap_key_arr(lo).to_vec(),
        hi.map_or_else(|| vec![T_OMAP + 1], |id| omap_key_arr(id).to_vec()),
    )
}

pub fn omap_range(id: OmapId) -> (Vec<u8>, Vec<u8>) {
    let lo = omap_key_arr(id);
    let mut hi = lo;
    hi[OMAP_PREFIX_LEN - 1] += 1;
    (lo.to_vec(), hi.to_vec())
}
pub fn frag_key(id: u64, ty: u8, key: &[u8], idx: u32) -> Vec<u8> {
    let mut k = idkey(T_FRAG, id, S_FRAG, key.len() + 5);
    k.push(ty);
    k.extend_from_slice(key);
    k.extend_from_slice(&idx.to_be_bytes());
    k
}

/// Prefix of every key of tag `tag` belonging to `id`, and its exclusive end.
pub fn id_range(tag: u8, id: u64) -> (Vec<u8>, Vec<u8>) {
    let mut a = vec![tag];
    a.extend_from_slice(&id.to_be_bytes());
    let mut b = vec![tag];
    b.extend_from_slice(&(id + 1).to_be_bytes());
    (a, b)
}

/// Range of fragments of one owner type.
pub fn frag_range(id: u64, ty: u8) -> (Vec<u8>, Vec<u8>) {
    let a = idkey(T_FRAG, id, S_FRAG, 1);
    let mut a2 = a.clone();
    a2.push(ty);
    let mut b = a;
    b.push(ty + 1);
    (a2, b)
}

/// Range of all user keys of `ty` (`a` etc.) of `id`.
pub fn sub_range(tag: u8, sub: u8, id: u64) -> (Vec<u8>, Vec<u8>) {
    (idkey(tag, id, sub, 0), idkey(tag, id, sub + 1, 0))
}

/// First byte after a key prefix (exclusive upper bound of "all keys starting with `p`"); `None` when every byte of
/// `p` is `0xFF` (no key sorts above it, so there is no finite bound).
pub fn prefix_end(p: &[u8]) -> Option<Vec<u8>> {
    let mut e = p.to_vec();
    while let Some(l) = e.last_mut() {
        if *l == 0xFF {
            e.pop();
        } else {
            *l += 1;
            return Some(e);
        }
    }
    None
}

/// Exclusive end of the omap keys of `id` that start with `prefix` (every omap key of `id` for an empty prefix).
pub fn omap_prefix_end(id: OmapId, prefix: &[u8]) -> Vec<u8> {
    // The fixed subtag bounds the prefix even when the user bytes are all 0xff.
    prefix_end(&omap_key(id, prefix)).unwrap()
}

/// Longest collection key ([`coll_key`]).
pub const COLL_KEY_MAX: usize = 15;

/// Stack form of [`onode_key`].
pub fn onode_key_arr(id: u64) -> [u8; 10] {
    let mut k = [0u8; 10];
    k[0] = T_ONODE;
    k[1..9].copy_from_slice(&id.to_be_bytes());
    k[9] = S_ONODE;
    k
}

/// Key of the inline data of object `id` (tag + id, nothing else).
pub fn inl_key_arr(id: u64) -> [u8; 9] {
    let mut k = [0u8; 9];
    k[0] = T_INL;
    k[1..].copy_from_slice(&id.to_be_bytes());
    k
}

/// Stack form of [`ext_key`].
pub fn ext_key_arr(id: u64, lblk: u32) -> [u8; 14] {
    let mut k = [0u8; 14];
    k[0] = T_EXT;
    k[1..9].copy_from_slice(&id.to_be_bytes());
    k[9] = S_EXT;
    k[10..].copy_from_slice(&lblk.to_be_bytes());
    k
}

#[cfg(test)]
mod tests {
    use super::*;
    use denc::types::SnapId;

    fn g(oid: &[u8], key: &[u8], ns: &[u8], hash: u32, snap: u64, pool: i64) -> Ghobject {
        let mut h = Hobject::new(oid, SnapId(snap), hash, pool, ns);
        h.set_key(key);
        Ghobject::new(h, Ghobject::NO_GEN, ShardId::NO_SHARD)
    }

    #[test]
    fn meta_omap_has_reserved_pool_identity() {
        let object = g(b"meta", b"", b"", 0, 0, 0);
        let id = OmapId::new(&CollT::Meta, &object, 1);
        assert_eq!(id.pool, u64::MAX);
        assert_ne!(id, OmapId::from_parts(0, 0, 1));
        assert_eq!(id.successor().unwrap().pool, u64::MAX);
    }

    #[test]
    fn roundtrip_and_order() {
        let mut v = vec![];
        let names: [&[u8]; 9] = [
            b"",
            b"a",
            b"a\0",
            b"a\0b",
            b"ab",
            b"\xff",
            b"\0",
            b"\0\0",
            b"a\0\0b\0c",
        ];
        for (i, n) in names.iter().enumerate() {
            for ns in [&b""[..], b"ns", b"n\0s"] {
                for key in [&b""[..], b"k", b"a\0"] {
                    for hash in [0u32, 1, 0x8000_0000, 0xdead_beef] {
                        v.push(g(
                            n,
                            key,
                            ns,
                            hash,
                            i as u64 * 7 % 3,
                            if i % 2 == 0 { 1 } else { -3 },
                        ));
                    }
                }
            }
        }
        let mut gm = g(b"x", b"", b"", 5, 1, 2);
        gm.generation = 7;
        gm.shard = ShardId(3);
        v.push(gm);
        for a in &v {
            assert_eq!(decode_sort_key(&sort_key(a)).as_ref(), Some(a));
            assert_eq!(sort_key_len(a), sort_key(a).len(), "{a:?}");
            assert_eq!(name_key_len(a), name_key_of(7, a).len(), "{a:?}");
        }
        for a in &v {
            for b in &v {
                assert_eq!(a.cmp(b), sort_key(a).cmp(&sort_key(b)), "{a:?} {b:?}");
            }
        }
    }

    /// The prefix bound is the exact successor while a byte below `0xFF` exists, and absent for an all-`0xFF` prefix:
    /// no key sorts above it, so there is no finite bound (never a made-up one).
    #[test]
    fn prefix_end_is_the_exact_successor_or_absent() {
        assert_eq!(prefix_end(b""), None);
        assert_eq!(prefix_end(b"\xff"), None);
        assert_eq!(prefix_end(b"\xff\xff"), None);
        assert_eq!(prefix_end(b"o"), Some(b"p".to_vec()));
        assert_eq!(
            prefix_end(b"o\xff\xff\x01"),
            Some(b"o\xff\xff\x02".to_vec())
        );
        assert_eq!(prefix_end(b"o\xff\xff"), Some(b"p".to_vec()));
        assert_eq!(prefix_end(b"a\x00"), Some(b"a\x01".to_vec()));
        // the omap bound stays an exclusive upper bound (and inside the id's omap range) for every prefix
        let id = OmapId::test(9);
        let all = omap_range(id).1;
        for p in [&b""[..], b"k", b"\xff", b"\xff\xff", b"a\0"] {
            let end = omap_prefix_end(id, p);
            assert!(omap_key(id, p) < end && end <= all, "{p:?}");
        }
    }

    #[test]
    fn omap_identity_encoding_and_tree_order() {
        let mut ids = Vec::new();
        for pool in [0, 1, u32::MAX as u64, 1 << 32, u64::MAX] {
            for raw_hash in [0, 1 << 31, 2, 1, u32::MAX] {
                for onode in [0, 1, u64::MAX] {
                    ids.push(OmapId::from_parts(pool, raw_hash, onode));
                }
            }
        }
        let mut keys = Vec::new();
        for &id in &ids {
            assert_eq!(OmapId::from_be_bytes(id.to_be_bytes()), id);
            let (lo, hi) = omap_range(id);
            assert!(parse_omap_key(&hi).is_none());
            for key in [&b""[..], b"\0", b"\0\xff", b"\xff"] {
                let encoded = omap_key(id, key);
                assert_eq!(parse_omap_key(&encoded), Some((id, key)));
                assert_eq!(onode_id_of(&encoded), Some(id.onode));
                assert!(lo <= encoded && encoded < hi);
                keys.push(encoded);
            }
        }
        assert!(ids.is_sorted());
        assert!(keys.is_sorted());
    }

    #[test]
    fn omap_pool_and_pg_ranges_follow_prefix_membership() {
        for pool in [1 << 48, u64::MAX] {
            assert_eq!(OmapId::pg_bounds(pool, 0, 0), OmapId::pool_bounds(pool));
            let (pool_lo, pool_hi) = omap_identity_range(OmapId::pool_bounds(pool));
            assert!(omap_key(OmapId::from_parts(pool - 1, u32::MAX, u64::MAX), b"z") < pool_lo);
            if let Some(next) = pool.checked_add(1) {
                assert_eq!(omap_key(OmapId::from_parts(next, 0, 0), b""), pool_hi);
            } else {
                assert_eq!(pool_hi, vec![T_OMAP + 1]);
            }
            for (seed, bits) in [(0, 0), (0, 1), (1, 1), (0, 2), (3, 2), (u32::MAX, 32)] {
                let (lo, hi) = omap_identity_range(OmapId::pg_bounds(pool, seed, bits));
                let mask = ((1u64 << bits) - 1) as u32;
                for hash in [0, 1, 2, 3, 4, 5, 0x8000_0000, u32::MAX - 1, u32::MAX] {
                    for onode in [0, u64::MAX] {
                        let k = omap_key(OmapId::from_parts(pool, hash, onode), b"\xff");
                        assert!(pool_lo <= k && k < pool_hi);
                        assert_eq!(lo <= k && k < hi, hash & mask == seed, "{hash:#x}");
                    }
                }
            }
        }
        assert_eq!(
            OmapId::from_parts(u64::MAX, u32::MAX, u64::MAX).successor(),
            None
        );
    }

    /// `unesc` takes runs between zero bytes in one piece: escapes in a row, an escape at the end, a bad escape byte and a
    /// missing terminator.
    #[test]
    fn unesc_runs_and_bad_input() {
        for s in [
            &b""[..],
            b"abc",
            b"\0",
            b"\0\0\0",
            b"a\0",
            b"\0a",
            b"a\0\0b\0c",
        ] {
            let mut e = Vec::new();
            esc(&mut e, s);
            e.push(9);
            let mut pos = 0;
            assert_eq!(unesc(&e, &mut pos).as_deref(), Some(s));
            assert_eq!(pos, e.len() - 1, "{s:?}");
        }
        let mut pos = 0;
        assert_eq!(unesc(b"ab\0\x02", &mut pos), None, "bad escape");
        let mut pos = 0;
        assert_eq!(unesc(b"ab\0", &mut pos), None, "cut after the zero");
        let mut pos = 0;
        assert_eq!(unesc(b"ab", &mut pos), None, "no terminator");
    }

    #[test]
    fn long_key_roundtrip_and_order_equal_the_hobject_order() {
        // names around the class pivots: same (nspace, effective key), oids below / equal / above, NULs, long ones
        let k1700 = vec![b'k'; 1700];
        let mut below = k1700.clone();
        below.pop();
        let mut above = k1700.clone();
        above.push(0);
        let mut nul = k1700.clone();
        nul[10] = 0;
        let oids: Vec<Vec<u8>> = vec![
            vec![],
            b"a".to_vec(),
            below,
            k1700.clone(),
            above,
            nul,
            vec![b'l'; 1700],
            b"\xff".to_vec(),
        ];
        let mut v = vec![];
        for oid in &oids {
            for key in [&b""[..], &k1700, b"a"] {
                for ns in [&b""[..], b"ns", b"n\0s"] {
                    for (hash, snap) in [(1u32, 0u64), (1, 5), (0x8000_0000, 2)] {
                        v.push(g(oid, key, ns, hash, snap, 1));
                    }
                }
            }
        }
        let mut gm = g(b"x", b"", b"", 5, 1, 2);
        gm.generation = 7;
        gm.shard = ShardId(3);
        v.push(gm);
        for a in &v {
            let lk = long_key_of(9, a);
            assert_eq!(&lk[..9], &long_prefix(9));
            assert_eq!(decode_long_key(&lk[9..]).as_ref(), Some(a), "{a:?}");
        }
        for a in &v {
            for b in &v {
                assert_eq!(
                    a.cmp(b),
                    long_key_of(9, a).cmp(&long_key_of(9, b)),
                    "{a:?} {b:?}"
                );
            }
        }
        // a locator-less name is stored once
        let lk = long_key_of(1, &g(&vec![b'a'; 2048], b"", b"", 3, 0, 1));
        assert!(lk.len() < 2200, "{}", lk.len());
        // damaged class / trailing bytes never decode
        let mut bad = long_key_of(1, &g(b"o", b"k", b"", 3, 0, 1));
        let n = bad.len();
        bad[n - 17 - 2 - 1] = 1; // flip the class byte of the stored oid
        assert!(decode_long_key(&bad[9..]).is_none());
    }

    #[test]
    fn coll_roundtrip() {
        for c in [
            CollT::Meta,
            CollT::Pg(SpgT {
                pgid: PgT::new(3, 0x1f),
                shard: ShardId::NO_SHARD,
            }),
            CollT::PgTemp(SpgT {
                pgid: PgT::new(u64::MAX, 7),
                shard: ShardId(2),
            }),
        ] {
            assert_eq!(decode_coll_key(&coll_key(&c)), Some(c));
        }
    }
}
