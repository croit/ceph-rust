// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup records: one per object and OSD (adr 0593 am. 3). Keys sort by pool, digest, algorithm, bitwise hash,
//! onode id. Values hold incarnation and last-scrub times. `R|pool|id` points back to the record; `F_DREC` is inexact.

use denc::types::Ghobject;

pub const T_DEDUP: u8 = b'D';
const SEP: u8 = b':';
/// Key bytes after the digest: algorithm, separator, hash, separator, onode id.
const KEY_TAIL: usize = 1 + 1 + 4 + 1 + 8;
/// Key bytes besides the digest: tag, pool, separator, tail.
pub const KEY_FIXED: usize = 1 + 8 + 1 + KEY_TAIL;
/// Value format version of records (UNREF values have their own, `VAL_V1`).
const VAL_V2: u8 = 2;
/// Value format version of UNREF records.
const VAL_V1: u8 = 1;
/// Value bytes before the ghobject: version, incarnation, last-scrub time, generation, data version, eversion.
const VAL_FIXED: usize = 1 + 8 + 8 + 8 + 8 + 4 + 8;

/// Content digest algorithm. The code is stored in every record key and sent with every listed entry (`digest_alg`,
/// `messages::DEDUP_DIGEST_*`), so further algorithms can be added and advertised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestAlg {
    Sha256 = denc::dedup::SHA256.code as isize,
    /// EC source fingerprint (doc/spec/dedup-collection.md 12): not link-safe.
    EcSha256 = denc::dedup::ECSHA256.code as isize,
}

impl DigestAlg {
    /// Algorithm of new records.
    pub const CURRENT: DigestAlg = DigestAlg::Sha256;
    /// Code, name and digest length ([`denc::dedup::ALGS`]).
    pub const fn info(self) -> denc::dedup::Alg {
        match self {
            DigestAlg::Sha256 => denc::dedup::SHA256,
            DigestAlg::EcSha256 => denc::dedup::ECSHA256,
        }
    }
    /// Digest bytes.
    pub const fn digest_len(self) -> usize {
        self.info().len
    }
    /// Name of the algorithm in master object names (`<name>.<hex digest>`).
    pub const fn name(self) -> &'static str {
        self.info().name
    }
    pub fn from_u8(v: u8) -> Option<DigestAlg> {
        [DigestAlg::Sha256, DigestAlg::EcSha256]
            .into_iter()
            .find(|a| a.info().code == v)
    }
}

/// Pool prefix of the record keys: tag + pool + `:`.
pub fn pool_prefix(pool: i64) -> [u8; 10] {
    let mut k = [0u8; 10];
    k[0] = T_DEDUP;
    k[1..9].copy_from_slice(&((pool as u64) ^ (1 << 63)).to_be_bytes());
    k[9] = SEP;
    k
}

/// Record key.
pub fn key(pool: i64, alg: DigestAlg, digest: &[u8], hash_key: u32, id: u64) -> Vec<u8> {
    debug_assert_eq!(digest.len(), alg.digest_len());
    let mut k = Vec::with_capacity(KEY_FIXED + digest.len());
    k.extend_from_slice(&pool_prefix(pool));
    k.extend_from_slice(digest);
    k.push(alg as u8);
    k.push(SEP);
    k.extend_from_slice(&hash_key.to_be_bytes());
    k.push(SEP);
    k.extend_from_slice(&id.to_be_bytes());
    k
}

/// Fields of a record key (with the tag).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyParts<'a> {
    pub pool: i64,
    pub alg: DigestAlg,
    pub digest: &'a [u8],
    pub id: u64,
    /// Object hash in bitwise-key form (bit-reversed).
    pub hash_key: u32,
}

/// `None`: not a record key (unknown algorithm, wrong length or layout).
pub fn parse_key(k: &[u8]) -> Option<KeyParts<'_>> {
    let n = k.len();
    let t = n.checked_sub(KEY_TAIL)?;
    let alg = DigestAlg::from_u8(k[t])?;
    (n == KEY_FIXED + alg.digest_len()
        && k[0] == T_DEDUP
        && k[9] == SEP
        && k[t + 1] == SEP
        && k[n - 9] == SEP)
        .then(|| KeyParts {
            pool: (u64::from_be_bytes(k[1..9].try_into().unwrap()) ^ (1 << 63)) as i64,
            alg,
            digest: &k[10..t],
            hash_key: u32::from_be_bytes(k[t + 2..t + 6].try_into().unwrap()),
            id: u64::from_be_bytes(k[n - 8..].try_into().unwrap()),
        })
}

/// Back-pointer key: `R|pool u64 BE (biased)|onode id u64 BE`.
pub const T_RECORD_PTR: u8 = b'R';
pub fn pointer_key(pool: i64, id: u64) -> Vec<u8> {
    let mut k = vec![T_RECORD_PTR];
    k.extend_from_slice(&((pool as u64) ^ (1 << 63)).to_be_bytes());
    k.extend_from_slice(&id.to_be_bytes());
    k
}
pub fn parse_pointer(k: &[u8]) -> Option<(i64, u64)> {
    if k.len() != 17 || k[0] != T_RECORD_PTR {
        return None;
    }
    Some((
        (u64::from_be_bytes(k[1..9].try_into().unwrap()) ^ (1 << 63)) as i64,
        u64::from_be_bytes(k[9..17].try_into().unwrap()),
    ))
}
pub fn pointer_range(pool: i64) -> (Vec<u8>, Vec<u8>) {
    let lo = pointer_key(pool, 0)[..9].to_vec();
    let mut hi = lo.clone();
    increment(&mut hi);
    (lo, hi)
}

/// What a record was taken of: the object and its data state on this store (onode id, tracking generation, data
/// version) and, for an EC record, the object's `oi.version` (`(0, 0)` for a replicated record).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordValue {
    pub incarnation: u64,
    pub ts_ns: u64,
    pub dv_gen: u64,
    pub dv: u64,
    /// `(epoch, version)` of the object's eversion (doc/spec/dedup-collection.md 12.6).
    pub ev: (u32, u64),
    pub oid: Ghobject,
}

impl RecordValue {
    /// `[2][incarnation u64 LE][last scrub ns u64 LE][dv_gen u64 LE][dv u64 LE][ev epoch u32 LE][ev version u64 LE]
    /// [ghobject encoding]`.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = vec![VAL_V2];
        v.extend_from_slice(&self.incarnation.to_le_bytes());
        v.extend_from_slice(&self.ts_ns.to_le_bytes());
        v.extend_from_slice(&self.dv_gen.to_le_bytes());
        v.extend_from_slice(&self.dv.to_le_bytes());
        v.extend_from_slice(&self.ev.0.to_le_bytes());
        v.extend_from_slice(&self.ev.1.to_le_bytes());
        v.extend_from_slice(&denc::to_vec(&self.oid).expect("ghobject encodes"));
        v
    }
    /// `None`: not a version 2 value (a version 1 value is [`RecordValue::is_legacy`]).
    pub fn decode(b: &[u8]) -> Option<RecordValue> {
        if b.len() <= VAL_FIXED || b[0] != VAL_V2 {
            return None;
        }
        let g = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let oid: Ghobject = denc::from_slice(&b[VAL_FIXED..]).ok()?;
        Some(RecordValue {
            incarnation: g(1),
            ts_ns: g(9),
            dv_gen: g(17),
            dv: g(25),
            ev: (u32::from_le_bytes(b[33..37].try_into().unwrap()), g(37)),
            oid,
        })
    }
    /// `b` is a version 1 value (before the eversion field): refused everywhere, listings delete it as they pass, the next
    /// deep scrub recollects (development phase, no migration).
    pub fn is_legacy(b: &[u8]) -> bool {
        b.first() == Some(&1)
    }
}

/// UNREF queue records: one per released link, including the master's complete identity. Incarnations are
/// PG-local, so tier pool, incarnation and link id alone do not identify a master.
pub const T_UNREF: u8 = b'U';

/// UNREF record key: tag, tier pool (biased u64 BE), algorithm, digest length, digest, incarnation and link id (BE).
pub fn unref_key(
    tier_pool: i64,
    alg: u8,
    digest: &[u8],
    incarnation: u64,
    link_id: u64,
) -> Vec<u8> {
    let mut k = Vec::with_capacity(27 + digest.len());
    k.push(T_UNREF);
    k.extend_from_slice(&((tier_pool as u64) ^ (1 << 63)).to_be_bytes());
    k.push(alg);
    k.push(digest.len() as u8);
    k.extend_from_slice(digest);
    k.extend_from_slice(&incarnation.to_be_bytes());
    k.extend_from_slice(&link_id.to_be_bytes());
    k
}

/// `(tier pool, algorithm, digest, incarnation, link id)`; rejects invalid master identities and truncated keys.
pub fn parse_unref_key(k: &[u8]) -> Option<(i64, u8, &[u8], u64, u64)> {
    if k.len() < 27 || k[0] != T_UNREF {
        return None;
    }
    let n = k[10] as usize;
    if k.len() != 27 + n {
        return None;
    }
    let digest = &k[11..11 + n];
    denc::dedup::master_name(k[9], digest)?;
    let g = |o: usize| u64::from_be_bytes(k[o..o + 8].try_into().unwrap());
    Some((
        (g(1) ^ (1 << 63)) as i64,
        k[9],
        digest,
        g(11 + n),
        g(19 + n),
    ))
}

/// The key range of every UNREF record.
pub fn unref_range() -> (Vec<u8>, Vec<u8>) {
    (vec![T_UNREF], vec![T_UNREF + 1])
}

/// Pending index records (dedup linking, doc/spec/dedup-linking.md 5, 7): one per object that holds the master attr
/// [`super::onode::PEND_ATTR`] (pending link keys), staged by every txn that sets it (client txn, recovery push, migration)
/// and deleted by the txn that removes it, under tag `P`. Key after the tag: pool (u64 BE, i64 + 2^63), then the object's
/// ghobject encoding; value `[1]`. The master primary's resolver finds the masters with pending keys through them; a
/// record of a master removed some other way stays until the resolver's [`super::TOp::PendDel`] finds it gone.
pub const T_PEND: u8 = b'P';

/// Pending index record key of `oid`.
pub fn pend_key(oid: &Ghobject) -> Vec<u8> {
    let mut k = Vec::with_capacity(48 + oid.hobj.oid.len());
    k.push(T_PEND);
    k.extend_from_slice(&((oid.hobj.pool as u64) ^ (1 << 63)).to_be_bytes());
    k.extend_from_slice(&denc::to_vec(oid).expect("ghobject encodes"));
    k
}

/// The object of a pending index record key; `None` for any other key.
pub fn parse_pend_key(k: &[u8]) -> Option<Ghobject> {
    if k.len() < 9 || k[0] != T_PEND {
        return None;
    }
    let oid: Ghobject = denc::from_slice(&k[9..]).ok()?;
    (((oid.hobj.pool as u64) ^ (1 << 63)).to_be_bytes() == k[1..9]).then_some(oid)
}

/// The key range of every pending index record.
pub fn pend_range() -> (Vec<u8>, Vec<u8>) {
    (vec![T_PEND], vec![T_PEND + 1])
}

/// Value of an UNREF record: the master's digest algorithm and digest (its name `<alg>.<hex>`) and the user object that
/// held the link (the drain asks its PG whether the unlink is committed before it releases the key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnrefValue {
    pub alg: u8,
    pub digest: Vec<u8>,
    pub oid: Ghobject,
}

impl UnrefValue {
    /// `[1][alg u8][digest len u8][digest][ghobject encoding]`.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = vec![VAL_V1, self.alg, self.digest.len() as u8];
        v.extend_from_slice(&self.digest);
        v.extend_from_slice(&denc::to_vec(&self.oid).expect("ghobject encodes"));
        v
    }
    pub fn decode(b: &[u8]) -> Option<UnrefValue> {
        let (&[v, alg, n], rest) = b.split_first_chunk::<3>()?;
        let n = n as usize;
        if v != VAL_V1 || rest.len() <= n {
            return None;
        }
        let oid: Ghobject = denc::from_slice(&rest[n..]).ok()?;
        Some(UnrefValue {
            alg,
            digest: rest[..n].to_vec(),
            oid,
        })
    }
    /// The master's object name `<alg name>.<lowercase hex digest>` (`None` for an unknown algorithm).
    pub fn master_name(&self) -> Option<String> {
        denc::dedup::master_name(self.alg, &self.digest)
    }
}

/// `(tier pool, alg, digest, incarnation, link id)` of a link attr value (doc/spec/dedup-linking.md 5, versioned:
/// `i64 tier_pool, u8 alg, bytes digest, u64 incarnation, u64 link_id, u64 size`); `None` if it does not decode.
pub fn link_attr_parts(v: &[u8]) -> Option<(i64, u8, Vec<u8>, u64, u64)> {
    let mut d = denc::Decoder::new(v);
    d.versioned(1, |d, _| {
        let tier = d.i64()?;
        let alg = d.u8()?;
        let digest = d.bytes()?.to_vec();
        let inc = d.u64()?;
        let id = d.u64()?;
        d.u64()?;
        Ok((tier, alg, digest, inc, id))
    })
    .ok()
}

/// Key range of digest shard `shard` of `2^bits` (most significant digest bits, any algorithm; `bits` <= 32) of `pool`'s
/// records: `[lo, hi)`. `bits` 0 = every record of the pool.
pub fn shard_range(pool: i64, shard: u32, bits: u32) -> (Vec<u8>, Vec<u8>) {
    debug_assert!(bits <= 32 && (bits == 32 || shard < 1 << bits));
    let mut lo = pool_prefix(pool).to_vec();
    let mut hi = lo.clone();
    if bits > 0 {
        // digest prefix bytes covering `bits`, left-aligned
        let nb = bits.div_ceil(8) as usize;
        let first = (shard as u64) << (64 - bits);
        let last = first | (u64::MAX >> bits);
        lo.extend_from_slice(&first.to_be_bytes()[..nb]);
        hi.extend_from_slice(&last.to_be_bytes()[..nb]);
    }
    // every key with a prefix up to `hi`'s: the end bound is that prefix + 1
    increment(&mut hi);
    (lo, hi)
}

/// Lexicographic successor of the shortest string greater than every key with prefix `b`.
fn increment(b: &mut Vec<u8>) {
    while let Some(x) = b.pop() {
        if x < 0xFF {
            b.push(x + 1);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use denc::types::{Hobject, ShardId, SnapId};

    const S: DigestAlg = DigestAlg::Sha256;

    #[test]
    fn unref_keys_include_master_identity() {
        let digest = [7; 32];
        let k = unref_key(9, 1, &digest, 5, 3);
        assert_eq!(parse_unref_key(&k), Some((9, 1, &digest[..], 5, 3)));
        assert_ne!(k, unref_key(9, 1, &[8; 32], 5, 3));
        assert!(parse_unref_key(&k[..k.len() - 1]).is_none());
        let mut bad = k.clone();
        bad[9] = 255;
        assert!(parse_unref_key(&bad).is_none());
        bad = k.clone();
        bad[10] = 31;
        assert!(parse_unref_key(&bad).is_none());
        assert!(
            parse_unref_key(&[b'U'; 25]).is_none(),
            "old keys are invalid"
        );
    }

    #[test]
    fn key_layout_and_order() {
        let d = [0xABu8; 32];
        let k = key(3, S, &d, 0xDEAD_BEEF, 0x0102_0304_0506_0708);
        assert_eq!(k.len(), KEY_FIXED + 32);
        assert_eq!(&k[1..9], &(3u64 | 1 << 63).to_be_bytes());
        assert_eq!((k[9], k[42], k[43], k[48]), (b':', 1, b':', b':'));
        let p = parse_key(&k).unwrap();
        assert_eq!(
            (p.pool, p.alg, p.digest, p.hash_key, p.id),
            (3, S, &d[..], 0xDEAD_BEEF, 0x0102_0304_0506_0708)
        );
        // negative pools sort first, then digest, then hash, then id
        assert!(key(-1, S, &d, 9, 0) < key(0, S, &[0; 32], 0, 0));
        assert!(key(1, S, &[1; 32], 9, 0) < key(1, S, &[2; 32], 0, 0));
        assert!(key(1, S, &[1; 32], 1, 9) < key(1, S, &[1; 32], 2, 0));
        // unknown algorithm codes and wrong lengths are no record keys
        let mut x = k.clone();
        x[42] = 3;
        assert!(parse_key(&x).is_none());
        x[42] = 2;
        assert_eq!(parse_key(&x).unwrap().alg, DigestAlg::EcSha256);
        assert!(parse_key(&k[..k.len() - 1]).is_none());
        let mut short = pool_prefix(3).to_vec();
        short.extend_from_slice(&[7; 16]);
        short.extend_from_slice(&k[42..]);
        assert!(
            parse_key(&short).is_none(),
            "a 16-byte digest is not SHA-256"
        );
        assert!(parse_key(&k[..20]).is_none());
        assert!(parse_key(b"Dshort").is_none());
    }

    #[test]
    fn shard_ranges_partition_the_pool() {
        for bits in [0u32, 1, 3, 5, 8, 9, 16, 32] {
            let shards: Vec<u64> = if bits == 0 {
                vec![0]
            } else {
                // first, middle and last shard
                vec![0, (1u64 << bits) / 2, (1u64 << bits) - 1]
            };
            for shard in shards {
                let (lo, hi) = shard_range(5, shard as u32, bits);
                let low_mask = if bits == 0 {
                    u64::MAX
                } else {
                    u64::MAX >> bits
                };
                for fill in [0u64, 0x5A5A_5A5A_5A5A_5A5A, u64::MAX] {
                    let top = if bits == 0 { 0 } else { shard << (64 - bits) };
                    let mut d = [fill as u8; 32];
                    d[..8].copy_from_slice(&(top | (fill & low_mask)).to_be_bytes());
                    let k = key(5, S, &d, 77, 1);
                    assert!(
                        lo <= k && k < hi,
                        "bits {bits} shard {shard} fill {fill:#x}"
                    );
                    // the neighbouring pools are outside
                    assert!(key(4, S, &d, 77, 1) < lo && key(6, S, &d, 77, 1) >= hi);
                    // the neighbouring shards are outside
                    if bits > 0 && shard > 0 {
                        let mut e = d;
                        e[..8].copy_from_slice(
                            &(((shard - 1) << (64 - bits)) | low_mask).to_be_bytes(),
                        );
                        assert!(key(5, S, &e, 77, 1) < lo);
                    }
                    if bits > 0 && shard + 1 < 1 << bits {
                        let mut e = d;
                        e[..8].copy_from_slice(&((shard + 1) << (64 - bits)).to_be_bytes());
                        assert!(key(5, S, &e, 0, 0) >= hi);
                    }
                }
            }
        }
    }

    #[test]
    fn value_roundtrip() {
        let v = RecordValue {
            incarnation: 42,
            ts_ns: 43,
            dv_gen: 2,
            dv: 9,
            ev: (7, 11),
            oid: Ghobject::new(
                Hobject::new(b"obj", SnapId::NOSNAP, 0x1234, 3, b"ns"),
                Ghobject::NO_GEN,
                ShardId::NO_SHARD,
            ),
        };
        let b = v.encode();
        assert_eq!(RecordValue::decode(&b), Some(v));
        assert!(RecordValue::decode(&b[..b.len() - 1]).is_none());
        let mut x = b;
        x[0] = 1;
        assert!(RecordValue::decode(&x).is_none() && RecordValue::is_legacy(&x));
        x[0] = 3;
        assert!(RecordValue::decode(&x).is_none() && !RecordValue::is_legacy(&x));
    }
}
