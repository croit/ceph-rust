// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! EC source fingerprints (doc/spec/dedup-collection.md 12): the canonical data-shard streams of an EC object, their
//! hashes and the object fingerprint `F`. Shared by every store ([`crate::store::PgStoreOps::scrub_ec_fp`]), the
//! primary's combination in the scrub chunk and the content checks of dedup masters ([`MasterHash`]).

use denc::types::{Eversion, Hobject};
use replwire::EcFpEntry;
use sha2::{Digest, Sha256};

/// What a store does for one PG with its next scrub slices: the data chunk the shard holds and the pool geometry.
/// Parity shards that are not the primary get no role at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcFpRole {
    /// Raw data chunk index this shard holds; `None` = a parity shard (the acting primary only keeps the object's data
    /// state for the record, it hashes nothing).
    pub j: Option<u8>,
    /// Data chunks of the pool.
    pub k: u32,
    /// Chunk size `C = stripe_width / k`.
    pub chunk: u32,
}

/// Length of data stream `j` of an object of logical size `size` (12.2): `(S / W) * C + min(C, max(0, S % W - j * C))`.
pub fn stream_len(size: u64, k: u32, chunk: u32, j: u32) -> u64 {
    let (k, c, j) = (u64::from(k), u64::from(chunk), u64::from(j));
    let w = k * c;
    (size / w) * c + c.min((size % w).saturating_sub(j * c))
}

/// Streaming hash of one shard's data stream (12.2, 12.3): the bytes the deep scrub reads are fed in order from offset
/// 0; those at or beyond `len` (tail padding) are ignored, the missing rest is hashed as zeros.
#[derive(Debug, Clone)]
pub struct StreamHasher {
    j: u8,
    len: u64,
    version: Eversion,
    fed: u64,
    h: Sha256,
    zero: bool,
}

impl StreamHasher {
    /// `version` = the `oi.version` the shard's `_` attr names.
    pub fn new(j: u8, len: u64, version: Eversion) -> StreamHasher {
        StreamHasher {
            j,
            len,
            version,
            fed: 0,
            h: Sha256::new(),
            zero: true,
        }
    }

    /// The next bytes of the shard object.
    pub fn update(&mut self, b: &[u8]) {
        let take = usize::try_from(self.len - self.fed).map_or(b.len(), |r| r.min(b.len()));
        let b = &b[..take];
        self.zero = self.zero && b.iter().all(|&x| x == 0);
        self.h.update(b);
        self.fed += take as u64;
    }

    /// The end of the shard object: the stream's missing rest is zeros.
    pub fn finish(mut self, oid: Hobject) -> EcFpEntry {
        const ZEROS: [u8; 4096] = [0; 4096];
        while self.fed < self.len {
            let n = (self.len - self.fed).min(ZEROS.len() as u64);
            self.h.update(&ZEROS[..n as usize]);
            self.fed += n;
        }
        EcFpEntry {
            oid,
            j: self.j,
            len: self.len,
            hash: self.h.finalize().into(),
            zero: self.zero,
            version: self.version,
        }
    }
}

/// What a store starts when the deep read of one head object begins on a shard under `role`.
#[derive(Debug, Clone)]
pub struct Begun {
    /// The shard's stream hash; `None` on a parity primary (it only needs the data state of the record).
    pub hasher: Option<StreamHasher>,
    /// The logical size `S` and `oi.version` of the object's `_` attr.
    pub size: u64,
    pub version: Eversion,
}

/// Start the fingerprint of one head object from its shard attrs (`_` = object_info): `None` when `_` does not decode
/// or `eligible(size)` refuses the object (size rules, counters are the store's).
pub fn begin(
    role: &EcFpRole,
    attrs: &std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    eligible: impl FnOnce(u64) -> bool,
) -> Option<Begun> {
    let oi = crate::ecopt::attrs_oi(attrs)?;
    if !eligible(oi.size) {
        return None;
    }
    let hasher = role.j.map(|j| {
        StreamHasher::new(
            j,
            stream_len(oi.size, role.k, role.chunk, j.into()),
            oi.version,
        )
    });
    Some(Begun {
        hasher,
        size: oi.size,
        version: oi.version,
    })
}

/// Object fingerprint `F` (12.2) of the streams `parts` = `(j, len_j, hash_j)` in ascending `j`.
pub fn fingerprint<'a>(
    k: u32,
    chunk: u32,
    size: u64,
    parts: impl IntoIterator<Item = (u8, u64, &'a [u8; 32])>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    // format constant (16 bytes): changing it changes every EC fingerprint and the golden vectors of
    // doc/spec/dedup-collection.md 12
    h.update(b"flstore-ecfp-v1\0");
    h.update(k.to_le_bytes());
    h.update(chunk.to_le_bytes());
    h.update(size.to_le_bytes());
    for (j, len, hash) in parts {
        h.update(u32::from(j).to_le_bytes());
        h.update(len.to_le_bytes());
        h.update(hash);
    }
    h.finalize().into()
}

/// `F` (12.2) computed from the logical bytes of an object of size `size` (fed in order from offset 0): each chunk of
/// `chunk` bytes goes to its data stream. Missing bytes at the end hash as zeros (holes), bytes beyond `size` are not
/// hashed. Verifies the content of an `ecsha256` master (doc/spec/dedup-linking.md 13).
#[derive(Debug, Clone)]
pub struct LogicalFp {
    k: u32,
    chunk: u32,
    size: u64,
    off: u64,
    streams: Vec<StreamHasher>,
}

impl LogicalFp {
    /// `None` for a geometry no EC pool has (`k` or `chunk` 0).
    pub fn new(k: u32, chunk: u32, size: u64) -> Option<LogicalFp> {
        if k == 0 || chunk == 0 {
            return None;
        }
        let streams = (0..k)
            .map(|j| StreamHasher::new(j as u8, stream_len(size, k, chunk, j), Eversion::default()))
            .collect();
        Some(LogicalFp {
            k,
            chunk,
            size,
            off: 0,
            streams,
        })
    }

    /// The next logical bytes.
    pub fn update(&mut self, mut b: &[u8]) {
        let c = u64::from(self.chunk);
        while !b.is_empty() && self.off < self.size {
            let j = ((self.off / c) % u64::from(self.k)) as usize;
            let n = (c - self.off % c).min(b.len() as u64) as usize;
            self.streams[j].update(&b[..n]);
            self.off += n as u64;
            b = &b[n..];
        }
    }

    pub fn finish(self) -> [u8; 32] {
        let parts: Vec<EcFpEntry> = self
            .streams
            .into_iter()
            .map(|h| h.finish(Hobject::default()))
            .collect();
        fingerprint(
            self.k,
            self.chunk,
            self.size,
            parts.iter().map(|e| (e.j, e.len, &e.hash)),
        )
    }
}

/// The content hash a dedup master's name names: SHA-256 of the data, or for `ecsha256` the EC fingerprint with the
/// master's `(k, stripe_unit)` (`dedup_ecp`).
#[derive(Debug, Clone)]
pub enum MasterHash {
    Sha256(Sha256),
    Ec(LogicalFp),
}

impl MasterHash {
    /// The hash of algorithm `alg` for an object of `size` bytes; `None` for an algorithm without masters, or
    /// `ecsha256` without a valid geometry.
    pub fn new(alg: u8, ecp: Option<(u32, u32)>, size: u64) -> Option<MasterHash> {
        if alg == denc::dedup::SHA256.code {
            Some(MasterHash::Sha256(Sha256::new()))
        } else if alg == denc::dedup::ECSHA256.code {
            let (k, c) = ecp?;
            LogicalFp::new(k, c, size).map(MasterHash::Ec)
        } else {
            None
        }
    }

    pub fn update(&mut self, b: &[u8]) {
        match self {
            MasterHash::Sha256(h) => h.update(b),
            MasterHash::Ec(f) => f.update(b),
        }
    }

    pub fn finish(self) -> [u8; 32] {
        match self {
            MasterHash::Sha256(h) => h.finalize().into(),
            MasterHash::Ec(f) => f.finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Logical content of the vectors (generated independently, see the hex below).
    fn logical(n: usize) -> Vec<u8> {
        (0..n).map(|i| ((i * 7 + 3) % 251) as u8).collect()
    }

    /// Shard files of `data` as the EC layout stores them (stripe `s` of chunk `j` at `s * C`), the tail of the last
    /// chunk padded with `pad`.
    fn shards(data: &[u8], k: usize, c: usize, pad: u8) -> Vec<Vec<u8>> {
        let w = k * c;
        let stripes = data.len().div_ceil(w);
        (0..k)
            .map(|j| {
                let mut f = Vec::new();
                for s in 0..stripes {
                    let from = (s * w + j * c).min(data.len());
                    let to = (from + c).min(data.len());
                    f.extend_from_slice(&data[from..to]);
                    f.resize((s + 1) * c, pad);
                }
                f
            })
            .collect()
    }

    fn hex(b: &[u8; 32]) -> String {
        denc::dedup::hex(b)
    }

    /// `F` of the stored shard files `files` of an object of size `size`.
    fn f_of(files: &[Vec<u8>], k: u32, c: u32, size: u64) -> [u8; 32] {
        let entries: Vec<EcFpEntry> = files
            .iter()
            .enumerate()
            .map(|(j, f)| {
                let mut h = StreamHasher::new(
                    j as u8,
                    stream_len(size, k, c, j as u32),
                    Eversion::default(),
                );
                for part in f.chunks(1000) {
                    h.update(part);
                }
                h.finish(Hobject::default())
            })
            .collect();
        fingerprint(k, c, size, entries.iter().map(|e| (e.j, e.len, &e.hash)))
    }

    #[test]
    fn stream_lengths() {
        // k 2, C 4096: S = 1 / W / W + 1 / 3W - 5 with k 4, C 16384
        assert_eq!(
            [0, 1].map(|j| stream_len(1, 2, 4096, j)),
            [1, 0],
            "S = 1: one byte in chunk 0"
        );
        assert_eq!([0, 1].map(|j| stream_len(8192, 2, 4096, j)), [4096, 4096]);
        assert_eq!([0, 1].map(|j| stream_len(8193, 2, 4096, j)), [4097, 4096]);
        let w = 4 * 16384u64;
        assert_eq!(
            [0, 1, 2, 3].map(|j| stream_len(3 * w - 5, 4, 16384, j)),
            [3 * 16384, 3 * 16384, 3 * 16384, 3 * 16384 - 5]
        );
        // the lengths add up to the size
        for s in [0u64, 1, 4095, 4096, 4097, 12_345, 1 << 20] {
            assert_eq!((0..3).map(|j| stream_len(s, 3, 4096, j)).sum::<u64>(), s);
        }
    }

    #[test]
    fn golden_fingerprints() {
        for (k, c, s, want, pad) in [
            (
                2,
                4096,
                1,
                "f4ab5411cb285d3893a2c4c83816dbced6f392e43835c763b50a477af4d2aa87",
                0xAA,
            ),
            (
                2,
                4096,
                8192,
                "04d597f3c2561ca11d4f28506a9f7ba26baf9d88f127050a7964cb4159219872",
                0xAA,
            ),
            (
                2,
                4096,
                8193,
                "16568836202e0ef38e7e88bddcd2ab2477719054f33815ac4d9c75bb9d80caa7",
                0x55,
            ),
            (
                4,
                16384,
                3 * 4 * 16384 - 5,
                "b0117d265451fcd0e93e5cbac14c5ffb89ad05e7c043b4e5cd0d08c8b638a21c",
                0xFF,
            ),
        ] {
            let files = shards(&logical(s as usize), k as usize, c as usize, pad);
            assert_eq!(hex(&f_of(&files, k, c, s)), want, "k {k} C {c} S {s}");
        }
    }

    #[test]
    fn logical_fingerprint_equals_the_shard_streams() {
        for (k, c, s) in [
            (2u32, 4096u32, 1u64),
            (2, 4096, 8192),
            (2, 4096, 8193),
            (4, 16384, 3 * 4 * 16384 - 5),
            (3, 4096, 100_000),
        ] {
            let data = logical(s as usize);
            let want = f_of(&shards(&data, k as usize, c as usize, 0xAA), k, c, s);
            // fed in pieces that do not align with chunks
            let mut f = LogicalFp::new(k, c, s).unwrap();
            for p in data.chunks(1000) {
                f.update(p);
            }
            assert_eq!(f.finish(), want, "k {k} C {c} S {s}");
            let mut m = MasterHash::new(denc::dedup::ECSHA256.code, Some((k, c)), s).unwrap();
            m.update(&data);
            assert_eq!(m.finish(), want);
        }
        // a short feed hashes the rest as zeros
        let mut f = LogicalFp::new(2, 4096, 9000).unwrap();
        f.update(&[0; 100]);
        let mut z = LogicalFp::new(2, 4096, 9000).unwrap();
        z.update(&[0; 9000]);
        assert_eq!(f.finish(), z.finish());
        assert!(LogicalFp::new(0, 4096, 1).is_none() && LogicalFp::new(2, 0, 1).is_none());
        assert!(MasterHash::new(denc::dedup::ECSHA256.code, None, 1).is_none());
        let mut h = MasterHash::new(denc::dedup::SHA256.code, None, 3).unwrap();
        h.update(b"abc");
        assert_eq!(h.finish()[..], Sha256::digest(b"abc")[..]);
    }

    #[test]
    fn all_zero_object_and_zero_flags() {
        let (k, c, s) = (2usize, 4096usize, 10_000u64);
        let files = shards(&vec![0; s as usize], k, c, 0);
        assert_eq!(
            hex(&f_of(&files, k as u32, c as u32, s)),
            "47a556be7edd75e9f16ff5e66a86b07c6720dc5fcf6c5dc543fb2afabd4a4360"
        );
        let mut h = StreamHasher::new(0, 5000, Eversion::default());
        h.update(&[0; 5000]);
        assert!(h.finish(Hobject::default()).zero);
        let mut h = StreamHasher::new(0, 5000, Eversion::default());
        h.update(&[0, 0, 1]);
        assert!(!h.finish(Hobject::default()).zero);
        // a non-zero byte in the tail padding does not make the stream non-zero
        let mut h = StreamHasher::new(0, 3, Eversion::default());
        h.update(&[0, 0, 0, 9, 9]);
        assert!(h.finish(Hobject::default()).zero);
    }

    #[test]
    fn short_or_sparse_shard_equals_written_zeros_and_padding_is_ignored() {
        let (k, c, s) = (2u32, 4096u32, 9000u64);
        let mut data = logical(s as usize);
        // zeros in the middle of the first chunk of stripe 0 and in stripe 1
        data[100..3000].fill(0);
        let full = shards(&data, 2, 4096, 0xAA);
        let want = f_of(&full, k, c, s);
        // the store returns the hole as zeros: identical bytes, same F
        let mut sparse = full.clone();
        sparse[0][100..3000].fill(0);
        assert_eq!(f_of(&sparse, k, c, s), want);
        // a shard file that ends early (short) hashes the rest as zeros, like written zeros
        assert_eq!(stream_len(s, k, c, 1), 4096);
        let mut short = full.clone();
        short[1].truncate(100);
        let mut zeroed = full.clone();
        zeroed[1][100..].fill(0);
        assert_eq!(f_of(&short, k, c, s), f_of(&zeroed, k, c, s));
        assert_ne!(f_of(&short, k, c, s), want);
        // different padding bytes: same F
        assert_eq!(f_of(&shards(&data, 2, 4096, 0x00), k, c, s), want);
        // a different chunk size is a different fingerprint
        let other = shards(&data, 2, 8192, 0xAA);
        assert_ne!(f_of(&other, 2, 8192, s), want);
    }
}
