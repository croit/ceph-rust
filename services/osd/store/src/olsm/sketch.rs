// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Distinct-key sketch of one run (adr 0782): a HyperLogLog of [`REGS`] one-byte registers over the run's keyspace
//! positions `(id, key)`. The union of the sketches of a run group estimates its distinct keys; the group's entries
//! minus that estimate are the older versions a merge of the group drops (overwrites). Filled from the bloom hash the
//! builder computes per entry anyway ([`super::bloom::hash`]), so it costs one register update per entry.
//!
//! Accuracy: relative standard error about `1.04 / sqrt(REGS)` = 3.25 %. The bloom hash carries 32 bits, so the
//! registers count distinct hash values, about `2^32 (1 - e^(-D / 2^32))` of `D` keys; [`Sketch::estimate`] inverts that
//! (otherwise colliding keys would read as overwrites: 11 % of 10^9 keys, enough to make a merged group look due again).

/// Register index bits.
pub const P: u32 = 10;
/// Registers (bytes) of one sketch.
pub const REGS: usize = 1 << P;
/// Largest register value: leading zeros of the remaining `64 - P` bits plus one.
const MAX_RANK: u8 = (64 - P + 1) as u8;
/// Distinct estimates are inflated by this share before they are subtracted from an entry count (two standard
/// errors): a group without overwrites estimates no garbage except in about 2.5 % of the groups, and then little.
pub const MARGIN: f64 = 0.065;
/// Distinct values of the 32 bit bloom hash.
const HASH_SPACE: f64 = 4_294_967_296.0;
/// `2^-r` of every register value.
const INV_POW2: [f64; MAX_RANK as usize + 1] = {
    let mut t = [0.0; MAX_RANK as usize + 1];
    let mut r = 0;
    while r <= MAX_RANK as usize {
        t[r] = 1.0 / (1u64 << r) as f64;
        r += 1;
    }
    t
};

/// One run's sketch: [`REGS`] registers.
#[derive(Clone, PartialEq, Eq)]
pub struct Sketch(Box<[u8; REGS]>);

impl Default for Sketch {
    fn default() -> Self {
        Sketch(Box::new([0; REGS]))
    }
}

impl std::fmt::Debug for Sketch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Sketch(~{:.0})", self.estimate())
    }
}

/// 64 bit finalizer (splitmix64): spreads the bloom hash, whose 64 bits derive from 32, over register index and rank.
#[inline]
fn mix(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

impl Sketch {
    /// Add the keyspace position with bloom hash `h`.
    #[inline]
    pub fn add(&mut self, h: u64) {
        let x = mix(h);
        let i = (x >> (64 - P)) as usize;
        let r = ((x << P).leading_zeros() + 1).min(u32::from(MAX_RANK)) as u8;
        let reg = &mut self.0[i];
        if r > *reg {
            *reg = r;
        }
    }

    /// Fold `o` in: the sketch of the union of both key sets.
    pub fn union(&mut self, o: &Sketch) {
        for (a, b) in self.0.iter_mut().zip(o.0.iter()) {
            *a = (*a).max(*b);
        }
    }

    /// Estimated distinct keys (HyperLogLog; linear counting while registers are still empty), corrected for keys
    /// sharing a 32 bit hash value.
    pub fn estimate(&self) -> f64 {
        let m = REGS as f64;
        let mut sum = 0.0f64;
        let mut zeros = 0usize;
        for &r in self.0.iter() {
            sum += INV_POW2[usize::from(r)];
            zeros += usize::from(r == 0);
        }
        let alpha = 0.7213 / (1.0 + 1.079 / m);
        let e = alpha * m * m / sum;
        let hashes = if e <= 2.5 * m && zeros > 0 {
            m * (m / zeros as f64).ln()
        } else {
            e
        };
        keys_of_hashes(hashes)
    }

    /// The registers (meta extent encoding).
    pub fn bytes(&self) -> &[u8; REGS] {
        &self.0
    }

    /// Decode registers; `None` when a register is out of range (corrupt).
    pub fn from_bytes(b: &[u8]) -> Option<Sketch> {
        let a: [u8; REGS] = b.try_into().ok()?;
        a.iter()
            .all(|&r| r <= MAX_RANK)
            .then(|| Sketch(Box::new(a)))
    }
}

/// Distinct keys behind `hashes` distinct 32 bit hash values (`D` uniform keys hit `2^32 (1 - e^(-D / 2^32))` values);
/// near saturation the answer stays at the largest finite value.
fn keys_of_hashes(hashes: f64) -> f64 {
    let f = (hashes / HASH_SPACE).min(1.0 - 1e-9);
    -HASH_SPACE * (-f).ln_1p()
}

/// Older versions in a group of `entries` entries whose sketches' union is `union`: `entries` less the distinct
/// estimate inflated by [`MARGIN`], at least 0.
pub fn overwritten(entries: u64, union: &Sketch) -> u64 {
    let d = union.estimate() * (1.0 + MARGIN);
    (entries as f64 - d).max(0.0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obj::keys::OmapId;
    use crate::olsm::bloom;

    fn sketch(ids: impl Iterator<Item = u64>) -> Sketch {
        let mut s = Sketch::default();
        for i in ids {
            s.add(bloom::hash(OmapId::test(7), &i.to_be_bytes()));
        }
        s
    }

    #[test]
    fn estimates_distinct_keys_within_a_few_percent() {
        for n in [100u64, 10_000, 1_000_000] {
            let e = sketch(0..n).estimate();
            let err = (e - n as f64).abs() / n as f64;
            assert!(err < 0.08, "n={n} estimate={e} err={err}");
        }
    }

    #[test]
    fn repeated_keys_do_not_raise_the_estimate() {
        let a = sketch(0..50_000);
        let mut twice = a.clone();
        twice.union(&sketch(0..50_000));
        assert_eq!(a, twice);
    }

    #[test]
    fn overwrites_are_counted_and_new_keys_are_not() {
        // update-all: two runs with the same 100k keys = 100k older versions
        let (old, new) = (sketch(0..100_000), sketch(0..100_000));
        let mut u = old.clone();
        u.union(&new);
        let dup = overwritten(200_000, &u);
        assert!((85_000..=100_000).contains(&dup), "update-all dup={dup}");
        // insert of new keys: two disjoint runs, no older versions
        let mut u = sketch(0..100_000);
        u.union(&sketch(100_000..200_000));
        assert_eq!(overwritten(200_000, &u), 0, "disjoint runs");
    }

    /// Keys colliding in the 32 bit hash are not overwrites: at 10^9 keys the hash values are 11 % fewer, the
    /// corrected estimate is the key count again (small counts unchanged).
    #[test]
    fn hash_collisions_are_not_counted_as_overwrites() {
        for d in [1e3f64, 1e6, 1e8, 1e9, 3e9] {
            let hashes = HASH_SPACE * -(-d / HASH_SPACE).exp_m1();
            let back = keys_of_hashes(hashes);
            assert!(
                (back - d).abs() / d < 1e-6,
                "d={d} hashes={hashes} back={back}"
            );
        }
        assert!(keys_of_hashes(HASH_SPACE).is_finite());
    }

    #[test]
    fn registers_round_trip_and_reject_out_of_range() {
        let s = sketch(0..1000);
        assert_eq!(Sketch::from_bytes(s.bytes()), Some(s));
        let mut b = [0u8; REGS];
        b[3] = MAX_RANK + 1;
        assert_eq!(Sketch::from_bytes(&b), None);
        assert_eq!(Sketch::from_bytes(&b[..10]), None);
    }
}
