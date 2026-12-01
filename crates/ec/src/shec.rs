// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! shec: shingled, non-MDS erasure code over GF(2^8) (spec ec-shec.md, w=8) and over GF(2^16) / GF(2^32)
//! (spec ec-parity.md 6, words little-endian).
//!
//! Parity row r keeps the reed_sol_van values of a cyclic window of data columns, the rest is zero. Recoverability
//! is per erasure pattern; [`ShecCodec::min_set`] is the minimum_to_decode search of the spec (section 5.2) and
//! doubles as the recoverability predicate (want = all chunks). The matrix construction, the search and the region
//! kernels are shared by both codecs through the code's field (`gf::Field`: GF(2^8), GF(2^16), GF(2^32), each with
//! its own split tables), so the w=8 path keeps its nibble/SIMD kernel and the wide paths their word kernels.

use crate::gf::{
    DecodeError, Field, Gf8, Kind, Nib, coding_matrix, decode_coefficients, invert_matrix, nib,
    van_matrix,
};
use crate::wide::{Field as WideField, Tab};

/// Spec limits: `k >= m >= c >= 1`, `k <= 12`, `k + m <= 20`.
pub fn params_ok(k: usize, m: usize, c: usize) -> bool {
    c >= 1 && m >= c && k >= m && k <= 12 && k + m <= 20
}

#[derive(Clone, Debug)]
pub struct ShecCodec {
    k: usize,
    m: usize,
    /// (m1, c1) of the chosen split (0, 0 = one group).
    split: (usize, usize),
    mat: Vec<u8>,
    tabs: Vec<Nib>,
}

/// shec over GF(2^16) / GF(2^32): the same matrix and search in the wide field, region kernels on w-bit words.
#[derive(Clone, Debug)]
pub struct ShecWideCodec {
    f: WideField,
    k: usize,
    m: usize,
    /// (m1, c1) of the chosen split (0, 0 = one group).
    split: (usize, usize),
    mat: Vec<u32>,
    tabs: Vec<Tab>,
}

/// Solve plan of the search: equations `rows` (chunk ids, ascending) over unknown data chunks `cols` (ascending),
/// `inv` = inverse of the square system (row-major `cols x rows`); empty when nothing is to solve.
struct Plan<E> {
    rows: Vec<usize>,
    cols: Vec<usize>,
    inv: Vec<E>,
}

/// Rows `first..first+mm` of the result take the window of group parameters `(mm, cc)` from `base`.
fn mask_group<E: Copy + From<u8>>(
    mat: &mut [E],
    base: &[E],
    k: usize,
    first: usize,
    mm: usize,
    cc: usize,
) {
    for rr in 0..mm {
        let lo = rr * k / mm % k;
        let hi = (rr + cc) * k / mm % k;
        let row = first + rr;
        for j in 0..k {
            let inside = lo == hi || (j + k - lo) % k < (hi + k - lo) % k;
            mat[row * k + j] = if inside {
                base[row * k + j]
            } else {
                E::from(0)
            };
        }
    }
}

/// Score (integer, spec 3.4) of the split `(m1, c1)`.
fn score(k: usize, m: usize, c: usize, m1: usize, c1: usize) -> usize {
    let mut best = vec![100_000_000usize; k];
    let mut s = 0;
    for (mm, cc) in [(m1, c1), (m - m1, c - c1)] {
        for rr in 0..mm {
            let a = rr * k / mm;
            let b = (rr + cc) * k / mm;
            let span = b - a;
            s += span;
            let (lo, hi) = (a % k, b % k);
            let mut col = lo;
            loop {
                best[col] = best[col].min(span);
                col = (col + 1) % k;
                if col == hi {
                    break;
                }
            }
        }
    }
    s + best.iter().sum::<usize>()
}

/// Valid split candidates `(c1, m1, score)` of technique multiple, in search order.
pub fn split_candidates(k: usize, m: usize, c: usize) -> Vec<(usize, usize, usize)> {
    let mut v = Vec::new();
    for c1 in 0..=c / 2 {
        for m1 in 0..=m {
            let (c2, m2) = (c - c1, m - m1);
            if m1 < c1
                || m2 < c2
                || (m1 == 0 && c1 != 0)
                || (m2 == 0 && c2 != 0)
                || (m1 != 0 && c1 == 0)
                || (m2 != 0 && c2 == 0)
            {
                continue;
            }
            v.push((c1, m1, score(k, m, c, m1, c1)));
        }
    }
    v
}

/// Chosen `(m1, c1)` of the split search (spec 3.4): earliest candidate of the strictly smallest score.
fn choose_split(k: usize, m: usize, c: usize, single: bool) -> Option<(usize, usize)> {
    if single {
        return Some((0, 0));
    }
    let mut best: Option<(usize, usize, usize)> = None;
    for (c1, m1, s) in split_candidates(k, m, c) {
        if best.is_none_or(|b| s < b.2) {
            best = Some((c1, m1, s));
        }
    }
    let b = best?;
    Some((b.1, b.0))
}

/// Search of spec 5.2 on `want` (expanded in place) and `av` (both length n) in the field `f`.
fn search<F: Field>(
    f: &F,
    k: usize,
    m: usize,
    mat: &[F::E],
    want: &mut [bool],
    av: &[bool],
) -> Option<Plan<F::E>> {
    let zero = F::E::from(0);
    for r in 0..m {
        if want[k + r] && !av[k + r] {
            for j in 0..k {
                if mat[r * k + j] != zero {
                    want[j] = true;
                }
            }
        }
    }
    let (mut mindup, mut minp) = (k + 1, k + 1);
    let mut plan = Plan {
        rows: Vec::new(),
        cols: Vec::new(),
        inv: Vec::new(),
    };
    for pp in 0u32..1 << m {
        let ek = pp.count_ones() as usize;
        if ek > minp || (0..m).any(|r| pp >> r & 1 == 1 && !av[k + r]) {
            continue;
        }
        let mut rows = vec![false; k + m];
        let mut cols = vec![false; k];
        for j in 0..k {
            cols[j] = want[j] && !av[j];
        }
        for r in 0..m {
            if pp >> r & 1 == 0 {
                continue;
            }
            rows[k + r] = true;
            for j in 0..k {
                if mat[r * k + j] != zero {
                    cols[j] = true;
                    if av[j] {
                        rows[j] = true;
                    }
                }
            }
        }
        let rl: Vec<usize> = (0..k + m).filter(|i| rows[*i]).collect();
        let cl: Vec<usize> = (0..k).filter(|j| cols[*j]).collect();
        if rl.len() != cl.len() {
            continue;
        }
        let dup = rl.len();
        if dup == 0 {
            mindup = 0;
            plan = Plan {
                rows: rl,
                cols: cl,
                inv: Vec::new(),
            };
            break;
        }
        if dup < mindup {
            let mut a = vec![zero; dup * dup];
            for (i, &id) in rl.iter().enumerate() {
                for (jj, &q) in cl.iter().enumerate() {
                    a[i * dup + jj] = if id < k {
                        F::E::from(u8::from(id == q))
                    } else {
                        mat[(id - k) * k + q]
                    };
                }
            }
            if let Some(inv) = invert_matrix(f, &a, dup) {
                mindup = dup;
                minp = ek;
                plan = Plan {
                    rows: rl,
                    cols: cl,
                    inv,
                };
            }
        }
    }
    (mindup != k + 1).then_some(plan)
}

/// minimum_to_decode (spec 5.2/5.1) in the field `f`: the sorted raw chunks to read to obtain `want` from `avail`;
/// `None` when impossible (or an index is out of range). Never reads a wanted chunk that decoding can recompute.
fn min_set_core<F: Field>(
    f: &F,
    k: usize,
    m: usize,
    mat: &[F::E],
    want: &[usize],
    avail: &[usize],
) -> Option<Vec<usize>> {
    let n = k + m;
    if want.iter().chain(avail).any(|&i| i >= n) {
        return None;
    }
    let (mut w, mut av) = (vec![false; n], vec![false; n]);
    want.iter().for_each(|&i| w[i] = true);
    avail.iter().for_each(|&i| av[i] = true);
    let orig = w.clone();
    let plan = search(f, k, m, mat, &mut w, &av)?;
    let mut set = vec![false; n];
    plan.rows.iter().for_each(|&i| set[i] = true);
    for j in 0..k {
        if w[j] && av[j] {
            set[j] = true;
        }
    }
    for r in 0..m {
        let p = k + r;
        if orig[p] && av[p] && (0..k).any(|j| mat[r * k + j] != F::E::from(0) && !w[j]) {
            set[p] = true;
        }
    }
    Some((0..n).filter(|i| set[*i]).collect())
}

/// `dst ^= c * src` through the field's region kernel, with the zero/one fast paths both codecs share.
#[inline]
fn acc<F: Field>(f: &F, dst: &mut [u8], src: &[u8], c: F::E, t: &F::Tab) {
    if c == F::E::from(0) {
        return;
    }
    if c == F::E::from(1) {
        dst.iter_mut().zip(src).for_each(|(d, s)| *d ^= *s);
        return;
    }
    f.acc(dst, src, c, t);
}

/// A code's region-kernel inputs: the field, `k`, `m` and the m x k coefficient matrix with one split table per
/// coefficient.
struct Coding<'a, F: Field> {
    f: &'a F,
    k: usize,
    m: usize,
    mat: &'a [F::E],
    tabs: &'a [F::Tab],
}

/// Region encode of both codecs: `parity[r] = sum_j mat[r*k+j] * data[j]` over whole words (spec ec-shec.md 4).
/// `Err(BadLen)` when the regions differ in length or are not a multiple of the code alignment
/// [`Field::unit`](crate::gf::Field::unit) — a word or alignment tail is never dropped silently.
fn encode_regions<F: Field>(
    f: &F,
    k: usize,
    mat: &[F::E],
    tabs: &[F::Tab],
    data: &[&[u8]],
    parity: &mut [&mut [u8]],
) -> Result<(), DecodeError> {
    let len = data.first().map_or(0, |d| d.len());
    if data.iter().any(|d| d.len() != len)
        || parity.iter().any(|p| p.len() != len)
        || !len.is_multiple_of(f.unit())
    {
        return Err(DecodeError::BadLen);
    }
    // blocks that stay in L1; BLK is a multiple of every code unit, so no block splits a word
    const BLK: usize = 16 << 10;
    let mut off = 0;
    while off < len {
        let end = (off + BLK).min(len);
        for (r, p) in parity.iter_mut().enumerate() {
            let dst = &mut p[off..end];
            dst.fill(0);
            for (j, d) in data.iter().enumerate() {
                let i = r * k + j;
                acc(f, dst, &d[off..end], mat[i], &tabs[i]);
            }
        }
        off = end;
    }
    Ok(())
}

/// Rebuild `want[i]` into `out[i]` from `have` (spec ec-shec.md 5), shared by both codecs. One split table per plan
/// coefficient serves every chunk of the call.
fn decode_regions<F: Field>(
    c: &Coding<'_, F>,
    have: &[(usize, &[u8])],
    want: &[usize],
    out: &mut [&mut [u8]],
) -> Result<(), DecodeError> {
    let (f, k, m, mat, tabs) = (c.f, c.k, c.m, c.mat, c.tabs);
    let n = k + m;
    if out.len() != want.len() {
        return Err(DecodeError::Unrecoverable);
    }
    let len = have.first().map_or(0, |h| h.1.len());
    if have.iter().any(|h| h.1.len() != len)
        || out.iter().any(|o| o.len() != len)
        || !len.is_multiple_of(f.unit())
    {
        return Err(DecodeError::BadLen);
    }
    if have
        .iter()
        .map(|h| h.0)
        .chain(want.iter().copied())
        .any(|i| i >= n)
    {
        return Err(DecodeError::Unrecoverable);
    }
    let mut src: Vec<Option<&[u8]>> = vec![None; n];
    have.iter().for_each(|h| src[h.0] = Some(h.1));
    let av: Vec<bool> = src.iter().map(|s| s.is_some()).collect();
    let mut erased = vec![false; n];
    want.iter()
        .filter(|&&c| !av[c])
        .for_each(|&c| erased[c] = true);
    let plan = if erased.iter().any(|e| *e) {
        search(f, k, m, mat, &mut erased, &av).ok_or(DecodeError::Unrecoverable)?
    } else {
        Plan {
            rows: Vec::new(),
            cols: Vec::new(),
            inv: Vec::new(),
        }
    };
    let dup = plan.rows.len();
    // recovered data chunks; the plan coefficients' tables are built once for all of them
    let ptabs: Vec<F::Tab> = plan.inv.iter().map(|&c| f.tab(c)).collect();
    let mut rec: Vec<Option<Vec<u8>>> = vec![None; k];
    for (pos, &q) in plan.cols.iter().enumerate() {
        if av[q] {
            continue;
        }
        let mut buf = vec![0u8; len];
        for (i, &id) in plan.rows.iter().enumerate() {
            let s = src[id].ok_or(DecodeError::Unrecoverable)?;
            let x = pos * dup + i;
            acc(f, &mut buf, s, plan.inv[x], &ptabs[x]);
        }
        rec[q] = Some(buf);
    }
    for (&wc, o) in want.iter().zip(out.iter_mut()) {
        if let Some(s) = src[wc] {
            o.copy_from_slice(s);
        } else if wc < k {
            o.copy_from_slice(rec[wc].as_deref().ok_or(DecodeError::Unrecoverable)?);
        } else {
            o.fill(0);
            let row = (wc - k) * k;
            for j in 0..k {
                let i = row + j;
                if mat[i] == F::E::from(0) {
                    continue;
                }
                let d = src[j]
                    .or(rec[j].as_deref())
                    .ok_or(DecodeError::Unrecoverable)?;
                acc(f, o, d, mat[i], &tabs[i]);
            }
        }
    }
    Ok(())
}

impl ShecCodec {
    /// `None` outside the spec's parameter rules (or `w != 8`).
    pub fn try_new(k: usize, m: usize, c: usize, single: bool, w: usize) -> Option<ShecCodec> {
        if w != 8 || !params_ok(k, m, c) {
            return None;
        }
        let base = if k == 1 {
            vec![1; m]
        } else {
            coding_matrix(Kind::JerVan, k, m)
        };
        let (m1, c1) = choose_split(k, m, c, single)?;
        let mut mat = vec![0u8; m * k];
        if m1 > 0 {
            mask_group(&mut mat, &base, k, 0, m1, c1);
        }
        mask_group(&mut mat, &base, k, m1, m - m1, c - c1);
        let tabs = mat.iter().map(|x| nib(*x)).collect();
        Some(ShecCodec {
            k,
            m,
            split: (m1, c1),
            mat,
            tabs,
        })
    }

    pub fn k(&self) -> usize {
        self.k
    }
    pub fn m(&self) -> usize {
        self.m
    }
    /// Chosen `(m1, c1)`.
    pub fn split(&self) -> (usize, usize) {
        self.split
    }
    /// The m x k coding matrix (zeros outside the shingles).
    pub fn matrix(&self) -> &[u8] {
        &self.mat
    }
    /// Chunk alignment in bytes (spec ec-shec.md 2: `w * 4` for w = 8).
    pub fn unit(&self) -> usize {
        Gf8.unit()
    }

    /// parity[r] = sum_j M[r][j] * data[j]; zero coefficients are skipped. `Err(BadLen)` when the regions differ in
    /// length or are not a multiple of [`unit`](Self::unit).
    pub fn encode(&self, data: &[&[u8]], parity: &mut [&mut [u8]]) -> Result<(), DecodeError> {
        assert_eq!(data.len(), self.k);
        assert_eq!(parity.len(), self.m);
        encode_regions(&Gf8, self.k, &self.mat, &self.tabs, data, parity)
    }

    /// minimum_to_decode (spec 5.2/5.1): the sorted raw chunks to read to obtain `want` from `avail`; `None` when
    /// impossible (or an index is out of range). Never reads a wanted chunk that decoding can recompute.
    pub fn min_set(&self, want: &[usize], avail: &[usize]) -> Option<Vec<usize>> {
        min_set_core(&Gf8, self.k, self.m, &self.mat, want, avail)
    }

    /// Decode coefficients of the raw chunks `want` over the raw chunks `have` (a size-k information set of this
    /// shingled code, which is not MDS): row-major `want.len() x k`, `None` when `have` is not an information set or an
    /// index is out of range (spec ec-parity.md 9.2: a plane may have no decodable complement).
    pub fn decode_matrix(&self, have: &[usize], want: &[usize]) -> Option<Vec<u8>> {
        decode_coefficients(self.k, self.k + self.m, have, want, |raw, out| {
            out.fill(0);
            if raw < self.k {
                out[raw] = 1;
            } else {
                out.copy_from_slice(
                    &self.mat[(raw - self.k) * self.k..(raw - self.k + 1) * self.k],
                );
            }
        })
    }

    /// Peering predicate: every chunk can be rebuilt from the chunks `avail`.
    pub fn recoverable(&self, avail: &[usize]) -> bool {
        let all: Vec<usize> = (0..self.k + self.m).collect();
        self.min_set(&all, avail).is_some()
    }

    /// Rebuild `want[i]` into `out[i]` from `have` (the set of [`min_set`](Self::min_set), or any set the search
    /// accepts for the erased wanted chunks).
    pub fn decode_into(
        &self,
        have: &[(usize, &[u8])],
        want: &[usize],
        out: &mut [&mut [u8]],
    ) -> Result<(), DecodeError> {
        decode_regions(
            &Coding {
                f: &Gf8,
                k: self.k,
                m: self.m,
                mat: &self.mat,
                tabs: &self.tabs,
            },
            have,
            want,
            out,
        )
    }
}

impl ShecWideCodec {
    /// `None` outside the spec's parameter rules (or `w` not 16 / 32).
    pub fn try_new(k: usize, m: usize, c: usize, single: bool, w: u32) -> Option<ShecWideCodec> {
        if !matches!(w, 16 | 32) || !params_ok(k, m, c) {
            return None;
        }
        let f = WideField::new(w);
        let base = van_matrix(&f, k, m);
        let (m1, c1) = choose_split(k, m, c, single)?;
        let mut mat = vec![0u32; m * k];
        if m1 > 0 {
            mask_group(&mut mat, &base, k, 0, m1, c1);
        }
        mask_group(&mut mat, &base, k, m1, m - m1, c - c1);
        let tabs = mat.iter().map(|&x| f.tab(x)).collect();
        Some(ShecWideCodec {
            f,
            k,
            m,
            split: (m1, c1),
            mat,
            tabs,
        })
    }

    pub fn k(&self) -> usize {
        self.k
    }
    pub fn m(&self) -> usize {
        self.m
    }
    /// Chosen `(m1, c1)`.
    pub fn split(&self) -> (usize, usize) {
        self.split
    }
    /// The m x k coding matrix (zeros outside the shingles).
    pub fn matrix(&self) -> &[u32] {
        &self.mat
    }
    /// Chunk alignment in bytes (spec ec-shec.md 2: `w * 4` for a w-bit code). Region lengths must be a multiple.
    pub fn unit(&self) -> usize {
        self.f.unit()
    }

    /// parity[r] = sum_j M[r][j] * data[j]; zero coefficients are skipped. `Err(BadLen)` when the regions differ in
    /// length or are not a multiple of [`unit`](Self::unit) (a word or alignment tail is never dropped silently).
    pub fn encode(&self, data: &[&[u8]], parity: &mut [&mut [u8]]) -> Result<(), DecodeError> {
        assert_eq!(data.len(), self.k);
        assert_eq!(parity.len(), self.m);
        encode_regions(&self.f, self.k, &self.mat, &self.tabs, data, parity)
    }

    /// minimum_to_decode (spec 5.2/5.1), as [`ShecCodec::min_set`] but in the wide field.
    pub fn min_set(&self, want: &[usize], avail: &[usize]) -> Option<Vec<usize>> {
        min_set_core(&self.f, self.k, self.m, &self.mat, want, avail)
    }

    /// Peering predicate: every chunk can be rebuilt from the chunks `avail`.
    pub fn recoverable(&self, avail: &[usize]) -> bool {
        let all: Vec<usize> = (0..self.k + self.m).collect();
        self.min_set(&all, avail).is_some()
    }

    /// Rebuild `want[i]` into `out[i]` from `have`, as [`ShecCodec::decode_into`] but on w-bit words.
    pub fn decode_into(
        &self,
        have: &[(usize, &[u8])],
        want: &[usize],
        out: &mut [&mut [u8]],
    ) -> Result<(), DecodeError> {
        decode_regions(
            &Coding {
                f: &self.f,
                k: self.k,
                m: self.m,
                mat: &self.mat,
                tabs: &self.tabs,
            },
            have,
            want,
            out,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(k: usize, m: usize, c: usize, single: bool) -> ShecCodec {
        ShecCodec::try_new(k, m, c, single, 8).unwrap()
    }

    fn wide(k: usize, m: usize, c: usize, single: bool, w: u32) -> ShecWideCodec {
        ShecWideCodec::try_new(k, m, c, single, w).unwrap()
    }

    #[test]
    fn matrices_spec() {
        let cases: &[(usize, usize, usize, bool, &[u8])] = &[
            (
                4,
                3,
                2,
                false,
                &[1, 1, 1, 1, 1, 0xD9, 0, 0, 0, 0, 0x8F, 0xC8],
            ),
            (
                4,
                3,
                2,
                true,
                &[1, 1, 0, 0, 0, 0xD9, 0x5C, 0xAC, 1, 0, 0x8F, 0xC8],
            ),
            (
                6,
                4,
                3,
                false,
                &[
                    1, 1, 1, 0, 0, 0, 0, 0, 0, 0xAC, 0x52, 0xC8, 1, 0xA6, 0xC4, 0xEE, 0x53, 0x92,
                    1, 0x7B, 0xF5, 0x8F, 0xF4, 0x8E,
                ],
            ),
            (
                6,
                4,
                3,
                true,
                &[
                    1, 1, 1, 1, 0, 0, 0, 0xE1, 0x97, 0xAC, 0x52, 0xC8, 1, 0, 0, 0xEE, 0x53, 0x92,
                    1, 0x7B, 0xF5, 0, 0xF4, 0x8E,
                ],
            ),
            (3, 2, 1, false, &[1, 0, 0, 0, 0xF5, 0xF4]),
            (3, 2, 2, false, &[1, 1, 1, 1, 0xF5, 0xF4]),
            (4, 2, 2, false, &[1, 1, 1, 1, 1, 0x46, 0x8F, 0xC8]),
            (5, 2, 1, false, &[1, 1, 0, 0, 0, 0, 0, 0x52, 0xF5, 0xA7]),
            (1, 1, 1, false, &[1]),
            (4, 1, 1, false, &[1, 1, 1, 1]),
        ];
        for (k, m, c, single, want) in cases {
            assert_eq!(
                mk(*k, *m, *c, *single).matrix(),
                *want,
                "{k},{m},{c},{single}"
            );
        }
    }

    #[test]
    fn split_search() {
        let t = |k, m, c| split_candidates(k, m, c);
        assert_eq!(t(4, 3, 2), [(0, 0, 18), (1, 1, 16), (1, 2, 16)]);
        assert_eq!(
            t(6, 4, 3).iter().map(|x| x.2).collect::<Vec<_>>()[..3],
            [42, 42, 36]
        );
        // (k,m,c) -> (m1,c1) chosen
        let table: &[(usize, usize, usize, usize, usize)] = &[
            (1, 1, 1, 0, 0),
            (2, 1, 1, 0, 0),
            (4, 1, 1, 0, 0),
            (3, 2, 1, 0, 0),
            (5, 2, 1, 0, 0),
            (7, 2, 1, 0, 0),
            (3, 2, 2, 0, 0),
            (4, 2, 2, 0, 0),
            (3, 3, 2, 1, 1),
            (4, 3, 2, 1, 1),
            (6, 3, 2, 1, 1),
            (8, 3, 2, 1, 1),
            (6, 4, 2, 1, 1),
            (8, 4, 2, 1, 1),
            (9, 4, 2, 1, 1),
            (6, 4, 3, 2, 1),
            (8, 4, 3, 2, 1),
            (9, 5, 3, 3, 1),
            (12, 7, 4, 4, 1),
        ];
        for &(k, m, c, m1, c1) in table {
            assert_eq!(mk(k, m, c, false).split(), (m1, c1), "{k},{m},{c}");
            assert_eq!(mk(k, m, c, true).split(), (0, 0));
        }
    }

    #[test]
    fn param_rules() {
        let ok = |k, m, c| ShecCodec::try_new(k, m, c, false, 8).is_some();
        assert!(ok(4, 3, 2) && ok(1, 1, 1) && ok(12, 8, 8));
        assert!(!ok(0, 1, 1) && !ok(4, 0, 1) && !ok(4, 3, 0) && !ok(4, 3, 4) && !ok(13, 3, 2));
        assert!(!ok(12, 9, 2) && !ok(3, 4, 2));
        assert!(ShecCodec::try_new(4, 3, 2, false, 16).is_none());
    }

    #[test]
    fn encode_known_answer() {
        // spec 4: data bytes 01,02,03,04 -> parity 04, AE, 8B
        let s = mk(4, 3, 2, false);
        let d: Vec<Vec<u8>> = (1..=4u8).map(|x| vec![x; 64]).collect();
        let dr: Vec<&[u8]> = d.iter().map(|v| &v[..]).collect();
        let mut p = vec![vec![0u8; 64]; 3];
        let mut pr: Vec<&mut [u8]> = p.iter_mut().map(|v| &mut v[..]).collect();
        s.encode(&dr, &mut pr).unwrap();
        assert_eq!([p[0][63], p[1][0], p[2][17]], [4, 0xAE, 0x8B]);
    }

    #[test]
    fn min_sets_spec() {
        let s = mk(4, 3, 2, false);
        let all = |miss: &[usize]| -> Vec<usize> { (0..7).filter(|i| !miss.contains(i)).collect() };
        let ms = |want: &[usize], miss: &[usize]| s.min_set(want, &all(miss));
        assert_eq!(ms(&[0], &[0]), Some(vec![1, 5]));
        assert_eq!(ms(&[0, 1], &[0, 1]), Some(vec![2, 3, 4, 5]));
        assert_eq!(ms(&[0, 2], &[0, 2]), Some(vec![1, 3, 4, 5]));
        assert_eq!(ms(&[0, 1, 2], &[0, 1, 2]), Some(vec![3, 4, 5, 6]));
        assert_eq!(ms(&[4], &[4]), Some(vec![0, 1, 2, 3]));
        assert_eq!(ms(&[5], &[5]), Some(vec![0, 1]));
        assert_eq!(ms(&[0, 5], &[0, 5]), Some(vec![1, 2, 3, 4]));
        assert_eq!(ms(&[0, 4], &[0]), Some(vec![1, 4, 5]));
        assert_eq!(ms(&[5], &[]), Some(vec![5]));
        assert_eq!(ms(&[0, 1, 5], &[]), Some(vec![0, 1]));
        assert_eq!(ms(&[], &[0]), Some(vec![]));
        // recoverability examples
        assert!(s.recoverable(&all(&[0, 1, 2])));
        assert!(!s.recoverable(&all(&[0, 1, 2, 3])));
        assert!(!s.recoverable(&all(&[0, 1, 4])));
        assert!(!s.recoverable(&all(&[0, 1, 2, 4])));
        assert_eq!(s.min_set(&[7], &[0]), None);
        let s = mk(6, 4, 3, false);
        let all =
            |miss: &[usize]| -> Vec<usize> { (0..10).filter(|i| !miss.contains(i)).collect() };
        assert_eq!(s.min_set(&[0], &all(&[0])), Some(vec![1, 2, 6]));
        assert_eq!(s.min_set(&[3], &all(&[3])), Some(vec![4, 5, 7]));
        assert_eq!(
            s.min_set(&[0, 1], &all(&[0, 1])),
            Some(vec![2, 3, 4, 5, 6, 8])
        );
        assert_eq!(s.min_set(&[6], &all(&[6])), Some(vec![0, 1, 2]));
    }

    /// Independent rank test: all missing data columns determined by the available parity rows.
    fn rank_recoverable<F: Field>(f: &F, k: usize, m: usize, mat: &[F::E], avail: &[bool]) -> bool {
        let zero = F::E::from(0);
        let unk: Vec<usize> = (0..k).filter(|j| !avail[*j]).collect();
        let mut rows: Vec<Vec<F::E>> = (0..m)
            .filter(|r| avail[k + r])
            .map(|r| unk.iter().map(|&j| mat[r * k + j]).collect())
            .collect();
        for (rank, col) in (0..unk.len()).enumerate() {
            let Some(p) = (rank..rows.len()).find(|&i| rows[i][col] != zero) else {
                return false;
            };
            rows.swap(rank, p);
            let iv = f.inv(rows[rank][col]);
            let prow = rows[rank].clone();
            for (i, row) in rows.iter_mut().enumerate() {
                if i != rank && row[col] != zero {
                    let fac = f.mul(row[col], iv);
                    for (t, p) in row.iter_mut().zip(&prow) {
                        *t = *t ^ f.mul(fac, *p);
                    }
                }
            }
        }
        true
    }

    fn rnd(x: &mut u32) -> u8 {
        *x ^= *x << 13;
        *x ^= *x >> 17;
        *x ^= *x << 5;
        (*x >> 8) as u8
    }

    #[test]
    fn all_patterns_roundtrip() {
        let mut seed = 0x1234_5678u32;
        let cfgs = [
            (4, 3, 2),
            (6, 4, 3),
            (5, 2, 1),
            (3, 2, 2),
            (8, 4, 3),
            (6, 3, 2),
            (4, 4, 3),
        ];
        for (k, m, c) in cfgs {
            for single in [false, true] {
                let s = mk(k, m, c, single);
                let n = k + m;
                let len = 64;
                let data: Vec<Vec<u8>> = (0..k)
                    .map(|_| (0..len).map(|_| rnd(&mut seed)).collect())
                    .collect();
                let mut all = data.clone();
                all.extend((0..m).map(|_| vec![0u8; len]));
                {
                    let d: Vec<&[u8]> = data.iter().map(|v| &v[..]).collect();
                    let mut p: Vec<&mut [u8]> = all[k..].iter_mut().map(|v| &mut v[..]).collect();
                    s.encode(&d, &mut p).unwrap();
                }
                for lost_mask in 0u32..1 << n {
                    let lost: Vec<usize> = (0..n).filter(|i| lost_mask >> i & 1 == 1).collect();
                    let avail: Vec<usize> = (0..n).filter(|i| lost_mask >> i & 1 == 0).collect();
                    let av: Vec<bool> = (0..n).map(|i| lost_mask >> i & 1 == 0).collect();
                    let tag = format!("{k},{m},{c},{single} lost {lost:?}");
                    let ok = rank_recoverable(&Gf8, k, m, s.matrix(), &av);
                    assert_eq!(s.recoverable(&avail), ok, "{tag}");
                    if lost.len() < c {
                        assert!(ok, "durability {tag}");
                    }
                    let set = s.min_set(&lost, &avail);
                    assert_eq!(set.is_some(), ok, "{tag}");
                    if !ok {
                        continue;
                    }
                    let Some(set) = set else { continue };
                    assert!(set.iter().all(|i| av[*i]), "{tag}");
                    let have: Vec<(usize, &[u8])> = set.iter().map(|&i| (i, &all[i][..])).collect();
                    let mut outs = vec![vec![0u8; len]; lost.len()];
                    let mut o: Vec<&mut [u8]> = outs.iter_mut().map(|v| &mut v[..]).collect();
                    s.decode_into(&have, &lost, &mut o)
                        .unwrap_or_else(|e| panic!("{tag} {set:?} {e:?}"));
                    for (i, l) in lost.iter().enumerate() {
                        assert_eq!(outs[i], all[*l], "{tag} chunk {l}");
                    }
                }
            }
        }
    }

    #[test]
    fn partial_wants_decode() {
        // single data erasure, partial reads: want one chunk, read the minimum set, decode
        let mut seed = 99u32;
        let s = mk(6, 4, 3, false);
        let len = 32;
        let data: Vec<Vec<u8>> = (0..6)
            .map(|_| (0..len).map(|_| rnd(&mut seed)).collect())
            .collect();
        let mut all = data.clone();
        all.extend((0..4).map(|_| vec![0u8; len]));
        {
            let d: Vec<&[u8]> = data.iter().map(|v| &v[..]).collect();
            let mut p: Vec<&mut [u8]> = all[6..].iter_mut().map(|v| &mut v[..]).collect();
            s.encode(&d, &mut p).unwrap();
        }
        for w in 0..10 {
            let avail: Vec<usize> = (0..10).filter(|i| *i != w).collect();
            let set = s.min_set(&[w], &avail).unwrap();
            assert!(set.len() < 6 || w >= 6, "{w}: {set:?}");
            let have: Vec<(usize, &[u8])> = set.iter().map(|&i| (i, &all[i][..])).collect();
            let mut out = vec![0u8; len];
            s.decode_into(&have, &[w], &mut [&mut out[..]]).unwrap();
            assert_eq!(out, all[w], "{w}");
        }
    }

    /// The shingle mask and the split search are field independent: a wide code has the byte code's zero pattern and
    /// split, and the plain-XOR shapes (k = 1, m = 1) stay all ones.
    #[test]
    fn wide_matrix_shape() {
        for w in [16u32, 32] {
            for (k, m, c) in [
                (4, 3, 2),
                (6, 4, 3),
                (5, 2, 1),
                (3, 2, 2),
                (1, 1, 1),
                (4, 1, 1),
            ] {
                for single in [false, true] {
                    let b = mk(k, m, c, single);
                    let s = wide(k, m, c, single, w);
                    let tag = format!("{k},{m},{c},{single},w{w}");
                    assert_eq!(s.split(), b.split(), "{tag}");
                    assert_eq!(s.matrix().len(), b.matrix().len(), "{tag}");
                    for (x, y) in s.matrix().iter().zip(b.matrix()) {
                        assert_eq!(*x == 0, *y == 0, "{tag}");
                    }
                    if k == 1 || m == 1 {
                        assert!(s.matrix().iter().all(|&x| x == 1), "{tag}");
                    }
                }
            }
        }
    }

    #[test]
    fn wide_param_rules() {
        let ok = |k, m, c, w| ShecWideCodec::try_new(k, m, c, false, w).is_some();
        assert!(ok(4, 3, 2, 16) && ok(1, 1, 1, 32) && ok(12, 8, 8, 16));
        assert!(!ok(4, 3, 2, 8) && !ok(4, 3, 2, 7) && !ok(4, 3, 2, 64));
        assert!(!ok(0, 1, 1, 16) && !ok(4, 0, 1, 32) && !ok(4, 3, 4, 16));
        assert!(!ok(13, 3, 2, 32) && !ok(12, 9, 2, 16) && !ok(3, 4, 2, 32));
        assert_eq!(wide(4, 3, 2, false, 16).unit(), 64);
        assert_eq!(wide(4, 3, 2, false, 32).unit(), 128);
        assert_eq!(mk(4, 3, 2, false).unit(), 32);
        assert_eq!(wide(4, 3, 2, true, 32).split(), (0, 0));
    }

    /// The read plan depends only on which coefficients are zero, so both fields pick the same chunks.
    #[test]
    fn wide_min_sets_match_byte() {
        for w in [16u32, 32] {
            for (k, m, c) in [(4, 3, 2), (6, 4, 3), (5, 2, 1)] {
                let b = mk(k, m, c, false);
                let s = wide(k, m, c, false, w);
                let n = k + m;
                for mask in 0u32..1 << n {
                    let want: Vec<usize> = (0..n).filter(|i| mask >> i & 1 == 1).collect();
                    let avail: Vec<usize> = (0..n).filter(|i| mask >> i & 1 == 0).collect();
                    let tag = format!("w{w} {k},{m},{c} {mask}");
                    assert_eq!(s.min_set(&want, &avail), b.min_set(&want, &avail), "{tag}");
                    assert_eq!(s.recoverable(&avail), b.recoverable(&avail), "{tag}");
                }
            }
        }
    }

    /// Every erasure pattern of w=16/32: the predicate equals the independent rank test over the wide field, every
    /// pattern of fewer than c losses decodes, and each accepted loss rebuilds the exact chunk bytes.
    #[test]
    fn wide_all_patterns_roundtrip() {
        let mut seed = 0x0BAD_CAFEu32;
        let cfgs = [
            (4, 3, 2),
            (6, 4, 3),
            (5, 2, 1),
            (3, 2, 2),
            (8, 4, 3),
            (4, 2, 2),
        ];
        for w in [16u32, 32] {
            for (k, m, c) in cfgs {
                for single in [false, true] {
                    let s = wide(k, m, c, single, w);
                    let n = k + m;
                    let len = 128;
                    let data: Vec<Vec<u8>> = (0..k)
                        .map(|_| (0..len).map(|_| rnd(&mut seed)).collect())
                        .collect();
                    let mut all = data.clone();
                    all.extend((0..m).map(|_| vec![0u8; len]));
                    {
                        let d: Vec<&[u8]> = data.iter().map(|v| &v[..]).collect();
                        let mut p: Vec<&mut [u8]> =
                            all[k..].iter_mut().map(|v| &mut v[..]).collect();
                        s.encode(&d, &mut p).unwrap();
                    }
                    for lost_mask in 0u32..1 << n {
                        let lost: Vec<usize> = (0..n).filter(|i| lost_mask >> i & 1 == 1).collect();
                        let avail: Vec<usize> =
                            (0..n).filter(|i| lost_mask >> i & 1 == 0).collect();
                        let av: Vec<bool> = (0..n).map(|i| lost_mask >> i & 1 == 0).collect();
                        let tag = format!("w{w} {k},{m},{c},{single} lost {lost:?}");
                        let ok = rank_recoverable(&s.f, k, m, s.matrix(), &av);
                        assert_eq!(s.recoverable(&avail), ok, "{tag}");
                        if lost.len() < c {
                            assert!(ok, "durability {tag}");
                        }
                        let set = s.min_set(&lost, &avail);
                        assert_eq!(set.is_some(), ok, "{tag}");
                        if !ok {
                            continue;
                        }
                        let Some(set) = set else { continue };
                        assert!(set.iter().all(|i| av[*i]), "{tag}");
                        let have: Vec<(usize, &[u8])> =
                            set.iter().map(|&i| (i, &all[i][..])).collect();
                        let mut outs = vec![vec![0u8; len]; lost.len()];
                        let mut o: Vec<&mut [u8]> = outs.iter_mut().map(|v| &mut v[..]).collect();
                        s.decode_into(&have, &lost, &mut o)
                            .unwrap_or_else(|e| panic!("{tag} {set:?} {e:?}"));
                        for (i, l) in lost.iter().enumerate() {
                            assert_eq!(outs[i], all[*l], "{tag} chunk {l}");
                        }
                    }
                }
            }
        }
    }

    /// Partial wants at w=16/32 (data recovery and the re-encode of an erased wanted parity).
    #[test]
    fn wide_partial_wants_decode() {
        let mut seed = 7u32;
        for w in [16u32, 32] {
            let s = wide(6, 4, 3, false, w);
            let len = 128;
            let data: Vec<Vec<u8>> = (0..6)
                .map(|_| (0..len).map(|_| rnd(&mut seed)).collect())
                .collect();
            let mut all = data.clone();
            all.extend((0..4).map(|_| vec![0u8; len]));
            {
                let d: Vec<&[u8]> = data.iter().map(|v| &v[..]).collect();
                let mut p: Vec<&mut [u8]> = all[6..].iter_mut().map(|v| &mut v[..]).collect();
                s.encode(&d, &mut p).unwrap();
            }
            for wc in 0..10 {
                let avail: Vec<usize> = (0..10).filter(|i| *i != wc).collect();
                let set = s.min_set(&[wc], &avail).unwrap();
                assert!(set.len() < 6 || wc >= 6, "w{w} {wc}: {set:?}");
                let have: Vec<(usize, &[u8])> = set.iter().map(|&i| (i, &all[i][..])).collect();
                let mut out = vec![0u8; len];
                s.decode_into(&have, &[wc], &mut [&mut out[..]]).unwrap();
                assert_eq!(out, all[wc], "w{w} chunk {wc}");
            }
        }
    }

    /// Wide decode rejects regions that are not a multiple of the code unit and bad indexes, like the byte codec
    /// rejects bad input.
    #[test]
    fn wide_decode_bad_input() {
        let s = wide(4, 2, 2, false, 32);
        let a = [1u8; 128];
        let mut o = [0u8; 128];
        let have = [(0, &a[..]), (1, &a[..]), (2, &a[..]), (3, &a[..])];
        // 64 bytes are not a multiple of the 128-byte unit of w=32
        let short = [1u8; 64];
        let mut os = [0u8; 64];
        let h64 = [
            (0, &short[..]),
            (1, &short[..]),
            (2, &short[..]),
            (3, &short[..]),
        ];
        assert_eq!(
            s.decode_into(&h64, &[4], &mut [&mut os[..]]),
            Err(DecodeError::BadLen)
        );
        // out/want mismatch, out-of-range survivor and wanted index
        assert_eq!(
            s.decode_into(&have, &[4, 5], &mut [&mut o[..]]),
            Err(DecodeError::Unrecoverable)
        );
        let mut bad = [(0, &a[..]), (1, &a[..]), (2, &a[..]), (9, &a[..])];
        assert_eq!(
            s.decode_into(&bad, &[4], &mut [&mut o[..]]),
            Err(DecodeError::Unrecoverable)
        );
        bad[3].0 = 3;
        assert_eq!(
            s.decode_into(&bad, &[7], &mut [&mut o[..]]),
            Err(DecodeError::Unrecoverable)
        );
        // all data present, wanted parity is recomputed
        s.decode_into(&have, &[4], &mut [&mut o[..]]).unwrap();
        let mut par = vec![vec![0u8; 128]; 2];
        {
            let d: Vec<&[u8]> = (0..4).map(|_| &a[..]).collect();
            let mut p: Vec<&mut [u8]> = par.iter_mut().map(|v| &mut v[..]).collect();
            s.encode(&d, &mut p).unwrap();
        }
        assert_eq!(o[..], par[0][..]);
    }

    /// Encode and decode of both codecs refuse regions that are not a multiple of the code unit
    /// (`w * 4`: 32 for w=8, 64 for w=16, 128 for w=32) and regions of differing lengths; no tail is dropped.
    #[test]
    fn region_unit_guard() {
        macro_rules! check {
            ($code:expr) => {{
                let code = $code;
                let unit = code.unit();
                let (k, m) = (code.k(), code.m());
                for len in [unit, 2 * unit, 3 * unit] {
                    let data = vec![vec![1u8; len]; k];
                    let mut par = vec![vec![0u8; len]; m];
                    let d: Vec<&[u8]> = data.iter().map(|v| &v[..]).collect();
                    let mut p: Vec<&mut [u8]> = par.iter_mut().map(|v| &mut v[..]).collect();
                    assert!(code.encode(&d, &mut p).is_ok(), "unit {unit} len {len}");
                }
                // one unit short, one byte over, two units short
                for len in [unit - 1, unit + 1, 2 * unit - 1] {
                    let data = vec![vec![1u8; len]; k];
                    let mut par = vec![vec![0u8; len]; m];
                    let d: Vec<&[u8]> = data.iter().map(|v| &v[..]).collect();
                    let mut p: Vec<&mut [u8]> = par.iter_mut().map(|v| &mut v[..]).collect();
                    assert_eq!(code.encode(&d, &mut p), Err(DecodeError::BadLen), "{len}");
                }
                // one region of a different length
                let mut ragged = vec![vec![1u8; unit]; k];
                ragged[k - 1] = vec![1u8; 2 * unit];
                let mut par = vec![vec![0u8; unit]; m];
                let d: Vec<&[u8]> = ragged.iter().map(|v| &v[..]).collect();
                let mut p: Vec<&mut [u8]> = par.iter_mut().map(|v| &mut v[..]).collect();
                assert_eq!(code.encode(&d, &mut p), Err(DecodeError::BadLen));
                // same-length decode succeeds; a tail region is refused
                let good = vec![vec![1u8; 2 * unit]; k];
                let have: Vec<(usize, &[u8])> = (0..k).map(|i| (i, &good[i][..])).collect();
                let mut out = vec![vec![0u8; 2 * unit]; m];
                let mut ow: Vec<&mut [u8]> = out.iter_mut().map(|v| &mut v[..]).collect();
                let want: Vec<usize> = (k..k + m).collect();
                assert!(code.decode_into(&have, &want, &mut ow).is_ok());
                let tail = vec![vec![1u8; unit - 1]; k];
                let ht: Vec<(usize, &[u8])> = (0..k).map(|i| (i, &tail[i][..])).collect();
                let mut ot = vec![vec![0u8; unit - 1]; m];
                let mut otw: Vec<&mut [u8]> = ot.iter_mut().map(|v| &mut v[..]).collect();
                assert_eq!(
                    code.decode_into(&ht, &want, &mut otw),
                    Err(DecodeError::BadLen)
                );
            }};
        }
        check!(mk(4, 2, 2, false));
        check!(wide(4, 2, 2, false, 16));
        check!(wide(4, 2, 2, false, 32));
    }

    /// Wide encode equals the spec's per-word matrix product (spec ec-shec.md 4) with the slow field multiply, for
    /// every configuration the codec accepts: an independent check of the split-table kernel on little-endian words.
    #[test]
    fn wide_encode_matches_spec_formula() {
        fn slow_mul(w: u32, a: u32, b: u32) -> u32 {
            <WideField as Field>::mul(&WideField::new(w), a, b)
        }
        let mut seed = 0x5EED_1234u32;
        for w in [16u32, 32] {
            for (k, m, c) in [(4, 3, 2), (6, 4, 3), (5, 2, 1), (3, 2, 2), (1, 1, 1)] {
                for single in [false, true] {
                    let s = wide(k, m, c, single, w);
                    let unit = s.unit();
                    let len = 2 * unit;
                    let data: Vec<Vec<u8>> = (0..k)
                        .map(|_| (0..len).map(|_| rnd(&mut seed)).collect())
                        .collect();
                    let mut par = vec![vec![0u8; len]; m];
                    {
                        let d: Vec<&[u8]> = data.iter().map(|v| &v[..]).collect();
                        let mut p: Vec<&mut [u8]> = par.iter_mut().map(|v| &mut v[..]).collect();
                        s.encode(&d, &mut p).unwrap();
                    }
                    let nb = (w / 8) as usize;
                    let word = |b: &[u8]| -> u32 {
                        b.iter()
                            .enumerate()
                            .fold(0u32, |acc, (i, x)| acc | (u32::from(*x) << (8 * i)))
                    };
                    for (r, praw) in par.iter().enumerate() {
                        for p in (0..len).step_by(nb) {
                            let mut want = 0u32;
                            for (j, d) in data.iter().enumerate() {
                                let coef = s.matrix()[r * k + j];
                                want ^= slow_mul(w, coef, word(&d[p..p + nb]));
                            }
                            assert_eq!(
                                praw[p..p + nb],
                                want.to_le_bytes()[..nb],
                                "w{w} {k},{m},{c},{single} parity {r} word {}",
                                p / nb
                            );
                        }
                    }
                }
            }
        }
    }
}
