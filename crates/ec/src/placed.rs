// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Classic legacy index placement of a non-identity chunk mapping (spec ec-parity.md 3.2-3.4).
//!
//! The inner code works in shard index space. A placement may permute data and parity independently, preserving
//! all client chunks. [`Placed`] translates between raw chunk indices and the inner code's indices.

use crate::code::Code;
use crate::gf::DecodeError;

#[derive(Clone, Debug)]
pub struct Placed {
    inner: Code,
    /// raw chunk -> inner index (= shard), the completed mapping M'.
    at: Vec<usize>,
    /// inner index -> raw chunk.
    of: Vec<usize>,
}

/// A completed mapping would put a client chunk in a slot the inner encoder overwrites with parity.
pub(crate) fn rewrites_data(mapping: &[u32], k: usize) -> bool {
    mapping[..k].iter().any(|&s| s as usize >= k)
}

impl Placed {
    /// `None` unless `mapping` is a data-preserving permutation of `0..n`.
    pub fn new(inner: Code, mapping: &[u32]) -> Option<Placed> {
        let n = inner.n();
        if mapping.len() != n || rewrites_data(mapping, inner.k()) {
            return None;
        }
        let mut of = vec![usize::MAX; n];
        for (r, &s) in mapping.iter().enumerate() {
            let slot = of.get_mut(s as usize)?;
            if *slot != usize::MAX {
                return None;
            }
            *slot = r;
        }
        Some(Placed {
            inner,
            at: mapping.iter().map(|s| *s as usize).collect(),
            of,
        })
    }

    pub fn inner(&self) -> &Code {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut Code {
        &mut self.inner
    }

    /// Encode parity in shard index order, writing directly into the caller's raw parity buffers.
    pub fn encode(&self, data: &[&[u8]], parity: &mut [&mut [u8]]) {
        let k = self.inner.k();
        let m = self.inner.m();
        assert_eq!(data.len(), k);
        assert_eq!(parity.len(), m);
        let inputs: Vec<&[u8]> = self.of[..k].iter().map(|&r| data[r]).collect();
        let mut outputs: Vec<&mut [u8]> = (0..m).map(|_| &mut [][..]).collect();
        for (j, out) in parity.iter_mut().enumerate() {
            outputs[self.at[k + j] - k] = out;
        }
        self.inner.encode(&inputs, &mut outputs);
    }

    fn to_inner(&self, raws: &[usize]) -> Option<Vec<usize>> {
        raws.iter().map(|r| self.at.get(*r).copied()).collect()
    }

    pub fn decode_into(
        &self,
        have: &[(usize, &[u8])],
        want: &[usize],
        out: &mut [&mut [u8]],
    ) -> Result<(), DecodeError> {
        let h: Vec<(usize, &[u8])> = have
            .iter()
            .map(|(r, b)| self.at.get(*r).map(|s| (*s, *b)))
            .collect::<Option<_>>()
            .ok_or(DecodeError::Unrecoverable)?;
        let w = self.to_inner(want).ok_or(DecodeError::Unrecoverable)?;
        self.inner.decode_into(&h, &w, out)
    }

    pub fn read_set(&self, want: &[usize], avail: &[usize]) -> Option<Vec<usize>> {
        let set = self
            .inner
            .read_set(&self.to_inner(want)?, &self.to_inner(avail)?)?;
        Some(set.iter().map(|s| self.of[*s]).collect())
    }

    #[expect(clippy::type_complexity)]
    pub fn repair_plan(
        &self,
        lost: usize,
        avail: &[usize],
    ) -> Option<(Vec<usize>, Vec<(usize, usize)>)> {
        let (h, ranges) = self
            .inner
            .repair_plan(*self.at.get(lost)?, &self.to_inner(avail)?)?;
        Some((h.iter().map(|s| self.of[*s]).collect(), ranges))
    }

    pub fn repair(
        &self,
        lost: usize,
        helpers: &[(usize, &[u8])],
        out: &mut [u8],
    ) -> Result<(), DecodeError> {
        let h: Vec<(usize, &[u8])> = helpers
            .iter()
            .map(|(r, b)| self.at.get(*r).map(|s| (*s, *b)))
            .collect::<Option<_>>()
            .ok_or(DecodeError::Unrecoverable)?;
        let lost = *self.at.get(lost).ok_or(DecodeError::Unrecoverable)?;
        self.inner.repair(lost, &h, out)
    }
}
