// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! SnapContext and SnapSet (spec replication.md 5.2, 5.3).

use crate::interval::IntervalSet;
use denc::types::SnapId;
use denc::{BufMut, Decode, Decoder, Encode, Encoder, Result};
use std::collections::BTreeMap;

/// SnapContext: raw `u64 seq` + `vec<u64> snaps` (no envelope, verified with ceph-dencoder).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapContext {
    pub seq: u64,
    /// Descending.
    pub snaps: Vec<u64>,
}

impl SnapContext {
    /// Valid iff seq <= MAXSNAP, snaps strictly descending, no zero, snaps[0] <= seq.
    pub fn is_valid(&self) -> bool {
        if self.seq > SnapId::MAXSNAP.0 || self.snaps.contains(&0) {
            return false;
        }
        if self.snaps.first().is_some_and(|&s| s > self.seq) {
            return false;
        }
        self.snaps.windows(2).all(|w| w[0] > w[1])
    }
}

impl Encode for SnapContext {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.u64(self.seq)?;
        self.snaps.encode(e)
    }
}
impl<'a> Decode<'a> for SnapContext {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        Ok(SnapContext {
            seq: d.u64()?,
            snaps: Vec::<u64>::decode(d)?,
        })
    }
}

/// SnapSet (xattr `snapset` on heads; ENV v3 compat 2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapSet {
    pub seq: u64,
    /// Clone ids ascending.
    pub clones: Vec<SnapId>,
    pub clone_overlap: BTreeMap<SnapId, IntervalSet>,
    pub clone_size: BTreeMap<SnapId, u64>,
    /// Per clone: the snaps it serves, descending (v >= 3; empty map when decoded from v2).
    pub clone_snaps: BTreeMap<SnapId, Vec<SnapId>>,
}

impl SnapSet {
    pub const STRUCT_V: u8 = 3;
    pub const STRUCT_COMPAT: u8 = 2;

    /// `should_whiteout`: clones exist, or the snap context would create one.
    pub fn should_whiteout(&self, snapc: &SnapContext) -> bool {
        !self.clones.is_empty() || snapc.snaps.first().is_some_and(|&s| s > self.seq)
    }

    /// The unique bytes of clone `c`: `clone_size[c] - |clone_overlap[c]|`, the bytes it no longer shares with the next
    /// newer object (spec replication.md 5.4 "Stats of clones"); 0 for a clone this SnapSet does not list. The overlap is
    /// clamped to the clone's size, so media that grew after the clone counts it whole.
    pub fn clone_bytes(&self, c: SnapId) -> u64 {
        let size = self.clone_size.get(&c).copied().unwrap_or(0);
        let shared = self.clone_overlap.get(&c).map_or(0, crate::interval::total);
        size.saturating_sub(shared)
    }

    /// [`SnapSet::clone_bytes`] over every clone this SnapSet lists.
    pub fn clones_bytes(&self) -> u64 {
        self.clones
            .iter()
            .fold(0u64, |n, c| n.saturating_add(self.clone_bytes(*c)))
    }
}

/// Bytes a head counts in the PG's `num_bytes`: its `oi.size`; a whiteout head holds no data (spec replication.md 5.4).
pub fn head_bytes(oi: Option<&crate::ObjectInfo>) -> u64 {
    oi.filter(|o| !o.is_whiteout()).map_or(0, |o| o.size)
}

/// One object's share of the PG's logical stats (spec replication.md 5.4): its head plus its clones.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjStat {
    /// `num_bytes`: head size plus the clones' unique bytes.
    pub bytes: u64,
    /// `num_object_clones`: the clones the SnapSet lists.
    pub clones: u64,
}

/// Signed change of the PG's `num_bytes` and `num_object_clones` one accepted write or trim step causes (adr 0781).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatDelta {
    pub bytes: i64,
    pub clones: i64,
}

/// The PG's stats share of one object. The counter of every transition and the scrub's recount both derive the value
/// from this one rule.
pub fn obj_stat(oi: Option<&crate::ObjectInfo>, ss: &SnapSet) -> ObjStat {
    ObjStat {
        bytes: head_bytes(oi).saturating_add(ss.clones_bytes()),
        clones: ss.clones.len() as u64,
    }
}

/// `new - old`, each field clamped at `i64::MAX` instead of wrapping.
pub fn stat_delta(new: ObjStat, old: ObjStat) -> StatDelta {
    let d = |n: u64, o: u64| n.min(i64::MAX as u64) as i64 - o.min(i64::MAX as u64) as i64;
    StatDelta {
        bytes: d(new.bytes, old.bytes),
        clones: d(new.clones, old.clones),
    }
}

impl Encode for SnapSet {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.versioned(Self::STRUCT_V, Self::STRUCT_COMPAT, |e| {
            e.u64(self.seq)?;
            e.u8(1)?; // head_exists (legacy)
            e.u32(0)?; // legacy snaps
            self.clones.encode(e)?;
            self.clone_overlap.encode(e)?;
            self.clone_size.encode(e)?;
            self.clone_snaps.encode(e)
        })
    }
}
impl<'a> Decode<'a> for SnapSet {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        d.versioned_min(2, Self::STRUCT_V, |d, v| {
            let seq = d.u64()?;
            let _head_exists = d.u8()?;
            let _legacy_snaps = Vec::<SnapId>::decode(d)?;
            let clones = Vec::<SnapId>::decode(d)?;
            let clone_overlap = BTreeMap::decode(d)?;
            let clone_size = BTreeMap::decode(d)?;
            let clone_snaps = if v >= 3 {
                BTreeMap::decode(d)?
            } else {
                BTreeMap::new()
            };
            Ok(SnapSet {
                seq,
                clones,
                clone_overlap,
                clone_size,
                clone_snaps,
            })
        })
    }
}
