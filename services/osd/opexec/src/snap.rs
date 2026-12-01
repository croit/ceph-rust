// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Snapshot target resolution (client-ops.md s8.2 find_object_context).

use crate::exec::load_oi;
use crate::types::ObjState;
use crate::view::ObjView;
use denc::types::{Hobject, SnapId, SpgT};
use opwire::{NOSNAP, SNAPDIR, flag as mflag};
use peering::snaps::Ivs;
use replwire::ObjectInfo;

/// Which object a snapid read/rollback addresses.
#[expect(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum Target {
    Head,
    Clone(Hobject, ObjectInfo),
    /// No such snapshot content (-ENOENT for reads).
    None,
    /// The clone the snap maps to has an object_info that cannot be read or decoded (EIO; repair it, adr 0065).
    Damaged(Hobject),
}

/// Snaps a pool removed, borrowed from the osdmap they live in: the pre-octopus pool field and the map's queue of
/// intervals not yet pruned (a pool without a map has neither).
#[derive(Debug, Clone, Copy, Default)]
pub struct RemovedSnaps<'a> {
    /// The pool's two interval lists: `(pool.removed_snaps, removed_snaps_queue[pool])`.
    lists: [Option<&'a Ivs>; 2],
}

impl<'a> RemovedSnaps<'a> {
    /// Nothing removed (a message that does not read the lists).
    pub const fn empty() -> Self {
        RemovedSnaps {
            lists: [None, None],
        }
    }

    /// The pool's removed snaps as the map holds them: the pool field and the queue.
    pub const fn of(pool: Option<&'a Ivs>, queue: Option<&'a Ivs>) -> Self {
        RemovedSnaps {
            lists: [pool, queue],
        }
    }

    /// Is `snap` removed? An ANY-match over both lists (a union needs no merge for containment).
    pub fn contains(&self, snap: u64) -> bool {
        // `osdmap` intervals are peer data: an interval running past u64::MAX keeps its upper end (never wraps).
        self.lists
            .iter()
            .flatten()
            .any(|s| peering::snaps::iv_contains(s, snap))
    }

    /// Both lists as one interval set (the trimmer plans a step against the union).
    pub fn union(&self) -> Ivs {
        let mut u = Ivs::new();
        for (s, l) in self.lists.iter().flatten().flat_map(|s| s.iter()) {
            peering::snaps::iv_insert(&mut u, *s, *l);
        }
        u
    }
}

/// `Err` = EIO (positive errno).
pub fn resolve_snap<V: ObjView>(
    v: &V,
    spg: SpgT,
    head: &Hobject,
    pre: &ObjState,
    snapid: u64,
    flags: u32,
    removed: &RemovedSnaps<'_>,
) -> Result<Target, i32> {
    if snapid == NOSNAP || snapid == SNAPDIR {
        return Ok(Target::Head);
    }
    if pre.oi.is_none() && pre.ss.clones.is_empty() {
        return Ok(Target::None);
    }
    let ss = &pre.ss;
    if flags & mflag::MAP_SNAP_CLONE != 0 {
        if snapid > ss.seq {
            return Ok(Target::Head);
        }
        if !ss.clones.contains(&SnapId(snapid)) {
            return Ok(Target::None);
        }
        return load_clone(v, spg, head, SnapId(snapid));
    }
    if snapid > ss.seq {
        return Ok(Target::Head);
    }
    let Some(c) = ss.clones.iter().find(|c| c.0 >= snapid) else {
        return Ok(Target::None);
    };
    if !ss
        .clone_snaps
        .get(c)
        .is_some_and(|v| v.iter().any(|s| s.0 == snapid))
        || removed.contains(snapid)
    {
        return Ok(Target::None);
    }
    load_clone(v, spg, head, *c)
}

fn load_clone<V: ObjView>(v: &V, spg: SpgT, head: &Hobject, c: SnapId) -> Result<Target, i32> {
    let mut coid = head.clone();
    coid.snap = c;
    match load_oi(v, spg, &coid) {
        Ok(Some(oi)) => Ok(Target::Clone(coid, oi)),
        Ok(None) => Ok(Target::None),
        Err(e) if e == opwire::errno::EIO => Ok(Target::Damaged(coid)),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::{Ivs, RemovedSnaps};

    #[test]
    fn removed_interval_past_the_end_does_not_wrap() {
        // A hostile / corrupt `snap_trim_queue` interval that runs past u64::MAX keeps its upper end (saturating, like
        // `peering::snaps::iv_contains`) instead of wrapping to a low range.
        let (tail_iv, all_iv) = (
            Ivs::from([(u64::MAX - 1, 8)]),
            Ivs::from([(u64::MAX, u64::MAX)]),
        );
        let tail = RemovedSnaps::of(Some(&tail_iv), None);
        assert!(!tail.contains(5));
        assert!(tail.contains(u64::MAX - 1));
        // Overflowing length never makes a low snap look removed.
        let all = RemovedSnaps::of(None, Some(&all_iv));
        assert!(!all.contains(3));
        // An ANY-match over both lists: the queue alone answers for a snap the pool field lacks.
        let (pool_iv, queue_iv) = (Ivs::from([(2, 1)]), Ivs::from([(7, 2)]));
        let both = RemovedSnaps::of(Some(&pool_iv), Some(&queue_iv));
        assert!(both.contains(2) && both.contains(8) && !both.contains(3));
        assert!(!RemovedSnaps::empty().contains(2));
    }
}
