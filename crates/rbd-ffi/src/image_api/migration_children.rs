// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! One child-relink direction over the migration store (ADR 0705 S6c/S9,
//! spec "Relink back").
//!
//! Prepare Q9 moves every child registration from a source snapshot to the
//! destination snapshot of the same name; abort B6 moves them back. Both call
//! [`relink_children`] with the direction swapped, so the enumeration, the
//! name-based snapshot mapping, the non-USER refusal and the repair of a
//! half-moved child exist once. The per-child decision (rewrite the parent,
//! keep it, or `-ESTALE`) and the pinned detach/attach primitives live in the
//! store's `relink_child`.

use rustyrbd::migration_store::MigrationAbortStore;
use rustyrbd::migration_terminal::ImageRef;

/// Move every child registration of a `from` snapshot to the `to` snapshot of
/// the same name.
///
/// A source snapshot without a destination snapshot of its name has nothing to
/// move (the mapped revisions always have one). Children are collected from
/// both sides, so a child whose parent reference was already rewritten but
/// whose registration move was interrupted is repaired instead of skipped.
pub(crate) fn relink_children<S: MigrationAbortStore>(
    store: &mut S,
    from: &ImageRef,
    to: &ImageRef,
) -> Result<(), i32> {
    let target_snapshots = store.snapshots(to)?;
    for snapshot in store.snapshots(from)? {
        // Stock refuses a non-USER snapshot before relinking.
        if !snapshot.user {
            return Err(-libc::EBUSY);
        }
        let Some(target) = target_snapshots
            .iter()
            .find(|candidate| candidate.user && candidate.name == snapshot.name)
        else {
            continue;
        };
        let mut children = store.children_of(from, snapshot.id)?;
        children.extend(store.children_of(to, target.id)?);
        children.sort();
        children.dedup();
        for child in children {
            store.relink_child(&child, from, snapshot.id, to, target.id)?;
        }
    }
    Ok(())
}
