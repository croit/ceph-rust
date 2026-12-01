// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Arrival-ordered parked requests with an object index for follower extraction.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct ParkQueue {
    entries: BTreeMap<u64, Parked>,
    heads: FastMap<Hobject, BTreeSet<u64>>,
    keys: FastMap<(u64, u64), u64>,
    pub next: u64,
}
impl ParkQueue {
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = &Parked> {
        self.entries.values()
    }
    pub fn get_mut(&mut self, key: &(u64, u64)) -> Option<&mut Parked> {
        self.entries.get_mut(self.keys.get(key)?)
    }
    pub fn first(&self, head: &Hobject) -> Option<(u64, bool)> {
        let id = *self.heads.get(head)?.first()?;
        Some((id, self.entries[&id].write_gate))
    }
    pub fn push(&mut self, p: Parked) {
        let id = self.next;
        self.next += 1;
        self.insert(id, p);
    }
    pub fn insert(&mut self, id: u64, p: Parked) {
        let key = (p.req.conn, p.req.tid);
        if let Some(old) = self.get_mut(&key) {
            refresh_delivery(&mut old.req, &p.req);
            return;
        }
        self.heads.entry(head_of(&p.req.op)).or_default().insert(id);
        self.keys.insert(key, id);
        assert!(self.entries.insert(id, p).is_none());
    }
    fn remove(&mut self, id: u64) -> (u64, Parked) {
        let p = self.entries.remove(&id).unwrap();
        let head = head_of(&p.req.op);
        let ids = self.heads.get_mut(&head).unwrap();
        ids.remove(&id);
        if ids.is_empty() {
            self.heads.remove(&head);
        }
        self.keys.remove(&(p.req.conn, p.req.tid));
        (id, p)
    }
    pub fn pop_front(&mut self) -> Option<(u64, Parked)> {
        let id = *self.entries.first_key_value()?.0;
        Some(self.remove(id))
    }
    pub fn head_key(&self, head: &Hobject) -> Option<(u64, u64)> {
        let id = self.heads.get(head)?.first()?;
        let req = &self.entries[id].req;
        Some((req.conn, req.tid))
    }
    pub fn pop_head(&mut self, head: &Hobject) -> Option<(u64, Parked)> {
        let id = *self.heads.get(head)?.first()?;
        Some(self.remove(id))
    }
    pub fn extend(&mut self, ps: impl IntoIterator<Item = Parked>) {
        for p in ps {
            self.push(p);
        }
    }
    pub fn append(&mut self, mut other: Self) {
        self.next = self.next.max(other.next);
        while let Some((id, p)) = other.pop_front() {
            self.insert(id, p);
        }
    }
    pub fn drain(&mut self, _: std::ops::RangeFull) -> impl Iterator<Item = Parked> {
        self.heads.clear();
        self.keys.clear();
        std::mem::take(&mut self.entries).into_values()
    }
}
impl IntoIterator for ParkQueue {
    type Item = Parked;
    type IntoIter = std::collections::btree_map::IntoValues<u64, Parked>;
    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_values()
    }
}

/// First parked blocker, ignoring younger requests when retrying an older one.
#[inline]
pub(super) fn first(
    parked: &ParkQueue,
    retry: &ParkQueue,
    current: Option<(u64, (u64, u64))>,
    head: &Hobject,
) -> Option<bool> {
    // Ordinary requests have no recovery-parked work: avoid two object-index
    // lookups and the cross-snapshot selection on this hot path.
    if parked.is_empty() && retry.is_empty() {
        return None;
    }
    [parked.first(head), retry.first(head)]
        .into_iter()
        .flatten()
        .filter(|(id, _)| current.is_none_or(|(cur, _)| *id < cur))
        .min_by_key(|(id, _)| *id)
        .map(|(_, write)| write)
}
