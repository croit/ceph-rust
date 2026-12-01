// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Keep the mount's incident snapshot current at transaction durability boundaries (ADR 0828).

use std::collections::BTreeMap;

use denc::types::{PgT, SpgT};
use store::dev::{BlockDev, Clock};
use store::obj::{OTxn, ObjError, TOp};
use store::wal_tail_loss::{Change, Entry, Origin};

use crate::{StoreAdapter, pg_coll};

impl<D: BlockDev, C: Clock> StoreAdapter<D, C> {
    /// Number of durable pending entries on the core.
    pub fn wal_tail_loss_count(&self) -> usize {
        self.tail_loss.borrow().entries.len()
    }

    /// Entries on this core, as of their durable commits.
    pub fn wal_tail_loss_entries(&self) -> Vec<Entry> {
        self.tail_loss.borrow().entries.clone()
    }

    /// PGs of an incident, including changes already queued in WAL order.
    pub fn wal_tail_loss_pgs(&self, id: &str) -> Vec<PgT> {
        self.effective_tail_entries()
            .into_iter()
            .filter(|e| e.incident == id)
            .map(|e| e.pending_pg.pgid)
            .collect()
    }

    /// Immutable scopes are kept on the originating shard, even after split or merge.
    pub fn wal_tail_loss_origins(&self) -> Vec<Origin> {
        self.tail_loss.borrow().origins.clone()
    }

    pub(crate) fn tail_entries(&self, pg: SpgT) -> Vec<Entry> {
        let shard = self.st.borrow().shard_of(&pg_coll(pg)) as u32;
        self.effective_tail_entries()
            .into_iter()
            .filter(|e| e.pending_pg == pg && e.local_shard == shard)
            .collect()
    }

    fn effective_tail_entries(&self) -> Vec<Entry> {
        let mut entries = self.tail_loss.borrow().entries.clone();
        for change in self.tail_changes.borrow().values().flatten() {
            match change {
                Change::Put(entry) => {
                    entries.retain(|e| e != entry);
                    entries.push(entry.clone());
                }
                Change::Delete(entry) => entries.retain(|e| e != entry),
                Change::Reported(_) => {}
            }
        }
        entries
    }

    pub(crate) fn tail_move(&self, from: SpgT, to: SpgT, t: &mut OTxn<'_>) {
        let entries = self.tail_entries(from);
        if entries.is_empty() {
            return;
        }
        let shard = self.st.borrow().shard_of(&pg_coll(to)) as u32;
        let changes = entries
            .into_iter()
            .map(|mut e| {
                e.pending_pg = to;
                e.local_shard = shard;
                Change::Put(e)
            })
            .collect();
        t.push(TOp::WalTailLoss { shard, changes });
    }

    pub(crate) fn track_tail_changes(&self, tok: u64, t: &OTxn<'_>) {
        let changes: Vec<_> = t
            .ops
            .iter()
            .filter_map(|op| match op {
                TOp::WalTailLoss { changes, .. } => Some(changes.as_slice()),
                _ => None,
            })
            .flatten()
            .cloned()
            .collect();
        if !changes.is_empty() {
            self.tail_changes.borrow_mut().insert(tok, changes);
        }
    }

    pub(crate) fn apply_tail_changes(&self, changes: Vec<Change>) {
        let mut state = self.tail_loss.borrow_mut();
        for change in changes {
            match change {
                Change::Put(entry) => {
                    state.entries.retain(|e| e != &entry);
                    state.entries.push(entry);
                }
                Change::Delete(entry) => state.entries.retain(|e| e != &entry),
                Change::Reported(id) => {
                    state.reported.insert(id);
                }
            }
        }
    }

    /// Queue administrative changes in each affected shard's WAL order. Returns their store tokens.
    pub fn wal_tail_loss_acknowledge(
        &self,
        id: &str,
        size_one: impl Fn(SpgT) -> bool,
    ) -> Result<Vec<u64>, ObjError> {
        self.delete_tail_entries(|e| e.incident == id && size_one(e.pending_pg))
    }

    /// Drop outstanding entries for pools absent from the published map.
    pub fn wal_tail_loss_drop_pools(&self, gone: impl Fn(SpgT) -> bool) -> Result<(), ObjError> {
        self.delete_tail_entries(|e| gone(e.pending_pg)).map(|_| ())
    }

    fn delete_tail_entries(&self, select: impl Fn(&Entry) -> bool) -> Result<Vec<u64>, ObjError> {
        let mut shards = BTreeMap::<_, Vec<_>>::new();
        for e in self.effective_tail_entries() {
            if select(&e) {
                shards
                    .entry(e.local_shard)
                    .or_default()
                    .push(Change::Delete(e));
            }
        }
        shards
            .into_iter()
            .map(|(shard, changes)| self.queue_tail_changes(shard, changes))
            .collect()
    }

    pub fn wal_tail_loss_reported(&self, id: &str) -> bool {
        self.tail_loss.borrow().reported.contains(id)
    }

    /// Persist an acknowledged cluster log on the incident's original shard.
    pub fn wal_tail_loss_mark_reported(&self, shard: u32, id: &str) -> Result<(), ObjError> {
        if self.wal_tail_loss_reported(id)
            || self
                .tail_changes
                .borrow()
                .values()
                .flatten()
                .any(|c| matches!(c, Change::Reported(s) if s == id))
            || !self.st.borrow().has_shard(shard as usize)
        {
            return Ok(());
        }
        self.queue_tail_changes(shard, vec![Change::Reported(id.to_owned())])
            .map(|_| ())
    }

    /// An administrative token is outstanding until its metadata update reaches the durable prefix.
    pub fn wal_tail_loss_waiting(&self, token: u64) -> bool {
        self.tail_changes.borrow().contains_key(&token)
    }

    fn queue_tail_changes(&self, shard: u32, changes: Vec<Change>) -> Result<u64, ObjError> {
        let mut t = OTxn::internal();
        t.sys = true;
        t.push(TOp::WalTailLoss { shard, changes });
        let tok = self.take_tok();
        self.st.borrow_mut().queue_logged(&t, tok)?;
        self.track_tail_changes(tok, &t);
        Ok(tok)
    }
}

/// Delete a PG's entries alongside its durable PG-state write.
pub(crate) fn clear_in(t: &mut OTxn<'_>, shard: u32, entries: &[Entry]) {
    if !entries.is_empty() {
        t.push(TOp::WalTailLoss {
            shard,
            changes: entries.iter().cloned().map(Change::Delete).collect(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peering::{StoreOp, StoreTxn};
    use store::dev::{SimClock, SimConfig, SimDisk};
    use store::layout::{MkfsParams, mkfs};
    use store::obj::{Store, StoreCfg};

    #[test]
    fn acknowledge_clears_only_size_one_entries_after_commit_and_remount() {
        let disk = SimDisk::new(SimConfig::new(40 << 20));
        let mut clk = SimClock::default();
        mkfs(
            &mut disk.queue(),
            &mut clk,
            &MkfsParams {
                shards: 1,
                wal_blocks: 512,
                align_blocks: 1,
                meta_pct: 8,
                ..Default::default()
            },
        )
        .unwrap();
        let mount = || {
            Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default())
                .unwrap()
                .0
        };
        let ad = StoreAdapter::new(mount());
        let size_one = SpgT::parse("1.0").unwrap();
        let redundant = SpgT::parse("2.0").unwrap();
        let incident = "00000001-1-0-3";
        let seed = ad
            .queue_tail_changes(
                0,
                [size_one, redundant]
                    .into_iter()
                    .map(|pg| {
                        Change::Put(Entry {
                            local_shard: 0,
                            incident: incident.to_owned(),
                            pending_pg: pg,
                        })
                    })
                    .collect(),
            )
            .unwrap();
        ad.wait_until(|_| !ad.wal_tail_loss_waiting(seed)).unwrap();
        assert_eq!(ad.wal_tail_loss_count(), 2);
        assert!(
            ad.wal_tail_loss_acknowledge("unknown", |_| true)
                .unwrap()
                .is_empty()
        );

        let tokens = ad
            .wal_tail_loss_acknowledge(incident, |pg| pg == size_one)
            .unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(
            ad.wal_tail_loss_count(),
            2,
            "the deletion is still volatile"
        );
        ad.wait_until(|_| tokens.iter().all(|&t| !ad.wal_tail_loss_waiting(t)))
            .unwrap();
        drop(ad);
        let ad = StoreAdapter::new(mount());
        let entries = ad.wal_tail_loss_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].pending_pg, redundant);
    }

    #[test]
    fn stray_pg_removal_clears_its_incidents_with_the_durable_marker() {
        let disk = SimDisk::new(SimConfig::new(40 << 20));
        mkfs(
            &mut disk.queue(),
            &mut SimClock::default(),
            &MkfsParams {
                shards: 1,
                wal_blocks: 512,
                align_blocks: 1,
                meta_pct: 8,
                ..Default::default()
            },
        )
        .unwrap();
        let mount = || {
            StoreAdapter::new(
                Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default())
                    .unwrap()
                    .0,
            )
        };
        let ad = mount();
        let stray = SpgT::parse("1.0").unwrap();
        let keep = SpgT::parse("1.1").unwrap();
        ad.submit_create(stray);
        ad.submit_create(keep);
        let seed = ad
            .queue_tail_changes(
                0,
                [stray, keep]
                    .into_iter()
                    .map(|pending_pg| {
                        Change::Put(Entry {
                            local_shard: 0,
                            incident: "00000001-1-0-3".into(),
                            pending_pg,
                        })
                    })
                    .collect(),
            )
            .unwrap();
        ad.wait_until(|_| !ad.wal_tail_loss_waiting(seed)).unwrap();
        let rm = StoreTxn {
            ops: vec![StoreOp::RemovePg { pool_gone: false }],
        };
        assert_eq!(ad.queue_txn(stray, &rm, 1), crate::Queued::Pending);
        assert_eq!(ad.wal_tail_loss_count(), 2);
        ad.wait_until(|out| out.contains(&(stray, 1))).unwrap();
        drop(ad);

        let ad = mount();
        assert!(ad.is_removing(stray).unwrap());
        let entries = ad.wal_tail_loss_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].pending_pg, keep);
    }
}
