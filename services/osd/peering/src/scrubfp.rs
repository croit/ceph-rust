// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! EC source fingerprints in the scrub machinery (doc/spec/dedup-collection.md 12): the gate, the role of a shard,
//! the fingerprint message of a data shard and the primary's combination of a deep scrub chunk.

use crate::ecfp::{EcFpRole, fingerprint, stream_len};
use crate::pg::Pg;
use crate::store::{EcFpEvent, PgStoreOps};
use denc::types::{Hobject, SnapId};
use replwire::scrubmsgs::{EcFpEntry, MOSDDedupEcFp, ScrubObject};
use std::collections::{BTreeMap, BTreeSet};

impl Pg {
    /// `(k, chunk size)` when this EC PG collects source fingerprints (12.1): an EC pool served here with its
    /// engines on, and every existing acting member advertises the link feature in the current map (classic and fork OSDs
    /// never do: the PG's collection is then fully passive, no message, no record).
    pub(crate) fn ecfp_geom(&self, store: &impl PgStoreOps) -> Option<(u32, u32)> {
        let e = self.pool.ec.as_ref().filter(|e| e.supported)?;
        let mask = messages::FEATUREMASK_OSD_DEDUP_LINK;
        (self.pool.is_erasure
            && store.dedup_ec_enabled(self.spg.pgid.pool)
            && self
                .acting
                .iter()
                .filter(|o| **o >= 0 && **o != pgwire::NONE_OSD)
                .all(|o| self.map.osd_features(*o) & mask == mask))
        .then_some((e.k, e.chunk_size))
    }

    /// The role of this PG instance for the next deep scrub slices of a chunk (12.3): a data shard hashes its stream, the
    /// acting primary additionally keeps the data state of every object it reads (also as a parity shard).
    pub(crate) fn ecfp_role(&self, store: &impl PgStoreOps, primary: bool) -> Option<EcFpRole> {
        let (k, chunk) = self.ecfp_geom(store)?;
        let e = self.pool.ec.as_ref()?;
        let shard = u32::try_from(self.spg.shard.0).ok()?;
        let j = e
            .chunk_mapping
            .iter()
            .position(|s| *s == shard)
            .filter(|j| *j < k as usize)
            .map(|j| j as u8);
        (j.is_some() || primary).then_some(EcFpRole { j, k, chunk })
    }

    /// The fingerprint message of this data shard for the chunk it answers (12.3), `None` when it has no fingerprints.
    pub(crate) fn ecfp_message(
        &self,
        store: &impl PgStoreOps,
        req: &replwire::MOSDRepScrub,
    ) -> Option<MOSDDedupEcFp> {
        if !req.deep || self.ecfp_role(store, false).is_none() {
            return None;
        }
        let entries = store.scrub_ec_fp_take(self.spg);
        (!entries.is_empty()).then(|| MOSDDedupEcFp {
            map_epoch: req.map_epoch,
            pgid: self.primary_spg(),
            from_shard: self.me.shard,
            start: req.start.clone(),
            end: req.end.clone(),
            entries,
        })
    }

    /// Is `m` an acceptable fingerprint message of the deep scrub chunk `[start, end)` being collected (12.4)? The sender
    /// is the acting member at `from_shard`, the epoch lies in the current interval, every entry names a raw data index
    /// whose shard is `from_shard`. Nothing is answered either way.
    pub(crate) fn ecfp_valid(&self, store: &impl PgStoreOps, from: i32, m: &MOSDDedupEcFp) -> bool {
        let Some((k, _)) = self.ecfp_geom(store) else {
            return false;
        };
        let Some(e) = self.pool.ec.as_ref() else {
            return false;
        };
        let Ok(from_shard) = usize::try_from(m.from_shard.0) else {
            return false;
        };
        m.pgid == self.spg
            && self.acting.get(from_shard) == Some(&from)
            && m.map_epoch >= self.info.history.same_interval_since
            && m.map_epoch <= self.map.epoch()
            && m.entries.iter().all(|x| {
                u32::from(x.j) < k
                    && e.chunk_mapping.get(usize::from(x.j)) == Some(&(from_shard as u32))
            })
    }

    /// Combine the fingerprints of one finished deep scrub chunk (12.5) while its writes are still blocked: `local` is
    /// the primary's own map, `bad` the objects with a comparison error, `msgs` the data shards' messages by shard.
    pub(crate) fn sp_combine_ecfp(
        &self,
        store: &impl PgStoreOps,
        local: &BTreeMap<Hobject, ScrubObject>,
        bad: &BTreeSet<Hobject>,
        msgs: &BTreeMap<i8, MOSDDedupEcFp>,
    ) {
        let (Some((k, chunk)), Some(e)) = (
            self.ecfp_geom(store),
            self.pool.ec.as_ref().filter(|e| e.supported),
        ) else {
            return;
        };
        let me = u32::try_from(self.spg.shard.0).unwrap_or(u32::MAX);
        let mut by_shard: BTreeMap<u32, BTreeMap<&Hobject, &EcFpEntry>> = BTreeMap::new();
        let own = store.scrub_ec_fp_take(self.spg);
        by_shard.insert(me, own.iter().map(|x| (&x.oid, x)).collect());
        for (shard, m) in msgs {
            by_shard.insert(
                *shard as u32,
                m.entries.iter().map(|x| (&x.oid, x)).collect(),
            );
        }
        for (h, o) in local {
            if h.snap != SnapId::NOSNAP || bad.contains(h) {
                continue;
            }
            let Some(oi) = o
                .attrs
                .get(b"_".as_slice())
                .and_then(|b| denc::from_slice::<replwire::ObjectInfo>(b).ok())
            else {
                continue;
            };
            if !store.dedup_ec_eligible(oi.size, true) {
                continue;
            }
            let mut parts = Vec::with_capacity(k as usize);
            let mut incomplete = false;
            let mut mismatch = false;
            for j in 0..k {
                let shard = e.chunk_mapping[j as usize];
                let held = self
                    .acting
                    .get(shard as usize)
                    .is_some_and(|o| *o >= 0 && *o != pgwire::NONE_OSD);
                let Some(x) = held
                    .then(|| by_shard.get(&shard).and_then(|m| m.get(h)))
                    .flatten()
                else {
                    incomplete = true;
                    break;
                };
                if u32::from(x.j) != j
                    || x.len != stream_len(oi.size, k, chunk, j)
                    || x.version != ecback::version_for_shard(&oi, shard)
                {
                    mismatch = true;
                    break;
                }
                parts.push(x);
            }
            if incomplete {
                store.dedup_ec_event(EcFpEvent::Incomplete);
            } else if mismatch {
                store.dedup_ec_event(EcFpEvent::VersionMismatch);
            } else {
                let f = fingerprint(
                    k,
                    chunk,
                    oi.size,
                    parts.iter().map(|x| (x.j, x.len, &x.hash)),
                );
                store.dedup_record_ec(self.spg, h, &f, parts.iter().all(|x| x.zero), oi.version);
            }
        }
    }
}
