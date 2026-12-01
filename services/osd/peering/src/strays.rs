// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Recovery sources outside the acting set (spec doc/spec/missing-loc.md, adr 0081): the primary probes the strays of
//! `might_have_unfound` for their log + missing set (classic `discover_all_missing`), keeps what they hold like a member's
//! (`peer_info` / `peer_missing`), activates a stray that holds something recovery needs (MOSDPGInfo2: a classic EC
//! stray serves sub-reads only when peered) and offers it as a source: replicated pulls ([`Pg::holders`]), EC sub-reads
//! of the stray's shard ([`Pg::ec_sources`]).

use crate::ecprim::source_version;
use crate::pg::Pg;
use crate::plog::MissingSet;
use denc::types::{Eversion, Hobject, PgShard, SpgT};
use pgwire::state as pgs;
use pgwire::{MOSDPGInfo2, MOSDPGLog, PgQuery, QueryType};
use replwire::ObjectInfo;
use std::collections::BTreeMap;

/// Version evidence used to screen an EC stray before reading it.
pub(crate) enum SourceGeneration<'a> {
    /// A decode has already bound to this primary object_info.
    Bound(&'a ObjectInfo),
    /// Recovery still needs attributes. Use the missing need and any retained log evidence.
    Discover(Eversion),
}

impl Pg {
    /// Is `p` an acting member (EC: at its own position; classic `actingset` holds pg_shards, so another instance on a
    /// member OSD is not one, adr 0049 am. 1)?
    pub(crate) fn in_acting(&self, p: PgShard) -> bool {
        if !self.pool.is_erasure {
            return self.acting.contains(&p.osd);
        }
        p.shard.0 >= 0 && self.acting.get(p.shard.0 as usize) == Some(&p.osd)
    }

    /// `p` holds no position of the current mapping at its shard (EC: the OSD may be a member at another position).
    pub(crate) fn is_stray_shard(&self, p: PgShard) -> bool {
        if !self.pool.is_erasure {
            return !self.up.contains(&p.osd) && !self.acting.contains(&p.osd);
        }
        let at = |v: &[i32]| p.shard.0 >= 0 && v.get(p.shard.0 as usize) == Some(&p.osd);
        !at(&self.acting) && !at(&self.up)
    }

    /// Spec 4.2 (`discover_all_missing`): FULLLOG queries to every `might_have_unfound` peer we know nothing about yet.
    pub(crate) fn probe_strays(&mut self) {
        let cands: Vec<PgShard> = self
            .prim
            .might_have_unfound
            .iter()
            .copied()
            .filter(|p| {
                *p != self.me
                    && self.map.is_up(p.osd)
                    && !self.prim.acting_recovery_backfill.contains(p)
                    && !self.prim.peer_purged.contains(p)
                    && !self.prim.peer_missing.contains_key(p)
                    && !self.prim.peer_missing_requested.contains(p)
                    && self
                        .prim
                        .peer_info
                        .get(p)
                        .is_none_or(|i| !i.is_empty() && !i.dne_flag())
                    && (!self.pool.is_erasure || p.shard.0 >= 0)
            })
            .collect();
        for p in cands {
            let q = PgQuery {
                ty: QueryType::FULLLOG,
                since: Eversion::default(),
                history: self.history_for_send(),
                epoch_sent: self.map.epoch(),
                to: p.shard,
                from: self.me.shard,
            };
            self.send_query(p, q);
            self.prim.peer_missing_requested.insert(p);
        }
    }

    /// Spec 4.1 triggers in Active: something is unfound, or the PG is degraded and `p` may hold what it misses.
    pub(crate) fn probe_strays_if_needed(&mut self, p: Option<PgShard>) {
        let unfound = self.state & pgs::RECOVERY_UNFOUND != 0;
        let degraded =
            p.is_some_and(|p| self.prim.might_have_unfound.contains(&p)) && self.needs_recovery();
        if unfound || degraded {
            self.probe_strays();
        }
    }

    /// Spec 4.3: the FULLLOG answer of a probed stray (Active). `false` = not a probe of ours.
    pub(crate) fn stray_on_log(&mut self, p: PgShard, m: &MOSDPGLog) -> bool {
        if !self.prim.peer_missing_requested.remove(&p)
            || self.prim.acting_recovery_backfill.contains(&p)
        {
            return false;
        }
        self.proc_peer_log(p, m);
        self.stray_search(p);
        true
    }

    /// Spec 3: does the stray `p` hold anything recovery needs? Then activate it (4.4) and let recovery look again.
    pub(crate) fn stray_search(&mut self, p: PgShard) {
        if self.prim.stray_src.contains(&p) || p == self.me || !self.is_stray_shard(p) {
            return;
        }
        let Some(pi) = self.prim.peer_info.get(&p) else {
            return;
        };
        if pi.last_update == Eversion::default() {
            return;
        }
        let needed = self.needs_recovery_map();
        if !needed.iter().any(|(o, need)| {
            if self.pool.is_erasure {
                self.ec_stray_need(o, *need, p.shard.0 as u32)
                    .is_some_and(|v| self.stray_has(p, o, v))
            } else {
                self.stray_has(p, o, *need)
            }
        }) {
            return;
        }
        let mut info = pi.clone();
        info.pgid = SpgT {
            pgid: self.spg.pgid,
            shard: self.me.shard,
        };
        info.history = self.history_for_send();
        if self.ec_opt() {
            info.partial_writes_last_complete = self.info.partial_writes_last_complete.clone();
            info.partial_writes_last_complete_epoch = self.info.partial_writes_last_complete_epoch;
        }
        let epoch = self.map.epoch();
        self.send_peering(
            p.osd,
            MOSDPGInfo2 {
                spgid: SpgT {
                    pgid: self.spg.pgid,
                    shard: p.shard,
                },
                epoch_sent: epoch,
                min_epoch: epoch,
                info,
                lease: None,
                lease_ack: None,
            },
        );
        self.prim.stray_src.insert(p);
        self.notes.push(format!(
            "pg {}: stray osd.{}({}) is a recovery source",
            self.spg, p.osd, p.shard.0
        ));
        if self.pool.is_erasure {
            // objects that failed for lack of shards are tried again at once
            let now = self.now;
            self.ec_recov_retry_now(now);
        }
    }

    /// Spec 3 (`add_source_info`): the probed peer `p` holds `oid` at `need`.
    pub(crate) fn stray_has(&self, p: PgShard, oid: &Hobject, need: Eversion) -> bool {
        self.map.is_up(p.osd)
            && self
                .prim
                .peer_info
                .get(&p)
                .is_some_and(|i| i.last_update >= need && *oid < i.last_backfill)
            && self
                .prim
                .peer_missing
                .get(&p)
                .is_some_and(|m| !m.contains(oid))
    }

    /// Needs-recovery set (spec 1): non-delete objects missing on us or on a recovering member, with their `need`.
    fn needs_recovery_map(&self) -> BTreeMap<Hobject, Eversion> {
        let mut v: BTreeMap<Hobject, Eversion> = BTreeMap::new();
        let mut add = |m: &MissingSet| {
            for (o, i) in m.iter() {
                if !i.is_delete() {
                    let e = v.entry(o.clone()).or_default();
                    *e = (*e).max(i.need);
                }
            }
        };
        add(&self.missing);
        for p in &self.prim.acting_recovery_backfill {
            if *p != self.me
                && !self.prim.backfill_targets.contains(p)
                && let Some(m) = self.prim.peer_missing.get(p)
            {
                add(m);
            }
        }
        v
    }

    /// Generation floor for an EC stray while recovery has no bound object_info. The retained
    /// log supersedes an older or unknown target need. For a nonprimary shard, only writes to
    /// its own position advance its version, and its last write may already be trimmed.
    pub(crate) fn ec_stray_need(
        &self,
        soid: &Hobject,
        need: Eversion,
        shard: u32,
    ) -> Option<Eversion> {
        let entry = self.log.entry_for(soid);
        if entry.is_some_and(|e| e.is_delete()) {
            return None;
        }
        if self.ec_opt()
            && self
                .pool
                .ec
                .as_ref()
                .is_some_and(|e| e.is_nonprimary(shard))
        {
            if entry.is_none_or(|e| crate::ecopt::writes_shard(e, shard)) {
                return Some(entry.map_or(Eversion::default(), |e| e.version));
            }
            return Some(
                self.log
                    .log
                    .log
                    .iter()
                    .rev()
                    .filter(|e| e.soid == *soid && !e.is_error())
                    .take_while(|e| !e.is_delete())
                    .find(|e| crate::ecopt::writes_shard(e, shard))
                    .map_or(Eversion::default(), |e| e.version),
            );
        }
        Some(entry.map_or(need, |e| need.max(e.version)))
    }

    /// Combine current members with stray candidates for positions the members do not serve.
    pub(crate) fn ec_sources(
        &mut self,
        soid: &Hobject,
        generation: SourceGeneration<'_>,
    ) -> (Vec<u32>, BTreeMap<u32, i32>) {
        let mut avail = self.ec_avail(soid);
        let mut src = BTreeMap::new();
        let optimized = self.ec_opt();
        for p in &self.prim.stray_src {
            let sh = p.shard.0 as u32;
            if p.shard.0 < 0 || avail.contains(&sh) || !self.is_stray_shard(*p) {
                continue;
            }
            let version = match generation {
                SourceGeneration::Bound(oi) => Some(source_version(oi, sh, optimized)),
                SourceGeneration::Discover(need) => self.ec_stray_need(soid, need, sh),
            };
            let Some(v) = version else {
                continue;
            };
            if self.stray_has(*p, soid, v) {
                src.entry(sh).or_insert(p.osd);
            } else if matches!(generation, SourceGeneration::Bound(_))
                && self.stray_has(*p, soid, Eversion::default())
            {
                // The PG head cannot cover this shard's bound version. Retain that fact even if
                // no data sub-read can be planned, so unfound accounting drops this location too.
                self.prim
                    .peer_missing
                    .get_mut(p)
                    .expect("known stray missing set")
                    .add(soid.clone(), v, Eversion::default(), false);
            }
        }
        avail.extend(src.keys().copied());
        avail.sort_unstable();
        (avail, src)
    }
}
