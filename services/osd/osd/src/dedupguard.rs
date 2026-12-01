// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking classic OSD guard (adr 0774-dedup-linking, doc/spec/dedup-linking.md 10): placement of linked pools
//! on OSDs that advertise the link feature bit (`FEATUREMASK_OSD_DEDUP_LINK` in `osd_xinfo`; EC user pools that hold
//! links on this OSD: `FEATUREMASK_OSD_DEDUP_ECLINK`, `messages::link_feature_mask`). An EC user pool without links
//! keeps the link-bit test: CONVERT gating (every up, acting and backfill shard OSD has the EC link bit, fenced by
//! interval) keeps a member without it from ever creating one.
//!
//! - Placement: an OSD the pool's CRUSH rule can select (every device under its `take` steps, class shadow trees
//!   included) or one a `pg_temp` / `primary_temp` / `pg_upmap*` entry of the pool names, that does not exist or
//!   lacks the bit, is a violation; so is a rule that cannot be resolved. DEDUP is refused (-EOPNOTSUPP) while the
//!   user pool has one (`ops.rs` `dedup_master`).
//! - Continuous check: the control core re-evaluates on every map the linked pools this OSD can host and raises
//!   `FLASHSTORE_DEDUP_LINK_CLASSIC_OSD` (`os_alerts`) plus one cluster log error per pool and verdict per hour.
//! - A tier pool, replicated or EC, is exempt (spec 10, 12.6): its masters are ordinary objects a classic member can
//!   hold; flashstore-only master functions fail closed under a classic primary. No placement check, not a linked pool
//!   (no passivity, no alert); DEDUP still needs the link feature on every acting member of the master PG.
//! - Last line: the PG set holds PGs with such an OSD in their up / acting set passive (peering `pgset/guard.rs`); the
//!   OSD hands it the linked pools ([`DedupSets`]) on every map and config change.

use crate::dedupmaster::{DedupConf, tier_of};
use crate::osd::Osd;
use denc::types::PgT;
use osdmap::OsdMap;
use peering::PgStoreOps as _;
use std::collections::{BTreeMap, BTreeSet};

/// Health check code of a placement violation.
pub const ALERT: &str = "FLASHSTORE_DEDUP_LINK_CLASSIC_OSD";

/// The dedup tier mapping of one map and config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DedupSets {
    /// User pools with a dedup tier mapping: they hold the links. Tier pools are not linked pools (masters are
    /// ordinary objects, doc/spec/dedup-linking.md 10).
    pub linked: BTreeSet<i64>,
    /// Tier pools some pool maps to (the store's master scrub check).
    pub tiers: BTreeSet<u64>,
}

impl DedupSets {
    pub fn of(map: &OsdMap, conf: &DedupConf) -> DedupSets {
        let mut s = DedupSets::default();
        for p in map.pools.keys() {
            if let Some(t) = tier_of(map, conf, *p) {
                s.linked.insert(*p);
                if t >= 0 {
                    s.tiers.insert(t as u64);
                }
            }
        }
        s
    }

    /// [`Self::linked`] as the PG set takes it.
    pub fn linked_u64(&self) -> BTreeSet<u64> {
        self.linked.iter().map(|p| *p as u64).collect()
    }
}

/// A placement violation of one pool.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Violation {
    /// OSDs without the link feature (or not existing) that the pool's rule or temp / upmap entries can place on.
    pub osds: BTreeSet<i32>,
    /// The pool's CRUSH rule cannot be resolved (no CRUSH map, rule or `take` bucket): nothing is known to be safe.
    pub rule_unresolved: bool,
}

/// Placement of `pool` (module doc); `None` = only OSDs with the link feature. `links`: this OSD holds links of the pool
/// (an EC pool then needs the EC link feature).
pub fn pool_violation(map: &OsdMap, pool: i64, links: bool) -> Option<Violation> {
    let mask = messages::link_feature_mask(links && map.pool(pool).is_some_and(|p| p.is_erasure()));
    let mut v = Violation::default();
    match map.rule_devices_lacking(pool, mask) {
        Some(l) => v.osds.extend(l),
        None => v.rule_unresolved = true,
    }
    let lacks = |o: i32| {
        o >= 0 && o != pgwire::NONE_OSD && (!map.exists(o) || map.osd_features(o) & mask != mask)
    };
    let of = |pg: &PgT| pg.pool == pool as u64;
    let named = map
        .pg_temp
        .iter()
        .chain(&map.pg_upmap)
        .filter(|(pg, _)| of(pg))
        .flat_map(|(_, v)| v.iter().copied())
        .chain(
            map.primary_temp
                .iter()
                .chain(&map.pg_upmap_primaries)
                .filter(|(pg, _)| of(pg))
                .map(|(_, o)| *o),
        )
        .chain(
            map.pg_upmap_items
                .iter()
                .filter(|(pg, _)| of(pg))
                .flat_map(|(_, v)| v.iter().map(|(_, to)| *to)),
        );
    v.osds.extend(named.filter(|o| lacks(*o)));
    (v.rule_unresolved || !v.osds.is_empty()).then_some(v)
}

/// Does the user pool of a DEDUP place on link-feature OSDs only? The tier pool is not checked (spec 10): the acting
/// set of its master PG is (`acting_has_feature`). An EC user pool gets the link-bit test: its source CONVERT checks the
/// EC link bit on every shard OSD.
pub fn placement_ok(map: &OsdMap, user: i64) -> bool {
    pool_violation(map, user, false).is_none()
}

/// Can `pool` place data on OSD `me` (its rule selects it, or a temp / upmap entry names it)?
fn may_host(map: &OsdMap, pool: i64, me: i32) -> bool {
    let rule = map.pool(pool).map(|p| p.crush_rule as usize);
    if rule
        .and_then(|r| map.crush_state()?.map.rule_devices(r))
        .is_some_and(|d| d.contains(&me))
    {
        return true;
    }
    let of = |pg: &PgT| pg.pool == pool as u64;
    map.pg_temp
        .iter()
        .chain(&map.pg_upmap)
        .any(|(pg, v)| of(pg) && v.contains(&me))
        || map
            .pg_upmap_items
            .iter()
            .any(|(pg, v)| of(pg) && v.iter().any(|(_, to)| *to == me))
}

/// Violations of the linked pools (`linked`) OSD `me` can host, or holds links of (`with_links`, always checked).
pub fn violations(
    map: &OsdMap,
    linked: &BTreeSet<i64>,
    with_links: &BTreeSet<i64>,
    me: i32,
) -> BTreeMap<i64, Violation> {
    linked
        .union(with_links)
        .filter(|p| map.pools.contains_key(p))
        .filter(|p| with_links.contains(p) || may_host(map, **p, me))
        .filter_map(|p| Some((*p, pool_violation(map, *p, with_links.contains(p))?)))
        .collect()
}

/// One pool's part of the alert / cluster log text, with the fix.
pub fn describe(map: &OsdMap, pool: i64, v: &Violation) -> String {
    let name = map
        .pool_name
        .get(&pool)
        .map(|n| n.to_string())
        .unwrap_or_default();
    let osds: Vec<String> = v.osds.iter().map(|o| format!("osd.{o}")).collect();
    let mut s = format!("pool {pool} ({name}):");
    if v.rule_unresolved {
        s.push_str(" CRUSH rule cannot be resolved;");
    }
    if !osds.is_empty() {
        let ec = map.pool(pool).is_some_and(|p| p.is_erasure());
        s.push_str(&format!(
            " {} can be placed without the dedup {}link feature",
            osds.join(","),
            if ec { "EC " } else { "" }
        ));
    }
    s
}

/// The full alert text over all violated pools.
pub fn alert_text(map: &OsdMap, v: &BTreeMap<i64, Violation>) -> String {
    let parts: Vec<String> = v.iter().map(|(p, x)| describe(map, *p, x)).collect();
    format!(
        "dedup linked pool(s) can place data on classic OSDs: {}. DEDUP is refused and croit-flashstore-osd stays passive in PGs \
         with such an OSD in their up/acting set (inactive). Fix: keep linked pools on an flashstore-only device class: \
         move each listed OSD out of the rule's root/class (`ceph osd crush rm-device-class osd.N && ceph osd crush \
         set-device-class <cls> osd.N`, <cls> a class the rules of linked pools do not take), restore an flashstore-only \
         rule (`ceph osd pool set <pool> crush_rule <rule>`) or drop pg_temp/upmap entries naming them \
         (`ceph osd rm-pg-upmap-items <pgid>`)",
        parts.join("; ")
    )
}

impl<B: crate::backend::Backend> Osd<B> {
    /// The dedup sets of `map` with the current config: computed once per map epoch (a config change recomputes them,
    /// [`Self::pg_dedup_linked`]); the store gets the tier pools when they changed.
    pub(crate) fn pg_dedup_sets(&mut self, map: &OsdMap) -> &DedupSets {
        if self.pg.dsets.as_ref().is_none_or(|(e, _)| *e != map.epoch) {
            let new = DedupSets::of(map, &self.pg.dedup);
            if self
                .pg
                .dsets
                .as_ref()
                .is_none_or(|(_, old)| old.tiers != new.tiers)
            {
                // the store's master scrub check follows the mapping (doc/spec/dedup-linking.md 9)
                self.pg.store.set_dedup_tiers(new.tiers.clone());
            }
            self.pg.dsets = Some((map.epoch, new));
        }
        &self.pg.dsets.as_ref().expect("just set").1
    }

    /// Config change: hand the PG set the linked pools and the store the tier pools of the current map (maps do it in
    /// `pg_on_maps`).
    pub(crate) fn pg_dedup_linked(&mut self) {
        let Some(m) = self.map.clone() else {
            return;
        };
        // recomputed with the new config
        self.pg.dsets = None;
        let linked = self.pg_dedup_sets(&m).linked_u64();
        let now = self.pg_mono();
        let acts = self.pg.set.set_dedup_linked(now, linked, &self.pg.store);
        self.pg_exec(acts);
        if self.is_control() {
            self.pg_dedup_guard_check(&m);
        }
    }

    /// Continuous check (control core, every map): the alert text and one cluster log error per pool and verdict per
    /// hour; a pool that is fine again is forgotten (its next violation is logged at once).
    pub(crate) fn pg_dedup_guard_check(&mut self, map: &OsdMap) {
        let with_links = self.pg_pools_with_links();
        let linked = self.pg_dedup_sets(map).linked.clone();
        if linked.is_empty() && with_links.is_empty() && self.pg.dguard_alert.is_empty() {
            return;
        }
        let v = violations(map, &linked, &with_links, self.id.whoami);
        let now = self.now;
        self.pg.dguard_warned.retain(|p| v.contains_key(p));
        for (pool, x) in &v {
            if !self.pg.dguard_warned.due(pool, x, now) {
                continue;
            }
            self.pg.dguard_warned.note(*pool, x.clone(), now);
            let msg = format!(
                "croit-flashstore-osd osd.{}: dedup classic guard: {}; DEDUP refused, PGs with such an OSD in up/acting stay \
                 inactive (health {ALERT})",
                self.id.whoami,
                describe(map, *pool, x)
            );
            self.log(&msg);
            self.clog(messages::clog::ERROR, &msg);
        }
        self.pg.dguard_alert = if v.is_empty() {
            String::new()
        } else {
            alert_text(map, &v)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Pools 1 (user) and 4 (tier) of the test map, every OSD with the link feature, mapping `1=4`.
    fn map() -> (OsdMap, DedupConf) {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../testdata/osdmap/full/0091.bin");
        let mut m = OsdMap::decode_from(&std::fs::read(p).unwrap()).unwrap();
        m.pools.retain(|id, _| matches!(id, 1 | 4));
        m.osd_xinfo.resize(m.max_osd as usize, Default::default());
        for x in m.osd_xinfo.iter_mut() {
            x.features |= messages::FEATUREMASK_OSD_DEDUP_LINK;
        }
        let conf = DedupConf {
            tiers: BTreeMap::from([(1, 4)]),
            ..Default::default()
        };
        (m, conf)
    }

    #[test]
    fn a_tier_pool_is_not_a_linked_pool_and_not_placement_checked() {
        let (mut m, conf) = map();
        for ec in [false, true] {
            if ec {
                m.pools.get_mut(&4).unwrap().ptype = osdmap::pool::TYPE_ERASURE;
            }
            let s = DedupSets::of(&m, &conf);
            assert_eq!(
                s.linked,
                BTreeSet::from([1]),
                "ec {ec}: only the user pool is linked"
            );
            assert_eq!(
                s.tiers,
                BTreeSet::from([4]),
                "ec {ec}: its masters still scrub"
            );
            // a classic OSD named by the tier pool's pg_temp: no violation
            m.pg_temp.insert(PgT::new(4, 0), vec![m.max_osd + 7]);
            assert!(placement_ok(&m, 1), "ec {ec}: the tier is not checked");
        }
        // the user pool is still checked
        m.pg_temp.insert(PgT::new(1, 0), vec![m.max_osd + 7]);
        assert!(!placement_ok(&m, 1));
    }

    #[test]
    fn an_ec_user_pool_with_links_needs_the_ec_link_feature() {
        let (mut m, _) = map();
        assert!(placement_ok(&m, 1), "replicated: the link feature suffices");
        assert!(
            pool_violation(&m, 1, true).is_none(),
            "replicated with links: the link feature suffices"
        );
        m.pools.get_mut(&1).unwrap().ptype = osdmap::pool::TYPE_ERASURE;
        // no links: no EC link can exist without the EC link bit (CONVERT gating), the link feature suffices
        assert!(
            placement_ok(&m, 1),
            "EC without links: the link feature suffices"
        );
        assert!(violations(&m, &BTreeSet::from([1]), &BTreeSet::new(), 0).is_empty());
        let v = pool_violation(&m, 1, true)
            .expect("EC with links: the link feature alone is a violation");
        assert!(!v.osds.is_empty() && !v.rule_unresolved);
        assert!(describe(&m, 1, &v).contains("dedup EC link feature"));
        assert!(violations(&m, &BTreeSet::from([1]), &BTreeSet::from([1]), 0).contains_key(&1));
        for x in m.osd_xinfo.iter_mut() {
            x.features |= messages::FEATUREMASK_OSD_DEDUP_ECLINK;
        }
        assert!(pool_violation(&m, 1, true).is_none());
        // bit 54 without its incarnation bit is not the feature
        for x in m.osd_xinfo.iter_mut() {
            x.features = messages::FEATURE_OSD_DEDUP_ECLINK;
        }
        assert!(pool_violation(&m, 1, true).is_some());
    }
}
