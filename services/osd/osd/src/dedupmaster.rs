// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking, master side (adr 0774-dedup-linking, doc/spec/dedup-linking.md 7): the tier mapping and the step-1
//! inputs of a DEDUP the PG engine asks for (`opexec::Env::dedup_master`). The run itself is the engine's
//! (opexec engine/dedup.rs); its source calls go out through the OSD client facility (clientop.rs).
//!
//! Tier mapping of a user pool: pool option key 20 (`dedup_tier`, an int pool id; 0 is a valid id, a negative value is
//! no mapping), else the OSD fallback `flashstore_dedup_tier` (`<user pool id>=<tier pool id>` entries separated by `|`, the
//! last entry of a pool wins).

use crate::config::ConfigDb;
use osdmap::OsdMap;
use std::collections::BTreeMap;

pub use opwire::dedup_link::POOL_OPT_DEDUP_TIER;

/// Settings of the master side, refreshed with the config (`Osd::refresh_obs_conf`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DedupConf {
    /// `flashstore_dedup_link`.
    pub link: bool,
    /// `flashstore_dedup_ec_link`: sources in optimized EC user pools (adr 0777-ec-dedup-source-linking).
    pub ec_link: bool,
    /// `flashstore_dedup_link_max` (0 = no cap).
    pub link_max: u64,
    /// `flashstore_dedup_tier`: user pool -> tier pool.
    pub tiers: BTreeMap<i64, i64>,
}

impl DedupConf {
    pub fn from_conf(c: &ConfigDb) -> DedupConf {
        DedupConf {
            link: c.bool("flashstore_dedup_link", false),
            ec_link: c.bool("flashstore_dedup_ec_link", false),
            link_max: c.u64("flashstore_dedup_link_max", 1_000_000),
            tiers: parse_tiers(c.get("flashstore_dedup_tier").unwrap_or("")),
        }
    }
}

/// `<user>=<tier>|...`; malformed entries are skipped, the last entry of a pool wins.
pub fn parse_tiers(s: &str) -> BTreeMap<i64, i64> {
    let mut m = BTreeMap::new();
    for ent in s.split('|') {
        if let Some((u, t)) = ent.split_once('=')
            && let (Ok(u), Ok(t)) = (u.trim().parse::<i64>(), t.trim().parse::<i64>())
            && u >= 0
            && t >= 0
        {
            m.insert(u, t);
        }
    }
    m
}

/// The tier pool of `pool`, if mapped (pool option first, then the fallback).
pub fn tier_of(map: &OsdMap, conf: &DedupConf, pool: i64) -> Option<i64> {
    let opt = map.pool(pool)?.opts.int(POOL_OPT_DEDUP_TIER);
    opwire::dedup_link::tier_of(opt, conf.tiers.get(&pool).copied())
}

/// `(k, stripe_unit)` of `pool` when it is an optimized EC pool this OSD serves (an EC source pool: the geometry of
/// its `ecsha256` fingerprints, doc/spec/dedup-collection.md 12.2), else `None`.
pub fn ec_src(map: &OsdMap, pool: i64) -> Option<(u32, u32)> {
    let p = map.pool(pool)?;
    if !p.has_flag(osdmap::pool::flags::EC_OPTIMIZATIONS) {
        return None;
    }
    let i = peering::map::ec_pool_info(map, p)?;
    (i.supported && i.optimized).then_some((i.k, i.chunk_size))
}

/// Step-1 topology of a DEDUP for user pool `user` on tier pool `tier` (positive errno): the user pool is replicated,
/// or an optimized EC pool while `flashstore_dedup_ec_link` is on, and maps to `tier`, no other pool maps to `tier`,
/// `tier` maps to no tier itself; an EC tier pool needs `FLAG_EC_OPTIMIZATIONS` and `FLAG_OMAP` (EINVAL;
/// doc/spec/dedup-linking.md 12.1, 13).
pub fn topology(map: &OsdMap, conf: &DedupConf, user: i64, tier: i64) -> Result<(), i32> {
    use opwire::errno::EINVAL;
    let up = map.pool(user).ok_or(EINVAL)?;
    let user_ok = !up.is_erasure() || (conf.ec_link && ec_src(map, user).is_some());
    if !user_ok || tier_of(map, conf, user) != Some(tier) {
        return Err(EINVAL);
    }
    if tier_of(map, conf, tier).is_some()
        || map
            .pools
            .keys()
            .any(|p| *p != user && tier_of(map, conf, *p) == Some(tier))
    {
        return Err(EINVAL);
    }
    let tp = map.pool(tier).ok_or(EINVAL)?;
    if tp.is_erasure() {
        use osdmap::pool::flags::{EC_OPTIMIZATIONS, OMAP};
        if !tp.has_flag(EC_OPTIMIZATIONS) || !tp.has_flag(OMAP) {
            return Err(EINVAL);
        }
    }
    Ok(())
}

/// Valid sources a new master on `tier` needs for user pool `user` (spec 12.1, adr 0776-ec-dedup space rule): the
/// smallest `r` with `r * S > T`, at least 2 (`S`, `T` = bytes stored per logical byte: replicated `size`, EC
/// `(k + m) / k`). The floor keeps unique objects out of the tier. Both pools must exist (else 2).
pub fn min_refs(map: &OsdMap, user: i64, tier: i64) -> u32 {
    let (Some(up), Some(tp)) = (map.pool(user), map.pool(tier)) else {
        return 2;
    };
    // stored bytes per logical byte as a fraction (num, den)
    let factor = |p: &osdmap::pool::PgPool| match peering::map::ec_pool_info(map, p) {
        Some(i) if i.supported => (i.k + i.m, i.k),
        _ => (u32::from(p.size), 1),
    };
    let ((sn, sd), (tn, td)) = (factor(up), factor(tp));
    // r * sn / sd > tn / td  <=>  r * sn * td > tn * sd
    let per_ref = (u64::from(sn) * u64::from(td)).max(1);
    let r = u64::from(tn) * u64::from(sd) / per_ref + 1;
    u32::try_from(r).unwrap_or(u32::MAX).max(2)
}

/// Does every OSD of `acting` advertise the dedup link feature (`osd_xinfo`, adr 0774-dedup-linking gating)?
pub fn acting_has_feature(map: &OsdMap, acting: &[i32]) -> bool {
    let mask = messages::FEATUREMASK_OSD_DEDUP_LINK;
    acting
        .iter()
        .filter(|o| **o >= 0)
        .all(|o| map.osd_features(*o) & mask == mask)
}

#[cfg(test)]
mod tests {
    use super::*;
    use opwire::errno::EINVAL;
    use osdmap::pool::OptVal;

    fn map() -> OsdMap {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../testdata/osdmap/full/0091.bin");
        let mut m = OsdMap::decode_from(&std::fs::read(p).unwrap()).unwrap();
        m.pools.retain(|id, _| matches!(id, 1 | 4));
        for p in m.pools.values_mut() {
            p.opts.0.remove(&POOL_OPT_DEDUP_TIER);
        }
        m
    }

    #[test]
    fn fallback_entries() {
        let t = parse_tiers("3=4| 5 = 0 |3=6|x=1|7=-1|garbage");
        assert_eq!(t, BTreeMap::from([(3, 6), (5, 0)]));
        assert!(parse_tiers("").is_empty());
    }

    #[test]
    fn pool_option_wins_and_tier_zero_is_valid() {
        let mut m = map();
        let conf = DedupConf {
            tiers: BTreeMap::from([(1, 4)]),
            ..Default::default()
        };
        assert_eq!(tier_of(&m, &conf, 1), Some(4));
        assert_eq!(tier_of(&m, &conf, 4), None);
        assert_eq!(tier_of(&m, &conf, 9), None, "no such pool");
        let opts = &mut m.pools.get_mut(&1).unwrap().opts.0;
        opts.insert(POOL_OPT_DEDUP_TIER, OptVal::Int(0));
        assert_eq!(tier_of(&m, &conf, 1), Some(0));
        let opts = &mut m.pools.get_mut(&1).unwrap().opts.0;
        opts.insert(POOL_OPT_DEDUP_TIER, OptVal::Int(-1));
        assert_eq!(tier_of(&m, &conf, 1), None);
    }

    #[test]
    fn topology_rules() {
        let mut m = map();
        let mut conf = DedupConf::default();
        assert_eq!(topology(&m, &conf, 1, 4), Err(EINVAL), "no mapping");
        conf.tiers.insert(1, 4);
        assert_eq!(topology(&m, &conf, 1, 4), Ok(()));
        assert_eq!(
            topology(&m, &conf, 1, 1),
            Err(EINVAL),
            "not the user pool's tier"
        );
        // the tier pool maps to a tier itself
        conf.tiers.insert(4, 1);
        assert_eq!(topology(&m, &conf, 1, 4), Err(EINVAL));
        conf.tiers.remove(&4);
        // a second user pool maps to the same tier
        let mut p2 = m.pools[&1].clone();
        p2.opts.0.insert(POOL_OPT_DEDUP_TIER, OptVal::Int(4));
        m.pools.insert(2, p2);
        assert_eq!(topology(&m, &conf, 1, 4), Err(EINVAL));
        m.pools.remove(&2);
        // EC tier pool: needs FLAG_EC_OPTIMIZATIONS and FLAG_OMAP
        use osdmap::pool::flags::{EC_OPTIMIZATIONS, OMAP};
        let tp = m.pools.get_mut(&4).unwrap();
        tp.ptype = osdmap::pool::TYPE_ERASURE;
        for (opt, omap, ok) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let tp = m.pools.get_mut(&4).unwrap();
            tp.flags &= !(EC_OPTIMIZATIONS | OMAP);
            tp.flags |= if opt { EC_OPTIMIZATIONS } else { 0 } | if omap { OMAP } else { 0 };
            let want = if ok { Ok(()) } else { Err(EINVAL) };
            assert_eq!(topology(&m, &conf, 1, 4), want, "opt {opt} omap {omap}");
        }
        // an EC user pool is refused without `flashstore_dedup_ec_link`, and unless it is an optimized one
        m.pools.get_mut(&4).unwrap().ptype = osdmap::pool::TYPE_REPLICATED;
        m.pools.get_mut(&1).unwrap().ptype = osdmap::pool::TYPE_ERASURE;
        assert_eq!(topology(&m, &conf, 1, 4), Err(EINVAL));
    }

    #[test]
    fn ec_user_pools_with_ec_link() {
        // pool 4 is the optimized EC 4+2 pool of `sized`; make it the user pool of tier 1
        let mut m = sized(3, 3, Some((4, 2)));
        m.pools
            .get_mut(&4)
            .unwrap()
            .opts
            .0
            .remove(&POOL_OPT_DEDUP_TIER);
        let mut conf = DedupConf {
            tiers: BTreeMap::from([(4, 1)]),
            ..Default::default()
        };
        assert_eq!(ec_src(&m, 4), Some((4, 4096)));
        assert_eq!(ec_src(&m, 1), None, "replicated");
        assert_eq!(topology(&m, &conf, 4, 1), Err(EINVAL), "ec_link off");
        conf.ec_link = true;
        assert_eq!(topology(&m, &conf, 4, 1), Ok(()));
        // not optimized: no EC source pool
        m.pools.get_mut(&4).unwrap().flags &= !osdmap::pool::flags::EC_OPTIMIZATIONS;
        assert_eq!(ec_src(&m, 4), None);
        assert_eq!(topology(&m, &conf, 4, 1), Err(EINVAL));
        m.pools.get_mut(&4).unwrap().flags |= osdmap::pool::flags::EC_OPTIMIZATIONS;
        // space rule with an EC source: r * 6/4 > 3 -> 3 (EC 4+2 user pool, replicated size-3 tier)
        assert_eq!(min_refs(&m, 4, 1), 3);
        m.pools.get_mut(&1).unwrap().size = 1;
        assert_eq!(min_refs(&m, 4, 1), 2, "r * 1.5 > 1: the floor");
        m.pools.get_mut(&1).unwrap().size = 2;
        assert_eq!(min_refs(&m, 4, 1), 2, "r * 1.5 > 2");
    }

    /// Pool 1 (user) with `size` and pool 4 (tier) replicated `tsize`, or EC `(k, m)` when `ec` is set.
    fn sized(size: u8, tsize: u8, ec: Option<(u32, u32)>) -> OsdMap {
        let mut m = map();
        m.pools.get_mut(&1).unwrap().size = size;
        let tp = m.pools.get_mut(&4).unwrap();
        tp.size = tsize;
        tp.min_size = tsize.saturating_sub(1).max(1);
        if let Some((k, mm)) = ec {
            use osdmap::pool::flags::{EC_OPTIMIZATIONS, EC_OVERWRITES, OMAP};
            tp.ptype = osdmap::pool::TYPE_ERASURE;
            tp.size = (k + mm) as u8;
            tp.min_size = k as u8 + 1;
            tp.stripe_width = 4096 * k;
            tp.erasure_code_profile = "t".into();
            tp.flags |= EC_OPTIMIZATIONS | EC_OVERWRITES | OMAP;
            for s in 1..k as usize {
                tp.nonprimary_shards.insert(s);
            }
            let prof = [
                ("plugin", "isa"),
                ("technique", "reed_sol_van"),
                ("k", &k.to_string()),
                ("m", &mm.to_string()),
                ("stripe_unit", "4096"),
            ];
            m.erasure_code_profiles.insert(
                "t".into(),
                prof.iter()
                    .map(|(a, b)| (a.to_string(), b.to_string()))
                    .collect(),
            );
        }
        m
    }

    #[test]
    fn min_refs_table() {
        // spec 12.1 table: (source size, tier) -> min_refs
        for (s, t, ec, want) in [
            (3, 3, None, 2),
            (3, 3, Some((4, 2)), 2),
            (2, 3, Some((4, 2)), 2),
            (1, 3, Some((4, 2)), 2),
            (1, 3, None, 4),
            (2, 3, None, 2),
            (1, 2, None, 3),
            (1, 3, Some((2, 1)), 2),
            (1, 3, Some((8, 3)), 2),
        ] {
            let m = sized(s, t, ec);
            assert_eq!(min_refs(&m, 1, 4), want, "S {s} T {t} ec {ec:?}");
        }
        // sizes change between runs: the rule follows the current map
        let mut m = sized(3, 3, None);
        assert_eq!(min_refs(&m, 1, 4), 2);
        m.pools.get_mut(&1).unwrap().size = 1;
        assert_eq!(min_refs(&m, 1, 4), 4);
        assert_eq!(min_refs(&m, 1, 9), 2, "no such tier pool");
    }

    #[test]
    fn features_of_the_acting_set() {
        let mut m = map();
        let mask = messages::FEATUREMASK_OSD_DEDUP_LINK;
        m.osd_xinfo.resize(3, Default::default());
        m.osd_xinfo[0].features = mask | 1;
        m.osd_xinfo[1].features = messages::FEATURE_OSD_DEDUP_LINK;
        assert!(acting_has_feature(&m, &[0, -1]));
        assert!(
            !acting_has_feature(&m, &[0, 1]),
            "bit 55 without its incarnation bit"
        );
        assert!(!acting_has_feature(&m, &[2]));
    }
}
