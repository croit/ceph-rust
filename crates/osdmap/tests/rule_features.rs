// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! `OsdMap::rule_devices_lacking`: which devices a pool's CRUSH rule can select without a feature mask (the dedup
//! linking classic OSD guard, doc/spec/dedup-linking.md 10).
use crush::{
    Bucket, CrushMap, OP_CHOOSELEAF_FIRSTN, OP_EMIT, OP_TAKE, RULE_REPLICATED, Rule, Step,
};
use osdmap::OsdMap;
use osdmap::consts::osd_state;
use osdmap::pool::PgPool;

const MASK: u64 = 1 << 55 | 1 << 57;

/// root -1 = host -2 {0, 1} (class croit-flashstore-osd), host -3 {2} (classic); shadow root -4 (class croit-flashstore-osd) = shadow host -5
/// {0, 1}; rule 0 takes the root, rule 1 the class, rule 2 a missing bucket. OSDs 0, 1 advertise the mask, 2 does not.
fn map() -> OsdMap {
    let mut c = CrushMap::new();
    c.add_bucket(Bucket::straw2(-2, 1, &[(0, 0x10000), (1, 0x10000)]));
    c.add_bucket(Bucket::straw2(-3, 1, &[(2, 0x10000)]));
    c.add_bucket(Bucket::straw2(-1, 10, &[(-2, 0x20000), (-3, 0x10000)]));
    c.add_bucket(Bucket::straw2(-5, 1, &[(0, 0x10000), (1, 0x10000)]));
    c.add_bucket(Bucket::straw2(-4, 10, &[(-5, 0x20000)]));
    let take = |b| {
        Rule::new(
            RULE_REPLICATED,
            vec![
                Step::new(OP_TAKE, b, 0),
                Step::new(OP_CHOOSELEAF_FIRSTN, 0, 0),
                Step::new(OP_EMIT, 0, 0),
            ],
        )
    };
    c.add_rule(0, take(-1));
    c.add_rule(1, take(-4));
    c.add_rule(2, take(-7));
    let mut m = OsdMap::default();
    m.set_max_osd(3);
    for o in 0..3 {
        m.osd_state[o] = osd_state::EXISTS | osd_state::UP;
    }
    m.osd_xinfo[0].features = MASK | 1;
    m.osd_xinfo[1].features = MASK;
    m.osd_xinfo[2].features = 1 << 55; // bit without its incarnation bit
    for (id, rule) in [(1i64, 0u8), (2, 1), (3, 2)] {
        let p = PgPool {
            crush_rule: rule,
            ..Default::default()
        };
        m.pools.insert(id, p);
    }
    m.set_crush(c.encode());
    m
}

#[test]
fn class_rule_with_featured_devices_only_is_clean() {
    assert_eq!(map().rule_devices_lacking(2, MASK), Some(vec![]));
}

#[test]
fn root_with_a_classic_host_is_a_violation() {
    assert_eq!(map().rule_devices_lacking(1, MASK), Some(vec![2]));
}

#[test]
fn one_device_without_the_bit_is_a_violation() {
    let mut m = map();
    m.osd_xinfo[1].features = 0;
    assert_eq!(m.rule_devices_lacking(2, MASK), Some(vec![1]));
    // a device under the rule that does not exist (never booted / destroyed) counts too
    let mut m = map();
    m.osd_state[0] = 0;
    assert_eq!(m.rule_devices_lacking(2, MASK), Some(vec![0]));
}

#[test]
fn unresolvable_rule_or_pool_is_none() {
    let m = map();
    assert_eq!(
        m.rule_devices_lacking(3, MASK),
        None,
        "take of a missing bucket"
    );
    assert_eq!(m.rule_devices_lacking(9, MASK), None, "no such pool");
}
