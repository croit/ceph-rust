// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! object_info_t legacy `old_watchers` (entity -> watch): an entity with two watches encodes its lowest cookie's watch,
//! byte-identical to a classic primary for the same state.
mod common;

use common::*;
use denc::types::EntityName;
use replwire::*;

#[test]
fn legacy_old_watchers_keep_the_lowest_cookie_of_an_entity() {
    let mut oi = object_infos().remove(0).1;
    let w7 = oi.watchers.values().next().unwrap().clone();
    let name = EntityName::client(4100);
    let w9 = WatchInfo {
        cookie: 9,
        ..w7.clone()
    };
    oi.watchers.insert((9, name), w9.clone());
    let b = denc::to_vec(&oi).unwrap();
    // old_watchers = count 1, then entity, then its watch; the current map holds (u64 cookie, entity, watch), so a
    // u32 count of 1 right before the entity only occurs in the legacy map
    let entry = |w: &WatchInfo| {
        let mut v = 1u32.to_le_bytes().to_vec();
        v.extend(denc::to_vec(&name).unwrap());
        v.extend(denc::to_vec(w).unwrap());
        v
    };
    let has = |pat: Vec<u8>| b.windows(pat.len()).any(|x| x == pat.as_slice());
    assert!(
        has(entry(&w7)),
        "legacy map holds the lowest cookie's watch"
    );
    assert!(!has(entry(&w9)), "not the highest cookie's");
}
