// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! rev5 WIRE-1: destroying an OSD (new_state EXISTS for an existing OSD) resets its primary affinity the way every
//! affinity set does: a map without any affinity allocates the vector (all default), so the full map encodes it like
//! the mon's and the incremental's full_crc matches.
use osdmap::{Incremental, OsdMap};
use std::path::Path;

#[test]
fn destroy_allocates_the_primary_affinity_vector() {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/osdmap/purge");
    let mut m = OsdMap::decode_from(&std::fs::read(d.join("full_0113.bin")).unwrap()).unwrap();
    m.osd_primary_affinity.clear();
    let osd = (0..m.max_osd as i32)
        .find(|&o| m.exists(o))
        .expect("an existing osd");
    let mut inc = Incremental {
        fsid: m.fsid,
        epoch: m.epoch + 1,
        ..Default::default()
    };
    inc.new_state.insert(osd, osdmap::consts::osd_state::EXISTS);
    m.apply_incremental(&inc).unwrap();
    assert!(!m.exists(osd));
    assert_eq!(m.osd_primary_affinity.len(), m.max_osd as usize);
    assert!(
        m.osd_primary_affinity
            .iter()
            .all(|&a| a == osdmap::consts::WEIGHT_IN)
    );
}
