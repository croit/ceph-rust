// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Adr 0782: a writable mount of a native omap LSM store makes `FEAT_OLSM_SKETCH` durable before any run of this build
//! (format 4 meta extents) exists, so an older build refuses the store instead of reading such a run as corrupt; a tree
//! omap store does not get the bit (it writes no runs and stays mountable by older builds).

use store::dev::{SimClock, SimConfig, SimDisk};
use store::layout::{FEAT_OLSM_SKETCH, MkfsParams, mkfs, read_super};
use store::obj::{Store, StoreCfg};

fn features(disk: &SimDisk) -> u64 {
    read_super(&mut disk.queue(), &mut SimClock::default())
        .unwrap()
        .0
        .features
}

/// Features of a fresh store before and after one writable mount.
fn mount_features(omap_lsm: bool) -> (u64, u64) {
    let disk = SimDisk::new(SimConfig::new(64 << 20));
    mkfs(
        &mut disk.queue(),
        &mut SimClock::default(),
        &MkfsParams {
            shards: 1,
            wal_blocks: 128,
            align_blocks: 1,
            meta_pct: 6,
            omap_lsm,
            ..Default::default()
        },
    )
    .unwrap();
    let before = features(&disk);
    let d = disk.clone();
    let st = Store::mount(move || d.queue(), SimClock::default(), StoreCfg::default())
        .unwrap()
        .0;
    drop(st);
    (before, features(&disk))
}

#[test]
fn a_writable_native_lsm_mount_sets_the_sketch_bit_and_a_tree_store_does_not_get_it() {
    let (before, after) = mount_features(true);
    assert_eq!(before & FEAT_OLSM_SKETCH, 0, "mkfs leaves it to the mount");
    assert_ne!(
        after & FEAT_OLSM_SKETCH,
        0,
        "native LSM store after a mount"
    );
    let (_, after) = mount_features(false);
    assert_eq!(after & FEAT_OLSM_SKETCH, 0, "tree omap store");
}
