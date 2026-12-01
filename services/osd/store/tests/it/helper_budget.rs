// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Independent allocation high-water and aggregate remote-permit regression (no device access).

use std::sync::Arc;
use store::obj::keys::{OmapId, omap_key, omap_range};
use store::runs::{PoolShare, RunBuilder, RunPool, RunSet};

const OBJECT: OmapId = OmapId::from_parts(1 << 40, 0x1234_5678, 1);

#[test]
fn helper_reservation_covers_tiny_multipart_publication_and_pool_credit_lifetime() {
    let pool = Arc::new(RunPool::default());
    let a = PoolShare::join(pool.clone(), 4096);
    let b = PoolShare::join(pool.clone(), 4096);
    let permit = a.reserve_helper(6000).unwrap();
    assert!(
        b.reserve_helper(3000).is_none(),
        "aggregate, not per-owner bound"
    );
    drop(a);
    assert_eq!(
        pool.helper_bytes(),
        6000,
        "owner drop cannot release a remotely pinned job"
    );
    drop(permit);
    assert_eq!(pool.helper_bytes(), 0);
    let permit = b.reserve_helper(4096).unwrap();
    assert!(b.reserve_helper(1).is_none());
    drop(permit);

    std::thread::scope(|scope| {
        for _ in 0..4 {
            let share = &b;
            let pool = &pool;
            scope.spawn(move || {
                for _ in 0..1000 {
                    if let Some(credit) = share.reserve_helper(1024) {
                        assert!(pool.helper_bytes() <= 4096);
                        drop(credit);
                    }
                }
            });
        }
    });
    assert_eq!(pool.helper_bytes(), 0);

    let mut s = RunSet::default();
    const N: usize = 4096;
    for i in 0..N {
        let mut r = RunBuilder::default();
        r.push(
            &omap_key(OBJECT, &(i as u32).to_be_bytes()),
            &[],
            &[0],
            b"v",
        );
        s.insert(i as u64 + 1, r.finish(OBJECT).unwrap());
        if i % 64 == 63 {
            let mut c = s.compaction(OBJECT, 64, usize::MAX, 0, &[]).unwrap();
            while !c.step(128) {}
            assert!(s.swap_in(c));
        }
    }
    // 64 inputs with 64 live source-record parts each, not merely 64 large batch parts.
    crate::memcount::reset_peak();
    let baseline = crate::memcount::live();
    let mut c = s.compaction(OBJECT, 64, usize::MAX, 0, &[]).unwrap();
    let reservation = c.reservation();
    while !c.step(128) {}
    c.finish_output();
    for i in (0..N).step_by(2) {
        s.kill(&omap_key(OBJECT, &(i as u32).to_be_bytes()));
    }
    assert!(s.swap_in(c));
    let growth = crate::memcount::peak().saturating_sub(baseline);
    eprintln!("multipart publication allocation growth={growth} reserved={reservation}");
    assert!(
        growth <= reservation,
        "publication peak {growth} > reservation {reservation}"
    );
    assert_eq!(
        s.entries(),
        N,
        "late kills remain in the compacted blob's dead bitmap"
    );
    assert_eq!(
        s.floor(),
        Some(2),
        "killed first part must leave the WAL floor"
    );
    let (lo, hi) = omap_range(OBJECT);
    assert_eq!(s.scan(&lo, &hi).count(), N / 2);
}
