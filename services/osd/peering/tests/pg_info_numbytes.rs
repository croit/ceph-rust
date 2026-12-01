// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The load-time repair of a persisted `pg_info` (adr 0781): a state whose `num_bytes` this build never counted (no
//! `_numbytes` on the pgmeta object) is flagged `stats_invalid` once, so the next scrub recounts it.
use denc::types::{PgT, SpgT};
use peering::store::PersistedPg;
use pgwire::{PastIntervals, PgInfo, PgLog, PgMissing};

fn spg() -> SpgT {
    SpgT {
        pgid: PgT::new(1, 0),
        shard: denc::types::ShardId::NO_SHARD,
    }
}

/// A persisted PG as a build before adr 0781 left it: `_info` with a store-summed `num_bytes` (a head plus a full-size
/// clone) and no counted marker. Log, missing set and head match the info, so only the marker decides the flag.
fn stored(num_bytes: i64, bytes_counted: bool) -> PersistedPg {
    let mut info = PgInfo::new(spg());
    info.stats.stats.sum.num_bytes = num_bytes;
    PersistedPg {
        info,
        log: PgLog::default(),
        missing: PgMissing {
            may_include_deletes: true,
            ..Default::default()
        },
        past_intervals: PastIntervals::default(),
        epoch: 1,
        bytes_counted,
    }
}

#[test]
fn an_uncounted_info_loads_with_invalid_stats() {
    let mut p = stored(8192, false);
    p.normalize();
    assert!(
        p.info.stats.stats_invalid,
        "a num_bytes that was never counted must be recounted"
    );
    assert_eq!(
        p.info.stats.stats.sum.num_bytes, 8192,
        "the stored value is kept, only flagged"
    );
    assert!(
        p.bytes_counted,
        "flagged once; the next info write carries the marker"
    );
    // normalising again changes nothing (the flag is not re-raised on every load)
    let mut q = p.clone();
    q.normalize();
    assert!(q.info.stats.stats_invalid);
}

#[test]
fn a_counted_info_loads_clean() {
    let mut p = stored(4097, true);
    p.normalize();
    assert!(!p.info.stats.stats_invalid);
    assert_eq!(p.info.stats.stats.sum.num_bytes, 4097);
}
