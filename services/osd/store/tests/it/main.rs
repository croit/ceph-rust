// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! The store's integration tests in one binary: every former `tests/<name>.rs` target is a module here, so a test is
//! `store::it::<name>::<test>` for nextest and the crate one link unit instead of sixty. Modules are unchanged in
//! content; the shared harness is [`common`], the tree model [`objmodel`] (one copy for all modules, it has no state).
//!
//! Modules whose own target needed a feature stay behind it: `olsm`, `runs` and `olsm_gc_prefix` need `lab`, `rocksdb`
//! and `splinterdb` their backend (and `lab`).

mod common;
mod memcount;
#[path = "common/objmodel.rs"]
mod objmodel;

#[global_allocator]
static ALLOC: memcount::Counted = memcount::Counted;

mod alloc;
mod check_keys;
mod chunked;
mod churn_rss;
mod ckpt_slice;
mod ckptwb;
mod comp;
mod crash;
mod crash_encrypt;
mod dedup;
mod delta;
mod elastic;
mod encrypt_format;
mod expand;
mod fragmented_meta_cells;
mod fsck_olsm;
mod fullrecover;
mod helper_budget;
mod helper_checkpoint_relog;
mod helper_rebase;
mod iu;
mod lazyfree;
mod lease;
mod lend;
mod linkcrash;
mod mkfs;
mod multi;
mod nospace;
mod obj;
#[cfg(feature = "lab")]
mod olsm;
#[cfg(feature = "lab")]
mod olsm_gc_prefix;
mod olsm_sketch_feature;
mod olsm_tombstone_scan;
mod omap_cohorts;
mod omap_hot_read;
mod omap_range_threshold;
mod omap_upgrade;
mod pagepool;
mod perf;
mod perf_names;
mod pg_stats;
mod pile;
mod pool;
mod prewrite;
mod props;
mod reclaim;
mod recompact;
mod repopulate;
#[cfg(all(feature = "rocksdb", feature = "lab"))]
mod rocksdb;
#[cfg(feature = "lab")]
mod runs;
mod scan;
mod shards;
mod shared;
mod space;
#[cfg(all(feature = "splinterdb", feature = "lab"))]
mod splinterdb;
mod subset;
mod tree;
mod upgrade;
mod wal;
mod walks;
mod wirefuzz;
