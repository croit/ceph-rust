// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Multi-core simulation (adr 0031): N `Osd` cores of one OSD over a simulated NVMe device, cross-core messages moved
//! by hand, clients and the mon played by the test. No sockets: frames are fed to / read from the cores' links.
use crate::meta::{Identity, MetaStore};
use crate::nvmestore::{Nvme, NvmeMeta, open_nvme, open_nvme_pgs};
use crate::osd::{DrainGate, ExitCk, Init, Listener, Osd, OsdConfig, State};
use crate::xcore::{ConnInfo, CoreSpec, XMsg};
use denc::types::{
    EntityAddr, EntityAddrVec, EntityName, Eversion, Hobject, PgShard, PgT, ShardId, SnapId, SpgT,
    Time, Uuid,
};
use messages::{CompatSet, MOSDMap, OsdSuperblock};
use opexec::caps::Caps;
use opwire::{ClientMsg, MOSDOp, MOSDOpReply, OsdOp};
use osdmap::OsdMap;
use osdmap::consts::{osd_state, release};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use store::dev::{SimClock, SimConfig, SimDev, SimDisk};
use store::layout::{MkfsParams, mkfs};
use store::obj::{Store, StoreCfg};

#[path = "compressopt_tests.rs"]
mod compressopt_tests;
#[path = "crcopt_tests.rs"]
mod crcopt_tests;
#[path = "ctrsnap_tests.rs"]
mod ctrsnap_tests;
#[path = "omap_stats_tests.rs"]
mod omap_stats;
#[path = "omap_threshold_runtime_tests.rs"]
mod omap_threshold_runtime;
#[path = "oob_delivery_tests.rs"]
mod oob_delivery;
#[path = "op_limits_tests.rs"]
mod op_limits;
#[path = "oversize_tests.rs"]
mod oversize;

type B = Nvme<SimDev, SimClock>;

/// The session of a test link to peer `name` (all features, `global_id` 1).
pub(crate) fn peer_info(name: EntityName, addrs: EntityAddrVec, lossy: bool) -> msgr2::PeerInfo {
    msgr2::PeerInfo {
        name,
        addrs,
        features: u64::MAX,
        lossy,
        resumed: false,
        global_id: 1,
        auth_name: None,
    }
}

const S: u32 = 8;

#[test]
fn worker_wal_tail_loss_report_retries_until_acknowledged() {
    let mut mc = Mc::new(2);
    mc.osds.clear();
    let mut dev = mc.disk.queue();
    let mut clk = SimClock::default();
    let (sb, dirs) = store::layout::read_super(&mut dev, &mut clk).unwrap();
    let dir = &dirs[1];
    let root = store::layout::read_root(&mut dev, &mut clk, dir).unwrap();
    let lpb = store::BLK as u64 / u64::from(sb.lba_size);
    mc.disk
        .fail_reads((dir.wal_start + root.wal_tail_pos) * lpb, lpb);

    mc.delay = Some(|_, msg| matches!(msg, XMsg::WalTailLossLog { .. }));
    mc.boot();
    mc.disk.clear_faults();
    let origin = mc.osds[1].pg.store.wal_tail_loss_origins().pop().unwrap();
    let id = origin.id();
    assert!(!mc.osds[1].pg.store.wal_tail_loss_reported(&id));
    assert!(mc.osds[0].cmds.wal_tail_loss_logs.is_empty());
    let (from, dst, log) = mc.delayed.pop().unwrap();
    assert_eq!((from, dst), (1, 0));
    mc.osds[0].on_xmsg(from, log, mc.t);
    mc.osds[0].poll_wal_tail_loss();
    mc.settle();
    assert_eq!(mc.osds[0].cmds.wal_tail_loss_logs.len(), 1);
    assert!(!mc.osds[1].pg.store.wal_tail_loss_reported(&id));

    // Restart with a log accepted by core 0 but still waiting for the monitor.
    mc.delay = None;
    mc.restart();
    assert_eq!(mc.osds[0].cmds.wal_tail_loss_logs.len(), 1);
    assert!(!mc.osds[1].pg.store.wal_tail_loss_reported(&id));

    // Deliver the notification that core 0 sends after the monitor ACK.
    mc.osds[1].on_xmsg(
        0,
        XMsg::WalTailLossLogged {
            shard: origin.shard,
            id: id.clone().into_boxed_str(),
        },
        mc.t,
    );
    mc.settle();
    assert!(mc.osds[1].pg.store.wal_tail_loss_reported(&id));
    mc.restart();
    assert!(mc.osds[0].cmds.wal_tail_loss_logs.is_empty());
}

fn helper_batch(batch: usize) -> BTreeMap<Vec<u8>, Vec<u8>> {
    (batch * 1024..(batch + 1) * 1024)
        .map(|i| (format!("k{i:06}").into_bytes(), vec![batch as u8; 64]))
        .collect()
}

fn helper_counter(mc: &Mc, core: usize, name: &str) -> u64 {
    mc.osds[core].pg.store.with_store(|s| {
        s.perf_counters()
            .into_iter()
            .find(|(n, _, _)| *n == name)
            .unwrap()
            .2
    })
}

fn helper_read(mc: &mut Mc, client: u64, tid: u64) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut all = BTreeMap::new();
    let mut after = Vec::new();
    for page in 0..256 {
        let op = mc.op(
            1,
            "helper-object",
            vec![OsdOp::omap_get_vals(&after, 512, b"")],
        );
        let replies = mc.call(0, client, tid + page, op);
        if replies.is_empty() {
            for (core, o) in mc.osds.iter().enumerate() {
                eprintln!(
                    "helper core {core} inflight={} {}",
                    mc.disk.inflight(),
                    o.pg.store.with_store(|s| s.diag())
                );
                o.pg.store.with_store(|s| {
                    for ss in &s.shards {
                        eprintln!("helper shard {} {:?}", ss.idx, ss.sh.olsm_stats());
                    }
                });
            }
        }
        assert_eq!(
            replies.len(),
            1,
            "cores={} tid={tid} page={page} after={after:?}",
            mc.n
        );
        assert_eq!(replies[0].1.result, 0);
        let out: opwire::payload::OmapValsOut =
            denc::from_slice(&replies[0].1.ops[0].outdata).unwrap();
        assert!(out.vals.keys().all(|k| *k > after));
        if let Some(k) = out.vals.keys().next_back() {
            after = k.clone();
        }
        all.extend(out.vals);
        if !out.truncated {
            return all;
        }
    }
    panic!("helper read pagination did not terminate");
}

/// `osd_scrub_queued_snaptrims_limit` (spec scrub.md 12.1.3): the control core sums the cores' reported snap-trim
/// queue lengths, holds the OSD-wide value in its own gate and broadcasts it to the other cores.
#[test]
fn snap_trim_queue_length_reaches_the_scrub_gate() {
    let mut mc = Mc::new(2);
    mc.up();
    mc.osds[0].cl.stats[1] = Some(crate::xcore::CoreStats {
        snap_trimq: 7,
        ..Default::default()
    });
    mc.osds[0].sync_scrub_snaptrims();
    assert_eq!(mc.osds[0].pg.set.scrub_snaptrims(), 7, "own gate");
    mc.settle();
    assert_eq!(
        mc.osds[1].pg.set.scrub_snaptrims(),
        7,
        "the other core learned the OSD-wide value"
    );
}

/// A worker core must not overwrite the broadcast OSD-wide value with its local count: core 0 holds trims above the
/// limit, core 1 has none and must still refuse low-urgency scrub starts.
#[test]
fn worker_keeps_broadcast_snap_trim_total() {
    let mut mc = Mc::new(2);
    mc.up();
    mc.osds[0].cl.stats[1] = Some(crate::xcore::CoreStats {
        snap_trimq: 600,
        ..Default::default()
    });
    mc.osds[0].sync_scrub_snaptrims();
    mc.settle();
    assert_eq!(mc.osds[1].pg.set.scrub_snaptrims(), 600);
    mc.osds[1].sync_scrub_snaptrims();
    assert_eq!(
        mc.osds[1].pg.set.scrub_snaptrims(),
        600,
        "worker keeps the broadcast value"
    );
}

#[test]
fn failsafe_space_growth_failure_logs_without_fullness_and_retains_failure_context() {
    let mut mc = Mc::new(2);
    mc.up();
    mc.t += Duration::from_secs(2);
    let mut stats = mc.osds[1].local_stats();
    stats.sampled_at = mc.t - Duration::from_millis(750);
    let shard = &mut stats.space_shards[0];
    let id = shard.shard;
    shard.meta_grow_blocked = true;
    shard.meta_growth_failure = Some(peering::store::MetaGrowthFailure {
        sequence: 3,
        reason: "no_contiguous_run",
        unix_time_ns: 1_700_000_000_123_456_789,
        store_poll_time_ns: 123_000_000,
        requested_free_pages: 2048,
        free_meta_pages: 1024,
        cell_blocks: 256,
        pages_per_cell: 128,
        free_data_blocks: 1000,
        held_data_blocks: 12,
        reserved_data_blocks: 4,
        reserve_data_blocks: 100,
        image_bytes: 256,
        image_reserve_bytes: 64,
        deferred_image_bytes: 0,
        image_needed_bytes: 344,
        image_limit_bytes: 8192,
        free_windows: 0,
    });
    let records = |o: &Osd<B>| -> Vec<serde_json::Value> {
        o.logs
            .iter()
            .filter_map(|s| {
                s.split_once("metadata growth blocked ")
                    .map(|(_, s)| serde_json::from_str(s).unwrap())
            })
            .collect()
    };
    let o = &mut mc.osds[0];
    o.logs.clear();
    o.levels.set(
        crate::loglevel::Subsys::Osd,
        crate::loglevel::Level::new(0, 0),
    );
    o.on_xmsg(1, XMsg::Stats(Box::new(stats.clone())), mc.t);
    assert!(
        !o.pg.failsafe,
        "a failed growth attempt alone must not change admission"
    );
    let first = records(o);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0]["core"], 1);
    assert_eq!(first[0]["shard"], id);
    assert_eq!(first[0]["report_age_ms"], 750);
    assert_eq!(first[0]["failed_attempts_since_previous_log"], 3);
    assert_eq!(first[0]["failure"]["reason"], "no_contiguous_run");
    assert_eq!(
        first[0]["failure"]["unix_time_ns"],
        1_700_000_000_123_456_789u64
    );
    assert_eq!(first[0]["failure"]["cell_bytes"], 1 << 20);
    o.on_xmsg(1, XMsg::Stats(Box::new(stats.clone())), mc.t);
    assert_eq!(
        records(o).len(),
        1,
        "repeated reports do not repeat the failure log"
    );

    // A later report can observe recovery; the retained failure payload still describes its original attempt.
    stats.space_shards[0].meta_grow_blocked = false;
    stats.space_shards[0]
        .meta_growth_failure
        .as_mut()
        .unwrap()
        .sequence = 5;
    o.on_xmsg(1, XMsg::Stats(Box::new(stats.clone())), mc.t);
    let later = records(o);
    assert_eq!(later.len(), 2);
    assert_eq!(later[1]["failed_attempts_since_previous_log"], 2);
    assert_eq!(later[1]["currently_blocked"], false);
    o.pg.failsafe = true; // exercise a clearing record with that worker's retained cause
    o.update_local_failsafe();
    let transitions = failsafe_records(o);
    let detail = &transitions.last().unwrap()["cores"][1]["shards"][0]["meta_growth_failure"];
    assert_eq!(detail["reason"], "no_contiguous_run");
    assert_eq!(detail["sequence"], 5);
    assert_eq!(detail["unix_time_ns"], 1_700_000_000_123_456_789u64);
    stats.space_shards[0]
        .meta_growth_failure
        .as_mut()
        .unwrap()
        .sequence = 4;
    o.on_xmsg(1, XMsg::Stats(Box::new(stats)), mc.t);
    assert_eq!(
        records(o).len(),
        2,
        "an older sample does not log an old failure again"
    );
}

fn failsafe_records(o: &Osd<B>) -> Vec<serde_json::Value> {
    o.logs
        .iter()
        .filter_map(|s| {
            s.split_once("local failsafe full transition ")
                .map(|(_, json)| serde_json::from_str(json).unwrap())
        })
        .collect()
}

/// `osd_failsafe_full_ratio` in percent (`97`, classic spelling) is 0.97: a full device trips the failsafe.
#[test]
fn failsafe_ratio_in_percent_is_normalized() {
    let mut mc = Mc::new(2);
    mc.up();
    let mut stats = mc.osds[1].local_stats();
    stats.space = Some(peering::Space {
        total: 1 << 30,
        available: 0,
        allocated: 1 << 30,
        ..Default::default()
    });
    mc.osds[0].cl.stats[1] = Some(stats);
    let o = &mut mc.osds[0];
    o.levels.set(
        crate::loglevel::Subsys::Osd,
        crate::loglevel::Level::new(0, 0),
    );
    o.conf
        .set(
            crate::config::Level::Override,
            "osd_failsafe_full_ratio",
            "97",
        )
        .unwrap();
    o.update_local_failsafe();
    assert!(o.pg.failsafe);
    let r = &failsafe_records(o)[0];
    assert_eq!(r["configured_ratio"], 0.97);
}

#[test]
fn failsafe_space_transition_reports_exact_inputs_age_missing_core_and_shards() {
    let mut mc = Mc::new(3);
    mc.up();
    mc.t = Duration::from_secs(20);
    for o in &mut mc.osds {
        o.now = mc.t;
    }
    let mut stats = mc.osds[1].local_stats();
    stats.sampled_at = Duration::from_secs(1);
    stats.space = Some(peering::Space {
        total: 1 << 30,
        available: 0,
        allocated: 1 << 30,
        ..Default::default()
    });
    assert!(!stats.space_shards.is_empty());
    mc.osds[0].cl.stats[1] = Some(stats);
    mc.osds[0].cl.stats[2] = None;
    let o = &mut mc.osds[0];
    o.levels.set(
        crate::loglevel::Subsys::Osd,
        crate::loglevel::Level::new(0, 0),
    ); // protection transitions remain visible even when ordinary logs are suppressed
    o.conf
        .set(
            crate::config::Level::Override,
            "osd_failsafe_full_ratio",
            "0.99",
        )
        .unwrap();
    Arc::make_mut(o.map.as_mut().unwrap()).full_ratio = 0.995;
    let expected = o.statfs_all();
    o.update_local_failsafe();
    assert!(o.pg.failsafe);
    let records = failsafe_records(o);
    assert_eq!(records.len(), 1);
    let r = &records[0];
    assert_eq!(r["enabled"], true);
    assert_eq!(r["configured_ratio"], 0.99);
    assert_eq!(r["threshold_ratio"], f64::from(0.995f32));
    assert_eq!(r["aggregate"]["total_bytes"], expected.total);
    assert_eq!(r["aggregate"]["available_bytes"], expected.available);
    assert_eq!(r["aggregate"]["fill_ratio"], 1.0);
    assert!(
        r["aggregate"]["available_before_clamp_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(r["fullest_core"], 1);
    assert_eq!(r["cores"][1]["sample_age_ms"], 19000);
    assert_eq!(r["cores"][1]["space"]["pooled"], false);
    let ids: Vec<_> = r["cores"][1]["shards"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["shard"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, vec![1, 4, 7]);
    assert_eq!(r["cores"][2]["reported"], false);
    assert!(r["cores"][2]["sample_age_ms"].is_null());
    assert!(r["cores"][2]["space"].is_null());
    o.update_local_failsafe();
    assert_eq!(
        failsafe_records(o).len(),
        1,
        "unchanged state must not repeat diagnostic"
    );
    mc.settle();
    assert!(mc.osds.iter().all(|o| o.pg.failsafe));

    // Same full worker becomes pooled with room in the pool (its fullest shard reads 0): its own sum no longer clamps
    // the aggregate.
    let o = &mut mc.osds[0];
    let stats = o.cl.stats[1].as_mut().unwrap();
    stats.space.as_mut().unwrap().pooled = true;
    stats.sampled_at = Duration::from_secs(21); // saturating age if the sender clock is ahead
    o.update_local_failsafe();
    let records = failsafe_records(o);
    assert_eq!(records.len(), 2);
    assert_eq!(records[1]["enabled"], false);
    assert_eq!(records[1]["cores"][1]["space"]["pooled"], true);
    assert_eq!(records[1]["cores"][1]["sample_age_ms"], 0);
    mc.settle();
    assert!(mc.osds.iter().all(|o| !o.pg.failsafe));
}

#[test]
fn failsafe_space_single_core_clear_has_live_shards_and_no_spurious_activation() {
    let mut mc = Mc::new(1);
    mc.up();
    let o = &mut mc.osds[0];
    o.logs.clear();
    o.update_local_failsafe();
    assert!(
        failsafe_records(o).is_empty(),
        "healthy unchanged state is silent"
    );
    o.pg.failsafe = true;
    o.update_local_failsafe();
    let records = failsafe_records(o);
    assert_eq!(records.len(), 1);
    let r = &records[0];
    assert_eq!(r["enabled"], false);
    assert_eq!(r["cores"].as_array().unwrap().len(), 1);
    assert_eq!(r["cores"][0]["sample_age_ms"], 0);
    assert_eq!(r["cores"][0]["reported"], true);
    let shards = r["cores"][0]["shards"].as_array().unwrap();
    assert_eq!(shards.len(), S as usize);
    for (shard, detail) in shards.iter().enumerate() {
        assert_eq!(detail["shard"], shard as u64);
        assert!(detail["space"]["total_bytes"].as_u64().unwrap() > 0);
        assert!(detail["meta_usable_pages"].as_u64().unwrap() > 0);
        assert!(!detail["meta_grow_blocked"].as_bool().unwrap());
    }
}

#[test]
fn compaction_helpers_execute_on_another_core_and_single_core_stays_inline() {
    for cores in [1, 2, 4] {
        let mut mc = Mc::with_helpers(cores);
        mc.up();
        let cl = mc.client(0);
        let mut expected = BTreeMap::new();
        let probe = mc.op(1, "helper-object", vec![]);
        let owner = mc.osds[0].input_shard(probe.pgid.pgid) % cores;
        for batch in 0..8 {
            let vals = helper_batch(batch);
            let op = mc.op(1, "helper-object", vec![OsdOp::omap_set_vals(&vals)]);
            let r = mc.call(0, cl, batch as u64 + 1, op);
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].1.result, 0);
            expected.extend(vals);
        }
        assert_eq!(helper_read(&mut mc, cl, 20), expected);
        let served = (0..cores)
            .filter(|c| *c != owner)
            .map(|c| helper_counter(&mc, c, "run_helper_served"))
            .sum::<u64>();
        if cores == 1 {
            assert_eq!(helper_counter(&mc, owner, "run_helper_jobs"), 0);
        } else {
            assert!(
                served > 0,
                "different logical core actually built output/Bloom"
            );
            assert!(helper_counter(&mc, owner, "run_helper_done") > 0);
        }
        mc.restart();
        let map = mc.map(12, 12);
        mc.deliver(map);
        mc.run_for(Duration::from_secs(3));
        let cl = mc.client(0);
        assert_eq!(
            helper_read(&mut mc, cl, 21),
            expected,
            "crash-style remount"
        );
    }
}

/// Omap LSM flush / merge rounds (adr 0610 am. 3) run on another core of a multi-core OSD by default; a single-core OSD
/// steps them inline. Contents survive a restart either way.
#[test]
fn olsm_rounds_run_on_helper_cores_and_single_core_stays_inline() {
    for cores in [1, 2, 3] {
        let mut mc = Mc::with_olsm(cores, 512);
        mc.up();
        let cl = mc.client(0);
        let mut expected = BTreeMap::new();
        let probe = mc.op(1, "helper-object", vec![]);
        let owner = mc.osds[0].input_shard(probe.pgid.pgid) % cores;
        for batch in 0..40 {
            let vals = helper_batch(batch);
            let op = mc.op(1, "helper-object", vec![OsdOp::omap_set_vals(&vals)]);
            let r = mc.call(0, cl, batch as u64 + 1, op);
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].1.result, 0);
            expected.extend(vals);
        }
        mc.run_for(Duration::from_secs(1));
        assert_eq!(helper_read(&mut mc, cl, 1000), expected);
        let c = |n| helper_counter(&mc, owner, n);
        assert!(
            c("olsm_flushes") >= 8 && c("olsm_merges") >= 1,
            "cores {cores}"
        );
        if cores == 1 {
            assert_eq!(c("olsm_helper_rounds"), 0);
            assert!(c("olsm_inline_rounds") > 0);
        } else {
            assert!(c("olsm_helper_rounds") > 0, "cores {cores}");
            assert_eq!(c("olsm_inline_rounds"), 0, "cores {cores}");
        }
        mc.restart();
        let map = mc.map(12, 12);
        mc.deliver(map);
        mc.run_for(Duration::from_secs(3));
        let cl = mc.client(0);
        assert_eq!(helper_read(&mut mc, cl, 2000), expected, "remount");
    }
}

#[test]
fn compaction_helper_delayed_result_is_bounded_and_cannot_resurrect_clear() {
    let mut mc = Mc::with_helpers(2);
    mc.up();
    mc.delay = Some(|_, m| matches!(m, XMsg::CompactDone(_)));
    let cl = mc.client(0);
    let mut expected = BTreeMap::new();
    for batch in 0..8 {
        let vals = helper_batch(batch);
        let op = mc.op(1, "helper-object", vec![OsdOp::omap_set_vals(&vals)]);
        let r = mc.call(0, cl, batch as u64 + 1, op);
        assert_eq!(r.len(), 1, "foreground continues while result is held");
        assert_eq!(r[0].1.result, 0);
        expected.extend(vals);
    }
    assert_eq!(mc.delayed.len(), 1, "one credit includes return transit");
    let owner = mc.delayed[0].1;
    assert_ne!(mc.delayed[0].0, owner);
    assert!(helper_counter(&mc, owner, "run_helper_reserved") > 0);
    assert_eq!(helper_read(&mut mc, cl, 20), expected);
    let vals = helper_batch(10);
    let op = mc.op(
        1,
        "helper-object",
        vec![OsdOp::omap_clear(), OsdOp::omap_set_vals(&vals)],
    );
    assert_eq!(mc.call(0, cl, 200, op)[0].1.result, 0);
    mc.release_delayed();
    assert_eq!(helper_read(&mut mc, cl, 300), vals);
    assert_eq!(helper_counter(&mc, owner, "run_helper_reserved"), 0);
    assert!(helper_counter(&mc, owner, "run_helper_lost") > 0);
}

#[test]
fn compaction_helper_return_from_old_incarnation_is_ignored_after_restart() {
    let mut mc = Mc::with_helpers(2);
    mc.up();
    mc.delay = Some(|_, m| matches!(m, XMsg::CompactDone(_)));
    let cl = mc.client(0);
    let mut expected = BTreeMap::new();
    for batch in 0..4 {
        let vals = helper_batch(batch);
        let op = mc.op(1, "helper-object", vec![OsdOp::omap_set_vals(&vals)]);
        assert_eq!(mc.call(0, cl, batch as u64 + 1, op)[0].1.result, 0);
        expected.extend(vals);
    }
    assert_eq!(mc.delayed.len(), 1);
    mc.restart();
    let map = mc.map(12, 12);
    mc.deliver(map);
    mc.run_for(Duration::from_secs(3));
    mc.release_delayed();
    let cl = mc.client(0);
    assert_eq!(helper_read(&mut mc, cl, 20), expected);
}

#[test]
fn compaction_helper_shutdown_declines_job_without_redispatch_livelock() {
    let mut mc = Mc::with_helpers(2);
    mc.up();
    mc.delay = Some(|_, m| matches!(m, XMsg::CompactWork(_)));
    let cl = mc.client(0);
    for batch in 0..4 {
        let op = mc.op(
            1,
            "helper-object",
            vec![OsdOp::omap_set_vals(&helper_batch(batch))],
        );
        assert_eq!(mc.call(0, cl, batch as u64 + 1, op)[0].1.result, 0);
    }
    assert_eq!(mc.delayed.len(), 1);
    let (owner, helper) = (mc.delayed[0].0, mc.delayed[0].1);
    mc.osds[helper].state = State::Stopping;
    mc.release_delayed();
    assert_eq!(helper_counter(&mc, owner, "run_helper_jobs"), 1);
    assert_eq!(helper_counter(&mc, owner, "run_helper_reserved"), 0);
}

fn publish_utilization(mc: &mut Mc, core: usize) {
    if core != 0 {
        let snapshot = mc.osds[core].local_stats();
        mc.osds[0].on_xmsg(core, XMsg::Stats(Box::new(snapshot)), mc.t);
    }
}

fn recreate_utilization_pg(mc: &mut Mc, core: usize, spg: SpgT) {
    let o = &mut mc.osds[core];
    let actions = o.pg.set.detach(o.pg_mono(), spg, &o.pg.store);
    o.pg_exec(actions);
    assert!(o.pg.set.pg(spg).is_none());
    let actions = o.pg.set.adopt(o.pg_mono(), spg, &o.pg.store);
    o.pg_exec(actions);
    assert_eq!(o.pg.set.pg(spg).unwrap().counters().work_ops, 0);
}

#[test]
fn utilization_reset_tracks_local_and_worker_pg_lifetimes() {
    for cores in [1, 2] {
        let mut mc = Mc::new(cores);
        mc.up();
        let core = cores - 1;
        let spg = *mc.osds[core].pg.set.pgs().next().unwrap().0;
        let name = format!(
            "flashstore_pg_{core}_{}_{:x}_s{}",
            spg.pgid.pool, spg.pgid.seed, spg.shard.0
        );
        mc.osds[core].note_pg_work(spg, 6, 6);
        mc.osds[core].note_core_busy(6);
        publish_utilization(&mut mc, core);
        let baseline = mc.osds[0].perf_dump(None, None)[&name]["ops"]
            .as_u64()
            .unwrap();
        assert!(baseline >= 6);
        mc.osds[0].perf_reset("all");
        recreate_utilization_pg(&mut mc, core, spg);
        for count in 0..=baseline + 1 {
            if count > 0 {
                mc.osds[core].note_pg_work(spg, 1, 1);
                mc.osds[core].note_core_busy(1);
            }
            publish_utilization(&mut mc, core);
            let expected = mc.osds[core]
                .pg_utilization()
                .into_iter()
                .find(|(s, _)| *s == spg)
                .unwrap()
                .1;
            let dump = mc.osds[0].perf_dump(None, None);
            assert_eq!(
                dump[&name]["ops"], count,
                "fresh PG lifetime at count {count}"
            );
            assert_eq!(dump[&name]["busy_ns"], expected.busy_ns);
            assert_eq!(dump[&name]["bytes"], expected.bytes);
            assert_eq!(
                dump[&name].as_object().unwrap().len(),
                3,
                "lifetime IDs stay internal"
            );
            assert_eq!(
                dump[format!("flashstore_core_{core}")]["ops"],
                count,
                "core counters retain their process lifetime across PG replacement"
            );
        }
        mc.osds[0].perf_reset("all");
        mc.osds[core].note_pg_work(spg, 1, 1);
        mc.osds[core].note_core_busy(1);
        publish_utilization(&mut mc, core);
        let dump = mc.osds[0].perf_dump(None, None);
        for counter in ["busy_ns", "ops", "bytes"] {
            assert_eq!(dump[&name][counter], 1);
        }
    }
}

#[test]
fn utilization_reset_detects_replacement_between_worker_snapshots() {
    let mut mc = Mc::new(2);
    mc.up();
    let spg = *mc.osds[1].pg.set.pgs().next().unwrap().0;
    let name = format!(
        "flashstore_pg_1_{}_{:x}_s{}",
        spg.pgid.pool, spg.pgid.seed, spg.shard.0
    );
    mc.osds[1].note_pg_work(spg, 6, 6);
    mc.osds[1].note_core_busy(6);
    publish_utilization(&mut mc, 1);
    let old = mc.osds[0].perf_dump(None, None)[&name].clone();
    let baseline = old["ops"].as_u64().unwrap();
    mc.osds[0].perf_reset("all");
    recreate_utilization_pg(&mut mc, 1, spg);
    mc.osds[1].note_pg_work(spg, baseline + 3, old["bytes"].as_u64().unwrap() + 3);
    mc.osds[1].note_core_busy(old["busy_ns"].as_u64().unwrap() + 3);
    publish_utilization(&mut mc, 1);
    let expected = mc.osds[1]
        .pg_utilization()
        .into_iter()
        .find(|(s, _)| *s == spg)
        .unwrap()
        .1;
    let dump = mc.osds[0].perf_dump(None, None);
    for (counter, value) in [
        ("busy_ns", expected.busy_ns),
        ("ops", expected.ops),
        ("bytes", expected.bytes),
    ] {
        assert!(value > old[counter].as_u64().unwrap());
        assert_eq!(
            dump[&name][counter], value,
            "the new PG exceeded the old {counter} baseline before its first worker snapshot"
        );
    }
}

#[test]
fn utilization_diagnostics_show_hot_pg_without_changing_mgr_catalogue() {
    let mut mc = Mc::new(1);
    mc.up();
    let cl = mc.client(0);
    let op = mc.op(1, "util-hot", vec![OsdOp::writefull(vec![7; 4096])]);
    let spg = op.pgid;
    let name = format!(
        "flashstore_pg_0_{}_{:x}_s{}",
        spg.pgid.pool, spg.pgid.seed, spg.shard.0
    );
    let before = mc.osds[0].perf_dump(None, None);
    let ops = before[&name]["ops"].as_u64().unwrap_or(0);
    let bytes = before[&name]["bytes"].as_u64().unwrap_or(0);
    assert_eq!(mc.call(0, cl, 1, op)[0].1.result, 0);
    let op = mc.op(1, "util-hot", vec![OsdOp::read(0, 4096)]);
    assert_eq!(mc.call(0, cl, 2, op)[0].1.result, 0);
    let o = &mut mc.osds[0];
    o.note_core_busy(1_000); // the runtime loop reports the iteration; the PGs that ran get its time
    let dump = o.perf_dump(None, None);
    assert_eq!(dump[&name]["ops"].as_u64().unwrap() - ops, 2);
    assert_eq!(dump[&name]["bytes"].as_u64().unwrap() - bytes, 8192);
    assert!(dump[&name]["busy_ns"].as_u64().unwrap() > 0);
    assert!(dump["flashstore_core_0"]["ops"].as_u64().unwrap() >= 2);
    // store checkpoint / back-pressure section (adr 0021 am. 43)
    let s = &dump["flashstore_store_0"];
    assert!(s["txns"].as_u64().unwrap() >= 1);
    assert!(s["dirty_hard"].as_u64().unwrap() > s["dirty_soft"].as_u64().unwrap());
    assert!(s["wal_blocks"].as_u64().unwrap() > 0);
    assert_eq!(s["parked_txns"], 0);
    assert!(
        o.counters_now()
            .keys()
            .all(|k| !k.starts_with("flashstore_core_") && !k.starts_with("flashstore_pg_"))
    );
    o.perf_reset("all");
    let reset = o.perf_dump(None, None);
    assert_eq!(reset[&name]["ops"], 0);
    assert_eq!(reset[&name]["bytes"], 0);
    assert_eq!(reset[&name]["busy_ns"], 0);
}

#[test]
#[ignore = "T4: PG dispatch instrumentation benchmark; run explicitly"]
fn utilization_dispatch_bench() {
    let mut mc = Mc::new(1);
    mc.up();
    let o = &mut mc.osds[0];
    let spg = *o.pg.set.pgs().next().unwrap().0;
    o.pg_run(spg, |_, _| {});
    let n = 100_000;
    let start = std::time::Instant::now();
    for _ in 0..n {
        o.pg_run(spg, |e, _| {
            std::hint::black_box(e);
        });
    }
    eprintln!(
        "utilization_dispatch ns/call={}",
        start.elapsed().as_nanos() / n
    );
}

/// Cost breakdown of the counter dumps and the periodic reports on the control core: 4 cores, `NV_PD_PGS` (128) PGs.
/// `cargo test --release -p osd --lib perf_dump_cost_bench -- --ignored --nocapture`
#[test]
#[ignore = "T4: admin counter dump cost breakdown; run explicitly"]
fn perf_dump_cost_bench() {
    use std::hint::black_box;
    let mut mc = Mc::new(4);
    mc.pool4 = std::env::var("NV_PD_PGS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(128);
    mc.up();
    write_read_all(&mut mc, 4, "pd", 64, 1);
    mc.run_for(Duration::from_secs(2));
    let n = 300u32;
    let row = |name: &str, f: &mut dyn FnMut()| {
        f();
        let mut v: Vec<u128> = (0..n)
            .map(|_| {
                let t = std::time::Instant::now();
                f();
                t.elapsed().as_nanos()
            })
            .collect();
        v.sort_unstable();
        eprintln!(
            "perf_dump_cost {name:<28} median {:>8.1} us  p90 {:>8.1} us",
            v[v.len() / 2] as f64 / 1e3,
            v[v.len() * 9 / 10] as f64 / 1e3
        );
    };
    mc.osds[0].sample_counters();
    let req = |o: &Osd<B>, doc| crate::ctrsnap::CounterReq {
        snap: o.counter_snap(),
        doc,
        logger: None,
        counter: None,
    };
    let dump_len = req(&mc.osds[0], crate::ctrsnap::Doc::PerfDump)
        .render(true)
        .len();
    eprintln!(
        "perf_dump_cost pgs {} dump {dump_len} B compact",
        mc.pool4 + 8
    );
    {
        let o = &mc.osds[0];
        // control core: per request
        row("core0 counter_snap", &mut || {
            black_box(o.counter_snap());
        });
        // every core once a second
        row("core tick counter_sample", &mut || {
            black_box(o.counter_sample());
        });
        row("core0 tick control sample", &mut || {
            black_box(o.fresh_counter_snap());
        });
        row("core0 op_perf_all", &mut || {
            black_box(o.op_perf_all());
        });
        // admin socket thread
        for (name, doc, compact) in [
            (
                "render perf dump compact",
                crate::ctrsnap::Doc::PerfDump,
                true,
            ),
            (
                "render perf dump pretty",
                crate::ctrsnap::Doc::PerfDump,
                false,
            ),
            (
                "render counter dump compact",
                crate::ctrsnap::Doc::CounterDump,
                true,
            ),
            (
                "render perf schema pretty",
                crate::ctrsnap::Doc::PerfSchema,
                false,
            ),
        ] {
            let r = req(o, doc);
            row(name, &mut || {
                black_box(r.render(compact));
            });
        }
        // MMgrReport (control core, every stats period)
        row("core0 mgr counters", &mut || {
            black_box(o.counters());
        });
        let c = o.counters();
        let mut rep = messages::PerfReporter::new();
        row("core0 mgr reporter build", &mut || {
            black_box(rep.build(&c, 0).unwrap());
        });
        row("core0 pg_stat_list", &mut || {
            black_box(o.pg_stat_list());
        });
        row("core0 pg_pool_statfs", &mut || {
            black_box(o.pg_pool_statfs());
        });
    }
    let o = &mut mc.osds[0];
    row("core0 osd_stat", &mut || {
        black_box(o.osd_stat());
    });
    let (tx, rx) = std::sync::mpsc::channel();
    // what the control core does per admin socket request: parse, snapshot, hand over (the worker renders)
    row("core0 asok perf dump", &mut || {
        o.cmds.seq += 1;
        let tok = o.cmds.seq;
        o.cmds.pending.insert(tok, tx.clone());
        o.exec_command(r#"{"prefix":"perf dump"}"#, crate::tell::ReplyTo::Asok(tok));
        black_box(rx.try_recv().unwrap());
    });
}

/// Admin counter commands of a quiescent 4-core OSD written to `$NV_PD_OUT/<n>.out` through the admin socket path
/// (reply bodies as the socket sends them): byte comparison of two builds (doc/perf/perfdump-offcore-20261101.md).
/// `NV_PD_OUT=dir cargo test --release -p osd --lib perf_dump_golden_capture -- --ignored`
#[test]
#[ignore = "T4: writes command outputs for a byte comparison of two builds; run explicitly"]
fn perf_dump_golden_capture() {
    let out = std::path::PathBuf::from(std::env::var("NV_PD_OUT").expect("NV_PD_OUT"));
    std::fs::create_dir_all(&out).unwrap();
    let mut mc = Mc::new(4);
    mc.up();
    write_read_all(&mut mc, 4, "pd", 64, 1);
    mc.run_for(Duration::from_secs(3));
    let cmds = [
        r#"{"prefix":"perf dump"}"#,
        r#"{"prefix":"perf dump","format":"json"}"#,
        r#"{"prefix":"perf dump","logger":"osd","counter":"op_r"}"#,
        r#"{"prefix":"perf dump","logger":"nope","format":"json"}"#,
        r#"{"prefix":"perf dump","logger":"flashstore_core_1"}"#,
        r#"{"prefix":"counter dump","format":"json"}"#,
        r#"{"prefix":"counter dump"}"#,
        r#"{"prefix":"counter dump","logger":"throttle-osd_client_bytes","counter":"max"}"#,
        r#"{"prefix":"perf schema"}"#,
        r#"{"prefix":"perf schema","format":"json"}"#,
        r#"{"prefix":"counter schema","format":"json"}"#,
        r#"{"prefix":"counter schema"}"#,
        r#"{"prefix":"perf histogram dump"}"#,
        r#"{"prefix":"perf histogram dump","logger":"osd","counter":"op_w_latency_in_bytes_histogram","format":"json"}"#,
        r#"{"prefix":"perf histogram schema","format":"json"}"#,
        r#"{"prefix":"perf reset","var":"all"}"#,
        r#"{"prefix":"perf dump","format":"json"}"#,
    ];
    let (tx, rx) = std::sync::mpsc::channel();
    for (i, cmd) in cmds.iter().enumerate() {
        let o = &mut mc.osds[0];
        o.cmds.seq += 1;
        let tok = o.cmds.seq;
        o.cmds.pending.insert(tok, tx.clone());
        o.exec_command(cmd, crate::tell::ReplyTo::Asok(tok));
        let res = rx.try_recv().unwrap();
        std::fs::write(
            out.join(format!("{i:02}.out")),
            crate::asok::render(cmd, res),
        )
        .unwrap();
    }
}

#[test]
fn utilization_worker_snapshots_and_counter_only_updates() {
    let mut mc = Mc::new(2);
    mc.up();
    let worker = &mut mc.osds[1];
    let spg = *worker.pg.set.pgs().next().unwrap().0;
    let mut touched = Vec::new();
    let _ = worker.pg.set.take_touched(&mut touched);
    worker.note_core_busy(0); // end of the iteration that ran mc.up(): its PGs are attributed
    worker.note_pg_work(spg, 6, 789);
    worker.note_core_busy(123);
    worker.note_slice_cut();
    worker.note_net_diag(4096, 3, 7_500_000, [5, 2, 1]); // kernel tier transport counters (adr 0474 am. 1)
    assert_eq!(
        worker.pg.set.take_touched(&mut touched),
        peering::Touched::Listed
    );
    assert!(touched.is_empty(), "metrics must not trigger engine sync");
    let snapshot = worker.local_stats();
    mc.osds[0].on_xmsg(1, XMsg::Stats(Box::new(snapshot)), mc.t);
    let dump = mc.osds[0].perf_dump(None, None);
    assert_eq!(dump["flashstore_core_1"]["busy_ns"], 123);
    assert_eq!(dump["flashstore_core_1"]["slice_cuts"], 1);
    assert_eq!(dump["flashstore_core_1"]["hold_store_max_us"], 0);
    // transport diagnostics travel in CoreStats like busy_ns: per-cell deltas for the bench
    assert_eq!(dump["flashstore_core_1"]["rx_bytes"], 4096);
    assert_eq!(dump["flashstore_core_1"]["rx_pauses"], 3);
    assert_eq!(dump["flashstore_core_1"]["rx_pause_ms"], 7);
    assert_eq!(dump["flashstore_core_1"]["long_1ms"], 5);
    assert_eq!(dump["flashstore_core_1"]["long_10ms"], 2);
    assert_eq!(dump["flashstore_core_1"]["long_100ms"], 1);
    assert!(dump["flashstore_store_1"]["dirty_hard"].as_u64().unwrap() > 0);
    let name = format!(
        "flashstore_pg_1_{}_{:x}_s{}",
        spg.pgid.pool, spg.pgid.seed, spg.shard.0
    );
    assert!(dump[&name]["busy_ns"].as_u64().unwrap() >= 45);
    assert!(dump[&name]["ops"].as_u64().unwrap() >= 6);
    assert!(dump[&name]["bytes"].as_u64().unwrap() >= 789);
}

fn real_map() -> OsdMap {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/osdmap/full/0091.bin");
    OsdMap::decode_from(&std::fs::read(p).unwrap()).unwrap()
}

fn addr(ip: [u8; 4], port: u16, nonce: u32) -> EntityAddrVec {
    EntityAddrVec::single(EntityAddr::v4(EntityAddr::TYPE_MSGR2, nonce, ip, port))
}

fn cfg(whoami: i32) -> OsdConfig {
    let h = whoami as u8;
    OsdConfig {
        hostname: "h1".into(),
        public_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4 + h))],
        cluster_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 1, 0, 4 + h))],
        public_port: 6800,
        cluster_port: 6801,
        hb_front_port: 6802,
        hb_back_port: 6803,
        mon_host: monc::parse_mon_host("v2:10.0.0.1:3300").unwrap(),
        wall_origin_unix: 1_700_000_000,
        wall_from_clock: false,
        seed: 42,
        nonce: 555 + whoami as u32,
        sys_metadata: BTreeMap::new(),
        // never the host's `/var/lib/ceph/osd/ceph-<id>/keyring` (lab runners host OSDs): keys come from the device
        local_config: vec![(
            "keyring".into(),
            "/nonexistent/croit-flashstore-test/keyring".into(),
        )],
        local_sources: Default::default(),
        data_path: "/d".into(),
        rdma: false,
        placement: false,
        source_pull: false,
        net_steer_cpu: false,
        net_port_steer: false,
    }
}

/// One OSD (osd.0) of `n` cores on one simulated device.
struct Mc {
    whoami: i32,
    n: usize,
    /// Store shards of the device (mkfs).
    shards: u32,
    disk: SimDisk,
    osds: Vec<Osd<B>>,
    t: Duration,
    fsid: Uuid,
    epoch: u32,
    next_port: u16,
    /// pg_num of pool 4 in `map()`.
    pool4: u32,
    /// Pool 4 is erasure coded (isa k=2 m=1, overwrites): its PG instances carry a shard id.
    ec4: bool,
    /// Exercise the real opt-in OSD construction path in placement tests.
    placement: bool,
    helpers: bool,
    /// Test hook: messages (destination core, message) this returns true for are lost.
    lose: Option<fn(usize, &XMsg) -> bool>,
    /// Pool run (`with_pool`): elastic lending/reclaim on.
    pool: bool,
    /// Test hook: messages this returns true for wait in `delayed` (until `release_delayed`): cross-ring reordering.
    delay: Option<fn(usize, &XMsg) -> bool>,
    delayed: Vec<(usize, usize, XMsg)>,
    /// Local config (`config file`/command-line level) [`Self::boot`] applies: startup options a test needs.
    local_cfg: Vec<(String, String)>,
}

impl Mc {
    /// Format a device and start osd.0 with `n` cores.
    fn new(n: usize) -> Mc {
        Mc::with(0, n)
    }

    fn new_placement(n: usize) -> Mc {
        Mc::with_pool_placement(0, n, S, 2048, false, true, false)
    }

    fn with(whoami: i32, n: usize) -> Mc {
        Mc::with_wal(whoami, n, 2048)
    }

    fn with_wal(whoami: i32, n: usize, wal_blocks: u64) -> Mc {
        Mc::with_layout(whoami, n, S, wal_blocks)
    }

    /// osd.0 on a device formatted with `shards` store shards, run with `n` cores.
    fn with_shards(n: usize, shards: u32) -> Mc {
        Mc::with_layout(0, n, shards, 2048)
    }

    fn with_layout(whoami: i32, n: usize, shards: u32, wal_blocks: u64) -> Mc {
        Mc::with_pool(whoami, n, shards, wal_blocks, false)
    }

    /// [`Self::with_layout`]; `pool` = a chunked store (1 MiB chunks, half the data space as base) run with the elastic pool on.
    fn with_pool(whoami: i32, n: usize, shards: u32, wal_blocks: u64, pool: bool) -> Mc {
        Mc::with_pool_placement(whoami, n, shards, wal_blocks, pool, false, false)
    }

    /// osd.0 with `n` cores on a store with the omap LSM engine (adr 0610); a small ring keeps the memtables small.
    fn with_olsm(n: usize, wal_blocks: u64) -> Mc {
        Mc::with_pool_placement(0, n, S, wal_blocks, false, false, true)
    }

    fn with_pool_placement(
        whoami: i32,
        n: usize,
        shards: u32,
        wal_blocks: u64,
        pool: bool,
        placement: bool,
        omap_lsm: bool,
    ) -> Mc {
        let disk = SimDisk::new(SimConfig::new(if wal_blocks > 2048 {
            4 << 30
        } else {
            512 << 20
        }));
        let p = MkfsParams {
            shards,
            wal_blocks,
            align_blocks: 1,
            meta_pct: 8,
            chunked: pool,
            chunk_blocks: 256,
            base_pct: 50,
            omap_lsm,
            ..Default::default()
        };
        mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
        let fsid = real_map().fsid;
        // identity + superblock through core 0's store
        {
            let d = disk.clone();
            let (st, _) =
                Store::mount(move || d.queue(), SimClock::default(), StoreCfg::default()).unwrap();
            let st = Rc::new(RefCell::new(st));
            let mut meta = NvmeMeta::new(st.clone(), &store::Mounting::for_tests()).unwrap();
            let key = cephx::CryptoKey::generate(
                cephx::KeyType::Aes256Krb5,
                denc::types::UTime::new(1, 0),
            )
            .unwrap();
            meta.store_identity(
                &store::Mounting::for_tests(),
                &Identity {
                    whoami,
                    cluster_fsid: fsid,
                    osd_fsid: Uuid([9; 16]),
                    key: key.to_base64().unwrap(),
                    crush_device_class: "nvme".into(),
                    created_at: "t".into(),
                    ceph_version_when_created: "v".into(),
                },
            )
            .unwrap();
            meta.store_superblock(
                &store::Mounting::for_tests(),
                &OsdSuperblock {
                    cluster_fsid: fsid,
                    whoami,
                    osd_fsid: Uuid([9; 16]),
                    compat_features: CompatSet::osd_initial(),
                    purged_snaps_last: 1000,
                    ..Default::default()
                },
            )
            .unwrap();
            // a deallocate in flight (adr 0642) completes before this store goes: the sim keeps a dropped queue's IO in
            // flight and `settle` waits for an idle device
            let mut st = st.borrow_mut();
            let mut acked = Vec::new();
            while disk.inflight() > 0 {
                st.poll(&mut acked).unwrap();
                st.idle();
            }
        }
        let mut m = Mc {
            whoami,
            n,
            shards,
            disk,
            osds: Vec::new(),
            t: Duration::from_secs(1),
            fsid,
            epoch: 0,
            next_port: 40000,
            pool,
            pool4: 32,
            ec4: false,
            placement,
            helpers: false,
            lose: None,
            delay: None,
            delayed: Vec::new(),
            local_cfg: Vec::new(),
        };
        m.boot();
        m
    }

    fn mount(&self, core: usize) -> Store<SimDev, SimClock> {
        let (d, n) = (self.disk.clone(), self.n);
        let mut cfg = StoreCfg::default();
        cfg.shard.run_helpers = self.helpers;
        // w4k bench: tiny tree cache = cold leaves (NV_W4K_CACHE = pages per shard)
        if let Some(p) = std::env::var("NV_W4K_CACHE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
        {
            cfg.shard.cache_pages = p;
            cfg.shard.dirty_soft_pages = p / 8;
            cfg.shard.dirty_hard_pages = p * 3 / 8;
        }
        {
            cfg.shard.lend_auto = self.pool;
        }
        Store::mount_shards(
            move || d.queue(),
            SimClock::default(),
            cfg,
            move |s| s as usize % n == core,
        )
        .unwrap()
        .0
    }

    /// (Re)start every core from the device.
    fn boot(&mut self) {
        let spec = |id| CoreSpec::new(id, self.n, self.n, self.shards).unwrap();
        let mut config = cfg(self.whoami);
        config.local_config.extend(self.local_cfg.iter().cloned());
        config.rdma = self.placement;
        config.placement = self.placement;
        // The simulated transport serves the READ, so the harness OSD offers source-pull
        // whenever it offers placement (production ties it to READ-capable QPs).
        config.source_pull = self.placement;
        let parts = open_nvme(self.mount(0)).unwrap();
        let mut o0 = Osd::<B>::control(config.clone(), parts.meta, parts.pgs, spec(0)).unwrap();
        let (id, sb) = (o0.identity().clone(), o0.superblock().clone());
        let mut osds = vec![];
        let ingress = crate::input_credits(self.shards);
        o0.set_ingress_credits(ingress.clone());
        o0.start(self.t);
        // The simulation plays the mon by hand (`deliver` feeds its map messages): no socket here serves the mon
        // address `cfg` names, so the client must not hunt it (`monc::MonClient::harness_mon_by_hand`) — a hunt for a
        // mon nothing answers reports a loud `WARNING TIMEOUT mon hunt round` on every round of every long test.
        o0.mc.harness_mon_by_hand();
        o0.state = State::Booting;
        osds.push(o0);
        for c in 1..self.n {
            let pg = open_nvme_pgs(self.mount(c)).unwrap();
            let mut o =
                Osd::<B>::worker(config.clone(), id.clone(), sb.clone(), pg, spec(c)).unwrap();
            o.set_ingress_credits(ingress.clone());
            o.start(self.t);
            o.mc.harness_mon_by_hand();
            osds.push(o);
        }
        self.osds = osds;
        self.settle();
    }

    /// Crash-style restart: drop every core (nothing flushed beyond what was acked), mount again.
    fn restart(&mut self) {
        self.osds.clear();
        self.epoch = 0;
        self.boot();
    }

    fn with_helpers(n: usize) -> Mc {
        let mut mc = Mc::new(n);
        mc.helpers = true;
        mc.restart();
        mc
    }

    /// [`Self::restart`] with another core count (adr 0160: the store keeps its shards, PGs follow shard % cores).
    fn restart_with_cores(&mut self, n: usize) {
        self.osds.clear();
        self.n = n;
        self.epoch = 0;
        self.boot();
    }

    /// Move cross-core messages, reap store commits, run due timers; until nothing moves.
    fn settle(&mut self) {
        self.settle_but(None)
    }

    /// [`Self::settle`] with core `frozen` not reached: its messages stay in their sender's outbox (a core that stopped
    /// draining its inbox).
    fn settle_but(&mut self, frozen: Option<usize>) {
        let mut quiet = 0;
        for _ in 0..100_000 {
            let mut progress = false;
            for i in 0..self.n {
                progress |= self.osds[i].resume_inputs(self.t);
                loop {
                    let next = match frozen {
                        None => self.osds[i].poll_xmsg(),
                        Some(f) => self.osds[i]
                            .poll_xmsg_ready(|dst, _, _| dst != f)
                            .map(|(dst, m)| (dst, m.value)),
                    };
                    let Some((dst, m)) = next else { break };
                    progress = true;
                    if self.lose.is_some_and(|f| f(dst, &m)) {
                        continue;
                    }
                    if self.delay.is_some_and(|f| f(dst, &m)) {
                        self.delayed.push((i, dst, m));
                        continue;
                    }
                    let t = self.t;
                    self.osds[dst].on_xmsg_send_first(i, m, t);
                    self.osds[dst].apply_late(); // as `rt::XPort` (the outbox moves on with the next poll)
                }
                if self.osds[i].poll_store(self.t) {
                    progress = true;
                }
            }
            if progress {
                quiet = 0;
                continue;
            }
            quiet += 1;
            if quiet > 3 && self.disk.inflight() == 0 {
                // TEST ONLY: an idle core holds no request read session in its store (adr 0756 am. 21): a session left
                // behind keeps a `ROLLING_READS` slot and its place in the slot queue until the prefetch TTL and starves
                // later requests. The store belongs to the core, so this is checked only when none of the core's engines
                // has an op at the gate or parked (the ways out of the refusal cycle release the session).
                for (i, o) in self.osds.iter().enumerate() {
                    if o.pg.eng.values().any(|e| e.has_parked()) {
                        continue;
                    }
                    let keys = o.pg.store.with_store(|st| st.client_session_keys());
                    assert!(
                        keys.is_empty(),
                        "idle core {i} left request read sessions {keys:?} in its store"
                    );
                }
                return;
            }
            // nothing to do now: let simulated time pass (device completions, timers)
            self.t += Duration::from_millis(1);
            for o in &mut self.osds {
                o.pg.store.with_store(|s| s.idle());
                if o.next_timer().is_some_and(|d| d <= self.t) {
                    o.on_timer(self.t);
                }
            }
        }
        panic!("simulation did not settle");
    }

    /// Settle a single listing request, including its recorded admission timer.
    fn settle_listing(&mut self) {
        self.settle();
        // Quiescent I/O is not a reply barrier: measured work can leave this
        // request behind the previous listing's duty-cycle cooldown.
        if let Some(due) = self.osds[0].listing.deadline() {
            self.t = self.t.max(due);
            for o in &mut self.osds {
                if o.next_timer().is_some_and(|t| t <= self.t) {
                    o.on_timer(self.t);
                }
            }
            self.settle();
        }
    }

    /// Deliver what the `delay` hook held back (in order) and go on without delaying.
    fn release_delayed(&mut self) {
        self.delay = None;
        let t = self.t;
        for (from, dst, m) in std::mem::take(&mut self.delayed) {
            self.osds[dst].on_xmsg(from, m, t);
        }
        self.settle();
    }

    /// Advance virtual time by `d`, settling after each step.
    fn run_for(&mut self, d: Duration) {
        let end = self.t + d;
        while self.t < end {
            self.t += Duration::from_millis(100);
            for o in &mut self.osds {
                if o.next_timer().is_some_and(|x| x <= self.t) {
                    o.on_timer(self.t);
                }
            }
            self.settle();
        }
    }

    /// The map of the test: the real lab map reduced to osd.0 (size 1 pools `1` and `4`, plus `extra` pools).
    fn map(&self, epoch: u32, up_from: u32) -> OsdMap {
        let mut m = real_map();
        m.epoch = epoch;
        m.pools.retain(|id, _| matches!(id, 1 | 4));
        m.pool_name.retain(|id, _| matches!(id, 1 | 4));
        for p in m.pools.values_mut() {
            p.size = 1;
            p.min_size = 1;
        }
        if let Some(p) = m.pools.get_mut(&4) {
            p.pg_num = self.pool4;
            p.pgp_num = self.pool4;
            p.pg_num_pending = self.pool4;
            p.pg_num_target = self.pool4;
            if self.ec4 {
                p.ptype = osdmap::pool::TYPE_ERASURE;
                p.size = 3;
                p.min_size = 2;
                p.stripe_width = 8192;
                p.erasure_code_profile = "mig".into();
                p.flags &= !osdmap::pool::flags::OMAP;
                p.flags |= osdmap::pool::flags::EC_OVERWRITES;
            }
        }
        if self.ec4 {
            let prof = [
                ("plugin", "isa"),
                ("technique", "reed_sol_van"),
                ("k", "2"),
                ("m", "1"),
            ];
            m.erasure_code_profiles.insert(
                "mig".into(),
                prof.iter()
                    .map(|(a, b)| (a.to_string(), b.to_string()))
                    .collect(),
            );
        }
        m.osd_state = vec![
            osd_state::EXISTS | osd_state::UP,
            osd_state::EXISTS,
            osd_state::EXISTS,
        ];
        m.osd_weight = vec![0x10000, 0, 0];
        m.require_osd_release = release::UMBRELLA;
        m.osd_uuid = vec![Uuid([9; 16]); 3];
        let o = &self.osds[0];
        m.client_addrs[0] = o.public_addrs.clone();
        m.cluster_addrs[0] = o.cluster_addrs.clone();
        m.hb_back_addrs[0] = o.hb_back_addrs.clone();
        m.hb_front_addrs[0] = o.hb_front_addrs.clone();
        for (i, inf) in m.osd_info.iter_mut().enumerate() {
            inf.up_from = if i == 0 { up_from } else { 1 };
            inf.up_thru = epoch;
            inf.down_at = 0;
        }
        m
    }

    /// The mon sends `map` (full map message) to core 0.
    fn deliver(&mut self, map: OsdMap) {
        self.deliver_with_trim_bound(map, 1);
    }

    /// [`Self::deliver`] with the mon's `cluster_osdmap_trim_lower_bound`.
    fn deliver_with_trim_bound(&mut self, map: OsdMap, bound: u32) {
        let e = map.epoch;
        let blob = map.encode_full().unwrap();
        let msg = MOSDMap {
            fsid: self.fsid,
            incremental_maps: BTreeMap::new(),
            maps: BTreeMap::from([(e, blob)]),
            cluster_osdmap_trim_lower_bound: bound,
            newest_map: e,
        };
        self.epoch = e;
        let o = &mut self.osds[0];
        o.mc.set_osdmap(map.clone());
        o.on_osdmap_event(Arc::new(map), msg);
        self.settle();
    }

    /// A fake authenticated client connection accepted on `core`'s public listener.
    fn client(&mut self, core: usize) -> u64 {
        let name = EntityName::client(4100 + i64::from(self.next_port + 1));
        self.client_as(core, name)
    }

    /// [`Self::client`] with a given entity name (e.g. another OSD acting as a client).
    fn client_as(&mut self, core: usize, name: EntityName) -> u64 {
        self.client_with(core, name, "allow *")
    }

    /// [`Self::client`] whose session holds the caps text `caps` (e.g. a read-only client).
    fn client_caps(&mut self, core: usize, caps: &str) -> u64 {
        let name = EntityName::client(4100 + i64::from(self.next_port + 1));
        self.client_with(core, name, caps)
    }

    fn client_with(&mut self, core: usize, name: EntityName, caps: &str) -> u64 {
        self.next_port += 1;
        let port = self.next_port;
        let ip = [10, 9, 0, 1 + core as u8];
        let t = self.t;
        let o = &mut self.osds[core];
        let id = o.on_accept(Listener::Public, crate::osd::sock4(ip, port), t);
        let caps = Arc::new(Caps::parse(caps).unwrap_or_else(|e| panic!("{caps}: {e}")));
        let l = o.links.get_mut(&id).unwrap();
        l.peer = Some(peer_info(name, addr(ip, port, 1), true));
        l.caps = Some(caps.clone());
        l.info = Some(Arc::new(ConnInfo {
            who: name,
            features: u64::MAX,
            addr: EntityAddr::v4(EntityAddr::TYPE_MSGR2, 1, ip, port),
            peer_addr: EntityAddr::v4(EntityAddr::TYPE_MSGR2, 1, ip, port),
            caps: Some(caps),
        }));
        // the test plays this client's side of the wire itself: its session is up, not handshaking
        l.conn.harness_established(t);
        id
    }

    /// MOSDOp for object `oid` in `pool` against the current map.
    fn op(&self, pool: i64, oid: &str, ops: Vec<OsdOp>) -> MOSDOp {
        let map = self.osds[0].osdmap().unwrap();
        let raw = map
            .object_to_raw_pg(pool, oid.as_bytes(), b"", b"", -1)
            .unwrap();
        let n = map.pool(pool).unwrap().pg_num;
        let pg = PgT::new(pool as u64, pgwire::pgmath::object_pg(raw.seed, n));
        let write = ops.iter().any(|o| o.op & 0x2000 != 0);
        let mut flags = opwire::flag::ONDISK | opwire::flag::KNOWN_REDIR;
        flags |= if write {
            opwire::flag::WRITE
        } else {
            opwire::flag::READ
        };
        MOSDOp {
            pgid: SpgT {
                pgid: pg,
                shard: denc::types::ShardId::NO_SHARD,
            },
            hash: raw.seed,
            osdmap_epoch: map.epoch,
            flags,
            oloc: denc::types::ObjectLocator {
                pool,
                key: vec![],
                nspace: vec![],
                hash: -1,
            },
            oid: oid.as_bytes().to_vec(),
            ops,
            mtime: denc::types::UTime::new(1_700_000_001, 5),
            ..Default::default()
        }
    }

    /// Client on `core`/`link` sends `op`; settles; returns the replies that went out on that link.
    fn call(&mut self, core: usize, link: u64, tid: u64, op: MOSDOp) -> Vec<(u64, MOSDOpReply)> {
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t = self.t;
        self.osds[core].set_now(t);
        self.osds[core].on_unknown_message(link, tid, ty, ver, &segs);
        self.settle();
        self.replies(core, link)
    }

    /// Replies queued on `link` of `core` since the last call.
    fn replies(&mut self, core: usize, link: u64) -> Vec<(u64, MOSDOpReply)> {
        let out = std::mem::take(&mut self.osds[core].t.out);
        let mut mine = Vec::new();
        let mut keep = Vec::new();
        for f in out {
            if f.0 == link {
                mine.push(f);
            } else {
                keep.push(f);
            }
        }
        self.osds[core].t.out = keep;
        mine.into_iter()
            .filter_map(|(_, tid, (ty, ver, _), segs)| {
                match opwire::decode_client(ty, ver, &segs) {
                    Ok(ClientMsg::OpReply(r)) => Some((tid, r)),
                    _ => None,
                }
            })
            .collect()
    }

    /// PGs per core: `(pool, seed)` lists, sorted.
    fn pgs(&self) -> Vec<Vec<(u64, u32)>> {
        self.osds
            .iter()
            .map(|o| {
                let mut v: Vec<(u64, u32)> =
                    o.pg.set
                        .pgs()
                        .map(|(s, _)| (s.pgid.pool, s.pgid.seed))
                        .collect();
                v.sort_unstable();
                v
            })
            .collect()
    }

    /// Core owning `(pool, seed)`.
    fn owner(&self, pool: u64, seed: u32) -> usize {
        peering::pg_core(pool, seed, self.n as u32, self.shards)
    }

    /// The mon asks the primary (core 0 receives it on the mon session) to create PGs `seeds` of `pool`.
    fn create_pgs(&mut self, pool: u64, seeds: impl IntoIterator<Item = u32>) {
        self.create_pgs_at(pool, seeds, self.epoch, self.epoch);
    }

    /// [`Self::create_pgs`] with the message epoch `msg_epoch` (may be ahead of ours) and the PGs' creation epoch `e`.
    fn create_pgs_at(
        &mut self,
        pool: u64,
        seeds: impl IntoIterator<Item = u32>,
        msg_epoch: u32,
        e: u32,
    ) {
        let mut m = pgwire::MOSDPGCreate2 {
            epoch: msg_epoch,
            ..Default::default()
        };
        let map = self.osds[0].osdmap().cloned();
        for seed in seeds {
            // EC pool: the PG instance of this OSD is the shard it holds in the acting set
            let mut shard = denc::types::ShardId::NO_SHARD;
            if let Some(m) = map.as_ref()
                && m.pool(pool as i64).is_some_and(|p| p.is_erasure())
                && let Some(i) = m
                    .pg_to_up_acting(PgT::new(pool, seed))
                    .acting
                    .iter()
                    .position(|&o| o == self.whoami)
            {
                shard = denc::types::ShardId(i as i8);
            }
            let s = SpgT {
                pgid: PgT::new(pool, seed),
                shard,
            };
            m.pgs.insert(s, (e, denc::types::UTime::new(1, 0)));
            m.pg_extra.insert(
                s,
                (
                    pgwire::PgHistory::new_pg(e, denc::types::UTime::new(1, 0)),
                    pgwire::PastIntervals::default(),
                ),
            );
        }
        let (ty, ver, _c, segs) = peering::Body::Peering(m.into()).encode(u64::MAX).unwrap();
        let t = self.t;
        self.osds[0].set_now(t);
        assert!(self.osds[0].pg_on_mon_unknown(ty, ver, &segs));
        self.settle();
    }

    /// Bring the OSD up (map epoch 10), create the PGs of the pools and let them peer.
    fn up(&mut self) {
        let m = self.map(10, 10);
        self.deliver(m);
        for p in [1u64, 4] {
            let n = self.osds[0]
                .osdmap()
                .unwrap()
                .pool(p as i64)
                .unwrap()
                .pg_num;
            self.create_pgs(p, 0..n);
        }
        self.run_for(Duration::from_secs(3));
    }
}

/// peering.md 7.3 rule 3a wiring: at the hard limit (`mon_max_pg_per_osd` x `osd_max_pg_per_osd_hard_ratio`, all cores
/// counted) mon creates are withheld and reported as `PENDING_CREATING_PGS`; once the operator raises the limit, the
/// next tick asks the mon for its creates again (a worker core through the control core) and they are created.
#[test]
fn pg_hard_limit_withholds_creates_reports_them_and_resolicits() {
    let mut mc = Mc::new(2);
    let set = |mc: &mut Mc, k: &str, v: &str| {
        for o in &mut mc.osds {
            o.conf.set(crate::config::Level::Override, k, v).unwrap();
            o.conf_changed();
        }
    };
    // the control core's 1 s tick (the harness never finishes the mon init that gates it): OSD-wide PG count, then
    // the PG tick; the worker cores tick in `run_for`
    let tick = |mc: &mut Mc| {
        mc.run_for(Duration::from_secs(1));
        mc.osds[0].pg_sync_num_pgs();
        mc.osds[0].pg_tick();
        mc.settle();
    };
    set(&mut mc, "mon_max_pg_per_osd", "2");
    set(&mut mc, "osd_max_pg_per_osd_hard_ratio", "1");
    let m = mc.map(10, 10);
    mc.deliver(m);
    let n = mc.osds[0].osdmap().unwrap().pool(4).unwrap().pg_num;
    assert!(n > 4, "{n}");
    let total = |mc: &Mc| mc.pgs().iter().map(Vec::len).sum::<usize>();
    let pending = |mc: &Mc| mc.osds[0].health_metrics()[1].value;
    mc.create_pgs(4, 0..2);
    tick(&mut mc);
    assert_eq!(total(&mc), 2);
    // every core counts the PGs of all cores: the rest is withheld on whichever core owns it
    mc.create_pgs(4, 2..n);
    tick(&mut mc);
    assert_eq!(total(&mc), 2, "{:?}", mc.pgs());
    assert_eq!(pending(&mc), u64::from(n - 2));
    assert!(
        mc.osds
            .iter()
            .all(|o| o.t.subs.iter().all(|s| s.0 != "osd_pg_creates"))
    );
    set(&mut mc, "mon_max_pg_per_osd", "500");
    tick(&mut mc);
    tick(&mut mc);
    assert_eq!(pending(&mc), 0);
    assert!(
        mc.osds[0]
            .t
            .subs
            .iter()
            .any(|s| *s == ("osd_pg_creates".to_string(), 10, 0)),
        "{:?}",
        mc.osds[0].t.subs
    );
    // the mon answers with its creates again
    mc.create_pgs(4, 0..n);
    assert_eq!(total(&mc), n as usize);
}

#[test]
fn map_requests_are_deduplicated_per_epoch_never_repeated_by_time() {
    // classic `sub_want_increment`: asking again for an epoch already asked for is a no-op however long ago it went out
    // (the MonClient keeps the subscription and replays it with a new session); a newer epoch is asked for at once
    let mut mc = Mc::new(2);
    mc.up();
    let have = mc.osds[0].epoch();
    let asked = |mc: &Mc, start: u32| {
        mc.osds[0]
            .t
            .subs
            .iter()
            .filter(|s| s.0 == "osdmap" && s.1 == u64::from(start))
            .count()
    };
    let before = asked(&mc, have + 1);
    mc.osds[1].pg_request_map(have);
    mc.settle();
    mc.osds[0].pg_request_map(have);
    mc.osds[1].pg_request_map(have);
    mc.settle();
    assert_eq!(asked(&mc, have + 1), before + 1, "one request per epoch");
    mc.run_for(Duration::from_secs(5));
    mc.osds[0].pg_request_map(have);
    mc.osds[1].pg_request_map(have);
    mc.osds[1].pg_request_map(have - 1);
    mc.settle();
    assert_eq!(
        asked(&mc, have + 1),
        before + 1,
        "nothing asked again by time"
    );
    let newer = asked(&mc, have + 2);
    mc.osds[1].pg_request_map(have + 1);
    mc.settle();
    assert_eq!(
        asked(&mc, have + 2),
        newer + 1,
        "a newer epoch is asked for"
    );
}

/// Set an option on every core (runtime `config set` semantics).
fn set_all(mc: &mut Mc, k: &str, v: &str) {
    for o in &mut mc.osds {
        o.conf.set(crate::config::Level::Override, k, v).unwrap();
        o.conf_changed();
    }
}

/// The control core's map re-ask check, driven the way the 1 s tick would (the harness never finishes the mon init
/// that gates `tick`, like the PG tick of the hard-limit test): the interval logic itself is under test here, the
/// tick wiring in `Osd::tick`'s up-state arm.
fn map_reask_tick(mc: &mut Mc) {
    mc.osds[0].map_reask_tick();
    mc.settle();
}

/// Mon creates / peering messages parked for a newer osdmap epoch, over all cores.
fn parked_for_map(mc: &Mc) -> (u32, u32) {
    mc.osds
        .iter()
        .map(|o| {
            let w = o.pg.set.map_wait(o.pg_mono());
            (w.parked_creates, w.parked_msgs)
        })
        .fold((0, 0), |(c, m), (pc, pm)| {
            (c.saturating_add(pc), m.saturating_add(pm))
        })
}

/// The mon drops the map answer (the harness plays the mon's side): nothing repeats a map ask on its own — the
/// `last_map_req` latch, peering's `map_req` and the monc dedup all no-op — so the parked creates would stay parked
/// forever. The re-ask (2 s here) forces the subscription again (counted by the monc itself, not a hand record the
/// re-ask pushed into the test hooks: a `subscribe` degraded to the dedup would leave it at zero), resets the
/// latches and warns with the epochs and counts; the answer to the re-asked sub then releases the creates on every
/// core (adr 0022 am. 3).
#[test]
fn a_lost_map_reply_is_reasked_until_the_creates_run() {
    let mut mc = Mc::new(2);
    set_all(&mut mc, "flashstore_map_reask_s", "2");
    mc.up();
    let n_pgs = mc.pgs().iter().map(Vec::len).sum::<usize>();
    // a create stamped with a future epoch parks on every core and asks; the ask dedups against the standing sub
    // and is NOT progress — the wait runs from the map and from the first tick that sees it, whichever is later
    // (adr 0022 am. 3)
    mc.create_pgs_at(4, 0..4, 15, 15);
    assert_eq!(parked_for_map(&mc), (2, 0), "the create parks on both cores");
    // the standing sub's answer arrives: progress, and the sub entry moves past it (start 12)
    mc.deliver(mc.map(11, 11));
    assert_eq!(parked_for_map(&mc), (2, 0), "15 is still ahead of 11");
    // before the interval: nothing
    mc.run_for(Duration::from_millis(1500));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 0);
    assert_eq!(parked_for_map(&mc), (2, 0));
    // one re-ask per interval: the sub is forced again from after our (and the monc's) newest epoch, the latches
    // drop, one WARN line
    mc.run_for(Duration::from_secs(2));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 1);
    assert_eq!(mc.osds[0].pg.map_reasks, 1);
    // the entry the forced sub carries: standing (ACTIVE), from epoch 12 — what the mon's answer must cover
    assert_eq!(
        mc.osds[0].mc.subscription("osdmap"),
        Some(messages::SubItem { start: 12, flags: 0 })
    );
    let warn: Vec<_> = mc
        .osds
        .iter()
        .flat_map(|o| o.logs.iter())
        .filter(|l| l.contains("WARNING osdmap"))
        .collect();
    assert_eq!(warn.len(), 1, "{warn:?}");
    assert!(warn[0].contains("re-asking the mon for epochs after 11"), "{warn:?}");
    assert!(warn[0].contains("2 mon create(s)"), "{warn:?}");
    assert!(
        mc.osds
            .iter()
            .all(|o| o.pg.set.map_wait(o.pg_mono()).latched == 0),
        "the re-ask dropped every core's ask latch"
    );
    // `status` reports the same wait (the epochs, counts and the re-ask count); a worker tick first, so its
    // stats sample is newer than the latch reset the re-ask broadcast
    mc.run_for(Duration::from_secs(1));
    let (tx, rx) = std::sync::mpsc::channel();
    mc.osds[0].cmds.seq += 1;
    let tok = mc.osds[0].cmds.seq;
    mc.osds[0].cmds.pending.insert(tok, tx);
    let t = mc.t;
    mc.osds[0].set_now(t);
    mc.osds[0]
        .exec_command(r#"{"prefix":"status"}"#, crate::tell::ReplyTo::Asok(tok));
    mc.settle();
    let (r, _, out) = rx.try_recv().expect("status answered");
    assert_eq!(r, 0);
    let v: serde_json::Value = serde_json::from_slice(&out.into_bytes()).unwrap();
    assert_eq!(v["map_reask"]["reasks"], 1, "{}", v["map_reask"]);
    assert_eq!(v["map_reask"]["parked_creates"], 2);
    assert_eq!(v["map_reask"]["parked_scrub_cmds"], 0);
    assert_eq!(v["map_reask"]["parked_client_ops"], 0);
    assert_eq!(v["map_reask"]["newest_parked_epoch"], 15);
    assert_eq!(v["map_reask"]["latched_epoch"], 0);
    assert!(v["map_reask"]["oldest_parked_s"].as_u64().unwrap() >= 1);
    // the answer to the re-asked sub (start 12, above) releases the parked creates on every core (the PGs of the
    // message exist since `up()`, so their create is a dedup no-op — the release itself is the point)
    mc.deliver(mc.map(15, 15));
    assert_eq!(parked_for_map(&mc), (0, 0));
    assert_eq!(mc.pgs().iter().map(Vec::len).sum::<usize>(), n_pgs);
}

/// The re-ask never fires while the OSD is current (nothing parked, no ask outstanding — the standing sub brings
/// the next epoch), and at most once per interval while behind: the re-ask itself counts as map-wait progress.
#[test]
fn map_reasks_fire_once_per_interval_and_never_while_current() {
    let mut mc = Mc::new(2);
    set_all(&mut mc, "flashstore_map_reask_s", "2");
    mc.up();
    for _ in 0..6 {
        mc.run_for(Duration::from_secs(1));
        map_reask_tick(&mut mc);
    }
    assert_eq!(mc.osds[0].mc.resubscribes(), 0, "current: no re-ask");
    assert_eq!(mc.osds[0].pg.map_reasks, 0);
    // behind: a parked create starts the wait; its deduped ask is not progress, the applied map is
    mc.create_pgs_at(4, 0..2, 20, 20);
    assert_eq!(parked_for_map(&mc), (2, 0));
    mc.deliver(mc.map(11, 11));
    assert_eq!(parked_for_map(&mc), (2, 0), "20 is still ahead of 11");
    mc.run_for(Duration::from_millis(1500));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 0, "inside the interval since the map");
    mc.run_for(Duration::from_secs(2));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 1, "re-asked once");
    mc.run_for(Duration::from_millis(1500));
    map_reask_tick(&mut mc);
    assert_eq!(
        mc.osds[0].mc.resubscribes(),
        1,
        "the interval has not passed since the re-ask"
    );
    mc.run_for(Duration::from_millis(1000));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 2, "the next one");
    assert_eq!(mc.osds[0].pg.map_reasks, 2);
}

/// `flashstore_map_reask_s = 0` disables the check: a lost answer stays parked until the mon sends maps on its own
/// (the operator turned the safety net off).
#[test]
fn map_reask_zero_disables_the_reask() {
    let mut mc = Mc::new(2);
    set_all(&mut mc, "flashstore_map_reask_s", "0");
    mc.up();
    mc.create_pgs_at(4, 0..2, 15, 15);
    for _ in 0..5 {
        mc.run_for(Duration::from_secs(2));
        map_reask_tick(&mut mc);
    }
    assert_eq!(mc.osds[0].mc.resubscribes(), 0);
    assert_eq!(mc.osds[0].pg.map_reasks, 0);
    assert_eq!(parked_for_map(&mc), (2, 0));
    assert!(
        mc.osds
            .iter()
            .all(|o| o.logs.iter().all(|l| !l.contains("WARNING osdmap")))
    );
}

/// The re-ask runs from the real 1 s tick (`Osd::tick`'s up-state arm), not only when a test drives it directly: the
/// control core finishes its mon init (`Init::Done`), `run_for` drives `on_timer`, and the interval logic fires the
/// same forced resubscribe — a standing sub while `Active`, a one-shot while `WaitingForHealthy` (the state's own
/// osdmap sub lapses when it is answered, so the re-ask must not lean on it, adr 0022 am. 3).
#[test]
fn the_reask_runs_from_the_real_tick_in_both_up_states() {
    // Active: the standing sub covers the next epoch, the re-ask forces it again
    let mut mc = Mc::new(2);
    set_all(&mut mc, "flashstore_map_reask_s", "2");
    mc.up();
    assert_eq!(mc.osds[0].state, State::Active);
    mc.osds[0].init = Init::Done;
    mc.create_pgs_at(4, 0..2, 15, 15);
    // the applied map is the wait's progress: delivered after the park, it postpones the re-ask by the interval
    // (the wait itself is first seen by the 1 s tick right after, which is when it begins)
    mc.deliver(mc.map(11, 11));
    mc.run_for(Duration::from_millis(1500));
    assert_eq!(mc.osds[0].mc.resubscribes(), 0, "inside the interval");
    mc.run_for(Duration::from_secs(2));
    assert_eq!(mc.osds[0].mc.resubscribes(), 1, "the real tick fired the re-ask");
    assert_eq!(mc.osds[0].pg.map_reasks, 1);
    assert_eq!(
        mc.osds[0].mc.subscription("osdmap"),
        Some(messages::SubItem { start: 12, flags: 0 }),
        "a standing sub while Active"
    );
    let warn: Vec<_> = mc
        .osds[0]
        .logs
        .iter()
        .filter(|l| l.contains("WARNING osdmap"))
        .collect();
    assert_eq!(warn.len(), 1, "{warn:?}");
    assert!(warn[0].contains("re-asking the mon for epochs after 11"), "{warn:?}");
    // WaitingForHealthy: the same tick arm, but the re-ask subscribes one-shot
    let mut mc = Mc::new(2);
    set_all(&mut mc, "flashstore_map_reask_s", "2");
    mc.up();
    mc.create_pgs_at(4, 0..2, 15, 15);
    mc.deliver(mc.map(11, 11));
    {
        let o = &mut mc.osds[0];
        o.init = Init::Done;
        o.state = State::WaitingForHealthy;
        // an unhealthy peer and a markdown keep the state: `is_healthy` stays false, no boot starts (the peer must
        // come after the map delivery — `after_map` rebuilds the peer set on every map)
        o.markdown_log.push(o.now);
        o.hb.peers.clear();
        o.hb.peers.insert(999, crate::hb::HbPeer::default());
    }
    mc.run_for(Duration::from_millis(1500));
    assert_eq!(mc.osds[0].mc.resubscribes(), 0, "inside the interval");
    mc.run_for(Duration::from_secs(2));
    assert_eq!(mc.osds[0].mc.resubscribes(), 1, "the real tick fired the re-ask");
    assert_eq!(mc.osds[0].state, State::WaitingForHealthy, "the state held");
    assert_eq!(
        mc.osds[0].mc.subscription("osdmap"),
        Some(messages::SubItem {
            start: 12,
            flags: messages::SubItem::ONETIME
        }),
        "a one-shot sub while WaitingForHealthy"
    );
}

/// A map the OSD already holds resets the wait's progress even when the parked work stays parked: a create arriving
/// before the map parks at 15, the map 11 arrives inside the wait — 15 stays ahead, but the wait now runs from the
/// map, so the re-ask fires an interval after it, not an interval after the park's (deduped, progress-less) ask.
#[test]
fn a_map_applied_inside_the_interval_postpones_the_re_ask() {
    let mut mc = Mc::new(2);
    set_all(&mut mc, "flashstore_map_reask_s", "2");
    mc.up();
    mc.create_pgs_at(4, 0..2, 15, 15);
    assert_eq!(parked_for_map(&mc), (2, 0));
    // the wait begins: the first tick that sees it (the park's ask deduped, so nothing has progressed yet)
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 0);
    mc.run_for(Duration::from_millis(1000));
    // the map 11 arrives inside the wait, a second after the park's ask: it is progress (adr 0022 am. 3), so the
    // re-ask fires an interval after it, not an interval after the ask
    mc.deliver(mc.map(11, 11));
    assert_eq!(parked_for_map(&mc), (2, 0), "15 is still ahead of 11");
    mc.run_for(Duration::from_millis(1500));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 0, "the map reset the wait");
    mc.run_for(Duration::from_secs(1));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 1, "an interval after the map");
    // the answer releases the creates
    mc.deliver(mc.map(15, 15));
    assert_eq!(parked_for_map(&mc), (0, 0));
}

/// The wait runs from when it began, not from the last applied map: after a quiet period past the interval, a
/// message stamped with a future epoch parks (its ask dedups against the standing sub — not progress), and the
/// first tick must not re-ask at once off the back of the stale map — no forced MMonSubscribe, no WARN naming an
/// hours-old map while the oldest park is 0 s old. The re-ask comes one interval after the wait began (adr 0022
/// am. 3).
#[test]
fn a_wait_that_began_after_the_last_map_waits_the_interval_before_the_re_ask() {
    let mut mc = Mc::new(2);
    set_all(&mut mc, "flashstore_map_reask_s", "2");
    mc.up();
    // idle past the interval: current, nothing parked, the last map is seconds old
    mc.run_for(Duration::from_secs(3));
    assert_eq!(mc.osds[0].mc.resubscribes(), 0);
    // a create stamped with a future epoch parks on every core and asks; the ask dedups — the wait begins now
    mc.create_pgs_at(4, 0..2, 15, 15);
    assert_eq!(parked_for_map(&mc), (2, 0));
    // the tick at once: no re-ask, no WARN (the park is 0 s old, the map 3 s — the wait counts, not the map)
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 0, "no re-ask the moment the wait began");
    assert_eq!(mc.osds[0].pg.map_reasks, 0);
    assert!(
        mc.osds
            .iter()
            .all(|o| o.logs.iter().all(|l| !l.contains("WARNING osdmap"))),
        "no WARN for a wait that just began"
    );
    // one interval after the wait began: the re-ask fires
    mc.run_for(Duration::from_secs(2));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 1, "re-asked an interval after the wait began");
    assert_eq!(mc.osds[0].pg.map_reasks, 1);
    // the answer releases the creates
    mc.deliver(mc.map(15, 15));
    assert_eq!(parked_for_map(&mc), (0, 0));
}

/// A latch holds `have` — an ask for `have + 1` — so a wait of only a latch at our own epoch (the parked item that
/// asked is gone, its answer lost) is a mon question, not a PG-move gate: the re-ask must fire, and its WARN must
/// name the latch (adr 0022 am. 3).
#[test]
fn a_latch_only_map_wait_is_not_a_gate_and_re_asks() {
    let mut mc = Mc::new(2);
    set_all(&mut mc, "flashstore_map_reask_s", "2");
    mc.up();
    // the control core's own ask latch at our own epoch, nothing parked: the ask dedups against the standing sub
    // (not progress)
    mc.osds[0].pg_request_map(10);
    let w = mc.osds[0].pg_map_wait_all();
    assert_eq!(w.latched, 10, "the latch holds our own epoch: {w:?}");
    assert_eq!(
        (w.parked_msgs, w.parked_creates, w.parked_scrub_cmds, w.parked_client_ops),
        (0, 0, 0, 0),
        "nothing is parked: {w:?}"
    );
    // the first tick sees the wait begin: no re-ask yet
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 0, "the wait just began");
    // an interval later: the latch asked for an epoch we do not hold (latched == have, not below our own), so the
    // wait is not classed as a gate — the mon is asked again
    mc.run_for(Duration::from_secs(2));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 1, "the latch-only wait re-asks");
    assert_eq!(mc.osds[0].pg.map_reasks, 1);
    let warn: Vec<_> = mc.osds[0]
        .logs
        .iter()
        .filter(|l| l.contains("WARNING osdmap"))
        .collect();
    assert_eq!(warn.len(), 1, "{warn:?}");
    assert!(warn[0].contains("map request latched at 10"), "{warn:?}");
    assert!(warn[0].contains("re-asking the mon for epochs after 10"), "{warn:?}");
}

/// Finding 3, the gate: a parked peering message for an epoch the OSD already holds does not re-ask the mon — the
/// map is here, the PG set has not admitted it yet (a PG move's round holds the set back: its completion reports
/// are in flight). One WARN states the gate (rate-limited while the wait stays the same), the ask never leaves, and
/// the round completing releases the message without any map traffic.
#[test]
fn a_gate_wait_for_an_epoch_we_hold_never_asks_the_mon() {
    let mut mc = Mc::new(3);
    set_all(&mut mc, "flashstore_map_reask_s", "2");
    merge_setup(&mut mc);
    let parked = |mc: &Mc| -> usize {
        mc.osds
            .iter()
            .map(|o| {
                let (w, p, _) = o.pg.set.parked_msgs();
                w + p
            })
            .sum()
    };
    // a peering message for a PG the round will not move (a merge target), stamped with the incoming epoch: it
    // parks on its core's set, which is at the current map
    let spg = SpgT {
        pgid: PgT::new(4, 0),
        shard: denc::types::ShardId::NO_SHARD,
    };
    peer_notify(&mut mc, 2, spg, 11);
    assert_eq!(parked(&mc), 1, "the message parks for the incoming epoch");
    // the map arrives and starts its move round: the cores' round reports (MigDone) are held in flight, so no set
    // adopts 11 — the control core holds the map while every set stays at 10, and the parked message waits on the
    // round (nothing carries it anywhere: its PG is not moving)
    mc.delay = Some(|_, m| matches!(m, XMsg::MigDone { .. }));
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    assert_eq!(mc.osds[0].epoch(), 11, "the control core holds the new map");
    assert_eq!(
        parked(&mc),
        1,
        "the message waits: the round holds a set short of the map"
    );
    // the wait begins at the first tick that sees it: no ask, no WARN at once, however stale the last map is
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 0, "the mon is not asked");
    // past the re-ask interval since the wait began: no mon ask, one WARN stating the gate — and the second
    // check stays silent
    mc.run_for(Duration::from_millis(2500));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 0, "the mon is not asked");
    assert_eq!(mc.osds[0].pg.map_reasks, 0);
    let warn = |mc: &Mc| {
        mc.osds
            .iter()
            .flat_map(|o| o.logs.iter())
            .filter(|l| l.contains("WARNING osdmap"))
            .count()
    };
    assert_eq!(warn(&mc), 1, "one WARN, stating the gate");
    assert!(
        mc.osds[0]
            .logs
            .iter()
            .any(|l| l.contains("waiting for the PG-move gate")),
        "the WARN names the gate"
    );
    assert!(
        !mc.osds[0]
            .logs
            .iter()
            .any(|l| l.contains("re-asking the mon")),
        "not the re-ask WARN"
    );
    mc.run_for(Duration::from_secs(2));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 0, "still no ask");
    assert_eq!(warn(&mc), 1, "the rate limit holds while the wait is unchanged");
    // the round completes: the reports arrive, every set adopts 11, the parked message releases, nothing asked the
    // mon on the way
    mc.release_delayed();
    mc.run_for(Duration::from_secs(1));
    assert_eq!(mc.osds[0].pg.set.epoch(), 11, "the round let the set adopt the map");
    assert_eq!(parked(&mc), 0, "the message released with the round");
    assert_eq!(mc.osds[0].mc.resubscribes(), 0);
    assert_eq!(mc.osds[0].pg.map_reasks, 0);
}

/// Finding 4, the wait's full census: parked scrub commands and map-parked client ops keep the re-ask going after
/// the ask latches are gone (the first re-ask clears them; the parked work itself must carry the wait). The WARN
/// and `status` report the two counts.
#[test]
fn parked_scrub_commands_and_client_ops_keep_the_re_ask_going() {
    let mut mc = Mc::new(2);
    set_all(&mut mc, "flashstore_map_reask_s", "2");
    mc.up();
    // an operator scrub stamped with the mgr's next epoch parks on every core; a client op stamped ahead of our
    // map parks on its PG's owner core (client-ops 5.1)
    for o in &mut mc.osds {
        o.pg_scrub2_local(replwire::MOSDScrub2 {
            fsid: mc.fsid.0,
            epoch: 15,
            scrub_pgs: vec![],
            repair: false,
            deep: true,
        });
    }
    let link = mc.client(1);
    let mut op = mc.op(1, "ahead", vec![OsdOp::write(0, vec![0u8; 4])]);
    op.osdmap_epoch = 15;
    assert!(mc.call(1, link, 1, op).is_empty(), "the op parks");
    // the applied map restarts the wait (the park asks dedup against the standing sub)
    mc.deliver(mc.map(11, 11));
    mc.run_for(Duration::from_secs(1));
    let w = mc.osds[0].pg_map_wait_all();
    assert_eq!(w.parked_scrub_cmds, 2, "{w:?}");
    assert_eq!(w.parked_client_ops, 1, "{w:?}");
    assert_eq!(w.newest_parked, 15, "{w:?}");
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 0, "inside the interval");
    // the first re-ask: the latches clear, the WARN names both counts
    mc.run_for(Duration::from_secs(2));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 1, "the first re-ask");
    assert!(
        mc.osds[0]
            .logs
            .iter()
            .any(|l| l.contains("2 scrub command(s) and 1 client op(s) parked")),
        "the WARN counts the scrub commands and client ops"
    );
    // the parked work itself carries the wait: the next interval re-asks again, latches or not
    mc.run_for(Duration::from_millis(1500));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 1, "inside the interval since the re-ask");
    mc.run_for(Duration::from_millis(1000));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 2, "the second re-ask: latches were gone");
    // the answer releases both: the scrub commands run, the op executes
    mc.deliver(mc.map(15, 15));
    mc.run_for(Duration::from_secs(1));
    let w = mc.osds[0].pg_map_wait_all();
    assert_eq!((w.parked_scrub_cmds, w.parked_client_ops), (0, 0), "{w:?}");
}

/// The control core holds a newer map than a worker: it drops a worker's ask when ahead — the worker's
/// `XMsg::ReqMap` needs no mon round-trip, the broadcast of that very map was queued to the worker's ordered lane
/// before the request, so the ask is dropped and the broadcast delivers the map (adr 0022 am. 3). An ask for an
/// epoch the control core does not hold either is forwarded to the mon as before.
#[test]
fn the_control_core_drops_a_workers_ask_when_ahead() {
    let mut mc = Mc::new(2);
    mc.up();
    // the broadcast is in flight to the worker (a PG-move gate or a busy ordered lane): every map to core 1's lane
    // is held back — the broadcast, and with the old memory answer any separate `XMsg::Map` answer would join it
    mc.delay = Some(|dst, m| dst == 1 && matches!(m, XMsg::Map(_)));
    mc.deliver(mc.map(11, 11));
    assert_eq!(mc.osds[0].epoch(), 11);
    assert_eq!(mc.osds[1].epoch(), 10, "the broadcast has not reached the worker");
    let maps_to_1 = |mc: &Mc| {
        mc.delayed
            .iter()
            .filter(|(_, d, m)| *d == 1 && matches!(m, XMsg::Map(_)))
            .count()
    };
    assert_eq!(maps_to_1(&mc), 1, "the broadcast alone is in flight");
    let subs = |mc: &Mc| mc.osds[0].t.subs.iter().filter(|s| s.0 == "osdmap").count();
    let before = subs(&mc);
    // a peering message stamped ahead parks on the worker and asks: the ask is dropped — the queued broadcast
    // already answers it
    let link = mc.client_as(1, EntityName::osd(1));
    mc.osds[1].links.get_mut(&link).unwrap().msgr = crate::osd::MsgrId::Cluster;
    let pgid = (0..32)
        .map(|seed| PgT::new(1, seed))
        .find(|&p| mc.owner(1, p.seed) == 1)
        .unwrap();
    let spg = SpgT {
        pgid,
        shard: denc::types::ShardId::NO_SHARD,
    };
    let body = peering::Body::Peering(
        pgwire::MOSDPGNotify2 {
            spgid: spg,
            notify: pgwire::PgNotify {
                epoch_sent: 11,
                query_epoch: 11,
                info: pgwire::PgInfo::dne(spg),
                ..Default::default()
            },
        }
        .into(),
    );
    let (ty, version, _, segments) = body.encode(u64::MAX).unwrap();
    mc.osds[1].on_unknown_message(link, 1, ty, version, &segments);
    mc.settle();
    assert_eq!(
        maps_to_1(&mc),
        1,
        "the ask earned no map answer of its own: the queued broadcast carries the map"
    );
    assert_eq!(subs(&mc), before, "answered from memory, no mon subscription");
    // the broadcast delivers: the worker catches up and the parked message releases
    mc.release_delayed();
    assert_eq!(mc.osds[1].epoch(), 11, "the broadcast carried the map");
    assert_eq!(parked_for_map(&mc), (0, 0));
    // an ask for an epoch the control core does not have either is forwarded to the mon as before
    mc.osds[1].pg_request_map(11);
    mc.settle();
    assert_eq!(subs(&mc), before + 1);
}

/// A peering message stamped with a future epoch parks (its sub-write has no resend while the interval stays, so it
/// waits unbounded like classic's session `waiting_on_map`): the re-ask answers the wait, the next map releases the
/// message to its PG (adr 0022 am. 3).
#[test]
fn parked_peering_messages_wait_for_their_epoch_and_reask() {
    let mut mc = Mc::new(2);
    set_all(&mut mc, "flashstore_map_reask_s", "2");
    mc.up();
    // a cluster link of peer osd.1 landing on core 1, for a PG core 1 owns
    let link = mc.client_as(1, EntityName::osd(1));
    mc.osds[1].links.get_mut(&link).unwrap().msgr = crate::osd::MsgrId::Cluster;
    let pgid = (0..32)
        .map(|seed| PgT::new(1, seed))
        .find(|&p| mc.owner(1, p.seed) == 1)
        .unwrap();
    let spg = SpgT {
        pgid,
        shard: denc::types::ShardId::NO_SHARD,
    };
    let body = peering::Body::Peering(
        pgwire::MOSDPGNotify2 {
            spgid: spg,
            notify: pgwire::PgNotify {
                epoch_sent: mc.epoch + 1,
                query_epoch: mc.epoch + 1,
                info: pgwire::PgInfo::dne(spg),
                ..Default::default()
            },
        }
        .into(),
    );
    let (ty, version, _, segments) = body.encode(u64::MAX).unwrap();
    mc.osds[1].on_unknown_message(link, 1, ty, version, &segments);
    mc.settle();
    assert_eq!(parked_for_map(&mc), (0, 1), "the message parks on its owner core");
    // the park's ask dedups against the standing sub (the harness records it, the monc need not resend: a forced
    // identical resubscribe does reach the wire, but the park alone does not force one)
    assert_eq!(mc.osds[0].mc.resubscribes(), 0);
    // the wait began with the park (its first tick sees it now): an interval after it, the re-ask answers it
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 0, "the wait just began");
    mc.run_for(Duration::from_millis(2500));
    map_reask_tick(&mut mc);
    assert_eq!(mc.osds[0].mc.resubscribes(), 1, "re-asked");
    // the next map releases the parked message to its PG
    mc.deliver(mc.map(11, 11));
    assert_eq!(parked_for_map(&mc), (0, 0));
    assert!(
        mc.pgs()[1].contains(&(1, pgid.seed)),
        "the PG of the released message is here"
    );
}

#[test]
fn pgs_spread_over_cores_by_shard() {
    let mut mc = Mc::new(4);
    mc.up();
    assert_eq!(
        mc.osds[0].state,
        State::Active,
        "log: {:?}",
        mc.osds[0].logs
    );
    assert!(mc.osds.iter().all(|o| o.state == State::Active));
    let pgs = mc.pgs();
    // 2 pools x 32 PGs, every PG exactly on its owner core, all cores used
    assert_eq!(pgs.iter().map(Vec::len).sum::<usize>(), 64);
    for (c, v) in pgs.iter().enumerate() {
        assert!(!v.is_empty(), "core {c} has no PG");
        for (pool, seed) in v {
            assert_eq!(mc.owner(*pool, *seed), c);
        }
    }
    // every PG is active+clean (size 1)
    for o in &mc.osds {
        for (_, s) in o.pg.set.pg_states() {
            assert!(s.contains("active"), "{s}");
        }
    }
}

/// Hand-moved wire between the OSDs of a test cluster ([`Pair`], `ecnet_tests::Net`): `nodes[i]` is osd.i. Cluster-link
/// frames go to the peer they name, client links of one OSD to another (source reads of copy-from, dedup source calls,
/// master fetches) to the OSD they were dialed to, as an accepted `osd.N` session.
#[derive(Default)]
struct Wire {
    /// Accepted fake cluster links: (receiver whoami, sender whoami, core) -> link id.
    acc: BTreeMap<(i32, i32, usize), u64>,
    /// Client links of one OSD to another: `(sender, sender core, sender link)` -> `(receiver core, accepted link)`, and
    /// the way back `(receiver, receiver core, accepted link)` -> sender side.
    cl_fwd: BTreeMap<(i32, usize, u64), (usize, u64)>,
    cl_back: BTreeMap<(i32, usize, u64), (i32, usize, u64)>,
    /// Receiver core of each sending cluster link `(sender, sender core, link)`: a msgr2 connection lives on one core,
    /// so all its frames arrive there in order (Ceph orders messages per connection); new links spread round robin.
    wire_core: BTreeMap<(i32, usize, u64), usize>,
    rr: usize,
    frames: u64,
    held_peer: VecDeque<(i32, usize, u64, u64, u16, u16, messages::Segments)>,
    /// Repops reach the receiver through a msgr2 decoder with pre-write, scanned like a link (prewrite_tests.rs).
    pre_wire: bool,
}

impl Wire {
    /// Mark the client links `node` dialed up (an `osd.N` session); true = there were some.
    fn clients_up(node: &mut Mc) -> bool {
        let mut moved = false;
        for o in node.osds.iter_mut() {
            for (osd, link) in o.pg.calls.unready() {
                if let Some(l) = o.links.get_mut(&link) {
                    l.peer = Some(peer_info(
                        EntityName::osd(i64::from(osd)),
                        EntityAddrVec::default(),
                        true,
                    ));
                }
                o.client_link_ready(osd, link);
                moved = true;
            }
        }
        moved
    }

    /// Client-link traffic: mark dialed client links up, carry their requests to the OSD they were dialed to (as an
    /// accepted `osd.N` session) and the answers back.
    fn exchange_clients(&mut self, nodes: &mut [&mut Mc]) -> bool {
        let mut moved = false;
        for n in nodes.iter_mut() {
            moved |= Wire::clients_up(n);
        }
        for from in 0..nodes.len() as i32 {
            let back: BTreeSet<_> = self.cl_back.keys().copied().collect();
            let mut reqs = Vec::new();
            let mut answers = Vec::new();
            {
                let x = &mut nodes[from as usize];
                for (c, o) in x.osds.iter_mut().enumerate() {
                    let out = std::mem::take(&mut o.t.out);
                    for f in out {
                        match o.links.get(&f.0).map(|l| l.purpose) {
                            Some(crate::osd::Purpose::Copy(to)) => reqs.push((to, c, f)),
                            Some(crate::osd::Purpose::Accepted)
                                if back.contains(&(from, c, f.0)) =>
                            {
                                answers.push((c, f))
                            }
                            _ => o.t.out.push(f),
                        }
                    }
                }
            }
            for (to, c, (link, tid, (ty, ver, _), segs)) in reqs {
                moved = true;
                // an accepted session the receiver closed meanwhile (its test, the idle timeout) is accepted anew
                let live = self
                    .cl_fwd
                    .get(&(from, c, link))
                    .copied()
                    .filter(|(rc, rl)| nodes[to as usize].osds[*rc].links.contains_key(rl));
                let (rc, rl) = match live {
                    Some(x) => x,
                    None => {
                        if let Some((rc, rl)) = self.cl_fwd.remove(&(from, c, link)) {
                            self.cl_back.remove(&(to, rc, rl));
                        }
                        self.rr += 1;
                        let rc = self.rr % nodes[to as usize].n;
                        let rl = nodes[to as usize].client_as(rc, EntityName::osd(i64::from(from)));
                        self.cl_fwd.insert((from, c, link), (rc, rl));
                        self.cl_back.insert((to, rc, rl), (from, c, link));
                        (rc, rl)
                    }
                };
                let y = &mut nodes[to as usize];
                let t = y.t;
                y.osds[rc].set_now(t);
                // known message types arrive decoded (the receive path's `decode_with_header_owned`): dedup source calls
                match messages::decode_any(
                    ty,
                    ver,
                    &segs.front_bytes().unwrap(),
                    &segs.middle,
                    &segs.data,
                ) {
                    Ok(m) if !matches!(m, messages::AnyMessage::Unknown { .. }) => {
                        y.osds[rc].on_link_message(rl, crate::osd::Purpose::Accepted, tid, m)
                    }
                    _ => y.osds[rc].on_unknown_message(rl, tid, ty, ver, &segs),
                }
            }
            for (c, (link, tid, (ty, ver, compat), segs)) in answers {
                moved = true;
                let (sf, sc, sl) = self.cl_back[&(from, c, link)];
                let x = &mut nodes[sf as usize];
                let t = x.t;
                x.osds[sc].set_now(t);
                x.osds[sc].on_link_message(
                    sl,
                    crate::osd::Purpose::Copy(from),
                    tid,
                    messages::AnyMessage::Unknown {
                        ty,
                        version: ver,
                        compat,
                        segments: segs,
                    },
                );
            }
        }
        moved
    }

    /// Move peer frames between the nodes: each frame lands on the next core of the receiver (round robin), as if a
    /// flow of the peer's link had been steered there. True if any frame moved.
    fn exchange(&mut self, nodes: &mut [&mut Mc]) -> bool {
        let mut moved = false;
        let mut blocked = BTreeSet::new();
        for _ in 0..self.held_peer.len() {
            let (to, core, link, tid, ty, ver, segs) = self.held_peer.pop_front().unwrap();
            let y = &mut nodes[to as usize];
            let t = y.t;
            if !y.osds[core].links.contains_key(&link) {
                continue;
            }
            if blocked.contains(&(to, core, link)) || !y.osds[core].input_ready(link) {
                blocked.insert((to, core, link));
                self.held_peer
                    .push_back((to, core, link, tid, ty, ver, segs));
            } else {
                y.osds[core].on_unknown_message(link, tid, ty, ver, &segs);
                y.osds[core].set_now(t);
                moved = true;
            }
        }
        // accepted cluster links answer the peer that dialed them (it may use them for its own sends, see peer_transmit)
        let accepted: BTreeMap<(i32, usize, u64), i32> = self
            .acc
            .iter()
            .map(|(&(r, s, c), &l)| ((r, c, l), s))
            .collect();
        for from in 0..nodes.len() as i32 {
            let mut frames = Vec::new();
            {
                let x = &mut nodes[from as usize];
                for (c, o) in x.osds.iter_mut().enumerate() {
                    let out = std::mem::take(&mut o.t.out);
                    for f in out {
                        match o.links.get(&f.0).map(|l| l.purpose) {
                            Some(crate::osd::Purpose::Peer(to)) => frames.push((to, c, f)),
                            Some(crate::osd::Purpose::Accepted)
                                if let Some(&to) = accepted.get(&(from, c, f.0)) =>
                            {
                                frames.push((to, c, f))
                            }
                            _ => o.t.out.push(f),
                        }
                    }
                }
            }
            for (to, sc, (sl, tid, (ty, ver, _), segs)) in frames {
                moved = true;
                self.frames += 1;
                let n = nodes[to as usize].n;
                let core = match self.wire_core.get(&(from, sc, sl)) {
                    Some(&c) => c,
                    None => {
                        self.rr += 1;
                        let c = self.rr % n;
                        self.wire_core.insert((from, sc, sl), c);
                        c
                    }
                };
                let y = &mut nodes[to as usize];
                let t = y.t;
                let key = (to, from, core);
                // an accepted link the receiver closed meanwhile (stale incarnation) is accepted anew
                let live = self
                    .acc
                    .get(&key)
                    .copied()
                    .filter(|l| y.osds[core].links.contains_key(l));
                let link = match live {
                    Some(l) => l,
                    None => {
                        let ip = [10, 1, 0, 4 + from as u8];
                        let l = y.osds[core].on_accept(
                            Listener::Cluster,
                            crate::osd::sock4(ip, 41000),
                            t,
                        );
                        y.osds[core].links.get_mut(&l).unwrap().peer = Some(msgr2::PeerInfo {
                            name: EntityName::osd(i64::from(from)),
                            addrs: addr(ip, 6801, 555 + from as u32),
                            features: u64::MAX,
                            lossy: false,
                            resumed: false,
                            global_id: 1,
                            auth_name: None,
                        });
                        // the wire carries decoded frames for this session: it is up, not handshaking
                        y.osds[core]
                            .links
                            .get_mut(&l)
                            .unwrap()
                            .conn
                            .harness_established(t);
                        self.acc.insert(key, l);
                        l
                    }
                };
                let held = self
                    .held_peer
                    .iter()
                    .any(|f| (f.0, f.1, f.2) == (to, core, link));
                y.osds[core].set_now(t);
                let segs = if self.pre_wire && ty == replwire::ty::REPOP {
                    prewrite_tests::receive_on(&mut y.osds[core], tid, ty, ver, &segs)
                } else {
                    segs
                };
                if held || !y.osds[core].input_ready(link) {
                    self.held_peer
                        .push_back((to, core, link, tid, ty, ver, segs));
                } else {
                    y.osds[core].on_unknown_message(link, tid, ty, ver, &segs);
                }
            }
        }
        moved
    }

    /// Settle every node and move frames until nothing moves.
    fn settle(&mut self, nodes: &mut [&mut Mc]) {
        for _ in 0..10_000 {
            for n in nodes.iter_mut() {
                n.settle();
            }
            let peers = self.exchange(nodes);
            let clients = self.exchange_clients(nodes);
            if !peers && !clients {
                return;
            }
        }
        panic!("cluster did not settle");
    }

    /// Advance every node's virtual time by `d` in 100 ms steps, running due timers and settling after each step.
    fn run_for(&mut self, nodes: &mut [&mut Mc], d: Duration) {
        let end = nodes[0].t + d;
        while nodes[0].t < end {
            for n in nodes.iter_mut() {
                n.t += Duration::from_millis(100);
                let t = n.t;
                for o in &mut n.osds {
                    if o.next_timer().is_some_and(|x| x <= t) {
                        o.on_timer(t);
                    }
                }
            }
            self.settle(nodes);
        }
    }

    /// OSD `who` restarted: its accepted links and client sessions are gone.
    fn forget(&mut self, who: i32) {
        self.acc.retain(|k, _| k.0 != who);
        self.cl_fwd.retain(|k, _| k.0 != who);
        self.cl_back.retain(|k, v| k.0 != who && v.0 != who);
    }
}

/// Two OSDs (osd.0 with `na` cores, osd.1 with `nb` cores) wired by moving their cluster-link frames; size 2 pools.
struct Pair {
    a: Mc,
    b: Mc,
    w: Wire,
}

impl Pair {
    fn new(na: usize, nb: usize) -> Pair {
        Pair::of(Mc::with(0, na), Mc::with(1, nb))
    }

    fn of(a: Mc, b: Mc) -> Pair {
        Pair {
            a,
            b,
            w: Wire::default(),
        }
    }

    /// Both OSDs know the other as croit-flashstore-osd (metadata answer): sender credits (switched on here, default off)
    /// and the unpaused receive path apply.
    fn flashstore(&mut self) {
        for who in [0i32, 1] {
            for o in &mut self.node(who).osds {
                o.conf
                    .set(
                        crate::config::Level::Override,
                        "flashstore_repop_credit",
                        "true",
                    )
                    .unwrap();
                o.pg.peer_nv = BTreeSet::from([1 - who]);
                let _ = o.pg.set.set_flashstore_peers(o.pg.peer_nv.clone());
            }
        }
    }

    fn node(&mut self, who: i32) -> &mut Mc {
        if who == 0 { &mut self.a } else { &mut self.b }
    }

    fn map(&self, epoch: u32, up_from: [u32; 2]) -> OsdMap {
        let mut m = real_map();
        m.epoch = epoch;
        m.pools.retain(|id, _| matches!(id, 1 | 4));
        m.pool_name.retain(|id, _| matches!(id, 1 | 4));
        for p in m.pools.values_mut() {
            p.size = 2;
            p.min_size = 1;
        }
        m.osd_state = vec![
            osd_state::EXISTS | osd_state::UP,
            osd_state::EXISTS | osd_state::UP,
            osd_state::EXISTS,
        ];
        m.osd_weight = vec![0x10000, 0x10000, 0];
        m.require_osd_release = release::UMBRELLA;
        m.osd_uuid = vec![Uuid([9; 16]); 3];
        for (i, n) in [&self.a, &self.b].into_iter().enumerate() {
            let o = &n.osds[0];
            m.client_addrs[i] = o.public_addrs.clone();
            m.cluster_addrs[i] = o.cluster_addrs.clone();
            m.hb_back_addrs[i] = o.hb_back_addrs.clone();
            m.hb_front_addrs[i] = o.hb_front_addrs.clone();
        }
        for (i, inf) in m.osd_info.iter_mut().enumerate() {
            inf.up_from = up_from.get(i).copied().unwrap_or(1);
            inf.up_thru = epoch;
            inf.down_at = 0;
        }
        m
    }

    fn deliver(&mut self, m: OsdMap) {
        self.a.deliver(m.clone());
        self.b.deliver(m);
        self.settle();
    }

    /// [`Wire::exchange`] of the two nodes.
    fn exchange(&mut self) -> bool {
        self.w.exchange(&mut [&mut self.a, &mut self.b])
    }

    /// [`Wire::exchange_clients`] of the two nodes.
    fn exchange_clients(&mut self) -> bool {
        self.w.exchange_clients(&mut [&mut self.a, &mut self.b])
    }

    /// [`Wire::clients_up`] of OSD `who`.
    fn clients_up(&mut self, who: i32) -> bool {
        Wire::clients_up(self.node(who))
    }

    fn settle(&mut self) {
        self.w.settle(&mut [&mut self.a, &mut self.b]);
    }

    fn run_for(&mut self, d: Duration) {
        self.w.run_for(&mut [&mut self.a, &mut self.b], d);
    }

    /// Create every PG of `pool` at the primary the map gives it.
    fn create_pool_pgs(&mut self, pool: u64) {
        let map = self.a.osds[0].osdmap().unwrap().clone();
        let n = map.pool(pool as i64).unwrap().pg_num;
        let mut by: [Vec<u32>; 2] = [vec![], vec![]];
        for seed in 0..n {
            let m = map.pg_to_up_acting(PgT::new(pool, seed));
            by[m.acting_primary as usize].push(seed);
        }
        for (who, seeds) in by.into_iter().enumerate() {
            if !seeds.is_empty() {
                self.node(who as i32).create_pgs(pool, seeds);
            }
        }
        self.settle();
    }

    fn up(&mut self) {
        let m = self.map(10, [10, 10]);
        self.deliver(m);
        for p in [1u64, 4] {
            self.create_pool_pgs(p);
        }
        self.run_for(Duration::from_secs(5));
    }
}

#[test]
fn replicated_pgs_across_cores_of_two_osds() {
    let mut p = Pair::new(4, 2);
    p.up();
    assert!(
        p.a.osds
            .iter()
            .chain(&p.b.osds)
            .all(|o| o.state == State::Active)
    );
    // all 64 PGs exist on both OSDs, active, each on its owner core
    for (who, n) in [(0, &p.a), (1, &p.b)] {
        let pgs = n.pgs();
        assert_eq!(pgs.iter().map(Vec::len).sum::<usize>(), 64, "osd.{who}");
        for (c, v) in pgs.iter().enumerate() {
            for (pool, seed) in v {
                assert_eq!(
                    peering::pg_core(*pool, *seed, n.n as u32, S),
                    c,
                    "osd.{who} pg {pool}.{seed}"
                );
            }
        }
        for o in &n.osds {
            for (spg, s) in o.pg.set.pg_states() {
                assert!(s.contains("active"), "osd.{who} {spg} {s}");
            }
        }
    }
    // writes through the primary's clients; the replica must hold the data
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let mut checked = 0;
    for i in 0..48usize {
        let name = format!("rep{i}");
        let raw = map
            .object_to_raw_pg(1, name.as_bytes(), b"", b"", -1)
            .unwrap();
        let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
        let primary = map.pg_to_up_acting(pg).acting_primary;
        let (pn, rn) = if primary == 0 {
            (&mut p.a, 1)
        } else {
            (&mut p.b, 0)
        };
        let core = i % pn.n;
        let cl = pn.client(core);
        let data = vec![(i % 200) as u8 + 1; 8192];
        let op = pn.op(1, &name, vec![OsdOp::writefull(data.clone())]);
        let r = pn.call(core, cl, 1, op);
        assert!(r.is_empty(), "no ack before the replica answered?");
        p.settle();
        let pn = p.node(primary);
        let r = pn.replies(core, cl);
        assert_eq!(r.len(), 1, "write {i} unanswered");
        assert_eq!(r[0].1.result, 0);
        // the replica's store has the object
        let spg = SpgT {
            pgid: pg,
            shard: denc::types::ShardId::NO_SHARD,
        };
        let rn = p.node(rn);
        let oc = peering::pg_core(1, pg.seed, rn.n as u32, S);
        let mut h = denc::types::Hobject::new(
            name.as_bytes(),
            denc::types::SnapId::NOSNAP,
            raw.seed,
            1,
            b"",
        );
        h.set_key(b"");
        let got = opexec::ObjView::ov_read(&rn.osds[oc].pg.store, spg, &h, 0, 8192).unwrap();
        assert_eq!(got, data, "replica copy of {name}");
        // the store-derived msgr2 data crc (reply hint) equals a pass over the bytes
        let (d2, crc) =
            opexec::ObjView::ov_read_crc(&rn.osds[oc].pg.store, spg, &h, 0, 8192).unwrap();
        assert_eq!(d2, data);
        assert_eq!(crc, Some(crc::crc32c(!0, &data)), "read crc hint of {name}");
        checked += 1;
    }
    assert_eq!(checked, 48);
    // traffic really crossed cores on both sides
    let fwd_pg: u64 = p.a.osds.iter().chain(&p.b.osds).map(|o| o.cl.fwd_pg).sum();
    let fwd_tx: u64 =
        p.a.osds
            .iter()
            .chain(&p.b.osds)
            .map(|o| o.cl.fwd_peer_tx)
            .sum();
    assert!(fwd_pg > 0 && fwd_tx > 0, "{fwd_pg} {fwd_tx}");
    // perf counters: every write is one client op on its primary and one sub-op (with latency) on the replica
    let sum = |f: fn(&crate::perf::OpPerf) -> u64| -> u64 {
        p.a.osds
            .iter()
            .chain(&p.b.osds)
            .map(|o| f(&o.perf.op))
            .sum()
    };
    assert_eq!(sum(|c| c.op_w), 48);
    assert_eq!(sum(|c| c.subop_w), 48);
    assert_eq!(sum(|c| c.subop_w_lat.n), 48);
    assert!(sum(|c| c.subop_w_in) > 48 * 8192);
}

/// A pool-1 object of a [`Pair`] whose acting primary is `primary` (the other OSD holds the replica): name, PG, hash.
fn pair_obj(p: &Pair, primary: i32) -> (String, PgT, u32) {
    pair_obj_on(p, primary, None)
}

/// [`pair_obj`] whose PG runs on core `replica_core` of the replica OSD (`None` = any core).
fn pair_obj_on(p: &Pair, primary: i32, replica_core: Option<usize>) -> (String, PgT, u32) {
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let cores = (if primary == 0 { p.b.n } else { p.a.n }) as u32;
    (0..)
        .map(|i| format!("drain{i}"))
        .find_map(|name| {
            let raw = map
                .object_to_raw_pg(1, name.as_bytes(), b"", b"", -1)
                .unwrap();
            let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
            let core = peering::pg_core(1, pg.seed, cores, S);
            (map.pg_to_up_acting(pg).acting_primary == primary
                && replica_core.is_none_or(|c| c == core))
            .then_some((name, pg, raw.seed))
        })
        .unwrap()
}

/// Object `name` of pool 1 (PG `pg`, hash `hash`) as the store of core `core` of OSD `who` holds it.
fn pair_read(
    p: &mut Pair,
    who: i32,
    core: usize,
    name: &str,
    pg: PgT,
    hash: u32,
) -> Result<Vec<u8>, i32> {
    let spg = SpgT {
        pgid: pg,
        shard: denc::types::ShardId::NO_SHARD,
    };
    let mut h =
        denc::types::Hobject::new(name.as_bytes(), denc::types::SnapId::NOSNAP, hash, 1, b"");
    h.set_key(b"");
    opexec::ObjView::ov_read(&p.node(who).osds[core].pg.store, spg, &h, 0, 8192)
}

/// Start a tracked client op on `o` that never finishes by itself: it holds `o`'s drain window open.
fn hold_drain(o: &mut Osd<B>) {
    let held = MOSDOp {
        oid: b"held".to_vec(),
        flags: opwire::flag::WRITE,
        ops: vec![OsdOp::new(opwire::op::WRITE)],
        ..Default::default()
    };
    let at = o.now.as_nanos() as u64;
    o.tracker.start(crate::optrack::OpRec::new(
        9,
        9,
        EntityName::client(7),
        EntityAddr::default(),
        &held,
        at,
    ));
}

/// The shutdown drain of `o` is over (mark-down sent, exit checkpoint begun or exited) and never timed out.
fn drain_ended_in_time(o: &Osd<B>) -> bool {
    let over =
        o.shutdown_deadline.is_some() || o.exit_ck != ExitCk::Idle || o.exit_code().is_some();
    over && !o
        .logs
        .iter()
        .any(|l| l.text.contains("shutdown drain exceeded"))
}

/// adr 0034 am. 16: a replica draining for shutdown is still up and acting. It applies a peer's sub-write durably and
/// acks it, so the primary's client write completes inside the drain window (it used to be discarded and the write
/// waited for the map that marks the replica down); a new client op at the draining OSD is still refused.
#[test]
fn a_draining_replica_serves_sub_writes_and_still_refuses_client_ops() {
    let mut p = Pair::new(1, 1);
    p.up();
    // osd.1 drains; an op of its own keeps its window open
    let t = p.b.t;
    p.b.osds[0].set_now(t);
    hold_drain(&mut p.b.osds[0]);
    p.b.osds[0].shutdown(t);
    assert_eq!(p.b.osds[0].state, State::Stopping);
    assert!(p.b.osds[0].drain_until.is_some() && p.b.osds[0].shutdown_deadline.is_none());
    // (1) osd.0 writes an object osd.1 holds the replica of
    let (name, pg, hash) = pair_obj(&p, 0);
    let data = vec![0x5a; 8192];
    let cl = p.a.client(0);
    let op = p.a.op(1, &name, vec![OsdOp::writefull(data.clone())]);
    assert!(
        p.a.call(0, cl, 1, op).is_empty(),
        "no ack before the replica answered"
    );
    p.settle();
    let r = p.a.replies(0, cl);
    assert_eq!(
        r.len(),
        1,
        "the primary's write completes during the replica's drain"
    );
    assert_eq!(r[0].1.result, 0);
    assert_eq!(p.a.osds[0].tracker.len(), 0, "nothing left on the primary");
    assert_eq!(
        pair_read(&mut p, 1, 0, &name, pg, hash),
        Ok(data),
        "the draining replica applied the sub-write"
    );
    // (3) a new client op at the draining OSD is refused (no reply; the client resends after the mark-down)
    let stopping = opexec::DropReason::OsdStopping.index();
    let before = p.b.osds[0].perf.op.dropped_noreply[stopping];
    let (name1, _, _) = pair_obj(&p, 1);
    let cl1 = p.b.client(0);
    let op = p.b.op(1, &name1, vec![OsdOp::writefull(vec![1; 4096])]);
    assert!(p.b.call(0, cl1, 2, op).is_empty());
    p.settle();
    assert!(p.b.replies(0, cl1).is_empty(), "a new client op is refused");
    assert_eq!(p.b.osds[0].perf.op.dropped_noreply[stopping], before + 1);
    // its own op ends: the drain ends at once, far inside its 5 s window
    let now = p.b.t.as_nanos() as u64;
    p.b.osds[0].tracker.finish(9, 9, now, 0, 0);
    p.run_for(Duration::from_millis(300));
    assert!(drain_ended_in_time(&p.b.osds[0]), "{:?}", p.b.osds[0].logs);
}

/// adr 0034 am. 16: every OSD stops at once (cold restart between bench cells) while each has a write in flight whose
/// replica is the other: both drains serve the other's sub-write, both writes complete and both drains end well
/// inside the limit (each used to wait out `osd_shutdown_drain_timeout` for a sub-write the other discarded).
#[test]
fn two_osds_draining_at_once_complete_each_others_writes() {
    let mut p = Pair::new(1, 1);
    p.up();
    let (n0, _, _) = pair_obj(&p, 0);
    let (n1, _, _) = pair_obj(&p, 1);
    let c0 = p.a.client(0);
    let c1 = p.b.client(0);
    let op = p.a.op(1, &n0, vec![OsdOp::writefull(vec![2; 8192])]);
    assert!(p.a.call(0, c0, 1, op).is_empty());
    let op = p.b.op(1, &n1, vec![OsdOp::writefull(vec![3; 8192])]);
    assert!(p.b.call(0, c1, 1, op).is_empty());
    assert_eq!(p.a.osds[0].tracker.len(), 1);
    assert_eq!(p.b.osds[0].tracker.len(), 1);
    // both stop now; their sub-writes are still on the wire
    let t = p.a.t;
    p.a.osds[0].shutdown(t);
    p.b.osds[0].shutdown(t);
    assert!(p.a.osds[0].drain_until.is_some() && p.b.osds[0].drain_until.is_some());
    p.settle();
    for (who, cl) in [(0, c0), (1, c1)] {
        let r = p.node(who).replies(0, cl);
        assert_eq!(
            r.len(),
            1,
            "osd.{who}: the write completes during both drains"
        );
        assert_eq!(r[0].1.result, 0);
        assert_eq!(p.node(who).osds[0].tracker.len(), 0);
    }
    p.run_for(Duration::from_millis(300));
    for (who, n) in [(0, &p.a), (1, &p.b)] {
        assert!(
            drain_ended_in_time(&n.osds[0]),
            "osd.{who}: {:?}",
            n.osds[0].logs
        );
    }
}

/// osd.0 (primary) writes `data` to `name`; the replies its client got after the wire settled.
fn pair_write(p: &mut Pair, name: &str, tid: u64, data: &[u8]) -> Vec<(u64, MOSDOpReply)> {
    let cl = p.a.client(0);
    let op = p.a.op(1, name, vec![OsdOp::writefull(data.to_vec())]);
    assert!(
        p.a.call(0, cl, tid, op).is_empty(),
        "no ack before the replica answered"
    );
    p.settle();
    p.a.replies(0, cl)
}

/// adr 0034 am. 16, several cores: the replica's PG runs on a worker core. The control core's drain opens every core's
/// gate (XMsg::Shutdown { drain: true }), a sub-write is served; like a classic OSD the gates stay open through the
/// mark-down ack wait (a second sub-write is served); a map that marks the OSD down closes them all, a later sub-write is
/// dropped (no reply, the replica's store unchanged).
#[test]
fn a_worker_core_serves_sub_writes_until_a_map_marks_the_osd_down() {
    let mut p = Pair::new(1, 2);
    p.up();
    let (name, pg, hash) = pair_obj_on(&p, 0, Some(1));
    let t = p.b.t;
    p.b.osds[0].set_now(t);
    hold_drain(&mut p.b.osds[0]);
    p.b.osds[0].shutdown(t);
    p.settle();
    assert_eq!(p.b.osds[0].drain_gate, DrainGate::Open);
    assert_eq!(
        p.b.osds[1].drain_gate,
        DrainGate::Open,
        "the worker follows the control core"
    );
    let r = pair_write(&mut p, &name, 1, &[0x11; 8192]);
    assert_eq!(r.len(), 1, "served during the drain");
    assert_eq!(r[0].1.result, 0);
    assert_eq!(
        pair_read(&mut p, 1, 1, &name, pg, hash),
        Ok(vec![0x11; 8192])
    );
    // the drain ends (its op finished): mark-down sent, the gates stay open while the ack is awaited
    let now = p.b.t.as_nanos() as u64;
    p.b.osds[0].tracker.finish(9, 9, now, 0, 0);
    for _ in 0..30 {
        if p.b.osds[0].shutdown_deadline.is_some() {
            break;
        }
        p.run_for(Duration::from_millis(100));
    }
    assert!(p.b.osds[0].shutdown_deadline.is_some(), "mark-down sent");
    assert!(p.b.osds.iter().all(|o| o.drain_gate == DrainGate::Open));
    let r = pair_write(&mut p, &name, 2, &[0x22; 8192]);
    assert_eq!(r.len(), 1, "served during the mark-down ack wait");
    assert_eq!(r[0].1.result, 0);
    assert_eq!(
        pair_read(&mut p, 1, 1, &name, pg, hash),
        Ok(vec![0x22; 8192])
    );
    // the mon's map marks osd.1 down (osd.0 has not seen it yet and still sends): every core's gate closes
    let mut m = p.map(11, [10, 10]);
    m.osd_state[1] = osd_state::EXISTS;
    m.osd_info[1].down_at = 11;
    p.b.deliver(m);
    assert_eq!(p.b.osds[0].drain_gate, DrainGate::Closed);
    assert_eq!(
        p.b.osds[1].drain_gate,
        DrainGate::Closed,
        "the worker closed on the map"
    );
    assert!(
        pair_write(&mut p, &name, 3, &[0x33; 8192]).is_empty(),
        "dropped once marked down"
    );
    assert_eq!(
        pair_read(&mut p, 1, 1, &name, pg, hash),
        Ok(vec![0x22; 8192]),
        "the dropped sub-write left the store unchanged"
    );
}

/// adr 0034 am. 10: a fatal stop opens no drain window, on no core: no sub-write is applied.
#[test]
fn a_fatal_stop_serves_no_sub_write_on_any_core() {
    let mut p = Pair::new(1, 2);
    p.up();
    let (name, pg, hash) = pair_obj_on(&p, 0, Some(1));
    let t = p.b.t;
    p.b.osds[0].set_now(t);
    p.b.osds[0].begin_fatal_shutdown(true, "test");
    p.settle();
    assert_eq!(p.b.osds[0].drain_gate, DrainGate::Closed);
    assert_eq!(
        p.b.osds[1].drain_gate,
        DrainGate::Closed,
        "Shutdown {{ drain: false }}"
    );
    assert!(pair_write(&mut p, &name, 1, &[0x33; 8192]).is_empty());
    assert!(pair_read(&mut p, 1, 1, &name, pg, hash) != Ok(vec![0x33; 8192]));
}

/// adr 0034 am. 16, one core: nothing to drain, the mark-down goes out at once; a sub-write during the ack wait is
/// served. Once the exit checkpoint began (ack or its timeout) a sub-write gets no reply, leaves the store as it was and
/// fences its PG shard.
#[test]
fn a_sub_write_is_served_in_the_ack_wait_and_dropped_after_the_exit_checkpoint() {
    let mut p = Pair::new(1, 1);
    p.up();
    let (name, pg, hash) = pair_obj(&p, 0);
    let t = p.b.t;
    p.b.osds[0].shutdown(t);
    assert!(
        p.b.osds[0].shutdown_deadline.is_some(),
        "nothing to drain: mark-down at once"
    );
    assert_eq!(p.b.osds[0].drain_gate, DrainGate::Open);
    let r = pair_write(&mut p, &name, 1, &[0x44; 8192]);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].1.result, 0);
    assert_eq!(
        pair_read(&mut p, 1, 0, &name, pg, hash),
        Ok(vec![0x44; 8192])
    );
    p.b.osds[0].finish_shutdown();
    assert_eq!(p.b.osds[0].drain_gate, DrainGate::Closed);
    assert!(pair_write(&mut p, &name, 2, &[0x55; 8192]).is_empty());
    assert_eq!(
        pair_read(&mut p, 1, 0, &name, pg, hash),
        Ok(vec![0x44; 8192])
    );
    let spg = SpgT {
        pgid: pg,
        shard: ShardId::NO_SHARD,
    };
    assert!(p.b.osds[0].pg.drain_fenced.contains(&spg));
}

/// The gate is monotonic (a PG log must never skip an entry): Stopping seen before the window keeps it closed even when
/// the drain starts later; an open gate closes on DrainEnd and on ExitCheckpoint and never reopens.
#[test]
fn the_drain_gate_never_reopens() {
    let mut mc = Mc::new(2);
    mc.up();
    let t = mc.t;
    let up = mc.osds[1].up_epoch;
    let o = &mut mc.osds[1];
    o.on_xmsg(0, XMsg::State(State::Stopping, up), t);
    assert_eq!(o.drain_gate, DrainGate::Closed);
    o.on_xmsg(0, XMsg::Shutdown { drain: true }, t);
    assert!(o.drain_until.is_some());
    assert_eq!(o.drain_gate, DrainGate::Closed, "closed stays closed");
    let mut mc = Mc::new(2);
    mc.up();
    let o = &mut mc.osds[1];
    o.on_xmsg(0, XMsg::Shutdown { drain: true }, t);
    assert_eq!(o.drain_gate, DrainGate::Open);
    o.on_xmsg(0, XMsg::DrainEnd, t);
    assert_eq!(o.drain_gate, DrainGate::Closed);
    o.drain_begin();
    assert_eq!(
        o.drain_gate,
        DrainGate::Closed,
        "a second drain window does not reopen it"
    );
    let mut mc = Mc::new(2);
    mc.up();
    let o = &mut mc.osds[1];
    o.on_xmsg(0, XMsg::Shutdown { drain: true }, t);
    assert_eq!(o.drain_gate, DrainGate::Open);
    o.on_xmsg(0, XMsg::ExitCheckpoint, t);
    assert_eq!(o.drain_gate, DrainGate::Closed);
}

/// adr 0034 am. 16 (tests from the parallel fix/drain-accept-repops, adapted): a stopping replica refuses client ops,
/// serves a peer's RepOp during the drain and through the mark-down ack wait (`cores` > 1: the link core forwards it to
/// the owning core); a RepOp the link admitted that reaches its owner only after the exit checkpoint began is dropped
/// (no ack, version unchanged) and fences its shard.
fn shutdown_drain_replica_writes(cores: usize) {
    let mut p = Pair::new(1, cores);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let replica = cores - 1;
    let op_for = |node: &Mc, primary| {
        (0..512)
            .map(|i| {
                node.op(
                    1,
                    &format!("drain{primary}-{i}"),
                    vec![OsdOp::writefull(vec![7; 4096])],
                )
            })
            .find(|op| {
                map.pg_to_up_acting(op.pgid.pgid).acting_primary == primary
                    && p.b.osds[0].pg.set.core_of(op.pgid.pgid) == replica
            })
            .expect("object on the requested primary and replica core")
    };
    let peer_write = op_for(&p.a, 0);
    let spg = peer_write.pgid;
    let mut late_write = peer_write.clone();
    late_write.ops = vec![OsdOp::writefull(vec![8; 4096])];
    let client_write = op_for(&p.b, 1);
    let ca = p.a.client(0);
    let cb = p.b.client(0);
    let now = p.b.t;
    p.b.osds[0].set_now(now);
    hold_drain(&mut p.b.osds[0]);
    p.b.osds[0].shutdown(now);
    assert!(p.b.osds[0].drain_until.is_some());
    p.b.settle();

    assert!(p.b.call(0, cb, 2, client_write).is_empty());
    assert_eq!(
        p.b.osds[replica].pg.c.dropped_ops.get("osd stopping"),
        Some(&1)
    );

    let repop_replies = |node: &Mc| {
        node.osds[replica]
            .pg
            .c
            .out_by_type
            .get(&replwire::ty::REPOP_REPLY)
            .copied()
            .unwrap_or(0)
    };
    let replies_before = repop_replies(&p.b);
    let fwd_before = p.b.osds[0].cl.fwd_pg;
    assert!(p.a.call(0, ca, 3, peer_write).is_empty());
    let repop_link = p.a.osds[0]
        .t
        .out
        .iter()
        .find(|(_, _, (ty, _, _), _)| *ty == replwire::ty::REPOP)
        .expect("primary sent RepOp")
        .0;
    p.w.wire_core.insert((0, 0, repop_link), 0);
    p.settle();
    assert_eq!(repop_replies(&p.b), replies_before + 1);
    if cores > 1 {
        assert!(
            p.b.osds[0].cl.fwd_pg > fwd_before,
            "link core forwarded RepOp to its owner"
        );
    }
    let replies = p.a.replies(0, ca);
    assert_eq!(replies.len(), 1, "primary received the replica's reply");
    assert_eq!((replies[0].0, replies[0].1.result), (3, 0));
    assert_eq!(
        p.b.osds.iter().map(|o| o.tracker.len()).sum::<usize>(),
        1,
        "replica writes stay outside the drain count (only the held op)"
    );

    // the drain ends: mark-down sent, the ack wait keeps serving
    let done = p.b.t.as_nanos() as u64;
    p.b.osds[0].tracker.finish(9, 9, done, 0, 0);
    for _ in 0..30 {
        if p.b.osds[0].shutdown_deadline.is_some() {
            break;
        }
        p.run_for(Duration::from_millis(100));
    }
    assert!(p.b.osds[0].shutdown_deadline.is_some());
    assert!(p.b.osds.iter().all(|o| o.drain_gate == DrainGate::Open));

    assert!(p.a.call(0, ca, 4, late_write.clone()).is_empty());
    p.settle();
    assert_eq!(repop_replies(&p.b), replies_before + 2);
    let replies = p.a.replies(0, ca);
    assert_eq!(
        replies.len(),
        1,
        "replica served the write during the ack wait"
    );
    assert_eq!((replies[0].0, replies[0].1.result), (4, 0));

    let replica_version = |node: &Mc| {
        node.osds[replica]
            .pg
            .set
            .pg(spg)
            .unwrap()
            .info()
            .last_update
    };
    let version = replica_version(&p.b);
    late_write.ops = vec![OsdOp::writefull(vec![9; 4096])];
    assert!(p.a.call(0, ca, 5, late_write).is_empty());
    assert!(
        p.a.osds[0]
            .t
            .out
            .iter()
            .any(|(_, _, (ty, _, _), _)| *ty == replwire::ty::REPOP)
    );
    if cores > 1 {
        // The link admits the frame during the ack wait. The owner sees it after ExitCheckpoint.
        p.b.delay =
            Some(|_, m| matches!(m, XMsg::Pg { body, .. } if crate::xcore::drain_log_write(body)));
        p.exchange();
        p.b.settle();
        assert_eq!(p.b.delayed.len(), 1, "the RepOp is waiting for its owner");
    }
    p.b.osds[0].finish_shutdown();
    p.b.settle();
    assert!(p.b.osds.iter().all(|o| o.exit_ck != ExitCk::Idle));
    p.b.release_delayed();
    p.settle();
    assert_eq!(repop_replies(&p.b), replies_before + 2);
    assert_eq!(replica_version(&p.b), version);
    assert!(
        p.a.replies(0, ca).is_empty(),
        "the write got no replica ack after ExitCheckpoint"
    );
    // several cores: the owner refused it and fenced the shard (one core: the link dropped it, nothing runs any more)
    assert_eq!(p.b.osds[replica].pg.drain_fenced.contains(&spg), cores > 1);
}

#[test]
fn shutdown_drain_accepts_replica_writes_and_refuses_client_ops() {
    shutdown_drain_replica_writes(1);
}

#[test]
fn shutdown_drain_routes_replica_writes_to_the_owning_core() {
    shutdown_drain_replica_writes(2);
}

fn shutdown_replica_log_entry(spg: SpgT, prior: Eversion, version: Eversion) -> pgwire::LogEntry {
    let name = format!("shutdown-write-{}", version.version);
    let oid = Hobject::new(
        name.as_bytes(),
        SnapId::NOSNAP,
        spg.pgid.seed,
        spg.pgid.pool as i64,
        b"",
    );
    pgwire::LogEntry::new(pgwire::LogOp::ERROR, oid, version, prior)
}

fn shutdown_repop(spg: SpgT, epoch: u32, entry: pgwire::LogEntry) -> peering::Body {
    let mut m = replwire::MOSDRepOp {
        pgid: spg,
        map_epoch: epoch,
        min_epoch: epoch,
        version: entry.version,
        poid: entry.soid.clone(),
        logbl: denc::to_vec(&vec![entry]).unwrap().into(),
        new_temp_oid: Hobject::MIN(),
        discard_temp_oid: Hobject::MIN(),
        from: PgShard {
            osd: 0,
            shard: ShardId::NO_SHARD,
        },
        ..Default::default()
    };
    m.set_txn(&replwire::Transaction::new()).unwrap();
    peering::Body::Repl(replwire::ReplMsg::RepOp(m))
}

fn deliver_shutdown_peer(node: &mut Mc, from: i32, tid: u64, body: peering::Body) {
    node.osds[0].pg_deliver_body_with_ingress(
        0,
        from,
        tid,
        body.priority(),
        Box::new(body),
        Default::default(),
    );
    node.settle();
}

/// H1 (adr 0034 am. 1): during the ack wait a sub-write of an older epoch in the same interval (incl. a log-only
/// UpdateLogMissing) is applied; one of a future epoch takes the normal wait-for-map path and is applied once the map
/// arrives. A refused log write fences its shard: a valid successor is refused too, even on a core whose gate is open
/// (the destination of a PG core move), so the PG log never gets a hole.
#[test]
fn shutdown_replica_writes_wait_for_the_map_and_stop_after_a_drop() {
    let mut p = Pair::new(1, 1);
    p.up();
    let mut map = p.b.osds[0].osdmap().unwrap().clone();
    let spg = (0..map.pool(1).unwrap().pg_num)
        .map(|seed| SpgT {
            pgid: PgT::new(1, seed),
            shard: ShardId::NO_SHARD,
        })
        .find(|s| map.pg_to_up_acting(s.pgid).acting_primary == 0)
        .unwrap();
    let node = &mut p.b;
    let replica_version = |node: &Mc| node.osds[0].pg.set.pg(spg).unwrap().info().last_update;
    let replies = |node: &Mc, ty| node.osds[0].pg.c.out_by_type.get(&ty).copied().unwrap_or(0);
    let now = node.t;
    node.osds[0].shutdown(now);
    assert!(node.osds[0].shutdown_deadline.is_some());
    let epoch = map.epoch;
    let initial = replica_version(node);
    let repop_before = replies(node, replwire::ty::REPOP_REPLY);
    let log_before = replies(node, replwire::ty::UPDATE_LOG_MISSING_REPLY);
    map.epoch += 1;
    node.deliver(map.clone());
    let older = Eversion::new(epoch, initial.version + 1);
    deliver_shutdown_peer(
        node,
        0,
        1,
        peering::Body::Repl(replwire::ReplMsg::UpdateLogMissing(
            replwire::MOSDPGUpdateLogMissing {
                map_epoch: epoch,
                min_epoch: epoch,
                pgid: spg,
                from: ShardId::NO_SHARD,
                rep_tid: 1,
                entries: denc::to_vec(&vec![shutdown_replica_log_entry(spg, initial, older)])
                    .unwrap(),
                ..Default::default()
            },
        )),
    );
    assert_eq!(replica_version(node), older);
    assert_eq!(
        replies(node, replwire::ty::UPDATE_LOG_MISSING_REPLY),
        log_before + 1
    );

    map.epoch += 1;
    let future = Eversion::new(map.epoch, older.version + 1);
    let waiting = node.osds[0].pg.set.parked_msgs().0;
    deliver_shutdown_peer(
        node,
        0,
        2,
        shutdown_repop(
            spg,
            map.epoch,
            shutdown_replica_log_entry(spg, older, future),
        ),
    );
    assert_eq!(node.osds[0].pg.set.parked_msgs().0, waiting + 1);
    assert_eq!(replica_version(node), older);
    assert_eq!(replies(node, replwire::ty::REPOP_REPLY), repop_before);
    node.deliver(map.clone());
    assert_eq!(replica_version(node), future);
    assert_eq!(replies(node, replwire::ty::REPOP_REPLY), repop_before + 1);

    // the gate closes (exit checkpoint): the next log write is refused and fences the shard
    node.osds[0].drain_close();
    let dropped = Eversion::new(map.epoch, future.version + 1);
    deliver_shutdown_peer(
        node,
        0,
        3,
        shutdown_repop(
            spg,
            map.epoch,
            shutdown_replica_log_entry(spg, future, dropped),
        ),
    );
    assert!(node.osds[0].pg.drain_fenced.contains(&spg));
    // a core whose gate is still open (a PG move's destination) refuses the successor all the same
    node.osds[0].drain_gate = DrainGate::Open;
    let next = Eversion::new(map.epoch, dropped.version + 1);
    deliver_shutdown_peer(
        node,
        0,
        4,
        shutdown_repop(
            spg,
            map.epoch,
            shutdown_replica_log_entry(spg, dropped, next),
        ),
    );
    assert_eq!(replica_version(node), future);
    assert_eq!(replies(node, replwire::ty::REPOP_REPLY), repop_before + 1);
    assert!(!node.osds[0].pg.dead);
}

/// H1: a PG core move carries the shard fences of the moving PG (`XMsg::MigHandoff`).
#[test]
fn a_pg_core_move_carries_its_drain_fences() {
    let mut mc = Mc::new(2);
    mc.up();
    let t = mc.t;
    let spg = SpgT {
        pgid: PgT::new(1, 3),
        shard: ShardId::NO_SHARD,
    };
    mc.osds[1].on_xmsg(
        0,
        XMsg::MigHandoff {
            pgid: spg.pgid,
            fenced: vec![spg],
            push_acks: Vec::new(),
        },
        t,
    );
    assert!(mc.osds[1].pg.drain_fenced.contains(&spg));
}

/// M3: EC sub-reads and sub-writes reach the EC path during the mark-down ack wait and are answered as in normal
/// operation.
#[test]
fn shutdown_replica_serves_ec_sub_reads_and_sub_writes_during_ack_wait() {
    let mut net = ecnet_tests::Net::new(2, 1);
    let pgid = PgT::new(ecnet_tests::EC_POOL as u64, 0);
    let (acting, primary) = net.acting(pgid);
    let replica = *acting.iter().find(|&&osd| osd != primary).unwrap();
    let spg = net.spg_on(pgid, replica);
    let from = PgShard {
        osd: primary,
        shard: net.spg_on(pgid, primary).shard,
    };
    let epoch = net.epoch;
    let node = &mut net.n[replica as usize];
    let pg = node.osds[0].pg.set.pg(spg).unwrap();
    assert_eq!(pg.machine_state(), peering::St::ReplicaActive);
    let stats = denc::to_vec(&pg.info().stats).unwrap();
    let now = node.t;
    node.osds[0].shutdown(now);
    assert!(node.osds[0].shutdown_deadline.is_some());

    let bodies = [
        (
            ecwire::ty::EC_READ_REPLY,
            ecwire::EcMsg::Read(ecwire::MOSDECSubOpRead {
                pgid: spg,
                map_epoch: epoch,
                min_epoch: epoch,
                op: ecwire::ECSubRead {
                    from,
                    tid: 1,
                    ..Default::default()
                },
                ..Default::default()
            }),
        ),
        (
            ecwire::ty::EC_WRITE_REPLY,
            ecwire::EcMsg::Write(ecwire::MOSDECSubOpWrite {
                pgid: spg,
                map_epoch: epoch,
                min_epoch: epoch,
                op: ecwire::ECSubWrite {
                    from,
                    tid: 2,
                    logbl: denc::to_vec(&Vec::<pgwire::LogEntry>::new())
                        .unwrap()
                        .into(),
                    stats: stats.into(),
                    txn_data: replwire::Transaction::new().encode_v9().unwrap().into(),
                    ..Default::default()
                },
                ..Default::default()
            }),
        ),
    ];
    for (ty, body) in bodies {
        let replies = |node: &Mc| node.osds[0].pg.c.out_by_type.get(&ty).copied().unwrap_or(0);
        let before = replies(node);
        deliver_shutdown_peer(node, primary, 0, peering::Body::Ec(body));
        assert_eq!(replies(node), before + 1, "reply type {ty}");
    }
    assert!(!node.osds[0].pg.dead);
}

/// L4: a worker logs its unfinished ops when core 0 says the drain timed out (`XMsg::DrainDiag`), not by comparing its
/// own clock with core 0's deadline.
#[test]
fn shutdown_worker_logs_unfinished_ops_when_core_zero_ends_the_drain() {
    let mut node = Mc::new(2);
    let now = node.t;
    let worker = &mut node.osds[1];
    worker.tracker.start(crate::optrack::OpRec::new(
        1,
        1,
        EntityName::client(7),
        EntityAddr::default(),
        &MOSDOp {
            oid: b"pending".to_vec(),
            ..Default::default()
        },
        now.as_nanos() as u64,
    ));
    worker.on_xmsg(0, XMsg::DrainDiag, now);
    assert!(
        worker
            .logs
            .iter()
            .any(|line| line.prio == 0 && line.text.contains("shutdown: unfinished"))
    );
}

/// Live hang (adr 0084 am. 2; rented 3x1 OSD, rados bench 4M rep3): the primary's client writes of one
/// physical shard hold that shard's whole input window while they wait for replica acks; the peer's repop for another
/// PG of the same shard then cannot be admitted, the peer link pauses with it at the head, and the acks the client
/// writes wait for queue behind it on the same stream. Peer data must not depend on capacity that waits on the peer.
fn client_writes_filling_a_shard_window(nv: bool) {
    // WAL room for 16 x 4 MiB in flight
    let mut p = Pair::of(Mc::with_wal(0, 1, 65536), Mc::with_wal(1, 1, 65536));
    p.up();
    if nv {
        p.flashstore();
    }
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let pg_of = |n: &str| {
        let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
        PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32))
    };
    let shard_a = |pg: PgT| p.a.osds[0].input_shard(pg);
    // a PG of osd.0 and one of osd.1, both on the same physical shard of osd.0
    let pa = (0..32)
        .map(|s| PgT::new(1, s))
        .find(|&pg| map.pg_to_up_acting(pg).acting_primary == 0)
        .unwrap();
    let pb = (0..32)
        .map(|s| PgT::new(1, s))
        .find(|&pg| map.pg_to_up_acting(pg).acting_primary == 1 && shard_a(pg) == shard_a(pa))
        .unwrap();
    let names = |pg: PgT, n: usize| -> Vec<String> {
        (0..)
            .map(|i| format!("o{i}"))
            .filter(|s| pg_of(s) == pg)
            .take(n)
            .collect()
    };
    let data = vec![5u8; 4 << 20];
    // 15 x 4 MiB writes to osd.0 (shard window: 64 MiB); their repops wait in osd.0's outbox
    let ca = p.a.client(0);
    for (i, n) in names(pa, 15).iter().enumerate() {
        let op = p.a.op(1, n, vec![OsdOp::writefull(data.clone())]);
        assert!(p.a.call(0, ca, 1 + i as u64, op).is_empty());
    }
    // one 4 MiB write to osd.1 whose repop reaches osd.0 before osd.1's acks of the 15 repops
    let cb = p.b.client(0);
    let n = &names(pb, 1)[0];
    let op = p.b.op(1, n, vec![OsdOp::writefull(data.clone())]);
    assert!(p.b.call(0, cb, 1, op).is_empty());
    p.settle();
    p.run_for(Duration::from_secs(30));
    let ra = p.a.replies(0, ca);
    let rb = p.b.replies(0, cb);
    assert_eq!(ra.len(), 15, "osd.0 writes acked");
    assert!(ra.iter().all(|r| r.1.result == 0));
    assert_eq!(rb.len(), 1, "osd.1 write acked");
    assert_eq!(rb[0].1.result, 0);
    if nv {
        // the credits really held writes back, and every credit came back
        assert!(
            p.a.osds[0]
                .pg
                .c
                .link_events
                .get("repop_credit_wait")
                .copied()
                .unwrap_or(0)
                > 0
        );
        assert!(p.a.osds[0].pg.flow.idle() && p.b.osds[0].pg.flow.idle());
    }
}

#[test]
fn client_writes_filling_a_shard_window_never_block_peer_acks_behind_a_peer_repop() {
    client_writes_filling_a_shard_window(false);
}

/// Same, between croit-flashstore-osd peers: the primary paces its repops (adr 0084 am. 3), the replica never pauses the link.
#[test]
fn client_writes_filling_a_shard_window_with_repop_credits() {
    client_writes_filling_a_shard_window(true);
}

/// One shard of the replica (osd.1) is congested (its store admits nothing for that shard): osd.0 writes 4 PGs of that
/// shard and one PG of another shard. Returns (acked other-shard writes, acked congested-shard writes) while the shard
/// is congested for 3 s, then the same after it recovered, and the replica's store-cause input holds.
fn congested_replica_shard(nv: bool) -> ([(usize, usize); 2], crate::utilization::HoldStat) {
    let mut p = Pair::new(1, 1);
    p.up();
    if nv {
        p.flashstore();
    }
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let pg_of = |n: &str| {
        let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
        PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32))
    };
    let primaries: Vec<(PgT, u32)> = (0..32)
        .map(|s| PgT::new(1, s))
        .filter(|&pg| map.pg_to_up_acting(pg).acting_primary == 0)
        .map(|pg| (pg, p.b.osds[0].input_shard(pg) as u32))
        .collect();
    let (px, sx) = primaries[0];
    let (py, _) = *primaries.iter().find(|(_, s)| *s != sx).unwrap();
    let names = |pg: PgT, n: usize| -> Vec<String> {
        (0..)
            .map(|i| format!("o{i}"))
            .filter(|s| pg_of(s) == pg)
            .take(n)
            .collect()
    };
    p.b.osds[0].pg.store.deny_admission_shard.set(Some(sx));
    let ca = p.a.client(0);
    // the congested shard's writes first: their repops lead the link, the other shard's write follows
    for (i, n) in names(px, 4).iter().enumerate() {
        let op = p.a.op(1, n, vec![OsdOp::writefull(vec![1u8; 4096])]);
        assert!(p.a.call(0, ca, 1 + i as u64, op).is_empty());
    }
    let op =
        p.a.op(1, &names(py, 1)[0], vec![OsdOp::writefull(vec![2u8; 4096])]);
    assert!(p.a.call(0, ca, 100, op).is_empty());
    p.settle();
    p.run_for(Duration::from_secs(3));
    let count = |p: &mut Pair| {
        let r = p.a.replies(0, ca);
        assert!(r.iter().all(|x| x.1.result == 0));
        (
            r.iter().filter(|x| x.0 == 100).count(),
            r.iter().filter(|x| x.0 != 100).count(),
        )
    };
    let during = count(&mut p);
    p.b.osds[0].pg.store.deny_admission_shard.set(None);
    p.run_for(Duration::from_secs(5));
    let holds = p.b.osds[0].perf.util.holds[crate::utilization::HoldWhy::Store.index()];
    ([during, count(&mut p)], holds)
}

/// Classic peers keep today's receive path exactly (adr 0084 am. 3): the replica pauses the link at the repop of the
/// congested shard, the write of the other shard waits behind it, everything completes once the shard recovers.
#[test]
fn classic_peer_link_pauses_at_a_congested_replica_shard() {
    let ([during, after], holds) = congested_replica_shard(false);
    assert_eq!(holds.n, 1, "one repop retained for the store: {holds:?}");
    assert!(
        holds.max_ns >= 3_000_000_000,
        "held for the whole congestion: {holds:?}"
    );
    assert_eq!(
        during,
        (0, 0),
        "classic: head of line blocking is the old behavior"
    );
    assert_eq!(after, (1, 4));
}

/// Between croit-flashstore-osd peers a congested replica shard does not delay the other shards of the same link: their repops and
/// acks flow while the congested shard's repops wait inside their PG (with their reservation).
#[test]
fn congested_replica_shard_does_not_delay_other_shards_between_flashstore_peers() {
    let ([during, after], _) = congested_replica_shard(true);
    assert_eq!(
        during,
        (1, 0),
        "other shard acked within 3 s of virtual time while the shard is stuck"
    );
    assert_eq!(after, (0, 4), "congested shard completes after recovery");
}

/// Same deadlock by count (omapbench 2026-10-15, 4 clients x QD 32 omap-set-vals on ONE object): 128 small client
/// writes fill the shard window's 128 inputs (bytes are irrelevant) while they wait for replica acks; most of them only
/// wait in the object's order queue. The peer's repop for another PG of that shard must still be admitted.
fn many_small_omap_writes_on_one_object(nv: bool) {
    let mut p = Pair::of(Mc::with_wal(0, 1, 65536), Mc::with_wal(1, 1, 65536));
    p.up();
    if nv {
        p.flashstore();
    }
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let pg_of = |n: &str| {
        let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
        PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32))
    };
    let shard_a = |pg: PgT| p.a.osds[0].input_shard(pg);
    let pa = (0..32)
        .map(|s| PgT::new(1, s))
        .find(|&pg| map.pg_to_up_acting(pg).acting_primary == 0)
        .unwrap();
    let pb = (0..32)
        .map(|s| PgT::new(1, s))
        .find(|&pg| map.pg_to_up_acting(pg).acting_primary == 1 && shard_a(pg) == shard_a(pa))
        .unwrap();
    let name_in = |pg: PgT| {
        (0..)
            .map(|i| format!("o{i}"))
            .find(|s| pg_of(s) == pg)
            .unwrap()
    };
    let (hot, other) = (name_in(pa), name_in(pb));
    let kv = |i: usize| BTreeMap::from([(format!("k{i:06}").into_bytes(), vec![7u8; 256])]);
    const N: usize = 128; // ingress::WINDOW_COUNT
    let ca = p.a.client(0);
    for i in 0..N {
        let op = p.a.op(1, &hot, vec![OsdOp::omap_set_vals(&kv(i))]);
        assert!(p.a.call(0, ca, 1 + i as u64, op).is_empty());
    }
    let cb = p.b.client(0);
    let op = p.b.op(1, &other, vec![OsdOp::omap_set_vals(&kv(0))]);
    assert!(p.b.call(0, cb, 1, op).is_empty());
    p.settle();
    p.run_for(Duration::from_secs(30));
    let ra = p.a.replies(0, ca);
    assert_eq!(ra.len(), N, "osd.0 omap writes acked");
    assert!(ra.iter().all(|r| r.1.result == 0));
    let rb = p.b.replies(0, cb);
    assert_eq!(rb.len(), 1, "osd.1 write acked");
    assert_eq!(rb[0].1.result, 0);
    if nv {
        assert!(p.a.osds[0].pg.flow.idle() && p.b.osds[0].pg.flow.idle());
    }
}

#[test]
fn many_small_omap_writes_on_one_object_never_block_peer_acks_behind_a_peer_repop() {
    many_small_omap_writes_on_one_object(false);
}

/// Count variant between croit-flashstore-osd peers: repop credits also bound the number of inputs (adr 0084 am. 4).
#[test]
fn many_small_omap_writes_on_one_object_with_repop_credits() {
    many_small_omap_writes_on_one_object(true);
}

/// OSD wiring: an omap range removal of 25 000 of 30 000 keys applies on the replica without a timer, the client gets its
/// ack, and both copies keep exactly the keys outside the range.
#[test]
fn replica_applies_an_omap_range_removal_and_acks() {
    let mut p = Pair::new(1, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let pg_of = |n: &str| {
        let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
        (
            PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32)),
            raw.seed,
        )
    };
    let name = (0..)
        .map(|i| format!("idx{i}"))
        .find(|n| map.pg_to_up_acting(pg_of(n).0).acting_primary == 0)
        .unwrap();
    let (pg, hash) = pg_of(&name);
    let cl = p.a.client(0);
    let key = |i: usize| format!("k{i:06}").into_bytes();
    for b in 0..30usize {
        let m: BTreeMap<Vec<u8>, Vec<u8>> = (0..1000)
            .map(|i| (key(b * 1000 + i), vec![7u8; 32]))
            .collect();
        let op = p.a.op(1, &name, vec![OsdOp::omap_set_vals(&m)]);
        p.a.call(0, cl, 1 + b as u64, op);
        p.settle();
        assert_eq!(p.a.replies(0, cl).len(), 1, "fill {b}");
    }
    let mut rm = OsdOp::new(opwire::op::OMAP_RM_KEY_RANGE);
    rm.indata = denc::Encode::encode_to_vec(&opwire::payload::OmapRmKeyRangeIn {
        begin: key(1000),
        end: key(26_000),
    })
    .unwrap()
    .into();
    let op = p.a.op(1, &name, vec![rm]);
    let t0 = p.b.t;
    assert!(
        p.a.call(0, cl, 100, op).is_empty(),
        "no ack before the replica"
    );
    p.settle();
    let r = p.a.replies(0, cl);
    assert_eq!(r.len(), 1, "acked without a timer");
    assert_eq!(r[0].1.result, 0);
    assert!(
        p.b.t - t0 < Duration::from_millis(20),
        "replica took {:?}",
        p.b.t - t0
    );
    let spg = SpgT {
        pgid: pg,
        shard: denc::types::ShardId::NO_SHARD,
    };
    let mut h =
        denc::types::Hobject::new(name.as_bytes(), denc::types::SnapId::NOSNAP, hash, 1, b"");
    h.set_key(b"");
    for (who, n) in [(0, &p.a), (1, &p.b)] {
        let c = peering::pg_core(1, pg.seed, n.n as u32, S);
        let store = &n.osds[c].pg.store;
        let over = |l| peering::PgStoreOps::omap_keys_over(store, spg, &h, l);
        assert_eq!(over(4999), Ok(true), "osd.{who} holds 5000 keys");
        assert_eq!(
            over(5000),
            Ok(false),
            "osd.{who} holds no more than 5000 keys"
        );
    }
}
/// adr 0160 D5 wiring: with `flashstore_obj_cache` on, the replicated client write path leaves the PG's object-state
/// generation alone, so the ops after a write and repeated reads take the state from the cache (debug builds check every
/// hit against the store); off = no cache.
#[test]
fn object_state_cache_serves_repeated_ops_through_the_real_write_path() {
    for (cap, hits) in [("true", true), ("false", false)] {
        let mut p = Pair::new(2, 1);
        for o in p.a.osds.iter_mut().chain(p.b.osds.iter_mut()) {
            o.conf
                .set(crate::config::Level::Override, "flashstore_obj_cache", cap)
                .unwrap();
            o.refresh_obs_conf();
        }
        p.up();
        let map = p.a.osds[0].osdmap().unwrap().clone();
        let name = (0..)
            .map(|i| format!("oc{i}"))
            .find(|n| {
                let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
                let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
                map.pg_to_up_acting(pg).acting_primary == 0
            })
            .unwrap();
        let cl = p.a.client(0);
        let mut tid = 0;
        let mut call = |p: &mut Pair, ops: Vec<OsdOp>| {
            tid += 1;
            let op = p.a.op(1, &name, ops);
            let mut r = p.a.call(0, cl, tid, op);
            p.settle();
            r.extend(p.a.replies(0, cl));
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].1.result, 0);
            r[0].1.ops[0].outdata.clone()
        };
        call(&mut p, vec![OsdOp::writefull(vec![1u8; 4096])]);
        for _ in 0..3 {
            assert_eq!(
                &call(&mut p, vec![OsdOp::read(0, 4096)])[..],
                &[1u8; 4096][..]
            );
        }
        call(&mut p, vec![OsdOp::write(0, vec![2u8; 4096])]);
        assert_eq!(
            &call(&mut p, vec![OsdOp::read(0, 4096)])[..],
            &[2u8; 4096][..]
        );
        let hit: u64 = p.a.osds.iter().map(|o| o.perf.op.obj_cache_hit).sum();
        let miss: u64 = p.a.osds.iter().map(|o| o.perf.op.obj_cache_miss).sum();
        if hits {
            assert!(hit >= 4, "hits {hit} misses {miss}");
        } else {
            assert_eq!(hit + miss, 0);
        }
    }
}

/// Large reads through the real store and reply path (adr 0043 am. 13: store buffers by reference -> reply pieces -> msgr2
/// parts): READ (whole, unaligned), SPARSE_READ and a read together with a stat reply the stored bytes exactly.
/// adr 0021 S8: a PGNLS of a PG that has writes in flight (queued, parked) runs non-blocking and replies with the whole
/// PG; the writes keep arriving while it lists (live A/B on lab-c: PGNLS next to a steady write stream got no reply).
#[test]
fn pgnls_next_to_a_write_stream_replies() {
    let mut p = Pair::new(1, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let pg_of = |n: &str| {
        let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
        PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32))
    };
    let pg = (0..32)
        .map(|s| PgT::new(1, s))
        .find(|&pg| map.pg_to_up_acting(pg).acting_primary == 0)
        .unwrap();
    let names: Vec<String> = (0..)
        .map(|i| format!("o{i}"))
        .filter(|s| pg_of(s) == pg)
        .take(700)
        .collect();
    let cl = p.a.client(0);
    let mut tid = 0u64;
    let send = |p: &mut Pair, tid: u64, op: MOSDOp| {
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t = p.a.t;
        p.a.osds[0].set_now(t);
        p.a.osds[0].on_unknown_message(cl, tid, ty, ver, &segs);
    };
    let mut acked = 0;
    for ch in names.chunks(100) {
        for n in ch {
            tid += 1;
            let op = p.a.op(1, n, vec![OsdOp::create(false)]);
            send(&mut p, tid, op);
        }
        p.settle();
        p.run_for(Duration::from_secs(1));
        acked += p.a.replies(0, cl).len();
    }
    assert_eq!(acked, names.len(), "creates acked");
    // the listing, with 1 MiB writes to the PG queued before and after it (they park in the store)
    let w = |p: &Pair, i: usize| {
        p.a.op(
            1,
            &names[i % names.len()],
            vec![OsdOp::write(0, vec![i as u8; 1 << 20])],
        )
    };
    for i in 0..8 {
        tid += 1;
        let op = w(&p, i);
        send(&mut p, tid, op);
    }
    tid += 1;
    let ls = tid;
    let mut op = p.a.op(
        1,
        "",
        vec![OsdOp::pgnls(1024, &denc::types::Hobject::MIN())],
    );
    op.pgid.pgid = pg;
    op.hash = pg.seed;
    op.oid.clear();
    op.flags = opwire::flag::READ | opwire::flag::IGNORE_OVERLAY | opwire::flag::ONDISK;
    send(&mut p, ls, op);
    for i in 8..64 {
        tid += 1;
        let op = w(&p, i);
        send(&mut p, tid, op);
        p.a.settle();
    }
    p.settle();
    p.run_for(Duration::from_secs(10));
    let r = p.a.replies(0, cl);
    let l = r.iter().find(|(t, _)| *t == ls).expect("the PGNLS replied");
    assert_eq!(l.1.result, 1, "the PG listed to its end");
    let resp: opwire::PgNlsResponse = denc::from_slice(&l.1.ops[0].outdata).unwrap();
    assert_eq!(resp.entries.len(), names.len());
}

/// adr 0522 (PG-core share): omap listings that continue over many slices and a PGNLS, next to a point read of their object, with
/// the listing share forced to one continuation per loop iteration (messages waiting): continuations are deferred to later iterations (no
/// store wake names them), every listing still replies with the whole object, byte for byte equal, and the point read
/// replies.
#[test]
fn deferred_listing_continuations_complete() {
    let mut p = Pair::new(1, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let obj = (0..)
        .map(|i| format!("big{i}"))
        .find(|n| {
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
            map.pg_to_up_acting(pg).acting_primary == 0
        })
        .unwrap();
    // one client session per listing (concurrent listings as from separate clients)
    let cls: Vec<u64> = (0..8).map(|_| p.a.client(0)).collect();
    let cl = cls[0];
    let send = |p: &mut Pair, cl: u64, tid: u64, op: MOSDOp| {
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t = p.a.t;
        p.a.osds[0].set_now(t);
        p.a.osds[0].on_unknown_message(cl, tid, ty, ver, &segs);
    };
    let n_keys = 3000u32;
    let mut tid = 0u64;
    for b in 0..n_keys / 500 {
        let m: opwire::KvMap = (b * 500..(b + 1) * 500)
            .map(|i| (format!("k{i:06}").into_bytes(), vec![i as u8; 100]))
            .collect();
        tid += 1;
        let op = p.a.op(1, &obj, vec![OsdOp::omap_set_vals(&m)]);
        send(&mut p, cl, tid, op);
        p.settle();
    }
    p.run_for(Duration::from_secs(1));
    assert!(
        p.a.replies(0, cl).iter().all(|(_, r)| r.result == 0),
        "omap filled"
    );
    p.a.osds[0].pg.share.one_per_iteration = true;
    let d0 = p.a.osds[0].perf.op.list_deferred;
    tid += 1;
    for &c in &cls[..6] {
        let op =
            p.a.op(1, &obj, vec![OsdOp::omap_get_vals(b"", 10_000, b"")]);
        send(&mut p, c, tid, op);
    }
    let mut x = OsdOp::new(opwire::op::OMAP_GET_VALS_BY_KEYS);
    let keys: BTreeSet<Vec<u8>> = [b"k001234".to_vec()].into();
    x.indata = denc::Encode::encode_to_vec(&keys).unwrap().into();
    let op = p.a.op(1, &obj, vec![x]);
    send(&mut p, cls[6], tid, op);
    // a PGNLS of the object's PG: its first pass is deferred like the omap listings' (first passes share the core too)
    let raw = map
        .object_to_raw_pg(1, obj.as_bytes(), b"", b"", -1)
        .unwrap();
    let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
    let mut op = p.a.op(
        1,
        "",
        vec![OsdOp::pgnls(1024, &denc::types::Hobject::MIN())],
    );
    op.pgid.pgid = pg;
    op.hash = pg.seed;
    op.oid.clear();
    op.flags = opwire::flag::READ | opwire::flag::IGNORE_OVERLAY | opwire::flag::ONDISK;
    send(&mut p, cls[7], tid, op);
    p.settle();
    p.run_for(Duration::from_secs(2));
    let point = p.a.replies(0, cls[6]);
    assert_eq!(point.len(), 1, "the point read replied");
    assert_eq!(point[0].1.result, 0);
    let ls = p.a.replies(0, cls[7]);
    assert_eq!(ls.len(), 1, "the PGNLS replied");
    assert_eq!(ls[0].1.result, 1, "the PG listed to its end");
    let resp: opwire::PgNlsResponse = denc::from_slice(&ls[0].1.ops[0].outdata).unwrap();
    assert!(
        resp.entries.iter().any(|e| e.oid == obj.as_bytes()),
        "the object is listed"
    );
    let rs: Vec<_> = cls[..6].iter().map(|&c| p.a.replies(0, c)).collect();
    let mut first: Option<&[u8]> = None;
    for r in &rs {
        let l = r
            .iter()
            .find(|(x, _)| *x == tid)
            .expect("every listing replied");
        assert_eq!(l.1.result, 0);
        let out = &l.1.ops[0].outdata;
        let v: opwire::OmapValsOut = denc::from_slice(out).unwrap();
        // the OSD's per-request entry limit (1024: 4 listing slices) cuts the page
        assert_eq!(v.vals.len(), 1024);
        assert!(v.truncated);
        assert!(first.is_none_or(|f| f == &out[..]), "listings differ");
        first = Some(out);
    }
    assert!(
        p.a.osds[0].perf.op.list_deferred > d0,
        "no continuation was deferred"
    );
}

/// adr 0522: the listing share goes round robin over the PGs. With one continuation per loop iteration, a listing of a PG
/// late in the PG order runs its passes between those of an earlier PG's listings instead of after all of them (walked
/// from the first PG every iteration, the share stayed with the first PGs while they had listings: per8.o100 scans
/// 160 ms on the last PGs of a core, doc/perf/omap-scan-p99-20261030.md).
#[test]
fn listing_share_is_round_robin_over_pgs() {
    let mut p = Pair::new(1, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let pg_of = |n: &str| {
        let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
        PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32))
    };
    let mine = (0..)
        .map(|i| format!("big{i}"))
        .filter(|n| map.pg_to_up_acting(pg_of(n)).acting_primary == 0);
    let mut objs: Vec<String> = Vec::new();
    for n in mine {
        if objs.iter().all(|o| pg_of(o) != pg_of(&n)) {
            objs.push(n);
        }
        if objs.len() == 2 {
            break;
        }
    }
    objs.sort_by_key(|o| pg_of(o).seed);
    let (lo, hi) = (objs[0].clone(), objs[1].clone());
    let cls: Vec<u64> = (0..5).map(|_| p.a.client(0)).collect();
    let send = |p: &mut Pair, cl: u64, tid: u64, op: MOSDOp| {
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t = p.a.t;
        p.a.osds[0].set_now(t);
        p.a.osds[0].on_unknown_message(cl, tid, ty, ver, &segs);
    };
    let mut tid = 0u64;
    for o in [&lo, &hi] {
        for b in 0..6u32 {
            let m: opwire::KvMap = (b * 500..(b + 1) * 500)
                .map(|i| (format!("k{i:06}").into_bytes(), vec![1; 100]))
                .collect();
            tid += 1;
            let op = p.a.op(1, o, vec![OsdOp::omap_set_vals(&m)]);
            send(&mut p, cls[0], tid, op);
            p.settle();
        }
    }
    p.run_for(Duration::from_secs(1));
    let _ = p.a.replies(0, cls[0]);
    p.a.osds[0].pg.share.one_per_iteration = true;
    // four listings of the first PG (4 passes each), then one of the later PG
    tid += 1;
    for &c in &cls[..4] {
        let op = p.a.op(1, &lo, vec![OsdOp::omap_get_vals(b"", 10_000, b"")]);
        send(&mut p, c, tid, op);
    }
    let op = p.a.op(1, &hi, vec![OsdOp::omap_get_vals(b"", 10_000, b"")]);
    send(&mut p, cls[4], tid, op);
    p.settle();
    p.run_for(Duration::from_secs(2));
    let order: Vec<u64> = p.a.osds[0]
        .t
        .out
        .iter()
        .filter(|f| f.1 == tid && cls.contains(&f.0))
        .map(|f| f.0)
        .collect();
    assert_eq!(order.len(), 5, "every listing replied: {order:?}");
    let at = order.iter().position(|&c| c == cls[4]).unwrap();
    assert!(
        at < 4,
        "the later PG's listing waited for all listings of the first PG: reply order {order:?}"
    );
    for &c in &cls[1..] {
        let r = p.a.replies(0, c);
        let l = r.iter().find(|(t, _)| *t == tid).unwrap();
        assert_eq!(l.1.result, 0);
        let v: opwire::OmapValsOut = denc::from_slice(&l.1.ops[0].outdata).unwrap();
        assert_eq!(v.vals.len(), 1024);
    }
}

/// adr 0522 am. 1: an omap listing that holds a later write of its object (another session) is no background work: once
/// the write waits behind it, it lists whole and outside the core share instead of one CPU slice per loop iteration
/// (adr 0021 S8); it still replies the object as before the write, and the write applies after it. A listing that holds
/// nothing keeps slicing.
#[test]
fn listing_holding_a_write_lists_whole() {
    let mut p = Pair::new(1, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let obj = (0..)
        .map(|i| format!("big{i}"))
        .find(|n| {
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
            map.pg_to_up_acting(pg).acting_primary == 0
        })
        .unwrap();
    let cls: Vec<u64> = (0..3).map(|_| p.a.client(0)).collect();
    let send = |p: &mut Pair, cl: u64, tid: u64, op: MOSDOp| {
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t = p.a.t;
        p.a.osds[0].set_now(t);
        p.a.osds[0].on_unknown_message(cl, tid, ty, ver, &segs);
    };
    let slices = |p: &Pair| {
        p.a.osds[0].pg.store.with_store(|s| {
            s.perf_counters()
                .iter()
                .find(|c| c.0 == "scan_slices")
                .map(|c| c.2)
                .unwrap()
        })
    };
    let mut tid = 0u64;
    for b in 0..6u32 {
        let m: opwire::KvMap = (b * 500..(b + 1) * 500)
            .map(|i| (format!("k{i:06}").into_bytes(), vec![1; 100]))
            .collect();
        tid += 1;
        let op = p.a.op(1, &obj, vec![OsdOp::omap_set_vals(&m)]);
        send(&mut p, cls[0], tid, op);
        p.settle();
    }
    p.run_for(Duration::from_secs(1));
    p.a.osds[0].pg.share.one_per_iteration = true;
    let s0 = slices(&p);
    tid += 1;
    let list = tid;
    let op =
        p.a.op(1, &obj, vec![OsdOp::omap_get_vals(b"", 10_000, b"")]);
    send(&mut p, cls[1], list, op);
    let m: opwire::KvMap = [(b"k000000".to_vec(), vec![2; 100])].into();
    tid += 1;
    let op = p.a.op(1, &obj, vec![OsdOp::omap_set_vals(&m)]);
    send(&mut p, cls[2], tid, op);
    p.settle();
    p.run_for(Duration::from_secs(1));
    let s1 = slices(&p);
    let l = p.a.replies(0, cls[1]);
    assert_eq!(l.len(), 1, "the listing replied");
    let v: opwire::OmapValsOut = denc::from_slice(&l[0].1.ops[0].outdata).unwrap();
    assert_eq!(v.vals.len(), 1024);
    assert_eq!(
        v.vals[&b"k000000"[..]],
        vec![1; 100],
        "the listing ran before the write"
    );
    let w = p.a.replies(0, cls[2]);
    assert_eq!((w.len(), w[0].1.result), (1, 0), "the write applied");
    // the first pass ran before the write arrived (sliced); the rest of the listing in one pass
    assert!(s1 - s0 <= 1, "a held listing sliced: {}", s1 - s0);
    // the same listing alone: one slice per 256 entries
    tid += 1;
    let op =
        p.a.op(1, &obj, vec![OsdOp::omap_get_vals(b"", 10_000, b"")]);
    send(&mut p, cls[1], tid, op);
    p.settle();
    p.run_for(Duration::from_secs(1));
    let l = p.a.replies(0, cls[1]);
    assert_eq!(l.len(), 1, "the second listing replied");
    let v: opwire::OmapValsOut = denc::from_slice(&l[0].1.ops[0].outdata).unwrap();
    assert_eq!(v.vals[&b"k000000"[..]], vec![2; 100]);
    assert!(
        slices(&p) - s1 >= 3,
        "a listing that holds nothing keeps slicing"
    );
}

/// adr 0817: with no point or control work for the core (only listing requests arrive) an omap listing lists its page in
/// one pass instead of one CPU slice per 256 entries; the reply is the same. Once a point op arrives in the loop
/// iteration, a listing slices again (`ListShare::alone`, unit test `listings_alone_only_without_point_demand`).
#[test]
fn listing_alone_lists_whole() {
    let mut p = Pair::new(1, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let obj = (0..)
        .map(|i| format!("big{i}"))
        .find(|n| {
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
            map.pg_to_up_acting(pg).acting_primary == 0
        })
        .unwrap();
    let cl = p.a.client(0);
    let send = |p: &mut Pair, tid: u64, op: MOSDOp| {
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t = p.a.t;
        p.a.osds[0].set_now(t);
        p.a.osds[0].on_unknown_message(cl, tid, ty, ver, &segs);
    };
    let slices = |p: &Pair| {
        p.a.osds[0].pg.store.with_store(|s| {
            s.perf_counters()
                .iter()
                .find(|c| c.0 == "scan_slices")
                .map(|c| c.2)
                .unwrap()
        })
    };
    let mut tid = 0u64;
    for b in 0..6u32 {
        let m: opwire::KvMap = (b * 500..(b + 1) * 500)
            .map(|i| (format!("k{i:06}").into_bytes(), vec![1; 100]))
            .collect();
        tid += 1;
        let op = p.a.op(1, &obj, vec![OsdOp::omap_set_vals(&m)]);
        send(&mut p, tid, op);
        p.settle();
    }
    p.run_for(Duration::from_secs(1));
    assert!(!p.a.osds[0].pg.share.one_per_iteration);
    let s0 = slices(&p);
    let mut last = Vec::new();
    for page in 0..2 {
        tid += 1;
        let op =
            p.a.op(1, &obj, vec![OsdOp::omap_get_vals(&last, 1024, b"")]);
        send(&mut p, tid, op);
        p.settle();
        p.run_for(Duration::from_millis(200));
        let r = p.a.replies(0, cl);
        let l = r
            .iter()
            .find(|(t, _)| *t == tid)
            .expect("the listing replied");
        assert_eq!(l.1.result, 0);
        let v: opwire::OmapValsOut = denc::from_slice(&l.1.ops[0].outdata).unwrap();
        assert_eq!(v.vals.len(), 1024, "page {page}");
        let first = format!("k{:06}", page * 1024).into_bytes();
        assert_eq!(v.vals.keys().next().map(|k| k.to_vec()), Some(first));
        last = v.vals.keys().last().unwrap().to_vec();
    }
    assert_eq!(slices(&p) - s0, 0, "a listing alone sliced");
}

/// adr 0817: a PG listing (PGNLS) alone on the core keeps its CPU slice (its page bounds the objects it returns, not
/// those it examines): 700 objects listed in more than one pass, the reply complete.
#[test]
fn pg_listing_alone_keeps_its_slice() {
    let mut p = Pair::new(1, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let pg_of = |n: &str| {
        let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
        PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32))
    };
    let pg = (0..32)
        .map(|s| PgT::new(1, s))
        .find(|&pg| map.pg_to_up_acting(pg).acting_primary == 0)
        .unwrap();
    let names: Vec<String> = (0..)
        .map(|i| format!("o{i}"))
        .filter(|s| pg_of(s) == pg)
        .take(700)
        .collect();
    let cl = p.a.client(0);
    let mut tid = 0u64;
    let send = |p: &mut Pair, tid: u64, op: MOSDOp| {
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t = p.a.t;
        p.a.osds[0].set_now(t);
        p.a.osds[0].on_unknown_message(cl, tid, ty, ver, &segs);
    };
    for ch in names.chunks(100) {
        for n in ch {
            tid += 1;
            let op = p.a.op(1, n, vec![OsdOp::create(false)]);
            send(&mut p, tid, op);
        }
        p.settle();
        p.run_for(Duration::from_secs(1));
    }
    let slices = |p: &Pair| {
        p.a.osds[0].pg.store.with_store(|s| {
            s.perf_counters()
                .iter()
                .find(|c| c.0 == "scan_slices")
                .map(|c| c.2)
                .unwrap()
        })
    };
    assert!(!p.a.osds[0].pg.share.one_per_iteration);
    let s0 = slices(&p);
    tid += 1;
    let ls = tid;
    let mut op = p.a.op(
        1,
        "",
        vec![OsdOp::pgnls(1024, &denc::types::Hobject::MIN())],
    );
    op.pgid.pgid = pg;
    op.hash = pg.seed;
    op.oid.clear();
    op.flags = opwire::flag::READ | opwire::flag::IGNORE_OVERLAY | opwire::flag::ONDISK;
    send(&mut p, ls, op);
    p.settle();
    p.run_for(Duration::from_secs(1));
    let r = p.a.replies(0, cl);
    let l = r.iter().find(|(t, _)| *t == ls).expect("the PGNLS replied");
    assert_eq!(l.1.result, 1, "the PG listed to its end");
    let resp: opwire::PgNlsResponse = denc::from_slice(&l.1.ops[0].outdata).unwrap();
    assert_eq!(resp.entries.len(), names.len());
    assert!(slices(&p) - s0 >= 1, "a PG listing alone listed whole");
}

/// adr 0818 end to end: cold omap listing pages (caches dropped before each) through the executor, the store wake
/// check (`ov_listing_ready`) and the quick resume: every page is complete and in order, resumed passes take the object
/// from their memo.
#[test]
fn cold_listing_pages_resume_from_their_memo() {
    let mut p = Pair::new(1, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let obj = (0..)
        .map(|i| format!("cold{i}"))
        .find(|n| {
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
            map.pg_to_up_acting(pg).acting_primary == 0
        })
        .unwrap();
    let cl = p.a.client(0);
    let send = |p: &mut Pair, tid: u64, op: MOSDOp| {
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t = p.a.t;
        p.a.osds[0].set_now(t);
        p.a.osds[0].on_unknown_message(cl, tid, ty, ver, &segs);
    };
    let ctr = |p: &Pair, name: &str| {
        p.a.osds[0].pg.store.with_store(|s| {
            s.perf_counters()
                .iter()
                .find(|c| c.0 == name)
                .map(|c| c.2)
                .unwrap()
        })
    };
    let mut tid = 0u64;
    for b in 0..12u32 {
        let m: opwire::KvMap = (b * 500..(b + 1) * 500)
            .map(|i| (format!("k{i:06}").into_bytes(), vec![b as u8; 200]))
            .collect();
        tid += 1;
        let op = p.a.op(1, &obj, vec![OsdOp::omap_set_vals(&m)]);
        send(&mut p, tid, op);
        p.settle();
    }
    p.run_for(Duration::from_secs(1));
    // the batches are omap runs (adr 0476): an in-memory overlay a listing reads without the tree. Merge them into the
    // tree so the pages below list cold omap leaves (with the runs live, only the tree walk of the object's empty key
    // range could miss, and a native key that sorts the range into a leaf the lookup already loaded never does)
    p.a.osds[0].pg.store.with_store(|s| {
        for sh in s.shards.iter_mut() {
            sh.sh.drain_runs();
        }
    });
    p.run_for(Duration::from_secs(1));
    assert_eq!(
        ctr(&p, "run_live_ents"),
        0,
        "the omap batches were merged into the tree"
    );
    // written pages are clean (droppable) only after a checkpoint
    p.a.osds[0]
        .pg
        .store
        .with_store(|s| s.checkpoint(&store::Mounting::for_tests()).unwrap());
    let (q0, r0, h0) = (
        ctr(&p, "scan_quick_resumes"),
        ctr(&p, "scan_resumes"),
        ctr(&p, "scan_wake_holds"),
    );
    let mut last = Vec::new();
    for page in 0..5 {
        let _ = p.a.osds[0].pg.store.with_store(|s| s.drop_caches());
        tid += 1;
        let op =
            p.a.op(1, &obj, vec![OsdOp::omap_get_vals(&last, 1024, b"")]);
        send(&mut p, tid, op);
        p.settle();
        p.run_for(Duration::from_millis(200));
        let r = p.a.replies(0, cl);
        let l = r
            .iter()
            .find(|(t, _)| *t == tid)
            .expect("the listing replied");
        assert_eq!(l.1.result, 0);
        let v: opwire::OmapValsOut = denc::from_slice(&l.1.ops[0].outdata).unwrap();
        assert_eq!(v.vals.len(), 1024, "page {page}");
        let first = format!("k{:06}", page * 1024).into_bytes();
        assert_eq!(v.vals.keys().next().map(|k| k.to_vec()), Some(first));
        let lastk = format!("k{:06}", page * 1024 + 1023).into_bytes();
        assert_eq!(
            v.vals.keys().last().map(|k| k.to_vec()),
            Some(lastk.clone())
        );
        assert!(v.vals.iter().all(|(k, val)| {
            let i: u32 = std::str::from_utf8(&k[1..]).unwrap().parse().unwrap();
            val[..] == [(i / 500) as u8; 200][..]
        }));
        last = lastk;
    }
    let (q, res, h) = (
        ctr(&p, "scan_quick_resumes") - q0,
        ctr(&p, "scan_resumes") - r0,
        ctr(&p, "scan_wake_holds") - h0,
    );
    eprintln!("cold pages: {res} resumes, {q} quick, {h} wake holds");
    assert!(res > 0, "cold pages never resumed");
    assert_eq!(q, res, "a resumed pass loaded the onode again");
}

#[test]
fn large_reads_reply_the_stored_bytes() {
    let mut p = Pair::new(2, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let name = (0..)
        .map(|i| format!("big{i}"))
        .find(|n| {
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
            map.pg_to_up_acting(pg).acting_primary == 0
        })
        .unwrap();
    let cl = p.a.client(0);
    let mut tid = 0;
    let mut call = |p: &mut Pair, ops: Vec<OsdOp>| {
        tid += 1;
        let op = p.a.op(1, &name, ops);
        let mut r = p.a.call(0, cl, tid, op);
        p.settle();
        r.extend(p.a.replies(0, cl));
        assert_eq!(r.len(), 1, "tid {tid}");
        assert_eq!(r[0].1.result, 0);
        r.remove(0).1.ops
    };
    let data: Vec<u8> = (0..(1u32 << 20) + 8192)
        .map(|i| (i * 29 + 3) as u8)
        .collect();
    for (i, c) in data.chunks(64 << 10).enumerate() {
        call(&mut p, vec![OsdOp::write((i as u64) << 16, c.to_vec())]);
    }
    let n = data.len() as u64;
    for (off, len) in [(0u64, n), (4096, 1 << 20), (1000, 700_000), (n - 100, 4096)] {
        let ops = call(&mut p, vec![OsdOp::read(off, len)]);
        let end = (off + len).min(n) as usize;
        assert_eq!(
            &ops[0].outdata[..],
            &data[off as usize..end],
            "read {off} {len}"
        );
        let ops = call(&mut p, vec![OsdOp::sparse_read(off, len)]);
        let o = denc::from_slice::<opwire::payload::SparseReadOut>(&ops[0].outdata).unwrap();
        assert_eq!(
            o.extents.into_iter().collect::<Vec<_>>(),
            vec![(off, (end - off as usize) as u64)]
        );
        assert!(o.data[..] == data[off as usize..end], "sparse {off} {len}");
    }
    let ops = call(&mut p, vec![OsdOp::read(0, n), OsdOp::stat()]);
    assert_eq!(&ops[0].outdata[..], &data[..]);
    assert!(!ops[1].outdata.is_empty(), "stat output");
}

/// copy-from whose source lives on the OTHER OSD: the read goes over a client link (`osd.N` session on the public side
/// of the source primary) and the answer comes back over it.
#[test]
fn copy_from_pulls_the_source_from_another_osd() {
    let mut p = Pair::new(2, 2);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let primary_of = |name: &str| {
        let raw = map
            .object_to_raw_pg(1, name.as_bytes(), b"", b"", -1)
            .unwrap();
        let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
        map.pg_to_up_acting(pg).acting_primary
    };
    let locator = denc::types::ObjectLocator {
        pool: 1,
        key: vec![],
        nspace: vec![],
        hash: -1,
    };
    let (mut done_01, mut done_10) = (0, 0);
    for i in 0..40usize {
        let (src, dst) = (format!("csrc{i}"), format!("cdst{i}"));
        let (ps, pd) = (primary_of(&src), primary_of(&dst));
        if ps == pd && i % 4 != 0 {
            continue;
        }
        let body = vec![(i % 199) as u8 + 1; 5000 + i];
        // write the source through its primary
        let sn = p.node(ps);
        let core = i % sn.n;
        let cl = sn.client(core);
        let op = sn.op(
            1,
            &src,
            vec![
                OsdOp::writefull(body.clone()),
                OsdOp::setxattr(b"k", b"v"),
                OsdOp::omap_set_vals(&BTreeMap::from([(b"ok".to_vec(), b"ov".to_vec())])),
            ],
        );
        sn.call(core, cl, 1, op);
        p.settle();
        let r = p.node(ps).replies(core, cl);
        assert_eq!(r.len(), 1, "write {src} i={i} ps={ps} pd={pd} unanswered");
        assert_eq!(r[0].1.result, 0, "write {src}");
        // copy through the destination's primary
        let dn = p.node(pd);
        let core = (i + 1) % dn.n;
        let cl = dn.client(core);
        let cpop = OsdOp::copy_from_req(
            opwire::op::COPY_FROM2,
            src.as_bytes(),
            &locator,
            opwire::NOSNAP,
            0,
            0,
            None,
        );
        let op = dn.op(1, &dst, vec![cpop]);
        dn.call(core, cl, 2, op);
        p.settle();
        let r = p.node(pd).replies(core, cl);
        assert_eq!(
            r.len(),
            1,
            "copy {i} {src}->{dst} (osd.{ps}->osd.{pd}) unanswered"
        );
        assert_eq!(r[0].1.result, 0, "copy {i}");
        // read it back through the destination primary
        let dn = p.node(pd);
        let op = dn.op(
            1,
            &dst,
            vec![
                OsdOp::read(0, 100_000),
                OsdOp::getxattr(b"k"),
                OsdOp::omap_get_vals(b"", 10, b""),
            ],
        );
        let r = dn.call(core, cl, 3, op);
        assert_eq!(r[0].1.result, 0, "read {dst}");
        assert_eq!(r[0].1.ops[0].outdata, body, "data {dst}");
        assert_eq!(r[0].1.ops[1].outdata, &b"v"[..], "xattr {dst}");
        if ps != pd {
            if pd == 0 {
                done_10 += 1;
            } else {
                done_01 += 1;
            }
        }
    }
    assert!(done_01 > 0 && done_10 > 0, "{done_01} {done_10}");
    // client links exist and nothing is left in flight
    assert!(
        p.a.osds
            .iter()
            .chain(&p.b.osds)
            .all(|o| o.pg.calls.is_empty()),
        "reads left"
    );
}

/// A source bigger than one chunk goes through a temp object (adr 0057 am. 1): chunks pulled from the other OSD,
/// staged on the acting set, renamed by the final write; content and omap identical, nothing left behind.
#[test]
fn copy_from_a_big_object_across_osds_is_staged() {
    // virtual time must not run long in one step: idle fake links time out
    fn reply(p: &mut Pair, who: i32, link: u64, imm: Vec<(u64, MOSDOpReply)>) -> MOSDOpReply {
        let mut got = imm;
        for _ in 0..60 {
            if !got.is_empty() {
                break;
            }
            p.run_for(std::time::Duration::from_secs(1));
            got = p.node(who).replies(0, link);
        }
        assert_eq!(got.len(), 1, "unanswered");
        got.pop().unwrap().1
    }
    let mut p = Pair::new(2, 2);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let primary_of = |name: &str| {
        let raw = map
            .object_to_raw_pg(1, name.as_bytes(), b"", b"", -1)
            .unwrap();
        map.pg_to_up_acting(PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32)))
            .acting_primary
    };
    let src = (0..)
        .map(|i| format!("bsrc{i}"))
        .find(|n| primary_of(n) == 1)
        .unwrap();
    let dst = (0..)
        .map(|i| format!("bdst{i}"))
        .find(|n| primary_of(n) == 0)
        .unwrap();
    // 9 MiB: two chunks; omap and header ride along
    let body: Vec<u8> = (0..9u32 << 20).map(|i| (i % 251) as u8).collect();
    let mut keys = BTreeMap::new();
    for i in 0..100u32 {
        keys.insert(format!("k{i:05}").into_bytes(), vec![(i % 200) as u8; 8192]);
    }
    let cl = p.b.client(0);
    let op = p.b.op(
        1,
        &src,
        vec![
            OsdOp::writefull(body.clone()),
            OsdOp::setxattr(b"k", b"v"),
            OsdOp::omap_set_vals(&keys),
            OsdOp::omap_set_header(b"HDR".to_vec()),
        ],
    );
    let imm = p.b.call(0, cl, 1, op);
    assert_eq!(reply(&mut p, 1, cl, imm).result, 0, "source write");
    let cl = p.a.client(0);
    let cpop = OsdOp::copy_from_req(
        opwire::op::COPY_FROM2,
        src.as_bytes(),
        &denc::types::ObjectLocator {
            pool: 1,
            key: vec![],
            nspace: vec![],
            hash: -1,
        },
        opwire::NOSNAP,
        0,
        0,
        None,
    );
    let op = p.a.op(1, &dst, vec![cpop]);
    let imm = p.a.call(0, cl, 2, op);
    assert_eq!(reply(&mut p, 0, cl, imm).result, 0, "copy");
    let op = p.a.op(
        1,
        &dst,
        vec![
            OsdOp::read(0, 12 << 20),
            OsdOp::getxattr(b"k"),
            OsdOp::omap_get_vals(b"", 1000, b""),
            OsdOp::omap_get_header(),
            OsdOp::stat(),
        ],
    );
    let imm = p.a.call(0, cl, 3, op);
    let r = reply(&mut p, 0, cl, imm);
    assert_eq!(r.result, 0, "read");
    assert!(r.ops[0].outdata[..] == body[..], "data");
    assert_eq!(r.ops[1].outdata, &b"v"[..]);
    assert!(r.ops[2].outdata.len() > 100 * 8192, "omap keys");
    assert_eq!(r.ops[3].outdata, &b"HDR"[..]);
    assert!(
        p.a.osds
            .iter()
            .chain(&p.b.osds)
            .all(|o| o.pg.calls.is_empty()),
        "reads left"
    );
}

/// The client link to the source OSD dies before the answer: the read is sent again on a new link and the copy completes.
#[test]
fn copy_from_survives_a_lost_client_link() {
    let mut p = Pair::new(2, 2);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let primary_of = |name: &str| {
        let raw = map
            .object_to_raw_pg(1, name.as_bytes(), b"", b"", -1)
            .unwrap();
        map.pg_to_up_acting(PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32)))
            .acting_primary
    };
    let src = (0..)
        .map(|i| format!("lsrc{i}"))
        .find(|n| primary_of(n) == 1)
        .unwrap();
    let dst = (0..)
        .map(|i| format!("ldst{i}"))
        .find(|n| primary_of(n) == 0)
        .unwrap();
    let sn = &mut p.b;
    let cl = sn.client(0);
    let op = sn.op(1, &src, vec![OsdOp::writefull(b"payload".to_vec())]);
    sn.call(0, cl, 1, op);
    p.settle();
    assert_eq!(p.b.replies(0, cl)[0].1.result, 0);
    let dn = &mut p.a;
    let cl = dn.client(0);
    let cpop = OsdOp::copy_from_req(
        opwire::op::COPY_FROM2,
        src.as_bytes(),
        &denc::types::ObjectLocator {
            pool: 1,
            key: vec![],
            nspace: vec![],
            hash: -1,
        },
        opwire::NOSNAP,
        0,
        0,
        None,
    );
    let op = dn.op(1, &dst, vec![cpop]);
    dn.call(0, cl, 2, op);
    // the link was dialed but is not up yet: it dies
    let mut killed = 0;
    for o in &mut p.a.osds {
        for (_, link) in o.pg.calls.unready() {
            o.close_link(link);
            killed += 1;
        }
    }
    assert_eq!(killed, 1, "one client link to osd.1");
    p.settle();
    assert!(p.a.replies(0, cl).is_empty(), "not answered yet");
    // the retry timer dials a new link; it completes
    p.run_for(Duration::from_millis(600));
    let r = p.a.replies(0, cl);
    assert_eq!(r.len(), 1, "copy unanswered after the retry");
    assert_eq!(r[0].1.result, 0);
    let dn = &mut p.a;
    let op = dn.op(1, &dst, vec![OsdOp::read(0, 100)]);
    let r = dn.call(0, cl, 3, op);
    assert_eq!(r[0].1.ops[0].outdata, &b"payload"[..]);
}

#[test]
fn engine_of_a_replica_pg_is_torn_down_without_a_pg_touch() {
    // An engine created for a PG that is not primary (pg_run creates on first use, e.g. the WriteDone(-EAGAIN) of
    // an aborted interval after the PG became a replica) must go at the next engine sync even though the PG
    // machinery did not touch that PG again (touched-list sync, adr 0043).
    let mut p = Pair::new(2, 2);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let seed = (0..32u32)
        .find(|&s| map.pg_to_up_acting(PgT::new(1, s)).acting_primary != 0)
        .expect("a pg where osd.0 is a replica");
    let spg = SpgT {
        pgid: PgT::new(1, seed),
        shard: denc::types::ShardId::NO_SHARD,
    };
    let oc = peering::pg_core(1, seed, p.a.n as u32, S);
    let o = &mut p.a.osds[oc];
    assert!(o.pg.set.pg(spg).is_some_and(|pg| !pg.is_primary()));
    o.pg_post(); // drain the touched list
    o.pg_run(spg, |_, _| {}); // creates the engine; its trailing pg_exec -> pg_post syncs
    o.pg_post();
    assert!(
        !o.pg.eng.contains_key(&spg),
        "engine of replica pg {spg} survived the sync"
    );
}

/// adr 0065 with the real store: on the primary, a data block of one object rots (checksum error on read) and the
/// object_info of another stops decoding. Client reads of both wait (no EIO), the PG pulls the objects from the replica,
/// the reads are served with the right bytes, the primary's store copies are good again, counters say so.
#[test]
fn damaged_primary_objects_are_repaired_from_the_replica_and_served() {
    let mut p = Pair::new(2, 1);
    p.up();
    // the rot below happens behind the PG: found when the reads load the object (cold). A cached object_info (adr 0160
    // D5, like classic's object contexts) serves the last good state until scrub finds the damage.
    for o in &mut p.a.osds {
        o.conf
            .set(
                crate::config::Level::Override,
                "flashstore_obj_cache",
                "false",
            )
            .unwrap();
        o.refresh_obs_conf();
    }
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let at = |n: &str| {
        let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
        let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
        let mut h =
            denc::types::Hobject::new(n.as_bytes(), denc::types::SnapId::NOSNAP, raw.seed, 1, b"");
        h.set_key(b"");
        (pg, h)
    };
    let mut names = (0..)
        .map(|i| format!("rot{i}"))
        .filter(|n| map.pg_to_up_acting(at(n).0).acting_primary == 0);
    let (data_obj, oi_obj) = (names.next().unwrap(), names.next().unwrap());
    let (b1, b2) = (vec![0xA7u8; 8192], vec![0x5Cu8; 4096]);
    let cl = p.a.client(0);
    for (tid, (n, b)) in [(&data_obj, &b1), (&oi_obj, &b2)].into_iter().enumerate() {
        let op = p.a.op(1, n, vec![OsdOp::writefull(b.clone())]);
        p.a.call(0, cl, 1 + tid as u64, op);
        p.settle();
        let r = p.a.replies(0, cl);
        assert_eq!(r.len(), 1, "write {n}");
        assert_eq!(r[0].1.result, 0);
    }
    p.run_for(Duration::from_secs(2));
    let spg_of = |n: &str| SpgT {
        pgid: at(n).0,
        shard: denc::types::ShardId::NO_SHARD,
    };
    let na = p.a.n as u32;
    let core_of = |n: &str| peering::pg_core(1, at(n).0.seed, na, S);
    // 1. rot every media block holding the data of `data_obj` on osd.0 (the replica keeps its own device)
    let img = p.a.disk.image();
    let mut rotted = 0;
    for lba in 0..img.lba_count {
        if img.read_lba(lba).iter().all(|b| *b == 0xA7) {
            p.a.disk.corrupt(lba, 17, 0x01);
            rotted += 1;
        }
    }
    assert!(rotted >= 2, "data blocks located: {rotted}");
    // 2. object_info of `oi_obj` on osd.0 no longer decodes
    {
        let (spg, h) = (spg_of(&oi_obj), at(&oi_obj).1);
        let mut t = replwire::Transaction::new();
        let c = t.coll(&denc::types::CollT::Pg(spg));
        let o = t.obj(&denc::types::Ghobject::head(
            h,
            denc::types::ShardId::NO_SHARD,
        ));
        t.push(
            c,
            replwire::TxnOp::SetAttrs {
                oid: o,
                attrs: vec![(b"_".as_slice(), [0xffu8; 3].as_slice())],
            },
        );
        let data = t.encode_v9().unwrap();
        let oc = core_of(&oi_obj);
        // the store write goes through the PG's own queued path: its token, its persist route (adr 0756 step 13)
        let o = &mut p.a.osds[oc];
        let now = o.pg_mono();
        let ops = vec![peering::StoreOp::ApplyTxn {
            middle: Default::default(),
            data: data.into(),
        }];
        let acts =
            o.pg.set
                .with_pg(now, spg, &o.pg.store, |pg| pg.queue_store_ops(ops))
                .map(|(_, a)| a)
                .unwrap_or_default();
        o.pg_exec(acts);
        p.settle();
    }
    for n in [&data_obj, &oi_obj] {
        let (spg, h) = (spg_of(n), at(n).1);
        assert!(
            peering::PgStoreOps::recovery_info_checked(&p.a.osds[core_of(n)].pg.store, spg, &h)
                .is_err()
                || opexec::ObjView::ov_read(&p.a.osds[core_of(n)].pg.store, spg, &h, 0, 8192)
                    .is_err(),
            "{n} is damaged on the primary"
        );
    }
    // the reads wait for the repair and are served with the replica's bytes
    for (tid, (n, b)) in [(&data_obj, &b1), (&oi_obj, &b2)].into_iter().enumerate() {
        let tid = 10 + tid as u64;
        let op = p.a.op(1, n, vec![OsdOp::read(0, 8192)]);
        let mut r = p.a.call(0, cl, tid, op);
        for _ in 0..100 {
            if !r.is_empty() {
                break;
            }
            p.run_for(Duration::from_millis(200));
            r = p.a.replies(0, cl);
        }
        assert_eq!(r.len(), 1, "read of {n} answered");
        assert_eq!(r[0].1.result, 0, "read of {n}: no EIO");
        assert_eq!(
            &r[0].1.ops[0].outdata[..],
            &b[..],
            "{n} served from the repair"
        );
        let (spg, h) = (spg_of(n), at(n).1);
        let st = &p.a.osds[core_of(n)].pg.store;
        assert_eq!(
            opexec::ObjView::ov_read(st, spg, &h, 0, 8192).unwrap(),
            *b,
            "{n} repaired in the primary's store"
        );
        assert!(peering::PgStoreOps::recovery_info_checked(st, spg, &h).is_ok());
    }
    p.run_for(Duration::from_secs(2));
    let repaired: u64 =
        p.a.osds
            .iter()
            .flat_map(|o| o.pg.set.pgs().map(|(_, pg)| pg.shards_repaired()))
            .sum();
    assert_eq!(repaired, 2);
    let waited: u64 = p.a.osds.iter().map(|o| o.perf.op.read_repair).sum();
    assert_eq!(waited, 2);
    // the control core of this harness never finishes its mon-driven init (no mon): sample its PGs by hand, the
    // workers did on their ticks and reported to core 0
    p.a.osds[0].pg_tick();
    assert_eq!(
        p.a.osds[0].shards_repaired_shown(),
        2,
        "num_shards_repaired"
    );
}

/// Write `n` objects of pool 1 / read them back, each from the client on core `i % cores`.
fn write_read_all(mc: &mut Mc, pool: i64, prefix: &str, n: usize, tid0: u64) {
    let clients: Vec<u64> = (0..mc.n).map(|c| mc.client(c)).collect();
    for i in 0..n {
        let c = i % mc.n;
        let data = vec![(i % 251) as u8; 4096 + i];
        let op = mc.op(pool, &format!("{prefix}{i}"), vec![OsdOp::writefull(data)]);
        let r = mc.call(c, clients[c], tid0 + i as u64, op);
        assert_eq!(r.len(), 1, "write {i}: {r:?}");
        assert_eq!(r[0].1.result, 0, "write {i}");
        // read from a different core's client
        let c2 = (i + 1) % mc.n;
        let op = mc.op(
            pool,
            &format!("{prefix}{i}"),
            vec![OsdOp::read(0, 4096 + i as u64)],
        );
        let r = mc.call(c2, clients[c2], 1000 + tid0 + i as u64, op);
        assert_eq!(r.len(), 1, "read {i}: {r:?}");
        assert_eq!(r[0].1.result, 0, "read {i}");
        assert_eq!(
            r[0].1.ops[0].outdata,
            vec![(i % 251) as u8; 4096 + i],
            "object {i}"
        );
    }
}

/// Next epoch: same map, pool `pool` gets `n` PGs.
fn with_pg_num(mc: &Mc, epoch: u32, pool: i64, n: u32) -> OsdMap {
    let mut m = mc.map(epoch, 10);
    for (id, p) in m.pools.iter_mut() {
        // earlier changes of the test persist: take the pg_num the OSD holds now
        if let Some(cur) = mc.osds[0].osdmap().and_then(|c| c.pool(*id)) {
            p.pg_num = cur.pg_num;
            p.pgp_num = cur.pgp_num;
            p.pg_num_pending = cur.pg_num_pending;
            p.pg_num_target = cur.pg_num_target;
        }
    }
    let p = m.pools.get_mut(&pool).unwrap();
    p.pg_num = n;
    p.pgp_num = n;
    p.pg_num_pending = n;
    p.pg_num_target = n;
    p.last_change = epoch;
    m
}

/// Passive EC PGs retain INCOMPLETE reports only while their pool and PG still exist.
#[test]
fn orphan_pg_stats_retire_after_pool_deletion_and_pg_shrink() {
    let mut mc = Mc::new(1);
    mc.ec4 = true;
    mc.up();
    mc.run_for(Duration::from_secs(7));
    let o = &mut mc.osds[0];
    o.conf
        .set(crate::config::Level::Override, "ec_enable_pools", "off")
        .unwrap();
    o.conf
        .set(
            crate::config::Level::Override,
            "ec_decline_unsupported",
            "false",
        )
        .unwrap();
    o.pg_apply_ec_cfg();
    // Feed the last primary publication and removal actions at the service boundary: no EC peers are needed
    // to exercise retirement of the report after its PG instance has gone.
    for seed in 0..2 {
        let spg = SpgT {
            pgid: PgT::new(4, seed),
            shard: denc::types::ShardId(0),
        };
        o.pg_exec(vec![
            peering::Action::PgStats {
                spg,
                stat: Box::new(pgwire::PgStat {
                    state: pgwire::state::ACTIVE | pgwire::state::CLEAN,
                    reported_epoch: 10,
                    reported_seq: 1,
                    ..Default::default()
                }),
            },
            peering::Action::PgRemoved { spg },
        ]);
    }
    assert!(
        o.pg.orphan_stats.iter().any(|p| p.pool == 4),
        "disabling EC must leave an inactive report"
    );
    let retained: BTreeSet<_> = o.pg.orphan_stats.clone();
    assert!(retained.iter().any(|p| p.seed > 0));

    let mut pending_merge = with_pg_num(&mc, 11, 4, mc.pool4);
    pending_merge.pools.get_mut(&4).unwrap().pg_num_pending = 1;
    mc.deliver(pending_merge);
    assert_eq!(
        mc.osds[0].pg.orphan_stats, retained,
        "pending merge keeps the PGs"
    );

    mc.deliver(with_pg_num(&mc, 12, 4, 1));
    let o = &mc.osds[0];
    assert_eq!(
        o.pg.orphan_stats,
        retained.into_iter().filter(|p| p.seed == 0).collect(),
        "shrink retires only PGs that no longer exist"
    );
    assert!(o.pg.stats.keys().all(|p| p.pool != 4 || p.seed == 0));
    assert!(o.pg_stat_list().iter().any(|(p, _)| p.pool == 4));

    let mut map = with_pg_num(&mc, 13, 4, 1);
    map.pools.remove(&4);
    map.pool_name.remove(&4);
    mc.deliver(map);
    let o = &mc.osds[0];
    assert!(o.pg.orphan_stats.is_empty());
    assert!(o.pg.stats.keys().all(|p| p.pool != 4));
    assert!(o.pg_stat_list().iter().all(|(p, _)| p.pool != 4));
    assert!(o.pg_stat_list().iter().any(|(p, _)| p.pool == 1));
}

#[test]
fn split_keeps_children_on_their_parents_core() {
    let mut mc = Mc::new(4);
    mc.up();
    write_read_all(&mut mc, 1, "obj", 64, 1);
    let m = with_pg_num(&mc, 11, 1, 64);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    assert_eq!(
        mc.osds[0].state,
        State::Active,
        "log: {:?}",
        mc.osds[0].logs
    );
    let pgs = mc.pgs();
    let in_pool1: usize = pgs
        .iter()
        .map(|v| v.iter().filter(|(p, _)| *p == 1).count())
        .sum();
    assert_eq!(in_pool1, 64, "{pgs:?}");
    for (c, v) in pgs.iter().enumerate() {
        for (pool, seed) in v {
            assert_eq!(mc.owner(*pool, *seed), c, "pg {pool}.{seed} on core {c}");
        }
    }
    for o in &mc.osds {
        for (spg, s) in o.pg.set.pg_states() {
            assert!(s.contains("active"), "{spg} {s}");
        }
    }
    // objects written before the split are in the children now; reads and new writes work from any core
    let clients: Vec<u64> = (0..mc.n).map(|c| mc.client(c)).collect();
    for i in 0..64usize {
        let c = (i + 1) % mc.n;
        let op = mc.op(1, &format!("obj{i}"), vec![OsdOp::read(0, 4096 + i as u64)]);
        let r = mc.call(c, clients[c], i as u64, op);
        assert_eq!(r.len(), 1, "read {i}: log {:?}", mc.osds[1].logs);
        assert_eq!(
            r[0].1.ops[0].outdata,
            vec![(i % 251) as u8; 4096 + i],
            "object {i}"
        );
    }
    write_read_all(&mut mc, 1, "after", 64, 5000);
}

/// Next epoch with pool 4 at `pg_num` / `pending` (a merge is announced by lowering `pending` first).
fn pool4(mc: &Mc, epoch: u32, up_from: u32, pg_num: u32, pending: u32) -> OsdMap {
    let mut m = mc.map(epoch, up_from);
    let p = m.pools.get_mut(&4).unwrap();
    p.pg_num = pg_num;
    p.pgp_num = pg_num;
    p.pg_num_pending = pending;
    p.pg_num_target = pending;
    p.last_change = epoch;
    m
}

/// Where each PG of pool 4 lives: seed -> core.
fn pool4_cores(mc: &Mc) -> BTreeMap<u32, usize> {
    let mut v = BTreeMap::new();
    for (c, o) in mc.osds.iter().enumerate() {
        for (spg, _) in o.pg.set.pgs() {
            if spg.pgid.pool == 4 {
                assert!(v.insert(spg.pgid.seed, c).is_none(), "{spg} on two cores");
            }
        }
    }
    v
}

fn read_back(mc: &mut Mc, pool: i64, prefix: &str, n: usize) {
    let clients: Vec<u64> = (0..mc.n).map(|c| mc.client(c)).collect();
    for i in 0..n {
        let c = (i + 1) % mc.n;
        let op = mc.op(
            pool,
            &format!("{prefix}{i}"),
            vec![OsdOp::read(0, 4096 + i as u64)],
        );
        let r = mc.call(c, clients[c], 9000 + i as u64, op);
        assert_eq!(r.len(), 1, "read {prefix}{i}");
        assert_eq!(
            r[0].1.ops[0].outdata,
            vec![(i % 251) as u8; 4096 + i],
            "object {prefix}{i}"
        );
    }
}

#[test]
fn split_children_inherit_the_parents_shard_and_core() {
    let mut mc = Mc::new(3);
    mc.pool4 = 6; // children 6 and 7 hash to other shards than their parents (2, 3)
    mc.up();
    write_read_all(&mut mc, 4, "s", 48, 1);
    let before = pool4_cores(&mc);
    assert_eq!(before.len(), 6);
    mc.deliver(pool4(&mc, 11, 10, 12, 12));
    mc.run_for(Duration::from_secs(3));
    let after = pool4_cores(&mc);
    assert_eq!(after.len(), 12, "{after:?}");
    for s in 6..12u32 {
        let parent = pgwire::pgmath::ancestor(s, 6);
        assert_eq!(after[&s], after[&parent], "child {s} of {parent}");
    }
    // the table knows it everywhere, the data followed (zero-copy split on one shard)
    let off_hash = mc.osds[2].pg.set.placements().count();
    assert!(off_hash > 0);
    read_back(&mut mc, 4, "s", 48);
    // a restart finds every PG on the core of its shard again
    mc.restart();
    assert_eq!(pool4_cores(&mc), after);
    let m = pool4(&mc, 13, 13, 12, 12);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    read_back(&mut mc, 4, "s", 48);
}

/// Merge pool 4 from 32 to 5 PGs: most sources start on another core than their target.
fn merge_setup(mc: &mut Mc) {
    mc.up();
    write_read_all(mc, 4, "m", 64, 1);
}

fn assert_merged(mc: &mut Mc, pgs: usize) {
    let after = pool4_cores(mc);
    assert_eq!(after.len(), pgs, "{after:?}");
    for (s, c) in &after {
        assert_eq!(
            mc.osds[*c].pg.set.core_of(PgT::new(4, *s)),
            *c,
            "pg 4.{s} on core {c}"
        );
    }
    // every object sits in the store of its target PG on the target's core (the harness has no mon to hand out the
    // merge metadata that lets a merged PG go active again, so the objects are checked in the stores)
    let map = mc.osds[0].osdmap().unwrap().clone();
    for i in 0..64usize {
        let name = format!("m{i}");
        let raw = map
            .object_to_raw_pg(4, name.as_bytes(), b"", b"", -1)
            .unwrap();
        let seed = pgwire::pgmath::object_pg(raw.seed, pgs as u32);
        let core = after[&seed];
        let spg = SpgT {
            pgid: PgT::new(4, seed),
            shard: denc::types::ShardId::NO_SHARD,
        };
        let mut h = denc::types::Hobject::new(
            name.as_bytes(),
            denc::types::SnapId::NOSNAP,
            raw.seed,
            4,
            b"",
        );
        h.set_key(b"");
        let got = opexec::ObjView::ov_read(&mc.osds[core].pg.store, spg, &h, 0, 4096 + i as u64)
            .unwrap_or_else(|e| panic!("object {name} missing in pg {spg} on core {core}: {e}"));
        assert_eq!(got, vec![(i % 251) as u8; 4096 + i], "object {name}");
    }
}

#[test]
fn merge_across_cores_moves_the_sources_first() {
    let mut mc = Mc::new(3);
    merge_setup(&mut mc);
    // announce: pg_num_pending 5 (the mon waits for the PGs to report ready); sources move to their targets' cores
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(3));
    let moved: u64 = mc.osds.iter().map(|o| o.cl.mig.moved).sum();
    assert!(moved > 0, "no PG moved");
    let cores = pool4_cores(&mc);
    for s in 5..32u32 {
        let t = pgwire::pgmath::merge_target(s, 5);
        assert_eq!(cores[&s], cores[&t], "source {s} next to target {t}");
    }
    // pg_num drops: the merge runs inside one PG set
    mc.deliver(pool4(&mc, 12, 10, 5, 5));
    mc.run_for(Duration::from_secs(3));
    assert_eq!(mc.osds[0].state, State::Active, "{:?}", mc.osds[0].logs);
    assert_merged(&mut mc, 5);
}

#[test]
fn wal_tail_loss_acknowledge_refuses_an_incident_with_a_final_export_in_flight() {
    use crate::tell::ReplyTo;
    use peering::store::MigOp;
    use serde_json::json;
    use store::obj::{OTxn, TOp};
    use store::wal_tail_loss::{Change, Entry};

    let mut mc = Mc::new(3);
    merge_setup(&mut mc);
    let cores = pool4_cores(&mc);
    let seed = (5..32)
        .find(|&seed| cores[&seed] != 0 && cores[&pgwire::pgmath::merge_target(seed, 5)] == 0)
        .expect("a move from a worker to the control core");
    let (src, moving) = pool4_instance(&mc, seed);
    let (_, stationary) = pool4_instance(&mc, pgwire::pgmath::merge_target(seed, 5));
    let incident = "00000001-1-0-3";
    for (core, pg) in [(src, moving), (0, stationary)] {
        mc.osds[core].pg.store.with_store(|st| {
            let shard = st.shard_of(&storeadapt::pg_coll(pg)) as u32;
            let mut t = OTxn::internal();
            t.sys = true;
            t.push(TOp::WalTailLoss {
                shard,
                changes: vec![Change::Put(Entry {
                    local_shard: shard,
                    incident: incident.into(),
                    pending_pg: pg,
                })],
            });
            st.commit(&store::Mounting::for_tests(), &t).unwrap();
        });
    }
    mc.settle();
    mc.restart();
    mc.up();
    let pending = |mc: &Mc, core: usize| {
        mc.osds[core]
            .pg
            .store
            .wal_tail_loss_entries()
            .into_iter()
            .filter(|e| e.incident == incident)
            .map(|e| e.pending_pg)
            .collect::<Vec<_>>()
    };
    assert_eq!(pending(&mc, src), [moving]);
    assert_eq!(pending(&mc, 0), [stationary]);

    mc.delay = Some(|_, m| {
        matches!(m, XMsg::MigData { last: true, ops, .. }
            if ops.iter().any(|op| matches!(op, MigOp::WalTailLoss { .. })))
    });
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(1));
    assert!(mc.delayed.iter().any(|(from, to, m)| {
        (*from, *to) == (src, 0) && matches!(m, XMsg::MigData { spg, .. } if *spg == moving)
    }));
    assert_eq!(pending(&mc, src), [moving]);
    assert_eq!(pending(&mc, 0), [stationary]);

    let acknowledge = |mc: &mut Mc, token| {
        let (tx, rx) = std::sync::mpsc::channel();
        let o = &mut mc.osds[0];
        o.set_now(mc.t);
        o.cmds.pending.insert(token, tx);
        o.exec_command(
            &json!({"prefix": "wal tail loss acknowledge", "incident": incident}).to_string(),
            ReplyTo::Asok(token),
        );
        mc.run_for(Duration::from_secs(2));
        rx.try_recv().expect("acknowledgement command answered")
    };
    let (code, message, _) = acknowledge(&mut mc, 1);
    assert_eq!(code, crate::tellx::EAGAIN);
    assert_eq!(
        message,
        format!("PG {} is migrating between cores, retry", moving.pgid)
    );
    assert_eq!(pending(&mc, src), [moving]);
    assert_eq!(pending(&mc, 0), [stationary]);

    mc.release_delayed();
    mc.run_for(Duration::from_secs(1));
    assert!(pending(&mc, src).is_empty());
    assert!(pending(&mc, 0).contains(&moving));
    assert!(pending(&mc, 0).contains(&stationary));
    assert_eq!(acknowledge(&mut mc, 2).0, 0);
    assert!(
        mc.osds
            .iter()
            .all(|o| o.pg.store.wal_tail_loss_count() == 0)
    );
}

/// OSD-5: an operator command that names a PG which is between cores (detached at the source, not adopted by the
/// destination yet) is not lost: the destination applies it to the PG when it arrives. Without the fix no core held the
/// PG at the time, so the scrub request vanished while `ceph pg scrub` answered "instructing pg".
#[test]
fn scrub_command_for_a_pg_in_a_move_reaches_its_destination() {
    let mut mc = Mc::new(3);
    merge_setup(&mut mc);
    // hold the copies: every source detaches its PG before it sends the first batch
    mc.delay = Some(|_, m| matches!(m, XMsg::MigData { .. }));
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(1));
    let spg = mc
        .delayed
        .iter()
        .find_map(|(_, _, m)| match m {
            XMsg::MigData { spg, .. } => Some(*spg),
            _ => None,
        })
        .expect("copies in flight");
    assert!(
        mc.osds.iter().all(|o| o.pg.set.pg(spg).is_none()),
        "pg {spg} is between cores"
    );
    // the mgr command reaches every core (as the xbcast does), none of them holds the PG
    for o in &mut mc.osds {
        o.pg_scrub2_local(replwire::MOSDScrub2 {
            fsid: mc.fsid.0,
            epoch: o.pg.set.epoch(),
            scrub_pgs: vec![spg],
            repair: false,
            deep: true,
        });
    }
    mc.release_delayed();
    mc.run_for(Duration::from_secs(3));
    let (dst, got) = pool4_instance(&mc, spg.pgid.seed);
    assert_eq!(got, spg, "adopted by the destination");
    let req = mc.osds[dst]
        .pg
        .set
        .pg(spg)
        .and_then(|p| p.scrub_requested())
        .expect("scrub scheduled on the destination");
    assert!(req.deep && !req.repair, "{req:?}");
}

/// `tell osd.N deep-scrub <pgid>` of an EC PG reaches the acting primary's PG instance: EC instances carry a shard, so
/// a request naming `NO_SHARD` matched none and the command answered "instructing pg" without scrubbing.
#[test]
fn tell_scrub_of_an_ec_pgid_reaches_the_primary_shard_instance() {
    let mut mc = Mc::new(2);
    mc.ec4 = true;
    mc.up();
    mc.run_for(Duration::from_secs(3));
    let (core, spg) = pool4_instance(&mc, 0);
    assert_ne!(
        spg.shard,
        denc::types::ShardId::NO_SHARD,
        "EC instance carries a shard"
    );
    assert!(
        mc.osds[core]
            .pg
            .set
            .pg(spg)
            .unwrap()
            .scrub_requested()
            .is_none()
    );
    let (r, rs) = mc.osds[0].pg_scrub_tell(true, false, Some("4.0"));
    assert_eq!(r, 0, "{rs}");
    mc.run_for(Duration::from_millis(500));
    let req = mc.osds[core]
        .pg
        .set
        .pg(spg)
        .and_then(|p| p.scrub_requested())
        .expect("deep scrub requested on the primary shard instance");
    assert!(req.deep && !req.repair, "{req:?}");
}

#[test]
fn merge_without_the_announcement_still_moves_before_applying() {
    let mut mc = Mc::new(3);
    merge_setup(&mut mc);
    mc.deliver(pool4(&mc, 11, 10, 5, 5));
    mc.run_for(Duration::from_secs(3));
    assert_merged(&mut mc, 5);
}

#[test]
fn crash_after_the_copy_before_the_source_is_deleted() {
    let mut mc = Mc::new(3);
    merge_setup(&mut mc);
    // the destination's acknowledgements get lost: every source core still holds its (complete) copy
    mc.lose = Some(|_, m| matches!(m, XMsg::MigAck { .. }));
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(2));
    mc.lose = None;
    // power cut: both copies of each moved PG exist on disk; the destination (every instance, newer generation) wins
    assert!(
        mc.osds.iter().all(|o| o.cl.mig.moved == 0),
        "acks were lost"
    );
    mc.restart();
    let dup = mc.osds.iter().any(|o| {
        o.logs
            .iter()
            .any(|l| l.contains("lives on another core, deleting"))
    });
    assert!(dup, "boot saw no duplicate");
    let m = pool4(&mc, 12, 12, 32, 5);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    let cores = pool4_cores(&mc); // asserts: no PG on two cores
    for s in 5..32u32 {
        let t = pgwire::pgmath::merge_target(s, 5);
        assert_eq!(cores[&s], cores[&t]);
    }
    let m = pool4(&mc, 13, 12, 5, 5);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    assert_merged(&mut mc, 5);
}

/// Build the exact interrupted-migration state without a merge retry changing placement afterwards:
/// generation 0 on core 0 and a complete generation 1 import on core 1.
fn boot_duplicate(mc: &mut Mc) -> (SpgT, denc::types::Hobject, Vec<u8>) {
    use peering::PgStoreOps;
    mc.up();
    let spg = mc.osds[0]
        .pg
        .store
        .list_pgs()
        .into_iter()
        .find(|s| s.pgid.pool == 4)
        .expect("pool 4 PG on source core");
    let (h, data) = duplicate_pg(mc, spg);
    (spg, h, data)
}

/// [`boot_duplicate`] of pool-4 seed `seed` instead of the first stored pool-4 PG.
fn boot_duplicate_of(mc: &mut Mc, seed: u32) -> (SpgT, denc::types::Hobject, Vec<u8>) {
    use peering::PgStoreOps;
    mc.up();
    let spg = mc.osds[0]
        .pg
        .store
        .list_pgs()
        .into_iter()
        .find(|s| s.pgid == PgT::new(4, seed))
        .unwrap_or_else(|| panic!("pg 4.{seed} on the source core"));
    let (h, data) = duplicate_pg(mc, spg);
    (spg, h, data)
}

/// One object into PG `spg` on core 0, then every instance copied to core 1 (generation 1) with the source copy left
/// in place: an interrupted migration, both copies complete on disk.
fn duplicate_pg(mc: &mut Mc, spg: SpgT) -> (denc::types::Hobject, Vec<u8>) {
    use peering::PgStoreOps;
    let h = pool4_hobj("boot-duplicate", spg.pgid.seed);
    let data = b"acknowledged size-1 data".to_vec();
    mc.osds[0].pg.store.with_store(|st| {
        let mut txn = store::obj::OTxn::new();
        txn.write(storeadapt::pg_coll(spg), &storeadapt::gh(spg, &h), 0, &data);
        st.commit(&store::Mounting::for_tests(), &txn).unwrap();
    });
    // Export all local EC instances together, just as migration does.
    let instances: Vec<_> = mc.osds[0]
        .pg
        .store
        .list_pgs()
        .into_iter()
        .filter(|s| s.pgid == spg.pgid)
        .collect();
    mc.osds[1].pg.store.place(spg.pgid, 1);
    for s in instances {
        assert_eq!(mc.osds[0].pg.store.mig_gen(s).unwrap(), 0);
        let mut cur = peering::store::ExportCursor::default();
        loop {
            let (ops, last) = mc.osds[0]
                .pg
                .store
                .export_chunk(s, &mut cur, 1 << 20)
                .unwrap();
            mc.osds[1].pg.store.import_ops(s, ops).unwrap();
            if last {
                break;
            }
        }
        assert_eq!(mc.osds[1].pg.store.mig_gen(s).unwrap(), 1);
        assert!(mc.osds[1].pg.store.pg_epoch(s).is_some());
    }
    (h, data)
}

fn damage_boot_log(mc: &Mc, core: usize, spg: SpgT) {
    mc.osds[core].pg.store.with_store(|st| {
        let mut txn = store::obj::OTxn::new();
        // Valid digit-leading log key, undecodable LogEntry value. Completeness markers stay intact.
        txn.omap_set(
            storeadapt::pg_coll(spg),
            &storeadapt::pgmeta(spg),
            b"0000000010.00000000000000000001",
            b"malformed",
        );
        st.commit(&store::Mounting::for_tests(), &txn).unwrap();
    });
}

/// No removal marker is queued for `spg` in `core`'s store.
fn assert_no_removal_marker(mc: &Mc, core: usize, spg: SpgT) {
    mc.osds[core].pg.store.with_store(|st| {
        let marker = st
            .omap_get(
                &storeadapt::pg_coll(spg),
                &storeadapt::pgmeta(spg),
                &[b"_remove".as_slice()],
            )
            .unwrap();
        assert!(
            marker.is_empty(),
            "no removal marker may be queued or durable before validation"
        );
    });
}

/// `core`'s copy of `spg` still holds the object `h` byte for byte.
fn assert_copy_intact(mc: &Mc, core: usize, spg: SpgT, h: &denc::types::Hobject, data: &[u8]) {
    mc.osds[core].pg.store.with_store(|st| {
        let got = st
            .read(
                &storeadapt::pg_coll(spg),
                &storeadapt::gh(spg, h),
                0,
                data.len() as u64,
            )
            .unwrap();
        assert_eq!(got, data, "copy of {spg} on core {core} keeps its bytes");
    });
}

fn assert_boot_source_intact(mc: &Mc, spg: SpgT, h: &denc::types::Hobject, data: &[u8]) {
    assert_no_removal_marker(mc, 0, spg);
    assert_copy_intact(mc, 0, spg, h, data);
}

fn boot_duplicate_validation_case(corrupt: bool, ec: bool) {
    use peering::PgStoreOps;
    let mut mc = Mc::new(2);
    mc.ec4 = ec;
    let (spg, h, data) = boot_duplicate(&mut mc);
    if corrupt {
        damage_boot_log(&mc, 1, spg);
    }
    // The source keeps polling its store while the destination has not even decoded its log.
    mc.delay = Some(|dst, m| dst == 1 && matches!(m, XMsg::BootValidate(_)));
    mc.restart();
    assert!(
        mc.delayed
            .iter()
            .any(|(_, dst, m)| *dst == 1 && matches!(m, XMsg::BootValidate(_)))
    );
    mc.run_for(Duration::from_millis(100));
    assert_boot_source_intact(&mc, spg, &h, &data);
    mc.release_delayed();
    mc.settle();
    let winner = if corrupt { 0 } else { 1 };
    assert!(
        mc.osds[winner].pg.set.pg(spg).is_some(),
        "validated copy activated"
    );
    assert!(mc.osds[1 - winner].pg.set.pg(spg).is_none());
    assert!(mc.osds[winner].pg.store.list_pgs().contains(&spg));
    mc.osds[winner].pg.store.with_store(|st| {
        let got = st
            .read(
                &storeadapt::pg_coll(spg),
                &storeadapt::gh(spg, &h),
                0,
                data.len() as u64,
            )
            .unwrap();
        assert_eq!(got, data, "surviving copy retains all object bytes");
    });
    assert!(
        !mc.osds[1 - winner].pg.store.list_pgs().contains(&spg),
        "loser removed after validation"
    );
    assert!(
        mc.osds.iter().all(|o| o.pg.store.failed().is_none()),
        "bad duplicate must not poison a core"
    );
    if corrupt {
        assert_boot_source_intact(&mc, spg, &h, &data);
        assert!(
            mc.osds[0]
                .logs
                .iter()
                .any(|l| l.contains("ERROR") && l.contains("using validated copy on core 0"))
        );
    }
}

#[test]
fn boot_corrupt_newer_duplicate_keeps_and_loads_source() {
    boot_duplicate_validation_case(true, false);
}

#[test]
fn boot_valid_newer_duplicate_deletes_source_only_after_load() {
    boot_duplicate_validation_case(false, false);
}

#[test]
fn boot_ec_corrupt_newer_duplicate_keeps_and_loads_source() {
    boot_duplicate_validation_case(true, true);
}

#[test]
fn boot_ec_valid_newer_duplicate_deletes_source_only_after_load() {
    boot_duplicate_validation_case(false, true);
}

/// No copy validates: the boot refuses to start (exit 3, no restart loop) and deletes nothing on either core.
fn boot_no_valid_duplicate_fail_stops(ec: bool) {
    use peering::PgStoreOps;
    let mut mc = Mc::new(2);
    mc.ec4 = ec;
    let (spg, h, data) = boot_duplicate(&mut mc);
    damage_boot_log(&mc, 0, spg);
    damage_boot_log(&mc, 1, spg);
    mc.restart();
    assert_eq!(
        mc.osds[0].fail_code,
        Some(crate::release::EXIT_REFUSED),
        "unresolved copies stop the OSD without a restart loop"
    );
    assert_boot_source_intact(&mc, spg, &h, &data);
    for c in 0..2 {
        let o = &mc.osds[c];
        assert!(o.pg.store.list_pgs().contains(&spg), "copy on core {c}");
        assert!(o.pg.set.pg(spg).is_none(), "nothing loaded on core {c}");
        assert!(o.pg.store.failed().is_none());
        assert_no_removal_marker(&mc, c, spg);
        assert_copy_intact(&mc, c, spg, &h, &data);
    }
    // one line per PG naming both copies and the command that retires one of them
    let line = mc.osds[0]
        .logs
        .iter()
        .find(|l| l.contains("ERROR pg") && l.contains("unresolved duplicate copies"))
        .unwrap_or_else(|| panic!("no refusal line: {:?}", mc.osds[0].logs));
    for want in [
        "core 0 store shard",
        "core 1 store shard",
        "generation 0 epoch",
        "generation 1 epoch",
    ] {
        assert!(line.contains(want), "{want} missing in {line}");
    }
    // no copy of the instance validates: nothing may be retired, both copies are the only truth left
    assert_eq!(
        line.matches(&format!("ONLY COPY of {spg}")).count(),
        2,
        "{line}"
    );
    assert!(
        !line.contains("croit-flashstore-tool"),
        "no retire command without a validated copy: {line}"
    );
    // the line carries the decode error the validating core reported
    let why = mc.osds[0]
        .logs
        .iter()
        .find_map(|l| {
            l.split("boot duplicate validation failed on core 0: ")
                .nth(1)
        })
        .expect("core 0 logged its decode error")
        .to_owned();
    assert!(line.contains(&why), "{why:?} missing in {line}");
}

#[test]
fn boot_no_valid_duplicate_preserves_both_copies() {
    boot_no_valid_duplicate_fail_stops(false);
}

#[test]
fn boot_ec_no_valid_duplicate_preserves_both_copies() {
    boot_no_valid_duplicate_fail_stops(true);
}

/// A failed copy is a retire candidate only when a validated copy of the SAME instance exists elsewhere; an instance
/// without a validated copy is named "ONLY COPY" and gets no command (adr 0780).
#[test]
fn boot_unresolved_copy_is_retire_candidate_only_when_covered() {
    use denc::types::{Eversion, ShardId};
    use peering::{StoreOp, StoreTxn};
    let mut mc = Mc::new(2);
    mc.ec4 = true;
    let (s0, _h, _data) = boot_duplicate(&mut mc);
    // core 0 additionally holds a second instance of the PG (an EC remap moved the primary here): complete state only
    let s1 = SpgT {
        pgid: s0.pgid,
        shard: ShardId(if s0.shard.0 == 0 { 1 } else { 0 }),
    };
    let mut info = pgwire::PgInfo::new(s1);
    info.last_update = Eversion::new(10, 1);
    info.last_complete = info.last_update;
    for ops in [
        vec![StoreOp::CreatePg],
        vec![StoreOp::PutInfo(Box::new(info)), StoreOp::PutEpoch(10)],
    ] {
        mc.osds[0]
            .pg
            .store
            .try_submit(&store::Mounting::for_tests(), s1, &StoreTxn { ops })
            .unwrap();
    }
    // core 0: s0 does not decode, s1 does; core 1 holds the valid s0 (the PG is unresolved: the winner lacks s1)
    damage_boot_log(&mc, 0, s0);
    mc.restart();
    assert_eq!(mc.osds[0].fail_code, Some(crate::release::EXIT_REFUSED));
    let line = mc.osds[0]
        .logs
        .iter()
        .find(|l| l.contains("unresolved duplicate copies"))
        .unwrap_or_else(|| panic!("no refusal line: {:?}", mc.osds[0].logs))
        .to_owned();
    // every copy is listed: two on core 0 (generation 0), one on core 1 (generation 1)
    assert_eq!(line.matches("generation 0 epoch").count(), 2, "{line}");
    assert_eq!(line.matches("generation 1 epoch").count(), 1, "{line}");
    // the corrupt s0 is covered by core 1's validated s0: retire it
    assert_eq!(line.matches("retire:").count(), 1, "{line}");
    assert!(line.contains(&format!("spg {s0}")), "{line}");
    // s1 exists only on core 0: preserved, never a remove command for it
    assert!(line.contains(&format!("ONLY COPY of {s1}")), "{line}");
    assert!(!line.contains(&format!("--pgid {s1}")), "{line}");
    // nothing was deleted
    assert_no_removal_marker(&mc, 0, s0);
    assert_no_removal_marker(&mc, 1, s0);
}

/// A merge source S (pg_num 8, a map lowering it to 4 is pending) has corrupt copies on cores 0 and 1, the target T is
/// healthy: the boot fail-stops before any map is applied, S keeps its bytes on both cores and T is untouched.
#[test]
fn boot_unresolved_merge_source_fail_stops_before_maps() {
    use peering::PgStoreOps;
    let mut mc = Mc::new(2);
    mc.pool4 = 8;
    let seed = (4..8)
        .find(|s| mc.owner(4, *s) == 0)
        .expect("a merge source on the source core");
    let (spg, h, data) = boot_duplicate_of(&mut mc, seed);
    let target = pgwire::pgmath::merge_target(seed, 4);
    assert!(pool4_cores(&mc).contains_key(&target), "target T is served");
    damage_boot_log(&mc, 0, spg);
    damage_boot_log(&mc, 1, spg);
    let before: Vec<Vec<SpgT>> = mc.osds.iter().map(|o| o.pg.store.list_pgs()).collect();
    // hold core 1's decode confirmation: every core sits at the boot barrier
    mc.delay = Some(|_, m| matches!(m, XMsg::BootValidated { .. }));
    mc.restart();
    assert!(!mc.delayed.is_empty(), "core 1 is still decoding");
    let epoch = mc.osds[0].epoch();
    // the mon announces the merge while the boot arbitrates: the map must wait for the boot load
    mc.deliver(pool4(&mc, 11, 10, 4, 4));
    mc.run_for(Duration::from_millis(100));
    mc.release_delayed();
    assert_eq!(mc.osds[0].fail_code, Some(crate::release::EXIT_REFUSED));
    assert_eq!(
        mc.osds[0].epoch(),
        epoch,
        "no map applied before the refusal"
    );
    for (c, list) in before.iter().enumerate() {
        assert_eq!(&mc.osds[c].pg.store.list_pgs(), list, "store on core {c}");
        assert_eq!(mc.osds[c].pg.set.pgs().count(), 0, "no PG on core {c}");
        assert_no_removal_marker(&mc, c, spg);
    }
    assert_copy_intact(&mc, 0, spg, &h, &data);
    assert_copy_intact(&mc, 1, spg, &h, &data);
    // no boot answer reached a core, no store job was queued, the target stayed served
    for c in 1..mc.n {
        assert!(mc.osds[c].cl.boot_wait, "core {c} still at the barrier");
        assert!(!mc.osds[c].pg.set.loads_waiting());
    }
    assert!(!mc.osds[0].pg.set.loads_waiting(), "no store job queued");
}

/// A split child S (healthy parent P) has corrupt copies on cores 0 and 1 and a further split is pending at boot: the
/// boot fail-stops before the map is applied, no core's PG list changes and both copies keep their bytes.
#[test]
fn boot_unresolved_split_child_fail_stops_before_maps() {
    use peering::PgStoreOps;
    let mut mc = Mc::new(2);
    mc.pool4 = 8;
    mc.up();
    write_read_all(&mut mc, 4, "s", 48, 1);
    // the split children of pg_num 16 inherit their parent's core
    mc.deliver(pool4(&mc, 11, 10, 16, 16));
    mc.run_for(Duration::from_secs(3));
    let child = (8..16u32)
        .find(|s| pool4_cores(&mc).get(s) == Some(&0))
        .expect("a split child on the source core");
    let parent = pgwire::pgmath::ancestor(child, 8);
    let (pcore, pspg) = pool4_instance(&mc, parent);
    assert!(mc.osds[pcore].pg.set.pg(pspg).is_some(), "parent P served");
    let spg = SpgT {
        pgid: PgT::new(4, child),
        shard: denc::types::ShardId::NO_SHARD,
    };
    let (h, data) = duplicate_pg(&mut mc, spg);
    damage_boot_log(&mc, 0, spg);
    damage_boot_log(&mc, 1, spg);
    let before: Vec<Vec<SpgT>> = mc.osds.iter().map(|o| o.pg.store.list_pgs()).collect();
    mc.delay = Some(|_, m| matches!(m, XMsg::BootValidated { .. }));
    mc.restart();
    let epoch = mc.osds[0].epoch();
    // a further split is announced while the boot arbitrates
    mc.deliver(pool4(&mc, 20, 19, 32, 32));
    mc.run_for(Duration::from_millis(100));
    mc.release_delayed();
    assert_eq!(mc.osds[0].fail_code, Some(crate::release::EXIT_REFUSED));
    assert_eq!(
        mc.osds[0].epoch(),
        epoch,
        "no map applied before the refusal"
    );
    for (c, list) in before.iter().enumerate() {
        assert_eq!(&mc.osds[c].pg.store.list_pgs(), list, "store on core {c}");
        assert_eq!(mc.osds[c].pg.set.pgs().count(), 0, "no PG on core {c}");
    }
    for c in 0..2 {
        assert!(!mc.osds[c].pg.set.loads_waiting(), "no store job queued");
    }
    assert_copy_intact(&mc, 0, spg, &h, &data);
    assert_copy_intact(&mc, 1, spg, &h, &data);
    assert_no_removal_marker(&mc, 0, spg);
    assert_no_removal_marker(&mc, 1, spg);
    // the healthy parent is still on disk, unloaded and untouched
    assert!(mc.osds[pcore].pg.store.list_pgs().contains(&pspg));
    assert_no_removal_marker(&mc, pcore, pspg);
    // one refusal line names this PG (a PG on two cores is one line, never one per copy)
    let refusals: Vec<&crate::LogLine> = mc.osds[0]
        .logs
        .iter()
        .filter(|l| l.contains("unresolved duplicate copies"))
        .collect();
    let mine = refusals
        .iter()
        .filter(|l| l.contains(&format!("ERROR pg {}", spg.pgid)))
        .count();
    assert_eq!(mine, 1, "one line for {}: {refusals:?}", spg.pgid);
}

/// A valid duplicate plus a mon map, a mon create and a peer notify reaching the cores before the boot answer: no PG
/// instance and no store write while the cores are at the barrier; after the release the maps apply in order, the PG
/// exists exactly once and the mon create plus the peer notify converge on it. The corrupt variant refuses instead.
fn boot_inputs_wait_for_boot_info_case(corrupt: bool) {
    use peering::PgStoreOps;
    let mut mc = Mc::new(2);
    let (spg, h, data) = boot_duplicate(&mut mc);
    if corrupt {
        damage_boot_log(&mc, 0, spg);
        damage_boot_log(&mc, 1, spg);
    }
    let seed = spg.pgid.seed;
    mc.delay = Some(|_, m| matches!(m, XMsg::BootValidated { .. }));
    mc.restart();
    assert!(!mc.delayed.is_empty(), "core 1 is still decoding");
    let epoch = mc.osds[0].epoch();
    let before: Vec<Vec<SpgT>> = mc.osds.iter().map(|o| o.pg.store.list_pgs()).collect();
    // the mon may not mark us up while a core still holds its PG input (adr 0780)
    mc.osds[0].t.sent.clear();
    mc.osds[0].send_boot();
    assert!(
        !sent_boot(&mc, 0),
        "MOSDBoot before every core installed its boot answer"
    );
    // a map (a split), a mon create and a peer notify reach the cores before their boot answer
    mc.deliver(pool4(&mc, 11, 10, 64, 64));
    mc.deliver(pool4(&mc, 12, 11, 64, 64));
    mc.create_pgs(4, [seed]);
    for core in 0..2 {
        peer_notify(&mut mc, core, spg, epoch);
    }
    mc.run_for(Duration::from_millis(100));
    // nothing acts on the input: no map applied, no instance, no store write
    assert_eq!(mc.osds[0].epoch(), epoch, "core 0 applied a map early");
    for (c, o) in mc.osds.iter().enumerate() {
        assert_eq!(o.pg.set.pgs().count(), 0, "core {c} has a PG");
        assert!(o.pg.store.failed().is_none());
        assert!(mc.osds[c].cl.boot_wait, "core {c} left the barrier");
    }
    let held: u64 = mc
        .osds
        .iter()
        .map(|o| o.pg.set.held_input.values().sum::<u64>())
        .sum();
    assert!(
        held >= 2,
        "the create and the notify were not held ({held})"
    );
    assert!(
        mc.osds
            .iter()
            .all(|o| !o.pg.set.dropped.contains_key("pg input before boot load")),
        "held boot input was counted as a drop"
    );
    for (c, list) in before.iter().enumerate() {
        assert_eq!(&mc.osds[c].pg.store.list_pgs(), list, "core {c} wrote");
    }
    mc.release_delayed();
    if corrupt {
        assert_eq!(mc.osds[0].fail_code, Some(crate::release::EXIT_REFUSED));
        assert_eq!(
            mc.osds[0].epoch(),
            epoch,
            "no map applied before the refusal"
        );
        for c in 0..2 {
            assert_no_removal_marker(&mc, c, spg);
            assert_copy_intact(&mc, c, spg, &h, &data);
            assert_eq!(mc.osds[c].pg.set.pgs().count(), 0, "core {c} loaded");
        }
        return;
    }
    // the boot answer releases the barrier: the held maps apply in order, then the stored PG loads once
    for (c, o) in mc.osds.iter().enumerate() {
        assert_eq!(o.epoch(), 12, "core {c} did not apply both maps");
        assert!(!o.cl.boot_wait, "core {c} still holds its input");
    }
    assert!(mc.osds[1].pg.set.pg(spg).is_some(), "the newer copy wins");
    assert_copy_intact(&mc, 1, spg, &h, &data);
    // the held create and notify were replayed: the PG exists once, nobody resends them
    assert_eq!(instances_of(&mc, spg.pgid), 1, "the PG exists exactly once");
    mc.run_for(Duration::from_secs(1));
    assert_eq!(instances_of(&mc, spg.pgid), 1, "still exactly one instance");
    // every core installed its answer: MOSDBoot may go out now
    mc.osds[0].send_boot();
    assert!(sent_boot(&mc, 0), "no MOSDBoot after the boot answer");
    let (core, inst) = pool4_instance(&mc, seed);
    assert_eq!(inst, spg);
    assert!(
        mc.osds[core]
            .pg
            .set
            .pg_states()
            .iter()
            .any(|(s, st)| *s == spg && st.contains("active")),
        "pg {} not active: {:?}",
        spg,
        mc.osds[core].pg.set.pg_states()
    );
}

/// Did core `core` send a MOSDBoot (the mon may then mark this OSD up)?
fn sent_boot(mc: &Mc, core: usize) -> bool {
    mc.osds[core]
        .t
        .sent
        .iter()
        .any(|m| matches!(m, messages::AnyMessage::MOSDBoot(_)))
}

/// How many PG instances of `pgid` exist across all cores.
fn instances_of(mc: &Mc, pgid: PgT) -> usize {
    mc.osds
        .iter()
        .flat_map(|o| o.pg.set.pgs().map(|(s, _)| *s))
        .filter(|s| s.pgid == pgid)
        .count()
}

#[test]
fn boot_inputs_wait_for_boot_info() {
    boot_inputs_wait_for_boot_info_case(false);
}

#[test]
fn boot_inputs_wait_for_boot_info_corrupt() {
    boot_inputs_wait_for_boot_info_case(true);
}

/// A held Notify2 for a PG that does not exist yet, stamped older than the maps the boot loaded: the replay reaches
/// the normal path, so its `NeedOldMaps` request is sent and answered and the PG is created; nothing stays parked and a
/// later message for it is handled at once (adr 0780).
#[test]
fn boot_held_old_notify_answers_its_map_request() {
    let mut mc = Mc::new(2);
    mc.pool4 = 32;
    let m = mc.map(9, 9);
    mc.deliver(m);
    let m = mc.map(10, 10);
    mc.deliver(m);
    mc.create_pgs(4, [0]);
    mc.run_for(Duration::from_secs(1));
    mc.deliver(pool4(&mc, 11, 10, 32, 32));
    let seed = (2..32)
        .find(|s| mc.owner(4, *s) == 1)
        .expect("a pool 4 pg on the worker core");
    let spg = SpgT {
        pgid: PgT::new(4, seed),
        shard: denc::types::ShardId::NO_SHARD,
    };
    assert_eq!(instances_of(&mc, spg.pgid), 0, "the pg does not exist yet");
    mc.delay = Some(|_, m| matches!(m, XMsg::BootValidated { .. }));
    mc.restart();
    // the peer's notify arrives during the barrier: it is held, nothing is created yet
    peer_notify(&mut mc, 1, spg, 9);
    mc.run_for(Duration::from_millis(100));
    assert_eq!(instances_of(&mc, spg.pgid), 0, "created during the barrier");
    let held: u64 = mc
        .osds
        .iter()
        .map(|o| o.pg.set.held_input.values().sum::<u64>())
        .sum();
    assert!(held >= 1, "the notify was not held ({held})");
    assert!(
        mc.osds
            .iter()
            .all(|o| !o.pg.set.dropped.contains_key("pg input before boot load")),
        "held boot input was counted as a drop"
    );
    mc.release_delayed();
    mc.run_for(Duration::from_secs(1));
    let mut seen: Vec<String> = mc.osds[1].logs.iter().map(|l| l.to_string()).collect();
    seen.extend(mc.osds[1].pg.set.take_trace());
    let all = seen.join("\n");
    // the replay asked for the stored map 9, the control core answered and the PG was created
    assert_eq!(
        instances_of(&mc, spg.pgid),
        1,
        "the PG was not created: {all}"
    );
    assert!(
        all.contains(&format!("park {spg}: needs maps from 9")),
        "the held notify never asked for the old map: {all}"
    );
    assert!(
        all.contains(&format!("create {spg} from replay at epoch 9")),
        "the old-map request was not answered: {all}"
    );
    // nothing stays parked: a later message for the PG is handled at once, never queued behind a stuck request
    peer_notify(&mut mc, 1, spg, 11);
    mc.run_for(Duration::from_millis(200));
    let later: Vec<String> = mc.osds[1].pg.set.take_trace();
    assert!(
        !later.iter().any(|l| l.starts_with(&format!("park {spg}:"))),
        "still parked: {later:?}"
    );
    assert_eq!(instances_of(&mc, spg.pgid), 1, "still exactly one instance");
}

/// A mon create of a linked pool's PG reaches a core with an empty store during the boot barrier, so the replay runs
/// against the boot maps alone: the dedup classic guard knows the linked pool by then and drops it (passive, no
/// instance, no message naming it).
#[test]
fn boot_empty_store_replayed_create_respects_dedup_guard() {
    use peering::PgStoreOps;
    const GUARD_DROP: &str = "create2 for a pg held passive by the dedup classic guard";
    let mut mc = Mc::new(2);
    let seed = (2..32)
        .find(|s| mc.owner(4, *s) == 1)
        .expect("a pool 4 pg on the worker core");
    let pgid = PgT::new(4, seed);
    let mut m = mc.map(10, 10);
    // linked: pool 4 maps to tier pool 1; osd.1 lacks the link feature and is in the PG's acting set
    m.pools.get_mut(&4).unwrap().opts.0.insert(
        crate::dedupmaster::POOL_OPT_DEDUP_TIER,
        osdmap::pool::OptVal::Int(1),
    );
    m.pg_upmap.insert(pgid, vec![0, 1]);
    m.osd_xinfo[0].features = messages::FEATUREMASK_OSD_DEDUP_LINK;
    m.osd_xinfo[1].features = 0;
    m.osd_weight[1] = 0x10000;
    m.osd_state[1] = osd_state::EXISTS | osd_state::UP;
    mc.deliver(m);
    mc.delay = Some(|_, m| matches!(m, XMsg::BootValidated { .. }));
    mc.restart();
    // no stored PG on any core: the held create is replayed against the boot maps, never against a loaded PG
    assert!(
        mc.osds.iter().all(|o| o.pg.store.list_pgs().is_empty()),
        "the empty-store boot is not exercised"
    );
    for o in &mut mc.osds {
        o.t.out.clear();
    }
    mc.create_pgs(4, [seed]);
    mc.run_for(Duration::from_millis(100));
    let held: u64 = mc
        .osds
        .iter()
        .map(|o| o.pg.set.held_input.values().sum::<u64>())
        .sum();
    assert!(held >= 1, "the create was not held ({held})");
    assert!(
        mc.osds
            .iter()
            .all(|o| !o.pg.set.dropped.contains_key("pg input before boot load")),
        "held boot input was counted as a drop"
    );
    assert_eq!(instances_of(&mc, pgid), 0, "created during the barrier");
    mc.release_delayed();
    mc.run_for(Duration::from_secs(1));
    assert_eq!(
        instances_of(&mc, pgid),
        0,
        "the replayed create made an instance: {:?}",
        mc.pgs()
    );
    // the guard knows the linked pool from the boot maps: the create was dropped at replay, not created and parked
    assert!(
        mc.osds[1].pg.set.guard_holds(pgid),
        "the guard does not hold a linked PG with a classic OSD in its acting set"
    );
    let dropped: u64 = mc
        .osds
        .iter()
        .filter_map(|o| o.pg.set.dropped.get(GUARD_DROP))
        .sum();
    assert_eq!(
        dropped, 1,
        "the replayed create reached the PG set instead of the guard"
    );
    assert!(
        mc.osds
            .iter()
            .all(|o| !o.pg.set.guard_parked().any(|s| s.pgid == pgid)),
        "nothing is stored, so nothing is parked"
    );
    let named: Vec<String> = mc
        .osds
        .iter()
        .enumerate()
        .flat_map(|(c, o)| {
            o.t.out.iter().filter_map(move |f| {
                let b = peering::Body::decode(f.2.0, f.2.1, &f.3).ok().flatten()?;
                peering::body_spgs(&b)
                    .iter()
                    .any(|s| s.pgid == pgid)
                    .then(|| format!("core {c} type {}", f.2.0))
            })
        })
        .collect();
    assert!(named.is_empty(), "messages of the held PG: {named:?}");
}

#[test]
fn boot_duplicate_confirmation_gates_deletion_and_retains_decoded_state() {
    let mut mc = Mc::new(2);
    let (spg, h, data) = boot_duplicate(&mut mc);
    mc.delay = Some(|_, m| matches!(m, XMsg::BootValidated { .. }));
    mc.restart();
    assert!(
        mc.delayed
            .iter()
            .any(|(_, _, m)| matches!(m, XMsg::BootValidated { .. }))
    );
    mc.run_for(Duration::from_millis(100));
    assert_boot_source_intact(&mc, spg, &h, &data);
    // A second log read during activation would fail. The retained valid state must be consumed instead.
    damage_boot_log(&mc, 1, spg);
    mc.release_delayed();
    mc.settle();
    assert!(
        mc.osds[1].pg.set.pg(spg).is_some(),
        "activate the retained state without rereading its log"
    );
    assert!(mc.osds[0].pg.set.pg(spg).is_none());
}

#[test]
fn crash_in_the_middle_of_the_copy() {
    let mut mc = Mc::new(3);
    merge_setup(&mut mc);
    // only the first batch of each PG arrives: the destination holds incomplete collections
    mc.lose = Some(|_, m| matches!(m, XMsg::MigData { last: true, .. } | XMsg::MigCredit { .. }));
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(2));
    mc.lose = None;
    assert!(
        mc.osds.iter().all(|o| o.cl.mig.moved == 0),
        "nothing was acknowledged"
    );
    mc.restart();
    // boot found the half copies (garbage); the sources are complete at their old cores and move again (runtime retry)
    mc.run_for(Duration::from_secs(3));
    let moving = mc
        .osds
        .iter()
        .any(|o| o.logs.iter().any(|l| l.contains("moving to core")));
    assert!(moving, "the moves were not redone");
    assert_colocated(&mc, 5);
    let m = pool4(&mc, 12, 12, 5, 5);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    assert_merged(&mut mc, 5);
}

// ---------------------------------------------------------------- merge migration: PG identity (EC shard), every byte

/// The only instance of PG `4.seed` on the OSD: `(core, spg)` (EC: the shard this OSD holds).
fn pool4_instance(mc: &Mc, seed: u32) -> (usize, SpgT) {
    let found: Vec<(usize, SpgT)> = mc
        .osds
        .iter()
        .enumerate()
        .flat_map(|(c, o)| o.pg.set.pgs().map(move |(s, _)| (c, *s)))
        .filter(|(_, s)| s.pgid == PgT::new(4, seed))
        .collect();
    assert_eq!(found.len(), 1, "pg 4.{seed}: {found:?}");
    found[0]
}

fn pool4_hobj(name: &str, hash: u32) -> denc::types::Hobject {
    let mut h =
        denc::types::Hobject::new(name.as_bytes(), denc::types::SnapId::NOSNAP, hash, 4, b"");
    h.set_key(b"");
    h
}

/// `n` objects of distinct sizes written straight into the store collections of their pool 4 PG instances (EC
/// instances: under their shard id): `(name, raw hash, bytes)`.
fn populate_pool4(mc: &mut Mc, n: usize) -> Vec<(String, u32, Vec<u8>)> {
    let map = mc.osds[0].osdmap().unwrap().clone();
    let pg_num = map.pool(4).unwrap().pg_num;
    let mut v = Vec::new();
    for i in 0..n {
        let name = format!("p{i}");
        let raw = map
            .object_to_raw_pg(4, name.as_bytes(), b"", b"", -1)
            .unwrap();
        let (core, spg) = pool4_instance(mc, pgwire::pgmath::object_pg(raw.seed, pg_num));
        let data: Vec<u8> = (0..4096 + 517 * i)
            .map(|k| (k * 7 + i * 13) as u8)
            .collect();
        let h = pool4_hobj(&name, raw.seed);
        mc.osds[core].pg.store.with_store(|st| {
            let mut t = store::obj::OTxn::new();
            t.write(storeadapt::pg_coll(spg), &storeadapt::gh(spg, &h), 0, &data);
            st.commit(&store::Mounting::for_tests(), &t).unwrap();
        });
        v.push((name, raw.seed, data));
    }
    v
}

/// Every object of `objs` has all its bytes in the instance of its PG at `pg_num`.
fn verify_pool4(mc: &Mc, objs: &[(String, u32, Vec<u8>)], pg_num: u32) {
    for (name, hash, data) in objs {
        let (core, spg) = pool4_instance(mc, pgwire::pgmath::object_pg(*hash, pg_num));
        let got = opexec::ObjView::ov_read(
            &mc.osds[core].pg.store,
            spg,
            &pool4_hobj(name, *hash),
            0,
            data.len() as u64,
        )
        .unwrap_or_else(|e| panic!("object {name} missing in pg {spg} on core {core}: {e}"));
        assert!(got == *data, "object {name} in pg {spg}: bytes differ");
    }
}

fn assert_colocated(mc: &Mc, lo: u32) {
    let cores = pool4_cores(mc);
    for (s, c) in &cores {
        let t = pgwire::pgmath::merge_target(*s, lo);
        assert_eq!(*c, cores[&t], "source 4.{s} next to target 4.{t}");
    }
}

/// Merge 32 -> 5 across 3 cores with populated PGs, restarts in between: no byte is lost. One path for both pool types:
/// an EC PG instance (shard id != NO_SHARD) must travel exactly like a replicated one. `crash`: the copies are cut
/// before their last batch and the OSD restarts: runtime retries redo them.
fn merge_keeps_every_byte(ec: bool, crash: bool) {
    let mut mc = Mc::new(3);
    mc.ec4 = ec;
    mc.up();
    for o in &mc.osds {
        for (spg, _) in o.pg.set.pgs().filter(|(s, _)| s.pgid.pool == 4) {
            assert_eq!(spg.shard == denc::types::ShardId::NO_SHARD, !ec, "{spg}");
        }
    }
    let objs = populate_pool4(&mut mc, 96);
    verify_pool4(&mc, &objs, 32);
    if crash {
        mc.lose =
            Some(|_, m| matches!(m, XMsg::MigData { last: true, .. } | XMsg::MigCredit { .. }));
    }
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(3));
    if crash {
        mc.lose = None;
        assert!(mc.osds.iter().all(|o| o.cl.mig.moved == 0));
        mc.restart();
        mc.run_for(Duration::from_secs(3));
        let redo = mc
            .osds
            .iter()
            .any(|o| o.logs.iter().any(|l| l.contains("moving to core")));
        assert!(redo, "the moves were not redone");
    } else {
        assert!(
            mc.osds.iter().map(|o| o.cl.mig.moved).sum::<u64>() > 0,
            "no PG moved"
        );
    }
    assert_colocated(&mc, 5);
    verify_pool4(&mc, &objs, 32);
    mc.restart();
    assert_eq!(pool4_cores(&mc).len(), 32, "every PG came back");
    assert_colocated(&mc, 5);
    verify_pool4(&mc, &objs, 32);
    let m = pool4(&mc, 12, 12, 5, 5);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    assert_eq!(pool4_cores(&mc).len(), 5);
    verify_pool4(&mc, &objs, 5);
    mc.restart();
    verify_pool4(&mc, &objs, 5);
}

#[test]
fn ec_merge_across_cores_keeps_every_byte() {
    merge_keeps_every_byte(true, false);
}

#[test]
fn replicated_merge_across_cores_keeps_every_byte() {
    merge_keeps_every_byte(false, false);
}

#[test]
fn ec_merge_crash_mid_copy_keeps_every_byte() {
    merge_keeps_every_byte(true, true);
}

#[test]
fn replicated_merge_crash_mid_copy_keeps_every_byte() {
    merge_keeps_every_byte(false, true);
}

// ---------------------------------------------------------------- merge migration: crash matrix

thread_local! {
    /// `(migration messages seen, cut after)`: [`mig_cut`] loses every migration message from the cut on.
    static MIG_CUT: std::cell::Cell<(u32, u32)> = const { std::cell::Cell::new((0, u32::MAX)) };
}

/// Lose hook: a power cut at the `cut`-th migration message (everything of the migration protocol after it is lost;
/// the restart that follows is the cut).
fn mig_cut(_: usize, m: &XMsg) -> bool {
    if !matches!(
        m,
        XMsg::MigReserve { .. }
            | XMsg::MigGrant { .. }
            | XMsg::MigAbort { .. }
            | XMsg::MigData { .. }
            | XMsg::MigCredit { .. }
            | XMsg::MigAck { .. }
            | XMsg::MigDone { .. }
            | XMsg::Release { .. }
    ) {
        return false;
    }
    MIG_CUT.with(|c| {
        let (seen, cut) = c.get();
        c.set((seen + 1, cut));
        seen >= cut
    })
}

/// One cut: merge 32 -> 5 across 3 cores, migration cut at message `cut`, restart (runtime retries finish the moves), then
/// the merge: every byte at 32 and at 5, across restarts. Returns the migration messages of the run.
fn mig_crash_at(ec: bool, cut: u32) -> u32 {
    let mut mc = Mc::new(3);
    mc.ec4 = ec;
    mc.up();
    let objs = populate_pool4(&mut mc, 48);
    MIG_CUT.with(|c| c.set((0, cut)));
    mc.lose = Some(mig_cut);
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(3));
    mc.lose = None;
    let seen = MIG_CUT.with(|c| c.get().0);
    mc.restart();
    mc.run_for(Duration::from_secs(3));
    assert!(
        mc.osds.iter().all(|o| !o.pg.dead),
        "cut {cut}: a core stopped"
    );
    assert_colocated(&mc, 5);
    verify_pool4(&mc, &objs, 32);
    let m = pool4(&mc, 12, 12, 5, 5);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    assert_eq!(pool4_cores(&mc).len(), 5, "cut {cut}");
    verify_pool4(&mc, &objs, 5);
    mc.restart();
    verify_pool4(&mc, &objs, 5);
    seen
}

/// Every `stride`-th cut point of the migration protocol (replicated and EC: one path).
fn mig_crash_matrix(stride: u32) {
    for ec in [false, true] {
        let n = mig_crash_at(ec, u32::MAX);
        assert!(n > 10, "migration messages: {n}");
        let mut cuts = 0;
        for cut in (0..n).step_by(stride.max(1) as usize) {
            mig_crash_at(ec, cut);
            cuts += 1;
        }
        eprintln!("mig crash matrix ec={ec}: {n} migration messages, {cuts} cuts");
    }
}

#[test]
fn mig_crash_matrix_strided() {
    let stride = std::env::var("MIG_CRASH_STRIDE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(9);
    mig_crash_matrix(stride);
}

/// Soak: every cut point (internal/mig-crash.sh).
#[test]
#[ignore = "T4: soak: migration crash matrix at every cut point"]
fn mig_crash_matrix_every_message() {
    mig_crash_matrix(1);
}

/// adr 0756 step 13: the round's held-instance listing is store work the core waits for as state. With every listing
/// refused for cold pages (the store's test knob stands in for them) a merge across cores still completes: a source
/// core keeps its moves as state, the listing runs again once the store moved, the round ends only after it (no MigDone
/// ahead of its moves) and every byte arrives.
#[test]
fn a_refused_migration_listing_waits_as_state_and_every_byte_arrives() {
    let mut mc = Mc::new(3);
    mc.up();
    let objs = populate_pool4(&mut mc, 32);
    for o in &mc.osds {
        o.pg.store.mig_pgs_waits.set(3);
    }
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(3));
    assert!(
        mc.osds.iter().any(|o| o.pg.store.mig_pgs_waits.get() == 0),
        "no held-instance listing was refused"
    );
    assert!(
        mc.osds.iter().all(|o| !o.pg.dead),
        "a core stopped on a refused listing"
    );
    assert!(
        mc.osds.iter().map(|o| o.cl.mig.moved).sum::<u64>() > 0,
        "no PG moved"
    );
    assert_colocated(&mc, 5);
    verify_pool4(&mc, &objs, 32);
    let m = pool4(&mc, 12, 12, 5, 5);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    assert_eq!(pool4_cores(&mc).len(), 5);
    verify_pool4(&mc, &objs, 5);
    mc.restart();
    verify_pool4(&mc, &objs, 5);
}

/// adr 0756 step 13 am. 22: a held-instance listing that makes no progress runs out of its time bound on the core's
/// clock. The store's knob stands in for a store that keeps refusing the batch (re-armed every simulated second, so
/// the listing's cursor never moves for 35 s of simulated time): at the bound one WARN fires - once per episode, not
/// once per refusal: the refusals after it stay silent - and the listing's residency pins are dropped once at the
/// bound while its progress is kept (the round is never aborted: it ends only after the listing completes). The stall
/// ends (the knob turned off on every OSD), the listing completes, and every byte still arrives.
#[test]
fn a_refused_listing_runs_out_its_time_bound_warns_once_and_the_round_still_completes() {
    let mut mc = Mc::new(3);
    mc.up();
    let objs = populate_pool4(&mut mc, 32);
    // armed before the round opens, so the listing's first batch is refused and its episode starts with it
    for o in &mc.osds {
        o.pg.store.mig_pgs_waits.set(1_000);
    }
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    // the stall: the knob re-armed every simulated second keeps every listing refused, its cursor still; the
    // simulated clock (run_for) runs 35 s past the episode's first refusal
    for _ in 0..35 {
        for o in &mc.osds {
            o.pg.store.mig_pgs_waits.set(1_000);
        }
        mc.run_for(Duration::from_secs(1));
    }
    let warns: Vec<usize> = mc
        .osds
        .iter()
        .map(|o| {
            o.logs
                .iter()
                .filter(|l| l.starts_with("WARNING TIMEOUT held-instance listing"))
                .count()
        })
        .collect();
    assert!(
        warns.iter().any(|w| *w > 0),
        "the no-progress bound of a refused listing never fired"
    );
    assert!(
        warns.iter().all(|w| *w <= 1),
        "a stalled listing WARNed more than once per episode: {warns:?}"
    );
    // the stall ends: the knob is turned off explicitly (the listing completes and the round moves every PG within
    // the run's time, not at the knob's drain cadence)
    for o in &mc.osds {
        o.pg.store.mig_pgs_waits.set(0);
    }
    mc.run_for(Duration::from_secs(30));
    assert!(
        mc.osds.iter().all(|o| !o.pg.dead),
        "a core stopped on a bounded listing"
    );
    assert!(
        mc.osds.iter().all(|o| o.pg.store.mig_pgs_waits.get() == 0),
        "a held-instance listing was still refused"
    );
    assert!(
        mc.osds.iter().map(|o| o.cl.mig.moved).sum::<u64>() > 0,
        "no PG moved"
    );
    assert_colocated(&mc, 5);
    verify_pool4(&mc, &objs, 32);
}

// ---------------------------------------------------------------- merge migration: headroom (near-full destination)

/// Fill the store shards of the merge targets of pool 4 (`seed < lo`, where the sources move to) with filler objects
/// in their collections until no 4 KiB user write fits above the data floor: a moving copy finds no room there.
fn fill_targets(mc: &mut Mc, lo: u32) -> Vec<(usize, SpgT, denc::types::Hobject)> {
    let targets: Vec<(usize, SpgT)> = mc
        .osds
        .iter()
        .enumerate()
        .flat_map(|(c, o)| o.pg.set.pgs().map(move |(s, _)| (c, *s)))
        .filter(|(_, s)| s.pgid.pool == 4 && s.pgid.seed < lo)
        .collect();
    let mut v = Vec::new();
    for (core, spg) in targets {
        let c = storeadapt::pg_coll(spg);
        for sz in [1usize << 20, 64 << 10, 4 << 10] {
            let data = vec![0x5a; sz];
            while mc.osds[core]
                .pg
                .store
                .with_store(|st| st.write_room(&c, sz as u64, 1))
            {
                let h = pool4_hobj(&format!("fill{}", v.len()), spg.pgid.seed);
                mc.osds[core].pg.store.with_store(|st| {
                    let mut t = store::obj::OTxn::new();
                    t.write(c, &storeadapt::gh(spg, &h), 0, &data);
                    st.commit(&store::Mounting::for_tests(), &t).unwrap();
                });
                v.push((core, spg, h));
            }
        }
    }
    assert!(!v.is_empty(), "nothing filled");
    v
}

fn unfill(mc: &mut Mc, fill: Vec<(usize, SpgT, denc::types::Hobject)>) {
    for (core, spg, h) in fill {
        mc.osds[core].pg.store.with_store(|st| {
            let mut t = store::obj::OTxn::new();
            t.remove(storeadapt::pg_coll(spg), &storeadapt::gh(spg, &h));
            st.commit(&store::Mounting::for_tests(), &t).unwrap();
        });
    }
}

fn deferred_visible(mc: &Mc) -> usize {
    let o = &mc.osds[0];
    for (c, o) in mc.osds.iter().enumerate() {
        assert!(
            !o.pg.dead,
            "core {c} stopped: {:?}",
            o.logs.iter().rev().take(8).collect::<Vec<_>>()
        );
    }
    let n = o.cl.mig.deferred.len();
    if n > 0 {
        assert!(
            o.os_alerts().contains_key("FLASHSTORE_PG_MOVE_DEFERRED"),
            "health warning"
        );
        let v = o.perf_dump(Some("flashstore_mig"), None);
        let get = |k: &str| v["flashstore_mig"][k].as_u64();
        assert_eq!(get("pgs_deferred"), Some(n as u64));
        assert!(get("moves_deferred").unwrap_or(0) >= n as u64);
    } else {
        assert!(!o.os_alerts().contains_key("FLASHSTORE_PG_MOVE_DEFERRED"));
    }
    n
}

/// Merge 32 -> 5 across 3 cores while the destination shards are full (adr 0031 am. 4): the moves are deferred (no
/// crash, nothing detached, warning + counters), a restart defers them again (boot never moves; the runtime retry finds
/// no room), freeing space lets the control core retry them; every byte survives.
fn merge_near_full(ec: bool) {
    let mut mc = Mc::new(3);
    mc.ec4 = ec;
    mc.up();
    let objs = populate_pool4(&mut mc, 96);
    let fill = fill_targets(&mut mc, 5);
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(3));
    assert_eq!(mc.osds.iter().map(|o| o.cl.mig.moved).sum::<u64>(), 0);
    let n = deferred_visible(&mc);
    assert!(n > 0, "no move deferred");
    assert_eq!(pool4_cores(&mc).len(), 32, "every PG still served");
    verify_pool4(&mc, &objs, 32);
    mc.restart();
    assert!(
        mc.osds[0]
            .logs
            .iter()
            .any(|l| l.contains("move deferred to a runtime retry")),
        "boot deferred the moves"
    );
    mc.run_for(Duration::from_secs(3));
    assert_eq!(deferred_visible(&mc), n);
    assert_eq!(pool4_cores(&mc).len(), 32, "every PG still served");
    verify_pool4(&mc, &objs, 32);
    unfill(&mut mc, fill);
    mc.run_for(Duration::from_secs(5));
    assert_eq!(deferred_visible(&mc), 0, "retried once room appeared");
    assert_colocated(&mc, 5);
    verify_pool4(&mc, &objs, 32);
    let m = pool4(&mc, 12, 12, 5, 5);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    assert_eq!(pool4_cores(&mc).len(), 5);
    verify_pool4(&mc, &objs, 5);
    mc.restart();
    verify_pool4(&mc, &objs, 5);
}

/// Stranded copies by core: `(core, spg)` of every instance the cores keep unloaded.
fn strands(mc: &Mc) -> Vec<(usize, SpgT)> {
    mc.osds
        .iter()
        .enumerate()
        .flat_map(|(c, o)| o.cl.mig.strands.iter().map(move |s| (c, *s)))
        .collect()
}

#[test]
fn stranded_source_waits_for_a_loaded_complete_target() {
    use peering::{PgStoreOps, StoreOp, StoreTxn};

    let mut mc = Mc::new(2);
    mc.deliver(pool4(&mc, 10, 10, 2, 1));
    let mut merge_map = pool4(&mc, 11, 10, 1, 1);
    // Hold the newly created primary in peering until the mon records up_thru for this interval.
    merge_map.osd_info[0].up_thru = 10;
    mc.deliver(merge_map);

    // Seed the unmerged source on the other core, with its pre-merge epoch.
    let source = SpgT {
        pgid: PgT::new(4, 1),
        shard: ShardId::NO_SHARD,
    };
    let target = PgT::new(4, 0);
    let target_core = mc.owner(target.pool, target.seed);
    let source_core = 1 - target_core;
    let store = &mc.osds[source_core].pg.store;
    store.place(source.pgid, source_core as u32);
    let mut info = pgwire::PgInfo::new(source);
    info.history = pgwire::PgHistory::new_pg(10, denc::types::UTime::new(1, 0));
    store
        .try_submit(
            &store::Mounting::for_tests(),
            source,
            &StoreTxn {
                ops: vec![
                    StoreOp::CreatePg,
                    StoreOp::PutInfo(Box::new(info)),
                    StoreOp::PutEpoch(10),
                ],
            },
        )
        .unwrap();
    let object = pool4_hobj("stranded-source", source.pgid.seed);
    let data = b"stranded data";
    store.with_store(|st| {
        let mut txn = store::obj::OTxn::new();
        txn.write(
            storeadapt::pg_coll(source),
            &storeadapt::gh(source, &object),
            0,
            data,
        );
        st.commit(&store::Mounting::for_tests(), &txn).unwrap();
    });

    mc.restart();
    assert_eq!(strands(&mc), vec![(source_core, source)]);
    assert_eq!(mc.osds[target_core].pg.set.core_of(target), target_core);
    assert!(!mc.osds[target_core].pg.set.holds(target));
    mc.osds[target_core].mig_tick();
    mc.settle();
    assert!(mc.osds[0].cl.mig.deferred.contains_key(&source.pgid));
    assert_copy_intact(&mc, source_core, source, &object, data);

    let spg = SpgT {
        pgid: target,
        shard: ShardId::NO_SHARD,
    };
    peer_notify(&mut mc, target_core, spg, 11);
    let pg = mc.osds[target_core].pg.set.pg(spg).unwrap();
    assert!(!pg.is_active(), "the empty target is still peering");
    assert_eq!(pg.info().last_backfill, Hobject::MAX());
    assert!(
        opexec::ObjView::ov_read(
            &mc.osds[target_core].pg.store,
            spg,
            &object,
            0,
            data.len() as u64
        )
        .is_err(),
        "the target has none of the stranded data"
    );
    mc.osds[target_core].mig_tick();
    mc.settle();
    assert!(
        mc.osds[0].cl.mig.deferred.contains_key(&source.pgid),
        "the empty target must not obsolete the stranded source"
    );
    assert_copy_intact(&mc, source_core, source, &object, data);

    let mut deleted = pool4(&mc, 12, 10, 1, 1);
    deleted.pools.remove(&4);
    mc.deliver(deleted);
    mc.run_for(Duration::from_secs(5));
    assert!(!mc.osds[0].cl.mig.deferred.contains_key(&source.pgid));
    assert!(!mc.osds[source_core].pg.store.list_pgs().contains(&source));
}

/// The objects of `objs` that belong to a stranded source (at 32 PGs) still have every byte in its unloaded copy; the
/// others are in the merged PGs (at 5).
fn verify_stranded(mc: &Mc, objs: &[(String, u32, Vec<u8>)]) {
    let st = strands(mc);
    let mut in_strands = 0;
    for (name, hash, data) in objs {
        let seed = pgwire::pgmath::object_pg(*hash, 32);
        let Some(&(core, spg)) = st.iter().find(|(_, s)| s.pgid == PgT::new(4, seed)) else {
            verify_pool4(mc, &[(name.clone(), *hash, data.clone())], 5);
            continue;
        };
        in_strands += 1;
        let got = opexec::ObjView::ov_read(
            &mc.osds[core].pg.store,
            spg,
            &pool4_hobj(name, *hash),
            0,
            data.len() as u64,
        )
        .unwrap_or_else(|e| panic!("object {name} missing in stranded {spg} on core {core}: {e}"));
        assert!(
            got == *data,
            "object {name} in stranded {spg}: bytes differ"
        );
    }
    assert!(in_strands > 0, "no object in a stranded copy");
}

/// Every merged PG that lacks a stranded source is incomplete (`last_backfill` MIN): it never serves or peers as
/// complete.
fn assert_strand_targets_incomplete(mc: &Mc) {
    let st = strands(mc);
    assert!(!st.is_empty());
    for (_, s) in &st {
        let t = PgT::new(4, pgwire::pgmath::merge_target(s.pgid.seed, 5));
        let core = mc.osds[0].pg.set.core_of(t);
        let inst: Vec<_> = mc.osds[core]
            .pg
            .set
            .pgs()
            .filter(|(k, _)| k.pgid == t)
            .collect();
        assert!(!inst.is_empty(), "merged pg {t} on core {core}");
        for (k, p) in inst {
            assert_ne!(
                p.info().last_backfill,
                denc::types::Hobject::MAX(),
                "{k} lacks stranded {s} but claims to be complete"
            );
        }
    }
}

/// Merge 32 -> 5 completed by the map while the destination shards are full (a non-primary member does not gate it;
/// adr 0031 am. 5): the sources are stranded: unloaded, kept, never a second target instance; every merged PG that
/// lacks a stranded source is incomplete (its peers backfill it). A stranded copy is never moved, not even with room
/// again; it is deleted once obsolete (the merged PG complete again: reported by the target's core) or with its pool.
fn merge_completed_near_full(ec: bool) {
    let mut mc = Mc::new(3);
    mc.ec4 = ec;
    mc.up();
    let objs = populate_pool4(&mut mc, 96);
    let fill = fill_targets(&mut mc, 5);
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(3));
    let n = deferred_visible(&mc);
    assert!(n > 0, "no move deferred");
    mc.deliver(pool4(&mc, 12, 10, 5, 5));
    mc.run_for(Duration::from_secs(3));
    assert!(
        mc.osds
            .iter()
            .any(|o| o.logs.iter().any(|l| l.contains("before it can move"))),
        "sources stranded"
    );
    let check = |mc: &Mc| {
        assert_eq!(
            pool4_cores(mc).len(),
            5,
            "no PG on two cores, no second target"
        );
        let pgs: BTreeSet<PgT> = strands(mc).iter().map(|s| s.1.pgid).collect();
        assert_eq!(pgs.len(), n, "every deferred source stranded");
        assert_eq!(deferred_visible(mc), n);
        verify_stranded(mc, &objs);
        assert_strand_targets_incomplete(mc);
    };
    check(&mc);
    mc.restart();
    mc.run_for(Duration::from_secs(2));
    check(&mc);
    // room again: a stranded copy never moves (it would overwrite what the merged PG got since)
    unfill(&mut mc, fill);
    mc.run_for(Duration::from_secs(5));
    assert_eq!(mc.osds.iter().map(|o| o.cl.mig.moved).sum::<u64>(), 0);
    check(&mc);
    // the target's core found the merged PG complete: the holder deletes the copy
    let first = strands(&mc)[0];
    mc.osds[0].on_mig_obsolete(first.1.pgid);
    mc.run_for(Duration::from_secs(1));
    assert!(
        !peering::PgStoreOps::list_pgs(&mc.osds[first.0].pg.store).contains(&first.1),
        "obsolete copy deleted"
    );
    assert_eq!(deferred_visible(&mc), n - 1);
    assert!(strands(&mc).iter().all(|s| s.1.pgid != first.1.pgid));
    // the pool goes: every stranded copy with it
    let mut m = pool4(&mc, 13, 10, 5, 5);
    m.pools.remove(&4);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(5));
    assert_eq!(deferred_visible(&mc), 0);
    assert!(strands(&mc).is_empty(), "{:?}", strands(&mc));
}

/// The destination runs out of room in the middle of the copies after all (headroom estimate short): the import is
/// undone (nothing adopted, the half copy deleted, placement restored), the source serves its untouched copy again,
/// the move is deferred and retried; never a store failure, every byte kept (adr 0031 am. 5).
fn merge_import_nospace(ec: bool) {
    let mut mc = Mc::new(3);
    mc.ec4 = ec;
    mc.up();
    let objs = populate_pool4(&mut mc, 96);
    for o in &mc.osds {
        o.pg.store.import_nospace_after.set(Some(1));
    }
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(3));
    for (c, o) in mc.osds.iter().enumerate() {
        assert!(!o.pg.dead, "core {c} stopped");
    }
    assert!(
        mc.osds
            .iter()
            .any(|o| o.logs.iter().any(|l| l.contains("import undone"))),
        "no import ran out of room"
    );
    assert!(
        mc.osds
            .iter()
            .any(|o| o.logs.iter().any(|l| l.contains("move undone, deferred"))),
        "source not told"
    );
    assert!(mc.osds[0].cl.mig.deferrals > 0);
    // the refusal was one-shot: the retries found room
    mc.run_for(Duration::from_secs(3));
    assert_eq!(deferred_visible(&mc), 0);
    assert_colocated(&mc, 5);
    verify_pool4(&mc, &objs, 32);
    mc.restart();
    assert_eq!(pool4_cores(&mc).len(), 32, "every PG came back, none twice");
    verify_pool4(&mc, &objs, 32);
    let m = pool4(&mc, 12, 12, 5, 5);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    assert_eq!(pool4_cores(&mc).len(), 5);
    verify_pool4(&mc, &objs, 5);
}

/// Queue filler objects (256 KiB, then 16 KiB, then 4 KiB) into collection `c` of `core`'s store (the elastic path:
/// the shard borrows from the shared pool through the owner core) until the store refuses them with NoSpace; returns
/// the filler objects.
fn fill_queued(
    mc: &mut Mc,
    core: usize,
    c: denc::types::CollT,
    tag: &str,
) -> Vec<denc::types::Ghobject> {
    let denc::types::CollT::Pg(spg) = c else {
        unreachable!()
    };
    let mut v = Vec::new();
    for sz in [256usize << 10, 16 << 10, 4 << 10] {
        let data = vec![0xa5u8; sz];
        loop {
            assert!(v.len() < 100_000, "never full");
            let i = v.len();
            let o = storeadapt::gh(spg, &pool4_hobj(&format!("{tag}{i}"), spg.pgid.seed));
            let mut t = store::obj::OTxn::new();
            t.write(c, &o, 0, &data);
            match mc.osds[core]
                .pg
                .store
                .with_store(|s| s.queue(&t, 7_000_000 + i as u64))
            {
                Ok(_) => {}
                Err(store::obj::ObjError::NoSpace) => break,
                Err(e) => panic!("filler {tag}{i}: {e:?}"),
            }
            mc.settle();
            let mut errs = Vec::new();
            mc.osds[core]
                .pg
                .store
                .with_store(|s| s.take_queue_errors(&mut errs));
            if let Some((_, e)) = errs.first() {
                assert_eq!(*e, store::obj::ObjError::NoSpace, "filler {tag}{i}");
                break;
            }
            v.push(o);
        }
    }
    v
}

/// Gate (b) on the elastic store: the merge targets' shards borrowed the shared pool dry and are full: the merge moves
/// are deferred (warning, counters, no stop), also across a restart; space freed on the targets' shards lets the
/// control core retry them; every byte survives. (Borrowing for a deferred move: store test
/// `mig_want_borrows_until_the_copy_fits`.)
fn merge_pool_exhausted(ec: bool) {
    let mut mc = Mc::with_pool(0, 3, S, 2048, true);
    mc.ec4 = ec;
    mc.up();
    let objs = populate_pool4(&mut mc, 96);
    let targets: Vec<(usize, SpgT)> = mc
        .osds
        .iter()
        .enumerate()
        .flat_map(|(c, o)| o.pg.set.pgs().map(move |(s, _)| (c, *s)))
        .filter(|(_, s)| s.pgid.pool == 4 && s.pgid.seed < 5)
        .collect();
    let mut fill = Vec::new();
    for (core, spg) in &targets {
        let c = storeadapt::pg_coll(*spg);
        fill.extend(
            fill_queued(&mut mc, *core, c, "fill")
                .into_iter()
                .map(|o| (*core, c, o)),
        );
    }
    let free = mc.osds[0]
        .pg
        .store
        .with_store(|s| s.lending().unwrap().free_chunks());
    assert_eq!(free, 0, "pool exhausted");
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(3));
    assert_eq!(mc.osds.iter().map(|o| o.cl.mig.moved).sum::<u64>(), 0);
    let n = deferred_visible(&mc);
    assert!(n > 0, "no move deferred");
    verify_pool4(&mc, &objs, 32);
    mc.restart();
    assert_eq!(deferred_visible(&mc), n);
    verify_pool4(&mc, &objs, 32);
    for (i, (core, c, o)) in fill.iter().enumerate() {
        let mut t = store::obj::OTxn::new();
        t.remove(*c, o);
        mc.osds[*core]
            .pg
            .store
            .with_store(|s| s.queue(&t, 8_000_000 + i as u64))
            .unwrap();
        mc.settle();
    }
    mc.run_for(Duration::from_secs(5));
    assert_eq!(deferred_visible(&mc), 0, "retried once room appeared");
    assert_colocated(&mc, 5);
    verify_pool4(&mc, &objs, 32);
    let m = pool4(&mc, 12, 12, 5, 5);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    assert_eq!(pool4_cores(&mc).len(), 5);
    verify_pool4(&mc, &objs, 5);
    mc.restart();
    verify_pool4(&mc, &objs, 5);
}

#[test]
fn ec_merge_pool_exhausted_defers_and_keeps_every_byte() {
    merge_pool_exhausted(true);
}

#[test]
fn replicated_merge_pool_exhausted_defers_and_keeps_every_byte() {
    merge_pool_exhausted(false);
}

#[test]
fn ec_merge_near_full_defers_and_keeps_every_byte() {
    merge_near_full(true);
}

#[test]
fn replicated_merge_near_full_defers_and_keeps_every_byte() {
    merge_near_full(false);
}

#[test]
fn ec_merge_completed_near_full_strands_never_absorbs() {
    merge_completed_near_full(true);
}

#[test]
fn replicated_merge_completed_near_full_strands_never_absorbs() {
    merge_completed_near_full(false);
}

#[test]
fn ec_merge_import_nospace_undoes_and_defers() {
    merge_import_nospace(true);
}

#[test]
fn replicated_merge_import_nospace_undoes_and_defers() {
    merge_import_nospace(false);
}

/// Client writes leave `_info` alone (perf-w4k, `Pg::info_adv`): after a crash the reloaded PG info is rebuilt from the log
/// (last_update = head, last_complete, last_user_version, log_tail) and the next write continues the versions.
#[test]
fn info_lagging_the_log_is_rebuilt_at_load() {
    let mut mc = Mc::new(1);
    mc.up();
    write_read_all(&mut mc, 4, "lag", 40, 1);
    let state = |mc: &Mc| -> Vec<(
        SpgT,
        denc::types::Eversion,
        denc::types::Eversion,
        u64,
        denc::types::Eversion,
    )> {
        let mut v: Vec<_> = mc.osds[0]
            .pg
            .set
            .pgs()
            .map(|(s, p)| {
                (
                    *s,
                    p.info().last_update,
                    p.info().last_complete,
                    p.info().last_user_version,
                    p.log().head(),
                )
            })
            .collect();
        v.sort_by_key(|x| x.0);
        v
    };
    let before = state(&mc);
    assert!(
        before
            .iter()
            .any(|x| x.1 > denc::types::Eversion::default())
    );
    for x in &before {
        assert_eq!(
            (x.1, x.2),
            (x.4, x.4),
            "in memory: info follows the log head"
        );
    }
    mc.restart();
    mc.deliver(mc.map(12, 12));
    mc.run_for(Duration::from_secs(3));
    let after = state(&mc);
    for (b, a) in before.iter().zip(&after) {
        assert_eq!(b.0, a.0);
        assert!(a.1 >= b.1 && a.4 >= b.4, "{:?} -> {:?}", b, a);
        assert_eq!(
            a.2, a.1,
            "last_complete follows last_update with nothing missing"
        );
        assert!(a.3 >= b.3, "last_user_version never goes back");
    }
    // writes go on from there
    write_read_all(&mut mc, 4, "lag2", 8, 100);
}

#[test]
fn restart_reloads_every_cores_pgs() {
    let mut mc = Mc::new(4);
    mc.up();
    write_read_all(&mut mc, 1, "obj", 64, 1);
    let before = mc.pgs();
    mc.restart();
    // PGs came back from the per-core stores before any map arrived on this run
    assert_eq!(mc.pgs(), before, "log: {:?}", mc.osds[1].logs);
    // the mon marks us up again: new epoch, new up_from
    let m = mc.map(12, 12);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    assert!(mc.osds.iter().all(|o| o.state == State::Active));
    for o in &mc.osds {
        for (spg, s) in o.pg.set.pg_states() {
            assert!(s.contains("active"), "{spg} {s}");
        }
    }
    // data written before the restart is served by the right cores
    let clients: Vec<u64> = (0..mc.n).map(|c| mc.client(c)).collect();
    for i in 0..64usize {
        let c = (i + 2) % mc.n;
        let op = mc.op(1, &format!("obj{i}"), vec![OsdOp::read(0, 4096 + i as u64)]);
        let r = mc.call(c, clients[c], i as u64, op);
        assert_eq!(r.len(), 1, "read {i}");
        assert_eq!(r[0].1.ops[0].outdata, vec![(i % 251) as u8; 4096 + i]);
    }
}

#[test]
fn control_plane_stays_on_core_0() {
    let mut mc = Mc::new(4);
    mc.up();
    // aggregated numbers: 64 PGs, all primary (size 1), none of them lost in the per-core split
    assert_eq!(mc.osds[0].pg_num_pgs(), 64);
    let (lce, pgs) = mc.osds[0].pg_collect();
    assert_eq!(pgs.len(), 64);
    assert!(lce <= 10);
    assert_eq!(mc.osds[0].pg_role_counts(), (64, 64, 0));
    assert!(mc.osds[0].workers_reported());
    // capacity: the sum of all cores' shards, not core 0's alone
    let total = mc.osds[0].statfs_all().total;
    let own = crate::meta::MetaStore::statfs(mc.osds[0].store.as_ref().unwrap()).total;
    assert!(total > own * 3, "{total} vs {own}");
    // a tell command arriving on a worker core is answered by core 0 over the worker's connection
    let cl = mc.client(2);
    mc.osds[2]
        .links
        .get_mut(&cl)
        .unwrap()
        .auth
        .borrow_mut()
        .caps = Some("allow *".into());
    let cmd = messages::MCommand {
        fsid: mc.fsid,
        cmd: vec![r#"{"prefix":"version"}"#.into()],
        data: vec![].into(),
    };
    mc.osds[2].on_link_message(cl, crate::osd::Purpose::Accepted, 77, cmd.into());
    mc.settle();
    let out = std::mem::take(&mut mc.osds[2].t.out);
    let reply = out
        .iter()
        .find(|f| f.0 == cl && f.2.0 == 98)
        .unwrap_or_else(|| panic!("no MCommandReply on the worker link: {out:?}"));
    assert_eq!(reply.1, 77);
}

/// CEPH_MSG_PING (decoded as MPing) from a client: dropped like classic does, no reply and no "unhandled" log line
/// (lab case 23 logged one every 5 s).
#[test]
fn a_client_ping_is_dropped_quietly() {
    let mut mc = Mc::new(2);
    mc.up();
    let cl = mc.client(1);
    while mc.osds[1].poll_log().is_some() {}
    mc.osds[1].on_link_message(
        cl,
        crate::osd::Purpose::Accepted,
        5,
        messages::MPing::default().into(),
    );
    mc.settle();
    let logs: Vec<String> = std::iter::from_fn(|| mc.osds[1].poll_log().map(|l| l.text)).collect();
    assert!(!logs.iter().any(|l| l.contains("unhandled")), "{logs:?}");
    assert!(!mc.osds[1].t.out.iter().any(|f| f.0 == cl), "no reply");
}

/// Open question 13d, worker path: a PG of a worker core created from a Notify stamped far below the kept maps asks the
/// control core for the stored maps (`OldMapsReq` -> `OldMaps`) and replays every interval since the sender's epoch.
/// Maps keep arriving while the request is outstanding: the worker must not trim the maps the answer ends at.
#[test]
fn worker_creates_pg_from_an_old_message_via_the_control_cores_maps() {
    const SENT: u32 = 15;
    let mut mc = Mc::new(2);
    // pool 1: size 2 in [40, 60), else 1 (only osd.0 is up: the mapping stays [0], the size changes are the intervals)
    let sized = |mc: &Mc, e: u32| {
        let mut m = mc.map(e, 10);
        m.pools.get_mut(&1).unwrap().size = if (40..60).contains(&e) { 2 } else { 1 };
        m
    };
    for e in 10..=100 {
        let m = sized(&mc, e);
        mc.deliver(m);
    }
    let n = mc.osds[0].osdmap().unwrap().pool(1).unwrap().pg_num;
    let seed = (0..n)
        .find(|s| mc.owner(1, *s) == 1)
        .expect("a PG of core 1");
    let spg = SpgT {
        pgid: PgT::new(1, seed),
        shard: denc::types::ShardId::NO_SHARD,
    };
    let mut info = pgwire::PgInfo::dne(spg);
    info.history = pgwire::PgHistory::new_pg(12, denc::types::UTime::new(1, 0));
    let notify = pgwire::MOSDPGNotify2 {
        spgid: spg,
        notify: pgwire::PgNotify {
            query_epoch: SENT,
            epoch_sent: SENT,
            info,
            to: denc::types::ShardId::NO_SHARD,
            from: denc::types::ShardId::NO_SHARD,
            past_intervals: pgwire::PastIntervals::default(),
            pg_features: 0,
        },
    };
    let (ty, ver, _c, segs) = peering::Body::Peering(notify.into())
        .encode(u64::MAX)
        .unwrap();
    mc.delay = Some(|_, m| matches!(m, XMsg::OldMapsReq { .. }));
    // osd.1 speaks on a cluster link of core 0, which forwards to the owner (core 1)
    let t = mc.t;
    let ip = [10, 1, 0, 5];
    let link = mc.osds[0].on_accept(Listener::Cluster, crate::osd::sock4(ip, 41000), t);
    mc.osds[0].links.get_mut(&link).unwrap().peer = Some(msgr2::PeerInfo {
        name: EntityName::osd(1),
        addrs: addr(ip, 6801, 556),
        features: u64::MAX,
        lossy: false,
        resumed: false,
        global_id: 1,
        auth_name: None,
    });
    mc.osds[0].set_now(t);
    mc.osds[0].on_unknown_message(link, 1, ty, ver, &segs);
    mc.settle();
    assert!(
        mc.delayed.iter().any(|(src, dst, m)| *src == 1
            && *dst == 0
            && matches!(m, XMsg::OldMapsReq { from: SENT, .. })),
        "core 1 asks core 0 for the stored maps"
    );
    assert!(
        mc.osds[1].pg.set.pg(spg).is_none(),
        "parked, not created on a newer map"
    );
    // 40 more epochs while the request is held: the worker's cache would otherwise drop everything below 90
    for e in 101..=140 {
        let m = sized(&mc, e);
        mc.deliver(m);
    }
    mc.release_delayed();
    let pg = mc.osds[1]
        .pg
        .set
        .pg(spg)
        .expect("created on core 1 from the stored start map");
    assert_eq!(pg.map_epoch(), 140);
    assert_eq!(
        pg.info().history.same_interval_since,
        60,
        "every interval replayed (40, 60), none hidden by a gap"
    );
    let (lo, _) = pg.past_intervals().bounds();
    assert!(
        lo <= SENT,
        "past intervals reach back to the sender's epoch, from {lo}"
    );
    assert!(
        mc.osds[0].pg.set.pg(spg).is_none(),
        "nothing on the control core"
    );
}

/// OSD-1 (rev5): a worker core that has not sent its first stats report yet has PG epochs the control core cannot
/// know. The map trim must then not run at all — also not for the operator's `trim stale osdmaps` — else a mon bound
/// far above the worker's epoch deletes the maps its boot load asks for. The worker's report resumes the trim.
#[test]
fn trim_keeps_the_maps_a_worker_without_stats_needs() {
    let mut mc = Mc::new(2);
    // the worker's stats never reach the control core: it is still booting after a long outage, its epochs unknown
    mc.lose = Some(|dst, m| dst == 0 && matches!(m, XMsg::Stats(_)));
    mc.restart();
    assert!(
        mc.osds[0].cl.stats[1].is_none(),
        "the worker has not reported"
    );
    for e in 40..=100 {
        mc.deliver(mc.map(e, 40));
    }
    let n = mc.osds[0].osdmap().unwrap().pool(1).unwrap().pg_num;
    let seed = (0..n)
        .find(|s| mc.owner(1, *s) == 1)
        .expect("a PG of core 1");
    mc.create_pgs_at(1, [seed], 100, 100);
    for e in 101..=110 {
        mc.deliver(mc.map(e, 40));
    }
    let e_pg = mc.osds[1].pg.set.min_pg_epoch().expect("the worker's PG");
    assert!(e_pg >= 64, "above the trim's batching threshold: {e_pg}");
    // a booting worker asks for the stored maps from its `lo` up (here the whole history is still stored)
    const LO: u32 = 40;
    let stored = |mc: &mut Mc, from: u32| -> Vec<u32> {
        mc.osds[0]
            .pg_load_maps(from, 111)
            .iter()
            .map(|m| m.epoch)
            .collect()
    };
    assert_eq!(stored(&mut mc, LO), (LO..=110).collect::<Vec<u32>>());
    // the worker has not caught up with the newest map yet (like a booting one), its maps stay parked on the way
    mc.delay = Some(|dst, m| dst == 1 && matches!(m, XMsg::Map(_)));
    // the mon's trim bound jumps far above the worker's epoch (the maps of the outage are still stored here)
    mc.deliver_with_trim_bound(mc.map(111, 40), 120);
    assert_eq!(
        stored(&mut mc, LO),
        (LO..=111).collect::<Vec<u32>>(),
        "the maps a booting worker asks for survive while it has not reported (worker PG at {e_pg})"
    );
    let oldest = |mc: &Mc| mc.osds[0].sb.mapc.keys().next().copied();
    assert_eq!(
        oldest(&mc),
        Some(LO),
        "nothing trimmed while a core has not reported"
    );
    // the operator's forced trim refuses in the same state
    let got = std::rc::Rc::new(std::cell::Cell::new(Some(0)));
    let g = got.clone();
    mc.osds[0]
        .trim_maps_inner(true, move |_, oldest| g.set(oldest))
        .unwrap();
    assert_eq!(got.get(), None);
    assert_eq!(oldest(&mc), Some(LO), "the forced trim refused too");
    // the worker reports: its epochs bound the trim now, and the stale maps go
    mc.lose = None;
    mc.osds[1].push_stats();
    mc.settle();
    assert_eq!(
        mc.osds[0].cl.stats[1].as_ref().unwrap().min_epoch,
        Some(e_pg)
    );
    assert_eq!(
        oldest(&mc),
        Some(e_pg),
        "the maps below the worker's epoch are trimmed now"
    );
    assert_eq!(stored(&mut mc, e_pg), (e_pg..=111).collect::<Vec<u32>>());
}

/// A worker's core map runs ahead of its PG set while the control core's gate for the new epoch is in flight. An op of
/// the new epoch that arrives in that window waits for the PG set like the earlier parked one: it never runs against
/// the older map and never overtakes a parked op of its client (ceph_test_rados "finished tid 1 when last_acked_tid
/// was 5" under the knet build, ecbad case 20).
#[test]
fn new_epoch_ops_wait_for_the_pg_set_in_order() {
    let mut mc = Mc::new(2);
    mc.up();
    let name = (0..)
        .map(|i| format!("ord{i}"))
        .find(|n| {
            let op = mc.op(1, n, vec![OsdOp::writefull(vec![1])]);
            mc.owner(1, op.pgid.pgid.seed) == 1
        })
        .unwrap();
    let cl = mc.client(1);
    mc.delay = Some(|dst, m| dst == 1 && matches!(m, XMsg::Map(_) | XMsg::Gate { .. }));
    let m = mc.map(11, 10);
    mc.deliver(m);
    assert_eq!(mc.osds[1].epoch(), 10);
    // A: newer than core 1's map, parked
    let a = mc.op(1, &name, vec![OsdOp::writefull(vec![1; 4096])]);
    assert_eq!(a.osdmap_epoch, 11);
    assert!(mc.call(1, cl, 1, a).is_empty(), "A waits for the map");
    // the map reaches core 1, the control core's gate decision not yet: core map 11, PG set 10
    let (maps, gates): (Vec<_>, Vec<_>) = std::mem::take(&mut mc.delayed)
        .into_iter()
        .partition(|(_, _, m)| matches!(m, XMsg::Map(_)));
    mc.delayed = gates;
    assert!(!maps.is_empty() && !mc.delayed.is_empty());
    let t = mc.t;
    for (from, dst, m) in maps {
        mc.osds[dst].on_xmsg(from, m, t);
    }
    mc.settle();
    assert_eq!(mc.osds[1].epoch(), 11);
    assert_eq!(mc.osds[1].pg.set.epoch(), 10);
    // B: same client, same object, sent after A
    let b = mc.op(1, &name, vec![OsdOp::writefull(vec![2; 4096])]);
    let early = mc.call(1, cl, 2, b);
    assert!(
        early.is_empty(),
        "B ran on PG set epoch 10 ahead of parked A: {early:?}"
    );
    mc.release_delayed();
    let r = mc.replies(1, cl);
    let tids: Vec<u64> = r.iter().map(|(t, _)| *t).collect();
    assert_eq!(tids, vec![1, 2], "{r:?}");
    assert!(r.iter().all(|(_, x)| x.result == 0), "{r:?}");
    assert!(r[0].1.replay_version < r[1].1.replay_version, "{r:?}");
}

/// OSD-1: a client ahead of our map is never dropped for a full parked list. 5000 4 KiB ops (far above the old 4096
/// count bound) wait on one core; each holds its ingress reservation, so the input window is the bound (the sockets
/// pause) and nothing is discarded - the client re-sends nothing, an unanswerable op would hang.
#[test]
fn parked_ops_are_never_dropped_for_a_full_list() {
    let mut mc = Mc::new(1);
    mc.up();
    let link = mc.client(0);
    let epoch = mc.osds[0].epoch() + 1;
    let gate = mc.osds[0].cl.ingress.frame_gate(0);
    let total = 5000u64;
    let t = mc.t;
    mc.osds[0].set_now(t);
    for tid in 1..=total {
        let mut op = mc.op(1, "parked", vec![OsdOp::read(0, 4096)]);
        op.osdmap_epoch = epoch;
        let mut wait = None;
        op.ingress.0 = gate.admit(4096, false, &mut wait, t.as_nanos() as u64);
        assert!(op.ingress.0.is_some(), "admitted through the frame window");
        mc.osds[0].admit_client_op(link, tid, op, 4096);
    }
    assert_eq!(mc.osds[0].pg_parked_len() as u64, total, "all wait");
    // the map arrives: every parked op runs and is answered
    mc.deliver(mc.map(epoch, 10));
    let mut tids: Vec<u64> = mc.replies(0, link).into_iter().map(|(t, _)| t).collect();
    tids.sort_unstable();
    assert_eq!(tids, (1..=total).collect::<Vec<_>>(), "every op answered");
    assert!(
        !mc.osds[0].pg.c.dropped_ops.contains_key("park list full"),
        "{:?}",
        mc.osds[0].pg.c.dropped_ops
    );
}

#[test]
fn stale_client_gets_maps_on_its_own_core() {
    let mut mc = Mc::new(4);
    mc.up();
    let m = mc.map(11, 10);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(1));
    let cl = mc.client(1);
    let mut op = mc.op(1, "x", vec![OsdOp::stat()]);
    op.osdmap_epoch = 9; // the client lags
    let pg = op.pgid;
    let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
    mc.osds[1].on_unknown_message(cl, 5, ty, ver, &segs);
    mc.settle();
    let out = std::mem::take(&mut mc.osds[1].t.out);
    // exactly one MOSDMap (type 41) for the client, produced on core 1 whichever core owns the PG
    let maps = out.iter().filter(|f| f.0 == cl && f.2.0 == 41).count();
    assert_eq!(
        maps,
        1,
        "pg {pg:?} owner {}: {out:?}",
        mc.owner(1, pg.pgid.seed)
    );
}

/// OSD-2: after a map change, sharing it with a client is a memory read on every core, the control core included. Its
/// `cl.recent` keeps the blobs it ingested, so the event loop that also serves the mon session and heartbeats never
/// stats and reads the meta store per client and epoch.
#[test]
fn map_sharing_does_not_read_the_store() {
    let mut mc = Mc::new(2);
    mc.up();
    let a = mc.client(0);
    let b = mc.client(0);
    let e = mc.osds[0].epoch() + 1;
    mc.deliver(mc.map(e, 10));
    mc.osds[0].t.map_reads.set(0);
    let before = mc.osds[0].t.out.len();
    for link in [a, b] {
        mc.osds[0].pg_share_map(link, e - 1);
    }
    let ty = <MOSDMap as messages::Message>::MSG_TYPE;
    let shared = mc.osds[0].t.out[before..]
        .iter()
        .filter(|f| f.2.0 == ty && (f.0 == a || f.0 == b))
        .count();
    assert_eq!(
        shared, 2,
        "both clients get the map: {:?}",
        mc.osds[0].t.out
    );
    assert_eq!(
        mc.osds[0].t.map_reads.get(),
        0,
        "the share read the meta store"
    );
}

#[test]
fn client_ops_cross_cores() {
    let mut mc = Mc::new(4);
    mc.up();
    write_read_all(&mut mc, 1, "obj", 96, 1);
    // ops were really forwarded: every core received ops for PGs of its own from other cores
    let fwd: Vec<u64> = mc.osds.iter().map(|o| o.cl.fwd_ops).collect();
    assert!(fwd.iter().all(|f| *f > 0), "{fwd:?}");
}

/// adr 0059 am. 1: a pool with `compression_mode` is served and the operator is told once that its chunks are compressed.
#[test]
fn pool_compression_mode_is_noted_once() {
    let mut mc = Mc::new(2);
    mc.up();
    let n = mc.osds[0].osdmap().unwrap().pool(1).unwrap().pg_num;
    let mut m = with_pg_num(&mc, 11, 1, n);
    m.pools
        .get_mut(&1)
        .unwrap()
        .opts
        .0
        .insert(6, osdmap::pool::OptVal::Str("aggressive".into()));
    mc.deliver(m);
    let m = with_pg_num(&mc, 12, 1, n);
    let mut m2 = m;
    m2.pools
        .get_mut(&1)
        .unwrap()
        .opts
        .0
        .insert(6, osdmap::pool::OptVal::Str("aggressive".into()));
    mc.deliver(m2);
    let notes = mc.osds[0]
        .logs
        .iter()
        .filter(|l| l.contains("compression_mode aggressive algorithm snappy"))
        .count();
    assert_eq!(notes, 1, "once per pool and mode: {:?}", mc.osds[0].logs);
    // a changed mode is noted again, and exactly once (the recorded mode follows the change)
    for epoch in [13, 14] {
        let mut m = with_pg_num(&mc, epoch, 1, n);
        m.pools
            .get_mut(&1)
            .unwrap()
            .opts
            .0
            .insert(6, osdmap::pool::OptVal::Str("force".into()));
        mc.deliver(m);
    }
    let forced = mc.osds[0]
        .logs
        .iter()
        .filter(|l| l.contains("compression_mode force algorithm snappy"))
        .count();
    assert_eq!(forced, 1, "once per change: {:?}", mc.osds[0].logs);
    let cl = mc.client(0);
    let op = mc.op(1, "c", vec![OsdOp::writefull(vec![7; 8192])]);
    assert_eq!(mc.call(0, cl, 1, op)[0].1.result, 0);
}

/// adr 0059 am. 1: a pool without its own `compression_*` options follows `bluestore_compression_*`; the OSD-wide
/// statfs and the `bluestore` perf counters show what was compressed.
#[test]
fn osd_compression_defaults_statfs_and_perf() {
    let mut mc = Mc::new(2);
    mc.up();
    for o in &mut mc.osds {
        o.conf
            .set(
                crate::config::Level::Override,
                "bluestore_compression_mode",
                "force",
            )
            .unwrap();
        o.conf
            .set(
                crate::config::Level::Override,
                "bluestore_compression_algorithm",
                "lz4",
            )
            .unwrap();
        o.conf_changed();
    }
    mc.settle();
    let cl = mc.client(0);
    let data: Vec<u8> = (0..65536usize).map(|i| (i / 64 % 7) as u8).collect();
    let mut tid = 0;
    for i in 0..4 {
        tid += 1;
        let op = mc.op(1, &format!("comp{i}"), vec![OsdOp::writefull(data.clone())]);
        assert_eq!(mc.call(0, cl, tid, op)[0].1.result, 0);
    }
    mc.settle();
    let sf = mc.osds[0].statfs_all();
    assert!(
        sf.data_compressed > 0 && sf.data_compressed_original > sf.data_compressed,
        "{sf:?}"
    );
    let c = mc.osds[0].counters_now();
    assert!(c["bluestore.compress_success_count"].1.value > 0, "{c:?}");
    assert!(c["bluestore.compressed_original"].1.value > 0);
}

/// Pool option keys 9/10 are max/min respectively; use unequal bounds and prove compression runs.
#[test]
fn pool_compression_blob_bounds_follow_wire_option_keys() {
    let mut mc = Mc::new(2);
    mc.up();
    let n = mc.osds[0].osdmap().unwrap().pool(1).unwrap().pg_num;
    let mut m = with_pg_num(&mc, 11, 1, n);
    let opts = &mut m.pools.get_mut(&1).unwrap().opts.0;
    use osdmap::pool::OptVal;
    opts.insert(6, OptVal::Str("force".into()));
    opts.insert(9, OptVal::Int(65536));
    opts.insert(10, OptVal::Int(8192));
    mc.deliver(m);
    let cl = mc.client(0);
    let data: Vec<u8> = (0..65536usize).map(|i| (i / 64 % 7) as u8).collect();
    let op = mc.op(1, "pool-comp-bounds", vec![OsdOp::writefull(data)]);
    assert_eq!(mc.call(0, cl, 1, op)[0].1.result, 0);
    mc.settle();
    let successes: u64 = mc
        .osds
        .iter()
        .map(|o| o.counters_now()["bluestore.compress_success_count"].1.value)
        .sum();
    assert!(successes > 0, "no core compressed the write");
    let originals: u64 = mc
        .osds
        .iter()
        .map(|o| o.counters_now()["bluestore.compressed_original"].1.value)
        .sum();
    let compressed: u64 = mc
        .osds
        .iter()
        .map(|o| o.counters_now()["bluestore.compressed"].1.value)
        .sum();
    assert!(originals > compressed && compressed > 0);
}

/// FlashStore keeps its fixed checksum format, but must disclose unsupported pool overrides.
#[test]
fn pool_checksum_override_is_warned_on_change() {
    let mut mc = Mc::new(2);
    mc.up();
    let n = mc.osds[0].osdmap().unwrap().pool(1).unwrap().pg_num;
    for (epoch, value) in [
        (11, Some(3)),
        (12, Some(3)),
        (13, Some(4)),
        (14, Some(1)),
        (15, None),
        (16, Some(1)),
    ] {
        let mut m = with_pg_num(&mc, epoch, 1, n);
        let opts = &mut m.pools.get_mut(&1).unwrap().opts.0;
        opts.remove(&11);
        if let Some(value) = value {
            opts.insert(11, osdmap::pool::OptVal::Int(value));
        }
        mc.deliver(m);
    }
    let warnings: Vec<_> = mc.osds[0]
        .logs
        .iter()
        .filter(|l| l.contains("WARNING pool 1: csum_type"))
        .collect();
    assert_eq!(warnings.len(), 3, "{warnings:?}");
    assert!(warnings[0].contains("csum_type 3"));
    assert!(warnings[1].contains("csum_type 1"));
    assert!(warnings[2].contains("fixed crc32c"));
}

/// FU-12: a pool `read_lease_interval` the admission cap bounds is disclosed once per pool and value.
#[test]
fn pool_read_lease_cap_is_warned_once_per_pool() {
    let mut mc = Mc::new(2);
    mc.up();
    let n = mc.osds[0].osdmap().unwrap().pool(1).unwrap().pg_num;
    for (epoch, value) in [
        (11, Some(2e10)),
        (12, Some(2e10)),
        (13, Some(5.0)),
        (14, Some(f64::INFINITY)),
        (15, Some(f64::INFINITY)),
        (16, None),
    ] {
        let mut m = with_pg_num(&mc, epoch, 1, n);
        let opts = &mut m.pools.get_mut(&1).unwrap().opts.0;
        opts.remove(&19);
        if let Some(value) = value {
            opts.insert(19, osdmap::pool::OptVal::Double(value));
        }
        mc.deliver(m);
    }
    let warnings: Vec<_> = mc.osds[0]
        .logs
        .iter()
        .filter(|l| l.contains("WARNING pool 1: read_lease_interval"))
        .collect();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].contains("20000000000 s"), "{warnings:?}");
    assert!(warnings[1].contains("inf s"), "{warnings:?}");
    assert!(warnings[1].contains("using 1073741824 s"), "{warnings:?}");
}

/// A valid peer pool can request an algorithm absent from this store; disclose the fallback.
#[test]
fn unsupported_pool_compression_algorithm_is_warned() {
    let mut mc = Mc::new(2);
    mc.up();
    let n = mc.osds[0].osdmap().unwrap().pool(1).unwrap().pg_num;
    for (epoch, alg) in [(11, "snappy"), (12, "brotli"), (13, "brotli"), (14, "none")] {
        let mut m = with_pg_num(&mc, epoch, 1, n);
        let opts = &mut m.pools.get_mut(&1).unwrap().opts.0;
        opts.insert(6, osdmap::pool::OptVal::Str("force".into()));
        opts.insert(7, osdmap::pool::OptVal::Str(alg.into()));
        mc.deliver(m);
    }
    let logs = &mc.osds[0].logs;
    assert_eq!(
        logs.iter()
            .filter(|l| l.contains(
                "WARNING pool 1: compression algorithm 'brotli' unsupported; storing uncompressed"
            ))
            .count(),
        1,
        "{logs:?}"
    );
    assert!(
        logs.iter()
            .any(|l| l.contains("compression_mode force algorithm none: compression disabled")),
        "{logs:?}"
    );
    // pools that never compressed (mode none since the first map) are not reported
    assert!(
        !logs.iter().any(|l| l.contains("compression_mode none")),
        "{logs:?}"
    );
}

/// Pool snapshots (`rados mksnap`): the map puts pool 1 in pool-snap mode; writes without any client snap context clone
/// for the pool's snap, reads at the snap id see the old data, rmsnap hides it again.
#[test]
fn pool_snapshot_clones_come_from_the_map() {
    let mut mc = Mc::new(2);
    mc.up();
    let cl = mc.client(0);
    let n = mc.osds[0].osdmap().unwrap().pool(1).unwrap().pg_num;
    let w = |mc: &mut Mc, tid: u64, data: &[u8]| {
        let op = mc.op(1, "snapobj", vec![OsdOp::writefull(data.to_vec())]);
        mc.call(0, cl, tid, op)[0].1.result
    };
    let rd = |mc: &mut Mc, tid: u64, snap: u64| {
        let mut op = mc.op(1, "snapobj", vec![OsdOp::read(0, 100)]);
        op.snapid = snap;
        let r = mc.call(0, cl, tid, op);
        (r[0].1.result, r[0].1.ops[0].outdata.to_vec())
    };
    assert_eq!(w(&mut mc, 1, b"first"), 0);
    // mksnap: pool flag + snap in the map
    let mut m = with_pg_num(&mc, 11, 1, n);
    let p = m.pools.get_mut(&1).unwrap();
    p.flags |= osdmap::pool::flags::POOL_SNAPS;
    p.snap_seq = 1;
    p.snap_epoch = 11;
    p.snaps.insert(
        1,
        osdmap::pool::PoolSnapInfo {
            snapid: 1,
            stamp: denc::types::UTime::new(1, 0),
            name: b"s1".to_vec(),
        },
    );
    mc.deliver(m);
    assert_eq!(w(&mut mc, 2, b"second"), 0);
    assert_eq!(rd(&mut mc, 3, 1), (0, b"first".to_vec()));
    assert_eq!(rd(&mut mc, 4, opwire::NOSNAP), (0, b"second".to_vec()));
    // rmsnap: snap leaves the pool, the mon queues it as removed
    let mut m = with_pg_num(&mc, 12, 1, n);
    let p = m.pools.get_mut(&1).unwrap();
    p.flags |= osdmap::pool::flags::POOL_SNAPS;
    p.snap_seq = 1;
    p.snap_epoch = 12;
    m.removed_snaps_queue.entry(1).or_default().0.insert(1, 1);
    mc.deliver(m);
    assert_eq!(rd(&mut mc, 5, 1).0, -opwire::errno::ENOENT);
    assert_eq!(rd(&mut mc, 6, opwire::NOSNAP), (0, b"second".to_vec()));
    // the trimmer deletes the clone of the removed pool snap
    let clones = |mc: &mut Mc, tid: u64| {
        let mut op = mc.op(1, "snapobj", vec![OsdOp::list_snaps()]);
        op.snapid = opwire::SNAPDIR;
        let r = mc.call(0, cl, tid, op);
        let l: opwire::ObjListSnapResponse = denc::from_slice(&r[0].1.ops[0].outdata).unwrap();
        l.clones.len()
    };
    mc.run_for(Duration::from_secs(5));
    assert_eq!(clones(&mut mc, 8), 1, "only the head after trimming");
}

/// adr 0037 am. 5 (adr 0752 am. 5 for the logger): the trim engine's counters are `osd` logger counters, summed over
/// the cores: a committed step (`snaptrim_steps`) with its clone deletion (`snaptrim_clones_removed`), the empty queued
/// snap the pre-slot batch retired (`snaptrim_snaps_purged_empty`, ids) and the error count (`snaptrim_errors`).
#[test]
fn perf_dump_reports_the_snap_trim_counters() {
    let mut mc = Mc::new(2);
    mc.up();
    let cl = mc.client(0);
    let n = mc.osds[0].osdmap().unwrap().pool(1).unwrap().pg_num;
    let w = |mc: &mut Mc, tid: u64, data: &[u8]| {
        let op = mc.op(1, "snaptrimperf", vec![OsdOp::writefull(data.to_vec())]);
        mc.call(0, cl, tid, op)[0].1.result
    };
    assert_eq!(w(&mut mc, 1, b"first"), 0);
    // mksnap 1 (pool snaps): the next write clones for it
    let mut m = with_pg_num(&mc, 11, 1, n);
    let p = m.pools.get_mut(&1).unwrap();
    p.flags |= osdmap::pool::flags::POOL_SNAPS;
    p.snap_seq = 1;
    p.snap_epoch = 11;
    p.snaps.insert(
        1,
        osdmap::pool::PoolSnapInfo {
            snapid: 1,
            stamp: denc::types::UTime::new(1, 0),
            name: b"s1".to_vec(),
        },
    );
    mc.deliver(m);
    assert_eq!(w(&mut mc, 2, b"second"), 0);
    // rmsnap 1 (its clone is trimmed) and the queued snap 2, which has no clone in the PG (pre-slot batch)
    let mut m = with_pg_num(&mc, 12, 1, n);
    let p = m.pools.get_mut(&1).unwrap();
    p.flags |= osdmap::pool::flags::POOL_SNAPS;
    p.snap_seq = 1;
    p.snap_epoch = 12;
    m.removed_snaps_queue.entry(1).or_default().0.insert(1, 1);
    m.removed_snaps_queue.entry(1).or_default().0.insert(2, 1);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(5));
    // the PG observer samples the engines once a second; the harness never ticks the control core (its mon init never
    // completes), so its own PGs' engines are sampled by hand here
    mc.run_for(Duration::from_secs(2));
    mc.osds[0].pg_tick();
    mc.settle();
    let c = mc.osds[0].counters_now();
    let v = |name: &str| {
        c.get(&format!("osd.{name}"))
            .unwrap_or_else(|| panic!("counter osd.{name} missing"))
            .1
            .value
    };
    assert_eq!(v("snaptrim_steps"), 1, "one committed step");
    assert_eq!(v("snaptrim_clones_removed"), 1, "its clone deletion");
    assert_eq!(v("snaptrim_errors"), 0);
    // the logger counts what the PGs' trim engines counted, summed over the cores (the object's PG is one of them;
    // every PG this OSD leads retires the empty snap id in its own pre-slot pass, ids not runs)
    let engines = |f: fn(&opexec::Counters) -> u64| -> u64 {
        mc.osds
            .iter()
            .flat_map(|o| o.pg.eng.values())
            .map(|e| f(&e.c))
            .sum()
    };
    assert_eq!(v("snaptrim_steps"), engines(|c| c.trim_committed));
    assert_eq!(
        v("snaptrim_clones_removed"),
        engines(|c| c.trim_clones_removed)
    );
    assert_eq!(v("snaptrim_errors"), engines(|c| c.trim_errors));
    let purged = engines(|c| c.trim_purged_empty);
    assert!(purged > 0, "no PG retired the empty snap 2");
    assert_eq!(
        v("snaptrim_snaps_purged_empty"),
        purged,
        "one id per PG that had no clone of it"
    );
}

/// PG `num_bytes` counts a head at `oi.size` and a clone only at its unique bytes `clone_size - |clone_overlap|`
/// (spec replication.md 5.4 "Stats of clones"): 4096 bytes, snapshot S, a 1-byte overwrite with S in the write
/// SnapContext is 4097, not 8192 (the store counts the clone as a full object). The same counter follows a head
/// delete (whiteout), a rollback and the trim of S, and survives a restart (it is persisted with the `pg_info` in the
/// write's own store transaction).
#[test]
fn pg_num_bytes_counts_clone_unique_bytes() {
    let mut mc = Mc::new(2);
    mc.up();
    let n_pg = mc.osds[0].osdmap().unwrap().pool(1).unwrap().pg_num;
    // the object's PG and the core that owns it (adr 0031), like `Mc::op` places it
    let pg_of = |mc: &Mc, oid: &str| -> (SpgT, usize) {
        let map = mc.osds[0].osdmap().unwrap();
        let raw = map
            .object_to_raw_pg(1, oid.as_bytes(), b"", b"", -1)
            .unwrap();
        let seed = pgwire::pgmath::object_pg(raw.seed, n_pg);
        let spg = SpgT {
            pgid: PgT::new(1, seed),
            shard: denc::types::ShardId::NO_SHARD,
        };
        (spg, mc.owner(1, seed))
    };
    let (spg, core) = pg_of(&mc, "snapobj");
    // the client's session lives on the core that owns the PG
    let cl = mc.client(core);
    let bytes = |mc: &Mc| -> i64 {
        mc.osds[core]
            .pg
            .set
            .pg(spg)
            .expect("pg active")
            .info()
            .stats
            .stats
            .sum
            .num_bytes
    };
    let clones = |mc: &Mc| -> i64 {
        mc.osds[core]
            .pg
            .set
            .pg(spg)
            .expect("pg active")
            .info()
            .stats
            .stats
            .sum
            .num_object_clones
    };
    let snap = |mc: &mut Mc, tid: u64, snap: u64, mut op: MOSDOp| {
        op.snap_seq = snap;
        op.snaps = vec![snap].into();
        mc.call(core, cl, tid, op)[0].1.result
    };
    assert_eq!(
        mc.call(
            core,
            cl,
            1,
            mc.op(1, "snapobj", vec![OsdOp::writefull(vec![7u8; 4096])])
        )[0]
        .1
        .result,
        0
    );
    assert_eq!(bytes(&mc), 4096, "the head alone");
    assert_eq!(clones(&mc), 0, "no clone yet");
    // snapshot S, then a 1-byte overwrite with S in the SnapContext: the clone's unique bytes are 4096 - 4095 = 1
    let op = mc.op(1, "snapobj", vec![OsdOp::write(0, vec![9u8])]);
    assert_eq!(snap(&mut mc, 2, 1, op), 0);
    assert_eq!(bytes(&mc), 4097, "head 4096 + the clone's 1 unique byte");
    assert_eq!(clones(&mc), 1, "the overwrite created a clone");
    // trimming S deletes the clone: only the head is left
    let mut m = with_pg_num(&mc, 12, 1, n_pg);
    m.removed_snaps_queue.entry(1).or_default().0.insert(1, 1);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(5));
    assert_eq!(bytes(&mc), 4096, "the clone's unique byte left with it");
    assert_eq!(clones(&mc), 0, "the trim removed the clone");
    // S2, then a 1-byte overwrite (clone unique 1) and a grow past the clone: the uncovered range leaves the
    // overlap alone, so the clone keeps its 1 byte while the head grows to 8192
    let op = mc.op(1, "snapobj", vec![OsdOp::write(0, vec![9u8])]);
    assert_eq!(snap(&mut mc, 3, 2, op), 0);
    assert_eq!(bytes(&mc), 4097);
    assert_eq!(clones(&mc), 1);
    let op = mc.op(1, "snapobj", vec![OsdOp::write(4096, vec![7u8; 4096])]);
    assert_eq!(snap(&mut mc, 4, 2, op), 0);
    assert_eq!(bytes(&mc), 8193, "head 8192 + the clone's 1 unique byte");
    assert_eq!(clones(&mc), 1, "a grow creates no clone");
    // rollback to S2: the head becomes the 4096-byte clone copy again
    assert_eq!(
        mc.call(core, cl, 5, mc.op(1, "snapobj", vec![OsdOp::rollback(2)]))[0]
            .1
            .result,
        0
    );
    assert_eq!(bytes(&mc), 4097, "the clone's unique byte stays");
    assert_eq!(clones(&mc), 1, "a rollback keeps the clone");
    // the counter is persisted with the write's own transaction, not recomputed from the store on restart (the store
    // holds the head's 4096 bytes and the full 4096-byte clone)
    mc.restart();
    mc.deliver(mc.map(13, 13));
    mc.run_for(Duration::from_secs(3));
    let (spg, core) = pg_of(&mc, "snapobj");
    let cl = mc.client(core);
    let bytes = |mc: &Mc| -> i64 {
        mc.osds[core]
            .pg
            .set
            .pg(spg)
            .expect("pg active")
            .info()
            .stats
            .stats
            .sum
            .num_bytes
    };
    let clones = |mc: &Mc| -> i64 {
        mc.osds[core]
            .pg
            .set
            .pg(spg)
            .expect("pg active")
            .info()
            .stats
            .stats
            .sum
            .num_object_clones
    };
    assert_eq!(bytes(&mc), 4097, "the persisted sum, not the store's 8192");
    assert_eq!(clones(&mc), 1, "the persisted clone count");
    // deleting the head whiteouts it (the clone holds S2): its 4096 bytes are gone, so the clone no longer shares any
    // byte and counts at its full size
    assert_eq!(
        mc.call(core, cl, 6, mc.op(1, "snapobj", vec![OsdOp::delete()]))[0]
            .1
            .result,
        0
    );
    assert_eq!(bytes(&mc), 4096, "a whiteout head counts nothing");
    assert_eq!(clones(&mc), 1, "a whiteout keeps its clone");
    // trimming S2 removes the last clone and then the whiteout head
    let mut m = with_pg_num(&mc, 14, 1, n_pg);
    m.removed_snaps_queue.entry(1).or_default().0.insert(1, 2);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(5));
    assert_eq!(bytes(&mc), 0, "nothing left");
    assert_eq!(clones(&mc), 0, "no clone left");
}

/// copy-from: the destination PG pulls its source from the PG that holds it (same core, another core, same PG).
#[test]
fn copy_from_routes_source_reads_across_pgs_and_cores() {
    let mut mc = Mc::new(4);
    mc.up();
    let clients: Vec<u64> = (0..mc.n).map(|c| mc.client(c)).collect();
    let n_pg = mc.osds[0].osdmap().unwrap().pool(1).unwrap().pg_num;
    let owner = |mc: &Mc, name: &str| {
        let m = mc.osds[0].osdmap().unwrap();
        let raw = m
            .object_to_raw_pg(1, name.as_bytes(), b"", b"", -1)
            .unwrap();
        let pg = pgwire::pgmath::object_pg(raw.seed, n_pg);
        (pg, mc.owner(1, pg))
    };
    let (mut same_pg, mut same_core, mut cross_core) = (0, 0, 0);
    for i in 0..40usize {
        let (src, dst) = (format!("src{i}"), format!("dst{i}"));
        let c = i % mc.n;
        let body = vec![(i % 251) as u8; 3000 + i];
        let w = mc.op(
            1,
            &src,
            vec![
                OsdOp::writefull(body.clone()),
                OsdOp::setxattr(b"x", src.as_bytes()),
            ],
        );
        assert_eq!(mc.call(c, clients[c], 10 + i as u64, w)[0].1.result, 0);
        let cp = OsdOp::copy_from_req(
            opwire::op::COPY_FROM2,
            src.as_bytes(),
            &denc::types::ObjectLocator {
                pool: 1,
                key: vec![],
                nspace: vec![],
                hash: -1,
            },
            opwire::NOSNAP,
            0,
            0,
            None,
        );
        let op = mc.op(1, &dst, vec![cp]);
        let r = mc.call(c, clients[c], 100 + i as u64, op);
        assert_eq!(r.len(), 1, "copy {i}: {r:?}");
        assert_eq!(r[0].1.result, 0, "copy {i}");
        let (a, b) = (owner(&mc, &src), owner(&mc, &dst));
        if a.0 == b.0 {
            same_pg += 1;
        } else if a.1 == b.1 {
            same_core += 1;
        } else {
            cross_core += 1;
        }
        let rd = mc.op(
            1,
            &dst,
            vec![OsdOp::read(0, 100_000), OsdOp::getxattr(b"x")],
        );
        let r = mc.call((i + 1) % mc.n, clients[(i + 1) % mc.n], 200 + i as u64, rd);
        assert_eq!(r[0].1.result, 0, "read {i}");
        assert_eq!(r[0].1.ops[0].outdata, body, "data {i}");
        assert_eq!(r[0].1.ops[1].outdata, src.as_bytes(), "xattr {i}");
    }
    assert!(
        same_core > 0 && cross_core > 0,
        "{same_pg}/{same_core}/{cross_core}"
    );
    // a missing source is an ENOENT for the caller, not a hang
    let cp = OsdOp::copy_from_req(
        opwire::op::COPY_FROM2,
        b"ghost",
        &denc::types::ObjectLocator {
            pool: 1,
            key: vec![],
            nspace: vec![],
            hash: -1,
        },
        opwire::NOSNAP,
        0,
        0,
        None,
    );
    let op = mc.op(1, "dst-ghost", vec![cp]);
    let r = mc.call(0, clients[0], 999, op);
    assert_eq!(r[0].1.result, -opwire::errno::ENOENT);
    assert!(
        mc.osds.iter().all(|o| o.pg.calls.is_empty()),
        "no read left"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// observability (perf counters, op tracker, scattered commands, beacon)

mod obs {
    use super::*;
    use crate::config::Level;
    use crate::tell::ReplyTo;
    use serde_json::Value;

    /// Move cross-core messages only: no store polling, no time (the held write stays in flight).
    fn xfer(mc: &mut Mc) {
        loop {
            let mut moved = false;
            for i in 0..mc.n {
                while let Some((dst, m)) = mc.osds[i].poll_xmsg() {
                    moved = true;
                    let t = mc.t;
                    mc.osds[dst].on_xmsg(i, m, t);
                }
            }
            if !moved {
                return;
            }
        }
    }

    fn ask(mc: &mut Mc, cmd: &str) -> (i32, serde_json::Value) {
        ask_with(mc, cmd, true)
    }

    /// Run a JSON command on core 0 as an admin socket request; `settle` = let the OSD run on (completes held writes).
    fn ask_with(mc: &mut Mc, cmd: &str, settle: bool) -> (i32, Value) {
        let (tx, rx) = std::sync::mpsc::channel();
        mc.osds[0].cmds.seq += 1;
        let tok = mc.osds[0].cmds.seq;
        mc.osds[0].cmds.pending.insert(tok, tx);
        let t = mc.t;
        mc.osds[0].set_now(t);
        mc.osds[0].exec_command(cmd, ReplyTo::Asok(tok));
        if settle {
            mc.settle();
        } else {
            xfer(mc);
        }
        let (r, rs, out) = rx.try_recv().expect("command answered");
        (
            r,
            serde_json::from_slice(&out.into_bytes()).unwrap_or(Value::String(rs)),
        )
    }

    #[test]
    fn perf_counters_count_client_ops() {
        let mut mc = Mc::new(4);
        mc.up();
        write_read_all(&mut mc, 1, "p", 8, 1);
        mc.run_for(Duration::from_secs(2)); // the workers report their numbers once a second
        let c = mc.osds[0].counters_now();
        let v = |n: &str| c[&format!("osd.{n}")].1;
        let wbytes: u64 = (0..8).map(|i| 4096 + i).sum();
        assert_eq!(v("op").value, 16);
        assert_eq!(
            (v("op_w").value, v("op_r").value, v("op_rw").value),
            (8, 8, 0)
        );
        assert_eq!(v("op_in_bytes").value, wbytes);
        assert_eq!(v("op_w_in_bytes").value, wbytes);
        assert_eq!(v("op_out_bytes").value, wbytes);
        assert_eq!(v("op_r_out_bytes").value, wbytes);
        assert_eq!(
            (v("op_latency").avgcount, v("op_latency").avgcount2),
            (16, 16)
        );
        assert_eq!(v("op_w_latency").avgcount, 8);
        assert_eq!(v("op_wip").value, 0);
        // classic JSON shape, avgtime = sum / avgcount
        let (r, d) = ask(&mut mc, r#"{"prefix":"perf dump"}"#);
        assert_eq!(r, 0);
        let l = &d["osd"]["op_latency"];
        assert_eq!(l["avgcount"], 16);
        let (sum, avg) = (l["sum"].as_f64().unwrap(), l["avgtime"].as_f64().unwrap());
        assert!(sum > 0.0, "{l}");
        assert!((avg - sum / 16.0).abs() < 1e-9, "{l}");
        let (_, d) = ask(
            &mut mc,
            r#"{"prefix":"perf dump","logger":"osd","counter":"op_r"}"#,
        );
        assert_eq!(d["osd"], serde_json::json!({"op_r": 8}));
        let (_, s) = ask(&mut mc, r#"{"prefix":"perf schema"}"#);
        assert_eq!(s["osd"]["op_latency"]["value_type"], "real-integer-pair");
        assert_eq!(s["osd"]["op"]["metric_type"], "counter");
        assert_eq!(s["osd"]["numpg"]["metric_type"], "gauge");
        let (_, cd) = ask(&mut mc, r#"{"prefix":"counter dump"}"#);
        assert_eq!(cd["osd"][0]["counters"]["op"], 16);
        // the mgr report packs (sum, count, count) for averages
        let mut rep = messages::PerfReporter::new();
        let r = rep.build(&mc.osds[0].counters_now(), 0).unwrap();
        let types: Vec<&messages::PerfCounterType> = r.declare_types.iter().collect();
        let vals = messages::decode_packed(&types, &r.packed).unwrap();
        let i = types
            .iter()
            .position(|t| t.path == "osd.op_latency")
            .unwrap();
        assert_eq!((vals[i].avgcount, vals[i].avgcount2), (16, 16));
        // secondary loggers fed by the live PGs: commits timed
        let c = mc.osds[0].counters_now();
        assert!(c["bluestore.txc_count"].1.value > 0);
        assert_eq!(c["throttle-osd_client_messages.val"].1.value, 0);
        assert!(c["throttle-osd_client_messages.get"].1.value >= 16);
        assert!(c["bluestore.allocated"].1.value > 0);
        // perf reset: counters restart, gauges stay
        let (r, _) = ask(&mut mc, r#"{"prefix":"perf reset","var":"all"}"#);
        assert_eq!(r, 0);
        assert_eq!(mc.osds[0].counters_now()["osd.op"].1.value, 0);
        assert!(mc.osds[0].counters_now()["osd.numpg"].1.value > 0);
    }

    /// Op counters (spec ops-observability.md 2d): a request is classified by its op codes, never by the client
    /// READ/WRITE flags (`stat`+`delete` = rw, `stat` alone = read, `delete` alone = write), and an error reply moves
    /// no counter.
    #[test]
    fn op_counters_follow_the_op_codes_not_the_client_flags() {
        let mut mc = Mc::new(2);
        mc.up();
        write_read_all(&mut mc, 1, "cls", 2, 1);
        // one request without any client READ/WRITE flag, run on the core that owns its PG
        let run = |mc: &mut Mc,
                   oid: &str,
                   ops: Vec<OsdOp>,
                   tid: u64|
         -> (usize, i32, (u64, u64, u64, u64)) {
            let mut op = mc.op(1, oid, ops);
            op.flags = 0;
            let core = mc.owner(1, op.pgid.pgid.seed);
            let cl = mc.client(core);
            let before = {
                let o = &mc.osds[core].perf.op;
                (o.op, o.op_r, o.op_w, o.op_rw)
            };
            let r = mc.call(core, cl, tid, op);
            (core, r[0].1.result, before)
        };
        // both mode bits in one request: a read-write op although the client set no flag at all
        let (core, r, before) = run(&mut mc, "cls0", vec![OsdOp::stat(), OsdOp::delete()], 700);
        assert_eq!(r, 0);
        {
            let o = &mc.osds[core].perf.op;
            assert_eq!(
                (o.op, o.op_r, o.op_w, o.op_rw),
                (before.0 + 1, before.1, before.2, before.3 + 1)
            );
            assert_eq!((o.op_rw_in, o.op_rw_out), (0, 0));
        }
        // read only
        let (core, r, before) = run(&mut mc, "cls1", vec![OsdOp::stat()], 701);
        assert_eq!(r, 0);
        {
            let o = &mc.osds[core].perf.op;
            assert_eq!(
                (o.op, o.op_r, o.op_w, o.op_rw),
                (before.0 + 1, before.1 + 1, before.2, before.3)
            );
        }
        // write only
        let (core, r, before) = run(&mut mc, "cls1", vec![OsdOp::delete()], 702);
        assert_eq!(r, 0);
        {
            let o = &mc.osds[core].perf.op;
            assert_eq!(
                (o.op, o.op_r, o.op_w, o.op_rw),
                (before.0 + 1, before.1, before.2 + 1, before.3)
            );
        }
        // an error reply is counted nowhere
        let (core, r, before) = run(&mut mc, "gone", vec![OsdOp::stat()], 703);
        assert!(r < 0);
        {
            let o = &mc.osds[core].perf.op;
            assert_eq!(
                (o.op, o.op_r, o.op_w, o.op_rw),
                (before.0, before.1, before.2, before.3)
            );
        }
    }

    #[test]
    fn op_tracker_off_keeps_no_per_op_record() {
        let mut mc = Mc::new(2);
        mc.up();
        for o in &mut mc.osds {
            o.conf
                .set(Level::Override, "osd_enable_op_tracker", "false")
                .unwrap();
            o.refresh_obs_conf();
        }
        let name = (0..)
            .map(|i| format!("off{i}"))
            .find(|n| {
                let op = mc.op(1, n, vec![OsdOp::writefull(vec![1])]);
                mc.owner(1, op.pgid.pgid.seed) == 1
            })
            .unwrap();
        let cl = mc.client(1);
        let op = mc.op(1, &name, vec![OsdOp::writefull(vec![7; 4096])]);
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t0 = mc.t;
        mc.osds[1].set_now(t0);
        mc.osds[1].on_unknown_message(cl, 9, ty, ver, &segs);
        assert_eq!(mc.osds[1].tracker.len(), 0);
    }

    /// State visits are timed by the transitions themselves (not by a 1 s sample): a PG that activated has a completed
    /// `creating` and `activating` visit, and `active` (still open) has none. EC pools are included; only the scrub
    /// counters are replicated-only.
    #[test]
    fn nt_health_state_visits_are_timed_by_their_transitions() {
        let mut mc = Mc::new(2);
        mc.ec4 = true;
        mc.up();
        let (r, d) = ask(
            &mut mc,
            r#"{"prefix":"perf dump","logger":"recoverystate_perf"}"#,
        );
        assert_eq!(r, 0);
        let rs = &d["recoverystate_perf"];
        let n = |k: &str| rs[k]["avgcount"].as_u64().unwrap_or(0);
        for k in ["creating_latency", "activating_latency"] {
            assert!(n(k) >= 1, "{k}: {rs}");
            assert!(rs[k]["sum"].as_f64().unwrap() > 0.0, "{k}: {rs}");
        }
        // still in these states: their visit is open and not counted yet
        assert_eq!(n("active_latency"), 0, "{rs}");
        let ec_pgs: usize = mc
            .osds
            .iter()
            .map(|o| o.pg.set.pgs().filter(|(_, pg)| pg.is_ec_pool()).count())
            .sum();
        assert!(ec_pgs > 0, "the map has EC PGs");
    }

    #[test]
    fn nt_health_tracker_disable_during_write_does_not_leave_a_slow_op() {
        let mut mc = Mc::new(2);
        mc.up();
        let name = (0..)
            .map(|i| format!("toggle{i}"))
            .find(|n| {
                let op = mc.op(1, n, vec![OsdOp::writefull(vec![1])]);
                mc.owner(1, op.pgid.pgid.seed) == 1
            })
            .unwrap();
        let cl = mc.client(1);
        let op = mc.op(1, &name, vec![OsdOp::writefull(vec![7; 4096])]);
        let (ty, ver, _, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        mc.osds[1].on_unknown_message(cl, 9, ty, ver, &segs);
        assert_eq!(mc.osds[1].tracker.len(), 1);
        mc.osds[1]
            .conf
            .set(Level::Override, "osd_enable_op_tracker", "false")
            .unwrap();
        mc.osds[1].refresh_obs_conf();
        mc.settle();
        assert!(mc.osds[1].t.out.iter().any(|f| f.0 == cl && f.1 == 9));
        assert_eq!(mc.osds[1].tracker.len(), 0, "completed record must close");
        mc.run_for(Duration::from_secs(40));
        assert_eq!(mc.osds[0].op_perf_all().wip, 0);
        assert!(mc.osds[0].health_metrics().iter().all(|m| m.value == 0));
    }

    #[test]
    fn slow_ops_are_tracked_reported_and_dumped() {
        let mut mc = Mc::new(2);
        mc.up();
        // an object on core 1's PG, a client on core 1: the write stays in the store (no settle)
        let name = (0..)
            .map(|i| format!("slow{i}"))
            .find(|n| {
                let op = mc.op(1, n, vec![OsdOp::writefull(vec![1])]);
                mc.owner(1, op.pgid.pgid.seed) == 1
            })
            .unwrap();
        let cl = mc.client(1);
        let op = mc.op(1, &name, vec![OsdOp::writefull(vec![7; 4096])]);
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t0 = mc.t;
        mc.osds[1].set_now(t0);
        mc.osds[1].on_unknown_message(cl, 9, ty, ver, &segs);
        // the core loop ends its pass (the WAL unit is sealed and written) and the device completes; the op stays
        // un-acked until the next store poll: the reply waits for it below
        mc.osds[1].end_pass();
        mc.osds[1].pg.store.with_store(|s| s.idle());
        assert_eq!(mc.osds[1].tracker.len(), 1);
        assert_eq!(mc.osds[1].op_perf_local().wip, 1);
        for o in &mut mc.osds {
            o.conf
                .set(Level::Override, "osd_op_complaint_time", "30")
                .unwrap();
            o.refresh_obs_conf();
        }
        // 4 s in flight, younger than osd_op_complaint_time (30 s): SLOW_OPS 0/0 like classic; an age without a
        // count is a SLOW_OPS warning at the mgr ("0 slow ops, oldest one blocked for 4 sec", ec-migrate 2026-11-05)
        let young = t0 + Duration::from_secs(4);
        for o in &mut mc.osds {
            o.set_now(young);
        }
        assert_eq!(mc.osds[1].op_perf_local().slow_n, 0);
        mc.osds[1].push_stats();
        while let Some((_, m)) = mc.osds[1].poll_xmsg() {
            mc.osds[0].on_xmsg(1, m, young);
        }
        assert_eq!(
            mc.osds[0].health_metrics()[0].value,
            0,
            "no slow op, no age"
        );
        // 40 s later: older than osd_op_complaint_time (30 s)
        let later = t0 + Duration::from_secs(40);
        for o in &mut mc.osds {
            o.set_now(later);
        }
        assert_eq!(mc.osds[1].op_perf_local().slow_n, 1);
        // the worker ships its numbers; core 0 turns them into the SLOW_OPS daemon health metric
        mc.osds[1].push_stats();
        while let Some((dst, m)) = mc.osds[1].poll_xmsg() {
            assert_eq!(dst, 0);
            mc.osds[0].on_xmsg(1, m, later);
        }
        let h = mc.osds[0].health_metrics();
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].ty, messages::DaemonHealthMetric::SLOW_OPS);
        assert_eq!(h[0].value & 0xffff_ffff, 1, "count");
        assert!(h[0].value >> 32 >= 40, "oldest age {}", h[0].value >> 32);
        assert_eq!(h[1].ty, messages::DaemonHealthMetric::PENDING_CREATING_PGS);
        assert_eq!(h[1].value, 0);
        // dump_ops_in_flight / dump_blocked_ops show it (scattered: core 1 answers)
        mc.t = later;
        let (r, d) = ask_with(&mut mc, r#"{"prefix":"dump_ops_in_flight"}"#, false);
        assert_eq!((r, d["num_ops"].as_u64()), (0, Some(1)), "{d}");
        let op = &d["ops"][0];
        assert!(op["description"].as_str().unwrap().contains(&name), "{op}");
        assert!(op["age"].as_f64().unwrap() >= 40.0);
        assert_eq!(op["type_data"]["flag_point"], "reached pg");
        let (_, d) = ask_with(&mut mc, r#"{"prefix":"dump_blocked_ops"}"#, false);
        assert_eq!(d["num_blocked_ops"], 1, "classic blocked form: {d}");
        // completing the op clears the metric and fills the history
        mc.settle();
        let out = std::mem::take(&mut mc.osds[1].t.out);
        assert!(out.iter().any(|f| f.0 == cl && f.1 == 9), "reply sent");
        assert_eq!(mc.osds[1].tracker.len(), 0);
        mc.osds[1].push_stats();
        while let Some((_, m)) = mc.osds[1].poll_xmsg() {
            mc.osds[0].on_xmsg(1, m, later);
        }
        assert!(mc.osds[0].health_metrics().iter().all(|m| m.value == 0));
        let (_, d) = ask(&mut mc, r#"{"prefix":"dump_historic_ops"}"#);
        assert_eq!(d["ops"].as_array().unwrap().len(), 1, "{d}");
        assert_eq!(d["ops"][0]["type_data"]["flag_point"], "done");
        let (_, d) = ask(&mut mc, r#"{"prefix":"dump_historic_ops_by_duration"}"#);
        assert_eq!(d["ops"].as_array().unwrap().len(), 1);
        let (_, d) = ask(&mut mc, r#"{"prefix":"dump_historic_slow_ops"}"#);
        assert_eq!(
            d["ops"].as_array().unwrap().len(),
            1,
            "40 s >= slow threshold: {d}"
        );
    }

    /// Incident 2026-11-06 (SLOW_OPS `[watch]` of RBD clients for 130-170 s, until the next OSD restart): an op the
    /// primary drops inside a live backoff of its session gets no reply. A linger op (watch / notify) is never resent
    /// with that tid: the Objecter re-registers under a NEW tid on the next interval. The op-tracker record of the
    /// dropped tid stayed until the session closed (SLOW_OPS, `dump_ops_in_flight` "reached pg", shutdown drain).
    #[test]
    fn ops_dropped_inside_a_backoff_leave_the_op_tracker() {
        use opwire::consts::{backoff as bo, watch_op};
        let mut mc = Mc::new(2);
        mc.up();
        let name = (0..)
            .map(|i| format!("rbd_header.{i}"))
            .find(|n| {
                let op = mc.op(1, n, vec![OsdOp::stat()]);
                mc.owner(1, op.pgid.pgid.seed) == 1
            })
            .unwrap();
        let cl = mc.client(1);
        let watch = |mc: &Mc, sub| mc.op(1, &name, vec![OsdOp::watch_op(0xAB, sub, 30)]);
        let op = mc.op(1, &name, vec![OsdOp::create(false)]);
        assert_eq!(mc.call(1, cl, 1, op)[0].1.result, 0);
        let op = watch(&mc, watch_op::WATCH);
        assert_eq!(mc.call(1, cl, 2, op)[0].1.result, 0);
        // the op replies and backoffs sent on the client link since the last look: `(tid, message)`
        let frames = |mc: &mut Mc| -> Vec<(u64, ClientMsg)> {
            let out = std::mem::take(&mut mc.osds[1].t.out);
            let (mine, keep): (Vec<_>, Vec<_>) = out.into_iter().partition(|f| f.0 == cl);
            mc.osds[1].t.out = keep;
            mine.into_iter()
                .filter_map(|(_, tid, (ty, ver, _), segs)| {
                    match opwire::decode_client(ty, ver, &segs) {
                        Ok(m @ (ClientMsg::OpReply(_) | ClientMsg::Backoff(_))) => Some((tid, m)),
                        _ => None,
                    }
                })
                .collect()
        };
        let send = |mc: &mut Mc, tid: u64, m: ClientMsg| {
            let (ty, ver, _c, segs) = m.encode(u64::MAX).unwrap();
            let t = mc.t;
            mc.osds[1].set_now(t);
            mc.osds[1].on_unknown_message(cl, tid, ty, ver, &segs);
            mc.settle();
        };
        // min_size 2 on a size-1 pool: new interval, the PG peers but cannot go active (PEERED: client io backed off)
        let mut m = mc.map(11, 10);
        m.pools.get_mut(&1).unwrap().min_size = 2;
        mc.deliver(m);
        let _ = frames(&mut mc);
        // the client re-registers its watch for the new interval: PG-wide BLOCK, no reply
        let op = ClientMsg::Op(watch(&mc, watch_op::RECONNECT));
        send(&mut mc, 3, op);
        let f = frames(&mut mc);
        let block = match &f[..] {
            [(_, ClientMsg::Backoff(b))] if b.op == bo::BLOCK => b.clone(),
            other => panic!("expected one BLOCK: {other:?}"),
        };
        // the path counters of this core's engines: one BLOCK out, one live record (the gauge)
        let sent = |mc: &Mc, f: fn(&opexec::Counters) -> u64| -> u64 {
            mc.osds[1].pg.eng.values().map(|e| f(&e.c)).sum()
        };
        assert_eq!(sent(&mc, |c| c.backoff_block_sent), 1);
        assert_eq!(mc.osds[1].op_perf_local().backoffs_live, 1);
        // sent before the client processed the BLOCK (another interval, another re-registration): dropped without a
        // message; the client cancels it locally and never resends tid 4
        let op = ClientMsg::Op(watch(&mc, watch_op::RECONNECT));
        send(&mut mc, 4, op);
        assert!(frames(&mut mc).is_empty(), "dropped inside the backoff");
        assert_eq!(sent(&mc, |c| c.backoff_covered_drop), 1);
        let ack = opwire::MOSDBackoff {
            op: bo::ACK_BLOCK,
            ..block
        };
        send(&mut mc, 0, ClientMsg::Backoff(ack));
        assert_eq!(sent(&mc, |c| c.backoff_ack_rcvd), 1);
        // min_size 1 again: active, UNBLOCK; the client re-registers once more under a new tid
        let m = mc.map(12, 10);
        mc.deliver(m);
        let unblocked = frames(&mut mc)
            .iter()
            .any(|(_, m)| matches!(m, ClientMsg::Backoff(b) if b.op == bo::UNBLOCK));
        assert!(unblocked, "UNBLOCK on activation");
        assert_eq!(sent(&mc, |c| c.backoff_unblock_sent), 1);
        let op = watch(&mc, watch_op::RECONNECT);
        assert_eq!(mc.call(1, cl, 5, op)[0].1.result, 0);
        // no record outlives its op: nothing live, no SLOW_OPS once the complaint time has passed
        assert_eq!(mc.osds[1].tracker.len(), 0, "{:?}", mc.osds[1].tracker);
        let later = mc.t + Duration::from_secs(40);
        for o in &mut mc.osds {
            o.set_now(later);
        }
        assert_eq!(mc.osds[1].op_perf_local().slow_n, 0);
        // a drained OSD holds no backoff record (the liveness suite's `backoffs_live` must be 0)
        assert_eq!(mc.osds[1].op_perf_local().backoffs_live, 0);
    }

    /// A client's ACK_BLOCK and the ops it releases are one ordered stream: the ops it resends after its ACK must not
    /// overtake that ACK to the PG core. Lanes are independent FIFOs and the receiver serves them round-robin, so an
    /// ACK routed on a lane of its own can arrive after the op it releases. The op then meets its own backoff record
    /// while it is DELETING (UNBLOCK sent, ACK not applied yet), `covers()` drops it without a reply, and the client
    /// never sends it again (it resends only on UNBLOCK): a permanent stall on an active, clean PG.
    #[test]
    fn backoff_ack_is_ordered_with_the_ops_it_releases() {
        use opwire::consts::backoff as bo;
        let mut mc = Mc::new(2);
        mc.up();
        // an object of a PG core 0 does not own: the op and its ACK cross the mesh
        let name = (0..)
            .map(|i| format!("rbd_header.{i}"))
            .find(|n| {
                let op = mc.op(1, n, vec![OsdOp::stat()]);
                mc.owner(1, op.pgid.pgid.seed) == 1
            })
            .unwrap();
        let tid = 9;
        // the client link lives on core 0; every frame for it, whichever core produced it, goes out there
        let cl = mc.client(0);
        let frames = |mc: &mut Mc| -> Vec<(u64, ClientMsg)> {
            let out = std::mem::take(&mut mc.osds[0].t.out);
            let (mine, keep): (Vec<_>, Vec<_>) = out.into_iter().partition(|f| f.0 == cl);
            mc.osds[0].t.out = keep;
            mine.into_iter()
                .filter_map(|(_, tid, (ty, ver, _), segs)| {
                    match opwire::decode_client(ty, ver, &segs) {
                        Ok(m @ (ClientMsg::OpReply(_) | ClientMsg::Backoff(_))) => Some((tid, m)),
                        _ => None,
                    }
                })
                .collect()
        };
        let send = |mc: &mut Mc, tid: u64, m: ClientMsg| {
            let (ty, ver, _c, segs) = m.encode(u64::MAX).unwrap();
            let t = mc.t;
            mc.osds[0].set_now(t);
            mc.osds[0].on_unknown_message(cl, tid, ty, ver, &segs);
        };
        // min_size 2 on the size-1 pool: the PG peers and cannot go active, the client op gets a PG-wide BLOCK
        let mut m = mc.map(11, 10);
        m.pools.get_mut(&1).unwrap().min_size = 2;
        mc.deliver(m);
        let _ = frames(&mut mc);
        let op = mc.op(1, &name, vec![OsdOp::create(false)]);
        send(&mut mc, tid, ClientMsg::Op(op.clone()));
        mc.settle();
        let f = frames(&mut mc);
        let block = match &f[..] {
            [(_, ClientMsg::Backoff(b))] if b.op == bo::BLOCK => b.clone(),
            other => panic!("expected one BLOCK: {other:?}"),
        };
        // min_size 1: the PG activates and releases the backoff. The client has not acked yet, so the record is
        // DELETING (ops of the session sent before the ACK stay dropped, client-ops 6.5)
        let m = mc.map(12, 10);
        mc.deliver(m);
        let f = frames(&mut mc);
        assert!(
            f.iter().any(|(_, m)| matches!(m, ClientMsg::Backoff(b) if b.op == bo::UNBLOCK && b.id == block.id)),
            "UNBLOCK of the block on activation: {f:?}"
        );
        // the client acks the BLOCK and resends the op it was blocked on, on its one connection
        let ack = opwire::MOSDBackoff {
            op: bo::ACK_BLOCK,
            ..block
        };
        send(&mut mc, 0, ClientMsg::Backoff(ack));
        let mut resend = mc.op(1, &name, vec![OsdOp::create(false)]);
        resend.retry_attempt += 1;
        send(&mut mc, tid, ClientMsg::Op(resend));
        // hand both to the PG core as a lane-scheduling receiver may: the lanes are independent FIFOs, so the lane of
        // the op can be served before the lane of the ACK. Send order within one lane holds.
        let mut q: Vec<(usize, XMsg)> = Vec::new();
        while let Some(x) = mc.osds[0].poll_xmsg() {
            q.push(x);
        }
        let op_lane = q
            .iter()
            .find_map(|(_, m)| matches!(m, XMsg::Op { .. }).then(|| mc.osds[0].xroute(m)))
            .expect("the resent op goes to the PG core");
        let ack_lanes: Vec<String> = q
            .iter()
            .filter(|(_, m)| matches!(m, XMsg::BackoffAck { .. }))
            .map(|(_, m)| format!("{:?}", mc.osds[0].xroute(m)))
            .collect();
        eprintln!(
            "backoff ack lanes: op {op_lane:?}, acks {}",
            ack_lanes.join(", ")
        );
        q.sort_by_key(|(_, m)| mc.osds[0].xroute(m) != op_lane);
        let t = mc.t;
        for (dst, m) in q {
            mc.osds[dst].on_xmsg(0, m, t);
        }
        mc.settle();
        let r = mc.replies(0, cl);
        assert!(
            r.iter().any(|(t, rep)| *t == tid && rep.result == 0),
            "the resent op must be answered, not dropped inside its DELETING backoff: {r:?}"
        );
        // counters: the ACK was live (not unknown) and the resent op was answered, never dropped by its own record
        let sent = |mc: &Mc, f: fn(&opexec::Counters) -> u64| -> u64 {
            mc.osds[1].pg.eng.values().map(|e| f(&e.c)).sum()
        };
        assert_eq!(sent(&mc, |c| c.backoff_ack_rcvd), 1);
        assert_eq!(sent(&mc, |c| c.backoff_ack_unknown), 0);
        assert_eq!(
            sent(&mc, |c| c.backoff_covered_drop),
            0,
            "an op released by its ACK is no covered drop"
        );
    }

    /// A BLOCK's ACK must travel on the lane of the ops it releases: lanes are independent FIFOs, so an ACK on a lane
    /// of its own can be served after an op the client sent behind it (client-ops 6.5).
    #[test]
    fn a_backoff_ack_shares_the_lane_of_its_pgs_ops() {
        use opwire::consts::backoff as bo;
        let mut mc = Mc::new(2);
        mc.up();
        let cl = mc.client(0);
        let info = mc.osds[0]
            .links
            .get(&cl)
            .and_then(|l| l.info.clone())
            .unwrap();
        // any PG of the map: the lane is `input_shard(pgid)`, whatever it is
        let op = mc.op(1, "lane", vec![OsdOp::stat()]);
        let ack = opwire::MOSDBackoff {
            pgid: op.pgid,
            map_epoch: 0,
            op: bo::ACK_BLOCK,
            id: 1,
            begin: denc::types::Hobject::MIN(),
            end: denc::types::Hobject::MAX(),
        };
        let op_route = mc.osds[0].xroute(&XMsg::Op {
            conn: cl,
            tid: 1,
            info,
            op: Box::new(op),
        });
        let ack_route = mc.osds[0].xroute(&XMsg::BackoffAck {
            conn: cl,
            b: Box::new(ack),
        });
        assert_eq!(
            op_route, ack_route,
            "the ACK of a BLOCK shares the lane of the ops it releases"
        );
    }

    #[test]
    fn flush_pg_stats_refreshes_every_core() {
        let mut mc = Mc::new(4);
        mc.up();
        mc.run_for(Duration::from_secs(2));
        // ops since the last 1 s report: core 0's view of the workers is stale
        write_read_all(&mut mc, 1, "f", 12, 1);
        let real: u64 = mc.osds.iter().map(|o| o.perf.op.op).sum();
        assert_eq!(real, 24);
        let (r, d) = ask(&mut mc, r#"{"prefix":"flush_pg_stats"}"#);
        assert_eq!(r, 0, "{d}");
        assert!(d["stat_seq"].is_u64(), "{d}");
        for c in 1..4 {
            let s = mc.osds[0].cl.stats[c].as_ref().unwrap();
            assert_eq!(
                s.counters.perf.op, mc.osds[c].perf.op.op,
                "core {c} numbers are fresh"
            );
        }
        assert_eq!(mc.osds[0].op_perf_all().op, 24);
        // dump_pgs / pg query reach PGs of every core
        let (_, d) = ask(&mut mc, r#"{"prefix":"dump_pgs"}"#);
        assert_eq!(d["pgs"].as_array().unwrap().len(), 64);
        let on3 = mc.pgs()[3][0];
        let pgid = format!("{}.{:x}", on3.0, on3.1);
        let (r, q) = ask(
            &mut mc,
            &format!(r#"{{"prefix":"pg","pgid":"{pgid}","cmd":"query"}}"#),
        );
        assert_eq!(r, 0, "{q}");
        assert_eq!(
            q["state"].as_str().map(|s| s.contains("active")),
            Some(true)
        );
        let (r, _) = ask(&mut mc, r#"{"prefix":"pg","pgid":"9.9","cmd":"query"}"#);
        assert_eq!(r, -2);
    }

    #[test]
    fn beacon_carries_min_last_epoch_clean_and_the_primary_pgs() {
        let mut mc = Mc::new(4);
        mc.up();
        mc.osds[0].t.sent.clear();
        mc.osds[0].send_beacon();
        let b = mc.osds[0]
            .t
            .sent
            .iter()
            .find_map(|m| match m {
                messages::AnyMessage::MOSDBeacon(b) => Some(b.clone()),
                _ => None,
            })
            .expect("beacon sent");
        // collected at send time (no mgr in this test): every PG of every core is primary and clean
        assert_eq!(b.pgs.len(), 64);
        assert!(b.min_last_epoch_clean >= 1 && b.min_last_epoch_clean <= mc.osds[0].epoch());
        assert_eq!(b.version, u64::from(mc.osds[0].epoch()));
    }

    #[test]
    fn debug_osd_level_filters_our_log() {
        let mut mc = Mc::new(1);
        let o = &mut mc.osds[0];
        o.logs.clear();
        o.logl(10, "chatty");
        assert!(o.logs.is_empty());
        o.conf.set(Level::Override, "debug_osd", "10/20").unwrap();
        o.refresh_obs_conf();
        o.logl(10, "chatty");
        assert_eq!(o.logs.len(), 1);
        assert!(!o.logs[0].ring_only);
        // `N/M`: above N but within M the line is gathered into the recent ring only, above M it is dropped
        o.logl(11, "gathered");
        assert_eq!(o.logs.len(), 2);
        assert!(o.logs[1].ring_only);
        o.logl(21, "dropped");
        assert_eq!(o.logs.len(), 2);
    }

    /// `config set` / `injectargs` of a per-subsystem level reach the running core at once (spec osd-lifecycle 9.2):
    /// the observer pass re-reads every `debug_<subsys>` option, `N` alone means `N/N`, and a bad value is refused with
    /// `-EINVAL` without changing the level.
    #[test]
    fn debug_subsystem_levels_change_at_runtime_and_bad_values_are_refused() {
        use crate::loglevel::{Level as Lvl, Subsys};

        let mut mc = Mc::new(1);
        mc.up();
        let o = &mut mc.osds[0];
        assert_eq!(o.levels.get(Subsys::Ms), Lvl::new(0, 0));
        let (r, _) = ask(
            &mut mc,
            r#"{"prefix":"config set","var":"debug_ms","val":"10"}"#,
        );
        assert_eq!(r, 0);
        assert_eq!(
            mc.osds[0].levels.get(Subsys::Ms),
            Lvl::new(10, 10),
            "`N` sets N/N"
        );
        let (r, _) = ask(
            &mut mc,
            r#"{"prefix":"config set","var":"debug_monc","val":"5/20"}"#,
        );
        assert_eq!(r, 0);
        assert_eq!(mc.osds[0].levels.get(Subsys::Monc), Lvl::new(5, 20));
        // injectargs takes the same path
        let (r, _) = ask(
            &mut mc,
            r#"{"prefix":"injectargs","injected_args":"--debug_crush 7/9"}"#,
        );
        assert_eq!(r, 0);
        assert_eq!(mc.osds[0].levels.get(Subsys::Crush), Lvl::new(7, 9));
        // an unparsable level is refused and the running value stays
        let (r, _) = ask(
            &mut mc,
            r#"{"prefix":"config set","var":"debug_ms","val":"chatty"}"#,
        );
        assert_eq!(r, -22);
        assert_eq!(mc.osds[0].levels.get(Subsys::Ms), Lvl::new(10, 10));
        let (r, _) = ask(
            &mut mc,
            r#"{"prefix":"config set","var":"debug_osd","val":"3/4/5"}"#,
        );
        assert_eq!(r, -22);
        // the stored value is the canonical N/M, what `config get` answers
        let (_, v) = ask(&mut mc, r#"{"prefix":"config get","var":"debug_monc"}"#);
        assert_eq!(v["debug_monc"], "5/20");
    }

    /// A disabled `dout!` on the default levels costs one relaxed load and one compare per call: it is cheaper than
    /// the same message with the level enabled (which formats), and no text is built. Prints ns/op for the perf notes.
    #[test]
    fn disabled_dout_costs_one_branch() {
        use crate::loglevel::{Level as Lvl, Subsys, dout};
        use std::hint::black_box;
        use std::time::Instant;

        let mut mc = Mc::new(1);
        let o = &mut mc.osds[0];
        o.logs.clear();
        // the default `debug_optracker` 0/5: the per-op line at level 20 is neither written nor gathered
        assert_eq!(o.levels.get(Subsys::Optracker), Lvl::new(0, 5));
        const N: u32 = 1_000_000;
        let t = Instant::now();
        for i in 0..N {
            dout!(o, Subsys::Optracker, 20, "op {}:{} done in {} us", 1, i, 7);
        }
        let disabled = t.elapsed().as_nanos() as f64 / f64::from(N);
        assert!(o.logs.is_empty(), "a disabled level writes nothing");
        // the same call with the level enabled formats one line per call (and fills the bounded queue)
        o.levels.set(Subsys::Optracker, Lvl::new(20, 20));
        let t = Instant::now();
        for i in 0..N / 10 {
            dout!(o, Subsys::Optracker, 20, "op {}:{} done in {} us", 1, i, 7);
        }
        let enabled = t.elapsed().as_nanos() as f64 / f64::from(N / 10);
        eprintln!(
            "dout disabled {disabled:.2} ns/op, enabled {enabled:.2} ns/op ({N} calls each, black_box {})",
            black_box(disabled)
        );
        assert!(
            disabled < enabled,
            "the disabled path ({disabled:.2} ns) must be cheaper than formatting ({enabled:.2} ns)"
        );
    }

    /// A disabled subsystem level builds no text: the arguments are only evaluated when the level wants the message,
    /// and a level between N and M is gathered without being written.
    #[test]
    fn a_disabled_subsystem_level_does_not_format() {
        use crate::loglevel::{Level as Lvl, Subsys, dout};
        use std::sync::atomic::{AtomicU64, Ordering};

        static FORMATTED: AtomicU64 = AtomicU64::new(0);
        fn bump() -> u64 {
            FORMATTED.fetch_add(1, Ordering::Relaxed);
            1
        }

        let mut mc = Mc::new(1);
        let o = &mut mc.osds[0];
        o.logs.clear();
        o.levels.set(Subsys::Ms, Lvl::new(0, 0));
        dout!(o, Subsys::Ms, 10, "link {} quiet", bump());
        assert_eq!(FORMATTED.load(Ordering::Relaxed), 0, "disabled: no format");
        assert!(o.logs.is_empty());
        o.levels.set(Subsys::Ms, Lvl::new(10, 20));
        dout!(o, Subsys::Ms, 10, "link {} loud", bump());
        assert_eq!(FORMATTED.load(Ordering::Relaxed), 1, "enabled: formatted");
        assert_eq!(o.logs.len(), 1);
        assert!(!o.logs[0].ring_only);
        o.levels.set(Subsys::Ms, Lvl::new(5, 20));
        dout!(o, Subsys::Ms, 10, "link {} gathered", bump());
        assert_eq!(FORMATTED.load(Ordering::Relaxed), 2, "gathered: formatted");
        assert_eq!(o.logs.len(), 2);
        assert!(o.logs[1].ring_only);
    }

    /// `debug_osd` 10 names every PG state change the 1 s tick observes (`pg <pgid> e<epoch> state <old> -> <new>`, the
    /// peering state words, `unknown` for a PG seen the first time); the default `1/5` neither writes nor gathers it,
    /// while the change itself is still recorded for `dump_pgstate_history`.
    #[test]
    fn pg_state_changes_are_named_at_debug_osd_10_only() {
        use crate::loglevel::{Subsys, Want};

        let mut mc = Mc::new(1);
        let m = mc.map(10, 10);
        mc.deliver(m);
        let n = mc.osds[0].osdmap().unwrap().pool(1).unwrap().pg_num;
        assert!(n >= 3, "three PGs of pool 1, got {n}");
        let spg = |seed: u32| SpgT {
            pgid: PgT::new(1, seed),
            shard: denc::types::ShardId::NO_SHARD,
        };
        let state = |mc: &Mc, seed: u32| {
            mc.osds[0]
                .pg
                .set
                .pg(spg(seed))
                .expect("pg exists")
                .state_string()
        };
        // the level 10 state lines of pg 1.<seed>, in order
        let lines = |mc: &Mc, seed: u32| -> Vec<String> {
            mc.osds[0]
                .logs
                .iter()
                .map(|l| l.text.clone())
                .filter(|t| t.starts_with(&format!("pg 1.{seed} e10 state ")))
                .collect()
        };
        mc.create_pgs(1, 0..1);
        mc.run_for(Duration::from_secs(2));
        mc.osds[0].pg_tick(); // the state history's baseline
        // the default `debug_osd` 1/5: the next PG's state is recorded but neither written nor gathered
        mc.osds[0].logs.clear();
        assert_eq!(mc.osds[0].levels.want(Subsys::Osd, 10), Want::No);
        mc.create_pgs(1, 1..2);
        mc.run_for(Duration::from_secs(2));
        mc.osds[0].pg_tick();
        assert_eq!(
            mc.osds[0].pg.state_hist[&spg(1)].back().unwrap().1,
            state(&mc, 1)
        );
        assert!(lines(&mc, 1).is_empty(), "{:?}", mc.osds[0].logs);
        // `debug_osd` 10/10: a PG seen for the first time is named `unknown -> <state>`, and every later line of it
        // continues where the one before ended
        mc.osds[0]
            .conf
            .set(crate::config::Level::Override, "debug_osd", "10/10")
            .unwrap();
        mc.osds[0].conf_changed();
        assert_eq!(mc.osds[0].levels.want(Subsys::Osd, 10), Want::Write);
        mc.osds[0].logs.clear();
        mc.create_pgs(1, 2..3);
        mc.run_for(Duration::from_secs(2));
        mc.osds[0].pg_tick();
        let named = lines(&mc, 2);
        assert!(!named.is_empty(), "{:?}", mc.osds[0].logs);
        let mut ended = String::from("unknown");
        for l in &named {
            let rest = l
                .strip_prefix("pg 1.2 e10 state ")
                .unwrap_or_else(|| panic!("{l}"));
            let (old, new) = rest.split_once(" -> ").unwrap_or_else(|| panic!("{l}"));
            assert_eq!(old, ended, "the lines chain: {named:?}");
            ended = new.to_string();
        }
        assert_eq!(
            ended,
            state(&mc, 2),
            "the last line ends in the current state"
        );
    }

    /// The backfill / recovery words of `debug_osd` 10 come from the state bits alone: a bit that appears is `started`,
    /// a bit that clears is `finished` (also for an aborted episode). The default `1/5` names none of them.
    #[test]
    fn backfill_and_recovery_lines_follow_the_state_bits() {
        use crate::loglevel::{Subsys, Want};

        let mut mc = Mc::new(1);
        let spg = SpgT {
            pgid: PgT::new(1, 0),
            shard: denc::types::ShardId::NO_SHARD,
        };
        // the episode lines of pg 1.0, without the state line of the same change
        let named = |mc: &Mc| -> Vec<String> {
            mc.osds[0]
                .logs
                .iter()
                .map(|l| l.text.clone())
                .filter(|t| {
                    t.starts_with("pg 1.0 e")
                        && (t.contains("backfill ") || t.contains("recovery "))
                })
                .collect()
        };
        let e = mc.osds[0].epoch();
        // the default `debug_osd` 1/5: neither written nor gathered
        mc.osds[0].logs.clear();
        assert_eq!(mc.osds[0].levels.want(Subsys::Osd, 10), Want::No);
        mc.osds[0].pg_state_lines(spg, Some("active+backfilling"), "active+clean");
        mc.osds[0].pg_state_lines(spg, Some("active+recovering"), "active+clean");
        assert!(named(&mc).is_empty(), "{:?}", mc.osds[0].logs);
        // `debug_osd` 10/10: both ends of both episodes
        mc.osds[0]
            .conf
            .set(crate::config::Level::Override, "debug_osd", "10/10")
            .unwrap();
        mc.osds[0].conf_changed();
        assert_eq!(mc.osds[0].levels.want(Subsys::Osd, 10), Want::Write);
        let mut got = Vec::new();
        for (old, new) in [
            ("active+clean", "active+backfilling"),
            ("active+backfilling", "active+clean"),
            ("active+clean", "active+recovering"),
            ("active+recovering", "active+clean"),
        ] {
            mc.osds[0].logs.clear();
            mc.osds[0].pg_state_lines(spg, Some(old), new);
            got.extend(named(&mc));
        }
        assert_eq!(
            got,
            [
                format!("pg 1.0 e{e} backfill started"),
                format!("pg 1.0 e{e} backfill finished"),
                format!("pg 1.0 e{e} recovery started"),
                format!("pg 1.0 e{e} recovery finished"),
            ]
        );
    }

    // ---------------------------------------------------------------- sampled op tracing (trace.rs)

    fn trace_on(mc: &mut Mc, n: &str) {
        for o in &mut mc.osds {
            o.conf
                .set(Level::Override, "flashstore_trace_sample", n)
                .unwrap();
            o.refresh_obs_conf();
        }
    }

    /// The sim has no driver loop: the tx step of every core ends here.
    fn trace_tx(mc: &mut Mc) {
        for o in &mut mc.osds {
            o.trace_tx_done();
        }
    }

    fn traces(mc: &mut Mc) -> Vec<Value> {
        let (r, d) = ask(mc, r#"{"prefix":"dump_op_traces","format":"json"}"#);
        assert_eq!(r, 0, "{d}");
        d["traces"].as_array().unwrap().clone()
    }

    fn stages(t: &Value) -> Vec<&str> {
        t["stages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["stage"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn sampled_ops_leave_complete_traces_across_cores() {
        let mut mc = Mc::new(4);
        mc.up();
        // off: nothing is recorded
        write_read_all(&mut mc, 1, "off", 4, 1);
        trace_tx(&mut mc);
        assert!(traces(&mut mc).is_empty());
        trace_on(&mut mc, "1");
        write_read_all(&mut mc, 1, "tr", 8, 100);
        trace_tx(&mut mc);
        let t = traces(&mut mc);
        assert_eq!(t.len(), 16, "{t:?}");
        for x in &t {
            assert_eq!(x["complete"], true, "{x}");
            assert_eq!(x["role"], "primary");
        }
        let w: Vec<_> = t.iter().filter(|x| x["type"] == "write").collect();
        let r: Vec<_> = t.iter().filter(|x| x["type"] == "read").collect();
        assert_eq!((w.len(), r.len()), (8, 8));
        for x in &w {
            let s = stages(x);
            for n in [
                "rx", "routed", "pg_in", "pg_run", "submit", "durable", "reply", "tx",
            ] {
                assert!(s.contains(&n), "{n} in {s:?}");
            }
            let at = |n: &str| s.iter().position(|x| *x == n).unwrap();
            assert!(
                at("pg_in") < at("pg_run") && at("pg_run") < at("submit"),
                "{s:?}"
            );
            let sg = |n: &str| x["segments"][n].as_u64().unwrap();
            let sum = sg("pg_wait") + sg("pg_work");
            assert!(sum.abs_diff(sg("exec")) <= 2, "{sum} vs {}", sg("exec"));
            assert!(x["segments"]["store"].is_u64());
            assert_eq!(x["op"], "writefull");
        }
        // an op whose connection core is not its PG core shows both cores
        assert!(
            t.iter().any(|x| {
                let c: std::collections::BTreeSet<_> = x["stages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s["core"].as_u64().unwrap())
                    .collect();
                c.len() >= 2
            }),
            "no op crossed cores"
        );
        // summary + last + historic events from the same stamps
        let (r, s) = ask(&mut mc, r#"{"prefix":"trace_summary","format":"json"}"#);
        assert_eq!((r, s["complete"].as_u64()), (0, Some(16)), "{s}");
        assert!(
            s["classes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["type"] == "write" && c["segments"]["store"]["n"].as_u64() > Some(0))
        );
        let (_, d) = ask(
            &mut mc,
            r#"{"prefix":"dump_op_traces","format":"json","last":3}"#,
        );
        assert_eq!(d["traces"].as_array().unwrap().len(), 3);
        let (_, h) = ask(&mut mc, r#"{"prefix":"dump_historic_ops"}"#);
        let ev = |o: &Value| -> Vec<String> {
            o["type_data"]["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["event"].as_str().unwrap().to_owned())
                .collect()
        };
        assert!(
            h["ops"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| ev(o).contains(&"started".to_owned())
                    && ev(o).contains(&"commit_sent".to_owned())),
            "{h}"
        );
        let (r, _) = ask(&mut mc, r#"{"prefix":"trace_reset"}"#);
        assert_eq!(r, 0);
        assert!(traces(&mut mc).is_empty());
    }

    #[test]
    fn sampling_one_in_n_picks_a_stable_subset() {
        let mut mc = Mc::new(2);
        mc.up();
        trace_on(&mut mc, "4");
        write_read_all(&mut mc, 1, "s", 40, 1);
        trace_tx(&mut mc);
        let t = traces(&mut mc);
        assert!(!t.is_empty() && t.len() < 80, "{}", t.len());
        // the same requests are picked on a second run (deterministic rule)
        let mut a: Vec<_> = t
            .iter()
            .map(|x| x["trace_id"].as_str().unwrap().to_owned())
            .collect();
        a.sort();
        let mut mc2 = Mc::new(2);
        mc2.up();
        trace_on(&mut mc2, "4");
        write_read_all(&mut mc2, 1, "s", 40, 1);
        trace_tx(&mut mc2);
        let mut b: Vec<_> = traces(&mut mc2)
            .iter()
            .map(|x| x["trace_id"].as_str().unwrap().to_owned())
            .collect();
        b.sort();
        assert_eq!(a, b);
    }

    /// Replicated write: the primary stamps its repop send / ack per peer, the replica OSD records its own part under
    /// the same trace id (sampled by the same rule, no wire change).
    #[test]
    fn replica_part_of_a_sampled_write_shares_the_trace_id() {
        let mut p = Pair::new(4, 2);
        p.up();
        trace_on(&mut p.a, "1");
        trace_on(&mut p.b, "1");
        let map = p.a.osds[0].osdmap().unwrap().clone();
        let name = "trrep";
        let raw = map
            .object_to_raw_pg(1, name.as_bytes(), b"", b"", -1)
            .unwrap();
        let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
        let primary = map.pg_to_up_acting(pg).acting_primary;
        let pn = p.node(primary);
        let cl = pn.client(0);
        let op = pn.op(1, name, vec![OsdOp::writefull(vec![5; 8192])]);
        assert!(pn.call(0, cl, 1, op).is_empty());
        p.settle();
        assert_eq!(p.node(primary).replies(0, cl).len(), 1);
        trace_tx(&mut p.a);
        trace_tx(&mut p.b);
        p.settle();
        trace_tx(&mut p.a);
        trace_tx(&mut p.b);
        let tp = traces(p.node(primary));
        let tr = traces(p.node(1 - primary));
        assert_eq!((tp.len(), tr.len()), (1, 1), "{tp:?} {tr:?}");
        let (tp, tr) = (&tp[0], &tr[0]);
        assert_eq!(
            (tp["role"].clone(), tr["role"].clone()),
            ("primary".into(), "replica".into())
        );
        assert_eq!(tp["trace_id"], tr["trace_id"]);
        assert_eq!(tp["complete"], true, "{tp}");
        assert_eq!(tr["complete"], true, "{tr}");
        let s = stages(tp);
        assert!(s.contains(&"rep_send") && s.contains(&"rep_ack"), "{s:?}");
        let peer = tp["stages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["stage"] == "rep_send")
            .unwrap()["peer"]
            .as_i64();
        assert_eq!(peer, Some(i64::from(1 - primary)));
        assert!(tp["segments"]["repop_rtt"].is_u64());
        for n in [
            "r_rx",
            "r_in",
            "r_pg",
            "r_submit",
            "r_durable",
            "r_ack_out",
            "r_tx",
        ] {
            assert!(stages(tr).contains(&n), "{n} in {:?}", stages(tr));
        }
    }
}

// ---------------------------------------------------------------- review findings: ordering across rings

/// An object of pool 4 (written by `merge_setup`) whose PG is a merge source (pg_num 32 -> 5) on a worker core whose
/// target sits on core 0. `(object index, seed, source core)`.
fn moving_object(mc: &Mc) -> (usize, u32, usize, usize) {
    let map = mc.osds[0].osdmap().unwrap().clone();
    (1..64usize)
        .find_map(|i| {
            let raw = map
                .object_to_raw_pg(4, format!("m{i}").as_bytes(), b"", b"", -1)
                .unwrap();
            let seed = pgwire::pgmath::object_pg(raw.seed, 32);
            let t = pgwire::pgmath::merge_target(seed, 5);
            let (src, dst) = (mc.owner(4, seed), mc.owner(4, t));
            (seed >= 5 && src != 0 && dst == 0).then_some((i, seed, src, dst))
        })
        .expect("a moving object on a worker core")
}

/// `(pg_num, merge target pg_num)` of pool 4 on three cores whose merge moves ALL start on core 0: the workers have
/// nothing to export, so the only reason for them to take part in a round is what reaches them.
fn one_source_core_merge() -> (u32, u32) {
    (8..=64u32)
        .flat_map(|n| (2..n).map(move |lo| (n, lo)))
        .find(|&(n, lo)| {
            let from: Vec<usize> = (lo..n)
                .filter_map(|s| {
                    let t = pgwire::pgmath::merge_target(s, lo);
                    let (f, t) = (
                        peering::pg_core(4, s, 3, S) as usize,
                        peering::pg_core(4, t, 3, S) as usize,
                    );
                    (f != t).then_some(f)
                })
                .collect();
            !from.is_empty() && from.iter().all(|f| *f == 0)
        })
        .expect("a merge whose moves all start on core 0")
}

#[test]
fn merge_round_survives_the_map_reaching_workers_late() {
    let (n, lo) = one_source_core_merge();
    let mut mc = Mc::new(3);
    mc.pool4 = n;
    merge_setup(&mut mc);
    // rings are independent: the migration data of a round reaches a worker before the map itself, and with it the
    // worker's own placement table already says "nothing to move"
    mc.delay = Some(|dst, m| dst != 0 && matches!(m, XMsg::Map(_)));
    mc.deliver(pool4(&mc, 11, 10, lo, lo));
    assert!(!mc.delayed.is_empty());
    mc.release_delayed();
    mc.run_for(Duration::from_secs(3));
    assert!(mc.osds.iter().all(|o| o.cl.mig.round.is_none()));
    assert_merged(&mut mc, lo as usize);
}

#[test]
fn moves_survive_data_before_the_boot_answer() {
    let mut mc = Mc::new(3);
    merge_setup(&mut mc);
    // half copies on disk (as in crash_in_the_middle_of_the_copy), the announced merge moves them again after boot
    mc.lose = Some(|_, m| matches!(m, XMsg::MigData { last: true, .. } | XMsg::MigCredit { .. }));
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(2));
    mc.lose = None;
    // core 2's boot answer is slower than the data other cores send it: a map the control core gated before its boot
    // answers went out starts a round on core 2 before its boot (no source moves before every core is in the round,
    // adr 0031 am. 8: a retry round, which needs the boot answer, never races it)
    mc.delay = Some(|dst, m| dst == 2 && matches!(m, XMsg::Boot(_)));
    mc.restart();
    let m = pool4(&mc, 12, 12, 32, 5);
    mc.deliver(m);
    assert!(
        !mc.osds[2].cl.mig.boot_early.is_empty(),
        "the race did not happen"
    );
    mc.release_delayed();
    mc.run_for(Duration::from_secs(1));
    assert_eq!(pool4_cores(&mc).len(), 32, "every PG came back");
    let m = pool4(&mc, 13, 12, 5, 5);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    assert_merged(&mut mc, 5);
}

#[test]
fn client_ops_for_a_moving_pg_wait_and_are_answered() {
    let mut mc = Mc::new(3);
    merge_setup(&mut mc);
    let (i, seed, src, dst) = moving_object(&mc);
    // a connection on a core that is neither the source nor the destination: routes by its old table
    let other = (1..3).find(|c| *c != src && *c != dst).unwrap();
    let link = mc.client(other);
    // the last batch of every PG is held back: the sources have left their cores, the copies are not complete
    mc.delay = Some(|_, m| matches!(m, XMsg::MigData { last: true, .. }));
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    let spg = SpgT {
        pgid: PgT::new(4, seed),
        shard: denc::types::ShardId::NO_SHARD,
    };
    assert!(mc.osds[src].pg.set.pg(spg).is_none());
    let op = mc.op(4, &format!("m{i}"), vec![OsdOp::read(0, 4096 + i as u64)]);
    // a client still at epoch 10 (the source's PG set epoch): waits for the move itself
    let mut old = op.clone();
    old.osdmap_epoch = 10;
    for (tid, op) in [(77, op), (78, old)] {
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        mc.osds[other].on_unknown_message(link, tid, ty, ver, &segs);
    }
    mc.settle();
    // (map shares to the epoch-10 client aside)
    let frames = |mc: &mut Mc| {
        let out = std::mem::take(&mut mc.osds[other].t.out);
        let n = out.iter().filter(|f| f.0 == link && f.2.0 != 41).count();
        mc.osds[other].t.out = out.into_iter().filter(|f| f.0 != link).collect();
        n
    };
    assert_eq!(frames(&mut mc), 0, "waits at the routing core");
    // (the routing core holds what it routes for the round's PGs until its Release, adr 0031 am. 8)
    assert_eq!(mc.osds[other].cl.mig.hold_q.len(), 2);
    assert_eq!(mc.osds[src].pg_parked_len(), 0);
    mc.release_delayed();
    mc.run_for(Duration::from_secs(1));
    // the op reached the PG on its new core: queued there or answered with a backoff (the PG is `premerge`, the
    // harness has no mon to move it on). What must not happen is a silent drop: nothing would trigger the resend.
    let answered = frames(&mut mc);
    let queued = mc.osds[dst].tracker.len();
    assert_eq!(answered + queued, 2, "an op was dropped");
    assert!(mc.osds.iter().all(|o| o.pg.c.dropped_ops.is_empty()));
}

thread_local! {
    /// The core whose [`XMsg::Release`] [`late_release`] holds back (`delay` hooks are plain fns).
    static LATE_RELEASE: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}

/// `delay` hook: the Release of core [`LATE_RELEASE`] comes late (its ring is slower than the others).
fn late_release(dst: usize, m: &XMsg) -> bool {
    matches!(m, XMsg::Release { .. }) && LATE_RELEASE.with(|c| c.get()) == dst
}

/// Deliver what the `delay` hook held back so far; the hook stays (what it matches from now on waits again).
fn deliver_delayed(mc: &mut Mc) {
    let t = mc.t;
    for (from, dst, m) in std::mem::take(&mut mc.delayed) {
        mc.osds[dst].on_xmsg(from, m, t);
    }
    mc.settle();
}

/// osd.1 sends a notify for `spg` stamped `epoch` on a new cluster link of `core`; returns its message type.
fn peer_notify(mc: &mut Mc, core: usize, spg: SpgT, epoch: u32) -> u16 {
    let mut info = pgwire::PgInfo::dne(spg);
    info.history = pgwire::PgHistory::new_pg(epoch, denc::types::UTime::new(1, 0));
    let notify = pgwire::MOSDPGNotify2 {
        spgid: spg,
        notify: pgwire::PgNotify {
            query_epoch: epoch,
            epoch_sent: epoch,
            info,
            to: denc::types::ShardId::NO_SHARD,
            from: denc::types::ShardId::NO_SHARD,
            past_intervals: pgwire::PastIntervals::default(),
            pg_features: 0,
        },
    };
    let (ty, ver, _c, segs) = peering::Body::Peering(notify.into())
        .encode(u64::MAX)
        .unwrap();
    let t = mc.t;
    let ip = [10, 1, 0, 5];
    mc.next_port += 1;
    let link = mc.osds[core].on_accept(Listener::Cluster, crate::osd::sock4(ip, mc.next_port), t);
    mc.osds[core].links.get_mut(&link).unwrap().peer = Some(msgr2::PeerInfo {
        name: EntityName::osd(1),
        addrs: addr(ip, 6801, 556),
        features: u64::MAX,
        lossy: false,
        resumed: false,
        global_id: 1,
        auth_name: None,
    });
    mc.osds[core].set_now(t);
    mc.osds[core].on_unknown_message(link, 1, ty, ver, &segs);
    mc.settle();
    ty
}

/// Drops of the PG set that would lose a message of a moving PG.
fn move_drops(mc: &Mc) -> Vec<(usize, &'static str, u64)> {
    let mut v = Vec::new();
    for (c, o) in mc.osds.iter().enumerate() {
        for k in [
            "pg owned by another core",
            "create info for a pg stored unloaded here",
        ] {
            if let Some(n) = o.pg.set.dropped.get(k) {
                v.push((c, k, *n));
            }
        }
    }
    v
}

/// One client's ops for a moving PG keep their order (adr 0031 am. 8): the routing core holds the first one during
/// the round; its Release comes before the source's, and the next op goes straight to the new core. Before, the first
/// op waited on the source core and was sent on from there at the source's Release: the second one overtook it.
#[test]
fn client_ops_of_a_moving_pg_keep_their_order_when_the_source_switches_last() {
    let mut mc = Mc::new(3);
    merge_setup(&mut mc);
    let (i, _seed, src, dst) = moving_object(&mc);
    let other = (1..3).find(|c| *c != src && *c != dst).unwrap();
    let link = mc.client(other);
    // the copy stalls at its last batch: the round runs, nothing is switched yet
    mc.delay = Some(|_, m| matches!(m, XMsg::MigData { last: true, .. }));
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    let send = |mc: &mut Mc, tid: u64| {
        let op = mc.op(4, &format!("m{i}"), vec![OsdOp::read(0, 4096 + i as u64)]);
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        mc.osds[other].on_unknown_message(link, tid, ty, ver, &segs);
        mc.settle();
    };
    mc.osds[dst].t.client_in.clear();
    send(&mut mc, 77);
    // the copy completes; the source's Release is slower than the routing core's
    LATE_RELEASE.with(|c| c.set(src));
    mc.delay = Some(late_release);
    deliver_delayed(&mut mc);
    assert!(
        mc.delayed
            .iter()
            .any(|(_, d, m)| *d == src && matches!(m, XMsg::Release { .. })),
        "the race did not happen"
    );
    assert!(
        mc.osds[other].cl.mig.round.is_none(),
        "the routing core switched"
    );
    send(&mut mc, 78);
    mc.release_delayed();
    mc.run_for(Duration::from_secs(1));
    let seen = &mc.osds[dst].t.client_in;
    let first = |tid: u64| seen.iter().position(|t| *t == tid);
    assert!(first(77).is_some() && first(78).is_some(), "{seen:?}");
    assert!(first(77) < first(78), "op 78 overtook op 77: {seen:?}");
    assert!(mc.osds.iter().all(|o| o.pg.c.dropped_ops.is_empty()));
}

/// A peer message for a PG that already left its core (detached, copy in flight) reaches the PG on its new core
/// (adr 0031 am. 8). Before, the source core created an empty second instance of the PG from the notify.
#[test]
fn peer_message_for_a_detached_pg_reaches_its_new_core() {
    let mut mc = Mc::new(3);
    merge_setup(&mut mc);
    let (_, seed, src, dst) = moving_object(&mc);
    let other = (1..3).find(|c| *c != src && *c != dst).unwrap();
    let spg = SpgT {
        pgid: PgT::new(4, seed),
        shard: denc::types::ShardId::NO_SHARD,
    };
    mc.delay = Some(|_, m| matches!(m, XMsg::MigData { last: true, .. }));
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    assert!(
        mc.osds[src].pg.set.pg(spg).is_none(),
        "detached, copy in flight"
    );
    // a peer still at epoch 10, its link on a core that routes by its old table
    let ty = peer_notify(&mut mc, other, spg, 10);
    assert!(mc.osds[src].pg.set.pg(spg).is_none(), "no second instance");
    // Let the durable import and Release finish while delaying the ACK state handoff.
    mc.delay = Some(|_, m| matches!(m, XMsg::MigHandoff { .. }));
    deliver_delayed(&mut mc);
    assert!(
        mc.delayed.iter().any(|(_, d, m)| {
            *d == dst && matches!(m, XMsg::MigHandoff { pgid, .. } if *pgid == spg.pgid)
        }),
        "the handoff is in flight"
    );
    assert!(mc.osds[dst].cl.mig.round.is_none(), "Release arrived");
    assert!(
        mc.osds[dst].pg.set.pg(spg).is_none(),
        "adoption waits for handoff"
    );
    assert_eq!(
        mc.osds[dst].pg.set.epoch(),
        10,
        "the map waits for adoption"
    );
    mc.release_delayed();
    mc.run_for(Duration::from_secs(1));
    assert_eq!(pool4_cores(&mc).get(&seed), Some(&dst));
    assert_eq!(
        mc.osds[dst].pg.c.in_by_type.get(&ty),
        Some(&1),
        "delivered on the new core"
    );
    assert_eq!(mc.osds[src].pg.c.in_by_type.get(&ty), None);
    assert_eq!(move_drops(&mc), vec![]);
}

/// A peer message that waits on the source core for the round's (held) map moves with its PG (adr 0031 am. 8).
/// Before, it stayed in the source's queue and was dropped there when the map came ("pg owned by another core").
#[test]
fn peer_message_waiting_for_the_held_map_moves_with_its_pg() {
    let mut mc = Mc::new(3);
    merge_setup(&mut mc);
    let (_, seed, src, dst) = moving_object(&mc);
    let other = (1..3).find(|c| *c != src && *c != dst).unwrap();
    let spg = SpgT {
        pgid: PgT::new(4, seed),
        shard: denc::types::ShardId::NO_SHARD,
    };
    // a peer already at epoch 11: its notify waits on the PG's core for the map
    let ty = peer_notify(&mut mc, other, spg, 11);
    assert_eq!(mc.osds[src].pg.set.parked_msgs().0, 1, "waits for map 11");
    mc.deliver(pool4(&mc, 11, 10, 32, 5));
    mc.run_for(Duration::from_secs(1));
    assert_eq!(pool4_cores(&mc).get(&seed), Some(&dst));
    assert_eq!(move_drops(&mc), vec![]);
    assert_eq!(mc.osds[src].pg.set.parked_msgs().0, 0);
    assert_eq!(
        mc.osds[dst].pg.c.in_by_type.get(&ty),
        Some(&1),
        "delivered on the new core"
    );
}

/// A PG leaving its core aborts its in-flight sub-writes at the detach like a merge source (`SubWritesAborted`, adr
/// 0031 am. 8): their repop credits come back before the round ends, not only when the held map drops them
/// (`flow_after_map`). The replica's late replies find no credit, nothing is released twice.
#[test]
fn in_flight_sub_writes_of_a_moving_pg_are_aborted_at_the_detach() {
    let mut p = Pair::of(Mc::with_wal(0, 3, 65536), Mc::with_wal(1, 1, 65536));
    p.up();
    p.flashstore();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let lo = 5;
    // an object of a merge source led by osd.0 on a worker core of osd.0, its target on another core
    let (src, name) = (0..)
        .map(|i| format!("mv{i}"))
        .find_map(|n| {
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            let seed = pgwire::pgmath::object_pg(raw.seed, 32);
            let t = pgwire::pgmath::merge_target(seed, lo);
            let (s, d) = (p.a.owner(1, seed), p.a.owner(1, t));
            let primary = map.pg_to_up_acting(PgT::new(1, seed)).acting_primary;
            (seed >= lo && s != 0 && s != d && primary == 0).then_some((s, n))
        })
        .unwrap();
    let cl = p.a.client(src);
    let op = p.a.op(1, &name, vec![OsdOp::writefull(vec![5u8; 4096])]);
    assert!(p.a.call(src, cl, 1, op).is_empty());
    assert!(
        !p.a.osds[src].pg.flow.idle(),
        "repop charged, still in the outbox"
    );
    let mut m = p.map(11, [10, 10]);
    let pool = m.pools.get_mut(&1).unwrap();
    pool.pg_num_pending = lo;
    pool.pg_num_target = lo;
    pool.last_change = 11;
    // the round runs up to its Release: the sources detached, the map not applied by the workers
    p.a.delay = Some(|_, m| matches!(m, XMsg::Release { .. }));
    p.a.deliver(m.clone());
    assert!(
        !p.a.delayed.is_empty(),
        "the round did not finish its moves"
    );
    assert!(p.a.osds[src].cl.mig.round.is_some());
    assert!(p.a.osds[src].pg.flow.idle(), "aborted at the detach");
    assert_eq!(
        p.a.osds[src].pg.c.link_events.get("repop_credit_aborted"),
        Some(&1)
    );
    p.a.release_delayed();
    // the replica, still in the old interval, answers the aborted repop: no credit to return
    p.settle();
    assert!(p.a.osds.iter().all(|o| o.pg.flow.idle()));
    p.b.deliver(m);
    p.settle();
    p.run_for(Duration::from_secs(5));
    assert!(p.a.osds.iter().all(|o| o.pg.flow.idle()));
    assert_eq!(
        p.a.osds[src].pg.c.link_events.get("repop_credit_aborted"),
        Some(&1)
    );
}

// ---------------------------------------------------------------- review findings: small ones

#[test]
fn core_count_is_capped_at_the_mask_width() {
    assert!(CoreSpec::new(0, 64, 1, 128).is_ok());
    let e = CoreSpec::new(0, 65, 1, 128).unwrap_err();
    assert!(e.contains("at most 64"), "{e}");
}

#[test]
fn active_line_is_logged_whatever_debug_osd_says() {
    let mut mc = Mc::new(1);
    mc.osds[0].levels.set(
        crate::loglevel::Subsys::Osd,
        crate::loglevel::Level::new(0, 0),
    );
    mc.up();
    assert_eq!(mc.osds[0].state, State::Active);
    assert!(
        mc.osds[0]
            .logs
            .iter()
            .any(|l| l.contains(crate::osd::ACTIVE_MARKER)),
        "{:?}",
        mc.osds[0].logs
    );
}

#[test]
fn peer_features_are_only_trusted_for_the_incarnation_they_were_negotiated_with() {
    let mut mc = Mc::new(1);
    mc.up();
    let safe = denc::features::ALL & !denc::features::TENTACLE_BIT;
    let o = &mut mc.osds[0];
    let up_from = o.osdmap().unwrap().osd_info[1].up_from;
    assert_eq!(o.peer_features(1), safe, "no link yet");
    o.cl.peer_feat.insert(1, (up_from, 0x1234));
    assert_eq!(o.peer_features(1), 0x1234);
    // the peer restarted (new up_from): the old link's features say nothing about the new daemon
    o.cl.peer_feat.insert(1, (up_from.wrapping_sub(1), 0x1234));
    assert_eq!(o.peer_features(1), safe);
}

/// The peer's dial won the race (spec 10.3): the accepted cluster link carries the PG traffic, so its negotiated
/// features count like a dialed link's (ECSubWrite v5 to a tentacle peer, spec ec.md 6.1.1), for the incarnation at
/// the address the peer identified with; another address (an older incarnation) says nothing.
#[test]
fn an_accepted_peer_link_records_the_peer_features() {
    let mut mc = Mc::new(1);
    mc.up();
    let safe = denc::features::ALL & !denc::features::TENTACLE_BIT;
    let link = mc.client_as(0, EntityName::osd(1));
    let o = &mut mc.osds[0];
    o.cl.peer_feat.clear();
    let (_, addrs) = o.peer_target(1).unwrap();
    for (a, want) in [
        (denc::types::EntityAddrVec::default(), safe),
        (addrs, 0x1234 | denc::features::TENTACLE_BIT),
    ] {
        let l = o.links.get_mut(&link).unwrap();
        l.msgr = crate::osd::MsgrId::Cluster;
        let p = l.peer.as_mut().unwrap();
        p.addrs = a;
        p.features = 0x1234 | denc::features::TENTACLE_BIT;
        o.link_ready_info(link, crate::osd::Purpose::Accepted);
        assert_eq!(o.peer_features(1), want);
    }
}

#[test]
fn reserved_peer_control_input_is_bounded_and_independent_of_data_credits() {
    let mut mc = Mc::new(2);
    mc.up();
    let source = 1;
    let link = mc.client_as(source, EntityName::osd(1));
    mc.osds[source].links.get_mut(&link).unwrap().msgr = crate::osd::MsgrId::Cluster;
    let pgid = (0..32)
        .map(|seed| PgT::new(1, seed))
        .find(|&pgid| mc.osds[source].pg.set.core_of(pgid) == 0)
        .unwrap();
    let spg = SpgT {
        pgid,
        shard: denc::types::ShardId::NO_SHARD,
    };
    let shard = mc.osds[source].input_shard(pgid);
    let held_data = mc.osds[source].cl.ingress.reserve(shard, 64 << 20).unwrap();
    let body = peering::Body::Peering(
        pgwire::MOSDPGNotify2 {
            spgid: spg,
            notify: pgwire::PgNotify {
                epoch_sent: mc.epoch + 1,
                query_epoch: mc.epoch + 1,
                info: pgwire::PgInfo::dne(spg),
                ..Default::default()
            },
        }
        .into(),
    );
    let (ty, version, _, segments) = body.encode(u64::MAX).unwrap();
    let before = mc.osds[source].cl.out.len();
    for tid in 1..=32 {
        assert!(mc.osds[source].input_ready(link));
        mc.osds[source].on_unknown_message(link, tid, ty, version, &segments);
    }
    assert_eq!(mc.osds[source].cl.out.len(), before + 32);
    mc.osds[source].on_unknown_message(link, 33, ty, version, &segments);
    assert!(!mc.osds[source].input_ready(link));
    assert_eq!(mc.osds[source].cl.out.len(), before + 32);
    assert!(matches!(
        mc.osds[source].links[&link].pending_input,
        Some(crate::osd::PendingInput::Peer { tid: 33, .. })
    ));
    mc.settle(); // future epoch messages retain their ownership on the destination actor
    assert!(!mc.osds[source].input_ready(link));
    let map = mc.map(mc.epoch + 1, 10);
    mc.deliver(map); // map/control progress is not gated by either input pool
    assert!(mc.osds[source].links[&link].pending_input.is_none());
    assert!(mc.osds[source].input_ready(link));
    assert!(mc.osds[source].cl.control_ingress.idle());
    drop(held_data);
}

#[test]
fn peer_lifecycle_messages_create_core_pair_barriers() {
    use ingress::order::Route;
    let mc = Mc::new(2);
    for body in [
        peering::Body::Peering(pgwire::MOSDPGNotify2::default().into()),
        peering::Body::Peering(pgwire::MOSDPGQuery2::default().into()),
        peering::Body::Peering(pgwire::MOSDPGLog::default().into()),
        peering::Body::Peering(pgwire::MOSDPGRemove::default().into()),
    ] {
        let message = XMsg::Pg {
            ingress: Default::default(),
            link: 0,
            from: 1,
            tid: 1,
            prio: pgwire::msgs::PRIO_DEFAULT,
            body: Box::new(body),
        };
        assert_eq!(mc.osds[1].xroute(&message), Route::Ordered);
    }
}

/// The mesh data lane of a PG message (`input_shard`, stamped by `xsend`) belongs to the destination core
/// (`PgSet::core_of`): both come from the PG set's map. A store placement the PG set has not loaded (mount scan of a
/// detached, unloadable or temp-only PG) must not move the lane to another core: the mesh has no such lane to the
/// destination and panics on a misrouted message.
#[test]
fn data_lane_follows_the_pg_set_not_an_unloaded_store_placement() {
    use peering::PgStoreOps;
    let mut mc = Mc::new(2);
    mc.up();
    let o = &mc.osds[0];
    let shards = o.cl.spec.shards;
    let pg_num = o.osdmap().unwrap().pool(1).unwrap().pg_num;
    let pgid = (0..pg_num)
        .map(|seed| PgT::new(1, seed))
        .find(|&p| o.pg.set.core_of(p) == 1)
        .unwrap();
    let other = (0..shards).find(|s| s % 2 == 0).unwrap();
    // the store alone learns an off-hash placement on a shard of core 0
    o.pg.store.place(pgid, other);
    assert_eq!(o.pg.store.shard_of_pg(pgid), Some(other));
    assert_eq!(o.pg.set.core_of(pgid), 1);
    assert_eq!(
        o.input_shard(pgid) % 2,
        1,
        "lane owned by the destination core"
    );
    assert_eq!(o.input_shard(pgid), o.pg.set.pg_shard(pgid) as usize);
}

/// A single-core OSD derives its lane and input-window count from the mounted store: a fixed count indexed past
/// `pending_input` (and the ingress windows) on a device with more shards, so the first op of such a shard panicked.
#[test]
fn single_core_osd_takes_its_shard_count_from_the_mounted_store() {
    let shards = 64;
    // 64 shards need more room than the default device: 2049 WAL blocks select the 4 GiB one
    let mut mc = Mc::with_layout(0, 1, shards, 2049);
    // the single-core production constructor, not the multi-core test boot
    mc.osds.clear();
    let parts = open_nvme(mc.mount(0)).unwrap();
    let o = Osd::<B>::with_pg_store(cfg(mc.whoami), parts.meta, parts.pgs).unwrap();
    assert_eq!(o.cl.spec.shards, shards);
    assert_eq!(o.cl.pending_input.len(), 2 * shards as usize + 1);
}

/// A core routes a peer message by its own placement table, which can lag the owner's (a PG moved at the end of a
/// merge round, adr 0031): the message reaches a core that no longer owns the PG. That core knows better and passes
/// the message on; its PG set would drop it ("pg owned by another core") and no peer re-sends a peering message by
/// itself.
#[test]
fn peer_message_routed_by_a_stale_placement_reaches_the_owner() {
    let mut mc = Mc::new(3);
    mc.up();
    // osd.2's session lives on core 2, whose table still has the default placement of the PG (core 1); cores 0 and 1
    // know it moved to a shard of core 0
    let link = mc.client_as(2, EntityName::osd(2));
    mc.osds[2].links.get_mut(&link).unwrap().msgr = crate::osd::MsgrId::Cluster;
    let pg_num = mc.osds[2].osdmap().unwrap().pool(1).unwrap().pg_num;
    let pgid = (0..pg_num)
        .map(|seed| PgT::new(1, seed))
        .find(|&p| mc.osds[2].pg.set.core_of(p) == 1)
        .unwrap();
    for c in [0, 1] {
        mc.osds[c].set_input_placement(pgid, 3);
        assert_eq!(mc.osds[c].pg.set.core_of(pgid), 0);
    }
    let spg = SpgT {
        pgid,
        shard: denc::types::ShardId::NO_SHARD,
    };
    let body = peering::Body::Peering(
        pgwire::MOSDPGQuery2 {
            spgid: spg,
            query: pgwire::PgQuery {
                ty: pgwire::QueryType::INFO,
                epoch_sent: mc.epoch,
                to: denc::types::ShardId::NO_SHARD,
                from: denc::types::ShardId::NO_SHARD,
                ..Default::default()
            },
        }
        .into(),
    );
    let (ty, ver, _, segs) = body.encode(u64::MAX).unwrap();
    let delivered = |mc: &Mc| {
        mc.osds
            .iter()
            .map(|o| o.pg.c.peering_msgs_in)
            .collect::<Vec<_>>()
    };
    let before = delivered(&mc);
    let fwd = mc.osds[1].cl.fwd_pg;
    mc.osds[2].on_unknown_message(link, 7, ty, ver, &segs);
    mc.settle();
    let after = delivered(&mc);
    assert_eq!(mc.osds[1].cl.fwd_pg, fwd + 1, "core 1 passed it on");
    assert_eq!(
        (after[0] - before[0], after[1] - before[1]),
        (1, 0),
        "the owner's PG set got it"
    );
    for o in &mc.osds {
        assert!(
            !o.pg.set.dropped.contains_key("pg owned by another core"),
            "{:?}",
            o.pg.set.dropped
        );
    }
}

/// A split child lives on its parent's shard (adr 0031). Every core places it from the map itself, and while its map
/// lacks the split it routes the child (named by a peer or client that applied the split first) to the parent already:
/// the route and the lane of a child never change, so nothing is forwarded or reordered, also when the parent's core
/// announces the children late.
#[test]
fn split_children_route_to_their_parent_before_and_after_the_map() {
    let mut mc = Mc::new(3);
    mc.pool4 = 6; // children 6 and 7 hash to other shards than their parents (2, 3)
    mc.up();
    write_read_all(&mut mc, 4, "s", 48, 1);
    let kids: Vec<PgT> = (6..12u32).map(|s| PgT::new(4, s)).collect();
    let want: Vec<u32> = kids
        .iter()
        .map(|k| {
            let parent = PgT::new(4, pgwire::pgmath::ancestor(k.seed, 6));
            mc.osds[0].pg.set.pg_shard(parent)
        })
        .collect();
    assert!(
        kids.iter().zip(&want).any(|(k, w)| (4 + k.seed) % S != *w),
        "a child that hashes to another shard than its parent"
    );
    let check = |mc: &Mc, when: &str| {
        for (c, o) in mc.osds.iter().enumerate() {
            for (k, w) in kids.iter().zip(&want) {
                assert_eq!(o.pg.set.pg_shard(*k), *w, "core {c}, {k} {when}");
                assert_eq!(
                    o.input_shard(*k),
                    *w as usize,
                    "core {c}, lane of {k} {when}"
                );
            }
        }
    };
    check(&mc, "before the split");
    // the parents' cores announce no child: the map alone places them
    mc.delay = Some(|_, m| matches!(m, XMsg::Placement { .. }));
    mc.deliver(pool4(&mc, 11, 10, 12, 12));
    mc.run_for(Duration::from_secs(3));
    assert!(!mc.delayed.is_empty(), "the split announced its children");
    check(&mc, "after the split");
    let at = pool4_cores(&mc);
    for k in &kids {
        assert_eq!(at[&k.seed], mc.osds[1].pg.set.core_of(*k), "{k}");
    }
    read_back(&mut mc, 4, "s", 48);
    mc.release_delayed();
    check(&mc, "after the announcement");
    read_back(&mut mc, 4, "s", 48);
}

/// A peer that applied a split sends for a child before a core of ours has the map. That core routes the message to
/// the parent's core (where the child is split off), not by the child's hash to a core that would park it until the
/// map and then drop it as owned by another core (no peer sends a peering message again by itself).
#[test]
fn split_child_message_on_a_core_behind_the_map_reaches_the_parents_core() {
    let mut mc = Mc::new(3);
    mc.pool4 = 6;
    mc.up();
    let link = mc.client_as(2, EntityName::osd(2));
    mc.osds[2].links.get_mut(&link).unwrap().msgr = crate::osd::MsgrId::Cluster;
    // child 6 hashes to core 2, its parent 2 lives on core 0
    let kid = PgT::new(4, 6);
    assert_eq!(mc.osds[2].pg.set.stored_core(kid), 2);
    assert_eq!(mc.osds[2].pg.set.core_of(PgT::new(4, 2)), 0);
    // core 2 gets the split map late, and the announcement of the children
    mc.delay = Some(|dst, m| dst == 2 && matches!(m, XMsg::Map(_) | XMsg::Placement { .. }));
    mc.deliver(pool4(&mc, 11, 10, 12, 12));
    mc.run_for(Duration::from_secs(1));
    assert_eq!(mc.osds[2].pg.set.epoch(), 10);
    assert!(
        mc.osds[0]
            .pg
            .set
            .pg(SpgT {
                pgid: kid,
                shard: denc::types::ShardId::NO_SHARD
            })
            .is_some()
    );
    let body = peering::Body::Peering(
        pgwire::MOSDPGQuery2 {
            spgid: SpgT {
                pgid: kid,
                shard: denc::types::ShardId::NO_SHARD,
            },
            query: pgwire::PgQuery {
                ty: pgwire::QueryType::INFO,
                epoch_sent: 11,
                to: denc::types::ShardId::NO_SHARD,
                from: denc::types::ShardId::NO_SHARD,
                ..Default::default()
            },
        }
        .into(),
    );
    let (ty, ver, _, segs) = body.encode(u64::MAX).unwrap();
    let delivered = |mc: &Mc| {
        mc.osds
            .iter()
            .map(|o| o.pg.c.peering_msgs_in)
            .collect::<Vec<_>>()
    };
    let before = delivered(&mc);
    let fwd: Vec<u64> = mc.osds.iter().map(|o| o.cl.fwd_pg).collect();
    mc.osds[2].on_unknown_message(link, 7, ty, ver, &segs);
    mc.settle();
    let after = delivered(&mc);
    assert_eq!(
        (
            after[0] - before[0],
            after[1] - before[1],
            after[2] - before[2]
        ),
        (1, 0, 0),
        "the parent's core got it"
    );
    assert_eq!(mc.osds[0].cl.fwd_pg, fwd[0], "no second hop");
    assert_eq!(mc.osds[1].cl.fwd_pg, fwd[1], "no second hop");
    mc.release_delayed();
    mc.run_for(Duration::from_secs(1));
    for o in &mc.osds {
        assert_eq!(o.pg.set.core_of(kid), 0);
        assert!(
            !o.pg.set.dropped.contains_key("pg owned by another core"),
            "{:?}",
            o.pg.set.dropped
        );
    }
}

#[test]
fn marked_cross_core_reply_without_live_attempt_is_suppressed() {
    let mut mc = Mc::new(2);
    mc.up();
    let link = mc.client(1);
    let mut read = OsdOp::read(0, 6);
    read.set_outdata_parts([
        (bytes::Bytes::from_static(b"abc"), Default::default()),
        (bytes::Bytes::from_static(b"def"), Default::default()),
    ]);
    let reply = MOSDOpReply {
        ops: vec![read],
        ..Default::default()
    };
    mc.osds[1].on_xmsg(
        0,
        XMsg::ClientReply {
            link,
            tid: 51,
            retry: 0,
            reply: Box::new(reply),
        },
        mc.t,
    );
    assert!(mc.osds[1].t.out.iter().all(|frame| frame.1 != 51));
}

#[test]
fn forwarding_to_a_stalled_core_is_bounded_and_held_in_order() {
    let mut mc = Mc::new(2);
    mc.up();
    let link = mc.client(1);
    // an object whose PG lives on core 0; core 1's outbox does not move while the ops are routed: core 0 "does not keep up"
    let name = (0..)
        .map(|i| format!("o{i}"))
        .find(|n| {
            let op = mc.op(1, n, vec![OsdOp::read(0, 1)]);
            mc.owner(1, op.pgid.pgid.seed) == 0
        })
        .unwrap();
    let before = mc.osds[1].cl.out.len_to(0);
    let t = mc.t;
    let lane = mc.osds[1].cl.xout_lane_max();
    let total = (lane + 50) as u64;
    for tid in 0..total {
        let op = mc.op(1, &name, vec![OsdOp::read(0, 1)]);
        mc.osds[1].set_now(t);
        mc.osds[1].route_client_op(link, tid, op);
    }
    assert!(mc.osds[1].cl.out.len_to(0) <= lane + before, "unbounded");
    assert!(mc.osds[1].cl.xout_wait[0].len() >= 50, "overflow waits");
    assert!(
        mc.replies(1, link).is_empty(),
        "no reply (no EAGAIN) while it waits"
    );
    // new input for the same destination is held behind the waiting ops (arrival order)
    let late = mc.op(1, &name, vec![OsdOp::read(0, 1)]);
    mc.osds[1].admit_client_op(link, total, late, 0);
    assert_eq!(mc.osds[1].cl.pending_count, 1);
    assert_eq!(
        mc.osds[1].links.get(&link).unwrap().held.1,
        crate::utilization::HoldWhy::Xout(0),
        "the hold names the full destination"
    );
    mc.settle();
    assert!(mc.osds[1].cl.xout_wait[0].is_empty());
    let r = mc.replies(1, link);
    assert_eq!(r.len() as u64, total + 1, "every op answered");
    assert!(r.iter().all(|(_, r)| r.result != -11), "no EAGAIN");
    assert!(r.windows(2).all(|w| w[0].0 < w[1].0), "in order");
}

/// OSD-15: the cross-core bound applies per destination lane, so a core that stops draining its inbox only holds the
/// input bound for it. Core 0 keeps serving its own PGs and a healthy worker's while the lane to the frozen core is full,
/// and the input bound for the frozen core resumes and completes once it drains again.
#[test]
fn xout_full_lane_does_not_hold_other_cores() {
    use crate::utilization::HoldWhy;
    let frozen = 1;
    let mut mc = Mc::new(3);
    mc.up();
    let link_b = mc.client(0);
    let link_ok = mc.client(0);
    // one object per destination: this core (0), the frozen worker (1), the healthy worker (2)
    let mut names = [None, None, None];
    for i in 0.. {
        let name = format!("o{i}");
        let op = mc.op(1, &name, vec![OsdOp::read(0, 1)]);
        let owner = mc.owner(1, op.pgid.pgid.seed);
        if names[owner].is_none() {
            names[owner] = Some(name);
        }
        if names.iter().all(Option::is_some) {
            break;
        }
    }
    let [Some(local), Some(stuck), Some(healthy)] = names else {
        unreachable!()
    };
    // the frozen core never drains: its lane fills to the bound and stops there
    let lane = mc.osds[0].cl.xout_lane_max();
    let t = mc.t;
    let before = mc.osds[0].cl.out.len_to(frozen);
    for tid in 0..lane as u64 {
        let op = mc.op(1, &stuck, vec![OsdOp::read(0, 1)]);
        mc.osds[0].set_now(t);
        mc.osds[0].route_client_op(link_b, tid, op);
    }
    assert_eq!(
        mc.osds[0].cl.out.len_to(frozen),
        before + lane,
        "the lane to the frozen core is full"
    );
    // an op routed while the lane is full waits for that destination only
    let op = mc.op(1, &stuck, vec![OsdOp::read(0, 1)]);
    mc.osds[0].route_client_op(link_b, lane as u64, op);
    assert_eq!(mc.osds[0].cl.xout_wait[frozen].len(), 1, "waits for it");
    // client input bound for the frozen core is held, and the hold names the destination
    let op = mc.op(1, &stuck, vec![OsdOp::read(0, 1)]);
    let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
    mc.osds[0].on_unknown_message(link_b, lane as u64 + 1, ty, ver, &segs);
    assert_eq!(mc.osds[0].cl.pending_count, 1, "held, not answered");
    assert_eq!(
        mc.osds[0].links.get(&link_b).unwrap().held.1,
        HoldWhy::Xout(frozen)
    );
    // other destinations are unaffected: this core's own PGs and the healthy worker's answer while core 1 is frozen
    for (tid, name) in [(1u64, &local), (2, &healthy)] {
        let op = mc.op(1, name, vec![OsdOp::read(0, 1)]);
        let t = mc.t;
        mc.osds[0].set_now(t);
        mc.osds[0].admit_client_op(link_ok, tid, op, 0);
        assert_eq!(
            mc.osds[0].cl.pending_count, 1,
            "only the input for the full destination is held"
        );
        mc.settle_but(Some(frozen));
        let r = mc.replies(0, link_ok);
        assert_eq!(r.len(), 1, "answered while the other lane is full");
        assert_ne!(r[0].1.result, -11, "served, not EAGAIN");
    }
    assert!(mc.osds[0].cl.out.len_to(frozen) <= before + lane, "bounded");
    assert_eq!(mc.osds[0].cl.pending_count, 1, "still held for core 1");
    assert_eq!(mc.osds[0].cl.xout_wait[frozen].len(), 1);
    // core 1 drains again: the waiting and the held op complete, in order
    mc.settle();
    assert_eq!(mc.osds[0].cl.pending_count, 0, "the held input resumed");
    assert!(mc.osds[0].cl.xout_wait[frozen].is_empty());
    let r = mc.replies(0, link_b);
    assert_eq!(r.len(), lane + 2, "every op for core 1 answered");
    assert!(r.iter().all(|(_, r)| r.result != -11), "no EAGAIN");
    assert!(r.windows(2).all(|w| w[0].0 < w[1].0), "in order");
}

/// ADR 0021 am. 8 regression: an op parked on a cold tree page must run when the page load finishes (store wake),
/// not at the next timer tick (~1 s stalls at QD1: nothing else drives `pg_post`).
#[test]
fn cold_read_is_not_parked_until_the_next_tick() {
    let mut mc = Mc::new(1);
    mc.up();
    write_read_all(&mut mc, 1, "obj", 8, 1);
    // enough objects for a multi-page tree
    let c = mc.client(0);
    for i in 0..1500usize {
        let op = mc.op(
            1,
            &format!("fill{i}"),
            vec![OsdOp::writefull(vec![1u8; 512])],
        );
        let r = mc.call(0, c, 10_000 + i as u64, op);
        assert_eq!(r.len(), 1, "fill {i}");
        assert_eq!(r[0].1.result, 0);
    }
    for o in &mut mc.osds {
        o.pg.store
            .with_store(|s| s.checkpoint(&store::Mounting::for_tests()).unwrap()); // restart then loads pages lazily
    }
    mc.restart(); // cold page cache
    let m = mc.map(12, 12);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    let c = mc.client(0);
    for i in 0..8usize {
        let op = mc.op(1, &format!("obj{i}"), vec![OsdOp::read(0, 4096 + i as u64)]);
        let t0 = mc.t;
        let r = mc.call(0, c, 500 + i as u64, op);
        assert_eq!(r.len(), 1, "read {i} still parked after settle");
        assert_eq!(r[0].1.ops[0].outdata, vec![(i % 251) as u8; 4096 + i]);
        assert!(
            mc.t - t0 < Duration::from_millis(50),
            "read {i}: {:?}",
            mc.t - t0
        );
    }
}

/// ADR 0043 am. 9: a burst of reads of cold objects (many gated ops waiting for different tree pages) all complete
/// from the store wakes alone (no timer), and the wakes skip the ops whose pages did not arrive.
#[test]
fn a_burst_of_cold_reads_is_woken_by_page_tokens() {
    let mut mc = Mc::new(1);
    mc.up();
    write_read_all(&mut mc, 1, "obj", 8, 1);
    let c = mc.client(0);
    for i in 0..1500usize {
        let op = mc.op(
            1,
            &format!("fill{i}"),
            vec![OsdOp::writefull(vec![(i % 200) as u8; 512])],
        );
        let r = mc.call(0, c, 10_000 + i as u64, op);
        assert_eq!(r[0].1.result, 0, "fill {i}");
    }
    for o in &mut mc.osds {
        o.pg.store
            .with_store(|s| s.checkpoint(&store::Mounting::for_tests()).unwrap());
    }
    mc.restart(); // cold page cache
    let m = mc.map(12, 12);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    let c = mc.client(0);
    let t0 = mc.t;
    let n = 96usize;
    for k in 0..n {
        let i = (k * 15) % 1500;
        let op = mc.op(1, &format!("fill{i}"), vec![OsdOp::read(0, 512)]);
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t = mc.t;
        mc.osds[0].set_now(t);
        mc.osds[0].on_unknown_message(c, 700 + k as u64, ty, ver, &segs);
    }
    mc.settle();
    let r = mc.replies(0, c);
    assert_eq!(
        r.len(),
        n,
        "every cold read answered by the store wakes alone"
    );
    for (tid, rep) in &r {
        let i = ((*tid as usize - 700) * 15) % 1500;
        assert_eq!(rep.result, 0);
        assert_eq!(rep.ops[0].outdata, vec![(i % 200) as u8; 512], "fill{i}");
    }
    assert!(mc.t - t0 < Duration::from_millis(50), "{:?}", mc.t - t0);
    let (probes, skips) = mc.osds[0]
        .pg
        .eng
        .values()
        .fold((0, 0), |a, e| (a.0 + e.c.wake_probes, a.1 + e.c.wake_skips));
    assert!(
        skips > 0,
        "no wake skipped an op (probes {probes}): the tokens are not used"
    );
}

/// GitHub #2: a full active gate queues BLOCK in the outer pg_run, while
/// pg_exec's post pass can release it from a nested pg_run. Check the actual
/// transport queue, including a client link owned by a different core.
#[test]
fn gate_overflow_sends_block_before_its_nested_unblock() {
    use opwire::consts::backoff as bo;
    for link_core in [0, 1] {
        let mut mc = Mc::new(2);
        mc.up();
        let name = (0..)
            .map(|i| format!("overflow{i}"))
            .find(|n| mc.owner(1, mc.op(1, n, vec![OsdOp::stat()]).pgid.pgid.seed) == 0)
            .unwrap();
        let cl = mc.client(link_core);
        let create = mc.op(1, &name, vec![OsdOp::writefull(vec![9; 8])]);
        assert_eq!(mc.call(link_core, cl, 1, create)[0].1.result, 0);
        let op = mc.op(1, &name, vec![OsdOp::read(0, 8)]);
        let spg = op.pgid;
        let shard = mc.osds[0].input_shard(spg.pgid) as u32;
        mc.osds[0].pg.store.deny_admission_shard.set(Some(shard));
        for tid in 2..4098 {
            mc.osds[0].pg_client_primary(cl, tid, Box::new(op.clone()));
        }
        // A resend at a full gate must coalesce before overflow/backoff handling.
        let mut duplicate = op.clone();
        duplicate.retry_attempt = 5;
        mc.osds[0].pg_client_primary(cl, 2, Box::new(duplicate));
        assert_eq!(mc.osds[0].pg.eng[&spg].parked_len(), 4096);
        assert!(mc.osds[0].pg.eng[&spg].quiet_without_wake());
        assert!(!mc.osds[0].pg.eng_sticky.contains(&spg));
        assert_eq!(mc.osds[0].pg.eng[&spg].c.backoffs, 0);
        // Admission returns between events; the gate is still full when the next
        // request enters. Its pg_exec post pass now releases the new backoff.
        mc.osds[0].pg.store.deny_admission_shard.set(None);
        mc.osds[0].pg_client_primary(cl, 4098, Box::new(op.clone()));
        mc.settle();
        let backoffs: Vec<_> = mc.osds[link_core]
            .t
            .out
            .iter()
            .filter(|f| f.0 == cl)
            .filter_map(
                |(_, _, (ty, ver, _), segs)| match opwire::decode_client(*ty, *ver, segs) {
                    Ok(ClientMsg::Backoff(b)) => Some(b),
                    _ => None,
                },
            )
            .collect();
        assert_eq!(backoffs.len(), 2, "link core {link_core}: {backoffs:?}");
        assert_eq!(
            backoffs.iter().map(|b| b.op).collect::<Vec<_>>(),
            vec![bo::BLOCK, bo::UNBLOCK],
            "link core {link_core}: backoff wire order"
        );
        assert_eq!(backoffs[0].id, backoffs[1].id);
        assert_eq!(backoffs[0].begin, backoffs[1].begin);
        assert_eq!(backoffs[0].end, backoffs[1].end);
        // Late ACK consumes Deleting. The overflowed op can then be resent and
        // answered, with no lingering backoff covering its session.
        let ack = opwire::MOSDBackoff {
            op: bo::ACK_BLOCK,
            ..backoffs[0].clone()
        };
        mc.osds[0].pg_backoff_ack(cl, ack);
        mc.settle();
        let replies = mc.replies(link_core, cl);
        assert_eq!(replies.len(), 4096);
        assert!(replies.iter().all(|(_, r)| r.result == 0));
        assert_eq!(
            replies
                .iter()
                .find(|(tid, _)| *tid == 2)
                .unwrap()
                .1
                .retry_attempt,
            5
        );
        let reply = mc.call(link_core, cl, 4098, op);
        assert_eq!(reply.len(), 1);
        assert_eq!(reply[0].1.result, 0);
        assert_eq!(mc.osds[0].pg.eng[&spg].parked_len(), 0);
        assert!(
            !mc.osds[0].pg.eng[&spg]
                .dump_state()
                .contains("backoffs_live=true")
        );
    }
}

/// A retained sweep must leave the host's sticky/pending scheduling while admission is closed.
#[test]
fn gate_continuation_sleeps_until_admission_wakes_the_host() {
    use peering::wake::WakeSet;
    let mut mc = Mc::new(1);
    mc.up();
    let cl = mc.client(0);
    let create = mc.op(1, "admission-resume", vec![OsdOp::writefull(vec![9; 8])]);
    assert_eq!(mc.call(0, cl, 1, create)[0].1.result, 0);
    let op = mc.op(1, "admission-resume", vec![OsdOp::read(0, 8)]);
    let spg = op.pgid;
    let shard = mc.osds[0].input_shard(spg.pgid) as u32;
    mc.osds[0].pg.store.deny_admission_shard.set(Some(shard));
    for tid in 2..1002 {
        mc.osds[0].pg_client_primary(cl, tid, Box::new(op.clone()));
    }
    mc.osds[0].pg.store.deny_admission_shard.set(None);
    mc.osds[0].pg_run(spg, |e, env| e.retry_woken(env, &WakeSet::ALL));
    assert!(mc.osds[0].pg.eng[&spg].runs_again());
    mc.osds[0].pg.store.deny_admission_shard.set(Some(shard));
    mc.osds[0].pg.share.pending = false;
    mc.osds[0].pg_run(spg, |e, env| e.retry_woken(env, &WakeSet::NONE));
    assert!(!mc.osds[0].pg.share.pending);
    assert!(!mc.osds[0].pg.eng_sticky.contains(&spg));
    let visits = mc.osds[0].pg.eng[&spg].c.gate_visit_steps;
    for _ in 0..10 {
        mc.osds[0].pg_post();
    }
    assert_eq!(mc.osds[0].pg.eng[&spg].c.gate_visit_steps, visits);
    mc.osds[0].pg.store.deny_admission_shard.set(None);
    mc.osds[0].pg.wake.push(999); // FIFO/admission wake, not any old read token
    mc.osds[0].pg_post();
    mc.settle();
    let mut replies = mc.replies(0, cl);
    replies.sort_by_key(|(tid, _)| *tid);
    assert_eq!(
        replies.iter().map(|(tid, _)| *tid).collect::<Vec<_>>(),
        (2..1002).collect::<Vec<_>>()
    );
    assert!(
        replies
            .iter()
            .all(|(_, r)| r.result == 0 && r.ops[0].outdata == vec![9; 8])
    );
    assert!(!mc.osds[0].pg.eng[&spg].has_parked());
}

/// Wake sources of parked ops without any other op arriving: reads gated only on store page loads are no sticky PG
/// (visited only when the store woke); a PG pass with an empty wake and no state change leaves them alone, and the
/// next store wake alone answers them.
#[test]
fn cold_parked_reads_are_woken_by_the_store_wake_alone_and_not_swept_by_other_passes() {
    let mut mc = Mc::new(1);
    mc.up();
    write_read_all(&mut mc, 1, "obj", 8, 1);
    let c = mc.client(0);
    for i in 0..1500usize {
        let op = mc.op(
            1,
            &format!("fill{i}"),
            vec![OsdOp::writefull(vec![(i % 200) as u8; 512])],
        );
        let r = mc.call(0, c, 10_000 + i as u64, op);
        assert_eq!(r[0].1.result, 0, "fill {i}");
    }
    for o in &mut mc.osds {
        o.pg.store
            .with_store(|s| s.checkpoint(&store::Mounting::for_tests()).unwrap());
    }
    mc.restart();
    let m = mc.map(12, 12);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    let c = mc.client(0);
    let n = 24usize;
    for k in 0..n {
        let i = (k * 61) % 1500;
        let op = mc.op(1, &format!("fill{i}"), vec![OsdOp::read(0, 512)]);
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t = mc.t;
        mc.osds[0].set_now(t);
        mc.osds[0].on_unknown_message(c, 900 + k as u64, ty, ver, &segs);
    }
    let o = &mut mc.osds[0];
    assert!(!o.pg.eng_parked.is_empty(), "cold reads must park");
    assert!(
        o.pg.eng_sticky.is_empty(),
        "only store loads gate them: no PG is visited on every pass"
    );
    // passes with nothing woken and no PG touched leave the parked PGs alone (engine counters do not move)
    let before: Vec<_> =
        o.pg.eng
            .values()
            .map(|e| (e.c.wake_probes, e.c.wake_skips))
            .collect();
    let (gate_skip, tick_all) = (o.perf.op.gate_skip, o.pg.wake.any());
    assert!(!tick_all);
    for _ in 0..5 {
        o.pg_post();
    }
    let after: Vec<_> =
        o.pg.eng
            .values()
            .map(|e| (e.c.wake_probes, e.c.wake_skips))
            .collect();
    assert_eq!(before, after, "an empty-wake pass probed parked ops");
    assert_eq!(gate_skip, o.perf.op.gate_skip);
    // the store wakes alone answer every read
    mc.settle();
    assert_eq!(mc.replies(0, c).len(), n, "reads answered by store wakes");
    assert!(mc.osds[0].pg.eng_parked.is_empty());
}

/// OSD-4 (lost store wake-up): a read gated on a prefetch run of its cold data (tree pages warm, data not cached) is run
/// by the store wake of that run's completion alone. The loop below moves only store completions and simulated device
/// time, never a timer: no `pg_tick` (whose lost-wake check would run it, counted in `lost_wake`) can release it.
#[test]
fn a_prefetch_gated_read_runs_on_its_store_wake_without_pg_tick() {
    let mut mc = Mc::new(1);
    mc.up();
    write_read_all(&mut mc, 1, "obj", 8, 1);
    let c = mc.client(0);
    let data: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
    let op = mc.op(1, "big", vec![OsdOp::writefull(data.clone())]);
    assert_eq!(mc.call(0, c, 100, op)[0].1.result, 0);
    for o in &mut mc.osds {
        o.pg.store
            .with_store(|s| s.checkpoint(&store::Mounting::for_tests()).unwrap());
    }
    mc.restart(); // cold page and data caches
    let m = mc.map(12, 12);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    let c = mc.client(0);
    // tree pages and object state in: only the data is cold
    let op = mc.op(1, "big", vec![OsdOp::stat()]);
    assert_eq!(mc.call(0, c, 200, op)[0].1.result, 0);
    let pf0 = store::dbg::PF_SUBMIT.load(std::sync::atomic::Ordering::Relaxed);
    let op = mc.op(1, "big", vec![OsdOp::read(0, data.len() as u64)]);
    let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
    let t = mc.t;
    mc.osds[0].set_now(t);
    mc.osds[0].on_unknown_message(c, 300, ty, ver, &segs);
    assert!(
        !mc.osds[0].pg.eng_parked.is_empty(),
        "the cold read must park at the gate"
    );
    assert!(
        store::dbg::PF_SUBMIT.load(std::sync::atomic::Ordering::Relaxed) > pf0,
        "the gate probe must have submitted a prefetch run"
    );
    let lost0 = mc.osds[0].perf.op.lost_wake;
    let mut got = Vec::new();
    for _ in 0..2000 {
        let t = mc.t;
        let moved = mc.osds[0].poll_store(t);
        got.extend(mc.replies(0, c));
        if !got.is_empty() {
            break;
        }
        if !moved {
            mc.t += Duration::from_millis(1);
            mc.osds[0].pg.store.with_store(|s| s.idle());
        }
    }
    assert_eq!(got.len(), 1, "the store wake alone must answer the read");
    assert_eq!(got[0].1.result, 0);
    assert_eq!(got[0].1.ops[0].outdata, data);
    assert!(mc.osds[0].pg.eng_parked.is_empty());
    assert_eq!(
        mc.osds[0].perf.op.lost_wake, lost0,
        "no lost-wake check ran"
    );
}

/// The leaf completion must release the refused lookup even when lazy free
/// starts a read in the same poll and will finish without a gate wake.
#[test]
fn cold_omap_lookup_replies_while_a_detached_subtree_read_is_pending() {
    let mut mc = Mc::new(1);
    mc.up();
    let client = mc.client(0);
    let key = |i: u32| format!("{i:08}/{:x<96}", "").into_bytes();
    let value = vec![7u8; 512];
    let kv = (0..256).map(|i| (key(i), value.clone())).collect();
    let write = mc.op(1, "cold-omap", vec![OsdOp::omap_set_vals(&kv)]);
    let spg = write.pgid;
    let shard = mc.osds[0]
        .pg
        .store
        .with_store(|s| s.shard_of(&storeadapt::pg_coll(spg)));
    mc.osds[0].pg.store.with_store(|s| {
        s.shards[shard].omap_runs = false;
        s.shards[shard].val_comp_min = 0;
    });
    assert_eq!(mc.call(0, client, 1, write)[0].1.result, 0);
    mc.osds[0].pg.store.with_store(|s| {
        s.checkpoint(&store::Mounting::for_tests()).unwrap();
        s.drop_caches();
    });
    // Warm the object metadata and leave the last OMAP leaf cold.
    mc.osds[0].pg.eng.get_mut(&spg).unwrap().drop_obj_cache();
    let stat = mc.op(1, "cold-omap", vec![OsdOp::stat()]);
    assert_eq!(mc.call(0, client, 2, stat)[0].1.result, 0);
    let key = key(255);
    let mut get = OsdOp::omap_rm_keys(&BTreeSet::from([key.clone()]));
    get.op = opwire::consts::op::OMAP_GET_VALS_BY_KEYS;
    let (ty, ver, _, segs) = ClientMsg::Op(mc.op(1, "cold-omap", vec![get]))
        .encode(u64::MAX)
        .unwrap();
    let osd = &mut mc.osds[0];
    let refused = osd.pg.eng[&spg].c.parked_scan;
    let lost = osd.perf.op.lost_wake;
    osd.pg.store.with_store(|s| s.take_rm_progress());
    osd.set_now(mc.t);
    osd.on_unknown_message(client, 3, ty, ver, &segs);
    assert_eq!(osd.pg.eng[&spg].c.parked_scan, refused + 1);
    assert_eq!(osd.pg.eng[&spg].parked_len(), 1);
    osd.pg.store.with_store(|s| {
        let sh = &mut s.shards[shard].sh;
        assert_eq!(sh.page_reads_inflight(), 1);
        // Seed one detached read for the poll that reaps the OMAP leaf.
        // Block zero is outside the tree, so the drain drops this damaged entry.
        sh.state_mut().tree.set_lazy(
            true,
            vec![store::tree::Dead {
                addr: 0,
                crc: 0,
                level: 1,
            }],
        );
        s.idle();
    });
    assert!(osd.poll_store(mc.t));
    osd.pg.store.with_store(|s| {
        let sh = &s.shards[shard].sh;
        assert_eq!(sh.state().tree.dead_len(), 1);
        assert_eq!(sh.page_reads_inflight(), 1);
    });
    let replies = mc.replies(0, client);
    assert_eq!(replies.len(), 1, "the leaf completion alone must answer");
    assert!(!mc.osds[0].pg.eng_parked.contains(&spg));
    assert_eq!(mc.osds[0].perf.op.lost_wake, lost);
    assert_eq!((replies[0].0, replies[0].1.result), (3, 0));
    let got: BTreeMap<Vec<u8>, Vec<u8>> = denc::from_slice(&replies[0].1.ops[0].outdata).unwrap();
    assert_eq!(got, BTreeMap::from([(key, value)]));
}

/// Cost per op of a warm PG while many OTHER PGs have ops parked on cold store loads (efficiency review #28): the
/// parked PGs wait for store wakes only, so an op on the hot PG must not pay for them. Prints wall ns per `stat` op with
/// 0 and with every other PG parked; the second must not grow with the number of parked PGs.
/// `N=20000 ROUNDS=5 cargo test --release -p osd --lib perf_parked_walk -- --ignored --nocapture`
#[test]
#[ignore = "T4: cost per op of a warm PG while other PGs wait on cold store loads"]
fn perf_parked_walk() {
    let env = |k: &str, d: usize| -> usize {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let (n, rounds) = (env("N", 20_000), env("ROUNDS", 5));
    let fill = 2500usize;
    let mut mc = Mc::new(1);
    mc.up();
    write_read_all(&mut mc, 1, "obj", 8, 1);
    let c = mc.client(0);
    for i in 0..fill {
        let op = mc.op(
            1,
            &format!("fill{i}"),
            vec![OsdOp::writefull(vec![(i % 200) as u8; 512])],
        );
        let mut r = mc.call(0, c, 10_000 + i as u64, op);
        for _ in 0..50 {
            if !r.is_empty() {
                break;
            }
            mc.run_for(Duration::from_millis(100));
            r = mc.replies(0, c);
        }
        if let Some(r0) = r.first() {
            assert_eq!(r0.1.result, 0, "fill {i}");
        }
    }
    for o in &mut mc.osds {
        o.pg.store
            .with_store(|s| s.checkpoint(&store::Mounting::for_tests()).unwrap());
    }
    let map = mc.osds[0].osdmap().unwrap().clone();
    let pg_of = |n: &str| {
        let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
        pgwire::pgmath::object_pg(raw.seed, 32)
    };
    let hot = "fill0";
    let hot_pg = pg_of(hot);
    // one cold object per other PG
    let mut cold: BTreeMap<u32, usize> = BTreeMap::new();
    for i in 1..fill {
        let pg = pg_of(&format!("fill{i}"));
        if pg != hot_pg {
            cold.entry(pg).or_insert(i);
        }
    }
    for (label, parked) in [("parked0", false), ("parked", true)] {
        let mut ns = Vec::new();
        let mut npg = 0;
        for round in 0..rounds {
            mc.restart();
            let m = mc.map(12 + round as u32 + if parked { 100 } else { 0 }, 12);
            mc.deliver(m);
            mc.run_for(Duration::from_secs(3));
            let c = mc.client(0);
            // warm the hot object (stat answers from the object cache)
            let op = mc.op(1, hot, vec![OsdOp::stat()]);
            assert_eq!(mc.call(0, c, 400, op)[0].1.result, 0);
            if parked {
                for (k, i) in cold.values().enumerate() {
                    let op = mc.op(1, &format!("fill{i}"), vec![OsdOp::read(0, 512)]);
                    let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
                    let t = mc.t;
                    mc.osds[0].set_now(t);
                    mc.osds[0].on_unknown_message(c, 500 + k as u64, ty, ver, &segs);
                }
                npg = mc.osds[0].pg.eng_parked.len();
                assert!(npg > 8, "cold reads must park ({npg} PGs)");
            }
            let msgs: Vec<_> = (0..n)
                .map(|k| {
                    let op = mc.op(1, hot, vec![OsdOp::stat()]);
                    (
                        1_000_000 + k as u64,
                        ClientMsg::Op(op).encode(u64::MAX).unwrap(),
                    )
                })
                .collect();
            let t0 = std::time::Instant::now();
            for (tid, (ty, ver, _c, segs)) in &msgs {
                let t = mc.t;
                mc.osds[0].set_now(t);
                mc.osds[0].on_unknown_message(c, *tid, *ty, *ver, segs);
            }
            ns.push(t0.elapsed().as_nanos() as u64 / n as u64);
            mc.settle();
        }
        ns.sort_unstable();
        println!(
            "{label}: parked PGs {npg}, ns/op min {} median {} (N={n}, {rounds} rounds)",
            ns[0],
            ns[ns.len() / 2]
        );
    }
}

/// Cost of a burst of cold reads through the real store (sim device without latency): wall time of the burst per op and
/// the gate probes the wakes cost.
/// `FILL=6000 N=512 ROUNDS=5 cargo test --release -p osd --lib perf_cold_burst -- --ignored --nocapture`
#[test]
#[ignore = "T4: cost of a burst of cold reads through the store"]
fn perf_cold_burst() {
    let env = |k: &str, d: usize| -> usize {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let (fill, n, rounds) = (env("FILL", 2500), env("N", 512), env("ROUNDS", 5));
    // KIND=read (4 KiB-class read), rmw (64 B overwrite inside a block: boundary block read), omap (4 KiB omap value set)
    let kind = std::env::var("KIND").unwrap_or_else(|_| "read".into());
    let mut om = BTreeMap::new();
    om.insert(b"key".to_vec(), vec![5u8; 4096]);
    let mut mc = Mc::new(1);
    mc.up();
    write_read_all(&mut mc, 1, "obj", 8, 1);
    let c = mc.client(0);
    for i in 0..fill {
        let op = mc.op(
            1,
            &format!("fill{i}"),
            vec![OsdOp::writefull(vec![(i % 200) as u8; 512])],
        );
        let mut r = mc.call(0, c, 10_000 + i as u64, op);
        for _ in 0..50 {
            if !r.is_empty() {
                break;
            }
            mc.run_for(Duration::from_millis(100)); // the sim device answers in real time
            r = mc.replies(0, c);
        }
        assert_eq!(r[0].1.result, 0, "fill {i}");
    }
    for o in &mut mc.osds {
        o.pg.store
            .with_store(|s| s.checkpoint(&store::Mounting::for_tests()).unwrap());
    }
    let (mut ns, mut probes, mut skips, mut alls) = (Vec::new(), 0u64, 0u64, 0u64);
    let mut lost = 0;
    let mut ns_burst: Vec<u64> = Vec::new();
    let mut lat_ms: Vec<u64> = Vec::new();
    let mut sim_ms = 0u64;
    for round in 0..rounds {
        mc.restart(); // cold page cache
        let m = mc.map(12 + round as u32, 12 + round as u32);
        mc.deliver(m);
        mc.run_for(Duration::from_secs(3));
        let c = mc.client(0);
        let mut s = 0x9E37_79B9_7F4A_7C15u64 ^ round as u64;
        let mut msgs = Vec::new();
        for k in 0..n {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let i = (s % fill as u64) as usize;
            let ops = match kind.as_str() {
                "rmw" => vec![OsdOp::write(100, vec![9u8; 64])],
                "omap" => vec![OsdOp::omap_set_vals(&om)],
                _ => vec![OsdOp::read(0, 512)],
            };
            let op = mc.op(1, &format!("fill{i}"), ops);
            msgs.push((700 + k as u64, ClientMsg::Op(op).encode(u64::MAX).unwrap()));
        }
        let t0 = std::time::Instant::now();
        for (tid, (ty, ver, _c, segs)) in &msgs {
            let t = mc.t;
            mc.osds[0].set_now(t);
            mc.osds[0].on_unknown_message(c, *tid, *ty, *ver, segs);
        }
        mc.settle();
        ns_burst.push(t0.elapsed().as_nanos() as u64);
        let sim0 = mc.t;
        let mut got = mc.replies(0, c).len();
        lat_ms.extend(std::iter::repeat_n(0u64, got));
        for _ in 0..400 {
            if got == n {
                break;
            }
            mc.run_for(Duration::from_millis(100)); // durable acks of the write kinds
            let k = mc.replies(0, c).len();
            got += k;
            lat_ms.extend(std::iter::repeat_n((mc.t - sim0).as_millis() as u64, k));
        }
        sim_ms += (mc.t - sim0).as_millis() as u64;
        ns.push(t0.elapsed().as_nanos() as u64);
        lost += mc.osds[0]
            .logs
            .iter()
            .filter(|l| l.contains("lost store wake-up"))
            .count();
        if got != n {
            for e in mc.osds[0].pg.eng.values() {
                eprintln!("{}", e.dump_state());
            }
            eprintln!("{}", peering::PgStoreOps::diag(&mc.osds[0].pg.store));
        }
        assert_eq!(got, n);
        for e in mc.osds[0].pg.eng.values() {
            probes += e.c.wake_probes;
            skips += e.c.wake_skips;
            alls += e.c.wake_all;
        }
    }
    ns.sort_unstable();
    ns_burst.sort_unstable();
    eprintln!(
        "burst + first settle only: ns/op median={} max={}",
        ns_burst[ns_burst.len() / 2] / n as u64,
        ns_burst[ns_burst.len() - 1] / n as u64
    );
    lat_ms.sort_unstable();
    let lq = |p: f64| lat_ms[((lat_ms.len() as f64 * p) as usize).min(lat_ms.len() - 1)];
    eprintln!(
        "sim completion ms after the burst settled: p50={} p90={} p99={} p99.99={} max={}",
        lq(0.5),
        lq(0.9),
        lq(0.99),
        lq(0.9999),
        lat_ms[lat_ms.len() - 1]
    );
    eprintln!(
        "fill={fill} burst={n} kind={kind}: ns/op median={} min={} max={}; gate probes={probes} skips={skips} all-wakes={alls} tick-rescues={lost} sim-ms-after-burst-settle={}/round (all rounds)",
        ns[ns.len() / 2] / n as u64,
        ns[0] / n as u64,
        ns[ns.len() - 1] / n as u64,
        sim_ms / rounds as u64,
    );
}

/// A pool created at a later epoch than the OSDs' boot, 128 PGs, PGs created at the primaries only (the mon
/// sends MOSDPGCreate2 to the acting primary): every PG on both multi-core OSDs must peer and go active.
#[test]
fn late_pool_creation_across_two_multicore_osds() {
    let mut p = Pair::new(4, 4);
    p.up();
    let mut m = p.map(11, [10, 10]);
    let mut pool = m.pools.get(&4).unwrap().clone();
    pool.pg_num = 128;
    pool.pgp_num = 128;
    pool.pg_num_pending = 128;
    pool.pg_num_target = 128;
    pool.last_change = 11;
    m.pools.insert(5, pool);
    m.pool_name.insert(5, "late".into());
    p.deliver(m);
    p.create_pool_pgs(5);
    p.run_for(Duration::from_secs(10));
    for (who, n) in [(0, &p.a), (1, &p.b)] {
        let mut bad = Vec::new();
        let mut cnt = 0;
        for o in &n.osds {
            for (spg, s) in o.pg.set.pg_states() {
                if spg.pgid.pool == 5 {
                    cnt += 1;
                    if !s.contains("active") {
                        bad.push(format!("{spg} {s}"));
                    }
                }
            }
        }
        assert_eq!(cnt, 128, "osd.{who} pgs");
        assert!(bad.is_empty(), "osd.{who} not active: {bad:?}");
    }
}

/// Maps reach the cores one by one: the core that owns the link to the peer may still have an older map (one in
/// which the peer is not up) when another core's PG already sends. Those frames must not be dropped (the PGs
/// would wait for an answer forever).
#[test]
fn peer_frames_survive_a_link_core_with_an_older_map() {
    let mut p = Pair::new(4, 4);
    // node a: the core owning the link to osd.1 (core 1) gets no map until released
    let link_core = p.a.osds[0].cl.spec.peer_core(1);

    p.a.delay = Some(|dst, m| dst == 1 && matches!(m, XMsg::Map(_)));
    assert_eq!(link_core, 1, "test hook targets core 1");
    let m = p.map(10, [10, 10]);
    p.a.deliver(m.clone());
    p.b.deliver(m);
    for pool in [1u64, 4] {
        p.create_pool_pgs(pool);
    }
    p.run_for(Duration::from_secs(2));
    p.a.release_delayed();
    p.run_for(Duration::from_secs(10));
    for (who, n) in [(0, &p.a), (1, &p.b)] {
        for o in &n.osds {
            for (spg, s) in o.pg.set.pg_states() {
                assert!(s.contains("active"), "osd.{who} {spg} {s}");
            }
        }
    }
}

/// Connection race: the peer's dial won and is accepted on the link core. PG frames to that peer go over the accepted link
/// instead of a second dial (a second dial on the same session resumes a session the peer no longer has: RESET, queue lost).
#[test]
fn peer_frames_use_an_accepted_link_of_the_same_incarnation_instead_of_dialing() {
    let mut p = Pair::new(2, 2);
    let m = p.map(10, [10, 10]);
    p.a.deliver(m.clone());
    p.b.deliver(m.clone());
    p.a.settle();
    // osd.1's connection into osd.0 on osd.0's link core for osd.1
    let core = p.a.osds[0].cl.spec.peer_core(1);
    let t = p.a.t;
    let ip = [10, 1, 0, 5];
    let l = p.a.osds[core].on_accept(Listener::Cluster, crate::osd::sock4(ip, 41000), t);
    let addrs = m.cluster_addrs[1].clone();
    // Main finds the session's registered carrier, including before Connected is delivered to the OSD.
    // Establish the messenger session rather than assigning only the application peer metadata.
    let o = &mut p.a.osds[core];
    let cluster = &o.msgr[crate::osd::MsgrId::Cluster as usize];
    let mut server = msgr2::Connection::server(
        l,
        cluster.cfg.clone(),
        cluster.table.clone(),
        Box::new(msgr2::auth::AuthNoneServer::default()),
        addrs.0[0],
        t,
    );
    let mut client = msgr2::Connection::client(
        999_001,
        msgr2::Config::new(EntityName::osd(1), addrs, cluster.cfg.policies.clone()),
        msgr2::SessionTable::new(71),
        Box::new(msgr2::auth::AuthNoneClient {
            name: EntityName::osd(1),
            global_id: 0,
        }),
        EntityName::OSD,
        o.cluster_addrs.clone(),
        o.cluster_addrs.0[0],
    );
    client.on_connected(t);
    let mut ready = false;
    for _ in 0..32 {
        let bytes = client.poll_output();
        if !bytes.is_empty() {
            server.on_bytes(&bytes, t);
        }
        let bytes = server.poll_output();
        if !bytes.is_empty() {
            client.on_bytes(&bytes, t);
        }
        while let Some(event) = server.poll_event() {
            ready |= matches!(event, msgr2::Event::Connected(_));
        }
        while client.poll_event().is_some() {}
    }
    assert!(ready, "accepted peer handshake reached READY");
    o.links.get_mut(&l).unwrap().conn = server;
    p.create_pool_pgs(1);
    let o = &p.a.osds[core];
    assert!(
        !o.links
            .values()
            .any(|l| l.purpose == crate::osd::Purpose::Peer(1)),
        "no second dial to osd.1"
    );
    assert!(
        o.pg.c
            .link_events
            .get("tx_on_carrier")
            .copied()
            .unwrap_or(0)
            > 0,
        "frames went out on the accepted link"
    );
}

/// OQ 145 (spec osd-lifecycle 5.4 -> 3.9): a PING from an up OSD whose `map_epoch` lags ours earns it the incremental
/// maps it lacks, over our cluster link to it (owned by `peer_core(osd)`, the control core forwards), once per epoch.
/// A peer at our epoch gets nothing; a repeated ping does not resend.
#[test]
fn a_lagging_peers_ping_earns_it_the_missing_incrementals_once() {
    use messages::{MOSDPing, Message};
    const E: u32 = 15;
    let mut p = Pair::new(2, 2);
    let m = p.map(10, [10, 10]);
    p.deliver(m);
    p.create_pool_pgs(1);
    p.run_for(Duration::from_secs(1));
    let core = p.a.osds[0].cl.spec.peer_core(1);
    assert_ne!(
        core, 0,
        "the link core is not the control core: the share is forwarded"
    );
    // epochs 11..=E arrive with their incrementals (opaque blobs: the share only forwards them)
    for e in 11..=E {
        let mut m = p.map(e, [10, 10]);
        m.epoch = e;
        let msg = MOSDMap {
            fsid: p.a.fsid,
            incremental_maps: BTreeMap::from([(e, vec![e as u8])]),
            maps: BTreeMap::new(),
            cluster_osdmap_trim_lower_bound: 1,
            newest_map: e,
        };
        p.a.epoch = e;
        for o in p.a.osds.iter_mut() {
            o.mc.set_osdmap(m.clone());
            o.on_osdmap_event(Arc::new(m.clone()), msg.clone());
        }
        p.a.settle();
    }
    let lk = p.a.osds[core]
        .pg
        .peers
        .get(&1)
        .expect("a cluster link to osd.1")
        .link;
    p.a.osds[core].links.get_mut(&lk).unwrap().peer = Some(peer_info(
        EntityName::osd(1),
        p.b.osds[0].cluster_addrs.clone(),
        true,
    ));
    assert_eq!(p.a.osds[0].state, State::Active);
    let t = p.a.t;
    let ip = [10, 1, 0, 9];
    let hb = p.a.osds[0].on_accept(Listener::HbBack, crate::osd::sock4(ip, 42000), t);
    p.a.osds[0].links.get_mut(&hb).unwrap().peer =
        Some(peer_info(EntityName::osd(1), addr(ip, 42000, 1), true));
    let fsid = p.a.fsid;
    let ping = |epoch: u32| MOSDPing {
        fsid,
        map_epoch: epoch,
        op: MOSDPing::PING,
        ping_stamp: denc::types::UTime::new(1, 0),
        pad_len: 0,
        up_from: 10,
        mono_ping_stamp: messages::span_from_nanos(1),
        mono_send_stamp: messages::span_from_nanos(1),
        delta_ub: None,
    };
    let shared = |p: &mut Pair| -> Vec<Vec<u32>> {
        p.a.settle();
        let mut out = Vec::new();
        for f in std::mem::take(&mut p.a.osds[core].t.out) {
            if f.0 == lk && f.2.0 == <MOSDMap as Message>::MSG_TYPE {
                let m = <MOSDMap as Message>::decode(f.2.1, &f.3.front, &[], &[]).unwrap();
                assert_eq!(m.newest_map, E);
                out.push(m.incremental_maps.keys().copied().collect());
            }
        }
        out
    };
    let _ = shared(&mut p);
    // at our epoch: nothing
    p.a.osds[0].on_ping(hb, ping(E));
    assert!(shared(&mut p).is_empty(), "a current peer gets no maps");
    // E-5: incrementals E-4..=E, exactly one message
    p.a.osds[0].on_ping(hb, ping(E - 5));
    assert_eq!(shared(&mut p), vec![(E - 4..=E).collect::<Vec<u32>>()]);
    // the same ping again, and one at an epoch the share already covered: nothing
    p.a.osds[0].on_ping(hb, ping(E - 5));
    p.a.osds[0].on_ping(hb, ping(E - 2));
    assert!(
        shared(&mut p).is_empty(),
        "shared once per epoch, not per ping"
    );
    // no authenticated cluster link: nothing is sent and nothing is dialled for it
    p.a.osds[core].links.get_mut(&lk).unwrap().peer = None;
    p.a.osds[core].pg.proj.remove(&lk);
    p.a.osds[0].on_ping(hb, ping(E - 5));
    assert!(
        shared(&mut p).is_empty(),
        "an unauthenticated link carries no maps"
    );
}

/// A client without the newest-encoding feature (older release) is never sent the stored map blobs: its decoder aborts on them
/// (rados 19.2.6 vs Ceph main crashed on a pg_num change); it follows the mon's map stream.
#[test]
fn an_older_client_gets_no_stored_map_blobs() {
    let mut mc = Mc::new(4);
    mc.up();
    let m = mc.map(11, 10);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(1));
    let cl = mc.client(1);
    let old = !denc::features::TENTACLE_BIT;
    mc.osds[1]
        .links
        .get_mut(&cl)
        .unwrap()
        .peer
        .as_mut()
        .unwrap()
        .features = old;
    let mut op = mc.op(1, "x", vec![OsdOp::stat()]);
    op.osdmap_epoch = 9;
    let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(old).unwrap();
    mc.osds[1].on_unknown_message(cl, 5, ty, ver, &segs);
    mc.settle();
    let out = std::mem::take(&mut mc.osds[1].t.out);
    assert_eq!(
        out.iter().filter(|f| f.0 == cl && f.2.0 == 41).count(),
        0,
        "{out:?}"
    );
}

/// CPU cost of a 4 KiB client read through the whole op path (decode, PG gate, opexec, store on the simulated
/// device, reply encode). Virtual device time: wall time here is pure CPU. `--ignored --nocapture`.
#[test]
#[ignore = "T4: CPU cost of a 4 KiB client read through the whole op path"]
fn bench_read_4k_op_path() {
    // a fresh OSD per round (the harness stops answering after ~2000 ops of virtual time); NV_BENCH_ROUNDS for profiling
    let rounds: usize = std::env::var("NV_BENCH_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let reads: usize = std::env::var("NV_BENCH_READS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1_500);
    let n: usize = std::env::var("NV_BENCH_OBJS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(512);
    let mut total = std::time::Duration::ZERO;
    for _ in 0..rounds {
        let mut mc = Mc::new(1);
        // PGs of pool 4 (NV_BENCH_PGS): per-op cost must not grow with the number of PGs
        mc.pool4 = std::env::var("NV_BENCH_PGS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(32);
        mc.up();
        let cl = mc.client(0);
        // idle client connections: per-op work must not grow with them (NV_BENCH_LINKS)
        let idle: usize = std::env::var("NV_BENCH_LINKS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        for _ in 0..idle {
            mc.client(0);
        }
        for i in 0..n {
            let data = vec![(i % 251) as u8; 4096];
            let op = mc.op(4, &format!("b{i}"), vec![OsdOp::writefull(data)]);
            assert_eq!(mc.call(0, cl, i as u64, op)[0].1.result, 0);
        }
        let ops: Vec<MOSDOp> = (0..reads)
            .map(|i| mc.op(4, &format!("b{}", (i * 7) % n), vec![OsdOp::read(0, 4096)]))
            .collect();
        let t0 = std::time::Instant::now();
        for (i, op) in ops.into_iter().enumerate() {
            assert_eq!(mc.call(0, cl, 10_000 + i as u64, op).len(), 1, "read {i}");
        }
        total += t0.elapsed();
    }
    println!(
        "bench_read_4k_op_path: {} reads, {:.2} us/op CPU",
        reads * rounds,
        total.as_secs_f64() * 1e6 / (reads * rounds) as f64
    );
}

/// Regression (PGs of pools created after a hole in the stored map history were removed at boot: rebuilt chain stopped
/// at the hole, the PGs' pools looked deleted): the rebuild continues at the next stored full map.
#[test]
fn stored_map_history_with_a_hole_is_rebuilt_past_the_hole() {
    let mut mc = Mc::new(1);
    mc.up();
    let m = mc.map(14, 10); // epochs 11..13 never received
    mc.deliver(m);
    let epochs: Vec<u32> = mc.osds[0]
        .pg_load_maps(10, 14)
        .iter()
        .map(|m| m.epoch)
        .collect();
    assert_eq!(epochs, vec![10, 14]);
}

/// `mc.map(epoch, 10)` plus pool 5 (a copy of pool 4, `pg_num` 8).
fn map_with_pool5(mc: &Mc, epoch: u32) -> OsdMap {
    let mut m = mc.map(epoch, 10);
    let mut p = m.pools[&4].clone();
    for n in [
        &mut p.pg_num,
        &mut p.pgp_num,
        &mut p.pg_num_pending,
        &mut p.pg_num_target,
    ] {
        *n = 8;
    }
    m.pools.insert(5, p);
    m.pool_name.insert(5, "p5".into());
    m
}

fn pool5_pgs(mc: &Mc) -> usize {
    mc.pgs().iter().flatten().filter(|(p, _)| *p == 5).count()
}

/// Regression (oq 14, live: 28 of 32 PGs of a new pool removed at boot): pool 5 is created after a hole in the stored map
/// history; its PGs survive restarts (the rebuilt chain used to stop at the hole, their pool looked deleted).
#[test]
fn pgs_of_a_pool_created_after_a_map_hole_survive_restarts() {
    for n in [1usize, 3] {
        let mut mc = Mc::new(n);
        mc.up();
        let m = map_with_pool5(&mc, 14); // 11..13 never received
        mc.deliver(m);
        mc.create_pgs(5, 0..8);
        mc.run_for(Duration::from_secs(3));
        assert_eq!(pool5_pgs(&mc), 8, "n={n}");
        let m = map_with_pool5(&mc, 15);
        mc.deliver(m);
        mc.run_for(Duration::from_secs(1));
        let before = mc.pgs();
        for _ in 0..2 {
            mc.restart();
            assert_eq!(mc.pgs(), before, "n={n}");
        }
    }
}

/// Crash points of a map commit (blobs durable, superblock not: the commit is maps first, superblock last): the OSD
/// comes back on the old epoch with every PG, and the next delivery of the same maps closes the history without a hole.
#[test]
fn crash_between_map_blobs_and_superblock_loses_nothing() {
    use crate::meta::{MapKind, MetaStore as _};
    let mut mc = Mc::new(1);
    mc.up();
    let m = map_with_pool5(&mc, 11);
    mc.deliver(m);
    mc.create_pgs(5, 0..8);
    mc.run_for(Duration::from_secs(3));
    let before = mc.pgs();
    // the next message (epochs 12, 13) was being persisted when the process died: blobs in, superblock old
    let sb = mc.osds[0].superblock().clone();
    let blobs: Vec<(u32, MapKind, Vec<u8>)> = [12u32, 13]
        .iter()
        .map(|e| {
            (
                *e,
                MapKind::Full,
                map_with_pool5(&mc, *e).encode_full().unwrap(),
            )
        })
        .collect();
    for cut in 1..=blobs.len() {
        let o = &mut mc.osds[0];
        o.store
            .as_mut()
            .unwrap()
            .commit_maps(&store::Mounting::for_tests(), &blobs[..cut], &sb)
            .unwrap();
        mc.restart();
        assert_eq!(mc.osds[0].epoch(), 11, "cut {cut}");
        assert_eq!(mc.pgs(), before, "cut {cut}");
    }
    let m = map_with_pool5(&mc, 13);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(1));
    let epochs: Vec<u32> = mc.osds[0]
        .pg_load_maps(10, 13)
        .iter()
        .map(|m| m.epoch)
        .collect();
    assert_eq!(epochs, vec![10, 11, 12, 13]);
    mc.restart();
    assert_eq!(mc.pgs(), before);
}

/// A shard FIFO head that stays parked until the flag is set (the store waits for a pool grant, WAL or window room),
/// then finishes as a no-op.
struct Gate(Rc<std::cell::Cell<bool>>);
impl store::obj::QueueBuilder<SimDev, SimClock> for Gate {
    fn build(
        &mut self,
        _: &mut Store<SimDev, SimClock>,
    ) -> store::obj::Result<Option<store::obj::OTxn<'_>>> {
        if self.0.get() {
            Ok(None)
        } else {
            Err(store::obj::ObjError::WouldBlock)
        }
    }
    fn retained_bytes(&self) -> usize {
        0
    }
}

/// Park the meta collection's shard (core 0) behind a closed [`Gate`]; set the returned flag to let it go on.
fn park_meta(mc: &Mc) -> Rc<std::cell::Cell<bool>> {
    let open = Rc::new(std::cell::Cell::new(false));
    mc.osds[0].pg.store.with_store(|st| {
        st.queue_builder(
            &[denc::types::CollT::Meta],
            u64::MAX,
            Box::new(Gate(open.clone())),
            false,
        )
        .unwrap();
    });
    open
}

/// adr 0756 step 5: a map commit behind a parked shard-0 head leaves core 0 serving (a command scattered over both
/// cores is answered); the map is neither acted on nor published nor reported as stored, a later map waits behind it
/// in order. Once the head moves the maps are persisted, then acted on, and survive a restart.
#[test]
fn a_map_commit_behind_a_parked_meta_shard_keeps_core_0_serving() {
    let mut mc = Mc::new(2);
    mc.up();
    let e0 = mc.osds[0].epoch();
    let open = park_meta(&mc);
    mc.deliver(mc.map(e0 + 1, 10));
    let epochs = |mc: &Mc| (mc.osds[0].epoch(), mc.osds[1].epoch());
    assert_eq!(epochs(&mc), (e0, e0), "acted on before durable");
    assert_eq!(mc.osds[0].superblock().current_epoch, e0);
    let (r, d) = tellx::ask(
        &mut mc,
        serde_json::json!({"prefix": "dump_blocked_ops_count"}),
    );
    assert_eq!(r, 0, "{d}");
    mc.deliver(mc.map(e0 + 2, 10));
    assert_eq!(epochs(&mc), (e0, e0), "the later map waits in order");
    open.set(true);
    // the head is tried again once its shard moved (as after the grant it waited for): a device read on it
    let _ = mc.osds[0].pg.store.with_store(|s| s.drop_caches());
    assert!(mc.osds[0].store.as_ref().unwrap().load_superblock().is_ok());
    mc.settle();
    assert_eq!(epochs(&mc), (e0 + 2, e0 + 2));
    assert_eq!(mc.osds[0].superblock().current_epoch, e0 + 2);
    mc.restart();
    assert_eq!(mc.osds[0].epoch(), e0 + 2, "persisted");
}

/// adr 0756 step 5: a map rebuild on a cold meta store (caches dropped) is a form R load: the first run is refused
/// with its reads submitted, the parked load completes once the store moved, with the maps the blocking rebuild finds.
/// A cold share read misses at once (no wait) and hits once its load is in.
#[test]
fn a_cold_map_load_waits_and_completes() {
    use crate::meta::MapKind;
    let mut mc = Mc::new(1);
    mc.up();
    let e0 = mc.osds[0].epoch();
    for e in e0 + 1..=e0 + 5 {
        mc.deliver(mc.map(e, 10));
    }
    let want: Vec<u32> = mc.osds[0]
        .pg_load_maps(e0, e0 + 5)
        .iter()
        .map(|m| m.epoch)
        .collect();
    assert_eq!(want, (e0..=e0 + 5).collect::<Vec<_>>());
    let _ = mc.osds[0].pg.store.with_store(|s| s.drop_caches());
    let Err(l) = mc.osds[0].map_load_try(e0, e0 + 5, false) else {
        panic!("a cold load is refused, not waited for");
    };
    let got = Rc::new(RefCell::new(None));
    let g = got.clone();
    mc.osds[0].map_load_park(l, move |_, maps| {
        *g.borrow_mut() = Some(maps.iter().map(|m| m.epoch).collect::<Vec<u32>>());
    });
    mc.settle();
    assert_eq!(got.borrow().as_ref(), Some(&want));
    let _ = mc.osds[0].pg.store.with_store(|s| s.drop_caches());
    assert!(
        mc.osds[0].meta_map(e0 + 3, MapKind::Full).is_none(),
        "cold: a miss now"
    );
    mc.settle();
    assert!(mc.osds[0].meta_map(e0 + 3, MapKind::Full).is_some());
}

/// A PG the mon told us to create (and that went active, i.e. was reported) must survive a crash right after.
#[test]
fn created_pgs_survive_an_immediate_crash() {
    for n in [1usize, 4, 8] {
        let mut mc = Mc::new(n);
        mc.up();
        let before = mc.pgs();
        mc.restart();
        assert_eq!(mc.pgs(), before, "n={n}");
    }
}

// ---------------------------------------------------------------- op intake invariant (open question 14)

/// Ops of `twin` (an OSD that is up) as a client sends them.
fn twin_ops(n: usize, count: usize) -> Vec<MOSDOp> {
    let mut twin = Mc::new(n);
    twin.up();
    let m = twin.map(12, 12); // the map of the restarted OSD's boot
    twin.deliver(m);
    twin.run_for(Duration::from_secs(3));
    (0..count)
        .map(|i| {
            twin.op(
                4,
                &format!("early{i}"),
                vec![OsdOp::writefull(vec![i as u8; 512])],
            )
        })
        .collect()
}

/// Regression (MDS op never answered after an croit-flashstore-osd restart): a client that learned of our boot from the mon connects
/// and sends its op before we are up in the map (`Booting`, maybe no map at all, a worker core that does not know the
/// state yet). The op used to be dropped silently, the client never resends on a live connection. It must wait and
/// be answered once the OSD is up; nothing is dropped.
#[test]
fn ops_before_the_osd_is_up_wait_and_are_answered() {
    for n in [1usize, 3] {
        let ops = twin_ops(n, 12);
        let mut mc = Mc::new(n);
        mc.up();
        mc.restart(); // PGs are loaded from the stores, no map yet, Booting
        assert_eq!(mc.osds[0].state, State::Booting);
        let clients: Vec<u64> = (0..n).map(|c| mc.client(c)).collect();
        for (i, op) in ops.iter().enumerate() {
            let c = i % n;
            let r = mc.call(c, clients[c], 100 + i as u64, op.clone());
            assert!(r.is_empty(), "no answer while booting");
        }
        let parked: usize = mc.osds.iter().map(|o| o.pg_parked_len()).sum();
        assert_eq!(parked, ops.len(), "n={n}: every op waits");
        let m = mc.map(12, 12);
        mc.deliver(m);
        mc.run_for(Duration::from_secs(3));
        let mut answered = BTreeMap::new();
        for (c, &l) in clients.iter().enumerate() {
            for (tid, r) in mc.replies(c, l) {
                answered.insert(tid, r.result);
            }
        }
        for i in 0..ops.len() {
            assert_eq!(
                answered.get(&(100 + i as u64)),
                Some(&0),
                "n={n} op {i}: {answered:?}"
            );
        }
        assert!(mc.osds.iter().all(|o| o.pg.c.dropped_ops.is_empty()));
        assert_eq!(mc.osds.iter().map(|o| o.pg_parked_len()).sum::<usize>(), 0);
    }
}

/// The op carries an epoch newer than the map we come up with: waits for that map, is answered when it arrives.
#[test]
fn op_newer_than_our_map_before_up_is_answered_after_the_map() {
    let mut twin = Mc::new(1);
    twin.up();
    let m = twin.map(11, 10);
    twin.deliver(m);
    let op = twin.op(4, "ahead", vec![OsdOp::writefull(vec![7; 100])]);
    assert_eq!(op.osdmap_epoch, 11);
    let mut mc = Mc::new(1);
    let l = mc.client(0);
    assert!(mc.call(0, l, 5, op).is_empty());
    mc.up(); // epoch 10: the op is still ahead
    assert!(mc.replies(0, l).is_empty());
    assert_eq!(mc.osds[0].pg_parked_len(), 1);
    // dump_ops_in_flight lists the waiting op with its reason
    let w = mc.osds[0].pg_parked_dump(1_000_000_000, &|_| "t".into(), false);
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].1["type_data"]["flag_point"], "waiting for map");
    assert!(w[0].1["description"].as_str().unwrap().contains("osd_op("));
    assert!(
        mc.osds[0]
            .pg_parked_dump(1_000_000_000, &|_| "t".into(), true)
            .is_empty()
    );
    let m = mc.map(11, 10);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(1));
    let r = mc.replies(0, l);
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].1.result, 0);
    assert!(mc.osds[0].pg.c.dropped_ops.is_empty());
    assert!(
        mc.osds[0]
            .pg_parked_dump(2_000_000_000, &|_| "t".into(), false)
            .is_empty()
    );
}

/// Intake invariant: an op that reaches a PG core is answered, tracked, waiting, or counted as dropped; never silent.
#[test]
fn every_client_op_is_answered_tracked_parked_or_counted() {
    let ops = twin_ops(1, 4);
    let mut mc = Mc::new(1);
    let l = mc.client(0);
    for (state, expect_parked) in [
        (State::Preboot, true),
        (State::Booting, true),
        (State::WaitingForHealthy, true),
        (State::Stopping, false),
    ] {
        mc.osds[0].state = state;
        let (p0, d0) = (
            mc.osds[0].pg_parked_len(),
            mc.osds[0].pg.c.dropped_ops.values().sum::<u64>(),
        );
        let r = mc.call(0, l, 1, ops[0].clone());
        let (p1, d1) = (
            mc.osds[0].pg_parked_len(),
            mc.osds[0].pg.c.dropped_ops.values().sum::<u64>(),
        );
        assert!(r.is_empty());
        assert_eq!(
            (p1 - p0, d1 - d0),
            if expect_parked { (1, 0) } else { (0, 1) },
            "{state:?}"
        );
    }
}

/// Op for a PG the map makes us primary of, before the PG exists (mon create pending): waits for the PG (classic
/// `waiting_for_pg`), answered once it is created; nothing is dropped (the client would never resend).
#[test]
fn op_for_a_pg_not_created_yet_waits_for_the_pg() {
    for n in [1usize, 3] {
        let mut mc = Mc::new(n);
        mc.up();
        let m = map_with_pool5(&mc, 11);
        mc.deliver(m);
        let clients: Vec<u64> = (0..n).map(|c| mc.client(c)).collect();
        for i in 0..6u64 {
            let c = i as usize % n;
            let op = mc.op(
                5,
                &format!("w{i}"),
                vec![OsdOp::writefull(vec![i as u8; 64])],
            );
            assert!(mc.call(c, clients[c], 10 + i, op).is_empty());
        }
        let parked: usize = mc.osds.iter().map(|o| o.pg_parked_len()).sum();
        assert_eq!(
            parked,
            6,
            "n={n} {:?}",
            mc.osds
                .iter()
                .map(|o| o.pg.c.dropped_ops.clone())
                .collect::<Vec<_>>()
        );
        let m = map_with_pool5(&mc, 12); // a map change re-judges them: still ours, still waiting
        mc.deliver(m);
        assert_eq!(mc.osds.iter().map(|o| o.pg_parked_len()).sum::<usize>(), 6);
        mc.create_pgs_at(5, 0..8, 12, 11); // created with the pool's creation epoch
        mc.run_for(Duration::from_secs(3));
        let mut done = BTreeMap::new();
        for (c, &l) in clients.iter().enumerate() {
            for (tid, r) in mc.replies(c, l) {
                done.insert(tid, r.result);
            }
        }
        assert_eq!(done.len(), 6, "n={n}: {done:?}");
        assert!(done.values().all(|r| *r == 0));
        assert!(mc.osds.iter().all(|o| o.pg.c.dropped_ops.is_empty()));
    }
}

/// A waiting op whose PG no longer maps to us (pool deleted) is dropped (counted) on the next map, not kept forever.
#[test]
fn op_waiting_for_a_pg_is_dropped_when_the_map_moves_it_away() {
    let mut mc = Mc::new(1);
    mc.up();
    let m = map_with_pool5(&mc, 11);
    mc.deliver(m);
    let l = mc.client(0);
    let op = mc.op(5, "gone", vec![OsdOp::writefull(vec![1; 8])]);
    assert!(mc.call(0, l, 1, op).is_empty());
    assert_eq!(mc.osds[0].pg_parked_len(), 1);
    let m = mc.map(12, 10); // pool 5 deleted
    mc.deliver(m);
    assert_eq!(mc.osds[0].pg_parked_len(), 0);
    assert_eq!(mc.osds[0].pg.c.dropped_ops.values().sum::<u64>(), 1);
}

/// Ordering: two writes of one client to one object wait for different reasons (PG missing / map behind); a map change
/// judges the first again and it waits again. Both become runnable in one step: they must run in arrival order (the
/// object ends with the second).
#[test]
fn waiting_ops_of_one_client_never_overtake_each_other() {
    let mut mc = Mc::new(1);
    mc.up();
    let m = map_with_pool5(&mc, 11);
    mc.deliver(m);
    let l = mc.client(0);
    let first = mc.op(5, "obj", vec![OsdOp::writefull(vec![1; 32])]);
    let mut second = mc.op(5, "obj", vec![OsdOp::writefull(vec![2; 32])]);
    second.osdmap_epoch = 13; // the client already has 13, we do not
    assert!(mc.call(0, l, 1, first).is_empty());
    assert!(mc.call(0, l, 2, second).is_empty());
    let m = map_with_pool5(&mc, 12); // the first is judged again and waits again
    mc.deliver(m);
    // the mon creates the PGs with a message of epoch 13: they appear while 13 is handled, both ops can run then
    mc.create_pgs_at(5, 0..8, 13, 11);
    assert_eq!(mc.osds[0].pg_parked_len(), 2);
    let m = map_with_pool5(&mc, 13);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    let tids: Vec<u64> = mc.replies(0, l).iter().map(|(t, _)| *t).collect();
    assert_eq!(tids, vec![1, 2]);
    let r = mc.call(0, l, 3, mc.op(5, "obj", vec![OsdOp::read(0, 32)]));
    assert_eq!(r[0].1.ops[0].outdata, vec![2; 32]);
}

/// Waiting ops count as ops in flight / slow ops (SLOW_OPS), and a closed connection takes its waiting ops along.
#[test]
fn waiting_ops_are_visible_as_slow_and_die_with_their_connection() {
    let mut mc = Mc::new(1);
    mc.up();
    let m = map_with_pool5(&mc, 11);
    mc.deliver(m);
    let l = mc.client(0);
    let op = mc.op(5, "slow", vec![OsdOp::writefull(vec![1; 8])]);
    assert!(mc.call(0, l, 1, op).is_empty());
    assert_eq!(mc.osds[0].pg_parked_len(), 1);
    mc.run_for(Duration::from_secs(2));
    let t = mc.t;
    mc.osds[0].set_now(t);
    mc.osds[0].tracker.lim.complaint_ns = 1_000_000_000;
    let (n, oldest) = mc.osds[0].slow_ops();
    assert_eq!(n, 1);
    assert!(oldest >= 1_000_000_000, "{oldest}");
    mc.osds[0].pg_link_closed(l, 0);
    assert_eq!(mc.osds[0].pg_parked_len(), 0);
    assert_eq!(mc.osds[0].slow_ops().0, 0);
}

/// A waiting op (far-future epoch) holds its ingress reservation while parked and releases it when its connection
/// resets.
#[test]
fn parked_op_releases_its_ingress_reservation_on_connection_reset() {
    let mut mc = Mc::new(1);
    mc.up();
    let m = map_with_pool5(&mc, 11);
    mc.deliver(m);
    let l = mc.client(0);
    let mut op = mc.op(5, "held", vec![OsdOp::writefull(vec![1; 8])]);
    op.osdmap_epoch = 1000; // far above our map: it parks
    assert!(mc.call(0, l, 1, op).is_empty());
    assert_eq!(mc.osds[0].pg_parked_len(), 1);
    assert!(
        !mc.osds[0].cl.ingress.idle(),
        "parked op holds its reservation"
    );
    mc.osds[0].pg_link_closed(l, 0);
    assert_eq!(mc.osds[0].pg_parked_len(), 0);
    assert!(
        mc.osds[0].cl.ingress.idle(),
        "reservation released on connection reset"
    );
    assert!(mc.replies(0, l).is_empty());
}

#[path = "pgplace_tests.rs"]
mod pgplace;

#[path = "placement_tests.rs"]
mod placement;

#[path = "rdma_tests.rs"]
mod rdma;

#[path = "rdmastat_tests.rs"]
mod rdmastat;

#[path = "resend_tests.rs"]
mod resend;

#[path = "tellx_tests.rs"]
mod tellx;

#[path = "objblocks_tests.rs"]
mod objblocks;

/// The source OSD backs off the PG of a copy's read (MOSDBackoff BLOCK on the client link): the read is held (the peer
/// drops every op of the session inside the backoff, a re-send would be lost) and goes again on the UNBLOCK.
/// Regression: the read was re-sent after 100 ms into the backoff and UNBLOCK was ignored (copy hung until timeout).
#[test]
fn copy_from_holds_its_read_while_the_source_backs_off() {
    let mut p = Pair::new(2, 2);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let pg_of = |name: &str| {
        let raw = map
            .object_to_raw_pg(1, name.as_bytes(), b"", b"", -1)
            .unwrap();
        PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32))
    };
    let primary_of = |name: &str| map.pg_to_up_acting(pg_of(name)).acting_primary;
    let src = (0..)
        .map(|i| format!("bsrc{i}"))
        .find(|n| primary_of(n) == 1)
        .unwrap();
    let dst = (0..)
        .map(|i| format!("bdst{i}"))
        .find(|n| primary_of(n) == 0)
        .unwrap();
    let sn = &mut p.b;
    let cl = sn.client(0);
    let op = sn.op(1, &src, vec![OsdOp::writefull(b"held".to_vec())]);
    sn.call(0, cl, 1, op);
    p.settle();
    assert_eq!(p.b.replies(0, cl)[0].1.result, 0);
    let dn = &mut p.a;
    let cl = dn.client(0);
    let cpop = OsdOp::copy_from_req(
        opwire::op::COPY_FROM2,
        src.as_bytes(),
        &denc::types::ObjectLocator {
            pool: 1,
            key: vec![],
            nspace: vec![],
            hash: -1,
        },
        opwire::NOSNAP,
        0,
        0,
        None,
    );
    let op = dn.op(1, &dst, vec![cpop]);
    dn.call(0, cl, 2, op);
    // the source PG backs off before the link is up
    let spg = SpgT {
        pgid: pg_of(&src),
        shard: denc::types::ShardId::NO_SHARD,
    };
    let backoff = |op: u8| {
        let b = opwire::MOSDBackoff {
            pgid: spg,
            map_epoch: map.epoch,
            op,
            id: 7,
            begin: Default::default(),
            end: Default::default(),
        };
        ClientMsg::Backoff(b).encode(denc::features::ALL).unwrap()
    };
    let core =
        p.a.osds
            .iter()
            .position(|o| o.pg.calls.link_state(1).is_some())
            .expect("client link to osd.1");
    let (link, ..) = p.a.osds[core].pg.calls.link_state(1).unwrap();
    let (ty, v, _, segs) = backoff(opwire::consts::backoff::BLOCK);
    p.a.osds[core].client_link_message(link, 1, 0, ty, v, &segs);
    p.settle();
    p.run_for(Duration::from_millis(600));
    assert!(p.a.replies(0, cl).is_empty(), "answered inside the backoff");
    assert_eq!(
        p.a.osds[core].pg.calls.link_state(1),
        Some((link, 1, 0, 1)),
        "read held, nothing on the wire"
    );
    let (ty, v, _, segs) = backoff(opwire::consts::backoff::UNBLOCK);
    p.a.osds[core].client_link_message(link, 1, 0, ty, v, &segs);
    p.settle();
    let r = p.a.replies(0, cl);
    assert_eq!(r.len(), 1, "copy unanswered after the UNBLOCK");
    assert_eq!(r[0].1.result, 0);
    assert_eq!(p.a.osds[core].pg.calls.link_state(1).map(|s| s.3), Some(0));
}

/// Retired origin reads must release their link-side MOSDOps even when other traffic keeps the link alive.
#[test]
fn copy_retirement_releases_requests_on_a_busy_link() {
    for origin in [0, 1] {
        for expire in [false, true] {
            let mut p = Pair::new(2, 2);
            p.up();
            let op = (0..)
                .map(|i| p.a.op(1, &format!("retire{i}"), vec![OsdOp::read(0, 1)]))
                .find(|op| {
                    p.a.osds[0]
                        .osdmap()
                        .unwrap()
                        .pg_to_up_acting(op.pgid.pgid)
                        .acting_primary
                        == 1
                })
                .unwrap();
            p.a.osds[origin].call_start(
                crate::clientop::Origin::Pg(op.pgid),
                1,
                crate::clientop::CallMsg::Op(Box::new(op.clone())),
            );
            // Move only local messages: the remote source intentionally sends no answer.
            p.a.settle();
            assert_eq!(p.a.osds[1].pg.calls.link_state(1).unwrap().1, 1);
            p.a.t += Duration::from_secs(151);
            for o in &mut p.a.osds {
                o.set_now(p.a.t);
            }
            // A different read keeps the same session active; idle close cannot mask the leak.
            p.a.osds[1].call_out(1, 999, crate::clientop::CallMsg::Op(Box::new(op)));
            if expire {
                p.a.osds[origin].call_tick();
            } else {
                p.a.osds[origin].call_back(1, Err(opwire::errno::EAGAIN));
            }
            p.a.settle();
            assert!(p.a.osds[origin].pg.calls.is_empty());
            assert_eq!(
                p.a.osds[1].pg.calls.link_state(1).unwrap().1,
                1,
                "retired request retained: origin={origin}, expire={expire}"
            );
        }
    }
}

/// A client op of pool 1 whose primary is osd.1 (a remote one: the test's calls stay unanswered), as the call of `origin`.
fn remote_call_op(p: &Pair, name: &str) -> opwire::MOSDOp {
    (0..)
        .map(|i| p.a.op(1, &format!("{name}{i}"), vec![OsdOp::read(0, 1)]))
        .find(|op| {
            p.a.osds[0]
                .osdmap()
                .unwrap()
                .pg_to_up_acting(op.pgid.pgid)
                .acting_primary
                == 1
        })
        .unwrap()
}

/// Engine step ids of the kinds the facility tells apart (opexec engine/client.rs `CallKind`).
const STEP_BULK: u64 = 0x41 << 56;
const STEP_FETCH: u64 = 0x42 << 56;

/// A bulk call of the UNREF drain (its answers are of no interest to an engine) or, for a fetch step, of the PG.
fn start_call(p: &mut Pair, op: &opwire::MOSDOp, step: u64) -> u64 {
    let origin = if step & (0xff << 56) == STEP_FETCH {
        crate::clientop::Origin::Pg(op.pgid)
    } else {
        crate::clientop::Origin::Unref
    };
    p.a.osds[0].call_start(
        origin,
        step,
        crate::clientop::CallMsg::Op(Box::new(op.clone())),
    );
    p.a.osds[0].pg.calls.last_id()
}

/// Set every core's clock to `secs` after `base`.
fn at(p: &mut Pair, base: Duration, secs: u64) -> Duration {
    p.a.t = base + Duration::from_secs(secs);
    for o in &mut p.a.osds {
        o.set_now(p.a.t);
    }
    p.a.t
}

#[test]
fn a_bulk_backlog_does_not_delay_a_link_fetch() {
    let mut p = Pair::new(2, 2);
    p.up();
    let op = remote_call_op(&p, "bulk");
    let bulk = crate::clientop::BULK_SLOTS;
    for i in 0..(2 * bulk) as u64 {
        start_call(&mut p, &op, STEP_BULK | i);
    }
    // bulk calls hold their share only, the rest wait
    assert_eq!(p.a.osds[0].pg.calls.gate_state(), ([0, bulk], [0, bulk]));
    // a fetch is sent at once on its reserved slot, behind none of them
    let fetch = start_call(&mut p, &op, STEP_FETCH | 1);
    p.a.settle();
    assert_eq!(p.a.osds[0].pg.calls.gate_state(), ([1, bulk], [0, bulk]));
    let t = p.a.t;
    assert_eq!(
        p.a.osds[0].pg.calls.call_state(fetch, t).map(|s| s.0),
        Some(true)
    );
    assert_eq!(p.a.osds[1].pg.calls.link_state(1).unwrap().1, bulk + 1);
}

#[test]
fn a_call_waiting_for_a_slot_is_not_aged_and_its_age_starts_when_it_is_sent() {
    let mut p = Pair::new(2, 2);
    p.up();
    let op = remote_call_op(&p, "age");
    let base = p.a.t;
    let bulk = crate::clientop::BULK_SLOTS;
    for i in 0..bulk as u64 {
        start_call(&mut p, &op, STEP_BULK | i);
    }
    let waiting = start_call(&mut p, &op, STEP_BULK | 999);
    let t = at(&mut p, base, 0);
    assert_eq!(
        p.a.osds[0].pg.calls.call_state(waiting, t),
        Some((false, false, Duration::ZERO))
    );
    // 140 s later nothing is old: the waiting call is still queued, unexpired, with no age
    let t = at(&mut p, base, 140);
    p.a.osds[0].call_tick();
    assert_eq!(
        p.a.osds[0].pg.calls.call_state(waiting, t),
        Some((false, false, Duration::ZERO))
    );
    // the sent calls reach the age limit (no answer: ETIMEDOUT); the waiting one takes a slot and starts its clock now
    let t = at(&mut p, base, 151);
    p.a.osds[0].call_tick();
    assert_eq!(
        p.a.osds[0].pg.calls.call_state(waiting, t),
        Some((true, false, Duration::ZERO))
    );
    // not expired at 150 s after the queue began, only 150 s after it was sent
    let t = at(&mut p, base, 290);
    p.a.osds[0].call_tick();
    assert!(p.a.osds[0].pg.calls.call_state(waiting, t).is_some());
    let t = at(&mut p, base, 302);
    p.a.osds[0].call_tick();
    assert!(p.a.osds[0].pg.calls.call_state(waiting, t).is_none());
}

#[test]
fn a_call_parked_for_a_retry_holds_no_slot() {
    let mut p = Pair::new(2, 2);
    p.up();
    let op = remote_call_op(&p, "park");
    let base = p.a.t;
    let bulk = crate::clientop::BULK_SLOTS;
    let first = start_call(&mut p, &op, STEP_BULK);
    for i in 1..=bulk as u64 {
        start_call(&mut p, &op, STEP_BULK | i);
    }
    // `bulk` sent, one waiting
    assert_eq!(p.a.osds[0].pg.calls.gate_state(), ([0, bulk], [0, 1]));
    // the first call is answered -EAGAIN (target not ready): it parks and its slot goes to the waiting call
    p.a.osds[0].call_back(first, Err(opwire::errno::EAGAIN));
    assert_eq!(p.a.osds[0].pg.calls.gate_state(), ([0, bulk], [0, 0]));
    let t = p.a.t;
    let (slot, parked, _) = p.a.osds[0].pg.calls.call_state(first, t).unwrap();
    assert!(!slot && parked);
    // due: it asks for a slot again, none is free: it queues (and is not parked any more)
    let t = at(&mut p, base, 1);
    p.a.osds[0].call_tick();
    assert_eq!(p.a.osds[0].pg.calls.gate_state(), ([0, bulk], [0, 1]));
    assert_eq!(
        p.a.osds[0]
            .pg
            .calls
            .call_state(first, t)
            .map(|s| (s.0, s.1)),
        Some((false, false))
    );
}

#[test]
fn a_huge_backlog_of_calls_without_a_route_is_dispatched_without_nesting() {
    let mut p = Pair::new(2, 2);
    p.up();
    let op = remote_call_op(&p, "wait");
    let n = 10_000u64;
    let first = start_call(&mut p, &op, STEP_FETCH);
    for i in 1..n {
        start_call(&mut p, &op, STEP_FETCH | i);
    }
    assert_eq!(p.a.osds[0].pg.calls.gate_state().1[0] as u64, n - 128);
    // the tier PG loses its primary (every OSD down in the new map): each call that takes a freed slot finds no route
    // and parks at once, freeing the slot for the next one; the whole backlog must pass without recursion
    let mut map = p.a.osds[0].osdmap().unwrap().clone();
    map.epoch += 1;
    map.osd_state.fill(osd_state::EXISTS);
    p.a.osds[0].map = Some(Arc::new(map));
    p.a.osds[0].call_back(first, Err(opwire::errno::EAGAIN));
    // the 127 calls still sent keep their slots, nobody waits
    assert_eq!(p.a.osds[0].pg.calls.gate_state(), ([127, 0], [0, 0]));
    let t = p.a.t;
    let parked = (1..=n)
        .filter(|id| {
            p.a.osds[0]
                .pg
                .calls
                .call_state(*id, t)
                .is_some_and(|s| !s.0 && s.1)
        })
        .count();
    assert_eq!(
        parked as u64,
        n - 127,
        "everything past the 127 still sent is parked"
    );
}

#[test]
fn copy_retarget_releases_the_old_links_request() {
    let mut p = Pair::new(2, 2);
    p.up();
    let op = (0..)
        .map(|i| p.a.op(1, &format!("reroute{i}"), vec![OsdOp::read(0, 1)]))
        .find(|op| {
            p.a.osds[0]
                .osdmap()
                .unwrap()
                .pg_to_up_acting(op.pgid.pgid)
                .acting_primary
                == 1
        })
        .unwrap();
    p.a.osds[0].call_start(
        crate::clientop::Origin::Pg(op.pgid),
        1,
        crate::clientop::CallMsg::Op(Box::new(op.clone())),
    );
    p.a.settle();
    assert_eq!(p.a.osds[1].pg.calls.link_state(1).unwrap().1, 1);
    let mut map = p.a.osds[0].osdmap().unwrap().clone();
    map.epoch += 1;
    map.pg_temp.insert(op.pgid.pgid, vec![0, 1]);
    map.primary_temp.insert(op.pgid.pgid, 0);
    assert_eq!(map.pg_to_up_acting(op.pgid.pgid).acting_primary, 0);
    p.a.osds[0].map = Some(Arc::new(map));
    p.a.osds[0].call_after_map();
    p.a.settle();
    assert_eq!(p.a.osds[1].pg.calls.link_state(1).unwrap().1, 0);
}

/// A new client session of `core` with the given cap text (caps are fixed for a session, as after
/// `ms_handle_fast_authentication`; a caps change needs a new link).
fn client_with_caps(mc: &mut Mc, core: usize, text: &str) -> u64 {
    let link = mc.client(core);
    let c = Arc::new(Caps::parse(text).unwrap());
    let l = mc.osds[core].links.get_mut(&link).unwrap();
    l.caps = Some(c.clone());
    let i = l.info.as_ref().expect("client info");
    l.info = Some(Arc::new(ConnInfo {
        who: i.who,
        features: i.features,
        addr: i.addr,
        peer_addr: i.peer_addr,
        caps: Some(c),
    }));
    link
}

/// Class load policy (cls.md 2.1, osdcaps.md 5.4): `osd_class_load_list` decides which classes the OSD serves at all
/// (-EPERM, before caps: `sdk` is a registered test probe that is on neither Ceph list), and a class kept off
/// `osd_class_default_list` is reachable only through `allow class NAME`, not through plain rwx / class-read bits.
#[test]
fn class_load_and_default_lists_gate_class_calls() {
    let mut mc = Mc::new(2);
    mc.up();
    let obj = "cls-policy";
    let all = client_with_caps(&mut mc, 0, "allow *");
    let w = mc.op(1, obj, vec![OsdOp::writefull(vec![3; 16])]);
    assert_eq!(mc.call(0, all, 1, w)[0].1.result, 0);
    let call =
        |mc: &Mc, class: &[u8], method: &[u8]| mc.op(1, obj, vec![OsdOp::call(class, method, b"")]);
    // plain rwx caps: a default-list class is reachable, a class off the load list is not served
    let l = client_with_caps(&mut mc, 0, "allow rwx");
    let r = mc.call(0, l, 2, call(&mc, b"lock", b"list_locks"));
    assert_eq!(r[0].1.result, 0, "default-list class with an rwx cap");
    let r = mc.call(0, l, 3, call(&mc, b"sdk", b"test_coverage_write"));
    assert_eq!(
        r[0].1.result,
        -denc::errno::EPERM,
        "a class off osd_class_load_list is refused"
    );
    // operator narrowing of the default list: rwx no longer reaches lock, an explicit `allow class lock` does
    for o in &mut mc.osds {
        o.conf
            .set(
                crate::config::Level::Override,
                "osd_class_default_list",
                "hello rbd",
            )
            .unwrap();
        o.refresh_obs_conf();
    }
    let l = client_with_caps(&mut mc, 0, "allow rwx");
    let r = mc.call(0, l, 4, call(&mc, b"lock", b"list_locks"));
    assert_eq!(r[0].1.result, -denc::errno::EPERM, "rwx without `x` class");
    let l = client_with_caps(&mut mc, 0, "allow rwx, allow class lock");
    let r = mc.call(0, l, 5, call(&mc, b"lock", b"list_locks"));
    assert_eq!(r[0].1.result, 0, "explicit `allow class lock`");
    // narrowing the load list refuses the class whatever the caps say
    for o in &mut mc.osds {
        o.conf
            .set(
                crate::config::Level::Override,
                "osd_class_load_list",
                "hello rbd",
            )
            .unwrap();
        o.refresh_obs_conf();
    }
    let l = client_with_caps(&mut mc, 0, "allow rwx, allow class lock");
    let r = mc.call(0, l, 6, call(&mc, b"lock", b"list_locks"));
    assert_eq!(
        r[0].1.result,
        -denc::errno::EPERM,
        "a class off osd_class_load_list is not served"
    );
}

/// Fencing (client-ops 5.2 #10): every core enforces the blocklist of its own map; a blocklisted client's ops are
/// refused with EBLOCKLISTED on whichever core owns the PG, its watches go away, an unblocklist lets it back in; ranges.
#[test]
fn blocklist_fences_clients_on_every_core() {
    use denc::types::UTime;
    const EBLOCKLISTED: i32 = 108;
    let mut mc = Mc::new(4);
    mc.up();
    let n = mc.osds[0].osdmap().unwrap().pool(1).unwrap().pg_num;
    let bad = mc.client(0); // ip 10.9.0.1
    let good = mc.client(2); // ip 10.9.0.3
    let w = |mc: &mut Mc, core, l, tid, oid: &str| {
        let op = mc.op(1, oid, vec![OsdOp::writefull(vec![1; 4096])]);
        mc.call(core, l, tid, op)[0].1.result
    };
    for i in 0..8 {
        assert_eq!(w(&mut mc, 0, bad, i, &format!("o{i}")), 0);
    }
    // a watch of the soon fenced client
    let op = mc.op(
        1,
        "wobj",
        vec![
            OsdOp::create(false),
            OsdOp::watch_op(0xAB, opwire::consts::watch_op::WATCH, 0),
        ],
    );
    assert_eq!(mc.call(0, bad, 100, op)[0].1.result, 0);
    let lw = |mc: &mut Mc, tid| {
        let op = mc.op(1, "wobj", vec![OsdOp::list_watchers()]);
        let r = mc.call(2, good, tid, op);
        let o: opwire::ObjListWatchResponse = denc::from_slice(&r[0].1.ops[0].outdata).unwrap();
        o.entries.len()
    };
    assert_eq!(lw(&mut mc, 1), 1);
    // epoch 11: 10.9.0.1 (ip only, any port / nonce) blocklisted
    let mut m = with_pg_num(&mc, 11, 1, n);
    m.blocklist.insert(
        EntityAddr::v4(EntityAddr::TYPE_ANY, 0, [10, 9, 0, 1], 0),
        UTime::default(),
    );
    mc.deliver(m);
    mc.run_for(Duration::from_secs(1));
    for i in 0..8 {
        assert_eq!(
            w(&mut mc, 0, bad, 200 + i, &format!("o{i}")),
            -EBLOCKLISTED,
            "obj {i}"
        );
        let op = mc.op(1, &format!("o{i}"), vec![OsdOp::read(0, 10)]);
        assert_eq!(mc.call(0, bad, 300 + i, op)[0].1.result, -EBLOCKLISTED);
        assert_eq!(w(&mut mc, 2, good, 400 + i, &format!("g{i}")), 0);
    }
    assert_eq!(lw(&mut mc, 2), 0, "watch of a blocklisted client removed");
    // unblocklist: back in (data of the earlier writes intact)
    let m = with_pg_num(&mc, 12, 1, n);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(1));
    let op = mc.op(1, "o3", vec![OsdOp::read(0, 4096)]);
    let r = mc.call(0, bad, 500, op);
    assert_eq!(r[0].1.result, 0);
    assert!(r[0].1.ops[0].outdata.iter().all(|b| *b == 1) && r[0].1.ops[0].outdata.len() == 4096);
    // range blocklist 10.9.0.0/24 fences both
    let mut m = with_pg_num(&mc, 13, 1, n);
    m.insert_range_blocklist(
        EntityAddr::v4(EntityAddr::TYPE_CIDR, 24, [10, 9, 0, 0], 0),
        UTime::default(),
    );
    mc.deliver(m);
    mc.run_for(Duration::from_secs(1));
    assert_eq!(w(&mut mc, 0, bad, 600, "o1"), -EBLOCKLISTED);
    assert_eq!(w(&mut mc, 2, good, 601, "o1"), -EBLOCKLISTED);
}

/// adr 0066 (OQ 23): a replica whose store refuses a repop fail-stops (classic: a failed apply aborts the OSD) instead
/// of dropping it unacked, which held every later write of the PG until a re-peer. Its down mark is the interval change
/// that lets the primary finish the write alone; nothing was acked before.
#[test]
fn a_replica_refusing_a_repop_fail_stops_and_the_primary_completes_the_write() {
    let mut p = Pair::new(1, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let name = (0..)
        .map(|i| format!("ref{i}"))
        .find(|n| {
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
            map.pg_to_up_acting(pg).acting_primary == 0
        })
        .unwrap();
    p.b.osds[0].pg.refuse_next = Some("test knob");
    let cl = p.a.client(0);
    let op = p.a.op(1, &name, vec![OsdOp::writefull(vec![5u8; 8192])]);
    assert!(p.a.call(0, cl, 1, op).is_empty());
    p.settle();
    assert!(p.b.osds[0].pg.dead, "replica fail-stopped");
    assert_eq!(p.b.osds[0].fail_code, Some(1));
    assert_eq!(p.b.osds[0].pg.c.bad_txns, 1);
    assert!(
        p.a.replies(0, cl).is_empty(),
        "never acked without the replica"
    );
    // the mon marks osd.1 down: new interval, the primary re-runs the write alone (min_size 1)
    let mut m = p.map(11, [10, 10]);
    m.osd_state[1] = osd_state::EXISTS;
    p.a.deliver(m);
    p.a.settle();
    // (the prior interval's read lease expires first: PG state `wait`)
    p.a.run_for(Duration::from_secs(30));
    let r = p.a.replies(0, cl);
    assert_eq!(r.len(), 1, "write completed after the interval change");
    assert_eq!(r[0].1.result, 0);
    let op = p.a.op(1, &name, vec![OsdOp::read(0, 8192)]);
    let cl2 = p.a.client(0); // the first link went idle while time ran
    let r = p.a.call(0, cl2, 2, op);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].1.ops[0].outdata.as_ref(), vec![5u8; 8192].as_slice());
}

/// R1 (adr 0066 am. 4): the primary's own client txn refused by its store on the inline path (no send-first hop) after
/// the PG logged the entry in memory: the primary fail-stops (never a PG that keeps a phantom head it may persist later),
/// its repop is withdrawn (the replica never sees the entry), nothing is acked; the replica then serves without it.
#[test]
fn a_primary_refusing_its_own_txn_fail_stops_without_sending_the_repop() {
    let mut p = Pair::new(1, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let (name, pgid) = (0..)
        .map(|i| {
            let n = format!("own{i}");
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            (n, PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32)))
        })
        .find(|(_, pg)| map.pg_to_up_acting(*pg).acting_primary == 0)
        .unwrap();
    let spg = SpgT {
        pgid,
        shard: denc::types::ShardId::NO_SHARD,
    };
    let lu = |o: &Osd<_>| {
        o.pg.set
            .pg(spg)
            .map(|g| g.info().last_update.version)
            .unwrap_or(0)
    };
    let before = lu(&p.b.osds[0]);
    assert_eq!(lu(&p.a.osds[0]), before, "primary and replica in step");
    p.a.osds[0].pg.refuse_next = Some("test knob");
    let cl = p.a.client(0);
    let op = p.a.op(1, &name, vec![OsdOp::writefull(vec![9u8; 4096])]);
    assert!(p.a.call(0, cl, 1, op).is_empty());
    p.settle();
    assert!(p.a.osds[0].pg.refuse_next.is_none(), "the knob was used");
    assert!(p.a.osds[0].pg.dead, "primary fail-stopped");
    assert_eq!(p.a.osds[0].fail_code, Some(1));
    // counted like a refused repop or held-back txn (`pg_exec`): one persist path for every PG txn
    assert_eq!(p.a.osds[0].pg.c.bad_txns, 1);
    assert!(p.a.replies(0, cl).is_empty(), "never acked");
    assert_eq!(lu(&p.b.osds[0]), before, "the repop never left");
}

/// adr 0021 S4 (review S1): a replica whose store shard is at its system floor holds the repop (nothing applied, no
/// ack) instead of applying it into NoSpace (fail-stop, the same repop again after every restart). Once the shard has
/// room the held write applies and the primary completes it; the replica never goes down. Classic and croit-flashstore-osd peers.
fn replica_at_its_floor_holds_the_repop(nv: bool) {
    let mut p = Pair::new(1, 1);
    p.up();
    if nv {
        p.flashstore();
    }
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let (name, pg) = (0..)
        .map(|i| {
            let n = format!("full{i}");
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            (n, PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32)))
        })
        .find(|(_, pg)| map.pg_to_up_acting(*pg).acting_primary == 0)
        .unwrap();
    let shard = p.b.osds[0].input_shard(pg) as u32;
    p.b.osds[0].pg.store.deny_room_shard.set(Some(shard));
    let cl = p.a.client(0);
    let op = p.a.op(1, &name, vec![OsdOp::writefull(vec![9u8; 8192])]);
    assert!(p.a.call(0, cl, 1, op).is_empty());
    p.settle();
    p.run_for(Duration::from_secs(3));
    assert!(!p.b.osds[0].pg.dead, "replica stays up at its floor");
    assert_eq!(p.b.osds[0].fail_code, None);
    assert!(p.a.replies(0, cl).is_empty(), "not acked while held");
    p.b.osds[0].pg.store.deny_room_shard.set(None);
    p.run_for(Duration::from_secs(5));
    let r = p.a.replies(0, cl);
    assert_eq!(r.len(), 1, "write completes once the shard has room");
    assert_eq!(r[0].1.result, 0);
    assert!(!p.b.osds[0].pg.dead);
    let op = p.a.op(1, &name, vec![OsdOp::read(0, 8192)]);
    let cl2 = p.a.client(0);
    let r = p.a.call(0, cl2, 2, op);
    assert_eq!(r[0].1.ops[0].outdata.as_ref(), vec![9u8; 8192].as_slice());
}

#[test]
fn replica_at_its_floor_holds_the_repop_classic_link() {
    replica_at_its_floor_holds_the_repop(false);
}

#[test]
fn replica_at_its_floor_holds_the_repop_flashstore_link() {
    replica_at_its_floor_holds_the_repop(true);
}

/// Send-first (adr 0008 am. 2): a client write that hops to its PG core sends its repop before the local txn is
/// queued. A local txn the store then refuses fail-stops the primary (like a classic primary whose apply asserts),
/// nothing is acked, the replica holds the entry: after the interval change it serves the write, consistently.
#[test]
fn send_first_local_refusal_after_the_repop_left_fail_stops_and_the_replica_serves_it() {
    let mut p = Pair::new(2, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    // primary osd.0, PG owned by core 1, client on core 0: the op hops (XMsg::Op), the window applies
    let (name, pgid) = (0..)
        .map(|i| {
            let n = format!("sf{i}");
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            (n, PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32)))
        })
        .find(|(_, pg)| {
            map.pg_to_up_acting(*pg).acting_primary == 0 && p.a.osds[0].input_shard(*pg) % 2 == 1
        })
        .unwrap();
    let spg = SpgT {
        pgid,
        shard: denc::types::ShardId::NO_SHARD,
    };
    let lu = |o: &Osd<_>| {
        o.pg.set
            .pg(spg)
            .map(|g| g.info().last_update.version)
            .unwrap_or(0)
    };
    let before = lu(&p.b.osds[0]);
    assert_eq!(lu(&p.a.osds[1]), before, "primary and replica in step");
    let cl = p.a.client(0);
    // a held-back txn (send-first): the knob is taken on the `pg_exec` path
    p.a.osds[1].pg.refuse_next = Some("test knob");
    let op = p.a.op(1, &name, vec![OsdOp::writefull(vec![7u8; 4096])]);
    assert!(p.a.call(0, cl, 1, op).is_empty());
    p.settle();
    assert!(
        p.a.osds[1].pg.dead,
        "primary fail-stopped on its refused local txn"
    );
    assert_eq!(p.a.osds[1].fail_code, Some(1));
    assert!(
        p.a.osds[1].pg.refuse_next.is_none(),
        "the held-back txn went through pg_exec"
    );
    assert_eq!(p.a.osds[1].pg.c.bad_txns, 1);
    assert!(p.a.replies(0, cl).is_empty(), "never acked");
    assert_eq!(
        lu(&p.b.osds[0]),
        before + 1,
        "the repop had left: the replica logged the entry"
    );
    // the mon marks osd.0 down: osd.1 leads with the entry
    let mut m = p.map(11, [10, 10]);
    m.osd_state[0] = osd_state::EXISTS;
    p.b.deliver(m);
    p.b.settle();
    p.b.run_for(Duration::from_secs(30));
    let clb = p.b.client(0);
    let op = p.b.op(1, &name, vec![OsdOp::read(0, 4096)]);
    let r = p.b.call(0, clb, 2, op);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].1.result, 0);
    assert_eq!(r[0].1.ops[0].outdata.as_ref(), vec![7u8; 4096].as_slice());
}

/// adr 0008 am. 3: a client write decoded on its own PG core (no hop) inside the driver's send-first window leaves its
/// repop on the peer link before its local txn is applied; the driver's `apply_late` applies it, nothing is lost.
#[test]
fn same_core_write_in_the_window_sends_its_repop_before_the_local_txn() {
    let mut p = Pair::new(1, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let (name, pgid) = (0..)
        .map(|i| {
            let n = format!("sc{i}");
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            (n, PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32)))
        })
        .find(|(_, pg)| map.pg_to_up_acting(*pg).acting_primary == 0)
        .unwrap();
    let spg = SpgT {
        pgid,
        shard: denc::types::ShardId::NO_SHARD,
    };
    let lu = |o: &Osd<_>| {
        o.pg.set
            .pg(spg)
            .map(|g| g.info().last_update.version)
            .unwrap_or(0)
    };
    let before = lu(&p.a.osds[0]);
    let cl = p.a.client(0);
    let op = p.a.op(1, &name, vec![OsdOp::writefull(vec![3u8; 4096])]);
    let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
    let t = p.a.t;
    let o = &mut p.a.osds[0];
    o.set_now(t);
    o.set_local_send_first(true);
    // what `Osd::on_bytes` does around its pump
    o.pg.late_ok = true;
    o.on_unknown_message(cl, 1, ty, ver, &segs);
    o.pg.late_ok = false;
    assert!(o.late_pending(), "the local txn is held back");
    assert!(
        o.poll_output_ready().is_some() || o.poll_xmsg().is_some(),
        "the repop is queued for its link"
    );
    o.apply_late();
    assert!(!o.late_pending());
    assert_eq!(lu(o), before + 1, "logged");
    assert_eq!(o.perf.op.late_held, 1);
    assert_eq!(o.perf.op.late_driver, 1);
    p.settle();
    let r = p.a.replies(0, cl);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].1.result, 0);
    assert_eq!(
        lu(&p.b.osds[0]),
        before + 1,
        "the replica applied the repop"
    );
}

/// Send-first keeps the per-object order and the result: pipelined writes and appends to one object through a
/// hopping PG core, read back on both OSDs.
#[test]
fn send_first_pipelined_writes_keep_order_on_primary_and_replica() {
    let mut p = Pair::new(2, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let (name, seed, pgid) = (0..)
        .map(|i| {
            let n = format!("sfo{i}");
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
            (n, raw.seed, pg)
        })
        .find(|(_, _, pg)| {
            map.pg_to_up_acting(*pg).acting_primary == 0 && p.a.osds[0].input_shard(*pg) % 2 == 1
        })
        .unwrap();
    let cl = p.a.client(0);
    // several ops in one delivery: the PG core runs them back to back (pipelined on one object)
    let mut want = Vec::new();
    for i in 0..8u8 {
        let op = p.a.op(1, &name, vec![OsdOp::append(vec![i + 1; 512])]);
        want.extend_from_slice(&[i + 1; 512]);
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t = p.a.t;
        p.a.osds[0].set_now(t);
        p.a.osds[0].on_unknown_message(cl, 10 + u64::from(i), ty, ver, &segs);
    }
    p.settle();
    let r = p.a.replies(0, cl);
    assert_eq!(r.len(), 8);
    assert!(r.iter().all(|(_, x)| x.result == 0));
    let op = p.a.op(1, &name, vec![OsdOp::read(0, 8192)]);
    let r = p.a.call(0, cl, 100, op);
    assert_eq!(r[0].1.ops[0].outdata.as_ref(), want.as_slice());
    // the replica applied the same sequence
    let spg = SpgT {
        pgid,
        shard: denc::types::ShardId::NO_SHARD,
    };
    let mut h =
        denc::types::Hobject::new(name.as_bytes(), denc::types::SnapId::NOSNAP, seed, 1, b"");
    h.set_key(b"");
    let got = opexec::ObjView::ov_read(&p.b.osds[0].pg.store, spg, &h, 0, 8192).unwrap();
    assert_eq!(got, want, "replica copy");
}

/// adr 0021 am. 30 / OQ 29: a replica whose store cannot hold a replicated long name fails the same way (down, nothing
/// acked without it) but exits with "refused" (3), so the unit does not restart-loop on the PG log entry and the recovery
/// push of that object until the store is upgraded.
#[test]
fn a_replica_without_long_names_exits_refused_not_in_a_restart_loop() {
    let mut p = Pair::new(1, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let name = (0..)
        .map(|i| format!("lng{i}"))
        .find(|n| {
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
            map.pg_to_up_acting(pg).acting_primary == 0
        })
        .unwrap();
    p.b.osds[0].pg.refuse_next = Some("repop: NameTooLong");
    let cl = p.a.client(0);
    let op = p.a.op(1, &name, vec![OsdOp::writefull(vec![5u8; 4096])]);
    assert!(p.a.call(0, cl, 1, op).is_empty());
    p.settle();
    assert!(p.b.osds[0].pg.dead, "replica stopped");
    assert_eq!(p.b.osds[0].fail_code, Some(crate::release::EXIT_REFUSED));
    assert!(
        p.a.replies(0, cl).is_empty(),
        "never acked without the replica"
    );
}

#[path = "w4k_bench.rs"]
mod w4k;

/// Trims without store reads (adr 0021 am. 28): a hot object's PG log trims (tail without a `_logtail` read, dups
/// dropped as one key range) across restarts; every restart (WAL replay) brings back the same PG log state and data,
/// and the PGs go on writing from there.
#[test]
fn pg_log_trims_survive_restarts() {
    let state = |mc: &Mc| -> Vec<(
        SpgT,
        denc::types::Eversion,
        denc::types::Eversion,
        denc::types::Eversion,
        usize,
    )> {
        let mut v: Vec<_> = mc
            .osds
            .iter()
            .flat_map(|o| {
                o.pg.set.pgs().map(|(s, p)| {
                    (
                        *s,
                        p.info().last_update,
                        p.log().head(),
                        p.log().tail(),
                        p.log().log.log.len(),
                    )
                })
            })
            .collect();
        v.sort_by_key(|x| x.0);
        v
    };
    let mut mc = Mc::new(4);
    mc.up();
    let clients: Vec<u64> = (0..mc.n).map(|c| mc.client(c)).collect();
    let mut tid = 50_000u64;
    for round in 0..3u32 {
        write_read_all(
            &mut mc,
            1,
            &format!("d{round}_"),
            40,
            10_000 * (round as u64 + 1),
        );
        // one hot object: its PG log trims (every 100 entries over 250) and drops dups
        for i in 0..400u32 {
            let c = i as usize % mc.n;
            let op = mc.op(1, "hot", vec![OsdOp::write(0, vec![(i % 251) as u8; 4096])]);
            tid += 1;
            let r = mc.call(c, clients[c], tid, op);
            assert_eq!(r.len(), 1, "hot write {i}");
            assert_eq!(r[0].1.result, 0);
        }
        let before = state(&mc);
        assert!(
            before.iter().any(|x| x.3.version > 0),
            "round {round}: no PG log trimmed"
        );
        mc.restart();
        mc.deliver(mc.map(12 + round, 12 + round));
        mc.run_for(Duration::from_secs(3));
        let after = state(&mc);
        assert_eq!(before.len(), after.len());
        for (b, a) in before.iter().zip(&after) {
            assert_eq!(b.0, a.0);
            assert_eq!(
                (b.1, b.2, b.3, b.4),
                (a.1, a.2, a.3, a.4),
                "{}: log state across the restart",
                b.0
            );
        }
        let clients2: Vec<u64> = (0..mc.n).map(|c| mc.client(c)).collect();
        for r0 in 0..=round {
            for i in 0..40usize {
                let c = i % mc.n;
                let op = mc.op(
                    1,
                    &format!("d{r0}_{i}"),
                    vec![OsdOp::read(0, 4096 + i as u64)],
                );
                tid += 1;
                let r = mc.call(c, clients2[c], tid, op);
                assert_eq!(
                    r[0].1.ops[0].outdata,
                    vec![(i % 251) as u8; 4096 + i],
                    "d{r0}_{i}"
                );
            }
        }
        let op = mc.op(1, "hot", vec![OsdOp::read(0, 4096)]);
        tid += 1;
        let r = mc.call(0, clients2[0], tid, op);
        assert_eq!(r[0].1.ops[0].outdata, vec![(399 % 251) as u8; 4096]);
        // the PGs keep writing from where they were
        let _ = clients;
    }
}

/// A lost cluster session to a peer (adr 0071) reaches the PG sets of every core (each core's PGs talk to that peer):
/// all of them count the loss and redrive; the PGs stay active.
#[test]
fn peer_session_loss_reaches_every_core() {
    let mut p = Pair::new(2, 2);
    p.up();
    let core = p.a.osds[0].cl.spec.peer_core(1);
    p.a.osds[core].pg_peer_link(1, false);
    p.settle();
    for (i, o) in p.a.osds.iter().enumerate() {
        assert_eq!(o.pg.set.peer_stats.faults, 1, "core {i}");
        assert!(o.pg.set.peer_stats.redrives >= 1, "core {i}");
    }
    p.a.osds[core].pg_peer_link(1, true);
    p.run_for(Duration::from_secs(2));
    for o in &p.a.osds {
        for (spg, s) in o.pg.set.pg_states() {
            assert!(s.contains("active"), "{spg} {s}");
        }
    }
}

#[test]
fn a_cold_parked_write_leaves_the_core_free_for_network_mesh_and_another_shard() {
    use denc::types::{CollT, Ghobject, Hobject, ShardId, SnapId};
    use store::obj::{OTxn, Queued};
    let mut mc = Mc::new(2);
    let c = CollT::Pg(SpgT {
        pgid: PgT::new(9, 1),
        shard: ShardId::NO_SHARD,
    });
    let hot = CollT::Pg(SpgT {
        pgid: PgT::new(9, 3),
        shard: ShardId::NO_SHARD,
    });
    let object = |i: u32| {
        Ghobject::new(
            Hobject::new(format!("park-{i}").as_bytes(), SnapId::NOSNAP, i, 9, b""),
            Ghobject::NO_GEN,
            ShardId::NO_SHARD,
        )
    };
    mc.osds[0].pg.store.with_store(|st| {
        for cid in [c, hot] {
            let mut t = OTxn::new();
            t.mkcoll(cid);
            st.commit(&store::Mounting::for_tests(), &t).unwrap();
        }
        for batch in 0..20 {
            let mut t = OTxn::new();
            for i in batch * 50..(batch + 1) * 50 {
                t.write(c, &object(i), 0, &[0x31; 4096]);
            }
            st.commit(&store::Mounting::for_tests(), &t).unwrap();
        }
        st.checkpoint(&store::Mounting::for_tests()).unwrap();
    });
    mc.osds[0].pg.store = storeadapt::StoreAdapter::new(mc.mount(0));
    mc.osds[0].pg.store.with_store(|st| {
        let mut t = OTxn::new();
        t.write(hot, &object(1), 0, &[0x31; 4096]);
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    });
    let before = mc.osds[0].pg.store.with_store(|st| st.clk.t);
    mc.osds[0].pg.store.with_store(|st| {
        let mut t = OTxn::new();
        t.write(c, &object(500), 0, &[0x42; 4096]);
        assert_eq!(st.queue(&t, 123).unwrap(), Queued::Pending(123));
        assert_eq!(st.clk.t, before);
    });
    // Same core, before any cold IO completion: messenger output and mesh dispatch still run.
    let id = mc.osds[0].on_accept(
        Listener::Public,
        crate::osd::sock4([10, 9, 0, 1], 48000),
        mc.t,
    );
    assert!(!mc.osds[0].poll_output_chunks(id).is_empty());
    mc.osds[0].on_xmsg(
        1,
        XMsg::Stats(Box::new(crate::xcore::CoreStats {
            num_pgs: 77,
            ..Default::default()
        })),
        mc.t,
    );
    assert_eq!(mc.osds[0].cl.stats[1].as_ref().unwrap().num_pgs, 77);
    mc.osds[0].pg.store.with_store(|st| {
        let mut t = OTxn::new();
        t.write(hot, &object(1), 0, &[0x43; 4096]);
        assert!(matches!(st.queue(&t, 124).unwrap(), Queued::Submitted(_)));
        assert_eq!(st.clk.t, before);
        assert_eq!(st.queued_count(), 1);
    });
}

// ---------------------------------------------------------------- adr 0160: store_shards vs cores

/// Every PG sits on the core of its store shard (`shard % cores`) and is active.
fn assert_owned_by_shard(mc: &Mc) {
    for (c, v) in mc.pgs().iter().enumerate() {
        for (pool, seed) in v {
            assert_eq!(mc.owner(*pool, *seed), c, "pg {pool}.{seed} on core {c}");
        }
    }
    for o in &mc.osds {
        assert_eq!(o.state, State::Active);
        for (spg, s) in o.pg.set.pg_states() {
            assert!(s.contains("active"), "{spg} {s}");
        }
    }
}

/// mkfs with 6 shards; run with 4 cores (unbalanced), then 6, 5, 1, 3 (non-dividing), 2 and 6 again across restarts:
/// PGs follow their shard's core, everything written under one layout is readable under every later one.
#[test]
fn core_count_changes_across_restarts_with_six_shards() {
    let mut mc = Mc::with_shards(4, 6);
    mc.up();
    assert_owned_by_shard(&mc);
    write_read_all(&mut mc, 1, "c4-", 24, 1);
    let pgs: usize = mc.pgs().iter().map(Vec::len).sum();
    let mut written = vec![("c4-", 24usize)];
    for (k, n) in [6usize, 5, 1, 3, 2, 6].into_iter().enumerate() {
        let epoch = 12 + u32::try_from(k).unwrap_or(0);
        mc.restart_with_cores(n);
        assert_eq!(
            mc.pgs().iter().map(Vec::len).sum::<usize>(),
            pgs,
            "n {n}: PGs reloaded"
        );
        let m = mc.map(epoch, epoch);
        mc.deliver(m);
        mc.run_for(Duration::from_secs(3));
        assert_owned_by_shard(&mc);
        for (p, cnt) in &written {
            read_back(&mut mc, 1, p, *cnt);
        }
        let prefix: &'static str = ["c6-", "c5-", "c1-", "c3-", "c2-", "c6b-"][k];
        write_read_all(&mut mc, 1, prefix, 12, 100 * (k as u64 + 1) * 100);
        written.push((prefix, 12));
    }
}

/// Crash-style restart (nothing flushed beyond the acks) from 3 cores on 3 shards to 2 cores (non-dividing): every
/// acked write is served by the core that now owns its shard.
#[test]
fn crash_restart_with_fewer_cores_keeps_acked_writes() {
    let mut mc = Mc::with_shards(3, 3);
    mc.up();
    write_read_all(&mut mc, 1, "x", 30, 1);
    mc.restart_with_cores(2);
    let m = mc.map(12, 12);
    mc.deliver(m);
    mc.run_for(Duration::from_secs(3));
    assert_owned_by_shard(&mc);
    read_back(&mut mc, 1, "x", 30);
}

#[test]
fn shard_balance_warning_names_the_fix() {
    assert_eq!(CoreSpec::shard_balance(8, 8, 8), None);
    let w = CoreSpec::shard_balance(32, 8, 8).unwrap();
    assert!(
        w.contains("suboptimal config")
            && w.contains("redeploy this OSD with --store-shards 8")
            && w.contains("4 WAL rings per core"),
        "{w}"
    );
    let w = CoreSpec::shard_balance(6, 4, 4).unwrap();
    assert!(
        w.contains("suboptimal config")
            && w.contains("redeploy this OSD with --store-shards 4")
            && w.contains("unbalanced")
            && w.contains("cores 0..2 own 2 shards, the others 1"),
        "{w}"
    );
    let w = CoreSpec::shard_balance(6, 6, 8).unwrap();
    assert!(
        w.contains("suboptimal config")
            && w.contains("redeploy this OSD with --store-shards 8")
            && w.contains("8 cores configured")
            && w.contains("running on 6"),
        "{w}"
    );
    // non-dividing core counts are valid specs (core c owns the shards s % n == c)
    assert!(CoreSpec::new(0, 5, 5, 6).is_ok());
    assert!(CoreSpec::new(0, 7, 7, 6).is_err());
}

// ---------------------------------------------------------------- ops behind a parked large write (adr 0043 am. 8)

/// Primary-0 object names of pool 1 (`prefix0`, `prefix1`, ...); `n` of them, the first `same_pg` in one PG.
fn names_at_a(p: &Pair, prefix: &str, n: usize) -> Vec<String> {
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let pg_of = |s: &str| {
        let raw = map.object_to_raw_pg(1, s.as_bytes(), b"", b"", -1).unwrap();
        PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32))
    };
    let first = (0..)
        .map(|i| format!("{prefix}{i}"))
        .find(|s| map.pg_to_up_acting(pg_of(s)).acting_primary == 0)
        .unwrap();
    let pg = pg_of(&first);
    let mut v = vec![first];
    v.extend(
        (0..)
            .map(|i| format!("{prefix}x{i}"))
            .filter(|s| pg_of(s) == pg)
            .take(n - 1),
    );
    v
}

/// Client ops sent back to back (no settle in between) on one link of osd.0 core 0.
fn send_raw(p: &mut Pair, cl: u64, ops: Vec<(u64, &str, Vec<OsdOp>)>) {
    for (tid, name, o) in ops {
        let op = p.a.op(1, name, o);
        let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
        let t = p.a.t;
        p.a.osds[0].set_now(t);
        p.a.osds[0].on_unknown_message(cl, tid, ty, ver, &segs);
    }
}

/// An op right behind a large (> 256 KiB: parked in the store) write of the same object, and an op of another
/// object of the same PG: all acked in order without a timer. The gate's warm probe of the second op saw the
/// parked write and latched the store's "run refused" flag; the next run (succeeding after the write's apply had
/// consumed the only wake) read it as its own refusal and waited for a wake that never came.
#[test]
fn ops_behind_a_parked_large_write_are_woken() {
    let mut m = BTreeMap::new();
    m.insert(b"k".to_vec(), b"v".to_vec());
    let seconds: Vec<(&str, Vec<OsdOp>)> = vec![
        ("writefull", vec![OsdOp::writefull(vec![4u8; 100])]),
        ("write", vec![OsdOp::write(4096, vec![5u8; 100])]),
        ("read", vec![OsdOp::read(0, 4096)]),
        ("stat", vec![OsdOp::stat()]),
        ("truncate", vec![OsdOp::truncate(100)]),
        ("omap", vec![OsdOp::omap_set_vals(&m)]),
        ("setxattr", vec![OsdOp::setxattr(b"_x", b"y")]),
        ("delete", vec![OsdOp::delete()]),
        ("big", vec![OsdOp::writefull(vec![6u8; 300 << 10])]),
    ];
    for (what, second) in seconds {
        let mut p = Pair::new(1, 1);
        p.up();
        let names = names_at_a(&p, "big", 2);
        let cl = p.a.client(0);
        send_raw(
            &mut p,
            cl,
            vec![
                (1, &names[0], vec![OsdOp::writefull(vec![3u8; 300 << 10])]),
                (2, &names[0], second),
                (3, &names[1], vec![OsdOp::writefull(vec![7u8; 100])]),
                (4, &names[0], vec![OsdOp::stat()]),
            ],
        );
        p.settle();
        let r = p.a.replies(0, cl);
        let tids: Vec<u64> = r.iter().map(|x| x.0).collect();
        assert_eq!(tids.len(), 4, "{what}: acked without a timer: {tids:?}");
        let same: Vec<u64> = tids.iter().copied().filter(|t| *t != 3).collect();
        if matches!(what, "read" | "stat") {
            // two pure reads behind the write: both after it, in either order (spec client-ops 5.7 step 9)
            assert_eq!(same[0], 1, "{what}: a read overtook the write: {same:?}");
        } else {
            assert_eq!(same, vec![1, 2, 4], "{what}: per-object order");
        }
        for (tid, rep) in &r {
            let ok = rep.result == 0 || (what == "delete" && *tid == 4 && rep.result == -2);
            assert!(ok, "{what}: tid {tid} result {}", rep.result);
        }
        if what == "read" {
            let rd = &r.iter().find(|x| x.0 == 2).unwrap().1;
            assert_eq!(
                rd.ops[0].outdata.as_ref(),
                &[3u8; 4096][..],
                "read sees the large write"
            );
        }
    }
}

/// Repop tids count per PG: several PGs of one (peer, shard) lane use the same tids. Every credit must come back
/// (the first live build keyed credits by tid only: leaked credits, deferred repops never sent, rep3 4M hung).
#[test]
fn repop_credits_of_several_pgs_with_equal_tids_all_return() {
    let mut p = Pair::of(Mc::with_wal(0, 1, 65536), Mc::with_wal(1, 1, 65536));
    p.up();
    p.flashstore();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let pg_of = |n: &str| {
        let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
        PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32))
    };
    let prim: Vec<(PgT, usize)> = (0..32)
        .map(|s| PgT::new(1, s))
        .filter(|&pg| map.pg_to_up_acting(pg).acting_primary == 0)
        .map(|pg| (pg, p.b.osds[0].input_shard(pg)))
        .collect();
    let shard = prim[0].1;
    let pgs: Vec<PgT> = prim
        .iter()
        .filter(|(_, s)| *s == shard)
        .map(|(pg, _)| *pg)
        .collect();
    assert!(pgs.len() >= 2, "need two PGs on one shard: {pgs:?}");
    let data = vec![3u8; 4 << 20];
    let ca = p.a.client(0);
    let mut tid = 0;
    // 2 x 7 x 4 MiB fit the client window of the shard (64 MiB)
    for pg in pgs.iter().take(2) {
        let names: Vec<String> = (0..)
            .map(|i| format!("q{i}"))
            .filter(|s| pg_of(s) == *pg)
            .take(7)
            .collect();
        for n in names {
            tid += 1;
            let op = p.a.op(1, &n, vec![OsdOp::writefull(data.clone())]);
            assert!(p.a.call(0, ca, tid, op).is_empty());
        }
    }
    p.settle();
    p.run_for(Duration::from_secs(30));
    let r = p.a.replies(0, ca);
    assert_eq!(r.len(), tid as usize, "all writes acked");
    assert!(
        p.a.osds[0]
            .pg
            .c
            .link_events
            .get("repop_credit_wait")
            .copied()
            .unwrap_or(0)
            > 0
    );
    assert!(p.a.osds[0].pg.flow.idle(), "every credit returned");
}

/// A replica discards the repops of an older interval unanswered (peering.md 7.3). Their credits return when the
/// primary's PG starts that interval too and aborts them (`Action::SubWritesAborted`), not after a timeout: right after
/// the map nothing is charged, and the writes, re-run in the new interval, complete (adr 0084 am. 5; was a 10 s
/// expiry that kept the lane budget).
#[test]
fn repop_credits_of_an_older_interval_return_at_the_map() {
    let mut p = Pair::of(Mc::with_wal(0, 1, 65536), Mc::with_wal(1, 1, 65536));
    p.up();
    p.flashstore();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let names: Vec<String> = (0..)
        .map(|i| format!("iv{i}"))
        .filter(|n| {
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
            map.pg_to_up_acting(pg).acting_primary == 0
        })
        .take(4)
        .collect();
    let cl = p.a.client(0);
    for (i, n) in names.iter().enumerate() {
        let op = p.a.op(1, n, vec![OsdOp::writefull(vec![6u8; 4096])]);
        assert!(p.a.call(0, cl, 1 + i as u64, op).is_empty());
    }
    assert!(
        !p.a.osds[0].pg.flow.idle(),
        "repops charged, still in the outbox"
    );
    // a new interval for every PG of pool 1 (min_size), seen by the replica first: it discards the repops unanswered
    let mut m = p.map(11, [10, 10]);
    m.pools.get_mut(&1).unwrap().min_size = 2;
    p.b.deliver(m.clone());
    p.settle();
    assert!(p.a.replies(0, cl).is_empty(), "no write acked");
    assert!(!p.a.osds[0].pg.flow.idle(), "no reply came: still charged");
    // nothing returns a credit by time; perf dump shows the age (detection only)
    p.run_for(Duration::from_secs(2));
    assert!(!p.a.osds[0].pg.flow.idle(), "no timer returns a credit");
    let gauge = |p: &mut Pair, n: &str| {
        let t = p.a.t;
        p.a.osds[0].set_now(t);
        p.a.osds[0].counters_now()[&format!("osd.{n}")].1.value
    };
    assert!(gauge(&mut p, "repop_credit_oldest_ms") >= 2000);
    assert_eq!(gauge(&mut p, "repop_credit_blocked_lanes"), 0);
    p.a.deliver(m);
    assert!(
        p.a.osds[0].pg.flow.idle(),
        "the old interval's credits return at the map"
    );
    assert_eq!(gauge(&mut p, "repop_credit_oldest_ms"), 0);
    assert_eq!(
        p.a.osds[0].pg.c.link_events.get("repop_credit_aborted"),
        Some(&4)
    );
    p.settle();
    p.run_for(Duration::from_secs(30));
    let r = p.a.replies(0, cl);
    assert_eq!(r.len(), 4, "the writes complete in the new interval");
    assert!(r.iter().all(|x| x.1.result == 0));
    assert!(p.a.osds[0].pg.flow.idle());
}

/// The primary sees the new interval first: it aborts its unanswered repops and their credits return at once; the
/// replica, still in the old interval, applies and answers them later. Those late replies find no credit (no double
/// release) and the writes, re-run in the new interval, complete with every credit back.
#[test]
fn repop_credits_return_at_the_primary_abort_before_the_replica_answers() {
    let mut p = Pair::of(Mc::with_wal(0, 1, 65536), Mc::with_wal(1, 1, 65536));
    p.up();
    p.flashstore();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let names: Vec<String> = (0..)
        .map(|i| format!("ab{i}"))
        .filter(|n| {
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
            map.pg_to_up_acting(pg).acting_primary == 0
        })
        .take(4)
        .collect();
    let cl = p.a.client(0);
    for (i, n) in names.iter().enumerate() {
        let op = p.a.op(1, n, vec![OsdOp::writefull(vec![7u8; 4096])]);
        assert!(p.a.call(0, cl, 1 + i as u64, op).is_empty());
    }
    assert!(!p.a.osds[0].pg.flow.idle(), "repops charged");
    let mut m = p.map(11, [10, 10]);
    m.pools.get_mut(&1).unwrap().min_size = 2;
    p.a.deliver(m.clone());
    assert!(
        p.a.osds[0].pg.flow.idle(),
        "aborted by the primary: credits back before any reply"
    );
    assert_eq!(
        p.a.osds[0].pg.c.link_events.get("repop_credit_aborted"),
        Some(&4)
    );
    // the replica (old interval) answers the aborted repops: no credit to return
    p.settle();
    assert!(p.a.osds[0].pg.flow.idle());
    p.b.deliver(m);
    p.settle();
    p.run_for(Duration::from_secs(30));
    let r = p.a.replies(0, cl);
    assert_eq!(r.len(), 4, "the writes complete in the new interval");
    assert!(r.iter().all(|x| x.1.result == 0));
    assert!(p.a.osds[0].pg.flow.idle());
}

/// adr 0084 am. 6: a PG message never overtakes that PG's repops held for credit. The primary of PG `pa` has repops
/// waiting for credit when the PG sends an UpdateLogMissing with the next version (the log-only path of
/// `mark_unfound_lost`, lost.rs; injected here). Before: it went out at once, the replica's `last_update` passed the
/// held repops, it discarded them as duplicates unanswered (log hole) and their writes never completed.
#[test]
fn update_log_missing_never_overtakes_its_pgs_repops_held_for_credit() {
    let mut p = Pair::of(Mc::with_wal(0, 1, 65536), Mc::with_wal(1, 1, 65536));
    p.up();
    p.flashstore();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let pg_of = |n: &str| {
        let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
        (
            PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32)),
            raw.seed,
        )
    };
    let pa = (0..32)
        .map(|s| PgT::new(1, s))
        .find(|&pg| map.pg_to_up_acting(pg).acting_primary == 0)
        .unwrap();
    let names: Vec<String> = (0..)
        .map(|i| format!("lm{i}"))
        .filter(|s| pg_of(s).0 == pa)
        .take(12)
        .collect();
    // 12 x 4 MiB: the lane budget (32 MiB with one croit-flashstore-osd peer) sends the first ones, the rest wait for credit
    let data = vec![9u8; 4 << 20];
    let cl = p.a.client(0);
    for (i, n) in names.iter().enumerate() {
        let op = p.a.op(1, n, vec![OsdOp::writefull(data.clone())]);
        assert!(p.a.call(0, cl, 1 + i as u64, op).is_empty());
    }
    assert_eq!(
        p.a.osds[0].flow_gauges().0,
        1,
        "repops of pa wait for credit"
    );
    let spg = SpgT {
        pgid: pa,
        shard: denc::types::ShardId::NO_SHARD,
    };
    let head = p.a.osds[0].pg.set.pg(spg).unwrap().info().last_update;
    let epoch = p.a.osds[0].epoch();
    let next = denc::types::Eversion::new(head.epoch, head.version + 1);
    let soid = denc::types::Hobject::new(
        names[0].as_bytes(),
        denc::types::SnapId::NOSNAP,
        pg_of(&names[0]).1,
        1,
        b"",
    );
    let entry = pgwire::LogEntry::new(pgwire::LogOp::ERROR, soid, next, head);
    let body = peering::Body::Repl(replwire::ReplMsg::UpdateLogMissing(
        replwire::MOSDPGUpdateLogMissing {
            map_epoch: epoch,
            pgid: spg,
            from: denc::types::ShardId::NO_SHARD,
            rep_tid: 1 << 40,
            entries: denc::to_vec(&vec![entry]).unwrap(),
            min_epoch: epoch,
            ..Default::default()
        },
    ));
    p.a.osds[0].pg_send(Box::new(peering::Send {
        to: 1,
        epoch,
        tid: 1 << 40,
        prio: body.priority(),
        body,
        producer: None,
    }));
    p.settle();
    p.run_for(Duration::from_secs(30));
    let replica = p.b.osds[0].pg.set.pg(spg).unwrap();
    assert_eq!(
        replica.counters().discards.get("duplicate repop"),
        None,
        "no held repop arrived after the newer log entry"
    );
    assert_eq!(
        replica.info().last_update,
        next,
        "every entry applied in order"
    );
    let r = p.a.replies(0, cl);
    assert_eq!(r.len(), names.len(), "every write completed");
    assert!(r.iter().all(|x| x.1.result == 0));
    assert!(
        p.a.osds[0]
            .pg
            .c
            .link_events
            .get("repop_credit_order_wait")
            .is_some_and(|&n| n >= 1),
        "the update log missing waited behind its PG's held repops"
    );
    assert!(
        p.a.osds[0].pg.flow.idle(),
        "every credit returned, nothing held"
    );
}

// ---------------------------------------------------------------- adr 0021 am. 53: elastic pool across cores
mod pool {
    use super::*;
    use denc::types::{CollT, Ghobject, Hobject, ShardId, SnapId};
    use store::obj::OTxn;

    // Pool messages seen on the lanes (the `lose` hook only counts, it never drops); per test thread.
    thread_local! {
        static SEEN: std::cell::Cell<[u64; 7]> = const { std::cell::Cell::new([0; 7]) };
    }

    fn seen() -> (u64, u64, u64) {
        let s = SEEN.get();
        (s[0], s[1], s[2])
    }

    fn count(_dst: usize, m: &XMsg) -> bool {
        if let XMsg::Pool(p) = m {
            let mut s = SEEN.get();
            s[match p {
                peering::PoolMsg::Request { .. } => 0,
                peering::PoolMsg::Grant { .. } => 1,
                peering::PoolMsg::Deny { .. } => 2,
                peering::PoolMsg::Return { .. } => 3,
                peering::PoolMsg::Grew { .. } => 4,
                peering::PoolMsg::Size { .. } => 5,
                peering::PoolMsg::Spare { .. } => 6,
            }] += 1;
            SEEN.set(s);
        }
        false
    }

    const OBJ: usize = 64 << 10;

    fn oid(i: u32) -> Ghobject {
        Ghobject::new(
            Hobject::new(format!("o{i}").as_bytes(), SnapId::NOSNAP, i, 1, b""),
            Ghobject::NO_GEN,
            ShardId::NO_SHARD,
        )
    }

    fn data(i: u32) -> Vec<u8> {
        (0..OBJ).map(|k| (k as u32 * 31 + i * 17) as u8).collect()
    }

    /// A PG collection living on device shard `shard`.
    fn coll_of(mc: &Mc, shard: usize) -> CollT {
        let core = shard % mc.n;
        mc.osds[core].pg.store.with_store(|s| {
            (0..512u32)
                .map(|seed| {
                    CollT::Pg(SpgT {
                        pgid: PgT::new(1, seed),
                        shard: denc::types::ShardId::NO_SHARD,
                    })
                })
                .find(|c| s.shard_of(c) == shard)
                .unwrap()
        })
    }

    /// Queue `n` 64 KiB objects into the PG on `shard` through its core's store (no PG layer), settling the OSD after each.
    fn fill(mc: &mut Mc, shard: usize, c: CollT, n: u32) {
        let core = shard % mc.n;
        let exists = mc.osds[core]
            .pg
            .store
            .with_store(|s| s.coll_exists(&c).unwrap());
        for i in 0..n {
            let mut t = OTxn::new();
            if i == 0 && !exists {
                t.mkcoll(c);
            }
            let d = data(i);
            t.write(c, &oid(i), 0, &d);
            mc.osds[core]
                .pg
                .store
                .with_store(|s| s.queue(&t, 1_000_000 + i as u64))
                .unwrap();
            mc.settle();
        }
        let mut errs = Vec::new();
        mc.osds[core]
            .pg
            .store
            .with_store(|s| s.take_queue_errors(&mut errs));
        assert!(errs.is_empty(), "queue errors {errs:?}");
    }

    fn lent(mc: &Mc, shard: usize) -> usize {
        mc.osds[shard % mc.n]
            .pg
            .store
            .with_store(|s| s.lent_chunks(shard as u32).unwrap())
            .iter()
            .filter(|e| e.0 != store::alloc::HOLE)
            .count()
    }

    fn reads_back(mc: &Mc, shard: usize, c: CollT, n: u32) {
        mc.osds[shard % mc.n].pg.store.with_store(|s| {
            for i in (0..n).step_by(7) {
                assert_eq!(
                    s.read(&c, &oid(i), 0, OBJ as u64).unwrap(),
                    data(i),
                    "object {i}"
                );
            }
        });
    }

    /// Base of one shard in blocks (4 KiB) from the pool geometry (core 0 holds the table).
    fn geom(mc: &Mc) -> (u64, u64, u64) {
        mc.osds[0].pg.store.with_store(|s| {
            let l = s.lending().expect("core 0 owns the pool");
            (l.geom.base * l.geom.chunk, l.geom.chunk, l.free_chunks())
        })
    }

    /// adr 0756 step 5: core 0 answers a worker shard's pool requests while its own map commit waits behind a parked
    /// meta shard head (a blocking commit would hold core 0 in the store); the map is acted on once it is durable.
    #[test]
    fn core_0_grants_while_its_map_commit_waits() {
        let mut mc = Mc::with_pool(0, 2, S, 2048, true);
        mc.up();
        mc.lose = Some(count);
        let (base, chunk, _) = geom(&mc);
        let e0 = mc.osds[0].epoch();
        let open = super::park_meta(&mc);
        mc.deliver(mc.map(e0 + 1, 10));
        let c = coll_of(&mc, 1);
        let n = ((base + 2 * chunk) as usize * 4096 / OBJ) as u32;
        let (r0, g0, _) = seen();
        fill(&mut mc, 1, c, n);
        let (r1, g1, _) = seen();
        assert!(r1 > r0 && g1 > g0, "requests {r0}->{r1}, grants {g0}->{g1}");
        reads_back(&mc, 1, c, n);
        assert_eq!(mc.osds[0].epoch(), e0, "acted on before durable");
        open.set(true);
        // the head is tried again once its shard moved (as after the grant it waited for): a device read on it
        let _ = mc.osds[0].pg.store.with_store(|s| s.drop_caches());
        assert!(mc.osds[0].store.as_ref().unwrap().load_superblock().is_ok());
        mc.settle();
        assert_eq!(mc.osds[0].epoch(), e0 + 1);
        assert_eq!(mc.osds[0].superblock().current_epoch, e0 + 1);
    }

    /// A shard on a worker core outgrows its base: request to core 0, durable grant back, exactly one answer per request,
    /// the data reads back, the OSD statfs does not charge the fullest shard.
    #[test]
    fn worker_shard_borrows_from_the_owner_core() {
        let mut mc = Mc::with_pool(0, 2, S, 2048, true);
        mc.lose = Some(count);
        let (base, chunk, pool0) = geom(&mc);
        assert!(pool0 > 4, "pool {pool0} chunks");
        let c = coll_of(&mc, 1);
        let n = ((base + 2 * chunk) as usize * 4096 / OBJ) as u32;
        let (r0, g0, d0) = seen();
        fill(&mut mc, 1, c, n);
        reads_back(&mc, 1, c, n);
        let borrowed = lent(&mc, 1) as u64;
        let (r1, g1, d1) = seen();
        let (req, grant) = (r1 - r0, g1 - g0);
        assert!(borrowed >= 2, "borrowed {borrowed}");
        // exactly once: every cross-core request got one grant (or deny), every grant is one chunk of the shard
        assert_eq!(grant, borrowed, "grants {grant} vs lent {borrowed}");
        assert_eq!(req, grant + (d1 - d0), "requests {req}");
        let (_, _, free) = geom(&mc);
        assert_eq!(
            free,
            pool0 - borrowed,
            "the pool lost exactly what was lent"
        );
        // statfs of the OSD: shard 1 is past its base but the pool has chunks: not full
        mc.osds[1].push_stats();
        mc.settle();
        let s = mc.osds[0].statfs_all();
        assert!(
            s.available * 2 > s.total,
            "avail {} of {}",
            s.available,
            s.total
        );
        assert!(
            s.allocated as u64 >= n as u64 * OBJ as u64,
            "usage is real: {}",
            s.allocated
        );
        // remount: the table holds the grants, the data is intact
        mc.restart();
        assert_eq!(lent(&mc, 1) as u64, borrowed);
        reads_back(&mc, 1, c, n);
    }

    /// The owner core's own shards are served in the same poll (no message), the answer count stays zero.
    #[test]
    fn owner_shard_borrows_locally() {
        let mut mc = Mc::with_pool(0, 2, S, 2048, true);
        mc.lose = Some(count);
        let (base, chunk, _) = geom(&mc);
        let c = coll_of(&mc, 0);
        let n = ((base + chunk) as usize * 4096 / OBJ) as u32;
        let (_, g0, _) = seen();
        fill(&mut mc, 0, c, n);
        reads_back(&mc, 0, c, n);
        assert!(lent(&mc, 0) >= 1);
        assert_eq!(
            seen().1,
            g0,
            "no lane message for the owner core's own shard"
        );
        mc.osds[1].push_stats();
        mc.settle();
        let s = mc.osds[0].statfs_all();
        assert!(
            s.available * 2 > s.total,
            "avail {} of {}",
            s.available,
            s.total
        );
    }

    /// Two cores ask while the pool is nearly dry: the pool is never lent twice (sum of lent chunks + free = pool).
    #[test]
    fn two_worker_cores_never_share_a_chunk() {
        let mut mc = Mc::with_pool(0, 3, S, 2048, true);
        mc.lose = Some(count);
        let (base, chunk, pool0) = geom(&mc);
        let (c1, c2) = (coll_of(&mc, 1), coll_of(&mc, 2));
        let n = ((base + 3 * chunk) as usize * 4096 / OBJ) as u32;
        // interleave: both cores keep asking
        for round in 0..4u32 {
            let part = n / 4;
            for (sh, c) in [(1usize, c1), (2, c2)] {
                let core = sh % mc.n;
                for i in round * part..(round + 1) * part {
                    let mut t = OTxn::new();
                    if i == 0 {
                        t.mkcoll(c);
                    }
                    let d = data(i);
                    t.write(c, &oid(i), 0, &d);
                    mc.osds[core]
                        .pg
                        .store
                        .with_store(|s| s.queue(&t, 2_000_000 + i as u64))
                        .unwrap();
                }
            }
            mc.settle();
        }
        let (l1, l2) = (lent(&mc, 1) as u64, lent(&mc, 2) as u64);
        let (_, _, free) = geom(&mc);
        assert_eq!(
            l1 + l2 + free,
            pool0,
            "lent {l1} + {l2}, free {free}, pool {pool0}"
        );
        reads_back(&mc, 1, c1, n);
        reads_back(&mc, 2, c2, n);
    }

    /// A pooled core is judged by its fullest shard against what that shard can still borrow (adr 0021 S4, review S1):
    /// its own sum reading full does not make the OSD read full while the pool has room (`fullest` low); its fullest
    /// shard at the floor with the pool dry (`fullest` 1) does, like a plain core whose capacity reads full.
    #[test]
    fn statfs_charges_the_fullest_shard_of_a_pooled_core() {
        let mut mc = Mc::with_pool(0, 2, S, 2048, true);
        let avail = |mc: &Mc| mc.osds[0].statfs_all().available;
        let base = avail(&mc);
        let sp = |pooled, fullest| crate::xcore::CoreStats {
            space: Some(peering::Space {
                total: 1 << 30,
                available: 0,
                allocated: 1 << 30,
                internal_metadata: 0,
                pooled,
                fullest,
            }),
            ..Default::default()
        };
        mc.osds[0].cl.stats[1] = Some(sp(true, 0.2));
        let pooled = avail(&mc);
        mc.osds[0].cl.stats[1] = Some(sp(true, 1.0));
        let pooled_dry = avail(&mc);
        mc.osds[0].cl.stats[1] = Some(sp(false, 0.0));
        let plain = avail(&mc);
        // pool with room: the sum rules (the other core's capacity is all used, the rest is free); a dry pool or a plain
        // full core caps it
        assert!(pooled >= base, "pooled {pooled} base {base}");
        assert_eq!(pooled_dry, 0, "pooled core with a dry pool reads full");
        assert!(plain < pooled / 2, "plain {plain} pooled {pooled}");
    }

    /// The replica's TOOFULL decision (`peering::LocalFull`, backfill REJECT/REVOKE and push refusal) follows the
    /// fullest store shard (review S1/F1): a pooled core whose hot shard is past backfillfull with the pool dry sets it
    /// although the OSD's summed capacity is mostly free; the same core with pool room clears it.
    #[test]
    fn backfillfull_follows_the_fullest_shard() {
        let mut mc = Mc::with_pool(0, 2, S, 2048, true);
        mc.up();
        let sp = |fullest| crate::xcore::CoreStats {
            space: Some(peering::Space {
                total: 1 << 20,
                available: 1 << 19,
                allocated: 1 << 19,
                internal_metadata: 0,
                pooled: true,
                fullest,
            }),
            ..Default::default()
        };
        let o = &mut mc.osds[0];
        let map = Arc::make_mut(o.map.as_mut().unwrap());
        (map.nearfull_ratio, map.backfillfull_ratio, map.full_ratio) = (0.85, 0.9, 0.95);
        o.cl.stats[1] = Some(sp(0.1));
        o.update_local_failsafe();
        assert!(!o.pg.backfillfull, "sum and shards have room");
        o.cl.stats[1] = Some(sp(0.92));
        o.update_local_failsafe();
        assert!(o.pg.backfillfull, "hot shard past backfillfull");
        assert!(!o.pg.failsafe, "below the failsafe ratio");
        o.cl.stats[1] = Some(sp(1.0));
        o.update_local_failsafe();
        assert!(o.pg.failsafe, "hot shard full with the pool dry");
        o.cl.stats[1] = Some(sp(0.1));
        o.update_local_failsafe();
        assert!(
            !o.pg.backfillfull && !o.pg.failsafe,
            "cleared once the shard has room again"
        );
    }

    /// Held backfill reservation bytes count in the OSD's fill (osd-lifecycle 4.4): a worker core's held bytes push the
    /// adjusted fill past backfillfull (not the physical one: no failsafe), and every core's reservation view carries the
    /// OTHER cores' held bytes, never its own (each core adds its own live sum at judgement time).
    #[test]
    fn held_backfill_bytes_count_in_the_osd_fill() {
        let mut mc = Mc::with_pool(0, 2, S, 2048, true);
        mc.up();
        let st = |bf_held| crate::xcore::CoreStats {
            space: Some(peering::Space {
                total: 1 << 20,
                available: 1 << 19,
                allocated: 1 << 19,
                internal_metadata: 0,
                pooled: false,
                fullest: 0.0,
            }),
            bf_held,
            ..Default::default()
        };
        let o = &mut mc.osds[0];
        let map = Arc::make_mut(o.map.as_mut().unwrap());
        (map.nearfull_ratio, map.backfillfull_ratio, map.full_ratio) = (0.85, 0.9, 0.95);
        o.cl.stats[1] = Some(st(0));
        o.update_local_failsafe();
        assert!(!o.pg.backfillfull);
        let a = o.statfs_all();
        let used = a.total - a.available;
        assert!((used as f64) < a.total as f64 * 0.8, "room: {a:?}");
        let held = (a.total as f64 * 0.92) as u64 - used;
        o.cl.stats[1] = Some(st(held));
        o.update_local_failsafe();
        assert!(o.pg.backfillfull, "held bytes past backfillfull");
        assert!(!o.pg.failsafe, "failsafe stays on the physical fill");
        let sent = o.cl.local_full_sent[1].expect("worker view sent");
        assert_eq!(
            sent.used, used,
            "the worker's own held bytes are not in its view"
        );
        assert!(!sent.backfillfull_with(0) && sent.backfillfull_with(held));
        o.cl.stats[1] = Some(st(0));
        o.update_local_failsafe();
        assert!(!o.pg.backfillfull, "released reservation clears it");
    }

    /// adr 0021 am. 72 (customer incident 2026-10-31): a worker core's shard filled to just below its base, never having
    /// asked for a chunk, knows the true pool from the owner's `Size` updates: the OSD statfs is the real device usage
    /// (no fullest-shard clamp) and neither backfillfull nor failsafe trip. Before, its pool hint stayed at the mount
    /// placeholder and the shard read ~its base fill as the OSD's fill.
    #[test]
    fn worker_shard_at_its_base_keeps_the_osd_at_real_usage() {
        let mut mc = Mc::with_pool(0, 3, S, 2048, true);
        // the PGs exist first: a `CreatePg` over a collection without PG state removes it as an interrupted copy's
        // leftover (storeadapt, 51ce3e3b0e), so raw-filled collections would not survive `up()`
        mc.up();
        let (base, chunk, pool0) = geom(&mc);
        let c = coll_of(&mc, 1);
        // two chunks of headroom: the live PGs' own state (log, info) also draws on the base
        let n = ((base - 2 * chunk) as usize * 4096 / OBJ) as u32;
        fill(&mut mc, 1, c, n);
        let (ctl, sf) = shard_state(&mc, 1);
        assert_eq!(ctl.grants, 0, "no chunk borrowed");
        assert_eq!(
            ctl.pool,
            pool0 * chunk,
            "the owner's Size reached the worker core"
        );
        assert!(sf.fill_ratio() > 0.8, "near its base: {sf:?}");
        // balanced fill: every shard just below its base, the pool untouched
        for shard in (0..S as usize).filter(|&s| s != 1) {
            let c = coll_of(&mc, shard);
            fill(&mut mc, shard, c, n);
        }
        let (_, _, free) = geom(&mc);
        assert_eq!(free, pool0, "nobody borrowed");
        for core in 1..mc.n {
            mc.osds[core].push_stats();
        }
        mc.settle();
        let o = &mut mc.osds[0];
        let snap = o.statfs_snapshot();
        let a = &snap.aggregate;
        // statfs = the real device usage: no fullest-shard clamp on a balanced fill
        assert_eq!(
            a.available, snap.available_before_clamp,
            "no fullest-shard clamp: {a:?}"
        );
        let fill = (a.total - a.available) as f64 / a.total as f64;
        assert!(
            (0.3..0.5).contains(&fill),
            "OSD fill {fill}: the bases are ~90 % used, the pool free"
        );
        let map = Arc::make_mut(o.map.as_mut().unwrap());
        (map.nearfull_ratio, map.backfillfull_ratio, map.full_ratio) = (0.85, 0.9, 0.95);
        o.update_local_failsafe();
        assert!(!o.pg.backfillfull && !o.pg.failsafe);
    }

    const BIG: usize = 1 << 20;

    fn shard_state(mc: &Mc, shard: usize) -> (store::lend::Ctl, store::shard::Statfs) {
        mc.osds[shard % mc.n].pg.store.with_store(|s| {
            let x = s.shards.iter().find(|x| x.idx == shard as u32).unwrap();
            (x.sh.lend.clone(), x.sh.statfs())
        })
    }

    /// Write objects `first..` into the PG on `shard` until the pool denies the shard; returns `(objects, bytes)`. 1 MiB
    /// objects while the shard has room or the pool has chunks, else 64 KiB ones: the denial comes from the watermark
    /// request, never from a txn hitting ENOSPC (the PG adapter fail-stops the core on a queue error, ADR 0066; the PG
    /// layer's fullness admission keeps client writes from it).
    fn fill_until_denied(mc: &mut Mc, shard: usize, c: CollT, first: u32) -> (u32, u64) {
        let core = shard % mc.n;
        let d0 = shard_state(mc, shard).0.denies;
        let mut bytes = 0;
        for i in first..first + 100_000 {
            let sf = shard_state(mc, shard).1;
            let room = sf.data_free.saturating_sub(sf.data_reserve);
            let len = if room > 1024 || geom(mc).2 > 0 {
                BIG
            } else {
                OBJ
            };
            let d = vec![shard as u8 + 1; len];
            let mut t = OTxn::new();
            t.push(store::obj::TOp::MkColl {
                cid: c,
                bits: 0,
                exist_ok: true,
            });
            t.write(c, &oid(i), 0, &d);
            mc.osds[core]
                .pg
                .store
                .with_store(|s| s.queue(&t, 5_000_000 + i as u64))
                .unwrap();
            mc.settle();
            bytes += len as u64;
            assert!(!mc.osds[core].pg.dead, "core {core} failed at object {i}");
            if shard_state(mc, shard).0.denies > d0 {
                return (i + 1 - first, bytes);
            }
        }
        panic!("shard {shard} never denied");
    }

    /// Elastic reclaim (adr 0021 am. 57): shard 1 (core 1) holds the whole pool, shard 2 (core 2) is denied; shard 1
    /// deletes its data: its empty chunks go back as `Return` over the lane to core 0, the owner's durable free entries
    /// send one `Grew` over the lane to core 2, whose shard borrows again. Pool accounting exact, data intact.
    #[test]
    fn denied_worker_shard_reopens_when_chunks_return() {
        let mut mc = Mc::with_pool(0, 3, S, 2048, true);
        mc.lose = Some(count);
        let (_, chunk, pool0) = geom(&mc);
        let (c1, c2) = (coll_of(&mc, 1), coll_of(&mc, 2));
        let (n1, _) = fill_until_denied(&mut mc, 1, c1, 0);
        assert_eq!(lent(&mc, 1) as u64, pool0, "shard 1 holds the pool");
        fill_until_denied(&mut mc, 2, c2, 100_000);
        assert!(!shard_state(&mc, 2).0.open, "shard 2 denied");
        let s0 = SEEN.get();
        for i in 0..n1 {
            let mut t = OTxn::new();
            t.remove(c1, &oid(i));
            mc.osds[1]
                .pg
                .store
                .with_store(|s| s.queue(&t, 6_000_000 + i as u64))
                .unwrap();
        }
        mc.settle();
        // store clocks move only with device time here: jump them past the reclaim checks (one return per second)
        let mut back = false;
        for _ in 0..(pool0 as usize + 20) * 20 {
            for o in &mc.osds {
                o.pg.store.with_store(|s| s.clk.t += 100_000_000);
            }
            mc.settle();
            if lent(&mc, 1) == 0 && !mc.osds[0].pg.store.with_store(|s| s.lend_busy()) {
                back = true;
                break;
            }
        }
        assert!(back, "lent {} {:?}", lent(&mc, 1), shard_state(&mc, 1));
        let s1 = SEEN.get();
        assert_eq!(s1[3] - s0[3], pool0, "one Return per chunk over the lane");
        // every Grew answers one earlier denial (shard 1 at the end of its fill, shard 2 once or more while chunks trickle back)
        let denied = shard_state(&mc, 1).0.denies + shard_state(&mc, 2).0.denies;
        assert!(
            s1[4] >= 1 && s1[4] <= denied,
            "Grew {} denies {denied}",
            s1[4]
        );
        assert!(shard_state(&mc, 2).0.open, "Grew reached core 2");
        let (_, _, free) = geom(&mc);
        assert_eq!(free + lent(&mc, 2) as u64, pool0, "nothing lost");
        let (_, more) = fill_until_denied(&mut mc, 2, c2, 200_000);
        assert!(
            more >= (pool0 - 1) * chunk * 4096 * 8 / 10,
            "shard 2 borrowed again: {more} bytes, pool {pool0} chunks"
        );
        mc.osds[2].pg.store.with_store(|s| {
            assert_eq!(
                s.read(&c2, &oid(200_000), 0, BIG as u64).unwrap(),
                vec![3u8; BIG]
            );
        });
    }
}

/// A cluster link dialled for a dead incarnation of a peer is closed when a map names the new incarnation, not only when
/// something is next sent to that peer (lossless link: it would redial the old nonce for ever and the restarted OSD
/// would log "target addr is not ours" every 15 s).
#[test]
fn map_with_a_new_peer_incarnation_closes_the_old_cluster_link() {
    let mut p = Pair::new(2, 2);
    p.up();
    let old = |p: &Pair| {
        p.a.osds
            .iter()
            .filter(|o| o.pg.peers.get(&1).is_some_and(|c| c.up_from == 10))
            .count()
    };
    assert!(old(&p) > 0, "a cluster link to osd.1 incarnation 10 exists");
    let m = p.map(11, [10, 11]);
    p.a.deliver(m);
    assert_eq!(old(&p), 0, "no link left for incarnation 10");
    let swept: u64 =
        p.a.osds
            .iter()
            .map(|o| {
                o.pg.c
                    .link_events
                    .get("peer_link_swept_new_incarnation")
                    .copied()
                    .unwrap_or(0)
            })
            .sum();
    assert!(swept > 0, "the sweep, not a later send, closed it");
}

/// Wrongly marked down (a SIGSTOP longer than the heartbeat grace): every core takes the new cluster + heartbeat nonce.
/// A worker that kept the old one refused each peer dial of the new address as "target addr is not ours", so the PGs it
/// owned never peered again and client ops hung.
#[test]
fn wrongly_marked_down_rebinds_every_core() {
    use crate::osd::MsgrId;
    let mut mc = Mc::new(3);
    mc.up();
    let old = mc.osds[0].cluster_addrs.clone();
    let mut m = mc.map(11, 10);
    m.osd_state[0] = osd_state::EXISTS;
    mc.deliver(m);
    mc.settle();
    let new = mc.osds[0].cluster_addrs.clone();
    assert_ne!(new, old, "control core rebound");
    for (i, o) in mc.osds.iter().enumerate() {
        assert_eq!(o.cluster_addrs, new, "core {i} cluster identity");
        assert_eq!(
            o.msgr[MsgrId::Cluster as usize].cfg.addrs,
            new,
            "core {i} accepts dials of the new cluster address"
        );
        assert_eq!(
            o.msgr[MsgrId::HbBackSrv as usize].cfg.addrs,
            o.hb_back_addrs,
            "core {i} heartbeat identity"
        );
        assert_eq!(o.hb_back_addrs, mc.osds[0].hb_back_addrs);
    }
}

/// The public (client-facing) messenger binds every client session, lossy and lossless, to the cephx global id that
/// authenticated the connection (`bind_client_identity`): another authenticated client cannot adopt or replace a
/// victim's session by claiming its visible address vector. The OSD-to-OSD and heartbeat messengers are not
/// client-facing and stay unbound.
#[test]
fn the_public_messenger_binds_client_sessions_to_the_authenticated_identity() {
    use crate::osd::MsgrId;
    let mut mc = Mc::new(1);
    mc.up();
    let o = &mc.osds[0];
    assert!(
        o.msgr[MsgrId::Public as usize].cfg.bind_client_identity,
        "the public messenger serves clients"
    );
    // its default client policy is the lossy registered server (the default OSD public policy)
    assert!(
        o.msgr[MsgrId::Public as usize]
            .cfg
            .policies
            .get(EntityName::CLIENT)
            .lossy
    );
    for id in [
        MsgrId::Cluster,
        MsgrId::HbFrontSrv,
        MsgrId::HbBackSrv,
        MsgrId::HbFrontCli,
        MsgrId::HbBackCli,
    ] {
        assert!(!o.msgr[id as usize].cfg.bind_client_identity, "{id:?}");
    }
    // with osd_placement the same messenger also serves LOSSLESS client sessions: the one binding config covers both
    let mut mc = Mc::new_placement(1);
    mc.up();
    let o = &mc.osds[0];
    assert!(o.msgr[MsgrId::Public as usize].cfg.bind_client_identity);
    assert!(
        !o.msgr[MsgrId::Public as usize]
            .cfg
            .policies
            .get(EntityName::CLIENT)
            .lossy,
        "the placement policy is the lossless client server"
    );
}

/// Every dial names the bind address of its messenger (classic `ms_bind_before_connect`): cluster and heartbeat back the
/// cluster address, public, heartbeat front and the mon link the public one.
#[test]
fn dials_bind_the_address_of_their_messenger() {
    use crate::osd::{IoCmd, MsgrId, Purpose};
    let mut mc = Mc::new(1);
    mc.up();
    let o = &mut mc.osds[0];
    o.cfg.public_ips = vec![IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))];
    o.cfg.cluster_ips = vec![IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))];
    let peer = EntityAddrVec::single(EntityAddr::v4(
        EntityAddr::TYPE_MSGR2,
        7,
        [10, 3, 3, 3],
        6801,
    ));
    let cases = [
        (MsgrId::Public, IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        (MsgrId::Cluster, IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))),
        (MsgrId::HbFrontCli, IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        (MsgrId::HbBackCli, IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))),
    ];
    for (m, want) in cases {
        let id = o.dial(m, Purpose::Peer(1), EntityName::OSD, &peer).unwrap();
        o.pump();
        let mut got = None;
        while let Some(c) = o.poll_io() {
            if let IoCmd::Dial { conn, src, .. } = c
                && conn == id
            {
                got = Some(src);
            }
        }
        assert_eq!(got, Some(Some(want)), "{m:?}");
    }
}

#[test]
fn the_drain_slice_learns_the_cost_per_work_unit_from_the_loop() {
    let mut s = crate::xcore::Slice::default();
    assert_eq!(
        s.budget(),
        crate::xcore::SLICE_NS as usize,
        "1 ns per unit until measured"
    );
    // an iteration without drained work teaches nothing
    s.learn(1_000_000);
    assert_eq!(s.budget(), crate::xcore::SLICE_NS as usize);
    // 4 KiB of work in 40 us: 10 ns per unit; the EWMA moves 1/8 per iteration and converges
    for _ in 0..100 {
        s.add(4096);
        s.learn(40_960);
    }
    let b = s.budget();
    assert!(
        (9_000..=11_000).contains(&b),
        "~100 us at 10 ns per unit: {b}"
    );
}

#[test]
fn the_drain_slice_gets_as_long_as_the_background_work_took() {
    let mut s = crate::xcore::Slice::default();
    let base = s.budget();
    // a short background step keeps the slice
    s.share(crate::xcore::SLICE_NS / 2);
    assert_eq!(s.budget(), base);
    // a 3.4 ms merge slice in the previous iteration: the drains may take as long (fair share)
    s.share(3_400_000);
    assert_eq!(s.budget(), base * 34);
    // no background work: back to the plain slice
    s.share(0);
    assert_eq!(s.budget(), base);
}

/// adr 0006 am. 6: each source core's share of an inbox drain is at least what the own links handed on before it.
#[test]
fn each_source_core_may_hand_on_as_much_as_the_own_links_did() {
    let mut s = crate::xcore::Slice::default();
    let base = s.budget();
    // nothing on the own links: one slice per source core
    assert_eq!(s.start_drain(), base);
    // five 256-key omap batches (~61 KiB each) on the own links since the previous drain
    for _ in 0..5 {
        s.add_link(61 << 10);
    }
    assert_eq!(s.start_drain(), 5 * (61 << 10));
    // the own links' count starts over with every drain
    assert_eq!(s.start_drain(), base);
    // less than a slice on the own links: one slice
    s.add_link(4096);
    assert_eq!(s.start_drain(), base);
    // the link work also teaches the slice its cost per unit
    for _ in 0..100 {
        s.add_link(4096);
        s.learn(40_960);
    }
    assert!((9_000..=11_000).contains(&s.budget()));
}

/// One client writefull of `size` bytes on a pair whose WAL rings have `wal_blocks` blocks per OSD: returns the
/// answer's result and, when it succeeded, whether a read gets the bytes back. The answer must always come (the
/// harness' `settle` waits for the simulated device, whose 1 MiB transfers outlast the quiet window).
fn big_writefull(size: usize, wal_blocks: u64) -> (i32, bool) {
    {
        let mut p = Pair::of(
            Mc::with_wal(0, 2, wal_blocks),
            Mc::with_wal(1, 1, wal_blocks),
        );
        p.up();
        let map = p.a.osds[0].osdmap().unwrap().clone();
        let name = (0..)
            .map(|i| format!("big{i}"))
            .find(|n| {
                let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
                let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
                map.pg_to_up_acting(pg).acting_primary == 0
            })
            .unwrap();
        let cl = p.a.client(0);
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let op = p.a.op(1, &name, vec![OsdOp::writefull(data.clone())]);
        let mut r = p.a.call(0, cl, 1, op);
        p.settle();
        r.extend(p.a.replies(0, cl));
        assert_eq!(r.len(), 1, "no reply for a {size} byte writefull");
        if r[0].1.result != 0 {
            return (r[0].1.result, false);
        }
        let op = p.a.op(1, &name, vec![OsdOp::read(0, size as u64)]);
        let mut r = p.a.call(0, cl, 2, op);
        p.settle();
        r.extend(p.a.replies(0, cl));
        assert_eq!(r.len(), 1, "no read reply for {size} bytes");
        (0, r[0].1.ops[0].outdata == data)
    }
}

/// Realistic object sizes (1 MiB .. 64 MiB) in one writefull are answered and read back intact.
#[test]
fn big_single_writefull_is_answered() {
    for size in [1usize << 20, 4 << 20, 16 << 20, 64 << 20] {
        assert_eq!(big_writefull(size, 65536), (0, true), "{size} bytes");
    }
}

/// On the small default test rings a write the ring cannot hold is still answered (an error), never silence.
#[test]
fn writefull_beyond_the_wal_ring_is_answered_with_an_error() {
    let (res, _) = big_writefull(64 << 20, 2048);
    assert_ne!(res, 0);
}

#[path = "prewrite_tests.rs"]
mod prewrite_tests;

#[path = "dedupmaster_tests.rs"]
mod dedupmaster_tests;
#[path = "dedupsrc_tests.rs"]
mod dedupsrc_tests;
#[path = "dedupwrec_tests.rs"]
mod dedupwrec_tests;
#[path = "ecdedup_tests.rs"]
mod ecdedup_tests;
#[path = "ecnet_tests.rs"]
mod ecnet_tests;
#[path = "mgrc_tests.rs"]
mod mgrc_tests;

/// devicehealth (doc/spec/devicehealth.md): the mgr scrapes with `{"prefix":"smart","format":"json","devid":""}` (all devices) or
/// the device's id as filter. Every form is answered with a JSON object keyed by the classic-form device id (a filter that
/// matches nothing = `{}`, never no reply); boot metadata and `list_devices` name the device like classic.
#[test]
fn devicehealth_mgr_scrape_forms() {
    let mut mn = [b' '; 40];
    mn[..26].copy_from_slice(b"SAMSUNG MZQL27T6HBLA-00A07");
    let mut sn = [b' '; 20];
    sn[..14].copy_from_slice(b"S6CKNS0X903238");
    let id = "SAMSUNG_MZQL27T6HBLA-00A07_______________S6CKNS0X903238______";
    nvme::health::set_device(nvme::health::DevMeta {
        name: "nvme2n1".into(),
        pci: "0000:01:00.0".into(),
        kernel: true,
        ident: nvme::health::Ident::from_raw(&mn, &sn, b"FW"),
        size_bytes: 4096 * 100,
        iu_bytes: 0,
        nows_bytes: 0,
    });
    nvme::health::set_smart_json(r#"{"temperature":{"current":30}}"#.into());
    let mut mc = Mc::new(1);
    mc.up();
    let run = |mc: &mut Mc, cmd: &str| {
        let (r, _, out) = mc.osds[0]
            .run_command(cmd, &crate::tell::ReplyTo::Asok(0))
            .expect("smart is answered at once");
        assert_eq!(r, 0);
        serde_json::from_slice::<serde_json::Value>(&out.into_bytes()).unwrap()
    };
    let all = run(&mut mc, r#"{"prefix":"smart","format":"json","devid":""}"#);
    assert_eq!(all[id]["temperature"]["current"], 30);
    assert_eq!(all.as_object().unwrap().len(), 1);
    let one = run(
        &mut mc,
        &format!(r#"{{"prefix":"smart","format":"json","devid":"{id}"}}"#),
    );
    assert_eq!(one, all);
    // an id of an earlier registration (trimmed form) matches nothing: an empty object, still an answer
    let old = run(
        &mut mc,
        r#"{"prefix":"smart","format":"json","devid":"SAMSUNG_MZQL27T6HBLA-00A07_S6CKNS0X903238"}"#,
    );
    assert_eq!(old, serde_json::json!({}));
    let ld = run(&mut mc, r#"{"prefix":"list_devices"}"#);
    assert_eq!(
        ld,
        serde_json::json!([{"device": "/dev/nvme2n1", "device_id": id}])
    );
    let md = mc.osds[0].boot_metadata();
    assert_eq!(md["devices"], "nvme2n1");
    assert_eq!(md["device_ids"], format!("nvme2n1={id}"));
    assert_eq!(md["device_paths"], "nvme2n1=pci-0000:01:00.0-nvme-1");
    assert_eq!(md["bluestore_bdev_dev_node"], "/dev/nvme2n1");
}

fn listing_throttle_admin(mc: &mut Mc) -> (u64, std::sync::mpsc::Receiver<crate::asok::CmdResult>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let o = &mut mc.osds[0];
    o.cmds.seq += 1;
    let tok = o.cmds.seq;
    o.cmds.pending.insert(tok, tx);
    o.set_now(mc.t);
    o.exec_command(
        &serde_json::json!({"prefix":"bluestore dedup list","pool":1,"max":1000}).to_string(),
        crate::tell::ReplyTo::Asok(tok),
    );
    (tok, rx)
}

fn listing_throttle_wire(mc: &mut Mc, core: usize, link: u64, tid: u64) {
    let req = messages::MOSDDedupList {
        fsid: mc.fsid,
        pool: 1,
        max: 1000,
        ..Default::default()
    };
    mc.osds[core].set_now(mc.t);
    mc.osds[core].on_link_message(link, crate::osd::Purpose::Accepted, tid, req.into());
}

fn listing_throttle_wire_reply(
    mc: &Mc,
    core: usize,
    link: u64,
    tid: u64,
) -> Option<messages::MOSDDedupListReply> {
    use messages::Message;
    mc.osds[core]
        .t
        .out
        .iter()
        .find(|f| f.0 == link && f.1 == tid && f.2.0 == 138)
        .map(|f| messages::MOSDDedupListReply::decode(f.2.1, &f.3.front, &[], &[]).unwrap())
}

/// Advance to recorded eligibility deadlines, independent of real-time work cost.
fn listing_throttle_drain(mc: &mut Mc) {
    for _ in 0..8 {
        mc.settle();
        let status = mc.osds[0].listing.status(mc.t);
        if status["queued"] == 0 && status["active"] == false {
            return;
        }
        let due = mc.osds[0]
            .listing
            .deadline()
            .expect("worker replies must be released before draining listing queue");
        mc.t = mc.t.max(due);
        for o in &mut mc.osds {
            if o.next_timer().is_some_and(|t| t <= mc.t) {
                o.on_timer(mc.t);
            }
        }
    }
    panic!("bounded listing queue did not drain");
}

#[test]
fn listing_throttle_admin_and_worker_wire_share_one_active_request() {
    let mut mc = Mc::new(4);
    mc.up();
    for o in &mut mc.osds {
        o.conf
            .set(
                crate::config::Level::Override,
                "flashstore_dedup_list",
                "true",
            )
            .unwrap();
    }
    let link = mc.client(2);
    mc.delay = Some(|_, m| matches!(m, XMsg::QueryReply { .. }));
    let (_, first) = listing_throttle_admin(&mut mc);
    mc.settle();
    assert!(
        first.try_recv().is_err(),
        "active scatter waits for worker parts"
    );
    listing_throttle_wire(&mut mc, 2, link, 901);
    let (_, last) = listing_throttle_admin(&mut mc);
    mc.settle();
    let status = mc.osds[0].listing.status(mc.t);
    assert_eq!(status["active"], true);
    assert_eq!(
        status["queued"], 2,
        "wire and admin requests share admission"
    );
    assert_eq!(status["completed_total"], 0);
    assert!(last.try_recv().is_err());
    assert!(listing_throttle_wire_reply(&mc, 2, link, 901).is_none());
    assert_eq!(mc.osds[2].listing.status(mc.t)["queued"], 0);
    mc.release_delayed();
    listing_throttle_drain(&mut mc);
    assert_eq!(first.try_recv().unwrap().0, 0);
    assert_eq!(last.try_recv().unwrap().0, 0);
    let reply =
        listing_throttle_wire_reply(&mc, 2, link, 901).expect("reply reaches original worker link");
    assert_eq!((reply.r, reply.result.completed), (0, true));
    assert_eq!(mc.osds[0].listing.status(mc.t)["completed_total"], 3);
}

#[test]
fn listing_throttle_disconnect_discards_only_that_links_queued_requests() {
    let mut mc = Mc::new(4);
    mc.up();
    for o in &mut mc.osds {
        o.conf
            .set(
                crate::config::Level::Override,
                "flashstore_dedup_list",
                "true",
            )
            .unwrap();
    }
    let gone = mc.client(2);
    let kept = mc.client(3);
    mc.delay = Some(|_, m| matches!(m, XMsg::QueryReply { .. }));
    let (_, active) = listing_throttle_admin(&mut mc);
    mc.settle();
    listing_throttle_wire(&mut mc, 2, gone, 911);
    listing_throttle_wire(&mut mc, 2, gone, 912);
    listing_throttle_wire(&mut mc, 3, kept, 913);
    mc.settle();
    assert_eq!(mc.osds[0].listing.status(mc.t)["queued"], 3);
    assert!(mc.osds[0].cl.rlinks.contains_key(&gone));
    mc.osds[2].close_link(gone);
    mc.settle();
    let status = mc.osds[0].listing.status(mc.t);
    assert_eq!(status["queued"], 1);
    assert_eq!(
        status["active"], true,
        "unrelated active scatter stays charged"
    );
    assert!(!mc.osds[0].cl.rlinks.contains_key(&gone));
    assert!(mc.osds[0].cl.rlinks.contains_key(&kept));
    mc.release_delayed();
    listing_throttle_drain(&mut mc);
    assert_eq!(active.try_recv().unwrap().0, 0);
    assert!(listing_throttle_wire_reply(&mc, 2, gone, 911).is_none());
    assert!(listing_throttle_wire_reply(&mc, 2, gone, 912).is_none());
    assert_eq!(listing_throttle_wire_reply(&mc, 3, kept, 913).unwrap().r, 0);
    let status = mc.osds[0].listing.status(mc.t);
    assert_eq!(status["completed_total"], 2);
    assert_eq!(status["queued_bytes"], 0);
}

#[test]
fn listing_throttle_shutdown_rejects_and_clears_queued_asok_requests() {
    for drain in [false, true] {
        let mut mc = Mc::new(2);
        mc.up();
        mc.delay = Some(|_, m| matches!(m, XMsg::QueryReply { .. }));
        let (active_tok, active) = listing_throttle_admin(&mut mc);
        mc.settle();
        let (tok_a, queued_a) = listing_throttle_admin(&mut mc);
        let (tok_b, queued_b) = listing_throttle_admin(&mut mc);
        assert_eq!(mc.osds[0].listing.status(mc.t)["queued"], 2);
        if drain {
            mc.osds[0].drain_begin();
        } else {
            mc.osds[0].finish_shutdown();
        }
        assert_eq!(queued_a.try_recv().unwrap().0, -108);
        assert_eq!(queued_b.try_recv().unwrap().0, -108);
        assert!(!mc.osds[0].cmds.pending.contains_key(&tok_a));
        assert!(!mc.osds[0].cmds.pending.contains_key(&tok_b));
        assert!(mc.osds[0].cmds.pending.contains_key(&active_tok));
        assert!(active.try_recv().is_err());
        let (late_tok, late) = listing_throttle_admin(&mut mc);
        assert_eq!(late.try_recv().unwrap().0, -108);
        assert!(!mc.osds[0].cmds.pending.contains_key(&late_tok));
        let status = mc.osds[0].listing.status(mc.t);
        assert_eq!(status["queued"], 0);
        assert_eq!(status["queued_bytes"], 0);
    }
}

#[test]
fn listing_throttle_scatter_timeout_does_not_charge_worker_wait_or_stale_replies() {
    let mut mc = Mc::new(2);
    mc.up();
    mc.delay = Some(|_, m| matches!(m, XMsg::QueryReply { .. }));
    let (_, first) = listing_throttle_admin(&mut mc);
    mc.settle();
    let (_, second) = listing_throttle_admin(&mut mc);
    assert_eq!(mc.osds[0].listing.status(mc.t)["queued"], 1);
    mc.run_for(Duration::from_secs(6));
    assert_eq!(
        first.try_recv().unwrap().0,
        -110,
        "missing worker parts must not advance a successful listing cursor"
    );
    let status = mc.osds[0].listing.status(mc.t);
    assert_eq!(status["completed_total"], 1);
    assert_eq!(
        status["active"], true,
        "next request starts without a 45-second cooldown"
    );
    assert_eq!(status["queued"], 0);
    assert!(second.try_recv().is_err());
    // The first job's late parts and the current job's parts are delivered together.
    mc.release_delayed();
    listing_throttle_drain(&mut mc);
    assert_eq!(second.try_recv().unwrap().0, 0);
    assert_eq!(mc.osds[0].listing.status(mc.t)["completed_total"], 2);
}

/// MOSDDedupList on a worker link is validated there, scattered on the control core,
/// and answered on the original link; validation errors preserve their ordering.
#[test]
fn dedup_list_request_on_a_worker_link() {
    use messages::{MOSDDedupList, MOSDDedupListReply, Message};
    let mut mc = Mc::new(4);
    mc.up();
    for o in &mut mc.osds {
        o.conf
            .set(
                crate::config::Level::Override,
                "flashstore_dedup_list",
                "true",
            )
            .unwrap();
    }
    let cl = mc.client(2);
    // Prime a deterministic cooldown instead of relying on scheduling delays to
    // expose the receiving helper's obligation to drive listing admission.
    let (_, first) = listing_throttle_admin(&mut mc);
    mc.osds[0].listing_part_work(Duration::from_millis(100).as_nanos() as u64);
    mc.settle();
    assert_eq!(first.try_recv().expect("priming listing answered").0, 0);
    let ask_list = |mc: &mut Mc, m: MOSDDedupList, tid: u64| -> MOSDDedupListReply {
        mc.osds[2].on_link_message(cl, crate::osd::Purpose::Accepted, tid, m.into());
        mc.settle_listing();
        let out = std::mem::take(&mut mc.osds[2].t.out);
        let f = out
            .iter()
            .find(|f| f.0 == cl && f.1 == tid && f.2.0 == 138)
            .unwrap_or_else(|| panic!("no MOSDDedupListReply on the worker link: {out:?}"));
        MOSDDedupListReply::decode(f.2.1, &f.3.front, &[], &[]).unwrap()
    };
    let req = MOSDDedupList {
        fsid: mc.fsid,
        pool: 1,
        shard: 3,
        shard_bits: 4,
        max: 100,
        ..Default::default()
    };
    // no records yet: an empty, complete answer with the OSD's clock
    let r = ask_list(&mut mc, req.clone(), 10);
    assert_eq!(
        (r.r, r.result.completed, r.result.entries.len()),
        (0, true, 0)
    );
    assert!(r.result.now > 1_600_000_000_000_000_000);
    // errors, answered by the receiving core with the default result
    for (tid, m, want) in [
        (
            11,
            MOSDDedupList {
                fsid: Default::default(),
                ..req.clone()
            },
            -22,
        ),
        (
            12,
            MOSDDedupList {
                shard: 16,
                ..req.clone()
            },
            -22,
        ),
        (
            13,
            MOSDDedupList {
                max: 0,
                ..req.clone()
            },
            -22,
        ),
        (
            14,
            MOSDDedupList {
                pool: 99,
                ..req.clone()
            },
            -2,
        ),
    ] {
        let r = ask_list(&mut mc, m, tid);
        assert_eq!(
            (r.r, r.result.clone()),
            (want, Default::default()),
            "tid {tid}"
        );
    }
    // caps: the request covers every namespace and object key of the pool (the records are not namespace filtered);
    // `namespace=""` is the default namespace, not the pool, and pruning needs write on the same scope
    let set_caps = |mc: &mut Mc, c: &str| {
        let caps = Arc::new(Caps::parse(c).unwrap());
        mc.osds[2].links.get_mut(&cl).unwrap().caps = Some(caps);
    };
    set_caps(&mut mc, "allow r pool=other");
    assert_eq!(ask_list(&mut mc, req.clone(), 15).r, -1);
    set_caps(&mut mc, "allow r namespace=ns1");
    assert_eq!(
        ask_list(&mut mc, req.clone(), 16).r,
        -1,
        "a namespace grant is not pool-wide"
    );
    // (the every-namespace glob `namespace=""*` is pool-wide, asserted below)
    set_caps(&mut mc, "allow rw namespace=\"\"");
    assert_eq!(
        ask_list(&mut mc, req.clone(), 116).r,
        -1,
        "an explicit empty namespace selector is not pool-wide"
    );
    set_caps(&mut mc, "allow r");
    assert_eq!(ask_list(&mut mc, req.clone(), 17).r, 0);
    let prune = MOSDDedupList {
        prune_older_than: 3600,
        ..req.clone()
    };
    assert_eq!(ask_list(&mut mc, prune.clone(), 18).r, -1);
    set_caps(&mut mc, "allow rw");
    assert_eq!(ask_list(&mut mc, prune.clone(), 19).r, 0);
    // the default namespace is one namespace, not every one: neither listing nor pruning
    set_caps(&mut mc, "allow r pool=rbd namespace=\"\"");
    assert_eq!(
        ask_list(&mut mc, req.clone(), 21).r,
        -1,
        "the default namespace is not every namespace"
    );
    set_caps(&mut mc, "allow rw pool=rbd namespace=\"\"");
    assert_eq!(
        ask_list(&mut mc, prune.clone(), 22).r,
        -1,
        "nor may a default-namespace grant prune"
    );
    // an object prefix narrows the keys of the pool
    set_caps(&mut mc, "allow rw pool=rbd object_prefix rbd_data.");
    assert_eq!(
        ask_list(&mut mc, req.clone(), 23).r,
        -1,
        "an object prefix is not every key"
    );
    // a pool-wide grant; the pool, application-tag and network selectors stay in force
    set_caps(&mut mc, "allow r pool=rbd");
    assert_eq!(ask_list(&mut mc, req.clone(), 24).r, 0);
    set_caps(&mut mc, "allow rw pool=rbd");
    assert_eq!(
        ask_list(&mut mc, prune.clone(), 25).r,
        0,
        "a pool-wide write grant may prune"
    );
    set_caps(&mut mc, "allow r tag rbd *=*");
    assert_eq!(
        ask_list(&mut mc, req.clone(), 26).r,
        0,
        "the pool's application tag"
    );
    set_caps(&mut mc, "allow r tag cephfs *=*");
    assert_eq!(
        ask_list(&mut mc, req.clone(), 27).r,
        -1,
        "another application tag"
    );
    set_caps(&mut mc, "allow r pool=rbd network 10.9.0.0/24");
    assert_eq!(
        ask_list(&mut mc, req.clone(), 28).r,
        0,
        "the client's network"
    );
    set_caps(&mut mc, "allow r pool=rbd network 192.168.0.0/16");
    assert_eq!(ask_list(&mut mc, req.clone(), 29).r, -1, "another network");
    // the every-namespace glob covers the whole pool
    set_caps(&mut mc, "allow r pool=rbd namespace=\"\"*");
    assert_eq!(ask_list(&mut mc, req.clone(), 30).r, 0);
    // not served without the option
    for o in &mut mc.osds {
        o.conf
            .set(
                crate::config::Level::Override,
                "flashstore_dedup_list",
                "false",
            )
            .unwrap();
    }
    assert_eq!(ask_list(&mut mc, req, 20).r, -95);
}

/// adr 0593-dedup-deep-scrub-reformat (dedup-listing.md 2): feature bit 51 (+57) in MOSDBoot only with `flashstore_dedup_list`.
#[test]
fn boot_advertises_dedup_list_only_when_served() {
    let mut mc = Mc::new(1);
    mc.up();
    for on in [false, true] {
        let o = &mut mc.osds[0];
        o.conf
            .set(
                crate::config::Level::Override,
                "flashstore_dedup_list",
                if on { "true" } else { "false" },
            )
            .unwrap();
        o.t.sent.clear();
        o.send_boot();
        let f =
            o.t.sent
                .iter()
                .find_map(|m| match m {
                    messages::AnyMessage::MOSDBoot(b) => Some(b.osd_features),
                    _ => None,
                })
                .expect("MOSDBoot sent");
        assert_eq!(
            f & messages::FEATUREMASK_OSD_DEDUP_LIST == messages::FEATUREMASK_OSD_DEDUP_LIST,
            on
        );
        assert_eq!(
            f & !messages::FEATUREMASK_OSD_DEDUP_LIST,
            crate::release::CLAIMED_FEATURES & !messages::FEATUREMASK_OSD_DEDUP_LIST
        );
    }
}

/// Cap checks of the op engine, the EC direct read and the dedup list match the pool by its name and application
/// metadata from one helper; an unknown pool or no map has neither (osdcaps.md: `pool=` and `tag` grants miss).
#[test]
fn pool_caps_info_names_the_pool_and_its_apps() {
    let mut m = real_map();
    let (&id, name) = m.pool_name.iter().next().unwrap();
    let name = name.as_bytes().to_vec();
    m.pools
        .get_mut(&id)
        .unwrap()
        .application_metadata
        .insert("rbd".into(), Default::default());
    let (n, apps) = crate::ops::pool_caps_info(Some(&m), id);
    assert_eq!(n, name.as_slice());
    assert!(apps.is_some_and(|a| a.contains_key("rbd")));
    assert_eq!(crate::ops::pool_caps_info(Some(&m), 999), (&b""[..], None));
    assert_eq!(crate::ops::pool_caps_info(None, id), (&b""[..], None));
}

/// Idle unauthenticated links hold only their own banner, charged at accept to their listener's budget: an
/// unauthenticated host that opens thousands of public connections cannot stop the cluster or heartbeat listeners from
/// taking peer connections (classic has no link cap either; `ms_connection_ready_timeout` closes the idle links).
#[test]
fn idle_pre_auth_links_never_block_another_listener() {
    let mut mc = Mc::new(1);
    mc.up();
    let t = mc.t;
    let o = &mut mc.osds[0];
    for port in 0..2000u16 {
        let id = o.on_accept(
            Listener::Public,
            crate::osd::sock4([10, 9, 0, 1], 20_000 + port),
            t,
        );
        assert!(o.links.contains_key(&id), "public accept {port}");
    }
    for (listener, port) in [
        (Listener::Cluster, 7000),
        (Listener::HbFront, 7001),
        (Listener::HbBack, 7002),
    ] {
        let id = o.on_accept(listener, crate::osd::sock4([10, 1, 0, 1], port), t);
        assert!(
            o.links.contains_key(&id),
            "{listener:?} accept blocked by idle public links"
        );
    }
    // every buffered byte is charged, to its own messenger, from the accept on
    let mut held = [0u64; crate::osd::MsgrId::COUNT];
    for l in o.links.values() {
        held[l.msgr as usize] += l.conn.preauth_bytes() as u64;
    }
    assert!(held[crate::osd::MsgrId::Public as usize] > 0, "the banners");
    assert_eq!(o.cl.preauth_used, held);
}

/// The bytes a public client sends first: its banner, the pre-auth transcript's first bytes on the wire.
fn client_banner(target: EntityAddrVec, port: u16, global_id: i64, now: Duration) -> Vec<u8> {
    use msgr2::auth::AuthNoneClient;
    use msgr2::{Connection, PolicyTable, SessionTable};
    let name = EntityName::client(global_id);
    let mut c = Connection::client(
        1,
        msgr2::Config::new(
            name,
            addr([10, 9, 0, 1], port, 1),
            PolicyTable::uniform(msgr2::Policy::lossy_client(0)),
        ),
        SessionTable::new(7),
        Box::new(AuthNoneClient { name, global_id: 0 }),
        EntityName::OSD,
        target.clone(),
        target.0[0],
    );
    while let Some(e) = c.poll_event() {
        assert!(matches!(e, msgr2::Event::Dial { .. }), "{e:?}");
    }
    c.on_connected(now);
    let b = c.poll_output();
    assert!(!b.is_empty(), "the client sends its banner");
    b
}

/// Pre-auth memory is bounded by the bytes actually buffered, per messenger: handshake bytes are charged to the
/// listener's budget and, over it, that messenger's largest holder closes (ties: the oldest link, so a newcomer never
/// displaces an equally large one; the peer retries). A public charge is not visible to the cluster listener's budget,
/// so client handshakes never starve peer accepts.
#[test]
fn pre_auth_transcript_bytes_are_bounded_per_messenger() {
    use crate::osd::MsgrId;
    let mut mc = Mc::new(1);
    mc.up();
    let t = mc.t;
    let banner = client_banner(mc.osds[0].public_addrs.clone(), 4301, 4300, t);
    let o = &mut mc.osds[0];
    let first = o.on_accept(Listener::Public, crate::osd::sock4([10, 9, 0, 1], 7001), t);
    o.on_bytes(first, &banner, t);
    let held = o.links[&first].conn.preauth_bytes() as u64;
    assert!(held > 0, "the handshake bytes are buffered");
    assert_eq!(
        o.cl.preauth_used[MsgrId::Public as usize],
        held,
        "the buffered transcript is charged"
    );
    // room for exactly one transcript: the next public handshake takes the budget over. Both hold equally much, so the
    // oldest link is the largest holder and closes; the new link keeps its share.
    o.cl.preauth_limit = held;
    let second = o.on_accept(Listener::Public, crate::osd::sock4([10, 9, 0, 1], 7002), t);
    o.on_bytes(second, &banner, t);
    assert!(
        !o.links.contains_key(&first),
        "the oldest of the equally large holders closes over the budget"
    );
    assert_eq!(
        o.cl.preauth_used[MsgrId::Public as usize],
        held,
        "the closed link's share is released"
    );
    assert!(
        o.links.contains_key(&second),
        "the newcomer stays inside the budget once the holder freed its room"
    );
    // the cluster listener has its own budget: the same bytes are charged there and never refused by the public use
    let cluster = o.on_accept(Listener::Cluster, crate::osd::sock4([10, 1, 0, 1], 7003), t);
    o.on_bytes(cluster, &banner, t);
    assert!(o.links.contains_key(&cluster));
    assert!(o.cl.preauth_used[MsgrId::Cluster as usize] > 0);
    assert_eq!(o.cl.preauth_used[MsgrId::Public as usize], held);
    // authentication frees the public share
    let name = EntityName::client(4301);
    o.links.get_mut(&second).unwrap().auth.borrow_mut().caps = Some("allow *".into());
    o.on_link_event(
        second,
        msgr2::Event::Connected(msgr2::PeerInfo {
            name,
            addrs: addr([10, 9, 0, 1], 7002, 1),
            features: u64::MAX,
            lossy: true,
            resumed: false,
            global_id: 1,
            auth_name: None,
        }),
    );
    assert_eq!(
        o.cl.preauth_used[MsgrId::Public as usize],
        0,
        "authentication releases the charge"
    );
}

/// A full pre-auth budget closes the largest holder of that messenger, not the link that tips the total: an
/// unauthenticated peer that parks many transcripts just under the cap would otherwise make every new, legitimate
/// handshake pay for the room it holds. Ties close the oldest link (ids are allocated monotonically, `alloc_link_id`).
#[test]
fn pre_auth_budget_closes_the_largest_holder_not_the_new_handshake() {
    use crate::osd::MsgrId;
    let mut mc = Mc::new(1);
    mc.up();
    let t = mc.t;
    let banner = client_banner(mc.osds[0].public_addrs.clone(), 4301, 4300, t);
    assert!(banner.len() > 16, "a transcript is bigger than a few bytes");
    let o = &mut mc.osds[0];
    // four unauthenticated public links, each holding a full handshake transcript
    let mut holders = Vec::new();
    for port in 0..4u16 {
        let id = o.on_accept(
            Listener::Public,
            crate::osd::sock4([10, 9, 0, 1], 7100 + port),
            t,
        );
        o.on_bytes(id, &banner, t);
        assert!(
            o.links.contains_key(&id),
            "holder {port} stays inside the default budget"
        );
        holders.push(id);
    }
    assert!(
        holders.windows(2).all(|w| w[0] < w[1]),
        "link ids are allocated monotonically: the smallest id is the oldest link"
    );
    let held = o.links[&holders[0]].preauth_charged;
    assert!(held > 0, "the transcripts are charged");
    assert_eq!(
        holders
            .iter()
            .map(|id| o.links[id].preauth_charged)
            .collect::<Vec<_>>(),
        vec![held; 4],
        "the holders are equally large"
    );
    // one more public link with a small transcript; the budget then covers exactly the current state
    let newcomer = o.on_accept(Listener::Public, crate::osd::sock4([10, 9, 0, 1], 7104), t);
    let small = o.links[&newcomer].preauth_charged;
    assert!(small < held, "the newcomer starts below the holders");
    o.cl.preauth_limit = o.cl.preauth_used[MsgrId::Public as usize];
    assert_eq!(o.cl.preauth_used[MsgrId::Public as usize], 4 * held + small);
    // its first bytes tip the total: the largest holder pays for the room, not the new handshake
    o.on_bytes(newcomer, &banner[..8], t);
    assert!(
        o.links.contains_key(&newcomer),
        "the new handshake is not the one that pays"
    );
    assert_eq!(
        o.links[&newcomer].preauth_charged,
        small + 8,
        "its transcript stays charged"
    );
    assert!(
        !o.links.contains_key(&holders[0]),
        "the oldest of the largest holders is closed"
    );
    for id in &holders[1..] {
        assert!(o.links.contains_key(id), "the other holders stay");
    }
    let now_held: u64 = o
        .links
        .values()
        .filter(|l| l.msgr == MsgrId::Public)
        .map(|l| l.preauth_charged)
        .sum();
    assert_eq!(
        o.cl.preauth_used[MsgrId::Public as usize],
        now_held,
        "the charge is exactly the sum of the remaining transcripts"
    );
    assert_eq!(now_held, 3 * held + small + 8);
}

/// Dial-failure warnings are per peer and family (the old key held only the purpose: after the first failed dial every
/// other peer of that purpose stayed silent), and a peer that answers re-arms its warnings.
#[test]
fn dial_warnings_dedupe_per_peer_and_rearm() {
    use crate::osd::{MsgrId, Purpose};
    let mut mc = Mc::new(1);
    mc.up();
    let t = mc.t;
    let o = &mut mc.osds[0];
    let dial = |o: &mut Osd<B>, peer: i32, port: u16| {
        o.dial(
            MsgrId::Cluster,
            Purpose::Peer(peer),
            EntityName::OSD,
            &addr([10, 2, 0, 1], port, peer as u32),
        )
        .expect("a target of our family")
    };
    let failed = |o: &Osd<B>| {
        o.logs
            .iter()
            .filter(|l| l.contains("dial ") && l.contains("failed"))
            .count()
    };
    let a = dial(o, 1, 6801);
    let b = dial(o, 2, 6802);
    o.on_dial_failed(a, true, t);
    o.on_dial_failed(b, true, t);
    assert_eq!(failed(o), 2, "{:?}", o.logs);
    // once per peer: a repeated failure is silent, the second peer was never hidden behind the first
    let again = dial(o, 1, 6801);
    o.on_dial_failed(again, true, t);
    assert_eq!(failed(o), 2, "{:?}", o.logs);
    // the peer answers: its entry leaves, the other peer keeps its warning
    let ok = dial(o, 1, 6801);
    o.on_link_event(
        ok,
        msgr2::Event::Connected(msgr2::PeerInfo {
            name: EntityName::osd(1),
            addrs: addr([10, 2, 0, 1], 6801, 1),
            features: u64::MAX,
            lossy: false,
            resumed: false,
            global_id: 1,
            auth_name: None,
        }),
    );
    assert!(
        !o.dial_warned
            .iter()
            .any(|w| matches!(w, crate::osd::DialWarn::Failed(Purpose::Peer(1), _, _))),
        "{:?}",
        o.dial_warned
    );
    let later = dial(o, 1, 6801);
    o.on_dial_failed(later, true, t);
    assert_eq!(failed(o), 3, "the re-armed peer logs again: {:?}", o.logs);
}

/// `osd_client_message_size_cap` is enforced (spec msgr2.md 8.2): a `config set` reaches the public links at once and
/// the public messenger for new links; the cluster/heartbeat messengers keep their own bound.
#[test]
fn client_message_size_cap_reaches_public_links_and_new_connections() {
    let mut mc = Mc::new(1);
    mc.up();
    let cl = mc.osds[0].on_accept(
        Listener::Public,
        crate::osd::sock4([10, 9, 0, 1], 49000),
        mc.t,
    );
    let o = &mut mc.osds[0];
    assert_eq!(
        o.links.get(&cl).unwrap().conn.frame_cap(),
        524_288_000,
        "the classic default (500 MiB) is applied at start"
    );
    o.conf
        .set(
            crate::config::Level::Override,
            "osd_client_message_size_cap",
            "1048576",
        )
        .unwrap();
    o.refresh_obs_conf();
    assert_eq!(o.links.get(&cl).unwrap().conn.frame_cap(), 1 << 20);
    assert_eq!(
        o.msgr[crate::osd::MsgrId::Public as usize].cfg.max_message,
        1 << 20,
        "new public connections follow"
    );
    assert_eq!(
        o.msgr[crate::osd::MsgrId::Cluster as usize].cfg.max_message,
        u64::MAX,
        "the peer messenger is not a client"
    );
}

/// `config_bl` of MMgrReport (spec ops-observability 6.3): the full non-default snapshot travels once after a config
/// change (and in MMgrOpen), an unchanged config sends the empty blob, and ignored mon values go with it.
#[test]
fn mgr_report_carries_config_bl_only_after_a_change() {
    use crate::config::Level;
    use messages::{ConfigBl, MMgrOpen, MMgrReport, Message};

    let mut mc = Mc::new(1);
    mc.up();
    let mgr = mc.client(0);
    mc.osds[0]
        .conf
        .set(Level::Override, "osd_max_backfills", "2")
        .unwrap();
    mc.osds[0].mgr.link = Some(mgr);
    mc.osds[0].t.out.clear();
    mc.osds[0].mgr_ready(mgr);
    let frame = mc.osds[0]
        .t
        .out
        .iter()
        .find(|f| f.0 == mgr && f.2.0 == 0x700)
        .expect("MMgrOpen");
    let segs = &frame.3;
    let open = MMgrOpen::decode(frame.2.1, &segs.front, &segs.middle, &segs.data).unwrap();
    let bl = ConfigBl::decode(&open.config_bl).unwrap();
    assert!(bl.options.iter().any(|(k, _)| k == "osd_max_backfills"));
    assert!(bl.options.iter().all(|(k, _)| k != "fsid" && k != "host"));

    let report = |mc: &mut Mc| -> Vec<u8> {
        mc.osds[0].t.out.clear();
        mc.osds[0].send_mgr_report(mgr);
        let frame = mc.osds[0]
            .t
            .out
            .iter()
            .find(|f| f.0 == mgr && f.2.0 == 0x702)
            .expect("MMgrReport");
        let segs = &frame.3;
        MMgrReport::decode(frame.2.1, &segs.front, &segs.middle, &segs.data)
            .unwrap()
            .config_bl
    };
    assert!(report(&mut mc).is_empty(), "open sent the snapshot");
    mc.osds[0]
        .conf
        .set(Level::Override, "osd_max_backfills", "4")
        .unwrap();
    let bl = ConfigBl::decode(&report(&mut mc)).expect("snapshot after the change");
    let (_, levels) = bl
        .options
        .iter()
        .find(|(k, _)| k == "osd_max_backfills")
        .expect("changed option");
    assert_eq!(levels.last().unwrap(), &(5, "4".to_owned()));
    assert!(
        report(&mut mc).is_empty(),
        "unchanged config sends the empty blob"
    );
    // a mon value a local source overrides is reported as ignored
    let mut mon = std::collections::BTreeMap::new();
    mon.insert("osd_max_backfills".to_owned(), "9".to_owned());
    mc.osds[0].conf.apply_mon(&mon);
    let bl = ConfigBl::decode(&report(&mut mc)).unwrap();
    assert_eq!(
        bl.ignored_mon_values.get("osd_max_backfills"),
        Some(&"9".to_owned())
    );
    assert_eq!(
        bl.options
            .iter()
            .find(|(k, _)| k == "osd_max_backfills")
            .unwrap()
            .1
            .last()
            .unwrap()
            .1,
        "4"
    );
}

/// Heartbeat RTT statistics (spec ops-observability 6.4/6.5): completed rounds fill `osd_stat.hb_pingtime` per peer
/// and direction (osd_mon_heartbeat_stat_stale prunes), and `dump_osd_network` filters by its threshold, sorts by
/// pingtime desc (ties: higher peer id first, back before front) and prints the classic µs/1000 numbers.
#[test]
fn heartbeat_rtt_feeds_osd_stat_and_dump_osd_network() {
    use crate::hb::{HbPeer, PingStats};

    let mut mc = Mc::new(1);
    mc.up();
    let t0 = mc.osds[0].wall();
    let mut st = PingStats::default();
    // first closed window at t0-70: mean 200 us (100..300)
    st.add(Time::new(t0.sec - 130, 0), 100, 60);
    st.add(Time::new(t0.sec - 120, 0), 200, 60);
    st.add(Time::new(t0.sec - 70, 0), 300, 60);
    // second closed window at t0-10: mean 300 us (300, 400), then an open window with 800
    st.add(Time::new(t0.sec - 10, 0), 400, 60);
    st.add(t0, 800, 60);
    let peer = HbPeer {
        front: Some(1),
        rtt: [st.clone(), st],
        ..Default::default()
    };
    mc.osds[0].hb.peers.insert(7, peer);

    let stat = mc.osds[0].osd_stat();
    assert_eq!(stat.hb_pingtime.len(), 1);
    let e = &stat.hb_pingtime[0];
    assert_eq!(e.osd, 7);
    assert_eq!(e.last_update, t0.to_wire().sec - 10);
    assert_eq!(e.back_pingtime, [300, 180, 160]);
    assert_eq!(e.back_min, [300, 100, 100]);
    assert_eq!(e.back_max, [300, 300, 300]);
    assert_eq!(e.back_last, 800);
    assert_eq!(e.front_pingtime, e.back_pingtime);
    assert_eq!(e.front_last, 800);
    // the stat entry is dropped past osd_mon_heartbeat_stat_stale
    assert!(
        mc.osds[0]
            .hb_pingtime(Time::new(t0.sec + 200, 0), 100)
            .is_empty()
    );

    // run a JSON command on core 0 like an admin socket request (obs module helper)
    fn ask(mc: &mut Mc, cmd: &str) -> (i32, serde_json::Value) {
        let (tx, rx) = std::sync::mpsc::channel();
        mc.osds[0].cmds.seq += 1;
        let tok = mc.osds[0].cmds.seq;
        mc.osds[0].cmds.pending.insert(tok, tx);
        let t = mc.t;
        mc.osds[0].set_now(t);
        mc.osds[0].exec_command(cmd, crate::tell::ReplyTo::Asok(tok));
        mc.settle();
        let (r, rs, out) = rx.try_recv().expect("command answered");
        (
            r,
            serde_json::from_slice(&out.into_bytes()).unwrap_or(serde_json::Value::String(rs)),
        )
    }
    let dump = |mc: &mut Mc, cmd: serde_json::Value| {
        let (r, d) = ask(mc, &cmd.to_string());
        assert_eq!(r, 0, "{d}");
        d
    };
    let d = dump(
        &mut mc,
        serde_json::json!({"prefix": "dump_osd_network", "value": 0}),
    );
    assert_eq!(d["threshold"], 0);
    let es = d["entries"].as_array().unwrap();
    assert_eq!(es.len(), 2, "{d}");
    assert_eq!(es[0]["interface"], "back", "back before front: {d}");
    assert_eq!(es[1]["interface"], "front");
    assert_eq!(es[0]["to osd"], 7);
    assert_eq!(es[0]["from osd"], 0);
    assert_eq!(
        es[0]["average"],
        serde_json::json!({"1min": 0.3, "5min": 0.18, "15min": 0.16})
    );
    assert_eq!(es[0]["min"]["1min"], 0.3);
    assert_eq!(es[0]["max"]["1min"], 0.3);
    assert_eq!(es[0]["last"], 0.8);
    assert_eq!(es[0]["stale"], false);
    // 0.1 ms threshold still lists the peer (0.3 ms >= it); 1 ms filters it out
    let d = dump(
        &mut mc,
        serde_json::json!({"prefix": "dump_osd_network", "value": 1}),
    );
    assert_eq!(d["threshold"], 1, "threshold prints us/1000");
    assert_eq!(d["entries"].as_array().unwrap().len(), 0, "{d}");
    // no value: osd_heartbeat_grace (20 s) x mon_warn_on_slow_ping_ratio (0.05) = 1 s
    let d = dump(&mut mc, serde_json::json!({"prefix": "dump_osd_network"}));
    assert_eq!(d["threshold"], 1000);
    assert_eq!(d["entries"].as_array().unwrap().len(), 0, "{d}");
}

/// `dump_peer_links`: per peer OSD the output still queued on the cluster links to it, the replica repops sent and not
/// answered, and the age of the oldest of them. The parts of the cores are summed (bytes and credits) and the oldest
/// age wins, so a link held on one core and the credits charged on another still make one row; a drained link and an
/// answered repop read 0.
#[test]
fn dump_peer_links_reports_unsent_bytes_repop_inflight_and_oldest_age() {
    /// Run `cmd` on the control core like an admin socket request, answering it from every core's part.
    fn ask(mc: &mut Mc, cmd: &str) -> Vec<u8> {
        let (tx, rx) = std::sync::mpsc::channel();
        mc.osds[0].cmds.seq += 1;
        let tok = mc.osds[0].cmds.seq;
        mc.osds[0].cmds.pending.insert(tok, tx);
        let t = mc.t;
        for o in &mut mc.osds {
            o.set_now(t);
        }
        mc.osds[0].exec_command(cmd, crate::tell::ReplyTo::Asok(tok));
        mc.settle();
        let (r, rs, out) = rx.try_recv().expect("command answered");
        assert_eq!(r, 0, "{rs}");
        out.into_bytes()
    }
    fn dump(mc: &mut Mc, cmd: &str) -> serde_json::Value {
        let b = ask(mc, cmd);
        match serde_json::from_slice(&b) {
            Ok(v) => v,
            Err(e) => panic!("{e}: {}", String::from_utf8_lossy(&b)),
        }
    }
    /// The hand-moved wire wrote nothing: every queued frame of this OSD counts as delivered.
    fn drain(mc: &mut Mc) {
        for o in &mut mc.osds {
            for l in o.links.values_mut() {
                l.conn.harness_delivered_all();
            }
        }
    }
    fn row(d: &serde_json::Value, peer: i64) -> Option<&serde_json::Value> {
        d["peers"]
            .as_array()?
            .iter()
            .find(|r| r["peer"].as_i64() == Some(peer))
    }

    // three cores on osd.0: the link to osd.1 lives on core 1, the PG and its repop credit on its own core
    let mut p = Pair::new(3, 1);
    p.up();
    p.flashstore();
    drain(&mut p.a);
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let name = (0..)
        .map(|i| format!("pl{i}"))
        .find(|n| {
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            map.pg_to_up_acting(PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32)))
                .acting_primary
                == 0
        })
        .unwrap();
    let cl = p.a.client(0);
    let op = p.a.op(1, &name, vec![OsdOp::writefull(vec![6u8; 4096])]);
    // the repop is charged and its frame waits on the cluster link to osd.1: nothing crossed the wire yet
    assert!(p.a.call(0, cl, 1, op).is_empty(), "not answered");
    // time passes without the replica answering: the oldest credit ages
    p.a.t += Duration::from_millis(300);
    let d = dump(&mut p.a, r#"{"prefix":"dump_peer_links"}"#);
    let r = row(&d, 1).unwrap_or_else(|| panic!("osd.1 in {d}"));
    assert!(r["unsent_bytes"].as_u64().unwrap() > 0, "{d}");
    assert_eq!(r["repop_inflight"], 1, "{d}");
    assert!(r["repop_oldest_ms"].as_u64().unwrap() >= 300, "{d}");
    assert_eq!(d["cores"], 3, "{d}");
    // plain is one line per peer with the three numbers
    let b = ask(&mut p.a, r#"{"prefix":"dump_peer_links","format":"plain"}"#);
    let plain = String::from_utf8(b).unwrap();
    let head = "peer unsent_bytes repop_inflight repop_oldest_ms\n";
    assert!(plain.starts_with(head), "{plain}");
    assert!(
        plain
            .lines()
            .any(|l| l.starts_with("1 ") && l.split(' ').count() == 4),
        "{plain}"
    );
    // the replica answers and the link's queue drains: both numbers return to 0
    p.settle();
    drain(&mut p.a);
    let d = dump(&mut p.a, r#"{"prefix":"dump_peer_links"}"#);
    let r = row(&d, 1).unwrap_or_else(|| panic!("osd.1 in {d}"));
    assert_eq!(r["unsent_bytes"], 0, "{d}");
    assert_eq!(r["repop_inflight"], 0, "{d}");
    assert_eq!(r["repop_oldest_ms"], 0, "{d}");
}

/// Scattered commands answer complete or not at all (spec ops-observability 6.7): while a missing core is alive the
/// reply waits (no deadline answer, loud TIMEOUT line only), and a core that stops making progress past
/// osd_op_thread_timeout turns the answer into an error instead of a well-formed subset.
#[test]
fn scattered_commands_wait_for_every_core_and_error_when_one_is_gone() {
    use crate::liveness::Liveness;
    use crate::tell::ReplyTo;

    let mut mc = Mc::new(2);
    mc.up();
    let start = |mc: &mut Mc, cmd: &str| {
        let (tx, rx) = std::sync::mpsc::channel();
        mc.osds[0].cmds.seq += 1;
        let tok = mc.osds[0].cmds.seq;
        mc.osds[0].cmds.pending.insert(tok, tx);
        let t = mc.t;
        mc.osds[0].set_now(t);
        mc.osds[0].exec_command(cmd, ReplyTo::Asok(tok));
        rx
    };
    let xfer = |mc: &mut Mc| loop {
        let mut moved = false;
        for i in 0..mc.n {
            while let Some((dst, m)) = mc.osds[i].poll_xmsg() {
                moved = true;
                let t = mc.t;
                mc.osds[dst].on_xmsg(i, m, t);
            }
        }
        if !moved {
            return;
        }
    };
    let tick = |mc: &mut Mc| {
        mc.t += Duration::from_secs(1);
        let t = mc.t;
        mc.osds[0].set_now(t);
        mc.osds[0].scatter_expire();
    };
    // an unsupervised core is waited for: no answer, no partial document
    let rx = start(&mut mc, r#"{"prefix":"dump_ops_in_flight"}"#);
    assert_eq!(mc.osds[0].cmds.scatter.len(), 1, "core 1 was asked");
    for _ in 0..60 {
        tick(&mut mc);
    }
    assert!(
        rx.try_recv().is_err(),
        "no partial answer while the core is alive"
    );
    xfer(&mut mc); // core 1 answers: the merged, complete document arrives
    let (r, _rs, out) = rx.try_recv().expect("complete answer");
    assert_eq!(r, 0);
    assert!(out.into_bytes().starts_with(b"{"));
    // supervised: core 1 stops beating -> the answer becomes an error after osd_op_thread_timeout
    let live: &'static Liveness = Box::leak(Box::new(Liveness::new()));
    for o in &mut mc.osds {
        o.set_liveness(live);
    }
    let rx = start(&mut mc, r#"{"prefix":"dump_ops_in_flight"}"#);
    for _ in 0..20 {
        tick(&mut mc);
    }
    let (r, rs, _) = rx.try_recv().expect("error answer");
    assert_eq!(r, -110, "{rs}");
    assert!(rs.contains("did not answer"), "{rs}");
    assert!(mc.osds[0].cmds.scatter.is_empty());
}

/// Boot metadata carries the device and NUMA identity keys (spec osd-lifecycle.md 3.3.1, J-12): the facts this daemon
/// owns are present, and keys whose fact does not exist (BlueFS/BlueStore internals, kernel device geometry) stay absent.
#[test]
fn boot_metadata_carries_device_and_numa_identity() {
    let mut mc = Mc::new(1);
    mc.up();
    mc.osds[0].cfg.sys_metadata.insert(
        "flashstore_placement".into(),
        "cpus=[0, 1] l3 placement".into(),
    );
    mc.osds[0]
        .cfg
        .sys_metadata
        .insert("front_iface".into(), "croit-flashstore-test0".into());
    mc.osds[0]
        .cfg
        .sys_metadata
        .insert("back_iface".into(), "croit-flashstore-test0".into());
    let m = mc.osds[0].boot_metadata();
    assert!(
        !m.contains_key("bluefs"),
        "croit-flashstore-osd has no BlueFS"
    );
    assert!(!m.contains_key("bluestore_allocator"));
    assert!(!m.contains_key("bluestore_min_alloc_size"));
    // an interface without NUMA info is named, the unknown keys stay absent (not invented)
    assert_eq!(m["network_numa_unknown_ifaces"], "{back_iface,front_iface}");
    assert!(!m.contains_key("network_numa_nodes"));
    // numa_node is the host's node of the pinned CPUs 0 and 1 (absent without NUMA sysfs, e.g. macOS)
    if let Some(n) = m.get("numa_node") {
        assert!(n.parse::<i32>().is_ok_and(|n| n >= 0), "{n}");
        assert!(m.contains_key("numa_node_cpus"));
    }
    assert!(
        !m.contains_key("bluestore_bdev_dev"),
        "no kernel device here"
    );
}

/// `pg_run` runs on every client op of a PG: with its engine present it must not copy the OSD's class lists
/// (`osd_class_load_list` / `osd_class_default_list`, ~40 strings each) nor allocate anything else on that path.
#[test]
fn pg_run_with_a_live_engine_does_not_allocate() {
    let mut mc = Mc::new(1);
    mc.up();
    let spg = mc.osds[0]
        .pg
        .set
        .pgs()
        .map(|(s, _)| *s)
        .next()
        .expect("a PG on core 0");
    // the first call builds the engine (that one copies the class lists)
    mc.osds[0].pg_run(spg, |_, _| {});
    assert!(mc.osds[0].pg.eng.contains_key(&spg), "engine built");
    let _ = wprof::take();
    {
        let _s = wprof::span(wprof::S::Gate);
        mc.osds[0].pg_run(spg, |_, _| {});
    }
    let allocs: u64 = wprof::take().iter().map(|s| s.2).sum();
    assert_eq!(allocs, 0, "pg_run allocated with the engine already there");
}

/// OSD-3: the EC direct-read gate runs per client op. It reads the cached switch (refreshed on config changes, like the
/// repop-credit switch) and a config lookup of an option without a dash or space allocates nothing (norm borrows the
/// key, the mclock switch is computed once per config version).
#[test]
fn direct_read_gate_and_config_lookup_do_not_allocate() {
    let mut mc = Mc::new(1);
    mc.ec4 = true;
    mc.up();
    let cl = mc.client(0);
    mc.osds[0]
        .conf
        .set(
            crate::config::Level::Override,
            "ec_optimized_direct",
            "true",
        )
        .unwrap();
    mc.osds[0].conf_changed();
    assert!(mc.osds[0].pg.ec_direct, "cached on the config change");
    // a stale direct read of our own EC shard is dropped without a reply: nothing else on the measured path allocates
    let mut op = mc.op(4, "direct", vec![OsdOp::read(0, 4096)]);
    op.pgid = pool4_instance(&mc, op.pgid.pgid.seed).1;
    op.osdmap_epoch = 1;
    for tid in 1..=6 {
        mc.osds[0].pg_direct_read(cl, tid, op.clone());
    }
    let last = op.clone();
    let _ = wprof::take();
    {
        let _s = wprof::span(wprof::S::Gate);
        mc.osds[0].pg_direct_read(cl, 7, last);
    }
    let allocs: u64 = wprof::take().iter().map(|s| s.2).sum();
    assert_eq!(allocs, 0, "pg_direct_read allocated");
    assert_eq!(mc.osds[0].pg.c.dropped_ops.get("stale epoch"), Some(&7));
    // the same drops in the OSD perf counter (`client_ops_dropped_noreply_stale_epoch`), one per dropped op
    assert_eq!(
        mc.osds[0].perf.op.dropped_noreply[opexec::DropReason::StaleEpoch.index()],
        7
    );
    let _ = wprof::take();
    {
        let _s = wprof::span(wprof::S::Gate);
        assert!(mc.osds[0].conf.bool("ec_optimized_direct", false));
    }
    let allocs: u64 = wprof::take().iter().map(|s| s.2).sum();
    assert_eq!(allocs, 0, "config lookup allocated");
}

/// Tracker 74943 alert: the text the operator reads (local log, cluster log, `tell status`) is single-spaced.
#[test]
fn isa_decode_cache_alert_text_has_no_runs_of_spaces() {
    let mut mc = Mc::new(1);
    mc.up();
    let mut m = mc.map(11, 10);
    // two ISA pools of different (k, m): the gate of the tracker 74943 check
    let ec = |m: &mut OsdMap, id: i64, prof: &str, k: u32, mm: u32| {
        let p = m.pools.get_mut(&id).unwrap();
        p.ptype = osdmap::pool::TYPE_ERASURE;
        p.size = (k + mm) as u8;
        p.min_size = (k + 1) as u8;
        p.stripe_width = k * 4096;
        p.erasure_code_profile = prof.into();
        p.flags &= !osdmap::pool::flags::OMAP;
        p.flags |= osdmap::pool::flags::EC_OVERWRITES;
        m.erasure_code_profiles.insert(
            prof.into(),
            [
                ("plugin", "isa".to_string()),
                ("technique", "reed_sol_van".into()),
                ("k", k.to_string()),
                ("m", mm.to_string()),
            ]
            .into_iter()
            .map(|(a, b)| (a.to_string(), b))
            .collect(),
        );
    };
    ec(&mut m, 1, "p32", 3, 2);
    ec(&mut m, 4, "p21", 2, 1);
    // osd.1 shares the acting sets and runs a classic release before the tracker 74943 fix
    m.osd_state[1] = osd_state::EXISTS | osd_state::UP;
    m.osd_weight[1] = 0x10000;
    mc.osds[0].pg.peer_ceph_ver.insert(1, "20.2.4".into());
    mc.osds[0].logs.clear();
    mc.deliver(m);
    let line = mc.osds[0]
        .logs
        .iter()
        .find(|l| l.contains("Ceph tracker 74943"))
        .unwrap_or_else(|| panic!("no alert in {:?}", mc.osds[0].logs));
    assert!(!line.contains("  "), "double spaces in the alert: {line:?}");
    assert!(line.contains("older than ceph 21.1.2"), "{line}");
}

/// The dedup settings are store-wide (`flashstore_dedup_zero_objects` / `flashstore_dedup_min_object_size`), not pool
/// options: every map applies them once, a map without any pool too.
#[test]
fn dedup_settings_are_applied_by_a_map_without_pools() {
    use peering::store::PgStoreOps as _;
    let mut mc = Mc::new(1);
    mc.up();
    assert!(mc.osds[0].pg.store.dedup_ec_eligible(8192, false));
    mc.osds[0]
        .conf
        .set(
            crate::config::Level::Override,
            "flashstore_dedup_min_object_size",
            "65536",
        )
        .unwrap();
    let mut m = mc.map(11, 10);
    m.pools.clear();
    m.pool_name.clear();
    mc.deliver(m);
    assert!(!mc.osds[0].pg.store.dedup_ec_eligible(8192, false));
    assert!(mc.osds[0].pg.store.dedup_ec_eligible(65536, false));
}

/// A client write to a data-rewriting EC pool is dropped before the acting primary can create or store a PG.
#[test]
fn data_rewriting_pool_never_stores_or_acks_client_writes() {
    use peering::PgStoreOps;
    let mut mc = Mc::new(1);
    mc.ec4 = true;
    let mut map = mc.map(10, 10);
    map.erasure_code_profiles
        .get_mut("mig")
        .unwrap()
        .insert("mapping".into(), "_DD".into());
    for seed in 0..map.pools[&4].pg_num {
        let pgid = PgT::new(4, seed);
        map.pg_temp.insert(pgid, vec![0, 1, 2]);
        map.primary_temp.remove(&pgid);
    }
    mc.deliver(map);
    mc.osds[0].pg_apply_ec_cfg();
    let client = mc.client(0);
    let data = [vec![7; 4096], vec![9; 4096]].concat();
    let op = mc.op(4, "distinct-chunks", vec![OsdOp::writefull(data)]);
    let pgid = op.pgid.pgid;
    assert_eq!(
        mc.osds[0]
            .osdmap()
            .unwrap()
            .pg_to_up_acting(pgid)
            .acting_primary,
        0
    );
    mc.create_pgs(4, [pgid.seed]);
    assert!(mc.osds[0].pg.set.is_passive(4));
    assert!(mc.call(0, client, 1, op).is_empty());
    let o = &mc.osds[0];
    assert_eq!(
        o.pg.c.dropped_ops.get(opexec::DropReason::PassivePg.text()),
        Some(&1)
    );
    assert!(o.pg.set.pgs().all(|(spg, _)| spg.pgid != pgid));
    assert!(o.pg.store.list_pgs().iter().all(|spg| spg.pgid != pgid));
}

/// Excluding an unserved EC pool from this OSD clears its alert immediately, even inside the log suppression window.
#[test]
fn nt_health_unmapped_ec_pool_clears_not_served_alert() {
    let mut mc = Mc::new(1);
    mc.ec4 = true;
    mc.osds[0]
        .conf
        .set(crate::config::Level::Override, "ec_enable_pools", "off")
        .unwrap();
    mc.osds[0].refresh_obs_conf();
    mc.osds[0].pg_apply_ec_cfg();
    mc.up();
    let alert = "FLASHSTORE_EC_POOL_NOT_SERVED";
    assert!(mc.osds[0].pg_passive_pools().contains(&4));
    assert!(mc.osds[0].os_alerts().contains_key(alert));

    // An unchanged map is still unhealthy while the warning itself is rate limited.
    let mapped = mc.map(11, 10);
    mc.deliver(mapped);
    assert!(mc.osds[0].os_alerts().contains_key(alert));

    let mut excluded = mc.map(12, 10);
    excluded.osd_weight = vec![0, 0x10000, 0x10000];
    excluded.osd_state[1] = osd_state::EXISTS | osd_state::UP;
    excluded.osd_state[2] = osd_state::EXISTS | osd_state::UP;
    excluded.pg_temp.clear();
    for seed in 0..excluded.pools[&4].pg_num {
        let placement = excluded.pg_to_up_acting(PgT::new(4, seed));
        assert!(!placement.up.contains(&0));
        assert!(!placement.acting.contains(&0));
    }
    mc.deliver(excluded);
    assert!(!mc.osds[0].pg_passive_pools().contains(&4));
    assert!(!mc.osds[0].os_alerts().contains_key(alert));

    // Reintroduction is visible again even though the original log entry is less than an hour old.
    let mapped = mc.map(13, 10);
    mc.deliver(mapped);
    assert!(mc.osds[0].os_alerts().contains_key(alert));
}

/// Local client demand must bound listing work just like forwarded demand, even
/// when this one-core OSD never drains a cross-core inbox. Charge a deterministic
/// continuation quantum rather than relying on the simulator's wall-clock speed.
#[test]
fn local_reads_bound_listing_work_without_an_inbox() {
    let mut p = Pair::new(1, 1);
    p.up();
    let map = p.a.osds[0].osdmap().unwrap().clone();
    let obj = (0..)
        .map(|i| format!("local-fairness-{i}"))
        .find(|n| {
            let raw = map.object_to_raw_pg(1, n.as_bytes(), b"", b"", -1).unwrap();
            let pg = PgT::new(1, pgwire::pgmath::object_pg(raw.seed, 32));
            map.pg_to_up_acting(pg).acting_primary == 0
        })
        .unwrap();
    let cl = p.a.client(0);
    // An absent-object read still performs legitimate point work and replies.
    let op = p.a.op(1, &obj, vec![OsdOp::read(0, 4096)]);
    let (ty, ver, _, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
    let now = p.a.t;
    p.a.osds[0].set_now(now);
    p.a.osds[0].on_unknown_message(cl, 9001, ty, ver, &segs);
    assert_eq!(p.a.replies(0, cl).len(), 1, "local read completed");
    // A driver may report an empty inbox after handling its own links. It must
    // preserve that local demand until the common iteration boundary.
    p.a.osds[0].slice_add(0);
    p.a.osds[0].poll_store(now);
    let share = &mut p.a.osds[0].pg.share;
    assert!(share.turn(false), "one listing continuation gets a turn");
    share.ran();
    share.exhaust_slice();
    let admitted = (0..64).filter(|_| share.turn(false)).count();
    assert_eq!(
        admitted, 0,
        "local reads must stop the other PGs' listing passes once the core quantum is spent"
    );
    share.next_iteration();
    share.exhaust_slice();
    assert!(
        share.turn(false),
        "without new point demand listings remain work-conserving"
    );
    share.ran();
}

#[test]
fn dedup_perf_dump_sums_cores_and_resets_latency_with_count() {
    let mut mc = Mc::new(2);
    mc.up();
    for (i, core) in mc.osds.iter_mut().enumerate() {
        let n = i as u64 + 1;
        let p = &mut core.perf.op;
        p.dedup_promotes = n;
        p.dedup_promote_bytes = n * 4096;
        p.dedup_promote_ns = n * 1000;
        p.dedup_master_reads = n * 2;
        p.dedup_master_read_bytes = n * 512;
        p.dedup_sources_linked = n * 4;
    }
    mc.run_for(Duration::from_secs(2));
    let o = &mut mc.osds[0];
    let dump = o.perf_dump(None, None);
    let p = &dump["osd"];
    assert_eq!(p["dedup_promotes"], 3);
    assert_eq!(p["dedup_promote_bytes"], 12288);
    assert_eq!(p["dedup_master_reads"], 6);
    assert_eq!(p["dedup_master_read_bytes"], 1536);
    assert_eq!(p["dedup_sources_linked"], 12);
    assert_eq!(p["dedup_promote_latency"]["avgcount"], 3);
    assert_eq!(p["dedup_promote_latency"]["sum"], 0.000003);
    assert_eq!(p["dedup_promote_latency"]["avgtime"], 0.000001);
    let counters = o.counters();
    assert_eq!(
        counters["osd.dedup_promote_bytes"].0.unit,
        messages::pct::UNIT_BYTES
    );
    assert_eq!(
        counters["osd.dedup_promote_latency"].0.ty,
        messages::pct::TIME_AVG
    );
    assert!(o.perf_reset("osd"));
    let reset = o.perf_dump(None, None);
    assert_eq!(reset["osd"]["dedup_promotes"], 0);
    assert_eq!(reset["osd"]["dedup_promote_bytes"], 0);
    assert_eq!(reset["osd"]["dedup_promote_latency"]["avgcount"], 0);
    assert_eq!(reset["osd"]["dedup_promote_latency"]["sum"], 0.0);
}

/// adr 0756 plan row 12: at shutdown every core asks its own store for the exit checkpoint and reports the result to
/// core 0, which stops the process once every core reported. The checkpoints are queued on the core: a core keeps
/// serving its loop (cross-core input, its own store polls) while they run, and the next start replays nothing.
#[test]
fn shutdown_waits_for_every_cores_exit_checkpoint_and_leaves_nothing_to_replay() {
    let mut mc = Mc::new(2);
    mc.up();
    // data on both cores' shards: the exit checkpoints have records to persist
    let c = mc.client(0);
    for i in 0..8u64 {
        let op = mc.op(
            1,
            &format!("shut{i}"),
            vec![OsdOp::writefull(vec![7u8; 4096])],
        );
        assert_eq!(mc.call(0, c, 100 + i, op).len(), 1);
    }
    for o in &mut mc.osds {
        o.conf
            .set(
                crate::config::Level::Override,
                "osd_fast_shutdown_notify_mon",
                "false",
            )
            .unwrap();
    }
    // records no checkpoint covers yet: without the exit checkpoint the next start would replay them
    let uncheckpointed: u64 = (0..mc.n)
        .map(|c| {
            mc.osds[c].pg.store.with_store(|s| {
                s.shards
                    .iter()
                    .map(|x| x.sh.next_lsn() - 1 - x.sh.ckpt_lsn())
                    .sum::<u64>()
            })
        })
        .sum();
    assert!(
        uncheckpointed > 0,
        "the exit checkpoints have records to persist"
    );
    mc.osds[0].shutdown(mc.t);
    assert_eq!(mc.osds[0].state, State::Stopping);
    // one step of every core: the checkpoints are requested, none is done (a shard checkpoint takes device rounds)
    let t = mc.t;
    for o in &mut mc.osds {
        o.poll_store(t);
    }
    assert!(
        mc.osds.iter().all(|o| o.exit_code().is_none()),
        "no core ends before its store checkpointed"
    );
    assert!(
        mc.osds
            .iter()
            .all(|o| !o.logs.iter().any(|l| l.text.contains("store checkpointed"))),
        "a checkpoint that is still running is not reported"
    );
    // the cores keep their loops while the device works: core 0 takes a cross-core message in between
    mc.osds[0].on_xmsg(1, XMsg::ScrubRecovering(true), t);
    assert!(mc.osds[0].scrub_recovering);
    // the store's own device progress ends the checkpoints; every core reports, then the process ends
    mc.run_for(Duration::from_secs(2));
    assert_eq!(
        mc.osds[0].exit_code(),
        Some(0),
        "core 0 stops the process once every core reported its exit checkpoint"
    );
    for (core, o) in mc.osds.iter().enumerate() {
        assert!(
            o.logs
                .iter()
                .any(|l| l.text.contains("shutdown: store checkpointed")),
            "core {core} checkpointed its store"
        );
    }
    // and the clean exit left nothing to replay
    mc.osds.clear();
    let d = mc.disk.clone();
    let (_st, stats) =
        Store::mount(move || d.queue(), SimClock::default(), StoreCfg::default()).unwrap();
    assert_eq!(
        stats.iter().map(|r| r.txns).sum::<u64>(),
        0,
        "a clean shutdown leaves nothing to replay"
    );
}

/// adr 0756 plan row 12: core 0 waits for the last report, and one failed report ends the wait at once (the failed
/// core's store keeps its WAL for the next start: it is logged loudly, never waited for).
#[test]
fn core_zero_ends_the_process_on_the_last_report_or_on_one_failure() {
    let mut mc = Mc::new(3);
    mc.up();
    let o = &mut mc.osds[0];
    o.state = State::Stopping;
    o.exit_ck = ExitCk::Done; // core 0's own checkpoint ended
    o.exit_report(1, None);
    assert!(
        o.exit_code().is_none(),
        "core 2 has not reported its exit checkpoint yet"
    );
    o.exit_report(2, None);
    assert_eq!(o.exit_code(), Some(0), "the last report ends the process");

    let mut mc = Mc::new(3);
    mc.up();
    let o = &mut mc.osds[0];
    o.state = State::Stopping;
    o.exit_ck = ExitCk::Done;
    o.logs.clear();
    o.exit_report(1, Some("store failed: test".into()));
    assert_eq!(
        o.exit_code(),
        Some(0),
        "one failed checkpoint report ends the wait (the WAL replays at the next start)"
    );
    assert!(
        o.logs
            .iter()
            .any(|l| l.prio == 0 && l.text.contains("core 1: store checkpoint skipped")),
        "the failed core is named loudly"
    );
}

#[test]
fn map_resends_recheck_slots_after_synchronous_link_replacement() {
    for no_route in [false, true] {
        let mut p = Pair::new(1, 1);
        p.up();
        let a = remote_call_op(&p, "moved-a");
        let b = (0..)
            .map(|i| remote_call_op(&p, &format!("moved-b{i}")))
            .find(|op| op.pgid != a.pgid)
            .unwrap();
        let mut map = p.a.osds[0].osdmap().unwrap().clone();
        map.epoch += 1;
        map.osd_state[2] = osd_state::EXISTS | osd_state::UP;
        map.osd_weight[2] = 0x10000;
        map.client_addrs[2] = map.client_addrs[1].clone();
        map.pg_temp.insert(b.pgid.pgid, vec![2]);
        map.primary_temp.insert(b.pgid.pgid, 2);
        p.a.osds[0].map = Some(Arc::new(map.clone()));
        let first = start_call(&mut p, &a, STEP_BULK);
        let later = start_call(&mut p, &b, STEP_BULK | 1);
        assert_eq!(p.a.osds[0].pg.calls.link_state(2).unwrap().1, 1);
        map.epoch += 1;
        map.client_addrs[2] = map.client_addrs[0].clone();
        map.pg_temp.insert(a.pgid.pgid, vec![2]);
        map.primary_temp.insert(a.pgid.pgid, 2);
        map.pg_temp.insert(b.pgid.pgid, vec![1]);
        map.primary_temp
            .insert(b.pgid.pgid, if no_route { -1 } else { 1 });
        p.a.osds[0].map = Some(Arc::new(map));
        // A replaces osd.2's link inline, parking B while B is still in the moved snapshot.
        p.a.osds[0].call_after_map();
        let state = p.a.osds[0].pg.calls.call_state(later, p.a.t).unwrap();
        assert_eq!((state.0, state.1), (false, true));
        assert!(p.a.osds[0].pg.calls.call_state(first, p.a.t).unwrap().0);
        assert_eq!(p.a.osds[0].pg.calls.gate_state(), ([0, 1], [0, 0]));
        let base = p.a.t;
        at(&mut p, base, 1);
        p.a.osds[0].call_tick();
        let state = p.a.osds[0].pg.calls.call_state(later, p.a.t).unwrap();
        assert_eq!((state.0, state.1), (!no_route, no_route));
    }
}

// ------------------------------------------------- one read session per client request (V_EXT value blocks, adr 0756 am. 21)
/// Sum of store counter `name` over the cores of `m`.
fn store_ctr(m: &Mc, name: &str) -> u64 {
    m.osds
        .iter()
        .flat_map(|o| o.store_counters_local())
        .filter(|c| c.0 == name)
        .map(|c| c.2)
        .sum()
}

/// TEST ONLY: every core's store panics on a non-blocking rolling read without a request read session
/// (`Store::set_nb_session_strict`), so a path that reads one value twice per run (and so loses the retained block)
/// fails loudly instead of livelocking. The `V_EXT` tests switch it on; not every simulated core, because recovery,
/// scrub, backfill and EC read object data once per run without a request session — not the same shape (their re-runs
/// are served by the lease/job session or complete from the read they submitted).
fn strict_sessions(mc: &mut Mc) {
    for o in &mut mc.osds {
        o.pg.store.with_store(|st| st.set_nb_session_strict(true));
    }
}

/// The stored record of attribute `attr` of `oid` in `core`'s copy of the PG holding it.
fn stored_attr(mc: &Mc, core: usize, oid: &str, attr: &[u8]) -> Vec<u8> {
    let map = mc.osds[0].osdmap().unwrap();
    let raw = map
        .object_to_raw_pg(1, oid.as_bytes(), b"", b"", -1)
        .unwrap();
    let n = map.pool(1).unwrap().pg_num;
    let spg = SpgT {
        pgid: PgT::new(1, pgwire::pgmath::object_pg(raw.seed, n)),
        shard: denc::types::ShardId::NO_SHARD,
    };
    let h = denc::types::Hobject::new(
        oid.as_bytes(),
        denc::types::SnapId::NOSNAP,
        raw.seed,
        1,
        b"",
    );
    mc.osds[core]
        .pg
        .store
        .with_store(|st| st.getattr(&storeadapt::pg_coll(spg), &storeadapt::gh(spg, &h), attr))
        .unwrap()
        .unwrap_or_default()
}

/// A client write to a head whose SnapSet lives in a data block (`V_EXT`, >= `val_ext_min`) was refused and re-run
/// forever: the state load and the write's clone size check read the same block, so each run consumed the block the
/// previous run submitted and submitted a new one, one 4 KiB device read per re-run (livelock, PG core at 100 %). One
/// read session per request makes the second read of the same run a retained hit.
#[test]
fn clone_write_of_a_head_with_an_extent_snapset_completes() {
    let mut mc = Mc::new(1);
    mc.up();
    strict_sessions(&mut mc);
    let cl = mc.client(0);
    // 1. the head's data, no snapshots
    let op = mc.op(1, "snapobj", vec![OsdOp::writefull(vec![1u8; 4096])]);
    assert_eq!(mc.call(0, cl, 1, op)[0].1.result, 0);
    // 2. a write with 250 snapshots in its SnapContext: one clone, a ~2.1 KiB SnapSet in a data block
    let mut op = mc.op(1, "snapobj", vec![OsdOp::write(8192, vec![2u8; 4096])]);
    op.snap_seq = 250;
    op.snaps = (1..=250u64).rev().collect::<Vec<u64>>().into();
    let r = mc.call(0, cl, 2, op);
    assert_eq!(r.len(), 1, "snapshot write: {r:?}");
    assert_eq!(r[0].1.result, 0);
    let ss = stored_attr(&mc, 0, "snapobj", b"snapset");
    assert!(ss.len() >= 2048, "snapset of {} bytes", ss.len());
    // 3. cold store: checkpoint, restart, cold data and page caches
    for o in &mut mc.osds {
        o.pg.store
            .with_store(|s| s.checkpoint(&store::Mounting::for_tests()).unwrap());
    }
    mc.restart();
    mc.deliver(mc.map(12, 12));
    mc.run_for(Duration::from_secs(3));
    strict_sessions(&mut mc); // the restart mounts new stores
    // 4. one more snapshot write: the clone size check reads the SnapSet block a second time in the same run
    let cl = mc.client(0); // a new connection: the restart dropped the old one
    let ios = store_ctr(&mc, "dev_completions");
    let miss = mc.osds[0].perf.op.obj_cache_miss;
    let mut op = mc.op(1, "snapobj", vec![OsdOp::write(16384, vec![3u8; 4096])]);
    op.snap_seq = 251;
    op.snaps = (1..=251u64).rev().collect::<Vec<u64>>().into();
    let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
    let t = mc.t;
    mc.osds[0].set_now(t);
    mc.osds[0].on_unknown_message(cl, 3, ty, ver, &segs);
    mc.run_for(Duration::from_secs(2));
    let r = mc.replies(0, cl);
    assert_eq!(r.len(), 1, "exactly one reply, got {}", r.len());
    assert_eq!(r[0].1.result, 0, "the write was refused");
    let dev = store_ctr(&mc, "dev_completions") - ios;
    assert!(dev <= 8, "{dev} device completions for one write");
    let misses = mc.osds[0].perf.op.obj_cache_miss - miss;
    assert!(misses <= 3, "{misses} object state loads for one write");
    assert!(stored_attr(&mc, 0, "snapobj", b"snapset").len() >= 2048);
    let op = mc.op(1, "snapobj", vec![OsdOp::read(16384, 4096)]);
    let r = mc.call(0, cl, 4, op);
    assert_eq!(r[0].1.ops[0].outdata, vec![3u8; 4096], "the write landed");
}

/// The clone dry run of a write (`Store::check_txn` -> `Stage::plan` -> `clone_obj`) copies the head's attributes, so
/// two 3000 B user xattrs are two `V_EXT` reads in that run: inside the request's read session, not two more device
/// reads per re-run.
#[test]
fn clone_write_of_a_head_with_two_extent_xattrs_completes() {
    let mut mc = Mc::new(1);
    mc.up();
    strict_sessions(&mut mc);
    let cl = mc.client(0);
    let x = vec![7u8; 3000];
    let y = vec![9u8; 3000];
    let op = mc.op(
        1,
        "xattr-head",
        vec![
            OsdOp::writefull(vec![1u8; 4096]),
            OsdOp::setxattr(b"x", &x),
            OsdOp::setxattr(b"y", &y),
        ],
    );
    assert_eq!(mc.call(0, cl, 1, op)[0].1.result, 0);
    // the OSD stores a user attribute `n` under the store key `_n`
    let xv = stored_attr(&mc, 0, "xattr-head", b"_x");
    assert!(xv.len() >= 2048, "xattr x of {} bytes", xv.len());
    assert_eq!(stored_attr(&mc, 0, "xattr-head", b"_y").len(), 3000);
    for o in &mut mc.osds {
        o.pg.store
            .with_store(|s| s.checkpoint(&store::Mounting::for_tests()).unwrap());
    }
    mc.restart();
    mc.deliver(mc.map(12, 12));
    mc.run_for(Duration::from_secs(3));
    strict_sessions(&mut mc); // the restart mounts new stores
    let cl = mc.client(0);
    // one snapshot write: its txn clones the head, the clone's dry run reads both attribute values
    let ios = store_ctr(&mc, "dev_completions");
    let mut op = mc.op(1, "xattr-head", vec![OsdOp::write(0, vec![2u8; 1])]);
    op.snap_seq = 1;
    op.snaps = vec![1u64].into();
    let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
    let t = mc.t;
    mc.osds[0].set_now(t);
    mc.osds[0].on_unknown_message(cl, 2, ty, ver, &segs);
    mc.run_for(Duration::from_secs(2));
    let r = mc.replies(0, cl);
    assert_eq!(r.len(), 1, "exactly one reply, got {}", r.len());
    assert_eq!(r[0].1.result, 0, "the write was refused");
    let dev = store_ctr(&mc, "dev_completions") - ios;
    assert!(dev <= 12, "{dev} device completions for one write");
}

/// The write plan's prior version read (`Pg::write_entry_prior`) reads the head's `_` attribute when the PG log window
/// no longer holds the object: with ~30 watchers that value lives in a data block, and the state load already read it
/// in the same run. Inside the request's read session it is one read, not one more per re-run.
#[test]
fn write_of_an_object_with_an_extent_object_info_completes() {
    let mut mc = Mc::new(1);
    mc.up();
    strict_sessions(&mut mc);
    let cl = mc.client(0);
    let mut tid = 0u64;
    let op = mc.op(1, "watched", vec![OsdOp::writefull(vec![1u8; 4096])]);
    tid += 1;
    assert_eq!(mc.call(0, cl, tid, op)[0].1.result, 0);
    // 30 watchers: the object_info (`_`) grows past val_ext_min
    for i in 0..30u64 {
        let op = mc.op(
            1,
            "watched",
            vec![OsdOp::watch_op(
                0x1000 + i,
                opwire::consts::watch_op::WATCH,
                30,
            )],
        );
        tid += 1;
        assert_eq!(mc.call(0, cl, tid, op)[0].1.result, 0, "watch {i}");
    }
    let oi = stored_attr(&mc, 0, "watched", b"_");
    assert!(oi.len() >= 2048, "object_info of {} bytes", oi.len());
    // a sibling object of the same PG: enough writes trim the log window past `watched`'s entry
    let map = mc.osds[0].osdmap().unwrap();
    let raw = map.object_to_raw_pg(1, b"watched", b"", b"", -1).unwrap();
    let n = map.pool(1).unwrap().pg_num;
    let seed = pgwire::pgmath::object_pg(raw.seed, n);
    let spg = SpgT {
        pgid: PgT::new(1, seed),
        shard: denc::types::ShardId::NO_SHARD,
    };
    let other = (0..)
        .map(|i| format!("fill{i}"))
        .find(|name| {
            map.object_to_raw_pg(1, name.as_bytes(), b"", b"", -1)
                .map(|r| pgwire::pgmath::object_pg(r.seed, n))
                == Ok(seed)
        })
        .expect("an object of the same PG");
    for i in 0..400u64 {
        let op = mc.op(1, &other, vec![OsdOp::write(0, vec![i as u8; 512])]);
        tid += 1;
        assert_eq!(mc.call(0, cl, tid, op)[0].1.result, 0, "fill {i}");
    }
    let core = mc.owner(1, seed);
    let tail = mc.osds[core].pg.set.pg(spg).unwrap().log().tail().version;
    assert!(tail > 2, "the log window did not trim: tail {tail}");
    // the plain write's prior version now comes from the store
    let ios = store_ctr(&mc, "dev_completions");
    let op = mc.op(1, "watched", vec![OsdOp::write(4096, vec![2u8; 4096])]);
    tid += 1;
    let (ty, ver, _c, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
    let t = mc.t;
    mc.osds[core].set_now(t);
    mc.osds[core].on_unknown_message(cl, tid, ty, ver, &segs);
    mc.run_for(Duration::from_secs(2));
    let r = mc.replies(core, cl);
    assert_eq!(r.len(), 1, "exactly one reply, got {}", r.len());
    assert_eq!(r[0].1.result, 0, "the write was refused");
    let dev = store_ctr(&mc, "dev_completions") - ios;
    assert!(dev <= 8, "{dev} device completions for one write");
    let op = mc.op(1, "watched", vec![OsdOp::read(4096, 4096)]);
    tid += 1;
    let r = mc.call(core, cl, tid, op);
    assert_eq!(r[0].1.ops[0].outdata, vec![2u8; 4096], "the write landed");
}
