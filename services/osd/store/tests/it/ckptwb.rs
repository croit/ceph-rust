// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Checkpoint write-back per 4 KiB create (doc/perf/store-ckpt-writeback-20261024.md): the OSD write shape of
//! `walks.rs` (4 KiB data + 2 xattrs + PG log entry + `_info` + log trim) spread over `NPG` PGs of one shard with the
//! daemon's cache sizing (`StoreCfg::for_memory`), automatic checkpoints, from a fresh store. Reports per create and
//! window of creates: checkpoint pages written, delta entries, declines by reason, device write bytes, synchronous
//! checkpoint CPU and delta state. Fill windows can be followed by deterministic random overwrites; the ignored
//! measurement compares the daemon base cap and 4x base as fill grows.

use crate::objmodel::pgc;
use denc::types::{Ghobject, Hobject, ShardId, SnapId};
use std::collections::HashMap;
use store::dev::{SimClock, SimConfig, SimDev, SimDisk};
use store::layout::{MkfsParams, mkfs};
use store::obj::{OTxn, Store, StoreCfg, TOp};
use store::rng::Rng;

type St = Store<SimDev, SimClock>;

fn obj(i: u64) -> Ghobject {
    Ghobject::new(
        Hobject::new(
            format!("benchmark_data_host1_4242_object{i}").as_bytes(),
            SnapId::NOSNAP,
            (i as u32).wrapping_mul(2654435761),
            1,
            b"",
        ),
        Ghobject::NO_GEN,
        ShardId::NO_SHARD,
    )
}

/// PG log length kept per PG: a create past it trims the PG's oldest entry.
const LOG: u64 = 3000;

fn log_key(v: u64) -> Vec<u8> {
    format!("{:010}.{:020}", 5, v).into_bytes()
}

fn env(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}

type Ctr = HashMap<&'static str, u64>;

fn ctr(st: &St) -> Ctr {
    st.perf_counters()
        .into_iter()
        .map(|(k, _, v)| (k, v))
        .collect()
}

/// Per-create figures of one window (counter deltas / creates) and the delta gauges at its end.
struct Win {
    creates: u64,
    wall_ns: f64,
    c0: Ctr,
    c1: Ctr,
}

impl Win {
    fn per(&self, k: &str) -> f64 {
        (self.c1[k] - self.c0[k]) as f64 / self.creates as f64
    }

    fn print(&self, tag: &str) {
        let why = ["requested", "space", "wal", "dirty", "chunks", "interval"].map(|w| {
            let k = format!("ckpt_why_{w}");
            self.c1[k.as_str()] - self.c0[k.as_str()]
        });
        println!(
            "{tag}: wall {:.0} ns, ckpt sync {:.0} ns, ckpts/1k {:.3}, ckpt pages {:.3}, delta entries {:.3} pages {:.3}, \
             declined chain {:.3} room {:.3} ram {:.3} pages {:.3}, folded {:.3}, relog chains {:.3} segs/1k {:.3}, whole leaves {:.3} interiors {:.3}, clean {:.3}, dev write {:.0} B; \
             why {why:?}; chains {} KiB / {} KiB cap, {} chains, {} lent pages, delta pages {}/{}, segments {}",
            self.wall_ns,
            self.per("ckpt_sync_ns"),
            self.per("ckpt_ends") * 1e3,
            self.per("ckpt_pages"),
            self.per("ckpt_delta_entries"),
            self.per("ckpt_delta_pages"),
            self.per("ckpt_declined_chain"),
            self.per("ckpt_declined_room"),
            self.per("ckpt_declined_ram"),
            self.per("ckpt_declined_pages"),
            self.per("ckpt_delta_folded"),
            self.per("ckpt_delta_relog_chains"),
            self.per("ckpt_delta_relog_segs") * 1e3,
            self.per("ckpt_fz_whole_leaves"),
            self.per("ckpt_fz_whole_ints"),
            self.per("ckpt_fz_clean"),
            self.per("dev_write_bytes"),
            self.c1["delta_chain_bytes"] >> 10,
            self.c1["delta_cap_bytes"] >> 10,
            self.c1["delta_chains"],
            self.c1["delta_lent_pages"],
            self.c1["delta_pages"],
            self.c1["delta_max_pages"],
            self.c1["delta_segments"],
        );
        println!(
            "{tag}: dev write B data {:.0} wal {:.0} (unit {:.0} payload {:.0}, txns/unit {:.2}) ckpt {:.0} (blob pages {:.4}) root {:.0}",
            self.per("dev_wr_data"),
            self.per("dev_wr_wal"),
            self.per("wal_unit_bytes"),
            self.per("wal_payload_bytes"),
            1.0 / self.per("wal_units"),
            self.per("dev_wr_ckpt"),
            self.per("ckpt_blob_pages"),
            self.per("dev_wr_root"),
        );
        let wl = [
            "name", "onode", "attr", "ext", "omap", "coll", "bitmap", "other",
        ]
        .map(|t| format!("{t} {:.4}", self.per(&format!("ckpt_wleaf_{t}"))));
        println!(
            "{tag}: whole leaves per create by key space: {}",
            wl.join(", ")
        );
    }
}

/// Random overwrites with deterministic checkpoint boundaries. Warm-up lets loans follow the dirty working set.
fn overwrite(st: &mut St, npg: u32, filled: u64, n: u64, rng: &mut Rng) -> Win {
    let mount = store::Mounting::for_tests();
    st.checkpoint(&mount).unwrap();
    let c0 = ctr(st);
    let mut page = vec![0xC3u8; 4096];
    for i in 0..n {
        let j = rng.below(filled);
        let (c, o) = (pgc(1, (j % npg as u64) as u32), obj(j));
        while !st.warm(&c, &o, 0, 4096).unwrap() {
            st.idle();
            st.poll(&mut Vec::new()).unwrap();
        }
        page[..8].copy_from_slice(&i.to_le_bytes());
        let mut t = OTxn::new();
        t.write(c, &o, 0, &page);
        st.commit(&mount, &t).unwrap();
        // Fixed work, not elapsed time, defines checkpoint frequency on every runner.
        if (i + 1) % 256 == 0 {
            st.checkpoint(&mount).unwrap();
        }
    }
    st.checkpoint(&mount).unwrap();
    Win {
        creates: n,
        wall_ns: 0.0,
        c0,
        c1: ctr(st),
    }
}

struct Windows {
    creates: Vec<Win>,
    overwrites: Vec<Win>,
}

/// `nwin` windows of `n` creates from a fresh store; `budget` = the shard's cache share (bytes); `relog` = mkfs
/// `delta_relog` (false: the oldest delta segments are only freed by folding, the format before segment cleaning);
/// the delta cap is `(base or the daemon sizing) x multiple`.
fn run(
    budget: u64,
    npg: u32,
    nwin: u64,
    n: u64,
    relog: bool,
    overwrite_n: u64,
    (delta_base, cap_multiple): (Option<usize>, usize),
) -> Windows {
    let sim = SimConfig {
        dedup: true,
        ..SimConfig::new(64 << 30)
    };
    let disk = SimDisk::new(sim);
    let mut dev = disk.queue();
    let mut clk = SimClock::default();
    let p = MkfsParams {
        shards: 1,
        wal_blocks: 65536,
        align_blocks: 1,
        delta_relog: relog,
        ..Default::default()
    };
    mkfs(&mut dev, &mut clk, &p).unwrap();
    let d2 = disk.clone();
    let mut cfg = StoreCfg::for_memory(budget, 1).unwrap();
    cfg.shard.delta_cap_bytes = delta_base.unwrap_or(cfg.shard.delta_cap_bytes) * cap_multiple;
    let (mut st, _) = Store::mount(move || d2.queue(), SimClock::default(), cfg).unwrap();
    let pgs: Vec<_> = (0..npg).map(|s| pgc(1, s)).collect();
    let pms: Vec<_> = (0..npg)
        .map(|s| Ghobject::pgmeta(1, s, ShardId::NO_SHARD))
        .collect();
    for (c, pm) in pgs.iter().zip(&pms) {
        let mut t = OTxn::new();
        t.mkcoll(*c);
        t.touch(*c, pm);
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    }
    let page = vec![0xC3u8; 4096];
    let (oi, ss) = (vec![7u8; 260], vec![8u8; 40]);
    let (logv, infov) = (vec![1u8; 180], vec![2u8; 600]);
    let mut acked = Vec::new();
    let mut inflight = 0usize;
    let mut out = Windows {
        creates: Vec::new(),
        overwrites: Vec::new(),
    };
    let mut rng = Rng::new(7);
    let (mut t0, mut c0) = ((overwrite_n == 0).then(std::time::Instant::now), ctr(&st));
    for i in 0..nwin * n {
        let g = (i % npg as u64) as usize;
        let v = i / npg as u64 + 1; // the PG's log version
        let (c, pm, o, lk) = (pgs[g], &pms[g], obj(i), log_key(v));
        let mut tries = 0;
        while !(st.warm(&c, &o, 0, 4096).unwrap() & st.warm_omap(&c, pm, &[&lk]).unwrap()) {
            tries += 1;
            assert!(tries < 1000, "state load of create {i} never ready");
            st.idle();
            acked.clear();
            st.poll(&mut acked).unwrap();
            inflight -= acked.len();
        }
        let mut t = OTxn::new();
        t.write(c, &o, 0, &page);
        t.setattr(c, &o, b"_", &oi);
        t.setattr(c, &o, b"snapset", &ss);
        t.omap_set(c, pm, &lk, &logv);
        t.omap_set(c, pm, b"_info", &infov);
        if v > LOG {
            t.push(TOp::OmapRmKeys {
                cid: c,
                oid: pm.clone(),
                keys: vec![log_key(v - LOG).into()],
            });
        }
        st.queue(&t, i + 1).unwrap();
        inflight += 1;
        acked.clear();
        st.poll(&mut acked).unwrap();
        inflight -= acked.len();
        while inflight > 16 {
            st.idle();
            acked.clear();
            st.poll(&mut acked).unwrap();
            inflight -= acked.len();
        }
        if (i + 1) % n == 0 {
            let c1 = ctr(&st);
            out.creates.push(Win {
                creates: n,
                wall_ns: t0.map_or(0.0, |t| t.elapsed().as_nanos() as f64 / n as f64),
                c0: std::mem::replace(&mut c0, c1.clone()),
                c1,
            });
            if overwrite_n > 0 {
                while inflight > 0 {
                    st.idle();
                    acked.clear();
                    st.poll(&mut acked).unwrap();
                    inflight -= acked.len();
                }
                overwrite(&mut st, npg, i + 1, overwrite_n, &mut rng); // warm-up
                out.overwrites
                    .push(overwrite(&mut st, npg, i + 1, overwrite_n, &mut rng));
                c0 = ctr(&st);
            }
            t0 = (overwrite_n == 0).then(std::time::Instant::now);
        }
    }
    out
}

/// Bounded check (debug-friendly sizes): checkpoints run and write fewer meta pages than one per create.
#[test]
fn ckpt_pages_per_create_bounded() {
    let w = run(160 << 20, 16, 2, 20_000, true, 0, (None, 1)).creates;
    w[1].print("second 20k");
    assert!(w[1].per("ckpt_ends") > 0.0, "no checkpoint ran");
    assert!(w[1].per("ckpt_pages") < 1.0);
}

/// Store-level checkpoint write-back as the store grows (release):
/// `cargo test --release -p store --test ckptwb windows -- --ignored --nocapture`; env `BUDGET_MIB` (512), `NPG` (16),
/// `NWIN` (8) windows of `NCREATE` (200000) creates, `RELOG` (1; 0 = store without segment cleaning).
/// Each fill has warm-up and measured random overwrites at 1x/4x base.
#[test]
#[ignore = "T4: measurement"]
fn windows() {
    let (b, g) = (env("BUDGET_MIB", 512) << 20, env("NPG", 16) as u32);
    let n = env("NCREATE", 200_000);
    for multiple in [1, 4] {
        let w = run(
            b,
            g,
            env("NWIN", 8),
            n,
            env("RELOG", 1) != 0,
            n,
            (None, multiple),
        );
        for (k, (create, overwrite)) in w.creates.iter().zip(&w.overwrites).enumerate() {
            let tag = format!("base {multiple}x objects {:>8}", (k as u64 + 1) * n);
            create.print(&format!("{tag} create"));
            overwrite.print(&format!("{tag} overwrite"));
        }
    }
}

/// Force RAM pressure at debug-friendly fill sizes using an existing test cap; the page share stays daemon-sized.
#[test]
#[cfg_attr(
    not(feature = "soak"),
    ignore = "T4: soak: cargo test -p store --features soak"
)]
fn random_overwrite_whole_leaves_per_write_stay_flat_with_fill() {
    for multiple in [1, 4] {
        let w = run(
            160 << 20,
            16,
            3,
            20_000,
            true,
            20_000,
            (Some(64 << 10), multiple),
        );
        let low = w.overwrites[0].per("ckpt_fz_whole_leaves");
        for (i, win) in w.overwrites.iter().enumerate() {
            win.print(&format!(
                "base {multiple}x overwrite fill {}",
                (i + 1) * 20_000
            ));
            assert!(win.per("ckpt_ends") > 0.0, "no checkpoint ran");
            let whole = win.per("ckpt_fz_whole_leaves");
            assert!(whole < 0.25, "{whole} whole leaves per write");
            assert!(
                whole <= low + 1.0 / 16.0,
                "write-back grew with fill: {low} -> {whole}"
            );
        }
        assert!(
            w.overwrites.last().unwrap().c1["delta_lent_pages"] > 0,
            "no RAM pressure exercised"
        );
    }
}
