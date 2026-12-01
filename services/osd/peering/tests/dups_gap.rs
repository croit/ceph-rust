// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Log trims beyond the dup window (adr/0783-pglog-dups-gap): a trimmed entry older than the dup window is not a dup
//! record, so it must not be persisted as one either. The trim names the skipped version range and the store drops it;
//! the full dup list (`StoreOp::LogDups`) is only sent when a dropped and a kept record share a version. Wire content
//! (the dups of `pg_log_t`) and the count-based window stay as they are.
mod common;
use common::*;
use denc::types::{Eversion, Hobject, OsdReqId, PgT, ShardId, SnapId, SpgT};
use peering::plog::{IndexedLog, Trimmed};
use peering::store::{PgStoreOps, StoreOp, StoreTxn};
use peering::{Action, Body, Config, Inbound};
use pgwire::{LogDup, LogEntry, LogOp, MOSDPGTrim, PeeringMsg, PgLog};
use std::collections::VecDeque;

fn ev(v: u64) -> Eversion {
    Eversion::new(1, v)
}

/// A log entry of this PG at version `v` with its own request id.
fn entry(v: u64) -> LogEntry {
    let h = Hobject::new(format!("o{v}").as_bytes(), SnapId::NOSNAP, v as u32, 1, b"");
    let mut e = LogEntry::new(LogOp::MODIFY, h, ev(v), ev(v - 1));
    e.reqid.tid = 1000 + v;
    e.user_version = v;
    e
}

/// Dup records a trim writes (`Pg::trim_log_to` / `EcPg::ec_trim_log_to`: the full list only on a rewrite).
fn trim_records(t: &Trimmed, dups: &VecDeque<LogDup>) -> usize {
    if t.dups_rewrite { dups.len() } else { 0 }
}

/// Dup records the store ops of a trim txn write (a range delete writes none).
fn dup_records(ops: &[StoreOp]) -> usize {
    ops.iter()
        .map(|o| match o {
            StoreOp::LogDups(d) => d.len(),
            _ => 0,
        })
        .sum()
}

/// (version, request id) of every dup record: the durable answer to a resent request after a reload.
fn dup_set(d: &VecDeque<LogDup>) -> Vec<(Eversion, OsdReqId)> {
    d.iter().map(|x| (x.version, x.reqid)).collect()
}

/// The production geometry of the regime the WAL variance came from: `osd_target_pg_log_entries_per_osd` 300000 over
/// `num_pgs_hint` 102 gives a log target of 2941 entries, just inside the 3000-record dup window, so every 100-entry
/// trim batch holds entries below the window (`dups_tracked - t` = 59 of them) that never become dup records.
fn cfg_102_pgs() -> Config {
    let mut c = Config::new(0);
    c.log_dups_tracked = 3000;
    c.min_pg_log_entries = 100;
    c.max_pg_log_entries = 10_000;
    c.pg_log_trim_min = 100;
    c.pg_log_trim_max = 4000;
    c.target_pg_log_entries_per_osd = 300_000;
    c.num_pgs_hint = 102;
    c
}

/// (a) The replicated PG log at 102 PGs per primary: 52 trims of 100 entries each, none of them rewrites the dup list
/// and none writes a dup record; the count-based window (classic parity) is untouched.
#[test]
fn a_log_target_of_102_pgs_never_rewrites_the_dup_list() {
    let cfg = cfg_102_pgs();
    let t = cfg.target_pg_log_entries_per_osd / cfg.num_pgs_hint;
    assert!(
        (2900..=3000).contains(&t),
        "log target {t} must sit just inside the 3000 dup window"
    );
    let per_trim = (cfg.log_dups_tracked - t) as usize;
    let mut log = IndexedLog::new(PgLog::default());
    for v in 1..=t + cfg.pg_log_trim_min {
        log.append(entry(v));
    }
    let (mut rewrites, mut records) = (0u64, 0u64);
    for round in 0..52 {
        // `calc_trim_to`: leave `t` entries in the log, trim at most `pg_log_trim_max` at once
        let to = ev(log.head().version - t);
        let trimmed = log.trim_ex(to, &cfg);
        let wrote = trim_records(&trimmed, &log.log.dups);
        rewrites += u64::from(trimmed.dups_rewrite);
        records += wrote as u64;
        assert!(
            !trimmed.dups_rewrite,
            "trim {round} (to {to:?}): the skipped entries below the dup window are no reason to send the whole \
             {wrote}-record dup list"
        );
        assert_eq!(
            wrote, 0,
            "trim {round}: a trim of a batch below the dup window writes no dup records"
        );
        assert_eq!(
            log.log.dups.len(),
            (per_trim * (round + 1)).min(cfg.log_dups_tracked as usize),
            "trim {round}: the count-based window keeps the newest records",
        );
        assert_eq!(
            log.log.dups.back().expect("records").version,
            to,
            "trim {round}: the window ends at the last trimmed entry"
        );
        let d: Vec<Eversion> = log.log.dups.iter().map(|x| x.version).collect();
        assert!(
            d.windows(2).all(|w| w[0] <= w[1]),
            "trim {round}: dup records stay version-ordered"
        );
        for v in log.head().version + 1..=log.head().version + cfg.pg_log_trim_min {
            log.append(entry(v));
        }
    }
    assert_eq!((rewrites, records), (0, 0), "no full dup-list rewrite");
    assert_eq!(
        log.log.dups.len(),
        cfg.log_dups_tracked as usize,
        "the window is full and stayed bounded"
    );
}

/// (d) The one case that still needs the full list: the count drop cuts between two records of the same version (the
/// entry's own request id and an extra one), so the derived form would resurrect the dropped record.
#[test]
fn a_dropped_and_a_kept_record_of_one_version_still_rewrite() {
    let mut cfg = cfg_102_pgs();
    cfg.log_dups_tracked = 1;
    let mut log = IndexedLog::new(PgLog::default());
    for v in 11..=20 {
        log.append(entry(v));
    }
    let mut e = entry(21);
    e.extra_reqids.push((
        OsdReqId {
            tid: 9,
            ..Default::default()
        },
        1,
    ));
    log.append(e);
    // only version 1'21 is inside the window: its two records are added, the newest one is kept, the other dropped
    let trimmed = log.trim_ex(ev(21), &cfg);
    assert_eq!(
        trimmed.dups_from,
        Some(ev(21)),
        "the kept record sits on the boundary version"
    );
    assert_eq!(
        log.log.dups.len(),
        1,
        "one record of each request id survives the count drop"
    );
    assert!(
        trimmed.dups_rewrite,
        "the dropped record shares the boundary version, so the derived form would resurrect it: full list required"
    );
    assert_eq!(
        trim_records(&trimmed, &log.log.dups),
        1,
        "the full (small) list is written"
    );
}

/// One trim of a PG copy: the `MOSDPGTrim` a primary sends, driven through the PG set, and the transactions it
/// produced.
fn trim(s: &mut Sim, osd: i32, from: i32, spg: SpgT, to: Eversion) -> Vec<StoreTxn> {
    let mut txns = Vec::new();
    let out = &mut txns;
    let epoch = s.epoch();
    s.call(osd, |set, now, store| {
        let m = MOSDPGTrim {
            epoch,
            pgid: spg.pgid,
            trim_to: to,
            shard: spg.shard,
        };
        let acts = set.handle_msg(
            now,
            Inbound {
                ingress: Default::default(),
                from,
                tid: 1,
                prio: pgwire::msgs::PRIO_DEFAULT,
                body: Box::new(Body::Peering(PeeringMsg::MOSDPGTrim(m))),
            },
            store,
        );
        for a in &acts {
            if let Action::Persist { txn, .. } = a {
                out.push(txn.clone());
            }
        }
        acts
    });
    txns
}

fn txn_dup_records(txns: &[StoreTxn]) -> usize {
    txns.iter().map(|t| dup_records(&t.ops)).sum()
}

fn trim_rewrites(txns: &[StoreTxn]) -> usize {
    txns.iter()
        .flat_map(|t| &t.ops)
        .filter(|o| matches!(o, StoreOp::LogDups(_)))
        .count()
}

/// The reloaded (persisted) dup set of the model store: what the PG finds after a restart.
fn stored_dups(s: &Sim, osd: i32, spg: SpgT) -> Vec<(Eversion, OsdReqId)> {
    let p = s.nodes[&osd].store.load_pg(spg).expect("pg");
    dup_set(&p.log.dups)
}

fn live_dups(s: &Sim, osd: i32, spg: SpgT) -> Vec<(Eversion, OsdReqId)> {
    let pg = s.nodes[&osd].set.pg(spg).expect("pg");
    dup_set(&pg.log().log.dups)
}

/// (a) End to end on a replica: the trim of a PG whose log target sits just inside the window writes no dup records
/// and keeps the persisted dup set equal to the in-memory one (`MemStore` models the adapter).
#[test]
fn a_replica_trim_keeps_the_persisted_dups_equal_without_a_rewrite() {
    let pg = spg(1, 0);
    let s = &mut cluster_cfg(511, &[0, 1], 1, 2, 1, 1, |c| {
        c.log_dups_tracked = 300;
        c.min_pg_log_entries = 1000;
        c.max_pg_log_entries = 1 << 20;
        c.pg_log_trim_min = 10;
        c.pg_log_trim_max = 1000;
        c.target_pg_log_entries_per_osd = 1 << 20;
        c.num_pgs_hint = 1;
    });
    let prim = s.primary_of(pg.pgid);
    let rep = *s.acting_of(pg.pgid).iter().find(|o| **o != prim).unwrap();
    // 304 entries: the first trim leaves the target (294) in the log, its oldest 4 entries are below the window
    for i in 0..304 {
        let t = s.write_obj(1, 0, &format!("seed{i}"), b"x").unwrap();
        s.wait_writes(&[t], pg);
    }
    let keep = 294;
    let mut to = Eversion::new(s.epoch(), 304 - keep);
    let (mut rewrites, mut records) = (0, 0);
    for round in 0..50 {
        let txns = trim(s, rep, prim, pg, to);
        rewrites += trim_rewrites(&txns);
        records += txn_dup_records(&txns);
        s.run_for(10 * MS);
        assert_eq!(
            trim_rewrites(&txns),
            0,
            "trim {round} (tail {to:?}) sent the full dup list instead of dropping the skipped range"
        );
        assert_eq!(txn_dup_records(&txns), 0, "trim {round} wrote dup records");
        assert_eq!(
            stored_dups(s, rep, pg),
            live_dups(s, rep, pg),
            "trim {round}: the reloaded dup set differs from the PG's memory"
        );
        assert!(
            live_dups(s, rep, pg).len() <= 300,
            "trim {round}: the count-based window holds"
        );
        for i in 0..10 {
            let t = s.write_obj(1, 0, &format!("r{round}w{i}"), b"y").unwrap();
            s.wait_writes(&[t], pg);
        }
        let head = s.nodes[&rep].set.pg(pg).unwrap().log().head().version;
        to = Eversion::new(s.epoch(), head - keep);
    }
    assert_eq!((rewrites, records), (0, 0), "no dup-list rewrite");
    assert!(!live_dups(s, rep, pg).is_empty(), "dups are kept");
}

/// (c) The same for the EC shard log (`ec_trim_log_to`): the shard's trim carries the skipped range, writes no dup
/// records and leaves the persisted dup set equal to the shard's memory.
#[test]
fn an_ec_shard_trim_keeps_the_persisted_dups_equal_without_a_rewrite() {
    const POOL: u64 = 1;
    let pgid = PgT::new(POOL, 0);
    let s = &mut Sim::new(611);
    for o in [0, 1, 2] {
        s.add_osd_cfg(o, |c| {
            c.ec_enable = ec::EcEnable::All;
            c.ec_primary = true;
            c.log_dups_tracked = 300;
            c.min_pg_log_entries = 1000;
            c.max_pg_log_entries = 1 << 20;
            c.pg_log_trim_min = 10;
            c.pg_log_trim_max = 1000;
            c.target_pg_log_entries_per_osd = 1 << 20;
            c.num_pgs_hint = 1;
        });
    }
    s.run_for(50 * MS);
    s.create_pool_ec(POOL, 2, 1, 4096, false, 1);
    s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(POOL));
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(pgid);
    let acting = s.acting_of(pgid);
    let (idx, rep) = acting
        .iter()
        .enumerate()
        .find(|(_, o)| **o != prim)
        .map(|(i, o)| (i, *o))
        .expect("a shard on another OSD");
    let spg = SpgT {
        pgid,
        shard: ShardId(idx as i8),
    };
    for i in 0..304 {
        let t = s.write_obj(POOL, 0, &format!("seed{i}"), b"x").unwrap();
        s.wait_writes(&[t], lead);
    }
    let keep = 294;
    let mut to = Eversion::new(s.epoch(), 304 - keep);
    let (mut rewrites, mut records) = (0, 0);
    for round in 0..50 {
        let txns = trim(&mut *s, rep, prim, spg, to);
        rewrites += trim_rewrites(&txns);
        records += txn_dup_records(&txns);
        s.run_for(10 * MS);
        assert_eq!(
            trim_rewrites(&txns),
            0,
            "shard trim {round} sent the full dup list"
        );
        assert_eq!(txn_dup_records(&txns), 0, "shard trim {round} wrote dups");
        assert_eq!(
            stored_dups(s, rep, spg),
            live_dups(s, rep, spg),
            "shard trim {round}: the reloaded dup set differs from the shard's memory"
        );
        for i in 0..10 {
            let t = s
                .write_obj(POOL, 0, &format!("r{round}w{i}"), b"y")
                .unwrap();
            s.wait_writes(&[t], lead);
        }
        let head = s.nodes[&rep].set.pg(spg).unwrap().log().head().version;
        to = Eversion::new(s.epoch(), head - keep);
    }
    assert_eq!((rewrites, records), (0, 0), "no dup-list rewrite");
    assert!(!live_dups(s, rep, spg).is_empty(), "dups are kept");
}
