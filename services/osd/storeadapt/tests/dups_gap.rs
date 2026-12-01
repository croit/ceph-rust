// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! (b) The skipped entries of a log trim (adr/0783-pglog-dups-gap) are not dup records: the adapter drops their key
//! range, and a reload (the loader derives dups from the retained entries) must answer exactly the PG's in-memory dup
//! set -- versions and request ids -- for gaps below and above the oldest kept record, across count-based drops and the
//! one same-version boundary case that still rewrites the list.
mod common;
use common::*;
use denc::types::*;
use peering::Config;
use peering::plog::{IndexedLog, Trimmed};
use peering::store::{MemStore, PgStoreOps, StoreOp, StoreTxn};
use pgwire::{LogDup, LogEntry, LogOp, PgLog};
use std::collections::VecDeque;

/// Trim geometry like the primary's `calc_trim_to`: keep `keep` entries, window of `tracked` dup records.
fn cfg(tracked: u64, keep: u64) -> Config {
    let mut c = Config::new(0);
    c.log_dups_tracked = tracked;
    c.min_pg_log_entries = 1;
    c.max_pg_log_entries = 1 << 20;
    c.pg_log_trim_min = 1;
    c.pg_log_trim_max = 1 << 20;
    c.target_pg_log_entries_per_osd = keep;
    c.num_pgs_hint = 1;
    c
}

fn both(mem: &mut MemStore, ad: &mut Ad, s: SpgT, t: StoreTxn) {
    mem.submit(s, &t);
    ad.try_submit(&store::Mounting::for_tests(), s, &t).unwrap();
}

/// The ops of one trim, exactly as `Pg::trim_log_to` builds them.
fn trim(t: Eversion, tr: &Trimmed, dups: &VecDeque<LogDup>) -> Vec<StoreOp> {
    let mut ops = vec![StoreOp::LogTrim {
        to: t,
        dups_from: tr.dups_from,
        skipped: tr.skipped,
        tail_up: true,
    }];
    if tr.dups_rewrite {
        ops.push(StoreOp::LogDups(dups.iter().cloned().collect()));
    }
    ops
}

fn append(log: &mut IndexedLog, e: LogEntry) -> StoreOp {
    log.append(e.clone());
    StoreOp::LogAppend(vec![e])
}

/// The three views must agree: the PG's memory (`IndexedLog`), the model store and the reloaded adapter state.
fn assert_views(
    log: &IndexedLog,
    mem: &mut MemStore,
    ad: &mut Ad,
    s: SpgT,
    ctx: &str,
) -> Vec<(Eversion, OsdReqId)> {
    assert_same(&*mem, &*ad, s, ctx);
    let want: Vec<(Eversion, OsdReqId)> =
        log.log.dups.iter().map(|d| (d.version, d.reqid)).collect();
    let got: Vec<(Eversion, OsdReqId)> = ad
        .load_pg(s)
        .expect("pg")
        .log
        .dups
        .iter()
        .map(|d| (d.version, d.reqid))
        .collect();
    assert_eq!(got, want, "{ctx}: reloaded dups differ from the PG memory");
    let model: Vec<(Eversion, OsdReqId)> = mem
        .load_pg(s)
        .expect("pg")
        .log
        .dups
        .iter()
        .map(|d| (d.version, d.reqid))
        .collect();
    assert_eq!(
        model, want,
        "{ctx}: model store dups differ from the PG memory"
    );
    want
}

#[test]
fn trim_gaps_reload_equal_to_the_pg_memory() {
    let (disk, mut ad, sim) = new_adapter(64, 1, 21);
    let mut mem = MemStore::new();
    let s = spg(1, 0);
    let mut g = PgGen::new(s, 21);
    let c = cfg(60, 50);
    let mut log = IndexedLog::new(PgLog::default());
    both(
        &mut mem,
        &mut ad,
        s,
        StoreTxn {
            ops: vec![StoreOp::CreatePg],
        },
    );
    // 60 entries, then a trim whose window still covers the whole log: every trimmed entry becomes a record
    let mut t = StoreTxn::default();
    while g.ver < 60 {
        t.push(append(&mut log, g.entry(LogOp::MODIFY)));
    }
    let tr = log.trim_ex(Eversion::new(g.epoch, 50), &c);
    assert!(tr.skipped.is_none(), "nothing is below the window yet");
    t.ops
        .extend(trim(Eversion::new(g.epoch, 50), &tr, &log.log.dups));
    both(&mut mem, &mut ad, s, t);
    assert_eq!(
        assert_views(&log, &mut mem, &mut ad, s, "first trim").len(),
        50
    );
    // a long log, then a trim far beyond the window: the skipped range sits ABOVE the oldest kept record, so only
    // dropping it keeps the reloaded dup set equal
    let mut t = StoreTxn::default();
    while g.ver < 160 {
        t.push(append(&mut log, g.entry(LogOp::MODIFY)));
    }
    let to = Eversion::new(g.epoch, 100);
    let tr = log.trim_ex(to, &c);
    let (lo, hi) = tr.skipped.expect("entries below the window");
    assert!(
        lo > tr.dups_from.expect("records kept"),
        "the skipped range {lo:?}..{hi:?} lies above the oldest kept record ({:?}), so only dropping it keeps \
         the reloaded dup set equal",
        tr.dups_from,
    );
    t.ops.extend(trim(to, &tr, &log.log.dups));
    both(&mut mem, &mut ad, s, t);
    assert_eq!(
        assert_views(&log, &mut mem, &mut ad, s, "gap above").len(),
        50
    );
    // steady state: batches of 20 with the target leaving 50 entries, the window of 60 fills and drops by count
    for round in 0..10 {
        let mut t = StoreTxn::default();
        while g.ver < 160 + 20 * (round + 1) {
            t.push(append(&mut log, g.entry(LogOp::MODIFY)));
        }
        let to = Eversion::new(g.epoch, g.ver - 50);
        let tr = log.trim_ex(to, &c);
        assert!(
            !tr.dups_rewrite,
            "round {round}: count drop, no shared version"
        );
        t.ops.extend(trim(to, &tr, &log.log.dups));
        both(&mut mem, &mut ad, s, t);
        let d = assert_views(&log, &mut mem, &mut ad, s, &format!("round {round}"));
        assert!(d.len() <= 60, "round {round}: window bounded");
    }
    let want = log.log.dups.len();
    drop(ad);
    let (d, ad) = open(&disk.image(), &sim, &store::obj::StoreCfg::default());
    let got = ad.load_pg(s).expect("pg");
    assert_eq!(got.log.dups.len(), want, "restart keeps the dup set");
    let got: Vec<(Eversion, OsdReqId)> =
        got.log.dups.iter().map(|x| (x.version, x.reqid)).collect();
    let want: Vec<(Eversion, OsdReqId)> =
        log.log.dups.iter().map(|x| (x.version, x.reqid)).collect();
    assert_eq!(got, want, "restart: versions and request ids");
    drop(d);
}

/// (d) A dropped and a kept record of the same version: the list is rewritten and the reload keeps exactly the kept
/// record (the retained entry that carries both request ids does not come back as a dup source).
#[test]
fn a_same_version_drop_rewrites_and_reloads_exactly() {
    let (_disk, mut ad, _sim) = new_adapter(64, 1, 22);
    let mut mem = MemStore::new();
    let s = spg(1, 0);
    let mut g = PgGen::new(s, 22);
    let c = cfg(1, 1);
    let mut log = IndexedLog::new(PgLog::default());
    both(
        &mut mem,
        &mut ad,
        s,
        StoreTxn {
            ops: vec![StoreOp::CreatePg],
        },
    );
    let mut t = StoreTxn::default();
    for _ in 0..10 {
        t.push(append(&mut log, g.entry(LogOp::MODIFY)));
    }
    let mut e = g.entry(LogOp::MODIFY);
    e.extra_reqids.push((
        OsdReqId {
            tid: 4242,
            ..Default::default()
        },
        1,
    ));
    let boundary = e.version;
    t.push(append(&mut log, e));
    let tr = log.trim_ex(boundary, &c);
    assert!(
        tr.dups_rewrite,
        "the drop cuts inside version {boundary:?}: the derived form would resurrect one record"
    );
    t.ops.extend(trim(boundary, &tr, &log.log.dups));
    both(&mut mem, &mut ad, s, t);
    let d = assert_views(&log, &mut mem, &mut ad, s, "same-version drop");
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].1.tid, 4242, "the newer record of the version is kept");
}
