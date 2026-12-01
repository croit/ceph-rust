// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Equal-version backfill of EC links (adr 0777-ec-dedup-source-linking 6, am. 1; optimized EC k=2 m=2, five OSDs): a
//! link the target holds at the scanned version goes as one punch-only push (no data, attrs or omap); the target
//! punches it and keeps its omap and attrs. A target copy that does not match (no / other link) is refused, dropped
//! and backfilled in full; a stale or missing copy gets the full push at once; an interrupted backfill converges; deep
//! scrub is clean. (A target without the EC link feature: the classic guard holds such a PG passive; the push-side
//! feature test is a unit test in ecrec.)
mod common;
use common::*;
use denc::types::{CollT, Ghobject};
use peering::{Body, WriteEntry, WriteReq};
use replwire::ReplMsg;
use replwire::oi::{ObjectInfo, flag};
use replwire::txn::{Transaction, TxnOp};
use std::collections::BTreeMap;

const POOL: u64 = 1;
const K: u64 = 2;
const M: u64 = 2;
const C: u64 = 4096;
const LINK: &str = "dedup_link";
const PUNCH: &[u8] = denc::dedup::LINK_PUNCH_PUSH;
/// Every shard Z+.
const BIG: u64 = 2 * K * C + 3 * C + 100;
/// Raw 1 (the nonprimary shard) holds no byte.
const SMALL: u64 = C / 2;
/// Omap keys per linked object: four full-push omap chunks of `OMAP_CHUNK`.
const KEYS: usize = 2000;
const OMAP_CHUNK: usize = 500;

fn cluster(seed: u64, scan_max: usize) -> Sim {
    let mut s = Sim::new(seed);
    for o in 0..5 {
        s.add_osd_cfg(o, |c| {
            c.ec_enable = ec::EcEnable::All;
            c.ec_enable_optimized = ec::EcEnable::All;
            c.ec_primary = true;
            c.ec_opt_primary = true;
            c.min_pg_log_entries = 4;
            c.pg_log_trim_min = 1;
            c.pg_log_trim_max = 30;
            c.recovery_max_omap_entries = OMAP_CHUNK;
            c.backfill_scan_max = scan_max;
        });
    }
    s.run_for(50 * MS);
    s.new_epoch(|m| {
        for o in 0..5 {
            m.features.insert(
                o,
                messages::link_feature_mask(true) | messages::link_feature_mask(false),
            );
        }
    });
    s.create_pool_ec_opt(POOL, K as u32, M as u32, C as u32, true, 1);
    s.run_for(2000 * MS);
    s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(POOL));
    s
}

fn pg() -> denc::types::PgT {
    denc::types::PgT::new(POOL, 0)
}

fn active(s: &Sim) -> bool {
    let lead = s.lead_spg(POOL, 0);
    let acting = s.acting_of(pg());
    s.pg(s.primary_of(pg()), lead)
        .is_some_and(|p| p.is_primary() && p.is_active() && p.acting() == acting.as_slice())
}

fn settle(s: &mut Sim) {
    s.run_until(180_000 * MS, "pool clean", |s| s.pool_clean(POOL));
    s.run_for(1000 * MS);
}

fn payload(seed: u64, len: u64) -> Vec<u8> {
    (0..len)
        .map(|j| (((j * 7) + seed * 13) % 251) as u8 | 1)
        .collect()
}

fn link_val() -> Vec<u8> {
    vec![0x4c; 40]
}

fn ss(n: u64, raw: u64) -> u64 {
    ec::geom::opt_shard_size(n, K * C, C, K as u32, raw as u32)
}

fn omap_of(name: &str) -> BTreeMap<Vec<u8>, Vec<u8>> {
    (0..KEYS)
        .map(|i| {
            (
                format!("{name}-key-{i:06}").into_bytes(),
                format!("value-{i:06}-{name}").into_bytes(),
            )
        })
        .collect()
}

#[derive(Clone)]
enum Op {
    Data(Vec<u8>),
    Attr(&'static str, Vec<u8>),
    Omap(BTreeMap<Vec<u8>, Vec<u8>>),
}

/// A write as the op layer builds it: the ops, then the object info (`FLAG_OMAP` when the object has omap).
fn write(s: &mut Sim, name: &str, ops: &[Op], size: u64, omap: bool) {
    let lead = s.lead_spg(POOL, 0);
    let osd = s.primary_of(lead.pgid);
    let soid = hobj(POOL, name);
    let version = s.pg(osd, lead).unwrap().next_version();
    let prior =
        peering::PgStoreOps::object_version(&s.nodes[&osd].store, lead, &soid).unwrap_or_default();
    let mut t = Transaction::new();
    let cx = t.coll(&CollT::Pg(lead));
    let ox = t.obj(&Ghobject::head(soid.clone(), lead.shard));
    t.push(cx, TxnOp::Touch { oid: ox });
    for op in ops {
        match op {
            Op::Data(d) => t.push(
                cx,
                TxnOp::Write {
                    oid: ox,
                    off: 0,
                    data: replwire::Data::new(d),
                },
            ),
            Op::Attr(k, v) => t.push(
                cx,
                TxnOp::SetAttr {
                    oid: ox,
                    name: k.as_bytes(),
                    value: v,
                },
            ),
            Op::Omap(kv) => t.push(
                cx,
                TxnOp::OmapSetKeys {
                    oid: ox,
                    pairs: kv
                        .iter()
                        .map(|(k, v)| (k.as_slice(), v.as_slice()))
                        .collect(),
                },
            ),
        }
    }
    let oi = denc::to_vec(&ObjectInfo {
        soid: soid.clone(),
        version,
        prior_version: prior,
        size,
        user_version: version.version,
        flags: if omap { flag::OMAP } else { 0 },
        ..Default::default()
    })
    .unwrap();
    t.push(
        cx,
        TxnOp::SetAttr {
            oid: ox,
            name: b"_",
            value: &oi,
        },
    );
    let req = WriteReq {
        entries: vec![WriteEntry {
            op: pgwire::LogOp::MODIFY,
            soid,
            user_version: version.version,
            mtime: Default::default(),
            snaps: vec![],
            return_code: 0,
            op_returns: vec![],
            prior: None,
        }],
        txn_data: t.encode_v9().unwrap().into(),
        ..Default::default()
    };
    let tid = s.submit_raw(POOL, 0, req).expect("accepted");
    s.wait_writes(&[tid], lead);
}

fn snapset() -> Op {
    Op::Attr(
        "snapset",
        denc::to_vec(&replwire::SnapSet::default()).unwrap(),
    )
}

/// `name`: data of `size`, a user attr, the snapset and `KEYS` omap entries.
fn put(s: &mut Sim, name: &str, size: u64) {
    write(
        s,
        name,
        &[
            Op::Data(payload(size, size)),
            Op::Attr("_u", b"user".to_vec()),
            snapset(),
            Op::Omap(omap_of(name)),
        ],
        size,
        true,
    );
}

/// CONVERT: the link attr and the object info only.
fn convert(s: &mut Sim, name: &str, size: u64) {
    write(s, name, &[Op::Attr(LINK, link_val())], size, true);
}

/// Writes of other objects: the logs trim past a down OSD (it is backfilled).
fn fillers(s: &mut Sim) {
    for i in 0..40 {
        write(
            s,
            &format!("f{i}"),
            &[Op::Data(payload(i, 100)), snapset()],
            100,
            false,
        );
    }
    s.run_for(300 * MS);
}

fn raw_of(s: &Sim, osd: i32) -> u64 {
    s.spg_on(osd, POOL, 0).shard.0 as u64
}

fn shard_obj(s: &Sim, osd: i32, name: &str) -> Option<peering::store::MemObj> {
    let spg = s.spg_on(osd, POOL, 0);
    s.nodes[&osd].store.objects(spg).remove(&hobj(POOL, name))
}

/// Change `name` in `osd`'s store (the OSD is down).
fn tamper(s: &mut Sim, osd: i32, name: &str, f: impl FnOnce(&mut Option<peering::store::MemObj>)) {
    // the OSD is down: its shard is the one its store holds, not its (vacated) acting position
    let pgs = &mut s.nodes.get_mut(&osd).unwrap().store.pgs;
    let spg = *pgs.keys().find(|k| k.pgid == pg()).expect("pg on the osd");
    let objs = &mut pgs.get_mut(&spg).unwrap().objects;
    let h = hobj(POOL, name);
    let mut o = objs.remove(&h);
    f(&mut o);
    if let Some(o) = o {
        objs.insert(h, o);
    }
}

fn pushes_to(s: &Sim, to: i32, name: &str) -> Vec<replwire::PushOp> {
    s.captured
        .iter()
        .filter_map(|(_, t, b)| match b {
            Body::Repl(ReplMsg::Push(m)) if *t == to => Some(m.pushes.clone()),
            _ => None,
        })
        .flatten()
        .filter(|o| o.soid == hobj(POOL, name) && o.version != Default::default())
        .collect()
}

/// Omap keys and bytes of every push to `to` since capture started.
fn omap_pushed(s: &Sim, to: i32) -> (usize, usize) {
    let mut n = (0, 0);
    for (_, t, b) in &s.captured {
        if let Body::Repl(ReplMsg::Push(m)) = b
            && *t == to
        {
            for p in &m.pushes {
                n.0 += p.omap_entries.len();
                n.1 += p.omap_header.len()
                    + p.omap_entries
                        .iter()
                        .map(|(k, v)| k.len() + v.len())
                        .sum::<usize>();
            }
        }
    }
    n
}

fn is_punch(p: &replwire::PushOp) -> bool {
    p.attrset.keys().map(|k| k.as_slice()).eq([PUNCH])
}

fn assert_punch_only(p: &replwire::PushOp, raw: u64, size: u64) {
    assert!(is_punch(p), "{p:?}");
    assert_eq!(p.attrset[PUNCH], link_val());
    assert!(p.data.is_empty() && p.data_included.is_empty());
    assert!(p.omap_entries.is_empty() && p.omap_header.is_empty());
    assert!(p.before_progress.first && p.after_progress.is_complete());
    assert_eq!(p.after_progress.data_recovered_to, ss(size, raw));
}

fn no_data_read(s: &Sim, name: &str) {
    let h = hobj(POOL, name);
    for (_, to, b) in &s.captured {
        if let Body::Ec(ecwire::EcMsg::Read(m)) = b {
            assert!(
                !m.op.to_read.contains_key(&h),
                "{name}: data read sent to osd.{to}"
            );
        }
    }
}

/// `osd` holds `name` (logical `size`) as a punched link: one hole of its shard size, the link, `_`; a primary-capable
/// shard also the user attr, the snapset and the whole omap; the nonprimary shard no omap. A zero-size shard: no link,
/// no data.
fn punched_shard(s: &Sim, osd: i32, name: &str, size: u64) {
    let raw = raw_of(s, osd);
    let o = shard_obj(s, osd, name).unwrap_or_else(|| panic!("osd.{osd} has {name}"));
    let n = ss(size, raw) as usize;
    if n == 0 {
        assert!(o.data.is_empty() && !o.xattrs.contains_key(LINK.as_bytes()));
        return;
    }
    assert_eq!(
        o.xattrs.get(LINK.as_bytes()),
        Some(&link_val()),
        "osd.{osd} raw {raw} {name}: link"
    );
    assert!(
        o.data.len() == n && o.data.iter().all(|b| *b == 0),
        "osd.{osd} raw {raw} {name}: hole of {n} (len {})",
        o.data.len()
    );
    if raw == 1 {
        let keys: Vec<&[u8]> = o.xattrs.keys().map(|k| k.as_slice()).collect();
        assert_eq!(
            keys,
            vec![b"_".as_slice(), LINK.as_bytes()],
            "osd.{osd}: NP attrs"
        );
        assert!(o.omap.is_empty(), "osd.{osd}: NP omap");
    } else {
        assert_eq!(o.xattrs.get(b"_u".as_slice()), Some(&b"user".to_vec()));
        assert!(o.xattrs.contains_key(b"snapset".as_slice()));
        assert!(o.omap == omap_of(name), "osd.{osd} raw {raw} {name}: omap");
    }
    assert!(!o.xattrs.contains_key(PUNCH), "the marker is never stored");
}

fn punched_everywhere(s: &Sim, name: &str, size: u64) {
    for osd in s.acting_of(pg()) {
        punched_shard(s, osd, name, size);
    }
}

fn request_scrub(s: &mut Sim) -> u64 {
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(pg());
    let n = s.pg(prim, lead).unwrap().scrub_counts().0;
    s.call(prim, |set, now, st| {
        set.request_scrub(now, lead, true, false, st)
    });
    n
}

/// Deep scrub to its end: `(scrub errors, inconsistent objects)`.
fn deep_scrub(s: &mut Sim) -> (i64, usize) {
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(pg());
    let want = request_scrub(s) + 1;
    s.run_until(60_000 * MS, "scrub finished", move |s| {
        let p = s.pg(prim, lead).unwrap();
        p.scrub_counts().0 >= want && !p.scrub_running() && p.is_clean()
    });
    s.run_for(300 * MS);
    let p = s.pg(prim, lead).unwrap();
    (
        p.info().stats.stats.sum.num_scrub_errors,
        p.scrub_inconsistent().len(),
    )
}

fn backfilled(s: &Sim, victim: i32) -> bool {
    s.captured
        .iter()
        .any(|(_, t, b)| *t == victim && matches!(b, Body::Repl(ReplMsg::Scan(_))))
}

/// `names` (BIG) and `z` (SMALL) are linked; `victim` (acting position `pos`) goes down holding unpunched copies, the
/// logs trim past it.
fn linked_then_down(seed: u64, pos: usize, names: &[&str], scan_max: usize) -> (Sim, i32) {
    let mut s = cluster(seed, scan_max);
    for n in names {
        put(&mut s, n, BIG);
    }
    put(&mut s, "z", SMALL);
    for n in names {
        convert(&mut s, n, BIG);
    }
    convert(&mut s, "z", SMALL);
    let victim = s.acting_of(pg())[pos];
    s.kill(victim);
    s.run_until(60_000 * MS, "active without it", active);
    // the victim's copies as before rule P (its log will be replaced without the walk that would punch them)
    for n in names.iter().copied().chain(["z"]) {
        tamper(&mut s, victim, n, |o| {
            if let Some(o) = o.as_mut() {
                o.data.fill(0x5a);
            }
        });
    }
    fillers(&mut s);
    (s, victim)
}

/// Equal-version backfill to a primary-capable parity shard and to the nonprimary shard: one punch-only push per link
/// (none for the zero-size shard), no omap byte, no data read; the target ends punched with omap and attrs; scrub clean.
#[test]
fn equal_version_backfill_sends_punch_only() {
    for (seed, pos) in [(501u64, 3usize), (502, 1), (503, 2)] {
        let (mut s, victim) = linked_then_down(seed, pos, &["a", "b"], 512);
        s.capture = true;
        s.captured.clear();
        s.restart(victim);
        settle(&mut s);
        assert!(backfilled(&s, victim), "backfilled, not log-recovered");
        let raw = raw_of(&s, victim);
        for n in ["a", "b"] {
            no_data_read(&s, n);
            let ps = pushes_to(&s, victim, n);
            assert_eq!(ps.len(), 1, "{n}: one push {ps:?}");
            assert_punch_only(&ps[0], raw, BIG);
        }
        let zs = pushes_to(&s, victim, "z");
        if ss(SMALL, raw) == 0 {
            // the CONVERT did not write the zero-size shard (its shard version lags): a plain push without link or omap
            assert!(
                zs.iter().all(|p| !is_punch(p)
                    && !p.attrset.contains_key(LINK.as_bytes())
                    && p.omap_entries.is_empty()),
                "{zs:?}"
            );
        } else {
            assert_eq!(zs.len(), 1);
            assert_punch_only(&zs[0], raw, SMALL);
        }
        assert_eq!(omap_pushed(&s, victim), (0, 0), "no omap pushed");
        for n in ["a", "b"] {
            punched_everywhere(&s, n, BIG);
        }
        punched_everywhere(&s, "z", SMALL);
        assert_eq!(deep_scrub(&mut s), (0, 0));
    }
}

/// Target copies that do not match: no link attr and another link (punch-only refused: the target drops its copy, the
/// backfill restarts and sends it in full), a stale version and a missing copy (full push at once). Every object ends
/// punched with its omap and attrs; scrub clean.
#[test]
fn mismatched_target_copies_get_full_pushes() {
    let names = ["dl", "cl", "st", "gn", "ok"];
    let (mut s, victim) = linked_then_down(511, 3, &names, 512);
    // stale: one more write (the link stays) while the victim is down
    write(&mut s, "st", &[Op::Attr("_u", b"user".to_vec())], BIG, true);
    tamper(&mut s, victim, "dl", |o| {
        o.as_mut().unwrap().xattrs.remove(LINK.as_bytes());
    });
    tamper(&mut s, victim, "cl", |o| {
        o.as_mut()
            .unwrap()
            .xattrs
            .insert(LINK.as_bytes().to_vec(), vec![0x4d; 40]);
    });
    tamper(&mut s, victim, "gn", |o| *o = None);
    s.capture = true;
    s.captured.clear();
    s.restart(victim);
    settle(&mut s);
    assert!(backfilled(&s, victim));
    let raw = raw_of(&s, victim);
    for n in ["dl", "cl"] {
        let ps = pushes_to(&s, victim, n);
        assert!(ps.len() >= 2, "{n}: punch-only, then full {ps:?}");
        assert_punch_only(&ps[0], raw, BIG);
        let full: Vec<_> = ps.iter().filter(|p| !is_punch(p)).collect();
        assert!(
            full[0].attrset.get(LINK.as_bytes()) == Some(&link_val())
                && full.iter().map(|p| p.omap_entries.len()).sum::<usize>() == KEYS,
            "{n}: full push with the link and the omap"
        );
    }
    for n in ["st", "gn"] {
        // full at once (a restarted backfill may then meet the pushed copy at equal version: punch-only)
        let ps = pushes_to(&s, victim, n);
        assert!(!ps.is_empty() && !is_punch(&ps[0]), "{n}: full push {ps:?}");
        let keys: usize = ps.iter().map(|p| p.omap_entries.len()).sum();
        assert!(keys >= KEYS, "{n}: omap pushed ({keys})");
    }
    let ok = pushes_to(&s, victim, "ok");
    assert!(ok.iter().all(is_punch) && !ok.is_empty(), "{ok:?}");
    for n in names {
        no_data_read(&s, n);
        punched_everywhere(&s, n, BIG);
    }
    assert_eq!(deep_scrub(&mut s), (0, 0));
}

/// The target dies in the middle of an equal-version backfill (small scan batches) and comes back: the backfill
/// converges, every link punched with its omap; scrub clean.
#[test]
fn an_interrupted_equal_version_backfill_converges() {
    let names: Vec<String> = (0..12).map(|i| format!("l{i:02}")).collect();
    let refs: Vec<&str> = names.iter().map(|n| n.as_str()).collect();
    for (seed, pos) in [(531u64, 3usize), (532, 1)] {
        let (mut s, victim) = linked_then_down(seed, pos, &refs, 4);
        s.capture = true;
        s.captured.clear();
        s.restart(victim);
        s.run_until(120_000 * MS, "first punch-only push", |s| {
            s.captured.iter().any(|(_, t, b)| {
                *t == victim
                    && matches!(b, Body::Repl(ReplMsg::Push(m)) if m.pushes.iter().any(is_punch))
            })
        });
        s.kill(victim);
        s.run_until(60_000 * MS, "active without it", active);
        s.run_for(500 * MS);
        s.restart(victim);
        settle(&mut s);
        for n in &refs {
            no_data_read(&s, n);
            punched_everywhere(&s, n, BIG);
        }
        punched_everywhere(&s, "z", SMALL);
        assert_eq!(omap_pushed(&s, victim), (0, 0), "no omap pushed");
        assert_eq!(deep_scrub(&mut s), (0, 0));
    }
}
