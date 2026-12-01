// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Offline store maintenance (doc/ops/croit-flashstore-tool.md): `fsck [--deep]`, `repair [--deep]`, `sizes`, `expand`,
//! `free`, `upgrade` (adr 0611). Device: `--dev SPEC`, `--id N [--cluster C]` or `--data-path DIR` (the OSD data dir). OFFLINE like
//! `objectstore`: exit 3 while the OSD runs / holds the device. Exit: 0 ok, 1 error / inconsistencies, 2 usage, 3 refused.
//! Identity / device info: `inspect` (lifecycle.rs). No BlueStore label emulation (review 2026-10-12-not-a-clone).
use crate::objectstore::{Resolved, Selection, osd_running, resolve_dev, validate_device};
use crate::{flag, usage_err};
use nvme::any::{AnyCtrl, DevSpec};
use osd::nvmestore;
use outfmt::Format;
use serde_json::json;
use store::BLK;
use store::dev::MonoClock;

/// A store command failed after argument parsing: a caller of a JSON format gets the command's own failure document on
/// stdout (its success layout plus `ok:false` and `error`, never an empty stream), a human always the stderr line, and
/// the command's unchanged exit code. `doc` is that layout; `terminal` names the closing record of a record stream
/// (`jsonl`), whose value is always `result` (`event` for `upgrade`, `type` for `wal-inspect`), so the last line of a
/// refused stream is the same record kind a successful one ends with.
pub(crate) fn fail_doc(
    f: Format,
    m: &str,
    code: i32,
    mut doc: serde_json::Value,
    terminal: Option<&str>,
) -> i32 {
    doc["ok"] = json!(false);
    doc["error"] = json!(m);
    if f.is_json() {
        if f == Format::Jsonl
            && let Some(k) = terminal
        {
            doc[k] = json!("result");
        }
        println!("{}", f.doc(&doc));
    }
    eprintln!("croit-flashstore-tool: {m}");
    code
}

/// The target a command names, for the failure document of a `device()` prologue that failed before it resolved the
/// spec (`--dev` spec, OSD dir, or the OSD the id selects).
pub(crate) fn device_label(a: &[String]) -> String {
    crate::arg(a, "--dev")
        .or_else(|| crate::arg(a, "--data-path"))
        .or_else(|| crate::arg(a, "--id").map(|id| format!("osd.{id}")))
        .unwrap_or_default()
}

/// `--accept-wal-loss`: adr 0021 am. 9, DATA LOSS override.
fn accept_wal_loss(a: &[String]) {
    if flag(a, "--accept-wal-loss") {
        store::wal::set_accept_wal_loss(true);
    }
}

/// The OSD the command names: the device spec, the OSD dir, the data dir path the store's build record lives in
/// (adr 0788) and how the store was selected.
struct Target {
    spec: String,
    dir: Option<osddir::OsdDir>,
    path: Option<std::path::PathBuf>,
    selection: Selection,
}

/// Resolve the device spec, refuse while the OSD runs. An error carries the message and the exit code (2 usage,
/// 3 refused); the caller prints it with [`fail_doc`].
fn target(a: &[String]) -> Result<Target, (String, i32)> {
    let Resolved {
        spec,
        dir: who,
        path,
        selection,
    } = resolve_dev(a).map_err(|e| {
        let code = if e.starts_with("refused:") { 3 } else { 2 };
        (e, code)
    })?;
    if let Some((d, asok)) = &who
        && osd_running(asok)
    {
        let id = d.whoami;
        return Err((
            format!(
                "osd.{id} is running (admin socket {asok} answers): stop it first (systemctl stop croit-flashstore-osd@{id})"
            ),
            3,
        ));
    }
    Ok(Target {
        spec,
        dir: who.map(|(d, _)| d),
        path,
        selection,
    })
}

/// Open the device alone (SPDK env, exclusive file lock / PCI claim).
fn open(spec: &str) -> Result<AnyCtrl, (String, i32)> {
    let d = DevSpec::parse(spec).map_err(|e| (e, 2))?;
    crate::devopen::open(&d, false, crate::devopen::MOUNT_HUGEPAGES_MB)
        .map_err(|e| (format!("{spec}: {e}"), e.exit_code()))
}

/// `target` + `open` (and `validate_device`), the common prologue of the offline store commands: a store the command
/// names through its OSD data dir must be one this build wrote (`enforce_build`, adr 0788); a bare `--dev` carries no
/// record to compare.
pub(crate) fn device(a: &[String]) -> Result<(String, AnyCtrl), (String, i32)> {
    let (target, ctrl) = open_target(a)?;
    Ok((target.spec, ctrl))
}

fn open_target(a: &[String]) -> Result<(Target, AnyCtrl), (String, i32)> {
    let t = target(a)?;
    let c = open(&t.spec)?;
    validate_device(&c, t.dir.as_ref(), t.selection)?;
    crate::devopen::enforce_build(t.path.as_deref(), a)?;
    Ok((t, c))
}

// ------------------------------------------------------------------------------------------ fsck / repair

/// Problem lines `fsck`/`repair` print: the first [`PROBLEM_LINES`] in full, then one line for the rest (the verdict
/// counts every problem, so a truncated listing must say how many it dropped).
const PROBLEM_LINES: usize = 50;

fn problem_lines(errs: &[String]) -> Vec<String> {
    let mut out: Vec<String> = errs
        .iter()
        .take(PROBLEM_LINES)
        .map(|e| format!("fsck: {e}"))
        .collect();
    if errs.len() > PROBLEM_LINES {
        out.push(format!("fsck: {} more", errs.len() - PROBLEM_LINES));
    }
    out
}

/// Checkpointed state of every shard (no mount, no replay) then the object layer of the mounted store.
/// Returns the number of problems found.
fn check_store<D: store::dev::BlockDev>(
    ctrl: &AnyCtrl,
    st: &mut store::obj::Store<D, MonoClock>,
    key: Option<&store::encrypt::RootSecret>,
    deep: bool,
) -> Result<usize, String> {
    let mut errs: Vec<String> = Vec::new();
    {
        let mut d = ctrl.open_queue().map_err(|e| e.to_string())?;
        let mut clk = MonoClock::default();
        let refs: store::fsck::RefFn<'_> = &store::obj::onode::fsck_refs;
        let result = match key {
            Some(key) => store::fsck::fsck_encrypted(d, &mut clk, key, Some(refs)),
            None => store::fsck::fsck(&mut d, &mut clk, Some(refs)),
        };
        if let Err(e) = result {
            errs.push(format!("checkpointed state: {e}"));
        }
    }
    match st.check(deep) {
        Ok(r) => errs.extend(r.errors.iter().map(|e| format!("object layer: {e:?}"))),
        Err(e) => errs.push(format!("object layer check failed: {e}")),
    }
    for l in problem_lines(&errs) {
        eprintln!("{l}");
    }
    Ok(errs.len())
}

/// `wal_tail_dropped` reports device read errors that cut replay without an acknowledgement witness (ADR 0828).
/// The rows are informational for this command.
fn verdict(what: &str, n: usize, stats: &[store::wal::ReplayStats], f: Format) -> i32 {
    let dropped = || stats.iter().filter_map(|s| s.tail_dropped.as_ref());
    if f.is_json() {
        let tails: Vec<_> = dropped()
            .map(|t| {
                json!({"shard": t.shard, "first_lsn": t.first_lsn, "last_lsn": t.last_lsn, "txns": t.txns,
                    "block": t.blk, "reason": t.reason})
            })
            .collect();
        println!(
            "{}",
            f.doc(&json!({"command": what, "errors": n, "ok": n == 0, "wal_tail_dropped": tails}))
        );
        return i32::from(n != 0);
    }
    for t in dropped() {
        println!("{what}: WAL tail dropped: shard {}: {t}", t.shard);
    }
    if n == 0 {
        println!("{what} success");
    } else {
        println!("{what} found {n} error(s)");
    }
    i32::from(n != 0)
}

/// `fsck [--deep] [--md5] [--accept-wal-loss]`: read-only mount (WAL replay, checkpoint and a `--accept-wal-loss`
/// cut stay in memory: the device is never written), check. `--deep` verifies every block checksum. `--md5` (lab)
/// also prints `pgid object md5` per object. `repair` is the command that makes a replay (or a cut) durable.
pub fn fsck(a: &[String], f: Format) -> i32 {
    accept_wal_loss(a);
    if f.is_json() && flag(a, "--md5") {
        return usage_err("--md5 prints plain lines: use --format plain");
    }
    let run = || {
        let (t, ctrl) = open_target(a)?;
        let sb = crate::devopen::read_sb_head(&ctrl)
            .map_err(|e| (format!("mount (read-only): {e}"), 1))?;
        let key = crate::devopen::offline_store_key(a, &sb, t.path.as_deref().zip(t.dir.as_ref()))?;
        match key {
            Some(key) => fsck_mounted(
                a,
                &ctrl,
                nvmestore::mount_dev_read_only_encrypted(&ctrl, key.clone(), false),
                Some(&key),
            ),
            None => fsck_mounted(a, &ctrl, nvmestore::mount_dev_read_only(&ctrl), None),
        }
    };
    match run() {
        Ok((n, stats)) => verdict("fsck", n, &stats, f),
        Err((m, c)) => fail_doc(f, &m, c, json!({"command": "fsck", "errors": 1}), None),
    }
}

fn fsck_mounted<D: store::dev::BlockDev>(
    a: &[String],
    ctrl: &AnyCtrl,
    mounted: Result<Mounted<D>, String>,
    key: Option<&store::encrypt::RootSecret>,
) -> Result<(usize, Vec<store::wal::ReplayStats>), (String, i32)> {
    let (mut st, stats) = mounted.map_err(|e| (format!("mount (read-only): {e}"), 1))?;
    let n = check_store(ctrl, &mut st, key, flag(a, "--deep")).map_err(|e| (e, 1))?;
    if flag(a, "--md5") {
        md5_listing(st);
    }
    Ok((n, stats))
}

#[cfg(feature = "lab")]
fn md5_listing<D: store::dev::BlockDev>(st: store::obj::Store<D, MonoClock>) {
    use peering::PgStoreOps;
    let ad = storeadapt::StoreAdapter::from_shared(std::rc::Rc::new(std::cell::RefCell::new(st)));
    for s in &ad.list_pgs() {
        for (h, o) in ad.objects(*s) {
            println!(
                "{} {} {}",
                s.pgid,
                String::from_utf8_lossy(&h.oid),
                md5_hex(&o.data)
            );
        }
    }
}

/// The lowercase hex MD5 of one object's bytes: the RFC 1321 output form, 32 digits.
#[cfg(feature = "lab")]
fn md5_hex(data: &[u8]) -> String {
    use md5::Digest;
    hashsum::hex(&md5::Md5::digest(data))
}
#[cfg(not(feature = "lab"))]
fn md5_listing<D: store::dev::BlockDev>(_st: store::obj::Store<D, MonoClock>) {
    eprintln!("--md5 needs the lab build");
}

/// `repair [--deep] [--accept-wal-loss]`: [`store::obj::Store::repair`] (leaked blocks freed, usage counters rewritten
/// from a recount, immutable-data false frees allocated, shared counts rebuilt, exclusive aliases copied;
/// false-free metadata cells allocated by the repair mount's checkpoint; structural/checksum damage refused). The
/// whole repair runs first on a read-only mount (memory overlay, [`osd::nvmestore::mount_dev_repair_preview`]): only
/// a clean dry pass mounts the device writable (replay, checkpoint, superblock heal) and repeats it. JSON `{"command","ok","errors","refused","before",
/// "actions","after","wal_tail_dropped"}`. Exit 0 = clean after repair, 1 = error / incomplete, 3 = refused (nothing
/// written).
pub fn repair(a: &[String], f: Format) -> i32 {
    accept_wal_loss(a);
    let (t, ctrl) = match open_target(a) {
        Ok(x) => x,
        Err((m, c)) => return fail_doc(f, &m, c, json!({"command": "repair", "errors": 1}), None),
    };
    let run = || -> Result<_, (String, i32)> {
        // an external omap engine (RocksDB) is never opened by repair: refused from the superblock alone
        let sb =
            crate::devopen::read_sb_head(&ctrl).map_err(|e| (format!("superblock: {e}"), 1))?;
        if let Some(m) = store::obj::refuse_engine(sb.features) {
            let report = store::obj::RepairReport {
                refused: true,
                after: vec![m.into()],
                ..Default::default()
            };
            return Ok((report, Vec::new()));
        }
        let key = crate::devopen::offline_store_key(a, &sb, t.path.as_deref().zip(t.dir.as_ref()))?;
        let deep = flag(a, "--deep");
        match key {
            Some(key) => {
                let preview = nvmestore::mount_dev_read_only_encrypted(&ctrl, key.clone(), true);
                repair_mounted(deep, preview, || {
                    nvmestore::mount_dev_repair_encrypted(&ctrl, key)
                })
            }
            None => repair_mounted(deep, nvmestore::mount_dev_repair_preview(&ctrl), || {
                nvmestore::mount_dev_repair(&ctrl)
            }),
        }
        .map_err(|e| (e, 1))
    };
    let (r, stats) = match run() {
        Ok(s) => s,
        Err((e, code)) => {
            let error = format!("repair: {e}");
            return fail_doc(
                f,
                &error,
                code,
                json!({"command": "repair", "errors": 1, "refused": code == 3, "before": [],
                    "after": [&error], "actions": [], "wal_tail_dropped": []}),
                None,
            );
        }
    };
    let tails: Vec<_> = stats
        .iter()
        .filter_map(|s| s.tail_dropped.as_ref())
        .map(|t| {
            json!({"shard": t.shard, "first_lsn": t.first_lsn, "last_lsn": t.last_lsn,
            "txns": t.txns, "block": t.blk, "reason": t.reason})
        })
        .collect();
    if f.is_json() {
        println!(
            "{}",
            f.doc(&json!({"command": "repair", "ok": r.after.is_empty(),
            "errors": r.after.len(), "refused": r.refused, "before": r.before,
            "actions": r.actions, "after": r.after, "wal_tail_dropped": tails}))
        );
    } else {
        for e in &r.before {
            println!("before: {e}");
        }
        for a in &r.actions {
            println!("action: {a}");
        }
        for e in &r.after {
            println!("after: {e}");
        }
        println!(
            "repair {}",
            if r.after.is_empty() {
                "success"
            } else {
                "refused / incomplete"
            }
        );
        for t in tails {
            println!("repair: WAL tail dropped: {t}");
        }
    }
    if r.refused {
        3
    } else {
        i32::from(!r.after.is_empty())
    }
}

type Mounted<D> = (
    store::obj::Store<D, MonoClock>,
    Vec<store::wal::ReplayStats>,
);

fn repair_mounted<P: store::dev::BlockDev, D: store::dev::BlockDev>(
    deep: bool,
    preview: Result<Mounted<P>, String>,
    writable: impl FnOnce() -> Result<Mounted<D>, String>,
) -> Result<(store::obj::RepairReport, Vec<store::wal::ReplayStats>), String> {
    // Prove recovery/repair safe on an overlay before mount can checkpoint on real media.
    let mount = store::Mounting::new();
    let (mut preview, preview_stats) = preview?;
    let mut report = preview.repair(&mount, deep).map_err(|e| e.to_string())?;
    drop(preview);
    if report.refused || !report.after.is_empty() {
        report.actions.clear(); // overlay actions never reached the device
        return Ok((report, preview_stats));
    }
    let (mut st, stats) = writable()?;
    let report = st.repair(&mount, deep).map_err(|e| e.to_string())?;
    Ok((report, stats))
}

// ------------------------------------------------------------------------- sizes / expand / free space

fn gib(b: u64) -> String {
    format!("{:.2} GiB", b as f64 / (1u64 << 30) as f64)
}

/// `sizes [--format F]`: device versus store.
pub fn sizes(a: &[String], f: Format) -> i32 {
    let (spec, ctrl) = match device(a) {
        Ok(x) => x,
        Err((m, c)) => return fail_doc(f, &m, c, json!({"command": "sizes", "errors": 1}), None),
    };
    let mut d = match ctrl.open_queue() {
        Ok(d) => d,
        Err(e) => return fail_doc(f, &e, 1, json!({"command": "sizes", "errors": 1}), None),
    };
    let s = match store::layout::sizes(&mut d, &mut MonoClock::default()) {
        Ok(s) => s,
        Err(e) => {
            return fail_doc(
                f,
                &format!("no croit-flashstore-osd store on the device: {e}"),
                1,
                json!({"command": "sizes", "errors": 1}),
                None,
            );
        }
    };
    let v = json!({"dev": spec, "ok": true, "device_size": s.device_bytes, "store_size": s.store_bytes,
        "managed_size": s.managed_bytes, "data_capacity": s.data_bytes, "shards": s.shards,
        "expansions": s.expansions, "expandable": s.expandable_per_shard * u64::from(s.shards)});
    if f.is_json() {
        println!("{}", f.doc(&v));
    } else {
        println!(
            "{}: device size {} ({:#x}), store size {} ({:#x}), data capacity {}, {} shards, {} expansion(s)",
            spec,
            gib(s.device_bytes),
            s.device_bytes,
            gib(s.store_bytes),
            s.store_bytes,
            gib(s.data_bytes),
            s.shards,
            s.expansions
        );
        if s.expandable_per_shard > 0 {
            println!(
                "device grew: `expand` adds {} per shard ({} in total)",
                gib(s.expandable_per_shard),
                gib(s.expandable_per_shard * u64::from(s.shards))
            );
        }
    }
    0
}

/// `expand [--format F]`: the device (namespace) grew since mkfs: give every shard a share.
pub fn expand(a: &[String], f: Format) -> i32 {
    let (spec, ctrl) = match device(a) {
        Ok(x) => x,
        Err((m, c)) => return fail_doc(f, &m, c, json!({"command": "expand", "errors": 1}), None),
    };
    let mut d = match ctrl.open_queue() {
        Ok(d) => d,
        Err(e) => return fail_doc(f, &e, 1, json!({"command": "expand", "errors": 1}), None),
    };
    let r = match store::layout::expand(&mut d, &mut MonoClock::default()) {
        Ok(r) => r,
        Err(e) => {
            return fail_doc(
                f,
                &format!("expand: {e}"),
                1,
                json!({"command": "expand", "errors": 1}),
                None,
            );
        }
    };
    let v = match &r {
        Some(r) => {
            json!({"dev": spec, "ok": true, "expanded": true, "old_size": r.old_bytes,
            "new_size": r.new_bytes, "per_shard": r.per_shard_bytes, "expansions": r.generations})
        }
        None => json!({"dev": spec, "ok": true, "expanded": false}),
    };
    if f.is_json() {
        println!("{}", f.doc(&v));
    } else if let Some(r) = r {
        println!(
            "expand: {} -> {} (+{} per shard, expansion {})",
            gib(r.old_bytes),
            gib(r.new_bytes),
            gib(r.per_shard_bytes),
            r.generations
        );
    } else {
        println!("expand: nothing to do (the device did not grow by one 16 MiB unit per shard)");
    }
    0
}

/// `free [--extents] [--format F]`: free space of the data allocators (reserved/held count as used): bytes, extent count,
/// largest extent, fragmentation (score: 0 = one run .. 1 = all single blocks; rating: share of free space not in
/// large runs). `--extents` adds `[offset, length]` byte pairs (device offsets; plain: one `offset length` line each). Online: tell `bluestore allocator ...`.
/// Read-only mount (like `fsck`): the command only reads allocator state, so it must not replay/heal/checkpoint a device.
pub fn free(a: &[String], f: Format) -> i32 {
    let (spec, ctrl) = match device(a) {
        Ok(x) => x,
        Err((m, c)) => return fail_doc(f, &m, c, json!({"command": "free", "errors": 1}), None),
    };
    let st = match osd::nvmestore::mount_dev_read_only(&ctrl) {
        Ok(s) => s.0,
        Err(e) => {
            return fail_doc(
                f,
                &format!("mount (read-only): {e}"),
                1,
                json!({"command": "free", "errors": 1}),
                None,
            );
        }
    };
    let ext = st.free_extents();
    let b = BLK as u64;
    let bytes: u64 = ext.iter().map(|e| e.1 * b).sum();
    let largest = ext.iter().map(|e| e.1 * b).max().unwrap_or(0);
    let (score, rating) = (
        store::report::fragmentation_score(&ext),
        store::report::fragmentation_rating(&ext),
    );
    let mut v = json!({"dev": spec, "ok": true, "free_bytes": bytes, "extents": ext.len(), "largest_extent": largest,
        "fragmentation_score": score, "fragmentation_rating": rating});
    if flag(a, "--extents") {
        v["extent_list"] = ext.iter().map(|e| json!([e.0 * b, e.1 * b])).collect();
    }
    if f.is_json() {
        println!("{}", f.doc(&v));
    } else {
        println!(
            "{spec}: free {} in {} extent(s), largest {}, fragmentation score {score:.4}, rating {rating:.4}",
            gib(bytes),
            ext.len(),
            gib(largest)
        );
        if flag(a, "--extents") {
            for e in &ext {
                println!("{} {}", e.0 * b, e.1 * b);
            }
        }
    }
    0
}

// ------------------------------------------------------------------------------------------ upgrade

fn upgrade_event(e: &store::upgrade::Event) -> serde_json::Value {
    use store::upgrade::Event as E;
    match e {
        E::Plan { steps, resume } => json!({"event": "plan", "steps": steps, "resume": resume}),
        E::Survey {
            shard,
            entries,
            bytes,
            avail_bytes,
        } => json!({"event": "survey", "shard": shard, "entries": entries, "bytes": bytes,
            "avail_bytes": avail_bytes}),
        E::Mark { step } => json!({"event": "mark", "step": step}),
        E::Progress {
            step,
            shard,
            entries,
            entries_total,
            bytes,
            bytes_total,
        } => json!({"event": "progress", "step": step, "shard": shard, "entries": entries,
            "entries_total": entries_total, "bytes": bytes, "bytes_total": bytes_total}),
        E::ShardDone { step, shard } => {
            json!({"event": "shard_done", "step": step, "shard": shard})
        }
        E::Done { step } => json!({"event": "step_done", "step": step}),
    }
}

/// `upgrade [--omap-lsm] [--dry-run]` (adr 0611): run the offline format upgrade steps this build needs (plus the
/// opt-ins), resuming an interrupted one. Exit: 0 done / nothing to do, 1 error, 2 usage, 3 refused (OSD running,
/// device in use), 5 a shard lacks the free space (nothing changed). `--format jsonl` streams the progress events.
pub fn upgrade(a: &[String], f: Format) -> i32 {
    let opts = store::upgrade::Opts {
        omap_lsm: flag(a, "--omap-lsm"),
        dry_run: flag(a, "--dry-run"),
    };
    let (spec, ctrl) = match device(a) {
        Ok(x) => x,
        Err((m, c)) => {
            return fail_doc(
                f,
                &m,
                c,
                json!({"dev": device_label(a), "events": []}),
                Some("event"),
            );
        }
    };
    // No in-place foreign-engine conversion or offline upgrade implementation.
    if let Err(e) = osd::nvmestore::refuse_splinter_read_only(&ctrl) {
        return fail_doc(f, &e, 1, json!({"dev": &spec, "events": []}), Some("event"));
    }
    let mut events = Vec::new();
    let mut ev = |e: &store::upgrade::Event| {
        let v = upgrade_event(e);
        match f {
            Format::Jsonl => println!("{}", f.doc(&v)),
            Format::Plain => println!("upgrade: {}", plain_event(e)),
            _ => events.push(v),
        }
    };
    let rep = match osd::nvmestore::upgrade_dev(&ctrl, opts, &mut ev) {
        Ok(rep) => rep,
        Err(e) => {
            let code = match e {
                store::upgrade::UpgradeError::Space { .. } => 5,
                _ => 1,
            };
            return fail_doc(
                f,
                &format!("upgrade {spec}: {e}"),
                code,
                json!({"dev": &spec, "events": events}),
                Some("event"),
            );
        }
    };
    let mut v = json!({"dev": &spec, "ok": true, "steps": &rep.steps, "resumed": rep.resumed,
        "dry_run": rep.dry_run, "features": &rep.features});
    match f {
        Format::Jsonl => {
            v["event"] = json!("result");
            println!("{}", f.doc(&v));
        }
        Format::Plain if rep.steps.is_empty() => println!("upgrade: {spec} is up to date"),
        Format::Plain if rep.dry_run => println!(
            "upgrade: {spec}: would run {:?} (dry run, nothing changed)",
            rep.steps
        ),
        Format::Plain => println!("upgrade: {spec}: done {:?}", rep.steps),
        _ => {
            v["events"] = json!(events);
            println!("{}", f.doc(&v));
        }
    }
    0
}

fn plain_event(e: &store::upgrade::Event) -> String {
    use store::upgrade::Event as E;
    match e {
        E::Plan { steps, resume } if *resume => format!("resuming {steps:?}"),
        E::Plan { steps, .. } => format!("plan {steps:?}"),
        E::Survey {
            shard,
            entries,
            bytes,
            avail_bytes,
        } => format!(
            "shard {shard}: {entries} omap entries, {} to convert, {} free",
            gib(*bytes),
            gib(*avail_bytes)
        ),
        E::Mark { step } => format!("{step}: started (the OSD stays refused until it finished)"),
        E::Progress {
            step,
            shard,
            entries,
            entries_total,
            ..
        } => format!("{step}: shard {shard}: {entries}/{entries_total} entries"),
        E::ShardDone { step, shard } => format!("{step}: shard {shard} done"),
        E::Done { step } => format!("{step}: done"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(feature = "lab", feature = "mon-std"))]
    #[test]
    fn encrypted_offline_repair_root_usage_counter() {
        use base64::Engine as _;
        use denc::types::{CollT, Ghobject, Hobject, PgT, ShardId, SnapId, SpgT, Uuid};

        let root =
            std::env::temp_dir().join(format!("flashstore-repair-xts-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let dev = root.join("dev.img");
        let bytes = 64 << 20;
        std::fs::File::create(&dev).unwrap().set_len(bytes).unwrap();
        let spec = format!("file:{}", dev.display());
        let dir = root.join("ceph-5");
        let uuid = Uuid([7; 16]);
        let cluster = Uuid([9; 16]);
        osddir::OsdDir {
            whoami: 5,
            osd_uuid: uuid.to_string(),
            cluster_fsid: cluster.to_string(),
            dev: spec.clone(),
            crush_device_class: "nvme".into(),
            keyring: osddir::keyring_text(5, ""),
        }
        .write(&dir)
        .unwrap();
        osddir::write_build(&dir, store::layout::BUILD_ID).unwrap();
        let conf = root.join("ceph.conf");
        std::fs::write(&conf, "[global]\n").unwrap();

        let raw = vec![0x5a; 128];
        let secret =
            crate::lockbox::Secret::new(base64::engine::general_purpose::STANDARD.encode(&raw));
        let key = store::encrypt::RootSecret::new(raw);
        let escrow =
            crate::sed_key::Escrow::new(5, &uuid.to_string(), &cluster.to_string(), None, secret)
                .unwrap();
        let escrow_path = root.join("key.json");
        crate::sed_key::write_escrow_file(&escrow_path, &escrow.to_json().unwrap()).unwrap();
        let args = vec![
            "--data-path".into(),
            dir.display().to_string(),
            "--conf".into(),
            conf.display().to_string(),
            "--escrow".into(),
            escrow_path.display().to_string(),
            "--deep".into(),
        ];
        let pg = CollT::Pg(SpgT {
            pgid: PgT::new(1, 0),
            shard: ShardId::NO_SHARD,
        });
        let oid = Ghobject::new(
            Hobject::new(b"repair-a", SnapId::NOSNAP, 0, 1, b""),
            Ghobject::NO_GEN,
            ShardId::NO_SHARD,
        );
        let data = vec![0x31; 4 * BLK];
        let p = store::layout::MkfsParams {
            shards: 2,
            wal_blocks: 1024,
            align_blocks: 1,
            meta_pct: 4,
            osd_fsid: uuid.0,
            cluster_fsid: cluster.0,
            osd_id: 5,
            allow_volatile_cache: true,
            root_secret: Some(key.clone()),
            ..Default::default()
        };
        let ctrl = open(&spec).unwrap();
        nvmestore::mkfs_dev(&ctrl, &p).unwrap();
        let (mut st, _) = nvmestore::mount_dev_encrypted(&ctrl, key.clone()).unwrap();
        let mount = store::Mounting::for_tests();
        // one shard per transaction: the meta collection and the PG may live on different shards
        let mut meta = store::obj::OTxn::new();
        meta.mkcoll(CollT::Meta);
        st.commit(&mount, &meta).unwrap();
        let mut txn = store::obj::OTxn::new();
        txn.mkcoll(pg).write(pg, &oid, 0, &data);
        st.commit(&mount, &txn).unwrap();
        st.checkpoint(&mount).unwrap();
        drop(st);

        let sb = crate::devopen::read_sb_head(&ctrl).unwrap();
        let derived = store::encrypt::mount_key(&sb, Some(&key)).unwrap().unwrap();
        let mut d = store::dev::EncryptedDev::new(
            ctrl.open_queue().unwrap(),
            store::encrypt::queue_cipher(&derived).unwrap(),
        );
        let mut clk = MonoClock::default();
        let dirs = store::layout::read_dirs(&mut d, &mut clk, &sb).unwrap();
        let mut slot = store::layout::read_root(&mut d, &mut clk, &dirs[0]).unwrap();
        slot.used_blocks += 10;
        slot.meta_pages_used += 10;
        let mut io = store::sio::Sio::new(&mut d, &mut clk);
        for b in [dirs[0].root_a, dirs[0].root_b] {
            io.write_one(b, &slot.encode()).unwrap();
        }
        drop(d);
        let before = std::fs::read(&dev).unwrap();
        let (mut preview, _) =
            nvmestore::mount_dev_read_only_encrypted(&ctrl, key.clone(), true).unwrap();
        let report = preview.repair(&mount, true).unwrap();
        assert!(!report.refused && report.after.is_empty(), "{report:?}");
        assert!(
            report
                .actions
                .iter()
                .any(|s| s.contains("root usage counter")),
            "{report:?}"
        );
        drop(preview);
        drop(ctrl);
        assert!(
            std::fs::read(&dev).unwrap() == before,
            "preview wrote to the device"
        );
        assert_eq!(
            fsck(&args, Format::Plain),
            1,
            "fsck missed the damaged root"
        );
        assert!(
            std::fs::read(&dev).unwrap() == before,
            "fsck wrote to the device"
        );

        assert_eq!(repair(&args, Format::Plain), 0);
        assert_eq!(fsck(&args, Format::Plain), 0);
        let ctrl = open(&spec).unwrap();
        let (mut st, _) = nvmestore::mount_dev_encrypted(&ctrl, key).unwrap();
        assert_eq!(st.read(&pg, &oid, 0, data.len() as u64).unwrap(), data);
        drop(st);
        drop(ctrl);

        let mut degraded_args = args;
        degraded_args.pop(); // --deep is a top-level fsck/repair option
        degraded_args.extend(["--op", "list", "--skip-shard", "1"].map(str::to_owned));
        let repaired = std::fs::read(&dev).unwrap();
        assert_eq!(crate::objectstore::run(&degraded_args), 0);
        assert!(
            std::fs::read(&dev).unwrap() == repaired,
            "degraded mount wrote to the device"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    /// `fsck --md5` prints the RFC 1321 digest as 32 lowercase hex digits, exactly as the
    /// `md5::compute` one-shot API it replaced did (`{:x}` of the 16 digest bytes).
    #[cfg(feature = "lab")]
    #[test]
    fn md5_listing_prints_rfc_1321_lowercase_hex() {
        for (data, digest) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            let text = md5_hex(data.as_bytes());
            assert_eq!(text, digest, "{data:?}");
            assert_eq!(text.len(), 32);
        }
    }

    /// Every problem is counted by the verdict, so a truncated listing says how many lines it dropped.
    #[test]
    fn problem_lines_count_the_suppressed_rest() {
        let errs: Vec<String> = (0..120).map(|i| format!("e{i}")).collect();
        let lines = problem_lines(&errs);
        assert_eq!(lines.len(), PROBLEM_LINES + 1);
        assert_eq!(lines[0], "fsck: e0");
        assert_eq!(lines[PROBLEM_LINES - 1], "fsck: e49");
        assert_eq!(lines[PROBLEM_LINES], "fsck: 70 more");
        // no extra line when nothing is suppressed
        assert_eq!(
            problem_lines(&errs[..3]),
            ["fsck: e0", "fsck: e1", "fsck: e2"]
        );
        assert!(problem_lines(&[]).is_empty());
    }
}
