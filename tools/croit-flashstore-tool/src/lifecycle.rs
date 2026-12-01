// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Production lifecycle commands (adr 0034, doc/ops/deploy.md):
//! `prepare` (mkfs + `osd new` + OSD dir), `activate` (validate, emit run config), `list`, `inspect`.
//! `activate --from-device (--dev SPEC | --all) [--keyring FILE] [--crush-device-class C]` recreates the OSD dir from the device
//! superblock after an OS disk loss (device read-only; a same-identity dir is left untouched, a different
//! identity is refused; the keyring comes from a classic keyring file with the `osd.N` entry, omitted =
//! an auth-none cluster). `list --scan-devices` reports the superblock (osd id/uuid, cluster fsid, format
//! version) of every kernel NVMe namespace, read-only.
//! Exit codes: 0 ok, 1 runtime, 2 usage, 3 precondition/refused, 4 already prepared (no-op).
//! `activate`: 0 = run config emitted, 1 = runtime (incl. a device still not ready after the in-process wait of
//! 30 x 5 s at boot, like ceph-volume), 3 = refused (identity mismatch / foreign store, device held), 78 = the store
//! needs an offline upgrade step or a newer build wrote it (EX_CONFIG, as the daemon), 2 = usage.
//! `list --scan-devices`: 0 = every device scanned, 1 = a device unreadable, 3 = a device held (rows on stdout).
//! `activate --from-device`: 0 = activated, 3 = refused (identity mismatch, no store on `--dev`, device held), 1 = runtime,
//! 78 = the store needs an offline upgrade step or a newer build wrote it (EX_CONFIG, as the single-OSD path; in `--all`
//! it wins over 3 and 1).
//! Human log on stderr, `--format plain|json|json-pretty` (list: also `jsonl`) on stdout (outfmt). Only ever touches the device it is given.
use crate::devopen::StoreEncryption;
use crate::{arg, flag, usage_err};
use cephx::keyring::Keyring;
use nvme::any::{AnyCtrl, DevSpec};
use osddir::{Conf, OsdDir};
use outfmt::Format;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use store::error::StoreError;

fn refuse(m: &str) -> i32 {
    eprintln!("croit-flashstore-tool: refused: {m}");
    3
}

fn out(f: Format, v: &Value, human: impl FnOnce() -> String) {
    if f.is_json() {
        println!("{}", f.doc(v));
    } else {
        println!("{}", human());
    }
}

fn conf_of(a: &[String], cluster: &str) -> Result<Conf, String> {
    Conf::load(&osddir::conf_file(a, cluster)?)
}

/// Host checks for a `spdk:` device: present on the PCI bus and bound to a userspace driver (never a device the
/// kernel owns: that could be a mounted disk). A `kernel:` spec (already resolved by `flashstore_store_backend`, adr 0169)
/// has no PCI claim to check: resolving it proved the controller is on the kernel driver and the node exists.
fn host_check_dev(spec: &str) -> Result<(), String> {
    let pci = match osddir::spec_pci(spec)? {
        Some(p) => p,
        None => return Ok(()), // file: lab device
    };
    if !osddir::pci_exists(pci) {
        return Err(format!("PCI device {pci} not found"));
    }
    match osddir::pci_driver(pci) {
        Some(d) if osddir::is_userspace_driver(&d) => Ok(()),
        Some(d) => Err(format!(
            "{pci} is bound to kernel driver {d:?}; bind it to vfio-pci first (croit-flashstore-prep@<id>.service)"
        )),
        None => Err(format!(
            "{pci} is not bound to vfio-pci/uio (croit-flashstore-prep@<id>.service)"
        )),
    }
}

/// Kernel devices may use ordinary pages; SPDK still requires its hugepage pool.
fn check_hugepages(spec: &str, need: u64, free: u64) -> Result<(), String> {
    if matches!(DevSpec::parse(spec)?, DevSpec::Spdk { .. }) && free < need {
        return Err(format!(
            "hugepages: {free} MB free (unreserved), {need} MB needed (`croit-flashstore-osd check` shows the fix)"
        ));
    }
    Ok(())
}

fn open_ro(spec: &str) -> Result<AnyCtrl, String> {
    let s = DevSpec::parse(spec)?;
    crate::devopen::open(&s, false, crate::devopen::MOUNT_HUGEPAGES_MB).map_err(|e| e.to_string())
}

fn sb_json(sb: &store::layout::Superblock) -> Value {
    let (cipher, key_id) = cipher_fields(Some(&StoreEncryption::of(sb)));
    json!({
        "osd_uuid": denc::types::Uuid(sb.osd_fsid).to_string(),
        "osd_id": sb.osd_id,
        "cluster_fsid": denc::types::Uuid(sb.cluster_fsid).to_string(),
        "lba_size": sb.lba_size, "size_bytes": sb.size_bytes, "shards": sb.shards,
        "plp": sb.plp, "version": sb.version, "mkfs_time": sb.mkfs_time,
        // passthrough DSM probe verdict of the mkfs that wrote the store (null = none stored; adr 0169 am. 8)
        "dsm_verdict": sb.dsm_verdict,
        // the store's at-rest encryption as its plaintext head names it (adr 0763 point 9): null for a plain store
        "cipher": cipher, "key_id": key_id,
    })
}

/// The `cipher` / `key_id` fields of a `list`/`inspect` row: the store's cipher name and key id (hex check value of the
/// derived key) when its plaintext superblock head names them (adr 0763 point 9), else `null` (a plain store, or a
/// probe that did not answer).
fn cipher_fields(enc: Option<&StoreEncryption>) -> (Value, Value) {
    match enc {
        Some(e) => (
            e.cipher.map_or(Value::Null, |c| json!(c)),
            e.key_id.clone().map_or(Value::Null, Value::String),
        ),
        None => (Value::Null, Value::Null),
    }
}

// ---------------------------------------------------------------- prepare

/// Explicit other-engine preparation must not inherit SplinterDB backing flags.
/// With no selector, carry dormant settings: the device may already be SDB, and
/// its persistent identity (not a config default) must decide admission.
#[cfg(feature = "mon-std")]
fn splinter_prepare_args(
    a: &[String],
    opts: &std::collections::BTreeMap<String, String>,
) -> Vec<String> {
    let engine = arg(a, "--omap-engine").or_else(|| opts.get("flashstore_omap_engine").cloned());
    if engine.is_some_and(|e| e != "splinterdb")
        || flag(a, "--omap-lsm")
        || opts
            .get("flashstore_omap_lsm")
            .is_some_and(|v| matches!(v.as_str(), "true" | "1" | "yes"))
    {
        return Vec::new();
    }
    let mut m = Vec::new();
    for (flag, key) in [
        ("--splinterdb-dir", Some("flashstore_store_splinterdb_dir")),
        ("--splinterdb-capacity", None),
        ("--splinterdb-io", Some("flashstore_store_splinterdb_io")),
        (
            "--splinterdb-prefetch-bytes",
            Some("flashstore_store_splinterdb_prefetch_bytes"),
        ),
        (
            "--splinterdb-scan-readahead-pages",
            Some("flashstore_store_splinterdb_scan_readahead_pages"),
        ),
    ] {
        if let Some(value) = arg(a, flag).or_else(|| key.and_then(|k| opts.get(k).cloned())) {
            m.extend([flag.into(), value]);
        }
    }
    if flag(a, "--splinterdb-cache-stats")
        || opts
            .get("flashstore_store_splinterdb_cache_stats")
            .is_some_and(|s| matches!(s.as_str(), "true" | "1" | "yes" | "on"))
    {
        m.push("--splinterdb-cache-stats".into());
    }
    if flag(a, "--splinterdb-no-log") {
        m.push("--splinterdb-no-log".into());
    }
    #[cfg(feature = "lab")]
    if flag(a, "--splinterdb-lab-filesystem") {
        m.push("--splinterdb-lab-filesystem".into());
    }
    m
}

/// The argv of the child `croit-flashstore-osd prepare`: the identity head, then every forwarded flag exactly once.
/// The engine and the SplinterDB backing flags come only from [`splinter_prepare_args`] (which drops them for another
/// engine or lsm) plus the one `--omap-engine` push below; forwarding them a second time would both duplicate them and
/// leak them past that rule.
#[cfg(feature = "mon-std")]
fn prepare_argv(
    a: &[String],
    opts: &std::collections::BTreeMap<String, String>,
    open_dev: &str,
    keyring: &str,
    mon_host: &str,
    class: &str,
    cl: &str,
) -> Vec<String> {
    let mut m: Vec<String> = [
        "--dev",
        open_dev,
        "--keyring",
        keyring,
        "--mon-host",
        mon_host,
        "--crush-device-class",
        class,
        "--cluster",
        cl,
    ]
    .map(String::from)
    .to_vec();
    for k in ["--id", "--osd-uuid", "--entity", "--store-size", "--conf"] {
        if let Some(v) = arg(a, k) {
            m.extend([k.into(), v]);
        }
    }
    m.extend(splinter_prepare_args(a, opts));
    // store_shards (adr 0160): flag > conf `flashstore_store_shards` > the tool default (8); `auto` = the same default
    let shards = arg(a, "--store-shards")
        .or_else(|| arg(a, "--shards"))
        .or_else(|| opts.get("flashstore_store_shards").cloned());
    if let Some(s) = shards {
        m.extend(["--store-shards".into(), s]);
    }
    if let Some(b) = arg(a, "--base-pct").or_else(|| opts.get("flashstore_store_base_pct").cloned())
    {
        m.extend(["--base-pct".into(), b]);
    }
    if let Some(w) = arg(a, "--wal-mib") {
        m.extend(["--wal-mib".into(), w]);
    }
    for k in ["--format-lba4k", "--wipe", "--allow-vwc", "--no-discard"] {
        if flag(a, k) {
            m.push(k.into());
        }
    }
    let legacy_lsm = opts
        .get("flashstore_omap_lsm")
        .map(|v| matches!(v.as_str(), "true" | "1" | "yes"));
    if flag(a, "--omap-lsm") || legacy_lsm == Some(true) {
        m.push("--omap-lsm".into());
    }
    // the omap pile tier (adr 0815, default off): mkfs-only format choice of a tree omap store
    if flag(a, "--omap-pile")
        || opts
            .get("flashstore_omap_pile")
            .is_some_and(|v| matches!(v.as_str(), "true" | "1" | "yes"))
    {
        m.push("--omap-pile".into());
    }
    if let Some(engine) =
        arg(a, "--omap-engine").or_else(|| opts.get("flashstore_omap_engine").cloned())
    {
        m.extend(["--omap-engine".into(), engine]);
    } else if legacy_lsm == Some(false) && !flag(a, "--omap-lsm") {
        // an explicit `flashstore_omap_lsm = false` keeps the B+tree engine now that the default is the LSM (adr 0610)
        m.extend(["--omap-engine".into(), "btree".into()]);
    }
    if let Some(root) = arg(a, "--rocksdb-dir")
        .or_else(|| opts.get("flashstore_rocksdb_dir").cloned())
        .filter(|v| !v.is_empty())
    {
        m.extend(["--rocksdb-dir".into(), root]);
    }
    // Ceph's `bluestore_discard_on_mkfs` (default true) = the same opt-out as `--no-discard`
    if !flag(a, "--no-discard") && !crate::mkfs::conf_discard_on_mkfs(opts) {
        m.push("--no-discard".into());
    }
    m
}

#[cfg(feature = "mon-std")]
pub fn prepare(a: &[String], f: Format) -> i32 {
    let want_id = match crate::mkfs::requested_id(a) {
        Ok(id) => id,
        Err(e) => return usage_err(&e),
    };
    let Some(dev) = arg(a, "--dev") else {
        return usage_err(
            "prepare --dev spdk:PCI[,ns=N] [--id N] [--osd-uuid U] [--crush-device-class nvme] [--cluster ceph]\n  [--store-shards auto|N (auto = default 8)] [--wal-mib N] [--conf F] [--keyring F] [--mon-host H] [--osd-data-root DIR] [--format-lba4k] [--wipe] [--no-discard] [--omap-engine lsm|btree (default lsm)] [--omap-lsm] [--sed-opal] [--encrypt]\n  [--format plain|json|json-pretty]   (--sed-opal = drive-side encryption via TCG Opal: kernel tier only, requires --id N and flashstore_sed_opal_enable = true; --encrypt = the store's own AES-256-XTS encryption, requires --id N and a cephx cluster; both may be combined)",
        );
    };
    if let Err(e) = DevSpec::parse(&dev) {
        return usage_err(&e);
    }
    let encrypt = flag(a, "--encrypt");
    let cl = match osddir::cluster_from_args(a) {
        Ok(c) => c,
        Err(e) => return usage_err(&e),
    };
    let conf = match crate::devopen::optional_conf(a, &cl) {
        Ok(c) => c,
        Err(e) => return refuse(&e),
    };
    let opts_for = |id: i64| conf.for_osd(id);
    // `dev` (the identity recorded in the OSD dir) stays the spec as given; `open_dev` is what is checked and opened
    let open_dev = match crate::devopen::conf_backend_spec(&dev, &opts_for(want_id.unwrap_or(-1))) {
        Ok(d) => d,
        Err(e) => return refuse(&e),
    };
    // Gate + tier check before anything is touched (ADR 0758): disabled by default, refused for the SPDK tier.
    if flag(a, "--sed-opal")
        && let Err(m) = sed_opal_allowed(&opts_for(want_id.unwrap_or(-1)), &open_dev)
    {
        return refuse(&m);
    }
    if encrypt && want_id.is_none() {
        return usage_err(
            "--encrypt requires --id N (the rootfs OSD dir and its marker must exist before the mon allocates anything)",
        );
    }
    // adr 0763 point 4: the OMAP engines with their own database file keep keys and values outside the encrypted
    // device. Refused before any external database exists and before the device or the mon is touched.
    let opts = opts_for(want_id.unwrap_or(-1));
    if let Err(e) = crate::mkfs::encrypt_engine_guard(a, &opts) {
        return refuse(&e);
    }
    if !flag(a, "--no-host-checks")
        && let Err(e) = host_check_dev(&open_dev)
    {
        return refuse(&e);
    }
    let root_flag = arg(a, "--osd-data-root").map(PathBuf::from);
    // one process owns a whole NVMe controller (adr 0103): a second OSD on another namespace could never start
    let root = match root_flag.clone() {
        Some(r) => r,
        None => match osddir::data_root(&opts_for(-1), &cl, -1) {
            Ok(r) => r,
            Err(e) => return refuse(&e),
        },
    };
    // adr 0758 am. 3 / adr 0763 point 9: `--wipe` must never recreate an encrypted OSD's store unencrypted, and
    // `--wipe --sed-opal` cannot re-provision a provisioned drive without an explicit crypto-erase. Refused before
    // anything is touched.
    if flag(a, "--wipe")
        && let Err(e) = wipe_encrypted_guard(&root, &cl, want_id, &dev, flag(a, "--sed-opal"))
    {
        return refuse(&e);
    }
    // debug/testing builds (feature spdk-mp, adr 0463): `shared` OSDs may share a controller with other `shared` ones
    let shared = |s: &str| DevSpec::parse(s).is_ok_and(|s| s.is_shared());
    let neighbours = match osddir::controller_neighbours(&root, &cl, &dev) {
        Ok(n) => n,
        Err(e) => return refuse(&e),
    };
    if let Some((id, d)) = neighbours
        .iter()
        .find(|(_, d)| !(shared(&dev) && shared(d)))
    {
        return refuse(&format!(
            "{dev}: the NVMe controller already holds osd.{id} ({d}); croit-flashstore-osd runs one OSD per controller (adr 0103): \
             use a single namespace per controller"
        ));
    }
    let conf_mon = conf.mon_host(want_id);
    let Some(mon_host) = arg(a, "--mon-host").or(conf_mon) else {
        return usage_err("no mon_host: --mon-host or mon_host in the conf file");
    };
    let keyring =
        arg(a, "--keyring").unwrap_or_else(|| format!("/var/lib/ceph/bootstrap-osd/{cl}.keyring"));
    let class = arg(a, "--crush-device-class").unwrap_or_else(|| "nvme".into());
    let m = prepare_argv(a, &opts, &open_dev, &keyring, &mon_host, &class, &cl);
    // Everything decidable about the OSD dir is decided before the device or the mon is touched (and again with the
    // mon-allocated id, which rolls the registration back on refusal).
    let admit = |plan: &crate::mkfs::Plan| -> Result<(), String> {
        probe_writable(&root)?;
        let Some(id) = plan.id else { return Ok(()) };
        let keyring = osddir::keyring_text(id, plan.key);
        OsdDir::admit(
            &prepared_dir(root_flag.as_deref(), &opts_for(id), &cl, id),
            id,
            plan.osd_uuid,
            plan.cluster_fsid,
            Some(&keyring),
        )
    };
    // --sed-opal / --encrypt (spec c.6, adr 0763 point 10): resolve the mon key (and provision the drive for Opal)
    // before the store mkfs, then repeat `osd new` with the identical secrets and commit the on-device `encrypted`
    // marker. A completed prepare re-runs formats nothing, but an encrypted store cannot be opened without its key, so
    // its root secret is resolved read-only ([`Phase`]) and the normal mkfs reports "already prepared".
    let layers = if flag(a, "--sed-opal") {
        if encrypt {
            "opal+xts"
        } else {
            crate::sed::LAYER_OPAL
        }
    } else if encrypt {
        crate::sed::LAYER_XTS
    } else {
        ""
    };
    let phase = if layers.is_empty() {
        None
    } else {
        let Some(id) = want_id else {
            return usage_err(
                "--sed-opal requires --id N (the rootfs OSD dir must exist before the mon allocates anything)",
            );
        };
        match custody_phase(CustodyPhase {
            a,
            cl: &cl,
            conf: &conf,
            id,
            dev: &dev,
            open_dev: &open_dev,
            mon_host: &mon_host,
            keyring: &keyring,
            class: &class,
            root_flag: root_flag.as_deref(),
            opts: &opts_for(id),
            layers,
        }) {
            Ok(o) => Some(o),
            Err((c, m)) => {
                eprintln!("croit-flashstore-tool: {m}");
                return c;
            }
        }
    };
    // adr 0763 point 9: a fresh or resumed prepare carries its root secret in the custody; a completed one resolved it
    // read-only. Either way an existing encrypted store is opened with it and never reformatted.
    let custody = phase.as_ref().and_then(|p| p.custody.as_ref());
    let existing_key = phase.as_ref().and_then(|p| p.store_key.as_ref());
    let p = crate::mkfs::provision_locked(&m, &admit, custody, existing_key);
    let p = match p {
        Ok(p) => p,
        Err(e) => {
            return match e.strip_prefix("refused: ") {
                Some(r) => refuse(r),
                None => {
                    eprintln!("croit-flashstore-tool: prepare: {e}");
                    crate::devopen::exit_code(&e)
                }
            };
        }
    };
    let dir = prepared_dir(root_flag.as_deref(), &opts_for(p.id), &cl, p.id);
    let od = OsdDir {
        whoami: p.id,
        osd_uuid: p.osd_uuid.clone(),
        cluster_fsid: p.cluster_fsid.clone(),
        dev: dev.clone(),
        crush_device_class: p.class.clone(),
        keyring: osddir::keyring_text(p.id, &p.key),
    };
    let unchanged =
        p.already && OsdDir::read(&dir).is_ok_and(|e| e == od) && OsdDir::is_ready(&dir);
    if let Err(e) = publish_prepared_dir(&od, &dir, unchanged) {
        return refuse(&e);
    }
    // the store was formatted by this build: its data dir records that for the offline tools (adr 0788). A later OSD
    // mount rewrites it with its own build; `activate` and a `prepare` that found the store already provisioned never
    // touch it.
    if !p.already
        && let Err(e) = osddir::write_build(&dir, store::layout::BUILD_ID)
    {
        return refuse(&format!("{}: {e}", osddir::BUILD_FILE));
    }
    // c.1 step 6: write the rootfs `sed-opal` marker and delete `sed-opal-pending` (only after the store commit).
    // A completed prepare's marker is already there and is never rewritten.
    if let Some(marker) = phase.as_ref().and_then(|p| p.marker.as_ref())
        && let Err(e) = crate::sed::finalize(&dir, marker)
    {
        return refuse(&format!("encryption marker: {e}"));
    }
    let mut v = crate::mkfs::prov_doc(&p, &dev);
    v["data_dir"] = json!(dir);
    v["already_prepared"] = json!(unchanged);
    // the layers only on an encrypted OSD: an unencrypted prepare's document is byte for byte what it was
    if let Some(c) = custody {
        v["encrypted"] = json!(c.layers);
    }
    // The read-only Opal hint: `--sed-opal` (the drive is provisioned encrypted) has no field at all; without it the
    // field reports one Level 0 Discovery on the target device (`null` when the drive was not probed) and a capable
    // drive whose OSD dir carries no marker gets the INFO line in plain output. Neither can change the outcome, and
    // neither writes, rebinds or asks the mon (adr 0758).
    let (opal_field, opal_line) = if flag(a, "--sed-opal") {
        (None, None)
    } else {
        let marker = crate::sed::read_marker(&dir).is_ok_and(|m| m.is_some());
        let (field, line) = opal_hint(crate::sed_cli::probe(&open_dev), marker, p.id);
        (Some(field), line)
    };
    if let Some(field) = opal_field {
        v["opal_capable"] = field;
    }
    let state = if unchanged {
        "already prepared"
    } else {
        "prepared"
    };
    out(f, &v, || match &opal_line {
        Some(line) => format!("osd.{} {state} in {}\n{line}", p.id, dir.display()),
        None => format!("osd.{} {state} in {}", p.id, dir.display()),
    });
    if unchanged { 4 } else { 0 }
}

/// The read-only Opal hint of `prepare` without `--sed-opal` (pure, unit-tested): the `opal_capable` json value
/// (`true`/`false`, `null` when the drive was not probed) and, for a capable drive whose OSD dir carries no
/// `sed-opal` marker, the INFO line of the plain output.
#[cfg(feature = "mon-std")]
fn opal_hint(
    probed: Option<(String, sedopal::Discovery)>,
    marker: bool,
    id: i64,
) -> (Value, Option<String>) {
    let Some((serial, d)) = probed else {
        return (Value::Null, None);
    };
    let capable = d.opal2_capable();
    let line = (capable && !marker).then(|| crate::sed::info_hint(&serial, id));
    (json!(capable), line)
}

/// `prepare --wipe` guard (adr 0758 am. 3, adr 0763 point 9): a device whose OSD carries an encryption marker must never
/// be recreated by a wipe. `sed_opal` is the flag this prepare was given:
/// - the drive (Opal) layer needs a factory drive, i.e. `sed-reset` (crypto-erase) first, and `--wipe --sed-opal`
///   re-provisions it, which needs that reset;
/// - the store (XTS) layer is bound to the OSD identity and its directory: a wipe would create a new OSD whose store
///   the old key does not open, so an encrypted OSD is purged and re-prepared, never wiped.
///
/// `Err` = the refusal message (exit 3).
#[cfg(feature = "mon-std")]
fn wipe_encrypted_guard(
    root: &Path,
    cl: &str,
    id: Option<i64>,
    dev: &str,
    sed_opal: bool,
) -> Result<(), String> {
    let target = id
        .map(|id| (id, root.join(format!("{cl}-{id}"))))
        .and_then(|(id, dir)| {
            crate::sed::read_marker(&dir)
                .ok()
                .flatten()
                .map(|m| (id, dir, m))
        });
    let found = target.or_else(|| {
        // The marker records the spec `prepare` was given, which a re-prepare may spell differently: the controller
        // serial (when readable) decides too.
        let serial = crate::sed_cli::resolve_controller_at(Path::new(crate::sed_cli::SYSFS), dev)
            .ok()
            .map(|c| c.serial)
            .filter(|s| !s.is_empty());
        osddir::scan(root)
            .ok()?
            .into_iter()
            .find_map(|(c, id, dir)| {
                if c != cl {
                    return None;
                }
                let m = crate::sed::read_marker(&dir).ok().flatten()?;
                let same = m.device == dev || serial.as_deref().is_some_and(|s| m.serial == s);
                same.then_some((id, dir, m))
            })
    });
    let Some((id, dir, marker)) = found else {
        return Ok(());
    };
    // adr 0758 am. 6: the layer set is decided strictly; a marker whose layers cannot be read never passes a wipe.
    let layers = marker
        .layers()
        .map_err(|m| format!("{dev}: osd.{id}: {m}"))?;
    let reset = format!("croit-flashstore-tool sed-reset --id {id} --yes-destroy-all-data");
    if layers.opal {
        // The drive layer is only re-established by a fresh provisioning, which needs factory state.
        return Err(if sed_opal {
            format!(
                "{dev}: osd.{id} is already Opal-encrypted ({}): `--wipe --sed-opal` re-provisions the drive, which \
                 needs factory state. Run `{reset}` first (crypto-erases the drive), then re-run prepare --wipe \
                 --sed-opal",
                dir.display()
            )
        } else {
            format!(
                "{dev}: osd.{id} holds an Opal-encrypted store ({}): `--wipe` would recreate it unencrypted, and an \
                 encrypted OSD must never silently become unencrypted. Pass --sed-opal to keep it encrypted, or run \
                 `{reset}` (crypto-erase) explicitly if destroying the encryption is intended",
                dir.display()
            )
        });
    }
    if layers.xts {
        return Err(format!(
            "{dev}: osd.{id} holds an XTS-encrypted store ({}): `--wipe` never re-creates an encrypted OSD (the store \
             key is bound to the OSD identity and its directory). Purge the OSD (`ceph osd purge osd.{id} \
             --yes-i-really-mean-it`), remove {} and prepare a fresh OSD; that drops the key, i.e. crypto-erases the \
             data. To keep this OSD, drop the flag",
            dir.display(),
            dir.display()
        ));
    }
    Ok(())
}

/// Why `prepare --sed-opal` may not run on `open_dev` (exit 3): the feature is disabled until the hardware gate has
/// passed (conf key `flashstore_sed_opal_enable`), and the SPDK tier never gets Opal (adr 0758, OQ 211: whether the
/// vfio-pci function reset re-locks the range is unanswered, and there is no kernel path to unlock again).
#[cfg(feature = "mon-std")]
fn sed_opal_allowed(
    opts: &std::collections::BTreeMap<String, String>,
    open_dev: &str,
) -> Result<(), String> {
    crate::sed::require_enabled(opts)?;
    if open_dev.starts_with("spdk:") {
        return Err(
            "--sed-opal is not supported on the SPDK tier (the vfio-pci reset behaviour of Opal drives is not \
             proven, OQ 211): use a kernel: device"
                .into(),
        );
    }
    Ok(())
}

#[cfg(not(feature = "mon-std"))]
fn sed_opal_allowed(
    _opts: &std::collections::BTreeMap<String, String>,
    _open_dev: &str,
) -> Result<(), String> {
    Err("--sed-opal needs a build with the mon client (feature mon-std)".into())
}

/// The exit code of a [`crate::sed::PrepareError`]: 3 for refusals (gate, foreign drive, custody mismatch), 1 for a
/// runtime failure.
#[cfg(feature = "mon-std")]
fn sed_exit(e: &crate::sed::PrepareError) -> i32 {
    e.exit_code()
}

/// The inputs of [`custody_phase`] (bundled to keep the argument list within the lint budget).
#[cfg(feature = "mon-std")]
struct CustodyPhase<'a> {
    a: &'a [String],
    cl: &'a str,
    conf: &'a Conf,
    id: i64,
    dev: &'a str,
    open_dev: &'a str,
    mon_host: &'a str,
    keyring: &'a str,
    class: &'a str,
    root_flag: Option<&'a Path>,
    opts: &'a std::collections::BTreeMap<String, String>,
    /// The layers this prepare creates: `opal`, `xts`, `opal+xts`.
    layers: &'a str,
}

/// The custody phase of `prepare` (doc/spec/sed-opal.md c.1 steps 0-5, adr 0763 point 10), shared by `--sed-opal` and
/// `--encrypt`: resolve the OSD identity and the mon's `dmcrypt_key`, prove it by a lockbox read-back, and provision the
/// drive when this prepare carries the Opal layer.
///
/// Nothing is written to the device before the custody is proven; a read-back failure leaves no mkfs, no marker and no
/// device write behind.
///
/// `--encrypt` alone never opens the drive: the store's own encryption needs no drive-side state. The SPDK tier was
/// refused by [`sed_opal_allowed`] before this runs when it carries Opal, so no driver is rebound.
#[cfg(feature = "mon-std")]
fn custody_phase(p: CustodyPhase<'_>) -> Result<Phase, (i32, String)> {
    let CustodyPhase {
        a,
        cl,
        conf,
        id,
        dev,
        open_dev,
        mon_host,
        keyring,
        class,
        root_flag,
        opts,
        layers,
    } = p;
    let dir = prepared_dir(root_flag, opts, cl, id);
    // A completed prepare (marker present; a stale pending record next to it is removed) re-runs as "already
    // prepared": it formats, publishes and finalizes nothing.
    let completed =
        crate::sed::completed(&dir).map_err(|e| (3, format!("encryption marker: {e}")))?;
    if completed && !layers.contains(crate::sed::LAYER_XTS) {
        return Ok(Phase {
            custody: None,
            marker: None,
            store_key: None,
        });
    }
    let osd_uuid = crate::sed::osd_uuid_arg(a).map_err(|e| (2, e))?;
    let cluster_fsid = crate::mkfs::configured_fsid(conf, Some(id)).map_err(|e| (1, e))?;
    let entity = crate::mkfs::bootstrap_entity(a);
    let bkey = crate::mkfs::bootstrap_key(&entity, keyring).map_err(|e| (1, e))?;
    // Key custody is the mon config-key under a cephx lockbox entity: an auth-none cluster has no custody.
    if bkey.is_none() {
        return Err((
            3,
            "refused: encrypted OSDs need a cephx cluster (no bootstrap keyring)".into(),
        ));
    }
    let mut mon = crate::sed::RealOpalMon {
        mon_host,
        cluster_fsid,
        entity: &entity,
        bkey,
        id: Some(id),
        class,
        timeout: crate::lockbox::MON_TIMEOUT,
    };
    // adr 0763 point 9: the store of a completed encrypted prepare is still opened (the store mkfs below mounts it),
    // so its root secret is resolved from the mon read-only: the same key its first run proved, no `osd new`, no
    // pending record, no marker write.
    if completed {
        let store_key = crate::sed::existing_store_key(&dir, &mut mon)
            .map_err(|e| (sed_exit(&e), e.to_string()))?;
        return Ok(Phase {
            custody: None,
            marker: None,
            store_key,
        });
    }
    let xts = layers.contains(crate::sed::LAYER_XTS);
    let opal_drive = layers.contains(crate::sed::LAYER_OPAL);
    let r = if opal_drive {
        // Only the kernel tier reaches here (`sed_opal_allowed` refused `spdk:`): never resolve a non-kernel spec to a
        // PCI controller, which would accept an SPDK device this path must not own.
        if !open_dev.starts_with("kernel:") {
            return Err((3, format!("{open_dev}: not a kernel spec")));
        }
        // The Opal ioctls run on the namespace block node, never the controller char node (which answers ENOTTY).
        let ctl = crate::sed_cli::resolve_controller_at(Path::new(crate::sed_cli::SYSFS), open_dev)
            .map_err(|e| (3, e))?;
        crate::sed_cli::require_nvme(&ctl, open_dev)?;
        // The OSD uuid this run registers (`osd new`) or formats the store with, read from the OSD dir before this phase
        // writes anything (adr 0034 am. 14): a resumed prepare's pending record fixes it (its `osd new` already
        // registered osd.N), else an explicit `--osd-uuid` names it. `None` = a fresh run, which has registered nothing
        // yet, so an id the mon has in service is another OSD's.
        let pending_uuid = crate::sed::read_pending(&dir)
            .map_err(|e| (1, e))?
            .map(|p| p.uuid);
        let own_uuid = pending_uuid
            .or_else(|| osd_uuid.clone())
            .map(|u| denc::types::Uuid::parse(&u))
            .transpose()
            .map_err(|e| (3, format!("--osd-uuid: {e}")))?;
        // `--wipe` destroys what is on this drive, and provisioning a factory drive rolls back by crypto-erasing it: the
        // same decision the store mkfs runs later (store identity read read-only plus one mon session, adr 0034 am. 14)
        // runs here, before the claim and before the first Opal mutation. It holds the drive exclusively for the whole
        // decision and releases it only for the claim below: one adjacent step with no device access, no mon call and no
        // user interaction. A drive another holder takes in that gap is refused by the claim itself (adr 0103, `O_EXCL`,
        // nothing written here); the claim below is only this run's if the device still holds the bytes the decision
        // was made on (checked there, before the erase guard).
        let approved =
            crate::mkfs::wipe_preflight(a, open_dev, conf, Some(id), cluster_fsid, own_uuid)
                .map_err(|e| {
                    let c = crate::devopen::exit_code(&e);
                    (c, e)
                })?;
        // adr 0103 / adr 0758 am. 7: the claim the OSD itself holds, taken before the erase guard and before the first
        // Opal mutation, and held until the last of them. Every active namespace is claimed (provisioning acts on the
        // whole controller); another holder - a running OSD, a mount, another tool - refuses here (exit 3, "in use")
        // with nothing changed and no ioctl sent. The store mkfs that follows this phase takes the same kernel claim
        // itself (one process owns the controller, adr 0103): the claim is handed over, and if another process took the
        // device in between that mkfs refuses loudly instead of writing.
        let mut claims = crate::sed_cli::claim_controller(&ctl)?;
        let mut device = claims.remove(0);
        // The approval is for the bytes the pre-flight read; the claim is the same device only if it still holds them.
        // Read through the claimed handle (its `ProbeIo`, the loud probe timeout) and refuse a device that changed in
        // between - nothing has been sent or written yet.
        if let Some(approved) = &approved {
            crate::mkfs::wipe_recheck(approved, &mut device, open_dev).map_err(|e| (3, e))?;
        }
        // Provisioning a factory drive rolls back by crypto-erasing it: the guard reads the very device this prepare
        // holds claimed (never a second open), before any mutation (c.1 step 4).
        let mut erase_ok =
            |dev: &mut crate::sed_cli::NodeDevice| crate::mkfs::opal_erase_guard(a, open_dev, dev);
        let r = crate::sed::prepare_opal(
            &dir,
            &mut device,
            ctl.ns_count,
            sedopal::Tier::Kernel,
            &mut mon,
            osd_uuid.as_deref(),
            &mut erase_ok,
        )
        .map_err(|e| (sed_exit(&e), e.to_string()))?;
        let marker = if xts {
            crate::sed::Marker::opal_xts(
                &r.uuid,
                dev,
                &ctl.serial,
                &ctl.model,
                &ctl.firmware,
                &r.key_check,
            )
        } else {
            crate::sed::Marker::opal(
                &r.uuid,
                dev,
                &ctl.serial,
                &ctl.model,
                &ctl.firmware,
                &r.key_check,
            )
        };
        (r, marker)
    } else {
        // `--encrypt` alone: the same custody (identity, `osd new`, read-back) without a drive to provision.
        let r = crate::sed::prepare_store(&dir, &mut mon, osd_uuid.as_deref())
            .map_err(|e| (sed_exit(&e), e.to_string()))?;
        let marker = crate::sed::Marker::xts(&r.uuid, dev, &r.key_check);
        (r, marker)
    };
    let (r, marker) = r;
    // adr 0763 point 10: the store's root secret is the decoded dmcrypt_key, the very bytes the mon custodies. A key
    // that does not decode is refused here, before the mkfs formats anything.
    let root_secret = if xts {
        let dmcrypt = r.dmcrypt_key.expose().as_bytes().to_vec();
        Some(
            osd::lockbox::root_secret_from_dmcrypt_key(&dmcrypt)
                .map_err(|e| (3, format!("store key: {e}")))?,
        )
    } else {
        None
    };
    let custody = crate::mkfs::Custody {
        osd_uuid: r.uuid,
        cephx_secret: r.cephx_secret,
        cephx_lockbox_secret: r.lockbox_secret,
        dmcrypt_key: r.dmcrypt_key,
        layers: layers.to_owned(),
        root_secret,
    };
    Ok(Phase {
        custody: Some(custody),
        marker: Some(marker),
        store_key: None,
    })
}

/// What the custody phase hands to the store mkfs.
#[cfg(feature = "mon-std")]
struct Phase {
    /// The proven custody (`None` for a completed prepare: this run formats, publishes and finalizes nothing).
    custody: Option<crate::mkfs::Custody>,
    /// The rootfs marker to publish (`None` when there is nothing to finalize).
    marker: Option<crate::sed::Marker>,
    /// The root secret that opens the store already on the device (`None` for a plain store), adr 0763 point 9.
    store_key: Option<store::encrypt::RootSecret>,
}

/// The OSD data root must exist (created like `prepare` would) and accept a new file.
#[cfg(feature = "mon-std")]
fn probe_writable(root: &Path) -> Result<(), String> {
    let io = |e: std::io::Error| {
        format!(
            "osd data root {}: {e} (fix the path or permissions, or pass --osd-data-root)",
            root.display()
        )
    };
    std::fs::create_dir_all(root).map_err(io)?;
    let probe = root.join(format!(".prepare-probe-{}", std::process::id()));
    std::fs::File::create(&probe).map_err(io)?;
    std::fs::remove_file(&probe).map_err(io)
}

/// Publish the prepared OSD dir. The same OSD (id, OSD uuid, cluster fsid) is rewritten (its device spec, class or key
/// may have changed); any other existing content is only completed, never overwritten: a directory of another OSD
/// identity (e.g. a reused cluster name) is refused and stays intact.
#[cfg(feature = "mon-std")]
fn publish_prepared_dir(od: &OsdDir, dir: &Path, unchanged: bool) -> Result<(), String> {
    if unchanged {
        return Ok(());
    }
    match OsdDir::read(dir) {
        Ok(e)
            if e.whoami == od.whoami
                && e.osd_uuid == od.osd_uuid
                && e.cluster_fsid == od.cluster_fsid =>
        {
            od.write(dir)
        }
        _ => od.complete(dir).map(drop),
    }
}

// --------------------------------------------------------------- activate

/// `activate`'s store-format refusal (EX_CONFIG): the store needs an offline upgrade step (or one was interrupted), or a
/// newer build wrote it. Same code and meaning as the daemon's `osd::nvmestore::EXIT_FORMAT` (adr 0045, adr 0611), so the
/// unit's `RestartPreventExitStatus=2 3 65 78` and the container entry's `FLASHSTORE_HOLD_EXIT` treat both the same: no
/// restart loop.
const EXIT_STORE_FORMAT: i32 = 78;

/// Exit code and message of a store gate error in `activate` (pure, unit-tested): 78 for [`StoreError::Newer`] (written
/// by a newer build, no downgrade) and [`StoreError::UpgradeNeeded`] (an offline step is needed or was interrupted; the
/// message names the exact command, as the daemon's does), 3 for every other store error.
fn store_gate_err(e: &StoreError, dev: &str) -> (i32, String) {
    match e {
        StoreError::UpgradeNeeded(_) => (
            EXIT_STORE_FORMAT,
            format!("{e}; with this OSD stopped run: croit-flashstore-tool upgrade --dev {dev}"),
        ),
        StoreError::Newer(_) => (EXIT_STORE_FORMAT, e.to_string()),
        e => (3, e.to_string()),
    }
}

pub fn activate(a: &[String], f: Format) -> i32 {
    if flag(a, "--from-device") {
        return activate_from_device(a, f);
    }
    match activate_one(a) {
        Ok((v, h)) => {
            out(f, &v, || h);
            0
        }
        Err((c, m)) => {
            eprintln!(
                "croit-flashstore-tool: {}",
                match c {
                    3 | EXIT_STORE_FORMAT => format!("refused: {m}"),
                    2 => m,
                    _ => format!("activate: {m}"),
                }
            );
            c
        }
    }
}

/// How long `activate` waits for a device that is not ready yet at boot (slow udev, controller not bound yet):
/// classic ceph-volume's activation retries (30 x 5 s). In-process, so the unit's crash-loop policy (3 starts per
/// 30 min, classic ceph-osd@) stays untouched.
#[cfg(any(feature = "lab", feature = "spdk", feature = "kernel-nvme"))]
const DEVICE_READY_TRIES: u32 = 30;
#[cfg(any(feature = "lab", feature = "spdk", feature = "kernel-nvme"))]
const DEVICE_READY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// Open the device read-only, waiting up to [`DEVICE_READY_TRIES`] x [`DEVICE_READY_INTERVAL`] while the failure is
/// "not ready" (exit 1 class); a refusal (exit 3 class) returns at once. Expiry prints the loud timeout line and
/// returns exit 1 (systemd `Restart=on-failure` may try once more within the unit's start limit).
#[cfg(any(feature = "lab", feature = "spdk", feature = "kernel-nvme"))]
fn open_ready(dev: &str) -> Result<AnyCtrl, (i32, String)> {
    let mut last = String::new();
    for i in 0..DEVICE_READY_TRIES {
        match open_ro(dev) {
            Ok(c) => return Ok(c),
            Err(e) => {
                let (code, msg) = device_open_err(dev, &e);
                if code != 1 {
                    return Err((code, msg));
                }
                if i == 0 {
                    eprintln!(
                        "activate: {msg}; waiting up to {}s",
                        DEVICE_READY_TRIES * DEVICE_READY_INTERVAL.as_secs() as u32
                    );
                }
                last = msg;
            }
        }
        std::thread::sleep(DEVICE_READY_INTERVAL);
    }
    let limit = DEVICE_READY_TRIES * DEVICE_READY_INTERVAL.as_secs() as u32;
    eprintln!("WARNING TIMEOUT activate device {dev} ready exceeded {limit}s ({last})");
    Err((1, last))
}

/// Classify an `activate` device-open failure (pure, unit-tested): "in use" (held by a running OSD/tool, mounted
/// or partitioned) is a permanent refusal (exit 3); anything else (the node is not there yet, the controller is
/// not bound to its driver yet, a transient EIO) is a runtime "not ready" (exit 1), which
/// [`open_ready`] waits for until the device appears (a slow boot: CS-XXXX/5484/5494).
#[cfg(any(feature = "lab", feature = "spdk", feature = "kernel-nvme"))]
fn device_open_err(dev: &str, e: &str) -> (i32, String) {
    if crate::devopen::exit_code(e) == 3 {
        (3, format!("device {dev}: {e}"))
    } else {
        (1, format!("device {dev} not ready: {e}"))
    }
}

/// The start-time marker gate of `activate` (spec c.2 step 1, adr 0758 am. 3 and am. 6): the OSD dir's rootfs marker,
/// or its absence cross-checked against the drive's own Locking state (`locking` is only probed when no marker exists).
/// `Err` = refuse (exit 3): a missing marker next to a LockingEnabled (or unprobeable) drive, a marker whose layer set
/// is not one this build writes (the OSD dir is daemon-writable and was edited), or a marker that cannot be read.
fn start_marker_gate(
    dir: &Path,
    id: i64,
    locking: impl FnOnce() -> Option<bool>,
) -> Result<(), (i32, String)> {
    match crate::sed::read_marker(dir) {
        Ok(None) => match crate::sed::missing_marker_refusal(&format!("osd.{id}"), locking()) {
            Some(m) => Err((3, m)),
            None => Ok(()),
        },
        Ok(Some(m)) => m
            .layers()
            .map(|_| ())
            .map_err(|e| (3, format!("osd.{id}: {e}"))),
        Err(e) => Err((
            3,
            format!(
                "osd.{id}: the sed-opal marker in {} cannot be read ({e}): refusing to start the OSD; restore it with \
                 `croit-flashstore-tool sed-key-import --id {id} --in FILE`",
                dir.display()
            ),
        )),
    }
}

/// The normal activate path without its output: validate the dir, the host and the store identity, build the
/// run config. `Err` = `(exit code, message)`. Exit codes: 2 = usage, 3 = refused (the OSD dir or the store
/// identity does not match, the device is held), 78 = the store needs an offline upgrade step or a newer build wrote it
/// ([`store_gate_err`]), 1 = runtime (incl. a device that is not ready/openable yet: after the in-process wait of
/// [`open_ready`]).
fn activate_one(a: &[String]) -> Result<(Value, String), (i32, String)> {
    let Some(id) = arg(a, "--id").and_then(|s| s.parse::<i64>().ok()) else {
        return Err((
            2,
            "activate --id N [--cluster ceph] [--conf F] [--data-dir D] [--format plain|json|json-pretty] [--no-store-check] [--no-host-checks]".into(),
        ));
    };
    let cl = osddir::cluster_from_args(a).map_err(|e| (2, e))?;
    let conf = conf_of(a, &cl).map_err(|e| (3, e))?;
    let opts = conf.for_osd(id);
    let dir = arg(a, "--data-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| osddir::data_dir(&opts, &cl, id));
    let od = OsdDir::read(&dir).map_err(|e| (3, e))?;
    if od.whoami != id {
        return Err((3, format!("{} belongs to osd.{}", dir.display(), od.whoami)));
    }
    if !OsdDir::is_ready(&dir) {
        return Err((
            3,
            format!(
                "{} has no `ready` file: prepare did not finish",
                dir.display()
            ),
        ));
    }
    let host = !flag(a, "--no-host-checks");
    // the tier the daemon will use (conf `flashstore_store_backend`, adr 0169): checks and the identity read follow it
    let dev = if host || !flag(a, "--no-store-check") {
        match crate::devopen::conf_backend_spec(&od.dev, &opts) {
            Ok(d) => d,
            Err(e) => return Err((3, e)),
        }
    } else {
        od.dev.clone()
    };
    // adr 0758 am. 3: the rootfs marker lives in the daemon-writable OSD dir, so a missing marker is no proof of a
    // plain OSD. A drive that reports LockingEnabled is encrypted and never starts without its unlock; a drive that
    // cannot be probed here (e.g. still on a userspace driver) is gated by the store identity read below.
    // adr 0758 am. 6: a marker that is present but names no layer set this build writes (empty, unknown, another case)
    // is refused before the OSD starts: the OSD dir is daemon-writable and the layer set decides whether the drive
    // must be unlocked, so an edited marker never starts as a plain OSD.
    start_marker_gate(&dir, id, || crate::sed::probe_locking(&dev))?;
    if host {
        if let Err(e) = host_check_dev(&dev) {
            return Err((3, e));
        }
        let need = match osddir::hugepages_need_mb(&opts) {
            Ok(n) => n,
            Err(e) => return Err((3, e)),
        };
        let free = osddir::hugepages_free_mb();
        if let Err(e) = check_hugepages(&dev, need, free) {
            return Err((3, e));
        }
        if !osddir::memlock_unlimited() {
            return Err((
                3,
                "RLIMIT_MEMLOCK is not unlimited (LimitMEMLOCK=infinity / --ulimit memlock=-1)"
                    .into(),
            ));
        }
    }
    #[cfg(any(feature = "lab", feature = "spdk", feature = "kernel-nvme"))]
    if !flag(a, "--no-store-check") {
        let ctrl = open_ready(&dev)?;
        let sb = crate::devopen::read_sb_head(&ctrl).map_err(|e| match e {
            crate::devopen::SbError::Store(e) => store_gate_err(&e, &dev),
            e => (3, e.to_string()),
        })?;
        crate::objectstore::check_identity(&sb, &od).map_err(|e| (3, e))?;
        // the daemon's mount gate (adr 0611): an offline step this build cannot do at mount is EX_CONFIG, not a policy
        // refusal, so the unit does not restart-loop it
        store::upgrade::mount_check(&sb).map_err(|e| store_gate_err(&e, &dev))?;
        #[cfg(feature = "splinterdb")]
        if sb.features & store::layout::FEAT_OMAP_SPLINTERDB != 0 {
            let Some(root) = opts.get("flashstore_store_splinterdb_dir") else {
                return Err((
                    3,
                    "SplinterDB activation requires flashstore_store_splinterdb_dir".into(),
                ));
            };
            let cfg = store::splinter_omap::Config::new(root.into(), 0);
            for s in 0..sb.shards {
                store::splinter_omap::validate_binding(&cfg, &sb, s)
                    .map_err(|e| (3, e.to_string()))?;
            }
        }
    }
    let args = osddir::run_args(&opts, Some(&od), &dir, osd::config::is_local_option)
        .map_err(|e| (3, e))?;
    let v = json!({"osd_id": id, "osd_uuid": od.osd_uuid, "cluster_fsid": od.cluster_fsid, "dev": od.dev,
        "data_dir": dir, "run_args": args});
    Ok((
        v,
        format!(
            "croit-flashstore-osd run --id {id} --cluster {cl}   # = {}",
            args.join(" ")
        ),
    ))
}

// --------------------------------------------------- activate --from-device

/// `--from-device` outcome of one device: `Skip` = no usable store (only with `--all`), `Format` = the store needs an
/// offline upgrade step or a newer build wrote it (exit 78, as the single-OSD path), `Refused` = exit 3,
/// `Runtime` = exit 1.
#[derive(Debug)]
enum FdErr {
    Skip,
    Format(String),
    Refused(String),
    Runtime(String),
}

/// [`FdErr`] of an `activate_one` exit code: the store-format refusal keeps its own code.
fn fd_activate_err(c: i32, m: String) -> FdErr {
    match c {
        EXIT_STORE_FORMAT => FdErr::Format(m),
        3 => FdErr::Refused(m),
        _ => FdErr::Runtime(m),
    }
}

/// Exit code of one `--from-device` device outcome.
fn fd_exit_code(e: &FdErr) -> i32 {
    match e {
        FdErr::Skip => 0,
        FdErr::Format(_) => EXIT_STORE_FORMAT,
        FdErr::Refused(_) => 3,
        FdErr::Runtime(_) => 1,
    }
}

/// The `--all` exit with one more device outcome: 78 (store format, EX_CONFIG) wins, then the strictest code seen, so
/// a batch is never rerun by the unit for a store that needs the offline step.
fn fd_exit(seen: i32, e: &FdErr) -> i32 {
    seen.max(fd_exit_code(e))
}

/// The target OSD dir of `activate --from-device` as far as the decision needs it (and nothing else).
#[derive(Debug)]
enum DirState {
    /// No `croit-flashstore-osd` marker: an empty or foreign dir; ours can be created.
    Empty,
    /// A marker is present but the dir is unreadable or inconsistent: never write into it.
    Broken(String),
    /// A readable dir.
    Read(OsdDir),
}

fn dir_state(dir: &Path) -> DirState {
    if !dir.join("croit-flashstore-osd").exists() {
        return DirState::Empty;
    }
    match OsdDir::read(dir) {
        Ok(d) => DirState::Read(d),
        Err(e) => DirState::Broken(format!("{}: {e}", dir.display())),
    }
}

/// The decision of `activate --from-device` (pure: unit-tested without a device).
#[derive(Debug, PartialEq, Eq)]
enum FromDevicePlan {
    /// No usable dir: create it (the files `prepare` writes).
    Create,
    /// The dir carries the same identity and device: no file is rewritten.
    Idempotent,
    /// The dir is broken or carries a different identity: refuse.
    Refuse(String),
}

fn from_device_plan(
    osd_id: i64,
    osd_uuid: &str,
    cluster_fsid: &str,
    spec: &str,
    dir: &DirState,
) -> FromDevicePlan {
    match dir {
        DirState::Empty => FromDevicePlan::Create,
        DirState::Broken(e) => FromDevicePlan::Refuse(e.clone()),
        DirState::Read(d) => {
            let mut m = Vec::new();
            if d.whoami != osd_id {
                m.push(format!("osd id {osd_id} (dir says {})", d.whoami));
            }
            if d.osd_uuid != osd_uuid {
                m.push(format!("osd uuid {osd_uuid} (dir says {})", d.osd_uuid));
            }
            if d.cluster_fsid != cluster_fsid {
                m.push(format!(
                    "cluster fsid {cluster_fsid} (dir says {})",
                    d.cluster_fsid
                ));
            }
            if m.is_empty() && !osddir::same_dev(&d.dev, spec) {
                m.push(format!("device {spec} (dir says {})", d.dev));
            }
            if m.is_empty() {
                FromDevicePlan::Idempotent
            } else {
                FromDevicePlan::Refuse(format!(
                    "the OSD dir identity does not match the device: {}",
                    m.join(", ")
                ))
            }
        }
    }
}

/// `activate --from-device` on one device: read the superblock (the device is never written), reconcile the
/// OSD dir (create it, or prove it is the same identity), then continue with the normal activate path.
/// `skip_no_store`: `--all` skips devices without a usable store, `--dev` refuses them.
fn from_device_one(
    a: &[String],
    spec: &str,
    cl: &str,
    conf: &Conf,
    kr: Option<&Keyring>,
    skip_no_store: bool,
) -> Result<(Value, String), FdErr> {
    // the handle is dropped before the normal activate path reopens the device (one exclusive open at a time)
    let sb = {
        let ctrl = match open_ro(spec) {
            Ok(c) => c,
            Err(e) => {
                return Err(if e.contains("in use") {
                    FdErr::Refused(e)
                } else {
                    FdErr::Runtime(e)
                });
            }
        };
        match crate::devopen::read_sb_head(&ctrl) {
            Ok(p) => p,
            Err(crate::devopen::SbError::Open(e)) => return Err(FdErr::Runtime(e)),
            Err(crate::devopen::SbError::Store(e @ StoreError::Newer(_))) => {
                return Err(FdErr::Format(store_gate_err(&e, spec).1));
            }
            Err(e) => {
                return if skip_no_store {
                    Err(FdErr::Skip)
                } else {
                    Err(FdErr::Refused(format!(
                        "no croit-flashstore-osd store on the device {spec}: {e}"
                    )))
                };
            }
        }
    };
    let id = i64::from(sb.osd_id);
    let osd_uuid = denc::types::Uuid(sb.osd_fsid).to_string();
    let cluster_fsid = denc::types::Uuid(sb.cluster_fsid).to_string();
    let opts = conf.for_osd(id);
    let dir = arg(a, "--data-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| osddir::data_dir(&opts, cl, id));
    let state = dir_state(&dir);
    match from_device_plan(id, &osd_uuid, &cluster_fsid, spec, &state) {
        FromDevicePlan::Refuse(m) => return Err(FdErr::Refused(m)),
        FromDevicePlan::Create | FromDevicePlan::Idempotent => {}
    }
    let key = match kr {
        None => String::new(), // an auth-none cluster has no key
        Some(k) => match k.get(&format!("osd.{id}")).and_then(|e| e.key.clone()) {
            Some(k) => k
                .to_base64()
                .map_err(|e| FdErr::Runtime(format!("keyring: osd.{id}: key encoding: {e:?}")))?,
            None => {
                return Err(FdErr::Refused(format!(
                    "keyring: no entry for osd.{id} (a cephx cluster needs the key of the device)"
                )));
            }
        },
    };
    // The device carries no class: retain a same-identity marker's class when none was requested.
    // An explicit conflicting class still reaches `complete` and is refused without overwriting it.
    let class = arg(a, "--crush-device-class").unwrap_or_else(|| match &state {
        DirState::Read(d) => d.crush_device_class.clone(),
        _ => "nvme".into(),
    });
    if class.is_empty() || class.starts_with("--") {
        return Err(FdErr::Refused(format!(
            "--crush-device-class: not a device class: {class:?}"
        )));
    }
    let od = OsdDir {
        whoami: id,
        osd_uuid,
        cluster_fsid,
        dev: spec.to_owned(),
        crush_device_class: class,
        keyring: osddir::keyring_text(id, &key),
    };
    od.complete(&dir)
        .map_err(|e| FdErr::Refused(format!("{}: {e}", dir.display())))?;
    // the normal activate path validates host + store identity and builds the run config
    let mut na: Vec<String> = vec!["activate".into(), "--id".into(), id.to_string()];
    for k in ["--cluster", "--conf", "--data-dir"] {
        if let Some(v) = arg(a, k) {
            na.extend([k.into(), v]);
        }
    }
    for k in ["--no-host-checks", "--no-store-check"] {
        if flag(a, k) {
            na.push(k.into());
        }
    }
    let (v, h) = activate_one(&na).map_err(|(c, m)| fd_activate_err(c, m))?;
    Ok((
        json!({
            "dev": spec,
            "status": "activated",
            "osd_id": v["osd_id"],
            "osd_uuid": v["osd_uuid"],
            "cluster_fsid": v["cluster_fsid"],
            "data_dir": v["data_dir"],
            "run_args": v["run_args"],
        }),
        h,
    ))
}

/// `activate --from-device (--dev SPEC | --all) [--keyring FILE] [--crush-device-class C]`: the OS disk lost the OSD dirs
/// (doc/how-to/prepare-and-activate.md). The dir identity comes from the device superblock (read-only),
/// the keyring from `--keyring FILE` (a classic keyring with the `osd.N` entry; omitted = an auth-none
/// cluster). The device class is not on the device: `--crush-device-class` (default nvme, as `prepare`) names it for a
/// recreated dir; an existing same-identity dir keeps its own. Exit: 0 activated, 2 usage, 3 refused (identity mismatch, no store on `--dev`, device held),
/// 1 runtime, 78 the store needs an offline upgrade step or a newer build wrote it (`--all`: 78 wins over 3 and 1).
fn activate_from_device(a: &[String], f: Format) -> i32 {
    let all = flag(a, "--all");
    let dev = arg(a, "--dev");
    if all && dev.is_some() {
        return usage_err("activate --from-device: --dev SPEC and --all are mutually exclusive");
    }
    if !all && dev.is_none() {
        return usage_err("activate --from-device: --dev SPEC or --all");
    }
    if arg(a, "--id").is_some() {
        return usage_err(
            "activate --from-device: the OSD id comes from the device superblock, --id is not used",
        );
    }
    if all && !cfg!(feature = "kernel-nvme") {
        return usage_err(
            "activate --from-device --all: needs a build with the kernel tier (feature kernel-nvme)",
        );
    }
    let cl = match osddir::cluster_from_args(a) {
        Ok(c) => c,
        Err(e) => return usage_err(&e),
    };
    let conf = match conf_of(a, &cl) {
        Ok(c) => c,
        Err(e) => return refuse(&e),
    };
    // one keyring file may carry every entity of the host
    let kr = match arg(a, "--keyring") {
        None => None,
        Some(p) => match std::fs::read_to_string(&p) {
            Ok(t) => match Keyring::parse(&t) {
                Ok(k) => Some(k),
                Err(e) => return usage_err(&format!("keyring {p}: {e:?}")),
            },
            Err(e) => return usage_err(&format!("keyring {p}: {e}")),
        },
    };
    let specs: Vec<String> = if all {
        nvme_namespaces()
            .into_iter()
            .map(|p| format!("kernel:{}", p.display()))
            .collect()
    } else {
        vec![dev.unwrap()]
    };
    let (rc, mut rows) = from_device_scan(a, all, &specs, &cl, &conf, kr.as_ref());
    if !all {
        let (row, h) = rows.pop().expect("one --dev means exactly one row");
        return match h {
            Some(h) => {
                out(f, &row, || h);
                0
            }
            None => rc, // the message is on stderr
        };
    }
    if f.is_json() {
        let out = f.records(&rows.iter().map(|(r, _)| r.clone()).collect::<Vec<_>>());
        if !out.is_empty() {
            println!("{out}");
        }
    } else {
        for (_, h) in &rows {
            if let Some(h) = h {
                println!("{h}");
            }
        }
    }
    rc
}

/// Probe discovered devices and retain refusal records even when a store cannot be decoded.
fn from_device_scan(
    a: &[String],
    all: bool,
    specs: &[String],
    cl: &str,
    conf: &Conf,
    kr: Option<&Keyring>,
) -> (i32, Vec<(Value, Option<String>)>) {
    let mut rows: Vec<(Value, Option<String>)> = Vec::new();
    let mut rc = 0;
    for spec in specs {
        let one = from_device_one(a, spec, cl, conf, kr, all);
        if let Err(e) = &one {
            rc = fd_exit(rc, e);
        }
        match one {
            Ok((row, h)) => rows.push((row, Some(h))),
            Err(FdErr::Skip) => {}
            Err(FdErr::Format(m) | FdErr::Refused(m)) => {
                eprintln!("croit-flashstore-tool: refused: {m}");
                rows.push((json!({"dev": spec, "status": "refused", "error": m}), None));
            }
            Err(FdErr::Runtime(m)) => {
                eprintln!("croit-flashstore-tool: activate --from-device: {m}");
                rows.push((json!({"dev": spec, "status": "error", "error": m}), None));
            }
        }
    }
    (rc, rows)
}

/// Whole NVMe namespaces on the host (`/sys/class/block/nvme<S>n<N>` -> `/dev/nvme<S>n<N>`, `S` = subsystem
/// instance: under native multipath only the subsystem head is a block device), ordered by (subsystem, namespace);
/// empty where sysfs is absent (non-Linux) or no namespace is on the kernel driver.
fn nvme_namespaces() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/block") {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if let Some(k) = is_ns_head(&n) {
                v.push((k, PathBuf::from(format!("/dev/{n}"))));
            }
        }
    }
    v.sort_by_key(|(k, _)| *k);
    v.into_iter().map(|(_, p)| p).collect()
}

/// Is the sysfs block name a whole NVMe namespace head (`nvme<S>n<N>`), not a native multipath path node
/// (`nvme<S>c<C>n<N>`, hidden from /sys/class/block), not a partition (`nvme<S>n<N>p<M>`) and not a controller
/// entry (`nvme<C>` lives under /sys/class/nvme, not /sys/class/block)?
fn is_ns_head(name: &str) -> Option<(u32, u32)> {
    let rest = name.strip_prefix("nvme")?;
    let (c, n) = rest.split_once('n')?;
    Some((c.parse().ok()?, n.parse().ok()?))
}

/// One `list --scan-devices` row for `spec`: the superblock read without a mount (the device is never
/// written); `in_use` = the device is held (exit 3).
#[cfg(feature = "kernel-nvme")]
fn scan_device(spec: &str) -> (Value, bool) {
    let ctrl = match open_ro(spec) {
        Ok(c) => c,
        Err(e) => {
            return (
                json!({"device": spec, "status": "error", "error": e}),
                e.contains("in use"),
            );
        }
    };
    let sb = match crate::devopen::read_sb_head(&ctrl) {
        Ok(p) => p,
        Err(crate::devopen::SbError::Open(e)) => {
            return (
                json!({"device": spec, "status": "error", "error": e}),
                false,
            );
        }
        Err(crate::devopen::SbError::Store(store::error::StoreError::NotFormatted)) => {
            return (json!({"device": spec, "status": "no flashstore"}), false);
        }
        Err(crate::devopen::SbError::Store(e)) => {
            return (
                json!({"device": spec, "status": "error", "error": format!("{e:?}")}),
                false,
            );
        }
    };
    let enc = StoreEncryption::of(&sb);
    let (cipher, key_id) = cipher_fields(Some(&enc));
    (
        json!({
            "device": spec,
            "status": "flashstore",
            "osd_id": sb.osd_id,
            "osd_uuid": denc::types::Uuid(sb.osd_fsid).to_string(),
            "cluster_fsid": denc::types::Uuid(sb.cluster_fsid).to_string(),
            "format_version": sb.version,
            // the store's at-rest encryption as its plaintext head names it (adr 0763 point 9)
            "cipher": cipher,
            "key_id": key_id,
        }),
        false,
    )
}

/// The JSON row of `list`/`inspect` names a store another build wrote (`build`, adr 0788): the plain row says so, and
/// keeps its format for a store this build wrote.
fn build_suffix(v: &Value) -> String {
    let b = &v["build"];
    if b["match"].as_bool().unwrap_or(true) {
        return String::new();
    }
    format!(
        "  build=mismatch store-build={} tool-build={}",
        b["store_build"]
            .as_str()
            .unwrap_or(store::layout::BUILD_UNKNOWN),
        b["tool_build"].as_str().unwrap_or("unknown")
    )
}

/// One plain row of `list --scan-devices`: bare tokens (no JSON quoting), like the `list` rows.
#[cfg(feature = "kernel-nvme")]
fn scan_row_plain(r: &Value) -> String {
    let dev = r["device"].as_str().unwrap_or("-");
    match r["status"].as_str() {
        Some("flashstore") => {
            // the store's own layer (adr 0763 point 9), absent for a plain store
            let store = r["key_id"]
                .as_str()
                .map(|k| {
                    format!(
                        "  cipher={} key-id={k}",
                        r["cipher"].as_str().unwrap_or("unknown")
                    )
                })
                .unwrap_or_default();
            format!(
                "{dev:<20} flashstore  osd.{}  {}  {}  v{}{store}",
                r["osd_id"],
                r["osd_uuid"].as_str().unwrap_or("-"),
                r["cluster_fsid"].as_str().unwrap_or("-"),
                r["format_version"]
            )
        }
        Some("no flashstore") => format!("{dev:<20} no flashstore"),
        _ => format!(
            "{dev:<20} error: {}",
            r["error"].as_str().unwrap_or("unreadable")
        ),
    }
}

/// `list --scan-devices`: every kernel NVMe namespace and its FlashStore superblock, read-only.
/// Exit: 0 = every device scanned, 1 = a device unreadable, 3 = a device held (rows: `status` flashstore |
/// no flashstore | error; the `error` field names the reason).
#[cfg(feature = "kernel-nvme")]
fn scan_devices(f: Format) -> i32 {
    let mut rows = Vec::new();
    let mut in_use = false;
    let mut errors = false;
    for p in nvme_namespaces() {
        let spec = format!("kernel:{}", p.display());
        let (row, busy) = scan_device(&spec);
        in_use |= busy;
        errors |= row["status"] == json!("error") && !busy;
        rows.push(row);
    }
    if f.is_json() {
        let out = f.records(&rows);
        if !out.is_empty() {
            println!("{out}");
        }
    } else {
        for r in &rows {
            println!("{}", scan_row_plain(r));
        }
    }
    if in_use {
        3
    } else if errors {
        1
    } else {
        0
    }
}

#[cfg(all(test, feature = "kernel-nvme"))]
mod kernel_host_tests {
    use super::check_hugepages;

    #[test]
    fn kernel_activation_does_not_require_reserved_hugepages() {
        assert!(check_hugepages("kernel:/dev/nvme0n1", 2048, 0).is_ok());
        assert!(check_hugepages("kernel:/dev/ng0n1", 2048, 0).is_ok());
        assert!(check_hugepages("kernel:relative", 2048, 0).is_err());
    }

    #[test]
    fn spdk_activation_still_requires_the_configured_hugepage_pool() {
        assert!(check_hugepages("spdk:0000:01:00.0", 2048, 0).is_err());
        assert!(check_hugepages("spdk:0000:01:00.0", 2048, 2048).is_ok());
    }
}

#[cfg(all(test, feature = "mon-std"))]
mod opal_hint_tests {
    use super::opal_hint;
    use sedopal::{Discovery, LockingFeatures};

    fn probed(d: Discovery) -> Option<(String, Discovery)> {
        Some(("SER1".into(), d))
    }

    /// A capable drive (Opal 2 + a supported Locking feature) on an OSD without a marker: the exact INFO line.
    #[test]
    fn capable_drive_hints() {
        let (v, line) = opal_hint(probed(Discovery::opal2()), false, 7);
        assert_eq!(v, serde_json::json!(true));
        assert_eq!(
            line.unwrap(),
            "INFO drive SER1 supports Opal 2 self-encryption; not enabled for osd.7 \
             (see docs/how-to/sed-opal-encryption.md)"
        );
    }

    /// Not capable (no Opal 2, no Locking feature, or Locking not supported): `false`, never an INFO line.
    #[test]
    fn not_capable_drive_is_quiet() {
        for d in [
            Discovery {
                opal2: false,
                ..Discovery::opal2()
            },
            Discovery {
                locking: None,
                ..Discovery::opal2()
            },
            Discovery {
                locking: Some(LockingFeatures::default()),
                ..Discovery::opal2()
            },
        ] {
            let (v, line) = opal_hint(probed(d), false, 7);
            assert_eq!(v, serde_json::json!(false));
            assert!(line.is_none());
        }
    }

    /// A probe error (SPDK tier, ioctl failure, non-Linux) is `null` and never a failure; an already Opal-encrypted
    /// OSD (marker present) gets no hint either.
    #[test]
    fn unprobed_or_encrypted_is_quiet() {
        let (v, line) = opal_hint(None, false, 7);
        assert_eq!(v, serde_json::Value::Null);
        assert!(line.is_none());
        let (v, line) = opal_hint(probed(Discovery::opal2()), true, 7);
        assert_eq!(v, serde_json::json!(true));
        assert!(line.is_none());
    }
}

#[cfg(feature = "mon-std")]
/// Where `prepare` writes the OSD dir: where activate and the daemon look for it (`osddir::data_dir`: env >
/// conf `osd_data` > default); an explicit `--osd-data-root` places it at `<root>/<cluster>-<id>`.
fn prepared_dir(
    root_flag: Option<&std::path::Path>,
    opts: &std::collections::BTreeMap<String, String>,
    cl: &str,
    id: i64,
) -> PathBuf {
    match root_flag {
        Some(r) => r.join(format!("{cl}-{id}")),
        None => osddir::data_dir(opts, cl, id),
    }
}

// ------------------------------------------------------------------- list

pub fn list(a: &[String], f: Format) -> i32 {
    if flag(a, "--scan-devices") {
        if arg(a, "--osd-data-root").is_some() {
            return usage_err(
                "list --scan-devices: --osd-data-root is not used (the devices are scanned)",
            );
        }
        #[cfg(feature = "kernel-nvme")]
        return scan_devices(f);
        #[cfg(not(feature = "kernel-nvme"))]
        return usage_err(
            "list --scan-devices: needs a build with the kernel tier (feature kernel-nvme)",
        );
    }
    let root = match arg(a, "--osd-data-root") {
        Some(r) => PathBuf::from(r),
        None => {
            let cl = match osddir::cluster_from_args(a) {
                Ok(c) => c,
                Err(e) => return usage_err(&e),
            };
            let opts = match crate::devopen::optional_conf(a, &cl) {
                Ok(c) => c.for_osd(-1),
                Err(e) => return refuse(&e),
            };
            match osddir::data_root(&opts, &cl, -1) {
                Ok(r) => r,
                Err(e) => return refuse(&e),
            }
        }
    };
    let mut rows = Vec::new();
    let found = match osddir::scan(&root) {
        Ok(v) => v,
        Err(e) => return refuse(&e),
    };
    for (cl, id, p) in found {
        let row = match OsdDir::read(&p) {
            Ok(d) => {
                let drv = d.pci().and_then(osddir::pci_driver);
                // the store's plaintext head names the cipher and the key id (adr 0763 point 9): one read-only probe
                // per row, `null` when the device cannot be opened (a running OSD holds it) or holds no store
                let enc = StoreEncryption::of_dev(&d.dev);
                let (cipher, key_id) = cipher_fields(enc.as_ref());
                // the build that wrote the store against this tool's (adr 0788): store_build, tool_build, match
                let build = crate::devopen::store_build(&p).json();
                let row = json!({"cluster": cl, "osd_id": id, "osd_uuid": d.osd_uuid, "cluster_fsid": d.cluster_fsid,
                    "dev": d.dev, "driver": drv, "crush_device_class": d.crush_device_class,
                    "state": if OsdDir::is_ready(&p) { "ready" } else { "incomplete" }, "data_dir": &p,
                    "cipher": cipher, "key_id": key_id, "build": build});
                #[cfg(feature = "mon-std")]
                let row = {
                    let mut row = row;
                    crate::sed::enrich_encryption(
                        &mut row,
                        &p,
                        &d.dev,
                        enc.as_ref().map(|e| e.encrypted),
                    );
                    row
                };
                row
            }
            Err(e) => {
                json!({"cluster": cl, "osd_id": id, "state": "broken", "error": e, "data_dir": p})
            }
        };
        rows.push(row);
    }
    if f.is_json() {
        // a zero-row stream is zero bytes: an empty line is not a JSON record
        let out = f.records(&rows);
        if !out.is_empty() {
            println!("{out}");
        }
    } else {
        for r in &rows {
            let layers = match (r["encrypted"].as_str(), r["locked"].as_bool()) {
                (Some("opal"), Some(true)) => "  encrypted=opal locked",
                (Some("opal"), Some(false)) => "  encrypted=opal unlocked",
                (Some("opal"), None) => "  encrypted=opal lock-state=unknown",
                _ => "",
            };
            // the store's own layer (adr 0763 point 9), absent for a plain store
            let store = r["key_id"]
                .as_str()
                .map(|k| {
                    format!(
                        "  cipher={} key-id={k}",
                        r["cipher"].as_str().unwrap_or("unknown")
                    )
                })
                .unwrap_or_default();
            println!(
                "{}-{}  {}  {}  driver={}  {}{layers}{store}{}",
                r["cluster"].as_str().unwrap_or(""),
                r["osd_id"],
                r["state"].as_str().unwrap_or(""),
                r["dev"].as_str().unwrap_or("-"),
                r["driver"].as_str().unwrap_or("-"),
                r["osd_uuid"].as_str().unwrap_or("-"),
                build_suffix(r)
            );
        }
    }
    0
}

// ---------------------------------------------------------------- inspect

/// Read-only identity dump: store superblock (no mount, no replay, no writes), controller identity, SMART summary,
/// plus the OSD dir if `--id` is given.
pub fn inspect(a: &[String], f: Format) -> i32 {
    let mut dir_v = Value::Null;
    // `--id` names the OSD dir: its identity is reported and, next to an explicit `--dev`, it is the expected identity of
    // that device (two selectors must name the same store).
    let mut dir: Option<OsdDir> = None;
    let mut dir_spec: Option<String> = None;
    if let Some(id) = arg(a, "--id") {
        let id = match id.parse::<i64>() {
            Ok(i) => i,
            Err(_) => return usage_err("--id: invalid OSD id"),
        };
        let cl = match osddir::cluster_from_args(a) {
            Ok(c) => c,
            Err(e) => return usage_err(&e),
        };
        let opts = match crate::devopen::optional_conf(a, &cl) {
            Ok(c) => c.for_osd(id),
            Err(e) => return refuse(&e),
        };
        let path = osddir::data_dir(&opts, &cl, id);
        match OsdDir::read(&path) {
            Ok(d) => {
                // the build that wrote the store against this tool's (adr 0788): store_build, tool_build, match
                dir_v = json!({"path": path, "whoami": d.whoami, "osd_uuid": d.osd_uuid, "cluster_fsid": d.cluster_fsid,
                    "dev": d.dev, "ready": OsdDir::is_ready(&path),
                    "build": crate::devopen::store_build(&path).json()});
                match crate::devopen::conf_backend_spec(&d.dev, &opts) {
                    Ok(s) => dir_spec = Some(s),
                    Err(e) => return refuse(&e),
                }
                dir = Some(d);
            }
            Err(e) => return refuse(&e),
        }
    }
    let dev = arg(a, "--dev");
    let with_dev = dev.is_some();
    let spec = match (dev, dir_spec) {
        (Some(d), _) => d,
        (None, Some(s)) => s,
        (None, None) => {
            return usage_err(
                "inspect (--dev spdk:PCI[,ns=N] | --id N [--cluster C]) [--format plain|json|json-pretty]",
            );
        }
    };
    let ctrl = match open_ro(&spec) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("croit-flashstore-tool: inspect: {spec}: {e}");
            return crate::devopen::exit_code(&e);
        }
    };
    let sb = crate::devopen::read_sb_head(&ctrl);
    // an explicit device next to `--id` must be the store of that OSD's directory
    if let (true, Ok(head), Some(d)) = (with_dev, &sb, &dir)
        && let Err(e) = crate::objectstore::check_identity(head, d)
    {
        let (e, code) = crate::objectstore::selector_conflict(e);
        eprintln!("croit-flashstore-tool: inspect: {e}");
        return code;
    }
    let sb_err = sb.as_ref().err().cloned();
    // the store's own layer for the row below: `None` = the head could not be read
    #[cfg(feature = "mon-std")]
    let enc = sb.as_ref().ok().map(StoreEncryption::of);
    let sb = sb
        .map(|s| sb_json(&s))
        .unwrap_or_else(|e| json!({"error": e.to_string()}));
    let g = ctrl.geometry();
    let probe = ctrl.health_probe();
    let ident = probe.as_ref().map(|p| p.ident());
    let smart = probe.as_ref().and_then(|p| p.smart().ok()).map(|s| {
        json!({"critical_warning": s.critical_warning, "temperature_c": i32::from(s.temperature_k) - 273,
            "percentage_used": s.percentage_used, "available_spare": s.available_spare, "media_errors": s.media_errors,
            "power_on_hours": s.power_on_hours, "unsafe_shutdowns": s.unsafe_shutdowns})
    });
    // FNA bits 0/1 + several namespaces = a Format NVM would wipe them all (adr 0103)
    let ns = ctrl.ns_scope().map(|s| {
        json!({"fna": s.fna, "active": s.active, "allocated": s.allocated,
            "format_nvm_scope": if nvme::fna::check_format_scope(&s, 1).is_ok() { "namespace" } else { "all namespaces (refused)" }})
    });
    let v = json!({"dev": spec, "superblock": sb, "dir": dir_v, "namespaces": ns,
        "geometry": {"lba_size": g.lba_size, "capacity_bytes": g.capacity_bytes(), "vwc": g.vwc,
            "iu_bytes": g.iu_bytes, "nows_bytes": g.nows_bytes},
        "controller": ident.as_ref().map(|i| json!({"model": i.model, "serial": i.serial, "firmware": i.firmware, "device_id": i.device_id()})),
        "smart": smart});
    // the OSD dir (when `--id` named it) carries the sed-opal marker: report encrypted + lock state
    #[cfg(feature = "mon-std")]
    let v = {
        let mut v = v;
        if let Some(p) = dir_v["path"].as_str() {
            crate::sed::enrich_encryption(
                &mut v,
                Path::new(p),
                &spec,
                enc.as_ref().map(|e| e.encrypted),
            );
        }
        v
    };
    // plain = the indented document (no separate human layout)
    println!(
        "{}",
        if f == Format::Plain {
            Format::JsonPretty.doc(&v)
        } else {
            f.doc(&v)
        }
    );
    // the rest of the document (geometry, SMART) is still worth printing, but a device whose store identity cannot be
    // read is not "ok": exit 1 is the documented error code, a script must not read this as a healthy OSD
    if let Some(e) = sb_err {
        eprintln!("croit-flashstore-tool: inspect: {spec}: superblock: {e}");
        return 1;
    }
    0
}

#[cfg(test)]
mod cipher_tests {
    use super::{cipher_fields, sb_json};
    use crate::devopen::StoreEncryption;
    use serde_json::Value;
    use store::layout::{CIPHER_AES_256_XTS, FEAT_ENCRYPTED, MkfsParams, Superblock};

    /// A superblock of the store layout, without a device (only `mkfs` fills the encryption fields from a key).
    fn sb() -> Superblock {
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 1024,
            align_blocks: 1,
            meta_pct: 4,
            ..Default::default()
        };
        store::layout::plan(1 << 20, &p).unwrap().0
    }

    /// A plain store: both fields `null`, never a zero cipher name or an all-zero key id.
    #[test]
    fn a_plain_store_has_no_cipher_fields() {
        let sb = sb();
        assert_eq!(sb.features & FEAT_ENCRYPTED, 0);
        assert_eq!(
            cipher_fields(Some(&StoreEncryption::of(&sb))),
            (Value::Null, Value::Null)
        );
        let v = sb_json(&sb);
        assert!(v["cipher"].is_null() && v["key_id"].is_null(), "{v}");
    }

    /// `FEAT_ENCRYPTED`: the cipher name and the key id as hex, in the superblock of the `inspect` document.
    #[test]
    fn an_encrypted_store_names_its_cipher_and_key_id() {
        let mut sb = sb();
        sb.features |= FEAT_ENCRYPTED;
        sb.cipher = CIPHER_AES_256_XTS;
        sb.key_id = [0xab; 16];
        let enc = StoreEncryption::of(&sb);
        assert!(enc.encrypted);
        assert_eq!(enc.cipher, Some("aes-256-xts"));
        let v = sb_json(&sb);
        assert_eq!(v["cipher"], "aes-256-xts", "{v}");
        assert_eq!(v["key_id"], "abababababababababababababababab", "{v}");
    }

    /// A cipher id this build does not know gets no invented name (the mount refuses it); the key id still names the
    /// store, and a probe that did not answer reports both fields as `null`.
    #[test]
    fn an_unknown_cipher_id_has_no_name() {
        let mut sb = sb();
        sb.features |= FEAT_ENCRYPTED;
        sb.cipher = 9;
        sb.key_id = [1; 16];
        let enc = StoreEncryption::of(&sb);
        assert_eq!(enc.cipher, None);
        assert_eq!(
            enc.key_id.as_deref(),
            Some("01010101010101010101010101010101")
        );
        let (cipher, key_id) = cipher_fields(Some(&enc));
        assert_eq!(cipher, Value::Null);
        assert_eq!(key_id, "01010101010101010101010101010101");
        assert_eq!(cipher_fields(None), (Value::Null, Value::Null));
    }
}

#[cfg(all(test, feature = "mon-std"))]
mod dir_tests {
    use super::{prepare_argv, prepared_dir, splinter_prepare_args};
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    /// The assembled child argv forwards every explicit flag once, and the SplinterDB backing flags only for a
    /// SplinterDB prepare (never for another engine, however they were given).
    #[test]
    fn prepare_argv_forwards_engine_and_splinter_flags_once() {
        let opts = BTreeMap::new();
        let args = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
        let count = |argv: &[String], flag: &str| argv.iter().filter(|v| *v == flag).count();
        let a = args(&[
            "--id",
            "3",
            "--omap-engine",
            "splinterdb",
            "--splinterdb-dir",
            "/explicit/root",
            "--splinterdb-capacity",
            "134217728",
            "--splinterdb-io",
            "io0",
            "--splinterdb-prefetch-bytes",
            "4096",
            "--splinterdb-scan-readahead-pages",
            "8",
        ]);
        let argv = prepare_argv(&a, &opts, "file:/dev/x", "/k", "mon", "nvme", "ceph");
        for flag in [
            "--id",
            "--omap-engine",
            "--splinterdb-dir",
            "--splinterdb-capacity",
            "--splinterdb-io",
            "--splinterdb-prefetch-bytes",
            "--splinterdb-scan-readahead-pages",
        ] {
            assert_eq!(
                count(&argv, flag),
                1,
                "{flag} not forwarded exactly once: {argv:?}"
            );
        }
        assert_eq!(
            crate::arg(&argv, "--omap-engine"),
            Some("splinterdb".into())
        );
        assert_eq!(
            crate::arg(&argv, "--splinterdb-dir"),
            Some("/explicit/root".into())
        );
        // another engine (here btree) must not inherit the backing flags
        let btree = args(&[
            "--omap-engine",
            "btree",
            "--splinterdb-dir",
            "/must/not/reach/btree",
        ]);
        let argv = prepare_argv(&btree, &opts, "file:/dev/x", "/k", "mon", "nvme", "ceph");
        assert!(
            !argv.iter().any(|v| v.starts_with("--splinterdb-")),
            "{argv:?}"
        );
        assert_eq!(count(&argv, "--omap-engine"), 1, "{argv:?}");
        assert_eq!(crate::arg(&argv, "--omap-engine"), Some("btree".into()));
    }

    /// The omap engine of a fresh store (adr 0610): no selector = the mkfs default, the LSM; the legacy
    /// `flashstore_omap_lsm = true` asks for the LSM, an explicit `false` keeps the B+tree engine; `--omap-engine` /
    /// `flashstore_omap_engine` name either.
    #[test]
    fn prepare_argv_omap_engine_default_is_lsm_and_an_explicit_false_keeps_btree() {
        let args = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
        let argv = |a: &[String], opts: &BTreeMap<String, String>| {
            prepare_argv(a, opts, "file:/dev/x", "/k", "mon", "nvme", "ceph")
        };
        let conf = |k: &str, v: &str| BTreeMap::from([(k.to_string(), v.to_string())]);
        assert_eq!(crate::mkfs::DEFAULT_OMAP_ENGINE, "lsm");
        // no selector: mkfs picks its default
        let none = argv(&[], &BTreeMap::new());
        assert_eq!(crate::mkfs::engine_options(&none).unwrap(), None);
        assert!(!none.iter().any(|v| v == "--omap-lsm"), "{none:?}");
        // legacy switch on / off
        let on = argv(&[], &conf("flashstore_omap_lsm", "true"));
        assert_eq!(crate::mkfs::engine_options(&on).unwrap(), Some("lsm"));
        let off = argv(&[], &conf("flashstore_omap_lsm", "false"));
        assert_eq!(crate::mkfs::engine_options(&off).unwrap(), Some("btree"));
        // an engine named by flag or conf wins over the legacy `false`
        let mut both = conf("flashstore_omap_lsm", "false");
        both.insert("flashstore_omap_engine".into(), "lsm".into());
        assert_eq!(
            crate::mkfs::engine_options(&argv(&[], &both)).unwrap(),
            Some("lsm")
        );
        let flag = argv(&args(&["--omap-engine", "btree"]), &BTreeMap::new());
        assert_eq!(crate::mkfs::engine_options(&flag).unwrap(), Some("btree"));
    }

    /// store shards: `--store-shards`/`--shards` flag > conf `flashstore_store_shards`; `auto` stays `auto` (mkfs
    /// resolves it to the fixed default 8, never to the configured cores), and the core count is not a shard input
    /// (adr 0160).
    #[test]
    fn prepare_argv_store_shards_flag_beats_conf() {
        let args = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
        let argv_of = |a: &[&str], conf: &BTreeMap<String, String>| {
            prepare_argv(&args(a), conf, "file:/dev/x", "/k", "mon", "nvme", "ceph")
        };
        let mut conf = BTreeMap::new();
        conf.insert("flashstore_store_shards".to_string(), "6".to_string());
        conf.insert("flashstore_cores".to_string(), "4".to_string());
        let argv = argv_of(&["--cores", "4"], &conf);
        assert_eq!(crate::arg(&argv, "--store-shards"), Some("6".into()));
        assert!(!argv.iter().any(|v| v == "--cores"), "{argv:?}");
        let argv = argv_of(&["--store-shards", "3"], &conf);
        assert_eq!(crate::arg(&argv, "--store-shards"), Some("3".into()));
        let argv = argv_of(&["--shards", "2"], &conf);
        assert_eq!(crate::arg(&argv, "--store-shards"), Some("2".into()));
        let mut auto = BTreeMap::new();
        auto.insert("flashstore_store_shards".to_string(), "auto".to_string());
        let argv = argv_of(&[], &auto);
        assert_eq!(crate::arg(&argv, "--store-shards"), Some("auto".into()));
    }

    #[test]
    fn prepare_preserves_a_foreign_directory() {
        let dir = std::env::temp_dir().join(format!("prepare-foreign-{}", std::process::id()));
        let original = osddir::OsdDir {
            whoami: 4,
            osd_uuid: "original-osd".into(),
            cluster_fsid: "original-cluster".into(),
            dev: "file:/original".into(),
            crush_device_class: "nvme".into(),
            keyring: osddir::keyring_text(4, "original-key"),
        };
        original.write(&dir).unwrap();
        let replacement = osddir::OsdDir {
            osd_uuid: "replacement-osd".into(),
            cluster_fsid: "replacement-cluster".into(),
            dev: "file:/replacement".into(),
            keyring: osddir::keyring_text(4, "replacement-key"),
            ..original.clone()
        };
        assert!(super::publish_prepared_dir(&replacement, &dir, false).is_err());
        assert_eq!(osddir::OsdDir::read(&dir).unwrap(), original);
        assert!(osddir::OsdDir::is_ready(&dir));
        // the same OSD re-prepared (device moved to another PCI address, new class) is updated in place
        let moved = osddir::OsdDir {
            dev: "file:/moved".into(),
            crush_device_class: "fast".into(),
            ..original.clone()
        };
        super::publish_prepared_dir(&moved, &dir, false).unwrap();
        assert_eq!(osddir::OsdDir::read(&dir).unwrap(), moved);
        assert!(osddir::OsdDir::is_ready(&dir));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn other_engine_prepare_never_inherits_splinter_flags() {
        let opts = BTreeMap::from([
            (
                "flashstore_store_splinterdb_dir".into(),
                "relative-unused-root".into(),
            ),
            ("flashstore_store_splinterdb_io".into(), "invalid".into()),
            (
                "flashstore_store_splinterdb_cache_stats".into(),
                "true".into(),
            ),
        ]);
        for engine in ["btree", "lsm", "rocksdb"] {
            let a = vec!["--omap-engine".into(), engine.into()];
            assert!(splinter_prepare_args(&a, &opts).is_empty());
            let mut configured = opts.clone();
            configured.insert("flashstore_omap_engine".into(), engine.into());
            assert!(splinter_prepare_args(&[], &configured).is_empty());
        }
        assert!(splinter_prepare_args(&["--omap-lsm".into()], &opts).is_empty());
        let mut legacy = opts.clone();
        legacy.insert("flashstore_omap_lsm".into(), "true".into());
        assert!(splinter_prepare_args(&[], &legacy).is_empty());
        // No selector is not permission to assume the existing device is B-tree.
        // Dormant options remain parseable without the SDB feature and are used
        // only if the persistent format actually selects the supported backend.
        let inherited = splinter_prepare_args(&[], &opts);
        assert_eq!(crate::mkfs::engine_options(&inherited).unwrap(), None);
        assert!(inherited.iter().any(|v| v == "relative-unused-root"));
        let selected = vec![
            "--omap-engine".into(),
            "splinterdb".into(),
            "--splinterdb-dir".into(),
            "/explicit/root".into(),
            "--splinterdb-capacity".into(),
            "134217728".into(),
        ];
        let backing = splinter_prepare_args(&selected, &opts);
        assert_eq!(
            crate::arg(&backing, "--splinterdb-dir"),
            Some("/explicit/root".into())
        );
        assert_eq!(
            crate::arg(&backing, "--splinterdb-capacity"),
            Some("134217728".into())
        );
    }

    /// Regression (adr 0758 am. 3): `prepare --wipe` on a device whose OSD carries the `encrypted=opal` marker
    /// skipped the Opal phase and recreated the store unencrypted. It is refused unless `--sed-opal` is also given,
    /// and with `--sed-opal` the drive must be in factory state, i.e. explicitly reset (crypto-erase) first.
    #[test]
    fn prepare_wipe_never_recreates_an_encrypted_store_unencrypted() {
        const DEV: &str = "kernel:/dev/nvme0n1";
        let root = std::env::temp_dir().join(format!("prepare-wipe-opal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("ceph-3");
        osddir::OsdDir {
            whoami: 3,
            osd_uuid: "u-3".into(),
            cluster_fsid: "f-1".into(),
            dev: DEV.into(),
            crush_device_class: "nvme".into(),
            keyring: String::new(),
        }
        .write(&dir)
        .unwrap();
        let marker = crate::sed::Marker::opal("u-3", DEV, "SER", "MOD", "FW", "00");
        crate::sed::write_secret(
            &crate::sed::marker_path(&dir),
            serde_json::to_string(&marker).unwrap().as_bytes(),
        )
        .unwrap();
        // no --sed-opal: refused, and the message says an encrypted OSD never silently becomes unencrypted
        let e = super::wipe_encrypted_guard(&root, "ceph", Some(3), DEV, false).unwrap_err();
        assert!(e.contains("never silently become unencrypted"), "{e}");
        assert!(e.contains("--sed-opal") && e.contains("sed-reset"), "{e}");
        assert!(e.contains("crypto-erase"), "{e}");
        // with --sed-opal the store is not wiped either: the provisioned drive needs an explicit reset first
        let e = super::wipe_encrypted_guard(&root, "ceph", Some(3), DEV, true).unwrap_err();
        assert!(e.contains("sed-reset") && e.contains("crypto-erase"), "{e}");
        // an auto id finds the marker through the device it names
        assert!(super::wipe_encrypted_guard(&root, "ceph", None, DEV, false).is_err());
        // another device, another cluster, or a plain OSD dir: nothing encrypted to protect
        assert!(
            super::wipe_encrypted_guard(&root, "ceph", None, "kernel:/dev/nvme9n1", false).is_ok()
        );
        assert!(super::wipe_encrypted_guard(&root, "other", Some(3), DEV, false).is_ok());
        std::fs::remove_file(crate::sed::marker_path(&dir)).unwrap();
        assert!(super::wipe_encrypted_guard(&root, "ceph", Some(3), DEV, false).is_ok());
        assert!(super::wipe_encrypted_guard(&root, "ceph", Some(3), DEV, true).is_ok());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// T5: with conf `osd_data` set, prepare writes the dir activate and the daemon read.
    #[test]
    fn prepare_writes_the_osd_data_dir_activate_reads() {
        let opts = BTreeMap::from([("osd_data".to_string(), "/srv/ceph/$cluster-$id".to_string())]);
        assert_eq!(
            prepared_dir(None, &opts, "ceph", 4),
            osddir::data_dir(&opts, "ceph", 4)
        );
        assert_eq!(
            prepared_dir(None, &opts, "ceph", 4),
            PathBuf::from("/srv/ceph/ceph-4")
        );
        assert_eq!(
            osddir::data_root(&opts, "ceph", 4),
            Ok(PathBuf::from("/srv/ceph"))
        );
        assert_eq!(
            prepared_dir(Some(Path::new("/x")), &opts, "ceph", 4),
            PathBuf::from("/x/ceph-4")
        );
        assert_eq!(
            osddir::data_root(&BTreeMap::new(), "ceph", 4),
            Ok(PathBuf::from(osddir::DEFAULT_ROOT))
        );
    }
}

#[cfg(test)]
mod from_device_tests {
    #[cfg(any(feature = "lab", feature = "spdk", feature = "kernel-nvme"))]
    use super::device_open_err;
    #[cfg(feature = "kernel-nvme")]
    use super::scan_row_plain;
    use super::{
        DirState, FromDevicePlan, from_device_plan, host_check_dev, is_ns_head, start_marker_gate,
    };
    use osddir::OsdDir;

    const DEV: &str = "kernel:/dev/nvme0n1";

    /// adr 0758 am. 3 / am. 6: the start-time marker gate refuses an edited marker before the OSD starts. Without a
    /// marker it keeps the drive cross-check (refuse when the drive reports LockingEnabled or cannot be probed); a
    /// marker whose layer set is one this build writes starts, and a marker that cannot be read is refused too.
    #[test]
    fn start_refuses_a_marker_with_an_undefined_layer_set() {
        let dir = std::env::temp_dir().join(format!("sed-start-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // no marker: accepted only while the drive's Locking SP is provably inactive; an unprobeable drive is gated by
        // the store identity read of the caller (adr 0758 am. 3, unchanged)
        assert!(start_marker_gate(&dir, 3, || Some(false)).is_ok());
        assert_eq!(start_marker_gate(&dir, 3, || Some(true)).unwrap_err().0, 3);
        assert!(start_marker_gate(&dir, 3, || None).is_ok());
        let write = |enc: &str| {
            std::fs::write(
                dir.join("sed-opal"),
                format!(
                    r#"{{"encrypted":"{enc}","osd_fsid":"u","device":"kernel:/dev/nvme0n1","range":0,"serial":"S","model":"M","firmware":"F"}}"#
                ),
            )
            .unwrap();
        };
        for enc in ["opal", "xts", "opal+xts"] {
            write(enc);
            // the defined layer set starts; the drive is not probed at all for a present marker
            assert!(
                start_marker_gate(&dir, 3, || panic!("no probe")).is_ok(),
                "{enc}"
            );
        }
        for enc in ["", "bogus", "OPAL", "opal+"] {
            write(enc);
            let (code, m) = start_marker_gate(&dir, 3, || panic!("no probe")).unwrap_err();
            assert_eq!(code, 3, "{enc:?}");
            assert!(m.contains("encryption layers"), "{enc:?}: {m}");
        }
        // a present but unparseable marker is refused as well
        std::fs::write(dir.join("sed-opal"), "{not json").unwrap();
        let (code, m) = start_marker_gate(&dir, 3, || panic!("no probe")).unwrap_err();
        assert_eq!(code, 3, "{m}");
        assert!(m.contains("cannot be read"), "{m}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "kernel-nvme")]
    #[test]
    fn scan_plain_rows_carry_bare_tokens() {
        let r = serde_json::json!({"device": "kernel:/dev/nvme0n1", "status": "flashstore",
            "osd_id": 3, "osd_uuid": "u-1", "cluster_fsid": "f-1", "format_version": 7});
        assert_eq!(
            scan_row_plain(&r),
            "kernel:/dev/nvme0n1  flashstore  osd.3  u-1  f-1  v7"
        );
        let r = serde_json::json!({"device": "kernel:/dev/nvme1n1", "status": "no flashstore"});
        assert_eq!(scan_row_plain(&r), "kernel:/dev/nvme1n1  no flashstore");
        assert!(!scan_row_plain(&r).contains('"'));
    }

    fn od(id: i64, uuid: &str, fsid: &str, dev: &str) -> OsdDir {
        OsdDir {
            whoami: id,
            osd_uuid: uuid.into(),
            cluster_fsid: fsid.into(),
            dev: dev.into(),
            crush_device_class: "nvme".into(),
            keyring: String::new(),
        }
    }

    #[test]
    fn a_missing_dir_is_created() {
        assert_eq!(
            from_device_plan(5, "u", "c", DEV, &DirState::Empty),
            FromDevicePlan::Create
        );
    }

    #[test]
    fn a_broken_dir_is_refused() {
        assert_eq!(
            from_device_plan(
                5,
                "u",
                "c",
                DEV,
                &DirState::Broken("marker: bad json".into())
            ),
            FromDevicePlan::Refuse("marker: bad json".into())
        );
    }

    #[test]
    fn a_same_identity_dir_is_idempotent() {
        let d = DirState::Read(od(5, "u", "c", DEV));
        assert_eq!(
            from_device_plan(5, "u", "c", DEV, &d),
            FromDevicePlan::Idempotent
        );
    }

    #[test]
    fn an_osd_id_mismatch_is_refused() {
        let d = DirState::Read(od(6, "u", "c", DEV));
        let p = from_device_plan(5, "u", "c", DEV, &d);
        assert!(
            matches!(p, FromDevicePlan::Refuse(ref m) if m.contains("osd id 5 (dir says 6)")),
            "{p:?}"
        );
    }

    #[test]
    fn uuid_and_fsid_mismatches_are_refused() {
        let d = DirState::Read(od(5, "u-other", "c", DEV));
        assert!(
            matches!(from_device_plan(5, "u", "c", DEV, &d), FromDevicePlan::Refuse(ref m) if m.contains("osd uuid")),
            "{d:?}"
        );
        let d = DirState::Read(od(5, "u", "c-other", DEV));
        assert!(
            matches!(from_device_plan(5, "u", "c", DEV, &d), FromDevicePlan::Refuse(ref m) if m.contains("cluster fsid")),
            "{d:?}"
        );
    }

    #[test]
    fn a_different_device_in_the_dir_is_refused() {
        let d = DirState::Read(od(5, "u", "c", "kernel:/dev/nvme1n1"));
        assert!(
            matches!(from_device_plan(5, "u", "c", DEV, &d), FromDevicePlan::Refuse(ref m) if m.contains("device")),
            "{d:?}"
        );
    }

    #[test]
    fn namespace_head_names() {
        assert_eq!(is_ns_head("nvme0n1"), Some((0, 1)));
        assert_eq!(is_ns_head("nvme12n3"), Some((12, 3)));
        assert_eq!(is_ns_head("nvme0n10"), Some((0, 10)));
        assert_eq!(
            is_ns_head("nvme0n1p1"),
            None,
            "a partition is not a namespace head"
        );
        assert_eq!(
            is_ns_head("nvme0"),
            None,
            "a controller entry is not a namespace head"
        );
        assert_eq!(is_ns_head("sda"), None);
        assert_eq!(
            is_ns_head("nvme0c1n1"),
            None,
            "a multipath hidden path is not a /dev head"
        );
        assert_eq!(
            is_ns_head("nvme1c2n1"),
            None,
            "a multipath hidden path node (S=1, C=2) is not a /dev head"
        );
        assert_eq!(
            is_ns_head("nvme1c2n1p1"),
            None,
            "a multipath path partition is not a /dev head"
        );
    }

    #[test]
    fn vmd_domain_is_refused_by_the_host_check_before_prepare_writes() {
        let e = host_check_dev("spdk:10000:03:00.0").unwrap_err();
        assert!(e.contains("VMD") && e.contains("kernel:"), "{e}");
    }

    /// adr 0760 am. 2 / adr 0611: the store-format gate is EX_CONFIG (78), the daemon's code for the same meaning, so the
    /// unit's RestartPreventExitStatus and the entry's FLASHSTORE_HOLD_EXIT keep it from restarting. Every other store
    /// error stays a policy refusal (3).
    #[test]
    fn store_format_refusals_are_exit_78_and_other_store_errors_stay_3() {
        let dev = "kernel:/dev/nvme0n1";
        let (c, m) = super::store_gate_err(
            &store::error::StoreError::Newer(
                "store format version 9 features [] is newer than this build".into(),
            ),
            dev,
        );
        assert_eq!(c, 78, "{m}");
        assert!(m.contains("newer than this build"), "{m}");

        let (c, m) = super::store_gate_err(
            &store::error::StoreError::UpgradeNeeded(
                "offline step(s) [\"omap_lsm\"] needed".into(),
            ),
            dev,
        );
        assert_eq!(c, 78, "{m}");
        assert!(
            m.starts_with("store upgrade needed: ")
                && m.contains("croit-flashstore-tool upgrade --dev kernel:/dev/nvme0n1"),
            "{m}"
        );

        for e in [
            store::error::StoreError::Corrupt("bad root".into()),
            store::error::StoreError::NotFormatted,
            store::error::StoreError::Invalid("caller bug"),
        ] {
            let (c, m) = super::store_gate_err(&e, dev);
            assert_eq!(c, 3, "{e}: {m}");
        }
    }

    /// Feed a real CRC-valid future superblock through the initial probe and the
    /// discovered-device loop. No OSD identity or data dir can be read from this format.
    #[cfg(feature = "lab")]
    #[test]
    fn from_device_initial_probe_refuses_newer_format_in_both_modes() {
        use store::layout::{FORMAT_VERSION, SB_MAGIC};
        let path = std::env::temp_dir().join(format!("fd-newer-{}", std::process::id()));
        let mut head = vec![0u8; 4096];
        head[..8].copy_from_slice(SB_MAGIC);
        head[8..12].copy_from_slice(&(FORMAT_VERSION + 1).to_le_bytes());
        let sum = store::codec::crc(&head[..20]);
        head[20..24].copy_from_slice(&sum.to_le_bytes());
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(64 << 20).unwrap();
        drop(file);
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.write_all(&head).unwrap();
            file.write_all(&head).unwrap();
        }
        let specs = vec![format!("file:{}", path.display())];
        let conf = osddir::Conf::default();
        for all in [false, true] {
            let e = super::from_device_one(&[], &specs[0], "ceph", &conf, None, all).unwrap_err();
            assert!(
                matches!(&e, super::FdErr::Format(m) if m.contains("newer than this build")),
                "{e:?}"
            );
            assert_eq!(super::fd_exit(0, &e), 78);
            // Inject the discovered namespace list, using the production batch loop.
            let (rc, rows) = super::from_device_scan(&[], all, &specs, "ceph", &conf, None);
            assert_eq!(rc, 78);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].0["status"], "refused");
            assert_eq!(rows[0].0["dev"], specs[0]);
            assert!(
                rows[0].0["error"]
                    .as_str()
                    .unwrap()
                    .contains("newer than this build")
            );
            assert!(rows[0].1.is_none());
        }
        std::fs::remove_file(path).unwrap();
    }

    /// adr 0760 am. 2 / adr 0611: the store-format refusal (EX_CONFIG 78) of the store gate reaches the
    /// `--from-device` exit unchanged, and the `--all` batch keeps it when another device is a refusal (3) or a
    /// runtime error (1): the operator must run the offline upgrade step, and the unit must not restart-loop.
    #[test]
    fn from_device_keeps_the_store_format_exit_78() {
        let (c, m) = super::store_gate_err(
            &store::error::StoreError::UpgradeNeeded(
                "offline step(s) [\"omap_lsm\"] needed".into(),
            ),
            "kernel:/dev/nvme0n1",
        );
        assert_eq!(c, 78, "{m}");
        // one `--dev`: the format refusal of the normal activate path reaches the exit as 78, not 1
        let format = super::fd_activate_err(c, m.clone());
        assert!(matches!(format, super::FdErr::Format(_)), "{format:?}");
        assert_eq!(super::fd_exit(0, &format), 78, "{m}");
        // `--all`: 78 wins over a runtime error and over a refusal, in either order
        assert_eq!(
            super::fd_exit(
                super::fd_exit(0, &format),
                &super::FdErr::Runtime("boom".into())
            ),
            78
        );
        assert_eq!(
            super::fd_exit(
                super::fd_exit(0, &format),
                &super::FdErr::Refused("held".into())
            ),
            78
        );
        // the other codes are unchanged: 3 over 1, and a device without a store changes nothing
        assert_eq!(super::fd_exit(0, &super::fd_activate_err(3, m.clone())), 3);
        assert_eq!(super::fd_exit(0, &super::fd_activate_err(1, m.clone())), 1);
        let mut rc = super::fd_exit(0, &super::FdErr::Runtime("boom".into()));
        rc = super::fd_exit(rc, &super::FdErr::Refused("held".into()));
        assert_eq!(rc, 3, "a refusal still wins over a runtime error");
        assert_eq!(super::fd_exit(rc, &format), 78, "78 wins at the end too");
        assert_eq!(super::fd_exit(78, &super::FdErr::Skip), 78);
    }

    #[cfg(any(feature = "lab", feature = "spdk", feature = "kernel-nvme"))]
    #[test]
    fn activate_open_error_classifies_transient_not_ready_vs_permanent_in_use() {
        // held by a running OSD/tool (or mounted/partitioned): permanent refusal, no retry
        let (c, m) = device_open_err(
            DEV,
            "/dev/nvme0n1: in use (mounted, partition/holder active, or opened by another OSD or tool)",
        );
        assert_eq!(c, 3, "{m}");
        assert!(m.starts_with("device kernel:/dev/nvme0n1:"), "{m}");

        // a device that is not there/openable yet (slow udev, controller not bound yet, transient EIO): retryable
        for e in [
            "/dev/nvme0n1: No such file or directory (os error 2)",
            "/dev/nvme0n1: No such device (os error 19)",
            "/dev/nvme0n1: Input/output error (os error 5)",
        ] {
            let (c, m) = device_open_err(DEV, e);
            assert_eq!(c, 1, "{e}: {m}");
            assert!(
                m.starts_with("device kernel:/dev/nvme0n1 not ready:")
                    && m.contains(" not ready: ")
                    && m.contains(e),
                "{e}: {m}"
            );
        }
    }
}
