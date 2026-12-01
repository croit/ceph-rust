// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! `mkfs`: generate osd uuid + cephx secret, `osd new` via the mon, write identity + superblock
//! (spec osd-lifecycle.md 1, 1.2).
use crate::{arg, num_opt};
use cephx::keyring::Keyring;
use cephx::{CryptoKey, KeyType};
use denc::types::{Time, Uuid};
use messages::{CompatSet, OsdSuperblock};
use monc::{MonClient, MonEvent};
use nvme::any::{AnyCtrl, DevSpec};
#[cfg(feature = "lab")]
use osd::FileMetaStore;
use osd::nvmestore;
use osd::{Identity, MetaStore};
use outfmt::Format;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

/// The omap engine of a fresh store whose mkfs/prepare names none (`--omap-engine`, `--omap-lsm`, conf
/// `flashstore_omap_engine` / `flashstore_omap_lsm`): the omap LSM (adr 0610). The B+tree engine stays available.
pub(crate) const DEFAULT_OMAP_ENGINE: &str = "lsm";

/// Parse before opening/discarding any native device. Existing-store selection
/// remains persistent; these flags never convert an engine in place.
pub(crate) fn engine_options(a: &[String]) -> Result<Option<&'static str>, String> {
    let legacy = a.iter().any(|x| x == "--omap-lsm");
    let engine = arg(a, "--omap-engine");
    if a.iter().any(|x| x == "--omap-engine") && engine.is_none() {
        return Err("--omap-engine needs btree|lsm|rocksdb|splinterdb".into());
    }
    if legacy && engine.as_deref().is_some_and(|engine| engine != "lsm") {
        return Err("--omap-lsm conflicts with --omap-engine".into());
    }
    let selected = match engine.as_deref() {
        None if legacy => Some("lsm"),
        None => None,
        Some("btree") => Some("btree"),
        Some("lsm") => Some("lsm"),
        Some("rocksdb") => Some("rocksdb"),
        Some("splinterdb") => Some("splinterdb"),
        Some(e) => return Err(format!("unknown OMAP engine {e:?}")),
    };
    if selected == Some("rocksdb") && !cfg!(feature = "rocksdb") {
        return Err("RocksDB requires a build with --features rocksdb".into());
    }
    if selected == Some("splinterdb") {
        if !cfg!(feature = "splinterdb") {
            return Err("SplinterDB requires a build with --features splinterdb".into());
        }
        let capacity = arg(a, "--splinterdb-capacity")
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| *v >= 128 << 20 && v.is_multiple_of(128 << 10));
        if capacity.is_none() {
            return Err(
                "--splinterdb-capacity requires bytes per shard, >=128MiB and 128KiB aligned"
                    .into(),
            );
        }
        if arg(a, "--splinterdb-dir").is_none() {
            return Err("SplinterDB requires --splinterdb-dir".into());
        }
    }
    // Backing settings can be inherited for a different engine. Only selecting
    // SplinterDB requires its feature; an existing unsupported SDB header is
    // still refused by the persistent-format gate before mount/mutation.
    Ok(selected)
}

/// `--encrypt` cannot be combined with an OMAP engine that keeps its keys and values in its own file outside the native
/// device: RocksDB (`--rocksdb-dir`) and SplinterDB (`--splinterdb-dir`) are not on the device, so that data would stay
/// plaintext while the store claims encryption (adr 0763 point 4: every byte but the two superblock copies is
/// encrypted device data). The engine is the selection exactly as [`crate::lifecycle`] forwards it to the store mkfs:
/// `--omap-engine`, else the conf key `flashstore_omap_engine`. Runs before any database directory exists and before
/// the device is formatted; `Err` is a refusal (prepare exit 3).
pub(crate) fn encrypt_engine_guard(
    a: &[String],
    opts: &std::collections::BTreeMap<String, String>,
) -> Result<(), String> {
    if !crate::flag(a, "--encrypt") {
        return Ok(());
    }
    let Some(engine) = arg(a, "--omap-engine")
        .or_else(|| opts.get("flashstore_omap_engine").cloned())
        .filter(|e| !e.is_empty())
    else {
        return Ok(());
    };
    let dir = match engine.as_str() {
        "rocksdb" => "--rocksdb-dir",
        "splinterdb" => "--splinterdb-dir",
        _ => return Ok(()),
    };
    Err(format!(
        "--encrypt cannot be combined with the {engine} OMAP engine: it keeps OMAP keys and values in {dir} outside \
         the encrypted device, where they would be plaintext (adr 0763 encrypts everything on the device but the two \
         superblock copies); use --omap-engine btree or --omap-engine lsm"
    ))
}

#[cfg(feature = "splinterdb")]
pub(crate) fn splinter_config(
    a: &[String],
) -> Result<Option<store::splinter_omap::Config>, String> {
    let Some(root) = arg(a, "--splinterdb-dir") else {
        return Ok(None);
    };
    let capacity = arg(a, "--splinterdb-capacity")
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| "invalid --splinterdb-capacity")
        })
        .transpose()?
        .unwrap_or(0);
    let mut cfg = store::splinter_omap::Config::new(root.into(), capacity);
    cfg.io = arg(a, "--splinterdb-io")
        .as_deref()
        .unwrap_or("buffered")
        .parse()
        .map_err(str::to_owned)?;
    cfg.prefetch_bytes = arg(a, "--splinterdb-prefetch-bytes")
        .as_deref()
        .unwrap_or("1048576")
        .parse()
        .map_err(|_| "invalid --splinterdb-prefetch-bytes")?;
    cfg.scan_readahead_pages = arg(a, "--splinterdb-scan-readahead-pages")
        .as_deref()
        .unwrap_or("4")
        .parse()
        .map_err(|_| "invalid --splinterdb-scan-readahead-pages")?;
    cfg.cache_stats = a.iter().any(|s| s == "--splinterdb-cache-stats");
    // Creation-only image mode: no library log; barriers checkpoint (native WAL only).
    cfg.no_log = a.iter().any(|s| s == "--splinterdb-no-log");
    #[cfg(feature = "lab")]
    let cfg = {
        let mut cfg = cfg;
        cfg.allow_non_nvme = a.iter().any(|v| v == "--splinterdb-lab-filesystem");
        cfg
    };
    Ok(Some(cfg))
}
pub(crate) fn configure_splinter(a: &[String]) -> Result<(), String> {
    #[cfg(feature = "splinterdb")]
    {
        let cfg = splinter_config(a);
        if engine_options(a)? == Some("splinterdb") {
            let shards = store_shards(a)?;
            cfg.as_ref()
                .map_err(Clone::clone)?
                .as_ref()
                .ok_or("SplinterDB requires root")?
                .validate_provision(shards, 64 << 20)
                .map_err(|e| e.to_string())?;
        }
        nvmestore::set_splinterdb_config_result(cfg);
    }
    #[cfg(not(feature = "splinterdb"))]
    let _ = engine_options(a)?;
    Ok(())
}

fn kv(t: &str) -> std::collections::BTreeMap<String, String> {
    t.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect()
}

/// The `mkfs` subcommand's refusal of an encryption flag (usage error, exit 2): `mkfs` writes neither a drive-side
/// (Opal) nor a store-side (XTS) encrypted OSD - the first needs the mon lockbox custody and the rootfs OSD dir, the
/// second the mon-custodied root secret - so both are refused here instead of writing a plaintext store (adr 0758
/// point 5, adr 0763 point 9). Each message names the `prepare` command that can. Pure, unit-tested.
fn encryption_flag_refusal(a: &[String]) -> Option<&'static str> {
    if crate::flag(a, "--sed-opal") {
        return Some(
            "mkfs cannot provision an Opal-encrypted OSD (it would leave the store unencrypted): use \
             `prepare --dev SPEC --id N --sed-opal`, which resolves the mon key custody first",
        );
    }
    if crate::flag(a, "--encrypt") {
        return Some(
            "mkfs cannot create an encrypted store (it would write a plaintext store): use \
             `prepare --dev SPEC --id N --encrypt`, which resolves the mon key custody and formats the store encrypted",
        );
    }
    None
}

/// `mkfs`: format (if needed) and register the OSD. `--format json|json-pretty` prints the provisioning document
/// ([`prov_doc`]); the plain lines are unchanged. A failure prints the command's failure document and its unchanged
/// exit code.
pub fn run(a: &[String], f: Format) -> i32 {
    if let Some(m) = encryption_flag_refusal(a) {
        return crate::usage_err(m);
    }
    if let Err(e) = requested_id(a) {
        return crate::usage_err(&e);
    }
    let dev = arg(a, "--dev").or_else(|| arg(a, "--data"));
    let p = match provision(a, NO_ADMIT) {
        Ok(p) => p,
        Err(e) => {
            return crate::ops::fail_doc(
                f,
                &format!("mkfs: {e}"),
                crate::devopen::exit_code(&e),
                json!({"command": "mkfs", "errors": 1, "dev": dev}),
                None,
            );
        }
    };
    if f.is_json() {
        println!(
            "{}",
            f.doc(&prov_doc(&p, dev.as_deref().unwrap_or_default()))
        );
    } else if p.already {
        println!(
            "osd.{} already provisioned in {} (osd_fsid {})",
            p.id, p.desc, p.osd_uuid
        );
    } else {
        println!(
            "provisioned osd.{} (osd_fsid {}, cluster {}, class {}) in {}",
            p.id, p.osd_uuid, p.cluster_fsid, p.class, p.desc
        );
    }
    0
}

/// JSON document of a provisioned OSD: shared by `mkfs` and `prepare` (which fills in the OSD dir it wrote; `mkfs`
/// writes none, so `data_dir` stays null).
pub(crate) fn prov_doc(p: &Prov, dev: &str) -> serde_json::Value {
    let ids = p.ident.as_ref().map(|i| i.device_id()).unwrap_or_default();
    json!({"osd_id": p.id, "osd_uuid": p.osd_uuid, "cluster_fsid": p.cluster_fsid, "dev": dev,
        "device_ids": ids, "size_bytes": p.size, "crush_device_class": p.class,
        "data_dir": None::<String>, "already_prepared": p.already})
}

/// An explicit identity must never silently become automatic OSD allocation.
pub(crate) fn requested_id(a: &[String]) -> Result<Option<i64>, String> {
    let Some(i) = a.iter().position(|s| s == "--id") else {
        return Ok(None);
    };
    let value = a.get(i + 1).ok_or("--id: missing value")?;
    value
        .parse::<i32>()
        .ok()
        .filter(|id| *id >= 0)
        .map(|id| Some(i64::from(id)))
        .ok_or_else(|| {
            format!(
                "--id: expected an OSD id in 0..={}, got {value:?}",
                i32::MAX
            )
        })
}

/// Fresh osd uuid + cephx secret.
/// `keyed` = the cluster uses cephx; without a bootstrap keyring (auth none) the OSD gets no key.
fn new_secrets(a: &[String], keyed: bool) -> Result<(Uuid, String), String> {
    let uuid = match arg(a, "--osd-uuid") {
        Some(u) => Uuid::parse(&u).map_err(|e| format!("--osd-uuid: {e}"))?,
        None => cephx::challenge::random_uuid_v4().map_err(|e| format!("random uuid: {e:?}"))?,
    };
    if !keyed {
        return Ok((uuid, String::new()));
    }
    let k = CryptoKey::generate(KeyType::Aes256Krb5, Time::now().to_wire())
        .map_err(|e| format!("key generation: {e:?}"))?;
    Ok((
        uuid,
        k.to_base64().map_err(|e| format!("key encoding: {e:?}"))?,
    ))
}

/// Store shards when neither `--store-shards` nor the conf asks for a count (adr 0160): a fixed count, because `prepare`
/// cannot know the core budget the OSD runs with later.
pub(crate) const DEFAULT_STORE_SHARDS: u32 = 8;

/// `--store-shards auto|N` (alias `--shards`; default [`DEFAULT_STORE_SHARDS`]; `auto` = the same, never a core count;
/// adr 0160).
pub(crate) fn store_shards(a: &[String]) -> Result<u32, String> {
    let v = arg(a, "--store-shards")
        .or_else(|| arg(a, "--shards"))
        .unwrap_or_else(|| "auto".into());
    Ok(store::layout::StoreShards::parse(&v)?.resolve(DEFAULT_STORE_SHARDS as usize))
}

/// Result of opening the device store.
struct Opened {
    meta: Box<dyn MetaStore>,
    desc: String,
    ident: Option<nvme::health::Ident>,
    size: u64,
}

/// How long a bootstrap mon session waits: `osd new` and the reuse verification of `prepare`.
const MON_TIMEOUT: Duration = Duration::from_secs(60);
/// The error of a mon session that ran out [`MON_TIMEOUT`] without the OSD map: a runtime failure (exit 1), never a
/// refusal - the `--wipe` pre-flight cannot decide without the mon, but the mon may come back.
const MON_MAP_TIMEOUT_ERR: &str = "timed out fetching the mon's osd map";
/// How long one probe read waits for its completion before the loud timeout fires.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one zero write of `zap` waits for its completion before the loud timeout fires.
const ZERO_TIMEOUT: Duration = Duration::from_secs(10);
/// Bytes probed at the start of the namespace (adr 0655 am. 2).
pub(crate) const PROBE_HEAD_BYTES: u64 = 1 << 20;
/// Bytes probed at the end of the namespace.
pub(crate) const PROBE_TAIL_BYTES: u64 = 1 << 20;

/// One probed range: byte offset from the namespace start, length, and what the refusal names it as.
type ProbeRange = (u64, u64, &'static str);

/// The ranges the blank probe reads, and nothing else (adr 0655 am. 2):
///
/// - `[0, min(capacity, 1 MiB))`, "the first MiB": the GPT primary header and its partition entries, the MBR/boot
///   sector, the ext2/3/4 superblock, the bluestore/XFS/LUKS labels, the btrfs primary superblock, and this store's own
///   plaintext superblock copies and shard directory (see [`PROBE_HEAD_BYTES`]);
/// - `[capacity - min(capacity, 1 MiB), capacity)`, "the last MiB": the GPT backup header and its partition entries.
///
/// A device is blank when every byte of these ranges is zero. The bytes between them are not read, so a blank verdict
/// covers exactly these ranges - data that lives only in between is not detected.
fn probe_ranges(cap: u64) -> [ProbeRange; 2] {
    let head = PROBE_HEAD_BYTES.min(cap);
    let tail = PROBE_TAIL_BYTES.min(cap);
    [
        (
            0,
            head,
            "the first MiB: partition table, filesystem superblocks, the store's superblock copies and shard directory",
        ),
        (cap - tail, tail, "the last MiB: backup partition table"),
    ]
}

/// The probe's only device access: the bytes of a namespace, in bounded reads. Production is [`CtrlIo`] (a store
/// controller queue) and the claimed sed-opal namespace handle; the tests feed a byte image. Every method can fail: a
/// probe never treats a value it could not read as "blank".
pub trait ProbeIo {
    /// The namespace's payload in bytes.
    fn capacity_bytes(&self) -> Result<u64, String>;
    /// The namespace's logical block size (the alignment of every read).
    fn lba_size(&self) -> Result<u64, String>;
    /// Largest single read the device accepts (a controller's `max_xfer_lbas` report): a probe chunk never exceeds it.
    fn max_read_bytes(&self) -> Result<u64, String>;
    /// `len` bytes at `offset`, both whole LBAs of the device.
    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String>;
}

/// The one write `zap` makes: zero `len` bytes at `offset`, both whole LBAs, at most
/// [`ProbeIo::max_read_bytes`] in one command. Kept apart from [`ProbeIo`] so the used-device probe stays read-only:
/// a double that only proves blankness cannot be asked to write.
trait ZeroWrite: ProbeIo {
    fn write_zeros_at(&mut self, offset: u64, len: usize) -> Result<(), String>;
}

/// The loud line a probe read that outlives its timeout prints (the exact form the lab greps for).
#[cfg(any(target_os = "linux", test))]
fn probe_timeout_line(timeout: Duration) -> String {
    format!(
        "WARNING TIMEOUT device probe read exceeded {}s (used-device check)",
        timeout.as_secs()
    )
}

/// The loud line a `zap` zero write that outlives its timeout prints (the same form as [`probe_timeout_line`]).
fn write_timeout_line(timeout: Duration) -> String {
    format!(
        "WARNING TIMEOUT zero write exceeded {}s (zap)",
        timeout.as_secs()
    )
}

/// One blocking device read under its timeout ([`read_within`] with [`PROBE_TIMEOUT`]): the sed-opal namespace handle
/// reads with a plain `pread`, which has no completion to poll, so the wait is a watchdog around it.
#[cfg(any(target_os = "linux", test))]
fn probe_read(read: impl FnOnce() -> Result<Vec<u8>, String> + Send) -> Result<Vec<u8>, String> {
    read_within(PROBE_TIMEOUT, read)
}

/// Wait at most `timeout` for one blocking device read that runs on a scoped thread: a read that outlives it prints
/// [`probe_timeout_line`] and then fails closed - the scope joins the read before this returns, so its bytes are never
/// taken as "blank" and the error arrives once the read is done.
#[cfg(any(target_os = "linux", test))]
fn read_within(
    timeout: Duration,
    read: impl FnOnce() -> Result<Vec<u8>, String> + Send,
) -> Result<Vec<u8>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        let _ = s.spawn(move || {
            let _ = tx.send(read());
        });
        match rx.recv_timeout(timeout) {
            Ok(Ok(b)) => Ok(b),
            Ok(Err(e)) => Err(e),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                eprintln!("{}", probe_timeout_line(timeout));
                // the scope joins the read before this returns: a slow device fails the probe, never "blank"
                Err("device probe read timed out".into())
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err("device probe read thread gone".into())
            }
        }
    })
}

/// [`ProbeIo`] over one queue of an opened store controller, used for the whole probe.
struct CtrlIo {
    dev: nvme::any::AnyDev,
    lba: u64,
    max_read: u64,
    capacity: u64,
}

impl CtrlIo {
    fn new(ctrl: &AnyCtrl) -> Result<Self, String> {
        use nvme::BlockDev;
        let dev = ctrl.open_queue()?;
        let g = dev.geometry();
        let lba = u64::from(g.lba_size);
        Ok(Self {
            dev,
            lba,
            max_read: u64::from(g.max_xfer_lbas).max(1) * lba,
            capacity: g.capacity_bytes(),
        })
    }
}

impl ProbeIo for CtrlIo {
    fn capacity_bytes(&self) -> Result<u64, String> {
        Ok(self.capacity)
    }

    fn lba_size(&self) -> Result<u64, String> {
        Ok(self.lba)
    }

    fn max_read_bytes(&self) -> Result<u64, String> {
        Ok(self.max_read)
    }

    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        use nvme::BlockDev;
        let buf = self.dev.alloc_buf(len);
        self.dev
            .submit_read(offset / self.lba, buf, 1)
            .map_err(|e| format!("probe read: {:?}", e.err))?;
        let mut out = Vec::new();
        let t0 = std::time::Instant::now();
        while out.is_empty() {
            self.dev.poll(0, &mut out);
            if t0.elapsed() > PROBE_TIMEOUT {
                eprintln!(
                    "WARNING TIMEOUT device probe read exceeded {}s (used-device check)",
                    PROBE_TIMEOUT.as_secs()
                );
                return Err("probe read timed out".into());
            }
        }
        let c = out.pop().ok_or("probe read")?;
        c.result.map_err(|e| format!("probe read: {e:?}"))?;
        let b = c.buf.as_ref().ok_or("probe read: no buffer")?;
        Ok(nvme::IoBuf::as_slice(b).to_vec())
    }
}

impl ZeroWrite for CtrlIo {
    /// One zero write through the controller queue under [`ZERO_TIMEOUT`]: a device that stops completing fails the
    /// zap loudly instead of hanging it.
    fn write_zeros_at(&mut self, offset: u64, len: usize) -> Result<(), String> {
        use nvme::BlockDev;
        let mut buf = self.dev.alloc_buf(len);
        nvme::IoBuf::as_mut_slice(&mut buf).fill(0);
        self.dev
            .submit_write(offset / self.lba, buf, 0)
            .map_err(|e| format!("zero write: {:?}", e.err))?;
        let mut out = Vec::new();
        let t0 = std::time::Instant::now();
        while out.is_empty() {
            self.dev.poll(0, &mut out);
            if t0.elapsed() > ZERO_TIMEOUT {
                eprintln!("{}", write_timeout_line(ZERO_TIMEOUT));
                return Err("zero write timed out".into());
            }
        }
        let c = out.pop().ok_or("zero write")?;
        c.result.map_err(|e| format!("zero write: {e:?}"))?;
        Ok(())
    }
}

/// The geometry [`blank_probe`] reads once and every chunk check needs.
#[derive(Clone, Copy)]
struct ProbeGeo {
    cap: u64,
    lba: u64,
    max_read: u64,
}

/// The geometry one probe run needs; a device that reports no capacity is an error, never "blank".
fn probe_geo(io: &mut dyn ProbeIo) -> Result<ProbeGeo, String> {
    let geo = ProbeGeo {
        cap: io.capacity_bytes()?,
        lba: io.lba_size()?,
        max_read: io.max_read_bytes()?,
    };
    if geo.cap == 0 {
        return Err("the device reports no capacity".into());
    }
    Ok(geo)
}

/// One probed range read in chunks of at most [`ProbeIo::max_read_bytes`] (whole LBAs, rounded down): `f` sees every
/// chunk in offset order, and the first chunk it answers `Some` with ends the range with that answer.
fn probe_chunks(
    io: &mut dyn ProbeIo,
    geo: ProbeGeo,
    range: ProbeRange,
    mut f: impl FnMut(u64, &[u8]) -> Option<String>,
) -> Result<Option<String>, String> {
    let (base, len, _) = range;
    let end = (base + len).min(geo.cap);
    if base >= end {
        return Ok(None);
    }
    // a chunk is at most one `max_read` and always whole LBAs
    let chunk = (geo.max_read / geo.lba).max(1) * geo.lba;
    let mut at = base / geo.lba;
    let last = end.div_ceil(geo.lba);
    while at < last {
        let lbas = ((last - at) * geo.lba).min(chunk) / geo.lba;
        let off = at * geo.lba;
        let n = ((lbas * geo.lba) as usize).min((geo.cap - off) as usize);
        let b = io.read_at(off, n)?;
        if let Some(answer) = f(off, &b) {
            return Ok(Some(answer));
        }
        at += lbas;
    }
    Ok(None)
}

/// One probed range checked for non-zero bytes: the reason a non-zero byte is there (`None` = every byte of the range is
/// zero).
fn probe_range(
    io: &mut dyn ProbeIo,
    geo: ProbeGeo,
    range: ProbeRange,
) -> Result<Option<String>, String> {
    let (_, _, what) = range;
    probe_chunks(io, geo, range, |off, b| {
        b.iter()
            .position(|&x| x != 0)
            .map(|i| format!("non-zero data at byte {} ({what})", off + i as u64))
    })
}

/// The used-device probe (adr 0655 am. 2): why the namespace is NOT blank, `None` = blank in every byte it checks.
///
/// It reads exactly the ranges of [`probe_ranges`], chunked by the device's largest read, with the loud
/// [`PROBE_TIMEOUT`]. Reads only and fail closed: a probe error is an error, never "blank". The residual limit is that
/// only those ranges are read - a device is proven blank within them, never across the whole namespace.
fn blank_probe(io: &mut dyn ProbeIo) -> Result<Option<String>, String> {
    let geo = probe_geo(io)?;
    for range in probe_ranges(geo.cap) {
        if let Some(why) = probe_range(io, geo, range)? {
            return Ok(Some(why));
        }
    }
    Ok(None)
}

/// `zap`'s erase pass over exactly the bytes [`probe_ranges`] names, chunked like [`blank_probe`] (at most one maximum
/// transfer per command, whole LBAs, offset order) and nothing outside them. Returns the number of zero bytes written.
/// A following probe therefore reads zeros wherever it looks, whatever the drive returns for deallocated blocks.
fn zero_probe_ranges(io: &mut dyn ZeroWrite) -> Result<u64, String> {
    let geo = probe_geo(io)?;
    let chunk = (geo.max_read / geo.lba).max(1) * geo.lba;
    let mut zeroed = 0u64;
    for (base, len, _) in probe_ranges(geo.cap) {
        let end = (base + len).min(geo.cap);
        if base >= end {
            continue;
        }
        let mut at = base / geo.lba;
        let last = end.div_ceil(geo.lba);
        while at < last {
            let lbas = ((last - at) * geo.lba).min(chunk) / geo.lba;
            let off = at * geo.lba;
            let n = ((lbas * geo.lba) as usize).min((geo.cap - off) as usize);
            io.write_zeros_at(off, n)?;
            zeroed += n as u64;
            at += lbas;
        }
    }
    Ok(zeroed)
}

/// What a `--wipe` decision was made on: the exact bytes of the ranges [`probe_ranges`] names, in offset order (adr 0034
/// am. 14). The pre-flight returns it and the claimed handle must read the same bytes before the first destructive step,
/// so a device another process wrote in between is refused instead of wiping what the approval never saw.
#[cfg(any(feature = "mon-std", test))]
#[derive(Debug)]
pub(crate) struct ProbeFingerprint(Vec<u8>);

#[cfg(any(feature = "mon-std", test))]
impl ProbeFingerprint {
    /// Does the device still hold exactly the bytes this decision was made on?
    fn matches(&self, now: &ProbeFingerprint) -> bool {
        self.0 == now.0
    }
}

/// The fingerprint of the device as `io` reads it now: the bytes of exactly the ranges [`probe_ranges`] names, read with
/// the same chunking as [`blank_probe`] and its loud timeout. Reads only, fail closed.
#[cfg(any(feature = "mon-std", test))]
fn probe_fingerprint(io: &mut dyn ProbeIo) -> Result<ProbeFingerprint, String> {
    let geo = probe_geo(io)?;
    let mut bytes = Vec::new();
    for range in probe_ranges(geo.cap) {
        probe_chunks(io, geo, range, |_, b| {
            bytes.extend_from_slice(b);
            None
        })?;
    }
    Ok(ProbeFingerprint(bytes))
}

/// Re-validate a `--wipe` decision through the handle that will do the destroying (adr 0034 am. 14): the pre-flight's
/// fingerprint must still be what the device holds. `Err` refuses (exit 3) with nothing changed - the approval was for
/// other bytes; a re-run decides again.
#[cfg(any(feature = "mon-std", test))]
pub(crate) fn wipe_recheck(
    approved: &ProbeFingerprint,
    io: &mut dyn ProbeIo,
    dev: &str,
) -> Result<(), String> {
    let now = probe_fingerprint(io).map_err(|e| format!("{dev}: {e}"))?;
    if approved.matches(&now) {
        return Ok(());
    }
    Err(format!(
        "refused: {dev}: the device changed between the --wipe decision and the claim, nothing was changed: re-run"
    ))
}

/// [`blank_probe`] on a store controller: why the device is NOT empty, if so. Reads only; never touches a device it
/// cannot attribute, fail closed.
fn looks_used(ctrl: &AnyCtrl) -> Result<Option<String>, String> {
    let mut io = CtrlIo::new(ctrl)?;
    blank_probe(&mut io)
}

/// What a `zap` erased.
struct Zapped {
    /// The device answered the whole-namespace deallocate (it reports DSM support); `false` = zeroed only.
    deallocated: bool,
    /// The number of zero bytes written over the ranges [`probe_ranges`] names.
    zeroed_bytes: u64,
}

/// Refuse an incompatible namespace before any erase, or format it under [`AnyCtrl::ensure_4k`]'s scope rules
/// before deallocating, zeroing and verifying. Formatting consumes the controller; no IO queue may be open yet.
/// The second result is the old format when Format NVM ran, otherwise `None`.
fn zap_with_format<C>(
    ctrl: C,
    current_format: Option<String>,
    format_lba4k: bool,
    ensure_4k: impl FnOnce(C) -> Result<(C, Option<String>), String>,
    erase: impl FnOnce(C) -> Result<Zapped, String>,
) -> Result<(Zapped, Option<String>), String> {
    let (ctrl, formatted_from) = if let Some(cur) = current_format {
        if !format_lba4k {
            return Err(format!(
                "refused: namespace format {cur}: zap writes and verifies plain 4096-byte blocks; pass \
                 --format-lba4k to format it to 4096+0 first (DESTROYS data, like prepare --format-lba4k)"
            ));
        }
        let t0 = std::time::Instant::now();
        let result = ensure_4k(ctrl)?;
        eprintln!("zap: Format NVM done in {} ms", t0.elapsed().as_millis());
        result
    } else {
        (ctrl, None)
    };
    Ok((erase(ctrl)?, formatted_from))
}

/// The erase a `zap` runs, without touching the Opal state: deallocate the whole namespace (the DSM path `mkfs` uses),
/// write zeros over exactly the bytes a following `prepare` reads to decide "blank" - independent of what the drive
/// returns for deallocated blocks - and verify with that same probe. A device that is still not blank is a failure
/// that names the first non-zero byte.
fn erase_namespace(ctrl: &AnyCtrl) -> Result<Zapped, String> {
    let g = ctrl.geometry();
    if g.lba_count == 0 {
        return Err("the device reports no capacity".into());
    }
    let lba = u64::from(g.lba_size);
    let deallocated = if g.dealloc {
        let t0 = std::time::Instant::now();
        let n = deallocate_namespace(ctrl)?;
        eprintln!(
            "zap: deallocated {n} LBAs ({} GiB) in {} ms",
            (n * lba) >> 30,
            t0.elapsed().as_millis()
        );
        true
    } else {
        eprintln!("zap: the device reports no deallocate support: zeroing the probe ranges only");
        false
    };
    let mut io = CtrlIo::new(ctrl)?;
    let zeroed_bytes = zero_probe_ranges(&mut io)?;
    match blank_probe(&mut io)? {
        None => Ok(Zapped {
            deallocated,
            zeroed_bytes,
        }),
        Some(why) => Err(format!("the device is not blank after the zap ({why})")),
    }
}

/// The Opal rule of a `zap`, pure: a drive whose controller reports `LockingEnabled` is refused and pointed at the
/// commands that own the Opal state (`zap` never touches it); an unlocked drive passes. `None` = the drive could not
/// be probed (not a refusal, see [`zap_opal_guard`]).
fn zap_opal_refusal(dev: &str, locking: Option<bool>) -> Option<String> {
    if locking != Some(true) {
        return None;
    }
    Some(format!(
        "refused: {dev}: the drive reports Opal locking enabled: zap never touches Opal state; make it a plain \
         disk with `croit-flashstore-tool sed-reset --device {dev} --yes-destroy-all-data` (or \
         `sed-psid-revert`) first"
    ))
}

/// The Opal state `zap` never touches, read with the kernel sed-opal discovery ([`crate::sed_cli::drive_locking`]: one
/// read-only `IOC_OPAL_GET_STATUS` through the controller's namespace node). A controller without a kernel namespace
/// node - the SPDK tier (`vfio-pci`/`uio_pci_generic`) or a `file:` device - cannot be probed: the zap says so loudly
/// and proceeds, because it changes no Opal state either way (docs/reference/croit-flashstore-tool.md).
fn zap_opal_guard(dev: &str) -> Result<(), String> {
    let locking = crate::sed_cli::drive_locking(dev);
    if let Some(m) = zap_opal_refusal(dev, locking) {
        return Err(m);
    }
    if locking.is_none() {
        eprintln!(
            "zap: WARNING the Opal state of {dev} could not be read (no kernel namespace node for this device): zap \
             does not touch Opal state; `croit-flashstore-tool sed-status --device {dev}` reads it where the kernel \
             nvme driver owns the controller"
        );
    }
    Ok(())
}

/// `zap`: the explicit escape hatch that repurposes a disk deliberately (a disk of a dissolved cluster, a reused
/// drive). `prepare` and `mkfs --wipe` keep refusing a store of another cluster or of an OSD in service; `zap` is the
/// separate command for it and never asks the mon. It takes the same exclusive admission as the daemon and `prepare`
/// (kernel `O_EXCL` + flock, SPDK PCI claim) before anything is written, refuses a drive whose Opal locking is enabled
/// (it never touches Opal state). Before any destructive step, a namespace other than 4096+0 without PI is refused
/// (exit 3) unless `--format-lba4k` requests [`AnyCtrl::ensure_4k`] (same scope check as `prepare`, DESTROYS data).
/// Kernel devices already refuse incompatible formats at open. Then it deallocates the whole namespace, writes
/// plain 4096-byte zeros over the ranges the blank probe reads and verifies them blank.
///
/// Success JSON: `device`, `status` = `zapped`, `deallocated`, `zeroed_bytes`, `formatted_from` (old namespace format
/// string, e.g. `4096+64 (lbaf 5, pi 1)`, or null if unchanged; the new format is 4096+0 without PI).
/// Plain output names the same format change when one ran. All output formats keep exit 0 on success.
pub fn zap(a: &[String], f: Format) -> i32 {
    let Some(dev) = arg(a, "--dev") else {
        return crate::usage_err(
            "usage: croit-flashstore-tool zap --dev SPEC --yes-destroy-all-data [--format-lba4k] [--format plain|json|json-pretty]\n  \
             (SPEC = spdk:BDF[,ns=N] | kernel:/dev/nvmeXnY | file:PATH; destroys every byte on the device)\n  \
             zap writes and verifies plain 4096-byte blocks; --format-lba4k formats an incompatible SPDK namespace \
             to 4096+0 without PI first (DESTROYS data, same scope check as prepare)",
        );
    };
    if !crate::flag(a, "--yes-destroy-all-data") {
        return crate::usage_err(
            "zap: --yes-destroy-all-data is required: zap destroys every byte on the device",
        );
    }
    let fail = |m: &str, code: i32| {
        crate::ops::fail_doc(
            f,
            &format!("zap: {m}"),
            code,
            json!({"command": "zap", "errors": 1, "dev": dev}),
            None,
        )
    };
    let spec = match DevSpec::parse(&dev) {
        Ok(s) => s,
        Err(e) => return fail(&e, crate::devopen::exit_code(&e)),
    };
    if spec.is_dev_only() {
        eprintln!("zap: NOTE file: devices are DEV/LAB ONLY (production = spdk:PCI)");
    }
    // admission first, exactly as the daemon and `prepare` take it: nothing is written to a device another holder owns
    let ctrl = match crate::devopen::open(&spec, false, 0) {
        Ok(c) => c,
        Err(e) => return fail(&e.to_string(), e.exit_code()),
    };
    if let Err(e) = zap_opal_guard(&dev) {
        return fail(&e, crate::devopen::exit_code(&e));
    }
    let current_format = ctrl.needs_4k_format();
    let (z, formatted_from) = match zap_with_format(
        ctrl,
        current_format,
        crate::flag(a, "--format-lba4k"),
        AnyCtrl::ensure_4k,
        |ctrl| erase_namespace(&ctrl),
    ) {
        Ok(z) => z,
        Err(e) => return fail(&e, crate::devopen::exit_code(&e)),
    };
    let v = json!({
        "device": dev, "status": "zapped", "deallocated": z.deallocated, "zeroed_bytes": z.zeroed_bytes,
        "formatted_from": formatted_from
    });
    let format_change = formatted_from
        .as_ref()
        .map(|old| format!("formatted {old} to 4096+0 without PI; "))
        .unwrap_or_default();
    if f.is_json() {
        println!("{}", f.doc(&v));
    } else if z.deallocated {
        println!(
            "zapped {dev}: {format_change}deallocated the whole namespace and zeroed {} bytes, verified blank",
            z.zeroed_bytes
        );
    } else {
        println!(
            "zapped {dev}: {format_change}zeroed {} bytes (the device reports no deallocate support), verified blank",
            z.zeroed_bytes
        );
    }
    0
}

/// Conf key `bluestore_discard_on_mkfs` (Ceph's own name and default true) from an effective option map.
pub(crate) fn conf_discard_on_mkfs(opts: &std::collections::BTreeMap<String, String>) -> bool {
    !opts
        .get("bluestore_discard_on_mkfs")
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "false" | "0" | "no"))
}

/// Deallocate on (re)create unless `--no-discard` or `--conf` says `bluestore_discard_on_mkfs = false`.
fn discard_on_mkfs(a: &[String]) -> Result<bool, String> {
    if a.iter().any(|x| x == "--no-discard") {
        return Ok(false);
    }
    Ok(match arg(a, "--conf") {
        Some(p) => conf_discard_on_mkfs(&osddir::Conf::load(std::path::Path::new(&p))?.for_osd(-1)),
        None => true,
    })
}

/// The whole-namespace deallocate itself, shared by `mkfs` and `zap`: one DSM run over every LBA, bounded by the
/// crate's own loud `WARNING TIMEOUT deallocate-all` line. Returns the number of LBAs the device deallocated.
fn deallocate_namespace(ctrl: &AnyCtrl) -> Result<u64, String> {
    let mut dev = ctrl.open_queue()?;
    nvme::BlockDev::deallocate_all(&mut dev)
}

/// mkfs probes passthrough DSM (adr 0169 am. 8) and then deallocates the WHOLE namespace (also with `--store-size`: the
/// namespace belongs to the OSD) before the store format writes anything. After a Format NVM it still runs (not known
/// whether the format already deallocated). Returns the DSM probe verdict for the superblock. The probe always runs, also
/// with `--no-discard` / `bluestore_discard_on_mkfs = false`: it only deallocates LBA 0..8, which the store format of this
/// fresh store overwrites anyway, and without a verdict the OSD would run without runtime deallocate for the life of the
/// store. Skipping the whole-device deallocate does not change that.
fn discard_namespace(a: &[String], ctrl: &AnyCtrl) -> Result<Option<bool>, String> {
    let (verdict, discard) = dsm_probe_and_discard_choice(a, || ctrl.probe_dsm_at_mkfs())?;
    if !discard {
        eprintln!("mkfs: whole-device deallocate skipped (--no-discard)");
        return Ok(verdict);
    }
    let lba_size = u64::from(ctrl.geometry().lba_size);
    let t0 = std::time::Instant::now();
    let n = deallocate_namespace(ctrl).map_err(|e| format!("{e} (--no-discard skips it)"))?;
    eprintln!(
        "mkfs: deallocated {n} LBAs ({} GiB) in {} ms",
        (n * lba_size) >> 30,
        t0.elapsed().as_millis()
    );
    Ok(verdict)
}

/// The mkfs DSM probe (always runs, see [`discard_namespace`]; an error of the probe is a warning, never fatal) and whether the whole-device deallocate follows.
fn dsm_probe_and_discard_choice(
    a: &[String],
    probe: impl FnOnce() -> Result<Option<bool>, String>,
) -> Result<(Option<bool>, bool), String> {
    // a probe ERROR (e.g. EINVAL on a host whose passthrough rejects the probe buffers) never fails prepare: the verdict
    // stays unknown, so the OSD runs without runtime deallocate (BLKDISCARD at mkfs only), loudly
    let verdict = probe().unwrap_or_else(|e| {
        eprintln!(
            "mkfs: WARNING DSM probe failed ({e}): verdict stored as unknown, runtime deallocate off for this store; \
             re-prepare the OSD to retry"
        );
        None
    });
    if let Some(ok) = verdict {
        eprintln!(
            "mkfs: passthrough DSM probe: {}",
            if ok { "accepted" } else { "rejected" }
        );
    }
    Ok((verdict, discard_on_mkfs(a)?))
}

/// Open (formatting if needed) the NVMe store on `--dev` and return it as the OSD meta store. The pending
/// uuid/secret are persisted inside the store before the mon is contacted (crash after `osd new` must not leave
/// an orphan OSD). Refuse a foreign non-blank device unless `--wipe`.
///
/// `existing_key` is the root secret of the store already on the device (a re-run of an encrypted prepare that
/// resolved it read-only, see [`crate::sed::existing_store_key`]): an existing store is mounted with it and never
/// reformatted (adr 0763 point 9).
///
/// `wipe_check` is the caller's pre-flight for what a `--wipe` would destroy (adr 0034 am. 14): it gets the identity
/// the store on the device carries (`None` = the device holds no store, only the requested id is decided then) and the
/// OSD uuid this run registered or formats with ([`own_osd_uuid`]), read without writing to the device, and runs before
/// the first destructive step (Format NVM, the whole-namespace deallocate, the mkfs write). `Err` refuses with the
/// device untouched.
fn open_dev_store(
    a: &[String],
    spec: &str,
    admit: Admit,
    opal: Option<&Custody>,
    existing_key: Option<&store::encrypt::RootSecret>,
    wipe_check: WipeCheck<'_>,
) -> Result<Opened, String> {
    // the caller's spelling of the device, for the refusal messages of the `--wipe` pre-flight (the parsed `DevSpec`
    // below shadows `spec`)
    let spec_arg = spec;
    let requested_engine = engine_options(a)?;
    // a fresh store without an engine choice gets the omap LSM (adr 0610); `--omap-engine btree` keeps the B+tree
    // engine. An existing store keeps the engine it was made with (no implicit conversion). `--omap-pile` (adr 0815)
    // without an engine choice gets the B+tree engine: the pile tier is a tier of the tree omap (the store mkfs refuses
    // it together with any other engine).
    let engine = requested_engine.unwrap_or(if crate::flag(a, "--omap-pile") {
        "btree"
    } else {
        DEFAULT_OMAP_ENGINE
    });
    configure_splinter(a)?;
    #[cfg(feature = "rocksdb")]
    let rocks = if engine == "rocksdb" {
        let root = arg(a, "--rocksdb-dir")
            .ok_or("RocksDB requires --rocksdb-dir on an admitted filesystem")?;
        let cfg = store::rocks_omap::Config::new(root.clone().into());
        cfg.admit().map_err(|e| e.to_string())?;
        osd::nvmestore::set_store_options(&[("flashstore_rocksdb_dir".into(), root)])?;
        Some(cfg)
    } else {
        None
    };
    let spec = DevSpec::parse(spec)?;
    if spec.is_dev_only() {
        eprintln!("mkfs: NOTE file: devices are DEV/LAB ONLY (production = spdk:PCI)");
    }
    let mut ctrl = crate::devopen::open(&spec, true, 0)?;
    let wipe = a.iter().any(|x| x == "--wipe"); // re-create the store even if one exists (DESTROYS it)
    let g = ctrl.geometry();
    eprintln!(
        "mkfs: device lba {} B x {} ({} B), awupf {} lba, iu {} B, vwc {}, max_xfer {} lba",
        g.lba_size,
        g.lba_count,
        g.capacity_bytes(),
        g.awupf_lbas,
        g.iu_bytes,
        g.vwc,
        g.max_xfer_lbas
    );
    // one probe, fail closed (an error is never "not formatted": that would discard an existing store)
    let formatted = nvmestore::is_formatted(&ctrl)?;
    let fresh = wipe || !formatted;
    // The root secret this invocation opens the store with (adr 0763 point 9): the custody carries it when this call
    // formats or resumes an encrypted store, and an existing store's own key comes from the caller's read-only
    // resolution of the very custody its first run used. A plain store has none.
    let store_key: Option<store::encrypt::RootSecret> = if fresh {
        opal.and_then(|o| o.root_secret.clone())
    } else {
        existing_key
            .or_else(|| opal.and_then(|o| o.root_secret.as_ref()))
            .cloned()
    };
    if !fresh {
        // the head only: an encrypted store's shard directory is ciphertext (adr 0763 point 4)
        let sb = crate::devopen::read_sb_head(&ctrl).map_err(|e| e.to_string())?;
        // adr 0763 point 9: the store is encrypted at mkfs and never converted in place. Re-using a device that holds a
        // plain store while the caller asked for encryption would leave a marker that lies about the store.
        if sb.features & store::layout::FEAT_ENCRYPTED == 0 && store_key.is_some() {
            return Err(if existing_key.is_some() {
                format!(
                    "refused: the OSD's encryption marker names an encrypted store, but {spec:?} holds a plain one: the \
                     device and the OSD dir do not belong together"
                )
            } else {
                "refused: the device holds a store that is not encrypted, and --encrypt only formats an encrypted \
                 store at mkfs (an in-place conversion is a later step); pass --wipe to recreate it or prepare a \
                 fresh device"
                    .into()
            });
        }
        if let Some(wanted) = requested_engine {
            let actual = if sb.features & store::layout::FEAT_OMAP_ROCKSDB != 0 {
                "rocksdb"
            } else if sb.features & store::layout::FEAT_OMAP_SPLINTERDB != 0 {
                "splinterdb"
            } else if sb.features & store::layout::FEAT_OMAP_LSM != 0 {
                "lsm"
            } else {
                "btree"
            };
            if actual != wanted {
                return Err(format!(
                    "existing OMAP engine is {actual}, not {wanted}; no implicit conversion"
                ));
            }
        }
        #[cfg(feature = "splinterdb")]
        if sb.features & store::layout::FEAT_OMAP_SPLINTERDB != 0 {
            let cfg =
                splinter_config(a)?.ok_or("existing SplinterDB store requires --splinterdb-dir")?;
            for s in 0..sb.shards {
                store::splinter_omap::validate_binding(&cfg, &sb, s).map_err(|e| e.to_string())?;
            }
        }
    }
    if fresh
        && !wipe
        && let Some(why) = looks_used(&ctrl)?
    {
        return Err(format!(
            "refused: device is not empty ({why}); --wipe destroys it"
        ));
    }
    // A `--wipe` destroys whatever is on the device, so that is decided first (adr 0034 am. 14): the identity a store
    // carries is read without writing to the device (a read-only mount) and cleared with the caller - the mon must have
    // retired that OSD and the requested id must be free (or carry this run's own OSD uuid: a `prepare --wipe
    // --sed-opal/--encrypt` registered it before the store mkfs decides) - before Format NVM, the deallocate or the mkfs
    // write. A device without a store has nothing to identify, but it is still destroyed and the requested id is still
    // decided.
    if wipe {
        let ev = wipe_evidence_on(&ctrl, spec_arg, formatted)?;
        wipe_check(ev.as_ref(), own_osd_uuid(a, opal)?)?;
    }
    // the identity a fresh store will get; the target OSD dir is admitted before the device is touched
    let fresh_secrets = if fresh {
        let (uuid, secret) = match opal {
            Some(o) => (
                Uuid::parse(&o.osd_uuid).map_err(|e| format!("--osd-uuid: {e}"))?,
                o.cephx_secret.expose().to_owned(),
            ),
            None => new_secrets(a, true)?,
        };
        admit_plan(a, admit, &uuid, &secret)?;
        Some((uuid, secret))
    } else {
        None
    };
    // passthrough DSM verdict of the probe at this mkfs (adr 0169 am. 8), stored in the superblock
    #[cfg(feature = "splinterdb")]
    if engine == "splinterdb"
        && let Some((uuid, _)) = &fresh_secrets
    {
        let cfg = splinter_config(a)?.expect("required root validated");
        if cfg
            .directory(&uuid.0)
            .try_exists()
            .map_err(|e| e.to_string())?
        {
            return Err("SplinterDB identity directory already exists; refusing before native discard/format".into());
        }
    }
    if fresh {
        // ADR 0008: PLP only (no volatile write cache); lab override is explicit
        if g.vwc && !a.iter().any(|x| x == "--allow-vwc") {
            return Err(
                "refused: device has a volatile write cache (no PLP, adr 0008); --allow-vwc = lab only"
                    .into(),
            );
        }
        // the store wants 4096 B LBAs without metadata: Format NVM (destroys the namespace) only on request
        if let Some(cur) = ctrl.needs_4k_format() {
            if !a.iter().any(|x| x == "--format-lba4k") {
                return Err(format!(
                    "refused: namespace format is {cur}, store needs 4096+0: pass --format-lba4k to run NVMe Format NVM (DESTROYS all data)"
                ));
            }
            let t0 = std::time::Instant::now();
            let (c2, old) = ctrl.ensure_4k()?;
            ctrl = c2;
            eprintln!(
                "mkfs: Format NVM done in {} ms (was {}); now lba {} B",
                t0.elapsed().as_millis(),
                old.unwrap_or_default(),
                ctrl.geometry().lba_size
            );
        }
    }
    // lab: `--store-size BYTES` formats only the first BYTES of the device (short fill tests on a big drive)
    let max_bytes = num_opt(a, "--store-size")?.unwrap_or(u64::MAX);
    let bytes = ctrl.geometry().capacity_bytes().min(max_bytes);
    let mut pending = None;
    if let Some((uuid, secret)) = fresh_secrets {
        let mut p = nvmestore::mkfs_params_for(bytes, store_shards(a)?);
        eprintln!(
            "mkfs: {} store shards, WAL ring {} MiB each",
            p.shards,
            (p.wal_blocks * store::BLK as u64) >> 20
        );
        // `--wal-mib N`: WAL ring MiB per shard instead of the formula (lab A/B of adr 0160 am. 4)
        if let Some(m) = arg(a, "--wal-mib") {
            let m: u64 = m.parse().map_err(|_| format!("bad --wal-mib {m:?}"))?;
            p.wal_blocks = crate::mib("--wal-mib", m)? / store::BLK as u64;
        }
        // elastic shard capacity (adr 0021 am. 53): `--base-pct N` (conf `flashstore_store_base_pct`) makes a chunked store
        // (default on production devices, `store::layout::PROD_BASE_PCT`); `--base-pct 100` = plain static layout
        if let Some(b) = arg(a, "--base-pct") {
            let v: u32 = b
                .parse()
                .map_err(|_| format!("bad --base-pct {b:?} (10..=90, 100 = plain)"))?;
            p.chunked = v != 100;
            if v != 100 {
                p.base_pct = v;
            }
        }
        // the omap engine (`--omap-engine`, legacy `--omap-lsm`; default `DEFAULT_OMAP_ENGINE` = lsm, adr 0610)
        p.omap_lsm = engine == "lsm";
        p.omap_rocksdb = engine == "rocksdb";
        p.omap_splinterdb = engine == "splinterdb";
        // `--omap-pile` (conf `flashstore_omap_pile`, forwarded by prepare): tree omap with the pile tier (adr 0815,
        // default off); the store mkfs refuses it together with an omap engine
        p.omap_pile = crate::flag(a, "--omap-pile");
        p.max_bytes = max_bytes;
        p.osd_fsid = uuid.0;
        p.osd_id = -1;
        p.allow_volatile_cache = a.iter().any(|x| x == "--allow-vwc");
        p.mkfs_time = Time::now_secs();
        #[cfg(feature = "rocksdb")]
        if let Some(cfg) = &rocks {
            let (sb, _) =
                store::layout::plan(bytes / store::BLK as u64, &p).map_err(|e| e.to_string())?;
            store::rocks_omap::create(cfg, &sb, 16 << 20).map_err(|e| e.to_string())?;
        }
        p.dsm_verdict = discard_namespace(a, &ctrl)?;
        // adr 0763 point 9: an OSD with the `xts` layer formats the store encrypted. The root secret is the decoded
        // dmcrypt_key the mon custodies (point 10): mkfs derives the key from it and stores only the key id.
        p.root_secret = store_key.clone();
        nvmestore::mkfs_dev(&ctrl, &p)?;
        pending = Some((uuid, secret));
    }
    // The verification mount below needs the same key the store was formatted with (the store is never read without
    // it, adr 0763 point 13): the key this invocation resolved, for a fresh and for an existing store alike.
    let meta = match store_key {
        Some(key) => finish(nvmestore::mount_dev_encrypted(&ctrl, key)?, pending)?,
        None => finish(nvmestore::mount_dev(&ctrl)?, pending)?,
    };
    Ok(Opened {
        meta,
        desc: format!("{spec:?}"),
        ident: ctrl.health_probe().map(|p| p.ident()),
        size: bytes,
    })
}

/// Replay a freshly (re)opened store and persist the mon-pending uuid/secret inside it (a crash after `osd new` must not
/// leave an orphan OSD). One implementation for the plain and the encrypted store, which differ only in the device type.
fn finish<D: store::dev::BlockDev + 'static>(
    mounted: (
        store::obj::Store<D, store::dev::MonoClock>,
        Vec<store::wal::ReplayStats>,
    ),
    pending: Option<(Uuid, String)>,
) -> Result<Box<dyn MetaStore>, String> {
    let (st, stats) = mounted;
    let replayed: u64 = stats.iter().map(|s| s.txns).sum();
    if replayed > 0 {
        eprintln!("mkfs: replayed {replayed} records on mount");
    }
    let parts = nvmestore::open_nvme(st).map_err(|e| e.to_string())?;
    let mut meta: Box<dyn MetaStore> = Box::new(parts.meta);
    if let Some((uuid, secret)) = pending {
        meta.set_meta(
            &store::Mounting::new(),
            "mkfs-pending",
            &format!("uuid={uuid}\nkey={secret}\n"),
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(meta)
}

/// What `prepare` knows about the OSD it is about to create, for [`Admit`].
pub struct Plan<'a> {
    /// `None` = the mon will allocate the id: only id-independent targets can be checked.
    pub id: Option<i64>,
    pub osd_uuid: &'a str,
    /// Cluster fsid when known (configured, or answered by the mon).
    pub cluster_fsid: Option<&'a str>,
    /// Cephx secret; empty for an auth-none cluster.
    pub key: &'a str,
}

/// Admission of the target (the OSD dir) by the caller: called with everything known at that moment, before the
/// device is formatted, before the mon is contacted, and once more with the mon-allocated id (a refusal there
/// rolls the registration back). `Err` is a refusal message.
pub type Admit<'a> = &'a dyn Fn(&Plan) -> Result<(), String>;

/// No target to admit (`mkfs`).
pub const NO_ADMIT: Admit = &|_| Ok(());

/// The evidence a `--wipe` decides on, read before its first destructive step (adr 0034 am. 14): what the store on the
/// device says it belongs to, read without writing to the device.
pub struct WipeEvidence {
    /// The store's OSD uuid from its plaintext superblock (written at mkfs, readable without a key).
    pub osd_fsid: Uuid,
    /// The cluster the store says it belongs to: the identity's cluster fsid when the store committed one, else the
    /// superblock's (`Uuid::default()` = the store names none).
    pub cluster_fsid: Uuid,
    /// The identity the store committed, read through a read-only mount (`None` = the store cannot be mounted read-only,
    /// e.g. a corrupt one: the mon's uuid lookup decides then).
    pub ident: Option<Identity>,
    /// The store is of an older format version this build does not mount (adr 0611 S1). Its head may name no cluster
    /// (an earlier mkfs committed the fsid only in the store's metadata), so only the mon proves whose it is.
    pub older: bool,
}

/// The pre-flight a `--wipe` needs before its first destructive step: called with the evidence about the store on the
/// device (`None` = the device holds no store, so only the requested id is decided) and with the OSD uuid this run
/// already registered or will format the store with, and only with `--wipe`. `Err` refuses with the device untouched.
/// The production closure asks the mon ([`wipe_decide`]); the tests pass a recording double.
pub type WipeCheck<'a> = &'a dyn Fn(Option<&WipeEvidence>, Option<Uuid>) -> Result<(), String>;

/// Test-only: no pre-flight. `open_dev_store` only calls the check when `--wipe` was given, so production always
/// passes the real one from [`provision_locked`] (`wipe_preflight` before a `prepare --sed-opal` claim).
#[cfg(test)]
pub const NO_WIPE_CHECK: WipeCheck = &|_ev, _own_uuid| Ok(());

/// The OSD uuid this run registers (`osd new`) or formats the store with, i.e. the identity an id the mon already carries
/// may legitimately have: the custody's uuid (a `prepare --sed-opal`/`--encrypt` runs `osd new` with it before the store
/// mkfs decides), else an explicit `--osd-uuid`. `None` = a fresh uuid is generated later, so nothing in the mon can
/// name this run.
fn own_osd_uuid(a: &[String], opal: Option<&Custody>) -> Result<Option<Uuid>, String> {
    match opal {
        Some(o) => Uuid::parse(&o.osd_uuid)
            .map(Some)
            .map_err(|e| format!("--osd-uuid: {e}")),
        None => arg(a, "--osd-uuid")
            .map(|u| Uuid::parse(&u).map_err(|e| format!("--osd-uuid: {e}")))
            .transpose(),
    }
}

/// Whether `--wipe` may destroy the device (adr 0034 am. 14): the store's own identity and the mon's OSD map decide,
/// before the first destructive step. `ev` = what the store on the device says it belongs to, `None` = the device holds
/// no store (only the requested id is decided then), `dev` = the device as the caller named it, `cluster` = the cluster
/// fsid this run targets (configured, else the mon's; `Uuid::default()` = unknown), `own_uuid` = the OSD uuid this run
/// registered or formats with ([`own_osd_uuid`]).
///
/// Refused: a store of another cluster; a store of an OSD the mon still has in service - found by the id the store
/// committed and by the mon's uuid lookup, so a store whose metadata cannot be read is still matched (`ceph osd destroy`
/// is the documented way to retire an id); and a requested `--id N` the mon still has in service with another uuid (its
/// `osd new` would fail after the device was already destroyed), also on a device without a store. An id the mon
/// carries with `own_uuid` is this run's own registration, not a live OSD, and passes. A purged id and a destroyed id
/// both pass: that is the documented replacement flow. Every refusal starts with `refused: ` (exit 3).
fn wipe_allowed(
    map: &osdmap::OsdMap,
    a: &[String],
    dev: &str,
    cluster: Uuid,
    ev: Option<&WipeEvidence>,
    own_uuid: Option<Uuid>,
) -> Result<(), String> {
    let in_service =
        |id: i32| map.exists(id) && map.raw_state(id) & osdmap::consts::osd_state::DESTROYED == 0;
    if let Some(ev) = ev {
        // a store that names no cluster (an unmountable one with a zero superblock fsid) is matched by its osd uuid
        if cluster != Uuid::default()
            && ev.cluster_fsid != Uuid::default()
            && ev.cluster_fsid != cluster
        {
            return Err(format!(
                "refused: {dev}: the device holds a store of cluster {} and this run targets {cluster}: wrong device, \
                 or prepare it on a host of its own cluster",
                ev.cluster_fsid
            ));
        }
        // the store's OSD: the id it committed and, independently of its metadata being readable, the mon's uuid lookup
        let mut holders: Vec<i64> = Vec::new();
        if let Some(ident) = &ev.ident {
            holders.push(i64::from(ident.whoami));
        }
        holders.extend(
            (0..map.max_osd)
                .filter(|id| {
                    ev.osd_fsid != Uuid::default()
                        && map.osd_uuid.get(*id as usize) == Some(&ev.osd_fsid)
                })
                .map(i64::from),
        );
        holders.sort_unstable();
        holders.dedup();
        // an older-format store that names no cluster (adr 0034: a store of another cluster is never wiped): it is ours
        // only when its OSD uuid is a real one and either this mon knows it (a live holder refused above) or this prepare
        // re-registers exactly that uuid (`--osd-uuid`, the replacement of that OSD: `osd destroy` clears the uuid in
        // the map, so a retired OSD is recognised by the identity the operator names, never by an empty map slot). The
        // head cannot prove the cluster: `--osd-uuid` is the operator's statement that the store is this cluster's
        // (adr 0034 am. 17)
        if ev.older
            && ev.cluster_fsid == Uuid::default()
            && (ev.osd_fsid == Uuid::default()
                || (holders.is_empty() && own_uuid != Some(ev.osd_fsid)))
        {
            return Err(format!(
                "refused: {dev}: the device holds a store of an older format (osd_fsid {}) that names no cluster, and \
                 neither this cluster's mon nor --osd-uuid names that uuid: its owner cannot be established. If it is the \
                 store of this cluster's destroyed OSD, re-create that OSD with `--osd-uuid` set to the uuid this cluster \
                 recorded for it before `osd destroy` (your deployment records or an older `ceph osd dump`), never to a \
                 uuid read from the device; for a wrong device or the store of a purged OSD, check it and clear the \
                 device yourself (`blkdiscard`) before prepare",
                ev.osd_fsid
            ));
        }
        if let Some(old) = holders.iter().find(|id| in_service(**id as i32)) {
            return Err(format!(
                "refused: {dev}: the device holds osd.{old}'s store (osd_fsid {}) and the mon still has osd.{old} in \
                 service: --wipe would destroy a live OSD's data. Retire it first: `ceph osd out osd.{old}`, wait \
                 until `ceph osd safe-to-destroy osd.{old}` reports safe, `ceph osd destroy osd.{old} \
                 --yes-i-really-mean-it`, then re-run with --wipe",
                ev.osd_fsid
            ));
        }
    }
    // `Uuid::default()` is this codebase's "no uuid known", so it never identifies a registration of this run.
    let own = own_uuid.filter(|u| *u != Uuid::default());
    if let Some(want) = requested_id(a)?
        && in_service(want as i32)
        && own.is_none_or(|own| map.osd_uuid.get(want as usize) != Some(&own))
    {
        return Err(format!(
            "refused: {dev}: osd.{want} is in service in the mon with another uuid, so its `osd new` would fail after \
             --wipe had already destroyed the device: `ceph osd destroy osd.{want} --yes-i-really-mean-it` first, or \
             drop --id and let the mon allocate one"
        ));
    }
    Ok(())
}

fn admit_plan(a: &[String], admit: Admit, uuid: &Uuid, secret: &str) -> Result<(), String> {
    let conf = crate::devopen::optional_conf(a, &osddir::cluster_from_args(a)?)?;
    let want_id = requested_id(a)?;
    let fsid = conf.for_osd(want_id.unwrap_or(-1)).get("fsid").cloned();
    admit(&Plan {
        id: want_id,
        osd_uuid: &uuid.to_string(),
        cluster_fsid: fsid.as_deref(),
        key: secret,
    })
    .map_err(|e| format!("refused: {e}"))
}

/// What `provision` produced (or found).
pub struct Prov {
    pub id: i64,
    pub osd_uuid: String,
    pub cluster_fsid: String,
    pub key: String,
    pub class: String,
    pub desc: String,
    pub ident: Option<nvme::health::Ident>,
    pub size: u64,
    /// The store already carried an identity (nothing was changed).
    pub already: bool,
}

/// The lockbox secrets `prepare` resolved before the store mkfs (doc/spec/sed-opal.md c.1 / c.6, adr 0763 point 10):
/// carried by the `osd new` repeat (idempotent, spec a.3) and persisted as the on-device `encrypted` meta marker. The
/// `dmcrypt_key` is never persisted and never printed ([`crate::lockbox::Secret`]).
///
/// `layers` names what the OSD carries (`opal`, `xts`, `opal+xts`); `root_secret` is the store's root secret (`Some`
/// for an OSD with the `xts` layer, which formats the store with `FEAT_ENCRYPTED`). `cryptsetup`-free and key-free on
/// disk: only the cipher id and the key id reach the superblock.
pub struct Custody {
    pub osd_uuid: String,
    pub cephx_secret: crate::lockbox::Secret,
    pub cephx_lockbox_secret: crate::lockbox::Secret,
    pub dmcrypt_key: crate::lockbox::Secret,
    pub layers: String,
    pub root_secret: Option<store::encrypt::RootSecret>,
}

/// [`ProbeIo`] on the claimed sed-opal namespace handle: the erase guard reads the very device the prepare already
/// holds `O_EXCL` ([`crate::sed_cli::claim_controller`]), never a second open of it (adr 0103, adr 0758 am. 7). The
/// reads go through the namespace block node, so the kernel splits them; a chunk is at most
/// [`crate::sed_cli::NAMESPACE_READ_CHUNK`] bytes.
#[cfg(target_os = "linux")]
impl ProbeIo for crate::sed_cli::NodeDevice {
    fn capacity_bytes(&self) -> Result<u64, String> {
        self.geometry().map(|g| g.bytes).map_err(|e| e.to_string())
    }

    fn lba_size(&self) -> Result<u64, String> {
        self.geometry()
            .map(|g| u64::from(g.lba))
            .map_err(|e| e.to_string())
    }

    fn max_read_bytes(&self) -> Result<u64, String> {
        Ok(crate::sed_cli::NAMESPACE_READ_CHUNK)
    }

    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        // the inherent method on the claim's descriptor (a `pread`), not this trait method: it blocks, so it runs under
        // the loud probe timeout
        let dev = &*self;
        probe_read(move || {
            sedopal::LinuxDevice::read_at(dev, offset, len).map_err(|e| e.to_string())
        })
    }
}

/// The non-Linux sed-opal stand-in holds no device: a probe on it is an error (never "blank").
#[cfg(not(target_os = "linux"))]
impl ProbeIo for crate::sed_cli::NodeDevice {
    fn capacity_bytes(&self) -> Result<u64, String> {
        Err("the sed-opal device needs the Linux kernel".into())
    }

    fn lba_size(&self) -> Result<u64, String> {
        Err("the sed-opal device needs the Linux kernel".into())
    }

    fn max_read_bytes(&self) -> Result<u64, String> {
        Err("the sed-opal device needs the Linux kernel".into())
    }

    fn read_at(&mut self, _offset: u64, _len: usize) -> Result<Vec<u8>, String> {
        Err("the sed-opal device needs the Linux kernel".into())
    }
}

/// `prepare --sed-opal` erase guard (doc/spec/sed-opal.md c.1 step 4, adr 0655 am. 2): provisioning a factory drive
/// rolls back by crypto-erasing it (`REVERT_TPR`), so it only starts on a device that holds nothing (no store, no
/// recognised label or filesystem in the probe ranges) or with `--wipe`. Fail closed: a probe error refuses.
///
/// `--wipe` is decided by the caller's pre-flight ([`wipe_preflight`]), which reads the store and asks the mon before
/// the drive is claimed and before the first mutation: the guard holds no mon session and does not re-decide it here.
///
/// `io` is the caller's already claimed device handle (adr 0103: the drive is opened `O_EXCL` once and every step of
/// the prepare - guard and provisioning alike - runs under that one claim), so the guard never opens the device a
/// second time.
#[cfg(feature = "mon-std")]
pub fn opal_erase_guard(a: &[String], dev: &str, io: &mut dyn ProbeIo) -> Result<(), String> {
    if a.iter().any(|x| x == "--wipe") {
        return Ok(());
    }
    if let Some(why) = blank_probe(io).map_err(|e| format!("{dev}: {e}"))? {
        return Err(format!(
            "{dev}: device is not empty ({why}), and Opal provisioning crypto-erases the drive if any step fails: \
             --wipe destroys it"
        ));
    }
    Ok(())
}

/// Resolve the requested cluster before any device creation or format.
pub(crate) fn configured_fsid(conf: &osddir::Conf, id: Option<i64>) -> Result<Uuid, String> {
    match conf.for_osd(id.unwrap_or(-1)).get("fsid") {
        Some(fsid) => Uuid::parse(fsid).map_err(|e| format!("configured fsid: {e}")),
        None => Ok(Uuid::default()),
    }
}

/// Reusing a device must satisfy every identity the caller actually supplied.
fn validate_existing_identity(
    a: &[String],
    conf: &osddir::Conf,
    id: &Identity,
) -> Result<(), String> {
    if let Some(want) = requested_id(a)?
        && want != i64::from(id.whoami)
    {
        return Err(format!(
            "refused: device belongs to osd.{}, requested osd.{want}: drop --id / pass --id {} to reuse it, or --wipe to destroy it",
            id.whoami, id.whoami
        ));
    }
    if let Some(want) = arg(a, "--osd-uuid") {
        let want = Uuid::parse(&want).map_err(|e| format!("--osd-uuid: {e}"))?;
        if want != id.osd_fsid {
            return Err(format!(
                "refused: device holds OSD UUID {}, not --osd-uuid {want}: wrong device, or --wipe to destroy it",
                id.osd_fsid
            ));
        }
    }
    if let Some(want) = conf.for_osd(i64::from(id.whoami)).get("fsid") {
        let want = Uuid::parse(want).map_err(|e| format!("configured fsid: {e}"))?;
        if want != id.cluster_fsid {
            return Err(format!(
                "refused: device belongs to cluster {}, configured fsid is {want}: wrong device or --conf, or --wipe to destroy it",
                id.cluster_fsid
            ));
        }
    }
    Ok(())
}

/// The on-disk identity must still be registered in the mon with the same uuid. After `ceph osd destroy`,
/// `ceph osd purge` or a re-create with a fresh uuid the mon no longer knows it, and an OSD booted from the device
/// would exit (`identity_gone`): reusing the identity must be refused, not reported as success. Mirrors the
/// OSD's own boot check. `Err` = refuse (precondition failure, prepare exit 3).
fn identity_still_in_mon(map: &osdmap::OsdMap, id: &Identity) -> Result<(), String> {
    let me = id.whoami;
    if !map.exists(me) {
        return Err(format!(
            "refused: device holds osd.{me}'s old store, but the mon has no osd.{me} (purged): re-run with --wipe to prepare it fresh"
        ));
    }
    // `ceph osd destroy` keeps the id and its uuid but removes the OSD's key: the old store cannot authenticate
    if map.raw_state(me) & osdmap::consts::osd_state::DESTROYED != 0 {
        return Err(format!(
            "refused: device holds osd.{me}'s old store, but the mon has osd.{me} destroyed: re-run with --wipe to prepare it fresh"
        ));
    }
    if let Some(u) = map.osd_uuid.get(me as usize)
        && *u != Uuid::default()
        && *u != id.osd_fsid
    {
        return Err(format!(
            "refused: device holds osd.{me}'s old store, but the mon has osd.{me} re-created with uuid {u} (device uuid {}): re-run with --wipe to prepare it fresh",
            id.osd_fsid
        ));
    }
    Ok(())
}

/// The mon refused the session's auth (a stale or absent bootstrap key): the terminal error of every blocking
/// mon session of the tool, so `prepare` reports it at once instead of waiting out [`MON_TIMEOUT`].
fn mon_auth_failed(w: &str) -> String {
    format!("mon auth failed: {w}")
}

/// One event of the reuse check's mon session: `Some` = the check finished with this outcome (the OSD map to verify
/// against, or the refusal that ends it), `None` = keep waiting.
fn reuse_check_event(ev: MonEvent) -> Option<Result<Arc<osdmap::OsdMap>, String>> {
    match ev {
        MonEvent::OsdMap { map, .. } => Some(Ok(map)),
        // A refused bootstrap key is terminal: waiting out the timeout would report a misleading error.
        MonEvent::AuthFailed(w) => Some(Err(mon_auth_failed(&w))),
        _ => None,
    }
}

/// The mon's OSD map over an open session: one subscribe and the first map (or the refusal that ends the session).
/// `context` names the check in the loud timeout line. A refused bootstrap key is terminal, a lost session keeps
/// waiting, the timeout is an error (fail closed).
fn map_from_session(mc: &mut MonClient, context: &str) -> Result<Arc<osdmap::OsdMap>, String> {
    mc.subscribe("osdmap", 0, 0);
    let mut outcome: Option<Result<Arc<osdmap::OsdMap>, String>> = None;
    // the session ends early only with an outcome; none = the timeout fired
    osd::monboot::run_mon(mc, MON_TIMEOUT, |_, ev| {
        outcome = reuse_check_event(ev);
        outcome.is_some()
    });
    match outcome {
        Some(map) => map,
        None => {
            eprintln!(
                "WARNING TIMEOUT osd map fetch exceeded {}s ({context})",
                MON_TIMEOUT.as_secs()
            );
            Err(MON_MAP_TIMEOUT_ERR.into())
        }
    }
}

/// Check the reused on-disk identity against the mon's OSD map (the local constraints of
/// [`validate_existing_identity`] do not see that the mon destroyed or re-created the OSD).
fn verify_identity_in_mon(mc: &mut MonClient, id: &Identity) -> Result<(), String> {
    let map = map_from_session(mc, &format!("prepare reuse check of osd.{}", id.whoami))?;
    identity_still_in_mon(&map, id)
}

/// The evidence a `--wipe` decides on: the store's own OSD uuid and cluster fsid from its plaintext superblock (written
/// at mkfs, readable without a key) plus the identity the store committed, read through a
/// [`nvmestore::mount_dev_read_only`] mount whose overlay keeps every replay in memory - nothing reaches the device
/// (adr 0034 am. 14).
///
/// An encrypted store is refused instead of read: its identity lives behind the key (adr 0763 point 4), and a `--wipe`
/// never has it - the OSD-dir path refuses an encrypted OSD's wipe before this runs, so reaching it means a bare
/// `mkfs --wipe` would destroy an encrypted store it cannot identify.
fn wipe_evidence(ctrl: &AnyCtrl, dev: &str) -> Result<WipeEvidence, String> {
    // the plaintext head first: it names the store's OSD uuid, its cluster and its encryption without a key
    // an older format reads too: re-creating such a store is exactly what its refusal asks for (adr 0611 S1)
    let sb = crate::devopen::read_sb_head_for_wipe(ctrl).map_err(|e| format!("{dev}: {e}"))?;
    if sb.features & store::layout::FEAT_ENCRYPTED != 0 {
        return Err(format!(
            "refused: {dev}: the device holds an encrypted store and --wipe cannot read its identity without the OSD's \
             key: retire that OSD (`ceph osd destroy osd.N --yes-i-really-mean-it`) and re-prepare it through \
             `prepare` (--encrypt keeps it encrypted), or purge it and remove its OSD dir first"
        ));
    }
    let ident = match nvmestore::mount_dev_read_only(ctrl) {
        Ok((st, _)) => {
            // the read-only meta half: nothing is committed, not even the meta collection create
            let shared = std::rc::Rc::new(std::cell::RefCell::new(st));
            nvmestore::NvmeMeta::open_read_only(shared)
                .map_err(|e| e.to_string())?
                .load_identity()
                .map_err(|e| e.to_string())?
        }
        // A store whose metadata cannot be mounted is still matched by the mon's uuid lookup (wipe_allowed): its OSD
        // uuid comes from the superblock, which is readable. Loud, because the store itself is damaged.
        Err(e) => {
            eprintln!(
                "croit-flashstore-tool: WARNING {dev}: the store on the device cannot be mounted read-only ({e}): \
                 --wipe decides on the superblock's osd uuid and the mon's OSD map"
            );
            None
        }
    };
    Ok(WipeEvidence {
        older: sb.version < store::layout::FORMAT_VERSION,
        osd_fsid: Uuid(sb.osd_fsid),
        cluster_fsid: ident
            .as_ref()
            .map_or(Uuid(sb.cluster_fsid), |i| i.cluster_fsid),
        ident,
    })
}

/// The evidence a `--wipe` decides on: the store on the device when `formatted` says there is one, else `None` (the
/// device holds no store, so there is nothing to identify - it is still destroyed, and the requested id still decides).
fn wipe_evidence_on(
    ctrl: &AnyCtrl,
    dev: &str,
    formatted: bool,
) -> Result<Option<WipeEvidence>, String> {
    if !formatted {
        return Ok(None);
    }
    wipe_evidence(ctrl, dev).map(Some)
}

/// The mon half of a `--wipe` decision: one read-only mon session, its OSD map, then [`wipe_allowed`]. One
/// implementation for both callers - the pre-flight inside [`open_dev_store`] (mkfs, and the store mkfs of `prepare`)
/// and `wipe_preflight` (before `prepare --sed-opal` claims the drive).
fn wipe_decide(
    a: &[String],
    conf: &osddir::Conf,
    want_id: Option<i64>,
    cluster_fsid: Uuid,
    dev: &str,
    ev: Option<&WipeEvidence>,
    own_uuid: Option<Uuid>,
) -> Result<(), String> {
    let (mut mc, _) = mon_session(a, conf, want_id, cluster_fsid)?;
    let map = map_from_session(&mut mc, "--wipe pre-flight")?;
    let cluster = if cluster_fsid == Uuid::default() {
        mc.fsid()
    } else {
        cluster_fsid
    };
    wipe_allowed(&map, a, dev, cluster, ev, own_uuid)
}

/// The `--wipe` pre-flight of a device the caller has not claimed yet: `None` without `--wipe`. `prepare --sed-opal`
/// runs it before it claims the drive ([`crate::sed_cli::claim_controller`]) and before the first Opal mutation (the
/// provisioning rollback crypto-erases the drive, adr 0034 am. 14). `own_uuid` = the OSD uuid this run registers or
/// formats with ([`own_osd_uuid`] semantics, read from the OSD dir before the custody phase), so a resumed prepare's own
/// registration passes the requested-id rule.
///
/// It opens the device exclusively (the same open every store subcommand uses, `O_EXCL`) and keeps it open for the whole
/// decision, the mon round trip included; only the hand-over to the caller's claim is a gap, and it is one adjacent step
/// with no device access, no mon call and no user interaction in it. A device another holder takes in that gap is
/// refused by that claim (`O_EXCL`, nothing written on our side); a device that holder releases again carries whatever
/// it wrote, which the caller refuses against the returned fingerprint ([`wipe_recheck`]) before the first Opal
/// mutation. The Opal path therefore never opens the drive a second time: the erase guard reads the claimed handle
/// ([`opal_erase_guard`]), and so does the re-validation.
#[cfg(feature = "mon-std")]
pub(crate) fn wipe_preflight(
    a: &[String],
    spec: &str,
    conf: &osddir::Conf,
    want_id: Option<i64>,
    cluster_fsid: Uuid,
    own_uuid: Option<Uuid>,
) -> Result<Option<ProbeFingerprint>, String> {
    if !a.iter().any(|x| x == "--wipe") {
        return Ok(None);
    }
    let ctrl = crate::devopen::open(&DevSpec::parse(spec)?, false, 0)?;
    // what the decision is made on: the probe ranges as the device holds them now (the caller re-reads them)
    let approved = probe_fingerprint(&mut CtrlIo::new(&ctrl)?)?;
    let ev = wipe_evidence_on(&ctrl, spec, nvmestore::is_formatted(&ctrl)?)?;
    wipe_decide(a, conf, want_id, cluster_fsid, spec, ev.as_ref(), own_uuid)?;
    Ok(Some(approved))
}

/// The mon session (re)registration and the reuse verification run on: the bootstrap-osd key (an absent
/// keyring file = an auth-none cluster: method NONE, the OSD gets no key) and the mon host.
fn mon_session(
    a: &[String],
    conf: &osddir::Conf,
    want_id: Option<i64>,
    cluster_fsid: Uuid,
) -> Result<(MonClient, bool), String> {
    let entity = bootstrap_entity(a);
    let keyring =
        arg(a, "--keyring").unwrap_or_else(|| "/etc/ceph/ceph.client.bootstrap-osd.keyring".into());
    // no bootstrap keyring file = an auth-none cluster: the mon session runs method NONE and the OSD gets no key
    let bkey = bootstrap_key(&entity, &keyring)?;
    // `--conf FILE` (default /etc/ceph/ceph.conf), [global] < [osd] < [osd.N], any key spelling
    let mon_host = arg(a, "--mon-host")
        .or_else(|| conf.mon_host(want_id))
        .ok_or("--mon-host required")?;
    let keyed = bkey.is_some();
    Ok((
        crate::lockbox::mon_client(&entity, bkey, &mon_host, cluster_fsid)?,
        keyed,
    ))
}

/// The bootstrap entity `prepare` / `mkfs` register the OSD as (default `client.bootstrap-osd`).
pub(crate) fn bootstrap_entity(a: &[String]) -> String {
    arg(a, "--entity").unwrap_or_else(|| "client.bootstrap-osd".into())
}

/// The bootstrap cephx key from `keyring` (`None` = no keyring file, an auth-none cluster).
pub(crate) fn bootstrap_key(entity: &str, keyring: &str) -> Result<Option<CryptoKey>, String> {
    match std::fs::read_to_string(keyring) {
        Ok(kr_text) => {
            let kr = Keyring::parse(&kr_text).map_err(|e| format!("keyring parse: {e:?}"))?;
            Ok(Some(
                kr.get(entity)
                    .and_then(|e| e.key.clone())
                    .ok_or_else(|| format!("no key for {entity} in {keyring}"))?,
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("keyring {keyring}: {e}")),
    }
}

/// Format (if needed) the device / dev dir, `osd new` via the mon, persist identity + superblock. Idempotent.
/// Errors starting with `refused:` are precondition failures (exit 3, [`crate::devopen::exit_code`]).
pub fn provision(a: &[String], admit: Admit) -> Result<Prov, String> {
    provision_locked(a, admit, None, None)
}

/// [`provision`] with the `prepare --sed-opal` lockbox secrets: the `osd new` repeat carries the identical three
/// secrets (idempotent, spec a.3) and the on-device `encrypted=opal` meta marker is committed with the identity.
///
/// `existing_key` is the root secret of the store already on the device when this invocation did not resolve the
/// custody itself (a re-run of a completed encrypted prepare, [`crate::sed::existing_store_key`]): it opens that store
/// and never reformats it (adr 0763 point 9).
pub fn provision_locked(
    a: &[String],
    admit: Admit,
    opal: Option<&Custody>,
    existing_key: Option<&store::encrypt::RootSecret>,
) -> Result<Prov, String> {
    let engine = engine_options(a)?;
    if arg(a, "--dev").is_none() && engine == Some("splinterdb") {
        return Err(
            "SplinterDB requires a native --dev store, not the lab --data metadata backend".into(),
        );
    }
    let want_id = requested_id(a)?;
    let conf = crate::devopen::optional_conf(a, &osddir::cluster_from_args(a)?)?;
    let cluster_fsid = configured_fsid(&conf, want_id)?;
    type Opened4 = (Box<dyn MetaStore>, String, Option<nvme::health::Ident>, u64);
    let (mut store, data, ident0, size): Opened4 = if let Some(spec) = arg(a, "--dev") {
        // `--wipe` destroys what is on the device: one read-only mon session decides whether this run may retire it,
        // before open_dev_store reaches its first destructive step (adr 0034 am. 14). The same decision runs before
        // `prepare --sed-opal` claims the drive ([`wipe_preflight`]); an unreachable mon, a refused bootstrap key or a
        // timeout refuses there too.
        let dev = format!("{spec:?}");
        let wipe_check =
            |ev: Option<&WipeEvidence>, own_uuid: Option<Uuid>| -> Result<(), String> {
                wipe_decide(a, &conf, want_id, cluster_fsid, &dev, ev, own_uuid)
            };
        let o = open_dev_store(a, &spec, admit, opal, existing_key, &wipe_check)?;
        (o.meta, o.desc, o.ident, o.size)
    } else {
        #[cfg(feature = "lab")]
        {
            let data = arg(a, "--data").ok_or("--dev SPEC or --data DIR required")?;
            let size = crate::num(a, "--size", FileMetaStore::DEFAULT_SIZE)?;
            (
                Box::new(FileMetaStore::open(&data, size).map_err(|e| e.to_string())?),
                data,
                None,
                size,
            )
        }
        #[cfg(not(feature = "lab"))]
        return Err("--dev SPEC required (--data is lab only)".into());
    };
    if let Some(id) = store.load_identity().map_err(|e| e.to_string())? {
        validate_existing_identity(a, &conf, &id)?;
        // the local constraints above do not see that the mon destroyed or re-created the OSD: verify the
        // on-disk identity against the mon before reusing it (never silently reuse a stale identity)
        let (mut mc, _) = mon_session(a, &conf, want_id, cluster_fsid)?;
        verify_identity_in_mon(&mut mc, &id)?;
        admit(&Plan {
            id: Some(i64::from(id.whoami)),
            osd_uuid: &id.osd_fsid.to_string(),
            cluster_fsid: Some(&id.cluster_fsid.to_string()),
            key: &id.key,
        })
        .map_err(|e| format!("refused: {e}"))?;
        return Ok(Prov {
            id: i64::from(id.whoami),
            osd_uuid: id.osd_fsid.to_string(),
            cluster_fsid: id.cluster_fsid.to_string(),
            key: id.key,
            class: id.crush_device_class,
            desc: data,
            ident: ident0,
            size,
            already: true,
        });
    }
    let (mut mc, keyed) = mon_session(a, &conf, want_id, cluster_fsid)?;
    let class = arg(a, "--crush-device-class").unwrap_or_else(|| "nvme".into());

    // A crash after `osd new` must not leave an orphan: persist uuid + secret first and reuse them. `prepare --sed-opal`
    // already resolved the identical uuid + secrets (and committed them to the mon): reuse them verbatim.
    let (uuid, secret) = match opal {
        Some(o) => (
            Uuid::parse(&o.osd_uuid).map_err(|e| e.to_string())?,
            o.cephx_secret.expose().to_owned(),
        ),
        None => match store.get_meta("mkfs-pending").map(|t| kv(&t)) {
            Some(m) if m.contains_key("uuid") && m.contains_key("key") => (
                Uuid::parse(&m["uuid"]).map_err(|e| e.to_string())?,
                m["key"].clone(),
            ),
            _ => {
                let (uuid, secret) = new_secrets(a, keyed)?;
                store
                    .set_meta(
                        &store::Mounting::new(),
                        "mkfs-pending",
                        &format!("uuid={uuid}\nkey={secret}\n"),
                    )
                    .map_err(|e| e.to_string())?;
                (uuid, secret)
            }
        },
    };

    // keyless cluster: a key the device-level mkfs pre-generated is dropped
    let secret = if keyed { secret } else { String::new() };
    // a resumed or fresh registration: the target is admitted again with the (possibly pending) identity
    admit_plan(a, admit, &uuid, &secret)?;
    let mut cmd = format!(r#"{{"prefix":"osd new","uuid":"{uuid}""#);
    if let Some(id) = want_id {
        cmd.push_str(&format!(r#","id":{id}"#));
    }
    cmd.push('}');
    // The secrets body is built in a zeroizing buffer (it carries the cephx secret and, for Opal, the dm-crypt key).
    let mut fields: Vec<(&str, &str)> = vec![("crush_device_class", &class)];
    if !secret.is_empty() {
        fields.push(("cephx_secret", &secret));
    }
    if let Some(o) = opal {
        fields.push(("cephx_lockbox_secret", o.cephx_lockbox_secret.expose()));
        fields.push(("dmcrypt_key", o.dmcrypt_key.expose()));
    }
    let secrets = crate::lockbox::json_object(&fields);
    let mut session = OsdNew {
        cmd: &cmd,
        secrets: secrets.as_bytes(),
        uuid: &uuid,
        secret: &secret,
        admit,
        keep_registration: opal.is_some(),
        tid: None,
        purge_tid: None,
        refusal: None,
        purge_r: None,
        result: None,
    };
    let finished = osd::monboot::run_mon(&mut mc, MON_TIMEOUT, |mc, ev| session.event(mc, ev));
    let OsdNew {
        refusal,
        purge_r,
        result,
        ..
    } = session;
    if let (Some(why), Some(Ok(id))) = (&refusal, &result) {
        let note = if opal.is_some() {
            opal_keep_note(*id)
        } else {
            rollback_note(*id, purge_r.as_ref())
        };
        return Err(format!("refused: {why}; {note}"));
    }
    if !finished {
        let (warning, why) = osd_new_timeout(want_id);
        eprintln!("{warning}");
        return Err(why.into());
    }
    let id = result.ok_or("no reply")??;
    let fsid = mc.fsid();
    if fsid == Uuid::default() {
        return Err("cluster fsid unknown".into());
    }
    let wall = Time::now_secs();
    let ident = Identity {
        whoami: id as i32,
        cluster_fsid: fsid,
        osd_fsid: uuid,
        key: secret,
        crush_device_class: class,
        created_at: chrono_now(wall),
        ceph_version_when_created: osd::version::ceph_version_pretty(),
    };
    commit_osd(store.as_mut(), &ident, opal.map(|o| o.layers.as_str()))?;
    Ok(Prov {
        id,
        osd_uuid: uuid.to_string(),
        cluster_fsid: fsid.to_string(),
        key: ident.key.clone(),
        class: ident.crush_device_class.clone(),
        desc: data,
        ident: ident0,
        size,
        already: false,
    })
}

/// One `osd new` mon session: the registration command and target plus the reply/refusal state. Split out of
/// [`provision`] so its terminal events (a refused bootstrap key, the reply that carries the id) are testable.
struct OsdNew<'a> {
    cmd: &'a str,
    secrets: &'a [u8],
    uuid: &'a Uuid,
    secret: &'a str,
    admit: Admit<'a>,
    /// `prepare --sed-opal`: a refusal keeps the registration (no `osd purge-new`): the drive is already provisioned with
    /// this OSD's key, and purging would delete the only copy (config-key + lockbox entity).
    keep_registration: bool,
    tid: Option<u64>,
    purge_tid: Option<u64>,
    refusal: Option<String>,
    purge_r: Option<(i32, String)>,
    result: Option<Result<i64, String>>,
}

impl OsdNew<'_> {
    /// One mon event; `true` = the session is done.
    fn event(&mut self, mc: &mut MonClient, ev: MonEvent) -> bool {
        match ev {
            MonEvent::Authenticated { .. } if self.tid.is_none() => {
                self.tid = Some(mc.send_command(self.cmd, self.secrets.to_vec()));
            }
            MonEvent::CommandReply { tid, r, rs, data } if Some(tid) == self.tid => {
                let txt = String::from_utf8_lossy(&data).trim().to_owned();
                self.result = Some(if r == 0 {
                    txt.parse::<i64>()
                        .or_else(|_| {
                            serde_json::from_str::<serde_json::Value>(&txt)
                                .ok()
                                .and_then(|v| v["osdid"].as_i64())
                                .ok_or(())
                        })
                        .map_err(|()| format!("osd new: unparsable reply {txt:?}"))
                } else {
                    Err(format!("osd new failed: r={r} {rs}"))
                });
                // The id is known now: admit the target dir. A refusal withdraws the registration (`osd purge-new`
                // is what a bootstrap-osd key may do) before any identity is committed to the device.
                if let Some(id) = self.result.as_ref().and_then(|r| r.as_ref().ok()).copied() {
                    let fsid = mc.fsid().to_string();
                    let known = (mc.fsid() != Uuid::default()).then_some(fsid.as_str());
                    if let Err(why) = (self.admit)(&Plan {
                        id: Some(id),
                        osd_uuid: &self.uuid.to_string(),
                        cluster_fsid: known,
                        key: self.secret,
                    }) {
                        self.refusal = Some(why);
                        if self.keep_registration {
                            return true;
                        }
                        self.purge_tid = Some(mc.send_command(
                            format!(r#"{{"prefix":"osd purge-new","id":"osd.{id}","yes_i_really_mean_it":true}}"#)
                                .as_str(),
                            Vec::new(),
                        ));
                        return false;
                    }
                }
                return true;
            }
            MonEvent::CommandReply { tid, r, rs, .. } if Some(tid) == self.purge_tid => {
                self.purge_r = Some((r, rs));
                return true;
            }
            // A refused bootstrap key is terminal: waiting out the timeout would report a misleading error.
            // An outcome already known (a reply, or a refusal that withdrew the registration) is the user's:
            // it states the rollback, which a bare auth error would hide.
            MonEvent::AuthFailed(w) => {
                if self.result.is_none() {
                    self.result = Some(Err(if self.tid.is_some() {
                        // The command went out and no reply arrived: the mon may have committed it.
                        format!(
                            "{}; the mon may have registered an OSD for uuid {} (osd new was sent, no reply): find it in `ceph osd dump` by that uuid, then `ceph osd purge-new osd.<id> --yes-i-really-mean-it`",
                            mon_auth_failed(&w),
                            self.uuid
                        )
                    } else {
                        mon_auth_failed(&w)
                    }));
                }
                return true;
            }
            _ => {}
        }
        false
    }
}

/// `osd new` did not finish within [`MON_TIMEOUT`]: the mandatory loud-timeout line and the error `provision`
/// returns (`target` = the requested id, `None` = the mon allocates it).
fn osd_new_timeout(target: Option<i64>) -> (String, &'static str) {
    let target = target.map_or_else(|| "new".to_string(), |id| id.to_string());
    (
        format!(
            "WARNING TIMEOUT osd new exceeded {}s (prepare osd.{target})",
            MON_TIMEOUT.as_secs()
        ),
        "timed out talking to the mon",
    )
}

/// The rollback note of a refused `prepare --sed-opal`: the registration is kept on purpose.
fn opal_keep_note(id: i64) -> String {
    format!(
        "the registration of osd.{id} is kept (no osd purge-new): the drive is already Opal-provisioned with this OSD's \
         key, which lives only in that registration; fix the cause and re-run prepare (it resumes), or `sed-reset` the \
         drive before purging osd.{id}"
    )
}

/// What happened to the mon registration of a refused `prepare` (`purge_r` = reply of `osd purge-new`, `None` =
/// none arrived). The device keeps only the resumable `mkfs-pending` record (no identity committed).
fn rollback_note(id: i64, purge_r: Option<&(i32, String)>) -> String {
    match purge_r {
        Some((0, _)) => format!("the registration of osd.{id} was withdrawn (osd purge-new)"),
        _ => format!(
            "the registration of osd.{id} is still in the mon: run `ceph osd purge-new osd.{id} --yes-i-really-mean-it` (or `ceph osd purge osd.{id} --yes-i-really-mean-it`)"
        ),
    }
}

/// Persist the initial superblock, then the on-device `encrypted` marker, then the identity. The identity marks a
/// complete store (`provision` returns `already` and activate passes on it), so it goes last: an error or crash in
/// between leaves no identity and a re-run redoes all three (`osd new` with the persisted `mkfs-pending` uuid is
/// idempotent). The marker (spec f / c.6, adr 0763 point 10) goes before the identity so a crash can never leave a store
/// whose identity says "complete" without its encryption marker; `encrypted` names the layers (`opal`, `xts`, `opal+xts`)
/// or is `None` on an unencrypted OSD.
fn commit_osd(
    store: &mut dyn MetaStore,
    ident: &Identity,
    encrypted: Option<&str>,
) -> Result<(), String> {
    let sb = OsdSuperblock {
        cluster_fsid: ident.cluster_fsid,
        whoami: ident.whoami,
        osd_fsid: ident.osd_fsid,
        compat_features: CompatSet::osd_initial(),
        ..Default::default()
    };
    store
        .store_superblock(&store::Mounting::new(), &sb)
        .map_err(|e| e.to_string())?;
    if let Some(layers) = encrypted {
        store
            .set_meta(&store::Mounting::new(), "encrypted", layers)
            .map_err(|e| e.to_string())?;
    }
    store
        .store_identity(&store::Mounting::new(), ident)
        .map_err(|e| e.to_string())
}

/// RFC 3339 UTC like classic `created_at` (second resolution).
fn chrono_now(unix: u64) -> String {
    let (y, m, d, h, mi, s) = osddir::civil_from_secs(unix);
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}.000000Z")
}

#[cfg(all(test, feature = "lab"))]
mod tests {
    use super::*;
    use denc::types::EntityAddr;
    use monc::Config;

    /// `mkfs --format json` prints the provisioning document: the same fields `prepare` reports, `data_dir` null
    /// (mkfs writes no OSD dir).
    #[test]
    fn prov_doc_carries_the_identity() {
        let p = Prov {
            id: 7,
            osd_uuid: "3e8f0a2e-0000-4000-8000-000000000001".into(),
            cluster_fsid: "9c1f0a2e-0000-4000-8000-000000000002".into(),
            key: String::new(),
            class: "nvme".into(),
            desc: "file:/dev/x".into(),
            ident: None,
            size: 8 << 30,
            already: false,
        };
        let v = prov_doc(&p, "file:/dev/x");
        assert_eq!(v["osd_id"], 7);
        assert_eq!(v["osd_uuid"], p.osd_uuid.as_str());
        assert_eq!(v["cluster_fsid"], p.cluster_fsid.as_str());
        assert_eq!(v["dev"], "file:/dev/x");
        assert_eq!(v["device_ids"], "");
        assert_eq!(v["size_bytes"], 8u64 << 30);
        assert_eq!(v["crush_device_class"], "nvme");
        assert_eq!(v["data_dir"], serde_json::Value::Null);
        assert_eq!(v["already_prepared"], false);
    }

    /// `--store-shards`: default and `auto` = the fixed 8, an explicit count wins, `--cores` is not an input (adr 0160).
    #[test]
    fn store_shards_defaults_to_a_fixed_eight() {
        let args = |v: &[&str]| -> Vec<String> { v.iter().map(|s| s.to_string()).collect() };
        assert_eq!(store_shards(&[]), Ok(8));
        assert_eq!(store_shards(&args(&["--store-shards", "auto"])), Ok(8));
        assert_eq!(store_shards(&args(&["--cores", "4"])), Ok(8));
        assert_eq!(
            store_shards(&args(&["--store-shards", "auto", "--cores", "4"])),
            Ok(8)
        );
        assert_eq!(store_shards(&args(&["--store-shards", "6"])), Ok(6));
        assert_eq!(store_shards(&args(&["--shards", "6"])), Ok(6));
        assert!(store_shards(&args(&["--store-shards", "0"])).is_err());
    }

    /// A refused bootstrap key ends the session with the refusal, not after the full timeout.
    #[test]
    fn osd_new_ends_on_a_refused_bootstrap_key() {
        let mut mc = MonClient::new(Config::new("client.bootstrap-osd", None));
        let uuid = Uuid::default();
        let mut s = OsdNew {
            cmd: "{}",
            secrets: b"",
            uuid: &uuid,
            secret: "",
            admit: NO_ADMIT,
            keep_registration: false,
            tid: None,
            purge_tid: None,
            refusal: None,
            purge_r: None,
            result: None,
        };
        assert!(s.event(&mut mc, MonEvent::AuthFailed("stale key".into())));
        assert_eq!(
            s.result,
            Some(Err("mon auth failed: stale key".to_string()))
        );
    }

    /// A late auth refusal keeps the known `osd new` outcome: `provision` still reports the refusal with the
    /// registration's rollback note (whose `osd purge-new` reply is still awaited).
    #[test]
    fn late_auth_refusal_keeps_the_osd_new_outcome() {
        let mut mc = MonClient::new(Config::new("client.bootstrap-osd", None));
        let uuid = Uuid::default();
        let refuse = |_: &Plan| Err::<(), String>("target busy".to_string());
        let mut s = OsdNew {
            cmd: "{}",
            secrets: b"",
            uuid: &uuid,
            secret: "",
            admit: &refuse,
            keep_registration: false,
            tid: None,
            purge_tid: None,
            refusal: None,
            purge_r: None,
            result: None,
        };
        assert!(!s.event(
            &mut mc,
            MonEvent::Authenticated {
                global_id: 7,
                mon: "noname-a".into(),
                addr: EntityAddr::default(),
                mode: 0,
                method: 0,
            }
        ));
        let tid = s.tid.expect("osd new sent");
        assert!(!s.event(
            &mut mc,
            MonEvent::CommandReply {
                tid,
                r: 0,
                rs: String::new(),
                data: b"7".to_vec(),
            }
        ));
        assert_eq!(s.refusal.as_deref(), Some("target busy"));
        assert!(s.purge_tid.is_some());
        assert!(s.event(&mut mc, MonEvent::AuthFailed("stale key".into())));
        assert_eq!(s.result, Some(Ok(7)));
        assert_eq!(s.refusal.as_deref(), Some("target busy"));
        assert!(s.purge_tid.is_some());
    }

    /// `prepare --sed-opal`: an admission refusal after `osd new` keeps the registration (no `osd purge-new`), because
    /// the drive is already provisioned with the key that registration holds.
    #[test]
    fn opal_refusal_keeps_the_registration() {
        let mut mc = MonClient::new(Config::new("client.bootstrap-osd", None));
        let uuid = Uuid::default();
        let refuse = |_: &Plan| Err::<(), String>("target busy".to_string());
        let mut s = OsdNew {
            cmd: "{}",
            secrets: b"",
            uuid: &uuid,
            secret: "",
            admit: &refuse,
            keep_registration: true,
            tid: None,
            purge_tid: None,
            refusal: None,
            purge_r: None,
            result: None,
        };
        assert!(!s.event(
            &mut mc,
            MonEvent::Authenticated {
                global_id: 7,
                mon: "noname-a".into(),
                addr: EntityAddr::default(),
                mode: 0,
                method: 0,
            }
        ));
        let tid = s.tid.expect("osd new sent");
        assert!(s.event(
            &mut mc,
            MonEvent::CommandReply {
                tid,
                r: 0,
                rs: String::new(),
                data: b"7".to_vec(),
            }
        ));
        assert_eq!(s.refusal.as_deref(), Some("target busy"));
        assert!(s.purge_tid.is_none(), "no osd purge-new for an Opal OSD");
        let note = opal_keep_note(7);
        assert!(
            note.contains("kept") && !note.contains("purge-new osd.7 --yes"),
            "{note}"
        );
    }

    /// An auth refusal with an unanswered `osd new` says the mon may have registered the OSD, and how to undo it.
    #[test]
    fn late_auth_refusal_after_osd_new_sent_names_the_possible_registration() {
        let mut mc = MonClient::new(Config::new("client.bootstrap-osd", None));
        let uuid = Uuid::default();
        let mut s = OsdNew {
            cmd: "{}",
            secrets: b"",
            uuid: &uuid,
            secret: "",
            admit: NO_ADMIT,
            keep_registration: false,
            tid: None,
            purge_tid: None,
            refusal: None,
            purge_r: None,
            result: None,
        };
        assert!(!s.event(
            &mut mc,
            MonEvent::Authenticated {
                global_id: 7,
                mon: "noname-a".into(),
                addr: EntityAddr::default(),
                mode: 0,
                method: 0,
            }
        ));
        assert!(s.tid.is_some());
        assert!(s.event(&mut mc, MonEvent::AuthFailed("stale key".into())));
        let Some(Err(msg)) = s.result else {
            panic!("no auth error: {:?}", s.result)
        };
        assert!(msg.starts_with("mon auth failed: stale key"), "{msg}");
        assert!(msg.contains(&uuid.to_string()), "{msg}");
        assert!(msg.contains("purge-new"), "{msg}");
    }

    /// A refused bootstrap key ends the reuse check with the refusal, not after the full timeout.
    #[test]
    fn reuse_check_ends_on_a_refused_bootstrap_key() {
        assert_eq!(
            reuse_check_event(MonEvent::AuthFailed("stale key".into())),
            Some(Err("mon auth failed: stale key".to_string()))
        );
    }

    /// A lost session keeps the reuse check waiting for the osd map.
    #[test]
    fn reuse_check_keeps_waiting_on_a_session_loss() {
        assert!(reuse_check_event(MonEvent::SessionLost("gone".into())).is_none());
    }

    /// A fired timeout is loud (rule: every timeout prints WARNING TIMEOUT).
    #[test]
    fn osd_new_timeout_is_a_warning_line() {
        assert_eq!(
            osd_new_timeout(Some(4)),
            (
                "WARNING TIMEOUT osd new exceeded 60s (prepare osd.4)".to_string(),
                "timed out talking to the mon"
            )
        );
        assert_eq!(
            osd_new_timeout(None).0,
            "WARNING TIMEOUT osd new exceeded 60s (prepare osd.new)"
        );
    }

    /// A refused `prepare` states whether the mon registration was withdrawn; if not, the exact command to do it.
    #[test]
    fn refusal_reports_the_registration_rollback() {
        assert!(rollback_note(5, Some(&(0, String::new()))).contains("withdrawn"));
        for r in [None, Some(&(-1, "EPERM".to_string()))] {
            let n = rollback_note(5, r);
            assert!(
                n.contains("ceph osd purge-new osd.5 --yes-i-really-mean-it"),
                "{n}"
            );
        }
    }

    /// Records the commit order; `fail_identity` makes the identity write fail (crash stand-in).
    #[derive(Default)]
    struct Rec {
        ident: Option<Identity>,
        sb: Option<OsdSuperblock>,
        fail_identity: bool,
        log: Vec<&'static str>,
    }
    impl MetaStore for Rec {
        fn load_identity(&self) -> osd::meta::Result<Option<Identity>> {
            Ok(self.ident.clone())
        }
        fn store_identity(
            &mut self,
            _mount: &store::Mounting,
            id: &Identity,
        ) -> osd::meta::Result<()> {
            if self.fail_identity {
                return Err(osd::meta::MetaError("io error".into()));
            }
            self.ident = Some(id.clone());
            self.log.push("identity");
            Ok(())
        }
        fn load_superblock(&self) -> osd::meta::Result<Option<OsdSuperblock>> {
            Ok(self.sb.clone())
        }
        fn store_superblock(
            &mut self,
            _mount: &store::Mounting,
            sb: &OsdSuperblock,
        ) -> osd::meta::Result<()> {
            self.sb = Some(sb.clone());
            self.log.push("superblock");
            Ok(())
        }
        fn commit_maps(
            &mut self,
            _mount: &store::Mounting,
            _: &[(u32, osd::MapKind, Vec<u8>)],
            _: &OsdSuperblock,
        ) -> osd::meta::Result<()> {
            Ok(())
        }
        fn get_map(&self, _: u32, _: osd::MapKind) -> osd::meta::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn map_epochs(&self, _: u32) -> osd::meta::Result<Vec<u32>> {
            Ok(Vec::new())
        }
        fn statfs(&self) -> messages::StoreStatfs {
            messages::StoreStatfs::default()
        }
        fn get_meta(&self, _: &str) -> Option<String> {
            None
        }
        fn set_meta(
            &mut self,
            _mount: &store::Mounting,
            key: &str,
            _: &str,
        ) -> osd::meta::Result<()> {
            self.log.push(if key == "encrypted" {
                "encrypted"
            } else {
                "meta"
            });
            Ok(())
        }
    }

    fn ident() -> Identity {
        Identity {
            whoami: 3,
            cluster_fsid: Uuid([1; 16]),
            osd_fsid: Uuid([2; 16]),
            key: "k".into(),
            crush_device_class: "nvme".into(),
            created_at: String::new(),
            ceph_version_when_created: String::new(),
        }
    }

    /// T7: a failed identity write leaves no identity (re-run redoes the commit, never "already prepared" without a
    /// superblock); a complete commit has both.
    #[test]
    fn identity_is_written_last() {
        let mut r = Rec {
            fail_identity: true,
            ..Rec::default()
        };
        assert!(commit_osd(&mut r, &ident(), None).is_err());
        assert!(r.ident.is_none() && r.sb.is_some());
        let mut r = Rec::default();
        commit_osd(&mut r, &ident(), None).unwrap();
        let sb = r.sb.unwrap();
        assert_eq!((sb.whoami, sb.osd_fsid), (3, Uuid([2; 16])));
        assert!(r.ident.is_some());
    }

    /// The `encrypted=opal` marker is committed before the identity, so a crash between the two leaves no complete
    /// identity without its marker; a full opal commit has the meta key in that order.
    #[test]
    fn opal_marker_is_committed_before_identity() {
        let mut r = Rec {
            fail_identity: true,
            ..Rec::default()
        };
        assert!(commit_osd(&mut r, &ident(), Some("opal")).is_err());
        assert_eq!(r.log, ["superblock", "encrypted"], "crash at identity");
        let mut r = Rec::default();
        commit_osd(&mut r, &ident(), Some("opal")).unwrap();
        assert_eq!(r.log, ["superblock", "encrypted", "identity"]);
        // without opal the marker is absent.
        let mut r = Rec::default();
        commit_osd(&mut r, &ident(), None).unwrap();
        assert_eq!(r.log, ["superblock", "identity"]);
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn other_engine_selection_ignores_dormant_splinter_backing_options() {
        for engine in ["btree", "lsm", "rocksdb"] {
            if engine == "rocksdb" && !cfg!(feature = "rocksdb") {
                continue;
            }
            let a = args(&[
                "--omap-engine",
                engine,
                "--splinterdb-dir",
                "/unused/foreign/root",
                "--splinterdb-capacity",
                "invalid",
                "--splinterdb-io",
                "invalid",
            ]);
            assert_eq!(engine_options(&a).unwrap(), Some(engine));
        }
        let inherited = args(&[
            "--splinterdb-dir",
            "/unused/foreign/root",
            "--splinterdb-io",
            "invalid",
        ]);
        assert_eq!(engine_options(&inherited).unwrap(), None);
        #[cfg(not(feature = "splinterdb"))]
        assert!(
            engine_options(&args(&["--omap-engine", "splinterdb"]))
                .unwrap_err()
                .contains("build with --features splinterdb")
        );
    }

    #[test]
    fn encrypt_refuses_only_the_external_omap_engines() {
        let none = std::collections::BTreeMap::new();
        for engine in ["btree", "lsm"] {
            assert_eq!(
                encrypt_engine_guard(&args(&["--encrypt", "--omap-engine", engine]), &none),
                Ok(())
            );
        }
        assert_eq!(encrypt_engine_guard(&args(&["--encrypt"]), &none), Ok(()));
        // without --encrypt the external engines stay available
        assert_eq!(
            encrypt_engine_guard(&args(&["--omap-engine", "rocksdb"]), &none),
            Ok(())
        );
        for (engine, dir) in [
            ("rocksdb", "--rocksdb-dir"),
            ("splinterdb", "--splinterdb-dir"),
        ] {
            let e = encrypt_engine_guard(&args(&["--encrypt", "--omap-engine", engine]), &none)
                .unwrap_err();
            assert!(
                e.contains(engine) && e.contains(dir) && e.contains("outside the encrypted device"),
                "{e}"
            );
        }
        // the conf key selects the engine too, and the flag wins over it
        let conf = osddir::Conf::parse("[osd]\nflashstore omap-engine = rocksdb\n").for_osd(3);
        assert!(encrypt_engine_guard(&args(&["--encrypt"]), &conf).is_err());
        assert_eq!(
            encrypt_engine_guard(&args(&["--encrypt", "--omap-engine", "lsm"]), &conf),
            Ok(())
        );
    }

    #[cfg(feature = "splinterdb")]
    #[test]
    fn parsing_unused_splinter_backing_never_admits_a_filesystem() {
        // A relative root is always unadmitted, independently of host filesystems.
        let a = args(&["--splinterdb-dir", "relative-unused-root"]);
        let cfg = splinter_config(&a).unwrap().unwrap();
        assert_eq!(cfg.root, std::path::PathBuf::from("relative-unused-root"));
        assert!(cfg.validate_provision(1, 64 << 20).is_err());
        let mut invalid = a;
        invalid.extend(args(&["--splinterdb-io", "invalid"]));
        assert!(
            splinter_config(&invalid).is_err(),
            "parse errors remain available for selected SDB"
        );
    }

    #[test]
    fn conf_key_defaults_true_and_honours_false() {
        let c = |t: &str| conf_discard_on_mkfs(&osddir::Conf::parse(t).for_osd(-1));
        assert!(c(""));
        assert!(c("[global]\nbluestore_discard_on_mkfs = true\n"));
        assert!(!c("[global]\nbluestore_discard_on_mkfs = false\n"));
        assert!(!c("[osd]\nbluestore discard on mkfs = false\n"));
    }

    #[test]
    fn no_discard_flag_and_conf_skip() {
        assert_eq!(discard_on_mkfs(&args(&[])), Ok(true));
        assert_eq!(discard_on_mkfs(&args(&["--no-discard"])), Ok(false));
        let p = std::env::temp_dir().join(format!("mkfs-discard-conf-{}", std::process::id()));
        std::fs::write(&p, "[global]\nbluestore_discard_on_mkfs = false\n").unwrap();
        let conf = p.to_str().unwrap();
        assert_eq!(discard_on_mkfs(&args(&["--conf", conf])), Ok(false));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn no_discard_still_probes_dsm_and_keeps_the_verdict() {
        for (verdict, a, discard) in [
            (Some(true), &["--no-discard"][..], false),
            (Some(false), &["--no-discard"][..], false),
            (None, &["--no-discard"][..], false),
            (Some(true), &[][..], true),
        ] {
            let mut probed = 0;
            let got = dsm_probe_and_discard_choice(&args(a), || {
                probed += 1;
                Ok(verdict)
            });
            assert_eq!(got, Ok((verdict, discard)), "{a:?}");
            assert_eq!(probed, 1, "the probe runs once, also without discard");
        }
        // a probe error is not fatal: unknown verdict, the discard choice still follows the flags
        for (a, discard) in [(&["--no-discard"][..], false), (&[][..], true)] {
            assert_eq!(
                dsm_probe_and_discard_choice(&args(a), || Err("EINVAL".into())),
                Ok((None, discard))
            );
        }
    }

    #[test]
    fn direct_mkfs_refuses_foreign_data_without_prepare_flag() {
        use std::io::{Seek, SeekFrom, Write};
        let p = std::env::temp_dir().join(format!("mkfs-direct-used-{}", std::process::id()));
        let f = std::fs::File::create(&p).unwrap();
        f.set_len(8 << 20).unwrap();
        drop(f);
        let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(b"XFSBvaluable filesystem").unwrap();
        f.sync_all().unwrap();
        drop(f);
        let before = std::fs::read(&p).unwrap();
        let spec = format!("file:{}", p.display());
        let e = open_dev_store(
            &args(&["--dev", &spec]),
            &spec,
            NO_ADMIT,
            None,
            None,
            NO_WIPE_CHECK,
        )
        .err()
        .expect("foreign device accepted");
        assert!(e.starts_with("refused: device is not empty"), "{e}");
        assert_eq!(std::fs::read(&p).unwrap(), before);
        std::fs::remove_file(p).unwrap();
    }

    /// An encrypted store's every later invocation (adr 0763 point 9): the device is formatted once with the root
    /// secret the custody resolved, and a re-run that finds it formatted opens it through the encrypted mount with the
    /// same key, without re-formatting it and without a key change. Without a key it is refused, never read as plain.
    #[test]
    fn an_encrypted_store_reopens_with_its_key_and_is_never_reformatted() {
        let dir = std::env::temp_dir().join(format!("mkfs-encrypt-reopen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dev = dir.join("store.img");
        let spec = format!("file:{},size=512M", dev.display());
        let key = store::encrypt::RootSecret::new(
            (0..128u8)
                .map(|i| i.wrapping_mul(37).wrapping_add(11))
                .collect::<Vec<u8>>(),
        );
        let custody = |key: Option<store::encrypt::RootSecret>| Custody {
            osd_uuid: Uuid([4; 16]).to_string(),
            cephx_secret: crate::lockbox::Secret::new("cephx".into()),
            cephx_lockbox_secret: crate::lockbox::Secret::new("lockbox".into()),
            dmcrypt_key: crate::lockbox::Secret::new("dmcrypt".into()),
            layers: crate::sed::LAYER_XTS.into(),
            root_secret: key,
        };
        let argv = args(&[
            "--dev",
            &spec,
            "--store-shards",
            "2",
            "--no-discard",
            "--allow-vwc",
        ]);
        let sb_of = || {
            let ctrl = crate::devopen::open(&DevSpec::parse(&spec).unwrap(), true, 0).unwrap();
            crate::devopen::read_sb_head(&ctrl).unwrap()
        };
        // the first run formats the encrypted store
        let mut first = open_dev_store(
            &argv,
            &spec,
            NO_ADMIT,
            Some(&custody(Some(key.clone()))),
            None,
            NO_WIPE_CHECK,
        )
        .expect("the first run formats the encrypted store");
        first
            .meta
            .set_meta(&store::Mounting::for_tests(), "osd-marker", "kept")
            .unwrap();
        drop(first); // one process owns the controller (adr 0103): the next run needs it released
        let sb = sb_of();
        assert_ne!(sb.features & store::layout::FEAT_ENCRYPTED, 0);
        // a crash between the mkfs and the rootfs marker leaves a re-run whose custody resolved the same key: it finds
        // the store formatted and opens it with that key, and the store keeps its format and its data
        let again = open_dev_store(
            &argv,
            &spec,
            NO_ADMIT,
            Some(&custody(Some(key.clone()))),
            None,
            NO_WIPE_CHECK,
        )
        .expect("a re-run opens the store it formatted");
        assert_eq!(again.meta.get_meta("osd-marker").as_deref(), Some("kept"));
        drop(again);
        assert_eq!(sb_of(), sb, "the re-run reformatted the store");
        // a completed prepare re-run resolves the key read-only instead of the custody (crate::sed::existing_store_key):
        // the same store opens with it and is still never reformatted
        let completed = open_dev_store(&argv, &spec, NO_ADMIT, None, Some(&key), NO_WIPE_CHECK)
            .expect("a completed re-run opens the store with the key it resolved");
        assert_eq!(
            completed.meta.get_meta("osd-marker").as_deref(),
            Some("kept")
        );
        drop(completed);
        assert_eq!(sb_of(), sb, "the completed re-run reformatted the store");
        // without the key the encrypted store is refused, and a plain mount never sees ciphertext as data
        let e = open_dev_store(&argv, &spec, NO_ADMIT, None, None, NO_WIPE_CHECK)
            .err()
            .unwrap();
        assert!(e.contains("encrypted") && e.contains("no key"), "{e}");
        // the wrong key is refused as well (the key id in the plaintext superblock decides)
        let wrong = store::encrypt::RootSecret::new(vec![0x11; 128]);
        let e = open_dev_store(&argv, &spec, NO_ADMIT, None, Some(&wrong), NO_WIPE_CHECK)
            .err()
            .unwrap();
        assert!(e.contains("wrong key"), "{e}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn configured_cluster_is_resolved_before_device_creation() {
        let root = std::env::temp_dir().join(format!("mkfs-cluster-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let conf = root.join("ceph.conf");
        let device = root.join("must-not-exist.img");
        let spec = format!("file:{},size=8M", device.display());
        std::fs::write(&conf, "[global]\nfsid = invalid\n").unwrap();
        let e = provision(
            &args(&["--dev", &spec, "--conf", conf.to_str().unwrap()]),
            NO_ADMIT,
        )
        .err()
        .expect("bad fsid accepted");
        assert!(e.starts_with("configured fsid:"), "{e}");
        assert!(!device.exists());
        // conf precedence [global] < [osd.N] (Ceph option `fsid` = cluster fsid in any section)
        let (global, per_osd) = (Uuid([5; 16]), Uuid([6; 16]));
        let conf = osddir::Conf::parse(&format!(
            "[global]\nfsid = {global}\n[osd.3]\nfsid = {per_osd}\n"
        ));
        assert_eq!(configured_fsid(&conf, None).unwrap(), global);
        assert_eq!(configured_fsid(&conf, Some(3)).unwrap(), per_osd);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reused_identity_must_match_explicit_request() {
        let id = ident(); // whoami 3, osd_fsid Uuid([2; 16]), cluster_fsid Uuid([1; 16])
        let empty = osddir::Conf::parse("");
        // no explicit request: the stored identity passes the local check
        assert_eq!(validate_existing_identity(&args(&[]), &empty, &id), Ok(()));
        // an explicit request that contradicts the stored identity is refused (before the mon is contacted)
        for a in [
            args(&["--id", "4"]),
            args(&["--osd-uuid", &Uuid([3; 16]).to_string()]),
        ] {
            let e =
                validate_existing_identity(&a, &empty, &id).expect_err("wrong identity accepted");
            assert!(e.starts_with("refused:"), "{e}");
        }
        // a configured cluster fsid that contradicts the stored identity is refused
        let conf = osddir::Conf::parse(&format!("[global]\nfsid = {}\n", Uuid([3; 16])));
        let e =
            validate_existing_identity(&args(&[]), &conf, &id).expect_err("wrong cluster accepted");
        assert!(e.starts_with("refused:"), "{e}");
    }

    fn osdmap_with(max_osd: i32, states: Vec<u32>, uuids: Vec<Uuid>) -> osdmap::OsdMap {
        let mut m = osdmap::OsdMap::default();
        m.max_osd = max_osd;
        m.osd_state = states;
        m.osd_uuid = uuids;
        m
    }

    /// The reused on-disk identity is checked against the mon's OSD map (the fake mon = a hand-built map):
    /// a destroyed (purged) or re-created (fresh uuid) osd.N is refused, the same uuid stays idempotent.
    #[test]
    fn reused_identity_is_checked_against_the_mon() {
        use osdmap::consts::osd_state;
        let id = ident(); // whoami 3, osd_fsid Uuid([2; 16])
        let exists = osd_state::EXISTS;
        // the mon knows osd.3 with the same uuid: a re-run of an interrupted prepare stays idempotent
        let mut m = osdmap_with(4, vec![exists; 4], vec![Uuid::default(); 4]);
        m.osd_uuid[3] = id.osd_fsid;
        assert_eq!(identity_still_in_mon(&m, &id), Ok(()));
        // an exists slot without a uuid (default) is not a mismatch (mirrors the OSD's identity_gone)
        let m = osdmap_with(4, vec![exists; 4], vec![Uuid::default(); 4]);
        assert_eq!(identity_still_in_mon(&m, &id), Ok(()));
        // the mon purged osd.3: the id is no longer in the map
        let m = osdmap_with(3, vec![exists; 3], vec![Uuid::default(); 3]);
        let e = identity_still_in_mon(&m, &id).expect_err("stale identity accepted");
        assert!(e.starts_with("refused:") && e.contains("purged"), "{e}");
        // `ceph osd destroy`: id and uuid stay, the DESTROYED bit is set (the reported NT-devfail-01 case)
        let mut m = osdmap_with(4, vec![exists; 4], vec![Uuid::default(); 4]);
        m.osd_uuid[3] = id.osd_fsid;
        m.osd_state[3] |= osd_state::DESTROYED;
        let e = identity_still_in_mon(&m, &id).expect_err("destroyed identity accepted");
        assert!(e.starts_with("refused:") && e.contains("destroyed"), "{e}");
        // the mon re-created osd.3 with a fresh uuid
        let mut m = osdmap_with(4, vec![exists; 4], vec![Uuid::default(); 4]);
        m.osd_uuid[3] = Uuid([9; 16]);
        let e = identity_still_in_mon(&m, &id).expect_err("re-created identity accepted");
        assert!(e.starts_with("refused:") && e.contains("re-created"), "{e}");
    }

    /// A byte image of a namespace for [`blank_probe`]: zeros, with sparse non-zero bytes at absolute offsets, and a
    /// controller-like read bound. It asserts every read is LBA aligned, whole LBAs, within `max_xfer`, inside the
    /// device and recorded, so a probe that reads unaligned or past the end fails the test. The same holds for the
    /// zero writes of [`zero_probe_ranges`].
    struct Image {
        capacity: u64,
        lba: u64,
        max_read: u64,
        bytes: std::collections::BTreeMap<u64, u8>,
        reads: Vec<(u64, usize)>,
        writes: Vec<(u64, usize)>,
    }

    impl Image {
        fn new(capacity: u64) -> Image {
            Image {
                capacity,
                lba: 4096,
                max_read: 128 << 10,
                bytes: Default::default(),
                reads: Vec::new(),
                writes: Vec::new(),
            }
        }

        fn put(&mut self, off: u64, b: &[u8]) {
            for (i, v) in b.iter().enumerate() {
                self.bytes.insert(off + i as u64, *v);
            }
        }
    }

    impl ProbeIo for Image {
        fn capacity_bytes(&self) -> Result<u64, String> {
            Ok(self.capacity)
        }

        fn lba_size(&self) -> Result<u64, String> {
            Ok(self.lba)
        }

        fn max_read_bytes(&self) -> Result<u64, String> {
            Ok(self.max_read)
        }

        fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
            assert_eq!(offset % self.lba, 0, "unaligned read at {offset}");
            assert_eq!(len as u64 % self.lba, 0, "partial LBA read at {offset}");
            assert!(
                len as u64 <= self.max_read,
                "read of {len} bytes above max_xfer {}",
                self.max_read
            );
            assert!(offset + len as u64 <= self.capacity, "read past the end");
            self.reads.push((offset, len));
            let mut v = vec![0u8; len];
            for (&o, &b) in &self.bytes {
                if o >= offset && o < offset + len as u64 {
                    v[(o - offset) as usize] = b;
                }
            }
            Ok(v)
        }
    }

    impl ZeroWrite for Image {
        fn write_zeros_at(&mut self, offset: u64, len: usize) -> Result<(), String> {
            assert_eq!(offset % self.lba, 0, "unaligned zero write at {offset}");
            assert_eq!(
                len as u64 % self.lba,
                0,
                "partial LBA zero write at {offset}"
            );
            assert!(
                len as u64 <= self.max_read,
                "zero write of {len} bytes above max_xfer {}",
                self.max_read
            );
            assert!(
                offset + len as u64 <= self.capacity,
                "zero write past the end"
            );
            self.writes.push((offset, len));
            self.bytes
                .retain(|&o, _| o < offset || o >= offset + len as u64);
            Ok(())
        }
    }

    /// `btrfs_super_block.s_magic` inside the primary superblock (64 KiB): a documented filesystem location the probe
    /// covers, used to place a signature in the first range.
    const BTRFS_MAGIC_OFF: u64 = 0x40;

    /// An all-zero device is blank; a non-zero byte anywhere inside either probed range refuses - the device start
    /// (byte 0, the store's superblock copies at 0 and 4096, the byte after them, the btrfs superblock at 64 KiB, the
    /// last byte before 1 MiB) and the device end (its first and its last byte).
    #[test]
    fn a_non_zero_byte_in_a_probed_range_is_not_blank() {
        let cap = 64 << 20;
        let mut blank = Image::new(cap);
        assert_eq!(blank_probe(&mut blank).unwrap(), None);
        assert!(!blank.reads.is_empty(), "the probe reads");
        for off in [
            0,
            store::BLK as u64,
            store::layout::SUPER_COPY_BLOCKS * store::BLK as u64,
            (64 << 10) + BTRFS_MAGIC_OFF,
            8 << 10,
            PROBE_HEAD_BYTES - 1,
            cap - PROBE_TAIL_BYTES,
            cap - 4096,
            cap - 1,
        ] {
            let mut i = Image::new(cap);
            i.put(off, &[0x5a]);
            let why = blank_probe(&mut i).unwrap();
            assert!(
                why.as_deref()
                    .is_some_and(|w| w.contains(&format!("byte {off}"))),
                "a non-zero byte at {off} was read as blank: {why:?}"
            );
        }
    }

    /// The residual limit, stated exactly: a byte between the two probed ranges is not part of the check (a device
    /// that holds data only there reads as blank). Anything that changes the ranges must change this test.
    #[test]
    fn bytes_outside_the_probed_ranges_are_not_part_of_the_check() {
        let cap = 64 << 20;
        for off in [
            PROBE_HEAD_BYTES,
            PROBE_HEAD_BYTES + 4095,
            cap / 2,
            cap - PROBE_TAIL_BYTES - 1,
        ] {
            let mut i = Image::new(cap);
            i.put(off, &[0xff]);
            assert_eq!(
                blank_probe(&mut i).unwrap(),
                None,
                "byte {off} lies outside the probed ranges"
            );
        }
    }

    /// The store locations the probe relies on come from the store layout and lie inside its first range.
    #[test]
    fn the_store_superblock_copies_lie_inside_the_probed_range() {
        let copies = store::layout::SUPER_COPY_BLOCKS * store::BLK as u64;
        assert_eq!(copies, 2 * store::BLK as u64);
        assert!(copies < PROBE_HEAD_BYTES);
        // the shard directory starts right behind the copies (block 2) and a store's directory is a few blocks
        assert!(copies + (8 * store::BLK as u64) <= PROBE_HEAD_BYTES);
    }

    /// Reads are bounded by the controller's max transfer: the probe never asks for more in one command, and a small
    /// `max_xfer` only adds commands.
    #[test]
    fn the_probe_chunks_by_the_controller_max_transfer() {
        let mut i = Image::new(8 << 20);
        i.max_read = 8 * 4096;
        assert_eq!(blank_probe(&mut i).unwrap(), None);
        let chunks = (2 * (1usize << 20)) / (8 * 4096);
        assert!(i.reads.len() >= chunks, "{:?}", i.reads);
        assert!(i.reads.iter().all(|(_, len)| *len <= 8 * 4096));
    }

    /// The zap's zero pass writes exactly the ranges the blank probe reads - the first and the last MiB - in whole LBAs
    /// within the controller's maximum transfer, and nothing between them: the following probe reads blank.
    #[test]
    fn the_zap_zero_pass_covers_exactly_the_probed_ranges() {
        let cap = 8 << 20;
        let mut i = Image::new(cap);
        i.put(0, &[0x5a]);
        i.put(cap / 2, &[0x5a]);
        i.put(cap - 4096, &[0x5a]);
        let max_read = i.max_read;
        assert_eq!(
            zero_probe_ranges(&mut i).unwrap(),
            PROBE_HEAD_BYTES + PROBE_TAIL_BYTES
        );
        assert_eq!(i.writes.len() as u64, 2 * (PROBE_HEAD_BYTES / max_read));
        assert_eq!(blank_probe(&mut i).unwrap(), None);
        assert_eq!(
            i.bytes.get(&(cap / 2)),
            Some(&0x5a),
            "the zero pass wrote between the probed ranges"
        );
    }

    /// Metadata, PI and non-4K formats require explicit Format NVM consent. Refusal leaves the namespace untouched:
    /// neither the format nor the erase callback (deallocate first, then zero writes) may run.
    #[test]
    fn zap_refuses_incompatible_formats_before_any_erase() {
        for cur in [
            "4096+64 (lbaf 5, pi 1)",
            "4096+64 (lbaf 5, pi 0)",
            "4096+0 (lbaf 1, pi 2)",
            "512+0 (lbaf 0, pi 0)",
        ] {
            let mut i = Image::new(8 << 20);
            i.put(0, &[0x5a]);
            let before = i.bytes.clone();
            let e = zap_with_format(
                &mut i,
                Some(cur.into()),
                false,
                |_| panic!("format ran without --format-lba4k"),
                |_| panic!("deallocate/zero ran before format refusal"),
            )
            .err()
            .expect("an incompatible namespace was accepted");
            assert_eq!(crate::devopen::exit_code(&e), 3, "{e}");
            assert!(e.contains(&format!("namespace format {cur}")), "{e}");
            assert!(
                e.contains("zap writes and verifies plain 4096-byte blocks"),
                "{e}"
            );
            assert!(e.contains("pass --format-lba4k"), "{e}");
            assert!(
                e.contains("4096+0 first (DESTROYS data, like prepare --format-lba4k)"),
                "{e}"
            );
            assert_eq!(i.bytes, before);
            assert!(i.writes.is_empty());
            assert!(i.reads.is_empty());
        }
    }

    /// Explicit consent formats before the erase callback deallocates, writes plain zeros and verifies blank.
    /// The format's replacement controller/geometry, not the stale one, reaches the erase pass.
    #[test]
    fn zap_formats_before_deallocate_zero_and_verify() {
        for cur in ["4096+64 (lbaf 5, pi 1)", "512+0 (lbaf 0, pi 0)"] {
            let mut i = Image::new(8 << 20);
            i.put(0, &[0x5a]);
            let formatted = std::cell::Cell::new(false);
            let deallocated = std::cell::Cell::new(false);
            let (z, old) = zap_with_format(
                &mut i,
                Some(cur.into()),
                true,
                |image| {
                    assert!(!deallocated.get());
                    assert!(image.writes.is_empty());
                    assert!(image.reads.is_empty());
                    formatted.set(true);
                    // A new handle after Format NVM can have a different capacity.
                    image.capacity = 4 << 20;
                    Ok((image, Some(cur.into())))
                },
                |image| {
                    assert!(formatted.get(), "erase ran before Format NVM");
                    assert_eq!(image.capacity, 4 << 20, "stale geometry after format");
                    // DSM need not return zeros: keep the signature until the zero pass erases it.
                    deallocated.set(true);
                    let zeroed_bytes = zero_probe_ranges(image)?;
                    assert!(!image.writes.is_empty());
                    assert_eq!(blank_probe(image)?, None);
                    Ok(Zapped {
                        deallocated: true,
                        zeroed_bytes,
                    })
                },
            )
            .unwrap();
            assert!(deallocated.get());
            assert!(z.deallocated);
            assert_eq!(z.zeroed_bytes, PROBE_HEAD_BYTES + PROBE_TAIL_BYTES);
            assert_eq!(old.as_deref(), Some(cur));
            assert!(i.bytes.is_empty());
            assert!(!i.reads.is_empty());
        }
    }

    /// The same FNA scope refusal as mkfs/prepare aborts the zap before DSM or zero writes, even with the flag.
    #[test]
    fn zap_format_scope_refusal_prevents_any_erase() {
        let mut i = Image::new(8 << 20);
        i.put(0, &[0x5a]);
        let before = i.bytes.clone();
        let cur = "4096+64 (lbaf 5, pi 1)";
        let e = zap_with_format(
            &mut i,
            Some(cur.into()),
            true,
            |image| {
                nvme::fna::check_format_scope(
                    &nvme::fna::NsScope {
                        fna: 1,
                        active: 2,
                        allocated: Some(2),
                        ns_mgmt: true,
                        multi_ctrl: false,
                    },
                    1,
                )?;
                Ok((image, Some(cur.into())))
            },
            |_| panic!("deallocate/zero ran after Format NVM was refused"),
        )
        .err()
        .expect("format-all scope was accepted");
        assert!(e.contains("ALL namespaces"), "{e}");
        assert_eq!(crate::devopen::exit_code(&e), 3, "{e}");
        assert_eq!(i.bytes, before);
        assert!(i.writes.is_empty());
        assert!(i.reads.is_empty());
    }

    /// A plain 4096+0 namespace needs no Format NVM, with or without the flag; the output records no format change.
    #[test]
    fn zap_keeps_plain_4k_without_formatting() {
        for format_lba4k in [false, true] {
            let mut i = Image::new(8 << 20);
            i.put(0, &[0x5a]);
            let (z, old) = zap_with_format(
                &mut i,
                None,
                format_lba4k,
                |_| panic!("an already plain 4K namespace was formatted"),
                |image| {
                    let zeroed_bytes = zero_probe_ranges(image)?;
                    assert_eq!(blank_probe(image)?, None);
                    Ok(Zapped {
                        deallocated: false,
                        zeroed_bytes,
                    })
                },
            )
            .unwrap();
            assert_eq!(old, None);
            assert!(!z.deallocated);
            assert_eq!(z.zeroed_bytes, PROBE_HEAD_BYTES + PROBE_TAIL_BYTES);
        }
    }

    /// The Opal rule: a drive whose controller reports LockingEnabled is refused (exit 3, naming the commands that own
    /// the Opal state); an unlocked drive passes and an unprobeable tier (SPDK/vfio, `file:`) is not a refusal - the zap
    /// says it could not check instead of inventing a verdict.
    #[test]
    fn a_zap_refuses_an_opal_locked_drive_and_never_invents_a_verdict() {
        let dev = "kernel:/dev/nvme0n1";
        let e = zap_opal_refusal(dev, Some(true)).expect("a locked drive is accepted");
        assert!(
            e.starts_with("refused: ")
                && e.contains("sed-reset")
                && e.contains("sed-psid-revert")
                && e.contains(dev),
            "{e}"
        );
        assert_eq!(crate::devopen::exit_code(&e), 3, "{e}");
        assert_eq!(zap_opal_refusal(dev, Some(false)), None);
        assert_eq!(zap_opal_refusal(dev, None), None);
    }

    /// `zap` destroys a disk only on the explicit flag: without `--yes-destroy-all-data` it is a usage error (exit 2)
    /// that names the flag; a missing `--dev` is one too. Both run before the device is opened.
    #[test]
    fn zap_without_the_destroy_flag_is_a_usage_error() {
        let a = args(&["--dev", "file:/nonexistent-zap.img"]);
        assert_eq!(zap(&a, Format::Plain), 2);
        assert_eq!(
            zap(&args(&[]), Format::Plain),
            2,
            "no --dev is a usage error too"
        );
    }

    /// A device another holder owns is refused before anything is written (exit 3): `zap` takes the same exclusive
    /// admission as the daemon and `prepare` (here the `file:` flock), so a running OSD or a second tool turns it away
    /// with the device untouched.
    #[test]
    fn zap_refuses_a_held_device() {
        let dir = std::env::temp_dir().join(format!("mkfs-zap-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("held.img");
        std::fs::File::create(&img)
            .unwrap()
            .set_len(8 << 20)
            .unwrap();
        {
            use std::io::Write as _;
            std::fs::OpenOptions::new()
                .write(true)
                .open(&img)
                .unwrap()
                .write_all(b"HELD")
                .unwrap();
        }
        let spec = format!("file:{}", img.display());
        let held = crate::devopen::open(&DevSpec::parse(&spec).unwrap(), true, 0).unwrap();
        let before = std::fs::read(&img).unwrap();
        assert_eq!(
            zap(
                &args(&["--dev", &spec, "--yes-destroy-all-data"]),
                Format::Plain
            ),
            3,
            "a held device must be refused"
        );
        assert_eq!(
            std::fs::read(&img).unwrap(),
            before,
            "the refused zap wrote"
        );
        drop(held);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// `zap` is the deliberate way to repurpose a disk that holds a store of another cluster - the case `prepare` and
    /// `mkfs` keep refusing: it deallocates, zeroes the probe ranges and verifies them blank, so a following `prepare`
    /// reads a blank device and no store.
    #[test]
    fn zap_blankens_a_store_of_another_cluster() {
        let (spec, dir) = store_with_identity("zap-foreign");
        let ctrl = crate::devopen::open(&DevSpec::parse(&spec).unwrap(), false, 0).unwrap();
        assert!(nvmestore::is_formatted(&ctrl).unwrap(), "no store to zap");
        assert!(
            looks_used(&ctrl).unwrap().is_some(),
            "a formatted store is not blank"
        );
        drop(ctrl);
        assert_eq!(
            zap(
                &args(&["--dev", &spec, "--yes-destroy-all-data"]),
                Format::Plain
            ),
            0
        );
        let ctrl = crate::devopen::open(&DevSpec::parse(&spec).unwrap(), false, 0).unwrap();
        let mut io = CtrlIo::new(&ctrl).unwrap();
        assert_eq!(blank_probe(&mut io).unwrap(), None, "still not blank");
        drop(io);
        assert!(
            !nvmestore::is_formatted(&ctrl).unwrap(),
            "the zap left a store on the device"
        );
        drop(ctrl);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A `--wipe` decision is bound to the bytes it was made on (adr 0034 am. 14): after the claim the device must still
    /// hold the probe ranges the pre-flight decided on. The same bytes pass (also when the handle chunks differently),
    /// one changed byte in either range refuses with nothing changed (exit 3).
    #[test]
    fn a_wipe_decision_is_bound_to_the_probed_bytes() {
        let cap = 64 << 20;
        let dev = "kernel:/dev/nvme0n1";
        let approved = probe_fingerprint(&mut Image::new(cap)).expect("fingerprint");
        assert_eq!(wipe_recheck(&approved, &mut Image::new(cap), dev), Ok(()));
        // the claimed namespace handle reads 64 KiB chunks, not the controller's max transfer: same bytes, same fingerprint
        let mut other_chunking = Image::new(cap);
        other_chunking.max_read = 8 * 4096;
        assert_eq!(wipe_recheck(&approved, &mut other_chunking, dev), Ok(()));
        for off in [PROBE_HEAD_BYTES / 2, cap - PROBE_TAIL_BYTES / 2] {
            let mut changed = Image::new(cap);
            changed.put(off, &[0x5a]);
            let e = wipe_recheck(&approved, &mut changed, dev).expect_err(&format!(
                "a device changed at {off} passed the stale --wipe decision"
            ));
            assert!(
                e.starts_with("refused: ")
                    && e.contains("changed between the --wipe decision and the claim")
                    && e.contains("nothing was changed")
                    && e.contains("re-run"),
                "{e}"
            );
            assert_eq!(crate::devopen::exit_code(&e), 3, "{e}");
        }
    }

    /// The sed-opal probe reads through a blocking `pread`, which has no completion to poll: a read that outlives its
    /// timeout prints the exact loud line and the probe fails closed once the read returned, never as a late "blank".
    /// The budget is 1 ms and the injected read sleeps 30 ms - no real device is needed.
    #[test]
    fn a_probe_read_that_outlives_its_timeout_is_loud_and_fails_closed() {
        assert_eq!(
            probe_timeout_line(PROBE_TIMEOUT),
            "WARNING TIMEOUT device probe read exceeded 10s (used-device check)"
        );
        let t0 = std::time::Instant::now();
        let e = read_within(Duration::from_millis(1), || {
            std::thread::sleep(Duration::from_millis(30));
            Ok(vec![0x5a])
        })
        .expect_err("a slow probe read was accepted");
        assert_eq!(e, "device probe read timed out");
        assert!(
            t0.elapsed() >= Duration::from_millis(30),
            "the helper returned before the read did"
        );
        // a read inside its budget returns its own bytes
        assert_eq!(probe_read(|| Ok(vec![7])), Ok(vec![7]));
    }

    /// The `--wipe` rules (pure, hand-built mon maps): a store whose OSD the mon still has in service is never wiped
    /// (retire it with `ceph osd destroy` first, as the docs say), a destroyed or purged id passes, a store of another
    /// cluster is a wrong device, and a requested id the mon still has in service is refused before anything is
    /// destroyed (its `osd new` would fail afterwards). A store whose metadata cannot be read is matched by the mon's
    /// uuid lookup alone.
    #[test]
    fn wipe_requires_a_retired_identity_in_the_mon() {
        use osdmap::consts::osd_state;
        let id = ident(); // whoami 3, osd_fsid Uuid([2; 16]), cluster_fsid Uuid([1; 16])
        let cluster = id.cluster_fsid;
        let dev = "kernel:/dev/nvme0n1";
        let exists = osd_state::EXISTS;
        let ev = WipeEvidence {
            osd_fsid: id.osd_fsid,
            cluster_fsid: cluster,
            ident: Some(id.clone()),
            older: false,
        };
        // the mon has osd.3 in service: refused, naming the documented retirement steps
        let mut m = osdmap_with(4, vec![exists; 4], vec![Uuid::default(); 4]);
        m.osd_uuid[3] = id.osd_fsid;
        let e = wipe_allowed(&m, &args(&[]), dev, cluster, Some(&ev), None)
            .expect_err("live OSD accepted");
        assert!(e.contains("ceph osd out osd.3"), "{e}");
        assert!(e.contains("safe-to-destroy osd.3"), "{e}");
        assert!(
            e.contains("ceph osd destroy osd.3 --yes-i-really-mean-it"),
            "{e}"
        );
        // `ceph osd destroy` (id + uuid stay, the DESTROYED bit is set) and a purged id both pass
        let mut m = osdmap_with(4, vec![exists; 4], vec![Uuid::default(); 4]);
        m.osd_state[3] |= osd_state::DESTROYED;
        assert_eq!(
            wipe_allowed(&m, &args(&[]), dev, cluster, Some(&ev), None),
            Ok(())
        );
        let m = osdmap_with(3, vec![exists; 3], vec![Uuid::default(); 3]);
        assert_eq!(
            wipe_allowed(&m, &args(&[]), dev, cluster, Some(&ev), None),
            Ok(())
        );
        // a store of another cluster: wrong device. An unknown run cluster (`Uuid::default()`) skips the rule.
        let m = osdmap_with(3, vec![exists; 3], vec![Uuid::default(); 3]);
        let e = wipe_allowed(&m, &args(&[]), dev, Uuid([7; 16]), Some(&ev), None)
            .expect_err("foreign cluster accepted");
        assert!(e.contains(&Uuid([7; 16]).to_string()), "{e}");
        assert_eq!(
            wipe_allowed(&m, &args(&[]), dev, Uuid::default(), Some(&ev), None),
            Ok(())
        );
        // a requested id the mon still has in service: refused before the wipe (`osd new` would fail afterwards).
        // osd.3 is destroyed here, so only the requested id can refuse.
        let mut m = osdmap_with(6, vec![exists; 6], vec![Uuid::default(); 6]);
        for (i, s) in m.osd_state.iter_mut().enumerate() {
            if i != 5 {
                *s |= osd_state::DESTROYED;
            }
        }
        let e = wipe_allowed(&m, &args(&["--id", "5"]), dev, cluster, Some(&ev), None)
            .expect_err("live requested id accepted");
        assert!(e.contains("osd.5 is in service"), "{e}");
        assert_eq!(
            wipe_allowed(&m, &args(&["--id", "4"]), dev, cluster, Some(&ev), None),
            Ok(())
        );
        // a store whose metadata cannot be mounted is matched by the mon's uuid lookup alone: osd.3 is in service
        let head_only = WipeEvidence { ident: None, ..ev };
        let mut m = osdmap_with(4, vec![exists; 4], vec![Uuid::default(); 4]);
        m.osd_uuid[3] = id.osd_fsid;
        let e = wipe_allowed(&m, &args(&[]), dev, cluster, Some(&head_only), None)
            .expect_err("a live store matched by its uuid was accepted");
        assert!(e.contains("osd.3 in service"), "{e}");
        // a uuid no OSD in the map names passes
        let m = osdmap_with(4, vec![exists; 4], vec![Uuid::default(); 4]);
        assert_eq!(
            wipe_allowed(&m, &args(&[]), dev, cluster, Some(&head_only), None),
            Ok(())
        );
        // a store that names no cluster (zero superblock fsid, unmountable) is not a foreign cluster: its uuid decides
        let nameless = WipeEvidence {
            cluster_fsid: Uuid::default(),
            ..head_only
        };
        assert_eq!(
            wipe_allowed(&m, &args(&[]), dev, cluster, Some(&nameless), None),
            Ok(())
        );
        // an older-format store names no cluster in its head (adr 0611 S1): a uuid neither the mon nor --osd-uuid names
        // is refused (it may be another cluster's OSD); `osd destroy` zeroes the uuid in the map, so the replacement of
        // a retired OSD is recognised by --osd-uuid; a zero osd uuid never matches an empty map slot
        let older = WipeEvidence {
            older: true,
            ..nameless
        };
        let e = wipe_allowed(&m, &args(&[]), dev, cluster, Some(&older), None)
            .expect_err("an older store of unknown ownership was accepted");
        assert!(e.contains("owner cannot be established"), "{e}");
        let mut m = osdmap_with(4, vec![exists; 4], vec![Uuid::default(); 4]);
        m.osd_state[3] |= osdmap::consts::osd_state::DESTROYED;
        assert_eq!(
            wipe_allowed(
                &m,
                &args(&["--id", "3"]),
                dev,
                cluster,
                Some(&older),
                Some(id.osd_fsid)
            ),
            Ok(())
        );
        let e = wipe_allowed(
            &m,
            &args(&["--id", "3"]),
            dev,
            cluster,
            Some(&older),
            Some(Uuid([7; 16])),
        )
        .expect_err("another --osd-uuid proved ownership");
        assert!(e.contains("owner cannot be established"), "{e}");
        let zero = WipeEvidence {
            osd_fsid: Uuid::default(),
            cluster_fsid: Uuid::default(),
            ident: None,
            older: true,
        };
        let e = wipe_allowed(
            &m,
            &args(&["--id", "3"]),
            dev,
            cluster,
            Some(&zero),
            Some(Uuid::default()),
        )
        .expect_err("a zero osd uuid matched an empty map slot");
        assert!(e.contains("owner cannot be established"), "{e}");
        // the mon still knows the uuid of a live OSD: refused as in service
        m.osd_state[3] &= !osdmap::consts::osd_state::DESTROYED;
        m.osd_uuid[3] = id.osd_fsid;
        let e = wipe_allowed(&m, &args(&[]), dev, cluster, Some(&older), None)
            .expect_err("an older store of a live OSD was accepted");
        assert!(e.contains("osd.3 in service"), "{e}");
    }

    /// A device without a store is still destroyed by `--wipe`, so the requested id decides alone (`None` evidence): an
    /// id the mon has in service refuses before Format NVM, the deallocate or the mkfs write, a free id passes.
    #[test]
    fn wipe_without_a_store_still_decides_the_requested_id() {
        use osdmap::consts::osd_state;
        let dev = "kernel:/dev/nvme0n1";
        let cluster = Uuid([1; 16]);
        let mut m = osdmap_with(6, vec![osd_state::EXISTS; 6], vec![Uuid::default(); 6]);
        for (i, s) in m.osd_state.iter_mut().enumerate() {
            if i != 5 {
                *s |= osd_state::DESTROYED;
            }
        }
        let e = wipe_allowed(&m, &args(&["--id", "5"]), dev, cluster, None, None)
            .expect_err("--wipe --id 5 on a device without a store was accepted");
        assert!(e.contains("osd.5 is in service"), "{e}");
        assert_eq!(
            wipe_allowed(&m, &args(&["--id", "4"]), dev, cluster, None, None),
            Ok(())
        );
        assert_eq!(
            wipe_allowed(&m, &args(&[]), dev, cluster, None, None),
            Ok(())
        );
    }

    /// The requested-id rule exempts this run's own registration (adr 0034 am. 14): `prepare --wipe --sed-opal/--encrypt
    /// --id N` runs `osd new` with the run's OSD uuid before the store mkfs decides its second check, so an id in service
    /// that carries that very uuid passes, while the same id with another uuid (or with no own uuid known) is refused.
    /// `Uuid::default()` is this codebase's "no uuid known" and never exempts.
    #[test]
    fn a_requested_id_in_service_passes_only_with_this_runs_uuid() {
        use osdmap::consts::osd_state;
        let dev = "kernel:/dev/nvme0n1";
        let cluster = Uuid([1; 16]);
        let mut m = osdmap_with(6, vec![osd_state::EXISTS; 6], vec![Uuid::default(); 6]);
        m.osd_uuid[5] = Uuid([8; 16]);
        assert_eq!(
            wipe_allowed(
                &m,
                &args(&["--id", "5"]),
                dev,
                cluster,
                None,
                Some(Uuid([8; 16]))
            ),
            Ok(()),
            "our own registration must pass the requested-id rule"
        );
        for own in [Some(Uuid([9; 16])), None, Some(Uuid::default())] {
            let e = wipe_allowed(&m, &args(&["--id", "5"]), dev, cluster, None, own)
                .expect_err("an id in service carrying another uuid was accepted");
            assert!(
                e.starts_with("refused: ") && e.contains("osd.5 is in service"),
                "{e}"
            );
            assert_eq!(crate::devopen::exit_code(&e), 3, "{e}");
        }
    }

    /// The plaintext superblock head of the store on `spec` (read-only, the store is not mounted).
    fn sb_of(spec: &str) -> store::layout::Superblock {
        let ctrl = crate::devopen::open(&DevSpec::parse(spec).unwrap(), true, 0).unwrap();
        crate::devopen::read_sb_head(&ctrl).unwrap()
    }

    /// The tool's exit codes (0 ok, 1 failure, 2 usage, 3 refused): a `--wipe` refusal is a precondition refusal in
    /// both paths - `mkfs` maps the error through [`crate::devopen::exit_code`], `prepare` through its `refused: `
    /// prefix - while the mon half of the pre-flight stays a runtime failure: an unreachable mon, a refused bootstrap
    /// key or a timeout never reads as "refused" (the mon may come back, the decision was not made).
    #[test]
    fn a_wipe_refusal_exits_3_and_a_mon_failure_exits_1() {
        use osdmap::consts::osd_state;
        let id = ident();
        let cluster = id.cluster_fsid;
        let dev = "kernel:/dev/nvme0n1";
        let ev = WipeEvidence {
            osd_fsid: id.osd_fsid,
            cluster_fsid: cluster,
            ident: Some(id.clone()),
            older: false,
        };
        // the mon still has the store's osd.3 in service: refused before anything is destroyed, exit 3
        let mut m = osdmap_with(4, vec![osd_state::EXISTS; 4], vec![Uuid::default(); 4]);
        m.osd_uuid[3] = id.osd_fsid;
        let e = wipe_allowed(&m, &args(&[]), dev, cluster, Some(&ev), None)
            .expect_err("a live OSD's store passed the --wipe pre-flight");
        assert!(e.starts_with("refused: "), "{e}");
        assert_eq!(crate::devopen::exit_code(&e), 3, "{e}");
        // a requested id the mon still has in service: the same refusal class
        let mut m = osdmap_with(6, vec![osd_state::EXISTS; 6], vec![Uuid::default(); 6]);
        for (i, s) in m.osd_state.iter_mut().enumerate() {
            if i != 5 {
                *s |= osd_state::DESTROYED;
            }
        }
        let e = wipe_allowed(&m, &args(&["--id", "5"]), dev, cluster, Some(&ev), None)
            .expect_err("a live requested id passed the --wipe pre-flight");
        assert!(e.starts_with("refused: "), "{e}");
        assert_eq!(crate::devopen::exit_code(&e), 3, "{e}");
        // the mon half: a refused bootstrap key and a map timeout are failures, exit 1
        let auth = mon_auth_failed("stale bootstrap key");
        assert_eq!(crate::devopen::exit_code(&auth), 1, "{auth}");
        assert_eq!(crate::devopen::exit_code(MON_MAP_TIMEOUT_ERR), 1);
    }

    /// A formatted `file:` store (2 shards, no discard) with [`ident`] committed, i.e. the device a `--wipe` inherits.
    /// Returns its spec and the directory to clean up.
    fn store_with_identity(tag: &str) -> (String, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("mkfs-wipe-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let spec = format!("file:{},size=512M", dir.join("store.img").display());
        let argv = args(&[
            "--dev",
            &spec,
            "--store-shards",
            "2",
            "--no-discard",
            "--allow-vwc",
        ]);
        let mut o =
            open_dev_store(&argv, &spec, NO_ADMIT, None, None, NO_WIPE_CHECK).expect("format");
        commit_osd(o.meta.as_mut(), &ident(), None).expect("identity");
        drop(o);
        (spec, dir)
    }

    /// `--wipe` decides on what the device holds BEFORE it destroys anything (adr 0034 am. 14): the pre-flight gets the
    /// store's identity read without a write to the device, a refusal leaves the store exactly as it was, and an
    /// approval proceeds with the destruction. The pre-flight is the seam the mon verdict comes through.
    #[test]
    fn a_wipe_preflight_decides_before_anything_is_destroyed() {
        let (spec, dir) = store_with_identity("preflight");
        let argv = args(&[
            "--dev",
            &spec,
            "--wipe",
            "--store-shards",
            "2",
            "--no-discard",
            "--allow-vwc",
        ]);
        let before = sb_of(&spec);
        let seen = std::cell::Cell::new(None);
        let own = std::cell::Cell::new(None);
        let refuse = |ev: Option<&WipeEvidence>, own_uuid: Option<Uuid>| {
            seen.set(ev.expect("the device holds a store").ident.clone());
            own.set(own_uuid);
            Err::<(), String>("the mon still has osd.3".into())
        };
        let e = open_dev_store(&argv, &spec, NO_ADMIT, None, None, &refuse)
            .err()
            .expect("a refused pre-flight must not format");
        assert!(e.contains("the mon still has osd.3"), "{e}");
        assert_eq!(
            seen.take().map(|i| i.whoami),
            Some(3),
            "the pre-flight reads the store's identity"
        );
        assert_eq!(own.get(), None, "a fresh run names no own osd uuid");
        assert_eq!(sb_of(&spec), before, "the refusal changed the store");
        // `--osd-uuid` is the identity this run formats with: it reaches the decision as the own uuid
        let mut named_argv = argv.clone();
        named_argv.extend(args(&["--osd-uuid", &Uuid([8; 16]).to_string()]));
        let e = open_dev_store(&named_argv, &spec, NO_ADMIT, None, None, &refuse)
            .err()
            .expect("a refused pre-flight must not format");
        assert!(e.contains("the mon still has osd.3"), "{e}");
        assert_eq!(own.take(), Some(Uuid([8; 16])));
        // an approval proceeds: the store is re-created with a fresh identity
        let approve = |_: Option<&WipeEvidence>, _: Option<Uuid>| Ok(());
        let o =
            open_dev_store(&argv, &spec, NO_ADMIT, None, None, &approve).expect("approved wipe");
        drop(o);
        assert_ne!(
            sb_of(&spec),
            before,
            "the approved wipe re-created the store"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A device without a store has nothing to identify, but `--wipe` still destroys it: the pre-flight runs with `None`
    /// evidence before the deallocate and the mkfs write, and a refusal leaves the device unformatted.
    #[test]
    fn a_wipe_preflight_runs_on_a_device_without_a_store() {
        let dir = std::env::temp_dir().join(format!("mkfs-wipe-nostore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let spec = format!("file:{},size=512M", dir.join("store.img").display());
        let argv = args(&[
            "--dev",
            &spec,
            "--wipe",
            "--store-shards",
            "2",
            "--no-discard",
            "--allow-vwc",
        ]);
        let seen = std::cell::Cell::new(false);
        let refuse = |ev: Option<&WipeEvidence>, _: Option<Uuid>| {
            seen.set(ev.is_none());
            Err::<(), String>("osd.5 is in service".into())
        };
        let e = open_dev_store(&argv, &spec, NO_ADMIT, None, None, &refuse)
            .err()
            .expect("a refused pre-flight must not format");
        assert!(e.contains("osd.5 is in service"), "{e}");
        assert!(
            seen.get(),
            "the pre-flight did not run, or ran with store evidence"
        );
        // the refusal wrote nothing: the device still holds no store
        let ctrl = crate::devopen::open(&DevSpec::parse(&spec).unwrap(), false, 0).unwrap();
        assert!(
            !nvmestore::is_formatted(&ctrl).unwrap(),
            "the refused wipe formatted the device"
        );
        drop(ctrl);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// `mkfs --encrypt` / `mkfs --sed-opal` cannot create what they promise (no mon custody, no OSD dir), so they are a
    /// usage error (exit 2) that names the `prepare` command - never a silently plaintext store (adr 0758 point 5,
    /// adr 0763 point 9).
    #[test]
    fn mkfs_refuses_the_encryption_flags_and_names_prepare() {
        for (flag, want) in [("--encrypt", "--encrypt"), ("--sed-opal", "--sed-opal")] {
            let a = args(&["--dev", "file:/nonexistent-encryption-refusal.img", flag]);
            let m = encryption_flag_refusal(&a).expect("an encryption flag is refused");
            assert!(m.contains("prepare --dev SPEC --id N"), "{flag}: {m}");
            assert!(m.contains(want), "{flag}: {m}");
            assert!(!m.contains("mkfs --dev"), "{flag}: {m}");
            // the refusal is the subcommand's own exit code, reached before any device is opened
            assert_eq!(run(&a, Format::Plain), 2, "{flag}");
            // without an encryption flag there is nothing to refuse here
            assert_eq!(
                encryption_flag_refusal(&args(&["--dev", "file:/x.img"])),
                None
            );
        }
    }

    /// A formatted store is not blank: its plaintext superblock copies are inside the first probed range, so the probe
    /// refuses the device (the store is created for real - a hand-built magic is not a superblock, a copy carries a crc).
    #[test]
    fn a_formatted_store_is_not_blank() {
        let dir = std::env::temp_dir().join(format!("mkfs-probe-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let spec = format!("file:{},size=512M", dir.join("store.img").display());
        let argv = args(&[
            "--dev",
            &spec,
            "--store-shards",
            "2",
            "--no-discard",
            "--allow-vwc",
        ]);
        drop(open_dev_store(&argv, &spec, NO_ADMIT, None, None, NO_WIPE_CHECK).expect("format"));
        let ctrl = crate::devopen::open(&DevSpec::parse(&spec).unwrap(), true, 0).unwrap();
        let why = looks_used(&ctrl)
            .unwrap()
            .expect("a formatted store is not blank");
        assert!(why.contains("byte 0"), "{why}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The probe reads the whole first MiB (a byte behind the old 8 KiB window) and the whole last MiB of the
    /// namespace (where the GPT backup header lives), on a real device backend.
    #[test]
    fn used_probe_reads_the_first_mib_and_the_namespace_end() {
        use std::io::{Seek, SeekFrom, Write};
        let p = std::env::temp_dir().join(format!("mkfs-used-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let ctrl = AnyCtrl::File(nvme::filedev::FileCtrl::open_or_create(&p, 8 << 20).unwrap());
        assert_eq!(looks_used(&ctrl).unwrap(), None, "blank device");
        let write = |off: u64, b: &[u8]| {
            let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
            f.seek(SeekFrom::Start(off)).unwrap();
            f.write_all(b).unwrap();
            f.sync_all().unwrap();
        };
        for off in [512 << 10, (8 << 20) - 4096] {
            write(off, &[0x5a]);
            let why = looks_used(&ctrl).unwrap().expect("a non-zero byte");
            assert!(why.contains(&format!("byte {off}")), "{why}");
            write(off, &[0u8]);
            assert_eq!(looks_used(&ctrl).unwrap(), None, "cleared again at {off}");
        }
        let _ = std::fs::remove_file(&p);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mkfs_deallocates_whole_namespace_unless_skipped() {
        use nvme::BlockDev;
        use std::os::unix::fs::MetadataExt;
        let p = std::env::temp_dir().join(format!("mkfs-discard-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let ctrl = AnyCtrl::File(nvme::filedev::FileCtrl::open_or_create(&p, 8 << 20).unwrap());
        let mut dev = ctrl.open_queue().unwrap();
        for i in 0..32 {
            let mut buf = dev.alloc_buf(256 << 10);
            nvme::IoBuf::as_mut_slice(&mut buf).fill(0xAB);
            dev.submit_write(i * 64, buf, i).unwrap();
        }
        let mut out = Vec::new();
        while out.len() < 32 {
            dev.poll(0, &mut out);
        }
        let alloc = || std::fs::metadata(&p).unwrap().blocks() * 512;
        let before = alloc();
        assert!(before >= 8 << 20, "allocated {before}");
        discard_namespace(&args(&["--no-discard"]), &ctrl).unwrap();
        assert_eq!(alloc(), before, "skipped: untouched");
        discard_namespace(&args(&[]), &ctrl).unwrap();
        assert!(alloc() < before / 2, "deallocated {before} -> {}", alloc());
        let _ = std::fs::remove_file(&p);
    }
}
