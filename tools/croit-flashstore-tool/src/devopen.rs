// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! The one way every subcommand opens a store device: exclusive (a running OSD or another tool holds it ->
//! "device is in use", exit 3), the `spdk:` PCI claim taken before the DPDK environment touches the device.
use nvme::any::{AnyCtrl, AnyDev, DevSpec};

/// Why opening a store device failed. The exit code follows this variant, never the text of a message, so a runtime
/// error whose message happens to quote "in use" (a path, a kernel string) cannot turn into the exit code the unit
/// treats as a precondition (`RestartPreventExitStatus=3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// A running OSD or another tool holds the device (the admission layer: flock, OFD record lock, SPDK claim).
    InUse(String),
    /// A precondition refused the request (the `refused: ` convention).
    Refused(String),
    /// A runtime failure: device error, hugepage/environment failure, unreadable driver state.
    Runtime(String),
}

impl OpenError {
    /// Classifies a message of the device layer. Its admission contract (`crates/nvme`: `devclaim`, `filedev`, `kdev`,
    /// `pcilock`) reports a held device as `in use: `, `in use (` or `in use by `, so a message such as "in user
    /// namespace" or "in used" stays a runtime failure.
    pub fn classify(m: impl Into<String>) -> OpenError {
        const HELD: [&str; 3] = ["in use: ", "in use (", "in use by "];
        let m = m.into();
        if m.starts_with("refused: ") {
            OpenError::Refused(m)
        } else if HELD.iter().any(|p| m.contains(p)) {
            OpenError::InUse(m)
        } else {
            OpenError::Runtime(m)
        }
    }
    /// The message the callers print.
    pub fn message(&self) -> &str {
        match self {
            OpenError::InUse(m) | OpenError::Refused(m) | OpenError::Runtime(m) => m,
        }
    }
    /// Stable exit code: 3 refused or held by another holder, 1 runtime failure.
    pub fn exit_code(&self) -> i32 {
        match self {
            OpenError::InUse(_) | OpenError::Refused(_) => 3,
            OpenError::Runtime(_) => 1,
        }
    }
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl From<OpenError> for String {
    fn from(e: OpenError) -> String {
        e.message().to_string()
    }
}

/// Exit code of a message of the device layer outside [`open`] (a zap step, a PCI claim): the same classification, so
/// the mapping lives in one place.
pub fn exit_code(e: &str) -> i32 {
    OpenError::classify(e).exit_code()
}

/// A missing default conf is optional; an explicit file or any other read error is fatal.
/// Never select a different backend or data directory after losing its configuration.
pub(crate) fn optional_conf(a: &[String], cluster: &str) -> Result<osddir::Conf, String> {
    let path = osddir::conf_file(a, cluster)?;
    match osddir::Conf::load_io(&path) {
        Ok(c) => Ok(c),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !a.iter().any(|s| s == "--conf") => {
            Ok(osddir::Conf::default())
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// SPDK hugepage pool an offline mount gets (`0` would be the library default, which is too small for a store mount).
pub const MOUNT_HUGEPAGES_MB: u32 = 256;

/// Claim, init the SPDK env (`hugepages_mb`, 0 = default; a `shared` spec joins the controller's spdk-primary as a
/// secondary, adr 0463) and open `spec` exclusively. `create`: a missing `file:` device with `size` is created.
pub fn open(spec: &DevSpec, create: bool, hugepages_mb: u32) -> Result<AnyCtrl, OpenError> {
    AnyCtrl::claim_before_env(spec).map_err(OpenError::classify)?;
    spec.spdk_env_init(
        "croit-flashstore-tool",
        None,
        i32::try_from(hugepages_mb)
            .map_err(|_| OpenError::Runtime("hugepages_mb too large".to_string()))?,
    )
    .map_err(OpenError::classify)?;
    AnyCtrl::open_exclusive_create(spec, create).map_err(OpenError::classify)
}

/// A failed superblock probe: the queue could not be opened (device error) or the store could not be read
/// (`Store(NotFormatted)` = no store on the device).
#[derive(Debug, Clone)]
pub enum SbError {
    Open(String),
    Store(store::error::StoreError),
}

impl std::fmt::Display for SbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SbError::Open(e) => f.write_str(e),
            SbError::Store(store::error::StoreError::NotFormatted) => {
                f.write_str("no croit-flashstore-osd store on the device")
            }
            SbError::Store(e) => write!(f, "{e}"),
        }
    }
}

/// What a superblock probe reports: the superblock, the shard directory and the queue the probe used (a caller that
/// needs more queues opens them from the same controller).
pub struct SbProbe {
    pub sb: store::layout::Superblock,
    pub dirs: Vec<store::layout::ShardDir>,
    pub dev: AnyDev,
}

/// One queue opened and its store probed: the one superblock read of every subcommand. Each caller maps [`SbError`]
/// to its own exit code (`SbError::Store(NotFormatted)` is the "no store on the device" case).
pub fn read_sb(ctrl: &AnyCtrl) -> Result<SbProbe, SbError> {
    let mut dev = ctrl.open_queue().map_err(SbError::Open)?;
    let (sb, dirs) = store::layout::read_super(&mut dev, &mut store::dev::MonoClock::default())
        .map_err(SbError::Store)?;
    Ok(SbProbe { sb, dirs, dev })
}

/// The plaintext superblock head of a device: geometry, features, cipher id, key id and identity, without the shard
/// directory. The directory is data, so an encrypted store's is ciphertext (adr 0763 point 4): every check that runs
/// before a key is in hand (activate, the store gates, mkfs on an existing store) takes the head, never [`read_sb`].
pub fn read_sb_head(ctrl: &AnyCtrl) -> Result<store::layout::Superblock, SbError> {
    let mut dev = ctrl.open_queue().map_err(SbError::Open)?;
    store::layout::read_super_only(&mut dev, &mut store::dev::MonoClock::default())
        .map_err(SbError::Store)
}

/// [`read_sb_head`] for a `--wipe` decision: a store of an older format version reads with its identity instead of
/// being refused ([`store::layout::read_super_for_wipe`]), so the documented remedy "re-mkfs this OSD" works.
pub fn read_sb_head_for_wipe(ctrl: &AnyCtrl) -> Result<store::layout::Superblock, SbError> {
    let mut dev = ctrl.open_queue().map_err(SbError::Open)?;
    store::layout::read_super_for_wipe(&mut dev, &mut store::dev::MonoClock::default())
        .map_err(SbError::Store)
}

/// Resolve custody for an exclusive offline mount. The device head decides whether a key is needed;
/// the mount checks the cipher and key id before it reads any data blocks.
pub(crate) fn offline_store_key(
    a: &[String],
    sb: &store::layout::Superblock,
    osd_dir: Option<(&std::path::Path, &osddir::OsdDir)>,
) -> Result<Option<store::encrypt::RootSecret>, (String, i32)> {
    let escrow = if crate::flag(a, "--escrow") {
        Some(
            crate::arg(a, "--escrow")
                .filter(|p| !p.is_empty() && !p.starts_with("--"))
                .ok_or_else(|| ("--escrow requires a file".into(), 2))?,
        )
    } else {
        None
    };
    if sb.features & store::layout::FEAT_ENCRYPTED == 0 {
        if escrow.is_some() {
            return Err(("--escrow was supplied for a plain store".into(), 3));
        }
        return Ok(None);
    }
    if let Some(file) = escrow {
        #[cfg(feature = "mon-std")]
        return crate::sed_key::read_escrow_file(std::path::Path::new(&file))
            .and_then(|esc| esc.offline_root_secret(sb, osd_dir.map(|(_, d)| d)))
            .map(Some)
            .map_err(|e| (e.to_string(), e.exit_code()));
        #[cfg(not(feature = "mon-std"))]
        return Err((
            format!("cannot read {file}: this build has no escrow support"),
            3,
        ));
    }
    let (path, d) = osd_dir.ok_or_else(|| {
        (
            "encrypted store: select its OSD directory for mon custody or supply --escrow FILE"
                .into(),
            3,
        )
    })?;
    let mon_host = match crate::arg(a, "--mon-host") {
        Some(h) => h,
        None => {
            let cluster = osddir::cluster_from_args(a).map_err(|e| (e, 2))?;
            optional_conf(a, &cluster)
                .map_err(|e| (e, 2))?
                .mon_host(Some(d.whoami))
                .ok_or_else(|| {
                    ("no mon_host: set it in the conf file, pass --mon-host ADDR or use --escrow FILE".into(), 2)
                })?
        }
    };
    let fsid = denc::types::Uuid::parse(&d.cluster_fsid)
        .map_err(|e| (format!("cluster fsid {:?}: {e}", d.cluster_fsid), 3))?;
    osd::lockbox::fetch_store_root_secret(
        path,
        &mon_host,
        fsid,
        &d.osd_uuid,
        osd::lockbox::MON_TIMEOUT,
        &format!("osd.{}", d.whoami),
    )
    .map(Some)
    .map_err(|e| (format!("store key: {e}"), e.exit_code()))
}

/// What a store's plaintext superblock head says about its at-rest encryption (adr 0763 point 9): `encrypted` is
/// `FEAT_ENCRYPTED`, `cipher` is the cipher name and `key_id` the key id as hex (the derived key's check value). Both
/// are `None` for a plain store; `cipher` also stays `None` for a cipher id this build does not know, which the mount
/// refuses instead of guessing a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreEncryption {
    pub encrypted: bool,
    pub cipher: Option<&'static str>,
    pub key_id: Option<String>,
}

impl StoreEncryption {
    /// What `sb` (a superblock head, read without a key) names.
    pub fn of(sb: &store::layout::Superblock) -> StoreEncryption {
        if sb.features & store::layout::FEAT_ENCRYPTED == 0 {
            return StoreEncryption {
                encrypted: false,
                cipher: None,
                key_id: None,
            };
        }
        StoreEncryption {
            encrypted: true,
            cipher: store::encrypt::cipher_name(sb.cipher),
            key_id: Some(store::encrypt::key_id_hex(&sb.key_id)),
        }
    }

    /// What the store on `dev` names, read from its plaintext head only (no key; the shard directory behind it is
    /// ciphertext and is never read). `None` when the device cannot be opened (a running OSD holds it) or holds no store.
    pub fn of_dev(dev: &str) -> Option<StoreEncryption> {
        let spec = DevSpec::parse(dev).ok()?;
        let ctrl = open(&spec, false, 0).ok()?;
        read_sb_head(&ctrl).ok().as_ref().map(StoreEncryption::of)
    }
}

/// `--ignore-version-mismatch`: proceed on a store another build wrote (adr 0788), after one loud WARNING naming both
/// builds.
pub const IGNORE_VERSION_MISMATCH: &str = "--ignore-version-mismatch";

/// Exit code of a store another build wrote (adr 0788), next to 0 ok, 1 error, 2 usage, 3 refused, 4 degraded mount,
/// 5 upgrade out of space and 78 unsupported store format.
pub const EXIT_BUILD_MISMATCH: i32 = 6;

/// The build a store records against this binary's own: what the check, the WARNING and the JSON fields `store_build`,
/// `tool_build`, `match` name (adr 0788). The record is the OSD data dir's `flashstore_build` (`osddir::BUILD_FILE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildCheck {
    /// `None`: the store records no build (written before adr 0788, or no record file).
    pub store_build: Option<String>,
    pub tool_build: &'static str,
    pub matched: bool,
}

impl BuildCheck {
    /// The comparison for a store whose data dir records `store_build`. A build without git information records
    /// [`store::layout::BUILD_UNKNOWN`], which names no build: it matches nothing, so such a store always needs
    /// `--ignore-version-mismatch` (adr 0788).
    pub fn of(store_build: Option<&str>) -> BuildCheck {
        BuildCheck {
            matched: store::layout::BUILD_ID != store::layout::BUILD_UNKNOWN
                && store_build == Some(store::layout::BUILD_ID),
            store_build: store_build.map(str::to_owned),
            tool_build: store::layout::BUILD_ID,
        }
    }

    /// Both builds, store first, as every message and report names them; `unknown` = the store records none.
    pub fn names(&self) -> String {
        format!(
            "store build {} tool build {}",
            self.store_build
                .as_deref()
                .unwrap_or(store::layout::BUILD_UNKNOWN),
            self.tool_build
        )
    }

    /// `store_build`, `tool_build`, `match`: the documented JSON fields of the check (adr 0788).
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({"store_build": self.store_build, "tool_build": self.tool_build,
            "match": self.matched})
    }
}

/// The build the OSD data dir `dir` records (its `flashstore_build`, adr 0788).
pub fn store_build(dir: &std::path::Path) -> BuildCheck {
    BuildCheck::of(osddir::read_build(dir).as_deref())
}

/// The one build check of the commands that open a store to read or write it (adr 0788): equal builds pass silently, a
/// store of another build (or one that records none) is refused with [`EXIT_BUILD_MISMATCH`] unless
/// [`IGNORE_VERSION_MISMATCH`] was given, which prints the WARNING naming both builds and proceeds.
///
/// `dir` is the OSD data dir the command names (`--id N`, `--data-path DIR`); a command that names only a raw device has
/// no dir, and its check is skipped: the record lives in the data dir, not on the device.
pub fn enforce_build(
    dir: Option<&std::path::Path>,
    a: &[String],
) -> Result<Option<BuildCheck>, (String, i32)> {
    let Some(dir) = dir else {
        return Ok(None);
    };
    let c = store_build(dir);
    if c.matched {
        return Ok(Some(c));
    }
    if crate::flag(a, IGNORE_VERSION_MISMATCH) {
        eprintln!(
            "croit-flashstore-tool: WARNING {IGNORE_VERSION_MISMATCH}: {} ({}): continuing on a store this build did not write",
            c.names(),
            dir.display()
        );
        return Ok(Some(c));
    }
    Err((
        format!(
            "{} ({}): the store was left by another build ({} proceeds anyway, exit {EXIT_BUILD_MISMATCH})",
            c.names(),
            dir.display(),
            IGNORE_VERSION_MISMATCH
        ),
        EXIT_BUILD_MISMATCH,
    ))
}

/// The spec to open for an OSD whose device spec comes from its OSD dir or `--dev`: conf `flashstore_store_backend`
/// (`spdk` | `kernel` | `kernel-cmd`, adr 0169) resolved exactly as the daemon does (`nvme::any::resolve_backend`): with
/// `kernel` / `kernel-cmd` an `spdk:BDF[,ns=N]` spec becomes the kernel node of that namespace (the controller stays on
/// the kernel nvme driver), anything else is returned unchanged. The OSD dir keeps the `spdk:` spec; only what is
/// opened changes. A build without the kernel backend never resolves (the daemon ignores the key there too).
pub fn conf_backend_spec(
    spec: &str,
    opts: &std::collections::BTreeMap<String, String>,
) -> Result<String, String> {
    #[cfg(feature = "kernel-nvme")]
    if let Some(b) = opts.get("flashstore_store_backend") {
        return nvme::any::resolve_backend(spec, b.trim())
            .map_err(|e| format!("flashstore_store_backend {b}: {e}"));
    }
    #[cfg(not(feature = "kernel-nvme"))]
    let _ = opts;
    Ok(spec.to_owned())
}

#[cfg(all(test, feature = "kernel-nvme"))]
mod tests {
    use super::{BuildCheck, conf_backend_spec};
    use std::collections::BTreeMap;

    fn opts(b: &str) -> BTreeMap<String, String> {
        osddir::Conf::parse(&format!("[osd]\nflashstore store-backend = {b}\n")).for_osd(3)
    }

    /// A build asked for its id without a git tree records [`store::layout::BUILD_UNKNOWN`], which names no build: a
    /// dir recording "unknown" is a mismatch (never a silent pass), and a dir without a record reads the same word.
    #[test]
    fn an_unknown_build_id_never_matches() {
        let u = store::layout::BUILD_UNKNOWN;
        let c = BuildCheck::of(Some(u));
        assert!(!c.matched, "unknown must not match itself");
        assert_eq!(c.json()["match"], false);
        assert_eq!(c.json()["store_build"], u);
        assert!(c.names().contains("store build unknown"), "{}", c.names());
        assert!(!BuildCheck::of(None).matched);
        assert_eq!(BuildCheck::of(None).names(), c.names());
        // the own build matches only when this build can name itself
        let own = BuildCheck::of(Some(store::layout::BUILD_ID));
        assert_eq!(own.matched, store::layout::BUILD_ID != u);
    }

    #[test]
    fn unset_or_spdk_keeps_the_spec() {
        let s = "spdk:0000:03:00.0,ns=1";
        assert_eq!(conf_backend_spec(s, &BTreeMap::new()).unwrap(), s);
        assert_eq!(conf_backend_spec(s, &opts("spdk")).unwrap(), s);
    }

    #[test]
    fn kernel_backends_leave_non_spdk_specs_alone() {
        assert_eq!(
            conf_backend_spec("kernel:/dev/null", &opts("kernel-cmd")).unwrap(),
            "kernel:/dev/null"
        );
        assert_eq!(
            conf_backend_spec("kernel:/dev/nvme0n1", &opts("kernel")).unwrap(),
            "kernel:/dev/nvme0n1"
        );
    }

    #[test]
    fn kernel_cmd_refuses_a_block_node_and_unknown_backends_fail() {
        assert!(conf_backend_spec("kernel:/dev/nvme0n1", &opts("kernel-cmd")).is_err());
        let e = conf_backend_spec("spdk:0000:03:00.0", &opts("bogus")).unwrap_err();
        assert!(e.contains("bogus"), "{e}");
    }

    #[test]
    fn kernel_backend_needs_the_controller_on_the_kernel_driver() {
        // a PCI address that exists nowhere: the sysfs lookup of the kernel node fails (no SPDK fallback)
        assert!(conf_backend_spec("spdk:ffff:ff:1f.7", &opts("kernel-cmd")).is_err());
    }
}

#[cfg(test)]
mod open_error_tests {
    use super::{OpenError, exit_code};

    /// The exit code is typed: the admission layer's exact "in use" phrases mean a held device (3), `refused: ` a
    /// refused precondition (3), everything else a runtime failure (1). A message that merely quotes the words (a
    /// namespace, a path) must not stop the unit's restarts through `RestartPreventExitStatus=3`.
    #[test]
    fn a_held_device_maps_to_three_and_a_runtime_error_to_one() {
        for held in [
            "/dev/nvme0n1: in use: locked (flock) by another process (a running OSD?): stop it first",
            "/dev/nvme0n1: in use (mounted, partition/holder active, or opened by another OSD or tool)",
            "device is in use by another process (running OSD or tool)",
            "0000:41:00.0: device is in use by pid 42 (SPDK claim /var/tmp/croit-flashstore-pci.lock held)",
        ] {
            assert_eq!(
                OpenError::classify(held),
                OpenError::InUse(held.to_string()),
                "{held}"
            );
            assert_eq!(exit_code(held), 3, "{held}");
        }
        for refused in [
            "refused: /dev/sda is not an NVMe namespace of a croit-flashstore-osd store",
            "refused: state file /run/x is not a regular file (symlink or special file)",
        ] {
            assert!(
                matches!(OpenError::classify(refused), OpenError::Refused(_)),
                "{refused}"
            );
            assert_eq!(exit_code(refused), 3, "{refused}");
        }
        for runtime in [
            "open the device in user namespace: not supported",
            "block device in used state, the driver did not release it",
            "/run/croit-flashstore/in useholder: no such file or directory",
        ] {
            assert!(
                matches!(OpenError::classify(runtime), OpenError::Runtime(_)),
                "{runtime}"
            );
            assert_eq!(exit_code(runtime), 1, "{runtime}");
        }
        // the message the callers print is the classified text, unchanged
        assert_eq!(
            OpenError::classify("device is in use (busy): retry").to_string(),
            "device is in use (busy): retry"
        );
        assert_eq!(OpenError::Runtime("boom".into()).message(), "boom");
    }
}
