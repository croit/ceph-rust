// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The sed-opal lifecycle subcommands (doc/spec/sed-opal.md c.2, c.3b, c.5, c.6, c.8, f): `sed-unlock`, `sed-lock`,
//! `sed-reset`, `sed-psid-revert`, `sed-status`, plus the controller resolution shared with `list`/`inspect`. Linux +
//! kernel tier only: the Opal ioctls reach the controller through a namespace block device `/dev/nvmeXnY`, which
//! exists only while the function is bound to the kernel `nvme` driver (c.6); the controller char device answers
//! `ENOTTY`. Every destructive command requires `--yes-destroy-all-data` before any device is opened. Exit codes: 0
//! ok, 1 runtime/ioctl failure, 2 usage, 3 refused (missing the destructive flag, a foreign or mismatched drive, a
//! rejected PIN / locked-out authority / replaced mon key / missing marker on `sed-unlock`/`sed-lock`, a controller not
//! on the nvme driver when an ioctl needs it, or the feature gate `flashstore_sed_opal_enable` is not set:
//! `sed-unlock`, `sed-lock`, `sed-reset` and `sed-psid-revert` refuse until the hardware gate has passed, `sed-status`
//! is read-only and always available).
//!
//! `sed-hint` is the read-only INFO hint of the boot path ([`hint`]): one Level 0 Discovery on the OSD's configured
//! `flashstore_dev`, no rebind, no key, no session, and silent unless the drive reports Opal 2 with a supported Locking
//! feature while the OSD dir has no `sed-opal` marker. It exits 0 even when the drive cannot be probed: a hint never
//! fails the unit that calls it (2 = usage).
//!
//! `sed-unlock` and `sed-lock` never derive the device from the rootfs marker (the OSD data dir is daemon-owned, adr
//! 0652): they read `flashstore_dev` from the root-owned conf and use the marker only for the layer set, the identity
//! check (serial/model) and `osd_fsid`. They share one front half ([`front`]) and differ only in the missing-marker /
//! store-only-marker branches (`sed-unlock`: not encrypted, or refuse; `sed-lock`: refuse) and the final drive call
//! (unlock vs lock).
//!
//! Every command that sends a mutating ioctl holds the claim the OSD itself holds on its controller (adr 0103: one
//! process owns the controller) for its whole run: the SPDK PCI claim (`nvme::pcilock`) for a userspace-bound
//! controller, taken before the rebind to `nvme`, and the `O_EXCL` open of the namespace block node, which is also the
//! descriptor the ioctls run on. A claim another process holds refuses ("in use", exit 3) before any ioctl; the claim is
//! taken before the running-OSD check, so a later OSD start cannot invalidate that check.
//!
//! The marker's layer set is decided strictly ([`crate::sed::Marker::layers`]): `encrypted` is exactly `opal`, `xts` or
//! `opal+xts`, and an edited marker is refused (exit 3) by `sed-unlock`, `sed-lock`, `sed-reset --id` and the daemon's
//! start check instead of being read as a plain OSD. A store-only (`xts`) marker is only accepted by `sed-unlock` while
//! the drive's Locking SP is inactive.
//!
//! The mon key and the PSID never appear in logs, errors, or json ([`crate::lockbox::Secret`]; the PSID is read from a
//! 0600 file or stdin, held zeroizing and only handed to the ioctl).
//!
//! `sed-unlock` fetches the key before it rebinds or opens anything: a mon outage past `flashstore_sed_unlock_wait`
//! fails (exit 1) with the drive untouched, and the unit can be restarted later.

use crate::{arg, usage_err};
use outfmt::Format;
use sedopal::SedDevice;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The production sysfs root. Every device identity read goes through a root so the tests use a fixture tree
/// (spec c.6: "every sysfs root is a parameter").
pub(crate) const SYSFS: &str = "/sys";

/// The refusal shape of a controller step: `Err((exit code, message))` (3 = refused, 1 = runtime failure).
type Refusal = (i32, String);

/// A claim mechanism over a PCI BDF: production [`claim_pci`], a no-op in the resolution-only tests, which never
/// rebind.
type ClaimFn<'a> = dyn Fn(&str) -> Result<(), Refusal> + 'a;

/// A resolved sed-opal controller: the namespace block node the Opal ioctls run on, its identity, and PCI binding.
pub(crate) struct Controller {
    /// The namespace block device `/dev/nvme<S>n<N>` (`S` = subsystem instance, the controller instance only
    /// without native multipath): the only node Linux routes `IOC_OPAL_*` through (the controller char device
    /// answers `ENOTTY`). Empty when the function is not on the `nvme` driver.
    pub(crate) node: PathBuf,
    /// Every active namespace block node of the controller, ordered by namespace index (the designated one included):
    /// a whole-TPer command (`REVERT_TPR`, PSID revert) destroys all of them, so it claims all of them.
    pub(crate) nodes: Vec<PathBuf>,
    pub(crate) serial: String,
    pub(crate) model: String,
    pub(crate) firmware: String,
    pub(crate) ns_count: u32,
    pci: Option<String>,
    driver: Option<String>,
}

/// The controller identity fields under `/sys/class/nvme/<ctrl>/` (serial/model/firmware_rev). A missing file
/// reads as empty (the identity check then refuses an empty serial, never a silent pass).
fn ctrl_fields(sysfs: &Path, ctrl: &str) -> (String, String, String) {
    let cls = sysfs.join("class/nvme").join(ctrl);
    let read = |f: &str| {
        std::fs::read_to_string(cls.join(f))
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    };
    (read("serial"), read("model"), read("firmware_rev"))
}

/// The PCI BDF a controller char device sits on (the `/sys/class/nvme/<ctrl>/device` symlink target).
fn ctrl_pci(sysfs: &Path, ctrl: &str) -> Option<String> {
    let link = std::fs::read_link(sysfs.join("class/nvme").join(ctrl).join("device")).ok()?;
    let name = link.file_name()?.to_string_lossy().into_owned();
    osddir::canonical_pci(&name)
}

/// The controller char-device name (`nvmeX`) under a PCI function; `None` when the function is not on the `nvme` driver.
fn ctrl_of_pci(sysfs: &Path, pci: &str) -> Option<String> {
    let d = sysfs.join("bus/pci/devices").join(pci).join("nvme");
    std::fs::read_dir(d).ok()?.flatten().find_map(|e| {
        let n = e.file_name().to_string_lossy().into_owned();
        let c = n.strip_prefix("nvme")?;
        c.parse::<u32>().ok()?;
        Some(n)
    })
}

/// The kernel driver a PCI device is bound to, read under a sysfs root (mirrors [`osddir::pci_driver`], fixture-testable).
fn pci_driver_at(sysfs: &Path, pci: &str) -> Option<String> {
    let pci = osddir::canonical_pci(pci)?;
    std::fs::read_link(sysfs.join("bus/pci/devices").join(pci).join("driver"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
}

/// Validate a `/dev/nvmeX` controller node name. A namespace node `nvmeXnY` is passed as `kernel:/dev/nvmeXnY`,
/// which names the namespace to use.
fn ctrl_name(name: &str) -> Result<String, String> {
    let idx = name
        .strip_prefix("nvme")
        .ok_or_else(|| format!("/dev/{name}: not an nvme controller node"))?;
    if idx.is_empty() || !idx.bytes().all(|c| c.is_ascii_digit()) {
        return Err(format!(
            "/dev/{name}: not an nvme controller node (expected /dev/nvmeX, or kernel:/dev/nvmeXnY to name the namespace)"
        ));
    }
    Ok(name.to_owned())
}

/// Does `s` hold one or more ASCII digits (an instance or namespace number of a sysfs device name)?
fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// The namespace block node name and namespace index of a kernel namespace spec (`/dev/nvme<X>n<N>`, `/dev/ng<X>n<N>`
/// or the bare name -> `nvme<X>n<N>`, `N`). The name is the node the kernel gave the namespace: the subsystem head
/// `nvme<S>n<N>` under native multipath (`doc/spec/sed-opal.md` c.6), the controller namespace `nvme<C>n<N>`
/// without it; [`ctrl_of_ns`] maps it to the controller.
fn head_ns_of_kernel(k: &str) -> Result<(String, u32), String> {
    let name = Path::new(k)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{k}: no device name"))?;
    let rest = name
        .strip_prefix("nvme")
        .or_else(|| name.strip_prefix("ng"))
        .ok_or_else(|| format!("{name}: not an nvme node"))?;
    let (x, n) = rest
        .split_once('n')
        .ok_or_else(|| format!("{name}: not an nvme namespace node"))?;
    if !digits(x) || !digits(n) {
        return Err(format!("{name}: not an nvme namespace node"));
    }
    let ns = n
        .parse::<u32>()
        .map_err(|_| format!("{name}: namespace index out of range"))?;
    Ok((format!("nvme{x}n{n}"), ns))
}

/// The namespace index of a whole namespace node name (`nvme<I>n<N>` -> `N`); `None` for a native multipath path
/// node (`nvme<S>c<C>n<N>`, hidden), a partition (`nvme<I>n<N>p<M>`) or any other name.
fn ns_index(name: &str) -> Option<u32> {
    let (i, n) = name.strip_prefix("nvme")?.split_once('n')?;
    if !digits(i) || !digits(n) {
        return None;
    }
    n.parse().ok()
}

/// The subsystem instance and namespace index of a native multipath path node of `ctrl` (`nvme<S>c<C>n<N>` ->
/// (`S`, `N`)); `None` for another controller and for a partition or any other name.
fn path_index(name: &str, ctrl: &str) -> Option<(u32, u32)> {
    let (s, rest) = name.strip_prefix("nvme")?.split_once('c')?;
    let (c, n) = rest.split_once('n')?;
    if ctrl.strip_prefix("nvme") != Some(c) || !digits(s) || !digits(n) {
        return None;
    }
    Some((s.parse().ok()?, n.parse().ok()?))
}

/// Does `ctrl` belong to the subsystem instance `s`? A multipath path node names its subsystem, so the block node
/// it maps to is only that controller's namespace head when both `subsysnqn` agree
/// (`/sys/class/nvme/<ctrl>/subsysnqn`, `/sys/class/nvme-subsystem/nvme-subsys<S>/subsysnqn`).
fn same_subsys(sysfs: &Path, ctrl: &str, s: u32) -> bool {
    let read = |p: PathBuf| std::fs::read_to_string(p).map(|q| q.trim().to_owned()).ok();
    let ctrl_nqn = read(sysfs.join("class/nvme").join(ctrl).join("subsysnqn"));
    let subsys_nqn = read(sysfs.join(format!("class/nvme-subsystem/nvme-subsys{s}/subsysnqn")));
    matches!((ctrl_nqn, subsys_nqn), (Some(c), Some(s)) if !c.is_empty() && c == s)
}

/// The whole active namespaces of `ctrl` under a sysfs root as (namespace index, block node name), ordered by index:
/// the namespace devices the kernel created under `/sys/class/nvme/<ctrl>/`. Without native multipath the entry is
/// the block node `nvme<C>n<N>` itself. Under native multipath the controller holds the hidden path node
/// `nvme<S>c<C>n<N>` and the block node is the subsystem head `nvme<S>n<N>` (`S` = subsystem instance, from the path
/// node name). Partitions and every other entry are ignored.
fn ns_names(sysfs: &Path, ctrl: &str) -> Result<Vec<(u32, String)>, String> {
    let dir = sysfs.join("class/nvme").join(ctrl);
    let rd = std::fs::read_dir(&dir)
        .map_err(|e| format!("{}: cannot list the NVMe namespaces: {e}", dir.display()))?;
    let mut v: Vec<(u32, String)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let (n, node) = match path_index(&name, ctrl) {
                Some((s, n)) if same_subsys(sysfs, ctrl, s) => (n, format!("nvme{s}n{n}")),
                Some(_) => return None,
                None => (ns_index(&name)?, name),
            };
            sysfs
                .join("class/block")
                .join(&node)
                .is_dir()
                .then_some((n, node))
        })
        .collect();
    v.sort_by_key(|(n, _)| *n);
    v.dedup_by_key(|(n, _)| *n);
    Ok(v)
}

/// The controller that owns the namespace block node `node` (`nvme<X>n<N>`): the controller whose namespace devices
/// ([`ns_names`]) include it. `None` when no controller of this sysfs root has it active. Under native multipath `X`
/// is the subsystem instance, so the block node name never names the controller.
fn ctrl_of_ns(sysfs: &Path, node: &str) -> Option<String> {
    let mut ctrls: Vec<String> = std::fs::read_dir(sysfs.join("class/nvme"))
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    ctrls.sort();
    ctrls.into_iter().find(|c| {
        c.strip_prefix("nvme").is_some_and(digits)
            && matches!(ns_names(sysfs, c), Ok(v) if v.iter().any(|(_, n)| n == node))
    })
}

/// The namespace index a designation spec names for `ctrl` (`kernel:/dev/nvme<X>n<N>`, `/dev/nvme<X>n<N>` or the bare
/// name); `None` for a spec of another controller or no namespace.
fn designation_of(sysfs: &Path, spec: Option<&str>, ctrl: &str) -> Option<u32> {
    let spec = spec?;
    let k = spec.strip_prefix("kernel:").unwrap_or(spec);
    let (node, ns) = head_ns_of_kernel(k).ok()?;
    (ctrl_of_ns(sysfs, &node)? == ctrl).then_some(ns)
}

/// The namespace block node of `ctrl`: the designated namespace when the input named one, else the single active
/// namespace. Several active namespaces without a designation are refused (one OSD owns one namespace).
fn ns_node(
    ctrl: &str,
    names: &[(u32, String)],
    designated: Option<u32>,
) -> Result<PathBuf, String> {
    let active = || {
        names
            .iter()
            .map(|(_, node)| node.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    if let Some(n) = designated {
        return match names.iter().find(|(index, _)| *index == n) {
            Some((_, node)) => Ok(PathBuf::from(format!("/dev/{node}"))),
            None => Err(format!(
                "{ctrl}: namespace {n} is not an active namespace (active: {})",
                active()
            )),
        };
    }
    match names {
        [(_, node)] => Ok(PathBuf::from(format!("/dev/{node}"))),
        [] => Err(format!(
            "{ctrl}: no active namespace block device in sysfs (the Opal ioctls need /dev/nvmeXnY)"
        )),
        many => Err(format!(
            "{ctrl} has {} active namespaces ({}): name the namespace to use, e.g. kernel:/dev/{}",
            many.len(),
            active(),
            many[0].1
        )),
    }
}

/// Resolve `--device` (a controller char node `/dev/nvmeX`, a PCI BDF, `spdk:BDF[,ns=N]`, or
/// `kernel:/dev/nvmeXnY`) into the namespace block node the Opal ioctls run on, the controller identity + binding.
/// A controller not on the `nvme` driver has an empty `node`.
pub(crate) fn resolve_controller_at(sysfs: &Path, dev: &str) -> Result<Controller, String> {
    resolve_controller_at_designated(sysfs, dev, None)
}

/// [`resolve_controller_at`] with a designation: `designated` names the namespace to use when `dev` is
/// controller-only (the OSD marker's `device`, e.g. `kernel:/dev/nvme0n1`). A designation that does not name a
/// namespace of `dev`'s controller is ignored (the identity check covers a foreign drive).
pub(crate) fn resolve_controller_at_designated(
    sysfs: &Path,
    dev: &str,
    designated: Option<&str>,
) -> Result<Controller, String> {
    if let Some(rest) = dev.strip_prefix("/dev/") {
        let ctrl = ctrl_name(rest)?;
        let pci = ctrl_pci(sysfs, &ctrl);
        return controller_at(
            sysfs,
            &ctrl,
            pci,
            Some("nvme".into()),
            designation_of(sysfs, designated, &ctrl),
        );
    }
    if let Some(k) = dev.strip_prefix("kernel:") {
        let (node, ns) = head_ns_of_kernel(k)?;
        let ctrl = ctrl_of_ns(sysfs, &node).ok_or_else(|| {
            format!("{k}: not an active namespace: no controller lists {node} in sysfs")
        })?;
        let pci = ctrl_pci(sysfs, &ctrl);
        return controller_at(sysfs, &ctrl, pci, Some("nvme".into()), Some(ns));
    }
    let pci = if dev.starts_with("spdk:") {
        osddir::spec_pci(dev)?
            .ok_or_else(|| format!("{dev}: not a spdk spec"))?
            .to_owned()
    } else {
        osddir::canonical_pci(dev).ok_or_else(|| {
            format!(
                "{dev}: not a PCI BDF, /dev/nvmeX controller node or kernel:/dev/nvmeXnY namespace node"
            )
        })?
    };
    let driver = pci_driver_at(sysfs, &pci);
    match ctrl_of_pci(sysfs, &pci) {
        Some(ctrl) => controller_at(
            sysfs,
            &ctrl,
            Some(pci),
            driver,
            designation_of(sysfs, designated, &ctrl),
        ),
        None => Ok(Controller {
            node: PathBuf::new(),
            nodes: Vec::new(),
            serial: String::new(),
            model: String::new(),
            firmware: String::new(),
            ns_count: 0,
            pci: Some(pci),
            driver,
        }),
    }
}

/// The controller `ctrl` with its identity and namespace block node (see [`ns_node`]).
fn controller_at(
    sysfs: &Path,
    ctrl: &str,
    pci: Option<String>,
    driver: Option<String>,
    designated: Option<u32>,
) -> Result<Controller, String> {
    let (serial, model, firmware) = ctrl_fields(sysfs, ctrl);
    let names = ns_names(sysfs, ctrl)?;
    Ok(Controller {
        node: ns_node(ctrl, &names, designated)?,
        nodes: names
            .iter()
            .map(|(_, n)| PathBuf::from(format!("/dev/{n}")))
            .collect(),
        serial,
        model,
        firmware,
        ns_count: names.len() as u32,
        pci,
        driver,
    })
}

/// [`resolve_controller_at`] at the production sysfs root.
fn resolve_controller(dev: &str) -> Result<Controller, String> {
    resolve_controller_at(Path::new(SYSFS), dev)
}

/// The device `sed-unlock` acts on (spec c.2, lead review F1): `flashstore_dev` of `[osd.N]` in the root-owned conf,
/// resolved the same way `croit-flashstore-prep.sh` does (`opt flashstore_dev`, `[global]` < `[osd]` < `[osd.N]` via
/// [`osddir::Conf::for_osd`]). The marker's `device` field is never read here: the OSD data dir is daemon-owned and must
/// not steer a root unit's rebind or unlock (adr 0652). Absent/empty -> refused (exit 3).
pub(crate) fn unlock_device(opts: &BTreeMap<String, String>) -> Result<String, String> {
    opts.get("flashstore_dev")
        .map(|d| d.trim())
        .filter(|d| !d.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            "no flashstore_dev in [osd.N] of the conf: cannot resolve the device to unlock (the OSD data dir is \
             daemon-owned and never names the device)"
                .to_owned()
        })
}

/// The refusal message when the configured device's controller identity does not match the marker (exit 3).
pub(crate) fn foreign_identity(marker: &crate::sed::Marker, serial: &str, model: &str) -> String {
    format!(
        "configured device (serial {serial:?}/model {model:?}) does not match the OSD marker ({}/{}): foreign or swapped drive",
        marker.serial, marker.model
    )
}

/// c.6 unlock hand-off: resolve the controller of `dev` (the root-owned `flashstore_dev`, never the marker); if it is
/// on a userspace driver, take the SPDK PCI claim (`claim`) and rebind to `nvme` (admission-gated, the SPDK claim of a
/// running OSD refuses) and leave it there; return the namespace block node + identity. The marker identity is checked
/// BEFORE any rebind or unlock ioctl: a nvme-bound controller has a readable serial now, so a mismatch refuses here
/// without touching anything; a userspace-bound controller is checked immediately after the admission-gated rebind (its
/// serial is only readable then), still before any unlock ioctl. `claim` is the caller's claim mechanism over a PCI BDF
/// ([`claim_pci`] in production, a no-op in the resolution-only tests, which never rebind).
fn controller_for_unlock(
    sysfs: &Path,
    dev: &str,
    marker: &crate::sed::Marker,
    claim: &ClaimFn<'_>,
) -> Result<Controller, Refusal> {
    let mut ctl =
        resolve_controller_at_designated(sysfs, dev, Some(&marker.device)).map_err(|e| (3, e))?;
    // Identity check before any side effect (serial is readable on the nvme driver).
    if !ctl.node.as_os_str().is_empty() {
        crate::sed::check_identity(marker, &ctl.serial, &ctl.model)
            .map_err(|e| (crate::sed::unlock_exit(&e), e.to_string()))?;
    }
    if let (Some(pci), Some(drv)) = (ctl.pci.as_deref(), ctl.driver.as_deref())
        && osddir::is_userspace_driver(drv)
    {
        // the claim the OSD holds goes first: the rebind takes it too, in this process
        claim(pci)?;
        rebind_to_nvme(pci).map_err(|e| (3, format!("sed-opal rebind to nvme: {e}")))?;
        ctl = resolve_controller_at_designated(sysfs, dev, Some(&marker.device))
            .map_err(|e| (3, e))?;
    }
    require_nvme(&ctl, dev)?;
    // Identity check after a rebind made the serial readable (still before any unlock ioctl).
    crate::sed::check_identity(marker, &ctl.serial, &ctl.model)
        .map_err(|e| (crate::sed::unlock_exit(&e), e.to_string()))?;
    Ok(ctl)
}

/// Take the SPDK PCI claim of `pci`, the claim a running SPDK-tier OSD holds (`nvme::pcilock`, adr 0103). Another
/// holder is reported as "in use" (exit 3 through [`crate::devopen::exit_code`]). POSIX `fcntl` locks belong to the
/// process, so the rebind's own claim of the same function in this process still succeeds.
#[cfg(all(unix, any(feature = "lab", feature = "spdk", feature = "kernel-nvme")))]
fn claim_pci(pci: &str) -> Result<(), Refusal> {
    nvme::pcilock::claim(pci).map_err(|e| (crate::devopen::exit_code(&e), e))
}

#[cfg(not(all(unix, any(feature = "lab", feature = "spdk", feature = "kernel-nvme"))))]
fn claim_pci(_pci: &str) -> Result<(), Refusal> {
    Err((
        1,
        "the SPDK PCI claim needs a Unix build with a device backend".into(),
    ))
}

/// Require the controller on the kernel `nvme` driver (its namespace block node exists). On a userspace driver (SPDK
/// tier) refuse with the exact driver: the spec (c.6) does not rebind these commands silently.
pub(crate) fn require_nvme(ctl: &Controller, dev: &str) -> Result<PathBuf, Refusal> {
    if !ctl.node.as_os_str().is_empty() {
        return Ok(ctl.node.clone());
    }
    let why = match ctl.driver.as_deref() {
        Some(d) if osddir::is_userspace_driver(d) => format!("bound to the userspace driver {d:?}"),
        Some(d) => format!("bound to {d:?}"),
        None => "not bound to any driver".into(),
    };
    Err((
        3,
        format!(
            "{dev}: the controller is {why}: bind it to the nvme driver first (the sed-opal ioctls need its \
             namespace block device /dev/nvmeXnY)"
        ),
    ))
}

/// The OSD data dir of an unlock: `--data-dir` > `--osd-data-root` (`<root>/<cluster>-<id>`, as `prepare`) >
/// [`osddir::data_dir`] (where activate and the daemon read).
pub(crate) fn osd_dir(a: &[String], opts: &BTreeMap<String, String>, cl: &str, id: i64) -> PathBuf {
    if let Some(d) = arg(a, "--data-dir").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    if let Some(r) = arg(a, "--osd-data-root").filter(|r| !r.is_empty()) {
        return PathBuf::from(r).join(format!("{cl}-{id}"));
    }
    osddir::data_dir(opts, cl, id)
}

pub(crate) fn out(f: Format, v: &Value, human: impl FnOnce() -> String) {
    if f.is_json() {
        println!("{}", f.doc(v));
    } else {
        println!("{}", human());
    }
}

pub(crate) fn refuse(m: &str) -> i32 {
    eprintln!("croit-flashstore-tool: refused: {m}");
    3
}

/// The sed-opal device of a namespace block node: the kernel ioctl device on Linux, a refusing stand-in elsewhere (the
/// sed-opal ioctls exist only in the Linux kernel; the stand-in keeps the command logic portable and testable).
#[cfg(target_os = "linux")]
pub(crate) type NodeDevice = sedopal::LinuxDevice;

#[cfg(target_os = "linux")]
pub(crate) fn open_dev(node: &Path) -> Result<NodeDevice, sedopal::SedError> {
    sedopal::LinuxDevice::open(node)
}

/// The exclusive-open constructor of the namespace block node ([`sedopal::LinuxDevice::open_exclusive`]).
#[cfg(target_os = "linux")]
pub(crate) fn open_dev_exclusive(node: &Path) -> Result<NodeDevice, sedopal::SedError> {
    sedopal::LinuxDevice::open_exclusive(node)
}

/// Rebind a controller to the kernel `nvme` driver (admission-gated; an SPDK process's claim refuses).
#[cfg(all(feature = "kernel-nvme", target_os = "linux"))]
fn rebind_to_nvme(pci: &str) -> Result<(), String> {
    nvme::pcibind::rebind(&Default::default(), pci, "nvme", false)
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

#[cfg(not(all(feature = "kernel-nvme", target_os = "linux")))]
fn rebind_to_nvme(_pci: &str) -> Result<(), String> {
    Err("driver rebind needs a Linux build with the kernel tier (feature kernel-nvme)".into())
}

/// Stand-in for the kernel device on a non-Linux host: every operation reports `NotSupported`.
#[cfg(not(target_os = "linux"))]
pub(crate) struct NoDevice;

#[cfg(not(target_os = "linux"))]
pub(crate) type NodeDevice = NoDevice;

#[cfg(not(target_os = "linux"))]
pub(crate) fn open_dev(_node: &Path) -> Result<NodeDevice, sedopal::SedError> {
    Ok(NoDevice)
}

/// The exclusive claim cannot be taken off Linux (there is no block-device `O_EXCL` claim to take): a refusal rather
/// than a stand-in that silently claims nothing.
#[cfg(not(target_os = "linux"))]
pub(crate) fn open_dev_exclusive(node: &Path) -> Result<NodeDevice, sedopal::SedError> {
    Err(sedopal::SedError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!(
            "{}: the sed-opal claim needs the Linux kernel",
            node.display()
        ),
    )))
}

#[cfg(not(target_os = "linux"))]
impl SedDevice for NoDevice {
    fn discovery(&mut self) -> Result<sedopal::Discovery, sedopal::SedError> {
        Err(sedopal::SedError::NotSupported)
    }
    fn get_status(&mut self) -> Result<sedopal::SedStatus, sedopal::SedError> {
        Err(sedopal::SedError::NotSupported)
    }
    fn take_ownership(&mut self, _: &[u8]) -> Result<(), sedopal::SedError> {
        Err(sedopal::SedError::NotSupported)
    }
    fn set_sid_pw(&mut self, _: &[u8], _: &[u8]) -> Result<(), sedopal::SedError> {
        Err(sedopal::SedError::NotSupported)
    }
    fn activate_lsp(&mut self, _: &[u8]) -> Result<(), sedopal::SedError> {
        Err(sedopal::SedError::NotSupported)
    }
    fn set_pw(&mut self, _: &[u8], _: &[u8]) -> Result<(), sedopal::SedError> {
        Err(sedopal::SedError::NotSupported)
    }
    fn lr_setup(&mut self, _: u8, _: bool, _: bool, _: &[u8]) -> Result<(), sedopal::SedError> {
        Err(sedopal::SedError::NotSupported)
    }
    fn lock_unlock(
        &mut self,
        _: u8,
        _: sedopal::LockState,
        _: &[u8],
    ) -> Result<(), sedopal::SedError> {
        Err(sedopal::SedError::NotSupported)
    }
    fn get_lr_status(&mut self, _: u8, _: &[u8]) -> Result<sedopal::LrStatus, sedopal::SedError> {
        Err(sedopal::SedError::NotSupported)
    }
    fn revert_tpr(&mut self, _: &[u8]) -> Result<(), sedopal::SedError> {
        Err(sedopal::SedError::NotSupported)
    }
    fn psid_revert_tpr(&mut self, _: &[u8]) -> Result<(), sedopal::SedError> {
        Err(sedopal::SedError::NotSupported)
    }
}

pub(crate) fn open_node(node: &Path) -> Result<NodeDevice, i32> {
    match open_dev(node) {
        Ok(d) => Ok(d),
        Err(e) => {
            eprintln!(
                "croit-flashstore-tool: sed-opal: open {}: {e}",
                node.display()
            );
            Err(1)
        }
    }
}

/// Open the namespace block node as the exclusive claim the OSD kernel tier holds (adr 0103: one process owns the
/// controller): `O_EXCL`, no retry. `Err` exit 3 = another holder (the running OSD, another OSD, or a tool).
fn open_exclusive_node(node: &Path) -> Result<NodeDevice, Refusal> {
    match open_dev_exclusive(node) {
        Ok(d) => Ok(d),
        Err(e) => Err(exclusive_open_error(node, &e)),
    }
}

/// Classify an exclusive-open failure (pure, unit-tested): `EBUSY` is the held claim of another user — the running OSD,
/// a mount, a partition/device-mapper holder or another tool — and must read as "in use" (exit 3, exactly like
/// [`crate::devopen::exit_code`]); anything else is a runtime failure (exit 1).
fn exclusive_open_error(node: &Path, e: &sedopal::SedError) -> Refusal {
    let busy = matches!(e, sedopal::SedError::Io(io) if io.raw_os_error() == Some(libc::EBUSY));
    if busy {
        (
            3,
            format!(
                "{}: in use (mounted, partitioned, or opened exclusively by a running OSD or another tool): stop it \
                 first",
                node.display()
            ),
        )
    } else {
        (1, format!("{}: exclusive open: {e}", node.display()))
    }
}

/// Everything the final drive call of `sed-unlock`/`sed-lock` needs, after the shared front half verified it.
struct Ready<D: SedDevice> {
    id: i64,
    cluster: String,
    marker: crate::sed::Marker,
    /// The root-owned `flashstore_dev` spec the drive was resolved from.
    dev: String,
    serial: String,
    pins: sedopal::Pins,
    device: D,
}

/// The exclusive claim a mutating Opal command holds on the OSD's controller for its whole run (adr 0103: one process
/// owns the controller), plus the opened drive every ioctl runs on. Nothing has to be kept alive explicitly: the
/// `O_EXCL` descriptor is this value's device, and [`claim_pci`] keeps its descriptor for the rest of the process.
struct Claim<D: SedDevice> {
    /// The namespace block node the ioctls run on.
    node: PathBuf,
    serial: String,
    /// The node opened `O_EXCL`, so the claim and the ioctls are one descriptor.
    device: D,
}

/// The OSD's own claim of its controller, taken by [`front`] and every mutating command: the SPDK PCI claim of a
/// userspace-bound controller ([`claim_pci`], before the rebind to `nvme`) and the `O_EXCL` open of the namespace block
/// node ([`open_exclusive_node`], the kernel tier's claim). A claim another process holds refuses (exit 3, "in use")
/// with no ioctl sent.
fn drive_claim(
    sysfs: &Path,
    dev: &str,
    marker: &crate::sed::Marker,
) -> Result<Claim<NodeDevice>, Refusal> {
    let ctl = controller_for_unlock(sysfs, dev, marker, &claim_pci)?;
    let device = open_exclusive_node(&ctl.node)?;
    Ok(Claim {
        node: ctl.node,
        serial: ctl.serial,
        device,
    })
}

/// Every active namespace block node of `ctl` opened as the OSD's exclusive claim, all-or-nothing, the designated
/// namespace first: the returned vector's first device is the one the ioctls run on, the rest are the sibling
/// namespaces of the same controller (adr 0103, adr 0758 am. 7).
///
/// `REVERT_TPR` and the PSID revert act on the whole TPer, i.e. on every namespace of the controller, so an idle
/// namespace must not admit them while a sibling is in use: each node is claimed before any ioctl, a node another user
/// holds refuses (exit 3, "in use") with nothing changed, and a failure drops the claims already taken. The caller keeps
/// the vector alive for the whole command; dropping it releases every claim.
fn claim_namespaces<D: SedDevice>(
    ctl: &Controller,
    claim: &dyn Fn(&Path) -> Result<D, Refusal>,
) -> Result<Vec<D>, Refusal> {
    let mut order: Vec<&PathBuf> = vec![&ctl.node];
    order.extend(ctl.nodes.iter().filter(|n| **n != ctl.node));
    order.iter().map(|n| claim(n.as_path())).collect()
}

/// [`drive_claim`] for a command that acts on the whole controller ([`claim_namespaces`]): the same identity and
/// binding resolution, then every active namespace claimed. Returns the ioctl claim plus the sibling claims, which the
/// caller keeps alive for the whole command.
fn drive_claim_all(
    sysfs: &Path,
    dev: &str,
    marker: &crate::sed::Marker,
) -> Result<(Claim<NodeDevice>, Vec<NodeDevice>), Refusal> {
    let ctl = controller_for_unlock(sysfs, dev, marker, &claim_pci)?;
    let mut claims = claim_namespaces(&ctl, &open_exclusive_node)?;
    let device = claims.remove(0);
    Ok((
        Claim {
            node: ctl.node,
            serial: ctl.serial,
            device,
        },
        claims,
    ))
}

/// The claim a command takes before it changes the drive's security state and holds for its whole run: every active
/// namespace block node of `ctl` opened `O_EXCL` ([`claim_namespaces`]), the designated namespace first. The returned
/// vector's first device is the one the ioctls run on; every device in it is held until the vector is dropped, so a
/// sibling namespace's user refuses the command (exit 3, "in use") before any ioctl.
pub(crate) fn claim_controller(ctl: &Controller) -> Result<Vec<NodeDevice>, Refusal> {
    claim_namespaces(ctl, &open_exclusive_node)
}

/// Largest single read on a namespace block node for a byte probe: one 64 KiB request, which the block layer splits if
/// the device prefers less. Not a limit of the drive; a bound that keeps a probe read small and predictable.
pub(crate) const NAMESPACE_READ_CHUNK: u64 = 64 << 10;

/// The outcome of the shared front half of `sed-unlock` and `sed-lock` (spec c.2, c.8).
enum Front<D: SedDevice> {
    /// Marker, gate, device, claim, identity and mon key verified; the claimed namespace block device is open.
    Ready(Box<Ready<D>>),
    /// The OSD dir has no `sed-opal` marker: `sed-unlock` reports a provably unencrypted drive or refuses,
    /// `sed-lock` always refuses (locking needs the key). `dev` is the configured device for the Locking probe.
    NoMarker {
        id: i64,
        cluster: String,
        dir: PathBuf,
        dev: Result<String, String>,
    },
    /// The OSD dir's marker names only the store's own (XTS) layer (adr 0763): there is no drive range to unlock or
    /// lock, so neither the gate nor the mon is asked and nothing is claimed. `dev` is the configured device for the
    /// Locking probe `sed-unlock` must pass before it calls the OSD not Opal-encrypted.
    NoOpalLayer {
        id: i64,
        cluster: String,
        dir: PathBuf,
        dev: Result<String, String>,
    },
}

/// The identity head of [`front`] and of the read-only `sed-hint` (spec c.2 step 1): cluster, conf, the OSD dir, its
/// rootfs `sed-opal` marker and the root-owned `flashstore_dev`. No mon call, no gate, no drive ioctl.
struct Target {
    cluster: String,
    conf: osddir::Conf,
    opts: BTreeMap<String, String>,
    dir: PathBuf,
    /// The rootfs marker; `None` = absent (never proof of a plain OSD, adr 0758 am. 3).
    marker: Option<crate::sed::Marker>,
    /// The `flashstore_dev` spec of the conf; `Err` = the conf names none.
    dev: Result<String, String>,
}

/// Why [`target`] has no result: a usage error (exit 2) or a refusal (exit 3). The read-only `sed-hint` maps the
/// refusal to "no hint" instead of failing.
enum TargetError {
    Usage(String),
    Refuse(String),
}

/// Resolve [`Target`] for `osd.N`: the same identity head `sed-unlock`/`sed-lock` start with.
fn target(a: &[String], id: i64) -> Result<Target, TargetError> {
    let cluster = osddir::cluster_from_args(a).map_err(TargetError::Usage)?;
    let conf = crate::devopen::optional_conf(a, &cluster).map_err(TargetError::Refuse)?;
    let opts = conf.for_osd(id);
    let dir = osd_dir(a, &opts, &cluster, id);
    let marker = crate::sed::read_marker(&dir).map_err(TargetError::Refuse)?;
    let dev = unlock_device(&opts);
    Ok(Target {
        cluster,
        conf,
        opts,
        dir,
        marker,
        dev,
    })
}

/// The shared front half of `sed-unlock` and `sed-lock`: cluster, conf, OSD dir, marker (strict layer set), the
/// `flashstore_sed_opal_enable` gate, the root-owned `flashstore_dev`, the OSD's exclusive claim of the controller
/// ([`drive_claim`]: SPDK PCI claim and/or the `O_EXCL` open of the namespace block node), the running-OSD refusal, mon
/// host + cluster fsid, the key fetch (its check value verified before any drive ioctl) and the drive. Failures are
/// printed here and returned as their exit code.
///
/// The claim comes BEFORE the running-OSD check: a claimed controller makes a later OSD start fail, so the check cannot
/// go stale while the key is fetched. `refuse_running` adds the `sed-lock` running-OSD refusal (locking is an offline
/// operation; the boot unlock runs before the daemon starts).
fn front(a: &[String], id: i64, refuse_running: bool) -> Result<Front<NodeDevice>, i32> {
    front_with(a, id, refuse_running, |dev, marker| {
        drive_claim(Path::new(SYSFS), dev, marker)
    })
}

/// [`front`] with the claim as a parameter: production passes [`drive_claim`], the tests pass a claimer that holds the
/// claim itself (so the "another holder" refusal and the "no ioctl was sent" guarantee are testable without hardware).
fn front_with<D: SedDevice>(
    a: &[String],
    id: i64,
    refuse_running: bool,
    claim: impl FnOnce(&str, &crate::sed::Marker) -> Result<Claim<D>, Refusal>,
) -> Result<Front<D>, i32> {
    let t = match target(a, id) {
        Ok(t) => t,
        Err(TargetError::Usage(m)) => return Err(usage_err(&m)),
        Err(TargetError::Refuse(m)) => return Err(refuse(&m)),
    };
    let Target {
        cluster: cl,
        conf,
        opts,
        dir,
        marker,
        dev,
    } = t;
    let Some(marker) = marker else {
        // adr 0758 am. 3: the marker lives in the daemon-writable OSD dir, so a missing one is no proof of a plain
        // OSD. The caller decides (`sed-unlock` probes the drive's Locking state, `sed-lock` refuses).
        return Ok(Front::NoMarker {
            id,
            cluster: cl,
            dir,
            dev,
        });
    };
    // adr 0758 am. 6: the layer set is decided strictly, so an edited marker (empty, an unknown name, another case) is
    // refused instead of being read as "the drive is not Opal-encrypted".
    let layers = match marker.layers() {
        Ok(l) => l,
        Err(m) => return Err(refuse(&format!("osd.{id}: {m}"))),
    };
    // adr 0763: a marker without the drive layer means the store is encrypted, the drive is not: nothing to unlock or
    // lock here (the OSD's store key is fetched by the daemon itself), so no gate, no mon, no claim. `sed-unlock` still
    // probes the drive before it calls the OSD not Opal-encrypted (`store_layer_only_or_refuse`).
    if !layers.opal {
        return Ok(Front::NoOpalLayer {
            id,
            cluster: cl,
            dir,
            dev,
        });
    }
    // Gate (ADR 0758): an encrypted OSD is only unlocked/locked once the operator enabled sed-opal.
    if let Err(m) = crate::sed::require_enabled(&opts) {
        return Err(refuse(&m));
    }
    // F1: the device to unlock/rebind is the root-owned conf (`flashstore_dev` of [osd.N]), never the marker. The
    // marker supplies only the identity (serial/model) and osd_fsid. A missing flashstore_dev refuses (exit 3).
    let dev_spec = match unlock_device(&opts) {
        Ok(d) => d,
        Err(m) => return Err(refuse(&m)),
    };
    // adr 0103: the claim the OSD itself holds goes first, before the stopped check and before the mon is asked
    // anything, and is held until this process exits (every mutating ioctl runs on/under it).
    let claimed = match claim(&dev_spec, &marker) {
        Ok(c) => c,
        Err((c, m)) => {
            eprintln!("croit-flashstore-tool: {m}");
            return Err(c);
        }
    };
    // `sed-lock` only: the OSD must be stopped before its drive is locked (same check and message as the offline
    // store tools). The claim above cannot go stale: a later OSD start finds the controller claimed.
    if refuse_running {
        let asok = crate::objectstore::admin_socket(&opts, &cl, id);
        if crate::objectstore::osd_running(&asok) {
            return Err(refuse(&format!(
                "osd.{id} is running (admin socket {asok} answers): stop it first (systemctl stop \
                 croit-flashstore-osd@{id})"
            )));
        }
    }
    let mon_host = match arg(a, "--mon-host").or_else(|| conf.mon_host(Some(id))) {
        Some(h) => h,
        None => {
            return Err(usage_err(
                "no mon_host: --mon-host or mon_host in the conf file",
            ));
        }
    };
    let cluster_fsid = match crate::mkfs::configured_fsid(&conf, Some(id)) {
        Ok(fs) => fs,
        Err(e) => return Err(refuse(&e)),
    };
    // F3: how long to wait for the mon at boot (default 600 s): the mons may come up later than the OSD host after a
    // full-site power outage. The fetch is retried on connection/timeout errors for this budget, not one 60 s session.
    let wait = match crate::sed::sed_unlock_wait(&opts) {
        Ok(w) => w,
        Err(e) => return Err(refuse(&e)),
    };
    let osd_ctx = format!("osd.{id}");
    // The fetch path uses only mon_host + cluster_fsid + uuid; the osd-new fields are unused here.
    let mut mon = crate::sed::RealOpalMon {
        mon_host: &mon_host,
        cluster_fsid,
        entity: "client.bootstrap-osd",
        bkey: None,
        id: Some(id),
        class: "nvme",
        timeout: crate::lockbox::MON_TIMEOUT,
    };
    // The key first: a mon outage past the wait budget fails here (exit 1) with the drive untouched and the claim
    // released when this process exits, so the unit can be restarted once the mons are back.
    let pins = match crate::sed::fetch_unlock_pins(&dir, &marker, &mut mon, wait, &osd_ctx) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("croit-flashstore-tool: {e}");
            return Err(crate::sed::unlock_exit(&e));
        }
    };
    Ok(Front::Ready(Box::new(Ready {
        id,
        cluster: cl,
        marker,
        dev: dev_spec,
        serial: claimed.serial,
        pins,
        device: claimed.device,
    })))
}

pub fn unlock(a: &[String], f: Format) -> i32 {
    let Some(id) = arg(a, "--id").and_then(|s| s.parse::<i64>().ok()) else {
        return usage_err(
            "usage: croit-flashstore-tool sed-unlock --id N [--cluster C] [--conf F] [--mon-host H] \
             [--data-dir D | --osd-data-root R] [--format plain|json|json-pretty]\n  \
             (fetch the mon key as client.osd-lockbox, verify the drive identity, unlock the Opal global range; \
             exit 0 ok/not encrypted (no marker and the drive's Locking SP provably inactive), 3 refused (foreign \
             drive, LockingEnabled drive without a marker, drive not probeable), 1 failure)",
        );
    };
    let r = match front(a, id, false) {
        Ok(Front::Ready(r)) => *r,
        Ok(Front::NoOpalLayer {
            id,
            cluster,
            dir,
            dev,
        }) => {
            // adr 0758 am. 6: the marker names the store layer only, but a drive whose Locking SP is active is
            // Opal-encrypted without a marker that says so (an edited marker): refuse instead of calling it plain.
            let locking = dev.ok().and_then(|d| crate::sed::probe_locking(&d));
            if let Err(m) = crate::sed::store_layer_only_or_refuse(&dir, locking) {
                let e = crate::sed::UnlockError::MarkerMissing(m);
                eprintln!("croit-flashstore-tool: {e}");
                return crate::sed::unlock_exit(&e);
            }
            let v = json!({"osd_id": id, "osd_uuid": null, "cluster": cluster,
                "status": "opal-not-encrypted", "data_dir": dir});
            out(f, &v, || {
                format!("osd.{id}: the drive is not Opal-encrypted (nothing to unlock)")
            });
            return 0;
        }
        Ok(Front::NoMarker {
            id,
            cluster,
            dir,
            dev,
        }) => {
            let locking = dev.ok().and_then(|d| drive_locking(&d));
            if let Err(m) = crate::sed::not_encrypted_or_refuse(&dir, locking) {
                let e = crate::sed::UnlockError::MarkerMissing(m);
                eprintln!("croit-flashstore-tool: {e}");
                return crate::sed::unlock_exit(&e);
            }
            let v = json!({"osd_id": id, "osd_uuid": null, "cluster": cluster, "status": "not-encrypted", "data_dir": dir});
            out(f, &v, || format!("osd.{id} not encrypted"));
            return 0;
        }
        Err(c) => return c,
    };
    let mut device = r.device;
    match crate::sed::unlock_with(&mut device, &r.pins) {
        Ok(_) => {
            let v = json!({"osd_id": r.id, "osd_uuid": r.marker.osd_fsid, "cluster": r.cluster,
                "device": r.dev, "serial": r.serial, "status": "unlocked"});
            out(f, &v, || format!("osd.{} unlocked ({})", r.id, r.serial));
            0
        }
        Err(e) => {
            eprintln!("croit-flashstore-tool: {e}");
            crate::sed::unlock_exit(&e)
        }
    }
}

/// `sed-lock`: the same front half as `sed-unlock` (same gate, identity and key checks, same exit codes), then the
/// global range is driven read+write LOCKED: the state a power loss leaves. A missing marker is refused, never
/// reported as "not encrypted" (locking needs the key). The OSD must be stopped: the drive is locked behind its back.
pub fn lock(a: &[String], f: Format) -> i32 {
    let Some(id) = arg(a, "--id").and_then(|s| s.parse::<i64>().ok()) else {
        return usage_err(
            "usage: croit-flashstore-tool sed-lock --id N [--cluster C] [--conf F] [--mon-host H] \
             [--data-dir D | --osd-data-root R] [--format plain|json|json-pretty]\n  \
             (fetch the mon key as client.osd-lockbox, verify the drive identity, lock the Opal global range \
             read+write: the state a power loss leaves; the OSD must be stopped first; \
             exit 0 ok, 2 usage, 3 refused, 1 failure)",
        );
    };
    let r = match front(a, id, true) {
        Ok(Front::Ready(r)) => *r,
        Ok(Front::NoMarker { id, dir, .. }) => {
            return refuse(&format!(
                "osd.{id} has no sed-opal marker in {}: not an Opal OSD (locking needs the mon key, so a missing \
                 marker is refused, never treated as not encrypted)",
                dir.display()
            ));
        }
        Ok(Front::NoOpalLayer { id, dir, .. }) => {
            return refuse(&format!(
                "osd.{id} carries only the store's own encryption ({}): there is no drive range to lock",
                dir.display()
            ));
        }
        Err(c) => return c,
    };
    let mut device = r.device;
    match crate::sed::lock_with(&mut device, &r.pins) {
        Ok(changed) => {
            let v = json!({"osd_id": r.id, "osd_uuid": r.marker.osd_fsid, "cluster": r.cluster,
                "device": r.dev, "serial": r.serial, "status": "locked", "changed": changed});
            out(f, &v, || {
                format!(
                    "osd.{} {} ({})",
                    r.id,
                    if changed { "locked" } else { "already locked" },
                    r.serial
                )
            });
            0
        }
        Err(e) => {
            eprintln!("croit-flashstore-tool: {e}");
            crate::sed::unlock_exit(&e)
        }
    }
}

// ---------------------------------------------------------------- sed-reset

pub fn reset(a: &[String], f: Format) -> i32 {
    if let Some(id) = arg(a, "--id") {
        return reset_osd(a, f, &id);
    }
    let Some(dev) = arg(a, "--device").filter(|d| !d.is_empty()) else {
        return usage_err(
            "usage: croit-flashstore-tool sed-reset (--device (BDF | /dev/nvmeX | kernel:/dev/nvmeXnY) | --id N \
             [--cluster C] [--conf F] [--data-dir D | --osd-data-root R]) --yes-destroy-all-data \
             [--format plain|json|json-pretty]\n  \
             (REVERT_TPR with the public SID: crypto-erase + factory state of the whole controller, no mon/key \
             needed; with --id the device comes from flashstore_dev of [osd.N] and the OSD's sed-opal marker + \
             lockbox keyring are removed; exit 0 ok, 2 usage, 3 refused, 1 failure)",
        );
    };
    if let Err(m) = crate::sed::require_enabled_for(a) {
        return refuse(&m);
    }
    if let Err(m) = crate::sed::require_destroy(a) {
        return refuse(&m);
    }
    let ctl = match resolve_controller(&dev) {
        Ok(c) => c,
        Err(e) => return refuse(&e),
    };
    if let Err((c, m)) = require_nvme(&ctl, &dev) {
        eprintln!("croit-flashstore-tool: {m}");
        return c;
    }
    // the node the claim and the ioctls use: the designated namespace (`claims[0]`)
    let node = ctl.node.clone();
    // adr 0103: the mutating ioctl runs on the OSD's own exclusive claim. REVERT_TPR destroys the whole TPer, so every
    // active namespace of the controller is claimed, not only the selected one: a drive a running OSD holds is refused
    // ("in use", exit 3) and an idle sibling namespace cannot admit an operation that erases it.
    let mut claims = match claim_namespaces(&ctl, &open_exclusive_node) {
        Ok(c) => c,
        Err((c, m)) => {
            eprintln!("croit-flashstore-tool: {m}");
            return c;
        }
    };
    let mut device = claims.remove(0);
    match sedopal::reset(&mut device) {
        Ok(()) => {
            let v = json!({"device": dev, "node": node, "serial": ctl.serial, "status": "reset"});
            out(f, &v, || {
                format!(
                    "{} ({}) reset to factory state: all data destroyed",
                    node.display(),
                    ctl.serial
                )
            });
            0
        }
        Err(sedopal::SedError::AuthFailed) => {
            eprintln!(
                "croit-flashstore-tool: sed-opal: sed-reset: the drive ({}) rejected the SID PIN: it is not one of ours \
                 (a foreign owner or a changed SID); the drive was left untouched",
                ctl.serial
            );
            3
        }
        Err(e) => {
            eprintln!("croit-flashstore-tool: sed-opal: sed-reset: {e}");
            1
        }
    }
}

/// `sed-reset --id N` (spec c.3, zap of an Opal OSD): the device is `flashstore_dev` of `[osd.N]` in the root-owned
/// conf (never the daemon-owned marker), the marker identity must match the controller (checked before any rebind or
/// ioctl where the serial is readable), a userspace-bound controller is rebound to `nvme` (admission-gated), then
/// Revert TPer with the public SID, LockingEnabled verified clear, and the OSD's marker + lockbox keyring removed.
fn reset_osd(a: &[String], f: Format, id: &str) -> i32 {
    let Ok(id) = id.parse::<i64>() else {
        return usage_err("sed-reset: --id N must be an integer");
    };
    if let Err(m) = crate::sed::require_destroy(a) {
        return refuse(&m);
    }
    let cl = match osddir::cluster_from_args(a) {
        Ok(c) => c,
        Err(e) => return usage_err(&e),
    };
    let conf = match crate::devopen::optional_conf(a, &cl) {
        Ok(c) => c,
        Err(e) => return refuse(&e),
    };
    let opts = conf.for_osd(id);
    if let Err(m) = crate::sed::require_enabled(&opts) {
        return refuse(&m);
    }
    let dir = osd_dir(a, &opts, &cl, id);
    let marker = match crate::sed::read_marker(&dir) {
        Ok(Some(m)) => m,
        Ok(None) => {
            return refuse(&format!(
                "osd.{id} has no sed-opal marker in {}: not an Opal OSD (reset a bare drive with --device)",
                dir.display()
            ));
        }
        Err(e) => return refuse(&e),
    };
    // adr 0763: a store-only OSD has no drive range to crypto-erase. Its data is destroyed by purging the OSD (which
    // drops the mon key), never by a drive revert. adr 0758 am. 6: the layer set is decided strictly, so an edited
    // marker is refused instead of being read as "no Opal drive here".
    match marker.layers() {
        Ok(l) if !l.opal => {
            return refuse(&format!(
                "osd.{id} carries only the store's own encryption ({}): there is no Opal drive to reset; purge the OSD \
                 (`ceph osd purge osd.{id} --yes-i-really-mean-it`) to destroy its key and data",
                dir.display()
            ));
        }
        Ok(_) => {}
        Err(m) => return refuse(&format!("osd.{id}: {m}")),
    }
    let dev_spec = match unlock_device(&opts) {
        Ok(d) => d,
        Err(m) => return refuse(&m),
    };
    // adr 0103: the claim the OSD holds, taken before any mutating ioctl and held to the end of this command, on every
    // active namespace of the controller: REVERT_TPR destroys the whole TPer.
    let (claimed, _siblings) = match drive_claim_all(Path::new(SYSFS), &dev_spec, &marker) {
        Ok(c) => c,
        Err((c, m)) => {
            eprintln!("croit-flashstore-tool: {m}");
            return c;
        }
    };
    let Claim {
        node,
        serial,
        mut device,
    } = claimed;
    match crate::sed::zap_opal(&dir, &mut device) {
        Ok(()) => {
            let v = json!({"osd_id": id, "device": dev_spec, "node": node, "serial": serial, "status": "reset",
                "data_dir": dir});
            out(f, &v, || {
                format!(
                    "osd.{id}: {} ({serial}) reset to factory state, all data destroyed; marker + lockbox keyring removed",
                    node.display()
                )
            });
            0
        }
        Err(crate::sed::ZapError::Drive(sedopal::SedError::AuthFailed)) => {
            eprintln!(
                "croit-flashstore-tool: sed-opal: sed-reset: the drive ({serial}) rejected the SID PIN: it is not one \
                 of ours; the drive and the OSD dir were left untouched"
            );
            3
        }
        Err(e) => {
            eprintln!("croit-flashstore-tool: {e}");
            1
        }
    }
}

// ---------------------------------------------------------------- sed-psid-revert

/// The PSID revert's target binding (adr 0758 am. 7): the operator names the serial of the drive the PSID belongs to,
/// and it must equal the serial the controller reports in sysfs, before any claim or ioctl - a PSID valid for another
/// drive must never reach this one. `Err` = refusal (exit 3), naming both serials. An unreadable controller serial
/// never passes.
fn serial_guard(want: &str, ctl_serial: &str) -> Result<(), Refusal> {
    if ctl_serial.is_empty() {
        return Err((
            3,
            format!(
                "--serial {want:?}: the controller reports no serial in sysfs, so the drive cannot be identified; \
                     check the drive and `croit-flashstore-tool sed-status`"
            ),
        ));
    }
    if want != ctl_serial {
        return Err((
            3,
            format!(
                "--serial {want:?} does not match the drive's serial {ctl_serial:?}: refusing to revert another drive \
                 (check `croit-flashstore-tool sed-status --device ...`)"
            ),
        ));
    }
    Ok(())
}

pub fn psid_revert(a: &[String], f: Format) -> i32 {
    let Some(dev) = arg(a, "--device").filter(|d| !d.is_empty()) else {
        return usage_err(
            "usage: croit-flashstore-tool sed-psid-revert --device (BDF | /dev/nvmeX | kernel:/dev/nvmeXnY) \
             --serial SERIAL [--psid-file FILE] --yes-destroy-all-data [--format plain|json|json-pretty]\n  \
             (last-resort PSID factory revert of the whole controller; --serial MUST name the serial printed on the \
             drive the PSID belongs to, and is compared before anything is claimed or sent; the PSID is on the drive \
             label, never automated, and is read from --psid-file FILE (mode 0600) or one line on stdin, never from \
             the command line; exit 0 ok, 2 usage, 3 refused, 1 failure)",
        );
    };
    let Some(serial) = arg(a, "--serial").filter(|s| !s.trim().is_empty()) else {
        return usage_err(
            "sed-psid-revert requires --serial SERIAL: the serial printed on the drive the PSID belongs to (it is \
             compared with the controller's serial before anything is claimed or sent)",
        );
    };
    if a.iter().any(|x| x == "--psid" || x.starts_with("--psid=")) {
        return usage_err(
            "sed-psid-revert: --psid was removed (a PSID on the command line leaks via ps and shell history): \
             pass --psid-file FILE (mode 0600) or type it on stdin",
        );
    }
    if let Err(m) = crate::sed::require_enabled_for(a) {
        return refuse(&m);
    }
    if let Err(m) = crate::sed::require_destroy(a) {
        return refuse(&m);
    }
    // Read only after the gate and the destroy confirmation (nothing is prompted for a refused command).
    if arg(a, "--psid-file").is_none() && std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        eprint!("PSID (from the drive label): ");
    }
    let psid = match crate::sed::read_psid(a, &mut std::io::stdin().lock()) {
        Ok(p) => p,
        Err(m) => return refuse(&format!("sed-psid-revert: {m}")),
    };
    let ctl = match resolve_controller(&dev) {
        Ok(c) => c,
        Err(e) => return refuse(&e),
    };
    revert_claimed(
        f,
        &dev,
        serial.trim(),
        psid.as_bytes(),
        &ctl,
        &open_exclusive_node,
    )
}

/// The claimed half of `sed-psid-revert`: the serial binding, the whole-controller claim, the revert ioctl and the
/// output. `claim` is the exclusive open of one namespace block node (production [`open_exclusive_node`], the tests a
/// double), so a refusal is provably sent before any ioctl.
fn revert_claimed<D: SedDevice>(
    f: Format,
    dev: &str,
    serial: &str,
    psid: &[u8],
    ctl: &Controller,
    claim: &dyn Fn(&Path) -> Result<D, Refusal>,
) -> i32 {
    // the serial binding comes before the claim and before any ioctl: one wrong drive is enough
    if let Err((c, m)) = serial_guard(serial, &ctl.serial) {
        eprintln!("croit-flashstore-tool: {m}");
        return c;
    }
    if let Err((c, m)) = require_nvme(ctl, dev) {
        eprintln!("croit-flashstore-tool: {m}");
        return c;
    }
    // adr 0103: the OSD's exclusive claim of EVERY active namespace, so the drive of a running OSD is refused ("in use",
    // exit 3) and an idle sibling namespace cannot admit a whole-TPer revert.
    let mut claims = match claim_namespaces(ctl, claim) {
        Ok(c) => c,
        Err((c, m)) => {
            eprintln!("croit-flashstore-tool: {m}");
            return c;
        }
    };
    let mut device = claims.remove(0);
    match sedopal::psid_revert(&mut device, psid) {
        Ok(()) => {
            let v = json!({"device": dev, "node": ctl.node, "serial": ctl.serial, "status": "psid-reverted"});
            out(f, &v, || {
                format!(
                    "{} ({}) reverted to factory state via PSID: all data destroyed",
                    ctl.node.display(),
                    ctl.serial
                )
            });
            0
        }
        Err(e) => {
            // never echo the PSID.
            eprintln!("croit-flashstore-tool: sed-opal: sed-psid-revert: {e}");
            1
        }
    }
}

// ---------------------------------------------------------------- sed-status

/// The rootfs marker of an Opal OSD whose `serial` matches the controller: `--id N` names its dir; otherwise the data
/// root is scanned for a marker with that serial. `None` when none is found.
fn status_marker(a: &[String], ctl: &Controller) -> Option<crate::sed::Marker> {
    if let Some(id) = arg(a, "--id").and_then(|s| s.parse::<i64>().ok()) {
        let cl = osddir::cluster_from_args(a).ok()?;
        let conf = crate::devopen::optional_conf(a, &cl).ok()?;
        let dir = osd_dir(a, &conf.for_osd(id), &cl, id);
        return crate::sed::read_marker(&dir).ok().flatten();
    }
    let cl = osddir::cluster_from_args(a).ok()?;
    let conf = crate::devopen::optional_conf(a, &cl).ok()?;
    let root = osddir::data_root(&conf.for_osd(-1), &cl, -1).ok()?;
    for (_, _, dir) in osddir::scan(&root).unwrap_or_default() {
        if let Ok(Some(m)) = crate::sed::read_marker(&dir)
            && !m.serial.is_empty()
            && m.serial == ctl.serial
        {
            return Some(m);
        }
    }
    None
}

fn discovery_json(d: &sedopal::Discovery) -> Value {
    json!({
        "tper": d.tper,
        "opal2": d.opal2,
        "opal1": d.opal1,
        "enterprise": d.enterprise,
        "ruby": d.ruby,
        "opalite": d.opalite,
        "pyrite": d.pyrite,
        "configurable_ns_locking": d.configurable_ns_locking,
        "locking": d.locking.map(|l| json!({
            "supported": l.supported, "enabled": l.enabled, "locked": l.locked,
            "media_encryption": l.media_encryption, "mbr_enabled": l.mbr_enabled, "mbr_done": l.mbr_done,
        })),
        "block_sid": d.block_sid.map(|b| json!({
            "sid_blocked": b.sid_blocked, "sid_value_differs": b.sid_value_differs,
        })),
        // the `prepare` preflight verdict (spec c.1): factory state, or the reason it is not
        "factory": match sedopal::preflight(d) {
            Ok(()) => json!(true),
            Err(e) => json!(e.to_string()),
        },
    })
}

fn marker_json(m: &crate::sed::Marker) -> Value {
    json!({
        "encrypted": m.encrypted, "osd_fsid": m.osd_fsid, "device": m.device, "range": m.range,
        "serial": m.serial, "model": m.model, "firmware": m.firmware, "key_check": m.key_check,
    })
}

/// The controller `locked` flag (`IOC_OPAL_GET_STATUS`) for `list`/`inspect`; `None` when the controller is not readable
/// (not nvme-bound, or the ioctl fails). Read-only, needs no key.
pub fn lock_state(dev: &str) -> Option<bool> {
    status_of(dev).map(|s| s.locked)
}

/// The controller's `LockingEnabled` flag (`IOC_OPAL_GET_STATUS`) for the marker cross-check (spec f, adr 0758 am. 3);
/// `None` when the controller cannot be probed, which is never read as "not encrypted". Read-only, needs no key.
pub fn drive_locking(dev: &str) -> Option<bool> {
    status_of(dev).map(|s| s.locking_enabled)
}

/// Whether the store on `dev` is encrypted (`FEAT_ENCRYPTED` in its plaintext superblock, adr 0763 point 4), for the
/// status cross-check: `None` when the device cannot be opened or holds no store. Read-only, needs no key: the superblock
/// is the only plaintext of an encrypted store (the shard directory behind it is not read).
pub fn store_encrypted(dev: &str) -> Option<bool> {
    crate::devopen::StoreEncryption::of_dev(dev).map(|e| e.encrypted)
}

/// One read-only `IOC_OPAL_GET_STATUS` on the controller behind `dev`; `None` when it cannot be resolved or opened.
fn status_of(dev: &str) -> Option<sedopal::SedStatus> {
    let ctl = resolve_controller(dev).ok()?;
    if ctl.node.as_os_str().is_empty() {
        return None;
    }
    let mut d = open_dev(&ctl.node).ok()?;
    d.get_status().ok()
}

/// The controller serial and its Level 0 Discovery (`IOC_OPAL_DISCOVERY`) behind `dev`: one read-only ioctl, no
/// rebind, no key, no session. `None` = not probeable (an SPDK-tier controller on vfio has no namespace block node, no
/// sysfs entry, the ioctl failed, non-Linux): a hint is never a failure.
pub(crate) fn probe(dev: &str) -> Option<(String, sedopal::Discovery)> {
    let ctl = resolve_controller(dev).ok()?;
    if ctl.node.as_os_str().is_empty() {
        return None;
    }
    let mut d = open_dev(&ctl.node).ok()?;
    d.discovery().ok().map(|disc| (ctl.serial, disc))
}

pub fn status(a: &[String], f: Format) -> i32 {
    let Some(dev) = arg(a, "--device").filter(|d| !d.is_empty()) else {
        return usage_err(
            "usage: croit-flashstore-tool sed-status --device (BDF | /dev/nvmeX | kernel:/dev/nvmeXnY) [--id N] \
             [--cluster C] [--format plain|json|json-pretty]\n  (read-only Level 0 Discovery + lock status + the \
             matching marker; exit 0 ok, 2 usage, 3 refused, 1 failure)",
        );
    };
    let ctl = match resolve_controller(&dev) {
        Ok(c) => c,
        Err(e) => return refuse(&e),
    };
    let marker = status_marker(a, &ctl);
    let (discovery, status) = if ctl.node.as_os_str().is_empty() {
        (None, None)
    } else {
        match open_dev(&ctl.node) {
            Ok(mut d) => (d.discovery().ok(), d.get_status().ok()),
            Err(_) => (None, None),
        }
    };
    // adr 0758 am. 3 / adr 0763 point 10: the marker's layers, the drive's LockingEnabled flag and the store's
    // FEAT_ENCRYPTED decide together; an unprobeable drive or store is `unknown`, never `none` (a deleted marker must
    // not make an encrypted OSD look plain).
    let locking = status.as_ref().map(|s| s.locking_enabled);
    let store = if marker.is_some() || locking == Some(true) {
        None
    } else {
        store_encrypted(&dev)
    };
    let encrypted = crate::sed::encryption_of(marker.as_ref(), locking, store).as_str();
    if marker.is_none()
        && let Some(m) = crate::sed::missing_marker_refusal(
            &match arg(a, "--id") {
                Some(id) => format!("osd.{id}"),
                None => dev.clone(),
            },
            locking,
        )
    {
        eprintln!("croit-flashstore-tool: ERROR {m}");
    }
    let locked = status.as_ref().map(|s| s.locked);
    let node_v = if ctl.node.as_os_str().is_empty() {
        Value::Null
    } else {
        json!(ctl.node)
    };
    let v = json!({
        "device": dev,
        "node": node_v,
        "serial": ctl.serial,
        "model": ctl.model,
        "firmware": ctl.firmware,
        "namespaces": ctl.ns_count,
        "pci": ctl.pci,
        "driver": ctl.driver,
        "encrypted": encrypted,
        "locked": locked.map(|l| json!(l)).unwrap_or(Value::Null),
        "discovery": discovery.as_ref().map(discovery_json).unwrap_or(Value::Null),
        "status": status.as_ref().map(|s| serde_json::to_value(s).unwrap_or(Value::Null)).unwrap_or(Value::Null),
        "marker": marker.as_ref().map(marker_json).unwrap_or(Value::Null),
    });
    out(f, &v, || {
        format!(
            "{} ({}, {}) driver={} encrypted={} locked={} namespaces={}",
            ctl.node.display(),
            ctl.serial,
            ctl.model,
            ctl.driver.as_deref().unwrap_or("-"),
            encrypted,
            match locked {
                Some(l) => l.to_string(),
                None => "unknown".into(),
            },
            ctl.ns_count
        )
    });
    0
}

// ---------------------------------------------------------------- sed-hint

/// One `sed-hint` result (pure, unit-tested): the json document and the plain INFO line.
struct Hint {
    doc: Value,
    /// The INFO line printed in plain output; `None` = nothing to hint (no marker but not capable or not probed, or the
    /// OSD is already Opal-encrypted).
    line: Option<String>,
}

/// Build the `sed-hint` output from the resolved target and its read-only probe ([`probe`]).
fn hint_outcome(
    id: i64,
    cluster: &str,
    dir: &Path,
    dev: Option<&str>,
    marker: bool,
    probed: Option<(String, sedopal::Discovery)>,
) -> Hint {
    let serial = probed.as_ref().map(|(s, _)| s.clone());
    let capable = probed.as_ref().map(|(_, d)| d.opal2_capable());
    // Only a capable drive whose OSD dir has no marker is worth a hint: a marker means it is already encrypted.
    let line = match (&probed, marker) {
        (Some((serial, d)), false) if d.opal2_capable() => Some(crate::sed::info_hint(serial, id)),
        _ => None,
    };
    let doc = json!({
        "osd_id": id,
        "cluster": cluster,
        "data_dir": dir,
        "device": dev,
        "marker": marker,
        "serial": serial,
        "opal2_capable": capable,
        "hint": line.clone(),
    });
    Hint { doc, line }
}

/// `sed-hint` (read-only INFO hint): one Level 0 Discovery on the OSD's configured `flashstore_dev`, then the shared
/// INFO line when the drive reports Opal 2 with a supported Locking feature and the OSD dir has no `sed-opal` marker.
/// Never writes, never rebinds, never unlocks, never asks the mon. Exit: 0 always (silent when there is nothing to
/// hint; a conf, OSD-dir or probe problem is no hint, so a hint can never fail the unit that calls it), 2 usage.
pub fn hint(a: &[String], f: Format) -> i32 {
    let Some(id) = arg(a, "--id").and_then(|s| s.parse::<i64>().ok()) else {
        return usage_err(
            "usage: croit-flashstore-tool sed-hint --id N [--cluster C] [--conf F] \
             [--data-dir D | --osd-data-root R] [--format plain|json|json-pretty]\n  \
             (read-only Opal 2 hint: one Level 0 Discovery on the OSD's configured flashstore_dev; prints the INFO \
             line when the drive reports Opal 2 with a supported Locking feature and osd.N has no sed-opal marker; \
             exit 0 always, 2 usage; never writes, rebinds or unlocks)",
        );
    };
    let t = match target(a, id) {
        Ok(t) => t,
        Err(TargetError::Usage(m)) => return usage_err(&m),
        // No hint on a conf/OSD-dir problem: the hint must never fail the unit that calls it.
        Err(TargetError::Refuse(_)) => return 0,
    };
    let dev = t.dev.ok();
    // A marker means the OSD is already Opal-encrypted: nothing to hint, and the drive is not probed at all.
    let probed = match (&t.marker, dev.as_deref()) {
        (None, Some(d)) => probe(d),
        _ => None,
    };
    let h = hint_outcome(
        id,
        &t.cluster,
        &t.dir,
        dev.as_deref(),
        t.marker.is_some(),
        probed,
    );
    if f.is_json() {
        println!("{}", f.doc(&h.doc));
    } else if let Some(line) = &h.line {
        println!("{line}");
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `sed-hint` document/line (pure): a capable drive without a marker prints the exact INFO line, json says
    /// `opal2_capable: true`.
    #[test]
    fn hint_of_a_capable_drive() {
        let h = hint_outcome(
            7,
            "ceph",
            Path::new("/var/lib/ceph/osd/ceph-7"),
            Some("kernel:/dev/nvme0n1"),
            false,
            Some(("SER1".into(), sedopal::Discovery::opal2())),
        );
        assert_eq!(
            h.line.unwrap(),
            "INFO drive SER1 supports Opal 2 self-encryption; not enabled for osd.7 \
             (see docs/how-to/sed-opal-encryption.md)"
        );
        assert_eq!(h.doc["osd_id"], 7);
        assert_eq!(h.doc["serial"], "SER1");
        assert_eq!(h.doc["opal2_capable"], true);
    }

    /// Not capable (no Locking feature, no Opal 2): no line, `opal2_capable: false`.
    #[test]
    fn hint_of_a_drive_without_opal2_or_locking() {
        for d in [
            sedopal::Discovery {
                opal2: false,
                ..sedopal::Discovery::opal2()
            },
            sedopal::Discovery {
                locking: None,
                ..sedopal::Discovery::opal2()
            },
            sedopal::Discovery {
                locking: Some(sedopal::LockingFeatures::default()),
                ..sedopal::Discovery::opal2()
            },
        ] {
            let h = hint_outcome(
                7,
                "ceph",
                Path::new("/d"),
                None,
                false,
                Some(("SER1".into(), d)),
            );
            assert!(h.line.is_none());
            assert_eq!(h.doc["opal2_capable"], false);
        }
    }

    /// A probe error (SPDK tier, ioctl failure) and an already encrypted OSD are silent: `opal2_capable` null, no line.
    #[test]
    fn hint_is_quiet_when_unprobed_or_encrypted() {
        let h = hint_outcome(7, "ceph", Path::new("/d"), None, false, None);
        assert!(h.line.is_none());
        assert_eq!(h.doc["opal2_capable"], Value::Null);
        assert_eq!(h.doc["hint"], Value::Null);
        let h = hint_outcome(
            7,
            "ceph",
            Path::new("/d"),
            Some("kernel:/dev/nvme0n1"),
            true,
            Some(("SER1".into(), sedopal::Discovery::opal2())),
        );
        assert!(h.line.is_none());
    }

    /// adr 0103 / adr 0758 am. 7: a whole-TPer command (REVERT_TPR, PSID revert) claims EVERY active namespace of the
    /// controller, the designated one first, all-or-nothing: a sibling another user holds refuses with nothing changed,
    /// and the claims already taken are dropped with the error. Dropping the kept vector releases the rest.
    #[test]
    fn a_whole_controller_command_claims_every_namespace_all_or_nothing() {
        let root = sysfs_root_ns(3);
        let ctl =
            resolve_controller_at_designated(&root, "/dev/nvme0", Some("kernel:/dev/nvme0n2"))
                .unwrap();
        assert_eq!(ctl.ns_count, 3);
        let seen = std::cell::RefCell::new(Vec::new());
        let free = |n: &Path| {
            seen.borrow_mut().push(n.display().to_string());
            Ok(sedopal::fake::FakeDrive::new())
        };
        let claims = claim_namespaces(&ctl, &free).unwrap();
        assert_eq!(claims.len(), 3, "every active namespace is claimed");
        assert_eq!(
            *seen.borrow(),
            [
                "/dev/nvme0n2".to_string(),
                "/dev/nvme0n1".to_string(),
                "/dev/nvme0n3".to_string()
            ],
            "the designated namespace is claimed first (it carries the ioctl), then its siblings in index order"
        );
        // a sibling is held by another user (a running OSD on that namespace, a mount): the whole command refuses
        let held = std::cell::RefCell::new(Vec::new());
        let busy = |n: &Path| {
            held.borrow_mut().push(n.display().to_string());
            if n.ends_with("nvme0n3") {
                return Err(exclusive_open_error(
                    n,
                    &sedopal::SedError::Io(std::io::Error::from_raw_os_error(libc::EBUSY)),
                ));
            }
            Ok(sedopal::fake::FakeDrive::new())
        };
        let e = claim_namespaces(&ctl, &busy).unwrap_err();
        assert_eq!(e.0, 3, "{}", e.1);
        assert!(e.1.contains("in use") && e.1.contains("nvme0n3"), "{}", e.1);
        assert_eq!(held.borrow().len(), 3, "the claim reached every node");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The PSID revert is bound to the serial the operator names: the mismatch refuses (exit 3, both serials named)
    /// before any claim or ioctl, and an unreadable controller serial never passes.
    #[test]
    fn the_psid_revert_is_bound_to_the_drive_serial() {
        assert_eq!(serial_guard("SER1", "SER1"), Ok(()));
        let (c, m) = serial_guard("SER2", "SER1").unwrap_err();
        assert_eq!(c, 3);
        assert!(m.contains("SER2") && m.contains("SER1"), "{m}");
        let (c, m) = serial_guard("SER1", "").unwrap_err();
        assert_eq!(c, 3);
        assert!(m.contains("no serial"), "{m}");
        // the same binding inside the command: a mismatch refuses before the claim (no device opened, no ioctl), a
        // matching serial reaches the ioctl double
        let root = sysfs_root_ns(1);
        let ctl = resolve_controller_at(&root, "/dev/nvme0").unwrap();
        let phantom = std::cell::Cell::new(0);
        let never = |_: &Path| -> Result<sedopal::fake::FakeDrive, Refusal> {
            phantom.set(phantom.get() + 1);
            Ok(sedopal::fake::FakeDrive::new())
        };
        let psid = [0x5Eu8; 32];
        assert_eq!(
            revert_claimed(Format::Plain, "/dev/nvme0", "SER2", &psid, &ctl, &never),
            3
        );
        assert_eq!(phantom.get(), 0, "a serial mismatch claims nothing");
        let claimed = std::cell::RefCell::new(Vec::new());
        let claim = |n: &Path| -> Result<sedopal::fake::FakeDrive, Refusal> {
            claimed.borrow_mut().push(n.display().to_string());
            Ok(sedopal::fake::FakeDrive::new())
        };
        assert_eq!(
            revert_claimed(Format::Plain, "/dev/nvme0", "SER1", &psid, &ctl, &claim),
            0,
            "the matching serial reached the revert"
        );
        assert_eq!(*claimed.borrow(), ["/dev/nvme0n1".to_string()]);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A fresh fixture sysfs root (a temp dir); `f` fills the tree.
    fn sysfs_root_with(f: impl FnOnce(&Path)) -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "sed-cli-sysfs-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        f(&root);
        root
    }

    /// A fixture sysfs tree with one nvme-bound controller `nvme0` on PCI `0000:03:00.0` (serial SER1 / model MOD1)
    /// and the namespace block nodes `nvme0n1`..`nvme0n<ns>`; a partition and another controller's namespace are
    /// present to prove they are not taken for a namespace of `nvme0`.
    fn sysfs_root_ns(ns: u32) -> PathBuf {
        sysfs_root_with(|root| {
            let cls = root.join("class/nvme/nvme0");
            let dev = root.join("bus/pci/devices/0000:03:00.0");
            for n in 1..=ns {
                std::fs::create_dir_all(cls.join(format!("nvme0n{n}"))).unwrap();
                std::fs::create_dir_all(root.join(format!("class/block/nvme0n{n}"))).unwrap();
            }
            std::fs::create_dir_all(root.join("class/block/nvme0n1p1")).unwrap();
            std::fs::create_dir_all(root.join("class/block/nvme1n1")).unwrap();
            std::fs::create_dir_all(dev.join("nvme/nvme0")).unwrap();
            std::fs::create_dir_all(root.join("bus/pci/drivers/nvme")).unwrap();
            std::fs::write(cls.join("serial"), "SER1\n").unwrap();
            std::fs::write(cls.join("model"), "MOD1\n").unwrap();
            std::fs::write(cls.join("firmware_rev"), "FW1\n").unwrap();
            // `device` symlink: `read_link` returns the literal target, whose basename is the canonical BDF.
            std::os::unix::fs::symlink("../../../bus/pci/devices/0000:03:00.0", cls.join("device"))
                .unwrap();
            std::os::unix::fs::symlink("../drivers/nvme", dev.join("driver")).unwrap();
        })
    }

    /// A fixture sysfs tree of native NVMe multipath: controller `nvme<C>` and the subsystem `nvme-subsys<S>` share
    /// one `subsysnqn`, the controller holds the path nodes `nvme<S>c<C>n<N>` (with a path partition `...p1` each) and
    /// `/sys/class/block/nvme<S>n<N>` are the subsystem heads (the fixture also links each path under the head's
    /// `slaves/`; discovery reads the controller entries and the NQN instead). `serial` is the controller's identity.
    fn sysfs_root_mpath(s: u32, c: u32, ns: &[u32], serial: &str) -> PathBuf {
        sysfs_root_with(|root| {
            let nqn = format!("nqn.2014-08.org.nvmexpress:uuid:subsys{s}");
            std::fs::create_dir_all(root.join(format!("class/nvme-subsystem/nvme-subsys{s}")))
                .unwrap();
            std::fs::write(
                root.join(format!("class/nvme-subsystem/nvme-subsys{s}/subsysnqn")),
                format!("{nqn}\n"),
            )
            .unwrap();
            let cls = root.join(format!("class/nvme/nvme{c}"));
            std::fs::create_dir_all(&cls).unwrap();
            std::fs::write(cls.join("subsysnqn"), format!("{nqn}\n")).unwrap();
            std::fs::write(cls.join("serial"), format!("{serial}\n")).unwrap();
            for n in ns {
                std::fs::create_dir_all(cls.join(format!("nvme{s}c{c}n{n}"))).unwrap();
                std::fs::create_dir_all(cls.join(format!("nvme{s}c{c}n{n}p1"))).unwrap();
                let head = root.join(format!("class/block/nvme{s}n{n}"));
                std::fs::create_dir_all(head.join("slaves")).unwrap();
                std::fs::create_dir_all(head.join(format!("slaves/nvme{s}c{c}n{n}"))).unwrap();
            }
        })
    }

    /// [`sysfs_root_ns`] with the one active namespace `nvme0n1`.
    fn sysfs_root() -> PathBuf {
        sysfs_root_ns(1)
    }

    fn opts(dev: Option<&str>) -> BTreeMap<String, String> {
        match dev {
            Some(d) => BTreeMap::from([("flashstore_dev".to_owned(), d.to_owned())]),
            None => BTreeMap::new(),
        }
    }

    fn marker(device: &str, serial: &str) -> crate::sed::Marker {
        crate::sed::Marker::opal("u", device, serial, "MOD1", "FW1", "00")
    }

    /// The claim of the resolution-only tests: they never rebind, so no PCI claim is taken.
    fn no_claim(_pci: &str) -> Result<(), Refusal> {
        Ok(())
    }

    #[test]
    fn unlock_device_reads_the_root_owned_conf_and_never_the_marker() {
        // `unlock_device` takes only the conf opts (never a marker): it reads `flashstore_dev`.
        assert_eq!(
            unlock_device(&opts(Some("spdk:0000:03:00.0"))).unwrap(),
            "spdk:0000:03:00.0"
        );
        // surrounding whitespace is trimmed; an absent/blank value is refused (exit 3).
        assert_eq!(
            unlock_device(&opts(Some("  kernel:/dev/nvme0n1  "))).unwrap(),
            "kernel:/dev/nvme0n1"
        );
        assert!(unlock_device(&opts(None)).is_err());
        assert!(unlock_device(&opts(Some("   "))).is_err());
    }

    /// adr 0758 am. 3: an unprobeable controller has no Locking state, which `list`/`inspect`/`sed-status` must report
    /// as `unknown` (fail closed), never as "not encrypted".
    #[test]
    fn an_unprobeable_controller_has_no_locking_state() {
        assert_eq!(drive_locking("file:/not-a-controller"), None);
        assert_eq!(lock_state("file:/not-a-controller"), None);
    }

    #[test]
    fn controller_only_inputs_resolve_to_the_namespace_block_node() {
        let root = sysfs_root();
        // A controller char node, a PCI BDF and an explicit kernel: namespace all resolve to the one active
        // namespace block device the Opal ioctls run on (never /dev/nvme0).
        for dev in [
            "/dev/nvme0",
            "0000:03:00.0",
            "spdk:0000:03:00.0",
            "kernel:/dev/nvme0n1",
        ] {
            let ctl = resolve_controller_at(&root, dev).unwrap();
            assert_eq!(ctl.node, PathBuf::from("/dev/nvme0n1"), "{dev}");
            assert_eq!(ctl.ns_count, 1, "{dev}");
            assert_eq!(ctl.serial, "SER1", "{dev}");
            assert_eq!(ctl.model, "MOD1", "{dev}");
            assert_eq!(ctl.firmware, "FW1", "{dev}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn multi_namespace_controller_without_a_designation_is_refused() {
        let root = sysfs_root_ns(2);
        // Several active namespaces and no designation: refuse, naming the namespaces and how to pick one.
        for dev in ["/dev/nvme0", "0000:03:00.0", "spdk:0000:03:00.0"] {
            let e = resolve_controller_at(&root, dev).err().unwrap();
            assert!(e.contains("2 active namespaces"), "{dev}: {e}");
            assert!(e.contains("nvme0n1, nvme0n2"), "{dev}: {e}");
            assert!(e.contains("kernel:/dev/nvme0n1"), "{dev}: {e}");
        }
        // An explicit namespace node designates the one to use; one that is not active is refused.
        let ctl = resolve_controller_at(&root, "kernel:/dev/nvme0n2").unwrap();
        assert_eq!(ctl.node, PathBuf::from("/dev/nvme0n2"));
        assert_eq!(ctl.ns_count, 2);
        let e = resolve_controller_at(&root, "kernel:/dev/nvme0n9")
            .err()
            .unwrap();
        assert!(e.contains("not an active namespace"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// (a) Without native multipath the namespace device the kernel creates under the controller is the block node
    /// itself; a namespace partition (`nvme0n1p1`) and another controller's namespace are not namespaces of `nvme0`.
    #[test]
    fn without_multipath_a_namespace_is_the_controllers_block_node() {
        let root = sysfs_root_ns(2);
        assert_eq!(
            ns_names(&root, "nvme0").unwrap(),
            [(1, "nvme0n1".to_owned()), (2, "nvme0n2".to_owned())]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// (b) Native multipath with C == S: the hidden path node `nvme0c0n1` resolves to its head `nvme0n1`.
    #[test]
    fn a_multipath_path_of_the_same_instance_resolves_to_its_head() {
        let root = sysfs_root_mpath(0, 0, &[1], "SER0");
        assert_eq!(
            ns_names(&root, "nvme0").unwrap(),
            [(1, "nvme0n1".to_owned())]
        );
        let ctl = resolve_controller_at(&root, "/dev/nvme0").unwrap();
        assert_eq!(ctl.node, PathBuf::from("/dev/nvme0n1"));
        assert_eq!(ctl.ns_count, 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// (c,d,e) Native multipath with C != S: controller `nvme2` of subsystem 1 holds the path nodes
    /// `nvme1c2n1`/`nvme1c2n2` whose block nodes are the heads `nvme1n1`/`nvme1n2`, ordered by namespace index; the
    /// path partitions `nvme1c2n<n>p1` are never namespaces.
    #[test]
    fn multipath_paths_resolve_to_the_subsystem_heads() {
        // the fixture creates the path nodes in the order given: the result is ordered by namespace index.
        let root = sysfs_root_mpath(1, 2, &[2, 1], "SER2");
        assert_eq!(
            ns_names(&root, "nvme2").unwrap(),
            [(1, "nvme1n1".to_owned()), (2, "nvme1n2".to_owned())]
        );
        let ctl =
            resolve_controller_at_designated(&root, "/dev/nvme2", Some("kernel:/dev/nvme1n2"))
                .unwrap();
        assert_eq!(ctl.node, PathBuf::from("/dev/nvme1n2"));
        assert_eq!(ctl.ns_count, 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A `kernel:` spec names the namespace block node, not the controller: on a multipath host `nvme1n1` is the head
    /// of subsystem 1 and belongs to controller `nvme2` (serial SER2 proves which controller was resolved).
    #[test]
    fn a_kernel_namespace_spec_resolves_to_its_controller() {
        let root = sysfs_root_mpath(1, 2, &[1], "SER2");
        for dev in ["kernel:/dev/nvme1n1", "kernel:/dev/ng1n1"] {
            let ctl = resolve_controller_at(&root, dev).unwrap();
            assert_eq!(ctl.node, PathBuf::from("/dev/nvme1n1"), "{dev}");
            assert_eq!(
                ctl.serial, "SER2",
                "{dev}: resolved through controller nvme2"
            );
            assert_eq!(ctl.ns_count, 1, "{dev}");
        }
        // A controller-only selector takes the head from the marker designation: the block node name actually
        // returned, never `nvme<controller>n<N>`.
        let ctl =
            resolve_controller_at_designated(&root, "/dev/nvme2", Some("kernel:/dev/nvme1n1"))
                .unwrap();
        assert_eq!(ctl.node, PathBuf::from("/dev/nvme1n1"));
        assert_eq!(ctl.serial, "SER2");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A path node naming a subsystem whose `subsysnqn` is not the controller's is not a namespace of that
    /// controller, and a namespace no controller lists fails loudly.
    #[test]
    fn a_foreign_path_or_namespace_is_not_a_namespace_of_the_controller() {
        let root = sysfs_root_mpath(1, 2, &[1], "SER2");
        std::fs::create_dir_all(root.join("class/nvme/nvme2/nvme5c2n1")).unwrap();
        std::fs::create_dir_all(root.join("class/block/nvme5n1")).unwrap();
        std::fs::create_dir_all(root.join("class/nvme-subsystem/nvme-subsys5")).unwrap();
        std::fs::write(
            root.join("class/nvme-subsystem/nvme-subsys5/subsysnqn"),
            "nqn.2014-08.org.nvmexpress:uuid:other\n",
        )
        .unwrap();
        assert_eq!(
            ns_names(&root, "nvme2").unwrap(),
            [(1, "nvme1n1".to_owned())]
        );
        let e = resolve_controller_at(&root, "kernel:/dev/nvme5n1")
            .err()
            .unwrap();
        assert!(e.contains("not an active namespace"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn multi_namespace_controller_uses_the_marker_namespace() {
        let root = sysfs_root_ns(2);
        // The conf names only the controller (spdk:BDF); the OSD marker records the namespace the OSD owns.
        let m = marker("kernel:/dev/nvme0n2", "SER1");
        let ctl = controller_for_unlock(&root, "spdk:0000:03:00.0", &m, &no_claim).unwrap();
        assert_eq!(ctl.node, PathBuf::from("/dev/nvme0n2"));
        assert_eq!(ctl.serial, "SER1");
        assert_eq!(ctl.model, "MOD1");
        // Without such a designation the multi-namespace controller is refused (exit 3).
        let m = marker("spdk:0000:03:00.0", "SER1");
        let e = controller_for_unlock(&root, "spdk:0000:03:00.0", &m, &no_claim)
            .err()
            .expect("a multi-namespace controller without a designation is refused");
        assert_eq!(e.0, 3);
        assert!(e.1.contains("2 active namespaces"), "{}", e.1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn controller_for_unlock_ignores_the_marker_device_and_uses_the_conf_spec() {
        let root = sysfs_root();
        // The marker names a device that does not exist in the fixture; the conf spec (kernel:/dev/nvme0n1) is used.
        let m = marker("kernel:/dev/nvme9n9", "SER1");
        let ctl = controller_for_unlock(&root, "kernel:/dev/nvme0n1", &m, &no_claim).unwrap();
        assert_eq!(ctl.node, PathBuf::from("/dev/nvme0n1"));
        assert_eq!(ctl.serial, "SER1");
        assert_eq!(ctl.model, "MOD1");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn controller_for_unlock_refuses_a_mismatching_identity_before_any_rebind() {
        let root = sysfs_root();
        // The configured device's serial (SER1) does not match the marker (OTHER): refuse (exit 3), nothing touched.
        // The controller is nvme-bound, so the refusal happens in the pre-rebind identity check, before any rebind.
        let m = marker("kernel:/dev/nvme0n1", "OTHER");
        let e = controller_for_unlock(&root, "kernel:/dev/nvme0n1", &m, &no_claim)
            .err()
            .expect("a mismatching identity is refused");
        assert_eq!(e.0, 3);
        assert!(e.1.contains("foreign or swapped"), "{}", e.1);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// adr 0103: an exclusive open refused with `EBUSY` is the claim of another user and reads as "in use" (exit 3,
    /// the same classification [`crate::devopen::exit_code`] makes); every other open failure is a runtime error (1).
    #[test]
    fn a_held_exclusive_claim_is_in_use_and_other_open_failures_are_runtime() {
        let node = Path::new("/dev/nvme0n1");
        let busy = sedopal::SedError::Io(std::io::Error::from_raw_os_error(libc::EBUSY));
        let (code, m) = exclusive_open_error(node, &busy);
        assert_eq!(code, 3, "{m}");
        assert!(m.contains("in use") && m.contains("/dev/nvme0n1"), "{m}");
        assert_eq!(crate::devopen::exit_code(&m), 3);
        let gone = sedopal::SedError::Io(std::io::Error::from_raw_os_error(libc::ENOENT));
        let (code, m) = exclusive_open_error(node, &gone);
        assert_eq!(code, 1, "{m}");
        assert!(!m.contains("in use"), "{m}");
    }

    /// Fork a child that takes the `fcntl` write claim on `path` (creating it) and then sleeps until killed; returns
    /// its pid. POSIX `fcntl` locks belong to the process, so only another process can hold a claim against us.
    fn hold_claim(path: &Path) -> libc::pid_t {
        use std::os::unix::ffi::OsStrExt;
        let mut fds = [0i32; 2];
        // SAFETY: pipe(2) into a 2-element array.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let cp = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: the child only calls async-signal-safe functions (open, fcntl, write, sleep, _exit).
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe {
                let fd = libc::open(cp.as_ptr(), libc::O_RDWR | libc::O_CREAT, 0o600);
                let mut fl: libc::flock = std::mem::zeroed();
                fl.l_type = libc::F_WRLCK as _;
                fl.l_whence = libc::SEEK_SET as _;
                let ok = fd >= 0 && libc::fcntl(fd, libc::F_SETLK, &fl) == 0;
                let b = [u8::from(ok)];
                libc::write(fds[1], b.as_ptr().cast(), 1);
                libc::sleep(30);
                libc::_exit(0);
            }
        }
        let mut b = [0u8; 1];
        // SAFETY: read 1 byte from our pipe end.
        assert_eq!(unsafe { libc::read(fds[0], b.as_mut_ptr().cast(), 1) }, 1);
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        assert_eq!(b[0], 1, "the child could not take the claim");
        child
    }

    /// Stop our own child by its exact pid and reap it.
    fn reap_claim(pid: libc::pid_t) {
        // SAFETY: kill/waitpid on our own child.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
    }

    /// adr 0103 / adr 0758 am. 6: a claim another process holds refuses the shared front half before the mon or the
    /// drive is touched (exit 3, "in use"), and the drive records no ioctl at all. The claimer is the same seam the
    /// command uses (`nvme::pcilock`), so the refusal is the real one, not a simulated message.
    #[test]
    fn front_refuses_while_another_process_holds_the_claim() {
        let root = sysfs_root_with(|_| {});
        let dir = root.join("osd.7");
        std::fs::create_dir_all(&dir).unwrap();
        crate::sed::finalize(&dir, &marker("kernel:/dev/nvme0n1", "SER1")).unwrap();
        let conf = root.join("ceph.conf");
        std::fs::write(
            &conf,
            "[global]\nmon_host = 127.0.0.1\nflashstore_dev = kernel:/dev/nvme0n1\n\
             flashstore_sed_opal_enable = true\n",
        )
        .unwrap();
        let lock = root.join("claim");
        let child = hold_claim(&lock);
        let mut drive = Some(sedopal::fake::FakeDrive::new());
        let a: Vec<String> = vec![
            "--cluster".into(),
            "ceph".into(),
            "--conf".into(),
            conf.display().to_string(),
            "--data-dir".into(),
            dir.display().to_string(),
        ];
        let code = match front_with(&a, 7, true, |_dev, _m| {
            // the claim the command takes; a claim is held by another process, so this refuses
            nvme::pcilock::claim_at(&lock).map_err(|e| (crate::devopen::exit_code(&e), e))?;
            Ok(Claim {
                node: PathBuf::from("/dev/nvme0n1"),
                serial: "SER1".into(),
                device: drive.take().expect("the claim runs once"),
            })
        }) {
            Err(c) => c,
            Ok(_) => panic!("another holder's claim must refuse"),
        };
        assert_eq!(code, 3);
        assert_eq!(
            drive.as_ref().unwrap().touches(),
            0,
            "no locking ioctl was issued"
        );
        reap_claim(child);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// adr 0758 am. 6: an edited marker (`encrypted` empty or an undefined value) is refused by the shared front half
    /// of `sed-unlock`/`sed-lock` before the gate, the claim and the mon; it is never read as a plain OSD.
    #[test]
    fn front_refuses_a_marker_with_an_undefined_layer_set() {
        let root = sysfs_root_with(|_| {});
        let dir = root.join("osd.7");
        std::fs::create_dir_all(&dir).unwrap();
        let conf = root.join("ceph.conf");
        // the gate is open: the refusal must come from the marker, not from the gate
        std::fs::write(
            &conf,
            "[global]\nmon_host = 127.0.0.1\nflashstore_dev = kernel:/dev/nvme0n1\n\
             flashstore_sed_opal_enable = true\n",
        )
        .unwrap();
        let a: Vec<String> = vec![
            "--cluster".into(),
            "ceph".into(),
            "--conf".into(),
            conf.display().to_string(),
            "--data-dir".into(),
            dir.display().to_string(),
        ];
        for enc in ["", "bogus", "OPAL", "opal+"] {
            let m = crate::sed::Marker {
                encrypted: enc.into(),
                ..marker("kernel:/dev/nvme0n1", "SER1")
            };
            crate::sed::finalize(&dir, &m).unwrap();
            for refuse_running in [false, true] {
                let code = match front(&a, 7, refuse_running) {
                    Err(c) => c,
                    Ok(_) => panic!("{enc:?}: an undefined layer set must refuse"),
                };
                assert_eq!(code, 3, "{enc:?}");
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
