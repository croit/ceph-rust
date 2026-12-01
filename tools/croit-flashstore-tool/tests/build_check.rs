// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The build check of the offline tools (adr 0788): a command that names the OSD data dir and opens the store refuses a
//! store this build did not write (exit 6), `--ignore-version-mismatch` proceeds after a WARNING naming both builds, a dir
//! without the record counts as another build, `unknown` never matches, and the status commands report the comparison.
//! The tool binary is run as a black box on a `file:` device behind a real OSD dir.
#![cfg(feature = "lab")]

use denc::types::Uuid;
use nvme::any::{AnyCtrl, DevSpec};
use std::path::PathBuf;
use std::process::Command;
use store::dev::MonoClock;
use store::layout::{BUILD_ID, BUILD_UNKNOWN, MkfsParams, mkfs};

const MIB: u64 = 1 << 20;
/// The build id of the "other build" the tests write into a data dir: never the id of this build.
const OTHER: &str = "0123456789ab-other";
const OSD_UUID: [u8; 16] = [7; 16];
const CLUSTER_FSID: [u8; 16] = [9; 16];

struct Lab {
    root: PathBuf,
    dev: PathBuf,
}

impl Lab {
    /// A store of this build on a `file:` device plus the OSD data dir that names it.
    fn new(name: &str) -> Lab {
        let root = std::env::temp_dir().join(format!(
            "croit-flashstore-tool-build-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let dev = root.join("dev.img");
        std::fs::File::create(&dev)
            .unwrap()
            .set_len(64 * MIB)
            .unwrap();
        let l = Lab { root, dev };
        l.mkfs();
        l.dir();
        l
    }

    fn spec(&self) -> String {
        format!("file:{}", self.dev.display())
    }

    fn data_dir(&self) -> PathBuf {
        self.root.join("ceph-5")
    }

    fn mkfs(&self) {
        let ctrl = AnyCtrl::open(&DevSpec::parse(&self.spec()).unwrap(), false).unwrap();
        let mut d = ctrl.open_queue().unwrap();
        let p = MkfsParams {
            shards: 1,
            wal_blocks: 1024,
            align_blocks: 1,
            meta_pct: 4,
            osd_fsid: OSD_UUID,
            cluster_fsid: CLUSTER_FSID,
            osd_id: 5,
            allow_volatile_cache: true,
            ..Default::default()
        };
        mkfs(&mut d, &mut MonoClock::default(), &p).unwrap();
    }

    /// The OSD dir `prepare` writes (`--data-path` and `--id` resolve the device through it).
    fn dir(&self) -> PathBuf {
        let d = self.data_dir();
        osddir::OsdDir {
            whoami: 5,
            osd_uuid: Uuid(OSD_UUID).to_string(),
            cluster_fsid: Uuid(CLUSTER_FSID).to_string(),
            dev: self.spec(),
            crush_device_class: "nvme".into(),
            keyring: osddir::keyring_text(5, "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="),
        }
        .write(&d)
        .unwrap();
        d
    }

    /// What the OSD of build `build` records when it mounts the store: `None` = a dir written before the record.
    fn set_build(&self, build: Option<&str>) {
        match build {
            Some(b) => osddir::write_build(&self.data_dir(), b).unwrap(),
            None => {
                let _ = std::fs::remove_file(self.data_dir().join(osddir::BUILD_FILE));
            }
        }
    }

    /// The tool with `FLASHSTORE_DATA_DIR` on this lab's dir, so `--id 5` and `--data-path` name the same OSD.
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_croit-flashstore-tool"))
            .args(args)
            .env("FLASHSTORE_DATA_DIR", self.data_dir())
            .output()
            .unwrap();
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The equal-build cases need a build that can name itself: every gate run exports FLASHSTORE_GIT.
fn known_build() -> bool {
    BUILD_ID != BUILD_UNKNOWN
}

/// The one check of every store-opening command: a store of this build runs, and says nothing about builds.
#[test]
fn equal_build_runs_silently() {
    assert!(
        known_build(),
        "run with FLASHSTORE_GIT (a build that cannot name itself matches nothing)"
    );
    let l = Lab::new("equal");
    l.set_build(Some(BUILD_ID));
    let (c, out, err) = l.run(&["fsck", "--data-path", &l.data_dir().display().to_string()]);
    assert_eq!(c, 0, "stdout: {out}\nstderr: {err}");
    assert!(out.contains("fsck success"), "{out}");
    assert!(!err.contains("WARNING"), "{err}");
    assert!(!err.contains("build"), "{err}");
}

/// Another build's store stops the command before it reads the store, with the documented exit code and both builds.
#[test]
fn another_build_stops_with_exit_6() {
    let l = Lab::new("other");
    l.set_build(Some(OTHER));
    let spec = l.spec();
    let dir = l.data_dir().display().to_string();
    let out_dir = l.root.join("dump").display().to_string();
    for cmd in [
        vec!["fsck"],
        vec!["repair"],
        vec!["free"],
        vec!["sizes"],
        vec!["expand"],
        vec!["upgrade", "--dry-run"],
        vec!["wal-inspect"],
        vec!["objectstore", "--op", "list"],
    ] {
        for selector in [vec!["--data-path", dir.as_str()], vec!["--id", "5"]] {
            let mut args = cmd.clone();
            args.extend(selector.clone());
            let (c, out, err) = l.run(&args);
            assert_eq!(c, 6, "{cmd:?} {selector:?}: stdout: {out}\nstderr: {err}");
            assert!(
                err.contains(&format!("store build {OTHER}")),
                "{cmd:?}: {err}"
            );
            assert!(
                err.contains(&format!("tool build {BUILD_ID}")),
                "{cmd:?}: {err}"
            );
            assert!(err.contains("--ignore-version-mismatch"), "{cmd:?}: {err}");
        }
    }
    // a bare `--dev` names no data dir: no record to compare, the command runs
    let (c, _, err) = l.run(&["fsck", "--dev", &spec]);
    assert_eq!(c, 0, "a bare --dev has no build check: {err}");
    // the refused commands wrote no record: the dir still names the other build
    assert_eq!(
        osddir::read_build(&l.data_dir()).as_deref(),
        Some(OTHER),
        "a tool wrote the build record"
    );
    // dump opens the store through a bare --dev only: no record, no check
    let (c, _, err) = l.run(&["dump", "--dev", &spec, "--out", &out_dir]);
    assert_eq!(c, 0, "dump has no build check: {err}");
}

/// `--ignore-version-mismatch` proceeds on that store, after one WARNING line that names both builds.
#[test]
fn the_ignore_flag_proceeds_with_a_warning() {
    let l = Lab::new("ignore");
    l.set_build(Some(OTHER));
    let dir = l.data_dir().display().to_string();
    let (c, out, err) = l.run(&["fsck", "--data-path", &dir, "--ignore-version-mismatch"]);
    assert_eq!(c, 0, "stdout: {out}\nstderr: {err}");
    assert!(out.contains("fsck success"), "{out}");
    let w: Vec<&str> = err.lines().filter(|l| l.contains("WARNING")).collect();
    assert_eq!(w.len(), 1, "{err}");
    assert!(w[0].contains(&format!("store build {OTHER}")), "{err}");
    assert!(w[0].contains(&format!("tool build {BUILD_ID}")), "{err}");
    // the tool never writes the record, not even a mutating command
    assert_eq!(osddir::read_build(&l.data_dir()).as_deref(), Some(OTHER));
}

/// A store written before the record existed records none: that is a mismatch (`store build unknown`), and the flag
/// proceeds like on any other mismatch.
#[test]
fn a_store_without_a_record_stops_unless_the_flag_is_given() {
    let l = Lab::new("unknown");
    l.set_build(None);
    let dir = l.data_dir().display().to_string();
    let (c, out, err) = l.run(&["fsck", "--data-path", &dir]);
    assert_eq!(c, 6, "stdout: {out}\nstderr: {err}");
    assert!(err.contains("store build unknown"), "{err}");
    assert!(err.contains(&format!("tool build {BUILD_ID}")), "{err}");
    let (c, out, err) = l.run(&["fsck", "--data-path", &dir, "--ignore-version-mismatch"]);
    assert_eq!(c, 0, "stdout: {out}\nstderr: {err}");
    assert!(
        err.contains("WARNING") && err.contains("store build unknown"),
        "{err}"
    );
}

/// `unknown` names no build, so a dir that *records* it does not match a build that also cannot name itself: the check
/// never passes on the word alone (adr 0788).
#[test]
fn a_dir_recording_unknown_stops_unless_the_flag_is_given() {
    let l = Lab::new("stamped-unknown");
    l.set_build(Some(BUILD_UNKNOWN));
    let dir = l.data_dir().display().to_string();
    let (c, out, err) = l.run(&["fsck", "--data-path", &dir]);
    assert_eq!(c, 6, "stdout: {out}\nstderr: {err}");
    assert!(err.contains("store build unknown"), "{err}");
    let (c, _, err) = l.run(&["fsck", "--data-path", &dir, "--ignore-version-mismatch"]);
    assert_eq!(c, 0, "{err}");
}

/// `inspect` and `list` never stop: they report the comparison as `store_build`, `tool_build`, `match`.
#[test]
fn inspect_reports_both_builds() {
    let l = Lab::new("inspect");
    l.set_build(Some(OTHER));
    let (c, out, err) = l.run(&[
        "inspect",
        "--id",
        "5",
        "--dev",
        &l.spec(),
        "--format",
        "json",
    ]);
    assert_eq!(c, 0, "stdout: {out}\nstderr: {err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let b = &v["dir"]["build"];
    assert_eq!(b["store_build"], OTHER, "{out}");
    assert_eq!(b["tool_build"], BUILD_ID, "{out}");
    assert_eq!(b["match"], false, "{out}");
    l.set_build(Some(BUILD_ID));
    let (c, out, _) = l.run(&[
        "inspect",
        "--id",
        "5",
        "--dev",
        &l.spec(),
        "--format",
        "json",
    ]);
    assert_eq!(c, 0, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["dir"]["build"]["match"], true, "{out}");
}

/// `list` reports each row's build and marks a mismatching plain row.
#[test]
fn list_reports_the_record_per_row() {
    let l = Lab::new("list");
    l.set_build(Some(OTHER));
    let root = l.root.display().to_string();
    let (c, out, err) = l.run(&["list", "--osd-data-root", &root, "--format", "json"]);
    assert_eq!(c, 0, "stdout: {out}\nstderr: {err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v[0]["build"]["store_build"], OTHER, "{out}");
    assert_eq!(v[0]["build"]["match"], false, "{out}");
    let (c, out, _) = l.run(&["list", "--osd-data-root", &root]);
    assert_eq!(c, 0, "{out}");
    assert!(out.contains("build=mismatch"), "{out}");
    assert!(out.contains(&format!("store-build={OTHER}")), "{out}");
}
