// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! CLI robustness (src/main.rs option helpers and the CLI modules): a malformed or
//! zero-valued option, a foreign crash ledger and an unreadable superblock end in a message and an exit code, never in a
//! panic or a loop that never returns. The tool binary is run as a black box against a real `file:` device.
#![cfg(feature = "lab")]

use nvme::any::{AnyCtrl, DevSpec};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use store::dev::MonoClock;
use store::layout::{MkfsParams, mkfs};

const MIB: u64 = 1 << 20;
/// A run that has not finished by then is a hang (the option validation it tests never waits for a device).
const RUN_LIMIT: Duration = Duration::from_secs(60);

struct Dev {
    root: PathBuf,
    img: PathBuf,
}

impl Dev {
    fn new(name: &str, mib: u64) -> Dev {
        let root = std::env::temp_dir().join(format!(
            "croit-flashstore-tool-cli-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let img = root.join("dev.img");
        std::fs::File::create(&img)
            .unwrap()
            .set_len(mib * MIB)
            .unwrap();
        Dev { root, img }
    }

    fn spec(&self) -> String {
        format!("file:{}", self.img.display())
    }

    fn ctrl(&self) -> AnyCtrl {
        AnyCtrl::open(&DevSpec::parse(&self.spec()).unwrap(), false).unwrap()
    }

    /// A store like the OSD makes it (a handful of shards; the tool's own mkfs needs a mon).
    fn mkfs(&self) {
        let ctrl = self.ctrl();
        let mut d = ctrl.open_queue().unwrap();
        let p = MkfsParams {
            shards: 2,
            wal_blocks: 1024,
            align_blocks: 1,
            meta_pct: 4,
            allow_volatile_cache: true,
            ..Default::default()
        };
        mkfs(&mut d, &mut MonoClock::default(), &p).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_croit-flashstore-tool"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + RUN_LIMIT;
        loop {
            if child.try_wait().unwrap().is_some() {
                return child.wait_with_output().unwrap();
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!(
                    "WARNING TIMEOUT {args:?} exceeded {:.3}s",
                    RUN_LIMIT.as_secs_f64()
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The command must fail (not panic, not hang) and say why on stderr.
    fn rejects(&self, args: &[&str], want: &str) {
        let o = self.run(args);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(1), "{args:?}\nstderr: {err}");
        assert!(err.contains(want), "{args:?}: wanted {want:?} in {err}");
    }
}

impl Drop for Dev {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// `--pgs 0` / `--clients 0` / `--qd 0` divided by zero, unwrapped an empty vector or queued nothing at all.
#[test]
fn zero_valued_counts_are_rejected() {
    let d = Dev::new("zero", 256);
    let spec = d.spec();
    d.rejects(&["bench", "--dev", &spec, "--pgs", "0"], "--pgs 0");
    d.rejects(&["bench-read", "--pgs", "0"], "--pgs 0");
    d.rejects(&["bench-read", "--clients", "0"], "--clients 0");
    d.rejects(&["bench-read", "--qd", "0"], "--qd 0");
    d.rejects(&["bench-full", "--qd", "0"], "--qd 0");
    d.rejects(&["bench-purge", "--qd", "0"], "--qd 0");
}

/// `jrnl4k:0` and `--secs 0` issued no append and then indexed `(pos - 1)` of an empty journal (underflow panic).
#[test]
fn zero_queue_depth_and_secs_in_the_journal_modes_are_rejected() {
    let d = Dev::new("jrnl", 256);
    let spec = d.spec();
    d.rejects(
        &["bench", "--dev", &spec, "--fs", "jrnl4k:0"],
        "--fs jrnl4k:0: qd 0",
    );
    d.rejects(
        &["bench", "--dev", &spec, "--fs", "jrnl4k:1", "--secs", "0"],
        "--secs 0 runs no append",
    );
    d.rejects(
        &["bench", "--dev", &spec, "--modes", "rw4k:0"],
        "bad mode rw4k:0",
    );
    // above the in-flight window the token ring cannot keep one slot per live token
    d.rejects(
        &["bench", "--dev", &spec, "--fs", "jrnl4k:8000"],
        "above the 4096-slot in-flight window",
    );
}

/// A value that does not parse used to be replaced by the default: a typo changed the measurement silently.
#[test]
fn malformed_numbers_are_rejected() {
    let d = Dev::new("num", 256);
    let spec = d.spec();
    d.rejects(
        &["bench", "--dev", &spec, "--secs", "abc"],
        "--secs: not a number",
    );
    d.rejects(
        &["bench", "--dev", &spec, "--pgs", "abc"],
        "--pgs: not a number",
    );
    d.rejects(
        &["bench", "--dev", &spec, "--cpu", "abc"],
        "--cpu: not a number",
    );
    d.rejects(
        &["raw", "--dev", &spec, "--secs", "abc"],
        "--secs: not a number",
    );
    d.rejects(
        &["raw", "--dev", &spec, "--region-mib", "abc"],
        "--region-mib: not a number",
    );
    d.rejects(
        &["raw", "--dev", &spec, "--offset-mib", "abc"],
        "--offset-mib: not a number",
    );
    d.rejects(
        &[
            "raw",
            "--dev",
            &spec,
            "--bs",
            "1m",
            "--region-mib",
            "1",
            "--qdepth",
            "abc",
        ],
        "--qdepth: not a number",
    );
    d.rejects(
        &["mkfs", "--dev", &spec, "--store-size", "abc"],
        "--store-size: not a number",
    );
}

/// A hand-edited or half-written ledger named txn ids the run cannot have (index out of bounds on the ack bitmap).
#[test]
fn crash_verify_rejects_a_foreign_ledger() {
    let d = Dev::new("ledger", 96);
    d.mkfs();
    let spec = d.spec();
    let ledger = d.root.join("ledger");
    std::fs::write(&ledger, [0xffu8; 8]).unwrap();
    let l = ledger.display().to_string();
    d.rejects(
        &["crash", "verify", "--dev", &spec, "--ledger", &l],
        "--ledger: record 0 (offset 0) names txn",
    );
    // a killed writer can have left a partial record
    std::fs::write(&ledger, [0u8; 12]).unwrap();
    d.rejects(
        &["crash", "verify", "--dev", &spec, "--ledger", &l],
        "4 trailing byte(s)",
    );
}

/// `--region-mib`/`--offset-mib` were shifted without a range check: a value above 2^44 MiB wrapped to a smaller offset
/// (and with `--write` wrote there).
#[test]
fn raw_region_and_offset_cannot_wrap() {
    let d = Dev::new("raw", 64);
    let spec = d.spec();
    d.rejects(
        &["raw", "--dev", &spec, "--offset-mib", "17592186044416"],
        "--offset-mib 17592186044416: above",
    );
    d.rejects(
        &[
            "raw",
            "--dev",
            &spec,
            "--region-mib",
            "17592186044416",
            "--secs",
            "0",
        ],
        "--region-mib 17592186044416: above",
    );
    d.rejects(
        &[
            "raw",
            "--dev",
            &spec,
            "--offset-mib",
            "1024",
            "--region-mib",
            "1",
            "--secs",
            "0",
        ],
        "is not inside the",
    );
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap_or_else(|e| panic!("not json ({e}): {s}"))
}

/// `inspect` still prints the geometry/SMART part, but a device without a readable store identity is an error (exit 1),
/// not a document a script reads as a healthy OSD.
#[test]
fn inspect_reports_an_unreadable_superblock() {
    let d = Dev::new("inspect", 8);
    let spec = d.spec();
    let o = d.run(&["inspect", "--dev", &spec, "--format", "json"]);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let v = json(&String::from_utf8_lossy(&o.stdout));
    assert!(v["superblock"]["error"].is_string(), "{v}");
    assert_eq!(v["geometry"]["lba_size"], 4096, "{v}");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("superblock: no croit-flashstore-osd store"),
        "{err}"
    );
}

/// `free` only reads allocator state: it must not replay/heal/checkpoint the device (the mount used to be read-write,
/// which rewrote the superblock of a store an older build had written).
#[test]
fn free_does_not_write() {
    let d = Dev::new("freero", 64);
    d.mkfs();
    // a store from a build before FEAT_LOG_DUPS: the read-write mount sets the sticky bit and heals the superblock
    {
        let ctrl = d.ctrl();
        let mut q = ctrl.open_queue().unwrap();
        let mut clk = MonoClock::default();
        let (mut sb, _) = store::layout::read_super(&mut q, &mut clk).unwrap();
        sb.features &= !store::layout::FEAT_LOG_DUPS;
        store::layout::heal_super(&mut q, &mut clk, &sb).unwrap();
    }
    let spec = d.spec();
    let before = std::fs::read(&d.img).unwrap();
    let o = d.run(&["free", "--dev", &spec, "--format", "json"]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(json(&String::from_utf8_lossy(&o.stdout))["free_bytes"].is_number());
    assert!(
        before == std::fs::read(&d.img).unwrap(),
        "free wrote to the device"
    );
    // the read-only mount still sees the replay: fsck compares the same state and stays clean
    let o = d.run(&["fsck", "--dev", &spec]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
}

/// An explicit malformed identity must not register a new OSD or even create its device.
#[test]
fn provisioning_rejects_invalid_ids_before_device_creation() {
    let d = Dev::new("provision-id", 8);
    let missing = d.root.join("must-not-create.img");
    let spec = format!("file:{},size=8M", missing.display());
    for cmd in ["prepare", "mkfs"] {
        for id in ["invalid", "-1", "2147483648", "--wipe"] {
            let o = d.run(&[cmd, "--dev", &spec, "--id", id, "--no-host-checks"]);
            assert_eq!(o.status.code(), Some(2), "{cmd} {id}: {o:?}");
            assert!(!missing.exists(), "{cmd} {id} created a device");
        }
        let o = d.run(&[cmd, "--dev", &spec, "--no-host-checks", "--id"]);
        assert_eq!(o.status.code(), Some(2), "{cmd}: {o:?}");
        assert!(!missing.exists());
    }
}

/// Losing an explicit conf must not choose default storage options before a destructive operation.
#[test]
fn provisioning_refuses_unreadable_explicit_conf_before_device_creation() {
    let d = Dev::new("provision-conf", 8);
    let missing = d.root.join("must-not-create.img");
    let spec = format!("file:{},size=8M", missing.display());
    for cmd in ["prepare", "mkfs"] {
        // Missing explicit file and existing directory both used to silently become default options.
        for conf in [d.root.join("missing.conf"), d.root.clone()] {
            let conf = conf.display().to_string();
            let o = d.run(&[
                cmd,
                "--dev",
                &spec,
                "--conf",
                &conf,
                "--no-host-checks",
                "--mon-host",
                "127.0.0.1:1",
            ]);
            assert_eq!(
                o.status.code(),
                Some(if cmd == "prepare" { 3 } else { 1 }),
                "{cmd}: {o:?}"
            );
            assert!(String::from_utf8_lossy(&o.stderr).contains(&conf), "{o:?}");
            assert!(
                !missing.exists(),
                "{cmd} created a device after losing conf"
            );
        }
    }
}

/// A `mkfs` precondition refusal is exit 3 (the tool convention: 0 ok, 1 failure, 2 usage, 3 refused), and it leaves
/// the device as it was - the same class the `--wipe` pre-flight guards (docs/reference/exit-codes.md).
#[test]
fn mkfs_reports_a_precondition_refusal_as_exit_3() {
    let d = Dev::new("mkfs-refused", 8);
    let spec = d.spec();
    let foreign = vec![0xa5u8; 8192];
    std::fs::write(&d.img, &foreign).unwrap();
    let o = d.run(&["mkfs", "--dev", &spec]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert!(err.contains("refused: device is not empty"), "{err}");
    assert_eq!(
        std::fs::read(&d.img).unwrap(),
        foreign,
        "a refused mkfs wrote the device"
    );
}

/// A value-taking option that ends the command line without its value is a usage error, never "option not given".
#[test]
fn trailing_rocksdb_dir_without_value_is_a_usage_error() {
    let d = Dev::new("rocksdb-dir", 8);
    let o = d.run(&["fsck", "--dev", &d.spec(), "--rocksdb-dir"]);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("--rocksdb-dir needs a value"));
}

/// A target the OSD dir check refuses is refused before the device is formatted and before the mon is asked
/// (the mon address is unreachable: reaching it would be a different error and a formatted image).
#[test]
fn prepare_refuses_a_foreign_osd_dir_before_touching_device_or_mon() {
    let d = Dev::new("prepare-foreign-dir", 8);
    let spec = d.spec();
    let before = std::fs::read(&d.img).unwrap();
    let root = d.root.join("osd");
    let run = |extra: &[&str]| {
        let mut a = vec![
            "prepare",
            "--dev",
            &spec,
            "--no-host-checks",
            "--mon-host",
            "127.0.0.1:1",
            "--osd-data-root",
            root.to_str().unwrap(),
        ];
        a.extend(extra);
        d.run(&a)
    };
    // --id given: the dir of another OSD identity
    let dir = root.join("ceph-7");
    osddir::OsdDir {
        whoami: 7,
        osd_uuid: "foreign-osd".into(),
        cluster_fsid: "foreign-cluster".into(),
        dev: "file:/elsewhere".into(),
        crush_device_class: "nvme".into(),
        keyring: osddir::keyring_text(7, "k"),
    }
    .write(&dir)
    .unwrap();
    let o = run(&["--id", "7"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert!(
        err.contains("not this OSD") && err.contains("re-run"),
        "{err}"
    );
    assert!(
        before == std::fs::read(&d.img).unwrap(),
        "device was written"
    );
    // no --id: an unusable data root is refused before the device is touched as well
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::write(&root, "not a directory").unwrap();
    let o = run(&[]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert!(err.contains("osd data root"), "{err}");
    assert!(
        before == std::fs::read(&d.img).unwrap(),
        "device was written"
    );
}

/// `b3sum` and `ecxor` are text-only: the usage line advertises `--format` only for the commands that have it (a
/// consumer must not read `--format json` there and get exit 2), and asking them for JSON stays a usage error.
#[test]
fn text_only_commands_do_not_advertise_json() {
    let d = Dev::new("text-only", 8);
    let o = d.run(&["no-such-subcommand"]);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    let usage = String::from_utf8_lossy(&o.stderr);
    for cmd in ["b3sum", "ecxor"] {
        let line = usage
            .lines()
            .find(|l| l.contains(cmd))
            .unwrap_or_else(|| panic!("{cmd} missing from the usage: {usage}"));
        assert!(!line.contains("--format"), "{cmd}: {line}");
    }
    for args in [
        vec!["b3sum", "--format", "json", "-"],
        vec!["ecxor", "--format", "json", "4096", "a", "b"],
    ] {
        assert_eq!(d.run(&args).status.code(), Some(2), "{args:?}");
    }
}

/// `--dev=SPEC` is `--dev SPEC` for every subcommand (one `--opt=value` split in `main`): `inspect --dev=X --id N` used to
/// inspect osd.N instead of the device X, `prepare`/`mkfs` reported "--dev required" for a given `--dev=`.
#[test]
fn equals_form_device_selects_the_device_like_the_space_form() {
    let d = Dev::new("equals-dev", 8);
    let spec = d.spec();
    let eq = format!("--dev={spec}");
    // inspect: the device is inspected (the spec is read, not reported missing); it carries no store
    let o = d.run(&["inspect", &eq, "--format", "json"]);
    let v = json(&String::from_utf8_lossy(&o.stdout));
    assert_eq!(v["geometry"]["lba_size"], 4096, "{o:?}");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    // a competing `--id` next to the device is never silently resolved to one of them: the OSD dir it names does not exist
    // here, so inspect refuses instead of reporting the device as osd.N (adr 0034 am. 12)
    let o = d.run(&["inspect", &eq, "--id", "99", "--format", "json"]);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("osd/ceph-99"),
        "{o:?}"
    );
    // prepare / mkfs: the device spec is read (and refused as a bad spec), not reported missing
    for cmd in ["prepare", "mkfs"] {
        let o = d.run(&[cmd, "--dev=bogus:x", "--no-host-checks"]);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!err.contains("--dev SPEC"), "{cmd}: {err}");
        assert!(err.contains("bogus"), "{cmd}: {err}");
    }
}

/// `sed-lock` has no `--device` form: a missing or non-integer `--id` is a usage error (exit 2), and an Opal OSD with
/// the `flashstore_sed_opal_enable` gate closed is refused (exit 3) before the mon is asked for the key. A missing
/// marker is a refusal too, never "not encrypted" (locking needs the key).
#[test]
fn sed_lock_requires_an_id_and_the_gate() {
    let d = Dev::new("sed-lock", 8);
    for args in [
        vec!["sed-lock"],
        vec!["sed-lock", "--id"],
        vec!["sed-lock", "--id", "abc"],
        vec!["sed-lock", "--device", "0000:01:00.0"],
    ] {
        let o = d.run(&args);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {o:?}");
        assert!(err.contains("sed-lock --id N"), "{args:?}: {err}");
    }
    let conf = d.root.join("ceph.conf");
    std::fs::write(&conf, "[global]\n").unwrap();
    let conf = conf.display().to_string();
    // No marker: refused (locking needs the key), never reported as "not encrypted".
    let empty = d.root.join("osd.7");
    std::fs::create_dir_all(&empty).unwrap();
    let o = d.run(&[
        "sed-lock",
        "--id",
        "7",
        "--data-dir",
        empty.to_str().unwrap(),
        "--conf",
        &conf,
    ]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert!(
        err.contains("no sed-opal marker") && err.contains("not encrypted"),
        "{err}"
    );
    // Marker present, gate closed: refused before any mon or drive call.
    std::fs::write(
        empty.join("sed-opal"),
        r#"{"encrypted":"opal","osd_fsid":"u","device":"kernel:/dev/nvme0n1","range":0,"serial":"S","model":"M","firmware":"F"}"#,
    )
    .unwrap();
    let o = d.run(&[
        "sed-lock",
        "--id",
        "7",
        "--data-dir",
        empty.to_str().unwrap(),
        "--conf",
        &conf,
    ]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert!(err.contains("flashstore_sed_opal_enable"), "{err}");
}

/// `sed-hint` is a READ-ONLY INFO hint: a missing or non-integer `--id` is a usage error (exit 2), while a device the
/// conf does not name (nothing to probe) and a drive that cannot be probed are no hint at all: exit 0, nothing on
/// stdout in plain mode and `opal2_capable: null` in json, so the prep unit that calls it can never fail on it.
#[test]
fn sed_hint_is_read_only_and_never_fails() {
    let d = Dev::new("sed-hint", 8);
    for args in [
        vec!["sed-hint"],
        vec!["sed-hint", "--id"],
        vec!["sed-hint", "--id", "abc"],
    ] {
        let o = d.run(&args);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {o:?}");
        assert!(err.contains("sed-hint --id N"), "{args:?}: {err}");
    }
    let conf = d.root.join("ceph.conf");
    std::fs::write(&conf, "[global]\n").unwrap();
    let conf = conf.display().to_string();
    let dir = d.root.join("osd.7");
    std::fs::create_dir_all(&dir).unwrap();
    let dir = dir.to_str().unwrap();
    let mut args = vec!["sed-hint", "--id", "7", "--data-dir", dir, "--conf", &conf];
    // No flashstore_dev in the conf: nothing to probe, nothing printed.
    let o = d.run(&args);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(o.stdout.is_empty(), "plain output: {o:?}");
    args.extend(["--format", "json"]);
    let o = d.run(&args);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let v = json(&String::from_utf8_lossy(&o.stdout));
    assert_eq!(v["osd_id"], 7);
    assert_eq!(v["marker"], false);
    assert_eq!(v["opal2_capable"], serde_json::Value::Null);
    assert_eq!(v["hint"], serde_json::Value::Null);
    // An encrypted OSD (marker present) is no hint either, and its drive is not probed at all.
    std::fs::write(
        PathBuf::from(dir).join("sed-opal"),
        r#"{"encrypted":"opal","osd_fsid":"u","device":"kernel:/dev/nvme0n1","range":0,"serial":"S","model":"M","firmware":"F"}"#,
    )
    .unwrap();
    let o = d.run(&args);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let v = json(&String::from_utf8_lossy(&o.stdout));
    assert_eq!(v["marker"], true);
    assert_eq!(v["opal2_capable"], serde_json::Value::Null);
    assert_eq!(v["hint"], serde_json::Value::Null);
}

/// adr 0763 point 4: the two superblock copies are the only plaintext of an encrypted store, so the OMAP engines that
/// keep keys and values in their own files (RocksDB `--rocksdb-dir`, SplinterDB `--splinterdb-dir`) cannot be combined
/// with `--encrypt`. `prepare` refuses with exit 3 before any database directory or device format exists.
#[cfg(feature = "mon-std")]
#[test]
fn prepare_encrypt_refuses_omap_engines_outside_the_device() {
    let d = Dev::new("enc-engine", 64);
    let spec = d.spec();
    let conf = d.root.join("ceph.conf");
    std::fs::write(&conf, "[global]\n").unwrap();
    let conf = conf.display().to_string();
    let db = d.root.join("rocksdb").display().to_string();
    let sdb = d.root.join("splinterdb");
    std::fs::create_dir(&sdb).unwrap();
    let sdb = sdb.display().to_string();
    let refused = |args: &[&str]| {
        let o = d.run(args);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(3), "{args:?}\nstderr: {err}");
        assert!(
            err.contains("outside the encrypted device"),
            "{args:?}: {err}"
        );
    };
    refused(&[
        "prepare",
        "--dev",
        &spec,
        "--id",
        "3",
        "--encrypt",
        "--conf",
        &conf,
        "--omap-engine",
        "splinterdb",
        "--splinterdb-dir",
        &sdb,
        "--splinterdb-capacity",
        "134217728",
    ]);
    assert_eq!(
        std::fs::read_dir(&sdb).unwrap().count(),
        0,
        "a SplinterDB file was created"
    );
    // A build without the RocksDB feature refuses `--rocksdb-dir` before `prepare` runs (exit 2), so only that build
    // can be asked for the database directory.
    let mut args = vec![
        "prepare",
        "--dev",
        &spec,
        "--id",
        "3",
        "--encrypt",
        "--conf",
        &conf,
        "--omap-engine",
        "rocksdb",
    ];
    if cfg!(feature = "rocksdb") {
        args.extend(["--rocksdb-dir", &db]);
    }
    refused(&args);
    assert!(
        !std::path::Path::new(&db).exists(),
        "a RocksDB database was created"
    );
    // The conf key selects the engine too (`prepare` forwards `flashstore_omap_engine`): the same refusal.
    let conf_engine = d.root.join("ceph-omap.conf");
    std::fs::write(&conf_engine, "[osd]\nflashstore omap-engine = splinterdb\n").unwrap();
    let conf_engine = conf_engine.display().to_string();
    refused(&[
        "prepare",
        "--dev",
        &spec,
        "--id",
        "3",
        "--encrypt",
        "--conf",
        &conf_engine,
        "--splinterdb-dir",
        &sdb,
        "--splinterdb-capacity",
        "134217728",
    ]);
    assert_eq!(std::fs::read_dir(&sdb).unwrap().count(), 0);
}

/// Regression (adr 0758 am. 6): the rootfs marker lives in the daemon-writable OSD dir, so `encrypted` is decided
/// strictly. An edited marker (`encrypted=""` or an undefined layer such as `bogus`) used to make `sed-unlock` report
/// `opal-not-encrypted` and exit 0 without probing the drive; `sed-unlock`, `sed-lock` and `sed-reset --id` now refuse
/// it (exit 3). A valid store-only (`xts`) marker is still accepted by `sed-unlock` while the drive's Locking SP is not
/// provably active.
#[test]
fn sed_commands_refuse_a_marker_with_an_undefined_layer_set() {
    let d = Dev::new("sed-layers", 8);
    let conf = d.root.join("ceph.conf");
    // an unresolvable device: the store-only branch probes it and cannot reach a LockingEnabled answer
    std::fs::write(
        &conf,
        "[global]\nmon_host = 127.0.0.1\nflashstore_dev = kernel:/dev/nvme99n99\n\
         flashstore_sed_opal_enable = true\n",
    )
    .unwrap();
    let conf = conf.display().to_string();
    let dir = d.root.join("osd.7");
    std::fs::create_dir_all(&dir).unwrap();
    let dirs = dir.display().to_string();
    let marker = |enc: &str| {
        std::fs::write(
            dir.join("sed-opal"),
            format!(
                r#"{{"encrypted":"{enc}","osd_fsid":"u","device":"kernel:/dev/nvme0n1","range":0,"serial":"S","model":"M","firmware":"F"}}"#
            ),
        )
        .unwrap();
    };
    for enc in ["", "bogus", "OPAL", "opal+"] {
        marker(enc);
        for cmd in ["sed-unlock", "sed-lock"] {
            let o = d.run(&[cmd, "--id", "7", "--data-dir", &dirs, "--conf", &conf]);
            let err = String::from_utf8_lossy(&o.stderr);
            assert_eq!(o.status.code(), Some(3), "{cmd} {enc:?}: {o:?}");
            assert!(err.contains("encryption layers"), "{cmd} {enc:?}: {err}");
            assert!(
                !err.contains("not encrypted"),
                "{cmd} {enc:?}: an edited marker is never `not encrypted`: {err}"
            );
        }
        let o = d.run(&[
            "sed-reset",
            "--id",
            "7",
            "--data-dir",
            &dirs,
            "--conf",
            &conf,
            "--yes-destroy-all-data",
        ]);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(3), "sed-reset {enc:?}: {o:?}");
        assert!(
            err.contains("encryption layers"),
            "sed-reset {enc:?}: {err}"
        );
    }
    // a valid store-only marker: nothing to unlock on a drive whose Locking SP is not provably active
    marker("xts");
    let o = d.run(&[
        "sed-unlock",
        "--id",
        "7",
        "--data-dir",
        &dirs,
        "--conf",
        &conf,
        "--format",
        "json",
    ]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let v = json(&String::from_utf8_lossy(&o.stdout));
    assert_eq!(v["status"], "opal-not-encrypted");
}

/// Regression (adr 0758 point 5, "never silently unencrypted"): `mkfs --dev SPEC --sed-opal` accepted the flag and
/// ignored it, so the store was created unencrypted while the operator asked for at-rest encryption. Only `prepare`
/// provisions an Opal OSD (it needs the rootfs OSD dir and the mon lockbox custody); `mkfs` refuses before it opens the
/// device, so nothing is written.
#[test]
fn mkfs_refuses_sed_opal_and_writes_nothing() {
    let d = Dev::new("mkfs-sedopal", 64);
    let spec = d.spec();
    let head = |p: &PathBuf| {
        use std::io::Read as _;
        let mut b = vec![0u8; 4096];
        std::fs::File::open(p).unwrap().read_exact(&mut b).unwrap();
        b
    };
    let before = head(&d.img);
    let o = d.run(&["mkfs", "--dev", &spec, "--sed-opal"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "stderr: {err}");
    assert!(
        err.contains("prepare --dev SPEC --id N --sed-opal"),
        "{err}"
    );
    assert_eq!(head(&d.img), before, "the device was written");
}

/// `zap` destroys a disk only on the explicit flag (the `ceph-volume lvm zap` equivalent): without
/// `--yes-destroy-all-data` it is a usage error (exit 2) that names the flag and writes nothing. `--format` is parsed
/// like every other subcommand's.
#[test]
fn zap_requires_the_destroy_flag() {
    let d = Dev::new("zap", 64);
    let spec = d.spec();
    let head = |p: &PathBuf| {
        use std::io::Read as _;
        let mut b = vec![0u8; 4096];
        std::fs::File::open(p).unwrap().read_exact(&mut b).unwrap();
        b
    };
    d.mkfs();
    let before = head(&d.img);
    for args in [
        vec!["zap", "--dev", spec.as_str()],
        vec!["zap", "--dev", spec.as_str(), "--format", "json"],
        vec![
            "zap",
            "--dev",
            spec.as_str(),
            "--format-lba4k",
            "--format",
            "json-pretty",
        ],
    ] {
        let o = d.run(&args);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {o:?}");
        assert!(err.contains("--yes-destroy-all-data"), "{args:?}: {err}");
        assert_eq!(head(&d.img), before, "{args:?}: the device was written");
    }
}

/// Both zap's command usage and the top-level help advertise opt-in SPDK formatting and all output formats.
#[test]
fn zap_help_advertises_format_lba4k() {
    let d = Dev::new("zap-help", 8);
    for args in [vec!["zap"], vec!["no-such-subcommand"]] {
        let o = d.run(&args);
        assert_eq!(o.status.code(), Some(2), "{o:?}");
        let err = String::from_utf8_lossy(&o.stderr);
        let line = err
            .lines()
            .find(|l| l.contains("zap --dev"))
            .expect("zap usage");
        assert!(line.contains("[--format-lba4k]"), "{err}");
        assert!(line.contains("plain|json|json-pretty"), "{err}");
        assert!(
            err.contains("4096+0") && err.contains("DESTROYS data"),
            "{err}"
        );
    }
}

/// `file:` needs no Format NVM, including with the flag. Plain, JSON and pretty JSON retain their zap summaries;
/// JSON always includes `formatted_from`, null when the namespace format was unchanged.
#[test]
fn zap_reports_unchanged_format_in_all_output_formats() {
    let d = Dev::new("zap-formats", 8);
    let spec = d.spec();
    for format in ["plain", "json", "json-pretty"] {
        for format_lba4k in [false, true] {
            let mut args = vec![
                "zap",
                "--dev",
                &spec,
                "--yes-destroy-all-data",
                "--format",
                format,
            ];
            if format_lba4k {
                args.push("--format-lba4k");
            }
            let o = d.run(&args);
            assert_eq!(o.status.code(), Some(0), "{args:?}: {o:?}");
            let out = String::from_utf8(o.stdout).unwrap();
            if format == "plain" {
                assert!(
                    out.contains("zapped ") && out.contains("verified blank"),
                    "{out}"
                );
            } else {
                let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
                assert_eq!(doc["device"], spec);
                assert_eq!(doc["status"], "zapped");
                assert!(doc["deallocated"].is_boolean());
                assert_eq!(doc["zeroed_bytes"], 2 * MIB);
                assert_eq!(doc.get("formatted_from"), Some(&serde_json::Value::Null));
            }
        }
    }
}
