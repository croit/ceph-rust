// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `croit-flashstore-tool pve-alias --id N [--remove] [--cluster C] [--root DIR] [--no-reload] [--format plain|json|json-pretty]`:
//! the Proxmox GUI bridge. The Proxmox OSD panel starts and stops `ceph-osd@N`; this subcommand makes that name an
//! alias of `croit-flashstore-osd@N` by a symlink `/etc/systemd/system/ceph-osd@N.service -> croit-flashstore-osd@N.service`
//! (systemd: both names are then one unit, so start/stop/restart/enable of either name act on the same daemon; the
//! unit's own `Conflicts=ceph-osd@N.service` resolves to itself and is dropped). Then `systemctl daemon-reload`.
//!
//! Refusals (exit 3, nothing changed): a classic `ceph-osd@N` that is active or enabled (a `ceph-osd.target.wants` /
//! `multi-user.target.wants` link to the classic template), a BlueStore data dir (`type` = bluestore, or a `block`
//! device link), a missing data dir, a different file or link already at the alias path. Idempotent: an existing alias
//! of ours is success (`exists`), `--remove` of a missing one too (`absent`). `--cluster C` names the OSD directory and
//! must be one path component (usage error 2 otherwise). Exit: 0 ok, 1 failure, 2 usage, 3 refused.
//! `--root DIR` redirects every path below DIR and skips the systemctl calls (tests, image builds).
use outfmt::Format;
use serde_json::json;
use std::path::{Component, Path, PathBuf};

const UNIT_DIR: &str = "etc/systemd/system";
const WANTS_DIRS: [&str; 2] = ["ceph-osd.target.wants", "multi-user.target.wants"];

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Created,
    Exists,
    Removed,
    Absent,
}

impl Action {
    fn word(&self) -> &'static str {
        match self {
            Action::Created => "created",
            Action::Exists => "exists",
            Action::Removed => "removed",
            Action::Absent => "absent",
        }
    }
}

fn ours(id: u64) -> String {
    format!("croit-flashstore-osd@{id}.service")
}

/// `--cluster` names one path component: it is joined into `<root>/var/lib/ceph/osd/{cluster}-{id}`, so a
/// separator, a `.`/`..` component or a NUL would leave the OSD directory.
fn valid_cluster(cluster: &str) -> bool {
    if cluster.contains('\0') {
        return false;
    }
    let mut components = Path::new(cluster).components();
    matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none()
}

fn alias_path(root: &Path, id: u64) -> PathBuf {
    root.join(UNIT_DIR).join(format!("ceph-osd@{id}.service"))
}

/// The alias path holds our symlink.
fn is_ours(p: &Path, id: u64) -> bool {
    std::fs::read_link(p).is_ok_and(|t| t == Path::new(&ours(id)))
}

/// A BlueStore data dir (classic OSD): the `type` file says so or a `block` device link exists.
fn is_bluestore(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("type")).is_ok_and(|t| t.trim() == "bluestore")
        || dir.join("block").symlink_metadata().is_ok()
}

/// A boot link of the classic template for this id: `ceph-osd@N.service` in a wants dir pointing at `ceph-osd@.service`.
fn classic_enabled(root: &Path, id: u64) -> bool {
    WANTS_DIRS.iter().any(|w| {
        std::fs::read_link(
            root.join(UNIT_DIR)
                .join(w)
                .join(format!("ceph-osd@{id}.service")),
        )
        .is_ok_and(|t| t.file_name().is_some_and(|n| n == "ceph-osd@.service"))
    })
}

/// Create or remove the alias below `root`. `classic_active`: the caller's `systemctl is-active ceph-osd@N` answer.
fn apply(
    root: &Path,
    id: u64,
    cluster: &str,
    remove: bool,
    classic_active: bool,
) -> Result<Action, (i32, String)> {
    let link = alias_path(root, id);
    let present = link.symlink_metadata().is_ok();
    if remove {
        if !present {
            return Ok(Action::Absent);
        }
        if !is_ours(&link, id) {
            return Err((
                3,
                format!(
                    "{} is not the alias of this tool (left alone)",
                    link.display()
                ),
            ));
        }
        std::fs::remove_file(&link).map_err(|e| (1, format!("remove {}: {e}", link.display())))?;
        return Ok(Action::Removed);
    }
    if present {
        return if is_ours(&link, id) {
            Ok(Action::Exists)
        } else {
            Err((
                3,
                format!(
                    "{} exists and is not the alias of this tool",
                    link.display()
                ),
            ))
        };
    }
    let dir = root
        .join("var/lib/ceph/osd")
        .join(format!("{cluster}-{id}"));
    if !dir.is_dir() {
        return Err((
            3,
            format!(
                "no OSD directory {} (croit-flashstore-tool prepare first)",
                dir.display()
            ),
        ));
    }
    if is_bluestore(&dir) {
        return Err((
            3,
            format!(
                "{} is a BlueStore OSD: replace it first (docs/how-to/proxmox.md)",
                dir.display()
            ),
        ));
    }
    if classic_active {
        return Err((
            3,
            format!("classic ceph-osd@{id} is active: stop and disable it first"),
        ));
    }
    if classic_enabled(root, id) {
        return Err((
            3,
            format!("classic ceph-osd@{id} is enabled: disable it first"),
        ));
    }
    let units = root.join(UNIT_DIR);
    std::fs::create_dir_all(&units).map_err(|e| (1, format!("create {}: {e}", units.display())))?;
    std::os::unix::fs::symlink(ours(id), &link)
        .map_err(|e| (1, format!("symlink {}: {e}", link.display())))?;
    Ok(Action::Created)
}

fn systemctl(args: &[&str]) -> std::io::Result<std::process::ExitStatus> {
    std::process::Command::new("systemctl")
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
}

fn opt<'a>(a: &'a [String], name: &str) -> Option<&'a String> {
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1))
}

pub fn run(a: &[String], f: Format) -> i32 {
    const USAGE: &str = "usage: pve-alias --id N [--remove] [--cluster C] [--root DIR] [--no-reload] [--format plain|json|json-pretty]";
    let Some(id) = opt(a, "--id").and_then(|s| s.parse::<u64>().ok()) else {
        return crate::usage_err(USAGE);
    };
    let cluster = opt(a, "--cluster").map_or("ceph", String::as_str);
    if !valid_cluster(cluster) {
        return crate::usage_err(&format!(
            "pve-alias: bad cluster name {cluster:?}: one path component, no `/`, `.`, `..` or NUL"
        ));
    }
    let root = opt(a, "--root").map_or_else(|| PathBuf::from("/"), PathBuf::from);
    let live = root == Path::new("/");
    let remove = a.iter().any(|x| x == "--remove");
    let classic_active = live
        && !remove
        && systemctl(&["--quiet", "is-active", &format!("ceph-osd@{id}")])
            .is_ok_and(|s| s.success())
        && !is_ours(&alias_path(&root, id), id);
    let act = match apply(&root, id, cluster, remove, classic_active) {
        Ok(x) => x,
        Err((c, m)) => {
            eprintln!("croit-flashstore-tool pve-alias: {m}");
            return c;
        }
    };
    if live
        && !a.iter().any(|x| x == "--no-reload")
        && matches!(act, Action::Created | Action::Removed)
        && !systemctl(&["daemon-reload"]).is_ok_and(|s| s.success())
    {
        eprintln!(
            "croit-flashstore-tool pve-alias: systemctl daemon-reload failed (the alias file is in place)"
        );
        return 1;
    }
    let path = alias_path(&root, id);
    if f.is_json() {
        println!(
            "{}",
            f.doc(&json!({"osd_id": id, "action": act.word(), "alias": path, "unit": ours(id)}))
        );
    } else {
        println!(
            "ceph-osd@{id}.service: {} ({} -> {})",
            act.word(),
            path.display(),
            ours(id)
        );
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pve-alias-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn osd_dir(r: &Path, id: u64) -> PathBuf {
        let d = r.join(format!("var/lib/ceph/osd/ceph-{id}"));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn create_is_a_relative_symlink_and_idempotent_and_removable() {
        let r = root("cycle");
        osd_dir(&r, 3);
        assert_eq!(apply(&r, 3, "ceph", false, false), Ok(Action::Created));
        let l = alias_path(&r, 3);
        assert_eq!(
            std::fs::read_link(&l).unwrap(),
            Path::new("croit-flashstore-osd@3.service")
        );
        assert_eq!(apply(&r, 3, "ceph", false, false), Ok(Action::Exists));
        assert_eq!(apply(&r, 3, "ceph", true, false), Ok(Action::Removed));
        assert!(l.symlink_metadata().is_err());
        assert_eq!(apply(&r, 3, "ceph", true, false), Ok(Action::Absent));
        std::fs::remove_dir_all(r).unwrap();
    }

    #[test]
    fn refuses_bluestore_by_type_file_and_by_block_link() {
        let r = root("blue");
        let d = osd_dir(&r, 1);
        std::fs::write(d.join("type"), "bluestore\n").unwrap();
        assert_eq!(apply(&r, 1, "ceph", false, false).unwrap_err().0, 3);
        std::fs::write(d.join("type"), "flashstore\n").unwrap();
        assert_eq!(apply(&r, 1, "ceph", false, false), Ok(Action::Created));
        let d2 = osd_dir(&r, 2);
        std::os::unix::fs::symlink("/dev/nonexistent", d2.join("block")).unwrap();
        assert_eq!(apply(&r, 2, "ceph", false, false).unwrap_err().0, 3);
        assert!(alias_path(&r, 2).symlink_metadata().is_err());
        std::fs::remove_dir_all(r).unwrap();
    }

    #[test]
    fn refuses_classic_active_enabled_missing_dir_and_foreign_file() {
        let r = root("refuse");
        osd_dir(&r, 4);
        assert_eq!(apply(&r, 4, "ceph", false, true).unwrap_err().0, 3);
        let w = r.join(UNIT_DIR).join("ceph-osd.target.wants");
        std::fs::create_dir_all(&w).unwrap();
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/ceph-osd@.service",
            w.join("ceph-osd@4.service"),
        )
        .unwrap();
        assert!(
            apply(&r, 4, "ceph", false, false)
                .unwrap_err()
                .1
                .contains("enabled")
        );
        // a wants link of another instance or another unit does not count
        assert_eq!(
            apply(&r, 5, "ceph", false, false).unwrap_err().0,
            3,
            "no OSD dir"
        );
        osd_dir(&r, 6);
        std::fs::write(alias_path(&r, 6), "[Unit]\n").unwrap();
        assert_eq!(apply(&r, 6, "ceph", false, false).unwrap_err().0, 3);
        assert_eq!(apply(&r, 6, "ceph", true, false).unwrap_err().0, 3);
        assert!(
            alias_path(&r, 6).is_file(),
            "a foreign file is never removed"
        );
        std::fs::remove_dir_all(r).unwrap();
    }

    #[test]
    fn cluster_selects_the_data_dir() {
        let r = root("cluster");
        std::fs::create_dir_all(r.join("var/lib/ceph/osd/lab-7")).unwrap();
        assert_eq!(apply(&r, 7, "ceph", false, false).unwrap_err().0, 3);
        assert_eq!(apply(&r, 7, "lab", false, false), Ok(Action::Created));
        std::fs::remove_dir_all(r).unwrap();
    }

    #[test]
    fn cluster_must_be_one_path_component() {
        for bad in ["", ".", "..", "a/b", "../x", "/ceph", "ceph/../x", "a\0b"] {
            assert!(!valid_cluster(bad), "{bad:?} must be refused");
        }
        for ok in ["ceph", "lab", "ceph-2", "a.b_c"] {
            assert!(valid_cluster(ok), "{ok:?} must be accepted");
        }
        // The usage error fires before any path is built or touched.
        let r = root("cluster-guard");
        osd_dir(&r, 4);
        let args: Vec<String> = [
            "--id",
            "4",
            "--root",
            r.to_str().unwrap(),
            "--cluster",
            "../../x",
        ]
        .iter()
        .map(|x| x.to_string())
        .collect();
        assert_eq!(run(&args, Format::Plain), 2);
        assert!(alias_path(&r, 4).symlink_metadata().is_err());
        std::fs::remove_dir_all(r).unwrap();
    }

    #[test]
    fn run_with_root_skips_systemctl_and_validates_usage() {
        let r = root("run");
        osd_dir(&r, 9);
        let args = |extra: &[&str]| -> Vec<String> {
            ["--id", "9", "--root", r.to_str().unwrap()]
                .iter()
                .chain(extra)
                .map(|s| s.to_string())
                .collect()
        };
        assert_eq!(run(&args(&[]), Format::Plain), 0);
        assert!(alias_path(&r, 9).symlink_metadata().is_ok());
        assert_eq!(run(&args(&["--remove"]), Format::Plain), 0);
        assert!(alias_path(&r, 9).symlink_metadata().is_err());
        assert_eq!(run(&["--root".into(), "x".into()], Format::Plain), 2);
        std::fs::remove_dir_all(r).unwrap();
    }
}
