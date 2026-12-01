// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Live mon gate for the lockbox read-back (doc/spec/sed-opal.md a.4, c.1 step 4): after `osd new` stored the OSD's
//! `dmcrypt_key` under `dm-crypt/osd/<uuid>/luks`, the tool must read it back as `client.osd-lockbox.<uuid>` - the
//! check `prepare --sed-opal` runs before it touches the drive. Needs a real classic mon; `lab/docker/mixed/
//! lockbox-live.sh` brings one up, runs `osd new`, proves the classic CLI (`ceph --name client.osd-lockbox.<uuid>
//! config-key get`) and then this test.
//!
//! Env: `MON_HOST` (e.g. `v2:<ip>:3300`), `FSID`, `UUID` (the osd uuid `osd new` was given), `LOCKBOX_KEY` (the
//! `cephx_lockbox_secret` as the keyring's base64 key text) and optionally `ADMIN_KEYRING` (the cluster's
//! `client.admin` keyring: when set, the admin read of the same config-key must return the same value).
//!
//! The read-back runs through the tool binary (the same `config-key get` `prepare` sends: `sed-key-export --stdout`
//! as the lockbox entity, `crate::lockbox::fetch_config_key`), so this is a black-box gate on the real mon.
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        panic!("{name} is not set: run lab/docker/mixed/lockbox-live.sh, which brings up the mon and sets it")
    })
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "croit-flashstore-tool-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write(path: &Path, text: &str) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

/// `sed-key-export --stdout` as `who`: the escrow's `dmcrypt_key`, or the tool's failure text.
fn export(conf: &Path, mon: &str, uuid: &str, who: &str, keyring: &Path) -> Result<String, String> {
    let o = Command::new(env!("CARGO_BIN_EXE_croit-flashstore-tool"))
        .args([
            "sed-key-export",
            "--stdout",
            "--id",
            "0",
            "--osd-uuid",
            uuid,
            "--name",
            who,
            "--keyring",
            keyring.to_str().unwrap(),
            "--mon-host",
            mon,
            "--conf",
            conf.to_str().unwrap(),
        ])
        .output()
        .map_err(|e| format!("running the tool: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "as {who}: exit {:?}: {}{}",
            o.status.code(),
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ));
    }
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout)
        .map_err(|e| format!("as {who}: unparsable escrow document: {e}"))?;
    doc["dmcrypt_key"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("as {who}: the escrow document carries no dmcrypt_key"))
}

/// T3 (doc/spec/sed-opal.md): `osd new` with a lockbox secret, then the same `config-key get` `prepare --sed-opal`
/// runs before it touches a drive, as `client.osd-lockbox.<uuid>` - it must return the key `osd new` stored.
#[test]
#[ignore = "T3: needs live mon (lab/docker/mixed/lockbox-live.sh)"]
fn lockbox_read_back_after_osd_new() {
    let mon = env("MON_HOST");
    let fsid = env("FSID");
    let uuid = env("UUID");
    let lockbox_key = env("LOCKBOX_KEY");
    let d = tmp("lockbox-live");
    let conf = d.join("ceph.conf");
    write(
        &conf,
        &format!("[global]\nfsid = {fsid}\nmon_host = {mon}\n"),
    );
    let who = format!("client.osd-lockbox.{uuid}");
    let keyring = d.join("lockbox.keyring");
    write(&keyring, &format!("[{who}]\n\tkey = {lockbox_key}\n"));

    // The admin read of the same config-key is the control: same mon, same command, a type-1 key (the lockbox
    // entity's key is type 2), so a failing lockbox read is told apart from a broken mon/command path.
    let admin = match std::env::var("ADMIN_KEYRING") {
        Ok(k) => Some(export(&conf, &mon, &uuid, "client.admin", Path::new(&k))),
        Err(_) => None,
    };
    let lockbox = export(&conf, &mon, &uuid, &who, &keyring);
    eprintln!("admin read: {admin:?}");
    eprintln!("lockbox read: {lockbox:?}");
    if let Some(Err(e)) = &admin {
        panic!("the admin read of the same key failed (mon/command path, not the lockbox): {e}");
    }
    let lockbox = lockbox.unwrap_or_else(|e| panic!("the lockbox read-back failed: {e}"));

    // The mon value is the 128-byte base64 dm-crypt key `osd new` stored (ceph-volume's format, 172 chars).
    assert_eq!(lockbox.len(), 172, "not a 128-byte base64 key");
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&lockbox)
        .expect("the read-back value is not base64");
    assert_eq!(raw.len(), 128, "not a 128-byte dm-crypt key");

    if let Some(Ok(a)) = admin {
        assert_eq!(a, lockbox, "the lockbox reads a different key than admin");
    }
    let _ = std::fs::remove_dir_all(&d);
}
