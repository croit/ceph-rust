// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Opal key escrow (doc/spec/sed-opal.md c.7): `sed-key-export`, `sed-key-import`, `sed-key-check`.
//!
//! The mon config-key `dm-crypt/osd/<uuid>/luks` is the only copy of an Opal OSD's `dmcrypt_key`; losing it loses the
//! drive's data. These commands put a second copy under the operator's control and bring it back:
//!
//! - `sed-key-export` writes an escrow document ([`Escrow`], `croit-flashstore-sed-key/1`): osd id + uuid, cluster
//!   fsid, config-key name, drive identity, the key, its non-secret check value and a SHA-256 checksum over all of it.
//!   File mode 0600, created exclusively; stdout only with an explicit `--stdout`. The key is never logged.
//! - `sed-key-import` verifies a document (checksum, check value, key format, osd id / fsid / osd uuid against the
//!   conf, the marker and the osdmap) and restores the custody chain: the config-key (set when absent, kept when equal,
//!   refused when different), the lockbox entity (added when absent), the local `lockbox.keyring`, then proves the
//!   result with a lockbox read-back. A missing rootfs marker is recreated with the layers the OSD actually carries -
//!   the store's plaintext superblock for XTS, the drive's Locking state for Opal - after the escrowed key proved itself
//!   against each of them (the store's key id, and for Opal one read-only Admin1 session).
//! - `sed-key-check` proves the key without changing anything: against the store's key id for an OSD that carries only
//!   the store layer (one read-only device open, no drive ioctl), or against the drive for the Opal layer (one read-only
//!   Admin1 session). The key check value is compared with the marker first, so a known-wrong key never reaches the
//!   store or the drive.
//!
//! None of the three is behind `flashstore_sed_opal_enable`: export and check are read-only, and import only restores
//! mon custody and local unlock files (it never changes the drive); all three are needed most when something is broken.

use crate::lockbox::{Secret, entity, key_name, read_secret_file};
use crate::sed::{Encryption, LAYER_OPAL, LAYER_XTS, Marker};
use sedopal::{LrStatus, SedDevice, SedError, derive_pins, key_check};
use std::fmt;
use std::io::Write as _;
use std::path::Path;
use zeroize::Zeroizing;

/// The escrow document format tag.
pub const FORMAT: &str = "croit-flashstore-sed-key/1";

/// The drive identity recorded in an escrow document (from the rootfs marker; empty when exported without one).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Drive {
    pub serial: String,
    pub model: String,
    pub firmware: String,
}

/// An escrow document. `Debug` is redacted through [`Secret`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Escrow {
    pub format: String,
    pub osd_id: i64,
    pub osd_uuid: String,
    pub cluster_fsid: String,
    pub config_key: String,
    pub drive: Drive,
    pub dmcrypt_key: Secret,
    pub key_check: String,
    pub checksum: String,
}

/// Why an escrow command failed: refused (exit 3, an operator must look) or failed (exit 1, a re-run may succeed).
#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    Refused(String),
    Failed(String),
}

impl KeyError {
    pub fn exit_code(&self) -> i32 {
        match self {
            KeyError::Refused(_) => 3,
            KeyError::Failed(_) => 1,
        }
    }
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::Refused(m) => write!(f, "refused: {m}"),
            KeyError::Failed(m) => f.write_str(m),
        }
    }
}

fn refused(m: impl Into<String>) -> KeyError {
    KeyError::Refused(m.into())
}
fn failed(m: impl Into<String>) -> KeyError {
    KeyError::Failed(m.into())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Escrow {
    /// The root secret in a verified escrow document for an offline device.
    pub(crate) fn offline_root_secret(
        &self,
        sb: &store::layout::Superblock,
        dir: Option<&osddir::OsdDir>,
    ) -> Result<store::encrypt::RootSecret, KeyError> {
        if self.osd_uuid != denc::types::Uuid(sb.osd_fsid).to_string()
            || (sb.osd_id != -1 && self.osd_id != i64::from(sb.osd_id))
            || (sb.cluster_fsid != [0; 16]
                && self.cluster_fsid != denc::types::Uuid(sb.cluster_fsid).to_string())
            || dir.is_some_and(|d| self.osd_id != d.whoami || self.cluster_fsid != d.cluster_fsid)
        {
            return Err(refused("escrow identity disagrees with the selected store"));
        }
        osd::lockbox::root_secret_from_dmcrypt_key(self.dmcrypt_key.expose().as_bytes())
            .map_err(|e| refused(format!("invalid escrow store key: {e}")))
    }

    /// Build a document for `key`, refusing a key that does not match the marker's check value (exporting a key the
    /// drive does not use would be a false backup).
    pub fn new(
        osd_id: i64,
        osd_uuid: &str,
        cluster_fsid: &str,
        marker: Option<&Marker>,
        key: Secret,
    ) -> Result<Self, KeyError> {
        derive_pins(key.expose())
            .map_err(|e| refused(format!("the mon value is not an Opal key: {e}")))?;
        let kc = key_check(key.expose()).map_err(|e| refused(e.to_string()))?;
        if let Some(want) = marker.and_then(|m| m.key_check.as_ref())
            && want != &kc
        {
            return Err(refused(format!(
                "the mon key of {osd_uuid} does not match the OSD marker's key check ({want}, mon {kc}): not exporting \
                 a key this drive does not use"
            )));
        }
        let drive = marker
            .map(|m| Drive {
                serial: m.serial.clone(),
                model: m.model.clone(),
                firmware: m.firmware.clone(),
            })
            .unwrap_or_default();
        let mut e = Escrow {
            format: FORMAT.into(),
            osd_id,
            osd_uuid: osd_uuid.into(),
            cluster_fsid: cluster_fsid.into(),
            config_key: key_name(osd_uuid),
            drive,
            dmcrypt_key: key,
            key_check: kc,
            checksum: String::new(),
        };
        e.checksum = e.compute_checksum();
        Ok(e)
    }

    /// `sha256:<hex>` over the newline-joined fields, in a fixed order (the key included, so any edit is detected).
    fn compute_checksum(&self) -> String {
        let fields = [
            self.format.as_str(),
            &self.osd_id.to_string(),
            &self.osd_uuid,
            &self.cluster_fsid,
            &self.config_key,
            &self.drive.serial,
            &self.drive.model,
            &self.drive.firmware,
            self.dmcrypt_key.expose(),
            &self.key_check,
        ];
        let mut buf = Zeroizing::new(String::with_capacity(
            fields.iter().map(|f| f.len() + 1).sum(),
        ));
        for f in fields {
            buf.push_str(f);
            buf.push('\n');
        }
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, buf.as_bytes());
        format!("sha256:{}", hex(d.as_ref()))
    }

    /// Verify a document read back: format, checksum, key format, check value, config-key name.
    pub fn verify(&self) -> Result<(), KeyError> {
        if self.format != FORMAT {
            return Err(refused(format!(
                "escrow format {:?} is not {FORMAT}",
                self.format
            )));
        }
        if self.checksum != self.compute_checksum() {
            return Err(refused(
                "escrow checksum mismatch: the file was altered or damaged",
            ));
        }
        derive_pins(self.dmcrypt_key.expose())
            .map_err(|e| refused(format!("escrow key is not an Opal key: {e}")))?;
        if key_check(self.dmcrypt_key.expose()).map_err(|e| refused(e.to_string()))?
            != self.key_check
        {
            return Err(refused("escrow key check mismatch"));
        }
        if self.config_key != key_name(&self.osd_uuid) {
            return Err(refused(format!(
                "escrow config-key {:?} does not belong to osd uuid {}",
                self.config_key, self.osd_uuid
            )));
        }
        Ok(())
    }

    /// The document as pretty JSON in a zeroizing buffer (pre-reserved: no reallocation copies).
    pub fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let mut out = Zeroizing::new(Vec::with_capacity(8192));
        serde_json::to_writer_pretty(&mut *out, self).map_err(|e| failed(e.to_string()))?;
        out.push(b'\n');
        Ok(out)
    }
}

/// Write an escrow file: created exclusively (an existing file is refused, never overwritten), mode 0600, fsynced
/// together with its directory.
pub fn write_escrow_file(path: &Path, doc: &[u8]) -> Result<(), KeyError> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => refused(format!(
            "{} exists: never overwriting an escrow file; pick a new name",
            path.display()
        )),
        _ => failed(format!("{}: {e}", path.display())),
    })?;
    f.write_all(doc)
        .and_then(|()| f.sync_all())
        .map_err(|e| failed(format!("{}: {e}", path.display())))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| failed(format!("{}: {e}", parent.display())))
}

/// Read and verify an escrow file.
pub fn read_escrow_file(path: &Path) -> Result<Escrow, KeyError> {
    let text = read_secret_file(path).map_err(|e| failed(format!("{}: {e}", path.display())))?;
    let e: Escrow = serde_json::from_str(&text)
        .map_err(|e| refused(format!("{}: not an escrow document: {e}", path.display())))?;
    e.verify()?;
    Ok(e)
}

/// The lockbox entity's mon caps, as `osd new` creates them (spec a.4).
pub fn lockbox_caps(uuid: &str) -> String {
    format!(
        "allow command \"config-key get\" with key=\"{}\"",
        key_name(uuid)
    )
}

/// The admin-side mon operations of an import (abstracted for tests). Each call is one bounded mon session.
pub trait KeyAdmin {
    /// The osdmap uuid of `osd.<id>`; `None` = no such OSD.
    fn osd_uuid(&mut self, id: i64) -> Result<Option<String>, KeyError>;
    /// `config-key get`; `None` = absent.
    fn config_key_get(&mut self, key: &str) -> Result<Option<Secret>, KeyError>;
    /// `config-key set` (the value travels in the command payload, never in the command text).
    fn config_key_set(&mut self, key: &str, value: &Secret) -> Result<(), KeyError>;
    /// The cephx secret of `entity`; `None` = no such entity.
    fn auth_get_key(&mut self, entity: &str) -> Result<Option<Secret>, KeyError>;
    /// `auth add` of `entity` with `secret` (as a keyring in the payload) and the mon `caps`.
    fn auth_add(&mut self, entity: &str, secret: &Secret, mon_caps: &str) -> Result<(), KeyError>;
    /// The read-back proof: `config-key get` as `client.osd-lockbox.<uuid>` with `lockbox_secret`, in its own session
    /// (exactly what `sed-unlock` will do); `None` = no key.
    fn lockbox_get(
        &mut self,
        uuid: &str,
        lockbox_secret: &Secret,
    ) -> Result<Option<Secret>, KeyError>;
}

/// What an import changed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ImportReport {
    /// `set` (the mon had none) or `kept` (already equal).
    pub config_key: &'static str,
    /// `added` or `kept`.
    pub lockbox_entity: &'static str,
    /// `written` or `kept`.
    pub local_keyring: &'static str,
}

/// The inputs of [`import_key`] that identify the target.
pub struct ImportTarget<'a> {
    pub dir: &'a Path,
    pub osd_id: i64,
    /// The configured cluster fsid.
    pub cluster_fsid: &'a str,
    /// The OSD's rootfs marker, if the dir still has one.
    pub marker: Option<&'a Marker>,
}

/// Restore the custody chain of `esc` (already [`Escrow::verify`]-ed) and prove it with a lockbox read-back. Refuses
/// (changing nothing) on an osd id / fsid / osd uuid mismatch (conf, marker, osdmap) and on a different key already in
/// the mon. Order: identity checks -> config-key -> lockbox entity (local keyring written before `auth add`, so a crash
/// never leaves an entity whose key exists nowhere locally) -> local keyring -> lockbox read-back.
pub fn import_key(
    t: &ImportTarget<'_>,
    esc: &Escrow,
    admin: &mut dyn KeyAdmin,
) -> Result<ImportReport, KeyError> {
    let uuid = esc.osd_uuid.as_str();
    if esc.osd_id != t.osd_id {
        return Err(refused(format!(
            "escrow file is for osd.{}, not osd.{}",
            esc.osd_id, t.osd_id
        )));
    }
    if esc.cluster_fsid != t.cluster_fsid {
        return Err(refused(format!(
            "escrow file is for cluster {}, the configured fsid is {}",
            esc.cluster_fsid, t.cluster_fsid
        )));
    }
    if let Some(m) = t.marker {
        if m.osd_fsid != uuid {
            return Err(refused(format!(
                "escrow file is for osd uuid {uuid}, the OSD marker says {}",
                m.osd_fsid
            )));
        }
        if let Some(kc) = &m.key_check
            && kc != &esc.key_check
        {
            return Err(refused(format!(
                "escrow key check {} does not match the OSD marker's {kc}: a different key",
                esc.key_check
            )));
        }
    }
    match admin.osd_uuid(t.osd_id)? {
        Some(u) if u == uuid => {}
        Some(u) => {
            return Err(refused(format!(
                "osd.{} in the osdmap has uuid {u}, the escrow file says {uuid}",
                t.osd_id
            )));
        }
        None => {
            return Err(refused(format!(
                "osd.{} is not in the osdmap: restore the osdmap first (the key belongs to osd uuid {uuid})",
                t.osd_id
            )));
        }
    }

    let config_key = match admin.config_key_get(&esc.config_key)? {
        None => {
            admin.config_key_set(&esc.config_key, &esc.dmcrypt_key)?;
            "set"
        }
        Some(k) if k == esc.dmcrypt_key => "kept",
        Some(_) => {
            return Err(refused(format!(
                "the mon already holds a different key under {}: not overwriting it (inspect it first)",
                esc.config_key
            )));
        }
    };

    let who = entity(uuid);
    let local = match crate::sed::read_lockbox_secret(t.dir, uuid) {
        Ok(s) => Some(s),
        Err(_) if !crate::sed::lockbox_path(t.dir).exists() => None,
        Err(e) => return Err(failed(e)),
    };
    let write_local = |s: &Secret| -> Result<(), KeyError> {
        std::fs::create_dir_all(t.dir).map_err(|e| failed(format!("{}: {e}", t.dir.display())))?;
        crate::sed::write_secret(
            &crate::sed::lockbox_path(t.dir),
            crate::lockbox::keyring_text(uuid, s.expose()).as_bytes(),
        )
        .map_err(failed)
    };
    let (lockbox_entity, secret, local_keyring) = match admin.auth_get_key(&who)? {
        Some(mon_secret) => {
            if local.as_ref() == Some(&mon_secret) {
                ("kept", mon_secret, "kept")
            } else {
                write_local(&mon_secret)?;
                ("kept", mon_secret, "written")
            }
        }
        None => {
            let (s, w) = match local {
                Some(s) => (s, "kept"),
                None => {
                    let k = cephx::CryptoKey::generate(
                        cephx::KeyType::Aes256Krb5,
                        cephx::UTime::new(denc::types::Time::now_secs() as u32, 0),
                    )
                    .map_err(|e| failed(format!("lockbox key generation: {e:?}")))?;
                    let s = crate::lockbox::key_secret(&k).map_err(failed)?;
                    write_local(&s)?;
                    (s, "written")
                }
            };
            admin.auth_add(&who, &s, &lockbox_caps(uuid))?;
            ("added", s, w)
        }
    };

    match admin.lockbox_get(uuid, &secret)? {
        Some(k) if k == esc.dmcrypt_key => Ok(ImportReport {
            config_key,
            lockbox_entity,
            local_keyring,
        }),
        Some(_) => Err(refused(
            "lockbox read-back returned a different key than the one imported",
        )),
        None => Err(failed(format!(
            "lockbox read-back as {who} found no key (check the entity's caps)"
        ))),
    }
}

/// `sed-key-check`'s drive half: compare the key's check value with the marker's (a known-wrong key never reaches the
/// drive), then one read-only Admin1 session ([`sedopal::verify`]). Changes nothing on the drive; a rejected PIN is
/// a refusal (one TryLimit count, never retried).
pub fn check_key<D: SedDevice>(
    dev: &mut D,
    marker: &Marker,
    key: &Secret,
) -> Result<LrStatus, KeyError> {
    check_key_check(dev, marker.key_check.as_deref(), key)
}

/// [`check_key`] against a bare key check value: an escrow import proves its key before it knows which layers the store
/// has, so it has no marker to hand (the check value is the escrow document's).
fn check_key_check<D: SedDevice>(
    dev: &mut D,
    want: Option<&str>,
    key: &Secret,
) -> Result<LrStatus, KeyError> {
    let kc = key_check(key.expose()).map_err(|e| refused(e.to_string()))?;
    if let Some(want) = want
        && want != kc.as_str()
    {
        return Err(refused(format!(
            "the key's check value {kc} does not match the OSD marker's {want}: not trying it against the drive"
        )));
    }
    let pins = derive_pins(key.expose()).map_err(|e| refused(e.to_string()))?;
    sedopal::verify(dev, &pins).map_err(|e| match e {
        SedError::AuthFailed => refused(format!(
            "the drive rejected the PIN derived from this key ({e}): the key does NOT open this drive"
        )),
        SedError::LockedOut => refused(format!(
            "{e}: earlier failed attempts used up the try limit and the drive refuses every Admin1 session, the right \
             key too, so this proves nothing about the key; power-cycle the drive (resets the try counter) and check \
             again"
        )),
        e => failed(format!("sed-opal: {e}")),
    })
}

// ---------------------------------------------------------------- production mon side

/// The production [`KeyAdmin`]: one bounded mon session per call as the admin entity; the read-back as the lockbox.
pub struct RealKeyAdmin<'a> {
    pub mon_host: &'a str,
    pub cluster_fsid: denc::types::Uuid,
    pub who: &'a str,
    pub key: cephx::CryptoKey,
}

/// One entry of an `auth get` JSON reply (only the key is read; it stays a [`Secret`]).
#[derive(serde::Deserialize)]
struct AuthEntry {
    key: Secret,
}

impl RealKeyAdmin<'_> {
    fn cmd(
        &self,
        cmd: &str,
        payload: &[u8],
        what: &str,
    ) -> Result<crate::lockbox::Reply, KeyError> {
        crate::lockbox::mon_command(
            &crate::lockbox::MonAs {
                mon_host: self.mon_host,
                cluster_fsid: self.cluster_fsid,
                who: self.who,
                key: &self.key,
                timeout: crate::lockbox::MON_TIMEOUT,
            },
            cmd,
            payload,
            what,
        )
        .map_err(|e| failed(format!("{what} as {}: {e}", self.who)))
    }
}

fn answered(rep: &crate::lockbox::Reply, what: &str) -> Result<(), KeyError> {
    if rep.r == 0 {
        Ok(())
    } else {
        Err(failed(format!("{what} failed: r={} {}", rep.r, rep.rs)))
    }
}

impl KeyAdmin for RealKeyAdmin<'_> {
    fn osd_uuid(&mut self, id: i64) -> Result<Option<String>, KeyError> {
        let rep = self.cmd(r#"{"prefix":"osd dump","format":"json"}"#, &[], "osd dump")?;
        answered(&rep, "osd dump")?;
        let v: serde_json::Value = serde_json::from_slice(&rep.data)
            .map_err(|e| failed(format!("osd dump: unparsable reply: {e}")))?;
        Ok(v["osds"]
            .as_array()
            .and_then(|a| a.iter().find(|o| o["osd"].as_i64() == Some(id)))
            .and_then(|o| o["uuid"].as_str())
            .map(str::to_owned))
    }
    fn config_key_get(&mut self, key: &str) -> Result<Option<Secret>, KeyError> {
        let cmd = serde_json::json!({"prefix": "config-key get", "key": key}).to_string();
        let rep = self.cmd(&cmd, &[], "config-key get")?;
        match crate::lockbox::classify_reply(rep.r, &rep.rs, &rep.data) {
            Ok(s) => Ok(Some(s)),
            Err(crate::lockbox::FetchError::NotFound) => Ok(None),
            Err(e) => Err(failed(e.to_string())),
        }
    }
    fn config_key_set(&mut self, key: &str, value: &Secret) -> Result<(), KeyError> {
        // The value travels as the command payload (`ceph config-key set KEY -i FILE`), never in the command text.
        let cmd = serde_json::json!({"prefix": "config-key set", "key": key}).to_string();
        let rep = self.cmd(&cmd, value.expose().as_bytes(), "config-key set")?;
        answered(&rep, "config-key set")
    }
    fn auth_get_key(&mut self, entity: &str) -> Result<Option<Secret>, KeyError> {
        let cmd = serde_json::json!({"prefix": "auth get", "entity": entity, "format": "json"})
            .to_string();
        let rep = self.cmd(&cmd, &[], "auth get")?;
        if rep.r == -crate::lockbox::ENOENT {
            return Ok(None);
        }
        answered(&rep, "auth get")?;
        let entries: Vec<AuthEntry> = serde_json::from_slice(&rep.data)
            .map_err(|e| failed(format!("auth get: unparsable reply: {e}")))?;
        Ok(entries.into_iter().next().map(|e| e.key))
    }
    fn auth_add(&mut self, entity: &str, secret: &Secret, mon_caps: &str) -> Result<(), KeyError> {
        // The key travels as a keyring in the payload (`ceph auth add ENTITY -i KEYRING`), the caps in the command.
        let cmd =
            serde_json::json!({"prefix": "auth add", "entity": entity, "caps": ["mon", mon_caps]})
                .to_string();
        let kr = crate::lockbox::entity_keyring_text(entity, secret.expose());
        let rep = self.cmd(&cmd, kr.as_bytes(), "auth add")?;
        answered(&rep, "auth add")
    }
    fn lockbox_get(
        &mut self,
        uuid: &str,
        lockbox_secret: &Secret,
    ) -> Result<Option<Secret>, KeyError> {
        let key = crate::lockbox::key_from_keyring(
            &crate::lockbox::keyring_text(uuid, lockbox_secret.expose()),
            uuid,
        )
        .map_err(|e| failed(e.to_string()))?;
        match crate::lockbox::fetch_dmcrypt_key(
            self.mon_host,
            self.cluster_fsid,
            uuid,
            &key,
            crate::lockbox::MON_TIMEOUT,
        ) {
            Ok(k) => Ok(Some(k)),
            Err(crate::lockbox::FetchError::NotFound) => Ok(None),
            Err(e) => Err(failed(format!(
                "lockbox read-back as {}: {e}",
                entity(uuid)
            ))),
        }
    }
}

/// The cephx key of `who` from the keyring file at `path`.
fn load_entity_key(path: &str, who: &str) -> Result<cephx::CryptoKey, KeyError> {
    let text = read_secret_file(Path::new(path)).map_err(|e| refused(format!("{path}: {e}")))?;
    let kr =
        cephx::keyring::Keyring::parse(&text).map_err(|e| refused(format!("{path}: {e:?}")))?;
    kr.get(who)
        .and_then(|e| e.key.clone())
        .ok_or_else(|| refused(format!("{path} has no key for {who}")))
}

// ---------------------------------------------------------------- CLI

use crate::sed_cli::{SYSFS, out, refuse};
use crate::{arg, flag, usage_err};
use outfmt::Format;

const USAGE_COMMON: &str = "[--cluster C] [--conf F] [--mon-host H] [--data-dir D | --osd-data-root R] \
                            [--format plain|json|json-pretty]";

/// What every escrow command resolves first: the OSD dir, its marker and the mon coordinates.
struct Ctx {
    id: i64,
    cl: String,
    opts: std::collections::BTreeMap<String, String>,
    dir: std::path::PathBuf,
    marker: Option<Marker>,
    mon_host: String,
    fsid: denc::types::Uuid,
}

fn ctx(a: &[String], usage: &str) -> Result<Ctx, i32> {
    let Some(id) = arg(a, "--id").and_then(|s| s.parse::<i64>().ok()) else {
        return Err(usage_err(usage));
    };
    let cl = osddir::cluster_from_args(a).map_err(|e| usage_err(&e))?;
    let conf = crate::devopen::optional_conf(a, &cl).map_err(|e| refuse(&e))?;
    let opts = conf.for_osd(id);
    let dir = crate::sed_cli::osd_dir(a, &opts, &cl, id);
    let marker = crate::sed::read_marker(&dir).map_err(|e| refuse(&e))?;
    let Some(mon_host) = arg(a, "--mon-host").or_else(|| conf.mon_host(Some(id))) else {
        return Err(usage_err(
            "no mon_host: --mon-host or mon_host in the conf file",
        ));
    };
    let fsid = crate::mkfs::configured_fsid(&conf, Some(id)).map_err(|e| refuse(&e))?;
    if fsid == denc::types::Uuid::default() {
        return Err(refuse(
            "no fsid in the conf: the escrow is bound to the cluster fsid",
        ));
    }
    Ok(Ctx {
        id,
        cl,
        opts,
        dir,
        marker,
        mon_host,
        fsid,
    })
}

fn fail(e: &KeyError) -> i32 {
    eprintln!("croit-flashstore-tool: {e}");
    e.exit_code()
}

/// The admin entity + key of `--name` (default `client.admin`) / `--keyring` (default `/etc/ceph/<cluster>.<name>.keyring`).
fn admin_key(a: &[String], cl: &str) -> Result<(String, cephx::CryptoKey), KeyError> {
    let who = arg(a, "--name").unwrap_or_else(|| "client.admin".into());
    let path = arg(a, "--keyring").unwrap_or_else(|| format!("/etc/ceph/{cl}.{who}.keyring"));
    let key = load_entity_key(&path, &who)?;
    Ok((who, key))
}

/// `sed-key-export --id N (--out FILE | --stdout) [--osd-uuid U] [--name E --keyring F]`.
pub fn export(a: &[String], f: Format) -> i32 {
    let usage = format!(
        "usage: croit-flashstore-tool sed-key-export --id N (--out FILE | --stdout) [--osd-uuid U] \
         [--name ENTITY] [--keyring F] {USAGE_COMMON}\n  (escrow the OSD's Opal key: the file is created 0600 and never \
         overwritten; the key goes to stdout only with --stdout; read as the lockbox entity, or as --name/--keyring; \
         exit 0 ok, 2 usage, 3 refused, 1 failure)"
    );
    let c = match ctx(a, &usage) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let to_stdout = flag(a, "--stdout");
    let path = arg(a, "--out").filter(|p| !p.is_empty());
    match (to_stdout, &path) {
        (true, Some(_)) => return usage_err("sed-key-export: --out and --stdout are exclusive"),
        (false, None) => {
            return usage_err(
                "sed-key-export: --out FILE or --stdout is required (the key is never printed by default)",
            );
        }
        _ => {}
    }
    let uuid = match (
        c.marker.as_ref().map(|m| m.osd_fsid.clone()),
        arg(a, "--osd-uuid"),
    ) {
        (Some(m), Some(u)) if m != u => {
            return refuse(&format!(
                "--osd-uuid {u} does not match the OSD marker ({m})"
            ));
        }
        (Some(m), _) => m,
        (None, Some(u)) => u,
        (None, None) => {
            return refuse(&format!(
                "no sed-opal marker in {}: pass --osd-uuid U (and --name/--keyring if the lockbox keyring is gone too)",
                c.dir.display()
            ));
        }
    };
    let admin = arg(a, "--name").is_some() || arg(a, "--keyring").is_some();
    let (who, key) = if admin {
        match admin_key(a, &c.cl) {
            Ok(x) => x,
            Err(e) => return fail(&e),
        }
    } else {
        let lockbox = match crate::sed::read_lockbox_secret(&c.dir, &uuid) {
            Ok(s) => s,
            Err(e) => {
                return refuse(&format!(
                    "{e} (without the lockbox keyring, export as an admin: --name client.admin --keyring F)"
                ));
            }
        };
        match crate::lockbox::key_from_keyring(
            &crate::lockbox::keyring_text(&uuid, lockbox.expose()),
            &uuid,
        ) {
            Ok(k) => (entity(&uuid), k),
            Err(e) => return refuse(&e.to_string()),
        }
    };
    let fetched = crate::lockbox::fetch_config_key(
        &crate::lockbox::MonAs {
            mon_host: &c.mon_host,
            cluster_fsid: c.fsid,
            who: &who,
            key: &key,
            timeout: crate::lockbox::MON_TIMEOUT,
        },
        &key_name(&uuid),
    );
    let dmcrypt = match fetched {
        Ok(k) => k,
        Err(crate::lockbox::FetchError::NotFound) => {
            return refuse(&format!(
                "the mon has no key under {}: nothing to export",
                key_name(&uuid)
            ));
        }
        Err(e) => {
            eprintln!("croit-flashstore-tool: sed-key-export: {e}");
            return 1;
        }
    };
    let esc = match Escrow::new(c.id, &uuid, &c.fsid.to_string(), c.marker.as_ref(), dmcrypt) {
        Ok(e) => e,
        Err(e) => return fail(&e),
    };
    let doc = match esc.to_json() {
        Ok(d) => d,
        Err(e) => return fail(&e),
    };
    if to_stdout {
        let mut so = std::io::stdout().lock();
        if let Err(e) = so.write_all(&doc).and_then(|()| so.flush()) {
            eprintln!("croit-flashstore-tool: sed-key-export: stdout: {e}");
            return 1;
        }
        eprintln!(
            "osd.{}: key exported to stdout (key check {}); store it offline, it opens the drive",
            c.id, esc.key_check
        );
        return 0;
    }
    let path = path.unwrap_or_default();
    if let Err(e) = write_escrow_file(Path::new(&path), &doc) {
        return fail(&e);
    }
    let v = serde_json::json!({"osd_id": c.id, "osd_uuid": uuid, "cluster_fsid": c.fsid.to_string(),
        "file": path, "key_check": esc.key_check, "status": "exported"});
    out(f, &v, || {
        format!(
            "osd.{}: key escrowed to {path} (mode 0600, key check {}); store it offline, it opens the drive",
            c.id, esc.key_check
        )
    });
    0
}

/// `sed-key-import --id N --in FILE [--name E --keyring F]`.
pub fn import(a: &[String], f: Format) -> i32 {
    let usage = format!(
        "usage: croit-flashstore-tool sed-key-import --id N --in FILE [--name ENTITY] [--keyring F] {USAGE_COMMON}\n  \
         (restore an escrowed Opal key: verifies the file, refuses on an osd id/uuid/fsid mismatch or a different key \
         in the mon, restores the config-key and the lockbox entity as --name (default client.admin), writes the \
         local lockbox keyring, proves it by a lockbox read-back, and recreates a missing OSD marker with the layers the \
         store and the drive prove, after the key authenticated against each of them; exit 0 ok, 2 usage, 3 refused, 1 \
         failure)"
    );
    let c = match ctx(a, &usage) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let Some(input) = arg(a, "--in").filter(|p| !p.is_empty()) else {
        return usage_err(&usage);
    };
    let esc = match read_escrow_file(Path::new(&input)) {
        Ok(e) => e,
        Err(e) => return fail(&e),
    };
    let (who, key) = match admin_key(a, &c.cl) {
        Ok(x) => x,
        Err(e) => return fail(&e),
    };
    let mut admin = RealKeyAdmin {
        mon_host: &c.mon_host,
        cluster_fsid: c.fsid,
        who: &who,
        key,
    };
    let fsid = c.fsid.to_string();
    let target = ImportTarget {
        dir: &c.dir,
        osd_id: c.id,
        cluster_fsid: &fsid,
        marker: c.marker.as_ref(),
    };
    let report = match import_key(&target, &esc, &mut admin) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let marker = if c.marker.is_none() {
        match recreate_marker(&c, &esc) {
            Ok(()) => "created",
            Err(e) => {
                eprintln!(
                    "croit-flashstore-tool: the mon custody is restored, but the OSD marker was not recreated: {e}"
                );
                return e.exit_code();
            }
        }
    } else {
        "kept"
    };
    let v = serde_json::json!({"osd_id": c.id, "osd_uuid": esc.osd_uuid, "key_check": esc.key_check,
        "config_key": report.config_key, "lockbox_entity": report.lockbox_entity,
        "local_keyring": report.local_keyring, "marker": marker, "status": "imported"});
    out(f, &v, || {
        format!(
            "osd.{}: key restored (config-key {}, lockbox entity {}, local keyring {}, marker {}); verified by a \
             lockbox read-back",
            c.id, report.config_key, report.lockbox_entity, report.local_keyring, marker
        )
    });
    0
}

/// The drive identity of the Opal layer, as the nvme-bound controller reports it (sysfs). Owned, so it outlives the
/// sessions of a recovery.
struct DriveId {
    serial: String,
    model: String,
    firmware: String,
}

/// The escrowed drive must be the configured one: a different serial is refused before the drive is touched (a foreign
/// drive starts one TryLimit count otherwise).
fn check_escrow_drive(esc: &Escrow, drive: &DriveId, dev_spec: &str) -> Result<(), KeyError> {
    if !esc.drive.serial.is_empty() && esc.drive.serial != drive.serial {
        return Err(refused(format!(
            "flashstore_dev {dev_spec} has serial {:?}, the escrow file was taken from {:?}",
            drive.serial, esc.drive.serial
        )));
    }
    Ok(())
}

/// What a marker recovery needs from the device, so its required order - probe, prove the escrowed key, read the store,
/// unlock only a locked range, read the store again - is one testable sequence over `FakeDrive` without hardware.
trait RecoverDevice {
    /// The drive's unauthenticated `LockingEnabled` flag (`None` = not probeable).
    fn locking(&mut self) -> Option<bool>;
    /// The nvme-bound controller's identity (the sed-opal ioctls run on its namespace block node).
    fn drive(&mut self) -> Result<DriveId, KeyError>;
    /// One read-only Admin1 session: the key check value is compared first, then the range state is read.
    fn prove(&mut self, key_check: Option<&str>, key: &Secret) -> Result<LrStatus, KeyError>;
    /// The unlock path of `sed-unlock`/activate ([`crate::sed::unlock_with`]).
    fn unlock(&mut self, key: &Secret) -> Result<(), KeyError>;
    /// The store's plaintext superblock head.
    fn store_head(&mut self) -> Result<store::layout::Superblock, KeyError>;
}

/// The production device behind `flashstore_dev` (root-owned conf). Every call opens what it needs and closes it again:
/// the sed-opal namespace node and the store device are the same device, and an exclusive open held across another one
/// would refuse.
struct RealDevice<'a> {
    dev_spec: &'a str,
}

/// The nvme-bound controller of `dev_spec` (its namespace block node carries the sed-opal ioctls, spec b), or the
/// refusal naming its driver. The tool never rebinds: an Opal OSD is kernel-bound (`prepare` refuses `--sed-opal` for
/// an `spdk:` device) and `sed-key-check` refuses the same way.
fn controller(dev_spec: &str) -> Result<crate::sed_cli::Controller, KeyError> {
    let ctl = crate::sed_cli::resolve_controller_at(Path::new(SYSFS), dev_spec).map_err(refused)?;
    crate::sed_cli::require_nvme(&ctl, dev_spec).map_err(|(_, m)| refused(m))?;
    Ok(ctl)
}

impl RecoverDevice for RealDevice<'_> {
    fn locking(&mut self) -> Option<bool> {
        crate::sed::probe_locking(self.dev_spec)
    }

    fn drive(&mut self) -> Result<DriveId, KeyError> {
        let ctl = controller(self.dev_spec)?;
        Ok(DriveId {
            serial: ctl.serial,
            model: ctl.model,
            firmware: ctl.firmware,
        })
    }

    fn prove(&mut self, key_check: Option<&str>, key: &Secret) -> Result<LrStatus, KeyError> {
        let node = controller(self.dev_spec)?.node;
        let mut dev = crate::sed_cli::open_node(&node).map_err(|_| failed("open failed"))?;
        check_key_check(&mut dev, key_check, key)
    }

    fn unlock(&mut self, key: &Secret) -> Result<(), KeyError> {
        let node = controller(self.dev_spec)?.node;
        let mut dev = crate::sed_cli::open_node(&node).map_err(|_| failed("open failed"))?;
        let pins = derive_pins(key.expose()).map_err(|e| refused(e.to_string()))?;
        crate::sed::unlock_with(&mut dev, &pins).map_err(|e| match crate::sed::unlock_exit(&e) {
            3 => refused(format!("{e}")),
            _ => failed(format!("{e}")),
        })
    }

    fn store_head(&mut self) -> Result<store::layout::Superblock, KeyError> {
        store_head(self.dev_spec)
    }
}

/// The store's plaintext superblock head on `dev_spec`: blocks 0 and 1 are the only plaintext of an encrypted store
/// (adr 0763 point 4), so the store (XTS) layer is readable without a key. `Err` when the device is absent, holds no
/// store or cannot be read: refused, never guessed. The device is released before an Opal session opens it.
fn store_head(dev_spec: &str) -> Result<store::layout::Superblock, KeyError> {
    let unreadable = |e: &dyn fmt::Display| {
        refused(format!(
            "{dev_spec}: the store's superblock cannot be read ({e}): refusing instead of guessing (the store layer's \
             evidence is its plaintext superblock)"
        ))
    };
    let spec = nvme::any::DevSpec::parse(dev_spec).map_err(refused)?;
    let ctrl = crate::devopen::open(&spec, false, 0).map_err(|e| unreadable(&e))?;
    crate::devopen::read_sb_head(&ctrl).map_err(|e| unreadable(&e))
}

/// The marker a recreation must write, from the layers the OSD actually carries (adr 0763 point 10): the store's
/// plaintext superblock decides the XTS layer, the drive's `LockingEnabled` probe the Opal layer
/// ([`crate::sed::encryption_of`], the same cross-check every reporting path uses). The escrow file only loans the key
/// and its check value; it names no layer. Refused, never guessed: a plain store (`NotEncrypted`), a plain store whose
/// drive cannot be probed (`Unknown`), or an Opal layer without the nvme-bound controller that carries the drive's
/// identity. An Opal-provisioned OSD always runs on the kernel driver (`prepare` refuses `--sed-opal` for an `spdk:`
/// device), so an encrypted store on a controller the probe cannot reach is an XTS-only OSD.
fn recreated_marker(
    esc: &Escrow,
    dev_spec: &str,
    store_encrypted: bool,
    drive_locking: Option<bool>,
    drive: Option<&DriveId>,
) -> Result<Marker, KeyError> {
    let layers = crate::sed::encryption_of(None, drive_locking, Some(store_encrypted));
    match layers {
        Encryption::Xts => Ok(Marker::xts(&esc.osd_uuid, dev_spec, &esc.key_check)),
        Encryption::Opal | Encryption::OpalXts => {
            let Some(d) = drive else {
                return Err(refused(format!(
                    "{dev_spec}: the drive's Opal layer is active but its identity is not readable (bind the \
                     controller to the nvme driver): the marker's identity check would be missing"
                )));
            };
            check_escrow_drive(esc, d, dev_spec)?;
            Ok(if matches!(layers, Encryption::Opal) {
                Marker::opal(
                    &esc.osd_uuid,
                    dev_spec,
                    &d.serial,
                    &d.model,
                    &d.firmware,
                    &esc.key_check,
                )
            } else {
                Marker::opal_xts(
                    &esc.osd_uuid,
                    dev_spec,
                    &d.serial,
                    &d.model,
                    &d.firmware,
                    &esc.key_check,
                )
            })
        }
        Encryption::NotEncrypted => Err(refused(format!(
            "{dev_spec}: the store is not encrypted (no FEAT_ENCRYPTED) and the drive reports no Locking SP: no \
             encryption layer to recreate, so there is nothing this key could prove"
        ))),
        Encryption::Unknown => Err(refused(format!(
            "{dev_spec}: the store is not encrypted (no FEAT_ENCRYPTED) and the drive's Locking SP cannot be probed \
             (bind the controller to the nvme driver): no encryption layer to recreate"
        ))),
    }
}

/// The store layer's key proof (adr 0763 point 9): the key must derive the key id the store's plaintext superblock
/// records, else it cannot open this store. `source` names the key's origin in the message. Returns the key id.
fn prove_store_key(
    sb: &store::layout::Superblock,
    key: &Secret,
    source: &str,
) -> Result<String, KeyError> {
    let root = osd::lockbox::root_secret_from_dmcrypt_key(key.expose().as_bytes())
        .map_err(|e| refused(format!("the {source} key is not a store key: {e}")))?;
    let kind = match store::encrypt::mkfs_key(Some(&root)) {
        Ok(Some(k)) => k,
        Ok(None) => unreachable!("a root secret always derives a key"),
        Err(e) => {
            return Err(refused(format!(
                "the {source} key derives no store key: {e}"
            )));
        }
    };
    if sb.key_id != *kind.check() {
        return Err(refused(format!(
            "the {source} key derives store key id {}, the store was made with {}: wrong key",
            kind.check_hex(),
            store::encrypt::key_id_hex(&sb.key_id)
        )));
    }
    Ok(kind.check_hex())
}

/// The marker a recovery writes (adr 0763 point 10), in the order a locked drive needs:
/// 1. The drive's own state first: after a reboot an Opal OSD's range is locked and its store blocks are unreadable, so
///    the drive is probed before the store. An active Opal layer is proven with the escrowed key - the escrowed drive's
///    serial, then one read-only Admin1 session - before anything is written; the session reports whether the range is
///    locked.
/// 2. The store's plaintext superblock is read next. When that read fails and the proven range is locked, the key that
///    just opened an Admin1 session unlocks the range through the single `LOCK_UNLOCK` that `sed-unlock`/activate use
///    ([`crate::sed::unlock_with`]), and the superblock is read again. The range stays unlocked afterwards: that is the
///    state `sed-unlock`/activate leave (no `IOC_OPAL_SAVE`, no lock at stop, doc/spec/sed-opal.md c.2 and c.8), so the
///    OSD start finds its store readable.
/// 3. The superblock then decides xts/opal/opal+xts ([`recreated_marker`]) and the XTS layer's key id is proven against
///    it. A superblock that stays unreadable is refused, and nothing unlocks without a successful proof.
fn recover_marker(
    dev: &mut impl RecoverDevice,
    esc: &Escrow,
    dev_spec: &str,
) -> Result<Marker, KeyError> {
    let drive_locking = dev.locking();
    let mut drive = None;
    let mut locked = false;
    if crate::sed::opal_encryption(drive_locking).is_opal() {
        let d = dev.drive()?;
        check_escrow_drive(esc, &d, dev_spec)?;
        let lr = dev.prove(Some(&esc.key_check), &esc.dmcrypt_key)?;
        locked = !lr.unlocked();
        drive = Some(d);
    }
    let sb = match dev.store_head() {
        Ok(sb) => sb,
        // The store sits behind a locked Opal range: unlock with the key just proven and read it again.
        Err(_) if locked => {
            dev.unlock(&esc.dmcrypt_key)?;
            dev.store_head()?
        }
        Err(e) => return Err(e),
    };
    let store_encrypted = sb.features & store::layout::FEAT_ENCRYPTED != 0;
    let marker = recreated_marker(
        esc,
        dev_spec,
        store_encrypted,
        drive_locking,
        drive.as_ref(),
    )?;
    if marker.has_layer(LAYER_XTS) {
        prove_store_key(&sb, &esc.dmcrypt_key, "escrow")?;
    }
    Ok(marker)
}

/// Recreate a missing rootfs marker with the layers the OSD actually carries (adr 0763 point 10): the store's plaintext
/// superblock ([`store_head`], no key needed) for the XTS layer and the drive's `LockingEnabled` probe for the Opal
/// layer ([`recreated_marker`]). The escrowed key proves itself against every layer before the marker is written: the
/// store's key id for XTS, and for the Opal layer the escrow drive's serial plus one read-only Admin1 session on its
/// nvme-bound controller. An XTS-only OSD is never asked for an Opal authentication or an Opal drive.
fn recreate_marker(c: &Ctx, esc: &Escrow) -> Result<(), KeyError> {
    let dev_spec = crate::sed_cli::unlock_device(&c.opts).map_err(refused)?;
    let mut dev = RealDevice {
        dev_spec: &dev_spec,
    };
    let marker = recover_marker(&mut dev, esc, &dev_spec)?;
    std::fs::create_dir_all(&c.dir).map_err(|e| failed(format!("{}: {e}", c.dir.display())))?;
    let text = serde_json::to_string(&marker).map_err(|e| failed(e.to_string()))?;
    crate::sed::write_secret(&crate::sed::marker_path(&c.dir), text.as_bytes()).map_err(failed)
}

/// `sed-key-check --id N [--in FILE]`.
pub fn check(a: &[String], f: Format) -> i32 {
    let usage = format!(
        "usage: croit-flashstore-tool sed-key-check --id N [--in FILE] {USAGE_COMMON}\n  (prove the OSD's key - from \
         the mon as the lockbox entity, or from an escrow file - opens its drive (Opal) or decrypts its store (XTS): \
         one read-only session/read, nothing changed; exit 0 ok, 2 usage, 3 refused (wrong key, foreign drive), 1 \
         failure)"
    );
    let c = match ctx(a, &usage) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let Some(marker) = c.marker.clone() else {
        return refuse(&format!(
            "no sed-opal marker in {}: not an encrypted OSD (restore it with sed-key-import)",
            c.dir.display()
        ));
    };
    let (source, key) = match arg(a, "--in").filter(|p| !p.is_empty()) {
        Some(input) => match read_escrow_file(Path::new(&input)) {
            Ok(e) if e.osd_uuid != marker.osd_fsid => {
                return refuse(&format!(
                    "the escrow file is for osd uuid {}, the OSD marker says {}",
                    e.osd_uuid, marker.osd_fsid
                ));
            }
            Ok(e) => ("file", e.dmcrypt_key),
            Err(e) => return fail(&e),
        },
        None => {
            let lockbox = match crate::sed::read_lockbox_secret(&c.dir, &marker.osd_fsid) {
                Ok(s) => s,
                Err(e) => return refuse(&e),
            };
            let mut mon = crate::sed::RealOpalMon {
                mon_host: &c.mon_host,
                cluster_fsid: c.fsid,
                entity: "client.bootstrap-osd",
                bkey: None,
                id: Some(c.id),
                class: "nvme",
                timeout: crate::lockbox::MON_TIMEOUT,
            };
            match crate::sed::OpalMon::get_dmcrypt_key(&mut mon, &marker.osd_fsid, lockbox.expose())
            {
                Ok(Some(k)) => ("mon", k),
                Ok(None) | Err(crate::lockbox::FetchError::AuthRejected(_)) => {
                    return refuse(&format!(
                        "the mon has no key for osd uuid {} (or rejects the lockbox credential): restore it with \
                         sed-key-import",
                        marker.osd_fsid
                    ));
                }
                Err(e) => {
                    eprintln!("croit-flashstore-tool: sed-key-check: {e}");
                    return 1;
                }
            }
        }
    };
    // The key check value first (a known-wrong key never reaches the drive), for both layers.
    if let Some(want) = &marker.key_check {
        let got = key_check(key.expose()).unwrap_or_default();
        if &got != want {
            return refuse(&format!(
                "the {source} key derives key check {got}, the OSD marker says {want}: wrong key"
            ));
        }
    }
    let dev_spec = match crate::sed_cli::unlock_device(&c.opts) {
        Ok(d) => d,
        Err(m) => return refuse(&m),
    };
    // adr 0763 point 10: an OSD without the Opal layer is checked against its store. The key id in the plaintext
    // superblock is the derived check value; one read-only open, nothing written, no drive ioctl.
    if !marker.has_layer(LAYER_OPAL) {
        let sb = match store_head(&dev_spec) {
            Ok(sb) => sb,
            Err(e) => return fail(&e),
        };
        if sb.features & store::layout::FEAT_ENCRYPTED == 0 {
            return refuse(&format!(
                "{dev_spec}: the store is not encrypted (no FEAT_ENCRYPTED) and the OSD marker has no Opal layer: \
                 nothing this key could prove"
            ));
        }
        let key_id = match prove_store_key(&sb, &key, source) {
            Ok(k) => k,
            Err(KeyError::Refused(m)) => return refuse(&m),
            Err(e) => return fail(&e),
        };
        let v = serde_json::json!({"osd_id": c.id, "osd_uuid": marker.osd_fsid, "source": source,
            "device": dev_spec, "key_check": marker.key_check, "store_key_id": key_id,
            "status": "ok"});
        out(f, &v, || {
            format!(
                "osd.{}: the {source} key is the store's key (key id {key_id}); nothing changed",
                c.id
            )
        });
        return 0;
    }
    let ctl = match crate::sed_cli::resolve_controller_at_designated(
        Path::new(SYSFS),
        &dev_spec,
        Some(&marker.device),
    ) {
        Ok(x) => x,
        Err(m) => return refuse(&m),
    };
    let node = match crate::sed_cli::require_nvme(&ctl, &dev_spec) {
        Ok(n) => n,
        Err((code, m)) => {
            eprintln!("croit-flashstore-tool: {m}");
            return code;
        }
    };
    if !crate::sed::identity_matches(&marker, &ctl.serial, &ctl.model) {
        return refuse(&crate::sed_cli::foreign_identity(
            &marker,
            &ctl.serial,
            &ctl.model,
        ));
    }
    let mut dev = match crate::sed_cli::open_node(&node) {
        Ok(d) => d,
        Err(code) => return code,
    };
    match check_key(&mut dev, &marker, &key) {
        Ok(lr) => {
            let v = serde_json::json!({"osd_id": c.id, "osd_uuid": marker.osd_fsid, "source": source,
                "serial": ctl.serial, "locked": !lr.unlocked(), "rle": lr.rle, "wle": lr.wle, "status": "ok"});
            out(f, &v, || {
                format!(
                    "osd.{}: the {source} key opens {} ({}); range {}, nothing changed",
                    c.id,
                    node.display(),
                    ctl.serial,
                    if lr.unlocked() { "unlocked" } else { "locked" }
                )
            });
            0
        }
        Err(e) => fail(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sedopal::fake::FakeDrive;
    use std::collections::BTreeMap;

    const UUID: &str = "11111111-2222-3333-4444-555555555555";
    const FSID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    fn tmp(tag: &str) -> std::path::PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("sedkey-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn key() -> Secret {
        crate::lockbox::generate_dmcrypt_key().unwrap()
    }

    fn cephx_secret() -> Secret {
        let k = cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, cephx::UTime::new(1, 0))
            .unwrap();
        crate::lockbox::key_secret(&k).unwrap()
    }

    fn marker_for(k: &Secret) -> Marker {
        Marker::opal(
            UUID,
            "kernel:/dev/nvme0n1",
            "SER1",
            "MOD1",
            "FW1",
            &key_check(k.expose()).unwrap(),
        )
    }

    /// A fake cluster: osdmap uuids, config-keys and auth entities; the lockbox read-back is served from the same
    /// state and requires the caller's lockbox secret and the entity's caps to match.
    #[derive(Default)]
    struct FakeCluster {
        osds: BTreeMap<i64, String>,
        keys: BTreeMap<String, String>,
        auth: BTreeMap<String, (String, String)>, // entity -> (secret, mon caps)
        sets: u32,
        adds: u32,
    }

    impl KeyAdmin for FakeCluster {
        fn osd_uuid(&mut self, id: i64) -> Result<Option<String>, KeyError> {
            Ok(self.osds.get(&id).cloned())
        }
        fn config_key_get(&mut self, key: &str) -> Result<Option<Secret>, KeyError> {
            Ok(self.keys.get(key).cloned().map(Secret::new))
        }
        fn config_key_set(&mut self, key: &str, value: &Secret) -> Result<(), KeyError> {
            self.sets += 1;
            self.keys.insert(key.into(), value.expose().into());
            Ok(())
        }
        fn auth_get_key(&mut self, entity: &str) -> Result<Option<Secret>, KeyError> {
            Ok(self.auth.get(entity).map(|(s, _)| Secret::new(s.clone())))
        }
        fn auth_add(&mut self, entity: &str, secret: &Secret, caps: &str) -> Result<(), KeyError> {
            self.adds += 1;
            self.auth
                .insert(entity.into(), (secret.expose().into(), caps.into()));
            Ok(())
        }
        fn lockbox_get(
            &mut self,
            uuid: &str,
            lockbox: &Secret,
        ) -> Result<Option<Secret>, KeyError> {
            match self.auth.get(&entity(uuid)) {
                Some((s, caps)) if s == lockbox.expose() && caps == &lockbox_caps(uuid) => {
                    Ok(self.keys.get(&key_name(uuid)).cloned().map(Secret::new))
                }
                _ => Err(failed("lockbox auth rejected")),
            }
        }
    }

    fn cluster_with_osd() -> FakeCluster {
        FakeCluster {
            osds: BTreeMap::from([(7, UUID.to_owned())]),
            ..Default::default()
        }
    }

    fn target<'a>(d: &'a Path, m: Option<&'a Marker>) -> ImportTarget<'a> {
        ImportTarget {
            dir: d,
            osd_id: 7,
            cluster_fsid: FSID,
            marker: m,
        }
    }

    #[test]
    fn escrow_roundtrip_and_tamper_detection() {
        let k = key();
        let m = marker_for(&k);
        let e = Escrow::new(7, UUID, FSID, Some(&m), k.clone()).unwrap();
        e.verify().unwrap();
        assert!(!format!("{e:?}").contains(k.expose()), "Debug is redacted");
        let json = e.to_json().unwrap();
        let back: Escrow = serde_json::from_slice(&json).unwrap();
        assert_eq!(back, e);
        back.verify().unwrap();
        assert_eq!(back.drive.serial, "SER1");
        // Any field edit breaks the checksum.
        let edits: [fn(&mut Escrow); 3] = [
            |e| e.osd_id = 8,
            |e| e.cluster_fsid = "x".into(),
            |e| e.drive.serial = "SER2".into(),
        ];
        for edit in edits {
            let mut t = e.clone();
            edit(&mut t);
            assert!(matches!(t.verify(), Err(KeyError::Refused(m)) if m.contains("checksum")));
        }
        // A swapped key with a recomputed checksum still fails the key check.
        let mut t = e.clone();
        t.dmcrypt_key = key();
        t.checksum = t.compute_checksum();
        assert!(matches!(t.verify(), Err(KeyError::Refused(m)) if m.contains("key check")));
    }

    #[test]
    fn export_refuses_a_key_the_marker_does_not_know() {
        let m = marker_for(&key());
        assert!(matches!(
            Escrow::new(7, UUID, FSID, Some(&m), key()),
            Err(KeyError::Refused(_))
        ));
        // Not an Opal key at all.
        assert!(Escrow::new(7, UUID, FSID, None, Secret::new("QUJD".into())).is_err());
    }

    #[test]
    fn escrow_file_is_0600_and_never_overwritten() {
        let d = tmp("file");
        let p = d.join("osd.7.sedkey");
        let e = Escrow::new(7, UUID, FSID, None, key()).unwrap();
        write_escrow_file(&p, &e.to_json().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(read_escrow_file(&p).unwrap(), e);
        assert!(matches!(
            write_escrow_file(&p, b"x"),
            Err(KeyError::Refused(_))
        ));
        assert_eq!(read_escrow_file(&p).unwrap(), e, "not overwritten");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// adr 0763 step 4: the same three escrow commands serve an OSD that carries only the store's (XTS) layer. The export
    /// document is built against its `encrypted=xts` marker, an import restores config-key, lockbox entity and local
    /// keyring and proves the key with the lockbox read-back, and a wrong osd id or uuid is refused without a change.
    #[test]
    fn escrow_round_trips_for_an_xts_only_osd() {
        let d = tmp("xts-escrow");
        let k = key();
        let m = Marker::xts(UUID, "kernel:/dev/nvme0n1", &key_check(k.expose()).unwrap());
        // the document is complete for an xts-only OSD: key, check value, no drive identity
        let e = Escrow::new(7, UUID, FSID, Some(&m), k.clone()).unwrap();
        assert_eq!(e.key_check, key_check(k.expose()).unwrap());
        assert!(e.drive.serial.is_empty() && e.drive.model.is_empty());
        e.verify().unwrap();
        // export -> import -> the read-back proof
        let mut c = cluster_with_osd();
        let r = import_key(&target(&d, Some(&m)), &e, &mut c).unwrap();
        assert_eq!(r.config_key, "set");
        assert_eq!(r.lockbox_entity, "added");
        assert_eq!(r.local_keyring, "written");
        assert_eq!(c.keys[&key_name(UUID)], k.expose());
        let local = crate::sed::read_lockbox_secret(&d, UUID).unwrap();
        assert_eq!(c.auth[&entity(UUID)].0, local.expose());
        // the exported document verified again is the check's proof: checksum, key check and config-key name
        let doc = e.to_json().unwrap();
        let back: Escrow = serde_json::from_slice(&doc).unwrap();
        back.verify().unwrap();
        assert_eq!(back.dmcrypt_key, k);
        // a wrong osd id or osd uuid is refused and changes nothing
        let mut c2 = cluster_with_osd();
        let t = ImportTarget {
            osd_id: 8,
            ..target(&d, Some(&m))
        };
        assert!(matches!(
            import_key(&t, &e, &mut c2),
            Err(KeyError::Refused(_))
        ));
        let mut other = m.clone();
        other.osd_fsid = "99999999-2222-3333-4444-555555555555".into();
        assert!(matches!(
            import_key(&target(&d, Some(&other)), &e, &mut c2),
            Err(KeyError::Refused(_))
        ));
        assert_eq!((c2.sets, c2.adds), (0, 0), "nothing was changed");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// adr 0763 point 10: a marker recreated from escrow files carries the layers the OSD actually has. An XTS-only
    /// store proves its own layer in its plaintext superblock, so the recreation needs no Opal drive, no Admin1 session
    /// and no drive identity: on a drive whose Locking SP is off as well as on a controller on the userspace driver,
    /// which is never Opal-provisioned (`prepare` refuses `--sed-opal` for an `spdk:` device).
    #[test]
    fn the_recreated_marker_of_an_xts_only_osd_names_xts() {
        let esc = Escrow::new(7, UUID, FSID, None, key()).unwrap();
        for locking in [Some(false), None] {
            let m = recreated_marker(&esc, "kernel:/dev/nvme0n1", true, locking, None).unwrap();
            assert_eq!(m.encrypted, LAYER_XTS);
            assert!(m.serial.is_empty() && m.model.is_empty() && m.firmware.is_empty());
            assert_eq!(m.osd_fsid, UUID);
            assert_eq!(m.device, "kernel:/dev/nvme0n1");
            assert_eq!(m.key_check.as_deref(), Some(esc.key_check.as_str()));
        }
    }

    /// The Opal-only case keeps its marker: the store is plain, the drive reports its Locking SP enabled, and the
    /// nvme-bound controller must be the escrowed drive.
    #[test]
    fn the_recreated_marker_of_an_opal_only_osd_names_opal() {
        let k = key();
        let esc = Escrow::new(7, UUID, FSID, Some(&marker_for(&k)), k).unwrap();
        let drive = |serial: &str| DriveId {
            serial: serial.into(),
            model: "MOD1".into(),
            firmware: "FW1".into(),
        };
        let m = recreated_marker(
            &esc,
            "kernel:/dev/nvme0n1",
            false,
            Some(true),
            Some(&drive("SER1")),
        )
        .unwrap();
        assert_eq!(m.encrypted, LAYER_OPAL);
        assert_eq!(
            (m.serial.as_str(), m.model.as_str(), m.firmware.as_str()),
            ("SER1", "MOD1", "FW1")
        );
        // the escrow file of another drive is refused, never written with this drive's identity
        assert!(matches!(
            recreated_marker(
                &esc,
                "kernel:/dev/nvme0n1",
                false,
                Some(true),
                Some(&drive("SER2"))
            ),
            Err(KeyError::Refused(m)) if m.contains("SER2")
        ));
    }

    /// An OSD that carries both layers gets both in the recreated marker: only then does the daemon fetch the store
    /// key (`mcommon::fetch_store_key`) as well as unlock the drive.
    #[test]
    fn the_recreated_marker_of_a_combined_osd_names_opal_and_xts() {
        let k = key();
        let esc = Escrow::new(7, UUID, FSID, Some(&marker_for(&k)), k).unwrap();
        let m = recreated_marker(
            &esc,
            "kernel:/dev/nvme0n1",
            true,
            Some(true),
            Some(&DriveId {
                serial: "SER1".into(),
                model: "MOD1".into(),
                firmware: "FW1".into(),
            }),
        )
        .unwrap();
        assert_eq!(m.encrypted, format!("{}+{}", LAYER_OPAL, LAYER_XTS));
        assert!(m.has_layer(LAYER_OPAL) && m.has_layer(LAYER_XTS));
        assert_eq!(m.serial, "SER1");
    }

    /// No layer is invented: a plain store on a plain drive, a plain store whose drive cannot be probed, and an Opal
    /// layer without a readable drive identity are all refused instead of guessed.
    #[test]
    fn no_marker_layer_is_invented_without_device_evidence() {
        let esc = Escrow::new(7, UUID, FSID, None, key()).unwrap();
        let drive = || DriveId {
            serial: "SER1".into(),
            model: "MOD1".into(),
            firmware: "FW1".into(),
        };
        for locking in [Some(false), None] {
            assert!(matches!(
                recreated_marker(&esc, "kernel:/dev/nvme0n1", false, locking, Some(&drive())),
                Err(KeyError::Refused(_))
            ));
        }
        assert!(matches!(
            recreated_marker(&esc, "kernel:/dev/nvme0n1", true, Some(true), None),
            Err(KeyError::Refused(_))
        ));
    }

    /// The layers come from the store on the configured device: when its plaintext superblock cannot be read (device
    /// absent, no store), the recreation refuses loudly instead of writing a marker from the escrow file alone.
    #[test]
    fn a_marker_is_not_recreated_when_the_store_cannot_be_read() {
        match store_head("kernel:/dev/croit-flashstore-sedkey-absent") {
            Err(KeyError::Refused(m)) => assert!(m.contains("superblock cannot be read"), "{m}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// A store superblock with (`key`) or without the encryption bit; the key id is the one `key` derives (the field a
    /// mount and the recovery check). The rest of the geometry is not read by the recovery.
    fn store_sb(key: Option<&Secret>) -> store::layout::Superblock {
        let key_id = match key {
            Some(k) => {
                let root =
                    osd::lockbox::root_secret_from_dmcrypt_key(k.expose().as_bytes()).unwrap();
                *store::encrypt::mkfs_key(Some(&root))
                    .unwrap()
                    .unwrap()
                    .check()
            }
            None => Default::default(),
        };
        store::layout::Superblock {
            version: store::layout::FORMAT_VERSION,
            features: if key.is_some() {
                store::layout::FEAT_ENCRYPTED
            } else {
                0
            },
            osd_fsid: [1; 16],
            osd_id: 7,
            cluster_fsid: [2; 16],
            lba_size: 4096,
            size_bytes: 1 << 30,
            nsid: 1,
            awupf_lbas: 0,
            awun_lbas: 0,
            plp: true,
            shards: 1,
            node_size: 4096,
            wal_blocks: 0,
            meta_pct: 0,
            dir_blk: 0,
            dir_blocks: 0,
            dir_crc: 0,
            mkfs_time: 0,
            cell_pages: 0,
            expand: Vec::new(),
            base_pct: 0,
            chunk_blocks: 0,
            upgrading: 0,
            dsm_verdict: None,
            cipher: u32::from(key.is_some()),
            key_id,
        }
    }

    /// A device under the recovery: the real [`FakeDrive`] answers the Opal side, and the store's plaintext superblock is
    /// readable only while the global range is unlocked - as on hardware, where a locked range fails the read.
    struct FakeRecovery {
        drive: FakeDrive,
        store: Option<store::layout::Superblock>,
    }

    impl FakeRecovery {
        /// A provisioned drive that was power-cycled (its range is locked, LockOnReset = power cycle) and an escrow
        /// document taken from it.
        fn powered_off(k: &Secret) -> (Self, Escrow) {
            let mut drive = FakeDrive::new();
            sedopal::provision(&mut drive, &derive_pins(k.expose()).unwrap()).unwrap();
            drive.power_cycle();
            assert!(drive.range_locked());
            let esc = Escrow::new(7, UUID, FSID, Some(&marker_for(k)), k.clone()).unwrap();
            (Self { drive, store: None }, esc)
        }
    }

    impl RecoverDevice for FakeRecovery {
        fn locking(&mut self) -> Option<bool> {
            crate::sed::drive_locking(&mut self.drive)
        }

        fn drive(&mut self) -> Result<DriveId, KeyError> {
            Ok(DriveId {
                serial: "SER1".into(),
                model: "MOD1".into(),
                firmware: "FW1".into(),
            })
        }

        fn prove(&mut self, key_check: Option<&str>, key: &Secret) -> Result<LrStatus, KeyError> {
            check_key_check(&mut self.drive, key_check, key)
        }

        fn unlock(&mut self, key: &Secret) -> Result<(), KeyError> {
            let pins = derive_pins(key.expose()).map_err(|e| refused(e.to_string()))?;
            crate::sed::unlock_with(&mut self.drive, &pins).map_err(|e| refused(format!("{e}")))
        }

        fn store_head(&mut self) -> Result<store::layout::Superblock, KeyError> {
            if self.drive.range_locked() {
                return Err(refused(
                    "the store's superblock cannot be read (the Opal range is locked)",
                ));
            }
            self.store.clone().ok_or_else(|| {
                refused("the store's superblock cannot be read (no store on the device)")
            })
        }
    }

    /// Escrow recovery of an Opal OSD after a reboot: the locking range is locked, so the first superblock read fails.
    /// The import proves the key with a read-only Admin1 session, unlocks through the same path `sed-unlock`/activate
    /// use, reads the store and writes an `opal` marker. The range is left unlocked, exactly as that flow leaves it.
    #[test]
    fn a_locked_opal_drive_is_unlocked_and_its_marker_recreated_as_opal() {
        let k = key();
        let (mut dev, esc) = FakeRecovery::powered_off(&k);
        dev.store = Some(store_sb(None));
        let m = recover_marker(&mut dev, &esc, "kernel:/dev/nvme0n1").unwrap();
        assert_eq!(m.encrypted, LAYER_OPAL);
        assert_eq!(m.serial, "SER1");
        assert!(
            !dev.drive.range_locked(),
            "left unlocked, as after activate"
        );
    }

    /// The same on an OSD that carries both layers: the unlock makes the encrypted store's superblock readable and the
    /// recreated marker names both, so the daemon fetches the store key as well.
    #[test]
    fn a_locked_combined_drive_is_unlocked_and_its_marker_recreated_as_opal_and_xts() {
        let k = key();
        let (mut dev, esc) = FakeRecovery::powered_off(&k);
        dev.store = Some(store_sb(Some(&k)));
        let m = recover_marker(&mut dev, &esc, "kernel:/dev/nvme0n1").unwrap();
        assert_eq!(m.encrypted, format!("{}+{}", LAYER_OPAL, LAYER_XTS));
        assert!(!dev.drive.range_locked());
    }

    /// A key that does not open the drive is refused by the read-only proof and never unlocks: exactly one Admin1
    /// attempt (one TryLimit count), the range stays locked, no marker written.
    #[test]
    fn a_wrong_key_never_unlocks() {
        let k = key();
        let (mut dev, _) = FakeRecovery::powered_off(&k);
        dev.store = Some(store_sb(None));
        // An escrow document of another drive's key: its own check value matches its key, so the drive is asked.
        let other = key();
        let wrong = Escrow::new(7, UUID, FSID, Some(&marker_for(&other)), other).unwrap();
        let before = dev.drive.touches();
        match recover_marker(&mut dev, &wrong, "kernel:/dev/nvme0n1") {
            Err(KeyError::Refused(m)) => assert!(m.contains("does NOT open"), "{m}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert_eq!(dev.drive.auth_failures(), 1, "one attempt");
        assert!(dev.drive.range_locked(), "the range was not unlocked");
        assert_eq!(dev.drive.touches() - before, 1, "only the proof session");
    }

    /// A drive without the Opal layer is never unlocked: an unreadable store keeps refusing (nothing else to unlock).
    #[test]
    fn a_non_opal_drive_never_unlocks() {
        let mut dev = FakeRecovery {
            drive: FakeDrive::new(),
            store: None,
        };
        let esc = Escrow::new(7, UUID, FSID, None, key()).unwrap();
        match recover_marker(&mut dev, &esc, "kernel:/dev/nvme0n1") {
            Err(KeyError::Refused(m)) => assert!(m.contains("superblock cannot be read"), "{m}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert_eq!(dev.drive.touches(), 0, "no session, no unlock");
        assert!(!dev.drive.range_locked());
    }

    #[test]
    fn import_after_mon_store_loss_restores_key_and_entity_with_the_local_keyring() {
        // Total mon store loss: the osdmap was rebuilt (osd.7 exists), config-key and auth are gone, the host still
        // has its lockbox.keyring. Import restores both mon records with the local lockbox key and proves them.
        let d = tmp("import-loss");
        let k = key();
        let m = marker_for(&k);
        let lb = cephx_secret();
        crate::sed::write_secret(
            &crate::sed::lockbox_path(&d),
            crate::lockbox::keyring_text(UUID, lb.expose()).as_bytes(),
        )
        .unwrap();
        let e = Escrow::new(7, UUID, FSID, Some(&m), k.clone()).unwrap();
        let mut c = cluster_with_osd();
        let r = import_key(&target(&d, Some(&m)), &e, &mut c).unwrap();
        assert_eq!(
            r,
            ImportReport {
                config_key: "set",
                lockbox_entity: "added",
                local_keyring: "kept"
            }
        );
        assert_eq!(c.keys[&key_name(UUID)], k.expose());
        assert_eq!(c.auth[&entity(UUID)].0, lb.expose());
        assert_eq!(c.auth[&entity(UUID)].1, lockbox_caps(UUID));
        // Idempotent: a second import changes nothing.
        let r2 = import_key(&target(&d, Some(&m)), &e, &mut c).unwrap();
        assert_eq!(r2.config_key, "kept");
        assert_eq!(r2.lockbox_entity, "kept");
        assert_eq!((c.sets, c.adds), (1, 1));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn import_on_a_new_host_writes_the_keyring_from_the_mon_entity() {
        // Host loss: empty OSD dir, the mon still has entity + key. The local keyring is recreated from the entity.
        let d = tmp("import-host");
        let k = key();
        let lb = cephx_secret();
        let mut c = cluster_with_osd();
        c.keys.insert(key_name(UUID), k.expose().into());
        c.auth
            .insert(entity(UUID), (lb.expose().into(), lockbox_caps(UUID)));
        let e = Escrow::new(7, UUID, FSID, None, k.clone()).unwrap();
        let r = import_key(&target(&d, None), &e, &mut c).unwrap();
        assert_eq!(r.config_key, "kept");
        assert_eq!(r.lockbox_entity, "kept");
        assert_eq!(r.local_keyring, "written");
        assert_eq!(crate::sed::read_lockbox_secret(&d, UUID).unwrap(), lb);
        assert_eq!((c.sets, c.adds), (0, 0));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn import_with_nothing_left_generates_a_lockbox_key_written_locally_first() {
        let d = tmp("import-none");
        let k = key();
        let mut c = cluster_with_osd();
        let e = Escrow::new(7, UUID, FSID, None, k.clone()).unwrap();
        let r = import_key(&target(&d, None), &e, &mut c).unwrap();
        assert_eq!(
            (r.config_key, r.lockbox_entity, r.local_keyring),
            ("set", "added", "written")
        );
        let local = crate::sed::read_lockbox_secret(&d, UUID).unwrap();
        assert_eq!(c.auth[&entity(UUID)].0, local.expose());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn import_refusals_change_nothing() {
        let d = tmp("import-refuse");
        let k = key();
        let m = marker_for(&k);
        let e = Escrow::new(7, UUID, FSID, Some(&m), k.clone()).unwrap();
        let untouched = |c: &FakeCluster| c.sets == 0 && c.adds == 0;

        // Wrong osd id.
        let mut c = cluster_with_osd();
        let t = ImportTarget {
            osd_id: 8,
            ..target(&d, Some(&m))
        };
        assert!(matches!(
            import_key(&t, &e, &mut c),
            Err(KeyError::Refused(_))
        ));
        // Wrong cluster fsid.
        let t = ImportTarget {
            cluster_fsid: "ffffffff-0000-0000-0000-000000000000",
            ..target(&d, Some(&m))
        };
        assert!(matches!(
            import_key(&t, &e, &mut c),
            Err(KeyError::Refused(_))
        ));
        // Marker of another uuid.
        let mut other = m.clone();
        other.osd_fsid = "99999999-2222-3333-4444-555555555555".into();
        assert!(matches!(
            import_key(&target(&d, Some(&other)), &e, &mut c),
            Err(KeyError::Refused(_))
        ));
        // Marker with another key check.
        let other_key = marker_for(&key());
        assert!(matches!(
            import_key(&target(&d, Some(&other_key)), &e, &mut c),
            Err(KeyError::Refused(_))
        ));
        assert!(untouched(&c));
        // osdmap: osd.7 has another uuid, or is missing.
        let mut c2 = FakeCluster {
            osds: BTreeMap::from([(7, "99999999-2222-3333-4444-555555555555".to_owned())]),
            ..Default::default()
        };
        assert!(matches!(
            import_key(&target(&d, Some(&m)), &e, &mut c2),
            Err(KeyError::Refused(_))
        ));
        let mut c3 = FakeCluster::default();
        assert!(matches!(
            import_key(&target(&d, Some(&m)), &e, &mut c3),
            Err(KeyError::Refused(_))
        ));
        assert!(untouched(&c2) && untouched(&c3));
        // A different key already in the mon is never overwritten.
        let mut c4 = cluster_with_osd();
        c4.keys.insert(key_name(UUID), key().expose().into());
        assert!(matches!(
            import_key(&target(&d, Some(&m)), &e, &mut c4),
            Err(KeyError::Refused(_))
        ));
        assert!(untouched(&c4));
        assert!(
            !crate::sed::lockbox_path(&d).exists(),
            "no local file written"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn check_key_verifies_without_changing_the_drive() {
        let k = key();
        let m = marker_for(&k);
        let pins = derive_pins(k.expose()).unwrap();
        let mut f = FakeDrive::new();
        sedopal::provision(&mut f, &pins).unwrap();
        f.power_cycle();
        let before = f.touches();
        let lr = check_key(&mut f, &m, &k).unwrap();
        assert!(lr.rle && lr.wle && !lr.unlocked());
        assert_eq!(f.touches() - before, 1, "one read-only Admin1 session");
        assert!(f.range_locked(), "nothing unlocked");
        assert_eq!(f.auth_failures(), 0);
    }

    #[test]
    fn check_key_refuses_a_known_wrong_key_before_the_drive() {
        let k = key();
        let m = marker_for(&k);
        let mut f = FakeDrive::new();
        sedopal::provision(&mut f, &derive_pins(k.expose()).unwrap()).unwrap();
        let before = f.touches();
        assert!(matches!(
            check_key(&mut f, &m, &key()),
            Err(KeyError::Refused(_))
        ));
        assert_eq!(f.touches(), before, "the drive was not asked");
        // A marker without a key check (written before it existed): the drive decides, one attempt.
        let mut old = m.clone();
        old.key_check = None;
        assert!(matches!(
            check_key(&mut f, &old, &key()),
            Err(KeyError::Refused(_))
        ));
        assert_eq!(f.auth_failures(), 1);
    }

    /// Regression: a locked-out authority was reported as "the key does NOT open this drive", although the lockout
    /// refuses the right key too and says nothing about it.
    #[test]
    fn check_key_lockout_does_not_condemn_the_key() {
        let k = key();
        let m = marker_for(&k);
        let mut f = FakeDrive::new();
        sedopal::provision(&mut f, &derive_pins(k.expose()).unwrap()).unwrap();
        let wrong = derive_pins(key().expose()).unwrap();
        for _ in 0..10 {
            let _ = sedopal::verify(&mut f, &wrong);
        }
        assert!(f.locked_out());
        match check_key(&mut f, &m, &k) {
            Err(KeyError::Refused(msg)) => {
                assert!(!msg.contains("does NOT open"), "{msg}");
                assert!(msg.contains("power-cycle"), "{msg}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }
}
