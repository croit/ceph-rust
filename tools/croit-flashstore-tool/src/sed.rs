// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `prepare --sed-opal` (doc/spec/sed-opal.md c.1): the crash-safe, idempotent Opal prepare ordering, generic over
//! the device ([`sedopal::SedDevice`]) and the mon ([`OpalMon`]) so it is unit-tested with `sedopal::fake::FakeDrive`
//! and a fake mon. Order (every step before the drive is touched is verified):
//!
//! 1. c.0 gate and, for a factory drive, the [`sedopal::preflight`] (read-only Level 0 Discovery);
//! 2. the erase guard (the caller's: provisioning rolls back by crypto-erasing, so only an empty drive or `--wipe`);
//! 3. persist `lockbox.keyring`, then `sed-opal-pending` (uuid + cephx secret, 0600, atomic);
//! 4. resolve the `dmcrypt_key` (reuse the mon's, else generate), `osd new` it, then read it back as the lockbox in a
//!    fresh mon session and byte-compare ([`resolve_dmcrypt_key`]): write-then-verify;
//! 5. persist the key's non-secret check value ([`sedopal::key_check`]) in the pending record: from here on a re-run
//!    reuses exactly this key and never generates a second one;
//! 6. only then touch the drive: [`sedopal::provision`] (factory drive) or [`sedopal::resume`] (our own interrupted
//!    run). The store mkfs and the rootfs `sed-opal` marker are the caller's next steps.
//!
//! The `dmcrypt_key` and the derived PINs never touch disk and never appear in logs/errors/json ([`Secret`], redacted
//! `Debug`); the cephx and lockbox secrets are [`Secret`]s too.

use crate::lockbox::{
    FetchError, Secret, generate_dmcrypt_key, key_secret, keyring_text, read_secret_file,
};
use denc::types::Uuid;
use sedopal::{
    Pins, Refusal, SedDevice, SedError, Tier, derive_pins, gate, key_check, lock, preflight,
    provision, resume, unlock,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Rootfs OSD dir file names (spec f): the pending record, the lockbox credential, and the final marker.
pub const PENDING_FILE: &str = "sed-opal-pending";
pub use osd::lockbox::{LOCKBOX_KEYRING, MARKER_FILE};
/// Append-only drive journal (JSON lines, 0600): drive anomalies that must outlive the terminal output.
pub const JOURNAL_FILE: &str = "sed-opal-journal";

pub fn pending_path(dir: &Path) -> PathBuf {
    dir.join(PENDING_FILE)
}
pub fn lockbox_path(dir: &Path) -> PathBuf {
    dir.join(LOCKBOX_KEYRING)
}
pub fn marker_path(dir: &Path) -> PathBuf {
    dir.join(MARKER_FILE)
}
pub fn journal_path(dir: &Path) -> PathBuf {
    dir.join(JOURNAL_FILE)
}

/// Append one event to the OSD dir's drive journal ([`JOURNAL_FILE`], created 0600, fsynced). Never holds a secret.
///
/// The OSD dir belongs to the daemon user while this runs as root (`prepare --sed-opal`), so the journal obeys the same
/// rule as [`write_secret`]: a symlink planted under the fixed name is never followed (`O_NOFOLLOW`), only a regular
/// file is appended to, and a FIFO cannot stall the open (`O_NONBLOCK`, a no-op on a regular file).
pub fn journal(dir: &Path, event: &str, detail: &str) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let p = journal_path(dir);
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let line = serde_json::json!({"time": time, "event": event, "detail": detail}).to_string();
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&p)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return Err(format!("{}: not a regular file", p.display()));
    }
    writeln!(f, "{line}")
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", p.display()))
}

/// The `sed-opal-pending` record (c.1 step 2): the osd uuid + cephx secret, 0600. Exists only during prepare; the
/// `cephx_secret` is the `osd.<id>` key (also carried by the osd keyring later), not the Opal key. `key_check` is set
/// once the `dmcrypt_key` is verified in the mon (step 5): its presence means "this key, and only this key".
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Pending {
    pub uuid: String,
    pub cephx_secret: Secret,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_check: Option<String>,
}

impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending")
            .field("uuid", &self.uuid)
            .field("cephx_secret", &"[REDACTED]")
            .field("key_check", &self.key_check)
            .finish()
    }
}

/// The rootfs `sed-opal` marker (c.1 step 5 / spec f, adr 0763 point 10), persisted after the store commit. `device`
/// is the device spec as `prepare` was given; `serial`/`model`/`firmware` identify the controller for the unlock-time
/// identity check (c.2) and are empty on an OSD that carries no Opal layer. `encrypted` names the layers the OSD carries
/// ([`LAYER_OPAL`], [`LAYER_XTS`], or both joined by `+`); `key_check` is the non-secret check value of the OSD's
/// `dmcrypt_key` (absent on markers written before it existed). The store's own root secret never reaches this file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Marker {
    pub encrypted: String,
    pub osd_fsid: String,
    pub device: String,
    pub range: u32,
    pub serial: String,
    pub model: String,
    pub firmware: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_check: Option<String>,
}

/// Layer name of the Opal (drive) encryption in [`Marker::encrypted`] (adr 0758).
pub const LAYER_OPAL: &str = "opal";
/// Layer name of the store's software encryption in [`Marker::encrypted`] (adr 0763).
pub const LAYER_XTS: &str = "xts";
/// Both layers on one OSD, the only three-part value [`Marker::encrypted`] ever holds (adr 0763 point 11).
pub const LAYER_OPAL_XTS: &str = "opal+xts";

/// The encryption layers a marker names, decided strictly from [`Marker::encrypted`] (`Marker::layers`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layers {
    pub opal: bool,
    pub xts: bool,
}

impl Marker {
    pub fn opal(
        osd_fsid: &str,
        device: &str,
        serial: &str,
        model: &str,
        firmware: &str,
        key_check: &str,
    ) -> Self {
        Marker {
            encrypted: LAYER_OPAL.into(),
            osd_fsid: osd_fsid.into(),
            device: device.into(),
            range: 0,
            serial: serial.into(),
            model: model.into(),
            firmware: firmware.into(),
            key_check: Some(key_check.into()),
        }
    }

    /// The marker of an OSD that carries the software (XTS) layer only: no drive identity, because no drive was
    /// provisioned (adr 0763 point 10). The store itself records cipher id and key id in its superblock.
    pub fn xts(osd_fsid: &str, device: &str, key_check: &str) -> Self {
        Marker {
            encrypted: LAYER_XTS.into(),
            osd_fsid: osd_fsid.into(),
            device: device.into(),
            range: 0,
            serial: String::new(),
            model: String::new(),
            firmware: String::new(),
            key_check: Some(key_check.into()),
        }
    }

    /// The marker of an OSD that carries both layers (adr 0763 point 11): the drive identity of the Opal layer and the
    /// key check of the one root secret both layers derive from.
    pub fn opal_xts(
        osd_fsid: &str,
        device: &str,
        serial: &str,
        model: &str,
        firmware: &str,
        key_check: &str,
    ) -> Self {
        Marker {
            encrypted: LAYER_OPAL_XTS.into(),
            osd_fsid: osd_fsid.into(),
            device: device.into(),
            range: 0,
            serial: serial.into(),
            model: model.into(),
            firmware: firmware.into(),
            key_check: Some(key_check.into()),
        }
    }

    /// The layers this marker names, decided strictly (adr 0758 am. 6): `encrypted` is exactly [`LAYER_OPAL`],
    /// [`LAYER_XTS`] or [`LAYER_OPAL_XTS`], the three values [`Marker::opal`], [`Marker::xts`] and
    /// [`Marker::opal_xts`] write. Anything else (empty, an unknown name, another case, surrounding blanks, a repeated
    /// or extra `+` part) is `Err`: the OSD dir is daemon-writable, so an edited marker is refused by every path that
    /// acts on the layers instead of being read as "plain".
    pub fn layers(&self) -> Result<Layers, String> {
        let ok = |opal: bool, xts: bool| Ok(Layers { opal, xts });
        match self.encrypted.as_str() {
            LAYER_OPAL => ok(true, false),
            LAYER_XTS => ok(false, true),
            LAYER_OPAL_XTS => ok(true, true),
            other => Err(format!(
                "the sed-opal marker names the encryption layers {other:?}, which is not a layer set this build writes \
                 (defined: {LAYER_OPAL:?}, {LAYER_XTS:?}, {LAYER_OPAL_XTS:?}): the marker was edited or written by \
                 another build; restore it with `croit-flashstore-tool sed-key-import --id N --in FILE`"
            )),
        }
    }

    /// Does the marker name `layer` (one of [`LAYER_OPAL`], [`LAYER_XTS`])? Lenient (case, blanks): the reporting
    /// paths use it, every path that acts on the layers uses [`Marker::layers`].
    pub fn has_layer(&self, layer: &str) -> bool {
        self.encrypted
            .split('+')
            .any(|l| l.trim().eq_ignore_ascii_case(layer))
    }
}

/// Write a secret file atomically (tmp + fsync + rename + dir fsync), 0600 (c.1 step 2).
pub fn write_secret(path: &Path, data: &[u8]) -> Result<(), String> {
    osddir::write_atomic_mode(path, data, 0o600).map_err(|e| format!("{}: {e}", path.display()))
}

/// Read + parse the pending record; `Ok(None)` when absent (a fresh prepare).
pub fn read_pending(dir: &Path) -> Result<Option<Pending>, String> {
    let p = pending_path(dir);
    let text = match read_secret_file(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))
}

fn write_pending(dir: &Path, p: &Pending) -> Result<(), PrepareError> {
    let text = zeroize::Zeroizing::new(
        serde_json::to_string(p).map_err(|e| PrepareError::Io(e.to_string()))?,
    );
    write_secret(&pending_path(dir), text.as_bytes()).map_err(PrepareError::Io)
}

/// Read + parse the rootfs `sed-opal` marker; `Ok(None)` when absent (not an Opal OSD).
pub fn read_marker(dir: &Path) -> Result<Option<Marker>, String> {
    let p = marker_path(dir);
    let text = match std::fs::read_to_string(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))
}

/// The lockbox cephx secret of OSD `uuid` from the dir's `lockbox.keyring`.
pub fn read_lockbox_secret(dir: &Path, uuid: &str) -> Result<Secret, String> {
    let p = lockbox_path(dir);
    let kr = read_secret_file(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    let key = crate::lockbox::key_from_keyring(&kr, uuid).map_err(|e| e.to_string())?;
    key_secret(&key)
}

/// Whether a prepare of this dir already completed (the rootfs marker exists). A leftover `sed-opal-pending` next to a
/// marker (a crash between the marker write and the pending removal) is removed here: the marker is authoritative.
pub fn completed(dir: &Path) -> Result<bool, String> {
    if read_marker(dir)?.is_none() {
        return Ok(false);
    }
    match std::fs::remove_file(pending_path(dir)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(format!("{}: {e}", pending_path(dir).display())),
    }
}

/// The mon operations the sed-opal prepare needs (spec c.1 step 3), abstracted for the FakeDrive tests.
pub trait OpalMon {
    /// `config-key get` as `client.osd-lockbox.<uuid>`, each call a fresh mon session; `Ok(None)` = ENOENT (the key
    /// is not stored); [`FetchError::AuthRejected`] = the mon rejected the lockbox credential (the entity does not
    /// exist, or `lockbox_secret` is not its key). `lockbox_secret` is the lockbox cephx secret the caller already
    /// resolved (the production impl derives the credential from it).
    fn get_dmcrypt_key(
        &mut self,
        uuid: &str,
        lockbox_secret: &str,
    ) -> Result<Option<Secret>, FetchError>;
    /// `osd new` with `cephx_secret` + `cephx_lockbox_secret` + `dmcrypt_key` (spec a.1). Idempotent (spec a.3): `r = 0`
    /// only if the mon holds exactly these secrets afterwards, `-EEXIST` if it holds different ones.
    fn osd_new(
        &mut self,
        uuid: &str,
        cephx_secret: &str,
        lockbox_secret: &str,
        dmcrypt_key: &str,
    ) -> Result<i64, String>;
    /// The read-back after `osd new` found no committed lockbox entity / config-key yet (spec a.3): the mon answers
    /// `osd new` once its OSD map commits, while the auth entity and the config-key land in the auth and config-key
    /// services' own, later Paxos proposals. Wait one commit interval before read-back attempt `attempt + 1`; `false` =
    /// the commit budget is spent (a `WARNING TIMEOUT` line was printed), the read-back result stands.
    fn await_commit(&mut self, attempt: u32) -> bool;
}

/// Read-back attempts after `osd new` while the mon has not committed the lockbox entity / config-key yet: one mon
/// commit interval each ([`COMMIT_PAUSE`]); the mon proposes pending service changes within about a second.
pub const COMMIT_TRIES: u32 = 30;
/// One mon commit interval between two read-back attempts.
pub const COMMIT_PAUSE: std::time::Duration = std::time::Duration::from_secs(1);

/// Why the key custody could not be proven before the drive is touched. The drive is never touched after any of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Custody {
    /// The lockbox read-back returned a different value than the one `osd new` stored.
    Mismatch,
    /// `osd new` succeeded but the key is not readable back as the lockbox entity: the underlying mon error (auth
    /// rejection reason, ENOENT, a mon error reply, a timeout) is carried, never dropped.
    NotReadable(FetchError),
    /// This prepare verified a key earlier (pending `key_check`) and the mon no longer has one: never a second key.
    KeyLost,
    /// The mon's key differs from the one this prepare verified earlier (pending `key_check`).
    KeyChanged,
}

/// Why the Opal prepare failed. Every variant carries an operator-facing message; [`PrepareError::exit_code`] maps it.
#[derive(Debug)]
pub enum PrepareError {
    /// The c.0 gate refused the drive (exit 3): never fall back to unencrypted.
    Refused(Refusal),
    /// The erase guard refused: the device is not empty and `--wipe` was not given (exit 3).
    Unsafe(String),
    /// A mon-side failure fetching the key (exit 1).
    Fetch(FetchError),
    /// `osd new` failed (exit 1; an `-EEXIST` means the mon holds different secrets for this uuid).
    OsdNew(String),
    /// Key custody not proven (exit 3): see [`Custody`]; the uuid is the OSD's.
    Custody(Custody, String),
    /// `--osd-uuid` contradicts the pending record of an interrupted prepare (exit 3): the identity is never switched
    /// mid-provisioning.
    UuidMismatch { pending: String, requested: String },
    /// The `dmcrypt_key` could not be generated, or it does not derive a PIN or a store root secret (exit 1).
    Pin(String),
    /// A drive ioctl failed: exit 3 when an operator must act (not factory, partial, unverified SID, failed rollback, a
    /// rejected PIN), exit 1 for a transient error or a completed rollback.
    Drive(SedError),
    /// Rootfs file I/O (pending record, lockbox keyring) (exit 1).
    Io(String),
}

impl PrepareError {
    /// The process exit code: 3 = refused, an operator must act first; 1 = runtime error, a re-run may succeed.
    pub fn exit_code(&self) -> i32 {
        match self {
            PrepareError::Refused(_) | PrepareError::Unsafe(_) => 3,
            PrepareError::UuidMismatch { .. } => 3,
            // A custody failure is an operator matter, except a mon that never answered the read-back: that one is
            // transient (the key is in the mon, the re-run verifies it again).
            PrepareError::Custody(Custody::NotReadable(FetchError::Timeout), _) => 1,
            PrepareError::Custody(..) => 3,
            PrepareError::Drive(
                SedError::NotFactory(_)
                | SedError::PartialProvision(_)
                | SedError::SidUnverified { .. }
                | SedError::RollbackFailed { .. }
                | SedError::AuthFailed
                | SedError::LockedOut,
            ) => 3,
            _ => 1,
        }
    }
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrepareError::Refused(r) => write!(f, "sed-opal: {r}"),
            PrepareError::Unsafe(m) => write!(f, "sed-opal: {m}"),
            PrepareError::Fetch(e) => write!(f, "sed-opal: {e}"),
            PrepareError::OsdNew(e) => write!(f, "sed-opal: {e}"),
            PrepareError::Custody(Custody::Mismatch, u) => write!(
                f,
                "sed-opal: the mon returned a different dm-crypt key for {u} than the one osd new stored (read-back \
                 mismatch); the drive was not touched"
            ),
            PrepareError::Custody(Custody::NotReadable(why), u) => write!(
                f,
                "sed-opal: osd new succeeded but the dm-crypt key of {u} is not readable back as \
                 client.osd-lockbox.{u}: {why}; the drive was not touched (check the lockbox entity and its caps)"
            ),
            PrepareError::Custody(Custody::KeyLost, u) => write!(
                f,
                "sed-opal: this prepare already verified a dm-crypt key for {u} in the mon, and the mon no longer has \
                 it; refusing to generate a second key. Restore it with `croit-flashstore-tool sed-key-import`, or, if \
                 the drive is to be discarded, `sed-reset` it and remove the OSD dir's sed-opal-pending and \
                 lockbox.keyring before re-running"
            ),
            PrepareError::Custody(Custody::KeyChanged, u) => write!(
                f,
                "sed-opal: the mon's dm-crypt key for {u} is not the one this prepare verified earlier (key check \
                 mismatch); refusing. Restore the original with `croit-flashstore-tool sed-key-import`"
            ),
            PrepareError::UuidMismatch { pending, requested } => write!(
                f,
                "sed-opal: this OSD dir already holds a pending prepare for uuid {pending}, not --osd-uuid \
                 {requested}: the mon key and the drive's Admin1 PIN are bound to that uuid, so the identity is \
                 never switched mid-provisioning. Re-run with --osd-uuid {pending} (or without --osd-uuid) to \
                 finish this OSD; for a different OSD, run `croit-flashstore-tool sed-reset` on the drive and \
                 remove the OSD dir's sed-opal-pending and lockbox.keyring first"
            ),
            PrepareError::Pin(e) => write!(f, "sed-opal: {e}"),
            PrepareError::Drive(e) => write!(f, "sed-opal: {e}"),
            PrepareError::Io(m) => write!(f, "sed-opal: {m}"),
        }
    }
}

/// The resolved Opal inputs the store mkfs reuses (c.6): the identical uuid + three secrets, and the key's check value
/// for the marker. The `dmcrypt_key` is in memory only (the derived PINs are consumed by [`provision`] and never
/// returned: the mkfs does not need them). `Debug` is redacted (every secret is a [`Secret`]).
#[derive(Debug)]
pub struct Resolved {
    pub uuid: String,
    pub cephx_secret: Secret,
    pub lockbox_secret: Secret,
    pub dmcrypt_key: Secret,
    pub key_check: String,
}

/// c.1 steps 3-4, write-then-verify: pick the candidate key, store it, read it back.
///
/// - candidate: the mon's key if it has one (a re-run), else a freshly generated one. With a `pending_check` (an
///   earlier run of this prepare already verified a key) a missing mon key is [`Custody::KeyLost`] and a different one
///   [`Custody::KeyChanged`]: a second key is never generated once a key may have reached the drive.
/// - the candidate must derive a PIN (format check) before anything is stored;
/// - `osd new` with the three secrets (idempotent: `r = 0` only if the mon then holds exactly this key);
/// - a fresh lockbox `config-key get` must return it byte for byte ([`Custody::NotReadable`] / [`Custody::Mismatch`]).
///
/// Returns the verified key and its check value.
pub fn resolve_dmcrypt_key(
    uuid: &str,
    cephx_secret: &str,
    lockbox_secret: &str,
    pending_check: Option<&str>,
    mon: &mut dyn OpalMon,
) -> Result<(Secret, String), PrepareError> {
    let custody = |c| PrepareError::Custody(c, uuid.to_owned());
    let check = |k: &Secret| key_check(k.expose()).map_err(|e| PrepareError::Pin(e.to_string()));
    // Before `osd new` committed, the lockbox entity does not exist yet: an auth rejection means "no key yet" here
    // (spec c.1 step 3), exactly like ENOENT. A corrupted `lockbox.keyring` surfaces as an `osd new` `-EEXIST`
    // (secrets do not match), never silently; after `osd new` a rejection is [`Custody::NotReadable`] with the
    // rejection's reason.
    let get = |mon: &mut dyn OpalMon| match mon.get_dmcrypt_key(uuid, lockbox_secret) {
        Err(FetchError::AuthRejected(_)) => Ok(None),
        r => r.map_err(PrepareError::Fetch),
    };
    // The read-back after `osd new` must not fold an error into "no key": every reason the mon gave is carried into
    // the refusal (an auth rejection with its reason, ENOENT, a mon error reply, a timeout).
    let read_back = |mon: &mut dyn OpalMon| -> Result<Option<Secret>, Custody> {
        match mon.get_dmcrypt_key(uuid, lockbox_secret) {
            Ok(k) => Ok(k),
            Err(e) => Err(Custody::NotReadable(e)),
        }
    };
    let existing = get(mon)?;
    let candidate = match (existing, pending_check) {
        (None, Some(_)) => return Err(custody(Custody::KeyLost)),
        (None, None) => generate_dmcrypt_key().map_err(PrepareError::Pin)?,
        (Some(k), Some(c)) => {
            if check(&k)? != c {
                return Err(custody(Custody::KeyChanged));
            }
            k
        }
        (Some(k), None) => k,
    };
    derive_pins(candidate.expose()).map_err(|e| PrepareError::Pin(e.to_string()))?;
    let kc = check(&candidate)?;
    mon.osd_new(uuid, cephx_secret, lockbox_secret, candidate.expose())
        .map_err(PrepareError::OsdNew)?;
    // Until the mon committed the auth entity and the config-key, the lockbox sees an auth rejection or ENOENT: those two
    // answers wait for the commit (bounded, loud); every other answer is final.
    let mut attempt = 0;
    let got = loop {
        match read_back(mon) {
            Ok(None) | Err(Custody::NotReadable(FetchError::AuthRejected(_)))
                if mon.await_commit(attempt) =>
            {
                attempt += 1;
            }
            r => break r,
        }
    };
    match got.map_err(custody)? {
        None => Err(custody(Custody::NotReadable(FetchError::NotFound))),
        Some(back) if back != candidate => Err(custody(Custody::Mismatch)),
        Some(_) => Ok((candidate, kc)),
    }
}

/// A fresh osd uuid + cephx secret + lockbox secret. The lockbox secret is returned base64 (the same text the
/// `lockbox.keyring` holds); its `CryptoKey` is derived from that text via [`crate::lockbox::key_from_keyring`].
fn new_secrets(osd_uuid: Option<&str>) -> Result<(String, Secret, Secret), PrepareError> {
    let uuid = match osd_uuid {
        Some(u) => Uuid::parse(u)
            .map(|_| u.to_owned())
            .map_err(|e| format!("--osd-uuid: {e}"))
            .map_err(PrepareError::Pin)?,
        None => cephx::challenge::random_uuid_v4()
            .map_err(|e| format!("random uuid: {e:?}"))
            .map_err(PrepareError::Pin)?
            .to_string(),
    };
    let now = cephx::UTime::new(denc::types::Time::now_secs() as u32, 0);
    let mk = |what: &str| {
        cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, now)
            .map_err(|e| format!("{what} generation: {e:?}"))
            .and_then(|k| key_secret(&k))
            .map_err(PrepareError::Pin)
    };
    Ok((uuid, mk("cephx_secret")?, mk("cephx_lockbox_secret")?))
}

/// c.1 steps 2-5, the custody half shared by `prepare --sed-opal` and `prepare --encrypt`: persist the OSD identity
/// (lockbox keyring before the pending record), resolve the `dmcrypt_key` (reuse the mon's, else generate), `osd new` it,
/// read it back as the lockbox entity in a fresh mon session and byte-compare, then record its check value so a re-run
/// reuses exactly this key. Nothing is written to the device here.
///
/// `pending` is the record an interrupted run left (its uuid identity is fixed, an explicit `--osd-uuid` must agree);
/// `None` starts a fresh OSD. `Err` = the custody was not proven: no key reached any device.
pub fn resolve_custody(
    dir: &Path,
    mon: &mut dyn OpalMon,
    osd_uuid: Option<&str>,
    pending: Option<&Pending>,
) -> Result<Resolved, PrepareError> {
    if let (Some(p), Some(u)) = (pending, osd_uuid)
        && p.uuid != u
    {
        // The mon key and the drive's Admin1 PIN are bound to that uuid: the identity is never switched mid-provisioning.
        return Err(PrepareError::UuidMismatch {
            pending: p.uuid.clone(),
            requested: u.to_owned(),
        });
    }
    let pending_check = pending.and_then(|p| p.key_check.clone());
    // 2. uuid + secrets, persisted (NOT the dmcrypt key) before any mon call.
    let (uuid, cephx_secret, lockbox_secret) = match pending {
        Some(p) => {
            let lockbox = read_lockbox_secret(dir, &p.uuid).map_err(PrepareError::Io)?;
            (p.uuid.clone(), p.cephx_secret.clone(), lockbox)
        }
        None => {
            let (uuid, cephx_secret, lockbox_secret) = new_secrets(osd_uuid)?;
            // The OSD dir must exist before the lockbox keyring + pending record land in it (c.6: they exist before
            // the mon allocates anything). The dir's ownership/mode is finalised by the store mkfs's `admit`/`complete`.
            std::fs::create_dir_all(dir)
                .map_err(|e| PrepareError::Io(format!("{}: {e}", dir.display())))?;
            // Crash-safety invariant: the lockbox keyring is written BEFORE the pending record, so a pending record's
            // presence implies the keyring exists. A crash between the two writes leaves a keyring without a pending
            // record, which the next run reads as a fresh prepare and overwrites (the mon was not called yet, so the
            // orphaned keyring refers to a uuid the mon has never seen).
            write_secret(
                &lockbox_path(dir),
                keyring_text(&uuid, lockbox_secret.expose()).as_bytes(),
            )
            .map_err(PrepareError::Io)?;
            write_pending(
                dir,
                &Pending {
                    uuid: uuid.clone(),
                    cephx_secret: cephx_secret.clone(),
                    key_check: None,
                },
            )?;
            (uuid, cephx_secret, lockbox_secret)
        }
    };

    // 3-4. resolve, store and read back the dmcrypt_key (write-then-verify; the device is not touched yet).
    let (dmcrypt_key, kc) = resolve_dmcrypt_key(
        &uuid,
        cephx_secret.expose(),
        lockbox_secret.expose(),
        pending_check.as_deref(),
        mon,
    )?;

    // 5. record which key this OSD uses before any credential leaves this process.
    if pending_check.is_none() {
        write_pending(
            dir,
            &Pending {
                uuid: uuid.clone(),
                cephx_secret: cephx_secret.clone(),
                key_check: Some(kc.clone()),
            },
        )?;
    }
    Ok(Resolved {
        uuid,
        cephx_secret,
        lockbox_secret,
        dmcrypt_key,
        key_check: kc,
    })
}

/// The custody of `prepare --encrypt` (adr 0763 point 10) without a drive to provision: the same identity, keyring,
/// pending record, `osd new` and read-back the Opal path runs, so both features share one mon key. The store mkfs (with
/// the root secret the key decodes to) and the rootfs marker are the caller's next steps.
pub fn prepare_store(
    dir: &Path,
    mon: &mut dyn OpalMon,
    osd_uuid: Option<&str>,
) -> Result<Resolved, PrepareError> {
    let pending = read_pending(dir).map_err(PrepareError::Io)?;
    resolve_custody(dir, mon, osd_uuid, pending.as_ref())
}

/// The store root secret of an OSD whose prepare already completed (adr 0763 point 9), resolved the way its first run
/// resolved it and read-only: the marker names the OSD uuid, `<dir>/lockbox.keyring` the lockbox entity, and the mon's
/// `dmcrypt_key` decodes to the very bytes the mkfs derived the store key from. No `osd new`, no pending record and no
/// marker write: a completed prepare re-run formats, publishes and finalizes nothing. `Ok(None)` when the marker names
/// no store (XTS) layer: a plain store needs no key.
pub fn existing_store_key(
    dir: &Path,
    mon: &mut dyn OpalMon,
) -> Result<Option<store::encrypt::RootSecret>, PrepareError> {
    let Some(marker) = read_marker(dir).map_err(PrepareError::Io)? else {
        return Ok(None);
    };
    if !marker.has_layer(LAYER_XTS) {
        return Ok(None);
    }
    let lockbox = read_lockbox_secret(dir, &marker.osd_fsid).map_err(PrepareError::Io)?;
    let key = match mon.get_dmcrypt_key(&marker.osd_fsid, lockbox.expose()) {
        Ok(Some(k)) => k,
        Ok(None) => return Err(PrepareError::Custody(Custody::KeyLost, marker.osd_fsid)),
        Err(why) => {
            return Err(PrepareError::Custody(
                Custody::NotReadable(why),
                marker.osd_fsid,
            ));
        }
    };
    // The marker records the check value of the key its prepare proved: a different key is another OSD's store.
    if let Some(want) = &marker.key_check {
        let got = key_check(key.expose()).map_err(|e| PrepareError::Pin(e.to_string()))?;
        if &got != want {
            return Err(PrepareError::Custody(Custody::KeyChanged, marker.osd_fsid));
        }
    }
    osd::lockbox::root_secret_from_dmcrypt_key(key.expose().as_bytes())
        .map(Some)
        .map_err(|e| {
            PrepareError::Pin(format!(
                "the mon's dmcrypt_key of {} does not decode to the store root secret: {e}",
                marker.osd_fsid
            ))
        })
}

/// c.1, the drive half of `prepare --sed-opal` (see the module docs for the order). Crash-safe and idempotent: a crash
/// at any step leaves the drive either unprovisioned (Locking off; at worst owned with the public SID, which
/// `sed-reset` reverts without any secret) or provisioned with the key that is in the mon, and a re-run reuses that
/// key. `erase_ok` is the caller's erase guard, called only before a fresh provisioning (whose rollback crypto-erases
/// the drive) and handed the very device handle this call holds: `Err` = refuse. A caller that holds the drive's
/// exclusive claim (adr 0103) passes the guarded handle, so the guard reads the claimed device instead of opening it a
/// second time. The store mkfs, the rootfs marker and the pending removal are the caller's next steps
/// (c.1 steps 5-6).
pub fn prepare_opal<D: SedDevice>(
    dir: &Path,
    dev: &mut D,
    ns_count: u32,
    tier: Tier,
    mon: &mut dyn OpalMon,
    osd_uuid: Option<&str>,
    erase_ok: &mut dyn FnMut(&mut D) -> Result<(), String>,
) -> Result<Resolved, PrepareError> {
    // 1. c.0 gate (read-only, before any mutation or mon call). `resume` = our own interrupted prepare that already
    // verified its key, the only case where a LockingEnabled drive may be ours.
    let pending = read_pending(dir).map_err(PrepareError::Io)?;
    // The pending record fixes the OSD identity of an interrupted prepare: an explicit --osd-uuid must agree with it.
    // The mon key and the drive's Admin1 PIN are bound to that uuid, so the identity is never switched here.
    if let (Some(p), Some(u)) = (&pending, osd_uuid)
        && p.uuid != u
    {
        return Err(PrepareError::UuidMismatch {
            pending: p.uuid.clone(),
            requested: u.to_owned(),
        });
    }
    let pending_check = pending.as_ref().and_then(|p| p.key_check.clone());
    let discovery = dev.discovery().map_err(PrepareError::Drive)?;
    gate(&discovery, ns_count, tier, pending_check.is_some()).map_err(PrepareError::Refused)?;
    let fresh = !discovery.locking.is_some_and(|l| l.enabled);
    if fresh {
        // A factory drive is required (nothing sent yet), and its rollback would crypto-erase it.
        preflight(&discovery).map_err(PrepareError::Drive)?;
        erase_ok(dev).map_err(PrepareError::Unsafe)?;
    }

    // 2-5. identity, key custody and the key check (the shared half; nothing reaches the drive yet).
    let r = resolve_custody(dir, mon, osd_uuid, pending.as_ref())?;
    let uuid = r.uuid.clone();
    let pins = derive_pins(r.dmcrypt_key.expose()).map_err(|e| PrepareError::Pin(e.to_string()))?;

    // 6. the drive: factory -> step-wise provisioning with rollback; our own Locking SP -> resume.
    let drive = if fresh {
        provision(dev, &pins)
    } else {
        resume(dev, &pins)
    };
    // A SID that did not verify is the one state a PSID might be needed for (spec g): record it durably and loudly.
    if let Err(e @ SedError::SidUnverified { .. }) = &drive {
        let p = journal_path(dir);
        match journal(dir, "sid-unverified", &e.to_string()) {
            Ok(()) => eprintln!(
                "croit-flashstore-tool: ERROR sed-opal: the SID did not verify after TAKE_OWNERSHIP (osd uuid {uuid}); \
                 recorded in {}",
                p.display()
            ),
            Err(j) => eprintln!(
                "croit-flashstore-tool: ERROR sed-opal: the SID did not verify after TAKE_OWNERSHIP (osd uuid {uuid}); \
                 the drive journal could not be written: {j}"
            ),
        }
    }
    drive.map_err(PrepareError::Drive)?;

    Ok(r)
}

/// c.1 step 6: write the rootfs `sed-opal` marker (after the store commit) and delete `sed-opal-pending`.
pub fn finalize(dir: &Path, marker: &Marker) -> Result<(), String> {
    write_secret(
        &marker_path(dir),
        serde_json::to_string(marker)
            .map_err(|e| format!("marker: {e}"))?
            .as_bytes(),
    )?;
    match std::fs::remove_file(pending_path(dir)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", pending_path(dir).display())),
    }
}

/// Parse `--osd-uuid` (or reuse nothing): the uuid the sed-opal prepare records. `Ok(None)` = generate fresh.
pub fn osd_uuid_arg(a: &[String]) -> Result<Option<String>, String> {
    crate::arg(a, "--osd-uuid")
        .map(|u| {
            Uuid::parse(&u)
                .map(|_| u)
                .map_err(|e| format!("--osd-uuid: {e}"))
        })
        .transpose()
}

/// The production [`OpalMon`]: `config-key get` as `client.osd-lockbox.<uuid>` ([`crate::lockbox::fetch_dmcrypt_key`])
/// and `osd new` as the bootstrap entity ([`crate::lockbox::osd_new_lockbox`]).
pub struct RealOpalMon<'a> {
    pub mon_host: &'a str,
    pub cluster_fsid: Uuid,
    pub entity: &'a str,
    pub bkey: Option<cephx::CryptoKey>,
    pub id: Option<i64>,
    pub class: &'a str,
    pub timeout: std::time::Duration,
}

impl OpalMon for RealOpalMon<'_> {
    fn await_commit(&mut self, attempt: u32) -> bool {
        if attempt + 1 >= COMMIT_TRIES {
            eprintln!(
                "WARNING TIMEOUT lockbox read-back after osd new exceeded {}s (mon_host {}: the auth entity / config-key \
                 never became readable)",
                COMMIT_TRIES as u64 * COMMIT_PAUSE.as_secs(),
                self.mon_host
            );
            return false;
        }
        std::thread::sleep(COMMIT_PAUSE);
        true
    }
    fn get_dmcrypt_key(
        &mut self,
        uuid: &str,
        lockbox_secret: &str,
    ) -> Result<Option<Secret>, FetchError> {
        let key = crate::lockbox::key_from_keyring(
            &crate::lockbox::keyring_text(uuid, lockbox_secret),
            uuid,
        )?;
        match crate::lockbox::fetch_dmcrypt_key(
            self.mon_host,
            self.cluster_fsid,
            uuid,
            &key,
            self.timeout,
        ) {
            Ok(k) => Ok(Some(k)),
            Err(FetchError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn osd_new(
        &mut self,
        uuid: &str,
        cephx_secret: &str,
        lockbox_secret: &str,
        dmcrypt_key: &str,
    ) -> Result<i64, String> {
        crate::lockbox::osd_new_lockbox(&crate::lockbox::OsdNewLockbox {
            mon_host: self.mon_host,
            cluster_fsid: self.cluster_fsid,
            entity: self.entity,
            bkey: self.bkey.clone(),
            uuid,
            id: self.id,
            class: self.class,
            secrets: crate::lockbox::OsdNewSecrets {
                cephx_secret,
                cephx_lockbox_secret: lockbox_secret,
                dmcrypt_key,
            },
            timeout: self.timeout,
        })
    }
}

// ---- sed-unlock (c.2) ----

/// Whether the controller identity about to be unlocked matches the marker (spec c.2 step 3). The serial is the strong
/// identity (both sides must be non-empty and equal); the model is compared too when both sides carry it. `firmware` is
/// deliberately not part of the match: a firmware upgrade must never make an OSD's own drive "foreign".
pub fn identity_matches(marker: &Marker, serial: &str, model: &str) -> bool {
    !marker.serial.is_empty()
        && serial == marker.serial
        && (marker.model.is_empty() || model.is_empty() || model == marker.model)
}

/// What [`unlock_opal`] did.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub enum Unlocked {
    /// No rootfs `sed-opal` marker and the drive's Locking SP is provably inactive: nothing to do (exit 0).
    NotEncrypted,
    /// The global range is unlocked (already was, or unlocked now).
    Unlocked,
}

/// Why the Opal unlock failed. No variant carries the key or a PIN. Shared by `sed-unlock` and `sed-lock`: both fetch
/// the key and open the same drive, so the mon and drive failure modes (and [`unlock_exit`]) are the same.
#[derive(Debug)]
pub enum UnlockError {
    /// The controller identity does not match the marker: a foreign or swapped drive (exit 3).
    Foreign(String),
    /// No rootfs marker, but the drive's Locking SP is active (or the drive cannot be probed): the OSD is encrypted
    /// and never starts without its unlock (exit 3, adr 0758 am. 3).
    MarkerMissing(String),
    /// The mon returned a key whose check value differs from the marker's: the mon key was replaced. Refused before any
    /// drive authentication (exit 3): restore the right key with `sed-key-import`.
    KeyMismatch,
    /// Fetching the mon `dmcrypt_key` failed (exit 1; ENOENT = the key was purged).
    Fetch(FetchError),
    /// The fetched key does not derive a PIN (exit 1).
    Pin(String),
    /// A drive ioctl failed (exit 3 for a rejected PIN, a locked-out authority, or an unknown Admin1 — never
    /// re-attempted automatically, every attempt burns the drive's TryLimit; exit 1 for a transient drive error).
    Drive(SedError),
    /// Rootfs file I/O (marker, lockbox keyring) (exit 1).
    Io(String),
}

impl fmt::Display for UnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnlockError::Foreign(m) => write!(f, "sed-opal: {m}"),
            UnlockError::MarkerMissing(m) => f.write_str(m),
            UnlockError::KeyMismatch => write!(
                f,
                "sed-opal: the mon's dm-crypt key for this OSD does not match the key check in the OSD marker (the mon \
                 key was replaced): the drive was not touched; restore the original key with \
                 `croit-flashstore-tool sed-key-import`"
            ),
            UnlockError::Fetch(FetchError::NotFound) => write!(
                f,
                "sed-opal: the mon has no dm-crypt key for this OSD (osd purged, or mon store lost): restore it from the \
                 escrow file with `croit-flashstore-tool sed-key-import`; without one the data is lost and \
                 `croit-flashstore-tool sed-reset` makes the drive reusable"
            ),
            UnlockError::Fetch(FetchError::AuthRejected(w)) => write!(
                f,
                "sed-opal: the mon rejected this OSD's lockbox credential ({w}): the lockbox entity was removed (osd \
                 purged) or the OSD dir's lockbox.keyring does not match it. The key itself may still be in the mon: \
                 export it as an admin (`croit-flashstore-tool sed-key-export --id N --name client.admin --keyring F \
                 --out FILE`) and restore key and lockbox entity with `croit-flashstore-tool sed-key-import --id N --in \
                 FILE`; the drive was not touched"
            ),
            UnlockError::Fetch(e) => write!(f, "sed-opal: {e}"),
            UnlockError::Pin(e) => write!(f, "sed-opal: {e}"),
            UnlockError::Drive(e) => write!(f, "sed-opal: {e}"),
            UnlockError::Io(m) => write!(f, "sed-opal: {m}"),
        }
    }
}

/// The exit code of an [`UnlockError`] (shared by `sed-unlock` and `sed-lock`): 3 for a refused drive (identity
/// mismatch, a replaced mon key, a rejected PIN or a locked-out authority — never re-attempted automatically, every
/// attempt burns the drive's TryLimit), 1 otherwise (transient: mon unreachable past the wait budget, I/O, ...; the
/// drive was not touched by a mon failure, and the unit can simply be restarted once the mons are back).
pub fn unlock_exit(e: &UnlockError) -> i32 {
    match e {
        UnlockError::Foreign(_) | UnlockError::KeyMismatch | UnlockError::MarkerMissing(_) => 3,
        UnlockError::Drive(SedError::AuthFailed | SedError::LockedOut) => 3,
        _ => 1,
    }
}

/// `flashstore_sed_unlock_wait` default (seconds): how long `sed-unlock` waits for the mon at boot before giving up
/// (F3). After a full-site power outage the mons can come up later than the OSD hosts; `sed-unlock` then retries the
/// lockbox fetch for this budget instead of failing after one session.
pub const SED_UNLOCK_WAIT_DEFAULT: u64 = 600;

/// `flashstore_sed_unlock_wait` from the conf (whole seconds, default [`SED_UNLOCK_WAIT_DEFAULT`]). A value that does
/// not parse is refused loudly (a typo must never silently become the default).
pub fn sed_unlock_wait(opts: &BTreeMap<String, String>) -> Result<Duration, String> {
    match opts.get("flashstore_sed_unlock_wait") {
        Some(v) => v
            .trim()
            .parse::<u64>()
            .map(Duration::from_secs)
            .map_err(|_| format!("bad flashstore_sed_unlock_wait {v:?} (seconds)")),
        None => Ok(Duration::from_secs(SED_UNLOCK_WAIT_DEFAULT)),
    }
}

/// The fetch name of the `sed-unlock`/`sed-lock` timeout lines.
const WHAT: &str = "sed-unlock mon fetch";

/// c.2 / F3: fetch the `dmcrypt_key` as the lockbox, retrying connection/timeout errors for up to `wait` (the mons may
/// come up later than the OSD host after a full-site power outage). One attempt is a full `MON_TIMEOUT` mon-hunting
/// session (the mon client hunts with its own backoff inside each session), so the loop reports the
/// `osd::lockbox::progress_timeout_line` every `MON_TIMEOUT` and, once the budget is spent, the
/// `osd::lockbox::final_timeout_line` and [`FetchError::Timeout`]. Only [`FetchError::Timeout`] is retried; an answered
/// error (ENOENT, EACCES, auth-rejected) — or a missing key ([`Ok(None)`], the ENOENT the production mon maps) — returns
/// immediately. The retry loop itself is [`osd::lockbox::fetch_with_wait`], shared with the daemon's start-up store-key
/// fetch (adr 0763 point 13).
pub fn fetch_key_retrying(
    uuid: &str,
    secret: &str,
    mon: &mut dyn OpalMon,
    wait: Duration,
    osd: &str,
) -> Result<Secret, FetchError> {
    osd::lockbox::fetch_with_wait(|| mon.get_dmcrypt_key(uuid, secret), wait, WHAT, osd)
}

/// The identity check of c.2 step 3 as an [`UnlockError`].
pub fn check_identity(marker: &Marker, serial: &str, model: &str) -> Result<(), UnlockError> {
    if identity_matches(marker, serial, model) {
        Ok(())
    } else {
        Err(UnlockError::Foreign(format!(
            "controller serial/model ({serial:?}/{model:?}) do not match the OSD marker ({}/{}): foreign or swapped drive",
            marker.serial, marker.model
        )))
    }
}

/// c.2 step 2, everything before the drive is touched: read the lockbox keyring, fetch the key as the lockbox (retrying
/// mon connection/timeout errors for `wait`, F3), compare its check value with the marker's (a replaced mon key is
/// refused without spending a drive authentication) and derive the PIN. A mon outage past `wait` returns
/// [`UnlockError::Fetch`] with [`FetchError::Timeout`] and the drive untouched.
pub fn fetch_unlock_pins(
    dir: &Path,
    marker: &Marker,
    mon: &mut dyn OpalMon,
    wait: Duration,
    osd: &str,
) -> Result<Pins, UnlockError> {
    let secret = read_lockbox_secret(dir, &marker.osd_fsid).map_err(UnlockError::Io)?;
    let dmcrypt = fetch_key_retrying(&marker.osd_fsid, secret.expose(), mon, wait, osd)
        .map_err(UnlockError::Fetch)?;
    if let Some(want) = &marker.key_check {
        let got = key_check(dmcrypt.expose()).map_err(|e| UnlockError::Pin(e.to_string()))?;
        if &got != want {
            return Err(UnlockError::KeyMismatch);
        }
    }
    derive_pins(dmcrypt.expose()).map_err(|e| UnlockError::Pin(e.to_string()))
}

/// c.2 step 4: unlock the global range (already unlocked -> no-op; a wrong PIN is never retried).
pub fn unlock_with<D: SedDevice>(dev: &mut D, pins: &Pins) -> Result<(), UnlockError> {
    unlock(dev, pins).map_err(UnlockError::Drive)
}

/// c.8 step 4: lock the global range read+write (already locked -> no-op; a wrong PIN is never retried). `Ok(changed)`
/// is false when the range was already locked: that is the `changed` field of the `sed-lock` output.
pub fn lock_with<D: SedDevice>(dev: &mut D, pins: &Pins) -> Result<bool, UnlockError> {
    lock(dev, pins).map_err(UnlockError::Drive)
}

/// c.2 Unlock at start, composed: marker -> layer set -> identity -> [`fetch_unlock_pins`] -> [`unlock_with`].
/// `serial`/`model` are the identity of the controller about to be touched (read from sysfs by the caller). `osd` is the
/// progress-line context (e.g. `osd.1`). `Ok(NotEncrypted)` only when there is no marker (and the drive's Locking SP is
/// provably inactive) or the marker names the store layer only (and the drive's Locking SP is inactive); a missing
/// marker next to a LockingEnabled (or unprobeable) drive refuses ([`UnlockError::MarkerMissing`], adr 0758 am. 3), and
/// so does a marker whose layer set is not one this build writes. The CLI runs the same steps with the device opened
/// only after the key is in hand.
#[cfg(test)]
pub fn unlock_opal<D: SedDevice>(
    dir: &Path,
    dev: &mut D,
    serial: &str,
    model: &str,
    mon: &mut dyn OpalMon,
    wait: Duration,
    osd: &str,
) -> Result<Unlocked, UnlockError> {
    let Some(marker) = read_marker(dir).map_err(UnlockError::Io)? else {
        return match not_encrypted_or_refuse(dir, drive_locking(dev)) {
            Ok(()) => Ok(Unlocked::NotEncrypted),
            Err(m) => Err(UnlockError::MarkerMissing(m)),
        };
    };
    // A marker whose layer set is not one this build writes is refused, never read as plain.
    let layers = marker.layers().map_err(UnlockError::MarkerMissing)?;
    if !layers.opal {
        return match store_layer_only_or_refuse(dir, drive_locking(dev)) {
            Ok(()) => Ok(Unlocked::NotEncrypted),
            Err(m) => Err(UnlockError::MarkerMissing(m)),
        };
    }
    check_identity(&marker, serial, model)?;
    let pins = fetch_unlock_pins(dir, &marker, mon, wait, osd)?;
    unlock_with(dev, &pins)?;
    Ok(Unlocked::Unlocked)
}

// ---- sed-reset / sed-psid-revert / zap (c.3, c.5) ----

/// Why a zap (c.3) failed.
#[derive(Debug)]
pub enum ZapError {
    /// The Revert ioctl failed (the drive is untouched on an auth failure; exit 1).
    Drive(SedError),
    /// Removing the marker / keyring after the revert failed (exit 1; the drive is already reverted).
    Io(String),
}

impl fmt::Display for ZapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZapError::Drive(e) => write!(f, "sed-opal: {e}"),
            ZapError::Io(m) => write!(f, "sed-opal: {m}"),
        }
    }
}

/// c.3 Zap/destroy (the drive half of `croit-flashstore-tool sed-reset --id N`): Revert TPer with the public SID
/// (crypto-erase + factory state), verify LockingEnabled is clear via Level 0 Discovery, then remove the rootfs
/// `sed-opal` marker + `lockbox.keyring`. No mon key is needed (the SID is the public constant). The
/// `--yes-destroy-all-data` guard is the caller's responsibility, checked before this is reached. A Revert that
/// leaves LockingEnabled set fails here and keeps the marker + keyring (the drive is not confirmed reusable).
pub fn zap_opal<D: SedDevice>(dir: &Path, dev: &mut D) -> Result<(), ZapError> {
    use sedopal::revert;
    revert(dev).map_err(ZapError::Drive)?;
    for p in [marker_path(dir), lockbox_path(dir)] {
        match std::fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(ZapError::Io(format!("{}: {e}", p.display()))),
        }
    }
    Ok(())
}

/// Conf key that enables the sed-opal commands that touch a drive or the lockbox (`prepare --sed-opal`, `sed-unlock`,
/// `sed-reset`, `sed-psid-revert`). Off by default: the feature stays disabled until the hardware gate of
/// doc/spec/sed-opal.md has passed on a real drive. The read-only `sed-status`, `list` and `inspect` are not gated.
pub const ENABLE_KEY: &str = "flashstore_sed_opal_enable";

/// The refusal message when the gate is closed. Names the key so the operator knows what the switch is.
fn gate_closed(why: &str) -> String {
    format!(
        "sed-opal support is disabled ({why}): it stays off until the hardware gate (doc/spec/sed-opal.md) has \
         passed; set {ENABLE_KEY} = true in the conf to enable it at your own risk"
    )
}

/// `Ok` when `flashstore_sed_opal_enable` is true in the effective options; otherwise the refusal (exit 3). A value that
/// is not a boolean refuses too (a typo never enables a drive-altering feature).
pub fn require_enabled(opts: &BTreeMap<String, String>) -> Result<(), String> {
    match opts.get(ENABLE_KEY).map(|v| v.trim().to_ascii_lowercase()) {
        Some(v) if matches!(v.as_str(), "true" | "yes" | "on" | "1") => Ok(()),
        Some(v) if matches!(v.as_str(), "false" | "no" | "off" | "0") => {
            Err(gate_closed(&format!("{ENABLE_KEY} = false")))
        }
        Some(v) => Err(gate_closed(&format!(
            "{ENABLE_KEY} = {v:?} is not a boolean"
        ))),
        None => Err(gate_closed(&format!("{ENABLE_KEY} is not set"))),
    }
}

/// [`require_enabled`] for a command without a target OSD (`--device`, bare `prepare`): the conf named by `--conf` /
/// `--cluster` (absent default conf = closed). Must run before any device is opened.
pub fn require_enabled_for(a: &[String]) -> Result<(), String> {
    let cl = osddir::cluster_from_args(a)?;
    let conf = crate::devopen::optional_conf(a, &cl)?;
    require_enabled(&conf.for_osd(-1))
}

/// Require the explicit destructive flag; `Err` (the refusal message, exit 3) when absent. Checked by every destructive
/// command BEFORE any device is opened or any ioctl is sent.
pub fn require_destroy(a: &[String]) -> Result<(), String> {
    if crate::flag(a, "--yes-destroy-all-data") {
        Ok(())
    } else {
        Err(
            "this command crypto-erases all data on the drive; pass --yes-destroy-all-data to confirm"
                .into(),
        )
    }
}

/// Where `sed-psid-revert` reads the label PSID from: `--psid-file FILE` (a regular file, no group/other access) or,
/// without it, one line on stdin. The PSID never travels on the command line (visible in `ps` and shell history):
/// `--psid` is refused. The value is trimmed, must be non-empty, and is held zeroizing; it is never printed or logged.
pub fn read_psid(
    a: &[String],
    stdin: &mut dyn std::io::BufRead,
) -> Result<zeroize::Zeroizing<String>, String> {
    if a.iter().any(|x| x == "--psid" || x.starts_with("--psid=")) {
        return Err(
            "--psid was removed (a PSID on the command line leaks via ps and shell history): pass --psid-file FILE \
             (mode 0600) or type it on stdin"
                .into(),
        );
    }
    let raw = match crate::arg(a, "--psid-file") {
        Some(path) => read_psid_file(Path::new(&path))?,
        None => {
            let mut line = zeroize::Zeroizing::new(String::new());
            stdin
                .read_line(&mut line)
                .map_err(|e| format!("reading the PSID from stdin: {e}"))?;
            line
        }
    };
    let psid = zeroize::Zeroizing::new(raw.trim().to_owned());
    if psid.is_empty() {
        return Err("empty PSID".into());
    }
    Ok(psid)
}

/// Read a `--psid-file`: it must be a regular file with no group/other permission bits (`mode & 0o077 == 0`).
pub fn read_psid_file(path: &Path) -> Result<zeroize::Zeroizing<String>, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{}: mode {mode:o} lets group/other read the PSID; chmod 600 it",
                path.display()
            ));
        }
    }
    read_secret_file(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// What an OSD's at-rest encryption is, as every reporting path must show it (spec f, adr 0763 point 10): the rootfs
/// marker's layers cross-checked against the drive's own Locking state and the store's superblock. The marker lives in the
/// daemon-writable OSD dir, so a missing marker alone is never proof that an OSD is unencrypted (adr 0758 am. 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    /// Drive-side (Opal) only, or Opal's Locking SP active: encrypted, never reported as plain.
    Opal,
    /// Store-side (XTS) only: `encrypted=xts` in the marker or `FEAT_ENCRYPTED` in the store superblock.
    Xts,
    /// Both layers on one OSD (adr 0763 point 11).
    OpalXts,
    /// No marker, no active Locking SP and a plain store: provably not encrypted.
    NotEncrypted,
    /// No marker and the drive or the store could not be probed: never claim "not encrypted" (fail closed).
    Unknown,
}

impl Encryption {
    /// The `encrypted` column of `list`/`inspect`/`sed-status` (`unknown`, never `none`, when unprobeable).
    pub fn as_str(self) -> &'static str {
        match self {
            Encryption::Opal => LAYER_OPAL,
            Encryption::Xts => LAYER_XTS,
            Encryption::OpalXts => LAYER_OPAL_XTS,
            Encryption::NotEncrypted => "none",
            Encryption::Unknown => "unknown",
        }
    }

    /// Does the OSD carry the drive-side (Opal) layer?
    pub fn is_opal(self) -> bool {
        matches!(self, Encryption::Opal | Encryption::OpalXts)
    }
}

/// The marker x drive x store cross-check (spec f): `locking` is the drive's LockingEnabled flag (`None` = not probed,
/// or the probe failed), `store` the store superblock's `FEAT_ENCRYPTED` (`None` = not probed). LockingEnabled or an
/// encrypted store without a marker is an encrypted OSD whose marker is gone, not a plain one. The marker's layers win
/// when it exists (it carries which layer an OSD has); without it the two probes decide.
pub fn encryption_of(
    marker: Option<&Marker>,
    locking: Option<bool>,
    store: Option<bool>,
) -> Encryption {
    if let Some(m) = marker {
        return match m.layers() {
            Ok(Layers {
                opal: true,
                xts: true,
            }) => Encryption::OpalXts,
            Ok(Layers {
                opal: true,
                xts: false,
            }) => Encryption::Opal,
            Ok(Layers {
                opal: false,
                xts: true,
            }) => Encryption::Xts,
            // an unreadable layer set is never "none": fail closed
            Ok(_) | Err(_) => Encryption::Unknown,
        };
    }
    match (locking == Some(true), store == Some(true), locking) {
        (true, true, _) => Encryption::OpalXts,
        (true, false, _) => Encryption::Opal,
        (false, true, _) => Encryption::Xts,
        // provably plain: the drive's Locking SP is off and the store carries no FEAT_ENCRYPTED
        (false, false, Some(false)) => Encryption::NotEncrypted,
        // nothing proved an encryption layer and at least one probe did not answer: never claim "not encrypted"
        (false, false, _) => Encryption::Unknown,
    }
}

/// The drive's own Locking state through the [`SedDevice`] (generic: the `FakeDrive` tests run the same code as the
/// CLI's [`probe_locking`]).
#[cfg(test)]
pub fn drive_locking<D: SedDevice>(dev: &mut D) -> Option<bool> {
    dev.get_status().ok().map(|s| s.locking_enabled)
}

/// Probe the Locking state of the controller behind `dev` (read-only `IOC_OPAL_GET_STATUS`); `None` = not probeable
/// (not nvme-bound, no sysfs entry, ioctl failure, non-Linux).
pub fn probe_locking(dev: &str) -> Option<bool> {
    crate::sed_cli::drive_locking(dev)
}

/// The INFO hint of a drive that reports Opal 2 with a supported Locking feature while the OSD runs unencrypted. One
/// text for every place that shows it (`sed-hint` at OSD boot, `prepare`), so an operator or a log search sees the
/// same line.
pub fn info_hint(serial: &str, id: i64) -> String {
    format!(
        "INFO drive {serial} supports Opal 2 self-encryption; not enabled for osd.{id} \
         (see docs/how-to/sed-opal-encryption.md)"
    )
}

/// The loud refusal when an OSD dir has no `sed-opal` marker but its drive's Locking SP is active: the marker was
/// deleted (the OSD dir is daemon-writable) or the drive is foreign. Such an OSD is encrypted and never starts
/// without its unlock. `what` names the OSD (or the device) in the message.
pub fn missing_marker_refusal(what: &str, locking: Option<bool>) -> Option<String> {
    (locking == Some(true)).then(|| {
        format!(
            "sed-opal: {what}: the drive reports LockingEnabled but the OSD dir has no sed-opal marker: the marker \
             was deleted (the OSD dir is daemon-writable) or the drive is foreign. This OSD is encrypted and must \
             never start without its unlock. Restore the marker with `croit-flashstore-tool sed-key-import --id N \
             --in FILE` (it recreates the marker after the key opened the drive), or run `sed-reset` explicitly if \
             the drive's data is to be destroyed"
        )
    })
}

/// The drive-side answer for an OSD dir without a marker (`sed-unlock`'s "nothing to unlock" decision): only the drive's
/// own Locking state is consulted, because unlocking is a drive operation. `None` = the drive cannot be probed, which is
/// never read as "not encrypted".
pub fn opal_encryption(locking: Option<bool>) -> Encryption {
    match locking {
        Some(true) => Encryption::Opal,
        Some(false) => Encryption::NotEncrypted,
        None => Encryption::Unknown,
    }
}

/// The decision for an OSD dir without a marker (c.2 step 1, adr 0758 am. 3): `Ok` = provably not encrypted (nothing
/// to unlock), `Err` = refuse (the drive is encrypted and its marker is gone, or the drive cannot be probed: an OSD
/// is never started without an unlock it may need). The store layer is not looked at here: `sed-unlock` unlocks a
/// *drive*, and an OSD that carries only the store's own encryption has nothing to unlock.
pub fn not_encrypted_or_refuse(dir: &Path, locking: Option<bool>) -> Result<(), String> {
    match opal_encryption(locking) {
        Encryption::NotEncrypted => Ok(()),
        // `opal_encryption` never names the store layer: `Opal` is the only encrypted answer here
        Encryption::Opal | Encryption::Xts | Encryption::OpalXts => {
            Err(missing_marker_refusal(&dir.display().to_string(), locking).unwrap_or_default())
        }
        Encryption::Unknown => Err(format!(
            "sed-opal: {}: no sed-opal marker and the drive's Locking state cannot be probed: refusing to treat the \
             OSD as not encrypted (fail closed). Set flashstore_dev in [osd.N] and bind the controller to the nvme \
             driver, or restore the marker with `croit-flashstore-tool sed-key-import --id N --in FILE`",
            dir.display()
        )),
    }
}

/// The decision for an OSD whose marker names the store's own (XTS) layer only (`sed-unlock`, adr 0758 am. 6): there
/// is no drive range to unlock, so the command succeeds as "not Opal-encrypted" — but only while the drive's Locking SP
/// is provably inactive. A drive that reports `LockingEnabled` is Opal-encrypted and the OSD's marker does not describe
/// it (the marker was edited), which is refused (exit 3) in the style of [`missing_marker_refusal`]. A drive that
/// cannot be probed is accepted: the marker decides the OSD's layers, and the boot unlock must not fail on a controller
/// this command cannot reach.
pub fn store_layer_only_or_refuse(dir: &Path, locking: Option<bool>) -> Result<(), String> {
    if locking != Some(true) {
        return Ok(());
    }
    Err(format!(
        "sed-opal: {}: the marker names only the store's own encryption ({LAYER_XTS}) but the drive reports \
         LockingEnabled: the drive is Opal-encrypted and the marker does not describe it (edited marker?). Restore the \
         marker with `croit-flashstore-tool sed-key-import --id N --in FILE`, or run `sed-reset` explicitly if the \
         drive's data is to be destroyed",
        dir.display()
    ))
}

/// Add `encrypted` (and, on Linux where the controller is readable, `locked`) to a `list`/`inspect` row. The marker's
/// layers, the drive's own Locking state and the store superblock decide `encrypted` (spec f, adr 0763 point 10); an
/// unprobeable drive or store is `unknown`, never `none`. `store` is the caller's probe of the store's plaintext
/// superblock head (`None` = the store could not be probed), so the device is not opened twice.
pub fn enrich_encryption(row: &mut serde_json::Value, dir: &Path, dev: &str, store: Option<bool>) {
    let marker = read_marker(dir).ok().flatten();
    let (locking, store) = if marker.is_some() {
        (None, None)
    } else {
        (crate::sed_cli::drive_locking(dev), store)
    };
    let e = encryption_of(marker.as_ref(), locking, store);
    if let Some(m) = missing_marker_refusal(&dir.display().to_string(), locking) {
        eprintln!("croit-flashstore-tool: ERROR {m}");
    }
    row["encrypted"] = json!(e.as_str());
    row["locked"] = if e.is_opal() {
        lock_state(dev)
    } else {
        serde_json::Value::Null
    };
}

/// The controller `locked` flag (JSON `null` when unknown: not Linux, not nvme-bound, or the ioctl fails).
fn lock_state(dev: &str) -> serde_json::Value {
    crate::sed_cli::lock_state(dev)
        .map(|l| json!(l))
        .unwrap_or(serde_json::Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sedopal::fake::{FakeDrive, InjectedCrash};
    use std::collections::BTreeSet;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

    /// A fake mon: an in-memory config-key store + an `osd new` that records what it was given and refuses a
    /// mismatching repeat (spec a.3's `-EEXIST`). Every `get` is a "fresh session" (served from the store).
    struct FakeMon {
        keys: BTreeMap<String, String>,
        osd_new_calls: Vec<(String, String, String, String)>, // uuid, cephx, lockbox, dmcrypt
        /// Fault injection: the dmcrypt_key the mon stores on the next `osd new` (e.g. a mismatching value).
        store_dmcrypt: Option<String>,
        /// Fault injection for `get_dmcrypt_key`: one result per call; empty = the normal key-store lookup.
        fetch_script: std::collections::VecDeque<Result<Option<Secret>, FetchError>>,
        /// Crash injection: the n-th mon operation (1-based, gets and osd news) crashes the caller, after applying it
        /// when the flag is true.
        crash_op: Option<(u32, bool)>,
        ops: u32,
        /// Read-back commit pauses taken ([`OpalMon::await_commit`]).
        commit_waits: u32,
    }

    impl FakeMon {
        fn new() -> Self {
            FakeMon {
                keys: BTreeMap::new(),
                osd_new_calls: Vec::new(),
                store_dmcrypt: None,
                fetch_script: std::collections::VecDeque::new(),
                crash_op: None,
                ops: 0,
                commit_waits: 0,
            }
        }

        /// Count an operation; crash before it if armed so. Returns whether to crash after applying it.
        fn enter(&mut self) -> bool {
            self.ops += 1;
            match self.crash_op {
                Some((n, false)) if n == self.ops => resume_unwind(Box::new(InjectedCrash)),
                Some((n, true)) if n == self.ops => true,
                _ => false,
            }
        }

        fn distinct_keys(&self) -> BTreeSet<String> {
            self.osd_new_calls.iter().map(|c| c.3.clone()).collect()
        }
    }

    impl OpalMon for FakeMon {
        fn await_commit(&mut self, attempt: u32) -> bool {
            self.commit_waits += 1;
            attempt + 1 < COMMIT_TRIES
        }
        fn get_dmcrypt_key(
            &mut self,
            uuid: &str,
            _lockbox_secret: &str,
        ) -> Result<Option<Secret>, FetchError> {
            let crash_after = self.enter();
            let r = match self.fetch_script.pop_front() {
                Some(r) => r,
                None => Ok(self.keys.get(uuid).cloned().map(Secret::new)),
            };
            if crash_after {
                resume_unwind(Box::new(InjectedCrash));
            }
            r
        }
        fn osd_new(
            &mut self,
            uuid: &str,
            cephx_secret: &str,
            lockbox_secret: &str,
            dmcrypt_key: &str,
        ) -> Result<i64, String> {
            let crash_after = self.enter();
            self.osd_new_calls.push((
                uuid.into(),
                cephx_secret.into(),
                lockbox_secret.into(),
                dmcrypt_key.into(),
            ));
            let stored = self
                .store_dmcrypt
                .clone()
                .unwrap_or_else(|| dmcrypt_key.to_owned());
            let r = if let Some(existing) = self.keys.get(uuid) {
                if existing != &stored {
                    Err("EEXIST: dm-crypt key already exists and does not match".into())
                } else {
                    Ok(1)
                }
            } else {
                self.keys.insert(uuid.to_owned(), stored);
                Ok(1)
            };
            if crash_after {
                resume_unwind(Box::new(InjectedCrash));
            }
            r
        }
    }

    fn dir(tag: &str) -> PathBuf {
        // A unique suffix per call (tests run in parallel and several reuse a tag): the pid alone would collide.
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("sed-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn no_guard() -> impl FnMut(&mut FakeDrive) -> Result<(), String> {
        |_| Ok(())
    }

    fn try_prepare(
        dir: &Path,
        mon: &mut FakeMon,
        f: &mut FakeDrive,
    ) -> Result<Resolved, PrepareError> {
        prepare_opal(dir, f, 1, Tier::Kernel, mon, None, &mut no_guard())
    }

    fn prepare_with_uuid(
        dir: &Path,
        mon: &mut FakeMon,
        f: &mut FakeDrive,
        uuid: Option<&str>,
    ) -> Result<Resolved, PrepareError> {
        prepare_opal(dir, f, 1, Tier::Kernel, mon, uuid, &mut no_guard())
    }

    fn prepare(dir: &Path, mon: &mut FakeMon, f: &mut FakeDrive) -> Resolved {
        try_prepare(dir, mon, f).unwrap()
    }

    /// The dmcrypt key is never written anywhere under the OSD dir.
    fn assert_no_key_on_disk(dir: &Path, key: &str) {
        fn walk(dir: &Path, key: &str) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, key);
                } else {
                    let bytes = std::fs::read(&p).unwrap();
                    assert!(
                        !bytes.windows(key.len()).any(|w| w == key.as_bytes()),
                        "key material found in {}",
                        p.display()
                    );
                }
            }
        }
        walk(dir, key);
    }

    #[test]
    fn fresh_prepare_persists_pending_and_lockbox_then_resolves() {
        let d = dir("fresh");
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        let r = prepare(&d, &mut mon, &mut f);
        assert_eq!(r.uuid.len(), 36);
        assert_eq!(mon.osd_new_calls.len(), 1);
        // get (absent) -> osd new -> get (read-back): the write is verified before the drive is touched.
        assert_eq!(mon.ops, 3);
        // pending record present (with the key check), keyring present, no marker yet.
        let p = read_pending(&d).unwrap().unwrap();
        assert_eq!(p.key_check.as_deref(), Some(r.key_check.as_str()));
        assert_eq!(r.key_check, key_check(r.dmcrypt_key.expose()).unwrap());
        assert!(lockbox_path(&d).exists());
        assert!(!marker_path(&d).exists());
        // the dmcrypt key is never on disk.
        assert_no_key_on_disk(&d, r.dmcrypt_key.expose());
        // the drive is provisioned with the PIN derived from the key in the mon.
        let mon_key = &mon.keys[&r.uuid];
        assert_eq!(
            f.admin1_pin(),
            Some(&derive_pins(mon_key).unwrap().admin1[..])
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Regression: `prepare --sed-opal --osd-uuid U` with a pending record for another uuid silently used the
    /// pending uuid and dropped the operator's explicit identity. The identity is never switched mid-provisioning
    /// (the mon key and the drive's Admin1 PIN are bound to it): the mismatch is refused, naming both uuids.
    #[test]
    fn osd_uuid_that_contradicts_the_pending_record_is_refused() {
        const A: &str = "11111111-2222-3333-4444-555555555555";
        const B: &str = "66666666-7777-8888-9999-aaaaaaaaaaaa";
        let d = dir("uuid-mismatch");
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        let first = prepare_with_uuid(&d, &mut mon, &mut f, Some(A)).unwrap();
        assert_eq!(first.uuid, A);
        // The same uuid, or none at all, keeps the existing behavior.
        assert_eq!(
            prepare_with_uuid(&d, &mut mon, &mut f, Some(A))
                .unwrap()
                .uuid,
            A
        );
        assert_eq!(
            prepare_with_uuid(&d, &mut mon, &mut f, None).unwrap().uuid,
            A
        );
        // A different uuid is refused before the mon is called or the drive touched.
        let touches = f.touches();
        let ops = mon.ops;
        let e = prepare_with_uuid(&d, &mut mon, &mut f, Some(B)).unwrap_err();
        assert_eq!(e.exit_code(), 3);
        let m = e.to_string();
        assert!(m.contains(A) && m.contains(B), "{m}");
        assert!(m.contains("--osd-uuid") && m.contains("sed-reset"), "{m}");
        assert_eq!(f.touches(), touches, "the drive was not touched");
        assert_eq!(mon.ops, ops, "the mon was not called");
        assert_eq!(read_pending(&d).unwrap().unwrap().uuid, A);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rerun_after_full_provision_reuses_the_key_and_resumes() {
        // Crash after the drive was provisioned, before the store mkfs: the pending record supplies the uuid, the mon
        // key is reused (never a second one), and the drive is resumed with one Admin1 authentication.
        let d = dir("resume");
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        let first = prepare(&d, &mut mon, &mut f);
        let second = prepare(&d, &mut mon, &mut f);
        assert_eq!(second.uuid, first.uuid);
        assert_eq!(second.cephx_secret, first.cephx_secret);
        assert_eq!(second.lockbox_secret, first.lockbox_secret);
        assert_eq!(second.dmcrypt_key, first.dmcrypt_key);
        assert_eq!(mon.distinct_keys().len(), 1, "never a second key");
        assert_eq!(f.auth_failures(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn pending_is_written_only_after_the_keyring() {
        // A fault injected between the two writes (the pending write fails) must leave a keyring but NO pending
        // record: the keyring is written first. Plant a directory at `sed-opal-pending.tmp` so the pending write is
        // refused (write_atomic_mode never writes through a planted tmp entry), modelling a crash right after the
        // keyring landed.
        let d = dir("order");
        std::fs::create_dir(pending_path(&d).with_extension("tmp")).unwrap();
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        assert!(matches!(
            try_prepare(&d, &mut mon, &mut f),
            Err(PrepareError::Io(_))
        ));
        assert!(
            lockbox_path(&d).exists(),
            "keyring written before the pending"
        );
        assert!(
            !pending_path(&d).exists(),
            "no pending record after a faulted pending write"
        );
        // The mon was never called (step 2 precedes step 3), the drive never touched.
        assert_eq!(mon.ops, 0);
        assert_eq!(f.touches(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn keyring_without_pending_resumes_as_a_fresh_prepare_reusing_nothing() {
        // Crash after the keyring write, before the pending write: a keyring with a stale uuid, no pending record.
        let d = dir("keyring-only");
        let stale_uuid = "11111111-2222-3333-4444-555555555555";
        write_secret(
            &lockbox_path(&d),
            keyring_text(stale_uuid, "stale").as_bytes(),
        )
        .unwrap();
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        let r = prepare(&d, &mut mon, &mut f);
        // The safe variant: a fresh prepare reuses nothing — a new uuid (never the stale one) and the stale keyring
        // is overwritten. The mon was not called for the stale uuid before the crash, so nothing is lost.
        assert_ne!(r.uuid, stale_uuid);
        assert!(
            !std::fs::read_to_string(lockbox_path(&d))
                .unwrap()
                .contains(stale_uuid)
        );
        assert!(pending_path(&d).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    // ---- A.1: write-then-verify before the drive is touched ----

    #[test]
    fn mon_stores_a_different_key_the_drive_is_never_touched() {
        let d = dir("mismatch");
        let mut mon = FakeMon::new();
        // The mon accepts the write but stores a different value: the read-back comparison must refuse.
        mon.store_dmcrypt = Some(generate_dmcrypt_key().unwrap().expose().to_owned());
        let mut f = FakeDrive::new();
        let e = try_prepare(&d, &mut mon, &mut f).unwrap_err();
        assert!(
            matches!(e, PrepareError::Custody(Custody::Mismatch, _)),
            "{e:?}"
        );
        assert_eq!(e.exit_code(), 3);
        assert_eq!(f.touches(), 0, "not a single drive ioctl");
        assert!(!f.lsp_active() && !f.range_locked());
        // No key check recorded: a re-run is not bound to the unverified key.
        assert_eq!(read_pending(&d).unwrap().unwrap().key_check, None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn mon_read_back_missing_the_drive_is_never_touched() {
        let d = dir("not-readable");
        let mut mon = FakeMon::new();
        // First get: absent (fresh). `osd new` succeeds. Read-back: absent for the whole commit budget (e.g. wrong
        // lockbox caps).
        mon.fetch_script = (0..=COMMIT_TRIES).map(|_| Ok(None)).collect();
        let mut f = FakeDrive::new();
        let e = try_prepare(&d, &mut mon, &mut f).unwrap_err();
        assert!(
            matches!(
                e,
                PrepareError::Custody(Custody::NotReadable(FetchError::NotFound), _)
            ),
            "{e:?}"
        );
        assert_eq!(e.exit_code(), 3);
        assert_eq!(f.touches(), 0);
        assert_eq!(mon.osd_new_calls.len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A refused read-back after `osd new` names the mon's reason (here the auth rejection): the operator sees why the
    /// lockbox could not read the key, not just "not readable".
    #[test]
    fn mon_read_back_auth_rejection_prints_the_reason() {
        let d = dir("not-readable-auth");
        let mut mon = FakeMon::new();
        // the entity never commits: every read-back of the commit budget is rejected
        let mut answers = vec![Ok(None)];
        answers.extend((0..COMMIT_TRIES).map(|_| {
            Err(FetchError::AuthRejected(
                "auth method 2 rejected (-13); server allows methods [2]".into(),
            ))
        }));
        mon.fetch_script = script(answers);
        let mut f = FakeDrive::new();
        let e = try_prepare(&d, &mut mon, &mut f).unwrap_err();
        assert_eq!(
            mon.commit_waits, COMMIT_TRIES,
            "the whole commit budget was waited for"
        );
        let m = e.to_string();
        assert!(m.contains("client.osd-lockbox."), "{m}");
        assert!(m.contains("auth method 2 rejected (-13)"), "{m}");
        assert!(m.contains("check the lockbox entity and its caps"), "{m}");
        assert_eq!(e.exit_code(), 3);
        assert_eq!(f.touches(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The mon answers `osd new` before its auth service committed the lockbox entity (seen on hardware: one EACCES
    /// right after `osd new`): the read-back waits for the commit and then proves the key; the drive is provisioned.
    #[test]
    fn read_back_waits_for_the_lockbox_commit_after_osd_new() {
        let d = dir("commit-wait");
        let mut mon = FakeMon::new();
        mon.fetch_script = script(vec![
            Ok(None),
            Err(FetchError::AuthRejected(
                "auth method 2 rejected (-13); server allows methods [2]".into(),
            )),
            Ok(None),
        ]);
        let mut f = FakeDrive::new();
        try_prepare(&d, &mut mon, &mut f).unwrap();
        assert_eq!(mon.commit_waits, 2, "one pause per uncommitted read-back");
        assert!(f.touches() > 0, "provisioned after the key was proven");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn mon_unreachable_on_read_back_the_drive_is_never_touched() {
        let d = dir("timeout");
        let mut mon = FakeMon::new();
        mon.fetch_script = vec![Ok(None), Err(FetchError::Timeout)].into();
        let mut f = FakeDrive::new();
        let e = try_prepare(&d, &mut mon, &mut f).unwrap_err();
        // The key may well be in the mon: the read-back never answered, so the failure is transient (exit 1) and the
        // reason is carried into the refusal instead of a bare "not readable".
        assert!(
            matches!(
                e,
                PrepareError::Custody(Custody::NotReadable(FetchError::Timeout), _)
            ),
            "{e:?}"
        );
        assert_eq!(e.exit_code(), 1);
        assert!(e.to_string().contains("timed out talking to the mon"));
        assert_eq!(f.touches(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn verified_key_lost_from_the_mon_is_never_replaced() {
        // An earlier run verified a key (pending key_check), then the mon lost it: never generate a second key.
        let d = dir("key-lost");
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        f.inject(
            sedopal::fake::Op::TakeOwnership,
            sedopal::fake::Fault::Fail(SedError::Status(0x03, "SP_BUSY")),
        );
        assert!(try_prepare(&d, &mut mon, &mut f).is_err());
        assert!(read_pending(&d).unwrap().unwrap().key_check.is_some());
        mon.keys.clear();
        let calls = mon.osd_new_calls.len();
        let e = try_prepare(&d, &mut mon, &mut f).unwrap_err();
        assert!(
            matches!(e, PrepareError::Custody(Custody::KeyLost, _)),
            "{e:?}"
        );
        assert_eq!(e.exit_code(), 3);
        assert_eq!(
            mon.osd_new_calls.len(),
            calls,
            "no osd new with a second key"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn verified_key_replaced_in_the_mon_is_refused() {
        let d = dir("key-changed");
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        f.inject(
            sedopal::fake::Op::TakeOwnership,
            sedopal::fake::Fault::Fail(SedError::Status(0x03, "SP_BUSY")),
        );
        assert!(try_prepare(&d, &mut mon, &mut f).is_err());
        let uuid = read_pending(&d).unwrap().unwrap().uuid;
        mon.keys
            .insert(uuid, generate_dmcrypt_key().unwrap().expose().to_owned());
        let before = f.touches();
        let e = try_prepare(&d, &mut mon, &mut f).unwrap_err();
        assert!(
            matches!(e, PrepareError::Custody(Custody::KeyChanged, _)),
            "{e:?}"
        );
        assert_eq!(f.touches(), before);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn not_factory_drive_is_refused_before_any_write_or_mon_call() {
        let d = dir("not-factory");
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        f.force_owned(SID_RESET_PIN_FOR_TESTS);
        let e = try_prepare(&d, &mut mon, &mut f).unwrap_err();
        assert!(
            matches!(e, PrepareError::Drive(SedError::NotFactory(_))),
            "{e:?}"
        );
        assert_eq!(e.exit_code(), 3);
        assert_eq!(f.touches(), 0);
        assert_eq!(mon.ops, 0);
        assert!(!pending_path(&d).exists() && !lockbox_path(&d).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    const SID_RESET_PIN_FOR_TESTS: &[u8] = sedopal::SID_RESET_PIN;

    #[test]
    fn unverified_sid_is_refused_and_journaled() {
        use std::os::unix::fs::PermissionsExt as _;
        // Firmware that stores a SID it cannot authenticate, no BlockSID feature: the public SID and the MSID fail
        // once each, the drive is left as is, prepare refuses (exit 3) and the OSD dir journal records it.
        let d = dir("sid-unverified");
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new()
            .without_block_sid_feature()
            .with_sid_write(sedopal::fake::SidWrite::Garbled);
        let e = try_prepare(&d, &mut mon, &mut f).unwrap_err();
        assert!(
            matches!(
                e,
                PrepareError::Drive(SedError::SidUnverified {
                    check: sedopal::SidCheck::Unproven(Some(_)),
                    ..
                })
            ),
            "{e:?}"
        );
        assert_eq!(e.exit_code(), 3);
        assert_eq!(f.auth_failures(), 2);
        assert!(!f.lsp_active() && !f.range_locked());
        let j = std::fs::read_to_string(journal_path(&d)).unwrap();
        assert_eq!(j.lines().count(), 1);
        let v: serde_json::Value = serde_json::from_str(j.lines().next().unwrap()).unwrap();
        assert_eq!(v["event"], "sid-unverified");
        assert!(v["detail"].as_str().unwrap().contains("PSID"));
        let mode = std::fs::metadata(journal_path(&d))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Regression: the journal is appended to by root inside the OSD dir, which belongs to the daemon user. A symlink
    /// planted under the fixed journal name redirected that append into another (root-owned) file; the journal is
    /// opened `O_NOFOLLOW` now and only a regular file is written.
    #[test]
    fn the_journal_never_writes_through_a_planted_symlink() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = dir("journal-link");
        let victim = d.join("victim");
        std::fs::write(&victim, "root-owned\n").unwrap();
        std::os::unix::fs::symlink(&victim, journal_path(&d)).unwrap();
        assert!(
            journal(&d, "sid-unverified", "detail").is_err(),
            "a symlink at {} must be refused",
            journal_path(&d).display()
        );
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "root-owned\n",
            "the append followed the symlink"
        );
        // A regular journal is still appended to, one line per event, mode 0600.
        std::fs::remove_file(journal_path(&d)).unwrap();
        journal(&d, "e1", "d1").unwrap();
        journal(&d, "e2", "d2").unwrap();
        let text = std::fs::read_to_string(journal_path(&d)).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        let mode = std::fs::metadata(journal_path(&d))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn erase_guard_refusal_touches_nothing() {
        let d = dir("guard");
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        let mut guard = |_: &mut FakeDrive| {
            Err::<(), String>("device is not empty (xfs): --wipe destroys it".into())
        };
        let e = prepare_opal(&d, &mut f, 1, Tier::Kernel, &mut mon, None, &mut guard).unwrap_err();
        assert!(matches!(e, PrepareError::Unsafe(_)));
        assert_eq!(e.exit_code(), 3);
        assert_eq!(f.touches(), 0);
        assert_eq!(mon.ops, 0);
        assert!(!pending_path(&d).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn erase_guard_is_not_consulted_when_resuming() {
        // Resuming our own Locking SP never rolls back, so the guard (which would refuse a now-used device) is skipped.
        let d = dir("guard-resume");
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        prepare(&d, &mut mon, &mut f);
        let mut guard =
            |_: &mut FakeDrive| -> Result<(), String> { panic!("guard consulted on resume") };
        prepare_opal(&d, &mut f, 1, Tier::Kernel, &mut mon, None, &mut guard).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rolled_back_provisioning_leaves_a_factory_drive_and_reruns_with_the_same_key() {
        let d = dir("rollback");
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        f.inject(
            sedopal::fake::Op::LrSetup,
            sedopal::fake::Fault::Fail(SedError::Status(0x03, "SP_BUSY")),
        );
        let e = try_prepare(&d, &mut mon, &mut f).unwrap_err();
        assert!(
            matches!(e, PrepareError::Drive(SedError::RolledBack { .. })),
            "{e:?}"
        );
        assert_eq!(e.exit_code(), 1);
        assert!(f.factory());
        let r = prepare(&d, &mut mon, &mut f);
        assert_eq!(mon.distinct_keys().len(), 1);
        assert_eq!(
            f.admin1_pin(),
            Some(&derive_pins(r.dmcrypt_key.expose()).unwrap().admin1[..])
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn gate_refusal_is_surfaced_before_any_write() {
        let d = dir("gate");
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        assert!(matches!(
            prepare_opal(&d, &mut f, 2, Tier::Kernel, &mut mon, None, &mut no_guard()),
            Err(PrepareError::Refused(Refusal::MultiNamespace { count: 2 }))
        ));
        // nothing persisted.
        assert!(!pending_path(&d).exists());
        assert!(!lockbox_path(&d).exists());
        assert!(mon.osd_new_calls.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn marker_roundtrip_and_finalize_removes_pending() {
        let d = dir("marker");
        let p = Pending {
            uuid: "u".into(),
            cephx_secret: Secret::new("s".into()),
            key_check: Some("00".into()),
        };
        write_pending(&d, &p).unwrap();
        assert_eq!(read_pending(&d).unwrap(), Some(p.clone()));
        assert!(!format!("{p:?}").contains("\"s\""));
        let m = Marker::opal("u", "kernel:/dev/nvme0n1", "SER", "MOD", "FW1", "00");
        finalize(&d, &m).unwrap();
        assert!(!pending_path(&d).exists());
        assert_eq!(read_marker(&d).unwrap(), Some(m));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn completed_removes_a_stale_pending_next_to_the_marker() {
        let d = dir("completed");
        assert!(!completed(&d).unwrap());
        write_pending(
            &d,
            &Pending {
                uuid: "u".into(),
                cephx_secret: Secret::new("s".into()),
                key_check: None,
            },
        )
        .unwrap();
        assert!(!completed(&d).unwrap(), "pending alone is not completed");
        let m = Marker::opal("u", "kernel:/dev/nvme0n1", "SER", "MOD", "FW1", "00");
        write_secret(
            &marker_path(&d),
            serde_json::to_string(&m).unwrap().as_bytes(),
        )
        .unwrap();
        assert!(completed(&d).unwrap());
        assert!(!pending_path(&d).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn markers_without_a_key_check_still_parse() {
        let old = r#"{"encrypted":"opal","osd_fsid":"u","device":"kernel:/dev/nvme0n1","range":0,"serial":"S","model":"M","firmware":"F"}"#;
        let m: Marker = serde_json::from_str(old).unwrap();
        assert_eq!(m.key_check, None);
        assert!(!serde_json::to_string(&m).unwrap().contains("key_check"));
    }

    #[test]
    fn generated_dmcrypt_key_is_172_chars_base64_of_128_bytes() {
        let k = generate_dmcrypt_key().unwrap();
        let s = k.expose();
        assert_eq!(
            s.len(),
            172,
            "base64(128 bytes) is 172 chars ending in one ="
        );
        assert!(s.ends_with('=') && !s.ends_with("=="));
        use base64::Engine as _;
        let raw = base64::engine::general_purpose::STANDARD.decode(s).unwrap();
        assert_eq!(raw.len(), 128);
    }

    #[test]
    fn resolved_and_drive_pins_are_redacted_in_debug() {
        let k = Secret::new("abc123".into());
        assert!(!format!("{k:?}").contains("abc123"));
        let pins = derive_pins(generate_dmcrypt_key().unwrap().expose()).unwrap();
        assert!(format!("{pins:?}").contains("REDACTED"));
    }

    #[test]
    fn identity_matches_serial_and_model() {
        let m = Marker::opal("u", "spdk:0000:03:00.0", "SER1", "MOD1", "FW", "00");
        assert!(identity_matches(&m, "SER1", "MOD1"));
        // serial is the strong identity.
        assert!(!identity_matches(&m, "SER2", "MOD1"));
        // model compared when both sides carry it; firmware never.
        assert!(!identity_matches(&m, "SER1", "MOD2"));
        assert!(identity_matches(&m, "SER1", ""));
        // an empty serial in the marker never matches.
        let empty = Marker::opal("u", "spdk:0000:03:00.0", "", "MOD1", "FW", "00");
        assert!(!identity_matches(&empty, "", "MOD1"));
    }

    // ---- A.2: crash matrix ----

    /// Where a crash is injected in the full prepare flow.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Point {
        /// The n-th mon operation of prepare_opal (1 get, 2 osd new, 3 read-back get), before/after it applied.
        Mon(u32, bool),
        /// The n-th authenticating/writing drive ioctl, before/after it applied.
        Drive(u32, bool),
        /// After prepare_opal returned (before the store mkfs).
        AfterPrepare,
        /// The mkfs `osd new` repeat, before/after.
        MkfsOsdNew(bool),
        /// After the marker write, before the pending removal.
        AfterMarker,
    }

    fn crash() -> ! {
        resume_unwind(Box::new(InjectedCrash))
    }

    /// The tool's prepare flow after the gate: prepare_opal, the mkfs `osd new` repeat (identical secrets), the marker
    /// write and the pending removal; a re-run that finds the marker stops (lifecycle's `completed`). `at` arms the
    /// post-provision crash points.
    fn full_flow(
        d: &Path,
        mon: &mut FakeMon,
        f: &mut FakeDrive,
        at: Option<Point>,
    ) -> Result<(), PrepareError> {
        if completed(d).unwrap() {
            return Ok(());
        }
        let r = try_prepare(d, mon, f)?;
        if at == Some(Point::AfterPrepare) {
            crash();
        }
        if at == Some(Point::MkfsOsdNew(false)) {
            crash();
        }
        mon.osd_new(
            &r.uuid,
            r.cephx_secret.expose(),
            r.lockbox_secret.expose(),
            r.dmcrypt_key.expose(),
        )
        .map_err(PrepareError::OsdNew)?;
        if at == Some(Point::MkfsOsdNew(true)) {
            crash();
        }
        let m = Marker::opal(
            &r.uuid,
            "kernel:/dev/nvme0n1",
            "SER1",
            "MOD",
            "FW",
            &r.key_check,
        );
        write_secret(
            &marker_path(d),
            serde_json::to_string(&m).unwrap().as_bytes(),
        )
        .unwrap();
        if at == Some(Point::AfterMarker) {
            crash();
        }
        std::fs::remove_file(pending_path(d)).unwrap();
        Ok(())
    }

    /// The crash-time invariant: the drive is unprovisioned (Admin1 absent or the SID copy, nothing locked) or keyed
    /// to the key that is in the mon.
    fn assert_invariant(p: Point, f: &FakeDrive, mon: &FakeMon) {
        let keyed_to_mon = mon
            .keys
            .values()
            .any(|k| f.admin1_pin() == Some(&derive_pins(k).unwrap().admin1[..]));
        let unprovisioned = (f.admin1_pin().is_none()
            || f.admin1_pin() == Some(sedopal::SID_RESET_PIN))
            && !f.range_locked();
        assert!(
            unprovisioned || keyed_to_mon,
            "{p:?}: drive keyed to a PIN that is not derived from the mon key"
        );
    }

    #[test]
    fn crash_matrix_every_step_converges_with_one_key() {
        let mut points: Vec<Point> = Vec::new();
        for n in 1..=3 {
            points.push(Point::Mon(n, false));
            points.push(Point::Mon(n, true));
        }
        for n in 1..=8 {
            points.push(Point::Drive(n, false));
            points.push(Point::Drive(n, true));
        }
        points.extend([
            Point::AfterPrepare,
            Point::MkfsOsdNew(false),
            Point::MkfsOsdNew(true),
            Point::AfterMarker,
        ]);
        let mut needed_reset = BTreeSet::new();
        eprintln!("crash point            | re-run outcome            | keys | auth failures");
        for p in points {
            let d = dir("matrix");
            let mut mon = FakeMon::new();
            let mut f = FakeDrive::new();
            match p {
                Point::Mon(n, after) => mon.crash_op = Some((n, after)),
                Point::Drive(n, after) => f.crash_at_touch(n, after),
                _ => {}
            }
            let first = catch_unwind(AssertUnwindSafe(|| {
                full_flow(&d, &mut mon, &mut f, Some(p))
            }));
            match first {
                Err(payload) => assert!(payload.is::<InjectedCrash>(), "{p:?}: a real panic"),
                Ok(r) => panic!("{p:?}: no crash happened ({r:?})"),
            }
            mon.crash_op = None;
            assert_invariant(p, &f, &mon);
            // Re-run (the operator or the unit runs prepare again).
            let outcome = match full_flow(&d, &mut mon, &mut f, None) {
                Ok(()) => "converged",
                Err(PrepareError::Drive(
                    SedError::NotFactory(_) | SedError::PartialProvision(_),
                )) => {
                    // The interrupted run left our public SID on the drive: sed-reset needs no secret.
                    sedopal::reset(&mut f).unwrap();
                    assert!(f.factory());
                    needed_reset.insert(p);
                    full_flow(&d, &mut mon, &mut f, None).unwrap_or_else(|e| panic!("{p:?}: {e}"));
                    "sed-reset, then converged"
                }
                Err(e) => panic!("{p:?}: re-run failed: {e}"),
            };
            // Exactly one key ever went to the mon, the drive is keyed to it, locking is on, the dir is final.
            let keys = mon.distinct_keys();
            assert_eq!(keys.len(), 1, "{p:?}: more than one dmcrypt key generated");
            let key = keys.iter().next().unwrap();
            assert_eq!(mon.keys.values().next(), Some(key), "{p:?}");
            assert_eq!(
                f.admin1_pin(),
                Some(&derive_pins(key).unwrap().admin1[..]),
                "{p:?}"
            );
            let lr = f
                .get_lr_status(0, &derive_pins(key).unwrap().admin1)
                .unwrap();
            assert!(lr.rle && lr.wle && lr.unlocked(), "{p:?}");
            let m = read_marker(&d).unwrap().expect("marker");
            assert_eq!(
                m.key_check.as_deref(),
                Some(key_check(key).unwrap().as_str()),
                "{p:?}"
            );
            assert!(!pending_path(&d).exists(), "{p:?}");
            assert_no_key_on_disk(&d, key);
            assert!(
                f.auth_failures() <= 1,
                "{p:?}: at most the one resume attempt"
            );
            eprintln!(
                "{:<22} | {outcome:<25} | {}    | {}",
                format!("{p:?}"),
                keys.len(),
                f.auth_failures()
            );
            let _ = std::fs::remove_dir_all(&d);
        }
        // Exactly the points between TAKE_OWNERSHIP and SET_PW leave our public SID behind and need the keyless reset.
        let expected: BTreeSet<Point> = [
            Point::Drive(1, true),
            Point::Drive(2, false),
            Point::Drive(2, true),
            Point::Drive(3, false),
            Point::Drive(3, true),
            Point::Drive(4, false),
        ]
        .into();
        assert_eq!(needed_reset, expected);
    }

    // ---- sed-unlock ----

    /// Provision + finalize an Opal OSD dir, returning the dir and the (still open) provisioned drive + mon. The dir
    /// then carries exactly `lockbox.keyring` + the `sed-opal` marker, the state `unlock_opal` expects.
    fn prepared_osd(serial: &str) -> (PathBuf, FakeDrive, FakeMon) {
        let d = dir("prepared");
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        let r = prepare(&d, &mut mon, &mut f);
        finalize(
            &d,
            &Marker::opal(
                &r.uuid,
                "kernel:/dev/nvme0n1",
                serial,
                "MOD",
                "FW",
                &r.key_check,
            ),
        )
        .unwrap();
        (d, f, mon)
    }

    fn unlock600(
        d: &Path,
        f: &mut FakeDrive,
        serial: &str,
        mon: &mut FakeMon,
    ) -> Result<Unlocked, UnlockError> {
        unlock_opal(d, f, serial, "MOD", mon, Duration::from_secs(600), "osd.1")
    }

    #[test]
    fn unlock_without_marker_is_not_encrypted() {
        let d = dir("unlock-none");
        let mut mon = FakeMon::new();
        let mut f = FakeDrive::new();
        assert_eq!(
            unlock600(&d, &mut f, "SER", &mut mon).unwrap(),
            Unlocked::NotEncrypted
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Regression (adr 0758 am. 3): the `sed-opal` marker lives in the daemon-writable OSD dir, so a ceph-user
    /// process could delete it; boot unlock would then be skipped and tooling called the OSD unencrypted. The
    /// drive's own Locking state decides (FakeDrive path): LockingEnabled without a marker is encrypted.
    #[test]
    fn unlock_refuses_a_locking_enabled_drive_whose_marker_is_gone() {
        let (d, mut f, mut mon) = prepared_osd("SER1");
        std::fs::remove_file(marker_path(&d)).unwrap();
        assert!(f.lsp_active(), "the drive's Locking SP is still active");
        let before = f.touches();
        let e = unlock600(&d, &mut f, "SER1", &mut mon).unwrap_err();
        assert_eq!(unlock_exit(&e), 3);
        let m = e.to_string();
        assert!(
            m.contains("LockingEnabled") && m.contains("sed-opal"),
            "{m}"
        );
        assert!(
            m.contains("sed-key-import") && m.contains("sed-reset"),
            "{m}"
        );
        assert_eq!(f.touches(), before, "the drive was not touched");
        // A plain drive with no marker is provably not encrypted; an unprobeable one fails closed.
        let mut plain = FakeDrive::new();
        assert_eq!(drive_locking(&mut plain), Some(false));
        assert!(not_encrypted_or_refuse(&d, Some(false)).is_ok());
        let m = not_encrypted_or_refuse(&d, None).unwrap_err();
        assert!(
            m.contains("cannot be probed") && m.contains("fail closed"),
            "{m}"
        );
        assert_eq!(Encryption::NotEncrypted.as_str(), "none");
        assert_eq!(Encryption::Opal.as_str(), "opal");
        assert_eq!(Encryption::Unknown.as_str(), "unknown");
        // list/inspect: a markerless OSD whose drive cannot be probed is `unknown`, never `none`.
        let mut row = serde_json::json!({});
        enrich_encryption(&mut row, &d, "file:/not-a-controller", None);
        assert_eq!(row["encrypted"], "unknown");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// adr 0758 am. 6: the marker's layer set is decided strictly. Exactly the three values this build writes are a
    /// marker; everything else (empty, unknown, another case, surrounding blanks, an extra `+` part) is refused, and a
    /// refused layer set is never reported as a plain OSD.
    #[test]
    fn marker_layers_are_decided_strictly() {
        let cases = [
            (
                "opal",
                Some(Layers {
                    opal: true,
                    xts: false,
                }),
            ),
            (
                "xts",
                Some(Layers {
                    opal: false,
                    xts: true,
                }),
            ),
            (
                "opal+xts",
                Some(Layers {
                    opal: true,
                    xts: true,
                }),
            ),
            ("", None),
            ("bogus", None),
            ("none", None),
            ("OPAL", None),
            ("Opal", None),
            ("XTS", None),
            ("Opal+Xts", None),
            ("opaL+xts", None),
            (" opal", None),
            ("opal ", None),
            ("opal+xts ", None),
            ("xts+opal", None),
            ("opal+xts+opal", None),
            ("opal+", None),
            ("+", None),
        ];
        for (enc, want) in cases {
            let m = Marker {
                encrypted: enc.into(),
                ..Marker::opal("u", "d", "S", "M", "F", "00")
            };
            assert_eq!(m.layers().ok(), want, "{enc:?}");
            if want.is_none() {
                assert_eq!(
                    encryption_of(Some(&m), None, None),
                    Encryption::Unknown,
                    "{enc:?}: an unreadable layer set is never `none`"
                );
            }
        }
        // the three constructors write exactly the three defined values
        let o = Marker::opal("u", "d", "S", "M", "F", "00");
        let x = Marker::xts("u", "d", "00");
        let b = Marker::opal_xts("u", "d", "S", "M", "F", "00");
        assert_eq!(
            o.layers().unwrap(),
            Layers {
                opal: true,
                xts: false
            }
        );
        assert_eq!(
            x.layers().unwrap(),
            Layers {
                opal: false,
                xts: true
            }
        );
        assert_eq!(
            b.layers().unwrap(),
            Layers {
                opal: true,
                xts: true
            }
        );
        assert_eq!(b.encrypted, LAYER_OPAL_XTS);
    }

    /// adr 0758 am. 6: a marker that names the store's own (XTS) layer only is no proof that the drive is plain. A
    /// drive whose Locking SP is active refuses the boot unlock (exit 3, the style of `missing_marker_refusal`); an
    /// inactive one is accepted as not Opal-encrypted; an edited layer set is refused. No drive ioctl is sent.
    #[test]
    fn an_xts_marker_is_refused_on_a_locking_enabled_drive() {
        let d = dir("unlock-xts");
        let mut mon = FakeMon::new();
        let xts = Marker::xts("u", "kernel:/dev/nvme0n1", "00");
        finalize(&d, &xts).unwrap();
        // The drive's Locking SP is active (the marker does not describe it): refused, exit 3, drive untouched.
        let mut active = FakeDrive::new();
        active.force_activated(b"admin1");
        assert_eq!(drive_locking(&mut active), Some(true));
        let e = unlock600(&d, &mut active, "SER", &mut mon).unwrap_err();
        assert_eq!(unlock_exit(&e), 3);
        let m = e.to_string();
        assert!(m.contains("LockingEnabled") && m.contains(LAYER_XTS), "{m}");
        assert_eq!(active.touches(), 0, "no drive ioctl");
        // The drive is inactive: the OSD carries only the store layer, there is nothing to unlock.
        let mut plain = FakeDrive::new();
        assert_eq!(drive_locking(&mut plain), Some(false));
        assert_eq!(
            unlock600(&d, &mut plain, "SER", &mut mon).unwrap(),
            Unlocked::NotEncrypted
        );
        assert_eq!(plain.touches(), 0, "no drive ioctl");
        // An edited layer set (empty, unknown) is refused, never read as "not encrypted".
        for enc in ["", "bogus", "oPaL"] {
            let m = Marker {
                encrypted: enc.into(),
                ..Marker::xts("u", "kernel:/dev/nvme0n1", "00")
            };
            finalize(&d, &m).unwrap();
            let mut f = FakeDrive::new();
            let e = unlock600(&d, &mut f, "SER", &mut mon).unwrap_err();
            assert_eq!(unlock_exit(&e), 3, "{enc:?}");
            assert!(e.to_string().contains("encryption layers"), "{enc:?}: {e}");
            assert_eq!(f.touches(), 0, "{enc:?}: no drive ioctl");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unlock_identity_mismatch_is_foreign() {
        let (d, mut f, mut mon) = prepared_osd("SER1");
        let before = f.touches();
        let e = unlock600(&d, &mut f, "OTHER", &mut mon).unwrap_err();
        assert!(matches!(e, UnlockError::Foreign(_)));
        assert_eq!(unlock_exit(&e), 3);
        // the drive was never touched (no unlock attempt against a mismatched identity).
        assert_eq!(f.touches(), before);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unlock_exit_refuses_a_rejected_pin_lockout_and_a_replaced_key() {
        // A refused authority is never re-attempted automatically (each attempt burns the drive's TryLimit): exit 3.
        assert_eq!(unlock_exit(&UnlockError::Drive(SedError::AuthFailed)), 3);
        assert_eq!(unlock_exit(&UnlockError::Drive(SedError::LockedOut)), 3);
        assert_eq!(unlock_exit(&UnlockError::KeyMismatch), 3);
        // Transient failures (mon unreachable, plain I/O) stay 1: the unit can be restarted.
        assert_eq!(unlock_exit(&UnlockError::Fetch(FetchError::Timeout)), 1);
        assert_eq!(unlock_exit(&UnlockError::Fetch(FetchError::NotFound)), 1);
        assert_eq!(
            unlock_exit(&UnlockError::Drive(SedError::Io(
                std::io::Error::from_raw_os_error(5)
            ))),
            1
        );
        assert_eq!(unlock_exit(&UnlockError::Io("x".into())), 1);
    }

    #[test]
    fn unlock_success_path() {
        let (d, mut f, mut mon) = prepared_osd("SER1");
        f.power_cycle();
        assert!(f.range_locked());
        assert_eq!(
            unlock600(&d, &mut f, "SER1", &mut mon).unwrap(),
            Unlocked::Unlocked
        );
        assert!(!f.range_locked());
        let _ = std::fs::remove_dir_all(&d);
    }

    // ---- sed-lock ----

    /// The Admin1 PIN of a prepared OSD (the one the mon key derives).
    fn osd_pins(mon: &FakeMon) -> Pins {
        derive_pins(mon.keys.values().next().expect("mon key")).unwrap()
    }

    #[test]
    fn lock_with_locks_the_range_once_and_is_idempotent() {
        let (d, mut f, mon) = prepared_osd("SER1");
        let pins = osd_pins(&mon);
        assert!(!f.range_locked());
        assert!(lock_with(&mut f, &pins).unwrap(), "the range was unlocked");
        assert!(f.range_locked());
        assert!(!lock_with(&mut f, &pins).unwrap(), "already locked");
        assert!(f.range_locked());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A drive and mon failure on the lock path maps to the same exit codes as `sed-unlock`: a rejected PIN or a
    /// locked-out authority is refused (3), a protocol error or a transient drive error is a failure (1).
    #[test]
    fn lock_with_maps_drive_errors_like_unlock() {
        let (d, mut f, mon) = prepared_osd("SER1");
        let pins = osd_pins(&mon);
        let wrong = Pins { admin1: [0xFF; 32] };
        let e = lock_with(&mut f, &wrong).unwrap_err();
        assert!(
            matches!(e, UnlockError::Drive(SedError::AuthFailed)),
            "{e:?}"
        );
        assert_eq!(unlock_exit(&e), 3);
        let mut f2 = FakeDrive::new();
        provision(&mut f2, &pins).unwrap();
        f2.inject(
            sedopal::fake::Op::GetLrStatus,
            sedopal::fake::Fault::Fail(SedError::LockedOut),
        );
        let e = lock_with(&mut f2, &pins).unwrap_err();
        assert!(
            matches!(e, UnlockError::Drive(SedError::LockedOut)),
            "{e:?}"
        );
        assert_eq!(unlock_exit(&e), 3);
        f2.inject(
            sedopal::fake::Op::GetLrStatus,
            sedopal::fake::Fault::Fail(SedError::Protocol("odd")),
        );
        let e = lock_with(&mut f2, &pins).unwrap_err();
        assert_eq!(unlock_exit(&e), 1);
        f2.inject(
            sedopal::fake::Op::LockUnlock,
            sedopal::fake::Fault::Fail(SedError::Io(std::io::Error::other("timeout"))),
        );
        let e = lock_with(&mut f2, &pins).unwrap_err();
        assert_eq!(unlock_exit(&e), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The key is fetched and its check value verified before any drive call on the lock path too: a replaced mon key
    /// is refused (exit 3) and `lock_with` is never reached, so the drive stays untouched.
    #[test]
    fn lock_refuses_a_replaced_mon_key_without_touching_the_drive() {
        let (d, mut f, mut mon) = prepared_osd("SER1");
        let marker = read_marker(&d).unwrap().unwrap();
        mon.keys.insert(
            marker.osd_fsid.clone(),
            generate_dmcrypt_key().unwrap().expose().to_owned(),
        );
        let before = f.touches();
        let e = fetch_unlock_pins(&d, &marker, &mut mon, Duration::from_secs(600), "osd.1")
            .and_then(|pins| lock_with(&mut f, &pins))
            .unwrap_err();
        assert!(matches!(e, UnlockError::KeyMismatch));
        assert_eq!(unlock_exit(&e), 3);
        assert_eq!(
            f.touches(),
            before,
            "no drive authentication spent on a known-wrong key"
        );
        assert_eq!(f.auth_failures(), 0);
        assert!(!f.range_locked());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unlock_enoent_when_the_mon_key_is_gone() {
        let (d, mut f, _mon) = prepared_osd("SER1");
        // a fresh mon with no committed key: the fetch answers ENOENT, the unlock fails (exit 1), never "not encrypted".
        let mut mon = FakeMon::new();
        let e = unlock600(&d, &mut f, "SER1", &mut mon).unwrap_err();
        assert!(matches!(e, UnlockError::Fetch(FetchError::NotFound)));
        assert_eq!(unlock_exit(&e), 1);
        assert!(e.to_string().contains("sed-key-import"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Regression: a rejected lockbox credential (entity removed, or a lockbox.keyring that does not match it) was
    /// folded into ENOENT and reported as "the data is lost ... sed-reset makes the drive reusable", while the key
    /// may still be in the mon. It is its own error now: exit 1 as before, the drive untouched, no sed-reset advice.
    #[test]
    fn unlock_auth_rejected_is_not_reported_as_a_lost_key() {
        let (d, mut f, mut mon) = prepared_osd("SER1");
        f.power_cycle();
        let before = f.touches();
        mon.fetch_script = script(vec![Err(FetchError::AuthRejected("denied".into()))]);
        let e = unlock600(&d, &mut f, "SER1", &mut mon).unwrap_err();
        assert!(matches!(e, UnlockError::Fetch(FetchError::AuthRejected(_))));
        assert_eq!(unlock_exit(&e), 1);
        assert_eq!(f.touches(), before, "the drive was not touched");
        let m = e.to_string();
        assert!(
            m.contains("sed-key-export") && m.contains("sed-key-import"),
            "{m}"
        );
        assert!(
            !m.contains("sed-reset") && !m.contains("data is lost"),
            "{m}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Before `osd new` committed, the lockbox entity does not exist: prepare treats the rejection as "no key yet"
    /// and generates one; after `osd new` the rejected read-back is `NotReadable` and the drive is never touched.
    #[test]
    fn prepare_treats_a_rejected_lockbox_as_no_key_yet() {
        let mut mon = FakeMon::new();
        mon.fetch_script = script(vec![Err(FetchError::AuthRejected("no entity".into()))]);
        let (k, kc) = resolve_dmcrypt_key("u1", "cx", "lb", None, &mut mon).unwrap();
        assert_eq!(mon.osd_new_calls.len(), 1);
        assert_eq!(kc, key_check(k.expose()).unwrap());

        let mut mon = FakeMon::new();
        let mut answers = vec![Ok(None)];
        answers
            .extend((0..COMMIT_TRIES).map(|_| Err(FetchError::AuthRejected("still none".into()))));
        mon.fetch_script = script(answers);
        assert!(matches!(
            resolve_dmcrypt_key("u1", "cx", "lb", None, &mut mon),
            Err(PrepareError::Custody(
                Custody::NotReadable(FetchError::AuthRejected(_)),
                _
            ))
        ));
    }

    #[test]
    fn unlock_refuses_a_replaced_mon_key_without_touching_the_drive() {
        let (d, mut f, mut mon) = prepared_osd("SER1");
        f.power_cycle();
        let uuid = read_marker(&d).unwrap().unwrap().osd_fsid;
        mon.keys
            .insert(uuid, generate_dmcrypt_key().unwrap().expose().to_owned());
        let before = f.touches();
        let e = unlock600(&d, &mut f, "SER1", &mut mon).unwrap_err();
        assert!(matches!(e, UnlockError::KeyMismatch));
        assert_eq!(unlock_exit(&e), 3);
        assert_eq!(
            f.touches(),
            before,
            "no drive authentication spent on a known-wrong key"
        );
        assert_eq!(f.auth_failures(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn mon_outage_past_the_wait_fails_loudly_untouched_and_a_restart_unlocks() {
        // A.5: the mons stay down longer than flashstore_sed_unlock_wait (600 s = ten 60 s sessions).
        let (d, mut f, mut mon) = prepared_osd("SER1");
        f.power_cycle();
        let before = f.touches();
        mon.fetch_script = (0..10).map(|_| Err(FetchError::Timeout)).collect();
        let e = unlock600(&d, &mut f, "SER1", &mut mon).unwrap_err();
        assert!(matches!(e, UnlockError::Fetch(FetchError::Timeout)));
        assert_eq!(unlock_exit(&e), 1, "exit 1: the unit may be restarted");
        assert_eq!(f.touches(), before, "the drive was not touched");
        assert!(f.range_locked());
        assert!(
            mon.fetch_script.is_empty(),
            "the whole budget was spent waiting"
        );
        // Later the mons are back: restarting the unit unlocks.
        assert_eq!(
            unlock600(&d, &mut f, "SER1", &mut mon).unwrap(),
            Unlocked::Unlocked
        );
        assert!(!f.range_locked());
        let _ = std::fs::remove_dir_all(&d);
    }

    // ---- F3: the sed-unlock mon-fetch retry loop ----

    fn script(
        entries: Vec<Result<Option<Secret>, FetchError>>,
    ) -> std::collections::VecDeque<Result<Option<Secret>, FetchError>> {
        entries.into()
    }

    #[test]
    fn fetch_retries_connection_timeouts_until_success() {
        // The mons come up later than the OSD host: the first two sessions time out, the third answers.
        let mut mon = FakeMon::new();
        mon.fetch_script = script(vec![
            Err(FetchError::Timeout),
            Err(FetchError::Timeout),
            Ok(Some(Secret::new("KEY".into()))),
        ]);
        let got =
            fetch_key_retrying("u", "s", &mut mon, Duration::from_secs(600), "osd.1").unwrap();
        assert_eq!(got.expose(), "KEY");
        assert!(mon.fetch_script.is_empty(), "all three attempts consumed");
    }

    #[test]
    fn fetch_does_not_retry_answered_mon_errors() {
        // ENOENT, EACCES and an auth rejection are answers, not "the mon is down": one call, returned as-is.
        let mut mon = FakeMon::new();
        mon.fetch_script = script(vec![Err(FetchError::NotFound)]);
        assert_eq!(
            fetch_key_retrying("u", "s", &mut mon, Duration::from_secs(600), "osd.1"),
            Err(FetchError::NotFound)
        );
        assert!(mon.fetch_script.is_empty(), "ENOENT: exactly one call");

        let mut mon = FakeMon::new();
        mon.fetch_script = script(vec![Err(FetchError::Mon {
            r: -13,
            rs: "EACCES".into(),
        })]);
        assert!(matches!(
            fetch_key_retrying("u", "s", &mut mon, Duration::from_secs(600), "osd.1"),
            Err(FetchError::Mon { r: -13, .. })
        ));
        assert!(mon.fetch_script.is_empty(), "EACCES: exactly one call");

        let mut mon = FakeMon::new();
        mon.fetch_script = script(vec![Err(FetchError::AuthRejected("rejected".into()))]);
        assert!(matches!(
            fetch_key_retrying("u", "s", &mut mon, Duration::from_secs(600), "osd.1"),
            Err(FetchError::AuthRejected(_))
        ));
        assert!(
            mon.fetch_script.is_empty(),
            "auth-rejected: exactly one call"
        );
    }

    #[test]
    fn fetch_maps_missing_key_to_not_found_without_retry() {
        // The production mon maps ENOENT to `Ok(None)`: a single answered "not there", never retried.
        let mut mon = FakeMon::new();
        mon.fetch_script = script(vec![Ok(None)]);
        let r = fetch_key_retrying("u", "s", &mut mon, Duration::from_secs(600), "osd.1");
        assert_eq!(r, Err(FetchError::NotFound));
        assert!(mon.fetch_script.is_empty());
    }

    #[test]
    fn fetch_expiry_returns_timeout_after_the_budget() {
        // A 120 s budget = two 60 s sessions: the third would exceed it, so the loop stops with Timeout.
        let mut mon = FakeMon::new();
        mon.fetch_script = script(vec![
            Err(FetchError::Timeout),
            Err(FetchError::Timeout),
            Err(FetchError::Timeout),
        ]);
        let r = fetch_key_retrying("u", "s", &mut mon, Duration::from_secs(120), "osd.1");
        assert_eq!(r, Err(FetchError::Timeout));
        assert_eq!(mon.fetch_script.len(), 1, "the third attempt is never made");
    }

    #[test]
    fn timeout_line_formats() {
        assert_eq!(
            osd::lockbox::progress_timeout_line(WHAT, 60, "osd.1"),
            "WARNING TIMEOUT sed-unlock mon fetch exceeded 60s (osd.1, still waiting)"
        );
        assert_eq!(
            osd::lockbox::final_timeout_line(WHAT, 600, "osd.1"),
            "WARNING TIMEOUT sed-unlock mon fetch exceeded 600s (osd.1)"
        );
    }

    #[test]
    fn retryable_fetch_error_is_only_the_connection_timeout() {
        assert!(osd::lockbox::retryable_fetch_error(&FetchError::Timeout));
        assert!(!osd::lockbox::retryable_fetch_error(&FetchError::NotFound));
        assert!(!osd::lockbox::retryable_fetch_error(
            &FetchError::AuthRejected("x".into())
        ));
        assert!(!osd::lockbox::retryable_fetch_error(&FetchError::Mon {
            r: -13,
            rs: "EACCES".into()
        }));
        assert!(!osd::lockbox::retryable_fetch_error(&FetchError::Setup(
            "x".into()
        )));
    }

    // ---- adr 0763 step 4: the store's own (XTS) encryption ----

    /// The root secret the mon's key decodes to, exactly as `lifecycle::custody_phase` derives it for the store mkfs.
    fn store_root_secret(r: &Resolved) -> store::encrypt::RootSecret {
        osd::lockbox::root_secret_from_dmcrypt_key(r.dmcrypt_key.expose().as_bytes()).unwrap()
    }

    /// The tool's order for `prepare --encrypt` (`lifecycle::prepare`): proven custody first, then the store mkfs (which
    /// alone writes the device), then the rootfs marker. A completed prepare re-run formats and finalizes nothing, but
    /// still resolves the store key it opens the store with ([`existing_store_key`], adr 0763 point 9). `mkfs` stands in
    /// for `mkfs::provision_locked` so the test can observe when it runs and whether it runs at all. Returns the root
    /// secret this run opens (or would open) the store with.
    fn prepare_encrypt_flow(
        dir: &Path,
        mon: &mut FakeMon,
        mkfs: &mut dyn FnMut(&Resolved) -> Result<(), String>,
    ) -> Result<Option<store::encrypt::RootSecret>, String> {
        if completed(dir).map_err(|e| e.to_string())? {
            return existing_store_key(dir, mon).map_err(|e| e.to_string());
        }
        let r = prepare_store(dir, mon, None).map_err(|e| e.to_string())?;
        mkfs(&r)?;
        finalize(
            dir,
            &Marker::xts(&r.uuid, "kernel:/dev/nvme0n1", &r.key_check),
        )?;
        Ok(Some(store_root_secret(&r)))
    }

    /// adr 0763 point 9: a re-run of a completed `prepare --encrypt` formats and finalizes nothing, keeps the OSD
    /// identity and the key, and resolves the very root secret its first run proved (which opens the store).
    #[test]
    fn a_completed_encrypt_prepare_rerun_keeps_the_identity_and_the_key() {
        let d = dir("encrypt-rerun");
        let mut mon = FakeMon::new();
        let runs = std::cell::Cell::new(0);
        let mut mkfs = |_: &Resolved| {
            runs.set(runs.get() + 1);
            Ok(())
        };
        let first = prepare_encrypt_flow(&d, &mut mon, &mut mkfs)
            .unwrap()
            .expect("the first run's store key");
        let marker = read_marker(&d).unwrap().expect("the first run's marker");
        let osd_new = mon.osd_new_calls.clone();
        let rerun = prepare_encrypt_flow(&d, &mut mon, &mut mkfs)
            .unwrap()
            .expect("the re-run's store key");
        assert_eq!(runs.get(), 1, "the re-run formats nothing");
        assert_eq!(rerun.bytes(), first.bytes(), "the same store key");
        assert_eq!(
            read_marker(&d).unwrap(),
            Some(marker),
            "the marker is not rewritten"
        );
        assert_eq!(mon.osd_new_calls, osd_new, "no second osd new");
        assert_eq!(mon.distinct_keys().len(), 1, "one key for the whole OSD");
        assert!(!pending_path(&d).exists());
        // a mon that no longer holds the key cannot open the store: the re-run refuses instead of generating another
        mon.keys.clear();
        let e = prepare_encrypt_flow(&d, &mut mon, &mut mkfs).unwrap_err();
        assert!(e.contains("no longer has"), "{e}");
        assert_eq!(runs.get(), 1, "still no format");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// adr 0763 point 9: a crash between the store mkfs and the rootfs marker resumes on the same OSD identity and key.
    /// The pending record fixes the uuid and the mon holds the key, so the re-run reuses both and finalizes the marker.
    #[test]
    fn an_interrupted_encrypt_prepare_resumes_with_the_same_identity_and_key() {
        let d = dir("encrypt-resume");
        let mut mon = FakeMon::new();
        // the crashed run: the custody is proven and the store is formatted, the marker never lands
        let first = prepare_store(&d, &mut mon, None).unwrap();
        let crashed_key = store_root_secret(&first);
        assert!(!marker_path(&d).exists(), "the crash left no marker");
        assert!(
            read_pending(&d).unwrap().is_some(),
            "the crash left the pending record"
        );
        let mut formats = 0;
        let mut mkfs = |r: &Resolved| {
            assert_eq!(r.uuid, first.uuid, "the re-run keeps the OSD identity");
            formats += 1;
            Ok(())
        };
        let key = prepare_encrypt_flow(&d, &mut mon, &mut mkfs)
            .unwrap()
            .expect("the resumed store key");
        assert_eq!(formats, 1, "the resumed run opens the store it formatted");
        assert_eq!(key.bytes(), crashed_key.bytes(), "the same store key");
        let m = read_marker(&d)
            .unwrap()
            .expect("the re-run published the marker");
        assert_eq!(m.osd_fsid, first.uuid);
        assert_eq!(m.key_check.as_deref(), Some(first.key_check.as_str()));
        assert_eq!(mon.distinct_keys().len(), 1, "one key for the whole OSD");
        assert!(!pending_path(&d).exists(), "the pending record is gone");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// adr 0763 step 4: `prepare --encrypt` proves the custody (`osd new` + the lockbox read-back) before anything is
    /// formatted, and the mkfs gets the root secret the mon's key decodes to.
    #[test]
    fn store_custody_is_proven_before_the_mkfs_runs() {
        let d = dir("encrypt-order");
        let mut mon = FakeMon::new();
        let mut seen: Option<Vec<u8>> = None;
        let mut mkfs = |r: &Resolved| {
            seen = Some(
                osd::lockbox::root_secret_from_dmcrypt_key(r.dmcrypt_key.expose().as_bytes())
                    .unwrap()
                    .bytes()
                    .to_vec(),
            );
            Ok(())
        };
        prepare_encrypt_flow(&d, &mut mon, &mut mkfs).unwrap();
        let key = mon.keys.values().next().unwrap().clone();
        let want = osd::lockbox::root_secret_from_dmcrypt_key(key.as_bytes()).unwrap();
        assert_eq!(
            seen.expect("the mkfs ran"),
            want.bytes(),
            "the mkfs got the mon's key"
        );
        // get (absent) -> osd new -> read-back: the custody was complete when the mkfs started
        assert_eq!(mon.ops, 3, "one get, osd new, one read-back");
        // the marker names only the store layer and carries the key check, never the key
        let m = read_marker(&d).unwrap().unwrap();
        assert_eq!(m.encrypted, LAYER_XTS);
        assert!(m.has_layer(LAYER_XTS) && !m.has_layer(LAYER_OPAL));
        assert_eq!(m.key_check, Some(key_check(&key).unwrap()));
        assert!(m.serial.is_empty() && m.model.is_empty());
        assert!(!pending_path(&d).exists(), "the pending record is gone");
        assert_no_key_on_disk(&d, &key);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// adr 0763 step 4: a custody read-back that does not prove the key stops the prepare before the mkfs: no store is
    /// formatted, no marker is written, no device is touched.
    #[test]
    fn a_custody_read_back_failure_writes_nothing() {
        let d = dir("encrypt-nocustody");
        let mut mon = FakeMon::new();
        // read-back answers ENOENT for the whole commit budget (e.g. wrong lockbox caps)
        mon.fetch_script = (0..=COMMIT_TRIES).map(|_| Ok(None)).collect();
        let mut mkfs_called = false;
        let mut mkfs = |_: &Resolved| {
            mkfs_called = true;
            Ok(())
        };
        let e = prepare_encrypt_flow(&d, &mut mon, &mut mkfs).unwrap_err();
        assert!(e.contains("client.osd-lockbox."), "{e}");
        assert!(!mkfs_called, "the mkfs never ran");
        assert_eq!(mon.osd_new_calls.len(), 1, "osd new was attempted once");
        assert!(!marker_path(&d).exists(), "no marker");
        assert!(
            !lockbox_path(&d).exists() || read_pending(&d).unwrap().is_some(),
            "no completed prepare left behind"
        );
        // the pending record does not record a key check: a re-run is not bound to an unproven key
        if let Some(p) = read_pending(&d).unwrap() {
            assert_eq!(p.key_check, None);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// adr 0763 point 13: the daemon start fetches the store key as the lockbox entity. A mon without the key (purged,
    /// or the entity gone) refuses loudly and non-zero; the OSD is never started without it.
    #[test]
    fn the_daemon_refuses_a_store_whose_key_it_cannot_fetch() {
        let mut mon = FakeMon::new();
        let fetch = || {
            mon.get_dmcrypt_key("u", "s")
                .map(|k| k.map(|k| zeroize::Zeroizing::new(k.expose().as_bytes().to_vec())))
        };
        let e = osd::lockbox::store_root_secret(fetch, std::time::Duration::from_secs(60), "osd.3")
            .unwrap_err();
        assert_eq!(
            e.exit_code(),
            1,
            "a re-run may succeed once the key is back"
        );
        assert!(e.to_string().contains("ENOENT"), "{e}");
        // a mon that never answers is retried and ends in the timeout (loud, non-zero)
        let mut mon = FakeMon::new();
        mon.fetch_script = vec![Err(FetchError::Timeout)].into();
        let fetch = || {
            mon.get_dmcrypt_key("u", "s")
                .map(|k| k.map(|k| zeroize::Zeroizing::new(k.expose().as_bytes().to_vec())))
        };
        let e = osd::lockbox::store_root_secret(fetch, std::time::Duration::from_secs(60), "osd.3")
            .unwrap_err();
        assert_eq!(e.exit_code(), 1);
        assert!(e.to_string().contains("timed out"), "{e}");
    }

    /// adr 0763 point 13: a fetched key that is not the store's key hits the step-3 mount refusal, never a plaintext
    /// mount. The store is formatted with key A and the daemon hands it what the mon returned (key B).
    #[test]
    fn the_daemon_refuses_a_store_with_the_wrong_key() {
        let root_a: Vec<u8> = (0..128u8)
            .map(|i| i.wrapping_mul(11).wrapping_add(3))
            .collect();
        let root_b: Vec<u8> = (0..128u8)
            .map(|i| i.wrapping_mul(13).wrapping_add(7))
            .collect();
        let sim = store::dev::SimConfig::new(16 << 20);
        let disk = store::dev::SimDisk::new(sim);
        let mut clk = store::dev::SimClock::default();
        let params = store::layout::MkfsParams {
            shards: 1,
            wal_blocks: 128,
            align_blocks: 1,
            meta_pct: 6,
            root_secret: Some(store::encrypt::RootSecret::new(root_a.clone())),
            ..Default::default()
        };
        store::layout::mkfs(&mut disk.queue(), &mut clk, &params).unwrap();
        let d = disk.clone();
        let cfg = store::obj::StoreCfg {
            root_secret: Some(store::encrypt::RootSecret::new(root_b)),
            ..store::obj::StoreCfg::default()
        };
        let e = match store::obj::Store::mount_encrypted(
            move || d.queue(),
            store::dev::SimClock::default(),
            cfg,
        ) {
            Err(e) => e,
            Ok(_) => panic!("a mount with another key must be refused"),
        };
        let msg = match e {
            store::obj::ObjError::Store(store::StoreError::Encryption(m)) => m,
            e => panic!("expected the step-3 encryption refusal, got {e:?}"),
        };
        assert!(msg.contains("wrong key"), "{msg}");
    }

    /// adr 0763 point 11: Opal and XTS share one root secret and never a derived value. The same mon key yields the Opal
    /// Admin1 PIN and the XTS key id, and the marker names both layers.
    #[test]
    fn opal_and_xts_share_one_root_secret_with_distinct_derivations() {
        let k = generate_dmcrypt_key().unwrap();
        let pins = derive_pins(k.expose()).unwrap();
        let root = store::encrypt::RootSecret::new(k.expose().as_bytes().to_vec());
        let xts_key = store::encrypt::mkfs_key(Some(&root)).unwrap().unwrap();
        let opal_check = key_check(k.expose()).unwrap();
        assert_eq!(
            xts_key.check_hex(),
            store::encrypt::mkfs_key(Some(&root))
                .unwrap()
                .unwrap()
                .check_hex()
        );
        assert_ne!(
            xts_key.check_hex(),
            opal_check,
            "the xts and opal domains never collide (adr 0763 point 10)"
        );
        assert_ne!(&xts_key.key()[..32], &pins.admin1[..]);
        // both layers on one OSD: one marker, both layers, the one key check
        let m = Marker::opal_xts("u", "kernel:/dev/nvme0n1", "SER", "MOD", "FW", &opal_check);
        assert!(m.has_layer(LAYER_OPAL) && m.has_layer(LAYER_XTS));
        assert_eq!(m.encrypted, "opal+xts");
        assert_eq!(m.key_check.as_deref(), Some(opal_check.as_str()));
        // and an xts-only marker is not an Opal marker: `sed-unlock`/`sed-reset` never claim it
        let x = Marker::xts("u", "kernel:/dev/nvme0n1", &opal_check);
        assert!(!x.has_layer(LAYER_OPAL) && x.has_layer(LAYER_XTS));
    }

    /// The status path (`list`/`inspect`) names the layers: an xts-only OSD is `xts`, not `none` and not `opal`; both
    /// is `opal+xts`; a plain OSD keeps `none` (the historical output).
    #[test]
    fn status_shows_the_store_layer_of_an_osd() {
        let k = generate_dmcrypt_key().unwrap();
        let kc = key_check(k.expose()).unwrap();
        let xts_marker = Marker::xts("u", "kernel:/dev/nvme0n1", &kc);
        assert_eq!(encryption_of(Some(&xts_marker), None, None).as_str(), "xts");
        let both = Marker::opal_xts("u", "kernel:/dev/nvme0n1", "S", "M", "F", &kc);
        assert_eq!(encryption_of(Some(&both), None, None).as_str(), "opal+xts");
        assert!(encryption_of(Some(&both), None, None).is_opal());
        // without a marker the store superblock decides, and a plain OSD stays `none`
        assert_eq!(encryption_of(None, Some(false), Some(true)).as_str(), "xts");
        assert_eq!(
            encryption_of(None, Some(false), Some(false)).as_str(),
            "none"
        );
        assert_eq!(encryption_of(None, None, Some(true)).as_str(), "xts");
        assert_eq!(encryption_of(None, Some(true), None).as_str(), "opal");
    }

    #[test]
    fn sed_unlock_wait_defaults_to_600_and_parses() {
        assert_eq!(
            sed_unlock_wait(&BTreeMap::new()).unwrap(),
            Duration::from_secs(600)
        );
        assert_eq!(
            sed_unlock_wait(&BTreeMap::from([(
                "flashstore_sed_unlock_wait".to_owned(),
                "30".to_owned()
            )]))
            .unwrap(),
            Duration::from_secs(30)
        );
        assert!(
            sed_unlock_wait(&BTreeMap::from([(
                "flashstore_sed_unlock_wait".to_owned(),
                "x".to_owned()
            )]))
            .is_err()
        );
    }

    // ---- sed-reset / zap ----

    #[test]
    fn zap_reverts_and_removes_marker_and_keyring() {
        let (d, mut f, _mon) = prepared_osd("SER1");
        assert!(marker_path(&d).exists());
        assert!(lockbox_path(&d).exists());
        zap_opal(&d, &mut f).unwrap();
        assert!(f.factory());
        assert!(!marker_path(&d).exists());
        assert!(!lockbox_path(&d).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn reset_with_the_public_sid_after_the_mon_key_was_purged() {
        // `osd purge` (or total mon loss) removed the key: the data is gone, but the drive is never bricked. The public
        // SID alone reverts it (no secret, no mon), and it can be prepared again.
        let (d, mut f, mut mon) = prepared_osd("SER1");
        f.power_cycle();
        mon.keys.clear();
        assert!(matches!(
            unlock600(&d, &mut f, "SER1", &mut mon),
            Err(UnlockError::Fetch(FetchError::NotFound))
        ));
        let failures = f.auth_failures();
        zap_opal(&d, &mut f).unwrap();
        assert_eq!(
            f.auth_failures(),
            failures,
            "the public SID authenticated first time"
        );
        assert!(f.factory() && !f.range_locked());
        let d2 = dir("reprepare");
        let mut mon2 = FakeMon::new();
        prepare(&d2, &mut mon2, &mut f);
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&d2);
    }

    #[test]
    fn destructive_commands_require_the_explicit_flag() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(require_destroy(&v(&["sed-reset", "--device", "0000:01:00.0"])).is_err());
        assert!(
            require_destroy(&v(&[
                "sed-reset",
                "--device",
                "0000:01:00.0",
                "--yes-destroy-all-data"
            ]))
            .is_ok()
        );
    }

    #[test]
    fn psid_never_comes_from_the_command_line() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let mut empty = std::io::Cursor::new(Vec::<u8>::new());
        for argv in [
            v(&["x", "--psid", "ABCD"]),
            v(&["x", "--psid=ABCD"]),
            v(&["x", "--psid"]),
        ] {
            let e = read_psid(&argv, &mut empty).unwrap_err();
            assert!(e.contains("removed") && !e.contains("ABCD"), "{e}");
        }
        // stdin: one line, trimmed.
        let mut stdin = std::io::Cursor::new(b"  PSID-1234  \nignored\n".to_vec());
        assert_eq!(
            read_psid(&v(&["x"]), &mut stdin).unwrap().as_str(),
            "PSID-1234"
        );
        let mut blank = std::io::Cursor::new(b"\n".to_vec());
        assert!(read_psid(&v(&["x"]), &mut blank).is_err());
    }

    #[test]
    fn psid_file_must_be_private() {
        let d = dir("psid");
        let p = d.join("psid");
        std::fs::write(&p, "PSID-FILE\n").unwrap();
        let v = |s: &str| vec!["x".to_string(), "--psid-file".to_string(), s.to_string()];
        let mut empty = std::io::Cursor::new(Vec::<u8>::new());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            let e = read_psid(&v(p.to_str().unwrap()), &mut empty).unwrap_err();
            assert!(e.contains("chmod 600"), "{e}");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(
            read_psid(&v(p.to_str().unwrap()), &mut empty)
                .unwrap()
                .as_str(),
            "PSID-FILE"
        );
        // A directory is not a PSID file.
        assert!(read_psid(&v(d.to_str().unwrap()), &mut empty).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_gate_is_closed_unless_the_conf_says_true() {
        let o = |v: Option<&str>| match v {
            Some(v) => BTreeMap::from([(ENABLE_KEY.to_owned(), v.to_owned())]),
            None => BTreeMap::new(),
        };
        for closed in [
            None,
            Some("false"),
            Some("0"),
            Some("off"),
            Some(""),
            Some("tru"),
        ] {
            let e = require_enabled(&o(closed)).unwrap_err();
            assert!(e.contains(ENABLE_KEY) && e.contains("hardware gate"), "{e}");
        }
        for open in ["true", "True", " yes ", "on", "1"] {
            require_enabled(&o(Some(open))).unwrap();
        }
    }

    /// The INFO hint text is a contract (operators grep it, docs link to it): exact, one line.
    #[test]
    fn info_hint_text_is_exact() {
        assert_eq!(
            info_hint("SER1", 7),
            "INFO drive SER1 supports Opal 2 self-encryption; not enabled for osd.7 \
             (see docs/how-to/sed-opal-encryption.md)"
        );
    }
}
