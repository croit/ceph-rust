// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Mon access as the lockbox entity (doc/spec/sed-opal.md a.4, adr 0763 point 10): authenticate as
//! `client.osd-lockbox.<uuid>` with the lockbox cephx key and run exactly one `config-key get
//! dm-crypt/osd/<uuid>/luks`. The value is the `dmcrypt_key` the store's root secret and the Opal PINs derive from.
//!
//! One implementation serves the provisioning tool (`croit-flashstore-tool prepare`, `sed-key-*`, `sed-unlock`) and the
//! daemon's start-up key fetch (adr 0763 point 13: an encrypted store mounts only after its key is in hand). No function
//! here prints a key; every secret buffer is zeroizing.
//!
//! Every secret this module builds is assembled in a pre-reserved [`Zeroizing`] buffer, so no reallocation leaves a
//! stale copy behind. Known residual: the command payload handed to `MonClient::send_command` is a plain `Vec<u8>`
//! owned by the mon client's send path (outside this module's control).
use cephx::CryptoKey;
use cephx::keyring::Keyring;
use denc::types::Uuid;
use monc::{Config, MonClient, MonEvent, parse_mon_host};
use std::fmt;
use std::path::Path;
use std::time::Duration;
use store::encrypt::RootSecret;
use zeroize::Zeroizing;

/// Bound of one mon session (the normal mon hunting budget of a provisioning command).
pub const MON_TIMEOUT: Duration = Duration::from_secs(60);

/// `errno` the mon answers a missing config-key / entity with.
pub const ENOENT: i32 = 2;

/// The lockbox credential's file in the OSD data dir (written 0600 by `prepare`, doc/spec/sed-opal.md c.1 step 2).
pub const LOCKBOX_KEYRING: &str = "lockbox.keyring";

/// The rootfs encryption marker of the OSD dir (doc/spec/sed-opal.md c.1 step 5, f): its `encrypted` field names the
/// layers an OSD carries (`opal`, `xts`, `opal+xts`).
pub const MARKER_FILE: &str = "sed-opal";

/// The `encrypted` field of the OSD dir's [`MARKER_FILE`]: `None` when the OSD carries no marker (a plain OSD, or one
/// whose marker was deleted). A marker that cannot be read or parsed is an error, never "no marker": the daemon decides
/// from this value whether it must fetch a store key (adr 0763 point 13).
pub fn marker_encryption(dir: &Path) -> Result<Option<String>, String> {
    let p = dir.join(MARKER_FILE);
    let text = match std::fs::read_to_string(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
    match v["encrypted"].as_str() {
        Some(e) => Ok(Some(e.to_owned())),
        None => Err(format!("{}: no `encrypted` field", p.display())),
    }
}

/// Does an `encrypted` marker value name the software (XTS) layer (adr 0763 point 11: a drive may be Opal-locked and
/// XTS-encrypted, so the value is a set, not a single layer)?
pub fn names_xts(encrypted: &str) -> bool {
    encrypted.split('+').any(|layer| layer.trim() == "xts")
}

/// Why the key could not be fetched. No variant carries the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// The mon has no such config-key (`-ENOENT`): `osd new` with a lockbox never committed, or the key was purged.
    NotFound,
    /// The mon rejected the lockbox credential (unknown entity or wrong key). The client would keep hunting; the
    /// rejection is final for this call.
    AuthRejected(String),
    /// The mon answered with another error.
    Mon { r: i32, rs: String },
    /// No answer within the session's timeout (a `WARNING TIMEOUT` line was printed).
    Timeout,
    /// Local setup (lockbox keyring, mon_host).
    Setup(String),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::NotFound => f.write_str("config-key get: no such key (ENOENT)"),
            FetchError::AuthRejected(w) => write!(f, "mon rejected the lockbox credential: {w}"),
            FetchError::Mon { r, rs } => write!(f, "config-key get failed: r={r} {rs}"),
            FetchError::Timeout => f.write_str("timed out talking to the mon"),
            FetchError::Setup(m) => f.write_str(m),
        }
    }
}

/// The config-key holding the dm-crypt key of OSD `uuid`.
pub fn key_name(uuid: &str) -> String {
    format!("dm-crypt/osd/{uuid}/luks")
}

/// Lockbox entity name of OSD `uuid`.
pub fn entity(uuid: &str) -> String {
    format!("client.osd-lockbox.{uuid}")
}

/// The base64 text of a cephx key.
pub fn key_text(key: &CryptoKey) -> Result<Zeroizing<String>, String> {
    key.to_base64()
        .map(Zeroizing::new)
        // Display names the failure only (type, truncation); never the bytes or a `Debug` dump of the key
        .map_err(|e| format!("cephx key encoding: {e}"))
}

/// Build the mon client for `entity` (key `None` = auth none, method NONE only). Shared by `osd new`, the lockbox fetch
/// and the escrow commands.
pub fn mon_client(
    entity: &str,
    key: Option<CryptoKey>,
    mon_host: &str,
    cluster_fsid: Uuid,
) -> Result<MonClient, String> {
    let wall = denc::types::Time::now_secs();
    let mut cfg = Config::new(entity, key);
    // classic client default `auth_client_required = cephx, none`: without a key only NONE remains
    cfg.methods = vec![cephx::modes::AUTH_CEPHX, cephx::modes::AUTH_NONE];
    cfg.fsid = cluster_fsid;
    cfg.mon_host = parse_mon_host(mon_host).map_err(|e| format!("mon_host: {e}"))?;
    cfg.wall_origin = Duration::from_secs(wall);
    cfg.seed = wall ^ u64::from(std::process::id()) << 20;
    cfg.hostname = crate::sysinfo::short_hostname();
    Ok(MonClient::new(cfg))
}

/// An answered mon command: `r`, `rs` and the reply data (zeroizing: it may carry a key).
pub struct Reply {
    pub r: i32,
    pub rs: String,
    pub data: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reply")
            .field("r", &self.r)
            .field("rs", &self.rs)
            .field(
                "data",
                &format_args!("[{} bytes, not printed]", self.data.len()),
            )
            .finish()
    }
}

/// Who talks to which mon, with which key, for how long: one [`mon_command`] session.
pub struct MonAs<'a> {
    pub mon_host: &'a str,
    pub cluster_fsid: Uuid,
    /// The cephx entity (`client.osd-lockbox.<uuid>`, `client.admin`, ...).
    pub who: &'a str,
    pub key: &'a CryptoKey,
    pub timeout: Duration,
}

impl fmt::Debug for MonAs<'_> {
    /// The key is redacted by [`CryptoKey`]'s own `Debug` (type, creation time and length only).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MonAs")
            .field("mon_host", &self.mon_host)
            .field("cluster_fsid", &self.cluster_fsid)
            .field("who", &self.who)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// One mon session that sends exactly one command as `t.who` and returns the answer. Bounded by `t.timeout`; a fired
/// timeout prints `WARNING TIMEOUT <what> exceeded <limit>s (mon_host .., as ..)` and returns [`FetchError::Timeout`].
/// An auth rejection is final ([`FetchError::AuthRejected`]).
pub fn mon_command(
    t: &MonAs<'_>,
    cmd: &str,
    payload: &[u8],
    what: &str,
) -> Result<Reply, FetchError> {
    let MonAs {
        mon_host,
        cluster_fsid,
        who,
        key,
        timeout,
    } = *t;
    let mut mc =
        mon_client(who, Some(key.clone()), mon_host, cluster_fsid).map_err(FetchError::Setup)?;
    let mut tid = None;
    let mut result: Option<Result<Reply, FetchError>> = None;
    crate::monboot::run_mon(&mut mc, timeout, |mc, ev| {
        match ev {
            MonEvent::Authenticated { .. } if tid.is_none() => {
                tid = Some(mc.send_command(cmd, payload.to_vec()));
            }
            MonEvent::CommandReply {
                tid: t,
                r,
                rs,
                data,
            } if Some(t) == tid => {
                result = Some(Ok(Reply {
                    r,
                    rs,
                    data: Zeroizing::new(data),
                }));
                return true;
            }
            MonEvent::AuthFailed(w) => {
                result = Some(Err(FetchError::AuthRejected(w)));
                return true;
            }
            _ => {}
        }
        false
    });
    match result {
        Some(r) => r,
        None => {
            eprintln!(
                "WARNING TIMEOUT {what} exceeded {}s (mon_host {mon_host}, as {who})",
                timeout.as_secs()
            );
            Err(FetchError::Timeout)
        }
    }
}

/// Interpret the mon's reply to the `config-key get`. Pure (unit-tested).
pub fn classify_reply(r: i32, rs: &str, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, FetchError> {
    match r {
        0 => Ok(Zeroizing::new(data.to_vec())),
        r if r == -ENOENT => Err(FetchError::NotFound),
        r => Err(FetchError::Mon {
            r,
            rs: rs.to_owned(),
        }),
    }
}

/// `config-key get <config_key>` as `t.who`, one session (see [`mon_command`]).
pub fn fetch_config_key(t: &MonAs<'_>, config_key: &str) -> Result<Zeroizing<Vec<u8>>, FetchError> {
    let cmd = serde_json::json!({"prefix": "config-key get", "key": config_key}).to_string();
    let rep = mon_command(t, &cmd, &[], "config-key get")?;
    classify_reply(rep.r, &rep.rs, &rep.data)
}

/// Fetch the `dmcrypt_key` of OSD `uuid` as `client.osd-lockbox.<uuid>` (`lockbox_key` = its cephx key). Bounded by
/// `timeout`; a fired timeout prints `WARNING TIMEOUT config-key get exceeded <limit>s (<context>)`.
pub fn fetch_dmcrypt_key(
    mon_host: &str,
    cluster_fsid: Uuid,
    uuid: &str,
    lockbox_key: &CryptoKey,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, FetchError> {
    let who = entity(uuid);
    fetch_config_key(
        &MonAs {
            mon_host,
            cluster_fsid,
            who: &who,
            key: lockbox_key,
            timeout,
        },
        &key_name(uuid),
    )
}

/// The lockbox cephx key of `uuid` from keyring `text`.
pub fn key_from_keyring(text: &str, uuid: &str) -> Result<CryptoKey, FetchError> {
    // the parser's error names the line and the kind of failure, never the value on it
    let kr =
        Keyring::parse(text).map_err(|e| FetchError::Setup(format!("lockbox.keyring: {e}")))?;
    kr.get(&entity(uuid))
        .and_then(|e| e.key.clone())
        .ok_or_else(|| {
            FetchError::Setup(format!("lockbox.keyring has no key for {}", entity(uuid)))
        })
}

/// The lockbox cephx key of `uuid` from `<dir>/lockbox.keyring`.
pub fn lockbox_key(dir: &Path, uuid: &str) -> Result<CryptoKey, FetchError> {
    let p = dir.join(LOCKBOX_KEYRING);
    let text = std::fs::read_to_string(&p)
        .map(Zeroizing::new)
        .map_err(|e| FetchError::Setup(format!("{}: {e}", p.display())))?;
    key_from_keyring(&text, uuid)
}

/// Whether a fetch error is retried by [`fetch_with_wait`]. Only connection/timeout errors ([`FetchError::Timeout`]:
/// the mon never answered within the session) are retried; an answered mon error — ENOENT ([`FetchError::NotFound`]),
/// EACCES or any other reply ([`FetchError::Mon`]), or an auth rejection ([`FetchError::AuthRejected`]) — is final and
/// never retried (the mon answered; waiting longer does not change it).
pub fn retryable_fetch_error(e: &FetchError) -> bool {
    matches!(e, FetchError::Timeout)
}

/// The progress line of [`fetch_with_wait`], emitted each time a [`MON_TIMEOUT`] session expires while the budget still
/// lasts.
pub fn progress_timeout_line(what: &str, elapsed_secs: u64, osd: &str) -> String {
    format!("WARNING TIMEOUT {what} exceeded {elapsed_secs}s ({osd}, still waiting)")
}

/// The final expiry line of [`fetch_with_wait`] (the budget was exceeded).
pub fn final_timeout_line(what: &str, limit_secs: u64, osd: &str) -> String {
    format!("WARNING TIMEOUT {what} exceeded {limit_secs}s ({osd})")
}

/// Fetch the lockbox key with a boot budget: retry connection/timeout errors for up to `wait`, because the mons may come
/// up later than the OSD host after a full-site power outage (doc/spec/sed-opal.md c.2 / F3). One attempt is a full
/// [`MON_TIMEOUT`] mon-hunting session (the mon client hunts with its own backoff inside each session), so the loop
/// reports the [`progress_timeout_line`] every [`MON_TIMEOUT`] and, once the budget is spent, the
/// [`final_timeout_line`] and [`FetchError::Timeout`]. Only [`FetchError::Timeout`] is retried; an answered error
/// (ENOENT, EACCES, auth-rejected) — or a missing key ([`Ok(None)`], the ENOENT the production mon maps) — returns
/// immediately. `what` names the fetch in the timeout lines (e.g. `sed-unlock mon fetch`).
pub fn fetch_with_wait<S: AsRef<[u8]>>(
    mut get: impl FnMut() -> Result<Option<S>, FetchError>,
    wait: Duration,
    what: &str,
    osd: &str,
) -> Result<S, FetchError> {
    let step = MON_TIMEOUT.as_secs();
    let budget = wait.as_secs();
    let mut elapsed = 0u64;
    loop {
        match get() {
            Ok(Some(k)) => return Ok(k),
            Ok(None) => return Err(FetchError::NotFound),
            Err(e) if retryable_fetch_error(&e) => {
                elapsed = elapsed.saturating_add(step);
                if elapsed >= budget {
                    eprintln!("{}", final_timeout_line(what, budget, osd));
                    return Err(FetchError::Timeout);
                }
                eprintln!("{}", progress_timeout_line(what, elapsed, osd));
            }
            Err(e) => return Err(e),
        }
    }
}

/// The store root secret from the mon's `dmcrypt_key` (adr 0763 point 10): the config-key is base64 of 128 random
/// bytes, and the decoded bytes are what the store's HKDF derives its key from. A value that is not base64 of at least
/// [`xts::derive::MIN_ROOT_SECRET`] bytes is refused before any store is touched.
pub fn root_secret_from_dmcrypt_key(dmcrypt_key: &[u8]) -> Result<RootSecret, String> {
    use base64::Engine as _;
    let text = std::str::from_utf8(dmcrypt_key)
        .map_err(|_| "the mon's dmcrypt_key is not valid UTF-8 base64".to_string())?
        .trim();
    let raw = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .map_err(|e| match e {
                // The decoder's own text names the offending symbol (a byte of the key): keep the offset only.
                base64::DecodeError::InvalidByte(offset, _) => {
                    format!("the mon's dmcrypt_key is not base64: invalid byte at offset {offset}")
                }
                base64::DecodeError::InvalidLastSymbol { offset, .. } => format!(
                    "the mon's dmcrypt_key is not base64: invalid last symbol at offset {offset}"
                ),
                base64::DecodeError::InvalidLength(len) => {
                    format!("the mon's dmcrypt_key is not base64: invalid length {len}")
                }
                base64::DecodeError::InvalidPadding => {
                    "the mon's dmcrypt_key is not base64: invalid padding".to_string()
                }
            })?,
    );
    if raw.len() < xts::derive::MIN_ROOT_SECRET {
        return Err(format!(
            "the mon's dmcrypt_key decodes to {} bytes, below the {} the store key derivation needs",
            raw.len(),
            xts::derive::MIN_ROOT_SECRET
        ));
    }
    Ok(RootSecret::new(raw.to_vec()))
}

/// Why the store key of an encrypted OSD could not be resolved at start (adr 0763 point 13).
#[derive(Debug)]
pub enum StoreKeyError {
    /// The lockbox credential or the mon's key: no keyring, a rejected credential, a purged key, an unreachable mon.
    Fetch(FetchError),
    /// The mon's key is not the base64 root secret the store needs.
    BadKey(String),
}

impl fmt::Display for StoreKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreKeyError::Fetch(e) => write!(f, "{e}"),
            StoreKeyError::BadKey(m) => f.write_str(m),
        }
    }
}

impl StoreKeyError {
    /// The process exit code: a mon or custody failure is transient (1: fix it and restart the OSD), a key that is not
    /// the store's root secret is a precondition failure (3: restarting cannot help).
    pub fn exit_code(&self) -> i32 {
        match self {
            StoreKeyError::Fetch(_) => 1,
            StoreKeyError::BadKey(_) => 3,
        }
    }
}

/// The store root secret of an encrypted OSD from a lockbox fetch, with the boot budget: `get` answers one lockbox
/// read-back (the production caller's `config-key get` as `client.osd-lockbox.<uuid>`, a fake in tests). Every failure is
/// an error: an encrypted store is never mounted without its key (adr 0763 point 13).
pub fn store_root_secret(
    get: impl FnMut() -> Result<Option<Zeroizing<Vec<u8>>>, FetchError>,
    wait: Duration,
    osd: &str,
) -> Result<RootSecret, StoreKeyError> {
    let dmcrypt =
        fetch_with_wait(get, wait, "store key fetch", osd).map_err(StoreKeyError::Fetch)?;
    root_secret_from_dmcrypt_key(&dmcrypt).map_err(StoreKeyError::BadKey)
}

/// The store root secret of an encrypted OSD, fetched as its lockbox entity before the store mount (adr 0763 point 13):
/// `<dir>/lockbox.keyring` supplies the credential, the mon's `dm-crypt/osd/<uuid>/luks` the key. `wait` is the boot
/// budget of the fetch (the mons may come up later than the OSD host). Every failure is an error: an encrypted store is
/// never mounted without its key.
pub fn fetch_store_root_secret(
    dir: &Path,
    mon_host: &str,
    cluster_fsid: Uuid,
    uuid: &str,
    wait: Duration,
    osd: &str,
) -> Result<RootSecret, StoreKeyError> {
    let key = lockbox_key(dir, uuid).map_err(StoreKeyError::Fetch)?;
    store_root_secret(
        || fetch_dmcrypt_key(mon_host, cluster_fsid, uuid, &key, MON_TIMEOUT).map(Some),
        wait,
        osd,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_classes() {
        assert_eq!(classify_reply(0, "", b"K").unwrap().as_slice(), b"K");
        assert_eq!(
            classify_reply(-2, "x", b"").unwrap_err(),
            FetchError::NotFound
        );
        assert_eq!(
            classify_reply(-13, "denied", b"").unwrap_err(),
            FetchError::Mon {
                r: -13,
                rs: "denied".into()
            }
        );
    }

    #[test]
    fn lockbox_keyring_roundtrip() {
        let u = "11111111-2222-3333-4444-555555555555";
        let k = CryptoKey::generate(cephx::KeyType::Aes256Krb5, cephx::UTime::new(1, 0)).unwrap();
        let b64 = key_text(&k).unwrap();
        let t = format!("[{}]\n\tkey = {}\n", entity(u), *b64);
        assert_eq!(key_from_keyring(&t, u).unwrap().to_base64().unwrap(), *b64);
        assert!(matches!(
            key_from_keyring(&t, "other"),
            Err(FetchError::Setup(_))
        ));
        assert_eq!(key_name(u), format!("dm-crypt/osd/{u}/luks"));
        assert_eq!(entity(u), format!("client.osd-lockbox.{u}"));
    }

    /// The mon's key is base64 of 128 random bytes; the root secret is the decoded bytes (adr 0763 point 10). A value
    /// that is not base64, or decodes short of the derivation's floor, is refused instead of forming a key.
    #[test]
    fn the_root_secret_is_the_decoded_dmcrypt_key() {
        use base64::Engine as _;
        let raw: Vec<u8> = (0..128u8).map(|i| i.wrapping_mul(7)).collect();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
        assert_eq!(
            root_secret_from_dmcrypt_key(b64.as_bytes())
                .unwrap()
                .bytes(),
            &raw[..]
        );
        assert!(root_secret_from_dmcrypt_key(b"not base64 !!").is_err());
        let short = base64::engine::general_purpose::STANDARD.encode([1u8; 8]);
        let e = root_secret_from_dmcrypt_key(short.as_bytes()).unwrap_err();
        assert!(e.contains("below the 32"), "{e}");
    }

    /// A refused base64 value must not echo the key material: the error names the offset, never the bytes.
    #[test]
    fn a_bad_dmcrypt_key_error_carries_no_key_material() {
        let marker = "MARKERKEYMATERIAL";
        let bad = format!("AAAA!{marker}");
        let e = root_secret_from_dmcrypt_key(bad.as_bytes()).unwrap_err();
        assert!(!e.contains(marker), "{e}");
        assert!(e.contains("invalid byte at offset 4"), "{e}");
    }
}
