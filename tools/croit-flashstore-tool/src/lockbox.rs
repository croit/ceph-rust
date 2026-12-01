// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The tool's lockbox pieces (doc/spec/sed-opal.md a.1-a.4, adr 0763 point 10): the secrets it builds and the `osd new`
//! it sends. The mon session itself ([`mon_client`], [`mon_command`], [`fetch_config_key`], [`fetch_dmcrypt_key`],
//! [`FetchError`]) lives in `osd::lockbox`, because the daemon fetches the same key at start (adr 0763 point 13): one
//! implementation, one set of error messages.
//!
//! Every secret this module builds (keyring text, `osd new` bodies) is assembled in a pre-reserved [`Zeroizing`]
//! buffer, so no reallocation leaves a stale copy behind.
use cephx::CryptoKey;
use std::fmt;
use std::time::Duration;
use zeroize::Zeroizing;

pub use osd::lockbox::{
    ENOENT, FetchError, MON_TIMEOUT, MonAs, Reply, entity,
    fetch_config_key as fetch_config_key_bytes, fetch_dmcrypt_key as fetch_dmcrypt_key_bytes,
    key_name, mon_client, mon_command,
};

/// A secret string (the `dmcrypt_key`, a cephx secret): redacted `Debug`, zeroized on drop, no `Display`. Serializes as
/// the plain string (only ever into a 0600 file or an explicit escrow document).
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(s: String) -> Self {
        Secret(Zeroizing::new(s))
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl AsRef<[u8]> for Secret {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

impl PartialEq for Secret {
    fn eq(&self, o: &Self) -> bool {
        self.0.as_bytes() == o.0.as_bytes()
    }
}

impl Eq for Secret {}

impl serde::Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.expose())
    }
}

impl<'de> serde::Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Secret::new)
    }
}

/// Append `s` as a JSON string literal to `out` (quotes and escapes included). Used to build secret-carrying JSON in a
/// zeroizing buffer instead of `serde_json::Value` (whose intermediate strings are not wiped).
pub fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// A JSON object of string fields built in one pre-reserved zeroizing buffer (no reallocation, no stale copies).
pub fn json_object(fields: &[(&str, &str)]) -> Zeroizing<String> {
    // Worst case every char escapes to 6 bytes (\u00XX), plus quotes, colon and comma per field.
    let cap = 2 + fields
        .iter()
        .map(|(k, v)| 6 * (k.len() + v.len()) + 6)
        .sum::<usize>();
    let mut out = Zeroizing::new(String::with_capacity(cap));
    out.push('{');
    for (i, (k, v)) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, k);
        out.push(':');
        push_json_str(&mut out, v);
    }
    out.push('}');
    out
}

/// A fresh `dmcrypt_key` (spec a.2): base64 of 128 cryptographically random bytes from the OS CSPRNG, the exact
/// `ceph-volume` format. Never written to disk: the mon holds the only copy. Redacted `Debug` ([`Secret`]).
pub fn generate_dmcrypt_key() -> Result<Secret, String> {
    use base64::Engine as _;
    let mut b = [0u8; 128];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| "OS CSPRNG failed".to_string())?;
    Ok(Secret::new(
        base64::engine::general_purpose::STANDARD.encode(b),
    ))
}

/// `lockbox.keyring` text (`[client.osd-lockbox.<uuid>]\n\tkey = <secret>\n`), in a zeroizing buffer.
pub fn keyring_text(uuid: &str, secret: &str) -> Zeroizing<String> {
    entity_keyring_text(&entity(uuid), secret)
}

/// A one-entity keyring text (`[<who>]\n\tkey = <secret>\n`), in a zeroizing buffer.
pub fn entity_keyring_text(who: &str, secret: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(who.len() + secret.len() + 12));
    out.push('[');
    out.push_str(who);
    out.push_str("]\n\tkey = ");
    out.push_str(secret);
    out.push('\n');
    out
}

/// The base64 text of a cephx key, as a [`Secret`].
pub fn key_secret(key: &CryptoKey) -> Result<Secret, String> {
    key.to_base64()
        .map(Secret::new)
        .map_err(|e| format!("cephx key encoding: {e}"))
}

/// Read a secret-bearing file (keyring, pending record) into a zeroizing buffer.
pub fn read_secret_file(path: &std::path::Path) -> std::io::Result<Zeroizing<String>> {
    std::fs::read_to_string(path).map(Zeroizing::new)
}

/// The lockbox cephx key of `uuid` from `lockbox.keyring` text.
pub fn key_from_keyring(text: &str, uuid: &str) -> Result<CryptoKey, FetchError> {
    osd::lockbox::key_from_keyring(text, uuid)
}

/// Interpret the mon's reply to the `config-key get`, as a [`Secret`] (the mon side is `osd::lockbox::classify_reply`).
pub fn classify_reply(r: i32, rs: &str, data: &[u8]) -> Result<Secret, FetchError> {
    osd::lockbox::classify_reply(r, rs, data)
        .map(|d| Secret::new(String::from_utf8_lossy(&d).into_owned()))
}

/// Fetch the `dmcrypt_key` of OSD `uuid` as `client.osd-lockbox.<uuid>`, as a [`Secret`].
pub fn fetch_dmcrypt_key(
    mon_host: &str,
    cluster_fsid: denc::types::Uuid,
    uuid: &str,
    lockbox_key: &CryptoKey,
    timeout: Duration,
) -> Result<Secret, FetchError> {
    fetch_dmcrypt_key_bytes(mon_host, cluster_fsid, uuid, lockbox_key, timeout)
        .map(|d| Secret::new(String::from_utf8_lossy(&d).into_owned()))
}

/// `config-key get <config_key>` as `t.who`, as a [`Secret`].
pub fn fetch_config_key(t: &MonAs<'_>, config_key: &str) -> Result<Secret, FetchError> {
    fetch_config_key_bytes(t, config_key)
        .map(|d| Secret::new(String::from_utf8_lossy(&d).into_owned()))
}

/// The three secrets `osd new` stores alongside `cephx_secret` (spec a.1): the lockbox credential and the `dmcrypt_key`.
/// Carried in the command body only, never printed.
pub struct OsdNewSecrets<'a> {
    pub cephx_secret: &'a str,
    pub cephx_lockbox_secret: &'a str,
    pub dmcrypt_key: &'a str,
}

/// The inputs of one `osd new` with a lockbox (spec a.1). Bundled as a struct because the argument list alone would
/// exceed the lint budget. Idempotent (spec a.3): a repeat with the same uuid and secrets returns the same id.
pub struct OsdNewLockbox<'a> {
    pub mon_host: &'a str,
    pub cluster_fsid: denc::types::Uuid,
    /// The bootstrap entity + key the `osd new` runs as (default `client.bootstrap-osd`).
    pub entity: &'a str,
    pub bkey: Option<CryptoKey>,
    pub uuid: &'a str,
    pub id: Option<i64>,
    pub class: &'a str,
    pub secrets: OsdNewSecrets<'a>,
    pub timeout: Duration,
}

/// Send `osd new` for `req.uuid` carrying `cephx_secret` + `cephx_lockbox_secret` + `dmcrypt_key` (spec a.1).
/// Returns the OSD id. The secrets are only ever carried inside the command body, never printed.
pub fn osd_new_lockbox(req: &OsdNewLockbox<'_>) -> Result<i64, String> {
    use monc::MonEvent;
    let OsdNewLockbox {
        mon_host,
        cluster_fsid,
        entity,
        bkey,
        uuid,
        id,
        class,
        secrets,
        timeout,
    } = req;
    let mut mc = mon_client(entity, bkey.clone(), mon_host, *cluster_fsid)?;
    let mut cmd = format!(r#"{{"prefix":"osd new","uuid":"{uuid}""#);
    if let Some(id) = id {
        cmd.push_str(&format!(r#","id":{id}"#));
    }
    cmd.push('}');
    let secrets_json = json_object(&[
        ("crush_device_class", class),
        ("cephx_secret", secrets.cephx_secret),
        ("cephx_lockbox_secret", secrets.cephx_lockbox_secret),
        ("dmcrypt_key", secrets.dmcrypt_key),
    ]);
    let mut tid = None;
    let mut result: Option<Result<i64, String>> = None;
    let finished = osd::monboot::run_mon(&mut mc, *timeout, |mc, ev| {
        match ev {
            MonEvent::Authenticated { .. } if tid.is_none() => {
                tid = Some(mc.send_command(&cmd, secrets_json.as_bytes().to_vec()));
            }
            MonEvent::CommandReply {
                tid: t,
                r,
                rs,
                data,
            } if Some(t) == tid => {
                let data = Zeroizing::new(data);
                let txt = String::from_utf8_lossy(&data).trim().to_owned();
                result = Some(if r == 0 {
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
                return true;
            }
            MonEvent::AuthFailed(w) => {
                result = Some(Err(format!("osd new: auth failed: {w}")));
                return true;
            }
            _ => {}
        }
        false
    });
    if !finished {
        eprintln!(
            "WARNING TIMEOUT osd new exceeded {}s (mon_host {mon_host}, as {entity})",
            timeout.as_secs()
        );
        return Err("timed out talking to the mon".into());
    }
    result.ok_or("osd new: no reply")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_is_redacted() {
        let s = Secret::new("topsecret".into());
        assert!(!format!("{s:?}").contains("topsecret"));
    }

    #[test]
    fn secret_serde_is_the_plain_string() {
        let s = Secret::new("abc".into());
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"abc\"");
        let back: Secret = serde_json::from_str("\"abc\"").unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn json_object_matches_serde_json() {
        let fields = [
            ("crush_device_class", "nvme"),
            ("cephx_secret", "AQB+/=="),
            ("odd", "a\"b\\c\n\u{1}"),
        ];
        let ours = json_object(&fields);
        let v: serde_json::Value = serde_json::from_str(&ours).unwrap();
        for (k, val) in fields {
            assert_eq!(v[k], val);
        }
    }

    #[test]
    fn lockbox_keyring_roundtrip() {
        let u = "11111111-2222-3333-4444-555555555555";
        let k = CryptoKey::generate(cephx::KeyType::Aes256Krb5, cephx::UTime::new(1, 0)).unwrap();
        let b64 = k.to_base64().unwrap();
        let t = keyring_text(u, &b64);
        assert_eq!(key_from_keyring(&t, u).unwrap().to_base64().unwrap(), b64);
        assert!(matches!(
            key_from_keyring(&t, "other"),
            Err(FetchError::Setup(_))
        ));
        assert_eq!(key_name(u), format!("dm-crypt/osd/{u}/luks"));
    }

    #[test]
    fn a_secret_exposes_its_bytes() {
        let s = Secret::new("abc".into());
        assert_eq!(s.as_ref(), b"abc");
    }
}
