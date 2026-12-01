// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The `s3` stream: one object of a path-style S3 endpoint.
//!
//! Spec: `doc/spec/rustyrbd/migration-source-http-s3-nbd.md`, "Stream `s3`".
//! Everything is the `http` stream plus AWS signature version 2 in header
//! form: `HEAD` and every ranged `GET` (and every resend of them) is signed
//! immediately before it is written, so `Date` and `Authorization` are
//! always fresh.
//!
//! Stock implements nothing but v2: there is no region, no session token and
//! no SigV4. Only path-style URLs work, because the signature covers the
//! request target and nothing else.

use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use ureq::http::Method;
use ureq::http::header::{self, HeaderMap, HeaderValue};
use zeroize::Zeroizing;

use crate::journal_backend::EINVAL;
use crate::migration_source::SourceStream;
use crate::migration_source::http_client::{HttpClient, RequestSigner};
use crate::migration_source::url::Url;
use crate::migration_source::{CONNECT_TIMEOUT, IO_TIMEOUT};

/// The literal prefix of a monitor config-key credential reference.
const CONFIG_KEY_PREFIX: &str = "config://";

/// English three-letter day names, index 0 = Sunday (1970-01-01 was a
/// Thursday).
const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/// English three-letter month names.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// One object of a path-style S3 endpoint.
pub struct S3Stream {
    url: String,
    access_key: String,
    secret_key: Zeroizing<String>,
    client: Option<HttpClient>,
    signer: Option<V2Signer>,
    size: Option<u64>,
}

impl std::fmt::Debug for S3Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Credentials are never logged.
        f.debug_struct("S3Stream")
            .field("url", &self.url)
            .field("open", &self.client.is_some())
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl S3Stream {
    /// Build the stream of one `s3` spec object: `url`, `access_key` and
    /// `secret_key` are checked in that order, each absent or not a string
    /// being `-EINVAL`, and then `access_key` before `secret_key` is
    /// resolved (a `config://` reference becomes the monitor config-key value
    /// of the destination cluster).
    pub(crate) fn from_spec(
        stream: &serde_json::Value,
        context: &dyn crate::migration_source::OpenContext,
    ) -> Result<Self, i32> {
        let url = stream
            .get("url")
            .and_then(serde_json::Value::as_str)
            .ok_or(EINVAL)?;
        let access_key = stream
            .get("access_key")
            .and_then(serde_json::Value::as_str)
            .ok_or(EINVAL)?;
        let secret_key = stream
            .get("secret_key")
            .and_then(serde_json::Value::as_str)
            .ok_or(EINVAL)?;
        let access_key = resolve_credential(access_key, context)?;
        let secret_key = Zeroizing::new(resolve_credential(secret_key, context)?);
        Ok(Self {
            url: url.to_owned(),
            access_key,
            secret_key,
            client: None,
            signer: None,
            size: None,
        })
    }
}

impl SourceStream for S3Stream {
    fn open(&mut self) -> Result<(), i32> {
        let url = Url::parse(&self.url)?;
        let client = HttpClient::open(&url, "s3", CONNECT_TIMEOUT, IO_TIMEOUT, None)?;
        let signer = V2Signer {
            access_key: self.access_key.clone(),
            secret_key: Zeroizing::new(self.secret_key.to_string()),
        };
        let size = client.head(Some(&signer))?;
        self.client = Some(client);
        self.signer = Some(signer);
        self.size = Some(size);
        Ok(())
    }

    fn size(&mut self) -> Result<u64, i32> {
        self.size.ok_or(EINVAL)
    }

    fn read(&self, extents: &[(u64, u64)], out: &mut [u8]) -> Result<(), i32> {
        let result = match (self.client.as_ref(), self.signer.as_ref()) {
            (Some(client), Some(signer)) => client.read_extents(extents, out, Some(signer)),
            _ => Err(EINVAL),
        };
        if result.is_err() {
            out.fill(0);
        }
        result
    }

    fn close(&mut self) -> i32 {
        self.client = None;
        self.signer = None;
        self.size = None;
        0
    }
}

/// The AWS signature version 2 signer of one stream.
struct V2Signer {
    access_key: String,
    secret_key: Zeroizing<String>,
}

impl std::fmt::Debug for V2Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Credentials are never logged; only the access key is not a secret.
        f.debug_struct("V2Signer")
            .field("access_key", &self.access_key)
            .finish_non_exhaustive()
    }
}

impl RequestSigner for V2Signer {
    fn sign(
        &self,
        headers: &mut HeaderMap,
        method: &Method,
        target: &str,
        unix_secs: u64,
    ) -> Result<(), i32> {
        let (date, authorization) = sign(
            method.as_str(),
            target,
            unix_secs,
            &self.access_key,
            self.secret_key.as_bytes(),
        );
        let date = HeaderValue::from_str(&date).map_err(|_| EINVAL)?;
        let authorization = HeaderValue::from_str(&authorization).map_err(|_| EINVAL)?;
        headers.insert(header::DATE, date);
        headers.insert(header::AUTHORIZATION, authorization);
        Ok(())
    }
}

/// The `Date` and `Authorization` header values of one request: AWS
/// signature version 2 in header form, over the method, the empty
/// `Content-MD5` and `Content-Type`, the date and the request target.
///
/// `Range` and `Host` are not signed (stock signs nothing else).
pub(crate) fn sign(
    method: &str,
    target: &str,
    unix_secs: u64,
    access_key: &str,
    secret_key: &[u8],
) -> (String, String) {
    let date = format_date(unix_secs);
    let signature = signature(method, target, &date, secret_key);
    (date, format!("AWS {access_key}:{signature}"))
}

/// The standard base64 of the HMAC-SHA1 of the string to sign, keyed with
/// the secret key bytes (an empty key is used as an empty HMAC key).
pub(crate) fn signature(method: &str, target: &str, date: &str, secret_key: &[u8]) -> String {
    let string_to_sign = format!("{method}\n\n\n{date}\n{target}");
    // Any key length is a valid HMAC key.
    let mut mac = Hmac::<Sha1>::new_from_slice(secret_key).expect("HMAC accepts any key length");
    mac.update(string_to_sign.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

/// `<Www>, <DD> <Mon> <YYYY> <hh>:<mm>:<ss> +0000` in UTC (stock's numeric
/// zone, not `GMT`).
pub(crate) fn format_date(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs = unix_secs % 86_400;
    let (year, month, day) = denc::types::time::civil_from_days(days);
    let weekday = denc::types::time::weekday_from_days(days) as usize;
    format!(
        "{}, {day:02} {} {year:04} {:02}:{:02}:{:02} +0000",
        WEEKDAYS[weekday],
        MONTHS[month as usize - 1],
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Resolve one credential: a `config://` reference is replaced by the
/// monitor config-key value (raw bytes, no trimming, no recursion), an empty
/// key is refused `-EINVAL` before any mon call, and a lookup failure passes
/// its errno through (`-ENOENT` for a missing key).
fn resolve_credential(
    value: &str,
    context: &dyn crate::migration_source::OpenContext,
) -> Result<String, i32> {
    let Some(key) = value.strip_prefix(CONFIG_KEY_PREFIX) else {
        return Ok(value.to_owned());
    };
    if key.is_empty() {
        return Err(EINVAL);
    }
    let bytes = context.config_key_get(key)?;
    String::from_utf8(bytes).map_err(|_| EINVAL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Spec "Signing vectors": the first row reproduces the AWS v2 docs
    /// example, the others are ours.
    #[test]
    fn signing_vectors() {
        let vectors: [(&str, &str, &str, &str, &str); 5] = [
            (
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "GET",
                "/awsexamplebucket1/photos/puppy.jpg",
                "Tue, 27 Mar 2007 19:36:42 +0000",
                "qgk2+6Sv9/oM7G3qLEjTH1a1l1g=",
            ),
            (
                "rbd-migration-test-secret",
                "HEAD",
                "/bucket/image.raw",
                "Tue, 10 Nov 2026 12:00:00 +0000",
                "pG5QA3bPiwEnHN7M9xVRA+IYmJ0=",
            ),
            (
                "rbd-migration-test-secret",
                "GET",
                "/bucket/image.raw",
                "Tue, 10 Nov 2026 12:00:00 +0000",
                "ksS4Lm0lIUvCN59nHxZRFVNg+9w=",
            ),
            (
                "rbd-migration-test-secret",
                "GET",
                "/",
                "Mon, 02 Feb 2026 03:04:05 +0000",
                "4pgjNkcxvbbaxyOLO4SDLGOzpTU=",
            ),
            (
                "",
                "GET",
                "/b/k",
                "Tue, 10 Nov 2026 12:00:00 +0000",
                "3yvqumdZkvtP6lNEOruAUXmHyCA=",
            ),
        ];
        for (secret, method, target, date, expected) in vectors {
            assert_eq!(signature(method, target, date, secret.as_bytes()), expected);
        }
    }

    /// Spec "Date formatter vectors", including the day after a leap day.
    #[test]
    fn date_vectors() {
        assert_eq!(format_date(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(
            format_date(1_772_334_245),
            "Sun, 01 Mar 2026 03:04:05 +0000"
        );
        assert_eq!(
            format_date(1_709_164_800),
            "Thu, 29 Feb 2024 00:00:00 +0000"
        );
        // 2026-11-10T12:00:00Z, the date of the signing vectors.
        assert_eq!(
            format_date(1_794_312_000),
            "Tue, 10 Nov 2026 12:00:00 +0000"
        );
        // The last second of a year and the first of the next.
        assert_eq!(
            format_date(1_735_689_599),
            "Tue, 31 Dec 2024 23:59:59 +0000"
        );
        assert_eq!(
            format_date(1_735_689_600),
            "Wed, 01 Jan 2025 00:00:00 +0000"
        );
    }

    #[test]
    fn authorization_names_the_access_key() {
        let (date, authorization) = sign("GET", "/b/k", 1_794_312_000, "access", b"secret");
        assert_eq!(date, "Tue, 10 Nov 2026 12:00:00 +0000");
        assert!(authorization.starts_with("AWS access:"));
        // 28 base64 characters of a 20-byte SHA1 digest.
        assert_eq!(authorization.len(), "AWS access:".len() + 28);
    }

    /// The `config://` reference forms: a literal value is used verbatim, a
    /// reference is looked up, an empty key is refused locally, and a lookup
    /// failure passes its errno through.
    #[test]
    fn credential_resolution() {
        use crate::migration_source::testutil::TestContext;
        let context = TestContext {
            keys: vec![("a".to_owned(), b"from-key".to_vec())],
        };
        assert_eq!(
            resolve_credential("literal", &context),
            Ok("literal".into())
        );
        assert_eq!(
            resolve_credential("config://a", &context),
            Ok("from-key".into())
        );
        // No recursion: the value itself stays a literal.
        let nested = TestContext {
            keys: vec![("a".to_owned(), b"config://b".to_vec())],
        };
        assert_eq!(
            resolve_credential("config://a", &nested),
            Ok("config://b".into())
        );
        assert_eq!(resolve_credential("config://", &context), Err(EINVAL));
        assert_eq!(resolve_credential("config://b", &context), Err(-2));
        // A value with a trailing newline is used verbatim.
        let newline = TestContext {
            keys: vec![("a".to_owned(), b"from-key\n".to_vec())],
        };
        assert_eq!(
            resolve_credential("config://a", &newline),
            Ok("from-key\n".into())
        );
        // A non-UTF-8 value cannot be a credential.
        let binary = TestContext {
            keys: vec![("a".to_owned(), vec![0xff])],
        };
        assert_eq!(resolve_credential("config://a", &binary), Err(EINVAL));
        // A case-sensitive prefix: `CONFIG://` is a literal.
        assert_eq!(
            resolve_credential("CONFIG://a", &context),
            Ok("CONFIG://a".into())
        );
    }

    /// Spec test vectors 3 and 6: the server verifies every request,
    /// including the resend of a stale connection, and the signed resource
    /// is the request target only.
    #[test]
    fn server_verifies_every_signed_request() {
        use crate::migration_source::testserver::{
            Reply, Server, file_response, response, verify_v2,
        };
        use crate::migration_source::{CEPH_NOSNAP, testutil};

        const ACCESS: &str = "access";
        const SECRET: &str = "rbd-migration-test-secret";

        testutil::deadline("s3-signed", 30, || {
            let payload: Vec<u8> = (0..4096u32).map(|byte| byte as u8).collect();
            // The first `GET` is dropped without an answer, so it is resent
            // on a fresh connection and re-signed.
            let gets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let body = payload.clone();
            let server = Server::start(move |request, _| {
                if !verify_v2(request, ACCESS, SECRET) {
                    return Reply::Respond(response("403 Forbidden", &[], b""));
                }
                if request.method == "GET"
                    && gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0
                {
                    return Reply::Reset;
                }
                Reply::Respond(file_response(request, &body))
            });
            let spec = format!(
                r#"{{"type":"raw","stream":{{"type":"s3","url":"{}","access_key":"{ACCESS}","secret_key":"{SECRET}"}}}}"#,
                server.url("/bucket/image.raw")
            );
            let source = testutil::open(&spec).expect("prepare");
            assert_eq!(source.image_size(CEPH_NOSNAP), Ok(4096));
            assert_eq!(
                source.read(CEPH_NOSNAP, &[(0, 16), (2048, 16)]),
                Ok(payload[..16]
                    .iter()
                    .chain(&payload[2048..2064])
                    .copied()
                    .collect::<Vec<u8>>())
            );
            // HEAD, the dropped GET, its resend and the second GET: all
            // signed, all verified, and the resource is the path only.
            let requests = server.requests();
            assert_eq!(
                requests
                    .iter()
                    .map(|request| request.line())
                    .collect::<Vec<_>>(),
                vec![
                    "HEAD /bucket/image.raw".to_owned(),
                    "GET /bucket/image.raw".to_owned(),
                    "GET /bucket/image.raw".to_owned(),
                    "GET /bucket/image.raw".to_owned(),
                ]
            );
            assert!(
                requests
                    .iter()
                    .all(|request| verify_v2(request, ACCESS, SECRET))
            );
            assert!(
                requests
                    .iter()
                    .all(|request| request.header("Date").is_some())
            );
        });

        testutil::deadline("s3-wrong-secret", 30, || {
            let body = vec![0u8; 16];
            let server = Server::start(move |request, _| {
                if !verify_v2(request, ACCESS, "another-secret") {
                    return Reply::Respond(response("403 Forbidden", &[], b""));
                }
                Reply::Respond(file_response(request, &body))
            });
            let spec = format!(
                r#"{{"type":"raw","stream":{{"type":"s3","url":"{}","access_key":"{ACCESS}","secret_key":"{SECRET}"}}}}"#,
                server.url("/bucket/image.raw")
            );
            let errno = testutil::open(&spec).expect_err("wrong secret").0;
            assert_eq!(errno, -13);
        });
    }

    /// Spec test vector 4: the key checks run in order, all before any
    /// `config://` lookup.
    #[test]
    fn spec_key_order() {
        use crate::migration_source::testutil::TestContext;
        use crate::migration_source::{OpenError, Source};

        fn open_errno(spec: &str, context: &TestContext) -> i32 {
            let OpenError(errno) = Source::open(spec, context, None).expect_err("open");
            errno
        }
        let stream = |keys: &str| format!(r#"{{"type":"raw","stream":{{"type":"s3",{keys}}}}}"#);
        let context = TestContext::default();
        // Each absent key is -EINVAL.
        for keys in [
            r#""access_key":"a","secret_key":"s""#,
            r#""url":"http://h/x","secret_key":"s""#,
            r#""url":"http://h/x","access_key":"a""#,
            r#""url":"http://h/x","access_key":5,"secret_key":"s""#,
            r#""url":"http://h/x","access_key":"a","secret_key":5"#,
        ] {
            assert_eq!(open_errno(&stream(keys), &context), EINVAL, "{keys}");
        }
        // The type checks all run before the first lookup: a missing
        // secret_key wins over an unresolvable access_key.
        let missing_lookup =
            stream(r#""url":"http://h/x","access_key":"config://absent","secret_key":5"#);
        assert_eq!(open_errno(&missing_lookup, &context), EINVAL);
        // The access key is resolved first: its failure wins over an invalid
        // secret key reference.
        let access_first =
            stream(r#""url":"http://h/x","access_key":"config://absent","secret_key":"config://""#);
        assert_eq!(open_errno(&access_first, &context), -2);
        // A lookup failure passes the errno through.
        let missing_key =
            stream(r#""url":"http://h/x","access_key":"config://a","secret_key":"s""#);
        assert_eq!(open_errno(&missing_key, &context), -2);
        let missing_secret =
            stream(r#""url":"http://h/x","access_key":"a","secret_key":"config://b""#);
        assert_eq!(open_errno(&missing_secret, &context), -2);
        // The empty key is refused locally, before any mon call.
        let empty_key = stream(r#""url":"http://h/x","access_key":"config://","secret_key":"s""#);
        assert_eq!(open_errno(&empty_key, &context), EINVAL);
    }

    /// Spec test vector 5: `config://` credentials come from the context,
    /// are used verbatim (no trimming) and stay references in the persisted
    /// spec.
    #[test]
    fn config_key_credentials() {
        use crate::migration_source::testserver::{
            Reply, Server, file_response, response, verify_v2,
        };
        use crate::migration_source::testutil::TestContext;
        use crate::migration_source::{CEPH_NOSNAP, Source, testutil};

        testutil::deadline("s3-config-key", 30, || {
            let payload = vec![0x5au8; 512];
            let body = payload.clone();
            let server = Server::start(move |request, _| {
                if !verify_v2(request, "key-id", "key-secret") {
                    return Reply::Respond(response("403 Forbidden", &[], b""));
                }
                Reply::Respond(file_response(request, &body))
            });
            let spec = format!(
                r#"{{"type":"raw","stream":{{"type":"s3","url":"{}","access_key":"config://rbd/access","secret_key":"config://rbd/secret"}}}}"#,
                server.url("/bucket/image.raw")
            );
            let context = TestContext {
                keys: vec![
                    ("rbd/access".to_owned(), b"key-id".to_vec()),
                    ("rbd/secret".to_owned(), b"key-secret".to_vec()),
                ],
            };
            let source = Source::open(&spec, &context, None).expect("prepare");
            assert_eq!(source.image_size(CEPH_NOSNAP), Ok(512));
            assert_eq!(source.read(CEPH_NOSNAP, &[(0, 8)]), Ok(vec![0x5au8; 8]));
            // The persisted canonical spec still holds the references.
            let canonical = crate::migration_source::canonical_json(&spec).expect("canonical");
            assert!(canonical.contains(r#""access_key":"config://rbd/access""#));
            assert!(canonical.contains(r#""secret_key":"config://rbd/secret""#));
            assert!(!canonical.contains("key-secret"));
        });

        // A value with a trailing newline is used verbatim: the server
        // verifies against the trimmed secret and refuses.
        testutil::deadline("s3-config-key-newline", 30, || {
            let body = vec![0u8; 16];
            let server = Server::start(move |request, _| {
                if !verify_v2(request, "key-id", "key-secret") {
                    return Reply::Respond(response("403 Forbidden", &[], b""));
                }
                Reply::Respond(file_response(request, &body))
            });
            let spec = format!(
                r#"{{"type":"raw","stream":{{"type":"s3","url":"{}","access_key":"config://rbd/access","secret_key":"config://rbd/secret"}}}}"#,
                server.url("/bucket/image.raw")
            );
            let context = TestContext {
                keys: vec![
                    ("rbd/access".to_owned(), b"key-id".to_vec()),
                    ("rbd/secret".to_owned(), b"key-secret\n".to_vec()),
                ],
            };
            let crate::migration_source::OpenError(errno) =
                Source::open(&spec, &context, None).expect_err("newline secret");
            assert_eq!(errno, -13);
        });
    }

    /// Spec test vector 6: a virtual-hosted URL signs the path, not
    /// `bucket/path`.
    #[test]
    fn virtual_hosted_url_signs_the_path_only() {
        use crate::migration_source::testserver::{
            Reply, Server, file_response, response, verify_v2,
        };
        use crate::migration_source::url::Url;
        use crate::migration_source::{CEPH_NOSNAP, testutil};

        // The parser turns `https://bucket.endpoint/key` into host
        // `bucket.endpoint` and target `/key`; the signature covers the
        // target only.
        let url = Url::parse("https://bucket.s3.example/key").expect("url");
        assert_eq!(url.host, "bucket.s3.example");
        assert_eq!(url.target, "/key");

        testutil::deadline("s3-virtual-hosted", 30, || {
            let body = vec![0x11u8; 64];
            let server = Server::start(move |request, _| {
                if !verify_v2(request, "access", "secret") {
                    return Reply::Respond(response("403 Forbidden", &[], b""));
                }
                Reply::Respond(file_response(request, &body))
            });
            let spec = format!(
                r#"{{"type":"raw","stream":{{"type":"s3","url":"{}","access_key":"access","secret_key":"secret"}}}}"#,
                server.url("/key")
            );
            let source = testutil::open(&spec).expect("prepare");
            assert_eq!(source.image_size(CEPH_NOSNAP), Ok(64));
            assert_eq!(server.requests()[0].target, "/key");
            assert!(verify_v2(&server.requests()[0], "access", "secret"));
        });
    }

    /// An `s3` stream before open and after close reports `-EINVAL`.
    #[test]
    fn unopened_and_closed_streams() {
        let mut stream = S3Stream {
            url: "http://127.0.0.1:1/x".into(),
            access_key: "a".into(),
            secret_key: Zeroizing::new("s".into()),
            client: None,
            signer: None,
            size: None,
        };
        assert_eq!(stream.size(), Err(EINVAL));
        assert_eq!(stream.read(&[(0, 1)], &mut [0]), Err(EINVAL));
        assert_eq!(stream.close(), 0);
    }
}
