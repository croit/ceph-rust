// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The one blocking HTTP/1.1 client behind the `http` and `s3` streams.
//!
//! Spec: `doc/spec/rustyrbd/migration-source-http-s3-nbd.md`, "Connection
//! lifecycle", "Requests", "TLS", "Timeouts" and "Errno summary".
//!
//! One connection at a time per request (the pool may keep several), no
//! pipelining, no redirects, no proxy, no content decoding, no cookies. A
//! request that fails with a connection-level error (a stale keep-alive
//! socket, a peer reset, a premature end of stream) is resent once on a fresh
//! connection; a second failure is final. That bounded retry is our
//! divergence from stock's unbounded resend loop, which is a hang.
//!
//! Every transport failure is mapped to a negative errno in
//! [`HttpClient::errno`] and nowhere else.

use std::io::Read;
use std::time::Duration;

use ureq::config::AutoHeaderValue;
use ureq::http::header::{self, HeaderMap};
use ureq::http::{Method, Request, Response, Uri};
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use ureq::{Agent, Body, Error, Timeout};

use rustyrados::diag;

use crate::journal_backend::{EBADMSG, EINVAL, EIO, ENOENT};
use crate::migration_source::tls;
use crate::migration_source::url::Url;
use crate::migration_source::{EACCES, ETIMEDOUT};

/// One request about to be sent: the s3 v2 signer and the tests hook in
/// here. Called again for every attempt, so a resend carries fresh
/// credentials.
pub(crate) trait RequestSigner {
    /// Add the authentication headers for `method` on `target`, dated
    /// `unix_secs` (seconds since the Unix epoch).
    fn sign(
        &self,
        headers: &mut HeaderMap,
        method: &Method,
        target: &str,
        unix_secs: u64,
    ) -> Result<(), i32>;
}

/// A connected HTTP/1.1 client for one source URL.
#[derive(Debug)]
pub(crate) struct HttpClient {
    agent: Agent,
    uri: Uri,
    /// `http` or `s3`: the stream name in the timeout warning.
    kind: &'static str,
    host: String,
    port: u16,
    target: String,
    connect_timeout: Duration,
    io_timeout: Duration,
}

impl HttpClient {
    /// Build the client for one parsed URL. Nothing is connected here: the
    /// first request (the prepare-time `HEAD`) connects and, for `https`,
    /// completes the TLS handshake. `roots` overrides the platform trust
    /// store and the timeouts are lowered by the tests.
    pub(crate) fn open(
        url: &Url,
        kind: &'static str,
        connect_timeout: Duration,
        io_timeout: Duration,
        roots: Option<Vec<Certificate<'static>>>,
    ) -> Result<Self, i32> {
        let uri = request_uri(url)?;
        let roots = match roots {
            Some(roots) => RootCerts::new_with_certs(&roots),
            None if url.tls => RootCerts::new_with_certs(&platform_certificates()?),
            None => RootCerts::new_with_certs(&[]),
        };
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(tls::provider())
            .root_certs(roots)
            .build();
        let config = Agent::config_builder()
            // The status is data, not an error: 404 and 403 have their own
            // errnos.
            .http_status_as_error(false)
            // Redirects are never followed (stock does not either).
            .max_redirects(0)
            .max_redirects_will_error(false)
            // Never use a proxy, and never read one from the environment
            // (ureq's default config takes `HTTP_PROXY`/`http_proxy`).
            .proxy(None)
            // No content decoding: a compressed ranged body would break the
            // length check.
            .accept_encoding(AutoHeaderValue::None)
            .user_agent(format!("rustyrbd/{}", env!("CARGO_PKG_VERSION")))
            .timeout_connect(Some(connect_timeout))
            .timeout_resolve(Some(connect_timeout))
            .timeout_recv_response(Some(io_timeout))
            .timeout_per_read(Some(io_timeout))
            .tls_config(tls)
            .build();
        Ok(Self {
            agent: Agent::with_parts(config, DefaultConnector::default(), SourceResolver),
            uri,
            kind,
            host: url.host.clone(),
            port: url.port,
            target: url.target.clone(),
            connect_timeout,
            io_timeout,
        })
    }

    /// The stream size from one `HEAD`; `-errno` on failure.
    pub(crate) fn head(&self, signer: Option<&dyn RequestSigner>) -> Result<u64, i32> {
        let response = self.send(&Method::HEAD, None, signer)?;
        if let Some(errno) = status_errno(response.status().as_u16()) {
            return Err(errno);
        }
        let value = response
            .headers()
            .get(header::CONTENT_LENGTH)
            .ok_or(EINVAL)?;
        let text = value.to_str().map_err(|_| EBADMSG)?;
        parse_content_length(text)
    }

    /// Read `out.len()` bytes at `offset` with one ranged `GET`, straight
    /// into `out` (no staging copy).
    pub(crate) fn get_range(
        &self,
        offset: u64,
        out: &mut [u8],
        signer: Option<&dyn RequestSigner>,
    ) -> Result<(), i32> {
        let length = out.len() as u64;
        let last = offset
            .checked_add(length)
            .and_then(|end| end.checked_sub(1))
            .ok_or(EINVAL)?;
        let range = format!("bytes={offset}-{last}");
        let response = self.send(&Method::GET, Some(&range), signer)?;
        let status = response.status().as_u16();
        if let Some(errno) = status_errno(status) {
            return Err(errno);
        }
        if status != 206 {
            return Err(EIO);
        }
        check_content_range(response.headers(), offset, length)?;
        let mut body = response.into_body();
        let mut reader = body.with_config().limit(length + 1).reader();
        reader
            .read_exact(out)
            .map_err(|error| body_errno(error, self, &range))?;
        // One probe byte: a body that is longer than the range is as wrong
        // as one that is shorter.
        let mut probe = [0u8; 1];
        match reader.read(&mut probe) {
            Ok(0) => Ok(()),
            Ok(_) => Err(EINVAL),
            Err(error) => Err(body_errno(error, self, &range)),
        }
    }

    /// Read `extents` (offset, length) in list order into `out`, whose length
    /// must equal the sum of the extent lengths: one ranged `GET` per extent,
    /// the bodies concatenated in extent order. A zero-length extent is a
    /// no-op (stock asserts on it).
    pub(crate) fn read_extents(
        &self,
        extents: &[(u64, u64)],
        out: &mut [u8],
        signer: Option<&dyn RequestSigner>,
    ) -> Result<(), i32> {
        let mut at = 0usize;
        for &(offset, length) in extents {
            let end = at.checked_add(length as usize).ok_or(EINVAL)?;
            if end > out.len() {
                return Err(EINVAL);
            }
            if length != 0 {
                self.get_range(offset, &mut out[at..end], signer)?;
            }
            at = end;
        }
        if at != out.len() {
            return Err(EINVAL);
        }
        Ok(())
    }

    /// Send one request, resending once on a connection-level failure.
    fn send(
        &self,
        method: &Method,
        range: Option<&str>,
        signer: Option<&dyn RequestSigner>,
    ) -> Result<Response<Body>, i32> {
        let mut attempt = 0;
        loop {
            let request = self.request(method, range, signer)?;
            match self.agent.run(request) {
                Ok(response) => return Ok(response),
                Err(error) if attempt == 0 && is_connection_level(&error) => attempt += 1,
                Err(error) => return Err(self.errno(error, method, range)),
            }
        }
    }

    fn request(
        &self,
        method: &Method,
        range: Option<&str>,
        signer: Option<&dyn RequestSigner>,
    ) -> Result<Request<()>, i32> {
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(self.uri.clone());
        if let Some(range) = range {
            builder = builder.header(header::RANGE, range);
        }
        let mut request = builder.body(()).map_err(|_| EINVAL)?;
        if let Some(signer) = signer {
            // Seconds since the epoch, `-EIO` when the clock is before it.
            let now = u64::try_from(denc::types::Time::now().sec).map_err(|_| EIO)?;
            signer.sign(request.headers_mut(), method, &self.target, now)?;
        }
        Ok(request)
    }

    /// The one errno mapping of the stream (spec "Errno summary"): every
    /// transport failure becomes a negative Linux errno here.
    fn errno(&self, error: Error, method: &Method, range: Option<&str>) -> i32 {
        match error {
            Error::Timeout(timeout) => {
                let (phase, limit) = match timeout {
                    Timeout::Connect | Timeout::Resolve => ("connect", self.connect_timeout),
                    _ => ("read", self.io_timeout),
                };
                diag!(
                    "{}",
                    timeout_warning(
                        self.kind, phase, limit, &self.host, self.port, method, range
                    )
                );
                ETIMEDOUT
            }
            Error::HostNotFound => ENOENT,
            Error::Tls(reason) => {
                diag!(
                    "WARNING migration source {} TLS handshake failed ({}:{}): {reason}",
                    self.kind,
                    self.host,
                    self.port
                );
                EIO
            }
            Error::Io(error) => io_errno(&error),
            // ureq's protocol layer rejects a malformed `Content-Length`
            // before we can read it; the errno table wants `-EBADMSG` for
            // that, not a generic `-EIO`. `ureq_proto` is not a public
            // dependency, so its variant is recognised by the header it
            // names; the `content_length` tests pin the mapping.
            Error::Protocol(error) if error.to_string().contains("content-length") => EBADMSG,
            _ => EIO,
        }
    }
}

/// The loud timeout line (AGENTS.md rule): printed once per expiry.
pub(crate) fn timeout_warning(
    kind: &str,
    phase: &str,
    limit: Duration,
    host: &str,
    port: u16,
    method: &Method,
    range: Option<&str>,
) -> String {
    let limit = if limit.subsec_nanos() == 0 {
        limit.as_secs().to_string()
    } else {
        limit.as_secs_f64().to_string()
    };
    match range {
        Some(range) => format!(
            "WARNING TIMEOUT {kind} {phase} exceeded {limit}s ({host}:{port} {method} {range})"
        ),
        None => {
            format!("WARNING TIMEOUT {kind} {phase} exceeded {limit}s ({host}:{port} {method})")
        }
    }
}

/// The common status mapping of every response.
fn status_errno(status: u16) -> Option<i32> {
    match status {
        404 => Some(ENOENT),
        403 => Some(EACCES),
        200..=299 => None,
        _ => Some(EIO),
    }
}

/// `Content-Length` of a `HEAD` reply: a plain decimal `u64` with optional
/// surrounding whitespace; `-EBADMSG` for anything else.
fn parse_content_length(text: &str) -> Result<u64, i32> {
    let text = text.trim_matches([' ', '\t']);
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(EBADMSG);
    }
    text.parse::<u64>().map_err(|_| EBADMSG)
}

/// Reject a `206` whose `Content-Range` names another start or end than the
/// one requested (stock does not check; a wrong range is a wrong byte
/// stream). A missing header is accepted, like stock.
fn check_content_range(headers: &HeaderMap, offset: u64, length: u64) -> Result<(), i32> {
    let Some(value) = headers.get(header::CONTENT_RANGE) else {
        return Ok(());
    };
    let text = value.to_str().map_err(|_| EIO)?;
    let Some(rest) = text.trim_start().strip_prefix("bytes ") else {
        return Err(EIO);
    };
    let Some((range, _size)) = rest.split_once('/') else {
        return Err(EIO);
    };
    let Some((start, end)) = range.split_once('-') else {
        return Err(EIO);
    };
    let start = start.trim().parse::<u64>().map_err(|_| EIO)?;
    let end = end.trim().parse::<u64>().map_err(|_| EIO)?;
    if start != offset || end != offset + length - 1 {
        return Err(EIO);
    }
    Ok(())
}

/// The errno of a response-body read failure: a body shorter than the
/// requested range is `-EINVAL` (the range check), anything else keeps its
/// own errno.
///
/// ureq hands a body-read failure over as an `io::Error`, and a timeout is
/// wrapped inside one (`BodyHandler::read` maps its `Error` back through
/// `into_io`). `Error::from` unwraps that, so the timeout keeps its loud
/// `WARNING TIMEOUT` line and `-ETIMEDOUT` instead of falling to `-EIO`.
fn body_errno(error: std::io::Error, client: &HttpClient, range: &str) -> i32 {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        return EINVAL;
    }
    match error.raw_os_error() {
        Some(errno) => -errno,
        None => client.errno(Error::from(error), &Method::GET, Some(range)),
    }
}

/// Whether a failure may be a reused-connection artefact worth one resend.
fn is_connection_level(error: &Error) -> bool {
    match error {
        Error::Io(error) => matches!(
            error.kind(),
            std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::NotConnected
        ),
        _ => false,
    }
}

/// `-errno` of one I/O failure, `-EIO` when it carries no OS error.
fn io_errno(error: &std::io::Error) -> i32 {
    error.raw_os_error().map_or(EIO, |errno| -errno)
}

/// The absolute request URI: scheme, authority and the verbatim target.
///
/// A host the `@`-aware authority grammar would split into userinfo cannot be
/// resolved by stock either (it looks up the literal `host` string), and
/// letting it through would change the target and add a `Basic` header, so
/// it is reported `-ENOENT` here.
fn request_uri(url: &Url) -> Result<Uri, i32> {
    // Stock's grammar lets `@` stay inside the host (`http://a.b@h/x` has the
    // host `a.b@h`), but the `@`-aware authority grammar would split it into
    // userinfo, change the target and add a `Basic` header. Such a host is a
    // literal name that cannot resolve, exactly like stock's `-ENOENT`.
    if url.host.contains('@') {
        return Err(ENOENT);
    }
    let authority = url.authority();
    Uri::builder()
        .scheme(url.scheme())
        .authority(authority.as_str())
        .path_and_query(url.target.as_str())
        .build()
        .map_err(|_| EINVAL)
}

/// The platform trust store in ureq's certificate type; the DER bytes and
/// the loader are the shared [`tls`] helper's.
fn platform_certificates() -> Result<Vec<Certificate<'static>>, i32> {
    Ok(tls::platform_roots()?
        .iter()
        .map(|certificate| Certificate::from_der(certificate.as_ref()).to_owned())
        .collect())
}

/// The resolver: stock's errno table wants `-ENOENT` for a host that does
/// not resolve and never `-EAGAIN`. The standard library exposes no
/// `getaddrinfo` code, so every non-timeout resolution failure is reported as
/// "host not found".
#[derive(Debug)]
struct SourceResolver;

impl Resolver for SourceResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, Error> {
        DefaultResolver::default()
            .resolve(uri, config, timeout)
            .map_err(|error| match error {
                Error::Timeout(_) => error,
                _ => Error::HostNotFound,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration_source::{CONNECT_TIMEOUT, IO_TIMEOUT};
    use ureq::http::header::HeaderValue;

    #[test]
    fn timeout_warning_names_phase_limit_and_request() {
        assert_eq!(
            timeout_warning(
                "http",
                "connect",
                CONNECT_TIMEOUT,
                "h",
                8080,
                &Method::HEAD,
                None
            ),
            "WARNING TIMEOUT http connect exceeded 30s (h:8080 HEAD)"
        );
        assert_eq!(
            timeout_warning(
                "s3",
                "read",
                IO_TIMEOUT,
                "b.example",
                443,
                &Method::GET,
                Some("bytes=0-4095")
            ),
            "WARNING TIMEOUT s3 read exceeded 60s (b.example:443 GET bytes=0-4095)"
        );
    }

    #[test]
    fn status_mapping() {
        assert_eq!(status_errno(200), None);
        assert_eq!(status_errno(206), None);
        assert_eq!(status_errno(404), Some(ENOENT));
        assert_eq!(status_errno(403), Some(EACCES));
        for status in [100, 301, 302, 307, 308, 400, 401, 416, 500, 503] {
            assert_eq!(status_errno(status), Some(EIO), "{status}");
        }
    }

    #[test]
    fn content_length_is_a_plain_decimal() {
        assert_eq!(parse_content_length("0"), Ok(0));
        assert_eq!(parse_content_length("4096"), Ok(4096));
        assert_eq!(parse_content_length(" 7\t"), Ok(7));
        for text in ["", " ", "abc", "-1", "+1", "1x", "0x10", "1.0"] {
            assert_eq!(parse_content_length(text), Err(EBADMSG), "{text:?}");
        }
        assert_eq!(parse_content_length("18446744073709551615"), Ok(u64::MAX));
        assert_eq!(parse_content_length("18446744073709551616"), Err(EBADMSG));
    }

    #[test]
    fn content_range_must_match_the_request() {
        let mut headers = HeaderMap::new();
        assert_eq!(check_content_range(&headers, 0, 4), Ok(()));
        headers.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_static("bytes 0-3/16"),
        );
        assert_eq!(check_content_range(&headers, 0, 4), Ok(()));
        assert_eq!(check_content_range(&headers, 1, 4), Err(EIO));
        headers.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_static("bytes 0-2/16"),
        );
        assert_eq!(check_content_range(&headers, 0, 4), Err(EIO));
        headers.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_static("bytes */16"),
        );
        assert_eq!(check_content_range(&headers, 0, 4), Err(EIO));
        headers.insert(header::CONTENT_RANGE, HeaderValue::from_static("bytes 0-3"));
        assert_eq!(check_content_range(&headers, 0, 4), Err(EIO));
    }

    #[test]
    fn request_uri_keeps_the_target_verbatim() {
        let url = Url::parse("http://h:8080/a/b;p?q=1#f").expect("url");
        let uri = request_uri(&url).expect("uri");
        assert_eq!(uri.to_string(), "http://h:8080/a/b");
        let url = Url::parse("https://h").expect("url");
        assert_eq!(
            request_uri(&url).expect("uri").to_string(),
            "https://h:443/"
        );
    }

    #[test]
    fn request_uri_refuses_a_host_that_would_become_userinfo() {
        // Stock parses `a.b@h` as the host and fails to resolve it.
        let url = Url::parse("http://a.b@h/x").expect("url");
        assert_eq!(url.host, "a.b@h");
        assert_eq!(request_uri(&url), Err(ENOENT));
        // A host that is not a valid authority at all is a URL error.
        let url = Url {
            tls: false,
            host: "h h".into(),
            port: 80,
            target: "/x".into(),
        };
        assert_eq!(request_uri(&url), Err(EINVAL));
    }

    #[test]
    fn connection_level_failures_are_the_stale_socket_ones() {
        for kind in [
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::NotConnected,
        ] {
            assert!(is_connection_level(&Error::Io(kind.into())), "{kind:?}");
        }
        assert!(!is_connection_level(&Error::Io(
            std::io::ErrorKind::ConnectionRefused.into()
        )));
        assert!(!is_connection_level(&Error::HostNotFound));
        assert!(!is_connection_level(&Error::Tls("no")));
    }
}
