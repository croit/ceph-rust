// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The `http` stream: one remote file over plain HTTP or HTTPS.
//!
//! Spec: `doc/spec/rustyrbd/migration-source-http-s3-nbd.md`, "Stream
//! `http`". The URL is parsed and the size is read with one `HEAD` at
//! prepare, so every connect, TLS, resolution, status and `Content-Length`
//! failure is a prepare error; reads are one ranged `GET` per byte extent at
//! execute.

use std::time::Duration;

use ureq::tls::Certificate;

use crate::journal_backend::EINVAL;
use crate::migration_source::SourceStream;
use crate::migration_source::http_client::HttpClient;
use crate::migration_source::url::Url;
use crate::migration_source::{CONNECT_TIMEOUT, IO_TIMEOUT};

/// One remote file; `open` connects and reads the size.
#[derive(Debug)]
pub struct HttpStream {
    url: String,
    client: Option<HttpClient>,
    size: Option<u64>,
    connect_timeout: Duration,
    io_timeout: Duration,
    /// Test-only trust anchors; the platform store otherwise.
    roots: Option<Vec<Certificate<'static>>>,
}

impl HttpStream {
    /// A stream on the literal URL string; nothing is parsed or connected
    /// before [`SourceStream::open`].
    pub fn new(url: &str) -> Self {
        Self::with_options(url, CONNECT_TIMEOUT, IO_TIMEOUT, None)
    }

    fn with_options(
        url: &str,
        connect_timeout: Duration,
        io_timeout: Duration,
        roots: Option<Vec<Certificate<'static>>>,
    ) -> Self {
        Self {
            url: url.to_owned(),
            client: None,
            size: None,
            connect_timeout,
            io_timeout,
            roots,
        }
    }

    /// A stream with lowered timeouts and an explicit trust anchor: the
    /// timeout and HTTPS vectors of the spec.
    #[cfg(test)]
    pub(crate) fn test_stream(
        url: &str,
        connect_timeout: Duration,
        io_timeout: Duration,
        ca_der: Option<&[u8]>,
    ) -> Self {
        let roots = ca_der.map(|der| vec![Certificate::from_der(der).to_owned()]);
        Self::with_options(url, connect_timeout, io_timeout, roots)
    }
}

impl SourceStream for HttpStream {
    fn open(&mut self) -> Result<(), i32> {
        let url = Url::parse(&self.url)?;
        let client = HttpClient::open(
            &url,
            "http",
            self.connect_timeout,
            self.io_timeout,
            self.roots.clone(),
        )?;
        let size = client.head(None)?;
        self.client = Some(client);
        self.size = Some(size);
        Ok(())
    }

    fn size(&mut self) -> Result<u64, i32> {
        self.size.ok_or(EINVAL)
    }

    fn read(&self, extents: &[(u64, u64)], out: &mut [u8]) -> Result<(), i32> {
        let result = self
            .client
            .as_ref()
            .ok_or(EINVAL)
            .and_then(|client| client.read_extents(extents, out, None));
        if result.is_err() {
            out.fill(0);
        }
        result
    }

    fn close(&mut self) -> i32 {
        self.client = None;
        self.size = None;
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration_source::CEPH_NOSNAP;
    use crate::migration_source::testserver::{Reply, Server, file_response, response};
    use crate::migration_source::testutil;
    use std::sync::Arc;

    /// One second of slack for the in-process servers; every test body also
    /// runs under [`testutil::deadline`].
    const TEST_DEADLINE: u64 = 30;

    fn open_stream(server: &Server, path: &str) -> HttpStream {
        let mut stream = HttpStream::new(&server.url(path));
        stream.open().expect("prepare");
        stream
    }

    /// Spec test vector 1: a normal server serves the payload, and a
    /// three-extent read issues three `GET`s with the exact ranges.
    #[test]
    fn reads_concatenate_ranged_get_bodies() {
        testutil::deadline("http-reads", TEST_DEADLINE, || {
            let payload: Vec<u8> = (0..8192u32).map(|byte| byte as u8).collect();
            let server =
                Server::start(move |request, _| Reply::Respond(file_response(request, &payload)));
            let mut stream = open_stream(&server, "/image.raw");
            assert_eq!(stream.size(), Ok(8192));
            let mut out = [0u8; 12];
            stream
                .read(&[(10, 4), (0, 2), (4094, 6)], &mut out)
                .expect("read");
            let expected: Vec<u8> = (0..8192u32)
                .map(|byte| byte as u8)
                .skip(10)
                .take(4)
                .chain((0..2u32).map(|byte| byte as u8))
                .chain((0..8192u32).map(|byte| byte as u8).skip(4094).take(6))
                .collect();
            assert_eq!(&out[..], &expected[..]);
            assert_eq!(
                server.ranges(),
                vec![
                    "bytes=10-13".to_owned(),
                    "bytes=0-1".to_owned(),
                    "bytes=4094-4099".to_owned()
                ]
            );
            // A zero-length extent is a no-op and adds no request.
            stream.read(&[(5, 0)], &mut []).expect("no-op");
            assert_eq!(server.ranges().len(), 3);
            // The request head is HTTP/1.1 with a Host header.
            let request = &server.requests()[0];
            assert_eq!(request.target, "/image.raw");
            assert_eq!(
                request
                    .header("Host")
                    .map(|host| host.split(':').next().unwrap()),
                Some("127.0.0.1")
            );
            assert_eq!(stream.close(), 0);
        });
    }

    /// Spec test vector 3: `HEAD` faults and the size rules.
    #[test]
    fn head_faults_map_to_errnos() {
        testutil::deadline("http-head-faults", TEST_DEADLINE, || {
            for (reply, errno) in [
                (Reply::Respond(response("404 Not Found", &[], b"")), -2),
                (Reply::Respond(response("403 Forbidden", &[], b"")), -13),
                (
                    Reply::Respond(response(
                        "301 Moved Permanently",
                        &[("Location", "/elsewhere".to_owned())],
                        b"",
                    )),
                    -5,
                ),
                (Reply::Respond(response("500 Oops", &[], b"")), -5),
                (
                    Reply::Respond(response(
                        "200 OK",
                        &[("Transfer-Encoding", "chunked".to_owned())],
                        b"",
                    )),
                    -22,
                ),
                (
                    Reply::Respond(response(
                        "200 OK",
                        &[("Content-Length", "abc".to_owned())],
                        b"",
                    )),
                    -74,
                ),
            ] {
                let server = Server::start(move |_, _| reply.clone());
                let mut stream = HttpStream::new(&server.url("/x"));
                assert_eq!(stream.open(), Err(errno), "{errno}");
                // A redirect is never followed.
                assert_eq!(server.lines(), vec!["HEAD /x".to_owned()]);
            }
            let server = Server::start(|_, _| {
                Reply::Respond(response(
                    "200 OK",
                    &[("Content-Length", "0".to_owned())],
                    b"",
                ))
            });
            let mut stream = HttpStream::new(&server.url("/x"));
            stream.open().expect("empty file");
            assert_eq!(stream.size(), Ok(0));
        });
    }

    /// Spec test vector 4: `GET` faults fail the read and clear the output.
    #[test]
    fn get_faults_map_to_errnos() {
        testutil::deadline("http-get-faults", TEST_DEADLINE, || {
            let payload: Vec<u8> = (0..1024u32).map(|byte| byte as u8).collect();
            type Fault = fn(&[u8]) -> Vec<u8>;
            let cases: Vec<(Fault, i32)> = vec![
                // A server that ignores `Range` answers 200 with the whole
                // body.
                (
                    |payload| {
                        response(
                            "200 OK",
                            &[("Content-Length", payload.len().to_string())],
                            payload,
                        )
                    },
                    -5,
                ),
                // A 206 that is one byte short of the requested range.
                (
                    |payload| {
                        response(
                            "206 Partial Content",
                            &[
                                ("Content-Length", "15".to_owned()),
                                ("Content-Range", format!("bytes 0-15/{}", payload.len())),
                            ],
                            &payload[..15],
                        )
                    },
                    -22,
                ),
                (|_| response("416 Range Not Satisfiable", &[], b""), -5),
                // A 206 whose body is one byte longer than the range: the
                // probe read sees the extra byte.
                (
                    |payload| {
                        response(
                            "206 Partial Content",
                            &[
                                ("Content-Length", "17".to_owned()),
                                ("Content-Range", format!("bytes 0-15/{}", payload.len())),
                            ],
                            &payload[..17],
                        )
                    },
                    -22,
                ),
                // A 206 whose Content-Range names another range.
                (
                    |payload| {
                        response(
                            "206 Partial Content",
                            &[
                                ("Content-Length", "16".to_owned()),
                                ("Content-Range", format!("bytes 1-16/{}", payload.len())),
                            ],
                            &payload[1..17],
                        )
                    },
                    -5,
                ),
            ];
            for (fault, errno) in cases {
                let payload = payload.clone();
                let server = Server::start(move |request, _| {
                    if request.method == "HEAD" {
                        Reply::Respond(response(
                            "200 OK",
                            &[("Content-Length", payload.len().to_string())],
                            b"",
                        ))
                    } else {
                        Reply::Respond(fault(&payload))
                    }
                });
                let stream = open_stream(&server, "/x");
                let mut out = [7u8; 16];
                assert_eq!(stream.read(&[(0, 16)], &mut out), Err(errno), "{errno}");
                assert_eq!(out, [0u8; 16], "output must be cleared");
            }
        });
    }

    /// Spec test vector 5: `Connection: close`, a stale pooled connection and
    /// a server that resets every request.
    #[test]
    fn connection_lifecycle() {
        testutil::deadline("http-connection-lifecycle", TEST_DEADLINE, || {
            let payload: Vec<u8> = (0..4096u32).map(|byte| byte as u8).collect();
            // Every response asks for a close: each read reconnects.
            let body = payload.clone();
            let server =
                Server::start(move |request, _| Reply::RespondClose(file_response(request, &body)));
            let stream = open_stream(&server, "/x");
            let mut out = [0u8; 8];
            stream.read(&[(0, 8)], &mut out).expect("first read");
            stream.read(&[(8, 8)], &mut out).expect("second read");
            assert_eq!(&out[..], &payload[8..16]);

            // The server closes the pooled idle connection after the first
            // connection: the next read succeeds after one resend.
            let body = payload.clone();
            let server = Server::start(move |request, index| {
                if index == 0 {
                    Reply::RespondClose(file_response(request, &body))
                } else {
                    Reply::Respond(file_response(request, &body))
                }
            });
            let stream = open_stream(&server, "/x");
            stream.read(&[(0, 8)], &mut out).expect("first read");
            stream.read(&[(0, 8)], &mut out).expect("resend read");
            assert_eq!(server.connections(), 2);

            // A server that resets every request fails, with at most two
            // attempts and no resend loop.
            let server = Server::start(|_, _| Reply::Reset);
            let mut stream = HttpStream::new(&server.url("/x"));
            assert!(stream.open().is_err());
            assert!(server.connections() <= 2, "no resend loop");
        });
    }

    /// Spec test vector 6: a stalled server times out loudly.
    #[test]
    fn stalled_server_times_out() {
        testutil::deadline("http-stalled", TEST_DEADLINE, || {
            let server = Server::start(|_, _| Reply::Stall);
            let mut stream = HttpStream::test_stream(
                &server.url("/x"),
                Duration::from_millis(200),
                Duration::from_millis(200),
                None,
            );
            let started = std::time::Instant::now();
            assert_eq!(stream.open(), Err(-110));
            assert!(started.elapsed() < Duration::from_secs(10));
        });
    }

    /// Spec test vector 6: a body that stalls after the `206` head is a loud
    /// read timeout, not a generic `-EIO`.
    #[test]
    fn stalled_body_times_out_loudly() {
        testutil::deadline("http-stalled-body", TEST_DEADLINE, || {
            let payload: Vec<u8> = (0..1024u32).map(|byte| byte as u8).collect();
            let body = payload.clone();
            let server = Server::start(move |request, _| {
                if request.method == "HEAD" {
                    Reply::Respond(response(
                        "200 OK",
                        &[("Content-Length", body.len().to_string())],
                        b"",
                    ))
                } else {
                    // The full range in the head, half the body, then stall.
                    Reply::Respond(response(
                        "206 Partial Content",
                        &[
                            ("Content-Length", "16".to_owned()),
                            ("Content-Range", format!("bytes 0-15/{}", body.len())),
                        ],
                        &body[..8],
                    ))
                }
            });
            let url = server.url("/x");
            let port = crate::migration_source::url::Url::parse(&url)
                .expect("url")
                .port;
            let limit = Duration::from_millis(200);
            let mut stream = HttpStream::test_stream(&url, limit, limit, None);
            stream.open().expect("prepare");
            let mut out = [7u8; 16];
            assert_eq!(stream.read(&[(0, 16)], &mut out), Err(-110));
            assert_eq!(out, [0u8; 16], "output must be cleared");
            // The line the read-timeout branch emits.
            assert_eq!(
                crate::migration_source::http_client::timeout_warning(
                    "http",
                    "read",
                    limit,
                    "127.0.0.1",
                    port,
                    &ureq::http::Method::GET,
                    Some("bytes=0-15")
                ),
                format!(
                    "WARNING TIMEOUT http read exceeded 0.2s (127.0.0.1:{port} GET bytes=0-15)"
                )
            );
        });
    }

    /// Spec test vector 7: HTTPS with a test CA, a foreign CA and a
    /// certificate for another name.
    #[test]
    fn tls_verification() {
        testutil::deadline("http-tls", TEST_DEADLINE, || {
            let tls = crate::migration_source::testserver::test_tls(&["127.0.0.1"]);
            let payload: Vec<u8> = (0..1024u32).map(|byte| byte as u8).collect();
            let body = payload.clone();
            let server = Server::start_tls(
                move |request, _| Reply::Respond(file_response(request, &body)),
                Arc::clone(&tls.server),
            );

            // Trusting the test CA: the import works.
            let mut stream = HttpStream::test_stream(
                &server.tls_url("/x"),
                CONNECT_TIMEOUT,
                IO_TIMEOUT,
                Some(&tls.ca),
            );
            stream.open().expect("trusted CA");
            assert_eq!(stream.size(), Ok(1024));

            // The platform store does not trust the test CA.
            let mut stream = HttpStream::new(&server.tls_url("/x"));
            assert_eq!(stream.open(), Err(-5));

            // A certificate for another name is refused.
            let other = crate::migration_source::testserver::test_tls(&["other.test"]);
            let body = payload.clone();
            let server = Server::start_tls(
                move |request, _| Reply::Respond(file_response(request, &body)),
                Arc::clone(&other.server),
            );
            let mut stream = HttpStream::test_stream(
                &server.tls_url("/x"),
                CONNECT_TIMEOUT,
                IO_TIMEOUT,
                Some(&other.ca),
            );
            assert_eq!(stream.open(), Err(-5));
        });
    }

    /// Spec test vector 8: the environment's proxy variables are ignored.
    #[test]
    fn proxies_are_ignored() {
        testutil::deadline("http-no-proxy", TEST_DEADLINE, || {
            // A dead proxy in the environment must not be used. The variables
            // are set for this process only; the client never reads them.
            unsafe {
                std::env::set_var("http_proxy", "http://127.0.0.1:1");
                std::env::set_var("HTTPS_PROXY", "http://127.0.0.1:1");
            }
            let payload = vec![0x33u8; 512];
            let server =
                Server::start(move |request, _| Reply::Respond(file_response(request, &payload)));
            let mut stream = open_stream(&server, "/x");
            assert_eq!(stream.size(), Ok(512));
            let mut out = [0u8; 4];
            stream.read(&[(0, 4)], &mut out).expect("read");
            assert_eq!(out, [0x33; 4]);
            unsafe {
                std::env::remove_var("http_proxy");
                std::env::remove_var("HTTPS_PROXY");
            }
        });
    }

    /// A read before open and a size after close are `-EINVAL`.
    #[test]
    fn unopened_and_closed_streams() {
        let mut stream = HttpStream::new("http://127.0.0.1:1/x");
        assert_eq!(stream.size(), Err(EINVAL));
        assert_eq!(stream.read(&[(0, 1)], &mut [0]), Err(EINVAL));
        assert_eq!(stream.close(), 0);
    }

    /// The raw codec sees the same bytes as for a `file` stream.
    #[test]
    fn raw_codec_over_http() {
        testutil::deadline("http-raw-codec", TEST_DEADLINE, || {
            let payload = vec![0x42u8; 2048];
            let server =
                Server::start(move |request, _| Reply::Respond(file_response(request, &payload)));
            let spec = format!(
                r#"{{"type":"raw","stream":{{"type":"http","url":"{}"}}}}"#,
                server.url("/image.raw")
            );
            let source = testutil::open(&spec).expect("prepare");
            assert_eq!(source.image_size(CEPH_NOSNAP), Ok(2048));
            assert_eq!(
                source.read(CEPH_NOSNAP, &[(0, 2048)]),
                Ok(vec![0x42u8; 2048])
            );
            // A qcow2 container over the same stream reads through it.
            let dir = testutil::temp_dir("http-qcow2");
            let container = testutil::qcow2_minimal();
            let path = testutil::write(&dir, "image.qcow2", &container);
            let bytes = std::fs::read(&path).expect("container");
            let server =
                Server::start(move |request, _| Reply::Respond(file_response(request, &bytes)));
            let spec = format!(
                r#"{{"type":"qcow","stream":{{"type":"http","url":"{}"}}}}"#,
                server.url("/image.qcow2")
            );
            let source = testutil::open(&spec).expect("prepare");
            assert_eq!(source.image_size(CEPH_NOSNAP), Ok(4096));
            assert_eq!(source.read(CEPH_NOSNAP, &[(0, 512)]), Ok(vec![0x5au8; 512]));
        });
    }

    /// A URL the grammar refuses fails at prepare, before any connection.
    #[test]
    fn url_errors_are_prepare_errors() {
        let mut stream = HttpStream::new("ftp://h/x");
        assert_eq!(stream.open(), Err(EINVAL));
    }
}
