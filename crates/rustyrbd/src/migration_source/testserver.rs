// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! In-process HTTP/1.1 servers for the migration stream tests.
//!
//! Spec: `doc/spec/rustyrbd/migration-source-http-s3-nbd.md`, "Test vectors
//! and fixtures (all hosted by us)": every test binds `127.0.0.1:0`, so no
//! external binary and no fixed port is involved. The server records every
//! request head and every connection, which is what the lifecycle vectors
//! assert on.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// One request head as the server saw it.
#[derive(Clone, Debug)]
pub(crate) struct Request {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) headers: Vec<(String, String)>,
}

impl Request {
    /// One header value, case-insensitively by name.
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// `"METHOD target"`, the form the request log uses.
    pub(crate) fn line(&self) -> String {
        format!("{} {}", self.method, self.target)
    }
}

/// What the server does with one request.
#[derive(Clone)]
pub(crate) enum Reply {
    /// Write these raw response bytes; the connection stays open.
    Respond(Vec<u8>),
    /// Write these raw response bytes, then close the connection.
    RespondClose(Vec<u8>),
    /// Read the request and never answer it.
    Stall,
    /// Close the connection without answering.
    Reset,
}

/// One raw HTTP response.
pub(crate) fn response(status: &str, headers: &[(&str, String)], body: &[u8]) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

/// Parse `bytes=<start>-<end>` into an inclusive range.
pub(crate) fn parse_byte_range(value: &str) -> Option<(u64, u64)> {
    let rest = value.strip_prefix("bytes=")?;
    let (start, end) = rest.split_once('-')?;
    Some((start.parse().ok()?, end.parse().ok()?))
}

/// A complete file server: `HEAD` reports the size, a ranged `GET` answers
/// `206` with the requested bytes and a matching `Content-Range`.
pub(crate) fn file_response(request: &Request, payload: &[u8]) -> Vec<u8> {
    let size = payload.len().to_string();
    if request.method == "HEAD" {
        return response("200 OK", &[("Content-Length", size)], b"");
    }
    let Some((start, end)) = request.header("Range").and_then(parse_byte_range) else {
        // A server that ignores `Range`: the whole body with status 200.
        return response("200 OK", &[("Content-Length", size)], payload);
    };
    if payload.is_empty() || start >= payload.len() as u64 {
        return response(
            "416 Range Not Satisfiable",
            &[("Content-Range", format!("bytes */{size}"))],
            b"",
        );
    }
    let end = end.min(payload.len() as u64 - 1);
    let body = &payload[start as usize..=end as usize];
    response(
        "206 Partial Content",
        &[
            ("Content-Length", body.len().to_string()),
            ("Content-Range", format!("bytes {start}-{end}/{size}")),
        ],
        body,
    )
}

/// The request handler: one reply per request, with the connection index
/// (0 for the first connection the server accepted).
pub(crate) type Handler = dyn Fn(&Request, usize) -> Reply + Send + Sync + 'static;

struct Inner {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<Request>>>,
    connections: Arc<AtomicUsize>,
    stopped: Arc<AtomicBool>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        // Wake the accept loop out of its poll.
        let _ = TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.lock().expect("server thread").take() {
            let _ = thread.join();
        }
    }
}

/// One in-process HTTP server on `127.0.0.1:0`, plain or TLS.
#[derive(Clone)]
pub(crate) struct Server {
    inner: Arc<Inner>,
}

impl Server {
    /// A plain HTTP server.
    pub(crate) fn start(
        handler: impl Fn(&Request, usize) -> Reply + Send + Sync + 'static,
    ) -> Self {
        Self::with_tls(Arc::new(handler), None)
    }

    /// An HTTPS server with the given certificate and key.
    pub(crate) fn start_tls(
        handler: impl Fn(&Request, usize) -> Reply + Send + Sync + 'static,
        tls: Arc<rustls::ServerConfig>,
    ) -> Self {
        Self::with_tls(Arc::new(handler), Some(tls))
    }

    fn with_tls(handler: Arc<Handler>, tls: Option<Arc<rustls::ServerConfig>>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("test server bind");
        let addr = listener.local_addr().expect("test server address");
        listener
            .set_nonblocking(true)
            .expect("test server non-blocking");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let stopped = Arc::new(AtomicBool::new(false));
        let thread = {
            let requests = Arc::clone(&requests);
            let connections = Arc::clone(&connections);
            let stopped = Arc::clone(&stopped);
            std::thread::spawn(move || {
                while !stopped.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let index = connections.fetch_add(1, Ordering::SeqCst);
                            let handler = Arc::clone(&handler);
                            let requests = Arc::clone(&requests);
                            let tls = tls.clone();
                            std::thread::spawn(move || {
                                serve_connection(stream, tls, handler, index, requests);
                            });
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        Self {
            inner: Arc::new(Inner {
                addr,
                requests,
                connections,
                stopped,
                thread: Mutex::new(Some(thread)),
            }),
        }
    }

    /// The plain-HTTP URL of `path` on this server.
    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.inner.addr.port())
    }

    /// The HTTPS URL of `path` on this server.
    pub(crate) fn tls_url(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{path}", self.inner.addr.port())
    }

    /// The request heads the server has read, in order.
    pub(crate) fn requests(&self) -> Vec<Request> {
        self.inner.requests.lock().expect("request log").clone()
    }

    /// `"METHOD target"` of every request, in order.
    pub(crate) fn lines(&self) -> Vec<String> {
        self.requests().iter().map(Request::line).collect()
    }

    /// Every `Range` value the server has seen, in order.
    pub(crate) fn ranges(&self) -> Vec<String> {
        self.requests()
            .iter()
            .filter_map(|request| request.header("Range").map(str::to_owned))
            .collect()
    }

    /// How many connections the server has accepted.
    pub(crate) fn connections(&self) -> usize {
        self.inner.connections.load(Ordering::SeqCst)
    }
}

fn serve_connection(
    stream: TcpStream,
    tls: Option<Arc<rustls::ServerConfig>>,
    handler: Arc<Handler>,
    index: usize,
    requests: Arc<Mutex<Vec<Request>>>,
) {
    // The listener is non-blocking (to be able to stop); an accepted socket
    // inherits that flag on some platforms, so make it blocking again.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_nodelay(true);
    match tls {
        None => serve_stream(stream, handler.as_ref(), index, &requests),
        Some(config) => {
            let Ok(connection) = rustls::ServerConnection::new(config) else {
                return;
            };
            let mut stream = rustls::StreamOwned::new(connection, stream);
            serve_stream(&mut stream, handler.as_ref(), index, &requests);
        }
    }
}

fn serve_stream<S: Read + Write>(
    mut stream: S,
    handler: &Handler,
    index: usize,
    requests: &Mutex<Vec<Request>>,
) {
    while let Some(request) = read_request(&mut stream) {
        let reply = handler(&request, index);
        requests.lock().expect("request log").push(request);
        match reply {
            Reply::Respond(bytes) => {
                if stream.write_all(&bytes).is_err() {
                    return;
                }
                let _ = stream.flush();
            }
            Reply::RespondClose(bytes) => {
                let _ = stream.write_all(&bytes);
                let _ = stream.flush();
                return;
            }
            Reply::Stall => {
                // Wait for the client to give up (its timeout closes the
                // connection); never answer.
                let mut byte = [0u8; 1];
                while matches!(stream.read(&mut byte), Ok(n) if n > 0) {}
                return;
            }
            Reply::Reset => return,
        }
    }
}

/// Read one request head; `None` at end of stream or on a malformed one.
fn read_request(stream: &mut impl Read) -> Option<Request> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => return None,
            Ok(_) => head.push(byte[0]),
        }
        if head.len() > 16 * 1024 {
            return None;
        }
    }
    let text = String::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let mut request_line = lines.next()?.split(' ');
    let method = request_line.next()?.to_owned();
    let target = request_line.next()?.to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        headers.push((name.to_owned(), value.trim().to_owned()));
    }
    Some(Request {
        method,
        target,
        headers,
    })
}

/// Verify the AWS signature version 2 headers of one request against the
/// server's own copy of the credentials: the signature must cover the
/// request's own `Date` and its request target.
pub(crate) fn verify_v2(request: &Request, access_key: &str, secret_key: &str) -> bool {
    let Some(date) = request.header("Date") else {
        return false;
    };
    let Some(authorization) = request.header("Authorization") else {
        return false;
    };
    let Some(rest) = authorization.strip_prefix("AWS ") else {
        return false;
    };
    let Some((access, signature)) = rest.split_once(':') else {
        return false;
    };
    access == access_key
        && signature
            == super::s3::signature(
                &request.method,
                &request.target,
                date,
                secret_key.as_bytes(),
            )
}

/// A certificate authority and one leaf, for the HTTPS tests.
pub(crate) struct TestTls {
    /// The CA certificate in DER, the client's trust anchor.
    pub(crate) ca: Vec<u8>,
    /// The server configuration for `127.0.0.1` and `localhost`.
    pub(crate) server: Arc<rustls::ServerConfig>,
}

/// Build a fresh CA and a leaf for `names` (a DNS name or an IP literal).
pub(crate) fn test_tls(names: &[&str]) -> TestTls {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "rustyrbd migration test CA");
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca certificate");
    let issuer = rcgen::Issuer::new(ca_params, ca_key);

    let leaf_params = rcgen::CertificateParams::new(
        names
            .iter()
            .map(|name| name.to_string())
            .collect::<Vec<_>>(),
    )
    .expect("leaf params");
    let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("leaf cert");

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .expect("server config");
    TestTls {
        ca: ca_cert.der().to_vec(),
        server: Arc::new(config),
    }
}
