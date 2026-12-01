// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The `nbd` stream: one export of an NBD server as a [`SourceStream`].
//!
//! Spec: `doc/spec/rustyrbd/migration-source-http-s3-nbd.md`, "Stream
//! `nbd`" and "Our behaviour". The protocol client is
//! [`crate::migration_source::nbd`]; this module is only the stream adapter,
//! the same split as `http.rs` over `http_client.rs`. `open` parses the URI
//! and runs the whole handshake (prepare time, so a connect, handshake,
//! unknown-export or TLS failure is a prepare error); `read` issues one
//! `READ` per byte extent in list order and `list_sparse` asks
//! `base:allocation` per extent.
//!
//! Divergences from stock, both in [`crate::migration_source::nbd`] and per
//! the spec: a `HOLE` without `ZERO` is DATA (lead decision 3), a read above
//! the payload limit is split, a zero-length extent is a no-op, and every
//! timeout is loud (`WARNING TIMEOUT`) with `-ETIMEDOUT`. A dead connection is
//! never re-established: the failing call returns its errno, every later call
//! is `-ENOTCONN`.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::journal_backend::EINVAL;
use crate::migration_source::nbd::NbdClient;
use crate::migration_source::nbd_uri::NbdUri;
use crate::migration_source::{SourceStream, extent_total, intersect, merge_intervals};

/// One NBD export as a source stream.
#[derive(Debug)]
pub struct NbdStream {
    /// The URI as given by the source spec; parsed at [`SourceStream::open`].
    uri: String,
    client: Option<NbdClient>,
    size: Option<u64>,
    /// The first block-status failure was logged; later ones stay silent, so
    /// a dead connection does not print one line per extent.
    sparse_error_logged: AtomicBool,
}

impl NbdStream {
    /// A stream on the literal URI string; nothing is parsed or connected
    /// before [`SourceStream::open`].
    pub fn new(uri: &str) -> Self {
        Self {
            uri: uri.to_owned(),
            client: None,
            size: None,
            sparse_error_logged: AtomicBool::new(false),
        }
    }

    /// The URI without its query, for diagnostics (the timeout lines of the
    /// client use the same form).
    fn display(&self) -> &str {
        self.uri
            .split_once('?')
            .map_or(self.uri.as_str(), |(head, _)| head)
    }

    /// The extents in list order, each one positional read at its offset; a
    /// zero-length extent is a no-op. The output receives them concatenated.
    fn read_into(&self, extents: &[(u64, u64)], out: &mut [u8]) -> Result<(), i32> {
        let client = self.client.as_ref().ok_or(EINVAL)?;
        if extent_total(extents)? != out.len() {
            return Err(EINVAL);
        }
        let mut at = 0usize;
        for &(offset, length) in extents {
            let length = usize::try_from(length).map_err(|_| EINVAL)?;
            let end = at.checked_add(length).ok_or(EINVAL)?;
            if length != 0 {
                client.read_at(offset, &mut out[at..end])?;
            }
            at = end;
        }
        Ok(())
    }
}

impl SourceStream for NbdStream {
    fn open(&mut self) -> Result<(), i32> {
        let uri = NbdUri::parse(&self.uri)?;
        let client = NbdClient::new(uri);
        client.open()?;
        let size = client.size()?;
        self.client = Some(client);
        self.size = Some(size);
        Ok(())
    }

    fn size(&mut self) -> Result<u64, i32> {
        self.size.ok_or(EINVAL)
    }

    fn read(&self, extents: &[(u64, u64)], out: &mut [u8]) -> Result<(), i32> {
        let result = self.read_into(extents, out);
        if result.is_err() {
            out.fill(0);
        }
        result
    }

    /// The `base:allocation` zeroes of every requested extent; descriptors
    /// with the `ZERO` bit are ZEROED, everything else (a `HOLE` without
    /// `ZERO`, undescribed bytes, a server without the meta context) is DATA.
    /// A block-status error leaves its extent DATA and never fails the
    /// listing (stock ignores the sparse errno of every stream); the first
    /// one is logged.
    fn list_sparse(&self, extents: &[(u64, u64)]) -> Result<Vec<(u64, u64)>, i32> {
        let client = self.client.as_ref().ok_or(EINVAL)?;
        // The seam passes (offset, length) extents; the interval helpers work
        // on (start, end) ranges.
        let region = merge_intervals(
            &extents
                .iter()
                .map(|&(offset, length)| (offset, offset.saturating_add(length)))
                .collect::<Vec<_>>(),
        );
        let mut zeroed = Vec::new();
        for &(offset, length) in extents {
            if length == 0 {
                continue;
            }
            match client.block_status(offset, length) {
                Ok(descriptors) => zeroed.extend(
                    descriptors
                        .iter()
                        .filter(|descriptor| descriptor.zeroed())
                        .map(|descriptor| {
                            (
                                descriptor.offset,
                                descriptor.offset.saturating_add(descriptor.length),
                            )
                        }),
                ),
                Err(errno) => {
                    if !self.sparse_error_logged.swap(true, Ordering::Relaxed) {
                        diag::diag!(
                            "WARNING migration source nbd block status failed: errno {errno} ({})",
                            self.display()
                        );
                    }
                }
            }
        }
        Ok(intersect(&merge_intervals(&zeroed), &region))
    }

    fn close(&mut self) -> i32 {
        if let Some(client) = self.client.take() {
            client.close();
        }
        self.size = None;
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal_backend::{EIO, ENOENT};
    use crate::migration_source::nbd::nbd_tests::{Config, Fault, Server, payload};
    use crate::migration_source::nbd::{
        CMD_BLOCK_STATUS, CMD_READ, ERROR_UNKNOWN, STATE_HOLE, STATE_ZERO,
    };
    use crate::migration_source::{
        CEPH_NOSNAP, ENOTSUP, RevisionDelta, SourceDeltaExtent, SourceDeltaKind, testutil,
    };

    /// One second of slack for the in-process servers; every test body also
    /// runs under [`testutil::deadline`].
    const TEST_DEADLINE: u64 = 30;

    fn open(uri: &str) -> NbdStream {
        let mut stream = NbdStream::new(uri);
        stream.open().expect("prepare");
        stream
    }

    /// Spec test vector 1: the export reads like a `file`, one `READ` per
    /// byte extent in list order.
    #[test]
    fn tcp_reads_equal_the_export() {
        testutil::deadline("nbd-stream-tcp", TEST_DEADLINE, || {
            let data = payload(8192);
            let (port, server) = Server::tcp(Config::new(data.clone()));
            let mut stream = open(&format!("nbd://127.0.0.1:{port}/head"));
            assert_eq!(stream.size(), Ok(8192));
            let mut out = [0u8; 8];
            stream
                .read(&[(10, 4), (0, 2), (8190, 2)], &mut out)
                .expect("read");
            let expected = [&data[10..14], &data[0..2], &data[8190..8192]].concat();
            assert_eq!(&out[..], &expected[..]);
            // A zero-length extent is a no-op and adds no request.
            stream.read(&[(5, 0)], &mut []).expect("no-op");
            assert_eq!(stream.close(), 0);
            let log = server.wait();
            assert_eq!(
                log.reads()
                    .iter()
                    .map(|request| (request.ty, request.offset, request.length))
                    .collect::<Vec<_>>(),
                vec![(CMD_READ, 10, 4), (CMD_READ, 0, 2), (CMD_READ, 8190, 2),]
            );
        });
    }

    /// The same export over a Unix socket (`nbd+unix:///export?socket=`).
    #[test]
    fn unix_socket_reads_the_export() {
        testutil::deadline("nbd-stream-unix", TEST_DEADLINE, || {
            let dir = testutil::temp_dir("nbd-unix");
            let path = dir.as_ref().join("s");
            let data = payload(4096);
            let server = Server::unix(Config::new(data.clone()), &path);
            let mut stream = open(&format!("nbd+unix:///head?socket={}", path.display()));
            assert_eq!(stream.size(), Ok(4096));
            let mut out = vec![0u8; 4096];
            stream.read(&[(0, 4096)], &mut out).expect("read");
            assert_eq!(out, data);
            assert_eq!(stream.close(), 0);
            let _ = server.wait();
        });
    }

    /// Spec test vector 2: only the `ZERO` bit makes a range ZEROED; a
    /// `HOLE` without it stays DATA, and the answer is clipped to the
    /// requested extents.
    #[test]
    fn sparse_map_reports_only_the_zero_bit() {
        testutil::deadline("nbd-stream-sparse", TEST_DEADLINE, || {
            let mut cfg = Config::new(vec![0u8; 8192]);
            cfg.regions = vec![
                (0, 4096, 0),
                (4096, 2048, STATE_HOLE | STATE_ZERO),
                (6144, 1024, STATE_HOLE),
                (7168, 1024, STATE_ZERO),
            ];
            let (port, server) = Server::tcp(cfg);
            let mut stream = open(&format!("nbd://127.0.0.1:{port}/head"));
            assert_eq!(
                stream.list_sparse(&[(0, 8192)]),
                Ok(vec![(4096, 6144), (7168, 8192)])
            );
            // A gap between the requested extents is not described.
            assert_eq!(
                stream.list_sparse(&[(0, 2048), (6144, 2048)]),
                Ok(vec![(7168, 8192)])
            );
            // A zero-length extent asks nothing.
            assert_eq!(stream.list_sparse(&[(0, 0)]), Ok(Vec::new()));
            assert_eq!(stream.close(), 0);
            let log = server.wait();
            assert_eq!(
                log.requests
                    .iter()
                    .filter(|request| request.ty == CMD_BLOCK_STATUS)
                    .count(),
                3
            );
        });
    }

    /// Spec test vector 2: a server that describes beyond the request is
    /// trimmed to it.
    #[test]
    fn sparse_overshoot_is_trimmed() {
        testutil::deadline("nbd-stream-sparse-overshoot", TEST_DEADLINE, || {
            let mut cfg = Config::new(vec![0u8; 8192]);
            cfg.regions = vec![(0, 8192, STATE_ZERO)];
            cfg.overshoot = 4096;
            let (port, server) = Server::tcp(cfg);
            let mut stream = open(&format!("nbd://127.0.0.1:{port}/head"));
            assert_eq!(stream.list_sparse(&[(0, 4096)]), Ok(vec![(0, 4096)]));
            assert_eq!(stream.close(), 0);
            let _ = server.wait();
        });
    }

    /// Spec test vector 2: a block-status error leaves the range DATA, is
    /// logged once and does not fail the listing or the connection.
    #[test]
    fn sparse_errors_leave_the_range_data() {
        testutil::deadline("nbd-stream-sparse-error", TEST_DEADLINE, || {
            let mut cfg = Config::new(payload(8192));
            cfg.block_status_error = Some(5);
            let (port, server) = Server::tcp(cfg);
            let mut stream = open(&format!("nbd://127.0.0.1:{port}/head"));
            assert_eq!(stream.list_sparse(&[(0, 4096)]), Ok(Vec::new()));
            assert_eq!(stream.list_sparse(&[(4096, 4096)]), Ok(Vec::new()));
            // The connection stays usable for data.
            let mut out = [0u8; 16];
            stream.read(&[(0, 16)], &mut out).expect("read");
            assert_eq!(&out[..], &payload(8192)[..16]);
            assert_eq!(stream.close(), 0);
            let _ = server.wait();
        });
    }

    /// Spec test vector 4: simple replies only. Reads work, the sparse map is
    /// all DATA (no meta context).
    #[test]
    fn simple_replies_have_no_sparse_map() {
        testutil::deadline("nbd-stream-simple", TEST_DEADLINE, || {
            let data = payload(4096);
            let mut cfg = Config::new(data.clone());
            cfg.structured = false;
            let (port, server) = Server::tcp(cfg);
            let mut stream = open(&format!("nbd://127.0.0.1:{port}/head"));
            let mut out = vec![0u8; 4096];
            stream.read(&[(0, 4096)], &mut out).expect("read");
            assert_eq!(out, data);
            assert_eq!(stream.list_sparse(&[(0, 4096)]), Ok(Vec::new()));
            assert_eq!(stream.close(), 0);
            let _ = server.wait();
        });
    }

    /// Spec test vector 5: `NBD_OPT_GO` unsupported falls back to
    /// `NBD_OPT_EXPORT_NAME`.
    #[test]
    fn go_unsupported_falls_back_to_export_name() {
        testutil::deadline("nbd-stream-go-fallback", TEST_DEADLINE, || {
            let data = payload(2048);
            let mut cfg = Config::new(data.clone());
            cfg.go = false;
            let (port, server) = Server::tcp(cfg);
            let mut stream = open(&format!("nbd://127.0.0.1:{port}/head"));
            assert_eq!(stream.size(), Ok(2048));
            let mut out = vec![0u8; 2048];
            stream.read(&[(0, 2048)], &mut out).expect("read");
            assert_eq!(out, data);
            assert_eq!(stream.close(), 0);
            let _ = server.wait();
        });
    }

    /// Spec test vector 6: a read past the export end is `-EINVAL` without
    /// sending anything (the connection stays usable).
    #[test]
    fn read_past_the_end_is_einval_without_a_request() {
        testutil::deadline("nbd-stream-past-end", TEST_DEADLINE, || {
            let data = payload(8192);
            let (port, server) = Server::tcp(Config::new(data.clone()));
            let mut stream = open(&format!("nbd://127.0.0.1:{port}/head"));
            let mut out = [7u8; 1];
            assert_eq!(stream.read(&[(8192, 1)], &mut out), Err(EINVAL));
            assert_eq!(out, [0]);
            assert_eq!(stream.read(&[(8191, 2)], &mut [0; 2]), Err(EINVAL));
            // The stream still serves a valid read.
            let mut out = [0u8; 4];
            stream.read(&[(0, 4)], &mut out).expect("valid read");
            assert_eq!(&out[..], &data[..4]);
            assert_eq!(stream.close(), 0);
            let log = server.wait();
            assert_eq!(
                log.reads()
                    .iter()
                    .map(|request| (request.offset, request.length))
                    .collect::<Vec<_>>(),
                vec![(0, 4)]
            );
        });
    }

    /// Spec test vector 7: a server error reply maps to its wire errno, an
    /// unknown value to `-EINVAL`; the output is cleared.
    #[test]
    fn server_error_replies_map_their_errno() {
        testutil::deadline("nbd-stream-errors", TEST_DEADLINE, || {
            for (code, errno) in [(5u32, EIO), (99, EINVAL)] {
                let mut cfg = Config::new(payload(4096));
                cfg.fault = Some(Fault::Error(code));
                let (port, server) = Server::tcp(cfg);
                let mut stream = open(&format!("nbd://127.0.0.1:{port}/head"));
                let mut out = [9u8; 8];
                assert_eq!(stream.read(&[(0, 8)], &mut out), Err(errno), "{code}");
                assert_eq!(out, [0; 8]);
                assert_eq!(stream.close(), 0);
                let _ = server.wait();
            }
        });
    }

    /// A connection that dies mid-read returns its errno, clears the output
    /// and is never re-established: every later call is `-ENOTCONN`, and the
    /// server sees exactly one request.
    #[test]
    fn a_disconnect_mid_read_is_not_reestablished() {
        testutil::deadline("nbd-stream-disconnect", TEST_DEADLINE, || {
            let mut cfg = Config::new(payload(8192));
            cfg.fault = Some(Fault::Disconnect);
            let (port, server) = Server::tcp(cfg);
            let mut stream = open(&format!("nbd://127.0.0.1:{port}/head"));
            let mut out = [9u8; 8192];
            assert_eq!(stream.read(&[(0, 8192)], &mut out), Err(EIO));
            assert_eq!(out, [0; 8192]);
            // A dead connection is not re-established (stock: none).
            assert_eq!(stream.read(&[(0, 4)], &mut [0; 4]), Err(-107));
            // The sparse listing swallows its error, so it stays all DATA.
            assert_eq!(stream.list_sparse(&[(0, 4)]), Ok(Vec::new()));
            assert_eq!(stream.close(), 0);
            let log = server.wait();
            assert_eq!(log.reads().len(), 1);
        });
    }

    /// The raw codec over the `nbd` stream reads the same bytes as `file` and
    /// turns the server's `ZERO` extents into ZEROED deltas.
    #[test]
    fn raw_codec_over_nbd_reads_equal_data_and_reports_zeroes() {
        testutil::deadline("nbd-stream-raw-codec", TEST_DEADLINE, || {
            let mut data = vec![0x42u8; 8192];
            data[4096..8192].fill(0);
            let mut cfg = Config::new(data.clone());
            cfg.regions = vec![(0, 4096, 0), (4096, 4096, STATE_HOLE | STATE_ZERO)];
            let (port, server) = Server::tcp(cfg);
            let spec = format!(
                r#"{{"type":"raw","stream":{{"type":"nbd","uri":"nbd://127.0.0.1:{port}/head"}}}}"#
            );
            let source = testutil::open(&spec).expect("prepare");
            assert_eq!(source.image_size(CEPH_NOSNAP), Ok(8192));
            assert_eq!(source.read(CEPH_NOSNAP, &[(0, 8192)]), Ok(data.clone()));
            // HEAD is the only revision: DATA [0,4K), ZEROED [4K,8K).
            assert_eq!(
                source.list_snaps(&[(0, 8192)], &[CEPH_NOSNAP]),
                Ok(vec![RevisionDelta {
                    snap_id: CEPH_NOSNAP,
                    extents: vec![
                        SourceDeltaExtent {
                            offset: 0,
                            length: 4096,
                            kind: SourceDeltaKind::Data,
                        },
                        SourceDeltaExtent {
                            offset: 4096,
                            length: 4096,
                            kind: SourceDeltaKind::Zeroed,
                        },
                    ],
                }])
            );
            // Closing the source sends DISC and ends the server.
            drop(source);
            let _ = server.wait();
        });
    }

    /// A stream that was never opened, or was closed, answers `-EINVAL`.
    #[test]
    fn unopened_and_closed_streams() {
        let mut stream = NbdStream::new("nbd://127.0.0.1:1/x");
        assert_eq!(stream.size(), Err(EINVAL));
        assert_eq!(stream.read(&[(0, 1)], &mut [0]), Err(EINVAL));
        assert_eq!(stream.list_sparse(&[(0, 1)]), Err(EINVAL));
        assert_eq!(stream.close(), 0);
    }

    /// URI and handshake failures are prepare errors.
    #[test]
    fn prepare_errors() {
        testutil::deadline("nbd-stream-prepare-errors", TEST_DEADLINE, || {
            for (uri, errno) in [
                ("nbd://h:70000/e", EINVAL),
                ("http://h/e", EINVAL),
                ("nbd+ssh://h/e", ENOTSUP),
            ] {
                let mut stream = NbdStream::new(uri);
                assert_eq!(stream.open(), Err(errno), "{uri}");
            }
            // A refused connection is its errno.
            let mut stream = NbdStream::new("nbd://127.0.0.1:1/e");
            assert_eq!(stream.open(), Err(-libc::ECONNREFUSED));
            // An unknown export is `-ENOENT` (GO error reply).
            let mut cfg = Config::new(payload(64));
            cfg.export_error = Some(ERROR_UNKNOWN);
            let (port, server) = Server::tcp(cfg);
            let mut stream = NbdStream::new(&format!("nbd://127.0.0.1:{port}/absent"));
            assert_eq!(stream.open(), Err(ENOENT));
            let _ = server.wait();
        });
    }

    /// The stream is shared read-only by every view of one import
    /// destination, so it must be `Send + Sync` (the client is behind its
    /// own mutex).
    #[test]
    fn the_stream_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<NbdStream>();
    }
}
