// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! In-process NBD servers and the client unit tests.
//!
//! Spec: `doc/spec/rustyrbd/migration-source-http-s3-nbd.md`, "Test vectors
//! and fixtures", "nbd (in-test server)": a fixed-newstyle server over TCP
//! and a Unix socket with switchable behaviours (structured replies, meta
//! context, GO, per-region flags, error injection, split replies, malicious
//! replies). Every test has a hard deadline; a server that does not finish
//! within it panics with a loud line instead of hanging.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use deadline::timeout_line;

use crate::migration_source::nbd_uri::NbdUri;
use crate::migration_source::testserver;
use crate::migration_source::testutil;

use super::*;

/// Hard deadline of one test's server interaction.
const DEADLINE: Duration = Duration::from_secs(20);
/// Connect and I/O timeouts of the ordinary tests; a broken test fails
/// instead of hanging.
const SHORT: Duration = Duration::from_secs(5);
/// The transmission flags of the test export: HAS_FLAGS | READ_ONLY.
const TRANSMISSION_FLAGS: u16 = 3;

/// One piece of a read reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Piece {
    Data(u64, u64),
    Hole(u64, u64),
}

/// A malformed option reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OptionFault {
    /// A wrong option reply magic.
    BadMagic,
    /// A different option number echoed back.
    WrongOption,
    /// A reply length beyond the sane bound.
    HugeLength,
}

/// The malicious or unusual replies a test can ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The reply carries a different cookie.
    WrongCookie,
    /// The second chunk repeats the first.
    Overlap,
    /// The first chunk starts before the request.
    OutOfRange,
    /// The last chunk is missing.
    Missing,
    /// The connection closes in the middle of a chunk.
    Disconnect,
    /// A structured error chunk with this wire value.
    Error(u32),
    /// A BLOCK_STATUS chunk in a READ reply.
    WrongChunkType,
    /// An unknown chunk type without the error bit (skipped).
    UnknownChunk,
    /// An unknown chunk type with the error bit (refused).
    UnknownErrorChunk,
}

/// The test server's behaviour.
#[derive(Clone, Debug)]
pub(crate) struct Config {
    pub(crate) data: Vec<u8>,
    /// Block status regions: offset, length, `base:allocation` flags.
    pub(crate) regions: Vec<(u64, u64, u32)>,
    pub(crate) structured: bool,
    pub(crate) meta_context: bool,
    pub(crate) go: bool,
    pub(crate) fixed_newstyle: bool,
    pub(crate) no_zeroes: bool,
    pub(crate) oldstyle: bool,
    pub(crate) close_on_export_name: bool,
    pub(crate) export_error: Option<u32>,
    pub(crate) fault: Option<Fault>,
    pub(crate) block_status_error: Option<u32>,
    /// Extra bytes appended to the last block-status descriptor.
    pub(crate) overshoot: u64,
    /// Split every read piece at this size.
    split: Option<u64>,
    /// An explicit read plan instead of the region walk.
    plan: Option<Vec<Piece>>,
    /// Accept and never answer anything.
    stall: bool,
    /// Answer the handshake, then never answer a request.
    stall_reads: bool,
    /// Advertised `NBD_INFO_BLOCK_SIZE` minimum (1 when unset).
    pub(crate) min_block: Option<u32>,
    /// Advertised `NBD_INFO_BLOCK_SIZE` maximum.
    max_block: Option<u32>,
    /// A malformed reply to the first option.
    option_fault: Option<OptionFault>,
    /// STARTTLS: the server config; `None` answers the option with
    /// `NBD_REP_ERR_UNSUP`.
    pub(crate) tls: Option<Arc<rustls::ServerConfig>>,
    /// Answer `NBD_OPT_STARTTLS` with this error code instead of upgrading.
    pub(crate) starttls_error: Option<u32>,
    /// Require TLS: answer every other option with
    /// `NBD_REP_ERR_TLS_REQD`.
    pub(crate) tls_required: bool,
    /// ACK STARTTLS, then never speak TLS (the client's handshake stalls).
    pub(crate) stall_tls: bool,
    /// ACK STARTTLS, then trickle one byte of a TLS handshake record every
    /// interval and never finish it (a per-read timeout never fires).
    pub(crate) trickle_tls: Option<Duration>,
}

impl Config {
    pub(crate) fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            regions: Vec::new(),
            structured: true,
            meta_context: true,
            go: true,
            fixed_newstyle: true,
            no_zeroes: true,
            oldstyle: false,
            close_on_export_name: false,
            export_error: None,
            fault: None,
            block_status_error: None,
            overshoot: 0,
            split: None,
            plan: None,
            stall: false,
            stall_reads: false,
            min_block: None,
            max_block: None,
            option_fault: None,
            tls: None,
            starttls_error: None,
            tls_required: false,
            stall_tls: false,
            trickle_tls: None,
        }
    }
}

/// One recorded transmission request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) ty: u16,
    pub(crate) offset: u64,
    pub(crate) length: u32,
}

/// What the server saw.
#[derive(Clone, Debug, Default)]
pub(crate) struct Log {
    options: Vec<u32>,
    pub(crate) requests: Vec<Request>,
}

impl Log {
    /// The READ requests only; a closing client's DISC is not part of an
    /// assertion about the data path.
    pub(crate) fn reads(&self) -> Vec<Request> {
        self.requests
            .iter()
            .copied()
            .filter(|request| request.ty == CMD_READ)
            .collect()
    }
}

/// One running test server; [`Server::wait`] joins it with the deadline.
pub(crate) struct Server {
    log: Arc<Mutex<Log>>,
    stop: Arc<AtomicBool>,
    done: Option<mpsc::Receiver<()>>,
    join: Option<JoinHandle<()>>,
}

impl Server {
    /// A TCP server on `127.0.0.1:0`; returns its port.
    pub(crate) fn tcp(cfg: Config) -> (u16, Self) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
        let port = listener.local_addr().expect("local addr").port();
        listener.set_nonblocking(true).expect("nonblocking");
        (port, spawn(listener, cfg))
    }

    /// A Unix server on `path`.
    pub(crate) fn unix(cfg: Config, path: &Path) -> Self {
        let listener = UnixListener::bind(path).expect("bind unix");
        listener.set_nonblocking(true).expect("nonblocking");
        spawn(listener, cfg)
    }

    /// Wait for the server thread within the hard deadline and return its
    /// log.
    pub(crate) fn wait(mut self) -> Log {
        let done = self.done.take().expect("done receiver");
        if done.recv_timeout(DEADLINE).is_err() {
            panic!(
                "WARNING TIMEOUT test server exceeded {}s (no completion)",
                DEADLINE.as_secs()
            );
        }
        if let Some(join) = self.join.take() {
            assert!(join.join().is_ok(), "the test server thread panicked");
        }
        self.log.lock().expect("server log").clone()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// One listener the server thread accepts from.
trait Accept {
    fn accept_one(&self) -> io::Result<Box<dyn Stream>>;
}

/// The read/write half of one accepted connection.
trait Stream: Read + Write {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>;
}

impl Stream for TcpStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }
}

impl Stream for UnixStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        UnixStream::set_read_timeout(self, timeout)
    }
}

impl Accept for TcpListener {
    fn accept_one(&self) -> io::Result<Box<dyn Stream>> {
        let (stream, _) = self.accept()?;
        stream.set_nonblocking(false)?;
        Ok(Box::new(stream))
    }
}

impl Accept for UnixListener {
    fn accept_one(&self) -> io::Result<Box<dyn Stream>> {
        let (stream, _) = self.accept()?;
        stream.set_nonblocking(false)?;
        Ok(Box::new(stream))
    }
}

/// The server side of one connection: plain, or TLS after `STARTTLS`.
enum ServerStream {
    Plain(Box<dyn Stream>),
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, Box<dyn Stream>>>),
}

impl Read for ServerStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for ServerStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

impl Stream for ServerStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.set_read_timeout(timeout),
            Self::Tls(stream) => stream.sock.set_read_timeout(timeout),
        }
    }
}

impl ServerStream {
    /// `NBD_OPT_STARTTLS`: run the server handshake on the same connection.
    fn start_tls(self, config: Arc<rustls::ServerConfig>) -> io::Result<Self> {
        let Self::Plain(plain) = self else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        let connection = rustls::ServerConnection::new(config)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut tls = rustls::StreamOwned::new(connection, plain);
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock)?;
        }
        Ok(Self::Tls(Box::new(tls)))
    }
}

fn spawn<L: Accept + Send + 'static>(listener: L, cfg: Config) -> Server {
    let log = Arc::new(Mutex::new(Log::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let (done, receiver) = mpsc::channel();
    let thread_log = Arc::clone(&log);
    let thread_stop = Arc::clone(&stop);
    let join = thread::spawn(move || {
        let mut accepted = None;
        while !thread_stop.load(Ordering::Relaxed) {
            match listener.accept_one() {
                Ok(stream) => {
                    accepted = Some(stream);
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        if let Some(stream) = accepted {
            let _ = serve(&cfg, ServerStream::Plain(stream), &thread_log, &thread_stop);
        }
        let _ = done.send(());
    });
    Server {
        log,
        stop,
        done: Some(receiver),
        join: Some(join),
    }
}

fn serve(
    cfg: &Config,
    mut stream: ServerStream,
    log: &Mutex<Log>,
    stop: &AtomicBool,
) -> io::Result<()> {
    if cfg.stall {
        return hold(&mut stream, stop);
    }
    if cfg.oldstyle {
        stream.write_all(&NBDMAGIC.to_be_bytes())?;
        stream.write_all(&OLDSTYLE_MAGIC.to_be_bytes())?;
        stream.write_all(&0u64.to_be_bytes())?;
        return hold(&mut stream, stop);
    }
    stream.write_all(&NBDMAGIC.to_be_bytes())?;
    stream.write_all(&IHAVEOPT.to_be_bytes())?;
    let mut flags = 0u16;
    if cfg.fixed_newstyle {
        flags |= FLAG_FIXED_NEWSTYLE;
    }
    if cfg.no_zeroes {
        flags |= FLAG_NO_ZEROES;
    }
    stream.write_all(&flags.to_be_bytes())?;
    let mut client_flags = [0u8; 4];
    stream.read_exact(&mut client_flags)?;
    let no_zeroes = u32::from_be_bytes(client_flags) & u32::from(FLAG_NO_ZEROES) != 0;
    if !cfg.fixed_newstyle {
        read_export_name(&mut stream)?;
        return export_tail(cfg, &mut stream, log, no_zeroes, false);
    }
    let mut structured = false;
    loop {
        let mut header = [0u8; 16];
        stream.read_exact(&mut header)?;
        let option = be_u32(&header, 8);
        let length = be_u32(&header, 12);
        let mut data = vec![0u8; length as usize];
        stream.read_exact(&mut data)?;
        log.lock().expect("server log").options.push(option);
        match option {
            OPT_STARTTLS => {
                if let Some(code) = cfg.starttls_error {
                    reply_error(&mut stream, option, code)?;
                } else if let Some(config) = &cfg.tls {
                    reply_ack(&mut stream, option)?;
                    if cfg.stall_tls {
                        return hold(&mut stream, stop);
                    }
                    if let Some(interval) = cfg.trickle_tls {
                        return trickle(&mut stream, interval, stop);
                    }
                    stream = stream.start_tls(Arc::clone(config))?;
                } else {
                    reply_error(&mut stream, option, ERROR_UNSUP)?;
                }
            }
            _ if cfg.tls_required => reply_error(&mut stream, option, ERROR_TLS_REQD)?,
            OPT_STRUCTURED_REPLY => {
                if let Some(fault) = cfg.option_fault {
                    return malformed_reply(&mut stream, option, fault);
                }
                if cfg.structured {
                    structured = true;
                    reply_ack(&mut stream, option)?;
                } else {
                    reply_error(&mut stream, option, ERROR_UNSUP)?;
                }
            }
            OPT_SET_META_CONTEXT => {
                if structured && cfg.meta_context {
                    let mut payload = 1u32.to_be_bytes().to_vec();
                    payload.extend_from_slice(META_CONTEXT);
                    reply(&mut stream, option, REPLY_META_CONTEXT, &payload)?;
                    reply_ack(&mut stream, option)?;
                } else {
                    reply_error(&mut stream, option, ERROR_UNSUP)?;
                }
            }
            OPT_GO => {
                if !cfg.go {
                    reply_error(&mut stream, option, ERROR_UNSUP)?;
                    continue;
                }
                if let Some(code) = cfg.export_error {
                    reply_error(&mut stream, option, code)?;
                    continue;
                }
                let mut payload = INFO_EXPORT.to_be_bytes().to_vec();
                payload.extend_from_slice(&(cfg.data.len() as u64).to_be_bytes());
                payload.extend_from_slice(&TRANSMISSION_FLAGS.to_be_bytes());
                reply(&mut stream, option, REPLY_INFO, &payload)?;
                if cfg.max_block.is_some() || cfg.min_block.is_some() {
                    let mut payload = INFO_BLOCK_SIZE.to_be_bytes().to_vec();
                    payload.extend_from_slice(&cfg.min_block.unwrap_or(1).to_be_bytes());
                    payload.extend_from_slice(&4096u32.to_be_bytes());
                    payload.extend_from_slice(
                        &cfg.max_block.unwrap_or(DEFAULT_MAX_PAYLOAD).to_be_bytes(),
                    );
                    reply(&mut stream, option, REPLY_INFO, &payload)?;
                }
                reply_ack(&mut stream, option)?;
                return transmission(cfg, &mut stream, log, structured, stop);
            }
            OPT_EXPORT_NAME => {
                if cfg.close_on_export_name {
                    return Ok(());
                }
                return export_tail(cfg, &mut stream, log, no_zeroes, structured);
            }
            _ => reply_error(&mut stream, option, ERROR_UNSUP)?,
        }
    }
}

/// Keep the connection open and consume input until the peer closes or the
/// test ends; used by the stalling servers.
fn hold(stream: &mut dyn Stream, stop: &AtomicBool) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(20)))?;
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(error) if ioerr::io_timed_out(&error) => {
                if stop.load(Ordering::Relaxed) {
                    return Ok(());
                }
            }
            Err(_) => return Ok(()),
        }
    }
}

/// Write one byte of a maximal-length TLS handshake record every `interval`
/// and never finish the record: a peer that keeps every per-read timeout
/// alive without ever completing the handshake.
fn trickle(stream: &mut dyn Stream, interval: Duration, stop: &AtomicBool) -> io::Result<()> {
    // Content type handshake, TLS 1.2, a 16384-byte body that never arrives.
    let header = [0x16u8, 0x03, 0x03, 0x40, 0x00];
    for byte in header.into_iter().chain(std::iter::repeat(0)) {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        thread::sleep(interval);
        if stream.write_all(&[byte]).is_err() {
            return Ok(());
        }
    }
    Ok(())
}

fn read_export_name(stream: &mut dyn Stream) -> io::Result<String> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length)?;
    let mut name = vec![0u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut name)?;
    Ok(String::from_utf8_lossy(&name).into_owned())
}

fn export_tail(
    cfg: &Config,
    stream: &mut dyn Stream,
    log: &Mutex<Log>,
    no_zeroes: bool,
    structured: bool,
) -> io::Result<()> {
    stream.write_all(&(cfg.data.len() as u64).to_be_bytes())?;
    stream.write_all(&TRANSMISSION_FLAGS.to_be_bytes())?;
    if !no_zeroes {
        stream.write_all(&[0u8; 124])?;
    }
    transmission(cfg, stream, log, structured, &AtomicBool::new(false))
}

fn transmission(
    cfg: &Config,
    stream: &mut dyn Stream,
    log: &Mutex<Log>,
    structured: bool,
    stop: &AtomicBool,
) -> io::Result<()> {
    loop {
        let mut header = [0u8; 28];
        match stream.read_exact(&mut header) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }
        let ty = u16::from_be_bytes([header[6], header[7]]);
        let cookie = be_u64(&header, 8);
        let offset = be_u64(&header, 16);
        let length = be_u32(&header, 24);
        log.lock()
            .expect("server log")
            .requests
            .push(Request { ty, offset, length });
        match ty {
            CMD_READ => {
                if cfg.stall_reads {
                    return hold(stream, stop);
                }
                emit_read(cfg, stream, structured, cookie, offset, length)?;
            }
            CMD_BLOCK_STATUS => {
                // The compact request header carries no payload: the next
                // bytes on the wire are the next request header.
                emit_block_status(cfg, stream, cookie, offset, u64::from(length))?;
            }
            CMD_DISC => return Ok(()),
            _ => return Ok(()),
        }
    }
}

fn reply(stream: &mut dyn Stream, option: u32, kind: u32, payload: &[u8]) -> io::Result<()> {
    let mut header = Vec::with_capacity(20);
    header.extend_from_slice(&OPTION_REPLY_MAGIC.to_be_bytes());
    header.extend_from_slice(&option.to_be_bytes());
    header.extend_from_slice(&kind.to_be_bytes());
    header.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(payload)
}

fn reply_ack(stream: &mut dyn Stream, option: u32) -> io::Result<()> {
    reply(stream, option, REPLY_ACK, &[])
}

fn reply_error(stream: &mut dyn Stream, option: u32, code: u32) -> io::Result<()> {
    reply(stream, option, REPLY_ERROR | code, &[])
}

/// One malformed option reply header; the client must refuse it before any
/// payload.
fn malformed_reply(stream: &mut dyn Stream, option: u32, fault: OptionFault) -> io::Result<()> {
    let magic = match fault {
        OptionFault::BadMagic => OPTION_REPLY_MAGIC ^ 1,
        _ => OPTION_REPLY_MAGIC,
    };
    let echoed = match fault {
        OptionFault::WrongOption => option.wrapping_add(1),
        _ => option,
    };
    let length = match fault {
        OptionFault::HugeLength => MAX_OPTION_REPLY + 1,
        _ => 0,
    };
    let mut header = Vec::with_capacity(20);
    header.extend_from_slice(&magic.to_be_bytes());
    header.extend_from_slice(&echoed.to_be_bytes());
    header.extend_from_slice(&REPLY_ACK.to_be_bytes());
    header.extend_from_slice(&length.to_be_bytes());
    stream.write_all(&header)
}

fn chunk_header(ty: u16, cookie: u64, done: bool, length: usize) -> [u8; 20] {
    let mut header = [0u8; 20];
    header[0..4].copy_from_slice(&STRUCTURED_REPLY_MAGIC.to_be_bytes());
    header[4..6].copy_from_slice(&(if done { CHUNK_DONE } else { 0 }).to_be_bytes());
    header[6..8].copy_from_slice(&ty.to_be_bytes());
    header[8..16].copy_from_slice(&cookie.to_be_bytes());
    header[16..20].copy_from_slice(&(length as u32).to_be_bytes());
    header
}

/// The flags of the region containing `at`; zero (data) outside every
/// region.
fn region_flags(cfg: &Config, at: u64) -> u32 {
    cfg.regions
        .iter()
        .find(|&&(start, length, _)| at >= start && at < start + length)
        .map_or(0, |&(_, _, flags)| flags)
}

/// The data/hole pieces of one read request: the explicit plan, else the
/// region walk split at `cfg.split`.
fn pieces_for(cfg: &Config, offset: u64, length: u64) -> Vec<Piece> {
    if let Some(plan) = &cfg.plan {
        return plan.clone();
    }
    let end = offset + length;
    let mut pieces = Vec::new();
    let mut at = offset;
    while at < end {
        let hole = region_flags(cfg, at) & (STATE_HOLE | STATE_ZERO) != 0;
        let mut next = end;
        for &(start, region_length, _) in &cfg.regions {
            for boundary in [start, start + region_length] {
                if boundary > at && boundary < next {
                    next = boundary;
                }
            }
        }
        let step = cfg.split.unwrap_or(u64::MAX);
        let mut from = at;
        while from < next {
            let to = from.saturating_add(step).min(next);
            pieces.push(if hole {
                Piece::Hole(from, to - from)
            } else {
                Piece::Data(from, to - from)
            });
            from = to;
        }
        at = next;
    }
    pieces
}

/// The bytes of a simple reply body (holes read as zeroes).
fn request_bytes(cfg: &Config, offset: u64, length: u64) -> Vec<u8> {
    let mut out = vec![0u8; length as usize];
    for piece in pieces_for(cfg, offset, length) {
        if let Piece::Data(at, length) = piece {
            let start = (at - offset) as usize;
            out[start..start + length as usize]
                .copy_from_slice(&cfg.data[at as usize..(at + length) as usize]);
        }
    }
    out
}

fn build_chunks(cfg: &Config, offset: u64, length: u64) -> Vec<(u16, Vec<u8>)> {
    pieces_for(cfg, offset, length)
        .into_iter()
        .map(|piece| match piece {
            Piece::Data(at, length) => {
                let mut payload = at.to_be_bytes().to_vec();
                payload.extend_from_slice(&cfg.data[at as usize..(at + length) as usize]);
                (CHUNK_OFFSET_DATA, payload)
            }
            Piece::Hole(at, length) => {
                let mut payload = at.to_be_bytes().to_vec();
                payload.extend_from_slice(&(length as u32).to_be_bytes());
                (CHUNK_OFFSET_HOLE, payload)
            }
        })
        .collect()
}

fn emit_read(
    cfg: &Config,
    stream: &mut dyn Stream,
    structured: bool,
    cookie: u64,
    offset: u64,
    length: u32,
) -> io::Result<()> {
    let cookie = if cfg.fault == Some(Fault::WrongCookie) {
        cookie.wrapping_add(1)
    } else {
        cookie
    };
    if !structured {
        let error = match cfg.fault {
            Some(Fault::Error(code)) => code,
            _ => 0,
        };
        let mut header = Vec::with_capacity(16);
        header.extend_from_slice(&SIMPLE_REPLY_MAGIC.to_be_bytes());
        header.extend_from_slice(&error.to_be_bytes());
        header.extend_from_slice(&cookie.to_be_bytes());
        stream.write_all(&header)?;
        if error != 0 {
            return Ok(());
        }
        let body = request_bytes(cfg, offset, u64::from(length));
        if cfg.fault == Some(Fault::Disconnect) {
            stream.write_all(&body[..body.len() / 2])?;
            return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
        }
        return stream.write_all(&body);
    }
    let mut chunks = build_chunks(cfg, offset, u64::from(length));
    match cfg.fault {
        Some(Fault::Overlap) if chunks.len() > 1 => chunks[1] = chunks[0].clone(),
        Some(Fault::OutOfRange) => {
            if let Some((_, payload)) = chunks.first_mut() {
                payload[0..8].copy_from_slice(&0u64.to_be_bytes());
            }
        }
        Some(Fault::Missing) => {
            chunks.pop();
        }
        Some(Fault::Error(code)) => {
            let mut payload = code.to_be_bytes().to_vec();
            payload.extend_from_slice(&0u16.to_be_bytes());
            chunks = vec![(CHUNK_ERROR, payload)];
        }
        Some(Fault::WrongChunkType) => {
            if let Some((ty, _)) = chunks.first_mut() {
                *ty = CHUNK_BLOCK_STATUS;
            }
        }
        Some(Fault::UnknownChunk) => chunks.insert(0, (1000, vec![1, 2, 3])),
        Some(Fault::UnknownErrorChunk) => {
            chunks = vec![(CHUNK_ERROR_BIT | 42, Vec::new())];
        }
        _ => {}
    }
    let count = chunks.len();
    for (index, (ty, payload)) in chunks.iter().enumerate() {
        let done = index + 1 == count;
        stream.write_all(&chunk_header(*ty, cookie, done, payload.len()))?;
        if cfg.fault == Some(Fault::Disconnect) {
            stream.write_all(&payload[..payload.len() / 2])?;
            return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
        }
        stream.write_all(payload)?;
    }
    Ok(())
}

fn emit_block_status(
    cfg: &Config,
    stream: &mut dyn Stream,
    cookie: u64,
    offset: u64,
    length: u64,
) -> io::Result<()> {
    if let Some(code) = cfg.block_status_error {
        let mut payload = code.to_be_bytes().to_vec();
        payload.extend_from_slice(&0u16.to_be_bytes());
        stream.write_all(&chunk_header(CHUNK_ERROR, cookie, true, payload.len()))?;
        return stream.write_all(&payload);
    }
    let end = offset + length;
    let mut payload = 1u32.to_be_bytes().to_vec();
    let mut at = offset;
    while at < end {
        let mut next = end;
        for &(start, region_length, _) in &cfg.regions {
            for boundary in [start, start + region_length] {
                if boundary > at && boundary < next {
                    next = boundary;
                }
            }
        }
        let mut described = next - at;
        if next == end {
            described += cfg.overshoot;
        }
        payload.extend_from_slice(&(described as u32).to_be_bytes());
        payload.extend_from_slice(&region_flags(cfg, at).to_be_bytes());
        at = next;
    }
    stream.write_all(&chunk_header(
        CHUNK_BLOCK_STATUS,
        cookie,
        true,
        payload.len(),
    ))?;
    stream.write_all(&payload)
}

pub(crate) fn payload(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at % 251) as u8).collect()
}

fn client(port: u16, export: &str) -> NbdClient {
    let uri = format!("nbd://127.0.0.1:{port}/{export}");
    let parsed = NbdUri::parse(&uri).expect("uri");
    NbdClient::with_timeouts(parsed, SHORT, SHORT)
}

/// splitmix64, the test's deterministic random source.
fn next(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut value = *seed;
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[test]
fn tcp_read_matches_the_payload() {
    let data = payload(8192);
    let (port, server) = Server::tcp(Config::new(data.clone()));
    let client = client(port, "head");
    client.open().expect("open");
    assert_eq!(client.size(), Ok(8192));
    let mut out = vec![0u8; 8192];
    client.read_at(0, &mut out).expect("read");
    assert_eq!(out, data);
    // Every call is its own request at its own offset.
    let mut out = [0u8; 4];
    client.read_at(0, &mut out[..2]).expect("read head");
    client.read_at(8190, &mut out[2..]).expect("read tail");
    assert_eq!(&out[..2], &data[..2]);
    assert_eq!(&out[2..], &data[8190..]);
    // A zero-length read is a no-op.
    client.read_at(0, &mut []).expect("zero length");
    client.close();
    assert_eq!(
        server.wait().reads(),
        vec![
            Request {
                ty: CMD_READ,
                offset: 0,
                length: 8192
            },
            Request {
                ty: CMD_READ,
                offset: 0,
                length: 2
            },
            Request {
                ty: CMD_READ,
                offset: 8190,
                length: 2
            },
        ]
    );
}

#[test]
fn unix_socket_reads_the_export() {
    let dir = testutil::temp_dir("nbd");
    let path = dir.as_ref().join("s");
    let data = payload(2048);
    let server = Server::unix(Config::new(data.clone()), &path);
    let uri = NbdUri::parse(&format!("nbd+unix:///head?socket={}", path.display())).expect("uri");
    let client = NbdClient::with_timeouts(uri, SHORT, SHORT);
    client.open().expect("open");
    assert_eq!(client.size(), Ok(2048));
    let mut out = vec![0u8; 2048];
    client.read_at(0, &mut out).expect("read");
    assert_eq!(out, data);
    client.close();
    server.wait();
}

#[test]
fn read_past_the_end_sends_nothing() {
    let (port, server) = Server::tcp(Config::new(payload(4096)));
    let client = client(port, "head");
    client.open().expect("open");
    let mut out = [0u8; 8];
    // Spec vector: past the export end is -EINVAL and the server sees
    // nothing.
    assert_eq!(client.read_at(4092, &mut out), Err(-22));
    assert_eq!(client.read_at(4096, &mut [0u8; 1]), Err(-22));
    assert_eq!(client.read_at(u64::MAX, &mut out), Err(-22));
    client.close();
    assert!(server.wait().reads().is_empty(), "nothing was sent");
}

#[test]
fn block_status_reports_the_region_flags() {
    let mut cfg = Config::new(vec![0u8; 8192]);
    cfg.regions = vec![
        (0, 4096, 0),
        (4096, 2048, STATE_HOLE | STATE_ZERO),
        (6144, 1024, STATE_HOLE),
        (7168, 1024, STATE_ZERO),
    ];
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    let extents = client.block_status(0, 8192).expect("block status");
    assert_eq!(
        extents,
        vec![
            BlockStatusExtent {
                offset: 0,
                length: 4096,
                flags: 0
            },
            BlockStatusExtent {
                offset: 4096,
                length: 2048,
                flags: STATE_HOLE | STATE_ZERO
            },
            BlockStatusExtent {
                offset: 6144,
                length: 1024,
                flags: STATE_HOLE
            },
            BlockStatusExtent {
                offset: 7168,
                length: 1024,
                flags: STATE_ZERO
            },
        ]
    );
    // The sparse map of the spec vector: ZEROED [4K,6K) and [7K,8K); the
    // HOLE-only range [6K,7K) stays DATA.
    let zeroed: Vec<(u64, u64)> = extents
        .iter()
        .filter(|extent| extent.zeroed())
        .map(|extent| (extent.offset, extent.length))
        .collect();
    assert_eq!(zeroed, vec![(4096, 2048), (7168, 1024)]);
    assert!(!extents[2].zeroed(), "HOLE without ZERO is DATA");
    // A sub-range request describes only that range.
    assert_eq!(
        client.block_status(4096, 2048).expect("sub range"),
        vec![BlockStatusExtent {
            offset: 4096,
            length: 2048,
            flags: STATE_HOLE | STATE_ZERO
        }]
    );
    // An empty and an out-of-range request.
    assert_eq!(client.block_status(0, 0), Ok(Vec::new()));
    assert_eq!(client.block_status(8192, 1), Err(-22));
    client.close();
    server.wait();
}

#[test]
fn an_unaligned_block_status_request_bounds_its_partial_blocks() {
    // The seam passes the extents it is given, so the offset is not
    // `min_block`-aligned. `[1, 4097)` against a 4096-byte block size spans a
    // partial block at each end: a compliant server splits at the block
    // boundary into two descriptors, one more than the full units alone.
    let mut cfg = Config::new(vec![0u8; 8192]);
    cfg.min_block = Some(4096);
    cfg.regions = vec![(4096, 4096, STATE_ZERO)];
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    assert_eq!(
        client
            .block_status(1, 4096)
            .expect("unaligned block status"),
        vec![
            BlockStatusExtent {
                offset: 1,
                length: 4095,
                flags: 0
            },
            BlockStatusExtent {
                offset: 4096,
                length: 1,
                flags: STATE_ZERO
            },
        ]
    );
    client.close();
    server.wait();
}

#[test]
fn block_status_sends_no_payload_and_keeps_the_stream_aligned() {
    // The compact request header has no payload field (a payload needs
    // NBD_OPT_EXTENDED_HEADERS, which this client never negotiates): the
    // bytes after a BLOCK_STATUS header must be the next request header.
    let data = payload(4096);
    let (port, server) = Server::tcp(Config::new(data.clone()));
    let client = client(port, "head");
    client.open().expect("open");
    assert_eq!(
        client.block_status(0, 4096).expect("block status"),
        vec![BlockStatusExtent {
            offset: 0,
            length: 4096,
            flags: 0
        }]
    );
    let mut out = [0u8; 16];
    client
        .read_at(0, &mut out)
        .expect("read after block status");
    assert_eq!(&out[..], &data[..16]);
    client.close();
    assert_eq!(
        server.wait().reads(),
        vec![Request {
            ty: CMD_READ,
            offset: 0,
            length: 16
        }]
    );
}

#[test]
fn block_status_overshoot_is_trimmed() {
    let mut cfg = Config::new(vec![0u8; 8192]);
    cfg.regions = vec![(0, 8192, STATE_ZERO)];
    cfg.overshoot = 4096;
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    assert_eq!(
        client.block_status(0, 4096).expect("block status"),
        vec![BlockStatusExtent {
            offset: 0,
            length: 4096,
            flags: STATE_ZERO
        }],
        "a descriptor beyond the request is trimmed"
    );
    client.close();
    server.wait();
}

#[test]
fn block_status_errors_leave_the_range_undescribed() {
    // An error reply is -EIO here; the stream adapter maps it to "all DATA"
    // (stage 10c PART 2).
    let mut cfg = Config::new(vec![0u8; 4096]);
    cfg.block_status_error = Some(5);
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    assert_eq!(client.block_status(0, 4096), Err(-5));
    client.close();
    server.wait();
}

#[test]
fn block_status_needs_a_meta_context() {
    // Spec vector: simple replies only (or no meta context) means no block
    // status at all.
    let mut cfg = Config::new(vec![0u8; 4096]);
    cfg.meta_context = false;
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    assert_eq!(client.block_status(0, 4096), Ok(Vec::new()));
    client.close();
    server.wait();
}

#[test]
fn structured_read_splits_data_and_holes() {
    let data = payload(8192);
    let mut cfg = Config::new(data.clone());
    cfg.regions = vec![(2048, 2048, STATE_HOLE | STATE_ZERO)];
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    let mut out = vec![0xaau8; 8192];
    client.read_at(0, &mut out).expect("read");
    let mut expected = data;
    expected[2048..4096].fill(0);
    assert_eq!(out, expected, "OFFSET_HOLE chunks zero-fill");
    client.close();
    server.wait();
}

#[test]
fn overlapping_chunks_are_eio_and_drop_the_connection() {
    let mut cfg = Config::new(payload(8192));
    cfg.split = Some(4096);
    cfg.fault = Some(Fault::Overlap);
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    let mut out = vec![0x55u8; 8192];
    assert_eq!(client.read_at(0, &mut out), Err(-5));
    assert!(out.iter().all(|&byte| byte == 0), "the output is cleared");
    // No reconnect (stock): every later call is -ENOTCONN.
    assert_eq!(client.size(), Err(-107));
    server.wait();
}

#[test]
fn missing_chunks_are_eio() {
    let mut cfg = Config::new(payload(8192));
    cfg.split = Some(4096);
    cfg.fault = Some(Fault::Missing);
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    assert_eq!(client.read_at(0, &mut [0u8; 8192]), Err(-5));
    assert_eq!(client.size(), Err(-107));
    server.wait();
}

#[test]
fn out_of_range_chunks_are_eio() {
    let mut cfg = Config::new(payload(8192));
    cfg.fault = Some(Fault::OutOfRange);
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    assert_eq!(client.read_at(4096, &mut [0u8; 4096]), Err(-5));
    assert_eq!(client.size(), Err(-107));
    server.wait();
}

/// The reply-coverage tracker keeps one interval per chunk, not one bit per
/// byte: a 64 MiB request costs a few dozen bytes (a bitmap would be 8 MiB).
#[test]
fn a_large_request_is_covered_by_intervals() {
    const LARGE: u64 = 64 * 1024 * 1024;
    let third = LARGE / 3;
    let mut coverage = Coverage::new(4096, LARGE as usize);
    // Three pieces, delivered out of order, as a server may split a reply.
    assert!(
        coverage
            .reserve(4096 + 2 * third, LARGE - 2 * third)
            .is_ok()
    );
    assert!(coverage.reserve(4096, third).is_ok());
    assert!(coverage.reserve(4096 + third, third).is_ok());
    assert!(coverage.complete());
    // The pieces merged into one interval; the allocation stayed bounded by
    // the chunk count, never by the byte count.
    assert_eq!(coverage.covered.len(), 1);
    assert!(
        coverage.covered.capacity() * std::mem::size_of::<(u64, u64)>() < 4096,
        "interval tracking, not a per-byte bitmap"
    );
}

/// The tracker's exact rules: in bounds, no byte twice, touching chunks
/// merge, zero-length chunks are no-ops.
#[test]
fn coverage_rejects_out_of_range_and_overlap() {
    let mut coverage = Coverage::new(100, 10);
    assert_eq!(coverage.reserve(99, 1), Err(-5));
    assert_eq!(coverage.reserve(110, 1), Err(-5));
    assert_eq!(coverage.reserve(100, 0), Ok(0));
    assert_eq!(coverage.reserve(110, 0), Ok(10));
    assert_eq!(coverage.reserve(102, 3), Ok(2));
    assert_eq!(coverage.reserve(104, 2), Err(-5));
    assert_eq!(coverage.reserve(100, 2), Ok(0));
    assert!(!coverage.complete());
    assert_eq!(coverage.reserve(105, 5), Ok(5));
    assert!(coverage.complete());
    assert_eq!(coverage.covered, vec![(100, 110)]);
}

#[test]
fn a_wrong_cookie_is_eio() {
    let mut cfg = Config::new(payload(4096));
    cfg.fault = Some(Fault::WrongCookie);
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    assert_eq!(client.read_at(0, &mut [0u8; 4096]), Err(-5));
    assert_eq!(client.size(), Err(-107));
    server.wait();
}

#[test]
fn an_invalid_chunk_type_is_einval() {
    let mut cfg = Config::new(payload(4096));
    cfg.fault = Some(Fault::WrongChunkType);
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    assert_eq!(client.read_at(0, &mut [0u8; 4096]), Err(-22));
    assert_eq!(client.size(), Err(-107));
    server.wait();
}

#[test]
fn an_unknown_chunk_is_skipped() {
    let data = payload(4096);
    let mut cfg = Config::new(data.clone());
    cfg.fault = Some(Fault::UnknownChunk);
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    let mut out = vec![0u8; 4096];
    client.read_at(0, &mut out).expect("read");
    assert_eq!(out, data);
    client.close();
    server.wait();
}

#[test]
fn an_unknown_error_chunk_is_einval() {
    let mut cfg = Config::new(payload(4096));
    cfg.fault = Some(Fault::UnknownErrorChunk);
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    assert_eq!(client.read_at(0, &mut [0u8; 4096]), Err(-22));
    assert_eq!(client.size(), Err(-107));
    server.wait();
}

#[test]
fn a_structured_error_chunk_maps_the_wire_errno() {
    for (code, expected) in [(5u32, -5i32), (99, -22), (108, -108), (12, -12), (95, -95)] {
        let mut cfg = Config::new(payload(4096));
        cfg.fault = Some(Fault::Error(code));
        let (port, server) = Server::tcp(cfg);
        let client = client(port, "head");
        client.open().expect("open");
        assert_eq!(
            client.read_at(0, &mut [1u8; 4096]),
            Err(expected),
            "wire error {code}"
        );
        client.close();
        server.wait();
    }
}

#[test]
fn simple_replies_read_and_have_no_block_status() {
    let data = payload(4096);
    let mut cfg = Config::new(data.clone());
    cfg.structured = false;
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    let mut out = vec![0u8; 4096];
    client.read_at(0, &mut out).expect("read");
    assert_eq!(out, data);
    assert_eq!(client.block_status(0, 4096), Ok(Vec::new()));
    client.close();
    server.wait();
}

#[test]
fn a_simple_error_reply_maps_the_wire_errno() {
    for (code, expected) in [(5u32, -5i32), (99, -22)] {
        let mut cfg = Config::new(payload(4096));
        cfg.structured = false;
        cfg.fault = Some(Fault::Error(code));
        let (port, server) = Server::tcp(cfg);
        let client = client(port, "head");
        client.open().expect("open");
        assert_eq!(client.read_at(0, &mut [0u8; 4096]), Err(expected));
        client.close();
        server.wait();
    }
}

#[test]
fn a_server_disconnect_mid_reply_is_eio() {
    let mut cfg = Config::new(payload(4096));
    cfg.fault = Some(Fault::Disconnect);
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    let mut out = vec![0x11u8; 4096];
    assert_eq!(client.read_at(0, &mut out), Err(-5));
    assert!(out.iter().all(|&byte| byte == 0));
    assert_eq!(client.size(), Err(-107));
    server.wait();
}

#[test]
fn go_unsupported_falls_back_to_export_name() {
    let data = payload(2048);
    let mut cfg = Config::new(data.clone());
    cfg.go = false;
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    assert_eq!(client.size(), Ok(2048));
    let mut out = vec![0u8; 2048];
    client.read_at(0, &mut out).expect("read");
    assert_eq!(out, data);
    client.close();
    let log = server.wait();
    assert!(
        log.options.contains(&OPT_EXPORT_NAME),
        "the fallback option was sent"
    );
}

#[test]
fn unknown_export_with_go_is_enoent() {
    let mut cfg = Config::new(payload(1024));
    cfg.export_error = Some(ERROR_UNKNOWN);
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "missing");
    assert_eq!(client.open(), Err(-2));
    server.wait();
}

#[test]
fn export_name_close_is_enoent() {
    let mut cfg = Config::new(payload(1024));
    cfg.go = false;
    cfg.close_on_export_name = true;
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "missing");
    assert_eq!(client.open(), Err(-2));
    server.wait();
}

#[test]
fn a_server_without_fixed_newstyle_works() {
    let data = payload(1024);
    let mut cfg = Config::new(data.clone());
    cfg.fixed_newstyle = false;
    cfg.no_zeroes = false;
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    let mut out = vec![0u8; 1024];
    client.read_at(0, &mut out).expect("read");
    assert_eq!(out, data);
    client.close();
    let log = server.wait();
    assert!(log.options.is_empty(), "no option may be sent");
}

#[test]
fn malformed_option_replies_are_einval() {
    for fault in [
        OptionFault::BadMagic,
        OptionFault::WrongOption,
        OptionFault::HugeLength,
    ] {
        let mut cfg = Config::new(payload(1024));
        cfg.option_fault = Some(fault);
        let (port, server) = Server::tcp(cfg);
        let client = client(port, "head");
        assert_eq!(client.open(), Err(-22), "{fault:?}");
        server.wait();
    }
}

#[test]
fn option_error_replies_map_their_errno() {
    // UNSUP is the fallback path and has its own test; the others are
    // terminal (spec step 7).
    for (code, expected) in [
        (ERROR_POLICY, -1),
        (ERROR_TLS_REQD, -1),
        (ERROR_UNKNOWN, -2),
        (ERROR_SHUTDOWN, -108),
        (3, -22),
        (9, -22),
    ] {
        let mut cfg = Config::new(payload(1024));
        cfg.export_error = Some(code);
        let (port, server) = Server::tcp(cfg);
        let client = client(port, "head");
        assert_eq!(client.open(), Err(expected), "option error {code}");
        server.wait();
    }
}

#[test]
fn oldstyle_greeting_is_enotsup() {
    let mut cfg = Config::new(payload(1024));
    cfg.oldstyle = true;
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    assert_eq!(client.open(), Err(-95));
    server.wait();
}

#[test]
fn a_large_read_is_split_at_the_payload_limit() {
    // Spec vector: a 40 MiB read with no advertised maximum is two requests
    // (32 + 8 MiB).
    let data = vec![0x5au8; 40 * 1024 * 1024];
    let (port, server) = Server::tcp(Config::new(data.clone()));
    let client = client(port, "head");
    client.open().expect("open");
    let mut out = vec![0u8; data.len()];
    client.read_at(0, &mut out).expect("read");
    assert_eq!(out, data);
    client.close();
    assert_eq!(
        server.wait().reads(),
        vec![
            Request {
                ty: CMD_READ,
                offset: 0,
                length: 32 * 1024 * 1024
            },
            Request {
                ty: CMD_READ,
                offset: 32 * 1024 * 1024,
                length: 8 * 1024 * 1024
            },
        ]
    );
}

#[test]
fn the_advertised_maximum_bounds_each_request() {
    let data = payload(4 * 1024 * 1024);
    let mut cfg = Config::new(data.clone());
    cfg.max_block = Some(1024 * 1024);
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    let mut out = vec![0u8; data.len()];
    client.read_at(0, &mut out).expect("read");
    assert_eq!(out, data);
    client.close();
    let requests = server.wait().reads();
    assert_eq!(requests.len(), 4);
    for (index, request) in requests.iter().enumerate() {
        assert_eq!(request.length, 1024 * 1024);
        assert_eq!(request.offset, index as u64 * 1024 * 1024);
    }
}

#[test]
fn stalled_handshake_times_out_loudly() {
    let mut cfg = Config::new(payload(1024));
    cfg.stall = true;
    let (port, server) = Server::tcp(cfg);
    let uri = NbdUri::parse(&format!("nbd://127.0.0.1:{port}/head")).expect("uri");
    let limit = Duration::from_millis(200);
    let client = NbdClient::with_timeouts(uri, SHORT, limit);
    assert_eq!(client.open(), Err(-110));
    assert_eq!(client.timeouts(), 1, "the timeout is counted");
    // The loud line names the operation, the limit and the URI (without its
    // query).
    assert_eq!(
        timeout_line(
            "nbd handshake",
            limit,
            &format!("nbd://127.0.0.1:{port}/head")
        ),
        format!("WARNING TIMEOUT nbd handshake exceeded 0.200s (nbd://127.0.0.1:{port}/head)")
    );
    server.wait();
}

#[test]
fn stalled_read_times_out_loudly() {
    let mut cfg = Config::new(payload(4096));
    cfg.stall_reads = true;
    let (port, server) = Server::tcp(cfg);
    let uri = NbdUri::parse(&format!("nbd://127.0.0.1:{port}/head")).expect("uri");
    let limit = Duration::from_millis(200);
    let client = NbdClient::with_timeouts(uri, SHORT, limit);
    client.open().expect("open");
    assert_eq!(client.read_at(0, &mut [0u8; 64]), Err(-110));
    assert_eq!(client.timeouts(), 1);
    assert_eq!(client.size(), Err(-107));
    server.wait();
}

#[test]
fn calls_before_open_are_enotconn() {
    let uri = NbdUri::parse("nbd://127.0.0.1:1/head").expect("uri");
    let client = NbdClient::with_timeouts(uri, SHORT, SHORT);
    assert_eq!(client.size(), Err(-107));
    assert_eq!(client.read_at(0, &mut [0u8; 1]), Err(-107));
    assert_eq!(client.block_status(0, 1), Err(-107));
}

/// One test PKI: the server config and a `tls-certificates` directory that
/// trusts its CA.
struct TestPki {
    server: Arc<rustls::ServerConfig>,
    dir: testutil::TempDir,
}

impl TestPki {
    fn new() -> Self {
        let tls = testserver::test_tls(&["127.0.0.1", "localhost"]);
        let dir = testutil::temp_dir("nbd-tls");
        testutil::write(&dir, "ca-cert.pem", &pem_certificate(&tls.ca));
        Self {
            server: tls.server,
            dir,
        }
    }

    /// The `tls-certificates=` query value of this PKI.
    fn query(&self) -> String {
        format!("tls-certificates={}", self.dir.as_ref().display())
    }
}

/// One DER certificate as a PEM file body.
fn pem_certificate(der: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in body.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem.into_bytes()
}

#[test]
fn tls_tcp_reads_the_export() {
    testutil::deadline("nbd tls tcp", 60, || {
        let pki = TestPki::new();
        let data = payload(4096);
        let mut cfg = Config::new(data.clone());
        cfg.regions = vec![(1024, 2048, STATE_ZERO)];
        cfg.tls = Some(Arc::clone(&pki.server));
        let (port, server) = Server::tcp(cfg);
        let display = format!("nbds://127.0.0.1:{port}/head");
        let uri = NbdUri::parse(&format!("{display}?{}", pki.query())).expect("uri");
        let client = NbdClient::with_timeouts(uri, SHORT, SHORT);
        client.open().expect("open");
        assert_eq!(client.size(), Ok(4096));
        let mut out = vec![0u8; 4096];
        client.read_at(0, &mut out).expect("read");
        // The ZERO region reads as zeroes through the TLS session too.
        let mut expected = data.clone();
        expected[1024..3072].fill(0);
        assert_eq!(out, expected);
        // Structured replies and block status cross the TLS session too.
        assert_eq!(
            client.block_status(0, 4096).expect("block status"),
            vec![
                BlockStatusExtent {
                    offset: 0,
                    length: 1024,
                    flags: 0
                },
                BlockStatusExtent {
                    offset: 1024,
                    length: 2048,
                    flags: STATE_ZERO
                },
                BlockStatusExtent {
                    offset: 3072,
                    length: 1024,
                    flags: 0
                },
            ]
        );
        client.close();
        assert_eq!(server.wait().reads().len(), 1);
    });
}

#[test]
fn tls_unix_socket_reads_the_export() {
    testutil::deadline("nbd tls unix", 60, || {
        let pki = TestPki::new();
        let dir = testutil::temp_dir("nbd-tls-unix");
        let path = dir.as_ref().join("s");
        let data = payload(2048);
        let mut cfg = Config::new(data.clone());
        cfg.tls = Some(Arc::clone(&pki.server));
        let server = Server::unix(cfg, &path);
        let uri = NbdUri::parse(&format!(
            "nbds+unix:///head?socket={}&{}&tls-hostname=localhost",
            path.display(),
            pki.query()
        ))
        .expect("uri");
        let client = NbdClient::with_timeouts(uri, SHORT, SHORT);
        client.open().expect("open");
        assert_eq!(client.size(), Ok(2048));
        let mut out = vec![0u8; 2048];
        client.read_at(0, &mut out).expect("read");
        assert_eq!(out, data);
        client.close();
        server.wait();
    });
}

#[test]
fn tls_wrong_ca_is_eio() {
    testutil::deadline("nbd tls wrong ca", 60, || {
        let pki = TestPki::new();
        let other = TestPki::new();
        let mut cfg = Config::new(payload(1024));
        cfg.tls = Some(Arc::clone(&pki.server));
        let (port, server) = Server::tcp(cfg);
        let uri =
            NbdUri::parse(&format!("nbds://127.0.0.1:{port}/head?{}", other.query())).expect("uri");
        let client = NbdClient::with_timeouts(uri, SHORT, SHORT);
        // The chain does not reach the named CA: the handshake fails with
        // the TLS errno of the spec's http rule (`-EIO`).
        assert_eq!(client.open(), Err(-5));
        assert_eq!(client.timeouts(), 0);
        server.wait();
    });
}

#[test]
fn tls_verify_peer_false_accepts_an_untrusted_certificate() {
    testutil::deadline("nbd tls no verify", 60, || {
        let pki = TestPki::new();
        let data = payload(1024);
        let mut cfg = Config::new(data.clone());
        cfg.tls = Some(Arc::clone(&pki.server));
        let (port, server) = Server::tcp(cfg);
        let display = format!("nbds://127.0.0.1:{port}/head");
        let uri = NbdUri::parse(&format!("{display}?tls-verify-peer=false")).expect("uri");
        let client = NbdClient::with_timeouts(uri, SHORT, SHORT);
        client.open().expect("open without trust anchors");
        let mut out = vec![0u8; 1024];
        client.read_at(0, &mut out).expect("read");
        assert_eq!(out, data);
        // The one loud line names the name and the URI (without its query).
        assert_eq!(
            no_verify_warning("127.0.0.1", &display),
            format!(
                "WARNING migration source nbd TLS peer verification disabled for 127.0.0.1 ({display})"
            )
        );
        client.close();
        server.wait();
    });
}

#[test]
fn tls_hostname_mismatch_is_refused() {
    testutil::deadline("nbd tls hostname", 60, || {
        let pki = TestPki::new();
        let mut cfg = Config::new(payload(1024));
        cfg.tls = Some(Arc::clone(&pki.server));
        let (port, server) = Server::tcp(cfg);
        let uri = NbdUri::parse(&format!(
            "nbds://127.0.0.1:{port}/head?{}&tls-hostname=other.example",
            pki.query()
        ))
        .expect("uri");
        let client = NbdClient::with_timeouts(uri, SHORT, SHORT);
        assert_eq!(client.open(), Err(-5));
        server.wait();
    });
}

#[test]
fn starttls_refused_is_enotsup() {
    testutil::deadline("nbd tls refused", 60, || {
        // A server without TLS support answers UNSUP.
        let mut cfg = Config::new(payload(1024));
        cfg.tls = None;
        let (port, server) = Server::tcp(cfg);
        let uri = NbdUri::parse(&format!(
            "nbds://127.0.0.1:{port}/head?tls-verify-peer=false"
        ))
        .expect("uri");
        let client = NbdClient::with_timeouts(uri, SHORT, SHORT);
        assert_eq!(client.open(), Err(-95));
        server.wait();

        // Any other error reply is `-ENOTSUP` too (spec step 4).
        let mut cfg = Config::new(payload(1024));
        cfg.starttls_error = Some(ERROR_POLICY);
        let (port, server) = Server::tcp(cfg);
        let uri = NbdUri::parse(&format!(
            "nbds://127.0.0.1:{port}/head?tls-verify-peer=false"
        ))
        .expect("uri");
        let client = NbdClient::with_timeouts(uri, SHORT, SHORT);
        assert_eq!(client.open(), Err(-95));
        server.wait();
    });
}

#[test]
fn a_server_that_requires_tls_is_eperm_for_a_plain_uri() {
    testutil::deadline("nbd tls required", 60, || {
        let mut cfg = Config::new(payload(1024));
        cfg.tls_required = true;
        let (port, server) = Server::tcp(cfg);
        let uri = NbdUri::parse(&format!("nbd://127.0.0.1:{port}/head")).expect("uri");
        let client = NbdClient::with_timeouts(uri, SHORT, SHORT);
        assert_eq!(client.open(), Err(-1));
        server.wait();
    });
}

#[test]
fn psk_parameters_are_enotsup() {
    // rustls has no external-PSK client (spec "URI forms").
    assert_eq!(
        NbdUri::parse("nbds://127.0.0.1:1/head?tls-psk-file=/k"),
        Err(-95)
    );
    assert_eq!(
        NbdUri::parse("nbds://127.0.0.1:1/head?tls-username=u"),
        Err(-95)
    );
    // Userinfo is PSK TLS in libnbd.
    assert_eq!(NbdUri::parse("nbds://u@127.0.0.1:1/head"), Err(-95));
}

#[test]
fn tls_client_certificates_are_presented() {
    testutil::deadline("nbd tls client cert", 60, || {
        let (server_config, dir) = mutual_tls();
        let data = payload(1024);
        let mut cfg = Config::new(data.clone());
        cfg.tls = Some(server_config);
        let (port, server) = Server::tcp(cfg);
        let uri = NbdUri::parse(&format!(
            "nbds://127.0.0.1:{port}/head?tls-certificates={}",
            dir.as_ref().display()
        ))
        .expect("uri");
        let client = NbdClient::with_timeouts(uri, SHORT, SHORT);
        client.open().expect("open with a client certificate");
        let mut out = vec![0u8; 1024];
        client.read_at(0, &mut out).expect("read");
        assert_eq!(out, data);
        client.close();
        server.wait();
    });
}

#[test]
fn a_server_that_demands_a_client_certificate_refuses_a_bare_client() {
    testutil::deadline("nbd tls no client cert", 60, || {
        let (server_config, dir) = mutual_tls();
        // The same CA without the client identity: the server's
        // CertificateRequest goes unanswered and the handshake fails.
        std::fs::remove_file(dir.as_ref().join("client-cert.pem")).expect("remove");
        std::fs::remove_file(dir.as_ref().join("client-key.pem")).expect("remove");
        let mut cfg = Config::new(payload(1024));
        cfg.tls = Some(server_config);
        let (port, server) = Server::tcp(cfg);
        let uri = NbdUri::parse(&format!(
            "nbds://127.0.0.1:{port}/head?tls-certificates={}",
            dir.as_ref().display()
        ))
        .expect("uri");
        let client = NbdClient::with_timeouts(uri, SHORT, SHORT);
        assert_eq!(client.open(), Err(-5));
        server.wait();
    });
}

/// A CA, a server leaf and a client identity for mutual TLS: the server
/// config demands a client certificate signed by that CA, and the
/// `tls-certificates` directory carries the CA plus the client identity.
fn mutual_tls() -> (Arc<rustls::ServerConfig>, testutil::TempDir) {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "nbd mutual TLS CA");
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca certificate");
    let issuer = rcgen::Issuer::new(ca_params, ca_key);

    let server_key = rcgen::KeyPair::generate().expect("server key");
    let server_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).expect("server params");
    let server_cert = server_params
        .signed_by(&server_key, &issuer)
        .expect("server certificate");

    let client_key = rcgen::KeyPair::generate().expect("client key");
    let client_params =
        rcgen::CertificateParams::new(vec!["client".to_owned()]).expect("client params");
    let client_cert = client_params
        .signed_by(&client_key, &issuer)
        .expect("client certificate");

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("client CA");
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .expect("client verifier");
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server_cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(server_key.serialize_der().into()),
        )
        .expect("server config");

    let dir = testutil::temp_dir("nbd-mtls");
    testutil::write(&dir, "ca-cert.pem", &pem_certificate(ca_cert.der()));
    testutil::write(&dir, "client-cert.pem", &pem_certificate(client_cert.der()));
    testutil::write(
        &dir,
        "client-key.pem",
        client_key.serialize_pem().as_bytes(),
    );
    (Arc::new(config), dir)
}

#[test]
fn stalled_tls_handshake_times_out_loudly() {
    testutil::deadline("nbd tls stall", 60, || {
        let pki = TestPki::new();
        let mut cfg = Config::new(payload(1024));
        cfg.tls = Some(Arc::clone(&pki.server));
        cfg.stall_tls = true;
        let (port, server) = Server::tcp(cfg);
        let display = format!("nbds://127.0.0.1:{port}/head");
        let uri = NbdUri::parse(&format!("{display}?{}", pki.query())).expect("uri");
        // The TLS handshake runs on the connect limit, not the I/O limit.
        let limit = Duration::from_millis(200);
        let client = NbdClient::with_timeouts(uri, limit, SHORT);
        assert_eq!(client.open(), Err(-110));
        assert_eq!(client.timeouts(), 1, "the timeout is counted");
        assert_eq!(
            timeout_line("nbd handshake", limit, &display),
            format!("WARNING TIMEOUT nbd handshake exceeded 0.200s ({display})")
        );
        server.wait();
    });
}

#[test]
fn a_trickling_tls_peer_cannot_extend_the_handshake_deadline() {
    testutil::deadline("nbd tls trickle", 60, || {
        let pki = TestPki::new();
        let mut cfg = Config::new(payload(1024));
        cfg.tls = Some(Arc::clone(&pki.server));
        // One byte every connect/3: every single read stays inside its
        // timeout, so only a deadline for the whole handshake stops it.
        cfg.trickle_tls = Some(Duration::from_millis(100));
        let (port, server) = Server::tcp(cfg);
        let display = format!("nbds://127.0.0.1:{port}/head");
        let uri = NbdUri::parse(&format!("{display}?{}", pki.query())).expect("uri");
        let limit = Duration::from_millis(300);
        let client = NbdClient::with_timeouts(uri, limit, SHORT);
        let started = Instant::now();
        assert_eq!(client.open(), Err(-110));
        let elapsed = started.elapsed();
        assert!(
            elapsed < limit * 2,
            "the handshake deadline is total, took {elapsed:?}"
        );
        assert_eq!(client.timeouts(), 1, "the timeout is counted");
        assert_eq!(
            timeout_line("nbd handshake", limit, &display),
            format!("WARNING TIMEOUT nbd handshake exceeded 0.300s ({display})")
        );
        server.wait();
    });
}

#[test]
fn close_sends_disc_and_forgets_the_connection() {
    let (port, server) = Server::tcp(Config::new(payload(1024)));
    let client = client(port, "head");
    client.open().expect("open");
    client.close();
    assert_eq!(client.size(), Err(-107));
    assert!(
        server
            .wait()
            .requests
            .iter()
            .any(|request| request.ty == CMD_DISC)
    );
}

#[test]
fn random_chunk_splits_reproduce_the_reference() {
    // Brief: a property test with random data/hole splits against a
    // reference buffer.
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..8 {
        let size = 64 * 1024usize;
        let data: Vec<u8> = (0..size).map(|at| (at % 253) as u8).collect();
        let mut plan = Vec::new();
        let mut expected = vec![0u8; size];
        let mut at = 0u64;
        while at < size as u64 {
            let length = (next(&mut seed) % 8192 + 1).min(size as u64 - at);
            if next(&mut seed).is_multiple_of(3) {
                plan.push(Piece::Hole(at, length));
            } else {
                plan.push(Piece::Data(at, length));
                expected[at as usize..(at + length) as usize]
                    .copy_from_slice(&data[at as usize..(at + length) as usize]);
            }
            at += length;
        }
        let mut cfg = Config::new(data);
        cfg.plan = Some(plan);
        let (port, server) = Server::tcp(cfg);
        let client = client(port, "head");
        client.open().expect("open");
        let mut out = vec![0xffu8; size];
        client.read_at(0, &mut out).expect("read");
        assert_eq!(out, expected);
        client.close();
        server.wait();
    }
}

#[test]
fn the_client_is_send_and_sync() {
    // `SourceStream` is `Debug + Send + Sync` with `read(&self)` (WP-10a-w),
    // so the adapter needs a client that satisfies both bounds; a missing
    // bound fails here at compile time, not in the stream adapter.
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<NbdClient>();
    assert_send_sync::<NbdUri>();
    assert_send_sync::<BlockStatusExtent>();
}

#[test]
fn two_threads_share_one_client() {
    // One connection behind the mutex: two threads read through the same
    // `&NbdClient`, the requests serialise on the wire.
    let data = payload(8192);
    let (port, server) = Server::tcp(Config::new(data.clone()));
    let client = Arc::new(client(port, "head"));
    client.open().expect("open");
    let mut threads = Vec::new();
    for (offset, length) in [(0u64, 4096usize), (4096, 4096)] {
        let client = Arc::clone(&client);
        let expected = data[offset as usize..offset as usize + length].to_vec();
        threads.push(thread::spawn(move || {
            let mut out = vec![0u8; length];
            client.read_at(offset, &mut out).expect("read");
            assert_eq!(out, expected);
        }));
    }
    for thread in threads {
        thread.join().expect("reader thread");
    }
    client.close();
    assert_eq!(server.wait().reads().len(), 2);
}

#[test]
fn a_server_error_keeps_the_connection_usable() {
    // A wire error reply is a request failure, not a protocol violation.
    let mut cfg = Config::new(payload(4096));
    cfg.fault = Some(Fault::Error(5));
    let (port, server) = Server::tcp(cfg);
    let client = client(port, "head");
    client.open().expect("open");
    assert_eq!(client.read_at(0, &mut [0u8; 4096]), Err(-5));
    assert_eq!(client.size(), Ok(4096), "the connection stays alive");
    client.close();
    server.wait();
}
