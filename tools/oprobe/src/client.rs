// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Dev-only RADOS client driver over kernel TCP (adr 0015 amendment): MonClient for map/commands,
//! msgr2 client connections to OSDs with cephx service authorizers, compound MOSDOp send/receive.

use crate::script::ScriptMsg;
use cephx::keyring::Keyring;
#[cfg(not(feature = "native-read"))]
use cephx::modes::AUTH_CEPHX;
use cephx::modes::{CON_MODE_CRC, CON_MODE_SECURE};
use cephx::none::ENTITY_OSD;
#[cfg(not(feature = "native-read"))]
use cephx::types::TicketBlob;
#[cfg(not(feature = "native-read"))]
use cephx::{Authorizer, CryptoKey};
use denc::types::{
    EntityAddr, EntityAddrVec, EntityName, Eversion, Hobject, ObjectLocator, PgT, ShardId, SnapId,
    SpgT, Time,
};
use messages::Segments;
use monc::{Config, IoCmd, MonClient, MonEvent, parse_mon_host};
#[cfg(not(feature = "native-read"))]
use msgr2::auth::{AuthClientHandler, AuthError, AuthRequestOut, AuthSecrets};
use msgr2::{Connection, Event, Incoming, Policy, PolicyTable, SessionTable};
use opwire::consts::{backoff, flag, op};
use opwire::{ClientMsg, MOSDBackoff, MOSDOp, MOSDOpReply};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

pub type Res<T> = Result<T, String>;

/// Mon command JSON for `osd pool create`; the JSON encoder escapes the operator's pool name.
pub fn pool_create_cmd(name: &str, pgs: u32) -> String {
    serde_json::json!({
        "prefix": "osd pool create",
        "pool": name,
        "pg_num": pgs,
        "pgp_num": pgs,
    })
    .to_string()
}

/// Mon command JSON for `osd pool set ... size`.
pub fn pool_size_cmd(name: &str, size: u32) -> String {
    let mut cmd = serde_json::json!({
        "prefix": "osd pool set",
        "pool": name,
        "var": "size",
        "val": size.to_string(),
    });
    // the mon refuses size 1 without the confirmation; the operator asked for it explicitly
    if size == 1 {
        cmd["yes_i_really_mean_it"] = true.into();
    }
    cmd.to_string()
}

/// Mon command JSON for `osd pool rm` (the second confirmation name included).
pub fn pool_rm_cmd(name: &str) -> String {
    serde_json::json!({
        "prefix": "osd pool rm",
        "pool": name,
        "pool2": name,
        "yes_i_really_really_mean_it": true,
    })
    .to_string()
}

/// Attempts of one `exec`/pipelined op (the first send included) before it completes with an error. It bounds the
/// capped resends (timeouts, connection losses, EAGAIN, a moved primary); a resend caused by an OSD backoff UNBLOCK is
/// not counted, like stock Objecter. The per-op timeout still bounds an op.
const MAX_ATTEMPTS: u32 = 8;

/// Upper bound of an idle wait that owns no socket and no timer: an unbounded poll would hide the caller's own
/// deadline from the pump forever. See `Probe::wait_io`.
const IDLE_WAIT_MAX: Duration = Duration::from_secs(1);

/// Signal number [`note_signal`] stored (0 = none): the handler's only write, read once per pump iteration.
static SIGNAL: AtomicI32 = AtomicI32::new(0);

/// Upper bound of the wait of one arriving client for the other clients of the process: a client blocked in a long
/// call (or already dropped, then not counted) must not hang the process on a signal.
const DUMP_WAIT: Duration = Duration::from_millis(2000);

/// Process-wide collection of the dumps of one signal, one entry per client that reached
/// [`Probe::exit_on_signal`]. A `Mutex` is fine here: this path is cold, the pump's hot path only reads [`SIGNAL`].
struct SignalDump {
    /// Live [`Probe`]s of this process: incremented in [`Probe::connect`], decremented in `Drop`.
    live: usize,
    /// Probes that added their ops to `parts`.
    arrived: usize,
    /// Per arrived client: its TSV lines (no header) and the age of its oldest op.
    parts: Vec<(String, u64)>,
    /// Set by the one client that writes the file; every other client parks until its exit ends the process.
    written: bool,
}

/// The one process-wide [`SignalDump`].
static DUMP: Mutex<SignalDump> = Mutex::new(SignalDump {
    live: 0,
    arrived: 0,
    parts: Vec::new(),
    written: false,
});

/// The process-wide dump state; a poisoned lock (a panic in another client) still yields the data.
fn dump_state() -> std::sync::MutexGuard<'static, SignalDump> {
    DUMP.lock().unwrap_or_else(|e| e.into_inner())
}

/// Park a client whose ops are in the dump; the writer's `exit` ends the process.
fn park_client() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

/// Text of the process-wide signal dump: one header with the op count and the oldest age over all clients, then
/// the per-client line bodies in arrival order; also returns that count and age for the stderr summary.
fn combined_dump(reason: &str, parts: &[(String, u64)]) -> (String, usize, u64) {
    let n: usize = parts.iter().map(|(body, _)| body.lines().count()).sum();
    let oldest = parts.iter().map(|(_, age)| *age).max().unwrap_or(0);
    let mut s = pending_header(reason, n, oldest);
    for (body, _) in parts {
        s.push_str(body);
    }
    (s, n, oldest)
}

/// `(reason, exit code)` of a dump caused by `signal`: `SIGTERM` 143, `SIGINT` 130, any other value none.
fn signal_reason(signal: i32) -> Option<(&'static str, i32)> {
    match signal {
        libc::SIGTERM => Some(("sigterm", 143)),
        libc::SIGINT => Some(("sigint", 130)),
        _ => None,
    }
}

/// `SIGTERM`/`SIGINT` handler: one atomic store, the only thing that is async-signal-safe here. A second signal while
/// the first is still unhandled (the process sits outside the pump, e.g. in a mode that never steps a [`Probe`]) gets
/// the default action at once (`signal` + `raise` are async-signal-safe), so a signal never needs `SIGKILL`.
extern "C" fn note_signal(signal: libc::c_int) {
    if SIGNAL.swap(signal, Ordering::Relaxed) != 0 {
        // SAFETY: both calls are async-signal-safe (POSIX); the default action ends the process.
        unsafe {
            libc::signal(signal, libc::SIG_DFL);
            libc::raise(signal);
        }
    }
}

/// Install [`note_signal`] for `SIGTERM` and `SIGINT`, without `SA_RESTART`: a blocked `poll(2)` then returns
/// `EINTR` (which [`poll_wait`] retries), and [`Probe::exit_on_signal`] ends the process with the pending dump.
fn install_signal_handler() -> Res<()> {
    // SAFETY: `sa` is zeroed and fully set before the call; `note_signal` only stores to an atomic.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = note_signal as *const () as usize;
        sa.sa_flags = 0;
        if libc::sigemptyset(&mut sa.sa_mask) != 0 {
            return Err(format!("sigemptyset: {}", std::io::Error::last_os_error()));
        }
        for sig in [libc::SIGTERM, libc::SIGINT] {
            if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
                return Err(format!(
                    "sigaction({sig}): {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
    }
    Ok(())
}

#[cfg(feature = "native-read")]
mod native;
#[cfg(feature = "native-read")]
pub use native::NativeReads;

/// Connection options.
#[derive(Clone, Debug)]
pub struct Opts {
    pub conf: String,
    pub mon: Option<String>,
    pub keyring: Option<String>,
    pub entity: String,
    /// `crc`, `secure` or `auto`.
    pub mode: String,
    /// Per-attempt reply timeout.
    pub timeout: Duration,
    /// Resend after a timeout or connection loss (default off: a crashing OSD must not be hit again).
    pub resend_lost: bool,
    pub verbose: bool,
    /// Local TCP source port of every OSD connection (`None` = the kernel picks). The OSD's accept core follows the
    /// connection's 4-tuple, so a fixed port gives the same placement in every run (A/B harness).
    pub osd_src_port: Option<u16>,
    /// `--pending-dump FILE`: where the ops still in flight when the run ends (SIGTERM/SIGINT, op timeout,
    /// run deadline) are written as TSV (`None` = stderr only, and only for a signal).
    pub pending_dump: Option<String>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            conf: "/etc/ceph/ceph.conf".into(),
            mon: None,
            keyring: None,
            entity: "client.admin".into(),
            mode: "auto".into(),
            timeout: Duration::from_secs(5),
            resend_lost: false,
            verbose: false,
            osd_src_port: None,
            pending_dump: None,
        }
    }
}

/// Where an op goes.
#[derive(Clone, Debug)]
pub struct Target {
    pub pool: i64,
    pub oid: Vec<u8>,
    pub nspace: Vec<u8>,
    pub key: Vec<u8>,
    /// Force this OSD (no remap, no resend); `None` = acting primary with resend on map change.
    pub force_osd: Option<i32>,
}

/// Placement of an object under the current map.
#[derive(Clone, Debug)]
pub struct Placement {
    pub epoch: u32,
    pub raw_pg: PgT,
    pub pg: PgT,
    pub up: Vec<i32>,
    pub acting: Vec<i32>,
    pub primary: i32,
}

/// Result of one exec.
#[derive(Debug)]
pub struct OpOutcome {
    /// `None` = no reply (timeout / connection loss); see `note`.
    pub reply: Option<MOSDOpReply>,
    pub note: String,
    pub osd: i32,
    pub attempts: u32,
    pub placement: Placement,
    /// The request ops as sent (for interpreting the reply).
    pub req_ops: Vec<opwire::OsdOp>,
}

/// Lines one op's note keeps: the diagnostics of a peer that keeps sending BLOCK/UNBLOCK must not grow the note
/// text of the op without bound; the lines past the cap are counted, not stored.
const MAX_NOTES: usize = 64;

/// Notes of one [`Probe::exec`], bounded (see [`MAX_NOTES`]).
#[derive(Default)]
struct Notes {
    lines: Vec<String>,
    /// Lines past [`MAX_NOTES`], reported as one count instead of being stored.
    suppressed: u32,
}

impl Notes {
    fn push(&mut self, line: String) {
        if self.lines.len() < MAX_NOTES {
            self.lines.push(line);
        } else {
            self.suppressed += 1;
        }
    }

    /// The op's note text: the lines, the count of the suppressed ones, then `note`.
    fn text(&self, note: &str) -> String {
        let mut parts: Vec<&str> = self.lines.iter().map(String::as_str).collect();
        let suppressed;
        if self.suppressed > 0 {
            suppressed = format!("{} note(s) suppressed", self.suppressed);
            parts.push(&suppressed);
        }
        if !note.is_empty() {
            parts.push(note);
        }
        parts.join("; ")
    }
}

/// Deadline of one attempt of an op: every attempt gets `timeout` from its send, except after an UNBLOCK resend,
/// whose resends do not consume the attempt cap, so such an op must not outlive its ONE overall deadline.
fn attempt_deadline(
    now: Instant,
    timeout: Duration,
    overall: Instant,
    after_unblock: bool,
) -> Instant {
    let per_attempt = now + timeout;
    if after_unblock {
        per_attempt.min(overall)
    } else {
        per_attempt
    }
}

/// Does the op's ONE overall deadline end it instead of this resend? `capped` = the resend consumes `MAX_ATTEMPTS`;
/// an UNBLOCK resend (`false`) is uncapped, and an op that already used one stays bounded by the deadline.
fn overall_deadline_due(
    now: Instant,
    overall: Instant,
    capped: bool,
    unblock_resends: u32,
) -> bool {
    now >= overall && (!capped || unblock_resends > 0)
}

#[cfg(not(feature = "native-read"))]
struct OsdAuth {
    gid: u64,
    ticket: TicketBlob,
    key: CryptoKey,
    modes: Vec<u32>,
    auth: Option<Authorizer>,
}

/// Never print credential material: `TicketBlob`/`Authorizer` keep their raw blobs in `Debug`.
#[cfg(not(feature = "native-read"))]
impl std::fmt::Debug for OsdAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsdAuth")
            .field("gid", &self.gid)
            .field("modes", &self.modes)
            .field("authorized", &self.auth.is_some())
            .finish()
    }
}

#[cfg(not(feature = "native-read"))]
impl AuthClientHandler for OsdAuth {
    fn get_auth_request(&mut self, peer_type: u8) -> Result<AuthRequestOut, AuthError> {
        let a = Authorizer::from_ticket(self.gid, u32::from(peer_type), &self.ticket, &self.key)
            .map_err(|e| AuthError(format!("authorizer: {e:?}")))?;
        let p = a.payload().to_vec();
        self.auth = Some(a);
        Ok(AuthRequestOut {
            method: AUTH_CEPHX,
            preferred_modes: self.modes.clone(),
            payload: p,
        })
    }
    fn handle_auth_reply_more(&mut self, payload: &[u8]) -> Result<Vec<u8>, AuthError> {
        let a = self
            .auth
            .as_mut()
            .ok_or_else(|| AuthError("no authorizer".into()))?;
        a.on_reply_more(payload)
            .map(<[u8]>::to_vec)
            .map_err(|e| AuthError(format!("reply_more: {e:?}")))
    }
    fn handle_auth_done(
        &mut self,
        _gid: u64,
        _mode: u32,
        payload: &[u8],
    ) -> Result<AuthSecrets, AuthError> {
        let a = self
            .auth
            .as_mut()
            .ok_or_else(|| AuthError("no authorizer".into()))?;
        a.on_done(payload)
            .map_err(|e| AuthError(format!("done: {e:?}")))?;
        Ok(AuthSecrets {
            session_key: a.session_key().secret().to_vec(),
            connection_secret: a
                .connection_secret()
                .map(|s| s.as_bytes().to_vec())
                .unwrap_or_default(),
        })
    }
    fn handle_auth_bad_method(
        &mut self,
        method: u32,
        result: i32,
        _m: &[u32],
        _modes: &[u32],
    ) -> Result<(), AuthError> {
        Err(AuthError(format!(
            "osd rejected auth method {method} ({result})"
        )))
    }
}

struct OsdConn {
    conn: Connection,
    sock: Option<TcpStream>,
    ready: bool,
    features: u64,
    mode: u32,
    dead: Option<String>,
    #[cfg(feature = "native-read")]
    failure: Option<rustyrados::SessionFailure>,
    inbox: VecDeque<Incoming>,
    /// Not yet written output of the non-blocking socket.
    out: OutQueue,
}

impl OsdConn {
    #[cfg(feature = "native-read")]
    fn note_failure(&mut self, failure: rustyrados::SessionFailure) {
        self.failure = Some(self.failure.map_or(failure, |old| old.merge(failure)));
    }
    fn note_transport_loss(&mut self) {
        #[cfg(feature = "native-read")]
        self.note_failure(rustyrados::SessionFailure::Transport);
    }
    fn note_reset(&mut self) {
        #[cfg(feature = "native-read")]
        self.note_failure(rustyrados::SessionFailure::Reset);
    }
    fn note_rejection(&mut self) {
        #[cfg(feature = "native-read")]
        self.note_failure(rustyrados::SessionFailure::Rejected);
    }
    fn note_fault(&mut self, reason: &msgr2::FaultReason) {
        if recoverable_fault(reason) {
            self.note_transport_loss();
        } else {
            self.note_rejection();
        }
    }
}

/// Segments of one queued OSD message: front/middle copied out of the receive buffer, `data` stays shared.
fn segments(inc: Incoming) -> Segments {
    Segments {
        front_zc: Vec::new(),
        front_hints: Default::default(),
        front: inc.front.to_vec(),
        middle: inc.middle.to_vec(),
        data: inc.data,
    }
}

/// Output queued for one non-blocking socket (`buf[off..]` is still unsent), shared by the mon and OSD sockets. The
/// write never waits for the peer: a stalled peer only grows the queue, and every deadline of the tool keeps running.
#[derive(Default)]
struct OutQueue {
    buf: Vec<u8>,
    off: usize,
}

impl OutQueue {
    /// Queue already-encoded output; takes ownership when the queue is drained (no copy on the hot path).
    fn push(&mut self, out: Vec<u8>) {
        if self.off >= self.buf.len() {
            self.buf = out;
            self.off = 0;
        } else {
            self.buf.extend_from_slice(&out);
        }
    }

    /// Whether output still waits for the socket (the wait then polls it writable).
    fn has_queued(&self) -> bool {
        self.off < self.buf.len()
    }

    /// Write as much as the socket takes without blocking (bytes written); an error means the connection is unusable.
    fn flush(&mut self, s: &mut TcpStream) -> std::io::Result<usize> {
        let mut written = 0;
        while self.off < self.buf.len() {
            match s.write(&self.buf[self.off..]) {
                Ok(0) => break,
                Ok(n) => {
                    self.off += n;
                    written += n;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if self.off >= self.buf.len() {
            self.buf.clear();
            self.off = 0;
        }
        Ok(written)
    }
}

/// `pollfd` of one client socket: readable always, writable when `queued` output still waits for the socket.
fn poll_entry(fd: RawFd, queued: bool) -> libc::pollfd {
    let mut events = libc::POLLIN;
    if queued {
        events |= libc::POLLOUT;
    }
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

/// Block in `poll(2)` until one of `fds` is ready or `timeout` passes. Readiness is level-triggered, so a ready
/// socket returns at once; an interrupted wait returns early too, and the pump re-checks its own state.
fn poll_wait(fds: &mut [libc::pollfd], timeout: Duration) -> std::io::Result<()> {
    // Rounded up: poll has millisecond resolution, so a shorter wait would return at once and busy-poll.
    let millis = i32::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX);
    // SAFETY: `fds` are initialized entries of sockets this process owns; the kernel only writes `revents`.
    let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
    if ready < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Ok(())
}

/// Non-blocking socket with no Nagle delay. A failure leaves the fd unusable for the pump and must never be ignored
/// (a blocking socket would hang `step` without a diagnostic).
fn configure_socket(s: &TcpStream) -> std::io::Result<()> {
    s.set_nodelay(true)?;
    s.set_nonblocking(true)
}

/// `None` when the message fits the connection's frame limits, else the per-op error text. Told apart from a closed
/// connection: an oversized op is a bad request, not a lost peer.
fn frame_limit_error(m: &msgr2::Message, limits: &msgr2::Limits) -> Option<String> {
    (!m.fits(limits)).then(|| {
        let bytes = m
            .front
            .len()
            .saturating_add(m.middle.len())
            .saturating_add(m.data.len());
        format!(
            "message exceeds the msgr2 frame limits ({bytes} B > {} B)",
            limits.max_frame
        )
    })
}

/// One resend per op per poll: EAGAIN, UNBLOCK, a lost connection and a moved primary can fire for the same tid in one
/// cycle, and a second resend of the same logical op would execute it twice on the OSD. The first reason wins.
fn resend_once(queue: &mut BTreeMap<u64, &'static str>, tid: u64, why: &'static str) {
    queue.entry(tid).or_insert(why);
}

/// Whether an UNBLOCK covers the op, as the Objecter decides it (`contained_by`): the same PG and the object equal to
/// `begin` or inside `[begin, end)` in Hobject order. An object-level backoff carries `begin == end` = that object.
fn unblock_covers(b: &MOSDBackoff, t: &Target, snapid: u64, pl: &Placement) -> bool {
    if b.pgid.pgid != pl.pg {
        return false;
    }
    let mut obj = Hobject::new(&t.oid, SnapId(snapid), pl.raw_pg.seed, t.pool, &t.nspace);
    obj.set_key(&t.key);
    obj == b.begin || (obj > b.begin && obj < b.end)
}

fn recoverable_fault(reason: &msgr2::FaultReason) -> bool {
    matches!(
        reason,
        msgr2::FaultReason::Io | msgr2::FaultReason::Dropped | msgr2::FaultReason::Timeout(_)
    )
}

#[cfg(test)]
mod transport_tests {
    use super::*;

    #[test]
    fn out_queue_takes_ownership_of_pending_output() {
        let mut q = OutQueue::default();
        let bytes = vec![1u8; 4096];
        let p = bytes.as_ptr();
        q.push(bytes);
        assert_eq!(q.buf.as_ptr(), p, "queued output is taken over, not copied");
        assert_eq!(q.off, 0);
    }

    #[test]
    fn out_queue_never_blocks_on_a_full_socket() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let mut sock = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (_peer, _) = listener.accept().expect("accept");
        setopt(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, 4096).expect("send buffer");
        sock.set_nonblocking(true).expect("nonblocking");
        let mut q = OutQueue::default();
        q.push(vec![7u8; 4 << 20]);
        let written = q.flush(&mut sock).expect("flush");
        assert!(written > 0, "the socket takes some bytes");
        assert!(q.off < q.buf.len(), "a full socket keeps the remainder");
        assert_eq!(q.buf[q.off], 7, "the remainder is the unsent tail");
        let off = q.off;
        q.flush(&mut sock).expect("second flush");
        assert!(q.off >= off);
    }

    #[test]
    fn an_oversized_message_is_not_a_closed_connection() {
        let limits = msgr2::Limits {
            max_frame: 4096,
            ..msgr2::Limits::default()
        };
        let big = msgr2::Message {
            front: vec![0; 4096],
            ..Default::default()
        };
        let e = frame_limit_error(&big, &limits).expect("refused");
        assert!(e.contains("frame limits"), "{e}");
        let small = msgr2::Message {
            front: vec![0; 16],
            ..Default::default()
        };
        assert!(frame_limit_error(&small, &limits).is_none());
    }

    fn pending(osd: i32, submitted: Instant) -> Pending {
        Pending {
            osd,
            target: Target {
                pool: 1,
                oid: b"o".to_vec(),
                nspace: Vec::new(),
                key: Vec::new(),
                force_osd: None,
            },
            msg: ScriptMsg::default(),
            attempt: 0,
            unblock_resends: 0,
            tag: 0,
            submitted,
            sent: true,
            lost_epoch: None,
            sends: 0,
            last_send: None,
        }
    }

    #[test]
    fn op_without_primary_is_parked_then_sent_when_a_primary_appears() {
        let mut p = pending(3, Instant::now());
        // map change takes the primary away: parked, unsent, no attempt consumed
        assert!(p.moved_to(-1));
        assert!(!p.retarget(-1));
        assert_eq!((p.osd, p.sent, p.attempt), (HOMELESS, false, 0));
        // later maps still without a primary leave it parked (not "moved", no resend churn)
        assert!(!p.moved_to(-1));
        // a newer map gives it a primary: it moves and needs a connection
        assert!(p.moved_to(5));
        assert!(p.retarget(5));
        assert_eq!((p.osd, p.sent), (5, false));
    }

    #[test]
    fn homeless_op_times_out_with_the_loud_line() {
        let t0 = Instant::now();
        let to = Duration::from_secs(30);
        let mut p = pending(HOMELESS, t0);
        p.sent = false;
        assert!(!p.expired(t0 + to, to));
        assert!(p.expired(t0 + to + Duration::from_millis(1), to));
        assert_eq!(
            op_timeout_warning(to, "tid 7"),
            "WARNING TIMEOUT oprobe osd op exceeded 30s (tid 7)"
        );
    }

    #[test]
    fn one_resend_per_op_per_poll() {
        let mut q = BTreeMap::new();
        resend_once(&mut q, 7, "EAGAIN");
        resend_once(&mut q, 7, "primary moved");
        resend_once(&mut q, 8, "unblock");
        assert_eq!(q.len(), 2);
        assert_eq!(q[&7], "EAGAIN");
        assert_eq!(q[&8], "unblock");
    }

    #[test]
    fn op_on_lost_connection_is_resent_to_the_same_primary() {
        let mut p = pending(3, Instant::now());
        // the connection to osd.3 died; the map is unchanged, so the op re-places on osd.3 and redials
        let mut dialed = Vec::new();
        let step = p.resend(
            Ok(3),
            |osd| {
                dialed.push(osd);
                Ok(())
            },
            ResendFailure::Park,
            true,
        );
        assert_eq!(step, ResendStep::Resent);
        assert_eq!(dialed, vec![3], "a new connection to the same primary");
        assert_eq!((p.osd, p.sent, p.attempt), (3, false, 1));
        // the pump hands it to the new connection as an unsent op; the reply of attempt 1 completes it
        p.sent = true;
        assert_eq!(p.attempt, 1, "the resent op carries retry_attempt 1");
    }

    #[test]
    fn op_on_lost_connection_waits_for_a_new_primary() {
        let mut p = pending(3, Instant::now());
        // the connection died and the map has no primary: parked, unsent, no attempt consumed
        let step = p.resend(
            Ok(HOMELESS),
            |_| panic!("no redial without a primary"),
            ResendFailure::Park,
            true,
        );
        assert_eq!(step, ResendStep::Parked);
        assert_eq!((p.osd, p.sent, p.attempt), (HOMELESS, false, 0));
        // the redial fails because osd.5 left the map: also parked, still no attempt consumed
        let step = p.resend(
            Ok(5),
            |_| Err("osd.5 has no address in the map".into()),
            ResendFailure::Park,
            true,
        );
        assert_eq!(step, ResendStep::Parked);
        assert_eq!((p.osd, p.sent, p.attempt), (HOMELESS, false, 0));
        // a newer map gives it a primary: the map-change path resends it
        assert!(p.moved_to(5));
        let step = p.resend(Ok(5), |_| Ok(()), ResendFailure::Park, true);
        assert_eq!(step, ResendStep::Resent);
        assert_eq!((p.osd, p.sent, p.attempt), (5, false, 1));
    }

    #[test]
    fn a_failed_redial_for_other_resend_reasons_stays_terminal() {
        let mut p = pending(3, Instant::now());
        let step = p.resend(
            Ok(4),
            |_| Err("osd.4 has no address in the map".into()),
            ResendFailure::Complete,
            true,
        );
        assert_eq!(
            step,
            ResendStep::Failed("osd.4 has no address in the map".into())
        );
        assert_eq!((p.osd, p.sent), (4, false));
    }

    #[test]
    fn repeated_connection_loss_in_one_epoch_parks_instead_of_exhausting() {
        let mut p = pending(3, Instant::now());
        // first loss under epoch 10: resent to osd.3, attempt 1
        assert_eq!(p.on_connection_loss(10), LossStep::Resend);
        assert_eq!(
            p.resend(Ok(3), |_| Ok(()), ResendFailure::Park, true),
            ResendStep::Resent
        );
        assert_eq!(
            (p.osd, p.sent, p.attempt, p.lost_epoch),
            (3, false, 1, Some(10))
        );
        p.sent = true;
        // the redial died again and the map still shows osd.3 as up: parked, no attempt consumed
        assert_eq!(p.on_connection_loss(10), LossStep::Parked);
        assert_eq!((p.osd, p.sent, p.attempt), (HOMELESS, false, 1));
        // a newer epoch puts osd.3 back: the map-change path resends it as attempt 2
        assert!(p.moved_to(3));
        assert_eq!(
            p.resend(Ok(3), |_| Ok(()), ResendFailure::Park, true),
            ResendStep::Resent
        );
        assert_eq!((p.osd, p.sent, p.attempt), (3, false, 2));
    }

    #[test]
    fn connection_loss_in_a_new_epoch_resends_again() {
        let mut p = pending(3, Instant::now());
        assert_eq!(p.on_connection_loss(10), LossStep::Resend);
        assert_eq!(
            p.resend(Ok(3), |_| Ok(()), ResendFailure::Park, true),
            ResendStep::Resent
        );
        p.sent = true;
        // the map moved on: the same peer failing again is a new loss, not a repeat under one epoch
        assert_eq!(p.on_connection_loss(11), LossStep::Resend);
        assert_eq!(
            p.resend(Ok(3), |_| Ok(()), ResendFailure::Park, true),
            ResendStep::Resent
        );
        assert_eq!(
            (p.osd, p.sent, p.attempt, p.lost_epoch),
            (3, false, 2, Some(11))
        );
    }

    #[test]
    fn parked_op_resends_when_the_same_osd_is_up_again() {
        let mut p = pending(3, Instant::now());
        // the map took the primary away: parked (the osd id it had before the park is 3)
        assert!(!p.retarget(HOMELESS));
        assert_eq!((p.osd, p.sent), (HOMELESS, false));
        // a newer map makes the same osd.3 primary again: HOMELESS != 3, so the op moves and is resent
        assert!(p.moved_to(3));
        assert_eq!(
            p.resend(Ok(3), |_| Ok(()), ResendFailure::Park, true),
            ResendStep::Resent
        );
        assert_eq!((p.osd, p.sent, p.attempt), (3, false, 1));
    }

    #[test]
    fn unblock_resends_never_exhaust_the_cap() {
        let mut p = pending(3, Instant::now());
        for i in 0..20 {
            assert_eq!(
                p.resend(Ok(3), |_| Ok(()), ResendFailure::Park, false),
                ResendStep::Resent,
                "UNBLOCK resend {i} is uncapped"
            );
        }
        assert_eq!((p.attempt, p.unblock_resends), (20, 20));
    }

    #[test]
    fn capped_resends_stop_at_max_attempts() {
        let mut p = pending(3, Instant::now());
        for i in 0..MAX_ATTEMPTS {
            assert_eq!(
                p.resend(Ok(3), |_| Ok(()), ResendFailure::Park, true),
                ResendStep::Resent,
                "capped resend {i}"
            );
        }
        assert_eq!(
            p.resend(Ok(3), |_| Ok(()), ResendFailure::Park, true),
            ResendStep::Exhausted
        );
    }

    #[test]
    fn unblock_resends_between_capped_ones_do_not_consume_the_cap() {
        let mut p = pending(3, Instant::now());
        for i in 0..MAX_ATTEMPTS {
            if i < 5 {
                assert_eq!(
                    p.resend(Ok(3), |_| Ok(()), ResendFailure::Park, false),
                    ResendStep::Resent,
                    "UNBLOCK resend {i}"
                );
            }
            assert_eq!(
                p.resend(Ok(3), |_| Ok(()), ResendFailure::Park, true),
                ResendStep::Resent,
                "capped resend {i}"
            );
        }
        assert_eq!(
            p.resend(Ok(3), |_| Ok(()), ResendFailure::Park, true),
            ResendStep::Exhausted
        );
    }

    const UNBLOCK_POOL: i64 = 5;
    const UNBLOCK_SEED: u32 = 0x1000;
    const UNBLOCK_SNAPID: u64 = 7;

    /// Placement of an object in the test PG; `raw_pg.seed` is the MOSDOp hash.
    fn unblock_placement() -> Placement {
        let pg = PgT::new(UNBLOCK_POOL as u64, UNBLOCK_SEED);
        Placement {
            epoch: 1,
            raw_pg: pg,
            pg,
            up: Vec::new(),
            acting: Vec::new(),
            primary: 0,
        }
    }

    fn unblock_target(oid: &[u8]) -> Target {
        Target {
            pool: UNBLOCK_POOL,
            oid: oid.to_vec(),
            nspace: Vec::new(),
            key: Vec::new(),
            force_osd: None,
        }
    }

    /// The op's object, built as an UNBLOCK range is (same fields as the MOSDOp hash).
    fn op_object(t: &Target, pl: &Placement) -> Hobject {
        let mut h = Hobject::new(
            &t.oid,
            SnapId(UNBLOCK_SNAPID),
            pl.raw_pg.seed,
            t.pool,
            &t.nspace,
        );
        h.set_key(&t.key);
        h
    }

    /// An UNBLOCK of `pg` over `[begin, end)`.
    fn unblock_range(pg: PgT, begin: Hobject, end: Hobject) -> MOSDBackoff {
        MOSDBackoff {
            pgid: SpgT {
                pgid: pg,
                shard: ShardId::NO_SHARD,
            },
            map_epoch: 1,
            op: backoff::UNBLOCK,
            id: 1,
            begin,
            end,
        }
    }

    /// The test PG's three objects with their hobjects, in Hobject order.
    fn objects_in_order(pl: &Placement) -> Vec<(Hobject, Target)> {
        let mut v: Vec<(Hobject, Target)> = Vec::new();
        for oid in [b"x1", b"x2", b"x3"] {
            let t = unblock_target(oid);
            v.push((op_object(&t, pl), t));
        }
        // by the object order a backoff range uses, not by the oid text
        v.sort_by(|a, b| Ord::cmp(&a.0, &b.0));
        v
    }

    #[test]
    fn unblock_covers_same_pg_inside_range() {
        let pl = unblock_placement();
        let objs = objects_in_order(&pl);
        let b = unblock_range(pl.pg, objs[0].0.clone(), objs[2].0.clone());
        assert!(
            unblock_covers(&b, &objs[1].1, UNBLOCK_SNAPID, &pl),
            "an object between begin and end of the op's PG is covered"
        );
    }

    #[test]
    fn unblock_not_covered_other_pg() {
        let pl = unblock_placement();
        let objs = objects_in_order(&pl);
        // a full-width range of another PG covers no op of this PG
        let b = unblock_range(PgT::new(6, UNBLOCK_SEED), Hobject::MIN(), Hobject::MAX());
        assert!(!unblock_covers(&b, &objs[1].1, UNBLOCK_SNAPID, &pl));
    }

    #[test]
    fn unblock_not_covered_object_outside_range() {
        let pl = unblock_placement();
        let objs = objects_in_order(&pl);
        let below = unblock_range(pl.pg, objs[1].0.clone(), objs[2].0.clone());
        assert!(!unblock_covers(&below, &objs[0].1, UNBLOCK_SNAPID, &pl));
        let above = unblock_range(pl.pg, objs[0].0.clone(), objs[1].0.clone());
        assert!(!unblock_covers(&above, &objs[2].1, UNBLOCK_SNAPID, &pl));
    }

    #[test]
    fn unblock_range_begin_inclusive_end_exclusive() {
        let pl = unblock_placement();
        let objs = objects_in_order(&pl);
        let b = unblock_range(pl.pg, objs[0].0.clone(), objs[2].0.clone());
        assert!(
            unblock_covers(&b, &objs[0].1, UNBLOCK_SNAPID, &pl),
            "begin is inclusive"
        );
        assert!(unblock_covers(&b, &objs[1].1, UNBLOCK_SNAPID, &pl));
        assert!(
            !unblock_covers(&b, &objs[2].1, UNBLOCK_SNAPID, &pl),
            "end is exclusive"
        );
    }

    #[test]
    fn unblock_whole_pg_range_covers_all_objects() {
        let pl = unblock_placement();
        let b = unblock_range(pl.pg, Hobject::MIN(), Hobject::MAX());
        for (h, t) in objects_in_order(&pl) {
            assert!(unblock_covers(&b, &t, UNBLOCK_SNAPID, &pl), "{h:?}");
        }
    }

    #[test]
    fn unblock_object_level_covers_exactly_that_object() {
        let pl = unblock_placement();
        let objs = objects_in_order(&pl);
        // begin == end: the OSD's object-level backoff; the Objecter's contained_by takes the object itself
        let b = unblock_range(pl.pg, objs[1].0.clone(), objs[1].0.clone());
        assert!(!unblock_covers(&b, &objs[0].1, UNBLOCK_SNAPID, &pl));
        assert!(unblock_covers(&b, &objs[1].1, UNBLOCK_SNAPID, &pl));
        assert!(!unblock_covers(&b, &objs[2].1, UNBLOCK_SNAPID, &pl));
    }
}

#[cfg(all(test, not(feature = "native-read")))]
mod secrets_tests {
    use super::*;
    use denc::types::UTime;

    #[test]
    fn osd_auth_debug_prints_no_credential_material() {
        let h = OsdAuth {
            gid: 42,
            ticket: TicketBlob {
                secret_id: 7,
                blob: b"TICKET-BLOB-MARKER".to_vec(),
            },
            key: CryptoKey::new(cephx::KeyType::Aes, UTime::default(), b"KEY-SECRET-MARKER"),
            modes: vec![CON_MODE_CRC],
            auth: None,
        };
        let s = format!("{h:?}");
        assert!(s.contains("gid: 42"), "{s}");
        assert!(!s.contains("TICKET-BLOB-MARKER"), "{s}");
        assert!(!s.contains("KEY-SECRET-MARKER"), "{s}");
    }
}

#[cfg(test)]
mod cmd_tests {
    use super::*;

    const HOSTILE: &str = r#"a","yes_i_really_really_mean_it":true,"pool":"cephfs_data"#;

    #[test]
    fn pool_commands_escape_the_name() {
        for (cmd, keys) in [
            (pool_create_cmd(HOSTILE, 8), 4),
            (pool_size_cmd(HOSTILE, 3), 4),
            (pool_rm_cmd(HOSTILE), 4),
        ] {
            let v: serde_json::Value = serde_json::from_str(&cmd).expect("valid JSON");
            let o = v.as_object().expect("object");
            assert_eq!(o.len(), keys, "no injected key: {cmd}");
            assert_eq!(o["pool"], HOSTILE);
        }
    }

    #[test]
    fn size_one_carries_the_mon_confirmation() {
        let v: serde_json::Value = serde_json::from_str(&pool_size_cmd("p", 1)).unwrap();
        assert_eq!(v["yes_i_really_mean_it"], true);
        let v: serde_json::Value = serde_json::from_str(&pool_size_cmd("p", 2)).unwrap();
        assert!(v.get("yes_i_really_mean_it").is_none());
    }
}

#[cfg(test)]
mod fault_tests {
    use super::recoverable_fault;
    use msgr2::{Error, FaultReason};

    #[test]
    fn corruption_auth_features_and_protocol_are_not_transport_retries() {
        for reason in [
            FaultReason::Frame(Error::BadPreambleCrc),
            FaultReason::Frame(Error::AuthFailed),
            FaultReason::Protocol("bad reply"),
            FaultReason::Auth("rejected".into()),
            FaultReason::MissingFeatures(1),
            FaultReason::Wait,
        ] {
            assert!(!recoverable_fault(&reason), "{reason:?}");
        }
        for reason in [
            FaultReason::Io,
            FaultReason::Dropped,
            FaultReason::Timeout("transport"),
        ] {
            assert!(recoverable_fault(&reason), "{reason:?}");
        }
    }
}

/// The probe client.
pub struct Probe {
    pub opts: Opts,
    mc: MonClient,
    t0: Instant,
    wall0: u64,
    mon_socks: HashMap<u64, TcpStream>,
    /// Unsent mon output per connection (non-blocking socket, see [`OutQueue`]).
    mon_out: HashMap<u64, OutQueue>,
    table: SessionTable,
    msgr_cfg: msgr2::Config,
    osds: HashMap<i32, OsdConn>,
    next_conn: u64,
    next_tid: u64,
    cmd_replies: HashMap<u64, (i32, String, Vec<u8>)>,
    authed: bool,
    buf: Vec<u8>,
    pub log: Vec<String>,
    /// When set, `locate` targets this PG seed of the target pool instead of hashing the oid (PG-level ops: pgnls).
    pub pg_override: Option<u32>,
    pending: HashMap<u64, Pending>,
    /// The synchronous op `exec` is running (`None` otherwise): the pending dump sees it like a pipelined op.
    sync: Option<SyncOp>,
    epoch_seen: u32,
}

/// `setsockopt` with an `i32` value: the options this client sets itself (SO_REUSEADDR on a source-port
/// dial, SO_SNDBUF in the write test). Nagle and non-blocking come from `TcpStream`.
fn setopt(fd: std::os::fd::RawFd, level: i32, name: i32, value: i32) -> std::io::Result<()> {
    // SAFETY: plain setsockopt with an i32 value of the right size on a socket this process owns.
    let r = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast(),
            size_of::<i32>() as libc::socklen_t,
        )
    };
    if r < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `sockaddr_storage` of `a` and its length (v4: `sockaddr_in`, v6: `sockaddr_in6` with the scope id).
fn sockaddr(a: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: an all-zero sockaddr_storage is a valid value; the family's fields are set below.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match a {
        SocketAddr::V4(v4) => {
            // SAFETY: a sockaddr_in fits in a sockaddr_storage and is written through the cast.
            let sin = unsafe { &mut *(&raw mut storage).cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            (storage, size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(v6) => {
            // SAFETY: a sockaddr_in6 fits in a sockaddr_storage and is written through the cast.
            let sin6 = unsafe { &mut *(&raw mut storage).cast::<libc::sockaddr_in6>() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_addr.s6_addr = v6.ip().octets();
            sin6.sin6_scope_id = v6.scope_id();
            (storage, size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

/// Connect `sock` to `sa` within `timeout` (a plain `connect_timeout` cannot bind a source port first).
fn connect_timeout(
    sock: &TcpStream,
    sa: &SocketAddr,
    src_port: u16,
    timeout: Duration,
) -> std::io::Result<()> {
    sock.set_nonblocking(true)?;
    let (addr, len) = sockaddr(sa);
    // SAFETY: `addr`/`len` describe a valid address of this socket's family.
    let started = unsafe { libc::connect(sock.as_raw_fd(), (&raw const addr).cast(), len) };
    if started < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error);
        }
        let mut pfd = libc::pollfd {
            fd: sock.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: one pollfd for our own socket; the kernel only writes `revents`.
        let ready = unsafe { libc::poll(&mut pfd, 1, millis) };
        if ready < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if ready == 0 {
            // The caller turns a timed-out dial into `WARNING TIMEOUT oprobe osd dial exceeded 2s`.
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("dial {sa} from source port {src_port} timed out"),
            ));
        }
        // A finished connect reports its outcome through SO_ERROR, not through `connect`'s return.
        let mut so_error: i32 = 0;
        let mut size = size_of::<i32>() as libc::socklen_t;
        // SAFETY: SO_ERROR writes one i32 into `so_error`, whose byte length is passed in `size`.
        let r = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut so_error).cast(),
                &mut size,
            )
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if so_error != 0 {
            return Err(std::io::Error::from_raw_os_error(so_error));
        }
    }
    sock.set_nonblocking(false)
}

/// Connect to an OSD within 2 s, from local port `src_port` when set (SO_REUSEADDR: the port may sit in TIME_WAIT of
/// a previous run).
fn dial_osd(sa: &SocketAddr, src_port: Option<u16>) -> std::io::Result<TcpStream> {
    const TIMEOUT: Duration = Duration::from_secs(2);
    let Some(p) = src_port else {
        return TcpStream::connect_timeout(sa, TIMEOUT);
    };
    let domain = match sa {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    // SAFETY: plain socket(2); the fd is owned by `sock` below, which closes it exactly once.
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh socket this function owns and hands to the stream exactly once.
    let sock = unsafe { TcpStream::from_raw_fd(fd) };
    setopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    let local = SocketAddr::new(
        match sa {
            SocketAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        },
        p,
    );
    let (addr, len) = sockaddr(&local);
    // SAFETY: `addr`/`len` are a valid socket address of this socket's family.
    if unsafe { libc::bind(fd, (&raw const addr).cast(), len) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    connect_timeout(&sock, sa, p, TIMEOUT)?;
    Ok(sock)
}

impl std::fmt::Debug for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Probe")
    }
}

impl Drop for Probe {
    /// Keep the process-wide live count exact: a client that ends before the signal is not waited for by the dump.
    fn drop(&mut self) {
        let mut st = dump_state();
        st.live = st.live.saturating_sub(1);
    }
}

/// `mon_host` of the client entity from `conf`: the stock ceph.conf grammar, `[global]` then the entity type
/// section and the entity section. `Err` names the conf when the file does not parse or sets no `mon_host`.
fn conf_mon_host(conf: &str, entity: &str) -> Res<String> {
    cephconf::Conf::load(std::path::Path::new(conf))?
        .entity_value(entity, "mon_host")
        .map(str::to_string)
        .ok_or_else(|| format!("no mon_host in {conf}"))
}

impl Probe {
    /// Connect to the mon, authenticate, fetch the osdmap and the OSD service ticket.
    pub fn connect(opts: Opts) -> Res<Probe> {
        install_signal_handler()?;
        let kr_path = opts
            .keyring
            .clone()
            .unwrap_or_else(|| format!("/etc/ceph/ceph.{}.keyring", opts.entity));
        let text =
            std::fs::read_to_string(&kr_path).map_err(|e| format!("keyring {kr_path}: {e}"))?;
        let kr = Keyring::parse(&text).map_err(|e| format!("keyring parse: {e:?}"))?;
        let key = kr
            .get(&opts.entity)
            .and_then(|e| e.key.clone())
            .ok_or_else(|| format!("no key for {} in {kr_path}", opts.entity))?;
        let mon_host = match &opts.mon {
            Some(mon) => mon.clone(),
            None => conf_mon_host(&opts.conf, &opts.entity)?,
        };
        let wall = denc::types::Time::now_secs();
        let mut cfg = Config::new(&opts.entity, Some(key));
        cfg.mon_host = parse_mon_host(&mon_host)?;
        cfg.wall_origin = Duration::from_secs(wall);
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        // distinct per Probe in one process: the seed makes the msgr2 nonce (same addr+nonce = same client to an OSD)
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        cfg.seed = wall ^ ((std::process::id() as u64) << 20) ^ (seq << 8);
        cfg.hostname = "oprobe".into();
        cfg.modes = modes(&opts.mode);
        let seed = cfg.seed;
        let msgr_cfg = {
            let mut a = EntityAddr::blank();
            a.ty = EntityAddr::TYPE_MSGR2;
            a.nonce = (seed >> 7) as u32 | 1;
            msgr2::Config::new(
                cfg.msgr_name(),
                EntityAddrVec::single(a),
                PolicyTable::uniform(Policy::lossy_client(msgr2::OSD_REQUIRED)),
            )
        };
        let mut mc = MonClient::new(cfg);
        let t0 = Instant::now();
        mc.start(t0.elapsed());
        // counted before the value exists and released in `Drop`: the signal dump waits for exactly the live clients
        dump_state().live += 1;
        let mut p = Probe {
            opts,
            mc,
            t0,
            wall0: wall,
            mon_socks: HashMap::new(),
            mon_out: HashMap::new(),
            table: SessionTable::new(seed ^ 0x5eed),
            msgr_cfg,
            osds: HashMap::new(),
            next_conn: 1000,
            next_tid: 1,
            cmd_replies: HashMap::new(),
            authed: false,
            buf: vec![0u8; 1 << 16],
            log: Vec::new(),
            pg_override: None,
            pending: HashMap::new(),
            sync: None,
            epoch_seen: 0,
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            p.step_until(Some(deadline));
            if p.mc.osdmap().is_some() && p.have_osd_ticket() {
                return Ok(p);
            }
            if Instant::now() > deadline {
                eprintln!(
                    "WARNING TIMEOUT oprobe mon auth/osdmap exceeded 20s (log {:?})",
                    p.log
                );
                return Err(format!(
                    "timeout waiting for mon auth/osdmap (authed={}, map={}, ticket={}); log: {:?}",
                    p.authed,
                    p.mc.osdmap().is_some(),
                    p.have_osd_ticket(),
                    p.log
                ));
            }
        }
    }

    fn now(&self) -> Duration {
        self.t0.elapsed()
    }

    /// Unix wall time with subsecond precision (cephx ticket checks).
    fn wall(&self) -> Duration {
        Duration::from_secs(self.wall0) + self.t0.elapsed()
    }

    fn have_osd_ticket(&self) -> bool {
        let w = self.wall();
        self.mc
            .with_cephx(|c| c.ticket(ENTITY_OSD).is_some_and(|t| t.have_key(w)))
            .unwrap_or(false)
    }

    fn diag(&mut self, s: String) {
        if self.opts.verbose {
            eprintln!("[{:7.3}] {s}", self.now().as_secs_f32());
        }
        self.log.push(s);
    }

    /// The current osdmap.
    pub fn osdmap(&self) -> &osdmap::OsdMap {
        self.mc.osdmap().expect("osdmap present after connect")
    }

    // ------------------------------------------------------------------ I/O pump

    /// One I/O iteration over the mon client and all OSD connections; waits on readiness when idle.
    pub fn step(&mut self) {
        self.step_until(None);
    }

    /// One I/O iteration; when it finds no I/O it waits in `poll(2)` for socket readiness or a timer instead of
    /// sleeping. `deadline` is the caller's own deadline (an op, command or pump end), which this pump cannot see.
    pub fn step_until(&mut self, deadline: Option<Instant>) {
        self.exit_on_signal();
        let now = self.now();
        let mut busy = self.step_mon(now);
        busy |= self.step_osds(now);
        // A queued op whose connection is READY is work for the caller's next phase (`poll` hands it to the OSD after
        // this step): waiting on the sockets here would hold it until a timer, i.e. until its own op timeout.
        if !busy && !self.has_sendable() {
            self.wait_io(deadline);
        }
    }

    /// Is a submitted op still queued while its connection is READY (sent by [`Self::flush_unsent`] in `poll`)?
    fn has_sendable(&self) -> bool {
        self.pending.values().any(|p| {
            !p.sent
                && self
                    .osds
                    .get(&p.osd)
                    .is_some_and(|c| c.ready && c.dead.is_none())
        })
    }

    /// The next deadline the client owns before `deadline`, as absolute instants: the monc timer, every OSD
    /// connection's timer and the per-op timeout of every pending op (`opts.timeout` since its submit).
    fn next_deadline(&self, deadline: Option<Instant>) -> Option<Instant> {
        let timers = self
            .mc
            .next_timer()
            .map(|d| self.t0 + d)
            .into_iter()
            .chain(
                self.osds
                    .values()
                    .filter_map(|c| c.conn.next_timer())
                    .map(|d| self.t0 + d),
            )
            .chain(
                self.pending
                    .values()
                    .map(|p| p.submitted + self.opts.timeout),
            );
        deadline.into_iter().chain(timers).min()
    }

    /// Wait until a socket is readable (writable when output is queued) or the next deadline is due; the caller
    /// loop reads and re-checks everything after a wake.
    fn wait_io(&mut self, deadline: Option<Instant>) {
        let mut fds: Vec<libc::pollfd> = Vec::with_capacity(self.mon_socks.len() + self.osds.len());
        for (id, s) in &self.mon_socks {
            let queued = self.mon_out.get(id).is_some_and(OutQueue::has_queued);
            fds.push(poll_entry(s.as_raw_fd(), queued));
        }
        for c in self.osds.values() {
            if let Some(s) = &c.sock {
                fds.push(poll_entry(s.as_raw_fd(), c.out.has_queued()));
            }
        }
        let timeout = match self.next_deadline(deadline) {
            Some(d) => d.saturating_duration_since(Instant::now()),
            // No socket and no timer: only the caller owns a deadline here, and its loop re-checks after every
            // step. Re-check at least once a second instead of blocking forever; this is an upper bound of one
            // wake per idle second, not a poll interval (readiness and timers still wake at once).
            None => IDLE_WAIT_MAX,
        };
        // A SIGTERM/SIGINT may reach any thread of the process, so a thread blocked here cannot rely on its own
        // EINTR: cap the wait and `step_until` sees the signal flag (and every deadline) at least once a second.
        let timeout = timeout.min(IDLE_WAIT_MAX);
        if let Err(e) = poll_wait(&mut fds, timeout) {
            self.diag(format!("poll: {e}"));
        }
    }

    fn step_mon(&mut self, now: Duration) -> bool {
        let mut busy = false;
        while let Some(c) = self.mc.poll_io() {
            busy = true;
            match c {
                IoCmd::Dial { conn, target } => {
                    // any family (IPv4 or IPv6 mons, adr 0659)
                    let Some(sa) = target.socket_addr() else {
                        self.mc.on_closed(conn, now);
                        continue;
                    };
                    match TcpStream::connect_timeout(&sa, Duration::from_secs(2)) {
                        Ok(s) => match configure_socket(&s) {
                            Ok(()) => {
                                self.mon_socks.insert(conn, s);
                                self.mc.on_connected(conn, now);
                            }
                            Err(e) => {
                                self.diag(format!("mon socket {sa}: {e}"));
                                self.mc.on_closed(conn, now);
                            }
                        },
                        Err(e) => {
                            if e.kind() == std::io::ErrorKind::TimedOut {
                                eprintln!("WARNING TIMEOUT oprobe mon dial exceeded 2s ({sa})");
                            }
                            self.diag(format!("mon dial {sa}: {e}"));
                            self.mc.on_closed(conn, now);
                        }
                    }
                }
                IoCmd::Close { conn } => {
                    self.mon_socks.remove(&conn);
                    self.mon_out.remove(&conn);
                }
            }
        }
        let ids: Vec<u64> = self.mon_socks.keys().copied().collect();
        for id in ids {
            while let Some(s) = self.mon_socks.get_mut(&id) {
                match s.read(&mut self.buf) {
                    Ok(0) => {
                        self.mon_socks.remove(&id);
                        self.mc.on_closed(id, now);
                        break;
                    }
                    Ok(n) => {
                        busy = true;
                        self.mc.on_bytes(id, &self.buf[..n], now);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        self.mon_socks.remove(&id);
                        self.mc.on_closed(id, now);
                        break;
                    }
                }
            }
        }
        for id in self.mc.conn_ids() {
            let fresh = self.mc.poll_output(id);
            let Some(s) = self.mon_socks.get_mut(&id) else {
                continue; // a connection without a socket cannot write; its output is dropped, as before
            };
            if !fresh.is_empty() {
                busy = true;
                self.mon_out.entry(id).or_default().push(fresh);
            }
            let (written, failed) = match self.mon_out.entry(id).or_default().flush(s) {
                Ok(n) => (n, None),
                Err(e) => (0, Some(e)),
            };
            if written > 0 {
                busy = true;
            }
            if let Some(e) = failed {
                self.diag(format!("mon write: {e}"));
                self.mon_socks.remove(&id);
                self.mon_out.remove(&id);
                self.mc.on_closed(id, now);
            }
        }
        if self.mc.next_timer().is_some_and(|d| d <= now) {
            self.mc.on_timer(now);
        }
        while let Some(ev) = self.mc.poll_event() {
            busy = true;
            match ev {
                MonEvent::Authenticated { .. } => {
                    self.authed = true;
                    self.mc.subscribe("osdmap", 0, 0);
                }
                MonEvent::SessionLost(w) => self.diag(format!("mon session lost: {w}")),
                MonEvent::AuthFailed(w) => self.diag(format!("mon auth failed: {w}")),
                MonEvent::CommandReply { tid, r, rs, data } => {
                    self.cmd_replies.insert(tid, (r, rs, data));
                }
                MonEvent::OsdMap { epoch, .. } => self.diag(format!("osdmap epoch {epoch}")),
                MonEvent::Diag(s) => self.diag(format!("monc: {s}")),
                _ => {}
            }
        }
        busy
    }

    fn step_osds(&mut self, now: Duration) -> bool {
        let mut busy = false;
        let ids: Vec<i32> = self.osds.keys().copied().collect();
        for osd in ids {
            let Some(c) = self.osds.get_mut(&osd) else {
                continue;
            };
            // events
            while let Some(ev) = c.conn.poll_event() {
                busy = true;
                match ev {
                    Event::Dial { target } => {
                        let Some(sa) = target.socket_addr() else {
                            c.note_rejection();
                            c.dead = Some("no IP address".into());
                            continue;
                        };
                        match dial_osd(&sa, self.opts.osd_src_port) {
                            Ok(s) => match configure_socket(&s) {
                                Ok(()) => {
                                    c.sock = Some(s);
                                    c.conn.on_connected(now);
                                }
                                Err(e) => {
                                    c.note_transport_loss();
                                    c.dead = Some(format!("socket setup {sa}: {e}"));
                                    c.conn.on_closed(now);
                                }
                            },
                            Err(e) => {
                                if e.kind() == std::io::ErrorKind::TimedOut {
                                    eprintln!("WARNING TIMEOUT oprobe osd dial exceeded 2s ({sa})");
                                }
                                c.note_transport_loss();
                                c.dead = Some(format!("dial {sa}: {e}"));
                                c.conn.on_closed(now);
                            }
                        }
                    }
                    Event::Connected(info) => {
                        c.ready = true;
                        c.features = info.features;
                        c.mode = c.conn.mode();
                    }
                    Event::Message(m) => c.inbox.push_back(m),
                    Event::Fault(r) => {
                        c.note_fault(&r);
                        c.dead = Some(format!("fault: {r:?}"));
                        c.sock = None;
                    }
                    Event::Reset | Event::RemoteReset => {
                        c.note_reset();
                        c.dead = Some("session reset".into());
                    }
                    Event::Closed => {
                        c.dead.get_or_insert_with(|| "closed".into());
                        c.sock = None;
                    }
                    Event::KeepaliveAck { .. }
                    | Event::Handoff { .. }
                    | Event::ReconnectElsewhere { .. }
                    | Event::RdmaPrepare
                    | Event::RdmaOffer { .. }
                    | Event::RdmaAnswer { .. }
                    | Event::PlacementControl(_) => {}
                }
            }
            // read
            while let Some(s) = c.sock.as_mut() {
                match s.read(&mut self.buf) {
                    Ok(0) => {
                        c.note_transport_loss();
                        c.sock = None;
                        c.conn.on_closed(now);
                        c.dead.get_or_insert_with(|| "eof".into());
                        break;
                    }
                    Ok(n) => {
                        busy = true;
                        c.conn.on_bytes(&self.buf[..n], now);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        c.note_transport_loss();
                        c.sock = None;
                        c.conn.on_closed(now);
                        c.dead.get_or_insert_with(|| format!("read: {e}"));
                        break;
                    }
                }
            }
            // write (non-blocking; the remainder stays queued in `out`)
            let fresh = c.conn.poll_output();
            if !fresh.is_empty() {
                busy = true;
                if c.sock.is_some() {
                    c.out.push(fresh);
                }
            }
            if let Some(s) = c.sock.as_mut() {
                match c.out.flush(s) {
                    Ok(0) => {}
                    Ok(_) => busy = true,
                    Err(e) => {
                        c.note_transport_loss();
                        c.sock = None;
                        c.conn.on_closed(now);
                        c.dead.get_or_insert_with(|| format!("write failed: {e}"));
                    }
                }
            }
            if c.conn.next_timer().is_some_and(|d| d <= now) {
                c.conn.on_timer(now);
            }
        }
        busy
    }

    /// Pump for `d`.
    pub fn pump_for(&mut self, d: Duration) {
        let end = Instant::now() + d;
        while Instant::now() < end {
            self.step_until(Some(end));
        }
    }

    // ------------------------------------------------------------------ mon commands

    /// Run a mon command (JSON); returns (result, status string, output).
    pub fn mon_command(&mut self, json: &str) -> Res<(i32, String, Vec<u8>)> {
        let tid = self.mc.send_command(json, Vec::new());
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            self.step_until(Some(end));
            if let Some(r) = self.cmd_replies.remove(&tid) {
                return Ok(r);
            }
            if Instant::now() > end {
                eprintln!("WARNING TIMEOUT oprobe mon command exceeded 30s ({json})");
                return Err(format!("mon command timeout: {json}"));
            }
        }
    }

    /// Wait until the map knows pool `name`; returns its id.
    pub fn wait_pool(&mut self, name: &str, secs: u64) -> Res<i64> {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            self.step_until(Some(end));
            if let Some(id) = self.osdmap().pool_id_by_name(name) {
                return Ok(id);
            }
            if Instant::now() > end {
                eprintln!("WARNING TIMEOUT oprobe wait_pool exceeded {secs}s (pool {name})");
                return Err(format!("pool {name} not in osdmap"));
            }
        }
    }

    /// Wait until the pool is gone from the map.
    pub fn wait_pool_gone(&mut self, name: &str, secs: u64) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            self.step_until(Some(end));
            if self.osdmap().pool_id_by_name(name).is_none() {
                return true;
            }
        }
        eprintln!("WARNING TIMEOUT oprobe wait_pool_gone exceeded {secs}s (pool {name})");
        false
    }

    // ------------------------------------------------------------------ placement

    /// Object -> pg -> up/acting/primary under the current map.
    pub fn locate(&self, t: &Target) -> Res<Placement> {
        if let Some(seed) = self.pg_override {
            let m = self.osdmap();
            let pg = PgT::new(t.pool as u64, seed);
            let mp = m.pg_to_up_acting(pg);
            return Ok(Placement {
                epoch: m.epoch,
                raw_pg: pg,
                pg,
                up: mp.up,
                acting: mp.acting,
                primary: mp.acting_primary,
            });
        }
        let m = self.osdmap();
        let raw = m
            .object_to_raw_pg(t.pool, &t.oid, &t.key, &t.nspace, -1)
            .map_err(|e| format!("pool {}: {e:?}", t.pool))?;
        let pg = m
            .object_to_pg(t.pool, &t.oid, &t.key, &t.nspace, -1)
            .map_err(|e| format!("{e:?}"))?;
        let mp = m.pg_to_up_acting(pg);
        Ok(Placement {
            epoch: m.epoch,
            raw_pg: raw,
            pg,
            up: mp.up,
            acting: mp.acting,
            primary: mp.acting_primary,
        })
    }

    // ------------------------------------------------------------------ OSD connections

    /// Create the connection object for `osd` when it is missing or dead (no I/O wait); the pump drives the dial.
    fn start_conn(&mut self, osd: i32) -> Res<()> {
        if let Some(c) = self.osds.get(&osd) {
            if c.dead.is_none() {
                return Ok(());
            }
            self.osds.remove(&osd);
        }
        let addrs = self
            .osdmap()
            .client_addrs
            .get(osd as usize)
            .cloned()
            .filter(|a| !a.0.is_empty())
            .ok_or_else(|| format!("osd.{osd} has no address in the map"))?;
        let target = *addrs
            .v2()
            .ok_or_else(|| format!("osd.{osd} has no v2 address"))?;
        let w = self.wall();
        #[cfg(feature = "native-read")]
        let handler = {
            let (gid, ticket) = self
                .mc
                .with_cephx(|c| {
                    let ticket = c.ticket(ENTITY_OSD)?;
                    ticket.have_key(w).then(|| (c.global_id(), ticket.clone()))
                })
                .flatten()
                .ok_or("no valid OSD ticket")?;
            let mode = match self.opts.mode.as_str() {
                "crc" => rustyrados::MessengerMode::Crc,
                "secure" => rustyrados::MessengerMode::Secure,
                "auto" => rustyrados::MessengerMode::PreferSecure,
                _ => return Err("invalid native OSD messenger mode".into()),
            };
            rustyrados::OsdAuth::new(gid, ticket, mode)
                .map_err(|e| format!("native OSD auth: {e:?}"))?
        };
        #[cfg(not(feature = "native-read"))]
        let (gid, ticket, key) = self
            .mc
            .with_cephx(|c| {
                let t = c.ticket(ENTITY_OSD)?;
                t.have_key(w)
                    .then(|| (c.global_id(), t.blob().clone(), t.session_key().cloned()))
            })
            .flatten()
            .ok_or("no valid OSD ticket")?;
        #[cfg(not(feature = "native-read"))]
        let key = key.ok_or("no ticket session key")?;
        #[cfg(not(feature = "native-read"))]
        let handler = OsdAuth {
            gid,
            ticket,
            key,
            modes: modes(&self.opts.mode),
            auth: None,
        };
        let id = self.next_conn;
        self.next_conn += 1;
        let conn = Connection::client(
            id,
            self.msgr_cfg.clone(),
            self.table.clone(),
            Box::new(handler),
            EntityName::OSD,
            addrs,
            target,
        );
        self.osds.insert(
            osd,
            OsdConn {
                conn,
                sock: None,
                ready: false,
                features: 0,
                mode: 0,
                dead: None,
                #[cfg(feature = "native-read")]
                failure: None,
                inbox: VecDeque::new(),
                out: OutQueue::default(),
            },
        );
        Ok(())
    }

    /// [`start_conn`](Self::start_conn) plus a blocking, loud wait (10 s) for the connection to become READY.
    fn ensure_conn(&mut self, osd: i32) -> Res<()> {
        self.start_conn(osd)?;
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            self.step_until(Some(end));
            let c = self.osds.get(&osd).ok_or("connection vanished")?;
            if c.ready {
                return Ok(());
            }
            if let Some(d) = &c.dead {
                return Err(format!("osd.{osd} connect failed: {d}"));
            }
            if Instant::now() > end {
                eprintln!("WARNING TIMEOUT oprobe osd connect exceeded 10s (osd.{osd})");
                return Err(format!("osd.{osd} connect timeout"));
            }
        }
    }

    /// Negotiated connection mode name to osd (after a connection exists).
    pub fn conn_mode(&self, osd: i32) -> Option<&'static str> {
        self.osds.get(&osd).map(|c| match c.mode {
            CON_MODE_SECURE => "secure",
            CON_MODE_CRC => "crc",
            _ => "?",
        })
    }

    /// Negotiated modes of established OSD connections, for benchmark manifests.
    pub fn connection_modes(&self) -> std::collections::BTreeMap<i32, &'static str> {
        self.osds
            .keys()
            .map(|&osd| (osd, self.conn_mode(osd).unwrap_or("?")))
            .collect()
    }

    fn send(&mut self, osd: i32, m: &ClientMsg, tid: u64) -> Res<()> {
        let c = self.osds.get_mut(&osd).ok_or("no connection")?;
        let (t, v, compat, segs) = m.encode(c.features).map_err(|e| e.to_string())?;
        let msg = msgr2::Message {
            msg_type: t,
            tid,
            version: v,
            compat_version: compat,
            front: segs.front,
            middle: segs.middle,
            data: segs.data,
            ..Default::default()
        };
        if let Some(e) = frame_limit_error(&msg, c.conn.limits()) {
            return Err(e);
        }
        if c.conn.send_message(msg) {
            Ok(())
        } else {
            Err("connection closed".into())
        }
    }

    // ------------------------------------------------------------------ ops

    /// Build the MOSDOp for `msg` against placement `pl` (hash/pgid from the placement).
    pub fn build_op(
        &self,
        t: &Target,
        msg: &ScriptMsg,
        pl: &Placement,
        attempt: u32,
        features: u64,
    ) -> MOSDOp {
        let has_wr = msg.ops.iter().any(|o| o.op & op::MODE_WR != 0);
        let has_rd = msg.ops.iter().any(|o| o.op & op::MODE_RD != 0);
        let mut fl = flag::ONDISK | flag::KNOWN_REDIR | msg.flags;
        if has_wr {
            fl |= flag::WRITE;
        }
        if has_rd {
            fl |= flag::READ;
        }
        if attempt > 0 {
            fl |= flag::RETRY;
        }
        MOSDOp {
            pgid: SpgT {
                pgid: pl.pg,
                shard: ShardId::NO_SHARD,
            },
            hash: pl.raw_pg.seed,
            osdmap_epoch: pl.epoch,
            flags: fl,
            oloc: ObjectLocator {
                pool: t.pool,
                key: t.key.clone(),
                nspace: t.nspace.clone(),
                hash: -1,
            },
            oid: t.oid.clone(),
            ops: msg.ops.clone(),
            snapid: msg.snapid,
            snap_seq: msg.snap_seq,
            snaps: msg.snaps.as_slice().into(),
            retry_attempt: attempt as i32,
            mtime: Time::now().to_wire(),
            features,
            reassert_version: Eversion::default(),
            ..Default::default()
        }
    }

    /// Pump until the map is newer than `epoch`; `false` (with the loud timeout line) once `opts.timeout` has passed
    /// since `since`.
    fn await_newer_map(&mut self, epoch: u32, since: Instant) -> bool {
        while self.osdmap().epoch <= epoch {
            if since.elapsed() > self.opts.timeout {
                eprintln!(
                    "{}",
                    op_timeout_warning(self.opts.timeout, "no primary in current map")
                );
                return false;
            }
            self.step_until(Some(since + self.opts.timeout));
        }
        true
    }

    /// Execute one compound message. With `force_osd` there is exactly one attempt (no remap, no
    /// EAGAIN retry); otherwise the op follows the acting primary and is resent on EAGAIN, timeouts,
    /// connection loss and map changes. A resend caused by an UNBLOCK does not count against
    /// `MAX_ATTEMPTS` (stock Objecter has no cap for it); ONE overall deadline, set at the first send,
    /// bounds the op and ends it with the timeout result. The op is in flight for the pending dump for
    /// the whole call.
    pub fn exec(&mut self, t: &Target, msg: &ScriptMsg) -> Res<OpOutcome> {
        self.sync = Some(SyncOp {
            tid: self.next_tid,
            target: t.clone(),
            osd: HOMELESS,
            sends: 0,
            last_send: None,
            sent: false,
            submitted: Instant::now(),
        });
        let out = self.exec_tracked(t, msg);
        self.sync = None;
        out
    }

    /// [`exec`](Self::exec) with the in-flight record already registered.
    fn exec_tracked(&mut self, t: &Target, msg: &ScriptMsg) -> Res<OpOutcome> {
        let forced = t.force_osd.is_some();
        let max_attempts = if forced { 1 } else { MAX_ATTEMPTS };
        let mut notes = Notes::default();
        let mut attempt = 0u32;
        // resends caused by an OSD backoff UNBLOCK; the cap does not count them
        let mut unblock_resends = 0u32;
        let homeless_since = Instant::now();
        // the op's ONE overall deadline, set at its first send
        let mut overall_deadline: Option<Instant> = None;
        loop {
            let pl = self.locate(t)?;
            let osd = t.force_osd.unwrap_or(pl.primary);
            if let Some(s) = self.sync.as_mut() {
                s.osd = osd;
                s.sent = false;
            }
            let fin =
                |reply: Option<MOSDOpReply>, note: String, notes: &Notes, req_ops| OpOutcome {
                    reply,
                    note: notes.text(&note),
                    osd,
                    attempts: attempt + 1,
                    placement: pl.clone(),
                    req_ops,
                };
            if osd < 0 {
                // homeless: wait for a newer map until the op timeout (no attempt consumed); a forced op fails at once
                if !forced && self.await_newer_map(pl.epoch, homeless_since) {
                    continue;
                }
                if !forced {
                    self.dump_pending("op-timeout");
                }
                return Ok(fin(
                    None,
                    "no primary in current map".into(),
                    &notes,
                    msg.ops.clone(),
                ));
            }
            if let Err(e) = self.ensure_conn(osd) {
                if attempt - unblock_resends + 1 >= max_attempts {
                    return Ok(fin(None, e, &notes, msg.ops.clone()));
                }
                notes.push(e);
                self.pump_for(Duration::from_millis(500));
                attempt += 1;
                continue;
            }
            let feats = self.osds[&osd].features;
            let req = self.build_op(t, msg, &pl, attempt, feats);
            let req_ops = req.ops.clone();
            let tid = self.next_tid;
            self.next_tid += 1;
            self.send(osd, &ClientMsg::Op(req), tid)?;
            let now = Instant::now();
            if let Some(s) = self.sync.as_mut() {
                s.tid = tid;
                s.sends += 1;
                s.last_send = Some(now);
                s.sent = true;
            }
            let overall = *overall_deadline.get_or_insert(now + self.opts.timeout);
            let deadline = attempt_deadline(now, self.opts.timeout, overall, unblock_resends > 0);
            let mut resend: Option<String> = None;
            let mut got: Option<MOSDOpReply> = None;
            while resend.is_none() && got.is_none() {
                self.step_until(Some(deadline));
                let Some(c) = self.osds.get_mut(&osd) else {
                    resend = Some("connection lost".into());
                    break;
                };
                if let Some(d) = &c.dead {
                    resend = Some(format!("connection lost: {d}"));
                    break;
                }
                let mut acks: Vec<MOSDBackoff> = Vec::new();
                while let Some(inc) = c.inbox.pop_front() {
                    let hdr = inc.header;
                    let segs = segments(inc);
                    match opwire::decode_client(hdr.msg_type, hdr.version, &segs) {
                        Ok(ClientMsg::OpReply(r)) if hdr.tid == tid => {
                            if r.retry_attempt != attempt as i32 && r.retry_attempt != -1 {
                                notes.push(format!("stale reply retry={}", r.retry_attempt));
                            } else {
                                got = Some(r);
                            }
                        }
                        Ok(ClientMsg::Backoff(b)) => {
                            notes.push(format!("backoff op={} id={}", b.op, b.id));
                            if b.op == backoff::BLOCK {
                                acks.push(b);
                            } else if b.op == backoff::UNBLOCK
                                && unblock_covers(&b, t, msg.snapid, &pl)
                            {
                                resend = Some("unblock".into());
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            notes.push(format!("undecodable msg type {} : {e}", hdr.msg_type))
                        }
                    }
                    if hdr.msg_type == messages::ty::OSD_MAP {
                        notes.push("osd sent MOSDMap".into());
                    }
                }
                for mut b in acks {
                    b.op = backoff::ACK_BLOCK;
                    let _ = self.send(osd, &ClientMsg::Backoff(b), 0);
                }
                if got.is_none() && resend.is_none() && Instant::now() > deadline {
                    eprintln!(
                        "{}",
                        op_timeout_warning(
                            self.opts.timeout,
                            &format!("osd.{osd} forced {forced}")
                        )
                    );
                    if forced {
                        self.dump_pending("op-timeout");
                        return Ok(fin(None, "timeout (no reply)".into(), &notes, req_ops));
                    }
                    resend = Some("timeout".into());
                }
            }
            if let Some(r) = got {
                let eagain = r.result == -opwire::errno::EAGAIN;
                if eagain
                    && !forced
                    && msg.flags & flag::FAIL_ON_EAGAIN == 0
                    && attempt - unblock_resends + 1 < max_attempts
                {
                    notes.push(format!("EAGAIN from osd.{osd} (epoch {})", r.osdmap_epoch));
                    self.pump_for(Duration::from_millis(500));
                    attempt += 1;
                    continue;
                }
                return Ok(fin(Some(r), String::new(), &notes, req_ops));
            }
            let why = resend.unwrap_or_default();
            // an UNBLOCK resend is uncapped, like stock Objecter; the cap covers every other reason. A forced op keeps
            // its single attempt (no resend loop to the one OSD the caller pinned).
            let capped = forced || why != "unblock";
            // An UNBLOCK resend is uncapped, so the op's ONE overall deadline ends it: an OSD that keeps sending
            // BLOCK/UNBLOCK would otherwise resend it forever. The attempt timeout above already printed its line.
            if overall_deadline_due(Instant::now(), overall, capped, unblock_resends) {
                if why != "timeout" {
                    eprintln!(
                        "{}",
                        op_timeout_warning(
                            self.opts.timeout,
                            &format!("osd.{osd} forced {forced}")
                        )
                    );
                }
                self.dump_pending("op-timeout");
                return Ok(fin(None, "timeout (no reply)".into(), &notes, req_ops));
            }
            if (capped && attempt - unblock_resends + 1 >= max_attempts)
                || (!self.opts.resend_lost && capped)
            {
                // a sync op that gives up on its timeout writes the in-flight state to the dump first
                if why == "timeout" {
                    self.dump_pending("op-timeout");
                }
                return Ok(fin(None, why, &notes, req_ops));
            }
            notes.push(format!("resend ({why})"));
            self.pump_for(Duration::from_millis(300));
            attempt += 1;
            if !capped {
                unblock_resends += 1;
            }
        }
    }
}

fn modes(s: &str) -> Vec<u32> {
    match s {
        "crc" => vec![CON_MODE_CRC],
        "secure" => vec![CON_MODE_SECURE],
        _ => vec![CON_MODE_CRC, CON_MODE_SECURE],
    }
}

// ---------------------------------------------------------------------- pipelined ops

/// An op in flight (pipelined API).
#[derive(Debug)]
struct Pending {
    /// Target OSD; [`HOMELESS`] = the current map has no primary for the op (parked, unsent).
    osd: i32,
    target: Target,
    msg: ScriptMsg,
    attempt: u32,
    /// Resends caused by an OSD backoff UNBLOCK: the cap does not count them, like stock Objecter.
    unblock_resends: u32,
    tag: u64,
    submitted: Instant,
    /// The request reached the messenger; `false` = waiting for a connection that is still being established.
    sent: bool,
    /// osdmap epoch of the last resend caused by a lost connection: a second loss in the same epoch parks the op
    /// instead of redialing a peer the map still shows as up.
    lost_epoch: Option<u32>,
    /// Sends so far, the first send included (read by the pending dump only).
    sends: u32,
    /// Time of the last send (`None` = never sent); the pending dump reports its age.
    last_send: Option<Instant>,
}

/// The synchronous op [`Probe::exec`] is running, for the pending dump: `exec` keeps it in local variables, not in
/// `pending`, so without this record a dump during a synchronous op would show nothing.
#[derive(Debug)]
struct SyncOp {
    /// Wire tid of the current send.
    tid: u64,
    target: Target,
    /// Current target OSD; [`HOMELESS`] = the current map has no primary for the op (parked, unsent).
    osd: i32,
    /// Sends so far, the first send included.
    sends: u32,
    /// Time of the last send (`None` = never sent).
    last_send: Option<Instant>,
    /// The request reached the messenger; `false` = waiting for a connection or a map.
    sent: bool,
    submitted: Instant,
}

/// `Pending::osd` of an op whose target has no primary in the current map.
const HOMELESS: i32 = -1;

/// What a resend does with an op it cannot re-place or redial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResendFailure {
    /// Complete the op with the error (EAGAIN, backoff UNBLOCK, a moved primary).
    Complete,
    /// Park the op (`HOMELESS`, unsent, no attempt consumed) until a newer map gives it a primary; only the per-op
    /// timeout ends it. A lost connection uses this: the peer is gone, not the op.
    Park,
}

/// What a lost connection leaves to do with the op.
#[derive(Debug, PartialEq, Eq)]
enum LossStep {
    /// Resend it: the first loss, or one under a newer osdmap epoch.
    Resend,
    /// Parked: the same epoch lost this op's connection twice.
    Parked,
}

/// What one resend leaves behind.
#[derive(Debug, PartialEq, Eq)]
enum ResendStep {
    /// Re-targeted, unsent, attempt counted: the pump dials and sends it.
    Resent,
    /// Parked; a newer map resends it.
    Parked,
    /// The capped resends (UNBLOCK resends excluded) reached `MAX_ATTEMPTS`.
    Exhausted,
    /// Terminal: the op completes with this error.
    Failed(String),
}

impl Pending {
    /// Follow the placement: `primary < 0` parks the op (homeless, unsent, no attempt consumed) until a newer map
    /// gives it a primary; otherwise the op is re-targeted unsent. Returns whether a connection to the new primary
    /// is needed.
    fn retarget(&mut self, primary: i32) -> bool {
        self.sent = false;
        if primary < 0 {
            self.osd = HOMELESS;
            return false;
        }
        self.osd = primary;
        true
    }

    /// The map moved the op's primary (a parked op moves as soon as it has one).
    fn moved_to(&self, primary: i32) -> bool {
        primary != self.osd
    }

    /// `timeout` has passed since submit (parked ops time out like any other).
    fn expired(&self, now: Instant, timeout: Duration) -> bool {
        now.duration_since(self.submitted) > timeout
    }

    /// The op's connection was lost under osdmap `epoch`. The first loss, or one under a newer epoch, resends it; a
    /// second loss under the same epoch parks it (`HOMELESS`, unsent, no attempt consumed), because the map still
    /// shows that peer as up, so a redial would fail again. A newer map resends a parked op.
    fn on_connection_loss(&mut self, epoch: u32) -> LossStep {
        if self.lost_epoch == Some(epoch) {
            self.retarget(HOMELESS);
            return LossStep::Parked;
        }
        self.lost_epoch = Some(epoch);
        LossStep::Resend
    }

    /// One resend step: `primary` is the current placement (`Err` = the map lookup failed) and `redial` starts the
    /// connection to the new primary. `capped` = this resend counts against `MAX_ATTEMPTS`; an UNBLOCK resend passes
    /// `false` and is never exhausted, like stock Objecter. No primary parks the op without consuming an attempt. A
    /// failed redial is terminal under [`ResendFailure::Complete`] and parks the op under [`ResendFailure::Park`].
    fn resend(
        &mut self,
        primary: Res<i32>,
        redial: impl FnOnce(i32) -> Res<()>,
        on_failure: ResendFailure,
        capped: bool,
    ) -> ResendStep {
        let primary = match primary {
            Ok(primary) => primary,
            Err(e) => return self.resend_failed(e, on_failure),
        };
        if !self.retarget(primary) {
            return ResendStep::Parked;
        }
        let attempt = self.attempt + 1;
        if let Err(e) = redial(self.osd) {
            return self.resend_failed(e, on_failure);
        }
        self.attempt = attempt;
        if !capped {
            self.unblock_resends += 1;
        }
        if self.attempt - self.unblock_resends > MAX_ATTEMPTS {
            return ResendStep::Exhausted;
        }
        ResendStep::Resent
    }

    /// A resend that could not re-place or redial the op.
    fn resend_failed(&mut self, e: String, on_failure: ResendFailure) -> ResendStep {
        if on_failure == ResendFailure::Complete {
            return ResendStep::Failed(e);
        }
        self.retarget(HOMELESS); // homeless, unsent, no attempt consumed
        ResendStep::Parked
    }
}

/// The loud timeout line of an op (`what` = context).
fn op_timeout_warning(timeout: Duration, what: &str) -> String {
    format!(
        "WARNING TIMEOUT oprobe osd op exceeded {}s ({what})",
        timeout.as_secs_f64()
    )
}

/// One op still in flight, as `--pending-dump` shows it: the TSV columns only, no client state (pure, unit-tested).
#[derive(Debug)]
struct PendingLine {
    /// Wire tid of the op (the OSD op id of its last send).
    tid: u64,
    /// Current target OSD; [`HOMELESS`] (`-1`) = the map has no primary for the op.
    osd: i32,
    /// `(pool, seed)` of the op's current placement (`None` = no placement in the map).
    pg: Option<(u64, u32)>,
    /// Object name the op targets.
    oid: Vec<u8>,
    /// Sends so far, the first send included.
    sends: u32,
    /// Milliseconds since the last send (`None` = never sent).
    last_send_age_ms: Option<u64>,
    /// Short state word, see [`pending_state`].
    state: &'static str,
}

/// Short state word of an op in flight: `homeless` (no primary in the map), `queued` (unsent, the connection is not
/// READY yet) or `sent` (handed to the messenger, waiting for the reply).
fn pending_state(osd: i32, sent: bool) -> &'static str {
    if osd < 0 {
        "homeless"
    } else if !sent {
        "queued"
    } else {
        "sent"
    }
}

/// Header of a `--pending-dump` file: reason, op count and oldest op age, then the column names. Both lines start
/// with `#`, so `grep -v '^#'` leaves exactly the TSV lines.
fn pending_header(reason: &str, n: usize, oldest_age_ms: u64) -> String {
    format!(
        "# oprobe pending dump reason={reason} n={n} oldest_age_ms={oldest_age_ms}\n\
         # tid\tosd\tpg\toid\tattempts\tlast_send_age_ms\tbackoff_id\tbackoff_begin\tbackoff_end\tstate\n"
    )
}

/// One `--pending-dump` TSV line. The client keeps no per-op backoff record (a BLOCK is only acknowledged), so the
/// three backoff columns are always `-`; `osd` and `last_send_age_ms` are `-1` without a primary / without a send.
fn pending_line(l: &PendingLine) -> String {
    let pg = match l.pg {
        Some((pool, seed)) => format!("{pool}.{seed:x}"),
        None => "-".to_string(),
    };
    let age = match l.last_send_age_ms {
        Some(ms) => ms.to_string(),
        None => "-1".to_string(),
    };
    // a tab or newline in an object name must not break the columns
    let oid = String::from_utf8_lossy(&l.oid).replace(['\t', '\n'], " ");
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t-\t-\t-\t{}",
        l.tid, l.osd, pg, oid, l.sends, age, l.state
    )
}

/// TSV body of a dump: one [`pending_line`] per op, no header (the header is added over all clients when written).
fn dump_body(lines: &[PendingLine]) -> String {
    let mut s = String::new();
    for l in lines {
        s.push_str(&pending_line(l));
        s.push('\n');
    }
    s
}

/// A finished pipelined op.
#[derive(Debug)]
pub struct Done {
    /// Caller's tag from `submit`.
    pub tag: u64,
    /// Wire tid of the last send (0 = synthetic completion); with [`Probe::client_gid`] it names the op in the OSD op traces.
    pub tid: u64,
    /// `None` = no reply; see `err`.
    pub reply: Option<MOSDOpReply>,
    /// Failure text when there is no reply: `timeout` (the only way a parked op ends), `too many resends (...)` or
    /// `resend (...): ...`.
    pub err: String,
    pub submitted: Instant,
    pub finished: Instant,
}

/// The ops in flight as dump lines, by tid: the pipelined ops plus the synchronous op `exec` is running, which lives
/// outside `pending`. `place` maps a target to its `(pool, seed)` in the current map (`None` = no placement).
fn pending_dump_lines(
    pending: &HashMap<u64, Pending>,
    sync: Option<&SyncOp>,
    place: impl Fn(&Target) -> Option<(u64, u32)>,
    now: Instant,
) -> Vec<PendingLine> {
    let line =
        |tid: u64, target: &Target, osd: i32, sends: u32, last_send: Option<Instant>, sent| {
            PendingLine {
                tid,
                osd,
                pg: place(target),
                oid: target.oid.clone(),
                sends,
                last_send_age_ms: last_send
                    .map(|t| now.saturating_duration_since(t).as_millis() as u64),
                state: pending_state(osd, sent),
            }
        };
    let mut v: Vec<PendingLine> = pending
        .iter()
        .map(|(&tid, p)| line(tid, &p.target, p.osd, p.sends, p.last_send, p.sent))
        .collect();
    v.extend(sync.map(|s| line(s.tid, &s.target, s.osd, s.sends, s.last_send, s.sent)));
    v.sort_unstable_by_key(|l| l.tid);
    v
}

impl Probe {
    /// Number of pipelined ops in flight.
    pub fn in_flight(&self) -> usize {
        self.pending.len()
    }

    /// The ops still in flight as dump lines, by tid: the pipelined ops and the synchronous op `exec` is running. The
    /// placement is read from the current map only when it is present (a dump during `connect` has no ops at all, so
    /// "no placement" never hides a real one).
    fn pending_lines(&self, now: Instant) -> Vec<PendingLine> {
        pending_dump_lines(
            &self.pending,
            self.sync.as_ref(),
            |t| {
                self.mc
                    .osdmap()
                    .and_then(|_| self.locate(t).ok())
                    .map(|pl| (pl.pg.pool, pl.pg.seed))
            },
            now,
        )
    }

    /// Age of the oldest op in flight, the synchronous one included (0 = none in flight).
    fn oldest_age_ms(&self, now: Instant) -> u64 {
        self.pending
            .values()
            .map(|p| p.submitted)
            .chain(self.sync.as_ref().map(|s| s.submitted))
            .map(|t| now.saturating_duration_since(t).as_millis() as u64)
            .max()
            .unwrap_or(0)
    }

    /// Dump the ops still in flight for `reason` (`op-timeout`, `deadline`): write `--pending-dump` and the stderr
    /// summary. Without a file it does nothing, so the run's other output stays as it was. One client only: a signal
    /// dump collects every client of the process (see [`Self::exit_on_signal`]).
    pub(crate) fn dump_pending(&self, reason: &str) {
        let Some(path) = self.opts.pending_dump.as_deref() else {
            return;
        };
        let now = Instant::now();
        let lines = self.pending_lines(now);
        let (text, n, oldest_ms) =
            combined_dump(reason, &[(dump_body(&lines), self.oldest_age_ms(now))]);
        if let Err(e) = std::fs::write(path, &text) {
            eprintln!("oprobe: pending dump {path}: {e}");
        }
        eprintln!("oprobe pending: {n} op(s) at exit, oldest age {oldest_ms}ms (dump {path})");
    }

    /// End the process when `SIGTERM`/`SIGINT` arrived. Every client of the process adds its ops to the shared
    /// dump; the client whose arrival completes the live set (or whose bounded wait for the others ran out) writes
    /// the file and the stderr summary, then exits with the signal's code, while every other client parks. One
    /// relaxed atomic load per pump iteration, nothing else.
    fn exit_on_signal(&self) {
        let Some((reason, code)) = signal_reason(SIGNAL.load(Ordering::Relaxed)) else {
            return;
        };
        let now = Instant::now();
        let part = (dump_body(&self.pending_lines(now)), self.oldest_age_ms(now));
        let (live, arrived) = {
            let mut st = dump_state();
            st.parts.push(part);
            st.arrived += 1;
            (st.live, st.arrived)
        };
        if arrived < live {
            // the other clients are still on their way: wait for them, but never hang the process
            let deadline = Instant::now() + DUMP_WAIT;
            loop {
                let (arrived_now, live_now) = {
                    let st = dump_state();
                    (st.arrived, st.live)
                };
                if arrived_now >= live_now {
                    break;
                }
                if Instant::now() >= deadline {
                    eprintln!(
                        "WARNING TIMEOUT pending-dump {arrived_now} of {live_now} clients arrived in {}s ({reason})",
                        DUMP_WAIT.as_secs()
                    );
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let taken = {
            let mut st = dump_state();
            if st.written {
                None
            } else {
                st.written = true;
                Some(combined_dump(reason, &st.parts))
            }
        };
        let Some((text, n, oldest_ms)) = taken else {
            park_client()
        };
        let path = self.opts.pending_dump.as_deref();
        match path {
            Some(path) => {
                // a failed write is reported and does not change the exit code
                if let Err(e) = std::fs::write(path, &text) {
                    eprintln!("oprobe: pending dump {path}: {e}");
                }
            }
            None => {
                for l in text.lines().filter(|l| !l.starts_with('#')).take(10) {
                    eprintln!("{l}");
                }
            }
        }
        eprintln!(
            "oprobe pending: {n} op(s) at exit, oldest age {oldest_ms}ms (dump {})",
            path.unwrap_or("no --pending-dump")
        );
        std::process::exit(code);
    }

    /// Global id the monitors assigned to this client (0 until authenticated): the client number of its op request ids.
    pub fn client_gid(&self) -> u64 {
        self.mc.global_id()
    }

    /// Send `msg` to the acting primary without waiting (tag is returned in the `Done`). Resends on
    /// EAGAIN, backoff UNBLOCK and primary change; a lost connection resends the op to the current
    /// primary, and an op that has no primary or whose redial fails is parked, not failed (see
    /// [`poll`](Self::poll)). An op whose target has no primary in the current map stays pending
    /// (homeless) and is sent once a newer map gives it one; only the per-op timeout (`opts.timeout`
    /// since submit) ends a parked op. A connection that is still being established queues the op:
    /// [`poll`](Self::poll) sends it once the OSD is READY, so one slow/dead OSD never stalls the in-flight ops of the
    /// other connections.
    pub fn submit(&mut self, target: Target, msg: ScriptMsg, tag: u64) -> Res<()> {
        let submitted = Instant::now();
        let pl = self.locate(&target)?;
        let mut p = Pending {
            osd: HOMELESS,
            target,
            msg,
            attempt: 0,
            unblock_resends: 0,
            tag,
            submitted,
            sent: false,
            lost_epoch: None,
            sends: 0,
            last_send: None,
        };
        if p.retarget(pl.primary) {
            self.start_conn(pl.primary)?;
        }
        let tid = self.next_tid;
        self.next_tid += 1;
        self.pending.insert(tid, p);
        Ok(())
    }

    fn send_pending(&mut self, tid: u64, pl: &Placement) -> Res<()> {
        let (osd, req) = {
            let p = self.pending.get(&tid).ok_or("no pending op")?;
            let feats = self.osds.get(&p.osd).ok_or("no connection")?.features;
            (
                p.osd,
                self.build_op(&p.target, &p.msg, pl, p.attempt, feats),
            )
        };
        self.send(osd, &ClientMsg::Op(req), tid)
    }

    /// Hand every queued (not yet sent) op to its OSD once the connection is READY. Never waits: a connection that is
    /// still being established leaves the op queued, a dead one is resent by the lost-connection phase.
    fn flush_unsent(&mut self, out: &mut Vec<Done>) {
        let tids: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, p)| !p.sent)
            .map(|(t, _)| *t)
            .collect();
        for tid in tids {
            let Some(p) = self.pending.get(&tid) else {
                continue;
            };
            let (osd, target) = (p.osd, p.target.clone());
            if !self
                .osds
                .get(&osd)
                .is_some_and(|c| c.ready && c.dead.is_none())
            {
                continue;
            }
            let pl = match self.locate(&target) {
                Ok(pl) if pl.primary == osd => pl,
                Ok(_) => continue, // the epoch phase re-places the op
                Err(e) => {
                    if let Some(p) = self.pending.remove(&tid) {
                        out.push(Done {
                            tag: p.tag,
                            tid,
                            reply: None,
                            err: e,
                            submitted: p.submitted,
                            finished: Instant::now(),
                        });
                    }
                    continue;
                }
            };
            match self.send_pending(tid, &pl) {
                Ok(()) => {
                    if let Some(p) = self.pending.get_mut(&tid) {
                        p.sent = true;
                        p.sends += 1;
                        p.last_send = Some(Instant::now());
                    }
                }
                Err(e) => {
                    if let Some(p) = self.pending.remove(&tid) {
                        out.push(Done {
                            tag: p.tag,
                            tid,
                            reply: None,
                            err: format!("send: {e}"),
                            submitted: p.submitted,
                            finished: Instant::now(),
                        });
                    }
                }
            }
        }
    }

    /// Re-place and resend a pending op (new attempt); no primary parks it (homeless). A failed redial is terminal
    /// under [`ResendFailure::Complete`] and parks the op under [`ResendFailure::Park`]. An UNBLOCK resend does not
    /// count against `MAX_ATTEMPTS`; every other reason does.
    fn resend_pending(
        &mut self,
        tid: u64,
        why: &str,
        on_failure: ResendFailure,
        out: &mut Vec<Done>,
    ) {
        let Some(mut p) = self.pending.remove(&tid) else {
            return;
        };
        let primary = self.locate(&p.target).map(|pl| pl.primary);
        let step = p.resend(
            primary,
            |osd| self.start_conn(osd),
            on_failure,
            why != "unblock",
        );
        match step {
            ResendStep::Resent | ResendStep::Parked => {
                self.pending.insert(tid, p);
            }
            ResendStep::Exhausted => out.push(Done {
                tag: p.tag,
                tid,
                reply: None,
                err: format!("too many resends ({why})"),
                submitted: p.submitted,
                finished: Instant::now(),
            }),
            ResendStep::Failed(e) => out.push(Done {
                tag: p.tag,
                tid,
                reply: None,
                err: format!("resend ({why}): {e}"),
                submitted: p.submitted,
                finished: Instant::now(),
            }),
        }
    }

    /// Pump I/O once and return the ops finished meanwhile.
    ///
    /// A dead connection is dropped and its pending ops are resent to the current primary. A second connection loss
    /// under the same osdmap epoch parks the op (`HOMELESS`, unsent, no attempt consumed) instead of redialing a peer
    /// the map still shows as up; a loss under a newer epoch resends it again. `MAX_ATTEMPTS` bounds the capped resends
    /// (timeouts, connection losses, EAGAIN, a moved primary); a resend caused by an OSD backoff UNBLOCK is uncapped,
    /// like stock Objecter. An op with no primary, or whose redial fails because the OSD left the map, is parked the
    /// same way and is resent once a newer osdmap gives it a primary. Only the per-op timeout (`opts.timeout` since
    /// submit) ends a parked or UNBLOCK-resent op, with the loud `WARNING TIMEOUT` line.
    pub fn poll(&mut self) -> Vec<Done> {
        self.step();
        let mut out: Vec<Done> = Vec::new();
        self.flush_unsent(&mut out);
        let mut resend: BTreeMap<u64, &'static str> = BTreeMap::new();
        let osds: Vec<i32> = self.osds.keys().copied().collect();
        for osd in osds {
            let Some(c) = self.osds.get_mut(&osd) else {
                continue;
            };
            let mut acks: Vec<MOSDBackoff> = Vec::new();
            let mut unblocks: Vec<MOSDBackoff> = Vec::new();
            while let Some(inc) = c.inbox.pop_front() {
                let hdr = inc.header;
                let segs = segments(inc);
                match opwire::decode_client(hdr.msg_type, hdr.version, &segs) {
                    Ok(ClientMsg::OpReply(r)) => {
                        let tid = hdr.tid;
                        let Some(p) = self.pending.get(&tid) else {
                            continue; // late reply of a timed-out / resent op
                        };
                        if p.osd != osd
                            || (r.retry_attempt != p.attempt as i32 && r.retry_attempt != -1)
                        {
                            continue;
                        }
                        if r.result == -opwire::errno::EAGAIN
                            && p.msg.flags & flag::FAIL_ON_EAGAIN == 0
                        {
                            resend_once(&mut resend, tid, "EAGAIN");
                            continue;
                        }
                        let p = self.pending.remove(&tid).expect("checked");
                        out.push(Done {
                            tag: p.tag,
                            tid,
                            reply: Some(r),
                            err: String::new(),
                            submitted: p.submitted,
                            finished: Instant::now(),
                        });
                    }
                    Ok(ClientMsg::Backoff(b)) => {
                        if b.op == backoff::BLOCK {
                            acks.push(b);
                        } else if b.op == backoff::UNBLOCK {
                            unblocks.push(b);
                        }
                    }
                    _ => {}
                }
            }
            for mut b in acks {
                b.op = backoff::ACK_BLOCK;
                let _ = self.send(osd, &ClientMsg::Backoff(b), 0);
            }
            // an UNBLOCK resends only the ops it covers; the rest stay pending and untouched
            for b in unblocks {
                for (tid, p) in &self.pending {
                    if p.osd == osd
                        && self
                            .locate(&p.target)
                            .is_ok_and(|pl| unblock_covers(&b, &p.target, p.msg.snapid, &pl))
                    {
                        resend_once(&mut resend, *tid, "unblock");
                    }
                }
            }
        }
        // lost connections: drop the connection and resend everything pending on it. A second loss under the same
        // osdmap epoch parks the op (the map still shows the peer as up, a redial would fail again); a newer epoch
        // resends it.
        let epoch = self.osdmap().epoch;
        let mut park: BTreeSet<u64> = BTreeSet::new();
        let dead: Vec<i32> = self
            .osds
            .iter()
            .filter(|(_, c)| c.dead.is_some())
            .map(|(osd, _)| *osd)
            .collect();
        for osd in dead {
            let lost: Vec<u64> = self
                .pending
                .iter()
                .filter(|(_, p)| p.osd == osd)
                .map(|(tid, _)| *tid)
                .collect();
            for tid in lost {
                let p = self.pending.get_mut(&tid).expect("listed");
                if p.on_connection_loss(epoch) == LossStep::Resend {
                    park.insert(tid);
                    resend_once(&mut resend, tid, "connection lost");
                }
            }
            self.osds.remove(&osd);
        }
        // map change: follow a moved primary (a parked op moves as soon as it has one again)
        if epoch != self.epoch_seen {
            self.epoch_seen = epoch;
            let moved: Vec<u64> = self
                .pending
                .iter()
                .filter(|(_, p)| self.locate(&p.target).is_ok_and(|l| p.moved_to(l.primary)))
                .map(|(t, _)| *t)
                .collect();
            for t in moved {
                resend_once(&mut resend, t, "primary moved");
            }
        }
        for (tid, why) in resend {
            let on_failure = if park.contains(&tid) {
                ResendFailure::Park
            } else {
                ResendFailure::Complete
            };
            self.resend_pending(tid, why, on_failure, &mut out);
        }
        // timeouts
        let now = Instant::now();
        let late: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, p)| p.expired(now, self.opts.timeout))
            .map(|(t, _)| *t)
            .collect();
        if !late.is_empty() {
            // the dump is written before the late ops leave the map: they are the state of the give-up
            self.dump_pending("op-timeout");
        }
        for t in late {
            let p = self.pending.remove(&t).expect("listed");
            eprintln!(
                "{}",
                op_timeout_warning(self.opts.timeout, &format!("tid {t}"))
            );
            out.push(Done {
                tag: p.tag,
                tid: t,
                reply: None,
                err: "timeout".into(),
                submitted: p.submitted,
                finished: now,
            });
        }
        out
    }
}

#[cfg(test)]
mod exec_tests {
    use super::*;

    #[test]
    fn an_unblock_resend_is_bounded_by_the_one_overall_deadline() {
        let timeout = Duration::from_secs(5);
        let sent = Instant::now();
        let overall = sent + timeout;
        // a first attempt keeps the stock per-send timeout
        assert_eq!(
            attempt_deadline(sent + Duration::from_secs(1), timeout, overall, false),
            sent + Duration::from_secs(6)
        );
        // after an UNBLOCK resend the attempt cannot outlive the op's ONE overall deadline
        assert_eq!(
            attempt_deadline(sent + Duration::from_secs(4), timeout, overall, true),
            overall
        );
        // the uncapped UNBLOCK resend ends the op at the deadline instead of resending forever
        assert!(overall_deadline_due(overall, overall, false, 0));
        assert!(overall_deadline_due(
            overall + Duration::from_secs(3600),
            overall,
            false,
            0
        ));
        // an op that already got UNBLOCK resends stays bounded by the deadline
        assert!(overall_deadline_due(overall, overall, true, 1));
        // a capped resend of an op that never got one keeps its attempt cap (behaviour unchanged)
        assert!(!overall_deadline_due(overall, overall, true, 0));
        // nothing ends before the deadline
        assert!(!overall_deadline_due(
            overall - Duration::from_millis(1),
            overall,
            false,
            0
        ));
    }

    #[test]
    fn the_notes_stay_bounded_and_report_the_suppressed_lines() {
        let mut notes = Notes::default();
        for i in 0..MAX_NOTES + 5 {
            notes.push(format!("backoff op=0 id={i}"));
        }
        assert_eq!(notes.lines.len(), MAX_NOTES);
        assert_eq!(notes.suppressed, 5);
        let kept: Vec<String> = (0..MAX_NOTES)
            .map(|i| format!("backoff op=0 id={i}"))
            .collect();
        assert_eq!(
            notes.text("resend (unblock)"),
            format!(
                "{}; 5 note(s) suppressed; resend (unblock)",
                kept.join("; ")
            )
        );
        // without a suppressed line the text is exactly the lines and the note, as before
        let mut notes = Notes::default();
        notes.push("backoff op=0 id=1".into());
        assert_eq!(
            notes.text("resend (unblock)"),
            "backoff op=0 id=1; resend (unblock)"
        );
        assert_eq!(notes.text(""), "backoff op=0 id=1");
        assert_eq!(Notes::default().text(""), "");
    }
}

#[cfg(test)]
mod dump_tests {
    use super::*;

    #[test]
    fn pending_line_renders_placeholders_for_an_unplaced_op() {
        let l = PendingLine {
            tid: 7,
            osd: HOMELESS,
            pg: None,
            oid: b"oneobj-data-1.0".to_vec(),
            sends: 0,
            last_send_age_ms: None,
            state: "homeless",
        };
        assert_eq!(
            pending_line(&l),
            "7\t-1\t-\toneobj-data-1.0\t0\t-1\t-\t-\t-\thomeless"
        );
    }

    #[test]
    fn pending_line_prints_the_pg_as_pool_hexseed_and_the_send_age() {
        let l = PendingLine {
            tid: 9,
            osd: 3,
            pg: Some((5, 0x1a2b)),
            oid: b"o".to_vec(),
            sends: 2,
            last_send_age_ms: Some(1234),
            state: "sent",
        };
        assert_eq!(pending_line(&l), "9\t3\t5.1a2b\to\t2\t1234\t-\t-\t-\tsent");
    }

    #[test]
    fn pending_header_names_reason_count_and_columns() {
        let h = pending_header("sigterm", 2, 250);
        assert_eq!(
            h,
            "# oprobe pending dump reason=sigterm n=2 oldest_age_ms=250\n\
             # tid\tosd\tpg\toid\tattempts\tlast_send_age_ms\tbackoff_id\tbackoff_begin\tbackoff_end\tstate\n"
        );
        assert!(h.lines().all(|l| l.starts_with('#')));
    }

    #[test]
    fn combined_dump_merges_the_clients_under_one_header() {
        let a = "1\t-\t-\ta\t1\t5\t-\t-\t-\tsent\n2\t-\t-\tb\t1\t7\t-\t-\t-\tsent\n";
        let b = "3\t-\t-\tc\t1\t9\t-\t-\t-\thomeless\n";
        let parts = vec![
            (a.to_string(), 300),
            (b.to_string(), 100),
            (String::new(), 0),
        ];
        let (text, n, oldest) = combined_dump("sigterm", &parts);
        assert_eq!((n, oldest), (3, 300), "count and age span all clients");
        assert_eq!(
            text,
            format!("{}{a}{b}", pending_header("sigterm", 3, 300)),
            "one header, then every client's lines"
        );
        assert_eq!(text.lines().filter(|l| !l.starts_with('#')).count(), 3);
    }

    #[test]
    fn a_signal_maps_to_its_dump_reason_and_exit_code() {
        assert_eq!(signal_reason(libc::SIGTERM), Some(("sigterm", 143)));
        assert_eq!(signal_reason(libc::SIGINT), Some(("sigint", 130)));
        assert_eq!(signal_reason(0), None);
    }

    #[test]
    fn state_word_follows_parking_queueing_and_sending() {
        let mut p = Pending {
            osd: HOMELESS,
            target: Target {
                pool: 1,
                oid: b"o".to_vec(),
                nspace: Vec::new(),
                key: Vec::new(),
                force_osd: None,
            },
            msg: ScriptMsg::default(),
            attempt: 0,
            unblock_resends: 0,
            tag: 0,
            submitted: Instant::now(),
            sent: false,
            lost_epoch: None,
            sends: 0,
            last_send: None,
        };
        assert_eq!(pending_state(p.osd, p.sent), "homeless");
        p.osd = 3;
        assert_eq!(pending_state(p.osd, p.sent), "queued");
        p.sent = true;
        assert_eq!(pending_state(p.osd, p.sent), "sent");
    }

    /// A synchronous `exec` request is not in `pending`: the dump must still show it while it is in flight, and it must
    /// be gone once `exec` clears the record on return.
    #[test]
    fn a_sync_op_in_flight_is_a_dump_line_until_exec_returns() {
        let now = Instant::now();
        let sync = SyncOp {
            tid: 42,
            target: Target {
                pool: 1,
                oid: b"sync-obj".to_vec(),
                nspace: Vec::new(),
                key: Vec::new(),
                force_osd: None,
            },
            osd: 3,
            sends: 1,
            last_send: Some(now - Duration::from_millis(7)),
            sent: true,
            submitted: now - Duration::from_millis(20),
        };
        let place = |_: &Target| Some((5u64, 0x1a2bu32));
        let lines = pending_dump_lines(&HashMap::new(), Some(&sync), place, now);
        assert_eq!(lines.len(), 1, "the sync op is dumped");
        let l = &lines[0];
        assert_eq!(
            (l.tid, l.osd, l.pg, l.sends, l.last_send_age_ms, l.state),
            (42, 3, Some((5, 0x1a2b)), 1, Some(7), "sent")
        );
        assert_eq!(l.oid, b"sync-obj".to_vec());
        assert!(pending_dump_lines(&HashMap::new(), None, place, now).is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The source-port dial reaches a listener from exactly that local port: `SO_REUSEADDR` plus a bound
    /// socket, replacing `socket2::Socket`, and the port stays bindable after a served connection.
    #[test]
    fn source_port_dial_binds_the_requested_local_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let sa = listener.local_addr().expect("addr");
        // A port nobody listens on: bind and close, so the kernel keeps it out of the ephemeral range.
        let spare = std::net::TcpListener::bind("127.0.0.1:0").expect("spare bind");
        let source = spare.local_addr().expect("spare addr").port();
        drop(spare);

        // Two dials from the same source port to two targets: the first leaves a connection in
        // TIME_WAIT under that port, and SO_REUSEADDR still lets the second bind it.
        let second = std::net::TcpListener::bind("127.0.0.1:0").expect("second bind");
        let second_sa = second.local_addr().expect("second addr");
        for (target, accepted) in [(sa, &listener), (second_sa, &second)] {
            let sock = dial_osd(&target, Some(source)).expect("dial with a source port");
            let (_, peer) = accepted.accept().expect("accept");
            assert_eq!(
                peer.port(),
                source,
                "the dial used the requested source port"
            );
            assert_eq!(peer.ip(), std::net::Ipv4Addr::LOCALHOST);
            drop(sock);
        }
    }

    fn conf_file(tag: &str, text: &str) -> String {
        let p = std::env::temp_dir().join(format!("oprobe-conf-{}-{tag}.conf", std::process::id()));
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn mon_host_uses_the_ceph_conf_grammar_and_the_client_section() {
        // `mon-host` is one option, an inline `;` comment ends the value.
        let c = conf_file(
            "global",
            "[global]\nmon-host = v2:10.0.0.1:3300 ; primary\n[client.oprobe]\nkeyring = k\n",
        );
        assert_eq!(
            conf_mon_host(&c, "client.oprobe"),
            Ok("v2:10.0.0.1:3300".into())
        );
        // the client section overrides [global]
        let c = conf_file(
            "client",
            "[global]\nmon_host = v2:10.0.0.1:3300\n[client.oprobe]\nmon_host = v2:10.0.0.2:3300\n",
        );
        assert_eq!(
            conf_mon_host(&c, "client.oprobe"),
            Ok("v2:10.0.0.2:3300".into())
        );
        // a client-only conf: the entity's type section [client] carries the endpoints
        let c = conf_file("client-only", "[client]\nmon_host = v2:10.0.0.3:3300\n");
        assert_eq!(
            conf_mon_host(&c, "client.oprobe"),
            Ok("v2:10.0.0.3:3300".into())
        );
        // [client] overrides an older [global] value
        let c = conf_file(
            "client-over-global",
            "[global]\nmon_host = v2:10.0.0.1:3300\n[client]\nmon_host = v2:10.0.0.4:3300\n",
        );
        assert_eq!(
            conf_mon_host(&c, "client.oprobe"),
            Ok("v2:10.0.0.4:3300".into())
        );
        // a missing key is an error naming the conf, never a default mon
        let c = conf_file(
            "missing",
            "[global]\nfsid = 00000000-0000-0000-0000-000000000001\n",
        );
        assert_eq!(
            conf_mon_host(&c, "client.oprobe"),
            Err(format!("no mon_host in {c}"))
        );
    }

    /// CPU time of the calling thread (test-only measurement of an idle wait).
    fn thread_cpu() -> Duration {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: valid timespec output pointer, calling thread's CPU clock.
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) },
            0
        );
        Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
    }

    /// A loopback pair: the client socket (non-blocking, as the pump configures it) and its peer.
    fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let sa = listener.local_addr().expect("local addr");
        let client = TcpStream::connect(sa).expect("connect");
        let (peer, _) = listener.accept().expect("accept");
        configure_socket(&client).expect("client socket");
        (client, peer)
    }

    /// The idle wait wakes on socket readiness at once instead of at a sleep granularity: a peer write that
    /// follows the client's idle entry returns with a median under 50 us.
    #[test]
    fn pump_wake_latency() {
        const ROUNDS: usize = 200;
        let (mut client, mut peer) = loopback_pair();
        let (go, idle) = std::sync::mpsc::channel::<()>();
        let (written, wrote) = std::sync::mpsc::channel::<Instant>();
        let writer = std::thread::spawn(move || {
            for _ in 0..ROUNDS {
                idle.recv().expect("peer alive");
                // the client is inside poll by now: the signal round trip is far below this
                std::thread::sleep(Duration::from_micros(300));
                let at = Instant::now();
                peer.write_all(b"x").expect("peer write");
                written.send(at).expect("peer alive");
            }
        });
        let mut latencies = Vec::with_capacity(ROUNDS);
        let mut byte = [0u8; 1];
        for _ in 0..ROUNDS {
            go.send(()).expect("writer alive");
            let mut fds = [poll_entry(client.as_raw_fd(), false)];
            poll_wait(&mut fds, Duration::from_secs(5)).expect("poll");
            let woke = Instant::now();
            client.read_exact(&mut byte).expect("client read");
            latencies.push(woke.duration_since(wrote.recv().expect("writer alive")));
        }
        writer.join().expect("writer");
        latencies.sort_unstable();
        let median = latencies[ROUNDS / 2];
        let p99 = latencies[ROUNDS * 99 / 100];
        let max = latencies[ROUNDS - 1];
        eprintln!(
            "pump_wake_latency: median {:.1}us p99 {:.1}us max {:.1}us",
            median.as_secs_f64() * 1e6,
            p99.as_secs_f64() * 1e6,
            max.as_secs_f64() * 1e6
        );
        assert!(
            median < Duration::from_micros(50),
            "median wake latency {median:?}"
        );
    }

    /// An idle wait bounded by a 200 ms timer blocks instead of spinning: almost no thread CPU over the wait.
    #[test]
    fn idle_does_not_spin() {
        const IDLE: Duration = Duration::from_millis(200);
        let (client, _peer) = loopback_pair();
        let mut fds = [poll_entry(client.as_raw_fd(), false)];
        let cpu0 = thread_cpu();
        let started = Instant::now();
        poll_wait(&mut fds, IDLE).expect("poll");
        let wall = started.elapsed();
        let cpu = thread_cpu() - cpu0;
        eprintln!(
            "idle_does_not_spin: cpu {:.3}ms wall {:.3}ms",
            cpu.as_secs_f64() * 1e3,
            wall.as_secs_f64() * 1e3
        );
        assert!(wall >= IDLE, "the wait returned early after {wall:?}");
        assert!(
            cpu < Duration::from_millis(20),
            "idle wait burned {cpu:?} CPU over {wall:?} wall"
        );
    }
}
