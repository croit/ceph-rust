// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Classic admin socket server (`/var/run/ceph/<cluster>-<entity>.<pid>.asok`), shared by the daemons and the client
//! libraries.
//!
//! Wire protocol (classic, version "2"): the client sends one request terminated by NUL or newline, normally JSON
//! `{"prefix": "perf dump", ...}` (the legacy 4-byte big-endian codes 0/1/2 are accepted too); the server answers a
//! 4-byte big-endian length followed by the payload, then closes. Command failures are carried in-band: a negative
//! result is prefixed with `ERROR: (errno) text\n<message>\n`.
//!
//! One helper thread accepts and parses; it never touches the owner's state. Commands go to the owner over a std
//! channel ([`AsokReq`]) and poke its wake handle ([`AsokRx::set_waker`]); the owner takes them from its loop
//! ([`AsokRx::try_recv`]) and answers through the per-request reply channel with the unserialized output: the worker
//! serializes it ([`CmdOutput::render`]). A render thread builds the reply bodies the owner hands it
//! ([`AsokRx::render`]) and pokes the owner when one is done. The owner's hot path never sees a socket, and every
//! thread here starts through [`Env::thread_start`] (a daemon moves them off its cores; a client has none).
//!
//! The workers are owned ([`AsokServer`]): dropping it ends the request in progress of every worker (its client socket
//! is shut down, a reply it waits for is answered [`Env::stopping`]) and joins them, then removes the socket. A worker
//! must not outlive the process's `main`: a reply it still holds may live in memory the process is about to unmap.
use ingress::Doorbell;
use serde_json::Value;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, SyncSender, TryRecvError, channel, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

const EINVAL: i32 = -22;

/// `(result, message, output)` of a command.
pub type CmdResult<O> = (i32, String, O);

/// The output of one command as the owner hands it over; the worker serializes it for the requested format.
pub trait CmdOutput: Default + Send + 'static {
    /// Reply body: compact JSON for `format=json`/`jsonl`, pretty JSON otherwise, non-JSON bytes verbatim.
    fn render(self, compact: bool) -> Vec<u8>;
}

/// Pre-serialized body: compact JSON is reformatted to pretty unless `format` asks for compact, anything else is
/// sent verbatim; the default (an error reply's output) is empty.
impl CmdOutput for Vec<u8> {
    fn render(self, compact: bool) -> Vec<u8> {
        format_bytes(compact, self)
    }
}

/// The parts of the server the host supplies: its name for log lines, the reply text of a command cut off by shutdown,
/// and the first call of every server thread (a daemon places them off its cores).
#[derive(Clone)]
pub struct Env {
    log_prefix: &'static str,
    stopping: &'static str,
    thread_start: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Env {
    pub fn new(log_prefix: &'static str, stopping: &'static str) -> Self {
        Self {
            log_prefix,
            stopping,
            thread_start: None,
        }
    }

    /// Run `start` as the first statement of every server thread.
    pub fn with_thread_start(self, start: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            thread_start: Some(start),
            ..self
        }
    }

    fn place(&self) {
        if let Some(start) = &self.thread_start {
            start();
        }
    }
}

impl std::fmt::Debug for Env {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Env")
            .field("log_prefix", &self.log_prefix)
            .field("stopping", &self.stopping)
            .field("thread_start", &self.thread_start.is_some())
            .finish()
    }
}

/// A parsed command on its way to the owner.
#[derive(Debug)]
pub struct AsokReq<O> {
    /// The JSON command (`{"prefix": ..., ...}`).
    pub cmd: String,
    pub reply: Sender<CmdResult<O>>,
}

/// A reply body to build off the owner's loop: the output of a counter command ([`AsokRx::render`]).
#[derive(Debug)]
struct RenderJob<O> {
    out: O,
    compact: bool,
    done: Sender<Vec<u8>>,
}

/// The owner's end of the admin socket: the request channel, the render thread's queue (`None` ends the thread) and
/// the doorbell both hand work back through (queued requests, finished bodies).
#[derive(Debug)]
pub struct AsokRx<O> {
    rx: Receiver<AsokReq<O>>,
    bell: Arc<Doorbell>,
    render: Sender<Option<RenderJob<O>>>,
}

impl<O: CmdOutput> AsokRx<O> {
    /// The next queued request.
    pub fn try_recv(&self) -> Option<AsokReq<O>> {
        let r = self.rx.try_recv().ok()?;
        self.bell.take();
        Some(r)
    }

    /// Block until the next queued request; `None` once the server is gone (its workers held the last senders). A
    /// receiving thread of its own (a client's fan-out to its owners) waits here instead of polling.
    pub fn recv(&self) -> Option<AsokReq<O>> {
        let r = self.rx.recv().ok()?;
        self.bell.take();
        Some(r)
    }

    /// A request or a finished body is queued or being queued: the owner's re-check after it announced its sleep (a
    /// worker or the render thread that queues later wakes it, [`Doorbell`]).
    pub fn waiting(&self) -> bool {
        self.bell.waiting()
    }

    /// Install the owner's wake handle: workers poke it after queueing a request, the render thread after a finished
    /// body.
    pub fn set_waker(&self, w: Arc<dyn ingress::Waker>) {
        self.bell.set_waker(w);
    }

    /// Hand `out` to the render thread; the body arrives on the returned channel ([`rendered`](Self::rendered)).
    /// `Err(out)`: the render thread is gone (shutdown).
    pub fn render(&self, out: O, compact: bool) -> Result<Receiver<Vec<u8>>, O> {
        let (done, body) = channel();
        match self.render.send(Some(RenderJob { out, compact, done })) {
            Ok(()) => Ok(body),
            Err(e) => Err(e.0.map_or_else(O::default, |j| j.out)),
        }
    }

    /// The finished body of a [`render`](Self::render) job, if it is there.
    pub fn rendered(&self, body: &Receiver<Vec<u8>>) -> Result<Vec<u8>, TryRecvError> {
        let b = body.try_recv()?;
        self.bell.take();
        Ok(b)
    }
}

/// Longest request accepted; longer ones are refused with an error instead of a bare EOF.
pub const MAX_REQ: usize = 64 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Classic `cpp_strerror` text for the errnos commands return: the libc text (thread-safe through std's error
/// string) in the `(<errno>) <text>` form.
pub fn strerror(r: i32) -> String {
    let text = std::io::Error::from_raw_os_error(-r).to_string();
    let suffix = format!(" (os error {})", -r);
    format!("({}) {}", -r, text.strip_suffix(&suffix).unwrap_or(&text))
}

/// Request text -> JSON command. Plain text is split into words (`perf dump` -> prefix).
fn parse_request(raw: &[u8]) -> String {
    if raw.len() == 4 && raw[..3] == [0, 0, 0] {
        let p = match raw[3] {
            0 => "0",
            1 => "perfcounters_dump",
            2 => "perfcounters_schema",
            _ => "foo",
        };
        return serde_json::json!({ "prefix": p }).to_string();
    }
    let s = String::from_utf8_lossy(raw).trim().to_owned();
    if s.starts_with('{') {
        s
    } else {
        serde_json::json!({ "prefix": s }).to_string()
    }
}

/// Response body for a finished command: error prefix, then the output serialized for the command's `format`
/// (pretty JSON by default, compact for `json` / `jsonl`, non-JSON output verbatim, [`CmdOutput::render`]).
pub fn render<O: CmdOutput>(cmd: &str, (r, rs, out): CmdResult<O>) -> Vec<u8> {
    let compact = serde_json::from_str::<Value>(cmd)
        .ok()
        .is_some_and(|v| wants_compact(&v));
    let mut body = out.render(compact);
    if r < 0 {
        let mut e = format!("ERROR: {}\n{rs}\n", strerror(r)).into_bytes();
        e.append(&mut body);
        return e;
    }
    body
}

/// Whether the command's `format` asks for compact output (`json`, `jsonl`).
pub fn wants_compact(cmd: &Value) -> bool {
    cmd.get("format")
        .and_then(Value::as_str)
        .is_some_and(|f| f == "json" || f == "jsonl")
}

/// Pretty JSON with a trailing newline.
pub fn pretty(v: &Value) -> Vec<u8> {
    let mut body = serde_json::to_vec_pretty(v).unwrap_or_default();
    body.push(b'\n');
    body
}

/// Format command output bytes: compact and non-JSON output verbatim, JSON pretty otherwise.
pub fn format_bytes(compact: bool, out: Vec<u8>) -> Vec<u8> {
    if compact {
        return out;
    }
    match serde_json::from_slice::<Value>(&out) {
        Ok(v) => pretty(&v),
        Err(_) => out,
    }
}

/// One command of a host's `get_command_descriptions` record.
#[derive(Clone, Copy, Debug)]
pub struct CmdDesc {
    /// The command's words in invocation order (`["perf", "dump"]`).
    pub words: &'static [&'static str],
    /// Its typed arguments, in order.
    pub args: &'static [CmdArg],
    /// One-line help text.
    pub help: &'static str,
}

/// A typed argument of a [`CmdDesc`]: `(name, type, required, n)`. `type` is a `CephString`-style type name; a
/// `CephChoices:<a|b>` type carries its accepted values.
pub type CmdArg = (&'static str, &'static str, bool, bool);

/// Wording of a host's commands in its `get_command_descriptions` record: the OSD substitutes the words and help texts
/// of the store identity it advertises.
pub trait CommandWording {
    /// The host's names of a command's words.
    fn words(&self, words: &'static [&'static str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// The host's help text.
    fn help(&self, help: &'static str) -> String {
        help.to_owned()
    }
}

/// The wording of a host that prints its table's own words and help texts.
#[derive(Clone, Copy, Debug)]
pub struct PlainWording;

impl CommandWording for PlainWording {}

/// The stock `get_command_descriptions` document of `cmds`: keys `cmd000`, `cmd001`, ..., each with `sig` (the words
/// as strings, then one object per argument) and `help`.
pub fn descriptions(cmds: &[CmdDesc], wording: &impl CommandWording) -> Value {
    let mut document = serde_json::Map::new();
    for (i, cmd) in cmds.iter().enumerate() {
        let mut sig: Vec<Value> = wording
            .words(cmd.words)
            .iter()
            .map(|word| serde_json::json!(word))
            .collect();
        for (name, ty, required, n) in cmd.args {
            let mut argument = serde_json::Map::new();
            argument.insert("name".into(), serde_json::json!(name));
            if let Some(choices) = ty.strip_prefix("CephChoices:") {
                argument.insert("strings".into(), serde_json::json!(choices));
                argument.insert("type".into(), serde_json::json!("CephChoices"));
            } else {
                argument.insert("type".into(), serde_json::json!(ty));
            }
            // Required is the default; stock prints only the optional ones.
            if !required {
                argument.insert("req".into(), serde_json::json!(false));
            }
            if *n {
                argument.insert("n".into(), serde_json::json!("N"));
            }
            sig.push(Value::Object(argument));
        }
        document.insert(
            format!("cmd{i:03}"),
            serde_json::json!({"sig": sig, "help": wording.help(cmd.help)}),
        );
    }
    Value::Object(document)
}

/// Why [`read_request`] has no request.
#[derive(Debug, PartialEq, Eq)]
enum ReadError {
    /// The client closed the connection or sent nothing.
    Closed,
    /// No complete request within [`READ_TIMEOUT`]; the loud line was logged.
    Timeout,
    /// Longer than [`MAX_REQ`]: refused, never silently dropped (the client would only see a bare EOF).
    TooLong,
}

fn read_request(s: &mut impl Read) -> Result<Vec<u8>, ReadError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = match s.read(&mut chunk) {
            Ok(0) => return Err(ReadError::Closed),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if ioerr::io_timed_out(&e) => {
                eprintln!(
                    "WARNING TIMEOUT asok request read exceeded {:.3}s (client sent no complete request)",
                    READ_TIMEOUT.as_secs_f64()
                );
                return Err(ReadError::Timeout);
            }
            Err(_) => return Err(ReadError::Closed),
        };
        for &byte in &chunk[..n] {
            // Legacy commands start with NUL and contain exactly four bytes.
            if buf.first() == Some(&0) || (buf.is_empty() && byte == 0) {
                buf.push(byte);
                if buf.len() == 4 {
                    return Ok(buf);
                }
            } else if byte == 0 || byte == b'\n' {
                return Ok(buf);
            } else {
                buf.push(byte);
            }
            if buf.len() >= MAX_REQ {
                return Err(ReadError::TooLong);
            }
        }
    }
}

/// Reply body -> its 4-byte length header. `None` = the body does not fit the classic u32 field (a truncated header
/// would desynchronize the client).
fn reply_len(len: usize) -> Option<u32> {
    u32::try_from(len).ok()
}

/// Write one reply: the big-endian length header, then the body. A body that does not fit the header is replaced by an
/// `EOVERFLOW` error.
fn answer<O: CmdOutput>(s: &mut impl Write, body: Vec<u8>) -> std::io::Result<()> {
    let body = match reply_len(body.len()) {
        Some(_) => body,
        None => render(
            "",
            (
                -denc::errno::EOVERFLOW,
                format!("reply of {} bytes exceeds the admin frame", body.len()),
                O::default(),
            ),
        ),
    };
    let len = reply_len(body.len()).expect("a reply that fits the frame");
    s.write_all(&len.to_be_bytes())?;
    s.write_all(&body)
}

/// Publish one hand-off to the owner: [`Doorbell::queue`] before, [`Doorbell::ring`] after; a publish that failed
/// gives its count back ([`Doorbell::take`]).
fn publish<T, E>(bell: &Doorbell, send: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    bell.queue();
    let r = send();
    if r.is_ok() {
        bell.ring();
    } else {
        bell.take();
    }
    r
}

/// Serve one client. `register` gets the reply channel of a command before it goes to the owner (false: the server is
/// stopping, the command is not sent).
fn serve<O: CmdOutput>(
    mut s: UnixStream,
    tx: &SyncSender<AsokReq<O>>,
    bell: &Doorbell,
    env: &Env,
    register: impl FnOnce(&Sender<CmdResult<O>>) -> bool,
) {
    let _ = s.set_read_timeout(Some(READ_TIMEOUT));
    let _ = s.set_write_timeout(Some(READ_TIMEOUT));
    let raw = match read_request(&mut s) {
        Ok(raw) => raw,
        Err(ReadError::TooLong) => {
            eprintln!(
                "{}: admin socket request rejected: more than {MAX_REQ} bytes",
                env.log_prefix
            );
            let _ = answer::<O>(
                &mut s,
                render(
                    "",
                    (
                        EINVAL,
                        format!("request exceeds {MAX_REQ} bytes"),
                        O::default(),
                    ),
                ),
            );
            return;
        }
        Err(ReadError::Closed | ReadError::Timeout) => return,
    };
    let cmd = parse_request(&raw);
    let body = if serde_json::from_str::<Value>(&cmd)
        .ok()
        .and_then(|v| v.get("prefix").and_then(Value::as_str).map(|p| p == "0"))
        .unwrap_or(false)
    {
        b"2".to_vec()
    } else {
        let (rt, rr) = channel();
        let res = if !register(&rt) {
            (-38, env.stopping.into(), O::default())
        } else {
            match publish(bell, || {
                tx.try_send(AsokReq {
                    cmd: cmd.clone(),
                    reply: rt,
                })
            }) {
                // Commands have no wall-clock deadline in classic. The owner owns command liveness (e.g. scatter's
                // progress checks); shutdown explicitly answers the busy reply before joining these workers.
                Ok(()) => rr
                    .recv()
                    .unwrap_or_else(|_| (-38, env.stopping.into(), O::default())),
                Err(std::sync::mpsc::TrySendError::Full(_)) => {
                    (-11, "admin command queue is full".into(), O::default())
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                    (-38, env.stopping.into(), O::default())
                }
            }
        };
        render(&cmd, res)
    };
    let _ = answer::<O>(&mut s, body);
}

/// Number of worker threads.
const WORKERS: usize = 4;

/// The request a worker is serving, for [`AsokServer`]'s drop to end it.
#[derive(Debug)]
struct Busy<O> {
    /// A handle of the client socket (its read side is shut down at stop: a blocked request read returns; the answer
    /// still goes out, a write is bounded by the socket's write timeout).
    client: Option<UnixStream>,
    /// The reply channel of the command sent to the owner (answered at stop: the owner no longer polls).
    reply: Option<Sender<CmdResult<O>>>,
}

impl<O> Default for Busy<O> {
    fn default() -> Self {
        Self {
            client: None,
            reply: None,
        }
    }
}

#[derive(Debug)]
struct Workers<O> {
    stop: bool,
    busy: [Busy<O>; WORKERS],
}

impl<O> Default for Workers<O> {
    fn default() -> Self {
        Self {
            stop: false,
            busy: std::array::from_fn(|_| Busy::default()),
        }
    }
}

/// The render thread's queue and handle (a `None` job ends the thread).
type RenderQueue<O> = (Sender<Option<RenderJob<O>>>, JoinHandle<()>);

/// Handle of a running server. Drop stops and joins the workers (module doc) and removes the socket file. The accept
/// thread only accepts and queues (no large allocation); Drop wakes and joins it.
#[derive(Debug)]
pub struct AsokServer<O: CmdOutput> {
    path: PathBuf,
    bound: (u64, u64),
    env: Env,
    workers: Arc<Mutex<Workers<O>>>,
    /// The workers' queue: one `None` per worker ends it.
    queue: SyncSender<Option<UnixStream>>,
    threads: Vec<JoinHandle<()>>,
    accept: Option<JoinHandle<()>>,
    accept_wake: Option<UnixStream>,
    /// The render thread and its queue (a `None` ends it).
    render: Option<RenderQueue<O>>,
}

impl<O: CmdOutput> Drop for AsokServer<O> {
    fn drop(&mut self) {
        {
            let mut w = self.workers.lock().unwrap_or_else(PoisonError::into_inner);
            w.stop = true;
            for b in &mut w.busy {
                if let Some(c) = b.client.take() {
                    let _ = c.shutdown(std::net::Shutdown::Read);
                }
                if let Some(r) = b.reply.take() {
                    let _ = r.send((-38, self.env.stopping.into(), O::default()));
                }
            }
        }
        // Closing the private wake descriptor wakes poll even if the socket path was unlinked.
        drop(self.accept_wake.take());
        if let Some(thread) = self.accept.take()
            && thread.join().is_err()
        {
            eprintln!(
                "{}: admin socket accept thread panicked",
                self.env.log_prefix
            );
        }
        // workers drain queued clients without serving them (stop), then take their `None`
        for _ in &self.threads {
            let _ = self.queue.send(None);
        }
        for t in self.threads.drain(..) {
            if t.join().is_err() {
                eprintln!("{}: admin socket worker panicked", self.env.log_prefix);
            }
        }
        // the owner may still hold a sender: the `None` ends the thread (queued jobs before it are built)
        if let Some((q, t)) = self.render.take() {
            let _ = q.send(None);
            if t.join().is_err() {
                eprintln!(
                    "{}: admin socket render thread panicked",
                    self.env.log_prefix
                );
            }
        }
        if std::fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == self.bound) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Render thread: build the reply bodies the owner hands over until a `None` (or the end of the queue); each finished
/// body wakes the owner like a queued request.
fn render_jobs<O: CmdOutput>(jobs: &Receiver<Option<RenderJob<O>>>, bell: &Doorbell) {
    while let Ok(Some(j)) = jobs.recv() {
        let body = j.out.render(j.compact);
        let _ = publish(bell, || j.done.send(body));
    }
}

/// Worker `id`: serve queued clients until a `None` (or the end of the queue).
fn work<O: CmdOutput>(
    id: usize,
    requests: &Mutex<Receiver<Option<UnixStream>>>,
    commands: &SyncSender<AsokReq<O>>,
    bell: &Doorbell,
    env: &Env,
    workers: &Mutex<Workers<O>>,
) {
    let lock = || workers.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        let next = requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv();
        let Ok(Some(client)) = next else {
            return;
        };
        {
            let mut w = lock();
            if w.stop {
                continue; // dropped unanswered: the daemon is going away
            }
            w.busy[id].client = client.try_clone().ok();
        }
        serve(client, commands, bell, env, |reply| {
            let mut w = lock();
            if w.stop {
                return false;
            }
            w.busy[id].reply = Some(reply.clone());
            true
        });
        lock().busy[id] = Busy::default();
    }
}

/// Name of the socket inside the private staging directory ([`Staging`]).
const STAGED: &std::ffi::CStr = c"s";

fn cpath(p: &Path) -> std::io::Result<std::ffi::CString> {
    std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{}: path contains NUL", p.display()),
        )
    })
}

/// `fstatat(dir, name)` without following a symlink.
fn stat_at(dir: &std::fs::File, name: &std::ffi::CStr) -> std::io::Result<libc::stat> {
    // SAFETY: dir is open, name NUL-terminated; a zeroed `stat` is valid and overwritten.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

/// Private directory (`mkdtemp`, 0700, owned by this process) next to the admin socket path. The socket is bound,
/// restricted and identified inside it, then published with one `renameat`: nobody else can create or replace an entry
/// in it, so the chmod never reaches a file planted in a writable parent. Drop removes it.
struct Staging {
    path: PathBuf,
    dir: std::fs::File,
}

impl Staging {
    fn new(parent: &Path) -> std::io::Result<Self> {
        use std::os::unix::ffi::OsStringExt as _;
        let mut template = cpath(&parent.join(".asok.XXXXXX"))?.into_bytes_with_nul();
        // SAFETY: NUL-terminated writable template; mkdtemp replaces the X's in place.
        if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        template.pop();
        let path = PathBuf::from(std::ffi::OsString::from_vec(template));
        let c = cpath(&path)?;
        // SAFETY: NUL-terminated path; the fd is owned by the File below.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fd is open and owned by the File from here on.
        let dir = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
        let m = dir.metadata()?;
        // SAFETY: geteuid has no preconditions.
        if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
            // replaced between mkdtemp and open: not ours, leave it alone
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{}: staging directory was replaced", path.display()),
            ));
        }
        Ok(Self { path, dir })
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        // SAFETY: dir is open, the name NUL-terminated; inside the private dir only this process creates entries.
        unsafe { libc::unlinkat(self.dir.as_raw_fd(), STAGED.as_ptr(), 0) };
        // rmdir removes only an empty directory: at worst an empty one planted under the same name
        let _ = std::fs::remove_dir(&self.path);
    }
}

/// The admin socket mode of `admin_socket_mode` (stock: a `str` whose type-zero default is empty): an empty value is
/// the daemon's `0660`, anything else is an octal mode (`0660`, `660`, `0600`, `0`; the chmod bits up to `07777`).
/// A value that is not an octal mode is an error naming the option, never silently replaced by the default.
pub fn mode(text: &str) -> Result<u32, String> {
    let t = text.trim();
    if t.is_empty() {
        return Ok(0o660);
    }
    if !t.bytes().all(|c| c.is_ascii_digit() && c < b'8') {
        return Err(format!(
            "expected an octal file mode such as 0660, got {text:?}"
        ));
    }
    let m = u32::from_str_radix(t, 8)
        .map_err(|_| format!("octal file mode {text:?} is out of range"))?;
    if m > 0o7777 {
        return Err(format!(
            "octal file mode {text:?} is {m:04o}: only the permission bits up to 07777 exist"
        ));
    }
    Ok(m)
}

/// Restrict the staged admin socket `name` in `dir` to `mode`. A socket any local user could reach would let them run
/// every admin command, so a mode that cannot be set or does not stick is a startup error, never a silent default.
pub fn restrict_socket(
    dir: &std::fs::File,
    name: &std::ffi::CStr,
    mode: u32,
) -> std::io::Result<()> {
    // SAFETY: dir is open, name NUL-terminated.
    if unsafe { libc::fchmodat(dir.as_raw_fd(), name.as_ptr(), mode as libc::mode_t, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let got = stat_at(dir, name)?.st_mode & 0o7777;
    if got != mode {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("admin socket mode is {got:04o}, not {mode:04o}"),
        ));
    }
    Ok(())
}

/// Bind `path` with the file mode `mode` ([`mode`]) and serve it from helper threads. Returns the owner's end
/// ([`AsokRx`]).
/// A stale socket (connection refused) is replaced; a live one, any non-socket entry (file, symlink, directory) and a
/// probe error (e.g. permission denied) are errors that leave the entry untouched.
pub fn start<O: CmdOutput>(
    path: &Path,
    mode: u32,
    env: Env,
) -> std::io::Result<(AsokServer<O>, AsokRx<O>)> {
    start_restricted(path, env, |dir, name| restrict_socket(dir, name, mode))
}

/// [`start`] with the permission step injectable, so a failure after the bind is testable.
pub fn start_restricted<O: CmdOutput>(
    path: &Path,
    env: Env,
    restrict: impl FnOnce(&std::fs::File, &std::ffi::CStr) -> std::io::Result<()>,
) -> std::io::Result<(AsokServer<O>, AsokRx<O>)> {
    match std::fs::symlink_metadata(path) {
        Ok(entry) if !entry.file_type().is_socket() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{}: refusing to replace a non-socket entry", path.display()),
            ));
        }
        Ok(_) => match UnixStream::connect(path) {
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    format!(
                        "{}: another daemon answers on this admin socket",
                        path.display()
                    ),
                ));
            }
            // stale: replaced atomically by the publishing rename below, never unlinked first
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
            Err(e) => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("{}: {e}", path.display()),
                ));
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let parent = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;
    let staging = Staging::new(parent)?;
    let l = UnixListener::bind(
        staging
            .path
            .join(std::ffi::OsStr::from_bytes(STAGED.to_bytes())),
    )?;
    // The bind went through the staging path: only an entry in our private dir proves it is the socket we bound.
    let st = stat_at(&staging.dir, STAGED)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{}: staged admin socket missing", staging.path.display()),
        ));
    }
    // identity of the file this call bound (an entry of the staging dir lives on its filesystem): a cleanup never
    // removes a socket another daemon put at the same path
    let bound = (staging.dir.metadata()?.dev(), st.st_ino);
    restrict(&staging.dir, STAGED)?;
    l.set_nonblocking(true)?;
    let (accept_wake, stop) = UnixStream::pair()?;
    // Publish: renameat replaces a stale socket (or whatever a writer of the parent put there meanwhile, which that
    // writer could remove itself) as one step and never follows a symlink at `path`.
    let target = cpath(path)?;
    // SAFETY: the staging dir is open, both names are NUL-terminated.
    if unsafe {
        libc::renameat(
            staging.dir.as_raw_fd(),
            STAGED.as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
        )
    } != 0
    {
        let e = std::io::Error::last_os_error();
        return Err(std::io::Error::new(
            e.kind(),
            format!("{}: {e}", path.display()),
        ));
    }
    drop(staging);
    let (tx, rx) = sync_channel(4);
    let bell = Arc::new(Doorbell::default());
    // Four workers and a bounded accept queue isolate a slow admin client without
    // creating an unbounded thread per request. Commands still run on the owner.
    let (pending, requests) = sync_channel::<Option<UnixStream>>(16);
    let requests = Arc::new(Mutex::new(requests));
    let workers = Arc::new(Mutex::new(Workers::default()));
    let mut server = AsokServer {
        path: path.to_owned(),
        bound,
        env: env.clone(),
        workers: workers.clone(),
        queue: pending.clone(),
        threads: Vec::with_capacity(WORKERS),
        accept: None,
        accept_wake: Some(accept_wake),
        render: None,
    };
    for id in 0..WORKERS {
        let (requests, commands, workers) = (requests.clone(), tx.clone(), workers.clone());
        let bell = bell.clone();
        let thread_env = env.clone();
        // on an error `server` drops: the workers started so far are stopped and joined
        server.threads.push(
            std::thread::Builder::new()
                .name(format!("asok-{id}"))
                .spawn(move || {
                    thread_env.place();
                    work(id, &requests, &commands, &bell, &thread_env, &workers)
                })?,
        );
    }
    let (render, jobs) = channel();
    let t = std::thread::Builder::new()
        .name("asok-render".into())
        .spawn({
            let bell = bell.clone();
            let thread_env = env.clone();
            move || {
                thread_env.place();
                render_jobs(&jobs, &bell)
            }
        })?;
    server.render = Some((render.clone(), t));
    server.accept = Some(
        std::thread::Builder::new()
            .name("asok-accept".into())
            .spawn({
                let thread_env = env.clone();
                move || {
                    thread_env.place();
                    accept_loop(&l, &stop, &pending, &workers, || l.accept().map(|(c, _)| c))
                }
            })?,
    );
    Ok((server, AsokRx { rx, bell, render }))
}

/// Retry cap while descriptors are exhausted ([`accept_loop`]): nothing wakes the loop when another thread frees a
/// descriptor, so the accept is retried after this wait, which the stop end cuts short. It bounds retries, it is not a
/// deadline of an operation.
const FD_PRESSURE_WAIT: Duration = Duration::from_millis(100);

/// Accept one client per readable listener and queue it for the workers; `accept` is the accept step (a seam for tests).
/// Only the stop end (or a broken poll) ends the thread: a failed accept is a per-connection error (logged, retried) or
/// descriptor pressure (logged once per episode, retried after [`FD_PRESSURE_WAIT`]) — an admin command never dies with
/// it. A listener that cannot accept again (EBADF/EINVAL/ENOTSOCK) is logged once and leaves the poll set: the thread
/// keeps serving the stop end, so a drop still joins it and the reason stays in the log (adr 0175: pressure throttles,
/// it never fails the daemon).
fn accept_loop<O: CmdOutput>(
    listener: &UnixListener,
    stop: &UnixStream,
    pending: &SyncSender<Option<UnixStream>>,
    workers: &Mutex<Workers<O>>,
    mut accept: impl FnMut() -> std::io::Result<UnixStream>,
) {
    let mut fds = [
        libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: stop.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    // `exhausted`: descriptors are gone. `broken`: the listener can never accept again.
    let (mut exhausted, mut broken) = (false, false);
    loop {
        // The listener leaves the poll set while it cannot accept: exhausted (it stays readable, so only the stop end
        // and the retry cap are left) or broken (only the stop end is left).
        fds[0].fd = if exhausted || broken {
            -1
        } else {
            listener.as_raw_fd()
        };
        let timeout = if exhausted {
            FD_PRESSURE_WAIT.as_millis() as libc::c_int
        } else {
            -1
        };
        // Both descriptors remain owned by the caller throughout the wait.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) } < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            eprintln!("asok: admin socket accept poll: {error}");
            return;
        }
        if fds[1].revents != 0 {
            return;
        }
        if broken {
            continue;
        }
        match accept() {
            Ok(client) => {
                exhausted = false;
                if workers.lock().unwrap_or_else(PoisonError::into_inner).stop {
                    return;
                }
                // The workers block (with timeouts): a BSD-derived accept inherits the listener's
                // O_NONBLOCK, which would end every read at once.
                if client.set_nonblocking(false).is_err() {
                    continue;
                }
                // An overloaded admin endpoint sheds connections, never core IO.
                let _ = pending.try_send(Some(client));
            }
            // Nothing is queued: whatever pressure there was is gone.
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                exhausted = false;
            }
            // Descriptor exhaustion is pressure: one loud line per episode, not per retry.
            Err(error) if matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                if !exhausted {
                    exhausted = true;
                    eprintln!(
                        "asok: admin socket accept: {error}: descriptors exhausted, retrying"
                    );
                }
            }
            // The listener itself is gone: retrying accept cannot help, but the thread never dies silently.
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EBADF | libc::EINVAL | libc::ENOTSOCK)
                ) =>
            {
                broken = true;
                eprintln!(
                    "asok: admin socket listener is permanently broken: {error}: the admin socket stays down until \
                     restart"
                );
            }
            // A per-connection failure (a client that reset during accept, ECONNABORTED/EPROTO, ...): the listener is
            // fine, the next client is served.
            Err(error) => eprintln!("asok: admin socket accept: {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Env {
        Env::new("test", "test daemon is shutting down")
    }

    #[test]
    fn a_running_command_keeps_its_reply() {
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let (tx, rx) = sync_channel(1);
        let worker = std::thread::spawn(move || {
            serve::<Vec<u8>>(server, &tx, &Doorbell::default(), &env(), |_| true)
        });
        client.write_all(b"bench\0").unwrap();
        let req = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        // An older worker abandoned valid commands after 30 seconds, even though they were still running.
        std::thread::sleep(Duration::from_secs(31));
        let sent = req.reply.send((0, String::new(), b"finished".to_vec()));
        let mut len = [0; 4];
        client.read_exact(&mut len).unwrap();
        let mut body = vec![0; u32::from_be_bytes(len) as usize];
        client.read_exact(&mut body).unwrap();
        worker.join().unwrap();
        assert!(sent.is_ok(), "worker abandoned the running command");
        assert_eq!(body, b"finished");
    }

    /// The `get_command_descriptions` layout: `cmdNNN` keys, the words as strings, then per argument its name, type and
    /// only the non-default fields (`req: false`, `n: "N"`, the choices of a `CephChoices` type).
    #[test]
    fn command_descriptions_document() {
        const CMDS: &[CmdDesc] = &[
            CmdDesc {
                words: &["perf", "dump"],
                args: &[],
                help: "dump the counters",
            },
            CmdDesc {
                words: &["osd", "pool", "set"],
                args: &[
                    ("pool", "CephInt", true, false),
                    ("var", "CephString", true, false),
                    ("val", "CephString", true, true),
                    ("format", "CephChoices:json|json-pretty", false, false),
                ],
                help: "set a pool value",
            },
        ];
        let document = descriptions(CMDS, &PlainWording);
        assert_eq!(document["cmd000"]["help"], "dump the counters");
        assert_eq!(
            document["cmd000"]["sig"],
            serde_json::json!(["perf", "dump"])
        );
        assert_eq!(document["cmd001"]["help"], "set a pool value");
        let sig = document["cmd001"]["sig"].as_array().unwrap();
        assert_eq!(
            sig[..3],
            [
                serde_json::json!("osd"),
                serde_json::json!("pool"),
                serde_json::json!("set")
            ]
        );
        assert_eq!(
            sig[3],
            serde_json::json!({"name": "pool", "type": "CephInt"})
        );
        // `n`: the value may repeat.
        assert_eq!(
            sig[5],
            serde_json::json!({"name": "val", "type": "CephString", "n": "N"})
        );
        // An optional argument carries `req: false` and its choices.
        assert_eq!(
            sig[6],
            serde_json::json!({"name": "format", "type": "CephChoices",
                               "strings": "json|json-pretty", "req": false})
        );
        assert_eq!(document.as_object().unwrap().len(), 2);
    }

    /// A host maps its own wording (the OSD's store identity) without touching the layout.
    #[test]
    fn command_descriptions_use_the_hosts_wording() {
        struct Store;
        impl CommandWording for Store {
            fn words(&self, words: &'static [&'static str]) -> Vec<String> {
                words
                    .iter()
                    .map(|word| {
                        if *word == "bluestore" {
                            "flashstore".to_owned()
                        } else {
                            (*word).to_owned()
                        }
                    })
                    .collect()
            }
            fn help(&self, help: &'static str) -> String {
                help.replace("bluestore", "flashstore")
            }
        }
        const CMDS: &[CmdDesc] = &[CmdDesc {
            words: &["bluestore", "status"],
            args: &[],
            help: "bluestore status",
        }];
        let document = descriptions(CMDS, &Store);
        assert_eq!(
            document["cmd000"]["sig"],
            serde_json::json!(["flashstore", "status"])
        );
        assert_eq!(document["cmd000"]["help"], "flashstore status");
    }

    #[test]
    fn command_output_formats() {
        let compact = br#"{"osd":{"op":1}}"#;
        let pretty_body = b"{\n  \"osd\": {\n    \"op\": 1\n  }\n}\n";
        let ok = |b: &[u8]| (0, String::new(), b.to_vec());
        for cmd in [r#"{}"#, r#"{"format":"json-pretty"}"#] {
            assert_eq!(render(cmd, ok(compact)), pretty_body);
            for bytes in [b"".as_slice(), b"plain text\n", b"\0\xffbinary"] {
                assert_eq!(render(cmd, ok(bytes)), bytes);
            }
        }
        for cmd in [r#"{"format":"json"}"#, r#"{"format":"jsonl"}"#] {
            assert_eq!(render(cmd, ok(compact)), compact);
            assert_eq!(render(cmd, ok(b"")), b"");
        }
    }

    fn ask(path: &Path, req: &[u8]) -> String {
        let mut c = UnixStream::connect(path).unwrap();
        c.write_all(req).unwrap();
        c.write_all(b"\0").unwrap();
        let mut len = [0u8; 4];
        c.read_exact(&mut len).unwrap();
        let mut v = vec![0u8; u32::from_be_bytes(len) as usize];
        c.read_exact(&mut v).unwrap();
        String::from_utf8(v).unwrap()
    }

    #[test]
    fn saturated_control_command_queue_returns_eagain_without_waiting() {
        let (tx, _rx) = sync_channel(0);
        let (mut client, server) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            serve::<Vec<u8>>(server, &tx, &Doorbell::default(), &env(), |_| true)
        });
        client.write_all(b"perf dump\0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut length = [0; 4];
        client.read_exact(&mut length).unwrap();
        let mut body = vec![0; u32::from_be_bytes(length) as usize];
        client.read_exact(&mut body).unwrap();
        assert!(String::from_utf8(body).unwrap().starts_with("ERROR: (11)"));
        worker.join().unwrap();
    }

    #[test]
    fn large_admin_request_uses_block_reads() {
        struct CountReads {
            input: std::io::Cursor<Vec<u8>>,
            calls: usize,
        }
        impl Read for CountReads {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                self.calls += 1;
                self.input.read(out)
            }
        }
        let text = format!("{{\"prefix\":\"{}\"}}", "x".repeat(16 * 1024));
        let mut wire = text.as_bytes().to_vec();
        wire.push(0);
        let old_calls = wire.len(); // Baseline requests one byte from Read each iteration.
        let expected_calls = wire.len().div_ceil(4096);
        let mut reader = CountReads {
            input: std::io::Cursor::new(wire),
            calls: 0,
        };
        assert_eq!(read_request(&mut reader).unwrap(), text.as_bytes());
        assert_eq!(reader.calls, expected_calls);
        println!(
            "admin request bytes={} baseline_reads={old_calls} buffered_reads={}",
            text.len(),
            reader.calls
        );
    }

    #[test]
    fn buffered_reader_preserves_legacy_and_text_boundaries() {
        for (wire, expected) in [
            (b"perf dump\0ignored".as_slice(), b"perf dump".as_slice()),
            (b"perf dump\nignored".as_slice(), b"perf dump".as_slice()),
            (&[0, 0, 0, 2, 99], &[0, 0, 0, 2]),
        ] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            client.write_all(wire).unwrap();
            assert_eq!(read_request(&mut server).unwrap(), expected);
        }
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            client.write_all(&[0, 0]).unwrap();
            client.write_all(&[0, 1]).unwrap();
        });
        assert_eq!(read_request(&mut server).unwrap(), [0, 0, 0, 1]);
        writer.join().unwrap();
    }

    /// Drop of the server ends every request in progress at once and joins the workers before it returns (nothing of
    /// them runs past the process's `main`): a command waiting for the owner gets the stopping text, a client that
    /// never finishes its request is cut off; neither waits for its timeout.
    #[test]
    fn drop_ends_requests_in_progress_and_joins_the_workers() {
        let p = std::env::temp_dir().join(format!("asok-drop-{}.asok", std::process::id()));
        let (srv, rx) = start::<Vec<u8>>(&p, 0o660, env()).unwrap();
        let mut waiting = UnixStream::connect(&p).unwrap();
        waiting
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        waiting.write_all(b"perf dump\0").unwrap();
        // the command reached the owner, which never answers (its loop ended)
        let req = rx.rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut stalled = UnixStream::connect(&p).unwrap();
        stalled.write_all(b"{unfinished").unwrap();
        // the stalled client is being served (its worker reads) before the drop
        let t = std::time::Instant::now();
        while !srv
            .workers
            .lock()
            .unwrap()
            .busy
            .iter()
            .filter(|b| b.client.is_some())
            .count()
            .eq(&2)
        {
            assert!(
                t.elapsed() < Duration::from_secs(5),
                "WARNING TIMEOUT asok workers busy exceeded 5s (test)"
            );
            std::thread::yield_now();
        }
        let t = std::time::Instant::now();
        drop(srv);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        let mut len = [0u8; 4];
        waiting.read_exact(&mut len).unwrap();
        let mut body = vec![0; u32::from_be_bytes(len) as usize];
        waiting.read_exact(&mut body).unwrap();
        let text = String::from_utf8(body).unwrap();
        assert!(text.starts_with("ERROR: (38)"), "{text}");
        assert!(text.contains("test daemon is shutting down"), "{text}");
        assert!(!p.exists());
        drop(req);
    }

    /// A queued command wakes the owner: the owner's sleep proof sees it and its re-check takes it.
    #[test]
    fn a_queued_command_wakes_the_owner() {
        #[derive(Debug)]
        struct Woken(Mutex<Sender<()>>);
        impl ingress::Waker for Woken {
            fn wake(&self) {
                let _ = self.0.lock().unwrap().send(());
            }
        }
        let p = std::env::temp_dir().join(format!("asok-wake-{}.asok", std::process::id()));
        let (_srv, rx) = start::<Vec<u8>>(&p, 0o660, env()).unwrap();
        let (tx, woken) = channel();
        rx.set_waker(Arc::new(Woken(Mutex::new(tx))));
        assert!(!rx.waiting());
        let client = std::thread::spawn({
            let p = p.clone();
            move || ask(&p, br#"{"prefix":"perf dump"}"#.as_slice())
        });
        woken
            .recv_timeout(Duration::from_secs(5))
            .expect("WARNING TIMEOUT asok wake exceeded 5s (test): the queued command did not wake the owner");
        assert!(rx.waiting(), "the re-check sees the queued command");
        let req = rx.try_recv().expect("queued");
        assert!(!rx.waiting());
        req.reply
            .send((0, String::new(), br#"{"osd":{"op":1}}"#.to_vec()))
            .unwrap();
        let reply = client.join().unwrap();
        assert!(reply.contains("\"op\": 1"), "{reply}");
    }

    /// A body the render thread finished wakes the owner like a queued request.
    #[test]
    fn a_rendered_body_wakes_the_owner() {
        #[derive(Debug)]
        struct Woken(Mutex<Sender<()>>);
        impl ingress::Waker for Woken {
            fn wake(&self) {
                let _ = self.0.lock().unwrap().send(());
            }
        }
        let p = std::env::temp_dir().join(format!("asok-render-wake-{}.asok", std::process::id()));
        let (_srv, rx) = start::<Vec<u8>>(&p, 0o660, env()).unwrap();
        let (tx, woken) = channel();
        rx.set_waker(Arc::new(Woken(Mutex::new(tx))));
        let body = rx
            .render(br#"{"osd":{"op":1}}"#.to_vec(), true)
            .expect("render thread runs");
        woken
            .recv_timeout(Duration::from_secs(5))
            .expect("WARNING TIMEOUT asok render wake exceeded 5s (test): the finished body did not wake the owner");
        assert!(rx.waiting(), "the re-check sees the finished body");
        assert_eq!(rx.rendered(&body).unwrap(), br#"{"osd":{"op":1}}"#);
        assert!(!rx.waiting());
    }

    #[test]
    fn slow_admin_client_does_not_block_another_client() {
        let p = std::env::temp_dir().join(format!("asok-parallel-{}.asok", std::process::id()));
        let (_srv, _rx) = start::<Vec<u8>>(&p, 0o660, env()).unwrap();
        let mut stalled = UnixStream::connect(&p).unwrap();
        stalled.write_all(b"{unfinished").unwrap();
        let mut ready = UnixStream::connect(&p).unwrap();
        ready
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        ready.write_all(b"0\0").unwrap();
        let mut reply = [0; 5];
        ready.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [0, 0, 0, 1, b'2']);
    }

    /// A private directory per test: the staging directory must be gone after every start.
    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("asok-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        d
    }

    fn entries(d: &Path) -> Vec<std::ffi::OsString> {
        let mut v: Vec<_> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        v.sort();
        v
    }

    /// A permission failure after the bind publishes nothing and leaves no staging directory behind.
    #[test]
    fn a_failed_restriction_removes_the_bound_socket() {
        let d = scratch("fail");
        let p = d.join("osd.asok");
        let r = start_restricted::<Vec<u8>>(&p, env(), |_, _| {
            Err(std::io::Error::other("chmod refused"))
        });
        assert!(r.is_err());
        assert!(entries(&d).is_empty(), "left behind: {:?}", entries(&d));
        std::fs::remove_dir(d).unwrap();
    }

    /// A failed start never touches the published path: a socket another daemon bound there meanwhile stays.
    #[test]
    fn a_failed_restriction_keeps_a_socket_bound_by_another_daemon() {
        let d = scratch("swap");
        let p = d.join("osd.asok");
        let mut other = None;
        let r = start_restricted::<Vec<u8>>(&p, env(), |_, _| {
            other = Some(UnixListener::bind(&p).unwrap());
            Err(std::io::Error::other("chmod refused"))
        });
        assert!(r.is_err());
        assert!(
            UnixStream::connect(&p).is_ok(),
            "the other daemon's socket was removed"
        );
        drop(other);
        std::fs::remove_file(&p).unwrap();
        assert!(entries(&d).is_empty(), "left behind: {:?}", entries(&d));
        std::fs::remove_dir(d).unwrap();
    }

    /// A writer of the parent directory swaps the socket path for a symlink to a private file between bind and chmod.
    /// The chmod must not follow it; the published socket replaces the planted link.
    #[test]
    fn restriction_never_follows_a_symlink_planted_at_the_path() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = scratch("plant");
        let p = d.join("osd.asok");
        let victim = d.join("keyring");
        std::fs::write(&victim, b"secret").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (srv, _rx) = start_restricted::<Vec<u8>>(&p, env(), |dir, name| {
            let _ = std::fs::remove_file(&p);
            std::os::unix::fs::symlink(&victim, &p).unwrap();
            restrict_socket(dir, name, 0o660)
        })
        .unwrap();
        let mode = std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "victim widened to {mode:04o}");
        assert!(
            std::fs::symlink_metadata(&p)
                .unwrap()
                .file_type()
                .is_socket()
        );
        assert!(UnixStream::connect(&p).is_ok());
        drop(srv);
        assert_eq!(entries(&d), vec![std::ffi::OsString::from("keyring")]);
        std::fs::remove_dir_all(d).unwrap();
    }

    /// A stale socket (nobody listens) is replaced in place; the replacement answers.
    #[test]
    fn a_stale_socket_is_replaced() {
        let d = scratch("stale");
        let p = d.join("osd.asok");
        drop(UnixListener::bind(&p).unwrap());
        let (srv, _rx) = start::<Vec<u8>>(&p, 0o660, env()).unwrap();
        assert!(UnixStream::connect(&p).is_ok());
        drop(srv);
        assert!(entries(&d).is_empty(), "left behind: {:?}", entries(&d));
        std::fs::remove_dir(d).unwrap();
    }

    #[test]
    fn startup_preserves_non_socket_entries() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("asok-nonsocket-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("keyring");
        std::fs::write(&file, b"secret").unwrap();
        assert!(start::<Vec<u8>>(&file, 0o660, env()).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"secret");
        let alias = dir.join("alias");
        symlink(&file, &alias).unwrap();
        assert!(start::<Vec<u8>>(&alias, 0o660, env()).is_err());
        assert!(std::fs::symlink_metadata(&alias).unwrap().is_symlink());
        let dangling = dir.join("dangling");
        symlink(dir.join("absent"), &dangling).unwrap();
        assert!(start::<Vec<u8>>(&dangling, 0o660, env()).is_err());
        assert!(std::fs::symlink_metadata(&dangling).unwrap().is_symlink());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The socket is restricted to owner and group, and a mode that cannot be set is an error (it used to be
    /// swallowed: the daemon served admin commands on a socket any local user could reach).
    #[test]
    fn the_admin_socket_is_restricted_and_a_failed_restriction_is_an_error() {
        use std::os::unix::fs::PermissionsExt as _;
        let p = std::env::temp_dir().join(format!("asok-mode-{}.asok", std::process::id()));
        let (srv, _rx) = start::<Vec<u8>>(&p, 0o660, env()).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660, "{}: {mode:04o}", p.display());
        drop(srv);
        // the result is propagated, never discarded
        let dir = std::fs::File::open(std::env::temp_dir()).unwrap();
        assert!(restrict_socket(&dir, c"asok-mode-absent", 0o660).is_err());
    }

    /// `admin_socket_mode` (stock: octal text, empty = the schema's type-zero default): the created socket carries
    /// exactly the configured mode, and a value that is no octal mode is refused instead of silently becoming 0660.
    #[test]
    fn the_admin_socket_takes_the_configured_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(mode(""), Ok(0o660), "the stock default keeps 0660");
        assert_eq!(mode(" 0660 "), Ok(0o660));
        assert_eq!(
            mode("660"),
            Ok(0o660),
            "octal, with or without the leading 0"
        );
        assert_eq!(mode("0600"), Ok(0o600));
        assert_eq!(mode("0"), Ok(0));
        assert_eq!(mode("0770"), Ok(0o770));
        for bad in ["0999", "0o660", "-660", "0660x", "rw-rw----", "077777"] {
            let e = mode(bad).unwrap_err();
            assert!(e.contains("0660") || e.contains("07777"), "{bad}: {e}");
        }
        for (m, want) in [("0600", 0o600), ("664", 0o664), ("0770", 0o770)] {
            let p =
                std::env::temp_dir().join(format!("asok-{want:04o}-{}.asok", std::process::id()));
            let _ = std::fs::remove_file(&p);
            let (srv, _rx) = start::<Vec<u8>>(&p, mode(m).unwrap(), env()).unwrap();
            let got = std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777;
            assert_eq!(got, want, "{m}: {got:04o}");
            drop(srv);
        }
    }

    /// A request longer than [`MAX_REQ`] is answered with an error, not dropped (the client used to see a bare EOF).
    #[test]
    fn an_oversize_request_is_refused_with_an_error() {
        let p = std::env::temp_dir().join(format!("asok-large-{}.asok", std::process::id()));
        let (_srv, _rx) = start::<Vec<u8>>(&p, 0o660, env()).unwrap();
        let c = UnixStream::connect(&p).unwrap();
        let writer = std::thread::spawn(move || {
            let mut c = c;
            // no terminator: the server must not wait for the rest of an impossible request
            let _ = c.write_all(&vec![b'x'; MAX_REQ + 1]);
            c
        });
        let mut c = writer.join().unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut len = [0u8; 4];
        c.read_exact(&mut len)
            .expect("the server answers instead of closing");
        let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
        c.read_exact(&mut body).unwrap();
        let text = String::from_utf8(body).unwrap();
        assert!(text.starts_with("ERROR: (22)"), "{text}");
        assert!(text.contains("request exceeds"), "{text}");
    }

    /// A reply body is length-prefixed with a u32; one that does not fit is refused at the boundary instead of sending a
    /// truncated length that desynchronizes the client.
    #[test]
    fn a_reply_that_does_not_fit_the_length_header_is_refused() {
        assert_eq!(reply_len(0), Some(0));
        assert_eq!(reply_len(u32::MAX as usize), Some(u32::MAX));
        assert_eq!(reply_len(u32::MAX as usize + 1), None);
    }

    #[test]
    fn protocol_roundtrip() {
        let p = std::env::temp_dir().join(format!("asok-test-{}.asok", std::process::id()));
        let (srv, rx) = start::<Vec<u8>>(&p, 0o660, env()).unwrap();
        let core = std::thread::spawn(move || {
            for _ in 0..3 {
                let r = rx.rx.recv().unwrap();
                let v: Value = serde_json::from_str(&r.cmd).unwrap();
                let res = match v["prefix"].as_str().unwrap() {
                    "perf dump" => (0, String::new(), br#"{"osd":{"op":1}}"#.to_vec()),
                    _ => (-22, "bad".to_owned(), Vec::new()),
                };
                r.reply.send(res).unwrap();
            }
        });
        assert_eq!(ask(&p, b"0"), "2");
        let pretty_text = ask(&p, br#"{"prefix":"perf dump"}"#.as_slice());
        assert!(
            pretty_text.contains("\"op\": 1") && pretty_text.contains('\n'),
            "{pretty_text}"
        );
        let compact = br#"{"prefix":"perf dump","format":"json"}"#;
        assert_eq!(ask(&p, compact), r#"{"osd":{"op":1}}"#);
        assert_eq!(ask(&p, b"nope"), "ERROR: (22) Invalid argument\nbad\n");
        core.join().unwrap();
        // a second daemon on the same path is refused while this one lives
        assert!(start::<Vec<u8>>(&p, 0o660, env()).is_err());
        drop(srv);
        assert!(!p.exists());
    }

    /// jsonl and plain bodies reach the client byte for byte (one object per line, newline-terminated).
    #[test]
    fn jsonl_and_plain_bodies_are_not_reformatted() {
        let ok = |b: &[u8]| (0, String::new(), b.to_vec());
        let one = b"{\"a\":1}\n";
        assert_eq!(render(r#"{"prefix":"x","format":"jsonl"}"#, ok(one)), one);
        let two = b"{\"a\":1}\n{\"a\":2}\n";
        assert_eq!(render(r#"{"prefix":"x","format":"jsonl"}"#, ok(two)), two);
        let plain = b"line\n";
        assert_eq!(
            render(r#"{"prefix":"x","format":"plain"}"#, ok(plain)),
            plain
        );
        assert_eq!(render(r#"{"prefix":"x","format":"jsonl"}"#, ok(b"")), b"");
    }

    #[test]
    fn replacement_admin_socket_survives_old_server_drop() {
        let p = std::env::temp_dir().join(format!("asok-replace-{}.asok", std::process::id()));
        let (old, _old_rx) = start::<Vec<u8>>(&p, 0o660, env()).unwrap();
        std::fs::remove_file(&p).unwrap();
        let (replacement, _new_rx) = start::<Vec<u8>>(&p, 0o660, env()).unwrap();
        drop(old);
        assert!(
            UnixStream::connect(&p).is_ok(),
            "replacement must stay reachable"
        );
        drop(replacement);
        assert!(!p.exists(), "the owner removes its own socket");
    }

    #[test]
    fn drop_joins_accept_even_after_socket_path_is_unlinked() {
        let path = std::env::temp_dir().join(format!("asok-owned-{}.sock", std::process::id()));
        for unlink in [false, true] {
            let (server, _requests) = start::<Vec<u8>>(&path, 0o660, env()).unwrap();
            let workers = Arc::downgrade(&server.workers);
            if unlink {
                std::fs::remove_file(&path).unwrap();
            }
            drop(server);
            assert!(
                workers.upgrade().is_none(),
                "all worker and accept owners retired"
            );
            assert!(!path.exists());
        }
    }

    /// Run [`accept_loop`] on a fresh listener at `path` with the accept step injected (`accept` gets that listener),
    /// serve the first client it delivers like a worker does, and return what that client received. Asserts that the
    /// loop is still running after the injection, then ends it through the stop end.
    fn reply_through_injected_accept(
        tag: &str,
        mut accept: impl FnMut(&UnixListener) -> std::io::Result<UnixStream> + Send + 'static,
    ) -> String {
        let d = scratch(tag);
        let p = d.join("osd.asok");
        let listener = UnixListener::bind(&p).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (stop, stop_wake) = UnixStream::pair().unwrap();
        let (pending, clients) = sync_channel(16);
        let workers = Mutex::new(Workers::<Vec<u8>>::default());
        let accept_thread = std::thread::spawn(move || {
            accept_loop(&listener, &stop, &pending, &workers, || accept(&listener))
        });
        let client = std::thread::spawn({
            let p = p.clone();
            move || {
                let mut c = UnixStream::connect(&p).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                c.write_all(b"0\0").unwrap();
                let mut len = [0; 4];
                c.read_exact(&mut len).unwrap();
                let mut body = vec![0; u32::from_be_bytes(len) as usize];
                c.read_exact(&mut body).unwrap();
                String::from_utf8(body).unwrap()
            }
        });
        let conn = clients
            .recv_timeout(Duration::from_secs(5))
            .expect("WARNING TIMEOUT asok accept exceeded 5s (test): the loop left on the injected accept error")
            .expect("client");
        let (commands, _requests) = sync_channel(1);
        // The legacy "0" command is answered by the worker itself, no owner needed.
        let worker = std::thread::spawn(move || {
            serve::<Vec<u8>>(conn, &commands, &Doorbell::default(), &env(), |_| true)
        });
        let reply = client.join().unwrap();
        worker.join().unwrap();
        assert!(!accept_thread.is_finished(), "the accept loop ended");
        drop(stop_wake);
        accept_thread.join().unwrap();
        std::fs::remove_dir_all(d).unwrap();
        reply
    }

    /// A per-connection accept error (a client that reset before it was accepted, `ECONNABORTED`) used to end the
    /// accept thread: the socket stayed on disk, nobody accepted and every `ceph daemon` call hung until a restart.
    #[test]
    fn accept_survives_a_per_connection_error() {
        let aborted = std::cell::Cell::new(true);
        let reply = reply_through_injected_accept("aborted", move |l| {
            if aborted.replace(false) {
                return Err(std::io::Error::from_raw_os_error(libc::ECONNABORTED));
            }
            l.accept().map(|(c, _)| c)
        });
        assert_eq!(reply, "2");
    }
}
