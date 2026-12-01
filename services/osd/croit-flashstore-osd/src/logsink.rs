// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Log sink state machine (spec ops-observability 6.9): the file sink writes
//! `<ISO-8601 local ts with µs and numeric offset> <thread id hex> <priority> osd <message>`; stderr keeps the existing
//! `[uptime] <message>` driver line. The network sinks speak the stock protocols natively: journald's datagram protocol,
//! RFC 3164 syslog and GELF 1.1 over UDP (no libsystemd). The sink keeps the last `log_max_recent` entries and answers
//! `log dump` with the classic framing. Pure sink logic (no process wiring), so it is unit-tested on every platform.
// The driver wiring (`obs`) is feature-gated; a bare test build compiles the sink without it.
#![cfg_attr(
    not(any(
        all(feature = "kernel-probe", target_os = "linux"),
        all(feature = "knet", target_os = "linux")
    )),
    allow(dead_code)
)]
use std::cell::OnceCell;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{ToSocketAddrs, UdpSocket};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::thread::ThreadId;
use std::time::{Duration, Instant};

/// Longest text kept per line; anything longer is cut with a marker.
pub(crate) const LOG_TEXT_MAX: usize = 16 * 1024;

pub(crate) static LOG_DROPPED: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// The emitting thread's id and name, resolved once per thread (`thread_id` formatting is off the core loop).
    static THREAD: OnceCell<(ThreadId, Arc<str>)> = const { OnceCell::new() };
}

/// One recent log entry: emit time (formatted in the sink thread), emitting thread and text.
#[derive(Debug, Clone)]
pub(crate) struct Recent {
    /// Wall clock at emit time, since UNIX_EPOCH.
    at: Duration,
    /// Process uptime at emit time (the classic stderr prefix).
    uptime: f64,
    tid: ThreadId,
    name: Arc<str>,
    prio: u8,
    text: String,
    /// Gathered only: the gather level kept it, the log level did not, so it enters the recent ring and no sink
    /// (stock `debug_<subsys>` `N/M`).
    pub(crate) ring_only: bool,
}

pub(crate) struct Sink {
    stderr: bool,
    file: Option<(PathBuf, File)>,
    /// journald / syslog / graylog (spec 6.9), disabled unless configured.
    net: NetSink,
    /// The `err_to_*` outputs: the same destinations, error-class records only.
    err_net: NetSink,
    /// The in-memory recent ring, oldest first, capacity `log_max_recent`.
    recent: VecDeque<Recent>,
    max_recent: usize,
    max_new: usize,
    /// Effective `log_file` ("" = none), for the `log dump` footer.
    log_file: String,
    /// Sink start, the origin of the stderr uptime prefix of sink-generated lines.
    started: Instant,
    /// `log_stop_at_utilization` gate of the file sink (spec 6.9.1); `None` while the check is off or no file is used.
    util: Option<UtilGate>,
}

impl Sink {
    pub(crate) fn new(
        stderr: bool,
        file: Option<(PathBuf, File)>,
        net: NetSink,
        err_net: NetSink,
        max_recent: usize,
        max_new: usize,
        log_file: String,
    ) -> Sink {
        Sink {
            stderr,
            file,
            net,
            err_net,
            recent: VecDeque::new(),
            max_recent,
            max_new,
            log_file,
            started: Instant::now(),
            util: None,
        }
    }

    /// Bound of the sink queue: `log_max_new` (spec 6.9).
    pub(crate) fn queue_cap(&self) -> usize {
        self.max_new.max(1)
    }

    /// Arm the `log_stop_at_utilization` check of the file sink from the configured threshold (spec 6.9.1). Without a
    /// file sink there is no filesystem to guard; that configuration reports the option as having no effect
    /// ([`crate::obs`]).
    pub(crate) fn set_stop_at_utilization(&mut self, threshold: f64) {
        self.util = self
            .file
            .as_ref()
            .map(|(p, _)| UtilGate::new(p.clone(), threshold));
    }
}

#[derive(Debug)]
pub(crate) enum LogCmd {
    Line(Recent),
    /// `log flush` from a core: flush now, no reply (the command answers without waiting).
    Flush,
    /// SIGHUP / `log reopen`: wakes the worker, which reopens the file sink when the reopen flag is set (`obs::reopen`).
    Reopen,
    /// Shutdown drain: flush and answer, so the waiter can bound it.
    FlushAndAck(std::sync::mpsc::Sender<()>),
    /// `log dump`: write the recent ring plus the caller's `logging levels` section to every sink.
    Dump {
        levels: String,
    },
}

/// The one line the file sink writes: `<ISO-8601 local ts with µs and numeric offset> <thread id hex> <priority>
/// <subsystem> <message>`.
pub(crate) fn format_entry(r: &Recent) -> String {
    format!(
        "{} {} {} osd {}",
        iso_local(r.at),
        tid_hex(r.tid),
        r.prio,
        r.text
    )
}

pub(crate) fn open_log(p: &PathBuf) -> std::io::Result<File> {
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    open_regular(p, true)
}

/// Open `p` for writing `O_NOFOLLOW` at its final component and refuse anything but a regular file. The SPDK
/// tiers keep root after the privilege drop, so a directory the daemon user can write must not redirect the open to
/// another file (a planted symlink would clobber it) or to a FIFO that blocks the opener for good.
pub(crate) fn open_regular(p: &PathBuf, append: bool) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut o = OpenOptions::new();
    o.create(true).write(true);
    if append {
        o.append(true);
    }
    let f = o
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(p)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(f)
}

pub(crate) fn reopen_sink(s: &mut Sink) {
    if let Some((p, f)) = &mut s.file {
        match open_log(p) {
            Ok(n) => *f = n,
            Err(e) => eprintln!(
                "croit-flashstore-osd: WARNING log reopen {}: {e}",
                p.display()
            ),
        }
    }
}

// ---------------------------------------------------------------- log_stop_at_utilization

/// Interval between two utilization readings of the log file's filesystem (`log_stop_at_utilization`, spec
/// ops-observability 6.9.1). A filesystem fills on a disk-time scale, so one `statvfs` here protects it while a line
/// costs at most this one reading per interval; no timer runs for it.
const UTIL_CHECK: Duration = Duration::from_secs(10);

/// Used fraction of a filesystem from its block counts (`statvfs` `f_blocks` / `f_bfree`), `None` for one that reports
/// no blocks.
pub(crate) fn used_fraction(blocks: u64, free: u64) -> Option<f64> {
    (blocks != 0).then(|| blocks.saturating_sub(free) as f64 / blocks as f64)
}

/// `log_stop_at_utilization`'s rule: the file sink stops above the threshold, writing resumes at or below it.
pub(crate) fn log_fs_full(used: f64, threshold: f64) -> bool {
    used > threshold
}

/// Used fraction of the filesystem that holds `path`, `None` when it cannot be read.
pub(crate) fn fs_used(path: &Path) -> Option<f64> {
    use std::os::unix::ffi::OsStrExt as _;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut v = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: statvfs fills the caller's struct and returns 0, or returns -1 without writing a usable one.
    if unsafe { libc::statvfs(c.as_ptr(), v.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: statvfs returned 0, so the whole struct is initialized.
    let v = unsafe { v.assume_init() };
    // `f_blocks`/`f_bfree` are `fsblkcnt_t`: `u64` on Linux, a 32-bit type on Apple, so widen only there.
    #[cfg(target_vendor = "apple")]
    let (blocks, free) = (u64::from(v.f_blocks), u64::from(v.f_bfree));
    #[cfg(not(target_vendor = "apple"))]
    let (blocks, free) = (v.f_blocks, v.f_bfree);
    used_fraction(blocks, free)
}

/// One change of the utilization gate; each is exactly one loud line (spec 6.9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FsGate {
    /// The filesystem rose above `log_stop_at_utilization`: the file sink stops.
    Stopped,
    /// It dropped back to or below the threshold: the file sink writes again.
    Resumed,
}

/// `log_stop_at_utilization` state of the file sink: writing or stopped, edge-triggered so each change is said once.
pub(crate) struct UtilStop {
    threshold: f64,
    stopped: bool,
}

impl UtilStop {
    fn new(threshold: f64) -> UtilStop {
        UtilStop {
            threshold,
            stopped: false,
        }
    }

    /// The edge of one utilization reading: `Stopped` on the first reading above the threshold, `Resumed` on the first
    /// one at or below it, `None` while the state holds (a repeated line would bury the event it reports).
    fn update(&mut self, used: f64) -> Option<FsGate> {
        match (log_fs_full(used, self.threshold), self.stopped) {
            (true, false) => {
                self.stopped = true;
                Some(FsGate::Stopped)
            }
            (false, true) => {
                self.stopped = false;
                Some(FsGate::Resumed)
            }
            _ => None,
        }
    }

    /// Whether the file sink writes the next line.
    fn writing(&self) -> bool {
        !self.stopped
    }

    /// The line of one edge: what happened to the log file, its filesystem's utilization and the option's value.
    fn text(&self, edge: FsGate, path: &Path, used: f64) -> String {
        let pct = used * 100.0;
        let threshold = self.threshold;
        let file = path.display();
        match edge {
            FsGate::Stopped => format!(
                "WARNING log_stop_at_utilization={threshold}: log file {file} no longer written, its filesystem is at \
                 {pct:.1}% used (logging continues on the other sinks until it drops to or below the threshold)"
            ),
            FsGate::Resumed => format!(
                "log_stop_at_utilization={threshold}: log file {file} written again, its filesystem is at {pct:.1}% used"
            ),
        }
    }
}

/// The `log_stop_at_utilization` gate of the file sink: the state machine plus the one filesystem reading the interval
/// allows. The sink worker owns it, so the check is off every core and off every op path.
pub(crate) struct UtilGate {
    /// The log file whose filesystem the check reads.
    path: PathBuf,
    stop: UtilStop,
    /// The last utilization the check read (the percentage of the edge line).
    used: f64,
    /// When the filesystem was last read; `None` before the first line, and it is read for that line at once.
    last: Option<Instant>,
}

impl UtilGate {
    fn new(path: PathBuf, threshold: f64) -> UtilGate {
        UtilGate {
            path,
            stop: UtilStop::new(threshold),
            used: 0.0,
            last: None,
        }
    }

    /// The state edge a line at `now` discovers: reads the filesystem when the interval has elapsed (never more often),
    /// and leaves the state unchanged when the reading fails.
    fn poll(&mut self, now: Instant) -> Option<FsGate> {
        if self
            .last
            .is_some_and(|last| now.duration_since(last) < UTIL_CHECK)
        {
            return None;
        }
        self.last = Some(now);
        let used = fs_used(&self.path)?;
        self.used = used;
        self.stop.update(used)
    }

    /// Whether the file sink writes the next line.
    fn writing(&self) -> bool {
        self.stop.writing()
    }

    /// The line of one edge.
    fn message(&self, edge: FsGate) -> String {
        self.stop.text(edge, &self.path, self.used)
    }
}

/// The entry into the recent ring (capacity `log_max_recent`, oldest dropped; spec 6.9).
fn remember(s: &mut Sink, r: Recent) {
    if s.max_recent > 0 {
        while s.recent.len() >= s.max_recent {
            s.recent.pop_front();
        }
        s.recent.push_back(r);
    }
}

/// A utilization-gate line of the file sink (spec 6.9.1): stderr always (the warning about the log itself must not
/// depend on `log_to_stderr`), the record to the network sinks and the recent ring - never the file, which is the
/// sink the gate just stopped.
fn gate_line(s: &mut Sink, text: String) {
    eprintln!("croit-flashstore-osd: {text}");
    let r = entry(s.started.elapsed().as_secs_f64(), 0, text);
    s.net.write(&r);
    s.err_net.write(&r);
    remember(s, r);
}

/// `<ts> <tid> <prio> osd <text>` to the file sink, `[uptime] <text>` to stderr, the record to the network sinks and
/// the entry into the recent ring. The `err_to_*` outputs get the error class only: this daemon's levels are unsigned
/// debug levels, so 0 is the always-shown class that carries the error and warning lines (stock's negative priorities).
pub(crate) fn write_entry(s: &mut Sink, r: Recent) {
    if !r.ring_only {
        s.net.write(&r);
        if r.prio == 0 {
            s.err_net.write(&r);
        }
        if s.stderr {
            eprintln!("[{:9.3}] {}", r.uptime, r.text);
        }
        // `log_stop_at_utilization` of the file sink (spec 6.9.1): the reading and its edge line run here, in the sink
        // worker, so no core and no op path ever checks a filesystem
        let gate = s.util.as_mut().map(|g| {
            let edge = g.poll(Instant::now()).map(|e| g.message(e));
            (edge, g.writing())
        });
        let mut write_file = s.file.is_some();
        if let Some((edge, writing)) = gate {
            write_file = writing;
            if let Some(text) = edge {
                gate_line(s, text);
            }
        }
        if write_file && let Some((_, f)) = &mut s.file {
            let _ = writeln!(f, "{}", format_entry(&r));
        }
    }
    remember(s, r);
}

/// Raw text to every enabled sink (a dump line).
fn write_text(s: &mut Sink, text: &str) {
    s.net.write_text(text);
    if s.stderr {
        eprintln!("{text}");
    }
    if let Some((_, f)) = &mut s.file {
        let _ = writeln!(f, "{text}");
    }
}

/// ISO-8601 local time with microseconds and the numeric UTC offset (`2026-11-05T11:20:00.123456+0100`); sink thread
/// only (localtime_r is not on the core loop).
fn iso_local(d: Duration) -> String {
    let secs = d.as_secs() as libc::time_t;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: localtime_r fills the caller's `tm`; it returns NULL for a time it cannot represent.
    if unsafe { libc::localtime_r(&secs, tm.as_mut_ptr()) }.is_null() {
        return osd::crash::iso_utc(d);
    }
    // SAFETY: localtime_r returned non-NULL, so the whole `tm` is initialized.
    let tm = unsafe { tm.assume_init() };
    let off = tm.tm_gmtoff;
    let (sign, off) = if off < 0 { ('-', -off) } else { ('+', off) };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}{sign}{:02}{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        d.subsec_micros(),
        off / 3600,
        off % 3600 / 60
    )
}

/// `ThreadId` as the numeric id (the value the debug form carries).
fn tid_num(t: ThreadId) -> u64 {
    let raw = format!("{t:?}");
    raw.trim_start_matches("ThreadId(")
        .trim_end_matches(')')
        .parse::<u64>()
        .unwrap_or(0)
}

/// `ThreadId` as the classic hex text.
fn tid_hex(t: ThreadId) -> String {
    format!("{:x}", tid_num(t))
}

/// The emitting thread's id and name; resolved once per thread (one small allocation, no per-line formatting).
fn thread_ident() -> (ThreadId, Arc<str>) {
    THREAD.with(|c| {
        c.get_or_init(|| {
            let t = std::thread::current();
            (t.id(), Arc::from(t.name().unwrap_or("(unnamed)")))
        })
        .clone()
    })
}

fn now_at() -> Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

fn entry(uptime: f64, prio: u8, text: String) -> Recent {
    let (tid, name) = thread_ident();
    Recent {
        at: now_at(),
        uptime,
        tid,
        name,
        prio,
        text,
        ring_only: false,
    }
}

/// `log dump` body: the ring, the caller's levels, the thread map and the buffering numbers (spec 6.9).
fn dump(s: &mut Sink, levels: &str) {
    write_text(s, "--- begin dump of recent events ---");
    let lines: Vec<String> = s.recent.iter().map(format_entry).collect();
    for l in lines {
        write_text(s, &l);
    }
    write_text(s, levels.trim_end_matches('\n'));
    write_text(s, "--- thread id/name ---");
    let mut seen: Vec<(ThreadId, Arc<str>)> = Vec::new();
    let threads: Vec<String> = s
        .recent
        .iter()
        .filter(|r| {
            let k = (r.tid, r.name.clone());
            if seen.contains(&k) {
                false
            } else {
                seen.push(k);
                true
            }
        })
        .map(|r| format!("{} {}", tid_hex(r.tid), r.name))
        .collect();
    for t in threads {
        write_text(s, &t);
    }
    write_text(s, &format!("max_recent {}", s.max_recent));
    write_text(s, &format!("max_new {}", s.max_new));
    write_text(s, &format!("log_file {}", s.log_file));
    write_text(s, "--- end dump of recent events ---");
}

/// One command of the sink worker (also driven directly by the tests).
pub(crate) fn handle(s: &mut Sink, cmd: LogCmd) {
    match cmd {
        LogCmd::Line(r) => {
            let dropped = LOG_DROPPED.swap(0, Ordering::Relaxed);
            if dropped != 0 {
                let text = format!("log queue: {dropped} lines dropped");
                let r = entry(s.started.elapsed().as_secs_f64(), 0, text);
                write_entry(s, r);
            }
            write_entry(s, r);
        }
        LogCmd::Flush => flush(s),
        LogCmd::Reopen => {}
        LogCmd::FlushAndAck(done) => {
            flush(s);
            let _ = done.send(());
        }
        LogCmd::Dump { levels } => {
            dump(s, &levels);
            flush(s);
        }
    }
}

fn flush(s: &mut Sink) {
    if let Some((_, f)) = &mut s.file {
        let _ = f.flush();
    }
}

pub(crate) fn retained_line(line: &str) -> String {
    if line.len() <= LOG_TEXT_MAX {
        return line.to_owned();
    }
    let mut end = LOG_TEXT_MAX - " [truncated]".len();
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    format!("{} [truncated]", &line[..end])
}

pub(crate) fn enqueue_line(tx: &SyncSender<LogCmd>, r: Recent) -> bool {
    tx.try_send(LogCmd::Line(r)).is_ok()
}

/// One log entry from an OSD line, stamped and thread-tagged on the emitting core (no time or thread formatting).
pub(crate) fn line_entry(uptime: f64, prio: u8, text: &str) -> Recent {
    entry(uptime, prio, retained_line(text))
}

// ---------------------------------------------------------------- network sinks

/// Stock's journald socket (native protocol, no libsystemd).
pub(crate) const JOURNALD_SOCKET: &str = "/run/systemd/journal/socket";
/// Stock's syslog socket (RFC 3164 datagrams).
pub(crate) const SYSLOG_SOCKET: &str = "/dev/log";

/// What the network sinks need from the daemon's identity and the `log_to_*` / `log_*` options.
#[derive(Default)]
pub(crate) struct NetCfg {
    /// `log_to_journald`.
    pub journald: bool,
    /// `log_to_syslog`: the syslog facility (`libc::LOG_*`), from [`parse_syslog_facility`].
    pub syslog: Option<u32>,
    /// `log_to_graylog`: `(log_graylog_host, log_graylog_port)`.
    pub graylog: Option<(String, u64)>,
    /// Syslog ident / journald SYSLOG_IDENTIFIER.
    pub ident: String,
    /// GELF `host`.
    pub host: String,
    /// GELF `_fsid` (cluster fsid).
    pub fsid: String,
}

/// Syslog facility named by `clog_to_syslog_facility` (the documented syslog facility option; stock has no separate
/// daemon-log facility). Its value maps a log class to a facility (`default=daemon audit=local0`); the daemon log uses
/// the `default` class. A bare name applies to every class, an unknown one keeps the stock `daemon` default.
pub(crate) fn parse_syslog_facility(v: &str) -> u32 {
    let daemon = libc::LOG_DAEMON as u32;
    let mut other = None;
    for tok in v.split([' ', '\t', ',']).filter(|t| !t.is_empty()) {
        match tok.split_once('=') {
            Some(("default", name)) => return facility(name).unwrap_or(daemon),
            Some(("audit", _)) => {}
            Some((_, name)) => other = other.or_else(|| facility(name)),
            None => return facility(tok).unwrap_or(daemon),
        }
    }
    other.unwrap_or(daemon)
}

/// `libc::LOG_*` of a facility name (the names stock's parser accepts).
fn facility(name: &str) -> Option<u32> {
    let f = match name {
        "kern" => libc::LOG_KERN,
        "user" => libc::LOG_USER,
        "mail" => libc::LOG_MAIL,
        "daemon" => libc::LOG_DAEMON,
        "auth" => libc::LOG_AUTH,
        "syslog" => libc::LOG_SYSLOG,
        "lpr" => libc::LOG_LPR,
        "news" => libc::LOG_NEWS,
        "uucp" => libc::LOG_UUCP,
        "cron" => libc::LOG_CRON,
        "authpriv" => libc::LOG_AUTHPRIV,
        "ftp" => libc::LOG_FTP,
        "local0" => libc::LOG_LOCAL0,
        "local1" => libc::LOG_LOCAL1,
        "local2" => libc::LOG_LOCAL2,
        "local3" => libc::LOG_LOCAL3,
        "local4" => libc::LOG_LOCAL4,
        "local5" => libc::LOG_LOCAL5,
        "local6" => libc::LOG_LOCAL6,
        "local7" => libc::LOG_LOCAL7,
        _ => return None,
    };
    Some(f as u32)
}

/// Syslog/journald severity of a Ceph log priority: negative (not produced by this daemon's unsigned levels) = error,
/// 0 = warning, below 5 = notice, below 10 = info, the rest debug (the stock journald mapping).
fn severity(prio: u8) -> u32 {
    match prio {
        0 => 4,
        1..=4 => 5,
        5..=9 => 6,
        _ => 7,
    }
}

/// GELF metadata bound to the sink at start (hostname and cluster fsid).
struct GraylogMeta {
    host: String,
    fsid: String,
}

/// The configured network sinks; every send is best effort on a non-blocking socket.
#[derive(Default)]
pub(crate) struct NetSink {
    journald: Option<Journald>,
    syslog: Option<Syslog>,
    graylog: Option<Graylog>,
}

impl NetSink {
    /// Open the enabled sinks. One that cannot be opened is named in the returned warnings and skipped, so a missing
    /// journald/syslog daemon never stops the OSD and never keeps the other sinks from working.
    pub(crate) fn open(cfg: &NetCfg) -> (NetSink, Vec<String>) {
        let mut warn = Vec::new();
        let journald = if cfg.journald {
            match Journald::open(Path::new(JOURNALD_SOCKET), &cfg.ident) {
                Ok(s) => Some(s),
                Err(e) => {
                    warn.push(format!("log_to_journald {JOURNALD_SOCKET}: {e}"));
                    None
                }
            }
        } else {
            None
        };
        let syslog = match cfg.syslog {
            None => None,
            Some(facility) => match Syslog::open(Path::new(SYSLOG_SOCKET), facility, &cfg.ident) {
                Ok(s) => Some(s),
                Err(e) => {
                    warn.push(format!("log_to_syslog {SYSLOG_SOCKET}: {e}"));
                    None
                }
            },
        };
        let graylog = match &cfg.graylog {
            None => None,
            Some((host, port)) => match u16::try_from(*port).ok().filter(|p| *p != 0) {
                None => {
                    warn.push(format!("log_graylog_port {port}: not a UDP port (1-65535)"));
                    None
                }
                Some(port) => {
                    let meta = GraylogMeta {
                        host: cfg.host.clone(),
                        fsid: cfg.fsid.clone(),
                    };
                    match Graylog::open(host, port, meta) {
                        Ok(s) => Some(s),
                        Err(e) => {
                            warn.push(format!("log_to_graylog {host}:{port}: {e}"));
                            None
                        }
                    }
                }
            },
        };
        (
            NetSink {
                journald,
                syslog,
                graylog,
            },
            warn,
        )
    }

    fn write(&self, r: &Recent) {
        self.write_record(r.at, r.prio, r.tid, &r.text);
    }

    /// Raw dump text as a record of the always-shown class.
    fn write_text(&self, text: &str) {
        let (tid, _) = thread_ident();
        self.write_record(now_at(), 0, tid, text);
    }

    /// Best effort on non-blocking sockets: a send the receiver cannot take is dropped (stock ignores it too), so the
    /// log worker never waits on journald, syslog or graylog.
    fn write_record(&self, at: Duration, prio: u8, tid: ThreadId, text: &str) {
        if let Some(s) = &self.journald {
            s.write(at, prio, tid, text);
        }
        if let Some(s) = &self.syslog {
            s.write(at, prio, text);
        }
        if let Some(s) = &self.graylog {
            s.write(at, prio, tid, text);
        }
    }
}

/// journald's native datagram protocol: a binary `MESSAGE` field (name, newline, little-endian u64 length, bytes) plus
/// one `FIELD=value` line per metadata field.
struct Journald {
    sock: UnixDatagram,
    ident: String,
}

impl Journald {
    fn open(path: &Path, ident: &str) -> std::io::Result<Journald> {
        let sock = UnixDatagram::unbound()?;
        sock.set_nonblocking(true)?;
        sock.connect(path)?;
        Ok(Journald {
            sock,
            ident: ident.to_owned(),
        })
    }

    fn write(&self, at: Duration, prio: u8, tid: ThreadId, text: &str) {
        let mut p = Vec::with_capacity(text.len() + 160);
        p.extend_from_slice(b"MESSAGE\n");
        p.extend_from_slice(&(text.len() as u64).to_le_bytes());
        p.extend_from_slice(text.as_bytes());
        p.push(b'\n');
        field(&mut p, "PRIORITY", &severity(prio).to_string());
        field(&mut p, "SYSLOG_IDENTIFIER", &self.ident);
        field(&mut p, "CEPH_SUBSYS", "osd");
        field(&mut p, "TIMESTAMP", &at.as_nanos().to_string());
        field(&mut p, "CEPH_PRIO", &prio.to_string());
        field(&mut p, "THREAD", &format!("{:016x}", tid_num(tid)));
        let _ = self.sock.send(&p);
    }
}

fn field(p: &mut Vec<u8>, name: &str, v: &str) {
    p.extend_from_slice(name.as_bytes());
    p.push(b'=');
    p.extend_from_slice(v.as_bytes());
    p.push(b'\n');
}

/// RFC 3164 datagrams: `<PRI>MMM dd HH:MM:SS ident[pid]: text`, like a stock daemon through `syslog(3)`.
struct Syslog {
    sock: UnixDatagram,
    facility: u32,
    ident: String,
    pid: u32,
}

impl Syslog {
    fn open(path: &Path, facility: u32, ident: &str) -> std::io::Result<Syslog> {
        let sock = UnixDatagram::unbound()?;
        sock.set_nonblocking(true)?;
        sock.connect(path)?;
        Ok(Syslog {
            sock,
            facility,
            ident: ident.to_owned(),
            pid: std::process::id(),
        })
    }

    fn write(&self, at: Duration, prio: u8, text: &str) {
        // stock formats through a C string: the message ends at an embedded NUL
        let text = text.split('\0').next().unwrap_or_default();
        let msg = format!(
            "<{}>{} {}[{}]: {}",
            self.facility | severity(prio),
            rfc3164_ts(at),
            self.ident,
            self.pid,
            text
        );
        let _ = self.sock.send(msg.as_bytes());
    }
}

/// `MMM dd HH:MM:SS` in local time; UTC if the local zone data cannot represent the instant.
fn rfc3164_ts(d: Duration) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = d.as_secs() as libc::time_t;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: localtime_r/gmtime_r fill the caller's `tm`; NULL means the time cannot be represented.
    let ok = !unsafe { libc::localtime_r(&secs, tm.as_mut_ptr()) }.is_null()
        || !unsafe { libc::gmtime_r(&secs, tm.as_mut_ptr()) }.is_null();
    if !ok {
        // a time_t the C library cannot represent (32-bit builds): keep the datagram well formed
        return "Jan  1 00:00:00".to_owned();
    }
    // SAFETY: one of the two calls returned non-NULL, so the whole `tm` is initialized.
    let tm = unsafe { tm.assume_init() };
    let mon = MONTHS.get(tm.tm_mon as usize).copied().unwrap_or("Jan");
    format!(
        "{mon} {:2} {:02}:{:02}:{:02}",
        tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec
    )
}

/// GELF 1.1 over UDP: zlib-compressed JSON with the stock fields, one datagram per record.
struct Graylog {
    sock: UdpSocket,
    meta: GraylogMeta,
}

impl Graylog {
    fn open(host: &str, port: u16, meta: GraylogMeta) -> std::io::Result<Graylog> {
        let addr = (host, port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no address"))?;
        let sock = UdpSocket::bind(if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })?;
        sock.set_nonblocking(true)?;
        sock.connect(addr)?;
        Ok(Graylog { sock, meta })
    }

    fn write(&self, at: Duration, prio: u8, tid: ThreadId, text: &str) {
        let json = serde_json::json!({
            "version": "1.1",
            "host": self.meta.host,
            "short_message": text,
            "timestamp": at.as_secs_f64(),
            "_app": "ceph",
            "_thread": tid_num(tid),
            "_level": prio,
            "_subsys_name": "osd",
            "_subsys_id": 0,
            "_fsid": self.meta.fsid,
            "_logger": "dlog",
        });
        let Ok(raw) = serde_json::to_vec(&json) else {
            return;
        };
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        if z.write_all(&raw).is_err() {
            return;
        }
        let Ok(mut p) = z.finish() else {
            return;
        };
        p.push(b'\n');
        let _ = self.sock.send(&p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::UdpSocket;
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;

    #[test]
    fn queued_log_text_has_a_byte_bound_and_valid_utf8() {
        let line = "ä".repeat(LOG_TEXT_MAX);
        let retained = retained_line(&line);
        assert!(retained.len() <= LOG_TEXT_MAX);
        assert!(retained.ends_with(" [truncated]"));
        assert_eq!(retained_line("ordinary line"), "ordinary line");
    }

    #[test]
    fn full_log_queue_preserves_accepted_prefix_and_bounds_text() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        assert!(enqueue_line(&tx, line_entry(1., 1, "first")));
        assert!(!enqueue_line(&tx, line_entry(2., 1, "second")));
        match rx.recv().unwrap() {
            LogCmd::Line(r) => assert_eq!((r.prio, r.text.as_str()), (1, "first")),
            _ => panic!("line expected"),
        }
        assert!(enqueue_line(
            &tx,
            line_entry(3., 1, &"x".repeat(LOG_TEXT_MAX * 2))
        ));
        match rx.recv().unwrap() {
            LogCmd::Line(r) => assert!(r.text.len() <= LOG_TEXT_MAX),
            _ => panic!("line expected"),
        }
    }

    /// The file sink is opened `O_NOFOLLOW` at its final component and only a regular file is accepted: a symlink or
    /// FIFO planted in an operator-writable log directory cannot redirect the root SPDK tier's writes or block it.
    #[test]
    fn log_file_never_follows_a_symlink() {
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("obs-log-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, "keep").unwrap();
        let link = dir.join("osd.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_log(&link).is_err(), "a symlink is refused");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        // a regular file opens (and appends)
        let plain = dir.join("plain.log");
        let mut f = open_log(&plain).unwrap();
        f.write_all(b"one\n").unwrap();
        drop(f);
        let mut f = open_log(&plain).unwrap();
        f.write_all(b"two\n").unwrap();
        drop(f);
        assert_eq!(std::fs::read_to_string(&plain).unwrap(), "one\ntwo\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A gathered line (a level between the gather and the log level of its subsystem, `debug_<subsys>` `N/M`) enters
    /// the recent ring and therefore `log dump`, but no sink writes it: no file line, no stderr.
    #[test]
    fn a_gathered_line_reaches_the_ring_but_no_sink() {
        let dir = temp_dir("obsgather");
        let path = dir.join("osd.log");
        let f = open_log(&path).unwrap();
        let mut s = Sink::new(
            false,
            Some((path.clone(), f)),
            NetSink::default(),
            NetSink::default(),
            10,
            1000,
            path.display().to_string(),
        );
        let mut gathered = line_entry(1., 7, "gathered line");
        gathered.ring_only = true;
        handle(&mut s, LogCmd::Line(gathered));
        handle(&mut s, LogCmd::Line(line_entry(1., 7, "written line")));
        // the sinks: only the written line reaches the file (the file writes are unbuffered, so this is the log as it
        // stands before the dump)
        let sinks = std::fs::read_to_string(&path).unwrap();
        assert!(
            sinks.lines().any(|l| l.ends_with(" 7 osd written line")),
            "{sinks}"
        );
        assert!(
            !sinks.contains("gathered line"),
            "no sink writes a gathered line: {sinks}"
        );
        handle(
            &mut s,
            LogCmd::Dump {
                levels: "--- logging levels ---\n     1/5 osd".into(),
            },
        );
        drop(s.file.take());
        let text = std::fs::read_to_string(&path).unwrap();
        // the dump (the recent ring) carries both
        let dumped = &text[text
            .find("--- begin dump of recent events ---")
            .expect("begin marker")..];
        assert!(dumped.contains(" 7 osd gathered line"), "{dumped}");
        assert!(dumped.contains(" 7 osd written line"), "{dumped}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The sink keeps `log_max_recent` entries and `log dump` writes them with the classic framing to the enabled
    /// sinks (spec ops-observability 6.9): begin marker, entries, logging levels, thread map, max_recent, max_new,
    /// log_file, end marker. The file line is `<local ISO ts> <tid hex> <prio> osd <text>`.
    #[test]
    fn recent_ring_is_bounded_and_log_dump_writes_it() {
        let dir = std::env::temp_dir().join(format!("obs-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("osd.log");
        let f = open_log(&path).unwrap();
        let mut s = Sink::new(
            false,
            Some((path.clone(), f)),
            NetSink::default(),
            NetSink::default(),
            3,
            1000,
            path.display().to_string(),
        );
        for i in 0..5 {
            handle(
                &mut s,
                LogCmd::Line(line_entry(1., 1, &format!("line {i}"))),
            );
        }
        handle(
            &mut s,
            LogCmd::Dump {
                levels: "--- logging levels ---\n     1/5 osd".into(),
            },
        );
        drop(s.file.take());
        let text = std::fs::read_to_string(&path).unwrap();
        for i in 0..5 {
            assert!(
                text.lines()
                    .any(|l| l.ends_with(&format!(" 1 osd line {i}"))),
                "line {i}: {text}"
            );
        }
        // every log entry starts with `<ISO local ts> <tid hex> <prio> osd `
        for l in text.lines().take(5) {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!((f.len(), f[2], f[3]), (6, "1", "osd"), "{l}");
            assert_eq!(f[0].len(), 31, "timestamp {l}");
            assert_eq!(f[0].as_bytes()[10], b'T', "{l}");
            let off = &f[0][26..];
            assert!(matches!(off.as_bytes()[0], b'+' | b'-'), "{l}");
            assert!(off[1..].bytes().all(|b| b.is_ascii_digit()), "{l}");
        }
        let dumped = &text[text
            .find("--- begin dump of recent events ---")
            .expect("begin marker")..];
        assert!(dumped.contains("line 2") && dumped.contains("line 4"));
        assert!(!dumped.contains("line 0"), "{dumped}");
        assert!(!dumped.contains("line 1 "), "{dumped}");
        assert!(dumped.contains("--- logging levels ---"));
        assert!(dumped.contains(" 1/5 osd"));
        assert!(dumped.contains("max_recent 3"));
        assert!(dumped.contains("max_new 1000"));
        assert!(dumped.contains(&format!("log_file {}", path.display())));
        assert!(dumped.contains("--- thread id/name ---"));
        assert!(dumped.ends_with("--- end dump of recent events ---\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The utilization fraction comes from the block counts, the threshold rule is strict (`log_stop_at_utilization`,
    /// spec 6.9.1): above it stops, at or below it keeps writing.
    #[test]
    fn utilization_is_a_block_fraction_and_the_threshold_is_strict() {
        assert_eq!(used_fraction(100, 40), Some(0.6));
        assert_eq!(used_fraction(4, 4), Some(0.0));
        assert_eq!(used_fraction(0, 0), None, "a filesystem without blocks");
        assert_eq!(used_fraction(4, 9), Some(0.0), "free above total clamps");
        assert!(!log_fs_full(0.5, 0.97));
        assert!(
            !log_fs_full(0.97, 0.97),
            "at the threshold counts as not full"
        );
        assert!(log_fs_full(0.9701, 0.97));
    }

    /// The state machine is edge-triggered: below the threshold it writes, the first reading above stops the file with
    /// one message, further readings above repeat nothing, the first one back at or below resumes with one message.
    #[test]
    fn the_utilization_gate_reports_each_edge_once() {
        let mut s = UtilStop::new(0.97);
        assert!(s.writing());
        assert_eq!(s.update(0.5), None, "below the threshold writes");
        assert_eq!(s.update(0.99), Some(FsGate::Stopped));
        assert!(!s.writing());
        assert_eq!(s.update(0.999), None, "still full: no second message");
        assert_eq!(s.update(1.0), None);
        assert_eq!(s.update(0.97), Some(FsGate::Resumed), "at the threshold");
        assert!(s.writing());
        assert_eq!(s.update(0.2), None);
        assert_eq!(s.update(0.98), Some(FsGate::Stopped), "stops again");
    }

    /// Both edge lines say the utilization and the option's value, so an operator reading stderr knows why the file
    /// stopped; the resume line is not a warning.
    #[test]
    fn the_gate_lines_name_the_utilization_and_the_option() {
        let s = UtilStop::new(0.97);
        let p = Path::new("/var/log/ceph/ceph-osd.1.log");
        let stop = s.text(FsGate::Stopped, p, 0.9812);
        assert!(
            stop.starts_with(
                "WARNING log_stop_at_utilization=0.97: log file /var/log/ceph/ceph-osd.1.log"
            ),
            "{stop}"
        );
        assert!(stop.contains("98.1% used"), "{stop}");
        assert!(stop.contains("no longer written"), "{stop}");
        let resume = s.text(FsGate::Resumed, p, 0.5);
        assert!(!resume.starts_with("WARNING"), "{resume}");
        assert!(resume.contains("written again"), "{resume}");
        assert!(resume.contains("50.0% used"), "{resume}");
    }

    /// The path's filesystem reading is a used fraction in `0..=1` (one `statvfs` of a real temporary directory).
    #[test]
    fn a_filesystem_reports_a_used_fraction() {
        let dir = temp_dir("obsutilfs");
        let used = fs_used(&dir).expect("a temporary directory's filesystem is readable");
        assert!((0.0..=1.0).contains(&used), "{used}");
        assert_eq!(fs_used(Path::new("")), None, "an empty path");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file sink whose gate is closed: the line is not written to the file, one stop message reaches the recent ring
    /// (never the file) and a further line adds no second message.
    #[test]
    fn a_full_filesystem_stops_the_file_sink_with_one_message() {
        let dir = temp_dir("obsutilstop");
        let path = dir.join("osd.log");
        let f = open_log(&path).unwrap();
        let mut s = Sink::new(
            false,
            Some((path.clone(), f)),
            NetSink::default(),
            NetSink::default(),
            10,
            100,
            path.display().to_string(),
        );
        // below the schema's minimum (0): any utilization trips the gate, so the edge is deterministic here
        s.set_stop_at_utilization(-1.0);
        handle(&mut s, LogCmd::Line(line_entry(1., 1, "blocked")));
        handle(&mut s, LogCmd::Line(line_entry(1., 1, "blocked too")));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("blocked"), "{text}");
        let ring: Vec<&str> = s.recent.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(
            ring.iter()
                .filter(|t| t.contains("no longer written"))
                .count(),
            1,
            "{ring:?}"
        );
        assert!(!text.contains("no longer written"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The gate reopens: a stopped sink writes the line again after the utilization drops back, and the one resume
    /// message reaches the ring (never the file).
    #[test]
    fn a_drained_filesystem_resumes_the_file_sink_with_one_message() {
        let dir = temp_dir("obsutilresume");
        let path = dir.join("osd.log");
        let f = open_log(&path).unwrap();
        let mut s = Sink::new(
            false,
            Some((path.clone(), f)),
            NetSink::default(),
            NetSink::default(),
            10,
            100,
            path.display().to_string(),
        );
        // a filesystem is at most 100% used: the reading below never stops this sink, it only ends the forced stop
        s.set_stop_at_utilization(1.0);
        let gate = s.util.as_mut().unwrap();
        gate.stop.stopped = true;
        gate.last = None; // the next line reads the filesystem at once
        handle(&mut s, LogCmd::Line(line_entry(1., 1, "after resume")));
        handle(&mut s, LogCmd::Line(line_entry(1., 1, "next")));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("after resume"), "{text}");
        assert!(text.contains("next"), "{text}");
        assert!(!text.contains("written again"), "{text}");
        let ring: Vec<&str> = s.recent.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(
            ring.iter().filter(|t| t.contains("written again")).count(),
            1,
            "{ring:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A short temp dir (AF_UNIX paths are limited to ~104 bytes).
    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("{tag}{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// No `log_to_*` set: no socket is opened and no record is sent.
    #[test]
    fn network_sinks_are_off_until_configured() {
        let (net, warn) = NetSink::open(&NetCfg::default());
        assert!(warn.is_empty(), "{warn:?}");
        assert!(net.journald.is_none() && net.syslog.is_none() && net.graylog.is_none());
        let mut s = Sink::new(false, None, net, NetSink::default(), 0, 10, String::new());
        handle(&mut s, LogCmd::Line(line_entry(1., 0, "dropped nowhere")));
    }

    /// journald's native fields, through the sink worker path: binary MESSAGE (embedded newlines kept), the severity
    /// mapping of the Ceph level, the subsystem, the raw priority and the thread id.
    #[test]
    fn journald_sink_sends_the_native_fields_for_each_level() {
        let dir = temp_dir("obsnetj");
        let path = dir.join("s");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let net = NetSink {
            journald: Some(Journald::open(&path, "croit-flashstore-osd").unwrap()),
            ..NetSink::default()
        };
        let mut s = Sink::new(false, None, net, NetSink::default(), 0, 10, String::new());
        let mut buf = [0u8; 8192];
        for (prio, severity) in [(0u8, "4"), (7, "6")] {
            handle(&mut s, LogCmd::Line(line_entry(1., prio, "first\nsecond")));
            let n = rx.recv(&mut buf).unwrap();
            let p = &buf[..n];
            assert!(p.starts_with(b"MESSAGE\n"), "binary field");
            let len = u64::from_le_bytes(p[8..16].try_into().unwrap()) as usize;
            assert_eq!(&p[16..16 + len], b"first\nsecond");
            assert_eq!(p[16 + len], b'\n');
            let fields = String::from_utf8(p[17 + len..].to_vec()).unwrap();
            let fields: Vec<(&str, &str)> =
                fields.lines().map(|l| l.split_once('=').unwrap()).collect();
            let get = |k: &str| fields.iter().find(|(n, _)| *n == k).unwrap().1;
            assert_eq!(get("PRIORITY"), severity, "{fields:?}");
            assert_eq!(get("SYSLOG_IDENTIFIER"), "croit-flashstore-osd");
            assert_eq!(get("CEPH_SUBSYS"), "osd");
            assert_eq!(get("CEPH_PRIO"), prio.to_string());
            assert_eq!(get("THREAD").len(), 16, "{fields:?}");
            assert!(get("TIMESTAMP").parse::<u128>().unwrap() > 0);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// RFC 3164 with the configured facility and the severity of the Ceph level; an embedded NUL cuts the message like
    /// stock's C-string syslog call.
    #[test]
    fn syslog_sink_sends_rfc3164_with_facility_and_level() {
        let dir = temp_dir("obsnets");
        let path = dir.join("s");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let net = NetSink {
            syslog: Some(
                Syslog::open(&path, libc::LOG_LOCAL3 as u32, "croit-flashstore-osd").unwrap(),
            ),
            ..NetSink::default()
        };
        let mut s = Sink::new(false, None, net, NetSink::default(), 0, 10, String::new());
        handle(&mut s, LogCmd::Line(line_entry(1., 5, "cut\0tail")));
        let mut buf = [0u8; 4096];
        let n = rx.recv(&mut buf).unwrap();
        let msg = String::from_utf8(buf[..n].to_vec()).unwrap();
        let pri: u32 = msg
            .strip_prefix('<')
            .and_then(|m| m.split_once('>'))
            .map(|(p, _)| p.parse().unwrap())
            .unwrap();
        // facility local3 | severity info (level 5)
        assert_eq!(pri, libc::LOG_LOCAL3 as u32 | 6, "{msg}");
        let rest = msg.split_once('>').unwrap().1;
        // `MMM dd HH:MM:SS ident[pid]: text`
        assert_eq!(rest.as_bytes()[3], b' ', "{msg}");
        assert_eq!(rest.as_bytes()[6], b' ', "{msg}");
        assert!(
            rest.contains(&format!(
                " croit-flashstore-osd[{}]: cut",
                std::process::id()
            )),
            "{msg}"
        );
        assert!(!msg.contains("tail"), "{msg}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// GELF 1.1 over UDP with the stock fields, zlib-compressed in one datagram.
    #[test]
    fn graylog_sink_sends_gelf_over_udp() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let port = rx.local_addr().unwrap().port();
        let net = NetSink {
            graylog: Some(
                Graylog::open(
                    "127.0.0.1",
                    port,
                    GraylogMeta {
                        host: "node1".into(),
                        fsid: "fsid-1".into(),
                    },
                )
                .unwrap(),
            ),
            ..NetSink::default()
        };
        let mut s = Sink::new(false, None, net, NetSink::default(), 0, 10, String::new());
        handle(&mut s, LogCmd::Line(line_entry(1., 0, "hello")));
        let mut buf = [0u8; 8192];
        let (n, _) = rx.recv_from(&mut buf).unwrap();
        assert_eq!(buf[n - 1], b'\n', "newline finalization");
        let mut raw = Vec::new();
        flate2::read::ZlibDecoder::new(&buf[..n - 1])
            .read_to_end(&mut raw)
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["version"], "1.1");
        assert_eq!(v["host"], "node1");
        assert_eq!(v["short_message"], "hello");
        assert_eq!(v["_app"], "ceph");
        assert_eq!(v["_level"], 0);
        assert_eq!(v["_subsys_name"], "osd");
        assert_eq!(v["_subsys_id"], 0);
        assert_eq!(v["_fsid"], "fsid-1");
        assert_eq!(v["_logger"], "dlog");
        assert!(v["_thread"].as_u64().is_some(), "{v}");
        assert!(v["timestamp"].as_f64().unwrap() > 1_700_000_000.0, "{v}");
    }

    /// The facility comes from the stock option's value: the `default` class (the daemon log) wins, a bare name applies
    /// to everything, an unknown name keeps stock's daemon default.
    #[test]
    fn syslog_facility_parsing_follows_the_stock_option() {
        let daemon = libc::LOG_DAEMON as u32;
        assert_eq!(parse_syslog_facility(""), daemon);
        assert_eq!(parse_syslog_facility("default=daemon audit=local0"), daemon);
        assert_eq!(
            parse_syslog_facility("default=user audit=local0"),
            libc::LOG_USER as u32
        );
        assert_eq!(parse_syslog_facility("local3"), libc::LOG_LOCAL3 as u32);
        assert_eq!(parse_syslog_facility("bogus"), daemon);
    }

    /// `log dump` text reaches the network sinks as well (spec 6.9: every enabled sink).
    #[test]
    fn dump_text_reaches_the_network_sinks() {
        let dir = temp_dir("obsnetd");
        let path = dir.join("s");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let net = NetSink {
            journald: Some(Journald::open(&path, "croit-flashstore-osd").unwrap()),
            ..NetSink::default()
        };
        let mut s = Sink::new(false, None, net, NetSink::default(), 0, 10, String::new());
        write_text(&mut s, "dump line");
        let mut buf = [0u8; 4096];
        let n = rx.recv(&mut buf).unwrap();
        let p = &buf[..n];
        let len = u64::from_le_bytes(p[8..16].try_into().unwrap()) as usize;
        assert_eq!(&p[16..16 + len], b"dump line");
        assert!(String::from_utf8_lossy(&p[17 + len..]).contains("PRIORITY=4\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A sink that cannot be opened is reported and skipped; the others stay usable.
    #[test]
    fn a_sink_that_cannot_open_is_reported_without_disabling_the_others() {
        let cfg = NetCfg {
            graylog: Some(("127.0.0.1".into(), 0)),
            ..NetCfg::default()
        };
        let (net, warn) = NetSink::open(&cfg);
        assert!(net.graylog.is_none());
        assert_eq!(warn.len(), 1, "{warn:?}");
        assert!(warn[0].contains("log_graylog_port 0"), "{warn:?}");
    }

    /// The `err_to_*` output: only the error class (level 0 here) reaches it, one record, none for a normal line.
    fn err_only(net: NetSink) -> Sink {
        Sink::new(false, None, NetSink::default(), net, 0, 10, String::new())
    }

    fn assert_no_more_datagrams(rx: &UnixDatagram) {
        rx.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buf = [0u8; 4096];
        let e = rx.recv(&mut buf).unwrap_err();
        assert!(
            matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
            "{e}"
        );
    }

    #[test]
    fn err_to_journald_gets_the_error_class_only() {
        let dir = temp_dir("obsnetej");
        let path = dir.join("s");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let net = NetSink {
            journald: Some(Journald::open(&path, "croit-flashstore-osd").unwrap()),
            ..NetSink::default()
        };
        let mut s = err_only(net);
        handle(&mut s, LogCmd::Line(line_entry(1., 1, "normal")));
        handle(&mut s, LogCmd::Line(line_entry(1., 0, "error")));
        let mut buf = [0u8; 4096];
        let n = rx.recv(&mut buf).unwrap();
        let p = &buf[..n];
        let len = u64::from_le_bytes(p[8..16].try_into().unwrap()) as usize;
        assert_eq!(&p[16..16 + len], b"error");
        assert_no_more_datagrams(&rx);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn err_to_syslog_gets_the_error_class_only() {
        let dir = temp_dir("obsnetes");
        let path = dir.join("s");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let net = NetSink {
            syslog: Some(
                Syslog::open(&path, libc::LOG_LOCAL3 as u32, "croit-flashstore-osd").unwrap(),
            ),
            ..NetSink::default()
        };
        let mut s = err_only(net);
        handle(&mut s, LogCmd::Line(line_entry(1., 1, "normal")));
        handle(&mut s, LogCmd::Line(line_entry(1., 0, "error")));
        let mut buf = [0u8; 4096];
        let n = rx.recv(&mut buf).unwrap();
        let msg = String::from_utf8(buf[..n].to_vec()).unwrap();
        assert!(msg.ends_with(": error"), "{msg}");
        assert_no_more_datagrams(&rx);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn err_to_graylog_gets_the_error_class_only() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let port = rx.local_addr().unwrap().port();
        let net = NetSink {
            graylog: Some(
                Graylog::open(
                    "127.0.0.1",
                    port,
                    GraylogMeta {
                        host: "node1".into(),
                        fsid: "fsid-1".into(),
                    },
                )
                .unwrap(),
            ),
            ..NetSink::default()
        };
        let mut s = err_only(net);
        handle(&mut s, LogCmd::Line(line_entry(1., 1, "normal")));
        handle(&mut s, LogCmd::Line(line_entry(1., 0, "error")));
        let mut buf = [0u8; 8192];
        let (n, _) = rx.recv_from(&mut buf).unwrap();
        let mut raw = Vec::new();
        flate2::read::ZlibDecoder::new(&buf[..n - 1])
            .read_to_end(&mut raw)
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["short_message"], "error");
        assert_eq!(v["_level"], 0);
        rx.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let e = rx.recv_from(&mut buf).unwrap_err();
        assert!(
            matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
            "{e}"
        );
    }
}
