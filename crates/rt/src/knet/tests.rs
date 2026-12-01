// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Loopback tests of the kernel tier with a mock OSD (echo / sink): real sockets, real io_uring.
use super::*;
use denc::types::EntityAddr;
use osd::Listener;
use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

/// Idle owner wake with a deferred ring item pending (see the module): Linux only, it drives a real io_uring.
#[cfg(target_os = "linux")]
#[path = "owner_wake_tests.rs"]
mod owner_wake_tests;

/// A received message: (connection, bytes, running crc).
type Got = (u64, Vec<u8>, u32);

#[derive(Default)]
struct Mock {
    next: u64,
    accept_limit: Option<usize>,
    echo: bool,
    live: BTreeSet<u64>,
    rx: HashMap<u64, Vec<u8>>,
    out: HashMap<u64, VecDeque<Bytes>>,
    notified: BTreeSet<u64>,
    io: VecDeque<IoCmd>,
    accepted: Vec<(u64, Listener, u16)>,
    closed: Vec<u64>,
    half_open: bool,
    eof: Vec<(u64, usize)>,
    connected: Vec<u64>,
    failed: Vec<(u64, bool)>,
    /// Stream of `[u64 len][payload]` messages parsed like the msgr2 segment assembler, with the direct-receive hooks.
    direct: bool,
    dst: HashMap<u64, DSt>,
    msgs: Vec<Got>,
    direct_puts: u64,
    direct_takes: u64,
    secure: bool,
    /// Any core-local decoder wants a loan (mirrored by `Local`; the decoders are !Send and stay on the core thread).
    secure_armed: bool,
    secure_takes: u64,
    secure_puts: u64,
    secure_feed_bytes: u64,
    secure_loan_bytes: u64,
    idle_timeout: Option<Duration>,
    last_rx: HashMap<u64, Duration>,
    idle_expired: BTreeSet<u64>,
    progress_calls: u64,
    written: Vec<(u64, usize)>,
    /// Accept-time placement and steered-dial outcomes the transport reported (`Driver::net_placed`,
    /// `Driver::net_dial_steered`).
    placed: Vec<Placed>,
    dial_steered: Vec<bool>,
    /// `Driver::dial_owner` answer of this mock (`None` = no source-port steering).
    dial_owner: Option<u32>,
    paused: bool,
    paused_connections: BTreeSet<u64>,
    flip_admission: Option<u64>,
    flip_calls: usize,
}

#[derive(Default)]
struct DSt {
    hdr: Vec<u8>,
    len: usize,
    got: usize,
    cur: Vec<u8>,
    crc: u32,
    in_payload: bool,
}

impl Mock {
    fn check_idle(&mut self, now: Duration) {
        let Some(timeout) = self.idle_timeout else {
            return;
        };
        for (&conn, &last) in &self.last_rx {
            if self.live.contains(&conn)
                && now.saturating_sub(last) >= timeout
                && self.idle_expired.insert(conn)
            {
                self.io.push_back(IoCmd::Close { conn });
            }
        }
    }

    fn feed(&mut self, conn: u64, mut data: &[u8]) {
        let s = self.dst.entry(conn).or_default();
        while !data.is_empty() {
            if !s.in_payload {
                let n = (8 - s.hdr.len()).min(data.len());
                s.hdr.extend_from_slice(&data[..n]);
                data = &data[n..];
                if s.hdr.len() < 8 {
                    break;
                }
                s.len = u64::from_le_bytes(s.hdr[..8].try_into().unwrap()) as usize;
                s.hdr.clear();
                s.cur = Vec::with_capacity(s.len);
                s.got = 0;
                s.crc = !0;
                s.in_payload = true;
            } else {
                let n = (s.len - s.got).min(data.len());
                s.cur.extend_from_slice(&data[..n]);
                s.crc = crc::crc32c(s.crc, &data[..n]);
                s.got += n;
                data = &data[n..];
            }
            if s.in_payload && s.got == s.len {
                s.in_payload = false;
                let v = std::mem::take(&mut s.cur);
                self.msgs.push((conn, v, s.crc));
            }
        }
    }
}

#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Mock>>);

impl Driver for Shared {
    fn keep_half_open(&self) -> bool {
        self.0.lock().unwrap().half_open
    }
    fn on_eof(&mut self, conn: u64, _now: Duration) {
        let mut m = self.0.lock().unwrap();
        let bytes = m.rx.get(&conn).map_or(0, Vec::len);
        m.eof.push((conn, bytes));
    }
    fn listener_accept_ready(&self, _: usize) -> bool {
        let state = self.0.lock().unwrap();
        state
            .accept_limit
            .is_none_or(|limit| state.live.len() < limit)
    }

    fn listener_accept_capacity(&self, _: usize) -> usize {
        let state = self.0.lock().unwrap();
        state
            .accept_limit
            .map_or(usize::MAX, |limit| limit.saturating_sub(state.live.len()))
    }
    fn admission_ready(&self) -> bool {
        !self.0.lock().unwrap().paused
    }
    fn input_ready(&self, conn: u64) -> bool {
        let mut m = self.0.lock().unwrap();
        if m.flip_admission == Some(conn) {
            m.flip_calls += 1;
            return m.flip_calls > 1;
        }
        !m.paused && !m.paused_connections.contains(&conn)
    }
    fn on_accept(&mut self, l: usize, peer: SocketAddr, now: Duration) -> Option<u64> {
        let mut m = self.0.lock().unwrap();
        m.next += 1;
        let id = m.next;
        m.live.insert(id);
        m.last_rx.insert(id, now);
        m.accepted.push((id, KINDS[l], peer.port()));
        Some(id)
    }
    fn on_connected(&mut self, conn: u64, _now: Duration) {
        self.0.lock().unwrap().connected.push(conn);
    }
    fn on_dial_failed(&mut self, conn: u64, refused: bool, _now: Duration) {
        let mut m = self.0.lock().unwrap();
        m.live.remove(&conn);
        m.failed.push((conn, refused));
    }
    fn on_closed(&mut self, conn: u64, _now: Duration) {
        let mut m = self.0.lock().unwrap();
        m.live.remove(&conn);
        m.closed.push(conn);
    }
    fn on_bytes(&mut self, conn: u64, data: &[u8], now: Duration) {
        let mut m = self.0.lock().unwrap();
        m.last_rx.insert(conn, now);
        if m.direct {
            m.feed(conn, data);
            return;
        }
        if m.echo {
            m.out
                .entry(conn)
                .or_default()
                .push_back(Bytes::copy_from_slice(data));
        } else {
            m.rx.entry(conn).or_default().extend_from_slice(data);
        }
    }
    fn output_written(&mut self, conn: u64, bytes: usize) {
        self.0.lock().unwrap().written.push((conn, bytes));
    }
    fn dial_owner(&self, _conn: u64) -> Option<u32> {
        self.0.lock().unwrap().dial_owner
    }
    fn net_placed(&mut self, how: Placed) {
        self.0.lock().unwrap().placed.push(how);
    }
    fn net_dial_steered(&mut self, steered: bool) {
        self.0.lock().unwrap().dial_steered.push(steered);
    }
    fn poll_io(&mut self) -> Option<IoCmd> {
        self.0.lock().unwrap().io.pop_front()
    }
    fn poll_output_chunks(&mut self, conn: u64) -> Vec<Bytes> {
        let mut m = self.0.lock().unwrap();
        m.notified.remove(&conn);
        m.out
            .get_mut(&conn)
            .map_or_else(Vec::new, |q| q.drain(..).collect())
    }
    fn poll_output_ready(&mut self) -> Option<u64> {
        let mut m = self.0.lock().unwrap();
        let id = m
            .out
            .iter()
            .find(|(id, q)| !q.is_empty() && !m.notified.contains(id))
            .map(|(id, _)| *id)?;
        m.notified.insert(id);
        Some(id)
    }
    fn rx_direct_want(&mut self, conn: u64) -> usize {
        let m = self.0.lock().unwrap();
        m.dst
            .get(&conn)
            .filter(|_| m.direct)
            .map_or(0, |s| if s.in_payload { s.len - s.got } else { 0 })
    }
    fn rx_direct_take(&mut self, conn: u64) -> Option<(msgr2::SegBuf, crc::BlockCrcs)> {
        let mut m = self.0.lock().unwrap();
        let s = m.dst.get_mut(&conn)?;
        let mut b = crc::BlockCrcs::with_len(s.len);
        b.update(&s.cur);
        let out = Some((msgr2::SegBuf::from(std::mem::take(&mut s.cur)), b));
        m.direct_takes += 1;
        out
    }
    fn rx_direct_put(&mut self, conn: u64, v: msgr2::SegBuf, crc: crc::BlockCrcs, _now: Duration) {
        let mut m = self.0.lock().unwrap();
        let Some(s) = m.dst.get_mut(&conn) else {
            return;
        };
        assert_eq!(v.len(), s.len, "buffer returned incomplete");
        s.in_payload = false;
        s.got = 0;
        m.direct_puts += 1;
        m.msgs.push((conn, v.to_vec(), crc.crc(!0)));
    }
    fn on_rx_progress(&mut self, conn: u64, now: Duration) {
        let mut m = self.0.lock().unwrap();
        if m.live.contains(&conn) {
            m.last_rx.insert(conn, now);
            m.progress_calls += 1;
        }
    }
}

/// Core-thread driver for the secure tests: owns the `!Send` msgr2 decoders and delegates everything else to the
/// shared mock. Created inside the core thread.
struct Local {
    sh: Shared,
    decoders: HashMap<u64, msgr2::Decoder>,
}

impl Local {
    fn new(sh: Shared) -> Self {
        Self {
            sh,
            decoders: HashMap::new(),
        }
    }

    fn sync_armed(&self) {
        let armed = self.decoders.values().any(|d| d.secure_want() > 0);
        self.sh.0.lock().unwrap().secure_armed = armed;
    }

    fn feed_secure(&mut self, conn: u64, bytes: &[u8]) {
        let decoder = self.decoders.get_mut(&conn).unwrap();
        decoder.feed(bytes);
        let mut m = self.sh.0.lock().unwrap();
        m.secure_feed_bytes += bytes.len() as u64;
        while let Some(frame) = decoder.poll_owned().unwrap() {
            m.msgs.push((conn, frame.segs[3].to_vec(), 0));
        }
        drop(m);
        self.sync_armed();
    }
}

impl Driver for Local {
    fn keep_half_open(&self) -> bool {
        self.sh.keep_half_open()
    }
    fn on_eof(&mut self, conn: u64, now: Duration) {
        self.sh.on_eof(conn, now);
    }
    fn admission_ready(&self) -> bool {
        self.sh.admission_ready()
    }
    fn input_ready(&self, conn: u64) -> bool {
        self.sh.input_ready(conn)
    }
    fn on_accept(&mut self, l: usize, peer: SocketAddr, now: Duration) -> Option<u64> {
        let id = self.sh.on_accept(l, peer, now)?;
        if self.sh.0.lock().unwrap().secure {
            let mut decoder = msgr2::Decoder::new(msgr2::Revision::V21);
            decoder
                .set_secure(
                    &msgr2::ConnSecret::new(&[7; 64]).unwrap(),
                    msgr2::Role::Server,
                )
                .unwrap();
            self.decoders.insert(id, decoder);
        }
        Some(id)
    }
    fn on_connected(&mut self, conn: u64, now: Duration) {
        self.sh.on_connected(conn, now);
    }
    fn on_dial_failed(&mut self, conn: u64, refused: bool, now: Duration) {
        self.sh.on_dial_failed(conn, refused, now);
    }
    fn on_closed(&mut self, conn: u64, now: Duration) {
        self.decoders.remove(&conn);
        self.sync_armed();
        self.sh.on_closed(conn, now);
    }
    fn on_bytes(&mut self, conn: u64, data: &[u8], now: Duration) {
        if self.decoders.contains_key(&conn) {
            self.sh.0.lock().unwrap().last_rx.insert(conn, now);
            self.feed_secure(conn, data);
        } else {
            self.sh.on_bytes(conn, data, now);
        }
    }
    fn poll_io(&mut self) -> Option<IoCmd> {
        self.sh.poll_io()
    }
    fn poll_output_chunks(&mut self, conn: u64) -> Vec<Bytes> {
        self.sh.poll_output_chunks(conn)
    }
    fn poll_output_ready(&mut self) -> Option<u64> {
        self.sh.poll_output_ready()
    }
    fn rx_direct_want(&mut self, conn: u64) -> usize {
        self.sh.rx_direct_want(conn)
    }
    fn rx_direct_take(&mut self, conn: u64) -> Option<(msgr2::SegBuf, crc::BlockCrcs)> {
        self.sh.rx_direct_take(conn)
    }
    fn rx_direct_put(&mut self, conn: u64, v: msgr2::SegBuf, crc: crc::BlockCrcs, now: Duration) {
        self.sh.rx_direct_put(conn, v, crc, now);
    }
    fn on_rx_progress(&mut self, conn: u64, now: Duration) {
        self.sh.on_rx_progress(conn, now);
    }
    fn rx_secure_want(&mut self, conn: u64) -> usize {
        self.decoders
            .get(&conn)
            .map_or(0, msgr2::Decoder::secure_want)
    }
    fn rx_secure_take(&mut self, conn: u64) -> Option<msgr2::SecureRxBuffer> {
        let loan = self.decoders.get_mut(&conn)?.secure_take()?;
        let mut m = self.sh.0.lock().unwrap();
        m.secure_loan_bytes += loan.remaining() as u64;
        m.secure_takes += 1;
        drop(m);
        self.sync_armed();
        Some(loan)
    }
    fn rx_secure_put(&mut self, conn: u64, buffer: msgr2::SecureRxBuffer, _now: Duration) {
        self.decoders
            .get_mut(&conn)
            .unwrap()
            .secure_put(buffer)
            .unwrap();
        self.sh.0.lock().unwrap().secure_puts += 1;
        self.feed_secure(conn, &[]);
    }
    fn dial_owner(&self, conn: u64) -> Option<u32> {
        self.sh.dial_owner(conn)
    }
    fn net_placed(&mut self, how: Placed) {
        self.sh.net_placed(how);
    }
    fn net_dial_steered(&mut self, steered: bool) {
        self.sh.net_dial_steered(steered);
    }
}

struct Srv {
    mock: Shared,
    ports: [u16; 4],
    stop: Arc<AtomicBool>,
    th: Option<JoinHandle<KStats>>,
}

impl Srv {
    fn stop(mut self) -> KStats {
        self.stop.store(true, Ordering::Relaxed);
        self.th.take().unwrap().join().unwrap()
    }
}

/// The four listeners on IPv4 loopback, each on a kernel-assigned port. The first core's socket of a kind binds port 0
/// and the other cores join its reuseport group, so every port is one this run owns from the start: nothing is probed
/// and released for a parallel test (or a dial's source port) to take in between.
fn binds_port0() -> Binds {
    Binds(std::array::from_fn(|_| {
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)]
    }))
}

fn binds(ports: [u16; 4]) -> Binds {
    Binds(ports.map(|p| vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p)]))
}

/// Listener ports bound for `n` cores, taken from the listeners themselves (`local_addr`), as `[public, cluster,
/// heartbeat front, heartbeat back]`.
fn bind_free(n: usize, steer: &Steer, backlog: i32) -> ([u16; 4], Vec<[Vec<OwnedFd>; 4]>) {
    bind_free_with(n, steer, backlog, &ListenOpts::default())
}

/// [`bind_free`] with [`ListenOpts`].
fn bind_free_with(
    n: usize,
    steer: &Steer,
    backlog: i32,
    opts: &ListenOpts,
) -> ([u16; 4], Vec<[Vec<OwnedFd>; 4]>) {
    let fds = bind_all_with(&binds_port0(), n, steer, backlog, opts).expect("bind port 0");
    let ports = std::array::from_fn(|i| local_addr(&fds[0][i][0]).expect("listener addr").port());
    (ports, fds)
}

/// A port nothing answers on, held for as long as the returned fd lives: a socket bound but never listening makes the
/// kernel refuse the connect, and while it owns the port no listener or dial's source port can take it (a probed and
/// released port could be taken and answer).
fn refuse_port() -> (u16, OwnedFd) {
    // SAFETY: plain socket(2); the fd is owned right away.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
    // SAFETY: fresh valid fd.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let (sa, len) = listen::sockaddr(&SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    // SAFETY: our own fd, a valid sockaddr of its family.
    let r = unsafe { libc::bind(fd.as_raw_fd(), (&raw const sa).cast(), len) };
    assert_eq!(r, 0, "bind: {}", std::io::Error::last_os_error());
    (local_addr(&fd).expect("bound addr").port(), fd)
}

fn spawn_core(
    cfg: KCfg,
    fds: [Vec<OwnedFd>; 4],
    mock: Shared,
    stop: Arc<AtomicBool>,
) -> JoinHandle<KStats> {
    spawn_core_idle(cfg, fds, mock, stop, false)
}

/// `spin`: never block in the ring when idle (`Idle::Spin`).
fn spawn_core_idle(
    cfg: KCfg,
    fds: [Vec<OwnedFd>; 4],
    mock: Shared,
    stop: Arc<AtomicBool>,
    spin: bool,
) -> JoinHandle<KStats> {
    std::thread::spawn(move || {
        let mut n = KNet::new(cfg, fds).expect("ring");
        let mut d = Local::new(mock);
        let t0 = Instant::now();
        while !stop.load(Ordering::Relaxed) {
            let now = t0.elapsed();
            let mut work = n.poll(&mut d, now);
            d.sh.0.lock().unwrap().check_idle(now);
            n.pump_io(&mut d, now);
            n.flush_out(&mut d);
            n.submit();
            work |= n.stats.enters == u64::MAX;
            if !work && !spin {
                n.wait(Duration::from_micros(200));
            }
        }
        n.stats
    })
}

fn start(cfg: KCfg, echo: bool) -> Srv {
    let (ports, mut fds) = bind_free(1, &Steer::Hash, 128);
    let mock = Shared::default();
    mock.0.lock().unwrap().echo = echo;
    let stop = Arc::new(AtomicBool::new(false));
    let th = spawn_core(cfg, fds.remove(0), mock.clone(), stop.clone());
    Srv {
        mock,
        ports,
        stop,
        th: Some(th),
    }
}

#[test]
fn admission_pause_retains_bounded_receive_leases_and_resumes_without_loss() {
    let (ports, mut fds) = bind_free(1, &Steer::Hash, 128);
    let mut n = KNet::new(
        KCfg {
            bufs: 8,
            buf_size: 4096,
            direct_min: 0,
            ..KCfg::default()
        },
        fds.remove(0),
    )
    .unwrap();
    let mut d = Shared::default();
    d.0.lock().unwrap().paused = true;
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, ports[0])).unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let data = vec![0x5A; 64 << 10];
    client.write_all(&data).unwrap();
    let start = Instant::now();
    while n.held_bytes == 0 {
        assert!(start.elapsed() < Duration::from_secs(5));
        n.poll(&mut d, start.elapsed());
        n.submit();
    }
    for _ in 0..100 {
        n.poll(&mut d, start.elapsed());
        n.submit();
        // bounded by the hold storage: spill store + provided ring
        assert!(
            n.slots
                .iter()
                .flatten()
                .map(|c| c.held.len())
                .sum::<usize>()
                <= 16
        );
    }
    assert!(
        d.0.lock().unwrap().rx.is_empty(),
        "no application bytes while throttled"
    );
    d.0.lock().unwrap().paused = false;
    loop {
        assert!(start.elapsed() < Duration::from_secs(10));
        n.poll(&mut d, start.elapsed());
        n.submit();
        let m = d.0.lock().unwrap();
        if m.rx.values().map(Vec::len).sum::<usize>() == data.len() {
            assert_eq!(m.rx.values().next().unwrap(), &data);
            break;
        }
    }
    assert!(n.held_bytes == 0);
    assert!(n.paused_rx.is_empty());
}

#[test]
fn paused_input_keeps_draining_the_socket_into_hold_storage() {
    let (ports, mut fds) = bind_free(1, &Steer::Hash, 128);
    let mut n = KNet::new(
        KCfg {
            bufs: 16,
            buf_size: 4096,
            direct_min: 0,
            ..KCfg::default()
        },
        fds.remove(0),
    )
    .unwrap();
    let mut d = Shared::default();
    d.0.lock().unwrap().paused = true;
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, ports[0])).unwrap();
    // below the hold capacity (16 spill + 8 provided buffers of 4 KiB): every byte leaves the kernel queue
    let data = pattern(64 << 10, 23);
    client.write_all(&data).unwrap();
    let start = Instant::now();
    while n.held_bytes < data.len() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "socket not drained while paused"
        );
        n.poll(&mut d, start.elapsed());
        n.submit();
    }
    assert_eq!(n.stats.rx_pauses, 0, "no pause while hold storage lasts");
    assert_eq!(n.stats.rx_hold_full, 0);
    assert!(
        d.0.lock().unwrap().rx.is_empty(),
        "no application bytes while throttled"
    );
    d.0.lock().unwrap().paused = false;
    loop {
        assert!(start.elapsed() < Duration::from_secs(10));
        n.poll(&mut d, start.elapsed());
        n.submit();
        if d.0.lock().unwrap().rx.values().map(Vec::len).sum::<usize>() == data.len() {
            break;
        }
    }
    assert_eq!(d.0.lock().unwrap().rx.values().next().unwrap(), &data);
    assert!(n.held_bytes == 0);
}

/// MSGR-8: the spill store is mapped zeroed and untouched, so a core's default store (512 x 64 KiB = 32 MiB) adds
/// address space, not resident memory, at startup (it turned resident only once a paused receive spills into it).
///
/// The resident size is process-wide and the other tests of this binary allocate and touch memory at the same time, so
/// the measurement runs in a child of this binary that runs only this test (`--exact`).
#[cfg(target_os = "linux")]
#[test]
fn the_spill_store_is_not_resident_at_startup() {
    const CHILD: &str = "CROIT_TEST_SPILL_RSS_CHILD";
    const NAME: &str = "knet::tests::the_spill_store_is_not_resident_at_startup";
    if std::env::var_os(CHILD).is_none() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the measurement child");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("spill store resident growth"),
            "measurement child failed ({:?}):\n{stdout}{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    fn resident() -> u64 {
        let statm = std::fs::read_to_string("/proc/self/statm").expect("/proc/self/statm");
        // SAFETY: plain page-size query, always positive.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        // field 2 is the resident set in pages
        statm
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u64>()
            .unwrap()
            * page
    }
    let cfg = KCfg::default();
    // allocator and libtest first-use costs (arenas, the statm read buffer) are not the store's
    drop(Spill::new(1, 4096).expect("warm-up"));
    let _ = resident();
    let before = resident();
    let spill = Spill::new(cfg.bufs, cfg.buf_size).expect("spill store");
    let grown = resident().saturating_sub(before);
    let mib = (cfg.bufs as u64 * cfg.buf_size as u64) >> 20;
    println!("spill store resident growth {grown} B of {mib} MiB per core");
    assert!(
        grown < 1 << 20,
        "the {mib} MiB spill store of one core turned {grown} B resident at startup"
    );
    drop(spill);
}

#[test]
fn independent_receive_admission_keeps_held_bytes_in_connection_order() {
    let (ports, mut fds) = bind_free(1, &Steer::Hash, 128);
    let cfg = KCfg {
        buf_size: 4096,
        bufs: 16,
        ..Default::default()
    };
    let mut net = KNet::new(cfg, fds.remove(0)).unwrap();
    let mut mock = Shared::default();
    let mut a = client(ports[0]);
    let mut b = client(ports[0]);
    let t = Instant::now();
    let deadline = t + Duration::from_secs(5);
    while mock.0.lock().unwrap().accepted.len() < 2 {
        assert!(Instant::now() < deadline, "accept timed out");
        net.poll(&mut mock, t.elapsed());
        net.pump_io(&mut mock, t.elapsed());
        net.submit();
        std::thread::yield_now();
    }
    let a_port = a.local_addr().unwrap().port();
    let (a_id, b_id) = {
        let m = mock.0.lock().unwrap();
        (
            m.accepted.iter().find(|x| x.2 == a_port).unwrap().0,
            m.accepted.iter().find(|x| x.2 != a_port).unwrap().0,
        )
    };
    mock.0.lock().unwrap().paused_connections.insert(a_id);
    let data = pattern(16 * 4096, 19);
    a.write_all(&data).unwrap();
    // Let the real multishot receive publish multiple provided-buffer completions before reaping them.
    while net.ring.completion().len() < 16 {
        assert!(Instant::now() < deadline, "receive completions timed out");
        net.kick();
        std::thread::yield_now();
    }
    net.poll(&mut mock, t.elapsed());
    assert!(
        net.slots
            .iter()
            .flatten()
            .map(|c| c.held.len())
            .sum::<usize>()
            >= 2
    );
    b.write_all(b"unrelated connection").unwrap();
    while mock
        .0
        .lock()
        .unwrap()
        .rx
        .get(&b_id)
        .is_none_or(|v| v.len() < 20)
    {
        assert!(Instant::now() < deadline, "unrelated input stalled");
        net.poll(&mut mock, t.elapsed());
        net.pump_io(&mut mock, t.elapsed());
        net.submit();
        std::thread::yield_now();
    }
    assert!(!mock.0.lock().unwrap().rx.contains_key(&a_id));
    // A becomes ready after its first head was skipped: later leases must wait for the next pass too.
    mock.0.lock().unwrap().flip_admission = Some(a_id);
    net.resume_rx(&mut mock, t.elapsed());
    assert!(!mock.0.lock().unwrap().rx.contains_key(&a_id));
    net.resume_rx(&mut mock, t.elapsed());
    while mock
        .0
        .lock()
        .unwrap()
        .rx
        .get(&a_id)
        .is_none_or(|v| v.len() < data.len())
    {
        assert!(Instant::now() < deadline, "resumed input timed out");
        net.poll(&mut mock, t.elapsed());
        net.pump_io(&mut mock, t.elapsed());
        net.submit();
        std::thread::yield_now();
    }
    assert_eq!(mock.0.lock().unwrap().rx[&a_id], data);
}

/// msgr2 redials a lossless session under the same connection id. Bytes the old socket received into hold storage
/// (input paused) belong to the old stream: after the old socket is gone they must never reach the new socket's
/// decoder (lab case 23: the old tail desynchronised the new stream, BadPreambleCrc / BadLateStatus, and the new
/// slot's hold count wrapped, leaving a paused receive never re-armed: a cluster link that stops reading).
#[test]
fn held_bytes_of_a_closed_socket_never_reach_a_redial_with_the_same_id() {
    use std::os::fd::IntoRawFd;
    let (ports, mut fds) = bind_free(1, &Steer::Hash, 128);
    let mut n = KNet::new(
        KCfg {
            bufs: 16,
            buf_size: 4096,
            direct_min: 0,
            ..KCfg::default()
        },
        fds.remove(0),
    )
    .unwrap();
    let mut d = Shared::default();
    d.0.lock().unwrap().paused = true;
    let mut old = TcpStream::connect((Ipv4Addr::LOCALHOST, ports[0])).unwrap();
    let stale = pattern(16 << 10, 41);
    old.write_all(&stale).unwrap();
    let start = Instant::now();
    while n.held_bytes < stale.len() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "old bytes not held"
        );
        n.poll(&mut d, start.elapsed());
        n.submit();
    }
    let id = d.0.lock().unwrap().accepted[0].0;
    // the OSD closes the faulted link, then the session redials with the same connection id
    d.0.lock().unwrap().io.push_back(IoCmd::Close { conn: id });
    n.pump_io(&mut d, start.elapsed());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut new = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let slot = n.add_conn(server.into_raw_fd(), id, false);
    n.arm_recv(slot);
    let fresh = pattern(8 << 10, 77);
    new.write_all(&fresh).unwrap();
    d.0.lock().unwrap().paused = false;
    loop {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "new stream stalled"
        );
        n.poll(&mut d, start.elapsed());
        n.submit();
        if d.0
            .lock()
            .unwrap()
            .rx
            .get(&id)
            .is_some_and(|v| v.len() >= fresh.len())
        {
            break;
        }
    }
    assert_eq!(
        d.0.lock().unwrap().rx[&id],
        fresh,
        "only the new socket's bytes"
    );
    assert!(n.slots[slot as usize].as_ref().unwrap().held.is_empty());
    assert_eq!(n.held_bytes, 0);
}

/// A connection's socket moves to another ring (`detach_connection` / `adopt_connection`, an MDS client reconnect that
/// lands on a worker not holding its session): the bytes held here and the receives that completed before the cancel
/// travel with it in order, the socket stays open (no FIN, no reset at the peer), the old driver hears nothing more, and
/// the new ring receives the rest of the stream.
#[test]
fn a_detached_socket_resumes_on_another_ring_without_losing_bytes() {
    use std::os::fd::IntoRawFd;
    let cfg = || KCfg {
        bufs: 16,
        buf_size: 4096,
        direct_min: 0,
        ..KCfg::default()
    };
    let (_, mut fa) = bind_free(1, &Steer::Hash, 128);
    let (_, mut fb) = bind_free(1, &Steer::Hash, 128);
    let mut a = KNet::new(cfg(), fa.remove(0)).unwrap();
    let mut b = KNet::new(cfg(), fb.remove(0)).unwrap();
    let (mut da, mut db) = (Shared::default(), Shared::default());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let (ida, idb) = (7, 9);
    let slot = a.add_conn(server.into_raw_fd(), ida, false);
    a.arm_recv(slot);
    let start = Instant::now();
    let first = pattern(6 << 10, 3);
    peer.write_all(&first).unwrap();
    while da.0.lock().unwrap().rx.get(&ida).map_or(0, Vec::len) < first.len() {
        assert!(start.elapsed() < Duration::from_secs(5), "first bytes");
        a.poll(&mut da, start.elapsed());
        a.submit();
    }
    // the driver stops taking input: the next bytes are held by ring a
    da.0.lock().unwrap().paused = true;
    let held = pattern(8 << 10, 5);
    peer.write_all(&held).unwrap();
    while a.held_bytes < held.len() {
        assert!(start.elapsed() < Duration::from_secs(5), "held bytes");
        a.poll(&mut da, start.elapsed());
        a.submit();
    }
    a.detach_connection(ida).unwrap();
    assert!(a.detach_connection(ida).is_err(), "detached once");
    let late = pattern(5 << 10, 9);
    peer.write_all(&late).unwrap();
    let gone = loop {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "detach never completed"
        );
        a.poll(&mut da, start.elapsed());
        a.submit();
        if let Some(d) = a.take_detached() {
            break d;
        }
    };
    assert_eq!(gone.id, ida);
    assert_eq!(a.held_bytes, 0, "held storage released");
    assert!(a.slots[slot as usize].is_none(), "slot freed");
    {
        let m = da.0.lock().unwrap();
        assert_eq!(
            m.rx[&ida], first,
            "the old driver saw only the bytes before the detach"
        );
        assert!(m.closed.is_empty() && m.eof.is_empty(), "no close reported");
    }
    let mut got = gone.rx.clone();
    assert!(got.len() >= held.len(), "held bytes travel");
    b.adopt_connection(gone.fd, idb);
    let want: Vec<u8> = held.iter().chain(&late).copied().collect();
    while got.len() + db.0.lock().unwrap().rx.get(&idb).map_or(0, Vec::len) < want.len() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "adopted stream stalled"
        );
        b.poll(&mut db, start.elapsed());
        b.submit();
    }
    got.extend_from_slice(&db.0.lock().unwrap().rx[&idb]);
    assert_eq!(got, want, "every byte once, in order");
    // the socket is alive: the peer still reaches the new ring
    let more = pattern(1 << 10, 11);
    peer.write_all(&more).unwrap();
    while db.0.lock().unwrap().rx[&idb].len() < want.len() - gone.rx.len() + more.len() {
        assert!(start.elapsed() < Duration::from_secs(5), "socket alive");
        b.poll(&mut db, start.elapsed());
        b.submit();
    }
    assert!(db.0.lock().unwrap().closed.is_empty());
}

/// Only a quiet connection detaches: one with output still queued for the kernel stays and keeps its driver.
#[test]
fn a_connection_with_queued_output_does_not_detach() {
    let (mut n, slot, _peer) = idle_conn(5);
    n.slots[slot as usize]
        .as_mut()
        .unwrap()
        .out
        .push_back(Bytes::from_static(b"x"));
    let e = n.detach_connection(5).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
    assert!(n.by_id.contains_key(&5), "still owned here");
    assert!(n.detach_connection(77).is_err(), "unknown id");
}

/// Send-side sibling of the test above: a slot that still drains an in-flight send after `close()` no longer owns its
/// connection id. When the session redials under that id (zero backoff), the old slot must not pull the new stream's
/// output onto its own socket (the new banner/HELLO went to the old fd and never reached the new peer) and must not
/// report the old socket's bytes as written for the new stream.
#[test]
fn lingering_closed_slot_does_not_pull_or_credit_redialed_id() {
    use std::os::fd::IntoRawFd;
    let (_, mut fds) = bind_free(1, &Steer::Hash, 128);
    let mut n = KNet::new(KCfg::default(), fds.remove(0)).unwrap();
    let mut d = Shared::default();
    let id = 94;
    let now = Duration::from_secs(1);
    // the old stream: a send is in flight (modelled, its completion is driven below; the peer never reads)
    let old_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut old_peer = TcpStream::connect(old_l.local_addr().unwrap()).unwrap();
    let (old_srv, _) = old_l.accept().unwrap();
    let old = n.add_conn(old_srv.into_raw_fd(), id, false);
    let old_out = Bytes::from(pattern(1 << 20, 13));
    {
        let c = n.slots[old as usize].as_mut().unwrap();
        c.sending = true;
        c.inflight += 1;
        c.st.runs.push(old_out.clone());
    }
    n.close(&mut d, id, now);
    assert!(
        n.slots[old as usize]
            .as_ref()
            .is_some_and(|c| !c.dying && c.closing.is_some() && c.sending),
        "the close lingers behind the in-flight send"
    );
    assert_eq!(n.by_id.get(&id), None, "the close released the id");
    // the session redials: a new socket owns the id, msgr2 queues its banner/HELLO for it
    let new_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut new_peer = TcpStream::connect(new_l.local_addr().unwrap()).unwrap();
    let (new_srv, _) = new_l.accept().unwrap();
    let new = n.add_conn(new_srv.into_raw_fd(), id, false);
    n.arm_recv(new);
    let banner = pattern(4096, 29);
    d.0.lock()
        .unwrap()
        .out
        .entry(id)
        .or_default()
        .push_back(Bytes::from(banner.clone()));
    // the old socket's in-flight send completes
    n.on_send(&mut d, old, 0, old_out.len() as i32, 0, now);
    assert_eq!(
        n.by_id.get(&id),
        Some(&new),
        "the redialed slot owns the id"
    );
    old_peer.set_nonblocking(true).unwrap();
    new_peer.set_nonblocking(true).unwrap();
    let (mut got, mut stale) = (Vec::new(), 0);
    let t0 = Instant::now();
    while got.len() < banner.len() && stale == 0 {
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "WARNING TIMEOUT redialed stream output exceeded 5s (test)"
        );
        n.poll(&mut d, t0.elapsed());
        n.flush_out(&mut d);
        n.submit();
        let mut buf = [0u8; 4096];
        match new_peer.read(&mut buf) {
            Ok(0) => panic!("the new socket closed before its output arrived"),
            Ok(k) => got.extend_from_slice(&buf[..k]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("new socket read: {e}"),
        }
        // a drained or still open old socket reads nothing: EOF, reset and WouldBlock all mean "no bytes"
        if let Ok(k) = old_peer.read(&mut buf) {
            stale += k;
        }
    }
    assert_eq!(
        stale, 0,
        "the redialed stream's bytes went to the old socket"
    );
    assert_eq!(got, banner, "the new socket gets the new stream");
    let t1 = Instant::now();
    while d.0.lock().unwrap().written.is_empty() {
        assert!(
            t1.elapsed() < Duration::from_secs(5),
            "WARNING TIMEOUT write receipt exceeded 5s (test)"
        );
        n.poll(&mut d, t1.elapsed());
        n.submit();
        std::thread::yield_now();
    }
    assert_eq!(
        d.0.lock().unwrap().written,
        [(id, banner.len())],
        "only the new stream's bytes are reported as written"
    );
}

/// The gate skips only an id that ANOTHER live slot took: a graceful close without a redial keeps the write receipts
/// of its own bytes and still drains output queued before the close, ahead of the FIN.
#[test]
fn lingering_closed_slot_without_redial_still_credits_its_bytes() {
    use std::os::fd::IntoRawFd;
    let (_, mut fds) = bind_free(1, &Steer::Hash, 128);
    let mut n = KNet::new(KCfg::default(), fds.remove(0)).unwrap();
    let mut d = Shared::default();
    let id = 95;
    let now = Duration::from_secs(1);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = TcpStream::connect(l.local_addr().unwrap()).unwrap(); // never reads
    let (srv, _) = l.accept().unwrap();
    let slot = n.add_conn(srv.into_raw_fd(), id, false);
    let old_out = Bytes::from(pattern(64 << 10, 17));
    let queued = pattern(2048, 31);
    {
        let c = n.slots[slot as usize].as_mut().unwrap();
        c.sending = true;
        c.inflight += 1;
        c.st.runs.push(old_out.clone());
    }
    d.0.lock()
        .unwrap()
        .out
        .entry(id)
        .or_default()
        .push_back(Bytes::from(queued.clone()));
    n.close(&mut d, id, now);
    assert!(
        n.slots[slot as usize]
            .as_ref()
            .is_some_and(|c| !c.dying && c.closing.is_some()),
        "the close lingers behind the in-flight send"
    );
    assert_eq!(n.by_id.get(&id), None, "no redial: no slot owns the id");
    // the old socket's in-flight send completes
    n.on_send(&mut d, slot, 0, old_out.len() as i32, 0, now);
    assert_eq!(
        d.0.lock().unwrap().written,
        [(id, old_out.len())],
        "the closed connection's own bytes are still credited"
    );
    peer.set_nonblocking(true).unwrap();
    let mut got = Vec::new();
    let t0 = Instant::now();
    while got.len() < queued.len() {
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "WARNING TIMEOUT pre-close output exceeded 5s (test)"
        );
        n.poll(&mut d, t0.elapsed());
        n.flush_out(&mut d);
        n.submit();
        let mut buf = [0u8; 4096];
        match peer.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => got.extend_from_slice(&buf[..k]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("peer read: {e}"),
        }
    }
    assert_eq!(got, queued, "output queued before the close still drains");
}

/// Hold storage is owned per socket: one resume pass delivers every connection's held bytes while the OSD takes its
/// input, a connection with a large backlog never keeps another one's held bytes back.
#[test]
fn one_resume_pass_delivers_the_held_bytes_of_every_admitted_connection() {
    let (ports, mut fds) = bind_free(1, &Steer::Hash, 128);
    let mut n = KNet::new(
        KCfg {
            bufs: 16,
            buf_size: 4096,
            direct_min: 0,
            ..KCfg::default()
        },
        fds.remove(0),
    )
    .unwrap();
    let mut d = Shared::default();
    d.0.lock().unwrap().paused = true;
    let mut a = client(ports[0]);
    let mut b = client(ports[0]);
    let (big, small) = (pattern(48 << 10, 5), pattern(4 << 10, 6));
    a.write_all(&big).unwrap();
    b.write_all(&small).unwrap();
    let start = Instant::now();
    while n.held_bytes < big.len() + small.len() {
        assert!(start.elapsed() < Duration::from_secs(5), "bytes not held");
        n.poll(&mut d, start.elapsed());
        n.pump_io(&mut d, start.elapsed());
        n.submit();
    }
    assert_eq!(
        n.slots
            .iter()
            .flatten()
            .filter(|c| !c.held.is_empty())
            .count(),
        2
    );
    d.0.lock().unwrap().paused = false;
    n.resume_rx(&mut d, start.elapsed());
    assert_eq!(n.held_bytes, 0);
    let m = d.0.lock().unwrap();
    let mut got: Vec<&Vec<u8>> = m.rx.values().collect();
    got.sort_by_key(|v| v.len());
    assert_eq!(got, [&small, &big]);
}

#[test]
fn send_completion_rearms_output_whose_notification_was_consumed() {
    let (mut n, slot, _client) = idle_conn(77);
    let c = n.slots[slot as usize].as_mut().unwrap();
    c.sending = true;
    c.inflight += 1;
    c.st.runs.push(Bytes::from_static(b"first"));
    let mut d = Shared::default();
    d.0.lock()
        .unwrap()
        .out
        .entry(77)
        .or_default()
        .push_back(Bytes::from_static(b"second"));
    n.flush_out(&mut d); // notification is consumed, but the first send is still in flight
    assert_eq!(d.poll_output_ready(), None);
    n.on_send(&mut d, slot, 0, 5, 0, Duration::ZERO);
    let c = n.slots[slot as usize].as_ref().unwrap();
    assert!(
        c.sending,
        "completion must submit the pending second output"
    );
    assert_eq!(c.st.runs, [Bytes::from_static(b"second")]);
}

/// A SENDMSG that completes with 0 bytes for a non-empty batch faults the connection (it used to count as progress and
/// resubmit the same batch forever).
#[test]
fn zero_byte_send_completion_faults_the_connection() {
    let (mut n, slot, _client) = idle_conn(78);
    let c = n.slots[slot as usize].as_mut().unwrap();
    c.sending = true;
    c.inflight += 1;
    c.st.runs.push(Bytes::from_static(b"stuck"));
    let mut d = Shared::default();
    n.on_send(&mut d, slot, 0, 0, 0, Duration::ZERO);
    // faulted: the driver was told the connection died and the slot was torn down (no resubmit of the batch)
    assert!(
        n.slots[slot as usize]
            .as_ref()
            .is_none_or(|c| !c.sending && c.reported),
        "not resubmitted"
    );
}

fn idle_conn(id: u64) -> (KNet, u32, TcpStream) {
    use std::os::fd::IntoRawFd;
    let (_, mut fds) = bind_free(1, &Steer::Hash, 128);
    let mut n = KNet::new(KCfg::default(), fds.remove(0)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let slot = n.add_conn(server.into_raw_fd(), id, false);
    (n, slot, client)
}

/// NT-unsafe-06: dropping a `KNet` must retire its in-flight requests before their memory (provided buffers, send
/// state and payload) is freed: the ring-fd close tears down asynchronously, so a request still parked in the kernel
/// could later write into freed memory. A provided-buffer receive (the peer sends nothing) and a `MSG_WAITALL` send of
/// 64 MiB (the peer never reads) are parked; after the drop-time drain [`KNet::retire`] neither may still be found by a
/// cancel on the ring. Before: the drop only closed the sockets (each request keeps its file) and both were found.
#[test]
fn drop_retires_in_flight_requests_before_freeing_their_memory() {
    let (mut n, slot, _peer) = idle_conn(93);
    n.arm_recv(slot);
    let c = n.slots[slot as usize].as_mut().unwrap();
    c.sending = true;
    c.st.runs.push(Bytes::from(vec![0x5a_u8; 64 << 20]));
    n.resubmit_send(slot);
    n.ring.submit().unwrap();
    assert_eq!(n.slots[slot as usize].as_ref().unwrap().inflight, 2);
    n.retire();
    const MARK: u64 = u64::MAX;
    for u in [ud(K_RECV, slot, 0), ud(K_SEND, slot, 0)] {
        n.push(opcode::AsyncCancel::new(u).build().user_data(MARK));
        let t0 = Instant::now();
        let res = loop {
            n.ring.submit_and_wait(1).unwrap();
            let hit = n.ring.completion().find(|e| e.user_data() == MARK);
            if let Some(e) = hit {
                break e.result();
            }
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "WARNING TIMEOUT cancel probe exceeded 5s (request {u:#x})"
            );
        };
        assert_eq!(
            res,
            -libc::ENOENT,
            "request {u:#x} is still in flight after the drop-time drain (its memory would be freed under it)"
        );
    }
}

/// The accept retry is indexed by the flat listener list (kind x address family), not by the four kinds: with two
/// address families per kind (dual stack, 8 listeners) a shortage that hit a listener past the first four must be
/// retried too (before: only `0..4` were re-armed, so the heartbeat listeners never accepted again: a silent stall).
#[test]
fn every_listener_rearms_after_an_accept_resource_shortage() {
    let binds = Binds(std::array::from_fn(|_| {
        vec![
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ]
    }));
    let mut fds = bind_all(&binds, 1, &Steer::Hash, 128).expect("dual-stack bind");
    let mut n = KNet::new(KCfg::default(), fds.remove(0)).unwrap();
    assert_eq!(n.lst.len(), 8, "two families for each of the four kinds");
    assert!(
        n.ring.submission().is_empty(),
        "the accepts of KNet::new are submitted"
    );
    n.accepts.iter_mut().for_each(|a| a.retry = true);
    n.tick(Duration::from_secs(1));
    assert_eq!(
        n.ring.submission().len(),
        8,
        "one multishot accept queued per listener"
    );
}

/// A paused socket is queued for resume by (slot, connection id); the slot can be freed and taken by a new socket
/// under the same id (msgr2 redials a lossless session under it). Only a paused socket resumes: the new socket keeps
/// its single receive (before: a second receive was armed on it: two receivers splitting the stream, or one direct
/// buffer written by two requests).
#[test]
fn a_dead_paused_slot_does_not_arm_a_redial_under_the_same_id() {
    use std::os::fd::IntoRawFd;
    let (mut n, slot, _client) = idle_conn(90);
    let id = 90;
    let now = Duration::from_secs(1);
    // input not taken: the receive is paused and queued (as `on_recv` does when hold storage is used up)
    let c = n.slots[slot as usize].as_mut().unwrap();
    assert_eq!(c.inflight, 0, "no receive in flight");
    c.pause(&mut n.stats, now);
    n.paused_rx.push_back((slot, id));
    // the socket is torn down and its slot freed before the next resume pass
    let mut d = Shared::default();
    n.conn_dead(&mut d, slot, now);
    assert!(
        n.slots[slot as usize].is_none(),
        "torn down socket released its slot"
    );
    // the session redials under the same connection id and takes the freed slot
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _new = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    assert_eq!(n.add_conn(server.into_raw_fd(), id, false), slot);
    n.arm_recv(slot);
    assert_eq!(n.slots[slot as usize].as_ref().unwrap().inflight, 1);
    n.resume_rx(&mut d, now);
    assert_eq!(
        n.slots[slot as usize].as_ref().unwrap().inflight,
        1,
        "the stale resume entry must not arm a second receive"
    );
    assert!(n.paused_rx.is_empty(), "the stale entry is dropped");
}

/// A fake ring: SQ depth 2, an enter that answers EAGAIN `eagain` times, and the entries the kernel took.
struct FakeRing {
    sq: VecDeque<u64>,
    depth: usize,
    eagain: u32,
    taken: Vec<u64>,
}

impl SqPush<Entry> for FakeRing {
    fn sq_push(&mut self, e: &Entry) -> bool {
        if self.sq.len() >= self.depth {
            return false;
        }
        self.sq.push_back(e.get_user_data());
        true
    }

    fn sq_free(&mut self) -> usize {
        self.sq_free_slots()
    }
}

impl FakeRing {
    fn sq_free_slots(&self) -> usize {
        self.depth - self.sq.len()
    }

    fn submit(&mut self) -> io::Result<usize> {
        if self.eagain > 0 {
            self.eagain -= 1;
            return Err(io::Error::from_raw_os_error(libc::EAGAIN));
        }
        let n = self.sq.len();
        self.taken.extend(self.sq.drain(..));
        Ok(n)
    }
}

/// The drop drain waits for its last in-flight requests in 100 ms intervals. An interval that expires without a
/// completion reports `ETIME`, which only ends the wait: the drain keeps counting down its budget and only leaks when
/// that budget is spent. Before, the expiry reached the stop-fail classification and panicked, freeing buffers a ring
/// could still write into.
#[test]
fn a_drain_interval_expiry_keeps_draining() {
    let mut q = SqOverflow::new();
    drain_enter(&mut q, Err(io::Error::from_raw_os_error(libc::ETIME)));
    assert_eq!(q.retry_errs, 0, "an expired interval is not a retry");
    drain_enter(&mut q, Err(io::Error::from_raw_os_error(libc::EAGAIN)));
    assert_eq!(q.retry_errs, 1, "backpressure still counts as a retry");
    drain_enter(&mut q, Ok(0));
    assert_eq!(q.retry_errs, 1, "a successful enter is not counted");
}

/// A full SQ (memory pressure, CQ backpressure) queues entries instead of spinning the core: no panic on a retryable
/// enter, everything reaches the kernel in submission order once submits succeed again.
#[test]
fn sq_full_entries_wait_in_order_and_survive_retryable_enters() {
    let mut ring = FakeRing {
        sq: VecDeque::new(),
        depth: 2,
        eagain: 2,
        taken: Vec::new(),
    };
    let mut q = SqOverflow::new();
    for i in 0..5u64 {
        q.push(&mut ring, opcode::Nop::new().build().user_data(i));
    }
    assert_eq!(ring.sq.len(), 2, "the SQ takes what fits");
    assert_eq!(q.pending.len(), 3, "the rest waits in order");
    assert_eq!(q.queued, 3, "and is counted");
    // the kernel cannot allocate the requests: EAGAIN twice is backpressure, not a dead ring
    q.entered("test", ring.submit());
    assert_eq!(q.retry_errs, 1);
    q.entered("test", ring.submit());
    assert_eq!(q.retry_errs, 2);
    assert_eq!(
        ring.sq.len(),
        2,
        "the refused entries stay queued in the SQ"
    );
    assert_eq!(q.pending.len(), 3);
    // the next enter succeeds: the two SQ entries go out, and a later push must not overtake the waiting ones
    q.entered("test", ring.submit());
    assert!(ring.sq.is_empty());
    q.push(&mut ring, opcode::Nop::new().build().user_data(5));
    assert_eq!(q.pending.len(), 4, "behind the entries that already waited");
    q.flush(&mut ring);
    assert_eq!(q.pending.len(), 2);
    q.entered("test", ring.submit());
    q.flush(&mut ring);
    q.entered("test", ring.submit());
    assert!(q.pending.is_empty());
    assert_eq!(
        ring.taken,
        (0..6).collect::<Vec<u64>>(),
        "submission order preserved, nothing lost"
    );
    assert_eq!(q.retry_errs, 2, "successful enters are not counted");
}

/// A linked pair (a connect and its `LinkTimeout`) is never split by a full SQ: with one slot free neither entry goes
/// onto the SQ (a submit would end the batch with the connect's `IO_LINK`, running it unlinked), and the backlog moves
/// both together once two slots are free.
#[test]
fn a_linked_pair_is_never_split_by_a_full_sq() {
    let mut ring = FakeRing {
        sq: VecDeque::new(),
        depth: 3,
        eagain: 0,
        taken: Vec::new(),
    };
    let nop = |i: u64| opcode::Nop::new().build().user_data(i);
    let mut q = SqOverflow::new();
    q.push(&mut ring, nop(0));
    q.push(&mut ring, nop(1)); // one slot left
    q.push_linked(&mut ring, nop(10), nop(11));
    assert_eq!(
        ring.sq.len(),
        2,
        "neither half of the pair took the last slot"
    );
    assert_eq!(q.pending.len(), 2);
    q.flush(&mut ring);
    assert_eq!(ring.sq.len(), 2, "still one slot: the pair waits whole");
    ring.submit().unwrap();
    q.flush(&mut ring);
    assert_eq!(ring.sq, [10, 11], "both halves moved in one flush");
    assert!(q.pending.is_empty());
    // with room for both the pair goes straight onto the SQ
    ring.submit().unwrap();
    q.push_linked(&mut ring, nop(20), nop(21));
    assert_eq!(ring.sq, [20, 21]);
    ring.submit().unwrap();
    assert_eq!(ring.taken, [0, 1, 10, 11, 20, 21]);
}

/// A ring that is gone (its fd closed) stop-fails with the errno and the queued count instead of spinning.
#[test]
#[should_panic(expected = "io_uring_enter failed")]
fn a_gone_ring_stop_fails_with_its_errno_and_queued_count() {
    let ring = IoUring::new(2).unwrap();
    let fd = ring.as_raw_fd();
    // the ring stays alive (leaked) so its fd is never closed a second time (and possibly reused) by Drop
    let mut ring = std::mem::ManuallyDrop::new(ring);
    // SAFETY: our own ring fd, and `ring` is never submitted to again after the panic.
    unsafe { libc::close(fd) };
    let mut q = SqOverflow::new();
    for i in 0..3u64 {
        q.push(&mut *ring, opcode::Nop::new().build().user_data(i));
    }
    assert_eq!(q.pending.len(), 1, "the third entry waited in the backlog");
    q.entered("test", ring.submit());
}

/// An operator `sockbuf` the kernel refuses is reported (before: both `setsockopt` results were dropped, the setting
/// silently unset).
#[test]
fn a_refused_socket_buffer_size_is_an_error() {
    let e = listen::set_sockbuf(-1, 1 << 20).unwrap_err();
    assert_eq!(e.raw_os_error(), Some(libc::EBADF), "{e}");
}

/// `getsockopt` of a plain socket that took `want`, i.e. the value the kernel makes of it (it doubles the request and
/// caps it at `net.core.rmem_max`/`wmem_max`): the reference the listeners and the dialed sockets are compared against.
fn reference_sockbuf(name: i32, want: Option<u32>) -> i32 {
    // SAFETY: plain socket(2); the fd is owned and closed below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
    if let Some(want) = want {
        assert!(
            listen::setopt(fd, libc::SOL_SOCKET, name, want as i32).is_ok(),
            "reference setsockopt: {}",
            std::io::Error::last_os_error()
        );
    }
    let got = listen::getopt(fd, libc::SOL_SOCKET, name).expect("reference getsockopt");
    // SAFETY: our own socket, closed once.
    unsafe { libc::close(fd) };
    got
}

/// `ListenOpts::sockbuf` (`ms_tcp_rcvbuf`): the listeners carry the configured `SO_SNDBUF`/`SO_RCVBUF`, exactly the value
/// the kernel makes of that request; 0 leaves the kernel's socket buffer untouched (autotuning, no `setsockopt`).
#[test]
fn the_listener_socket_buffers_follow_the_setting() {
    const WANT: u32 = 1 << 20;
    let opts = ListenOpts {
        port_steer: false,
        sockbuf: WANT,
    };
    let (_, fds) = bind_free_with(1, &Steer::Hash, 16, &opts);
    let fd = fds[0][0][0].as_raw_fd();
    for name in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        assert_eq!(
            listen::getopt(fd, libc::SOL_SOCKET, name),
            Some(reference_sockbuf(name, Some(WANT))),
            "listener option {name}"
        );
    }
    let (_, plain) = bind_free_with(1, &Steer::Hash, 16, &ListenOpts::default());
    for name in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        assert_eq!(
            listen::getopt(plain[0][0][0].as_raw_fd(), libc::SOL_SOCKET, name),
            Some(reference_sockbuf(name, None)),
            "a 0 setting is the kernel's own default (option {name})"
        );
    }
}

/// `KCfg::sockbuf` (`ms_tcp_rcvbuf`) reaches a dialed socket before the connect: same value as the listener of the same
/// setting, so the whole OSD (listeners and dials) runs on one operator value.
#[test]
fn a_dialed_socket_takes_the_socket_buffers() {
    const WANT: u32 = 1 << 20;
    let (_, mut fds) = bind_free(1, &Steer::Hash, 16);
    let mut n = KNet::new(
        KCfg {
            sockbuf: WANT,
            ..KCfg::default()
        },
        fds.remove(0),
    )
    .unwrap();
    let mut d = Shared::default();
    let t = Instant::now();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    d.0.lock().unwrap().io.push_back(IoCmd::Dial {
        conn: 77,
        target: EntityAddr::v4(
            EntityAddr::TYPE_MSGR2,
            0,
            [127, 0, 0, 1],
            l.local_addr().unwrap().port(),
        ),
        src: None,
    });
    // the transport runs on this thread: the dial is issued by `pump_io`, so the listener must not block on accept
    let mut peer = None;
    while d.0.lock().unwrap().connected.is_empty() || peer.is_none() {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "WARNING TIMEOUT dial exceeded 20s (test)"
        );
        if peer.is_none() {
            peer = l.accept().ok();
        }
        n.pump_io(&mut d, t.elapsed());
        n.poll(&mut d, t.elapsed());
        n.submit();
    }
    let slot = *n.by_id.get(&77).expect("dialed slot");
    let fd = n.slots[slot as usize].as_ref().expect("dialed conn").fd;
    for name in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        assert_eq!(
            listen::getopt(fd, libc::SOL_SOCKET, name),
            Some(reference_sockbuf(name, Some(WANT))),
            "dialed option {name}"
        );
    }
}

/// `ms_tcp_listen_backlog`: the value reaches `listen(2)`, so a small one bounds the accept queue (Linux completes at
/// most `backlog + 1` connections until one is accepted) — a fixed 512 would take all four.
#[test]
fn the_listener_backlog_bounds_the_accept_queue() {
    const BACKLOG: i32 = 1;
    let (ports, _fds) = bind_free(1, &Steer::Hash, BACKLOG);
    // four non-blocking connects without a single accept
    let mut cs = Vec::new();
    for _ in 0..4 {
        // SAFETY: plain socket(2); the fd is owned and closed with `cs`.
        let fd = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
        let (sa, len) =
            listen::sockaddr(&SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[0]));
        // SAFETY: our own socket, a valid sockaddr of its family.
        let r = unsafe { libc::connect(fd, (&raw const sa).cast(), len) };
        let e = std::io::Error::last_os_error();
        assert!(
            r == 0 || e.raw_os_error() == Some(libc::EINPROGRESS),
            "connect: {e}"
        );
        // SAFETY: our own fd, owned by the OwnedFd from here on.
        cs.push(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    // Count the connections the kernel completed: a dropped SYN leaves its socket pending (no event), an accepted one
    // is writable with no pending error. Bounded wait, one poll per round.
    let established = |pfd: &[libc::pollfd]| {
        pfd.iter()
            .filter(|p| p.revents & libc::POLLOUT != 0)
            .filter(|p| {
                let mut err: i32 = -1;
                let mut l = size_of::<i32>() as libc::socklen_t;
                // SAFETY: plain getsockopt of an i32 into our own stack variable.
                let r = unsafe {
                    libc::getsockopt(
                        p.fd,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        (&raw mut err).cast(),
                        &raw mut l,
                    )
                };
                r == 0 && err == 0
            })
            .count()
    };
    let t0 = Instant::now();
    let mut done = 0;
    while done < BACKLOG as usize + 1 {
        let mut pfd: Vec<libc::pollfd> = cs
            .iter()
            .map(|c| libc::pollfd {
                fd: c.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            })
            .collect();
        // SAFETY: the pollfd array is ours, sized by the slice.
        let r = unsafe { libc::poll(pfd.as_mut_ptr(), pfd.len() as libc::nfds_t, 1000) };
        assert!(r >= 0, "poll: {}", std::io::Error::last_os_error());
        done = established(&pfd);
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "WARNING TIMEOUT listen backlog exceeded 10s (test): {done} of 4 connections completed"
        );
    }
    // the queue never takes more than `backlog + 1`, whatever the fourth SYN does
    assert_eq!(
        done,
        BACKLOG as usize + 1,
        "with backlog {} at most {} of 4 connections complete",
        BACKLOG,
        BACKLOG + 1
    );
}

/// A zero-copy send keeps its runs alive until the notification; the vector comes from hold storage a notification
/// gave back, so a completion does not allocate (before: a fresh `Vec<Bytes>` clone per completion).
#[test]
fn a_zero_copy_send_reuses_its_hold_vector() {
    // CQE flags (IORING_CQE_F_MORE / IORING_CQE_F_NOTIF): the send completes, its notification follows
    const MORE: u32 = 2;
    const NOTIF: u32 = 8;
    let (mut n, slot, _client) = idle_conn(88);
    let mut d = Shared::default();
    let now = Duration::from_secs(1);
    // one zero-copy send of two runs completes, the notification follows: both runs stay held
    let c = n.slots[slot as usize].as_mut().unwrap();
    c.sending = true;
    c.inflight += 1;
    c.st.zc = true;
    c.st.runs = vec![Bytes::from_static(b"first"), Bytes::from_static(b"second")];
    n.on_send(&mut d, slot, 1, 11, MORE, now);
    let held = &n.slots[slot as usize].as_ref().unwrap().zc_hold;
    assert_eq!(held.len(), 1, "the batch is held until the notification");
    assert_eq!(held[0].1.len(), 2, "both runs are held");
    let first = held[0].1.as_ptr();
    assert_eq!(n.slots[slot as usize].as_ref().unwrap().inflight, 1);
    // the notification: the vector goes back to the connection
    n.on_send(&mut d, slot, 1, 0, NOTIF, now);
    let c = n.slots[slot as usize].as_ref().unwrap();
    assert!(c.zc_hold.is_empty());
    assert_eq!(c.inflight, 0);
    assert_eq!(c.zc_spare.len(), 1, "the vector went back for reuse");
    // the next batch takes the same buffer: no allocation per completion
    let c = n.slots[slot as usize].as_mut().unwrap();
    c.sending = true;
    c.inflight += 1;
    c.st.runs = vec![Bytes::from_static(b"first"), Bytes::from_static(b"second")];
    n.on_send(&mut d, slot, 2, 11, MORE, now);
    assert_eq!(
        n.slots[slot as usize].as_ref().unwrap().zc_hold[0]
            .1
            .as_ptr(),
        first,
        "the hold vector is reused"
    );
    // the modelled send's notification settles the in-flight count (no real request: the drop drain must not wait)
    n.on_send(&mut d, slot, 2, 0, NOTIF, now);
    assert_eq!(n.slots[slot as usize].as_ref().unwrap().inflight, 0);
}

/// Socket acceptance precedes zero-copy retirement: a graceful close must let the peer receive the queued bytes.
#[test]
fn zero_copy_close_keeps_queued_output_until_notification() {
    const NOTIF: u32 = 8;
    let (mut n, slot, mut client) = idle_conn(89);
    let now = Duration::from_secs(1);
    let c = n.slots[slot as usize].as_mut().unwrap();
    let payload = Bytes::from_static(b"accepted before FIN");
    // Model a completed SENDMSG_ZC whose notification is still pending; send the bytes on the real socket so the
    // test also detects an accidental abort on the graceful path.
    // SAFETY: live socket and initialized Bytes allocation, retained through the synchronous send.
    assert_eq!(
        unsafe {
            libc::send(
                c.fd,
                payload.as_ptr().cast(),
                payload.len(),
                libc::MSG_NOSIGNAL,
            )
        },
        payload.len() as isize
    );
    c.inflight = 1;
    c.zc_hold.push((1, vec![payload.clone()]));
    n.close(&mut Shared::default(), 89, now);
    assert!(!n.slots[slot as usize].as_ref().unwrap().dying);
    assert_eq!(n.next_due(), Some(now + n.cfg.close_linger));
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut received = Vec::new();
    client.read_to_end(&mut received).unwrap_or_else(|e| {
        if ioerr::io_timed_out(&e) {
            panic!("WARNING TIMEOUT graceful close output exceeded 3s (zero-copy close test): {e}");
        }
        panic!("graceful close output failed: {e}");
    });
    assert_eq!(received, payload);
    n.on_send(&mut Shared::default(), slot, 1, 0, NOTIF, now);
    assert!(n.slots[slot as usize].is_none());
    assert_eq!(n.free.iter().filter(|&&s| s == slot).count(), 1);
}

/// A peer withholding ACK/window progress cannot retain a terminal socket forever. Abort the TCP queue at the
/// existing linger deadline, but retain every zero-copy owner and the fd until the final notification arrives.
#[test]
fn zero_copy_close_deadline_aborts_without_releasing_unnotified_payload() {
    use std::sync::atomic::AtomicUsize;
    struct Payload(Arc<AtomicUsize>);
    impl AsRef<[u8]> for Payload {
        fn as_ref(&self) -> &[u8] {
            b"retained until notification"
        }
    }
    impl Drop for Payload {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    const NOTIF: u32 = 8;
    let (mut n, slot, _client) = idle_conn(90);
    let dropped = Arc::new(AtomicUsize::new(0));
    let now = Duration::from_secs(1);
    let c = n.slots[slot as usize].as_mut().unwrap();
    let fd = c.fd;
    c.inflight = 1;
    c.zc_hold
        .push((1, vec![Bytes::from_owner(Payload(dropped.clone()))]));
    n.close(&mut Shared::default(), 90, now);
    assert!(!n.slots[slot as usize].as_ref().unwrap().dying);
    n.tick(now + n.cfg.close_linger);
    assert!(n.slots[slot as usize].as_ref().unwrap().dying);
    assert_eq!(
        dropped.load(Ordering::Relaxed),
        0,
        "no early payload release"
    );
    // shutdown alone leaves getpeername valid. AF_UNSPEC disconnects TCP while preserving the descriptor for CQEs.
    // SAFETY: sockaddr_storage accepts all-zero initialization.
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut length = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: live socket and valid writable address/length storage.
    assert_eq!(
        unsafe { libc::getpeername(fd, (&raw mut address).cast(), &raw mut length) },
        -1
    );
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ENOTCONN)
    );
    // SAFETY: F_GETFD reads flags from the owned descriptor without a variadic argument.
    assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, libc::FD_CLOEXEC);
    n.on_send(&mut Shared::default(), slot, 1, 0, NOTIF, now);
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    assert!(n.slots[slot as usize].is_none());
    assert_eq!(n.free.iter().filter(|&&s| s == slot).count(), 1);
}

/// NT-leaks-01 on the real kernel path: SENDMSG_ZC bytes queued behind the closed window of a peer that stops reading
/// (but still answers window probes) are never acknowledged, so their notifications never come. The close linger cut
/// must abort the TCP queue: the kernel then posts every notification and the slot, fd and payload owners are released.
/// Before: the cut only shut the socket down, the queued bytes kept waiting for the peer and the slot stayed forever.
#[test]
fn zero_copy_close_cut_frees_the_slot_of_a_peer_that_stopped_reading() {
    use std::os::fd::IntoRawFd;
    let (_, mut fds) = bind_free(1, &Steer::Hash, 128);
    let linger = Duration::from_millis(300);
    let mut n = KNet::new(
        KCfg {
            zc_min: 1,
            close_linger: linger,
            ..KCfg::default()
        },
        fds.remove(0),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap(); // never reads
    let (server, _) = listener.accept().unwrap();
    // adopted outside the accept path: mark the loopback peer as remote so the sends really go zero copy
    let id = 92;
    let slot = n.add_conn(server.into_raw_fd(), id, false);
    n.slots[slot as usize].as_mut().unwrap().local_peer = Some(false);
    let mut d = Local::new(Shared::default());
    d.sh.0
        .lock()
        .unwrap()
        .out
        .entry(id)
        .or_default()
        .push_back(Bytes::from(vec![0u8; 64 << 20]));
    let t0 = Instant::now();
    let step = |n: &mut KNet, d: &mut Local, now: Duration| {
        n.poll(d, now);
        n.pump_io(d, now);
        n.flush_out(d);
        n.submit();
    };
    // the peer's window closes with zero-copy bytes accepted but unacknowledged
    while n.slots[slot as usize]
        .as_ref()
        .is_some_and(|c| c.zc_hold.is_empty())
    {
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "WARNING TIMEOUT zero-copy hold exceeded 5s (test)"
        );
        step(&mut n, &mut d, t0.elapsed());
    }
    assert!(n.stats.zc_sends > 0, "the sends went zero copy");
    d.sh.0
        .lock()
        .unwrap()
        .io
        .push_back(IoCmd::Close { conn: id });
    let limit = t0.elapsed() + linger + Duration::from_secs(3);
    while n.slots[slot as usize].is_some() {
        let now = t0.elapsed();
        assert!(
            now < limit,
            "WARNING TIMEOUT zero-copy close retirement exceeded {:.3}s (test, linger {linger:?}): slot, fd and payload \
             still held",
            limit.as_secs_f64()
        );
        step(&mut n, &mut d, now);
        n.wait(Duration::from_millis(10));
    }
    assert_eq!(n.free.iter().filter(|&&s| s == slot).count(), 1);
}

#[test]
fn finalized_boxed_listing_survives_zero_copy_notification_hold() {
    const MORE: u32 = 2;
    const NOTIF: u32 = 8;
    let (mut n, slot, _client) = idle_conn(89);
    let mut d = Shared::default();
    let now = Duration::from_secs(1);
    let mut builder = Vec::with_capacity(512 << 10);
    builder.extend_from_slice(&1u32.to_le_bytes());
    builder.extend_from_slice(&1u32.to_le_bytes());
    builder.push(b'k');
    builder.extend_from_slice(&(256u32 << 10).to_le_bytes());
    builder.resize(builder.len() + (256 << 10), 0x6b);
    builder.push(0);
    let expected = builder.clone();
    let reply = Bytes::from(builder.into_boxed_slice());
    let pointer = reply.as_ptr();
    let memo = reply.clone();
    let c = n.slots[slot as usize].as_mut().unwrap();
    c.sending = true;
    c.inflight += 1;
    c.st.zc = true;
    c.st.runs = vec![reply];
    drop(memo); // No Store/memo owner remains before the send completion.
    n.on_send(&mut d, slot, 1, expected.len() as i32, MORE, now);
    let held = &n.slots[slot as usize].as_ref().unwrap().zc_hold;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].1[0].as_ptr(), pointer);
    assert_eq!(held[0].1[0].as_ref(), expected);
    n.on_send(&mut d, slot, 1, 0, NOTIF, now);
    assert!(n.slots[slot as usize].as_ref().unwrap().zc_hold.is_empty());
}

/// adr 0074 am. 4: output queued by a producer the loop does not count as "driven" (a deferred store txn settled
/// inside `poll_store`) must leave in the same iteration. The old loop flushed only when driven: the notification sat
/// in the queue while the core parked, until an unrelated event or the 10 ms output sweep timer.
#[test]
fn undriven_iteration_still_flushes_queued_output() {
    let (mut n, slot, _client) = idle_conn(77);
    let mut d = Shared::default();
    d.0.lock()
        .unwrap()
        .out
        .entry(77)
        .or_default()
        .push_back(Bytes::from_static(b"late reply"));
    d.0.lock().unwrap().io.push_back(IoCmd::Close { conn: 77 });
    assert!(n.output_pass(&mut d, Duration::ZERO, false));
    let c = n.slots[slot as usize].as_ref().unwrap();
    assert!(
        c.sending,
        "queued output must be on the wire before the core parks"
    );
    assert_eq!(c.st.runs, [Bytes::from_static(b"late reply")]);
    assert_eq!(
        d.0.lock().unwrap().io.len(),
        1,
        "socket commands wait for a driven pass"
    );
    assert!(
        !n.output_pass(&mut d, Duration::ZERO, false),
        "queue drained"
    );
}

/// adr 0074 am. 4: a notification consumed while a send is in flight stays owed by the transport across any number
/// of partial sends (more runs than one `sendmsg` takes); no sweep re-arms it.
#[test]
fn consumed_notification_stays_owed_across_partial_sends() {
    let (mut n, slot, _client) = idle_conn(77);
    let c = n.slots[slot as usize].as_mut().unwrap();
    c.sending = true;
    c.inflight += 1;
    c.st.runs.push(Bytes::from_static(b"first"));
    c.out
        .extend((0..2 * MAX_IOV + 3).map(|_| Bytes::from_static(b"x")));
    let mut d = Shared::default();
    d.0.lock()
        .unwrap()
        .out
        .entry(77)
        .or_default()
        .push_back(Bytes::from_static(b"late"));
    assert!(n.flush_out(&mut d)); // consumed while the first send is in flight
    assert_eq!(d.poll_output_ready(), None);
    let mut sent = Vec::new();
    while let Some(c) = n.slots[slot as usize].as_ref().filter(|c| c.sending) {
        assert!(sent.len() <= 2 * MAX_IOV + 5, "send loop does not end");
        let len: usize = c.st.runs.iter().map(Bytes::len).sum();
        sent.extend(c.st.runs.iter().cloned());
        n.on_send(&mut d, slot, 0, len as i32, 0, Duration::ZERO);
    }
    assert_eq!(sent.len(), 2 * MAX_IOV + 5);
    assert_eq!(sent.last(), Some(&Bytes::from_static(b"late")));
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < end, "timeout: {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| {
            (i as u8)
                .wrapping_mul(31)
                .wrapping_add(seed)
                .wrapping_add((i >> 8) as u8)
        })
        .collect()
}

fn client(port: u16) -> TcpStream {
    let s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s
}

/// Write `data` from a thread (so a full echo path cannot deadlock the test) and read the same amount back.
fn echo_roundtrip(port: u16, data: Vec<u8>) {
    let c = client(port);
    let mut w = c.try_clone().unwrap();
    let d2 = data.clone();
    let t = std::thread::spawn(move || w.write_all(&d2).unwrap());
    let mut got = vec![0u8; data.len()];
    (&c).read_exact(&mut got).unwrap();
    t.join().unwrap();
    assert!(got == data, "echo mismatch ({} bytes)", data.len());
}

#[test]
fn echo_sizes_and_backpressure() {
    let s = start(KCfg::default(), true);
    for (i, n) in [1usize, 100, 4096, 65537, 3 << 20, 24 << 20]
        .into_iter()
        .enumerate()
    {
        echo_roundtrip(s.ports[0], pattern(n, i as u8));
    }
    let st = s.stop();
    assert!(st.accepted >= 6 && st.rx_bytes >= 27 << 20);
}

#[test]
fn sends_to_a_peer_on_this_host_never_go_zero_copy() {
    let cfg = KCfg {
        zc_min: 1,
        ..KCfg::default()
    };
    let s = start(cfg, true);
    for (i, n) in [1usize, 70_000, 5 << 20].into_iter().enumerate() {
        echo_roundtrip(s.ports[1], pattern(n, 7 + i as u8));
    }
    let st = s.stop();
    // zero copy is on for every batch size (zc_min 1), yet a loopback peer gets plain sends only: the kernel would copy
    // anyway, and looped zero-copy skbs skew the receiver's window estimate (rcvbuf overrun, see `submit_send`)
    assert_eq!(st.zc_sends, 0);
}

/// MSGR-9: the peer's locality is resolved on the first read and kept on the connection. With the default config
/// (`zc_min = 0`: the zero-copy gate never reads it) an accept and a dial pay no interface dump (`local_addrs`, a
/// getifaddrs walk) on the core; the test build counts the dumps in `KNet::local_dumps`.
#[test]
fn accept_and_dial_do_not_dump_the_interface_list() {
    let (ports, mut fds) = bind_free(1, &Steer::Hash, 128);
    assert_eq!(KCfg::default().zc_min, 0, "the default sends no zero copy");
    let mut n = KNet::new(KCfg::default(), fds.remove(0)).unwrap();
    let mut d = Shared::default();
    let t = Instant::now();
    // accept: a client connects and the OSD sends it a message through the send gate
    let mut client = client(ports[0]);
    while d.0.lock().unwrap().accepted.is_empty() {
        assert!(t.elapsed() < Duration::from_secs(20), "accept timed out");
        n.poll(&mut d, t.elapsed());
        n.submit();
    }
    let id = d.0.lock().unwrap().accepted[0].0;
    d.0.lock()
        .unwrap()
        .out
        .entry(id)
        .or_default()
        .push_back(Bytes::from_static(b"hello"));
    n.flush_out(&mut d);
    n.submit();
    let mut hello = [0u8; 5];
    client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    client.read_exact(&mut hello).unwrap();
    assert_eq!(&hello, b"hello");
    // dial: the transport connects to a plain listener
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    d.0.lock().unwrap().io.push_back(IoCmd::Dial {
        conn: 7,
        target: EntityAddr::v4(
            EntityAddr::TYPE_MSGR2,
            0,
            [127, 0, 0, 1],
            l.local_addr().unwrap().port(),
        ),
        src: None,
    });
    // the transport runs on this thread: the dial is only issued by `pump_io` below, so the listener must not be
    // accepted on blocking (that waits for a connect nobody starts)
    l.set_nonblocking(true).unwrap();
    let mut peer = None;
    while d.0.lock().unwrap().connected.is_empty() || peer.is_none() {
        assert!(t.elapsed() < Duration::from_secs(20), "dial timed out");
        if peer.is_none() {
            peer = l.accept().ok();
        }
        n.pump_io(&mut d, t.elapsed());
        n.flush_out(&mut d);
        n.poll(&mut d, t.elapsed());
        n.submit();
    }
    assert_eq!(
        n.local_dumps, 0,
        "the default accept and dial path dumped the interface list"
    );
    // the locality is resolved once, on the first read, and stays on the connection
    let slot = *n.by_id.get(&id).unwrap();
    assert!(n.local_peer(slot), "a loopback peer is a local peer");
    assert_eq!(n.local_dumps, 1);
    assert!(n.local_peer(slot));
    assert_eq!(n.local_dumps, 1, "the connection keeps its locality");
}

#[test]
fn listeners_map_to_osd_kinds() {
    let s = start(KCfg::default(), false);
    let _c: Vec<TcpStream> = (0..4).map(|i| client(s.ports[i])).collect();
    wait_until("4 accepts", || s.mock.0.lock().unwrap().accepted.len() == 4);
    let mut kinds: Vec<(Listener, u16)> = s
        .mock
        .0
        .lock()
        .unwrap()
        .accepted
        .iter()
        .map(|a| (a.1, a.2))
        .collect();
    kinds.sort_by_key(|k| k.1);
    let mut seen: Vec<Listener> = Vec::new();
    for (l, _) in &kinds {
        seen.push(*l);
    }
    for k in KINDS {
        assert!(seen.contains(&k), "{k:?} missing");
    }
    s.stop();
}

#[test]
fn many_concurrent_connections() {
    many_concurrent_connections_with(KCfg::default());
}

/// Classic provided buffers (adr 0053 am. 9: fallback where the ring registration fails) carry the same traffic.
#[test]
fn many_concurrent_connections_classic_buffers() {
    many_concurrent_connections_with(KCfg {
        force_classic: true,
        ..KCfg::default()
    });
}

fn many_concurrent_connections_with(cfg: KCfg) {
    let s = start(cfg, true);
    let port = s.ports[0];
    let th: Vec<_> = (0..64)
        .map(|i| {
            std::thread::spawn(move || echo_roundtrip(port, pattern(100_000 + i * 997, i as u8)))
        })
        .collect();
    for t in th {
        t.join().unwrap();
    }
    s.stop();
}

#[test]
fn starved_buffer_pool_loses_nothing() {
    starved_buffer_pool_loses_nothing_with(false);
}

#[test]
fn starved_classic_buffer_pool_loses_nothing() {
    starved_buffer_pool_loses_nothing_with(true);
}

fn starved_buffer_pool_loses_nothing_with(force_classic: bool) {
    let cfg = KCfg {
        bufs: 2,
        buf_size: 1024,
        force_classic,
        ..KCfg::default()
    };
    let s = start(cfg, false);
    let port = s.ports[0];
    let total = 200_000usize;
    let th: Vec<_> = (0..16u8)
        .map(|i| {
            std::thread::spawn(move || {
                let mut c = client(port);
                c.write_all(&pattern(total, i)).unwrap();
                c
            })
        })
        .collect();
    let keep: Vec<TcpStream> = th.into_iter().map(|t| t.join().unwrap()).collect();
    wait_until("all bytes", || {
        let m = s.mock.0.lock().unwrap();
        m.rx.len() == 16 && m.rx.values().all(|v| v.len() == total)
    });
    // per-connection stream integrity: every received stream is one of the sent patterns
    {
        let m = s.mock.0.lock().unwrap();
        let sent: Vec<Vec<u8>> = (0..16u8).map(|i| pattern(total, i)).collect();
        for v in m.rx.values() {
            assert!(sent.contains(v), "corrupted stream");
        }
    }
    drop(keep);
    let st = s.stop();
    assert!(st.nobufs > 0, "the pool should have run dry at least once");
    assert_eq!(st.provide_errs, 0);
}

/// A completion burst larger than the CQ overflows into the kernel's backlog; a spinning core with nothing to submit
/// must still flush it (regression: `kick` entered the kernel only for queued SQEs / task work, the backlog stayed
/// hidden and the connections stalled for good).
#[test]
fn cq_overflow_does_not_stall_a_spinning_core() {
    let cfg = KCfg {
        entries: 2, // CQ of 8 entries
        buf_size: 4096,
        ..KCfg::default()
    };
    let (ports, mut fds) = bind_free(1, &Steer::Hash, 128);
    let mock = Shared::default();
    let stop = Arc::new(AtomicBool::new(false));
    let th = spawn_core_idle(cfg, fds.remove(0), mock.clone(), stop.clone(), true);
    let total = 256 << 10;
    let keep: Vec<TcpStream> = (0..32u8)
        .map(|i| {
            std::thread::spawn(move || {
                let mut c = client(ports[0]);
                c.write_all(&pattern(total, i)).unwrap();
                c
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|t| t.join().unwrap())
        .collect();
    wait_until("all bytes", || {
        let m = mock.0.lock().unwrap();
        m.rx.len() == 32 && m.rx.values().all(|v| v.len() == total)
    });
    drop(keep);
    stop.store(true, Ordering::Relaxed);
    th.join().unwrap();
}

#[test]
fn peer_close_is_reported_once() {
    let s = start(KCfg::default(), false);
    let c = client(s.ports[0]);
    wait_until("accept", || s.mock.0.lock().unwrap().accepted.len() == 1);
    drop(c);
    wait_until("closed", || s.mock.0.lock().unwrap().closed.len() == 1);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(s.mock.0.lock().unwrap().closed.len(), 1);
    s.stop();
}

#[test]
fn osd_close_is_graceful_after_queued_output() {
    let s = start(KCfg::default(), false);
    let mut c = client(s.ports[0]);
    wait_until("accept", || s.mock.0.lock().unwrap().accepted.len() == 1);
    let big = pattern(2 << 20, 3);
    {
        let mut m = s.mock.0.lock().unwrap();
        let id = m.accepted[0].0;
        m.out
            .entry(id)
            .or_default()
            .push_back(Bytes::from(big.clone()));
        m.io.push_back(IoCmd::Close { conn: id });
    }
    let mut got = Vec::new();
    c.read_to_end(&mut got).unwrap(); // data first, then EOF
    assert!(got == big);
    assert!(
        s.mock.0.lock().unwrap().closed.is_empty(),
        "own close is not reported back"
    );
    s.stop();
}

/// A graceful close whose output cannot drain registers its linger cut as a deadline (`next_due`, doc/perf/
/// sleep-register-20261101.md row 10): the idle loop sleeps until it, instead of a 50 ms poll tick finding it. The cut
/// runs at the deadline and leaves nothing timed behind; before the close nothing is due.
#[test]
fn a_lingering_close_registers_its_cut_as_a_deadline() {
    let (ports, mut fds) = bind_free(1, &Steer::Hash, 128);
    let linger = Duration::from_millis(300);
    let mut n = KNet::new(
        KCfg {
            close_linger: linger,
            ..KCfg::default()
        },
        fds.remove(0),
    )
    .unwrap();
    let mut d = Local::new(Shared::default());
    let _client = TcpStream::connect((Ipv4Addr::LOCALHOST, ports[0])).unwrap(); // never reads
    let t0 = Instant::now();
    let step = |n: &mut KNet, d: &mut Local, now: Duration| {
        n.poll(d, now);
        n.pump_io(d, now);
        n.flush_out(d);
        n.submit();
    };
    while d.sh.0.lock().unwrap().accepted.is_empty() {
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "WARNING TIMEOUT accept exceeded 5s (test)"
        );
        step(&mut n, &mut d, t0.elapsed());
    }
    assert_eq!(n.next_due(), None, "nothing timed before the close");
    {
        let mut m = d.sh.0.lock().unwrap();
        let id = m.accepted[0].0;
        // far more than the socket buffers take: the close has to linger
        m.out
            .entry(id)
            .or_default()
            .push_back(Bytes::from(vec![0u8; 64 << 20]));
        m.io.push_back(IoCmd::Close { conn: id });
    }
    let closed = loop {
        let now = t0.elapsed();
        assert!(
            now < Duration::from_secs(5),
            "WARNING TIMEOUT close registration exceeded 5s (test)"
        );
        step(&mut n, &mut d, now);
        if n.next_due().is_some() {
            break now;
        }
    };
    assert_eq!(n.next_due(), Some(closed + linger));
    step(&mut n, &mut d, closed + linger - Duration::from_millis(1));
    assert_eq!(n.next_due(), Some(closed + linger), "not due yet");
    step(&mut n, &mut d, closed + linger);
    assert_eq!(n.next_due(), None, "cut at its deadline, nothing left");
}

#[test]
fn dial_connects_and_exchanges() {
    let s = start(KCfg::default(), false);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    s.mock.0.lock().unwrap().io.push_back(IoCmd::Dial {
        conn: 4242,
        target: EntityAddr::v4(EntityAddr::TYPE_MSGR2, 0, [127, 0, 0, 1], port),
        src: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    });
    s.mock.0.lock().unwrap().live.insert(4242);
    let (mut peer, _) = l.accept().unwrap();
    wait_until("connected", || s.mock.0.lock().unwrap().connected == [4242]);
    peer.write_all(b"hello from peer").unwrap();
    wait_until("rx", || {
        s.mock
            .0
            .lock()
            .unwrap()
            .rx
            .get(&4242)
            .is_some_and(|v| v.len() == 15)
    });
    s.mock
        .0
        .lock()
        .unwrap()
        .out
        .entry(4242)
        .or_default()
        .push_back(Bytes::from_static(b"hello from osd"));
    let mut b = [0u8; 14];
    peer.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    peer.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"hello from osd");
    drop(peer);
    wait_until("closed", || s.mock.0.lock().unwrap().closed == [4242]);
    s.stop();
}

/// `dump_net_cores`: a peer dial reports whether the steered source port (the target core's port class) was bound, or
/// whether it fell back to an automatic port (here: the source address is not local, so every class port fails its
/// bind and the dial then fails on the fallback bind).
#[test]
fn dial_reports_the_steered_source_port_outcome() {
    let cfg = KCfg {
        peer_cores: 2,
        ..KCfg::default()
    };
    let s = start(cfg, false);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let m = s.mock.clone();
    m.0.lock().unwrap().dial_owner = Some(0);
    m.0.lock().unwrap().io.push_back(IoCmd::Dial {
        conn: 7,
        target: EntityAddr::v4(EntityAddr::TYPE_MSGR2, 0, [127, 0, 0, 1], port),
        src: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    });
    m.0.lock().unwrap().live.insert(7);
    let (_peer, from) = l.accept().unwrap();
    assert_eq!(u32::from(from.port()) % 2, 0, "source port of core 0");
    wait_until("dial steering reported", || {
        !m.0.lock().unwrap().dial_steered.is_empty()
    });
    assert_eq!(m.0.lock().unwrap().dial_steered, [true]);
    s.stop();

    let s = start(
        KCfg {
            peer_cores: 2,
            ..KCfg::default()
        },
        false,
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let m = s.mock.clone();
    m.0.lock().unwrap().dial_owner = Some(0);
    m.0.lock().unwrap().io.push_back(IoCmd::Dial {
        conn: 8,
        target: EntityAddr::v4(EntityAddr::TYPE_MSGR2, 0, [127, 0, 0, 1], port),
        src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))),
    });
    wait_until("dial steering reported", || {
        !m.0.lock().unwrap().dial_steered.is_empty()
    });
    assert_eq!(m.0.lock().unwrap().dial_steered, [false], "no class port");
    wait_until("fallback dial failed", || {
        m.0.lock().unwrap().failed == [(8, false)]
    });
    s.stop();
}

/// The dial socket is bound to the OSD's own address before connect (not the route's pick): the peer sees `src`.
#[test]
fn dial_binds_the_given_source_address() {
    let s = start(KCfg::default(), false);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    s.mock.0.lock().unwrap().io.push_back(IoCmd::Dial {
        conn: 5,
        target: EntityAddr::v4(EntityAddr::TYPE_MSGR2, 0, [127, 0, 0, 1], port),
        src: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
    });
    s.mock.0.lock().unwrap().live.insert(5);
    let (_peer, from) = l.accept().unwrap();
    assert_eq!(from.ip().to_string(), "127.0.0.2");
    wait_until("connected", || s.mock.0.lock().unwrap().connected == [5]);
    s.stop();
}

/// A source address that is not local fails the dial (no silent fallback to the route's pick).
#[test]
fn dial_from_a_non_local_source_fails() {
    let s = start(KCfg::default(), false);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    s.mock.0.lock().unwrap().io.push_back(IoCmd::Dial {
        conn: 6,
        target: EntityAddr::v4(EntityAddr::TYPE_MSGR2, 0, [127, 0, 0, 1], port),
        src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))),
    });
    wait_until("failed", || s.mock.0.lock().unwrap().failed == [(6, false)]);
    s.stop();
}

/// A v6 target is dialled with an AF_INET6 socket (spec ip-addressing.md 4); no source: the socket stays unbound.
#[test]
fn dial_connects_to_an_ipv6_target() {
    let s = start(KCfg::default(), false);
    let l = TcpListener::bind("[::1]:0").unwrap();
    let port = l.local_addr().unwrap().port();
    s.mock.0.lock().unwrap().io.push_back(IoCmd::Dial {
        conn: 9,
        target: EntityAddr::v6(
            EntityAddr::TYPE_MSGR2,
            0,
            std::net::Ipv6Addr::LOCALHOST.octets(),
            port,
            0,
        ),
        src: None,
    });
    s.mock.0.lock().unwrap().live.insert(9);
    let (mut peer, from) = l.accept().unwrap();
    assert!(from.is_ipv6(), "{from}");
    wait_until("connected", || s.mock.0.lock().unwrap().connected == [9]);
    peer.write_all(b"v6 hello").unwrap();
    wait_until("rx over v6", || {
        s.mock
            .0
            .lock()
            .unwrap()
            .rx
            .get(&9)
            .is_some_and(|v| v.len() == 8)
    });
    s.stop();
}

/// The source bind uses our address of the target's family; a source of the other family is never bound (spec 8: the
/// dial still connects, unbound).
#[test]
fn dial_never_binds_a_source_of_the_other_family() {
    let s = start(KCfg::default(), false);
    let l = TcpListener::bind("[::1]:0").unwrap();
    let port = l.local_addr().unwrap().port();
    s.mock.0.lock().unwrap().io.push_back(IoCmd::Dial {
        conn: 10,
        target: EntityAddr::v6(
            EntityAddr::TYPE_MSGR2,
            0,
            std::net::Ipv6Addr::LOCALHOST.octets(),
            port,
            0,
        ),
        // an IPv4 source with an IPv6 target: the OSD never sends this, the transport must not try to bind it
        src: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    });
    s.mock.0.lock().unwrap().live.insert(10);
    let (_peer, from) = l.accept().unwrap();
    assert!(from.is_ipv6(), "unbound v6 dial, not a v4 source: {from}");
    wait_until("connected", || s.mock.0.lock().unwrap().connected == [10]);
    s.stop();
}

/// An accepted v6 connection carries its peer address (both families) to the OSD.
#[test]
fn accept_reports_the_peer_of_either_family() {
    // Kernel-assigned ports: each kind's listener owns its port from the bind on, so the v6 public listener under test
    // cannot be taken by a parallel test or a dial's source port before the connect (a probed and released port could).
    let binds = Binds(std::array::from_fn(|i| {
        vec![SocketAddr::new(
            if i == 0 {
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            },
            0,
        )]
    }));
    let mut fds = bind_all(&binds, 1, &Steer::Hash, 16).expect("bind");
    let port = local_addr(&fds[0][0][0]).expect("listener addr").port();
    let mock = Shared::default();
    let stop = Arc::new(AtomicBool::new(false));
    let th = spawn_core(KCfg::default(), fds.remove(0), mock.clone(), stop.clone());
    let _c = TcpStream::connect(("::1", port)).unwrap();
    wait_until("accepted", || !mock.0.lock().unwrap().accepted.is_empty());
    assert_eq!(mock.0.lock().unwrap().accepted[0].1, Listener::Public);
    stop.store(true, Ordering::Relaxed);
    th.join().unwrap();
}

#[test]
fn dial_to_closed_port_reports_refused() {
    let s = start(KCfg::default(), false);
    let (dead, _held) = refuse_port();
    s.mock.0.lock().unwrap().io.push_back(IoCmd::Dial {
        conn: 7,
        target: EntityAddr::v4(EntityAddr::TYPE_MSGR2, 0, [127, 0, 0, 1], dead),
        src: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    });
    wait_until("failed", || s.mock.0.lock().unwrap().failed == [(7, true)]);
    s.stop();
}

#[test]
fn second_daemon_on_the_same_port_is_refused() {
    let (ports, _a) = bind_free(2, &Steer::Hash, 16);
    assert!(bind_all(&binds(ports), 1, &Steer::Hash, 16).is_err());
}

/// Steering: with the CPU filter a connection lands on the core pinned to the CPU that processes the SYN (loopback: the
/// sender's CPU).
#[test]
fn cpu_steering_picks_the_core_of_the_syn_cpu() {
    let cpus = crate::affinity_cpus();
    if cpus.len() < 2 {
        return;
    }
    let (c0, c1) = (cpus[0], cpus[1]);
    let (ports, mut fds) = bind_free(2, &Steer::Cpu(vec![c0, c1]), 128);
    let (m0, m1) = (Shared::default(), Shared::default());
    let stop = Arc::new(AtomicBool::new(false));
    let t1 = spawn_core(KCfg::default(), fds.remove(1), m1.clone(), stop.clone());
    let t0 = spawn_core(KCfg::default(), fds.remove(0), m0.clone(), stop.clone());
    for (cpu, _) in [(c0, 0), (c1, 1)] {
        let port = ports[0];
        std::thread::spawn(move || {
            crate::pin_current_thread(cpu).unwrap();
            let v: Vec<TcpStream> = (0..20).map(|_| client(port)).collect();
            std::thread::sleep(Duration::from_millis(300));
            drop(v);
        })
        .join()
        .unwrap();
    }
    wait_until("40 accepts", || {
        m0.0.lock().unwrap().accepted.len() + m1.0.lock().unwrap().accepted.len() == 40
    });
    assert_eq!(m0.0.lock().unwrap().accepted.len(), 20, "core 0");
    assert_eq!(m1.0.lock().unwrap().accepted.len(), 20, "core 1");
    stop.store(true, Ordering::Relaxed);
    t0.join().unwrap();
    t1.join().unwrap();
}

fn spawn_placed(
    fds: [Vec<OwnedFd>; 4],
    mock: Shared,
    stop: Arc<AtomicBool>,
    place: KPlace,
) -> JoinHandle<KStats> {
    std::thread::spawn(move || {
        let mut n = KNet::new(KCfg::default(), fds).expect("ring");
        n.set_place(place);
        let mut d = mock;
        let t0 = Instant::now();
        while !stop.load(Ordering::Relaxed) {
            let now = t0.elapsed();
            let work = n.poll(&mut d, now);
            n.pump_io(&mut d, now);
            n.flush_out(&mut d);
            n.submit();
            if !work {
                n.wait(Duration::from_micros(200));
            }
        }
        n.stats
    })
}

/// Open question 11: every connection lands on core A's listener (the kernel's hash would do anything); A hands
/// public ones to the least loaded core, so 8 connections end up 4 + 4, and the moved ones work.
#[test]
fn public_connections_go_to_the_least_loaded_core() {
    let (pa, mut fa) = bind_free(1, &Steer::Hash, 128);
    let (_, mut fb) = bind_free(1, &Steer::Hash, 128);
    let (fa, fb) = (fa.remove(0), fb.remove(0));
    let (ma, mb) = (Shared::default(), Shared::default());
    ma.0.lock().unwrap().echo = true;
    mb.0.lock().unwrap().echo = true;
    let stop = Arc::new(AtomicBool::new(false));
    let mut g = KPlace::group(2);
    let (g1, g0) = (g.pop().unwrap(), g.pop().unwrap());
    let ta = spawn_placed(fa, ma.clone(), stop.clone(), g0);
    let tb = spawn_placed(fb, mb.clone(), stop.clone(), g1);
    // a burst: all SYNs before A got to pick for the first (in-transit sockets count as load)
    let clients: Vec<TcpStream> = (0..8).map(|_| client(pa[0])).collect();
    wait_until("8 accepts", || {
        ma.0.lock().unwrap().accepted.len() + mb.0.lock().unwrap().accepted.len() == 8
    });
    assert_eq!(ma.0.lock().unwrap().accepted.len(), 4, "core A");
    assert_eq!(mb.0.lock().unwrap().accepted.len(), 4, "core B (adopted)");
    // what the driver reports for the per-core counters (`dump_net_cores`): A accepted all 8 and kept 4, B adopted 4
    let placed = |m: &Shared, how: Placed| {
        m.0.lock()
            .unwrap()
            .placed
            .iter()
            .filter(|p| **p == how)
            .count()
    };
    assert_eq!(placed(&ma, Placed::Kept), 4, "core A kept");
    assert_eq!(placed(&ma, Placed::Away), 4, "core A handed over");
    assert_eq!(placed(&mb, Placed::Adopted), 4, "core B adopted");
    assert_eq!(
        placed(&mb, Placed::Kept),
        0,
        "core B accepted nothing itself"
    );
    // data flows on both kinds
    for (i, c) in clients.iter().enumerate() {
        let data = pattern(70_000 + i, i as u8);
        let mut w = c.try_clone().unwrap();
        let d2 = data.clone();
        let t = std::thread::spawn(move || w.write_all(&d2).unwrap());
        let mut got = vec![0u8; data.len()];
        (&*c).read_exact(&mut got).unwrap();
        t.join().unwrap();
        assert!(got == data, "echo mismatch on connection {i}");
    }
    // a closed connection frees its slot: the next one goes where it is least crowded
    drop(clients);
    wait_until("all closed", || {
        ma.0.lock().unwrap().live.is_empty() && mb.0.lock().unwrap().live.is_empty()
    });
    stop.store(true, Ordering::Relaxed);
    let (sa, sb) = (ta.join().unwrap(), tb.join().unwrap());
    assert_eq!((sa.placed_away, sa.adopted), (4, 0));
    assert_eq!((sb.placed_away, sb.adopted), (0, 4));
}

#[test]
fn advance_drops_whole_runs_and_trims_the_partial_one() {
    let mut r = vec![
        Bytes::from_static(b"abc"),
        Bytes::from_static(b"defg"),
        Bytes::from_static(b"h"),
    ];
    advance(&mut r, 5);
    assert_eq!(r, [Bytes::from_static(b"fg"), Bytes::from_static(b"h")]);
    advance(&mut r, 3);
    assert!(r.is_empty());
}

fn direct_msgs(sizes: &[usize], seed: u8) -> Vec<u8> {
    let mut w = Vec::new();
    for (i, &n) in sizes.iter().enumerate() {
        w.extend_from_slice(&(n as u64).to_le_bytes());
        w.extend_from_slice(&pattern(n, seed.wrapping_add(i as u8)));
    }
    w
}

fn start_direct(cfg: KCfg) -> Srv {
    let s = start(cfg, false);
    s.mock.0.lock().unwrap().direct = true;
    s
}

fn check_msgs(s: &Srv, conns: usize, sizes: &[usize], seeds: &[u8]) {
    let m = s.mock.0.lock().unwrap();
    assert_eq!(m.msgs.len(), conns * sizes.len());
    let mut per: HashMap<u64, Vec<&Got>> = HashMap::new();
    for x in &m.msgs {
        per.entry(x.0).or_default().push(x);
    }
    assert_eq!(per.len(), conns);
    for (_, v) in per {
        // messages of one connection arrive in order; every connection used its own seed
        let seed = (0..=255u8)
            .find(|sd| v[0].1 == pattern(sizes[0], *sd))
            .expect("known pattern");
        assert!(seeds.contains(&seed));
        for (i, x) in v.iter().enumerate() {
            assert!(
                x.1 == pattern(sizes[i], seed.wrapping_add(i as u8)),
                "msg {i} differs"
            );
            assert_eq!(x.2, crc::crc32c(!0, &x.1), "running crc of msg {i}");
        }
    }
}

fn secure_wire(sizes: &[usize]) -> Vec<u8> {
    let mut encoder = msgr2::Encoder::new(msgr2::Revision::V21);
    encoder
        .set_secure(
            &msgr2::ConnSecret::new(&[7; 64]).unwrap(),
            msgr2::Role::Client,
        )
        .unwrap();
    let mut wire = Vec::new();
    for (i, &size) in sizes.iter().enumerate() {
        encoder
            .encode_message(
                &[1; 41],
                &[2; 17],
                &[3; 7],
                &pattern(size, i as u8 + 11),
                &mut wire,
            )
            .unwrap();
    }
    wire
}

#[test]
#[ignore = "T4: local Linux secure-ring versus loan copy/CQE comparison, not NIC throughput"]
fn perf_secure_receive_ring_vs_loan() {
    for size in [1 << 20, 4 << 20] {
        for direct_min in [0, 64 << 10] {
            let frames = 8usize;
            let s = start(
                KCfg {
                    direct_min,
                    ..KCfg::default()
                },
                false,
            );
            s.mock.0.lock().unwrap().secure = true;
            let wire = secure_wire(&vec![size; frames]);
            let frame_len = wire.len() / frames;
            assert_eq!(frame_len * frames, wire.len());
            let mut c = client(s.ports[0]);
            let started = Instant::now();
            for (i, frame) in wire.chunks_exact(frame_len).enumerate() {
                c.write_all(&frame[..128]).unwrap();
                wait_until("known secure frame", || {
                    let m = s.mock.0.lock().unwrap();
                    if direct_min == 0 {
                        m.secure_armed
                    } else {
                        m.secure_takes as usize == i + 1
                    }
                });
                c.write_all(&frame[128..]).unwrap();
                wait_until("authenticated frame", || {
                    s.mock.0.lock().unwrap().msgs.len() == i + 1
                });
            }
            let elapsed = started.elapsed();
            let (copied, received_in_loan) = {
                let m = s.mock.0.lock().unwrap();
                for (i, msg) in m.msgs.iter().enumerate() {
                    assert_eq!(msg.1, pattern(size, i as u8 + 11));
                }
                (m.secure_feed_bytes, m.secure_loan_bytes)
            };
            let stats = s.stop();
            assert_eq!(copied + received_in_loan, wire.len() as u64);
            println!(
                "secure size={size} direct_min={direct_min} frames={frames} wire_bytes={} decoder_feed_copy_bytes={copied} loan_bytes={received_in_loan} rx_cqes={} wall_us={} (wall includes polling-client coordination)",
                wire.len(),
                stats.rx_cqes,
                elapsed.as_micros()
            );
        }
    }
}

#[test]
fn slow_direct_receive_reports_progress_but_silent_peer_still_times_out() {
    let wire = secure_wire(&[1 << 20]);
    let cfg = KCfg {
        direct_min: 64 << 10,
        ..KCfg::default()
    };
    let s = start(cfg.clone(), false);
    {
        let mut m = s.mock.0.lock().unwrap();
        m.secure = true;
        m.idle_timeout = Some(Duration::from_millis(500));
    }
    let mut c = client(s.ports[0]);
    c.write_all(&wire[..128]).unwrap();
    wait_until("slow secure loan armed", || {
        s.mock.0.lock().unwrap().secure_takes == 1
    });
    let mut at = 128;
    // Stay below one 256 KiB receive request for longer than the idle cap.
    for i in 0..64 {
        c.write_all(&wire[at..at + 512]).unwrap();
        at += 512;
        wait_until("partial receive progress or premature timeout", || {
            let m = s.mock.0.lock().unwrap();
            m.progress_calls > i || !m.idle_expired.is_empty()
        });
        assert!(s.mock.0.lock().unwrap().idle_expired.is_empty());
        assert!(s.mock.0.lock().unwrap().msgs.is_empty());
        std::thread::sleep(Duration::from_millis(10));
    }
    c.write_all(&wire[at..]).unwrap();
    wait_until("slow secure frame authenticated", || {
        s.mock.0.lock().unwrap().msgs.len() == 1
    });
    assert_eq!(s.mock.0.lock().unwrap().msgs[0].1, pattern(1 << 20, 11));
    s.stop();

    let silent = start(cfg, false);
    {
        let mut m = silent.mock.0.lock().unwrap();
        m.secure = true;
        m.idle_timeout = Some(Duration::from_millis(500));
    }
    let mut c = client(silent.ports[0]);
    c.write_all(&wire[..128]).unwrap();
    wait_until("silent loan armed", || {
        silent.mock.0.lock().unwrap().secure_takes == 1
    });
    wait_until("silent partial peer expires", || {
        !silent.mock.0.lock().unwrap().idle_expired.is_empty()
    });
    // An owner-requested close intentionally emits no on_closed callback.
    // Verify the timed-out socket itself reaches EOF and no frame was delivered.
    c.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut byte = [0];
    assert_eq!(c.read(&mut byte).unwrap(), 0);
    assert!(silent.mock.0.lock().unwrap().msgs.is_empty());
    silent.stop();
}

#[test]
fn secure_receive_loan_completes_during_pause_and_preserves_next_frame() {
    let s = start(
        KCfg {
            direct_min: 64 << 10,
            ..KCfg::default()
        },
        false,
    );
    s.mock.0.lock().unwrap().secure = true;
    let wire = secure_wire(&[1 << 20, 17]);
    let mut c = client(s.ports[0]);
    c.write_all(&wire[..128]).unwrap();
    wait_until("secure decoder loan armed", || {
        s.mock.0.lock().unwrap().secure_takes == 1
    });
    s.mock.0.lock().unwrap().paused = true;
    let writer = std::thread::spawn(move || {
        c.write_all(&wire[128..]).unwrap();
        c
    });
    // the lent buffer is filled although the OSD takes no input; the next frame waits in hold storage
    wait_until("lent secure segment completed while paused", || {
        s.mock.0.lock().unwrap().secure_puts == 1
    });
    std::thread::sleep(Duration::from_millis(20));
    assert!(s.mock.0.lock().unwrap().msgs.len() < 2);
    s.mock.0.lock().unwrap().paused = false;
    wait_until("secure frames authenticated", || {
        s.mock.0.lock().unwrap().msgs.len() == 2
    });
    let keep = writer.join().unwrap();
    {
        let m = s.mock.0.lock().unwrap();
        assert_eq!(m.secure_puts, 1);
        assert_eq!(m.msgs[0].1, pattern(1 << 20, 11));
        assert_eq!(m.msgs[1].1, pattern(17, 12));
    }
    drop(keep);
    s.stop();
}

#[test]
fn secure_receive_partial_eof_releases_loan_after_completion() {
    let s = start(
        KCfg {
            direct_min: 64 << 10,
            ..KCfg::default()
        },
        false,
    );
    s.mock.0.lock().unwrap().secure = true;
    let wire = secure_wire(&[1 << 20]);
    let mut c = client(s.ports[0]);
    c.write_all(&wire[..128]).unwrap();
    wait_until("secure decoder loan armed", || {
        s.mock.0.lock().unwrap().secure_takes == 1
    });
    c.write_all(&wire[128..100_000]).unwrap();
    drop(c);
    wait_until("partial secure close", || {
        s.mock.0.lock().unwrap().closed.len() == 1
    });
    assert_eq!(s.mock.0.lock().unwrap().secure_puts, 0);
    assert!(s.mock.0.lock().unwrap().msgs.is_empty());
    let mut c = client(s.ports[0]);
    c.write_all(&wire).unwrap();
    wait_until("next secure connection healthy", || {
        s.mock.0.lock().unwrap().msgs.len() == 1
    });
    assert_eq!(s.mock.0.lock().unwrap().msgs[0].1, pattern(1 << 20, 11));
    s.stop();
}

#[test]
fn direct_receive_delivers_big_segments_in_place() {
    let cfg = KCfg {
        direct_min: 64 << 10,
        ..KCfg::default()
    };
    let s = start_direct(cfg);
    let sizes = [1 << 20, 5 << 20, 200_000, 64, 3 << 20, 0, 70_000];
    let w = direct_msgs(&sizes, 11);
    let mut c = client(s.ports[0]);
    c.write_all(&w[..8]).unwrap();
    wait_until("direct receive armed", || {
        s.mock.0.lock().unwrap().direct_takes == 1
    });
    let mut cw = c.try_clone().unwrap();
    let t = std::thread::spawn(move || {
        // odd-sized writes so message boundaries fall inside socket reads
        for ch in w[8..].chunks(300_017) {
            cw.write_all(ch).unwrap();
        }
    });
    wait_until("all messages", || {
        s.mock.0.lock().unwrap().msgs.len() == sizes.len()
    });
    t.join().unwrap();
    check_msgs(&s, 1, &sizes, &[11]);
    let puts = s.mock.0.lock().unwrap().direct_puts;
    assert!(
        puts >= 1,
        "big segments must have gone the direct way (puts={puts})"
    );
    s.stop();
}

#[test]
fn direct_receive_off_is_the_ring_path() {
    let cfg = KCfg {
        direct_min: 0,
        ..KCfg::default()
    };
    let s = start_direct(cfg);
    let sizes = [2 << 20, 100_000];
    let mut c = client(s.ports[0]);
    c.write_all(&direct_msgs(&sizes, 3)).unwrap();
    wait_until("msgs", || s.mock.0.lock().unwrap().msgs.len() == 2);
    check_msgs(&s, 1, &sizes, &[3]);
    assert_eq!(s.mock.0.lock().unwrap().direct_puts, 0);
    s.stop();
}

#[test]
fn direct_receive_many_connections() {
    let cfg = KCfg {
        direct_min: 64 << 10,
        ..KCfg::default()
    };
    let s = start_direct(cfg);
    let port = s.ports[0];
    let sizes = [800_000usize, 300_000, 1_500_000];
    // Publish the first frame header, then wait for the direct receives to be armed.
    // Sending every body immediately can let multishot recv finish all frames before cancellation.
    let mut clients = Vec::new();
    for _ in 0..32 {
        let mut c = client(port);
        c.write_all(&(sizes[0] as u64).to_le_bytes()).unwrap();
        clients.push(c);
    }
    wait_until("32 direct receives armed", || {
        s.mock.0.lock().unwrap().direct_takes == 32
    });
    let th: Vec<_> = clients
        .into_iter()
        .enumerate()
        .map(|(i, mut c)| {
            std::thread::spawn(move || {
                c.write_all(&direct_msgs(&sizes, (i as u8).wrapping_mul(7))[8..])
                    .unwrap();
                c
            })
        })
        .collect();
    let keep: Vec<TcpStream> = th.into_iter().map(|t| t.join().unwrap()).collect();
    wait_until("all", || {
        s.mock.0.lock().unwrap().msgs.len() == 32 * sizes.len()
    });
    let seeds: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(7)).collect();
    check_msgs(&s, 32, &sizes, &seeds);
    assert!(
        s.mock.0.lock().unwrap().direct_puts > 0,
        "no segment went the direct way"
    );
    drop(keep);
    s.stop();
}

#[test]
fn peer_closing_in_the_middle_of_a_direct_receive_is_clean() {
    let cfg = KCfg {
        direct_min: 64 << 10,
        ..KCfg::default()
    };
    let s = start_direct(cfg);
    for cut in [100_000usize, 700_000, 2_000_000] {
        let mut c = client(s.ports[0]);
        let w = direct_msgs(&[3 << 20], 5);
        c.write_all(&w[..cut]).unwrap();
        drop(c); // FIN in the middle of the segment
    }
    wait_until("3 closes", || s.mock.0.lock().unwrap().closed.len() == 3);
    // the core is still healthy: a fresh connection delivers a full message
    let mut c = client(s.ports[0]);
    c.write_all(&direct_msgs(&[1 << 20], 9)).unwrap();
    wait_until("msg", || s.mock.0.lock().unwrap().msgs.len() == 1);
    check_msgs(&s, 1, &[1 << 20], &[9]);
    s.stop();
}

#[test]
fn chunked_sends_deliver_identical_bytes() {
    let cfg = KCfg {
        send_chunk: 100_000,
        ..KCfg::default()
    };
    let s = start(cfg, true);
    for (i, n) in [1usize, 99_999, 100_001, 5 << 20].into_iter().enumerate() {
        echo_roundtrip(s.ports[0], pattern(n, 3 + i as u8));
    }
    s.stop();
}

/// Peer steering: a connection from a source port `p` with `p % N == k` reaches the cluster listener of core `k`
/// (kernel reuseport group index), also when the SYN carries IP options (IHL > 5), and `pick_src_port` finds such
/// ports for a core count that does not divide the range start (regression: 6 cores picked `p % 6 == k + 2`).
#[test]
fn peer_source_port_selects_the_cluster_listener_of_the_core() {
    const N: usize = 6;
    let opts = ListenOpts {
        port_steer: true,
        sockbuf: 0,
    };
    let (ports, fds) = bind_free_with(N, &Steer::Hash, 128, &opts);
    for l in &fds {
        let fl = unsafe { libc::fcntl(l[1][0].as_raw_fd(), libc::F_GETFL) };
        unsafe { libc::fcntl(l[1][0].as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK) };
    }
    let sp = listen::SrcPorts::from_proc();
    let mut rnd = 0x1234_5678_9abc_def1u64;
    let mut keep = Vec::new();
    for round in 0..4 {
        for k in 0..N {
            let s =
                unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            assert!(s >= 0);
            if round >= 2 {
                // 4 option bytes (NOP NOP NOP EOL): IHL 6, the port sits at network header + 24
                let o = [1u8, 1, 1, 0];
                let r = unsafe {
                    libc::setsockopt(s, libc::IPPROTO_IP, libc::IP_OPTIONS, o.as_ptr().cast(), 4)
                };
                assert_eq!(r, 0, "IP_OPTIONS");
            }
            assert!(listen::pick_src_port(
                s,
                std::net::Ipv4Addr::LOCALHOST,
                &sp,
                N as u32,
                k as u32,
                &mut rnd
            ));
            let mut la: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut ll = size_of::<libc::sockaddr_in>() as libc::socklen_t;
            unsafe { libc::getsockname(s, (&raw mut la).cast(), &raw mut ll) };
            assert_eq!(
                usize::from(u16::from_be(la.sin_port)) % N,
                k,
                "picked port residue"
            );
            let (sa, len) =
                listen::sockaddr(&SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[1]));
            let r = unsafe { libc::connect(s, (&raw const sa).cast(), len) };
            assert_eq!(r, 0, "connect round {round} core {k}");
            keep.push(s);
            std::thread::sleep(Duration::from_millis(20));
            let mut got = Vec::new();
            for (c, l) in fds.iter().enumerate() {
                let a = unsafe {
                    libc::accept(
                        l[1][0].as_raw_fd(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if a >= 0 {
                    got.push(c);
                    unsafe { libc::close(a) };
                }
            }
            assert_eq!(got, vec![k], "round {round}: connection for core {k}");
        }
    }
    for s in keep {
        unsafe { libc::close(s) };
    }
}

#[test]
fn src_ports_follow_the_kernel_range_and_skip_reserved_ports() {
    let sp = listen::SrcPorts::parse("40000\t40011\n", "40000-40005,40010\n");
    let mut rnd = 7u64;
    let mut seen = BTreeSet::new();
    for _ in 0..200 {
        let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if listen::pick_src_port(s, std::net::Ipv4Addr::LOCALHOST, &sp, 3, 1, &mut rnd) {
            let mut la: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut ll = size_of::<libc::sockaddr_in>() as libc::socklen_t;
            unsafe { libc::getsockname(s, (&raw mut la).cast(), &raw mut ll) };
            seen.insert(u16::from_be(la.sin_port));
        }
        unsafe { libc::close(s) };
    }
    // 40000..=40011 with p % 3 == 1: 40003 (reserved), 40006, 40009; never outside the range or reserved
    assert!(
        !seen.is_empty() && seen.iter().all(|p| [40006, 40009].contains(p)),
        "{seen:?}"
    );
    // garbage / empty: kernel defaults; nothing usable: no bind
    let d = listen::SrcPorts::parse("", "");
    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(listen::pick_src_port(
        s,
        std::net::Ipv4Addr::LOCALHOST,
        &d,
        8,
        3,
        &mut rnd
    ));
    unsafe { libc::close(s) };
    let none = listen::SrcPorts::parse("40000 40001", "40000-40001");
    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(!listen::pick_src_port(
        s,
        std::net::Ipv4Addr::LOCALHOST,
        &none,
        2,
        0,
        &mut rnd
    ));
    assert!(
        !listen::pick_src_port(s, std::net::Ipv4Addr::LOCALHOST, &d, 1, 0, &mut rnd),
        "one core: no binding"
    );
    unsafe { libc::close(s) };
}

/// Dial towards a kernel-tier peer: the source port selects core `rem` on the peer (port class), no relay hop.
#[test]
fn dial_ports_land_on_the_peer_core_by_port_class() {
    let lo = std::net::Ipv4Addr::LOCALHOST;
    let mut rnd = 11u64;
    let bound = |s: i32| {
        let mut la: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut ll = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        unsafe { libc::getsockname(s, (&raw mut la).cast(), &raw mut ll) };
        u16::from_be(la.sin_port)
    };
    let sp = listen::SrcPorts::parse("40000 44095", "");
    for n in [2u32, 4, 6, 8] {
        for rem in 0..n {
            let s =
                unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            assert!(listen::pick_src_port(s, lo, &sp, n, rem, &mut rnd));
            let p = bound(s);
            unsafe { libc::close(s) };
            assert_eq!(u32::from(p) % n, rem, "n {n}: port class");
        }
    }
}

/// Wake: a core with a wake handle really sleeps in its ring (the eventfd read is parked, not completed with EAGAIN in a
/// loop), a poke from another thread ends the sleep early, and `wait_if` skips the sleep when the re-check sees work. The
/// result tells how the sleep ended; a skipped sleep returns `None`, also right after a timed-out one (a stale timeout
/// booked a skipped sleep as a full one: wake-latency and timeout counters, inventory row 1 of
/// doc/perf/sleep-register-20261101.md). Without a wake handle the re-check runs too.
#[test]
fn wake_poke_ends_the_ring_sleep() {
    let (_, fds) = bind_free(1, &Steer::Hash, 16);
    let mut n = KNet::new(KCfg::default(), fds.into_iter().next().unwrap()).expect("ring");
    let t = Instant::now();
    assert_eq!(n.wait_if(Duration::from_secs(5), || false), None);
    assert!(
        t.elapsed() < Duration::from_secs(1),
        "busy re-check without a wake handle must skip the sleep"
    );
    let w = crate::wake::Wake::new().unwrap();
    n.set_wake(w.clone());
    for _ in 0..3 {
        let t = Instant::now();
        let end = n.wait_if(Duration::from_millis(100), || true);
        assert!(
            t.elapsed() >= Duration::from_millis(80),
            "slept {:?}",
            t.elapsed()
        );
        assert_eq!(
            end,
            Some(Waited {
                timed_out: true,
                poke_ns: None
            })
        );
        n.poll(&mut Shared::default(), Duration::ZERO);
    }
    let t = Instant::now();
    assert_eq!(
        n.wait_if(Duration::from_secs(5), || false),
        None,
        "a skipped sleep after a timed-out one is no sleep"
    );
    assert!(
        t.elapsed() < Duration::from_secs(1),
        "busy re-check must skip the sleep"
    );
    let w2 = w.clone();
    let h = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        w2.poke();
    });
    let t = Instant::now();
    let end = n.wait_if(Duration::from_secs(5), || true);
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "poke did not wake: {:?}",
        t.elapsed()
    );
    assert!(
        matches!(
            end,
            Some(Waited {
                timed_out: false,
                poke_ns: Some(_)
            })
        ),
        "{end:?}"
    );
    h.join().unwrap();
    n.poll(&mut Shared::default(), Duration::ZERO);
    let t = Instant::now();
    assert_eq!(n.wait_if(Duration::from_secs(5), || false), None);
    assert!(
        t.elapsed() < Duration::from_secs(1),
        "busy re-check must skip the sleep"
    );
}

/// A wake source above rt ends the owner's sleep through a completion of its own ring: a registered slot ends the
/// sleep, is one-shot (the sleep after it fired is not ended by a stale poll), is re-armed by that next sleep, and is
/// gone after `clear_wake_slot`. Nothing else about the transport is driven here: the count of sleeps a source ends is
/// what the front end depends on, not a duration.
#[test]
fn wake_slot_readiness_ends_the_ring_sleep() {
    let (_, fds) = bind_free(1, &Steer::Hash, 16);
    let mut n = KNet::new(KCfg::default(), fds.into_iter().next().unwrap()).expect("ring");
    let mut d = Shared::default();
    let mut pipe = [0; 2];
    // SAFETY: pipe2 fills the two-entry array with fresh descriptors.
    assert_eq!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    let (rx, tx) = (pipe[0], pipe[1]);
    let write = move || {
        // SAFETY: the write end of our pipe, one byte that nobody reads away before the test drains it.
        assert_eq!(
            unsafe { libc::write(tx, b"x".as_ptr().cast(), 1) },
            1,
            "pipe write"
        );
    };
    // Without a registered source the slot kind cannot end a sleep.
    let t = Instant::now();
    let end = n.wait_if(Duration::from_millis(50), || true);
    assert!(
        t.elapsed() >= Duration::from_millis(40),
        "slept {:?}",
        t.elapsed()
    );
    assert_eq!(
        end.map(|e| e.timed_out),
        Some(true),
        "an empty slot set leaves the sleep to its timeout"
    );
    n.poll(&mut d, Duration::ZERO);
    n.set_wake_slot(WakeSlot::Client, rx, libc::POLLIN, 0);
    // Two rounds: the second proves the fired slot was re-armed by the sleep before it (a one-shot that is not
    // re-armed would run into the timeout).
    for round in 0..2 {
        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            write();
        });
        let t = Instant::now();
        let end = n.wait_if(Duration::from_secs(5), || true);
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "round {round}: slot readiness did not end the sleep, slept {:?}",
            t.elapsed()
        );
        assert_eq!(
            end.map(|e| e.timed_out),
            Some(false),
            "round {round}: the readiness is the completion that ended the sleep"
        );
        h.join().unwrap();
        n.poll(&mut d, Duration::ZERO);
        assert!(
            !n.wake_slots[WakeSlot::Client.index()].armed,
            "round {round}: the fired slot is one-shot until the next sleep"
        );
        let mut byte = [0u8; 1];
        // SAFETY: the read end of our pipe still holds the byte of this round.
        assert_eq!(
            unsafe { libc::read(rx, byte.as_mut_ptr().cast(), 1) },
            1,
            "round {round}: the byte of this round"
        );
    }
    n.clear_wake_slot(WakeSlot::Client);
    let h = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        write();
    });
    let t = Instant::now();
    let end = n.wait_if(Duration::from_millis(80), || true);
    assert!(
        t.elapsed() >= Duration::from_millis(70),
        "a cleared slot must not end the sleep, slept {:?}",
        t.elapsed()
    );
    assert_eq!(end.map(|e| e.timed_out), Some(true));
    h.join().unwrap();
    // SAFETY: descriptors this test created and nothing else uses.
    unsafe {
        libc::close(rx);
        libc::close(tx);
    }
}

/// A fresh pipe: the read end (a wake source that reports its hangup once its writer is gone) and its writer.
fn wake_pipe() -> [RawFd; 2] {
    let mut fds = [0; 2];
    // SAFETY: pipe2 fills the two-entry array with fresh close-on-exec descriptors.
    assert_eq!(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "wake pipe"
    );
    fds
}

/// Live polls of the wake slot `i`, counted: each `AsyncCancel` on the slot's armed generation either terminates one
/// poll the kernel still holds for it (result 0, one reference on its source) or finds none (`-ENOENT`).
fn live_wake_polls(n: &mut KNet, i: usize) -> usize {
    const MARK: u64 = u64::MAX;
    let mut live = 0;
    loop {
        let u = ud(K_WAKE, i as u32, n.wake_slots[i].generation);
        n.push(opcode::AsyncCancel::new(u).build().user_data(MARK));
        let until = Instant::now() + Duration::from_secs(5);
        let res = loop {
            n.ring.submit_and_wait(1).expect("cancel probe");
            if let Some(hit) = n.ring.completion().find(|e| e.user_data() == MARK) {
                break hit.result();
            }
            assert!(
                Instant::now() < until,
                "WARNING TIMEOUT cancel probe exceeded 5s (wake slot {i})"
            );
        };
        if res == 0 {
            live += 1;
        } else if res == -libc::ENOENT {
            return live;
        } else {
            panic!("cancel of wake slot {i} answered {res}");
        }
    }
}

/// Replacing an armed wake slot's source must keep exactly one live poll for the slot and no poll for a source that is
/// gone: the cancel of the replaced one names the generation it was armed under, so its completion leaves the poll that
/// took its place armed. Reproduced by 1000 replacements, each on a fresh source whose predecessor is closed after its
/// cancel completed - a poll left over from a closed source reports that hangup to the owner and holds its reference.
#[test]
fn replacing_an_armed_wake_slot_keeps_one_live_poll() {
    const REPLACEMENTS: usize = 1000;
    let (_, fds) = bind_free(1, &Steer::Hash, 16);
    let mut n = KNet::new(KCfg::default(), fds.into_iter().next().unwrap()).expect("ring");
    let mut d = Shared::default();
    let slot = WakeSlot::Client.index();
    let mut previous: Option<[RawFd; 2]> = None;
    for round in 0..REPLACEMENTS {
        let source = wake_pipe();
        n.set_wake_slot(WakeSlot::Client, source[0], libc::POLLIN, round as u64);
        n.arm_slots();
        n.submit();
        // The replaced poll's cancel completes here; its successor stays armed (the same completion tag would disarm
        // it and every later sleep would arm one more poll for this slot).
        n.poll(&mut d, Duration::ZERO);
        assert!(
            n.wake_slots[slot].armed,
            "round {round}: the completion of the replaced poll disarmed its successor"
        );
        if let Some(old) = previous.replace(source) {
            // SAFETY: the source of an earlier round whose poll was cancelled above.
            unsafe {
                libc::close(old[0]);
                libc::close(old[1]);
            }
        }
    }
    assert_eq!(
        live_wake_polls(&mut n, slot),
        1,
        "the slot holds one live poll for its current source, not an orphan of a replaced one"
    );
    let source = previous.expect("one source is left");
    // SAFETY: the source of the last round and the ring of this test.
    unsafe {
        libc::close(source[0]);
        libc::close(source[1]);
    }
}

/// The window between arming a wake slot and the owner's enter is closed: readiness that arrives while the one-shot
/// poll waits on the submission queue still ends the sleep, through that completion, and arms no second poll. The
/// ordering is forced, not timed: the source is written after the poll was armed and before the enter.
#[test]
fn readiness_between_the_rearm_and_the_enter_ends_the_sleep() {
    let (_, fds) = bind_free(1, &Steer::Hash, 16);
    let mut n = KNet::new(KCfg::default(), fds.into_iter().next().unwrap()).expect("ring");
    let mut d = Shared::default();
    let slot = WakeSlot::Client.index();
    let [rx, tx] = wake_pipe();
    n.set_wake_slot(WakeSlot::Client, rx, libc::POLLIN, 0);
    // The rearm as [`KNet::wait_if`] runs it, up to the enter: the one-shot poll is on the submission queue.
    n.arm_slots();
    n.flush();
    // SAFETY: the write end of our pipe, one byte that the test drains below.
    assert_eq!(
        unsafe { libc::write(tx, b"x".as_ptr().cast(), 1) },
        1,
        "the wake arrives between the rearm and the enter"
    );
    let end = n.wait_if(Duration::from_secs(5), || true);
    assert_eq!(
        end.map(|e| e.timed_out),
        Some(false),
        "readiness that arrived between the rearm and the enter ended the sleep"
    );
    n.poll(&mut d, Duration::ZERO);
    assert!(
        !n.wake_slots[slot].armed,
        "the wake was the armed poll's own completion"
    );
    let mut byte = [0u8; 1];
    // SAFETY: the read end of our pipe still holds the byte written above.
    assert_eq!(unsafe { libc::read(rx, byte.as_mut_ptr().cast(), 1) }, 1);
    // A second poll armed for the same readiness would end this sleep; the slot is re-armed by it and stays silent.
    let end = n.wait_if(Duration::from_millis(80), || true);
    assert_eq!(
        end.map(|e| e.timed_out),
        Some(true),
        "the wake armed exactly one poll: the sleep after it is not ended by a leftover"
    );
    // SAFETY: descriptors this test created and nothing else uses.
    unsafe {
        libc::close(rx);
        libc::close(tx);
    }
}

/// A successor source that takes over its predecessor's descriptor number is a new slot source: the kernel reuses
/// numbers, so the registration names the object behind the fd (its id). The armed one-shot of the retired predecessor
/// must not stand in for the successor: the successor's own readiness is the completion that ends the sleep (counted,
/// not timed). The peer table shows this: a timed-out peer is retired and the next connection the kernel accepts can
/// carry the descriptor number it freed.
#[test]
fn a_successor_source_on_the_same_descriptor_number_ends_the_sleep() {
    let (_, fds) = bind_free(1, &Steer::Hash, 16);
    let mut n = KNet::new(KCfg::default(), fds.into_iter().next().unwrap()).expect("ring");
    let mut d = Shared::default();
    let slot = WakeSlot::Client.index();
    // Predecessor: a pipe whose writer stays open, so it reports neither readiness nor hangup.
    let [rx, tx] = wake_pipe();
    n.set_wake_slot(WakeSlot::Client, rx, libc::POLLIN, 1);
    let end = n.wait_if(Duration::from_millis(50), || true);
    assert_eq!(
        end.map(|e| e.timed_out),
        Some(true),
        "an idle predecessor ends no sleep"
    );
    assert!(
        n.wake_slots[slot].armed,
        "the sleep armed the predecessor's one-shot"
    );
    // The predecessor is retired and its successor takes exactly its descriptor number (`dup2` names the number, so
    // the cell does not depend on the allocator): the same (fd, events) now means another open file. The number is
    // replaced atomically by `dup2` (no close first, so no other thread of this process can take it in between).
    // SAFETY: the read end of the predecessor is ours (its armed poll holds the file, not the number) and the
    // successor's read end replaces that number atomically.
    let [srx, successor] = wake_pipe();
    let taken = unsafe {
        let taken = libc::dup2(srx, rx);
        libc::close(srx);
        taken
    };
    assert_eq!(taken, rx, "successor took the predecessor's number");
    n.set_wake_slot(WakeSlot::Client, rx, libc::POLLIN, 2);
    // The successor's readiness is there before the sleep: its poll is the completion that must end it.
    // SAFETY: the write end of the successor's pipe, one byte that nobody has to read (the descriptors are closed at
    // the end of the cell).
    assert_eq!(
        unsafe { libc::write(successor, b"x".as_ptr().cast(), 1) },
        1,
        "successor readiness"
    );
    let end = n.wait_if(Duration::from_millis(80), || true);
    assert_eq!(
        end.map(|e| e.timed_out),
        Some(false),
        "the successor's readiness did not end the sleep: the armed poll still waits on the retired predecessor"
    );
    n.poll(&mut d, Duration::ZERO);
    assert!(
        !n.wake_slots[slot].armed,
        "the successor's one-shot fired, not one of its predecessor"
    );
    // SAFETY: descriptors this test created and nothing else uses.
    unsafe {
        libc::close(rx);
        libc::close(tx);
        libc::close(successor);
    }
}

/// The RDMA control wake is the core's own (no mesh wake installed: `has_wake` stays false, like single-core mode and
/// `--knet-wake off`): a core that announced its sleep (`rdma_sleep_check`) is woken by a poke of a control thread at once, the
/// read is re-armed for the next sleep, and an awake core is not poked (no syscall) and sleeps its full cap.
#[cfg(feature = "rdma")]
#[test]
fn rdma_control_reply_wakes_a_sleeping_core() {
    let (_, fds) = bind_free(1, &Steer::Hash, 16);
    let mut n = KNet::new(KCfg::default(), fds.into_iter().next().unwrap()).expect("ring");
    let w = crate::wake::Wake::new().unwrap();
    n.set_rdma(KRdma::wake_only(w.clone()));
    assert!(!n.has_wake(), "no mesh wake: the control wake stands alone");
    let mut d = Shared::default();
    // awake: a poke is free and does not end the sleep of a core that did not announce it
    w.poke();
    let t = Instant::now();
    n.wait(Duration::from_millis(100));
    assert!(
        t.elapsed() >= Duration::from_millis(80),
        "{:?}",
        t.elapsed()
    );
    // sleeping, twice (the second proves the read was re-armed): the poke ends the sleep long before the cap
    for _ in 0..2 {
        assert!(
            !n.rdma_sleep_check(&mut d, Duration::ZERO),
            "no work to find"
        );
        let w2 = w.clone();
        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            w2.poke();
        });
        let t = Instant::now();
        n.wait(Duration::from_secs(5));
        assert!(
            t.elapsed() < Duration::from_secs(2),
            "control reply did not wake the core: {:?}",
            t.elapsed()
        );
        h.join().unwrap();
        n.poll(&mut d, Duration::ZERO); // consumes the wake, the core is awake again
    }
}

/// The close fence timeout is loud and names the limit and the connection.
#[cfg(feature = "rdma")]
#[test]
fn rdma_close_fence_timeout_message() {
    assert_eq!(
        krdma::fence_timeout(Duration::from_secs(5), 0x2a),
        "WARNING TIMEOUT rdma close fence exceeded 5s (conn 0x2a)"
    );
}

/// A connection whose peer is an address of this host is never a candidate for the RDMA upgrade (its QP pair would loop
/// through the NIC, doc/perf/rdma-size3-20261021.md); the same connection with a remote peer is.
#[cfg(feature = "rdma")]
#[test]
fn rdma_upgrade_skips_a_same_host_peer() {
    use std::os::fd::IntoRawFd;
    let (_, fds) = bind_free(1, &Steer::Hash, 16);
    let mut n = KNet::new(KCfg::default(), fds.into_iter().next().unwrap()).expect("ring");
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let _client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (server, _) = l.accept().unwrap();
    let fd = server.into_raw_fd();
    let slot = n.add_conn(fd, 9, false);
    assert!(peer_is_local(fd), "a loopback peer is a same-host peer");
    assert_eq!(n.rdma_candidate(9), None);
    n.slots[slot as usize].as_mut().unwrap().local_peer = Some(false);
    assert_eq!(n.rdma_candidate(9), Some(slot));
}

/// Pin the calling thread to the CPU it runs on (threads it spawns inherit this). Loopback receive softirq runs on the
/// sender CPU, so with everything on one CPU every segment passes the spread co-location check.
fn pin_this_thread_to_its_cpu() {
    let cpu = listen::this_cpu().expect("sched_getcpu");
    // SAFETY: plain affinity call on this thread with a stack cpu set.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        assert_eq!(
            libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set),
            0
        );
    }
}

/// `n` cores sharing one mock OSD, joined in the receive-spread mesh (adr 0053 am. 3) with wake handles; cores sleep in
/// their ring when idle (`wait`), so job and done hand-offs must poke them. Everything runs on one CPU (see
/// `pin_this_thread_to_its_cpu`).
fn start_spread(
    n: usize,
    cfg: KCfg,
) -> (Shared, [u16; 4], Arc<AtomicBool>, Vec<JoinHandle<KStats>>) {
    let mock = Shared::default();
    mock.0.lock().unwrap().direct = true;
    let (ports, stop, th) = start_spread_with(vec![mock.clone(); n], cfg);
    (mock, ports, stop, th)
}

/// `start_spread` with one mock per core (`mocks[i]` drives core i). Echo tests need their own mock per core: a core
/// drops the output of a connection id it does not own (`flush_one`), so a shared echo mock loses bytes.
fn start_spread_with(
    mocks: Vec<Shared>,
    cfg: KCfg,
) -> ([u16; 4], Arc<AtomicBool>, Vec<JoinHandle<KStats>>) {
    let n = mocks.len();
    pin_this_thread_to_its_cpu();
    let (ports, fds) = bind_free(n, &Steer::Hash, 128);
    let stop = Arc::new(AtomicBool::new(false));
    let wakes: Arc<[Arc<crate::wake::Wake>]> =
        (0..n).map(|_| crate::wake::Wake::new().unwrap()).collect();
    let th = fds
        .into_iter()
        .zip(spread_mesh(n, Some(wakes.clone())))
        .zip(mocks)
        .enumerate()
        .map(|(i, ((f, sp), mock))| {
            let (cfg, stop, w) = (cfg.clone(), stop.clone(), wakes[i].clone());
            std::thread::spawn(move || {
                let mut net = KNet::new(cfg, f).expect("ring");
                net.set_wake(w);
                net.set_spread(sp);
                let mut d = mock;
                let t0 = Instant::now();
                while !stop.load(Ordering::Relaxed) {
                    let now = t0.elapsed();
                    let work = net.poll(&mut d, now);
                    net.pump_io(&mut d, now);
                    net.flush_out(&mut d);
                    net.submit();
                    if !work {
                        net.wait(Duration::from_millis(20));
                    }
                }
                net.stats
            })
        })
        .collect();
    (ports, stop, th)
}

/// `n` spread cores, each with its own echo mock.
fn start_spread_echo(
    n: usize,
) -> (
    Vec<Shared>,
    [u16; 4],
    Arc<AtomicBool>,
    Vec<JoinHandle<KStats>>,
) {
    let mocks: Vec<Shared> = (0..n).map(|_| Shared::default()).collect();
    for m in &mocks {
        m.0.lock().unwrap().echo = true;
    }
    let (ports, stop, th) = start_spread_with(mocks.clone(), KCfg::default());
    (mocks, ports, stop, th)
}

fn spread_cfg() -> KCfg {
    KCfg {
        direct_min: 64 << 10,
        spread_min: 64 << 10,
        ..KCfg::default()
    }
}

/// Big segments of many connections are received by helper cores: every message arrives complete, in order per
/// connection, with the right running crc; jobs went out and were served on other cores.
#[test]
fn spread_receive_delivers_segments_received_by_helper_cores() {
    for bigshot in [0, 8] {
        let cfg = KCfg {
            bigshot,
            ..spread_cfg()
        };
        let (mock, ports, stop, th) = start_spread(3, cfg);
        let sizes = [1 << 20, 5 << 20, 200_000, 64, 3 << 20, 0, 70_001];
        let mut clients = Vec::new();
        for _ in 0..8 {
            let mut c = client(ports[0]);
            c.write_all(&(sizes[0] as u64).to_le_bytes()).unwrap();
            clients.push(c);
        }
        wait_until("8 direct receives armed", || {
            mock.0.lock().unwrap().direct_takes == 8
        });
        let w: Vec<_> = clients
            .into_iter()
            .enumerate()
            .map(|(i, mut c)| {
                std::thread::spawn(move || {
                    // odd-sized writes so message boundaries fall inside socket reads
                    for ch in direct_msgs(&sizes, (i as u8).wrapping_mul(5))[8..].chunks(300_017) {
                        c.write_all(ch).unwrap();
                    }
                    c
                })
            })
            .collect();
        let keep: Vec<TcpStream> = w.into_iter().map(|t| t.join().unwrap()).collect();
        wait_until("all messages", || {
            mock.0.lock().unwrap().msgs.len() == 8 * sizes.len()
        });
        let srv = Srv {
            mock,
            ports,
            stop: stop.clone(),
            th: None,
        };
        let seeds: Vec<u8> = (0..8u8).map(|i| i.wrapping_mul(5)).collect();
        check_msgs(&srv, 8, &sizes, &seeds);
        drop(keep);
        stop.store(true, Ordering::Relaxed);
        let st: Vec<KStats> = th.into_iter().map(|t| t.join().unwrap()).collect();
        let jobs: u64 = st.iter().map(|s| s.spread_jobs).sum();
        let served: u64 = st.iter().map(|s| s.spread_served).sum();
        assert!(jobs > 0, "no segment rest was spread ({st:?})");
        assert_eq!(jobs, served, "every job ran on a helper");
        assert!(st.iter().map(|s| s.spread_bytes).sum::<u64>() > 0);
        if bigshot > 0 {
            assert!(st.iter().map(|s| s.bigshots).sum::<u64>() > 0, "{st:?}");
        }
    }
}

/// A peer that closes in the middle of a segment being received by a helper: the job comes back failed, the
/// connection is reported closed once, the fd is released, and the cores keep working.
#[test]
fn spread_receive_peer_close_mid_segment_is_clean() {
    let (mock, ports, stop, th) = start_spread(2, spread_cfg());
    for (k, cut) in [100_000usize, 700_000, 2_000_000].into_iter().enumerate() {
        let mut c = client(ports[0]);
        let w = direct_msgs(&[3 << 20], 5);
        c.write_all(&w[..8]).unwrap();
        wait_until("direct receive armed", || {
            mock.0.lock().unwrap().direct_takes == k as u64 + 1
        });
        c.write_all(&w[8..cut]).unwrap();
        std::thread::sleep(Duration::from_millis(30)); // the job is on the helper
        drop(c); // FIN in the middle of the segment
    }
    wait_until("3 closes", || mock.0.lock().unwrap().closed.len() == 3);
    let mut c = client(ports[0]);
    c.write_all(&direct_msgs(&[2 << 20], 9)).unwrap();
    wait_until("msg", || mock.0.lock().unwrap().msgs.len() == 1);
    let srv = Srv {
        mock: mock.clone(),
        ports,
        stop: stop.clone(),
        th: None,
    };
    check_msgs(&srv, 1, &[2 << 20], &[9]);
    assert_eq!(
        mock.0.lock().unwrap().closed.len(),
        3,
        "each close reported once"
    );
    drop(c);
    stop.store(true, Ordering::Relaxed);
    let st: Vec<KStats> = th.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(st.iter().map(|s| s.spread_jobs).sum::<u64>() >= 3, "{st:?}");
}

/// The OSD closes a connection while a helper is receiving its segment: the helper's receive ends (shutdown), the job
/// comes back, the slot is freed only then (no fd reuse under a live receive).
#[test]
fn spread_receive_osd_close_while_the_job_is_out() {
    let (mock, ports, stop, th) = start_spread(2, spread_cfg());
    let mut c = client(ports[0]);
    let w = direct_msgs(&[4 << 20], 7);
    c.write_all(&w[..300_000]).unwrap();
    wait_until("direct", || mock.0.lock().unwrap().direct_takes == 1);
    std::thread::sleep(Duration::from_millis(50));
    let id = mock.0.lock().unwrap().accepted[0].0;
    mock.0
        .lock()
        .unwrap()
        .io
        .push_back(IoCmd::Close { conn: id });
    // the client sees the close (EOF / reset) even though a helper holds a receive on the socket
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut b = [0u8; 16];
    let r = c.read(&mut b);
    assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
    let mut c2 = client(ports[0]);
    c2.write_all(&direct_msgs(&[1 << 20], 3)).unwrap();
    wait_until("msg", || mock.0.lock().unwrap().msgs.len() == 1);
    stop.store(true, Ordering::Relaxed);
    let st: Vec<KStats> = th.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(st.iter().map(|s| s.spread_jobs).sum::<u64>() >= 1, "{st:?}");
}

/// The connection's core stops while a helper still receives its segment (cores exit one by one): its drop leaves the
/// lent socket open, so the helper's next pieces read that socket, never a descriptor number reused meanwhile. Before,
/// the drop closed it: the helper's next receive failed (EBADF, or read a foreign socket) and the peer got a reset.
#[test]
fn spread_owner_drop_keeps_the_lent_socket_open() {
    use std::os::fd::IntoRawFd;
    pin_this_thread_to_its_cpu();
    let (_, fds) = bind_free(2, &Steer::Hash, 128);
    let mut fds = fds.into_iter();
    let mut sp = spread_mesh(2, None).into_iter();
    let mut owner = KNet::new(spread_cfg(), fds.next().unwrap()).unwrap();
    owner.set_spread(sp.next().unwrap());
    let mut helper = KNet::new(spread_cfg(), fds.next().unwrap()).unwrap();
    helper.set_spread(sp.next().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut c = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let slot = owner.add_conn(server.into_raw_fd(), 1, false);
    owner.arm_recv(slot);
    let mut d = Shared::default();
    d.0.lock().unwrap().direct = true;
    let w = direct_msgs(&[4 << 20], 7);
    c.write_all(&w[..300_000]).unwrap();
    let t0 = Instant::now();
    wait_until("the segment rest is out on the helper", || {
        owner.poll(&mut d, t0.elapsed());
        owner.submit();
        owner.stats.spread_jobs == 1
    });
    drop(owner);
    let rest = w[300_000..].to_vec();
    let writer = std::thread::spawn(move || c.write_all(&rest).map(|()| c));
    wait_until("the helper received the rest", || {
        helper.poll(&mut d, t0.elapsed());
        helper.submit();
        writer.is_finished() && helper.stats.spread_bytes > 0
    });
    assert!(
        writer.join().unwrap().is_ok(),
        "the peer saw the socket closed"
    );
}

/// Spread sends report written bytes to the driver, including a prefix sent before a fault.
#[test]
fn spread_send_reports_written_progress_on_success_and_error() {
    for failed in [None, Some(-libc::EPIPE)] {
        let (mut n, slot, _client) = idle_conn(99);
        n.set_spread(spread_mesh(1, None).remove(0));
        let c = n.slots[slot as usize].as_mut().unwrap();
        c.inflight = 1;
        c.sending = true;
        c.send_away = true;
        let job = spread::SendJob {
            from: 0,
            slot,
            id: c.id,
            fd: c.fd,
            st: SendState::boxed(),
            idx: 0,
            sent: 123,
            failed,
        };
        let sp = n.spread.as_mut().unwrap();
        let run = match sp.submit_send(job) {
            Ok(spread::Sent::Here(run)) => run,
            _ => panic!("single-core mesh must select itself"),
        };
        sp.finish_send(run);
        let mut d = Shared::default();
        assert!(n.spread_reap(&mut d, Duration::ZERO));
        let state = d.0.lock().unwrap();
        assert_eq!(state.written, [(99, 123)]);
        assert_eq!(state.closed.len(), usize::from(failed.is_some()));
        drop(state);
        assert!(!n.spread_reap(&mut d, Duration::ZERO));
        assert_eq!(d.0.lock().unwrap().written, [(99, 123)]);
    }
}

/// NET-5: a connection torn down while its send job still waits on a helper core is not left to that core. The job
/// was never started there, so the owner withdraws it and frees the slot (and the fd) at once; the helper, when it
/// finally looks, drops the job instead of sending on a socket number that no longer belongs to it.
#[test]
fn teardown_withdraws_a_queued_send_job_without_the_helper() {
    let (mut n, slot, _peer) = idle_conn(94);
    let mut cores = spread_mesh(2, None).into_iter();
    n.set_spread(cores.next().unwrap());
    let mut helper = cores.next().unwrap(); // core 1: never polled
    let total = spread::SEND_SPREAD_MIN + 4096;
    n.slots[slot as usize]
        .as_mut()
        .unwrap()
        .st
        .runs
        .push(Bytes::from(vec![7u8; total]));
    assert!(n.send_out(slot, total), "the batch goes to the helper core");
    assert_eq!(n.slots[slot as usize].as_ref().unwrap().inflight, 1);
    assert_eq!(n.spread.as_ref().unwrap().send_load()[1], 1);
    n.teardown(slot);
    assert!(
        n.slots[slot as usize].is_none(),
        "the slot is freed without the helper core"
    );
    assert!(
        helper.take_send().is_none(),
        "the withdrawn send job is not sent by the helper"
    );
    assert_eq!(
        n.spread.as_ref().unwrap().send_load()[1],
        0,
        "the withdrawn job no longer counts as a send job of the helper"
    );
    assert!(n.spread.as_mut().unwrap().take_send_done().is_none());
}

/// NET-5, receive half: the same for a segment rest handed to a helper core that never runs. The slot and fd are the
/// owner's to release at teardown, and the helper never fills the segment buffer it was handed.
#[test]
fn teardown_withdraws_a_queued_receive_job_without_the_helper() {
    let (mut n, slot, _peer) = idle_conn(95);
    let mut cores = spread_mesh(2, None).into_iter();
    n.set_spread(cores.next().unwrap());
    let mut helper = cores.next().unwrap(); // core 1: never polled
    let left = 256 << 10;
    {
        let c = n.slots[slot as usize].as_mut().unwrap();
        c.spread_ok = true;
        c.rx = Rx::Direct(DirectRx::Crc {
            v: msgr2::SegBuf::from(vec![0u8; 16]),
            crc: crc::BlockCrcs::with_len(left),
            left,
        });
    }
    assert!(n.spread_out(slot), "the segment rest goes to the helper");
    assert_eq!(n.slots[slot as usize].as_ref().unwrap().inflight, 1);
    n.teardown(slot);
    assert!(
        n.slots[slot as usize].is_none(),
        "the slot is freed without the helper core"
    );
    assert!(
        helper.take_job().is_none(),
        "the withdrawn receive job is not started by the helper"
    );
    assert!(n.spread.as_mut().unwrap().take_done().is_none());
}

/// Send spread (adr 0053 am. 12): echo replies of many connections leave as send jobs executed by the core with the
/// fewest send jobs; every byte arrives in order per connection, jobs ran on other cores too, all came back.
#[test]
fn send_spread_echoes_big_batches_in_order() {
    for n in [1, 3] {
        send_spread_echo(n, 2);
    }
    send_spread_echo(3, 8);
}

fn send_spread_echo(cores: usize, conns: usize) {
    let (_mocks, ports, stop, th) = start_spread_echo(cores);
    let t0 = Instant::now();
    let w: Vec<_> = (0..conns)
        .map(|i| {
            let port = ports[i % cores.min(2)];
            std::thread::spawn(move || {
                for (k, n) in [6usize << 20, 300_000, 1, 9 << 20].into_iter().enumerate() {
                    echo_roundtrip(port, pattern(n, (i * 7 + k) as u8));
                }
            })
        })
        .collect();
    let joined: Vec<bool> = w.into_iter().map(|t| t.join().is_ok()).collect();
    let ok = !joined.contains(&false);
    stop.store(true, Ordering::Relaxed);
    let st: Vec<KStats> = th.into_iter().map(|t| t.join().unwrap()).collect();
    eprintln!(
        "send spread echo cores={cores} conns={conns}: {:?}",
        t0.elapsed()
    );
    assert!(ok, "echo failed ({st:?})");
    let jobs: u64 = st.iter().map(|s| s.send_jobs).sum();
    let served: u64 = st.iter().map(|s| s.send_served).sum();
    assert!(jobs > 0, "no send batch was spread ({st:?})");
    assert!(
        cores == 1 || served > 0,
        "no send job ran on another core ({st:?})"
    );
    assert!(served <= jobs, "{st:?}");
    assert!(cores == 1 || st.iter().map(|s| s.send_served_bytes).sum::<u64>() > 0);
}

/// A peer that stops reading and then resets while its send job is out: the job comes back failed, the connection is
/// reported closed once, the slot is freed only then, and the cores keep serving.
#[test]
fn send_spread_peer_reset_while_the_job_is_out() {
    let (mocks, ports, stop, th) = start_spread_echo(2);
    let closed = || {
        mocks
            .iter()
            .map(|m| m.0.lock().unwrap().closed.len())
            .sum::<usize>()
    };
    let queued = || {
        mocks
            .iter()
            .any(|m| m.0.lock().unwrap().out.values().any(|q| !q.is_empty()))
    };
    for k in 0..3u64 {
        let mut c = client(ports[0]);
        // never read: the echo fills both socket buffers, the send job blocks on the full socket
        let data = pattern(16 << 20, 3);
        let mut w = c.try_clone().unwrap();
        let t = std::thread::spawn(move || {
            let _ = w.write_all(&data);
        });
        wait_until("send job out", queued);
        std::thread::sleep(Duration::from_millis(50));
        // RST instead of FIN: linger 0
        let l = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: setsockopt on our own test socket with a stack struct.
        unsafe {
            use std::os::fd::AsRawFd;
            libc::setsockopt(
                c.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const l).cast(),
                size_of::<libc::linger>() as u32,
            );
        }
        let _ = c.flush();
        drop(c);
        let _ = t.join();
        wait_until("close reported", || closed() as u64 == k + 1);
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(closed(), 3, "each close reported once");
    echo_roundtrip(ports[0], pattern(5 << 20, 9));
    stop.store(true, Ordering::Relaxed);
    let st: Vec<KStats> = th.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(st.iter().map(|s| s.send_jobs).sum::<u64>() >= 3, "{st:?}");
}

/// The OSD closes a connection while its send job is out: the job's send ends (shutdown), the job comes back, the
/// slot is freed only then; queued output is dropped, nothing else breaks.
#[test]
fn send_spread_osd_close_while_the_job_is_out() {
    let (mocks, ports, stop, th) = start_spread_echo(2);
    let mut c = client(ports[0]);
    let data = pattern(16 << 20, 5);
    let mut w = c.try_clone().unwrap();
    let t = std::thread::spawn(move || {
        let _ = w.write_all(&data);
    });
    wait_until("output queued", || {
        mocks
            .iter()
            .any(|m| m.0.lock().unwrap().out.values().any(|q| !q.is_empty()))
    });
    std::thread::sleep(Duration::from_millis(50));
    let owner = mocks
        .iter()
        .find(|m| !m.0.lock().unwrap().accepted.is_empty())
        .expect("accepting core");
    let id = owner.0.lock().unwrap().accepted[0].0;
    owner
        .0
        .lock()
        .unwrap()
        .io
        .push_back(IoCmd::Close { conn: id });
    // drain until the close: everything that arrives is a prefix of the echo
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let want = pattern(16 << 20, 5);
    let mut got = 0usize;
    let mut b = vec![0u8; 1 << 20];
    loop {
        match c.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if b[..n] != want[got..got + n] {
                    let at = (0..n).find(|&k| b[k] != want[got + k]).unwrap();
                    panic!(
                        "echo out of order at {got}+{at} (read {n}): got {:?} want {:?}",
                        &b[at..(at + 16).min(n)],
                        &want[got + at..got + at + 16]
                    );
                }
                got += n;
            }
        }
    }
    drop(c);
    let _ = t.join();
    echo_roundtrip(ports[0], pattern(3 << 20, 1));
    stop.store(true, Ordering::Relaxed);
    let st: Vec<KStats> = th.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(st.iter().map(|s| s.send_jobs).sum::<u64>() >= 1, "{st:?}");
}

/// One-shot ring receives after a big segment (`bigshot`): the next big segment is detected on its first buffer and
/// received direct; small messages in between still arrive; the connection falls back to multishot.
#[test]
fn bigshot_detects_the_next_big_segment_without_a_cancel() {
    let s = start_direct(KCfg {
        direct_min: 64 << 10,
        bigshot: 4,
        ..KCfg::default()
    });
    let sizes = [
        1 << 20,
        3 << 20,
        64,
        2 << 20,
        0,
        70_000,
        5,
        6,
        7,
        8,
        9,
        1 << 20,
    ];
    let w = direct_msgs(&sizes, 21);
    let mut c = client(s.ports[0]);
    c.write_all(&w[..8]).unwrap();
    wait_until("direct receive armed", || {
        s.mock.0.lock().unwrap().direct_takes == 1
    });
    for ch in w[8..].chunks(200_003) {
        c.write_all(ch).unwrap();
        std::thread::sleep(Duration::from_millis(2));
    }
    wait_until("all messages", || {
        s.mock.0.lock().unwrap().msgs.len() == sizes.len()
    });
    check_msgs(&s, 1, &sizes, &[21]);
    let st = s.stop();
    assert!(st.bigshots > 0, "{st:?}");
}

/// `SO_INCOMING_CPU` names the CPU that ran the receive softirq: a loopback segment is processed on the sending CPU, so
/// a thread pinned to one CPU that sends and then asks sees its own CPU (adr 0053 am. 4).
#[test]
fn incoming_cpu_is_the_cpu_that_processed_the_segment() {
    pin_this_thread_to_its_cpu();
    let cpu = listen::this_cpu().expect("sched_getcpu");
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (mut s, _) = l.accept().unwrap();
    c.write_all(b"x").unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).unwrap();
    use std::os::fd::AsRawFd;
    assert_eq!(listen::incoming_cpu(s.as_raw_fd()), Some(cpu));
    assert!(listen::rx_on_this_cpu(s.as_raw_fd()));
}

/// `spread_coloc`: only segments of connections whose softirq runs on the receiving core's CPU go to helpers; data
/// stays complete and in order either way.
#[test]
fn spread_coloc_spreads_only_colocated_segments() {
    let cfg = KCfg {
        bigshot: 8,
        ..spread_cfg()
    };
    let (mock, ports, stop, th) = start_spread(3, cfg);
    let sizes = [1 << 20, 3 << 20, 200_000, 64, 70_001];
    let mut clients = Vec::new();
    for _ in 0..6 {
        let mut c = client(ports[0]);
        c.write_all(&(sizes[0] as u64).to_le_bytes()).unwrap();
        clients.push(c);
    }
    wait_until("6 direct receives armed", || {
        mock.0.lock().unwrap().direct_takes == 6
    });
    let w: Vec<_> = clients
        .into_iter()
        .enumerate()
        .map(|(i, mut c)| {
            std::thread::spawn(move || {
                for ch in direct_msgs(&sizes, (i as u8).wrapping_mul(7))[8..].chunks(250_013) {
                    c.write_all(ch).unwrap();
                }
                c
            })
        })
        .collect();
    let keep: Vec<TcpStream> = w.into_iter().map(|t| t.join().unwrap()).collect();
    wait_until("all messages", || {
        mock.0.lock().unwrap().msgs.len() == 6 * sizes.len()
    });
    let srv = Srv {
        mock,
        ports,
        stop: stop.clone(),
        th: None,
    };
    let seeds: Vec<u8> = (0..6u8).map(|i| i.wrapping_mul(7)).collect();
    check_msgs(&srv, 6, &sizes, &seeds);
    drop(keep);
    stop.store(true, Ordering::Relaxed);
    let st: Vec<KStats> = th.into_iter().map(|t| t.join().unwrap()).collect();
    let jobs: u64 = st.iter().map(|s| s.spread_jobs).sum();
    let coloc: u64 = st.iter().map(|s| s.rx_coloc).sum();
    let starts: u64 = st.iter().map(|s| s.direct_starts).sum();
    assert!(
        jobs <= coloc,
        "a job from a segment whose softirq ran elsewhere ({st:?})"
    );
    assert!(coloc <= starts, "{st:?}");
    assert_eq!(jobs, st.iter().map(|s| s.spread_served).sum::<u64>());
}

#[test]
fn one_poll_drains_a_queued_direct_segment_completely() {
    let (_, mut fds) = bind_free(1, &Steer::Hash, 128);
    let mut n = KNet::new(
        KCfg {
            direct_min: 64 << 10,
            ..KCfg::default()
        },
        fds.remove(0),
    )
    .unwrap();
    let mut d = Shared::default();
    d.0.lock().unwrap().direct = true;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    d.0.lock().unwrap().io.push_back(IoCmd::Dial {
        conn: 7,
        target: EntityAddr::v4(EntityAddr::TYPE_MSGR2, 0, [127, 0, 0, 1], port),
        src: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    });
    d.0.lock().unwrap().live.insert(7);
    let t = Instant::now();
    n.pump_io(&mut d, t.elapsed());
    n.submit();
    let (mut peer, _) = l.accept().unwrap();
    let size = DIRECT_CHUNK * 6;
    let w = direct_msgs(&[size], 31);
    peer.write_all(&w[..8]).unwrap();
    while d.0.lock().unwrap().direct_takes == 0 {
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "direct receive not armed"
        );
        n.poll(&mut d, t.elapsed());
        n.pump_io(&mut d, t.elapsed());
        n.submit();
    }
    // the whole segment waits in the socket, then ONE core iteration must take all of it; room for it beyond net.core.rmem_max
    // needs SO_RCVBUFFORCE (CAP_NET_ADMIN: the build host runs these tests as root)
    let fd = n.slots.iter().flatten().find(|c| c.id == 7).unwrap().fd;
    let rcvbuf: libc::c_int = 16 << 20;
    // SAFETY: plain int socket option on a socket the test owns.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            (&rcvbuf as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "SO_RCVBUFFORCE needs CAP_NET_ADMIN");
    peer.write_all(&w[8..]).unwrap();
    let mut inq: libc::c_int = 0;
    // any syscall of this thread may run the armed receive (task work): at most its one piece left the socket
    while (inq as usize) < size - DIRECT_CHUNK {
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "segment not queued (inq {inq})"
        );
        // SAFETY: SIOCINQ writes one int for a TCP socket the test owns.
        assert!(unsafe { libc::ioctl(fd, libc::FIONREAD, &mut inq) } >= 0);
    }
    n.poll(&mut d, t.elapsed());
    assert_eq!(
        d.0.lock().unwrap().msgs.len(),
        1,
        "segment left in the socket after one poll"
    );
    assert!(n.stats.rx_more_passes >= 5);
    assert_eq!(d.0.lock().unwrap().msgs[0].1, pattern(size, 31));
}

/// RDMA liveness channel (msgr2 spec 18) on a RoCEv2 device (Soft-RoCE is enough): two cores on one thread, one upgraded
/// connection between them over the device address. The passive side of every close learns it from the socket at once,
/// after what arrived over the QP is delivered. Run by internal/rdma-spike/rxe-teardown-test.sh.
#[cfg(feature = "rdma")]
mod krdma_liveness {
    use super::*;
    use crate::knet::krdma;

    const CONN: u64 = 1;
    const PLACEMENT_SENTINEL: u8 = 0x5a;
    /// The close must reach the passive side well within this (before: never, or the 10 s handshake timeout).
    const NOTICE: Duration = Duration::from_secs(1);

    #[derive(Default)]
    struct Peer {
        io: VecDeque<IoCmd>,
        out: VecDeque<Bytes>,
        notified: bool,
        rx: Vec<u8>,
        /// Our QP endpoint from `rdma_prepared` / `rdma_accepted`.
        endpoint: Option<Vec<u8>>,
        connected: bool,
        closed: Option<Instant>,
        placement_receipts: Vec<(u64, u32, Vec<u8>)>,
        placement_cancelled: Vec<(u64, u32)>,
        placement_faults: Vec<(u64, u32)>,
        placement_refusals: Vec<(u64, u32)>,
    }

    impl Driver for Peer {
        fn on_accept(&mut self, _: usize, _: SocketAddr, _: Duration) -> Option<u64> {
            panic!("no listener traffic in this test");
        }
        fn on_connected(&mut self, _: u64, _: Duration) {}
        fn on_dial_failed(&mut self, conn: u64, _: bool, _: Duration) {
            panic!("dial of {conn} failed");
        }
        fn on_closed(&mut self, conn: u64, _: Duration) {
            assert_eq!(conn, CONN);
            assert!(
                self.closed.replace(Instant::now()).is_none(),
                "closed twice"
            );
        }
        fn on_bytes(&mut self, _: u64, data: &[u8], _: Duration) {
            self.rx.extend_from_slice(data);
        }
        fn poll_io(&mut self) -> Option<IoCmd> {
            self.io.pop_front()
        }
        fn rdma_decline(&mut self, cmd: IoCmd, _: Duration) {
            panic!("declined: {cmd:?}");
        }
        fn rdma_prepared(&mut self, _: u64, endpoint: Option<Vec<u8>>, _: Duration) -> bool {
            self.endpoint = Some(endpoint.expect("prepared QP"));
            true
        }
        fn rdma_accepted(&mut self, _: u64, endpoint: Option<Vec<u8>>, _: Duration) -> bool {
            self.endpoint = Some(endpoint.expect("accepted QP"));
            // the ACCEPT frame: the last TCP output
            self.out.push_back(Bytes::from_static(b"accept"));
            true
        }
        fn rdma_connected(&mut self, _: u64, _: Duration) -> bool {
            self.connected = true;
            true
        }
        fn placement_preflight_refused(&mut self, conn: u64, tid: u64, retry: u32) {
            assert_eq!(conn, CONN);
            self.placement_refusals.push((tid, retry));
        }
        fn placement_success(&mut self, conn: u64, tid: u64, retry: u32, receipt: Vec<u8>) {
            assert_eq!(conn, CONN);
            self.out.push_back(Bytes::copy_from_slice(&receipt));
            self.placement_receipts.push((tid, retry, receipt));
        }
        fn placement_cancelled(&mut self, conn: u64, tid: u64, retry: u32) {
            assert_eq!(conn, CONN);
            self.out.push_back(Bytes::from_static(b"retired"));
            self.placement_cancelled.push((tid, retry));
        }
        fn placement_fault(&mut self, conn: u64, tid: u64, retry: u32) {
            assert_eq!(conn, CONN);
            self.placement_faults.push((tid, retry));
        }
        fn poll_output_chunks(&mut self, _: u64) -> Vec<Bytes> {
            self.notified = false;
            self.out.drain(..).collect()
        }
        fn poll_output_ready(&mut self) -> Option<u64> {
            (!self.out.is_empty() && !std::mem::replace(&mut self.notified, true)).then_some(CONN)
        }
    }

    struct Side {
        n: KNet,
        d: Peer,
    }

    struct Pair {
        a: Option<Side>,
        b: Option<Side>,
        t0: Instant,
        _hub: krdma::Hub,
    }

    impl Pair {
        fn step(&mut self) {
            let now = self.t0.elapsed();
            for s in [self.a.as_mut(), self.b.as_mut()].into_iter().flatten() {
                s.n.poll(&mut s.d, now);
                s.n.pump_io(&mut s.d, now);
                s.n.flush_out(&mut s.d);
                s.n.submit();
            }
        }
        fn run_until(&mut self, what: &str, limit: Duration, mut f: impl FnMut(&Pair) -> bool) {
            let end = Instant::now() + limit;
            while !f(self) {
                assert!(
                    Instant::now() < end,
                    "WARNING TIMEOUT {what} exceeded {}s (rdma liveness test)",
                    limit.as_secs_f64()
                );
                self.step();
            }
        }
        fn a(&mut self) -> &mut Side {
            self.a.as_mut().unwrap()
        }
        fn b(&mut self) -> &mut Side {
            self.b.as_mut().unwrap()
        }
        fn closed(s: &Option<Side>) -> bool {
            s.as_ref().unwrap().d.closed.is_some()
        }
        /// Transport faults counted by a side's planes.
        fn faulted(s: &mut Side) -> u64 {
            let st = s.n.rdma_status(Duration::from_secs(1 << 20)).unwrap();
            st.iter().map(|d| d.counters.faulted).sum()
        }
    }

    /// `a` = server (accepts the upgrade), `b` = client (offers it); connection `CONN` on both, upgraded.
    fn upgraded_pair() -> Pair {
        upgraded_pair_with(None)
    }

    /// [`upgraded_pair`] whose cores send chunks inside `zc` zero copy (`krdma::start`).
    fn upgraded_pair_with(zc: Option<&'static [u8]>) -> Pair {
        use std::os::fd::IntoRawFd;
        let addr: Ipv4Addr = std::env::var("FLASHSTORE_TEST_RDMA_ADDR")
            .expect("FLASHSTORE_TEST_RDMA_ADDR (local IPv4 of a RoCEv2 device)")
            .parse()
            .expect("FLASHSTORE_TEST_RDMA_ADDR is an IPv4 address");
        let ranges = zc.map(|bytes| [(bytes.as_ptr() as u64, bytes.len() as u64)]);
        // SAFETY: zc is immutable static backing, retained for the whole process.
        let (hub, mut planes) = unsafe {
            krdma::start(
                &[addr],
                2,
                64 << 20,
                0,
                ranges.as_ref().map(|r| r.as_slice()),
                false,
            )
        }
        .unwrap();
        let listener = TcpListener::bind((addr, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let side = |fd: i32, r: krdma::KRdma| {
            let (_, mut fds) = bind_free(1, &Steer::Hash, 16);
            let mut n = KNet::new(KCfg::default(), fds.remove(0)).unwrap();
            n.set_rdma(r);
            let slot = n.add_conn(fd, CONN, false);
            n.arm_recv(slot);
            Side {
                n,
                d: Peer::default(),
            }
        };
        let b = side(client.into_raw_fd(), planes.pop().unwrap().unwrap());
        let a = side(server.into_raw_fd(), planes.pop().unwrap().unwrap());
        let mut p = Pair {
            a: Some(a),
            b: Some(b),
            t0: Instant::now(),
            _hub: hub,
        };
        let limit = Duration::from_secs(10);
        p.b().d.io.push_back(IoCmd::RdmaPrepare { conn: CONN });
        p.run_until("prepare", limit, |p| {
            p.b.as_ref().unwrap().d.endpoint.is_some()
        });
        let endpoint = p.b().d.endpoint.take().unwrap();
        p.a().d.io.push_back(IoCmd::RdmaAccept {
            conn: CONN,
            endpoint,
        });
        p.run_until("accept", limit, |p| p.b.as_ref().unwrap().d.rx == b"accept");
        let endpoint = p.a().d.endpoint.take().unwrap();
        p.b().d.rx.clear();
        p.b().d.io.push_back(IoCmd::RdmaConnect {
            conn: CONN,
            endpoint,
        });
        p.run_until("connect", limit, |p| p.b.as_ref().unwrap().d.connected);
        p
    }

    /// 4 MiB in 64 KiB pieces: several credit windows in flight when the close comes.
    fn payload(seed: u8) -> Vec<Bytes> {
        (0..64)
            .map(|i| Bytes::from(pattern(64 << 10, seed.wrapping_add(i))))
            .collect()
    }

    fn joined(v: &[Bytes]) -> Vec<u8> {
        v.iter().flat_map(|b| b.iter().copied()).collect()
    }

    fn placement_window(
        pair: &mut Pair,
        attempt: rdma::verbs::WindowAttempt,
    ) -> rdma::verbs::AdvertisedWindow {
        placement_window_len(pair, attempt, 4096)
    }

    fn placement_window_len(
        pair: &mut Pair,
        attempt: rdma::verbs::WindowAttempt,
        length: usize,
    ) -> rdma::verbs::AdvertisedWindow {
        use rdma::verbs::{HostDestination, UnboundWindow, WindowState};

        let (core, qpn) = pair.b().n.test_placement_core(CONN).expect("client RC QP");
        let destination =
            HostDestination::register(core.device(), vec![PLACEMENT_SENTINEL; length + 1024])
                .expect("register destination");
        let range = destination
            .range()
            .subrange(1024, length as u64)
            .expect("subrange");
        let local = core
            .bind_window(
                qpn,
                UnboundWindow::allocate(destination).expect("type-2 window"),
                range,
            )
            .expect("bind window");
        pair.run_until("placement bind", Duration::from_secs(10), |_| {
            local.state() == WindowState::Bound
        });
        let (core, _) = pair.b().n.test_placement_core(CONN).unwrap();
        local.advertise(core, attempt).expect("advertise window")
    }

    /// The production KNet command, CQ pass and output path complete one placed READ on the
    /// same QP. The provider owns the destination window and source registration throughout.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_placement_handoff_reaches_driver_success() {
        use rdma::verbs::{ReadReceipt, WindowAttempt, WindowState};

        let source: &'static [u8] = Box::leak(vec![0x7bu8; 4096].into_boxed_slice());
        let mut pair = upgraded_pair_with(Some(source));
        let attempt = WindowAttempt {
            connection: 19,
            tid: 29,
            retry: 2,
        };
        let mut grant = placement_window(&mut pair, attempt);
        let descriptor = grant.descriptor();
        pair.a().d.io.push_back(IoCmd::PlaceReadReply {
            conn: CONN,
            tid: attempt.tid,
            retry: attempt.retry,
            grant: descriptor,
            pieces: vec![Bytes::from_static(source)],
            block_crcs: vec![crc::crc32c(0, source)],
            len: source.len() as u64,
        });
        pair.run_until("placement success", Duration::from_secs(10), |p| {
            !p.a.as_ref().unwrap().d.placement_receipts.is_empty()
                && !p.b.as_ref().unwrap().d.rx.is_empty()
        });
        let receipt_bytes = std::mem::take(&mut pair.a().d.placement_receipts[0].2);
        assert_eq!(pair.b.as_ref().unwrap().d.rx, receipt_bytes);
        let receipt = ReadReceipt::decode(&receipt_bytes, descriptor).expect("validated receipt");
        // SAFETY: this test owns both QPs and observed the ordered reply on the client QP.
        assert!(unsafe { grant.confirm_peer_retired_unchecked(attempt, descriptor.rkey) });
        let (core, _) = pair.b().n.test_placement_core(CONN).unwrap();
        grant.invalidate(core).expect("invalidate window");
        pair.run_until("placement invalidation", Duration::from_secs(10), |_| {
            grant.state() == WindowState::Retired
        });
        let buffer = grant
            .into_unbound()
            .expect("retired window")
            .into_destination()
            .expect("registered destination")
            .into_buffer()
            .expect("original buffer");
        assert_eq!(&buffer[1024..1024 + source.len()], source);
        receipt
            .verify(&buffer[1024..1024 + source.len()])
            .expect("CRC");
    }

    /// A core without a registered payload heap (a file-tier OSD, `Core::set_zero_copy` never called) still
    /// serves a placed READ: the reply pieces are copied into the registered send arena and the WRITEs post from
    /// there, so the destination and the receipt are correct. Before the staging rule the preflight refused the
    /// heap pieces and the attempt ended as an ordered error with no data. Stays `#[ignore]`d like every
    /// `krdma_*` test (it needs the knet stack on a RoCEv2 device); the same rule runs in `cargo test` as
    /// `verbs::write::tests::rxe_placed_read_stages_pieces_outside_the_registration`.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_placement_stages_heap_pieces_without_a_payload_heap() {
        use rdma::verbs::{ReadReceipt, WindowAttempt, WindowState};

        let source: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        let mut pair = upgraded_pair_with(None);
        let attempt = WindowAttempt {
            connection: 19,
            tid: 30,
            retry: 0,
        };
        let mut grant = placement_window(&mut pair, attempt);
        let descriptor = grant.descriptor();
        // Heap piece: no registration covers it on this sender, so the WRITE stages it.
        pair.a().d.io.push_back(IoCmd::PlaceReadReply {
            conn: CONN,
            tid: attempt.tid,
            retry: attempt.retry,
            grant: descriptor,
            pieces: vec![Bytes::from(source.clone())],
            block_crcs: vec![crc::crc32c(0, &source)],
            len: source.len() as u64,
        });
        pair.run_until("staged placement success", Duration::from_secs(10), |p| {
            !p.a.as_ref().unwrap().d.placement_receipts.is_empty()
                && !p.b.as_ref().unwrap().d.rx.is_empty()
        });
        assert!(pair.a().d.placement_refusals.is_empty());
        assert!(pair.a().d.placement_faults.is_empty());
        assert!(pair.a().d.placement_cancelled.is_empty());
        let receipt_bytes = std::mem::take(&mut pair.a().d.placement_receipts[0].2);
        assert_eq!(pair.b.as_ref().unwrap().d.rx, receipt_bytes);
        let receipt = ReadReceipt::decode(&receipt_bytes, descriptor).expect("validated receipt");
        // SAFETY: this test owns both QPs and observed the ordered reply on the client QP.
        assert!(unsafe { grant.confirm_peer_retired_unchecked(attempt, descriptor.rkey) });
        let (core, _) = pair.b().n.test_placement_core(CONN).unwrap();
        grant.invalidate(core).expect("invalidate window");
        pair.run_until(
            "staged placement invalidation",
            Duration::from_secs(10),
            |_| grant.state() == WindowState::Retired,
        );
        let buffer = grant
            .into_unbound()
            .expect("retired window")
            .into_destination()
            .expect("registered destination")
            .into_buffer()
            .expect("original buffer");
        assert_eq!(&buffer[1024..1024 + source.len()], &source[..]);
        receipt
            .verify(&buffer[1024..1024 + source.len()])
            .expect("CRC");
    }

    /// Already-queued SEND bytes precede the WRITE and its same-QP receipt.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_placement_drains_older_output_before_receipt() {
        use rdma::verbs::{ReadReceipt, WindowAttempt, WindowState};

        let source: &'static [u8] = Box::leak(vec![0x62u8; 4096].into_boxed_slice());
        let mut pair = upgraded_pair_with(Some(source));
        let attempt = WindowAttempt {
            connection: 19,
            tid: 34,
            retry: 1,
        };
        let mut grant = placement_window(&mut pair, attempt);
        let descriptor = grant.descriptor();
        let older = Bytes::from_static(b"older-send");
        pair.a().d.out.push_back(older.clone());
        pair.a().d.io.push_back(IoCmd::PlaceReadReply {
            conn: CONN,
            tid: attempt.tid,
            retry: attempt.retry,
            grant: descriptor,
            pieces: vec![Bytes::from_static(source)],
            block_crcs: vec![crc::crc32c(0, source)],
            len: source.len() as u64,
        });
        pair.run_until(
            "placement after older output",
            Duration::from_secs(10),
            |p| {
                let a = p.a.as_ref().unwrap();
                let b = p.b.as_ref().unwrap();
                a.d.placement_receipts.len() == 1
                    && b.d.rx.len() == older.len() + a.d.placement_receipts[0].2.len()
            },
        );
        let receipt_bytes = &pair.a.as_ref().unwrap().d.placement_receipts[0].2;
        let received = &pair.b.as_ref().unwrap().d.rx;
        assert_eq!(&received[..older.len()], older.as_ref());
        assert_eq!(&received[older.len()..], receipt_bytes);
        let receipt_bytes = receipt_bytes.clone();
        let receipt = ReadReceipt::decode(&receipt_bytes, descriptor).expect("matching receipt");
        assert!(unsafe { grant.confirm_peer_retired_unchecked(attempt, descriptor.rkey) });
        let (core, _) = pair.b().n.test_placement_core(CONN).unwrap();
        grant.invalidate(core).expect("invalidate window");
        pair.run_until(
            "placement older output invalidation",
            Duration::from_secs(10),
            |_| grant.state() == WindowState::Retired,
        );
        let buffer = grant
            .into_unbound()
            .expect("retired window")
            .into_destination()
            .expect("registered destination")
            .into_buffer()
            .expect("original buffer");
        receipt
            .verify(&buffer[1024..1024 + source.len()])
            .expect("CRC");
    }

    /// A SEND prefix exceeding all possible peer credits must wait, not reject placement.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_placement_older_prefix_backpressure_waits_for_credits() {
        placement_older_prefix_backpressure(false);
    }

    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_placement_older_prefix_backpressure_cancel_never_writes() {
        placement_older_prefix_backpressure(true);
    }

    fn placement_older_prefix_backpressure(cancel: bool) {
        use rdma::verbs::{ReadReceipt, WindowAttempt, WindowState};

        let source: &'static [u8] = Box::leak(vec![0x73u8; 4096].into_boxed_slice());
        let mut pair = upgraded_pair_with(Some(source));
        let attempt = WindowAttempt {
            connection: 19,
            tid: 36,
            retry: 1,
        };
        let mut grant = placement_window(&mut pair, attempt);
        let descriptor = grant.descriptor();
        let prefix_len = (rdma::DEFAULT_MAX_WINDOW as usize + 1) * rdma::DEFAULT_SLOT as usize;
        let older = Bytes::from(vec![0x46u8; prefix_len]);
        pair.a().d.out.push_back(older.clone());
        pair.a().d.io.push_back(IoCmd::PlaceReadReply {
            conn: CONN,
            tid: attempt.tid,
            retry: attempt.retry,
            grant: descriptor,
            pieces: vec![Bytes::from_static(source)],
            block_crcs: vec![crc::crc32c(0, source)],
            len: source.len() as u64,
        });
        // Deliberately do not poll the receiver: no receive slots/credits can return.
        let now = pair.t0.elapsed();
        {
            let a = pair.a();
            a.n.pump_io(&mut a.d, now);
            assert!(
                a.d.placement_refusals.is_empty(),
                "SEND backpressure is not unsupported placement"
            );
            assert_eq!(
                a.n.slots[a.n.by_id[&CONN] as usize]
                    .as_ref()
                    .unwrap()
                    .rdma
                    .placement
                    .len(),
                1
            );
            assert!(a.d.placement_receipts.is_empty());
        }
        if cancel {
            let a = pair.a();
            a.d.io.push_back(IoCmd::PlaceReadCancel {
                conn: CONN,
                tid: attempt.tid,
                retry: attempt.retry,
            });
            a.n.pump_io(&mut a.d, now);
        }
        pair.run_until(
            "placement after blocked prefix",
            Duration::from_secs(10),
            |p| {
                let a = p.a.as_ref().unwrap();
                let b = p.b.as_ref().unwrap();
                if cancel {
                    a.d.placement_cancelled == [(attempt.tid, attempt.retry)]
                        && b.d.rx.len() == older.len() + b"retired".len()
                } else {
                    a.d.placement_receipts.len() == 1
                        && b.d.rx.len() == older.len() + a.d.placement_receipts[0].2.len()
                }
            },
        );
        let receipt_bytes =
            (!cancel).then(|| pair.a.as_ref().unwrap().d.placement_receipts[0].2.clone());
        assert_eq!(&pair.b.as_ref().unwrap().d.rx[..older.len()], &older[..]);
        if cancel {
            assert_eq!(&pair.b.as_ref().unwrap().d.rx[older.len()..], b"retired");
            assert!(pair.a.as_ref().unwrap().d.placement_receipts.is_empty());
        }
        // SAFETY: both QPs are owned and the ordered same-QP receipt was received.
        assert!(unsafe { grant.confirm_peer_retired_unchecked(attempt, descriptor.rkey) });
        let (core, _) = pair.b().n.test_placement_core(CONN).unwrap();
        grant.invalidate(core).unwrap();
        pair.run_until(
            "blocked prefix invalidation",
            Duration::from_secs(10),
            |_| grant.state() == WindowState::Retired,
        );
        let buffer = grant
            .into_unbound()
            .unwrap()
            .into_destination()
            .unwrap()
            .into_buffer()
            .unwrap();
        if let Some(bytes) = receipt_bytes {
            ReadReceipt::decode(&bytes, descriptor)
                .unwrap()
                .verify(&buffer[1024..1024 + source.len()])
                .unwrap();
        } else {
            assert!(
                buffer.iter().all(|&byte| byte == PLACEMENT_SENTINEL),
                "cancel while prefix blocked must never post a WRITE"
            );
        }
        assert!(pair.a.as_ref().unwrap().d.placement_refusals.is_empty());
        assert!(pair.a.as_ref().unwrap().d.placement_faults.is_empty());
    }

    /// EOF has no WRITE, but still needs a same-QP terminal receipt and a
    /// retired destination before the caller may reuse its allocation.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_placement_empty_eof_retires_without_write() {
        use rdma::verbs::{ReadReceipt, WindowAttempt, WindowState};

        let mut pair = upgraded_pair();
        let attempt = WindowAttempt {
            connection: 19,
            tid: 36,
            retry: 1,
        };
        let mut grant = placement_window(&mut pair, attempt);
        let descriptor = grant.descriptor();
        pair.a().d.io.push_back(IoCmd::PlaceReadReply {
            conn: CONN,
            tid: attempt.tid,
            retry: attempt.retry,
            grant: descriptor,
            pieces: Vec::new(),
            block_crcs: Vec::new(),
            len: 0,
        });
        pair.run_until("placement EOF", Duration::from_secs(10), |p| {
            let a = p.a.as_ref().unwrap();
            let b = p.b.as_ref().unwrap();
            a.d.placement_receipts.len() == 1 && b.d.rx.len() == a.d.placement_receipts[0].2.len()
        });
        let receipt_bytes = &pair.a.as_ref().unwrap().d.placement_receipts[0].2;
        assert_eq!(&pair.b.as_ref().unwrap().d.rx, receipt_bytes);
        let receipt_bytes = receipt_bytes.clone();
        let receipt = ReadReceipt::decode(&receipt_bytes, descriptor).expect("EOF receipt");
        assert_eq!(receipt.written_len(), 0);
        assert!(unsafe { grant.confirm_peer_retired_unchecked(attempt, descriptor.rkey) });
        let (core, _) = pair.b().n.test_placement_core(CONN).unwrap();
        grant.invalidate(core).expect("invalidate window");
        pair.run_until("EOF invalidation", Duration::from_secs(10), |_| {
            grant.state() == WindowState::Retired
        });
        let buffer = grant
            .into_unbound()
            .expect("retired window")
            .into_destination()
            .expect("registered destination")
            .into_buffer()
            .expect("original buffer");
        assert!(buffer.iter().all(|&byte| byte == 0x5a));
        receipt.verify(&[]).expect("empty CRC");
    }

    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_placement_cancel_drains_writes_before_retired() {
        use rdma::verbs::{WindowAttempt, WindowState};

        let source: &'static [u8] = Box::leak(vec![0x7bu8; 4096].into_boxed_slice());
        let mut pair = upgraded_pair_with(Some(source));
        let attempt = WindowAttempt {
            connection: 19,
            tid: 30,
            retry: 3,
        };
        let mut grant = placement_window(&mut pair, attempt);
        let descriptor = grant.descriptor();
        pair.a().d.io.push_back(IoCmd::PlaceReadReply {
            conn: CONN,
            tid: attempt.tid,
            retry: attempt.retry,
            grant: descriptor,
            pieces: vec![Bytes::from_static(source)],
            block_crcs: vec![crc::crc32c(0, source)],
            len: source.len() as u64,
        });
        pair.a().d.io.push_back(IoCmd::PlaceReadCancel {
            conn: CONN,
            tid: attempt.tid,
            retry: attempt.retry,
        });
        pair.run_until("placement retired", Duration::from_secs(10), |p| {
            p.a.as_ref().unwrap().d.placement_cancelled == [(attempt.tid, attempt.retry)]
                && p.b.as_ref().unwrap().d.rx == b"retired"
        });
        assert!(pair.a.as_ref().unwrap().d.placement_receipts.is_empty());
        assert!(pair.a.as_ref().unwrap().d.placement_faults.is_empty());
        // SAFETY: this test owns both QPs and observed the callback after all WRITE CQEs.
        assert!(unsafe { grant.confirm_peer_retired_unchecked(attempt, descriptor.rkey) });
        let (core, _) = pair.b().n.test_placement_core(CONN).unwrap();
        grant.invalidate(core).expect("invalidate window");
        pair.run_until(
            "placement cancel invalidation",
            Duration::from_secs(10),
            |_| grant.state() == WindowState::Retired,
        );
        let _buffer = grant
            .into_unbound()
            .expect("retired window")
            .into_destination()
            .expect("registered destination")
            .into_buffer()
            .expect("original buffer");
    }

    /// Two attempts on the same RC connection keep separate destination windows,
    /// receipts and source owners through the KNet CQ pass.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_placement_parallel_owners_complete_independently() {
        use rdma::verbs::{ReadReceipt, WindowAttempt, WindowState};

        let first: &'static [u8] = Box::leak(vec![0x39u8; 4096].into_boxed_slice());
        let second: &'static [u8] = Box::leak(vec![0x7bu8; 4096].into_boxed_slice());
        let mut pool = Vec::with_capacity(first.len() + second.len());
        pool.extend_from_slice(first);
        pool.extend_from_slice(second);
        let pool: &'static [u8] = Box::leak(pool.into_boxed_slice());
        let mut pair = upgraded_pair_with(Some(pool));
        let attempts = [
            WindowAttempt {
                connection: 19,
                tid: 31,
                retry: 1,
            },
            WindowAttempt {
                connection: 19,
                tid: 32,
                retry: 1,
            },
        ];
        let grants = attempts.map(|attempt| placement_window(&mut pair, attempt));
        for (i, source) in [&pool[..4096], &pool[4096..]].into_iter().enumerate() {
            pair.a().d.io.push_back(IoCmd::PlaceReadReply {
                conn: CONN,
                tid: attempts[i].tid,
                retry: attempts[i].retry,
                grant: grants[i].descriptor(),
                pieces: vec![Bytes::from_static(source)],
                block_crcs: vec![crc::crc32c(0, source)],
                len: source.len() as u64,
            });
        }
        pair.run_until("parallel placement", Duration::from_secs(10), |p| {
            p.a.as_ref().unwrap().d.placement_receipts.len() == 2
        });
        assert!(pair.a.as_ref().unwrap().d.placement_cancelled.is_empty());
        assert!(pair.a.as_ref().unwrap().d.placement_faults.is_empty());
        for (i, (source, mut grant)) in [first, second].into_iter().zip(grants).enumerate() {
            let descriptor = grant.descriptor();
            let (tid, retry, receipt) = &pair.a.as_ref().unwrap().d.placement_receipts[i];
            assert_eq!((*tid, *retry), (attempts[i].tid, attempts[i].retry));
            let receipt_bytes = receipt.clone();
            let receipt =
                ReadReceipt::decode(&receipt_bytes, descriptor).expect("matching receipt");
            // SAFETY: the test owns both QPs and observed the corresponding
            // ordered success callback after all of this attempt's WRITE CQEs.
            assert!(unsafe { grant.confirm_peer_retired_unchecked(attempts[i], descriptor.rkey) });
            let (core, _) = pair.b().n.test_placement_core(CONN).unwrap();
            grant.invalidate(core).expect("invalidate window");
            pair.run_until("parallel invalidation", Duration::from_secs(10), |_| {
                grant.state() == WindowState::Retired
            });
            let buffer = grant
                .into_unbound()
                .expect("retired window")
                .into_destination()
                .expect("registered destination")
                .into_buffer()
                .expect("original buffer");
            assert_eq!(&buffer[1024..1024 + source.len()], source);
            receipt
                .verify(&buffer[1024..1024 + source.len()])
                .expect("CRC");
        }
    }

    /// A WRITE rejected by the peer's protection domain cannot turn into a
    /// success receipt or RETIRED proof. The live destination remains owned.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_placement_bad_remote_key_faults_without_retirement() {
        use rdma::verbs::WindowAttempt;

        let source: &'static [u8] = Box::leak(vec![0x4du8; 4096].into_boxed_slice());
        let mut pair = upgraded_pair_with(Some(source));
        let attempt = WindowAttempt {
            connection: 19,
            tid: 33,
            retry: 1,
        };
        let grant = placement_window(&mut pair, attempt);
        let mut descriptor = grant.descriptor();
        descriptor.rkey = 0;
        pair.a().d.io.push_back(IoCmd::PlaceReadReply {
            conn: CONN,
            tid: attempt.tid,
            retry: attempt.retry,
            grant: descriptor,
            pieces: vec![Bytes::from_static(source)],
            block_crcs: vec![crc::crc32c(0, source)],
            len: source.len() as u64,
        });
        pair.run_until("placement protection fault", Duration::from_secs(10), |p| {
            p.a.as_ref().unwrap().d.placement_faults == [(attempt.tid, attempt.retry)]
        });
        assert!(pair.a.as_ref().unwrap().d.placement_receipts.is_empty());
        assert!(pair.a.as_ref().unwrap().d.placement_cancelled.is_empty());
        assert!(pair.b.as_ref().unwrap().d.rx.is_empty());
        let before = rdma::verbs::quarantined_windows();
        drop(grant); // No same-QP proof: the destination stays quarantined.
        assert_eq!(rdma::verbs::quarantined_windows(), before + 1);
    }

    /// Peer loss while SQ backpressure holds unposted pieces cannot produce
    /// a successful receipt or ordered RETIRED record for the whole attempt.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_placement_peer_loss_with_pending_writes_faults() {
        use rdma::verbs::WindowAttempt;

        const PART: usize = 64 << 10;
        const PARTS: usize = 192;
        let source: &'static [u8] = Box::leak(vec![0x37u8; PART * PARTS].into_boxed_slice());
        let mut pair = upgraded_pair_with(Some(source));
        let attempt = WindowAttempt {
            connection: 19,
            tid: 35,
            retry: 1,
        };
        let grant = placement_window_len(&mut pair, attempt, source.len());
        let descriptor = grant.descriptor();
        pair.a().d.io.push_back(IoCmd::PlaceReadReply {
            conn: CONN,
            tid: attempt.tid,
            retry: attempt.retry,
            grant: descriptor,
            pieces: source
                .as_chunks::<PART>()
                .0
                .iter()
                .map(|part| Bytes::from_static(part))
                .collect(),
            block_crcs: source
                .as_chunks::<4096>()
                .0
                .iter()
                .map(|b| crc::crc32c(0, b))
                .collect(),
            len: source.len() as u64,
        });
        let now = pair.t0.elapsed();
        let a = pair.a();
        a.n.pump_io(&mut a.d, now); // accept the command without draining CQ completions
        drop(pair.b.take()); // lose the receiver endpoint without an ordered RETIRED proof
        pair.run_until("placement peer loss", Duration::from_secs(10), |p| {
            p.a.as_ref().unwrap().d.placement_faults == [(attempt.tid, attempt.retry)]
        });
        let a = pair.a.as_ref().unwrap();
        assert!(a.d.placement_receipts.is_empty());
        assert!(a.d.placement_cancelled.is_empty());
        let before = rdma::verbs::quarantined_windows();
        drop(grant);
        assert_eq!(rdma::verbs::quarantined_windows(), before + 1);
    }

    /// Output queued while a send is blocked on credits (its notification consumed by a `flush_one` that found the queue
    /// busy) leaves once the queue drains: the last reply of a burst never waits for a later message (lab-b client
    /// cells: the last 4 MiB read reply sat until the client's 120 s deadline).
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_output_queued_behind_a_blocked_send_leaves() {
        let mut p = upgraded_pair();
        let first = payload(5);
        p.a().d.out.extend(first.iter().cloned());
        p.step(); // 4 MiB against a window of at most 1 MiB: blocked on credits
        let last = Bytes::from(pattern(4096, 77));
        p.a().d.out.push_back(last.clone());
        let mut want = joined(&first);
        want.extend_from_slice(&last);
        p.run_until("last reply", Duration::from_secs(10), |p| {
            p.b.as_ref().unwrap().d.rx.len() >= want.len()
        });
        assert!(p.b().d.rx == want);
    }

    /// Zero-copy SEND through the knet output path (`rdma_flush` -> `Core::send_bytes`): chunks inside the
    /// registered range (large, unaligned, split across credit windows) go zero copy, small ones and one outside the range
    /// are copied; the stream arrives byte-exact and in order.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_zero_copy_output_arrives_byte_exact() {
        // the "payload heap": mapped for the life of the process
        let heap: &'static [u8] = Vec::leak(pattern(24 << 20, 11));
        let mut p = upgraded_pair_with(Some(heap));
        let chunks = [
            Bytes::from_static(&heap[..4 << 20]),
            Bytes::from_static(&heap[(4 << 20) + 3..(4 << 20) + 3 + 1000]), // below the threshold: copied
            Bytes::from(pattern(1 << 20, 99)), // outside the range: copied
            Bytes::from_static(&heap[(5 << 20) + 17..(21 << 20) + 5]), // 16 MiB, unaligned
            Bytes::from_static(&heap[(22 << 20)..(22 << 20) + (64 << 10)]), // exactly one slot
        ];
        let want = joined(&chunks);
        p.a().d.out.extend(chunks.iter().cloned());
        p.run_until("zero-copy transfer", Duration::from_secs(30), |p| {
            p.b.as_ref().unwrap().d.rx.len() >= want.len()
        });
        assert!(p.b().d.rx == want, "stream corrupted");
        let st = p.a().n.rdma_status(Duration::from_secs(1 << 20)).unwrap();
        let (zc, miss) = st.iter().fold((0, 0), |(z, m), d| {
            (z + d.counters.zc_bytes, m + d.counters.zc_misses)
        });
        eprintln!("zero copy: {zc} bytes, {miss} misses");
        // 20 MiB + 64 KiB eligible; a remainder below one slot after a credit stall is copied (at most one per chunk)
        assert!(zc >= (20 << 20) - (64 << 10), "zero-copy bytes {zc}");
        assert!(miss >= 1, "the chunk outside the range (once per offer)");
        // the status of `a` is rate-limited (one report per second): its faults come from the same snapshot
        assert_eq!(st.iter().map(|d| d.counters.faulted).sum::<u64>(), 0);
        assert_eq!(Pair::faulted(p.b()), 0);
    }

    /// The WAIT loser of the msgr2 race: the client closes right after the switch, nothing sent. The server learns it from
    /// the socket at once (before: at its handshake timeout, then its close fence hit the destroyed QP).
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_liveness_close_right_after_the_switch_is_seen_at_once() {
        let mut p = upgraded_pair();
        p.b().d.io.push_back(IoCmd::Close { conn: CONN });
        let t = Instant::now();
        p.run_until("close notice", NOTICE, |p| Pair::closed(&p.a));
        eprintln!("close noticed after {:?}", t.elapsed());
        assert_eq!(Pair::faulted(p.a()), 0);
        assert_eq!(Pair::faulted(p.b()), 0);
    }

    /// Graceful close with frames in flight: everything is delivered before the passive side sees the end.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_liveness_graceful_close_delivers_everything_then_ends() {
        let mut p = upgraded_pair();
        let data = payload(7);
        p.b().d.out.extend(data.iter().cloned());
        p.step(); // the output is taken (and partly posted) before the close
        p.b().d.io.push_back(IoCmd::Close { conn: CONN });
        let t = Instant::now();
        p.run_until("close notice", NOTICE, |p| Pair::closed(&p.a));
        eprintln!("close noticed after {:?}", t.elapsed());
        assert!(
            p.a().d.rx == joined(&data),
            "all frames delivered before the end"
        );
        assert_eq!(Pair::faulted(p.a()), 0);
        assert_eq!(Pair::faulted(p.b()), 0);
    }

    /// The peer dies (no fence, no close: its process ends) while this side has output in flight: the end is seen at once
    /// and this side's QP goes before its sends could run into the transport retry limit.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn krdma_liveness_dead_peer_is_seen_at_once() {
        let mut p = upgraded_pair();
        let data = payload(3);
        p.b().d.out.extend(data.iter().cloned());
        let want = joined(&data);
        p.run_until("transfer", Duration::from_secs(10), |p| {
            p.a.as_ref().unwrap().d.rx.len() == want.len()
        });
        assert!(p.a().d.rx == want);
        // the server sends towards the client while it dies
        p.a().d.out.extend(payload(9));
        p.step();
        drop(p.b.take());
        let t = Instant::now();
        p.run_until("death notice", NOTICE, |p| Pair::closed(&p.a));
        eprintln!("death noticed after {:?}", t.elapsed());
        // the transport retry limit is seconds away: run past it, no fault on this side
        let end = Instant::now() + Duration::from_secs(3);
        while Instant::now() < end {
            p.step();
        }
        assert_eq!(Pair::faulted(p.a()), 0);
    }
}

mod zcrx;

/// The direct-receive pointer is handed to the kernel for `left` bytes: a loan with less spare capacity is refused in
/// release builds too (a silent kernel write past the allocation otherwise).
#[test]
#[should_panic(expected = "direct receive")]
fn direct_receive_refuses_a_loan_smaller_than_the_announced_bytes() {
    let mut dx = DirectRx::Crc {
        v: msgr2::SegBuf::from(Vec::with_capacity(4096)),
        crc: crc::BlockCrcs::default(),
        left: 8192,
    };
    let _ = dx.receive_pointer();
}

/// Two OSDs started at the same moment: both searched (probed) the same ports before either bound. The second bind must
/// not join the first's `SO_REUSEPORT` groups: its claim fails (`AddrInUse`), the search then takes other ports, and a
/// fixed port set fails loudly.
#[cfg(target_os = "linux")]
#[test]
fn simultaneous_osd_start_never_joins_the_other_reuseport_group() {
    let lo = Ipv4Addr::LOCALHOST;
    let min = loop {
        let p = TcpListener::bind((lo, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        if (20000..60000).contains(&p) && (p..p + 24).all(|q| TcpListener::bind((lo, q)).is_ok()) {
            break p;
        }
    };
    let sel = osd::portsel::PortSelect {
        explicit: None,
        min,
        max: min + 23,
        retry_count: 0,
        retry_delay: 0.0,
        addr_ports: [0, 0],
    };
    let sets: [Vec<SocketAddr>; 4] = std::array::from_fn(|_| vec![SocketAddr::from((lo, 0))]);
    let sets: [&[SocketAddr]; 4] = std::array::from_fn(|i| sets[i].as_slice());
    let bind = |p: [u16; 4]| {
        let binds = Binds(std::array::from_fn(|i| {
            vec![std::net::SocketAddr::from((lo, p[i]))]
        }));
        bind_all_with(&binds, 2, &Steer::Hash, 16, &ListenOpts::default())
    };
    // both processes searched before either bound: same ports
    let pick = || osd::portsel::bind_with(&sel, sets, Ok::<_, std::io::Error>);
    let a = pick().unwrap().0;
    let b = pick().unwrap().0;
    assert_eq!(a, b, "the search alone sees the same free ports twice");
    // A binds; B's bind of the same ports is refused by the claim, not joined
    let _fa = bind(a).unwrap();
    let e = bind(b).expect_err("second bind of the same ports");
    assert_eq!(e.kind(), std::io::ErrorKind::AddrInUse, "{e}");
    assert!(e.to_string().contains("claimed"), "{e}");
    // B as a bind_with caller searches again and lands on other ports
    let (b2, _fb) = osd::portsel::bind_with(
        &osd::portsel::PortSelect {
            retry_count: 1,
            ..sel.clone()
        },
        sets,
        bind,
    )
    .unwrap();
    let all: BTreeSet<u16> = a.iter().chain(&b2).copied().collect();
    assert_eq!(all.len(), 8, "{a:?} {b2:?}");
    // a fixed port set (--port-base) of A fails loudly
    let ex = osd::portsel::PortSelect {
        explicit: Some(a[0]),
        ..sel
    };
    let e = osd::portsel::bind_with(&ex, sets, bind).unwrap_err();
    assert!(e.contains("explicit ports"), "{e}");
}

/// Two OSD listener setups on one IP (per-core `SO_REUSEPORT` groups, like two OSDs of a host) and a foreign socket in
/// the port range: both bind, on distinct ports, the foreign port is skipped (`osd::portsel`, spec osd-lifecycle).
#[test]
fn two_osd_listener_sets_on_one_ip_take_distinct_free_ports() {
    let lo = Ipv4Addr::LOCALHOST;
    let min = loop {
        let p = TcpListener::bind((lo, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        if (20000..60000).contains(&p) && (p..p + 24).all(|q| TcpListener::bind((lo, q)).is_ok()) {
            break p;
        }
    };
    let foreign = TcpListener::bind((lo, min + 1)).unwrap();
    let sel = osd::portsel::PortSelect {
        explicit: None,
        min,
        max: min + 23,
        retry_count: 0,
        retry_delay: 0.0,
        addr_ports: [0, 0],
    };
    let bind = |p: [u16; 4]| {
        let binds = Binds(std::array::from_fn(|i| {
            vec![std::net::SocketAddr::from((lo, p[i]))]
        }));
        bind_all_with(&binds, 2, &Steer::Hash, 16, &ListenOpts::default())
    };
    let sets: [Vec<SocketAddr>; 4] = std::array::from_fn(|_| vec![SocketAddr::from((lo, 0))]);
    let sets: [&[SocketAddr]; 4] = std::array::from_fn(|i| sets[i].as_slice());
    let (p1, _f1) = osd::portsel::bind_with(&sel, sets, bind).unwrap();
    let (p2, _f2) = osd::portsel::bind_with(&sel, sets, bind).unwrap();
    let all: BTreeSet<u16> = p1.iter().chain(&p2).copied().collect();
    assert_eq!(all.len(), 8, "{p1:?} {p2:?}");
    assert!(!all.contains(&foreign.local_addr().unwrap().port()));
    // explicit override on taken ports: a clean error, no search
    let ex = osd::portsel::PortSelect {
        explicit: Some(p1[0]),
        ..sel
    };
    let e = osd::portsel::bind_with(&ex, sets, bind).unwrap_err();
    assert!(e.contains("explicit ports"), "{e}");
}

#[test]
fn bounded_accept_keeps_waiting_peer_in_backlog_until_its_socket_slot_returns() {
    let (ports, mut fds) = bind_free(1, &Steer::Hash, 8);
    let mut net = KNet::new(
        KCfg {
            bounded_accept: true,
            bufs: 8,
            buf_size: 4096,
            ..KCfg::default()
        },
        fds.remove(0),
    )
    .unwrap();
    let mut driver = Shared::default();
    driver.0.lock().unwrap().accept_limit = Some(1);
    let _first = TcpStream::connect((Ipv4Addr::LOCALHOST, ports[0])).unwrap();
    let mut waiting = TcpStream::connect((Ipv4Addr::LOCALHOST, ports[0])).unwrap();
    let start = Instant::now();
    while driver.0.lock().unwrap().accepted.is_empty() {
        net.poll(&mut driver, start.elapsed());
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "WARNING TIMEOUT first bounded accept exceeded 5s"
        );
    }
    assert!(net.accepts[0].paused);
    for _ in 0..32 {
        net.poll(&mut driver, start.elapsed());
    }
    assert_eq!(driver.0.lock().unwrap().accepted.len(), 1);
    waiting.write_all(b"queued").unwrap();
    let old = driver.0.lock().unwrap().accepted[0].0;
    net.abort_connection(old);
    driver.on_closed(old, start.elapsed());
    while driver.0.lock().unwrap().accepted.len() != 2 {
        net.poll(&mut driver, start.elapsed());
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "WARNING TIMEOUT resumed bounded accept exceeded 5s"
        );
    }
    assert!(net.accepts[0].paused);
    assert_eq!(driver.0.lock().unwrap().live.len(), 1);
}

#[test]
fn bounded_dual_family_accept_reserves_one_slot_per_armed_entry() {
    let binds = Binds(std::array::from_fn(|_| {
        vec![
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ]
    }));
    let mut fds = bind_all(&binds, 1, &Steer::Hash, 8).unwrap();
    // each entry owns the port its first socket bound: entry 0 is the v6 listener, entry 1 the v4 one
    let v6_port = local_addr(&fds[0][0][0]).expect("v6 listener").port();
    let v4_port = local_addr(&fds[0][0][1]).expect("v4 listener").port();
    let mut net = KNet::new(
        KCfg {
            bounded_accept: true,
            ..KCfg::default()
        },
        fds.remove(0),
    )
    .unwrap();
    let mut driver = Shared::default();
    driver.0.lock().unwrap().accept_limit = Some(1);
    let _v4 = TcpStream::connect((Ipv4Addr::LOCALHOST, v4_port)).unwrap();
    let start = Instant::now();
    while driver.0.lock().unwrap().accepted.is_empty() {
        net.poll(&mut driver, start.elapsed());
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "WARNING TIMEOUT dual-family first accept exceeded 5s"
        );
    }
    // The IPv6 entry is first: an idle family must not reserve the only slot
    // and prevent the IPv4 connection above from being admitted.
    let _v6 = TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, v6_port)).unwrap();
    for _ in 0..32 {
        net.poll(&mut driver, start.elapsed());
    }
    assert_eq!(
        driver.0.lock().unwrap().live.len(),
        1,
        "two address families must not reserve the same slot"
    );
    let old = driver.0.lock().unwrap().accepted[0].0;
    net.abort_connection(old);
    driver.on_closed(old, start.elapsed());
    while driver.0.lock().unwrap().accepted.len() < 2 {
        net.poll(&mut driver, start.elapsed());
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "WARNING TIMEOUT dual-family resumed accept exceeded 5s"
        );
    }
    assert_eq!(driver.0.lock().unwrap().live.len(), 1);
}

/// Wait (bounded, loud) until the ring holds at least `want` completions that `poll` has not reaped yet.
fn wait_cqes(n: &mut KNet, want: usize) {
    let start = Instant::now();
    loop {
        // deferred task work is only flushed by an enter (the core loop submits at the end of every iteration)
        n.submit();
        let mut cq = n.ring.completion();
        cq.sync();
        let have = cq.len();
        drop(cq);
        if have >= want {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "WARNING TIMEOUT wait_cqes exceeded 5s ({have} of {want} completions)"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// MSGR-5: the completion diagnostics time one reap batch, never each completion. A poll that handles a batch costs two
/// clock reads (`KNet::diag_clock`, counted in the test build) whatever the batch holds, and the batch is still
/// recorded: a batch of one completion keeps that completion's kind (the OSD work an input completion drives inline),
/// a larger one is reported as `batch`.
#[test]
fn the_completion_diagnostics_time_one_reap_batch_not_each_completion() {
    use std::os::fd::IntoRawFd;
    let (_, mut fds) = bind_free(1, &Steer::Hash, 128);
    let mut n = KNet::new(KCfg::default(), fds.remove(0)).unwrap();
    let mut d = Shared::default();
    let mut peers = Vec::new();
    for id in 1..=4u64 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let slot = n.add_conn(server.into_raw_fd(), id, false);
        n.arm_recv(slot);
        peers.push(peer);
    }
    n.submit();
    for p in &mut peers {
        p.write_all(b"x").unwrap();
    }
    let now = Duration::from_millis(1);
    wait_cqes(&mut n, peers.len());
    let rx = n.stats.rx_cqes;
    n.diag_clocks = 0;
    n.poll(&mut d, now);
    assert!(
        n.stats.rx_cqes - rx >= peers.len() as u64,
        "one batch of completions"
    );
    assert_eq!(
        n.diag_clocks, 2,
        "one clock pair per reap batch, not one per completion"
    );
    assert!(n.stats.cqe_peak_ns > 0, "the batch is recorded");
    assert_eq!(
        n.stats.cqe_peak_kind, K_BATCH,
        "a batch of several completions has no single kind"
    );

    n.diag_clocks = 0;
    n.stats.cqe_peak_ns = 0;
    n.stats.cqe_peak_kind = K_IGN;
    peers[0].write_all(b"y").unwrap();
    wait_cqes(&mut n, 1);
    let rx = n.stats.rx_cqes;
    n.poll(&mut d, now);
    assert_eq!(n.stats.rx_cqes - rx, 1, "one completion in the batch");
    assert_eq!(n.diag_clocks, 2);
    assert!(n.stats.cqe_peak_ns > 0, "the completion is recorded");
    assert_eq!(
        n.stats.cqe_peak_kind, K_RECV,
        "a batch of one keeps the completion's kind"
    );
}
