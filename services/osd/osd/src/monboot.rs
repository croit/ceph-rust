// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Short blocking mon sessions before a daemon runs (std::net, one thread, short timeouts): `croit-flashstore-tool` registration
//! (`osd new`) and the config bootstrap of the OSD daemon start (doc/spec/osd-lifecycle.md 2.7). A classic OSD fetches the
//! options the mon config db holds for it before it starts; croit-flashstore-osd does the same for the options it consumes before its
//! own mon session is up (the memory envelope, adr 0175 am. 2). [`osd_session`] builds the `osd.N` mon session of both;
//! [`run_mon`] drives it with the same per-iteration step the daemon pump uses (the `monloop` module).
use denc::types::EntityAddr;
use monc::{MonClient, MonEvent};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Dial target of an address of either family (spec ip-addressing 5).
pub(crate) fn sockaddr(a: &EntityAddr) -> Option<SocketAddr> {
    a.socket_addr()
}

pub(crate) fn dial(sa: SocketAddr) -> Result<TcpStream, bool> {
    match TcpStream::connect_timeout(&sa, Duration::from_millis(1500)) {
        Ok(s) => {
            s.set_nodelay(true).ok();
            s.set_nonblocking(true).ok();
            Ok(s)
        }
        Err(e) => {
            if e.kind() == std::io::ErrorKind::TimedOut {
                eprintln!("WARNING TIMEOUT tcp connect exceeded 1.5s ({sa})");
            }
            Err(e.kind() == std::io::ErrorKind::ConnectionRefused)
        }
    }
}

/// Read what is available; false = closed/error.
pub(crate) fn read_some(s: &mut TcpStream, buf: &mut [u8], mut f: impl FnMut(&[u8])) -> bool {
    loop {
        match s.read(buf) {
            Ok(0) => return false,
            Ok(n) => f(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return true,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

/// Blocking write with a timeout (mon client / shutdown flush only: a blocking write on the OSD data path
/// deadlocks two OSDs that write large messages to each other while neither reads).
pub(crate) fn write_all(s: &mut TcpStream, data: &[u8]) -> bool {
    let _ = s.set_nonblocking(false);
    let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
    let r = s.write_all(data);
    if let Err(e) = &r
        && ioerr::io_timed_out(e)
    {
        eprintln!(
            "WARNING TIMEOUT tcp write exceeded 0.5s ({} bytes, peer {:?})",
            data.len(),
            s.peer_addr().ok()
        );
    }
    let ok = r.is_ok();
    let _ = s.set_nonblocking(true);
    ok
}

/// The blocking session of [`run_mon`]: the client plus the `std::net` sockets it owns, so [`crate::monloop::step`]
/// runs the one mon sequence for it and for the daemon pump.
struct BootMon<'a, F> {
    mc: &'a mut MonClient,
    /// Start of the session: the clock of every client callback.
    t0: Instant,
    socks: HashMap<u64, TcpStream>,
    /// Receive buffer, allocated once.
    buf: Vec<u8>,
    f: F,
}

impl<F: FnMut(&mut MonClient, MonEvent) -> bool> crate::monloop::MonSession for BootMon<'_, F> {
    fn mon(&mut self) -> &mut MonClient {
        self.mc
    }

    fn mon_act(&mut self, c: monc::IoCmd) {
        let now = self.t0.elapsed();
        match c {
            monc::IoCmd::Dial { conn, target } => match sockaddr(&target).map(dial) {
                Some(Ok(s)) => {
                    self.socks.insert(conn, s);
                    self.mc.on_connected(conn, now);
                }
                _ => self.mc.on_closed(conn, now),
            },
            monc::IoCmd::Close { conn } => {
                self.socks.remove(&conn);
            }
        }
    }

    fn mon_transport(&mut self) {
        let ids: Vec<u64> = self.socks.keys().copied().collect();
        for id in ids {
            let now = self.t0.elapsed();
            let mc = &mut *self.mc;
            let Some(s) = self.socks.get_mut(&id) else {
                continue;
            };
            // each chunk goes to the client as it arrives: no copy of the received bytes
            let alive = read_some(s, &mut self.buf, |b| mc.on_bytes(id, b, now));
            if !alive {
                self.socks.remove(&id);
                self.mc.on_closed(id, now);
            }
        }
        for id in self.mc.conn_ids() {
            let out = self.mc.poll_output(id);
            if !out.is_empty()
                && let Some(s) = self.socks.get_mut(&id)
                && !write_all(s, &out)
            {
                self.socks.remove(&id);
                let now = self.t0.elapsed();
                self.mc.on_closed(id, now);
            }
        }
    }

    fn mon_timer(&mut self) {
        let now = self.t0.elapsed();
        if self.mc.next_timer().is_some_and(|d| d <= now) {
            self.mc.on_timer(now);
        }
    }

    fn mon_event(
        &mut self,
        ev: MonEvent,
        _pass: &mut crate::monloop::Pass,
    ) -> crate::monloop::Flow {
        if (self.f)(self.mc, ev) {
            crate::monloop::Flow::Done
        } else {
            crate::monloop::Flow::More
        }
    }
}

/// Drive a bare [`MonClient`]: dial/IO loop that calls `f` for every event until `f` returns true or `timeout` passes.
/// Returns false on timeout. The session is short and has no other event source, so its step runs without a work slice.
///
/// The daemon pump's bounded output and its superseded/owed handling have no counterpart here, on purpose: the daemon
/// driver pulls mon output on writability (output is not part of its step either), and superseded/owed are link-table
/// concerns of a daemon that holds peer sessions — a blocking session holds one mon connection and no links.
pub fn run_mon(
    mc: &mut MonClient,
    timeout: Duration,
    f: impl FnMut(&mut MonClient, MonEvent) -> bool,
) -> bool {
    let t0 = Instant::now();
    mc.start(t0.elapsed());
    let mut s = BootMon {
        mc,
        t0,
        socks: HashMap::new(),
        buf: vec![0u8; 1 << 16],
        f,
    };
    loop {
        let now = t0.elapsed();
        if crate::monloop::step(&mut s, &mut crate::monloop::Pass::unbounded()).flow
            == crate::monloop::Flow::Done
        {
            return true;
        }
        if now > timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Inputs of the `osd.N` mon session that its two builders resolve for themselves: identity, key, fsid, mon hosts, start
/// clock, seed and advertised addresses. Everything else is derived once in [`osd_session`].
#[derive(Debug)]
pub struct SessionInputs<'a> {
    pub whoami: i64,
    /// Own cephx secret; `None` = no key (cephx leaves the method lists,
    /// [`crate::auth::AuthLists::without_cephx`]).
    pub key: Option<cephx::CryptoKey>,
    /// Cluster fsid.
    pub fsid: denc::types::Uuid,
    /// Parsed mon hosts ([`monc::parse_mon_host`]).
    pub mon_host: Vec<denc::types::EntityAddrVec>,
    pub hostname: &'a str,
    /// Wall clock at the process' start (`monc::Config::wall_origin`, cephx stamps).
    pub wall_origin: Duration,
    /// Cookie/hunt seed of this session (each process its own).
    pub seed: u64,
    /// Our advertised addresses. `None` = none: the config bootstrap's session is not an OSD session yet, so it must not
    /// present an address the daemon does not hold.
    pub my_addrs: Option<denc::types::EntityAddrVec>,
    /// The daemon's local config: `ms_connection_idle_timeout`, `ms_mon_cluster_mode` and the auth method lists.
    pub local: &'a [(String, String)],
}

/// The `osd.N` mon session: the [`monc::Config`] plus the method lists it offers toward the mon and the warnings of
/// their derivation.
#[derive(Debug)]
pub struct OsdSession {
    pub cfg: monc::Config,
    /// Method lists for the OSD's peers; the mon session offers `auth_cluster_required` (`cluster`).
    pub auth: crate::auth::AuthLists,
    pub warnings: Vec<String>,
}

/// Build the one `osd.N` mon session of this OSD: the pre-daemon config bootstrap and the daemon's own session come from
/// here, so a session option added once reaches both. `get` answers `ms_crc_data`, the `mon_client_*` timers and
/// `mon_client_target_rank` from the caller's config level (the daemon: its layered config, the mon values fetched at boot
/// included; the bootstrap: the local config only, it is fetching the mon values).
pub fn osd_session<'a>(
    i: SessionInputs<'a>,
    get: impl Fn(&str) -> Option<&'a str>,
) -> Result<OsdSession, String> {
    let whoami = i32::try_from(i.whoami)
        .map_err(|_| format!("osd id {} out of the OSD id range", i.whoami))?;
    let have_key = i.key.is_some();
    let mut cfg = monc::Config::new(&format!("osd.{whoami}"), i.key);
    if i.mon_host.is_empty() {
        return Err("mon_host: no address".into());
    }
    cfg.mon_host = i.mon_host;
    cfg.fsid = i.fsid;
    cfg.hostname = i.hostname.to_owned();
    cfg.wall_origin = i.wall_origin;
    cfg.seed = i.seed;
    cfg.crc_data = get("ms_crc_data").is_none_or(crate::config::is_true);
    // `ms_connection_idle_timeout` (seconds, local config like `ms_mon_cluster_mode`): fixed at start, as in classic
    cfg.idle_timeout = crate::config::local_get(i.local, "ms_connection_idle_timeout")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|s| *s > 0)
        .map(Duration::from_secs)
        .unwrap_or(monc::Config::DEFAULT_IDLE_TIMEOUT);
    cfg.my_addrs = i.my_addrs;
    apply_mon_client(&mut cfg, get);
    let (mut auth, mut warnings) = crate::auth::AuthLists::from_local(i.local);
    if let Some(m) = crate::auth::mon_session_modes(i.local) {
        warnings.extend(
            m.unknown
                .into_iter()
                .map(|w| crate::auth::mode_warning("ms_mon_cluster_mode", &w)),
        );
        cfg.modes = m.modes;
    }
    // the method lists from the local config until the layered config exists (refreshed on every config change,
    // `refresh_obs_conf`): toward the mon an OSD offers `auth_cluster_required`
    if !have_key {
        auth = auth.without_cephx(whoami, &mut warnings)?;
    }
    cfg.methods = auth.cluster.clone();
    Ok(OsdSession {
        cfg,
        auth,
        warnings,
    })
}

/// The `mon_client_*` timers from the effective option values `get` (`None` = unset: the pinned default). Classic reads
/// them on every use, so the daemon applies them at start (bootstrap and daemon sessions) and on every config change
/// (doc/spec/osd-lifecycle.md 2.2-2.3). Durations: a value <= 0 is zero (a zero `mon_client_ping_timeout` disables
/// keepalive expiry, as does a negative one in classic), one beyond the clock range never fires. The backoff and the
/// multiples must be finite and > 0 (they divide and scale every hunt interval); another value keeps the default.
pub fn mon_client_timers<'a>(get: impl Fn(&str) -> Option<&'a str>) -> monc::Timers {
    let val = |k: &str| {
        get(k)
            .and_then(|v| v.trim().parse::<f64>().ok())
            .or_else(|| crate::schema::effective_default(k).and_then(|v| v.parse().ok()))
            .unwrap_or(0.0)
    };
    let dur = |k: &str| Duration::try_from_secs_f64(val(k).max(0.0)).unwrap_or(Duration::MAX);
    let factor = |k: &str| {
        Some(val(k))
            .filter(|v| v.is_finite() && *v > 0.0)
            .or_else(|| crate::schema::effective_default(k).and_then(|v| v.parse().ok()))
            .unwrap_or(1.0)
    };
    let count = |k: &str| val(k).max(0.0) as usize;
    monc::Timers {
        hunt_parallel: count("mon_client_hunt_parallel"),
        hunt_interval: dur("mon_client_hunt_interval"),
        hunt_backoff: factor("mon_client_hunt_interval_backoff"),
        hunt_max_multiple: factor("mon_client_hunt_interval_max_multiple"),
        hunt_min_multiple: factor("mon_client_hunt_interval_min_multiple"),
        ping_interval: dur("mon_client_ping_interval"),
        ping_timeout: dur("mon_client_ping_timeout"),
        log_interval: dur("mon_client_log_interval"),
        max_log_entries: count("mon_client_max_log_entries_per_message"),
    }
}

/// Every option [`mon_client_timers`] reads.
pub const MON_CLIENT_TIMER_KEYS: &[&str] = &[
    "mon_client_hunt_parallel",
    "mon_client_hunt_interval",
    "mon_client_hunt_interval_backoff",
    "mon_client_hunt_interval_max_multiple",
    "mon_client_hunt_interval_min_multiple",
    "mon_client_ping_interval",
    "mon_client_ping_timeout",
    "mon_client_log_interval",
    "mon_client_max_log_entries_per_message",
];

/// Start-time mon session options from `get` (as [`mon_client_timers`]): the timers plus `mon_client_target_rank`
/// (>= 0 pins that rank), which classic reads once when its mon client is built.
pub fn apply_mon_client<'a>(cfg: &mut monc::Config, get: impl Fn(&str) -> Option<&'a str>) {
    cfg.set_timers(mon_client_timers(&get));
    cfg.target_rank = get("mon_client_target_rank")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .and_then(|r| usize::try_from(r).ok());
}

/// How long `croit-flashstore-osd run` waits for the mon config before the daemon starts without it (the daemon's own mon session
/// waits as long for its first MConfig, `Osd` `WaitConfig`).
pub const BOOT_TIMEOUT: Duration = Duration::from_secs(10);

/// The options the mon config db holds for `cfg.entity`: one session that ends at the first MConfig (the mon sends one
/// for the `config` subscription, empty when the db holds nothing for the entity). `Err` = the mon refused the key, or no
/// MConfig within `timeout` (printed as a `WARNING TIMEOUT` line here).
pub fn fetch_config(
    cfg: monc::Config,
    timeout: Duration,
) -> Result<BTreeMap<String, String>, String> {
    let who = cfg.entity.clone();
    let mut mc = MonClient::new(cfg);
    let mut got: Option<Result<BTreeMap<String, String>, String>> = None;
    let finished = run_mon(&mut mc, timeout, |_, ev| {
        got = match ev {
            MonEvent::Config(c) => Some(Ok(c)),
            MonEvent::AuthFailed(w) => Some(Err(format!("mon auth failed: {w}"))),
            _ => None,
        };
        got.is_some()
    });
    match got {
        Some(r) => r,
        None => {
            debug_assert!(!finished);
            let e = format!(
                "mon config bootstrap exceeded {}s ({who})",
                timeout.as_secs()
            );
            eprintln!("WARNING TIMEOUT {e}");
            Err(e)
        }
    }
}

/// Mon config db options fetched at start ([`set_boot`]).
static BOOT: OnceLock<BTreeMap<String, String>> = OnceLock::new();

/// Record the mon config fetched before the daemon starts (once; a later call is ignored).
pub fn set_boot(c: BTreeMap<String, String>) {
    let _ = BOOT.set(c);
}

/// The mon config fetched before the daemon started; empty when none was (no OSD dir, mon refused or timed out).
pub fn boot() -> &'static BTreeMap<String, String> {
    static EMPTY: BTreeMap<String, String> = BTreeMap::new();
    BOOT.get().unwrap_or(&EMPTY)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cephx::{CryptoKey, KeyType};
    use denc::types::Time;

    const FSID: &str = "1d5c9f2e-8a1b-4c3d-9e7f-0a1b2c3d4e5f";

    /// Every listed timer option changes the timer set, and only the pinned defaults apply when nothing is set.
    #[test]
    fn mon_client_timers_read_every_listed_option() {
        let base = mon_client_timers(|_| None);
        assert_eq!(base, monc::Config::new("osd.0", None).timers());
        for k in MON_CLIENT_TIMER_KEYS {
            assert_ne!(mon_client_timers(|q| (q == *k).then_some("7")), base, "{k}");
        }
    }

    #[test]
    fn mon_client_values_follow_classic_semantics() {
        let t = mon_client_timers(|k| match k {
            "mon_client_ping_timeout" => Some("-1"),
            "mon_client_hunt_parallel" => Some("0"),
            "mon_client_hunt_interval_backoff" => Some("nan"),
            "mon_client_hunt_interval_max_multiple" => Some("inf"),
            "mon_client_log_interval" => Some("1e300"),
            _ => None,
        });
        assert_eq!(t.ping_timeout, Duration::ZERO, "<= 0 disables expiry");
        assert_eq!(t.hunt_parallel, 0, "0 = every candidate");
        assert_eq!(t.hunt_backoff, 1.5);
        assert_eq!(t.hunt_max_multiple, 10.0);
        assert_eq!(t.log_interval, Duration::MAX);
        let mut c = monc::Config::new("osd.0", None);
        apply_mon_client(&mut c, |k| (k == "mon_client_target_rank").then_some("2"));
        assert_eq!(c.target_rank, Some(2));
        apply_mon_client(&mut c, |k| (k == "mon_client_target_rank").then_some("-1"));
        assert_eq!(c.target_rank, None);
    }

    fn key() -> Option<CryptoKey> {
        Some(CryptoKey::generate(KeyType::Aes256Krb5, Time::now().to_wire()).unwrap())
    }

    /// One session from a local config, the way both callers build it (`get` = the local config here).
    fn sess(
        local: &[(String, String)],
        key: Option<CryptoKey>,
        mon: &str,
    ) -> Result<OsdSession, String> {
        osd_session(
            SessionInputs {
                whoami: 7,
                key,
                fsid: denc::types::Uuid::parse(FSID).unwrap(),
                mon_host: monc::parse_mon_host(mon).map_err(|e| format!("mon_host: {e}"))?,
                hostname: "h1",
                wall_origin: Duration::from_secs(1_700_000_000),
                seed: 42,
                my_addrs: None,
                local,
            },
            |k| crate::config::local_get(local, k),
        )
    }

    fn local(kv: &[(&str, &str)]) -> Vec<(String, String)> {
        kv.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// No key: the config carries none, cephx leaves the method list (auth-none spec 2.2); a list that leaves nothing is
    /// refused before any network.
    #[test]
    fn osd_config_without_a_key() {
        let l = local(&[
            ("auth_cluster_required", "none"),
            ("auth_service_required", "none"),
        ]);
        let s = sess(&l, None, "v2:127.0.0.1:3300").unwrap();
        assert!(s.cfg.key.is_none());
        assert_eq!(s.cfg.methods, [cephx::modes::AUTH_NONE]);
        assert_eq!(s.auth.cluster, [cephx::modes::AUTH_NONE]);
        assert!(
            s.warnings.iter().any(|w| w.contains("no cephx key")),
            "{:?}",
            s.warnings
        );
        let e = sess(&[], None, "v2:127.0.0.1:3300").unwrap_err();
        assert!(e.contains("auth_cluster_required"), "{e}");
    }

    /// The session is the OSD's own: entity and key, fsid, hostname, `ms_mon_cluster_mode` and its warnings.
    #[test]
    fn osd_config_from_the_osd_dir() {
        let l = local(&[("ms_mon_cluster_mode", "secure crc bogus")]);
        let s = sess(&l, key(), "v2:127.0.0.1:3300").unwrap();
        let c = &s.cfg;
        assert_eq!(c.entity, "osd.7");
        assert!(c.key.is_some());
        assert_eq!(c.fsid.to_string(), FSID);
        assert_eq!(c.hostname, "h1");
        assert_eq!(c.mon_host.len(), 1);
        assert_eq!(c.modes, cephx::modes::parse_modes("secure crc").modes);
        assert!(
            s.warnings
                .iter()
                .any(|w| w.contains("ms_mon_cluster_mode") && w.contains("bogus")),
            "{:?}",
            s.warnings
        );
        // an empty mon host is refused before any network
        assert!(sess(&[], key(), "").is_err());
    }

    /// `ms_crc_data`, `ms_connection_idle_timeout` and the mon client timers/rank are session settings of both callers:
    /// they come from the same options, once.
    #[test]
    fn session_settings_come_from_the_options() {
        let l = local(&[
            ("ms_crc_data", "false"),
            ("ms_connection_idle_timeout", "42"),
            ("mon_client_hunt_parallel", "7"),
            ("mon_client_target_rank", "2"),
        ]);
        let c = sess(&l, key(), "v2:127.0.0.1:3300").unwrap().cfg;
        assert!(!c.crc_data);
        assert_eq!(c.idle_timeout, Duration::from_secs(42));
        assert_eq!(c.timers().hunt_parallel, 7);
        assert_eq!(c.target_rank, Some(2));
        let d = monc::Config::new("osd.0", None);
        assert_eq!(d.idle_timeout, monc::Config::DEFAULT_IDLE_TIMEOUT);
        assert_eq!(d.idle_timeout, msgr2::Config::DEFAULT_IDLE_TIMEOUT);
    }

    /// No mon answers: the fetch gives up after its timeout (loud line), the caller starts without mon values.
    #[test]
    fn fetch_config_times_out_without_a_mon() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let c = sess(&[], key(), &format!("v2:127.0.0.1:{port}"))
            .unwrap()
            .cfg;
        let t0 = Instant::now();
        let e = fetch_config(c, Duration::from_millis(300)).unwrap_err();
        assert!(e.contains("mon config bootstrap exceeded"), "{e}");
        assert!(t0.elapsed() < Duration::from_secs(5));
    }
}
