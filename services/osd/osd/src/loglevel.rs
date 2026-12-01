// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Per-subsystem debug levels, stock `debug_<subsys>` (spec ops-observability 6.9): `N` is the level written to the
//! log, `M` the level kept in the recent ring (`log dump`, crash tail) when the log level does not show it; a message
//! at level `L` is written when `L <= N` and gathered when `L <= M`. One atomic per subsystem: a disabled message
//! costs one relaxed load and one compare and builds no text ([`dout!`]). [`Levels`] belongs to one core and is
//! refreshed from the config on every change (`Osd::obs_log`), so `ceph tell osd.N config set debug_ms 10` and
//! `injectargs --debug_ms 10` take effect at once.
use std::sync::atomic::{AtomicU32, Ordering};

/// A log subsystem of this OSD: one per stock `debug_<subsys>` option that has a logging counterpart here. The
/// options without one (`debug_compressor`, `debug_rocksdb`, ...) stay `not_applicable` in [`crate::optclass`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subsys {
    Asok,
    Auth,
    Bluestore,
    CephDedup,
    Crush,
    Heartbeatmap,
    Mclock,
    Mgrc,
    Monc,
    Ms,
    Optracker,
    Osd,
    Perfcounter,
    Reserver,
    Throttle,
    Trace,
}

impl Subsys {
    /// Every subsystem, in discriminant order (the order of [`LEVEL_OPTIONS`]).
    pub const ALL: [Subsys; 16] = [
        Subsys::Asok,
        Subsys::Auth,
        Subsys::Bluestore,
        Subsys::CephDedup,
        Subsys::Crush,
        Subsys::Heartbeatmap,
        Subsys::Mclock,
        Subsys::Mgrc,
        Subsys::Monc,
        Subsys::Ms,
        Subsys::Optracker,
        Subsys::Osd,
        Subsys::Perfcounter,
        Subsys::Reserver,
        Subsys::Throttle,
        Subsys::Trace,
    ];

    /// The `debug_<subsys>` option of this subsystem.
    pub fn config(self) -> &'static str {
        match self {
            Subsys::Asok => "debug_asok",
            Subsys::Auth => "debug_auth",
            Subsys::Bluestore => "debug_bluestore",
            Subsys::CephDedup => "debug_ceph_dedup",
            Subsys::Crush => "debug_crush",
            Subsys::Heartbeatmap => "debug_heartbeatmap",
            Subsys::Mclock => "debug_mclock",
            Subsys::Mgrc => "debug_mgrc",
            Subsys::Monc => "debug_monc",
            Subsys::Ms => "debug_ms",
            Subsys::Optracker => "debug_optracker",
            Subsys::Osd => "debug_osd",
            Subsys::Perfcounter => "debug_perfcounter",
            Subsys::Reserver => "debug_reserver",
            Subsys::Throttle => "debug_throttle",
            Subsys::Trace => "debug_trace",
        }
    }

    /// The stock default `N/M` of [`Self::config`].
    pub fn default(self) -> Level {
        match self {
            Subsys::Asok => Level::new(1, 5),
            Subsys::Auth => Level::new(1, 5),
            Subsys::Bluestore => Level::new(1, 5),
            Subsys::CephDedup => Level::new(0, 5),
            Subsys::Crush => Level::new(1, 1),
            Subsys::Heartbeatmap => Level::new(1, 5),
            Subsys::Mclock => Level::new(1, 5),
            Subsys::Mgrc => Level::new(1, 5),
            Subsys::Monc => Level::new(0, 10),
            Subsys::Ms => Level::new(0, 0),
            Subsys::Optracker => Level::new(0, 5),
            Subsys::Osd => Level::new(1, 5),
            Subsys::Perfcounter => Level::new(1, 5),
            Subsys::Reserver => Level::new(1, 1),
            Subsys::Throttle => Level::new(1, 1),
            Subsys::Trace => Level::new(1, 5),
        }
    }

    /// The subsystem of a `debug_<subsys>` option name, `None` for any other name.
    pub fn from_config(name: &str) -> Option<Subsys> {
        Subsys::ALL.into_iter().find(|s| s.config() == name)
    }

    fn idx(self) -> usize {
        self as usize
    }
}

/// The `debug_<subsys>` options of [`Subsys::ALL`], in the same order (the config observer's keys).
pub const LEVEL_OPTIONS: [&str; Subsys::ALL.len()] = [
    "debug_asok",
    "debug_auth",
    "debug_bluestore",
    "debug_ceph_dedup",
    "debug_crush",
    "debug_heartbeatmap",
    "debug_mclock",
    "debug_mgrc",
    "debug_monc",
    "debug_ms",
    "debug_optracker",
    "debug_osd",
    "debug_perfcounter",
    "debug_reserver",
    "debug_throttle",
    "debug_trace",
];

/// The `N/M` levels of one subsystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Level {
    /// Written to the log when the message level is at most this.
    pub log: u8,
    /// Kept in the recent ring when the message level is at most this.
    pub gather: u8,
}

impl Level {
    pub const fn new(log: u8, gather: u8) -> Level {
        Level { log, gather }
    }

    /// `N` or `N/M` (both 0-255); `M` defaults to `N` when absent. Anything else is an error with the reason.
    pub fn parse(s: &str) -> Result<Level, String> {
        let t = s.trim();
        let bad = || format!("expected a level 'N' or 'N/M' (N, M = 0-255), got '{s}'");
        let num = |x: &str| -> Result<u8, String> {
            let x = x.trim();
            if x.is_empty() || !x.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            x.parse::<u8>().map_err(|_| bad())
        };
        match t.split_once('/') {
            Some((n, m)) => {
                let log = num(n)?;
                Ok(Level::new(log, num(m)?))
            }
            None => {
                let log = num(t)?;
                Ok(Level::new(log, log))
            }
        }
    }

    /// The canonical `N/M` text: what the config stores and `config get` answers (stock's `debug` type).
    pub fn text(self) -> String {
        format!("{}/{}", self.log, self.gather)
    }
}

/// What a message at a level is wanted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    /// Neither the log nor the gather level allows it.
    No,
    /// Only the gather level allows it: recent ring, no sink.
    Ring,
    /// The log level allows it.
    Write,
}

/// The debug levels of one core: one atomic per subsystem (relaxed, no lock).
#[derive(Debug)]
pub struct Levels([AtomicU32; Subsys::ALL.len()]);

impl Levels {
    /// The stock defaults (what a core uses until `Osd::obs_log` reads the config).
    pub fn new() -> Levels {
        Levels(std::array::from_fn(|i| {
            AtomicU32::new(pack(Subsys::ALL[i].default()))
        }))
    }

    pub fn get(&self, s: Subsys) -> Level {
        unpack(self.0[s.idx()].load(Ordering::Relaxed))
    }

    pub fn set(&self, s: Subsys, l: Level) {
        self.0[s.idx()].store(pack(l), Ordering::Relaxed);
    }

    /// Write, gather only or drop a message of `s` at `level`.
    pub fn want(&self, s: Subsys, level: u8) -> Want {
        let v = self.0[s.idx()].load(Ordering::Relaxed);
        if level <= v as u8 {
            Want::Write
        } else if level <= (v >> 8) as u8 {
            Want::Ring
        } else {
            Want::No
        }
    }
}

impl Default for Levels {
    fn default() -> Levels {
        Levels::new()
    }
}

/// `log` in the low byte, `gather` in the next one (one atomic load per message).
fn pack(l: Level) -> u32 {
    u32::from(l.log) | u32::from(l.gather) << 8
}

fn unpack(v: u32) -> Level {
    Level::new(v as u8, (v >> 8) as u8)
}

/// Log a message of subsystem `$sub` at level `$lvl` on `$osd` (the OSD, i.e. `self`): the text is built only when
/// the level wants it, written when `debug_<subsys>`'s N allows it and gathered when its M does.
macro_rules! dout {
    ($osd:expr, $sub:expr, $lvl:expr, $($arg:tt)*) => {{
        let sub = $sub;
        let lvl = $lvl;
        if $osd.dout_wanted(sub, lvl) {
            let text = format!($($arg)*);
            $osd.dlog(sub, lvl, text);
        }
    }};
}
pub(crate) use dout;

#[cfg(test)]
mod tests {
    use super::*;

    /// `N` means `N/N`; `N/M` keeps both; an empty, signed, non-numeric, out-of-range or over-slash value is refused
    /// with the reason (never silently defaulted).
    #[test]
    fn level_parsing_accepts_n_and_n_over_m_and_rejects_bad_input() {
        assert_eq!(Level::parse("10"), Ok(Level::new(10, 10)));
        assert_eq!(Level::parse("10/5"), Ok(Level::new(10, 5)));
        assert_eq!(Level::parse(" 0 / 0 "), Ok(Level::new(0, 0)));
        assert_eq!(Level::parse("255/255"), Ok(Level::new(255, 255)));
        for bad in [
            "", " ", "x", "1x", "-1", "1/", "/1", "1/2/3", "256", "1/256", "1.5", "1 / x",
        ] {
            let e = Level::parse(bad).expect_err(bad);
            assert!(e.contains("expected a level"), "{bad}: {e}");
        }
        assert_eq!(Level::new(10, 5).text(), "10/5");
        assert_eq!(Level::new(10, 10).text(), "10/10");
    }

    /// The subsystem table: every variant is in [`Subsys::ALL`] at its discriminant, the option names are the
    /// subsystems' (`debug_<name>`), and no two rows collide.
    #[test]
    fn subsystems_and_their_options_are_one_table() {
        for (i, s) in Subsys::ALL.iter().enumerate() {
            assert_eq!(s.idx(), i, "{s:?} is not at its discriminant");
            assert_eq!(Subsys::from_config(s.config()), Some(*s));
            assert_eq!(LEVEL_OPTIONS[i], s.config());
            assert_eq!(s.default(), Level::parse(&s.default().text()).unwrap());
        }
        assert_eq!(Subsys::from_config("debug_compressor"), None);
        assert_eq!(Subsys::from_config("osd_max_backfills"), None);
        let mut names: Vec<&str> = Subsys::ALL.iter().map(|s| s.config()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Subsys::ALL.len());
    }

    /// A message is written at or below N, gathered between N and M, dropped above M; `N` alone sets `M = N`.
    #[test]
    fn a_level_writes_gathers_or_drops_by_n_and_m() {
        let l = Levels::new();
        l.set(Subsys::Ms, Level::new(5, 10));
        assert_eq!(l.want(Subsys::Ms, 0), Want::Write);
        assert_eq!(l.want(Subsys::Ms, 5), Want::Write);
        assert_eq!(l.want(Subsys::Ms, 6), Want::Ring);
        assert_eq!(l.want(Subsys::Ms, 10), Want::Ring);
        assert_eq!(l.want(Subsys::Ms, 11), Want::No);
        l.set(Subsys::Ms, Level::new(0, 0));
        assert_eq!(l.want(Subsys::Ms, 0), Want::Write);
        assert_eq!(l.want(Subsys::Ms, 1), Want::No);
        // the stock defaults: debug_osd 1/5 shows levels 0-1 and gathers 2-5
        assert_eq!(l.get(Subsys::Osd), Level::new(1, 5));
        assert_eq!(l.want(Subsys::Osd, 1), Want::Write);
        assert_eq!(l.want(Subsys::Osd, 3), Want::Ring);
        assert_eq!(l.want(Subsys::Osd, 6), Want::No);
    }
}
