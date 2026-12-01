// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Internal liveness of every core (osd-lifecycle 5.4 "internal watchdog", adr 0034 am. 5).
//!
//! Each core beats from its 1 s tick ([`Liveness::beat`]): a core whose loop is wedged (a handler spinning, a blocking
//! call) stops beating. A component that knows its core cannot make progress although the loop still turns (e.g. a
//! device wait without completions) withholds the beat in the tick instead of adding a second mechanism. A checker
//! thread outside the cores ([`Checker::check`], once per second) compares the beats against the limits core 0
//! publishes from `osd_op_thread_timeout` / `osd_op_thread_suicide_timeout`:
//! - a core without a beat for longer than `osd_op_thread_timeout` makes the OSD unhealthy: core 0 drops incoming heartbeat
//!   pings (peers report it down after the heartbeat grace) and does not boot again while unhealthy, and the checker
//!   prints `WARNING TIMEOUT core <n> progress exceeded <limit>s (...)` once per episode;
//! - past `osd_op_thread_suicide_timeout` (0 = never): the checker aborts the process (fatal-signal crash report, the
//!   service manager restarts it), as the classic OSD does.
//!
//! A core that fail-stops ([`Liveness::fatal`]) asks core 0 to mark the OSD down and exit. When core 0's loop does not
//! run (no beat for `osd_op_thread_timeout`, also when it never reached its first tick), the checker aborts with that
//! fail-stop reason instead of waiting for the suicide limit: the OSD never stays half-dead behind a wedged core 0, and
//! the crash report names the first failure.
//!
//! Each core also publishes the loop phase it is in together with the time it entered it ([`note_phase`] into its
//! [`Liveness::phase_slot`]): the stall lines name where the wedged core stopped (`in store poll since 16.2s`). The entry
//! time is one of the clock reads the loop already made anyway (`knet::kcore::step`'s `now` at its start, its
//! unconditional `phase_at` stamps); a phase whose start has no own read reuses the most recent one, so the reported age
//! is the time since that stamp and never less than the time actually spent in the phase. Both sides share one clock
//! origin: the `t0` the daemon hands to the cores (`KCore::new`, also `Osd::start`'s) is the one the checker counts from
//! (`Checker::check`'s `now`), so the checker subtracts the published entry time directly.
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

/// Cores a process can run (the cross-core link mask is a `u64`).
pub const MAX_CORES: usize = 64;

/// The loop phase a core publishes ([`note_phase`]); `rt`'s kernel loop sets it at the same boundaries the classic step
/// measures, so a stalled core names what it was doing instead of only how long it has been stuck.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Phase {
    /// Not in the loop (before its first iteration, after it left).
    None = 0,
    /// Socket reads and the OSD work they drive (`KNet::poll`).
    NetPoll,
    /// Flush of output queued for other cores / the sockets, the late apply before the store, and the output pass with
    /// its submit after the store (`flush_out` / `apply_late` / `output_pass` / `submit`).
    Output,
    /// Poll of the store's completions (`Osd::poll_store`).
    StorePoll,
    /// Cross-core message pump (`XPort::pump_with`).
    CrossCorePump,
    /// OSD timers (`Osd::on_timer`).
    Timers,
    /// Ring wait (or spin) of an idle iteration.
    IdleSleep,
}

impl Phase {
    /// All phases by id.
    const ALL: [Phase; 7] = [
        Phase::None,
        Phase::NetPoll,
        Phase::Output,
        Phase::StorePoll,
        Phase::CrossCorePump,
        Phase::Timers,
        Phase::IdleSleep,
    ];

    /// Name as the stall lines print it.
    pub fn name(self) -> &'static str {
        match self {
            Phase::None => "none",
            Phase::NetPoll => "net poll",
            Phase::Output => "output",
            Phase::StorePoll => "store poll",
            Phase::CrossCorePump => "cross-core pump",
            Phase::Timers => "timers",
            Phase::IdleSleep => "idle sleep",
        }
    }

    /// The phase a slot value holds (an unknown id reads as [`Phase::None`]).
    fn from_u64(v: u64) -> Phase {
        Self::ALL
            .get((v & PHASE_MASK) as usize)
            .copied()
            .unwrap_or(Phase::None)
    }
}

/// Bits of a phase slot below the entry time: the [`Phase`] id.
const PHASE_SHIFT: u32 = 8;
const PHASE_MASK: u64 = (1 << PHASE_SHIFT) - 1;

/// One core's phase slot, on its own line: every core stores into its slot several times per loop iteration, so slots
/// that shared a line would ping-pong it between the cores (false sharing). On x86_64 and aarch64 the adjacent-line
/// prefetcher pairs cache lines, so two positions need 128 bytes to stay apart.
#[cfg_attr(any(target_arch = "x86_64", target_arch = "aarch64"), repr(align(128)))]
#[cfg_attr(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    repr(align(64))
)]
#[derive(Debug)]
struct PhaseSlot(AtomicU64);

/// Publish `phase`, entered at `at` (the most recent clock read of the loop, on the core's own clock), to the core's
/// liveness slot ([`Liveness::phase_slot`]): one relaxed store, nothing else on the loop's path.
///
/// The checker turns the slot into `"; in <phase> since <age>s"`; an unsupervised core (no slot) publishes nothing. The
/// entry time is truncated to µs, so the age carries that one step of slack.
pub fn note_phase(slot: Option<&AtomicU64>, phase: Phase, at: Duration) {
    if let Some(s) = slot {
        s.store(
            ((at.as_micros() as u64) << PHASE_SHIFT) | phase as u64,
            Ordering::Relaxed,
        );
    }
}

/// Shared between the cores (writers) and the checker thread (reader).
#[derive(Debug)]
pub struct Liveness {
    beats: [AtomicU64; MAX_CORES],
    /// Blocking store wait each core is in (`store::sio::Wait` as u8; 0 = none), named by the stall warnings.
    waits: [AtomicU8; MAX_CORES],
    /// Loop phase each core is in and when it entered it ([`Phase`] in the low 8 bits, the core's clock in µs above;
    /// 0 = not in the loop), named by the stall warnings. One line per core ([`PhaseSlot`]): the writers run on
    /// different cores.
    phases: [PhaseSlot; MAX_CORES],
    timeout_ms: AtomicU64,
    suicide_ms: AtomicU64,
    unhealthy: AtomicBool,
    /// First fail-stop of any core: (core, reason).
    fatal: OnceLock<(usize, String)>,
}

/// The process-wide instance the daemon hands to its cores (`Osd::set_liveness`).
pub static LIVENESS: Liveness = Liveness::new();

impl Default for Liveness {
    fn default() -> Self {
        Self::new()
    }
}

impl Liveness {
    pub const fn new() -> Self {
        Self {
            beats: [const { AtomicU64::new(0) }; MAX_CORES],
            waits: [const { AtomicU8::new(0) }; MAX_CORES],
            phases: [const { PhaseSlot(AtomicU64::new(0)) }; MAX_CORES],
            timeout_ms: AtomicU64::new(15_000),
            suicide_ms: AtomicU64::new(150_000),
            unhealthy: AtomicBool::new(false),
            fatal: OnceLock::new(),
        }
    }

    /// Core `core` made progress (its tick ran).
    pub fn beat(&self, core: usize) {
        if let Some(b) = self.beats.get(core) {
            b.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The slot `core`'s thread publishes its blocking store waits to (`store::sio::bind_wait_slot`).
    pub fn wait_slot(&self, core: usize) -> Option<&AtomicU8> {
        self.waits.get(core)
    }

    /// The slot `core`'s thread publishes its loop phase and its entry time to ([`note_phase`]).
    pub fn phase_slot(&self, core: usize) -> Option<&AtomicU64> {
        self.phases.get(core).map(|s| &s.0)
    }

    /// `"; in <phase> since <age>s"` while `core`'s loop is in a phase, else empty.
    fn phase_note(&self, core: usize, now: Duration) -> String {
        let v = self.phases[core].0.load(Ordering::Relaxed);
        match Phase::from_u64(v) {
            Phase::None => String::new(),
            p => format!(
                "; in {} since {:.1}s",
                p.name(),
                now.saturating_sub(Duration::from_micros(v >> PHASE_SHIFT))
                    .as_secs_f64()
            ),
        }
    }

    /// `"; in store wait: <what>"` while `core` is in a blocking store wait, else empty.
    fn wait_note(&self, core: usize) -> String {
        match store::sio::Wait::from_u8(self.waits[core].load(Ordering::Relaxed)) {
            store::sio::Wait::None => String::new(),
            w => format!("; in store wait: {}", w.name()),
        }
    }

    /// Progress counter of `core` (a stalled core stops moving it); `None` outside `MAX_CORES`.
    pub fn beat_count(&self, core: usize) -> Option<u64> {
        self.beats.get(core).map(|b| b.load(Ordering::Relaxed))
    }

    /// Core 0: current limits (seconds, fractions allowed; suicide 0 = off).
    pub fn set_limits(&self, timeout: f64, suicide: f64) {
        let ms = |s: f64| (s.max(0.0) * 1000.0) as u64;
        self.timeout_ms.store(ms(timeout), Ordering::Relaxed);
        self.suicide_ms.store(ms(suicide), Ordering::Relaxed);
    }

    /// The progress limit in force (`osd_op_thread_timeout`, default 15 s): the bound a component reports a wait on
    /// the other cores at.
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms.load(Ordering::Relaxed))
    }

    /// Core `core` fail-stops (its PGs stop, core 0 marks the OSD down and exits). The first reason wins; the checker
    /// aborts with it when core 0's loop stops beating before the exit.
    pub fn fatal(&self, core: usize, why: &str) {
        // a later fail-stop keeps the first reason: that one names the failure
        let _ = self.fatal.set((core, why.to_owned()));
    }

    /// Some core missed its progress limit (set by the checker).
    pub fn unhealthy(&self) -> bool {
        self.unhealthy.load(Ordering::Relaxed)
    }

    /// Core 0 has ticked at least once (store open, loop running).
    pub fn started(&self) -> bool {
        self.beats[0].load(Ordering::Relaxed) != 0
    }
}

/// What the checker decided this round.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Healthy,
    Unhealthy,
    /// Abort the process: `core` exceeded the suicide limit.
    Suicide {
        core: usize,
    },
    /// Abort the process: `core` fail-stopped and core 0, which stops the OSD, missed `osd_op_thread_timeout`.
    Fatal {
        core: usize,
    },
}

/// One core as the checker last saw it.
#[derive(Debug, Clone, Copy)]
struct CoreSeen {
    /// Last beat counter value.
    beat: u64,
    /// Checker time when `beat` last changed.
    since: Duration,
    /// The stall warning of this episode was printed.
    warned: bool,
}

/// Per-core last beat and when it last changed (checker-thread state).
#[derive(Debug)]
pub struct Checker {
    seen: [CoreSeen; MAX_CORES],
}

impl Default for Checker {
    fn default() -> Self {
        Self {
            seen: [CoreSeen {
                beat: 0,
                since: Duration::ZERO,
                warned: false,
            }; MAX_CORES],
        }
    }
}

impl Checker {
    /// One round at checker time `now` (the cores' clock origin: their phase entry times are subtracted from it);
    /// `warn` receives the loud timeout lines, which name the wedged core's loop phase and blocking store wait.
    pub fn check(&mut self, l: &Liveness, now: Duration, mut warn: impl FnMut(&str)) -> Verdict {
        let timeout = l.timeout();
        let suicide = l.suicide_ms.load(Ordering::Relaxed);
        let mut verdict = Verdict::Healthy;
        for (core, seen) in self.seen.iter_mut().enumerate() {
            let b = l.beats[core].load(Ordering::Relaxed);
            if b != seen.beat {
                if seen.warned {
                    warn(&format!(
                        "core {core} progress resumed after {:.1}s",
                        now.saturating_sub(seen.since).as_secs_f64()
                    ));
                }
                seen.beat = b;
                seen.since = now;
                seen.warned = false;
                continue;
            }
            // a core that never beat is still starting (covered by the service start timeout); a fail-stop that is
            // already pending cannot wait for that: a core 0 that never got going carries none out either
            if b == 0 && !(core == 0 && l.fatal.get().is_some()) {
                continue;
            }
            let stalled = now.saturating_sub(seen.since);
            // a pending fail-stop names the abort, also past the suicide limit (core 0's loop is what carries it out)
            if core == 0
                && stalled > timeout
                && let Some((fc, why)) = l.fatal.get()
            {
                warn(&format!(
                    "WARNING TIMEOUT core 0 progress exceeded {}s (fail-stop of core {fc} not carried out: {why}; aborting{}{})",
                    timeout.as_secs_f64(),
                    l.phase_note(0, now),
                    l.wait_note(0)
                ));
                return Verdict::Fatal { core: *fc };
            }
            if suicide > 0 && stalled > Duration::from_millis(suicide) {
                let limit_s = suicide as f64 / 1000.0;
                warn(&format!(
                    "WARNING TIMEOUT core {core} progress exceeded {limit_s}s (osd_op_thread_suicide_timeout: aborting{}{})",
                    l.phase_note(core, now),
                    l.wait_note(core)
                ));
                return Verdict::Suicide { core };
            }
            if stalled > timeout {
                if !seen.warned {
                    seen.warned = true;
                    warn(&format!(
                        "WARNING TIMEOUT core {core} progress exceeded {}s (osd_op_thread_timeout: heartbeat pings dropped{}{})",
                        timeout.as_secs_f64(),
                        l.phase_note(core, now),
                        l.wait_note(core)
                    ));
                }
                verdict = Verdict::Unhealthy;
            }
        }
        l.unhealthy
            .store(verdict != Verdict::Healthy, Ordering::Relaxed);
        verdict
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(x: u64) -> Duration {
        Duration::from_secs(x)
    }

    /// C4: a stalled worker core (not core 0) makes the OSD unhealthy after the op-thread timeout and aborts it after
    /// the suicide timeout; it recovers when the core beats again.
    #[test]
    fn stalled_worker_core_goes_unhealthy_then_suicide() {
        let l = Liveness::new();
        let mut c = Checker::default();
        let mut lines = Vec::new();
        l.beat(0);
        l.beat(3);
        assert_eq!(
            c.check(&l, s(0), |w| lines.push(w.to_owned())),
            Verdict::Healthy
        );
        for t in 1..=16 {
            l.beat(0); // core 0 keeps going, core 3 is wedged
            let v = c.check(&l, s(t), |w| lines.push(w.to_owned()));
            assert_eq!(v == Verdict::Unhealthy, t >= 16, "t={t}");
        }
        assert!(l.unhealthy());
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].starts_with("WARNING TIMEOUT core 3 progress exceeded 15s"),
            "{lines:?}"
        );
        // recovers
        l.beat(3);
        assert_eq!(
            c.check(&l, s(17), |w| lines.push(w.to_owned())),
            Verdict::Healthy
        );
        assert!(!l.unhealthy());
        // wedged for good: suicide after 150 s
        let mut v = Verdict::Healthy;
        for t in 18..=170 {
            l.beat(0);
            v = c.check(&l, s(t), |w| lines.push(w.to_owned()));
            if matches!(v, Verdict::Suicide { .. }) {
                assert_eq!(t, 168);
                break;
            }
        }
        assert_eq!(v, Verdict::Suicide { core: 3 });
        assert!(lines.last().unwrap().contains("exceeded 150s"));
    }

    #[test]
    fn limits_follow_config_and_zero_suicide_never_aborts() {
        let l = Liveness::new();
        l.set_limits(2.5, 0.0);
        let mut c = Checker::default();
        l.beat(1);
        c.check(&l, s(0), |_| {});
        assert_eq!(c.check(&l, s(2), |_| {}), Verdict::Healthy);
        assert_eq!(c.check(&l, s(3), |_| {}), Verdict::Unhealthy);
        assert_eq!(c.check(&l, s(100_000), |_| {}), Verdict::Unhealthy);
    }

    /// OSD-2: a worker's fail-stop with core 0 wedged aborts once core 0 misses the op-thread timeout (not after the
    /// 150 s suicide limit) and names the fail-stop reason; with core 0 beating the graceful exit is left to it.
    #[test]
    fn fail_stop_with_core_0_wedged_aborts_at_the_op_thread_timeout() {
        let l = Liveness::new();
        let mut c = Checker::default();
        let mut lines = Vec::new();
        l.beat(0);
        l.beat(3);
        c.check(&l, s(0), |w| lines.push(w.to_owned()));
        l.fatal(3, "local store failure: x");
        l.fatal(5, "later");
        // core 0 beats: it carries out the mark-down and exit
        for t in 1..=30 {
            l.beat(0);
            l.beat(3);
            assert_eq!(
                c.check(&l, s(t), |w| lines.push(w.to_owned())),
                Verdict::Healthy
            );
        }
        // core 0 wedged
        let mut v = Verdict::Healthy;
        for t in 31..=60 {
            l.beat(3);
            v = c.check(&l, s(t), |w| lines.push(w.to_owned()));
            if v != Verdict::Healthy {
                assert_eq!(t, 46, "{v:?}");
                break;
            }
        }
        assert_eq!(v, Verdict::Fatal { core: 3 });
        let last = lines.last().unwrap();
        assert!(
            last.starts_with("WARNING TIMEOUT core 0 progress exceeded 15s (fail-stop of core 3 not carried out: local store failure: x; aborting"),
            "{last}"
        );
    }

    /// OSD-2, boot window: core 0 wedged before its first tick still carries no fail-stop out, so the checker aborts
    /// at `osd_op_thread_timeout` naming the worker's reason (not at the suicide limit, not at the service start timeout).
    #[test]
    fn fail_stop_before_core_0_first_beat_aborts_at_the_op_thread_timeout() {
        let l = Liveness::new();
        let mut c = Checker::default();
        let mut lines = Vec::new();
        l.beat(2);
        c.check(&l, s(0), |w| lines.push(w.to_owned()));
        l.fatal(2, "local store failure: booting worker");
        let mut v = Verdict::Healthy;
        for t in 1..=20 {
            l.beat(2);
            v = c.check(&l, s(t), |w| lines.push(w.to_owned()));
            if v != Verdict::Healthy {
                assert_eq!(t, 16, "{v:?}");
                break;
            }
        }
        assert_eq!(v, Verdict::Fatal { core: 2 });
        let last = lines.last().unwrap();
        assert!(
            last.starts_with("WARNING TIMEOUT core 0 progress exceeded 15s (fail-stop of core 2 not carried out: local store failure: booting worker; aborting"),
            "{last}"
        );
    }

    /// The stall warnings name the blocking store wait the wedged core is in (adr 0754-store-waits-drive-the-core).
    #[test]
    fn stall_warnings_name_the_cores_store_wait() {
        let l = Liveness::new();
        let mut c = Checker::default();
        let mut lines = Vec::new();
        l.beat(0);
        l.beat(2);
        c.check(&l, s(0), |w| lines.push(w.to_owned()));
        l.wait_slot(2)
            .unwrap()
            .store(store::sio::Wait::CommitAck as u8, Ordering::Relaxed);
        for t in 1..=151 {
            l.beat(0);
            c.check(&l, s(t), |w| lines.push(w.to_owned()));
        }
        assert_eq!(lines.len(), 2, "{lines:?}");
        for line in &lines {
            assert!(line.ends_with("; in store wait: commit ack)"), "{line}");
        }
        // core 0 is in no store wait: no note
        l.wait_slot(2).unwrap().store(0, Ordering::Relaxed);
        assert_eq!(l.wait_note(0), "");
    }

    /// NET-2: the stall warnings name the loop phase the wedged core stopped in and its age (adr 0034 am. 9), on the
    /// one clock origin the cores and the checker share, and still carry the existing prefix and the store wait.
    #[test]
    fn stall_warnings_name_the_cores_phase_and_its_age() {
        let l = Liveness::new();
        let mut c = Checker::default();
        let mut lines = Vec::new();
        l.beat(0);
        l.beat(3);
        c.check(&l, s(0), |w| lines.push(w.to_owned()));
        // core 3 entered its store poll at 0.4 s of its own clock and did not come back
        note_phase(
            l.phase_slot(3),
            Phase::StorePoll,
            Duration::from_millis(400),
        );
        for t in 1..=16 {
            l.beat(0);
            c.check(&l, s(t), |w| lines.push(w.to_owned()));
        }
        assert_eq!(lines.len(), 1, "{lines:?}");
        let line = &lines[0];
        assert!(
            line.starts_with(
                "WARNING TIMEOUT core 3 progress exceeded 15s (osd_op_thread_timeout: heartbeat pings dropped; in store poll since "
            ),
            "{line}"
        );
        // 16 s of checker time - 0.4 s of core time
        assert!(line.contains("; in store poll since 15.6s"), "{line}");
        // the store wait follows the phase, as before
        l.wait_slot(3)
            .unwrap()
            .store(store::sio::Wait::CommitAck as u8, Ordering::Relaxed);
        lines.clear();
        for t in 17..=151 {
            l.beat(0);
            c.check(&l, s(t), |w| lines.push(w.to_owned()));
        }
        let suicide = lines.last().unwrap();
        assert!(
            suicide.starts_with(
                "WARNING TIMEOUT core 3 progress exceeded 150s (osd_op_thread_suicide_timeout: aborting; in store poll since "
            ),
            "{suicide}"
        );
        assert!(
            suicide.ends_with("; in store wait: commit ack)"),
            "{suicide}"
        );
        // a core that is not in the loop prints no phase
        assert_eq!(l.phase_note(2, s(9)), "");
    }
}
