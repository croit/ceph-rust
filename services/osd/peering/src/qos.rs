// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Per-core op QoS (adr 0752-op-qos-behaviour, spec op-qos.md): the share of client, background recovery and background
//! best-effort work on one core under contention, without an op queue.
//!
//! Client ops always run when they arrive (thread per core, run to completion, adr 0006); they are only *charged*.
//! Background work asks [`Qos::admit`] before it starts a unit (a recovery dispatch, a snap trim round, a scrub chunk,
//! a PG deletion step) and is charged when admitted. Three tags per class, in the reservation / weight / limit model of
//! classic's mclock profiles:
//!
//! * `r` (ns): the class is below its reservation rate when `r <= now`: it goes regardless of the others.
//! * `l` (ns): the class is above its limit rate while `l > now`: it waits until `l`, contended or not.
//! * `p` (virtual, bytes / weight): between classes that are backlogged at the same time the one with the smaller next
//!   start tag goes (start-time fair queuing): their bytes split by weight. Work admitted by its reservation does not
//!   move `p`.
//!
//! A class is backlogged when it was charged or held in this or the previous loop iteration of the core
//! ([`Qos::next_iteration`]): the queue-free form of "an item of that class is queued". A background class without
//! a backlogged competitor goes (work conserving). A class held at its limit is not weighed at all (classic
//! `AtLimit::Wait`: neither does it go, nor does it hold another class back), so a limited background class never
//! throttles the other one. Work whose priority is at or above `osd_op_queue_cut_off` is strict: never held, never
//! charged. O(1) per call, no allocation, no lock.

use crate::types::{Mono, SEC};

/// Scheduling class of charged work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Client = 0,
    Recovery = 1,
    BestEffort = 2,
}

impl Class {
    pub const ALL: [Class; 3] = [Class::Client, Class::Recovery, Class::BestEffort];
    /// Classic's class name (`dump_op_pq_state`, perf counters).
    pub fn name(self) -> &'static str {
        match self {
            Class::Client => "client",
            Class::Recovery => "background_recovery",
            Class::BestEffort => "background_best_effort",
        }
    }
    /// Short name in counter names (`mclock_<short>_queue_len`, `qos_<short>_*`), as classic's mclock loggers use.
    pub fn short(self) -> &'static str {
        match self {
            Class::Client => "client",
            Class::Recovery => "recovery",
            Class::BestEffort => "best_effort",
        }
    }
}

/// Kind of background unit: its class (mclock) or its own priority and cost (wpq).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Work {
    Recovery = 0,
    SnapTrim = 1,
    Scrub = 2,
    PgDelete = 3,
}

/// Reservation, weight and limit of one class on this core. `res` / `lim` in bytes per second, 0 = none / unlimited.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClassQos {
    pub res: f64,
    pub wgt: u64,
    pub lim: f64,
}

/// `osd_mclock_profile` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Balanced,
    HighClientOps,
    HighRecoveryOps,
    Custom,
}

impl Profile {
    pub fn parse(s: &str) -> Option<Profile> {
        Some(match s {
            "balanced" => Profile::Balanced,
            "high_client_ops" => Profile::HighClientOps,
            "high_recovery_ops" => Profile::HighRecoveryOps,
            "custom" => Profile::Custom,
            _ => return None,
        })
    }

    /// Fractions of capacity (res, wgt, lim; lim 0 = unlimited) for client, recovery, best effort (spec op-qos.md 3.1).
    /// `None` for `custom` (the `osd_mclock_scheduler_*` options).
    pub fn table(self) -> Option<[(f64, u64, f64); 3]> {
        Some(match self {
            Profile::Balanced => [(0.5, 1, 0.0), (0.5, 1, 0.0), (0.05, 2, 0.9)],
            Profile::HighClientOps => [(0.6, 2, 0.0), (0.4, 1, 0.0), (0.05, 4, 0.7)],
            Profile::HighRecoveryOps => [(0.3, 1, 0.0), (0.7, 2, 0.0), (0.05, 2, 0.0)],
            Profile::Custom => return None,
        })
    }
}

/// What the scheduler applies (built from the config by the daemon).
#[derive(Clone, Debug, PartialEq)]
pub struct QosCfg {
    /// `osd_op_queue = mclock_scheduler`: classes with reservation / weight / limit; else wpq: per-unit priority as
    /// weight and the configured per-unit cost, no reservation or limit.
    pub mclock: bool,
    /// Indexed by [`Class`].
    pub class: [ClassQos; 3],
    /// mclock: the smallest cost of any unit (bandwidth / IOPS capacity, classic `cost_per_io`).
    pub min_cost: u64,
    /// `osd_op_queue_cut_off` as a priority: work at or above it is strict.
    pub cut_off: u32,
    /// `osd_recovery_max_single_start`: objects one PG starts per admitted recovery dispatch.
    pub single_start: usize,
    /// wpq, indexed by [`Work`]: (priority, cost per unit).
    pub wpq: [(u32, u64); 4],
    /// mclock cost of a scrub chunk without objects (`osd_scrub_event_cost`) and of one deleted object
    /// (`osd_pg_delete_cost`).
    pub scrub_event_cost: u64,
    pub pg_delete_cost: u64,
    /// `osd_client_op_priority`: the priority of an operator-requested scrub (classic boosts it to the client's).
    pub client_op_priority: u32,
}

/// Capacity defaults of all-flash media (spec op-qos.md 3.2).
pub const DEFAULT_BANDWIDTH: u64 = 1200 << 20;
pub const DEFAULT_IOPS: f64 = 21500.0;
/// `CEPH_MSG_PRIO_HIGH` / `_LOW`: `osd_op_queue_cut_off` high / low.
pub const CUT_OFF_HIGH: u32 = 196;
pub const CUT_OFF_LOW: u32 = 64;
/// Recovery priorities below this are best effort (spec op-qos.md 2).
pub const RECOVERY_CLASS_MIN_PRIO: u32 = 10;

impl QosCfg {
    /// mclock classes of `profile` (`custom` = the given fractions) over `bandwidth` bytes/s of this core.
    pub fn mclock_classes(
        profile: Profile,
        custom: [(f64, u64, f64); 3],
        bandwidth: f64,
    ) -> [ClassQos; 3] {
        let t = profile.table().unwrap_or(custom);
        t.map(|(res, wgt, lim)| ClassQos {
            res: res.max(0.0) * bandwidth,
            wgt: wgt.max(1),
            lim: lim.max(0.0) * bandwidth,
        })
    }
}

impl Default for QosCfg {
    fn default() -> Self {
        QosCfg {
            mclock: true,
            class: QosCfg::mclock_classes(
                Profile::Balanced,
                [(0.0, 1, 0.0); 3],
                DEFAULT_BANDWIDTH as f64,
            ),
            min_cost: (DEFAULT_BANDWIDTH as f64 / DEFAULT_IOPS) as u64,
            cut_off: CUT_OFF_HIGH,
            single_start: 1,
            wpq: [(5, 20 << 20), (5, 1 << 20), (5, 50 << 20), (5, 1 << 20)],
            scrub_event_cost: 4096,
            pg_delete_cost: 1 << 20,
            client_op_priority: 63,
        }
    }
}

/// Answer of [`Qos::admit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// Start the unit (already charged).
    Go,
    /// Not now: ask again at this time (limit), or `None` = in the next loop iteration (a competitor is ahead).
    Wait(Option<Mono>),
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Tags {
    r: Mono,
    l: Mono,
    p: u128,
}

/// Counters per class (observability, spec op-qos.md 5.4): cumulative units with the phase that started them, the
/// admissions refused with the phase that held them, and their cost.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassStats {
    /// Units charged, their cost in bytes.
    pub ops: u64,
    pub cost: u64,
    /// Admissions refused (held).
    pub held: u64,
    /// Charged below its reservation rate (`r <= now`): the reservation phase decided. A client op is never charged
    /// by reservation (it never waits), so this stays 0 for the client class.
    pub by_res: u64,
    /// Charged in the weight phase (start-time fair queuing against the other backlogged classes).
    pub by_wgt: u64,
    /// Held at the class's limit tag (classic's `AtLimit::Wait`).
    pub held_limit: u64,
    /// Held because another backlogged class was ahead in the weight phase.
    pub held_wgt: u64,
}

/// Cumulative scheduler counters of one core plus the units of each class waiting for admission now (gauge).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QosStats {
    pub class: [ClassStats; 3],
    /// Units at or above `osd_op_queue_cut_off`: never held, never charged.
    pub strict: u64,
    /// Units of each class waiting for admission now: client ops held at the client limit, recovery dispatches,
    /// scrub chunks. Summed over the cores (a gauge).
    pub waiting: [u64; 3],
}

impl QosStats {
    pub fn merge(&mut self, o: &QosStats) {
        for (a, b) in self.class.iter_mut().zip(&o.class) {
            a.ops += b.ops;
            a.cost = a.cost.saturating_add(b.cost);
            a.held += b.held;
            a.by_res += b.by_res;
            a.by_wgt += b.by_wgt;
            a.held_limit += b.held_limit;
            a.held_wgt += b.held_wgt;
        }
        self.strict += o.strict;
        for (a, b) in self.waiting.iter_mut().zip(&o.waiting) {
            *a += *b;
        }
    }

    /// `self - b` for the cumulative fields; the gauges (`waiting`) are kept.
    pub fn since(&self, b: &QosStats) -> QosStats {
        let mut o = *self;
        for (d, b) in o.class.iter_mut().zip(&b.class) {
            d.ops = d.ops.saturating_sub(b.ops);
            d.cost = d.cost.saturating_sub(b.cost);
            d.held = d.held.saturating_sub(b.held);
            d.by_res = d.by_res.saturating_sub(b.by_res);
            d.by_wgt = d.by_wgt.saturating_sub(b.by_wgt);
            d.held_limit = d.held_limit.saturating_sub(b.held_limit);
            d.held_wgt = d.held_wgt.saturating_sub(b.held_wgt);
        }
        o.strict = o.strict.saturating_sub(b.strict);
        o
    }
}

/// Fixed point of the weight tags: virtual cost = bytes << P_SHIFT / weight.
const P_SHIFT: u32 = 16;

/// ns per byte at `rate` bytes/s in 32.32 fixed point (0 = no rate; a rate below 1 byte/s saturates).
fn ns_per_byte(rate: f64) -> u64 {
    if rate > 0.0 {
        (SEC as f64 / rate * 4294967296.0) as u64
    } else {
        0
    }
}

/// ns to move `cost` bytes at the fixed-point `ns_per_byte` (saturating: an absurd cost must not wrap the tag).
fn step_ns(cost: u64, ns_per_byte: u64) -> Mono {
    let ns = (u128::from(cost) * u128::from(ns_per_byte)) >> 32;
    u64::try_from(ns).unwrap_or(u64::MAX)
}

/// The scheduler of one core.
#[derive(Clone, Debug)]
pub struct Qos {
    cfg: QosCfg,
    /// ns per byte (32.32 fixed point) at each class's reservation / limit rate (0 = none), derived from `cfg`:
    /// no division and no float per op.
    res_ns: [u64; 3],
    lim_ns: [u64; 3],
    tags: [Tags; 3],
    /// Largest start tag served (start-time fair queuing's virtual time).
    vt: u128,
    iter: u64,
    /// Loop iteration in which each class was last charged or held (+1, 0 = never).
    seen: [u64; 3],
    pub stats: [ClassStats; 3],
    /// Units that were strict (at or above the cut-off).
    pub strict: u64,
    /// Last time client or recovery work was charged, held or ran strict on this core (0 = never): the idle signal of
    /// [`Self::idle_for`].
    fg_at: Mono,
}

impl Default for Qos {
    fn default() -> Self {
        Qos::new(QosCfg::default())
    }
}

impl Qos {
    pub fn new(cfg: QosCfg) -> Self {
        Qos {
            res_ns: cfg.class.map(|c| ns_per_byte(c.res)),
            lim_ns: cfg.class.map(|c| ns_per_byte(c.lim)),
            cfg,
            tags: [Tags::default(); 3],
            vt: 0,
            iter: 1,
            seen: [0; 3],
            stats: [ClassStats::default(); 3],
            strict: 0,
            fg_at: 0,
        }
    }

    pub fn cfg(&self) -> &QosCfg {
        &self.cfg
    }

    /// New settings take effect for the units admitted from now on (tags are kept, classic keeps queued tags too).
    pub fn set_cfg(&mut self, cfg: QosCfg) {
        self.res_ns = cfg.class.map(|c| ns_per_byte(c.res));
        self.lim_ns = cfg.class.map(|c| ns_per_byte(c.lim));
        self.cfg = cfg;
    }

    /// The core starts a new loop iteration.
    pub fn next_iteration(&mut self) {
        self.iter += 1;
    }

    /// Foreground work that is never charged (a replicated or EC sub-write, a log update, a peering message for a PG of
    /// this core) arrived at `now`: the core is not idle (adr 0524 am. 8). No tag moves.
    pub fn note_fg(&mut self, now: Mono) {
        self.fg_at = self.fg_at.max(now);
    }

    /// No client or recovery work was charged, held or ran strict on this core for `gap` ns, nor in this or the
    /// previous loop iteration: the core's foreground is idle. Best-effort work may then run beyond its limit (adr 0524
    /// am. 8: a PG deletion on an idle core is not held at the best-effort limit, classic's `AtLimit::Wait` there only
    /// leaves the device idle).
    pub fn idle_for(&self, now: Mono, gap: u64) -> bool {
        !self.backlogged(Class::Client)
            && !self.backlogged(Class::Recovery)
            && now.saturating_sub(self.fg_at) >= gap
    }

    /// Charged or held in this or the previous loop iteration.
    pub fn backlogged(&self, c: Class) -> bool {
        self.seen[c as usize] + 1 >= self.iter
    }

    /// A client op of `bytes` payload with message priority `prio` starts.
    pub fn client(&mut self, bytes: u64, prio: u32, now: Mono) {
        self.fg_at = self.fg_at.max(now);
        if self.strict(prio) {
            self.strict += 1;
            return;
        }
        let (cost, wgt) = if self.cfg.mclock {
            (bytes.max(self.cfg.min_cost), self.cfg.class[0].wgt)
        } else {
            (bytes.max(1), u64::from(prio.max(1)))
        };
        self.charge(Class::Client, cost, wgt, false, now);
    }

    /// Work at priority `prio` is strict (at or above `osd_op_queue_cut_off`): never held, never charged.
    pub fn strict(&self, prio: u32) -> bool {
        prio >= self.cfg.cut_off
    }

    /// A client limit is configured (mclock with client `lim` > 0, only the `custom` profile): client ops above it wait
    /// (spec op-qos.md 3.6). False for every built-in profile: the client path stays a single [`Self::client`].
    pub fn client_limited(&self) -> bool {
        self.cfg.mclock && self.cfg.class[Class::Client as usize].lim > 0.0
    }

    /// Earliest time the next held client op may start: the client limit tag (0 = now: no limit configured).
    pub fn client_at(&self) -> Mono {
        if self.client_limited() {
            self.tags[Class::Client as usize].l
        } else {
            0
        }
    }

    /// A client op waits (held at the limit or behind a held one): counted, and the client class is backlogged.
    pub fn client_held(&mut self) {
        self.seen[Class::Client as usize] = self.iter;
        let s = &mut self.stats[Class::Client as usize];
        s.held += 1;
        // a client op is never weighed: every hold is the client limit (spec op-qos.md 3.6)
        s.held_limit += 1;
    }

    /// The class of background work `w` at priority `prio` (`None` = strict).
    pub fn class_of(&self, w: Work, prio: u32) -> Option<Class> {
        if prio >= self.cfg.cut_off {
            return None;
        }
        Some(match w {
            Work::Recovery if prio >= RECOVERY_CLASS_MIN_PRIO || !self.cfg.mclock => {
                Class::Recovery
            }
            _ => Class::BestEffort,
        })
    }

    /// `c` is above its limit mark until `tags[c].l`: it does not go, and like classic's `AtLimit::Wait` it is not
    /// eligible in the weight phase either, so it does not hold the other classes back.
    fn limit_blocked(&self, c: Class, now: Mono) -> bool {
        let q = self.cfg.class[c as usize];
        self.cfg.mclock && q.lim > 0.0 && self.tags[c as usize].l > now
    }

    /// May one unit of `w` (priority `prio`; mclock cost estimate `bytes`) start now? `Go` charges it.
    pub fn admit(&mut self, w: Work, prio: u32, bytes: u64, now: Mono) -> Admit {
        let a = self.may(w, prio, now);
        if a == Admit::Go {
            self.charge_work(w, prio, bytes, now);
        }
        a
    }

    /// [`Self::admit`] without the charge, for work whose cost is known only once it started: the caller charges
    /// what it started with [`Self::charge_work`].
    pub fn may(&mut self, w: Work, prio: u32, now: Mono) -> Admit {
        let Some(c) = self.class_of(w, prio) else {
            return Admit::Go;
        };
        let q = self.cfg.class[c as usize];
        let t = self.tags[c as usize];
        // recovery is foreground for the idle signal whatever class its priority maps to (a low-priority backfill is
        // best effort under mclock)
        if c != Class::BestEffort || w == Work::Recovery {
            self.fg_at = self.fg_at.max(now);
        }
        let hold = |s: &mut Qos, at, limit: bool| {
            s.seen[c as usize] = s.iter;
            let st = &mut s.stats[c as usize];
            st.held += 1;
            if limit {
                st.held_limit += 1;
            } else {
                st.held_wgt += 1;
            }
            Admit::Wait(at)
        };
        if self.limit_blocked(c, now) {
            return hold(self, Some(t.l), true);
        }
        let by_res = self.cfg.mclock && q.res > 0.0 && t.r <= now;
        if !by_res {
            let start = t.p.max(self.vt);
            // a competitor held at its limit is not in the running (classic dmclock: only eligible requests are weighed)
            let ahead = Class::ALL
                .into_iter()
                .filter(|k| *k != c && self.backlogged(*k) && !self.limit_blocked(*k, now))
                .any(|k| self.tags[k as usize].p.max(self.vt) < start);
            if ahead {
                return hold(self, None, false);
            }
        }
        Admit::Go
    }

    /// Charge one started unit of `w` (see [`Self::may`]).
    pub fn charge_work(&mut self, w: Work, prio: u32, bytes: u64, now: Mono) {
        if w == Work::Recovery {
            self.fg_at = self.fg_at.max(now);
        }
        let Some(c) = self.class_of(w, prio) else {
            self.strict += 1;
            return;
        };
        let (cost, wgt) = if self.cfg.mclock {
            (
                bytes.max(self.cfg.min_cost).max(1),
                self.cfg.class[c as usize].wgt,
            )
        } else {
            let (p, cost) = self.cfg.wpq[w as usize];
            (cost.max(1), u64::from(p.max(1)))
        };
        let q = self.cfg.class[c as usize];
        let by_res = self.cfg.mclock && q.res > 0.0 && self.tags[c as usize].r <= now;
        self.charge(c, cost, wgt, by_res, now);
    }

    /// A received recovery message (push, push reply, pull, scan, backfill, backfill remove; spec op-qos.md 2.2) of
    /// `cost` at header priority `prio`: charged to the class of that priority like background work (mclock: at least
    /// the cost floor; wpq: weight = the priority). Never held: the sender's admission paces the stream, and holding
    /// one would reorder the PG's messages.
    pub fn charge_msg(&mut self, prio: u32, cost: u64, now: Mono) {
        self.fg_at = self.fg_at.max(now);
        let Some(c) = self.class_of(Work::Recovery, prio) else {
            self.strict += 1;
            return;
        };
        let (cost, wgt) = if self.cfg.mclock {
            (
                cost.max(self.cfg.min_cost).max(1),
                self.cfg.class[c as usize].wgt,
            )
        } else {
            (cost.max(1), u64::from(prio.max(1)))
        };
        let q = self.cfg.class[c as usize];
        let by_res = self.cfg.mclock && q.res > 0.0 && self.tags[c as usize].r <= now;
        self.charge(c, cost, wgt, by_res, now);
    }

    fn charge(&mut self, c: Class, cost: u64, wgt: u64, by_res: bool, now: Mono) {
        if c != Class::BestEffort {
            self.fg_at = self.fg_at.max(now);
        }
        let t = &mut self.tags[c as usize];
        if self.cfg.mclock {
            let (res, lim) = (self.res_ns[c as usize], self.lim_ns[c as usize]);
            if res > 0 {
                t.r = t.r.saturating_add(step_ns(cost, res)).max(now);
            }
            if lim > 0 {
                t.l = t.l.saturating_add(step_ns(cost, lim)).max(now);
            }
        }
        if !by_res {
            let start = t.p.max(self.vt);
            let wgt = wgt.max(1);
            // (cost << P_SHIFT) / wgt: a shift for the usual power-of-two weights, a 64-bit division otherwise
            // (cost < 2^48 always: payload bytes); u128 only for absurd costs.
            let step = if wgt.is_power_of_two() && cost < 1 << 48 {
                u128::from((cost << P_SHIFT) >> wgt.trailing_zeros())
            } else if cost < 1 << 48 {
                u128::from((cost << P_SHIFT) / wgt)
            } else {
                (u128::from(cost) << P_SHIFT) / u128::from(wgt)
            };
            t.p = start.saturating_add(step);
            self.vt = self.vt.max(start);
        }
        self.seen[c as usize] = self.iter;
        let s = &mut self.stats[c as usize];
        s.ops += 1;
        s.cost = s.cost.saturating_add(cost);
        if by_res {
            s.by_res += 1;
        } else {
            s.by_wgt += 1;
        }
    }

    /// The counters as they ship to the perf loggers and `dump_op_pq_state`: the class counters and the strict units.
    /// The waiting gauges are filled by the set that owns the queues ([`crate::PgSet::qos_waiting_by_class`]).
    pub fn snapshot(&self) -> QosStats {
        QosStats {
            class: self.stats,
            strict: self.strict,
            waiting: [0; 3],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    /// adr 0524 am. 8: the core is idle for a gap after its last client or recovery unit; best-effort work (a deletion
    /// step, a snap trim round) does not make it busy, and a held client op makes it busy without a timestamp.
    /// adr 0524 am. 8 (review): uncharged peer input and low-priority recovery (best effort under mclock) make the core
    /// busy for the idle signal; neither moves a tag.
    #[test]
    fn peer_input_and_low_priority_recovery_are_not_idle() {
        const GAP: u64 = 10_000_000;
        let mut q = Qos::new(cfg(Profile::Balanced));
        q.next_iteration();
        q.next_iteration();
        assert!(q.idle_for(SEC, GAP));
        let tags = q.tags;
        q.note_fg(SEC);
        assert_eq!(q.tags, tags, "a peer message moves no tag");
        assert!(!q.idle_for(SEC + GAP - 1, GAP));
        assert!(q.idle_for(SEC + GAP, GAP));
        // a recovery unit at a priority that maps to best effort
        assert_eq!(q.class_of(Work::Recovery, 3), Some(Class::BestEffort));
        let _ = q.may(Work::Recovery, 3, 2 * SEC);
        q.next_iteration();
        q.next_iteration();
        assert!(!q.idle_for(2 * SEC + GAP - 1, GAP), "held or admitted low-priority recovery");
        q.charge_work(Work::Recovery, 3, MIB, 3 * SEC);
        q.next_iteration();
        q.next_iteration();
        assert!(!q.idle_for(3 * SEC + GAP - 1, GAP), "charged low-priority recovery");
        assert!(q.idle_for(3 * SEC + GAP, GAP));
    }

    #[test]
    fn idle_for_tracks_client_and_recovery_demand_only() {
        const GAP: u64 = 10_000_000;
        let mut q = Qos::new(cfg(Profile::Balanced));
        q.next_iteration();
        q.next_iteration();
        assert!(q.idle_for(SEC, GAP), "a core that never saw work is idle");
        q.client(4096, 63, SEC);
        q.next_iteration();
        q.next_iteration();
        assert!(!q.idle_for(SEC + GAP - 1, GAP), "within the gap after a client op");
        assert!(q.idle_for(SEC + GAP, GAP), "a gap after the last client op");
        // best effort (a deletion step) is no foreground demand
        let prio = q.cfg().wpq[Work::PgDelete as usize].0;
        q.charge_work(Work::PgDelete, prio, MIB, 2 * SEC);
        q.next_iteration();
        q.next_iteration();
        assert!(q.idle_for(2 * SEC, GAP));
        // a received recovery message is (whatever class its priority maps to)
        q.charge_msg(3, MIB, 3 * SEC);
        q.next_iteration();
        q.next_iteration();
        assert!(!q.idle_for(3 * SEC + GAP - 1, GAP), "within the gap after a recovery message");
        assert!(q.idle_for(3 * SEC + GAP, GAP));
        // a client op held at the client limit: backlogged in this and the next iteration
        q.client_held();
        assert!(!q.idle_for(4 * SEC, GAP));
        q.next_iteration();
        assert!(!q.idle_for(4 * SEC, GAP));
        q.next_iteration();
        assert!(q.idle_for(4 * SEC, GAP));
    }

    fn cfg(profile: Profile) -> QosCfg {
        QosCfg {
            class: QosCfg::mclock_classes(profile, [(0.0, 1, 0.0); 3], 1200.0 * MIB as f64),
            ..QosCfg::default()
        }
    }

    /// Pure weights (no reservation, no limit).
    fn weights(w: [u64; 3]) -> QosCfg {
        QosCfg {
            class: QosCfg::mclock_classes(
                Profile::Custom,
                [(0.0, w[0], 0.0), (0.0, w[1], 0.0), (0.0, w[2], 0.0)],
                1.0,
            ),
            ..QosCfg::default()
        }
    }

    /// A saturated core for `iters` loop iterations of 20 us: every iteration the client charges 8 ops of `cbytes`
    /// (0 = no client) and each background kind asks for up to 8 units of `unit` bytes as long as admitted. Answers the
    /// cost share of client, recovery, best effort.
    fn run(q: &mut Qos, works: &[Work], cbytes: u64, unit: u64, iters: u64) -> [f64; 3] {
        let iter_ns = 20_000; // 20 us
        let mut now = 0;
        for _ in 0..iters {
            q.next_iteration();
            now += iter_ns;
            if cbytes > 0 {
                for _ in 0..8 {
                    q.client(cbytes, 63, now);
                }
            }
            for w in works {
                // each background kind tries as long as admitted, bounded like a PG's in-flight budget
                for _ in 0..8 {
                    if q.admit(*w, 5 + 10 * (*w == Work::Recovery) as u32, unit, now) != Admit::Go {
                        break;
                    }
                }
            }
        }
        let tot: u64 = q.stats.iter().map(|s| s.cost).sum();
        q.stats.map(|s| s.cost as f64 / tot.max(1) as f64)
    }

    #[test]
    fn profiles_split_client_and_recovery_by_weight_under_contention() {
        // capacity far below the bytes this simulated core moves: the weight phase decides, like classic on fast flash
        for (p, want) in [
            (Profile::Balanced, 0.5),
            (Profile::HighClientOps, 2.0 / 3.0),
            (Profile::HighRecoveryOps, 1.0 / 3.0),
        ] {
            let mut q = Qos::new(QosCfg {
                class: QosCfg::mclock_classes(p, [(0.0, 1, 0.0); 3], 10.0 * MIB as f64),
                ..cfg(p)
            });
            let s = run(&mut q, &[Work::Recovery], 4096, 4 * MIB, 50_000);
            assert!(
                (s[0] - want).abs() < 0.03,
                "{p:?}: client share {:.3}, want {want:.3} ({s:?})",
                s[0]
            );
            assert!(s[1] > 0.0, "{p:?}: recovery progresses");
        }
    }

    #[test]
    fn reservation_floor_holds_when_capacity_matches_the_core() {
        // weights 100:1 would give recovery ~1 % of the ~23 GB/s of client cost (8 x 58.5 KiB per 20 us); its
        // reservation of 40 % of 1200 MiB/s is kept regardless
        let mut q = Qos::new(QosCfg {
            class: QosCfg::mclock_classes(
                Profile::Custom,
                [(0.0, 100, 0.0), (0.4, 1, 0.0), (0.0, 1, 0.0)],
                1200.0 * MIB as f64,
            ),
            ..QosCfg::default()
        });
        let s = run(&mut q, &[Work::Recovery], 4096, 4 * MIB, 50_000);
        let rec_rate = q.stats[1].cost as f64 / (50_000.0 * 20e-6);
        assert!(
            rec_rate >= 0.4 * 1200.0 * MIB as f64 * 0.95,
            "recovery {rec_rate} B/s below its 40 % reservation ({s:?})"
        );
    }

    #[test]
    fn best_effort_is_capped_by_its_limit_even_alone() {
        for (p, lim) in [(Profile::Balanced, 0.9), (Profile::HighClientOps, 0.7)] {
            let mut q = Qos::new(cfg(p));
            run(&mut q, &[Work::SnapTrim], 0, 4 * MIB, 50_000);
            let rate = q.stats[2].cost as f64 / (50_000.0 * 20e-6);
            let cap = lim * 1200.0 * MIB as f64;
            assert!(
                rate <= cap * 1.01 && rate >= cap * 0.9,
                "{p:?}: {rate} vs cap {cap}"
            );
        }
        // high_recovery_ops: no limit
        let mut q = Qos::new(cfg(Profile::HighRecoveryOps));
        run(&mut q, &[Work::SnapTrim], 0, 4 * MIB, 1000);
        assert_eq!(
            q.stats[2].ops,
            8 * 1000,
            "unlimited best effort is never held alone"
        );
    }

    /// A background class held at its limit must not throttle the other one: classic weighs only eligible requests, so
    /// a limit-blocked best effort does not hold recovery at its limit rate. Recovery (reservation 0) runs at the core's
    /// rate while best effort still gets about its 5 % limit.
    #[test]
    fn a_limit_blocked_class_does_not_hold_the_other_background_class() {
        let mut q = Qos::new(QosCfg {
            class: QosCfg::mclock_classes(
                Profile::Custom,
                [(0.0, 1, 0.0), (0.0, 1, 0.0), (0.0, 1, 0.05)],
                1200.0 * MIB as f64,
            ),
            ..QosCfg::default()
        });
        let s = run(
            &mut q,
            &[Work::Recovery, Work::SnapTrim],
            0,
            4 * MIB,
            50_000,
        );
        let secs = 50_000.0 * 20e-6;
        let be_cap = 0.05 * 1200.0 * MIB as f64;
        let be_rate = q.stats[2].cost as f64 / secs;
        assert!(s[1] > 0.9, "recovery share {:.3} ({s:?})", s[1]);
        // the limit tags quantize in units of one cost (4 MiB = 4 MiB/s of a 60 MiB/s limit over this window)
        assert!(
            be_rate <= be_cap * 1.1 && be_rate >= be_cap * 0.9,
            "best effort {be_rate} B/s vs its limit {be_cap} B/s"
        );
    }

    #[test]
    fn three_classes_share_by_weight() {
        let mut q = Qos::new(weights([1, 1, 2]));
        let s = run(
            &mut q,
            &[Work::Recovery, Work::PgDelete],
            4096,
            4 * MIB,
            50_000,
        );
        assert!((s[0] - 0.25).abs() < 0.03, "{s:?}");
        assert!((s[1] - 0.25).abs() < 0.03, "{s:?}");
        assert!((s[2] - 0.5).abs() < 0.03, "{s:?}");
    }

    #[test]
    fn background_alone_is_never_held_without_limit() {
        let mut q = Qos::new(cfg(Profile::Balanced));
        run(&mut q, &[Work::Recovery], 0, 4 * MIB, 1000);
        assert_eq!(q.stats[1].held, 0);
        assert_eq!(q.stats[1].ops, 8 * 1000);
    }

    /// The counters split every charge and every hold by the phase that decided it (spec op-qos.md 5.4): a client op is
    /// never charged by reservation and never weighed, a limit hold is the limit phase, a weighed hold the weight phase.
    #[test]
    fn counters_split_charges_and_holds_by_phase() {
        let mut q = Qos::new(weights([1, 1, 1]));
        q.client(4096, 63, 1);
        assert_eq!((q.stats[0].by_res, q.stats[0].by_wgt), (0, 1));
        q.client_held();
        assert_eq!(
            (q.stats[0].held, q.stats[0].held_limit, q.stats[0].held_wgt),
            (1, 1, 0),
            "a client op only ever waits at the limit"
        );
        // recovery with a reservation: the first unit is below the reservation rate, the next one is weighed
        let mut q = Qos::new(QosCfg {
            class: QosCfg::mclock_classes(
                Profile::Custom,
                [(0.0, 1, 0.0), (0.5, 1, 0.0), (0.0, 1, 0.0)],
                1200.0 * MIB as f64,
            ),
            ..QosCfg::default()
        });
        assert_eq!(q.admit(Work::Recovery, 15, MIB, 0), Admit::Go);
        assert_eq!(q.admit(Work::Recovery, 15, MIB, 0), Admit::Go);
        assert_eq!(
            (q.stats[1].by_res, q.stats[1].by_wgt),
            (1, 1),
            "reservation first, then the weight phase"
        );
        // held behind a class that is ahead in the weight phase (not at a limit)
        let mut q = Qos::new(weights([1, 1, 1]));
        q.client(4 * MIB, 63, 1);
        assert_eq!(q.admit(Work::Recovery, 15, 64 * MIB, 1), Admit::Go);
        assert_eq!(q.admit(Work::Recovery, 15, 64 * MIB, 1), Admit::Wait(None));
        assert_eq!(
            (q.stats[1].held, q.stats[1].held_limit, q.stats[1].held_wgt),
            (1, 0, 1)
        );
        // best effort at its limit, alone: the limit phase holds it
        let mut q = Qos::new(cfg(Profile::Balanced));
        for _ in 0..100 {
            q.admit(Work::SnapTrim, 5, 4 * MIB, 0);
        }
        assert!(
            q.stats[2].held_limit > 0 && q.stats[2].held_wgt == 0,
            "{:?}",
            q.stats[2]
        );
        // every started unit is in exactly one charge phase
        for s in q.stats {
            assert_eq!(s.ops, s.by_res + s.by_wgt);
            assert_eq!(s.held, s.held_limit + s.held_wgt);
        }
    }

    #[test]
    fn an_idle_client_stops_holding_background_after_one_iteration() {
        let mut q = Qos::new(weights([1, 1, 1]));
        // one client op; the first recovery unit starts level with it, then recovery is ahead in bytes
        q.client(4096, 63, 1);
        assert_eq!(q.admit(Work::Recovery, 15, 64 * MIB, 1), Admit::Go);
        assert_eq!(q.admit(Work::Recovery, 15, 64 * MIB, 1), Admit::Wait(None));
        q.next_iteration();
        assert_eq!(
            q.admit(Work::Recovery, 15, 64 * MIB, 2),
            Admit::Wait(None),
            "previous iteration still counts"
        );
        q.next_iteration();
        assert_eq!(
            q.admit(Work::Recovery, 15, 64 * MIB, 3),
            Admit::Go,
            "client gone: work conserving"
        );
    }

    #[test]
    fn a_class_returning_from_idle_banks_no_credit() {
        let mut q = Qos::new(weights([1, 1, 1]));
        // recovery alone for a long time
        for i in 0..1000 {
            q.next_iteration();
            assert_eq!(q.admit(Work::Recovery, 15, MIB, i), Admit::Go);
        }
        // the client comes back: it is not held (never is), and recovery does not get a run of 1000 units ahead of it
        // either: from the client's first op on, the two alternate by bytes
        q.next_iteration();
        q.client(MIB, 63, 2000);
        let mut gos = 0;
        while q.admit(Work::Recovery, 15, MIB, 2000) == Admit::Go {
            gos += 1;
        }
        assert!(
            gos <= 2,
            "recovery ran {gos} units ahead of a returning client"
        );
    }

    #[test]
    fn cut_off_makes_high_priority_work_strict() {
        let mut q = Qos::new(weights([1, 1, 1]));
        q.client(4096, 196, 1);
        assert_eq!(q.stats[0].ops, 0, "client op at the high cut-off is strict");
        assert_eq!(q.strict, 1);
        q.client(4096, 100, 1);
        assert_eq!(q.stats[0].ops, 1, "100 < 196: client class");
        q.set_cfg(QosCfg {
            cut_off: CUT_OFF_LOW,
            ..q.cfg().clone()
        });
        q.client(4096, 100, 1);
        assert_eq!(q.stats[0].ops, 1, "100 >= 64 (cut-off low): strict");
        q.client(4096, 63, 1);
        assert_eq!(
            q.stats[0].ops, 2,
            "default client priority 63 is never strict"
        );
        // a forced recovery dispatch (reservation priority 255) is strict: never held even far behind
        assert_eq!(q.class_of(Work::Recovery, 255), None);
        assert_eq!(q.class_of(Work::Recovery, 15), Some(Class::Recovery));
        assert_eq!(q.class_of(Work::Recovery, 5), Some(Class::BestEffort));
        assert_eq!(q.class_of(Work::Scrub, 5), Some(Class::BestEffort));
    }

    #[test]
    fn runtime_profile_switch_changes_the_split() {
        let mut q = Qos::new(QosCfg {
            class: QosCfg::mclock_classes(
                Profile::HighClientOps,
                [(0.0, 1, 0.0); 3],
                10.0 * MIB as f64,
            ),
            ..cfg(Profile::HighClientOps)
        });
        let a = run(&mut q, &[Work::Recovery], 4096, 4 * MIB, 20_000);
        q.stats = Default::default();
        q.set_cfg(QosCfg {
            class: QosCfg::mclock_classes(
                Profile::HighRecoveryOps,
                [(0.0, 1, 0.0); 3],
                10.0 * MIB as f64,
            ),
            ..cfg(Profile::HighRecoveryOps)
        });
        let b = run(&mut q, &[Work::Recovery], 4096, 4 * MIB, 20_000);
        assert!(a[0] > 0.6 && b[0] < 0.4, "client share {a:?} -> {b:?}");
    }

    #[test]
    fn wpq_weighs_by_priority_and_configured_cost() {
        let mut c = QosCfg {
            mclock: false,
            ..QosCfg::default()
        };
        // client 63 per 4 KiB vs recovery 5 per 20 MiB unit: recovery gets 5/68 of the cost
        let mut q = Qos::new(c.clone());
        let s = run(&mut q, &[Work::Recovery], 4096, 0, 50_000);
        assert!((s[1] - 5.0 / 68.0).abs() < 0.02, "{s:?}");
        // a higher osd_recovery_priority gives recovery more
        c.wpq[Work::Recovery as usize].0 = 63;
        let mut q = Qos::new(c);
        let s = run(&mut q, &[Work::Recovery], 4096, 0, 50_000);
        assert!((s[1] - 0.5).abs() < 0.03, "{s:?}");
    }

    /// spec op-qos.md 3.6: only a client limit (custom) holds client ops; the held rate is `lim` bytes/s of scaled cost
    /// whether or not other work is there; strict ops and built-in profiles are never held.
    #[test]
    fn client_limit_caps_client_ops_only_when_configured() {
        for p in [
            Profile::Balanced,
            Profile::HighClientOps,
            Profile::HighRecoveryOps,
        ] {
            let q = Qos::new(cfg(p));
            assert!(!q.client_limited() && q.client_at() == 0, "{p:?}");
        }
        let mut c = cfg(Profile::Custom);
        // lim 0.01 of 1200 MiB/s: 12 MiB/s = 3072 4 KiB ops/s at a cost floor of 4 KiB
        c.class = QosCfg::mclock_classes(
            Profile::Custom,
            [(0.0, 1, 0.01), (0.0, 1, 0.0), (0.0, 1, 0.0)],
            1200.0 * MIB as f64,
        );
        c.min_cost = 4096;
        let mut q = Qos::new(c);
        assert!(q.client_limited());
        // a client that always has an op ready: it starts one whenever `client_at` allows
        let (mut now, mut ops) = (0, 0u64);
        while now < SEC {
            if q.client_at() <= now {
                q.client(4096, 63, now);
                ops += 1;
            } else {
                q.client_held();
                now = q.client_at();
            }
        }
        assert!((3000..=3150).contains(&ops), "{ops}");
        assert!(q.stats[0].held > 0);
        assert!(q.strict(CUT_OFF_HIGH) && !q.strict(63));
        // wpq has no limits
        q.set_cfg(QosCfg {
            mclock: false,
            ..q.cfg().clone()
        });
        assert!(!q.client_limited() && q.client_at() == 0);
    }

    /// Hot-path cost of charging one client op and of one background admission (adr 0752-op-qos-behaviour, measured in
    /// release: `cargo test --release -p peering --lib qos::tests::charge_cost -- --ignored --nocapture`).
    #[test]
    #[ignore = "T4: hot-path cost of charging one client op and one background admission"]
    fn charge_cost() {
        let n = 20_000_000u64;
        // `gate` = with the client hold test of the op path (spec op-qos.md 3.6), false with every built-in profile
        let client_ns = |gate: bool| {
            let mut q = Qos::default();
            let t = std::time::Instant::now();
            for i in 0..n {
                if gate && std::hint::black_box(&q).client_limited() {
                    q.client_held();
                }
                q.client(std::hint::black_box(4096), 63, i * 1000);
                if i % 64 == 0 {
                    q.next_iteration();
                }
            }
            (t.elapsed().as_nanos() as f64 / n as f64, q)
        };
        let (plain, _) = client_ns(false);
        let (client, mut q) = client_ns(true);
        let t = std::time::Instant::now();
        for i in 0..n {
            std::hint::black_box(q.admit(Work::Recovery, 15, 4 << 20, n * 1000 + i * 1000));
        }
        let admit = t.elapsed().as_nanos() as f64 / n as f64;
        println!(
            "qos client charge {plain:.2} ns/op, with hold gate {client:.2} ns/op, background admit {admit:.2} ns/op"
        );
    }
}
