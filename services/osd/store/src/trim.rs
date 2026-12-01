// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Runtime deallocate of freed data blocks (adr 0642): which whole free windows may still be mapped in the drive's FTL,
//! the next deallocate command, the windows it holds while in flight, and the size of the next command.
//!
//! Granularity: whole free windows (`alloc::WIN` blocks) only, joined where they are adjacent in engine blocks, so a
//! command carries few large ranges. A window with a busy block is never deallocated: its freed blocks go out once the
//! window is free as a whole.
//!
//! A window turns dirty when blocks in it become allocatable after their free passed a durable checkpoint and every
//! older reader ([`Trim::freed`]), when a borrowed chunk enters the allocator, and at mount (every window). A dirty
//! window without a busy block is a candidate; a dirty window turns candidate when its last busy block becomes free
//! ([`Trim::freed`], [`Trim::unbusy`]). [`Trim::build`] walks the candidates from a round-robin cursor, drops those in
//! use again (they stay dirty) and takes whole units up to the command budget; the windows it takes are clean. Ranges
//! cover whole aligned granules only (the device's preferred deallocate granularity, which may exceed one window: a
//! smaller deallocate is legal but may free nothing in the FTL). Unit: one window while every whole window holds a
//! granule (granule at most half a window); else one granule, held as the windows it touches, all whole free and
//! joined (dirty or not: a free window is never named by anything); a granule between half a window and a window is
//! taken in pairs, so one unit's windows hold no second whole granule and one unit sends exactly one. A candidate without such a granule now stays dirty
//! without being a candidate until a window of its granule turns whole free again. Budgets count units, so the smallest
//! command is one granule. The shard moves the command's windows from free to held while it is in flight (the device
//! does not order a deallocate against a later write of the same LBAs) and releases them at the completion.
//!
//! Size (adr 0642 am. 1): bounded by measured device time, no slow-start. The device keeps the slowest latency per unit
//! deallocated (after the inward cut) any of its commands took (`DevIdle::trim_unit_ns`, from [`Trim::completed`]); a
//! command takes as many units as fit in [`Trim::bound`] at that cost ([`Trim::budget`]; [`Trim::build`] counts the
//! same deallocated units), at least one; the first command of a device takes one unit. A fast completion (ranges the
//! drive had already unmapped) never lowers the cost, so it never grows a command. The next command waits as long as the
//! last one took, at least one gap.

use crate::alloc::{Alloc, WIN};
use crate::dev::DeallocLimits;

/// Divisor of the device idle gap that bounds one command's device time ([`Trim::bound`], adr 0642 am. 1): a client IO
/// that arrives while a deallocate runs waits at most one command, a tenth of the quiet time that qualified the device
/// as idle; with the pause of at least one gap after each command, deallocates take at most 1/11 of an idle device.
const GAP_SHARE: u64 = 10;

/// Candidates found in use again that one walk drops at most: the range count of one NVMe Dataset Management command,
/// so a walk costs at most what describing one full command costs.
const WALK: u64 = nvme::DSM_MAX_RANGES as u64;

/// Runtime deallocate path of the process's store, or `off(<why>)` (`tell status`): set at mount by shard 0 and by
/// any shard the device refuses at runtime.
static STATUS: std::sync::Mutex<&'static str> = std::sync::Mutex::new("off(not mounted)");

/// [`STATUS`]: how the mounted store deallocates freed blocks at run time.
pub fn status() -> &'static str {
    *STATUS.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn set_status(via: &'static str) {
    *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = via;
}

/// Deallocate state of one shard.
#[derive(Debug)]
pub struct Trim {
    lim: DeallocLimits,
    /// LBAs per engine block.
    lpb: u64,
    /// Device granularity in engine blocks (a range starts and ends on its multiples; may exceed one window).
    gran: u64,
    /// Largest range (multiple of `gran`), engine blocks.
    range_blocks: u64,
    /// Engine blocks one budget unit deallocates: one window, or one granule above half a window. Budget admission
    /// ([`Self::build`]) and the latency per unit ([`Self::completed`]) count this one unit; units the device carries in
    /// one command.
    unit_blocks: u64,
    max_units: u64,
    /// Dirty windows (may hold blocks the device still maps) and candidates (dirty, whole free when marked), one bit per
    /// allocator window (relative window index).
    dirty: Vec<u64>,
    n_dirty: u64,
    cand: Vec<u64>,
    n_cand: u64,
    /// Window the next walk starts at.
    cursor: usize,
    /// Runs the command (built or in flight) holds `(engine block, blocks)`: whole windows; their window spans
    /// `[first, last]`; device ranges `(LBA, LBAs)` (the runs cut inward to the granularity, split at the range limit).
    runs: Vec<(u64, u32)>,
    spans: Vec<(usize, usize)>,
    ranges: Vec<(u64, u32)>,
    held: u64,
    in_flight: bool,
    /// Store clock (ns): submit of the command in flight; end of the pause after the last completion.
    issued: u64,
    pause_until: u64,
    /// The one `WARNING` line about a failed deallocate was printed.
    pub warned: bool,
}

impl Trim {
    /// `lim` from [`nvme::BlockDev::dealloc_limits`]; off when the device has none or its limits cannot carry one unit
    /// in one command ([`Trim::via`] names why).
    pub fn new(lim: DeallocLimits, lpb: u64) -> Trim {
        let lpb = lpb.max(1);
        let g = lim.gran_lbas.max(1);
        let gran = g / gcd(g, lpb);
        // a granule between half a window and a window: two of them are the walk's granule (aligned to the device's,
        // at least one window), so the windows of one unit hold no second whole granule and a unit sends one granule
        let gran = if 2 * gran > WIN && gran < WIN {
            2 * gran
        } else {
            gran
        };
        let range_blocks = u64::from(lim.range_lbas) / lpb / gran * gran;
        let max_blocks = lim.max_lbas / lpb;
        let (unit_blocks, held) = if 2 * gran > WIN {
            (gran, gran.div_ceil(WIN) * WIN)
        } else {
            (WIN, WIN)
        };
        let fits = range_blocks
            .saturating_mul(u64::from(lim.max_ranges))
            .min(max_blocks)
            >= held;
        let lim = if !lim.is_on() {
            lim
        } else if !fits {
            DeallocLimits::off("off(device limits below one window or granule)")
        } else {
            lim
        };
        Trim {
            lim,
            lpb,
            gran,
            range_blocks,
            unit_blocks,
            max_units: (max_blocks / unit_blocks).max(1),
            dirty: Vec::new(),
            n_dirty: 0,
            cand: Vec::new(),
            n_cand: 0,
            cursor: 0,
            runs: Vec::with_capacity(lim.max_ranges as usize),
            spans: Vec::with_capacity(lim.max_ranges as usize),
            ranges: Vec::with_capacity(lim.max_ranges as usize),
            held: 0,
            in_flight: false,
            issued: 0,
            pause_until: 0,
            warned: false,
        }
    }

    pub fn on(&self) -> bool {
        self.lim.is_on()
    }

    /// How deallocates reach the device, or `off(<why>)`.
    pub fn via(&self) -> &'static str {
        self.lim.via
    }

    /// The device refused runtime deallocate (`Unsupported`): off for good, nothing dirty.
    pub fn turn_off(&mut self, why: &'static str) {
        self.lim = DeallocLimits::off(why);
        (self.dirty, self.cand) = (Vec::new(), Vec::new());
        (self.n_dirty, self.n_cand) = (0, 0);
    }

    /// Blocks the command in flight holds (whole windows).
    pub fn held(&self) -> u64 {
        self.held
    }

    /// Windows the command in flight holds (whole free windows again at its completion).
    pub fn held_windows(&self) -> u64 {
        self.held / WIN
    }

    /// Blocks of relative window `w` the command in flight holds (all of it or none).
    pub fn held_in(&self, w: usize) -> u64 {
        let i = self.spans.partition_point(|&(_, l)| l < w);
        if self.spans.get(i).is_some_and(|&(f, _)| f <= w) {
            WIN
        } else {
            0
        }
    }

    pub fn dirty_windows(&self) -> u64 {
        self.n_dirty
    }

    pub fn cand_windows(&self) -> u64 {
        self.n_cand
    }

    pub fn in_flight(&self) -> bool {
        self.in_flight
    }

    /// A command could be built (on, none in flight, a candidate).
    pub fn ready(&self) -> bool {
        self.on() && !self.in_flight && self.n_cand > 0
    }

    /// Store clock (ns) before which no command starts (the pause after the last completion).
    pub fn pause_until(&self) -> u64 {
        self.pause_until
    }

    fn set(bits: &mut Vec<u64>, n: &mut u64, w: usize) {
        if bits.len() * 64 <= w {
            bits.resize(w / 64 + 1, 0);
        }
        let (i, b) = (w / 64, 1u64 << (w % 64));
        if bits[i] & b == 0 {
            bits[i] |= b;
            *n += 1;
        }
    }

    fn clear(bits: &mut [u64], n: &mut u64, w: usize) {
        let b = 1u64 << (w % 64);
        if let Some(x) = bits.get_mut(w / 64)
            && *x & b != 0
        {
            *x &= !b;
            *n -= 1;
        }
    }

    fn is_set(bits: &[u64], w: usize) -> bool {
        bits.get(w / 64)
            .is_some_and(|x| x & (1u64 << (w % 64)) != 0)
    }

    fn set_cand(&mut self, w: usize) {
        Self::set(&mut self.cand, &mut self.n_cand, w);
    }

    fn clear_cand(&mut self, w: usize) {
        Self::clear(&mut self.cand, &mut self.n_cand, w);
    }

    /// Windows of the engine block run `[blk, blk + n)` (one allocator extent, so contiguous in the relative index).
    fn windows(a: &Alloc, blk: u64, n: u64) -> Option<std::ops::RangeInclusive<usize>> {
        let (w0, w1) = (a.window_of(blk)?, a.window_of(blk + n.max(1) - 1)?);
        Some(w0.min(w1)..=w0.max(w1))
    }

    /// Blocks `[blk, blk + n)` became allocatable (`a` after the change): their windows are dirty, candidates if whole
    /// free.
    pub fn freed(&mut self, a: &Alloc, blk: u64, n: u64) {
        if !self.on() {
            return;
        }
        let ws = Self::windows(a, blk, n);
        for w in ws.clone().into_iter().flatten() {
            Self::set(&mut self.dirty, &mut self.n_dirty, w);
            if a.window_busy(w) == 0 {
                self.set_cand(w);
            }
        }
        self.rearm_edges(a, ws);
    }

    /// Blocks `[blk, blk + n)` became free without being written (a reservation given back, `a` after the change): a
    /// dirty window they leave whole free is a candidate, and so are the dirty windows of a granule they complete.
    pub fn unbusy(&mut self, a: &Alloc, blk: u64, n: u64) {
        if self.n_dirty == 0 {
            return;
        }
        let ws = Self::windows(a, blk, n);
        for w in ws.clone().into_iter().flatten() {
            if a.window_busy(w) == 0 && Self::is_set(&self.dirty, w) {
                self.set_cand(w);
            }
        }
        self.rearm_edges(a, ws);
    }

    /// The edge windows of a change: the dirty windows of the whole free granules they share with windows outside it
    /// are candidates again (a candidate whose granule was not whole free lost its bit; one granule above one window).
    fn rearm_edges(&mut self, a: &Alloc, ws: Option<std::ops::RangeInclusive<usize>>) {
        if 2 * self.gran <= WIN {
            return;
        }
        for w in ws.into_iter().flat_map(|r| [*r.start(), *r.end()]) {
            for (f, l) in Self::units(self.gran, a, w) {
                for x in f..=l {
                    if Self::is_set(&self.dirty, x) {
                        self.set_cand(x);
                    }
                }
            }
        }
    }

    /// Window spans `[first, last]` one command may take for window `w`: `w` alone while every whole window holds a
    /// granule (`gran` at most half a window), else the windows of each device granule touching `w` whose windows are all
    /// whole free and joined. Empty while `w` is not whole free.
    fn units(gran: u64, a: &Alloc, w: usize) -> impl Iterator<Item = (usize, usize)> + '_ {
        let whole = a.free_window_phys(w).is_some();
        let cells = whole && 2 * gran > WIN;
        // the granules touching `w`; only a whole free window has a block address (a returned borrowed chunk is
        // `alloc::HOLE`)
        let touching = cells
            .then(|| {
                let p = a.window_phys(w);
                p / gran..=(p + WIN - 1) / gran
            })
            .into_iter()
            .flatten();
        (whole && !cells)
            .then_some((w, w))
            .into_iter()
            .chain(touching.filter_map(move |c| {
                let (f, l) = (a.window_of(c * gran)?, a.window_of(c * gran + gran - 1)?);
                (f <= w
                    && w <= l
                    && (f..=l)
                        .all(|x| a.free_window_phys(x).is_some() && (x == f || a.window_joins(x))))
                .then_some((f, l))
            }))
    }

    /// Every window of the allocator (mount: the free map is durable, what the device deallocated is not).
    pub fn mark_all(&mut self, a: &Alloc) {
        if !self.on() {
            return;
        }
        for w in 0..a.n_windows() {
            Self::set(&mut self.dirty, &mut self.n_dirty, w);
            if a.window_busy(w) == 0 {
                self.set_cand(w);
            }
        }
    }

    /// First candidate at or after `from`, below `end`.
    fn next_cand(&self, from: usize, end: usize) -> Option<usize> {
        let mut i = from / 64;
        let mut word = self.cand.get(i)? & (!0u64 << (from % 64));
        loop {
            if word != 0 {
                let w = i * 64 + word.trailing_zeros() as usize;
                return (w < end).then_some(w);
            }
            i += 1;
            if i * 64 >= end {
                return None;
            }
            word = *self.cand.get(i)?;
        }
    }

    /// Engine blocks `[b, e)` the run `[f, l]` of whole windows sends: cut inward to whole aligned granules (empty when
    /// it holds none).
    fn cut(&self, a: &Alloc, (f, l): (usize, usize)) -> (u64, u64) {
        let (p, n) = (a.window_phys(f), (l - f + 1) as u64 * WIN);
        let b = p.next_multiple_of(self.gran);
        (b, ((p + n) / self.gran * self.gran).max(b))
    }

    /// Engine blocks the run `[f, l]` deallocates: after the granularity cut.
    fn sent_of(&self, a: &Alloc, run: (usize, usize)) -> u64 {
        let (b, e) = self.cut(a, run);
        e - b
    }

    /// Device ranges of the run `[f, l]`: after the granularity cut, split at the range limit.
    fn ranges_of(&self, a: &Alloc, run: (usize, usize)) -> u64 {
        self.sent_of(a, run).div_ceil(self.range_blocks)
    }

    /// Device time one command may take: [`GAP_SHARE`]th of the device idle gap `gap`.
    pub fn bound(gap: u64) -> u64 {
        gap / GAP_SHARE
    }

    /// Units the next command takes at most: as many as fit in [`Self::bound`] at the device's slowest measured latency
    /// per unit `unit_ns` (0 = none measured yet), at least one, at most what the device carries in one command.
    pub fn budget(&self, unit_ns: u64, gap: u64) -> u64 {
        Self::bound(gap)
            .checked_div(unit_ns)
            .map_or(1, |n| n.clamp(1, self.max_units))
    }

    /// Build the next command from the candidates of `a`, holding at most `cap` blocks (whole windows) and `budget`
    /// units ([`Self::budget`]; the first unit always fits). `true` = a command is ready: [`Self::runs`] are free in `a`
    /// (the caller holds them, then submits [`Self::ranges`]). `false` = nothing to send (the walk may still have dropped
    /// candidates in use again).
    pub fn build(&mut self, a: &Alloc, cap: u64, budget: u64) -> bool {
        self.reset();
        if !self.ready() || cap < WIN {
            return false;
        }
        let nw = a.n_windows();
        if self.next_cand(self.cursor, nw).is_none() {
            self.cursor = 0;
        }
        // the walk: candidates ascending from the cursor, each taken as its unit; `open` = the run still growing
        // (adjacent windows of one extent, at most `u32::MAX` blocks); `closed` / `closed_sent` = ranges / blocks sent
        // of the runs before it; the budget counts sent blocks (after the cut), the unit `completed` measures
        let budget = budget.min(self.max_units) * self.unit_blocks;
        let (mut pos, mut stale, mut taken, mut closed, mut closed_sent) =
            (self.cursor, 0, 0u64, 0u64, 0u64);
        let mut open: Option<(usize, usize)> = None;
        let mut stop = None;
        while let Some(w) = self.next_cand(pos, nw) {
            let Some((uf, ul)) = Self::units(self.gran, a, w).next() else {
                // in use again or its granule is not whole free: stays dirty, a candidate again once it is
                self.clear_cand(w);
                stale += 1;
                pos = w + 1;
                if stale >= WALK {
                    stop = Some(pos);
                    break;
                }
                continue;
            };
            let joins = open.is_some_and(|(_, l)| uf <= l + 1 && (uf <= l || a.window_joins(uf)));
            let (run, added) = match open {
                Some((f, l)) if joins => ((f, ul), ul - l),
                _ => ((uf, ul), ul - uf + 1),
            };
            let prev = open.filter(|_| !joins);
            let ranges = closed + self.ranges_of(a, run) + prev.map_or(0, |o| self.ranges_of(a, o));
            let sent = closed_sent + self.sent_of(a, run) + prev.map_or(0, |o| self.sent_of(a, o));
            if (taken > 0 && sent > budget) || self.full(taken + added as u64, cap, run, ranges) {
                stop = Some(w);
                break;
            }
            taken += added as u64;
            pos = ul + 1;
            if let Some(o) = open.replace(run).filter(|_| !joins) {
                closed += self.ranges_of(a, o);
                closed_sent += self.sent_of(a, o);
                self.emit(a, o);
            }
        }
        if let Some(run) = open {
            self.emit(a, run);
        }
        self.cursor = stop.unwrap_or(nw);
        !self.runs.is_empty()
    }

    /// The walk stops before holding `windows` windows and growing a run to `run`: past the cap, `u32::MAX` blocks in
    /// one run or the ranges of one command.
    fn full(&self, windows: u64, cap: u64, run: (usize, usize), ranges: u64) -> bool {
        ranges > u64::from(self.lim.max_ranges)
            || windows * WIN > cap
            || (run.1 - run.0 + 1) as u64 * WIN > u64::from(u32::MAX)
    }

    /// Take the run `[f, l]` of whole free windows (one run in engine blocks, whole units): held whole, sent cut inward
    /// to whole aligned granules and split at the range limit.
    fn emit(&mut self, a: &Alloc, (f, l): (usize, usize)) {
        let (p, n) = (a.window_phys(f), (l - f + 1) as u64 * WIN);
        let (mut b, e) = self.cut(a, (f, l));
        for w in f..=l {
            self.clear_cand(w);
            Self::clear(&mut self.dirty, &mut self.n_dirty, w);
        }
        self.runs.push((p, n as u32));
        self.spans.push((f, l));
        self.held += n;
        while b < e {
            let m = (e - b).min(self.range_blocks);
            self.ranges.push((b * self.lpb, (m * self.lpb) as u32));
            b += m;
        }
    }

    fn reset(&mut self) {
        self.runs.clear();
        self.spans.clear();
        self.ranges.clear();
        self.held = 0;
    }

    /// Runs of the command (built, or in flight).
    pub fn runs(&self) -> &[(u64, u32)] {
        &self.runs
    }

    /// Device ranges of the built command.
    pub fn ranges(&self) -> &[(u64, u32)] {
        &self.ranges
    }

    /// Engine blocks the device ranges cover.
    pub fn range_blocks(&self) -> u64 {
        self.ranges.iter().map(|r| u64::from(r.1)).sum::<u64>() / self.lpb
    }

    /// The built command was submitted at store clock `now`.
    pub fn submitted(&mut self, now: u64) {
        self.in_flight = true;
        self.issued = now;
    }

    /// The built command was not submitted: its windows are dirty candidates again; its runs (to release) are the
    /// caller's.
    pub fn unbuilt(&mut self) -> Vec<(u64, u32)> {
        for i in 0..self.spans.len() {
            let (f, l) = self.spans[i];
            for w in f..=l {
                Self::set(&mut self.dirty, &mut self.n_dirty, w);
                self.set_cand(w);
            }
        }
        self.take()
    }

    /// Return the released run buffer for the next command without allocating.
    pub fn recycle(&mut self, mut runs: Vec<(u64, u32)>) {
        runs.clear();
        self.runs = runs;
    }

    /// The command in flight completed at store clock `now`: the pause before the next one (as long as it took, at least
    /// `gap`); its runs (to release) are the caller's. Returns its latency and its latency per unit it deallocated (the
    /// device ranges, not the windows held around them; rounded up; the caller keeps the device's slowest,
    /// `DevIdle::trim_unit_note`).
    pub fn completed(&mut self, now: u64, gap: u64) -> (u64, u64, Vec<(u64, u32)>) {
        let lat = now.saturating_sub(self.issued);
        // the unit `build` budgets: alignment padding the command held but did not send is no unit
        let per_unit = (u128::from(lat) * u128::from(self.unit_blocks))
            .div_ceil(u128::from(self.range_blocks().max(1)))
            .min(u128::from(u64::MAX)) as u64;
        self.pause_until = now + lat.max(gap);
        (lat, per_unit, self.take())
    }

    fn take(&mut self) -> Vec<(u64, u32)> {
        self.in_flight = false;
        self.held = 0;
        self.spans.clear();
        self.ranges.clear();
        std::mem::take(&mut self.runs)
    }
}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    const GAP: u64 = 10_000;

    fn lim(ranges: u32, range_lbas: u32, max_lbas: u64, gran_lbas: u64) -> DeallocLimits {
        DeallocLimits {
            max_ranges: ranges,
            range_lbas,
            max_lbas,
            gran_lbas,
            via: "test",
        }
    }

    fn big() -> DeallocLimits {
        lim(256, u32::MAX, u64::MAX, 1)
    }

    /// Run the built command like the shard: hold its runs, submit, complete after `lat`, release them (and rearm the
    /// granules beside them, `Shard::trim_release`).
    fn run(t: &mut Trim, a: &mut Alloc, lat: u64) -> Vec<(u64, u32)> {
        for &(b, n) in t.runs() {
            a.hold_free(b, n);
        }
        assert_eq!(a.n_held(), t.held());
        t.submitted(1);
        assert!(!t.ready());
        let (l, _, r) = t.completed(1 + lat, GAP);
        assert_eq!(l, lat);
        for &(b, n) in &r {
            a.release_held(b, n);
            t.unbusy(a, b, u64::from(n));
        }
        r
    }

    /// Build and run commands until no candidate is left; the runs deallocated, sorted.
    fn drain(t: &mut Trim, a: &mut Alloc) -> Vec<(u64, u32)> {
        let mut all = Vec::new();
        for _ in 0..10_000 {
            if !t.build(a, u64::MAX, u64::MAX) {
                if t.cand_windows() == 0 {
                    all.sort_unstable();
                    return all;
                }
                continue;
            }
            all.extend(run(t, a, 0));
        }
        panic!("no progress");
    }

    #[test]
    fn off_and_granularity() {
        assert!(!Trim::new(DeallocLimits::NONE, 8).on());
        // one window does not fit in one command: off
        let t = Trim::new(lim(256, 4, 1 << 20, 1), 8);
        assert_eq!(t.via(), "off(device limits below one window or granule)");
        let t = Trim::new(lim(256, u32::MAX, 8 * (WIN - 1), 1), 8);
        assert_eq!(t.via(), "off(device limits below one window or granule)");
        // several ranges carry one window
        assert!(Trim::new(lim(4, 8 * 64, 1 << 20, 1), 8).on());
        // granularity above one window: on while one command carries a granule; in blocks: lcm(gran, lpb) / lpb
        assert_eq!(
            Trim::new(lim(256, u32::MAX, u64::MAX, 8 * 2 * WIN), 8).gran,
            2 * WIN
        );
        assert_eq!(
            Trim::new(lim(256, u32::MAX, 8 * (2 * WIN - 1), 8 * 2 * WIN), 8).via(),
            "off(device limits below one window or granule)"
        );
        assert_eq!(Trim::new(lim(256, u32::MAX, u64::MAX, 16), 8).gran, 2);
        assert_eq!(Trim::new(lim(256, u32::MAX, u64::MAX, 12), 8).gran, 3);
        assert_eq!(Trim::new(big(), 8).gran, 1);
    }

    /// Only whole free windows go out, adjacent ones joined into one range; a window with a busy block stays dirty and
    /// goes out whole once its last busy block is free.
    #[test]
    fn whole_windows_only() {
        let mut a = Alloc::new(100, 10 * WIN);
        a.apply_alloc_replay(100 + WIN + 5, 3); // window 1 in use
        a.apply_alloc_replay(100 + 6 * WIN - 2, 4); // straddles windows 5/6
        let mut t = Trim::new(big(), 1);
        t.mark_all(&a);
        assert_eq!((t.dirty_windows(), t.cand_windows()), (10, 7));
        // budget one window: the first command takes window 0
        assert!(t.build(&a, u64::MAX, 1));
        assert_eq!(t.ranges(), &[(100, WIN as u32)]);
        run(&mut t, &mut a, 0);
        assert_eq!(
            drain(&mut t, &mut a),
            vec![
                (100 + 2 * WIN, (3 * WIN) as u32),
                (100 + 7 * WIN, (3 * WIN) as u32)
            ]
        );
        assert_eq!((t.dirty_windows(), t.cand_windows()), (3, 0));
        // the busy blocks of window 1 freed (a checkpoint passed): it goes out whole
        a.apply_free(100 + WIN + 5, 3);
        a.release_held(100 + WIN + 5, 3);
        t.freed(&a, 100 + WIN + 5, 3);
        assert_eq!(t.cand_windows(), 1);
        assert_eq!(drain(&mut t, &mut a), vec![(100 + WIN, WIN as u32)]);
        // a reservation given back in a clean window: no candidate
        let b = a.reserve(4).unwrap();
        a.unreserve(b, 4);
        t.unbusy(&a, b, 4);
        assert_eq!(t.cand_windows(), 0);
        // window 5's busy blocks freed: a candidate; window 6 still in use
        a.apply_free(100 + 6 * WIN - 2, 2);
        a.release_held(100 + 6 * WIN - 2, 2);
        t.freed(&a, 100 + 6 * WIN - 2, 2);
        assert_eq!((t.cand_windows(), t.dirty_windows()), (1, 2));
        // window 6 dirty and whole free again by a give-back: a candidate
        let b = 100 + 6 * WIN;
        a.apply_free(b, 2);
        a.release_held(b, 2);
        assert_eq!(a.window_busy(6), 0);
        t.unbusy(&a, b, 2);
        assert_eq!(t.cand_windows(), 2);
        assert_eq!(
            drain(&mut t, &mut a),
            vec![(100 + 5 * WIN, (2 * WIN) as u32)]
        );
        assert_eq!((t.dirty_windows(), t.cand_windows()), (0, 0));
    }

    #[test]
    fn candidates_in_use_again_are_dropped_and_granularity_cuts_inward() {
        let a0 = Alloc::new(0, 4 * WIN);
        let mut a = a0.clone();
        let mut t = Trim::new(big(), 1);
        t.mark_all(&a);
        // window 1 in use since it was marked
        a.apply_alloc_replay(WIN + 7, 1);
        assert!(t.build(&a, u64::MAX, 8));
        assert_eq!(t.runs(), &[(0, WIN as u32), (2 * WIN, (2 * WIN) as u32)]);
        assert_eq!((t.dirty_windows(), t.cand_windows()), (1, 0));
        // granularity cut inward: the held runs stay whole windows
        let mut a = Alloc::new(3, 2 * WIN);
        let mut t = Trim::new(lim(256, u32::MAX, u64::MAX, 8), 1);
        t.mark_all(&a);
        assert!(t.build(&a, u64::MAX, 8));
        assert_eq!(t.runs(), &[(3, (2 * WIN) as u32)]);
        assert_eq!(t.ranges(), &[(8, (2 * WIN - 8) as u32)]);
        assert_eq!(t.range_blocks(), 2 * WIN - 8);
        run(&mut t, &mut a, 0);
        assert_eq!(a.free_windows(), 2);
        // a window that straddles an extent start is no whole free window
        let a = Alloc::with_extents(0, WIN + 10, &[(5000, 2 * WIN)]);
        assert!(a.free_window_phys(0).is_some() && a.free_window_phys(1).is_none());
        let mut t = Trim::new(big(), 1);
        t.mark_all(&a);
        assert!(t.build(&a, u64::MAX, 8));
        assert_eq!(t.runs(), &[(0, WIN as u32), (5000 + WIN - 10, WIN as u32)]);
    }

    /// No slow-start: a command takes as many units as fit in the bound (a tenth of the gap) at the slowest latency per
    /// unit measured, at least one; the first takes one. The pause is the latency, at least a gap; the cap holds whole
    /// windows of it, none below one window.
    #[test]
    fn budget_fits_the_bound_at_the_slowest_unit_latency() {
        let mut a = Alloc::new(0, 64 * WIN);
        let mut t = Trim::new(big(), 1);
        assert_eq!(Trim::bound(GAP), GAP / 10);
        assert_eq!(t.budget(0, GAP), 1, "nothing measured: one unit");
        assert_eq!(t.budget(GAP / 40, GAP), 4);
        assert_eq!(
            t.budget(GAP, GAP),
            1,
            "slower than the bound: still one unit"
        );
        assert_eq!(t.budget(1, GAP), t.max_units.min(GAP / 10));
        t.mark_all(&a);
        assert!(t.build(&a, u64::MAX, t.budget(GAP / 40, GAP)));
        assert_eq!(t.held_windows(), 4);
        for &(b, n) in t.runs() {
            a.hold_free(b, n);
        }
        t.submitted(1);
        let (lat, per_unit, runs) = t.completed(1 + 10, GAP);
        assert_eq!((lat, per_unit), (10, 3), "10 ns over 4 units, rounded up");
        assert_eq!(t.pause_until(), 11 + GAP);
        for &(b, n) in &runs {
            a.release_held(b, n);
        }
        t.recycle(runs);
        assert!(t.build(&a, u64::MAX, 2));
        t.submitted(5);
        let (_, per_unit, runs) = t.completed(5 + 4 * GAP, GAP);
        assert_eq!(per_unit, 2 * GAP);
        assert_eq!(
            t.pause_until(),
            5 + 8 * GAP,
            "the pause is as long as the command"
        );
        t.recycle(runs);
        // the cap: whole windows of it, none below one window
        assert!(t.build(&a, 3 * WIN - 1, 64));
        assert_eq!(t.held_windows(), 2);
        t.unbuilt();
        assert!(!t.build(&a, WIN - 1, 64));
        assert!(t.ready());
        // a granule unit: latency per granule, not per window
        let a = Alloc::new(0, 64 * WIN);
        let mut t = Trim::new(lim(256, u32::MAX, u64::MAX, 8192), 1);
        t.mark_all(&a);
        assert!(t.build(&a, u64::MAX, 2));
        assert_eq!(t.held_windows(), 64);
        t.submitted(0);
        assert_eq!(t.completed(1000, GAP).1, 500);
    }

    #[test]
    fn device_limits_split() {
        let mut a = Alloc::new(0, 16 * WIN);
        // windows 3, 7, 11, 15 in use: runs of 3 windows
        for w in [3, 7, 11, 15] {
            a.apply_alloc_replay(w * WIN, 1);
        }
        // 2 ranges per command, 1 window per range
        let mut t = Trim::new(lim(2, WIN as u32, u64::MAX, 1), 1);
        t.mark_all(&a);
        let mut cmds = 0;
        while t.build(&a, u64::MAX, 64) {
            assert!(t.ranges().len() <= 2 && t.ranges().iter().all(|r| u64::from(r.1) == WIN));
            run(&mut t, &mut a, 0);
            cmds += 1;
        }
        // a run of 3 windows needs 3 ranges: the walk splits it into 2 + 1
        assert_eq!((cmds, t.cand_windows(), t.dirty_windows()), (6, 0, 4));
        // 4 windows per command, 2 LBAs per block
        let mut a = Alloc::new(0, 16 * WIN);
        let mut t = Trim::new(lim(256, u32::MAX, 2 * 4 * WIN, 1), 2);
        t.mark_all(&a);
        assert!(t.build(&a, u64::MAX, 64));
        assert_eq!(t.ranges(), &[(0, (2 * 4 * WIN) as u32)]);
        t.unbuilt();
        assert_eq!(drain(&mut t, &mut a).len(), 4);
    }

    #[test]
    fn extent_start_ends_a_run() {
        // the second extent right after the first in engine blocks: still two runs
        let mut a = Alloc::with_extents(0, 2 * WIN, &[(2 * WIN, 2 * WIN)]);
        let mut t = Trim::new(big(), 1);
        t.mark_all(&a);
        assert!(t.build(&a, u64::MAX, 8));
        assert_eq!(
            t.runs(),
            &[(0, (2 * WIN) as u32), (2 * WIN, (2 * WIN) as u32)]
        );
        run(&mut t, &mut a, 0);
    }

    /// A region base the granularity does not align and `gran` == one window: a single window of it cuts to nothing, so
    /// an empty cut keeps it dirty and takes the free window beside it — the two cover one aligned granule, also when the
    /// neighbour is freed in a later pass.
    #[test]
    fn a_misaligned_pair_covers_one_aligned_granule() {
        let mut a = Alloc::new(16, 3 * WIN);
        a.apply_alloc_replay(16, WIN as u32); // windows 0 and 1 in use
        a.apply_alloc_replay(16 + WIN, WIN as u32);
        let mut t = Trim::new(lim(256, u32::MAX, u64::MAX, WIN), 1);
        assert_eq!(t.gran, WIN);
        t.mark_all(&a);
        assert_eq!((t.cand_windows(), t.dirty_windows()), (1, 3));
        // window 2 free on its own: its cut holds no granule, nothing goes out and it stays dirty
        assert!(!t.build(&a, u64::MAX, 1));
        assert_eq!((t.cand_windows(), t.dirty_windows()), (0, 3));
        // window 1 freed in a later pass: both go out as one granule (the base is 16 blocks off)
        a.apply_free(16 + WIN, WIN as u32);
        a.release_held(16 + WIN, WIN as u32);
        t.freed(&a, 16 + WIN, WIN);
        assert!(t.build(&a, u64::MAX, 1));
        assert_eq!(t.runs(), &[(16 + WIN, (2 * WIN) as u32)]);
        assert_eq!(t.ranges(), &[(2 * WIN, WIN as u32)]);
        assert_eq!(t.held_windows(), 2);
        run(&mut t, &mut a, 0);
        // window 0 stays in use and dirty
        assert_eq!((t.dirty_windows(), t.cand_windows()), (1, 0));
    }

    /// Two adjacent, dirty, whole free windows whose base the granularity (one window) misaligns: the cut of one window
    /// holds no granule, so [`Trim::emit`] takes the pair. The pair is two windows: a command whose cap covers one
    /// window (half the whole free windows, the headroom allocation and meta growth rely on) must not hold it. The
    /// windows stay dirty and candidates until a command with room for both goes out.
    #[test]
    fn a_neighbour_pair_never_exceeds_the_hold_cap() {
        let a = Alloc::new(WIN / 2, 2 * WIN);
        let mut t = Trim::new(lim(256, u32::MAX, u64::MAX, WIN), 1);
        assert_eq!(t.gran, WIN);
        t.mark_all(&a);
        assert_eq!((t.dirty_windows(), t.cand_windows()), (2, 2));
        // cap of one window: the pair needs two, nothing goes out, nothing is held, the windows stay candidates
        assert!(!t.build(&a, WIN, 1));
        assert_eq!(t.held(), 0);
        assert!(t.held() <= WIN);
        assert_eq!((t.dirty_windows(), t.cand_windows()), (2, 2));
        // the cap for both: the pair goes out as one aligned granule and stays within it
        assert!(t.build(&a, 2 * WIN, 1));
        assert_eq!(t.runs(), &[(WIN / 2, (2 * WIN) as u32)]);
        assert_eq!(t.ranges(), &[(WIN, WIN as u32)]);
        assert_eq!(t.held(), 2 * WIN);
        assert!(t.held() <= 2 * WIN);
    }

    /// A 32 MiB preferred granularity (8192 blocks = 32 windows; 4 KiB and 512 B LBAs): only a whole free, aligned
    /// granule goes out. A lone free window grows to it; one in a partly busy granule stays dirty and is no candidate.
    #[test]
    fn a_granule_of_32_windows_goes_out_only_whole() {
        for lpb in [1, 8] {
            let mut a = Alloc::new(0, 96 * WIN);
            a.apply_alloc_replay(0, (32 * WIN) as u32);
            a.apply_alloc_replay(64 * WIN, (6 * WIN) as u32);
            a.apply_alloc_replay(71 * WIN, (25 * WIN) as u32);
            let mut t = Trim::new(lim(256, u32::MAX, u64::MAX, 8192 * lpb), lpb);
            assert_eq!((t.on(), t.gran), (true, 8192));
            t.mark_all(&a);
            assert_eq!(t.cand_windows(), 33);
            // the cap must hold the whole granule
            assert!(!t.build(&a, 32 * WIN - 1, 1));
            assert_eq!((t.held(), t.cand_windows()), (0, 33));
            assert!(t.build(&a, 32 * WIN, 1));
            assert_eq!(t.runs(), &[(32 * WIN, (32 * WIN) as u32)]);
            assert_eq!(t.ranges(), &[(32 * WIN * lpb, (32 * WIN * lpb) as u32)]);
            run(&mut t, &mut a, 0);
            // window 70 shares its granule with busy windows: nothing goes out, it stays dirty
            assert!(!t.build(&a, u64::MAX, 1));
            assert_eq!(t.cand_windows(), 0);
            assert_eq!(t.dirty_windows(), 96 - 32);
            // window 40 written and freed again: the whole granule goes out, its clean windows with it
            a.apply_alloc_replay(40 * WIN, 1);
            a.apply_free(40 * WIN, 1);
            a.release_held(40 * WIN, 1);
            t.freed(&a, 40 * WIN, 1);
            assert_eq!((t.cand_windows(), t.dirty_windows()), (1, 96 - 32 + 1));
            assert!(t.build(&a, u64::MAX, 1));
            assert_eq!(t.runs(), &[(32 * WIN, (32 * WIN) as u32)]);
            run(&mut t, &mut a, 0);
            assert_eq!((t.cand_windows(), t.dirty_windows()), (0, 96 - 32));
        }
    }

    /// A region base the granularity misaligns: the command holds the 33 windows the one whole granule touches; the
    /// windows whose granules reach beyond the region stay dirty without being candidates.
    #[test]
    fn a_misaligned_granule_holds_the_windows_it_touches() {
        for lpb in [1, 8] {
            let a = Alloc::new(128, 66 * WIN);
            let mut t = Trim::new(lim(256, u32::MAX, u64::MAX, 8192 * lpb), lpb);
            t.mark_all(&a);
            assert!(t.build(&a, u64::MAX, 1));
            assert_eq!(t.runs(), &[(128 + 31 * WIN, (33 * WIN) as u32)]);
            assert_eq!(t.ranges(), &[(8192 * lpb, (8192 * lpb) as u32)]);
            assert_eq!((t.held_windows(), t.cand_windows()), (33, 0));
            assert_eq!((t.held_in(30), t.held_in(31), t.held_in(63)), (0, WIN, WIN));
            assert_eq!(t.dirty_windows(), 66 - 33);
        }
    }

    /// Budgets count units: with a granule above one window, four scattered dirty windows are four granules and a
    /// budget of one takes one of them, a budget of two two; a cap below one granule takes none.
    #[test]
    fn budgets_count_granules_not_walked_windows() {
        let a = Alloc::new(0, 128 * WIN);
        let mut t = Trim::new(lim(256, u32::MAX, u64::MAX, 8192), 1);
        for w in [5, 40, 70, 100] {
            t.freed(&a, w * WIN, 1);
        }
        assert_eq!((t.dirty_windows(), t.cand_windows()), (4, 4));
        assert!(t.build(&a, u64::MAX, 1));
        assert_eq!(t.runs(), &[(0, (32 * WIN) as u32)]);
        t.unbuilt();
        // from the cursor (window 40): its granule and window 70's, joined
        assert!(t.build(&a, u64::MAX, 2));
        assert_eq!(t.runs(), &[(32 * WIN, (64 * WIN) as u32)]);
        assert_eq!(t.ranges(), &[(32 * WIN, (64 * WIN) as u32)]);
        t.unbuilt();
        assert!(!t.build(&a, 32 * WIN - 1, 1));
        assert!(t.ready());
    }

    /// A misaligned granule (gran = one window, base half a window off) is held as two windows but deallocates one
    /// granule: its latency per unit is the latency of that one unit, not half of it.
    #[test]
    fn per_unit_latency_counts_deallocated_units_not_held_windows() {
        let a = Alloc::new(WIN / 2, 2 * WIN);
        let mut t = Trim::new(lim(256, u32::MAX, u64::MAX, WIN), 1);
        t.mark_all(&a);
        assert!(t.build(&a, u64::MAX, 1));
        assert_eq!((t.held_windows(), t.range_blocks()), (2, WIN));
        t.submitted(0);
        assert_eq!(t.completed(1000, GAP).1, 1000);
    }

    /// A device granule between half a window and a window (192 blocks): the walk's granule is two of them (384, at
    /// least a window), so the windows of one unit hold no second whole granule. A budget of one sends one granule per
    /// command, also on the windows a previous command shared (granule 0 in windows 0-1, then windows 1-2: never the
    /// 384 blocks of two units), on aligned and misaligned data regions (the production layout); the drain sends every
    /// whole granule exactly once. Larger budgets send exactly their units; the latency per unit is per granule sent.
    #[test]
    fn a_unit_sends_one_granule_between_half_a_window_and_a_window() {
        const G: u64 = 2 * 192;
        let mk = || Trim::new(lim(256, u32::MAX, u64::MAX, 192), 1);
        assert_eq!((mk().gran, mk().unit_blocks), (G, G));
        for base in [0, 1, 5, WIN / 2, 192, G + 7] {
            let mut a = Alloc::new(base, 64 * WIN);
            let mut t = mk();
            t.mark_all(&a);
            let mut sent = Vec::new();
            for _ in 0..1000 {
                if !t.build(&a, u64::MAX, 1) {
                    break;
                }
                assert_eq!(t.range_blocks(), G, "base {base}: one unit per command");
                sent.extend(t.ranges().iter().map(|&(b, n)| (b, u64::from(n))));
                run(&mut t, &mut a, 0);
            }
            assert_eq!(t.cand_windows(), 0, "base {base}");
            sent.sort_unstable();
            let first = base.next_multiple_of(G);
            let n = (base + 64 * WIN - first) / G;
            let all: Vec<_> = (0..n).map(|k| (first + k * G, G)).collect();
            assert_eq!(sent, all, "base {base}: every granule once");
            for budget in 1..=16 {
                let a = Alloc::new(base, 64 * WIN);
                let mut t = mk();
                t.mark_all(&a);
                assert!(t.build(&a, u64::MAX, budget));
                assert_eq!(t.range_blocks(), budget * G, "base {base} budget {budget}");
                t.submitted(0);
                assert_eq!(t.completed(budget * 300, GAP).1, 300);
            }
        }
    }

    /// One range per command of at most one granule: a misaligned granule held as two windows is one range after the
    /// inward cut, so it goes out (counted before the cut it was two ranges and never built).
    #[test]
    fn a_misaligned_granule_is_one_range_after_the_cut() {
        let a = Alloc::new(WIN / 2, 2 * WIN);
        let mut t = Trim::new(lim(1, WIN as u32, u64::MAX, WIN), 1);
        assert!(t.on());
        t.mark_all(&a);
        assert!(t.build(&a, u64::MAX, 1));
        assert_eq!(t.runs(), &[(WIN / 2, (2 * WIN) as u32)]);
        assert_eq!(t.ranges(), &[(WIN, WIN as u32)]);
    }

    /// Misaligned granules A (windows 1-3) and B (windows 3-5) share window 3. B's dirty window 5 loses its candidate
    /// bit while window 4 is reserved; the reservation comes back while A holds window 3, so it cannot rearm B. A's
    /// release rearms B: B goes out.
    #[test]
    fn a_granule_sharing_a_held_window_is_rearmed_at_the_release() {
        let mut a = Alloc::new(WIN / 2, 6 * WIN);
        let mut t = Trim::new(lim(256, u32::MAX, u64::MAX, 2 * WIN), 1);
        let (w1, w4, w5) = (WIN / 2 + WIN, WIN / 2 + 4 * WIN, WIN / 2 + 5 * WIN);
        a.apply_alloc_replay(w4, 1);
        t.freed(&a, w1, 1);
        t.freed(&a, w5, 1);
        assert_eq!(t.cand_windows(), 2);
        assert!(t.build(&a, u64::MAX, 2));
        assert_eq!(t.runs(), &[(w1, (3 * WIN) as u32)]);
        assert_eq!(
            (t.cand_windows(), t.dirty_windows()),
            (0, 1),
            "B dropped, stays dirty"
        );
        for &(b, n) in t.runs() {
            a.hold_free(b, n);
        }
        t.submitted(1);
        // the reservation in window 4 comes back while A holds window 3
        a.apply_free(w4, 1);
        a.release_held(w4, 1);
        t.unbusy(&a, w4, 1);
        assert_eq!(t.cand_windows(), 0);
        let (_, _, r) = t.completed(2, GAP);
        for &(b, n) in &r {
            a.release_held(b, n);
            t.unbusy(&a, b, u64::from(n));
        }
        assert_eq!(t.cand_windows(), 1, "A's release rearmed B");
        assert!(t.build(&a, u64::MAX, 1));
        assert_eq!(t.runs(), &[(WIN / 2 + 3 * WIN, (3 * WIN) as u32)]);
    }

    /// A dirty window whose granule was not whole free lost its candidate bit; a reservation given back that completes
    /// the granule makes it a candidate again.
    #[test]
    fn a_granule_completed_by_a_given_back_reservation_rearms_its_dirty_windows() {
        let mut a = Alloc::new(0, 64 * WIN);
        let b = a.reserve(4).unwrap();
        assert_eq!(a.window_of(b), Some(0));
        let mut t = Trim::new(lim(256, u32::MAX, u64::MAX, 8192), 1);
        t.freed(&a, 5 * WIN, 1);
        assert_eq!(t.cand_windows(), 1);
        assert!(!t.build(&a, u64::MAX, 1));
        assert_eq!((t.dirty_windows(), t.cand_windows()), (1, 0));
        a.unreserve(b, 4);
        t.unbusy(&a, b, 4);
        assert_eq!(t.cand_windows(), 1);
        assert!(t.build(&a, u64::MAX, 1));
        assert_eq!(t.runs(), &[(0, (32 * WIN) as u32)]);
    }

    #[test]
    fn held_windows_and_not_submitted() {
        let mut a = Alloc::new(0, 8 * WIN);
        a.apply_alloc_replay(2 * WIN, 1);
        let mut t = Trim::new(big(), 1);
        t.mark_all(&a);
        assert!(t.build(&a, u64::MAX, 8));
        for &(b, n) in t.runs() {
            a.hold_free(b, n);
        }
        t.submitted(1);
        assert_eq!((t.held_windows(), a.free_windows()), (7, 0));
        assert_eq!(
            (0..8).map(|w| t.held_in(w)).collect::<Vec<_>>(),
            [WIN, WIN, 0, WIN, WIN, WIN, WIN, WIN]
        );
        let (_, _, r) = t.completed(2, GAP);
        for (b, n) in r {
            a.release_held(b, n);
        }
        assert_eq!(
            (t.held_in(0), a.free_windows(), t.cand_windows()),
            (0, 7, 0)
        );
        // not submitted: dirty candidates again
        t.mark_all(&a);
        assert!(t.build(&a, u64::MAX, 8));
        assert_eq!(t.unbuilt().len(), 2);
        assert_eq!((t.cand_windows(), t.dirty_windows(), t.held()), (7, 8, 0));
        // off: nothing is ever marked
        t.turn_off("off(test)");
        t.mark_all(&a);
        assert!(!t.ready());
    }
}
