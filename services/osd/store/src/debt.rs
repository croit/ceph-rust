// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
//! Native OMAP structural admission, independent of physical-space admission (ADR 0662).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub enabled: bool,
    pub soft: usize,
    pub hard: usize,
    pub resume: usize,
    pub max_delay_ms: u64,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            soft: 16,
            hard: 32,
            resume: 12,
            max_delay_ms: 250,
        }
    }
}
impl Config {
    pub fn validate(self) -> Result<(), crate::StoreError> {
        if !self.enabled {
            return Ok(());
        }
        if !(crate::olsm::FAN - 1 < self.resume && self.resume < self.soft && self.soft < self.hard)
            || self.max_delay_ms > u64::MAX / 1_000_000
        {
            return Err(crate::StoreError::Invalid(
                "olsm debt requires F-1 < resume < soft < hard and representable delay",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Normal,
    Slow,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionReason {
    OmapDebtPacing { until: u64 },
    OmapDebtHard,
}

/// Travels with the immutable prepared transaction through every retry.
#[derive(Debug, Default)]
pub(crate) struct Wait {
    pub reason: Option<AdmissionReason>,
    pub since: Option<u64>,
    /// The growth estimate already computed by WAL-credit validation.
    pub bytes: usize,
    delayed: bool,
    stopped: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub transitions: u64,
    pub delayed: u64,
    pub stopped: u64,
    pub refusals: u64,
    pub slow_ns: u64,
    pub stopped_ns: u64,
    pub wait_ns: u64,
    pub admitted_bytes: u64,
    pub no_merge_ns: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Controller {
    pub state: State,
    pub epoch: u64,
    pub deadline: Option<u64>,
    pub stats: Stats,
    debt: usize,
    cfg: Option<Config>,
    clock: u64,
    last: u64,
    pub no_merge: bool,
    pub last_log: Option<u64>,
    pub stopped_since: Option<u64>,
    pub transition_pending: bool,
    pub stop_duration: u64,
}
impl Controller {
    pub fn update(&mut self, cfg: Config, debt: usize, now: u64, no_merge: bool) -> bool {
        let elapsed = now.saturating_sub(self.last);
        match self.state {
            State::Slow => self.stats.slow_ns += elapsed,
            State::Stopped => {
                self.stats.stopped_ns += elapsed;
                if self.no_merge {
                    self.stats.no_merge_ns += elapsed;
                }
            }
            State::Normal => {}
        }
        self.last = now;
        self.no_merge = no_merge;
        let state = if !cfg.enabled {
            State::Normal
        } else if debt >= cfg.hard || self.state == State::Stopped && debt > cfg.resume {
            State::Stopped
        } else if debt >= cfg.soft {
            State::Slow
        } else {
            State::Normal
        };
        let changed = state != self.state;
        if changed || self.debt != debt || self.cfg != Some(cfg) {
            self.epoch = self.epoch.wrapping_add(1);
            self.deadline = None;
        }
        if changed {
            self.transition_pending = true;
            if self.state == State::Stopped {
                self.stop_duration = self.stopped_since.map_or(0, |t| now.saturating_sub(t));
            }
            self.stats.transitions += 1;
            if state == State::Stopped {
                self.stopped_since = Some(now);
            }
        }
        if state != State::Slow || self.state != State::Slow {
            self.clock = now;
        }
        self.state = state;
        self.debt = debt;
        self.cfg = Some(cfg);
        self.expire(now);
        changed
    }

    /// Timer progress is independent of the driver's runnable-work fast path.
    pub fn expire(&mut self, now: u64) {
        if self.deadline.is_some_and(|t| now >= t) {
            self.deadline = None;
            self.epoch = self.epoch.wrapping_add(1);
        }
    }

    pub fn elapsed(&self, now: u64) -> u64 {
        now.saturating_sub(self.last)
    }

    pub fn unit_delay(&self, mt: usize) -> u64 {
        self.spacing(mt, mt)
    }

    fn spacing(&self, bytes: usize, mt: usize) -> u64 {
        let Some(cfg) = self.cfg else {
            return 0;
        };
        if self.state != State::Slow {
            return 0;
        }
        let delay = u128::from(cfg.max_delay_ms) * 1_000_000;
        let fraction = self.debt.saturating_sub(cfg.soft).min(cfg.hard - cfg.soft) as u128;
        ((delay * fraction / (cfg.hard - cfg.soft) as u128).saturating_mul(bytes as u128)
            / mt.max(1) as u128)
            .min(u128::from(u64::MAX)) as u64
    }

    pub fn check(&mut self, wait: &mut Wait, now: u64, mt: usize) -> Option<AdmissionReason> {
        let until = self
            .clock
            .saturating_sub(self.spacing(mt / crate::olsm::FAN, mt));
        let reason = match self.state {
            State::Stopped => Some(AdmissionReason::OmapDebtHard),
            State::Slow if now < until => {
                self.deadline = Some(until);
                Some(AdmissionReason::OmapDebtPacing { until })
            }
            _ => None,
        };
        wait.reason = reason;
        if let Some(reason) = reason {
            wait.since.get_or_insert(now);
            self.stats.refusals += 1;
            match reason {
                AdmissionReason::OmapDebtPacing { .. } if !wait.delayed => {
                    wait.delayed = true;
                    self.stats.delayed += 1;
                }
                AdmissionReason::OmapDebtHard if !wait.stopped => {
                    wait.stopped = true;
                    self.stats.stopped += 1;
                }
                _ => {}
            }
        }
        reason
    }

    /// Called only after successful commit. Failed downstream checks never spend credit.
    pub fn accepted(&mut self, bytes: usize, since: Option<u64>, now: u64, mt: usize) {
        self.clock = self.clock.max(now).saturating_add(self.spacing(bytes, mt));
        self.stats.admitted_bytes += bytes as u64;
        if let Some(t) = since {
            self.stats.wait_ns += now.saturating_sub(t);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hysteresis_disable_reenable_and_timer_without_io() {
        let cfg = Config::default();
        let mut c = Controller::default();
        c.update(cfg, 24, 0, false);
        let mut w = Wait::default();
        assert_eq!(c.check(&mut w, 0, 8000), None);
        c.accepted(8000, None, 0, 8000);
        let Some(AdmissionReason::OmapDebtPacing { until }) = c.check(&mut w, 0, 8000) else {
            panic!()
        };
        assert_eq!(until, 109_375_000);
        for _ in 0..100 {
            assert!(c.check(&mut w, 0, 8000).is_some());
        }
        assert_eq!(c.stats.delayed, 1);
        let epoch = c.epoch;
        c.update(cfg, 24, until, false);
        assert!(c.epoch > epoch);
        assert_eq!(c.check(&mut w, until, 8000), None);
        c.update(cfg, 32, until, false);
        assert_eq!(
            c.check(&mut w, until, 8000),
            Some(AdmissionReason::OmapDebtHard)
        );
        for debt in (13..32).rev() {
            c.update(cfg, debt, until, false);
            assert_eq!(c.state, State::Stopped);
        }
        c.update(cfg, 12, until, false);
        assert_eq!(c.state, State::Normal);
        c.update(cfg, 40, until, true);
        let epoch = c.epoch;
        c.update(
            Config {
                enabled: false,
                ..cfg
            },
            40,
            until + 1,
            true,
        );
        assert!(c.epoch > epoch);
        assert_eq!(c.check(&mut w, until + 1, 8000), None);
        c.update(cfg, 40, until + 2, true);
        assert_eq!(c.state, State::Stopped);
        assert_eq!(c.stats.stopped, 1);
    }

    #[test]
    fn bytes_borrow_once_and_downstream_refusals_do_not_charge() {
        let cfg = Config::default();
        let mut c = Controller::default();
        c.update(cfg, 24, 0, false);
        let mut w = Wait::default();
        for _ in 0..100 {
            // Validation succeeds here but fails later (WAL/tree/etc.).
            assert_eq!(c.check(&mut w, 0, 8000), None);
        }
        assert_eq!(c.stats.admitted_bytes, 0);
        c.accepted(16000, None, 0, 8000);
        assert_eq!(c.clock, 250_000_000);
        assert_eq!(
            c.check(&mut w, 0, 8000),
            Some(AdmissionReason::OmapDebtPacing { until: 234_375_000 })
        );
        // Idle time cannot build unbounded burst credit.
        c.update(cfg, 24, 10_000_000_000, false);
        c.accepted(16000, None, 10_000_000_000, 8000);
        assert_eq!(c.clock, 10_250_000_000);
    }

    #[test]
    fn stopped_without_eligible_work_has_its_own_duration() {
        let mut c = Controller::default();
        c.update(Config::default(), 40, 10, true);
        c.update(Config::default(), 40, 1010, true);
        assert_eq!(c.stats.no_merge_ns, 1000);
        assert_eq!(c.stats.slow_ns, 0);
        assert_eq!(c.stats.stopped_ns, 1000);
        c.update(Config::default(), 40, 2010, false);
        assert_eq!(c.stats.no_merge_ns, 2000);
        c.update(Config::default(), 40, 3010, false);
        assert_eq!(c.stats.no_merge_ns, 2000);
    }

    #[test]
    fn slow_reconfiguration_preserves_borrowed_clock_and_recomputes_spacing() {
        let mut c = Controller::default();
        let cfg = Config::default();
        c.update(cfg, 24, 0, false);
        c.accepted(16000, None, 0, 8000);
        let mut w = Wait::default();
        for (delay, until) in [(500, 218_750_000), (0, 250_000_000), (250, 234_375_000)] {
            c.update(
                Config {
                    max_delay_ms: delay,
                    ..cfg
                },
                24,
                1,
                false,
            );
            assert_eq!(c.clock, 250_000_000);
            assert_eq!(
                c.check(&mut w, 1, 8000),
                Some(AdmissionReason::OmapDebtPacing { until })
            );
        }
        c.update(
            Config {
                soft: 20,
                hard: 36,
                ..cfg
            },
            24,
            1,
            false,
        );
        assert_eq!(c.clock, 250_000_000);
        assert_eq!(
            c.check(&mut w, 1, 8000),
            Some(AdmissionReason::OmapDebtPacing { until: 242_187_500 })
        );
    }

    #[test]
    fn thresholds_are_validated_when_enabled() {
        for (resume, soft, hard) in [(7, 16, 32), (16, 16, 32), (12, 32, 32), (12, 33, 32)] {
            assert!(
                Config {
                    enabled: true,
                    resume,
                    soft,
                    hard,
                    ..Config::default()
                }
                .validate()
                .is_err()
            );
        }
        Config::default().validate().unwrap();
    }
}
