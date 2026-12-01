// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
//! Bounded, volatile LIST heat and estimated rewrite credit. No persistent state.

use crate::obj::keys::OmapId;
use bytes::Bytes;

const SECOND: u64 = 1_000_000_000;
const MIN_KEYS: u64 = 65536;
const MAX_OBJECTS: usize = 8;
const BURST: u64 = 512 << 20;
const RATE: u64 = 64 << 20;
const MAX_INPUT: u64 = 256 << 20;
const COOLDOWN: u64 = 2 * SECOND;

#[derive(Debug)]
struct Heat {
    id: OmapId,
    key: Bytes,
    epoch: u64,
    current: u64,
    previous: u64,
    first: u64,
    last: u64,
}

impl Heat {
    fn allowed(&self, now: u64) -> bool {
        now / SECOND == self.epoch
            && now.saturating_sub(self.first) >= 2 * SECOND
            && self.current >= MIN_KEYS
            && self.previous >= MIN_KEYS
    }
}

#[derive(Debug)]
pub(crate) struct ReadConsolidation {
    heat: Vec<Heat>,
    credit: u64,
    credit_at: u64,
    next_probe: u64,
    pub starts: u64,
    pub input_bytes: u64,
}

impl Default for ReadConsolidation {
    fn default() -> Self {
        Self {
            heat: Vec::new(),
            credit: BURST,
            credit_at: 0,
            next_probe: 0,
            starts: 0,
            input_bytes: 0,
        }
    }
}

impl ReadConsolidation {
    pub fn record(&mut self, now: u64, id: OmapId, key: &Bytes, keys: u64) {
        if keys == 0 {
            return;
        }
        let i = match self.heat.iter().position(|h| h.id == id) {
            Some(i) => i,
            None => {
                if self.heat.len() == MAX_OBJECTS {
                    let oldest = self
                        .heat
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, h)| h.last)
                        .unwrap()
                        .0;
                    self.heat.swap_remove(oldest);
                }
                self.heat.push(Heat {
                    id,
                    key: key.clone(),
                    epoch: now / SECOND,
                    current: 0,
                    previous: 0,
                    first: now,
                    last: now,
                });
                self.heat.len() - 1
            }
        };
        let h = &mut self.heat[i];
        let epoch = now / SECOND;
        if epoch != h.epoch {
            h.previous = if epoch == h.epoch.saturating_add(1) {
                h.current
            } else {
                h.first = now;
                0
            };
            h.current = 0;
            h.epoch = epoch;
        }
        h.current = h.current.saturating_add(keys);
        h.last = now;
        h.key = key.clone();
    }

    pub fn due(&self, now: u64) -> bool {
        now >= self.next_probe && self.heat.iter().any(|h| h.allowed(now))
    }

    pub fn candidates(&self, now: u64) -> impl Iterator<Item = (OmapId, &Bytes)> {
        self.heat
            .iter()
            .filter(move |h| h.allowed(now))
            .map(|h| (h.id, &h.key))
    }

    fn available(&self, now: u64) -> u64 {
        let refill =
            u128::from(now.saturating_sub(self.credit_at)) * u128::from(RATE) / u128::from(SECOND);
        (u128::from(self.credit) + refill).min(u128::from(BURST)) as u64
    }

    /// Charge estimated input plus output bytes; this is not a device bandwidth limiter.
    pub fn input_budget(&self, now: u64) -> u64 {
        (self.available(now) / 2).min(MAX_INPUT)
    }

    pub fn probed(&mut self, now: u64) {
        self.next_probe = now.saturating_add(SECOND);
    }

    pub fn started(&mut self, now: u64, bytes: u64) {
        debug_assert!(bytes <= self.input_budget(now));
        self.credit = self.available(now).saturating_sub(bytes.saturating_mul(2));
        self.credit_at = now;
        self.next_probe = now.saturating_add(COOLDOWN);
        self.starts += 1;
        self.input_bytes = self.input_bytes.saturating_add(bytes);
    }

    pub fn inventory(&self, now: u64) -> serde_json::Value {
        serde_json::json!({"starts": self.starts, "input_bytes": self.input_bytes,
            "estimated_io_bytes": self.input_bytes.saturating_mul(2), "available_io_credit_bytes": self.available(now),
            "io_burst_bytes": BURST, "io_refill_bytes_per_second": RATE, "max_input_bytes": MAX_INPUT,
            "cooldown_ns": COOLDOWN, "next_probe_ns": self.next_probe, "due": self.due(now),
            "tracked_objects": self.heat.len(), "eligible_objects": self.candidates(now).count(),
            "min_keys_per_bucket": MIN_KEYS, "bucket_ns": SECOND, "min_observation_ns": 2 * SECOND})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn heat_requires_sustained_same_object_reads_and_expires() {
        let mut r = ReadConsolidation::default();
        let key = Bytes::from_static(b"key");
        let id = OmapId::test(1);
        r.record(0, id, &key, MIN_KEYS);
        r.record(SECOND, id, &key, MIN_KEYS);
        assert!(!r.due(SECOND));
        r.record(2 * SECOND, OmapId::test(2), &key, MIN_KEYS);
        assert!(!r.due(2 * SECOND));
        r.record(2 * SECOND, id, &key, MIN_KEYS - 1);
        assert!(!r.due(2 * SECOND));
        r.record(2 * SECOND, id, &key, 1);
        assert!(r.due(2 * SECOND));
        assert!(!r.due(3 * SECOND));
        r.record(5 * SECOND, id, &key, MIN_KEYS);
        assert!(!r.due(5 * SECOND));
    }
    #[test]
    fn credit_cooldown_and_tracking_are_bounded() {
        let mut r = ReadConsolidation::default();
        let k = Bytes::new();
        for id in 0..100 {
            r.record(id, OmapId::test(id), &k, MIN_KEYS);
        }
        assert_eq!(r.heat.len(), MAX_OBJECTS);
        assert_eq!(r.input_budget(0), MAX_INPUT);
        r.started(SECOND, MAX_INPUT);
        assert_eq!(r.input_budget(SECOND), 0);
        assert_eq!(r.input_budget(2 * SECOND), RATE / 2);
        assert_eq!(r.input_budget(u64::MAX), MAX_INPUT);
        assert_eq!(r.next_probe, 3 * SECOND);
        r.probed(3 * SECOND);
        assert_eq!(r.next_probe, 4 * SECOND);
    }
}
