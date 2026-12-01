// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Peer session health (adr 0071): the OSD reports msgr faults / resets / connects of the cluster session to a peer.
//! A peer whose session was lost gets the outstanding peering requests of every PG sent again (`Pg::redrive_peering`)
//! with a per-peer exponential back-off; that covers a RESET and a new session, where queued messages are lost. New
//! peering messages are not held: they go to the messenger at once, which wakes and re-dials a lossless session
//! (spec msgr2.md 10.7), so a reachable peer answers without waiting for the back-off. An entry dies with the peer down
//! in the map or a new `up_from` (`peer_due` / `peer_fault` drop it): the new interval starts peering over.

use super::*;

/// The first loss is redriven at once; every further loss, or a redrive the peer did not answer, doubles the back-off
/// from `PEER_BACKOFF_MIN` up to `PEER_BACKOFF_MAX`. A message from the peer resets it.
pub const PEER_BACKOFF_MIN: Mono = SEC;
pub const PEER_BACKOFF_MAX: Mono = 30 * SEC;

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct PeerLink {
    /// Losses since the peer was last heard.
    faults: u32,
    /// Session lost and not back yet: the redrive is paced by the back-off.
    lost: bool,
    /// Redrive pending at `retry_at`.
    due: bool,
    retry_at: Mono,
    /// The peer's incarnation (`up_from`) the entry is about.
    up_from: u32,
}

fn backoff(faults: u32) -> Mono {
    match faults {
        0 | 1 => 0,
        n => (PEER_BACKOFF_MIN << (n - 2).min(16)).min(PEER_BACKOFF_MAX),
    }
}

impl PgSet {
    /// The cluster session to `osd` faulted, was reset or closed: peering messages to it may be lost.
    pub fn peer_fault(&mut self, osd: i32, now: Mono, store: &impl PgStoreOps) -> Vec<Action> {
        match self.peer_incarnation(osd) {
            Some(up_from) => {
                let e = self.peer_links.entry(osd).or_default();
                if e.up_from != up_from {
                    *e = PeerLink {
                        up_from,
                        ..Default::default()
                    };
                }
                if !e.lost {
                    e.lost = true;
                    e.due = true;
                    e.faults = e.faults.saturating_add(1);
                    e.retry_at = now + backoff(e.faults);
                    self.peer_stats.faults += 1;
                }
                self.peer_due(now, store);
            }
            None => {
                self.peer_links.remove(&osd);
            }
        }
        self.finish_at(now, store)
    }

    /// A cluster session to `osd` reached READY: the pending redrive goes out at once, whatever the fault count before
    /// it. The back-off paces a peer that is still lost; it must not keep a live session waiting. `faults` stays: a peer
    /// that faults again backs off from where it was, so flapping stays paced.
    pub fn peer_connected(&mut self, osd: i32, now: Mono, store: &impl PgStoreOps) -> Vec<Action> {
        if let Some(e) = self.peer_links.get_mut(&osd) {
            e.lost = false;
            if e.due {
                e.retry_at = e.retry_at.min(now);
            }
        }
        self.peer_due(now, store);
        self.finish_at(now, store)
    }

    /// A message from `from` arrived: its session works, the back-off restarts.
    pub(super) fn peer_heard(&mut self, from: i32) {
        if let Some(e) = self.peer_links.get_mut(&from) {
            e.faults = 0;
            e.lost = false;
            if e.due {
                e.retry_at = 0;
            } else {
                self.peer_links.remove(&from);
            }
        }
    }

    /// Redrive every peer whose back-off ran out (called from `tick` and the link entry points).
    pub(super) fn peer_due(&mut self, now: Mono, store: &impl PgStoreOps) {
        if self.peer_links.is_empty() {
            return;
        }
        let due: Vec<i32> = self
            .peer_links
            .iter()
            .filter(|(_, e)| e.due && e.retry_at <= now)
            .map(|(o, _)| *o)
            .collect();
        for osd in due {
            let same = self.peer_incarnation(osd);
            let Some(e) = self
                .peer_links
                .get_mut(&osd)
                .filter(|e| Some(e.up_from) == same)
            else {
                // down or restarted: peering restarts with the map, nothing to redrive
                self.peer_links.remove(&osd);
                continue;
            };
            if e.lost {
                // not back yet: probe again later, slower
                e.faults = e.faults.saturating_add(1);
                e.retry_at = now + backoff(e.faults).max(PEER_BACKOFF_MIN);
            } else {
                e.due = false;
            }
            self.peer_stats.redrives += 1;
            let keys: Vec<SpgT> = self.pgs.keys().copied().collect();
            for k in keys {
                let nv = &self.flashstore;
                let n = self
                    .pgs
                    .get_mut(&k)
                    .map_or(0, |pg| pg.redrive_peering(osd, &|o| nv.contains(&o)));
                if n > 0 {
                    self.peer_stats.redriven_msgs += n as u64;
                    self.collect(k, now, store);
                }
            }
        }
    }

    pub(super) fn peer_deadline(&self) -> Option<Mono> {
        self.peer_links
            .values()
            .filter(|e| e.due)
            .map(|e| e.retry_at.max(1))
            .min()
    }

    fn peer_incarnation(&self, osd: i32) -> Option<u32> {
        let cur = self.cur.as_ref()?;
        cur.is_up(osd).then(|| cur.up_from(osd))
    }
}

/// Counters of the peer session tracking (adr 0071).
#[derive(Debug, Clone, Copy, Default)]
pub struct PeerStats {
    /// Session losses counted (repeats while a peer is still lost are not).
    pub faults: u64,
    /// Redrive rounds (one per peer and back-off expiry).
    pub redrives: u64,
    /// Messages those rounds sent again.
    pub redriven_msgs: u64,
}
