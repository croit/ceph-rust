// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Master verification of a deep scrub on an EC tier PG (adr 0776-ec-dedup, doc/spec/dedup-linking.md 12.4): an EC
//! shard holds no logical content, so the store's master check (storeadapt scrub.rs) stays off for it. The acting
//! primary instead has the OSD read every master of the PG through its own engine and compare the data with the
//! master's name and the link keys with its attrs.
//!
//! Selection: every head object of a finished deep chunk whose primary-shard entry carries `dedup_inc` and that the
//! ordinary EC comparison found clean joins the session's queue (name only). At most one master is in flight
//! ([`Action::DedupVerify`], answered by [`Pg::scrub_verify_done`]); the queue is worked off while the scrub goes on,
//! the session ends when the last chunk is done and the queue is empty. Any other end of the session (interval
//! change, abort) cancels what is in flight ([`Action::DedupVerifyCancel`]); the next deep scrub starts over.

use crate::pg::Pg;
use crate::scrubcmp::{ObjReport, hobj_str};
use crate::types::Action;
use denc::types::{Hobject, SnapId};
use replwire::scrubmsgs::ScrubMap;
use std::collections::VecDeque;

/// How the verification of one master ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// Data hash equals the name and the link keys agree with the attrs.
    Clean,
    /// The master was removed or re-created meanwhile (its data never changes within an incarnation): nothing to say.
    Dropped,
    /// Data or link keys are wrong: the reason, one deep scrub error.
    Mismatch(String),
    /// The verification itself failed (read error, `-EIO`, timeout): the errno, one deep scrub error. An unverified
    /// master is never reported clean.
    Failed(i32),
}

/// The verification queue of one scrub session.
#[derive(Debug, Default)]
pub(crate) struct Verify {
    queue: VecDeque<(Hobject, Option<u64>)>,
    inflight: Option<Hobject>,
    /// The last chunk was compared: the session ends when the queue is worked off.
    pub scan_done: bool,
}

impl Verify {
    /// Masters of a compared deep chunk: heads of `local` (the primary's own shard map) with `dedup_inc` that are not
    /// in `bad` (the EC comparison reported them; recovery repairs them first).
    pub fn select(&mut self, local: &ScrubMap, bad: &[ObjReport]) {
        for (h, o) in &local.objects {
            if h.snap == SnapId::NOSNAP
                && o.attrs.contains_key(denc::dedup::ATTR_INC)
                && !bad.iter().any(|r| r.soid == *h)
            {
                self.queue.push_back((h.clone(), None));
            }
        }
    }

    /// Require explicit complete-data mismatch evidence from every acting copy, one incarnation, and no authority.
    /// Every acting member must supply private evidence; classic members never participate.
    pub fn select_replicated(
        &mut self,
        maps: &std::collections::BTreeMap<i32, ScrubMap>,
        bad: &[ObjReport],
        acting: &[i32],
        mismatches: &std::collections::BTreeMap<i32, std::collections::BTreeSet<Hobject>>,
    ) {
        for report in bad.iter().filter(|r| r.auth.is_none()) {
            let h = &report.soid;
            if h.snap != SnapId::NOSNAP {
                continue;
            }
            let mut inc = None;
            let proven = acting.iter().all(|member| {
                let Some(m) = maps.get(member) else {
                    return false;
                };
                if !mismatches.get(member).is_some_and(|set| set.contains(h)) {
                    return false;
                }
                let Some(o) = m.objects.get(h) else {
                    return false;
                };
                if o.attrs.contains_key(denc::dedup::ATTR_BROKEN) {
                    return false;
                }
                let Some(i) = o
                    .attrs
                    .get(denc::dedup::ATTR_INC)
                    .and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
                    .map(u64::from_le_bytes)
                    .filter(|i| *i != 0)
                else {
                    return false;
                };
                let same = inc.is_none_or(|v| v == i);
                inc = Some(i);
                same
            });
            if proven && let Some(inc) = inc {
                self.queue.push_back((h.clone(), Some(inc)));
            }
        }
    }

    /// Nothing queued and nothing in flight.
    fn idle(&self) -> bool {
        self.queue.is_empty() && self.inflight.is_none()
    }
}

impl Pg {
    /// Replicated private scrub evidence is forbidden in a mixed acting set.
    pub(crate) fn dedup_mismatch_enabled(&self) -> bool {
        let mask = messages::FEATUREMASK_OSD_DEDUP_LINK;
        !self.pool.is_erasure
            && self
                .acting
                .iter()
                .filter(|o| **o >= 0 && **o != pgwire::NONE_OSD)
                .all(|o| self.map.osd_features(*o) & mask == mask)
    }

    /// Start the next verification when none runs, and end the session once the scan is done and the queue worked off.
    pub(crate) fn sp_vfy_pump(&mut self) {
        let Some(s) = self.sp.sess.as_mut() else {
            return;
        };
        if s.vfy.inflight.is_none()
            && let Some((h, quarantine_inc)) = s.vfy.queue.pop_front()
        {
            s.vfy.inflight = Some(h.clone());
            self.out.push(Action::DedupVerify {
                spg: self.spg,
                soid: Box::new(h),
                quarantine_inc,
            });
        }
        if s.vfy.scan_done && s.vfy.idle() {
            self.sp_finish();
        }
    }

    /// A session that ends with verifications queued or in flight: the OSD forgets them.
    pub(crate) fn sp_vfy_cancel(&mut self, vfy: &Verify) {
        if !vfy.idle() {
            self.out.push(Action::DedupVerifyCancel { spg: self.spg });
        }
    }

    /// The OSD's answer for the master `soid` handed out with [`Action::DedupVerify`]. Takes effect at the next scrub
    /// step; an answer of an ended session (or for another master) is ignored.
    pub fn scrub_verify_done(&mut self, soid: &Hobject, outcome: VerifyOutcome) {
        let Some(s) = self.sp.sess.as_mut() else {
            return;
        };
        if s.vfy.inflight.as_ref() != Some(soid) {
            return;
        }
        s.vfy.inflight = None;
        let why = match outcome {
            VerifyOutcome::Clean | VerifyOutcome::Dropped => None,
            VerifyOutcome::Mismatch(r) => Some(r),
            VerifyOutcome::Failed(e) => Some(format!("verification failed: error {e}")),
        };
        if let Some(why) = why {
            s.deep_errs += 1;
            self.notes.push(format!(
                "ERROR {} dedup master {}: {why}",
                self.spg.pgid,
                hobj_str(soid)
            ));
        }
        self.sp.work = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scrubcmp::compare_chunk;
    use std::collections::BTreeMap;

    #[test]
    fn replicated_quarantine_requires_every_copy_to_prove_a_data_mismatch() {
        let h = Hobject::new(b"master", SnapId::NOSNAP, 0, 1, b"");
        let mut o = replwire::scrubmsgs::ScrubObject {
            read_error: true,
            ..Default::default()
        };
        o.attrs
            .insert(denc::dedup::ATTR_INC.to_vec(), 9u64.to_le_bytes().to_vec());
        let map = ScrubMap {
            objects: [(h.clone(), o)].into(),
            ..Default::default()
        };
        let mut maps: BTreeMap<_, _> = [(0, map.clone()), (1, map)].into();
        let mut evidence = BTreeMap::from([(0, [h.clone()].into()), (1, [h.clone()].into())]);
        let selected =
            |maps: &BTreeMap<i32, ScrubMap>,
             evidence: &BTreeMap<i32, std::collections::BTreeSet<Hobject>>| {
                let reports = compare_chunk(maps, 0, true, u64::MAX);
                let mut v = Verify::default();
                v.select_replicated(maps, &reports.objects, &[0, 1], evidence);
                v.queue
            };
        assert_eq!(
            selected(&maps, &evidence),
            VecDeque::from([(h.clone(), Some(9))])
        );
        // A read_error that came from keys, a valid copy, and an old/classic scrub map are all insufficient evidence.
        evidence.remove(&1);
        assert!(selected(&maps, &evidence).is_empty());
        evidence.insert(1, [h.clone()].into());
        maps.get_mut(&1)
            .unwrap()
            .objects
            .get_mut(&h)
            .unwrap()
            .attrs
            .insert(denc::dedup::ATTR_INC.to_vec(), 10u64.to_le_bytes().to_vec());
        assert!(selected(&maps, &evidence).is_empty(), "incarnation changed");
    }
}
