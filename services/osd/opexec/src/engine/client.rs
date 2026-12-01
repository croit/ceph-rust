// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Client ops the engine issues as a client of other PGs (adr 0057 4, adr 0774-dedup-linking "OSD as client"): an
//! MOSDOp on an object of any pool goes out as [`Out::ClientOp`]; the OSD routes it to the primary of its PG (this
//! core, another core or another OSD) and hands the answer to [`Engine::on_client_reply`], which passes it to the
//! consumer named by the step's kind.
//!
//! A new consumer = one [`CallKind`] variant (its tag) + one arm in [`Engine::on_client_reply`]; it allocates its
//! steps with [`Engine::call_step`].

use super::*;

/// Bits of a step id below its kind tag (a call sequence number).
const KIND_SHIFT: u32 = 56;
const SEQ_MASK: u64 = (1 << KIND_SHIFT) - 1;

/// The engine consumer a client op belongs to (the top byte of its step id). Steps are never 0 and never collide
/// with a client tid of the same pseudo connection (same-PG loopback replies are matched by step).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CallKind {
    /// Source reads of copy-from (copy.rs).
    Copy = 0x40,
    /// DEDUP runs (dedup.rs): their ids, internal ops and source calls (MOSDDedupProbe / Convert / Resolve).
    Dedup = 0x41,
    /// Master reads and promote txns of linked heads (linkserve.rs).
    Link = 0x42,
}

/// Step `step` is a call a client message waits on (a copy-from source read, a link fetch of a linked head): the OSD's
/// client op facility serves these ahead of bulk work (DEDUP runs) and keeps capacity for them (osd clientop.rs).
pub fn step_serves_client(step: u64) -> bool {
    matches!(CallKind::of(step), Some(CallKind::Copy | CallKind::Link))
}

impl CallKind {
    fn of(step: u64) -> Option<CallKind> {
        [CallKind::Copy, CallKind::Dedup, CallKind::Link]
            .into_iter()
            .find(|k| *k as u64 == step >> KIND_SHIFT)
    }
}

impl Engine {
    /// A fresh step id of `kind`.
    pub(super) fn call_step(&mut self, kind: CallKind) -> u64 {
        self.call_seq += 1;
        ((kind as u64) << KIND_SHIFT) | (self.call_seq & SEQ_MASK)
    }

    /// Answer of a client op that went out as [`Out::ClientOp`]: the reply, or an errno (positive) when it could not
    /// be delivered at all. A step of no known kind (or of a consumer that forgot it) is ignored.
    pub fn on_client_reply<E: Env>(
        &mut self,
        env: &mut E,
        step: u64,
        rep: Result<MOSDOpReply, i32>,
    ) {
        // DEDUP runs make no MOSDOp calls
        match CallKind::of(step) {
            Some(CallKind::Copy) => self.copy_step_done(env, step, rep),
            Some(CallKind::Link) => self.link_step_done(env, step, rep),
            Some(CallKind::Dedup) | None => {}
        }
        self.copy_poll(env);
    }

    /// Answer of a dedup linking source call that went out as [`Out::SrcCall`]: the reply, or an errno (positive)
    /// when it could not be delivered / got no answer within the call's age limit.
    pub fn on_src_reply<E: Env>(&mut self, env: &mut E, step: u64, rep: Result<SrcReply, i32>) {
        if CallKind::of(step) == Some(CallKind::Dedup) {
            self.dedup_src_done(env, step, rep);
        }
        self.copy_poll(env);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_step_carries_its_kind() {
        let s = CallKind::Copy as u64;
        assert_eq!(CallKind::of((s << KIND_SHIFT) | 7), Some(CallKind::Copy));
        assert_eq!(CallKind::of(7), None);
        assert_eq!(
            CallKind::of((0x41 << KIND_SHIFT) | 7),
            Some(CallKind::Dedup)
        );
        assert_eq!(CallKind::of((0x42 << KIND_SHIFT) | 7), Some(CallKind::Link));
        assert_eq!(CallKind::of((0x43 << KIND_SHIFT) | 7), None);
    }
}
