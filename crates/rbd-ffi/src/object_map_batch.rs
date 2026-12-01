// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Test harness for batched object-map transitions (adr 0532 am. 2).
//!
//! A write that allocates N objects needs one PENDING transition before the
//! data writes and one EXISTS transition after them. The class method filters
//! by the expected old state (`doc/spec/cls_rbd.md`: `object_map_update` with
//! `current_state`), so one call can cover the whole object range.
//!
//! This module is test-only: it fixes the call shape and the state filter the
//! production wiring must produce, without a cluster. `MapTransitions` records
//! calls and applies the class filter to its own state table.

use rustyrbd::ObjectState;
use std::{ffi::c_int, ops::Range};

/// One object-map class call: range, new state, expected old state.
pub(crate) type MapCall = (Range<u64>, ObjectState, Option<ObjectState>);

/// Recorded transitions with the class filter applied.
#[derive(Default)]
pub(crate) struct MapTransitions {
    calls: Vec<MapCall>,
    states: Vec<Option<ObjectState>>,
}

impl MapTransitions {
    pub(crate) fn with_states(states: &[Option<ObjectState>]) -> Self {
        Self {
            calls: Vec::new(),
            states: states.to_vec(),
        }
    }

    pub(crate) fn calls(&self) -> &[MapCall] {
        &self.calls
    }

    pub(crate) fn state_of(&self, object: usize) -> Option<ObjectState> {
        self.states[object]
    }

    /// Submit one conditional update the way the owner does.
    pub(crate) fn update(
        &mut self,
        range: Range<u64>,
        state: ObjectState,
        old: Option<ObjectState>,
    ) -> c_int {
        self.calls.push((range.clone(), state, old));
        for object in range {
            let current = self.states[object as usize];
            let matched = match old {
                None => true,
                Some(old) => {
                    current == Some(old)
                        || (old == ObjectState::Exists && current == Some(ObjectState::ExistsClean))
                }
            };
            if matched && current != Some(state) {
                self.states[object as usize] = Some(state);
            }
        }
        0
    }
}

/// Mark the objects of `range` PENDING from NONEXISTENT in one class call.
/// Objects that are already known (EXISTS, EXISTS_CLEAN) keep their state.
pub(crate) fn prepare_range(
    update: &mut impl FnMut(Range<u64>, ObjectState, Option<ObjectState>) -> c_int,
    range: Range<u64>,
) -> Result<(), c_int> {
    match update(range, ObjectState::Pending, Some(ObjectState::Nonexistent)) {
        0 => Ok(()),
        status => Err(status),
    }
}

/// Finalize the objects of `range` from PENDING to EXISTS in one class call.
pub(crate) fn finish_range(
    update: &mut impl FnMut(Range<u64>, ObjectState, Option<ObjectState>) -> c_int,
    range: Range<u64>,
) -> Result<(), c_int> {
    match update(range, ObjectState::Exists, Some(ObjectState::Pending)) {
        0 => Ok(()),
        status => Err(status),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_and_finish_mark_a_whole_range_with_one_call_each() {
        let mut map = MapTransitions::with_states(&[Some(ObjectState::Nonexistent); 8]);
        prepare_range(&mut |range, state, old| map.update(range, state, old), 2..6).unwrap();
        finish_range(&mut |range, state, old| map.update(range, state, old), 2..6).unwrap();
        assert_eq!(
            map.calls(),
            &[
                (2..6, ObjectState::Pending, Some(ObjectState::Nonexistent)),
                (2..6, ObjectState::Exists, Some(ObjectState::Pending)),
            ]
        );
        for object in 2..6 {
            assert_eq!(map.state_of(object), Some(ObjectState::Exists));
        }
        assert_eq!(map.state_of(1), Some(ObjectState::Nonexistent));
        assert_eq!(map.state_of(6), Some(ObjectState::Nonexistent));
    }

    #[test]
    fn the_pending_filter_leaves_known_objects_untouched() {
        let mut map = MapTransitions::with_states(&[
            Some(ObjectState::Exists),
            Some(ObjectState::Nonexistent),
            Some(ObjectState::ExistsClean),
        ]);
        prepare_range(&mut |range, state, old| map.update(range, state, old), 0..3).unwrap();
        assert_eq!(map.state_of(0), Some(ObjectState::Exists));
        assert_eq!(map.state_of(1), Some(ObjectState::Pending));
        assert_eq!(map.state_of(2), Some(ObjectState::ExistsClean));
    }

    #[test]
    fn a_failed_prepare_is_returned_and_stops_the_write() {
        let mut calls = 0;
        let status = prepare_range(
            &mut |_, _, _| {
                calls += 1;
                -libc::EBUSY
            },
            4..8,
        );
        assert_eq!(status, Err(-libc::EBUSY));
        assert_eq!(calls, 1);
    }
}
