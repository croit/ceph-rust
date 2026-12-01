// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Lab-only migration stage stop hook (ADR 0705 S10).
//!
//! `RBD_MIGRATION_STOP_AFTER=<stage>` makes a prepare, commit or abort return
//! [`STOP_STATUS`] right after the named persistent stage completed, without
//! running the later stages. The stage names are the ADR's: `Q1`-`Q9`,
//! `K1`-`K5`, `D6`, `B4`-`B13`, `D8RemoveDestination`, `D8RemoveIdentity`.
//!
//! The hook fires once per process (the first matching stage boundary).
//!
//! The hook exists only in builds with the `lab-diagnostics` feature. A
//! production build compiles the calls to a constant `Ok(())`, reads no
//! environment and links no stage-name table. It is not a recovery mechanism:
//! the durable state it leaves is exactly the state a crash after that stage
//! leaves, and every resume path is the ordinary one.
#[cfg(feature = "lab-diagnostics")]
use std::sync::atomic::{AtomicBool, Ordering};

use rustyrbd::migration_terminal::Stage;

/// The environment variable naming the stage to stop after.
#[cfg(feature = "lab-diagnostics")]
pub(crate) const STOP_ENV: &str = "RBD_MIGRATION_STOP_AFTER";

/// Set by the first triggered stop: the hook fires once per process, so the
/// resume that follows a stop in the same process (a stop at B4 is resumed
/// through B4 again) runs to the end instead of stopping at the same stage.
#[cfg(feature = "lab-diagnostics")]
static STOPPED: AtomicBool = AtomicBool::new(false);

/// The errno a triggered stop returns (`-ECANCELED`): the operation was
/// interrupted by the lab hook, not failed by the storage.
#[cfg(feature = "lab-diagnostics")]
pub(crate) const STOP_STATUS: i32 = -libc::ECANCELED;

/// Called at every stage boundary of the migration executors.
#[cfg(feature = "lab-diagnostics")]
pub(crate) fn stop_after(stage: Stage) -> Result<(), i32> {
    let requested = std::env::var(STOP_ENV).ok();
    if fires(requested.as_deref(), stage, &STOPPED) {
        Err(STOP_STATUS)
    } else {
        Ok(())
    }
}

/// True the first time `requested` names `stage`; `fired` records it.
#[cfg(feature = "lab-diagnostics")]
fn fires(requested: Option<&str>, stage: Stage, fired: &AtomicBool) -> bool {
    stop_requested(requested, stage) && !fired.swap(true, Ordering::AcqRel)
}

/// True when `requested` (the value of [`STOP_ENV`]) names exactly `stage`.
#[cfg(feature = "lab-diagnostics")]
pub(crate) fn stop_requested(requested: Option<&str>, stage: Stage) -> bool {
    requested == Some(stage_name(stage))
}

/// Called at every stage boundary of the migration executors. A production
/// build never stops.
#[cfg(not(feature = "lab-diagnostics"))]
#[inline(always)]
pub(crate) fn stop_after(_stage: Stage) -> Result<(), i32> {
    Ok(())
}

/// True when `status` is a triggered stop. A stop is not a failure, so a
/// caller that compensates a failed prepare leaves the stopped state alone.
#[cfg(feature = "lab-diagnostics")]
pub(crate) fn is_stop(status: i32) -> bool {
    status == STOP_STATUS
}

/// True when `status` is a triggered stop. A production build has no stop.
#[cfg(not(feature = "lab-diagnostics"))]
#[inline(always)]
pub(crate) fn is_stop(_status: i32) -> bool {
    false
}

/// The ADR 0705 stage name of `stage`.
#[cfg(feature = "lab-diagnostics")]
fn stage_name(stage: Stage) -> &'static str {
    match stage {
        Stage::Q1 => "Q1",
        Stage::Q2 => "Q2",
        Stage::Q3 => "Q3",
        Stage::Q4 => "Q4",
        Stage::Q5 => "Q5",
        Stage::Q6 => "Q6",
        Stage::Q7 => "Q7",
        Stage::Q8 => "Q8",
        Stage::Q9 => "Q9",
        Stage::K1 => "K1",
        Stage::D6 => "D6",
        Stage::K2 => "K2",
        Stage::K3 => "K3",
        Stage::K4 => "K4",
        Stage::K5 => "K5",
        Stage::B4 => "B4",
        Stage::B5 => "B5",
        Stage::B6 => "B6",
        Stage::B7 => "B7",
        Stage::B8 => "B8",
        Stage::B9 => "B9",
        Stage::B10 => "B10",
        Stage::B11 => "B11",
        Stage::B12 => "B12",
        Stage::B13 => "B13",
        Stage::D8RemoveIdentity => "D8RemoveIdentity",
        Stage::D8RemoveDestination => "D8RemoveDestination",
    }
}

#[cfg(all(test, feature = "lab-diagnostics"))]
mod tests {
    use super::*;

    /// A stop request names exactly one stage, by its ADR name.
    #[test]
    fn stop_request_matches_the_named_stage_exactly() {
        assert!(stop_requested(Some("K3"), Stage::K3));
        assert!(!stop_requested(Some("K3"), Stage::K2));
        assert!(!stop_requested(None, Stage::K3));
        assert!(!stop_requested(Some("k3"), Stage::K3));
        assert!(!stop_requested(Some("K33"), Stage::K3));
        assert!(is_stop(STOP_STATUS));
        assert!(!is_stop(0));
    }

    /// The hook fires once: the resume of a stop at the same stage runs on.
    #[test]
    fn the_stop_fires_once_per_process() {
        let fired = AtomicBool::new(false);
        assert!(!fires(Some("B4"), Stage::B5, &fired));
        assert!(fires(Some("B4"), Stage::B4, &fired));
        assert!(!fires(Some("B4"), Stage::B4, &fired));
    }
}
