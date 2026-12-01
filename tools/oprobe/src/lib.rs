// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! oprobe: dev-only RADOS client for differential testing of OSD op semantics (classic OSD vs
//! croit-flashstore-osd). Kernel TCP (adr 0015 amendment); never linked into the daemon.
//!
//! * [`script`]: text op script -> compound MOSDOp ops
//! * [`client`]: [`Probe`] = mon session + osdmap + msgr2/cephx OSD connections + exec
//! * [`render`]: deterministic reply rendering
//! * [`harness`]: canned scripts, transcripts, A/B diff, golden check

pub mod client;
pub mod fill;
pub mod harness;
pub mod hash;
pub mod hotobj;
pub mod omapbench;
pub mod omapgate;
pub mod omapload;
pub mod omapworkload;
pub mod realbench;
pub mod render;
pub mod rmstall;
pub mod script;

/// Crate version plus the commit compiled in by `build.rs` (printed by `oprobe --version`).
pub const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (commit ",
    env!("OPROBE_GIT"),
    ")"
);

/// Why a command failed: a usage error (a flag or argument the command cannot use) exits 2, a runtime
/// failure (unreadable conf/keyring, unreachable mon or OSD, failed local I/O) exits 1.
#[derive(Debug)]
pub enum Failure {
    Usage(String),
    Runtime(String),
}

impl Failure {
    /// The message printed for this failure.
    pub fn message(&self) -> &str {
        match self {
            Self::Usage(message) | Self::Runtime(message) => message,
        }
    }

    /// Exit status of this failure: 2 for a usage error, 1 for a runtime failure.
    pub fn exit_code(&self) -> std::process::ExitCode {
        std::process::ExitCode::from(match self {
            Self::Usage(_) => 2,
            Self::Runtime(_) => 1,
        })
    }
}

/// A bare `String` error is a usage error: the argument parsers return those.
impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self::Usage(message)
    }
}

/// A bare `&str` error is a usage error too.
impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        Self::Usage(message.to_owned())
    }
}

pub use client::{OpOutcome, Opts, Placement, Probe, Target};
