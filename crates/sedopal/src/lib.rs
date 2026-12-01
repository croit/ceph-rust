// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! NVMe TCG Opal 2 self-encrypting-drive support for `croit-flashstore-osd`, driven through the Linux
//! kernel `sed-opal` interface (`CONFIG_BLK_SED_OPAL`, `IOC_OPAL_*` ioctls).
//!
//! This crate implements the clean-room contract [doc/spec/sed-opal.md](../../../doc/spec/sed-opal.md)
//! (sections b, c, e) and the decision [doc/adr/0758-sed-opal-encryption.md](../../../doc/adr/0758-sed-opal-encryption.md).
//! No Ceph or kernel source is copied: the ioctl ABI is transcribed from the public Linux uapi header and the
//! TCG Opal/Core specifications, and the state machine is written from the spec's own words.
//!
//! Layout:
//! - `ioctl` (Linux only): the `#[repr(C)]` ioctl structs, ioctl numbers and compile-time layout asserts.
//! - [`discovery`]: Level 0 Discovery parser (TPer / Locking / Opal 1+2 / Enterprise / Ruby / Opalite /
//!   Pyrite / BlockSID / Configurable Namespace Locking).
//! - [`pins`]: [`pins::derive_pins`] — the Admin1 PIN derived from the mon-stored `dmcrypt_key` (the SID PIN
//!   is the public [`state::SID_RESET_PIN`], never derived) — and [`pins::key_check`], a non-secret check value.
//! - [`device`]: the [`device::SedDevice`] trait (one method per ioctl) and the shared error/result types.
//! - [`state`]: the prepare/unlock/revert state machine ([`state::gate`], [`state::preflight`],
//!   [`state::provision`], [`state::resume`], [`state::verify`], [`state::unlock`], [`state::lock`],
//!   [`state::reset`], [`state::revert`], [`state::psid_revert`], [`state::status`]).
//! - `fake` (feature `fake` / tests): `fake::FakeDrive`, a TCG state model for tests.
//!
//! The crate builds on macOS (the Linux device is cfg'd out) so the logic and tests stay portable; the real
//! device backend only compiles on `target_os = "linux"`.

pub mod device;
pub mod discovery;
pub mod pins;
pub mod state;

#[cfg(any(test, feature = "fake"))]
pub mod fake;
#[cfg(target_os = "linux")]
pub mod ioctl;
#[cfg(target_os = "linux")]
pub mod linux;

pub use device::{LockState, LrStatus, PinTries, SedDevice, SedError, SedStatus, SidCheck};
pub use discovery::{BlockSidFeatures, Discovery, DiscoveryError, LockingFeatures};
#[cfg(target_os = "linux")]
pub use linux::{Geometry, LinuxDevice};
pub use pins::{PinError, Pins, derive_pins, key_check};
pub use state::{
    Refusal, SID_RESET_PIN, Tier, gate, lock, preflight, provision, psid_revert, reset, resume,
    revert, status, unlock, verify,
};
