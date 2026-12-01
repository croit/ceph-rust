// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! A test-only TCG Opal state model ([`FakeDrive`]) that implements [`SedDevice`] against in-memory state
//! instead of a real drive: MSID/owned SID, Locking SP active/inactive, the Admin1 PIN, the global range's
//! RLE/WLE/lock state, a TryLimit counter that locks out after N wrong PINs, and PSID revert. Compiled
//! under `#[cfg(test)]` or the `fake` feature; zero cost in production (adr 0024).
//!
//! Fault injection: [`FakeDrive::inject`] makes one named ioctl fail (before it is applied) or crash the calling
//! process (before or after it is applied); [`FakeDrive::crash_at_touch`] crashes at the n-th authenticating or
//! writing ioctl. A crash is `std::panic::resume_unwind` with an [`InjectedCrash`] payload (no panic hook runs), so a
//! test can `catch_unwind` it and observe exactly the drive state a killed process would leave behind.

use crate::device::{LockState, LrStatus, PinTries, SedDevice, SedError, SedStatus};
use crate::discovery::{BlockSidFeatures, Discovery, LockingFeatures};

/// The panic payload of an injected crash (see the module docs).
#[derive(Debug)]
pub struct InjectedCrash;

/// The ioctls a fault can be injected into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    TakeOwnership,
    SetSidPw,
    ActivateLsp,
    SetPw,
    LrSetup,
    LockUnlock,
    GetLrStatus,
    RevertTpr,
}

/// What an injected fault does to its ioctl (one shot).
#[derive(Debug)]
pub enum Fault {
    /// The ioctl returns this error and changes nothing.
    Fail(SedError),
    /// The process "dies" before the ioctl reaches the drive.
    CrashBefore,
    /// The ioctl is applied, then the process "dies" before it sees the result.
    CrashAfter,
}

/// How the fake firmware stores a new SID PIN (models the two firmware defects of spec c.1 step 4c).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidWrite {
    /// Stored as sent.
    Normal,
    /// Acknowledged but not stored: the SID stays what it was (the MSID on a factory drive).
    Ignored,
    /// Acknowledged and stored corrupted: the drive's SID is neither the MSID nor the PIN sent.
    Garbled,
}

/// How the fake firmware applies a `LOCK_UNLOCK` to `LockState::Locked` (models firmware that acknowledges a lock
/// but leaves the range readable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockWrite {
    /// Applied as requested.
    Normal,
    /// Acknowledged but not applied: the range keeps its state.
    Ignored,
}

fn crash() -> ! {
    std::panic::resume_unwind(Box::new(InjectedCrash))
}

/// A fake Opal 2 drive. Always reports an Opal 2 discovery with a media-encrypting Locking feature; the
/// `gate` refusals (Enterprise/Ruby/BlockSID/...) are exercised directly against [`crate::discovery::Discovery`].
pub struct FakeDrive {
    owned: bool,
    sid: Option<Vec<u8>>,
    lsp_active: bool,
    admin1: Option<Vec<u8>>,
    rle: bool,
    wle: bool,
    read_locked: bool,
    write_locked: bool,
    /// Remaining failed authentications before lockout (`limit` - Tries).
    try_limit: u32,
    /// TryLimit (shared by all authorities in this model).
    limit: u32,
    /// Whether [`SedDevice::sid_tries`] exposes Tries/TryLimit (the kernel interface does not).
    tries_readable: bool,
    /// How a new SID PIN is stored ([`SidWrite`]).
    sid_write: SidWrite,
    /// How a lock request is applied ([`LockWrite`]).
    lock_write: LockWrite,
    auth_failures: u32,
    locked_out: bool,
    psid: [u8; 32],
    /// Whether Level 0 Discovery carries the BlockSID feature (0x0402) and with it the SID Value State.
    block_sid_feature: bool,
    /// One-shot faults per ioctl ([`FakeDrive::inject`]).
    faults: Vec<(Op, Fault)>,
    /// Crash at this authenticating/writing ioctl (1-based touch index), before or after applying it.
    crash_touch: Option<(u32, bool)>,
    /// Authenticating or writing ioctls seen so far (everything but Level 0 Discovery and GET_STATUS).
    touches: u32,
    /// How many times `activate_lsp` was called (the provision state machine must avoid re-activating).
    activate_calls: u32,
    /// Fault injection: force `get_status` to report this `locking_enabled` instead of the live state, to
    /// model the kernel's status flags being cached from an earlier discovery. `None` = live.
    status_locking_enabled: Option<bool>,
}

impl std::fmt::Debug for FakeDrive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redact the (fake) PIN material; the rest is observable test state.
        f.debug_struct("FakeDrive")
            .field("owned", &self.owned)
            .field("sid", &self.sid.is_some())
            .field("lsp_active", &self.lsp_active)
            .field("admin1", &self.admin1.is_some())
            .field("rle", &self.rle)
            .field("wle", &self.wle)
            .field("read_locked", &self.read_locked)
            .field("write_locked", &self.write_locked)
            .field("try_limit", &self.try_limit)
            .field("auth_failures", &self.auth_failures)
            .field("locked_out", &self.locked_out)
            .field("touches", &self.touches)
            .finish()
    }
}

impl Default for FakeDrive {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeDrive {
    /// A fresh, never-configured Opal 2 drive (MSID factory state).
    pub fn new() -> Self {
        Self {
            owned: false,
            sid: None,
            lsp_active: false,
            admin1: None,
            rle: false,
            wle: false,
            read_locked: false,
            write_locked: false,
            try_limit: 5,
            limit: 5,
            tries_readable: false,
            sid_write: SidWrite::Normal,
            lock_write: LockWrite::Normal,
            auth_failures: 0,
            locked_out: false,
            psid: [0x5E; 32],
            block_sid_feature: true,
            faults: Vec::new(),
            crash_touch: None,
            touches: 0,
            activate_calls: 0,
            status_locking_enabled: None,
        }
    }

    /// Model the state after a crash right after `TAKE_OWNERSHIP` (owned, Locking SP not yet activated).
    pub fn force_owned(&mut self, sid: &[u8]) {
        self.owned = true;
        self.sid = Some(sid.to_vec());
    }

    /// Model the state after a crash right after `ACTIVATE_LSP` (Admin1 still equals `sid`).
    pub fn force_activated(&mut self, admin1: &[u8]) {
        self.lsp_active = true;
        self.admin1 = Some(admin1.to_vec());
    }

    /// Fault injection: the next call of `op` suffers `fault` (one shot; several faults per op queue up).
    pub fn inject(&mut self, op: Op, fault: Fault) {
        self.faults.push((op, fault));
    }

    /// Crash injection: the `n`-th authenticating or writing ioctl (1-based, counted from now on) crashes the caller,
    /// after applying it when `after` is true.
    pub fn crash_at_touch(&mut self, n: u32, after: bool) {
        self.crash_touch = Some((self.touches + n, after));
    }

    /// Model firmware that stores a new SID PIN as `w` says ([`SidWrite`]).
    pub fn with_sid_write(mut self, w: SidWrite) -> Self {
        self.sid_write = w;
        self
    }

    /// Model firmware that acknowledges a lock request without applying it ([`LockWrite`]).
    pub fn with_lock_write(mut self, w: LockWrite) -> Self {
        self.lock_write = w;
        self
    }

    /// Model a drive whose SID Tries/TryLimit are readable, with TryLimit `limit` (0 = no limit is not modelled).
    pub fn with_readable_tries(mut self, limit: u32) -> Self {
        self.tries_readable = true;
        self.limit = limit;
        self.try_limit = limit;
        self
    }

    /// Model a drive without the BlockSID feature (no SID Value State in Level 0 Discovery).
    pub fn without_block_sid_feature(mut self) -> Self {
        self.block_sid_feature = false;
        self
    }

    /// Authenticating or writing ioctls this drive has seen (everything but Level 0 Discovery and GET_STATUS): the
    /// "touched nothing" measure of the tests.
    pub fn touches(&self) -> u32 {
        self.touches
    }

    /// Whether the global range is read- or write-locked right now.
    pub fn range_locked(&self) -> bool {
        self.read_locked || self.write_locked
    }

    /// Whether the drive is in the factory state (MSID SID, Locking SP inactive).
    pub fn factory(&self) -> bool {
        !self.owned && !self.lsp_active && self.admin1.is_none()
    }

    /// Model a power cycle: with RLE/WLE set the global range locks (LockOnReset = power cycle), the TryLimit
    /// counters reset.
    pub fn power_cycle(&mut self) {
        if self.rle {
            self.read_locked = true;
        }
        if self.wle {
            self.write_locked = true;
        }
        self.try_limit = self.limit;
        self.locked_out = false;
    }

    /// Enter an ioctl: count the touch and run an injected fault/crash. `Some(e)` = fail with `e` (nothing applied);
    /// `Ok(true)` = apply, then crash.
    fn enter(&mut self, op: Op) -> Result<bool, SedError> {
        self.touches += 1;
        let mut crash_after = false;
        if let Some((n, after)) = self.crash_touch
            && n == self.touches
        {
            self.crash_touch = None;
            if !after {
                crash();
            }
            crash_after = true;
        }
        if let Some(i) = self.faults.iter().position(|(o, _)| *o == op) {
            match self.faults.remove(i).1 {
                Fault::Fail(e) => return Err(e),
                Fault::CrashBefore => crash(),
                Fault::CrashAfter => crash_after = true,
            }
        }
        Ok(crash_after)
    }

    /// Leave an ioctl that was applied: crash now if requested.
    fn leave<T>(crash_after: bool, r: Result<T, SedError>) -> Result<T, SedError> {
        if crash_after {
            crash();
        }
        r
    }

    /// Fault injection: make `get_status` report `locking_enabled = v` regardless of the live Locking SP
    /// state (models the kernel's cached status flags). `None` restores the live value.
    pub fn set_status_locking_enabled(&mut self, v: Option<bool>) {
        self.status_locking_enabled = v;
    }

    /// How many times `ACTIVATE_LSP` was issued against this drive.
    pub fn activate_calls(&self) -> u32 {
        self.activate_calls
    }

    pub fn owned(&self) -> bool {
        self.owned
    }
    pub fn sid_pin(&self) -> Option<&[u8]> {
        self.sid.as_deref()
    }
    pub fn admin1_pin(&self) -> Option<&[u8]> {
        self.admin1.as_deref()
    }
    pub fn lsp_active(&self) -> bool {
        self.lsp_active
    }
    pub fn auth_failures(&self) -> u32 {
        self.auth_failures
    }
    pub fn locked_out(&self) -> bool {
        self.locked_out
    }

    fn auth_sid(&mut self, pin: &[u8]) -> Result<(), SedError> {
        if self.locked_out {
            return Err(SedError::LockedOut);
        }
        match &self.sid {
            Some(a) if a.as_slice() == pin => {
                self.auth_ok();
                Ok(())
            }
            _ => Err(self.fail_auth()),
        }
    }

    fn auth_admin1(&mut self, pin: &[u8]) -> Result<(), SedError> {
        if self.locked_out {
            return Err(SedError::LockedOut);
        }
        match &self.admin1 {
            Some(a) if a.as_slice() == pin => {
                self.auth_ok();
                Ok(())
            }
            _ => Err(self.fail_auth()),
        }
    }

    /// A successful auth resets the authority's Tries counter (TCG Core: `Tries` = 0 on success).
    fn auth_ok(&mut self) {
        self.try_limit = self.limit;
    }

    /// Store a new SID PIN the way this firmware does ([`SidWrite`]).
    fn store_sid(&mut self, pin: &[u8]) {
        match self.sid_write {
            SidWrite::Normal => {
                self.sid = Some(pin.to_vec());
                self.owned = true;
            }
            SidWrite::Ignored => {}
            SidWrite::Garbled => {
                let mut bad = pin.to_vec();
                bad[0] ^= 0xFF;
                self.sid = Some(bad);
                self.owned = true;
            }
        }
    }

    /// Record a failed auth: decrement the TryLimit and lock out once it is exhausted.
    fn fail_auth(&mut self) -> SedError {
        self.auth_failures += 1;
        if self.try_limit > 1 {
            self.try_limit -= 1;
            SedError::AuthFailed
        } else {
            self.try_limit = 0;
            self.locked_out = true;
            SedError::LockedOut
        }
    }

    fn reset_factory(&mut self) {
        self.owned = false;
        self.sid = None;
        self.lsp_active = false;
        self.admin1 = None;
        self.rle = false;
        self.wle = false;
        self.read_locked = false;
        self.write_locked = false;
    }
}

impl SedDevice for FakeDrive {
    fn discovery(&mut self) -> Result<Discovery, SedError> {
        Ok(Discovery {
            tper: true,
            locking: Some(LockingFeatures {
                supported: true,
                enabled: self.lsp_active,
                locked: self.read_locked || self.write_locked,
                media_encryption: true,
                ..Default::default()
            }),
            opal2: true,
            configurable_ns_locking: true,
            block_sid: self.block_sid_feature.then_some(BlockSidFeatures {
                sid_blocked: false,
                sid_value_differs: self.owned,
            }),
            ..Default::default()
        })
    }

    fn get_status(&mut self) -> Result<SedStatus, SedError> {
        Ok(SedStatus {
            supported: true,
            locking_supported: true,
            locking_enabled: self.status_locking_enabled.unwrap_or(self.lsp_active),
            locked: self.read_locked || self.write_locked,
            mbr_enabled: false,
            mbr_done: false,
            sum_supported: false,
        })
    }

    fn take_ownership(&mut self, sid: &[u8]) -> Result<(), SedError> {
        let c = self.enter(Op::TakeOwnership)?;
        let r = if self.locked_out {
            Err(SedError::LockedOut)
        } else if self.owned {
            // The kernel authenticates SID with the MSID first: on an owned drive that auth fails (one TryLimit
            // count) and nothing changes.
            match self.fail_auth() {
                SedError::LockedOut => Err(SedError::LockedOut),
                _ => Err(SedError::AlreadyOwned),
            }
        } else {
            self.store_sid(sid);
            Ok(())
        };
        Self::leave(c, r)
    }

    fn set_sid_pw(&mut self, old: &[u8], new: &[u8]) -> Result<(), SedError> {
        let c = self.enter(Op::SetSidPw)?;
        let r = self.auth_sid(old).map(|()| self.store_sid(new));
        Self::leave(c, r)
    }

    fn activate_lsp(&mut self, sid: &[u8]) -> Result<(), SedError> {
        let c = self.enter(Op::ActivateLsp)?;
        let r = self.auth_sid(sid).map(|()| {
            self.activate_calls += 1;
            self.lsp_active = true;
            // TCG copies SID -> Admin1 at Activate (spec c.1 step 4b).
            self.admin1 = Some(sid.to_vec());
        });
        Self::leave(c, r)
    }

    fn set_pw(&mut self, current: &[u8], new: &[u8]) -> Result<(), SedError> {
        let c = self.enter(Op::SetPw)?;
        let r = self
            .auth_admin1(current)
            .map(|()| self.admin1 = Some(new.to_vec()));
        Self::leave(c, r)
    }

    fn lr_setup(&mut self, lr: u8, rle: bool, wle: bool, admin1: &[u8]) -> Result<(), SedError> {
        let c = self.enter(Op::LrSetup)?;
        let r = self.auth_admin1(admin1).and_then(|()| {
            if lr != 0 {
                return Err(SedError::InvalidArgument(
                    "only the global range (lr 0) is supported",
                ));
            }
            self.rle = rle;
            self.wle = wle;
            Ok(())
        });
        Self::leave(c, r)
    }

    fn lock_unlock(&mut self, lr: u8, state: LockState, admin1: &[u8]) -> Result<(), SedError> {
        let c = self.enter(Op::LockUnlock)?;
        let r = self.auth_admin1(admin1).and_then(|()| {
            if lr != 0 {
                return Err(SedError::InvalidArgument(
                    "only the global range (lr 0) is supported",
                ));
            }
            if state == LockState::Locked && self.lock_write == LockWrite::Ignored {
                return Ok(());
            }
            (self.read_locked, self.write_locked) = match state {
                LockState::Rw => (false, false),
                LockState::Ro => (false, true),
                LockState::Locked => (true, true),
            };
            Ok(())
        });
        Self::leave(c, r)
    }

    fn get_lr_status(&mut self, lr: u8, admin1: &[u8]) -> Result<LrStatus, SedError> {
        let c = self.enter(Op::GetLrStatus)?;
        let r = self.auth_admin1(admin1).and_then(|()| {
            if lr != 0 {
                return Err(SedError::InvalidArgument(
                    "only the global range (lr 0) is supported",
                ));
            }
            let state = match (self.read_locked, self.write_locked) {
                (false, false) => LockState::Rw,
                (false, true) => LockState::Ro,
                _ => LockState::Locked,
            };
            Ok(LrStatus {
                start: 0,
                length: 0,
                rle: self.rle,
                wle: self.wle,
                state,
            })
        });
        Self::leave(c, r)
    }

    fn revert_tpr(&mut self, sid: &[u8]) -> Result<(), SedError> {
        let c = self.enter(Op::RevertTpr)?;
        let r = self.auth_sid(sid).map(|()| self.reset_factory());
        Self::leave(c, r)
    }

    fn psid_revert_tpr(&mut self, psid: &[u8]) -> Result<(), SedError> {
        self.touches += 1;
        // PSID is on the drive label and is not subject to the TryLimit (physical presence).
        if self.psid.as_slice() != psid {
            return Err(SedError::AuthFailed);
        }
        self.reset_factory();
        Ok(())
    }

    fn sid_tries(&mut self) -> Result<Option<PinTries>, SedError> {
        Ok(self.tries_readable.then_some(PinTries {
            tries: self.limit - self.try_limit,
            limit: self.limit,
        }))
    }
}
