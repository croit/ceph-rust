// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The Opal prepare/unlock/revert state machine (spec c), generic over [`SedDevice`].
//!
//! Authorities used: **SID** (ownership, revert) and **Admin1** (Locking SP admin: range setup, unlock).
//! One OSD owns the whole drive (exactly one active namespace), and the locking object is the global range
//! (`lr = 0`). Wrong PINs are never retried (a failed auth counts against the drive's TryLimit).

use crate::device::{LockState, LrStatus, SedDevice, SedError, SedStatus, SidCheck};
use crate::discovery::Discovery;
use std::fmt;

/// The never-secret SID PIN (never-bricked rule, spec c, absolute). SID can only Revert the TPer
/// (crypto-erasing all data) and never reads a Locking SP range, so a public SID costs no confidentiality:
/// it makes every drive we ever owned resettable to factory state without any secret that can be lost (mon
/// key purged, total mon loss, host reinstall, moved to another cluster). Kept as the SID for the drive's
/// whole lifetime; never changed by any code path.
pub const SID_RESET_PIN: &[u8] = b"croit-flashstore-opal-sid-v1";

/// The storage tier, which changes what reset behaviour is tolerable for the LockOnReset column (spec d).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// Kernel NVMe tier (`/dev/nvmeXnY`): re-unlock at boot before the daemon starts.
    Kernel,
    /// SPDK tier (vfio-pci bind): FLR and SPDK controller resets must not re-lock the live device.
    Spdk,
}

/// Why the c.0 gate refuses a drive. Every variant carries an operator-facing message ([`fmt::Display`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No Opal 2 feature at all.
    NoOpal,
    /// Opal 1 only (no Opal 2).
    Opal1Only,
    /// Enterprise SSC.
    Enterprise,
    /// Ruby SSC.
    Ruby,
    /// Opalite SSC.
    Opalite,
    /// Pyrite SSC (non-encrypting).
    Pyrite,
    /// No Locking feature (0x0002).
    NoLocking,
    /// Locking feature present but MediaEncryption is clear (the drive does not really encrypt).
    NoMediaEncryption,
    /// Locking is already enabled: the drive is in use by someone else.
    AlreadyLocked(Tier),
    /// BlockSID is active (SID blocked by firmware/BIOS); power cycle without BlockSID.
    BlockSid,
    /// The controller has more than one active namespace; this OSD owns the whole drive.
    MultiNamespace { count: u32 },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Refusal::NoOpal => "drive has no TCG Opal support",
            Refusal::Opal1Only => "drive is Opal 1 only (Opal 2 required)",
            Refusal::Enterprise => "drive is an Enterprise SSC (not supported)",
            Refusal::Ruby => "drive is a Ruby SSC (not supported)",
            Refusal::Opalite => "drive is an Opalite SSC (not supported)",
            Refusal::Pyrite => "drive is a Pyrite SSC (non-encrypting, not supported)",
            Refusal::NoLocking => "drive has no Locking feature",
            Refusal::NoMediaEncryption => "drive does not media-encrypt (MediaEncryption clear)",
            Refusal::AlreadyLocked(_) => "drive Locking is already enabled (owned by someone else)",
            Refusal::BlockSid => "SID is blocked by firmware/BIOS: power cycle without BlockSID",
            Refusal::MultiNamespace { .. } => "controller has more than one active namespace",
        };
        f.write_str(msg)
    }
}

/// c.0 Gate (read-only): refuse loudly unless the drive is a usable Opal 2 drive. `tier` is recorded in
/// the [`Refusal::AlreadyLocked`] variant because the recovery path differs by tier. When `resume` is true the
/// caller already has its own `sed-opal-pending` marker from a half-finished prepare, so LockingEnabled set
/// is accepted (it is our own activation); a fresh prepare (`resume == false`) keeps refusing it.
pub fn gate(discovery: &Discovery, ns_count: u32, tier: Tier, resume: bool) -> Result<(), Refusal> {
    if !discovery.opal2 {
        if discovery.opal1 {
            return Err(Refusal::Opal1Only);
        }
        if discovery.enterprise {
            return Err(Refusal::Enterprise);
        }
        if discovery.ruby {
            return Err(Refusal::Ruby);
        }
        if discovery.opalite {
            return Err(Refusal::Opalite);
        }
        if discovery.pyrite {
            return Err(Refusal::Pyrite);
        }
        return Err(Refusal::NoOpal);
    }
    let locking = discovery.locking.ok_or(Refusal::NoLocking)?;
    if !locking.media_encryption {
        return Err(Refusal::NoMediaEncryption);
    }
    if locking.enabled && !resume {
        return Err(Refusal::AlreadyLocked(tier));
    }
    if discovery.block_sid.is_some_and(|b| b.sid_blocked) {
        return Err(Refusal::BlockSid);
    }
    if ns_count != 1 {
        return Err(Refusal::MultiNamespace { count: ns_count });
    }
    Ok(())
}

/// c.1 step 4a, read-only preflight: provisioning only ever starts from the factory state, judged from a Level 0
/// Discovery the caller just read. Opal 2, a Locking feature with LockingEnabled clear, SID not blocked, and (when the
/// drive reports the BlockSID feature 0x0402) the SID Value State bit clear, i.e. SID == MSID. Any other state is
/// refused as [`SedError::NotFactory`] naming the state; nothing is sent to the drive.
///
/// A drive without the BlockSID feature does not report the SID Value State; for it the factory check is the MSID
/// authentication `TAKE_OWNERSHIP` performs itself (the drive's own published factory credential, not a secret of
/// ours): on a non-factory SID that one authentication fails, nothing changes, and [`provision`] reports
/// [`SedError::NotFactory`] (spec c.1 step 4a).
pub fn preflight(d: &Discovery) -> Result<(), SedError> {
    if !d.opal2 {
        return Err(SedError::NotFactory("no Opal 2 feature"));
    }
    let Some(locking) = d.locking else {
        return Err(SedError::NotFactory("no Locking feature"));
    };
    if locking.enabled {
        return Err(SedError::NotFactory(
            "LockingEnabled is set (the Locking SP is already active)",
        ));
    }
    if let Some(b) = d.block_sid {
        if b.sid_blocked {
            return Err(SedError::NotFactory(
                "SID authentication is blocked (BlockSID)",
            ));
        }
        if b.sid_value_differs {
            return Err(SedError::NotFactory(
                "SID differs from MSID (the drive is owned)",
            ));
        }
    }
    Ok(())
}

/// c.1 step 4 (the drive half of a fresh prepare), step-wise with verification before anything is locked:
///
/// 1. [`preflight`] on a fresh Level 0 Discovery (factory state, else refused untouched);
/// 2. `TAKE_OWNERSHIP` with the public [`SID_RESET_PIN`] (the kernel authenticates SID with the MSID first; a
///    non-factory SID fails that authentication and nothing changes: [`SedError::NotFactory`]);
/// 3. re-authenticate as SID at once (`SET_SID_PW` with old == new). If that fails the public SID is unproven: it is
///    never sent again, provisioning stops before the Locking SP is activated ([`SedError::SidUnverified`]: nothing
///    is locked, no data is at risk), and [`sid_fallback`] finds out whether the SID change took effect at all;
/// 4. from here on the SID is proven, and every failure rolls back with it (`REVERT_TPR` with the proven SID,
///    LockingEnabled verified clear: [`SedError::RolledBack`], or [`SedError::RollbackFailed`]):
///    activate the Locking SP; set Admin1 (TCG copied SID -> Admin1 at Activate) to the derived PIN; re-authenticate
///    as Admin1 (`GET_LR_STATUS`, read-only); only then enable RLE/WLE on the global range, unlock it, and verify.
///
/// Every credential sent is either the drive's own MSID (inside `TAKE_OWNERSHIP`) or one this call just set and
/// proved; no PIN is ever retried. Rolling back crypto-erases the drive: the caller must only call this on an empty
/// drive or with the operator's consent to wipe it.
pub fn provision<D: SedDevice>(dev: &mut D, pins: &crate::Pins) -> Result<(), SedError> {
    preflight(&dev.discovery()?)?;
    match dev.take_ownership(SID_RESET_PIN) {
        Ok(()) => {}
        Err(SedError::AlreadyOwned) => {
            return Err(SedError::NotFactory(
                "SID differs from MSID (TAKE_OWNERSHIP's MSID authentication failed)",
            ));
        }
        Err(e) => return Err(e),
    }
    if let Err(e) = dev.set_sid_pw(SID_RESET_PIN, SID_RESET_PIN) {
        let check = sid_fallback(dev);
        return Err(SedError::SidUnverified {
            cause: Box::new(e),
            check,
        });
    }
    let roll = |dev: &mut D, step: &'static str, cause: SedError| match revert(dev) {
        Ok(()) => SedError::RolledBack {
            step,
            cause: Box::new(cause),
        },
        Err(revert) => SedError::RollbackFailed {
            step,
            cause: Box::new(cause),
            revert: Box::new(revert),
        },
    };
    if let Err(e) = dev.activate_lsp(SID_RESET_PIN) {
        return Err(roll(dev, "activate Locking SP", e));
    }
    if let Err(e) = dev.set_pw(SID_RESET_PIN, &pins.admin1) {
        return Err(roll(dev, "set Admin1 PIN", e));
    }
    if let Err(e) = dev.get_lr_status(0, &pins.admin1) {
        return Err(roll(dev, "re-authenticate as Admin1", e));
    }
    if let Err(e) = dev.lr_setup(0, true, true, &pins.admin1) {
        return Err(roll(dev, "enable read/write locking", e));
    }
    if let Err(e) = enable_check(dev, pins) {
        return Err(roll(dev, "unlock and verify the global range", e));
    }
    Ok(())
}

/// c.1 step 4c: the public SID just failed to re-authenticate right after `TAKE_OWNERSHIP`. Find out whether the SID
/// change took effect, with at most one more failed authentication and never a second one with the public SID:
///
/// 1. Level 0 Discovery (read-only). With the BlockSID feature its SID Value State answers the question: SID == MSID
///    -> [`SidCheck::FactoryReported`] (untouched); SID != MSID -> the MSID would fail by definition, so it is not
///    sent: [`SidCheck::Unproven`]`(None)`.
/// 2. Without the feature: if the device exposes the SID `Tries` ([`SedDevice::sid_tries`]), one more failure must stay
///    below `TryLimit`, else [`SidCheck::TryBudget`]. Then ONE SID authentication with the drive's MSID. The kernel
///    offers the MSID only inside `TAKE_OWNERSHIP` (it reads the MSID and authenticates SID with it; on success it
///    re-sends the public SID in the same session): success -> [`SidCheck::FactoryAuthenticated`], failure ->
///    [`SidCheck::Unproven`]`(Some)`, and the drive is left as is.
fn sid_fallback<D: SedDevice>(dev: &mut D) -> SidCheck {
    match dev.discovery() {
        Ok(d) => {
            if let Some(b) = d.block_sid {
                return if b.sid_value_differs {
                    SidCheck::Unproven(None)
                } else {
                    SidCheck::FactoryReported
                };
            }
        }
        Err(e) => return SidCheck::NotChecked(Box::new(e)),
    }
    // Unreadable Tries count as "not exposed": the path below sends exactly one attempt either way.
    if let Ok(Some(t)) = dev.sid_tries()
        && !t.room_for_one_failure()
    {
        return SidCheck::TryBudget {
            tries: t.tries,
            limit: t.limit,
        };
    }
    match dev.take_ownership(SID_RESET_PIN) {
        Ok(()) => SidCheck::FactoryAuthenticated,
        Err(e) => SidCheck::Unproven(Some(Box::new(e))),
    }
}

/// The tail of provisioning (fresh and resumed): unlock the global range and verify RLE + WLE + unlocked.
fn enable_check<D: SedDevice>(dev: &mut D, pins: &crate::Pins) -> Result<(), SedError> {
    dev.lock_unlock(0, LockState::Rw, &pins.admin1)?;
    let lr = dev.get_lr_status(0, &pins.admin1)?;
    if !(lr.rle && lr.wle && lr.unlocked()) {
        return Err(SedError::Protocol(
            "global range not RLE+WLE+unlocked after setup",
        ));
    }
    Ok(())
}

/// c.1 step 4, resuming our own interrupted prepare: the caller holds a pending marker whose key check matches the
/// key in the mon, and a fresh Discovery says LockingEnabled (an earlier run of this prepare activated the Locking SP
/// after proving the SID). Sends exactly one credential, the Admin1 PIN derived from the mon key: the same PIN
/// unlock sends at every boot. If Admin1 does not accept it (the earlier run stopped before `SET_PW` completed) the
/// drive is reported as [`SedError::PartialProvision`] and nothing else is tried (no second PIN, no SID): the
/// operator resets it with `sed-reset` (public SID). Otherwise RLE/WLE are (re-)enabled, the range unlocked and
/// verified. No rollback here: the SID is not proven in this call, and the drive is already keyed to the mon key.
pub fn resume<D: SedDevice>(dev: &mut D, pins: &crate::Pins) -> Result<(), SedError> {
    if !dev.discovery()?.locking.is_some_and(|l| l.enabled) {
        return Err(SedError::InvalidArgument(
            "resume needs LockingEnabled (use provision on a factory drive)",
        ));
    }
    match dev.get_lr_status(0, &pins.admin1) {
        Ok(_) => {}
        Err(SedError::AuthFailed) => {
            return Err(SedError::PartialProvision(
                "Locking SP active, Admin1 does not accept the PIN derived from the mon key",
            ));
        }
        Err(e) => return Err(e),
    }
    dev.lr_setup(0, true, true, &pins.admin1)?;
    enable_check(dev, pins)
}

/// Authenticate-only key check (`sed-key-check`): one Admin1 session that reads the global range status and changes
/// nothing on the drive. A wrong PIN costs one TryLimit count, like a failed unlock; never retried.
pub fn verify<D: SedDevice>(dev: &mut D, pins: &crate::Pins) -> Result<LrStatus, SedError> {
    dev.get_lr_status(0, &pins.admin1)
}

/// c.2 Unlock at start: if the global range is already unlocked, done; else exactly one `LOCK_UNLOCK` RW.
/// A wrong-PIN failure is never retried (TryLimit).
pub fn unlock<D: SedDevice>(dev: &mut D, pins: &crate::Pins) -> Result<(), SedError> {
    let lr = dev.get_lr_status(0, &pins.admin1)?;
    if lr.unlocked() {
        return Ok(());
    }
    dev.lock_unlock(0, LockState::Rw, &pins.admin1)?;
    let lr = dev.get_lr_status(0, &pins.admin1)?;
    if !lr.unlocked() {
        return Err(SedError::Protocol(
            "global range still locked after LOCK_UNLOCK",
        ));
    }
    Ok(())
}

/// c.8 Lock (operator: `croit-flashstore-tool sed-lock`): put the global range into the state a power loss leaves it
/// in, read+write LOCKED, so a drive can be transported, removed or decommissioned without a power cycle (and a
/// hardware test can lock a drive in a VM that cannot power-cycle a passthrough NVMe).
///
/// Idempotent: an already `Locked` range returns `Ok(false)` without a `LOCK_UNLOCK`; every other state (including
/// `Ro`, which is not `Locked`) is driven to `Locked` with exactly one `LOCK_UNLOCK` and verified with a second
/// `GET_LR_STATUS` (`Ok(true)`). The range status is only readable under Admin1 (`LrStatus` needs the PIN), so
/// "already locked" costs one authenticated Admin1 session, the same as [`unlock`]'s pre-read: there is no
/// unauthenticated shortcut, and none is added. A wrong PIN is [`SedError::AuthFailed`] and is never retried
/// (TryLimit).
pub fn lock<D: SedDevice>(dev: &mut D, pins: &crate::Pins) -> Result<bool, SedError> {
    let lr = dev.get_lr_status(0, &pins.admin1)?;
    if lr.state == LockState::Locked {
        return Ok(false);
    }
    dev.lock_unlock(0, LockState::Locked, &pins.admin1)?;
    let lr = dev.get_lr_status(0, &pins.admin1)?;
    if lr.state != LockState::Locked {
        return Err(SedError::Protocol(
            "global range not locked after LOCK_UNLOCK",
        ));
    }
    Ok(true)
}

/// c.3b Reset without any key (`croit-flashstore-tool sed-reset`): Revert TPer with the public
/// [`SID_RESET_PIN`] -> factory state, data crypto-erased, drive reusable. Needs no mon, no marker, no
/// network; works after `osd purge` or total mon loss. On a foreign-owned drive the single attempt fails
/// (one TryLimit count) and the drive is left untouched.
pub fn reset<D: SedDevice>(dev: &mut D) -> Result<(), SedError> {
    dev.revert_tpr(SID_RESET_PIN)
}

/// c.3 Zap/destroy: Revert TPer with the public [`SID_RESET_PIN`] (crypto-erases the global range, returns
/// to the MSID factory state) and verify LockingEnabled is clear via Level 0 Discovery. No mon key needed.
pub fn revert<D: SedDevice>(dev: &mut D) -> Result<(), SedError> {
    dev.revert_tpr(SID_RESET_PIN)?;
    let d = dev.discovery()?;
    if d.locking.is_some_and(|l| l.enabled) {
        return Err(SedError::Protocol(
            "LockingEnabled still set after REVERT_TPR",
        ));
    }
    Ok(())
}

/// c.5 PSID revert (last resort, operator only): `IOC_OPAL_PSID_REVERT_TPR` with the label PSID.
pub fn psid_revert<D: SedDevice>(dev: &mut D, psid: &[u8]) -> Result<(), SedError> {
    dev.psid_revert_tpr(psid)
}

/// Read the controller lock/locking/SUM flags for list/inspect (spec f).
pub fn status<D: SedDevice>(dev: &mut D) -> Result<SedStatus, SedError> {
    dev.get_status()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Pins;
    use crate::discovery::{BlockSidFeatures, LockingFeatures};
    use crate::fake::{FakeDrive, Fault, LockWrite, Op, SidWrite};

    const ADMIN1: [u8; 32] = [0x22; 32];

    fn pins() -> Pins {
        Pins { admin1: ADMIN1 }
    }

    /// The drive is back in the factory state with Locking off, and the rollback was a single revert with the
    /// proven SID (no failed authentication anywhere).
    fn assert_rolled_back(r: Result<(), SedError>, f: &FakeDrive, want_step: &str) {
        match r {
            Err(SedError::RolledBack { step, .. }) => assert_eq!(step, want_step),
            other => panic!("expected RolledBack at {want_step}, got {other:?}"),
        }
        assert!(f.factory(), "drive not back in factory state: {f:?}");
        assert!(!f.range_locked());
        assert_eq!(f.auth_failures(), 0);
    }

    #[test]
    fn fresh_provision_succeeds_step_wise() {
        let mut f = FakeDrive::new();
        provision(&mut f, &pins()).unwrap();
        assert!(f.owned());
        assert_eq!(f.sid_pin(), Some(SID_RESET_PIN));
        assert_eq!(f.admin1_pin(), Some(&ADMIN1[..]));
        assert!(f.lsp_active());
        assert_eq!(f.auth_failures(), 0);
        // take ownership, SID re-auth, activate, set Admin1, Admin1 re-auth, RLE/WLE, unlock, verify.
        assert_eq!(f.touches(), 8);
        let lr = f.get_lr_status(0, &ADMIN1).unwrap();
        assert!(lr.rle && lr.wle && lr.unlocked());
    }

    #[test]
    fn preflight_states() {
        let ok = Discovery {
            block_sid: Some(BlockSidFeatures::default()),
            ..Discovery::opal2()
        };
        assert!(preflight(&ok).is_ok());
        assert!(
            preflight(&Discovery::opal2()).is_ok(),
            "no BlockSID feature: deferred to TAKE_OWNERSHIP"
        );
        let refused = |d: Discovery| matches!(preflight(&d), Err(SedError::NotFactory(_)));
        assert!(refused(Discovery {
            opal2: false,
            opal1: true,
            ..Discovery::opal2()
        }));
        assert!(refused(Discovery {
            locking: None,
            ..Discovery::opal2()
        }));
        assert!(refused(Discovery {
            locking: Some(LockingFeatures {
                supported: true,
                media_encryption: true,
                enabled: true,
                ..Default::default()
            }),
            ..Discovery::opal2()
        }));
        assert!(refused(Discovery {
            block_sid: Some(BlockSidFeatures {
                sid_value_differs: true,
                sid_blocked: false,
            }),
            ..Discovery::opal2()
        }));
        assert!(refused(Discovery {
            block_sid: Some(BlockSidFeatures {
                sid_value_differs: false,
                sid_blocked: true,
            }),
            ..Discovery::opal2()
        }));
    }

    #[test]
    fn not_factory_owned_refused_untouched() {
        // SID set by someone (or an interrupted run of ours), Locking SP inactive: Discovery's SID Value State says
        // SID != MSID, so not a single authenticating ioctl is sent.
        let mut f = FakeDrive::new();
        f.force_owned(SID_RESET_PIN);
        assert!(matches!(
            provision(&mut f, &pins()),
            Err(SedError::NotFactory(_))
        ));
        assert_eq!(f.touches(), 0);
        assert_eq!(f.auth_failures(), 0);
        assert_eq!(f.sid_pin(), Some(SID_RESET_PIN));
        assert!(!f.lsp_active());
    }

    #[test]
    fn not_factory_locking_enabled_refused_untouched() {
        let mut f = FakeDrive::new();
        f.force_owned(&[0xAB; 32]);
        f.force_activated(&[0xCD; 32]);
        assert!(matches!(
            provision(&mut f, &pins()),
            Err(SedError::NotFactory(_))
        ));
        assert_eq!(f.touches(), 0);
        assert_eq!(f.auth_failures(), 0);
        assert_eq!(f.admin1_pin(), Some(&[0xCD; 32][..]));
    }

    #[test]
    fn not_factory_without_block_sid_feature_costs_one_msid_auth_and_changes_nothing() {
        // No SID Value State in Discovery: TAKE_OWNERSHIP's own MSID authentication is the check. It fails once,
        // nothing changes, no other credential is sent.
        let mut f = FakeDrive::new().without_block_sid_feature();
        f.force_owned(&[0xAB; 32]);
        assert!(matches!(
            provision(&mut f, &pins()),
            Err(SedError::NotFactory(_))
        ));
        assert_eq!(f.touches(), 1);
        assert_eq!(f.auth_failures(), 1);
        assert_eq!(f.sid_pin(), Some(&[0xAB; 32][..]));
        assert!(!f.lsp_active());
    }

    #[test]
    fn sid_reauth_fails_stops_before_activation_without_a_second_sid_attempt() {
        let mut f = FakeDrive::new();
        f.inject(Op::SetSidPw, Fault::Fail(SedError::AuthFailed));
        // The SID was in fact stored: Discovery reports SID != MSID, so the MSID is not tried either.
        assert!(matches!(
            provision(&mut f, &pins()),
            Err(SedError::SidUnverified {
                check: SidCheck::Unproven(None),
                ..
            })
        ));
        // Stopped right after the failed re-auth: TAKE_OWNERSHIP + SET_SID_PW, nothing else, nothing locked.
        assert_eq!(f.touches(), 2);
        assert!(!f.lsp_active());
        assert!(!f.range_locked());
        assert!(f.admin1_pin().is_none());
        // Still recoverable with the public SID alone (no PSID): sed-reset returns it to the factory state.
        reset(&mut f).unwrap();
        assert!(f.factory());
    }

    /// The SID fallback, firmware that acknowledges the SID change but never stores it: the drive is still in factory
    /// state. With the BlockSID feature Discovery says so and nothing more is sent (untouched); without it the one
    /// MSID authentication succeeds. One failed attempt in total (the public SID), never a second one.
    #[test]
    fn sid_change_not_taken_is_reported_factory() {
        let mut f = FakeDrive::new().with_sid_write(SidWrite::Ignored);
        let r = provision(&mut f, &pins());
        assert!(
            matches!(
                r,
                Err(SedError::SidUnverified {
                    check: SidCheck::FactoryReported,
                    ..
                })
            ),
            "{r:?}"
        );
        assert_eq!(
            f.touches(),
            2,
            "TAKE_OWNERSHIP + the SID re-auth, nothing after"
        );
        assert_eq!(f.auth_failures(), 1);
        assert!(f.factory());

        let mut f = FakeDrive::new()
            .without_block_sid_feature()
            .with_sid_write(SidWrite::Ignored);
        let r = provision(&mut f, &pins());
        assert!(
            matches!(
                r,
                Err(SedError::SidUnverified {
                    check: SidCheck::FactoryAuthenticated,
                    ..
                })
            ),
            "{r:?}"
        );
        assert_eq!(f.touches(), 3, "plus the one MSID authentication");
        assert_eq!(f.auth_failures(), 1, "the MSID was accepted");
        assert!(f.factory());
        assert!(!f.lsp_active());
    }

    /// The SID fallback, firmware that stores a SID it cannot authenticate: neither credential works and the drive is
    /// left as is. With the BlockSID feature the MSID is not sent (Discovery says SID != MSID); without it exactly one
    /// MSID attempt fails. At most one failed attempt per credential, never a lockout, the Locking SP never activated.
    #[test]
    fn sid_stored_but_unusable_is_left_as_is_with_one_failure_per_credential() {
        let mut f = FakeDrive::new().with_sid_write(SidWrite::Garbled);
        let r = provision(&mut f, &pins());
        assert!(
            matches!(
                r,
                Err(SedError::SidUnverified {
                    check: SidCheck::Unproven(None),
                    ..
                })
            ),
            "{r:?}"
        );
        assert_eq!(f.touches(), 2);
        assert_eq!(f.auth_failures(), 1);
        assert!(f.owned() && !f.lsp_active() && !f.range_locked() && !f.locked_out());

        let mut f = FakeDrive::new()
            .without_block_sid_feature()
            .with_sid_write(SidWrite::Garbled);
        let r = provision(&mut f, &pins());
        let Err(SedError::SidUnverified {
            check: SidCheck::Unproven(Some(msid)),
            ..
        }) = &r
        else {
            panic!("{r:?}");
        };
        assert!(matches!(**msid, SedError::AlreadyOwned), "{msid:?}");
        assert_eq!(f.touches(), 3);
        assert_eq!(f.auth_failures(), 2, "one per credential: public SID, MSID");
        assert!(f.owned() && !f.lsp_active() && !f.range_locked() && !f.locked_out());
        // The message names the residual: only the PSID can return such a drive.
        assert!(r.unwrap_err().to_string().contains("PSID"));
    }

    /// Readable Tries (not exposed by the kernel, modelled for drives that would): the MSID is not sent when one more
    /// failure would reach TryLimit.
    #[test]
    fn sid_fallback_keeps_below_a_readable_try_limit() {
        let mut f = FakeDrive::new()
            .without_block_sid_feature()
            .with_sid_write(SidWrite::Garbled)
            .with_readable_tries(2);
        let r = provision(&mut f, &pins());
        assert!(
            matches!(
                r,
                Err(SedError::SidUnverified {
                    check: SidCheck::TryBudget { tries: 1, limit: 2 },
                    ..
                })
            ),
            "{r:?}"
        );
        assert_eq!(f.touches(), 2, "the MSID was not sent");
        assert_eq!(f.auth_failures(), 1);
        assert!(!f.locked_out());

        // With room for one more failure the MSID is tried once.
        let mut f = FakeDrive::new()
            .without_block_sid_feature()
            .with_sid_write(SidWrite::Ignored)
            .with_readable_tries(3);
        assert!(matches!(
            provision(&mut f, &pins()),
            Err(SedError::SidUnverified {
                check: SidCheck::FactoryAuthenticated,
                ..
            })
        ));
        assert!(f.factory());
    }

    #[test]
    fn activate_fails_is_reverted_to_factory() {
        let mut f = FakeDrive::new();
        f.inject(
            Op::ActivateLsp,
            Fault::Fail(SedError::Status(0x03, "SP_BUSY")),
        );
        let r = provision(&mut f, &pins());
        assert_rolled_back(r, &f, "activate Locking SP");
    }

    #[test]
    fn admin1_set_fails_is_reverted_to_factory() {
        let mut f = FakeDrive::new();
        f.inject(
            Op::SetPw,
            Fault::Fail(SedError::Status(0x01, "NOT_AUTHORIZED")),
        );
        let r = provision(&mut f, &pins());
        assert_rolled_back(r, &f, "set Admin1 PIN");
    }

    #[test]
    fn admin1_reauth_fails_is_reverted_to_factory() {
        // SET_PW "succeeded" but the new Admin1 PIN does not authenticate (e.g. firmware truncated it).
        let mut f = FakeDrive::new();
        f.inject(
            Op::GetLrStatus,
            Fault::Fail(SedError::Status(0x01, "NOT_AUTHORIZED")),
        );
        let r = provision(&mut f, &pins());
        assert_rolled_back(r, &f, "re-authenticate as Admin1");
    }

    #[test]
    fn locking_enable_fails_is_reverted_to_factory() {
        let mut f = FakeDrive::new();
        f.inject(
            Op::LrSetup,
            Fault::Fail(SedError::Io(std::io::Error::other("timeout"))),
        );
        let r = provision(&mut f, &pins());
        assert_rolled_back(r, &f, "enable read/write locking");
    }

    #[test]
    fn unlock_after_enable_fails_is_reverted_to_factory() {
        let mut f = FakeDrive::new();
        f.inject(
            Op::LockUnlock,
            Fault::Fail(SedError::Status(0x03, "SP_BUSY")),
        );
        let r = provision(&mut f, &pins());
        assert_rolled_back(r, &f, "unlock and verify the global range");
    }

    #[test]
    fn failed_rollback_is_reported_with_both_errors() {
        let mut f = FakeDrive::new();
        f.inject(Op::LrSetup, Fault::Fail(SedError::Status(0x03, "SP_BUSY")));
        f.inject(
            Op::RevertTpr,
            Fault::Fail(SedError::Status(0x03, "SP_BUSY")),
        );
        match provision(&mut f, &pins()) {
            Err(SedError::RollbackFailed { step, .. }) => {
                assert_eq!(step, "enable read/write locking")
            }
            other => panic!("expected RollbackFailed, got {other:?}"),
        }
        // RLE/WLE never got enabled, so nothing is locked; the public SID still reverts it.
        assert!(!f.range_locked());
        reset(&mut f).unwrap();
        assert!(f.factory());
    }

    #[test]
    fn take_ownership_other_error_propagates_unchanged() {
        // A take_ownership failure other than NOT_AUTHORIZED propagates; nothing else is sent.
        let mut f = FakeDrive::new();
        f.inject(
            Op::TakeOwnership,
            Fault::Fail(SedError::Status(0x03, "SP_BUSY")),
        );
        assert!(matches!(
            provision(&mut f, &pins()),
            Err(SedError::Status(0x03, _))
        ));
        assert!(!f.owned());
        assert_eq!(f.touches(), 1);
        assert_eq!(f.auth_failures(), 0);
    }

    #[test]
    fn resume_completes_after_admin1_was_set() {
        // Interrupted after SET_PW (Admin1 = derived PIN, RLE/WLE not yet enabled).
        let mut f = FakeDrive::new();
        f.inject(Op::LrSetup, Fault::CrashBefore);
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = provision(&mut f, &pins());
        }));
        assert!(crashed.is_err());
        assert_eq!(f.admin1_pin(), Some(&ADMIN1[..]));
        resume(&mut f, &pins()).unwrap();
        let lr = f.get_lr_status(0, &ADMIN1).unwrap();
        assert!(lr.rle && lr.wle && lr.unlocked());
        assert_eq!(f.auth_failures(), 0);
    }

    #[test]
    fn resume_before_admin1_set_reports_partial_after_one_attempt() {
        // Interrupted after ACTIVATE_LSP: Admin1 is still the SID copy. Resume tries the mon-derived PIN once.
        let mut f = FakeDrive::new();
        f.inject(Op::SetPw, Fault::CrashBefore);
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = provision(&mut f, &pins());
        }));
        assert!(crashed.is_err());
        let before = f.touches();
        assert!(matches!(
            resume(&mut f, &pins()),
            Err(SedError::PartialProvision(_))
        ));
        assert_eq!(f.touches() - before, 1);
        assert_eq!(f.auth_failures(), 1);
        assert!(!f.range_locked());
        // The public SID resets it; a fresh provision then succeeds.
        reset(&mut f).unwrap();
        provision(&mut f, &pins()).unwrap();
    }

    #[test]
    fn verify_changes_nothing() {
        let mut f = FakeDrive::new();
        provision(&mut f, &pins()).unwrap();
        f.power_cycle();
        assert!(f.range_locked());
        let lr = verify(&mut f, &pins()).unwrap();
        assert!(lr.rle && lr.wle && !lr.unlocked());
        assert!(f.range_locked(), "verify must not unlock");
        let wrong = Pins { admin1: [0xFF; 32] };
        assert!(matches!(verify(&mut f, &wrong), Err(SedError::AuthFailed)));
        assert_eq!(f.auth_failures(), 1);
    }

    #[test]
    fn wrong_pin_unlock_fails_without_retry() {
        let mut f = FakeDrive::new();
        provision(&mut f, &pins()).unwrap();
        let wrong = Pins { admin1: [0xFF; 32] };
        assert!(matches!(unlock(&mut f, &wrong), Err(SedError::AuthFailed)));
        assert_eq!(f.auth_failures(), 1);
        // The drive is still usable with the correct PIN: TryLimit is not exhausted by our code.
        assert!(!f.locked_out());
        unlock(&mut f, &pins()).unwrap();
    }

    #[test]
    fn lock_drives_an_unlocked_range_to_locked() {
        let mut f = FakeDrive::new();
        provision(&mut f, &pins()).unwrap();
        assert!(!f.range_locked());
        let before = f.touches();
        assert!(lock(&mut f, &pins()).unwrap(), "the range was unlocked");
        assert!(f.range_locked());
        // one GET_LR_STATUS, one LOCK_UNLOCK, one GET_LR_STATUS: never a second LOCK_UNLOCK.
        assert_eq!(f.touches() - before, 3);
        assert_eq!(
            f.get_lr_status(0, &ADMIN1).unwrap().state,
            LockState::Locked
        );
    }

    #[test]
    fn lock_drives_a_read_only_range_to_locked() {
        // Ro is not Locked, so it is driven to Locked (the state a power loss leaves).
        let mut f = FakeDrive::new();
        provision(&mut f, &pins()).unwrap();
        f.lock_unlock(0, LockState::Ro, &ADMIN1).unwrap();
        assert_eq!(f.get_lr_status(0, &ADMIN1).unwrap().state, LockState::Ro);
        assert!(lock(&mut f, &pins()).unwrap());
        assert_eq!(
            f.get_lr_status(0, &ADMIN1).unwrap().state,
            LockState::Locked
        );
    }

    #[test]
    fn lock_an_already_locked_range_sends_no_lock_unlock() {
        let mut f = FakeDrive::new();
        provision(&mut f, &pins()).unwrap();
        f.power_cycle();
        assert!(f.range_locked());
        let before = f.touches();
        // A LOCK_UNLOCK now would fail: an already locked range must not send one.
        f.inject(
            Op::LockUnlock,
            Fault::Fail(SedError::Status(0x03, "SP_BUSY")),
        );
        assert!(!lock(&mut f, &pins()).unwrap(), "already locked");
        assert_eq!(f.touches() - before, 1, "one GET_LR_STATUS only");
        assert!(f.range_locked());
    }

    #[test]
    fn lock_with_a_wrong_pin_fails_once_without_a_lock_unlock() {
        let mut f = FakeDrive::new();
        provision(&mut f, &pins()).unwrap();
        let before = f.touches();
        let wrong = Pins { admin1: [0xFF; 32] };
        assert!(matches!(lock(&mut f, &wrong), Err(SedError::AuthFailed)));
        assert_eq!(f.auth_failures(), 1);
        assert_eq!(
            f.touches() - before,
            1,
            "the pre-read failed, no LOCK_UNLOCK"
        );
        assert!(!f.range_locked());
        // The drive is still usable with the correct PIN: TryLimit is not exhausted by our code.
        assert!(!f.locked_out());
        assert!(lock(&mut f, &pins()).unwrap());
        assert!(f.range_locked());
    }

    #[test]
    fn lock_that_does_not_take_effect_is_a_protocol_error() {
        let mut f = FakeDrive::new().with_lock_write(LockWrite::Ignored);
        provision(&mut f, &pins()).unwrap();
        let e = lock(&mut f, &pins()).unwrap_err();
        assert!(
            matches!(e, SedError::Protocol(m) if m.contains("not locked")),
            "{e:?}"
        );
        assert!(!f.range_locked(), "the drive still reports unlocked");
    }

    #[test]
    fn gate_refusals() {
        let ns = 1;
        assert_eq!(
            gate(&Discovery::default(), ns, Tier::Kernel, false),
            Err(Refusal::NoOpal)
        );
        let opal1 = Discovery {
            opal1: true,
            ..Discovery::default()
        };
        assert_eq!(
            gate(&opal1, ns, Tier::Kernel, false),
            Err(Refusal::Opal1Only)
        );
        let ent = Discovery {
            enterprise: true,
            ..Discovery::default()
        };
        assert_eq!(
            gate(&ent, ns, Tier::Kernel, false),
            Err(Refusal::Enterprise)
        );
        let ruby = Discovery {
            ruby: true,
            ..Discovery::default()
        };
        assert_eq!(gate(&ruby, ns, Tier::Kernel, false), Err(Refusal::Ruby));
        let opalite = Discovery {
            opalite: true,
            ..Discovery::default()
        };
        assert_eq!(
            gate(&opalite, ns, Tier::Kernel, false),
            Err(Refusal::Opalite)
        );
        let pyrite = Discovery {
            pyrite: true,
            ..Discovery::default()
        };
        assert_eq!(gate(&pyrite, ns, Tier::Kernel, false), Err(Refusal::Pyrite));

        let no_lock = Discovery {
            opal2: true,
            ..Discovery::default()
        };
        assert_eq!(
            gate(&no_lock, ns, Tier::Kernel, false),
            Err(Refusal::NoLocking)
        );

        let no_me = Discovery {
            opal2: true,
            locking: Some(LockingFeatures {
                supported: true,
                ..Default::default()
            }),
            ..Discovery::default()
        };
        assert_eq!(
            gate(&no_me, ns, Tier::Kernel, false),
            Err(Refusal::NoMediaEncryption)
        );

        let already = Discovery {
            opal2: true,
            locking: Some(LockingFeatures {
                supported: true,
                media_encryption: true,
                enabled: true,
                ..Default::default()
            }),
            ..Discovery::default()
        };
        assert_eq!(
            gate(&already, ns, Tier::Spdk, false),
            Err(Refusal::AlreadyLocked(Tier::Spdk))
        );

        let blocked = Discovery {
            opal2: true,
            locking: Some(LockingFeatures {
                supported: true,
                media_encryption: true,
                ..Default::default()
            }),
            block_sid: Some(BlockSidFeatures {
                sid_blocked: true,
                sid_value_differs: false,
            }),
            ..Discovery::default()
        };
        assert_eq!(
            gate(&blocked, ns, Tier::Kernel, false),
            Err(Refusal::BlockSid)
        );

        let ok = Discovery::opal2();
        assert_eq!(gate(&ok, 1, Tier::Kernel, false), Ok(()));
        assert_eq!(
            gate(&ok, 2, Tier::Kernel, false),
            Err(Refusal::MultiNamespace { count: 2 })
        );
    }

    #[test]
    fn gate_resume_allows_locking_enabled() {
        let already_locked = Discovery {
            opal2: true,
            locking: Some(LockingFeatures {
                supported: true,
                media_encryption: true,
                enabled: true,
                ..Default::default()
            }),
            ..Discovery::default()
        };
        // Fresh prepare refuses an already-locked (LockingEnabled) drive.
        assert_eq!(
            gate(&already_locked, 1, Tier::Kernel, false),
            Err(Refusal::AlreadyLocked(Tier::Kernel))
        );
        // Resuming our own half-finished prepare accepts it.
        assert_eq!(gate(&already_locked, 1, Tier::Kernel, true), Ok(()));
    }

    #[test]
    fn revert_returns_to_msid() {
        let mut f = FakeDrive::new();
        provision(&mut f, &pins()).unwrap();
        revert(&mut f).unwrap();
        assert!(!f.owned());
        assert!(!f.lsp_active());
        assert!(f.admin1_pin().is_none());
        assert!(!f.get_status().unwrap().locking_enabled);
    }

    #[test]
    fn reset_without_mon_key_then_reprovision() {
        let mut f = FakeDrive::new();
        provision(&mut f, &pins()).unwrap();
        // Lose the mon key: reset needs only the public SID_RESET_PIN, no key.
        reset(&mut f).unwrap();
        assert!(!f.owned() && !f.lsp_active() && f.admin1_pin().is_none());
        // The same drive can be re-provisioned.
        provision(&mut f, &pins()).unwrap();
        assert_eq!(f.admin1_pin(), Some(&ADMIN1[..]));
    }

    #[test]
    fn reset_foreign_sid_fails_once_and_leaves_drive_untouched() {
        let mut f = FakeDrive::new();
        f.force_owned(b"someone-elses-sid");
        let sid_before = f.sid_pin().map(Vec::from);
        let lsp_before = f.lsp_active();
        assert!(matches!(reset(&mut f), Err(SedError::AuthFailed)));
        assert_eq!(f.auth_failures(), 1);
        // Untouched.
        assert!(f.owned());
        assert_eq!(f.sid_pin().map(Vec::from), sid_before);
        assert_eq!(f.lsp_active(), lsp_before);
    }

    #[test]
    fn status_json_shape() {
        let mut f = FakeDrive::new();
        let s = status(&mut f).unwrap();
        let v = serde_json::to_value(s).unwrap();
        assert_eq!(v["supported"], true);
        assert_eq!(v["locking_supported"], true);
        assert_eq!(v["locking_enabled"], false);
        assert_eq!(v["locked"], false);
        assert_eq!(v["mbr_enabled"], false);
        assert_eq!(v["mbr_done"], false);
        assert_eq!(v["sum_supported"], false);
    }
}
