// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The [`SedDevice`] trait — one method per `IOC_OPAL_*` ioctl the state machine uses — plus the shared
//! error and result types. The Linux ioctl backend (`LinuxDevice`, Linux only) and the test
//! `crate::fake::FakeDrive` both implement this trait, so the state machine in [`crate::state`] is generic
//! over the device.

use crate::discovery::{Discovery, DiscoveryError};
use serde::Serialize;
use std::fmt;

/// What the fallback after a failed SID re-authentication established (spec c.1 step 4c). The public SID has failed
/// once; the fallback sends at most one more credential (the drive's MSID) and never the public SID again.
#[derive(Debug)]
pub enum SidCheck {
    /// Level 0 Discovery (BlockSID feature, SID Value State) reports SID == MSID: the SID change never took effect and
    /// the drive is in factory state. Nothing else was sent; the drive is untouched.
    FactoryReported,
    /// The one SID authentication with the MSID succeeded: the SID change had not taken effect, the drive was in
    /// factory state. The kernel offers the MSID only inside `TAKE_OWNERSHIP`, which re-sends the public SID in the
    /// same session; the Locking SP was never activated.
    FactoryAuthenticated,
    /// Neither credential is proven: Discovery reports SID != MSID (`None`, so the MSID was not sent: it would fail by
    /// definition), or the MSID authentication failed (`Some`). The drive is left as is.
    Unproven(Option<Box<SedError>>),
    /// The drive's SID `Tries` leave no room for one more failed attempt below `TryLimit`: the MSID was not sent.
    TryBudget { tries: u32, limit: u32 },
    /// Level 0 Discovery failed, so nothing more was sent.
    NotChecked(Box<SedError>),
}

/// A C_PIN object's failed-authentication counter and limit (TCG Core: `Tries`, `TryLimit`; limit 0 = no limit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinTries {
    pub tries: u32,
    pub limit: u32,
}

impl PinTries {
    /// Whether one more failed authentication stays below the limit (never reaches a lockout).
    pub fn room_for_one_failure(&self) -> bool {
        self.limit == 0 || self.tries.saturating_add(1) < self.limit
    }
}

/// A device/protocol error from an ioctl or the state machine.
#[derive(Debug)]
pub enum SedError {
    /// The ioctl/open failed at the OS level (errno not otherwise classified).
    Io(std::io::Error),
    /// The device/controller has no Opal support, or the kernel lacks `CONFIG_BLK_SED_OPAL`.
    NotSupported,
    /// The process lacks `CAP_SYS_ADMIN`.
    AccessDenied,
    /// `TAKE_OWNERSHIP` found the SID is no longer the MSID (the drive is already owned). The kernel's MSID
    /// authentication failed; nothing was changed.
    AlreadyOwned,
    /// A PIN was rejected by the device. Counts against the drive's TryLimit; our code never retries one.
    AuthFailed,
    /// The factory-state preflight (spec c.1 step 4) refused the drive: Opal provisioning only starts from the
    /// factory state (LockingEnabled clear, SID == MSID). Nothing was sent to the drive beyond the read-only Level 0
    /// Discovery, or the single MSID authentication inside `TAKE_OWNERSHIP` that changes nothing when it fails.
    NotFactory(&'static str),
    /// The SID PIN `TAKE_OWNERSHIP` just set did not verify (the immediate SID re-authentication failed, `cause`).
    /// Provisioning stopped before the Locking SP was activated: nothing is locked and no data is at risk. `check` is
    /// what the fallback (spec c.1 step 4c) established about the SID with at most one more attempt, never a second
    /// one with the public SID.
    SidUnverified {
        cause: Box<SedError>,
        check: SidCheck,
    },
    /// A provisioning step after the SID was proven failed; the drive was reverted to factory state with the proven
    /// SID (crypto-erase) and LockingEnabled verified clear.
    RolledBack {
        step: &'static str,
        cause: Box<SedError>,
    },
    /// A provisioning step failed and the rollback Revert failed too. The drive keeps the proven public SID, so
    /// `sed-reset` returns it to factory state later without any secret.
    RollbackFailed {
        step: &'static str,
        cause: Box<SedError>,
        revert: Box<SedError>,
    },
    /// Resuming an interrupted prepare found the drive partially provisioned in a state this run must not continue
    /// from (e.g. Admin1 does not accept the mon key). Recover with `sed-reset` (public SID), then re-run prepare.
    PartialProvision(&'static str),
    /// The drive's TryLimit is exhausted (authority locked out). Our code never causes this itself.
    LockedOut,
    /// Level 0 Discovery bytes could not be parsed.
    Discovery(DiscoveryError),
    /// An ioctl result contradicts the expected TCG state (e.g. range not unlocked after `LOCK_UNLOCK`).
    Protocol(&'static str),
    /// A caller-supplied value is out of range (e.g. a PIN longer than 256 bytes).
    InvalidArgument(&'static str),
    /// The device returned a positive TCG method status code that is not otherwise classified
    /// (`NOT_AUTHORIZED` and `AUTHORITY_LOCKED_OUT` map to [`SedError::AuthFailed`] and
    /// [`SedError::LockedOut`] respectively). Carries the raw status byte and its name.
    Status(u8, &'static str),
}

impl fmt::Display for SedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SedError::Io(e) => write!(f, "sed-opal ioctl failed: {e}"),
            SedError::NotSupported => write!(
                f,
                "device has no Opal support (or CONFIG_BLK_SED_OPAL missing)"
            ),
            SedError::AccessDenied => write!(f, "no CAP_SYS_ADMIN for the sed-opal ioctl"),
            SedError::AlreadyOwned => {
                write!(f, "drive is already owned (SID is no longer the MSID)")
            }
            SedError::AuthFailed => write!(f, "PIN rejected by the drive"),
            SedError::NotFactory(state) => write!(
                f,
                "drive is not in factory state ({state}): Opal provisioning only starts from the factory state; nothing was changed"
            ),
            SedError::SidUnverified { cause, check } => {
                write!(
                    f,
                    "the SID PIN did not verify right after TAKE_OWNERSHIP ({cause}): stopped before the Locking SP was \
                     activated, nothing is locked and no data is at risk; the public SID was not tried again. "
                )?;
                match check {
                    SidCheck::FactoryReported => write!(
                        f,
                        "The drive reports SID == MSID: the SID change never took effect, the drive is in factory state \
                         and was not touched further. This firmware does not keep the SID it acknowledged: do not use it \
                         for Opal"
                    ),
                    SidCheck::FactoryAuthenticated => write!(
                        f,
                        "The drive accepted its MSID: the SID change had not taken effect, the drive was in factory state \
                         (the kernel's only MSID path re-sent the public SID in that session). `sed-status` shows \
                         `factory: true` if it still is; otherwise the public SID is set and `sed-reset` returns it to \
                         factory state. This firmware does not keep the SID it acknowledged: do not use it for Opal"
                    ),
                    SidCheck::Unproven(msid) => {
                        match msid {
                            None => write!(
                                f,
                                "The drive reports SID != MSID, so the MSID was not tried"
                            )?,
                            Some(e) => write!(f, "The one MSID attempt failed too ({e})")?,
                        }
                        write!(
                            f,
                            ": the drive is left as is (Locking SP never activated, data stays readable). The firmware \
                             may have stored a SID it cannot authenticate. After a power cycle one `sed-reset` (public SID) \
                             may still work if the re-authentication failed for a transient reason; otherwise only the \
                             drive's PSID returns it to factory state"
                        )
                    }
                    SidCheck::TryBudget { tries, limit } => write!(
                        f,
                        "The MSID was not tried: SID Tries {tries} of TryLimit {limit} leave no room for another failure. \
                         Power-cycle (resets Tries) and check `sed-status` before anything else"
                    ),
                    SidCheck::NotChecked(e) => write!(
                        f,
                        "Level 0 Discovery failed ({e}), nothing more was sent; check `sed-status` before anything else"
                    ),
                }
            }
            SedError::RolledBack { step, cause } => write!(
                f,
                "provisioning step '{step}' failed ({cause}); the drive was reverted to factory state with the proven SID"
            ),
            SedError::RollbackFailed {
                step,
                cause,
                revert,
            } => write!(
                f,
                "provisioning step '{step}' failed ({cause}) and the rollback revert failed too ({revert}); the drive keeps \
                 the public SID: run `croit-flashstore-tool sed-reset` to return it to factory state"
            ),
            SedError::PartialProvision(state) => write!(
                f,
                "drive is partially provisioned by an interrupted prepare ({state}): run `croit-flashstore-tool sed-reset` \
                 (public SID, no secret needed), then re-run prepare"
            ),
            SedError::LockedOut => write!(f, "drive authority is locked out (TryLimit exhausted)"),
            SedError::Discovery(e) => write!(f, "Level 0 Discovery: {e}"),
            SedError::Protocol(m) => write!(f, "unexpected TCG state: {m}"),
            SedError::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            SedError::Status(code, name) => {
                write!(f, "device returned TCG status 0x{code:02x} ({name})")
            }
        }
    }
}

impl std::error::Error for SedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SedError::Io(e) => Some(e),
            SedError::Discovery(e) => Some(e),
            SedError::SidUnverified { cause, .. } => Some(cause.as_ref()),
            SedError::RolledBack { cause, .. } | SedError::RollbackFailed { cause, .. } => {
                Some(cause.as_ref())
            }
            _ => None,
        }
    }
}

impl From<std::io::Error> for SedError {
    fn from(e: std::io::Error) -> Self {
        SedError::Io(e)
    }
}

impl From<DiscoveryError> for SedError {
    fn from(e: DiscoveryError) -> Self {
        SedError::Discovery(e)
    }
}

/// TCG method status: the supplied authority/PIN was not authorized (maps to [`SedError::AuthFailed`]).
const STATUS_NOT_AUTHORIZED: i32 = 0x01;
/// TCG method status: the SP is busy.
const STATUS_SP_BUSY: i32 = 0x03;
/// TCG method status: invalid parameter.
const STATUS_INVALID_PARAMETER: i32 = 0x0C;
/// TCG method status: the authority is locked out, TryLimit exhausted (maps to [`SedError::LockedOut`]).
const STATUS_AUTHORITY_LOCKED_OUT: i32 = 0x12;
/// TCG method status: generic failure.
const STATUS_FAIL: i32 = 0x3F;

/// Linux errno EACCES (missing `CAP_SYS_ADMIN`); the values are Linux-stable ABI and only ever observed on
/// Linux (the ioctls do not exist elsewhere), but the mapping itself is portable for tests.
const ERRNO_EACCES: i32 = 13;
/// Linux errno ENOTTY (inappropriate ioctl for device).
const ERRNO_ENOTTY: i32 = 25;
/// Linux errno EOPNOTSUPP (no Opal / no `CONFIG_BLK_SED_OPAL`).
const ERRNO_EOPNOTSUPP: i32 = 95;

/// Map the raw `libc::ioctl` return value (and, on `r < 0`, the errno) to a `Result`. The kernel sed-opal
/// ioctls return a positive TCG method status on device-level failure (e.g. `NOT_AUTHORIZED` 0x01,
/// `AUTHORITY_LOCKED_OUT` 0x12, `SP_BUSY` 0x03, `INVALID_PARAMETER` 0x0C, `FAIL` 0x3F) and `-1`/errno only
/// for OS errors. `NOT_AUTHORIZED` -> [`SedError::AuthFailed`], `AUTHORITY_LOCKED_OUT` ->
/// [`SedError::LockedOut`]; every other positive status -> [`SedError::Status`].
pub fn map_ioctl_result(r: i32, errno: i32) -> Result<(), SedError> {
    if r < 0 {
        return Err(match errno {
            ERRNO_EACCES => SedError::AccessDenied,
            ERRNO_ENOTTY | ERRNO_EOPNOTSUPP => SedError::NotSupported,
            _ => SedError::Io(std::io::Error::from_raw_os_error(errno)),
        });
    }
    if r == 0 {
        return Ok(());
    }
    Err(match r {
        STATUS_NOT_AUTHORIZED => SedError::AuthFailed,
        STATUS_AUTHORITY_LOCKED_OUT => SedError::LockedOut,
        code => SedError::Status(code as u8, status_name(code)),
    })
}

/// Map the raw return of `IOC_OPAL_DISCOVERY`, the one sed-opal ioctl whose success value is not 0: the kernel
/// returns the length of the Level 0 Discovery response (Discovery 0 is no method call, so there is no TCG status)
/// and does not write that length back into the argument. Any `r >= 0` is success; `r < 0` maps like
/// [`map_ioctl_result`].
pub fn map_discovery_result(r: i32, errno: i32) -> Result<(), SedError> {
    if r >= 0 {
        Ok(())
    } else {
        map_ioctl_result(r, errno)
    }
}

fn status_name(code: i32) -> &'static str {
    match code {
        STATUS_NOT_AUTHORIZED => "NOT_AUTHORIZED",
        STATUS_SP_BUSY => "SP_BUSY",
        STATUS_INVALID_PARAMETER => "INVALID_PARAMETER",
        STATUS_AUTHORITY_LOCKED_OUT => "AUTHORITY_LOCKED_OUT",
        STATUS_FAIL => "FAIL",
        _ => "unknown TCG status",
    }
}

/// A locking range's read/write lock state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LockState {
    /// Read/write unlocked.
    Rw,
    /// Read unlocked, write locked.
    Ro,
    /// Fully locked.
    Locked,
}

impl LockState {
    /// Whether the range is fully unlocked (read and write).
    pub fn unlocked(self) -> bool {
        self == LockState::Rw
    }

    /// The raw `l_state` value the kernel ioctl uses (`opal_lock_state`): RO/RW/LK.
    pub fn l_state(self) -> u32 {
        match self {
            LockState::Rw => L_STATE_RW,
            LockState::Ro => L_STATE_RO,
            LockState::Locked => L_STATE_LK,
        }
    }

    /// Decode a raw `l_state` value from `IOC_OPAL_GET_LR_STATUS`. Unknown values are a protocol error,
    /// never a silent default.
    pub fn from_l_state(l_state: u32) -> Result<LockState, SedError> {
        match l_state {
            L_STATE_RW => Ok(LockState::Rw),
            L_STATE_RO => Ok(LockState::Ro),
            L_STATE_LK => Ok(LockState::Locked),
            _ => Err(SedError::Protocol("unknown l_state from GET_LR_STATUS")),
        }
    }
}

/// `l_state` value: read unlocked, write locked (uapi `OPAL_RO`).
const L_STATE_RO: u32 = 0x01;
/// `l_state` value: read/write unlocked (uapi `OPAL_RW`).
const L_STATE_RW: u32 = 0x02;
/// `l_state` value: fully locked (uapi `OPAL_LK`).
const L_STATE_LK: u32 = 0x04;

/// One locking range's setup and lock state (`IOC_OPAL_GET_LR_STATUS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LrStatus {
    pub start: u64,
    pub length: u64,
    pub rle: bool,
    pub wle: bool,
    pub state: LockState,
}

impl LrStatus {
    /// Whether the range is read- and write-unlocked.
    pub fn unlocked(self) -> bool {
        self.state.unlocked()
    }
}

/// Controller-level lock/locking/SUM flags (`IOC_OPAL_GET_STATUS`), for list/inspect (spec f).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SedStatus {
    pub supported: bool,
    pub locking_supported: bool,
    pub locking_enabled: bool,
    pub locked: bool,
    pub mbr_enabled: bool,
    pub mbr_done: bool,
    pub sum_supported: bool,
}

/// The `IOC_OPAL_*` ioctls the state machine uses, as methods returning `Result<_, SedError>`.
///
/// Every PIN parameter is a byte string of length 1..32 (our derived PINs are 32 bytes, spec e). All methods
/// take `&mut self` because an ioctl can change the device's security state.
pub trait SedDevice {
    /// `IOC_OPAL_DISCOVERY`: read and parse the Level 0 Discovery feature set.
    fn discovery(&mut self) -> Result<Discovery, SedError>;
    /// `IOC_OPAL_GET_STATUS`: read the controller lock/locking/SUM flags.
    fn get_status(&mut self) -> Result<SedStatus, SedError>;
    /// `IOC_OPAL_TAKE_OWNERSHIP` with `sid`: start from the MSID and set the SID PIN. Fails with
    /// [`SedError::AlreadyOwned`] when the SID is no longer the MSID (no PIN was tried).
    fn take_ownership(&mut self, sid: &[u8]) -> Result<(), SedError>;
    /// `IOC_OPAL_SET_SID_PW`: change the SID PIN under a SID session (`old` authenticates).
    fn set_sid_pw(&mut self, old: &[u8], new: &[u8]) -> Result<(), SedError>;
    /// `IOC_OPAL_ACTIVATE_LSP`: activate the Locking SP under the SID PIN. After this the Admin1 PIN equals
    /// the SID PIN (TCG copies SID -> Admin1 at Activate).
    fn activate_lsp(&mut self, sid: &[u8]) -> Result<(), SedError>;
    /// `IOC_OPAL_SET_PW`: under an Admin1 session (authenticated by `current`), set the Admin1 PIN to `new`.
    fn set_pw(&mut self, current: &[u8], new: &[u8]) -> Result<(), SedError>;
    /// `IOC_OPAL_LR_SETUP` for range `lr` (0 = global range): set read/write-lock-enabled. The global range's
    /// start/length are ignored.
    fn lr_setup(&mut self, lr: u8, rle: bool, wle: bool, admin1: &[u8]) -> Result<(), SedError>;
    /// `IOC_OPAL_LOCK_UNLOCK` for range `lr`: set the read/write lock state under an Admin1 session.
    fn lock_unlock(&mut self, lr: u8, state: LockState, admin1: &[u8]) -> Result<(), SedError>;
    /// `IOC_OPAL_GET_LR_STATUS` for range `lr`: read its start/length/RLE/WLE and lock state.
    fn get_lr_status(&mut self, lr: u8, admin1: &[u8]) -> Result<LrStatus, SedError>;
    /// `IOC_OPAL_REVERT_TPR` with the SID PIN: crypto-erase the TPer and return to the factory (MSID) state.
    fn revert_tpr(&mut self, sid: &[u8]) -> Result<(), SedError>;
    /// `IOC_OPAL_PSID_REVERT_TPR` with the label PSID: last-resort factory revert (spec c.5).
    fn psid_revert_tpr(&mut self, psid: &[u8]) -> Result<(), SedError>;
    /// The SID authority's `Tries`/`TryLimit` (Admin SP C_PIN_SID), read-only, when the device exposes them. The
    /// kernel sed-opal interface has no read path for them (its generic table read runs in the Locking SP as Admin1),
    /// so the Linux backend keeps this default (`None`): callers then rely on sending at most one attempt.
    fn sid_tries(&mut self) -> Result<Option<PinTries>, SedError> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_state_roundtrip_and_unknown_is_protocol_error() {
        assert_eq!(LockState::Rw.l_state(), 0x02);
        assert_eq!(LockState::Ro.l_state(), 0x01);
        assert_eq!(LockState::Locked.l_state(), 0x04);

        assert_eq!(LockState::from_l_state(0x02).unwrap(), LockState::Rw);
        assert_eq!(LockState::from_l_state(0x01).unwrap(), LockState::Ro);
        assert_eq!(LockState::from_l_state(0x04).unwrap(), LockState::Locked);
        // Unknown l_state must be a protocol error, never a silent default to Rw.
        assert!(matches!(
            LockState::from_l_state(0x07),
            Err(SedError::Protocol(_))
        ));
        assert!(matches!(
            LockState::from_l_state(0x00),
            Err(SedError::Protocol(_))
        ));
    }

    #[test]
    fn map_ioctl_result_all_branches() {
        // r == 0 -> Ok.
        assert!(map_ioctl_result(0, 0).is_ok());

        // r < 0 -> errno mapping.
        assert!(matches!(
            map_ioctl_result(-1, ERRNO_EACCES),
            Err(SedError::AccessDenied)
        ));
        assert!(matches!(
            map_ioctl_result(-1, ERRNO_ENOTTY),
            Err(SedError::NotSupported)
        ));
        assert!(matches!(
            map_ioctl_result(-1, ERRNO_EOPNOTSUPP),
            Err(SedError::NotSupported)
        ));
        // EPERM and every other errno fall through to Io, never AuthFailed.
        assert!(matches!(map_ioctl_result(-1, 1), Err(SedError::Io(_))));
        assert!(matches!(map_ioctl_result(-1, 5), Err(SedError::Io(_))));

        // r > 0 -> TCG method status mapping.
        assert!(matches!(
            map_ioctl_result(STATUS_NOT_AUTHORIZED, 0),
            Err(SedError::AuthFailed)
        ));
        assert!(matches!(
            map_ioctl_result(STATUS_AUTHORITY_LOCKED_OUT, 0),
            Err(SedError::LockedOut)
        ));
        assert!(matches!(
            map_ioctl_result(STATUS_SP_BUSY, 0),
            Err(SedError::Status(0x03, "SP_BUSY"))
        ));
        assert!(matches!(
            map_ioctl_result(STATUS_INVALID_PARAMETER, 0),
            Err(SedError::Status(0x0C, "INVALID_PARAMETER"))
        ));
        assert!(matches!(
            map_ioctl_result(STATUS_FAIL, 0),
            Err(SedError::Status(0x3F, "FAIL"))
        ));
        assert!(matches!(
            map_ioctl_result(0x7F, 0),
            Err(SedError::Status(0x7F, "unknown TCG status"))
        ));
    }

    /// Regression: `IOC_OPAL_DISCOVERY` returns the response length (e.g. 0x110) on success. Mapped as a method
    /// status it read as a device failure, so every real-drive discovery (sed-status, prepare, the MSID fallback)
    /// failed.
    #[test]
    fn discovery_success_is_the_response_length() {
        assert!(map_ioctl_result(0x110, 0).is_err(), "not a method status");
        assert!(map_discovery_result(0x110, 0).is_ok());
        assert!(map_discovery_result(0, 0).is_ok());
        assert!(matches!(
            map_discovery_result(-1, ERRNO_ENOTTY),
            Err(SedError::NotSupported)
        ));
        assert!(matches!(
            map_discovery_result(-1, ERRNO_EACCES),
            Err(SedError::AccessDenied)
        ));
        assert!(matches!(map_discovery_result(-1, 5), Err(SedError::Io(_))));
    }
}
