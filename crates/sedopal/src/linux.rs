// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The real [`SedDevice`] backend: an opened device node driven through the [`crate::ioctl`] `IOC_OPAL_*`
//! ioctls. Linux only. The process needs `CAP_SYS_ADMIN` (spec b). The node must be an active NVMe namespace block
//! device (`/dev/nvmeXnY`): Linux routes the sed ioctls only through the namespace block-device ioctl handler, and the
//! controller char device (`/dev/nvmeX`) answers `ENOTTY`.

use crate::device::{
    LockState, LrStatus, SedDevice, SedError, SedStatus, map_discovery_result, map_ioctl_result,
};
use crate::discovery::Discovery;
use crate::ioctl::{
    IOC_OPAL_ACTIVATE_LSP, IOC_OPAL_DISCOVERY, IOC_OPAL_GET_LR_STATUS, IOC_OPAL_GET_STATUS,
    IOC_OPAL_LOCK_UNLOCK, IOC_OPAL_LR_SETUP, IOC_OPAL_PSID_REVERT_TPR, IOC_OPAL_REVERT_TPR,
    IOC_OPAL_SET_PW, IOC_OPAL_SET_SID_PW, IOC_OPAL_TAKE_OWNERSHIP, OPAL_ADMIN1, OPAL_FL_LOCKED,
    OPAL_FL_LOCKING_ENABLED, OPAL_FL_LOCKING_SUPPORTED, OPAL_FL_MBR_DONE, OPAL_FL_MBR_ENABLED,
    OPAL_FL_SUM_SUPPORTED, OPAL_FL_SUPPORTED, OPAL_INCLUDED, OPAL_KEY_MAX, OpalDiscovery, OpalKey,
    OpalLockUnlock, OpalLrAct, OpalLrStatus, OpalNewPw, OpalSessionInfo, OpalStatus,
    OpalUserLrSetup, Wipe,
};
use std::fs::OpenOptions;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Capacity of the `IOC_OPAL_DISCOVERY` buffer (the Level 0 Discovery response is far smaller).
const DISCOVERY_BUF_LEN: usize = 2048;
/// `BLKGETSIZE64` (Linux `fs/block_dev.c` uapi): the block device's payload in bytes as a `u64` out-parameter.
const BLKGETSIZE64: libc::c_ulong = 0x8008_1272;
/// `BLKSSZGET`: the block device's logical block size as a `libc::c_int` out-parameter.
const BLKSSZGET: libc::c_ulong = 0x1268;

/// A namespace block device's geometry: its payload and its logical block size, from the block layer (the controller is
/// not asked, so the values are exactly what a read through this node must respect).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    pub bytes: u64,
    pub lba: u32,
}

/// A sed-opal device backed by an opened device node fd.
#[derive(Debug)]
pub struct LinuxDevice {
    fd: OwnedFd,
}

impl LinuxDevice {
    /// Open a device node read-only (ioctls need no data access). The path must be an NVMe namespace block device
    /// (`/dev/nvmeXnY`); the controller char device does not accept the sed ioctls (`ENOTTY`).
    pub fn open(path: &Path) -> Result<Self, SedError> {
        let file = OpenOptions::new().read(true).open(path)?;
        Ok(Self { fd: file.into() })
    }

    /// Open a device node read-only as the exclusive claim the OSD holds (adr 0103: one process owns the controller):
    /// `O_EXCL` is refused with `EBUSY` while another process holds the node (a running OSD or another tool). The
    /// descriptor is the claim, so the caller keeps it for every ioctl of the operation. No retry: a held claim is
    /// reported at once, never waited for.
    pub fn open_exclusive(path: &Path) -> Result<Self, SedError> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_EXCL)
            .open(path)?;
        Ok(Self { fd: file.into() })
    }

    /// Issue one ioctl, wipe the argument struct, and return the raw `(return value, errno)`.
    fn raw_ioctl<T: Wipe>(&self, req: u64, arg: &mut T) -> (i32, i32) {
        let r = unsafe { libc::ioctl(self.fd.as_raw_fd(), req as libc::c_ulong, &mut *arg) };
        let errno = if r < 0 {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        } else {
            0
        };
        arg.wipe();
        (r, errno)
    }

    /// The namespace's geometry ([`BLKGETSIZE64`], [`BLKSSZGET`]): what a caller that reads the namespace's bytes through
    /// this claim must respect (the largest read, the alignment and the device end).
    pub fn geometry(&self) -> std::io::Result<Geometry> {
        let mut bytes: u64 = 0;
        let mut lba: libc::c_int = 0;
        // SAFETY: both ioctls write their out-parameter into the sized local below.
        let r1 = unsafe { libc::ioctl(self.fd.as_raw_fd(), BLKGETSIZE64, &mut bytes) };
        let r2 = unsafe { libc::ioctl(self.fd.as_raw_fd(), BLKSSZGET, &mut lba) };
        if r1 < 0 || r2 < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Geometry {
            bytes,
            lba: u32::try_from(lba).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "negative block size")
            })?,
        })
    }

    /// Read `len` bytes at `offset` from the same descriptor the claim holds (a plain `pread`, no ioctl, no second
    /// open): the byte view of the namespace a caller that must inspect the drive's content owns while it holds the
    /// `O_EXCL` claim (the `prepare --sed-opal` erase guard).
    pub fn read_at(&self, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
        let mut buf = vec![0u8; len];
        let mut done = 0usize;
        while done < len {
            // SAFETY: pread into the still-unread tail of our own buffer.
            let n = unsafe {
                libc::pread(
                    self.fd.as_raw_fd(),
                    buf[done..].as_mut_ptr().cast(),
                    len - done,
                    (offset + done as u64) as libc::off_t,
                )
            };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("short read at byte {offset} ({done} of {len} bytes)"),
                ));
            }
            done += n as usize;
        }
        Ok(buf)
    }

    fn ioctl<T: Wipe>(&self, req: u64, arg: &mut T) -> Result<(), SedError> {
        let (r, errno) = self.raw_ioctl(req, arg);
        map_ioctl_result(r, errno)
    }
}

fn key(pin: &[u8]) -> Result<OpalKey, SedError> {
    if pin.len() > OPAL_KEY_MAX {
        return Err(SedError::InvalidArgument("PIN longer than 256 bytes"));
    }
    let mut k = OpalKey {
        key_len: pin.len() as u8,
        key_type: OPAL_INCLUDED,
        ..OpalKey::default()
    };
    k.key[..pin.len()].copy_from_slice(pin);
    Ok(k)
}

fn session(who: u32, pin: &[u8]) -> Result<OpalSessionInfo, SedError> {
    Ok(OpalSessionInfo {
        sum: 0,
        who,
        key: key(pin)?,
    })
}

impl SedDevice for LinuxDevice {
    fn discovery(&mut self) -> Result<Discovery, SedError> {
        let mut buf = [0u8; DISCOVERY_BUF_LEN];
        let mut d = OpalDiscovery {
            data: buf.as_mut_ptr() as u64,
            size: DISCOVERY_BUF_LEN as u64,
        };
        // Success returns the response length, not 0, and `d.size` is not written back: parse the whole
        // zero-initialised buffer (the parser bounds itself by the header's declared length).
        let (r, errno) = self.raw_ioctl(IOC_OPAL_DISCOVERY, &mut d);
        map_discovery_result(r, errno)?;
        Discovery::parse(&buf).map_err(SedError::from)
    }

    fn get_status(&mut self) -> Result<SedStatus, SedError> {
        let mut s = OpalStatus::default();
        self.ioctl(IOC_OPAL_GET_STATUS, &mut s)?;
        Ok(SedStatus {
            supported: s.flags & OPAL_FL_SUPPORTED != 0,
            locking_supported: s.flags & OPAL_FL_LOCKING_SUPPORTED != 0,
            locking_enabled: s.flags & OPAL_FL_LOCKING_ENABLED != 0,
            locked: s.flags & OPAL_FL_LOCKED != 0,
            mbr_enabled: s.flags & OPAL_FL_MBR_ENABLED != 0,
            mbr_done: s.flags & OPAL_FL_MBR_DONE != 0,
            sum_supported: s.flags & OPAL_FL_SUM_SUPPORTED != 0,
        })
    }

    fn take_ownership(&mut self, sid: &[u8]) -> Result<(), SedError> {
        let mut k = key(sid)?;
        match self.ioctl(IOC_OPAL_TAKE_OWNERSHIP, &mut k) {
            Ok(()) => Ok(()),
            // Only NOT_AUTHORIZED (the SID is no longer the MSID) means "already owned"; every other
            // error (EIO, SP_BUSY, ...) propagates unchanged.
            Err(SedError::AuthFailed) => Err(SedError::AlreadyOwned),
            Err(e) => Err(e),
        }
    }

    fn set_sid_pw(&mut self, old: &[u8], new: &[u8]) -> Result<(), SedError> {
        let mut pw = OpalNewPw {
            session: session(OPAL_ADMIN1, old)?,
            new_user_pw: session(OPAL_ADMIN1, new)?,
        };
        self.ioctl(IOC_OPAL_SET_SID_PW, &mut pw)
    }

    fn activate_lsp(&mut self, sid: &[u8]) -> Result<(), SedError> {
        let mut act = OpalLrAct {
            key: key(sid)?,
            ..OpalLrAct::default()
        };
        self.ioctl(IOC_OPAL_ACTIVATE_LSP, &mut act)
    }

    fn set_pw(&mut self, current: &[u8], new: &[u8]) -> Result<(), SedError> {
        let mut pw = OpalNewPw {
            session: session(OPAL_ADMIN1, current)?,
            new_user_pw: session(OPAL_ADMIN1, new)?,
        };
        self.ioctl(IOC_OPAL_SET_PW, &mut pw)
    }

    fn lr_setup(&mut self, lr: u8, rle: bool, wle: bool, admin1: &[u8]) -> Result<(), SedError> {
        let mut si = session(OPAL_ADMIN1, admin1)?;
        si.key.lr = lr;
        let mut s = OpalUserLrSetup {
            rle: u32::from(rle),
            wle: u32::from(wle),
            session: si,
            ..OpalUserLrSetup::default()
        };
        self.ioctl(IOC_OPAL_LR_SETUP, &mut s)
    }

    fn lock_unlock(&mut self, lr: u8, state: LockState, admin1: &[u8]) -> Result<(), SedError> {
        let mut si = session(OPAL_ADMIN1, admin1)?;
        si.key.lr = lr;
        let mut lu = OpalLockUnlock {
            session: si,
            l_state: state.l_state(),
            ..OpalLockUnlock::default()
        };
        self.ioctl(IOC_OPAL_LOCK_UNLOCK, &mut lu)
    }

    fn get_lr_status(&mut self, lr: u8, admin1: &[u8]) -> Result<LrStatus, SedError> {
        let mut si = session(OPAL_ADMIN1, admin1)?;
        si.key.lr = lr;
        let mut s = OpalLrStatus {
            session: si,
            ..OpalLrStatus::default()
        };
        self.ioctl(IOC_OPAL_GET_LR_STATUS, &mut s)?;
        Ok(LrStatus {
            start: s.range_start,
            length: s.range_length,
            rle: s.rle != 0,
            wle: s.wle != 0,
            state: LockState::from_l_state(s.l_state)?,
        })
    }

    fn revert_tpr(&mut self, sid: &[u8]) -> Result<(), SedError> {
        let mut k = key(sid)?;
        self.ioctl(IOC_OPAL_REVERT_TPR, &mut k)
    }

    fn psid_revert_tpr(&mut self, psid: &[u8]) -> Result<(), SedError> {
        let mut k = key(psid)?;
        self.ioctl(IOC_OPAL_PSID_REVERT_TPR, &mut k)
    }
}
