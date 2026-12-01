// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The Linux kernel `sed-opal` ioctl ABI (the public uapi header), transcribed as
//! `#[repr(C)]` structs with compile-time size asserts and ioctl numbers computed with the standard
//! `_IOW`/`_IOR` encoding. Linux only: the structs and numbers describe the kernel ABI and are not needed
//! (or valid) on other OSes; the rest of the crate stays portable.

use core::mem::size_of;

/// `key[]` capacity in [`OpalKey`].
pub const OPAL_KEY_MAX: usize = 256;
/// Maximum number of non-global locking ranges in [`OpalLrAct`].
pub const OPAL_MAX_LRS: usize = 9;

/// `key_type` value: the PIN is supplied inline in `key[]`.
pub const OPAL_INCLUDED: u8 = 0;
/// `who` value: the Locking SP admin authority.
pub const OPAL_ADMIN1: u32 = 0;

/// `opal_status.flags` bits (see [`OpalStatus`]).
pub const OPAL_FL_SUPPORTED: u32 = 0x0000_0001;
pub const OPAL_FL_LOCKING_SUPPORTED: u32 = 0x0000_0002;
pub const OPAL_FL_LOCKING_ENABLED: u32 = 0x0000_0004;
pub const OPAL_FL_LOCKED: u32 = 0x0000_0008;
pub const OPAL_FL_MBR_ENABLED: u32 = 0x0000_0010;
pub const OPAL_FL_MBR_DONE: u32 = 0x0000_0020;
pub const OPAL_FL_SUM_SUPPORTED: u32 = 0x0000_0040;

/// A key (PIN) plus the locking range it addresses (`lr`); `key_type == OPAL_INCLUDED` means the key is in
/// `key[]`. `key_len` is the number of valid bytes (<= 255).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpalKey {
    pub lr: u8,
    pub key_len: u8,
    pub key_type: u8,
    pub align: [u8; 5],
    pub key: [u8; OPAL_KEY_MAX],
}

impl Default for OpalKey {
    fn default() -> Self {
        Self {
            lr: 0,
            key_len: 0,
            key_type: 0,
            align: [0; 5],
            key: [0; OPAL_KEY_MAX],
        }
    }
}

/// An authenticated session: `who` selects the authority (`OPAL_ADMIN1` for our use), `key` the PIN.
/// `sum != 0` selects a Single-User-Mode session (unused in the first cut).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpalSessionInfo {
    pub sum: u32,
    pub who: u32,
    pub key: OpalKey,
}

/// Activate the Locking SP; if `sum`, `lr[0..num_lrs]` is the Single-User-Mode selection list.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpalLrAct {
    pub key: OpalKey,
    pub sum: u32,
    pub num_lrs: u8,
    pub lr: [u8; OPAL_MAX_LRS],
    pub align: [u8; 2],
}

/// Set a locking range's start/length (non-global only) and read/write-lock-enabled; `session.lr == 0`
/// addresses the global range (start/length ignored, whole device).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpalUserLrSetup {
    pub range_start: u64,
    pub range_length: u64,
    pub rle: u32,
    pub wle: u32,
    pub session: OpalSessionInfo,
}

/// The result of `IOC_OPAL_GET_LR_STATUS`: a range's start/length/RLS/WLE and current `l_state`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpalLrStatus {
    pub session: OpalSessionInfo,
    pub range_start: u64,
    pub range_length: u64,
    pub rle: u32,
    pub wle: u32,
    pub l_state: u32,
    pub align: [u8; 4],
}

/// Set a range's lock state (`l_state` is a [`crate::LockState`]) under `session`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpalLockUnlock {
    pub session: OpalSessionInfo,
    pub l_state: u32,
    pub flags: u16,
    pub align: [u8; 2],
}

/// Change a PIN: `session` authenticates, `new_user_pw` names the target user and its new PIN.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpalNewPw {
    pub session: OpalSessionInfo,
    pub new_user_pw: OpalSessionInfo,
}

/// Controller lock/locking/SUM flags returned by `IOC_OPAL_GET_STATUS`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpalStatus {
    pub flags: u32,
    pub reserved: u32,
}

/// `IOC_OPAL_DISCOVERY`: `data` is a user-space buffer, `size` its length in/out (actual bytes on return).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpalDiscovery {
    pub data: u64,
    pub size: u64,
}

// Compile-time layout asserts: these must match the uapi structs exactly or the ioctl numbers below are
// wrong and the kernel would read/write the wrong byte ranges.
const _: () = assert!(size_of::<OpalKey>() == 264);
const _: () = assert!(size_of::<OpalSessionInfo>() == 272);
const _: () = assert!(size_of::<OpalLrAct>() == 280);
const _: () = assert!(size_of::<OpalUserLrSetup>() == 296);
const _: () = assert!(size_of::<OpalLrStatus>() == 304);
const _: () = assert!(size_of::<OpalLockUnlock>() == 280);
const _: () = assert!(size_of::<OpalNewPw>() == 544);
const _: () = assert!(size_of::<OpalStatus>() == 8);
const _: () = assert!(size_of::<OpalDiscovery>() == 16);

// Standard Linux _IOC encoding (asm-generic/ioctl.h).
const IOC_NRBITS: u64 = 8;
const IOC_TYPEBITS: u64 = 8;
const IOC_SIZEBITS: u64 = 14;
const IOC_NRSHIFT: u64 = 0;
const IOC_TYPESHIFT: u64 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u64 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u64 = IOC_SIZESHIFT + IOC_SIZEBITS;
const IOC_WRITE: u64 = 1;
const IOC_READ: u64 = 2;

const fn ioc(dir: u64, ty: u64, nr: u64, size: u64) -> u64 {
    (dir << IOC_DIRSHIFT) | (ty << IOC_TYPESHIFT) | (nr << IOC_NRSHIFT) | (size << IOC_SIZESHIFT)
}
const fn iow(ty: u64, nr: u64, size: u64) -> u64 {
    ioc(IOC_WRITE, ty, nr, size)
}
const fn ior(ty: u64, nr: u64, size: u64) -> u64 {
    ioc(IOC_READ, ty, nr, size)
}

/// The `sed-opal` ioctl type byte (`'p'`).
pub const OPAL_TYPE: u64 = b'p' as u64;

/// Exactly the ioctls the state machine uses (spec b). Numbers are derived from the struct sizes above.
pub const IOC_OPAL_TAKE_OWNERSHIP: u64 = iow(OPAL_TYPE, 222, size_of::<OpalKey>() as u64);
pub const IOC_OPAL_SET_SID_PW: u64 = iow(OPAL_TYPE, 241, size_of::<OpalNewPw>() as u64);
pub const IOC_OPAL_ACTIVATE_LSP: u64 = iow(OPAL_TYPE, 223, size_of::<OpalLrAct>() as u64);
pub const IOC_OPAL_SET_PW: u64 = iow(OPAL_TYPE, 224, size_of::<OpalNewPw>() as u64);
pub const IOC_OPAL_LR_SETUP: u64 = iow(OPAL_TYPE, 227, size_of::<OpalUserLrSetup>() as u64);
pub const IOC_OPAL_LOCK_UNLOCK: u64 = iow(OPAL_TYPE, 221, size_of::<OpalLockUnlock>() as u64);
pub const IOC_OPAL_GET_LR_STATUS: u64 = iow(OPAL_TYPE, 237, size_of::<OpalLrStatus>() as u64);
pub const IOC_OPAL_REVERT_TPR: u64 = iow(OPAL_TYPE, 226, size_of::<OpalKey>() as u64);
pub const IOC_OPAL_PSID_REVERT_TPR: u64 = iow(OPAL_TYPE, 232, size_of::<OpalKey>() as u64);
pub const IOC_OPAL_GET_STATUS: u64 = ior(OPAL_TYPE, 236, size_of::<OpalStatus>() as u64);
pub const IOC_OPAL_DISCOVERY: u64 = iow(OPAL_TYPE, 239, size_of::<OpalDiscovery>() as u64);

impl core::fmt::Debug for OpalKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print PIN material.
        f.debug_struct("OpalKey")
            .field("lr", &self.lr)
            .field("key_len", &self.key_len)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Overwrite every PIN a kernel argument struct carries. Called after each ioctl so no PIN stays in the
/// caller's stack copy longer than the call (best effort: the compiler may have made other copies).
pub trait Wipe {
    /// Zero the PIN bytes (and their length) in place; other fields are untouched.
    fn wipe(&mut self);
}

impl Wipe for OpalKey {
    fn wipe(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
        self.key_len = 0;
    }
}

impl Wipe for OpalSessionInfo {
    fn wipe(&mut self) {
        self.key.wipe();
    }
}

impl Wipe for OpalLrAct {
    fn wipe(&mut self) {
        self.key.wipe();
    }
}

impl Wipe for OpalUserLrSetup {
    fn wipe(&mut self) {
        self.session.wipe();
    }
}

impl Wipe for OpalLrStatus {
    fn wipe(&mut self) {
        self.session.wipe();
    }
}

impl Wipe for OpalLockUnlock {
    fn wipe(&mut self) {
        self.session.wipe();
    }
}

impl Wipe for OpalNewPw {
    fn wipe(&mut self) {
        self.session.wipe();
        self.new_user_pw.wipe();
    }
}

impl Wipe for OpalStatus {
    fn wipe(&mut self) {}
}

impl Wipe for OpalDiscovery {
    fn wipe(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independently computed from the Linux `_IOW('p', N, size)` / `_IOR('p', N, size)` encoding; a mismatch
    // here means either a struct size assert failed or the _IOC derivation drifted from the uapi header.
    #[test]
    fn ioctl_numbers_match_linux_encoding() {
        assert_eq!(IOC_OPAL_TAKE_OWNERSHIP, 0x4108_70de);
        assert_eq!(IOC_OPAL_SET_SID_PW, 0x4220_70f1);
        assert_eq!(IOC_OPAL_ACTIVATE_LSP, 0x4118_70df);
        assert_eq!(IOC_OPAL_SET_PW, 0x4220_70e0);
        assert_eq!(IOC_OPAL_LR_SETUP, 0x4128_70e3);
        assert_eq!(IOC_OPAL_LOCK_UNLOCK, 0x4118_70dd);
        assert_eq!(IOC_OPAL_GET_LR_STATUS, 0x4130_70ed);
        assert_eq!(IOC_OPAL_REVERT_TPR, 0x4108_70e2);
        assert_eq!(IOC_OPAL_PSID_REVERT_TPR, 0x4108_70e8);
        assert_eq!(IOC_OPAL_GET_STATUS, 0x8008_70ec);
        assert_eq!(IOC_OPAL_DISCOVERY, 0x4010_70ef);
    }
}
