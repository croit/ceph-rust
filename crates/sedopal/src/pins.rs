// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! PIN derivation (spec e).
//!
//! The root secret is the mon-stored `dmcrypt_key`: base64 of 128 cryptographically random bytes
//! (the format ceph-volume uses for its dm-crypt key, spec a.2). Only the Admin1 PIN (data access) derives
//! from it; the SID PIN is the fixed public constant [`crate::state::SID_RESET_PIN`] (never-bricked rule,
//! spec c) and is not derived here.
//!
//! Construction (spec e's concrete example): `PIN = SHA-256("croit-flashstore-osd opal " || "admin1" ||
//! 0x00 || master)`, `master` = the 128 decoded bytes. The 32-byte PIN fits the TCG 1..32-byte limit and
//! carries the full digest strength. (Open question O-P1: some drives only accept <= 16-byte PINs; phase B
//! confirms the PM1733 accepts 32-byte PINs.)

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The ASCII domain-label prefix of the derived Admin1 PIN (spec e).
const DOMAIN: &[u8] = b"croit-flashstore-osd opal ";

/// Length of the decoded master secret (`dmcrypt_key`), in bytes.
pub const MASTER_LEN: usize = 128;
/// Length of a derived PIN, in bytes (fits the TCG 1..32 limit, full digest strength).
pub const PIN_LEN: usize = 32;

/// A PIN derivation failure.
#[derive(Debug)]
pub enum PinError {
    /// The `dmcrypt_key` is not valid base64 (no detail: a decode error would name an offending key byte).
    Base64,
    /// The decoded master is not [`MASTER_LEN`] bytes (the value is the decoded length).
    BadLength(usize),
}

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PinError::Base64 => f.write_str("dmcrypt_key is not valid base64"),
            PinError::BadLength(n) => {
                write!(f, "dmcrypt_key decodes to {n} bytes, expected {MASTER_LEN}")
            }
        }
    }
}

impl std::error::Error for PinError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PinError::Base64 => None,
            PinError::BadLength(_) => None,
        }
    }
}

/// The derived Admin1 PIN. The SID PIN is the public [`crate::state::SID_RESET_PIN`], not derived
/// (never-bricked rule, spec c). Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Pins {
    pub admin1: [u8; PIN_LEN],
}

impl fmt::Debug for Pins {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print PIN material.
        f.write_str("Pins { admin1: [REDACTED] }")
    }
}

/// Derive the Admin1 PIN from the mon-stored `dmcrypt_key` (spec e). The key is never used raw: it is
/// base64-decoded to a 128-byte master and only fed to the domain-labelled SHA-256. The SID PIN is NOT
/// derived here: it is the public [`crate::state::SID_RESET_PIN`].
pub fn derive_pins(dmcrypt_key: &str) -> Result<Pins, PinError> {
    let master = Zeroizing::new(
        STANDARD
            .decode(dmcrypt_key.as_bytes())
            .map_err(|_| PinError::Base64)?,
    );
    if master.len() != MASTER_LEN {
        return Err(PinError::BadLength(master.len()));
    }
    Ok(Pins {
        admin1: pin(DOMAIN, b"admin1", &master),
    })
}

/// Length of the [`key_check`] value in bytes (hex-encoded: twice as many characters).
pub const KEY_CHECK_LEN: usize = 16;

/// A non-secret check value of a `dmcrypt_key`: the hex of the first 16 bytes of `SHA-256("croit-flashstore-osd opal "
/// || "key-check" || 0x00 || master)`. A different domain label than the Admin1 PIN, so it reveals nothing about the PIN
/// (one-way, 1024-bit master). Stored next to the OSD (pending/marker) and in escrow files so the tool can tell "same
/// key" from "different key" without a drive authentication: the write-then-verify read-back before the drive is
/// touched, the "never a second key" rule on re-runs, and the pre-check before unlock / key-check / import (spec e).
pub fn key_check(dmcrypt_key: &str) -> Result<String, PinError> {
    let master = Zeroizing::new(
        STANDARD
            .decode(dmcrypt_key.as_bytes())
            .map_err(|_| PinError::Base64)?,
    );
    if master.len() != MASTER_LEN {
        return Err(PinError::BadLength(master.len()));
    }
    let digest = Zeroizing::new(pin(DOMAIN, b"key-check", &master));
    Ok(digest[..KEY_CHECK_LEN]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn pin(domain: &[u8], label: &[u8], master: &[u8]) -> [u8; PIN_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(label);
    hasher.update([0x00]);
    hasher.update(master);
    let digest = hasher.finalize();
    let mut out = [0u8; PIN_LEN];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // master = bytes 0..127 (128 bytes). The base64 text is a 172-char string ending in one `=` (spec a.2).
    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8=";

    #[test]
    fn derives_expected_pins() {
        let pins = derive_pins(KEY).unwrap();
        // Independently computed with SHA-256("croit-flashstore-osd opal admin1\0" || bytes 0..127).
        let expect_admin1 = hex("22fe3a0b231aac92f5a6b1a9617b3209ae6c625b4f4ec4b47edeed9326ab48d5");
        assert_eq!(pins.admin1, expect_admin1);
    }

    #[test]
    fn key_check_vector() {
        // Independently computed: first 16 bytes of SHA-256("croit-flashstore-osd opal key-check\0" || bytes 0..127).
        assert_eq!(key_check(KEY).unwrap(), "2f687c12d40dafee56d344fab0ebcf63");
        assert!(matches!(key_check("not base64!!!"), Err(PinError::Base64)));
    }

    #[test]
    fn rejects_master_that_is_not_128_bytes() {
        // Same leading bytes but 127 bytes total -> one base64 char shorter.
        let short = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fg==";
        assert!(matches!(derive_pins(short), Err(PinError::BadLength(127))));
        assert!(matches!(
            derive_pins("not base64!!!"),
            Err(PinError::Base64)
        ));
    }

    fn hex(s: &str) -> [u8; PIN_LEN] {
        let mut out = [0u8; PIN_LEN];
        for i in 0..PIN_LEN {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }
}
