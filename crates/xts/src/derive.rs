// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! HKDF-SHA256 key derivation for the store's at-rest encryption (adr 0763 point 10).
//!
//! One root secret yields every value the store's XTS layer needs: the 64-byte AES-256-XTS key and a
//! non-secret check value that the superblock keeps as the key id. Both come from the same root secret
//! through HKDF-SHA256 (RFC 5869) with a domain prefix and a label, so no derived value can coincide
//! with a value another feature derives from the same secret.
//!
//! The root secret is the mon's `dm-crypt/osd/<uuid>/luks` config-key: base64 of 128 random bytes,
//! written by `osd new` and fetched back at start (adr 0758 point 3). Its custody, escrow and the
//! read-back proof are adr 0758's; this module only turns the decoded bytes into the store's key.
//!
//! # Construction
//!
//! ```text
//! info    = DOMAIN_PREFIX || label || counter          (counter: u32 little-endian, 4 bytes)
//! prk     = HKDF-Extract-SHA256(salt = "", ikm = root)
//! material = HKDF-Expand-SHA256(prk, info, 64)
//! key     = material[0..64]                            (key1 = 0..32, key2 = 32..64)
//! check   = HKDF-Expand-SHA256(prk, info, 16)          (label `xts-key-check`, same counter)
//! ```
//!
//! The salt is empty: RFC 5869 section 3.1 states that a salt is not needed when the input keying
//! material is uniformly random, and the mon's root secret is 128 random bytes.
//!
//! `DOMAIN_PREFIX` is `croit-flashstore-osd xts `; adr/0758's Opal layer derives its Admin1 PIN and
//! key check under `croit-flashstore-osd opal ` (`crates/sedopal`), so an XTS value can never equal
//! an Opal PIN or check value even though both features share one root secret.
//!
//! # The counter
//!
//! XTS requires two independent 32-byte key halves; equal halves degrade it to a single-key
//! construction and AWS-LC refuses to key such a context. If a derivation ever produced equal halves,
//! [`derive_key`] derives again with the next counter (the counter is part of `info`, so every counter
//! is an independent derivation) instead of failing a mount on a 2^-256 event. The counter is
//! deterministic and part of the derived value: [`derive_key_at`] reproduces exactly one counter, and
//! [`DerivedKey::check`] is derived at the same counter as the key, so a stored key id always names the
//! key that was in use.
//!
//! # Memory hygiene
//!
//! The raw HKDF output and the key itself live in [`Zeroizing`] buffers and are wiped on drop; the
//! check value is not secret by design. [`DerivedKey`]'s `Debug` prints the counter and the check value
//! and never the key.

use crate::{Error, Xts256, constant_time_eq};
use aws_lc_rs::hkdf;
use core::fmt;
use zeroize::Zeroizing;

/// Domain prefix of every value this module derives (adr 0763 point 10). The Opal layer of adr/0758 uses
/// `croit-flashstore-osd opal `, so the two features' values are separated by construction.
pub const DOMAIN_PREFIX: &[u8] = b"croit-flashstore-osd xts ";

/// Label of the 64-byte AES-256-XTS key (adr 0763 point 10).
pub const LABEL_KEY: &[u8] = b"xts-key";

/// Label of the non-secret key check value that the superblock stores as the key id (adr 0763 points 9
/// and 10).
pub const LABEL_KEY_CHECK: &[u8] = b"xts-key-check";

/// Shortest accepted root secret, in bytes. The mon's root secret is 128 bytes (adr 0758 point 3); 32
/// bytes (256 bits) is the floor below which the derived key could not claim full HKDF input strength.
pub const MIN_ROOT_SECRET: usize = 32;

/// Length of the derived XTS key: two independent AES-256 keys, `key1 || key2`.
pub const KEY_LEN: usize = 64;

/// Length of the key check value in bytes: 128 bits, enough that two distinct keys never share a key id
/// by accident, short enough to sit in a superblock field.
pub const KEY_CHECK_LEN: usize = 16;

/// Longest label this module accepts. The labels are constants, so the bound is checked at compile time.
const LABEL_MAX: usize = 16;

/// Longest `info` this module builds: prefix, label and the 4-byte counter.
const INFO_MAX: usize = DOMAIN_PREFIX.len() + LABEL_MAX + 4;

const _: () = assert!(LABEL_KEY.len() <= LABEL_MAX);
const _: () = assert!(LABEL_KEY_CHECK.len() <= LABEL_MAX);

/// The store's XTS key, its key id and the counter both were derived at (adr 0763 point 10).
///
/// Wiped on drop. `Debug` prints the counter and the (non-secret) check value, never the key.
pub struct DerivedKey {
    /// The 64-byte XTS key, `key1 || key2`. Wiped when the value drops.
    key: Zeroizing<[u8; KEY_LEN]>,
    /// The non-secret check value derived at the same counter as the key.
    check: [u8; KEY_CHECK_LEN],
    /// The counter of the derivation (part of the HKDF `info`).
    counter: u32,
}

impl DerivedKey {
    /// The 64-byte XTS key, `key1 || key2`.
    ///
    /// Borrowed, not copied: the owner is wiped on drop. Prefer [`DerivedKey::cipher`] where only the
    /// keyed cipher is needed.
    pub fn key(&self) -> &[u8; KEY_LEN] {
        &self.key
    }

    /// The non-secret check value: the key id the superblock persists (adr 0763 point 9).
    pub fn check(&self) -> &[u8; KEY_CHECK_LEN] {
        &self.check
    }

    /// The check value as lowercase hex, the form a superblock field, a marker or a log line carries.
    pub fn check_hex(&self) -> String {
        let mut out = String::with_capacity(2 * KEY_CHECK_LEN);
        for byte in self.check {
            out.push(char::from_digit(u32::from(byte >> 4), 16).expect("nibble"));
            out.push(char::from_digit(u32::from(byte & 0xf), 16).expect("nibble"));
        }
        out
    }

    /// The derivation counter of this key (part of the HKDF `info`).
    pub fn counter(&self) -> u32 {
        self.counter
    }

    /// Key an AES-256-XTS cipher with this key.
    ///
    /// [`derive_key`] guarantees that the halves differ, so this only fails for a value from
    /// [`derive_key_at`] whose halves happen to collide (a 2^-256 event that AWS-LC refuses).
    pub fn cipher(&self) -> Result<Xts256, Error> {
        Xts256::new(&self.key)
    }
}

impl fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DerivedKey")
            .field("counter", &self.counter)
            .field("check", &self.check_hex())
            .finish_non_exhaustive()
    }
}

/// Derive the store's XTS key and key id from the root secret (adr 0763 point 10).
///
/// `root` is the decoded `dmcrypt_key`, at least [`MIN_ROOT_SECRET`] bytes; a shorter value is refused
/// with [`Error::RootSecretTooShort`]. The derivation starts at counter 0 and moves to the next counter
/// only if the two key halves are equal, so the result is deterministic for a given root secret.
pub fn derive_key(root: &[u8]) -> Result<DerivedKey, Error> {
    derive_until(root, |key| !constant_time_eq(&key[..32], &key[32..]))
}

/// Derive the key and key id at exactly `counter` (the primitive [`derive_key`] loops over).
///
/// The result is deterministic in `root` and `counter` and does not check the key halves: a mount that
/// must reproduce the key behind a stored key id derives at the recorded counter, and a value whose
/// halves collide is refused by [`DerivedKey::cipher`].
pub fn derive_key_at(root: &[u8], counter: u32) -> Result<DerivedKey, Error> {
    let key = expand(root, LABEL_KEY, counter)?;
    let check = expand(root, LABEL_KEY_CHECK, counter)?;
    Ok(DerivedKey {
        key,
        check: check[..KEY_CHECK_LEN]
            .try_into()
            .expect("expanded to KEY_CHECK_LEN bytes"),
        counter,
    })
}

/// Derive until `unique` accepts the 64-byte key, moving to the next counter otherwise.
///
/// Production passes the XTS requirement (the halves differ); the loop is a parameter so a test can
/// exercise the counter step without waiting for a 2^-256 key collision.
fn derive_until(
    root: &[u8],
    mut unique: impl FnMut(&[u8; KEY_LEN]) -> bool,
) -> Result<DerivedKey, Error> {
    let mut counter = 0u32;
    loop {
        let derived = derive_key_at(root, counter)?;
        if unique(derived.key()) {
            return Ok(derived);
        }
        counter = counter.checked_add(1).ok_or(Error::Derivation)?;
    }
}

/// One HKDF-SHA256 expansion of `label` at `counter`, [`KEY_LEN`] bytes in a [`Zeroizing`] buffer.
fn expand(root: &[u8], label: &[u8], counter: u32) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    if root.len() < MIN_ROOT_SECRET {
        return Err(Error::RootSecretTooShort(root.len()));
    }
    let (info, info_len) = info(label, counter);
    // Empty salt: RFC 5869 section 3.1, the root secret is uniformly random (adr 0758 point 3).
    let prk = hkdf::Salt::none(hkdf::HKDF_SHA256).extract(root);
    let mut material = Zeroizing::new([0u8; KEY_LEN]);
    prk.expand(&[&info[..info_len]], Len(KEY_LEN))
        .map_err(|_| Error::Derivation)?
        .fill(&mut material[..])
        .map_err(|_| Error::Derivation)?;
    Ok(material)
}

/// HKDF `info` of one derivation: the domain prefix, the label and the little-endian counter.
fn info(label: &[u8], counter: u32) -> ([u8; INFO_MAX], usize) {
    debug_assert!(label.len() <= LABEL_MAX);
    let mut buf = [0u8; INFO_MAX];
    let label_at = DOMAIN_PREFIX.len();
    let counter_at = label_at + label.len();
    buf[..label_at].copy_from_slice(DOMAIN_PREFIX);
    buf[label_at..counter_at].copy_from_slice(label);
    buf[counter_at..counter_at + 4].copy_from_slice(&counter.to_le_bytes());
    (buf, counter_at + 4)
}

/// [`hkdf::KeyType`] for a byte length, which AWS-LC's own key types (cipher and HMAC algorithms) do
/// not cover: an XTS key is 64 bytes, longer than any single algorithm key.
struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Root secret of the unit tests: 128 bytes, the mon's length.
    fn root() -> Vec<u8> {
        (0..128u8).collect()
    }

    /// The counter step is exercised by forcing `unique` to reject the first derivation: the result must
    /// be exactly [`derive_key_at`] at counter 1, with the check value of that counter.
    #[test]
    fn duplicate_halves_rederive_with_the_next_counter() {
        let mut seen = 0u32;
        let rederived = derive_until(&root(), |_| {
            seen += 1;
            seen > 1
        })
        .unwrap();
        assert_eq!(rederived.counter(), 1);
        let expected = derive_key_at(&root(), 1).unwrap();
        assert_eq!(rederived.key(), expected.key());
        assert_eq!(rederived.check(), expected.check());
        assert_ne!(rederived.key(), derive_key_at(&root(), 0).unwrap().key());
        assert_ne!(
            rederived.check(),
            derive_key_at(&root(), 0).unwrap().check()
        );
    }

    /// A root secret shorter than the floor is refused with its length; the floor itself is accepted.
    #[test]
    fn short_root_secret_is_rejected() {
        for len in [0usize, 1, 31] {
            assert_eq!(
                derive_key(&vec![7u8; len]).err(),
                Some(Error::RootSecretTooShort(len)),
                "root secret of {len} bytes"
            );
        }
        assert!(derive_key(&[7u8; MIN_ROOT_SECRET]).is_ok());
    }

    /// The `info` of a derivation is the prefix, the label and the 4-byte counter, in that order.
    #[test]
    fn info_layout() {
        let (buf, len) = info(LABEL_KEY, 0x0102_0304);
        assert_eq!(len, DOMAIN_PREFIX.len() + LABEL_KEY.len() + 4);
        assert_eq!(&buf[..DOMAIN_PREFIX.len()], DOMAIN_PREFIX);
        assert_eq!(
            &buf[DOMAIN_PREFIX.len()..DOMAIN_PREFIX.len() + LABEL_KEY.len()],
            LABEL_KEY
        );
        assert_eq!(&buf[len - 4..len], &[4, 3, 2, 1]);
    }
}
