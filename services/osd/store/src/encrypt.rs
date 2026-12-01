// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! At-rest encryption of the store format (adr 0763 point 9): the root secret a caller hands to mkfs and mount, the key
//! derived from it and the mount refusals.
//!
//! The store never keeps a key in clear: the superblock carries the cipher id and the non-secret key id (the derived
//! key's check value), and the caller supplies the root secret ([`RootSecret`]) at mkfs and at mount. Derivation and
//! the cipher itself live in crate `xts` (adr 0763 points 1 and 10); this module only ties them to the format.
//!
//! Key custody (the mon's config-key, the lockbox fetch and the escrow) is adr 0758's and adr 0763 point 10's, not
//! this module's: it takes the decoded secret bytes from whoever fetched them.

use crate::error::{Result, StoreError};
use crate::layout::{CIPHER_AES_256_XTS, FEAT_ENCRYPTED, Superblock};
use xts::Xts256;
use xts::derive::{self, DerivedKey, KEY_CHECK_LEN};
use zeroize::Zeroizing;

/// Root secret of an encrypted store (adr 0763 point 10): the decoded `dmcrypt_key` config-key of the mon, at least
/// [`xts::derive::MIN_ROOT_SECRET`] bytes.
///
/// Wiped when it drops and never printed: `Debug` names only the length. `Clone` exists because a mount config is
/// cloned per shard; every clone wipes its own copy.
#[derive(Clone, Default)]
pub struct RootSecret(Zeroizing<Vec<u8>>);

impl RootSecret {
    /// Take the secret bytes (the decoded key of the mon's config-key).
    pub fn new(bytes: Vec<u8>) -> Self {
        RootSecret(Zeroizing::new(bytes))
    }

    /// The secret bytes, borrowed: the owner wipes them on drop, so never copy them out.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for RootSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RootSecret(<{} bytes>)", self.0.len())
    }
}

/// The name of a `Superblock::cipher` id (`"aes-256-xts"`), `None` for an id this build does not know: the mount
/// refuses such a store (adr 0763 point 9), so no name is invented for it.
pub fn cipher_name(id: u32) -> Option<&'static str> {
    match id {
        CIPHER_AES_256_XTS => Some("aes-256-xts"),
        _ => None,
    }
}

/// The key id as the hex form a refusal and a status line print (the key id is not secret).
pub fn key_id_hex(id: &[u8; KEY_CHECK_LEN]) -> String {
    let mut out = String::with_capacity(2 * KEY_CHECK_LEN);
    for byte in id {
        out.push(char::from_digit(u32::from(byte >> 4), 16).expect("nibble"));
        out.push(char::from_digit(u32::from(byte & 0xf), 16).expect("nibble"));
    }
    out
}

/// The key mkfs formats a store with (adr 0763 point 9): `None` for a plain store, else the key derived from `root`,
/// whose check value the superblock keeps as the key id.
///
/// A root secret below [`xts::derive::MIN_ROOT_SECRET`] is refused before anything is written.
pub fn mkfs_key(root: Option<&RootSecret>) -> Result<Option<DerivedKey>> {
    root.map(|root| {
        derive::derive_key(root.bytes()).map_err(|e| {
            StoreError::Encryption(format!(
                "cannot derive the store key from the root secret ({} bytes): {e}",
                root.bytes().len()
            ))
        })
    })
    .transpose()
}

/// The key a mount of `sb` needs (adr 0763 point 9): `None` for a plain store, else the key whose check value matches
/// the store's key id.
///
/// The refusals, each naming its cause, all run before the mount reads a block of the store's data:
/// - the store is encrypted and no key was given;
/// - the store names a cipher id this build does not know (mount never guesses);
/// - the key's check value differs from the store's key id (another store's key, or the wrong root secret);
/// - a key was given for a store that is not encrypted (an unused key is a caller error, never silently ignored).
pub fn mount_key(sb: &Superblock, root: Option<&RootSecret>) -> Result<Option<DerivedKey>> {
    let encrypted = sb.features & FEAT_ENCRYPTED != 0;
    let Some(root) = root else {
        return if encrypted {
            Err(StoreError::Encryption(format!(
                "the store is encrypted (cipher id {}, key id {}) and no key was given: it cannot be read without its \
                 root secret (adr 0763 point 13)",
                sb.cipher,
                key_id_hex(&sb.key_id)
            )))
        } else {
            Ok(None)
        };
    };
    if !encrypted {
        return Err(StoreError::Encryption(
            "a key was given for a store that is not encrypted (no FEAT_ENCRYPTED): refusing to mount with an unused key"
                .into(),
        ));
    }
    if sb.cipher != CIPHER_AES_256_XTS {
        return Err(StoreError::Encryption(format!(
            "the store names cipher id {} and this build knows only AES-256-XTS (cipher id {CIPHER_AES_256_XTS}): a \
             build with that cipher is needed",
            sb.cipher
        )));
    }
    let key = derive::derive_key(root.bytes()).map_err(|e| {
        StoreError::Encryption(format!(
            "cannot derive the store key from the root secret ({} bytes): {e}",
            root.bytes().len()
        ))
    })?;
    if key.check() != &sb.key_id {
        return Err(StoreError::Encryption(format!(
            "wrong key: the root secret derives key id {} but the store was made with key id {} (another store's key, \
             or the wrong root secret)",
            key.check_hex(),
            key_id_hex(&sb.key_id)
        )));
    }
    Ok(Some(key))
}

/// The cipher of one queue handle from a mount's key (adr 0763 point 1): every queue keeps its own context pool, so
/// every queue gets its own cipher over the same key.
pub fn queue_cipher(key: &DerivedKey) -> Result<Xts256> {
    key.cipher()
        .map_err(|e| StoreError::Encryption(format!("cannot key the store cipher: {e}")))
}
