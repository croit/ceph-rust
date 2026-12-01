// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Derivation tests for [`xts::derive`]: HKDF-SHA256 vectors against an independent RFC 5869
//! implementation (RustCrypto `hmac` + `sha2`), a pinned known-answer vector, the ciphertext an
//! independent XTS reference produced for the derived key, tweak uniqueness and separation from
//! adr/0758's Opal derivation.

use hmac::{Hmac, Mac, digest::KeyInit};
use sha2::{Digest, Sha256};
use xts::Error;
use xts::derive::{
    DOMAIN_PREFIX, KEY_CHECK_LEN, KEY_LEN, LABEL_KEY, LABEL_KEY_CHECK, MIN_ROOT_SECRET, derive_key,
    derive_key_at,
};

/// HMAC-SHA256 over the concatenation of `parts`.
fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// RFC 5869 HKDF-SHA256 with no salt (a zero-filled salt of the digest length) and the given `info`.
fn reference_hkdf(ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let prk = hmac(&[0u8; 32], &[ikm]);
    let mut okm = Vec::with_capacity(len);
    let mut block: Vec<u8> = Vec::new();
    for counter in 1..=u8::try_from(len.div_ceil(32)).expect("short output") {
        let next = hmac(&prk, &[&block, info, &[counter]]).to_vec();
        okm.extend_from_slice(&next);
        block = next;
    }
    okm.truncate(len);
    okm
}

/// The HKDF `info` of one derivation, as [`xts::derive`] builds it.
fn info(label: &[u8], counter: u32) -> Vec<u8> {
    let mut info = DOMAIN_PREFIX.to_vec();
    info.extend_from_slice(label);
    info.extend_from_slice(&counter.to_le_bytes());
    info
}

/// Root secret of the vectors: the 128 bytes `0..128` (the mon's `dmcrypt_key` length, adr 0758 point 3).
fn root() -> Vec<u8> {
    (0..128u8).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every derivation equals the independent RFC 5869 reference, for several root lengths and counters.
#[test]
fn derivation_matches_rfc_5869_reference() {
    for len in [MIN_ROOT_SECRET, 64, 128, 200] {
        let root: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
            .collect();
        for counter in [0u32, 1, 2, 0xffff_ffff] {
            let derived = derive_key_at(&root, counter).unwrap();
            assert_eq!(derived.counter(), counter);
            assert_eq!(
                derived.key()[..],
                reference_hkdf(&root, &info(LABEL_KEY, counter), KEY_LEN)[..],
                "key, root {len} bytes, counter {counter}"
            );
            assert_eq!(
                derived.check()[..],
                reference_hkdf(&root, &info(LABEL_KEY_CHECK, counter), KEY_CHECK_LEN)[..],
                "check value, root {len} bytes, counter {counter}"
            );
        }
    }
}

/// Pinned known-answer vector of the store's derivation for the root secret `0..128`, counter 0. The
/// reference HKDF implementation above re-computes both values in the same test, so the pin proves that
/// the derivation never changes silently and that the reference agrees with it.
#[test]
fn derivation_vector() {
    // HKDF-SHA256(salt = "", ikm = bytes 0..128, info = "croit-flashstore-osd xts " || "xts-key" || 0u32)
    const KEY_HEX: &str = "5890116ae26633ee7ed03002dc6f896adf7bcfbabdbffaebe2bbea70941309225b4aad2e6823de8bba2e4e6a159b7ff167874526771f8767c495ec102ade0786";
    // HKDF-SHA256(..., info = "croit-flashstore-osd xts " || "xts-key-check" || 0u32), first 16 bytes.
    const CHECK_HEX: &str = "7a9fa33b9907619f31925df02479ade2";

    let derived = derive_key(&root()).unwrap();
    assert_eq!(derived.counter(), 0);
    assert_eq!(hex(derived.key()), KEY_HEX);
    assert_eq!(hex(derived.check()), CHECK_HEX);
    assert_eq!(
        reference_hkdf(&root(), &info(LABEL_KEY, 0), KEY_LEN),
        derived.key()[..],
        "the pinned vector must be the RFC 5869 reference's output"
    );
    assert_eq!(
        reference_hkdf(&root(), &info(LABEL_KEY_CHECK, 0), KEY_CHECK_LEN),
        derived.check()[..]
    );
}

/// SHA-256 of the ciphertext the derived key must produce, per `(sector size, sector count)`.
///
/// The values were produced with the independent RustCrypto `xts-mode` 0.6.0 + `aes` 0.9.3 reference
/// for this derived key (root secret `0..128`, first sector 9) before this crate dropped those
/// dev-dependencies, so the derived key is pinned against a second implementation.
const REFERENCE_CIPHERTEXT: &[((usize, usize), &str)] = &[
    (
        (512, 1),
        "3d668c0c7f3672f66ddf2accb1a13a2e6847bf761a0dc957b9fce1e183303436",
    ),
    (
        (512, 3),
        "a67745ebbb978f9d59a8abf84b249001cc5c4e272e6abf160b9e0cc615301e20",
    ),
    (
        (512, 8),
        "3ea0766954358269af957e0e8f6c7c44f6dbda8dbf766510363a5e59adc22a42",
    ),
    (
        (4096, 1),
        "029b45bc2c7e0fefd5bdfe993acd65b7e698c0fbf28ef518b227e266cdd8b02a",
    ),
    (
        (4096, 3),
        "af97d864bf136c9e0ba8a903fc8b0edd6cd538761d711818e06a60737555a18c",
    ),
    (
        (4096, 8),
        "5b293d1b2ce3092d72544b6c338fc5c5f57af1ad7b25dd51c9ff74f85f0317ea",
    ),
];

/// The derived key encrypts the reference ciphertext in both accepted data unit sizes and
/// round-trips through [`Xts256`].
#[test]
fn derived_key_matches_reference_cipher() {
    let cipher = derive_key(&root()).unwrap().cipher().unwrap();
    for &((sector_size, sectors), expected) in REFERENCE_CIPHERTEXT {
        let mut plaintext = vec![0u8; sector_size * sectors];
        for (index, byte) in plaintext.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(29).wrapping_add(3);
        }
        let mut buf = plaintext.clone();
        let first = 9u64;

        cipher
            .encrypt_sectors(&mut buf, sector_size, first)
            .unwrap();
        assert_eq!(
            hex(&Sha256::digest(&buf)),
            expected,
            "{sector_size}-byte sectors x{sectors}"
        );
        cipher
            .decrypt_sectors(&mut buf, sector_size, first)
            .unwrap();
        assert_eq!(buf, plaintext);
    }
}

/// Every data unit has its own tweak (equal plaintext at different units differs) and the cipher is
/// deterministic at one tweak (adr 0763 point 7).
#[test]
fn tweaks_are_unique_per_unit_and_deterministic() {
    let cipher = derive_key(&root()).unwrap().cipher().unwrap();
    let plaintext = [0x42u8; 4096];
    let mut ciphertexts = Vec::new();
    for unit in 0..16u64 {
        let mut buf = plaintext;
        cipher.encrypt_sectors(&mut buf, 4096, unit).unwrap();
        ciphertexts.push(buf);
    }
    for (a, first) in ciphertexts.iter().enumerate() {
        for second in &ciphertexts[a + 1..] {
            assert_ne!(first, second, "units must not share a tweak");
        }
    }
    let mut again = plaintext;
    cipher.encrypt_sectors(&mut again, 4096, 3).unwrap();
    assert_eq!(again, ciphertexts[3], "the cipher is deterministic");
}

/// The XTS derivation and adr/0758's Opal derivation share one root secret and must never produce the
/// same value: different domain prefixes, labels and construction.
#[test]
fn xts_and_opal_values_are_separated() {
    /// Domain prefix of adr/0758 (`crates/sedopal/src/pins.rs`).
    const OPAL_PREFIX: &[u8] = b"croit-flashstore-osd opal ";
    /// adr/0758's published Admin1 PIN vector for the root secret `0..128`.
    const OPAL_ADMIN1: &str = "22fe3a0b231aac92f5a6b1a9617b3209ae6c625b4f4ec4b47edeed9326ab48d5";
    /// adr/0758's published key check vector for the root secret `0..128`.
    const OPAL_KEY_CHECK: &str = "2f687c12d40dafee56d344fab0ebcf63";

    assert_ne!(DOMAIN_PREFIX, OPAL_PREFIX, "the domains must differ");

    // adr/0758's construction: SHA-256(prefix || label || 0x00 || root). Reproducing its published
    // vectors here proves this test compares against the real Opal derivation, not a guess.
    let opal = |label: &[u8]| {
        let mut hasher = Sha256::new();
        hasher.update(OPAL_PREFIX);
        hasher.update(label);
        hasher.update([0x00]);
        hasher.update(root());
        hasher.finalize()
    };
    let opal_admin1 = opal(b"admin1");
    assert_eq!(hex(&opal_admin1), OPAL_ADMIN1);
    let opal_check = opal(b"key-check");
    assert_eq!(hex(&opal_check[..KEY_CHECK_LEN]), OPAL_KEY_CHECK);

    let derived = derive_key(&root()).unwrap();
    assert_ne!(derived.check()[..], opal_check[..KEY_CHECK_LEN]);
    for half in derived.key().as_chunks::<32>().0 {
        assert_ne!(half, &opal_admin1[..], "no key half is the Opal PIN");
    }
    // No 16-byte window of the key equals the Opal key check either.
    for window in derived.key().windows(KEY_CHECK_LEN) {
        assert_ne!(window, &opal_check[..KEY_CHECK_LEN]);
    }
    // And the same HKDF construction under the Opal prefix is a different value, not just a different
    // hash function: the prefix is part of `info`.
    let mut opal_info = OPAL_PREFIX.to_vec();
    opal_info.extend_from_slice(LABEL_KEY);
    opal_info.extend_from_slice(&0u32.to_le_bytes());
    assert_ne!(
        reference_hkdf(&root(), &opal_info, KEY_LEN)[..],
        derived.key()[..]
    );
}

/// A root secret below the floor is a typed error carrying its length; the floor is accepted.
#[test]
fn bad_length_root_secret_is_rejected() {
    for len in [0usize, 1, 16, MIN_ROOT_SECRET - 1] {
        assert!(
            matches!(
                derive_key(&vec![0xa5; len]),
                Err(Error::RootSecretTooShort(n)) if n == len
            ),
            "root secret of {len} bytes"
        );
        assert!(matches!(
            derive_key_at(&vec![0xa5; len], 3),
            Err(Error::RootSecretTooShort(n)) if n == len
        ));
    }
    assert!(derive_key(&[0xa5; MIN_ROOT_SECRET]).is_ok());
    assert!(!Error::RootSecretTooShort(7).to_string().contains("a5a5"));
}

/// The derivation never returns equal key halves, which XTS would refuse.
#[test]
fn derived_halves_differ() {
    for seed in 0..32u8 {
        let root: Vec<u8> = (0..128u8).map(|i| i.wrapping_mul(seed | 1)).collect();
        let derived = derive_key(&root).unwrap();
        assert_ne!(&derived.key()[..32], &derived.key()[32..]);
        assert!(derived.cipher().is_ok());
    }
}

/// `Debug` prints the counter and the non-secret check value, never the key.
#[test]
fn debug_hides_the_key() {
    let derived = derive_key(&root()).unwrap();
    let text = format!("{derived:?}");
    assert!(text.contains("DerivedKey"));
    assert!(text.contains(&derived.check_hex()));
    assert!(!text.contains(&hex(derived.key())));
    assert!(!text.contains(&hex(&derived.key()[..8])));
}
