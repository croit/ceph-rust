// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! IEEE 1619-2007 Annex B known-answer vectors for [`xts::Xts`] with a 32-byte key, i.e. the
//! AES-128-XTS path that AWS-LC's XTS cipher does not cover and the crate's RustCrypto reference
//! serves.
//!
//! Vector 1 and 2 are the standard's 32-byte data units with 32 bytes of key material (AES-128-XTS);
//! vector 2 carries a non-zero data unit sequence number, so it pins the little-endian tweak. The
//! 512-byte-unit vectors of XTS-AES-256 are in `vectors.rs`.

/// Decode a lowercase hex string.
fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => panic!("not a lowercase hex digit"),
            };
            (digit(pair[0]) << 4) | digit(pair[1])
        })
        .collect()
}

/// IEEE 1619-2007 Annex B vectors 1 and 2: `(key, tweak, plaintext, ciphertext)`.
const VECTORS: [(&str, u128, &str, &str); 2] = [
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        0,
        "0000000000000000000000000000000000000000000000000000000000000000",
        "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e",
    ),
    (
        "1111111111111111111111111111111122222222222222222222222222222222",
        0x33_3333_3333,
        "4444444444444444444444444444444444444444444444444444444444444444",
        "c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0",
    ),
];

/// XTS-AES-128 encrypts and decrypts the standard's vectors.
#[test]
fn ieee_1619_xts_aes_128_vectors() {
    for (key, tweak, plaintext, ciphertext) in VECTORS {
        let key = unhex(key);
        let plaintext = unhex(plaintext);
        let ciphertext = unhex(ciphertext);
        let xts = xts::Xts::new(&key).unwrap();

        let mut unit = plaintext.clone();
        xts.encrypt_sector(&mut unit, tweak).unwrap();
        assert_eq!(unit, ciphertext, "encrypt, tweak {tweak:#034x}");

        xts.decrypt_sector(&mut unit, tweak).unwrap();
        assert_eq!(unit, plaintext, "decrypt, tweak {tweak:#034x}");
    }
}
