// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Lowercase hex encoding for the digests, keys and generated ids this crate writes into LUKS
//! headers, object names and journal keys. Encoding only: nothing in the crate parses hex back.
use std::fmt::Write;

/// The lowercase hex text of `bytes`: one byte becomes two digits.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::encode;

    /// Every byte value becomes two lowercase digits, in order.
    #[test]
    fn encode_uses_lowercase_and_two_digits_per_byte() {
        assert_eq!(encode(&[]), "");
        assert_eq!(encode(&[0x00]), "00");
        assert_eq!(encode(&[0x0f, 0x10, 0xab, 0xff]), "0f10abff");
        let all: Vec<u8> = (0..=255u8).collect();
        let text = encode(&all);
        assert_eq!(text.len(), 512);
        assert!(
            text.bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert_eq!(&text[496..], "f8f9fafbfcfdfeff");
    }
}
