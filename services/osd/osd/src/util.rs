// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Small shared helpers: hex text on the admin wire (dedup listing, tell commands) and the wall clock.

/// Upper-case hex, two digits per byte (the form the classic admin tools print).
pub(crate) fn hex_upper(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

/// Hex text -> bytes. Pairs are cut on the byte grid: a non-ASCII byte is never valid hex and rejects the whole string
/// (slicing the `str` would panic on a multi-byte character).
pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// Wall clock in ns since the unix epoch (0 before it).
pub(crate) fn wall_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_text_round_trips() {
        let b = [0u8, 0xab, 0xff, 0x10];
        assert_eq!(hex_upper(&b), "00ABFF10");
        assert_eq!(unhex(&hex_upper(&b)), Some(b.to_vec()));
        assert_eq!(unhex(""), Some(Vec::new()));
    }

    /// A multi-byte character at an even byte offset is rejected, not sliced (the old `&s[i..i + 2]` panicked here:
    /// `a€` is 4 bytes and byte 2 is inside the 3-byte `€`).
    #[test]
    fn unhex_rejects_non_ascii_instead_of_panicking() {
        assert_eq!(unhex("a€"), None);
        assert_eq!(unhex("aé"), None, "odd byte length: rejected");
        assert_eq!(unhex("0g"), None, "not hex");
        assert_eq!(unhex("abc"), None, "odd length");
    }
}
