// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! TMAP object codec (spec doc/spec/osd-tmap.md s2-s4): the bare `u32 header_len | header | u32 count |
//! count x (u32 key_len | key | u32 val_len | val)` layout (s2) and the TMAPUP command stream (s3).
//!
//! Pure functions over the object bytes and the client's command stream. Every malformed input is `-EINVAL`, never a
//! panic (s8: the classic aborts are an errno here), and the only buffer written is the caller's output buffer: the
//! fast path streams stored entries and the command stream straight into it, no per-entry copy.

use opwire::errno;

/// [`up_fast`] answer: the stream was applied, or it must be re-run on the slow path (s3.2 step 5b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Up {
    Applied,
    Slow,
}

/// [`put`] answer: write the client's bytes as they are, or the normalised map in the output buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Put {
    Verbatim,
    Normalised,
}

/// Bounded cursor over client bytes: a length prefix or integer that does not fit is `-EINVAL`, never a slice panic.
struct Cur<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Cur<'a> {
    fn new(b: &'a [u8]) -> Self {
        Cur { b, at: 0 }
    }

    fn at_end(&self) -> bool {
        self.at == self.b.len()
    }

    fn remaining(&self) -> usize {
        self.b.len() - self.at
    }

    fn u8(&mut self) -> Result<u8, i32> {
        let v = *self.b.get(self.at).ok_or(-errno::EINVAL)?;
        self.at += 1;
        Ok(v)
    }

    fn u32(&mut self) -> Result<u32, i32> {
        let end = self.at.checked_add(4).ok_or(-errno::EINVAL)?;
        let s = self.b.get(self.at..end).ok_or(-errno::EINVAL)?;
        self.at = end;
        s.try_into()
            .map(u32::from_le_bytes)
            .map_err(|_| -errno::EINVAL)
    }

    /// A `u32`-length-prefixed byte string (a `string` / `bufferlist` field of s2).
    fn bytes(&mut self) -> Result<&'a [u8], i32> {
        let n = self.u32()? as usize;
        let end = self.at.checked_add(n).ok_or(-errno::EINVAL)?;
        let s = self.b.get(self.at..end).ok_or(-errno::EINVAL)?;
        self.at = end;
        Ok(s)
    }
}

/// One decoded `key | value` pair of the object layout.
type Entry<'a> = (&'a [u8], &'a [u8]);

/// The next stored pair, with the offset it starts at (the fast path's tail copy starts there).
#[derive(Clone, Copy)]
struct Pair<'a> {
    key: &'a [u8],
    val: &'a [u8],
    start: usize,
}

fn next_entry<'a>(c: &mut Cur<'a>) -> Result<Option<Pair<'a>>, i32> {
    if c.at_end() {
        return Ok(None);
    }
    let start = c.at;
    let key = c.bytes()?;
    let val = c.bytes()?;
    Ok(Some(Pair { key, val, start }))
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<(), i32> {
    let n = u32::try_from(b.len()).map_err(|_| -errno::EINVAL)?;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn put_pair(out: &mut Vec<u8>, key: &[u8], val: &[u8]) -> Result<(), i32> {
    put_bytes(out, key)?;
    put_bytes(out, val)
}

/// Sort by key and collapse duplicate keys to their last value (s2: the `map<string,bufferlist>` every classic
/// decoder builds, so the slow path and TMAPPUT see one entry per key).
fn canonical(entries: &mut Vec<Entry<'_>>) {
    entries.sort_by(|a, b| a.0.cmp(b.0));
    // stable sort keeps equal keys in input order: overwrite the kept entry, so the last value wins
    let mut kept = 0usize;
    for r in 0..entries.len() {
        let e = entries[r];
        if kept > 0 && entries[kept - 1].0 == e.0 {
            entries[kept - 1] = e;
        } else {
            entries[kept] = e;
            kept += 1;
        }
    }
    entries.truncate(kept);
}

/// Decode `header` plus the map and consume `data` exactly (s2; empty = empty header and no entries). The entries
/// come back sorted by key with duplicates collapsed ([`canonical`]).
fn decode_map(data: &[u8]) -> Result<(&[u8], Vec<Entry<'_>>), i32> {
    if data.is_empty() {
        return Ok((&[], Vec::new()));
    }
    let mut c = Cur::new(data);
    let header = c.bytes()?;
    let count = c.u32()? as usize;
    // every pair needs at least its two length prefixes: a larger count cannot be present
    if count > c.remaining() / 8 {
        return Err(-errno::EINVAL);
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let key = c.bytes()?;
        let val = c.bytes()?;
        entries.push((key, val));
    }
    if !c.at_end() {
        // trailing bytes: the object does not decode exactly (s3.3, s4)
        return Err(-errno::EINVAL);
    }
    canonical(&mut entries);
    Ok((header, entries))
}

/// Encode `header` + the map: sorted by key, one entry per key (s2).
fn encode_map(header: &[u8], entries: &mut Vec<Entry<'_>>, out: &mut Vec<u8>) -> Result<(), i32> {
    canonical(entries);
    let kept = entries.len();
    out.clear();
    put_bytes(out, header)?;
    out.extend_from_slice(
        &u32::try_from(kept)
            .map_err(|_| -errno::EINVAL)?
            .to_le_bytes(),
    );
    for (key, val) in entries.iter() {
        put_pair(out, key, val)?;
    }
    Ok(())
}

/// TMAPUP fast path (s3.2): stream `stored` (the committed object bytes, empty for a missing object) and `cmds` into
/// `out`. [`Up::Slow`] = the stream is not ascending (step 5b) and the caller re-runs all of it on the slow path.
/// An `Err` leaves `out` unspecified: the caller discards it and the object stays as it was.
pub fn up_fast(stored: &[u8], cmds: &[u8], out: &mut Vec<u8>) -> Result<Up, i32> {
    out.clear();
    let mut c = Cur::new(stored);
    let (mut header, mut count) = (&[][..], 0u32);
    if !stored.is_empty() {
        header = c.bytes()?;
        count = c.u32()?;
    }
    let mut s = Cur::new(cmds);
    if cmds.first() == Some(&b'h') {
        s.at = 1;
        header = s.bytes()?;
    }
    put_bytes(out, header)?;
    let count_at = out.len();
    out.extend_from_slice(&[0u8; 4]);
    let mut next = next_entry(&mut c)?;
    let mut last: &[u8] = &[];
    while !s.at_end() {
        let op = s.u8()?;
        let key = s.bytes()?;
        if key < last {
            return Ok(Up::Slow);
        }
        last = key;
        // advance the stored cursor past every entry below this key: they are copied. The first equal entry is dropped
        // (the command replaces or removes it) and stops the advance; further stored entries with the same key stay in
        // the stream (s3.2 step 5c, classic's `while (have_next && !key_exists)`).
        let mut exists = false;
        while let Some(p) = next {
            if p.key > key {
                break;
            }
            if p.key < key {
                put_pair(out, p.key, p.val)?;
                next = next_entry(&mut c)?;
            } else {
                count = count.wrapping_sub(1);
                exists = true;
                next = next_entry(&mut c)?;
                break;
            }
        }
        match op {
            b's' => {
                put_pair(out, key, s.bytes()?)?;
                count = count.wrapping_add(1);
            }
            b'c' => {
                if exists {
                    return Err(-errno::EEXIST);
                }
                put_pair(out, key, s.bytes()?)?;
                count = count.wrapping_add(1);
            }
            b'r' => {
                if !exists {
                    return Err(-errno::ENOENT);
                }
            }
            b'R' => {}
            _ => return Err(-errno::EINVAL),
        }
    }
    // the untouched tail is copied verbatim, from the cursor's current entry on (step 6)
    let tail = next.map_or(c.at, |p| p.start);
    out.extend_from_slice(stored.get(tail..).ok_or(-errno::EINVAL)?);
    out.get_mut(count_at..count_at + 4)
        .ok_or(-errno::EINVAL)?
        .copy_from_slice(&count.to_le_bytes());
    Ok(Up::Applied)
}

/// TMAPUP slow path (s3.3): decode the whole object as a map, apply every command, re-encode it sorted.
pub fn up_slow(stored: &[u8], cmds: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
    let (mut header, mut entries) = decode_map(stored)?;
    let mut s = Cur::new(cmds);
    while !s.at_end() {
        match s.u8()? {
            b'h' => header = s.bytes()?,
            // the decoded map is sorted: one entry per key, so a command finds its key directly
            b's' => {
                let key = s.bytes()?;
                let val = s.bytes()?;
                match entries.binary_search_by(|e| e.0.cmp(key)) {
                    Ok(i) => entries[i].1 = val,
                    Err(i) => entries.insert(i, (key, val)),
                }
            }
            op @ (b'r' | b'R') => {
                let key = s.bytes()?;
                match entries.binary_search_by(|e| e.0.cmp(key)) {
                    Ok(i) => {
                        entries.remove(i);
                    }
                    Err(_) if op == b'r' => return Err(-errno::ENOENT),
                    Err(_) => {}
                }
            }
            _ => return Err(-errno::EINVAL),
        }
    }
    encode_map(header, &mut entries, out)
}

/// TMAPPUT (s4): decode `data` (header, count, `count` pairs) to test the key order only. A sorted input is stored
/// verbatim ([`Put::Verbatim`]); an unsorted one is decoded as a map, normalised into `out` and written from there.
pub fn put(data: &[u8], out: &mut Vec<u8>) -> Result<Put, i32> {
    out.clear();
    let mut c = Cur::new(data);
    let _header = c.bytes()?;
    let count = c.u32()? as usize;
    if count > c.remaining() / 8 {
        return Err(-errno::EINVAL);
    }
    let mut prev: Option<&[u8]> = None;
    let mut sorted = true;
    for _ in 0..count {
        let key = c.bytes()?;
        let _val = c.bytes()?;
        sorted &= prev.is_none_or(|p| key >= p);
        prev = Some(key);
    }
    if sorted {
        return Ok(Put::Verbatim);
    }
    // the normalised form is the map of the whole input: trailing bytes are `-EINVAL` (s4)
    let (header, mut entries) = decode_map(data)?;
    encode_map(header, &mut entries, out)?;
    Ok(Put::Normalised)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let d: Vec<u8> = s
            .bytes()
            .filter(|b| b.is_ascii_hexdigit())
            .map(|b| (b as char).to_digit(16).unwrap() as u8)
            .collect();
        d.as_chunks::<2>()
            .0
            .iter()
            .map(|p| p[0] << 4 | p[1])
            .collect()
    }

    fn up(stored: &str, cmds: &str) -> (i32, Vec<u8>) {
        let (stored, cmds) = (hex(stored), hex(cmds));
        let mut out = Vec::new();
        let r = match up_fast(&stored, &cmds, &mut out) {
            Ok(Up::Applied) => 0,
            Ok(Up::Slow) => up_slow(&stored, &cmds, &mut out).map_or_else(|e| e, |()| 0),
            Err(e) => e,
        };
        (r, out)
    }

    /// The hex vectors of spec osd-tmap.md s11 through both paths (the object of every case starts as `stored`).
    #[test]
    fn spec_vectors() {
        let set = "7304000000696d673100000000";
        let v1 = "000000000100000004000000696d673100000000";
        assert_eq!(up("", set), (0, hex(v1)));
        // V2: remove then set, fast path
        assert_eq!(
            up(
                "000000000100000001000000610100000031",
                "72010000006173010000006200000000"
            ),
            (0, hex("0000000001000000010000006200000000"))
        );
        // V3/V4: create existing / remove absent (an error leaves the object unchanged)
        assert_eq!(
            up("0000000001000000010000006b00000000", "63010000006b00000000").0,
            -errno::EEXIST
        );
        assert_eq!(
            up("0000000001000000010000006b00000000", "72010000007a").0,
            -errno::ENOENT
        );
        // V5: descending command keys -> the map path
        assert_eq!(
            up(
                "0100000048020000000100000061010000003101000000630100000033",
                "73010000006301000000397301000000620100000032"
            ),
            (
                0,
                hex(
                    "010000004803000000010000006101000000310100000062010000003201000000630100000039"
                )
            )
        );
        // V6/V7: header only
        assert_eq!(
            up("0200000048310100000001000000610100000031", "68020000004832"),
            (0, hex("0200000048320100000001000000610100000031"))
        );
        assert_eq!(up("", "6800000000"), (0, hex("0000000000000000")));
        // V8: create on a missing key
        assert_eq!(
            up("", "63010000006100000000"),
            (0, hex("0000000001000000010000006100000000"))
        );
        // V9: sloppy remove rewrites the object unchanged
        assert_eq!(
            up("0000000001000000010000006b00000000", "52010000007a"),
            (0, hex("0000000001000000010000006b00000000"))
        );
        // V11: duplicate set stays on the fast path and duplicates the entry
        assert_eq!(
            up(
                "000000000100000001000000610100000031",
                "73010000006101000000787301000000610100000079"
            ),
            (
                0,
                hex("00000000020000000100000061010000007801000000610100000079")
            )
        );
        // V12-V14: truncated key, unknown command, h not first
        assert_eq!(up("", "7304000000696d67").0, -errno::EINVAL);
        assert_eq!(up("", "780100000061").0, -errno::EINVAL);
        assert_eq!(
            up("", "7301000000410000000068020000004832").0,
            -errno::EINVAL
        );
    }

    #[test]
    fn slow_path_collapses_duplicates_and_honours_h_anywhere() {
        // the fast path's duplicate `s` (V11) collapses to one entry with the last value on the map path
        let (r, out) = up(
            "000000000100000001000000610100000031",
            "73010000007a0000000073010000006101000000787301000000610100000079",
        );
        assert_eq!(r, 0);
        assert_eq!(
            out,
            hex("000000000200000001000000610100000079010000007a00000000")
        );
        // `h` in the middle is honoured once the stream falls back to the slow path
        let (r, out) = up("", "73010000007a0000000068020000004832");
        assert_eq!(r, 0);
        assert_eq!(out, hex("02000000483201000000010000007a00000000"));
        // `c` exists only on the fast path
        let (r, _) = up("", "73010000007a0000000063010000006100000000");
        assert_eq!(r, -errno::EINVAL);
        // a stored object with duplicate keys (the fast path's output) decodes as a map: `r` removes the key
        let (r, out) = up(
            "00000000020000000100000061010000007801000000610100000079",
            "73010000007a00000000720100000061",
        );
        assert_eq!(r, 0);
        assert_eq!(out, hex("0000000001000000010000007a00000000"));
    }

    #[test]
    fn malformed_objects_are_einval() {
        for stored in [
            "0100",                                 // header length does not fit
            "00000000",                             // count missing
            "00000000010000000100000061",           // value missing
            "0000000001000000010000006100000000ff", // trailing byte
        ] {
            let (stored, cmds) = (hex(stored), hex("73010000007a00000000"));
            let mut out = Vec::new();
            let r = match up_fast(&stored, &cmds, &mut out) {
                Ok(Up::Applied) => 0,
                Ok(Up::Slow) => up_slow(&stored, &cmds, &mut out).map_or_else(|e| e, |()| 0),
                Err(e) => e,
            };
            assert_eq!(r, -errno::EINVAL, "stored {stored:02x?}");
        }
    }

    #[test]
    fn put_normalises_only_unsorted_input() {
        let v1 = "000000000100000004000000696d673100000000";
        let mut out = Vec::new();
        assert_eq!(put(&hex(v1), &mut out), Ok(Put::Verbatim));
        assert!(out.is_empty());
        // unsorted -> sorted map
        assert_eq!(
            put(
                &hex("00000000020000000100000062010000003201000000610100000031"),
                &mut out
            ),
            Ok(Put::Normalised)
        );
        assert_eq!(
            out,
            hex("00000000020000000100000061010000003101000000620100000032")
        );
        // equal keys are sorted, not unsorted
        assert_eq!(
            put(
                &hex("00000000020000000100000061010000003201000000610100000031"),
                &mut out
            ),
            Ok(Put::Verbatim)
        );
        // trailing bytes stay verbatim when the input is sorted, and are EINVAL when it is not
        assert_eq!(
            put(&hex("0000000001000000010000006100000000ff"), &mut out),
            Ok(Put::Verbatim)
        );
        assert_eq!(
            put(
                &hex("0000000002000000010000006200000000010000006100000000ff"),
                &mut out
            ),
            Err(-errno::EINVAL)
        );
        // duplicate keys in an unsorted input collapse, the last value wins
        assert_eq!(
            put(
                &hex(
                    "0000000003000000010000006201000000320100000062010000003101000000610100000039"
                ),
                &mut out
            ),
            Ok(Put::Normalised)
        );
        assert_eq!(
            out,
            hex("00000000020000000100000061010000003901000000620100000031")
        );
        // a truncated input and an empty one
        assert_eq!(put(&hex("0000000005000000"), &mut out), Err(-errno::EINVAL));
        assert_eq!(put(&[], &mut out), Err(-errno::EINVAL));
    }
}
