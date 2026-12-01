// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! msgr2 on-wire compression (spec `doc/spec/msgr2-compression.md`): method ids, the per-segment container of each
//! algorithm, and the sender-side option set (`ms_osd_compress_mode`, `ms_osd_compress_min_size`,
//! `ms_osd_compression_algorithm`, `ms_compress_secure`).
//!
//! One segment payload is exactly one algorithm stream (spec 4.3): no length prefix, no framing header, no padding.
//! The receiver derives the plaintext length from the stream and bounds it (spec 4.4). Compression and decompression
//! never allocate a payload copy beyond the destination buffer, and never panic on peer bytes: every codec error is a
//! frame error, which faults the connection.

use crate::Error;
use std::io::{Read, Write};

/// Method id NONE: "no compression", never a negotiated compression method (spec 3).
pub const METHOD_NONE: u32 = 0;
/// Method id SNAPPY (raw snappy block).
pub const METHOD_SNAPPY: u32 = 1;
/// Method id ZLIB (zlib stream).
pub const METHOD_ZLIB: u32 = 2;
/// Method id ZSTD (zstd frame).
pub const METHOD_ZSTD: u32 = 3;
/// Method id LZ4 (lz4 frame).
pub const METHOD_LZ4: u32 = 4;
/// Method id BROTLI: not implemented, never offered, never negotiated (spec 3).
pub const METHOD_BROTLI: u32 = 5;

/// zstd level of the messenger. Local policy, not on the wire: any valid zstd frame decodes (spec 4.3).
const ZSTD_LEVEL: i32 = 1;

/// A compression algorithm of the msgr2 method-id space (spec 3). BROTLI has no variant: it is not implemented.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    /// Raw snappy block.
    Snappy,
    /// zlib stream (RFC 1950).
    Zlib,
    /// zstd frame.
    Zstd,
    /// lz4 frame.
    Lz4,
}

impl Method {
    /// Wire method id.
    pub fn id(self) -> u32 {
        match self {
            Self::Snappy => METHOD_SNAPPY,
            Self::Zlib => METHOD_ZLIB,
            Self::Zstd => METHOD_ZSTD,
            Self::Lz4 => METHOD_LZ4,
        }
    }

    /// Implemented method of a wire id (`None` for NONE, BROTLI and unknown ids).
    pub fn from_id(id: u32) -> Option<Self> {
        match id {
            METHOD_SNAPPY => Some(Self::Snappy),
            METHOD_ZLIB => Some(Self::Zlib),
            METHOD_ZSTD => Some(Self::Zstd),
            METHOD_LZ4 => Some(Self::Lz4),
            _ => None,
        }
    }

    /// `ms_osd_compression_algorithm` name of the method.
    pub fn name(self) -> &'static str {
        match self {
            Self::Snappy => "snappy",
            Self::Zlib => "zlib",
            Self::Zstd => "zstd",
            Self::Lz4 => "lz4",
        }
    }

    /// Method of an `ms_osd_compression_algorithm` name (stock names).
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "snappy" => Some(Self::Snappy),
            "zlib" => Some(Self::Zlib),
            "zstd" => Some(Self::Zstd),
            "lz4" => Some(Self::Lz4),
            _ => None,
        }
    }
}

/// `ms_osd_compress_mode` (spec 2): `none` (default) never offers compression, `force` compresses every frame at or
/// above `ms_osd_compress_min_size`, unconditionally (no ratio check, a segment that grows is still compressed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// Compression off.
    #[default]
    None,
    /// Compress whenever the peer accepts it.
    Force,
}

impl Mode {
    /// Mode of the stock option value; `None` for anything but `force` (stock: `none`).
    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "force" => Self::Force,
            _ => Self::None,
        }
    }

    /// Stock option value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Force => "force",
        }
    }
}

/// Sender-side option set of one connection (spec 2), read when the connection is created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// `ms_osd_compress_mode`.
    pub mode: Mode,
    /// `ms_osd_compress_min_size`: a frame whose non-empty segments sum below it goes raw (spec 4.2).
    pub min_size: usize,
    /// `ms_osd_compression_algorithm`: preference order, implemented methods only.
    pub algorithms: Vec<Method>,
    /// `ms_compress_secure`: allow compression on a SECURE-mode connection (spec 3.4).
    pub secure: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            mode: Mode::None,
            min_size: 1024,
            algorithms: vec![Method::Snappy],
            secure: false,
        }
    }
}

impl Options {
    /// Parse `ms_osd_compression_algorithm` (stock's delimiters: space, tab, comma, semicolon, equals; order =
    /// preference). Returns the implemented methods (duplicates dropped) and one warning per name that is unknown or
    /// not implemented.
    pub fn parse_algorithms(list: &str) -> (Vec<Method>, Vec<String>) {
        let mut methods = Vec::new();
        let mut warnings = Vec::new();
        for name in list.split([',', ';', '=', ' ', '\t']) {
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            match Method::from_name(name) {
                Some(m) if !methods.contains(&m) => methods.push(m),
                Some(_) => {}
                None if name == "brotli" => warnings.push(format!(
                    "ms_osd_compression_algorithm: '{name}' is not implemented; ignored"
                )),
                None => warnings.push(format!(
                    "ms_osd_compression_algorithm: unknown algorithm '{name}'; ignored"
                )),
            }
        }
        (methods, warnings)
    }

    /// The client's request payload (spec 3.2): `(is_compress, preferred_methods)`. `secure_conn` = the connection mode
    /// AUTH_DONE fixed.
    pub fn request(&self, secure_conn: bool) -> (bool, Vec<u32>) {
        // `ms_compress_secure` gates only a SECURE-mode connection (spec 3.4)
        let ask =
            self.mode != Mode::None && (!secure_conn || self.secure) && !self.algorithms.is_empty();
        let methods = if ask {
            self.algorithms.iter().map(|m| m.id()).collect()
        } else {
            Vec::new()
        };
        (ask, methods)
    }

    /// The server's answer (spec 3.3): first client-preferred implemented method wins; `(false, 0)` when either side is
    /// off, on a secure connection without `ms_compress_secure`, or when nothing is in common.
    pub fn answer(&self, requested: bool, preferred: &[u32], secure_conn: bool) -> (bool, u32) {
        if !requested || self.mode == Mode::None || (secure_conn && !self.secure) {
            return (false, METHOD_NONE);
        }
        match preferred
            .iter()
            .filter_map(|&id| Method::from_id(id))
            .find(|m| self.algorithms.contains(m))
        {
            Some(m) => (true, m.id()),
            None => (false, METHOD_NONE),
        }
    }
}

/// Send-side decision of one connection (spec 3.4): the negotiated method and the frame size threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Compress {
    /// Negotiated method, used for both directions of the connection.
    pub method: Method,
    /// `ms_osd_compress_min_size`: a frame whose non-empty segments sum below it goes raw (spec 4.2).
    pub min_size: usize,
}

/// Reusable per-direction codec state: the zstd contexts are the expensive ones and live as long as the connection.
#[derive(Default)]
pub struct Codec {
    zstd_compress: Option<Box<zstd::bulk::Compressor<'static>>>,
    zstd_decompress: Option<Box<zstd::bulk::Decompressor<'static>>>,
}

impl core::fmt::Debug for Codec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Codec")
    }
}

impl Codec {
    /// Compress one segment payload with `method`, appending the algorithm stream to `out`. On error `out` is unchanged.
    pub fn compress(&mut self, method: Method, src: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        let at = out.len();
        let r = match method {
            Method::Snappy => {
                let bound = snap::raw::max_compress_len(src.len());
                if bound == 0 {
                    return Err(Error::CompressionFailed);
                }
                out.resize(at + bound, 0);
                match snap::raw::Encoder::new().compress(src, &mut out[at..]) {
                    Ok(n) => {
                        out.truncate(at + n);
                        Ok(())
                    }
                    Err(_) => Err(Error::CompressionFailed),
                }
            }
            Method::Zlib => {
                // Stock container (capture 2026-11-13, spec 4.3): one 0x00 byte, then a raw deflate stream
                // (RFC 1951) - no zlib header, no adler32. Anything else is not decodable by a classic peer.
                out.push(0);
                let mut e =
                    flate2::write::DeflateEncoder::new(&mut *out, flate2::Compression::fast());
                e.write_all(src)
                    .and_then(|()| e.finish().map(|_| ()))
                    .map_err(|_| Error::CompressionFailed)
            }
            Method::Zstd => {
                // Stock container (capture 2026-11-13, spec 4.3): u32 LE plaintext length, then exactly one zstd frame.
                let declared = u32::try_from(src.len()).map_err(|_| Error::CompressionFailed)?;
                if self.zstd_compress.is_none() {
                    self.zstd_compress = Some(Box::new(
                        zstd::bulk::Compressor::new(ZSTD_LEVEL)
                            .map_err(|_| Error::CompressionFailed)?,
                    ));
                }
                let c = self
                    .zstd_compress
                    .as_mut()
                    .ok_or(Error::CompressionFailed)?;
                out.extend_from_slice(&declared.to_le_bytes());
                out.resize(at + 4 + zstd::zstd_safe::compress_bound(src.len()), 0);
                match c.compress_to_buffer(src, &mut out[at + 4..]) {
                    Ok(n) => {
                        out.truncate(at + 4 + n);
                        Ok(())
                    }
                    Err(_) => Err(Error::CompressionFailed),
                }
            }
            Method::Lz4 => {
                // Stock container (capture 2026-11-13, spec 4.3): u32 LE chunk count, then per chunk a u32 LE
                // plaintext length and a u32 LE compressed length, then the raw LZ4 blocks back to back. Chunks are
                // independent: one block per chunk, no frame header, no block checksum. 128 KiB per chunk keeps a
                // chunk far below any stock decode buffer and costs nothing.
                lz4_container(src, &mut *out, at)
            }
        };
        if r.is_err() {
            out.truncate(at);
        }
        r
    }

    /// Decompress one segment payload with `method`, appending the plaintext to `out`. `max` bounds the plaintext
    /// length (spec 4.4, decompression bomb guard): a longer output is [`Error::DecompressedTooLarge`]. On error `out`
    /// is unchanged.
    pub fn decompress(
        &mut self,
        method: Method,
        src: &[u8],
        max: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let at = out.len();
        let r = match method {
            Method::Snappy => {
                let n = snap::raw::decompress_len(src).map_err(|_| Error::CompressionFailed)?;
                if n > max {
                    return Err(Error::DecompressedTooLarge(n as u64));
                }
                out.resize(at + n, 0);
                match snap::raw::Decoder::new().decompress(src, &mut out[at..]) {
                    // the stream must fill exactly its declared length: a short or padded one is malformed
                    Ok(w) if w == n => Ok(()),
                    _ => Err(Error::CompressionFailed),
                }
            }
            Method::Zlib => {
                // one opaque 0x00 header byte, then the raw deflate stream (RFC 1951, no zlib header)
                let Some((_hdr, body)) = src.split_first() else {
                    return Err(Error::CompressionFailed);
                };
                let mut d = flate2::read::DeflateDecoder::new(body);
                read_bounded(&mut d, out, at, max).and_then(|()| {
                    // the stream must end exactly at the segment's end (spec 4.4: no trailing bytes)
                    if d.total_in() as usize == body.len() {
                        Ok(())
                    } else {
                        Err(Error::CompressionFailed)
                    }
                })
            }
            Method::Zstd => {
                // Stock container (capture 2026-11-13, spec 4.3): u32 LE plaintext length, then exactly one zstd frame.
                // The declared length must be the frame's decompressed size; a mismatch, a second frame, leading or
                // trailing bytes are malformed.
                let Some((len_bytes, frame)) = src.split_first_chunk::<4>() else {
                    return Err(Error::CompressionFailed);
                };
                let declared = u32::from_le_bytes(*len_bytes) as usize;
                if declared > max {
                    return Err(Error::DecompressedTooLarge(declared as u64));
                }
                if zstd::zstd_safe::find_frame_compressed_size(frame).ok() != Some(frame.len()) {
                    return Err(Error::CompressionFailed);
                }
                if self.zstd_decompress.is_none() {
                    self.zstd_decompress = Some(Box::new(
                        zstd::bulk::Decompressor::new().map_err(|_| Error::CompressionFailed)?,
                    ));
                }
                let d = self
                    .zstd_decompress
                    .as_mut()
                    .ok_or(Error::CompressionFailed)?;
                out.resize(at + declared, 0);
                match d.decompress_to_buffer(frame, &mut out[at..]) {
                    // the frame must produce exactly the declared plaintext
                    Ok(w) if w == declared => Ok(()),
                    _ => Err(Error::CompressionFailed),
                }
            }
            Method::Lz4 => lz4_decompress(src, max, out, at),
        };
        if r.is_err() {
            out.truncate(at);
        }
        r
    }
}

/// Decode one stock lz4 segment container (spec 4.3) into `out` at `at`. Errors leave the caller's rollback
/// (`out.truncate(at)`) to drop whatever was written.
fn lz4_decompress(src: &[u8], max: usize, out: &mut Vec<u8>, at: usize) -> Result<(), Error> {
    if src.len() < 4 {
        return Err(Error::CompressionFailed);
    }
    let count = u32::from_le_bytes([src[0], src[1], src[2], src[3]]) as usize;
    if count == 0 {
        return Err(Error::CompressionFailed);
    }
    let hdr = 4usize
        .checked_add(count.checked_mul(8).ok_or(Error::CompressionFailed)?)
        .ok_or(Error::CompressionFailed)?;
    if hdr > src.len() {
        return Err(Error::CompressionFailed);
    }
    let pair = |i: usize| -> (usize, usize) {
        let p = 4 + 8 * i;
        (
            u32::from_le_bytes([src[p], src[p + 1], src[p + 2], src[p + 3]]) as usize,
            u32::from_le_bytes([src[p + 4], src[p + 5], src[p + 6], src[p + 7]]) as usize,
        )
    };
    let mut total = 0usize;
    for i in 0..count {
        let (orig, _) = pair(i);
        if orig == 0 {
            return Err(Error::CompressionFailed);
        }
        total = total.checked_add(orig).ok_or(Error::CompressionFailed)?;
    }
    if total > max {
        return Err(Error::DecompressedTooLarge(total as u64));
    }
    out.resize(at + total, 0);
    let (mut o, mut p) = (at, hdr);
    for i in 0..count {
        let (orig, comp) = pair(i);
        let end = p.checked_add(comp).ok_or(Error::CompressionFailed)?;
        if end > src.len() {
            return Err(Error::CompressionFailed);
        }
        match lz4_flex::block::decompress_into(&src[p..end], &mut out[o..o + orig]) {
            Ok(w) if w == orig => {}
            _ => return Err(Error::CompressionFailed),
        }
        o += orig;
        p = end;
    }
    // the blocks must cover the segment exactly (no trailing bytes)
    if p != src.len() {
        return Err(Error::CompressionFailed);
    }
    Ok(())
}

/// Plaintext bytes per lz4 chunk of the stock container (spec 4.3): stock emits one chunk for every segment seen in the
/// capture (all below 64 KiB); a smaller chunk size is always decodable by the peer and keeps the output buffer bounded.
const LZ4_CHUNK: usize = 128 * 1024;

/// Build the stock lz4 segment container in `out` at `at`: u32 LE chunk count, per chunk a u32 LE plaintext length and
/// a u32 LE compressed length, then the raw LZ4 blocks back to back (spec 4.3). Written in place: the chunk table
/// first, then every block compressed straight into the output after it.
fn lz4_container(src: &[u8], out: &mut Vec<u8>, at: usize) -> Result<(), Error> {
    if src.is_empty() {
        return Err(Error::CompressionFailed); // empty segments are never compressed
    }
    let count = src.len().div_ceil(LZ4_CHUNK);
    let count32 = u32::try_from(count).map_err(|_| Error::CompressionFailed)?;
    out.resize(at + 4 + 8 * count, 0);
    out[at..at + 4].copy_from_slice(&count32.to_le_bytes());
    for (i, chunk) in src.chunks(LZ4_CHUNK).enumerate() {
        let body = out.len();
        out.resize(
            body + lz4_flex::block::get_maximum_output_size(chunk.len()),
            0,
        );
        let n = lz4_flex::block::compress_into(chunk, &mut out[body..])
            .map_err(|_| Error::CompressionFailed)?;
        out.truncate(body + n);
        let p = at + 4 + 8 * i;
        out[p..p + 4].copy_from_slice(&(chunk.len() as u32).to_le_bytes());
        out[p + 4..p + 8].copy_from_slice(&(n as u32).to_le_bytes());
    }
    Ok(())
}

/// Read `r` to its end into `out`, refusing more than `max` bytes appended since `at` (spec 4.4).
fn read_bounded(r: &mut impl Read, out: &mut Vec<u8>, at: usize, max: usize) -> Result<(), Error> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = r.read(&mut buf).map_err(|_| Error::CompressionFailed)?;
        if n == 0 {
            return Ok(());
        }
        let have = out.len() - at;
        if have.saturating_add(n) > max {
            return Err(Error::DecompressedTooLarge(have as u64 + n as u64));
        }
        out.extend_from_slice(&buf[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const METHODS: [Method; 4] = [Method::Snappy, Method::Zlib, Method::Zstd, Method::Lz4];

    fn payload(n: usize) -> Vec<u8> {
        // compressible, with a non-repeating tail so a codec cannot cheat by echoing the input
        (0..n)
            .map(|i| (i / 7) as u8 ^ (i as u8).rotate_left(3))
            .collect()
    }

    #[test]
    fn every_method_round_trips_and_its_id_maps_back() {
        let mut c = Codec::default();
        for m in METHODS {
            assert_eq!(Method::from_id(m.id()), Some(m));
            assert_eq!(Method::from_name(m.name()), Some(m));
            for n in [1usize, 15, 1024, 70000] {
                let src = payload(n);
                let mut z = Vec::new();
                c.compress(m, &src, &mut z).unwrap();
                assert!(!z.is_empty(), "{m:?} {n}");
                let mut back = Vec::new();
                c.decompress(m, &z, n, &mut back).unwrap();
                assert_eq!(back, src, "{m:?} {n}");
            }
        }
    }

    #[test]
    fn the_container_is_the_algorithm_stream_only() {
        let mut c = Codec::default();
        let src = payload(4096);
        let mut z = Vec::new();
        c.compress(Method::Snappy, &src, &mut z).unwrap();
        // raw snappy: a varint length prefix, no frame header
        assert_eq!(snap::raw::decompress_len(&z).unwrap(), src.len());
        z.clear();
        c.compress(Method::Zlib, &src, &mut z).unwrap();
        // stock zlib: one 0x00 byte, then a raw deflate stream (no zlib header, no adler32)
        assert_eq!(z[0], 0x00, "{z:?}");
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::DeflateDecoder::new(&z[1..]), &mut raw)
            .unwrap();
        assert_eq!(raw, src, "raw deflate after the header byte");
        z.clear();
        c.compress(Method::Zstd, &src, &mut z).unwrap();
        // stock zstd: u32 LE plaintext length, then the zstd frame
        assert_eq!(&z[..4], &(src.len() as u32).to_le_bytes(), "u32 LE length");
        assert_eq!(&z[4..8], &[0x28, 0xB5, 0x2F, 0xFD], "zstd frame magic");
        z.clear();
        c.compress(Method::Lz4, &src, &mut z).unwrap();
        // stock lz4: u32 LE chunk count, per chunk u32 plaintext length + u32 compressed length, then the blocks
        assert_eq!(&z[..4], &1u32.to_le_bytes(), "one chunk for 4 KiB");
        assert_eq!(
            &z[4..8],
            &(src.len() as u32).to_le_bytes(),
            "chunk plaintext length"
        );
        assert_eq!(
            &z[8..12],
            &(u32::try_from(z.len() - 12).unwrap()).to_le_bytes(),
            "chunk compressed length"
        );
    }

    /// Frozen stock vector: the compressed seg0 of a classic v21.2.0 lz4 MESSAGE frame (ceph_msg_header2) from the
    /// interop capture (`crc-lz4-force.pcap`): one chunk, plaintext length 41, compressed length 20.
    #[test]
    fn a_captured_classic_lz4_segment_decodes() {
        let seg: [u8; 32] = [
            0x01, 0x00, 0x00, 0x00, 0x29, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x2a, 0x01,
            0x00, 0x01, 0x00, 0x5a, 0x46, 0x00, 0x7f, 0x00, 0x05, 0x13, 0x00, 0x60, 0x00, 0x03,
            0x04, 0x00, 0x00, 0x00,
        ];
        let mut c = Codec::default();
        let mut back = Vec::new();
        c.decompress(Method::Lz4, &seg, usize::MAX, &mut back)
            .unwrap();
        let mut want = [0u8; 41];
        want[0] = 0x01; // header2.seq = 1
        want[16] = 0x46;
        want[18] = 0x7f;
        want[20] = 0x05;
        want[36] = 0x03;
        want[37] = 0x04;
        assert_eq!(back, want, "ceph_msg_header2");
        // a chunk count that does not fit, a zero chunk and trailing bytes are malformed
        let mut bad = Vec::new();
        let mut trunc = seg;
        trunc[31] = 0; // drop the last block byte -> the blocks no longer cover the segment
        assert!(
            c.decompress(Method::Lz4, &trunc[..31], usize::MAX, &mut bad)
                .is_err()
        );
        assert!(bad.is_empty());
        let mut zero = seg;
        zero[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert!(
            c.decompress(Method::Lz4, &zero, usize::MAX, &mut bad)
                .is_err()
        );
        assert!(bad.is_empty());
        let mut extra = seg.to_vec();
        extra.push(0);
        assert!(
            c.decompress(Method::Lz4, &extra, usize::MAX, &mut bad)
                .is_err()
        );
        assert!(bad.is_empty());
    }

    /// Frozen stock vector: the compressed seg0 of a classic v21.2.0 zstd MESSAGE frame (ceph_msg_header2) from the
    /// interop capture (`crc-zstd-force.pcap`): a u32 LE plaintext length, then one zstd frame.
    #[test]
    fn a_captured_classic_zstd_segment_decodes() {
        let seg: [u8; 34] = [
            0x29, 0x00, 0x00, 0x00, 0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x29, 0xad, 0x00, 0x00, 0x68,
            0x03, 0x00, 0x82, 0x00, 0xc4, 0x00, 0x01, 0x00, 0x03, 0x01, 0x00, 0x00, 0x00, 0x02,
            0x00, 0x40, 0x2e, 0x32, 0xc0, 0x02,
        ];
        let mut c = Codec::default();
        let mut back = Vec::new();
        c.decompress(Method::Zstd, &seg, usize::MAX, &mut back)
            .unwrap();
        assert_eq!(back.len(), 41, "ceph_msg_header2");
        let mut want = [0u8; 41];
        want[0] = 0x03; // header2.seq = 3
        want[16] = 0x82;
        want[18] = 0xc4;
        want[20] = 0x01;
        want[36] = 0x03;
        want[37] = 0x01;
        assert_eq!(back, want);
        // a declared length that is not the frame's decompressed size is malformed
        let mut wrong = seg;
        wrong[0] = 40;
        let mut bad = Vec::new();
        assert!(
            c.decompress(Method::Zstd, &wrong, usize::MAX, &mut bad)
                .is_err()
        );
        assert!(bad.is_empty());
        // the bare zstd frame is not the stock container
        assert!(
            c.decompress(Method::Zstd, &seg[4..], usize::MAX, &mut bad)
                .is_err()
        );
        assert!(bad.is_empty());
    }

    /// Frozen stock vector: the compressed seg0 of a classic v21.2.0 MESSAGE frame (ceph_msg_header2) from the interop
    /// capture (`crc-zlib-force.pcap`): 18 wire bytes that must decode to the 41-byte header.
    #[test]
    fn a_captured_classic_zlib_segment_decodes() {
        let seg: [u8; 18] = [
            0x00, 0x63, 0x64, 0x40, 0x05, 0x6e, 0x0c, 0xf5, 0x0c, 0xac, 0x68, 0x62, 0xcc, 0x2c,
            0x0c, 0x0c, 0x0c, 0x00,
        ];
        let mut c = Codec::default();
        let mut back = Vec::new();
        c.decompress(Method::Zlib, &seg, usize::MAX, &mut back)
            .unwrap();
        assert_eq!(back.len(), 41, "ceph_msg_header2");
        let mut want = [0u8; 41];
        want[0] = 0x01; // header2.seq = 1
        want[16] = 0x46;
        want[18] = 0x7f;
        want[20] = 0x05;
        want[36] = 0x03;
        want[37] = 0x04;
        assert_eq!(back, want);
        // a zlib-wrapped (RFC 1950) stream is our former container and is not what stock writes: it must not decode
        let mut wrapped = Vec::new();
        {
            let mut e = flate2::write::ZlibEncoder::new(&mut wrapped, flate2::Compression::fast());
            e.write_all(&want).unwrap();
            e.finish().unwrap();
        }
        let mut bad = Vec::new();
        assert!(
            c.decompress(Method::Zlib, &wrapped, usize::MAX, &mut bad)
                .is_err()
        );
        assert!(bad.is_empty());
    }

    #[test]
    fn a_declared_plaintext_above_the_bound_is_refused() {
        let mut c = Codec::default();
        let src = payload(2048);
        for m in METHODS {
            let mut z = Vec::new();
            c.compress(m, &src, &mut z).unwrap();
            let mut back = Vec::new();
            assert_eq!(
                c.decompress(m, &z, 1024, &mut back),
                Err(Error::DecompressedTooLarge(2048)),
                "{m:?}"
            );
            assert!(back.is_empty(), "{m:?}: no partial output");
            // exactly at the bound is fine
            c.decompress(m, &z, 2048, &mut back).unwrap();
            assert_eq!(back, src);
        }
    }

    #[test]
    fn corrupt_and_truncated_streams_fail_without_output() {
        let mut c = Codec::default();
        let src = payload(4096);
        for m in METHODS {
            let mut z = Vec::new();
            c.compress(m, &src, &mut z).unwrap();
            for cut in [1, 2, 3, z.len() / 2, z.len() - 1] {
                let mut back = Vec::new();
                assert!(
                    c.decompress(m, &z[..cut], usize::MAX, &mut back).is_err(),
                    "{m:?}: truncated at {cut}"
                );
                assert!(back.is_empty(), "{m:?}: no partial output");
            }
            // trailing bytes after the stream end
            let mut longer = z.clone();
            longer.extend_from_slice(&[0xAA; 4]);
            let mut back = Vec::new();
            assert!(
                c.decompress(m, &longer, usize::MAX, &mut back).is_err(),
                "{m:?}: trailing bytes"
            );
            assert!(back.is_empty(), "{m:?}: no partial output");
        }
    }

    /// Spec 2: `ms_osd_compression_algorithm` is an ordered list; stock separates its entries by space, tab, comma,
    /// semicolon or equals. Order is preference order, duplicates are dropped, unknown names warn.
    #[test]
    fn algorithm_lists_accept_every_stock_delimiter() {
        for list in [
            "zstd snappy",
            "zstd\tsnappy",
            "zstd;snappy",
            "zstd,snappy",
            "zstd=snappy",
            " zstd ,\tsnappy; ",
        ] {
            let (m, w) = Options::parse_algorithms(list);
            assert_eq!(m, vec![Method::Zstd, Method::Snappy], "{list:?}");
            assert!(w.is_empty(), "{list:?}: {w:?}");
        }
        // duplicates are dropped, the first occurrence keeps the position
        let (m, w) = Options::parse_algorithms("snappy zstd snappy;zstd");
        assert_eq!(m, vec![Method::Snappy, Method::Zstd]);
        assert!(w.is_empty(), "{w:?}");
        // a delimiter-only value is empty, not an unknown name
        assert_eq!(Options::parse_algorithms(" ;,= ").0, Vec::new());
        // the stock default and a single name stay as they are
        assert_eq!(Options::parse_algorithms("snappy").0, vec![Method::Snappy]);
    }

    #[test]
    fn option_parsing_and_the_negotiation_rules() {
        let (m, w) = Options::parse_algorithms("zstd, snappy,zstd,brotli,nope");
        assert_eq!(m, vec![Method::Zstd, Method::Snappy]);
        assert_eq!(w.len(), 2, "{w:?}");

        let mut o = Options::default();
        assert_eq!(o.request(false), (false, vec![]));
        assert_eq!(o.answer(true, &[1], false), (false, 0));
        o.mode = Mode::Force;
        assert_eq!(o.request(false), (true, vec![METHOD_SNAPPY]));
        // secure connection without `ms_compress_secure`: the client does not ask
        assert_eq!(o.request(true), (false, vec![]));
        assert_eq!(o.answer(true, &[1], true), (false, 0));
        o.secure = true;
        assert_eq!(o.request(true), (true, vec![METHOD_SNAPPY]));
        // first client-preferred implemented method wins; NONE and BROTLI are never picked
        o.algorithms = vec![Method::Zstd, Method::Snappy];
        assert_eq!(o.answer(true, &[5, 0, 3, 2], false), (true, METHOD_ZSTD));
        assert_eq!(o.answer(true, &[5, 0, 2, 1], false), (true, METHOD_SNAPPY));
        assert_eq!(o.answer(true, &[5, 0, 4], false), (false, 0));
        assert_eq!(o.answer(false, &[1], false), (false, 0));
    }
}
