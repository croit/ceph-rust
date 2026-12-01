// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! msgr2 on-wire compression (spec `doc/spec/msgr2-compression.md`): the negotiation matrix over a loopback connection,
//! round trips per algorithm, framing invariants (compressed lengths, crcs over the wire bytes, empty segments), the
//! min-size threshold, secure-mode interaction, malformed input and the decompression bomb guard. Plus an ignored
//! release microbench (`--release -- --ignored --nocapture`).
mod common;
use common::*;
use denc::types::EntityName;
use msgr2::auth::*;
use msgr2::compress::{Codec, Compress, Method, Mode, Options};
use msgr2::*;
use std::hint::black_box;
use std::time::Instant;

const METHODS: [Method; 4] = [Method::Snappy, Method::Zlib, Method::Zstd, Method::Lz4];

fn opts(mode: Mode, algorithms: &[Method]) -> Options {
    Options {
        mode,
        min_size: 1024,
        algorithms: algorithms.to_vec(),
        secure: false,
    }
}

/// Two OSD nodes with the given banner bit and options, client dialling the server.
fn pair(a: (bool, Options), b: (bool, Options)) -> (Node, Node, Connection, Connection) {
    let mut na = Node::new(EntityName::OSD, 1, 1, PolicyTable::osd_cluster());
    let mut nb = Node::new(EntityName::OSD, 2, 2, PolicyTable::osd_cluster());
    na.cfg.compression = a.0;
    na.cfg.compress = a.1;
    nb.cfg.compression = b.0;
    nb.cfg.compress = b.1;
    let c = na.dial(&nb, t(0));
    let s = nb.accept(1, t(0));
    (na, nb, c, s)
}

/// Run the handshake to READY on both sides; returns the connections and both event lists.
fn connect(
    mut c: Connection,
    mut s: Connection,
) -> (Connection, Connection, Vec<Event>, Vec<Event>) {
    let mut rng = Rng(11);
    exchange(&mut c, &mut s, t(1), &mut rng, 4096);
    let ce = events(&mut c);
    let se = events(&mut s);
    (c, s, ce, se)
}

fn preamble_flags(wire: &[u8]) -> u8 {
    wire[26]
}

fn preamble_lens(wire: &[u8]) -> [u32; 4] {
    [0, 1, 2, 3].map(|i| {
        let at = 2 + 6 * i;
        u32::from_le_bytes(wire[at..at + 4].try_into().unwrap())
    })
}

fn payload(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i / 5) as u8 ^ (i as u8).rotate_left(2))
        .collect()
}

/// One row of the negotiation matrix: name, (banner bit, options) of the client and of the server, expected method.
type Row = (
    &'static str,
    (bool, Options),
    (bool, Options),
    Option<Method>,
);

/// Spec 3.4: every row of the result matrix. The client's and the server's view of the negotiated method must agree,
/// and a row that negotiates nothing still reaches READY and delivers messages.
#[test]
fn negotiation_matrix() {
    let rows: [Row; 9] = [
        (
            "both none",
            (true, opts(Mode::None, &[Method::Snappy])),
            (true, opts(Mode::None, &[Method::Snappy])),
            None,
        ),
        (
            "client force, server none",
            (true, opts(Mode::Force, &[Method::Snappy])),
            (true, opts(Mode::None, &[Method::Snappy])),
            None,
        ),
        (
            "client none, server force",
            (true, opts(Mode::None, &[Method::Snappy])),
            (true, opts(Mode::Force, &[Method::Snappy])),
            None,
        ),
        (
            "both force",
            (true, opts(Mode::Force, &[Method::Snappy])),
            (true, opts(Mode::Force, &[Method::Snappy])),
            Some(Method::Snappy),
        ),
        (
            "no method in common",
            (true, opts(Mode::Force, &[Method::Zstd])),
            (true, opts(Mode::Force, &[Method::Snappy])),
            None,
        ),
        (
            "client preference order wins",
            (true, opts(Mode::Force, &[Method::Zstd, Method::Snappy])),
            (true, opts(Mode::Force, &[Method::Snappy, Method::Zstd])),
            Some(Method::Zstd),
        ),
        (
            "server filters to its own list",
            (
                true,
                opts(Mode::Force, &[Method::Lz4, Method::Zstd, Method::Snappy]),
            ),
            (true, opts(Mode::Force, &[Method::Snappy, Method::Lz4])),
            Some(Method::Lz4),
        ),
        (
            "server without the banner bit",
            (true, opts(Mode::Force, &[Method::Snappy])),
            (false, opts(Mode::Force, &[Method::Snappy])),
            None,
        ),
        (
            "client without the banner bit",
            (false, opts(Mode::Force, &[Method::Snappy])),
            (true, opts(Mode::Force, &[Method::Snappy])),
            None,
        ),
    ];
    for (name, a, b, want) in rows {
        let (mut c, mut s, ce, se) = {
            let (_na, _nb, c, s) = pair(a.clone(), b.clone());
            connect(c, s)
        };
        assert!(connected(&ce).is_some(), "{name}: client {ce:?}");
        assert!(connected(&se).is_some(), "{name}: server {se:?}");
        assert_eq!(c.compression(), want, "{name}: client view");
        assert_eq!(s.compression(), want, "{name}: server view");
        // the link works either way
        assert!(c.send_message(msg(1, 42, 200)), "{name}: queued");
        let mut rng = Rng(3);
        exchange(&mut c, &mut s, t(2), &mut rng, 4096);
        let evs = events(&mut s);
        let got = msgs(&evs);
        assert_eq!(got.len(), 1, "{name}");
        assert_eq!(got[0].front.len(), 200, "{name}");
    }
}

/// Spec 2: the stock option family is `ms_osd_*`, so a CLIENT peer is never compressed, whatever the options say.
#[test]
fn a_client_peer_is_never_compressed() {
    let mut c = Node::new(
        EntityName::CLIENT,
        7,
        3,
        PolicyTable::uniform(Policy::lossy_client(0)),
    );
    let mut o = Node::new(EntityName::OSD, 1, 1, PolicyTable::osd_public());
    c.cfg.compression = true;
    c.cfg.compress = opts(Mode::Force, &[Method::Snappy]);
    o.cfg.compression = true;
    o.cfg.compress = opts(Mode::Force, &[Method::Snappy]);
    let (mut c, mut s, ce, se) = connect(c.dial(&o, t(0)), o.accept(1, t(0)));
    assert!(connected(&ce).is_some(), "{ce:?}");
    assert!(connected(&se).is_some(), "{se:?}");
    assert_eq!(c.compression(), None);
    assert_eq!(s.compression(), None);
    assert!(c.send_message(msg(1, 42, 5000)));
    let mut rng = Rng(19);
    exchange(&mut c, &mut s, t(2), &mut rng, 4096);
    let evs = events(&mut s);
    assert_eq!(msgs(&evs).len(), 1);
}

/// Spec 3.4, secure row: compression on a SECURE-mode connection needs `ms_compress_secure` on both sides; the phase
/// itself always runs when both banners carry the bit.
#[test]
fn secure_connections_need_ms_compress_secure_on_both_sides() {
    let key = vec![3u8; 16];
    let sec: Vec<u8> = (0..64u8).collect();
    for (a_secure, b_secure, want) in [
        (false, false, None),
        (true, false, None),
        (false, true, None),
        (true, true, Some(Method::Snappy)),
    ] {
        let cell = format!("a_secure={a_secure} b_secure={b_secure}");
        let mut a = opts(Mode::Force, &[Method::Snappy]);
        let mut b = opts(Mode::Force, &[Method::Snappy]);
        a.secure = a_secure;
        b.secure = b_secure;
        let mut na = Node::new(EntityName::OSD, 1, 1, PolicyTable::osd_cluster());
        let mut nb = Node::new(EntityName::OSD, 2, 2, PolicyTable::osd_cluster());
        na.cfg.compression = true;
        na.cfg.compress = a;
        nb.cfg.compression = true;
        nb.cfg.compress = b;
        let c = na.dial_with(
            &nb,
            Box::new(KeyedClient {
                key: key.clone(),
                secret: sec.clone(),
                modes: vec![MODE_SECURE],
                method: AUTH_METHOD_CEPHX,
            }),
            t(0),
        );
        let s = nb.accept_with(
            1,
            Box::new(KeyedServer {
                peer_name: Some(na.cfg.name),
                key: key.clone(),
                secret: sec.clone(),
                rounds: 1,
                done: 0,
                methods: vec![AUTH_METHOD_CEPHX],
                modes: vec![MODE_SECURE],
            }),
            t(0),
        );
        let (mut c, mut s, ce, se) = connect(c, s);
        assert!(connected(&ce).is_some(), "{cell}: client {ce:?}");
        assert!(connected(&se).is_some(), "{cell}: server {se:?}");
        assert_eq!(c.compression(), want, "{cell}: client view");
        assert_eq!(s.compression(), want, "{cell}: server view");
        assert!(c.send_message(msg(1, 42, 4000)), "{cell}");
        let mut rng = Rng(5);
        exchange(&mut c, &mut s, t(2), &mut rng, 4096);
        let evs = events(&mut s);
        let got = msgs(&evs);
        assert_eq!(got.len(), 1, "{cell}");
        assert_eq!(got[0].data.len(), 12000, "{cell}");
    }
}

/// Spec 9.2: every algorithm round-trips over a real connection, in both directions, for a frame below the min size, one
/// above it and a large one.
#[test]
fn round_trip_per_algorithm() {
    for m in METHODS {
        let (mut c, mut s, ce, se) = {
            let (_a, _b, c, s) = pair(
                (true, opts(Mode::Force, &[m])),
                (true, opts(Mode::Force, &[m])),
            );
            connect(c, s)
        };
        assert!(connected(&ce).is_some(), "{m:?}: {ce:?}");
        assert!(connected(&se).is_some(), "{m:?}: {se:?}");
        assert_eq!(c.compression(), Some(m), "{m:?}");
        assert_eq!(s.compression(), Some(m), "{m:?}");
        let mut rng = Rng(13);
        for (tid, n) in [(1u64, 64usize), (2, 4000), (3, 300_000)] {
            assert!(c.send_message(msg(tid, 42, n)), "{m:?}/{n}: queued");
            exchange(&mut c, &mut s, t(2), &mut rng, 8192);
            let evs = events(&mut s);
            let got = msgs(&evs);
            assert_eq!(got.len(), 1, "{m:?}/{n}");
            assert_eq!(got[0].header.tid, tid, "{m:?}/{n}");
            assert_eq!(got[0].front.len(), n, "{m:?}/{n}: front");
            assert!(got[0].front.iter().all(|&b| b == tid as u8), "{m:?}/{n}");
            let data = if n > 100 { n * 3 } else { 0 };
            assert_eq!(got[0].data.len(), data, "{m:?}/{n}: data");
        }
        // the same method carries the other direction
        assert!(s.send_message(msg(9, 43, 50_000)), "{m:?}: reverse");
        exchange(&mut c, &mut s, t(3), &mut rng, 8192);
        let evs = events(&mut c);
        let got = msgs(&evs);
        assert_eq!(got.len(), 1, "{m:?}: reverse");
        assert_eq!(got[0].data.len(), 150_000, "{m:?}: reverse data");
    }
}

/// Spec 4.2: the threshold is the sum of the frame's non-empty segments (header2 included) and is evaluated once per
/// frame, because the flag is per frame. 1023 bytes go raw, 1024 compress.
#[test]
fn the_min_size_threshold_is_one_decision_per_frame() {
    for m in METHODS {
        let mut e = Encoder::new(Revision::V21);
        e.set_compression(Some(Compress {
            method: m,
            min_size: 1024,
        }));
        let mut out = Vec::new();
        let header = [0x11u8; 41];
        // 41 + 983 = 1024: compressed
        e.encode_message(&header, &[], &[], &vec![7; 983], &mut out)
            .unwrap();
        assert_eq!(
            preamble_flags(&out) & FLAG_COMPRESSED,
            FLAG_COMPRESSED,
            "{m:?}: at the threshold"
        );
        // 41 + 982 = 1023: raw
        out.clear();
        e.encode_message(&header, &[], &[], &vec![7; 982], &mut out)
            .unwrap();
        assert_eq!(
            preamble_flags(&out) & FLAG_COMPRESSED,
            0,
            "{m:?}: below the threshold"
        );
        // an empty middle segment does not change the sum and stays empty
        out.clear();
        e.encode_message(&header, &vec![1; 983], &[], &[], &mut out)
            .unwrap();
        assert_eq!(
            preamble_flags(&out) & FLAG_COMPRESSED,
            FLAG_COMPRESSED,
            "{m:?}: front only"
        );
        assert_eq!(preamble_lens(&out)[3], 0, "{m:?}: trailing empty dropped");
    }
}

/// Spec 4.2/5: the descriptors carry the compressed lengths, the segment crc covers the compressed bytes, an empty
/// segment stays empty, and the receiver hands out the plaintext with the flag cleared and without wire crc hints.
#[test]
fn the_descriptors_and_crcs_cover_the_compressed_bytes() {
    let (h, f, d) = ([0x41u8; 41], vec![0x5au8; 4000], payload(3000));
    let mut e = Encoder::new(Revision::V21);
    e.set_compression(Some(Compress {
        method: Method::Snappy,
        min_size: 1,
    }));
    let mut wire = Vec::new();
    e.encode_message(&h, &f, &[], &d, &mut wire).unwrap();
    assert_eq!(preamble_flags(&wire) & FLAG_COMPRESSED, FLAG_COMPRESSED);
    let lens = preamble_lens(&wire);
    let mut codec = Codec::default();
    let mut z = Vec::new();
    for (i, plain) in [(0usize, &h[..]), (1, &f[..]), (3, &d[..])] {
        codec.compress(Method::Snappy, plain, &mut z).unwrap();
        assert_eq!(lens[i] as usize, z.len(), "segment {i}: compressed length");
        z.clear();
    }
    assert_eq!(lens[2], 0, "empty middle");
    // the seg0 trailer crc covers the compressed bytes
    let at = PREAMBLE_LEN + lens[0] as usize;
    let crc = u32::from_le_bytes(wire[at..at + 4].try_into().unwrap());
    assert_eq!(crc, crc::crc32c(!0, &wire[PREAMBLE_LEN..at]));
    // and the receiver returns the plaintext
    let mut dec = Decoder::new(Revision::V21);
    dec.set_compression(Some(Method::Snappy));
    dec.feed(&wire);
    let fr = dec.poll_owned().unwrap().unwrap();
    assert_eq!(fr.flags & FLAG_COMPRESSED, 0, "flag cleared on delivery");
    assert_eq!(&fr.segs[0][..], &h);
    assert_eq!(&fr.segs[1][..], &f);
    assert!(fr.segs[2].is_empty());
    assert_eq!(&fr.segs[3][..], &d);
    assert!(fr.data_crc.is_none(), "no crc hint over plaintext");
    assert!(fr.data_blocks.is_none(), "no block hints over plaintext");
    assert!(dec.poll_owned().unwrap().is_none());
}

/// Spec 5: secure mode compresses first and encrypts the compressed bytes; both revisions round-trip.
#[test]
fn secure_compressed_frames_round_trip_both_revisions() {
    let secret = ConnSecret::new(&[7u8; 64]).unwrap();
    for rev in [Revision::V20, Revision::V21] {
        for m in METHODS {
            let (h, f, d) = ([0x21u8; 41], payload(200), payload(5000));
            let mut e = Encoder::new(rev);
            e.set_secure(&secret, Role::Client).unwrap();
            e.set_compression(Some(Compress {
                method: m,
                min_size: 1,
            }));
            let mut wire = Vec::new();
            e.encode_message(&h, &f, &[], &d, &mut wire).unwrap();
            let mut dec = Decoder::new(rev);
            dec.set_secure(&secret, Role::Server).unwrap();
            dec.set_compression(Some(m));
            dec.feed(&wire);
            let fr = dec.poll_owned().unwrap().unwrap();
            assert_eq!(&fr.segs[0][..], &h, "{rev:?}/{m:?}: header");
            assert_eq!(&fr.segs[1][..], &f, "{rev:?}/{m:?}: front");
            assert_eq!(&fr.segs[3][..], &d, "{rev:?}/{m:?}: data");
        }
    }
}

/// Spec 6: a compressed frame without the phase, a corrupt stream and an over-bound plaintext each fault the link, and
/// none of them panics or leaves a partial frame behind.
#[test]
fn malformed_input_and_the_bomb_guard_fault_the_link() {
    let plain = payload(4096);
    let mut e = Encoder::new(Revision::V21);
    e.set_compression(Some(Compress {
        method: Method::Snappy,
        min_size: 1,
    }));
    let mut wire = Vec::new();
    e.encode_control(Tag::ClientIdent as u8, &plain, &mut wire)
        .unwrap();
    assert_eq!(preamble_flags(&wire) & FLAG_COMPRESSED, FLAG_COMPRESSED);
    let l0 = preamble_lens(&wire)[0] as usize;

    // (a) no phase on this connection: any compressed frame faults (spec 6.1)
    let mut d = Decoder::new(Revision::V21);
    d.feed(&wire);
    assert_eq!(d.poll_owned().err(), Some(Error::CompressionNotNegotiated));

    // (b) corrupt stream, crc fixed up as a malicious peer would: a codec error, never a delivered frame
    let mut bad = wire.clone();
    for b in &mut bad[PREAMBLE_LEN..PREAMBLE_LEN + l0] {
        *b = 0xFF;
    }
    let c = crc::crc32c(!0, &bad[PREAMBLE_LEN..PREAMBLE_LEN + l0]);
    bad[PREAMBLE_LEN + l0..PREAMBLE_LEN + l0 + 4].copy_from_slice(&c.to_le_bytes());
    let mut d = Decoder::new(Revision::V21);
    d.set_compression(Some(Method::Snappy));
    d.feed(&bad);
    assert!(
        matches!(
            d.poll_owned(),
            Err(Error::CompressionFailed | Error::DecompressedTooLarge(_))
        ),
        "corrupt stream must fault"
    );
    assert!(d.poll_owned().is_err(), "a faulted decoder stays faulted");

    // (c) the bomb guard: the frame declares 4096 plaintext bytes, the receiver's bound is lower
    let mut d = Decoder::new(Revision::V21);
    d.set_compression(Some(Method::Snappy));
    d.set_limits(Limits {
        max_frame: 2048,
        ..Limits::default()
    });
    d.feed(&wire);
    assert_eq!(
        d.poll_owned().err(),
        Some(Error::DecompressedTooLarge(4096))
    );

    // (d) a frame without the flag on a connection that negotiated compression is untouched
    let mut e = Encoder::new(Revision::V21);
    e.set_compression(Some(Compress {
        method: Method::Snappy,
        min_size: 1024,
    }));
    let mut raw = Vec::new();
    e.encode_control(Tag::Ack as u8, &[1, 2, 3], &mut raw)
        .unwrap();
    assert_eq!(preamble_flags(&raw) & FLAG_COMPRESSED, 0, "below min_size");
    let mut d = Decoder::new(Revision::V21);
    d.set_compression(Some(Method::Snappy));
    d.feed(&raw);
    assert_eq!(d.poll_owned().unwrap().unwrap().segs[0], &[1, 2, 3][..]);
}

/// Spec 4.4/9.6: a compressed control frame's plaintext is bounded by `min(max_frame, max_control)`, not only by the
/// frame limit. A sender without a control ceiling frames a 128 KiB zero-filled control payload in a few dozen
/// compressed bytes; the default receiver limits (64 KiB control ceiling) must refuse its plaintext and deliver no frame.
#[test]
fn an_oversized_compressed_control_frame_is_refused_after_decompression() {
    let big = vec![0u8; 128 * 1024];
    let secret = ConnSecret::new(&[7u8; 64]).unwrap();
    for (rev, secure) in [
        (Revision::V21, false),
        (Revision::V21, true),
        (Revision::V20, true),
    ] {
        let cell = format!("{rev:?}/secure={secure}");
        let mut e = Encoder::new(rev);
        // the sender has no control ceiling of its own: the frame is legal to send
        e.set_limits(Limits::wire_shape());
        if secure {
            e.set_secure(&secret, Role::Client).unwrap();
        }
        e.set_compression(Some(Compress {
            method: Method::Zstd,
            min_size: 1,
        }));
        let mut wire = Vec::new();
        e.encode_control(Tag::ClientIdent as u8, &big, &mut wire)
            .unwrap();
        if !secure {
            assert_eq!(
                preamble_flags(&wire) & FLAG_COMPRESSED,
                FLAG_COMPRESSED,
                "{cell}: compressed"
            );
        }
        assert!(
            wire.len() < MAX_CONTROL_FRAME as usize,
            "{cell}: compressed wire {} must pass the declared-length ceiling",
            wire.len()
        );
        let mut d = Decoder::new(rev);
        if secure {
            d.set_secure(&secret, Role::Server).unwrap();
        }
        d.set_compression(Some(Method::Zstd));
        d.feed(&wire);
        assert_eq!(
            d.poll_owned().err(),
            Some(Error::DecompressedTooLarge(128 * 1024)),
            "{cell}: plaintext above the control ceiling"
        );
        assert!(d.poll_owned().is_err(), "{cell}: no frame delivered");
    }
}

/// Spec 9.10: compression is per stream. A second connection negotiates from its own options and its own banners, with
/// no state carried over from the first.
#[test]
fn every_stream_negotiates_again() {
    let mut na = Node::new(EntityName::OSD, 1, 1, PolicyTable::osd_cluster());
    let mut nb = Node::new(EntityName::OSD, 2, 2, PolicyTable::osd_cluster());
    na.cfg.compression = true;
    na.cfg.compress = opts(Mode::Force, &[Method::Snappy]);
    nb.cfg.compression = true;
    nb.cfg.compress = opts(Mode::Force, &[Method::Snappy]);
    let (c, _s, _, _) = connect(na.dial(&nb, t(0)), nb.accept(1, t(0)));
    assert_eq!(c.compression(), Some(Method::Snappy));
    // the server now refuses compression: the next stream answers "off"
    nb.cfg.compress = opts(Mode::None, &[Method::Snappy]);
    let (mut c2, mut s2, ce, se) = connect(na.dial(&nb, t(10)), nb.accept(1, t(10)));
    assert!(
        connected(&ce).is_some() && connected(&se).is_some(),
        "{ce:?}"
    );
    assert_eq!(c2.compression(), None);
    assert_eq!(s2.compression(), None);
    // and a message still crosses it
    assert!(c2.send_message(msg(1, 42, 3000)));
    let mut rng = Rng(17);
    exchange(&mut c2, &mut s2, t(11), &mut rng, 4096);
    let evs = events(&mut s2);
    assert_eq!(msgs(&evs).len(), 1);
}

/// Spec 9.11 (measurement, not a gate): per-segment codec throughput in GB/s on this host, one core.
/// Run with `cargo test -p msgr2 --release --test compression -- --ignored --nocapture`.
#[test]
#[ignore = "T3: microbench"]
fn microbench_compression_throughput() {
    println!(
        "{:<8} {:>8} {:>14} {:>14}",
        "method", "size", "compress GB/s", "decompress GB/s"
    );
    for m in METHODS {
        for size in [4 * 1024usize, 64 * 1024, 4 * 1024 * 1024] {
            let src = payload(size);
            let mut codec = Codec::default();
            let mut z = Vec::new();
            codec.compress(m, &src, &mut z).unwrap();
            let mut back = Vec::new();
            let iters = (256 * 1024 * 1024 / size).max(8);
            let t = Instant::now();
            for _ in 0..iters {
                z.clear();
                codec
                    .compress(black_box(m), black_box(&src), &mut z)
                    .unwrap();
                black_box(&z);
            }
            let cs = iters as f64 * size as f64 / t.elapsed().as_secs_f64() / 1e9;
            let t = Instant::now();
            for _ in 0..iters {
                back.clear();
                codec
                    .decompress(black_box(m), black_box(&z), size, &mut back)
                    .unwrap();
                black_box(&back);
            }
            let ds = iters as f64 * size as f64 / t.elapsed().as_secs_f64() / 1e9;
            println!("{:<8} {:>8} {:>14.2} {:>14.2}", m.name(), size, cs, ds);
        }
    }
}

/// Spec 6.2: a decompression error poisons the decoder on the borrowed `poll` path exactly as on `poll_owned`. A frame
/// that follows a CRC-valid (or AEAD-valid) but codec-invalid compressed frame is never delivered, and every later poll
/// reports the poisoned state.
#[test]
fn a_borrowed_poll_decompression_error_poisons_the_decoder() {
    let secret = ConnSecret::new(&[7u8; 64]).unwrap();
    let bad = vec![0xFFu8; 64]; // not a snappy stream
    let good = vec![0x5Au8; 32];
    for (rev, secure) in [
        (Revision::V21, false),
        (Revision::V20, false),
        (Revision::V20, true),
        (Revision::V21, true),
    ] {
        let cell = format!("{rev:?}/secure={secure}");
        let mut e = Encoder::new(rev);
        if secure {
            e.set_secure(&secret, Role::Client).unwrap();
        }
        let mut wire = Vec::new();
        // the wire crcs / GCM tags cover these bytes: only the codec rejects the segment
        let badseg = Seg {
            data: &bad,
            align: ALIGN_CTRL,
        };
        e.encode_ex(Tag::Ack as u8, FLAG_COMPRESSED, false, &[badseg], &mut wire)
            .unwrap();
        let goodseg = Seg {
            data: &good,
            align: ALIGN_CTRL,
        };
        e.encode_ex(Tag::Ack as u8, 0, false, &[goodseg], &mut wire)
            .unwrap();
        let mut d = Decoder::new(rev);
        if secure {
            d.set_secure(&secret, Role::Server).unwrap();
        }
        d.set_compression(Some(Method::Snappy));
        d.feed(&wire);
        let first = d.poll();
        assert!(
            matches!(
                first,
                Err(Error::CompressionFailed | Error::DecompressedTooLarge(_))
            ),
            "{cell}: codec error first, got {first:?}"
        );
        for round in 0..3 {
            assert_eq!(
                d.poll().err(),
                Some(Error::Failed),
                "{cell}: poll {round} after the fault"
            );
        }
        assert!(
            d.poll_owned().is_err(),
            "{cell}: owned poll after the fault delivers no frame"
        );
    }
}

/// Spec 4.4: a non-empty compressed segment that decompresses to zero bytes is malformed. The decoder rejects it on
/// both poll APIs, poisons itself and never delivers the frame or the one that follows it.
#[test]
fn a_segment_that_decompresses_to_nothing_faults_both_poll_apis() {
    let secret = ConnSecret::new(&[7u8; 64]).unwrap();
    let zero = [0x00u8]; // a snappy stream that declares (and yields) a length of 0
    let good = vec![0x5Au8; 32];
    for (rev, secure) in [
        (Revision::V21, false),
        (Revision::V20, false),
        (Revision::V20, true),
        (Revision::V21, true),
    ] {
        let cell = format!("{rev:?}/secure={secure}");
        let mut e = Encoder::new(rev);
        if secure {
            e.set_secure(&secret, Role::Client).unwrap();
        }
        let mut wire = Vec::new();
        // the wire crcs / GCM tags cover these bytes: only the codec yields no plaintext
        let empty_plain = Seg {
            data: &zero,
            align: ALIGN_CTRL,
        };
        e.encode_ex(
            Tag::Ack as u8,
            FLAG_COMPRESSED,
            false,
            &[empty_plain],
            &mut wire,
        )
        .unwrap();
        let goodseg = Seg {
            data: &good,
            align: ALIGN_CTRL,
        };
        e.encode_ex(Tag::Ack as u8, 0, false, &[goodseg], &mut wire)
            .unwrap();
        let decoder = || {
            let mut d = Decoder::new(rev);
            if secure {
                d.set_secure(&secret, Role::Server).unwrap();
            }
            d.set_compression(Some(Method::Snappy));
            d
        };
        // owned reception
        let mut d = decoder();
        d.feed(&wire);
        assert_eq!(
            d.poll_owned().err(),
            Some(Error::CompressionFailed),
            "{cell}: owned poll"
        );
        assert_eq!(
            d.poll().err(),
            Some(Error::Failed),
            "{cell}: owned poll poisoned the decoder"
        );
        // borrowed reception
        let mut d = decoder();
        d.feed(&wire);
        assert_eq!(
            d.poll().err(),
            Some(Error::CompressionFailed),
            "{cell}: borrowed poll"
        );
        for round in 0..3 {
            assert_eq!(
                d.poll().err(),
                Some(Error::Failed),
                "{cell}: borrowed poll {round} after the fault"
            );
        }
        assert!(
            d.poll_owned().is_err(),
            "{cell}: owned poll after the borrowed fault delivers no frame"
        );
    }
}

/// Spec 4.2/4.4: an empty wire segment is not a compressed stream and passes through untouched, so the zero-output
/// rejection of a non-empty segment leaves it alone.
#[test]
fn an_empty_wire_segment_stays_empty_in_a_compressed_frame() {
    for m in METHODS {
        let mut codec = Codec::default();
        let (mut za, mut zb) = (Vec::new(), Vec::new());
        codec.compress(m, b"front", &mut za).unwrap();
        codec.compress(m, b"data", &mut zb).unwrap();
        let segs = [
            Seg {
                data: &za,
                align: ALIGN_CTRL,
            },
            Seg {
                data: &[],
                align: ALIGN_CTRL,
            },
            Seg {
                data: &zb,
                align: ALIGN_CTRL,
            },
        ];
        let mut e = Encoder::new(Revision::V21);
        let mut wire = Vec::new();
        e.encode_ex(Tag::Ack as u8, FLAG_COMPRESSED, false, &segs, &mut wire)
            .unwrap();
        let mut d = Decoder::new(Revision::V21);
        d.set_compression(Some(m));
        d.feed(&wire);
        let fr = d.poll_owned().unwrap().unwrap();
        assert_eq!(fr.segs.len(), 3, "{m:?}");
        assert_eq!(&fr.segs[0][..], b"front", "{m:?}");
        assert!(fr.segs[1].is_empty(), "{m:?}: empty stays empty");
        assert_eq!(&fr.segs[2][..], b"data", "{m:?}");
        assert_eq!(fr.flags & FLAG_COMPRESSED, 0, "{m:?}: flag cleared");
    }
}

/// Spec 4.4: admission by declared compressed length happens before decompression, so a gated frame's header-time
/// reservation covers only its wire segments. Once decompressed, the frame holds the plaintext: the reservation grows
/// to that size (plus the same framing charge) and the drop of the frame gives all of it back.
#[test]
fn a_gated_compressed_frame_charges_its_decompressed_size_and_releases_it() {
    let header = [0x42u8; 41];
    let data = vec![0u8; 64 * 1024];
    let mut codec = Codec::default();
    let mut z0 = Vec::new();
    codec.compress(Method::Snappy, &header, &mut z0).unwrap();
    let mut z3 = Vec::new();
    codec.compress(Method::Snappy, &data, &mut z3).unwrap();
    let segs = [
        Seg {
            data: &z0,
            align: ALIGN_MESSAGE[0],
        },
        Seg {
            data: &z3,
            align: ALIGN_MESSAGE[1],
        },
    ];
    let mut e = Encoder::new(Revision::V21);
    let mut wire = Vec::new();
    e.encode_ex(Tag::Message as u8, FLAG_COMPRESSED, false, &segs, &mut wire)
        .unwrap();
    let credits = ingress::IngressCredits::with_frames(&[(1, 1 << 20)], 8);
    let mut d = Decoder::new(Revision::V21);
    d.set_gate(Some(credits.frame_gate(0)));
    d.set_compression(Some(Method::Snappy));
    d.feed(&wire);
    assert_eq!(
        credits.pool_stats()[0].used,
        (z0.len() + z3.len() + 64) as u64,
        "the header-time charge covers the compressed wire segments (64 = framing charge)"
    );
    let f = d.poll_owned().unwrap().expect("frame");
    assert!(f.credit.0.is_some(), "the frame carries its reservation");
    let plaintext = (header.len() + data.len()) as u64;
    assert_eq!(
        credits.pool_stats()[0].used,
        plaintext + 64,
        "the reservation covers the plaintext, not the compressed wire segments"
    );
    drop(f);
    assert_eq!(credits.pool_stats()[0].used, 0, "the drop releases it");
    assert!(credits.idle());
}

/// Spec 4.4: admission by declared compressed length happens before decompression; a gated MESSAGE frame whose
/// non-empty segment then yields no plaintext is rejected and poisons the decoder all the same.
#[test]
fn a_gated_decoder_rejects_a_segment_that_decompresses_to_nothing() {
    let header = [0x77u8; 41];
    let mut codec = Codec::default();
    let mut z = Vec::new();
    codec.compress(Method::Snappy, &header, &mut z).unwrap();
    let zero = [0x00u8];
    let segs = [
        Seg {
            data: &z,
            align: ALIGN_MESSAGE[0],
        },
        Seg {
            data: &zero,
            align: ALIGN_MESSAGE[1],
        },
    ];
    let mut e = Encoder::new(Revision::V21);
    let mut wire = Vec::new();
    e.encode_ex(Tag::Message as u8, FLAG_COMPRESSED, false, &segs, &mut wire)
        .unwrap();
    let credits = ingress::IngressCredits::with_frames(&[(1, 1 << 20)], 8);
    let mut d = Decoder::new(Revision::V21);
    d.set_gate(Some(credits.frame_gate(0)));
    d.set_compression(Some(Method::Snappy));
    d.feed(&wire);
    assert_eq!(
        d.poll_owned().err(),
        Some(Error::CompressionFailed),
        "gated frame with a zero-output segment"
    );
    assert_eq!(
        d.poll().err(),
        Some(Error::Failed),
        "the gated fault poisons the decoder"
    );
}

/// Spec 7: a frame below `ms_osd_compress_min_size` goes out raw exactly as on a connection without compression, so it
/// keeps the shared-buffer emission: the payload is not copied into the frame (its buffer stays an output chunk) and its
/// crc hint is used. The wire bytes equal the compression-disabled encoder's.
#[test]
fn a_below_threshold_frame_keeps_its_shared_buffer_with_compression_negotiated() {
    use bytes::Bytes;
    let header = [0x33u8; 41];
    let front = vec![0x44u8; 100];
    let data: Bytes = (0..64 * 1024)
        .map(|i| (i * 7) as u8)
        .collect::<Vec<u8>>()
        .into();
    let hint = crc::CrcHint::new(&data, crc::crc32c(!0, &data));
    let min_size = 1 << 20;
    let flat = |out: &[u8], chunks: &[Bytes]| {
        chunks
            .iter()
            .flat_map(|c| c.iter().copied())
            .chain(out.iter().copied())
            .collect::<Vec<u8>>()
    };

    // (a) a data-only frame through the zero-copy entry point
    let encode = |compress: Option<Compress>| {
        let mut e = Encoder::new(Revision::V21);
        e.set_compression(compress);
        let (mut out, mut chunks) = (Vec::new(), Vec::new());
        e.encode_message_zc(&header, &front, &[], &data, &hint, &mut out, &mut chunks)
            .unwrap();
        (out, chunks)
    };
    let (plain_out, plain_chunks) = encode(None);
    let (comp_out, comp_chunks) = encode(Some(Compress {
        method: Method::Snappy,
        min_size,
    }));
    assert!(
        comp_chunks.iter().any(|c| c.as_ptr() == data.as_ptr()),
        "the shared data segment stays an output chunk"
    );
    let (plain_wire, comp_wire) = (
        flat(&plain_out, &plain_chunks),
        flat(&comp_out, &comp_chunks),
    );
    assert_eq!(preamble_flags(&comp_wire) & FLAG_COMPRESSED, 0, "raw");
    assert_eq!(plain_wire, comp_wire, "identical raw wire bytes");
    assert_eq!(plain_out, comp_out, "identical epilogue");

    // (b) the parts entry point keeps every large part by reference
    let head: Bytes = vec![0x55u8; 64 * 1024].into();
    let more: Vec<(Bytes, crc::CrcHint)> =
        vec![(vec![0x66u8; 32 * 1024].into(), Default::default())];
    let encode_parts = |compress: Option<Compress>| {
        let mut e = Encoder::new(Revision::V21);
        e.set_compression(compress);
        let (mut out, mut chunks) = (Vec::new(), Vec::new());
        e.encode_message_parts(
            &header,
            &front,
            &[],
            &head,
            &hint,
            &more,
            &mut out,
            &mut chunks,
        )
        .unwrap();
        (out, chunks)
    };
    let (plain_out, plain_chunks) = encode_parts(None);
    let (comp_out, comp_chunks) = encode_parts(Some(Compress {
        method: Method::Snappy,
        min_size,
    }));
    assert!(
        comp_chunks.iter().any(|c| c.as_ptr() == head.as_ptr()),
        "part 0 stays an output chunk"
    );
    assert!(
        comp_chunks.iter().any(|c| c.as_ptr() == more[0].0.as_ptr()),
        "part 1 stays an output chunk"
    );
    assert_eq!(
        flat(&plain_out, &plain_chunks),
        flat(&comp_out, &comp_chunks),
        "identical raw wire bytes"
    );
    assert_eq!(plain_out, comp_out, "identical epilogue");

    // (c) the owned secure entry point seals in place instead of copying the payload first
    let secret = ConnSecret::new(&[7u8; 64]).unwrap();
    let encode_owned = |compress: Option<Compress>| {
        // a uniquely owned payload: the seal happens in place, so the chunk keeps this allocation
        let payload: Bytes = (0..64 * 1024)
            .map(|i| (i * 7) as u8)
            .collect::<Vec<u8>>()
            .into();
        let want = (0..64 * 1024).map(|i| (i * 7) as u8).collect::<Vec<u8>>();
        let at = payload.as_ptr();
        let mut e = Encoder::new(Revision::V21);
        e.set_secure(&secret, Role::Client).unwrap();
        e.set_compression(compress);
        let (mut out, mut chunks) = (Vec::new(), Vec::new());
        e.encode_message_owned(
            &header,
            Vec::new(),
            Vec::new(),
            payload,
            &mut out,
            &mut chunks,
        )
        .unwrap();
        assert!(
            chunks.iter().any(|c| c.as_ptr() == at),
            "the owned payload is sealed in place"
        );
        let mut d = Decoder::new(Revision::V21);
        d.set_secure(&secret, Role::Server).unwrap();
        let wire = flat(&out, &chunks);
        d.feed(&wire);
        let fr = d.poll_owned().unwrap().unwrap();
        assert_eq!(&fr.segs[3][..], &want[..], "payload round-trips");
        wire
    };
    let plain_wire = encode_owned(None);
    let comp_wire = encode_owned(Some(Compress {
        method: Method::Snappy,
        min_size,
    }));
    assert_eq!(plain_wire.len(), comp_wire.len());

    // (d) at or above the threshold the same entry points still compress (the by-reference path must not silently
    // emit a raw frame)
    let mut e = Encoder::new(Revision::V21);
    e.set_compression(Some(Compress {
        method: Method::Snappy,
        min_size: 1024,
    }));
    let (mut out, mut chunks) = (Vec::new(), Vec::new());
    e.encode_message_zc(&header, &front, &[], &data, &hint, &mut out, &mut chunks)
        .unwrap();
    assert_eq!(
        preamble_flags(&flat(&out, &chunks)) & FLAG_COMPRESSED,
        FLAG_COMPRESSED,
        "rope above the threshold is compressed"
    );
    let mut e = Encoder::new(Revision::V21);
    e.set_compression(Some(Compress {
        method: Method::Snappy,
        min_size: 1024,
    }));
    let (mut out, mut chunks) = (Vec::new(), Vec::new());
    e.encode_message_parts(
        &header,
        &front,
        &[],
        &head,
        &hint,
        &more,
        &mut out,
        &mut chunks,
    )
    .unwrap();
    assert_eq!(
        preamble_flags(&flat(&out, &chunks)) & FLAG_COMPRESSED,
        FLAG_COMPRESSED,
        "parts above the threshold are compressed"
    );
}
