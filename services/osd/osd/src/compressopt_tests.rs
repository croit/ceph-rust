// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `ms_osd_compress_*` / `ms_compress_secure` (spec `msgr2-compression.md` 2): the layered options reach every messenger
//! of a core, the banner bit follows the mode (spec 1), and an unusable algorithm name is loud once. Child of
//! `xcore_tests` (multi-core harness).
use super::*;

fn compress_cfg(o: &Osd<B>) -> Vec<(msgr2::compress::Mode, bool)> {
    o.msgr
        .iter()
        .map(|m| (m.cfg.compress.mode, m.cfg.compression))
        .collect()
}

#[test]
fn ms_osd_compress_options_follow_the_config() {
    use msgr2::compress::{Method, Mode};
    let mut mc = Mc::new(2);
    mc.up();
    // default: mode none, no banner bit: an existing cluster sees no change on the wire
    for o in &mc.osds {
        assert_eq!(compress_cfg(o), [(Mode::None, false); 6]);
        assert_eq!(o.msgr[0].cfg.compress.min_size, 1024);
        assert_eq!(o.msgr[0].cfg.compress.algorithms, [Method::Snappy]);
        assert!(!o.msgr[0].cfg.compress.secure);
    }
    for o in &mut mc.osds {
        o.conf
            .set(
                crate::config::Level::Override,
                "ms_osd_compress_mode",
                "force",
            )
            .unwrap();
        o.conf
            .set(
                crate::config::Level::Override,
                "ms_osd_compression_algorithm",
                "zstd,snappy,brotli",
            )
            .unwrap();
        o.conf
            .set(
                crate::config::Level::Override,
                "ms_osd_compress_min_size",
                "4096",
            )
            .unwrap();
        o.conf
            .set(crate::config::Level::Override, "ms_compress_secure", "true")
            .unwrap();
        o.refresh_obs_conf();
        o.refresh_obs_conf(); // the note is once per value, not per tick
    }
    for i in 0..mc.osds.len() {
        assert_eq!(
            compress_cfg(&mc.osds[i]),
            [(Mode::Force, true); 6],
            "core {i}"
        );
        let c = &mc.osds[i].msgr[0].cfg.compress;
        assert_eq!(c.min_size, 4096, "core {i}");
        assert_eq!(c.algorithms, [Method::Zstd, Method::Snappy], "core {i}");
        assert!(c.secure, "core {i}");
    }
    // `brotli` is not implemented: one warning from the control core, and it is not offered
    let lines = mc.osds[0]
        .logs
        .iter()
        .filter(|l| l.contains("ms_osd_compression_algorithm"))
        .count();
    assert_eq!(lines, 1, "{:?}", mc.osds[0].logs);
    // an op still completes with the option on (every messenger of the harness carries it)
    let cl = mc.client(0);
    let keys: BTreeMap<Vec<u8>, Vec<u8>> = [(b"k1".to_vec(), vec![b'v'; 8192])].into();
    let w = mc.op(1, "cmp", vec![OsdOp::omap_set_vals(&keys)]);
    assert_eq!(mc.call(0, cl, 1, w)[0].1.result, 0);
    // back to none: no banner bit again
    for o in &mut mc.osds {
        o.conf
            .set(
                crate::config::Level::Override,
                "ms_osd_compress_mode",
                "none",
            )
            .unwrap();
        o.refresh_obs_conf();
    }
    for o in &mc.osds {
        assert_eq!(compress_cfg(o), [(Mode::None, false); 6]);
    }
}
