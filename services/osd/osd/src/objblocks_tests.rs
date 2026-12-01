// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `object_blocks` (TEST ONLY, adr 0787-lab-object-blocks): the device extents of an object's local copy, read back
//! through the simulated device. Child of `xcore_tests` (multi-core harness on a simulated device).
use super::*;
use serde_json::json;

/// The PG of `oid` in `pool` as the OSD maps it (placement hash included).
#[cfg(feature = "lab-object-blocks")]
fn pg_of(mc: &Mc, pool: i64, oid: &str) -> PgT {
    let map = mc.osds[0].osdmap().unwrap();
    let raw = map
        .object_to_raw_pg(pool, oid.as_bytes(), b"", b"", -1)
        .unwrap();
    PgT::new(
        pool as u64,
        pgwire::pgmath::object_pg(raw.seed, map.pool(pool).unwrap().pg_num),
    )
}

#[cfg(feature = "lab-object-blocks")]
#[test]
fn object_blocks_names_the_lbas_that_hold_the_object() {
    let mut mc = Mc::new(2);
    mc.up();
    let data: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8).collect();
    let cl = mc.client(0);
    let op = mc.op(4, "blkobj", vec![OsdOp::writefull(data.clone())]);
    let r = mc.call(0, cl, 7, op);
    assert_eq!(r[0].1.result, 0, "write");
    let pg = pg_of(&mc, 4, "blkobj");
    let (r, d) = super::tellx::ask(
        &mut mc,
        json!({"prefix": "object_blocks", "pool": 4, "object": "blkobj"}),
    );
    assert_eq!(r, 0, "{d}");
    // the field names are the command's API
    assert_eq!(d["pgid"].as_str().unwrap(), pg.to_string());
    assert!(d["core"].as_u64().unwrap() < 2, "{d}");
    assert_eq!(d["object"]["name"].as_str().unwrap(), "blkobj");
    assert_eq!(
        d["object"]["snap"].as_u64().unwrap(),
        denc::types::SnapId::NOSNAP.0
    );
    assert_eq!(d["object"]["namespace"].as_str().unwrap(), "");
    assert_eq!(d["size"].as_u64().unwrap(), data.len() as u64);
    assert!(!d["inline"].as_bool().unwrap(), "{d}");
    let lba_size = d["lba_size"].as_u64().unwrap() as usize;
    assert_eq!(lba_size, 4096, "the simulator's LBA size");
    assert_eq!(d["device"].as_str().unwrap(), "sim");
    let extents = d["extents"].as_array().unwrap();
    assert!(!extents.is_empty(), "{d}");
    // the reported blocks read back the object's bytes through the device sim, and their crcs match the media
    let img = mc.disk.image();
    let mut got = vec![0u8; data.len()];
    let mut covered = 0u64;
    for e in extents {
        let off = e["offset"].as_u64().unwrap() as usize;
        let len = e["length"].as_u64().unwrap() as usize;
        let lba = e["lba"].as_u64().unwrap();
        let blocks = e["blocks"].as_u64().unwrap();
        assert_eq!(e["lbas"].as_u64().unwrap(), blocks, "4 KiB LBAs");
        assert_eq!(e["lba_size"].as_u64().unwrap() as usize, lba_size);
        assert!(!e["compressed"].as_bool().unwrap(), "{e}");
        assert!(!e["shared"].as_bool().unwrap(), "{e}");
        for i in 0..blocks as usize {
            let blk = img.read_lba(lba + i as u64);
            assert_eq!(blk.len(), lba_size);
            if i == 0 {
                let crc = crc::crc32c(store::codec::blk_seed(lba), &blk);
                assert_eq!(
                    e["crc"].as_str().unwrap(),
                    format!("{crc:08X}"),
                    "extent crc of the stored block"
                );
            }
            let n = (len - i * lba_size).min(lba_size);
            got[off + i * lba_size..off + i * lba_size + n].copy_from_slice(&blk[..n]);
        }
        covered += len as u64;
    }
    assert_eq!(covered, data.len() as u64, "the extents cover the object");
    assert_eq!(got, data, "the reported LBAs hold the object's bytes");
    // the plain form of the same answer
    let (r, _, body) = super::tellx::ask_raw(
        &mut mc,
        json!({"prefix": "object_blocks", "pool": 4, "object": "blkobj", "format": "plain"}),
    );
    assert_eq!(r, 0);
    let text = String::from_utf8(body).unwrap();
    assert!(text.starts_with(&format!("pgid {pg} core ")), "{text}");
    assert!(text.contains(" lba "), "{text}");
    // any other spelling (jsonl included) keeps the JSON document, as before: object_blocks never refused a format
    for f in ["xml", "jsonl"] {
        let (r, _, body) = super::tellx::ask_raw(
            &mut mc,
            json!({"prefix": "object_blocks", "pool": 4, "object": "blkobj", "format": f}),
        );
        assert_eq!(r, 0, "{f}");
        let d: serde_json::Value = serde_json::from_slice(&body).expect("json document");
        assert_eq!(d["object"]["name"], "blkobj", "{f}");
    }
}

#[cfg(feature = "lab-object-blocks")]
#[test]
fn object_blocks_reports_inline_data_without_lbas() {
    let mut mc = Mc::new(1);
    mc.up();
    let cl = mc.client(0);
    let op = mc.op(4, "tinyobj", vec![OsdOp::writefull(vec![0x5a; 100])]);
    let r = mc.call(0, cl, 9, op);
    assert_eq!(r[0].1.result, 0, "write");
    let (r, d) = super::tellx::ask(
        &mut mc,
        json!({"prefix": "object_blocks", "pool": 4, "object": "tinyobj"}),
    );
    assert_eq!(r, 0, "{d}");
    assert_eq!(d["size"].as_u64().unwrap(), 100);
    assert!(d["inline"].as_bool().unwrap(), "{d}");
    assert!(d["extents"].as_array().unwrap().is_empty(), "{d}");
}

#[cfg(feature = "lab-object-blocks")]
#[test]
fn object_blocks_never_waits_for_a_cold_page_on_any_core() {
    let mut mc = Mc::new(2);
    mc.up();
    let cl = mc.client(0);
    let op = mc.op(4, "coldobj", vec![OsdOp::writefull(vec![7u8; 5000])]);
    let r = mc.call(0, cl, 11, op);
    assert_eq!(r[0].1.result, 0, "write");
    // from here the store panics on a metadata read outside its non-blocking form: a cold page must defer the part
    for o in &mut mc.osds {
        o.pg.store.with_store(|st| st.set_nb_strict(true));
    }
    let (r, d) = super::tellx::ask(
        &mut mc,
        json!({"prefix": "object_blocks", "pool": 4, "object": "coldobj"}),
    );
    assert_eq!(r, 0, "{d}");
    assert_eq!(d["size"].as_u64().unwrap(), 5000);
    for c in 0..mc.osds.len() {
        assert!(
            mc.osds[c].cmds.obj_block_waits.is_empty(),
            "core {c} answered"
        );
    }
}

#[cfg(feature = "lab-object-blocks")]
#[test]
fn object_blocks_reports_the_physical_run_of_a_compressed_extent() {
    let mut mc = Mc::new(1);
    mc.up();
    for o in &mut mc.osds {
        o.conf
            .set(
                crate::config::Level::Override,
                "bluestore_compression_mode",
                "force",
            )
            .unwrap();
        o.conf
            .set(
                crate::config::Level::Override,
                "bluestore_compression_algorithm",
                "lz4",
            )
            .unwrap();
        o.conf_changed();
    }
    mc.settle();
    let cl = mc.client(0);
    let data: Vec<u8> = (0..65536usize).map(|i| (i / 64 % 7) as u8).collect();
    let op = mc.op(4, "compobj", vec![OsdOp::writefull(data)]);
    let r = mc.call(0, cl, 13, op);
    assert_eq!(r[0].1.result, 0, "write");
    let (r, d) = super::tellx::ask(
        &mut mc,
        json!({"prefix": "object_blocks", "pool": 4, "object": "compobj"}),
    );
    assert_eq!(r, 0, "{d}");
    let img = mc.disk.image();
    let mut compressed = 0;
    for e in d["extents"].as_array().unwrap() {
        if !e["compressed"].as_bool().unwrap() {
            continue;
        }
        compressed += 1;
        let blocks = e["blocks"].as_u64().unwrap();
        let lba = e["lba"].as_u64().unwrap();
        // the physical run of the chunk is shorter than the logical bytes it stands for, and it holds data
        assert!(
            blocks * 4096 < e["length"].as_u64().unwrap(),
            "physical run of the chunk: {e}"
        );
        for i in 0..blocks {
            assert!(img.read_lba(lba + i).iter().any(|b| *b != 0), "{e}");
        }
    }
    assert!(compressed > 0, "a forced lz4 pool compresses: {d}");
}

#[cfg(feature = "lab-object-blocks")]
#[test]
fn object_blocks_answers_enoent_for_a_missing_object() {
    let mut mc = Mc::new(1);
    mc.up();
    let (r, d) = super::tellx::ask(
        &mut mc,
        json!({"prefix": "object_blocks", "pool": 4, "object": "nosuchobj"}),
    );
    assert_eq!(r, -2, "{d}");
    assert!(d.as_str().unwrap().contains("no local copy"), "{d}");
    // a pool the map does not have
    let (r, d) = super::tellx::ask(
        &mut mc,
        json!({"prefix": "object_blocks", "pool": 77, "object": "x"}),
    );
    assert_eq!(r, -2, "{d}");
    assert!(d.as_str().unwrap().contains("no such pool 77"), "{d}");
    // an EC pool: one shard's chunk is not the object
    let mut mc = Mc::new(1);
    mc.ec4 = true;
    mc.up();
    let (r, d) = super::tellx::ask(
        &mut mc,
        json!({"prefix": "object_blocks", "pool": 4, "object": "x"}),
    );
    assert_eq!(r, -95, "{d}");
    assert!(d.as_str().unwrap().contains("erasure coded"), "{d}");
}

#[cfg(not(feature = "lab-object-blocks"))]
#[test]
fn object_blocks_does_not_exist_without_the_feature() {
    let mut mc = Mc::new(1);
    mc.up();
    let (_, d) = super::tellx::ask(&mut mc, json!({"prefix": "get_command_descriptions"}));
    let described = d.as_object().unwrap().values().any(|c| {
        c["sig"]
            .as_array()
            .unwrap()
            .first()
            .and_then(|w| w.as_str())
            == Some("object_blocks")
    });
    assert!(!described, "object_blocks must not be advertised: {d}");
    let (r, d) = super::tellx::ask(
        &mut mc,
        json!({"prefix": "object_blocks", "pool": 4, "object": "x"}),
    );
    assert_eq!(r, -22, "{d}");
    assert!(
        d.as_str().unwrap().contains("unknown command prefix"),
        "{d}"
    );
}
