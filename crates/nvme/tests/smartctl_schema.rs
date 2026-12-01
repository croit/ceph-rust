// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! doc/spec/devicehealth.md: both SMART routes publish ONE device-health document, smartctl's `-x --json` NVMe schema.
//! `data/smartctl-nvme-x.json` is that document for a PM9A3-class drive (smartctl 7.4, `json_format_version` 1.0; key
//! names and nesting as smartmontools emits them). Every key path of it must be in the direct renderer's document,
//! except the listed keys only smartctl itself can fill.

use nvme::health::{
    DevMeta, ErrorLog, Health, Ident, Identify, SelfTestLog, Smart, render_smartctl_json,
};
use serde_json::Value;
use std::collections::BTreeSet;

/// Key paths the direct route cannot fill, each with the reason. A path is a prefix (it covers its whole subtree).
const EXCEPTIONS: &[(&str, &str)] = &[
    ("smartctl.argv", "smartctl's own command line"),
    ("smartctl.build_info", "smartctl's own build string"),
    ("smartctl.svn_revision", "smartctl's own source revision"),
    ("smartctl.pre_release", "smartctl's own release flag"),
];

/// Every key path of a JSON document; array elements collapse to one `path[]`.
fn paths(v: &Value) -> BTreeSet<String> {
    fn walk(v: &Value, p: &str, out: &mut BTreeSet<String>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    let path = if p.is_empty() {
                        k.clone()
                    } else {
                        format!("{p}.{k}")
                    };
                    out.insert(path.clone());
                    walk(x, &path, out);
                }
            }
            Value::Array(a) => {
                let path = format!("{p}[]");
                if !a.is_empty() {
                    out.insert(path.clone());
                }
                for x in a {
                    walk(x, &path, out);
                }
            }
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    walk(v, "", &mut out);
    out
}

/// `path` is the exception or inside it; the array marker `[]` does not count as a path segment.
fn covered(path: &str, exception: &str) -> bool {
    let path = path.replace("[]", "");
    path == exception
        || path
            .strip_prefix(exception)
            .is_some_and(|r| r.starts_with('.'))
}

/// Identify Controller page of the fixture drive: 1 namespace, 2 LBA formats, 5 power states, 64 error log entries.
fn ctrl_page() -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    b[0..2].copy_from_slice(&0x144d_u16.to_le_bytes());
    b[2..4].copy_from_slice(&0x144d_u16.to_le_bytes());
    b[4..18].copy_from_slice(b"S6CKNS0X903238");
    b[24..50].copy_from_slice(b"SAMSUNG MZQL27T6HBLA-00A07");
    b[64..72].copy_from_slice(b"GDC59C2Q");
    b[73..76].copy_from_slice(&[0x38, 0x25, 0x00]); // IEEE OUI 0x002538
    b[77] = 7; // MDTS: 128 pages
    b[78..80].copy_from_slice(&1u16.to_le_bytes());
    b[80..84].copy_from_slice(&0x0001_0400u32.to_le_bytes()); // NVMe 1.4
    b[256..258].copy_from_slice(&0x001f_u16.to_le_bytes());
    b[260] = 0x06; // FRMW: 3 slots
    b[261] = 0x06; // LPA: command effects + extended get log page
    b[262] = 63; // ELPE 63: 64 entries of the error information log
    b[263] = 4; // NPSS
    b[266..268].copy_from_slice(&358u16.to_le_bytes()); // 85 C warning
    b[268..270].copy_from_slice(&363u16.to_le_bytes()); // 90 C critical
    b[280..296].copy_from_slice(&7_681_501_126_656u128.to_le_bytes());
    b[516..520].copy_from_slice(&1u32.to_le_bytes()); // NN
    b[520..522].copy_from_slice(&0x005f_u16.to_le_bytes());
    for (i, power) in [830u16, 450, 300, 220, 150].into_iter().enumerate() {
        let o = 2048 + 32 * i;
        b[o..o + 2].copy_from_slice(&power.to_le_bytes());
        b[o + 4..o + 8].copy_from_slice(&(i as u32 * 500).to_le_bytes());
        b[o + 8..o + 12].copy_from_slice(&(i as u32 * 5000).to_le_bytes());
    }
    b
}

/// Identify Namespace page of the fixture drive: 7.68 TB, formats 512 B (current) and 4096 B.
fn ns_page() -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    let blocks = 15_002_825_728u64;
    for off in [0, 8, 16] {
        b[off..off + 8].copy_from_slice(&blocks.to_le_bytes());
    }
    b[25] = 1; // NLBAF: 2 formats
    b[120..128].copy_from_slice(&[0x00, 0x25, 0x38, 0x91, 0x31, 0x40, 0x66, 0x07]);
    b[128..132].copy_from_slice(&[0, 0, 9, 0]); // 512 B
    b[132..136].copy_from_slice(&[0, 0, 12, 0]); // 4096 B
    b
}

/// SMART/Health log of the fixture drive: 38 C, 100 % spare, 3 % used, two sensors.
fn smart_page() -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[1..3].copy_from_slice(&311u16.to_le_bytes()); // 38 C
    b[3] = 100;
    b[4] = 10;
    b[5] = 3;
    b[32..40].copy_from_slice(&18_442_310u64.to_le_bytes());
    b[48..56].copy_from_slice(&12_980_552u64.to_le_bytes());
    b[64..72].copy_from_slice(&210_994_127u64.to_le_bytes());
    b[80..88].copy_from_slice(&160_432_009u64.to_le_bytes());
    b[96..104].copy_from_slice(&412u64.to_le_bytes());
    b[112..120].copy_from_slice(&287u64.to_le_bytes());
    b[128..136].copy_from_slice(&3106u64.to_le_bytes());
    b[144..152].copy_from_slice(&14u64.to_le_bytes());
    b[176..184].copy_from_slice(&3u64.to_le_bytes());
    b[200..202].copy_from_slice(&311u16.to_le_bytes());
    b[202..204].copy_from_slice(&315u16.to_le_bytes());
    b
}

/// Error Information log of the fixture drive: one entry with every optional field, 15 unused slots.
fn error_page() -> Vec<u8> {
    let mut b = vec![0u8; 16 * 64];
    b[0..8].copy_from_slice(&3u64.to_le_bytes());
    b[8..10].copy_from_slice(&3u16.to_le_bytes());
    b[10..12].copy_from_slice(&4660u16.to_le_bytes());
    b[12..14].copy_from_slice(&0x0001u16.to_le_bytes()); // status 0 (success), phase tag 1
    b[14..16].copy_from_slice(&0u16.to_le_bytes());
    b[16..24].copy_from_slice(&123_456_789u64.to_le_bytes());
    b[24..28].copy_from_slice(&1u32.to_le_bytes());
    b[28] = 0x42; // vendor specific
    b
}

/// Device Self-test log of the fixture drive: a clean short test and an extended test with a failed segment.
fn self_test_page() -> Vec<u8> {
    let mut b = vec![0u8; 564];
    b[4] = 0x10; // slot 0: short test, completed without error
    b[8..16].copy_from_slice(&3100u64.to_le_bytes());
    let e = 4 + 28; // slot 1
    b[e] = 0x27; // extended test, completed with failed segments
    b[e + 1] = 2; // segment 2
    b[e + 2] = 0x0f; // NSID, LBA, status code type and status code are valid
    b[e + 4..e + 12].copy_from_slice(&2000u64.to_le_bytes());
    b[e + 12..e + 16].copy_from_slice(&1u32.to_le_bytes());
    b[e + 16..e + 24].copy_from_slice(&123_456u64.to_le_bytes());
    b[e + 24] = 4;
    b[e + 25] = 3;
    b
}

fn direct_document() -> Value {
    let m = DevMeta {
        name: "nvme0n1".into(),
        pci: "0000:01:00.0".into(),
        kernel: true,
        ident: Ident::from_raw(
            b"S6CKNS0X903238",
            b"SAMSUNG MZQL27T6HBLA-00A07",
            b"GDC59C2Q",
        ),
        size_bytes: 7_681_445_979_136,
        iu_bytes: 0,
        nows_bytes: 0,
    };
    let h = Health {
        identify: Identify::parse(&ctrl_page(), &ns_page(), 1).expect("identify pages"),
        smart: Smart::parse(&smart_page()).expect("smart log"),
        error: ErrorLog::parse(&error_page()).expect("error information log"),
        self_test: Some(SelfTestLog::parse(&self_test_page()).expect("self-test log")),
    };
    let j = render_smartctl_json(&m, &h, "samsung", 1_794_303_600);
    serde_json::from_str(&j).expect("the direct document is valid JSON")
}

/// The direct route emits every key smartctl's `-x --json` emits for the device, except the listed ones.
#[test]
fn direct_document_covers_the_smartctl_x_json_nvme_schema() {
    let fixture: Value = serde_json::from_str(include_str!("data/smartctl-nvme-x.json"))
        .expect("the committed smartctl fixture is valid JSON");
    let want = paths(&fixture);
    let got = paths(&direct_document());
    // the exception list cannot rot: every entry names a path the fixture really has
    for (p, why) in EXCEPTIONS {
        assert!(
            want.iter().any(|w| covered(w, p)),
            "exception {p} ({why}) is not a key of the fixture"
        );
    }
    let missing: Vec<&String> = want
        .iter()
        .filter(|w| !EXCEPTIONS.iter().any(|(p, _)| covered(w, p)) && !got.contains(*w))
        .collect();
    assert!(
        missing.is_empty(),
        "the direct document is missing smartctl keys: {missing:#?}"
    );
    // one schema: no key beyond smartctl's and the documented extra `nvme_vendor`
    let extra: Vec<&String> = got
        .iter()
        .filter(|g| !want.contains(*g) && !covered(g, "nvme_vendor"))
        .collect();
    assert!(
        extra.is_empty(),
        "the direct document emits keys smartctl does not: {extra:#?}"
    );
}
