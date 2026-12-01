// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `inspect` and `list` name the store's at-rest encryption from the plaintext superblock head (adr 0763 point 9): the
//! cipher name and the key id (hex check value of the derived key) when `FEAT_ENCRYPTED` is set, both `null` in JSON and
//! absent in the plain row for a plain store. The tool binary is run as a black box on a `file:` device.
#![cfg(feature = "lab")]

use denc::types::Uuid;
use nvme::any::{AnyCtrl, DevSpec};
use std::path::PathBuf;
use std::process::Command;
use store::dev::MonoClock;
use store::encrypt::RootSecret;
use store::layout::{
    CIPHER_AES_256_XTS, FEAT_ENCRYPTED, MkfsParams, Superblock, mkfs, read_super_only,
};

const MIB: u64 = 1 << 20;
const OSD_UUID: [u8; 16] = [7; 16];
const CLUSTER_FSID: [u8; 16] = [9; 16];

/// Root secret of the tests: 128 bytes, the length the mon's config-key holds.
fn secret() -> Vec<u8> {
    (0..128u8)
        .map(|i| i.wrapping_mul(31).wrapping_add(7))
        .collect()
}

struct Lab {
    root: PathBuf,
    dev: PathBuf,
}

impl Lab {
    fn new(name: &str) -> Lab {
        let root = std::env::temp_dir().join(format!(
            "croit-flashstore-tool-enc-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let dev = root.join("dev.img");
        std::fs::File::create(&dev)
            .unwrap()
            .set_len(64 * MIB)
            .unwrap();
        Lab { root, dev }
    }

    fn spec(&self) -> String {
        format!("file:{}", self.dev.display())
    }

    /// A store like the OSD makes it (the tool's own mkfs needs a mon): plain, or encrypted with `root`. Returns the
    /// superblock the plaintext head holds.
    fn mkfs(&self, root: Option<&[u8]>) -> Superblock {
        let ctrl = AnyCtrl::open(&DevSpec::parse(&self.spec()).unwrap(), false).unwrap();
        let mut d = ctrl.open_queue().unwrap();
        let p = MkfsParams {
            shards: 2,
            wal_blocks: 1024,
            align_blocks: 1,
            meta_pct: 4,
            osd_fsid: OSD_UUID,
            cluster_fsid: CLUSTER_FSID,
            osd_id: 5,
            allow_volatile_cache: true,
            root_secret: root.map(|r| RootSecret::new(r.to_vec())),
            ..Default::default()
        };
        let (sb, _) = mkfs(&mut d, &mut MonoClock::default(), &p).unwrap();
        let head = read_super_only(&mut d, &mut MonoClock::default()).unwrap();
        assert_eq!(head, sb, "the plaintext head is what mkfs wrote");
        sb
    }

    /// The OSD dir `prepare` writes (`list` finds the device through it).
    fn dir(&self) -> PathBuf {
        let d = self.root.join("ceph-5");
        osddir::OsdDir {
            whoami: 5,
            osd_uuid: Uuid(OSD_UUID).to_string(),
            cluster_fsid: Uuid(CLUSTER_FSID).to_string(),
            dev: self.spec(),
            crush_device_class: "nvme".into(),
            keyring: osddir::keyring_text(5, "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="),
        }
        .write(&d)
        .unwrap();
        d
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_croit-flashstore-tool"))
            .args(args)
            .output()
            .unwrap();
        (
            o.status.code().unwrap(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    }

    fn ok(&self, args: &[&str]) -> String {
        let (c, o, e) = self.run(args);
        assert_eq!(c, 0, "{args:?}\nstdout: {o}\nstderr: {e}");
        o
    }

    fn root_arg(&self) -> String {
        self.root.to_str().unwrap().to_owned()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap_or_else(|e| panic!("not json ({e}): {s}"))
}

/// An encrypted store: `inspect` (json and the indented plain document) and `list` (json and plain row) name the cipher
/// and the key id the plaintext superblock head holds.
#[test]
fn inspect_and_list_name_the_cipher_and_key_id_of_an_encrypted_store() {
    let l = Lab::new("xts");
    let sb = l.mkfs(Some(&secret()));
    assert_ne!(sb.features & FEAT_ENCRYPTED, 0);
    assert_eq!(sb.cipher, CIPHER_AES_256_XTS);
    let key_id = store::encrypt::key_id_hex(&sb.key_id);
    l.dir();
    let (spec, root) = (l.spec(), l.root_arg());

    // inspect, json: the superblock carries the cipher name and the key id
    let v = json(&l.ok(&["inspect", "--dev", &spec, "--format", "json"]));
    assert_eq!(v["superblock"]["cipher"], "aes-256-xts", "{v}");
    assert_eq!(v["superblock"]["key_id"], key_id.as_str(), "{v}");

    // inspect, plain = the indented document: the same two fields
    let out = l.ok(&["inspect", "--dev", &spec]);
    assert!(out.contains("\"cipher\": \"aes-256-xts\""), "{out}");
    assert!(out.contains(&format!("\"key_id\": \"{key_id}\"")), "{out}");

    // list, json and the plain row
    let v = json(&l.ok(&["list", "--osd-data-root", &root, "--format", "json"]));
    assert_eq!(v[0]["cipher"], "aes-256-xts", "{v}");
    assert_eq!(v[0]["key_id"], key_id.as_str(), "{v}");
    let out = l.ok(&["list", "--osd-data-root", &root]);
    assert!(
        out.contains(&format!("cipher=aes-256-xts key-id={key_id}")),
        "{out}"
    );
}

/// A plain store: both fields are `null` in JSON and absent from the plain row — never a zero cipher name or the
/// superblock's all-zero key id.
#[test]
fn a_plain_store_reports_no_cipher_fields() {
    let l = Lab::new("plain");
    let sb = l.mkfs(None);
    assert_eq!(sb.features & FEAT_ENCRYPTED, 0);
    l.dir();
    let (spec, root) = (l.spec(), l.root_arg());

    let v = json(&l.ok(&["inspect", "--dev", &spec, "--format", "json"]));
    assert!(v["superblock"]["cipher"].is_null(), "{v}");
    assert!(v["superblock"]["key_id"].is_null(), "{v}");
    let out = l.ok(&["inspect", "--dev", &spec]);
    assert!(out.contains("\"cipher\": null"), "{out}");
    assert!(out.contains("\"key_id\": null"), "{out}");

    let v = json(&l.ok(&["list", "--osd-data-root", &root, "--format", "json"]));
    assert!(v[0]["cipher"].is_null(), "{v}");
    assert!(v[0]["key_id"].is_null(), "{v}");
    let out = l.ok(&["list", "--osd-data-root", &root]);
    assert!(!out.contains("cipher="), "{out}");
    assert!(!out.contains("key-id="), "{out}");
}
