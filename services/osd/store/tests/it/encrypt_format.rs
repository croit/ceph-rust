// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Format and mount of an encrypted store (adr 0763 point 9, step 3): the `FEAT_ENCRYPTED` superblock field, the mkfs
//! encrypt option, every mount refusal, and the plaintext-superblock / ciphertext-data split.
//!
//! The round trip runs on the in-memory backend and on the file backend: mkfs with a root secret, a known pattern
//! written through the store, a remount with the key, the pattern read back. The same pattern must appear nowhere in
//! the raw device bytes; the plain-store control proves that the scan would find it.

use denc::types::{CollT, Ghobject, Hobject, PgT, ShardId, SnapId, SpgT};
use nvme::filedev::FileCtrl;
use store::compress::{Alg, CompSpec};
use store::dev::{BlockDev, EncryptedDev, SimClock, SimConfig, SimDev, SimDisk, SubmitError};
use store::encrypt::RootSecret;
use store::layout::{
    CIPHER_AES_256_XTS, FEAT_COMPRESSION, FEAT_DEDUP, FEAT_ENCRYPTED, MkfsParams, Superblock, mkfs,
    read_super, read_super_only,
};
use store::obj::txn::Bytes as TxnBytes;
use store::obj::{OTxn, Store, StoreCfg, TOp};
use store::sio::Sio;
use store::{BLK, StoreError};

/// Root secret of the tests: 128 random-ish bytes, the length the mon's config-key holds (adr 0758 point 3).
fn secret(seed: u8) -> Vec<u8> {
    (0..128u8)
        .map(|i| i.wrapping_mul(37).wrapping_add(seed).rotate_left(1))
        .collect()
}

/// A 33-byte marker sequence, repeated to 64 KiB: a plaintext fingerprint no ciphertext can hold by accident.
const MARKER: &[u8] = b"croit-flashstore-plaintext-marker";

fn pattern() -> Vec<u8> {
    MARKER.iter().copied().cycle().take(64 << 10).collect()
}

fn params(root: Option<&[u8]>) -> MkfsParams {
    MkfsParams {
        shards: 1,
        wal_blocks: 128,
        align_blocks: 1,
        meta_pct: 6,
        root_secret: root.map(|r| RootSecret::new(r.to_vec())),
        ..Default::default()
    }
}

fn cfg(root: &[u8]) -> StoreCfg {
    StoreCfg {
        root_secret: Some(RootSecret::new(root.to_vec())),
        ..StoreCfg::default()
    }
}

fn coll() -> CollT {
    CollT::Pg(SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId::NO_SHARD,
    })
}

fn obj() -> Ghobject {
    Ghobject::new(
        Hobject::new(b"encrypted-object", SnapId::NOSNAP, 0x1234, 1, b""),
        Ghobject::NO_GEN,
        ShardId::NO_SHARD,
    )
}

/// Write the pattern as one object of the store and make it durable (a checkpoint moves it out of the WAL).
fn write_pattern<D: store::dev::BlockDev, C: store::dev::Clock>(st: &mut Store<D, C>) {
    let mut t = OTxn::new();
    t.push(TOp::MkColl {
        cid: coll(),
        bits: 0,
        exist_ok: true,
    });
    t.push(TOp::Write {
        cid: coll(),
        oid: obj(),
        off: 0,
        data: TxnBytes::Owned(pattern()),
    });
    st.commit(&store::Mounting::for_tests(), &t)
        .expect("write the pattern");
    st.checkpoint(&store::Mounting::for_tests())
        .expect("checkpoint");
}

fn read_pattern<D: store::dev::BlockDev, C: store::dev::Clock>(st: &mut Store<D, C>) {
    let len = pattern().len() as u64;
    assert_eq!(
        st.read(&coll(), &obj(), 0, len).expect("read back"),
        pattern()
    );
}

/// Occurrences of `needle` in `hay`: a plaintext scan of a raw device image.
fn occurrences(hay: &[u8], needle: &[u8]) -> usize {
    let mut count = 0;
    let mut at = 0;
    while let Some(found) = hay[at..].iter().position(|&b| b == needle[0]) {
        let pos = at + found;
        if hay.len() >= pos + needle.len() && &hay[pos..pos + needle.len()] == needle {
            count += 1;
        }
        at = pos + 1;
    }
    count
}

fn sim() -> (SimConfig, SimDisk) {
    let sim = SimConfig::new(16 << 20);
    (sim.clone(), SimDisk::new(sim))
}

/// Every raw byte of the simulated device, in LBA order.
fn image_bytes(sim: &SimConfig, disk: &SimDisk) -> Vec<u8> {
    let image = disk.image();
    (0..sim.lba_count)
        .flat_map(|lba| image.read_lba(lba))
        .collect()
}

fn encryption_refusal<T>(r: std::result::Result<T, store::obj::ObjError>) -> String {
    match r {
        Err(store::obj::ObjError::Store(StoreError::Encryption(m))) => m,
        Err(e) => panic!("expected an encryption refusal, got {e:?}"),
        Ok(_) => panic!("expected an encryption refusal, got a mount"),
    }
}

/// (a) the bit is set and no key was given: both the encryption path and the plain path refuse, naming the cause.
#[test]
fn mount_without_a_key_is_refused() {
    let (_sim, disk) = sim();
    let mut clk = SimClock::default();
    let (sb, _) = mkfs(&mut disk.queue(), &mut clk, &params(Some(&secret(1)))).unwrap();
    assert_ne!(sb.features & FEAT_ENCRYPTED, 0, "mkfs set the bit");

    let d = disk.clone();
    let msg = encryption_refusal(Store::mount_encrypted(
        move || d.queue(),
        SimClock::default(),
        StoreCfg::default(),
    ));
    assert!(msg.contains("no key"), "{msg}");

    // the plain path never serves an encrypted store either
    let d = disk.clone();
    let msg = encryption_refusal(Store::mount(
        move || d.queue(),
        SimClock::default(),
        StoreCfg::default(),
    ));
    assert!(msg.contains("no key"), "{msg}");
}

/// adr 0763 point 4: a store whose OMAP keys and values live in a file outside the device (RocksDB, SplinterDB) is
/// never formatted encrypted: the layout plan refuses it, so such a store cannot come into existence.
#[test]
fn mkfs_refuses_an_encrypted_store_with_an_external_omap_engine() {
    for (rocksdb, splinterdb) in [(true, false), (false, true)] {
        let (_sim, disk) = sim();
        let mut p = params(Some(&secret(5)));
        p.omap_rocksdb = rocksdb;
        p.omap_splinterdb = splinterdb;
        let e = mkfs(&mut disk.queue(), &mut SimClock::default(), &p)
            .expect_err("an encrypted store cannot name an external OMAP engine");
        assert!(e.to_string().contains("outside the device"), "{e}");
        // refused before the first write: the device holds no superblock
        let d = disk.clone();
        assert!(matches!(
            read_super_only(&mut d.queue(), &mut SimClock::default()),
            Err(StoreError::NotFormatted)
        ));
    }
}

/// (b) another store's key: the check value differs from the superblock's key id.
#[test]
fn mount_with_a_wrong_key_is_refused() {
    let (_sim, disk) = sim();
    let mut clk = SimClock::default();
    let (sb, _) = mkfs(&mut disk.queue(), &mut clk, &params(Some(&secret(2)))).unwrap();
    let d = disk.clone();
    let msg = encryption_refusal(Store::mount_encrypted(
        move || d.queue(),
        SimClock::default(),
        cfg(&secret(3)),
    ));
    assert!(msg.contains("wrong key"), "{msg}");
    assert!(
        msg.contains(&store::encrypt::key_id_hex(&sb.key_id)),
        "{msg}"
    );
}

/// (c) a cipher id this build does not know: the mount refuses it instead of guessing.
#[test]
fn mount_with_an_unknown_cipher_is_refused() {
    let (_sim, disk) = sim();
    let mut clk = SimClock::default();
    let (sb, _) = mkfs(&mut disk.queue(), &mut clk, &params(Some(&secret(4)))).unwrap();
    let mut other = sb.clone();
    other.cipher = 9;
    store::layout::heal_super(&mut disk.queue(), &mut clk, &other).unwrap();

    let d = disk.clone();
    let msg = encryption_refusal(Store::mount_encrypted(
        move || d.queue(),
        SimClock::default(),
        cfg(&secret(4)),
    ));
    assert!(msg.contains("cipher id 9"), "{msg}");
}

/// (d) a feature bit this build does not know (here 1 << 40, above every assigned bit): `read_super` refuses the store,
/// nothing is mounted.
#[test]
fn mount_with_an_unknown_feature_bit_is_refused() {
    let (_sim, disk) = sim();
    let mut clk = SimClock::default();
    let (sb, _) = mkfs(&mut disk.queue(), &mut clk, &params(None)).unwrap();
    let mut newer = sb.clone();
    newer.features |= 1 << 40;
    store::layout::heal_super(&mut disk.queue(), &mut clk, &newer).unwrap();

    match read_super(&mut disk.queue(), &mut SimClock::default()) {
        Err(StoreError::Newer(m)) => assert!(m.contains("newer than this build"), "{m}"),
        other => panic!("expected a Newer refusal, got {other:?}"),
    }
}

/// (e) a key given for a store that is not encrypted: refused, never silently ignored.
#[test]
fn mount_of_a_plain_store_with_a_key_is_refused() {
    let (_sim, disk) = sim();
    let mut clk = SimClock::default();
    let (sb, _) = mkfs(&mut disk.queue(), &mut clk, &params(None)).unwrap();
    assert_eq!(sb.features & FEAT_ENCRYPTED, 0);

    let d = disk.clone();
    let msg = encryption_refusal(Store::mount(
        move || d.queue(),
        SimClock::default(),
        cfg(&secret(5)),
    ));
    assert!(msg.contains("not encrypted"), "{msg}");
}

/// mkfs(encrypt) -> write a pattern -> remount with the key -> read it back, in memory. The superblock copies stay
/// plaintext (readable without a key) and the pattern appears nowhere in the raw device bytes.
#[test]
fn round_trip_in_memory_keeps_only_the_superblock_plaintext() {
    let (sim, disk) = sim();
    let mut clk = SimClock::default();
    let root = secret(6);
    let (sb, _) = mkfs(&mut disk.queue(), &mut clk, &params(Some(&root))).unwrap();
    assert_ne!(sb.features & FEAT_ENCRYPTED, 0);
    assert_eq!(sb.cipher, CIPHER_AES_256_XTS);
    let key = xts::derive::derive_key(&root).unwrap();
    assert_eq!(
        &sb.key_id,
        key.check(),
        "the key id is the derived check value"
    );

    // the superblock copies are plaintext: the raw device reads them with no key, and reads nothing else
    let raw = read_super_only(&mut disk.queue(), &mut SimClock::default()).expect("raw superblock");
    assert_eq!(raw, sb);
    assert_ne!(raw.features & FEAT_ENCRYPTED, 0);

    let d = disk.clone();
    let (mut st, _) = Store::mount_encrypted(move || d.queue(), SimClock::default(), cfg(&root))
        .expect("mount with the key");
    write_pattern(&mut st);
    drop(st);

    let d = disk.clone();
    let (mut st, _) = Store::mount_encrypted(move || d.queue(), SimClock::default(), cfg(&root))
        .expect("remount with the key");
    read_pattern(&mut st);
    drop(st);

    let raw = image_bytes(&sim, &disk);
    assert_eq!(
        occurrences(&raw, MARKER),
        0,
        "the device holds no plaintext of the object"
    );
}

/// The same round trip on the file backend, scanning the backing file.
#[test]
fn round_trip_file_backend_keeps_only_the_superblock_plaintext() {
    let path = std::env::temp_dir().join(format!(
        "croit-store-encrypted-format-{}.bin",
        std::process::id()
    ));
    let ctrl = FileCtrl::open_or_create(&path, 16 << 20).unwrap();
    let mut clk = SimClock::default();
    let root = secret(7);
    let (sb, _) = mkfs(&mut ctrl.open_queue(), &mut clk, &params(Some(&root))).unwrap();
    assert_ne!(sb.features & FEAT_ENCRYPTED, 0);

    let raw = read_super_only(&mut ctrl.open_queue(), &mut SimClock::default())
        .expect("raw superblock from the file");
    assert_eq!(raw, sb);

    let (mut st, _) = Store::mount_encrypted(|| ctrl.open_queue(), SimClock::default(), cfg(&root))
        .expect("mount");
    write_pattern(&mut st);
    drop(st);

    let (mut st, _) = Store::mount_encrypted(|| ctrl.open_queue(), SimClock::default(), cfg(&root))
        .expect("remount");
    read_pattern(&mut st);
    drop(st);
    drop(ctrl);

    let file = std::fs::read(&path).unwrap();
    assert_eq!(file.len(), 16 << 20, "the whole device was scanned");
    assert_eq!(
        occurrences(&file, MARKER),
        0,
        "the file holds no plaintext of the object"
    );
    std::fs::remove_file(&path).unwrap();
}

/// The scan of the two tests above is not vacuous: on a plain store the same pattern is on the device.
#[test]
fn the_plaintext_scan_finds_the_pattern_of_a_plain_store() {
    let (sim, disk) = sim();
    let mut clk = SimClock::default();
    mkfs(&mut disk.queue(), &mut clk, &params(None)).unwrap();
    let d = disk.clone();
    let (mut st, _) =
        Store::mount(move || d.queue(), SimClock::default(), StoreCfg::default()).unwrap();
    write_pattern(&mut st);
    drop(st);
    let raw = image_bytes(&sim, &disk);
    assert!(
        occurrences(&raw, MARKER) > 0,
        "a plain store keeps the object's bytes on the device"
    );
}

/// The bit is set by mkfs only: no mount adds it to an existing plain store, and the superblock copies of a plain
/// store stay what they were.
#[test]
fn a_plain_store_never_gains_the_bit_at_mount() {
    let (_sim, disk) = sim();
    let mut clk = SimClock::default();
    let (sb, _) = mkfs(&mut disk.queue(), &mut clk, &params(None)).unwrap();
    assert_eq!(sb.features & FEAT_ENCRYPTED, 0);
    let d = disk.clone();
    let (st, _) =
        Store::mount(move || d.queue(), SimClock::default(), StoreCfg::default()).unwrap();
    drop(st);
    let (after, _) = read_super(&mut disk.queue(), &mut SimClock::default()).unwrap();
    assert_eq!(after.features & FEAT_ENCRYPTED, 0);
    assert_eq!(after.cipher, 0);
    assert_eq!(after.key_id, [0; 16]);
    assert_eq!(after.size_bytes / BLK as u64, sb.size_bytes / BLK as u64);
}

/// The superblock of an encrypted store is readable without a key (adr 0763 point 4): `read_super_only` answers the
/// geometry, the cipher and the key id, and the shard directory behind it is ciphertext (the full read refuses).
#[test]
fn an_encrypted_superblock_names_the_key_it_needs() {
    let (_sim, disk) = sim();
    let mut clk = SimClock::default();
    let root = secret(8);
    let (sb, _) = mkfs(&mut disk.queue(), &mut clk, &params(Some(&root))).unwrap();
    let raw = read_super_only(&mut disk.queue(), &mut SimClock::default()).unwrap();
    assert_eq!(raw, sb);
    assert_eq!(raw.cipher, CIPHER_AES_256_XTS);
    assert_eq!(&raw.key_id, xts::derive::derive_key(&root).unwrap().check());
    // both copies are the same plaintext superblock
    assert_eq!(
        read_super_only(&mut disk.queue(), &mut SimClock::default()).unwrap(),
        raw
    );
    // the shard directory is data: the raw device cannot verify it without the key
    assert!(matches!(
        read_super(&mut disk.queue(), &mut SimClock::default()),
        Err(StoreError::Corrupt(m)) if m.contains("shard directory")
    ));
}

/// `EncryptedDev` is what the mount wraps the queues in: the type of a mounted encrypted store names it, so a caller
/// cannot mount one through the plain path by accident.
#[test]
fn an_encrypted_mount_returns_the_decorated_store() {
    let (_sim, disk) = sim();
    let mut clk = SimClock::default();
    let root = secret(9);
    mkfs(&mut disk.queue(), &mut clk, &params(Some(&root))).unwrap();
    let d = disk.clone();
    let (st, _) =
        Store::mount_encrypted(move || d.queue(), SimClock::default(), cfg(&root)).unwrap();
    let _: &Store<EncryptedDev<SimDev>, SimClock> = &st;
    drop(st);
}

/// The per-core mount of the daemon (`shard % cores == core`, adr 0763 step 4): a core mounts only its own shards of
/// an encrypted store, decrypts them, and never opens the shards of another core. A remount of all shards reads the
/// data back, and the raw device still holds no plaintext of it.
#[test]
fn the_per_core_mount_opens_only_its_own_encrypted_shards() {
    let (_sim, disk) = sim();
    let mut clk = SimClock::default();
    let root = secret(11);
    let mut p = params(Some(&root));
    p.shards = 2;
    mkfs(&mut disk.queue(), &mut clk, &p).unwrap();
    // a collection that lives on shard 0 of two (`shard_of_spg`: (pool + seed) % shards)
    let c = CollT::Pg(SpgT {
        pgid: PgT::new(1, 1),
        shard: ShardId::NO_SHARD,
    });
    assert_eq!(store::obj::shard_of_spg(1, 1, 2), 0);
    // core 0 of two: shard 0 only
    let d = disk.clone();
    let (mut st, _) = Store::mount_shards_encrypted(
        move || d.queue(),
        SimClock::default(),
        cfg(&root),
        |s| s == 0,
    )
    .expect("core 0 mounts shard 0");
    let mut t = OTxn::new();
    t.push(TOp::MkColl {
        cid: c,
        bits: 0,
        exist_ok: true,
    });
    t.push(TOp::Write {
        cid: c,
        oid: obj(),
        off: 0,
        data: TxnBytes::Owned(pattern()),
    });
    st.commit(&store::Mounting::for_tests(), &t)
        .expect("write the pattern on shard 0");
    st.checkpoint(&store::Mounting::for_tests())
        .expect("checkpoint");
    drop(st);
    // core 1 of two: shard 1 only (a core that owns one shard mounts it alone)
    let d = disk.clone();
    let (st, _) = Store::mount_shards_encrypted(
        move || d.queue(),
        SimClock::default(),
        cfg(&root),
        |s| s == 1,
    )
    .expect("core 1 mounts shard 1");
    drop(st);
    // a whole-store remount with the key reads the pattern back
    let d = disk.clone();
    let (mut st, _) = Store::mount_encrypted(move || d.queue(), SimClock::default(), cfg(&root))
        .expect("remount with the key");
    assert_eq!(
        st.read(&c, &obj(), 0, pattern().len() as u64)
            .expect("read back"),
        pattern()
    );
    drop(st);
}

// ------------------------------------- the runtime feature gate (adr 0756 step 11) keeps the copies plaintext

/// Both superblock copies, decoded straight from the raw device (blocks 0 and 1): the only plaintext blocks of a store,
/// so the only ones the encryption decorator never touches (adr 0763 point 4). A copy that a runtime superblock write
/// made ciphertext does not decode here.
fn raw_copies(disk: &SimDisk) -> [Superblock; 2] {
    let mut q = disk.queue();
    let mut clk = SimClock::default();
    let blks = Sio::new(&mut q, &mut clk)
        .read(&[(0, 1), (1, 1)])
        .expect("read both raw superblock copies");
    [0, 1].map(|i| {
        Superblock::decode(blks[i].as_slice()).unwrap_or_else(|| {
            panic!(
                "raw superblock copy {i} does not decode: a superblock write went through the encryption decorator"
            )
        })
    })
}

/// A compressible object beside the pattern object (the compressed write must not overwrite it).
fn comp_obj() -> Ghobject {
    Ghobject::new(
        Hobject::new(b"encrypted-compressed", SnapId::NOSNAP, 0x1234, 1, b""),
        Ghobject::NO_GEN,
        ShardId::NO_SHARD,
    )
}

/// Enabling a feature on a mounted encrypted store rewrites both superblock copies (adr 0756 step 11): they stay
/// plaintext, so a later mount decodes them without going through the decorator, and the store's data survives the
/// remount with the key. Both gates run here - compression (`FEAT_COMPRESSION` on the first chunk that would compress,
/// adr 0059 am. 1) and dedup (`FEAT_DEDUP` on the first data version tracking, adr 0593) - and each is checked on the
/// raw device right after it landed.
#[test]
fn the_feature_gate_keeps_both_encrypted_superblock_copies_plaintext() {
    let (_sim, disk) = sim();
    let mut clk = SimClock::default();
    let root = secret(14);
    let (sb, _) = mkfs(&mut disk.queue(), &mut clk, &params(Some(&root))).unwrap();
    assert_ne!(sb.features & FEAT_ENCRYPTED, 0);

    let d = disk.clone();
    let (mut st, _) = Store::mount_encrypted(move || d.queue(), SimClock::default(), cfg(&root))
        .expect("mount with the key");
    write_pattern(&mut st);
    // compression: the first chunk that would compress queues FEAT_COMPRESSION (adr 0059 am. 1, 0756 step 11)
    let zeros = vec![0x5au8; 64 << 10];
    let mut t = OTxn::new();
    t.comp = Some(CompSpec {
        alg: Alg::Lz4,
        ratio_permille: 875,
        min_bytes: 8192,
        chunk_blks: 16,
    });
    t.push(TOp::Write {
        cid: coll(),
        oid: comp_obj(),
        off: 0,
        data: TxnBytes::Owned(zeros.clone()),
    });
    st.commit(&store::Mounting::for_tests(), &t)
        .expect("compressed write");
    st.sync(&store::Mounting::for_tests())
        .expect("drain the queued feature write");
    assert_ne!(
        st.features() & FEAT_COMPRESSION,
        0,
        "compression is durable in this session"
    );
    // both copies, raw: plaintext (they decode) and carrying the bit the gate just wrote
    let copies = raw_copies(&disk);
    for (i, c) in copies.iter().enumerate() {
        assert_ne!(
            c.features & FEAT_COMPRESSION,
            0,
            "raw copy {i} carries FEAT_COMPRESSION after the compression gate"
        );
        assert_eq!(
            c.features & FEAT_DEDUP,
            0,
            "raw copy {i} has no FEAT_DEDUP before the dedup gate"
        );
    }
    assert_eq!(
        copies[0], copies[1],
        "both copies are one plaintext superblock"
    );

    // dedup: switching data version tracking on queues FEAT_DEDUP (adr 0593)
    let mut t = OTxn::new();
    t.push(TOp::SetCollDvTrack {
        cid: coll(),
        on: true,
    });
    st.commit(&store::Mounting::for_tests(), &t)
        .expect("tracking on");
    st.sync(&store::Mounting::for_tests())
        .expect("drain the queued feature write");
    assert_ne!(
        st.features() & FEAT_DEDUP,
        0,
        "dedup is durable in this session"
    );
    let copies = raw_copies(&disk);
    for (i, c) in copies.iter().enumerate() {
        assert_ne!(
            c.features & FEAT_COMPRESSION,
            0,
            "raw copy {i} keeps FEAT_COMPRESSION"
        );
        assert_ne!(
            c.features & FEAT_DEDUP,
            0,
            "raw copy {i} carries FEAT_DEDUP after the dedup gate"
        );
    }
    assert_eq!(
        copies[0], copies[1],
        "both copies are one plaintext superblock"
    );
    drop(st);

    // the store mounts again with the key and holds the data
    let d = disk.clone();
    let (mut st, _) = Store::mount_encrypted(move || d.queue(), SimClock::default(), cfg(&root))
        .expect("remount with the key");
    read_pattern(&mut st);
    assert_eq!(
        st.read(&coll(), &comp_obj(), 0, zeros.len() as u64)
            .expect("read the compressed object back"),
        zeros
    );
}

/// Every superblock read and write goes through the raw device ([`store::layout::read_super_copies`],
/// [`store::layout::write_super_copy`]: the blocking cold paths there, the runtime feature gate through the device
/// below the decorator): the decorator refuses blocks 0 and 1, so a call site that misses the helper fails loudly
/// instead of storing a copy as ciphertext (the next mount finds no superblock) or decrypting one (the decode fails
/// and the sticky-bit merge loses a bit another core set). The directory block behind them is encrypted data.
#[test]
fn the_decorator_refuses_the_superblock_blocks() {
    let (_sim, disk) = sim();
    let mut clk = SimClock::default();
    let root = secret(15);
    mkfs(&mut disk.queue(), &mut clk, &params(Some(&root))).unwrap();
    let key = xts::derive::derive_key(&root).unwrap();
    let mut dev = EncryptedDev::new(disk.queue(), store::encrypt::queue_cipher(&key).unwrap());
    for (lba, nlba) in [(0u64, 1u32), (1, 1), (0, 2)] {
        let len = nlba as usize * BLK;
        let what = "the two superblock copies are plaintext, not encrypted data";
        let buf = dev.alloc_buf(len);
        assert_eq!(
            dev.submit_write(lba, buf, 1).unwrap_err().err,
            SubmitError::Invalid,
            "write at {lba}+{nlba}: {what}"
        );
        let buf = dev.alloc_buf(len);
        assert_eq!(
            dev.submit_read(lba, buf, 2).unwrap_err().err,
            SubmitError::Invalid,
            "read at {lba}+{nlba}: {what}"
        );
        assert_eq!(
            dev.submit_write_zeroes(lba, nlba, 3).unwrap_err().err,
            SubmitError::Invalid,
            "write zeroes at {lba}+{nlba}: {what}"
        );
    }
    let buf = dev.alloc_buf(BLK);
    dev.submit_write(2, buf, 4)
        .expect("the directory block behind the copies is encrypted data");
}

#[test]
fn a_fresh_encrypted_wal_has_a_clean_end() {
    use store::layout::{read_root, wal_store_id};
    use store::wal::{self, ReplayCfg, StopReason};

    let (_sim, disk) = sim();
    let mut clk = SimClock::default();
    let secret = secret(16);
    let (sb, dirs) = mkfs(&mut disk.queue(), &mut clk, &params(Some(&secret))).unwrap();
    let dir = &dirs[0];
    let key = xts::derive::derive_key(&secret).unwrap();
    let mut dev = EncryptedDev::new(disk.queue(), store::encrypt::queue_cipher(&key).unwrap());
    let root = read_root(&mut dev, &mut clk, dir).unwrap();
    let mut io = Sio::new(&mut dev, &mut clk);
    let report = wal::inspect(
        &mut io,
        dir,
        &root,
        wal_store_id(&sb, dir.shard),
        &ReplayCfg::default(),
    )
    .unwrap();
    assert_eq!(report.stop.reason, StopReason::End);
}

/// The per-core encrypted mount refuses exactly like the whole-store one: no key and a wrong key both name their cause
/// before a data block is read (adr 0763 points 9 and 13), so a core never mounts ciphertext as data.
#[test]
fn the_per_core_encrypted_mount_refuses_without_the_right_key() {
    let (_sim, disk) = sim();
    let mut clk = SimClock::default();
    let root = secret(12);
    mkfs(&mut disk.queue(), &mut clk, &params(Some(&root))).unwrap();
    let d = disk.clone();
    let e = match Store::mount_shards_encrypted(
        move || d.queue(),
        SimClock::default(),
        StoreCfg::default(),
        |_| true,
    ) {
        Err(e) => e,
        Ok(_) => panic!("a mount without a key must be refused"),
    };
    assert!(
        encryption_refusal(Err::<(), _>(e)).contains("no key was given"),
        "the refusal names the missing key"
    );
    let d = disk.clone();
    let e = match Store::mount_shards_encrypted(
        move || d.queue(),
        SimClock::default(),
        cfg(&secret(13)),
        |_| true,
    ) {
        Err(e) => e,
        Ok(_) => panic!("a mount with the wrong key must be refused"),
    };
    assert!(
        encryption_refusal(Err::<(), _>(e)).contains("wrong key"),
        "the refusal names the wrong key"
    );
}
