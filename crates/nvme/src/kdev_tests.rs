// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! `kernel:` backend tests: identify parsing, geometry rules, command layout, and IO through the device ring on an
//! O_DIRECT file (direct mode). Passthrough IO needs a real namespace: internal/baremetal/kvnme-func.sh, or
//! `KDEV_TEST_NG=/dev/ngXnY` for the in-flight demote test (opened exclusively, its first 64 KiB backed up and
//! restored on every exit path).
use super::*;

/// OPTPERF encoding `01b` (NSFEAT bit 4): the namespace reports NPWG/NPWA/NOWS itself.
const NSFEAT_OPTPERF: u8 = 0x10;

fn pages() -> (Vec<u8>, Vec<u8>) {
    let (mut c, mut n) = (vec![0u8; 4096], vec![0u8; 4096]);
    c[77] = 5; // MDTS 2^5 pages = 128 KiB
    c[520] = 0b1100; // ONCS: DSM + write zeroes
    c[525] = 0; // no volatile write cache
    c[526..528].copy_from_slice(&7u16.to_le_bytes()); // AWUN 8 LBAs
    c[528..530].copy_from_slice(&0u16.to_le_bytes()); // AWUPF 1 LBA
    n[0..8].copy_from_slice(&1_000_000u64.to_le_bytes());
    n[25] = 1; // two formats
    n[26] = 1; // current = format 1
    n[128..132].copy_from_slice(&(9u32 << 16).to_le_bytes()); // format 0: 512+0
    n[132..136].copy_from_slice(&(12u32 << 16).to_le_bytes()); // format 1: 4096+0
    (c, n)
}

#[test]
fn identify_pages_parse() {
    let (c, mut n) = pages();
    let id = parse_ident(&c, &n);
    assert_eq!(
        (id.nsze, id.data_bytes, id.meta_bytes, id.pi, id.lbaf),
        (1_000_000, 4096, 0, 0, 1)
    );
    assert_eq!(
        (id.awupf, id.awun, id.vwc, id.dsm, id.write_zeroes, id.mdts),
        (1, 8, false, true, true, 5)
    );
    // namespace atomic values win when NSFEAT bit 1 is set
    n[24] = 0x2;
    n[34..36].copy_from_slice(&15u16.to_le_bytes());
    n[36..38].copy_from_slice(&3u16.to_le_bytes());
    let id = parse_ident(&c, &n);
    assert_eq!((id.awupf, id.awun), (4, 16));
    // metadata format, PI, high index bits (FLBAS 6:5)
    n[26] = 0x20 | 0x1; // index 0x11 = 17
    n[128 + 4 * 17..128 + 4 * 18].copy_from_slice(&((12u32 << 16) | 64).to_le_bytes());
    n[29] = 1;
    let id = parse_ident(&c, &n);
    assert_eq!(
        (id.lbaf, id.data_bytes, id.meta_bytes, id.pi),
        (17, 4096, 64, 1)
    );
}

/// QLC indirection unit: NPWG (preferred write granularity) and NPWA (preferred write alignment) are 0's based and
/// define the namespace's write granularity only while the NSFEAT OPTPERF field (bits 5:4) is `01b` or `10b`.
/// `iu_bytes` = the larger of the two plus one logical block times the LBA size; 0 = absent.
#[test]
fn iu_bytes_decodes_npwg_npwa() {
    let (c, mut n) = pages();
    let set_np = |n: &mut Vec<u8>, offset: usize, v: u16| {
        n[offset..offset + 2].copy_from_slice(&v.to_le_bytes());
    };
    // OPTPERF clear: the fields are reserved, whatever they hold
    set_np(&mut n, IDENT_NS_NPWG, 3);
    set_np(&mut n, IDENT_NS_NPWA, 7);
    assert_eq!(parse_ident(&c, &n).iu_bytes, 0, "OPTPERF clear = absent");
    // OPTPERF set, NPWG = 3 = 4 logical blocks of 4096 B = 16 KiB (the QLC indirection unit)
    n[24] = NSFEAT_OPTPERF;
    set_np(&mut n, IDENT_NS_NPWA, 0);
    assert_eq!(parse_ident(&c, &n).iu_bytes, 16 << 10);
    // the larger of NPWG and NPWA wins
    set_np(&mut n, IDENT_NS_NPWA, 7);
    assert_eq!(parse_ident(&c, &n).iu_bytes, 32 << 10);
    // 0's based: 0 means one logical block. A 4 KiB TLC namespace that sets OPTPERF with both fields 0 reports the LBA
    // size, not "absent"; absent (0) means no usable Identify and is the only value a consumer maps to the LBA size.
    set_np(&mut n, IDENT_NS_NPWG, 0);
    set_np(&mut n, IDENT_NS_NPWA, 0);
    assert_eq!(parse_ident(&c, &n).iu_bytes, 4096);
    // NOWS follows the same rule (8 logical blocks here)
    set_np(&mut n, IDENT_NS_NOWS, 7);
    assert_eq!(parse_ident(&c, &n).nows_bytes, 32 << 10);
    n[24] = 0;
    assert_eq!(parse_ident(&c, &n).nows_bytes, 0, "OPTPERF clear = absent");
}

/// NVM Command Set 1.1 defines OPTPERF as NSFEAT bits 5:4: NPWG/NPWA/NOWS are valid for `01b` and `10b`, reserved for
/// `00b` and the reserved encoding `11b` (their value carries no meaning then).
#[test]
fn iu_bytes_decodes_both_optperf_encodings() {
    let (c, mut n) = pages();
    n[IDENT_NS_NPWG..IDENT_NS_NPWG + 2].copy_from_slice(&3u16.to_le_bytes()); // 4 logical blocks
    n[IDENT_NS_NOWS..IDENT_NS_NOWS + 2].copy_from_slice(&7u16.to_le_bytes()); // 8 logical blocks
    for nsfeat in [0x10u8, 0x20] {
        n[24] = nsfeat;
        let id = parse_ident(&c, &n);
        assert_eq!(
            (id.iu_bytes, id.nows_bytes),
            (16 << 10, 32 << 10),
            "NSFEAT {nsfeat:#04x} is a valid OPTPERF encoding"
        );
    }
    for nsfeat in [0x00u8, 0x30] {
        n[24] = nsfeat;
        let id = parse_ident(&c, &n);
        assert_eq!(
            (id.iu_bytes, id.nows_bytes),
            (0, 0),
            "NSFEAT {nsfeat:#04x}: the fields are reserved and ignored even when non-zero"
        );
    }
}

/// The geometry every queue handle reports carries the indirection unit (the store sizes its writes against it); the
/// sysfs fallback has no Identify Namespace and reports it absent (0) instead of inventing one.
#[test]
fn geometry_carries_the_indirection_unit() {
    let (c, mut n) = pages();
    n[24] = NSFEAT_OPTPERF;
    n[IDENT_NS_NPWG..IDENT_NS_NPWG + 2].copy_from_slice(&3u16.to_le_bytes());
    let id = parse_ident(&c, &n);
    let g = geometry_of(&id, Mode::Direct, None);
    assert_eq!((g.lba_size, g.iu_bytes), (4096, 16384));
    let d = sysfs(
        "iu",
        &[
            ("queue/logical_block_size", "4096\n"),
            ("size", "16777216\n"),
        ],
    );
    let g = geometry_of(&sysfs_ident(&d).unwrap(), Mode::Direct, None);
    assert_eq!((g.lba_size, g.iu_bytes), (4096, 0));
    let _ = std::fs::remove_dir_all(&d);
}

/// Fake sysfs block directory of one namespace.
fn sysfs(tag: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("kdev-sysfs-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    for (f, c) in files {
        let p = d.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, c).unwrap();
    }
    d
}

/// Kernel without unprivileged passthrough (RHEL 9 5.14 as user ceph): the geometry from sysfs equals what Identify gives
/// for the store's purposes (4096+0, capacity, VWC, DSM / write zeroes), atomic unit 1 LBA.
#[test]
fn sysfs_ident_without_passthrough() {
    let base = [
        ("queue/logical_block_size", "4096\n"),
        ("size", "16777216\n"), // 8 GiB in 512-byte sectors
        ("queue/write_cache", "write back\n"),
        ("queue/discard_max_hw_bytes", "2199023255040\n"),
        ("queue/write_zeroes_max_bytes", "0\n"),
    ];
    let d = sysfs("plain", &base);
    let id = sysfs_ident(&d).unwrap();
    assert_eq!(
        (id.nsze, id.data_bytes, id.meta_bytes, id.pi),
        (2 << 20, 4096, 0, 0)
    );
    assert_eq!((id.awupf, id.awun, id.mdts), (1, 1, 0));
    assert!(id.vwc && id.dsm && !id.write_zeroes);
    let g = geometry_of(&id, Mode::Direct, Some(512));
    assert_eq!((g.lba_size, g.lba_count, g.awupf_lbas), (4096, 2 << 20, 1));
    assert!(g.vwc && !g.dealloc);
    let _ = std::fs::remove_dir_all(&d);
    // PI / metadata the kernel exposes = integrity profile: refused by the format check like an Identify format
    let mut pi = base.to_vec();
    pi.push(("integrity/tuple_size", "8\n"));
    pi[2] = ("queue/write_cache", "write through\n");
    let d = sysfs("pi", &pi);
    let id = sysfs_ident(&d).unwrap();
    assert_eq!((id.meta_bytes, id.pi, id.vwc), (8, 1, false));
    let _ = std::fs::remove_dir_all(&d);
    // a format the kernel hides (capacity 0) and a missing sysfs file are clear errors
    let mut hidden = base.to_vec();
    hidden[1] = ("size", "0\n");
    let d = sysfs("hidden", &hidden);
    assert!(sysfs_ident(&d).unwrap_err().contains("capacity 0"));
    let _ = std::fs::remove_dir_all(&d);
    // an unreadable write_cache counts as volatile (writes carry DSYNC)
    let d = sysfs("nocache", &[base[0], base[1]]);
    assert!(sysfs_ident(&d).unwrap().vwc);
    let _ = std::fs::remove_dir_all(&d);
    let d = sysfs("nosize", &base[..1]);
    assert!(
        sysfs_ident(&d)
            .unwrap_err()
            .contains("sysfs size not readable")
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// ECNV-1: with Identify refused, `queue/write_cache` "write through" is a kernel setting, not proof that the drive has
/// no volatile cache (the rule `klinear::identified_backing` enforces for mapped storage). The sysfs fallback is
/// therefore unattested, and the geometry passes that on: a store that records PLP refuses to run on it (layout).
#[test]
fn sysfs_write_through_cache_state_is_not_attested() {
    let base = [
        ("queue/logical_block_size", "4096\n"),
        ("size", "16777216\n"),
    ];
    let mut wt = base.to_vec();
    wt.push(("queue/write_cache", "write through\n"));
    let d = sysfs("unattested-wt", &wt);
    let id = sysfs_ident(&d).unwrap();
    // the sysfs reading itself says non-volatile, but nothing attests it
    assert!(!id.vwc && !id.cache_attested);
    let g = geometry_of(&id, Mode::Direct, None);
    assert!(!g.vwc && !g.cache_attested);
    let _ = std::fs::remove_dir_all(&d);
    // an explicit "write back" is equally unattested (it is the same kernel setting, in the other direction)
    let mut wb = base.to_vec();
    wb.push(("queue/write_cache", "write back\n"));
    let d = sysfs("unattested-wb", &wb);
    let id = sysfs_ident(&d).unwrap();
    assert!(id.vwc && !id.cache_attested);
    assert!(geometry_of(&id, Mode::Direct, None).vwc);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn geometry_rules() {
    let (c, n) = pages();
    let id = parse_ident(&c, &n);
    let g = geometry_of(&id, Mode::Direct, None);
    assert_eq!(
        (g.lba_size, g.lba_count, g.max_xfer_lbas),
        (4096, 1_000_000, 32),
        "MDTS 128 KiB"
    );
    assert!(!g.dealloc && g.write_zeroes && !g.vwc);
    let g = geometry_of(&id, Mode::Cmd, Some(64));
    assert_eq!(g.max_xfer_lbas, 16, "kernel max_hw_sectors_kb caps");
    assert!(g.dealloc && g.write_zeroes);
    let big = Ident { mdts: 0, ..id };
    assert_eq!(
        geometry_of(&big, Mode::Cmd, None).max_xfer_lbas,
        128,
        "512 KiB cap"
    );
    let vwc = Ident { vwc: true, ..id };
    assert!(
        !geometry_of(&vwc, Mode::Direct, None).write_zeroes,
        "fallocate zeroing is not FUA"
    );
    assert!(
        geometry_of(&vwc, Mode::Cmd, None).write_zeroes,
        "cmd write zeroes carries FUA"
    );
}

#[test]
fn passthrough_command_layout() {
    assert_eq!(NVME_URING_CMD_IO, 0xC048_4E80);
    let c = UringCmd {
        opcode: NVM_WRITE,
        nsid: 3,
        addr: 0x1122_3344_5566_7788,
        data_len: 8192,
        cdw10: 0xaabb_ccdd,
        cdw11: 0x11,
        cdw12: 1 | crate::IO_FLAG_FUA,
    };
    let b = c.bytes();
    assert_eq!(b[0], 1);
    assert_eq!(u32::from_le_bytes(b[4..8].try_into().unwrap()), 3);
    assert_eq!(
        u64::from_le_bytes(b[24..32].try_into().unwrap()),
        0x1122_3344_5566_7788
    );
    assert_eq!(u32::from_le_bytes(b[36..40].try_into().unwrap()), 8192);
    assert_eq!(
        u32::from_le_bytes(b[40..44].try_into().unwrap()),
        0xaabb_ccdd
    );
    assert_eq!(u32::from_le_bytes(b[44..48].try_into().unwrap()), 0x11);
    assert_eq!(
        u32::from_le_bytes(b[48..52].try_into().unwrap()),
        1 | 1 << 30
    );
    assert!(b[52..].iter().all(|x| *x == 0));
}

#[test]
fn status_mapping() {
    assert_eq!(cmd_err(0x281), IoError::Media, "sct 2");
    assert_eq!(
        cmd_err(0x286),
        IoError::AccessDenied,
        "sct 2 access denied (a locked range)"
    );
    assert_eq!(cmd_err(0x280), IoError::Status(0x280), "sct 2 write fault");
    assert_eq!(cmd_err(0x4007), IoError::Aborted, "DNR + abort requested");
    assert_eq!(cmd_err(0x0002), IoError::Status(2));
    assert_eq!(cmd_err(-libc::ENODATA), IoError::Media);
    assert_eq!(errno_err(libc::ECANCELED), IoError::Aborted);
    assert_eq!(errno_err(libc::EIO), IoError::Errno(libc::EIO));
    assert_eq!(errno_err(libc::ENXIO), IoError::Errno(6));
    assert_eq!(cmd_err(0x0006), IoError::Status(6)); // NVMe internal error: distinct from errno 6 above
}

/// The probe span straddles a hugepage boundary of the arena at a non-zero offset into both folios, wherever the 4 KiB
/// aligned probe allocation lands.
#[test]
fn probe_span_crosses_a_hugepage_boundary() {
    let base = 64 * HUGE;
    for off in (0..2 * HUGE).step_by(4096) {
        let ptr = base + off;
        let s = probe_span(base, ptr, PROBE_ALLOC).expect("span inside the allocation");
        assert!(
            s >= ptr && s + PROBE_BYTES <= ptr + PROBE_ALLOC,
            "inside at {off}"
        );
        assert_eq!(
            (s + PROBE_BYTES / 2 - base) % HUGE,
            0,
            "centred on a boundary at {off}"
        );
        assert_ne!((s - base) % HUGE, 0, "starts inside a folio at {off}");
    }
    assert_eq!(
        probe_span(base, base + 4096, PROBE_BYTES),
        None,
        "too small"
    );
}

/// Only EINVAL of the fixed command means "capability missing" (direct mode); every other failure stops the open instead
/// of being papered over. No plain (non-fixed) retry exists: it would name a plain user address (module doc).
#[test]
fn blk_tags_of_a_disk_and_of_a_multipath_head() {
    let d = std::env::temp_dir().join(format!("kdev-tags-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let w = |p: &str, v: &str| {
        let p = d.join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, v).unwrap();
    };
    w("nvme1n1/queue/nr_requests", "1023\n");
    w("nvme0n1/queue/rotational", "0\n");
    w("nvme0c0n1/queue/nr_requests", "256\n");
    w("nvme0c3n1/queue/nr_requests", "128\n");
    w("nvme0c0n2/queue/nr_requests", "7\n");
    w("nvme2n1/queue/rotational", "0\n");
    assert_eq!(blk_tags(&d.join("nvme1n1")), 1023);
    assert_eq!(blk_tags(&d.join("nvme0n1")), 128);
    assert_eq!(blk_tags(&d.join("nvme2n1")), 0);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn queue_depth_stays_within_the_blk_mq_tags() {
    assert_eq!(queue_depth(1024, 256), 256);
    assert_eq!(queue_depth(64, 256), 64);
    assert_eq!(queue_depth(1024, 0), (RING_CQ / 4).min(1024));
    assert_eq!(queue_depth(1, 0), 2);
    assert_eq!(queue_depth(1024, 1), 2);
}

#[test]
fn probe_verdicts() {
    assert_eq!(probe_verdict("read", 0), Ok(true));
    assert_eq!(probe_verdict("read", -libc::EINVAL), Ok(false));
    assert!(probe_verdict("write-back", -libc::EIO).is_err());
    assert!(probe_verdict("read", 0x281).is_err(), "NVMe media status");
}

/// Only an NVMe status marks passthrough DSM unusable (BLKDISCARD fallback); an errno fails the open.
#[test]
fn dsm_probe_verdicts_and_range_layout() {
    assert_eq!(dsm_verdict(0), Ok(true));
    assert_eq!(dsm_verdict(0x4002), Ok(false), "DNR + invalid field");
    assert!(dsm_verdict(-libc::EINVAL).is_err());
    let r = dsm_range(0x1_0000_0002, 8);
    assert_eq!(&r[..4], &[0; 4], "context attributes");
    assert_eq!(&r[4..8], &8u32.to_le_bytes());
    assert_eq!(&r[8..16], &0x1_0000_0002u64.to_le_bytes());
    assert!(r[16..].iter().all(|b| *b == 0));
}

#[test]
fn head_names() {
    assert_eq!(head_name("nvme0c1n2"), "nvme0n2");
    assert_eq!(head_name("nvme3n1"), "nvme3n1");
    assert_eq!(head_name("nvme12c12n10"), "nvme12n10");
}

#[test]
fn direct_io_offsets_follow_512_byte_geometry() {
    use std::os::unix::fs::FileExt;
    let Some((mut c, p)) = file_ctrl("sector512", 16 << 20) else {
        return;
    };
    let inner = Arc::get_mut(&mut c.c).unwrap();
    inner.id.data_bytes = 512;
    inner.id.nsze = (16 << 20) / 512;
    inner.geo = geometry_of(&inner.id, Mode::Direct, None);
    let mut d = c.open_queue(4);
    let mut b = d.alloc_buf(4096);
    b.as_mut_slice().fill(0xa7);
    d.submit_write(8, b, 1).unwrap();
    assert!(wait_all(&mut d, 1)[0].result.is_ok());
    let f = std::fs::File::open(&p).unwrap();
    let mut bytes = vec![0; 4096];
    f.read_exact_at(&mut bytes, 4096).unwrap();
    assert!(bytes.iter().all(|v| *v == 0xa7));
    f.read_exact_at(&mut bytes, 8 * 4096).unwrap();
    assert!(
        bytes.iter().all(|v| *v == 0),
        "must not use hardcoded 4K sectors"
    );
    let b = d.alloc_buf(4096);
    d.submit_read(8, b, 2).unwrap();
    let b = wait_all(&mut d, 1).remove(0).buf.unwrap();
    assert!(b.as_slice().iter().all(|v| *v == 0xa7));
    drop(d);
    drop(c);
    std::fs::remove_file(p).unwrap();
}

/// NVME-5: only submitted commands carry an age, on the ring clock through its latest CQ check. The age is
/// monotonic while it waits and clears on its completion.
#[test]
fn the_oldest_in_flight_command_reports_its_age() {
    let Some((c, p)) = file_ctrl("oldest", 16 << 20) else {
        return;
    };
    let mut d = c.open_queue(4);
    assert_eq!(d.oldest_in_flight(), None, "nothing in flight");
    let w = d.alloc_buf(4096);
    d.submit_write(10, w, 1).unwrap();
    assert_eq!(
        d.oldest_in_flight(),
        None,
        "queued SQE has not been submitted"
    );
    flush();
    let first = d.oldest_in_flight().expect("a command in flight");
    assert_eq!((first.queue, first.op, first.lba), (d.qid, Op::Write, 10));
    let second = d.oldest_in_flight().expect("still in flight");
    assert!(
        second.age_ns >= first.age_ns,
        "age went back: {} then {}",
        first.age_ns,
        second.age_ns
    );
    assert!(wait_all(&mut d, 1)[0].result.is_ok());
    assert_eq!(d.oldest_in_flight(), None, "completed");
    drop(d);
    drop(c);
    let _ = std::fs::remove_file(p);
}

/// The completion carries observed latency and a proven lower bound on the backend's clock, irrespective of
/// caller poll time, and names the command's first LBA. A normal IO never reaches the 1 s slow threshold.
#[test]
fn a_completion_reports_its_issue_to_completion_time() {
    let Some((c, p)) = file_ctrl("latency", 16 << 20) else {
        return;
    };
    let mut d = c.open_queue(4);
    // the store's pass clock before the submit: the submit path stamps it, no clock read per command
    let mut out = Vec::new();
    d.poll(1_000_000, &mut out);
    let w = d.alloc_buf(4096);
    d.submit_write(10, w, 1).unwrap();
    let mut done = Vec::new();
    let t = std::time::Instant::now();
    while done.is_empty() {
        d.poll(20_000_000, &mut done);
        assert!(
            t.elapsed().as_secs() < 10,
            "WARNING TIMEOUT kernel device IO exceeded 10s (completion wait)"
        );
    }
    let c0 = &done[0];
    assert_eq!((c0.op, c0.lba), (Op::Write, 10), "the command is named");
    assert!(c0.latency_ns <= t.elapsed().as_nanos() as u64);
    assert!(c0.device_latency_ns <= c0.latency_ns);
    assert!(
        c0.latency_ns < 1_000_000_000,
        "a healthy device IO is never slow at the 1 s threshold"
    );
    drop(d);
    drop(c);
    let _ = std::fs::remove_file(p);
}

/// An idle gap in the caller's clock cannot affect backend latency: a command is stamped at actual enter, on the
/// ring's clock. The former copied pass-clock implementation would also rely on matching clock origins.
#[test]
fn a_submit_after_an_idle_wait_reports_no_latency() {
    let Some((c, p)) = file_ctrl("idle", 16 << 20) else {
        return;
    };
    let mut d = c.open_queue(4);
    // the last poll before the core sleeps
    let mut out = Vec::new();
    d.poll(1_000_000, &mut out);
    // the core wakes 2 s later: the driver refreshes the pass clock before the op path submits (adr 0785)
    d.note_pass(2_000_001_000);
    let w = d.alloc_buf(4096);
    d.submit_write(12, w, 1).unwrap();
    let mut done = Vec::new();
    let t = std::time::Instant::now();
    while done.is_empty() {
        d.poll(2_000_002_000, &mut done);
        assert!(
            t.elapsed().as_secs() < 10,
            "WARNING TIMEOUT kernel device IO exceeded 10s (completion wait)"
        );
    }
    let c0 = &done[0];
    assert_eq!((c0.op, c0.lba), (Op::Write, 12));
    assert!(c0.latency_ns <= t.elapsed().as_nanos() as u64);
    assert!(c0.device_latency_ns <= c0.latency_ns);
    assert!(
        c0.latency_ns < 1_000_000_000,
        "an idle OSD never reports a slow device command"
    );
    drop(d);
    drop(c);
    let _ = std::fs::remove_file(p);
}

/// A directory that supports O_DIRECT (tmpfs does not).
fn file_ctrl(name: &str, bytes: u64) -> Option<(KernelCtrl, std::path::PathBuf)> {
    let mut dirs: Vec<std::path::PathBuf> = ["KDEV_TEST_DIR", "CARGO_TARGET_DIR"]
        .iter()
        .filter_map(|v| std::env::var_os(v).map(Into::into))
        .collect();
    dirs.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    dirs.push(std::env::temp_dir());
    for d in dirs {
        let p = d.join(format!("kdev-{name}-{}.img", std::process::id()));
        match KernelCtrl::open_file_for_test(&p, bytes) {
            Ok(c) => return Some((c, p)),
            Err(_) => {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    eprintln!("no O_DIRECT capable directory: skipped");
    None
}

fn wait_all(d: &mut KernelDev, n: usize) -> Vec<Completion<KBuf>> {
    let mut out = Vec::new();
    let t = std::time::Instant::now();
    while out.len() < n {
        d.poll(0, &mut out);
        assert!(
            t.elapsed().as_secs() < 10,
            "WARNING TIMEOUT kernel device IO exceeded 10s (completion wait)"
        );
    }
    out
}

/// A payload view needs 4 KiB-aligned memory ([`VIEW_ALIGN`]); dword-aligned memory (all `queue/dma_alignment` asks)
/// is refused, so the caller copies instead of risking a device error on a block-aligned backend (the receive offset
/// 360 of an EC sub-write seen in the lab is the case).
#[test]
fn views_only_page_aligned_memory() {
    let Some((c, p)) = file_ctrl("va", 1 << 20) else {
        return;
    };
    let mut d = c.open_queue(4);
    let raw = bytes::Bytes::from(vec![7u8; 3 * 4096]);
    let at = raw.as_ptr().align_offset(VIEW_ALIGN);
    assert!(d.view_buf(&raw.slice(at..at + 4096)).is_some());
    for off in [4usize, 8, 360, 512, 2048] {
        assert!(
            d.view_buf(&raw.slice(at + off..at + off + 4096)).is_none(),
            "offset {off}"
        );
    }
    // a length that is not whole blocks never views either
    assert!(d.view_buf(&raw.slice(at..at + 512)).is_none());
    drop(d);
    let _ = std::fs::remove_file(p);
}

#[test]
fn direct_roundtrip_fixed_plain_and_view() {
    let Some((c, p)) = file_ctrl("rt", 16 << 20) else {
        return;
    };
    let mut d = c.open_queue(8);
    let g = d.geometry();
    assert_eq!(g.lba_size, 4096);
    // arena (fixed) buffer
    let mut w = d.alloc_buf_uninit(8192);
    let pat: Vec<u8> = (0..8192u32).map(|i| (i * 7 + 3) as u8).collect();
    w.copy_from_slice(&pat);
    d.submit_write(10, w, 1).unwrap();
    // zero-copy view (plain write)
    let raw = bytes::Bytes::from(vec![0x5au8; 2 * 4096]);
    let at = raw.as_ptr().align_offset(VIEW_ALIGN);
    let v = raw.slice(at..at + 4096);
    let vb = d.view_buf(&v).expect("aligned payload view");
    assert!(vb.is_view());
    d.submit_write(20, vb, 2).unwrap();
    let done = wait_all(&mut d, 2);
    assert!(done.iter().all(|c| c.result.is_ok() && c.op == Op::Write));
    // read back both ranges; one into an oversized (heap) buffer
    {
        let b = d.alloc_buf_uninit(8192);
        d.submit_read(10, b, 3)
    }
    .unwrap();
    let big = KBuf::new_uninit(4096);
    d.submit_read(20, big, 4).unwrap();
    for c in wait_all(&mut d, 2) {
        let b = c.buf.unwrap();
        match c.tag {
            3 => assert_eq!(b.as_slice(), &pat[..]),
            4 => assert!(b.as_slice().iter().all(|x| *x == 0x5a)),
            t => panic!("tag {t}"),
        }
    }
    // write zeroes (fallocate ZERO_RANGE)
    d.submit_write_zeroes(10, 1, 5).unwrap();
    let r = wait_all(&mut d, 1)[0].result;
    if r == Err(IoError::Errno(libc::EOPNOTSUPP)) {
        eprintln!("ZERO_RANGE unsupported on this filesystem: zeroing not checked");
        return;
    }
    assert!(r.is_ok(), "{r:?}");
    {
        let b = d.alloc_buf_uninit(8192);
        d.submit_read(10, b, 6)
    }
    .unwrap();
    let b = wait_all(&mut d, 1).remove(0).buf.unwrap();
    assert!(b.as_slice()[..4096].iter().all(|x| *x == 0));
    assert_eq!(&b.as_slice()[4096..], &pat[4096..]);
    drop(d);
    let _ = std::fs::remove_file(p);
}

#[test]
fn submit_validation_and_queue_full() {
    let Some((c, p)) = file_ctrl("val", 1 << 20) else {
        return;
    };
    let mut d = c.open_queue(2);
    let e = {
        let b = d.alloc_buf_uninit(8192);
        d.submit_read(255, b, 1)
    }
    .unwrap_err();
    assert_eq!(e.err, SubmitError::OutOfRange);
    let e = d.submit_write(0, KBuf::new_uninit(100), 1).unwrap_err();
    assert_eq!(e.err, SubmitError::Invalid);
    let e = d.submit_deallocate(&[(0, 1)], 1).unwrap_err();
    assert_eq!(e.err, SubmitError::Unsupported, "regular file: no discard");
    assert!(!d.dealloc_limits().is_on());
    {
        let b = d.alloc_buf(4096);
        d.submit_read(0, b, 1)
    }
    .unwrap();
    {
        let b = d.alloc_buf(4096);
        d.submit_read(1, b, 2)
    }
    .unwrap();
    let e = {
        let b = d.alloc_buf(4096);
        d.submit_read(2, b, 3)
    }
    .unwrap_err();
    assert_eq!(e.err, SubmitError::QueueFull);
    assert!(e.buf.is_some(), "the buffer comes back");
    assert_eq!(wait_all(&mut d, 2).len(), 2);
    assert_eq!(d.queue_space(), 2);
    drop(d);
    let _ = std::fs::remove_file(p);
}

/// Submit `n` single-block reads from `lba` (`Ok` required): one command and one device-ring SQE each.
fn submit_reads(d: &mut KernelDev, lba: u64, n: u64) {
    let block = d.geometry().lba_size as usize;
    for i in 0..n {
        let b = d.alloc_buf_uninit(block);
        d.submit_read(lba + i, b, i).unwrap();
    }
}

/// One SQE per in-flight command is the ring's (and thus every queue handle's) limit: `queue_space` reports the smaller
/// of the queue's own slots and this thread's ring headroom, so the commands it counts always find an SQE (NVME-4).
#[test]
fn queue_space_is_capped_by_the_thread_ring() {
    // 8192 LBAs: every offset below stays inside the file
    let Some((k, p)) = file_ctrl("qcap", 32 << 20) else {
        return;
    };
    // no blk-mq tag count on a regular file: each queue takes RING_CQ / 4 = 2048 slots
    let (mut a, mut b, mut c) = (k.open_queue(2048), k.open_queue(2048), k.open_queue(2048));
    for q in [&a, &b, &c] {
        assert_eq!(q.queue_depth(), 2048);
    }
    // the thread's ring holds 4096 SQEs: 1500 on a and 1000 on c leave 1596
    submit_reads(&mut a, 0, 1500);
    submit_reads(&mut c, 2000, 1000);
    assert_eq!(a.queue_space(), 548, "a's own free slots");
    assert_eq!(c.queue_space(), 1048, "c's own free slots");
    assert_eq!(
        b.queue_space(),
        1596,
        "the ring's free SQEs, not b's own 2048 slots"
    );
    // in_flight counts this queue's own commands, never a sibling's SQEs
    assert_eq!(
        (a.in_flight(), b.in_flight(), c.in_flight()),
        (1500, 0, 1000)
    );
    // every command the check counts is accepted
    submit_reads(&mut b, 4000, 1596);
    assert_eq!(
        (a.queue_space(), b.queue_space(), c.queue_space()),
        (0, 0, 0),
        "the ring is full: no queue handle on this thread has space"
    );
    assert_eq!(
        (a.in_flight(), b.in_flight(), c.in_flight()),
        (1500, 1596, 1000),
        "own commands in flight, unchanged by the full ring"
    );
    // past that, a command is accepted only after the ring reaped a completion (push reaps before giving up)
    let res = {
        let buf = b.alloc_buf_uninit(4096);
        b.submit_read(5600, buf, 9000)
    };
    let extra = match res {
        Ok(()) => true,
        Err(e) => {
            assert_eq!(e.err, SubmitError::QueueFull);
            assert!(e.buf.is_some(), "the buffer comes back");
            false
        }
    };
    assert!(wait_all(&mut a, 1500).iter().all(|x| x.result.is_ok()));
    assert!(
        wait_all(&mut b, 1596 + usize::from(extra))
            .iter()
            .all(|x| x.result.is_ok())
    );
    assert!(wait_all(&mut c, 1000).iter().all(|x| x.result.is_ok()));
    assert_eq!(
        (a.queue_space(), b.queue_space(), c.queue_space()),
        (2048, 2048, 2048),
        "every SQE is back"
    );
    assert_eq!((a.in_flight(), b.in_flight(), c.in_flight()), (0, 0, 0));
    drop(a);
    drop(b);
    drop(c);
    drop(k);
    let _ = std::fs::remove_file(p);
}

#[test]
fn queues_share_the_thread_ring_and_completions_route_by_queue() {
    let Some((c, p)) = file_ctrl("mq", 4 << 20) else {
        return;
    };
    let (mut a, mut b) = (c.open_queue(16), c.open_queue(16));
    for i in 0..8u64 {
        let mut w = a.alloc_buf_uninit(4096);
        w.copy_from_slice(&[i as u8; 4096]);
        a.submit_write(i, w, 100 + i).unwrap();
        let mut w = b.alloc_buf_uninit(4096);
        w.copy_from_slice(&[0x80 | i as u8; 4096]);
        b.submit_write(64 + i, w, 200 + i).unwrap();
    }
    // reaping b first must not lose a's completions
    let db = wait_all(&mut b, 8);
    assert!(db.iter().all(|c| (200..208).contains(&c.tag)));
    let da = wait_all(&mut a, 8);
    assert!(da.iter().all(|c| (100..108).contains(&c.tag)));
    // one submit syscall per flush, not per IO
    let (enters, sqes) = thread_stats();
    assert!(sqes >= 16 && enters < sqes, "enters {enters} sqes {sqes}");
    // the ring fd signals completions (the kernel tier polls it)
    let fd = thread_ring_fd().unwrap();
    {
        let b = a.alloc_buf_uninit(4096);
        a.submit_read(3, b, 9)
    }
    .unwrap();
    flush();
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd.
    let r = unsafe { libc::poll(&mut pfd, 1, 5000) };
    assert_eq!(r, 1, "ring fd readable after the completion");
    let c9 = wait_all(&mut a, 1).remove(0);
    assert!(c9.buf.unwrap().as_slice().iter().all(|x| *x == 3));
    drop((a, b));
    let _ = std::fs::remove_file(p);
}

#[test]
fn idle_queue_moves_to_another_thread() {
    let Some((c, p)) = file_ctrl("mv", 1 << 20) else {
        return;
    };
    let mut d = c.open_queue(4);
    let mut w = d.alloc_buf_uninit(4096);
    w.copy_from_slice(&[9u8; 4096]);
    d.submit_write(5, w, 1).unwrap();
    wait_all(&mut d, 1);
    let d = std::thread::spawn(move || {
        let mut d = d;
        {
            let b = d.alloc_buf_uninit(4096);
            d.submit_read(5, b, 2)
        }
        .unwrap();
        let c = wait_all(&mut d, 1).remove(0);
        assert!(c.buf.unwrap().as_slice().iter().all(|x| *x == 9));
        d
    })
    .join()
    .unwrap();
    // The issuer has exited: its TLS ring is gone. Health checks must be safe
    // before the first submission rebinds this idle queue.
    assert!(!d.is_dead());
    drop(d);
    let _ = std::fs::remove_file(p);
}

/// Queue bindings registered on this thread's device ring.
fn bound_queues() -> usize {
    // SAFETY: this thread's ring; no other reference is live.
    let r = unsafe { &*thread_ring().unwrap() };
    r.done.len() - r.free_q.len()
}

/// A worker thread that stays alive and runs the jobs sent to it on its own device ring.
type Job = Box<dyn FnOnce() + Send>;
fn worker() -> (std::sync::mpsc::Sender<Job>, std::thread::JoinHandle<()>) {
    let (tx, rx) = std::sync::mpsc::channel::<Job>();
    (
        tx,
        std::thread::spawn(move || rx.into_iter().for_each(|j| j())),
    )
}

fn run_on<T: Send + 'static>(
    tx: &std::sync::mpsc::Sender<Job>,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (rtx, rrx) = std::sync::mpsc::channel();
    tx.send(Box::new(move || rtx.send(f()).unwrap())).unwrap();
    match rrx.recv_timeout(std::time::Duration::from_secs(20)) {
        Ok(v) => v,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("WARNING TIMEOUT kernel device worker job exceeded 20s")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("kernel device worker job panicked")
        }
    }
}

/// NT-kernelnvme-03: an idle queue that moves back and forth between two live threads far more often than a ring has
/// queue slots keeps working; each move hands the former binding back to its ring, which unregisters it on its own
/// thread (next flush or registration), and an idle drop off the ring's thread does the same.
#[test]
fn idle_migration_between_live_threads_reuses_bindings() {
    let Some((c, p)) = file_ctrl("pingpong", 1 << 20) else {
        return;
    };
    let (a, ja) = worker();
    let (b, jb) = worker();
    let mut d = c.open_queue(4);
    // 96 moves: 48 bindings per thread, more than its MAX_QUEUES slots
    for i in 0..(3 * MAX_QUEUES as u64) {
        d = run_on(if i % 2 == 0 { &a } else { &b }, move || {
            let mut d = d;
            let mut w = d.alloc_buf_uninit(4096);
            w.copy_from_slice(&[i as u8; 4096]);
            d.submit_write(i % 64, w, i).unwrap();
            assert!(wait_all(&mut d, 1)[0].result.is_ok());
            assert_eq!(
                bound_queues(),
                1,
                "the former binding of this thread is released"
            );
            d
        });
    }
    // the last move went to b; a's binding was handed back
    let count = |tx| {
        run_on(tx, || {
            flush();
            bound_queues()
        })
    };
    assert_eq!((count(&a), count(&b)), (0, 1));
    // idle drop off the issuer: b unregisters the binding at its next flush
    drop(d);
    assert_eq!((count(&a), count(&b)), (0, 0));
    drop((a, b));
    ja.join().unwrap();
    jb.join().unwrap();
    drop(c);
    let _ = std::fs::remove_file(p);
}

/// A queue whose issuing ring is gone: the non-dereferenceable pointer stands for an issuer's destroyed TLS ring, and
/// `ring_id` can never be this thread's. Exercises the off-thread guards without io_uring or a real NVMe device.
fn migrated_queue() -> KernelDev {
    let c = KernelCtrl::from_parts(
        std::fs::File::open("/dev/null").unwrap().into(),
        None,
        Mode::Direct,
        1,
        Ident {
            nsze: 256,
            data_bytes: LBA,
            awupf: 1,
            awun: 1,
            ..Ident::default()
        },
        None,
        4095,
        Path::new("/dev/null"),
    );
    let mut d = c.open_queue(2);
    d.ring = std::ptr::NonNull::<KRing>::dangling().as_ptr();
    d.ring_id = u64::MAX;
    assert!(!d.is_dead(), "idle queues can rebind on submission");
    d
}

/// Puts one command in flight on `d` (a busy handle can be moved by safe Rust, KernelDev: Send). The caller reclaims
/// the slot (`None` + back to `free`) after the check: no IO was actually issued.
fn make_busy(d: &mut KernelDev) -> u32 {
    let slot = d.free.pop().unwrap();
    d.slots[slot as usize] = Some(Pending {
        tag: 7,
        op: Op::Read,
        buf: Some(KBuf::new(4096)),
        keep: None,
        via: Via::Block,
        lba: 0,
        sqe: 0,
    });
    slot
}

fn reclaim(d: &mut KernelDev, slot: u32) {
    d.slots[slot as usize] = None;
    d.free.push(slot);
}

#[test]
fn migrated_queue_never_dereferences_the_issuers_ring() {
    let mut d = migrated_queue();
    assert_eq!(d.poll(0, &mut Vec::new()), 0);
    let slot = make_busy(&mut d);
    assert!(d.is_dead());
    let mut out = Vec::new();
    assert_eq!(d.poll(0, &mut out), 0);
    assert!(
        out.is_empty(),
        "no fabricated completion or early buffer release"
    );
    assert!(d.slots[slot as usize].as_ref().unwrap().buf.is_some());
    let b = KBuf::new(4096);
    assert_eq!(d.submit_read(0, b, 8).unwrap_err().err, SubmitError::Dead);
    reclaim(&mut d, slot);
}

/// NT-kernelnvme-03: the same state `poll` latches dead must not panic on the submit and allocation paths.
#[test]
fn busy_migrated_queue_latches_dead_instead_of_panicking() {
    let mut d = migrated_queue();
    let slot = make_busy(&mut d);
    let b = KBuf::new(4096);
    assert_eq!(
        d.submit_read(0, b, 8).unwrap_err().err,
        SubmitError::Dead,
        "a busy queue used off its issuing thread latches the device dead"
    );
    assert!(d.is_dead());
    reclaim(&mut d, slot);
    // A fresh busy migrated queue: the cache allocation falls back to a usable heap buffer, no panic.
    let mut d = migrated_queue();
    let slot = make_busy(&mut d);
    let b = d.alloc_buf_ram_uninit(4096);
    assert_eq!(b.len(), 4096);
    assert!(d.is_dead());
    reclaim(&mut d, slot);
}

#[test]
fn spec_resolution_errors_are_clear() {
    // a PCI address without a controller is reported, not a panic
    let e = nodes_of_pci("ffff:ff:1f.7", 1).unwrap_err();
    assert!(e.contains("ffff:ff:1f.7"), "{e}");
    let e = KernelCtrl::open(Path::new("/dev/null")).unwrap_err();
    assert!(
        e.contains("croit-flashstore-osd needs a whole NVMe namespace: /dev/null"),
        "{e}"
    );
}

#[test]
fn direct_deallocate_all_takes_the_blkdiscard_path() {
    let Some((c, p)) = file_ctrl("dall", 4 << 20) else {
        return;
    };
    let mut d = c.open_queue(8);
    // runtime trims stay off in direct mode ...
    assert!(!d.geometry().dealloc);
    // ... and the setup-time discard is the ioctl, not the DSM path (a regular file rejects it)
    let e = d.deallocate_all().unwrap_err();
    assert!(e.starts_with("BLKDISCARD [0, 4194304): "), "{e}");
    let _ = std::fs::remove_file(&p);
}

/// The DSM verdict (adr 0169 am. 8): a rejected or unknown verdict keeps runtime deallocate off, an accepted one turns it on
/// for every queue (also one opened before the mount applied it). Cmd mode over a plain file: no IO is submitted.
#[test]
fn dsm_verdict_gates_runtime_deallocate() {
    let p = std::env::temp_dir().join(format!("kdev-dsmv-{}.img", std::process::id()));
    let f = std::fs::File::create(&p).unwrap();
    let id = Ident {
        nsze: 1024,
        data_bytes: LBA,
        awupf: 1,
        awun: 1,
        dsm: true,
        ..Ident::default()
    };
    let c = KernelCtrl::from_parts(f.into(), None, Mode::Cmd, 1, id, None, 3, &p);
    let d = c.open_queue(8);
    assert!(
        !d.geometry().dealloc,
        "no verdict after open: runtime deallocate off"
    );
    c.apply_dsm_verdict(None);
    assert!(!c.geometry().dealloc);
    c.apply_dsm_verdict(Some(true));
    assert!(d.geometry().dealloc && c.geometry().dealloc);
    assert!(c.missing().is_empty());
    c.apply_dsm_verdict(Some(false));
    assert!(!d.geometry().dealloc);
    assert_eq!(c.missing(), vec![MISSING_PASSTHRU_DSM]);
    drop(d);
    drop(c);
    let _ = std::fs::remove_file(&p);
}

#[test]
fn dsm_verdict_is_ignored_in_direct_mode() {
    let Some((c, p)) = file_ctrl("dsmv", 4 << 20) else {
        return;
    };
    c.apply_dsm_verdict(Some(true));
    assert!(!c.geometry().dealloc, "direct mode has no passthrough DSM");
    let _ = std::fs::remove_file(&p);
}

#[test]
fn dsm_probe_status_maps_to_verdict() {
    assert_eq!(dsm_verdict(0), Ok(true));
    assert_eq!(dsm_verdict(0x4002), Ok(false));
    assert!(dsm_verdict(-libc::EINVAL).is_err());
}

/// Write zeroes names its length in NVMe's 16-bit NLB field: a zero or oversized count is a caller shape error (rejected
/// here, so the driver never sees it and the device is never latched dead), not a missing capability.
#[test]
fn write_zeroes_shape_is_refused_before_the_command() {
    let p = std::env::temp_dir().join(format!("kdev-wz-{}.img", std::process::id()));
    let f = std::fs::File::create(&p).unwrap();
    let id = Ident {
        nsze: 1 << 20,
        data_bytes: LBA,
        awupf: 1,
        awun: 1,
        write_zeroes: true,
        ..Ident::default()
    };
    let c = KernelCtrl::from_parts(f.into(), None, Mode::Cmd, 1, id, None, 3, &p);
    let mut d = c.open_queue(8);
    assert_eq!(
        d.submit_write_zeroes(0, 0, 1).unwrap_err().err,
        SubmitError::Invalid
    );
    assert_eq!(
        d.submit_write_zeroes(0, crate::NLB_MAX + 1, 2)
            .unwrap_err()
            .err,
        SubmitError::Invalid
    );
    assert_eq!(
        d.submit_write_zeroes(1 << 20, 1, 3).unwrap_err().err,
        SubmitError::OutOfRange,
        "in-shape but beyond the namespace"
    );
    let _ = std::fs::remove_file(&p);
}

/// A `Debug` of an IO buffer stays a shape: the write-view variant holds the whole payload, whose `Bytes` `Debug` would print
/// every byte (a 128 MiB write view in a log line).
#[test]
fn kbuf_debug_prints_the_shape_not_the_payload() {
    let payload = bytes::Bytes::from(vec![7u8; 4096]);
    let b = KBuf::view(&payload).unwrap();
    let s = format!("{b:?}");
    assert!(s.contains("kind: \"view\""), "{s}");
    assert!(s.contains("len: 4096"), "{s}");
    assert!(
        !s.contains("7, 7"),
        "payload bytes in the Debug output: {s}"
    );
    assert!(s.len() < 200, "{s}");
}

/// Per-piece cost of serving a read piece by reference against copying it (doc/perf/read-path-memory-20261020.md):
/// a device buffer of the piece size is either verified in place and handed out as shared data (`into_shared`: owner box,
/// shelf put / take on the way back) or copied fused with its block crcs into a reused destination (the copy path). Prints
/// ns per piece, the crc pass alone, and the owner + shelf part. Run: `cargo test --release -p nvme --features kernel
/// --lib -- --ignored --nocapture shared_piece_cost`.
#[test]
#[ignore = "T4: microbenchmark"]
fn shared_piece_cost() {
    const BLK: usize = 4096;
    let reps = |len: usize| (400_000_000 / len).clamp(2000, 400_000);
    let ns = |t: std::time::Instant, n: usize| t.elapsed().as_nanos() as f64 / n as f64;
    for kib in [4usize, 8, 16, 32, 64, 256, 1024] {
        let len = kib << 10;
        let n = reps(len);
        let mut dst = vec![std::mem::MaybeUninit::<u8>::uninit(); len];
        let mut crcs = vec![0u32; len / BLK];
        let ring = vec![1u8; 256 << 20]; // the source rotates over more than the LLC: a device buffer is cold
        let at = |i: usize| &ring[(i * len) % ring.len()..][..len];
        let in_place = |b: &[u8], crcs: &mut [u32]| {
            for (c, blk) in crcs.iter_mut().zip(b.as_chunks::<BLK>().0) {
                *c = crc::crc32c(7, blk);
            }
        };
        let t = std::time::Instant::now();
        for i in 0..n {
            in_place(std::hint::black_box(at(i)), &mut crcs);
        }
        let crc_only = ns(t, n);
        let t = std::time::Instant::now();
        for i in 0..n {
            let b = std::hint::black_box(KBuf::new_uninit(len));
            for ((c, s), d) in crcs
                .iter_mut()
                .zip(at(i).as_chunks::<BLK>().0)
                .zip(dst.as_chunks_mut::<BLK>().0)
            {
                *c = crc::crc32c_copy_uninit(7, s, d);
            }
            drop(b);
        }
        let copy = ns(t, n);
        let t = std::time::Instant::now();
        for i in 0..n {
            let b = std::hint::black_box(KBuf::new_uninit(len));
            in_place(at(i), &mut crcs);
            drop(b.into_shared());
        }
        let shared = ns(t, n);
        eprintln!(
            "{kib:5} KiB: crc only {crc_only:8.0} ns | copy path (alloc + crc_copy) {copy:8.0} | shared (alloc + crc + owner + shelf) {shared:8.0} | share - copy {:+.0}",
            shared - copy
        );
    }
}

/// ECNV-3: a carve that does not fit must leave the arena tail where it was — a failed large request may not strand the
/// rest for later, smaller ones (they would take the non-arena path for the process lifetime).
#[test]
fn failed_arena_carve_does_not_strand_the_tail() {
    let a = Arena {
        base: 0x1000,
        len: 3 * CHUNK,
        next: AtomicUsize::new(0),
        huge: false,
    };
    let big = 2 * CHUNK + CHUNK / 2;
    assert_eq!(a.carve(big), Some(0x1000));
    assert_eq!(a.carve(CHUNK), None); // only half a chunk left
    assert_eq!(a.next.load(Ordering::Relaxed), big); // the failed carve did not advance
    assert_eq!(a.carve(CHUNK / 2), Some(0x1000 + big));
    assert_eq!(a.carve(1), None); // exactly full
}

/// A shared arena buffer dropped on another thread comes back to its allocating thread (`kreturn_hits`); the next buffer of its
/// size on the allocating thread is that very memory, not a fresh carve.
#[test]
fn shared_arena_buffer_returns_to_its_allocating_thread() {
    let len = 37 * 4096; // a bin no other test uses
    let b = KBuf::new_uninit(len);
    if !b.fixed() {
        return; // no arena on this host
    }
    let p = b.ptr as usize;
    let hits = || {
        pool_counters()
            .into_iter()
            .find(|(n, _)| n == "kreturn_hits")
            .unwrap()
            .1
    };
    let before = hits();
    let shared = b.into_shared();
    std::thread::spawn(move || drop(shared)).join().unwrap();
    let again = KBuf::new_uninit(len);
    assert_eq!(again.ptr as usize, p);
    // the counter is process-wide: tests on other threads (the 1500-buffer return test below) add to it concurrently
    assert!(hits() > before);
}

/// A shared heap buffer (a 4 MiB read: above a quarter cache chunk, so plain memory) dropped on another thread comes back to
/// its allocating thread: the next buffer of its size there is that very memory (already faulted), not a fresh allocation.
#[test]
fn shared_heap_buffer_returns_to_its_allocating_thread() {
    let len = 1024 * 4096;
    let b = KBuf::new_heap_uninit(len);
    assert!(!b.fixed() && b.owner.is_some());
    let p = b.ptr as usize;
    let shared = b.into_shared();
    std::thread::spawn(move || drop(shared)).join().unwrap();
    let again = KBuf::new_heap_uninit(len);
    assert_eq!(again.ptr as usize, p);
    assert!(again.initialized.get());
}

/// A whole large read (here 1500 buffers of one bin, far above any fixed slot count) dropped on another thread comes
/// back to the thread that allocated it: the next 1500 allocations are that very memory.
#[test]
fn a_whole_large_read_of_shared_arena_buffers_comes_home() {
    let len = 41 * 4096; // a bin no other test uses
    let first = KBuf::new_uninit(len);
    if !first.fixed() {
        return; // no arena on this host
    }
    let mut bufs = vec![first];
    bufs.extend((1..1500).map(|_| KBuf::new_uninit(len)));
    if !bufs.iter().all(KBuf::fixed) {
        return; // the arena is smaller than the test
    }
    let mut ptrs: Vec<usize> = bufs.iter().map(|b| b.ptr as usize).collect();
    let shared: Vec<_> = bufs.into_iter().map(IoBuf::into_shared).collect();
    std::thread::spawn(move || drop(shared)).join().unwrap();
    let again: Vec<KBuf> = (0..1500).map(|_| KBuf::new_uninit(len)).collect();
    let mut got: Vec<usize> = again.iter().map(|b| b.ptr as usize).collect();
    ptrs.sort_unstable();
    got.sort_unstable();
    assert_eq!(got, ptrs);
}

/// Direct mode: a volatile cache (Identify VWC) the kernel treats as write-through is refused (DSYNC would send no
/// flush / FUA); write back, or no volatile cache, is fine. An unattested state (Identify refused) is refused on a
/// write-through queue too: the drive may have a volatile cache ([`crate::cache::direct_cache_ok`]).
#[test]
fn direct_mode_refuses_a_volatile_cache_marked_write_through() {
    let vwc = Ident {
        vwc: true,
        ..Ident::default()
    };
    let d = sysfs("wt", &[("queue/write_cache", "write through\n")]);
    assert!(
        direct_cache_ok(&vwc, &d)
            .unwrap_err()
            .contains("write back")
    );
    // unattested (the sysfs fallback: `cache_attested` false) on a write-through queue is refused as well
    assert!(direct_cache_ok(&Ident::default(), &d).is_err());
    assert!(
        direct_cache_ok(
            &Ident {
                cache_attested: true,
                ..Ident::default()
            },
            &d
        )
        .is_ok()
    );
    let _ = std::fs::remove_dir_all(&d);
    let d = sysfs("wb", &[("queue/write_cache", "write back\n")]);
    assert!(direct_cache_ok(&vwc, &d).is_ok());
    assert!(direct_cache_ok(&Ident::default(), &d).is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn enter_errors_other_than_retry_later_are_fatal() {
    for e in [libc::EBUSY, libc::EAGAIN, libc::EINTR] {
        assert!(enter_retry_later(&std::io::Error::from_raw_os_error(e)));
    }
    for e in [libc::EBADF, libc::EIO, libc::ENODEV, libc::EFAULT] {
        assert!(!enter_retry_later(&std::io::Error::from_raw_os_error(e)));
    }
}

/// A latched ring failure surfaces through `is_dead` at the next poll and refuses further submits.
#[test]
fn dead_ring_latches_the_device() {
    let Some((c, p)) = file_ctrl("dead", 16 << 20) else {
        return;
    };
    let mut d = c.open_queue(4);
    let mut w = d.alloc_buf_uninit(4096);
    w.copy_from_slice(&[1u8; 4096]);
    d.submit_write(1, w, 1).unwrap();
    assert!(!d.is_dead());
    // SAFETY: this thread's ring, no other reference alive.
    unsafe { &mut *thread_ring().unwrap() }
        .dead
        .trip("test", format_args!("ring failed"));
    let mut out = Vec::new();
    d.poll(0, &mut out);
    assert!(d.is_dead());
    let w = d.alloc_buf_uninit(4096);
    assert_eq!(d.submit_write(2, w, 2).unwrap_err().err, SubmitError::Dead);
    let _ = std::fs::remove_file(p);
}

/// Fake sysfs: controller nvme3 with namespace nvme3n1 (optionally partitioned); no /dev nodes involved.
fn fake_sys(tag: &str, parts: bool) -> PathBuf {
    let root = std::env::temp_dir().join(format!("kdev-sys-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("class/nvme/nvme3/nvme3n1")).unwrap();
    std::fs::create_dir_all(root.join("class/block/nvme3n1")).unwrap();
    if parts {
        std::fs::create_dir_all(root.join("class/block/nvme3n1/nvme3n1p1")).unwrap();
        std::fs::write(root.join("class/block/nvme3n1/nvme3n1p1/partition"), "1").unwrap();
    }
    root
}

#[test]
fn ng_only_identity_and_partitions_from_sysfs() {
    let sys = fake_sys("clean", false);
    assert_eq!(disk_of_ng(&sys, "ng3n1").unwrap(), "nvme3n1");
    assert!(!is_partition(&sys, "nvme3n1"));
    assert!(!has_partitions(&sys, "nvme3n1"));
    // unknown instance / controller: loud, named cause
    assert!(
        disk_of_ng(&sys, "ng3n2")
            .unwrap_err()
            .contains("no nvme3/nvme3n2")
    );
    assert!(
        disk_of_ng(&sys, "ng9n1")
            .unwrap_err()
            .contains("cannot map")
    );
    // an empty disk name never reports partitions (the old false positive)
    assert!(!has_partitions(&sys, ""));
    let sys = fake_sys("parts", true);
    assert!(has_partitions(&sys, "nvme3n1"));
    let _ = std::fs::remove_dir_all(sys);
}

/// The first-failure log names the mappings under a buffer: a range whose tail was unmapped (the errno 14 case: the
/// kernel cannot pin a payload that is gone) says so.
#[test]
fn failure_log_names_unmapped_payload_memory() {
    let len = 4 * 4096;
    // SAFETY: fresh anonymous mapping, unmapped below.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(p, libc::MAP_FAILED);
    let a = p as usize;
    let whole = mappings_of(a, len);
    assert!(whole.contains("rw"), "{whole}");
    assert!(!whole.contains("unmapped"), "{whole}");
    // SAFETY: the mapping made above.
    assert_eq!(unsafe { libc::munmap(p, len) }, 0);
    // holes from a fixed maps text: other test threads may map into a freed range at any time
    let maps = "10000-12000 rw-p 00000000 00:00 0\n14000-15000 r--p 00000000 08:01 42 /lib/x.so\n";
    assert_eq!(
        mappings_in(maps, 0x10000, 0x6000),
        "0x10000-0x12000 rw-p [anon]; unmapped 0x12000-0x14000; 0x14000-0x15000 r--p /lib/x.so; unmapped 0x15000-0x16000"
    );
    assert_eq!(
        mappings_in(maps, 0x20000, 0x1000),
        "unmapped 0x20000-0x21000"
    );
}

/// The write-view guard (debug and `viewguard` builds only).
#[cfg(any(debug_assertions, feature = "viewguard"))]
mod view_guard {
    use super::*;

    /// Payload memory a test can change behind a `Bytes` (the bug the view guard catches: the bytes under a live write view
    /// reused while the device reads them).
    struct Mutable(Box<[std::cell::UnsafeCell<u8>]>);

    // SAFETY: test-only; written from the test thread while no reader runs.
    unsafe impl Send for Mutable {}
    // SAFETY: see above.
    unsafe impl Sync for Mutable {}

    impl AsRef<[u8]> for Mutable {
        fn as_ref(&self) -> &[u8] {
            // SAFETY: UnsafeCell<u8> has the layout of u8.
            unsafe { std::slice::from_raw_parts(self.0.as_ptr().cast(), self.0.len()) }
        }
    }

    #[test]
    fn view_guard_passes_unchanged_payload() {
        let b = bytes::Bytes::from(vec![7u8; 8192]);
        let v = KBuf::view(&b).expect("views on");
        v.check_view(Path::new("/dev/test"), 0);
    }

    #[test]
    #[should_panic(expected = "write view changed under the device")]
    fn view_guard_stops_on_payload_changed_in_flight() {
        let cells: Box<[std::cell::UnsafeCell<u8>]> =
            (0..8192).map(|_| std::cell::UnsafeCell::new(1)).collect();
        let raw = cells[0].get();
        let b = bytes::Bytes::from_owner(Mutable(cells));
        let v = KBuf::view(&b).expect("views on");
        // SAFETY: inside the cells owned by `b` (UnsafeCell: mutation through a shared owner is allowed).
        unsafe { *raw.add(100) = 2 };
        v.check_view(Path::new("/dev/test"), 0);
    }
}

/// SQE bytes of an entry (opcode at 0, flags at 1, fd at 4, uring_cmd_flags at 28).
fn sqe_bytes(e: squeue::Entry128) -> [u8; 128] {
    // SAFETY: `Entry128` is the 128-byte `io_uring_sqe` plus its 64-byte command area, plain old data.
    unsafe { std::mem::transmute::<squeue::Entry128, [u8; 128]>(e) }
}

/// Data safety (adr 0169 am. 11): in cmd mode a read or write names a buffer in a passthrough command only when the buffer
/// is in the registered arena and the ring registered it (`IORING_URING_CMD_FIXED`); payload views, heap buffers and every
/// buffer on a ring without the registration go as O_DIRECT IO on the queue's block-node slot. A plain user address in a
/// passthrough command can be truncated to 32 bits when the kernel issues it from an io-wq worker (EFAULT, or IO on the
/// wrong memory). Builds the SQEs of every combination and checks the bytes the kernel would read.
#[test]
fn cmd_mode_passthrough_names_only_registered_arena_buffers() {
    const OP_READ: u8 = 22;
    const OP_WRITE: u8 = 23;
    const OP_READ_FIXED: u8 = 4;
    const OP_WRITE_FIXED: u8 = 5;
    const OP_URING_CMD: u8 = 46;
    let p = std::env::temp_dir().join(format!("kdev-route-{}.img", std::process::id()));
    let f = std::fs::File::create(&p).unwrap();
    let blk = f.try_clone().unwrap();
    let id = Ident {
        nsze: 1024,
        data_bytes: LBA,
        awupf: 1,
        awun: 1,
        vwc: true,
        ..Ident::default()
    };
    let c = KernelCtrl::from_parts(f.into(), Some(blk.into()), Mode::Cmd, 1, id, None, 3, &p);
    let mut d = c.open_queue(8);
    d.qid = 3;
    // a view needs 4 KiB-aligned memory (view_buf refuses anything else): slice an aligned window out of a larger buffer
    let raw = bytes::Bytes::from(vec![7u8; 8192 + 4096]);
    let off = (4096 - raw.as_ptr() as usize % 4096) % 4096;
    let payload = raw.slice(off..off + 8192);
    let arena_buf = KBuf::new_uninit(8192);
    // a cache chunk of this thread's ring (none where the kernel has no sparse buffer table)
    let ring = thread_ring().expect("ring");
    // SAFETY: this thread's ring, alive until the thread ends.
    let ring = unsafe { &*ring };
    let cache_buf = KBuf::new_cache_uninit(8192, ring);
    let cached = matches!(cache_buf.kind, Kind::Cache { .. });
    let bufs = [
        ("view", d.view_buf(&payload).expect("aligned view")),
        ("heap", KBuf::new_heap_uninit(8192)),
        ("arena", arena_buf),
        ("cache", cache_buf),
    ];
    let mut cmds = 0;
    for (name, b) in &bufs {
        for op in [Op::Read, Op::Write] {
            for ring_fixed in [false, true] {
                let fx = Fx {
                    arena: ring_fixed,
                    ring: if ring_fixed { ring.id } else { 0 },
                };
                let (e, via) = d.entry(op, 16, 2, Some(b), None, fx).unwrap();
                let s = sqe_bytes(e);
                let fd = i32::from_le_bytes(s[4..8].try_into().unwrap());
                assert_eq!(s[1] & 1, 1, "{name} {op:?}: fixed-file slot");
                if s[0] == OP_URING_CMD {
                    cmds += 1;
                    assert_eq!(via, Via::Cmd);
                    assert!(
                        b.fixed_index(fx).is_some(),
                        "{name} {op:?} ring_fixed={ring_fixed}: passthrough of a plain user address"
                    );
                    assert_eq!(s[28] & 1, 1, "{name} {op:?}: IORING_URING_CMD_FIXED");
                    assert_eq!(fd, 3, "passthrough on the queue's ng slot");
                } else {
                    assert_eq!(via, Via::Block);
                    assert!(
                        b.fixed_index(fx).is_none(),
                        "{name}: registered buffer left passthrough"
                    );
                    let want = match (op, b.fixed_index(fx).is_some()) {
                        (Op::Read, false) => OP_READ,
                        (Op::Write, false) => OP_WRITE,
                        (Op::Read, true) => OP_READ_FIXED,
                        _ => OP_WRITE_FIXED,
                    };
                    assert_eq!(s[0], want, "{name} {op:?} ring_fixed={ring_fixed}");
                    assert_eq!(
                        fd,
                        (MAX_QUEUES + 3) as i32,
                        "{name}: O_DIRECT IO on the block-node slot"
                    );
                    if op == Op::Write {
                        assert_eq!(
                            i32::from_le_bytes(s[28..32].try_into().unwrap()),
                            RWF_DSYNC,
                            "durable write"
                        );
                    }
                }
            }
        }
    }
    if bufs[2].1.fixed() {
        assert_eq!(
            cmds,
            if cached { 4 } else { 2 },
            "arena and cache buffers on a registered ring: passthrough read and write each"
        );
        if cached {
            // the index is the chunk's slot, not the arena's 0
            let (e, _) = d
                .entry(
                    Op::Read,
                    16,
                    2,
                    Some(&bufs[3].1),
                    None,
                    Fx {
                        arena: true,
                        ring: ring.id,
                    },
                )
                .unwrap();
            let Kind::Cache { slot, .. } = bufs[3].1.kind else {
                unreachable!()
            };
            assert_eq!(
                u16::from_le_bytes(sqe_bytes(e)[40..42].try_into().unwrap()),
                slot,
                "buf_index of the cache buffer"
            );
        }
    } else {
        eprintln!("no arena on this host: only the block-node routing checked");
    }
    // write zeroes names no buffer: passthrough
    let none = Fx {
        arena: false,
        ring: 0,
    };
    let (e, via) = d.entry(Op::WriteZeroes, 16, 2, None, None, none).unwrap();
    assert_eq!((sqe_bytes(e)[0], via), (OP_URING_CMD, Via::Cmd));
    // a DSM range is a passthrough data buffer: only from a registered buffer
    let heap_range = KBuf::new_heap_uninit(4096);
    let fx = |arena| Fx {
        arena,
        ring: ring.id,
    };
    let rt = |arena, r: &KBuf| route(Op::Deallocate, Some(r), fx(arena));
    assert_eq!(
        route(Op::Write, Some(&heap_range), fx(true)),
        Ok(Via::Block),
        "a plain read/write is block-node IO"
    );
    // ring without fixed buffers: permanent Unsupported (never the transient QueueFull); registered ring, range outside
    // the arena: QueueFull; arena range on a registered ring: fine
    assert_eq!(rt(false, &heap_range), Err(SubmitError::Unsupported));
    assert_eq!(
        rt(false, &KBuf::new_uninit(4096)),
        Err(SubmitError::Unsupported)
    );
    assert_eq!(rt(true, &heap_range), Err(SubmitError::QueueFull));
    if KBuf::new_uninit(4096).fixed() {
        assert_eq!(rt(true, &KBuf::new_uninit(4096)), Ok(Via::Cmd));
    }
    drop(bufs);
    d.qid = 0;
    drop(d);
    drop(c);
    let _ = std::fs::remove_file(&p);
}

/// Data safety (adr 0169 am. 11): a command keeps its SQE until its CQE is reaped. The kernel may read a passthrough
/// command's SQE after the submit returned (6.12.y issues a punted `URING_CMD` from io-wq with the ring's SQE); a reused
/// slot would hand it another command. A read of an empty pipe stays in flight while three rings' worth of NOPs pass
/// through the same ring: its SQE bytes never change and its index is never handed out; after the pipe write completes it,
/// the index is free again.
#[test]
fn a_pending_command_keeps_its_sqe_until_its_completion() {
    let mut fds = [0i32; 2];
    // SAFETY: plain syscall into a two-int array.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (rd, wr) = (fds[0], fds[1]);
    let mut r = KRing::new().expect("device ring");
    let q = r.add_queue(rd, rd).expect("queue");
    let mut buf = [0u8; 8];
    let read: squeue::Entry128 = opcode::Read::new(types::Fd(rd), buf.as_mut_ptr(), 8)
        .build()
        .user_data(u64::from(q) << 32 | 7)
        .into();
    let i = r.sq.push(read).expect("free SQE");
    r.pending += 1;
    r.flush();
    let snapshot = r.sq.sqe_bytes(i);
    let entries = r.ring.params().sq_entries() as usize;
    for n in 0..3 * entries {
        let nop: squeue::Entry128 = opcode::Nop::new()
            .build()
            .user_data(u64::from(q) << 32 | 1)
            .into();
        assert!(r.push(&nop).is_some(), "push {n}");
        r.flush();
        r.reap();
        assert_eq!(
            r.sq.sqe_bytes(i),
            snapshot,
            "SQE of the pending read rewritten at push {n}"
        );
        assert!(
            r.done[q as usize].iter().all(|c| c.slot == 1),
            "the read completed early"
        );
        r.done[q as usize].clear();
    }
    assert_eq!(r.sq.out(), 1, "only the pending read holds an SQE");
    // SAFETY: write of 8 bytes from a local array to our own pipe.
    assert_eq!(unsafe { libc::write(wr, [1u8; 8].as_ptr().cast(), 8) }, 8);
    let t = std::time::Instant::now();
    while !r.done[q as usize].iter().any(|c| c.slot == 7) {
        r.enter();
        r.reap();
        assert!(
            t.elapsed().as_secs() < 10,
            "WARNING TIMEOUT pipe read exceeded 10s (completion wait)"
        );
    }
    assert_eq!(r.sq.out(), 0, "the read's SQE is free after its CQE");
    assert_eq!(buf, [1u8; 8]);
    r.drop_queue(q);
    // SAFETY: our own fds.
    unsafe {
        libc::close(rd);
        libc::close(wr);
    }
}

/// Data-cache reads come from registered chunks of the thread's ring and read the right bytes; a freed chunk goes back to
/// the kernel after `trim_ram` (the region's own state, not the process-wide counter other tests move), buffers dropped
/// on another thread come home, and the current chunk stays.
#[test]
fn cache_reads_use_registered_chunks_and_chunks_are_returned() {
    let Some((c, p)) = file_ctrl("cr", 64 << 20) else {
        return;
    };
    let mut d = c.open_queue(8);
    let pat: Vec<u8> = (0..65536u32).map(|i| (i * 13 + 5) as u8).collect();
    let mut w = d.alloc_buf_uninit(65536);
    w.copy_from_slice(&pat);
    d.submit_write(0, w, 1).unwrap();
    wait_all(&mut d, 1);
    let chunks = || CACHE.with(|c| (c.borrow().chunks.iter().flatten().count(), c.borrow().idle));
    let probe = d.alloc_buf_ram_uninit(4096);
    if !matches!(probe.kind, Kind::Cache { .. }) {
        eprintln!("no sparse buffer table on this kernel: cache reads are plain memory");
        return;
    }
    drop(probe);
    // fill more than two chunks with 64 KiB reads: all fixed, all correct
    let per_chunk = CACHE_CHUNK / 65536;
    let mut held = Vec::new();
    for i in 0..2 * per_chunk + 5 {
        let b = d.alloc_buf_ram_uninit(65536);
        assert!(matches!(b.kind, Kind::Cache { .. }), "read {i}");
        d.submit_read(0, b, 100 + i as u64).unwrap();
        for c in wait_all(&mut d, 1) {
            let b = c.buf.unwrap();
            assert_eq!(b.as_slice(), &pat[..], "read {i}");
            held.push(b);
        }
    }
    assert_eq!(chunks().0, 3);
    // freeing everything: the two older chunks go back after the trim, the current one stays
    let moved: Vec<KBuf> = held.drain(..per_chunk).collect();
    std::thread::spawn(move || drop(moved)).join().unwrap(); // foreign drop: comes home with the next allocation
    drop(held);
    drop(d.alloc_buf_ram_uninit(65536)); // adopts the returned buffers
    assert_eq!(chunks(), (3, 2));
    // the trim's TRIM_TIME slice is the wall clock on this live path, and the parallel test load can stretch one
    // trim's release work past it: whatever chunks one trim leaves idle, the next takes (the first chunk of its
    // per-chunk loop always proceeds), so trim until both are back — what is asserted is that `trim_ram` alone
    // returns them and the current chunk stays; the exact per-pass counts are the injected-clock trim tests'
    // business. A trim that cannot take a chunk is a bug the bound catches.
    for _ in 0..4 {
        if chunks() == (1, 0) {
            break;
        }
        d.trim_ram(0, u64::MAX);
    }
    assert_eq!(chunks(), (1, 0));
    // a buffer of a released chunk's size class is carved fresh again, still correct
    let b = d.alloc_buf_ram_uninit(65536);
    d.submit_read(0, b, 9).unwrap();
    assert_eq!(
        wait_all(&mut d, 1)[0].buf.as_ref().unwrap().as_slice(),
        &pat[..]
    );
    drop(d);
    let _ = std::fs::remove_file(p);
}

/// A failed unregister of a dead chunk keeps the chunk (still mapped and registered, its free-list entries valid) and
/// counts it back into `idle`, so the next trim retries it; it must not gate growth. The
/// unregister step is injected; a real ring only backs the "growth works again" check.
#[test]
fn cache_unregister_failure_keeps_the_chunk_idle_and_retries() {
    let ring = KRing::new().expect("device ring");
    let mut r = CacheRegion {
        ring: ring.id,
        chunks: Vec::new(),
        bins: vec![Vec::new(); MAX_POOL_BLK + 1],
        cur: Some(0),
        idle: 0,
        budgets: Vec::new(),
        budget_sum: 0,
        resident: 0,
        dead_frozen: 0,
        stop: None,
        grow_failed: false,
        grow_warned: false,
        slot_warned: false,
        unreg_warned: false,
        next: None,
    };
    // three chunks as grow/put leave them: 0 is current with a live buffer, 1 and 2 are idle with one free buffer each
    for i in 0..3u16 {
        let base = map_chunk().expect("map chunk");
        r.chunks.push(Some(CacheChunk {
            base,
            used: TOUCH,
            live_bytes: u32::from(i == 0) * TOUCH as u32,
            advised: 0,
            frozen: false,
            pages: [0; CACHE_CHUNK / TOUCH / 64],
            live: u32::from(i == 0),
        }));
        if i == 0 {
            r.chunks[0]
                .as_mut()
                .expect("chunk 0")
                .pages_live(base, 1);
        }
        r.resident += CACHE_CHUNK;
        CACHE_RESIDENT.fetch_add(CACHE_CHUNK as u64, Ordering::Relaxed);
        if i > 0 {
            r.bins[0].push((base, i + 1, false));
            r.idle += 1;
        }
        CACHE_CHUNKS.fetch_add(1, Ordering::Relaxed);
    }
    let kept = r.chunks[1].as_ref().expect("chunk 1").base;
    let mut injected = false;
    r.release_idle_with(|i| {
        if i == 1 && !injected {
            injected = true;
            return Err(std::io::Error::other("injected unregister failure"));
        }
        Ok(())
    });
    assert!(injected, "the injected failing unregister was not reached");
    assert!(
        !r.grow_failed,
        "a failed unregister is no growth failure: the growth retry gate stays open"
    );
    assert_eq!(r.idle, 1, "the chunk that stayed is idle again");
    assert_eq!(
        r.chunks[1].as_ref().map(|c| c.base),
        Some(kept),
        "the kept chunk stays mapped in the region"
    );
    assert!(r.chunks[2].is_none(), "the other dead chunk is released");
    assert!(
        r.bins[0].iter().any(|&(_, s, _)| s == 2),
        "the kept chunk's free buffer stays usable"
    );
    assert!(
        r.bins[0].iter().all(|&(_, s, _)| s != 3),
        "the released chunk's free buffer is gone"
    );
    // the next trim retries the kept chunk
    r.release_idle_with(|_| Ok(()));
    assert_eq!(r.idle, 0);
    assert!(
        r.chunks[1].is_none(),
        "the kept chunk is released by the next trim"
    );
    assert!(
        r.bins[0].is_empty(),
        "no free-list entry points into an unmapped chunk"
    );
    // the region's own chunk table: the process-wide `CACHE_CHUNKS` counter is moved by the cache regions of tests that
    // run in parallel (`cache_reads_use_registered_chunks_and_chunks_are_returned` asserts its own region for that reason)
    assert_eq!(
        r.chunks.iter().flatten().count(),
        1,
        "every released chunk left the region, only the current chunk stays"
    );
    // growth takes a free slot again (skipped without the sparse buffer table)
    if ring.cache_slots > 0 {
        let i = r
            .grow(&ring)
            .expect("cache growth works again after the retried trim");
        assert_eq!(i, 1);
        let c = r.chunks[i].take().expect("grown chunk");
        let empty = libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        };
        // SAFETY: clearing the slot grow registered.
        unsafe {
            ring.ring
                .submitter()
                .register_buffers_update(i as u32 + 1, &[empty], None)
        }
        .expect("unregister the grown chunk");
        // SAFETY: unregistered above, no buffer points into it.
        unsafe { libc::munmap(c.base as *mut libc::c_void, CACHE_CHUNK) };
        CACHE_CHUNKS.fetch_sub(1, Ordering::Relaxed);
        CACHE_RESIDENT.fetch_sub(CACHE_CHUNK as u64, Ordering::Relaxed);
    } else {
        eprintln!("no sparse buffer table on this kernel: growth check skipped");
    }
    // the region's current chunk never goes back on drop: unmap it here and count it out
    let c = r.chunks[0].take().expect("current chunk");
    // SAFETY: never registered, no buffer points into it.
    unsafe { libc::munmap(c.base as *mut libc::c_void, CACHE_CHUNK) };
    CACHE_CHUNKS.fetch_sub(1, Ordering::Relaxed);
    CACHE_RESIDENT.fetch_sub(CACHE_CHUNK as u64, Ordering::Relaxed);
}

/// A failed growth (`grow_with`: mmap or registration) fails only that growth: it returns `None` so the allocation uses
/// plain memory, keeps no chunk of a failed registration, and lets exactly one retry through after the next trim instead
/// of calling mmap/register on every demand (rev5 NVME-5). The map and register steps are injected; a successful map is a
/// real chunk that the test unmaps again.
#[test]
fn cache_growth_failure_fails_only_that_growth() {
    let mut r = CacheRegion {
        ring: 0,
        chunks: Vec::new(),
        bins: vec![Vec::new(); MAX_POOL_BLK + 1],
        cur: None,
        idle: 0,
        budgets: Vec::new(),
        budget_sum: 0,
        resident: 0,
        dead_frozen: 0,
        stop: None,
        grow_failed: false,
        grow_warned: false,
        slot_warned: false,
        unreg_warned: false,
        next: None,
    };
    let slots = 4;
    let live = |r: &CacheRegion| r.chunks.iter().flatten().count();
    // (a) the registration fails: no chunk stays in the region, the retry gate is set
    let mut registered = 0;
    assert!(
        r.grow_with(slots, map_chunk, |_, _| {
            registered += 1;
            Err(std::io::Error::other("injected register failure"))
        })
        .is_none(),
        "a failed registration fails the growth"
    );
    assert_eq!(registered, 1, "the failing registration was reached");
    assert_eq!(
        live(&r),
        0,
        "the chunk of a failed registration is unmapped and not kept"
    );
    assert!(
        r.cur.is_none(),
        "the chunk of a failed registration is not current"
    );
    assert!(r.grow_failed, "a failed growth sets the retry gate");
    // (b) no trim yet: the next demand neither maps nor registers
    let (mut mapped, before) = (0, registered);
    assert!(
        r.grow_with(
            slots,
            || {
                mapped += 1;
                map_chunk()
            },
            |_, _| {
                registered += 1;
                Ok(())
            }
        )
        .is_none(),
        "a failed growth is not retried before the next trim"
    );
    assert_eq!(
        (mapped, registered),
        (0, before),
        "the retry gate keeps mmap and register from the kernel"
    );
    // (c) the trim clears the gate even though it has no idle chunk
    r.release_idle_with(|_| Ok(()));
    assert!(!r.grow_failed, "the trim ends the growth retry gate");
    // (d) the next demand grows again
    let i = r
        .grow_with(slots, map_chunk, |_, _| {
            registered += 1;
            Ok(())
        })
        .expect("cache growth works again after the trim");
    assert_eq!(registered, before + 1, "the retry registered the chunk");
    assert_eq!(live(&r), 1, "the grown chunk is the region's only chunk");
    assert_eq!(r.cur, Some(i));
    let c = r.chunks[i].take().expect("grown chunk");
    // SAFETY: the injected registration never touched a ring, no buffer points into it.
    unsafe { libc::munmap(c.base as *mut libc::c_void, CACHE_CHUNK) };
    CACHE_CHUNKS.fetch_sub(1, Ordering::Relaxed);
    CACHE_RESIDENT.fetch_sub(CACHE_CHUNK as u64, Ordering::Relaxed);
    r.cur = None;
    // (e) the mmap failure takes the same path
    let (mut mapped, before) = (0, registered);
    assert!(
        r.grow_with(
            slots,
            || {
                mapped += 1;
                None
            },
            |_, _| {
                registered += 1;
                Ok(())
            }
        )
        .is_none(),
        "a failed mmap fails the growth"
    );
    assert_eq!(mapped, 1, "the failing mmap was reached");
    assert_eq!(
        registered, before,
        "nothing is registered for a chunk that was not mapped"
    );
    assert_eq!(live(&r), 0, "no chunk is kept after a failed mmap");
    assert!(r.grow_failed, "a failed mmap sets the retry gate");
    let before_map = mapped;
    assert!(
        r.grow_with(
            slots,
            || {
                mapped += 1;
                map_chunk()
            },
            |_, _| {
                registered += 1;
                Ok(())
            }
        )
        .is_none(),
        "a failed mmap is not retried before the next trim"
    );
    assert_eq!(
        (mapped, registered),
        (before_map, before),
        "the retry gate keeps mmap and register from the kernel"
    );
    r.release_idle_with(|_| Ok(()));
    assert!(!r.grow_failed, "the next trim ends the retry gate");
    let i = r
        .grow_with(slots, map_chunk, |_, _| {
            registered += 1;
            Ok(())
        })
        .expect("the mmap succeeds again after the trim");
    assert_eq!(live(&r), 1);
    let c = r.chunks[i].take().expect("grown chunk");
    // SAFETY: the injected registration never touched a ring, no buffer points into it.
    unsafe { libc::munmap(c.base as *mut libc::c_void, CACHE_CHUNK) };
    CACHE_CHUNKS.fetch_sub(1, Ordering::Relaxed);
    CACHE_RESIDENT.fetch_sub(CACHE_CHUNK as u64, Ordering::Relaxed);
}

/// A growth that finds every fixed-buffer slot of the chunk table held — a live or a frozen chunk, a demoted one
/// keeps its slot until it fully ages out and the trim unmaps it (adr 0633 am. 7's tier-2 cascades can pin the
/// table near the 16 GiB/core envelope) — returns `None` without silence: the attempt is counted
/// (`kcache_slot_full`, every one of them) and warned once per full streak, the next successful growth clears the
/// warning and the table filling again re-arms it. No retry gate is set: the slot check is a table scan, no kernel
/// call to keep off the op path, and the reads fall back to heap memory (`kcache_heap`) until a trim frees a slot.
#[test]
fn a_full_chunk_table_counts_and_warns_once_per_streak() {
    let mut r = CacheRegion {
        ring: 0,
        chunks: Vec::new(),
        bins: vec![Vec::new(); MAX_POOL_BLK + 1],
        cur: None,
        idle: 0,
        budgets: Vec::new(),
        budget_sum: 0,
        resident: 0,
        dead_frozen: 0,
        stop: None,
        grow_failed: false,
        grow_warned: false,
        slot_warned: false,
        unreg_warned: false,
        next: None,
    };
    let full = || CACHE_SLOT_FULL.load(Ordering::Relaxed);
    let before = full();
    // a table of one slot: the first growth takes it, the next finds it held
    let i = r
        .grow_with(1, map_chunk, |_, _| Ok(()))
        .expect("the first growth takes the only slot");
    assert_eq!(r.cur, Some(i));
    assert_eq!(full(), before, "a taken slot is not a full table");
    assert!(!r.slot_warned, "nothing warned before the table filled");
    for n in 1..=2 {
        assert!(
            r.grow_with(1, || panic!("a full table maps nothing"), |_, _| {
                panic!("a full table registers nothing")
            })
            .is_none(),
            "the {n}. demand on the full table fails the growth"
        );
        assert_eq!(full(), before + n, "every failed demand is counted");
        assert!(!r.grow_failed, "a full table sets no retry gate");
    }
    assert!(r.slot_warned, "the full table warned once, not per demand");
    // the slot frees (the trim unmapped the chunk): the next growth succeeds and clears the warning
    let c = r.chunks[i].take().expect("grown chunk");
    // SAFETY: the injected registration never touched a ring, no buffer points into it.
    unsafe { libc::munmap(c.base as *mut libc::c_void, CACHE_CHUNK) };
    CACHE_CHUNKS.fetch_sub(1, Ordering::Relaxed);
    CACHE_RESIDENT.fetch_sub(CACHE_CHUNK as u64, Ordering::Relaxed);
    r.cur = None;
    let i = r
        .grow_with(1, map_chunk, |_, _| Ok(()))
        .expect("the freed slot grows again");
    assert!(!r.slot_warned, "the successful growth ended the full streak");
    // the table fills again: the warning is re-armed, one for this streak
    assert!(
        r.grow_with(1, || panic!("a full table maps nothing"), |_, _| {
            panic!("a full table registers nothing")
        })
        .is_none()
    );
    assert_eq!(full(), before + 3, "the refilled table counts again");
    assert!(r.slot_warned, "the refilled table warns again");
    let c = r.chunks[i].take().expect("grown chunk");
    // SAFETY: the injected registration never touched a ring, no buffer points into it.
    unsafe { libc::munmap(c.base as *mut libc::c_void, CACHE_CHUNK) };
    CACHE_CHUNKS.fetch_sub(1, Ordering::Relaxed);
    CACHE_RESIDENT.fetch_sub(CACHE_CHUNK as u64, Ordering::Relaxed);
    r.cur = None;
}

/// `trim_ram` must reach the trim when a growth failed even though nothing is idle: only the trim clears
/// [`CacheRegion::grow_failed`], so an early return there would block growth for the process (rev5 NVME-5). The device
/// only supplies the ring `trim_ram` binds.
#[test]
fn trim_ram_clears_the_growth_retry_gate_without_idle_chunks() {
    let Some((c, p)) = file_ctrl("trim", 1 << 20) else {
        return;
    };
    let mut d = c.open_queue(4);
    CACHE.with(|c| {
        let mut c = c.borrow_mut();
        assert_eq!(c.idle, 0, "the test starts without an idle chunk");
        c.grow_failed = true;
    });
    d.trim_ram(0, u64::MAX);
    assert!(
        !CACHE.with(|c| c.borrow().grow_failed),
        "a trim with nothing idle did not clear the growth retry gate"
    );
    drop(d);
    let _ = std::fs::remove_file(p);
}

/// [`CacheRegion::trim_due`] is the predicate `trim_ram` gates on (`trim_ram` binds a ring, so the predicate is the
/// seam for its states; the call-site test above covers the gate itself): a failed growth is due with nothing
/// idle, because the trim is what clears its retry gate; a demoted chunk that fully aged out and a region over its
/// consumers' budgets are due as well (adr 0633 am. 7).
#[test]
fn trim_is_due_for_a_failed_growth_without_idle_chunks() {
    let mut r = CacheRegion {
        ring: 0,
        chunks: Vec::new(),
        bins: Vec::new(),
        cur: None,
        idle: 0,
        budgets: Vec::new(),
        budget_sum: 0,
        resident: 0,
        dead_frozen: 0,
        stop: None,
        grow_failed: false,
        grow_warned: false,
        slot_warned: false,
        unreg_warned: false,
        next: None,
    };
    assert!(
        !r.trim_due(),
        "nothing idle and no failed growth: there is nothing to trim"
    );
    r.grow_failed = true;
    assert!(
        r.trim_due(),
        "a failed growth is trimmed: the trim clears its retry gate"
    );
    r.grow_failed = false;
    r.idle = 1;
    assert!(r.trim_due(), "an idle chunk is trimmed");
    r.idle = 0;
    r.dead_frozen = 1;
    assert!(
        r.trim_due(),
        "a demoted chunk whose buffers all went back is trimmed: the trim unmaps it"
    );
    r.dead_frozen = 0;
    // no consumer told a budget: an unbounded region never demotes
    r.resident = 8 * CACHE_CHUNK;
    assert!(
        !r.trim_due(),
        "without a budget the region only releases idle chunks"
    );
    r.budgets.push((7, 0));
    r.budget_sum = 0;
    assert!(
        r.trim_due(),
        "a registered consumer with nothing budgeted demotes the region"
    );
    r.budgets[0].1 = (8 * CACHE_CHUNK) as u64;
    r.budget_sum = (8 * CACHE_CHUNK) as u64;
    assert!(
        !r.trim_due(),
        "within its budget and the allowance there is nothing to trim"
    );
}

/// A region for the demote tests: `cur` chunks with one live extent of `pages` 4 KiB pages at the chunk base each
/// (`frozen[0]` = the current chunk is carved one page), every page of every chunk faulted in (what the fill reads
/// of the live extents would have left), counted as resident, a free-list entry of the idle chunk in the bins.
fn demote_region(ring: &KRing, live: &[usize]) -> (CacheRegion, Vec<usize>) {
    let mut r = CacheRegion {
        ring: ring.id,
        chunks: Vec::new(),
        bins: vec![Vec::new(); MAX_POOL_BLK + 1],
        cur: Some(0),
        idle: 0,
        budgets: Vec::new(),
        budget_sum: 0,
        resident: 0,
        dead_frozen: 0,
        stop: None,
        grow_failed: false,
        grow_warned: false,
        slot_warned: false,
        unreg_warned: false,
        next: None,
    };
    let mut bases = Vec::new();
    for (i, &pages) in live.iter().enumerate() {
        let base = map_chunk().expect("map chunk");
        bases.push(base);
        // SAFETY: the chunk's own private mapping, written page by page.
        for at in (0..CACHE_CHUNK).step_by(TOUCH) {
            unsafe { std::ptr::write_volatile((base + at) as *mut u8, 0) };
        }
        r.chunks.push(Some(CacheChunk {
            base,
            used: (pages * TOUCH).max(TOUCH),
            live_bytes: (pages * TOUCH) as u32,
            advised: 0,
            frozen: false,
            pages: [0; CACHE_CHUNK / TOUCH / 64],
            live: u32::from(pages > 0),
        }));
        if pages > 0 {
            r.chunks[i].as_mut().expect("chunk").pages_live(base, pages);
        } else {
            r.bins[1].push((base, i as u16 + 1, false));
            r.idle += 1;
        }
        r.resident += CACHE_CHUNK;
        CACHE_CHUNKS.fetch_add(1, Ordering::Relaxed);
        CACHE_RESIDENT.fetch_add(CACHE_CHUNK as u64, Ordering::Relaxed);
    }
    (r, bases)
}

/// Give every live extent of `r` back (as its buffers dropping would), drop the current chunk out of the region and
/// trim: everything the region held is unmapped and its resident bytes zero (the demote tests' cleanup — the region
/// owns nothing but mapped memory and counters, both of which this returns). The trim runs on the injected
/// never-advancing clock ([`still_clock`]): one pass takes all its per-chunk work, whatever the machine's load.
fn drain_region(mut r: CacheRegion) {
    // only the live extents go back through `put` (a chunk with no live buffer was never carved: its release
    // is the trim's, below)
    let live: Vec<(u16, usize, usize)> = r
        .chunks
        .iter()
        .enumerate()
        .filter_map(|(i, c)| {
            c.as_ref()
                .filter(|c| c.live_bytes > 0)
                .map(|c| (i as u16 + 1, c.base, (c.live_bytes / TOUCH as u32) as usize))
        })
        .collect();
    for (slot, base, class) in live {
        r.put(slot, base, class, false);
    }
    if let Some(i) = r.cur {
        r.cur = None;
        if r.chunks[i].as_ref().is_some_and(|c| c.live == 0) {
            // the current chunk went idle the moment nothing carves it anymore
            r.idle += 1;
        }
    }
    // one pass on the never-advancing clock takes everything; the loop stays as the guard a counting bug cannot
    // hang on (a pass that cannot drain is a bug the asserts below catch, not a reason to loop forever)
    for _ in 0..100 {
        if r.idle == 0 && r.dead_frozen == 0 {
            break;
        }
        r.trim_with(&[], false, |i| {
            let _ = i;
            Ok(())
        }, still_clock());
    }
    assert!(r.chunks.iter().all(Option::is_none), "every chunk unmapped");
    assert_eq!(r.resident, 0, "no mapped-unadvised byte is left");
    assert_eq!(r.dead_frozen, 0);
    assert_eq!(r.idle, 0);
}

/// The clock the tests that are not about the [`TRIM_TIME`] slice inject into [`CacheRegion::trim_with`]: one that
/// never advances, so the slice never ends and a single trim takes all its per-chunk work. Their single-trim
/// expectations — every idle chunk released, every demote landed in one pass — are then deterministic however the
/// parallel test load stalls the machine: a real 2 ms slice under load cuts a trim's work short at random (madvise,
/// munmap, contention) and fewer chunks come back than the test expects. The live path passes the wall clock through
/// the same seam; the slice tests inject a [`SliceClock`] instead.
fn still_clock() -> impl FnMut() -> std::time::Duration {
    || std::time::Duration::ZERO
}

/// The fake clock of the [`TRIM_TIME`] slice tests, with the unregister that drives it: one
/// [`SliceClock::unregister`] — the "unregister of a loaded ring" those tests used to sleep `TRIM_TIME * 2` of wall
/// clock inside, which the parallel test load made flaky — counts itself and burns the trim's whole slice, and
/// [`SliceClock::elapsed`] is the clock the trim reads: one [`TRIM_TIME`] per unregister. The chunk counts the
/// tests assert are steps of this clock, exact, not wall-clock races.
struct SliceClock(std::cell::Cell<usize>);

impl SliceClock {
    /// The injected unregister: one call spends the trim's whole [`TRIM_TIME`] slice.
    fn unregister(&self, _i: usize) -> std::io::Result<()> {
        self.0.set(self.0.get() + 1);
        Ok(())
    }
    /// The clock the trim reads: one [`TRIM_TIME`] per injected unregister so far.
    fn elapsed(&self) -> std::time::Duration {
        TRIM_TIME * self.0.get() as u32
    }
    /// The injected unregisters so far, the count the slice tests assert.
    fn unregs(&self) -> usize {
        self.0.get()
    }
}

/// adr 0633 am. 7: a trim above the summed budgets demotes a partially-live chunk (emptiest first): its slot is
/// cleared, its free-list entries dropped (no new allocation names it), the pages no live buffer holds advised back
/// to the kernel — never a page a live extent shares — and the chunk frozen. A buffer going back to a frozen chunk
/// hands its own pages over; once the last one went back the next trim unmaps the chunk, and its slot is what a
/// growth takes again.
#[test]
fn demote_frees_free_pages_of_partially_live_chunks() {
    let ring = KRing::new().expect("device ring");
    // six chunks: the current one with one live page, then live extents of 16, 128, 384 and 384 pages, one idle
    let (mut r, bases) = demote_region(&ring, &[1, 16, 128, 384, 384, 0]);
    // a returned buffer of the emptiest chunk's free range: its entry must go with the demote
    r.bins[2].push((bases[1] + 256 * TOUCH, 2, false));
    r.trim_with(&[(9, 0)], false, |i| {
        assert!(
            matches!(i, 1 | 2 | 5),
            "the idle chunk and the emptiest two are trimmed, not chunk {i}"
        );
        Ok(())
    }, still_clock());
    let frozen = || {
        r.chunks
            .iter()
            .filter(|c| c.as_ref().is_some_and(|c| c.frozen))
            .count()
    };
    assert_eq!(frozen(), 2, "the two chunks above the allowance demoted");
    // the idle chunk was released, the two emptiest frozen, the two near-full and the current one left alone
    assert!(r.chunks[5].is_none());
    assert!(r.chunks[1].as_ref().is_some_and(|c| c.frozen));
    assert!(r.chunks[2].as_ref().is_some_and(|c| c.frozen));
    assert!(r.chunks[3].as_ref().is_some_and(|c| !c.frozen));
    assert!(r.chunks[4].as_ref().is_some_and(|c| !c.frozen));
    assert!(r.chunks[0].as_ref().is_some_and(|c| !c.frozen));
    // resident: the five chunks left (the idle one went back) minus the pages the two demotions advised
    let want = 5 * CACHE_CHUNK - 496 * TOUCH - 384 * TOUCH;
    assert_eq!(r.resident, want, "the resident bytes fell with the advice");
    // the free pages of a demoted chunk are gone from the kernel, its live pages and the untouched chunks stayed
    assert_eq!(not_resident(bases[1], CACHE_CHUNK), 496);
    assert_eq!(not_resident(bases[2], CACHE_CHUNK), 384);
    assert_eq!(not_resident(bases[3], CACHE_CHUNK), 0);
    // no free-list entry points into a frozen chunk
    assert!(
        r.bins[2].iter().all(|&(_, s, _)| s != 2),
        "the frozen chunk's free buffer is gone"
    );
    // no allocation names a frozen chunk: the carving takes the current one
    let (a, slot, _) = r.alloc(TOUCH, 1, 1, &ring).expect("the current chunk carves");
    assert_eq!(slot, 1, "the current chunk's slot");
    assert!((bases[0]..bases[0] + CACHE_CHUNK).contains(&a));
    r.put(slot, a, 1, false);
    // the last live buffer of a demoted chunk goes back: its own pages are advised over, the chunk waits for the
    // next trim to unmap it
    r.put(2, bases[1], 16, false);
    assert_eq!(r.dead_frozen, 1);
    assert_eq!(not_resident(bases[1], CACHE_CHUNK), 512);
    let before = r.resident;
    r.trim_with(&[], false, |i| {
        panic!("chunk {i}'s slot was already cleared at its demotion");
    }, still_clock());
    assert!(r.chunks[1].is_none(), "the aged-out demoted chunk is unmapped");
    // every page of it was advised back (the demotion the rest, the put its own), so its unmap frees nothing; the
    // region is still over the budget 0 folded above, and after the soft stop on the near-full chunks its last
    // resort takes the next chunk the alloc mapped ahead
    assert!(r.next.is_none());
    assert_eq!(r.resident, before - CACHE_CHUNK);
    // the freed slot is what a growth takes again
    let i = r.grow(&ring).expect("growth reuses the freed slot");
    assert_eq!(i, 1);
    let c = r.chunks[i].take().expect("grown chunk");
    let empty = libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    };
    // SAFETY: clearing the slot grow registered.
    unsafe {
        ring.ring
            .submitter()
            .register_buffers_update(i as u32 + 1, &[empty], None)
    }
    .expect("unregister the grown chunk");
    // SAFETY: unregistered above, no buffer points into it.
    unsafe { libc::munmap(c.base as *mut libc::c_void, CACHE_CHUNK) };
    CACHE_CHUNKS.fetch_sub(1, Ordering::Relaxed);
    CACHE_RESIDENT.fetch_sub(CACHE_CHUNK as u64, Ordering::Relaxed);
    r.resident -= CACHE_CHUNK;
    r.cur = None;
    // the grown chunk was taken out of `next` (mapped ahead by the alloc above): both counts balance
    drain_region(r);
}

/// The trim folds the consumers' budgets (one entry per shard, [`CacheRegion::set_budget`]): the region is bounded
/// by their sum plus the allowance, and a shrunken cap — the tree grew into the borrowed lend — demotes at the next
/// call where the larger sum still fit.
#[test]
fn budget_sums_consumers_and_shrinking_caps_demote() {
    let ring = KRing::new().expect("device ring");
    // the current chunk, four with a quarter chunk live each, one idle: 12 MiB resident
    let (mut r, _) = demote_region(&ring, &[1, 128, 128, 128, 128, 0]);
    r.trim_with(&[(1, 1 << 20), (2, 1 << 20)], false, |_| Ok(()), still_clock());
    assert_eq!(r.budgets, vec![(1, 1 << 20), (2, 1 << 20)]);
    assert_eq!(r.budget_sum, 2 << 20);
    // the idle chunk went back (10 MiB), the summed 2 MiB plus the allowance holds the rest: nothing demotes
    assert!(
        r.chunks
            .iter()
            .all(|c| c.as_ref().is_none_or(|c| !c.frozen)),
        "nothing demoted within the summed budget"
    );
    // one consumer's cap shrank to nothing: the region is 10 MiB over 1 MiB plus the allowance
    r.trim_with(&[(2, 0)], false, |_| Ok(()), still_clock());
    assert_eq!(
        r.budgets,
        vec![(1, 1 << 20), (2, 0)],
        "the entry is updated, not pushed"
    );
    assert_eq!(r.budget_sum, 1 << 20);
    assert!(
        r.chunks[1].as_ref().is_some_and(|c| c.frozen),
        "the shrunk budget demoted the emptiest chunk"
    );
    assert!(r.chunks[2].as_ref().is_none_or(|c| !c.frozen));
    drain_region(r);
}

/// A trim over budget with nothing demotable gives up (counted, `kcache_over`): every chunk near full, so a demote
/// would churn the slot table without buying envelope. What it takes instead is the pre-populated next chunk — never
/// registered, no buffer inside: the last memory the region holds without a live buffer.
#[test]
fn trim_stops_when_nothing_is_demotable() {
    let ring = KRing::new().expect("device ring");
    // the current chunk, three 7/8-live ones, and the next chunk mapped ahead: 10 MiB resident
    let (mut r, _) = demote_region(&ring, &[1, 448, 448, 448]);
    let next = map_chunk().expect("map chunk");
    r.next = Some((next, 0));
    r.resident += CACHE_CHUNK;
    CACHE_RESIDENT.fetch_add(CACHE_CHUNK as u64, Ordering::Relaxed);
    r.trim_with(&[(3, 0)], false, |_| Ok(()), still_clock());
    assert!(
        r.chunks
            .iter()
            .all(|c| c.as_ref().is_none_or(|c| !c.frozen)),
        "no near-full chunk was churned"
    );
    assert!(r.next.is_none(), "the last resort unmapped the next chunk");
    assert_eq!(
        r.resident,
        4 * CACHE_CHUNK,
        "8 MiB: the four chunks, the next gone"
    );
    drain_region(r);
}

/// adr 0633 am. 7: a trim whose ring flush could not submit its queued SQEs (EBUSY/EAGAIN/EINTR: the CQ full, a
/// signal — `enter_retry_later` keeps them queued in userspace) must not demote: a userspace-queued SQE still names
/// its buffer's chunk by fixed index, and the demote's unregister would overtake it into the kernel — the SQE,
/// submitted after its slot was cleared, faults on the stale index and fails a healthy read. The trim skips the
/// demote (and the over-budget last resort with it) and retries at a later one. The steps that are safe with queued
/// SQEs still run: a chunk an SQE names holds that buffer live (a queue owns the buffer of its SQE until its
/// completion is reaped), so it is neither idle nor fully aged out, and the pre-populated `next` is named by nothing.
#[test]
fn a_trim_with_queued_sqes_skips_the_demote() {
    let ring = KRing::new().expect("device ring");
    // the current chunk, three half-live ones, one idle, the next chunk mapped ahead: 12 MiB resident
    let (mut r, _) = demote_region(&ring, &[1, 256, 256, 256, 0]);
    let next = map_chunk().expect("map chunk");
    r.next = Some((next, 0));
    r.resident += CACHE_CHUNK;
    CACHE_RESIDENT.fetch_add(CACHE_CHUNK as u64, Ordering::Relaxed);
    let mut unregs = 0;
    r.trim_with(&[(5, 0)], true, |_| {
        unregs += 1;
        Ok(())
    }, still_clock());
    assert_eq!(unregs, 1, "the idle chunk's slot alone was cleared");
    assert!(
        r.chunks.iter().flatten().all(|c| !c.frozen),
        "no demote overtook the queued SQEs"
    );
    assert!(
        r.next.is_some(),
        "the last resort stayed off while the queue could not drain"
    );
    assert!(r.stop.is_none(), "no soft stop: the next trim retries");
    assert!(r.trim_due(), "still over budget, the demote is only deferred");
    // the flush went through (the next pass submitted the queue): the same trim demotes
    r.trim_with(&[], false, |_| {
        unregs += 1;
        Ok(())
    }, still_clock());
    assert_eq!(unregs, 3, "the idle chunk and the two emptiest demotions");
    let frozen = || r.chunks.iter().flatten().filter(|c| c.frozen).count();
    assert_eq!(frozen(), 2, "the region got under budget after two demotions");
    assert!(r.chunks[0].as_ref().is_some_and(|c| !c.frozen));
    // under budget: the last resort did not take the refill's target
    assert!(r.next.is_some());
    if let Some((base, _)) = r.next.take() {
        // SAFETY: mapped ahead, never registered, no buffer points into it.
        unsafe { libc::munmap(base as *mut libc::c_void, CACHE_CHUNK) };
        r.resident -= CACHE_CHUNK;
        CACHE_RESIDENT.fetch_sub(CACHE_CHUNK as u64, Ordering::Relaxed);
    }
    drain_region(r);
}

/// adr 0633 am. 7: a trim that cannot get under budget leaves the soft stop — the resident bytes and budget sum it
/// stopped at — and the region is not trim-due for its budget again until the resident set grows past the mark, or
/// a consumer's budget sum shrinks below it, by the re-admission step ([`stop_step`]): the stuck state (an eviction
/// wave's hundreds of near-full chunks, the very phase the demote targets) must not re-run the candidate scan and
/// the last-resort unmap on every driver pass, and churn of less than a step — a refill that reaches the mark, a
/// cap's ±128 KiB jitter — must not either. The mark is taken *before* the last resort, so the refill that maps the
/// next chunk again reaches the mark without passing it: the unmap does not churn per pass. A growth spurt past the
/// mark re-opens the gate — but its chunks sit idle, the trim's first act releases them, and the release consumes
/// the growth: the resident set lands back inside the window and the scan does not re-run. The budget shrinking
/// below the mark re-admits it for real: the scan runs, the second-tier cascade demotes the wavefront, and a new
/// mark is taken at the state it gives up on.
#[test]
fn a_soft_stopped_region_trims_nothing_again_until_it_grows() {
    let ring = KRing::new().expect("device ring");
    // the current chunk, nine 7/8-live ones, the next chunk mapped ahead: 22 MiB resident, an 8 MiB budget
    let (mut r, _) = demote_region(
        &ring,
        &[1, 448, 448, 448, 448, 448, 448, 448, 448, 448],
    );
    let next = map_chunk().expect("map chunk");
    r.next = Some((next, 0));
    r.resident += CACHE_CHUNK;
    CACHE_RESIDENT.fetch_add(CACHE_CHUNK as u64, Ordering::Relaxed);
    let mut unregs = 0;
    r.trim_with(&[(3, 8 << 20)], false, |_| {
        unregs += 1;
        Ok(())
    }, still_clock());
    assert_eq!(unregs, 0, "nothing to unregister in the stuck state");
    assert!(r.next.is_none(), "the last resort took the next chunk once");
    assert_eq!(
        r.stop,
        Some((11 * CACHE_CHUNK as u64, 8 << 20)),
        "the mark is the resident set it gave up on"
    );
    assert!(!r.trim_due(), "over budget but marked stuck: not trim-due");
    // the refill an allocation maps: `next` again, resident back at the mark — reached, not grown past
    r.populate_next(CACHE_CHUNK / 2);
    assert_eq!(r.resident as u64, r.stop.expect("the mark").0, "the refill reached the mark");
    assert!(!r.trim_due(), "reaching the mark is not growth");
    for _ in 0..3 {
        r.trim_with(&[], false, |_| {
            unregs += 1;
            Ok(())
        }, still_clock());
    }
    assert_eq!(
        unregs, 0,
        "the repeated stuck trims neither scanned nor unregistered"
    );
    assert!(r.next.is_some(), "the refill's next chunk is not churned");
    // a cap's jitter (the run block's budget moves by fractions of a chunk) must not re-open the gate
    assert!(!r.set_budget(3, (8 << 20) + 128 * 1024), "jitter up");
    assert!(!r.set_budget(3, (8 << 20) - 128 * 1024), "jitter down");
    // one chunk of growth (the refill taken as the new current chunk, the next mapped ahead): within the step.
    // The growth registers through an injected closure: no ring slot is really taken, the re-admitted trim's
    // releases below stay off the kernel.
    let i = r
        .grow_with(ring.cache_slots, map_chunk, |_, _| Ok(()))
        .expect("the growth takes the refill's chunk");
    assert_eq!(i, 10, "a fresh slot");
    r.populate_next(CACHE_CHUNK / 2);
    assert!(!r.trim_due(), "a single chunk of growth is not a step");
    // a consumer's budget sum shrank below the mark by the step: the trim is due again
    assert!(r.set_budget(3, 0), "a shrunken budget re-admits the trim");
    // given back, the mark closes the gate again (nothing changed in between)
    assert!(
        !r.set_budget(3, 8 << 20),
        "the budget returning re-closes the gate"
    );
    // four chunks more of growth: the resident set a step past the mark, the gate re-open. Their chunks sit
    // idle (their release is always due); the trim that runs releases them — and their release consumes the
    // growth, the resident set lands back inside the mark's window: the wavefront's scan does not re-run
    let mut grown = 0;
    for _ in 0..4 {
        grown = r
            .grow_with(ring.cache_slots, map_chunk, |_, _| Ok(()))
            .expect("growth");
        r.populate_next(CACHE_CHUNK / 2);
    }
    assert_eq!(grown, 14, "four more chunks");
    assert!(
        !r.soft_stopped(),
        "growth past the mark by the step re-opened the gate"
    );
    assert!(r.trim_due());
    r.trim_with(&[(3, 8 << 20)], false, |_| {
        unregs += 1;
        Ok(())
    }, still_clock());
    assert_eq!(
        unregs, 4,
        "the four idle grown chunks released, nothing else touched"
    );
    assert!(
        r.chunks.iter().flatten().all(|c| !c.frozen),
        "the wavefront is not rescanned"
    );
    assert!(r.chunks[10].is_none());
    assert!(r.chunks[11].is_none());
    assert!(r.chunks[12].is_none());
    assert!(r.chunks[13].is_none());
    assert!(
        r.chunks[14]
            .as_ref()
            .is_some_and(|c| !c.frozen && c.live == 0),
        "the grown current chunk keeps carving"
    );
    assert!(
        r.next.is_some(),
        "the last resort stayed off: the scan that orders it never ran"
    );
    assert_eq!(
        r.stop,
        Some((11 * CACHE_CHUNK as u64, 8 << 20)),
        "the mark unchanged: the release brought the region back to the state it gave up on"
    );
    assert_eq!(
        r.resident,
        12 * CACHE_CHUNK,
        "the wavefront, the grown current chunk, the refill ahead"
    );
    assert!(
        !r.trim_due(),
        "over budget but back inside the mark's window: not due"
    );
    // the live path's re-admission: a consumer's budget sum shrank below the mark by the step — the gate
    // opens and this time there is no window to land in. The demote runs, emptiest first (the old current
    // chunk, a growth took its place), latches into the second tier on the near-full wavefront (the resident
    // set is past the tier-2 threshold of the shrunken budgets) and demotes it all — the budget is the bound —
    // then takes the new mark at the state it gives up on, before the last resort takes the refill
    assert!(r.set_budget(3, 0), "a shrunken budget re-admits the trim");
    r.trim_with(&[], false, |_| {
        unregs += 1;
        Ok(())
    }, still_clock());
    assert_eq!(
        unregs, 14,
        "the old current chunk and the nine near-full demoted after the four idle releases"
    );
    assert!(r.chunks[0].as_ref().is_some_and(|c| c.frozen));
    assert_eq!(
        r.chunks.iter().flatten().filter(|c| c.frozen).count(),
        10,
        "the demoted wavefront, their live extents hold them mapped"
    );
    assert!(r.next.is_none(), "the last resort took the refill's chunk");
    assert_eq!(
        r.stop,
        Some((((448 * 9 + 1) * TOUCH + 2 * CACHE_CHUNK) as u64, 0)),
        "the new mark: the stuck state of the shrunken budgets, taken before the last resort"
    );
    assert_eq!(
        r.resident,
        (448 * 9 + 1) * TOUCH + CACHE_CHUNK,
        "the frozen live extents and the current chunk"
    );
    assert!(!r.trim_due(), "the new mark holds: the cascade's leftovers are not work");
    drain_region(r);
}

/// adr 0633 am. 7: a region whose every chunk is near-full — the eviction wave's wavefront — stays bounded: past
/// [`demote_over`] beyond the budgets the first tier's thrift (give up on a chunk that would hand back less than
/// [`DEMOTE_MIN_FREE`]) does not apply, the trim latches into the second tier and demotes the near-full candidates
/// too. The pass ends with them all demoted (still over budget: their live extents hold the rest) and takes the mark
/// at that stuck state — the steady state keeps the resident set within the allowance and the overshoot above the
/// budgets.
#[test]
fn a_fragmented_region_demotes_within_the_bounded_overshoot() {
    let ring = KRing::new().expect("device ring");
    // the current chunk, eight 260-page ones (each would hand back 1008 KiB, under the 1 MiB minimum): 18 MiB
    // resident, past the 16 MiB tier-2 threshold of the budget 0
    let (mut r, bases) = demote_region(&ring, &[1, 260, 260, 260, 260, 260, 260, 260, 260]);
    let mut unregs = 0;
    r.trim_with(&[(9, 0)], false, |_| {
        unregs += 1;
        Ok(())
    }, still_clock());
    assert_eq!(unregs, 8, "the near-full chunks demoted in the tier-2 pass");
    assert_eq!(
        r.chunks.iter().flatten().filter(|c| c.frozen).count(),
        8,
        "the near-full chunks demoted"
    );
    assert!(
        r.chunks[0].as_ref().is_some_and(|c| !c.frozen),
        "the current chunk keeps carving"
    );
    for b in &bases[1..] {
        // the pages no live extent holds went back: 252 of 512
        assert_eq!(not_resident(*b, CACHE_CHUNK), 252);
    }
    // the eight demoted chunks' live extents and the current chunk: nothing else is resident
    assert_eq!(r.resident, 8 * 260 * TOUCH + CACHE_CHUNK);
    assert_eq!(
        r.stop,
        Some(((8 * 260 * TOUCH + CACHE_CHUNK) as u64, 0)),
        "the pass demoted every candidate still over budget: the mark is its end state"
    );
    assert!(
        !r.trim_due(),
        "everything demotable demoted, the overshoot is the live extents'"
    );
    // the next trim re-runs nothing: the mark's hysteresis holds, no slot is touched
    r.trim_with(&[], false, |i| {
        panic!("chunk {i}'s slot was already cleared at its demotion");
    }, still_clock());
    assert_eq!(
        r.stop,
        Some(((8 * 260 * TOUCH + CACHE_CHUNK) as u64, 0)),
        "the stuck state is not rescanned"
    );
    assert!(!r.trim_due());
    assert!(
        (r.resident as u64) <= CACHE_ALLOWANCE + demote_over(0),
        "the steady state stays within the allowance and the overshoot"
    );
    drain_region(r);
}

/// adr 0633 am. 7: the demote loop hands chunks back only while its pass stays within [`TRIM_TIME`] (the trim runs
/// on the cache path — every fit, every driver pass — a region of thousands of chunks must not stall it): the
/// first demote of a pass always proceeds (a stalled clock cannot starve the work), the pass then ends without a
/// soft stop (the work left is not stuck, it is due), and the next trim takes the next chunk. The trim's clock is
/// injected as a fake that spends the whole slice per unregister ([`SliceClock`]): the counts below are its
/// steps, exact and deterministic — the wall-clock sleeps this used to take were the flake under the parallel
/// test load.
#[test]
fn a_time_bounded_demote_loop_resumes_at_the_next_trim() {
    let ring = KRing::new().expect("device ring");
    // the current chunk, six half-live ones (each hands back exactly the 1 MiB minimum): 14 MiB resident over
    // the budget 0
    let (mut r, _) = demote_region(&ring, &[1, 256, 256, 256, 256, 256, 256]);
    let clock = SliceClock(std::cell::Cell::new(0));
    r.trim_with(&[(5, 0)], false, |i| clock.unregister(i), || clock.elapsed());
    assert_eq!(clock.unregs(), 1, "the slice ended the pass after the first demote");
    assert_eq!(
        r.chunks.iter().flatten().filter(|c| c.frozen).count(),
        1,
        "the first demote of the pass"
    );
    assert!(
        r.stop.is_none(),
        "no stop: the demotes left are work, not a stuck state"
    );
    assert!(r.trim_due(), "the five demotes left are the next trims'");
    for _ in 0..5 {
        r.trim_with(&[], false, |i| clock.unregister(i), || clock.elapsed());
    }
    assert_eq!(clock.unregs(), 6, "one demote per trim, the last took the region under");
    assert_eq!(r.chunks.iter().flatten().filter(|c| c.frozen).count(), 6);
    assert_eq!(
        r.resident,
        4 * CACHE_CHUNK,
        "the current chunk and the six live extents"
    );
    assert!(!r.trim_due(), "under the budget 0 plus the allowance");
    drain_region(r);
}

/// adr 0633 am. 7: the dead-frozen unmap loop hands chunks back only while the trim stays within its [`TRIM_TIME`]
/// slice (the demote cascade's backlog — a wavefront aged out after the caches shrank — must not stall the cache
/// path either, the very path that created it): the first unmap of the loop always proceeds — even when the idle
/// loop before it already spent the slice, a stalled clock cannot starve the work — the rest keeps its exact
/// `dead_frozen` count (trim-due, one per waiting chunk), a released chunk alone moves the resident bytes (a
/// dead-frozen one holds none: its pages went back at the demotion and its buffers' returns), and the next trim
/// takes the next chunk. The first trim (which must land all its work) runs on the never-advancing clock
/// ([`still_clock`]), the slice-bound ones on the injected fake that spends the whole slice per unregister
/// ([`SliceClock`]) — the "unregister of a loaded ring" as a counted step instead of the wall-clock sleep the
/// parallel test load made flaky — so the shared bound ends the unmaps after one each, exactly.
#[test]
fn a_time_bounded_dead_frozen_loop_resumes_at_the_next_trim() {
    let ring = KRing::new().expect("device ring");
    // the current chunk, six half-live ones, five idle: the first trim releases the five idle and demotes the six
    // half-live (each hands back exactly the 1 MiB minimum, the region lands at the allowance of the budget 0)
    let (mut r, bases) = demote_region(&ring, &[1, 256, 256, 256, 256, 256, 256, 0, 0, 0, 0, 0]);
    r.trim_with(&[(5, 0)], false, |_| Ok(()), still_clock());
    assert_eq!(
        r.chunks.iter().flatten().filter(|c| c.frozen).count(),
        6,
        "the six half-live chunks demoted"
    );
    // their live extents age out: the backlog stands at six dead-frozen chunks, nothing of them resident anymore
    for (i, &base) in bases.iter().enumerate().skip(1).take(6) {
        r.put(i as u16 + 1, base, 256, false);
    }
    assert_eq!(r.dead_frozen, 6);
    assert_eq!(r.resident, CACHE_CHUNK, "the current chunk alone is resident");
    // a refill mapped five idle chunks next to the backlog: their releases share the slice with the unmaps
    for _ in 0..5 {
        let base = map_chunk().expect("map chunk");
        let slot = r.chunks.len() as u16 + 1;
        r.chunks.push(Some(CacheChunk {
            base,
            used: TOUCH,
            live_bytes: 0,
            advised: 0,
            frozen: false,
            pages: [0; CACHE_CHUNK / TOUCH / 64],
            live: 0,
        }));
        r.bins[1].push((base, slot, false));
        r.idle += 1;
        r.resident += CACHE_CHUNK;
        CACHE_CHUNKS.fetch_add(1, Ordering::Relaxed);
        CACHE_RESIDENT.fetch_add(CACHE_CHUNK as u64, Ordering::Relaxed);
    }
    // a budget far above the resident bytes keeps the demote loop out of the way: this is the release pass's bound
    let clock = SliceClock(std::cell::Cell::new(0));
    r.trim_with(&[(5, 32 << 20)], false, |i| clock.unregister(i), || clock.elapsed());
    assert_eq!(clock.unregs(), 1, "the slice ended the idle loop after its first release");
    assert_eq!(r.idle, 4, "the idle releases left are the next trims'");
    assert_eq!(
        r.dead_frozen, 5,
        "one unmap landed with the slice spent, the count still names the waiting five"
    );
    assert!(r.chunks[12].is_none(), "the idle chunk released");
    assert!(r.chunks[1].is_none(), "the first dead-frozen chunk unmapped");
    assert_eq!(
        r.resident,
        5 * CACHE_CHUNK,
        "the released idle chunk's 2 MiB alone: a dead-frozen chunk held nothing resident"
    );
    for n in 0..4 {
        r.trim_with(&[], false, |i| clock.unregister(i), || clock.elapsed());
        assert_eq!(
            (r.idle, r.dead_frozen, clock.unregs()),
            match n {
                0 => (3, 4, 2),
                1 => (2, 3, 3),
                2 => (1, 2, 4),
                _ => (0, 1, 5),
            },
            "one idle release and one unmap per trim, the counts exact"
        );
    }
    // the last trim has no idle release to spend the slice: the one chunk left goes in a single pass
    r.trim_with(&[], false, |_| panic!("no idle chunk left to unregister"), || clock.elapsed());
    assert_eq!(r.dead_frozen, 0, "the backlog drained over several trims");
    assert_eq!(r.idle, 0);
    assert_eq!(r.resident, CACHE_CHUNK, "the current chunk alone");
    assert!(!r.trim_due(), "under the folded budget: nothing left to trim");
    drain_region(r);
}

/// adr 0633 am. 7: the region's thread ended — a chunk with no live buffer (no `KBuf` exists, so no queued or
/// in-flight SQE names its slot: a queue owns the buffer an SQE names until its completion is reaped) and the
/// pre-populated `next` are unmapped as a trim would release them, and the region's gauges
/// (`kcache_resident_bytes` / `kcache_live_bytes` / `kcache_chunks`) do not outlive it. A chunk a live buffer
/// still holds (reply data read on another thread) only comes off the gauges: unmapping it would corrupt that
/// reader, and its return can no longer reach this region, so it stays mapped until the process ends.
#[test]
fn dropping_a_region_unmaps_its_dead_chunks_and_keeps_its_live_ones_mapped() {
    let ring = KRing::new().expect("device ring");
    // the current chunk with one live extent, one idle chunk, one half-live, `next` mapped ahead and populated
    let (mut r, bases) = demote_region(&ring, &[1, 0, 256]);
    let next = map_chunk().expect("map chunk");
    r.next = Some((next, 0));
    r.resident += CACHE_CHUNK;
    CACHE_RESIDENT.fetch_add(CACHE_CHUNK as u64, Ordering::Relaxed);
    r.populate_next(CACHE_CHUNK);
    // canary the two chunks the drop must unmap: the proof below reads the canary back
    canary(bases[1], CACHE_CHUNK);
    canary(next, CACHE_CHUNK);
    assert!(!mappings_of(bases[1], CACHE_CHUNK).starts_with("unmapped"));
    drop(r);
    // the idle chunk and the never-registered next are gone, their canary with them: a reuser of the freed address
    // (a parallel test's fresh chunk, faulted in or not) has its own bytes and a hole fails the read, so the verdict
    // takes no race — the live ones stay for their holders
    assert!(canary_pages_gone(bases[1], CACHE_CHUNK), "the idle chunk is unmapped");
    assert!(canary_pages_gone(next, CACHE_CHUNK), "the next chunk is unmapped");
    assert!(
        !mappings_of(bases[0], CACHE_CHUNK).starts_with("unmapped"),
        "the current chunk with its live buffer stays mapped"
    );
    assert!(
        !mappings_of(bases[2], CACHE_CHUNK).starts_with("unmapped"),
        "the half-live chunk stays mapped for its holder"
    );
    // the mappings the drop kept (their holders are gone with the test): hand them back here, the drop already
    // took the gauges off
    // SAFETY: the drop wrote the region's buffers off; the mappings have no user left.
    for &b in &[bases[0], bases[2]] {
        unsafe { libc::munmap(b as *mut libc::c_void, CACHE_CHUNK) };
    }
}

/// adr 0633 am. 7: the buffer of a demoted chunk never names a fixed buffer again — [`KBuf::fixed_index`] is the one
/// gate every SQE construction goes through, read or write: a stale slot index after the demote would name whatever a
/// new growth registered there. The check consults the region of the buffer's ring (its own thread); what it cannot
/// decide reads as frozen.
#[test]
fn fixed_index_of_a_frozen_chunk_is_none() {
    let ring = KRing::new().expect("device ring");
    // a live chunk in this thread's region (the TLS region the guard consults)
    let base = map_chunk().expect("map chunk");
    CACHE.with(|c| {
        let mut r = c.borrow_mut();
        r.ring = ring.id;
        r.bins = vec![Vec::new(); MAX_POOL_BLK + 1];
        r.chunks.push(Some(CacheChunk {
            base,
            used: TOUCH,
            live_bytes: TOUCH as u32,
            advised: 0,
            frozen: false,
            pages: [0; CACHE_CHUNK / TOUCH / 64],
            live: 1,
        }));
        r.chunks[0].as_mut().expect("chunk").pages_live(base, 1);
        r.cur = Some(0);
        r.resident = CACHE_CHUNK;
        CACHE_CHUNKS.fetch_add(1, Ordering::Relaxed);
        CACHE_RESIDENT.fetch_add(CACHE_CHUNK as u64, Ordering::Relaxed);
    });
    let b = KBuf {
        ptr: base as *mut u8,
        len: TOUCH,
        initialized: std::cell::Cell::new(true),
        kind: Kind::Cache {
            slot: 1,
            ring: ring.id,
        },
        owner: None,
    };
    let fx = Fx {
        arena: true,
        ring: ring.id,
    };
    assert!(
        b.fixed_index(fx).is_some(),
        "the live chunk's buffer is fixed on its ring"
    );
    CACHE.with(|c| {
        c.borrow_mut().chunks[0].as_mut().expect("chunk").frozen = true;
    });
    assert!(
        b.fixed_index(fx).is_none(),
        "a frozen chunk's buffer never names a fixed buffer again"
    );
    // a command on another thread's ring never named it either
    assert!(b.fixed_index(Fx { arena: true, ring: ring.id + 1 }).is_none());
    // the buffer goes back to the frozen chunk and the trim unmaps it (the thread's region ends clean)
    drop(b);
    CACHE.with(|c| c.borrow_mut().trim_with(&[], false, |_| Ok(()), still_clock()));
    CACHE.with(|c| {
        let c = c.borrow();
        assert!(c.chunks[0].is_none());
        assert_eq!(c.resident, 0);
    });
    // frozen by hand, so the unmap skipped the `kcache_chunks` bookkeeping the demotion would have done
    CACHE_CHUNKS.fetch_sub(1, Ordering::Relaxed);
    CACHE.with(|c| {
        let mut r = c.borrow_mut();
        r.ring = 0;
        r.bins = Vec::new();
        r.cur = None;
    });
}

/// adr 0633 am. 7: a fill read in flight while its chunk demotes completes correctly: the demote clears the chunk's
/// fixed-buffer slot only after the ring's queued SQEs were submitted, and io_uring keeps a replaced registration's
/// pages pinned until its requests complete — the read lands in the buffer's own (live, never advised) pages. The
/// device's trim with budget zero demotes the partially-live chunk the reads fill.
#[test]
fn in_flight_fill_of_a_demoted_chunk_completes_correctly() {
    let Some((c, p)) = file_ctrl("ifd", 64 << 20) else {
        return;
    };
    let mut d = c.open_queue(32);
    let pat: Vec<u8> = (0..65536u32).map(|i| (i * 13 + 5) as u8).collect();
    let mut w = d.alloc_buf_uninit(65536);
    w.copy_from_slice(&pat);
    d.submit_write(0, w, 1).unwrap();
    wait_all(&mut d, 1);
    let probe = d.alloc_buf_ram_uninit(4096);
    if !matches!(probe.kind, Kind::Cache { .. }) {
        eprintln!("no sparse buffer table on this kernel: cache reads are plain memory");
        return;
    }
    drop(probe);
    let mut held = Vec::new();
    // held reads until the sixth chunk exists: the older five are full, the sixth is the target
    let chunks = || CACHE.with(|c| c.borrow().chunks.iter().flatten().count());
    let mut i = 0;
    while chunks() < 6 {
        let b = d.alloc_buf_ram_uninit(65536);
        d.submit_read(0, b, 100 + i).unwrap();
        i += 1;
        for c in wait_all(&mut d, 1) {
            assert_eq!(
                c.buf.as_ref().unwrap().as_slice(),
                &pat[..],
                "held read {i}"
            );
            held.push(c.buf.unwrap());
        }
    }
    // the target chunk's first half goes out as fill reads (submitted, not reaped), its second is held
    let mut slots = Vec::new();
    for i in 0..16u64 {
        let b = d.alloc_buf_ram_uninit(65536);
        slots.push(match b.kind {
            Kind::Cache { slot, .. } => slot,
            _ => panic!("a cache buffer"),
        });
        d.submit_read(0, b, 200 + i).unwrap();
    }
    let target = slots[0] as usize - 1;
    assert!(
        slots.iter().all(|&s| s as usize == target + 1),
        "the 16 fill reads share one chunk"
    );
    // the current chunk moves past the target: alloc until it is not the one being carved anymore
    while CACHE.with(|c| c.borrow().cur == Some(target)) {
        held.push(d.alloc_buf_ram_uninit(65536));
    }
    // the target's held half goes back to the free list: half of it live through the in-flight reads
    let (second, keep): (Vec<KBuf>, Vec<KBuf>) = held
        .into_iter()
        .partition(|b| matches!(b.kind, Kind::Cache { slot, .. } if slot as usize == target + 1));
    held = keep;
    drop(second);
    let ring_id = CACHE.with(|c| c.borrow().ring);
    d.trim_ram(0, 0);
    CACHE.with(|c| {
        let c = c.borrow();
        assert!(
            c.chunks[target].as_ref().is_some_and(|k| k.frozen),
            "the half-live chunk demoted"
        );
        assert_eq!(
            c.chunks[target].as_ref().unwrap().live,
            16,
            "the 16 fill reads keep their buffers live"
        );
    });
    // every fill read completed against the pinned old registration
    for c in wait_all(&mut d, 16) {
        assert_eq!(
            c.buf.as_ref().unwrap().as_slice(),
            &pat[..],
            "the fill read of a demoted chunk completes correctly"
        );
        held.push(c.buf.unwrap());
    }
    // the reaped buffers of the frozen chunk never name a fixed buffer again
    let fx = Fx {
        arena: true,
        ring: ring_id,
    };
    let frozen = held
        .iter()
        .filter(|b| matches!(b.kind, Kind::Cache { slot, .. } if slot as usize == target + 1))
        .count();
    assert_eq!(frozen, 16, "the fill buffers belong to the demoted chunk");
    for b in &held {
        if let Kind::Cache { slot, .. } = b.kind
            && slot as usize == target + 1
        {
            assert!(b.fixed_index(fx).is_none());
        }
    }
    // the buffers age out and the next trim unmaps the chunk
    drop(held);
    d.trim_ram(0, 0);
    CACHE.with(|c| {
        assert!(
            c.borrow().chunks[target].is_none(),
            "the demoted chunk unmapped once its buffers went back"
        );
    });
    drop(d);
    let _ = std::fs::remove_file(p);
}

/// The passthrough scenario's panic-safe restore of the namespace's first LBAs: from the pattern write on this
/// guard owns the queue, and any exit that is not the success path's explicit restore — a failed assert, a panic
/// between the write and that restore — writes the backed-up bytes back in its drop, so the pattern never stays
/// where a superblock may sit. The write is tagged ([`RESTORE_TAG`]) and waited for without asserting (a panic
/// in a drop while unwinding would abort the runner and take the failure's message with it), bounded like every
/// wait here (10 s); whatever else is still in flight completes with it — the scenario is over on this path, its
/// checks are gone with it, and reaping them here cannot swallow a later wait the way the success path's restore
/// must avoid. A refused or uncompleted write is said on stderr; the success path marks the guard `done` after
/// its own verified restore instead.
struct RestoreFirstLbas {
    dev: KernelDev,
    saved: Vec<u8>,
    done: bool,
}

impl Drop for RestoreFirstLbas {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let mut w = self.dev.alloc_buf_uninit(self.saved.len());
        w.copy_from_slice(&self.saved);
        if self.dev.submit_write(0, w, RESTORE_TAG).is_err() {
            eprintln!(
                "WARNING kernel store: the passthrough scenario's restore write was refused: its pattern is still on the namespace's first LBAs"
            );
            return;
        }
        let mut done = Vec::new();
        let t = std::time::Instant::now();
        while t.elapsed().as_secs() < 10 {
            self.dev.poll(0, &mut done);
            if done.iter().any(|c| c.tag == RESTORE_TAG) {
                return;
            }
        }
        eprintln!(
            "WARNING kernel store: the passthrough scenario's restore write did not complete in 10 s: its pattern may still be on the namespace's first LBAs"
        );
    }
}

/// Completion tag of [`RestoreFirstLbas`]'s write: the scenario's own tags are small LBA-numbered ones.
const RESTORE_TAG: u64 = u64::MAX;

/// adr 0633 am. 7 through passthrough (adr 0169): the fill reads in flight while their chunk demotes name its
/// fixed-buffer slot in NVMe commands (`IORING_URING_CMD_FIXED`) — io_uring keeps the replaced registration's pages
/// pinned until they complete, so the reads land in their own live pages and their reaped buffers never name a
/// fixed buffer again. The scenario of [`in_flight_fill_of_a_demoted_chunk_completes_correctly`] on a real
/// namespace in cmd mode: `KDEV_TEST_NG=/dev/ngXnY` (a whole namespace, opened exclusively); unset or unusable,
/// the test skips. Everything the scenario reads and writes sits in the first 16 LBAs: they are backed up first
/// and restored after (a superblock may sit there), the restore verified by read-back — and the restore holds on
/// every exit path, not only the success one: [`RestoreFirstLbas`] owns the queue from the pattern write on and
/// writes the backup back if the scenario dies mid-run.
#[test]
fn in_flight_fill_of_a_demoted_chunk_completes_correctly_through_passthrough() {
    let Some(ng) = std::env::var_os("KDEV_TEST_NG") else {
        eprintln!("no KDEV_TEST_NG: in-flight fill through passthrough skipped");
        return;
    };
    let Ok(c) = KernelCtrl::open(Path::new(&ng)) else {
        eprintln!("KDEV_TEST_NG unusable: in-flight fill through passthrough skipped");
        return;
    };
    if c.c.mode != Mode::Cmd {
        eprintln!("KDEV_TEST_NG without fixed-buffer passthrough: skipped");
        return;
    }
    let mut d = c.open_queue(32);
    // the scenario writes its pattern over the first 16 LBAs: what sat there comes back after it
    let backup = d.alloc_buf_uninit(65536);
    d.submit_read(0, backup, 1).unwrap();
    let mut done = wait_all(&mut d, 1);
    assert!(done.iter().all(|c| c.result.is_ok()), "the backup read");
    let saved: Vec<u8> = done
        .pop()
        .and_then(|c| c.buf)
        .map(|b| b.as_slice().to_vec())
        .expect("the backup buffer");
    let probe = d.alloc_buf_ram_uninit(4096);
    if !matches!(probe.kind, Kind::Cache { .. }) {
        eprintln!("no sparse buffer table on this kernel: cache reads are plain memory");
        drop(probe);
        drop(d);
        return;
    }
    drop(probe);
    // from the pattern write on the scenario owns the namespace's first 16 LBAs: every exit path puts the
    // backed-up bytes back — the guard's write on a failed one, the explicit verified restore on success
    let mut d = RestoreFirstLbas {
        dev: d,
        saved,
        done: false,
    };
    let pat: Vec<u8> = (0..65536u32).map(|i| (i * 13 + 5) as u8).collect();
    let mut w = d.dev.alloc_buf_uninit(65536);
    w.copy_from_slice(&pat);
    d.dev.submit_write(0, w, 1).unwrap();
    wait_all(&mut d.dev, 1);
    let mut held = Vec::new();
    // held reads until the sixth chunk exists: the older five are full, the sixth is the target
    let chunks = || CACHE.with(|c| c.borrow().chunks.iter().flatten().count());
    let mut i = 0;
    while chunks() < 6 {
        let b = d.dev.alloc_buf_ram_uninit(65536);
        d.dev.submit_read(0, b, 100 + i).unwrap();
        i += 1;
        for c in wait_all(&mut d.dev, 1) {
            assert_eq!(
                c.buf.as_ref().unwrap().as_slice(),
                &pat[..],
                "held read {i}"
            );
            held.push(c.buf.unwrap());
        }
    }
    // the target chunk's first half goes out as fill reads (submitted, not reaped), its second is held
    let mut slots = Vec::new();
    for i in 0..16u64 {
        let b = d.dev.alloc_buf_ram_uninit(65536);
        slots.push(match b.kind {
            Kind::Cache { slot, .. } => slot,
            _ => panic!("a cache buffer"),
        });
        d.dev.submit_read(0, b, 200 + i).unwrap();
    }
    let target = slots[0] as usize - 1;
    assert!(
        slots.iter().all(|&s| s as usize == target + 1),
        "the 16 fill reads share one chunk"
    );
    // the current chunk moves past the target: alloc until it is not the one being carved anymore
    while CACHE.with(|c| c.borrow().cur == Some(target)) {
        held.push(d.dev.alloc_buf_ram_uninit(65536));
    }
    // the target's held half goes back to the free list: half of it live through the in-flight reads
    let (second, keep): (Vec<KBuf>, Vec<KBuf>) = held
        .into_iter()
        .partition(|b| matches!(b.kind, Kind::Cache { slot, .. } if slot as usize == target + 1));
    held = keep;
    drop(second);
    let ring_id = CACHE.with(|c| c.borrow().ring);
    d.dev.trim_ram(0, 0);
    CACHE.with(|c| {
        let c = c.borrow();
        assert!(
            c.chunks[target].as_ref().is_some_and(|k| k.frozen),
            "the half-live chunk demoted"
        );
        assert_eq!(
            c.chunks[target].as_ref().unwrap().live,
            16,
            "the 16 fill reads keep their buffers live"
        );
    });
    // every fill read completed against the pinned old registration, through the passthrough commands
    for c in wait_all(&mut d.dev, 16) {
        assert_eq!(
            c.buf.as_ref().unwrap().as_slice(),
            &pat[..],
            "the fill read of a demoted chunk completes correctly through passthrough"
        );
        held.push(c.buf.unwrap());
    }
    // the reaped buffers of the frozen chunk never name a fixed buffer again
    let fx = Fx {
        arena: true,
        ring: ring_id,
    };
    let frozen = held
        .iter()
        .filter(|b| matches!(b.kind, Kind::Cache { slot, .. } if slot as usize == target + 1))
        .count();
    assert_eq!(frozen, 16, "the fill buffers belong to the demoted chunk");
    for b in &held {
        if let Kind::Cache { slot, .. } = b.kind
            && slot as usize == target + 1
        {
            assert!(b.fixed_index(fx).is_none());
        }
    }
    // the device's first 16 LBAs back — only after the fill reads were reaped: `wait_all` reaps every ready
    // completion, an earlier restore's wait would have swallowed theirs
    let mut restore = d.dev.alloc_buf_uninit(65536);
    restore.copy_from_slice(&d.saved);
    d.dev.submit_write(0, restore, 1).unwrap();
    let done = wait_all(&mut d.dev, 1);
    assert!(done.iter().all(|c| c.result.is_ok()), "the restore wrote");
    let check = d.dev.alloc_buf_uninit(65536);
    d.dev.submit_read(0, check, 1).unwrap();
    let read = wait_all(&mut d.dev, 1)
        .pop()
        .and_then(|c| c.buf)
        .expect("the verification read");
    assert!(
        read.as_slice() == &d.saved[..],
        "the backed-up bytes are back on the device"
    );
    drop(read);
    // the verified restore ended the guard's job: nothing it owns needs writing back anymore
    d.done = true;
    // the buffers age out and the next trim unmaps the chunk
    drop(held);
    d.dev.trim_ram(0, 0);
    CACHE.with(|c| {
        assert!(
            c.borrow().chunks[target].is_none(),
            "the demoted chunk unmapped once its buffers went back"
        );
    });
    drop(d);
}

/// Minor page faults of this thread so far (`getrusage(RUSAGE_THREAD)`; faults the kernel takes while pinning pages for a
/// buffer registration count here too).
fn thread_minflt() -> i64 {
    // SAFETY: getrusage fills the zeroed struct.
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: valid out pointer.
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut u) }, 0);
    u.ru_minflt
}

/// `AnonHugePages` of the mapping that holds `addr` (`/proc/self/smaps`), in KiB.
fn anon_huge_kb(addr: usize) -> u64 {
    let smaps = std::fs::read_to_string("/proc/self/smaps").expect("smaps");
    let mut inside = false;
    for l in smaps.lines() {
        let first = l.split_whitespace().next().unwrap_or("");
        if let Some((a, b)) = first.split_once('-')
            && let (Ok(a), Ok(b)) = (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16))
        {
            inside = (a..b).contains(&addr);
        } else if inside && let Some(v) = l.strip_prefix("AnonHugePages:") {
            return v
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .expect("AnonHugePages kB");
        }
    }
    panic!("no mapping holds {addr:#x}");
}

/// Pages of `[addr, addr + len)` not resident (`mincore`).
fn not_resident(addr: usize, len: usize) -> usize {
    let mut v = vec![0u8; len / 4096];
    // SAFETY: page-aligned range of a live mapping, one vector byte per 4 KiB page.
    let rc = unsafe { libc::mincore(addr as *mut libc::c_void, len, v.as_mut_ptr()) };
    assert_eq!(rc, 0, "mincore: {}", std::io::Error::last_os_error());
    v.iter().filter(|&&b| b & 1 == 0).count()
}

/// The byte every page of a chunk a test is about to unmap is canaried with: the unmap proof below reads it back.
const CANARY: u8 = 0xA5;

/// Canary every page of `[addr, addr + len)` (a mapped chunk this test owns), so [`canary_pages_gone`] can tell the
/// unmap from a parallel test's fresh mapping in the freed range.
fn canary(addr: usize, len: usize) {
    for p in (addr..addr + len).step_by(4096) {
        // SAFETY: page-aligned range of a mapped chunk this test owns, one byte per page.
        unsafe { std::ptr::write_volatile(p as *mut u8, CANARY) };
    }
}

/// Whether the chunk [`canary`] marked at `addr` is gone from the kernel: unmapped, or taken by a fresh mapping of a
/// parallel test. The old residency check (`mincore`: the range unmapped or pages missing) could not tell a reuse the
/// parallel test had faulted every page of — the address is reusable the instant it is freed, and the check raced the
/// reuser's faults under the parallel test load — from a chunk the unmap failed on, so a fully resident reuse read as
/// "still mapped" and the test flaked, passing alone. Reading the canary through `/proc/self/mem` needs no race: a
/// hole fails the read, the reuser's fresh pages read back the zero page or its own data, and only the pages this
/// test canaried can return the canary — an intact canary on every page is the one "still mapped" verdict.
fn canary_pages_gone(addr: usize, len: usize) -> bool {
    use std::os::unix::fs::FileExt as _;
    let mut b = vec![0u8; len];
    let m = std::fs::File::open("/proc/self/mem").expect("/proc/self/mem");
    match m.read_at(&mut b, addr as u64) {
        // the read fails on the hole of an unmapped range, or stops at one
        Err(_) => true,
        Ok(n) if n < len => true,
        Ok(_) => (0..len).step_by(4096).any(|p| b[p] != CANARY),
    }
}

/// Cache growth registers a chunk whose pages are already resident (doc/perf/r4k-tail-20261102.md): when an allocation is
/// about to open a chunk after a thread's first one, the next chunk is fully resident (before: the registration faulted all
/// 512 pages of a fresh chunk in, ~0.6 ms), and no chunk is a transparent huge page (one write would fault and zero all of
/// it). The faults and time of the opening allocations are printed, not asserted: compaction or reclaim on a loaded runner
/// may move populated pages before they are pinned.
#[test]
fn cache_growth_registers_resident_pages() {
    let Some((c, p)) = file_ctrl("cg", 64 << 20) else {
        return;
    };
    let mut d = c.open_queue(8);
    let probe = d.alloc_buf_ram_uninit(4096);
    if !matches!(probe.kind, Kind::Cache { .. }) {
        eprintln!("no sparse buffer table on this kernel: cache reads are plain memory");
        return;
    }
    let chunks = || CACHE.with(|c| c.borrow().chunks.iter().flatten().count());
    let per_chunk = CACHE_CHUNK / 4096;
    let mut held = Vec::with_capacity(3 * per_chunk);
    held.push(probe);
    let (mut checked, mut opened) = (0, 0);
    for i in 0..2 * per_chunk + 8 {
        let full = CACHE.with(|c| {
            let c = c.borrow();
            let cur = c.chunks[c.cur.expect("current chunk")]
                .as_ref()
                .expect("live");
            (cur.used + 4096 > CACHE_CHUNK).then(|| c.next.expect("next chunk mapped").0)
        });
        if let Some(next) = full {
            checked += 1;
            assert_eq!(
                not_resident(next, CACHE_CHUNK),
                0,
                "allocation {i} opens a chunk that is not resident"
            );
        }
        let before = (chunks(), thread_minflt(), std::time::Instant::now());
        let b = d.alloc_buf_ram_uninit(4096);
        let (faults, took) = (thread_minflt() - before.1, before.2.elapsed());
        assert!(matches!(b.kind, Kind::Cache { .. }), "allocation {i}");
        if chunks() > before.0 {
            opened += 1;
            eprintln!("allocation {i} opened a chunk: {faults} faults, {took:?}");
        }
        held.push(b);
    }
    assert_eq!(
        (opened, checked),
        (2, 2),
        "two chunk boundaries crossed, each checked"
    );
    // one fault = one 4 KiB page: a huge page would fault and zero a whole chunk in one write (THP `always`)
    let bases: Vec<usize> = CACHE.with(|c| {
        let c = c.borrow();
        c.chunks
            .iter()
            .flatten()
            .map(|k| k.base)
            .chain(c.next.map(|n| n.0))
            .collect()
    });
    for b in bases {
        assert_eq!(
            anon_huge_kb(b),
            0,
            "chunk {b:#x} is backed by transparent huge pages"
        );
    }
    drop(held);
    drop(d);
    let _ = std::fs::remove_file(p);
}

/// Measurement, not a check: the cost of registering one cache chunk on this kernel (doc/perf/r4k-tail-20261102.md),
/// fresh anonymous memory (the registration faults and zeroes every page) vs populated pages, each with and without
/// transparent huge pages. Run: `cargo test -p nvme --features kernel,lab --lib -- --ignored --nocapture registration_cost`.
#[test]
#[ignore = "T4: measurement: prints registration times"]
fn cache_chunk_registration_cost() {
    let Some((c, p)) = file_ctrl("cr", 64 << 20) else {
        return;
    };
    let mut d = c.open_queue(8);
    let Ok(r) = d.bind() else {
        return;
    };
    if r.cache_slots == 0 {
        eprintln!("no sparse buffer table on this kernel");
        return;
    }
    let slot = r.cache_slots; // the region fills slots from 1
    let empty = libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    };
    for round in 0..3 {
        for (populated, huge) in [(false, true), (true, true), (false, false), (true, false)] {
            // SAFETY: anonymous mapping, unmapped below after it was unregistered.
            let m = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    CACHE_CHUNK,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(m, libc::MAP_FAILED);
            if !huge {
                // SAFETY: advice on the mapping above.
                unsafe { libc::madvise(m, CACHE_CHUNK, libc::MADV_NOHUGEPAGE) };
            }
            if populated {
                for at in (0..CACHE_CHUNK).step_by(TOUCH) {
                    // SAFETY: inside the mapping above.
                    unsafe { std::ptr::write_volatile((m as usize + at) as *mut u8, 0) };
                }
            }
            let iov = libc::iovec {
                iov_base: m,
                iov_len: CACHE_CHUNK,
            };
            let (f0, t0) = (thread_minflt(), std::time::Instant::now());
            // SAFETY: the mapping stays until it is unregistered below.
            unsafe {
                r.ring
                    .submitter()
                    .register_buffers_update(slot, &[iov], None)
            }
            .expect("register");
            let (faults, reg) = (thread_minflt() - f0, t0.elapsed());
            let t1 = std::time::Instant::now();
            // SAFETY: clearing the slot registered above.
            unsafe {
                r.ring
                    .submitter()
                    .register_buffers_update(slot, &[empty], None)
            }
            .expect("unregister");
            let unreg = t1.elapsed();
            // SAFETY: unregistered above.
            unsafe { libc::munmap(m, CACHE_CHUNK) };
            eprintln!(
                "round {round} populated {populated} thp {huge}: register {reg:?} ({faults} faults), unregister {unreg:?}"
            );
        }
    }
    // populating a 4 KiB-page chunk: one write fault per page vs MADV_POPULATE_WRITE batches (no trap per page)
    for round in 0..3 {
        for batch in [0usize, 16 * TOUCH, CACHE_CHUNK] {
            let m = map_chunk().expect("map");
            let t0 = std::time::Instant::now();
            let mut at = 0;
            while at < CACHE_CHUNK {
                if batch == 0 {
                    // SAFETY: inside the mapping above.
                    unsafe { std::ptr::write_volatile((m + at) as *mut u8, 0) };
                    at += TOUCH;
                } else {
                    // SAFETY: range inside the mapping above.
                    let rc = unsafe {
                        libc::madvise(
                            (m + at) as *mut libc::c_void,
                            batch,
                            libc::MADV_POPULATE_WRITE,
                        )
                    };
                    assert_eq!(
                        rc,
                        0,
                        "MADV_POPULATE_WRITE: {}",
                        std::io::Error::last_os_error()
                    );
                    at += batch;
                }
            }
            let took = t0.elapsed();
            // SAFETY: never registered.
            unsafe { libc::munmap(m as *mut libc::c_void, CACHE_CHUNK) };
            eprintln!(
                "round {round} populate batch {batch} B: {took:?} per chunk, {:?} per page",
                took / (CACHE_CHUNK / TOUCH) as u32
            );
        }
    }
    drop(d);
    let _ = std::fs::remove_file(p);
}

/// The kernel-tier open takes the one device admission the rebind path takes (`crate::devclaim`): a foreign `flock` (a
/// running kernel-tier OSD, udev's transient event lock) refuses it, and the successful open holds the flock itself, so
/// `nvme-rebind`'s flock step and a classic OSD's record lock exclude each other with it.
///
/// Real kernel claims on a loop device this test creates (root, Linux; never a real disk). Run by
/// services/osd/deploy/tests/croit-flashstore-nvme-admission.sh on a Linux test host:
/// `cargo test -p nvme --features kernel,lab kernel_open_takes_the_device_admission -- --ignored`.
#[test]
#[ignore = "T3: root + loop devices: services/osd/deploy/tests/croit-flashstore-nvme-admission.sh"]
fn kernel_open_takes_the_device_admission() {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let sh = |c: &str| {
        let o = std::process::Command::new("sh")
            .arg("-c")
            .arg(c)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{c}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).trim().to_owned()
    };
    let t = std::env::temp_dir().join(format!("kdev-admission-{}", std::process::id()));
    std::fs::create_dir_all(&t).unwrap();
    let img = t.join("img");
    sh(&format!("truncate -s 64M {}", img.display()));
    let loopdev = sh(&format!(
        "losetup --sector-size 4096 -f --show {}",
        img.display()
    ));
    struct Cleanup(String, std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::process::Command::new("losetup")
                .arg("-d")
                .arg(&self.0)
                .status();
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }
    let _c = Cleanup(loopdev.clone(), t);
    let node = Path::new(&loopdev);
    let open = |extra: i32| {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(extra)
            .open(node)
            .unwrap()
    };
    /// `LOCK_EX` within `wait`: udev holds `LOCK_SH` on a freshly attached disk while it processes the event (systemd's
    /// block-device locking protocol), the same holder the admission waits out.
    fn lock_ex(f: &std::fs::File, wait: std::time::Duration) -> bool {
        let start = std::time::Instant::now();
        loop {
            // SAFETY: f owns an open descriptor.
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return true;
            }
            if start.elapsed() > wait {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    let settle = std::time::Duration::from_secs(10);
    // another opener holds the device flock without O_EXCL (a running OSD, a udev event): the open is refused
    let held = open(0);
    assert!(lock_ex(&held, settle), "cannot take the fixture flock");
    let e = KernelCtrl::open(node).unwrap_err();
    assert!(e.contains("in use") && e.contains("locked (flock)"), "{e}");
    drop(held);
    // the open itself holds the flock for the store's lifetime, so `nvme-rebind` (same routine) sees the OSD
    let ctrl = KernelCtrl::open(node).unwrap();
    let probe = open(0);
    assert!(
        !lock_ex(&probe, std::time::Duration::from_millis(300)),
        "the kernel-tier open must hold the device flock"
    );
    drop(probe);
    drop(ctrl);
    // and gives it back with the controller
    let free = open(0);
    assert!(
        lock_ex(&free, settle),
        "the device flock outlived the mount"
    );
}

/// Regression for driver-relative issue stamps minus store-relative reap stamps: wildly unrelated caller epochs
/// must never change backend latency. The old implementation reports almost u64::MAX ns here.
#[test]
fn kernel_latency_ignores_driver_and_store_clock_origins() {
    let Some((ctrl, path)) = file_ctrl("clock-origins", 16 << 20) else {
        return;
    };
    let mut d = ctrl.open_queue(4);
    d.note_pass(1);
    let buf = d.alloc_buf(4096);
    d.submit_write(10, buf, 1).unwrap();
    let start = std::time::Instant::now();
    let mut done = Vec::new();
    while done.is_empty() {
        d.poll(u64::MAX, &mut done);
        assert!(start.elapsed().as_secs() < 10);
    }
    assert!(done[0].latency_ns <= start.elapsed().as_nanos() as u64);
    assert!(done[0].device_latency_ns <= done[0].latency_ns);
    drop(d);
    drop(ctrl);
    let _ = std::fs::remove_file(path);
}

/// Both SPDK and kernel use this evidence calculation. With no CQ check in a 5 s reactor gap, a large observed
/// latency proves nothing; a check that still found no completion after the threshold does prove slowness.
#[test]
fn completion_evidence_excludes_the_last_reactor_gap() {
    let submit = 10_000_000_000;
    assert_eq!(
        crate::completion_latencies(submit, submit + 10, submit + 5_000_000_000),
        (10, 5_000_000_000)
    );
    assert_eq!(
        crate::completion_latencies(submit, submit + 1_000_000_000, submit + 5_000_000_000),
        (1_000_000_000, 5_000_000_000)
    );
    assert_eq!(
        crate::completion_latencies(submit, submit - 1, submit + 100),
        (0, 100)
    );
    assert_eq!(crate::completion_latencies(0, submit, submit + 100), (0, 0));
}

/// Actual enter and CQ paths, using a pipe to control completion. The old pre-enter/pass stamp wrongly charges
/// time queued before enter, and full reap latency wrongly charges the subsequent 5 s gap without CQ checks.
#[test]
fn kernel_submission_and_first_reap_bound_the_evidence() {
    let mut fds = [0i32; 2];
    // SAFETY: two valid output integers.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (rd, wr) = (fds[0], fds[1]);
    let mut r = KRing::new().expect("device ring");
    let q = r.add_queue(rd, rd).unwrap();
    let mut buf = [0u8; 8];
    let read: squeue::Entry128 = opcode::Read::new(types::Fd(rd), buf.as_mut_ptr(), 8)
        .build()
        .user_data(u64::from(q) << 32 | 7)
        .into();
    let index = r.push(&read).unwrap();
    assert_eq!(r.sq.issued(index), 0, "queued is not submitted");
    // Advance just the test clock, with no sleep or extra timer.
    r.epoch -= std::time::Duration::from_secs(5);
    r.reap();
    let pre_enter = r.previous_reap;
    r.flush();
    let issued = r.sq.issued(index);
    assert!(
        issued >= pre_enter,
        "no pre-enter time charged to the device"
    );
    r.reap(); // a real empty CQ check while the read is outstanding
    let previous = r.previous_reap;
    r.epoch -= std::time::Duration::from_secs(5);
    // SAFETY: our own pipe and local input buffer.
    assert_eq!(unsafe { libc::write(wr, [1u8; 8].as_ptr().cast(), 8) }, 8);
    r.wait_completion(q, std::time::Duration::from_secs(1));
    let start = std::time::Instant::now();
    while r.done[q as usize].is_empty() {
        r.reap();
        assert!(start.elapsed().as_secs() < 10);
    }
    let c = &r.done[q as usize][0];
    assert_eq!(c.device_latency_ns, previous.saturating_sub(issued));
    assert!(
        c.latency_ns >= 5_000_000_000,
        "observed includes reactor gap"
    );
    assert!(
        c.device_latency_ns < 1_000_000_000,
        "no proof of slow device IO"
    );
    assert_eq!(
        r.sq.issued(index),
        0,
        "a sibling's reap ends device age too"
    );
    let timing = (c.device_latency_ns, c.latency_ns);
    r.epoch -= std::time::Duration::from_secs(5);
    r.reap();
    let c = &r.done[q as usize][0];
    assert_eq!(
        (c.device_latency_ns, c.latency_ns),
        timing,
        "delivery cannot retime a CQE"
    );
    r.done[q as usize].clear();
    // Reuse the SQE for a different queue slot. An undelivered old slot must not acquire its successor's age.
    let read: squeue::Entry128 = opcode::Read::new(types::Fd(rd), buf.as_mut_ptr(), 8)
        .build()
        .user_data(u64::from(q) << 32 | 8)
        .into();
    let reused = r.push(&read).unwrap();
    assert_eq!(reused, index);
    r.flush();
    assert_eq!(r.sq.issued_for(index, u64::from(q) << 32 | 7), 0);
    assert!(r.sq.issued_for(index, u64::from(q) << 32 | 8) > 0);
    // This time a real CQ check finds the command still absent after 2 s, proving device slowness.
    r.epoch -= std::time::Duration::from_secs(2);
    r.reap();
    assert!(r.done[q as usize].is_empty());
    // SAFETY: our own pipe and local input buffer.
    assert_eq!(unsafe { libc::write(wr, [2u8; 8].as_ptr().cast(), 8) }, 8);
    r.wait_completion(q, std::time::Duration::from_secs(1));
    r.reap();
    assert_eq!(r.done[q as usize].len(), 1);
    let c = &r.done[q as usize][0];
    assert!(c.device_latency_ns >= 2_000_000_000);
    assert!(c.latency_ns >= c.device_latency_ns);
    r.drop_queue(q);
    // SAFETY: our own pipe fds, read finished.
    unsafe {
        libc::close(rd);
        libc::close(wr);
    }
}
