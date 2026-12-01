// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Memory: RAM, hugepages per NUMA node vs the conf's need, hugetlbfs, THP, memlock.
use crate::action::{Action, Step};
use crate::conf::{Conf, DEFAULT_HUGEPAGES_MB, DEFAULT_OSD_MEMORY_TARGET_BYTES, OsdConf};
use crate::fs::{Fs, mib};
use crate::nvmecheck;
use crate::{Check, Facts, Section};

/// RAM for the operating system (docs/how-to/choose-hardware.md, "Memory size").
pub const OS_RAM_GIB: u64 = 16;
/// The guide's allocation-map part: 0.08 GiB per TB (10^12 bytes) of drive capacity, in 1/100 GiB.
const CAPACITY_CENTI_GIB_PER_TB: u64 = 8;
/// 1 GiB in 1/100 GiB: the formula is computed in whole hundredths, so decimal 0.08 is exact and only the result
/// is rounded up.
const CENTI_GIB_PER_GIB: u64 = 100;
/// Bytes per sector in `sys/block/<dev>/size` (512-byte sectors, whatever the namespace's logical block size).
const SECTOR_BYTES: u64 = 512;
/// Driver of the kernel NVMe tier; only then does a controller have block devices with a size.
const KERNEL_NVME_DRIVER: &str = "nvme";

/// One OSD's RAM inputs (pure: the drive capacity is resolved before).
#[derive(Clone, Copy, Debug)]
pub struct OsdRam {
    /// `flashstore_hugepages_mb` of the OSD.
    pub hugepages_mb: u64,
    /// `osd_memory_target` in bytes.
    pub target_bytes: u64,
    /// Summed capacity of the OSD's drive namespaces; `None` = unknown.
    pub capacity_bytes: Option<u64>,
}

/// RAM the host needs in whole GiB, rounded up: 16 GiB for the OS plus, per OSD, the hugepage pool,
/// `osd_memory_target` and 0.08 GiB per TB of drive capacity. Real device sizes and targets keep every product
/// far below 2^64.
pub fn need_gib(osds: &[OsdRam]) -> u64 {
    let mut centi = OS_RAM_GIB * CENTI_GIB_PER_GIB;
    for o in osds {
        centi += o.hugepages_mb * CENTI_GIB_PER_GIB / 1024;
        centi += o.target_bytes * CENTI_GIB_PER_GIB / (1 << 30);
        centi += o.capacity_bytes.unwrap_or(0) * CAPACITY_CENTI_GIB_PER_TB / 1_000_000_000_000;
    }
    centi.div_ceil(CENTI_GIB_PER_GIB)
}

/// An OSD's resolved RAM inputs, its name and how many namespaces the capacity was summed over.
struct OsdMem {
    name: String,
    ram: OsdRam,
    /// Namespaces summed into the capacity; 0 = capacity unknown.
    namespaces: usize,
}

/// Block device path of a device spec (`kernel:/dev/nvme0n1` or a bare `/dev/nvme0n1`); `None` for `spdk:` and
/// `file:` specs (lab files are not block devices with a sysfs size).
fn dev_path(dev: &str) -> Option<&str> {
    let p = dev.strip_prefix("kernel:").unwrap_or(dev);
    p.starts_with('/').then_some(p)
}

/// Capacity of block device `blk` in bytes.
fn block_bytes(fs: &Fs, blk: &str) -> Option<u64> {
    fs.num(&format!("sys/block/{blk}/size"))?
        .checked_mul(SECTOR_BYTES)
}

/// Block device name of a device path (`nvme0n1`); `/dev/disk/by-id/...` and by-path links are resolved below the
/// check's root.
fn block_name(fs: &Fs, path: &str) -> Option<String> {
    let real = fs.realpath(path.trim_start_matches('/'))?;
    real.rsplit('/')
        .next()
        .filter(|n| !n.is_empty())
        .map(str::to_string)
}

/// Capacity and namespace count of the block devices of a PCI NVMe controller: only a controller on the kernel nvme
/// driver has them (SPDK binds vfio-pci/uio, an unbound controller has none).
fn pci_capacity(fs: &Fs, bdf: &str) -> Option<(u64, usize)> {
    let base = format!("sys/bus/pci/devices/{bdf}");
    if fs.link_name(&format!("{base}/driver")).as_deref() != Some(KERNEL_NVME_DRIVER) {
        return None;
    }
    let ctrl = fs
        .list(&format!("{base}/nvme"))
        .into_iter()
        .find(|d| d.starts_with("nvme"))?;
    let nss = nvmecheck::namespaces(fs, &format!("{base}/nvme/{ctrl}"), &ctrl);
    let mut bytes = 0;
    for n in &nss {
        bytes += block_bytes(fs, &n.blk)?;
    }
    (!nss.is_empty()).then_some((bytes, nss.len()))
}

/// Drive capacity in bytes of one OSD and the namespaces summed for it, from its `flashstore_dev`: a block device
/// path, or a PCI address on the kernel nvme driver. `None` = unknown (no dev, SPDK/unbound controller, path not
/// visible below the root).
fn capacity(fs: &Fs, o: &OsdConf) -> Option<(u64, usize)> {
    let dev = o.dev.as_deref()?;
    if let Some(path) = dev_path(dev) {
        return Some((block_bytes(fs, &block_name(fs, path)?)?, 1));
    }
    pci_capacity(fs, &o.pci()?)
}

/// The configured OSDs with their resolved capacity, one default OSD on a host without a plan. `Err` values
/// (nobody can act on them, the daemon reports them) fall back to the defaults and the check says so.
fn osd_mem(fs: &Fs, cfg: &Conf) -> Vec<OsdMem> {
    if cfg.osds.is_empty() {
        return vec![OsdMem {
            name: "the default OSD".into(),
            ram: OsdRam {
                hugepages_mb: DEFAULT_HUGEPAGES_MB,
                target_bytes: DEFAULT_OSD_MEMORY_TARGET_BYTES,
                capacity_bytes: None,
            },
            namespaces: 0,
        }];
    }
    cfg.osds
        .iter()
        .map(|o| {
            let cap = capacity(fs, o);
            OsdMem {
                name: o.name.clone(),
                ram: OsdRam {
                    hugepages_mb: o
                        .hugepages_mb
                        .as_ref()
                        .copied()
                        .unwrap_or(DEFAULT_HUGEPAGES_MB),
                    target_bytes: o
                        .memory_target_bytes
                        .as_ref()
                        .copied()
                        .unwrap_or(DEFAULT_OSD_MEMORY_TARGET_BYTES),
                    capacity_bytes: cap.map(|(b, _)| b),
                },
                namespaces: cap.map_or(0, |(_, n)| n),
            }
        })
        .collect()
}

fn meminfo(fs: &Fs, key: &str) -> Option<u64> {
    fs.read("proc/meminfo")?.lines().find_map(|l| {
        l.strip_prefix(key)?
            .strip_prefix(':')?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    })
}

pub fn section(fs: &Fs, cfg: &Conf, facts: &mut Facts) -> Section {
    let mut v = Vec::new();
    let osds = osd_mem(fs, cfg);
    let need = need_gib(&osds.iter().map(|o| o.ram).collect::<Vec<_>>());
    match meminfo(fs, "MemTotal") {
        Some(t) => {
            let avail = meminfo(fs, "MemAvailable").unwrap_or(0);
            let mut notes = Vec::new();
            if cfg
                .osds
                .iter()
                .any(|o| o.hugepages_mb.is_err() || o.memory_target_bytes.is_err())
            {
                notes.push("invalid conf value assumed default".to_string());
            }
            let unknown: Vec<&str> = osds
                .iter()
                .filter(|o| o.ram.capacity_bytes.is_none())
                .map(|o| o.name.as_str())
                .collect();
            if !unknown.is_empty() {
                notes.push(format!(
                    "device capacity unknown for {} (base only)",
                    unknown.join(", ")
                ));
            }
            for o in osds.iter().filter(|o| o.namespaces > 1) {
                notes.push(format!("{} namespaces summed for {}", o.namespaces, o.name));
            }
            let c = Check::new("mem.total", "RAM")
                .val(format!(
                    "{} total, {} available; need {need} GiB for {} OSD(s){}",
                    mib(t),
                    mib(avail),
                    osds.len(),
                    if notes.is_empty() {
                        String::new()
                    } else {
                        format!("; {}", notes.join("; "))
                    }
                ))
                .why("sizing of docs/how-to/choose-hardware.md: 16 GiB OS + per OSD hugepages (flashstore_hugepages_mb, default 2048 MiB) + osd_memory_target (default 4 GiB) + 0.08 GiB per TB of drive capacity (the allocation map, which does not shrink under memory pressure)");
            let fix = format!(
                "add RAM: need {need} GiB (6 GiB + 0.08 GiB per TB per OSD + 16 GiB OS), see docs/how-to/choose-hardware.md"
            );
            v.push(if t < 4 << 20 {
                c.fail().fix(fix)
            } else if t < need << 20 {
                c.warn().fix(fix)
            } else {
                c.ok()
            });
        }
        None => v.push(
            Check::new("mem.total", "RAM")
                .val("not available")
                .why("sizing of hugepages and memory target")
                .na(),
        ),
    }
    // hugepages
    let mut per_node: Vec<String> = Vec::new();
    let mut free_mb = 0u64;
    let mut free_by_size = [0u64; 2];
    let mut total_mb = 0u64;
    // Keep the 2 MiB pool separate: remediation extends that pool only.
    let mut total_2m = 0u64;
    let mut found = false;
    for n in fs
        .list("sys/devices/system/node")
        .iter()
        .filter(|n| n.starts_with("node"))
    {
        for (index, sz) in ["hugepages-2048kB", "hugepages-1048576kB"]
            .iter()
            .enumerate()
        {
            let b = format!("sys/devices/system/node/{n}/hugepages/{sz}");
            if let (Some(tot), Some(free)) = (
                fs.num(&format!("{b}/nr_hugepages")),
                fs.num(&format!("{b}/free_hugepages")),
            ) {
                found = true;
                let kb = if sz.contains("1048576") {
                    1u64 << 20
                } else {
                    2048
                };
                total_mb += (tot * kb) >> 10;
                free_by_size[index] += free;
                if kb == 2048 {
                    total_2m += (tot * kb) >> 10;
                }
                if tot > 0 {
                    per_node.push(format!(
                        "{n} {}: {free}/{tot} free",
                        if kb == 2048 { "2M" } else { "1G" }
                    ));
                }
            }
        }
    }
    if found {
        // Reservations are global per page size, not per NUMA node. These pages
        // are still counted as free until faulted, but already promised to a
        // different mapping; subtract once after summing the nodes.
        for (index, kb) in [2048u64, 1 << 20].into_iter().enumerate() {
            let reserved = fs
                .num(&format!(
                    "sys/kernel/mm/hugepages/hugepages-{kb}kB/resv_hugepages"
                ))
                .or_else(|| {
                    (meminfo(fs, "Hugepagesize") == Some(kb))
                        .then(|| meminfo(fs, "HugePages_Rsvd"))
                        .flatten()
                })
                .unwrap_or(0);
            free_mb += (free_by_size[index].saturating_sub(reserved) * kb) >> 10;
        }
    }
    if !found && let Some(tot) = meminfo(fs, "HugePages_Total") {
        let kb = meminfo(fs, "Hugepagesize").unwrap_or(2048);
        let free = meminfo(fs, "HugePages_Free").unwrap_or(0);
        total_mb = (tot * kb) >> 10;
        free_mb = (free.saturating_sub(meminfo(fs, "HugePages_Rsvd").unwrap_or(0)) * kb) >> 10;
        if kb == 2048 {
            total_2m = total_mb;
        }
        found = true;
        per_node.push(format!("{free}/{tot} free of {} KiB", kb));
    }
    facts.hugepages_free_mb = free_mb;
    let osds = cfg.osds.len().max(1) as u64;
    let bad = cfg.osds.iter().find_map(|o| o.hugepages_mb.as_ref().err());
    let need: u64 = if cfg.osds.is_empty() {
        DEFAULT_HUGEPAGES_MB
    } else {
        cfg.osds
            .iter()
            .filter_map(|o| o.hugepages_mb.as_ref().ok())
            .sum()
    };
    let hp = Check::new("mem.hugepages", "hugepages")
        .why(format!(
            "SPDK DMA memory (adr 0004); need {need} MiB for {osds} OSD(s) ({})",
            if cfg.osds.is_empty() {
                "default 2048 each, no conf"
            } else {
                "sum of flashstore_hugepages_mb"
            }
        ))
        .w(9);
    let val = format!(
        "{free_mb} MiB free (unreserved) of {total_mb} MiB [{}]",
        per_node.join("; ")
    );
    if let Some(e) = bad {
        v.push(
            hp.val(val)
                .fail()
                .fix(format!("fix flashstore_hugepages_mb/flashstore_mem: {e}")),
        );
    } else {
        // Address the 2 MiB pool explicitly; vm.nr_hugepages controls the
        // boot-selected default size, which can be 1 GiB.
        let pages = total_2m / 2 + need.saturating_sub(free_mb).div_ceil(2);
        let act = Action::new(vec![Step::Write { path: "sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages".into(), want: pages.to_string(), bracket: false }])
            .note(format!("reserves at least {need} MiB free as 2 MiB pages (N = current 2 MiB pool + missing free; a 1 GiB pool is not counted here); or kernel cmdline `hugepagesz=1G hugepages=<N>`; per NUMA node: echo N > /sys/devices/system/node/nodeX/hugepages/hugepages-2048kB/nr_hugepages"));
        v.push(if !found {
            hp.val("not available").na()
        } else if total_mb == 0 {
            hp.val(val).fail().act(act)
        } else if free_mb < need {
            hp.val(val).warn().act(act)
        } else {
            hp.val(val).ok()
        });
    }
    let has_proc = fs.has_proc();
    let hugefs = fs
        .read("proc/mounts")
        .unwrap_or_default()
        .lines()
        .any(|l| l.split_whitespace().nth(2) == Some("hugetlbfs"));
    v.push(
        Check::new("mem.hugetlbfs", "hugetlbfs mount")
            .val(if hugefs { "mounted" } else { "not mounted" })
            .why("SPDK maps hugepages through hugetlbfs (default /dev/hugepages; flashstore_huge_dir)")
            .st(if !has_proc { crate::Status::Na } else if hugefs { crate::Status::Ok } else { crate::Status::Warn })
            .act(Action::new(vec![Step::Mount { fstype: "hugetlbfs".into(), dev: "nodev".into(), target: "/dev/hugepages".into() }]).note("croit-flashstore-prep does this too"))
            .w(5),
    );
    match fs.read("sys/kernel/mm/transparent_hugepage/enabled") {
        Some(t) => {
            let sel = t
                .split('[')
                .nth(1)
                .and_then(|s| s.split(']').next())
                .unwrap_or("?")
                .to_string();
            v.push(
                Check::new("mem.thp", "transparent hugepages")
                    .val(sel.clone())
                    .why("`always` can stall allocation/compaction for ms on the hot path; madvise/never is neutral (DMA memory comes from reserved hugepages)")
                    .warn_if(sel == "always")
                    .act(Action::new(vec![Step::Write { path: "sys/kernel/mm/transparent_hugepage/enabled".into(), want: "madvise".into(), bracket: true }]).note("or cmdline transparent_hugepage=madvise"))
                    .w(3),
            );
        }
        None => v.push(
            Check::new("mem.thp", "transparent hugepages")
                .val("not available")
                .why("THP compaction stalls")
                .na(),
        ),
    }
    // memlock
    let lim = fs.read("proc/self/limits").and_then(|s| {
        s.lines()
            .find(|l| l.starts_with("Max locked memory"))
            .map(|l| l.split_whitespace().nth(3).unwrap_or("?").to_string())
    });
    v.push(match lim {
        Some(l) => Check::new("mem.memlock", "memlock limit (this process)")
            .val(l.clone())
            .why("DMA memory must be pinned; `croit-flashstore-tool activate` requires unlimited (the daemon unit sets LimitMEMLOCK=infinity)")
            .warn_if(l != "unlimited")
            .fix("systemd: LimitMEMLOCK=infinity; docker: --ulimit memlock=-1; shell: ulimit -l unlimited")
            .w(4),
        None => Check::new("mem.memlock", "memlock limit (this process)").val("not available").why("DMA memory must be pinned").na(),
    });
    Section {
        name: "Memory",
        checks: v,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("hwcheck-mem-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn write(root: &Path, rel: &str, s: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, s).unwrap();
    }

    fn hugepages_check(root: &Path) -> Check {
        let fs = Fs::new(root);
        let cfg = Conf {
            osds: crate::conf::parse("[osd.0]\nflashstore_hugepages_mb = 2048\n"),
            ..Default::default()
        };
        section(&fs, &cfg, &mut Facts::default())
            .checks
            .into_iter()
            .find(|c| c.id == "mem.hugepages")
            .unwrap()
    }

    /// `mem.total` of a fixture host with `total_kb` MemTotal and the given conf.
    fn ram(tag: &str, total_kb: u64, conf: &str) -> Check {
        let r = root(&format!("ram-{tag}"));
        write(
            &r,
            "proc/meminfo",
            &format!("MemTotal: {total_kb} kB\nMemAvailable: {total_kb} kB\n"),
        );
        let cfg = Conf {
            osds: crate::conf::parse(conf),
            ..Default::default()
        };
        let c = section(&Fs::new(&r), &cfg, &mut Facts::default())
            .checks
            .into_iter()
            .find(|c| c.id == "mem.total")
            .unwrap();
        let _ = std::fs::remove_dir_all(r);
        c
    }

    #[test]
    fn ram_need_is_the_guide_formula() {
        let osd = |capacity_bytes: Option<u64>| OsdRam {
            hugepages_mb: 2048,
            target_bytes: 4 << 30,
            capacity_bytes,
        };
        assert_eq!(need_gib(&[]), 16);
        // base only: 16 + (2 + 4)
        assert_eq!(need_gib(&[osd(None)]), 22);
        // 15.36 TB drive: 16 + 2 + 4 + 0.08 * 15.36 = 23.2288 -> 24 GiB
        assert_eq!(need_gib(&[osd(Some(15_360_000_000_000))]), 24);
        // 12 such drives: 16 + 12 * 7.2288 = 102.7456 -> 103 GiB
        assert_eq!(need_gib(&[osd(Some(15_360_000_000_000)); 12]), 103);
    }

    #[test]
    fn ram_need_reads_hugepages_and_memory_target_from_the_conf() {
        // two OSDs at 4096 MiB hugepages and 8 GiB target: 16 + 2 * (4 + 8) = 40 GiB
        let c = ram(
            "conf",
            39 << 20,
            "[global]\nflashstore_hugepages_mb = 4096\nosd_memory_target = 8G\n[osd.0]\n[osd.1]\n",
        );
        assert_eq!(c.status, crate::Status::Warn, "{}", c.value);
        assert!(c.fix.unwrap().contains("need 40 GiB"), "{}", c.value);
    }

    #[test]
    fn ram_below_the_need_warns_with_the_guide_text() {
        let c = ram("below", 20 << 20, "[osd.0]\n");
        assert_eq!(c.status, crate::Status::Warn, "{}", c.value);
        assert_eq!(
            c.fix.as_deref(),
            Some(
                "add RAM: need 22 GiB (6 GiB + 0.08 GiB per TB per OSD + 16 GiB OS), see docs/how-to/choose-hardware.md"
            )
        );
        assert!(
            c.value
                .contains("device capacity unknown for osd.0 (base only)"),
            "{}",
            c.value
        );
        // at the need: OK, no WARN
        assert_eq!(ram("at", 22 << 20, "[osd.0]\n").status, crate::Status::Ok);
        // below 4 GiB the FAIL keeps priority over the need check
        let c = ram("fail", 2 << 20, "");
        assert_eq!(c.status, crate::Status::Fail);
        assert!(
            c.fix.unwrap().starts_with("add RAM: need 22 GiB"),
            "{}",
            c.value
        );
    }

    #[test]
    fn reserved_hugepages_are_not_available_to_a_new_osd() {
        for numa in [false, true] {
            let r = root(if numa {
                "reserved-numa"
            } else {
                "reserved-proc"
            });
            write(
                &r,
                "proc/meminfo",
                "HugePages_Total: 1024\nHugePages_Free: 1024\nHugePages_Rsvd: 512\nHugepagesize: 2048 kB\n",
            );
            if numa {
                for node in [0, 1] {
                    let b =
                        format!("sys/devices/system/node/node{node}/hugepages/hugepages-2048kB");
                    write(&r, &format!("{b}/nr_hugepages"), "512");
                    write(&r, &format!("{b}/free_hugepages"), "512");
                }
                write(
                    &r,
                    "sys/kernel/mm/hugepages/hugepages-2048kB/resv_hugepages",
                    "512",
                );
            }
            let c = hugepages_check(&r);
            assert_eq!(c.status, crate::Status::Warn, "{c:?}");
            assert!(c.value.starts_with("1024 MiB free"), "{}", c.value);
            assert!(
                c.fix
                    .unwrap()
                    .contains("echo 1536 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages")
            );
            let _ = std::fs::remove_dir_all(r);
        }
    }

    #[test]
    fn reservations_stay_with_their_page_size() {
        let r = root("reserved-mixed");
        for (size, count) in [(2048, 512), (1048576, 2)] {
            let b = format!("sys/devices/system/node/node0/hugepages/hugepages-{size}kB");
            write(&r, &format!("{b}/nr_hugepages"), &count.to_string());
            write(&r, &format!("{b}/free_hugepages"), &count.to_string());
        }
        write(
            &r,
            "sys/kernel/mm/hugepages/hugepages-1048576kB/resv_hugepages",
            "2",
        );
        let c = hugepages_check(&r);
        assert_eq!(c.status, crate::Status::Warn);
        assert!(c.value.starts_with("1024 MiB free"), "{}", c.value);
        // A racing snapshot with more reservations than free pages must not
        // underflow or consume the other page-size pool.
        write(
            &r,
            "sys/kernel/mm/hugepages/hugepages-1048576kB/resv_hugepages",
            "3",
        );
        assert!(hugepages_check(&r).value.starts_with("1024 MiB free"));
        let _ = std::fs::remove_dir_all(r);
    }

    #[test]
    fn hugepage_fix_targets_2m_pages_with_a_1g_default() {
        let r = root("default-1g");
        write(
            &r,
            "proc/meminfo",
            "HugePages_Total: 0\nHugePages_Free: 0\nHugepagesize: 1048576 kB\n",
        );
        let c = hugepages_check(&r);
        assert_eq!(c.status, crate::Status::Fail);
        let fix = c.fix.unwrap();
        assert!(
            fix.contains("sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages"),
            "{fix}"
        );
        assert!(!fix.contains("sysctl -w vm.nr_hugepages"), "{fix}");
        let _ = std::fs::remove_dir_all(r);
    }

    /// The remedy extends only the 2 MiB pool: the 1 GiB pool must not be counted again
    /// (that would reserve the same memory twice).
    #[test]
    fn hugepage_remedy_counts_the_2m_pool_only() {
        let r = root("1g");
        write(
            &r,
            "sys/devices/system/node/node0/hugepages/hugepages-1048576kB/nr_hugepages",
            "2\n",
        );
        write(
            &r,
            "sys/devices/system/node/node0/hugepages/hugepages-1048576kB/free_hugepages",
            "0\n",
        );
        write(
            &r,
            "sys/devices/system/node/node0/hugepages/hugepages-2048kB/nr_hugepages",
            "0\n",
        );
        write(
            &r,
            "sys/devices/system/node/node0/hugepages/hugepages-2048kB/free_hugepages",
            "0\n",
        );
        let c = hugepages_check(&r);
        let f = c.fix.unwrap();
        assert!(
            f.contains("echo 1024 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages"),
            "2048 MiB of 2 MiB pages on top of the 4 GiB reserved as 1 GiB pages: {f}"
        );
        // an existing 2 MiB pool is extended by the missing amount
        write(
            &r,
            "sys/devices/system/node/node0/hugepages/hugepages-2048kB/nr_hugepages",
            "1024\n",
        );
        let f = hugepages_check(&r).fix.unwrap();
        assert!(
            f.contains("echo 2048 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages"),
            "{f}"
        );
        let _ = std::fs::remove_dir_all(&r);
    }
}
