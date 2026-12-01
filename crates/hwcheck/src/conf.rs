// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! OSD conf (`[global]` < `[osd]` < `[osd.N]`, same layering as `croit-flashstore-osd run`, adr 0034): core budget, hugepage need, devices.
use crate::fs::{Fs, MAX_CPUS, fmt_cpulist, parse_cpulist};
use crate::{Check, Facts, Section};
use std::path::Path;

/// Default hugepage reservation per OSD (adr 0034), the same value the daemon uses.
pub use osddir::DEFAULT_HUGEPAGES_MB;
/// `osd_memory_target` the daemon assumes when the key is unset (`services/osd/osd/src/config.rs`).
pub const DEFAULT_OSD_MEMORY_TARGET_BYTES: u64 = 4 << 30;
/// Minimum physical cores per OSD (docs/how-to/choose-hardware.md, "Cores per OSD").
pub const MIN_CORES_PER_OSD: usize = 4;
/// The guide's core ladder, shared by the per-OSD and the host-wide core checks.
pub const CORE_LADDER_WHY: &str = "thread-per-core: one core = one shard/PG owner; 4 = entry minimum, 6 = recommended, 8 = optimum physical cores per OSD (choose-hardware.md; SMT on: one physical core = its 2 threads)";

#[derive(Clone, Debug)]
pub struct OsdConf {
    pub name: String,
    pub lcores: Vec<u32>,
    /// Why `flashstore_lcores` is not a usable CPU list (reported as a FAIL by the conf section).
    pub lcores_error: Option<String>,
    pub cores: Option<usize>,
    /// Hugepage budget in MB (`flashstore_hugepages_mb` / alias `flashstore_mem`, units K/M/G/T), resolved by the
    /// daemon's [`osddir::hugepages_need_mb`]; `Err` is a value nobody can act on.
    pub hugepages_mb: Result<u64, String>,
    /// `osd_memory_target` in bytes, [`DEFAULT_OSD_MEMORY_TARGET_BYTES`] when the key is not set; `Err` is a value
    /// nobody can act on (the daemon reports it too).
    pub memory_target_bytes: Result<u64, String>,
    pub dev: Option<String>,
}

impl OsdConf {
    /// Canonical PCI address (sysfs spelling) of the store device: `spdk:<bdf>` or a bare `<bdf>`; `None` for other
    /// specs (paths, `file:`) and malformed addresses.
    pub fn pci(&self) -> Option<String> {
        let d = self.dev.as_deref()?;
        match osddir::spec_pci(d) {
            Ok(Some(p)) => osddir::canonical_pci(p),
            Ok(None) => osddir::canonical_pci(d),
            Err(_) => None,
        }
    }
}

#[derive(Debug, Default)]
pub struct Conf {
    pub path: String,
    pub found: bool,
    pub osds: Vec<OsdConf>,
}

pub fn load(fs: &Fs, path: &Path) -> Conf {
    let rel = path.to_string_lossy();
    let mut c = Conf {
        path: rel.to_string(),
        ..Default::default()
    };
    if let Some(text) = fs.read(&rel) {
        c.found = true;
        c.osds = parse(&text);
    }
    c
}

/// The daemon's `flashstore_lcores` (`FIRST[-LAST]`, contiguous only) as a cpu list, and why it is unusable: the
/// same rule and error text as `croit-flashstore-osd run`, so a list the daemon refuses never passes here. A range
/// beyond the kernel's cpu ids is a typo and is never allocated.
fn lcore_list(v: &str) -> (Vec<u32>, Option<String>) {
    let Some((first, count)) = osddir::lcore_range(v) else {
        return (Vec::new(), Some(format!("bad flashstore_lcores {v:?}")));
    };
    if first >= MAX_CPUS as usize || count > MAX_CPUS as usize - first {
        return (
            Vec::new(),
            Some(format!(
                "bad flashstore_lcores {v:?} (cpu ids above {})",
                MAX_CPUS - 1
            )),
        );
    }
    // both ends fit: first + count <= MAX_CPUS, well below u32::MAX
    let cpus = ((first as u32)..(first + count) as u32).collect();
    (cpus, None)
}

/// Per-OSD options with the daemon's section layering (`[global]` < `[osd]` < `[osd.N]`) and the daemon's
/// `cephconf` parser, so `flashstore_hugepages_mb` resolves exactly as `croit-flashstore-osd run` reads it.
pub fn parse(text: &str) -> Vec<OsdConf> {
    let conf = cephconf::Conf::parse_lenient(text);
    let mut out = Vec::new();
    for name in conf.sections().filter(|n| n.starts_with("osd.")) {
        let opts = conf.merged(&["global", "osd", name]);
        let get = |k: &str| opts.get(k).cloned();
        let (lcores, lcores_error) = match get("flashstore_lcores") {
            Some(v) => lcore_list(&v),
            None => (Vec::new(), None),
        };
        out.push(OsdConf {
            name: name.to_string(),
            lcores,
            lcores_error,
            cores: get("flashstore_cores").and_then(|v| v.parse().ok()),
            hugepages_mb: osddir::hugepages_need_mb(&opts),
            memory_target_bytes: match get("osd_memory_target") {
                Some(v) => cephconf::size_with_units(&v).ok_or_else(|| {
                    format!("bad osd_memory_target {v:?} (bytes, or a K/M/G/T suffix)")
                }),
                None => Ok(DEFAULT_OSD_MEMORY_TARGET_BYTES),
            },
            dev: get("flashstore_dev"),
        });
    }
    out
}

pub fn section(fs: &Fs, c: &Conf, facts: &Facts) -> Section {
    let mut v = Vec::new();
    if !c.found {
        v.push(
            Check::new("conf.file", "OSD conf")
                .val(format!("{} not found", c.path))
                .why("checks below use defaults (1 OSD, 2048 MiB hugepages); the conf names cores, devices and VFs to cross-check")
                .na(),
        );
        return Section {
            name: "Config",
            checks: v,
        };
    }
    if c.osds.is_empty() {
        v.push(
            Check::new("conf.file", "OSD conf")
                .val(format!("{}: no [osd.N] section", c.path))
                .why("per-OSD cores/devices cannot be cross-checked")
                .na(),
        );
        return Section {
            name: "Config",
            checks: v,
        };
    }
    v.push(
        Check::new("conf.file", "OSD conf")
            .val(format!("{}: {} OSD section(s)", c.path, c.osds.len()))
            .why("source of the per-OSD core, hugepage and device plan below")
            .ok(),
    );
    let online = fs
        .read("sys/devices/system/cpu/online")
        .and_then(|s| parse_cpulist(&s).ok())
        .unwrap_or_default();
    let topo = crate::cpu::CpuTopology::read(fs);
    let mut seen: Vec<(u32, String)> = Vec::new();
    for o in &c.osds {
        let mut ck = Check::new(
            format!("conf.{}.cores", o.name),
            format!("{} core budget", o.name),
        )
        .why(CORE_LADDER_WHY);
        match (o.lcores_error.as_deref(), crate::cpu::osd_cores(&topo, o)) {
            (Some(e), _) => {
                ck = ck
                    .val(format!("invalid flashstore_lcores: {e}"))
                    .fail()
                    .fix(
                        "fix flashstore_lcores: one contiguous FIRST[-LAST] range of online cpus, e.g. 4-11 (`lscpu -e`)",
                    );
            }
            (None, Some(c)) => {
                ck = ck.val(format!(
                    "{} physical cores ({} threads){}",
                    c.physical,
                    c.threads,
                    if c.assumed {
                        format!(
                            ", assumed from flashstore_cores = {} at {} threads per core",
                            c.threads,
                            topo.threads_per_core()
                        )
                    } else {
                        format!(
                            " ({}){}",
                            fmt_cpulist(&o.lcores),
                            if c.unknown > 0 {
                                format!(
                                    "; {} cpu(s) without topology, each counted as its own core",
                                    c.unknown
                                )
                            } else {
                                String::new()
                            }
                        )
                    }
                ));
                if c.physical < MIN_CORES_PER_OSD {
                    ck = ck.warn().fix(format!(
                        "give {} at least {MIN_CORES_PER_OSD} physical cores (flashstore_lcores/flashstore_cores) or run fewer OSDs per host",
                        o.name
                    ));
                }
                let missing: Vec<u32> = o
                    .lcores
                    .iter()
                    .copied()
                    .filter(|l| !online.is_empty() && !online.contains(l))
                    .collect();
                if !missing.is_empty() {
                    ck = ck.fail().fix(format!(
                        "lcores {} are not online on this host; fix flashstore_lcores",
                        fmt_cpulist(&missing)
                    ));
                }
                for l in &o.lcores {
                    if let Some((_, other)) = seen.iter().find(|(c, _)| c == l) {
                        ck = ck.fail().fix(format!("cpu {l} also assigned to {other}; give every OSD disjoint flashstore_lcores"));
                        break;
                    }
                    seen.push((*l, o.name.clone()));
                }
            }
            (None, None) => {
                ck = ck
                    .val("not set (auto-packed into one L3 domain, adr 0063)")
                    .na();
            }
        }
        v.push(ck);
        if let Some(d) = &o.dev {
            let mut ck = Check::new(format!("conf.{}.dev", o.name), format!("{} device", o.name))
                .why("the configured store device must exist on this host (checked read-only via sysfs)")
                .val(d.clone());
            match osddir::spec_pci(d).map(|p| p.map(osddir::canonical_pci)) {
                Err(e) => ck = ck.fail().fix(format!("fix flashstore_dev: {e}")),
                _ => {
                    if let Some(bdf) = o.pci()
                        && facts.live
                        && !fs.exists(&format!("sys/bus/pci/devices/{bdf}"))
                    {
                        ck = ck
                            .fail()
                            .fix("fix flashstore_dev: no such PCI device on this host (lspci -D)");
                    }
                }
            }
            v.push(ck);
        }
    }
    Section {
        name: "Config",
        checks: v,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("hwcheck-conf-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn write(root: &Path, rel: &str, s: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, s).unwrap();
    }

    #[test]
    fn empty_osd_sections_inherit_the_host_plan() {
        let o = parse(
            "[global]\nflashstore_hugepages_mb=4096\n[osd]\nflashstore_cores=4\n[osd.1]\n[osd.2]\n",
        );
        assert_eq!(o.len(), 2);
        for osd in o {
            assert_eq!(osd.hugepages_mb, Ok(4096));
            assert_eq!(osd.cores, Some(4));
        }
    }

    #[test]
    fn layering() {
        let o = parse(
            "[global]\nflashstore_hugepages_mb = 4096\n[osd]\nflashstore_lcores = 0-3\n[osd.1]\nflashstore_dev = spdk:0000:03:00.0\n[osd.2]\nflashstore-lcores = 8-15 # c\nflashstore_hugepages_mb=1024\n",
        );
        assert_eq!(o.len(), 2);
        assert_eq!(o[0].lcores, vec![0, 1, 2, 3]);
        assert_eq!(o[0].hugepages_mb, Ok(4096));
        assert_eq!(o[1].lcores.len(), 8);
        assert_eq!(o[1].hugepages_mb, Ok(1024));
        // osd_memory_target layers like the rest; unset and unparsable values are the daemon default / an error
        for osd in &o {
            assert_eq!(osd.memory_target_bytes, Ok(DEFAULT_OSD_MEMORY_TARGET_BYTES));
        }
        let o = parse(
            "[global]\nosd_memory_target = 8G\n[osd.1]\n[osd.2]\nosd_memory_target = 1610612736\n",
        );
        assert_eq!(o[0].memory_target_bytes, Ok(8 << 30));
        assert_eq!(o[1].memory_target_bytes, Ok(3 << 29));
        assert!(
            parse("[osd.0]\nosd_memory_target = 8Gx\n")[0]
                .memory_target_bytes
                .is_err()
        );
    }

    /// The budget is whatever the daemon resolves for the same conf: units, the `flashstore_mem` alias, a
    /// disagreeing pair (error) and garbage (error, never the default).
    #[test]
    fn hugepages_resolve_like_the_daemon() {
        for text in [
            "[osd.0]\nflashstore_hugepages_mb = 8G\n",
            "[osd.0]\nflashstore_mem = 4096\n",
            "[global]\nflashstore-hugepages-mb = 4096\n[osd.0]\nflashstore_mem = 4096\n",
            "[osd.0]\nflashstore_hugepages_mb = 2048\nflashstore_mem = 4096\n",
            "[osd.0]\nflashstore_hugepages_mb = 8Gx\n",
            "[osd.0]\n",
        ] {
            let want = osddir::hugepages_need_mb(&osddir::Conf::parse(text).for_osd(0));
            assert_eq!(parse(text)[0].hugepages_mb, want, "{text}");
        }
        assert_eq!(parse("[osd.0]\n")[0].hugepages_mb, Ok(DEFAULT_HUGEPAGES_MB));
        assert!(
            parse("[osd.0]\nflashstore_hugepages_mb = 8Gx\n")[0]
                .hugepages_mb
                .is_err()
        );
    }

    /// The guide's minimum: below 4 physical cores per OSD is a WARN, 4 and more are fine.
    #[test]
    fn a_four_core_osd_meets_the_minimum() {
        let r = root("cores-min");
        for (conf, want) in [
            ("[osd.0]\nflashstore_lcores = 0-2\n", crate::Status::Warn),
            ("[osd.0]\nflashstore_lcores = 0-3\n", crate::Status::Ok),
            ("[osd.0]\nflashstore_cores = 12\n", crate::Status::Ok),
        ] {
            write(&r, "etc/ceph/ceph.conf", conf);
            let fs = Fs::new(&r);
            let c = load(&fs, Path::new("etc/ceph/ceph.conf"));
            let ck = section(&fs, &c, &Facts::default())
                .checks
                .into_iter()
                .find(|x| x.id == "conf.osd.0.cores")
                .unwrap();
            assert_eq!(ck.status, want, "{conf}: {}", ck.value);
        }
        let _ = std::fs::remove_dir_all(&r);
    }

    /// An SMT-2 host: `cpu2k` and `cpu2k+1` share physical core `k` (16 threads, 8 physical cores).
    fn smt_root(tag: &str) -> PathBuf {
        let r = root(tag);
        for c in 0..16 {
            write(
                &r,
                &format!("sys/devices/system/cpu/cpu{c}/topology/physical_package_id"),
                "0",
            );
            write(
                &r,
                &format!("sys/devices/system/cpu/cpu{c}/topology/core_id"),
                &(c / 2).to_string(),
            );
        }
        r
    }

    fn cores_check(r: &Path, conf: &str) -> Check {
        write(r, "etc/ceph/ceph.conf", conf);
        let fs = Fs::new(r);
        let c = load(&fs, Path::new("etc/ceph/ceph.conf"));
        section(&fs, &c, &Facts::default())
            .checks
            .into_iter()
            .find(|x| x.id == "conf.osd.0.cores")
            .unwrap()
    }

    /// `flashstore_lcores` lists logical cpus: the budget counts distinct physical cores, so SMT siblings share one.
    #[test]
    fn physical_cores_are_counted_not_logical_cpus() {
        let r = smt_root("physical");
        // cpus 0-7 are 4 physical cores and their siblings: 8 threads
        let c = cores_check(&r, "[osd.0]\nflashstore_lcores = 0-7\n");
        assert_eq!(c.status, crate::Status::Ok, "{}", c.value);
        assert!(
            c.value.contains("4 physical cores (8 threads)"),
            "{}",
            c.value
        );
        // cpus 0-3 are only two physical cores: 4 threads
        let c = cores_check(&r, "[osd.0]\nflashstore_lcores = 0-3\n");
        assert_eq!(c.status, crate::Status::Warn, "{}", c.value);
        assert!(
            c.value.contains("2 physical cores (4 threads)"),
            "{}",
            c.value
        );
        // a bare count names no physical ids: 4 logical cores at 2 threads per core = 2 physical, assumed
        let c = cores_check(&r, "[osd.0]\nflashstore_cores = 4\n");
        assert_eq!(c.status, crate::Status::Warn, "{}", c.value);
        assert!(c.value.contains("assumed"), "{}", c.value);
        assert!(
            c.value.contains("2 physical cores (4 threads"),
            "{}",
            c.value
        );
        let _ = std::fs::remove_dir_all(r);
    }

    /// The daemon accepts only a contiguous `FIRST[-LAST]` range: a cpu list is refused there and must FAIL here.
    #[test]
    fn a_lcore_list_is_refused_like_the_daemon() {
        let r = root("lcore-list");
        let c = cores_check(&r, "[osd.0]\nflashstore_lcores = 0-3,8-11\n");
        assert_eq!(c.status, crate::Status::Fail, "{}", c.value);
        assert!(
            c.value
                .contains("invalid flashstore_lcores: bad flashstore_lcores \"0-3,8-11\""),
            "{}",
            c.value
        );
        let _ = std::fs::remove_dir_all(r);
    }

    /// Without topology no sibling is guessed: every lcore counts as its own core, and the value says so.
    #[test]
    fn a_cpu_without_topology_counts_as_its_own_core() {
        let r = root("no-topology");
        let c = cores_check(&r, "[osd.0]\nflashstore_lcores = 0-2\n");
        assert_eq!(c.status, crate::Status::Warn, "{}", c.value);
        assert!(
            c.value.contains("3 physical cores (3 threads)"),
            "{}",
            c.value
        );
        assert!(
            c.value.contains("each counted as its own core"),
            "{}",
            c.value
        );
        let _ = std::fs::remove_dir_all(r);
    }

    #[test]
    fn an_impossible_lcore_list_is_reported() {
        let o = parse("[osd.0]\nflashstore_lcores = 0-9000\n");
        assert!(o[0].lcores.is_empty());
        assert!(o[0].lcores_error.is_some());
        let r = root("lcores");
        write(
            &r,
            "etc/ceph/ceph.conf",
            "[osd.0]\nflashstore_lcores = 0-9000\n",
        );
        let fs = Fs::new(&r);
        let c = load(&fs, Path::new("etc/ceph/ceph.conf"));
        let ck = section(&fs, &c, &Facts::default())
            .checks
            .into_iter()
            .find(|x| x.id == "conf.osd.0.cores")
            .unwrap();
        assert_eq!(ck.status, crate::Status::Fail, "{}", ck.value);
        let _ = std::fs::remove_dir_all(&r);
    }
}
