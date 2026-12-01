// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! L3 / NUMA aware core placement (adr 0063). Reads the CPU topology from `/sys`, groups the allowed CPUs into L3
//! domains (a CCD/CCX on AMD, a socket on most Intel, a NUMA node when the kernel reports no L3) and picks the CPUs
//! of one domain for an OSD ([`choose`]): one thread per physical core first, then SMT siblings of the same domain,
//! then the next domain. The OSDs of a host never share a CPU (nor, while avoidable, a physical core) when they fit:
//! each records its CPUs in a host-wide claim ([`claim`], `/run/ceph`, `flock`ed for the life of the process,
//! released on crash) and chooses among the CPUs no live OSD holds, under one host lock. Lock files are opened with
//! `O_NOFOLLOW` (never a symlink or a hard link to a foreign inode) and chmod'ed through the descriptor, not the path.
//! A stale own claim file this process cannot write (an OSD restarted under another uid) is replaced under that lock;
//! an OSD never runs without a claim. Only CPUs of the given mask are ever returned; the number of CPUs equals the
//! request (never fewer).
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::Path;

/// Key used for a CPU without L3 information: one pseudo domain per NUMA node.
const NO_L3: usize = 1 << 20;

/// One allowed CPU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuInfo {
    pub cpu: usize,
    pub node: usize,
    /// Lowest CPU id sharing this CPU's L3 (`NO_L3 + node` without L3 info).
    pub l3: usize,
    /// Lowest CPU id among the SMT siblings (identifies the physical core).
    pub core: usize,
}

/// Topology of the allowed CPUs.
#[derive(Debug, Clone, Default)]
pub struct Topology {
    pub cpus: Vec<CpuInfo>,
}

/// CPUs of one L3 domain: physical cores first (one thread each), then SMT siblings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Domain {
    pub node: usize,
    pub l3: usize,
    pub cpus: Vec<usize>,
}

/// Result of [`choose`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// Ascending; core `i` of the OSD runs on `cpus[i]`.
    pub cpus: Vec<usize>,
    /// Node and L3 key of the first domain the CPUs come from.
    pub node: usize,
    pub l3: usize,
    /// L3 domains available in the mask.
    pub domains: usize,
    /// The CPUs span more than one domain.
    pub spilled: bool,
    /// Chosen CPUs that take NIC queue IRQs (shared with softirq work, adr 0063 am. 2).
    pub irq: Vec<usize>,
    /// Chosen CPUs whose physical core another OSD of the host uses (SMT siblings of its cores).
    pub smt_shared: Vec<usize>,
    /// Chosen CPUs another OSD of the host holds: the OSDs do not fit the mask without sharing.
    pub shared: Vec<usize>,
}

impl Placement {
    /// One-line description for the log / OSD metadata.
    pub fn describe(&self) -> String {
        let mut s = format!(
            "cpus={:?} l3={} node={} domains_in_mask={}{}",
            self.cpus,
            self.l3,
            self.node,
            self.domains,
            if self.spilled { " spilled" } else { "" }
        );
        for (k, v) in [
            ("nic_irq_cpus", &self.irq),
            ("smt_shared_with_other_osds", &self.smt_shared),
            ("shared_with_other_osds", &self.shared),
        ] {
            if !v.is_empty() {
                s.push_str(&format!(" {k}={v:?}"));
            }
        }
        s
    }

    /// The loud line when this OSD shares CPUs with other OSDs of the host (`others` live ones, `mask` CPUs in the
    /// affinity mask), with the fix: the core count that fits every OSD, or own CPUs per OSD.
    pub fn sharing_warning(&self, mask: usize, others: usize) -> Option<String> {
        (!self.shared.is_empty()).then(|| {
            format!(
                "cpus {:?} are shared with other OSDs of this host: {} OSDs want more than the {mask} cpus of the \
                 affinity mask; fix: set `flashstore_cores = {}` in the [osd] section of the ceph conf and restart \
                 the OSDs, or give every OSD its own cpus (`flashstore_lcores` / cpuset)",
                self.shared,
                others + 1,
                (mask / (others + 1)).max(1)
            )
        })
    }
}

/// Parse a kernel cpulist (`0-3,8,10-11`).
pub fn parse_cpulist(s: &str) -> Option<Vec<usize>> {
    let mut v = Vec::new();
    for p in s.trim().split(',').filter(|p| !p.is_empty()) {
        match p.split_once('-') {
            Some((a, b)) => {
                let (a, b): (usize, usize) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
                if b < a || b - a > 1 << 16 {
                    return None;
                }
                v.extend(a..=b);
            }
            None => v.push(p.trim().parse().ok()?),
        }
    }
    Some(v)
}

fn read_list(p: &Path) -> Option<Vec<usize>> {
    parse_cpulist(&std::fs::read_to_string(p).ok()?)
}

impl Topology {
    /// Read `root` (= `/sys`) for the CPUs of `mask`. Missing files degrade: node 0, no L3, no SMT.
    pub fn read(root: &Path, mask: &[usize]) -> Topology {
        let base = root.join("devices/system/cpu");
        let cpus = mask
            .iter()
            .map(|&cpu| {
                let d = base.join(format!("cpu{cpu}"));
                let node = std::fs::read_dir(&d)
                    .ok()
                    .and_then(|rd| {
                        rd.filter_map(|e| {
                            let n = e.ok()?.file_name().into_string().ok()?;
                            n.strip_prefix("node")?.parse::<usize>().ok()
                        })
                        .min()
                    })
                    .unwrap_or(0);
                let l3 = std::fs::read_dir(d.join("cache"))
                    .ok()
                    .and_then(|rd| {
                        rd.filter_map(|e| {
                            let p = e.ok()?.path();
                            let lvl = std::fs::read_to_string(p.join("level")).ok()?;
                            if lvl.trim() != "3" {
                                return None;
                            }
                            read_list(&p.join("shared_cpu_list"))?.into_iter().min()
                        })
                        .min()
                    })
                    .unwrap_or(NO_L3 + node);
                let core = read_list(&d.join("topology/thread_siblings_list"))
                    .and_then(|v| v.into_iter().min())
                    .unwrap_or(cpu);
                CpuInfo {
                    cpu,
                    node,
                    l3,
                    core,
                }
            })
            .collect();
        Topology { cpus }
    }

    /// L3 domains of the mask. With `hint` (NUMA node of the NVMe / NIC) the domains of that node come first; the
    /// second value is how many leading domains are preferred (all of them without a usable hint).
    pub fn domains(&self, hint: Option<usize>) -> (Vec<Domain>, usize) {
        let mut m: BTreeMap<(usize, usize), Vec<&CpuInfo>> = BTreeMap::new();
        for c in &self.cpus {
            m.entry((c.node, c.l3)).or_default().push(c);
        }
        let mut doms: Vec<Domain> = m
            .into_iter()
            .map(|((node, l3), mut v)| {
                v.sort_by_key(|c| c.cpu);
                let mut seen = BTreeSet::new();
                let (prim, sec): (Vec<_>, Vec<_>) =
                    v.into_iter().partition(|c| seen.insert(c.core));
                Domain {
                    node,
                    l3,
                    cpus: prim.into_iter().chain(sec).map(|c| c.cpu).collect(),
                }
            })
            .collect();
        let pref = hint.map_or(0, |h| doms.iter().filter(|d| d.node == h).count());
        if pref == 0 {
            let n = doms.len();
            return (doms, n);
        }
        doms.sort_by_key(|d| d.node != hint.unwrap_or(usize::MAX)); // stable
        (doms, pref)
    }
}

/// Explicit NUMA node pin (`osd_numa_node`) resolved against the topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodePin {
    /// No explicit node (stock default `-1`): the automatic choice ([`Request::hint_node`] first, else every domain).
    Auto,
    /// `osd_numa_node = n`: only the L3 domains of node `n` are candidates for the OSD's CPUs.
    Node(usize),
}

/// Resolve `osd_numa_node` (`requested`, stock default `-1` = unset) for an OSD of `n` cores over `topo`: the node the
/// OSD is pinned to, or [`NodePin::Auto`] plus the loud warning when the setting cannot be honoured (the host has no
/// such node among the CPUs of the affinity mask, or the node has fewer than `n` CPUs). A start never fails for it: the
/// OSD self-tunes its placement (adr 0063), and an explicit option overrides the automatic choice where it can.
pub fn node_pin(requested: i64, topo: &Topology, n: usize) -> (NodePin, Option<String>) {
    let Ok(node) = usize::try_from(requested) else {
        return (NodePin::Auto, None); // negative = unset
    };
    let cpus = topo.cpus.iter().filter(|c| c.node == node).count();
    if cpus == 0 {
        let nodes: BTreeSet<usize> = topo.cpus.iter().map(|c| c.node).collect();
        let nodes: Vec<usize> = nodes.into_iter().collect();
        return (
            NodePin::Auto,
            Some(format!(
                "osd_numa_node={node}: this host has no NUMA node {node} among the cpus of the affinity mask (nodes \
                 there: {nodes:?}); the automatic NUMA/L3 placement is used; fix: set osd_numa_node to one of \
                 {nodes:?}, or -1 to keep the automatic choice"
            )),
        );
    }
    if cpus < n {
        return (
            NodePin::Auto,
            Some(format!(
                "osd_numa_node={node}: node {node} has {cpus} cpus in the affinity mask, fewer than the {n} cores of \
                 this OSD; the automatic NUMA/L3 placement is used; fix: widen the affinity mask, lower \
                 flashstore_cores to at most {cpus}, or set osd_numa_node = -1"
            )),
        );
    }
    (NodePin::Node(node), None)
}

/// Prefer `node` for the memory this process and every thread it starts allocates: with `osd_numa_node` the store
/// buffers and caches follow the OSD to the configured node, not only its CPUs. `MPOL_PREFERRED`, never a hard bind:
/// an allocation the node cannot serve falls back to the other nodes instead of failing the op (adr 0175). Linux only;
/// elsewhere a no-op.
pub fn prefer_memory_node(node: usize) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let bits = usize::BITS as usize;
        let words = node / bits + 1;
        let mut mask: Vec<libc::c_ulong> = vec![0; words];
        mask[node / bits] |= 1 << (node % bits);
        // SAFETY: `mask` holds `words` words with `node` set; set_mempolicy(2) only reads it.
        let r = unsafe {
            libc::syscall(
                libc::SYS_set_mempolicy,
                libc::MPOL_PREFERRED,
                mask.as_ptr(),
                (words * bits) as libc::c_ulong,
            )
        };
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    let _ = node;
    Ok(())
}

/// Open (create) one rank lock file without following a symlink and without trusting a foreign inode: a regular file
/// with a single link. `None` = unusable (symlink, hard link, device node, no permission): the caller falls back to
/// the plain rank instead of touching it. The mode is set through the descriptor (fchmod), never through the path:
/// `/run/ceph` is shared with the classic packages and the lock names are predictable.
#[cfg(unix)]
fn open_lock_file(p: &Path) -> Option<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    // Validate the inode after opening without ever waiting for a FIFO writer.
    // In particular, the read-only fallback below must not block before fstat.
    let flags = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    let rw = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(flags)
        .mode(0o644)
        .open(p);
    let f = match rw {
        Ok(f) => f,
        // a lock file created by another uid (root lab vs ceph): flock works on a read-only descriptor
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(p)
            .ok()?,
        Err(_) => return None,
    };
    let m = f.metadata().ok()?;
    if !m.is_file() || m.nlink() != 1 {
        return None;
    }
    // let the other uid lock the same file (best effort: only the owner can); never chmod a path
    let _ = f.set_permissions(std::fs::Permissions::from_mode(0o644));
    Some(f)
}

#[cfg(not(unix))]
fn open_lock_file(_p: &Path) -> Option<File> {
    None
}

/// The lock file is owned by this process's uid (only then may its content be overwritten in place).
#[cfg(unix)]
fn owned_by_self(f: &File) -> bool {
    use std::os::unix::fs::MetadataExt;
    f.metadata()
        .is_ok_and(|m| m.uid() == unsafe { libc::geteuid() })
}

/// Replace a stale claim file (another uid's, or one this process cannot write) with a fresh one: unlink, then create
/// with `O_CREAT|O_EXCL|O_NOFOLLOW` and apply the same inode checks as [`open_lock_file`]. The path is the claim
/// directory plus the own claim name. The caller holds the placement lock and the old inode's flock.
#[cfg(unix)]
fn replace_claim(p: &Path) -> Result<File, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    match std::fs::remove_file(p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", p.display())),
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o644)
        .open(p)
        .map_err(|e| format!("{}: {e}", p.display()))?;
    let m = f.metadata().map_err(|e| format!("{}: {e}", p.display()))?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(format!(
            "{}: not a usable lock file (symlink, link)",
            p.display()
        ));
    }
    Ok(f)
}

/// Write the claim into a lock file this process owns: truncate, rewind, then the CPU list.
#[cfg(unix)]
fn write_claim(f: &mut File, list: &str) -> std::io::Result<()> {
    use std::io::{Seek, Write};
    f.set_len(0)?;
    f.rewind()?;
    writeln!(f, "{list}")
}

/// CPUs the other live OSDs of the host hold: CPU -> number of OSDs holding it.
pub type Held = BTreeMap<usize, usize>;

/// Choose `n` CPUs for one OSD of a host whose other OSDs hold `held`; deterministic in its inputs. Unit of sharing
/// between OSDs is the CPU and its physical core: a CPU is "clean" when no other OSD holds it or an SMT sibling of it.
/// 1. The first domain, in the order below, with at least `n` clean CPUs: `n` of them, one thread per physical core
///    first, then siblings; within each, CPUs without NIC queue IRQs (`irq`) first (sharing with softirq work is
///    fine, adr 0063 am. 2, so IRQ CPUs never push an OSD out of its L3 domain).
/// 2. Otherwise across domains: clean CPUs (domain by domain), then free CPUs whose core another OSD uses (SMT shared),
///    then CPUs other OSDs hold, the least held first ([`Placement::shared`]; the OSDs do not fit the mask).
///
/// Domain order: the `pref` preferred (NIC-local) domains rotated to start at `rank * need % pref`, `need` = domains
/// one OSD fills (`n` over the largest preferred domain), so OSDs with consecutive ranks start on disjoint domains and
/// the result does not depend on the start order of the OSDs; then the other nodes. `n` is clamped to the mask.
pub fn choose(
    doms: &[Domain],
    pref: usize,
    n: usize,
    rank: usize,
    topo: &Topology,
    irq: &[usize],
    held: &Held,
) -> Placement {
    assert!(!doms.is_empty() && pref >= 1 && pref <= doms.len());
    let core: BTreeMap<usize, usize> = topo.cpus.iter().map(|c| (c.cpu, c.core)).collect();
    let core_of = |c: usize| core.get(&c).copied().unwrap_or(c);
    let total: usize = doms.iter().map(|d| d.cpus.len()).sum();
    let n = n.min(total);
    let biggest = doms[..pref].iter().map(|d| d.cpus.len()).max().unwrap_or(1);
    let need = n.div_ceil(biggest.max(1)).max(1);
    let start = (rank % pref) * (need % pref) % pref;
    let order: Vec<&Domain> = (0..pref)
        .map(|i| &doms[(start + i) % pref])
        .chain(&doms[pref..])
        .collect();
    let busy: BTreeSet<usize> = held.keys().map(|&c| core_of(c)).collect();
    struct Cand {
        cpu: usize,
        /// 0 clean, 1 SMT sibling of another OSD's core, 2 held by another OSD.
        class: u8,
        holders: usize,
        dom: usize,
        /// Second thread of its physical core in this domain.
        sibling: bool,
        irq: bool,
        pos: usize,
    }
    let mut cand: Vec<Cand> = Vec::new();
    for (dom, d) in order.iter().enumerate() {
        let mut seen = BTreeSet::new();
        for (pos, &cpu) in d.cpus.iter().enumerate() {
            let holders = held.get(&cpu).copied().unwrap_or(0);
            cand.push(Cand {
                cpu,
                class: if holders > 0 {
                    2
                } else if busy.contains(&core_of(cpu)) {
                    1
                } else {
                    0
                },
                holders,
                dom,
                sibling: !seen.insert(core_of(cpu)),
                irq: irq.contains(&cpu),
                pos,
            });
        }
    }
    let one_domain = (0..order.len()).find_map(|dom| {
        let mut v: Vec<&Cand> = cand
            .iter()
            .filter(|c| c.dom == dom && c.class == 0)
            .collect();
        (v.len() >= n).then(|| {
            v.sort_by_key(|c| (c.sibling, c.irq, c.pos));
            v.truncate(n);
            v
        })
    });
    let picked = one_domain.unwrap_or_else(|| {
        let mut v: Vec<&Cand> = cand.iter().collect();
        v.sort_by_key(|c| (c.class, c.holders, c.dom, c.sibling, c.irq, c.pos));
        v.truncate(n);
        v
    });
    let first = picked.iter().map(|c| c.dom).min().unwrap_or(0);
    let of = |f: &dyn Fn(&Cand) -> bool| -> Vec<usize> {
        let mut v: Vec<usize> = picked.iter().filter(|c| f(c)).map(|c| c.cpu).collect();
        v.sort_unstable();
        v
    };
    Placement {
        cpus: of(&|_| true),
        node: order[first].node,
        l3: order[first].l3,
        domains: doms.len(),
        spilled: picked.iter().any(|c| c.dom != first),
        irq: of(&|c| c.irq),
        smt_shared: of(&|c| c.class == 1),
        shared: of(&|c| c.class == 2),
    }
}

/// Directory of the host-wide CPU claims (shared with the classic packages and into OSD containers).
pub const CLAIM_DIR: &str = "/run/ceph";
/// Serialises the placement decisions of the OSDs of one host (held for milliseconds, while one OSD chooses).
const PLACE_LOCK: &str = "croit-flashstore-placement.lock";
/// Per-OSD claim file `<prefix><name>.lock`: `flock`ed for the life of the OSD (the kernel drops it on crash), content
/// = the CPU list the OSD runs on. A file nobody holds is a gone OSD and is ignored.
const CLAIM_PREFIX: &str = "croit-flashstore-cpus-";

/// Result of [`claim`].
#[derive(Debug)]
pub struct Claimed {
    /// The CPUs `decide` returned, recorded in the claim file.
    pub cpus: Vec<usize>,
    /// CPUs the other live OSDs of the host held when `decide` ran.
    pub held: Held,
    /// Number of other live OSDs.
    pub others: usize,
    /// The locked claim file: keep it open for the life of the process (dropping it releases the CPUs).
    pub file: File,
}

#[cfg(unix)]
fn try_flock(f: &File) -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: valid open fd; flock has no memory effects.
    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

/// Host-wide CPU claim of OSD `name` in `dir`, race-free against OSDs starting concurrently: under the placement lock,
/// read the CPUs of every live claim, let `decide` choose, record the choice in this OSD's own locked claim file. A
/// stale own claim file that cannot be written (another uid's, or read-only) is replaced under that lock; when even
/// that fails the claim is refused, never skipped. `Err` = no usable claim dir / lock file (the caller places without
/// seeing the other OSDs and says so loudly).
#[cfg(unix)]
pub fn claim(
    dir: &Path,
    name: &str,
    decide: impl FnOnce(&Held) -> Vec<usize>,
) -> Result<Claimed, String> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let open = |f: &str| {
        let p = dir.join(f);
        open_lock_file(&p).ok_or_else(|| {
            format!(
                "{}: not a usable lock file (symlink, link, permission)",
                p.display()
            )
        })
    };
    let lock = open(PLACE_LOCK)?;
    if !try_flock(&lock) {
        eprintln!(
            "rt::topo: waiting for {} (another OSD of this host is choosing its cpus)",
            dir.join(PLACE_LOCK).display()
        );
        // SAFETY: valid open fd; flock has no memory effects. Held only while an OSD chooses (no I/O but this dir).
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(format!(
                "flock {PLACE_LOCK}: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    let own = format!("{CLAIM_PREFIX}{name}.lock");
    let own_path = dir.join(&own);
    let mut file = open(&own)?;
    if !try_flock(&file) {
        return Err(format!(
            "{own} is held by another live process (same OSD id twice on this host?)"
        ));
    }
    // A stale claim of another uid (a root-run OSD restarted as ceph) is readable and lockable but not writable:
    // replace it under the placement lock instead of running without a claim.
    if !owned_by_self(&file) {
        file = replace_claim(&own_path)?;
        if !try_flock(&file) {
            return Err(format!(
                "{own} is held by another live process (same OSD id twice on this host?)"
            ));
        }
    }
    let (mut held, mut others) = (Held::new(), 0);
    for e in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let Ok(e) = e else { continue };
        let f = e.file_name().to_string_lossy().into_owned();
        if f == own || !f.starts_with(CLAIM_PREFIX) || !f.ends_with(".lock") {
            continue;
        }
        // a file we cannot open safely is no claim; one we can lock has no live owner (dropping it unlocks again)
        let Some(mut other) = open_lock_file(&e.path()) else {
            continue;
        };
        if try_flock(&other) {
            continue;
        }
        let mut s = String::new();
        if other.read_to_string(&mut s).is_ok()
            && let Some(cpus) = parse_cpulist(&s)
        {
            others += 1;
            for c in cpus {
                *held.entry(c).or_default() += 1;
            }
        }
    }
    let cpus = decide(&held);
    let list = cpus
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(",");
    if let Err(e) = write_claim(&mut file, &list) {
        // an own claim file we cannot write (e.g. a stale 0444 file) is replaced, never left unwritten
        file = replace_claim(&own_path).map_err(|r| format!("{own}: {e}; {r}"))?;
        if !try_flock(&file) {
            return Err(format!(
                "{own} is held by another live process (same OSD id twice on this host?)"
            ));
        }
        write_claim(&mut file, &list).map_err(|e| format!("{own}: {e}"))?;
    }
    Ok(Claimed {
        cpus,
        held,
        others,
        file,
    })
}

#[cfg(not(unix))]
pub fn claim(
    _dir: &Path,
    _name: &str,
    _decide: impl FnOnce(&Held) -> Vec<usize>,
) -> Result<Claimed, String> {
    Err("no flock on this platform".into())
}

/// NUMA node of a PCI device (`/sys/bus/pci/devices/<bdf>/numa_node`; `-1` / missing = unknown).
pub fn pci_numa_node(root: &Path, bdf: &str) -> Option<usize> {
    let s =
        std::fs::read_to_string(root.join("bus/pci/devices").join(bdf).join("numa_node")).ok()?;
    s.trim()
        .parse::<i64>()
        .ok()
        .and_then(|v| usize::try_from(v).ok())
}

/// Inputs of [`auto_place`].
#[derive(Debug)]
pub struct Request<'a> {
    /// CPUs the process may use (`affinity_cpus`).
    pub mask: &'a [usize],
    /// Number of cores wanted (`<= mask.len()`).
    pub n: usize,
    /// Preferred rank, e.g. the OSD id.
    pub rank: usize,
    /// NUMA node of the NIC / NVMe.
    pub hint_node: Option<usize>,
    /// Explicit NUMA node (`osd_numa_node`, [`node_pin`]): only this node's domains are candidates and `hint_node`
    /// does not apply.
    pub pin: NodePin,
    /// CPUs that take the data NICs' queue IRQs.
    pub irq: &'a [usize],
    /// Claim name, unique per OSD on the host (`<cluster>-osd.<id>`).
    pub name: &'a str,
}

/// Production entry: `/sys` topology, [`choose`] under a host-wide [`claim`] in `dir` ([`CLAIM_DIR`]). The claim file
/// stays locked for the life of the process. Returns the placement and the number of other live OSDs, or why the
/// claims were not usable (then the placement did not see the other OSDs).
pub fn auto_place(r: &Request, dir: &Path) -> (Placement, Result<usize, String>) {
    auto_place_at(r, Path::new("/sys"), dir)
}

fn auto_place_at(r: &Request, sys: &Path, dir: &Path) -> (Placement, Result<usize, String>) {
    let topo = Topology::read(sys, r.mask);
    let (doms, pref) = topo.domains(r.hint_node);
    let (doms, pref) = match r.pin {
        NodePin::Auto => (doms, pref),
        // [`node_pin`] resolved it: the node has at least `n` cpus in the mask, so its domains are never empty
        NodePin::Node(n) => {
            let d: Vec<Domain> = doms.into_iter().filter(|d| d.node == n).collect();
            let p = d.len();
            (d, p)
        }
    };
    let pick = |held: &Held| choose(&doms, pref, r.n, r.rank, &topo, r.irq, held);
    match claim(dir, r.name, |held| pick(held).cpus) {
        Ok(c) => {
            // `choose` is a function of its inputs: the same placement `decide` recorded
            let p = pick(&c.held);
            debug_assert_eq!(p.cpus, c.cpus);
            std::mem::forget(c.file);
            (p, Ok(c.others))
        }
        Err(e) => (pick(&Held::new()), Err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// `(cpu, node, l3 shared list or None, siblings list)`.
    type Fx = (usize, usize, Option<String>, String);

    fn fx(c: usize, node: usize, l3: Option<&str>, sib: &str) -> Fx {
        (c, node, l3.map(str::to_owned), sib.to_owned())
    }

    fn fixture(tag: &str, cpus: &[Fx]) -> PathBuf {
        let root = std::env::temp_dir().join(format!("rt-topo-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (c, node, l3, sib) in cpus {
            let d = root.join(format!("devices/system/cpu/cpu{c}"));
            std::fs::create_dir_all(d.join("topology")).unwrap();
            std::fs::create_dir_all(d.join(format!("node{node}"))).unwrap();
            std::fs::write(d.join("topology/thread_siblings_list"), format!("{sib}\n")).unwrap();
            // index0..2 = private caches, index3 = L3
            let i2 = d.join("cache/index2");
            std::fs::create_dir_all(&i2).unwrap();
            std::fs::write(i2.join("level"), "2\n").unwrap();
            std::fs::write(i2.join("shared_cpu_list"), format!("{sib}\n")).unwrap();
            if let Some(l) = l3 {
                let i3 = d.join("cache/index3");
                std::fs::create_dir_all(&i3).unwrap();
                std::fs::write(i3.join("level"), "3\n").unwrap();
                std::fs::write(i3.join("shared_cpu_list"), format!("{l}\n")).unwrap();
            }
        }
        root
    }

    /// AMD-like, NPS1, SMT on: CCD0 = cores 0-3 (+ siblings 8-11), CCD1 = 4-7 (+12-15).
    fn amd_smt() -> Vec<Fx> {
        (0..16)
            .map(|c| {
                let l3 = if (c % 8) < 4 { "0-3,8-11" } else { "4-7,12-15" };
                fx(c, 0, Some(l3), &format!("{},{}", c % 8, c % 8 + 8))
            })
            .collect()
    }

    /// EPYC 7742 as in the report: 64 cores, 16 CCX L3 domains of 4 cores; SMT on = cpu c and c+64 are siblings
    /// (128 cpus), off = 64 cpus. `sockets` 2 = CCX 0-7 on node 0, 8-15 on node 1.
    fn epyc7742(smt: bool, sockets: usize) -> Vec<Fx> {
        let ncpu = if smt { 128 } else { 64 };
        (0..ncpu)
            .map(|c| {
                let k = (c % 64) / 4;
                let l3 = if smt {
                    format!("{}-{},{}-{}", 4 * k, 4 * k + 3, 64 + 4 * k, 64 + 4 * k + 3)
                } else {
                    format!("{}-{}", 4 * k, 4 * k + 3)
                };
                let sib = if smt {
                    format!("{},{}", c % 64, c % 64 + 64)
                } else {
                    c.to_string()
                };
                fx(c, k * sockets / 16, Some(&l3), &sib)
            })
            .collect()
    }

    /// 63 queue IRQs (mlx5 maximum) over 63 of the 128 cpus: 3-5 IRQ-free cpus per CCX, chosen so the pre-fix rule
    /// (drop IRQ cpus when one OSD still fits, lock only the first domain) reproduced the reported sets osd.1
    /// {5,7,9,11,70,71,73,75} and osd.2 {9,11,12,13,14,15,73,75}.
    fn report_irq() -> Vec<usize> {
        let mut v = vec![4, 6, 68, 69, 8, 10, 72, 74, 76, 77, 78, 79];
        for k in [0usize, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
            v.extend([4 * k, 4 * k + 2, 64 + 4 * k, 64 + 4 * k + 2]);
        }
        v.push(57); // CCX 14: 5 IRQs
        v.retain(|&c| c != 118 && c != 126); // CCX 13, 15: 3 IRQs
        v.sort_unstable();
        v
    }

    /// Two sockets, one L3 each (Intel-like): 16 cores + SMT per socket; cpu c and c+32 are siblings.
    fn intel_2s() -> Vec<Fx> {
        (0..64)
            .map(|c| {
                let s = (c % 32) / 16;
                let l3 = if s == 0 { "0-15,32-47" } else { "16-31,48-63" };
                fx(c, s, Some(l3), &format!("{},{}", c % 32, c % 32 + 32))
            })
            .collect()
    }

    fn all(n: usize) -> Vec<usize> {
        (0..n).collect()
    }

    /// Place OSDs `ids` one after the other in this start order (each sees the claims of the earlier ones), as the
    /// host-wide claim serialises them; returns id -> placement.
    fn host(
        t: &Topology,
        hint: Option<usize>,
        n: usize,
        irq: &[usize],
        ids: &[usize],
    ) -> BTreeMap<usize, Placement> {
        let (d, pref) = t.domains(hint);
        let mut held = Held::new();
        let mut out = BTreeMap::new();
        for &id in ids {
            let p = choose(&d, pref, n, id, t, irq, &held);
            for &c in &p.cpus {
                *held.entry(c).or_default() += 1;
            }
            out.insert(id, p);
        }
        out
    }

    fn assert_disjoint(m: &BTreeMap<usize, Placement>) {
        let mut seen = BTreeMap::new();
        for (id, p) in m {
            for c in &p.cpus {
                if let Some(o) = seen.insert(*c, *id) {
                    panic!("cpu {c} on osd.{o} and osd.{id}: {m:?}");
                }
            }
        }
    }

    fn ccx(k: usize) -> Vec<usize> {
        let mut v: Vec<usize> = (4 * k..4 * k + 4)
            .chain(64 + 4 * k..64 + 4 * k + 4)
            .collect();
        v.sort_unstable();
        v
    }

    fn solo(root: &Path, mask: &[usize], n: usize, rank: usize) -> Placement {
        let t = Topology::read(root, mask);
        let (d, pref) = t.domains(None);
        choose(&d, pref, n, rank, &t, &[], &Held::new())
    }

    #[test]
    fn cpulist() {
        assert_eq!(
            parse_cpulist("0-3,8,10-11\n"),
            Some(vec![0, 1, 2, 3, 8, 10, 11])
        );
        assert_eq!(parse_cpulist("5"), Some(vec![5]));
        assert_eq!(parse_cpulist("3-1"), None);
        assert_eq!(parse_cpulist("x"), None);
    }

    #[test]
    fn amd_ccd_one_thread_per_core_then_siblings() {
        let root = fixture("amd", &amd_smt());
        let mask = all(16);
        let (d, _) = Topology::read(&root, &mask).domains(None);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].cpus, vec![0, 1, 2, 3, 8, 9, 10, 11]);
        let p0 = solo(&root, &mask, 4, 0);
        assert_eq!(
            (p0.cpus.as_slice(), p0.l3, p0.spilled),
            (&[0, 1, 2, 3][..], 0, false)
        );
        // second OSD lands on the other CCD
        assert_eq!(solo(&root, &mask, 4, 1).cpus, vec![4, 5, 6, 7]);
        assert_eq!(solo(&root, &mask, 4, 2).cpus, vec![0, 1, 2, 3]); // wraps
        // 6 cores: 4 physical + 2 siblings of the same CCD, no spill
        let p = solo(&root, &mask, 6, 0);
        assert_eq!(
            (p.cpus.as_slice(), p.spilled),
            (&[0, 1, 2, 3, 8, 9][..], false)
        );
        // 10 cores: whole CCD0 + physical cores of CCD1
        let p = solo(&root, &mask, 10, 0);
        assert_eq!(p.cpus, vec![0, 1, 2, 3, 4, 5, 8, 9, 10, 11]);
        assert!(p.spilled);
        // everything
        assert_eq!(solo(&root, &mask, 99, 0).cpus.len(), 16);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn never_outside_mask_and_same_count() {
        let root = fixture("mask", &amd_smt());
        let mask = [0, 1, 8, 9, 12];
        assert_eq!(Topology::read(&root, &mask).domains(None).0.len(), 2);
        for rank in 0..3 {
            for n in 1..=5 {
                let p = solo(&root, &mask, n, rank);
                assert_eq!(p.cpus.len(), n);
                assert!(p.cpus.iter().all(|c| mask.contains(c)), "{p:?}");
            }
        }
        // rank 1 -> CCD1, which only has cpu 12 in the mask
        assert_eq!(solo(&root, &mask, 1, 1).cpus, vec![12]);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn smt_off_amd() {
        let cpus: Vec<Fx> = (0..8)
            .map(|c| {
                fx(
                    c,
                    0,
                    Some(if c < 4 { "0-3" } else { "4-7" }),
                    &c.to_string(),
                )
            })
            .collect();
        let root = fixture("nosmt", &cpus);
        assert_eq!(solo(&root, &all(8), 3, 1).cpus, vec![4, 5, 6]);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn intel_socket_l3_and_node_hint() {
        // 2 sockets, one L3 each; SMT siblings (c, c+8)
        let cpus: Vec<Fx> = (0..16)
            .map(|c| {
                let s = (c % 8) / 4;
                let l3 = if s == 0 { "0-3,8-11" } else { "4-7,12-15" };
                fx(c, s, Some(l3), &format!("{},{}", c % 8, c % 8 + 8))
            })
            .collect();
        let root = fixture("intel", &cpus);
        let t = Topology::read(&root, &all(16));
        assert_eq!(solo(&root, &all(16), 4, 0).cpus, vec![0, 1, 2, 3]);
        // NVMe on node 1: even rank 0 goes there
        let (d, pref) = t.domains(Some(1));
        assert_eq!(pref, 1);
        let p = choose(&d, pref, 4, 0, &t, &[], &Held::new());
        assert_eq!((p.cpus.as_slice(), p.node), (&[4, 5, 6, 7][..], 1));
        // more than the node has: spill to the other node
        assert!(choose(&d, pref, 12, 0, &t, &[], &Held::new()).spilled);
        // hint for a node outside the mask: ignored
        assert_eq!(t.domains(Some(7)).1, 2);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn arm_without_l3_uses_nodes() {
        let cpus: Vec<Fx> = (0..8).map(|c| fx(c, c / 4, None, &c.to_string())).collect();
        let root = fixture("arm", &cpus);
        assert_eq!(Topology::read(&root, &all(8)).domains(None).0.len(), 2);
        assert_eq!(solo(&root, &all(8), 2, 1).cpus, vec![4, 5]);
        // missing sysfs entirely: one domain, count preserved
        let none = Path::new("/nonexistent-sys");
        assert_eq!(Topology::read(none, &[2, 3, 5]).domains(None).0.len(), 1);
        assert_eq!(solo(none, &[2, 3, 5], 2, 9).cpus.len(), 2);
        let _ = std::fs::remove_dir_all(root);
    }

    /// The report: EPYC 7742, 6 OSDs x 8 cores, 63 NIC IRQs on half of the cpus. Every OSD gets one whole CCX (its
    /// IRQ cpus included, adr 0063 am. 2), no cpu twice, and the result is the same for every start order.
    #[test]
    fn report_host_osds_never_share_and_ignore_start_order() {
        let root = fixture("e7742", &epyc7742(true, 1));
        let t = Topology::read(&root, &all(128));
        let irq = report_irq();
        assert_eq!(irq.len(), 63);
        for base in [0usize, 12] {
            // ids 12..17 wrapped around the 16 CCX before (osd.15/16/17 shared cpus)
            let ids: Vec<usize> = (base..base + 6).collect();
            let want = host(&t, None, 8, &irq, &ids);
            assert_disjoint(&want);
            for (id, p) in &want {
                assert_eq!(p.cpus, ccx(id % 16), "osd.{id}");
                assert!(!p.spilled && p.shared.is_empty() && p.smt_shared.is_empty());
                assert_eq!(
                    p.irq.len(),
                    p.cpus.iter().filter(|c| irq.contains(c)).count()
                );
            }
            // every start order (720): the same cpus per OSD
            let mut order = ids.clone();
            let mut perms = 0;
            permute(&mut order, 0, &mut |o| {
                perms += 1;
                assert_eq!(host(&t, None, 8, &irq, o), want, "start order {o:?}");
            });
            assert_eq!(perms, 720);
        }
        // fewer cores than a CCX: IRQ-free physical cores first, never leaving the CCX
        let (d, pref) = t.domains(None);
        let p = choose(&d, pref, 2, 1, &t, &irq, &Held::new());
        assert_eq!(p.cpus, vec![5, 7]);
        let p = choose(&d, pref, 6, 1, &t, &irq, &Held::new());
        assert_eq!(
            (p.cpus.as_slice(), p.irq.as_slice()),
            (&[4, 5, 6, 7, 70, 71][..], &[4, 6][..])
        );
        let _ = std::fs::remove_dir_all(root);
    }

    fn permute(v: &mut Vec<usize>, k: usize, f: &mut dyn FnMut(&[usize])) {
        if k == v.len() {
            return f(v);
        }
        for i in k..v.len() {
            v.swap(k, i);
            permute(v, k + 1, f);
            v.swap(k, i);
        }
    }

    /// The NIC's IRQs on every cpu (recommended spread layout) do not change the placement.
    #[test]
    fn full_irq_coverage_places_like_no_irqs() {
        let root = fixture("e7742full", &epyc7742(true, 1));
        let t = Topology::read(&root, &all(128));
        let ids: Vec<usize> = (0..6).collect();
        let none = host(&t, None, 8, &[], &ids);
        let full = host(&t, None, 8, &all(128), &ids);
        assert_disjoint(&full);
        for id in ids {
            assert_eq!(full[&id].cpus, none[&id].cpus);
            assert_eq!(full[&id].irq, full[&id].cpus);
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// SMT off: a CCX holds 4 cpus, an OSD of 8 cores needs two; consecutive ids start two CCX apart.
    #[test]
    fn smt_off_osd_spans_two_domains_without_overlap() {
        let root = fixture("e7742nosmt", &epyc7742(false, 1));
        let t = Topology::read(&root, &all(64));
        let irq: Vec<usize> = report_irq().into_iter().filter(|&c| c < 64).collect();
        let ids: Vec<usize> = (0..6).collect();
        let m = host(&t, None, 8, &irq, &ids);
        assert_disjoint(&m);
        for (id, p) in &m {
            assert_eq!(p.cpus, (8 * id..8 * id + 8).collect::<Vec<_>>(), "osd.{id}");
            assert!(p.shared.is_empty());
        }
        let mut rev = ids.clone();
        rev.reverse();
        assert_eq!(host(&t, None, 8, &irq, &rev), m);
        let _ = std::fs::remove_dir_all(root);
    }

    /// Two sockets, NIC on node 1: NIC-local CCX first; beyond them the other node, never a shared cpu.
    #[test]
    fn two_sockets_nic_local_first() {
        let root = fixture("e7742x2", &epyc7742(true, 2));
        let t = Topology::read(&root, &all(128));
        let local: Vec<usize> = all(128).into_iter().filter(|c| (c % 64) >= 32).collect();
        let ids: Vec<usize> = (0..10).collect();
        let m = host(&t, Some(1), 8, &local, &ids);
        assert_disjoint(&m);
        for (id, p) in &m {
            assert_eq!(p.node, if *id < 8 { 1 } else { 0 }, "osd.{id} {p:?}");
            assert!(!p.spilled && p.shared.is_empty() && p.smt_shared.is_empty());
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// One big L3 per socket: several OSDs per domain, physical cores first, SMT siblings of another OSD's cores only
    /// when no clean core is left anywhere (and then still no shared cpu).
    #[test]
    fn big_l3_several_osds_per_domain_smt_last() {
        let root = fixture("intel2s", &intel_2s());
        let t = Topology::read(&root, &all(64));
        let ids: Vec<usize> = (0..8).collect();
        let m = host(&t, None, 8, &[], &ids);
        assert_disjoint(&m);
        assert_eq!(m.values().map(|p| p.cpus.len()).sum::<usize>(), 64);
        for (id, p) in &m {
            assert!(p.shared.is_empty(), "osd.{id}");
            // the first four OSDs: 8 physical cores each; the rest: SMT siblings of those
            assert_eq!(
                p.smt_shared.len(),
                if *id < 4 { 0 } else { 8 },
                "osd.{id} {p:?}"
            );
            assert!(!p.spilled);
        }
        // NIC on node 1: the third OSD takes clean cores of node 0 rather than siblings next to the NIC
        let m = host(&t, Some(1), 8, &[], &[0, 1, 2]);
        assert_eq!(
            (m[&0].node, m[&1].node, m[&2].node, m[&2].smt_shared.len()),
            (1, 1, 0, 0)
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// More OSD cores than cpus: the 17th OSD shares, deterministically the least held cpus from its rank's domain,
    /// and says so with the exact fix.
    #[test]
    fn osds_that_do_not_fit_share_loudly() {
        let root = fixture("e7742full17", &epyc7742(true, 1));
        let t = Topology::read(&root, &all(128));
        let ids: Vec<usize> = (0..17).collect();
        let m = host(&t, None, 8, &report_irq(), &ids);
        for id in 0..16 {
            assert!(m[&id].shared.is_empty());
            assert!(m[&id].sharing_warning(128, id).is_none());
        }
        let p = &m[&16];
        assert_eq!(p.shared, ccx(0));
        let w = p.sharing_warning(128, 16).unwrap();
        assert!(
            w.contains("17 OSDs") && w.contains("`flashstore_cores = 7`"),
            "{w}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// The real claim files: OSDs starting concurrently (threads, one claim each) never overlap and get exactly the
    /// cpus of the sequential plan; a gone OSD's claim (file unlocked) no longer counts.
    #[test]
    fn concurrent_claims_are_race_free() {
        let root = fixture("claims", &epyc7742(true, 1));
        let dir = root.join("run");
        let irq = report_irq();
        let barrier = std::sync::Barrier::new(6);
        let got: Vec<(usize, Placement, usize)> = std::thread::scope(|s| {
            let h: Vec<_> = (0..6)
                .map(|id| {
                    let (root, dir, irq, barrier) = (&root, &dir, &irq, &barrier);
                    s.spawn(move || {
                        let mask = all(128);
                        let name = format!("ceph-osd.{id}");
                        let r = Request {
                            mask: &mask,
                            n: 8,
                            rank: id,
                            hint_node: None,
                            pin: NodePin::Auto,
                            irq,
                            name: &name,
                        };
                        barrier.wait();
                        let (p, others) = auto_place_at(&r, root, dir);
                        (id, p, others.unwrap())
                    })
                })
                .collect();
            h.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let m: BTreeMap<usize, Placement> = got.iter().map(|(i, p, _)| (*i, p.clone())).collect();
        assert_disjoint(&m);
        for (id, p) in &m {
            assert_eq!(p.cpus, ccx(*id));
        }
        // the threads' claim files stay locked only while their (leaked) descriptors live: same process here, so a
        // fresh claim sees all six as live
        let c = claim(&dir, "ceph-osd.99", |h| {
            assert_eq!(h.len(), 48);
            vec![]
        })
        .unwrap();
        assert_eq!(c.others, 6);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn claims_record_cpus_and_drop_with_the_process() {
        let root = fixture("claim1", &[]);
        let dir = root.join("run");
        let a = claim(&dir, "a", |h| {
            assert!(h.is_empty());
            vec![0, 1]
        })
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("croit-flashstore-cpus-a.lock")).unwrap(),
            "0,1\n"
        );
        let b = claim(&dir, "b", |h| {
            assert_eq!(h, &Held::from([(0, 1), (1, 1)]));
            vec![1, 2]
        })
        .unwrap();
        // the same name twice: refused, the other one is live
        assert!(
            claim(&dir, "a", |_| vec![])
                .unwrap_err()
                .contains("held by another live process")
        );
        drop(a); // process exit analog: a's cpus are free again, its file is ignored
        let c = claim(&dir, "c", |h| {
            assert_eq!(h, &Held::from([(1, 1), (2, 1)]));
            vec![]
        })
        .unwrap();
        assert_eq!((c.others, b.others), (1, 1));
        // unusable claim dir: auto_place still places (without the other OSDs) and says why
        let mask = all(4);
        let r = Request {
            mask: &mask,
            n: 2,
            rank: 0,
            hint_node: None,
            pin: NodePin::Auto,
            irq: &[],
            name: "x",
        };
        let (p, e) = auto_place_at(&r, Path::new("/nonexistent-sys"), Path::new("/proc/nope/x"));
        assert_eq!(p.cpus.len(), 2);
        assert!(e.is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    /// A stale own claim file this process cannot write (e.g. one left by an OSD started under another uid; mode 0444
    /// here, which fails set_len for a non-root test user) is replaced under the placement lock. The claim dir is
    /// writable, so `claim` must succeed and its file must hold the chosen cpus: never Ok with an unwritten claim.
    #[cfg(unix)]
    #[test]
    fn unwritable_stale_claim_is_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let root = fixture("claimstale", &[]);
        let dir = root.join("run");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("croit-flashstore-cpus-stale.lock");
        std::fs::write(&path, "7,8\n").unwrap();
        // read-only: the rw open fails (root would still write), the read-only fallback can flock it
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        let c = claim(&dir, "stale", |h| {
            assert!(h.is_empty(), "{h:?}");
            vec![3, 4]
        })
        .expect("a writable claim dir must take the replacement, not refuse");
        assert_eq!(c.cpus, vec![3, 4]);
        let s = std::fs::read_to_string(&path).unwrap();
        assert_eq!(parse_cpulist(&s), Some(vec![3, 4]), "claim file {s:?}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn lock_file_symlink_is_refused_not_followed() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = fixture("locksym", &[]);
        let dir = root.join("run");
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, "secret").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
        // predictable lock name: a symlink to a root/ceph-owned file must not be chmod'ed (or locked)
        let lock = dir.join(PLACE_LOCK);
        symlink(&victim, &lock).unwrap();
        assert!(
            claim(&dir, "a", |_| vec![]).is_err(),
            "symlinked lock file was followed"
        );
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o600,
            "target of the symlink changed mode"
        );
        // a hard link to a foreign inode is refused too (the lock would be that inode)
        let other = dir.join("other");
        std::fs::write(&other, "x").unwrap();
        std::fs::remove_file(&lock).unwrap();
        std::fs::hard_link(&other, &lock).unwrap();
        assert!(claim(&dir, "a", |_| vec![]).is_err());
        // another OSD's claim planted as a symlink is no claim (skipped, never read through)
        std::fs::remove_file(&lock).unwrap();
        symlink(&victim, dir.join("croit-flashstore-cpus-z.lock")).unwrap();
        let c = claim(&dir, "a", |h| {
            assert!(h.is_empty());
            vec![3]
        })
        .unwrap();
        assert_eq!(c.others, 0);
        // ordinary lock files are created 0644
        for f in [PLACE_LOCK, "croit-flashstore-cpus-a.lock"] {
            let m = std::fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777;
            assert_eq!(m, 0o644, "{f} is created with mode {m:o}");
        }
        drop(c);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn read_only_fifo_lock_is_refused_without_waiting_for_a_writer() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::time::Duration;

        let root = fixture("lockfifo", &[]);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("lock");
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid NUL-terminated path in this test's private directory.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o444) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let worker_path = path.clone();
        let worker = std::thread::spawn(move || {
            tx.send(open_lock_file(&worker_path).is_none()).unwrap();
        });
        let outcome = rx.recv_timeout(Duration::from_secs(2));
        let writer = if outcome.is_err() {
            eprintln!(
                "WARNING TIMEOUT lock FIFO validation exceeded 2s (waiting for a writer before inode validation)"
            );
            // Release the old implementation's blocking read-only open before
            // joining it, so the regression itself never strands a thread.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            Some(
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&path)
                    .unwrap(),
            )
        } else {
            None
        };
        worker.join().unwrap();
        drop(writer);
        std::fs::remove_dir_all(root).unwrap();
        assert_eq!(outcome, Ok(true), "must reject the FIFO before waiting");
    }

    /// `osd_numa_node`: unset places automatically, a node the host has pins to it, a missing or too small node keeps
    /// the automatic choice and returns the loud warning (never a failed start).
    #[test]
    fn explicit_numa_node_pins_or_warns_and_falls_back() {
        // 2 sockets: node 0 = cpus 0-15/32-47, node 1 = cpus 16-31/48-63
        let root = fixture("nodepin", &intel_2s());
        let t = Topology::read(&root, &all(64));
        assert_eq!(node_pin(-1, &t, 8), (NodePin::Auto, None), "stock default");
        assert_eq!(node_pin(1, &t, 8), (NodePin::Node(1), None));
        let (pin, w) = node_pin(2, &t, 8);
        let w = w.expect("a missing node is loud");
        assert_eq!(pin, NodePin::Auto);
        assert!(
            w.contains("osd_numa_node=2") && w.contains("no NUMA node 2"),
            "{w}"
        );
        assert!(w.contains("[0, 1]"), "the nodes it could use: {w}");
        // a node whose cpus the affinity mask excludes is missing as well
        let narrow = Topology::read(&root, &[0, 1, 2, 3]);
        let (pin, w) = node_pin(1, &narrow, 2);
        assert_eq!(pin, NodePin::Auto);
        assert!(w.expect("loud").contains("no NUMA node 1"));
        // too few cpus for the OSD's cores: automatic placement, with the numbers and the fix
        let small = Topology::read(&root, &[16, 17, 18, 19]);
        let (pin, w) = node_pin(1, &small, 8);
        let w = w.expect("a node too small for the cores is loud");
        assert_eq!(pin, NodePin::Auto);
        assert!(
            w.contains("node 1 has 4 cpus") && w.contains("fewer than the 8 cores"),
            "{w}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// `osd_numa_node` overrides the automatic NIC/NVMe choice: every cpu comes from the configured node.
    #[test]
    fn pinned_node_selects_only_its_own_domains() {
        let root = fixture("nodepinplace", &epyc7742(true, 2)); // node 1 = cpus with c % 64 >= 32
        let dir = root.join("run");
        let on_node1 = |p: &Placement| p.cpus.iter().all(|c| c % 64 >= 32);
        for rank in 0..2 {
            let mask = all(128);
            let name = format!("ceph-osd.{rank}");
            let r = Request {
                mask: &mask,
                n: 8,
                rank,
                hint_node: Some(0), // the NIC sits on the other node: the explicit node wins
                pin: NodePin::Node(1),
                irq: &[],
                name: &name,
            };
            let (p, others) = auto_place_at(&r, &root, &dir);
            assert_eq!(others, Ok(rank), "osd.{rank}");
            assert_eq!(p.node, 1, "osd.{rank} {p:?}");
            assert!(!p.spilled && p.shared.is_empty(), "osd.{rank} {p:?}");
            assert!(on_node1(&p), "osd.{rank} {p:?}");
            // rank 0 takes the first node-1 domain, rank 1 the next one (the claims serialise them)
            assert_eq!(p.cpus, ccx(8 + rank), "osd.{rank}");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// The memory policy call is wired to the node mask: a node the kernel does not have is an error, never a silent
    /// success (the caller warns and keeps the cpus pinned).
    #[cfg(target_os = "linux")]
    #[test]
    fn memory_preference_rejects_a_node_the_kernel_does_not_have() {
        assert!(prefer_memory_node(1 << 20).is_err());
    }

    #[test]
    fn pci_node() {
        let root = std::env::temp_dir().join(format!("rt-topo-{}-pci", std::process::id()));
        let d = root.join("bus/pci/devices/0000:41:00.0");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("numa_node"), "1\n").unwrap();
        assert_eq!(pci_numa_node(&root, "0000:41:00.0"), Some(1));
        std::fs::write(d.join("numa_node"), "-1\n").unwrap();
        assert_eq!(pci_numa_node(&root, "0000:41:00.0"), None);
        assert_eq!(pci_numa_node(&root, "0000:99:00.0"), None);
        let _ = std::fs::remove_dir_all(root);
    }
}
