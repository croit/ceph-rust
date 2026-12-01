// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Process memory envelope (adr 0175-memory-envelope, doc/design/memory-envelope.md): every bounded consumer's share is
//! derived from ONE knob, `osd_memory_target`. caches + ingress + pinned + base = target.
use std::path::Path;
use std::sync::Mutex;

/// Ceph defaults of `osd_memory_target` / `osd_memory_base` / `osd_memory_cache_min`.
pub const TARGET_DEFAULT: u64 = 4 << 30;
pub const BASE_DEFAULT: u64 = 768 << 20;
pub const CACHE_MIN_DEFAULT: u64 = 128 << 20;
/// Ceph default of `osd_memory_target_cgroup_limit_ratio`: share of a finite cgroup memory limit used as the target.
pub const CGROUP_LIMIT_RATIO_DEFAULT: f64 = 0.8;
/// cgroup v1 spells "unlimited" `memory.limit_in_bytes` as a huge value (2^62 and up).
const UNLIMITED: u64 = 1 << 62;
/// Smallest ingress allowance: two pools must each fit one `osd_max_write_size` (90 MiB) op.
const INGRESS_MIN: u64 = 256 << 20;
/// Shares of one `osd_memory_target`, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub target: u64,
    /// `osd_memory_base`: binary, osdmaps, PG state and log, allocator bitmaps, net buffers (not enforced).
    pub base: u64,
    /// Decoded client + peer input in flight (enforced by the ingress pools): `max(target/16, 256 MiB)`.
    pub ingress: u64,
    /// Fixed registered (pinned) buffers sized at start from the core count ([`Envelope::charge_pinned`]): the RDMA
    /// source-pull READ destination arenas. 0 without such buffers.
    pub pinned: u64,
    /// Store caches + object-state caches (adr 0062): the rest, floored at `osd_memory_cache_min`.
    pub caches: u64,
    /// `osd_memory_cache_min`: the floor of `caches`, also when fixed buffers are charged.
    pub cache_min: u64,
}

impl Envelope {
    pub fn derive(target: u64, base: u64, cache_min: u64) -> Self {
        let ingress = (target / 16).max(INGRESS_MIN);
        let rest = target.saturating_sub(base).saturating_sub(ingress);
        Self {
            target,
            base,
            ingress,
            pinned: 0,
            caches: rest.max(cache_min),
            cache_min,
        }
    }

    /// Charge `bytes` of fixed pinned buffers (`what`, for the error) against the caches share. Refused when the caches
    /// would fall below `osd_memory_cache_min`: pinned memory cannot be throttled, so it never over-commits the target.
    pub fn charge_pinned(&self, bytes: u64, what: &str) -> Result<Self, String> {
        let pinned = self.pinned + bytes;
        let rest = self
            .target
            .saturating_sub(self.base)
            .saturating_sub(self.ingress)
            .checked_sub(pinned)
            .filter(|&c| c >= self.cache_min);
        let mib = |b: u64| b >> 20;
        match rest {
            Some(caches) => Ok(Self {
                pinned,
                caches,
                ..*self
            }),
            None => Err(format!(
                "{what} needs {} MiB pinned, but osd_memory_target {} MiB leaves {} MiB after osd_memory_base {} MiB, \
                 ingress {} MiB, {} MiB already pinned and osd_memory_cache_min {} MiB: raise osd_memory_target or \
                 turn {what} off",
                mib(bytes),
                mib(self.target),
                mib(self
                    .target
                    .saturating_sub(self.base + self.ingress + self.pinned + self.cache_min)),
                mib(self.base),
                mib(self.ingress),
                mib(self.pinned),
                mib(self.cache_min)
            )),
        }
    }

    /// Client writes hold their reservation until the replicas acked and peer data only waits for the local store, so each
    /// class gets its own half (adr 0084 am. 2: one shared pool lets client writes starve the peer repop).
    pub fn pool(&self) -> u64 {
        self.ingress / 2
    }

    /// Sum of the shares; above `target` only when `osd_memory_cache_min` dominates (small targets, documented).
    pub fn sum(&self) -> u64 {
        self.base + self.ingress + self.pinned + self.caches
    }
}

/// Finite memory limit (bytes) of the cgroup this process runs in: cgroup v2's `memory.max` (the `0::<path>` line of
/// `/proc/self/cgroup`) or v1's `memory.limit_in_bytes` (the line whose controller list holds `memory`). `None` = no
/// limit: no such line, a missing/unreadable file, v2 `max` or v1's "unlimited" (>= 2^62). Read once at start.
pub fn cgroup_memory_limit() -> Option<u64> {
    limit_in(Path::new("/proc/self/cgroup"), Path::new("/sys/fs/cgroup"))
}

/// [`cgroup_memory_limit`] over a given procfs cgroup file and cgroup root (tests point them at a fake tree).
fn limit_in(proc_cgroup: &Path, root: &Path) -> Option<u64> {
    let text = std::fs::read_to_string(proc_cgroup).ok()?;
    for line in text.lines() {
        let mut f = line.splitn(3, ':');
        let (Some(_id), Some(ctrls), Some(path)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        let path = path.trim_start_matches('/');
        let file = if ctrls.is_empty() {
            root.join(path).join("memory.max")
        } else if ctrls.split(',').any(|c| c == "memory") {
            root.join("memory").join(path).join("memory.limit_in_bytes")
        } else {
            continue;
        };
        let v = std::fs::read_to_string(file).ok()?;
        let v = v.trim();
        if v.is_empty() || v == "max" {
            return None;
        }
        return v.parse::<u64>().ok().filter(|&n| n < UNLIMITED);
    }
    None
}

/// `osd_memory_target_cgroup_limit_ratio` from a startup source's raw text: a finite value in [0, 1] (the pinned
/// schema's bounds), or the reason it is invalid. NaN and the infinities pass every comparison, so they are refused
/// here; the caller keeps [`CGROUP_LIMIT_RATIO_DEFAULT`].
pub fn cgroup_limit_ratio(v: &str) -> Result<f64, String> {
    let t = v.trim();
    let r: f64 = t
        .parse()
        .map_err(|_| format!("expected a floating point number, got '{v}'"))?;
    if !r.is_finite() {
        return Err(format!("value '{v}' is not finite"));
    }
    if !(0.0..=1.0).contains(&r) {
        return Err(format!("Value '{t}' is outside [0, 1]"));
    }
    Ok(r)
}

/// The `osd_memory_target` default of a start: `set` = the value and source of the highest source that sets it, `None`
/// = set nowhere. An explicit value always wins; unset follows `osd_memory_target_autotune` (cgroup limit *
/// `osd_memory_target_cgroup_limit_ratio`, floored) and keeps [`TARGET_DEFAULT`] without a finite cgroup limit.
pub fn startup_target(
    set: Option<(u64, &'static str)>,
    autotune: bool,
    ratio: f64,
    limit: Option<u64>,
) -> (u64, &'static str) {
    if let Some(v) = set {
        return v;
    }
    match (autotune, limit) {
        (true, Some(l)) => ((l as f64 * ratio) as u64, "cgroup"),
        _ => (TARGET_DEFAULT, "default"),
    }
}

/// Envelope of the running process; set once before the stores mount (cold path: startup and operator commands).
static ACTIVE: Mutex<Option<Envelope>> = Mutex::new(None);

pub fn set(e: Envelope) {
    *ACTIVE.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
}

/// The active envelope; the Ceph defaults until [`set`] ran.
pub fn active() -> Envelope {
    ACTIVE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .unwrap_or_else(|| Envelope::derive(TARGET_DEFAULT, BASE_DEFAULT, CACHE_MIN_DEFAULT))
}

/// Log line when the configured `osd_memory_target` (explicit value `v` of any source, `None` = set nowhere) differs
/// from `active` (the running envelope's target) and was not noted yet (`noted`: the value of the last note, 0 = none;
/// updated here). The envelope is sized once before the stores mount, so a new value applies at the next start
/// (adr 0175 am. 2). An unset option has no configured value to compare: an autotuned target is the default, not a
/// change.
pub fn restart_note(v: Option<&str>, active: u64, noted: &mut u64) -> Option<String> {
    let Some(want) = v.and_then(|s| crate::optval::size(s).ok()) else {
        *noted = 0;
        return None;
    };
    if want == active {
        *noted = 0;
        return None;
    }
    if want == *noted {
        return None;
    }
    *noted = want;
    Some(format!(
        "osd_memory_target {} MiB differs from the active {} MiB: applies at the next start",
        want >> 20,
        active >> 20
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingress_floor_fits_dedup_txn_with_message_overhead() {
        // Reserve 1 MiB for txn / repop encoding, attrs, PG log and messenger framing.
        let cap = opwire::dedup_link::DEDUP_MAX_OBJECT;
        assert_eq!(cap, 64 << 20);
        assert!(cap <= 90 << 20);
        assert!(INGRESS_MIN / 2 > cap + (1 << 20));
        assert_eq!(Envelope::derive(0, 0, 0).pool(), INGRESS_MIN / 2);
    }

    /// Master creation on an EC tier PG (doc/spec/dedup-linking.md 12.2): the original (the PROBE reply, charged to an
    /// ingress pool) and the encode buffers of the EC write (`ecback encode_stripes`: one gathered column per data shard
    /// = the object again, parity `m / k` of it) are alive together. Each part fits one floor pool with the 1 MiB
    /// message overhead; the sum does not (open question: the encode buffers are heap outside the pools, soft target).
    #[test]
    fn ec_master_creation_staging_against_one_ingress_pool() {
        let pool = Envelope::derive(0, 0, 0).pool();
        let cap = opwire::dedup_link::DEDUP_MAX_OBJECT;
        for (k, m) in [(4u64, 2u64), (8, 3)] {
            let encode = cap + cap * m / k;
            assert!(cap + (1 << 20) < pool, "original, k {k} m {m}");
            assert!(encode + (1 << 20) < pool, "encode buffers, k {k} m {m}");
            assert!(cap + encode > pool, "sum exceeds one pool, k {k} m {m}");
        }
    }

    #[test]
    fn shares_sum_to_the_target() {
        let e = Envelope::derive(4 << 30, BASE_DEFAULT, CACHE_MIN_DEFAULT);
        assert_eq!(e.ingress, 256 << 20);
        assert_eq!(e.sum(), e.target);
        assert_eq!(e.caches, e.target - e.base - e.ingress);
        let big = Envelope::derive(64 << 30, BASE_DEFAULT, CACHE_MIN_DEFAULT);
        assert_eq!(big.ingress, 4 << 30);
        assert_eq!(big.sum(), big.target);
        assert!(big.pool() >= 90 << 20);
    }

    /// `osd_memory_target_cgroup_limit_ratio` takes only a finite value in the schema's [0, 1] (review 9d F3); NaN and
    /// the infinities pass every comparison, so a plain parse-only would let them shrink or overshoot the envelope.
    #[test]
    fn cgroup_limit_ratio_refuses_out_of_range() {
        for (v, want) in [
            ("0", 0.0),
            ("0.8", 0.8),
            (" 0.5 ", 0.5),
            ("1", 1.0),
            ("1.0000", 1.0),
        ] {
            assert_eq!(cgroup_limit_ratio(v).ok(), Some(want), "{v}");
        }
        for v in [
            "-0.1", "1.5", "nan", "NaN", "inf", "-inf", "infinity", "", "many", "0.8x",
        ] {
            assert!(cgroup_limit_ratio(v).is_err(), "{v}");
        }
    }

    /// Ceph's size grammar (doc/spec/osd-lifecycle.md 2.7): what `ceph config set` stores reaches the envelope.
    #[test]
    fn sizes_in_ceph_grammar() {
        for (s, v) in [
            ("8589934592", 8u64 << 30),
            ("8G", 8 << 30),
            ("8Gi", 8 << 30),
            ("8GiB", 8 << 30),
            ("8GB", 8 << 30),
            ("896M", 896 << 20),
            ("512B", 512),
            ("1K", 1 << 10),
            ("2T", 2 << 40),
            ("1P", 1 << 50),
            ("1E", 1 << 60),
            (" 4G ", 4 << 30),
        ] {
            assert_eq!(crate::optval::size(s).ok(), Some(v), "{s}");
        }
        for s in [
            "", "G", "8X", "8Bi", "8iB", "-1", "8 G", "16E", "1.5G", "8g",
        ] {
            assert_eq!(crate::optval::size(s).ok(), None, "{s}");
        }
    }

    /// A changed `osd_memory_target` is noted once per value; back at the active value the note re-arms.
    #[test]
    fn restart_note_once_per_value() {
        let mut noted = 0;
        let active = 4 << 30;
        assert_eq!(restart_note(None, active, &mut noted), None);
        assert_eq!(restart_note(Some("4294967296"), active, &mut noted), None);
        let n = restart_note(Some("8G"), active, &mut noted).expect("note");
        assert!(
            n.contains("8192 MiB") && n.contains("4096 MiB") && n.contains("next start"),
            "{n}"
        );
        assert_eq!(restart_note(Some("8GiB"), active, &mut noted), None);
        assert!(restart_note(Some("16G"), active, &mut noted).is_some());
        assert_eq!(restart_note(Some("4G"), active, &mut noted), None);
        assert!(restart_note(Some("16G"), active, &mut noted).is_some());
    }

    /// Pinned buffers come out of the caches share; one that would push the caches below their floor is refused.
    #[test]
    fn pinned_buffers_are_charged_or_refused() {
        let e = Envelope::derive(4 << 30, BASE_DEFAULT, CACHE_MIN_DEFAULT);
        let p = e.charge_pinned(1 << 30, "source-pull").expect("fits");
        assert_eq!((p.pinned, p.caches), (1 << 30, e.caches - (1 << 30)));
        assert_eq!(p.sum(), p.target);
        // Fixed pinned buffers cannot consume the cache floor.
        let room = e.caches - CACHE_MIN_DEFAULT;
        let exact = e.charge_pinned(room, "x").expect("exact");
        assert_eq!(exact.caches, CACHE_MIN_DEFAULT);
        assert_eq!(exact.sum(), exact.target);
        let err = e.charge_pinned(room + 1, "source-pull").expect_err("over");
        assert!(
            err.contains("source-pull") && err.contains("osd_memory_target 4096 MiB"),
            "{err}"
        );
        let small = Envelope::derive(100, BASE_DEFAULT, CACHE_MIN_DEFAULT);
        assert!(small.charge_pinned(1, "x").is_err());
    }

    /// A fake cgroup tree in a tempdir: the procfs cgroup file with `proc` and, for the `/a/b` path, the v2
    /// `memory.max` and/or the v1 `memory.limit_in_bytes` when given. Returns `(procfs file, cgroup root)`.
    fn fake_cgroup(
        tag: &str,
        proc: &str,
        v2: Option<&str>,
        v1: Option<&str>,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!("cgroup-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let file = root.join("proc/self/cgroup");
        std::fs::create_dir_all(file.parent().expect("parent")).unwrap();
        std::fs::write(&file, proc).unwrap();
        let root = root.join("cgroup");
        for (path, v) in [
            ("a/b/memory.max", v2),
            ("memory/a/b/memory.limit_in_bytes", v1),
        ] {
            if let Some(v) = v {
                let f = root.join(path);
                std::fs::create_dir_all(f.parent().expect("parent")).unwrap();
                std::fs::write(f, v).unwrap();
            }
        }
        (file, root)
    }

    /// cgroup v2: `memory.max` of the `0::<path>` line, `max` = no limit.
    #[test]
    fn cgroup_v2_limit_or_max() {
        let (proc, root) = fake_cgroup("v2", "0::/a/b\n", Some("1073741824\n"), None);
        assert_eq!(limit_in(&proc, &root), Some(1 << 30));
        let (proc, root) = fake_cgroup("v2max", "0::/a/b\n", Some("max\n"), None);
        assert_eq!(limit_in(&proc, &root), None);
        let (proc, root) = fake_cgroup("v2missing", "0::/a/b\n", None, None);
        assert_eq!(limit_in(&proc, &root), None, "missing file is no limit");
        let _ = std::fs::remove_dir_all(root.parent().unwrap());
    }

    /// cgroup v1: `memory.limit_in_bytes` of the line with the `memory` controller, its "unlimited" = no limit.
    #[test]
    fn cgroup_v1_limit_or_unlimited() {
        let proc = "1:cpu,cpuacct:/x\n4:memory:/a/b\n";
        let (p, root) = fake_cgroup("v1", proc, None, Some("2147483648\n"));
        assert_eq!(limit_in(&p, &root), Some(2 << 30));
        let (p, root) = fake_cgroup("v1huge", proc, None, Some("9223372036854771712\n"));
        assert_eq!(limit_in(&p, &root), None);
        let (p, root) = fake_cgroup("v1none", "1:cpu:/x\n", None, Some("1"));
        assert_eq!(limit_in(&p, &root), None, "no memory controller line");
        let _ = std::fs::remove_dir_all(root.parent().unwrap());
    }

    /// The startup target (v21.2.0 `osd_memory_target_autotune`): an explicit value of any source wins, else the cgroup
    /// limit * ratio, else the built-in default.
    #[test]
    fn startup_target_follows_autotune_and_ratio() {
        let gib = 1u64 << 30;
        // unset + autotune off: the cgroup is ignored
        assert_eq!(
            startup_target(None, false, 0.8, Some(8 << 30)),
            (TARGET_DEFAULT, "default")
        );
        // unset + autotune on: limit * ratio, floored
        assert_eq!(
            startup_target(None, true, 0.8, Some(gib)),
            (858993459, "cgroup")
        );
        // a different ratio is honoured
        assert_eq!(
            startup_target(None, true, 0.5, Some(gib)),
            (gib / 2, "cgroup")
        );
        // no finite cgroup limit: the default (host-memory autotune is not implemented)
        assert_eq!(
            startup_target(None, true, 0.8, None),
            (TARGET_DEFAULT, "default")
        );
        // an explicit value wins over the cgroup, whatever its source
        for src in ["local", "mon"] {
            assert_eq!(
                startup_target(Some((6 << 30, src)), true, 0.8, Some(gib)),
                (6 << 30, src)
            );
        }
    }

    /// An unset target is no change to note; an explicit one still is.
    #[test]
    fn restart_note_ignores_an_unset_target() {
        let mut noted = 0;
        assert_eq!(restart_note(None, 3 << 30, &mut noted), None);
        assert_eq!(noted, 0);
        assert!(restart_note(Some("4G"), 3 << 30, &mut noted).is_some());
    }

    #[test]
    fn small_target_is_floored_not_hidden() {
        let e = Envelope::derive(100, BASE_DEFAULT, CACHE_MIN_DEFAULT);
        assert_eq!(e.caches, CACHE_MIN_DEFAULT);
        assert_eq!(e.ingress, INGRESS_MIN);
        assert!(e.sum() > e.target);
        assert!(e.pool() >= 90 << 20);
    }
}
