// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Volatile-write-cache policy of the kernel tier (adr 0008, adr 0169).
//!
//! A write may be acknowledged only once it is on stable media. A device without power-loss protection needs one
//! durability action per write: direct mode sets `RWF_DSYNC`, which the kernel turns into FUA or a post-write flush
//! **only while the queue's `write_cache` says "write back"**. A queue the kernel treats as write-through sends
//! neither, so an acknowledged write could sit in the drive's volatile cache.
//!
//! Whether the drive has such a cache is known from Identify (attested). Without Identify access (unprivileged
//! process, older kernel) the sysfs attribute is the only source, and it is a kernel setting, not a device fact: a
//! drive with a volatile cache may be configured write-through there. The store's lab-only `--allow-vwc` override
//! records `plp = false` and relies on that per-write DSYNC/FUA; it cannot help when the kernel suppresses both, so
//! that state is refused instead of silently weakening the ack contract.

use std::path::Path;

/// The kernel's view of the queue's write cache (`queue/write_cache` of the block device).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelCache {
    /// `write back`: the kernel flushes / sends FUA for a durable write.
    WriteBack,
    /// `write through`: the kernel believes the drive writes through, so it sends no flush and no FUA.
    WriteThrough,
    /// Attribute unreadable: treated as write-back (a durable write still carries DSYNC; fail closed).
    Unknown,
}

/// Read the kernel's write-cache setting of the sysfs block directory `sys`.
pub fn kernel_cache(sys: &Path) -> KernelCache {
    match std::fs::read_to_string(sys.join("queue/write_cache")) {
        Ok(v) if v.trim() == "write through" => KernelCache::WriteThrough,
        Ok(_) => KernelCache::WriteBack,
        Err(_) => KernelCache::Unknown,
    }
}

/// Refuse a cache state whose durability the kernel cannot honour for direct-mode writes.
///
/// `vwc` = the device has a volatile write cache (Identify, or the sysfs fallback's fail-closed reading),
/// `attested` = that state comes from Identify rather than from the sysfs attribute. Accepted states: an attested
/// cache state (PLP needs none, a volatile cache is flushed per write), or an unattested state the kernel treats as
/// write-back (DSYNC reaches the media). An unattested write-through queue is refused: the drive may have a volatile
/// cache the kernel was told about wrongly, and it would send neither flush nor FUA.
pub fn direct_cache_ok(vwc: bool, attested: bool, sys: &Path) -> Result<(), String> {
    let attr = sys.join("queue/write_cache");
    if kernel_cache(sys) != KernelCache::WriteThrough {
        return Ok(());
    }
    if attested {
        if vwc {
            return Err(format!(
                "{}: volatile write cache (Identify VWC) but the kernel treats it as write-through, so it sends no \
                 flush or FUA and writes would be acked before they are durable. Fix: echo 'write back' > {}",
                sys.display(),
                attr.display()
            ));
        }
        // attested non-volatile (PLP): completion is durable whatever the queue setting says
        return Ok(());
    }
    Err(format!(
        "{}: the kernel treats the queue as write-through (no flush, no FUA for a durable write) and this process \
         cannot read the drive's volatile-cache state (NVMe Identify refused), so the drive may ack writes from a \
         volatile cache. The allow-volatile override does not help here: the kernel would not make the write durable. \
         Fix: echo 'write back' > {} (or give the OSD CAP_SYS_ADMIN for Identify)",
        sys.display(),
        attr.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sysfs block directory fixture (`sys/queue/write_cache`), removed on drop.
    struct Sys(std::path::PathBuf);

    impl Sys {
        fn new(tag: &str, write_cache: Option<&str>) -> Sys {
            let d = std::env::temp_dir().join(format!(
                "nvme-cache-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(d.join("queue")).unwrap();
            if let Some(v) = write_cache {
                std::fs::write(d.join("queue/write_cache"), v).unwrap();
            }
            Sys(d)
        }
    }

    impl Drop for Sys {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Attested non-volatile cache (PLP): the write is durable at completion, the queue setting does not matter.
    #[test]
    fn attested_plp_is_accepted_for_any_queue_setting() {
        for wc in ["write back\n", "write through\n", "read only\n"] {
            let sys = Sys::new("plp", Some(wc));
            assert!(
                direct_cache_ok(false, true, &sys.0).is_ok(),
                "PLP with queue {wc:?}"
            );
        }
        // a missing attribute counts as write-back
        let sys = Sys::new("plp-none", None);
        assert!(direct_cache_ok(false, true, &sys.0).is_ok());
    }

    /// Attested volatile cache behind a write-back queue: DSYNC becomes FUA / a flush, so writes are durable.
    #[test]
    fn attested_volatile_write_back_is_accepted() {
        let sys = Sys::new("vwc-wb", Some("write back\n"));
        assert!(direct_cache_ok(true, true, &sys.0).is_ok());
    }

    /// Attested volatile cache on a write-through queue: the kernel sends no flush and no FUA.
    #[test]
    fn attested_volatile_write_through_is_refused() {
        let sys = Sys::new("vwc-wt", Some("write through\n"));
        let e = direct_cache_ok(true, true, &sys.0).unwrap_err();
        assert!(e.contains("write back"), "{e}");
    }

    /// The sysfs fallback cannot attest the drive's cache: a write-through queue is refused (the drive may have a
    /// volatile cache, and the kernel would send no flush / FUA for a durable write).
    #[test]
    fn unattested_write_through_is_refused() {
        let sys = Sys::new("unattested-wt", Some("write through\n"));
        let e = direct_cache_ok(false, false, &sys.0).unwrap_err();
        assert!(e.contains("Identify") && e.contains("write back"), "{e}");
        // the fail-closed reading of an unreadable attribute is volatile, but the queue is unknown: same refusal
        // applies to a volatile state the queue cannot honour
        let sys = Sys::new("unattested-vwc-wt", Some("write through\n"));
        assert!(direct_cache_ok(true, false, &sys.0).is_err());
    }

    /// Unattested write-back: the sysfs fallback reads the drive as volatile and DSYNC is honoured, so the lab-only
    /// allow-volatile override (per-write FUA / DSYNC) keeps its durability.
    #[test]
    fn unattested_write_back_is_accepted() {
        let sys = Sys::new("unattested-wb", Some("write back\n"));
        assert!(direct_cache_ok(true, false, &sys.0).is_ok());
        // an unreadable attribute is read as volatile (fail closed) and the queue is not write-through
        let sys = Sys::new("unattested-none", None);
        assert!(direct_cache_ok(true, false, &sys.0).is_ok());
    }
}
