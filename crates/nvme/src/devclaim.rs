// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The one exclusive admission of a namespace block node, shared by both paths that open one for the store: the
//! kernel-tier open ([`crate::kdev::KernelCtrl::open`]) and the rebind admission of [`crate::pcibind`].
//!
//! `O_EXCL` is the kernel's own claim (adr 0169): it fails while the node is mounted, a partition, holder or swap uses it,
//! or another process holds it exclusively. It does not see the advisory claims an OSD takes. This module takes and probes
//! exactly those, on the caller's already opened node:
//! - `flock(LOCK_EX)`, held until the descriptor is closed: the lock a kernel-tier croit-flashstore-osd holds for its whole
//!   life, and the lock udev takes (`LOCK_SH`) while it processes an event of the disk.
//! - an OFD record-lock probe: the `fcntl` write lock a classic OSD puts on a raw device.
//!
//! Before 2026-11-15 only the rebind path took the flock, so a kernel-tier OSD held none: `nvme-rebind`'s flock step found
//! nothing, and a classic OSD's record lock went unnoticed by the kernel-tier open (adr 0169 am. 12).
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::Path;
use std::time::Duration;

/// How long a `LOCK_EX` waits for a transient holder. udev takes `LOCK_SH` on a whole disk while it processes an event of
/// it (systemd's block-device locking protocol: a writer takes `LOCK_EX`, blocking), so a freshly written or attached disk
/// is briefly locked; an owner's lock is held for its whole life.
pub(crate) const FLOCK_WAIT: Duration = Duration::from_secs(10);

/// Delay between two `LOCK_EX` attempts while a transient holder has the lock.
const RETRY: Duration = Duration::from_millis(50);

/// Take the flock on the opened node (kept until its descriptor is closed) and refuse while a foreign record lock is on
/// it. Every refusal says "in use" so the callers' exit-code mapping (refused, 3) stays the same for all claims; `wait`
/// bounds the wait for a transient `LOCK_SH` holder and is reported as a `WARNING TIMEOUT` line when it expires.
pub(crate) fn admit(fd: BorrowedFd<'_>, node: &Path, wait: Duration) -> Result<(), String> {
    let start = std::time::Instant::now();
    loop {
        // SAFETY: fd is an open descriptor; flock(2) reads nothing beyond it.
        if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            break;
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EWOULDBLOCK) {
            return Err(format!("{}: flock: {e}", node.display()));
        }
        if start.elapsed() >= wait {
            eprintln!(
                "{}",
                deadline::timeout_line(
                    &format!("flock {}", node.display()),
                    wait,
                    "another process keeps the block-device lock"
                )
            );
            return Err(format!(
                "{}: in use: locked (flock) by another process (a running OSD?): stop it first",
                node.display()
            ));
        }
        std::thread::sleep(RETRY);
    }
    // SAFETY: flock is plain old data; all-zero is a valid value.
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = libc::F_WRLCK as libc::c_short;
    fl.l_whence = libc::SEEK_SET as libc::c_short;
    // SAFETY: fd is an open descriptor; fl is a valid flock record the kernel fills in.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_OFD_GETLK, &mut fl) } != 0 {
        return Err(format!(
            "{}: record-lock probe: {}",
            node.display(),
            std::io::Error::last_os_error()
        ));
    }
    if fl.l_type != libc::F_UNLCK as libc::c_short {
        return Err(format!(
            "{}: in use: holds a record lock of another process{} (a running OSD?): stop it first",
            node.display(),
            if fl.l_pid > 0 {
                format!(" (pid {})", fl.l_pid)
            } else {
                String::new()
            }
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{FLOCK_WAIT, admit};
    use std::fs::{File, OpenOptions};
    use std::os::fd::{AsFd, AsRawFd};
    use std::path::PathBuf;
    use std::time::Duration;

    /// A regular file stands in for the node: `flock` and OFD record locks are inode semantics, not device semantics. The
    /// admission accepts a free node and keeps the flock on that descriptor.
    fn node(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("devclaim-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("node");
        std::fs::write(&p, [0u8; 4096]).unwrap();
        p
    }

    fn open(p: &PathBuf) -> File {
        OpenOptions::new().read(true).write(true).open(p).unwrap()
    }

    /// The admission accepts a free node and keeps the flock on that descriptor, and the flock goes with the last
    /// descriptor of that open file description: `drop(mine)` releases it and the second opener is admitted. That
    /// expected release is what the fork-vs-release test lock guards for the whole scope: a sibling test's forked
    /// child (pcilock's holder child, alive until reaped) copies every open descriptor of this process at its
    /// `fork`, so a child forked while `mine` is open holds the flock past `drop(mine)` — the re-admit's 1 ms wait
    /// cannot outlive it — and the test failed as a parallel-run flake, passing alone.
    #[test]
    fn a_free_node_is_admitted_and_keeps_its_flock() {
        let _g = crate::testlock::guard(); // no forked sibling may hold a copy of the description
        let p = node("free");
        let mine = open(&p);
        admit(mine.as_fd(), &p, FLOCK_WAIT).unwrap();
        // the flock belongs to this descriptor: a second opener (another OSD, another tool) is refused
        let other = open(&p);
        let e = admit(other.as_fd(), &p, Duration::from_millis(1)).unwrap_err();
        assert!(e.contains("in use") && e.contains("locked (flock)"), "{e}");
        drop(mine);
        admit(other.as_fd(), &p, Duration::from_millis(1)).unwrap();
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    /// A classic OSD's record lock on a raw device: an OFD lock of another open file description is reported (a POSIX lock
    /// conflicts with it the same way), and `drop(holder)` releases it. An OFD lock lives on the open file description
    /// exactly like the flock, so the fork-vs-release test lock guards this release too: a sibling test's forked child
    /// (pcilock's holder child) copying `holder`'s descriptor at its `fork` would keep the record lock past
    /// `drop(holder)` and the re-admit would report it as foreign.
    #[test]
    fn a_foreign_record_lock_is_refused() {
        let _g = crate::testlock::guard(); // no forked sibling may hold a copy of the description
        let p = node("record");
        let mine = open(&p);
        admit(mine.as_fd(), &p, FLOCK_WAIT).unwrap();
        let holder = open(&p);
        // SAFETY: flock is plain old data; all-zero is a valid value.
        let mut fl: libc::flock = unsafe { std::mem::zeroed() };
        fl.l_type = libc::F_WRLCK as libc::c_short;
        fl.l_whence = libc::SEEK_SET as libc::c_short;
        // SAFETY: holder owns an open descriptor; fl is a valid lock request.
        assert_eq!(
            unsafe { libc::fcntl(holder.as_raw_fd(), libc::F_OFD_SETLK, &fl) },
            0
        );
        let e = admit(mine.as_fd(), &p, Duration::from_millis(1)).unwrap_err();
        assert!(e.contains("in use") && e.contains("record lock"), "{e}");
        drop(holder);
        admit(mine.as_fd(), &p, Duration::from_millis(1)).unwrap();
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    /// A transient `LOCK_SH` holder (udev processing an event) runs out the wait and is reported loudly, never silently
    /// accepted.
    #[test]
    fn a_shared_lock_times_out_with_the_timeout_line() {
        let p = node("shared");
        let holder = open(&p);
        // SAFETY: holder owns an open descriptor.
        assert_eq!(
            unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) },
            0
        );
        let mine = open(&p);
        let e = admit(mine.as_fd(), &p, Duration::from_millis(10)).unwrap_err();
        assert!(e.contains("in use") && e.contains("locked (flock)"), "{e}");
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }
}
