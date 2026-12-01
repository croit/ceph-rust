// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Minimal systemd readiness notification (`sd_notify(3)`) shared by the croit daemons.
//!
//! [`notify`] reads `$NOTIFY_SOCKET` (`@name` is an abstract socket, anything else a path) and sends
//! one datagram; without the variable it is a no-op. [`notify_at`] is the explicit target form, used
//! by tests so they never touch the process environment. Sends are nonblocking: a service manager
//! that stops draining its queue must never stall a daemon, and `false` reports the drop to the
//! caller (which decides whether to retry) instead of latching it.
use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
#[cfg(target_os = "linux")]
use std::os::unix::net::SocketAddr;
use std::os::unix::net::UnixDatagram;
use std::path::Path;

/// Send `msg` as one datagram to `$NOTIFY_SOCKET`.
///
/// Returns `true` when there is nothing to do (`NOTIFY_SOCKET` unset or empty) or the kernel accepted
/// the datagram; `false` when the send failed.
pub fn notify(msg: &str) -> bool {
    match std::env::var_os("NOTIFY_SOCKET").filter(|p| !p.is_empty()) {
        Some(p) => notify_at(&p, msg),
        None => true,
    }
}

/// Send `msg` as one datagram to `socket`: a path, or an abstract socket written `@name`.
///
/// Sends are nonblocking; `false` means the datagram was dropped (full queue, no manager, ...).
pub fn notify_at(socket: &OsStr, msg: &str) -> bool {
    let Ok(s) = UnixDatagram::unbound() else {
        return false;
    };
    if s.set_nonblocking(true).is_err() {
        return false;
    }
    let bytes = socket.as_encoded_bytes();
    match bytes.strip_prefix(b"@") {
        // Abstract sockets exist only on Linux, the one platform with systemd.
        #[cfg(target_os = "linux")]
        Some(name) => SocketAddr::from_abstract_name(name)
            .and_then(|a| s.send_to_addr(msg.as_bytes(), &a))
            .is_ok(),
        #[cfg(not(target_os = "linux"))]
        Some(_) => false,
        None => s.send_to(msg.as_bytes(), Path::new(socket)).is_ok(),
    }
}

/// `READY=1` plus the current status: the start is complete and `systemctl status` shows `status`.
pub fn ready_status(status: &str) -> String {
    format!("READY=1\nSTATUS={status}")
}

/// A status-only update for an already started service.
pub fn status(status: &str) -> String {
    format!("STATUS={status}")
}

/// The shutdown announcement: the manager must not wait for (or accept) `READY=1` any more.
pub fn stopping() -> &'static str {
    "STOPPING=1"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn message_encodings() {
        assert_eq!(ready_status("active"), "READY=1\nSTATUS=active");
        assert_eq!(status("standby-replay"), "STATUS=standby-replay");
        assert_eq!(stopping(), "STOPPING=1");
    }

    /// The READY/STATUS pair reaches a path socket unchanged and in order.
    #[test]
    fn path_socket_receives_ready_and_status() {
        let p = std::env::temp_dir().join(format!("croit-sdnotify-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let r = UnixDatagram::bind(&p).unwrap();
        r.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert!(notify_at(p.as_os_str(), &ready_status("active")));
        assert!(notify_at(p.as_os_str(), &status("standby")));
        let mut b = [0u8; 64];
        let n = r.recv(&mut b).unwrap();
        assert_eq!(&b[..n], b"READY=1\nSTATUS=active");
        let n = r.recv(&mut b).unwrap();
        assert_eq!(&b[..n], b"STATUS=standby");
        drop(r);
        let _ = std::fs::remove_file(&p);
    }

    /// `@name` addresses an abstract socket, as systemd does for `NotifyAccess=main`.
    #[cfg(target_os = "linux")]
    #[test]
    fn abstract_socket_receives_ready() {
        let name = format!("croit-sdnotify-{}", std::process::id());
        let a = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let r = UnixDatagram::bind_addr(&a).unwrap();
        r.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert!(notify_at(
            OsStr::new(&format!("@{name}")),
            &ready_status("active")
        ));
        let mut b = [0u8; 64];
        let n = r.recv(&mut b).unwrap();
        assert_eq!(&b[..n], b"READY=1\nSTATUS=active");
    }

    /// No service manager: `notify` is a successful no-op. The only test touching the environment; it
    /// never sets `NOTIFY_SOCKET`, so it cannot redirect the other tests (which use `notify_at`).
    #[test]
    fn notify_without_notify_socket_is_a_noop() {
        let saved = std::env::var_os("NOTIFY_SOCKET");
        unsafe { std::env::remove_var("NOTIFY_SOCKET") };
        assert!(notify("READY=1"));
        if let Some(value) = saved {
            unsafe { std::env::set_var("NOTIFY_SOCKET", value) };
        }
    }
}
