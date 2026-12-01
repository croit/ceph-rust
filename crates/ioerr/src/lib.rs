// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Socket error classification shared by the daemon, the client libraries and the tools.
//!
//! It lives in its own tiny crate so that none of them links the userspace TCP stack (`net`, MDS-only since
//! adr 0682) just to tell "not now" from "broken".

/// A socket call that hit its read/write timeout: the kernel reports `WouldBlock` (non-blocking socket) or
/// `TimedOut` (`SO_RCVTIMEO`/`SO_SNDTIMEO`); both mean "not now", never a broken connection.
pub fn io_timed_out(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_two_not_now_kinds_count_as_a_timeout() {
        for kind in [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut] {
            assert!(io_timed_out(&std::io::Error::from(kind)), "{kind:?}");
        }
        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::PermissionDenied,
        ] {
            assert!(!io_timed_out(&std::io::Error::from(kind)), "{kind:?}");
        }
    }
}
