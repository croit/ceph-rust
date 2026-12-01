// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Test-only waits (feature `testkit`): the one place that turns a missed test deadline into the project's
//! loud timeout line plus a panic, so the FFI test suites do not hand-write that pattern.
//!
//! The line comes from [`timeout_line`](super::timeout_line); the sink is stderr, identical to `diag!` in the
//! client crates (`diag!` writes one line to stderr and drops a failed write, as `eprintln!` does).

use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// Anything a test waits on for one message: an `mpsc::Receiver` or one of the FFI crates' test rings.
pub trait Recv<T> {
    fn recv_timeout(&self, limit: Duration) -> Result<T, RecvTimeoutError>;
}

impl<T> Recv<T> for Receiver<T> {
    fn recv_timeout(&self, limit: Duration) -> Result<T, RecvTimeoutError> {
        Receiver::recv_timeout(self, limit)
    }
}

/// Print the loud timeout line for `what` and panic: a test that missed its deadline fails here.
pub fn timeout(what: &str, limit: Duration, ctx: &str) -> ! {
    eprintln!("{}", super::timeout_line(what, limit, ctx));
    panic!("{what} timed out");
}

/// Receive one message, panicking with [`timeout`] when `limit` passes and on a disconnected channel.
pub fn recv<T, M: Recv<T>>(rx: &M, what: &str, limit: Duration, ctx: &str) -> T {
    match rx.recv_timeout(limit) {
        Ok(value) => value,
        Err(RecvTimeoutError::Timeout) => timeout(what, limit, ctx),
        Err(RecvTimeoutError::Disconnected) => panic!("{what} disconnected"),
    }
}

/// Poll `ready` every millisecond until it holds; panics with [`timeout`] when `limit` passes.
pub fn wait(what: &str, limit: Duration, ctx: &str, mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        if start.elapsed() >= limit {
            timeout(what, limit, ctx);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
