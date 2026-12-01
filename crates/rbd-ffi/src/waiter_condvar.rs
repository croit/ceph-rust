// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Condition variable whose notifications cost no syscall without a waiter.
//!
//! `std::sync::Condvar::notify_all` always enters the kernel (a futex wake),
//! even when nobody waits. The per-image activity condvar is notified on every
//! admitted and settled write, while a waiter exists only around close,
//! recovery and ordering stalls, so the steady-state write path paid about
//! one futex syscall per operation on the submitting thread.

use std::sync::{
    Condvar, LockResult, MutexGuard,
    atomic::{AtomicUsize, Ordering},
};

/// A [`Condvar`] that counts its waiters.
///
/// Contract: a notifier changes the predicate under the mutex the waiters use
/// and calls [`Self::notify_all`] afterwards, with or without the mutex still
/// held. A waiter registers before it releases that mutex inside the wait, so
/// either the notifier sees the registration and wakes it, or the waiter takes
/// the mutex after the change and sees the predicate true: no wake is lost.
#[derive(Debug, Default)]
pub(crate) struct WaiterCondvar {
    inner: Condvar,
    waiters: AtomicUsize,
}

impl WaiterCondvar {
    pub(crate) fn wait<'a, T>(&self, guard: MutexGuard<'a, T>) -> LockResult<MutexGuard<'a, T>> {
        self.waiters.fetch_add(1, Ordering::SeqCst);
        let result = self.inner.wait(guard);
        self.waiters.fetch_sub(1, Ordering::SeqCst);
        result
    }

    #[cfg(all(test, feature = "experimental-write"))]
    pub(crate) fn wait_timeout_while<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        timeout: std::time::Duration,
        condition: impl FnMut(&mut T) -> bool,
    ) -> LockResult<(MutexGuard<'a, T>, std::sync::WaitTimeoutResult)> {
        self.waiters.fetch_add(1, Ordering::SeqCst);
        let result = self.inner.wait_timeout_while(guard, timeout, condition);
        self.waiters.fetch_sub(1, Ordering::SeqCst);
        result
    }

    pub(crate) fn notify_all(&self) {
        if self.waiters.load(Ordering::SeqCst) != 0 {
            self.inner.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn notify_without_waiter_is_a_no_op_and_waiter_is_woken() {
        let state = Arc::new((Mutex::new(false), WaiterCondvar::default()));
        state.1.notify_all();
        let waiter = {
            let state = Arc::clone(&state);
            std::thread::spawn(move || {
                let mut guard = state.0.lock().unwrap();
                while !*guard {
                    guard = state.1.wait(guard).unwrap();
                }
            })
        };
        loop {
            if state.1.waiters.load(Ordering::SeqCst) == 1 {
                break;
            }
            std::thread::yield_now();
        }
        *state.0.lock().unwrap() = true;
        state.1.notify_all();
        waiter.join().unwrap();
        assert_eq!(state.1.waiters.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn no_wake_is_lost_under_race() {
        for _ in 0..2000 {
            let state = Arc::new((Mutex::new(false), WaiterCondvar::default()));
            let waiter = {
                let state = Arc::clone(&state);
                std::thread::spawn(move || {
                    let mut guard = state.0.lock().unwrap();
                    while !*guard {
                        guard = state.1.wait(guard).unwrap();
                    }
                })
            };
            *state.0.lock().unwrap() = true;
            state.1.notify_all();
            waiter.join().unwrap();
        }
    }
}
