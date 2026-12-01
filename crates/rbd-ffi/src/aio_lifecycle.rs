// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Bounded workers for blocking asynchronous image open and close.
//!
//! Open and close are sequences of blocking metadata round trips on the
//! provider's synchronous API. They run on a reused, bounded set of workers
//! instead of one thread per call. Deadlock freedom: a job never runs user
//! code and never waits for another lifecycle job. Open waits only for
//! provider replies; close waits for the image's admitted operations, which
//! provider, serial-write and local-result executors complete. Callbacks and
//! the close callback-prefix fence go through the local-result dispatcher, so
//! a held application callback occupies no lifecycle worker.
//!
//! Workers start on demand, up to the host's available parallelism, and are
//! reused for the life of the process.

use std::{
    collections::VecDeque,
    ffi::c_int,
    sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock},
    thread,
};

type Job = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct State {
    queue: VecDeque<Job>,
    workers: usize,
    idle: usize,
}

struct Pool {
    state: Mutex<State>,
    ready: Condvar,
    limit: usize,
}

static POOL: OnceLock<Arc<Pool>> = OnceLock::new();

impl Pool {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn run(&self) {
        let mut state = self.lock();
        loop {
            if let Some(job) = state.queue.pop_front() {
                drop(state);
                job();
                state = self.lock();
                continue;
            }
            state.idle += 1;
            state = self.ready.wait(state).unwrap_or_else(|p| p.into_inner());
            state.idle -= 1;
        }
    }
}

/// Queue one blocking lifecycle job. A new worker starts only when every
/// existing one is busy or claimed by an earlier queued job. `-EAGAIN` when
/// no worker exists and none can be created.
pub(super) fn submit(job: impl FnOnce() + Send + 'static) -> Result<(), c_int> {
    let pool = POOL.get_or_init(|| {
        Arc::new(Pool {
            state: Mutex::new(State::default()),
            ready: Condvar::new(),
            limit: limit(),
        })
    });
    let mut state = pool.lock();
    if state.queue.len() >= state.idle && state.workers < pool.limit {
        let worker = Arc::clone(pool);
        match thread::Builder::new()
            .name("rustyrbd-aio-lifecycle".into())
            .spawn(move || worker.run())
        {
            Ok(_) => state.workers += 1,
            Err(_) if state.workers == 0 => return Err(-libc::EAGAIN),
            // Existing workers drain the queue.
            Err(_) => {}
        }
    }
    state.queue.push_back(Box::new(job));
    pool.ready.notify_one();
    Ok(())
}

/// Worker bound: blocking open/close parallelism scales with the client
/// host, never with the number of outstanding requests.
pub(super) fn limit() -> usize {
    thread::available_parallelism().map_or(1, |n| n.get())
}
