// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! One FIFO callback strand; provider callbacks only publish owned jobs.

use super::{AcceptedCallback, DISPATCH_TOKENS, ImageUpdates, retire_callback};
use std::{
    collections::VecDeque,
    sync::{Arc, Condvar, Mutex},
    thread::{self, JoinHandle},
};

pub(super) struct Job {
    // Accepted records retire before the job releases its watch ownership.
    pub callbacks: Vec<AcceptedCallback>,
    pub updates: Arc<ImageUpdates>,
    pub ack: Option<super::UpdateAck>,
}
impl Job {
    fn run(self) {
        let Self {
            callbacks,
            updates,
            ack,
        } = self;
        DISPATCH_TOKENS.with(|tokens| tokens.borrow_mut().push(updates.token));
        updates.run_callbacks(callbacks);
        if let Some(ack) = ack {
            ack.respond(Some(0));
        }
        // Keep the callback marker through final-Arc retirement: cleanup must
        // not join the strand which is currently retiring this job.
        retire_callback(updates);
    }
}

#[derive(Default)]
struct State {
    jobs: VecDeque<Job>,
    #[cfg(test)]
    running: bool,
    stopping: bool,
}
#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    ready: Condvar,
    #[cfg(test)]
    drained: Condvar,
}

pub(super) struct Executor {
    shared: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}
impl Executor {
    pub fn new() -> Result<Self, i32> {
        let shared = Arc::new(Shared::default());
        let queue = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("rustyrbd-update-callback".into())
            .spawn(move || run(queue))
            .map_err(|error| -error.raw_os_error().unwrap_or(libc::EIO))?;
        Ok(Self {
            shared,
            worker: Mutex::new(Some(worker)),
        })
    }

    pub fn enqueue(&self, job: Job) -> Result<(), Job> {
        let mut state = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.stopping {
            return Err(job);
        }
        state.jobs.push_back(job);
        self.shared.ready.notify_one();
        Ok(())
    }

    pub fn close(&self) -> i32 {
        {
            let mut state = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
            state.stopping = true;
            self.shared.ready.notify_all();
        }
        let worker = self.worker.lock().unwrap_or_else(|p| p.into_inner()).take();
        let Some(worker) = worker else {
            return 0;
        };
        if worker.thread().id() == thread::current().id() {
            // Drop detaches the join handle; stopping still lets this worker
            // exit. Joining the calling strand would deadlock.
            return -libc::EDEADLK;
        }
        let status = if worker.join().is_ok() { 0 } else { -libc::EIO };
        if status != 0 {
            // Internal worker failure cannot leave accepted argument ownership
            // permanently queued. Each record's Drop settles its accounting.
            let abandoned = {
                let mut state = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
                #[cfg(test)]
                {
                    state.running = false;
                }
                std::mem::take(&mut state.jobs)
            };
            drop(abandoned);
            #[cfg(test)]
            self.shared.drained.notify_all();
        }
        status
    }

    #[cfg(test)]
    pub fn flush(&self) {
        let state = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        let (_state, result) = self
            .shared
            .drained
            .wait_timeout_while(state, std::time::Duration::from_secs(5), |state| {
                state.running || !state.jobs.is_empty()
            })
            .unwrap_or_else(|p| p.into_inner());
        if result.timed_out() {
            deadline::testkit::timeout(
                "update callback queue drain",
                std::time::Duration::from_secs(5),
                "test strand",
            );
        }
    }
}
impl Drop for Executor {
    fn drop(&mut self) {
        self.close();
    }
}

fn run(shared: Arc<Shared>) {
    loop {
        let job = {
            let mut state = shared.state.lock().unwrap_or_else(|p| p.into_inner());
            loop {
                if let Some(job) = state.jobs.pop_front() {
                    #[cfg(test)]
                    {
                        state.running = true;
                    }
                    break job;
                }
                if state.stopping {
                    return;
                }
                state = shared.ready.wait(state).unwrap_or_else(|p| p.into_inner());
            }
        };
        job.run();
        #[cfg(test)]
        {
            let mut state = shared.state.lock().unwrap_or_else(|p| p.into_inner());
            state.running = false;
            if state.jobs.is_empty() {
                shared.drained.notify_all();
            }
        }
    }
}
