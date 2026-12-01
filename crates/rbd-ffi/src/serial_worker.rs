// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Bounded worker for the operations our librbd cannot pipeline (adr 0532
//! am. 2).
//!
//! AIO fallback writes and flushes need blocking provider calls. A bounded
//! process-wide pool runs only dependency-ready jobs: a later queued write
//! must never occupy the worker needed to submit its missing predecessor.
//! Image queues are indexed by accepted sequence and flush fence; only each
//! image's earliest write and earliest flush are checked, so a flush waiting
//! for its prefix never holds back later writes. Ready images receive turns
//! in round-robin order. Deadlock freedom: a worker only runs a job whose
//! dependency on other queued jobs is met; what it then waits for (earlier
//! admitted writes, provider replies, recovery) never needs a queued job.
//! The separate finish pool performs short object-map finalization.

use std::{
    collections::{BTreeMap, VecDeque},
    ffi::c_int,
    io,
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

/// One unit of blocking work.
pub(crate) type SerialJob = Box<dyn FnOnce() + Send>;

/// A pool worker's thread body.
type Worker = Box<dyn FnOnce() + Send>;

fn os_thread(name: String, body: Worker) -> io::Result<()> {
    thread::Builder::new().name(name).spawn(body).map(drop)
}

/// Upper bound of the pool: more workers only compete for the same client
/// cores in the paths that are serial by design. Read once: on Linux
/// `available_parallelism` re-reads the cgroup quota files on every call.
fn worker_count() -> usize {
    static COUNT: OnceLock<usize> = OnceLock::new();
    *COUNT.get_or_init(|| {
        thread::available_parallelism()
            .map(|parallelism| parallelism.get().clamp(1, 4))
            .unwrap_or(1)
    })
}

/// Dependency class of an image job. Writes depend on the admission of their
/// predecessor; flushes on the completion of their captured prefix. Neither
/// class waits for the other, so a pending flush never holds back later
/// writes of the same image.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Phase {
    Write,
    Flush,
}

/// Phase, accepted sequence (write) or captured fence (flush), insertion
/// number. The insertion number separates flushes that share one fence.
type Order = (Phase, u64, u64);

struct ReadyJob {
    ready: Box<dyn Fn() -> bool + Send + Sync>,
    run: Mutex<Option<SerialJob>>,
}

#[derive(Default)]
struct Queue {
    runnable: VecDeque<SerialJob>,
    images: BTreeMap<usize, BTreeMap<Order, Arc<ReadyJob>>>,
    next_job: u64,
    last_image: Option<usize>,
    generation: u64,
}

struct Pool {
    queue: Mutex<Queue>,
    ready: Condvar,
    /// Dependent jobs in `Queue::images`, written under the queue lock. Lets
    /// [`wake`] skip the queue lock on the pipelined path, where no
    /// dependent job waits.
    dependent: AtomicUsize,
}

impl Pool {
    /// Start up to `workers` threads through `spawn`. `-EAGAIN` when none
    /// starts: a pool without workers would have to run jobs, and their user
    /// callbacks, on the submitting thread.
    fn start(
        workers: usize,
        spawn: impl Fn(String, Worker) -> io::Result<()>,
    ) -> Result<Arc<Self>, c_int> {
        let pool = Arc::new(Self {
            queue: Mutex::new(Queue::default()),
            ready: Condvar::new(),
            dependent: AtomicUsize::new(0),
        });
        let mut started = 0;
        for index in 0..workers {
            let worker = Arc::clone(&pool);
            if spawn(
                format!("rustyrbd-serial-{index}"),
                Box::new(move || worker.run()),
            )
            .is_ok()
            {
                started += 1;
            }
        }
        if started == 0 {
            return Err(-libc::EAGAIN);
        }
        Ok(pool)
    }

    fn push(self: &Arc<Self>, job: SerialJob) {
        let mut queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
        queue.runnable.push_back(job);
        queue.generation = queue.generation.wrapping_add(1);
        self.ready.notify_one();
    }

    fn push_when(
        self: &Arc<Self>,
        image: usize,
        sequence: u64,
        phase: Phase,
        ready: Box<dyn Fn() -> bool + Send + Sync>,
        job: SerialJob,
    ) {
        let mut queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
        // Reuse the insertion number only after every older job was removed.
        if queue.images.is_empty() {
            queue.next_job = 0;
        }
        let serial = queue.next_job;
        queue.next_job = serial
            .checked_add(1)
            .expect("worker queue sequence overflow");
        queue.images.entry(image).or_default().insert(
            (phase, sequence, serial),
            Arc::new(ReadyJob {
                ready,
                run: Mutex::new(Some(job)),
            }),
        );
        self.dependent.fetch_add(1, Ordering::Release);
        queue.generation = queue.generation.wrapping_add(1);
        self.ready.notify_all();
    }

    /// Callers hold the image state lock that guards the changed eligibility
    /// (see [`wake`]). A worker that evaluated a now-stale predicate did so
    /// under that lock after the job was counted, so a zero count proves the
    /// job was removed since, and that removal advanced the generation.
    fn wake(&self) {
        if self.dependent.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
        queue.generation = queue.generation.wrapping_add(1);
        self.ready.notify_all();
    }

    /// Per image the earliest write and the earliest flush. Later writes
    /// depend on the earliest one's admission, later fences settle no
    /// earlier than the earliest one, so no other job can be ready first.
    fn candidates(queue: &Queue) -> Vec<(usize, Order, Arc<ReadyJob>)> {
        let mut candidates = Vec::new();
        for (&image, jobs) in &queue.images {
            let write = jobs
                .range(..(Phase::Flush, 0, 0))
                .next()
                .map(|(&order, job)| (image, order, Arc::clone(job)));
            let flush = jobs
                .range((Phase::Flush, 0, 0)..)
                .next()
                .map(|(&order, job)| (image, order, Arc::clone(job)));
            candidates.extend(write);
            candidates.extend(flush);
        }
        if let Some(last) = queue.last_image {
            let start = candidates.partition_point(|(image, _, _)| *image <= last);
            candidates.rotate_left(start);
        }
        candidates
    }

    fn run(self: Arc<Self>) {
        loop {
            let job = loop {
                let mut queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(job) = queue.runnable.pop_front() {
                    break job;
                }
                let generation = queue.generation;
                let candidates = Self::candidates(&queue);
                drop(queue);
                // Eligibility takes an image lock. Never hold the queue
                // lock here: image progress wakes this pool under that lock.
                // Eligibility is monotone: a ready job stays ready until run.
                let selected = candidates.into_iter().find(|(_, _, job)| (job.ready)());
                let mut queue = self.queue.lock().unwrap_or_else(|p| p.into_inner());
                if let Some((image, order, candidate)) = selected {
                    let claimed = queue.images.get_mut(&image).and_then(|jobs| {
                        jobs.get(&order)
                            .is_some_and(|job| Arc::ptr_eq(job, &candidate))
                            .then(|| jobs.remove(&order))
                            .flatten()
                    });
                    if let Some(claimed) = claimed {
                        if queue.images.get(&image).is_some_and(BTreeMap::is_empty) {
                            queue.images.remove(&image);
                        }
                        self.dependent.fetch_sub(1, Ordering::Release);
                        queue.last_image = Some(image);
                        queue.generation = queue.generation.wrapping_add(1);
                        self.ready.notify_all();
                        break claimed
                            .run
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .take()
                            .expect("queued job runs once");
                    }
                    // Another worker claimed the candidate.
                    continue;
                }
                if queue.generation != generation {
                    continue;
                }
                // The generation closes the test-to-wait race with image
                // progress and concurrent enqueue, without periodic polling.
                drop(self.ready.wait(queue).unwrap_or_else(|p| p.into_inner()));
            };
            job();
        }
    }
}

static POOL: OnceLock<Arc<Pool>> = OnceLock::new();
static FINISH_POOL: OnceLock<Arc<Pool>> = OnceLock::new();
static INIT: Mutex<()> = Mutex::new(());

fn init(slot: &OnceLock<Arc<Pool>>, workers: usize) -> Result<(), c_int> {
    if slot.get().is_some() {
        return Ok(());
    }
    let _init = INIT.lock().unwrap_or_else(|p| p.into_inner());
    if slot.get().is_none() {
        let _ = slot.set(Pool::start(workers, os_thread)?);
    }
    Ok(())
}

/// Create both pools before an AIO write or flush is accepted. `-EAGAIN`
/// when a pool cannot start a thread: the caller then fails the submission
/// through the local-result dispatcher (adr 0691), so no accepted job's
/// callback ever runs on the submitting thread. Called per AIO write and
/// flush: after the first call this is atomic loads only, no syscall.
pub(crate) fn ensure() -> Result<(), c_int> {
    init(&POOL, worker_count())?;
    init(&FINISH_POOL, worker_count().min(2))
}

/// Queue image work that runs only once `ready` holds. `ready` must be
/// monotone (once true, true until the job runs) and read state guarded by
/// the image lock; every change that can make it true calls [`wake`].
pub(crate) fn submit_when(
    image: usize,
    sequence: u64,
    phase: Phase,
    ready: Box<dyn Fn() -> bool + Send + Sync>,
    job: SerialJob,
) {
    POOL.get()
        .expect("serial_worker::ensure precedes submission")
        .push_when(image, sequence, phase, ready, job);
}

/// Signal image admission/completion progress to dependency-aware workers.
/// Call it while still holding the image lock under which the progress was
/// published; without queued dependent jobs it is one atomic load.
pub(crate) fn wake() {
    if let Some(pool) = POOL.get() {
        pool.wake();
    }
}

/// Run a short map-finalization job. A separate pool keeps it from being
/// starved by serial writes that occupy the main pool while they wait for
/// their pipeline turn (adr 0532 am. 2).
pub(crate) fn submit_finish(job: SerialJob) {
    FINISH_POOL
        .get()
        .expect("serial_worker::ensure precedes submission")
        .push(job);
}

#[cfg(test)]
mod tests {
    use super::*;
    use deadline::testkit::recv;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    };
    use std::time::Duration;

    const WAIT: Duration = Duration::from_secs(5);

    #[test]
    fn pool_without_a_startable_thread_is_refused() {
        let refuse = |_: String, _: Worker| Err(io::Error::other("no threads"));
        assert!(matches!(Pool::start(2, refuse), Err(e) if e == -libc::EAGAIN));
    }

    #[test]
    fn dependent_jobs_leave_a_worker_available_for_their_late_prerequisite() {
        let pool = Pool::start(2, os_thread).unwrap();
        let settled = Arc::new((Mutex::new(false), Condvar::new()));
        let (tx, rx) = mpsc::channel();
        let (seen_tx, seen_rx) = mpsc::channel();
        for sequence in 1..=2 {
            let ready = Arc::clone(&settled);
            let settled = Arc::clone(&settled);
            let tx = tx.clone();
            let seen = seen_tx.clone();
            pool.push_when(
                sequence as usize,
                sequence,
                Phase::Write,
                Box::new(move || {
                    let _ = seen.send(sequence);
                    *ready.0.lock().unwrap()
                }),
                Box::new(move || {
                    let mut done = settled.0.lock().unwrap();
                    while !*done {
                        done = settled.1.wait(done).unwrap();
                    }
                    tx.send(()).unwrap();
                }),
            );
        }
        let mut seen = std::collections::BTreeSet::new();
        while seen.len() != 2 {
            seen.insert(recv(
                &seen_rx,
                "RBD worker eligibility",
                WAIT,
                "dependent queue",
            ));
        }
        // FIFO selection necessarily blocks both workers in the preceding
        // jobs. This prerequisite can execute only if blocked work remains
        // queued instead of occupying an execution slot.
        let signal = Arc::clone(&pool);
        pool.push(Box::new(move || {
            *settled.0.lock().unwrap() = true;
            settled.1.notify_all();
            signal.wake();
            tx.send(()).unwrap();
        }));
        for _ in 0..3 {
            recv(&rx, "RBD worker prerequisite", WAIT, "dependent queue");
        }
    }

    #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
    #[test]
    fn delayed_earlier_submission_is_not_starved_by_later_writes_or_flushes() {
        use crate::image_api::ImageActivity;
        ensure().unwrap();
        let activity = Arc::new(ImageActivity::default());
        let first = activity.reserve_data_submission().unwrap();
        let (tx, rx) = mpsc::channel();
        let count = worker_count();
        // The first submitter was descheduled after reservation. Enough
        // later writes arrive to exhaust every worker in the former FIFO
        // pool, and flushes wait for the same missing predecessor.
        for _ in 0..count {
            let later = activity.reserve_data_submission().unwrap();
            let sequence = later.sequence_for_worker();
            let ready = later.worker_readiness();
            let tx = tx.clone();
            submit_when(
                Arc::as_ptr(&activity) as usize,
                sequence,
                Phase::Write,
                ready,
                Box::new(move || {
                    let permit = later.admit().unwrap();
                    permit.wait_turn();
                    drop(permit);
                    tx.send(()).unwrap();
                }),
            );
        }
        for _ in 0..count {
            let (permit, fence) = activity.reserve_flush().unwrap();
            let ready_activity = Arc::clone(&activity);
            let flush_activity = Arc::clone(&activity);
            let tx = tx.clone();
            submit_when(
                Arc::as_ptr(&activity) as usize,
                fence,
                Phase::Flush,
                Box::new(move || ready_activity.submission_fence_settled(fence)),
                Box::new(move || {
                    flush_activity.wait_submission_fence(fence);
                    drop(permit);
                    tx.send(()).unwrap();
                }),
            );
        }
        let sequence = first.sequence_for_worker();
        let ready = first.worker_readiness();
        submit_when(
            Arc::as_ptr(&activity) as usize,
            sequence,
            Phase::Write,
            ready,
            Box::new(move || {
                let permit = first.admit().unwrap();
                permit.wait_turn();
                drop(permit);
                tx.send(()).unwrap();
            }),
        );
        for _ in 0..(count * 2 + 1) {
            if rx.recv_timeout(std::time::Duration::from_secs(5)).is_err() {
                rustyrados::diag!(
                    "WARNING TIMEOUT RBD worker dependency progress exceeded 5s (delayed first submission)"
                );
                panic!("a queued dependent starved its prerequisite");
            }
        }
    }

    #[test]
    fn ready_images_receive_round_robin_turns() {
        let pool = Pool::start(1, os_thread).unwrap();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_gate = Arc::clone(&gate);
        pool.push(Box::new(move || {
            let mut open = worker_gate.0.lock().unwrap();
            while !*open {
                open = worker_gate.1.wait(open).unwrap();
            }
        }));
        let (tx, rx) = mpsc::channel();
        for sequence in 0..9 {
            let tx = tx.clone();
            pool.push_when(
                1,
                sequence,
                Phase::Write,
                Box::new(|| true),
                Box::new(move || {
                    tx.send(1).unwrap();
                }),
            );
        }
        pool.push_when(
            2,
            0,
            Phase::Write,
            Box::new(|| true),
            Box::new(move || {
                tx.send(2).unwrap();
            }),
        );
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        let mut order = Vec::new();
        for _ in 0..10 {
            order.push(recv(&rx, "RBD worker fairness", WAIT, "two ready images"));
        }
        assert_eq!(&order[..2], &[1, 2]);
    }

    #[test]
    fn pending_flush_does_not_hold_back_a_later_ready_write() {
        let pool = Pool::start(1, os_thread).unwrap();
        let settled = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel();
        let flush_settled = Arc::clone(&settled);
        let flush_tx = tx.clone();
        pool.push_when(
            1,
            1,
            Phase::Flush,
            Box::new(move || flush_settled.load(Ordering::SeqCst) != 0),
            Box::new(move || flush_tx.send("flush").unwrap()),
        );
        pool.push_when(
            1,
            2,
            Phase::Write,
            Box::new(|| true),
            Box::new(move || tx.send("write").unwrap()),
        );
        assert_eq!(
            recv(&rx, "RBD later write", WAIT, "pending flush fence"),
            "write"
        );
        settled.store(1, Ordering::SeqCst);
        pool.wake();
        assert_eq!(
            recv(&rx, "RBD settled flush", WAIT, "pending flush fence"),
            "flush"
        );
    }

    #[test]
    fn repeated_flushes_with_the_same_fence_all_run_once() {
        let pool = Pool::start(2, os_thread).unwrap();
        let (tx, rx) = mpsc::channel();
        for index in 0..9 {
            let tx = tx.clone();
            pool.push_when(
                1,
                7,
                Phase::Flush,
                Box::new(|| true),
                Box::new(move || {
                    tx.send(index).unwrap();
                }),
            );
        }
        drop(tx);
        let mut received = std::collections::BTreeSet::new();
        for _ in 0..9 {
            assert!(
                received.insert(recv(&rx, "RBD duplicate flush fence", WAIT, "shared fence")),
                "duplicate flush execution"
            );
        }
        assert_eq!(received.len(), 9);
    }

    #[test]
    fn every_job_runs_and_concurrency_stays_within_the_worker_count() {
        let pool = Pool::start(3, os_thread).unwrap();
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (done_tx, done) = mpsc::channel();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        for _ in 0..9 {
            let running = Arc::clone(&running);
            let peak = Arc::clone(&peak);
            let done_tx = done_tx.clone();
            let gate = Arc::clone(&gate);
            pool.clone().push(Box::new(move || {
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                // Hold the worker until the test opens the gate, so the pool
                // is saturated and the bound is observable.
                let (lock, changed) = &*gate;
                let mut open = lock.lock().unwrap_or_else(|poison| poison.into_inner());
                while !*open {
                    open = changed
                        .wait(open)
                        .unwrap_or_else(|poison| poison.into_inner());
                }
                drop(open);
                running.fetch_sub(1, Ordering::SeqCst);
                done_tx.send(()).unwrap();
            }));
        }
        drop(done_tx);
        // Wait until the pool is saturated at its bound.
        let mut spun = 0;
        while peak.load(Ordering::SeqCst) < 3 {
            std::thread::yield_now();
            spun += 1;
            assert!(spun < 10_000_000, "pool did not reach its worker count");
        }
        {
            let (lock, changed) = &*gate;
            *lock.lock().unwrap_or_else(|poison| poison.into_inner()) = true;
            changed.notify_all();
        }
        for _ in 0..9 {
            recv(&done, "RBD serial job", WAIT, "serial job did not finish");
        }
        assert_eq!(peak.load(Ordering::SeqCst), 3);
        assert_eq!(running.load(Ordering::SeqCst), 0);
    }
}
