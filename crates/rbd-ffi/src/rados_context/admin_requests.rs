// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Owner-side administrative execution. Acceptance and final completion have
//! distinct lifetimes; neither callback storage nor a C image pointer escapes.

use super::header_watch::HeaderUpdateAck;
use rustyrados::diag;
use rustyrbd::AsyncRequestId;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Condvar, Mutex, Weak},
    time::{Duration, Instant},
};

pub(crate) type Execution = Box<dyn FnOnce(AdminProgress) -> i32 + Send>;

/// Progress belongs to the accepted full request identity and service lifetime.
/// Legacy synchronous requests deliberately have no progress transport.
pub(crate) struct AdminProgress {
    service: Weak<AdminService>,
    id: AsyncRequestId,
}
impl AdminProgress {
    pub(crate) fn update(&self, offset: u64, total: u64) {
        if !self.id.is_zero()
            && let Some(service) = self.service.upgrade()
        {
            service.queue_progress(self.id, offset, total);
        }
    }
}
/// Preparation must not wait for writer admission or provider completion.
pub(crate) trait AdminExecutor: Send + Sync {
    fn prepare(&self, payload: &[u8]) -> Result<Execution, i32>;
}

type Notify = Box<dyn Fn(&[u8]) -> i32 + Send + Sync>;
/// Owner acceptance response: `Some(0)` accepted, `Some(negative)` rejected,
/// `None` an empty acknowledgement.
pub(crate) type Accept = Box<dyn FnOnce(Option<i32>) + Send>;

pub(crate) trait ProgressTransport: Send + Sync {
    /// Submit asynchronously without waiting for notification ACKs.
    fn send(&self, payload: &[u8]);
    /// Drain actual accepted provider work before its contexts are destroyed.
    fn close(&self) -> i32;
}
type Registered = Arc<dyn Fn() -> bool + Send + Sync>;
struct Job {
    id: AsyncRequestId,
    execute: Execution,
    legacy_accept: Option<Accept>,
}
#[derive(Clone, Copy)]
enum Record {
    Pending,
    Complete { result: i32, at: Instant },
}
#[derive(Default)]
struct State {
    closing: bool,
    lanes: HashMap<u32, VecDeque<Job>>,
    records: HashMap<AsyncRequestId, Record>,
    progress: HashMap<AsyncRequestId, (u64, u64)>,
    progress_inflight: Option<AsyncRequestId>,
    progress_running: bool,
}
/// Lanes exist only while they have accepted work. Close seals admission and
/// drains all lanes before the image's watch/provider resources are destroyed.
pub(crate) struct AdminService {
    state: Mutex<State>,
    drained: Condvar,
    executor: Arc<dyn AdminExecutor>,
    notify: Notify,
    registered: Registered,
    progress_notify: Arc<dyn ProgressTransport>,
}
impl std::fmt::Debug for AdminService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        f.debug_struct("AdminService")
            .field("closing", &state.closing)
            .field("lanes", &state.lanes.len())
            .finish_non_exhaustive()
    }
}
impl AdminService {
    pub(crate) fn new(
        executor: Arc<dyn AdminExecutor>,
        notify: Notify,
        registered: Registered,
        progress_notify: Arc<dyn ProgressTransport>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
            drained: Condvar::new(),
            executor,
            notify,
            registered,
            progress_notify,
        })
    }

    pub(super) fn submit(
        self: &Arc<Self>,
        opcode: u32,
        id: AsyncRequestId,
        payload: &[u8],
        ack: HeaderUpdateAck,
    ) {
        self.submit_with(
            opcode,
            id,
            payload,
            Box::new(move |response| ack.respond_direct(response)),
        );
    }

    /// [`Self::submit`] over an explicit acceptance responder, so the
    /// acceptance/duplicate/completion protocol is testable without a watch.
    pub(crate) fn submit_with(
        self: &Arc<Self>,
        opcode: u32,
        id: AsyncRequestId,
        payload: &[u8],
        accept: Accept,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closing {
            drop(state);
            accept(Some(-crate::ERESTART));
            return;
        }
        if !id.is_zero()
            && let Some(record) = state.records.get(&id)
        {
            let result = match record {
                Record::Pending => 0,
                Record::Complete { result, .. } => *result,
            };
            drop(state);
            accept(Some(result));
            return;
        }
        let execute = match self.executor.prepare(payload) {
            Ok(execute) => execute,
            Err(status) => {
                drop(state);
                accept(Some(status));
                return;
            }
        };
        let mut acceptance = Some(accept);
        let legacy_accept = if id.is_zero() {
            acceptance.take()
        } else {
            None
        };
        if !id.is_zero() {
            state.records.insert(id, Record::Pending);
        }
        let start = !state.lanes.contains_key(&opcode);
        state.lanes.entry(opcode).or_default().push_back(Job {
            id,
            execute,
            legacy_accept,
        });
        if start {
            let service = Arc::clone(self);
            if let Err(error) = std::thread::Builder::new()
                .name("rbd-admin".into())
                .spawn(move || service.run(opcode))
            {
                let jobs = state.lanes.remove(&opcode).expect("new lane");
                state.records.remove(&id);
                drop(state);
                diag!("WARNING RBD administrative worker creation failed: {error}");
                for job in jobs {
                    if let Some(accept) = job.legacy_accept {
                        accept(Some(-libc::EAGAIN));
                    }
                }
                if let Some(accept) = acceptance {
                    accept(Some(-libc::EAGAIN));
                }
                return;
            }
        }
        drop(state);
        if let Some(accept) = acceptance {
            accept(Some(0));
        }
    }

    fn run(self: &Arc<Self>, opcode: u32) {
        loop {
            let (job, closing) = {
                let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
                let closing = state.closing;
                match state.lanes.get_mut(&opcode).and_then(VecDeque::pop_front) {
                    Some(job) => (job, closing),
                    None => {
                        state.lanes.remove(&opcode);
                        self.drained.notify_all();
                        return;
                    }
                }
            };
            let result = if closing {
                -crate::ERESTART
            } else {
                (job.execute)(AdminProgress {
                    service: Arc::downgrade(self),
                    id: job.id,
                })
            };
            self.drain_progress_submissions(job.id);
            if let Some(accept) = job.legacy_accept {
                accept(Some(result));
                continue;
            }
            let payload = rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Complete {
                id: job.id,
                result,
            })
            .expect("fixed-size completion encoding");
            loop {
                let closing = self.state.lock().unwrap_or_else(|p| p.into_inner()).closing;
                if closing || !(self.registered)() {
                    break;
                }
                if (self.notify)(&payload) != -libc::ETIMEDOUT {
                    break;
                }
                // The pinned protocol retries only aggregate notify timeout,
                // and only while this watch is still registered.
            }
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let now = Instant::now();
            state.records.retain(|_, record| match record {
                Record::Pending => true,
                Record::Complete { at, .. } => now.duration_since(*at) < Duration::from_secs(600),
            });
            state
                .records
                .insert(job.id, Record::Complete { result, at: now });
        }
    }

    fn queue_progress(self: &Arc<Self>, id: AsyncRequestId, offset: u64, total: u64) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closing {
            return;
        }
        // Keep the first pending value per FULL request ID. Later values
        // before this task runs are discarded, matching the pinned finisher.
        // Actual provider transport is asynchronous and runs without the
        // service state mutex or an image writer mutex.
        state.progress.entry(id).or_insert((offset, total));
        if state.progress_running {
            return;
        }
        state.progress_running = true;
        let service = Arc::clone(self);
        if let Err(error) = std::thread::Builder::new()
            .name("rbd-admin-progress".into())
            .spawn(move || service.send_progress())
        {
            state.progress_running = false;
            state.progress.clear();
            self.drained.notify_all();
            diag!("WARNING RBD administrative progress worker creation failed: {error}");
        }
    }

    fn send_progress(&self) {
        loop {
            let next = {
                let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
                if state.closing {
                    state.progress.clear();
                }
                let next = state
                    .progress
                    .iter()
                    .next()
                    .map(|(id, value)| (*id, *value));
                if let Some((id, _)) = next {
                    state.progress.remove(&id);
                    state.progress_inflight = Some(id);
                } else {
                    state.progress_running = false;
                    self.drained.notify_all();
                }
                next
            };
            let Some((id, (offset, total))) = next else {
                return;
            };
            if (self.registered)() {
                let payload = rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Progress {
                    id,
                    offset,
                    total,
                })
                .expect("fixed-size progress encoding");
                // Progress is best effort; only final completion retries a
                // notify timeout. The owner's progress callback always succeeds.
                self.progress_notify.send(&payload);
            }
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.progress_inflight = None;
            self.drained.notify_all();
        }
    }

    // Wait only for already queued task submissions, never provider ACKs.
    fn drain_progress_submissions(&self, id: AsyncRequestId) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        while state.progress.contains_key(&id) || state.progress_inflight == Some(id) {
            state = self.drained.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }

    #[cfg(test)]
    pub(crate) fn wait_idle_for_test(&self) {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let (state, deadline) = self
            .drained
            .wait_timeout_while(state, Duration::from_secs(5), |state| {
                !state.lanes.is_empty() || state.progress_running
            })
            .unwrap_or_else(|p| p.into_inner());
        if deadline.timed_out() && (!state.lanes.is_empty() || state.progress_running) {
            deadline::testkit::timeout(
                "RBD admin test drain",
                Duration::from_secs(5),
                "worker lanes",
            );
        }
    }

    pub(crate) fn seal(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.closing = true;
        state.progress.clear();
        self.drained.notify_all();
    }

    pub(crate) fn close(&self) {
        self.seal();
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        while !state.lanes.is_empty() || state.progress_running {
            state = self.drained.wait(state).unwrap_or_else(|p| p.into_inner());
        }
        drop(state);
        let status = self.progress_notify.close();
        if status != 0 {
            diag!("WARNING RBD administrative progress drain failed ({status})");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{self, Receiver, TryRecvError};

    struct NoExecution;
    impl AdminExecutor for NoExecution {
        fn prepare(&self, _: &[u8]) -> Result<Execution, i32> {
            Err(-libc::EOPNOTSUPP)
        }
    }
    type Submit = Box<dyn Fn(&[u8]) + Send + Sync>;
    struct Transport {
        submit: Submit,
        drain: Box<dyn Fn() -> i32 + Send + Sync>,
    }
    impl ProgressTransport for Transport {
        fn send(&self, payload: &[u8]) {
            (self.submit)(payload);
        }
        fn close(&self) -> i32 {
            (self.drain)()
        }
    }
    fn service(
        submit: impl Fn(&[u8]) + Send + Sync + 'static,
        drain: impl Fn() -> i32 + Send + Sync + 'static,
        complete: Notify,
        registered: bool,
    ) -> Arc<AdminService> {
        AdminService::new(
            Arc::new(NoExecution),
            complete,
            Arc::new(move || registered),
            Arc::new(Transport {
                submit: Box::new(submit),
                drain: Box::new(drain),
            }),
        )
    }
    fn receive<T>(receiver: &Receiver<T>, operation: &str) -> T {
        deadline::testkit::recv(
            receiver,
            operation,
            Duration::from_secs(5),
            "transport fence",
        )
    }
    fn id(cookie: u64) -> AsyncRequestId {
        AsyncRequestId {
            client: rustyrbd::LockClientId {
                instance: 7,
                watch_cookie: cookie,
            },
            sequence: 1,
        }
    }

    /// Real forwarded storage operations, decoded from their wire request and
    /// recorded in execution order.
    fn operation_name(operation: &rustyrbd::AdminOperation<'_>) -> &'static str {
        match operation {
            rustyrbd::AdminOperation::Resize { .. } => "resize",
            rustyrbd::AdminOperation::Flatten => "flatten",
            rustyrbd::AdminOperation::SnapshotCreate { .. } => "snapshot_create",
            rustyrbd::AdminOperation::SnapshotRemove { .. } => "snapshot_remove",
            rustyrbd::AdminOperation::RebuildObjectMap => "rebuild_object_map",
            _ => "other",
        }
    }
    struct RecordingExecutor {
        runs: Arc<Mutex<Vec<&'static str>>>,
        status: i32,
        /// Holds the first execution until the test releases it.
        gate: Option<Mutex<Option<Receiver<()>>>>,
    }
    impl AdminExecutor for RecordingExecutor {
        fn prepare(&self, payload: &[u8]) -> Result<Execution, i32> {
            let rustyrbd::AdminNotify::Request { operation, .. } =
                rustyrbd::decode_admin_notify(payload).map_err(|_| -libc::EINVAL)?
            else {
                return Err(-libc::EINVAL);
            };
            let name = operation_name(&operation);
            let runs = Arc::clone(&self.runs);
            let status = self.status;
            let gate = self
                .gate
                .as_ref()
                .map(|gate| Mutex::new(gate.lock().unwrap_or_else(|p| p.into_inner()).take()));
            Ok(Box::new(move |_| {
                runs.lock().unwrap_or_else(|p| p.into_inner()).push(name);
                if let Some(gate) = &gate
                    && let Some(receiver) = gate.lock().unwrap_or_else(|p| p.into_inner()).take()
                {
                    receive(&receiver, "executor gate");
                }
                status
            }))
        }
    }
    fn resize_request(id: AsyncRequestId, size: u64) -> Vec<u8> {
        rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Request {
            id,
            operation: rustyrbd::AdminOperation::Resize {
                size,
                allow_shrink: true,
            },
        })
        .unwrap()
    }
    fn accept(response: Arc<Mutex<Vec<Option<i32>>>>) -> Accept {
        Box::new(move |value| {
            response
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(value)
        })
    }

    #[test]
    fn owner_duplicate_full_identity_never_reexecutes() {
        let runs = Arc::new(Mutex::new(Vec::new()));
        let (gate_tx, gate_rx) = mpsc::channel();
        let responses = Arc::new(Mutex::new(Vec::new()));
        let service = AdminService::new(
            Arc::new(RecordingExecutor {
                runs: Arc::clone(&runs),
                status: 0,
                gate: Some(Mutex::new(Some(gate_rx))),
            }),
            Box::new(|_| 0),
            Arc::new(|| true),
            Arc::new(Transport {
                submit: Box::new(|_| {}),
                drain: Box::new(|| 0),
            }),
        );
        let first = id(10);
        service.submit_with(
            7,
            first,
            &resize_request(first, 1 << 20),
            accept(Arc::clone(&responses)),
        );
        // A pending duplicate acknowledges acceptance without executing again.
        service.submit_with(
            7,
            first,
            &resize_request(first, 2 << 20),
            accept(Arc::clone(&responses)),
        );
        gate_tx.send(()).unwrap();
        service.wait_idle_for_test();
        // A completed duplicate returns the cached result in the ACK, even with
        // a different payload, and still does not execute.
        service.submit_with(
            7,
            first,
            &resize_request(first, 3 << 20),
            accept(Arc::clone(&responses)),
        );
        service.wait_idle_for_test();
        // The same sequence under another watch identity is a different ID.
        let other = AsyncRequestId {
            client: rustyrbd::LockClientId {
                instance: 7,
                watch_cookie: 11,
            },
            sequence: 1,
        };
        service.submit_with(
            7,
            other,
            &resize_request(other, 4 << 20),
            accept(Arc::clone(&responses)),
        );
        service.wait_idle_for_test();
        assert_eq!(
            *runs.lock().unwrap_or_else(|p| p.into_inner()),
            ["resize", "resize"]
        );
        assert_eq!(
            *responses.lock().unwrap_or_else(|p| p.into_inner()),
            [Some(0), Some(0), Some(0), Some(0)]
        );
        service.close();
    }

    #[test]
    fn owner_completion_retries_only_notify_timeout_while_registered() {
        let runs = Arc::new(Mutex::new(Vec::new()));
        let sends = Arc::new(Mutex::new(Vec::new()));
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let registered = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let count = Arc::clone(&attempts);
        let log = Arc::clone(&sends);
        let service = AdminService::new(
            Arc::new(RecordingExecutor {
                runs: Arc::clone(&runs),
                status: -libc::ENOENT,
                gate: None,
            }),
            Box::new(move |payload| {
                let rustyrbd::AdminNotify::Complete { result, .. } =
                    rustyrbd::decode_admin_notify(payload).unwrap()
                else {
                    panic!("owner schedules a completion")
                };
                log.lock().unwrap_or_else(|p| p.into_inner()).push(result);
                if count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 2 {
                    -libc::ETIMEDOUT
                } else {
                    0
                }
            }),
            {
                let registered = Arc::clone(&registered);
                Arc::new(move || registered.load(std::sync::atomic::Ordering::SeqCst))
            },
            Arc::new(Transport {
                submit: Box::new(|_| {}),
                drain: Box::new(|| 0),
            }),
        );
        let request = id(10);
        service.submit_with(
            7,
            request,
            &resize_request(request, 1 << 20),
            accept(Arc::new(Mutex::new(Vec::new()))),
        );
        service.wait_idle_for_test();
        assert_eq!(
            *sends.lock().unwrap_or_else(|p| p.into_inner()),
            [-libc::ENOENT, -libc::ENOENT, -libc::ENOENT]
        );
        // An unregistered watch stops the retry: the result is cached locally
        // and no further send is attempted.
        registered.store(false, std::sync::atomic::Ordering::SeqCst);
        let second = id(11);
        service.submit_with(
            7,
            second,
            &resize_request(second, 1 << 20),
            accept(Arc::new(Mutex::new(Vec::new()))),
        );
        service.wait_idle_for_test();
        assert_eq!(
            sends.lock().unwrap_or_else(|p| p.into_inner()).len(),
            3,
            "unregistered watchers do not retry"
        );
        service.close();
    }

    #[test]
    fn owner_completion_cache_expires_opportunistically() {
        let runs = Arc::new(Mutex::new(Vec::new()));
        let service = AdminService::new(
            Arc::new(RecordingExecutor {
                runs,
                status: 0,
                gate: None,
            }),
            Box::new(|_| 0),
            Arc::new(|| true),
            Arc::new(Transport {
                submit: Box::new(|_| {}),
                drain: Box::new(|| 0),
            }),
        );
        let now = Instant::now();
        {
            let mut state = service.state.lock().unwrap_or_else(|p| p.into_inner());
            state.records.insert(
                id(20),
                Record::Complete {
                    result: -libc::EIO,
                    at: now - Duration::from_secs(601),
                },
            );
            state.records.insert(
                id(21),
                Record::Complete {
                    result: 0,
                    at: now - Duration::from_secs(599),
                },
            );
        }
        let fresh = id(22);
        service.submit_with(
            7,
            fresh,
            &resize_request(fresh, 1 << 20),
            accept(Arc::new(Mutex::new(Vec::new()))),
        );
        service.wait_idle_for_test();
        let state = service.state.lock().unwrap_or_else(|p| p.into_inner());
        assert!(!state.records.contains_key(&id(20)), "expired cache entry");
        assert_eq!(
            state.records.get(&id(21)).map(|record| match record {
                Record::Complete { result, .. } => *result,
                Record::Pending => 1,
            }),
            Some(0),
            "a fresh completion stays cached"
        );
        assert!(matches!(
            state.records.get(&fresh),
            Some(Record::Complete { result: 0, .. })
        ));
        drop(state);
        service.close();
    }

    #[test]
    fn remote_progress_retains_first_pending_value_and_full_identity() {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release = Mutex::new(release_rx);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let output = Arc::clone(&sent);
        let service = service(
            move |payload| {
                let rustyrbd::AdminNotify::Progress { id, offset, total } =
                    rustyrbd::decode_admin_notify(payload).unwrap()
                else {
                    panic!("expected progress")
                };
                output.lock().unwrap().push((id, offset, total));
                if offset == 1 {
                    entered_tx.send(()).unwrap();
                    receive(&release.lock().unwrap(), "first submission release");
                }
            },
            || 0,
            Box::new(|_| panic!("no execution submitted")),
            true,
        );
        service.queue_progress(id(10), 1, 100);
        receive(&entered_rx, "first submission entry");
        service.queue_progress(id(10), 2, 100);
        service.queue_progress(id(10), 3, 100);
        service.queue_progress(id(11), 9, 100);
        release_tx.send(()).unwrap();
        service.wait_idle_for_test();
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0], (id(10), 1, 100));
        assert!(sent.contains(&(id(10), 2, 100)));
        assert!(sent.contains(&(id(11), 9, 100)));
        drop(sent);
        service.close();
    }

    #[test]
    fn remote_progress_close_cancels_pending_and_drains_submission() {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release = Mutex::new(release_rx);
        let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&sends);
        let service = service(
            move |_| {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                entered_tx.send(()).unwrap();
                receive(&release.lock().unwrap(), "close submission release");
            },
            || 0,
            Box::new(|_| panic!("no execution submitted")),
            true,
        );
        service.queue_progress(id(10), 1, 100);
        receive(&entered_rx, "close submission entry");
        service.queue_progress(id(10), 2, 100);
        service.seal();
        service.queue_progress(id(11), 9, 100);
        let closer = Arc::clone(&service);
        let (closed_tx, closed_rx) = mpsc::channel();
        let closing = std::thread::spawn(move || {
            closer.close();
            closed_tx.send(()).unwrap();
        });
        assert!(matches!(closed_rx.try_recv(), Err(TryRecvError::Empty)));
        release_tx.send(()).unwrap();
        receive(&closed_rx, "service close");
        closing.join().unwrap();
        assert_eq!(sends.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn one_admin_operation_lane_serializes_mutations_in_queue_order() {
        let (first_tx, first_started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let (second_tx, second_rx) = mpsc::channel();
        let service = service(|_| {}, || 0, Box::new(|_| 0), false);
        service.state.lock().unwrap().lanes.insert(
            20,
            VecDeque::from([
                Job {
                    id: id(20),
                    legacy_accept: None,
                    execute: Box::new(move |_| {
                        first_tx.send(()).unwrap();
                        receive(
                            &release_rx.lock().unwrap(),
                            "first metadata mutation release",
                        );
                        0
                    }),
                },
                Job {
                    id: id(21),
                    legacy_accept: None,
                    execute: Box::new(move |_| {
                        second_tx.send(()).unwrap();
                        0
                    }),
                },
            ]),
        );
        let worker = Arc::clone(&service);
        let running = std::thread::spawn(move || worker.run(20));
        receive(&first_started_rx, "first metadata mutation start");
        assert!(matches!(second_rx.try_recv(), Err(TryRecvError::Empty)));
        release_tx.send(()).unwrap();
        receive(&second_rx, "second metadata mutation after first");
        running.join().unwrap();
        service.close();
    }

    #[test]
    fn legacy_and_unregistered_progress_do_not_send() {
        let service = service(
            |_| panic!("legacy/unregistered progress cannot send"),
            || 0,
            Box::new(|_| panic!("no execution submitted")),
            false,
        );
        AdminProgress {
            service: Arc::downgrade(&service),
            id: AsyncRequestId::default(),
        }
        .update(1, 2);
        assert!(service.state.lock().unwrap().progress.is_empty());
        AdminProgress {
            service: Arc::downgrade(&service),
            id: id(10),
        }
        .update(1, 2);
        service.wait_idle_for_test();
        service.close();
    }

    #[test]
    fn completion_does_not_wait_for_progress_ack_but_close_does() {
        let (complete_tx, complete_rx) = mpsc::channel();
        let (drain_tx, drain_rx) = mpsc::channel();
        let (ack_tx, ack_rx) = mpsc::channel();
        let ack = Mutex::new(ack_rx);
        let submitted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sends = Arc::clone(&submitted);
        let service = service(
            move |payload| {
                assert!(matches!(rustyrbd::decode_admin_notify(payload).unwrap(),
                rustyrbd::AdminNotify::Progress { id: request, offset: 1, total: 2 } if request==id(10)));
                sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // Admission returns while the simulated provider still owns the
                // pending ACK. The shared real transport owns its completion slots.
            },
            move || {
                drain_tx.send(()).unwrap();
                receive(&ack.lock().unwrap(), "provider ACK");
                0
            },
            Box::new(move |payload| {
                assert_eq!(
                    rustyrbd::decode_admin_notify(payload).unwrap(),
                    rustyrbd::AdminNotify::Complete {
                        id: id(10),
                        result: 0
                    }
                );
                complete_tx.send(()).unwrap();
                0
            }),
            true,
        );
        service.state.lock().unwrap().lanes.insert(
            6,
            VecDeque::from([Job {
                id: id(10),
                legacy_accept: None,
                execute: Box::new(|progress| {
                    progress.update(1, 2);
                    0
                }),
            }]),
        );
        let worker = Arc::clone(&service);
        let executing = std::thread::spawn(move || worker.run(6));
        receive(&complete_rx, "completion before ACK");
        assert_eq!(submitted.load(std::sync::atomic::Ordering::SeqCst), 1);
        executing.join().unwrap();
        let closer = Arc::clone(&service);
        let (closed_tx, closed_rx) = mpsc::channel();
        let closing = std::thread::spawn(move || {
            closer.close();
            closed_tx.send(()).unwrap();
        });
        receive(&drain_rx, "actual provider drain");
        assert!(matches!(closed_rx.try_recv(), Err(TryRecvError::Empty)));
        ack_tx.send(()).unwrap();
        receive(&closed_rx, "close after ACK");
        closing.join().unwrap();
    }
}
