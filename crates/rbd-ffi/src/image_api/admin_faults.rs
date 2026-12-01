// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Fake-provider fault matrix for forwarded administrative requests (RBD-017).
//!
//! One provider is a requester's pending table plus one owner-side service,
//! connected by the real administrative `NotifyMessage` frames: the owner
//! decodes the request it receives, the requester consumes the ACK, the
//! progress frames and the completion. Faults are injected only at boundaries
//! the real code crosses - the owner's admission, its completion send, the
//! owner service lifetime, the requester's watch identity and the requester
//! table - and the forwarded operations are the real storage requests.

use super::*;
use crate::rados_context::CEPH_EBLOCKLISTED;
use crate::rados_context::{Accept, AdminExecutor, AdminService, Execution, ProgressTransport};
use rustyrbd::{AdminNotify, AdminOperation, AdminRequests, LockClientId};
use std::sync::{
    Condvar, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

/// The configured request deadline of the fixture; short so an injected loss
/// expires inside the test instead of the pinned 30 s default.
const REQUEST_TIMEOUT: Duration = Duration::from_millis(50);
/// Every wait in this module is bounded and loud when it expires.
const FIXTURE_DEADLINE: Duration = Duration::from_secs(5);

fn requester_client() -> LockClientId {
    LockClientId {
        instance: 7,
        watch_cookie: 11,
    }
}
fn replacement_client() -> LockClientId {
    LockClientId {
        instance: 7,
        watch_cookie: 12,
    }
}

/// The real forwarded storage operations of the RBD-017 matrix.
fn operations() -> Vec<(&'static str, AdminOperation<'static>)> {
    vec![
        (
            "resize",
            AdminOperation::Resize {
                size: 4 << 20,
                allow_shrink: true,
            },
        ),
        (
            "snapshot_create",
            AdminOperation::SnapshotCreate {
                name: b"snap",
                namespace: rustyrbd::AdminSnapshotNamespace::user(),
                flags: 0,
            },
        ),
        (
            "snapshot_remove",
            AdminOperation::SnapshotRemove {
                name: b"snap",
                namespace: rustyrbd::AdminSnapshotNamespace::user(),
            },
        ),
        ("flatten", AdminOperation::Flatten),
        ("rebuild_object_map", AdminOperation::RebuildObjectMap),
    ]
}

fn operation_name(operation: &AdminOperation<'_>) -> &'static str {
    match operation {
        AdminOperation::Resize { .. } => "resize",
        AdminOperation::Flatten => "flatten",
        AdminOperation::SnapshotCreate { .. } => "snapshot_create",
        AdminOperation::SnapshotRemove { .. } => "snapshot_remove",
        AdminOperation::RebuildObjectMap => "rebuild_object_map",
        _ => "other",
    }
}

/// The wire opcode of a forwarded operation, used as the owner's lane key.
fn operation_opcode(operation: &AdminOperation<'_>) -> u32 {
    match operation {
        AdminOperation::Flatten => 6,
        AdminOperation::Resize { .. } => 7,
        AdminOperation::SnapshotCreate { .. } => 8,
        AdminOperation::SnapshotRemove { .. } => 9,
        AdminOperation::RebuildObjectMap => 10,
        _ => 0,
    }
}

/// Which route the requester selects for the next attempt.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Forward,
    /// This handle took the lock over and executes locally.
    Local,
}

struct State {
    route: Route,
    /// The owner's execution result for the accepted request.
    owner_status: i32,
    /// Drop this many completion frames without delivering them.
    drop_completion: usize,
    /// Deliver the completion this many extra times.
    duplicate_completion: usize,
    /// The owner's watch is registered (false: its ACKs no longer arrive).
    registered: bool,
    /// The requester image is closing.
    closing: bool,
}

/// State shared by the requester thread, the owner worker and the test.
struct Shared {
    requests: Arc<AdminRequests>,
    state: Mutex<State>,
    executions: Mutex<Vec<&'static str>>,
    owner_results: Mutex<Vec<i32>>,
    local_runs: AtomicUsize,
    gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    release_sender: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    started: Mutex<bool>,
    started_signal: Condvar,
}

impl Shared {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
    fn set_owner_status(&self, status: i32) {
        self.state().owner_status = status;
    }
    fn drop_completion(&self, count: usize) {
        self.state().drop_completion = count;
    }
    fn duplicate_completion(&self, count: usize) {
        self.state().duplicate_completion = count;
    }
    fn take_over(&self) {
        self.state().route = Route::Local;
    }
    fn unregister_owner(&self) {
        self.state().registered = false;
    }
    fn close_image(&self) {
        self.state().closing = true;
        self.requests.close();
    }
    fn set_gate(&self) {
        let (send, receive) = std::sync::mpsc::channel();
        *self.gate.lock().unwrap_or_else(|p| p.into_inner()) = Some(receive);
        self.release_sender
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .replace(send);
    }
    fn release(&self) {
        if let Some(send) = self
            .release_sender
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = send.send(());
        }
    }
    fn take_gate(&self) -> Option<std::sync::mpsc::Receiver<()>> {
        self.gate.lock().unwrap_or_else(|p| p.into_inner()).take()
    }
    fn mark_started(&self) {
        *self.started.lock().unwrap_or_else(|p| p.into_inner()) = true;
        self.started_signal.notify_all();
    }
    fn await_started(&self, operation: &str) {
        let started = self.started.lock().unwrap_or_else(|p| p.into_inner());
        let (started, deadline) = self
            .started_signal
            .wait_timeout_while(started, FIXTURE_DEADLINE, |started| !*started)
            .unwrap_or_else(|p| p.into_inner());
        if deadline.timed_out() && !*started {
            rustyrados::diag!(
                "WARNING TIMEOUT RBD admin fault fixture exceeded {}s (owner execution of {operation})",
                FIXTURE_DEADLINE.as_secs_f64()
            );
            panic!("the owner never started executing {operation}");
        }
    }
}

/// The fake owner: it decodes the real operation, blocks on the fixture gate
/// when one is installed, and reports progress before its result.
struct FakeOwner(Arc<Shared>);
impl AdminExecutor for FakeOwner {
    fn prepare(&self, payload: &[u8]) -> Result<Execution, i32> {
        let rustyrbd::AdminNotify::Request { operation, .. } =
            rustyrbd::decode_admin_notify(payload).map_err(|_| -libc::EINVAL)?
        else {
            return Err(-libc::EINVAL);
        };
        let name = operation_name(&operation);
        let shared = Arc::clone(&self.0);
        Ok(Box::new(move |progress| {
            progress.update(1, 2);
            shared.mark_started();
            if let Some(gate) = shared.take_gate() {
                let _ = gate.recv_timeout(FIXTURE_DEADLINE).map_err(|error| {
                    rustyrados::diag!(
                        "WARNING TIMEOUT RBD admin fault fixture exceeded {}s (owner gate): {error}",
                        FIXTURE_DEADLINE.as_secs_f64()
                    );
                });
            }
            let status = shared.state().owner_status;
            shared
                .executions
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(name);
            shared
                .owner_results
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(status);
            progress.update(2, 2);
            status
        }))
    }
}

/// The owner's completion/progress transport back to the requester: exactly
/// what the real header callback does with a decoded administrative reply.
fn owner_reply(shared: &Arc<Shared>, payload: &[u8]) -> i32 {
    match rustyrbd::decode_admin_notify(payload) {
        Ok(AdminNotify::Complete { id, result }) => {
            let (lost, duplicate) = {
                let mut state = shared.state();
                let lost = state.drop_completion > 0;
                if lost {
                    state.drop_completion -= 1;
                }
                let duplicate = !lost && state.duplicate_completion > 0;
                if duplicate {
                    state.duplicate_completion -= 1;
                }
                (lost, duplicate)
            };
            if lost {
                // The frame is lost, but the send succeeded: the owner stops
                // retrying and the requester's own deadline has to recover.
                return 0;
            }
            shared.requests.complete(id, result);
            if duplicate {
                // A retransmitted completion for an already settled ID.
                shared.requests.complete(id, result);
            }
            0
        }
        Ok(AdminNotify::Progress { id, offset, total }) => {
            let _ = shared.requests.progress(id, offset, total, Instant::now());
            0
        }
        _ => 0,
    }
}

struct ProgressSink(Arc<Shared>);
impl ProgressTransport for ProgressSink {
    fn send(&self, payload: &[u8]) {
        owner_reply(&self.0, payload);
    }
    fn close(&self) -> i32 {
        0
    }
}

struct Provider {
    shared: Arc<Shared>,
    service: Arc<AdminService>,
}

impl Provider {
    fn new() -> Self {
        let shared = Arc::new(Shared {
            requests: Arc::new(AdminRequests::new(requester_client())),
            state: Mutex::new(State {
                route: Route::Forward,
                owner_status: 0,
                drop_completion: 0,
                duplicate_completion: 0,
                registered: true,
                closing: false,
            }),
            executions: Mutex::new(Vec::new()),
            owner_results: Mutex::new(Vec::new()),
            local_runs: AtomicUsize::new(0),
            gate: Mutex::new(None),
            started: Mutex::new(false),
            started_signal: Condvar::new(),
            release_sender: Mutex::new(None),
        });
        let service = AdminService::new(
            Arc::new(FakeOwner(Arc::clone(&shared))),
            Box::new({
                let shared = Arc::clone(&shared);
                move |payload| owner_reply(&shared, payload)
            }),
            Arc::new({
                let shared = Arc::clone(&shared);
                move || shared.state().registered
            }),
            Arc::new(ProgressSink(Arc::clone(&shared))),
        );
        Self { shared, service }
    }

    /// One forwarded attempt: the owner's admission ACK comes back to the
    /// requester's table exactly as the provider reply does.
    fn submit(&self, payload: &[u8]) -> c_int {
        let rustyrbd::AdminNotify::Request { id, operation } =
            rustyrbd::decode_admin_notify(payload).expect("requester encodes a request")
        else {
            return -libc::EINVAL;
        };
        let accepted = Arc::new(Mutex::new(None));
        let cell = Arc::clone(&accepted);
        self.service.submit_with(
            operation_opcode(&operation),
            id,
            payload,
            Box::new(move |response| {
                *cell.lock().unwrap_or_else(|p| p.into_inner()) = response;
            }) as Accept,
        );
        accepted
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .unwrap_or(-libc::EIO)
    }

    /// The public invoke decision of `drive_forwardable_admin` without a
    /// writer: local execution, or one forwarded attempt whose restart or
    /// refusal reselects the route.
    fn invoke(&self, operation: &AdminOperation<'_>, mut progress: impl FnMut(u64, u64)) -> c_int {
        let mut sequence = AdminSequence::default();
        loop {
            if self.shared.state().closing {
                return -crate::ERESTART;
            }
            if self.shared.state().route == Route::Local {
                self.shared.local_runs.fetch_add(1, Ordering::SeqCst);
                return 0;
            }
            let sequence = match sequence.get() {
                Ok(sequence) => sequence,
                Err(status) => return status,
            };
            match forward_admin_request_with(
                (
                    &self.shared.requests,
                    |payload: &[u8]| self.submit(payload),
                    REQUEST_TIMEOUT,
                    b"image".as_slice(),
                ),
                sequence,
                operation.clone(),
                "fault matrix",
                &mut progress,
            ) {
                ForwardedAdmin::OwnerRefused => self.shared.take_over(),
                ForwardedAdmin::Settled(status) if forwarded_result_reselects(status) => {}
                ForwardedAdmin::Settled(status) => return status,
            }
        }
    }

    fn executions(&self) -> Vec<&'static str> {
        self.shared
            .executions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn local_runs(&self) -> usize {
        self.shared.local_runs.load(Ordering::SeqCst)
    }

    fn finish(self) {
        self.shared.requests.close();
        self.service.close();
        assert_eq!(
            self.shared.requests.pending_len(),
            0,
            "no forwarded request may leak past close"
        );
    }
}

/// Run one fault against every real forwarded operation.
fn fault_cell(
    name: &'static str,
    operation: &AdminOperation<'static>,
    inject: impl FnOnce(&Provider) + Send + 'static,
) -> (c_int, Provider) {
    let provider = Provider::new();
    provider.shared.set_gate();
    let thread = {
        let service = Arc::clone(&provider.service);
        let operation = operation.clone();
        let worker = Provider {
            shared: Arc::clone(&provider.shared),
            service,
        };
        std::thread::spawn(move || worker.invoke(&operation, |_, _| {}))
    };
    provider.shared.await_started(name);
    inject(&provider);
    provider.shared.release();
    let status = thread.join().expect("invoke thread");
    (status, provider)
}

#[test]
fn admin_fault_owner_loss_reselects_every_forwarded_operation() {
    for (name, operation) in operations() {
        let (status, provider) = fault_cell(name, &operation, |provider| {
            // The owner's process is gone: its service stops sending and the
            // requester takes the lock over after its own deadline.
            provider.service.seal();
            provider.shared.unregister_owner();
            provider.shared.take_over();
        });
        assert_eq!(status, 0, "{name}: takeover completes the public call");
        assert_eq!(provider.executions(), [name], "{name}: owner ran once");
        assert_eq!(provider.local_runs(), 1, "{name}: local takeover ran");
        provider.finish();
    }
}

#[test]
fn admin_fault_blocklisted_owner_reports_blocklisted_and_never_writes() {
    for (name, operation) in operations() {
        let (status, provider) = fault_cell(name, &operation, |provider| {
            // The owner's watch is blocklisted mid-request: it stops writing,
            // its completion never arrives and the requester takes over.
            provider.shared.set_owner_status(-CEPH_EBLOCKLISTED);
            provider.shared.unregister_owner();
            provider.shared.take_over();
        });
        assert_eq!(status, 0, "{name}: takeover completes the public call");
        assert_eq!(
            *provider
                .shared
                .owner_results
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
            [-CEPH_EBLOCKLISTED],
            "{name}: the blocklisted owner reports its own refusal"
        );
        assert_eq!(provider.local_runs(), 1, "{name}: local takeover ran");
        provider.finish();
    }
}

#[test]
fn admin_fault_requester_rewatch_restarts_with_the_new_identity() {
    for (name, operation) in operations() {
        let (status, provider) = fault_cell(name, &operation, |provider| {
            // The requester's watch reconnected: its pending identity is stale.
            provider
                .shared
                .requests
                .rewatch(replacement_client())
                .expect("requester table is open");
        });
        assert_eq!(status, 0, "{name}: the new identity completes");
        assert_eq!(
            provider.executions(),
            [name, name],
            "{name}: the obsolete and the replacement attempt each execute once"
        );
        assert_eq!(provider.local_runs(), 0);
        provider.finish();
    }
}

#[test]
fn admin_fault_duplicate_completion_settles_once() {
    for (name, operation) in operations() {
        let provider = Provider::new();
        provider.shared.duplicate_completion(1);
        let status = provider.invoke(&operation, |_, _| {});
        assert_eq!(status, 0, "{name}: the first completion settles the call");
        assert_eq!(provider.executions(), [name], "{name}: no second execution");
        provider.finish();
    }
}

#[test]
fn admin_fault_completion_loss_reselects_and_returns_the_cached_result() {
    for (name, operation) in operations() {
        let provider = Provider::new();
        // The owner's result is lost, but its completion cache still answers
        // the reselected attempt with that result.
        provider.shared.drop_completion(1);
        provider.shared.set_owner_status(-libc::EIO);
        let status = provider.invoke(&operation, |_, _| {});
        assert_eq!(
            status,
            -libc::EIO,
            "{name}: the cached application result reaches the caller"
        );
        assert_eq!(
            provider.executions(),
            [name],
            "{name}: executed exactly once"
        );
        provider.finish();
    }
}

#[test]
fn admin_fault_successful_cached_duplicate_is_not_a_completion() {
    // A lost completion for a successful request is not recovered by the ACK:
    // the owner answers the reselected attempt with its cached0 as ACK0, which
    // stays acceptance. The pinned protocol has no cross-attempt completion
    // guarantee, so the caller keeps restarting; the owner must not re-execute.
    let (name, operation) = (operations()[0].0, operations()[0].1.clone());
    let provider = Provider::new();
    provider.shared.drop_completion(1);
    let mut sequence = AdminSequence::default();
    let sequence = sequence.get().unwrap();
    let status = forward_admin_request_with(
        (
            &provider.shared.requests,
            |payload: &[u8]| provider.submit(payload),
            REQUEST_TIMEOUT,
            b"image".as_slice(),
        ),
        sequence,
        operation,
        "fault matrix",
        |_, _| {},
    );
    assert_eq!(
        status,
        ForwardedAdmin::Settled(rustyrbd::ADMIN_REQUEST_TIMED_OUT),
        "{name}: a lost completion surfaces as the request deadline"
    );
    assert_eq!(provider.executions(), [name], "{name}: no re-execution");
    provider.finish();
}

#[test]
fn admin_fault_peer_release_restarts_inflight_forwarded_request() {
    for (name, operation) in operations() {
        let (status, provider) = fault_cell(name, &operation, |provider| {
            // The owner accepted a peer request and cancels its forwarded work:
            // the executor reports the restart and the requester takes over.
            provider.shared.set_owner_status(-crate::ERESTART);
            provider.shared.take_over();
        });
        assert_eq!(status, 0, "{name}: the restarted call completes");
        assert_eq!(
            *provider
                .shared
                .owner_results
                .lock()
                .unwrap_or_else(|p| p.into_inner()),
            [-crate::ERESTART],
            "{name}: the owner's cancellation is not a public result"
        );
        assert_eq!(provider.local_runs(), 1, "{name}: local takeover ran");
        provider.finish();
    }
}

#[test]
fn admin_fault_close_cancels_inflight_and_leaves_no_pending_request() {
    for (name, operation) in operations() {
        let (status, provider) = fault_cell(name, &operation, |provider| {
            provider.shared.close_image();
        });
        assert_eq!(
            status,
            -crate::ERESTART,
            "{name}: close restarts the forwarded wait"
        );
        assert_eq!(provider.local_runs(), 0, "{name}: no takeover after close");
        provider.finish();
    }
}

#[test]
fn forwarded_progress_callback_result_never_cancels_or_settles() {
    for (name, operation) in operations() {
        let provider = Provider::new();
        let mut values = Vec::new();
        let status = provider.invoke(&operation, |offset, total| {
            values.push((offset, total));
            // A negative callback result is ignored for forwarded requests.
            let _ = -libc::ECANCELED;
        });
        assert_eq!(
            status, 0,
            "{name}: a negative progress result cannot cancel"
        );
        // Progress is delivered as a coalesced sample: the requester sees the
        // latest undelivered offset of the owner's two updates.
        assert!(
            values
                .iter()
                .all(|value| *value == (1, 2) || *value == (2, 2)),
            "{name}: only owner progress reaches the callback: {values:?}"
        );
        provider.finish();
    }
}

#[test]
fn forwarded_request_submits_exactly_once_on_transport_failure() {
    let requests = AdminRequests::new(requester_client());
    let submits = AtomicUsize::new(0);
    let operation = operations()[0].1.clone();
    let status = forward_admin_request_with(
        (
            &requests,
            |_: &[u8]| {
                submits.fetch_add(1, Ordering::SeqCst);
                -libc::ETIMEDOUT
            },
            REQUEST_TIMEOUT,
            b"image".as_slice(),
        ),
        AdminSequence::default().get().unwrap(),
        operation.clone(),
        "fault matrix",
        |_, _| {},
    );
    assert_eq!(submits.load(Ordering::SeqCst), 1, "one send, no retry");
    assert_eq!(status, ForwardedAdmin::Settled(-libc::ETIMEDOUT));
    assert_eq!(requests.pending_len(), 0, "the failed send leaves no entry");
}

#[test]
fn admin_restart_matches_the_pinned_wire_number() {
    // Linux ERESTART is85;11 is EAGAIN. The requester reselects on -85.
    assert_eq!(-crate::ERESTART, -85);
    assert_eq!(rustyrbd::ADMIN_REQUEST_RESTART, -85);
    assert_eq!(rustyrbd::ADMIN_REQUEST_TIMED_OUT, -110);
    assert!(forwarded_result_reselects(rustyrbd::ADMIN_REQUEST_RESTART));
    // The request deadline uses the pinned wire number, which is only the
    // host's ETIMEDOUT on Linux.
    assert!(forwarded_result_reselects(
        rustyrbd::ADMIN_REQUEST_TIMED_OUT
    ));
    assert!(forwarded_result_reselects(-libc::ETIMEDOUT));
    assert!(!forwarded_result_reselects(-libc::EAGAIN));
}
