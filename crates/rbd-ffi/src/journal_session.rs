// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Owner lifecycle wiring of the rustyrbd journal engine (journaling step
//! S7).
//!
//! [`JournalSession`] owns one owner generation's [`JournalWriter`] and its
//! backend (the RADOS backend of `journal_io.rs` in production, the
//! in-memory testkit backend in tests). The session is created only after
//! [`rustyrbd::recover`] replayed the uncommitted suffix into the image, so a
//! writer never admits DATA before recovery finished (spec
//! `doc/spec/rustyrbd/ffi-journal-io.md`, "State machine" and "Hooks in
//! rbd-ffi").
//!
//! [`DataGrant`] is the ordering proof of the DATA path: a journaled grant
//! exists only after every event of the request is durably appended, and the
//! internal dispatch functions take it by reference. The unjournaled marker
//! is free (no journal is open). Its fields stay private, so a caller cannot
//! fabricate a journaled grant.

use std::fmt;
use std::time::{Duration, Instant};

use denc::types::Time;
use rustyrados::diag;
use rustyrbd::{
    JournalBackend, JournalClock, JournalEvent, JournalWriter, JournalWriterConfig, RecoveryError,
    ReplayTarget, Ticket, WriterState, journaled_append, journaled_complete, recover,
};

/// The process clock: monotonic time drives the commit cadence, the wall
/// clock the event timestamps.
#[derive(Debug)]
pub(crate) struct SystemClock {
    start: Instant,
}

impl SystemClock {
    pub(crate) fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl JournalClock for SystemClock {
    fn monotonic(&self) -> Duration {
        self.start.elapsed()
    }

    fn timestamp(&self) -> Time {
        Time::now()
    }
}

/// Proof that a DATA request's journal entries are durably appended.
///
/// The journal session mints a journaled grant only after every entry of the
/// request (and every earlier entry) is safe; the internal dispatch functions
/// take `&DataGrant`, so data cannot be dispatched before that point. The
/// unjournaled marker (no journal open) is free. A caller cannot fabricate
/// the journaled form: the fields are private to this module.
///
/// ```compile_fail
/// use rbd::journal_session::DataGrant;
/// let _grant = DataGrant { ticket: None, barrier: false };
/// ```
#[derive(Debug)]
pub struct DataGrant {
    ticket: Option<Ticket>,
    barrier: bool,
}

impl DataGrant {
    /// The grant of a request that is not journaled (JOURNALING absent).
    pub(crate) const fn unjournaled() -> Self {
        Self {
            ticket: None,
            barrier: false,
        }
    }
}

/// The shared unjournaled grant: the unjournaled DATA path passes a reference
/// to this static, so it never constructs, moves or drops a grant value.
pub(crate) static UNJOURNALED_GRANT: DataGrant = DataGrant::unjournaled();

/// One in-progress journaled operation: its ID and durable start entry.
#[derive(Debug)]
pub(crate) struct OpTicket {
    operation_id: u64,
    start: Ticket,
}

/// One owner generation's journal: the recovered writer plus its backend.
pub(crate) struct JournalSession<B: JournalBackend, C: JournalClock> {
    backend: B,
    writer: JournalWriter<C>,
}

impl<B: JournalBackend, C: JournalClock> JournalSession<B, C> {
    /// Open and recover the journal of a just-acquired owner.
    ///
    /// [`rustyrbd::recover`] validates the geometry, client, tags and replay
    /// prefix, replays into `target`, flushes it, seals and persists the
    /// sealed positions before returning the ready writer. A failure is
    /// logged loudly by `recover` and returned unchanged (`-EBADMSG` is never
    /// mapped to another errno).
    pub(crate) fn open(
        mut backend: B,
        target: &mut impl ReplayTarget,
        config: JournalWriterConfig,
        clock: C,
    ) -> Result<Self, RecoveryError> {
        let writer = recover(&mut backend, target, config, clock)?;
        Ok(Self { backend, writer })
    }

    /// Split one write into Write events of at most the maximum append size.
    pub(crate) fn write_events<'a>(&self, offset: u64, data: &'a [u8]) -> Vec<JournalEvent<'a>> {
        rustyrbd::write_events(&self.writer, offset, data)
    }

    /// Append one request's events and mint its grant once every record is
    /// durable (spec DATA ordering steps 3-5).
    pub(crate) fn admit<'a>(&mut self, events: &[JournalEvent<'a>]) -> Result<DataGrant, i32> {
        let (ticket, barrier) = journaled_append(&mut self.writer, &self.backend, events)?;
        Ok(DataGrant {
            ticket: Some(ticket),
            barrier,
        })
    }

    /// Record the data result of an admitted request (spec DATA ordering
    /// steps 7-9). A journal error after the dispatch is logged by the writer
    /// and never changes the data result the caller returns.
    pub(crate) fn complete(&mut self, grant: DataGrant, result: i32) {
        let Some(ticket) = grant.ticket else {
            return;
        };
        if let Err(errno) = journaled_complete(
            &mut self.writer,
            &self.backend,
            ticket,
            grant.barrier,
            result,
        ) {
            debug_assert_eq!(self.writer.state(), WriterState::Failed(errno));
        }
    }

    /// A user flush: append the empty Flush event, wait for its durability
    /// and complete it. Internal flushes never call this (spec J10).
    pub(crate) fn flush_event(&mut self) -> Result<(), i32> {
        let events = [JournalEvent::Flush];
        let (ticket, barrier) = journaled_append(&mut self.writer, &self.backend, &events)?;
        journaled_complete(&mut self.writer, &self.backend, ticket, barrier, 0)
    }

    /// Begin one journaled image operation (spec "Op events", hook 7).
    ///
    /// Persists every prior entry (barrier) and appends the start event built
    /// by `start` from the operation ID. The session stays open, so DATA
    /// admitted between this call and [`Self::finish_op`] is journaled in
    /// order between the start and the finish. The start is durable before
    /// any pre-work of the operation runs.
    pub(crate) fn begin_op<'a>(
        &mut self,
        start: impl FnOnce(u64) -> JournalEvent<'a>,
    ) -> Result<OpTicket, i32> {
        self.writer.persist(&self.backend)?;
        let operation_id = self.writer.next_tid();
        let event = start(operation_id);
        if event.operation_id() != Some(operation_id) {
            return Err(-libc::EINVAL);
        }
        let start = self
            .writer
            .append(&self.backend, std::slice::from_ref(&event))?;
        Ok(OpTicket {
            operation_id,
            start,
        })
    }

    /// Finish one journaled operation: append `OpFinish` with its result,
    /// complete the start and finish entries and persist.
    pub(crate) fn finish_op(&mut self, op: OpTicket, result: i32) -> Result<(), i32> {
        let finish = self.writer.append(
            &self.backend,
            &[JournalEvent::OpFinish {
                operation_id: op.operation_id,
                repeated_operation_id: op.operation_id,
                result,
            }],
        )?;
        self.writer.complete(&self.backend, finish, 0)?;
        self.writer.complete(&self.backend, op.start, 0)?;
        self.writer.persist(&self.backend)
    }

    /// Close the journal: persist the completed prefix (unless commit is
    /// blocked); no event is appended. The error is returned so the release
    /// path can report it while still releasing the lock.
    pub(crate) fn close(self) -> i32 {
        let Self { backend, writer } = self;
        writer.close(&backend).map_or_else(|errno| errno, |()| 0)
    }
}

impl<B: JournalBackend, C: JournalClock> fmt::Debug for JournalSession<B, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JournalSession")
            .field("tag_tid", &self.writer.tag_tid())
            .field("next_tid", &self.writer.next_tid())
            .field("active_set", &self.writer.active_set())
            .field("state", &self.writer.state())
            .finish_non_exhaustive()
    }
}

/// The journal state of one writer handle (spec state machine).
pub(crate) enum JournalLifecycle<B: JournalBackend, C: JournalClock> {
    /// No session: JOURNALING absent, released, or a failed acquisition.
    Closed,
    /// Owner acquisition is opening and recovering the journal.
    Opening,
    /// A recovered, ready (or failed) session.
    Open(Box<JournalSession<B, C>>),
}

impl<B: JournalBackend, C: JournalClock> fmt::Debug for JournalLifecycle<B, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("Closed"),
            Self::Opening => f.write_str("Opening"),
            Self::Open(session) => f.debug_tuple("Open").field(session).finish(),
        }
    }
}

/// Plaintext-replay interlock (spec ffi-journal-io "Required croit behaviour"
/// 5). The journal stores the caller's plaintext, so replaying it onto an
/// image whose raw start carries a LUKS or RBD clone header without a loaded
/// format would write plaintext over ciphertext and corrupt the image. The
/// first DATA event therefore fails the recovery with `-EOPNOTSUPP` before
/// anything is applied. Operation-only journals are not affected.
pub(crate) struct PlaintextReplayInterlock<'a, T: ReplayTarget> {
    target: &'a mut T,
    image_id: String,
    /// The raw header probe while no format is loaded; `None` when a format is
    /// loaded and DATA may be applied.
    header: Option<Vec<u8>>,
    checked: bool,
}

impl<'a, T: ReplayTarget> PlaintextReplayInterlock<'a, T> {
    pub(crate) fn new(target: &'a mut T, image_id: String, header: Option<Vec<u8>>) -> Self {
        Self {
            target,
            image_id,
            header,
            checked: false,
        }
    }

    /// Refuse the first DATA application of an unformatted replay over an
    /// encryption header. Runs before the target sees the event, so a refusal
    /// leaves the image untouched.
    fn guard(&mut self) -> Result<(), i32> {
        if self.checked {
            return Ok(());
        }
        self.checked = true;
        let Some(header) = &self.header else {
            return Ok(());
        };
        // Only the RBD clone magic marks a librbd-encrypted image without
        // doubt. Standard LUKS magic at the raw start is also what an
        // unencrypted image holds when its guest encrypts the whole disk, and
        // stock replays such journals correctly; refusing them would make a
        // common plaintext image unwritable after a crash.
        if header.get(..4) == Some(b"RBDL".as_slice()) {
            let errno = -libc::EOPNOTSUPP;
            diag!(
                "ERROR journal recovery failed image={} errno={errno} stage=encrypted-replay",
                self.image_id
            );
            return Err(errno);
        }
        Ok(())
    }
}

impl<T: ReplayTarget> ReplayTarget for PlaintextReplayInterlock<'_, T> {
    fn image_size(&self) -> u64 {
        self.target.image_size()
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<(), i32> {
        self.guard()?;
        self.target.write(offset, data)
    }

    fn discard(
        &mut self,
        offset: u64,
        length: u64,
        skip_partial: bool,
        granularity: u32,
    ) -> Result<(), i32> {
        self.guard()?;
        self.target
            .discard(offset, length, skip_partial, granularity)
    }

    fn write_same(&mut self, offset: u64, length: u64, pattern: &[u8]) -> Result<(), i32> {
        self.guard()?;
        self.target.write_same(offset, length, pattern)
    }

    fn compare_and_write(
        &mut self,
        offset: u64,
        length: u64,
        compare: &[u8],
        data: &[u8],
    ) -> Result<(), i32> {
        self.guard()?;
        self.target.compare_and_write(offset, length, compare, data)
    }

    fn flush(&mut self) -> Result<(), i32> {
        self.target.flush()
    }

    fn apply_op(&mut self, event: &JournalEvent<'_>) -> Result<(), i32> {
        self.target.apply_op(event)
    }
}

/// Release one owner: close (persist) the journal first, then release the
/// lock leases. A journal close error is reported but never stops the
/// release; the ownership error wins when both fail.
pub(crate) fn release_owner_sequence<B: JournalBackend, C: JournalClock>(
    journal: &mut JournalLifecycle<B, C>,
    release: impl FnOnce() -> i32,
) -> i32 {
    let journal_status = match std::mem::replace(journal, JournalLifecycle::Closed) {
        JournalLifecycle::Open(session) => session.close(),
        JournalLifecycle::Closed | JournalLifecycle::Opening => 0,
    };
    let owner_status = release();
    if owner_status != 0 {
        owner_status
    } else {
        journal_status
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyrbd::journal_mem::{FaultPlan, MemImage, MemJournalBackend, MemJournalStore};
    use rustyrbd::{
        JOURNAL_TAG_CLASS_NEW, JournalEventKind, JournalObjectPosition, JournalTagPredecessor,
        SnapshotNamespace, decode_journal_image_client, encode_image_client_data,
        encode_journal_event_entry, encode_journal_record, encode_tag_data,
    };
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Copy, Debug)]
    struct FixedClock;

    impl JournalClock for FixedClock {
        fn monotonic(&self) -> Duration {
            Duration::ZERO
        }

        fn timestamp(&self) -> Time {
            Time::new(7, 11)
        }
    }

    fn tag_data() -> Vec<u8> {
        encode_tag_data(
            b"",
            &JournalTagPredecessor {
                mirror_uuid: Vec::new(),
                commit_valid: false,
                tag_tid: 0,
                entry_tid: 0,
            },
        )
        .unwrap()
    }

    /// A fresh journal (header, local tag 0 of the new class, local client).
    fn fresh_backend() -> (Arc<Mutex<MemJournalStore>>, MemJournalBackend) {
        let backend = MemJournalBackend::new();
        backend.create(12, 2, -1).unwrap();
        backend
            .tag_create(0, JOURNAL_TAG_CLASS_NEW, &tag_data())
            .unwrap();
        backend
            .client_register(b"", &encode_image_client_data(0, false))
            .unwrap();
        let store = Arc::clone(backend.store());
        (store, backend)
    }

    fn config() -> JournalWriterConfig {
        JournalWriterConfig {
            commit_age: Duration::from_secs(3600),
            max_payload_bytes: 16384,
            image_id: "s7".into(),
        }
    }

    fn stored_positions(store: &Arc<Mutex<MemJournalStore>>) -> Vec<JournalObjectPosition> {
        let plan = Arc::new(FaultPlan::none());
        let backend = MemJournalBackend::from_store(store, &plan);
        decode_journal_image_client(&backend.get_client(b"").unwrap())
            .unwrap()
            .commit_positions
    }

    fn append_write_record(backend: &MemJournalBackend, tid: u64, offset: u64, data: &[u8]) {
        append_event_record(
            backend,
            tid,
            &JournalEvent::Write {
                offset,
                length: data.len() as u64,
                data,
            },
        );
    }

    fn append_event_record(backend: &MemJournalBackend, tid: u64, event: &JournalEvent<'_>) {
        let mut entry = Vec::new();
        encode_journal_event_entry(event, 1, 2, &mut entry).unwrap();
        let mut record = Vec::new();
        encode_journal_record(tid, 0, &entry, &mut record).unwrap();
        // The test backend splays two objects of 4 KiB each; consecutive
        // records alternate so a multi-record journal fits.
        let object = tid % 2;
        backend.append(object, 1 << 12, &record).unwrap();
    }

    fn luks2_header() -> Vec<u8> {
        rustyrbd::luks::luks2_create(b"interlock", rustyrbd::luks::ALG_AES128, 4 << 20)
            .unwrap()
            .0
    }

    /// Spec ffi-journal-io behaviour 5: an unformatted replay must not apply
    /// the journal's plaintext over an encryption header. Nothing is written.
    #[test]
    fn standard_luks_magic_alone_does_not_block_a_replay() {
        // A plaintext image whose guest encrypts the whole disk starts with
        // standard LUKS magic; its journal must replay like stock.
        for header in [
            luks2_header(),
            rustyrbd::luks::luks1_create(b"interlock", rustyrbd::luks::ALG_AES128, 4 << 20)
                .unwrap()
                .0,
        ] {
            let (_store, backend) = fresh_backend();
            append_write_record(&backend, 0, 4096, b"plaintext");
            let mut image = MemImage::new(8192);
            let mut interlock =
                PlaintextReplayInterlock::new(&mut image, "s7".into(), Some(header));
            JournalSession::open(backend, &mut interlock, config(), FixedClock)
                .expect("a guest-LUKS image replays");
            assert_eq!(image.read(4096, 9), b"plaintext".to_vec());
        }
    }

    #[test]
    fn clone_magic_alone_is_enough_to_refuse_a_plaintext_replay() {
        let (_store, backend) = fresh_backend();
        append_write_record(&backend, 0, 0, b"plaintext");
        let mut image = MemImage::new(4096);
        let mut interlock =
            PlaintextReplayInterlock::new(&mut image, "s7".into(), Some(b"RBDL\xba\xbe".to_vec()));
        let error = JournalSession::open(backend, &mut interlock, config(), FixedClock)
            .expect_err("clone magic refuses the replay");
        assert_eq!(error.errno, -libc::EOPNOTSUPP);
        assert_eq!(image.read(0, 9), vec![0u8; 9]);
    }

    /// A plaintext image and a loaded format both replay as today.
    #[test]
    fn plaintext_and_encrypted_replays_are_not_blocked() {
        for header in [Some(vec![0u8; 4096]), None] {
            let (_store, backend) = fresh_backend();
            append_write_record(&backend, 0, 0, b"plaintext");
            let mut image = MemImage::new(4096);
            let mut interlock = PlaintextReplayInterlock::new(&mut image, "s7".into(), header);
            JournalSession::open(backend, &mut interlock, config(), FixedClock)
                .expect("the replay applies");
            assert_eq!(image.read(0, 9), b"plaintext".to_vec());
        }
    }

    /// Op-only journals replay normally over an encryption header.
    #[test]
    fn operation_only_replay_is_not_blocked_by_an_encryption_header() {
        let (_store, backend) = fresh_backend();
        append_event_record(
            &backend,
            0,
            &JournalEvent::Snapshot {
                kind: JournalEventKind::Create,
                operation_id: 1,
                name: b"snap",
                namespace: SnapshotNamespace::User,
            },
        );
        append_event_record(
            &backend,
            1,
            &JournalEvent::OpFinish {
                operation_id: 1,
                repeated_operation_id: 1,
                result: 0,
            },
        );
        let mut image = MemImage::new(4096);
        let mut interlock =
            PlaintextReplayInterlock::new(&mut image, "s7".into(), Some(luks2_header()));
        JournalSession::open(backend, &mut interlock, config(), FixedClock)
            .expect("an op-only journal replays");
        assert!(image.snapshots().contains(&b"snap".to_vec()));
    }

    #[test]
    fn recovery_replays_before_the_first_admitted_write() {
        let (_store, backend) = fresh_backend();
        append_write_record(&backend, 0, 0, b"abcd");

        let mut image = MemImage::new(4096);
        let mut session = JournalSession::open(backend, &mut image, config(), FixedClock).unwrap();
        // The uncommitted record reached the image before any admission.
        assert_eq!(image.read(0, 4), b"abcd".to_vec());
        assert_eq!(session.writer.next_tid(), 1);

        // The first admitted write continues the recovered TID sequence.
        let events = [JournalEvent::Write {
            offset: 4,
            length: 2,
            data: b"ef",
        }];
        let grant = session.admit(&events).unwrap();
        assert_eq!(session.writer.next_tid(), 2);
        session.complete(grant, 0);
        assert_eq!(session.writer.state(), WriterState::Ready);
    }

    #[test]
    fn release_owner_commits_the_journal_before_the_lock() {
        let (store, backend) = fresh_backend();
        let mut image = MemImage::new(4096);
        let mut session = JournalSession::open(backend, &mut image, config(), FixedClock).unwrap();
        let events = [JournalEvent::Write {
            offset: 0,
            length: 4,
            data: b"abcd",
        }];
        let grant = session.admit(&events).unwrap();
        session.complete(grant, 0);
        assert!(
            stored_positions(&store).is_empty(),
            "commit_age has not elapsed"
        );

        let mut journal = JournalLifecycle::Open(Box::new(session));
        let status = release_owner_sequence(&mut journal, || {
            assert_eq!(
                stored_positions(&store).len(),
                1,
                "the journal commit runs before the lock release"
            );
            0
        });
        assert_eq!(status, 0);
        assert!(matches!(journal, JournalLifecycle::Closed));
    }

    struct FailingTarget;

    impl ReplayTarget for FailingTarget {
        fn image_size(&self) -> u64 {
            4096
        }

        fn write(&mut self, _offset: u64, _data: &[u8]) -> Result<(), i32> {
            Err(-libc::EIO)
        }

        fn discard(
            &mut self,
            _offset: u64,
            _length: u64,
            _skip_partial: bool,
            _granularity: u32,
        ) -> Result<(), i32> {
            Ok(())
        }

        fn write_same(&mut self, _offset: u64, _length: u64, _pattern: &[u8]) -> Result<(), i32> {
            Ok(())
        }

        fn compare_and_write(
            &mut self,
            _offset: u64,
            _length: u64,
            _compare: &[u8],
            _data: &[u8],
        ) -> Result<(), i32> {
            Ok(())
        }

        fn flush(&mut self) -> Result<(), i32> {
            Ok(())
        }

        fn apply_op(&mut self, _event: &JournalEvent<'_>) -> Result<(), i32> {
            Err(-libc::EOPNOTSUPP)
        }
    }

    #[test]
    fn replay_failure_fails_open_with_its_errno() {
        let (_store, backend) = fresh_backend();
        append_write_record(&backend, 0, 0, b"abcd");
        let mut target = FailingTarget;
        let error = JournalSession::open(backend, &mut target, config(), FixedClock)
            .expect_err("replay failure fails the open");
        assert_eq!(error.stage, rustyrbd::RecoveryStage::Apply);
        assert_eq!(error.errno, -libc::EIO);
    }

    #[test]
    fn missing_header_fails_open_at_geometry() {
        let backend = MemJournalBackend::new();
        let mut image = MemImage::new(4096);
        let error = JournalSession::open(backend, &mut image, config(), FixedClock)
            .expect_err("a missing journal header fails the open");
        assert_eq!(error.stage, rustyrbd::RecoveryStage::Geometry);
        assert_eq!(error.errno, -libc::ENOENT);
    }

    /// A journal backend that records the ordering of `client_commit` and
    /// `append` while delegating every operation to the in-memory backend.
    struct RecordingBackend {
        inner: MemJournalBackend,
        log: Arc<Mutex<Vec<&'static str>>>,
    }

    impl RecordingBackend {
        fn record(&self, name: &'static str) {
            self.log.lock().unwrap().push(name);
        }
    }

    impl JournalBackend for RecordingBackend {
        fn get_geometry(&self) -> Result<rustyrbd::JournalGeometry, i32> {
            self.inner.get_geometry()
        }

        fn get_client(&self, id: &[u8]) -> Result<Vec<u8>, i32> {
            self.inner.get_client(id)
        }

        fn client_list(&self, start_after: &[u8], max: u64) -> Result<Vec<u8>, i32> {
            self.inner.client_list(start_after, max)
        }

        fn client_register(&self, id: &[u8], data: &[u8]) -> Result<(), i32> {
            self.inner.client_register(id, data)
        }

        fn client_commit(&self, id: &[u8], positions: &[JournalObjectPosition]) -> Result<(), i32> {
            self.record("client_commit");
            self.inner.client_commit(id, positions)
        }

        fn tag_list(
            &self,
            start_after: u64,
            max: u64,
            client_id: &[u8],
            tag_class: Option<u64>,
        ) -> Result<Vec<u8>, i32> {
            self.inner.tag_list(start_after, max, client_id, tag_class)
        }

        fn get_tag(&self, tid: u64) -> Result<Vec<u8>, i32> {
            self.inner.get_tag(tid)
        }

        fn tag_create(&self, tid: u64, tag_class: u64, data: &[u8]) -> Result<(), i32> {
            self.inner.tag_create(tid, tag_class, data)
        }

        fn get_next_tag_tid(&self) -> Result<u64, i32> {
            self.inner.get_next_tag_tid()
        }

        fn set_active_set(&self, set: u64) -> Result<(), i32> {
            self.inner.set_active_set(set)
        }

        fn set_minimum_set(&self, set: u64) -> Result<(), i32> {
            self.inner.set_minimum_set(set)
        }

        fn append(&self, object_number: u64, soft_max: u64, bytes: &[u8]) -> Result<(), i32> {
            self.record("append");
            self.inner.append(object_number, soft_max, bytes)
        }

        fn read_object(
            &self,
            object_number: u64,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, i32> {
            self.inner.read_object(object_number, offset, buf)
        }

        fn remove_object(&self, object_number: u64) -> Result<(), i32> {
            self.inner.remove_object(object_number)
        }

        fn create(&self, order: u8, splay_width: u8, pool_id: i64) -> Result<(), i32> {
            self.inner.create(order, splay_width, pool_id)
        }

        fn remove_header(&self) -> Result<(), i32> {
            self.inner.remove_header()
        }
    }

    type RecordedSession = JournalSession<RecordingBackend, FixedClock>;
    type RecordingLog = Arc<Mutex<Vec<&'static str>>>;
    type JournalStore = Arc<Mutex<MemJournalStore>>;

    fn open_recorded() -> (RecordedSession, RecordingLog, JournalStore) {
        let (store, backend) = fresh_backend();
        // Minimal append padding keeps the recorded order free of class
        // EOVERFLOW retries; the rollover itself is a writer test concern.
        let backend = backend.with_min_alloc_size(8);
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut image = MemImage::new(4096);
        let session = JournalSession::open(
            RecordingBackend {
                inner: backend,
                log: Arc::clone(&log),
            },
            &mut image,
            config(),
            FixedClock,
        )
        .unwrap();
        (session, log, store)
    }

    fn append_count(log: &RecordingLog) -> usize {
        log.lock()
            .unwrap()
            .iter()
            .filter(|entry| **entry == "append")
            .count()
    }

    #[test]
    fn op_persists_a_barrier_then_start_then_finish() {
        let (mut session, log, _store) = open_recorded();
        // One DATA entry whose position is still in memory (commit_age is an
        // hour), so the op's barrier must persist it before the start append.
        let events = [JournalEvent::Write {
            offset: 0,
            length: 4,
            data: b"abcd",
        }];
        let grant = session.admit(&events).unwrap();
        session.complete(grant, 0);
        log.lock().unwrap().clear();

        let op = session
            .begin_op(|operation_id| JournalEvent::Snapshot {
                kind: JournalEventKind::Create,
                operation_id,
                name: b"snap",
                namespace: SnapshotNamespace::User,
            })
            .unwrap();
        session.finish_op(op, 0).unwrap();
        assert_eq!(
            *log.lock().unwrap(),
            ["client_commit", "append", "append", "client_commit"]
        );
        assert_eq!(session.writer.state(), WriterState::Ready);
    }

    #[test]
    fn failed_op_records_its_errno_and_returns_it() {
        let (mut session, log, _store) = open_recorded();
        let before = append_count(&log);
        let op = session
            .begin_op(|operation_id| JournalEvent::Resize {
                operation_id,
                size: 4096,
            })
            .unwrap();
        session.finish_op(op, -libc::EIO).unwrap();
        // The failed operation still appends its start and its finish (with
        // the errno); recovery skips it.
        assert_eq!(append_count(&log), before + 2);
        assert_eq!(session.writer.state(), WriterState::Ready);
    }

    fn assert_journaled<F>(session: &mut RecordedSession, log: &RecordingLog, start: F)
    where
        F: FnOnce(u64) -> JournalEvent<'static>,
    {
        let before = log.lock().unwrap().len();
        let op = session.begin_op(start).unwrap();
        session.finish_op(op, 0).unwrap();
        let entries = log.lock().unwrap();
        let op = &entries[before..];
        assert_eq!(
            op.iter().filter(|entry| **entry == "append").count(),
            2,
            "one start and one finish append per operation: {op:?}"
        );
        // Both appends precede the final position persist.
        assert_eq!(op.last(), Some(&"client_commit"), "{op:?}");
    }

    /// S8: every operation in hook 7 appends an OpStart and an OpFinish.
    #[test]
    fn every_hook_7_operation_event_is_journaled() {
        let (mut session, log, _store) = open_recorded();
        for kind in [
            JournalEventKind::Create,
            JournalEventKind::Remove,
            JournalEventKind::Protect,
            JournalEventKind::Unprotect,
            JournalEventKind::Rollback,
        ] {
            assert_journaled(&mut session, &log, move |operation_id| {
                JournalEvent::Snapshot {
                    kind,
                    operation_id,
                    name: b"snap",
                    namespace: SnapshotNamespace::User,
                }
            });
        }
        assert_journaled(&mut session, &log, |operation_id| {
            JournalEvent::SnapshotRename {
                operation_id,
                destination_name: b"dst",
                snapshot_id: 7,
                source_name: b"src",
            }
        });
        assert_journaled(&mut session, &log, |operation_id| {
            JournalEvent::ImageRename {
                operation_id,
                new_name: b"dst",
            }
        });
        assert_journaled(&mut session, &log, |operation_id| JournalEvent::Resize {
            operation_id,
            size: 4096,
        });
        assert_journaled(&mut session, &log, |operation_id| JournalEvent::Flatten {
            operation_id,
        });
        assert_journaled(&mut session, &log, |operation_id| {
            JournalEvent::SnapshotLimit {
                operation_id,
                limit: 3,
            }
        });
        assert_journaled(&mut session, &log, |operation_id| {
            JournalEvent::FeatureUpdate {
                operation_id,
                features: 4,
                enabled: true,
            }
        });
        assert_journaled(&mut session, &log, |operation_id| {
            JournalEvent::MetadataSet {
                operation_id,
                key: b"k",
                value: b"v",
            }
        });
        assert_journaled(&mut session, &log, |operation_id| {
            JournalEvent::MetadataRemove {
                operation_id,
                key: b"k",
            }
        });
    }

    #[test]
    fn data_during_op_is_journaled_between_start_and_finish() {
        let (mut session, log, _store) = open_recorded();
        log.lock().unwrap().clear();
        let op = session
            .begin_op(|operation_id| JournalEvent::Snapshot {
                kind: JournalEventKind::Create,
                operation_id,
                name: b"snap",
                namespace: SnapshotNamespace::User,
            })
            .unwrap();
        // The start owns TID 0; DATA admitted while the operation is open is
        // journaled next, before the finish.
        assert_eq!(session.writer.next_tid(), 1);
        let events = [JournalEvent::Write {
            offset: 0,
            length: 4,
            data: b"abcd",
        }];
        let grant = session.admit(&events).unwrap();
        assert_eq!(session.writer.next_tid(), 2);
        session.complete(grant, 0);
        session.finish_op(op, 0).unwrap();
        assert_eq!(session.writer.next_tid(), 3);
        let entries = log.lock().unwrap();
        assert_eq!(
            entries.iter().filter(|entry| **entry == "append").count(),
            3,
            "start, DATA and finish are all appended: {entries:?}"
        );
        assert_eq!(entries.last(), Some(&"client_commit"), "{entries:?}");
    }

    #[test]
    fn close_persists_uncommitted_positions_before_disable_removal() {
        let (store, backend) = fresh_backend();
        let mut image = MemImage::new(4096);
        let mut session = JournalSession::open(backend, &mut image, config(), FixedClock).unwrap();
        let events = [JournalEvent::Write {
            offset: 0,
            length: 4,
            data: b"abcd",
        }];
        let grant = session.admit(&events).unwrap();
        session.complete(grant, 0);
        assert!(
            stored_positions(&store).is_empty(),
            "commit_age has not elapsed"
        );
        // The disable sequence closes (persists) the session before removing
        // the journal, so an uncommitted suffix is durable.
        assert_eq!(session.close(), 0);
        assert_eq!(stored_positions(&store).len(), 1);
    }

    #[test]
    fn journaling_session_journals_a_write() {
        let (store, backend) = fresh_backend();
        let mut image = MemImage::new(4096);
        let mut session = JournalSession::open(backend, &mut image, config(), FixedClock).unwrap();
        let events = [JournalEvent::Write {
            offset: 0,
            length: 4,
            data: b"abcd",
        }];
        let grant = session.admit(&events).unwrap();
        session.complete(grant, 0);
        assert_eq!(session.writer.next_tid(), 1);
        // The write is one durable journal record at entry TID 0.
        let plan = Arc::new(FaultPlan::none());
        let reader = MemJournalBackend::from_store(&store, &plan);
        let mut buffer = vec![0u8; 4096];
        let read = reader.read_object(0, 0, &mut buffer).unwrap();
        let record = rustyrbd::decode_journal_record(&buffer[..read]).unwrap();
        assert_eq!(record.entry_tid, 0);
        let entry = rustyrbd::decode_journal_event_entry(record.data).unwrap();
        assert!(matches!(
            entry.event,
            Some(JournalEvent::Write { length: 4, .. })
        ));
        assert_eq!(session.close(), 0);
    }

    /// A clock beyond the 32-bit wire range: the EventEntry timestamp frame is a
    /// raw `utime_t` (spec ffi-journal-io J2), so its seconds saturate at
    /// `u32::MAX` instead of wrapping into the past.
    #[derive(Clone, Copy, Debug)]
    struct FarFutureClock;

    impl JournalClock for FarFutureClock {
        fn monotonic(&self) -> Duration {
            Duration::ZERO
        }

        fn timestamp(&self) -> Time {
            Time::new(i64::from(u32::MAX) + 1, 5)
        }
    }

    #[test]
    fn event_timestamp_saturates_at_the_wire_boundary() {
        let (store, backend) = fresh_backend();
        let mut image = MemImage::new(4096);
        let mut session =
            JournalSession::open(backend, &mut image, config(), FarFutureClock).unwrap();
        let events = [JournalEvent::Write {
            offset: 0,
            length: 4,
            data: b"abcd",
        }];
        let grant = session.admit(&events).unwrap();
        session.complete(grant, 0);
        let plan = Arc::new(FaultPlan::none());
        let reader = MemJournalBackend::from_store(&store, &plan);
        let mut buffer = vec![0u8; 4096];
        let read = reader.read_object(0, 0, &mut buffer).unwrap();
        let record = rustyrbd::decode_journal_record(&buffer[..read]).unwrap();
        let entry = rustyrbd::decode_journal_event_entry(record.data).unwrap();
        assert_eq!(entry.timestamp_seconds, u32::MAX);
        assert_eq!(entry.timestamp_nanoseconds, 5);
        assert_eq!(session.close(), 0);
    }

    #[test]
    fn replay_appends_nothing() {
        let (_store, backend) = fresh_backend();
        append_write_record(&backend, 0, 0, b"abcd");
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut image = MemImage::new(4096);
        let _session = JournalSession::open(
            RecordingBackend {
                inner: backend,
                log: Arc::clone(&log),
            },
            &mut image,
            config(),
            FixedClock,
        )
        .unwrap();
        assert_eq!(image.read(0, 4), b"abcd".to_vec());
        assert!(
            log.lock().unwrap().iter().all(|entry| *entry != "append"),
            "replay must not append journal events"
        );
    }
}
