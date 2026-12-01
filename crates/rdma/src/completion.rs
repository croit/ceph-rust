// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Fixed-SQ completion identity allocated with an unadvertised window on the control path.
//!
//! Typed work (WRITE, memory window) carries a [`Marker`]: it publishes the terminal state to the owner's handle and owns
//! what the HCA may still access. A successful completion proves that the HCA is done with it (verbs: a CQE of a WR ends
//! local DMA on its buffers), a failed one proves nothing: the whole marker then moves into the retained set of the QP it
//! was posted on, which is released only when that QP's destroy was proven (or never, if the teardown was uncertain).
use bytes::Bytes;
use std::sync::{
    Arc, Mutex, PoisonError, Weak,
    atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
};

pub(crate) const IDLE: u8 = 0;
pub(crate) const BINDING: u8 = 1;
pub(crate) const BOUND: u8 = 2;
pub(crate) const INVALIDATING: u8 = 3;
pub(crate) const RETIRED: u8 = 4;
pub(crate) const FAILED: u8 = 5;
pub(crate) const WRITE_PENDING: u8 = 6;
pub(crate) const WRITE_DONE: u8 = 7;
pub(crate) const READ_PENDING: u8 = 8;
pub(crate) const READ_DONE: u8 = 9;
pub(crate) static QUARANTINED_WRITE_SOURCES: AtomicU64 = AtomicU64::new(0);

/// The QP's retained WRITE owners, shared with the markers posted on it ([`Marker::sink`]): a failed completion deposits
/// its marker here, [`crate::verbs::Qp`] drops the whole set once the QP's destroy is proven.
pub(crate) type RetainedWrites = Arc<Mutex<Vec<Marker>>>;

/// Empty retained set with room for one full send queue of owners, allocated at QP creation: a failed completion
/// deposits its marker here on the poll thread, which must never allocate.
pub(crate) fn retained_writes(sq_depth: u32) -> RetainedWrites {
    Arc::new(Mutex::new(Vec::with_capacity(sq_depth as usize)))
}

/// Bound/in-flight MWs retain a provider QP reference until successful invalidation.
#[derive(Debug, Default)]
pub(crate) struct WindowQpScope {
    pub bindings: AtomicUsize,
}

pub(crate) struct Marker {
    pub state: Arc<AtomicU8>,
    pub ready: u8,
    pub retire_qp: Option<Arc<WindowQpScope>>,
    /// WRITE registration, kept until the QP is destroyed when the completion does not prove retirement.
    pub source: Option<Arc<dyn Send + Sync>>,
    /// WRITE payload: the exact `Bytes` owner of the posted SGEs (the registration pins the arena, not the owner's block).
    pub data: Option<Bytes>,
    /// Retained set of the QP the work was posted on; `None` for work without owners and for a QP created without one.
    pub sink: Option<Weak<Mutex<Vec<Marker>>>>,
}

impl std::fmt::Debug for Marker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Marker")
            .field("ready", &self.ready)
            .field("retire_qp", &self.retire_qp)
            .field("has_source", &self.source.is_some())
            .field("payload", &self.data.as_ref().map(Bytes::len))
            .field("has_sink", &self.sink.is_some())
            .finish_non_exhaustive()
    }
}

impl Marker {
    /// Terminal outcome of the typed work: a success releases the owners here (the CQE proved the HCA is done), a failure
    /// moves the whole marker into the retained set of its QP. Without a set the QP is gone: its destroy (or the
    /// quarantine that kept its owners forever) took the set along.
    pub fn finish(mut self, success: bool) {
        if success && let Some(scope) = self.retire_qp.take() {
            let previous = scope.bindings.fetch_sub(1, Ordering::AcqRel);
            assert!(previous > 0, "window QP ownership released exactly once");
        }
        self.state
            .store(if success { self.ready } else { FAILED }, Ordering::Release);
        if !success && let Some(set) = self.sink.take().and_then(|w| w.upgrade()) {
            // a panic elsewhere may have poisoned the mutex; the owners it holds are still valid, and a fault
            // completion must not turn into a second panic on the poll thread
            set.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(self);
        }
    }
}

/// Counts WRITE sources that an uncertain teardown keeps for the process lifetime.
pub(crate) fn count_quarantined_sources(n: usize) {
    QUARANTINED_WRITE_SOURCES.fetch_add(n as u64, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(state: &Arc<AtomicU8>, sink: Option<Weak<Mutex<Vec<Marker>>>>) -> Marker {
        Marker {
            state: state.clone(),
            ready: WRITE_DONE,
            retire_qp: None,
            source: Some(Arc::new(7u8)),
            data: Some(Bytes::from_static(b"payload")),
            sink,
        }
    }

    #[test]
    fn successful_invalidation_releases_qp_ownership_before_publishing_retired() {
        let scope = Arc::new(WindowQpScope::default());
        scope.bindings.store(1, Ordering::Relaxed);
        let state = Arc::new(AtomicU8::new(INVALIDATING));
        Marker {
            state: state.clone(),
            ready: RETIRED,
            retire_qp: Some(scope.clone()),
            source: None,
            data: None,
            sink: None,
        }
        .finish(true);
        assert_eq!(state.load(Ordering::Acquire), RETIRED);
        assert_eq!(scope.bindings.load(Ordering::Acquire), 0);
    }

    #[test]
    fn failed_invalidation_retains_qp_ownership() {
        let scope = Arc::new(WindowQpScope::default());
        scope.bindings.store(1, Ordering::Relaxed);
        let state = Arc::new(AtomicU8::new(INVALIDATING));
        Marker {
            state: state.clone(),
            ready: RETIRED,
            retire_qp: Some(scope.clone()),
            source: None,
            data: None,
            sink: None,
        }
        .finish(false);
        assert_eq!(state.load(Ordering::Acquire), FAILED);
        assert_eq!(scope.bindings.load(Ordering::Acquire), 1);
    }

    #[test]
    fn successful_write_completion_releases_the_payload_owner() {
        let source = Arc::new(7u8);
        let weak = Arc::downgrade(&source);
        let data = Bytes::from_static(b"payload");
        let payload = data.clone();
        let state = Arc::new(AtomicU8::new(WRITE_PENDING));
        let set: RetainedWrites = Arc::new(Mutex::new(Vec::new()));
        Marker {
            state: state.clone(),
            ready: WRITE_DONE,
            retire_qp: None,
            source: Some(source.clone()),
            data: Some(data),
            sink: Some(Arc::downgrade(&set)),
        }
        .finish(true);
        drop((source, payload));
        assert_eq!(state.load(Ordering::Acquire), WRITE_DONE);
        assert!(weak.upgrade().is_none(), "the CQE proved the HCA is done");
        assert!(set.lock().unwrap().is_empty(), "nothing retained");
    }

    #[test]
    fn failed_write_completion_moves_the_owners_into_the_retained_set() {
        let source = Arc::new(7u8);
        let weak = Arc::downgrade(&source);
        let data = Bytes::from_static(b"payload");
        let payload = data.clone();
        let state = Arc::new(AtomicU8::new(WRITE_PENDING));
        let set: RetainedWrites = Arc::new(Mutex::new(Vec::new()));
        Marker {
            state: state.clone(),
            ready: WRITE_DONE,
            retire_qp: None,
            source: Some(source.clone()),
            data: Some(data),
            sink: Some(Arc::downgrade(&set)),
        }
        .finish(false);
        drop((source, payload));
        assert_eq!(state.load(Ordering::Acquire), FAILED);
        assert!(
            weak.upgrade().is_some(),
            "a failed CQE cannot prove the NIC is done"
        );
        assert_eq!(set.lock().unwrap().len(), 1);
        assert_eq!(
            set.lock().unwrap()[0].data.as_deref(),
            Some(&b"payload"[..])
        );
    }

    #[test]
    fn a_failed_completion_without_a_qp_releases_the_owners() {
        let source = Arc::new(7u8);
        let weak = Arc::downgrade(&source);
        let state = Arc::new(AtomicU8::new(WRITE_PENDING));
        // the QP's retained set is gone: its destroy was proven (or the quarantine kept it for good)
        let set: RetainedWrites = Arc::new(Mutex::new(Vec::new()));
        let sink = Some(Arc::downgrade(&set));
        drop(set);
        marker(&state, sink).finish(false);
        drop(source);
        assert_eq!(state.load(Ordering::Acquire), FAILED);
        assert!(weak.upgrade().is_none(), "released with the QP");
    }

    #[test]
    fn quarantined_sources_are_counted() {
        let before = QUARANTINED_WRITE_SOURCES.load(Ordering::Relaxed);
        count_quarantined_sources(3);
        assert_eq!(
            QUARANTINED_WRITE_SOURCES.load(Ordering::Relaxed),
            before + 3
        );
    }
}
