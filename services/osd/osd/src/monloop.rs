// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! One per-iteration [`MonClient`] step, written once for the two loops that drive a mon session: the blocking
//! pre-daemon session ([`crate::monboot::run_mon`]: `std::net` sockets, one thread) and the daemon pump (`Osd::pump`:
//! io_uring through the driver's [`crate::IoCmd`] queue). The step owns the order — socket actions, transport, timer,
//! events — and the work-slice bound; a driver implements only what its transport does differently, so a client-side
//! stage added once reaches both.
use monc::{MonClient, MonEvent};

/// What a delivered event means for the step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// Deliver the next event.
    More,
    /// The session reached its goal (the blocking bootstrap got its answer): stop, the caller is done.
    Done,
    /// The caller's work slice is full: stop now, resume on the next step.
    Cut,
}

/// Outcome of one [`step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// What the event pass ended with.
    pub flow: Flow,
    /// A socket action or an event was handled: the caller's drain has to go on.
    pub progress: bool,
}

/// Work-slice accounting of one drain pass (adr 0006 am. 4), shared by the mon step and the caller's other event
/// sources: `max_events` events or `budget` work units, whichever comes first.
#[derive(Clone, Copy, Debug)]
pub struct Pass {
    /// Events handled in this pass.
    pub events: usize,
    /// Work units spent in this pass.
    pub spent: usize,
    /// Work units of this pass (the OSD's learned budget).
    pub budget: usize,
    /// Events after which the pass ends: a long queue of small events must not starve the rest of the core.
    pub max_events: usize,
}

impl Pass {
    /// A pass of `max_events` events within `budget` work units.
    pub fn new(max_events: usize, budget: usize) -> Self {
        Pass {
            events: 0,
            spent: 0,
            budget,
            max_events,
        }
    }

    /// A session without a slice: the short blocking bootstrap has no other event source to share with.
    pub fn unbounded() -> Self {
        Pass::new(usize::MAX, usize::MAX)
    }

    /// The pass is full: no further event may be delivered.
    pub fn full(&self) -> bool {
        self.events >= self.max_events || self.spent >= self.budget
    }
}

/// The driver side of a [`MonClient`] session: [`step`] owns the order, an implementation owns the transport.
///
/// * The blocking bootstrap owns its `std::net` sockets: it dials, reads and writes them inside the step.
/// * The daemon hands dial/close to its io_uring driver and leaves transport and timer to that driver (input arrives
///   through `Osd::on_bytes`, output is pulled by `Osd::poll_output` on writability, the timer runs in
///   `Osd::on_timer`), so it implements only the actions and the events.
pub trait MonSession {
    /// The client this step drives.
    fn mon(&mut self) -> &mut MonClient;

    /// Run one socket action the client queued (`Dial` / `Close`).
    fn mon_act(&mut self, c: monc::IoCmd);

    /// One client event; `pass` accounts it against the caller's work slice.
    fn mon_event(&mut self, ev: MonEvent, pass: &mut Pass) -> Flow;

    /// Move bytes between the client and its sockets: read every live connection into the client, then write the
    /// client's output. Default: nothing — a driver that feeds input through its own callback and pulls output on
    /// writability never runs the client's transport inside the step.
    fn mon_transport(&mut self) {}

    /// Run the client's timer if it is due. Default: nothing — the daemon runs it from its own timer pass, whose
    /// `next_timer` covers the client; a check here would rescan the client's timers on every step.
    fn mon_timer(&mut self) {}
}

/// One step: the socket actions the client queued, the transport, the client's timer, then its events.
pub fn step<S: MonSession>(s: &mut S, pass: &mut Pass) -> Step {
    let mut progress = false;
    while let Some(c) = s.mon().poll_io() {
        progress = true;
        s.mon_act(c);
    }
    s.mon_transport();
    s.mon_timer();
    while let Some(ev) = s.mon().poll_event() {
        progress = true;
        match s.mon_event(ev, pass) {
            Flow::More => {}
            flow => return Step { flow, progress },
        }
        if pass.full() {
            return Step {
                flow: Flow::Cut,
                progress,
            };
        }
    }
    Step {
        flow: Flow::More,
        progress,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Drives a real client without sockets: it records the stages the step runs and answers every dial with a
    /// closed connection (a client with no mon host queues one `AuthFailed` event instead).
    struct Fake {
        mc: MonClient,
        log: Vec<&'static str>,
        /// What the event pass ends with after the first event.
        stop: Flow,
    }

    impl Fake {
        fn new(mon: Option<&str>) -> Self {
            let mut cfg = monc::Config::new("osd.0", Some(test_key()));
            if let Some(mon) = mon {
                cfg.mon_host = monc::parse_mon_host(mon).unwrap();
            } else {
                // no auth method: `start` queues `AuthFailed`, one deterministic event
                cfg.methods = Vec::new();
            }
            let mut mc = MonClient::new(cfg);
            mc.start(Duration::ZERO);
            Fake {
                mc,
                log: Vec::new(),
                stop: Flow::More,
            }
        }
    }

    fn test_key() -> cephx::CryptoKey {
        cephx::CryptoKey::generate(
            cephx::KeyType::Aes256Krb5,
            denc::types::UTime::new(1_700_000_000, 0),
        )
        .unwrap()
    }

    impl MonSession for Fake {
        fn mon(&mut self) -> &mut MonClient {
            &mut self.mc
        }

        fn mon_act(&mut self, c: monc::IoCmd) {
            self.log.push("act");
            match c {
                monc::IoCmd::Dial { conn, .. } => self.mc.on_closed(conn, Duration::from_millis(1)),
                monc::IoCmd::Close { .. } => {}
            }
        }

        fn mon_event(&mut self, _ev: MonEvent, pass: &mut Pass) -> Flow {
            self.log.push("event");
            pass.events += 1;
            self.stop
        }

        fn mon_transport(&mut self) {
            self.log.push("transport");
        }

        fn mon_timer(&mut self) {
            self.log.push("timer");
        }
    }

    /// The step runs the client's socket actions first, then transport, timer and events — the order both drivers see.
    #[test]
    fn step_runs_the_client_stages_in_order() {
        let mut f = Fake::new(Some("v2:127.0.0.1:3300"));
        let st = step(&mut f, &mut Pass::unbounded());
        assert!(st.progress, "the dial was handled");
        let transport = f.log.iter().position(|s| *s == "transport").unwrap();
        let timer = f.log.iter().position(|s| *s == "timer").unwrap();
        assert!(transport > 0, "a socket action came first: {:?}", f.log);
        assert!(
            f.log[..transport].iter().all(|s| *s == "act"),
            "{:?}",
            f.log
        );
        assert!(transport < timer, "{:?}", f.log);
        assert!(
            f.log[timer + 1..].iter().all(|s| *s == "event"),
            "{:?}",
            f.log
        );
    }

    /// An event ends the step when the handler is done (`Done`) or when the pass is full (`Cut`).
    #[test]
    fn step_stops_on_done_and_on_a_full_pass() {
        let mut done = Fake::new(None);
        done.stop = Flow::Done;
        let st = step(&mut done, &mut Pass::unbounded());
        assert_eq!(st.flow, Flow::Done);
        assert!(st.progress);
        assert_eq!(done.log.iter().filter(|s| **s == "event").count(), 1);

        let mut cut = Fake::new(None);
        let st = step(&mut cut, &mut Pass::new(0, usize::MAX));
        assert_eq!(
            st.flow,
            Flow::Cut,
            "a zero-event pass cuts after the first event (the fullness check follows each event)"
        );
        assert!(st.progress);
    }
}
