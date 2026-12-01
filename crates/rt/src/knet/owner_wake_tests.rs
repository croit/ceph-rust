// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Idle owner wake: a request that arrives while the owner sleeps must end that sleep through a completion of the
//! owner's own knet ring. The ring is `SINGLE_ISSUER | DEFER_TASKRUN`, so an arrival is queued as deferred task work
//! that is run by the owner's own `io_uring_enter` only: a sleep that is not that enter cannot have the completion.
use super::bind_free;
use crate::knet::{KCfg, KNet, Steer};
use crate::stream::{Driver, IoCmd};
use bytes::Bytes;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The one connection of the idle rounds.
const CONN: u64 = 1;
const ROUNDS: usize = 1000;
/// The owner's idle sleep. A front end that slept in its ring is woken by the completion itself; the timeout only
/// bounds a sleep that nothing ends.
const SLEEP: Duration = Duration::from_millis(100);
/// Liveness bound of the test-side handshakes (announcement, deferred work). It guards the test, never the code.
const LIMIT: Duration = Duration::from_secs(10);

/// Request/reply driver of the idle rounds: it answers whatever arrives with the same bytes.
#[derive(Default)]
struct Echo {
    out: VecDeque<Bytes>,
    notified: bool,
    accepted: bool,
    closed: bool,
}

impl Driver for Echo {
    fn on_accept(&mut self, _: usize, _: SocketAddr, _: Duration) -> Option<u64> {
        self.accepted = true;
        Some(CONN)
    }
    fn on_connected(&mut self, _: u64, _: Duration) {}
    fn on_dial_failed(&mut self, _: u64, _: bool, _: Duration) {}
    fn on_closed(&mut self, _: u64, _: Duration) {
        self.closed = true;
    }
    fn on_bytes(&mut self, _: u64, data: &[u8], _: Duration) {
        self.out.push_back(Bytes::copy_from_slice(data));
    }
    fn poll_io(&mut self) -> Option<IoCmd> {
        None
    }
    fn poll_output_chunks(&mut self, conn: u64) -> Vec<Bytes> {
        self.notified = false;
        if conn == CONN {
            self.out.drain(..).collect()
        } else {
            Vec::new()
        }
    }
    fn poll_output_ready(&mut self) -> Option<u64> {
        if self.out.is_empty() || self.notified {
            None
        } else {
            self.notified = true;
            Some(CONN)
        }
    }
}

#[test]
fn a_producer_wake_ends_a_wait_without_a_deadline() {
    let (_, mut fds) = bind_free(1, &Steer::Hash, 128);
    let mut net = KNet::new(KCfg::default(), fds.remove(0)).unwrap();
    let wake = crate::wake::Wake::new().unwrap();
    net.set_wake(wake.clone());
    // A stop signal or admin handoff can ring the eventfd before the owner
    // enters the kernel. The first wait submits the read with the value pending.
    wake.ring();
    let waited = net.wait_if(Duration::MAX, || true).unwrap();
    assert!(!waited.timed_out);
}

/// 1000 idle request/reply rounds on one connection. The peer writes its request only after the owner announced the
/// sleep and only when the owner's pass found nothing, and the owner waits for the kernel to queue that arrived
/// request as deferred work of this ring before it sleeps: every sleep starts with a deferred item pending, the state
/// whose work only the ring's own enter runs. A sleep ended by the ring has that completion in the CQ when it returns;
/// a sleep ended by anything else (its timeout, a wait outside the ring) does not. Each such sleep is counted, and the
/// count must be zero.
#[test]
fn idle_owner_sleep_is_ended_by_a_ring_completion_with_deferred_work_pending() {
    let (ports, mut fds) = bind_free(1, &Steer::Hash, 128);
    let mut n = KNet::new(KCfg::default(), fds.remove(0)).unwrap();
    assert_eq!(
        n.ring_mode, "single-issuer+defer-taskrun",
        "the ring runs completion task work in its owner's own enter only (DEFER_TASKRUN); a fallback mode runs it \
         elsewhere and would hide what this test measures"
    );
    let mut d = Echo::default();
    // Round + 1 the owner is about to sleep in (0: none yet); the peer writes after it and stops with `stopped`.
    let going_idle = Arc::new(AtomicUsize::new(0));
    let stopped = Arc::new(AtomicBool::new(false));
    let limit = LIMIT.as_secs();
    let (peer_idle, peer_stopped) = (going_idle.clone(), stopped.clone());
    let peer = std::thread::spawn(move || {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, ports[0])).unwrap();
        s.set_nodelay(true).unwrap();
        s.set_read_timeout(Some(LIMIT)).unwrap();
        for round in 0..ROUNDS {
            let until = Instant::now() + LIMIT;
            while peer_idle.load(Ordering::Acquire) <= round {
                if peer_stopped.load(Ordering::Acquire) {
                    return;
                }
                assert!(
                    Instant::now() < until,
                    "WARNING TIMEOUT idle announcement exceeded {limit}s (round {round})"
                );
                std::hint::spin_loop();
            }
            let request = (round as u64).to_le_bytes();
            s.write_all(&request).unwrap();
            let mut reply = [0u8; 8];
            if let Err(error) = s.read_exact(&mut reply) {
                eprintln!("WARNING TIMEOUT idle reply exceeded {limit}s (round {round}): {error}");
                panic!("round {round}: idle reply: {error}");
            }
            assert_eq!(reply, request, "round {round}: the reply is the request");
        }
    });
    let t0 = Instant::now();
    let mut sleeps_not_ended_by_a_ring_completion = 0;
    let mut round = 0;
    while round < ROUNDS {
        // Enter idle: serve everything until a pass finds nothing (the accept of round 0, the reply of the round before).
        let idle_until = Instant::now() + LIMIT;
        loop {
            let mut work = n.poll(&mut d, t0.elapsed());
            work |= n.flush_out(&mut d);
            n.submit();
            if !work && d.accepted {
                break;
            }
            assert!(
                Instant::now() < idle_until,
                "WARNING TIMEOUT idle entry exceeded {limit}s (round {round}, accepted {})",
                d.accepted
            );
        }
        // Announce the sleep: the peer writes its request after this, so the pass above cannot have seen it. Then wait,
        // without entering the ring, until the kernel queued the arrived request as deferred work of this ring: the
        // owner now sleeps with that item pending.
        going_idle.store(round + 1, Ordering::Release);
        let until = Instant::now() + LIMIT;
        while !n.ring.submission().taskrun() {
            assert!(
                Instant::now() < until,
                "WARNING TIMEOUT deferred work exceeded {limit}s (round {round})"
            );
            std::hint::spin_loop();
        }
        {
            let mut cq = n.ring.completion();
            cq.sync();
            assert!(
                cq.is_empty(),
                "round {round}: the request is deferred work only, no completion is posted before the sleep"
            );
        }
        // The owner's idle sleep: one enter of its own ring with GETEVENTS, which runs the deferred task work of the
        // arrived request, so that request's completion is in the CQ when the sleep returns.
        let waited = n.wait_if(SLEEP, || true);
        assert!(
            waited.is_some(),
            "round {round}: the owner sleeps; nothing was announced to it"
        );
        let ended_by_a_ring_completion = {
            let mut cq = n.ring.completion();
            cq.sync();
            !cq.is_empty()
        };
        // Serve the request the sleep was waiting for, then answer it.
        let mut served = n.poll(&mut d, t0.elapsed());
        served |= n.flush_out(&mut d);
        n.submit();
        assert!(
            served,
            "round {round}: the owner woke without the request it slept on"
        );
        round += 1;
        if !ended_by_a_ring_completion {
            sleeps_not_ended_by_a_ring_completion += 1;
            eprintln!(
                "round {round}: the sleep ended without a ring completion ({waited:?}, completion queue empty) \
                 while the request was queued"
            );
            stopped.store(true, Ordering::Release);
            // One violation already breaks the property; every further round would block for the whole sleep.
            break;
        }
    }
    peer.join().unwrap();
    assert_eq!(
        sleeps_not_ended_by_a_ring_completion, 0,
        "an owner sleep ended without a completion of its ring while the request was already queued: the deferred \
         work of the ring must end the sleep, in the owner's own enter, not a wait outside the ring and no timer"
    );
    assert!(!d.closed, "the connection stayed open through the rounds");
    drop(n);
}
