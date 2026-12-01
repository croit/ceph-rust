// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `Config::park_unknown_reconnect`: an endpoint with one session table per worker (MDS core 2) whose kernel steers a
//! client's reconnect to a worker that does not hold the session. The connection parks with
//! `Event::ReconnectElsewhere` after authentication, moves mid-handshake (framing, crc or secure crypto state, auth
//! result, buffered input, the parked frame) to the worker that holds the session and resumes there as if the frame had
//! arrived there; or answers on the worker it reached (`resume_parked`: the normal SESSION_RESET).
mod common;
use common::*;
use denc::types::EntityName;
use msgr2::{auth::*, *};
use std::time::Duration;

const GID: u64 = 5555;

fn auth_client(mode: u32) -> Box<dyn AuthClientHandler> {
    Box::new(KeyedClient {
        key: vec![7; 16],
        secret: (0..64u8).collect(),
        modes: vec![mode],
        method: AUTH_METHOD_CEPHX,
    })
}

fn auth_server(mode: u32) -> Box<dyn AuthServerHandler> {
    Box::new(KeyedServer {
        peer_name: Some(EntityName::client(-1)),
        key: vec![7; 16],
        secret: (0..64u8).collect(),
        rounds: 0,
        done: 0,
        methods: vec![AUTH_METHOD_CEPHX],
        modes: vec![mode],
    })
}

/// A client and two workers of one MDS (same identity and address, own session tables).
fn setup(park: bool) -> (Node, Node, Node) {
    let c = Node::new(
        EntityName::CLIENT,
        GID as i64,
        1,
        PolicyTable::uniform(Policy::lossless_client(0)),
    );
    let worker = |seed| {
        let mut w = Node::new(
            EntityName::MDS,
            0,
            2,
            PolicyTable::uniform(Policy::stateful_server(0)),
        )
        .reseed(seed);
        w.cfg.bind_client_identity = true;
        w.cfg.park_unknown_reconnect = park;
        w
    };
    (c, worker(11), worker(22))
}

fn tids(evs: &[Event]) -> Vec<u64> {
    msgs(evs).iter().map(|m| m.header.tid).collect()
}

/// Session established on worker 1, one message each way; then the transport is lost and the client queues `2, 3`.
/// Returns the client (reconnecting) and its first connection's server end (closed).
fn established(
    c_node: &mut Node,
    w1: &mut Node,
    mode: u32,
    rng: &mut Rng,
) -> (Connection, Connection) {
    let mut c = c_node.dial_with(w1, auth_client(mode), t(0));
    let mut s = w1.accept_with(1, auth_server(mode), t(0));
    c.send_message(msg(1, 42, 10));
    exchange(&mut c, &mut s, t(1), rng, 50);
    assert_eq!(c.mode(), mode);
    assert_eq!(tids(&events(&mut s)), vec![1]);
    events(&mut c);
    s.send_message(msg(9, 43, 10));
    exchange(&mut c, &mut s, t(1), rng, 50);
    assert_eq!(tids(&events(&mut c)), vec![9]);
    c.on_closed(t(2));
    s.on_closed(t(2));
    events(&mut c);
    events(&mut s);
    c.send_message(msg(2, 42, 10));
    c.send_message(msg(3, 42, 10));
    c.on_connected(t(3));
    (c, s)
}

/// The reconnect reached worker 0: run its handshake there until it parks. The parked frame and every byte behind it
/// stay in the connection.
fn park_on(c: &mut Connection, w0: &mut Node, mode: u32, rng: &mut Rng) -> Connection {
    let mut wrong = w0.accept_with(1, auth_server(mode), t(3));
    exchange(c, &mut wrong, t(4), rng, 17);
    let evs = events(&mut wrong);
    assert_eq!(
        evs.last(),
        Some(&Event::ReconnectElsewhere { global_id: GID }),
        "{evs:?}"
    );
    assert_eq!(wrong.state(), ConnState::Connecting);
    assert!(
        wrong.next_timer().is_none(),
        "a parked connection runs no timer"
    );
    assert!(w0.table.is_empty(), "nothing answered on the wrong worker");
    wrong
}

fn move_to(wrong: Connection, to: &mut Node, now: Duration) -> Connection {
    let h = wrong.into_handoff().expect("parked");
    let id = to.id();
    Connection::from_handoff(h, id, to.cfg.clone(), to.table.clone(), now)
}

fn resumes_on_the_session_worker(mode: u32) {
    let (mut cn, mut w0, mut w1) = setup(true);
    let mut rng = Rng(5);
    let (mut c, _old) = established(&mut cn, &mut w1, mode, &mut rng);
    let wrong = park_on(&mut c, &mut w0, mode, &mut rng);
    let mut home = move_to(wrong, &mut w1, t(4));
    exchange(&mut c, &mut home, t(5), &mut rng, 17);
    let (ec, eh) = (events(&mut c), events(&mut home));
    assert!(!ec.contains(&Event::RemoteReset), "{ec:?}");
    assert!(connected(&ec).unwrap().resumed && connected(&eh).unwrap().resumed);
    assert_eq!(connected(&eh).unwrap().global_id, GID);
    assert_eq!(tids(&eh), vec![2, 3], "nothing lost, nothing twice");
    assert_eq!(home.mode(), mode);
    assert!(w0.table.is_empty() && w1.table.len() == 1);
    // the moved stream keeps its framing and crypto state in both directions
    home.send_message(msg(10, 43, 10));
    c.send_message(msg(4, 42, 10));
    exchange(&mut c, &mut home, t(6), &mut rng, 1000);
    assert_eq!(tids(&events(&mut home)), vec![4]);
    assert_eq!(tids(&events(&mut c)), vec![10]);
}

#[test]
fn crc_reconnect_on_another_worker_moves_to_the_session_worker() {
    resumes_on_the_session_worker(MODE_CRC);
}

#[test]
fn secure_reconnect_on_another_worker_moves_to_the_session_worker() {
    resumes_on_the_session_worker(MODE_SECURE);
}

/// The handshake and the parked frame arrive in single bytes: the park happens on the frame's last byte, the move
/// carries the decoder state with it, and the session worker resumes the stream.
#[test]
fn byte_by_byte_handshake_parks_and_moves() {
    for mode in [MODE_CRC, MODE_SECURE] {
        let (mut cn, mut w0, mut w1) = setup(true);
        let mut rng = Rng(9);
        let (mut c, _old) = established(&mut cn, &mut w1, mode, &mut rng);
        let mut wrong = w0.accept_with(1, auth_server(mode), t(3));
        exchange(&mut c, &mut wrong, t(4), &mut rng, 1);
        let evs = events(&mut wrong);
        assert_eq!(
            evs.last(),
            Some(&Event::ReconnectElsewhere { global_id: GID }),
            "{mode}: {evs:?}"
        );
        let mut home = move_to(wrong, &mut w1, t(4));
        exchange(&mut c, &mut home, t(5), &mut rng, 1);
        let (ec, eh) = (events(&mut c), events(&mut home));
        assert!(!ec.contains(&Event::RemoteReset), "{mode}: {ec:?}");
        assert!(connected(&eh).unwrap().resumed, "{mode}: {eh:?}");
        assert_eq!(tids(&eh), vec![2, 3], "{mode}");
        assert_eq!(home.state(), ConnState::Ready, "{mode}");
    }
}

/// No worker holds the session: the worker it reached answers after all, with the normal reset.
#[test]
fn resume_parked_answers_with_the_normal_reset() {
    for mode in [MODE_CRC, MODE_SECURE] {
        let (mut cn, mut w0, mut w1) = setup(true);
        let mut rng = Rng(3);
        let (mut c, _old) = established(&mut cn, &mut w1, mode, &mut rng);
        let mut wrong = park_on(&mut c, &mut w0, mode, &mut rng);
        wrong.resume_parked(t(4));
        exchange(&mut c, &mut wrong, t(5), &mut rng, 17);
        let ec = events(&mut c);
        assert!(ec.contains(&Event::RemoteReset), "{mode}: {ec:?}");
        assert!(connected(&events(&mut wrong)).is_some(), "{mode}");
        assert_eq!(
            w0.table.len(),
            1,
            "{mode}: a fresh session on the worker it reached"
        );
    }
}

/// The session ended on its worker while the connection was in flight: it does not park again, the session worker
/// answers with the reset.
#[test]
fn a_moved_connection_never_parks_twice() {
    let (mut cn, mut w0, mut w1) = setup(true);
    let mut rng = Rng(4);
    let (mut c, _old) = established(&mut cn, &mut w1, MODE_CRC, &mut rng);
    let wrong = park_on(&mut c, &mut w0, MODE_CRC, &mut rng);
    let mut gone = Node::new(
        EntityName::MDS,
        0,
        2,
        PolicyTable::uniform(Policy::stateful_server(0)),
    )
    .reseed(33);
    gone.cfg.bind_client_identity = true;
    gone.cfg.park_unknown_reconnect = true;
    let mut home = move_to(wrong, &mut gone, t(4));
    let eh = events(&mut home);
    assert!(
        !eh.iter()
            .any(|e| matches!(e, Event::ReconnectElsewhere { .. })),
        "{eh:?}"
    );
    exchange(&mut c, &mut home, t(5), &mut rng, 17);
    assert!(events(&mut c).contains(&Event::RemoteReset));
}

/// Without the switch nothing changes: the reconnect on the wrong worker is answered there with the reset.
#[test]
fn without_the_switch_the_wrong_worker_resets() {
    let (mut cn, mut w0, mut w1) = setup(false);
    let mut rng = Rng(5);
    let (mut c, _old) = established(&mut cn, &mut w1, MODE_CRC, &mut rng);
    let mut wrong = w0.accept_with(1, auth_server(MODE_CRC), t(3));
    exchange(&mut c, &mut wrong, t(4), &mut rng, 17);
    assert!(events(&mut c).contains(&Event::RemoteReset));
    assert!(
        !events(&mut wrong)
            .iter()
            .any(|e| matches!(e, Event::ReconnectElsewhere { .. }))
    );
}

/// A known session is resumed where it is held: no park.
#[test]
fn a_reconnect_to_the_session_worker_does_not_park() {
    let (mut cn, _w0, mut w1) = setup(true);
    let mut rng = Rng(6);
    let (mut c, _old) = established(&mut cn, &mut w1, MODE_SECURE, &mut rng);
    let mut s = w1.accept_with(1, auth_server(MODE_SECURE), t(3));
    exchange(&mut c, &mut s, t(4), &mut rng, 17);
    let es = events(&mut s);
    assert!(connected(&es).unwrap().resumed, "{es:?}");
    assert_eq!(tids(&es), vec![2, 3]);
}

/// `Config::park_client_ident`: a fresh messenger session (CLIENT_IDENT) parks too. With no session elsewhere it is
/// accepted where it landed; a second fresh session of the same client (its messenger reset) that lands on another
/// worker moves to the first and replaces the session there, as one table would (nothing dropped, no reset).
#[test]
fn a_fresh_session_parks_and_moves_to_the_client_worker() {
    let (mut cn, mut w0, mut w1) = setup(true);
    w0.cfg.park_client_ident = true;
    w1.cfg.park_client_ident = true;
    let mut rng = Rng(9);
    let mode = 1;
    let mut c = cn.dial_with(&w0, auth_client(mode), t(0));
    let mut s = w0.accept_with(1, auth_server(mode), t(0));
    exchange(&mut c, &mut s, t(1), &mut rng, 50);
    let evs = events(&mut s);
    assert_eq!(evs.last(), Some(&Event::ReconnectElsewhere { global_id: GID }), "{evs:?}");
    s.resume_parked(t(1));
    c.send_message(msg(1, 42, 10));
    exchange(&mut c, &mut s, t(1), &mut rng, 50);
    assert_eq!(tids(&events(&mut s)), vec![1]);
    // The client's messenger resets: a new client instance of the same global id lands on worker 1.
    let mut reset = Node::new(
        EntityName::CLIENT,
        GID as i64,
        1,
        PolicyTable::uniform(Policy::lossless_client(0)),
    )
    .reseed(77);
    let mut c2 = reset.dial_with(&w1, auth_client(mode), t(2));
    let mut wrong = w1.accept_with(1, auth_server(mode), t(2));
    exchange(&mut c2, &mut wrong, t(3), &mut rng, 50);
    let evs = events(&mut wrong);
    assert_eq!(evs.last(), Some(&Event::ReconnectElsewhere { global_id: GID }), "{evs:?}");
    assert!(w1.table.is_empty(), "nothing answered on the wrong worker");
    let mut home = move_to(wrong, &mut w0, t(3));
    c2.send_message(msg(2, 42, 10));
    exchange(&mut c2, &mut home, t(4), &mut rng, 50);
    let (ec, eh) = (events(&mut c2), events(&mut home));
    assert!(!ec.contains(&Event::RemoteReset), "{ec:?}");
    assert_eq!(connected(&eh).unwrap().global_id, GID);
    assert_eq!(tids(&eh), vec![2]);
}
