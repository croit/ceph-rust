// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Auth-handler contract tests: distinct verified cephx client global ids and
//! signature keys may not exchange lossless sessions using visible addr/cookies.
mod common;
use common::*;
use denc::types::EntityName;
use msgr2::{auth::*, *};
#[derive(Debug)]
struct VerifiedClient {
    inner: KeyedServer,
    global_id: u64,
}
impl AuthServerHandler for VerifiedClient {
    fn supported_methods(&self, peer: u8) -> Vec<u32> {
        self.inner.supported_methods(peer)
    }
    fn supported_modes(&self, peer: u8, method: u32) -> Vec<u32> {
        self.inner.supported_modes(peer, method)
    }
    fn handle_auth_request(
        &mut self,
        peer: u8,
        more: bool,
        method: u32,
        mode: u32,
        payload: &[u8],
    ) -> AuthServerStep {
        match self
            .inner
            .handle_auth_request(peer, more, method, mode, payload)
        {
            AuthServerStep::Done {
                reply,
                peer_name,
                secrets,
                ..
            } => AuthServerStep::Done {
                reply,
                peer_name,
                secrets,
                global_id: self.global_id,
            },
            other => other,
        }
    }
}
fn client(key: u8) -> Box<dyn AuthClientHandler> {
    Box::new(KeyedClient {
        key: vec![key; 16],
        secret: vec![],
        modes: vec![MODE_CRC],
        method: AUTH_METHOD_CEPHX,
    })
}
fn server(global_id: u64, key: u8) -> Box<dyn AuthServerHandler> {
    Box::new(VerifiedClient {
        global_id,
        inner: KeyedServer {
            peer_name: Some(EntityName::client(-1)),
            key: vec![key; 16],
            secret: vec![],
            rounds: 0,
            done: 0,
            methods: vec![AUTH_METHOD_CEPHX],
            modes: vec![MODE_CRC],
        },
    })
}
fn nodes(binding: bool) -> (Node, Node) {
    let (a, mut b) = (
        Node::new(
            EntityName::CLIENT,
            5555,
            1,
            PolicyTable::uniform(Policy::lossless_client(0)),
        ),
        Node::new(
            EntityName::MDS,
            0,
            2,
            PolicyTable::uniform(Policy::stateful_server(0)),
        ),
    );
    assert!(!b.cfg.bind_client_identity);
    b.cfg.bind_client_identity = binding;
    (a, b)
}
#[test]
fn authenticated_client_ident_binds_global_id_before_session_creation() {
    let (mut a, mut b) = nodes(true);
    let mut c = a.dial_with(&b, client(9), t(0));
    let mut s = b.accept_with(1, server(9999, 9), t(0));
    exchange(&mut c, &mut s, t(1), &mut Rng(11), 97);
    let es = events(&mut s);
    assert!(connected(&es).is_none());
    assert!(es.iter().any(|e|matches!(e,Event::Fault(FaultReason::Protocol(m)) if m.contains("authenticated client global id"))));
    assert!(b.table.is_empty());
}
#[test]
fn another_authenticated_client_cannot_adopt_addrvec_or_reconnect_visible_cookie() {
    let (mut a, mut b) = nodes(true);
    let mut c = a.dial_with(&b, client(5), t(0));
    let mut s = b.accept_with(1, server(5555, 5), t(0));
    exchange(&mut c, &mut s, t(1), &mut Rng(7), 97);
    assert!(connected(&events(&mut s)).is_some());
    events(&mut c);
    s.send_message(Message {
        msg_type: 26,
        tid: 91,
        front: b"private victim reply".to_vec(),
        ..Message::default()
    });
    let before = b.table.info(&a.addrs).unwrap();
    assert_eq!(before.unsent, 1);
    let mut attacker = Node::new(
        EntityName::CLIENT,
        9999,
        1,
        PolicyTable::uniform(Policy::lossless_client(0)),
    );
    let mut attack = attacker.dial_with(&b, client(9), t(2));
    let mut accepted = b.accept_with(2, server(9999, 9), t(2));
    exchange(&mut attack, &mut accepted, t(3), &mut Rng(13), 97);
    let es = events(&mut accepted);
    assert!(connected(&es).is_none());
    assert!(es.iter().any(|e|matches!(e,Event::Fault(FaultReason::Protocol(m)) if m.contains("another authenticated client"))));
    assert!(msgs(&events(&mut attack)).is_empty());
    assert_eq!(b.table.info(&a.addrs).unwrap().unsent, 1);
    assert_eq!(b.table.carrier(&a.addrs), Some(s.id()));
    c.on_closed(t(4));
    s.on_closed(t(4));
    events(&mut c);
    events(&mut s);
    // Carry the victim's visible reconnect cookie/sequence in a connection
    // authenticated with another client's independent signature key.
    attacker.table = a.table.clone();
    attacker.next_id = 100;
    let mut attack = attacker.dial_with(&b, client(9), t(5));
    let mut accepted = b.accept_with(3, server(9999, 9), t(5));
    exchange(&mut attack, &mut accepted, t(6), &mut Rng(17), 97);
    let es = events(&mut accepted);
    assert!(connected(&es).is_none());
    assert!(es.iter().any(|e|matches!(e,Event::Fault(FaultReason::Protocol(m)) if m.contains("another authenticated client"))),"{es:?}");
    assert!(msgs(&events(&mut attack)).is_empty());
    assert_eq!(b.table.info(&a.addrs).unwrap().unsent, 1);
    assert!(b.table.carrier(&a.addrs).is_none());
}

#[test]
fn default_allows_client_ident_with_another_global_id() {
    let (mut a, mut b) = nodes(false);
    let mut c = a.dial_with(&b, client(9), t(0));
    let mut s = b.accept_with(1, server(9999, 9), t(0));
    exchange(&mut c, &mut s, t(1), &mut Rng(11), 97);
    assert!(connected(&events(&mut s)).is_some());
}

#[test]
fn default_allows_another_authenticated_client_to_resume_visible_session() {
    let (mut a, mut b) = nodes(false);
    let mut c = a.dial_with(&b, client(5), t(0));
    let mut s = b.accept_with(1, server(5555, 5), t(0));
    exchange(&mut c, &mut s, t(1), &mut Rng(7), 97);
    assert!(connected(&events(&mut s)).is_some());
    events(&mut c);
    c.on_closed(t(2));
    s.on_closed(t(2));
    events(&mut c);
    events(&mut s);
    let mut c = a.dial_with(&b, client(9), t(3));
    let mut s = b.accept_with(2, server(9999, 9), t(3));
    exchange(&mut c, &mut s, t(4), &mut Rng(17), 97);
    assert!(connected(&events(&mut s)).is_some());
}

#[test]
fn default_allows_client_ident_for_another_authenticated_clients_addrvec() {
    let (mut a, mut b) = nodes(false);
    let mut c = a.dial_with(&b, client(5), t(0));
    let mut s = b.accept_with(1, server(5555, 5), t(0));
    exchange(&mut c, &mut s, t(1), &mut Rng(7), 97);
    assert!(connected(&events(&mut s)).is_some());
    events(&mut c);
    let mut attacker = Node::new(
        EntityName::CLIENT,
        9999,
        1,
        PolicyTable::uniform(Policy::lossless_client(0)),
    );
    let mut attack = attacker.dial_with(&b, client(9), t(2));
    let mut accepted = b.accept_with(2, server(9999, 9), t(2));
    exchange(&mut attack, &mut accepted, t(3), &mut Rng(13), 97);
    let es = events(&mut accepted);
    assert!(connected(&es).is_some(), "{es:?}");
}

// ---- the OSD's public (client-facing) messenger: `bind_client_identity` on (services/osd/osd/src/osd.rs)

/// The OSD public messenger: `PolicyTable::osd_public()` (lossy registered-server sessions for clients by default)
/// plus, with `osd_placement`, the lossless CLIENT policy the OSD adds. `binding` = the OSD's
/// `bind_client_identity`, which is on for this messenger in production.
fn osd_public(binding: bool, lossless_clients: bool) -> Node {
    let mut pol = PolicyTable::osd_public();
    if lossless_clients {
        pol.by_type
            .push((EntityName::CLIENT, Policy::stateful_server(0)));
    }
    let mut b = Node::new(EntityName::OSD, 0, 2, pol);
    assert!(!b.cfg.bind_client_identity);
    b.cfg.bind_client_identity = binding;
    b
}

/// A client node of these tests. Every one advertises the same address vector (`addr(1, 6800, 99)`), so two of them
/// collide in the session lookup exactly like a client that learned another client's advertised addresses.
fn client_node(num: i64, lossless: bool) -> Node {
    let p = if lossless {
        Policy::lossless_client(0)
    } else {
        Policy::lossy_client(0)
    };
    Node::new(EntityName::CLIENT, num, 1, PolicyTable::uniform(p))
}

/// OSD public messenger with lossless client sessions: a session belongs to the client that authenticated it. Another
/// authenticated client cannot adopt it with a fresh CLIENT_IDENT nor resume it with the victim's visible cookie and
/// sequences; the victim keeps its carrier and its owed reply, and its own reconnect still resumes the session.
#[test]
fn osd_public_lossless_session_belongs_to_the_authenticated_client() {
    let mut a = client_node(5555, true);
    let mut b = osd_public(true, true);
    let mut c = a.dial_with(&b, client(5), t(0));
    let mut s = b.accept_with(1, server(5555, 5), t(0));
    exchange(&mut c, &mut s, t(1), &mut Rng(7), 97);
    assert!(connected(&events(&mut s)).is_some());
    events(&mut c);
    // a reply the OSD owes this client
    s.send_message(Message {
        msg_type: 26,
        tid: 91,
        front: b"private victim reply".to_vec(),
        ..Message::default()
    });
    assert_eq!(b.table.info(&a.addrs).unwrap().unsent, 1);

    // (1) fresh CLIENT_IDENT claiming the victim's address vector, authenticated as another client: the ownership
    // guard fires (the gid matches that client's own authentication), the victim is untouched.
    let mut attacker = client_node(9999, true);
    let mut attack = attacker.dial_with(&b, client(9), t(2));
    let mut accepted = b.accept_with(2, server(9999, 9), t(2));
    exchange(&mut attack, &mut accepted, t(3), &mut Rng(13), 97);
    let es = events(&mut accepted);
    assert!(
        connected(&es).is_none(),
        "another client must not adopt the session: {es:?}"
    );
    assert!(
        es.iter()
            .any(|e| matches!(e, Event::Fault(FaultReason::Protocol(m))
            if m.contains("another authenticated client"))),
        "{es:?}"
    );
    assert!(
        msgs(&events(&mut attack)).is_empty(),
        "no private reply for the attacker"
    );
    assert_eq!(b.table.carrier(&a.addrs), Some(s.id()), "victim's carrier");
    let info = b.table.info(&a.addrs).unwrap();
    assert_eq!((info.unsent, info.peer_name.num), (1, 5555));

    // (2) the victim's cookie and sequences carried by a connection authenticated as another client: SESSION_RECONNECT
    // is refused too, and nothing is replayed to it.
    c.on_closed(t(4));
    s.on_closed(t(4));
    events(&mut c);
    events(&mut s);
    attacker.table = a.table.clone();
    attacker.next_id = 100;
    let mut attack = attacker.dial_with(&b, client(9), t(5));
    let mut accepted = b.accept_with(3, server(9999, 9), t(5));
    exchange(&mut attack, &mut accepted, t(6), &mut Rng(17), 97);
    let es = events(&mut accepted);
    assert!(connected(&es).is_none(), "{es:?}");
    assert!(
        es.iter()
            .any(|e| matches!(e, Event::Fault(FaultReason::Protocol(m))
            if m.contains("another authenticated client"))),
        "{es:?}"
    );
    assert!(
        msgs(&events(&mut attack)).is_empty(),
        "no replay to the attacker"
    );
    assert_eq!(
        b.table.info(&a.addrs).unwrap().unsent,
        1,
        "the owed reply stays with the victim"
    );
    assert!(b.table.carrier(&a.addrs).is_none());

    // (3) compat: the same authenticated client reconnects, resumes the session and receives the owed reply.
    let mut c = a.dial_with(&b, client(5), t(7));
    let mut s = b.accept_with(4, server(5555, 5), t(7));
    exchange(&mut c, &mut s, t(8), &mut Rng(19), 97);
    let mut es = events(&mut s);
    assert!(
        connected(&es).is_some(),
        "the same client resumes its session: {es:?}"
    );
    es.extend(events(&mut c));
    let got = msgs(&es);
    assert!(
        got.iter()
            .any(|m| m.header.tid == 91 && m.front[..] == b"private victim reply"[..]),
        "the victim's owed reply is replayed: {es:?}"
    );
}

/// OSD public messenger with the default lossy client sessions: another authenticated client claiming the victim's
/// address vector (and a global sequence the lookup accepts) must not replace the victim's live session or supersede
/// its carrier. A lossy session is established with a fresh CLIENT_IDENT (no server cookie, so no SESSION_RECONNECT),
/// which is the lossy form of the same adoption; the same client re-dialing still replaces its own session.
#[test]
fn osd_public_lossy_session_belongs_to_the_authenticated_client() {
    let mut a = client_node(5555, false);
    let mut b = osd_public(true, false);
    let mut c = a.dial_with(&b, client(5), t(0));
    let mut s = b.accept_with(1, server(5555, 5), t(0));
    exchange(&mut c, &mut s, t(1), &mut Rng(7), 97);
    assert!(connected(&events(&mut s)).is_some());
    events(&mut c);

    // a foreign owner with the same address vector and the victim's global sequence: Fresh would replace the session
    // and supersede its carrier
    let mut attacker = client_node(9999, false);
    attacker.table = a.table.clone();
    attacker.next_id = 100;
    let mut attack = attacker.dial_with(&b, client(9), t(2));
    let mut accepted = b.accept_with(2, server(9999, 9), t(2));
    exchange(&mut attack, &mut accepted, t(3), &mut Rng(13), 97);
    let es = events(&mut accepted);
    assert!(
        connected(&es).is_none(),
        "a foreign owner must not replace the session: {es:?}"
    );
    assert!(
        es.iter()
            .any(|e| matches!(e, Event::Fault(FaultReason::Protocol(m))
            if m.contains("another authenticated client"))),
        "{es:?}"
    );
    assert_eq!(
        b.table.carrier(&a.addrs),
        Some(s.id()),
        "the victim's live carrier is untouched"
    );
    assert_eq!(b.table.info(&a.addrs).unwrap().peer_name.num, 5555);
    // the victim's connection still carries messages
    c.send_message(Message {
        msg_type: 27,
        tid: 92,
        front: b"still here".to_vec(),
        ..Message::default()
    });
    exchange(&mut c, &mut s, t(3), &mut Rng(23), 97);
    assert!(
        msgs(&events(&mut s)).iter().any(|m| m.header.tid == 92),
        "the victim's link still works"
    );

    // a CLIENT_IDENT claiming the victim's gid under another client's key is refused before the session lookup
    let mut impostor = Node::new(
        EntityName::CLIENT,
        5555,
        1,
        PolicyTable::uniform(Policy::lossy_client(0)),
    );
    let mut imp = impostor.dial_with(&b, client(9), t(4));
    let mut imp_srv = b.accept_with(3, server(9999, 9), t(4));
    exchange(&mut imp, &mut imp_srv, t(5), &mut Rng(29), 97);
    let es = events(&mut imp_srv);
    assert!(connected(&es).is_none(), "{es:?}");
    assert!(
        es.iter()
            .any(|e| matches!(e, Event::Fault(FaultReason::Protocol(m))
            if m.contains("authenticated client global id"))),
        "{es:?}"
    );
    assert_eq!(
        b.table.carrier(&a.addrs),
        Some(s.id()),
        "still the victim's carrier"
    );

    // compat: the same client re-dials (lossy: a fresh CLIENT_IDENT replaces its own session)
    c.on_closed(t(6));
    s.on_closed(t(6));
    events(&mut c);
    events(&mut s);
    let mut c = a.dial_with(&b, client(5), t(7));
    let mut s = b.accept_with(4, server(5555, 5), t(7));
    exchange(&mut c, &mut s, t(8), &mut Rng(31), 97);
    let es = events(&mut s);
    assert!(
        connected(&es).is_some(),
        "the same client replaces its lossy session: {es:?}"
    );
    assert_eq!(b.table.carrier(&a.addrs), Some(s.id()));
}
