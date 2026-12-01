// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Per-core network counters of the OSD (`ceph tell osd.N dump_net_cores`).
//!
//! One benchmark run that leaves one OSD core busy while its siblings idle has to name its reason, and "core 3 got more
//! bytes" alone does not: a core can receive more because it owns more peer-OSD sessions, because a connection landed on
//! another core and is relayed (its socket bytes are read and written here, its session lives elsewhere), because
//! accept-time placement ([`crate::osd::Osd::on_accept`], `rt::place`) moved public connections onto it, or because a
//! dial could not bind a steered source port. Each of those is counted separately, on the core that does the work.
//!
//! Every counter is a plain `u64` of the core that owns the connection, the accept or the dial (no atomic, no lock, no
//! allocation on a data path: one add per received and per sent run, one per decoded message). What a core cannot see
//! itself (accept-time placement and the source-port outcome are decisions of the transport) arrives through the
//! driver callbacks `net_placed` / `net_dial_steered` (`rt::stream::Driver`).
//!
//! The merged document's fields are documented on [`net_cores_doc`].
use crate::backend::Backend;
use crate::osd::{Link, MON_BASE, MsgrId, Osd, Purpose};
use denc::types::EntityName;
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Kinds of connection, as `dump_net_cores` counts them (`conns` keys); the discriminant is the index in `conns`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A public-messenger link that is not the mgr: a client session (also an OSD that is our client).
    Client = 0,
    /// A link to another OSD (cluster or heartbeat messenger, or one still in its handshake).
    PeerOsd = 1,
    /// A connection of the embedded mon client.
    Mon = 2,
    /// The link to the mgr.
    Mgr = 3,
    /// Anything else: a non-OSD entity on a cluster-side listener, before it is refused.
    Other = 4,
}

impl Kind {
    /// Number of kinds (`conns` fields).
    const COUNT: usize = 5;

    /// Index of the kind in the `rx_bytes` / `tx_bytes` / `rx_msgs` arrays (`client`, `peer_osd`, `mon_mgr`).
    /// `None` = the kind has no byte key (its traffic is not counted).
    fn slot(self) -> Option<usize> {
        match self {
            Kind::Client => Some(0),
            Kind::PeerOsd => Some(1),
            Kind::Mon | Kind::Mgr => Some(2),
            Kind::Other => None,
        }
    }

    /// Kind of a live link of this core (the mon client's ids and a relayed socket are decided before the link).
    /// "Peer OSD" is the messenger's own rule ([`Osd::cluster_peer_osd`](crate::osd::Osd::cluster_peer_osd)): a cluster
    /// link whose entity is an OSD.
    fn of_link(l: &Link) -> Kind {
        if l.purpose == Purpose::Mgr {
            return Kind::Mgr;
        }
        if l.cluster_peer_osd().is_some() {
            return Kind::PeerOsd;
        }
        if l.msgr == MsgrId::Public {
            return Kind::Client;
        }
        // a cluster-side listener serves OSDs only (a non-OSD entity is refused there); a link in its handshake has no
        // entity yet
        match l.peer.as_ref().map(|p| p.name.ty) {
            Some(EntityName::OSD) | None => Kind::PeerOsd,
            Some(_) => Kind::Other,
        }
    }
}

/// Cumulative network counters of one OSD core (`dump_net_cores`), owned by that core.
///
/// A relayed peer connection is counted twice, by different cores and for different facts: the core that owns its
/// *socket* counts the bytes and messages it reads and writes ([`rx`](Self::rx), [`tx`](Self::tx),
/// [`msg`](Self::msg)), the core that owns its *session* counts the connection in `conns` / `peers_in`.
#[derive(Debug, Default)]
pub(crate) struct NetCores {
    /// Received bytes per [`Kind::slot`].
    pub(crate) rx_bytes: [u64; 3],
    /// Bytes handed to the transport for sending per [`Kind::slot`].
    pub(crate) tx_bytes: [u64; 3],
    /// Messages decoded for this core per [`Kind::slot`] (monitor messages arrive through the mon client).
    pub(crate) rx_msgs: [u64; 3],
    /// Sockets accepted on this core and kept here, handed to another core, or adopted from another core
    /// (accept-time placement).
    pub(crate) accepted: u64,
    pub(crate) handoff_sent: u64,
    pub(crate) handoff_recv: u64,
    /// Inbound peer OSD connections that reached their steered core without a relay (the peer's session core is this
    /// core), and those that needed a hand-off to another core (counted by the landing core).
    pub(crate) in_direct: u64,
    pub(crate) in_relayed: u64,
    /// Outbound dials that asked for a steered source port (`Osd::dial_owner` named an owner): the port class was
    /// bound, or no usable port was left and the dial fell back to an automatic one.
    pub(crate) dial_port_ok: u64,
    pub(crate) dial_port_fallback: u64,
}

impl NetCores {
    /// A received chunk of `n` bytes on a connection of `kind`.
    #[inline]
    pub(crate) fn rx(&mut self, kind: Kind, n: usize) {
        if let Some(i) = kind.slot() {
            self.rx_bytes[i] += n as u64;
        }
    }

    /// `n` bytes of a connection of `kind` handed to the transport for sending.
    #[inline]
    pub(crate) fn tx(&mut self, kind: Kind, n: usize) {
        if let Some(i) = kind.slot() {
            self.tx_bytes[i] += n as u64;
        }
    }

    /// One message decoded for a connection of `kind`.
    #[inline]
    pub(crate) fn msg(&mut self, kind: Kind) {
        if let Some(i) = kind.slot() {
            self.rx_msgs[i] += 1;
        }
    }
}

impl<B: Backend> Osd<B> {
    /// Kind of connection `conn` on this core (`dump_net_cores`): mon ids, the mgr link, a relayed socket (its pipe) or
    /// the link's own classification.
    pub(crate) fn net_kind(&self, conn: u64) -> Kind {
        if conn & MON_BASE != 0 {
            return Kind::Mon;
        }
        if let Some(l) = self.links.get(&conn) {
            return Kind::of_link(l);
        }
        // a relayed peer connection: its socket is this core's, its session is another core's
        if self.pipes.z.contains_key(&conn) {
            return Kind::PeerOsd;
        }
        Kind::Other
    }

    /// One received chunk of `conn`: one add on the receive path (`dump_net_cores`).
    #[inline]
    pub(crate) fn net_rx(&mut self, conn: u64, n: usize) {
        let k = self.net_kind(conn);
        self.perf.net.rx(k, n);
    }

    /// `n` bytes of `conn` handed to the transport for sending (`dump_net_cores`).
    #[inline]
    pub(crate) fn net_tx(&mut self, conn: u64, n: usize) {
        if n != 0 {
            let k = self.net_kind(conn);
            self.perf.net.tx(k, n);
        }
    }

    /// The transport filled the segment loan of `conn`: its bytes arrive here, not through [`Osd::on_bytes`]
    /// (`dump_net_cores`).
    pub(crate) fn net_rx_loan(&mut self, conn: u64) {
        let n = self
            .links
            .get_mut(&conn)
            .map_or(0, |l| std::mem::take(&mut l.rx_loan));
        if n != 0 {
            self.net_rx(conn, n);
        }
    }

    /// One message decoded for `conn` (`dump_net_cores`; the mon client reports its own).
    #[inline]
    pub(crate) fn net_msg(&mut self, conn: u64) {
        let k = self.net_kind(conn);
        self.perf.net.msg(k);
    }

    /// Accept-time placement (`rt::stream::Driver::net_placed`): the socket accepted here stays on this core.
    pub fn note_net_kept(&mut self) {
        self.perf.net.accepted += 1;
    }

    /// Accept-time placement: the socket accepted here goes to another core (the least loaded).
    pub fn note_net_place_away(&mut self) {
        self.perf.net.accepted += 1;
        self.perf.net.handoff_sent += 1;
    }

    /// Accept-time placement: this core adopted a socket another core accepted.
    pub fn note_net_adopted(&mut self) {
        self.perf.net.handoff_recv += 1;
    }

    /// Outcome of a steered dial (`rt::stream::Driver::net_dial_steered`): `pick_src_port` bound a source port of the
    /// target core's class, or the dial fell back to an automatic port.
    pub fn note_net_dial(&mut self, steered: bool) {
        if steered {
            self.perf.net.dial_port_ok += 1;
        } else {
            self.perf.net.dial_port_fallback += 1;
        }
    }

    /// This core's part of `dump_net_cores`: its connections by kind and peer, its byte and message totals, its
    /// placement and steering counters. The merged document is [`net_cores_doc`].
    pub(crate) fn net_cores_part(&self) -> Value {
        let mut conns = [0u64; Kind::COUNT];
        let mut peers: BTreeSet<(i32, &'static str)> = BTreeSet::new();
        for l in self.links.values() {
            conns[Kind::of_link(l) as usize] += 1;
            if let Some(osd) = l.cluster_peer_osd() {
                let dir = if l.purpose == Purpose::Accepted {
                    "in"
                } else {
                    "out"
                };
                peers.insert((osd, dir));
            }
        }
        conns[Kind::Mon as usize] += self.mc.conn_ids().len() as u64;
        // SAFETY: no arguments; -1 when the CPU cannot be determined.
        let cpu = usize::try_from(unsafe { libc::sched_getcpu() }).ok();
        let slots = |a: &[u64; 3]| json!({"client": a[0], "peer_osd": a[1], "mon_mgr": a[2]});
        json!({
            "core": self.core_id(),
            "cpu": cpu,
            "conns": {
                "client": conns[Kind::Client as usize],
                "peer_osd": conns[Kind::PeerOsd as usize],
                "mon": conns[Kind::Mon as usize],
                "mgr": conns[Kind::Mgr as usize],
                "other": conns[Kind::Other as usize],
            },
            "peers_in": peers
                .iter()
                .map(|(osd, dir)| json!({"osd": osd, "dir": dir}))
                .collect::<Vec<Value>>(),
            "rx_bytes": slots(&self.perf.net.rx_bytes),
            "tx_bytes": slots(&self.perf.net.tx_bytes),
            "rx_msgs": slots(&self.perf.net.rx_msgs),
            "placement": {
                "accepted": self.perf.net.accepted,
                "handoff_sent": self.perf.net.handoff_sent,
                "handoff_recv": self.perf.net.handoff_recv,
            },
            "steer": {
                "in_direct": self.perf.net.in_direct,
                "in_relayed_or_moved": self.perf.net.in_relayed,
                "dial_port_ok": self.perf.net.dial_port_ok,
                "dial_port_fallback": self.perf.net.dial_port_fallback,
            },
        })
    }
}

/// Bytes of the output runs of `q` from index `from` on: the runs one
/// [`Osd::poll_output_into`](crate::osd::Osd::poll_output_into) call appended (`dump_net_cores`'s `tx_bytes`), without
/// walking the runs that were already queued.
pub(crate) fn queued_bytes(q: &std::collections::VecDeque<bytes::Bytes>, from: usize) -> usize {
    q.range(from..).map(bytes::Bytes::len).sum()
}

/// `dump_net_cores`, the answer from every core's part (one part per core, collected by the control core).
///
/// Top level:
/// - `n_cores`: cores of this OSD.
/// - `steer`: `hash` (the kernel's 4-tuple hash picks the listener) or `cpu` (the listener of the CPU that handled the
///   SYN, `--steer cpu`).
/// - `port_steer`: true when the cluster listener hands an inbound connection to core `source port % n` (peer OSD
///   steering, adr 0054).
/// - `cores`: one object per OSD core, in core index order.
///
/// Per core (`cores[i]`):
/// - `core`: core index; `cpu`: the CPU it is pinned to (`null` = unknown).
/// - `conns`: connections whose session this core owns, by kind: `client`, `peer_osd`, `mon`, `mgr`, `other`. A relayed
///   peer connection is counted by the core that owns its session, not by the core that holds its socket.
/// - `peers_in`: the cluster-messenger peers of `conns`, as `{"osd": N, "dir": "in"|"out"}` (`in` = the peer dialled
///   us, `out` = we dialled it), sorted by OSD id then direction, one entry per peer and direction.
/// - `rx_bytes` / `tx_bytes`: cumulative bytes received by this core's sockets / handed to them for sending, per kind
///   `client`, `peer_osd`, `mon_mgr` (mon and mgr together). A relayed connection's bytes are its socket core's (where
///   they arrive and leave); a connection is classified once its peer is authenticated, so handshake bytes of a link
///   that does not exist yet count nowhere.
/// - `rx_msgs`: cumulative messages decoded on this core, per kind as above (a relayed connection's messages are
///   decoded by the core that owns the session).
/// - `placement`: `accepted` (sockets accepted on this core, kept or handed on), `handoff_sent` (accepted here and
///   handed to another core), `handoff_recv` (adopted from another core) by accept-time placement (`rt::place`).
/// - `steer`: `in_direct` (inbound peer OSD connections on their steered core, no relay), `in_relayed_or_moved`
///   (inbound peer OSD connections that had to move to their session core, counted by the landing core),
///   `dial_port_ok` / `dial_port_fallback` (outbound dials that asked for a steered source port: the port class was
///   bound, or the dial fell back to an automatic port).
///
/// Example: `ceph tell osd.3 dump_net_cores --format json-pretty` (also `--format json` and `--format plain`).
pub(crate) fn net_cores_doc(
    parts: &[(i32, Value)],
    n_cores: usize,
    steer_cpu: bool,
    port_steer: bool,
) -> Value {
    let mut cores: Vec<Value> = parts.iter().map(|(_, p)| p.clone()).collect();
    cores.sort_by_key(|c| c["core"].as_u64().unwrap_or(0));
    json!({
        "n_cores": n_cores,
        "steer": if steer_cpu { "cpu" } else { "hash" },
        "port_steer": port_steer,
        "cores": cores,
    })
}

/// `dump_net_cores` in `plain`: one row per core, then the same numbers as `key value` lines would repeat the header;
/// the row order is the core order of the document.
pub(crate) fn net_cores_plain(d: &Value) -> String {
    let mut s = String::from(
        "core cpu conns_client conns_peer_osd conns_mon conns_mgr conns_other rx_client rx_peer_osd \
         rx_mon_mgr tx_client tx_peer_osd tx_mon_mgr msgs_client msgs_peer_osd msgs_mon_mgr accepted \
         handoff_sent handoff_recv in_direct in_relayed_or_moved dial_port_ok dial_port_fallback peers\n",
    );
    for c in d["cores"].as_array().into_iter().flatten() {
        let n = |p: &Value, k: &str| p[k].as_u64().unwrap_or(0);
        let peers: Vec<String> = c["peers_in"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|p| {
                let osd = p["osd"].as_i64().unwrap_or(-1);
                let dir = p["dir"].as_str().unwrap_or("?");
                format!("{osd}:{dir}")
            })
            .collect();
        let core = n(c, "core");
        let cpu = c["cpu"]
            .as_u64()
            .map_or_else(|| "-".to_owned(), |v| v.to_string());
        let conns = &c["conns"];
        let rx = &c["rx_bytes"];
        let tx = &c["tx_bytes"];
        let msgs = &c["rx_msgs"];
        let placement = &c["placement"];
        let steer = &c["steer"];
        let peers = if peers.is_empty() {
            "-".to_owned()
        } else {
            peers.join(",")
        };
        s.push_str(&format!(
            "{core} {cpu} {cc} {cp} {cm} {cg} {co} {rc} {rp} {rm} {tc} {tp} {tm} {mc} {mp} {mm} {pa} {ph} \
             {pr} {sd} {sr} {do} {df} {peers}\n",
            cc = n(conns, "client"),
            cp = n(conns, "peer_osd"),
            cm = n(conns, "mon"),
            cg = n(conns, "mgr"),
            co = n(conns, "other"),
            rc = n(rx, "client"),
            rp = n(rx, "peer_osd"),
            rm = n(rx, "mon_mgr"),
            tc = n(tx, "client"),
            tp = n(tx, "peer_osd"),
            tm = n(tx, "mon_mgr"),
            mc = n(msgs, "client"),
            mp = n(msgs, "peer_osd"),
            mm = n(msgs, "mon_mgr"),
            pa = n(placement, "accepted"),
            ph = n(placement, "handoff_sent"),
            pr = n(placement, "handoff_recv"),
            sd = n(steer, "in_direct"),
            sr = n(steer, "in_relayed_or_moved"),
            do = n(steer, "dial_port_ok"),
            df = n(steer, "dial_port_fallback"),
        ));
    }
    s
}
