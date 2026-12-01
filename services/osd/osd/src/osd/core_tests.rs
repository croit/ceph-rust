// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Core state machine tests: no sockets, the mon session is replaced by recording hooks.
use super::*;
use crate::meta::FileMetaStore;
use denc::types::Uuid;
use messages::{CompatSet, MOSDBoot, MOSDFailure, MOSDPing, clog};
use monc::MonEvent;
use std::net::{IpAddr, Ipv4Addr};

type Osd = super::Osd<crate::backend::LabDir>;

fn tmpdir(n: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("croit-flashstore-osd-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    p
}

const FSID: Uuid = Uuid([7; 16]);

#[test]
fn runtime_crc_policy_reaches_new_monitor_connections_only() {
    for started in [false, true] {
        let key = cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, UTime::new(1, 0)).unwrap();
        let mut o = try_mk_osd(
            &format!("mon-crc-policy-{started}"),
            key.to_base64().unwrap(),
            vec![],
            false,
            false,
        )
        .unwrap();
        if started {
            o.mc.start(Duration::ZERO);
        }
        let cmd = r#"{"prefix":"config set","var":"ms_crc_data","val":"false"}"#;
        assert_eq!(
            o.run_command(cmd, &crate::tell::ReplyTo::Internal)
                .unwrap()
                .0,
            0
        );
        if !started {
            o.mc.start(Duration::ZERO);
        }
        let conn = o.mc.conn_ids()[0];
        o.mc.on_connected(conn, Duration::ZERO);
        let _ = o.mc.poll_output(conn); // our banner
        let mut banner = Vec::new();
        msgr2::Banner {
            supported: msgr2::FEATURE_REVISION_1,
            required: 0,
        }
        .encode(&mut banner);
        o.mc.on_bytes(conn, &banner, Duration::ZERO);
        let hello = o.mc.poll_output(conn);
        assert!(hello.len() >= 36, "missing HELLO: {hello:?}");
        let len = u32::from_le_bytes(hello[2..6].try_into().unwrap()) as usize;
        let crc = u32::from_le_bytes(hello[32 + len..36 + len].try_into().unwrap());
        assert_eq!(
            crc == 0,
            !started,
            "existing connections keep their CRC policy"
        );
    }
}

#[test]
fn runtime_monitor_modes_reach_new_handshakes_only() {
    use cephx::modes::{CON_MODE_CRC, CON_MODE_SECURE};
    use msgr2::payload::{AuthRequest, Hello, Payload};
    for started in [false, true] {
        let key = cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, UTime::new(1, 0)).unwrap();
        let mut o = try_mk_osd(
            &format!("mon-mode-policy-{started}"),
            key.to_base64().unwrap(),
            vec![],
            false,
            false,
        )
        .unwrap();
        if started {
            o.mc.start(Duration::ZERO);
        }
        let cmd = r#"{"prefix":"config set","var":"ms_mon_cluster_mode","val":"secure"}"#;
        assert_eq!(
            o.run_command(cmd, &crate::tell::ReplyTo::Internal)
                .unwrap()
                .0,
            0
        );
        if !started {
            o.mc.start(Duration::ZERO);
        }
        let conn = o.mc.conn_ids()[0];
        o.mc.on_connected(conn, Duration::ZERO);
        let _ = o.mc.poll_output(conn);
        let mut bytes = Vec::new();
        msgr2::Banner {
            supported: msgr2::FEATURE_REVISION_1,
            required: 0,
        }
        .encode(&mut bytes);
        o.mc.on_bytes(conn, &bytes, Duration::ZERO);
        let _ = o.mc.poll_output(conn);
        bytes.clear();
        let hello = Hello {
            entity_type: EntityName::MON,
            peer_addr: EntityAddr::blank(),
        };
        msgr2::Encoder::new(msgr2::Revision::V21)
            .encode_control(Hello::TAG as u8, &hello.to_bytes().unwrap(), &mut bytes)
            .unwrap();
        o.mc.on_bytes(conn, &bytes, Duration::ZERO);
        let request = o.mc.poll_output(conn);
        assert!(request.len() >= 36, "missing AUTH_REQUEST: {request:?}");
        assert_eq!(request[0], AuthRequest::TAG as u8);
        let len = u32::from_le_bytes(request[2..6].try_into().unwrap()) as usize;
        let auth = AuthRequest::from_bytes(&request[32..32 + len]).unwrap();
        let expected = if started {
            vec![CON_MODE_SECURE, CON_MODE_CRC]
        } else {
            vec![CON_MODE_SECURE]
        };
        assert_eq!(auth.preferred_modes, expected);
    }
}

/// NT-config-03: the `mon_client_*` timers reach the daemon's mon session from the local file at start, from the mon
/// config db and from a runtime `config set` (classic reads them on every use); unusable factors keep the default.
#[test]
fn mon_client_timers_reach_the_mon_session_from_every_config_layer() {
    let key = cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, UTime::new(1, 0)).unwrap();
    let mut o = try_mk_osd(
        "mon-client-timers",
        key.to_base64().unwrap(),
        vec![
            ("mon_client_ping_timeout".into(), "0".into()),
            ("mon_client_hunt_parallel".into(), "1".into()),
            ("mon_client_hunt_interval".into(), "0.5".into()),
        ],
        false,
        false,
    )
    .unwrap();
    let t = o.mc.timers();
    assert_eq!(t.ping_timeout, Duration::ZERO, "file layer at start");
    assert_eq!(t.hunt_parallel, 1);
    assert_eq!(t.hunt_interval, Duration::from_millis(500));
    assert_eq!(t.ping_interval, Duration::from_secs(10), "pinned default");
    assert_eq!(t.max_log_entries, 1000, "pinned default");
    assert!(
        o.conf
            .apply_mon(&BTreeMap::from([(
                "mon_client_ping_interval".into(),
                "2.5".into()
            )]))
            .is_empty()
    );
    o.conf_changed();
    assert_eq!(o.mc.timers().ping_interval, Duration::from_millis(2500));
    for (k, v) in [
        ("mon_client_ping_timeout", "45"),
        ("mon_client_hunt_interval_backoff", "0"),
    ] {
        let cmd = serde_json::json!({"prefix": "config set", "var": k, "val": v});
        assert_eq!(
            o.run_command(&cmd.to_string(), &crate::tell::ReplyTo::Internal)
                .unwrap()
                .0,
            0,
            "{k}"
        );
    }
    let t = o.mc.timers();
    assert_eq!(t.ping_timeout, Duration::from_secs(45), "runtime override");
    assert_eq!(t.hunt_backoff, 1.5, "zero backoff keeps the default");
}

#[test]
fn fractional_scrub_intervals_reach_the_scheduler_from_every_config_layer() {
    let mut o = mk_osd("fractional-scrub-config");
    for level in [
        crate::config::Level::File,
        crate::config::Level::Mon,
        crate::config::Level::Override,
    ] {
        match level {
            crate::config::Level::Mon => {
                assert!(
                    o.conf
                        .apply_mon(&BTreeMap::from([
                            ("osd_scrub_min_interval".into(), "0.5".into()),
                            ("osd_deep_scrub_interval".into(), "10.75".into()),
                        ]))
                        .is_empty()
                );
                o.conf_changed();
            }
            crate::config::Level::Override => {
                for (key, value) in [
                    ("osd_scrub_min_interval", "0.5"),
                    ("osd_deep_scrub_interval", "10.75"),
                ] {
                    let cmd = serde_json::json!({"prefix": "config set", "var": key, "val": value});
                    assert_eq!(
                        o.run_command(&cmd.to_string(), &crate::tell::ReplyTo::Internal)
                            .unwrap()
                            .0,
                        0
                    );
                }
            }
            _ => {
                o.conf.set(level, "osd_scrub_min_interval", "0.5").unwrap();
                o.conf
                    .set(level, "osd_deep_scrub_interval", "10.75")
                    .unwrap();
                o.conf_changed();
            }
        }
        let s = o.pg.set.scrub_cfg_mut();
        assert_eq!(s.min_interval, 0.5, "{level:?}");
        assert_eq!(s.deep_interval, 10.75, "{level:?}");
        o.conf.unset(level, "osd_scrub_min_interval");
        o.conf.unset(level, "osd_deep_scrub_interval");
    }
}

/// `osd_recovery_delay_start` set on the mon (`ceph config set osd osd_recovery_delay_start 30`) with no local
/// override defers recovery and backfill starts until start + 30 s: `start` runs before the mon config is in, so the
/// mon value must reach the deadline when it lands. The deadline is exactly what keeps the OSD-wide reserver from
/// granting a recovery/backfill slot (`peering::recovery`, `recovery_delayed`). A change while the deadline runs
/// moves it; one after it expired does not (stock reads the option at boot).
#[test]
fn mon_recovery_delay_start_arms_the_boot_deadline() {
    use std::sync::atomic::Ordering;
    let mut o = mk_osd_with("mon-recovery-delay", conf(&[]));
    let start = o.now;
    let deadline = |o: &Osd| o.pg.set.config().rec_delay.load(Ordering::Relaxed);
    assert_eq!(deadline(&o), 0, "no local value defers nothing at start");
    let mon = |secs: &str| {
        MonEvent::Config(BTreeMap::from([(
            "osd_recovery_delay_start".to_owned(),
            secs.to_owned(),
        )]))
    };
    o.on_mon_event(mon("30"));
    assert_eq!(
        deadline(&o),
        u64::try_from((start + Duration::from_secs(30)).as_nanos()).unwrap(),
        "the mon value arms the deadline at start + 30 s"
    );
    // one simulated second in the deadline still runs: no recovery/backfill reservation is granted
    o.set_now(start + Duration::from_secs(1));
    assert!(
        deadline(&o) > o.now.as_nanos() as u64,
        "still deferred one second after the start"
    );
    // a change before the deadline moves it
    o.on_mon_event(mon("60"));
    assert_eq!(
        deadline(&o),
        u64::try_from((o.now + Duration::from_secs(60)).as_nanos()).unwrap(),
        "a change while the deferral runs re-arms it"
    );
    let armed = deadline(&o);
    o.set_now(Duration::from_secs(120));
    o.on_mon_event(mon("90"));
    assert_eq!(
        deadline(&o),
        armed,
        "a change after the deadline leaves it alone"
    );
}

/// A local `osd_recovery_delay_start` (conf file, environment or command line) wins over the mon value for the boot
/// deadline, like every other option.
#[test]
fn local_recovery_delay_start_wins_over_the_mon_value() {
    use std::sync::atomic::Ordering;
    let mut o = mk_osd_with(
        "mon-recovery-delay-local",
        conf(&[("osd_recovery_delay_start", "10")]),
    );
    let start = o.now;
    let armed = u64::try_from((start + Duration::from_secs(10)).as_nanos()).unwrap();
    assert_eq!(
        o.pg.set.config().rec_delay.load(Ordering::Relaxed),
        armed,
        "the local value arms 10 s"
    );
    o.on_mon_event(MonEvent::Config(BTreeMap::from([(
        "osd_recovery_delay_start".to_owned(),
        "30".to_owned(),
    )])));
    assert_eq!(
        o.pg.set.config().rec_delay.load(Ordering::Relaxed),
        armed,
        "the mon value does not move a local deadline"
    );
}

/// A public request from an OSD must not replace our objecter's session to that OSD.
#[test]
fn incoming_public_osd_does_not_supersede_outgoing_objecter() {
    use msgr2::auth::{AuthNoneClient, AuthNoneServer};
    let mut o = mk_osd("objecter-session-isolation");
    let peer = EntityAddrVec::single(EntityAddr::v4(2, 17, [10, 0, 0, 42], 6800));
    let out = o
        .dial(MsgrId::Public, Purpose::Copy(42), EntityName::OSD, &peer)
        .unwrap();
    assert!(o.links[&out].conn.owns_session());
    assert_eq!(
        o.objecter.cfg.policies.get(EntityName::OSD),
        msgr2::Policy::lossy_client(msgr2::OSDREPLYMUX)
    );
    let public = &o.msgr[MsgrId::Public as usize];
    let mut server = Connection::server(
        999_001,
        public.cfg.clone(),
        public.table.clone(),
        Box::new(AuthNoneServer::default()),
        peer.0[0],
        Duration::ZERO,
    );
    let mut client = Connection::client(
        999_002,
        msgr2::Config::new(EntityName::osd(42), peer, o.objecter.cfg.policies.clone()),
        SessionTable::new(71),
        Box::new(AuthNoneClient {
            name: EntityName::osd(42),
            global_id: 0,
        }),
        EntityName::OSD,
        o.public_addrs.clone(),
        o.public_addrs.0[0],
    );
    client.on_connected(Duration::ZERO);
    let mut ready = false;
    for _ in 0..32 {
        let bytes = client.poll_output();
        if !bytes.is_empty() {
            server.on_bytes(&bytes, Duration::ZERO);
        }
        let bytes = server.poll_output();
        if !bytes.is_empty() {
            client.on_bytes(&bytes, Duration::ZERO);
        }
        while let Some(event) = client.poll_event() {
            ready |= matches!(event, Event::Connected(_));
        }
        while server.poll_event().is_some() {}
    }
    assert!(ready, "reverse request handshake did not reach READY");
    assert!(
        o.links[&out].conn.owns_session(),
        "reverse request replaced the outgoing objecter session"
    );
}

/// The RDMA upgrade is offered on the public and cluster messengers only, never on heartbeat links; default off.
#[test]
fn rdma_is_enabled_on_public_and_cluster_messengers_only() {
    for (on, tag) in [(false, "rdma-off"), (true, "rdma-on")] {
        let o = mk_osd_rdma(tag, vec![], on, false);
        let flags: Vec<bool> = o.msgr.iter().map(|m| m.cfg.rdma).collect();
        assert_eq!(flags, [on, on, false, false, false, false], "on={on}");
    }
}

#[test]
fn placement_config_enables_only_public_lossless_client_sessions() {
    let o = mk_osd_rdma("placement-banner", vec![], true, true);
    let flags: Vec<bool> = o.msgr.iter().map(|m| m.cfg.placement).collect();
    assert_eq!(flags, [true, false, false, false, false, false]);
    assert_eq!(
        o.msgr[MsgrId::Public as usize]
            .cfg
            .policies
            .get(EntityName::CLIENT),
        msgr2::Policy::stateful_server(0)
    );
    assert_eq!(
        o.msgr[MsgrId::Cluster as usize]
            .cfg
            .policies
            .get(EntityName::OSD),
        PolicyTable::osd_cluster().get(EntityName::OSD)
    );
}

#[test]
fn connection_timer_queries_visit_only_dirty_connections() {
    let mut o = mk_osd("timer-ready");
    let mut active = 0;
    for _ in 0..1000 {
        active = o.on_accept(
            Listener::Public,
            crate::osd::sock4([10, 0, 0, 5], 10000),
            Duration::from_secs(1),
        );
    }
    let _ = o.next_timer();
    o.t.timer_probes.set(0);
    for _ in 0..1000 {
        let _ = o.next_timer();
    }
    assert_eq!(o.t.timer_probes.get(), 0);
    o.links
        .get_mut(&active)
        .unwrap()
        .conn
        .on_bytes(&[], Duration::from_secs(2));
    let _ = o.next_timer();
    assert_eq!(o.t.timer_probes.get(), 1);
    let indexed = o.conn_timers.borrow().first().map(|(d, _)| d);
    let scanned = o.links.values().filter_map(|l| l.conn.next_timer()).min();
    assert_eq!(indexed, scanned);
    o.close_link(active);
    let _ = o.next_timer();
    assert_eq!(
        o.conn_timers.borrow().first().map(|(d, _)| d),
        o.links.values().filter_map(|l| l.conn.next_timer()).min()
    );
}

#[test]
fn connection_timer_index_matches_scan_across_timeout_and_close() {
    let mut o = mk_osd("timer-transitions");
    for _ in 0..32 {
        let id = o.on_accept(
            Listener::Public,
            crate::osd::sock4([10, 0, 0, 5], 10000),
            Duration::from_secs(1),
        );
        // the test plays this peer itself: the session is up from the start, no handshake clock runs
        o.links
            .get_mut(&id)
            .unwrap()
            .conn
            .harness_established(Duration::from_secs(1));
    }
    // one accepted peer that never answers: its handshake clock is the only one that runs (spec msgr2 C13)
    let silent = o.on_accept(
        Listener::Public,
        crate::osd::sock4([10, 0, 0, 5], 10001),
        Duration::from_secs(1),
    );
    assert_eq!(
        o.links.get(&silent).unwrap().conn.next_timer(),
        Some(Duration::from_secs(11))
    );
    for (now, alive) in [(2, true), (10, true), (100, false)] {
        o.on_timer(Duration::from_secs(now));
        let _ = o.next_timer();
        assert_eq!(
            o.conn_timers.borrow().first().map(|(d, _)| d),
            o.links.values().filter_map(|l| l.conn.next_timer()).min()
        );
        // the peer that never answered holds the only handshake clock (10 s after its accept at 1 s) and its
        // deadline is what closes it: the link's Fault(Timeout("ready")) takes it off the core
        assert_eq!(o.links.contains_key(&silent), alive, "at {now} s");
    }
}

#[test]
#[ignore = "T4: connection deadline benchmark; run explicitly"]
fn connection_timer_bench() {
    for idle in [1, 1000] {
        let mut o = mk_osd(&format!("timer-bench-{idle}"));
        for _ in 0..idle {
            o.on_accept(
                Listener::Public,
                crate::osd::sock4([10, 0, 0, 5], 10000),
                Duration::from_secs(1),
            );
        }
        std::hint::black_box(o.next_timer());
        let n = 20_000;
        let start = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(o.next_timer());
        }
        eprintln!(
            "connection_timer idle={idle} ns/query={}",
            start.elapsed().as_nanos() / n
        );
    }
}

fn mk_osd(tag: &str) -> Osd {
    // these table / benchmark tests hold many links that never handshake; idle links buffer no pre-auth bytes, so the
    // per-messenger budget (its own test) never closes them
    mk_osd_with(tag, vec![])
}

#[test]
#[ignore = "T4: pending-output microbenchmark; run explicitly"]
fn output_flush_bench() {
    for idle in [1, 1000] {
        let mut o = mk_osd(&format!("output-bench-{idle}"));
        for _ in 0..idle {
            o.on_accept(
                Listener::Public,
                crate::osd::sock4([10, 0, 0, 5], 10000),
                Duration::from_secs(1),
            );
        }
        while let Some(id) = o.poll_output_ready() {
            let _ = o.poll_output_chunks(id);
        }
        let rounds = 20_000;
        let t0 = std::time::Instant::now();
        let mut visits = 0;
        for _ in 0..rounds {
            while let Some(id) = o.poll_output_ready() {
                std::hint::black_box(id);
                visits += 1;
            }
        }
        eprintln!(
            "output_flush idle={idle} ns/flush={:.1} visits/flush={:.1}",
            t0.elapsed().as_nanos() as f64 / rounds as f64,
            visits as f64 / rounds as f64
        );
    }
}

#[test]
fn output_ready_ignores_idle_connections_and_deduplicates() {
    let mut o = mk_osd("output-ready");
    for _ in 0..1000 {
        o.on_accept(
            Listener::Public,
            crate::osd::sock4([10, 0, 0, 5], 10000),
            Duration::from_secs(1),
        );
    }
    while let Some(id) = o.poll_output_ready() {
        let _ = o.poll_output_chunks(id);
    }
    assert_eq!(o.poll_output_ready(), None);
    let active = o.on_accept(
        Listener::Public,
        crate::osd::sock4([10, 0, 0, 6], 10001),
        Duration::from_secs(1),
    );
    assert_eq!(o.poll_output_ready(), Some(active));
    assert_eq!(o.poll_output_ready(), None);
    assert!(!o.poll_output_chunks(active).is_empty());
    assert_eq!(o.poll_output_ready(), None, "idle links are never queued");
}

#[test]
fn event_pump_does_not_probe_idle_connections() {
    let mut o = mk_osd("event-ready-idle");
    for _ in 0..1000 {
        o.on_accept(
            Listener::Public,
            crate::osd::sock4([10, 0, 0, 5], 10000),
            Duration::from_secs(1),
        );
    }
    o.pump();
    o.t.event_visits = 0;
    o.pump();
    assert_eq!(
        o.t.event_visits, 0,
        "idle connections must not be probed for events"
    );
}

/// adr 0006 am. 6: the link events a pump hands on raise each source core's share of the next inbox drain.
#[test]
fn link_events_raise_each_source_cores_share_of_the_next_inbox_drain() {
    let mut o = mk_osd("drain-share");
    let base = o.slice.budget();
    assert_eq!(o.start_drain(), base, "no link work yet: one slice");
    let links = o.links.len();
    // 40 closing connections: one link event of at least one block each, more than one slice in all
    for port in 0..40 {
        let id = o.on_accept(
            Listener::Public,
            crate::osd::sock4([10, 0, 0, 5], 10000 + port),
            Duration::from_secs(1),
        );
        o.links
            .get_mut(&id)
            .unwrap()
            .conn
            .on_closed(Duration::from_secs(2));
    }
    o.pump();
    while o.event_pump_pending {
        o.pump();
    }
    assert_eq!(o.links.len(), links, "every close was handled");
    let share = o.start_drain();
    assert!(
        share >= 40 * crate::xcore::SLICE_MIN && share > base,
        "share {share}, slice {base}"
    );
    assert_eq!(
        o.start_drain(),
        base,
        "the count starts over with every drain"
    );
}

#[test]
#[ignore = "T4: local event dispatch benchmark"]
fn perf_event_pump_with_idle_connections() {
    for idle in [1, 1000] {
        let mut o = mk_osd(&format!("event-pump-bench-{idle}"));
        for _ in 0..idle {
            o.on_accept(
                Listener::Public,
                crate::osd::sock4([10, 0, 0, 5], 10000),
                Duration::from_secs(1),
            );
        }
        o.pump();
        while let Some(id) = o.poll_output_ready() {
            let _ = o.poll_output_chunks(id);
        }
        let mut elapsed = 0;
        let mut visits = 0;
        for _ in 0..1000 {
            let active = o.on_accept(
                Listener::Public,
                crate::osd::sock4([10, 0, 0, 6], 10001),
                Duration::from_secs(1),
            );
            o.links
                .get_mut(&active)
                .unwrap()
                .conn
                .on_closed(Duration::from_secs(2));
            o.t.event_visits = 0;
            let t = std::time::Instant::now();
            o.pump();
            elapsed += t.elapsed().as_nanos();
            visits += o.t.event_visits;
            assert!(!o.links.contains_key(&active));
            while let Some(id) = o.poll_output_ready() {
                let _ = o.poll_output_chunks(id);
            }
        }
        println!(
            "event pump idle={idle} ns_per_event={} visits_per_event={}",
            elapsed / 1000,
            visits / 1000
        );
    }
}

/// The trace clock (read with sampling off by the pre-write path) is calibrated by the constructor, not by the first op
/// that reads it (a ~10 ms spin, doc/perf/omap-cold-start-20261024.md).
#[test]
fn construction_calibrates_the_trace_clock() {
    let _o = mk_osd_with("tracecal", vec![]);
    assert!(crate::trace::calibrated());
}

/// Header-time frame admission (adr 0084 am. 2) also bounds a single-core OSD: its ingress credits carry the frame
/// windows, and only the multi-core launcher called `set_ingress_credits`, which used to be the sole place that
/// installed the gates.
#[test]
fn frame_gates_are_installed_on_the_single_core_path() {
    let o = mk_osd_with("frame-gates", vec![]);
    assert!(o.cl.ingress.has_frames(), "ingress has the frame windows");
    assert!(
        o.cl.frame_gates.is_some(),
        "single-core OSD without header-time frame admission"
    );
}

fn mk_osd_with(tag: &str, local_config: Vec<(String, String)>) -> Osd {
    mk_osd_rdma(tag, local_config, false, false)
}

fn mk_osd_rdma(tag: &str, local_config: Vec<(String, String)>, rdma: bool, placement: bool) -> Osd {
    let key = cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, UTime::new(1, 0)).unwrap();
    let mut o = try_mk_osd(tag, key.to_base64().unwrap(), local_config, rdma, placement).unwrap();
    start(&mut o, Duration::from_secs(1));
    o.init = Init::Done;
    o.hb.next_round = None;
    o
}

/// Start the OSD and give its mon client to the fixture: these tests play the mon themselves (they hand the OSD the
/// mon's messages through `deliver` / `on_mon_message`), so no socket here serves the mon address `test_cfg` names and
/// the client must not hunt it ([`monc::MonClient::harness_mon_by_hand`]) — a hunt for a mon nothing answers reports a
/// loud `WARNING TIMEOUT mon hunt round` on every round of every test that runs for seconds.
fn start(o: &mut Osd, now: Duration) {
    o.start(now);
    o.mc.harness_mon_by_hand();
}

/// An OSD of the identity `key` (empty = no key, auth none), not started.
fn try_mk_osd(
    tag: &str,
    key: String,
    local_config: Vec<(String, String)>,
    rdma: bool,
    placement: bool,
) -> Result<Osd, String> {
    // Hermetic key sources: without an explicit `osd_data` the default `/var/lib/ceph/osd/ceph-3` would read the
    // host's keyring (a lab runner with a deployed osd.3 turns the keyless tests into keyed ones).
    let mut local_config = local_config;
    if !local_config.iter().any(|(k, _)| k == "osd_data") {
        let data = tmpdir(&format!("{tag}-data"));
        local_config.push(("osd_data".into(), data.to_string_lossy().into_owned()));
    }
    Osd::new(
        test_cfg(local_config, rdma, placement),
        test_store(tag, &key, 0),
    )
}

/// Identity + superblock of the test OSD (osd.3) in a fresh `8 << 30` dev store at `current_epoch`.
fn test_store(tag: &str, key: &str, current_epoch: u32) -> FileMetaStore {
    let mut st = FileMetaStore::open(tmpdir(tag), 8 << 30).unwrap();
    st.store_identity(
        &store::Mounting::for_tests(),
        &Identity {
            whoami: 3,
            cluster_fsid: FSID,
            osd_fsid: Uuid([9; 16]),
            key: key.to_owned(),
            crush_device_class: "nvme".into(),
            created_at: "t".into(),
            ceph_version_when_created: "v".into(),
        },
    )
    .unwrap();
    st.store_superblock(
        &store::Mounting::for_tests(),
        &OsdSuperblock {
            cluster_fsid: FSID,
            whoami: 3,
            osd_fsid: Uuid([9; 16]),
            compat_features: CompatSet::osd_initial(),
            purged_snaps_last: 1000,
            current_epoch,
            ..Default::default()
        },
    )
    .unwrap();
    st
}

fn test_cfg(local_config: Vec<(String, String)>, rdma: bool, placement: bool) -> OsdConfig {
    OsdConfig {
        hostname: "h1".into(),
        public_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4))],
        cluster_ips: vec![IpAddr::V4(Ipv4Addr::new(10, 1, 0, 4))],
        public_port: 6800,
        cluster_port: 6801,
        hb_front_port: 6802,
        hb_back_port: 6803,
        mon_host: monc::parse_mon_host("v2:10.0.0.1:3300").unwrap(),
        wall_origin_unix: 1_700_000_000,
        wall_from_clock: false,
        seed: 42,
        nonce: 555,
        sys_metadata: BTreeMap::new(),
        local_config,
        local_sources: Default::default(),
        data_path: "/d".into(),
        rdma,
        placement,
        source_pull: placement,
        net_steer_cpu: false,
        net_port_steer: false,
    }
}

fn conf(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

/// auth none without any key: cephx leaves the lists, the OSD asks the mon for method NONE.
#[test]
fn keyless_osd_in_an_auth_none_cluster_starts_with_none_only() {
    let local = conf(&[
        ("auth_cluster_required", "none"),
        ("auth_service_required", "none"),
    ]);
    let mut o = try_mk_osd("nokey-none", String::new(), local, false, false).unwrap();
    let l = o.keys.lists();
    assert_eq!((l.cluster, l.service), (vec![1], vec![1]));
    start(&mut o, Duration::from_secs(1));
    let logs = format!("{:?}", o.logs);
    assert!(logs.contains("has no cephx key: cephx removed"), "{logs}");
    assert_eq!(logs.matches("has no cephx key").count(), 1, "{logs}");
}

/// `cephx, none` and no key behaves as none (auth-none spec 2.2).
#[test]
fn keyless_osd_with_cephx_and_none_falls_to_none() {
    let local = conf(&[
        ("auth_cluster_required", "cephx, none"),
        ("auth_service_required", "cephx, none"),
    ]);
    let o = try_mk_osd("nokey-both", String::new(), local, false, false).unwrap();
    assert_eq!(o.keys.lists().cluster, vec![1]);
}

#[test]
fn keyless_osd_with_cephx_only_is_a_clear_startup_error() {
    for local in [vec![], conf(&[("auth_cluster_required", "none")])] {
        let e = try_mk_osd("nokey-cephx", String::new(), local, false, false)
            .err()
            .unwrap();
        assert!(
            e.contains("no cephx key") && e.contains("cannot authenticate"),
            "{e}"
        );
    }
}

/// The key sources of the local config beat the device record: a keyless device with `$osd_data/keyring`
/// keeps cephx; a keyring that has no key for this OSD fails start-up even when `none` is allowed (never a
/// silent fall-back to auth none); `key` beats the keyring.
#[test]
fn key_sources_beat_the_device_and_fail_loudly() {
    let d = tmpdir("keysrc-osd");
    std::fs::create_dir_all(&d).unwrap();
    let k =
        cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, cephx::UTime::new(1, 0)).unwrap();
    let data = d.to_str().unwrap();
    std::fs::write(
        d.join("keyring"),
        format!("[osd.3]\nkey = {}\n", k.to_base64().unwrap()),
    )
    .unwrap();
    let o = try_mk_osd(
        "keysrc-a",
        String::new(),
        conf(&[("osd_data", data)]),
        false,
        false,
    )
    .unwrap();
    assert_eq!(o.keys.lists().cluster, vec![2], "cephx stays");
    std::fs::write(
        d.join("keyring"),
        format!("[osd.9]\nkey = {}\n", k.to_base64().unwrap()),
    )
    .unwrap();
    let both = [
        ("osd_data", data),
        ("auth_cluster_required", "cephx, none"),
        ("auth_service_required", "cephx, none"),
    ];
    let e = try_mk_osd("keysrc-b", String::new(), conf(&both), false, false)
        .err()
        .unwrap();
    assert!(e.contains("no key for osd.3"), "{e}");
    let b64 = k.to_base64().unwrap();
    let with_key = [("osd_data", data), ("key", b64.as_str())];
    let o = try_mk_osd("keysrc-c", String::new(), conf(&with_key), false, false).unwrap();
    assert_eq!(o.keys.lists().cluster, vec![2]);
    // nothing configured, nothing found, no device key, cephx required: start-up fails
    let empty = tmpdir("keysrc-empty");
    let e = try_mk_osd(
        "keysrc-d",
        String::new(),
        conf(&[("osd_data", empty.to_str().unwrap())]),
        false,
        false,
    )
    .err()
    .unwrap();
    assert!(
        e.contains("no cephx key") && e.contains("cannot authenticate"),
        "{e}"
    );
}

/// `ceph config set osd auth_service_required ...` (mon config db) and a runtime `config set` reach the lists the
/// next session uses, with one log line per change (classic re-reads them on every config change).
#[test]
fn auth_lists_follow_central_and_runtime_config() {
    let mut o = mk_osd("authlists");
    assert_eq!(o.keys.lists().service, [2]);
    let mon = BTreeMap::from([("auth_service_required".to_owned(), "cephx, none".to_owned())]);
    o.conf.apply_mon(&mon);
    o.conf_changed();
    assert_eq!(o.keys.lists().service, [2, 1]);
    o.conf
        .set(
            crate::config::Level::Override,
            "auth_cluster_required",
            "cephx, none",
        )
        .unwrap();
    o.conf_changed();
    assert_eq!(o.keys.lists().cluster, [2, 1]);
    o.conf_changed();
    let logs = format!("{:?}", o.logs);
    assert_eq!(
        logs.matches("auth method lists changed").count(),
        2,
        "{logs}"
    );
}

fn addr(ip: [u8; 4], port: u16, nonce: u32) -> EntityAddrVec {
    EntityAddrVec::single(EntityAddr::v4(EntityAddr::TYPE_MSGR2, nonce, ip, port))
}

/// Map with osds 0..max, `up` of them up; osd 3 uses `o`'s real addresses when listed as up.
fn mk_map(epoch: u32, max: i32, up: &[i32], o: &Osd, me_up_from: u32) -> OsdMap {
    let mut m = OsdMap::default();
    m.epoch = epoch;
    m.fsid = FSID;
    m.flags = map_flags::SORTBITWISE;
    m.require_osd_release = release::UMBRELLA;
    m.nearfull_ratio = 0.85;
    m.backfillfull_ratio = 0.9;
    m.full_ratio = 0.95;
    m.max_osd = max;
    let n = max as usize;
    m.osd_state = vec![osd_state::EXISTS; n];
    m.osd_weight = vec![0x10000; n];
    m.client_addrs = vec![EntityAddrVec::default(); n];
    m.cluster_addrs = vec![EntityAddrVec::default(); n];
    m.hb_back_addrs = vec![EntityAddrVec::default(); n];
    m.hb_front_addrs = vec![EntityAddrVec::default(); n];
    m.osd_info = vec![osdmap::OsdInfo::default(); n];
    m.osd_uuid = vec![Uuid::default(); n];
    m.osd_xinfo = vec![osdmap::OsdXInfo::default(); n];
    for &i in up {
        let u = i as usize;
        m.osd_state[u] |= osd_state::UP;
        m.osd_info[u].up_from = if i == 3 { me_up_from } else { 1 };
        if i == 3 {
            m.client_addrs[u] = o.public_addrs.clone();
            m.cluster_addrs[u] = o.cluster_addrs.clone();
            m.hb_back_addrs[u] = o.hb_back_addrs.clone();
            m.hb_front_addrs[u] = o.hb_front_addrs.clone();
        } else {
            let ip = [10, 0, 0, i as u8 + 10];
            let ip2 = [10, 1, 0, i as u8 + 10];
            m.client_addrs[u] = addr(ip, 6800, 100 + i as u32);
            m.cluster_addrs[u] = addr(ip2, 6801, 100 + i as u32);
            m.hb_front_addrs[u] = addr(ip, 6802, 100 + i as u32);
            m.hb_back_addrs[u] = addr(ip2, 6803, 100 + i as u32);
        }
    }
    m
}

/// Deliver `map` as a mon MOSDMap (full map only).
fn deliver(o: &mut Osd, map: OsdMap, newest: u32) {
    let e = map.epoch;
    let blob = map.encode_full().unwrap();
    let msg = MOSDMap {
        fsid: FSID,
        incremental_maps: BTreeMap::new(),
        maps: BTreeMap::from([(e, blob)]),
        cluster_osdmap_trim_lower_bound: 1,
        newest_map: newest,
    };
    o.mc.set_osdmap(map.clone());
    o.on_osdmap_event(std::sync::Arc::new(map), msg);
}

/// Map events that wait behind a map commit are bounded: at `flashstore_map_pending_bytes` the OSD stops taking map
/// messages from the mon (the transport stops reading its socket) and asks for the missing epochs again once the commit
/// is through. Unbounded, every epoch the mon sent while a slow meta store held the commit kept one decoded map plus
/// its wire message alive on the control core.
#[test]
fn pending_map_events_stop_the_mon_intake_at_the_byte_budget() {
    let budget: usize = 16 * 1024;
    let mut o = mk_osd_with(
        "map-intake-budget",
        conf(&[("flashstore_map_pending_bytes", "16384")]),
    );
    o.state = State::Preboot;
    let m5 = mk_map(5, 4, &[0, 1, 2], &o, 0);
    deliver(&mut o, m5, 5);
    let m6 = mk_map(6, 4, &[0, 1, 2, 3], &o, 6);
    deliver(&mut o, m6, 6);
    assert_eq!(o.state, State::Active);
    let mon = MON_BASE;
    assert!(
        o.input_ready(mon),
        "the intake is open before the commit parks"
    );
    // the meta store stops acking: the next map commit stays pending, every later map event waits behind it
    o.store.as_mut().unwrap().park_meta();
    let newest = 200;
    let mut costs = Vec::new();
    for e in 7..=newest {
        if !o.input_ready(mon) {
            break; // the transport stops reading the mon socket
        }
        let m = mk_map(e, 4, &[0, 1, 2, 3], &o, e);
        let blob = m.encode_full().unwrap();
        costs.push(m.mem_bytes() + blob.len());
        deliver(&mut o, m, newest);
    }
    assert!(
        costs.len() < 100,
        "the intake never stopped: {} maps taken",
        costs.len()
    );
    assert!(
        !o.input_ready(mon),
        "the mon intake stays paused over the budget"
    );
    assert_eq!(
        o.map.as_ref().unwrap().epoch,
        6,
        "no map applies while its commit waits"
    );
    let one = *costs.last().unwrap();
    assert!(
        o.held_map_bytes() <= budget + one,
        "{} bytes held for a {budget} byte budget: the queue grew past one message",
        o.held_map_bytes()
    );
    // the commit goes through: the held events apply in order and the intake opens again
    o.store.as_mut().unwrap().unpark_meta();
    while o.meta_poll() {}
    let last = 6 + costs.len() as u32;
    assert_eq!(o.map.as_ref().unwrap().epoch, last, "log: {:?}", o.logs);
    assert_eq!(o.sb.current_epoch, last);
    for e in 7..=last {
        assert!(
            o.sb.mapc
                .range(..=e)
                .next_back()
                .is_some_and(|(&s, &l)| s + l > e),
            "epoch {e} is missing from the stored history: {:?}",
            o.sb.mapc
        );
    }
    assert!(o.input_ready(mon), "the intake resumes after the commit");
    assert_eq!(o.held_map_bytes(), 0);
    assert!(
        o.t.subs
            .iter()
            .any(|s| s.0 == "osdmap" && s.1 == u64::from(last) + 1),
        "the OSD asks for the epochs the paused intake left: {:?}",
        o.t.subs
    );
    // the mon answers: the rest of the stream applies in order
    for e in last + 1..=newest {
        let m = mk_map(e, 4, &[0, 1, 2, 3], &o, e);
        deliver(&mut o, m, newest);
    }
    assert_eq!(o.map.as_ref().unwrap().epoch, newest);
    assert_eq!(o.sb.current_epoch, newest);
}

fn boots(o: &Osd) -> Vec<MOSDBoot> {
    o.t.sent
        .iter()
        .filter_map(|m| match m {
            AnyMessage::MOSDBoot(b) => Some(b.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn pg_map_loading_skips_unstored_epoch_gaps() {
    let mut o = mk_osd("map-loading-sparse-history");
    // Old retained history and the full-map jump when a long-offline OSD rejoins.
    let epochs = [1, 10_000, 10_001];
    let blobs: Vec<_> = epochs
        .iter()
        .map(|&e| {
            (
                e,
                MapKind::Full,
                mk_map(e, 4, &[], &o, 0).encode_full().unwrap(),
            )
        })
        .collect();
    o.sb.mapc = BTreeMap::from([(1, 1), (10_000, 2)]);
    o.sb.current_epoch = 10_001;
    o.store
        .as_mut()
        .unwrap()
        .commit_maps(&store::Mounting::for_tests(), &blobs, &o.sb)
        .unwrap();
    for (from, want) in [
        (5_000, vec![1, 10_000, 10_001]),
        (0, vec![1, 10_000, 10_001]),
    ] {
        o.store.as_ref().unwrap().map_reads.set(0);
        let got: Vec<_> = o
            .pg_load_maps(from, 10_001)
            .iter()
            .map(|m| m.epoch)
            .collect();
        assert_eq!(got, want);
        let reads = o.store.as_ref().unwrap().map_reads.get();
        assert!(reads <= 8, "{reads} map reads for only three stored epochs");
    }
}

fn count<F: Fn(&AnyMessage) -> bool>(o: &Osd, f: F) -> usize {
    o.t.sent.iter().filter(|m| f(m)).count()
}

/// The failed-dial suffix and the heartbeat-failure report render the local endpoint through one helper: both lines
/// name the same addresses and interface, whichever side of the log they come from.
#[test]
fn heartbeat_lines_share_one_local_endpoint_description() {
    let mut o = mk_osd("hb-local-desc");
    assert_eq!(o.hb_local_desc(true), "local 10.1.0.4");
    assert_eq!(o.hb_local_desc(false), "local 10.0.0.4");
    o.cfg
        .sys_metadata
        .insert("back_iface".into(), "eth2".into());
    assert_eq!(o.hb_local_desc(true), "local 10.1.0.4 on eth2");
    assert_eq!(o.hb_local_desc(false), "local 10.0.0.4");
    assert_eq!(o.hb_path_desc(99, true), "peer , local 10.1.0.4 on eth2");
    assert_eq!(
        o.dial_direction(MsgrId::HbBackCli),
        " on back path (local 10.1.0.4 on eth2)"
    );
    assert_eq!(
        o.dial_direction(MsgrId::HbFrontCli),
        " on front path (local 10.0.0.4)"
    );
    assert_eq!(o.dial_direction(MsgrId::Cluster), "");
}

#[test]
fn boot_metadata_iface_and_bdev_extras() {
    let mut o = mk_osd("bootmeta");
    let m = o.boot_metadata();
    assert_eq!(m["front_iface"], "");
    // the device/NUMA identity keys of spec 3.3.1: facts this daemon owns; unresolved or non-existent facts
    // (BlueFS/BlueStore internals) are omitted, not invented
    assert!(!m.contains_key("bluefs"));
    assert!(!m.contains_key("bluestore_allocator"));
    assert!(!m.contains_key("bluestore_min_alloc_size"));
    assert_eq!(m["network_numa_unknown_ifaces"], "{back_iface,front_iface}");
    assert!(!m.contains_key("network_numa_nodes"));
    o.cfg
        .sys_metadata
        .insert("front_iface".into(), "eth1".into());
    o.cfg
        .sys_metadata
        .insert("back_iface".into(), "eth1".into());
    let m = o.boot_metadata();
    assert_eq!(m["front_iface"], "eth1");
    assert_eq!(m["back_iface"], "eth1");
}

#[test]
fn boot_sequence_up_and_beacon() {
    let mut o = mk_osd("boot");
    o.state = State::Preboot;
    // no map yet: waits and asks for epoch 1 onwards
    o.preboot(1, 10);
    assert!(o.t.subs.iter().any(|s| s.0 == "osdmap" && s.1 == 1));
    assert!(boots(&o).is_empty());
    // map 8 (osd 3 exists, not up), newest 10: close enough -> boot
    let m8 = mk_map(8, 4, &[0, 1, 2], &o, 0);
    deliver(&mut o, m8, 8);
    let b = boots(&o);
    assert_eq!(b.len(), 1, "log: {:?}", o.logs);
    let b = &b[0];
    assert_eq!(o.state, State::Booting);
    assert_eq!(b.version, 8);
    assert_eq!(b.boot_epoch, 0);
    assert_eq!(b.sb.current_epoch, 8);
    assert_eq!(b.hb_back_addrs, o.hb_back_addrs);
    assert_eq!(b.cluster_addrs, o.cluster_addrs);
    assert_eq!(b.hb_front_addrs, o.hb_front_addrs);
    assert_eq!(b.osd_features, msgr2::FEATURES_SUPPORTED_DEFAULT);
    for k in [
        "hostname",
        "ceph_version_short",
        "ceph_version",
        "osd_objectstore",
        "flashstore_version",
        "default_device_class",
        "rotational",
        "front_addr",
        "back_addr",
        "hb_front_addr",
        "hb_back_addr",
    ] {
        assert!(b.metadata.contains_key(k), "missing metadata key {k}");
    }
    assert_eq!(b.metadata["osd_objectstore"], "bluestore");
    assert!(!b.metadata.contains_key("osd_type")); // classic omits it; any non-crimson value makes the mon log an error
    assert_eq!(b.metadata["rotational"], "0");
    assert_eq!(b.metadata["default_device_class"], "nvme");
    // superblock persisted with the stored interval
    let sb = o
        .store
        .as_ref()
        .unwrap()
        .load_superblock()
        .unwrap()
        .unwrap();
    assert_eq!(sb.current_epoch, 8);
    assert_eq!(sb.mapc.get(&8), Some(&1));
    // mon marks us up in epoch 9 with our addrs -> ACTIVE, beacon, standing osdmap sub
    let m9 = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m9, 9);
    assert_eq!(o.state, State::Active, "log: {:?}", o.logs);
    assert_eq!((o.up_epoch, o.boot_epoch), (9, 9));
    assert_eq!(
        count(
            &o,
            |m| matches!(m, AnyMessage::MOSDBeacon(b) if b.version == 9 && b.pgs.is_empty())
        ),
        1
    );
    assert!(
        o.t.subs
            .iter()
            .any(|s| s.0 == "osdmap" && s.1 == 10 && s.2 == 0)
    );
    assert_eq!(o.hb_peer_ids(), vec![0, 1, 2]);
    // a one-shot map request while ACTIVE (YOU_DIED, map gap, PG wait) keeps the osdmap sub standing
    o.mon_sub("osdmap", 10, messages::SubItem::ONETIME);
    assert_eq!(o.t.subs.last(), Some(&("osdmap".to_owned(), 10, 0)));
    let sb = o
        .store
        .as_ref()
        .unwrap()
        .load_superblock()
        .unwrap()
        .unwrap();
    assert_eq!((sb.mounted, sb.clean_thru, sb.current_epoch), (9, 9, 9));
    // beacon cadence: nothing before the interval, then one
    let n = count(&o, |m| matches!(m, AnyMessage::MOSDBeacon(_)));
    o.on_timer(Duration::from_secs(100));
    assert_eq!(count(&o, |m| matches!(m, AnyMessage::MOSDBeacon(_))), n);
    o.on_timer(Duration::from_secs(400));
    assert_eq!(count(&o, |m| matches!(m, AnyMessage::MOSDBeacon(_))), n + 1);
}

#[test]
fn preboot_gates() {
    let mut o = mk_osd("gates");
    o.state = State::Preboot;
    // noup flag
    let mut m = mk_map(5, 4, &[0, 1, 2], &o, 0);
    m.flags |= map_flags::NOUP;
    deliver(&mut o, m, 5);
    assert!(boots(&o).is_empty() && o.state == State::Preboot);
    // sortbitwise missing
    let mut m = mk_map(6, 4, &[0, 1, 2], &o, 0);
    m.flags = 0;
    deliver(&mut o, m, 6);
    assert!(boots(&o).is_empty());
    // far behind the mon: keeps fetching instead of booting
    let m = mk_map(7, 4, &[0, 1, 2], &o, 0);
    deliver(&mut o, m, 100);
    o.preboot(1, 100);
    assert!(boots(&o).is_empty());
    assert!(o.t.subs.iter().any(|s| s.0 == "osdmap" && s.1 == 8));
    // per-osd NOUP
    let mut m = mk_map(8, 4, &[0, 1, 2], &o, 0);
    m.osd_state[3] |= osd_state::NOUP;
    deliver(&mut o, m, 8);
    assert!(boots(&o).is_empty());
    // destroyed in the newest map: clean exit
    let mut m = mk_map(9, 4, &[0, 1, 2], &o, 0);
    m.osd_state[3] |= osd_state::DESTROYED;
    deliver(&mut o, m, 9);
    assert_eq!(o.exit_code(), Some(0));
}

/// A preboot that waits for a map (noup, catching up) does not probe the mon again every tick: the next map or a new
/// mon session re-runs it (spec osd-lifecycle 3.2 re-trigger points); a refused probe is still retried by the tick.
#[test]
fn parked_preboot_does_not_probe_the_mon_every_tick() {
    let mut o = mk_osd("parked");
    o.start_boot();
    assert_eq!((o.state, o.t.version_requests), (State::Preboot, 1));
    let mut m = mk_map(5, 4, &[0, 1, 2], &o, 0);
    m.flags |= map_flags::NOUP;
    o.pending_version = None; // the probe was answered
    deliver(&mut o, m, 5);
    assert!(o.preboot_parked && boots(&o).is_empty());
    for s in 1..=30 {
        o.on_timer(Duration::from_secs(s));
    }
    assert_eq!(
        o.t.version_requests, 1,
        "parked preboot probed the mon again"
    );
    // noup cleared: the map re-runs preboot and boots
    let m = mk_map(6, 4, &[0, 1, 2], &o, 0);
    deliver(&mut o, m, 6);
    assert_eq!(boots(&o).len(), 1);
    // a probe that was refused while the session is up is retried by the tick
    let mut o = mk_osd("refused");
    o.start_boot();
    o.pending_version = None;
    o.on_timer(Duration::from_secs(2));
    assert_eq!(o.t.version_requests, 2);
}

/// CRUSH map with osd.0..3 under host -2 (osd.3, device class 0) / host -3, both under root -1.
fn group_crush() -> Vec<u8> {
    let mut c = crush::CrushMap::new();
    c.type_map = BTreeMap::from([(0, "osd".into()), (1, "host".into()), (10, "root".into())]);
    c.add_bucket(crush::Bucket::straw2(-2, 1, &[(2, 1), (3, 1)]));
    c.add_bucket(crush::Bucket::straw2(-3, 1, &[(0, 1), (1, 1)]));
    c.add_bucket(crush::Bucket::straw2(-1, 10, &[(-2, 2), (-3, 2)]));
    for i in 0..4 {
        c.name_map.insert(i, format!("osd.{i}"));
    }
    c.name_map.insert(-1, "default".into());
    c.name_map.insert(-2, "h1".into());
    c.name_map.insert(-3, "h2".into());
    c.class_name.insert(0, "ssd".into());
    c.class_map.insert(3, 0);
    c.encode()
}

/// `ceph osd set-group noup <bucket|class>` holds the boot like the global / per-OSD flag (spec 3.2); a flag on a
/// bucket we are not under or on another class does not; a group noup change while booting re-boots (classic).
#[test]
fn preboot_honours_group_noup() {
    let mut o = mk_osd("groupnoup");
    o.state = State::Preboot;
    let crush = group_crush();
    let mk = |e: u32, o: &Osd| {
        let mut m = mk_map(e, 4, &[0, 1, 2], o, 0);
        m.set_crush(crush.clone());
        m
    };
    // our host, then the root above it
    for (e, b) in [(5, -2), (6, -1)] {
        let mut m = mk(e, &o);
        m.crush_node_flags.insert(b, osd_state::NOUP);
        deliver(&mut o, m, e);
        assert!(boots(&o).is_empty(), "noup on bucket {b}");
    }
    // our device class
    let mut m = mk(7, &o);
    m.device_class_flags.insert(0, osd_state::NOUP);
    deliver(&mut o, m, 7);
    assert!(boots(&o).is_empty(), "noup on our class");
    // other host / other flag on our host: boot
    let mut m = mk(8, &o);
    m.crush_node_flags.insert(-3, osd_state::NOUP);
    m.crush_node_flags.insert(-2, osd_state::NOOUT);
    deliver(&mut o, m, 8);
    assert_eq!(boots(&o).len(), 1);
    assert_eq!(o.state, State::Booting);
    // a map without a noup change keeps the boot in flight
    let mut m = mk(9, &o);
    m.crush_node_flags.insert(-3, osd_state::NOUP);
    deliver(&mut o, m, 9);
    assert_eq!(o.state, State::Booting);
    // noup appears on our host while the boot is in flight: the boot starts over (preboot, held by noup)
    let mut m = mk(10, &o);
    m.crush_node_flags.insert(-2, osd_state::NOUP);
    deliver(&mut o, m, 10);
    assert_eq!(
        o.state,
        State::Preboot,
        "group noup change while booting restarts the boot"
    );
    assert!(!o.do_restart);
    assert_eq!(boots(&o).len(), 1);
}

#[test]
fn purged_snaps_gate_then_boot() {
    let mut o = mk_osd("purged");
    o.state = State::Preboot;
    // pretend we hold map 5 but never recorded purged snaps (gap): catch-up first
    o.sb.current_epoch = 5;
    o.sb.purged_snaps_last = 0;
    let m = mk_map(5, 4, &[0, 1, 2], &o, 0);
    o.mc.set_osdmap(m.clone());
    o.map = Some(std::sync::Arc::new(m));
    o.preboot(1, 5);
    assert!(boots(&o).is_empty());
    let req =
        o.t.sent
            .iter()
            .find_map(|m| match m {
                AnyMessage::MMonGetPurgedSnaps(r) => Some(r.clone()),
                _ => None,
            })
            .expect("purged snaps request");
    assert_eq!((req.start, req.last), (1, 6));
    o.on_purged_snaps(messages::MMonGetPurgedSnapsReply {
        version: 0,
        start: 1,
        last: 6,
        purged_snaps: BTreeMap::new(),
    });
    assert_eq!(o.sb.purged_snaps_last, 6);
    o.pending_version = None;
    o.start_boot();
    assert_eq!(o.state, State::Preboot);
    o.preboot(1, 5);
    assert_eq!(boots(&o).len(), 1);
}

#[test]
fn wrongly_marked_down_reboots_with_new_nonce() {
    let mut o = mk_osd("wmd");
    o.state = State::Booting;
    o.bind_epoch = 0;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    assert_eq!(o.state, State::Active);
    let nonce0 = o.cluster_addrs.0[0].nonce;
    let pub0 = o.public_addrs.clone();
    // the mon marks us down
    let m = mk_map(10, 4, &[0, 1, 2], &o, 0);
    deliver(&mut o, m, 10);
    assert_eq!(o.up_epoch, 0);
    assert_eq!(o.bind_epoch, 10);
    assert_eq!(o.markdown_log.len(), 1);
    assert_ne!(
        o.cluster_addrs.0[0].nonce, nonce0,
        "cluster addr must change"
    );
    assert_eq!(o.public_addrs, pub0, "public messenger keeps identity");
    assert_eq!(
        count(
            &o,
            |m| matches!(m, AnyMessage::MOSDMarkMeDead(d) if d.epoch == 10)
        ),
        1
    );
    assert!(o.state == State::Preboot || o.state == State::WaitingForHealthy);
    // reboot: preboot decides to boot again with boot_epoch kept
    o.pending_version = None;
    o.state = State::Preboot;
    o.preboot(1, 10);
    let b = boots(&o);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].boot_epoch, 9);
    assert_eq!(b[0].cluster_addrs, o.cluster_addrs);
    // too many markdowns: shut down instead
    o.state = State::Active;
    o.markdown_log = vec![Duration::from_secs(1); 5];
    let m = mk_map(11, 4, &[0, 1, 2], &o, 0);
    deliver(&mut o, m, 11);
    assert!(o.state == State::Stopping || o.exit_code().is_some());
}

/// C2: after a wrong mark-down the OSD rebuilds its heartbeat peers and waits until enough of them answer before it
/// boots again (osd-lifecycle 3.8): without peers it re-booted at once and flapped (map churn per cycle).
#[test]
fn wrongly_marked_down_waits_for_healthy_peers() {
    let mut o = mk_osd("wmd-wait");
    o.state = State::Booting;
    let m = mk_map(9, 6, &[0, 1, 2, 3, 4, 5], &o, 9);
    deliver(&mut o, m, 9);
    assert_eq!(o.state, State::Active);
    let m = mk_map(10, 6, &[0, 1, 2, 4, 5], &o, 0);
    deliver(&mut o, m, 10);
    assert_eq!(
        o.state,
        State::WaitingForHealthy,
        "must not re-boot at once"
    );
    assert_eq!(
        o.hb.peers.keys().copied().collect::<Vec<_>>(),
        [0, 1, 2, 4, 5]
    );
    assert!(!o.is_healthy());
    o.tick();
    assert_eq!(o.state, State::WaitingForHealthy);
    // two of five peers answer on back and front: 2 >= 0.33 * 5 -> boot
    for p in [0, 1] {
        let h = o.hb.peers.get_mut(&p).unwrap();
        h.last_rx_back = Some(o.now);
        h.last_rx_front = Some(o.now);
    }
    o.tick();
    assert_eq!(o.state, State::Preboot);
}

/// The rebind of a wrongly-marked-down OSD pings its fresh peer set at once, without a tick and without waiting for the
/// randomized round grid: the health gate needs replies, and every round of waiting delays the MOSDBoot the mon expects.
#[test]
fn rebind_pings_the_new_peer_set_without_a_tick() {
    let mut o = mk_osd("wmd-ping-now");
    o.state = State::Booting;
    let m = mk_map(9, 6, &[0, 1, 2, 3, 4, 5], &o, 9);
    deliver(&mut o, m, 9);
    assert_eq!(o.state, State::Active);
    let before = o.t.out.len();
    let m = mk_map(10, 6, &[0, 1, 2, 4, 5], &o, 0);
    deliver(&mut o, m, 10);
    assert_eq!(o.state, State::WaitingForHealthy);
    let peers: Vec<i32> = o.hb.peers.keys().copied().collect();
    assert_eq!(peers, [0, 1, 2, 4, 5]);
    let pings: Vec<u64> = o.t.out[before..]
        .iter()
        .filter(|f| {
            <MOSDPing as messages::Message>::decode(f.2.1, &f.3.front, &[], &[])
                .is_ok_and(|p| p.op == MOSDPing::PING)
        })
        .map(|f| f.0)
        .collect();
    for osd in peers {
        let p = &o.hb.peers[&osd];
        for (dir, link) in [("back", p.back), ("front", p.front)] {
            let link = link.unwrap_or_else(|| panic!("osd.{osd} has no {dir} link"));
            assert!(
                pings.contains(&link),
                "no PING on the osd.{osd} {dir} link {link}: {pings:?}"
            );
        }
    }
}

/// A PING_REPLY that satisfies the health gate boots right there: the mon already marked us down, so the MOSDBoot must
/// not wait for the next 1 s tick (the ratio rule itself is unchanged).
#[test]
fn healthy_ping_reply_boots_without_a_tick() {
    let mut o = mk_osd("wmd-reply-boot");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    assert_eq!(o.state, State::Active);
    let before = o.t.out.len();
    let m = mk_map(10, 4, &[0, 1, 2], &o, 0);
    deliver(&mut o, m, 10);
    assert_eq!(o.state, State::WaitingForHealthy);
    assert!(boots(&o).is_empty());
    let (back, front) = {
        let p = &o.hb.peers[&0];
        (p.back.unwrap(), p.front.unwrap())
    };
    let pings: Vec<(u64, UTime)> = o.t.out[before..]
        .iter()
        .filter_map(|f| {
            let p = <MOSDPing as messages::Message>::decode(f.2.1, &f.3.front, &[], &[]).ok()?;
            (p.op == MOSDPing::PING).then_some((f.0, p.ping_stamp))
        })
        .collect();
    let stamp = |link: u64| {
        pings
            .iter()
            .find(|(l, _)| *l == link)
            .map(|(_, s)| *s)
            .unwrap_or_else(|| panic!("no PING on link {link}: {pings:?}"))
    };
    // both paths of osd.0 answer: 1 >= 0.33 * 3 peers, so the gate opens
    for link in [back, front] {
        let reply = MOSDPing {
            fsid: FSID,
            map_epoch: 10,
            op: MOSDPing::PING_REPLY,
            ping_stamp: stamp(link),
            pad_len: 0,
            up_from: 1,
            mono_ping_stamp: messages::span_from_nanos(1_000_000_000),
            mono_send_stamp: messages::span_from_nanos(2_000_000_000),
            delta_ub: None,
        };
        o.on_ping(link, reply);
        if link == back {
            assert_eq!(
                o.state,
                State::WaitingForHealthy,
                "one answered path is not a healthy peer"
            );
        }
    }
    assert_eq!(
        o.state,
        State::Preboot,
        "the healthy reply boots at once, without a tick"
    );
    assert!(boots(&o).is_empty(), "preboot asks the mon first");
    // the mon answers MMonGetVersion (the harness answers 77 without a session): preboot decides the boot
    assert_eq!(o.pending_version, Some(77));
    o.pending_version = None;
    o.preboot(1, 10);
    assert_eq!(boots(&o).len(), 1, "log: {:?}", o.logs);
}

/// A waiting OSD keeps its failure observations to itself: the mon ignores reports from a down reporter.
#[test]
fn waiting_for_healthy_sends_no_failure_reports() {
    let mut o = mk_osd("wmd-nofail");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    let m = mk_map(10, 4, &[0, 1, 2], &o, 0);
    deliver(&mut o, m, 10);
    assert_eq!(o.state, State::WaitingForHealthy);
    o.now = Duration::from_secs(100);
    {
        let p = o.hb.peers.get_mut(&0).unwrap();
        p.first_tx = Some(Duration::from_secs(60));
        p.history.insert(
            1,
            crate::hb::Entry::new(Duration::from_secs(80), 2, Duration::ZERO),
        );
    }
    o.tick();
    assert_eq!(count(&o, |m| matches!(m, AnyMessage::MOSDFailure(_))), 0);
}

/// Map of `hosts` x `per` OSDs, all up, with a CRUSH tree root -> host -> osd (ids contiguous per host).
fn hosts_map(hosts: i32, per: i32) -> OsdMap {
    let n = hosts * per;
    let mut m = OsdMap::default();
    m.epoch = 1;
    m.max_osd = n;
    m.osd_state = vec![osd_state::EXISTS | osd_state::UP; n as usize];
    m.osd_weight = vec![0x10000; n as usize];
    m.osd_info = vec![osdmap::OsdInfo::default(); n as usize];
    let mut c = crush::CrushMap::new();
    c.type_map = BTreeMap::from([(0, "osd".into()), (1, "host".into()), (10, "root".into())]);
    let mut root = Vec::new();
    for h in 0..hosts {
        let items: Vec<(i32, u32)> = (h * per..(h + 1) * per).map(|o| (o, 0x10000)).collect();
        c.add_bucket(crush::Bucket::straw2(-2 - h, 1, &items));
        root.push((-2 - h, 0x10000 * per as u32));
    }
    c.add_bucket(crush::Bucket::straw2(-1, 10, &root));
    c.finalize();
    m.set_crush(c.encode());
    m
}

/// C1: with every OSD of one host failed at once, each of them is pinged by OSDs of >= 2 other hosts
/// (`mon_osd_min_down_reporters` = 2 distinct `host` subtrees), without any PG peers. The id-ring-only peer set
/// left the middle of a host covered by the neighbouring host alone (no mark-down for `mon_osd_report_timeout`).
#[test]
fn heartbeat_peers_report_a_failed_host_from_two_other_hosts() {
    for (hosts, per) in [(3, 12), (3, 4), (4, 10), (2, 12), (5, 16)] {
        let map = hosts_map(hosts, per);
        let none = std::collections::BTreeSet::new();
        let peers: Vec<_> = (0..hosts * per)
            .map(|me| {
                crate::hb::want_peers(&map, me, &none, 10, 2, &crate::hb::subtrees(&map, "host"))
            })
            .collect();
        let need = (hosts - 1).min(2) as usize;
        for dead in 0..hosts {
            for t in dead * per..(dead + 1) * per {
                let reporting: std::collections::BTreeSet<i32> = (0..hosts * per)
                    .filter(|o| o / per != dead && peers[*o as usize].contains(&t))
                    .map(|o| o / per)
                    .collect();
                assert!(
                    reporting.len() >= need,
                    "{hosts}x{per}: osd.{t} pinged from hosts {reporting:?}"
                );
            }
        }
        // the subtree pick never adds OSDs of our own host twice and the set reaches min_peers
        for (me, p) in peers.iter().enumerate() {
            assert!(
                p.len() >= 10.min(hosts as usize * per as usize - 1),
                "osd.{me}: {p:?}"
            );
            assert!(!p.contains(&(me as i32)));
        }
    }
}

/// PG peers are always heartbeat peers (when up); a down PG peer is not.
#[test]
fn heartbeat_peers_include_up_pg_peers() {
    let mut map = hosts_map(4, 10);
    map.osd_state[33] &= !osd_state::UP;
    let pg = std::collections::BTreeSet::from([25, 33, 39]);
    let p = crate::hb::want_peers(&map, 0, &pg, 10, 2, &crate::hb::subtrees(&map, "host"));
    assert!(
        p.contains(&25) && p.contains(&39) && !p.contains(&33),
        "{p:?}"
    );
    // stable: the same inputs give the same set (no churn on the periodic recompute)
    assert_eq!(
        p,
        crate::hb::want_peers(&map, 0, &pg, 10, 2, &crate::hb::subtrees(&map, "host"))
    );
}

/// C7: a full map from the mon that does not decode stops the OSD (mark down, exit 1) instead of leaving it up at a
/// stale epoch with its PGs waiting forever.
#[test]
fn undecodable_full_map_stops_the_osd() {
    let mut o = mk_osd("undecodable");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    assert_eq!(o.state, State::Active);
    o.stop_on_undecodable_osdmap((10, "bad crc".into()));
    assert_eq!(o.state, State::Stopping);
    assert_eq!(o.fail_code, Some(1));
}

/// `osd_mon_shutdown_timeout` is a float option: 2.5 waits 2.5 s for the mark-down ack, not 2.
#[test]
fn mon_shutdown_timeout_keeps_fractions() {
    let mut o = mk_osd("shutdown-frac");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    o.conf
        .set(Level::Mon, "osd_mon_shutdown_timeout", "2.5")
        .unwrap();
    o.begin_shutdown(true);
    assert_eq!(
        o.shutdown_deadline,
        Some(o.now + Duration::from_millis(2500))
    );
}

/// NT-deadcode-04: `osd_fast_shutdown_notify_mon = false` skips the mark-down only for the fast shutdown (default);
/// `osd_fast_shutdown = false` always tells the mon, like classic `prepare_to_stop`.
#[test]
fn full_shutdown_always_notifies_the_mon() {
    for (fast, notify, want) in [
        ("true", "true", true),
        ("true", "false", false),
        ("false", "false", true),
    ] {
        let mut o = mk_osd("shutdown-fast");
        o.state = State::Booting;
        let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
        deliver(&mut o, m, 9);
        o.conf.set(Level::Mon, "osd_fast_shutdown", fast).unwrap();
        o.conf
            .set(Level::Mon, "osd_fast_shutdown_notify_mon", notify)
            .unwrap();
        o.begin_shutdown(true);
        assert_eq!(o.shutdown_notify, want, "fast {fast} notify {notify}");
    }
}

#[test]
fn addr_change_counts_as_wrongly_marked_down() {
    let mut o = mk_osd("addr");
    o.state = State::Booting;
    {
        let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
        deliver(&mut o, m, 9);
    }
    assert_eq!(o.state, State::Active);
    let mut m = mk_map(10, 4, &[0, 1, 2, 3], &o, 9);
    m.cluster_addrs[3] = addr([10, 1, 0, 99], 6801, 1);
    deliver(&mut o, m, 10);
    assert_eq!(o.markdown_log.len(), 1);
    // spec 7.4: log which one, with the addrs the mon has and ours
    let logs = format!("{:?}", o.logs);
    assert!(logs.contains("cluster: map"), "{logs}");
    assert!(logs.contains("10.1.0.99"), "{logs}");
    assert!(logs.contains("10.1.0.4"), "{logs}");
}

/// A want above our map epoch (split gate nudge, up_thru E+1) must still carry `version` = our epoch: the mon parks
/// a message whose version it has not committed (`wait_for_readable`, idle cluster = forever) and records
/// up_thru = version (an epoch we never consumed would over-claim maybe_went_rw).
#[test]
fn alive_version_is_our_epoch_even_when_want_is_ahead() {
    let mut o = mk_osd("alive");
    o.state = State::Booting;
    {
        let mut m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
        m.osd_info[3].up_thru = 9;
        deliver(&mut o, m, 9);
    }
    assert_eq!(o.state, State::Active);
    o.t.sent.clear();
    o.want_up_thru_inner(10);
    let a: Vec<_> =
        o.t.sent
            .iter()
            .filter_map(|m| match m {
                AnyMessage::MOSDAlive(a) => Some((a.version, a.want)),
                _ => None,
            })
            .collect();
    assert_eq!(a, vec![(9, 10)]);
}

#[test]
fn graceful_shutdown_sends_mark_me_down_and_waits_for_ack() {
    let mut o = mk_osd("shut");
    o.state = State::Booting;
    {
        let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
        deliver(&mut o, m, 9);
    }
    assert_eq!(o.state, State::Active);
    o.shutdown(Duration::from_secs(5));
    assert_eq!(o.state, State::Stopping);
    assert!(o.exit_code().is_none());
    let d =
        o.t.sent
            .iter()
            .find_map(|m| match m {
                AnyMessage::MOSDMarkMeDown(d) => Some(d.clone()),
                _ => None,
            })
            .expect("mark me down");
    assert!(d.request_ack && d.down_and_dead);
    assert_eq!((d.target_osd, d.epoch), (3, 9));
    assert_eq!(d.target_addrs, o.public_addrs);
    // ack arrives
    let mut ack = d.clone();
    ack.request_ack = false;
    o.on_mon_message(AnyMessage::MOSDMarkMeDown(ack));
    assert_eq!(o.exit_code(), Some(0));
}

#[test]
fn shutdown_without_ack_times_out() {
    let mut o = mk_osd("shut2");
    o.state = State::Booting;
    {
        let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
        deliver(&mut o, m, 9);
    }
    o.shutdown(Duration::from_secs(5));
    o.on_timer(Duration::from_secs(8));
    assert!(o.exit_code().is_none());
    o.on_timer(Duration::from_secs(11));
    assert_eq!(o.exit_code(), Some(0));
}

#[test]
fn shutdown_while_not_up_exits_at_once() {
    let mut o = mk_osd("shut3");
    o.shutdown(Duration::from_secs(2));
    assert_eq!(o.exit_code(), Some(0));
    assert_eq!(count(&o, |m| matches!(m, AnyMessage::MOSDMarkMeDown(_))), 0);
}

#[test]
fn heartbeat_peer_selection_ring_and_fill() {
    let mut o = mk_osd("hbsel");
    o.state = State::Booting;
    // 15 osds, all up, we are 3
    let up: Vec<i32> = (0..15).collect();
    {
        let m = mk_map(9, 15, &up, &o, 9);
        deliver(&mut o, m, 9);
    }
    let peers = o.hb_peer_ids();
    assert_eq!(peers.len(), 10);
    assert!(
        peers.contains(&4) && peers.contains(&2),
        "next and prev neighbours: {peers:?}"
    );
    assert!(!peers.contains(&3));
    // a peer going down is dropped
    let up2: Vec<i32> = (0..15).filter(|i| *i != 4).collect();
    {
        let m = mk_map(10, 15, &up2, &o, 9);
        deliver(&mut o, m, 10);
    }
    assert!(!o.hb_peer_ids().contains(&4));
}

#[test]
fn ping_gets_reply_and_you_died() {
    let mut o = mk_osd("ping");
    o.state = State::Booting;
    {
        let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
        deliver(&mut o, m, 9);
    }
    // a server-side hb link from osd.1 (fake peer info)
    let id = o.on_accept(
        Listener::HbBack,
        crate::osd::sock4([10, 1, 0, 11], 40000),
        Duration::from_secs(10),
    );
    o.links.get_mut(&id).unwrap().peer = Some(msgr2::PeerInfo {
        name: EntityName::osd(1),
        addrs: addr([10, 1, 0, 11], 40000, 1),
        features: u64::MAX,
        lossy: true,
        resumed: false,
        global_id: 1,
        auth_name: None,
    });
    let p = MOSDPing {
        fsid: FSID,
        map_epoch: 9,
        op: MOSDPing::PING,
        ping_stamp: UTime::new(5, 6),
        pad_len: 1971,
        up_from: 1,
        mono_ping_stamp: messages::span_from_nanos(1_000_000_000),
        mono_send_stamp: messages::span_from_nanos(1_000_000_001),
        delta_ub: None,
    };
    // foreign fsid is dropped silently
    let mut bad = p.clone();
    bad.fsid = Uuid([1; 16]);
    o.on_ping(id, bad);
    let replies = |o: &Osd| o.t.out.iter().filter(|f| f.0 == id).count();
    o.on_ping(id, p.clone());
    // osd.1 is up in our map, so no YOU_DIED: exactly the reply
    assert_eq!(replies(&o), 1);
    // C4: a core stopped making progress (internal watchdog unhealthy): pings are dropped so peers report us down
    let live: &'static crate::liveness::Liveness = Box::leak(Box::default());
    o.set_liveness(live);
    let mut chk = crate::liveness::Checker::default();
    live.beat(2);
    chk.check(live, Duration::from_secs(0), |_| {});
    chk.check(live, Duration::from_secs(16), |_| {});
    assert!(live.unhealthy());
    o.on_ping(id, p.clone());
    assert_eq!(replies(&o), 1, "no reply while unhealthy");
    assert!(!o.is_healthy());
    live.beat(2);
    chk.check(live, Duration::from_secs(17), |_| {});
    o.on_ping(id, p.clone());
    assert_eq!(replies(&o), 2);
    // a ping from an OSD our map does not hold up (osd.7 does not exist): YOU_DIED, padded like every ping
    let dead = o.on_accept(
        Listener::HbBack,
        crate::osd::sock4([10, 1, 0, 17], 40001),
        Duration::from_secs(10),
    );
    o.links.get_mut(&dead).unwrap().peer = Some(msgr2::PeerInfo {
        name: EntityName::osd(7),
        addrs: addr([10, 1, 0, 17], 40001, 1),
        features: u64::MAX,
        lossy: true,
        resumed: false,
        global_id: 2,
        auth_name: None,
    });
    o.on_ping(dead, p);
    let f =
        o.t.out
            .iter()
            .rfind(|f| f.0 == dead)
            .expect("YOU_DIED sent");
    let y = <MOSDPing as messages::Message>::decode(f.2.1, &f.3.front, &[], &[]).unwrap();
    assert_eq!(y.op, MOSDPing::YOU_DIED);
    assert_eq!(
        y.pad_len,
        MOSDPing::pad_len_for(2000),
        "osd_heartbeat_min_size padding"
    );
    assert!(y.pad_len > 0);
}

/// MOSDFull carries the osdmap epoch as its PSM version (classic): the mon replies with incrementals from there,
/// a version of 0 would make it send a full map.
#[test]
fn full_report_psm_version_is_map_epoch() {
    let mut o = mk_osd("fullver");
    o.state = State::Booting;
    {
        let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
        deliver(&mut o, m, 9);
    }
    o.t.sent.clear();
    o.send_full();
    let v =
        o.t.sent
            .iter()
            .find_map(|m| match m {
                messages::AnyMessage::MOSDFull(f) => Some((f.version, f.map_epoch)),
                _ => None,
            })
            .expect("MOSDFull sent");
    assert_eq!(v, (9, 9));
    // same for MOSDPGTemp (every pg_temp request goes through `send_pg_temp`)
    o.t.sent.clear();
    o.send_pg_temp(std::iter::once((denc::types::PgT::new(1, 0), vec![0, 1])).collect());
    let v =
        o.t.sent
            .iter()
            .find_map(|m| match m {
                messages::AnyMessage::MOSDPGTemp(t) => Some((t.version, t.map_epoch)),
                _ => None,
            })
            .expect("MOSDPGTemp sent");
    assert_eq!(v, (9, 9));
}

/// spec 4: the first msgr2 entry is the target. Our OSD holds IPv4 only, so a dual-stack peer that lists IPv6 first
/// (classic default order) is dialled on its IPv4 v2 entry, and the source bind is our cluster address of that family.
#[test]
fn dial_uses_the_peer_entry_of_a_family_we_bind() {
    let mut o = mk_osd("dial-family");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    let peer = EntityAddrVec(vec![
        EntityAddr::v6(
            EntityAddr::TYPE_MSGR2,
            7,
            "fd00:77::21"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
            6800,
            0,
        ),
        EntityAddr::v6(
            EntityAddr::TYPE_LEGACY,
            7,
            "fd00:77::21"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
            6789,
            0,
        ),
        EntityAddr::v4(EntityAddr::TYPE_MSGR2, 7, [10, 0, 0, 21], 6800),
        EntityAddr::v4(EntityAddr::TYPE_LEGACY, 7, [10, 0, 0, 21], 6789),
    ]);
    let id = o
        .dial(MsgrId::Cluster, Purpose::Peer(1), EntityName::OSD, &peer)
        .expect("a family we bind");
    o.pump();
    let mut got = None;
    while let Some(c) = o.poll_io() {
        if let IoCmd::Dial { conn, target, src } = c
            && conn == id
        {
            got = Some((target, src));
        }
    }
    let (target, src) = got.expect("dial issued");
    assert_eq!(
        target, peer.0[2],
        "the IPv4 v2 entry, not the IPv6 first entry"
    );
    assert_eq!(src, Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 4))));
}

/// A peer that only advertises a family we do not bind is not dialled at all (no link, no queued ping, hence no failure
/// report, spec 8), and the reason is logged loudly once.
#[test]
fn a_peer_of_an_unbound_family_is_not_dialled() {
    let mut o = mk_osd("dial-nofamily");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    let v6 = "fd00:77::21"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    let peer = EntityAddrVec::single(EntityAddr::v6(EntityAddr::TYPE_MSGR2, 7, v6, 6800, 0));
    assert!(
        o.dial(MsgrId::Cluster, Purpose::Peer(1), EntityName::OSD, &peer)
            .is_none()
    );
    o.pump();
    while let Some(c) = o.poll_io() {
        if let IoCmd::Dial { target, .. } = c {
            assert!(
                target.ip().is_none_or(|ip| ip.is_ipv4()),
                "no socket for a family we cannot speak: {target}"
            );
        }
    }
    let logged: Vec<String> = std::iter::from_fn(|| o.poll_log())
        .map(|l| l.text)
        .filter(|l| l.contains("cannot reach"))
        .collect();
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert!(logged[0].contains("fd00:77::21"), "{}", logged[0]);
    // retried every round: the line is not repeated
    let _ = o.dial(MsgrId::Cluster, Purpose::Peer(1), EntityName::OSD, &peer);
    let again: Vec<String> = std::iter::from_fn(|| o.poll_log())
        .map(|l| l.text)
        .filter(|l| l.contains("cannot reach"))
        .collect();
    assert!(again.is_empty(), "{again:?}");
}

/// A classic peer with one explicit IPv6 address and both families enabled advertises a wildcard entry for the other
/// family (`[v2:[v6]:p, v2:0.0.0.0:p+1]`). Our IPv4-only OSD must not dial `0.0.0.0` (it reaches this host, not the
/// peer): no dial, and the unreachable peer is logged.
#[test]
fn a_wildcard_peer_entry_is_never_dialled() {
    let mut o = mk_osd("dial-wildcard");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    let v6 = "fd00:77::10"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    let peer = EntityAddrVec(vec![
        EntityAddr::v6(EntityAddr::TYPE_MSGR2, 7, v6, 6801, 0),
        EntityAddr::v4(EntityAddr::TYPE_MSGR2, 7, [0, 0, 0, 0], 6802),
    ]);
    assert!(
        o.dial(MsgrId::Cluster, Purpose::Peer(1), EntityName::OSD, &peer)
            .is_none()
    );
    o.pump();
    while let Some(c) = o.poll_io() {
        if let IoCmd::Dial { target, .. } = c {
            assert!(
                target.ip().is_none_or(|ip| !ip.is_unspecified()),
                "dialled a wildcard address: {target}"
            );
        }
    }
    assert!(
        std::iter::from_fn(|| o.poll_log()).any(|l| l.text.contains("cannot reach")),
        "the unreachable peer is logged"
    );
}

/// S: heartbeat to a classic dual-stack peer whose IPv6 entry comes first must not end in a failure report just
/// because we cannot dial IPv6. The IPv4 entry is dialled; with no reachable family nothing is queued at all.
#[test]
fn heartbeat_never_reports_a_peer_it_cannot_dial_by_family() {
    let mut o = mk_osd("hb-family");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    assert_eq!(o.state, State::Active);
    let v6 = "fd00:77::20"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets();
    // peer 0: v6 only (a classic peer with ms_bind_ipv4=false) -> nothing to dial for us
    let only6 = EntityAddrVec(vec![
        EntityAddr::v6(EntityAddr::TYPE_MSGR2, 7, v6, 6800, 0),
        EntityAddr::v6(EntityAddr::TYPE_LEGACY, 7, v6, 6789, 0),
    ]);
    // peer 1: dual stack, v6 first -> its v4 entry is dialled
    let both = EntityAddrVec(vec![
        EntityAddr::v6(EntityAddr::TYPE_MSGR2, 8, v6, 6800, 0),
        EntityAddr::v6(EntityAddr::TYPE_LEGACY, 8, v6, 6789, 0),
        EntityAddr::v4(EntityAddr::TYPE_MSGR2, 8, [10, 0, 0, 20], 6800),
        EntityAddr::v4(EntityAddr::TYPE_LEGACY, 8, [10, 0, 0, 20], 6789),
    ]);
    for (osd, addrs) in [(0, only6), (1, both)] {
        o.hb.peers.insert(
            osd,
            crate::hb::HbPeer {
                up_from: 1,
                back_addrs: addrs.clone(),
                front_addrs: addrs,
                ..Default::default()
            },
        );
    }
    o.now = Duration::from_secs(100);
    // keep the peers as inserted: a peer refresh would take the map's (v4) addresses instead
    o.hb.last_update = o.now;
    o.hb_round();
    let p0 = &o.hb.peers[&0];
    assert!(p0.back.is_none() && p0.front.is_none(), "no link to dial");
    assert!(p0.history.is_empty(), "no ping queued, no deadline");
    assert!(p0.first_tx.is_none());
    let p1 = &o.hb.peers[&1];
    assert!(p1.back.is_some() && p1.front.is_some());
    // long after the grace the unreachable peer has produced no failure report
    o.now += Duration::from_secs(120);
    o.heartbeat_check();
    assert!(!o.hb.failure_queue.contains_key(&0));
    assert_eq!(count(&o, |m| matches!(m, AnyMessage::MOSDFailure(_))), 0);
}

#[test]
fn heartbeat_withdrawal_survives_monitor_session_loss() {
    let mut o = mk_osd("hb-withdraw-mon-loss");
    o.state = State::Booting;
    let map = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, map, 9);
    o.now = Duration::from_secs(100);
    o.on_hb_refused(1, true);
    let addrs = o.hb.failure_pending[&1].1.clone();
    let reports = count(&o, |m| matches!(m, AnyMessage::MOSDFailure(_)));

    // The heartbeat recovers while the public monitor connection is partitioned.
    o.t.mon_send_unavailable = true;
    o.hb_cancel_failure(1);
    assert!(!o.hb.failure_pending.contains_key(&1));
    assert!(!o.hb.failure_queue.contains_key(&1));
    assert_eq!(
        count(&o, |m| matches!(m, AnyMessage::MOSDFailure(_))),
        reports
    );
    // Leaving the heartbeat set must not discard the monitor's outstanding withdrawal.
    o.hb_peer_down(1);
    o.t.mon_send_unavailable = false;
    o.hb_requeue_failures();
    assert!(o.hb.failure_cancelling.is_empty());
    let withdrawal =
        o.t.sent
            .iter()
            .rev()
            .find_map(|m| match m {
                AnyMessage::MOSDFailure(f) => Some(f),
                _ => None,
            })
            .unwrap();
    assert_eq!(withdrawal.target_osd, 1);
    assert_eq!(withdrawal.target_addrs, addrs);
    assert_eq!(withdrawal.flags, MOSDFailure::FLAG_ALIVE);
    assert_eq!(withdrawal.failed_for, 0);
    o.hb_requeue_failures();
    assert_eq!(
        count(&o, |m| matches!(m, AnyMessage::MOSDFailure(_))),
        reports + 1
    );
}

#[test]
fn heartbeat_new_failure_supersedes_undelivered_withdrawal() {
    for immediate in [false, true] {
        let mut o = mk_osd(&format!("hb-withdraw-new-failure-{immediate}"));
        o.state = State::Booting;
        let map = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
        deliver(&mut o, map, 9);
        o.now = Duration::from_secs(100);
        o.on_hb_refused(1, true);
        o.t.mon_send_unavailable = true;
        o.hb_cancel_failure(1);
        assert!(o.hb.failure_cancelling.contains_key(&1));
        o.t.mon_send_unavailable = false;
        if immediate {
            o.on_hb_refused(1, true);
        } else {
            o.hb.failure_queue.insert(
                1,
                crate::hb::Failure {
                    since: o.now,
                    back: true,
                    front: false,
                },
            );
            o.flush_failures();
        }
        assert!(o.hb.failure_cancelling.is_empty());
        assert!(o.hb.failure_pending.contains_key(&1));
        let sent = o.t.sent.len();
        o.hb_requeue_failures();
        assert_eq!(o.t.sent.len(), sent + 1);
        assert!(matches!(o.t.sent.last(), Some(AnyMessage::MOSDFailure(f))
            if f.target_osd == 1 && f.flags & MOSDFailure::FLAG_FAILED != 0));
    }
}

#[test]
fn failure_report_then_cancel() {
    let mut o = mk_osd("fail");
    o.state = State::Booting;
    {
        let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
        deliver(&mut o, m, 9);
    }
    assert_eq!(o.state, State::Active);
    // peer 0 was pinged long ago and never answered
    let now = Duration::from_secs(100);
    o.now = now;
    {
        let p = o.hb.peers.get_mut(&0).unwrap();
        p.first_tx = Some(Duration::from_secs(60));
        p.last_tx = Some(Duration::from_secs(60));
        p.history.insert(
            1,
            crate::hb::Entry::new(Duration::from_secs(80), 2, Duration::ZERO),
        );
    }
    o.heartbeat_check();
    assert!(o.hb.failure_queue.contains_key(&0));
    o.flush_failures();
    let f: Vec<_> =
        o.t.sent
            .iter()
            .filter_map(|m| match m {
                AnyMessage::MOSDFailure(f) => Some(f.clone()),
                _ => None,
            })
            .collect();
    assert_eq!(f.len(), 1);
    assert_eq!(
        (f[0].target_osd, f[0].flags, f[0].failed_for, f[0].epoch),
        (0, 1, 40, 9)
    );
    assert_eq!(f[0].target_addrs, o.map.as_ref().unwrap().client_addrs[0]);
    // not re-sent while pending
    o.flush_failures();
    assert_eq!(count(&o, |m| matches!(m, AnyMessage::MOSDFailure(_))), 1);
    // peer answers again -> cancel with flags ALIVE
    o.hb_cancel_failure(0);
    let last =
        o.t.sent
            .iter()
            .rev()
            .find_map(|m| match m {
                AnyMessage::MOSDFailure(f) => Some(f.clone()),
                _ => None,
            })
            .unwrap();
    assert_eq!((last.flags, last.failed_for), (MOSDFailure::FLAG_ALIVE, 0));
    // connection refused -> immediate failure
    o.on_hb_refused(1, true);
    let last =
        o.t.sent
            .iter()
            .rev()
            .find_map(|m| match m {
                AnyMessage::MOSDFailure(f) => Some(f.clone()),
                _ => None,
            })
            .unwrap();
    assert_eq!(last.target_osd, 1);
    assert_eq!(
        last.flags,
        MOSDFailure::FLAG_FAILED | MOSDFailure::FLAG_IMMEDIATE
    );
    assert_eq!(last.failed_for, 21);
}

/// The "reporting osd.N failed" line leaves only with the report itself (review 9d F2): without a mon session the
/// failure stays queued, silently, and a report that did leave is logged once for its failure episode, never per tick.
#[test]
fn failure_report_logs_only_when_sent_and_once_per_episode() {
    let mut o = mk_osd("fail-log");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    assert_eq!(o.state, State::Active);
    o.now = Duration::from_secs(100);
    {
        let p = o.hb.peers.get_mut(&0).unwrap();
        p.first_tx = Some(Duration::from_secs(60));
        p.last_tx = Some(Duration::from_secs(60));
        p.history.insert(
            1,
            crate::hb::Entry::new(Duration::from_secs(80), 2, Duration::ZERO),
        );
    }
    o.heartbeat_check();
    let failed = |o: &Osd| {
        count(o, |m| {
            matches!(m, AnyMessage::MOSDFailure(f)
                if f.target_osd == 0 && f.flags & MOSDFailure::FLAG_FAILED != 0)
        })
    };
    let logged = |o: &Osd| {
        o.logs
            .iter()
            .filter(|l| l.text.contains("reporting osd.0 failed"))
            .count()
    };
    // no mon session: the report stays queued and nothing is logged
    o.t.mon_send_unavailable = true;
    o.flush_failures();
    assert_eq!(failed(&o), 0, "no session, nothing sent");
    assert_eq!(logged(&o), 0, "no session, nothing logged");
    assert!(o.hb.failure_queue.contains_key(&0), "still queued");
    assert!(!o.hb.failure_pending.contains_key(&0), "not pending");
    // the session is back: one report, one line
    o.t.mon_send_unavailable = false;
    o.flush_failures();
    assert_eq!(failed(&o), 1, "the queued failure leaves with the session");
    assert_eq!(logged(&o), 1, "sent once, logged once");
    // the same episode is never logged (or sent) again
    for t in [101u64, 102, 103] {
        o.now = Duration::from_secs(t);
        o.flush_failures();
        assert_eq!(failed(&o), 1, "no repeat at {t}s");
        assert_eq!(logged(&o), 1, "no second line at {t}s");
    }
}

/// A failure the 1 s tick detects is reported on that tick (osd-lifecycle 7.2), not up to `osd_mon_report_interval`
/// (5 s) later: a peer whose ping deadline expires one tick after a report was sent leaves on the next tick. The
/// report interval keeps the periodic work, and a report that is still pending is never repeated by a later tick.
#[test]
fn peer_ping_expiry_after_a_mon_report_is_reported_on_that_tick() {
    let mut o = mk_osd("hb-report-tick");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    assert_eq!(o.state, State::Active);
    let failed = |o: &Osd| {
        count(o, |x| {
            matches!(x, AnyMessage::MOSDFailure(f)
                if f.target_osd == 1 && f.flags & MOSDFailure::FLAG_FAILED != 0)
        })
    };
    // the report interval ran at 10 s; the peer's last ping expires one tick later
    o.now = Duration::from_secs(10);
    o.last_mon_report = o.now;
    {
        let p = o.hb.peers.get_mut(&1).unwrap();
        p.first_tx = Some(Duration::from_secs(1));
        p.last_tx = Some(Duration::from_secs(1));
        p.history.insert(
            1,
            crate::hb::Entry::new(Duration::from_millis(10_500), 2, Duration::ZERO),
        );
    }
    assert_eq!(failed(&o), 0, "nothing detected yet");
    // tick at 11 s: the deadline is past, and the report leaves in this tick (4 s before the next report interval)
    o.on_timer(Duration::from_secs(11));
    assert_eq!(
        failed(&o),
        1,
        "the failure leaves on the tick that detected it"
    );
    assert!(o.hb.failure_pending.contains_key(&1), "recorded as pending");
    let report =
        o.t.sent
            .iter()
            .find_map(|m| match m {
                AnyMessage::MOSDFailure(f) if f.target_osd == 1 => Some(f.clone()),
                _ => None,
            })
            .unwrap();
    assert_eq!(report.failed_for, 10, "failed_since = first_tx at 1 s");
    // still pending: no later tick repeats it before the report interval
    for t in [12u64, 13, 14] {
        o.on_timer(Duration::from_secs(t));
        assert_eq!(failed(&o), 1, "no repeat at {t}s");
    }
    // the report interval itself does not repeat a pending report either (a new mon session requeues it)
    o.on_timer(Duration::from_secs(15));
    assert_eq!(failed(&o), 1, "a pending report is not re-sent");
}

/// A one-NIC flap names the silent path (back vs front), the peer address on that path, and the local address/interface
/// (CS-XXXX / CS-XXXX). The front path that keeps answering is not named.
#[test]
fn heartbeat_failure_log_names_the_failed_path_and_endpoints() {
    let mut o = mk_osd("hb-fail-path");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    assert_eq!(o.state, State::Active);
    o.cfg
        .sys_metadata
        .insert("front_iface".into(), "eth0".into());
    o.cfg
        .sys_metadata
        .insert("back_iface".into(), "eth1".into());
    let now = Duration::from_secs(100);
    o.now = now;
    {
        let p = o.hb.peers.get_mut(&0).unwrap();
        p.first_tx = Some(Duration::from_secs(60));
        p.last_tx = Some(Duration::from_secs(60));
        p.history.insert(
            1,
            crate::hb::Entry::new(Duration::from_secs(80), 2, Duration::ZERO),
        );
        // only the back path is silent: the front replied well within the grace window
        p.last_rx_front = Some(Duration::from_secs(95));
    }
    o.heartbeat_check();
    let f = o.hb.failure_queue[&0];
    assert!(f.back && !f.front, "the back path is silent: {f:?}");
    o.flush_failures();
    let line = o
        .logs
        .iter()
        .find(|l| l.contains("reporting osd.0 failed"))
        .unwrap();
    assert!(line.contains("back path"), "{line}");
    assert!(!line.contains("front path"), "{line}");
    assert!(line.contains("10.1.0.10"), "back peer address: {line}");
    assert!(line.contains("10.1.0.4"), "local cluster address: {line}");
    assert!(line.contains("eth1"), "back interface: {line}");
}

/// The dial-warning key distinguishes the front and back heartbeat messengers, so a one-NIC flap is deduplicated per
/// direction, never collapsed into one entry (CS-XXXX / CS-XXXX).
#[test]
fn dial_warn_key_distinguishes_heartbeat_directions() {
    use crate::osd::{DialWarn, MsgrId, Purpose};
    let front = DialWarn::Failed(Purpose::Hb(1), 4, MsgrId::HbFrontCli);
    let back = DialWarn::Failed(Purpose::Hb(1), 4, MsgrId::HbBackCli);
    assert_ne!(front, back);
    let mut set = BTreeSet::new();
    assert!(set.insert(front));
    assert!(
        set.insert(back),
        "front and back must not collapse: {set:?}"
    );
    let unreachable_front = DialWarn::Unreachable(Purpose::Hb(1), MsgrId::HbFrontCli);
    let unreachable_back = DialWarn::Unreachable(Purpose::Hb(1), MsgrId::HbBackCli);
    assert_ne!(unreachable_front, unreachable_back);
}

/// Disabling heartbeat randomization uses the configured interval exactly (lifecycle spec 5.3).
#[test]
fn heartbeat_without_randomization_uses_exact_interval() {
    let mut o = mk_osd("hb-exact-interval");
    o.conf
        .set(
            crate::config::Level::Override,
            "debug_disable_randomized_ping",
            "true",
        )
        .unwrap();
    for interval in [1, 6, 60] {
        o.conf
            .set(
                crate::config::Level::Override,
                "osd_heartbeat_interval",
                &interval.to_string(),
            )
            .unwrap();
        o.now = Duration::from_secs(100);
        o.hb_round();
        assert_eq!(o.hb.next_round, Some(o.now + Duration::from_secs(interval)));
    }
}

#[test]
fn crush_commands() {
    let mut o = mk_osd("crush");
    o.conf
        .set(Level::Mon, "osd_crush_initial_weight", "0.000000")
        .unwrap();
    let c = o.crush_create_or_move_cmd();
    let v: serde_json::Value = serde_json::from_str(&c).unwrap();
    assert_eq!(v["prefix"], "osd crush create-or-move");
    assert_eq!(v["id"], 3);
    assert_eq!(v["weight"], 0.0);
    assert_eq!(v["args"], serde_json::json!(["host=h1", "root=default"]));
    // capacity based weight: 8 GiB = 0.0078 TiB
    o.conf
        .set(Level::Mon, "osd_crush_initial_weight", "-1")
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&o.crush_create_or_move_cmd()).unwrap();
    assert_eq!(v["weight"], 0.0078);
    // the location is fixed at start from the local config: any classic separator, sorted by type
    let o = mk_osd_with(
        "crush-loc",
        conf(&[("crush_location", "rack=r1,host=h9;root=default")]),
    );
    let v: serde_json::Value = serde_json::from_str(&o.crush_create_or_move_cmd()).unwrap();
    assert_eq!(
        v["args"],
        serde_json::json!(["host=h9", "rack=r1", "root=default"])
    );
}

/// An unusable `crush_location` refuses the start: never a partial location, never the default under `root=default`.
#[test]
fn bad_crush_location_refuses_the_start() {
    let key = cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, UTime::new(1, 0))
        .unwrap()
        .to_base64()
        .unwrap();
    for bad in ["root=default host", "root=default host=we!rd"] {
        let e = try_mk_osd(
            "crush-bad",
            key.clone(),
            conf(&[("crush_location", bad)]),
            false,
            false,
        )
        .expect_err("refused");
        assert!(e.contains("crush_location"), "{e}");
    }
}

#[test]
fn init_sequence_runs_class_then_location_and_handles_enoent() {
    let mut o = mk_osd("init");
    o.init = Init::WaitAuth;
    o.state = State::Initializing;
    o.keys
        .set(cephx::MonAuthClient::new(cephx::MonAuthConfig::osd(
            cephx::none::EntityName {
                ty: 4,
                id: "3".into(),
            },
            cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, UTime::new(1, 0)).unwrap(),
        )));
    // without rotating keys we stay in WaitKeys
    o.on_mon_session();
    assert!(matches!(o.init, Init::WaitKeys { .. }));
    // pretend keys + config arrived
    o.init = Init::WaitConfig { since: o.now };
    o.cfg_seen = true;
    o.init_advance();
    assert_eq!(o.init, Init::CrushClass);
    let (tid, kind) = o.init_cmd.unwrap();
    assert_eq!(kind, InitCmd::Class);
    o.on_mon_event(MonEvent::CommandOnceReply {
        tid,
        version: 99,
        r: 0,
        rs: "client control".into(),
        cmd: vec![],
        data: vec![],
    });
    o.on_mon_event(MonEvent::CommandOnceLost { tid });
    assert_eq!(o.init, Init::CrushClass);
    assert_eq!(o.init_cmd, Some((tid, kind)));
    // device class: EBUSY counts as success
    o.on_mon_event(MonEvent::CommandReply {
        tid,
        r: -16,
        rs: "has class".into(),
        data: vec![],
    });
    assert_eq!(o.init, Init::CrushLoc);
    let (tid, kind) = o.init_cmd.unwrap();
    assert_eq!(kind, InitCmd::Loc);
    // ENOENT: osd create once, then retry
    o.on_mon_event(MonEvent::CommandReply {
        tid,
        r: -2,
        rs: "no osd".into(),
        data: vec![],
    });
    let (tid, kind) = o.init_cmd.unwrap();
    assert_eq!(kind, InitCmd::Create);
    o.on_mon_event(MonEvent::CommandReply {
        tid,
        r: 0,
        rs: "".into(),
        data: vec![],
    });
    let (tid, kind) = o.init_cmd.unwrap();
    assert_eq!(kind, InitCmd::Loc);
    o.on_mon_event(MonEvent::CommandReply {
        tid,
        r: 0,
        rs: "moved".into(),
        data: vec![],
    });
    assert_eq!(o.init, Init::Done);
    assert_eq!(o.state, State::Preboot);
    assert!(
        o.t.subs.iter().any(|s| s.0 == "mgrmap")
            && o.t.subs.iter().any(|s| s.0 == "osd_pg_creates")
    );
}

#[test]
fn init_crush_commands_warn_while_waiting_for_the_mon_and_complete_on_reply() {
    let mut o = mk_osd("crush-wait-warn");
    o.init = Init::WaitAuth;
    o.state = State::Initializing;
    o.keys
        .set(cephx::MonAuthClient::new(cephx::MonAuthConfig::osd(
            cephx::none::EntityName {
                ty: 4,
                id: "3".into(),
            },
            cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, UTime::new(1, 0)).unwrap(),
        )));
    o.on_mon_session();
    o.init = Init::WaitConfig { since: o.now };
    o.cfg_seen = true;
    o.init_advance();
    assert_eq!(o.init, Init::CrushClass);
    let (tid, kind) = o.init_cmd.unwrap();
    assert_eq!(kind, InitCmd::Class);
    let sent = o.now;
    while o.poll_log().is_some() {} // drop startup lines before timing the wait

    let warn = |o: &mut Osd, s: u64| {
        o.set_now(sent + Duration::from_secs(s));
        o.init_advance();
        std::iter::from_fn(|| o.poll_log().map(|l| l.text)).collect::<Vec<_>>()
    };

    // still silent just before the first line
    assert!(warn(&mut o, 29).is_empty(), "no warning before 30s");

    // first loud line at 30s
    let l = warn(&mut o, 30);
    assert!(
        l.iter().any(
            |t| t == "WARNING TIMEOUT osd crush set-device-class exceeded 30s (still waiting for the mon)"
        ),
        "{l:?}"
    );

    // silent until the next interval
    assert!(warn(&mut o, 89).is_empty());

    // second loud line at 90s
    let l = warn(&mut o, 90);
    assert!(
        l.iter().any(
            |t| t == "WARNING TIMEOUT osd crush set-device-class exceeded 90s (still waiting for the mon)"
        ),
        "{l:?}"
    );

    // the reply advances the boot: CrushLoc command, then Done
    o.on_mon_event(MonEvent::CommandReply {
        tid,
        r: 0,
        rs: "set".into(),
        data: vec![],
    });
    assert_eq!(o.init, Init::CrushLoc);
    let (tid, kind) = o.init_cmd.unwrap();
    assert_eq!(kind, InitCmd::Loc);
    o.on_mon_event(MonEvent::CommandReply {
        tid,
        r: 0,
        rs: "moved".into(),
        data: vec![],
    });
    assert_eq!(o.init, Init::Done);
    assert_eq!(o.state, State::Preboot);
}

#[test]
fn tell_commands() {
    let mut o = mk_osd("tell");
    let run = |o: &mut Osd, c: &str| {
        let (r, rs, out) = o
            .run_command(c, &crate::tell::ReplyTo::Asok(0))
            .expect("sync command");
        (
            r,
            rs,
            String::from_utf8_lossy(&out.into_bytes()).into_owned(),
        )
    };
    let (r, _, out) = run(&mut o, r#"{"prefix":"version"}"#);
    assert_eq!(r, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["version"], crate::version::CEPH_VERSION_SHORT);
    // OSD-level scrub commands are accepted (no PGs hosted here: nothing to scrub, still a clean answer)
    for (c, what) in [
        (r#"{"prefix":"scrub"}"#, "all pgs on osd.3 to scrub"),
        (
            r#"{"prefix":"deep-scrub"}"#,
            "all pgs on osd.3 to deep-scrub",
        ),
        (r#"{"prefix":"repair"}"#, "all pgs on osd.3 to repair"),
        (
            r#"{"prefix":"deep-scrub","pgid":"1.0"}"#,
            "pg 1.0 on osd.3 to deep-scrub",
        ),
    ] {
        let (r, rs, _) = run(&mut o, c);
        assert_eq!(r, 0, "{c}");
        assert!(rs.ends_with(what), "{rs}");
    }
    assert_eq!(run(&mut o, r#"{"prefix":"scrub","pgid":"zz"}"#).0, -22);
    let (r, _, out) = run(&mut o, r#"{"prefix":"status"}"#);
    assert_eq!(r, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (v["whoami"].as_i64(), v["state"].as_str()),
        (Some(3), Some("initializing"))
    );
    let (r, _, out) = run(
        &mut o,
        r#"{"prefix":"config get","var":"osd_heartbeat_grace"}"#,
    );
    assert_eq!((r, out.as_str()), (0, r#"{"osd_heartbeat_grace":"20"}"#));
    let (r, ..) = run(
        &mut o,
        r#"{"prefix":"config set","var":"osd_heartbeat_grace","val":["30"]}"#,
    );
    assert_eq!(r, 0);
    assert_eq!(o.conf.u64("osd_heartbeat_grace", 0), 30);
    let (r, ..) = run(
        &mut o,
        r#"{"prefix":"injectargs","injected_args":["--osd_heartbeat_grace=25 --osd-heartbeat-interval","3"]}"#,
    );
    assert_eq!(r, 0);
    assert_eq!(
        (
            o.conf.u64("osd_heartbeat_grace", 0),
            o.conf.u64("osd_heartbeat_interval", 0)
        ),
        (25, 3)
    );
    let (r, ..) = run(
        &mut o,
        r#"{"prefix":"config unset","var":"osd_heartbeat_grace"}"#,
    );
    assert_eq!((r, o.conf.u64("osd_heartbeat_grace", 0)), (0, 20));
    let (r, _, _) = run(&mut o, r#"{"prefix":"config get","var":"no_such_option"}"#);
    assert_eq!(r, -2);
    // spec osd-lifecycle.md 9.1: unknown name -ENOENT, invalid value -EINVAL, the value stays
    let (r, rs, _) = run(
        &mut o,
        r#"{"prefix":"config set","var":"no_such_option","val":["1"]}"#,
    );
    assert_eq!(
        (r, rs.as_str()),
        (
            -2,
            "error setting 'no_such_option' to '1': (2) No such file or directory"
        )
    );
    let (r, rs, _) = run(
        &mut o,
        r#"{"prefix":"config set","var":"osd_heartbeat_grace","val":["1.5"]}"#,
    );
    assert_eq!(
        (r, rs.as_str()),
        (
            -22,
            "error setting 'osd_heartbeat_grace' to '1.5': (22) Invalid argument"
        )
    );
    assert_eq!(o.conf.u64("osd_heartbeat_grace", 0), 20);
    let (r, ..) = run(
        &mut o,
        r#"{"prefix":"config set","var":"osd_memory_target","val":["6G"]}"#,
    );
    assert_eq!(r, 0);
    assert_eq!(o.conf.get("osd_memory_target"), Some("6442450944"));
    let (r, rs, out) = run(
        &mut o,
        r#"{"prefix":"injectargs","injected_args":["--osd_heartbeat_grace=x --osd_heartbeat_interval=4 --bogus=1"]}"#,
    );
    assert_eq!(r, -22, "{rs}");
    assert!(
        rs.contains("osd_heartbeat_grace") && rs.contains("--bogus=1"),
        "{rs}"
    );
    assert!(out.is_empty(), "an error reply has an empty body");
    assert_eq!(o.conf.u64("osd_heartbeat_grace", 0), 20);
    assert_eq!(
        o.conf.u64("osd_heartbeat_interval", 0),
        4,
        "a token before the failing one stays applied"
    );
    // config show: flat map with the fields ceph-exporter needs
    let (r, _, out) = run(&mut o, r#"{"prefix":"config show"}"#);
    assert_eq!(r, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (
            v["name"].as_str(),
            v["cluster"].as_str(),
            v["pid_file"].as_str()
        ),
        (Some("osd.3"), Some("ceph"), Some(""))
    );
    let (r, rs, _) = run(&mut o, r#"{"prefix":"bogus thing"}"#);
    assert_eq!(
        (r, rs.as_str()),
        (-22, "unknown command prefix bogus thing")
    );
    let (r, ..) = run(&mut o, "not json");
    assert_eq!(r, -22);
    // every advertised command is dispatchable (no -ENOENT)
    let (r, _, out) = run(&mut o, r#"{"prefix":"get_command_descriptions"}"#);
    assert_eq!(r, 0);
    let d: serde_json::Value = serde_json::from_str(&out).unwrap();
    for (_, c) in d.as_object().unwrap() {
        let words: Vec<&str> = c["sig"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x.as_str())
            .collect();
        let prefix = words.join(" ");
        // bench and scrub_purged_snaps answer later (chunked, see tellx_tests), the meta writes at their ack
        if matches!(
            prefix.as_str(),
            "debug_up_thru"
                | "lab_panic"
                | "bench"
                | "scrub_purged_snaps"
                | "trim stale osdmaps"
                | "reset_purged_snaps_last"
                | "rotate-stored-key"
        ) {
            continue;
        }
        let cmd = format!(r#"{{"prefix":"{prefix}","var":"osd_heartbeat_grace","epoch":1}}"#);
        let (r, ..) = run(&mut o, &cmd);
        assert_ne!(r, -2, "advertised command {prefix} not implemented");
    }
    let (r, _, out) = run(&mut o, r#"{"prefix":"perf dump"}"#);
    assert_eq!(r, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v["osd"]["op"].is_number() && v["osd"]["stat_bytes"].as_u64().unwrap() > 0);
}

#[test]
fn mgr_report_counters_are_sorted_and_stat_is_sane() {
    let mut o = mk_osd("mgr");
    let c = o.counters_now();
    let keys: Vec<_> = c.keys().cloned().collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
    for k in [
        "osd.op",
        "osd.stat_bytes",
        "osd.numpg",
        "osd.op_latency",
        "osd.stat_bytes_avail",
    ] {
        assert!(c.contains_key(k), "{k}");
    }
    let s = o.osd_stat();
    assert_eq!((s.num_osds, s.num_per_pool_osds), (1, 1));
    assert_eq!(
        s.num_per_pool_omap_osds, 0,
        "OMAP uses primary PG scrub stats"
    );
    assert_eq!(s.kb, (8u64 << 30 >> 10) as i64);
    let s2 = o.osd_stat();
    assert_eq!(s2.seq, s.seq + 1);
    // threshold filters low-priority counters; declared once
    let mut rep = messages::PerfReporter::new();
    let a = rep.build(&c, 5).unwrap();
    let b = rep.build(&c, 5).unwrap();
    assert!(!a.declare_types.is_empty() && b.declare_types.is_empty());
    assert!(
        !a.declare_types
            .iter()
            .any(|t| t.path == "osd.stat_bytes_avail")
    );
}

#[test]
fn clog_prio_values_are_wire_values() {
    assert_eq!((clog::WARN, clog::INFO), (3, 1));
}

#[test]
fn pg_host_starts_empty_and_follows_maps() {
    let mut o = mk_osd("pgs");
    // DevMemStore: nothing survives a restart, a new OSD claims no PGs
    assert_eq!(o.pg_num_pgs(), 0);
    assert!(peering::PgStoreOps::list_pgs(&o.pg.store).is_empty());
    let m = mk_map(5, 6, &[0, 1, 2, 3], &o, 4);
    deliver(&mut o, m, 5);
    assert_eq!(o.pg.set.epoch(), 5);
    assert_eq!(
        o.pg_collect().0,
        5,
        "no primary PGs: min_last_epoch_clean = map epoch"
    );
    assert!(o.pg_stat_list().is_empty());
}

/// Review findings 2 and 9: peer flavor (croit-flashstore-osd or classic) is asked per OSD (`osd metadata <id>`), only for new or
/// restarted OSDs, and an OSD whose `up_from` changed is forgotten (classic until answered) before the PGs see the
/// map that shows its restart.
#[test]
fn peer_flavor_is_asked_per_new_osd_and_forgotten_on_restart() {
    let mut o = mk_osd("flavor");
    let m = mk_map(5, 6, &[0, 1, 2, 3], &o, 4);
    deliver(&mut o, m, 5);
    let mut asked: Vec<(i32, u32)> = o.pg.peer_meta.values().copied().collect();
    asked.sort();
    assert_eq!(asked, vec![(0, 1), (1, 1), (2, 1)], "one query per peer");
    let tids: Vec<(u64, i32)> =
        o.pg.peer_meta
            .iter()
            .map(|(t, (id, _))| (*t, *id))
            .collect();
    for (tid, id) in tids {
        let data = if id == 1 {
            br#"{"id":1,"flashstore_version":"x"}"#.to_vec()
        } else {
            br#"{"id":0,"ceph_version":"y"}"#.to_vec()
        };
        o.on_mon_event(MonEvent::CommandReply {
            tid,
            r: 0,
            rs: String::new(),
            data,
        });
    }
    assert!(o.pg.peer_meta.is_empty());
    assert_eq!(o.pg.peer_nv, std::collections::BTreeSet::from([1]));
    // osd.1 restarted (maybe as classic), the others did not: only osd.1 is forgotten and asked again
    let mut m = mk_map(6, 6, &[0, 1, 2, 3], &o, 4);
    m.osd_info[1].up_from = 6;
    deliver(&mut o, m, 6);
    assert!(
        o.pg.peer_nv.is_empty(),
        "restarted peer must count as classic"
    );
    let asked: Vec<(i32, u32)> = o.pg.peer_meta.values().copied().collect();
    assert_eq!(asked, vec![(1, 6)], "only the restarted OSD is asked");
    // a reply that is not ours is left alone
    assert!(!o.pg_on_peer_meta(u64::MAX, 0, b"{}"));
}

#[test]
fn boot_below_monitor_admission_is_sent_like_classic_and_warns() {
    // The pinned monitor ignores a SERVER_UMBRELLA boot below squid; classic ceph-osd still
    // sends it and stays booting, so raising the release later admits it without a restart.
    for r in release::PACIFIC..=release::UMBRELLA {
        let mut o = mk_osd(&format!("boot-admission-{r}"));
        o.state = State::Preboot;
        let mut m = mk_map(5, 4, &[0, 1, 2], &o, 0);
        m.require_osd_release = r;
        o.map = Some(Arc::new(m));
        o.send_boot();
        assert!(o.exit_code().is_none(), "{r}");
        assert_eq!(boots(&o).len(), 1, "{r}");
        let warned = format!("{:?}", o.logs).contains("monitor ignores this boot");
        assert_eq!(warned, r < release::SQUID, "{r}");
    }
}

#[test]
fn unanswered_peer_metadata_is_retired_when_the_incarnation_changes() {
    let mut o = mk_osd("flavor-churn");
    let m = mk_map_for_flavor_churn(&o, 5);
    deliver(&mut o, m, 5);
    for epoch in 6..32 {
        let old: Vec<_> = o.pg.peer_meta.keys().copied().collect();
        let m = mk_map_for_flavor_churn(&o, epoch);
        deliver(&mut o, m, epoch);
        assert_eq!(o.pg.peer_meta.len(), 3, "one current request per peer");
        for tid in old {
            assert!(!o.mc.cancel_command(tid), "obsolete replay must be gone");
            assert!(!o.pg_on_peer_meta(tid, 0, b"{}"));
        }
        assert!(o.pg.peer_meta.values().all(|(_, uf)| *uf == epoch));
    }
    let old: Vec<_> = o.pg.peer_meta.keys().copied().collect();
    let m = mk_map(32, 6, &[3], &o, 4);
    deliver(&mut o, m, 32);
    assert!(
        o.pg.peer_meta.is_empty(),
        "down peers own no metadata query"
    );
    for tid in old {
        assert!(!o.mc.cancel_command(tid));
    }
}

fn mk_map_for_flavor_churn(o: &Osd, epoch: u32) -> OsdMap {
    let mut m = mk_map(epoch, 6, &[0, 1, 2, 3], o, 4);
    for info in m.osd_info.iter_mut().take(3) {
        info.up_from = epoch;
    }
    m
}

#[test]
fn peer_flavor_discovery_does_not_scan_pending_queries_per_peer() {
    let mut o = mk_osd("flavor-discovery-cost");
    let up: Vec<i32> = (0..128).collect();
    let peers = up.len() - 1;
    let m = mk_map(5, 128, &up, &o, 4);
    deliver(&mut o, m, 5);
    assert_eq!(o.pg.peer_meta.len(), peers);
    assert!(
        o.pg.peer_meta_probes <= 2 * peers,
        "initial discovery examined {} pending entries for {peers} peers",
        o.pg.peer_meta_probes
    );
    o.pg.peer_meta_probes = 0;
    let m = mk_map(6, 128, &up, &o, 4);
    deliver(&mut o, m, 6);
    assert_eq!(o.pg.peer_meta.len(), peers, "pending queries deduplicated");
    assert!(o.pg.peer_meta_probes <= 2 * peers);
    let tid =
        o.pg.peer_meta
            .iter()
            .find(|(_, peer)| **peer == (0, 1))
            .map(|(tid, _)| *tid)
            .unwrap();
    assert!(o.pg_on_peer_meta(tid, -opwire::errno::EIO, &[]));
    let mut m = mk_map(7, 128, &up, &o, 4);
    m.osd_info[1].up_from = 7;
    deliver(&mut o, m, 7);
    // the restart retires the unanswered (1, 1) query (NT-leaks-04): one query per peer remains
    assert_eq!(o.pg.peer_meta.len(), peers);
    assert!(
        o.pg.peer_meta.values().any(|p| *p == (0, 1)),
        "error retried"
    );
    assert!(
        o.pg.peer_meta.values().any(|p| *p == (1, 7)),
        "new incarnation queried"
    );
    assert!(!o.pg.peer_meta.values().any(|p| *p == (1, 1)));
    o.pg.peer_meta_probes = 0;
    let mut m = mk_map(8, 128, &up, &o, 4);
    m.osd_info[1].up_from = 7;
    deliver(&mut o, m, 8);
    assert_eq!(o.pg.peer_meta.len(), peers, "pending queries deduplicated");
    assert!(o.pg.peer_meta_probes <= 2 * peers);
}

#[test]
fn newer_release_fails_closed() {
    let mut o = mk_osd("relnew");
    o.state = State::Preboot;
    let mut m = mk_map(5, 4, &[0, 1, 2], &o, 0);
    m.require_osd_release = crate::release::TRACKED_RELEASE + 1;
    deliver(&mut o, m, 5);
    assert_eq!(o.exit_code(), Some(crate::release::EXIT_REFUSED));
    assert!(boots(&o).is_empty());
    // the refused map is not persisted
    assert_eq!(o.sb.current_epoch, 0);
}

#[test]
fn older_release_fails_closed_and_window_boots() {
    let mut o = mk_osd("relold");
    o.state = State::Preboot;
    let mut m = mk_map(5, 4, &[0, 1, 2], &o, 0);
    m.require_osd_release = crate::release::MIN_RELEASE - 1;
    deliver(&mut o, m, 5);
    assert_eq!(o.exit_code(), Some(crate::release::EXIT_REFUSED));
    let mut o = mk_osd("relok");
    o.state = State::Preboot;
    let mut m = mk_map(5, 4, &[0, 1, 2], &o, 0);
    m.require_osd_release = crate::release::MIN_RELEASE;
    deliver(&mut o, m, 5);
    assert!(o.exit_code().is_none());
}

#[test]
fn purged_in_preboot_exits_clean() {
    let mut o = mk_osd("purge1");
    o.state = State::Preboot;
    // not caught up (mon newest 20): keep going, the id may simply not exist yet in an old map
    let m = mk_map(5, 3, &[0, 1, 2], &o, 0);
    deliver(&mut o, m, 20);
    assert!(o.exit_code().is_none());
    // newest map without our id: purged
    let m = mk_map(21, 3, &[0, 1, 2], &o, 0);
    deliver(&mut o, m, 21);
    assert_eq!(o.exit_code(), Some(0));
}

#[test]
fn purged_while_active_exits_clean() {
    let mut o = mk_osd("purge2");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    assert_eq!(o.state, State::Active);
    let m = mk_map(10, 3, &[0, 1, 2], &o, 9);
    deliver(&mut o, m, 10);
    assert_eq!(o.exit_code(), Some(0));
}

#[test]
fn uuid_mismatch_exits_clean() {
    let mut o = mk_osd("uuid1");
    o.state = State::Preboot;
    let mut m = mk_map(5, 4, &[0, 1, 2], &o, 0);
    m.osd_uuid[3] = Uuid([7; 16]);
    deliver(&mut o, m, 5);
    assert_eq!(o.exit_code(), Some(0));
    // matching uuid keeps running
    let mut o = mk_osd("uuid2");
    o.state = State::Preboot;
    let mut m = mk_map(5, 4, &[0, 1, 2], &o, 0);
    m.osd_uuid[3] = Uuid([9; 16]);
    deliver(&mut o, m, 5);
    assert!(o.exit_code().is_none());
}

#[test]
fn secondary_perf_loggers_and_mapping() {
    let o = mk_osd("perfx");
    let c = o.counters_now();
    for k in [
        "bluestore.allocated",
        "bluestore.stored",
        "bluestore.omap_bytes",
        "bluestore.alloc_unit",
        "bluestore.txc_commit_lat",
        "bluestore.kv_commit_lat",
        "bluestore.kv_sync_lat",
        "bluestore.read_lat",
        "bluestore.read_eio",
        "recoverystate_perf.peering_latency",
        "recoverystate_perf.active_latency",
        "recoverystate_perf.replicaactive_latency",
        "recoverystate_perf.pg_vulnerability_duration",
        "recoverystate_perf.pg_vulnerability_duration_min",
        "recoverystate_perf.pg_rebuild_duration",
        "recoverystate_perf.pg_rebuild_duration_min",
        "throttle-osd_client_bytes.val",
        "throttle-osd_client_bytes.max",
        "throttle-osd_client_messages.put",
        "osd.successful_scrubs_replicated",
        "osd.failed_scrubs_replicated_elapsed",
    ] {
        assert!(c.contains_key(k), "{k}");
    }
    // what tooling would misread is not emitted: no BlueFS (dashboards count dedicated WAL/DB devices), no dispatch
    // throttle, no onode cache counters
    assert!(!c.keys().any(|k| k.starts_with("bluefs.")));
    assert!(!c.keys().any(|k| k.contains("msgr_dispatch")));
    assert!(!c.contains_key("bluestore.onode_hits"));
    // classic types: commit latency = time average, space = gauge, throttle gets = counter
    let ty = |k: &str| c[k].0.ty;
    assert_eq!(ty("bluestore.txc_commit_lat"), messages::pct::TIME_AVG);
    assert_eq!(ty("bluestore.allocated"), messages::pct::GAUGE);
    assert_eq!(
        ty("throttle-osd_client_messages.get"),
        messages::pct::COUNTER_U64
    );
    assert_eq!(c["bluestore.alloc_unit"].1.value, 4096);
    // 21.2.0 duration counters: time average + time gauge, zero before the first closed window
    assert_eq!(
        ty("recoverystate_perf.pg_vulnerability_duration"),
        messages::pct::TIME_AVG
    );
    assert_eq!(
        ty("recoverystate_perf.pg_rebuild_duration_min"),
        messages::pct::TIME
    );
    assert_eq!(
        c["recoverystate_perf.pg_vulnerability_duration_min"]
            .1
            .value,
        0
    );
    // dump / schema group by logger, filters match the logger exactly
    let d = o.perf_dump(None, None);
    assert!(d["bluestore"]["txc_commit_lat"]["avgcount"].is_number());
    assert!(d["osd"]["op"].is_number());
    assert_eq!(
        o.perf_dump(Some("bluestore"), Some("alloc_unit")),
        serde_json::json!({"bluestore": {"alloc_unit": 4096}})
    );
    assert_eq!(o.perf_dump(Some("nope"), None), serde_json::json!({}));
    assert_eq!(
        o.perf_schema()["bluestore"]["txc_commit_lat"]["value_type"],
        "real-integer-pair"
    );
    assert!(o.counter_dump(Some("throttle-osd_client_bytes"), None)["throttle-osd_client_bytes"][0]["counters"]["max"].is_number());
    assert!(o.counter_schema()["recoverystate_perf"][0]["counters"]["active_latency"].is_object());
}

/// `ceph osd perf` (spec pg-io-stats.md 4): mean store commit latency of the window since the previous osd_stat, in ns
/// (sub-ms commits must not round to 0); an idle window reports 0.
#[test]
fn osd_perf_reports_window_mean_store_commit_latency_ns() {
    let mut o = mk_osd("osdperf");
    let _ = o.osd_stat();
    o.store_commit_done(200_000, 10);
    o.store_commit_done(400_000, 20);
    let p = o.osd_stat().os_perf_stat;
    assert_eq!(
        (p.os_commit_latency_ns, p.os_apply_latency_ns),
        (300_000, 300_000)
    );
    o.store_commit_done(5_000_000, 30);
    assert_eq!(o.osd_stat().os_perf_stat.os_commit_latency_ns, 5_000_000);
    assert_eq!(
        o.osd_stat().os_perf_stat.os_commit_latency_ns,
        0,
        "idle window"
    );
}

#[test]
fn store_commit_latency_feeds_counters_and_slow_alert() {
    let mut o = mk_osd("slowstore");
    assert!(o.os_alerts().is_empty(), "healthy: no alert");
    o.store_commit_done(2_000_000, 10);
    o.store_commit_done(4_000_000, 20);
    let c = o.counters_now();
    let l = c["bluestore.txc_commit_lat"].1;
    assert_eq!((l.avgcount, l.value), (2, 6_000_000));
    assert_eq!(c["bluestore.txc_count"].1.value, 2);
    assert_eq!(c["bluestore.kv_sync_lat"].1.avgcount, 2);
    assert!(o.os_alerts().is_empty(), "fast commits never alert");
    // one commit slower than bluestore_log_op_age
    o.store_commit_done(6_000_000_000, 30);
    let a = o.os_alerts();
    assert_eq!(a.keys().collect::<Vec<_>>(), ["BLUESTORE_SLOW_OP_ALERT"]);
    // reaches the mon in osd_stat under this OSD's id
    let s = o.osd_stat();
    assert!(s.os_alerts[&o.id.whoami].contains_key("BLUESTORE_SLOW_OP_ALERT"));
    // classic knobs: threshold 0 disables, a higher threshold needs more events
    o.conf
        .set(
            crate::config::Level::Mon,
            "bluestore_slow_ops_warn_threshold",
            "2",
        )
        .unwrap();
    assert!(o.os_alerts().is_empty());
    o.conf
        .set(
            crate::config::Level::Mon,
            "bluestore_slow_ops_warn_threshold",
            "0",
        )
        .unwrap();
    assert!(o.os_alerts().is_empty());
}

/// NT-cs-observe-02: `bluestore_log_op_age` below 1 s is honoured exactly — there is no hidden 1 s floor.
#[test]
fn sub_second_slow_commit_threshold_is_honoured() {
    let mut o = mk_osd("subsecslow");
    o.conf
        .set(crate::config::Level::Mon, "bluestore_log_op_age", "0.5")
        .unwrap();
    // 600 ms >= 0.5 s: slow (a 1 s floor would suppress it)
    o.store_commit_done(600_000_000, 10);
    assert_eq!(o.perf.slow_commits, 1);
    assert!(o.os_alerts().contains_key("BLUESTORE_SLOW_OP_ALERT"));
    // 400 ms < 0.5 s: not slow
    o.store_commit_done(400_000_000, 20);
    assert_eq!(o.perf.slow_commits, 1);
}

/// NT-cs-observe-03: the slow-op window counts every event (no 256 cap), so a threshold above 256 can fire.
#[test]
fn slow_alert_threshold_above_the_old_cap_can_fire() {
    let mut o = mk_osd("many-slow");
    for i in 0..300u64 {
        o.store_commit_done(6_000_000_000, i); // 6 s each, all inside the window
    }
    assert_eq!(o.op_perf_all().slow_store_win, 300, "no 256 cap");
    o.conf
        .set(
            crate::config::Level::Mon,
            "bluestore_slow_ops_warn_threshold",
            "300",
        )
        .unwrap();
    assert!(o.os_alerts().contains_key("BLUESTORE_SLOW_OP_ALERT"));
    o.conf
        .set(
            crate::config::Level::Mon,
            "bluestore_slow_ops_warn_threshold",
            "301",
        )
        .unwrap();
    assert!(o.os_alerts().is_empty());
}

#[test]
fn read_eio_alert_counts_only_failed_client_reads() {
    let mut o = mk_osd("eio");
    assert!(o.os_alerts().is_empty());
    // a failed write or a successful read is no read error
    o.perf.op.read_eio = 0;
    assert!(!o.os_alerts().contains_key("FLASHSTORE_READ_ERRORS"));
    o.perf.op.read_eio += 1;
    o.perf.eio_win.push(
        o.mnow().as_nanos() as u64,
        o.conf
            .u64("flashstore_read_errors_warn_lifetime", 86400)
            .saturating_mul(1_000_000_000),
    );
    let a = o.os_alerts();
    assert!(a["FLASHSTORE_READ_ERRORS"].contains("EIO"));
    assert_eq!(o.counters_now()["bluestore.read_eio"].1.value, 1);
    // and it can be turned off
    o.conf
        .set(
            crate::config::Level::Mon,
            "flashstore_warn_on_read_errors",
            "false",
        )
        .unwrap();
    assert!(o.os_alerts().is_empty());
}

/// `flashstore_slow_io_ms` / `bluestore_slow_ops_warn_threshold` (spec ops-observability.md 3a, adr 0785): slow device
/// commands are their own alert code, with the count and the latency threshold in the text.
#[test]
fn slow_device_io_raises_its_own_alert() {
    let mut o = mk_osd("slowio");
    assert!(o.os_alerts().is_empty(), "healthy: no alert");
    o.note_slow_io(1, 1_500_000_000, 10);
    let a = o.os_alerts();
    let text = a
        .get("FLASHSTORE_SLOW_IO")
        .expect("the slow device IO alert")
        .clone();
    assert!(text.contains("slow device command(s)"), "{text}");
    assert!(text.contains(">= 1000 ms"), "{text}");
    assert!(!a.contains_key("BLUESTORE_SLOW_OP_ALERT"), "{a:?}");
    // the classic count knobs gate it: 0 = off, a higher count than seen = nothing
    for (v, why) in [("2", "1 slow command < threshold 2"), ("0", "0 = off")] {
        o.conf
            .set(
                crate::config::Level::Mon,
                "bluestore_slow_ops_warn_threshold",
                v,
            )
            .unwrap();
        assert!(!o.os_alerts().contains_key("FLASHSTORE_SLOW_IO"), "{why}");
    }
}

/// PGs stopped by the past-interval bounds check (peering.md 3.8) raise `FLASHSTORE_PG_PAST_INTERVALS` with both ranges,
/// aggregated from every core; the alert is recomputed per stat report and disappears when no PG is stopped.
#[test]
fn stopped_past_bounds_pgs_raise_health_alert() {
    use denc::types::{PgT, ShardId, SpgT};
    let mut o = mk_osd("bounds-alert");
    assert!(o.os_alerts().is_empty(), "healthy: no alert");
    let spg = SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId::NO_SHARD,
    };
    o.cl.stats[0] = Some(crate::xcore::CoreStats {
        pg_bounds_stopped: vec![peering::BoundsStoppedPg {
            spg,
            required: (3, 6),
            past: (3, 5),
        }],
        ..Default::default()
    });
    let a = o.os_alerts();
    assert_eq!(
        a["FLASHSTORE_PG_PAST_INTERVALS"],
        "1 PG(s) stopped, past interval bounds implausible: 1.0 required [3,6) past [3,5)"
    );
    // reaches the mon in osd_stat under this OSD's id
    let s = o.osd_stat();
    assert!(
        s.os_alerts[&o.id.whoami].contains_key("FLASHSTORE_PG_PAST_INTERVALS"),
        "alert ships in osd_stat"
    );
    // never sticky: the next report without a stopped PG has no entry
    o.cl.stats[0] = None;
    assert!(o.os_alerts().is_empty());
}

/// `bluestore.read_eio` and its alert window count a failed client read with the op tracker off too: the accounting
/// does not depend on the per-op record (a device EIO storm must stay visible).
#[test]
fn a_read_eio_is_counted_with_the_tracker_off() {
    let mut o = mk_osd("eio-off");
    o.tracker.lim.enabled = false;
    let eio = |op: u16| {
        let mut r = opwire::MOSDOpReply {
            result: -denc::errno::EIO,
            ..Default::default()
        };
        r.ops.push(opwire::OsdOp {
            op,
            rval: -denc::errno::EIO,
            ..Default::default()
        });
        r
    };
    o.op_done(
        1,
        1,
        opwire::OpClass {
            read: true,
            write: false,
        },
        &eio(opwire::op::READ),
    );
    assert_eq!(o.perf.op.read_eio, 1);
    assert_eq!(o.perf.op.op, 0, "an error reply moves no op counter");
    assert!(
        o.os_alerts().contains_key("FLASHSTORE_READ_ERRORS"),
        "the alert window fills"
    );
    // a class call EIO and a write EIO are no store read errors
    let wr = opwire::OpClass {
        read: false,
        write: true,
    };
    o.op_done(1, 2, wr, &eio(opwire::op::CALL));
    o.op_done(1, 3, wr, &eio(opwire::op::WRITE));
    assert_eq!(o.perf.op.read_eio, 1);
}

#[test]
fn ok_to_upgrade_metadata_is_present_and_consistent() {
    // `ceph osd ok-to-upgrade` (mgr) compares osd metadata `ceph_version_short` with the requested version and refuses
    // (EAGAIN-style report `bad_no_version`) when it is missing or empty
    let o = mk_osd("upg");
    let m = o.boot_metadata();
    let short = &m["ceph_version_short"];
    assert!(!short.is_empty());
    assert!(
        short.split('.').count() >= 3 && short.chars().next().unwrap().is_ascii_digit(),
        "{short}"
    );
    assert!(m["ceph_version"].starts_with(&format!("ceph version {short} (")));
    // the key is a plain string the mgr can compare: never differs between boots of the same build
    assert_eq!(short, &o.boot_metadata()["ceph_version_short"]);
}

/// Regression (RGW e2e): a driver's unix-seconds origin was truncated and taken before the monotonic origin, so every wall stamp
/// (cls `now`, olh epochs) lagged real time by up to seconds and a fresh versioned write sorted OLDER than its own null instance.
/// With `wall_from_clock` `start` anchors the wall clock to the system clock at sub-microsecond precision.
#[test]
fn wall_from_clock_anchors_to_the_system_clock() {
    let mut o = mk_osd("wallclk");
    o.cfg.wall_from_clock = true;
    start(&mut o, Duration::from_millis(7_370)); // an arbitrary monotonic origin offset
    o.set_now(Duration::from_millis(7_370));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let w = o.wall();
    let wall = Duration::new(w.sec.max(0) as u64, w.nsec);
    let d = now.abs_diff(wall);
    assert!(
        d < Duration::from_millis(50),
        "wall {wall:?} vs system {now:?}"
    );
}

/// A clock past 2106 is returned whole: `wall()` is the internal 64-bit stamp, only the wire encode saturates.
#[test]
fn wall_past_2106_keeps_the_true_time() {
    let mut o = mk_osd("wall2106");
    o.wall_origin_ns = (u64::from(u32::MAX) + 10) * 1_000_000_000;
    o.set_now(Duration::from_secs(2));
    let w = o.wall();
    assert_eq!(w.sec, i64::from(u32::MAX) + 12, "no u32 wrap");
    assert_eq!(w.nsec, 0);
    assert_eq!(
        w.to_wire(),
        UTime::new(u32::MAX, 0),
        "the wire stamp saturates"
    );
}

static FAKE_SYS_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn fake_sys() -> u64 {
    FAKE_SYS_NS.load(std::sync::atomic::Ordering::SeqCst)
}

/// Pure rule: forward only, beyond the threshold.
#[test]
fn reanchored_origin_moves_forward_only() {
    use super::reanchored_origin as r;
    let (o, m, t) = (1_000_000_000_000u64, 5_000_000_000u64, 100_000_000u64);
    let wall = o + m;
    assert_eq!(r(o, m, wall, t), o, "in sync");
    assert_eq!(r(o, m, wall + t, t), o, "at the threshold");
    assert_eq!(
        r(o, m, wall + t + 1, t),
        wall + t + 1 - m,
        "ahead beyond it"
    );
    assert_eq!(r(o, m, wall - 3_000_000_000, t), o, "behind: never back");
}

/// NTP step after start: the 1 s tick re-anchors forward, stamps stay monotonic, a backward step is ignored.
#[test]
fn tick_reanchors_wall_forward_only() {
    let mut o = mk_osd("reanchor");
    o.cfg.wall_from_clock = true;
    o.sys_clock = fake_sys;
    let base = 1_700_000_000_000_000_000u64;
    let at = |ms: u64| base + ms * 1_000_000;
    FAKE_SYS_NS.store(at(0), std::sync::atomic::Ordering::SeqCst);
    o.wall_origin_ns = base;
    o.set_now(Duration::ZERO);
    let ns = |o: &Osd| {
        let w = o.wall();
        (w.sec.max(0) as u64) * 1_000_000_000 + u64::from(w.nsec)
    };
    // 1 s later the clock agrees: untouched
    o.set_now(Duration::from_secs(1));
    FAKE_SYS_NS.store(at(1_000), std::sync::atomic::Ordering::SeqCst);
    o.reanchor_wall();
    assert_eq!(ns(&o), at(1_000));
    let before = ns(&o);
    // a 50 ms jitter stays below the threshold
    FAKE_SYS_NS.store(at(1_050), std::sync::atomic::Ordering::SeqCst);
    o.reanchor_wall();
    assert_eq!(ns(&o), before);
    // the clock jumps 40 s ahead
    FAKE_SYS_NS.store(at(41_000), std::sync::atomic::Ordering::SeqCst);
    o.reanchor_wall();
    assert_eq!(ns(&o), at(41_000));
    assert!(ns(&o) > before);
    // a backward step is ignored: the stamp keeps advancing with the monotonic clock
    let high = ns(&o);
    FAKE_SYS_NS.store(at(2_000), std::sync::atomic::Ordering::SeqCst);
    o.set_now(Duration::from_secs(2));
    o.reanchor_wall();
    assert_eq!(ns(&o), high + 1_000_000_000);
}

/// C6: the mon session's cephx clock (rotating-key refresh, ticket expiry) follows the system clock in both
/// directions: forward-only, it refreshed rotating keys `step` seconds late after a forward step and once per second
/// after a backward one.
#[test]
fn tick_reanchors_mon_clock_both_ways() {
    let mut o = mk_osd("reanchor-mon");
    o.cfg.wall_from_clock = true;
    o.sys_clock = fake_sys2;
    let base = 1_700_000_000u64;
    o.wall_origin_ns = base * 1_000_000_000;
    o.set_now(Duration::from_secs(10));
    FAKE_SYS2_NS.store(
        (base + 10) * 1_000_000_000,
        std::sync::atomic::Ordering::SeqCst,
    );
    o.reanchor_wall();
    o.mc.on_timer(o.now); // the OSD drives the mon client with the same monotonic clock
    assert_eq!(o.mc.unix_now(), base + 10);
    // NTP steps 2 h forward
    FAKE_SYS2_NS.store(
        (base + 7210) * 1_000_000_000,
        std::sync::atomic::Ordering::SeqCst,
    );
    o.reanchor_wall();
    o.mc.on_timer(o.now); // the OSD drives the mon client with the same monotonic clock
    assert_eq!(o.mc.unix_now(), base + 7210);
    // and 3 h back
    FAKE_SYS2_NS.store(
        (base - 3590) * 1_000_000_000,
        std::sync::atomic::Ordering::SeqCst,
    );
    o.reanchor_wall();
    o.mc.on_timer(o.now); // the OSD drives the mon client with the same monotonic clock
    assert_eq!(o.mc.unix_now(), base - 3590);
    // A ticket the monitor installed in its corrected wall domain, already past its local expiry: outbound
    // authorizers take no clock, so a backward step cannot block new dials (NT-clocks-01, NT-authrotate-02).
    let mut ticket = cephx::ticket::TicketHandler::new(4);
    ticket.install(
        cephx::ticket::TicketEntry {
            service_id: 4,
            session_key: cephx::CryptoKey::new(
                cephx::key::KeyType::Aes,
                UTime::default(),
                &[7; 16],
            ),
            validity: UTime::new(1, 0),
            blob: cephx::types::TicketBlob::default(),
        },
        Duration::from_secs(o.mc.unix_now()),
    );
    assert!(!ticket.have_key(Duration::from_secs(o.mc.unix_now() + 2)));
    assert!(cephx::authorizer::Authorizer::new(1, 4, &ticket).is_ok());
    o.set_now(Duration::from_secs(11));
    assert_eq!(
        o.wall().sec,
        (base + 7211) as i64,
        "object stamps stay forward-only"
    );
}

static FAKE_SYS2_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn fake_sys2() -> u64 {
    FAKE_SYS2_NS.load(std::sync::atomic::Ordering::SeqCst)
}

/// `status` lists the startup `--set` keys that are valid Ceph options croit-flashstore-osd does not use, each with its
/// audited class and reason (adr 0021 am. 60).
#[test]
fn status_reports_ignored_options() {
    let kv = |k: &str, v: &str| (k.to_owned(), v.to_owned());
    let mut o = mk_osd_with(
        "ignopt",
        vec![
            kv("rgw_thread_pool_size", "3"),
            kv("mds-cache-memory-limit", "1"),
            kv("rgw_thread_pool_size", "4"),
            kv("osd_heartbeat_grace", "30"),
            kv("flashstore_port_name", "x"),
        ],
    );
    let status = |o: &mut Osd| {
        let (r, _, out) = o
            .run_command(r#"{"prefix":"status"}"#, &crate::tell::ReplyTo::Asok(0))
            .expect("sync command");
        assert_eq!(r, 0);
        serde_json::from_slice::<serde_json::Value>(&out.into_bytes()).unwrap()
    };
    let v = status(&mut o);
    assert_eq!(
        v["ignored_options"],
        serde_json::json!(["mds_cache_memory_limit", "rgw_thread_pool_size"])
    );
    assert_eq!(v["ignored_options_count"], 2);
    assert_eq!(
        v["option_class"],
        serde_json::json!({"mds_cache_memory_limit": "not_applicable",
            "rgw_thread_pool_size": "not_applicable"})
    );
    assert_eq!(
        v["option_reason"]["rgw_thread_pool_size"],
        "option of RGW, not an OSD option"
    );
    let v = status(&mut mk_osd("noign"));
    assert_eq!(v["ignored_options"], serde_json::json!([]));
    assert_eq!(v["ignored_options_count"], 0);
    assert_eq!(v["option_class"], serde_json::json!({}));
    assert_eq!(v["option_reason"], serde_json::json!({}));
}

/// Startup `--set` EC switches must reach the PG set before any PG exists, so PGs created later (new pools) inherit them.
#[test]
fn startup_ec_switches_reach_new_pgs() {
    let kv = |k: &str, v: &str| (k.to_owned(), v.to_owned());
    let o = mk_osd_with(
        "ecstart",
        vec![
            kv("ec_enable_primary", "true"),
            kv("ec_enable_optimized_primary", "true"),
            kv("ec_pdw", "auto"),
        ],
    );
    let c = o.pg.set.config();
    assert!(c.ec_primary && c.ec_opt_primary);
    assert_ne!(c.ec_pdw, peering::Config::new(0).ec_pdw);
}

/// adr 0039 am. 2, adr 0067 am. 10: legacy and optimized EC (shard + primary) are on by default; pdw stays off; switches are opt-outs.
#[test]
fn ec_defaults_legacy_and_optimized_on() {
    let o = mk_osd("ecdef");
    let c = o.pg.set.config();
    assert!(c.ec_primary && c.ec_opt_primary);
    assert_eq!(c.ec_pdw, peering::Config::new(0).ec_pdw);
    let (en, opt) = o.ec_enables();
    assert_eq!(en, ec::EcEnable::All);
    assert_eq!(opt, ec::EcEnable::All);
    let off = mk_osd_with(
        "ecoff",
        vec![
            ("ec_enable_primary".into(), "false".into()),
            ("ec_enable_pools".into(), "off".into()),
            ("ec_enable_optimized".into(), "off".into()),
            ("ec_enable_optimized_primary".into(), "false".into()),
        ],
    );
    assert!(!off.pg.set.config().ec_primary);
    assert!(!off.pg.set.config().ec_opt_primary);
    assert_eq!(off.ec_enables().0, ec::EcEnable::Off);
    assert_eq!(off.ec_enables().1, ec::EcEnable::Off);
}

#[test]
fn bounded_event_pump_resumes_without_new_network_input() {
    let mut o = mk_osd("event-pump-budget");
    let mut ids = Vec::new();
    for _ in 0..500 {
        ids.push(o.on_accept(
            Listener::Public,
            crate::osd::sock4([10, 0, 0, 5], 10000),
            Duration::from_secs(1),
        ));
    }
    for id in &ids {
        o.links
            .get_mut(id)
            .unwrap()
            .conn
            .on_closed(Duration::from_secs(2));
    }
    o.pump();
    let remaining = ids.iter().filter(|id| o.links.contains_key(id)).count();
    assert!(
        (500 - 128..=500).contains(&remaining),
        "at most 128 link closures; monitor work may consume the first budget (remaining={remaining})"
    );
    assert!(o.event_pump_pending);
    let retained = *ids.iter().find(|id| o.links.contains_key(id)).unwrap();
    assert!(
        !o.input_ready(retained),
        "decoded backlog must pause further transport input"
    );
    assert!(
        o.actor_input_ready(retained),
        "actor progress must remain independent"
    );
    for _ in 0..1000 {
        if !o.event_pump_pending {
            break;
        }
        assert!(o.poll_store(Duration::from_secs(2)));
    }
    assert!(!o.event_pump_pending);
    assert!(ids.iter().all(|id| !o.links.contains_key(id)));
}

#[test]
#[ignore = "T4: comparative close-event dispatch residence benchmark"]
fn perf_bounded_event_residence() {
    for sample in 0..5 {
        let mut o = mk_osd(&format!("event-residence-{sample}"));
        let mut ids = Vec::new();
        for _ in 0..4096 {
            ids.push(o.on_accept(
                Listener::Public,
                crate::osd::sock4([10, 0, 0, 5], 10000),
                Duration::from_secs(1),
            ));
        }
        for id in &ids {
            o.links
                .get_mut(id)
                .unwrap()
                .conn
                .on_closed(Duration::from_secs(2));
        }
        let start = std::time::Instant::now();
        o.pump();
        let first = start.elapsed().as_nanos();
        let remaining = ids.iter().filter(|id| o.links.contains_key(id)).count();
        while ids.iter().any(|id| o.links.contains_key(id)) {
            o.pump();
        }
        println!(
            "sample={sample} first_ns={first} first_events={} total_ns={}",
            ids.len() - remaining,
            start.elapsed().as_nanos()
        );
    }
}

fn live_op(o: &mut Osd, tid: u64) {
    let op = opwire::MOSDOp {
        oid: b"obj".to_vec(),
        flags: opwire::flag::WRITE,
        ops: vec![opwire::OsdOp::new(opwire::op::WRITE)],
        ..Default::default()
    };
    o.tracker.start(crate::optrack::OpRec::new(
        1,
        tid,
        denc::types::EntityName::new(denc::types::EntityName::CLIENT, 7),
        denc::types::EntityAddr::default(),
        &op,
        0,
    ));
}

fn mark_down_sent(o: &Osd) -> bool {
    count(o, |m| matches!(m, AnyMessage::MOSDMarkMeDown(_))) > 0
}

#[test]
fn shutdown_without_mon_notification_still_drains_inflight_ops() {
    let mut o = mk_osd_with(
        "shut-no-notify",
        conf(&[("osd_fast_shutdown_notify_mon", "false")]),
    );
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    live_op(&mut o, 1);
    o.shutdown(Duration::from_secs(5));
    assert!(
        o.exit_code().is_none(),
        "notification does not govern drain"
    );
    assert!(!mark_down_sent(&o));
    o.tracker.finish(1, 1, 7_000_000_000, 0, 0);
    o.on_timer(Duration::from_secs(7));
    assert_eq!(o.exit_code(), Some(0));
    assert!(!mark_down_sent(&o));
}

#[test]
fn shutdown_drains_inflight_ops_before_mark_me_down() {
    let mut o = mk_osd("shut4");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    live_op(&mut o, 1);
    o.shutdown(Duration::from_secs(5));
    // op still running: refuse new ones, no mark-down yet
    assert_eq!(o.state, State::Stopping);
    assert!(!mark_down_sent(&o) && o.exit_code().is_none());
    o.on_timer(Duration::from_secs(7));
    assert!(!mark_down_sent(&o));
    // it replied: the mark-down goes out at the next poll, the ack ends it
    o.tracker.finish(1, 1, 7_000_000_000, 0, 0);
    o.on_timer(Duration::from_secs(7));
    assert!(mark_down_sent(&o) && o.exit_code().is_none());
    let mut ack =
        o.t.sent
            .iter()
            .find_map(|m| match m {
                AnyMessage::MOSDMarkMeDown(d) => Some(d.clone()),
                _ => None,
            })
            .unwrap();
    ack.request_ack = false;
    o.on_mon_message(AnyMessage::MOSDMarkMeDown(ack));
    assert_eq!(o.exit_code(), Some(0));
}

#[test]
fn shutdown_drain_is_bounded() {
    let mut o = mk_osd("shut5");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    live_op(&mut o, 1);
    o.shutdown(Duration::from_secs(5)); // drain window until 10 s
    assert_eq!(
        o.drain_until,
        Some(Duration::from_secs(10)),
        "the graceful path drains first"
    );
    o.on_timer(Duration::from_secs(9));
    assert!(!mark_down_sent(&o));
    o.on_timer(Duration::from_secs(11));
    assert!(mark_down_sent(&o) && o.exit_code().is_none());
    // the op never finished: the window ends loudly, and only then does the mark-down leave
    assert!(
        o.logs.iter().any(|l| l
            .text
            .contains("WARNING TIMEOUT shutdown drain exceeded 5s")
            && l.text.contains("1 op(s) unfinished")),
        "{:?}",
        o.logs
    );
    o.on_timer(Duration::from_secs(17)); // mon ack timeout (5 s)
    assert_eq!(o.exit_code(), Some(0));
}

/// A fatal stop marks the OSD down at once (osd-lifecycle 7.5, adr 0034 am. 10): a store write error fences serving
/// and sends MOSDMarkMeDown(down_and_dead, request_ack) on the same tick. It opens no drain window — an op the failed
/// store cannot finish was never acked, and waiting `osd_shutdown_drain_timeout` (5 s) only delays the mon's down
/// mark. The ack wait and the exit stay as on the graceful path (`shutdown_drain_is_bounded` covers the drain there).
#[test]
fn a_store_write_error_marks_down_and_dead_without_waiting_for_the_drain() {
    let mut o = mk_osd("failstop-no-drain");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    assert_eq!(o.state, State::Active);
    live_op(&mut o, 1); // the client write the store is about to refuse: in flight
    let failed_at = o.now;
    o.store_failed("write failed (EIO)");
    assert!(o.pg.dead, "serving is fenced");
    assert_eq!(o.state, State::Stopping);
    assert_eq!(o.now, failed_at, "the mark-down waits for no clock");
    assert!(
        o.drain_until.is_none(),
        "a fatal stop opens no drain window"
    );
    assert!(
        !o.logs
            .iter()
            .any(|l| l.text.contains("draining in-flight ops")),
        "no drain: {:?}",
        o.logs
    );
    let mut md =
        o.t.sent
            .iter()
            .find_map(|m| match m {
                AnyMessage::MOSDMarkMeDown(d) => Some(d.clone()),
                _ => None,
            })
            .expect("mark-me-down sent at once");
    assert!(md.down_and_dead && md.request_ack);
    assert!(
        o.exit_code().is_none(),
        "the mon ack is still awaited as on the graceful path"
    );
    // the ack ends it as in the graceful path, with the fatal exit status
    md.request_ack = false;
    o.on_mon_message(AnyMessage::MOSDMarkMeDown(md));
    assert_eq!(o.exit_code(), Some(1));
}

/// Graceful -> fatal escalation (adr 0034 am. 10): a store failure that arrives while a graceful drain is still
/// waiting for ops cuts that drain short. The failed store can never finish them, so the mark-down leaves at once
/// instead of at the drain deadline — and the drain's loud timeout line is never printed.
#[test]
fn a_fatal_store_failure_cuts_a_running_graceful_drain_short() {
    let mut o = mk_osd("failstop-cut-drain");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    live_op(&mut o, 1); // the client write the drain is waiting for
    o.shutdown(Duration::from_secs(5)); // graceful: drain window until 10 s
    assert_eq!(o.drain_until, Some(Duration::from_secs(10)));
    assert!(!mark_down_sent(&o));
    let cut_at = o.now;
    o.store_failed("write failed (EIO)");
    assert!(o.pg.dead, "serving is fenced");
    assert_eq!(o.state, State::Stopping);
    assert_eq!(o.now, cut_at, "the clock never reached the drain deadline");
    assert!(o.drain_until.is_none(), "the drain is cut short");
    assert!(o.shutdown_deadline.is_some(), "mark-down sent, ack awaited");
    let md =
        o.t.sent
            .iter()
            .find_map(|m| match m {
                AnyMessage::MOSDMarkMeDown(d) => Some(d.clone()),
                _ => None,
            })
            .expect("mark-me-down sent at once");
    assert!(md.down_and_dead && md.request_ack);
    assert!(
        o.logs
            .iter()
            .any(|l| l.text.contains("drain cut short by a fatal stop")),
        "{:?}",
        o.logs
    );
    // the drain deadline passes without a drain poll: no drain timeout line, only the ack timeout ends the wait
    o.on_timer(Duration::from_secs(11));
    assert!(
        !o.logs
            .iter()
            .any(|l| l.text.contains("WARNING TIMEOUT shutdown drain exceeded")),
        "{:?}",
        o.logs
    );
    assert_eq!(o.exit_code(), Some(1), "the fatal exit status");
}

/// Escalation stops at the ack wait (adr 0034 am. 10): once MOSDMarkMeDown is out, a fatal stop sends no second one
/// and does not disturb the wait; its exit code survives to the exit.
#[test]
fn a_fatal_stop_while_awaiting_the_ack_sends_no_second_mark_down() {
    let mut o = mk_osd("failstop-ack-twice");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    live_op(&mut o, 1);
    o.shutdown(Duration::from_secs(5)); // drain window until 10 s
    o.tracker.finish(1, 1, 5_000_000_000, 0, 0); // the op replied: the drain ends early
    o.on_timer(Duration::from_secs(5));
    let sent = count(&o, |m| matches!(m, AnyMessage::MOSDMarkMeDown(_)));
    assert_eq!(sent, 1, "the graceful stop marked down");
    assert!(o.shutdown_deadline.is_some(), "awaiting the mon ack");
    o.store_failed("write failed (EIO)"); // a fatal stop arrives during the ack wait
    assert_eq!(
        count(&o, |m| matches!(m, AnyMessage::MOSDMarkMeDown(_))),
        sent,
        "no second mark-me-down"
    );
    assert_eq!(o.fail_code, Some(1), "the fatal stop's exit code is kept");
    assert_eq!(o.state, State::Stopping);
    assert!(
        o.exit_code().is_none(),
        "the wait is unchanged: still awaiting the ack"
    );
    // the ack still ends it, with the fatal exit status
    let mut ack =
        o.t.sent
            .iter()
            .find_map(|m| match m {
                AnyMessage::MOSDMarkMeDown(d) => Some(d.clone()),
                _ => None,
            })
            .unwrap();
    ack.request_ack = false;
    o.on_mon_message(AnyMessage::MOSDMarkMeDown(ack));
    assert_eq!(o.exit_code(), Some(1));
}

/// adr 0756 plan row 12: the exit checkpoint is queued work of the core, not a wait. Its request names the target, the
/// core's store polls drive it, and only its completion ends the shutdown: a checkpoint that needs one more chunk leaves
/// the core running (it serves the next event) and the next poll finishes it.
#[test]
fn a_shutdown_checkpoint_needing_one_more_chunk_keeps_the_core_and_ends_with_the_next_poll() {
    let mut o = mk_osd_with(
        "shut-exit-ck",
        conf(&[("osd_fast_shutdown_notify_mon", "false")]),
    );
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    // the store's checkpoint covers one more chunk than its first step takes (never the blocking form: it panics)
    o.pg.store.set_exit_checkpoint_steps(1);
    o.pg.store.panic_on_blocking_checkpoint();
    o.shutdown(Duration::from_secs(5));
    assert_eq!(o.state, State::Stopping);
    assert!(
        o.exit_code().is_none(),
        "the checkpoint is still pending after one step: the core does not wait for the device"
    );
    assert!(
        !o.logs
            .iter()
            .any(|l| l.text.contains("shutdown: store checkpointed")),
        "nothing reports a checkpoint that has not finished"
    );
    // the core's loop goes on while the device works: an operator command is answered in between
    let (code, out, _) = o
        .run_command(r#"{"prefix":"status"}"#, &crate::tell::ReplyTo::Internal)
        .expect("status answered while the exit checkpoint runs");
    assert_eq!(code, 0, "{out}");
    // the next store poll takes the checkpoint's last step: the core reports it and ends
    assert!(
        o.poll_store(Duration::from_secs(5)),
        "the poll moved the shutdown"
    );
    assert_eq!(o.exit_code(), Some(0));
    assert_eq!(
        o.logs
            .iter()
            .filter(|l| l.text.contains("shutdown: store checkpointed"))
            .count(),
        1,
        "one report per core"
    );
}

/// adr 0756 plan row 12: no event-loop shutdown path calls the blocking store checkpoint. The strict dev store panics
/// when it is called at all, and the whole shutdown sequence (drain -> store step -> report) runs through.
#[test]
fn the_shutdown_path_never_calls_the_blocking_store_checkpoint() {
    let mut o = mk_osd_with(
        "shut-no-block",
        conf(&[("osd_fast_shutdown_notify_mon", "false")]),
    );
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    o.pg.store.panic_on_blocking_checkpoint();
    o.shutdown(Duration::from_secs(5));
    assert_eq!(o.exit_code(), Some(0));
    assert!(
        o.logs
            .iter()
            .any(|l| l.text.contains("shutdown: store checkpointed")),
        "the queued checkpoint still made the store durable"
    );
}

/// The guard of the test above is real: the blocking form of that store does panic.
#[test]
#[should_panic(expected = "blocking exit checkpoint called on an event-loop core")]
fn the_strict_dev_store_panics_on_a_blocking_exit_checkpoint() {
    let st = crate::devstore::DevMemStore::new();
    st.panic_on_blocking_checkpoint();
    let _ = st.checkpoint_on_exit(&store::Mounting::for_tests());
}

/// A store that cannot checkpoint (read-only mount, failed store) is reported as skipped, loudly and with the meaning
/// it always had: the next start replays the WAL. The OSD still exits cleanly (adr 0756 plan row 12).
#[test]
fn a_store_that_cannot_checkpoint_reports_it_skipped_and_the_osd_still_exits() {
    let mut o = mk_osd_with(
        "shut-ck-refused",
        conf(&[("osd_fast_shutdown_notify_mon", "false")]),
    );
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    o.pg.store.refuse_exit_checkpoint();
    o.shutdown(Duration::from_secs(5));
    assert_eq!(o.exit_code(), Some(0));
    assert!(
        o.logs.iter().any(|l| l.prio == 0
            && l.text.contains(
                "shutdown: store checkpoint skipped: read-only mount: checkpoint refused"
            )
            && l.text.contains("next start replays the WAL")),
        "the skip says what happens at the next start"
    );
    assert!(
        !o.logs
            .iter()
            .any(|l| l.text.contains("shutdown: store checkpointed")),
        "a skipped checkpoint is never reported as done"
    );
}

/// adr 0756 step 7: an exit checkpoint phase longer than the store's stall period is reported by core 0 once per
/// period, naming the cores that have not reported and the phase's seconds. The line changes nothing: the shutdown
/// keeps waiting for the device and ends when it moves.
#[test]
fn shutdown_exit_stall_names_the_cores_still_checkpointing() {
    let mut o = mk_osd_with(
        "shut-exit-stall",
        conf(&[("osd_fast_shutdown_notify_mon", "false")]),
    );
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    // this core's store checkpoint needs a device that does not move within the test
    o.pg.store.set_exit_checkpoint_steps(u32::MAX);
    let stall = |o: &Osd| -> Vec<String> {
        o.logs
            .iter()
            .filter(|l| l.text.contains("WARNING STALL"))
            .map(|l| l.text.clone())
            .collect()
    };
    o.shutdown(Duration::from_secs(5)); // the exit phase starts here
    assert!(o.exit_code().is_none());
    // inside the store's stall period nothing is reported
    o.poll_store(Duration::from_secs(34));
    assert!(stall(&o).is_empty(), "no line before the period");
    // a full period: one line names the core that has not reported and the phase's seconds
    o.poll_store(Duration::from_secs(36));
    assert_eq!(
        stall(&o),
        vec!["WARNING STALL shutdown exit checkpoint waiting for cores [0] (31s)".to_string()],
        "one line per period, naming the waiting core"
    );
    o.poll_store(Duration::from_secs(50)); // still inside the period
    assert_eq!(stall(&o).len(), 1, "one line per period, not per poll");
    assert!(
        o.exit_code().is_none(),
        "the line changes nothing: the shutdown still waits for the device"
    );
    // the device moves on: the checkpoint ends, and with it the shutdown (nothing of the wait remains)
    o.pg.store.set_exit_checkpoint_steps(0);
    o.poll_store(Duration::from_secs(51));
    assert_eq!(o.exit_code(), Some(0));
    assert!(
        o.logs
            .iter()
            .any(|l| l.text.contains("shutdown: store checkpointed")),
        "the released checkpoint is reported"
    );
    assert_eq!(stall(&o).len(), 1, "a finished phase reports nothing");
}

/// `osd_shutdown_drain_timeout` has no schema, so the mon can set any text: a non-finite or out-of-range value must
/// not abort the shutdown in `Duration::from_secs_f64` (the sibling `osd_mon_shutdown_timeout` path already falls back
/// to its default). A valid fractional value still means seconds.
#[test]
fn shutdown_drain_timeout_takes_a_huge_or_non_finite_value_safely() {
    let mut o = mk_osd("drain-odd");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    live_op(&mut o, 1); // the drain window stays open
    for (i, v) in ["inf", "-inf", "nan", "1e30"].into_iter().enumerate() {
        o.conf
            .set(Level::Mon, "osd_shutdown_drain_timeout", v)
            .unwrap();
        o.drain_until = None;
        o.drain_begin();
        assert_eq!(
            o.drain_until,
            Some(o.now + Duration::from_secs(5)),
            "{v}: the default drain window"
        );
        let logs = format!("{:?}", o.logs);
        assert_eq!(
            logs.matches("osd_shutdown_drain_timeout").count(),
            i + 1,
            "{v} is reported once: {logs}"
        );
    }
    o.conf
        .set(Level::Mon, "osd_shutdown_drain_timeout", "2.5")
        .unwrap();
    o.drain_until = None;
    o.drain_begin();
    assert_eq!(o.drain_until, Some(o.now + Duration::from_millis(2500)));
}

/// A worker that has not published its drain slot yet is "not reported", not `usize::MAX` ops: the control core must
/// not sum the sentinel into the drain count (it reported 18446744073709551615 unfinished ops at the timeout).
#[test]
fn drain_does_not_count_cores_that_have_not_reported() {
    use std::sync::atomic::Ordering::Relaxed;
    for s in &DRAIN_LEFT[..2] {
        s.store(usize::MAX, Relaxed);
    }
    let key = cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, UTime::new(1, 0)).unwrap();
    let spec = CoreSpec::new(0, 2, 2, 32).unwrap();
    let mut o = Osd::control(
        test_cfg(vec![], false, false),
        test_store("drain-unreported", &key.to_base64().unwrap(), 0),
        crate::devstore::DevMemStore::new(),
        spec,
    )
    .unwrap();
    start(&mut o, Duration::from_secs(1));
    o.drain_begin();
    assert_eq!(o.drain_until, Some(o.now + Duration::from_secs(5)));
    let sentinel = usize::MAX.to_string();
    assert!(!o.logs.iter().any(|l| l.text.contains(&sentinel)));
    o.on_timer(Duration::from_secs(7)); // the drain window is over, core 1 never published
    let logs = format!("{:?}", o.logs);
    assert!(!logs.contains(&sentinel), "{logs}");
    assert!(logs.contains("1 core(s) did not report"), "{logs}");
    assert!(logs.contains("0 op(s) unfinished"), "{logs}");
}

/// `osd_failsafe_full_ratio` in percent (`97` = 0.97, spec osd-lifecycle 4.4) must reach the map thresholds too: with
/// an unset map ratio the failsafe triple decides, so the local gate (0.97) and the FULL state reported to the mon
/// must agree. Before, `full_thresholds` took 97.0 raw and an OSD at 98 % looked healthy.
#[test]
fn failsafe_percent_spelling_reaches_the_map_full_thresholds() {
    let mut o = mk_osd_with("failsafe-pct", conf(&[("osd_failsafe_full_ratio", "97")]));
    o.state = State::Booting;
    let mut m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    m.nearfull_ratio = 0.0; // any unset ratio: all three fall to the failsafe ratio
    deliver(&mut o, m, 9);
    // fill the dev store to 98 % of its emulated size; only the length counts (`used`), the bytes stay sparse
    let f = std::fs::File::create(o.store.as_ref().unwrap().dir().join("meta/fill")).unwrap();
    f.set_len((8u64 << 30) / 100 * 98).unwrap();
    drop(f);
    assert_eq!(o.full_thresholds(), Some((0.97, 0.97, 0.97)));
    assert_eq!(o.local_fullness(), osd_state::FULL);
}

/// The open removes the scratch objects of a bench a crash left behind: a cleanup that cannot remove them fails the
/// open (loud), not silently keep the device fuller than the next bench assumes.
#[test]
fn bench_scratch_cleanup_failure_is_reported() {
    let key = cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, UTime::new(1, 0)).unwrap();
    let st = test_store("bench-clean", &key.to_base64().unwrap(), 0);
    std::fs::write(st.dir().join("bench.1"), b"x").unwrap();
    let dir = st.dir().to_owned();
    drop(st);
    let st = FileMetaStore::open(&dir, 8 << 30).unwrap();
    assert!(!dir.join("bench.1").exists(), "leftover removed at open");
    drop(st);
    std::fs::create_dir(dir.join("bench.0")).unwrap(); // remove_file fails on a directory
    assert!(FileMetaStore::open(&dir, 8 << 30).is_err());
}

/// Startup refuses a superblock carrying any unknown feature bit (compat, ro_compat or incompat, like classic)
/// before monitor traffic; a subset of the supported features is accepted.
#[test]
fn startup_refuses_unknown_required_superblock_features() {
    for kind in ["incompat", "ro_compat", "compat", "known"] {
        let key = cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, UTime::new(1, 0)).unwrap();
        let mut st = test_store(&format!("sb-features-{kind}"), &key.to_base64().unwrap(), 0);
        let mut sb = st.load_superblock().unwrap().unwrap();
        match kind {
            "incompat" => sb.compat_features.incompat.mask |= 1 << 63,
            "ro_compat" => sb.compat_features.ro_compat.mask |= 1 << 63,
            "compat" => sb.compat_features.compat.mask |= 1 << 63,
            "known" => {
                // Missing supported features and informational names do not require refusal.
                sb.compat_features.incompat.mask = 1 << 1;
                sb.compat_features.incompat.names.clear();
            }
            _ => unreachable!(),
        }
        st.store_superblock(&store::Mounting::for_tests(), &sb)
            .unwrap();
        let cfg = test_cfg(
            vec![("auth_cluster_required".into(), "none".into())],
            false,
            false,
        );
        let result = Osd::new(cfg, st);
        if kind != "known" {
            let err = match result {
                Err(e) => e,
                Ok(_) => panic!("accepted unknown {kind} feature"),
            };
            assert!(err.contains("features unsupported by this build"), "{err}");
        } else if let Err(err) = result {
            panic!("{kind}: {err}");
        }
    }
}

/// A stored map that exists but does not decode is discarded and refetched from the mon: the discarded history must
/// be named loudly, otherwise store corruption looks like a cold start.
#[test]
fn an_unusable_stored_map_is_reported_not_silently_dropped() {
    let key = cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, UTime::new(1, 0)).unwrap();
    let st = test_store("stored-map-bad", &key.to_base64().unwrap(), 42);
    std::fs::write(st.dir().join("maps/42.full"), b"not a map").unwrap();
    let mut o = Osd::new(test_cfg(vec![], false, false), st).unwrap();
    assert_eq!(o.epoch(), 0, "the unusable map is dropped");
    start(&mut o, Duration::from_secs(1));
    let logs = format!("{:?}", o.logs);
    assert!(logs.contains("stored osdmap epoch 42 unusable"), "{logs}");
}

/// The 1 s tick-driven pump counts the queued output frames it carries out: frames that had no queued output wake when
/// the tick fired and that the pump then queued new frames for (the transport's output pass pops that wake and pulls
/// every frame of the connection, the old ones included). Frames whose connection the pump queues nothing for keep
/// waiting (nothing polls the link) and are not a rescue.
#[test]
fn tick_pump_counts_frames_no_wake_would_have_sent() {
    let mut o = mk_osd("tick-pump");
    let id = o.on_accept(
        Listener::Public,
        crate::osd::sock4([10, 0, 0, 9], 10003),
        Duration::from_secs(1),
    );
    o.links
        .get_mut(&id)
        .unwrap()
        .conn
        .harness_established(Duration::from_secs(1));
    for tid in [1, 2] {
        assert!(
            o.links
                .get_mut(&id)
                .unwrap()
                .conn
                .send_message(msgr2::Message {
                    tid,
                    ..Default::default()
                })
        );
    }
    assert!(o.links[&id].conn.output_woken(), "a queued send woke it");
    // the token is consumed without a poll: nothing would carry those frames out (a lost output wake)
    while o.poll_output_ready().is_some() {}
    let mut stranded = Vec::new();
    o.take_stranded_output(&mut stranded);
    assert_eq!(stranded, vec![(id, 2)]);
    // the pump queues nothing on that link: the frames stay where they are, not a rescue
    o.note_tick_pump(&stranded);
    assert_eq!(o.perf.op.tick_pump_rescues, 0);
    // the pump queues one frame there: its wake carries the two stranded frames out too
    assert!(
        o.links
            .get_mut(&id)
            .unwrap()
            .conn
            .send_message(msgr2::Message {
                tid: 3,
                ..Default::default()
            })
    );
    o.note_tick_pump(&stranded);
    assert_eq!(
        (o.perf.op.tick_pump_rescues, o.perf.op.tick_pump_frames),
        (1, 2)
    );
    let warned: Vec<&str> = o
        .logs
        .iter()
        .filter(|l| l.text.starts_with("WARNING tick rescued"))
        .map(|l| l.text.as_str())
        .collect();
    assert_eq!(warned.len(), 1, "one line per second: {warned:?}");
    assert!(warned[0].contains(" rescued 2 queued frames (conn "));
}

/// adr 0074 am. 4: the core parking with an output notification still queued is a lost wake-up, counted in perf
/// dump (`osd.knet_wake_parked_ready`, must stay 0).
#[test]
fn park_with_queued_output_is_counted_as_lost_wakeup() {
    let mut o = mk_osd("output-park");
    while o.poll_output_ready().is_some() {}
    o.note_park();
    assert_eq!(o.counters_now()["osd.knet_wake_parked_ready"].1.value, 0);
    let id = o.on_accept(
        Listener::Public,
        crate::osd::sock4([10, 0, 0, 7], 10002),
        Duration::from_secs(1),
    );
    o.note_park(); // the banner is queued: parking now strands it
    assert_eq!(o.counters_now()["osd.knet_wake_parked_ready"].1.value, 1);
    assert_eq!(o.poll_output_ready(), Some(id));
    o.note_park();
    assert_eq!(o.counters_now()["osd.knet_wake_parked_ready"].1.value, 1);
}

/// OSD-12: the idle re-check before a ring sleep covers every queue this core still owes, not only held input and
/// handed work. `poll_store` returning `queued_events` hid a decoded event or a relay resume token until the next
/// iteration; a core that sleeps with one queued strands it until the sleep cap.
#[test]
fn idle_recheck_covers_event_pump_and_relay_resume() {
    let mut o = mk_osd("idle-recheck");
    while o.poll_store(Duration::from_secs(1)) {}
    assert!(o.core_idle());
    o.event_pump_pending = true;
    assert!(!o.core_idle(), "a decoded event the pump owes is work");
    o.event_pump_pending = false;
    assert!(o.core_idle());
    let resume = o.pipes.rx_resume.register(3);
    resume.notify();
    assert!(!o.core_idle(), "a relay queue left to resume is work");
    assert_eq!(o.pipes.rx_resume.pop(), Some(3));
    assert!(o.core_idle());
}

/// Options consumed at startup (`flashstore_cores`, ...) arrive as local config: `config get/show/diff` report them,
/// an unknown key gets the classic `(2) No such file or directory` error.
#[test]
fn config_reports_startup_options() {
    let mut o = mk_osd_with(
        "cfgstartup",
        vec![
            ("flashstore_cores".into(), "6".into()),
            ("flashstore_dev".into(), "spdk:0000:03:00.0".into()),
        ],
    );
    let mut run = |c: &str| {
        let (r, rs, out) = o
            .run_command(c, &crate::tell::ReplyTo::Asok(0))
            .expect("sync command");
        (
            r,
            rs,
            String::from_utf8_lossy(&out.into_bytes()).into_owned(),
        )
    };
    let (r, _, out) = run(r#"{"prefix":"config get","var":"flashstore_cores"}"#);
    assert_eq!((r, out.as_str()), (0, r#"{"flashstore_cores":"6"}"#));
    let (_, _, out) = run(r#"{"prefix":"config show"}"#);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["flashstore_cores"], "6");
    assert_eq!(v["flashstore_dev"], "spdk:0000:03:00.0");
    let (_, _, out) = run(r#"{"prefix":"config diff"}"#);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["diff"]["flashstore_cores"]["cmdline"], "6");
    assert_eq!(v["diff"]["flashstore_cores"]["final"], "6");
    let (r, rs, _) = run(r#"{"prefix":"config get","var":"no_such_option"}"#);
    assert_eq!(
        (r, rs.as_str()),
        (
            -2,
            "error getting 'no_such_option': (2) No such file or directory"
        )
    );
}

/// PG log sizing, stats re-publish bounds and the recovery chunk come from the options (defaults = classic defaults)
/// and follow a runtime change; the per-PG log target follows the OSD-wide PG count.
#[test]
fn pg_log_and_stats_options_reach_the_pgs() {
    let mut o = mk_osd("pglogopts");
    let c = o.pg.set.config().clone();
    assert_eq!(
        (
            c.min_pg_log_entries,
            c.max_pg_log_entries,
            c.pg_log_trim_min,
            c.pg_log_trim_max,
            c.target_pg_log_entries_per_osd,
            c.log_dups_tracked
        ),
        (250, 10_000, 100, 10_000, 300_000, 3000)
    );
    assert_eq!(
        (c.stats_interval, c.stats_epochs, c.recovery_max_chunk),
        (5_000_000_000, 500, 8 << 20)
    );
    assert_eq!(
        (
            c.stats_period_scrubbing,
            c.stats_period_idle,
            c.stats_publish_period(true),
            c.stats_publish_period(false)
        ),
        (
            15_000_000_000,
            120_000_000_000,
            5_000_000_000,
            5_000_000_000
        ),
        "scrub-state periods, capped by the 5 s 'at least this often' bound"
    );
    assert_eq!((c.max_push_objects, c.max_push_cost), (10, 8 << 20));
    for (k, v) in [
        ("osd_min_pg_log_entries", "500"),
        ("osd_max_pg_log_entries", "2000"),
        ("osd_pg_log_trim_min", "10"),
        ("osd_pg_log_trim_max", "300"),
        ("osd_target_pg_log_entries_per_osd", "100000"),
        ("osd_pg_log_dups_tracked", "50"),
        ("osd_pg_stat_report_interval_max_seconds", "2"),
        ("osd_pg_stat_report_interval_max_epochs", "40"),
        ("osd_stats_update_period_scrubbing", "7"),
        ("osd_stats_update_period_not_scrubbing", "30"),
        ("osd_recovery_max_chunk", "1048576"),
        ("osd_max_push_objects", "4"),
        ("osd_max_push_cost", "1048576"),
    ] {
        o.conf
            .set(Level::Override, k, v)
            .expect("valid option value");
    }
    o.conf_changed();
    let c = o.pg.set.config().clone();
    assert_eq!(
        (
            c.min_pg_log_entries,
            c.max_pg_log_entries,
            c.pg_log_trim_min,
            c.pg_log_trim_max,
            c.target_pg_log_entries_per_osd,
            c.log_dups_tracked
        ),
        (500, 2000, 10, 300, 100_000, 50)
    );
    assert_eq!(
        (c.stats_interval, c.stats_epochs, c.recovery_max_chunk),
        (2_000_000_000, 40, 1 << 20)
    );
    assert_eq!(
        (
            c.stats_period_scrubbing,
            c.stats_period_idle,
            c.stats_publish_period(true),
            c.stats_publish_period(false)
        ),
        (7_000_000_000, 30_000_000_000, 2_000_000_000, 2_000_000_000),
        "a runtime change applies to the scrub-state periods; the 2 s bound still caps them"
    );
    for (k, v) in [
        ("osd_stats_update_period_scrubbing", "1"),
        ("osd_stats_update_period_not_scrubbing", "1"),
    ] {
        o.conf
            .set(Level::Override, k, v)
            .expect("valid option value");
    }
    o.conf_changed();
    let c = o.pg.set.config().clone();
    assert_eq!(
        (c.stats_publish_period(true), c.stats_publish_period(false)),
        (1_000_000_000, 1_000_000_000),
        "the scrub-state period decides below the bound"
    );
    assert_eq!((c.max_push_objects, c.max_push_cost), (4, 1 << 20));
    assert_eq!(
        crate::config::classify("osd_pg_stat_report_interval_max_epochs"),
        crate::config::KeyClass::Read
    );
    // OSD-wide PG count (no PGs yet here): the control core hands its total to the PG log target
    o.pg_sync_num_pgs();
    assert_eq!(o.pg.set.config().num_pgs_hint, u64::from(o.pg_num_pgs()));
    assert!(o.pg_set_num_pgs(7));
    assert!(!o.pg_set_num_pgs(7), "unchanged count: no push");
    assert_eq!(o.pg.set.config().num_pgs_hint, 7);
}

/// `osd_requested_scrub_priority` (spec scrub.md 12.1.7): the message priority of an operator-requested scrub comes
/// from the option (default 5) and follows a runtime change; other urgencies keep the pool / `osd_scrub_priority`.
#[test]
fn requested_scrub_priority_reaches_the_pgs() {
    let mut o = mk_osd("reqprio");
    assert_eq!(o.pg.set.config().scrub.message_priority(true, None), 5);
    o.conf
        .set(Level::Override, "osd_requested_scrub_priority", "7")
        .expect("valid option value");
    o.conf_changed();
    let c = o.pg.set.config().clone();
    assert_eq!(c.scrub.requested_priority, 7);
    assert_eq!(
        c.scrub.message_priority(true, Some(9)),
        7,
        "operator priority, pool override ignored"
    );
    assert_eq!(c.scrub.message_priority(false, Some(9)), 9);
}

/// `osd_scrub_disable_reservation_queuing` (spec scrub.md 4.1, 11): the replica-side switch comes from the option and
/// follows a runtime change.
#[test]
fn reservation_queuing_switch_reaches_the_pgs() {
    let mut o = mk_osd("scrubqueue");
    assert!(!o.pg.set.config().scrub.disable_reservation_queuing);
    o.conf
        .set(
            Level::Override,
            "osd_scrub_disable_reservation_queuing",
            "true",
        )
        .expect("valid option value");
    o.conf_changed();
    assert!(o.pg.set.config().scrub.disable_reservation_queuing);
}

/// `osd_scrub_queued_snaptrims_limit` (spec scrub.md 12.1.3): the gate value comes from the option (default 500, 0 =
/// off) and follows a runtime change.
#[test]
fn queued_snaptrims_limit_reaches_the_pgs() {
    let mut o = mk_osd("snaptrimlimit");
    assert_eq!(o.pg.set.config().scrub.queued_snaptrims_limit, 500);
    o.conf
        .set(Level::Override, "osd_scrub_queued_snaptrims_limit", "7")
        .expect("valid option value");
    o.conf_changed();
    assert_eq!(o.pg.set.config().scrub.queued_snaptrims_limit, 7);
    o.conf
        .set(Level::Override, "osd_scrub_queued_snaptrims_limit", "0")
        .expect("0 = off");
    o.conf_changed();
    assert_eq!(o.pg.set.config().scrub.queued_snaptrims_limit, 0);
}

/// `osd_blocked_scrub_grace_period` (spec scrub.md 3.8): the grace of the blocked-chunk warning comes from the option
/// (default 120 s) and follows a runtime change.
#[test]
fn blocked_scrub_grace_reaches_the_pgs() {
    let mut o = mk_osd("blockedgrace");
    assert_eq!(o.pg.set.config().scrub.blocked_grace, 120 * 1_000_000_000);
    o.conf
        .set(Level::Override, "osd_blocked_scrub_grace_period", "30")
        .expect("valid option value");
    o.conf_changed();
    assert_eq!(o.pg.set.config().scrub.blocked_grace, 30 * 1_000_000_000);
}

/// `bluestore_log_scrub_op_age` / `bluestore_slow_scrub_ops_warn_threshold` (spec ops-observability.md 3a): slow scrub
/// store ops are their own alert input with their own threshold, separate from the commit count.
#[test]
fn slow_scrub_ops_have_their_own_threshold() {
    let mut o = mk_osd("slowscrub");
    o.note_slow_scrub_ops(1, 6_000_000_000, 10);
    let a = o.os_alerts();
    let text = a.values().next().expect("alert").clone();
    assert!(text.contains("slow scrub op(s)"), "{text}");
    assert!(!text.contains("slow store commit"), "{text}");
    // the scrub threshold is its own: disabling/raising it does not touch the commit threshold
    o.conf
        .set(
            crate::config::Level::Mon,
            "bluestore_slow_scrub_ops_warn_threshold",
            "2",
        )
        .unwrap();
    assert!(o.os_alerts().is_empty(), "1 slow scrub op < threshold 2");
    o.conf
        .set(
            crate::config::Level::Mon,
            "bluestore_slow_scrub_ops_warn_threshold",
            "0",
        )
        .unwrap();
    assert!(o.os_alerts().is_empty(), "0 = off");
    // a slow commit does not raise the scrub input
    o.store_commit_done(6_000_000_000, 20);
    let text = o.os_alerts().values().next().cloned().unwrap_or_default();
    assert!(text.contains("slow store commit"), "{text}");
    assert!(!text.contains("slow scrub op(s)"), "{text}");
    // both options are read options now: a runtime change of the age is applied without a warning
    o.conf
        .set(
            crate::config::Level::Override,
            "bluestore_log_scrub_op_age",
            "2",
        )
        .unwrap();
    o.conf_changed();
    assert_eq!(
        crate::config::classify("bluestore_log_scrub_op_age"),
        crate::config::KeyClass::Read
    );
}

/// The per-cause scrub retry delays come from the options (defaults = classic, spec scrub.md 6.2 / 12.2 G11) and
/// follow a runtime change: the value is read where the retry is armed.
#[test]
fn scrub_retry_delays_reach_the_pgs() {
    use peering::ScrubRetry;
    let sec = |n: u64| n * 1_000_000_000;
    let mut o = mk_osd("scrubretry");
    let c = o.pg.set.config().clone();
    let s = c.scrub.clone();
    assert_eq!(
        (
            s.retry,
            s.retry_after_noscrub,
            s.retry_new_interval,
            s.retry_trimming,
        ),
        (sec(30), sec(60), sec(10), sec(10))
    );
    for (k, v) in [
        ("osd_scrub_retry_delay", "5"),
        ("osd_scrub_retry_after_noscrub", "6"),
        ("osd_scrub_retry_new_interval", "8"),
        ("osd_scrub_retry_trimming", "9"),
    ] {
        o.conf
            .set(Level::Override, k, v)
            .expect("valid option value");
    }
    o.conf_changed();
    let c = o.pg.set.config().clone();
    let s = &c.scrub;
    assert_eq!(
        (
            s.retry_delay(ScrubRetry::Delay),
            s.retry_delay(ScrubRetry::AfterNoscrub),
            s.retry_delay(ScrubRetry::NewInterval),
            s.retry_delay(ScrubRetry::Trimming),
        ),
        (sec(5), sec(6), sec(8), sec(9)),
        "each cause takes its own option after the runtime change"
    );
}

/// adr 0160 D5 (am. 9): the object-state cache per PG is the share over the PGs the OSD hosts, re-sized when that count
/// changes; `mon_max_pg_per_osd` (a mon placement limit) does not size it.
#[test]
fn object_cache_per_pg_follows_the_hosted_pg_count() {
    let mut o = mk_osd("objcache-pgs");
    assert!(o.pg_set_num_pgs(128));
    assert_eq!(o.pg.obj_cache, crate::nvmestore::obj_cache_per_pg(128));
    assert!(o.pg.obj_cache > crate::nvmestore::obj_cache_per_pg(500));
    o.conf
        .set(crate::config::Level::Override, "mon_max_pg_per_osd", "100")
        .unwrap();
    o.conf_changed();
    assert_eq!(o.pg.obj_cache, crate::nvmestore::obj_cache_per_pg(128));
    assert!(o.pg_set_num_pgs(1000));
    assert_eq!(o.pg.obj_cache, crate::nvmestore::obj_cache_per_pg(1000));
    o.conf
        .set(
            crate::config::Level::Override,
            "flashstore_obj_cache",
            "false",
        )
        .unwrap();
    o.conf_changed();
    assert_eq!(o.pg.obj_cache, 0);
    assert!(o.pg_set_num_pgs(10));
    assert_eq!(o.pg.obj_cache, 0, "off stays off");
}

/// PG-L6 + H-1: the reservation retry intervals, the recovery sleep pace (with wpq, where mclock does not zero it) and
/// `osd_allow_recovery_below_min_size` reach the shared peering config on every re-apply.
#[test]
fn recovery_retry_sleep_and_min_size_options_reach_the_pgs() {
    let mut o = mk_osd("recopts");
    let c = o.pg.set.config().clone();
    assert_eq!(
        (
            c.recovery_retry,
            c.backfill_retry,
            c.recovery_sleep,
            c.recovery_sleep_degraded,
            c.allow_recovery_below_min_size
        ),
        (30_000_000_000, 30_000_000_000, 0, 0, true)
    );
    for (k, v) in [
        ("osd_op_queue", "wpq"),
        ("osd_recovery_retry_interval", "5"),
        ("osd_backfill_retry_interval", "7"),
        ("osd_recovery_sleep", "1.5"),
        ("osd_recovery_sleep_degraded", "2"),
        ("osd_allow_recovery_below_min_size", "false"),
    ] {
        o.conf
            .set(Level::Override, k, v)
            .expect("valid option value");
    }
    o.conf_changed();
    let c = o.pg.set.config().clone();
    assert_eq!(
        (
            c.recovery_retry,
            c.backfill_retry,
            c.recovery_sleep,
            c.recovery_sleep_degraded,
            c.allow_recovery_below_min_size
        ),
        (
            5_000_000_000,
            7_000_000_000,
            1_500_000_000,
            2_000_000_000,
            false
        )
    );
    assert_eq!(
        crate::config::classify("osd_allow_recovery_below_min_size"),
        crate::config::KeyClass::Read
    );
}

/// adr 0031 am. 13 / adr 0037 am. 4: the startup config self-tunes the trim concurrency — the Trim slot budget
/// `osd_max_trimming_pgs` = this OSD's PG cores (`CoreSpec::n`, the count the QoS splits its capacity over) and
/// `osd_pg_max_concurrent_snap_trims` = 8 steps per round. `config get` shows the derived value; an operator setting
/// (here at runtime) wins.
#[test]
fn trim_concurrency_defaults_are_flash_sized() {
    let mut o = mk_osd("trim-defaults");
    let cores = o.cl.spec.n;
    let c = o.pg.set.config().clone();
    assert_eq!(
        (c.max_trimming_pgs, c.snap_trim_concurrent),
        (cores, 8),
        "one trimming PG per PG core and 8 steps per round"
    );
    let r = o
        .run_command(
            r#"{"prefix":"config get","var":"osd_max_trimming_pgs"}"#,
            &crate::tell::ReplyTo::Asok(0),
        )
        .expect("config get");
    let text = String::from_utf8_lossy(&r.2.into_bytes()).into_owned();
    assert!(
        text.contains(&format!("\"osd_max_trimming_pgs\":\"{cores}\"")),
        "{text}"
    );
    // an operator setting wins (the runtime path: the limit answers queued requests, adr 0031 am. 9)
    o.conf
        .set(crate::config::Level::Override, "osd_max_trimming_pgs", "3")
        .expect("valid");
    o.conf_changed();
    assert_eq!(o.pg.set.config().max_trimming_pgs, 3);
}

/// `flashstore_report_objectstore` (storeid.rs): the default presents the BlueStore names, `flashstore` renames the
/// metadata value and default, the perf logger, the tell commands and the health codes; a bad value refuses the start.
#[test]
fn report_objectstore_default_keeps_the_bluestore_names() {
    let mut o = mk_osd("repobj-default");
    assert_eq!(o.boot_metadata()["osd_objectstore"], "bluestore");
    let meta = o.config_meta();
    assert_eq!(
        crate::schema::get(&o.conf, &meta, "osd_objectstore").as_deref(),
        Some("bluestore")
    );
    let c = o.counters_now();
    assert!(c.contains_key("bluestore.txc_count"));
    assert!(!c.keys().any(|k| k.starts_with("flashstore.")));
    let desc = o
        .run_command(
            r#"{"prefix":"get_command_descriptions"}"#,
            &crate::tell::ReplyTo::Asok(0),
        )
        .unwrap();
    let text = String::from_utf8_lossy(&desc.2.into_bytes()).into_owned();
    assert!(
        text.contains("\"bluestore\"") && !text.contains("\"flashstore\""),
        "{text}"
    );
    let r = o
        .run_command(
            r#"{"prefix":"bluestore dedup stats","pool":-1}"#,
            &crate::tell::ReplyTo::Asok(0),
        )
        .unwrap();
    assert!(!r.1.contains("unknown command prefix"), "{r:?}");
    let r = o
        .run_command(
            r#"{"prefix":"flashstore dedup stats","pool":-1}"#,
            &crate::tell::ReplyTo::Asok(0),
        )
        .unwrap();
    assert!(
        r.1.contains("unknown command prefix flashstore dedup stats"),
        "{r:?}"
    );
    o.store_commit_done(6_000_000_000, 30);
    assert_eq!(
        o.os_alerts().keys().collect::<Vec<_>>(),
        ["BLUESTORE_SLOW_OP_ALERT"]
    );
}

/// A sustained store slowdown logs one aggregate line per interval (count, worst latency), not one line per commit.
#[test]
fn slow_store_commits_log_one_aggregate_line_per_interval() {
    let mut o = mk_osd("slowcommitlog");
    let slow_lines = |o: &mut Osd| {
        std::iter::from_fn(|| o.poll_log().map(|l| l.text))
            .filter(|t| t.contains("slow store commit"))
            .collect::<Vec<_>>()
    };
    let _ = slow_lines(&mut o);
    for i in 0..100u64 {
        o.store_commit_done(6_000_000_000 + i * 30_000_000, i);
    }
    assert!(slow_lines(&mut o).is_empty(), "no line per commit");
    o.now = std::time::Duration::from_secs(20);
    o.slow_ops_note();
    let lines = slow_lines(&mut o);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("100 commits") && lines[0].contains("worst 8970 ms"),
        "{lines:?}"
    );
    o.store_commit_done(6_000_000_000, 200);
    o.now = std::time::Duration::from_secs(25);
    o.slow_ops_note();
    assert!(slow_lines(&mut o).is_empty(), "inside the interval");
    o.now = std::time::Duration::from_secs(31);
    o.slow_ops_note();
    assert_eq!(slow_lines(&mut o).len(), 1);
}

/// The slow commit line also says WHY: the state of this core's store when the worst commit of the interval was
/// reported slow. The prefix stays byte-identical (scripts grep it); the state is rendered from the snapshot.
#[test]
fn slow_store_commit_line_reports_the_state_at_the_worst_commit() {
    let mut o = mk_osd("slowcommitstate");
    let slow_lines = |o: &mut Osd| {
        std::iter::from_fn(|| o.poll_log().map(|l| l.text))
            .filter(|t| t.contains("slow store commit"))
            .collect::<Vec<_>>()
    };
    let _ = slow_lines(&mut o);
    o.store_commit_done(6_000_000_000, 10);
    // the dev store keeps no WAL / checkpoint state: its snapshot is the empty one, naming every field
    assert_eq!(
        o.perf.slow_commit_state,
        store::shard::CommitState::default()
    );
    // a store state as it is read at detection time (a checkpoint, a running freeze, deltas over their cap, a full WAL
    // with a waiting txn, a busy device and a parked queue)
    o.perf.slow_commit_state = store::shard::CommitState {
        ckpt: true,
        ckpt_ms: 12_800,
        freeze_left: 7,
        delta_bytes: 61 << 20,
        delta_cap: 48 << 20,
        wal_used: 97,
        wal_cap: 100,
        wal_wait: true,
        dev_inflight: 3,
        parked: 41,
    };
    o.now = std::time::Duration::from_secs(20);
    o.slow_ops_note();
    let lines = slow_lines(&mut o);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(
        lines[0],
        "slow store commit: 1 commits slower than bluestore_log_op_age, worst 6000 ms (state at worst: ckpt running \
         12 s, freeze left 7, deltas 61/48 MiB, wal 97 % (a txn waits on the ckpt), dev inflight 3, parked 41)"
    );
    // the interval is closed: the next line starts from an empty state, not from this one
    assert_eq!(
        o.perf.slow_commit_state,
        store::shard::CommitState::default()
    );
    o.store_commit_done(6_500_000_000, 40);
    o.now = std::time::Duration::from_secs(40);
    o.slow_ops_note();
    let lines = slow_lines(&mut o);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("worst 6500 ms (state at worst: ckpt off, deltas 0/0 MiB, wal n/a"),
        "{lines:?}"
    );
}

/// A commit below `bluestore_log_op_age` is not slow: no line, no state snapshot.
#[test]
fn fast_store_commit_logs_no_slow_line_and_takes_no_state() {
    let mut o = mk_osd("fastcommitquiet");
    let slow_lines = |o: &mut Osd| {
        std::iter::from_fn(|| o.poll_log().map(|l| l.text))
            .filter(|t| t.contains("slow store commit"))
            .collect::<Vec<_>>()
    };
    let _ = slow_lines(&mut o);
    o.store_commit_done(4_000_000_000, 10); // 4 s < the 5 s default
    o.now = std::time::Duration::from_secs(20);
    o.slow_ops_note();
    assert!(
        slow_lines(&mut o).is_empty(),
        "no slow line for a fast commit"
    );
    assert_eq!(o.perf.slow_commits, 0);
    assert_eq!(
        o.perf.slow_commit_state,
        store::shard::CommitState::default()
    );
}

#[test]
fn report_objectstore_flashstore_renames_every_identity_name() {
    let cfg = vec![(
        "flashstore_report_objectstore".to_owned(),
        "flashstore".to_owned(),
    )];
    let mut o = mk_osd_with("repobj-flash", cfg);
    assert_eq!(o.boot_metadata()["osd_objectstore"], "flashstore");
    let meta = o.config_meta();
    assert_eq!(
        crate::schema::get(&o.conf, &meta, "osd_objectstore").as_deref(),
        Some("flashstore")
    );
    let c = o.counters_now();
    assert!(c.contains_key("flashstore.txc_count"));
    assert!(!c.keys().any(|k| k.starts_with("bluestore.")));
    let desc = o
        .run_command(
            r#"{"prefix":"get_command_descriptions"}"#,
            &crate::tell::ReplyTo::Asok(0),
        )
        .unwrap();
    let text = String::from_utf8_lossy(&desc.2.into_bytes()).into_owned();
    assert!(
        text.contains("\"flashstore\"") && !text.contains("\"bluestore\""),
        "{text}"
    );
    // renamed, not aliased
    let r = o
        .run_command(
            r#"{"prefix":"flashstore dedup stats","pool":-1}"#,
            &crate::tell::ReplyTo::Asok(0),
        )
        .unwrap();
    assert!(!r.1.contains("unknown command prefix"), "{r:?}");
    let r = o
        .run_command(
            r#"{"prefix":"bluestore dedup stats","pool":-1}"#,
            &crate::tell::ReplyTo::Asok(0),
        )
        .unwrap();
    assert!(
        r.1.contains("unknown command prefix bluestore dedup stats"),
        "{r:?}"
    );
    o.store_commit_done(6_000_000_000, 30);
    assert_eq!(
        o.os_alerts().keys().collect::<Vec<_>>(),
        ["FLASHSTORE_SLOW_OP_ALERT"]
    );
}

#[test]
fn report_objectstore_invalid_value_refuses_start() {
    let cfg = vec![(
        "flashstore_report_objectstore".to_owned(),
        "kstore".to_owned(),
    )];
    let key = cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, UTime::new(1, 0)).unwrap();
    let Err(e) = try_mk_osd("repobj-bad", key.to_base64().unwrap(), cfg, false, false) else {
        panic!("an invalid flashstore_report_objectstore must refuse the start");
    };
    assert!(
        e.contains("bluestore") && e.contains("flashstore") && e.contains("kstore"),
        "{e}"
    );
}

/// Service-owned message types pass through the generic wire dispatcher with their
/// header compat preserved; reject before typed decoding or PG dispatch.
#[test]
fn incompatible_service_headers_are_rejected_before_dispatch() {
    let make = || AnyMessage::Unknown {
        ty: pgwire::MOSDPGCreate2::MSG_TYPE,
        version: pgwire::MOSDPGCreate2::HEAD_VERSION,
        compat: pgwire::MOSDPGCreate2::HEAD_VERSION + 1,
        segments: pgwire::MOSDPGCreate2::default().encode(u64::MAX).unwrap(),
    };
    for purpose in [
        Purpose::Accepted,
        Purpose::Peer(1),
        Purpose::Copy(1),
        Purpose::Mgr,
    ] {
        let mut o = mk_osd(&format!("header-compat-{purpose:?}"));
        while o.poll_log().is_some() {}
        o.on_link_message(99, purpose, 1, make());
        let logs: Vec<_> = std::iter::from_fn(|| o.poll_log()).collect();
        assert!(
            logs.iter()
                .any(|l| l.contains("undecodable service message header")),
            "{purpose:?}"
        );
    }
    let mut o = mk_osd("mon-header-compat");
    while o.poll_log().is_some() {}
    o.on_mon_message(make());
    let logs: Vec<_> = std::iter::from_fn(|| o.poll_log()).collect();
    assert!(
        logs.iter()
            .any(|l| l.contains("incompatible service message type"))
    );
    assert!(!logs.iter().any(|l| l.contains("MOSDPGCreate2 epoch")));
}

/// A shared driver clock must retain one zero even when worker initialization is delayed.
#[test]
fn heartbeat_and_pg_clocks_share_the_process_origin_across_core_start_times() {
    let mut control = mk_osd("lease-origin-control");
    let mut worker = mk_osd("lease-origin-worker");
    start(&mut control, Duration::from_secs(2));
    start(&mut worker, Duration::from_secs(12));
    control.set_now(Duration::from_secs(20));
    worker.set_now(Duration::from_secs(20));
    assert_eq!(control.mnow(), Duration::from_secs(20));
    assert_eq!(worker.mnow(), control.mnow());
    assert_eq!(worker.pg_mono(), control.pg_mono());
}

#[test]
fn heartbeat_bounds_use_signed_peer_send_times_and_reject_inverted_or_stale_samples() {
    let mut o = mk_osd("lease-clock-bounds");
    o.state = State::Booting;
    let m = mk_map(9, 4, &[0, 1, 2, 3], &o, 9);
    deliver(&mut o, m, 9);
    let id = o.on_accept(
        Listener::HbBack,
        crate::osd::sock4([10, 1, 0, 11], 40000),
        Duration::from_secs(10),
    );
    o.links.get_mut(&id).unwrap().peer = Some(msgr2::PeerInfo {
        name: EntityName::osd(1),
        addrs: addr([10, 1, 0, 11], 40000, 1),
        features: u64::MAX,
        lossy: true,
        resumed: false,
        global_id: 1,
        auth_name: None,
    });
    o.hb.peers.entry(1).or_default().up_from = 1;
    let mut p = MOSDPing {
        fsid: FSID,
        map_epoch: 9,
        op: MOSDPing::PING,
        ping_stamp: UTime::new(1, 0),
        pad_len: 0,
        up_from: 1,
        mono_ping_stamp: messages::span_from_nanos(20_000_000_000),
        mono_send_stamp: messages::span_from_nanos(20_000_000_000),
        delta_ub: Some(messages::span_from_nanos(12_000_000_000)),
    };
    // feature off (no slot): nothing is sampled
    o.on_ping(id, p.clone());
    assert!(o.hb.peers[&1].clock_slot.is_none());
    o.hb_clock_slot(1, true);
    let slot = o.hb.peers[&1].clock_slot.clone().unwrap();
    assert_eq!(slot.load(), None, "attached slot holds no sample");
    let lower = 20_000_000_000 - o.mnow().as_nanos() as i64;
    o.on_ping(id, p.clone());
    let good = slot.load().unwrap();
    assert_eq!(good.lower, Some(lower));
    assert_eq!(good.upper, Some(12_000_000_000));
    p.delta_ub = Some(messages::span_from_nanos(9_000_000_000));
    o.on_ping(id, p.clone());
    assert_eq!(slot.load(), Some(good), "inverted interval rejected");
    p.up_from = 2;
    p.delta_ub = Some(messages::span_from_nanos(15_000_000_000));
    o.on_ping(id, p.clone());
    assert_eq!(
        slot.load(),
        Some(good),
        "incarnation not in the map rejected"
    );
    p.up_from = 1;
    p.mono_send_stamp = messages::span_from_nanos(-1);
    o.on_ping(id, p.clone());
    assert_eq!(
        slot.load(),
        Some(good),
        "negative monotonic timestamp rejected"
    );
    // a PING without delta_ub (our own peers) refreshes the lower bound and keeps the last upper bound
    p.mono_send_stamp = messages::span_from_nanos(21_000_000_000);
    p.delta_ub = None;
    o.on_ping(id, p.clone());
    let kept = slot.load().unwrap();
    assert_eq!(kept.lower, Some(lower + 1_000_000_000));
    assert_eq!(kept.upper, Some(12_000_000_000));
    // a reply echoing our outstanding ping: upper = peer reply send - our ping send, also without delta_ub
    o.links.get_mut(&id).unwrap().purpose = Purpose::Hb(1);
    o.links.get_mut(&id).unwrap().msgr = MsgrId::HbBackCli;
    let stamp = UTime::new(2, 0);
    o.hb.peers.get_mut(&1).unwrap().history.insert(
        stamp.as_nanos(),
        crate::hb::Entry::new(Duration::from_secs(30), 2, Duration::from_secs(4)),
    );
    let mut reply = MOSDPing {
        fsid: FSID,
        map_epoch: 9,
        op: MOSDPing::PING_REPLY,
        ping_stamp: stamp,
        pad_len: 0,
        up_from: 1,
        mono_ping_stamp: messages::span_from_nanos(5_000_000_000),
        mono_send_stamp: messages::span_from_nanos(14_000_000_000),
        delta_ub: None,
    };
    o.on_ping(id, reply.clone());
    assert_eq!(
        slot.load(),
        Some(kept),
        "reply not echoing our send stamp rejected"
    );
    reply.mono_ping_stamp = messages::span_from_nanos(4_000_000_000);
    o.on_ping(id, reply);
    let rt = slot.load().unwrap();
    assert_eq!(rt.lower, Some(14_000_000_000 - o.mnow().as_nanos() as i64));
    assert_eq!(rt.upper, Some(10_000_000_000));
    // steady-state samples never message other cores
    o.cl = crate::xcore::Cl::new(crate::xcore::CoreSpec::new(0, 4, 1, 4).unwrap());
    while o.poll_xmsg().is_some() {}
    p.mono_send_stamp = messages::span_from_nanos(20_000_000_000);
    p.delta_ub = Some(messages::span_from_nanos(30_000_000_000));
    for _ in 0..1000 {
        o.on_ping(id, p.clone());
    }
    let last = slot.load().unwrap();
    assert_eq!(last.upper, Some(30_000_000_000));
    assert!(o.poll_xmsg().is_none());
    // feature off at the next peer refresh: the slot is revoked on every core and nothing is sampled any more
    o.hb_clock_slot(1, false);
    assert!(o.hb.peers[&1].clock_slot.is_none());
    assert_eq!(slot.load(), None, "revoked");
    p.delta_ub = Some(messages::span_from_nanos(40_000_000_000));
    for _ in 0..1000 {
        o.on_ping(id, p.clone());
    }
    assert_eq!(slot.load(), None, "disabled feature publishes nothing");
    assert!(o.poll_xmsg().is_none());
    // re-enabling attaches a fresh slot on every other core (one message each), not per sample
    o.hb_clock_slot(1, true);
    let mut sent = 0;
    while let Some((_, m)) = o.poll_xmsg() {
        assert!(matches!(m, crate::xcore::XMsg::PeerClock { osd: 1, .. }));
        sent += 1;
    }
    assert_eq!(sent, 3);
    for f in o.t.out.iter().filter(|f| f.0 == id) {
        let reply = <MOSDPing as messages::Message>::decode(f.2.1, &f.3.front, &[], &[]).unwrap();
        assert!(
            reply.delta_ub.is_none(),
            "classic-visible replies remain unchanged"
        );
    }
}

/// rev6 NET-3: the ingress pools are process-wide, so one core names a frame that waits too long at its header. Every
/// core ticks, so a worker core must print nothing (it would repeat the control core's line once per core).
#[test]
fn ingress_wait_line_is_reported_by_the_control_core_only() {
    for core in [0usize, 1] {
        let key = cephx::CryptoKey::generate(cephx::KeyType::Aes256Krb5, UTime::new(1, 0)).unwrap();
        let tag = format!("ingress-wait-core-{core}");
        let spec = CoreSpec::new(core, 2, 2, 32).unwrap();
        let mut o = Osd::control(
            test_cfg(vec![], false, false),
            test_store(&tag, &key.to_base64().unwrap(), 0),
            crate::devstore::DevMemStore::new(),
            spec,
        )
        .unwrap();
        start(&mut o, Duration::from_secs(1));
        // the client pool holds one frame; a second one parks at its header 31 s before the tick
        let gate = o.cl.ingress.frame_gate(0);
        let limit = o.cl.ingress.pool_stats()[0].limit;
        let now_ns = o.mnow().as_nanos() as u64;
        let _full = gate
            .admit(limit as usize, false, &mut None, now_ns)
            .expect("the whole client pool");
        let mut wait = None;
        assert!(gate.admit(1, false, &mut wait, now_ns).is_none() && wait.is_some());
        while o.poll_log().is_some() {}
        o.ingress_wait_tick(o.mnow() + Duration::from_secs(31));
        let lines: Vec<String> = std::iter::from_fn(|| o.poll_log().map(|l| l.text)).collect();
        let want = if core == 0 {
            vec![format!(
                "WARNING TIMEOUT ingress wait exceeded 30s (pool client, head waiter core 0, waiting 31s, 1 waiters, used {limit}/{limit} bytes)"
            )]
        } else {
            vec![]
        };
        assert_eq!(lines, want, "core {core}");
    }
}

// ---- boot capacity bench of the op QoS (spec op-qos.md 3.3, crate::qosbench)

/// Spec op-qos.md 3.3: the bench runs only under mclock, without `osd_mclock_skip_benchmark`, and only while the
/// capacity is the default (any other value = set by an operator or an earlier boot), unless forced.
#[test]
fn the_bench_is_due_only_with_mclock_and_the_default_capacity() {
    let mut o = mk_osd("qosbench-due");
    assert_eq!(o.qos_bench_due(), Some(21500.0));
    o.conf
        .set(crate::config::Level::Mon, crate::qosbench::KEY, "30000")
        .unwrap();
    assert_eq!(o.qos_bench_due(), None, "already measured");
    assert!(std::iter::from_fn(|| o.poll_log()).any(|l| {
        l.text
            .contains("cur_iops: 30000.00. Skip OSD benchmark test.")
    }));
    o.conf
        .set(
            crate::config::Level::Cmdline,
            "osd_mclock_force_run_benchmark_on_init",
            "true",
        )
        .unwrap();
    assert_eq!(o.qos_bench_due(), Some(0.0), "forced: current printed as 0");
    o.conf
        .set(
            crate::config::Level::Cmdline,
            "osd_mclock_skip_benchmark",
            "true",
        )
        .unwrap();
    assert_eq!(o.qos_bench_due(), None);
    let mut o = mk_osd("qosbench-wpq");
    o.conf
        .set(crate::config::Level::Mon, "osd_op_queue", "wpq")
        .unwrap();
    assert_eq!(o.qos_bench_due(), None, "wpq: no bench");
}

/// The write phase goes through the store's scratch objects (queued meta writes, each one's ack queues the next) and
/// leaves none behind; the result is stored; the precheck of `bench` refuses a run its limits do not allow, before any
/// write.
#[test]
fn the_bench_writes_scratch_objects_only_and_honours_the_bench_limits() {
    let mut o = mk_osd("qosbench-run");
    let _ = std::iter::from_fn(|| o.poll_log()).count();
    assert!(o.capacity_bench_start(64 * 4096, 21500.0));
    assert!(
        o.cap_bench.is_none(),
        "the dev store's writes are durable at once"
    );
    let logs: Vec<String> = std::iter::from_fn(|| o.poll_log())
        .map(|l| l.text)
        .collect();
    assert!(
        logs.iter()
            .any(|l| l.starts_with("run_test: osd bench result - bandwidth: ")),
        "{logs:?}"
    );
    assert!(
        logs.iter().any(|l| l == "cleanup: Clean-up done."),
        "{logs:?}"
    );
    let left: Vec<_> = std::fs::read_dir(std::env::temp_dir().join(format!(
        "croit-flashstore-osd-qosbench-run-{}",
        std::process::id()
    )))
    .unwrap()
    .filter_map(|e| e.ok())
    .filter(|e| e.file_name().to_string_lossy().starts_with("bench."))
    .collect();
    assert!(left.is_empty(), "scratch left: {left:?}");
    o.conf
        .set(
            crate::config::Level::Cmdline,
            "osd_bench_small_size_max_iops",
            "99",
        )
        .unwrap();
    assert!(!o.capacity_bench_start(crate::qosbench::COUNT, 21500.0));
    let e: Vec<String> = std::iter::from_fn(|| o.poll_log())
        .map(|l| l.text)
        .collect();
    assert!(
        e.iter()
            .any(|l| l.contains("osd bench err")
                && l.contains("'count' values greater than 12165120")),
        "{e:?}"
    );
}

/// In the band the result goes to the mon (`config set` for `osd.N`); a refusal applies it in memory; outside the
/// band the capacity stays and the cluster log says so with classic's phrase.
#[test]
fn a_result_is_stored_in_band_and_warned_outside() {
    let mut o = mk_osd("qosbench-result");
    let _ = std::iter::from_fn(|| o.poll_log()).count();
    o.qos_capacity_result(31234.5, 21500.0);
    let (tid, v) = o.qos_capacity_tid.clone().unwrap();
    assert_eq!(v, "31234.500000");
    assert!(std::iter::from_fn(|| o.poll_log()).any(
        |l| l.text == "mon_cmd_set_config Set osd_mclock_max_capacity_iops_ssd = 31234.500000"
    ));
    assert!(!o.qos_capacity_set_reply(tid + 1, 0), "another command");
    assert!(o.qos_capacity_set_reply(tid, -1));
    assert_eq!(o.conf.get(crate::qosbench::KEY), Some("31234.500000"));
    assert_eq!(
        o.pg.set.qos().cfg().min_cost,
        (peering::qos::DEFAULT_BANDWIDTH as f64 / 31234.5) as u64,
        "the refused value is effective in memory"
    );
    o.qos_capacity_result(500.0, 21500.0);
    assert!(std::iter::from_fn(|| o.poll_log()).any(|l| l.text.contains(
        "OSD bench result of 500.000000 IOPS is not within the threshold limit range of 1000.000000 IOPS and \
         80000.000000 IOPS for osd.3. IOPS capacity is unchanged at 21500.000000 IOPS."
    )));
    assert_eq!(o.qos_capacity_tid, None, "nothing sent");
}
