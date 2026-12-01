// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `mgr_connect_retry_interval` is a schema `float` without min/max (up to ~1e308, `u64::MAX` seconds after the cast):
//! a value the retry deadline cannot hold falls back to the 1 s default instead of aborting a reconnect. A mgr that
//! stops reading must not make the report queue grow with every tick.
use super::*;

/// Both retry deadlines (a fresh attempt inside the window and a lost link) stay finite on an unusable mon value.
#[test]
fn an_unusable_mgr_connect_retry_interval_falls_back_to_the_default() {
    let mut mc = Mc::new(1);
    let now = mc.t;
    let o = &mut mc.osds[0];
    o.conf
        .set(
            crate::config::Level::Mon,
            "mgr_connect_retry_interval",
            "1e30",
        )
        .unwrap();
    o.set_now(now);
    o.mgr.available = true;
    o.mgr_connect(); // no address in the (empty) MgrMap: no link, the attempt is recorded
    assert!(o.mgr.link.is_none());
    o.mgr_connect(); // inside the retry window: the next attempt is scheduled
    assert_eq!(o.mgr.retry_at, Some(now + Duration::from_secs(1)));
    o.mgr.link = Some(7);
    o.mgr_link_lost(7);
    assert_eq!(o.mgr.retry_at, Some(now + Duration::from_secs(1)));
}

/// A mgr that keeps its TCP session up but stops reading (its link is never polled, so nothing is written out and
/// reported done) must not make the report queue grow with every tick: the previous report stays outstanding, later
/// ticks are dropped, and the first tick after the session drains reports again.
#[test]
fn reports_are_dropped_while_the_previous_one_is_unwritten() {
    let mut mc = Mc::new(1);
    mc.up();
    let port = 47_100;
    let link = super::oversize::accept_client(&mut mc, 0, port);
    let mut mgr = super::oversize::dial_client(&mc, port);
    super::oversize::relay(&mut mc, &mut mgr, 0, link);
    let o = &mut mc.osds[0];
    assert_eq!(o.links[&link].conn.unwritten_messages(), 0);
    o.mgr.link = Some(link);
    o.mgr_ready(link);
    assert!(!o.poll_output(link).is_empty(), "the open is written out");
    o.t.out.clear();
    o.mgr.stats_period = 5; // MMgrConfigure arrived: reports every 5 s
    // The mgr stops reading: the link is never polled again, so nothing leaves the session queue.
    for _ in 0..100 {
        o.set_now(o.now + Duration::from_secs(5));
        o.mgr_report_tick();
    }
    assert_eq!(
        o.t.out.len(),
        2,
        "one report (MMgrReport + MPGStats) stays outstanding, the 99 later ones are dropped"
    );
    assert_eq!(o.links[&link].conn.unwritten_messages(), 2);
    // one line per episode, not one per tick: the first drop names the session, the count follows on resume
    let logged = |o: &crate::osd::Osd<_>, text: &str| o.logs.iter().any(|l| l.text.contains(text));
    assert_eq!(
        o.logs
            .iter()
            .filter(|l| l.text.contains("is not reading"))
            .count(),
        1,
        "{:?}",
        o.logs
    );
    assert!(
        logged(o, &format!("WARNING mgr session {link} is not reading")),
        "{:?}",
        o.logs
    );
    // The mgr reads again: the transport writes the outstanding report out, the next tick reports again.
    assert!(!o.poll_output(link).is_empty());
    assert_eq!(o.links[&link].conn.unwritten_messages(), 0);
    o.t.out.clear();
    o.set_now(o.now + Duration::from_secs(5));
    o.mgr_report_tick();
    assert_eq!(o.t.out.len(), 2, "the session drained: the tick sends");
    assert!(
        logged(
            o,
            &format!("mgr session {link} reads again: 99 report(s) dropped")
        ),
        "{:?}",
        o.logs
    );
}
