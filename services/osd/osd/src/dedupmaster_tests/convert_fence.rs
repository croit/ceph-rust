// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
use super::*;

#[test]
fn convert_fence_starts_at_first_send_and_survives_a_real_interval_change() {
    use opexec::engine::{SrcCall, SrcKind};
    for delayed in [false, true] {
        let mut p = tier_pair();
        let o = objects(&p, 1);
        let d = data(97);
        let rec = sources(&mut p, &o, &d, 600).remove(0);
        let call = SrcCall {
            epoch: 1, // decision made with an older map, before the call could be sent
            src: dl::PendingSource {
                user_pool: POOL,
                osd: 0,
                rec,
            },
            kind: SrcKind::Convert {
                tier_pool: TIER,
                incarnation: 77,
                link_id: 1,
                master_size: d.len() as u64,
            },
        };
        p.b.osds[1].call_start(
            crate::clientop::Origin::Pg(o[0].spg),
            987,
            crate::clientop::CallMsg::Src(call),
        );
        p.b.settle();
        // Keep the call queued until session establishment, then capture its actual wire fence.
        let (core, link) =
            p.b.osds
                .iter()
                .enumerate()
                .find_map(|(c, x)| {
                    x.pg.calls
                        .unready()
                        .into_iter()
                        .find(|(osd, _)| *osd == 0)
                        .map(|(_, l)| (c, l))
                })
                .unwrap();
        p.b.osds[core].client_link_ready(0, link);
        if delayed {
            // Change the source PG's acting set while the sent CONVERT is still in transit.
            let mut m = tier_map(&p, 12, 10, false);
            m.pg_temp.insert(o[0].spg.pgid, vec![0]);
            p.a.deliver(m);
            p.a.run_for(Duration::from_secs(30));
        }
        p.settle();
        assert_eq!(
            stored(&mut p, 0, &o[0]).0.is_some(),
            !delayed,
            "a send with no subsequent interval change links; a delayed send across an interval stays stale"
        );
    }
}
