// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
use super::*;

#[test]
fn dedup_full_try_answers_and_plain_full_still_drops() {
    use opwire::flag;
    for quota in [false, true] {
        for flags in [0, flag::FULL_TRY, flag::FULL_FORCE] {
            let mut pg = tier();
            let mut eng = engine(&pg);
            let d = data(91);
            let mut op = dedup_op(&d, vec![src(0, 1), src(1, 2)]);
            op.flags |= flags;
            let mut outs = send(&mut pg, &mut eng, 1, 1, op, None);
            let probes = calls(&mut outs);
            assert_eq!(probes.len(), 2);
            // The tier fills while PROBE is outstanding, before master growth is admitted.
            pg.full = (true, quota);
            answer(&mut pg, &mut eng, probes[0].0, ok(d.len() as u64, Some(&d)));
            let mut outs = answer(&mut pg, &mut eng, probes[1].0, ok(d.len() as u64, None));
            if flags == flag::FULL_FORCE {
                let converts = calls(&mut outs);
                assert_eq!(converts.len(), 2);
                answer(&mut pg, &mut eng, converts[0].0, ok(0, None));
                let mut outs = answer(&mut pg, &mut eng, converts[1].0, ok(0, None));
                assert_eq!(reply_of(&mut outs, 1, 1).unwrap().result, 0);
            } else if flags == flag::FULL_TRY {
                assert_eq!(
                    reply_of(&mut outs, 1, 1)
                        .expect("FULL_TRY must answer")
                        .result,
                    if quota {
                        -errno::EDQUOT
                    } else {
                        -errno::ENOSPC
                    }
                );
                assert!(calls(&mut outs).is_empty());
                assert!(master(&pg, &name(&d)).is_none());
            } else {
                assert!(reply_of(&mut outs, 1, 1).is_none());
                assert!(eng.take_dropped().iter().any(|r| r.conn == 1));
            }
        }
    }
}
