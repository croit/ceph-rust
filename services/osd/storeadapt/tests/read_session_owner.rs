// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
#![cfg(feature = "test-knobs")]
use denc::types::{CollT, Ghobject, Hobject, PgT, ShardId, SnapId, SpgT};
use opexec::ObjView;
use store::dev::{SimClock, SimConfig, SimDisk};
use store::layout::{MkfsParams, mkfs};
use store::obj::OTxn;
use store::obj::{Store, StoreCfg};
use store::{Mounting, rng::Rng};
use storeadapt::StoreAdapter;

#[test]
fn dropping_the_last_request_owner_releases_external_values_before_the_next_store_access() {
    let disk = SimDisk::new(SimConfig::new(64 << 20));
    mkfs(
        &mut disk.queue(),
        &mut SimClock::default(),
        &MkfsParams {
            shards: 1,
            wal_blocks: 256,
            align_blocks: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let (st, _) = Store::mount(|| disk.queue(), SimClock::default(), StoreCfg::default()).unwrap();
    let ad = StoreAdapter::new(st);
    let pg = SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId::NO_SHARD,
    };
    let h = Hobject::new(b"session-owner", SnapId::NOSNAP, 0, 1, b"");
    let object = Ghobject::new(h.clone(), Ghobject::NO_GEN, ShardId::NO_SHARD);
    let mut rng = Rng::new(775);
    let value: Vec<u8> = (0..1024)
        .flat_map(|_| rng.next_u64().to_le_bytes())
        .collect();
    ad.with_store(|st| {
        let mut tx = OTxn::new();
        tx.mkcoll(CollT::Pg(pg));
        tx.setattr(CollT::Pg(pg), &object, b"snapset", &value);
        let mounting = Mounting::for_tests();
        st.commit(&mounting, &tx).unwrap();
        st.checkpoint(&mounting).unwrap();
        let _ = st.drop_caches();
    });
    let key = (73, 1);
    let owner = ad.ov_read_session_owner(key).unwrap();
    ad.ov_nb_begin();
    loop {
        ad.ov_read_session(Some(key), true);
        let result = ad.ov_getattr(pg, &h, b"snapset");
        let blocked = ad.ov_take_blocked();
        ad.ov_read_session(None, true);
        if !blocked {
            assert_eq!(result.unwrap(), Some(value.clone()));
            break;
        }
        ad.with_store(|st| {
            st.poll(&mut Vec::new()).unwrap();
            st.idle();
        });
    }
    ad.ov_nb_end();
    assert!(ad.with_store(|st| st.client_session_keys().contains(&key)));
    let running = owner.clone();
    drop(owner);
    assert!(ad.with_store(|st| st.client_session_keys().contains(&key)));
    drop(running);
    assert!(ad.with_store(|st| st.client_session_keys().is_empty()));
}
