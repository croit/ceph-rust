// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Clone-path tests of the serial writer over the fake provider: the parent
//! chain cache (RBDIO-2) and its invalidation edges.

use super::*;
use crate::image_api::ParentLayer;
use crate::rados_context::{HeadSource, HeaderWatch, LockPolicy, WriteLane, non_primary_fake};

/// Child and parent size: two 4 MiB objects, both inherited.
const SIZE: u64 = 8 << 20;

fn parent() -> ParentSpec {
    ParentSpec {
        pool: 7,
        namespace: b"ns".to_vec(),
        image_id: b"parent1".to_vec(),
        snapshot_id: 3,
    }
}

/// A writable clone of `parent()` with `SIZE` bytes inherited and the
/// served SnapContext `snapshots`, opened over the fake provider.
pub(super) fn clone_writer(snapshots: Vec<u64>) -> FlatImageWriter {
    non_primary_fake::reset(FEATURE_LAYERING);
    non_primary_fake::set_size(SIZE);
    non_primary_fake::set_parent(Some((parent(), SIZE)));
    non_primary_fake::set_snapshots(snapshots);
    let mut contexts = non_primary_fake::pair();
    let observed = contexts
        .observe_read_only_head_by_id_allocated(b"image1".to_vec())
        .expect("served head");
    let watch = HeaderWatch::for_test_healthy(&contexts, "rbd_header.image1", HeadSource::V2, 1);
    let lane = WriteLane::for_test(non_primary_fake::write_context, 1);
    let layout =
        ImageLayout::from_header_with_stripe(observed.head.header(), observed.head.stripe())
            .expect("layout");
    let writer = FlatImageWriter::for_test_head(contexts, watch, lane, observed, Arc::new(layout))
        .expect("writer");
    writer.managed_owner().set_policy(LockPolicy::Automatic);
    writer
}

/// Stand in for an observed parent chain: the fake provider serves no parent
/// image, so the cache is seeded with an empty chain whose identity the test
/// can follow.
pub(super) fn seed_parent_layers(writer: &mut FlatImageWriter) -> Arc<[ParentLayer]> {
    let layers: Arc<[ParentLayer]> = Arc::from(Vec::new());
    writer.parent_layers = Some(Arc::clone(&layers));
    layers
}

/// One local or peer change applied to the writer.
type Edge = fn(&mut FlatImageWriter);

/// RBDIO-2: copy-up, flatten and synchronous reads reuse one observed parent
/// chain per metadata epoch; a peer resize, snapshot create or flatten drops
/// it, so the next copy-up observes the parent again or no longer inherits.
#[test]
fn the_parent_chain_is_observed_once_per_metadata_epoch() {
    let mut writer = clone_writer(Vec::new());
    let layers = seed_parent_layers(&mut writer);
    for _ in 0..3 {
        let plan = writer.flatten_plan().expect("plan");
        assert!(Arc::ptr_eq(&plan.layers, &layers), "cached chain reused");
        assert_eq!(plan.object_count, 0, "overlap clamps to the empty chain");
    }
    let mut data = vec![0xa5u8; 4096];
    assert_eq!(writer.read(0, &mut data), Ok(4096));
    assert!(data.iter().all(|byte| *byte == 0));
    assert!(Arc::ptr_eq(
        writer.parent_layers.as_ref().expect("still cached"),
        &layers
    ));

    // Every edge that can change the relationship drops the chain.
    let edges: [(&str, Edge); 6] = [
        ("peer resize", |writer| {
            non_primary_fake::set_size(SIZE / 2);
            non_primary_fake::set_parent(Some((parent(), SIZE / 2)));
            writer.for_test_deliver_notification().unwrap();
        }),
        ("peer snapshot create", |writer| {
            non_primary_fake::set_snapshots(vec![9]);
            writer.for_test_deliver_notification().unwrap();
        }),
        ("cryptor install", |writer| {
            writer.set_cryptor(rustyrbd::luks::Cryptor::new(&[7; 32], 4096, 4096).unwrap());
        }),
        ("cryptor clear", FlatImageWriter::clear_cryptor),
        ("parent cryptors", |writer| {
            writer.set_parent_cryptors(Vec::new())
        }),
        ("lock release", |writer| {
            assert_eq!(writer.release_owner(), 0)
        }),
    ];
    for (edge, apply) in edges {
        seed_parent_layers(&mut writer);
        apply(&mut writer);
        assert!(writer.parent_layers.is_none(), "{edge} drops the chain");
    }

    // A peer flatten: no parent is left to copy up from or read through.
    seed_parent_layers(&mut writer);
    non_primary_fake::set_parent(None);
    writer.for_test_deliver_notification().unwrap();
    assert!(writer.parent_layers.is_none());
    assert!(!writer.has_parent());
    assert!(!writer.object_inherits(0));
    assert_eq!(writer.flatten_plan().err(), Some(-libc::EINVAL));
    non_primary_fake::reset(0);
}

#[test]
fn copyup_bypass_needs_the_whole_object_and_no_child_snapshot() {
    const OBJECT: u64 = 4 << 20;
    assert!(whole_object_bypass(0, OBJECT, OBJECT, true));
    // A child snapshot must keep the inherited prewrite bytes.
    assert!(!whole_object_bypass(0, OBJECT, OBJECT, false));
    // Partial objects keep inherited bytes outside the mutation.
    assert!(!whole_object_bypass(0, OBJECT - 1, OBJECT, true));
    assert!(!whole_object_bypass(1, OBJECT - 1, OBJECT, true));
    assert!(!whole_object_bypass(4096, OBJECT - 4096, OBJECT, true));
}

/// The data ops submitted since the last call: object name and op steps.
fn data_ops() -> Vec<(Vec<u8>, Vec<&'static str>)> {
    crate::rados_context::test_ops::take_data_ops()
}

/// RBDIO-3: a whole-object write, writesame or discard of an absent
/// inherited object skips copy-up exactly when the clone has no snapshots:
/// one plain op (a non-exclusive create masks the parent for a discard).
/// A child snapshot or a partial object keeps the asserted op, which finds
/// the object absent and copies up before the mutation.
#[test]
fn whole_object_mutations_skip_copyup_only_without_child_snapshots() {
    const OBJECT: usize = 4 << 20;
    let full = vec![0x5au8; OBJECT];
    let pattern = [0x11u8; 512];
    crate::rados_context::test_ops::set_absent_children(true);
    let mut name = Vec::new();
    let mut writer = clone_writer(Vec::new());
    writer.layout.write_object_name(0, &mut name);
    seed_parent_layers(&mut writer);
    let one = |steps: &[&'static str]| vec![(name.clone(), steps.to_vec())];
    let copied = |first: &'static str, then: &'static str| {
        vec![
            (name.clone(), vec!["assert_exists", then]),
            (name.clone(), vec![first, then]),
        ]
    };
    data_ops();

    // No child snapshot: no copy-up op, no parent read, one data op.
    assert_eq!(writer.write(0, &full), Ok(OBJECT));
    assert_eq!(data_ops(), one(&["write"]));
    assert_eq!(writer.writesame(0, OBJECT, &pattern), Ok(OBJECT));
    assert_eq!(data_ops(), one(&["writesame"]));
    assert_eq!(writer.sparse(0, OBJECT as u64, None), Ok(OBJECT as u64));
    assert_eq!(data_ops(), one(&["create", "truncate"]));
    // A partial object still preserves the inherited remainder.
    assert_eq!(writer.write(0, &full[..4096]), Ok(4096));
    assert_eq!(data_ops(), copied("copyup", "write"));

    // A child snapshot: the whole-object mutations copy up first.
    let mut writer = clone_writer(vec![4]);
    seed_parent_layers(&mut writer);
    data_ops();
    assert_eq!(writer.write(0, &full), Ok(OBJECT));
    assert_eq!(data_ops(), copied("copyup", "write"));
    assert_eq!(writer.writesame(0, OBJECT, &pattern), Ok(OBJECT));
    assert_eq!(data_ops(), copied("copyup", "writesame"));
    assert_eq!(writer.sparse(0, OBJECT as u64, None), Ok(OBJECT as u64));
    assert_eq!(data_ops(), copied("copyup", "truncate"));

    crate::rados_context::test_ops::set_absent_children(false);
    non_primary_fake::reset(0);
}

#[test]
fn copyup_snapshot_states_chain_exists_then_clean() {
    use ObjectState::{Exists, ExistsClean};
    let covering = [(1, 2), (2, 2), (3, 2)];
    assert_eq!(
        copyup_snapshot_states(covering.into_iter(), 1, true),
        [(1, Exists), (2, ExistsClean), (3, ExistsClean)]
    );
    // Without fast-diff every covering snapshot records EXISTS.
    assert_eq!(
        copyup_snapshot_states(covering.into_iter(), 1, false),
        [(1, Exists), (2, Exists), (3, Exists)]
    );
    // A snapshot too small for the object is skipped and breaks the chain.
    assert_eq!(
        copyup_snapshot_states([(1, 2), (2, 1), (3, 2), (4, 2)].into_iter(), 1, true),
        [(1, Exists), (3, Exists), (4, ExistsClean)]
    );
    assert!(copyup_snapshot_states([(1, 1)].into_iter(), 1, true).is_empty());
}

/// RBDIO-6: copy-up reads the snapshot sizes once per installed head, not
/// once per copied-up object; a peer snapshot create or remove drops them.
#[test]
fn copyup_snapshot_sizes_are_read_once_per_head() {
    let mut writer = clone_writer(vec![4]);
    let seeded: Arc<[(u64, u64)]> = Arc::from(vec![(4, SIZE)]);
    writer.snapshot_sizes = Some(Arc::clone(&seeded));
    let calls = non_primary_fake::class_calls().len();
    for _ in 0..3 {
        assert!(Arc::ptr_eq(&writer.snapshot_sizes().unwrap(), &seeded));
    }
    assert_eq!(
        non_primary_fake::class_calls().len(),
        calls,
        "no snapshot read"
    );

    non_primary_fake::set_snapshots(vec![5, 4]);
    writer.for_test_deliver_notification().unwrap();
    assert!(writer.snapshot_sizes.is_none());
    let calls = non_primary_fake::class_calls().len();
    // The fake serves no snapshot records: the rebuild reaches the provider.
    assert!(writer.snapshot_sizes().is_err());
    assert!(non_primary_fake::class_calls().len() > calls);
    non_primary_fake::reset(0);
}
