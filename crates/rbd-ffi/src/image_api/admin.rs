// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Typed remote execution against the image's real writer and activity fence.

use super::wire::enc;
use super::*;
use crate::rados_context::{AdminExecutor, AdminService, Execution, ManagedOwner};
use std::sync::Weak;

enum Operation {
    ImageRename {
        destination: Vec<u8>,
    },
    SnapshotCreate {
        name: Vec<u8>,
        namespace: rustyrbd::SnapshotNamespace,
        flags: u64,
    },
    SnapshotRemove {
        name: Vec<u8>,
        namespace: rustyrbd::SnapshotNamespace,
    },
    SnapshotRename {
        source_id: u64,
        destination: Vec<u8>,
    },
    SnapshotProtection {
        name: Vec<u8>,
        namespace: rustyrbd::SnapshotNamespace,
        protect: bool,
    },
    Flatten,
    Resize {
        size: u64,
        allow_shrink: bool,
    },
    Sparsify {
        sparse_size: u64,
    },
    Migrate,
    RebuildObjectMap,
    UpdateFeatures {
        features: u64,
        enabled: bool,
    },
    MetadataUpdate {
        key: Vec<u8>,
        value: Option<Vec<u8>>,
    },
}

struct OwnedMigrationContexts(crate::rados_context::RadosContextPair);
// SAFETY: this duplicate pair exclusively owns its ioctxs and is moved once to
// the serial owner operation. It is not shared or used after the worker ends.
unsafe impl Send for OwnedMigrationContexts {}

impl Operation {
    /// The format-1 admission row of a forwarded request. A legacy head never
    /// becomes an owner (no managed lock), so this only names the row the
    /// requester would have used.
    fn admission(&self) -> crate::rados_context::AdminOp {
        use crate::rados_context::AdminOp;
        match self {
            Operation::ImageRename { .. } => AdminOp::ImageRename,
            Operation::SnapshotCreate { .. } => AdminOp::SnapCreate,
            Operation::SnapshotRemove { .. } => AdminOp::SnapRemove,
            Operation::SnapshotRename { .. } => AdminOp::SnapRename,
            Operation::SnapshotProtection { protect, .. } => {
                if *protect {
                    AdminOp::SnapProtect
                } else {
                    AdminOp::SnapUnprotect
                }
            }
            Operation::Flatten => AdminOp::Flatten,
            Operation::Resize { .. } => AdminOp::Resize,
            Operation::Sparsify { .. } => AdminOp::Sparsify,
            Operation::Migrate => AdminOp::Migrate,
            Operation::RebuildObjectMap => AdminOp::RebuildObjectMap,
            Operation::UpdateFeatures { .. } => AdminOp::UpdateFeatures,
            Operation::MetadataUpdate { value, .. } => {
                if value.is_some() {
                    AdminOp::MetadataSet
                } else {
                    AdminOp::MetadataRemove
                }
            }
        }
    }
}

fn decode_operation(payload: &[u8]) -> Result<Operation, i32> {
    let rustyrbd::AdminNotify::Request { operation, .. } =
        rustyrbd::decode_admin_notify(payload).map_err(|_| -libc::EINVAL)?
    else {
        return Err(-libc::EINVAL);
    };
    match operation {
        rustyrbd::AdminOperation::SnapshotCreate {
            name,
            namespace,
            flags,
        } => Ok(Operation::SnapshotCreate {
            name: name.to_vec(),
            namespace: namespace.value().clone(),
            flags,
        }),
        rustyrbd::AdminOperation::SnapshotRemove { name, namespace } => {
            Ok(Operation::SnapshotRemove {
                name: name.to_vec(),
                namespace: namespace.value().clone(),
            })
        }
        rustyrbd::AdminOperation::SnapshotRename {
            source_id,
            destination,
            ..
        } => Ok(Operation::SnapshotRename {
            source_id,
            destination: destination.to_vec(),
        }),
        rustyrbd::AdminOperation::SnapshotProtect { name, namespace } => {
            Ok(Operation::SnapshotProtection {
                name: name.to_vec(),
                namespace: namespace.value().clone(),
                protect: true,
            })
        }
        rustyrbd::AdminOperation::SnapshotUnprotect { name, namespace } => {
            Ok(Operation::SnapshotProtection {
                name: name.to_vec(),
                namespace: namespace.value().clone(),
                protect: false,
            })
        }
        rustyrbd::AdminOperation::Flatten => Ok(Operation::Flatten),
        rustyrbd::AdminOperation::ImageRename { destination } => Ok(Operation::ImageRename {
            destination: destination.to_vec(),
        }),
        rustyrbd::AdminOperation::Resize { size, allow_shrink } => {
            Ok(Operation::Resize { size, allow_shrink })
        }
        rustyrbd::AdminOperation::Sparsify { sparse_size } => {
            Ok(Operation::Sparsify { sparse_size })
        }
        rustyrbd::AdminOperation::Migrate => Ok(Operation::Migrate),
        rustyrbd::AdminOperation::RebuildObjectMap => Ok(Operation::RebuildObjectMap),
        rustyrbd::AdminOperation::UpdateFeatures { features, enabled } => {
            Ok(Operation::UpdateFeatures { features, enabled })
        }
        rustyrbd::AdminOperation::MetadataUpdate { key, value } => Ok(Operation::MetadataUpdate {
            key: key.to_vec(),
            value: value.map(<[u8]>::to_vec),
        }),
    }
}

fn metadata_mutation(
    key: &[u8],
    value: Option<&[u8]>,
) -> Result<(&'static std::ffi::CStr, Vec<u8>), i32> {
    let mut input = Vec::new();
    match value {
        Some(value) => {
            input.extend_from_slice(&1u32.to_le_bytes());
            enc(key, &mut input)?;
            enc(value, &mut input)?;
            Ok((c"metadata_set", input))
        }
        None => {
            enc(key, &mut input)?;
            Ok((c"metadata_remove", input))
        }
    }
}

// Internal SnapshotCreateFlags, distinct from public rbd_snap_create2 flags.
const SNAPSHOT_SKIP_OBJECT_MAP: u64 = 1;
const SNAPSHOT_SKIP_QUIESCE: u64 = 2;
const SNAPSHOT_IGNORE_QUIESCE_ERROR: u64 = 4;

fn prepare_snapshot_create(
    writer: Arc<Mutex<crate::flat_writer::FlatImageWriter>>,
    activity: Arc<ImageActivity>,
    epoch: u64,
    publisher: OwnedUpdatePublisher,
    name: Vec<u8>,
    namespace: rustyrbd::SnapshotNamespace,
    flags: u64,
) -> Result<Execution, i32> {
    let pin = activity.reserve()?;
    Ok(Box::new(move |progress| {
        let _pin = pin;
        let sender = writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .prepare_forwarded_snapshot_create(
                &name,
                &namespace,
                epoch,
                flags & SNAPSHOT_SKIP_QUIESCE != 0,
            );
        let mut sender = match sender {
            Ok(sender) => sender,
            Err(status) => return status,
        };
        if let Some(sender) = &mut sender {
            let result = sender.quiesce(|attempt, total| progress.update(attempt, total));
            if result < 0 && flags & SNAPSHOT_IGNORE_QUIESCE_ERROR == 0 {
                return result;
            }
        }
        // Do not reserve a write sequence before application callbacks: their
        // flush/write completions must settle before snapshot suspension.
        let turn = match activity
            .reserve_write_submission(true)
            .and_then(|submission| submission.admit())
        {
            Ok(turn) => turn,
            Err(status) => return status,
        };
        turn.wait_turn();
        let committed = writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .commit_forwarded_snapshot_create(
                &name,
                &namespace,
                epoch,
                flags & SNAPSHOT_SKIP_OBJECT_MAP != 0,
            );
        drop(turn);
        drop(sender);
        committed.map_or_else(
            |status| status,
            |committed| committed.finish(|| publisher.publish()),
        )
    }))
}

struct Executor {
    writer: Weak<Mutex<crate::flat_writer::FlatImageWriter>>,
    activity: Weak<ImageActivity>,
    managed: Arc<ManagedOwner>,
    publishers: Mutex<OwnedUpdatePublisher>,
}
impl AdminExecutor for Executor {
    fn prepare(&self, payload: &[u8]) -> Result<Execution, i32> {
        let operation = decode_operation(payload)?;
        let writer = self.writer.upgrade().ok_or(-crate::ERESTART)?;
        writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .admin_admission(operation.admission())?;
        let activity = self.activity.upgrade().ok_or(-crate::ERESTART)?;
        let source = self.publishers.lock().unwrap_or_else(|p| p.into_inner());
        let publisher = OwnedUpdatePublisher {
            contexts: source
                .contexts
                .duplicate_metadata_pair()
                .map_err(context_errno)?,
            image_id: source.image_id.clone(),
            updates: source.updates.clone(),
        };
        if let Operation::SnapshotCreate {
            name,
            namespace,
            flags,
        } = operation
        {
            return prepare_snapshot_create(
                writer,
                activity,
                self.managed.epoch(),
                publisher,
                name,
                namespace,
                flags,
            );
        }
        let submission = activity
            .reserve_write_submission(matches!(operation, Operation::SnapshotRemove { .. }))?;
        let migration_contexts = if matches!(&operation, Operation::Migrate) {
            Some(OwnedMigrationContexts(
                publisher
                    .contexts
                    .duplicate_metadata_pair()
                    .map_err(context_errno)?,
            ))
        } else {
            None
        };
        let resize_contexts = if matches!(&operation, Operation::Resize { .. }) {
            Some(OwnedMigrationContexts(
                publisher
                    .contexts
                    .duplicate_metadata_pair()
                    .map_err(context_errno)?,
            ))
        } else {
            None
        };
        let migration_image_id = publisher.image_id.clone();
        let epoch = self.managed.epoch();
        let managed = Arc::clone(&self.managed);
        Ok(Box::new(move |progress| {
            let permit = match submission.admit() {
                Ok(permit) => permit,
                Err(status) => {
                    return if status == -libc::ESHUTDOWN {
                        -crate::ERESTART
                    } else {
                        status
                    };
                }
            };
            permit.wait_turn();
            {
                let mut writer = writer.lock().unwrap_or_else(|p| p.into_inner());
                if managed.epoch() != epoch || managed.admin_admission() != Ok(true) {
                    return -crate::ERESTART;
                }
                if let Err(status) = writer.check_admin_owner() {
                    return status;
                }
            }
            let refresh_config = matches!(
                &operation,
                Operation::MetadataUpdate { key, .. } if key.starts_with(b"conf_")
            );
            let committed = match operation {
                Operation::ImageRename { destination } => {
                    let mut writer = writer.lock().unwrap_or_else(|p| p.into_inner());
                    return writer.commit_forwarded_image_rename(&destination, epoch);
                }
                Operation::SnapshotCreate { .. } => {
                    unreachable!("snapshot create has pre-admission quiesce")
                }
                Operation::SnapshotRemove { name, namespace } => {
                    crate::FlatImageWriter::commit_remove_snapshot_named_in_namespace(
                        &writer, &name, &namespace, epoch,
                    )
                }
                Operation::SnapshotRename {
                    source_id,
                    destination,
                } => {
                    let mut writer = writer.lock().unwrap_or_else(|p| p.into_inner());
                    writer.commit_forwarded_rename_snapshot(source_id, &destination, epoch)
                }
                Operation::SnapshotProtection {
                    name,
                    namespace,
                    protect,
                } => {
                    let mut writer = writer.lock().unwrap_or_else(|p| p.into_inner());
                    writer.commit_forwarded_protect_snapshot(&name, &namespace, protect, epoch)
                }
                Operation::Flatten => crate::FlatImageWriter::commit_forwarded_flatten(
                    &writer,
                    epoch,
                    |offset, total| {
                        progress.update(offset, total);
                        0
                    },
                ),
                Operation::Resize { size, allow_shrink } => {
                    let Some(contexts) = resize_contexts.as_ref() else {
                        return -libc::EINVAL;
                    };
                    crate::FlatImageWriter::commit_retained_resize(
                        &writer,
                        size,
                        allow_shrink,
                        Some(epoch),
                        |writer, plan| {
                            crate::migration_api::prepare_native_import_resize_on_owner(
                                writer,
                                &contexts.0,
                                &migration_image_id,
                                plan,
                            )
                        },
                        |offset, total| {
                            progress.update(offset, total);
                            0
                        },
                    )
                }
                Operation::Sparsify { sparse_size } => {
                    crate::FlatImageWriter::commit_forwarded_sparsify(
                        &writer,
                        sparse_size,
                        epoch,
                        |offset, total| {
                            progress.update(offset, total);
                            0
                        },
                    )
                }
                Operation::Migrate => {
                    let Some(contexts) = migration_contexts else {
                        return -libc::EINVAL;
                    };
                    crate::migration_api::execute_native_import_on_owner(
                        &writer,
                        contexts.0,
                        &migration_image_id,
                        epoch,
                        |offset, total| {
                            progress.update(offset, total);
                            0
                        },
                    )
                }
                Operation::RebuildObjectMap => {
                    crate::image_api::rebuild_object_map::execute_forwarded_rebuild(
                        &writer,
                        epoch,
                        |offset, total| {
                            progress.update(offset, total);
                            0
                        },
                    )
                }
                Operation::UpdateFeatures { features, enabled } => {
                    crate::FlatImageWriter::commit_update_features(
                        &writer,
                        features,
                        enabled,
                        Some(epoch),
                    )
                }
                Operation::MetadataUpdate { key, value } => {
                    let (method, input) = match metadata_mutation(&key, value.as_deref()) {
                        Ok(mutation) => mutation,
                        Err(status) => return status,
                    };
                    let mut writer = writer.lock().unwrap_or_else(|p| p.into_inner());
                    writer.commit_forwarded_metadata_mutation(method, &input, epoch, refresh_config)
                }
            };
            // Publication is part of final operation completion, and must
            // never execute under the serial writer mutex.
            committed.map_or_else(
                |status| status,
                |committed| {
                    if refresh_config {
                        committed.finish_after_notify(
                            || publisher.publish(),
                            || {
                                writer
                                    .lock()
                                    .unwrap_or_else(|poison| poison.into_inner())
                                    .refresh_after_metadata_notify()
                            },
                        )
                    } else {
                        committed.finish(|| publisher.publish())
                    }
                },
            )
        }))
    }
}

pub(super) fn bind(handle: &ImageHandle) -> Result<(), i32> {
    let writer = handle.writer.as_ref().ok_or(-libc::EROFS)?;
    let (managed, registered) = {
        let writer = writer.lock().unwrap_or_else(|p| p.into_inner());
        (writer.managed_owner(), writer.admin_registered_check())
    };
    let executor = Arc::new(Executor {
        writer: Arc::downgrade(writer),
        activity: Arc::downgrade(&handle.activity),
        managed: Arc::clone(&managed),
        publishers: Mutex::new(handle.owned_update_publisher()?),
    });
    let transport = handle.owned_update_publisher()?;
    let progress = transport
        .contexts
        .admin_progress_transport(&transport.image_id)
        .map_err(context_errno)?;
    let transport = Mutex::new(transport);
    let name = head_object_name(&handle.observed.image_id)?;
    let requests = writer
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .admin_requests()?;
    managed.bind_admin_requests(Arc::clone(&requests));
    let service = AdminService::new(
        executor,
        Box::new(move |payload| {
            transport
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contexts
                .notify_metadata_object(&name, payload, 5_000)
        }),
        registered,
        progress,
    );
    writer
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .attach_admin(&service);
    *handle
        .activity
        .admin
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(service);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(key: &[u8], value: Option<&[u8]>) -> Vec<u8> {
        rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Request {
            id: rustyrbd::AsyncRequestId {
                client: rustyrbd::LockClientId {
                    instance: 7,
                    watch_cookie: 9,
                },
                sequence: 11,
            },
            operation: rustyrbd::AdminOperation::MetadataUpdate { key, value },
        })
        .unwrap()
    }

    #[test]
    fn object_map_rebuild_request_is_routed_to_the_owner_executor() {
        let frame = rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Request {
            id: rustyrbd::AsyncRequestId::default(),
            operation: rustyrbd::AdminOperation::RebuildObjectMap,
        })
        .unwrap();
        assert!(matches!(
            decode_operation(&frame),
            Ok(Operation::RebuildObjectMap)
        ));
    }

    #[test]
    fn image_rename_receiver_preserves_destination_for_all_supported_versions() {
        let payload = rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Request {
            id: rustyrbd::AsyncRequestId::default(),
            operation: rustyrbd::AdminOperation::ImageRename {
                destination: b"new-name",
            },
        })
        .unwrap();
        for version in [5, 6, 7] {
            let mut frame = payload.clone();
            if version < 7 {
                frame.truncate(frame.len() - 24);
                frame[0] = version;
                let length = u32::try_from(frame.len() - 6).unwrap();
                frame[2..6].copy_from_slice(&length.to_le_bytes());
            }
            assert!(
                matches!(decode_operation(&frame), Ok(Operation::ImageRename { destination }) if destination == b"new-name")
            );
        }
    }

    #[test]
    fn snapshot_create_receiver_retains_compatible_namespaces_and_flags() {
        for namespace in [
            rustyrbd::SnapshotNamespace::User,
            rustyrbd::SnapshotNamespace::Group {
                pool: 7,
                group_id: b"group".to_vec(),
                group_snapshot_id: b"snapshot".to_vec(),
            },
        ] {
            let encoded = rustyrbd::encode_snapshot_namespace(&namespace).unwrap();
            for version in [5u8, 6, 7] {
                let mut frame = rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Request {
                    id: rustyrbd::AsyncRequestId::default(),
                    operation: rustyrbd::AdminOperation::SnapshotCreate {
                        name: b"snapshot",
                        namespace: rustyrbd::AdminSnapshotNamespace::from_encoded(&encoded)
                            .unwrap(),
                        flags: 7,
                    },
                })
                .unwrap();
                if version < 7 {
                    frame.truncate(frame.len() - 32);
                    frame[0] = version;
                    let length = u32::try_from(frame.len() - 6).unwrap();
                    frame[2..6].copy_from_slice(&length.to_le_bytes());
                }
                let Operation::SnapshotCreate {
                    name,
                    namespace: actual,
                    flags,
                } = decode_operation(&frame).unwrap()
                else {
                    panic!("wrong receiver operation");
                };
                assert_eq!(name, b"snapshot");
                assert_eq!(actual, namespace);
                assert_eq!(flags, if version < 7 { 0 } else { 7 });
            }
        }
    }

    #[test]
    fn metadata_receiver_preserves_remove_empty_and_nonempty_values() {
        let cases = [
            (None, c"metadata_remove", vec![1, 0, 0, 0, b'k']),
            (
                Some(&b""[..]),
                c"metadata_set",
                vec![1, 0, 0, 0, 1, 0, 0, 0, b'k', 0, 0, 0, 0],
            ),
            (
                Some(&b"v"[..]),
                c"metadata_set",
                vec![1, 0, 0, 0, 1, 0, 0, 0, b'k', 1, 0, 0, 0, b'v'],
            ),
        ];
        for (value, expected_method, expected_input) in cases {
            let operation = decode_operation(&request(b"k", value)).unwrap();
            let Operation::MetadataUpdate { key, value } = operation else {
                panic!("metadata request decoded as another operation")
            };
            let (method, input) = metadata_mutation(&key, value.as_deref()).unwrap();
            assert_eq!(method, expected_method);
            assert_eq!(input, expected_input);
        }
    }

    #[test]
    fn metadata_receiver_does_not_replay_public_config_preflight() {
        // A public caller validates recognized conf_ overrides before it
        // invokes forwarding. The receiver owns only the accepted class
        // mutation and must preserve the original request without applying a
        // second caller-side policy check.
        let operation = decode_operation(&request(b"conf_unknown_option", Some(b"raw"))).unwrap();
        let Operation::MetadataUpdate { key, value } = operation else {
            panic!("metadata request decoded as another operation")
        };
        assert_eq!(key, b"conf_unknown_option");
        assert_eq!(value.as_deref(), Some(&b"raw"[..]));
    }

    #[test]
    fn snapshot_metadata_receiver_retains_stable_id_and_namespace_identity() {
        let value = rustyrbd::SnapshotNamespace::Group {
            pool: 17,
            group_id: b"group".to_vec(),
            group_snapshot_id: b"snapshot".to_vec(),
        };
        let encoded = rustyrbd::encode_snapshot_namespace(&value).unwrap();
        let namespace = || rustyrbd::AdminSnapshotNamespace::from_encoded(&encoded).unwrap();
        let frame = |operation| {
            rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Request {
                id: rustyrbd::AsyncRequestId::default(),
                operation,
            })
            .unwrap()
        };
        let rename = frame(rustyrbd::AdminOperation::SnapshotRename {
            source_id: u64::MAX - 2,
            destination: b"",
            namespace: namespace(),
        });
        assert!(
            matches!(decode_operation(&rename), Ok(Operation::SnapshotRename {
            source_id, destination,
        }) if source_id == u64::MAX - 2 && destination.is_empty())
        );
        for protect in [false, true] {
            let operation = if protect {
                rustyrbd::AdminOperation::SnapshotProtect {
                    name: b"same",
                    namespace: namespace(),
                }
            } else {
                rustyrbd::AdminOperation::SnapshotUnprotect {
                    name: b"same",
                    namespace: namespace(),
                }
            };
            let payload = frame(operation);
            let Operation::SnapshotProtection {
                name,
                namespace,
                protect: decoded,
            } = decode_operation(&payload).unwrap()
            else {
                panic!("wrong snapshot metadata operation");
            };
            assert_eq!(name, b"same");
            assert_eq!(namespace, value);
            assert_eq!(decoded, protect);
        }
    }

    #[test]
    fn resize_receiver_preserves_size_and_shrink_permission() {
        for size in [0, 1, u64::MAX] {
            for allow_shrink in [false, true] {
                let payload = rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Request {
                    id: rustyrbd::AsyncRequestId::default(),
                    operation: rustyrbd::AdminOperation::Resize { size, allow_shrink },
                })
                .unwrap();
                let Operation::Resize {
                    size: decoded_size,
                    allow_shrink: decoded_shrink,
                } = decode_operation(&payload).unwrap()
                else {
                    panic!("resize decoded as another operation")
                };
                assert_eq!((decoded_size, decoded_shrink), (size, allow_shrink));
            }
        }
    }

    #[test]
    fn update_features_receiver_preserves_mask_and_direction() {
        for (features, enabled) in [(4u64, true), (4, false), (0x408, true), (0x1234, false)] {
            let payload = rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Request {
                id: rustyrbd::AsyncRequestId::default(),
                operation: rustyrbd::AdminOperation::UpdateFeatures { features, enabled },
            })
            .unwrap();
            let Operation::UpdateFeatures {
                features: decoded_features,
                enabled: decoded_enabled,
            } = decode_operation(&payload).unwrap()
            else {
                panic!("update features decoded as another operation");
            };
            assert_eq!((decoded_features, decoded_enabled), (features, enabled));
        }
    }

    #[test]
    fn metadata_receiver_rejects_nonrequest_and_decodes_sparsify() {
        let completion = rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Complete {
            id: rustyrbd::AsyncRequestId::default(),
            result: 0,
        });
        assert_eq!(
            decode_operation(&completion.unwrap()).err(),
            Some(-libc::EINVAL)
        );

        let sparsify = rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Request {
            id: rustyrbd::AsyncRequestId::default(),
            operation: rustyrbd::AdminOperation::Sparsify { sparse_size: 4096 },
        });
        assert!(matches!(
            decode_operation(&sparsify.unwrap()),
            Ok(Operation::Sparsify { sparse_size: 4096 })
        ));
    }

    #[test]
    fn native_migration_request_decodes_as_a_typed_owner_operation() {
        let payload = rustyrbd::encode_admin_notify(&rustyrbd::AdminNotify::Request {
            id: rustyrbd::AsyncRequestId {
                client: rustyrbd::LockClientId {
                    instance: 7,
                    watch_cookie: 9,
                },
                sequence: 11,
            },
            operation: rustyrbd::AdminOperation::Migrate,
        })
        .unwrap();
        assert!(matches!(decode_operation(&payload), Ok(Operation::Migrate)));
    }
}
