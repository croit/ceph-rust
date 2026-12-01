// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Live public-librados consumer for the owned header-watch boundary.

use libloading::Library;
use outfmt::Format;
use rbd::FlatImageWriter;
use rbd::rados_context::{RadosContextPair, WatchedHeadError};
use rustyrbd::ImageLayout;
use serde_json::json;
use std::{
    env,
    ffi::{CString, OsStr, c_char, c_void},
    io::{self, Read, Write},
    ptr,
    time::{Duration, Instant},
};

type Create2 = unsafe extern "C" fn(*mut *mut c_void, *const c_char, *const c_char, u64) -> i32;
type ConfSet = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> i32;
type Connect = unsafe extern "C" fn(*mut c_void) -> i32;
type Shutdown = unsafe extern "C" fn(*mut c_void);
type IoCreate = unsafe extern "C" fn(*mut c_void, *const c_char, *mut *mut c_void) -> i32;
type IoDestroy = unsafe extern "C" fn(*mut c_void);

struct Provider {
    _library: Library,
    create: Create2,
    conf_set: ConfSet,
    connect: Connect,
    shutdown: Shutdown,
    io_create: IoCreate,
    io_destroy: IoDestroy,
}

impl Provider {
    unsafe fn load() -> Result<Self, String> {
        // A consumer that links librados has its symbols in the global scope
        // of the process. The example loads the library the same way.
        let library = unsafe {
            libloading::os::unix::Library::open(
                Some(OsStr::new("librados.so.2")),
                libloading::os::unix::RTLD_LAZY | libloading::os::unix::RTLD_GLOBAL,
            )
        }
        .map_err(|error| error.to_string())?;
        Ok(Self {
            create: unsafe {
                *library
                    .get(b"rados_create2\0")
                    .map_err(|error| error.to_string())?
            },
            conf_set: unsafe {
                *library
                    .get(b"rados_conf_set\0")
                    .map_err(|error| error.to_string())?
            },
            connect: unsafe {
                *library
                    .get(b"rados_connect\0")
                    .map_err(|error| error.to_string())?
            },
            shutdown: unsafe {
                *library
                    .get(b"rados_shutdown\0")
                    .map_err(|error| error.to_string())?
            },
            io_create: unsafe {
                *library
                    .get(b"rados_ioctx_create\0")
                    .map_err(|error| error.to_string())?
            },
            io_destroy: unsafe {
                *library
                    .get(b"rados_ioctx_destroy\0")
                    .map_err(|error| error.to_string())?
            },
            _library: library.into(),
        })
    }
}

/// Print one result document in the requested format.
fn print_result(format: Format, result: &serde_json::Value) {
    if format == Format::Plain {
        for (key, value) in result.as_object().into_iter().flatten() {
            println!("{key}={value}");
        }
        return;
    }
    println!("{}", format.doc(result));
}

fn checked(label: &str, status: i32) -> Result<(), String> {
    if status == 0 {
        Ok(())
    } else {
        Err(format!("{label}: {status}"))
    }
}

fn phase(name: &str) -> Result<(), String> {
    println!("phase={name}");
    io::stdout().flush().map_err(|error| error.to_string())?;
    let mut byte = [0u8; 1];
    io::stdin()
        .read_exact(&mut byte)
        .map_err(|error| error.to_string())?;
    if byte[0] != b'\n' {
        return Err(format!("phase {name}: expected newline"));
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let (format, rest) = outfmt::extract(&env::args().skip(1).collect::<Vec<_>>(), false)?;
    let mut args = rest.into_iter();
    let mut take = |flag: &str| -> Result<CString, String> {
        if args.next().as_deref() != Some(flag) {
            return Err(format!("expected {flag}"));
        }
        CString::new(args.next().ok_or_else(|| format!("missing {flag}"))?)
            .map_err(|_| format!("NUL in {flag}"))
    };
    let mon = take("--mon")?;
    let fsid = take("--fsid")?;
    let pool = take("--pool")?;
    let keyring = take("--keyring")?;
    let id = take("--id")?;
    if args.next().is_some() {
        return Err("unexpected argument".into());
    }
    let provider = unsafe { Provider::load()? };
    let mut cluster = ptr::null_mut();
    checked("rados_create2", unsafe {
        (provider.create)(
            &mut cluster,
            c"ceph".as_ptr(),
            c"client.rcprobe".as_ptr(),
            0,
        )
    })?;
    if cluster.is_null() {
        return Err("null cluster".into());
    }
    let outcome = (|| {
        for (key, value) in [
            (c"mon_host", &mon),
            (c"fsid", &fsid),
            (c"keyring", &keyring),
        ] {
            checked("rados_conf_set", unsafe {
                (provider.conf_set)(cluster, key.as_ptr(), value.as_ptr())
            })?;
        }
        checked("rados_connect", unsafe { (provider.connect)(cluster) })?;
        let mut ioctx = ptr::null_mut();
        checked("rados_ioctx_create", unsafe {
            (provider.io_create)(cluster, pool.as_ptr(), &mut ioctx)
        })?;
        if ioctx.is_null() {
            return Err("null ioctx".into());
        }
        let result = (|| {
            let mut pair = unsafe { RadosContextPair::duplicate_from(ioctx) }
                .map_err(|error| error.to_string())?;
            let watch = pair
                .watch_header(id.as_bytes())
                .map_err(|error| error.to_string())?;
            if watch.check() < 0 {
                return Err("watch check failed after registration".into());
            }
            let pending_write = watch.admit_write(0).map_err(|error| error.to_string())?;
            phase("watch_open")?;
            let notification_deadline = Instant::now() + Duration::from_secs(20);
            while watch.generation() == 0 {
                if Instant::now() >= notification_deadline {
                    eprintln!(
                        "WARNING TIMEOUT watch notification exceeded 20s (write permit held)"
                    );
                    return Err("notification did not arrive with write permit held".into());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            phase("notify_deferred")?;
            drop(pending_write);
            let arbitrary_generation = watch.generation();
            let before = watch
                .observe_head(&mut pair)
                .map_err(|error| error.to_string())?;
            let before_snapshots = before.observed.head.snap_context().ids.len();
            phase("arbitrary_notified")?;
            let generation = watch.generation();
            if !matches!(
                watch.validate_generation(before.generation()),
                Err(WatchedHeadError::Stale)
            ) {
                return Err("snapshot notification did not invalidate prior head".into());
            }
            let after = watch
                .observe_head(&mut pair)
                .map_err(|error| error.to_string())?;
            let after_snapshots = after.observed.head.snap_context().ids.len();
            if after_snapshots != before_snapshots + 1 {
                return Err(format!(
                    "snapshot count: before={before_snapshots} after={after_snapshots}"
                ));
            }
            watch
                .validate_generation(after.generation())
                .map_err(|error| error.to_string())?;
            if after.observed.head.parent().is_some() || after.observed.head.flags() != 0 {
                return Err("raw write fixture is not an unmodified layering head".into());
            }
            let layout = ImageLayout::from_header_with_stripe(
                after.observed.head.header(),
                after.observed.head.stripe(),
            )
            .map_err(|error| error.to_string())?;
            let data = b"rustyrbd-watched-head-write";
            let extent = layout
                .first_extent(0, data.len() as u64)
                .ok_or("missing first data extent")?;
            if extent.length != data.len() as u64 || extent.object_offset != 0 {
                return Err("raw write fixture crosses an object extent".into());
            }
            let mut object = Vec::new();
            layout.write_object_name(extent.object_number, &mut object);
            let object = CString::new(object).map_err(|error| error.to_string())?;
            pair.bind_data_pool_for_header(after.observed.head.header())
                .map_err(|error| error.to_string())?;
            let mut lane = pair
                .new_write_lane(&watch)
                .map_err(|error| error.to_string())?;
            {
                let _permit = watch
                    .admit_write(after.generation())
                    .map_err(|error| error.to_string())?;
                checked(
                    "raw watched write",
                    lane.write_object(
                        &_permit,
                        &object,
                        after.observed.head.snap_context(),
                        &[data.as_slice()],
                        extent.object_offset,
                    ),
                )?;
            }
            let snapshot_id = *after
                .observed
                .head
                .snap_context()
                .ids
                .first()
                .ok_or("snapshot missing from refreshed context")?;
            pair.select_data_snapshot(snapshot_id);
            let mut readback = vec![0u8; data.len()];
            let snapshot_read = unsafe {
                pair.read_data_object(
                    object.as_ptr(),
                    readback.as_mut_ptr().cast(),
                    readback.len(),
                    0,
                )
            };
            if snapshot_read != -libc::ENOENT {
                return Err(format!(
                    "snapshot raw read expected ENOENT, got {snapshot_read}"
                ));
            }
            pair.select_data_snapshot(0);
            let head_read = unsafe {
                pair.read_data_object(
                    object.as_ptr(),
                    readback.as_mut_ptr().cast(),
                    readback.len(),
                    0,
                )
            };
            if head_read != data.len() as i32 || readback.as_slice() != data {
                return Err(format!("head raw read mismatch: {head_read}"));
            }
            phase("first_write_done")?;
            let second_generation = watch.generation();
            if !matches!(
                watch.validate_generation(after.generation()),
                Err(WatchedHeadError::Stale)
            ) {
                return Err("second snapshot did not invalidate prior head".into());
            }
            let newer = watch
                .observe_head(&mut pair)
                .map_err(|error| error.to_string())?;
            let final_snapshots = newer.observed.head.snap_context().ids.len();
            if final_snapshots != after_snapshots + 1
                || newer.observed.head.snap_context().ids.get(1) != Some(&snapshot_id)
            {
                return Err("second snapshot context did not retain the first snapshot".into());
            }
            let second_data = b"rustyrbd-watched-head-next!";
            if second_data.len() != data.len() {
                return Err("raw write fixture lengths differ".into());
            }
            {
                let _permit = watch
                    .admit_write(newer.generation())
                    .map_err(|error| error.to_string())?;
                checked(
                    "second raw watched write",
                    lane.write_object(
                        &_permit,
                        &object,
                        newer.observed.head.snap_context(),
                        &[second_data.as_slice()],
                        extent.object_offset,
                    ),
                )?;
            }
            pair.select_data_snapshot(snapshot_id);
            let first_snapshot_read = unsafe {
                pair.read_data_object(
                    object.as_ptr(),
                    readback.as_mut_ptr().cast(),
                    readback.len(),
                    0,
                )
            };
            if first_snapshot_read != -libc::ENOENT {
                return Err(format!(
                    "first snapshot raw read expected ENOENT, got {first_snapshot_read}"
                ));
            }
            pair.select_data_snapshot(newer.observed.head.snap_context().ids[0]);
            let second_snapshot_read = unsafe {
                pair.read_data_object(
                    object.as_ptr(),
                    readback.as_mut_ptr().cast(),
                    readback.len(),
                    0,
                )
            };
            if second_snapshot_read != data.len() as i32 || readback.as_slice() != data {
                return Err(format!(
                    "second snapshot raw read mismatch: {second_snapshot_read}"
                ));
            }
            pair.select_data_snapshot(0);
            let final_head_read = unsafe {
                pair.read_data_object(
                    object.as_ptr(),
                    readback.as_mut_ptr().cast(),
                    readback.len(),
                    0,
                )
            };
            if final_head_read != second_data.len() as i32 || readback.as_slice() != second_data {
                return Err(format!("final head raw read mismatch: {final_head_read}"));
            }
            let loss_status = watch.loss_status();
            if watch.check() < 0 {
                return Err("watch check failed after notifications".into());
            }
            checked("watch close", watch.close())?;
            let writer_contexts = unsafe { RadosContextPair::duplicate_from(ioctx) }
                .map_err(|error| error.to_string())?;
            let mut writer = FlatImageWriter::open_by_id(writer_contexts, id.as_bytes())
                .map_err(|status| format!("flat writer open: {status}"))?;
            phase("flat_writer_open")?;
            let refreshed = pair
                .observe_read_only_head_by_id_allocated(id.as_bytes().to_vec())
                .map_err(|error| error.to_string())?;
            let third_snapshot = *refreshed
                .head
                .snap_context()
                .ids
                .first()
                .ok_or("third snapshot missing")?;
            if refreshed.head.snap_context().ids.len() != final_snapshots + 1 {
                return Err("third snapshot did not change head SnapContext".into());
            }
            let boundary = layout.object_size() - 8;
            let crossing = b"object-aobject-b";
            let written = writer
                .write(boundary, crossing)
                .map_err(|status| format!("flat writer crossing write: {status}"))?;
            if written != crossing.len() {
                return Err(format!("crossing write length: {written}"));
            }
            let (current_head, current_layout) = writer
                .current()
                .map_err(|status| format!("flat writer current: {status}"))?;
            if current_head.snap_context().ids.len() != final_snapshots + 1
                || current_layout.image_size() != 8 * 1024 * 1024
            {
                return Err("flat writer did not retain refreshed head".into());
            }
            let mut crossing_read = [0u8; 16];
            let read = writer
                .read(boundary, &mut crossing_read)
                .map_err(|status| format!("flat writer crossing read: {status}"))?;
            if read != crossing.len() || crossing_read.as_slice() != crossing {
                return Err(format!("flat writer crossing read mismatch: {read}"));
            }
            let mut tail = [0u8; 8];
            let read_tail = unsafe {
                pair.read_data_object(
                    object.as_ptr(),
                    tail.as_mut_ptr().cast(),
                    tail.len(),
                    boundary,
                )
            };
            if read_tail != 8 || &tail != b"object-a" {
                return Err(format!("first object tail mismatch: {read_tail}"));
            }
            let mut next_name = Vec::new();
            layout.write_object_name(1, &mut next_name);
            let next_object = CString::new(next_name).map_err(|error| error.to_string())?;
            let mut next = [0u8; 8];
            let read_next = unsafe {
                pair.read_data_object(
                    next_object.as_ptr(),
                    next.as_mut_ptr().cast(),
                    next.len(),
                    0,
                )
            };
            if read_next != 8 || &next != b"object-b" {
                return Err(format!("second object head mismatch: {read_next}"));
            }
            pair.select_data_snapshot(third_snapshot);
            let old_next = unsafe {
                pair.read_data_object(
                    next_object.as_ptr(),
                    next.as_mut_ptr().cast(),
                    next.len(),
                    0,
                )
            };
            if old_next != -libc::ENOENT {
                return Err(format!("new snapshot second object changed: {old_next}"));
            }
            checked("flat writer close", writer.close())?;
            phase("watch_closed")?;
            let result = json!({
                "status": "pass",
                "flat_writer": "pass",
                "arbitrary_generation": arbitrary_generation,
                "generation": generation,
                "second_generation": second_generation,
                "before_snapshots": before_snapshots,
                "after_snapshots": after_snapshots,
                "final_snapshots": final_snapshots,
                "loss_status": loss_status,
            });
            print_result(format, &result);
            Ok(())
        })();
        unsafe { (provider.io_destroy)(ioctx) };
        result
    })();
    unsafe { (provider.shutdown)(cluster) };
    outcome
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("watch-owner-gate: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
