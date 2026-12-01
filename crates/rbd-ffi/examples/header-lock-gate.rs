// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Live Ceph-compatible header lock acquired through the native RBD owner.

use libloading::Library;
use outfmt::Format;
use rbd::rados_context::{HeaderLockLease, MapHeaderLeases, RadosContextPair};
use rustyrbd::{LoadedObjectMap, ObjectMapLockWire, ObjectState};
use serde_json::json;
use std::{
    env,
    ffi::{CString, OsStr, c_char, c_void},
    io::{self, Read, Write},
    ptr,
};

type Create = unsafe extern "C" fn(*mut *mut c_void, *const c_char, *const c_char, u64) -> i32;
type Set = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> i32;
type Connect = unsafe extern "C" fn(*mut c_void) -> i32;
type Shutdown = unsafe extern "C" fn(*mut c_void);
type IoCreate = unsafe extern "C" fn(*mut c_void, *const c_char, *mut *mut c_void) -> i32;
type IoDestroy = unsafe extern "C" fn(*mut c_void);

struct Provider {
    _library: Library,
    create: Create,
    set: Set,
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
            create: unsafe { *library.get(b"rados_create2\0").map_err(|e| e.to_string())? },
            set: unsafe {
                *library
                    .get(b"rados_conf_set\0")
                    .map_err(|e| e.to_string())?
            },
            connect: unsafe { *library.get(b"rados_connect\0").map_err(|e| e.to_string())? },
            shutdown: unsafe {
                *library
                    .get(b"rados_shutdown\0")
                    .map_err(|e| e.to_string())?
            },
            io_create: unsafe {
                *library
                    .get(b"rados_ioctx_create\0")
                    .map_err(|e| e.to_string())?
            },
            io_destroy: unsafe {
                *library
                    .get(b"rados_ioctx_destroy\0")
                    .map_err(|e| e.to_string())?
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
    let mut input = [0u8; 1];
    io::stdin()
        .read_exact(&mut input)
        .map_err(|error| error.to_string())?;
    if input[0] != b'\n' {
        return Err(format!("phase {name}: expected newline"));
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let (format, rest) = outfmt::extract(&env::args().skip(1).collect::<Vec<_>>(), false)?;
    let mut args = rest.into_iter();
    let mut take = |key: &str| -> Result<CString, String> {
        if args.next().as_deref() != Some(key) {
            return Err(format!("expected {key}"));
        }
        CString::new(args.next().ok_or_else(|| format!("missing {key}"))?)
            .map_err(|e| e.to_string())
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
    let result = (|| {
        for (key, value) in [
            (c"mon_host", &mon),
            (c"fsid", &fsid),
            (c"keyring", &keyring),
        ] {
            checked("rados_conf_set", unsafe {
                (provider.set)(cluster, key.as_ptr(), value.as_ptr())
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
            let pair = unsafe { RadosContextPair::duplicate_from(ioctx) }
                .map_err(|error| error.to_string())?;
            let map_reply = pair
                .read_object_map(id.as_bytes())
                .map_err(|error| error.to_string())?;
            let map = LoadedObjectMap::decode(&map_reply)
                .map_err(|error| format!("object map decode: {error:?}"))?;
            if map.object_count() != 1 || map.state(0) != Some(ObjectState::Nonexistent) {
                return Err(format!("unexpected initial object map: {map:?}"));
            }
            let watch = pair
                .watch_header(id.as_bytes())
                .map_err(|error| error.to_string())?;
            let mut leases = MapHeaderLeases::acquire(&pair, &watch, id.as_bytes())
                .map_err(|status| format!("owner locks acquire: {status}"))?;
            checked("header lock assert", leases.check_header())?;
            checked(
                "object-map lock assert",
                leases.map_operation(|map, _| map.check()),
            )?;
            checked(
                "object-map resize under lock",
                leases.map_operation(|map, header| {
                    map.resize(&watch, header, 1, ObjectState::Nonexistent)
                }),
            )?;
            checked(
                "object-map update to pending",
                leases.map_operation(|map, header| {
                    map.update(&watch, header, 0..1, ObjectState::Pending, None)
                }),
            )?;
            let updated = LoadedObjectMap::decode(
                &pair
                    .read_object_map(id.as_bytes())
                    .map_err(|error| error.to_string())?,
            )
            .map_err(|error| format!("updated object map decode: {error:?}"))?;
            if updated.state(0) != Some(ObjectState::Pending) {
                return Err(format!("map update not visible: {updated:?}"));
            }
            checked(
                "object-map update to nonexistent",
                leases.map_operation(|map, header| {
                    map.update(
                        &watch,
                        header,
                        0..1,
                        ObjectState::Nonexistent,
                        Some(ObjectState::Pending),
                    )
                }),
            )?;
            let competing_watch = pair
                .watch_header(id.as_bytes())
                .map_err(|error| error.to_string())?;
            let contested = HeaderLockLease::acquire(&pair, &competing_watch, id.as_bytes());
            if !matches!(contested, Err(status) if status == -libc::EBUSY) {
                return Err(format!(
                    "competing header lock: expected EBUSY, got {contested:?}"
                ));
            }
            phase("lock_held")?;
            checked("header lock assert after inspection", leases.check_header())?;
            checked(
                "object-map lock assert after inspection",
                leases.map_operation(|map, _| map.check()),
            )?;
            checked("object-map lock release", leases.release_map())?;
            let mut shrink = 0u64.to_le_bytes().to_vec();
            shrink.push(ObjectState::Nonexistent as u8);
            let mut pair = pair;
            let fenced = pair.write_object_map_asserted(
                id.as_bytes(),
                &ObjectMapLockWire.assert_owned(),
                c"object_map_resize",
                &shrink,
            );
            if fenced != -libc::EBUSY {
                return Err(format!(
                    "unowned map mutation: expected EBUSY, got {fenced}"
                ));
            }
            let final_map = LoadedObjectMap::decode(
                &pair
                    .read_object_map(id.as_bytes())
                    .map_err(|error| error.to_string())?,
            )
            .map_err(|error| format!("final object map decode: {error:?}"))?;
            if final_map.object_count() != 1 || final_map.state(0) != Some(ObjectState::Nonexistent)
            {
                return Err(format!("fenced map mutation changed map: {final_map:?}"));
            }
            checked("header lock release", leases.release())?;
            let mut successor = HeaderLockLease::acquire(&pair, &competing_watch, id.as_bytes())
                .map_err(|status| format!("successor header lock acquire: {status}"))?;
            checked("successor header lock assert", successor.check())?;
            checked("successor header lock release", successor.release())?;
            phase("lock_released")?;
            checked("competing header watch close", competing_watch.close())?;
            checked("header watch close", watch.close())?;
            let result = json!({
                "status": "pass",
                "lock": "pass",
                "contention": "pass",
                "successor": "pass",
                "object_map_load": "pass",
                "object_map_lock": "pass",
                "object_map_fence": "pass",
            });
            print_result(format, &result);
            Ok(())
        })();
        unsafe { (provider.io_destroy)(ioctx) };
        result
    })();
    unsafe { (provider.shutdown)(cluster) };
    result
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
