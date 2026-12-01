// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Experimental client-side LUKS encryption entry points for Ceph 21.2.0.
//!
//! `rbd_encryption_format` builds a LUKS1/LUKS2 header, stores it in the
//! reserved raw `[0, data_offset)` region, and installs the AES-XTS cryptor on
//! the writable head. `rbd_encryption_load` / `rbd_encryption_load2` read the
//! header back and install the cryptor on the selected immutable view or
//! writable head. `rbd_encryption_load2` loads each image layer in child-first
//! order before publishing the validated cryptor chain.
//! Parent traversal follows the opened view: an ordinary clone parent is
//! visited only when that selected revision has positive overlap. Selecting a
//! zero-overlap revision therefore ends the loadable chain, even if stored
//! metadata still names a parent; an extra spec is rejected as surplus.

use super::ImageHandle;
use rustyrbd::luks::{self as luks, Cryptor};
use std::ffi::{CString, c_char, c_int, c_void};

/// Pinned C `rbd_encryption_format_t` values.
const FORMAT_LUKS1_C: c_int = 0;
const FORMAT_LUKS2_C: c_int = 1;
const FORMAT_LUKS_C: c_int = 2;

/// Pinned C `rbd_encryption_algorithm_t` values.
const ALG_AES128_C: c_int = 0;
const ALG_AES256_C: c_int = 1;

/// Packed sizes of the pinned C options structs (LP64).
const LUKS12_OPTS_SIZE: usize = 24;
const LUKS_OPTS_SIZE: usize = 16;

/// Header bytes read for parsing: covers both binary headers plus the JSON
/// data area (LUKS2) and the keyslot area (LUKS1).
const HEADER_READ_LEN: usize = 288 * 1024;
const FEATURE_JOURNALING: u64 = 1 << 6;

/// Whether an encryption format/load must be refused because JOURNALING is
/// enabled on the image or an ancestor (spec "Encryption interaction").
fn journaling_refuses_crypto(features: u64, parent_features: impl Iterator<Item = u64>) -> bool {
    features & FEATURE_JOURNALING != 0
        || parent_features
            .into_iter()
            .any(|features| features & FEATURE_JOURNALING != 0)
}

/// Whether the image is a codec-source import destination (`raw`, `qcow`,
/// `http`, `s3`, `nbd`): its import view has no source image. Encryption format
/// and load refuse it with `-EINVAL` (deviation, spec
/// migration-source-raw-qcow-file "Encrypted destination of a codec-source
/// import"): a format would overwrite imported data with a header nothing can
/// load, and a load has no header to read.
fn codec_import_destination(image: &ImageHandle) -> bool {
    image
        .native_import_view
        .as_deref()
        .is_some_and(|view| view.source_handle().is_none())
}

/// Pinned `rbd_encryption_luks{1,2}_format_options_t`.
#[repr(C)]
#[derive(Debug)]
pub struct Luks12FormatOptions {
    pub alg: c_int,
    pub passphrase: *const c_char,
    pub passphrase_size: usize,
}

/// Pinned `rbd_encryption_luks_format_options_t` (auto format).
#[repr(C)]
#[derive(Debug)]
pub struct LuksFormatOptions {
    pub passphrase: *const c_char,
    pub passphrase_size: usize,
}

/// Pinned `rbd_encryption_spec_t`.
#[repr(C)]
#[derive(Debug)]
pub struct EncryptionSpec {
    pub format: c_int,
    pub opts: *const c_void,
    pub opts_size: usize,
}

/// Borrow a passphrase byte string; `None` for a null pointer with positive
/// length.
fn passphrase_bytes<'a>(passphrase: *const c_char, size: usize) -> Option<&'a [u8]> {
    if size == 0 {
        return Some(&[]);
    }
    if passphrase.is_null() {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(passphrase.cast::<u8>(), size) })
}

/// Map a pinned C algorithm id to the native LUKS algorithm id.
fn native_alg(alg: c_int) -> Option<u8> {
    match alg {
        ALG_AES128_C => Some(luks::ALG_AES128),
        ALG_AES256_C => Some(luks::ALG_AES256),
        _ => None,
    }
}

pub(crate) fn publish_read_only_cryptor(
    slot: &arc_swap::ArcSwapOption<Cryptor>,
    cryptor: Cryptor,
) -> Result<(), c_int> {
    let previous = slot.compare_and_swap(
        &None::<std::sync::Arc<Cryptor>>,
        Some(std::sync::Arc::new(cryptor)),
    );
    if previous.is_none() {
        Ok(())
    } else {
        Err(-libc::EEXIST)
    }
}

#[cfg(feature = "experimental-write")]
fn publish_cryptor_with_writer<T>(
    slot: &arc_swap::ArcSwapOption<Cryptor>,
    cryptor: Cryptor,
    mut writer: Option<std::sync::MutexGuard<'_, T>>,
    already_loaded: impl FnOnce(&T) -> bool,
    install: impl FnOnce(&mut T, Cryptor),
) -> Result<(), c_int> {
    if writer.as_ref().is_some_and(|writer| already_loaded(writer)) {
        return Err(-libc::EEXIST);
    }
    publish_read_only_cryptor(slot, cryptor.clone())?;
    if let Some(writer) = writer.as_mut() {
        install(writer, cryptor);
    }
    Ok(())
}

/// An internal flush fences only already accepted work and keeps the handle
/// alive until the entire load operation, including publication, returns.
struct InternalLoadPin {
    _pin: super::ReadPermit,
    activity: std::sync::Arc<super::ImageActivity>,
    read_fence: u64,
    write_fence: u64,
}

impl InternalLoadPin {
    fn reserve(activity: &std::sync::Arc<super::ImageActivity>) -> Result<Self, c_int> {
        let (pin, read_fence, write_fence) = activity.reserve_internal_flush()?;
        Ok(Self {
            _pin: pin,
            activity: std::sync::Arc::clone(activity),
            read_fence,
            write_fence,
        })
    }

    fn flush_prefix(&self) {
        self.activity
            .wait_internal_flush(self.read_fence, self.write_fence);
    }
}

fn load_head_size(writer_head_size: Option<u64>, read_view_head_size: u64) -> u64 {
    writer_head_size.unwrap_or(read_view_head_size)
}

#[derive(Clone)]
struct LoadSpec {
    format: Option<u8>,
    /// Owned passphrase copy, wiped on drop like the volume key.
    passphrase: zeroize::Zeroizing<Vec<u8>>,
}

/// The spec for the next chain layer after `used` caller specs were consumed.
/// An explicit spec applies while the caller supplied one; afterwards the last
/// spec is reused and the attempt is marked assumed.
fn layer_spec(specs: &[LoadSpec], used: usize) -> (&LoadSpec, bool) {
    match specs.get(used) {
        Some(spec) => (spec, false),
        None => (
            specs.last().expect("load2 validates a nonempty spec list"),
            true,
        ),
    }
}

/// Caller-spec cursor over the loadable chain. The opened image consumes spec
/// 0; a migration source inserted after it consumes none; every further layer
/// consumes one explicit spec or, when the list is exhausted, is an assumed
/// copy of the last spec. Surplus specs are those the chain never reaches, so
/// the inserted source copy counts as a chain layer here.
struct ChainSpecs<'a> {
    specs: &'a [LoadSpec],
    used: usize,
}

impl<'a> ChainSpecs<'a> {
    fn new(specs: &'a [LoadSpec]) -> Self {
        Self { specs, used: 1 }
    }

    fn next(&mut self) -> (&'a LoadSpec, bool) {
        let (spec, assumed) = layer_spec(self.specs, self.used);
        if !assumed {
            self.used += 1;
        }
        (spec, assumed)
    }

    fn surplus(&self) -> bool {
        self.used < self.specs.len()
    }
}

fn parse_load_spec(
    format: c_int,
    opts: *const c_void,
    opts_size: usize,
) -> Result<LoadSpec, c_int> {
    if opts.is_null() {
        return Err(-libc::EINVAL);
    }
    let (format, passphrase) = match format {
        FORMAT_LUKS1_C | FORMAT_LUKS2_C => {
            if opts_size != LUKS12_OPTS_SIZE {
                return Err(-libc::EINVAL);
            }
            let options = unsafe { &*(opts.cast::<Luks12FormatOptions>()) };
            let passphrase = passphrase_bytes(options.passphrase, options.passphrase_size)
                .ok_or(-libc::EINVAL)?;
            (
                Some(if format == FORMAT_LUKS1_C {
                    luks::FORMAT_LUKS1
                } else {
                    luks::FORMAT_LUKS2
                }),
                passphrase,
            )
        }
        FORMAT_LUKS_C => {
            if opts_size != LUKS_OPTS_SIZE {
                return Err(-libc::EINVAL);
            }
            let options = unsafe { &*(opts.cast::<LuksFormatOptions>()) };
            let passphrase = passphrase_bytes(options.passphrase, options.passphrase_size)
                .ok_or(-libc::EINVAL)?;
            (None, passphrase)
        }
        _ => return Err(-libc::ENOTSUP),
    };
    Ok(LoadSpec {
        format,
        passphrase: zeroize::Zeroizing::new(passphrase.to_vec()),
    })
}

fn read_raw_header(
    layout: &rustyrbd::ImageLayout,
    contexts: &crate::rados_context::RadosContextPair,
    length: usize,
    fallback: Option<&crate::image_api::ImageHandle>,
) -> Result<Vec<u8>, c_int> {
    let mut header = vec![0u8; length];
    let mut offset = 0u64;
    while offset < header.len() as u64 {
        let extent = layout
            .first_extent(offset, (header.len() as u64) - offset)
            .ok_or(-libc::EIO)?;
        let count = extent.length.min(i32::MAX as u64) as usize;
        if count == 0 {
            return Err(-libc::EIO);
        }
        let mut name = Vec::new();
        layout.write_object_name(extent.object_number, &mut name);
        let object = CString::new(name).map_err(|_| -libc::EIO)?;
        let read = unsafe {
            contexts.read_data_object(
                object.as_ptr(),
                header[offset as usize..].as_mut_ptr().cast(),
                count,
                extent.object_offset,
            )
        };
        if read == -libc::ENOENT {
            // A migration destination header object that has not been copied
            // up yet holds the migration source's header (spec ffi-encryption
            // "Header read on load").
            match fallback {
                Some(source) => read_source_raw(
                    source,
                    offset,
                    &mut header[offset as usize..offset as usize + count],
                )?,
                None => header[offset as usize..offset as usize + count].fill(0),
            }
        } else if read < 0 || read as usize > count {
            return Err(if read < 0 { read } else { -libc::EIO });
        } else {
            // Object EOF is a zero-filled tail in the logical image. In
            // particular, a short plaintext ancestor is still a valid probe
            // for the chain loader's assumed-format boundary.
            header[offset as usize + read as usize..offset as usize + count].fill(0);
        }
        offset += count as u64;
    }
    Ok(header)
}

/// The raw header prefix used by the plaintext-replay interlock. The magic and
/// version live in the first bytes; one object read is enough.
pub(crate) fn probe_raw_header(
    layout: &rustyrbd::ImageLayout,
    contexts: &crate::rados_context::RadosContextPair,
) -> Result<Vec<u8>, c_int> {
    const PROBE_LEN: usize = 4096;
    read_raw_header(
        layout,
        contexts,
        PROBE_LEN.min(layout.image_size() as usize),
        None,
    )
}

/// Read raw image bytes from a source handle at the same raw offset, with the
/// source's own parent fallback and a zero-filled tail past its end.
fn read_source_raw(
    source: &crate::image_api::ImageHandle,
    offset: u64,
    output: &mut [u8],
) -> Result<(), c_int> {
    if output.is_empty() {
        return Ok(());
    }
    let read = unsafe {
        crate::image_api::rbd_read(
            (source as *const crate::image_api::ImageHandle)
                .cast_mut()
                .cast(),
            offset,
            output.len(),
            output.as_mut_ptr().cast(),
        )
    };
    if read < 0 {
        // At or past the source's end the logical tail is zero.
        if read == -libc::EINVAL as isize {
            output.fill(0);
            return Ok(());
        }
        return Err(read as c_int);
    }
    let read = read as usize;
    if read > output.len() {
        return Err(-libc::EIO);
    }
    output[read..].fill(0);
    Ok(())
}

fn assumed_plaintext_boundary(header: &[u8], assumed: bool) -> bool {
    assumed && luks::detect_format(header).is_none() && header.get(..4) != Some(b"RBDL".as_slice())
}

fn complete_header(
    mut header: Vec<u8>,
    raw_size: u64,
    mut read: impl FnMut(usize) -> Result<Vec<u8>, c_int>,
) -> Result<Vec<u8>, c_int> {
    loop {
        let needed = luks::required_header_size(&header).map_err(|_| -libc::EINVAL)?;
        if needed as u64 > raw_size {
            return Err(-libc::EINVAL);
        }
        if needed <= header.len() {
            return Ok(header);
        }
        // Metadata discovery can expose a keyslot prefix beyond the first
        // read. Every step grows the known prefix, bounded by the raw image.
        header = read(needed)?;
        if header.len() != needed {
            return Err(-libc::EIO);
        }
    }
}

/// Where one chain layer's raw header lives: its layout, its DATA contexts and
/// an optional migration-source fallback for a destination header object that
/// is not copied up yet.
#[derive(Clone, Copy)]
struct HeaderSource<'a> {
    layout: &'a rustyrbd::ImageLayout,
    contexts: &'a crate::rados_context::RadosContextPair,
    fallback: Option<&'a crate::image_api::ImageHandle>,
}

fn parse_layer(
    mut header: Vec<u8>,
    source: HeaderSource<'_>,
    spec: &LoadSpec,
    assumed: bool,
    clone_header: bool,
    raw_head_size: u64,
) -> Result<Option<Cryptor>, c_int> {
    let HeaderSource {
        layout,
        contexts,
        fallback,
    } = source;
    let detected = luks::detect_format(&header);
    if detected.is_none() {
        if assumed_plaintext_boundary(&header, assumed) {
            return Ok(None);
        }
        return Err(-libc::EINVAL);
    }
    if clone_header {
        if let Some(luks::FORMAT_LUKS2) = detected {
            let needed = luks::required_header_size(&header).map_err(|_| -libc::EINVAL)?;
            if needed as u64 > raw_head_size {
                return Err(-libc::EINVAL);
            }
            if needed > header.len() {
                header = read_raw_header(layout, contexts, needed, fallback)?;
            }
        }
        match luks::restore_clone_magic(&mut header) {
            Ok(true) => {}
            Ok(false) => return Err(-libc::EILSEQ),
            Err(luks::LuksError::WrongMagic) => return Err(-libc::EILSEQ),
            Err(_) => return Err(-libc::EINVAL),
        }
    }
    let format = spec.format.or(detected).ok_or(-libc::EINVAL)?;
    if Some(format) != detected {
        return Err(-libc::EINVAL);
    }
    header = complete_header(header, raw_head_size, |needed| {
        let mut header = read_raw_header(layout, contexts, needed, fallback)?;
        if clone_header {
            luks::restore_clone_magic(&mut header).map_err(|_| -libc::EINVAL)?;
        }
        Ok(header)
    })?;
    let load = match format {
        luks::FORMAT_LUKS1 => luks::luks1_parse(&header, &spec.passphrase),
        luks::FORMAT_LUKS2 => luks::luks2_parse(&header, &spec.passphrase),
        _ => return Err(-libc::ENOTSUP),
    }
    .map_err(|error| match error {
        luks::LuksError::WrongPassphrase => -libc::EPERM,
        _ => -libc::EINVAL,
    })?;
    if !loadable_data_offset(load.data_offset, layout, raw_head_size) {
        return Err(-libc::EINVAL);
    }
    Cryptor::new(&load.volume_key, load.data_offset, load.sector_size)
        .map(Some)
        .map_err(|_| -libc::EIO)
}

/// The raw prefix a format request reserves: the format's data offset from the
/// image layout, with the pinned strict `-ENOSPC` bound (spec "`-ENOSPC`
/// condition"). The bound is checked before any KDF and before any header
/// write, so a refused request leaves no on-disk state. An offset equal to the
/// raw HEAD size is accepted and leaves a visible size of zero.
fn format_data_offset(format: u8, alg: u8, layout: &rustyrbd::ImageLayout) -> Result<u64, c_int> {
    let key_size = luks::key_size(alg).map_err(|_| -libc::EINVAL)?;
    let offset = luks::data_offset(format, key_size, layout.stripe_period())?;
    if offset > layout.image_size() {
        return Err(-libc::ENOSPC);
    }
    Ok(offset)
}

/// Whether a loaded header's data offset fits the opened raw HEAD size and is
/// a whole number of stripe periods (spec "Load procedure and validation").
///
/// The period here is the copy period, not the format's object-set alignment:
/// headers written by earlier builds rounded their fixed 8 MiB offset to the
/// copy period, and they must keep loading. Every object-set-aligned offset is
/// also copy-period aligned, because the stripe unit divides the object size.
fn loadable_data_offset(
    data_offset: u64,
    layout: &rustyrbd::ImageLayout,
    raw_head_size: u64,
) -> bool {
    data_offset <= raw_head_size
        && data_offset.is_multiple_of(layout.stripe_unit() * layout.stripe_count())
}

/// The writer of a writable live handle.
#[cfg(feature = "experimental-write")]
fn writer_of<'a>(
    handle: &'a ImageHandle,
    admission: super::AdminOp,
) -> Result<std::sync::MutexGuard<'a, crate::FlatImageWriter>, c_int> {
    let writer = handle.admin_writer(admission)?;
    Ok(writer.lock().unwrap_or_else(|poison| poison.into_inner()))
}

/// Format the image with a LUKS header. A flat image installs its cryptor
/// immediately; a clone writes clone-specific header magic and requires a
/// later chain load before encrypted child data I/O.
///
/// The reserved prefix is the format's data offset for the image's object-set
/// stripe period (spec "Data offset and minimum size (stock v21.2.0)"). A raw
/// image smaller than that offset is `-ENOSPC` before any KDF or write; an
/// image that ends exactly at it formats with a visible size of zero.
///
/// # Safety
/// `image` is a live handle. `opts` points to a packed options struct of
/// `opts_size` bytes, valid through this call; its `passphrase` is readable
/// for `passphrase_size` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_encryption_format(
    image: *mut c_void,
    format: c_int,
    opts: *const c_void,
    opts_size: usize,
) -> c_int {
    if image.is_null() || opts.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let activity = match handle.activity.reserve_write() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    activity.wait_turn();
    if handle.selected_snapshot.is_some() || handle.selected_view().is_some() {
        return -libc::EROFS;
    }
    // A read-only handle refuses the header mutation like every other write
    // operation (gate table rule: the stock test of the dispatcher layer).
    if handle.read_only() {
        return -libc::EROFS;
    }
    if codec_import_destination(handle) {
        return -libc::EINVAL;
    }
    if journaling_refuses_crypto(
        handle.observed.head.header().features,
        handle.parents.iter().map(|parent| parent.features),
    ) {
        return -libc::ENOTSUP;
    }
    let (luks_format, alg, passphrase) = match format {
        FORMAT_LUKS1_C | FORMAT_LUKS2_C => {
            if opts_size != LUKS12_OPTS_SIZE {
                return -libc::EINVAL;
            }
            let o = unsafe { &*(opts.cast::<Luks12FormatOptions>()) };
            let Some(alg) = native_alg(o.alg) else {
                return -libc::EINVAL;
            };
            let Some(passphrase) = passphrase_bytes(o.passphrase, o.passphrase_size) else {
                return -libc::EINVAL;
            };
            (
                if format == FORMAT_LUKS1_C {
                    luks::FORMAT_LUKS1
                } else {
                    luks::FORMAT_LUKS2
                },
                alg,
                passphrase,
            )
        }
        FORMAT_LUKS_C => return -libc::EINVAL,
        _ => return -libc::ENOTSUP,
    };
    let mut writer = match writer_of(handle, super::AdminOp::EncryptionFormat) {
        Ok(writer) => writer,
        Err(status) => return status,
    };
    let parented = writer.has_parent();
    if parented && (writer.cryptor().is_some() || handle.read_only_cryptor.load().is_some()) {
        return -libc::EINVAL;
    }
    let (raw_size, data_offset) = match writer.current() {
        Ok((_, layout)) => match format_data_offset(luks_format, alg, layout) {
            Ok(offset) => (layout.image_size(), offset),
            Err(status) => return status,
        },
        Err(status) => return status,
    };
    let created = match luks_format {
        luks::FORMAT_LUKS1 => luks::luks1_create_at(passphrase, alg, data_offset, raw_size),
        _ => luks::luks2_create_at(passphrase, alg, data_offset, raw_size),
    };
    let (mut header, load) = match created {
        Ok(v) => v,
        Err(_) => return -libc::EIO,
    };
    if parented && luks::mark_clone_magic(&mut header).is_err() {
        return -libc::EIO;
    }
    let cryptor = match Cryptor::new(&load.volume_key, load.data_offset, load.sector_size) {
        Ok(c) => c,
        Err(_) => return -libc::EIO,
    };
    writer.clear_cryptor();
    handle.read_only_cryptor.store(None);
    if parented {
        // Copyup of the first child object must store inherited plaintext
        // through the new child key before the raw header overwrites its
        // reserved prefix.
        writer.set_cryptor(cryptor.clone());
    }
    match writer.write_raw(0, &header) {
        Ok(length) if length == header.len() => {}
        Ok(_) => {
            if parented {
                writer.clear_cryptor();
            }
            return -libc::EIO;
        }
        Err(status) => {
            if parented {
                writer.clear_cryptor();
            }
            return status;
        }
    }
    if parented {
        writer.clear_cryptor();
        return 0;
    }
    writer.set_cryptor(cryptor.clone());
    handle
        .read_only_cryptor
        .store(Some(std::sync::Arc::new(cryptor)));
    0
}

/// Load the child and encrypted parent chain using one format/key
/// specification, reused for ancestors after the child. An assumed ancestor
/// with unrecognized magic is a terminal plaintext boundary; a recognized
/// header with an incompatible version or key remains an error.
///
/// # Safety
/// `image` is a live handle. `opts` points to a packed options struct of
/// `opts_size` bytes, valid through this call; its passphrase is readable for
/// its declared length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_encryption_load(
    image: *mut c_void,
    format: c_int,
    opts: *const c_void,
    opts_size: usize,
) -> c_int {
    let spec = EncryptionSpec {
        format,
        opts,
        opts_size,
    };
    unsafe { rbd_encryption_load2(image, &spec, 1) }
}

/// Load encryption specs in child-first image-chain order. The first spec is
/// explicit for the opened image. Each later spec applies to the next parent;
/// after the list ends, the last spec is reused as an assumed format. Only an
/// assumed ancestor with unrecognized magic terminates successfully as a
/// plaintext boundary. Surplus specs fail before any cryptor is installed.
/// Candidate formats and keys are validated before sequential child-to-parent
/// publication. The direct RADOS read path has no in-memory data cache to
/// invalidate.
///
/// # Safety
/// `image` is a live handle. `specs` points to `spec_count` packed
/// `rbd_encryption_spec_t` entries, valid through this call; each entry's
/// `opts`/`passphrase` obey the `rbd_encryption_load` requirements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_encryption_load2(
    image: *mut c_void,
    specs: *const EncryptionSpec,
    spec_count: usize,
) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    if spec_count == 0 || specs.is_null() {
        return -libc::EINVAL;
    }
    let raw_specs = unsafe { std::slice::from_raw_parts(specs, spec_count) };
    let mut parsed_specs = Vec::with_capacity(spec_count);
    for spec in raw_specs {
        match parse_load_spec(spec.format, spec.opts, spec.opts_size) {
            Ok(spec) => parsed_specs.push(spec),
            Err(status) => return status,
        }
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    load_chain(handle, &parsed_specs)
}

/// The live migration destination behind a parent layer, if it is one.
fn parent_migration_view(
    parent: &crate::image_api::ParentLayer,
) -> Option<&crate::migration_api::ImportView> {
    #[cfg(feature = "experimental-write")]
    return parent.migration_source.as_deref();
    #[cfg(not(feature = "experimental-write"))]
    {
        let _ = parent;
        None
    }
}

/// Load the migration source behind a destination layer. The source repeats the
/// destination layer's format (`spec`) and is never assumed; its ancestors take
/// the remaining caller specs, then assumed copies. A codec source has no
/// header and contributes no layer.
fn load_source_chain(
    view: &crate::migration_api::ImportView,
    spec: &LoadSpec,
    chain_specs: &mut ChainSpecs<'_>,
) -> Result<Vec<Option<Cryptor>>, c_int> {
    let mut chain = Vec::new();
    let Some(source) = view.source_handle() else {
        return Ok(chain);
    };
    let source_spec = spec.clone();
    let header = read_raw_header(
        source.layout(),
        source.contexts(),
        HEADER_READ_LEN.min(source.layout().image_size() as usize),
        None,
    )?;
    let parsed = parse_layer(
        header,
        HeaderSource {
            layout: source.layout(),
            contexts: source.contexts(),
            fallback: None,
        },
        &source_spec,
        false,
        view.source_parented(),
        view.head_size(),
    )?;
    chain.push(Some(parsed.ok_or(-libc::EINVAL)?));
    for parent in view.source_parent_layers() {
        let (spec, assumed) = chain_specs.next();
        let header = read_raw_header(
            &parent.layout,
            &parent.contexts,
            HEADER_READ_LEN.min(parent.layout.image_size() as usize),
            None,
        )?;
        let parsed = parse_layer(
            header,
            HeaderSource {
                layout: &parent.layout,
                contexts: &parent.contexts,
                fallback: None,
            },
            spec,
            assumed,
            parent.has_parent,
            parent.head_size,
        )?;
        let Some(crypto) = parsed else {
            break;
        };
        chain.push(Some(crypto));
    }
    Ok(chain)
}

/// Publish a loaded source chain (`0` = the source itself) into the shared
/// slots of the view, so every view of the handle reads through it.
fn publish_source_chain(
    view: &crate::migration_api::ImportView,
    chain: &[Option<Cryptor>],
) -> Result<(), c_int> {
    for (index, crypto) in chain.iter().enumerate() {
        let Some(crypto) = crypto else { continue };
        view.publish_source_cryptor(index, crypto.clone())?;
    }
    Ok(())
}

fn load_chain(handle: &ImageHandle, specs: &[LoadSpec]) -> c_int {
    let load_pin = match InternalLoadPin::reserve(&handle.activity) {
        Ok(reservation) => reservation,
        Err(status) => return status,
    };
    let selected_before = handle.selected_view();
    let target_before = selected_before.as_deref().unwrap_or(handle);
    let loaded = handle.read_only_cryptor.load().is_some()
        || target_before.read_only_cryptor.load().is_some();
    #[cfg(feature = "experimental-write")]
    let writer_loaded = match writer_of(handle, super::AdminOp::EncryptionLoad) {
        Ok(writer) => writer.cryptor().is_some(),
        Err(status) if status == -libc::EROFS => false,
        Err(status) => return status,
    };
    #[cfg(not(feature = "experimental-write"))]
    let writer_loaded = false;
    if loaded || writer_loaded {
        return -libc::EEXIST;
    }
    if journaling_refuses_crypto(
        target_before.observed.head.header().features,
        target_before.parents.iter().map(|parent| parent.features),
    ) {
        return -libc::ENOTSUP;
    }
    if target_before
        .parents
        .iter()
        .any(|parent| parent.crypto.load().is_some())
    {
        return -libc::EEXIST;
    }
    load_pin.flush_prefix();
    #[cfg(feature = "experimental-open")]
    let selected = match handle.current_read_view() {
        Ok(view) => view,
        Err(status) => return status,
    };
    #[cfg(not(feature = "experimental-open"))]
    let selected = handle.selected_view();
    let target = selected.as_deref().unwrap_or(handle);
    if codec_import_destination(target) {
        return -libc::EINVAL;
    }
    if handle.read_only_cryptor.load().is_some()
        || target.read_only_cryptor.load().is_some()
        || target
            .parents
            .iter()
            .any(|parent| parent.crypto.load().is_some())
    {
        return -libc::EEXIST;
    }
    if journaling_refuses_crypto(
        target.observed.head.header().features,
        target.parents.iter().map(|parent| parent.features),
    ) {
        return -libc::ENOTSUP;
    }
    // A live destination layer inside the opened image's chain is loaded the
    // same way the pinned library loads it (spec ffi-encryption "Chain
    // order", migration-lifecycle "Clone child reads through a live
    // destination parent"); no chain shape is refused here.
    #[cfg(feature = "experimental-write")]
    let mut writer = match writer_of(handle, super::AdminOp::EncryptionLoad) {
        Ok(writer) => Some(writer),
        Err(status) if status == -libc::EROFS => None,
        Err(status) => return status,
    };
    #[cfg(feature = "experimental-write")]
    let writer_head_size = match writer.as_mut() {
        Some(writer) => match writer.current() {
            Ok((head, _)) => Some(head.header().size),
            Err(status) => return status,
        },
        None => None,
    };
    #[cfg(not(feature = "experimental-write"))]
    let writer_head_size = None;
    let child_raw_size = load_head_size(writer_head_size, target.observed.head.header().size);
    let child_spec = &specs[0];
    // A migration destination falls back to the migration source's raw header
    // until the destination header object is copied up (spec ffi-encryption
    // "Header read on load").
    let source_fallback = target
        .native_import_view
        .as_deref()
        .and_then(|view| view.source_handle());
    let child_header = match read_raw_header(
        &target.layout,
        &target._contexts,
        HEADER_READ_LEN.min(target.layout.image_size() as usize),
        source_fallback,
    ) {
        Ok(header) => header,
        Err(status) => return status,
    };
    let child_crypto = match parse_layer(
        child_header,
        HeaderSource {
            layout: &target.layout,
            contexts: &target._contexts,
            fallback: source_fallback,
        },
        child_spec,
        false,
        target.head_parented(),
        child_raw_size,
    ) {
        Ok(Some(crypto)) => crypto,
        Ok(None) => return -libc::EINVAL,
        Err(status) => return status,
    };
    // Chain order: after the destination layer a migration destination inserts
    // a copy of the destination format for the migration source. It consumes
    // no caller spec and is never assumed: a source without recognised magic
    // fails the whole load. The source's ancestors then take the remaining
    // caller specs, then assumed copies (spec ffi-encryption "Chain order").
    // The same holds for a destination that is a parent layer of the opened
    // image (migration-lifecycle "Clone child reads through a live destination
    // parent").
    let mut chain_specs = ChainSpecs::new(specs);
    let source_chain = match target.native_import_view.as_deref() {
        Some(view) => match load_source_chain(view, child_spec, &mut chain_specs) {
            Ok(chain) => chain,
            Err(status) => return status,
        },
        None => Vec::new(),
    };
    let mut parent_cryptors = Vec::with_capacity(target.parents.len());
    let mut parent_source_chains = Vec::new();
    for (index, parent) in target.parents.iter().enumerate() {
        let (spec, assumed) = chain_specs.next();
        let view = parent_migration_view(parent);
        let fallback = view.and_then(|view| view.source_handle());
        let header = match read_raw_header(
            &parent.layout,
            &parent.contexts,
            HEADER_READ_LEN.min(parent.layout.image_size() as usize),
            fallback,
        ) {
            Ok(header) => header,
            Err(status) => return status,
        };
        let parsed = match parse_layer(
            header,
            HeaderSource {
                layout: &parent.layout,
                contexts: &parent.contexts,
                fallback,
            },
            spec,
            assumed,
            parent.has_parent,
            parent.head_size,
        ) {
            Ok(parsed) => parsed,
            Err(status) => return status,
        };
        let Some(crypto) = parsed else {
            break;
        };
        parent_cryptors.push(Some(crypto));
        if let Some(view) = view {
            // The source copy reuses the destination layer's own spec.
            match load_source_chain(view, spec, &mut chain_specs) {
                Ok(chain) => parent_source_chains.push((index, chain)),
                Err(status) => return status,
            }
        }
    }
    if chain_specs.surplus() {
        return -libc::EINVAL;
    }
    #[cfg(feature = "experimental-write")]
    drop(writer);
    #[cfg(feature = "experimental-write")]
    {
        let publication_writer = handle
            .writer
            .as_ref()
            .map(|writer| writer.lock().unwrap_or_else(|poison| poison.into_inner()));
        if let Err(status) = publish_cryptor_with_writer(
            &handle.read_only_cryptor,
            child_crypto.clone(),
            publication_writer,
            |writer| writer.cryptor().is_some(),
            |writer, cryptor| writer.set_cryptor(cryptor),
        ) {
            return status;
        }
    }
    #[cfg(not(feature = "experimental-write"))]
    if let Err(status) = publish_read_only_cryptor(&handle.read_only_cryptor, child_crypto.clone())
    {
        return status;
    }
    // A destination layer's source chain is published before the layer's own
    // format: a reader that sees the layer encrypted always finds the source
    // decrypting (parent_read::read_migration_source refuses otherwise).
    for (index, chain) in &parent_source_chains {
        let Some(view) = target.parents.get(*index).and_then(parent_migration_view) else {
            return -libc::EIO;
        };
        if let Err(status) = publish_source_chain(view, chain) {
            return status;
        }
    }
    for (index, crypto) in parent_cryptors.into_iter().enumerate() {
        if let Some(crypto) = crypto {
            let Some(parent) = target.parents.get(index) else {
                return -libc::EIO;
            };
            if let Err(status) = publish_read_only_cryptor(&parent.crypto, crypto) {
                return status;
            }
        }
    }
    // Publication is all-or-nothing and reaches every view of the handle: the
    // source chain lands in the crypto slots that all views of this handle
    // alias, so a selected snapshot view opened later reads through it too.
    if let Some(view) = target.native_import_view.as_deref()
        && let Err(status) = publish_source_chain(view, &source_chain)
    {
        return status;
    }
    #[cfg(feature = "experimental-write")]
    if let Some(writer) = &handle.writer {
        writer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .set_parent_cryptors(
                handle
                    .parents
                    .iter()
                    .map(|parent| parent.crypto.load_full())
                    .collect(),
            );
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_api::ImageActivity;
    use deadline::testkit::recv;
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    const WAIT: Duration = Duration::from_secs(5);

    #[test]
    fn journaling_refuses_encryption_format_and_load() {
        assert!(journaling_refuses_crypto(
            FEATURE_JOURNALING,
            std::iter::empty()
        ));
        assert!(journaling_refuses_crypto(
            0,
            [FEATURE_JOURNALING].into_iter()
        ));
        assert!(!journaling_refuses_crypto(0, [1u64 << 2].into_iter()));
        assert!(!journaling_refuses_crypto(0, std::iter::empty()));
    }

    /// A layout for one image header with optional STRIPINGV2 geometry.
    fn layout(size: u64, stripe: Option<(u64, u64)>) -> rustyrbd::ImageLayout {
        let mut header = rustyrbd::ImageHeader {
            order: 22,
            size,
            features: 0x3d,
            incompatible_features: 0x3d,
            object_prefix: b"rbd_data.test".to_vec(),
            data_pool_id: -1,
        };
        match stripe {
            Some((unit, count)) => {
                // STRIPINGV2: the geometry lives in a separate class getter.
                header.features |= 1 << 1;
                rustyrbd::ImageLayout::from_header_with_stripe(
                    &header,
                    Some(rustyrbd::StripeGeometry { unit, count }),
                )
                .unwrap()
            }
            None => rustyrbd::ImageLayout::from_header(&header).unwrap(),
        }
    }

    /// The pinned format request reserves `D` and refuses a smaller raw image
    /// strictly: `D - 1` is `-ENOSPC`, `D` formats with a visible size of zero
    /// and `D + 4096` leaves 4 KiB of data area (spec "`-ENOSPC` condition").
    #[test]
    fn format_reserves_the_data_offset_with_a_strict_enospc_bound() {
        assert_eq!(layout(1 << 30, None).stripe_period(), 4 << 20);
        for (format, alg, offset) in [
            (luks::FORMAT_LUKS1, luks::ALG_AES128, 4 << 20),
            (luks::FORMAT_LUKS1, luks::ALG_AES256, 4 << 20),
            (luks::FORMAT_LUKS2, luks::ALG_AES128, 16 << 20),
            (luks::FORMAT_LUKS2, luks::ALG_AES256, 16 << 20),
        ] {
            assert_eq!(
                format_data_offset(format, alg, &layout(offset - 1, None)),
                Err(-libc::ENOSPC)
            );
            let at_offset = layout(offset, None);
            assert_eq!(format_data_offset(format, alg, &at_offset), Ok(offset));
            assert_eq!(
                at_offset.image_size() - format_data_offset(format, alg, &at_offset).unwrap(),
                0,
                "an image ending at the data offset has a visible size of zero"
            );
            let above = layout(offset + 4096, None);
            assert_eq!(format_data_offset(format, alg, &above), Ok(offset));
            assert_eq!(
                above.image_size() - format_data_offset(format, alg, &above).unwrap(),
                4096
            );
        }
    }

    /// The reserved prefix follows the object-set period
    /// `stripe_count * object_size`, not the copy period
    /// `stripe_unit * stripe_count` (spec "What the format request hands to
    /// libcryptsetup").
    #[test]
    fn format_uses_the_object_set_period_not_the_copy_period() {
        let striped = layout(1 << 30, Some((64 << 10, 16)));
        assert_eq!(striped.stripe_period(), 64 << 20);
        assert_eq!(striped.stripe_unit() * striped.stripe_count(), 1 << 20);
        let at_offset = layout(64 << 20, Some((64 << 10, 16)));
        let below = layout((64 << 20) - 1, Some((64 << 10, 16)));
        for format in [luks::FORMAT_LUKS1, luks::FORMAT_LUKS2] {
            assert_eq!(
                format_data_offset(format, luks::ALG_AES128, &at_offset),
                Ok(64 << 20)
            );
            assert_eq!(
                format_data_offset(format, luks::ALG_AES128, &below),
                Err(-libc::ENOSPC)
            );
        }
    }

    /// A header written by an earlier build carries the old fixed 8 MiB offset
    /// rounded to the copy period; it must keep loading (spec "Load procedure
    /// and validation").
    #[test]
    fn load_accepts_headers_with_the_old_fixed_offset() {
        let default = layout(64 << 20, None);
        assert!(loadable_data_offset(8 << 20, &default, 64 << 20));
        assert!(
            loadable_data_offset(8 << 20, &default, 8 << 20),
            "a raw image ending at the old offset loads with a visible size of zero"
        );
        assert!(!loadable_data_offset(8 << 20, &default, (8 << 20) - 1));
        // A striped layout keeps the copy-period divisibility of old headers.
        let striped = layout(64 << 20, Some((64 << 10, 16)));
        assert!(loadable_data_offset(8 << 20, &striped, 64 << 20));
        assert!(!loadable_data_offset((8 << 20) + 512, &striped, 64 << 20));
        // New headers are multiples of the object-set period.
        assert!(loadable_data_offset(64 << 20, &striped, 64 << 20));
    }

    #[test]
    fn header_expansion_loads_keyslots_after_discovering_metadata() {
        use sha2::{Digest, Sha256};
        let (mut full, expected) =
            luks::luks2_create(b"expansion", luks::ALG_AES128, 4 << 20).unwrap();
        // A legitimate 512KiB metadata copy extends beyond the loader's
        // initial 288KiB probe. Reframe both copies and relocate the keyslot.
        let metadata_size = 512 * 1024;
        let prefix = full[..4096].to_vec();
        let json_end = full[4096..].iter().position(|byte| *byte == 0).unwrap() + 4096;
        let mut json: serde_json::Value = serde_json::from_slice(&full[4096..json_end]).unwrap();
        let area = &mut json["keyslots"]["0"]["area"];
        let slot_offset = area["offset"].as_str().unwrap().parse::<usize>().unwrap();
        let slot_size = area["size"].as_str().unwrap().parse::<usize>().unwrap();
        let keyslot = full[slot_offset..slot_offset + slot_size].to_vec();
        area["offset"] = (2 * metadata_size).to_string().into();
        json["config"]["json_size"] = (metadata_size - 4096).to_string().into();
        json["config"]["keyslots_size"] = (full.len() - 2 * metadata_size).to_string().into();
        let json = serde_json::to_vec(&json).unwrap();
        full[..2 * metadata_size].fill(0);
        for (offset, magic) in [(0, b"LUKS\xba\xbe"), (metadata_size, b"SKUL\xba\xbe")] {
            full[offset..offset + 4096].copy_from_slice(&prefix);
            full[offset..offset + 6].copy_from_slice(magic);
            full[offset + 8..offset + 16].copy_from_slice(&(metadata_size as u64).to_be_bytes());
            full[offset + 256..offset + 264].copy_from_slice(&(offset as u64).to_be_bytes());
            full[offset + 4096..offset + 4096 + json.len()].copy_from_slice(&json);
            full[offset + 448..offset + 512].fill(0);
            let checksum = Sha256::digest(&full[offset..offset + metadata_size]);
            full[offset + 448..offset + 480].copy_from_slice(&checksum);
        }
        full[2 * metadata_size..2 * metadata_size + slot_size].copy_from_slice(&keyslot);
        let mut reads = Vec::new();
        let loaded = complete_header(
            full[..HEADER_READ_LEN].to_vec(),
            full.len() as u64,
            |needed| {
                reads.push(needed);
                Ok(full[..needed].to_vec())
            },
        )
        .unwrap();
        assert_eq!(reads, [metadata_size, full.len()]);
        assert_eq!(
            luks::luks2_parse(&loaded, b"expansion").unwrap().volume_key,
            expected.volume_key
        );
    }

    #[test]
    fn ancestor_specs_are_child_first_and_reuse_the_last_explicit_spec() {
        let child = LoadSpec {
            format: Some(luks::FORMAT_LUKS2),
            passphrase: b"child".to_vec().into(),
        };
        let parent = LoadSpec {
            format: Some(luks::FORMAT_LUKS1),
            passphrase: b"parent".to_vec().into(),
        };
        let specs = [child, parent];
        let mut chain = ChainSpecs::new(&specs);
        let (first, assumed) = chain.next();
        assert!(!assumed);
        assert_eq!(first.format, Some(luks::FORMAT_LUKS1));
        assert_eq!(*first.passphrase, b"parent");
        let (higher, assumed) = chain.next();
        assert!(assumed);
        assert_eq!(higher.format, Some(luks::FORMAT_LUKS1));
        assert_eq!(*higher.passphrase, b"parent");
        assert!(!chain.surplus());
    }

    /// The inserted migration source layer is never assumed and never consumes
    /// a caller spec, yet it counts as a chain layer for the surplus check
    /// (spec ffi-encryption "Chain order").
    #[test]
    fn migration_source_layer_consumes_no_caller_spec_but_counts_for_surplus() {
        let child = LoadSpec {
            format: Some(luks::FORMAT_LUKS2),
            passphrase: b"child".to_vec().into(),
        };
        let parent = LoadSpec {
            format: Some(luks::FORMAT_LUKS1),
            passphrase: b"parent".to_vec().into(),
        };
        // Destination + inserted source + one source ancestor.
        let single = [child.clone()];
        let mut chain = ChainSpecs::new(&single);
        let (spec, assumed) = chain.next();
        assert!(assumed, "the source ancestor reuses the last spec");
        assert_eq!(*spec.passphrase, b"child");
        assert!(!chain.surplus());

        // Destination + inserted source + an explicit source-ancestor spec.
        let two = [child, parent];
        let mut chain = ChainSpecs::new(&two);
        let (spec, assumed) = chain.next();
        assert!(!assumed);
        assert_eq!(*spec.passphrase, b"parent");
        assert!(!chain.surplus());

        // A third spec has no chain layer left: surplus, even though the
        // inserted source consumed none.
        let three = [
            LoadSpec {
                format: Some(luks::FORMAT_LUKS2),
                passphrase: b"child".to_vec().into(),
            },
            LoadSpec {
                format: Some(luks::FORMAT_LUKS1),
                passphrase: b"parent".to_vec().into(),
            },
            LoadSpec {
                format: Some(luks::FORMAT_LUKS1),
                passphrase: b"grandparent".to_vec().into(),
            },
        ];
        let mut chain = ChainSpecs::new(&three);
        let _ = chain.next();
        assert!(chain.surplus(), "an unreached caller spec is surplus");
    }

    #[test]
    fn only_an_assumed_unrecognized_header_is_a_terminal_plaintext_boundary() {
        assert!(assumed_plaintext_boundary(b"plain", true));
        assert!(!assumed_plaintext_boundary(b"plain", false));
        assert!(!assumed_plaintext_boundary(b"RBDL\xba\xbe\0\0", true));
        assert!(!assumed_plaintext_boundary(b"LUKS\xba\xbe\0\x01", true));
    }

    /// A plain image is no codec-source import destination; the codec case is
    /// proven live (gate cell encryption-migration-clone-child, raw_import).
    #[test]
    fn plain_image_is_no_codec_import_destination() {
        let image = crate::image_api::test_image::image(1 << 20, 0, None, 0);
        assert!(!codec_import_destination(&image));
    }

    #[test]
    fn null_image_and_opts_are_rejected() {
        assert_eq!(
            unsafe {
                rbd_encryption_format(
                    std::ptr::null_mut(),
                    FORMAT_LUKS2_C,
                    std::ptr::null(),
                    LUKS12_OPTS_SIZE,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_encryption_load(
                    std::ptr::null_mut(),
                    FORMAT_LUKS_C,
                    std::ptr::null(),
                    LUKS_OPTS_SIZE,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_encryption_load2(std::ptr::null_mut(), std::ptr::null(), 1,) },
            -libc::EINVAL
        );
    }

    #[test]
    fn load2_rejects_an_empty_spec_array() {
        let image = std::ptr::NonNull::<u8>::dangling().as_ptr() as *mut c_void;
        assert_eq!(
            unsafe { rbd_encryption_load2(image, std::ptr::null(), 0) },
            -libc::EINVAL
        );
    }

    #[test]
    fn read_only_cryptor_publication_is_atomic_and_one_shot() {
        let published = arc_swap::ArcSwapOption::empty();
        let cryptor = Cryptor::new(&[7; 32], 4096, 512).unwrap();
        assert_eq!(publish_read_only_cryptor(&published, cryptor), Ok(()));
        assert_eq!(published.load_full().unwrap().data_offset(), 4096);

        let replacement = Cryptor::new(&[9; 32], 8192, 512).unwrap();
        assert_eq!(
            publish_read_only_cryptor(&published, replacement),
            Err(-libc::EEXIST)
        );
        assert_eq!(published.load_full().unwrap().data_offset(), 4096);
    }

    #[test]
    fn load_bounds_use_the_fresh_head_when_a_refresh_was_observed() {
        assert_eq!(load_head_size(Some(8192), 4096), 8192);
        assert_eq!(load_head_size(None, 4096), 4096);
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn writable_publication_holds_writer_guard_across_shared_slot_install() {
        #[derive(Default)]
        struct WriterState {
            installed: bool,
        }

        let slot = arc_swap::ArcSwapOption::empty();
        let writer = std::sync::Mutex::new(WriterState::default());
        let cryptor = Cryptor::new(&[7; 32], 4096, 512).unwrap();
        let guard = writer.lock().unwrap();
        assert_eq!(
            publish_cryptor_with_writer(
                &slot,
                cryptor,
                Some(guard),
                |state| state.installed,
                |state, _| {
                    assert!(slot.load().is_some(), "shared slot publishes first");
                    assert!(writer.try_lock().is_err(), "writer guard remains held");
                    state.installed = true;
                },
            ),
            Ok(())
        );
        assert!(writer.lock().unwrap().installed);

        let occupied = std::sync::Mutex::new(WriterState { installed: true });
        let unused_slot = arc_swap::ArcSwapOption::empty();
        assert_eq!(
            publish_cryptor_with_writer(
                &unused_slot,
                Cryptor::new(&[8; 32], 4096, 512).unwrap(),
                Some(occupied.lock().unwrap()),
                |state| state.installed,
                |state, _| state.installed = false,
            ),
            Err(-libc::EEXIST)
        );
        assert!(unused_slot.load().is_none());
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn internal_load_flush_waits_for_accepted_write_prefix_without_data_admission() {
        let activity = Arc::new(ImageActivity::default());
        // This represents an admitted asynchronous write whose worker has not
        // yet completed. The internal flush must wait for it, without asking
        // the DATA ownership policy to admit another operation.
        let write = activity
            .reserve_write_submission(false)
            .expect("write submission")
            .admit()
            .expect("admitted write");
        let load = InternalLoadPin::reserve(&activity).expect("internal load pin");
        let (tx, rx) = mpsc::channel();
        let (started_tx, started_rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            started_tx.send(()).expect("waiter start notification");
            load.flush_prefix();
            tx.send(()).expect("load waiter remains connected");
            load
        });
        recv(&started_rx, "encryption load waiter", WAIT, "flush prefix");
        assert!(rx.try_recv().is_err(), "flush passed an unfinished write");
        drop(write);
        let load = waiter
            .join()
            .expect("flush waiter completes after the prefix");
        recv(
            &rx,
            "internal encryption load flush",
            WAIT,
            "accepted write prefix",
        );
        drop(load);
    }

    #[cfg(all(feature = "experimental-write", feature = "experimental-aio"))]
    #[test]
    fn internal_load_flush_drains_accepted_reads_and_their_continuations_only() {
        let activity = Arc::new(ImageActivity::default());
        let first = activity.reserve().expect("first accepted AIO read");
        let second = activity.reserve().expect("second accepted AIO read");
        let load = InternalLoadPin::reserve(&activity).expect("load barrier");
        let later = activity.reserve().expect("post-barrier read");
        let continuation = first.retain().expect("accepted read continuation");
        assert!(
            activity
                .lock()
                .read_generations
                .pending_through(load.read_fence)
        );
        drop(second);
        drop(first);
        assert!(
            activity
                .lock()
                .read_generations
                .pending_through(load.read_fence)
        );
        drop(continuation);
        assert!(
            !activity
                .lock()
                .read_generations
                .pending_through(load.read_fence)
        );
        // This completes while the later read and load pin remain alive.
        load.flush_prefix();
        assert_eq!(activity.lock().pending, 2);
        drop(later);
        drop(load);
    }

    #[cfg(all(feature = "experimental-write", feature = "experimental-aio"))]
    #[test]
    fn completed_read_continuation_does_not_reenter_a_retired_generation() {
        let activity = Arc::new(ImageActivity::default());
        let mut read = activity.reserve().expect("read");
        read.release();
        let load = InternalLoadPin::reserve(&activity).expect("load barrier");
        let continuation = read.retain().expect("post-completion continuation");
        load.flush_prefix();
        drop(continuation);
        drop(load);
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn overlapping_internal_loads_retain_every_prior_read_generation() {
        let activity = Arc::new(ImageActivity::default());
        let first = activity.reserve().expect("oldest read");
        let first_load = InternalLoadPin::reserve(&activity).expect("first barrier");
        let middle = activity.reserve().expect("middle read");
        let second_load = InternalLoadPin::reserve(&activity).expect("second barrier");
        drop(middle);
        assert!(
            activity
                .lock()
                .read_generations
                .pending_through(second_load.read_fence)
        );
        drop(first);
        first_load.flush_prefix();
        second_load.flush_prefix();
        drop(first_load);
        drop(second_load);
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn internal_load_flush_is_admitted_for_a_selected_snapshot_without_an_owner() {
        let activity = Arc::new(ImageActivity::default());
        activity.select_snapshot_after_writes();
        let load = InternalLoadPin::reserve(&activity).expect("snapshot load pin");
        load.flush_prefix();
        drop(load);
    }

    #[cfg(all(feature = "experimental-write", feature = "experimental-aio"))]
    #[test]
    fn close_waits_for_the_internal_load_pin_until_publication_finishes() {
        let activity = Arc::new(ImageActivity::default());
        let load = InternalLoadPin::reserve(&activity).expect("internal load pin");
        activity.mark_closing().expect("begin close");
        let (tx, rx) = mpsc::channel();
        let (started_tx, started_rx) = mpsc::channel();
        let close_activity = Arc::clone(&activity);
        let closer = std::thread::spawn(move || {
            started_tx
                .send(())
                .expect("close waiter start notification");
            close_activity.close_and_wait_operations();
            tx.send(()).expect("close waiter remains connected");
        });
        recv(&started_rx, "encryption close waiter", WAIT, "load pin");
        assert!(rx.try_recv().is_err(), "close passed the internal load pin");
        drop(load);
        recv(&rx, "close drain", WAIT, "encryption load pin");
        closer.join().expect("close thread completes");
    }
}
