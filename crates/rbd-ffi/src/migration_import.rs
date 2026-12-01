// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Import-only migration source dispatch and the codec read path.
//!
//! [`parse_import_spec`] is the one classification of an import `source_spec`
//! by its format `type`, run at prepare and again when the persisted spec is
//! reopened: `native` opens the RBD source reader in
//! [`crate::migration_api`]; `raw` and `qcow` open the read-only codec from
//! [`rustyrbd::migration_source`] over the `file`, `http`, `s3` and `nbd`
//! streams. The same `-ENOSYS` is the pinned answer for an unknown format or
//! stream type.
//!
//! Spec: `doc/spec/rustyrbd/migration-source-raw-qcow-file.md` and
//! `doc/spec/rustyrbd/migration-lifecycle.md` ("prepare_import and persistent
//! source reader"). The codec never writes the source.
//!
//! Reads use the *destination* geometry: the prepared image size and the
//! destination snapshot sizes are what execute installs. A source file that
//! shrank after prepare therefore fails its read with the stream errno
//! (`-ERANGE` for `file`), and a grown one is read only up to the prepared
//! size, exactly like the file-stream contract ("Reads past EOF are not
//! zero-filled", "a truncated file is always `-ERANGE`").

use std::collections::BTreeMap;
use std::os::raw::c_int;

use rustyrbd::migration_source::{
    CEPH_NOSNAP, EBADMSG, EINVAL, ENOENT, ENOSYS, OpenContext, Source,
};

use crate::migration_api::{NativeImportSpec, parse_native_import_spec};

/// One revision of an import source; ids run `1..N` in spec/header order and
/// HEAD is excluded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ImportSourceSnapshot {
    /// External source id, `1..N`.
    pub(crate) id: u64,
    /// The source name (a random UUID when the source gives none).
    pub(crate) name: Vec<u8>,
    /// The revision size in bytes at open.
    pub(crate) size: u64,
}

/// The format family of one import source spec, decided once.
pub(crate) enum ImportSpecKind {
    /// A native RBD source (`ffi-migration-source.md`).
    Native(NativeImportSpec),
    /// A `raw` or `qcow` source over the `file` stream, as the canonical
    /// persisted JSON.
    Codec { canonical: String },
}

/// Classify one source spec by its format `type`.
///
/// Malformed JSON or a non-object root is `-EBADMSG`; an absent or non-string
/// `type` is `-EINVAL`; `raw`/`qcow` keep the canonical JSON (compact, keys
/// sorted, duplicates collapsed, unknown keys preserved); any other format
/// string is `-ENOSYS`. `http`, `s3` and `nbd` are stream types, not formats:
/// a `raw`/`qcow` spec over them classifies as a codec source, and they are
/// rejected by the codec only when it builds the stream.
pub(crate) fn parse_import_spec(bytes: &[u8]) -> Result<ImportSpecKind, c_int> {
    match classify(bytes)? {
        (ImportFormat::Native, _) => parse_native_import_spec(bytes).map(ImportSpecKind::Native),
        (ImportFormat::Codec, canonical) => Ok(ImportSpecKind::Codec { canonical }),
        (ImportFormat::Unsupported, _) => Err(ENOSYS),
    }
}

/// Whether the spec's format `type` is `native`, without parsing its fields.
/// Used where only the presence of an RBD head matters (parent getters).
pub(crate) fn import_spec_is_native(bytes: &[u8]) -> Result<bool, c_int> {
    match classify(bytes)?.0 {
        ImportFormat::Native => Ok(true),
        ImportFormat::Codec => Ok(false),
        ImportFormat::Unsupported => Err(ENOSYS),
    }
}

enum ImportFormat {
    Native,
    Codec,
    Unsupported,
}

/// The one format classification of the shared source-spec root.
fn classify(bytes: &[u8]) -> Result<(ImportFormat, String), c_int> {
    let text = std::str::from_utf8(bytes).map_err(|_| EBADMSG)?;
    // The codec parser owns the shared root grammar (trailing bytes ignored).
    let canonical = rustyrbd::migration_source::canonical_json(text)?;
    let root: serde_json::Value = serde_json::from_str(&canonical).map_err(|_| EBADMSG)?;
    let object = root.as_object().ok_or(EBADMSG)?;
    let format = match object.get("type").and_then(serde_json::Value::as_str) {
        None => return Err(EINVAL),
        Some("native") => ImportFormat::Native,
        Some("raw") | Some("qcow") => ImportFormat::Codec,
        Some(_) => ImportFormat::Unsupported,
    };
    Ok((format, canonical))
}

/// An opened `raw`/`qcow` import source. Every structural error was reported
/// by [`CodecSource::open`] at prepare.
pub(crate) struct CodecSource {
    source: Source,
    head_size: u64,
    snapshots: Vec<ImportSourceSnapshot>,
}

impl CodecSource {
    /// Build and open every revision stream and parse all metadata.
    ///
    /// `context` is the destination cluster's monitor config-key lookup (the
    /// `s3` `config://` credentials); `expected_size` is the destination HEAD
    /// size recorded at prepare for an execute-time reopen, `None` at
    /// prepare.
    pub(crate) fn open(
        canonical: &str,
        context: &dyn OpenContext,
        expected_size: Option<u64>,
    ) -> Result<Self, c_int> {
        let source = Source::open(canonical, context, expected_size).map_err(|error| error.0)?;
        let head_size = source.image_size(CEPH_NOSNAP)?;
        let snapshots = source
            .snapshots()
            .into_iter()
            .map(|snapshot| ImportSourceSnapshot {
                id: snapshot.id,
                name: snapshot.name.into_bytes(),
                size: snapshot.size,
            })
            .collect();
        Ok(Self {
            source,
            head_size,
            snapshots,
        })
    }

    /// The source HEAD size in bytes at open.
    pub(crate) fn head_size(&self) -> u64 {
        self.head_size
    }

    /// The source snapshots, ids ascending.
    pub(crate) fn snapshots(&self) -> &[ImportSourceSnapshot] {
        &self.snapshots
    }

    /// Read one revision extent at a logical offset. The caller clips to the
    /// destination geometry; a short stream surfaces `-ERANGE`.
    pub(crate) fn read(&self, snap_id: u64, offset: u64, output: &mut [u8]) -> Result<(), c_int> {
        let bytes = self
            .source
            .read(snap_id, &[(offset, output.len() as u64)])?;
        if bytes.len() != output.len() {
            return Err(-libc::EIO);
        }
        output.copy_from_slice(&bytes);
        Ok(())
    }

    /// The ZEROED intervals of one source revision over its whole size, from
    /// the sparse seam (see [`Source::zeroed_extents`]).
    pub(crate) fn zeroed_extents(&self, snap_id: u64) -> Result<Vec<(u64, u64)>, c_int> {
        self.source.zeroed_extents(snap_id)
    }
}

/// The prepared geometry of one import: the destination HEAD size and the
/// destination snapshot sizes keyed by source snapshot id.
#[derive(Clone, Debug, Default)]
pub(crate) struct ImportGeometry {
    /// Destination HEAD size (the source HEAD size at prepare).
    pub(crate) head_size: u64,
    /// `(source id, destination size)`, ascending by source id.
    pub(crate) snapshots: Vec<(u64, u64)>,
}

impl ImportGeometry {
    pub(crate) fn size(&self, source_id: u64) -> Result<u64, c_int> {
        self.snapshots
            .iter()
            .find_map(|(id, size)| (*id == source_id).then_some(*size))
            .ok_or(ENOENT)
    }
}

/// A serial read session over a codec source, clipped to the prepared
/// destination geometry.
///
/// The sparse seam decides what is copied: a revision's ZEROED intervals
/// (holes of a sparse `file`, `nbd` block-status zeroes) are never read from
/// the source, only the DATA intervals are. The caller receives zeroes
/// there, and the execute path then skips an all-zero destination object and
/// writes explicit zeroes where a destination object already holds data
/// (spec `migration-source-raw-qcow-file.md`, "Import execute path").
pub(crate) struct CodecReadSession<'a> {
    source: &'a CodecSource,
    geometry: &'a ImportGeometry,
    /// Per source revision id its ZEROED intervals, fetched from the sparse
    /// seam once (the first read of that revision).
    zeroed: BTreeMap<u64, Vec<(u64, u64)>>,
}

impl<'a> CodecReadSession<'a> {
    pub(crate) fn new(source: &'a CodecSource, geometry: &'a ImportGeometry) -> Self {
        Self {
            source,
            geometry,
            zeroed: BTreeMap::new(),
        }
    }

    /// Read one source revision at a logical offset, zero-filling past the
    /// prepared revision size and inside its ZEROED intervals.
    pub(crate) fn read_revision(
        &mut self,
        revision: u64,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), c_int> {
        let (snap_id, size) = if revision == opwire::NOSNAP {
            (CEPH_NOSNAP, self.geometry.head_size)
        } else if revision < opwire::NOSNAP {
            (revision, self.geometry.size(revision)?)
        } else {
            return Err(EINVAL);
        };
        let readable = size.saturating_sub(offset).min(output.len() as u64) as usize;
        if readable != 0 {
            let end = offset + readable as u64;
            if !self.zeroed.contains_key(&snap_id) {
                let zeroed = self.source.zeroed_extents(snap_id)?;
                self.zeroed.insert(snap_id, zeroed);
            }
            let zeroed = self.zeroed.get(&snap_id).map_or(&[][..], Vec::as_slice);
            // Copy the DATA intervals and zero everything else, so a reused
            // caller buffer never leaks an earlier revision into a hole.
            let mut at = 0usize;
            for (start, stop) in data_sub_extents(zeroed, offset, end) {
                let from = (start - offset) as usize;
                let to = (stop - offset) as usize;
                if from > at {
                    output[at..from].fill(0);
                }
                self.source.read(snap_id, start, &mut output[from..to])?;
                at = to;
            }
            if at < readable {
                output[at..readable].fill(0);
            }
        }
        output[readable..].fill(0);
        Ok(())
    }
}

/// The DATA sub-extents of `[start, end)` once the sorted, disjoint
/// `zeroed` intervals are removed, offset ascending. Everything not
/// returned stays zero in the caller's buffer.
fn data_sub_extents(zeroed: &[(u64, u64)], start: u64, end: u64) -> Vec<(u64, u64)> {
    let mut data = Vec::new();
    let mut at = start;
    let first = zeroed.partition_point(|&(_, stop)| stop <= start);
    for &(hole_start, hole_stop) in &zeroed[first..] {
        if hole_start >= end {
            break;
        }
        if hole_start > at {
            data.push((at, hole_start));
        }
        at = at.max(hole_stop.min(end));
        if at >= end {
            break;
        }
    }
    if at < end {
        data.push((at, end));
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codec_spec(kind: &str) -> String {
        format!(r#"{{"type":"{kind}","stream":{{"type":"file","file_path":"/dev/null"}}}}"#)
    }

    /// The open context of the tests: no monitor config key exists.
    struct NoKeys;

    impl OpenContext for NoKeys {
        fn config_key_get(&self, _key: &str) -> Result<Vec<u8>, i32> {
            Err(ENOENT)
        }
    }

    /// A `raw` spec over an in-process stream type: the format dispatch must
    /// carry it to the codec, which then builds that stream.
    #[test]
    fn dispatch_carries_http_s3_and_nbd_streams_to_the_codec() {
        for stream in [
            r#"{"type":"http","url":"http://127.0.0.1:1/x"}"#,
            r#"{"type":"s3","url":"http://127.0.0.1:1/x","access_key":"a","secret_key":"s"}"#,
            r#"{"type":"nbd","uri":"nbd://127.0.0.1:1/e"}"#,
        ] {
            let spec = format!(r#"{{"type":"raw","stream":{stream}}}"#);
            let ImportSpecKind::Codec { canonical } = parse_import_spec(spec.as_bytes()).unwrap()
            else {
                panic!("codec");
            };
            // The connection is refused, so the stream type was built (and
            // not rejected as an unknown format).
            assert_eq!(
                CodecSource::open(&canonical, &NoKeys, None).err(),
                Some(-libc::ECONNREFUSED),
                "{stream}"
            );
        }
    }

    /// The `s3` `config://` lookup reaches the stream through this open: it
    /// runs before any connection, so a missing key is `-ENOENT`.
    #[test]
    fn codec_open_hands_the_config_key_lookup_to_the_stream() {
        let spec = r#"{"type":"raw","stream":{"type":"s3","url":"http://127.0.0.1:1/x","access_key":"config://rbd/access","secret_key":"s"}}"#;
        assert_eq!(
            CodecSource::open(spec, &NoKeys, None).err(),
            Some(-libc::ENOENT)
        );
    }

    /// An execute-time reopen with the prepared size accepts the source and
    /// refuses a changed one `-EIO` before any read.
    #[test]
    fn codec_open_refuses_a_changed_source_size() {
        let dir = std::env::temp_dir().join(format!(
            "rbd-import-size-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.subsec_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("head.bin");
        std::fs::write(&path, [0x48u8; 100]).expect("fixture");
        let spec = format!(
            r#"{{"type":"raw","stream":{{"type":"file","file_path":"{}"}}}}"#,
            path.display()
        );
        let canonical = rustyrbd::migration_source::canonical_json(&spec).expect("canonical");
        let source = CodecSource::open(&canonical, &NoKeys, Some(100)).expect("unchanged");
        assert_eq!(source.head_size(), 100);
        assert_eq!(
            CodecSource::open(&canonical, &NoKeys, Some(99)).err(),
            Some(-libc::EIO)
        );
        assert_eq!(
            CodecSource::open(&canonical, &NoKeys, Some(101)).err(),
            Some(-libc::EIO)
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn dispatch_is_one_classification_of_the_format_type() {
        assert!(matches!(
            parse_import_spec(codec_spec("raw").as_bytes()),
            Ok(ImportSpecKind::Codec { .. })
        ));
        assert!(matches!(
            parse_import_spec(codec_spec("qcow").as_bytes()),
            Ok(ImportSpecKind::Codec { .. })
        ));
        assert_eq!(parse_import_spec(br#"{"type":"http"}"#).err(), Some(ENOSYS));
        assert_eq!(parse_import_spec(br#"{"type":"s3"}"#).err(), Some(ENOSYS));
        assert_eq!(parse_import_spec(br#"{"type":"nbd"}"#).err(), Some(ENOSYS));
        assert_eq!(
            parse_import_spec(br#"{"type":"unknown"}"#).err(),
            Some(ENOSYS)
        );
        assert_eq!(parse_import_spec(br#"{}"#).err(), Some(EINVAL));
        assert_eq!(parse_import_spec(br#"{"type":5}"#).err(), Some(EINVAL));
        assert_eq!(parse_import_spec(b"{").err(), Some(EBADMSG));
        assert_eq!(parse_import_spec(b"[1]").err(), Some(EBADMSG));
        assert_eq!(parse_import_spec(b"null").err(), Some(EBADMSG));
        assert_eq!(
            parse_import_spec(
                br#"{"type":"native","image_name":"i","pool_name":"rbd","snap_name":"s"}"#
            )
            .err(),
            None
        );
    }

    #[test]
    fn codec_spec_keeps_the_canonical_persisted_form() {
        let spec = br#"{"type":"raw","stream":{"type":"file","file_path":"/x"},"z":1} trailing"#;
        let ImportSpecKind::Codec { canonical } = parse_import_spec(spec).unwrap() else {
            panic!("codec");
        };
        assert_eq!(
            canonical,
            r#"{"stream":{"file_path":"/x","type":"file"},"type":"raw","z":1}"#
        );
        // The canonical form reopens through the same dispatch.
        assert!(matches!(
            parse_import_spec(canonical.as_bytes()),
            Ok(ImportSpecKind::Codec { .. })
        ));
    }

    #[test]
    fn data_sub_extents_removes_the_zeroed_intervals() {
        // No zeroes: the whole range is DATA.
        assert_eq!(data_sub_extents(&[], 100, 200), vec![(100, 200)]);
        // A hole in the middle, at the start and at the end.
        assert_eq!(
            data_sub_extents(&[(120, 140)], 100, 200),
            vec![(100, 120), (140, 200)]
        );
        assert_eq!(data_sub_extents(&[(100, 140)], 100, 200), vec![(140, 200)]);
        assert_eq!(data_sub_extents(&[(160, 200)], 100, 200), vec![(100, 160)]);
        // Several holes, one of them spanning the whole range.
        assert_eq!(
            data_sub_extents(&[(0, 110), (130, 150), (190, 300)], 100, 200),
            vec![(110, 130), (150, 190)]
        );
        assert_eq!(data_sub_extents(&[(0, 300)], 100, 200), Vec::new());
        // Holes outside the requested range are ignored.
        assert_eq!(
            data_sub_extents(&[(0, 50), (400, 500)], 100, 200),
            vec![(100, 200)]
        );
        // An empty range has no DATA.
        assert_eq!(data_sub_extents(&[], 100, 100), Vec::new());
        // A hole ending exactly at the range start is skipped, a hole
        // starting exactly at the range end too.
        assert_eq!(
            data_sub_extents(&[(0, 100), (200, 300)], 100, 200),
            vec![(100, 200)]
        );
    }

    /// One sparse raw fixture below `dir`: 4096 bytes of `0x41`, a hole,
    /// then 4096 bytes of `0x42` at 65536 (size 69632).
    fn sparse_raw(dir: &std::path::Path) -> (std::path::PathBuf, Vec<u8>) {
        use std::os::unix::fs::FileExt;
        let path = dir.join("sparse.bin");
        let file = std::fs::File::create(&path).expect("fixture");
        file.write_all_at(&[0x41u8; 4096], 0).expect("head data");
        file.write_all_at(&[0x42u8; 4096], 65536)
            .expect("tail data");
        file.set_len(69632).expect("truncate");
        let mut bytes = vec![0u8; 69632];
        bytes[..4096].fill(0x41);
        bytes[65536..].fill(0x42);
        (path, bytes)
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rbd-import-sparse-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.subsec_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// A sparse raw file reads as its bytes: the hole is zeroes, and the
    /// execute path gets them from the sparse seam instead of the file (a
    /// filesystem without hole tracking reports all DATA, which reads the
    /// same bytes).
    #[test]
    fn sparse_raw_reads_holes_as_zeroes() {
        let dir = temp_dir("read");
        let (path, expected) = sparse_raw(&dir);
        let spec = format!(
            r#"{{"type":"raw","stream":{{"type":"file","file_path":"{}"}}}}"#,
            path.display()
        );
        let canonical = rustyrbd::migration_source::canonical_json(&spec).expect("canonical");
        let source = CodecSource::open(&canonical, &NoKeys, None).expect("open");
        assert_eq!(source.head_size(), 69632);
        let geometry = ImportGeometry {
            head_size: source.head_size(),
            snapshots: Vec::new(),
        };
        let mut session = CodecReadSession::new(&source, &geometry);
        let mut output = vec![0u8; expected.len()];
        for at in (0..output.len()).step_by(4096) {
            let end = (at + 4096).min(output.len());
            session
                .read_revision(opwire::NOSNAP, at as u64, &mut output[at..end])
                .expect("revision read");
        }
        assert_eq!(output, expected);
        // A read entirely inside the hole is zeroes.
        let mut hole = vec![0xffu8; 4096];
        session
            .read_revision(opwire::NOSNAP, 4096, &mut hole)
            .expect("hole read");
        assert!(hole.iter().all(|byte| *byte == 0));
        // A read that starts in the hole and runs past the revision end
        // keeps the tail zeroes.
        let mut tail = vec![0xffu8; 2000];
        session
            .read_revision(opwire::NOSNAP, 69000, &mut tail)
            .expect("tail read");
        assert_eq!(&tail[..632], &[0x42u8; 632]);
        assert!(tail[632..].iter().all(|byte| *byte == 0));

        // The sparse seam reports the hole when the filesystem tracks
        // holes; the read above is identical either way.
        let zeroed = source.zeroed_extents(CEPH_NOSNAP).expect("sparse map");
        assert!(
            zeroed.is_empty() || zeroed == vec![(4096, 65536)],
            "{zeroed:?}"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// A ZEROED interval that starts inside the read range and runs past it
    /// leaves the DATA prefix of the range.
    #[test]
    fn data_sub_extents_clips_a_hole_to_the_read_range() {
        let zeroed = [(4096u64, 69632u64)];
        assert_eq!(data_sub_extents(&zeroed, 0, 4096), vec![(0, 4096)]);
        assert_eq!(data_sub_extents(&zeroed, 0, 8192), vec![(0, 4096)]);
        assert_eq!(data_sub_extents(&zeroed, 4096, 8192), Vec::new());
        assert_eq!(data_sub_extents(&zeroed, 2048, 6144), vec![(2048, 4096)]);
    }
}
