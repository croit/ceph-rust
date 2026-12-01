// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The `file` stream: a local path opened read-only.
//!
//! Spec: `doc/spec/rustyrbd/migration-source-raw-qcow-file.md`, "Stream
//! `file`". The path string is used verbatim: no normalisation, no `file://`
//! handling, no tilde expansion, no `O_NOFOLLOW`; a relative path resolves
//! against the process working directory. The size is the `SEEK_END`
//! offset (a directory fd may fail it `-EINVAL`, kernel dependent); reads
//! are exact-length at each extent's position, so a directory fails its
//! first read with `-EISDIR`. Holes are reported through
//! `SEEK_HOLE`/`SEEK_DATA`, so a sparse file imports sparsely.

use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

use crate::journal_backend::{EINVAL, EIO, ERANGE};
use crate::migration_source::{SourceStream, merge_intervals};

/// A read-only stream on one literal path.
#[derive(Debug)]
pub struct FileStream {
    path: String,
    file: Option<File>,
}

impl FileStream {
    /// A stream on the literal path string.
    pub fn new(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            file: None,
        }
    }

    /// The extents in list order, each one exact-length read at its
    /// position; the output receives them concatenated.
    fn read_into(&self, extents: &[(u64, u64)], out: &mut [u8]) -> Result<(), i32> {
        let file = self.file.as_ref().ok_or(EINVAL)?;
        let mut at = 0usize;
        for &(offset, length) in extents {
            let end = at.checked_add(length as usize).ok_or(EINVAL)?;
            if end > out.len() {
                return Err(EINVAL);
            }
            read_at_exact(file, offset, &mut out[at..end])?;
            at = end;
        }
        if at != out.len() {
            return Err(EINVAL);
        }
        Ok(())
    }
}

impl SourceStream for FileStream {
    fn open(&mut self) -> Result<(), i32> {
        let file = File::open(&self.path).map_err(|e| errno(&e, EINVAL))?;
        self.file = Some(file);
        Ok(())
    }

    fn size(&mut self) -> Result<u64, i32> {
        let file = self.file.as_mut().ok_or(EINVAL)?;
        file.seek(SeekFrom::End(0)).map_err(|e| errno(&e, EINVAL))
    }

    fn read(&self, extents: &[(u64, u64)], out: &mut [u8]) -> Result<(), i32> {
        let result = self.read_into(extents, out);
        if result.is_err() {
            out.fill(0);
        }
        result
    }

    /// The `SEEK_HOLE`/`SEEK_DATA` holes of every requested extent, merged
    /// and offset ascending. A filesystem that does not track holes reports
    /// none (every queried extent is data up to its end), and a failed
    /// query is `-errno`, which the `raw` codec turns into "all DATA".
    fn list_sparse(&self, extents: &[(u64, u64)]) -> Result<Vec<(u64, u64)>, i32> {
        let file = self.file.as_ref().ok_or(EINVAL)?;
        let mut holes = Vec::new();
        for &(offset, length) in extents {
            let end = offset.checked_add(length).ok_or(EINVAL)?;
            holes.extend(holes_of(file, offset, end)?);
        }
        Ok(merge_intervals(&holes))
    }

    fn close(&mut self) -> i32 {
        self.file = None;
        0
    }
}

/// The holes in `[start, end)` of one open file, offset ascending.
///
/// `SEEK_DATA` moves to the next data byte, `SEEK_HOLE` to the next hole;
/// `-ENXIO` from `SEEK_DATA` means "no data at or after `start`", so the
/// rest of the range is a hole. A filesystem that reports the current
/// offset for `SEEK_HOLE` (no hole support) ends the walk, leaving the rest
/// DATA.
fn holes_of(file: &File, start: u64, end: u64) -> Result<Vec<(u64, u64)>, i32> {
    let fd = file.as_raw_fd();
    let mut holes = Vec::new();
    let mut at = start;
    while at < end {
        let data = match seek(fd, at, libc::SEEK_DATA) {
            Ok(data) => data,
            Err(errno) if errno == -libc::ENXIO => {
                holes.push((at, end));
                break;
            }
            Err(errno) => return Err(errno),
        };
        if data >= end {
            holes.push((at, end));
            break;
        }
        if data > at {
            holes.push((at, data));
        }
        match seek(fd, data, libc::SEEK_HOLE) {
            // A hole that starts at the data byte means the filesystem has
            // no hole information for it; everything left is DATA.
            Ok(hole) if hole <= data => break,
            Ok(hole) => at = hole.min(end),
            Err(errno) => return Err(errno),
        }
    }
    Ok(holes)
}

/// One `lseek` as a byte offset; an offset beyond `off_t` is `-EINVAL`, any
/// other failure its `-errno`.
fn seek(fd: std::os::fd::RawFd, offset: u64, whence: libc::c_int) -> Result<u64, i32> {
    let offset = libc::off_t::try_from(offset).map_err(|_| EINVAL)?;
    let result = unsafe { libc::lseek(fd, offset, whence) };
    if result < 0 {
        Err(errno(&std::io::Error::last_os_error(), EIO))
    } else {
        Ok(result as u64)
    }
}

/// One exact-length read at `offset`; a short read or EOF is `-ERANGE`
/// (never `-ENOENT`), any other error `-errno` (`-EIO`, `-EISDIR`, ...).
fn read_at_exact(file: &File, offset: u64, out: &mut [u8]) -> Result<(), i32> {
    let mut done = 0usize;
    while done < out.len() {
        match file.read_at(&mut out[done..], offset.saturating_add(done as u64)) {
            Ok(0) => return Err(ERANGE),
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(ERANGE),
            Err(e) => return Err(errno(&e, EIO)),
        }
    }
    Ok(())
}

/// `-errno` of a raw OS error, `fallback` when the error carries none.
fn errno(e: &std::io::Error, fallback: i32) -> i32 {
    e.raw_os_error().map_or(fallback, |n| -n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration_source::testutil;

    #[test]
    fn open_missing_path_is_enoent() {
        let dir = testutil::temp_dir("file-missing");
        let mut stream = FileStream::new(&dir.as_ref().join("absent").to_string_lossy());
        assert_eq!(stream.open(), Err(-2));
    }

    #[test]
    fn size_and_exact_reads() {
        let dir = testutil::temp_dir("file-reads");
        let path = testutil::write(&dir, "data.bin", &[1u8; 100]);
        let mut stream = FileStream::new(&path);
        stream.open().expect("open");
        assert_eq!(stream.size(), Ok(100));
        // One extent.
        let mut out = [0u8; 4];
        assert_eq!(stream.read(&[(10, 4)], &mut out), Ok(()));
        assert_eq!(out, [1, 1, 1, 1]);
        // Extents concatenate in list order, unsorted offsets included.
        let mut out = [0u8; 3];
        assert_eq!(stream.read(&[(99, 1), (0, 2)], &mut out), Ok(()));
        assert_eq!(out, [1, 1, 1]);
        // A zero-length extent is a no-op.
        assert_eq!(stream.read(&[(5, 0)], &mut []), Ok(()));
        // EOF exactly at the end is -ERANGE.
        assert_eq!(stream.read(&[(100, 1)], &mut [0]), Err(-34));
        // A read past EOF is -ERANGE and clears the output.
        let mut out = [7u8; 4];
        assert_eq!(stream.read(&[(98, 4)], &mut out), Err(-34));
        assert_eq!(out, [0, 0, 0, 0]);
        // A mismatched output length is -EINVAL.
        assert_eq!(stream.read(&[(0, 4)], &mut [0; 3]), Err(-22));
        assert_eq!(stream.close(), 0);
        assert_eq!(stream.close(), 0);
        // After close the descriptor is released.
        assert_eq!(stream.size(), Err(-22));
        assert_eq!(stream.read(&[(0, 1)], &mut [0]), Err(-22));
    }

    #[test]
    fn directory_read_fails_with_eisdir() {
        // Spec vector 9 (execute part): a directory opens read-only and its
        // first data read fails with -EISDIR. The prepare-time size of a
        // directory fd is kernel dependent (`SEEK_END` may fail `-EINVAL`),
        // so it is not asserted here (spec OPEN).
        let dir = testutil::temp_dir("file-directory");
        let sub = dir.as_ref().join("subdir");
        std::fs::create_dir_all(&sub).expect("subdir");
        let mut stream = FileStream::new(&sub.to_string_lossy());
        stream.open().expect("directory open");
        assert_eq!(stream.read(&[(0, 1)], &mut [0]), Err(-21));
        stream.close();
    }

    /// Write `bytes` at `offset`, leaving everything before it a hole.
    fn write_at(file: &File, offset: u64, bytes: &[u8]) {
        file.write_all_at(bytes, offset).expect("write fixture");
    }

    /// One sparse fixture: 4096 bytes of data, a hole, then data again.
    fn sparse_stream(name: &str) -> (testutil::TempDir, FileStream, u64) {
        let dir = testutil::temp_dir(name);
        let path = dir.as_ref().join("sparse.bin");
        let file = File::create(&path).expect("fixture");
        write_at(&file, 0, &[0x41u8; 4096]);
        write_at(&file, 65536, &[0x42u8; 4096]);
        file.set_len(69632).expect("truncate");
        let mut stream = FileStream::new(path.to_str().expect("utf-8 path"));
        stream.open().expect("open");
        (dir, stream, 69632)
    }

    #[test]
    fn list_sparse_reports_the_holes_of_a_sparse_file() {
        let (_dir, mut stream, size) = sparse_stream("file-holes");
        assert_eq!(stream.size(), Ok(size));
        let holes = stream.list_sparse(&[(0, size)]).expect("listing");
        if holes.is_empty() {
            // A filesystem that does not track holes (observed on APFS)
            // reports the whole range as data; the codec then imports it
            // thick, which is content-identical.
            assert_eq!(stream.list_sparse(&[(2048, 2048)]), Ok(Vec::new()));
            return;
        }
        // The interior hole only: the trailing bytes are allocated data.
        assert_eq!(holes, vec![(4096, 65536)]);
        // Clipped to the requested extents, in list order.
        assert_eq!(stream.list_sparse(&[(2048, 2048)]), Ok(Vec::new()));
        assert_eq!(stream.list_sparse(&[(0, 8192)]), Ok(vec![(4096, 8192)]));
        assert_eq!(
            stream.list_sparse(&[(0, 4096), (65536, 4096)]),
            Ok(Vec::new())
        );
        // A zero-length extent asks nothing.
        assert_eq!(stream.list_sparse(&[(4096, 0)]), Ok(Vec::new()));
        assert_eq!(stream.list_sparse(&[]), Ok(Vec::new()));
    }

    #[test]
    fn list_sparse_reports_an_all_hole_file_and_none_for_a_dense_one() {
        let dir = testutil::temp_dir("file-holes-edge");
        let hole_path = dir.as_ref().join("hole.bin");
        let hole = File::create(&hole_path).expect("hole fixture");
        hole.set_len(8192).expect("truncate");
        let mut hole_stream = FileStream::new(hole_path.to_str().expect("utf-8 path"));
        hole_stream.open().expect("open");
        // Hole tracking is filesystem dependent; a filesystem without it
        // reports no hole (the `file-holes` test covers the tracked case).
        let all_hole = hole_stream.list_sparse(&[(0, 8192)]).expect("listing");
        assert!(
            all_hole.is_empty() || all_hole == vec![(0, 8192)],
            "{all_hole:?}"
        );
        if all_hole == vec![(0, 8192)] {
            assert_eq!(
                hole_stream.list_sparse(&[(1024, 1024)]),
                Ok(vec![(1024, 2048)])
            );
        }

        let dense = testutil::write(&dir, "dense.bin", &[7u8; 8192]);
        let mut dense_stream = FileStream::new(&dense);
        dense_stream.open().expect("open");
        assert_eq!(dense_stream.list_sparse(&[(0, 8192)]), Ok(Vec::new()));
        // After close there is no descriptor to ask.
        dense_stream.close();
        assert_eq!(dense_stream.list_sparse(&[(0, 1)]), Err(-22));
    }
}
