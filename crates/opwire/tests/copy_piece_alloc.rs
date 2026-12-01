// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! One copy chunk crosses the copy wire without a payload copy: the source splices its store read buffers into the
//! `object_copy_data_t` (no re-encode) and the destination decodes the chunk back as slices of the reply (no `to_vec`).
use bytes::Bytes;
use opwire::{CopyCursor, CopyData};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

#[derive(Clone, Copy, Default, Debug)]
struct Counts {
    allocations: usize,
    /// Allocations of a megabyte or more: what copying one chunk of a real object costs.
    large: usize,
}
thread_local! {
    static ACTIVE: Cell<Option<Counts>> = const { Cell::new(None) };
}
const LARGE: usize = 1 << 20;
struct Counting;
fn record(size: usize) {
    let _ = ACTIVE.try_with(|active| {
        if let Some(mut count) = active.get() {
            count.allocations += 1;
            if size >= LARGE {
                count.large += 1;
            }
            active.set(Some(count));
        }
    });
}
// SAFETY: every operation delegates unchanged pointer/layout contracts to the
// system allocator. The per-thread const Cell neither allocates nor recurses.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record(size);
        unsafe { System.realloc(pointer, layout, size) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}
#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn count<T>(call: impl FnOnce() -> T) -> (T, Counts) {
    ACTIVE.with(|active| {
        assert!(active.get().is_none());
        active.set(Some(Counts::default()));
    });
    let v = call();
    (v, ACTIVE.with(|active| active.take().unwrap()))
}

#[test]
fn a_chunk_crosses_the_copy_wire_without_a_payload_copy() {
    const CHUNK: usize = 4 << 20;
    // one chunk as the source's store hands it out: two shared read buffers
    let parts = [
        Bytes::from(vec![7u8; CHUNK / 2]),
        Bytes::from(vec![9u8; CHUNK / 2]),
    ];
    let mut out = CopyData {
        size: CHUNK as u64,
        cursor: CopyCursor {
            attr_complete: true,
            data_offset: CHUNK as u64,
            data_complete: true,
            omap_offset: Vec::new(),
            omap_complete: true,
        },
        ..Default::default()
    };
    // the copied form (what a peer expects on the wire) and the reply's data segment built from the spliced pieces
    out.data = Bytes::from([parts[0].as_ref(), parts[1].as_ref()].concat());
    let plain = denc::to_vec(&out).unwrap();
    let ((inline, runs), enc) =
        count(|| denc::encode_exact_rope(u64::MAX, |e| out.encode_parts(e, &parts)).unwrap());
    assert_eq!(runs.len(), parts.len(), "one run per read buffer");
    assert_eq!(enc.large, 0, "the chunk is spliced by reference: {enc:?}");
    let mut flat = Vec::with_capacity(plain.len());
    let mut pos = 0;
    for (at, run) in &runs {
        flat.extend_from_slice(&inline[pos..*at]);
        flat.extend_from_slice(run);
        pos = *at;
    }
    flat.extend_from_slice(&inline[pos..]);
    assert!(flat == plain, "the spliced encoding is not the wire form");

    // destination: the decode shares the reply buffer the transport delivered
    let reply = Bytes::from(flat);
    let (d, dec) = count(|| CopyData::from_shared(&reply).unwrap());
    assert_eq!(dec.large, 0, "the chunk is a slice of the reply: {dec:?}");
    let (lo, hi) = (
        reply.as_ptr() as usize,
        reply.as_ptr() as usize + reply.len(),
    );
    let p = d.data.as_ptr() as usize;
    assert!(lo <= p && p + d.data.len() <= hi, "the payload was copied");
    assert!(d.data == out.data && d.omap_data == out.omap_data);
    assert_eq!(d.cursor, out.cursor);
    println!(
        "copy chunk {CHUNK}B: encode {enc:?}, decode {dec:?}, {} reply pieces",
        runs.len()
    );
}
