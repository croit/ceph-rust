// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Lab / test backends of [`BlockSink`] + [`ChunkRead`] (feature `lab`, tests): [`MemBlocks`] (RAM, for
//! microbenchmarks and write-amplification sims), [`WarmMeta`] (a [`MemBlocks`] whose run meta pages are cached, the
//! data reads counted apart) and [`SimBlocks`] (the store's [`SimDev`] with its crash and corruption injection, driven
//! synchronously by a [`SimClock`]).

use super::{BlockSink, ChunkRead, ExtMap};
use crate::dev::{BlockDev, Clock, SimClock, SimDev};
use crate::{BLK, StoreError};
use bytes::Bytes;
use std::collections::BTreeMap;

/// RAM block store: extents as written, bump allocation, byte counters.
#[derive(Debug, Default)]
pub struct MemBlocks {
    ext: BTreeMap<u64, Bytes>,
    next: u64,
    /// Bytes written / read through the traits.
    pub written: u64,
    pub read: u64,
    /// Read calls.
    pub reads: u64,
    /// Blocks currently allocated.
    pub live_blocks: u64,
}

impl MemBlocks {
    pub fn new() -> MemBlocks {
        MemBlocks::default()
    }
    /// Release an extent (after a merge was installed).
    pub fn free(&mut self, blk: u64, nblk: u32) {
        self.ext.remove(&blk).expect("free of an unknown extent");
        self.live_blocks -= nblk as u64;
    }
}

impl BlockSink for MemBlocks {
    fn alloc(&mut self, nblk: u32) -> Result<u64, StoreError> {
        let b = self.next;
        self.next += nblk as u64;
        self.live_blocks += nblk as u64;
        Ok(b)
    }
    fn write(&mut self, blk: u64, data: Vec<u8>, _crcs: &[u32]) -> Result<(), StoreError> {
        debug_assert_eq!(data.len() % BLK, 0);
        self.written += data.len() as u64;
        self.ext.insert(blk, Bytes::from(data));
        Ok(())
    }
    fn sync(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
}

/// [`MemBlocks`] with a warm cache of run meta pages: a read inside one of the meta extents `metas` is read once and
/// then answered from memory (checked), every other read is counted in `data_reads` / `data_read` (bytes).
#[derive(Debug)]
pub struct WarmMeta<'a> {
    pub dev: &'a mut MemBlocks,
    /// Meta extents by first block.
    metas: BTreeMap<u64, u32>,
    cached: ExtMap<Bytes>,
    pub data_reads: u64,
    pub data_read: u64,
}

impl<'a> WarmMeta<'a> {
    pub fn new(
        dev: &'a mut MemBlocks,
        metas: impl IntoIterator<Item = (u64, u32)>,
    ) -> WarmMeta<'a> {
        WarmMeta {
            dev,
            metas: metas.into_iter().collect(),
            cached: ExtMap::default(),
            data_reads: 0,
            data_read: 0,
        }
    }
}

impl BlockSink for WarmMeta<'_> {
    fn alloc(&mut self, nblk: u32) -> Result<u64, StoreError> {
        self.dev.alloc(nblk)
    }
    fn write(&mut self, blk: u64, data: Vec<u8>, crcs: &[u32]) -> Result<(), StoreError> {
        self.dev.write(blk, data, crcs)
    }
    fn sync(&mut self) -> Result<(), StoreError> {
        self.dev.sync()
    }
}

impl ChunkRead for WarmMeta<'_> {
    fn read(&mut self, blk: u64, nblk: u32) -> Result<Bytes, StoreError> {
        self.read_checked(blk, nblk).map(|(b, _)| b)
    }
    fn read_checked(&mut self, blk: u64, nblk: u32) -> Result<(Bytes, bool), StoreError> {
        if let Some(b) = self.cached.get(&(blk, nblk)) {
            return Ok((b.clone(), true));
        }
        let meta = self
            .metas
            .range(..=blk)
            .next_back()
            .is_some_and(|(&b, &n)| blk + u64::from(nblk) <= b + u64::from(n));
        if !meta {
            self.data_reads += 1;
            self.data_read += u64::from(nblk) * BLK as u64;
            return self.dev.read(blk, nblk).map(|b| (b, false));
        }
        let b = self.dev.read(blk, nblk)?;
        self.cached.insert((blk, nblk), b.clone());
        Ok((b, false))
    }
}

impl ChunkRead for MemBlocks {
    fn read(&mut self, blk: u64, nblk: u32) -> Result<Bytes, StoreError> {
        let (start, b) = self
            .ext
            .range(..=blk)
            .next_back()
            .ok_or(StoreError::Invalid("read of an unwritten extent"))?;
        let off = (blk - start) as usize * BLK;
        let len = nblk as usize * BLK;
        let result = if off + len <= b.len() {
            b.slice(off..off + len)
        } else {
            if off >= b.len() {
                return Err(StoreError::Invalid("read of an unwritten extent"));
            }
            let mut out = Vec::with_capacity(len);
            out.extend_from_slice(&b[off..]);
            let mut next = *start + (b.len() / BLK) as u64;
            while out.len() < len {
                let fragment = self
                    .ext
                    .get(&next)
                    .filter(|b| !b.is_empty())
                    .ok_or(StoreError::Invalid("read across an unwritten gap"))?;
                let take = fragment.len().min(len - out.len());
                out.extend_from_slice(&fragment[..take]);
                next += (fragment.len() / BLK) as u64;
            }
            Bytes::from(out)
        };
        self.read += len as u64;
        self.reads += 1;
        Ok(result)
    }
}

/// [`SimDev`] block store: blocks `[base, end)` leased by bump allocation; IO split at the device transfer limit;
/// `sync` and `read` drive the device to completion on a virtual clock.
#[derive(Debug)]
pub struct SimBlocks {
    pub dev: SimDev,
    pub clk: SimClock,
    next: u64,
    end: u64,
    lbas_per_blk: u64,
    max_blks: usize,
    inflight: usize,
    tag: u64,
}

impl SimBlocks {
    pub fn new(dev: SimDev, base: u64, end: u64) -> SimBlocks {
        let g = dev.geometry();
        let lbas_per_blk = crate::dev::lbas_per_blk(&g);
        SimBlocks {
            max_blks: crate::dev::max_xfer_blks(&g) as usize,
            dev,
            clk: SimClock::default(),
            next: base,
            end,
            lbas_per_blk,
            inflight: 0,
            tag: 0,
        }
    }

    fn step(&mut self, out: &mut Vec<crate::dev::Completion<Vec<u8>>>) -> Result<(), StoreError> {
        if self.dev.is_dead() {
            return Err(StoreError::Failed);
        }
        let h = self.dev.next_deadline();
        self.clk.idle(h);
        self.dev.poll(self.clk.now(), out);
        for c in out.iter() {
            c.result.map_err(StoreError::Io)?;
        }
        Ok(())
    }

    fn submit(&mut self, write: bool, blk: u64, buf: Vec<u8>) -> Result<(), StoreError> {
        let lba = blk * self.lbas_per_blk;
        self.tag += 1;
        let mut buf = buf;
        loop {
            let r = if write {
                self.dev.submit_write(lba, buf, self.tag)
            } else {
                self.dev.submit_read(lba, buf, self.tag)
            };
            match r {
                Ok(()) => {
                    self.inflight += 1;
                    return Ok(());
                }
                Err(rej) if rej.err == crate::dev::SubmitError::QueueFull => {
                    buf = rej.buf.expect("rejected buffer");
                    let mut out = Vec::new();
                    self.step(&mut out)?;
                    self.inflight -= out.len();
                }
                Err(_) => return Err(StoreError::Failed),
            }
        }
    }
}

impl BlockSink for SimBlocks {
    fn alloc(&mut self, nblk: u32) -> Result<u64, StoreError> {
        if self.next + nblk as u64 > self.end {
            return Err(StoreError::NoSpace);
        }
        self.next += nblk as u64;
        Ok(self.next - nblk as u64)
    }
    fn write(&mut self, blk: u64, data: Vec<u8>, _crcs: &[u32]) -> Result<(), StoreError> {
        for (i, part) in data.chunks(self.max_blks * BLK).enumerate() {
            self.submit(true, blk + (i * self.max_blks) as u64, part.to_vec())?;
        }
        Ok(())
    }
    fn sync(&mut self) -> Result<(), StoreError> {
        while self.inflight > 0 {
            let mut out = Vec::new();
            self.step(&mut out)?;
            self.inflight -= out.len();
        }
        Ok(())
    }
}

impl ChunkRead for SimBlocks {
    fn read(&mut self, blk: u64, nblk: u32) -> Result<Bytes, StoreError> {
        self.sync()?;
        let mut v = Vec::with_capacity(nblk as usize * BLK);
        let mut b = blk;
        let end = blk + nblk as u64;
        while b < end {
            let n = (end - b).min(self.max_blks as u64);
            let buf = self.dev.alloc_buf(n as usize * BLK);
            self.submit(false, b, buf)?;
            let mut got = None;
            while got.is_none() {
                let mut out = Vec::new();
                self.step(&mut out)?;
                self.inflight -= out.len();
                got = out
                    .into_iter()
                    .find(|c| c.tag == self.tag)
                    .and_then(|c| c.buf);
            }
            v.extend_from_slice(&got.expect("read buffer"));
            b += n;
        }
        Ok(Bytes::from(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_across_32_block_write_boundary() {
        let mut d = MemBlocks::new();
        d.write(0, vec![1; 32 * BLK], &[]).unwrap();
        d.write(32, vec![2; 32 * BLK], &[]).unwrap();
        let b = d.read(31, 3).unwrap();
        assert_eq!(&b[..BLK], &[1; BLK]);
        assert_eq!(&b[BLK..], &[2; 2 * BLK]);
        assert_eq!((d.reads, d.read), (1, 3 * BLK as u64));
        d.write(65, vec![3; BLK], &[]).unwrap();
        assert!(d.read(63, 3).is_err());
        assert!(d.read(64, 1).is_err());
        assert_eq!(d.reads, 1);
    }
}
