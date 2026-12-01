// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! OOB delivery wire types (spec ceph-oob-rdma-delivery.md 2.1, 2.3, 2.5): the per-op delivery descriptor that trails
//! an MOSDOp, the per-op result that trails an MOSDOpReply, and the pull record kept in an op's outdata / the PG log.
//! Each is one versioned envelope; a decoder skips unknown tail bytes inside the envelope length, so a later field
//! append inside `ENV(1,1)` stays readable.

use denc::{BufMut, Decode, Decoder, Encode, Encoder, Error, Result};

/// Longest delivery token accepted (`RDMA_TOKEN_MAX_LEN`, spec 2.1).
pub const TOKEN_MAX_LEN: usize = 640;

/// Delivery descriptor request flags (spec 2.1). The values differ from the result flags in [`res_flag`].
pub mod req_flag {
    /// Return CRC-64/NVME of the moved bytes (best effort).
    pub const CRC64NVME: u32 = 0x1;
    /// Set by the client library on a resend whose earlier attempts were all settled (spec 4.3).
    pub const PRIOR_SETTLED: u32 = 0x2;
    /// The op is a WRITE/WRITEFULL whose payload the primary pulls out of the window (spec 3.5). Only meaningful with a
    /// non-empty token.
    pub const PULL: u32 = 0x4;
    /// Return canonical CRC-32C of the moved bytes.
    pub const CRC32C: u32 = 0x8;
    /// Known bits of a read descriptor (spec 2.1).
    pub const READ_KNOWN: u32 = CRC64NVME | PRIOR_SETTLED | CRC32C;
    /// Known bits of a pull descriptor (spec 2.1).
    pub const PULL_KNOWN: u32 = READ_KNOWN | PULL;
}

/// Per-op result flags (spec 2.3). The values differ from the request flags in [`req_flag`].
pub mod res_flag {
    /// The result's `crc64` (and each range's) is valid.
    pub const CRC64NVME: u32 = 0x01;
    /// The moved bytes are one contiguous logical extent whose CRCs combine with neighbours.
    pub const COMBINABLE: u32 = 0x02;
    /// `ranges` is populated.
    pub const RANGES: u32 = 0x04;
    /// No transfer was started for the op and nothing of it reached the window; read data is inline.
    pub const DECLINED: u32 = 0x08;
    /// Every write of the op was delivery-complete before the reply.
    pub const LANDED: u32 = 0x10;
    /// Client library only, never on the wire: an earlier attempt may have started a transfer.
    pub const RESENT: u32 = 0x20;
    /// The result's `crc32c` (and each range's) is valid.
    pub const CRC32C: u32 = 0x40;
}

/// Per-op delivery descriptor of an MOSDOp (upstream `delivery_t`, spec 2.1): `ENV(1,1){ string token;
/// u64 base_offset; u32 flags }`. An empty token means "no request for this op", whatever the flags say.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeliveryDescriptor {
    /// Opaque text naming the registered window; at most [`TOKEN_MAX_LEN`] bytes.
    pub token: Vec<u8>,
    /// Window offset of the op's first byte.
    pub base_offset: u64,
    /// [`req_flag`] bits.
    pub flags: u32,
}

impl DeliveryDescriptor {
    /// A non-empty token: the client requests delivery for this op.
    pub fn requested(&self) -> bool {
        !self.token.is_empty()
    }

    /// The descriptor asks the primary to pull the op's payload out of the window (spec 2.1: only meaningful with a
    /// non-empty token).
    pub fn pulls(&self) -> bool {
        self.requested() && self.flags & req_flag::PULL != 0
    }
}

impl Encode for DeliveryDescriptor {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        if self.token.len() > TOKEN_MAX_LEN {
            return Err(Error::BadValue("delivery token"));
        }
        e.versioned(1, 1, |e| {
            e.bytes(&self.token)?;
            e.u64(self.base_offset)?;
            e.u32(self.flags)
        })
    }
}

impl<'a> Decode<'a> for DeliveryDescriptor {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        d.versioned(1, |d, _| {
            let token = d.bytes()?;
            if token.len() > TOKEN_MAX_LEN {
                return Err(Error::BadValue("delivery token"));
            }
            Ok(DeliveryDescriptor {
                token: token.to_vec(),
                base_offset: d.u64()?,
                flags: d.u32()?,
            })
        })
    }
}

/// One contiguous placed extent of a result (`crc_range_t`, spec 2.3): `ENV(1,1){ u64 ofs; u64 len; u64 crc64;
/// u32 crc32c }`, `ofs` a window offset relative to the token base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CrcRange {
    pub ofs: u64,
    pub len: u64,
    pub crc64: u64,
    pub crc32c: u32,
}

impl Encode for CrcRange {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.versioned(1, 1, |e| {
            e.u64(self.ofs)?;
            e.u64(self.len)?;
            e.u64(self.crc64)?;
            e.u32(self.crc32c)
        })
    }
}

impl<'a> Decode<'a> for CrcRange {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        d.versioned(1, |d, _| {
            Ok(CrcRange {
                ofs: d.u64()?,
                len: d.u64()?,
                crc64: d.u64()?,
                crc32c: d.u32()?,
            })
        })
    }
}

/// Per-op result of an MOSDOpReply (upstream `oob_result_t`, spec 2.3): `ENV(1,1){ u64 bytes; u64 crc64; u32 flags;
/// vector<crc_range_t> ranges; u32 crc32c }`. Bytes = 0 means the op was served inline.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OobResult {
    /// Bytes of the op moved out of band.
    pub bytes: u64,
    /// Canonical CRC-64/NVME of exactly the moved bytes, valid with [`res_flag::CRC64NVME`].
    pub crc64: u64,
    /// [`res_flag`] bits.
    pub flags: u32,
    /// One entry per contiguous placed extent, valid with [`res_flag::RANGES`].
    pub ranges: Vec<CrcRange>,
    /// Canonical CRC-32C of exactly the moved bytes, valid with [`res_flag::CRC32C`].
    pub crc32c: u32,
}

impl Encode for OobResult {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.versioned(1, 1, |e| {
            e.u64(self.bytes)?;
            e.u64(self.crc64)?;
            e.u32(self.flags)?;
            self.ranges.encode(e)?;
            e.u32(self.crc32c)
        })
    }
}

impl<'a> Decode<'a> for OobResult {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        d.versioned(1, |d, _| {
            Ok(OobResult {
                bytes: d.u64()?,
                crc64: d.u64()?,
                flags: d.u32()?,
                ranges: Vec::decode(d)?,
                crc32c: d.u32()?,
            })
        })
    }
}

/// Pull record of a successful pull (spec 2.5): `ENV(1,1){ u64 bytes; u32 flags; u64 crc64; u32 crc32c }`, 30 bytes
/// on the wire (the field order differs from [`OobResult`]). It travels verbatim in the WRITE op's outdata and in the
/// PG log's `op_returns`; replicas forward it without interpreting it.
///
/// A record is valid only with `bytes > 0` and flags from [`PullRecord::FLAGS`]; anything else is not a record, which
/// [`Decode`] reports as an error (the caller treats that as "no record").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PullRecord {
    pub bytes: u64,
    /// [`res_flag::COMBINABLE`], [`res_flag::RANGES`], [`res_flag::CRC64NVME`], [`res_flag::CRC32C`] only.
    pub flags: u32,
    pub crc64: u64,
    pub crc32c: u32,
}

impl PullRecord {
    /// Encoded size of one record (spec 2.5: 30 bytes).
    pub const ENCODED_LEN: usize = 30;
    /// The only flags a record may carry.
    pub const FLAGS: u32 =
        res_flag::COMBINABLE | res_flag::RANGES | res_flag::CRC64NVME | res_flag::CRC32C;

    /// A valid record: bytes were moved out of band and the flags are the record's own set. With
    /// [`res_flag::RANGES`] the implied single range is `{ ofs = descriptor base_offset, len = bytes, crc64, crc32c }`.
    pub fn is_valid(&self) -> bool {
        self.bytes > 0 && self.flags & !Self::FLAGS == 0
    }
}

impl Encode for PullRecord {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.versioned(1, 1, |e| {
            e.u64(self.bytes)?;
            e.u32(self.flags)?;
            e.u64(self.crc64)?;
            e.u32(self.crc32c)
        })
    }
}

/// A record that is not valid (bytes 0, a foreign flag bit, a truncated envelope) is an error: it is not a record.
impl<'a> Decode<'a> for PullRecord {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        let record = d.versioned(1, |d, _| {
            Ok(PullRecord {
                bytes: d.u64()?,
                flags: d.u32()?,
                crc64: d.u64()?,
                crc32c: d.u32()?,
            })
        })?;
        if !record.is_valid() {
            return Err(Error::BadValue("pull record"));
        }
        Ok(record)
    }
}
