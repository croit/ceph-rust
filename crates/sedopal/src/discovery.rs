// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Level 0 Discovery parser (TCG Core spec, `IOC_OPAL_DISCOVERY`).
//!
//! The response is a 48-byte Level 0 header followed by a sequence of feature descriptors. Each descriptor
//! is `[feature code:u16 be][version:u8][length:u8][data: length bytes]`. Feature codes and the Locking and
//! BlockSID flag bits follow the TCG Opal SSC feature set definitions.

use std::fmt;

/// Size of the opaque Level 0 Discovery header that precedes the feature descriptors.
pub const DISCOVERY_HEADER_LEN: usize = 48;

/// Feature code constants (TCG Core spec).
const FC_TPER: u16 = 0x0001;
const FC_LOCKING: u16 = 0x0002;
const FC_ENTERPRISE: u16 = 0x0100;
const FC_OPAL1: u16 = 0x0200;
const FC_OPAL2: u16 = 0x0203;
const FC_OPALITE: u16 = 0x0301;
const FC_PYRITE1: u16 = 0x0302;
const FC_PYRITE2: u16 = 0x0303;
const FC_RUBY: u16 = 0x0304;
const FC_BLOCK_SID: u16 = 0x0402;
const FC_NS_LOCKING: u16 = 0x0403;

/// Locking feature descriptor flag bits (data byte 0).
const LOCKING_SUPPORTED: u8 = 0x01;
const LOCKING_ENABLED: u8 = 0x02;
const LOCKING_LOCKED: u8 = 0x04;
const LOCKING_MEDIA_ENCRYPTION: u8 = 0x08;
const LOCKING_MBR_ENABLED: u8 = 0x10;
const LOCKING_MBR_DONE: u8 = 0x20;

/// BlockSID feature descriptor flag bits (data byte 0): bit 0 = SID Value State (the SID PIN differs from the MSID),
/// bit 1 = SID Authentication Blocked State.
const BLOCK_SID_SID_VALUE_DIFFERS: u8 = 0x01;
const BLOCK_SID_SID_BLOCKED: u8 = 0x02;

/// A parse failure of the Level 0 Discovery bytes.
#[derive(Debug)]
pub enum DiscoveryError {
    /// Fewer than [`DISCOVERY_HEADER_LEN`] bytes: no complete header.
    ShortHeader,
    /// A feature descriptor's declared length overruns the buffer.
    Truncated { code: u16, need: usize, have: usize },
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DiscoveryError::ShortHeader => {
                write!(f, "Level 0 Discovery shorter than the 48-byte header")
            }
            DiscoveryError::Truncated { code, need, have } => write!(
                f,
                "Level 0 Discovery feature 0x{code:04x} truncated (need {need} bytes, have {have})"
            ),
        }
    }
}

impl std::error::Error for DiscoveryError {}

/// The Locking feature descriptor (0x0002) flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LockingFeatures {
    pub supported: bool,
    pub enabled: bool,
    pub locked: bool,
    pub media_encryption: bool,
    pub mbr_enabled: bool,
    pub mbr_done: bool,
}

/// The BlockSID feature descriptor (0x0402) state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockSidFeatures {
    /// Firmware/BIOS has blocked SID authentication (spec c.0: refuse, never retry).
    pub sid_blocked: bool,
    /// SID Value State: the SID PIN is no longer the MSID (the drive has been taken into ownership). Lets the factory
    /// preflight (spec c.1 step 4) see ownership without any authentication.
    pub sid_value_differs: bool,
}

/// The parsed Level 0 Discovery feature set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovery {
    pub tper: bool,
    pub locking: Option<LockingFeatures>,
    pub opal2: bool,
    pub opal1: bool,
    pub enterprise: bool,
    pub ruby: bool,
    pub opalite: bool,
    pub pyrite: bool,
    pub block_sid: Option<BlockSidFeatures>,
    pub configurable_ns_locking: bool,
}

impl Discovery {
    /// A canonical Opal 2 discovery: TPer + Locking (supported, media-encrypting) + Opal 2. The baseline
    /// for tests and for a freshly attached, never-configured drive.
    pub fn opal2() -> Self {
        Self {
            tper: true,
            locking: Some(LockingFeatures {
                supported: true,
                media_encryption: true,
                ..Default::default()
            }),
            opal2: true,
            configurable_ns_locking: true,
            ..Default::default()
        }
    }

    /// Definition of "Opal 2 capable" for the read-only INFO hint: the drive reports Opal 2 and a Locking feature that
    /// is supported. Says nothing about whether a Locking SP is provisioned or enabled.
    pub fn opal2_capable(&self) -> bool {
        self.opal2 && self.locking.is_some_and(|l| l.supported)
    }

    /// Parse Level 0 Discovery bytes (the raw `IOC_OPAL_DISCOVERY` buffer, trimmed to the returned size).
    pub fn parse(buf: &[u8]) -> Result<Self, DiscoveryError> {
        if buf.len() < DISCOVERY_HEADER_LEN {
            return Err(DiscoveryError::ShortHeader);
        }
        // The Level 0 header's first 4 bytes (BE) are the length of the data following that field, so the
        // total length is that + 4. Bytes past `end` are padding/junk and must not be parsed.
        let declared = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let end = (declared + 4).min(buf.len());
        let mut d = Self::default();
        let mut off = DISCOVERY_HEADER_LEN;
        while off + 4 <= end {
            let code = u16::from_be_bytes([buf[off], buf[off + 1]]);
            let len = buf[off + 3] as usize;
            let desc_end = off + 4 + len;
            if desc_end > end {
                return Err(DiscoveryError::Truncated {
                    code,
                    need: desc_end,
                    have: end,
                });
            }
            d.apply(code, &buf[off + 4..desc_end]);
            off = desc_end;
        }
        Ok(d)
    }

    fn apply(&mut self, code: u16, data: &[u8]) {
        match code {
            FC_TPER => self.tper = true,
            FC_LOCKING => {
                if let Some(flags) = data.first() {
                    self.locking = Some(LockingFeatures {
                        supported: flags & LOCKING_SUPPORTED != 0,
                        enabled: flags & LOCKING_ENABLED != 0,
                        locked: flags & LOCKING_LOCKED != 0,
                        media_encryption: flags & LOCKING_MEDIA_ENCRYPTION != 0,
                        mbr_enabled: flags & LOCKING_MBR_ENABLED != 0,
                        mbr_done: flags & LOCKING_MBR_DONE != 0,
                    });
                }
            }
            FC_ENTERPRISE => self.enterprise = true,
            FC_OPAL1 => self.opal1 = true,
            FC_OPAL2 => self.opal2 = true,
            FC_OPALITE => self.opalite = true,
            FC_PYRITE1 | FC_PYRITE2 => self.pyrite = true,
            FC_RUBY => self.ruby = true,
            FC_BLOCK_SID => {
                if let Some(flags) = data.first() {
                    self.block_sid = Some(BlockSidFeatures {
                        sid_blocked: flags & BLOCK_SID_SID_BLOCKED != 0,
                        sid_value_differs: flags & BLOCK_SID_SID_VALUE_DIFFERS != 0,
                    });
                }
            }
            FC_NS_LOCKING => self.configurable_ns_locking = true,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build the 48-byte header followed by `descriptors`, each `[code_hi, code_lo, 0x00, len, data..]`.
    fn discovery(descriptors: &[Vec<u8>]) -> Vec<u8> {
        let mut buf = vec![0u8; DISCOVERY_HEADER_LEN];
        // Header length field (bytes 0..4) = length of the data following it = (header - 4) + descriptors.
        let body: Vec<u8> = descriptors.iter().flatten().copied().collect();
        let declared = (DISCOVERY_HEADER_LEN - 4 + body.len()) as u32;
        buf[0..4].copy_from_slice(&declared.to_be_bytes());
        buf.extend_from_slice(&body);
        buf
    }

    fn feat(code: u16, data: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + data.len());
        v.extend_from_slice(&code.to_be_bytes());
        v.push(0x00); // version/reserved
        v.push(data.len() as u8);
        v.extend_from_slice(data);
        v
    }

    #[test]
    fn parses_opal2_with_locking() {
        let buf = discovery(&[
            feat(0x0001, &[0x01]),
            feat(0x0002, &[0x0f, 0, 0]),
            feat(0x0203, &[0x00]),
        ]);
        let d = Discovery::parse(&buf).unwrap();
        assert!(d.tper);
        assert!(d.opal2);
        assert!(!d.opal1 && !d.enterprise && !d.ruby && !d.opalite && !d.pyrite);
        let l = d.locking.unwrap();
        assert!(l.supported && l.enabled && l.locked && l.media_encryption && !l.mbr_enabled);
        assert!(d.block_sid.is_none());
        assert!(!d.configurable_ns_locking);
    }

    #[test]
    fn parses_each_refused_ssc_by_name() {
        let ent = Discovery::parse(&discovery(&[feat(0x0100, &[0])])).unwrap();
        assert!(ent.enterprise && !ent.opal2);
        let opal1 = Discovery::parse(&discovery(&[feat(0x0200, &[0])])).unwrap();
        assert!(opal1.opal1 && !opal1.opal2);
        let ruby = Discovery::parse(&discovery(&[feat(0x0304, &[0])])).unwrap();
        assert!(ruby.ruby);
        let opalite = Discovery::parse(&discovery(&[feat(0x0301, &[0])])).unwrap();
        assert!(opalite.opalite);
        let pyrite = Discovery::parse(&discovery(&[feat(0x0303, &[0])])).unwrap();
        assert!(pyrite.pyrite);
    }

    #[test]
    fn parses_block_sid_and_ns_locking() {
        let blocked = Discovery::parse(&discovery(&[feat(0x0402, &[0x02, 0x00])])).unwrap();
        assert!(blocked.block_sid.unwrap().sid_blocked);
        assert!(!blocked.block_sid.unwrap().sid_value_differs);
        let clear = Discovery::parse(&discovery(&[feat(0x0402, &[0x00, 0x01])])).unwrap();
        assert!(!clear.block_sid.unwrap().sid_blocked);
        assert!(!clear.block_sid.unwrap().sid_value_differs);
        // SID Value State (bit 0): the SID is no longer the MSID.
        let owned = Discovery::parse(&discovery(&[feat(0x0402, &[0x01, 0x00])])).unwrap();
        assert!(owned.block_sid.unwrap().sid_value_differs);
        assert!(!owned.block_sid.unwrap().sid_blocked);
        let ns = Discovery::parse(&discovery(&[feat(0x0403, &[0])])).unwrap();
        assert!(ns.configurable_ns_locking);
    }

    #[test]
    fn opal2_capable_needs_opal2_and_a_supported_locking_feature() {
        // Opal 2 + Locking supported: the INFO-hint definition of capable.
        let capable = Discovery::parse(&discovery(&[
            feat(0x0001, &[0x01]),
            feat(0x0002, &[0x01, 0, 0]),
            feat(0x0203, &[0x00]),
        ]))
        .unwrap();
        assert!(capable.opal2_capable());
        assert!(Discovery::opal2().opal2_capable());
        // Opal 2 without any Locking feature.
        let no_locking =
            Discovery::parse(&discovery(&[feat(0x0001, &[0x01]), feat(0x0203, &[0x00])])).unwrap();
        assert!(!no_locking.opal2_capable());
        // A Locking feature that is present but not supported.
        let unsupported = Discovery::parse(&discovery(&[
            feat(0x0002, &[0x00, 0, 0]),
            feat(0x0203, &[0x00]),
        ]))
        .unwrap();
        assert!(!unsupported.opal2_capable());
        // No Opal 2 (Opal 1 only) with a supported Locking feature.
        let opal1 = Discovery::parse(&discovery(&[
            feat(0x0002, &[0x01, 0, 0]),
            feat(0x0200, &[0x00]),
        ]))
        .unwrap();
        assert!(!opal1.opal2_capable());
    }

    #[test]
    fn short_buffer_is_an_error() {
        assert!(matches!(
            Discovery::parse(&[0u8; 10]),
            Err(DiscoveryError::ShortHeader)
        ));
    }

    #[test]
    fn truncated_descriptor_is_an_error() {
        // Header declares a total larger than the buffer, and a Locking descriptor overruns the buffer end.
        let mut buf = vec![0u8; DISCOVERY_HEADER_LEN];
        let declared = (DISCOVERY_HEADER_LEN - 4 + 64) as u32;
        buf[0..4].copy_from_slice(&declared.to_be_bytes());
        buf.extend_from_slice(&0x0002u16.to_be_bytes());
        buf.push(0x00);
        buf.push(13); // Locking data length 13, but the buffer ends right after
        buf.push(0x0b);
        assert!(matches!(
            Discovery::parse(&buf),
            Err(DiscoveryError::Truncated { code: 0x0002, .. })
        ));
    }

    #[test]
    fn trailing_zero_padding_is_ignored() {
        let mut buf = discovery(&[feat(0x0203, &[0x00])]);
        buf.extend_from_slice(&[0u8; 8]);
        assert!(Discovery::parse(&buf).unwrap().opal2);
    }

    #[test]
    fn junk_past_declared_length_is_not_parsed() {
        // A valid Opal2 stream followed by junk that looks like an Enterprise (0x0100) descriptor must not
        // be parsed: the descriptor walk is bounded by the header length field.
        let mut buf = discovery(&[feat(0x0203, &[0x00])]);
        buf.extend_from_slice(&feat(0x0100, &[0x00]));
        let d = Discovery::parse(&buf).unwrap();
        assert!(d.opal2);
        assert!(!d.enterprise);
    }
}
