// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The seven `lock` op structs and the two stored/reply structs (spec 9.3, spec/cls_lock.md s2):
//! one denc codec for the client ([`crate::Request`]) and the OSD class, so a layout change is
//! made once.
//!
//! Every struct is one envelope `u8 version 1, u8 compat 1, u32 body length` with its fields in
//! declaration order; the decoder accepts a newer version (unread body bytes skipped) and rejects
//! an older one.

use denc::types::{EntityAddr, EntityName, UTime};
use denc::{BufMut, Decode, Decoder, Encode, Encoder};
use std::collections::BTreeMap;

macro_rules! enveloped {
    ($(#[$m:meta])* $name:ident { $($(#[$fm:meta])* $f:ident : $t:ty),* $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name { $($(#[$fm])* pub $f: $t),* }
        impl Encode for $name {
            fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> denc::Result<()> {
                e.versioned(1, 1, |e| { $(self.$f.encode(e)?;)* Ok(()) })
            }
        }
        impl<'a> Decode<'a> for $name {
            fn decode(d: &mut Decoder<'a>) -> denc::Result<Self> {
                d.versioned_min(1, 1, |d, _| Ok($name { $($f: <$t>::decode(d)?),* }))
            }
        }
    };
}

/// `rados::cls::lock::locker_id_t`: (locker entity, cookie). Ordered (type, num, cookie).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct LockerId {
    pub locker: EntityName,
    pub cookie: Vec<u8>,
}

impl Encode for LockerId {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> denc::Result<()> {
        e.versioned(1, 1, |e| {
            self.locker.encode(e)?;
            self.cookie.encode(e)
        })
    }
}

impl<'a> Decode<'a> for LockerId {
    fn decode(d: &mut Decoder<'a>) -> denc::Result<Self> {
        d.versioned_min(1, 1, |d, _| {
            Ok(Self {
                locker: EntityName::decode(d)?,
                cookie: Vec::decode(d)?,
            })
        })
    }
}

enveloped! {
    /// `locker_info_t` (featured: addr form follows MSG_ADDR2).
    LockerInfo {
        /// Absolute expiration; zero = never.
        expiration: UTime,
        addr: EntityAddr,
        description: Vec<u8>,
    }
}

enveloped! {
    /// `lock_info_t` (the stored xattr value) == `cls_lock_get_info_reply` body layout.
    LockInfo {
        lockers: BTreeMap<LockerId, LockerInfo>,
        lock_type: u8,
        tag: Vec<u8>,
    }
}

/// `cls_lock_get_info_reply`: same layout as [`LockInfo`].
pub type GetInfoReply = LockInfo;

enveloped!(
    /// `cls_lock_lock_op`
    LockOp {
        name: Vec<u8>,
        ty: u8,
        cookie: Vec<u8>,
        tag: Vec<u8>,
        description: Vec<u8>,
        duration: UTime,
        flags: u8,
    }
);
enveloped!(
    /// `cls_lock_unlock_op`
    UnlockOp { name: Vec<u8>, cookie: Vec<u8> }
);
enveloped!(
    /// `cls_lock_break_op`
    BreakOp {
        name: Vec<u8>,
        locker: EntityName,
        cookie: Vec<u8>,
    }
);
enveloped!(
    /// `cls_lock_get_info_op`
    GetInfoOp { name: Vec<u8> }
);
enveloped!(
    /// `cls_lock_list_locks_reply`
    ListLocksReply { locks: Vec<Vec<u8>> }
);
enveloped!(
    /// `cls_lock_assert_op`
    AssertOp {
        name: Vec<u8>,
        ty: u8,
        cookie: Vec<u8>,
        tag: Vec<u8>,
    }
);
enveloped!(
    /// `cls_lock_set_cookie_op`
    SetCookieOp {
        name: Vec<u8>,
        ty: u8,
        cookie: Vec<u8>,
        tag: Vec<u8>,
        new_cookie: Vec<u8>,
    }
);
