// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Ceph's cls `lock` class codec
//! (doc/spec/rados-abi/libradosstriper.md section 9.3): the one wire codec
//! shared by rustyrados, rustyrbd, libradosstriper and the OSD class.
//!
//! Requests are the input payloads of the seven class methods. Replies are the
//! `get_info` and `list_locks` payloads; their decoders follow the reference
//! acceptance rules: a newer envelope version is accepted, bytes left inside
//! an envelope are skipped, bytes after the reply are ignored, and a repeated
//! locker key keeps the later value. Anything else malformed is an error.
//!
//! [`wire`] holds the struct definitions (`LockerId`, `LockerInfo`, `LockInfo`
//! and the op structs) with their denc `Encode`/`Decode`, the same values
//! `services/osd/cls` executes.

pub mod wire;

mod reply;
mod request;

pub use reply::{DecodeError, Info, Locker, Names, decode_info, decode_names};
pub use request::{CLASS, Method, Request, TooLong, check_envelope_body};
pub use wire::{
    AssertOp, BreakOp, GetInfoOp, GetInfoReply, ListLocksReply, LockInfo, LockOp, LockerId,
    LockerInfo, SetCookieOp, UnlockOp,
};
