// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! opwire: client op wire: OSDOp, MOSDOp/MOSDOpReply, MOSDBackoff, MWatchNotify (spec: client-ops.md).
//! Sans-IO, byte-exact; MOSDOp v7/v8/v9 decode (+encode), MOSDOpReply v8, typed per-op views, plus the trailing
//! OOB delivery descriptor/result and pull record (spec: ceph-oob-rdma-delivery.md).

pub mod classify;
pub mod consts;
pub mod copy;
pub mod dedup_link;
mod msgs;
mod oob;
pub mod osdop;
pub mod payload;

pub use classify::*;
pub use consts::{NOSNAP, SNAPDIR, errno, flag, op, opflag};
pub use copy::*;
pub use msgs::*;
pub use oob::*;
pub use osdop::*;
pub use payload::*;
