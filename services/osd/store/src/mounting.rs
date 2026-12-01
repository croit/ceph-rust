// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! [`Mounting`]: the token that makes the blocking store forms callable.

/// Proof that the caller may block on the store: held by the mount, the boot path and the offline tools only (construct
/// it with [`Mounting::new`] there); tests use [`Mounting::for_tests`]. The event loop never holds one after mount, so a
/// daemon event-loop call to a blocking store form ([`crate::obj::Store::commit`], [`crate::obj::Store::sync`],
/// [`crate::obj::Store::checkpoint`], [`crate::obj::Store::drain_queued`], [`crate::obj::Store::repair`],
/// [`crate::upgrade::run`]) does not compile (adr 0756 Decision 8).
#[derive(Debug, Clone, Copy)]
pub struct Mounting;

impl Mounting {
    /// The mount, the boot path and an offline tool hold this for the whole call that may block. A blocking store
    /// function never mints one for itself: it takes the caller's token, so the decision to block stays with the path
    /// that is allowed to (adr 0756 Decision 8).
    #[expect(
        clippy::new_without_default,
        reason = "a default token would let any caller mint one silently"
    )]
    pub fn new() -> Self {
        Mounting
    }

    /// Tests only: a token without a mount.
    pub fn for_tests() -> Self {
        Mounting
    }
}
