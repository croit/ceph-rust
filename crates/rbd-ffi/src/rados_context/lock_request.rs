// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! A requester's private notify context; never borrowed through the writer mutex.

use super::{ContextError, Notify, NotifyBufferFree, RadosContextPair};
use rustyrados::diag;
use rustyrbd::{
    AdminNotify, AsyncRequestId, LockClientId, LockOwnerReplyError, NotifyReply, QuiesceReplyError,
};
use std::{
    ffi::{CString, c_char},
    ptr,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

// Provider calls use host errno; decoded notification payloads use Linux
// protocol errno. Keep the conversion at the provider/decoder boundary.
const WIRE_ETIMEDOUT: i32 = -110;

fn notify_decode_status(provider: i32) -> i32 {
    if provider == -libc::ETIMEDOUT {
        WIRE_ETIMEDOUT
    } else {
        provider
    }
}

struct Reply {
    data: *mut c_char,
    length: usize,
    free: NotifyBufferFree,
}
impl Reply {
    fn bytes(&self) -> Result<&[u8], i32> {
        if self.length > isize::MAX as usize || (self.length != 0 && self.data.is_null()) {
            return Err(-libc::EBADMSG);
        }
        if self.length == 0 {
            return Ok(&[]);
        }
        // Provider owns the buffer until its matching free call in Drop.
        Ok(unsafe { std::slice::from_raw_parts(self.data.cast::<u8>(), self.length) })
    }
}
impl Drop for Reply {
    fn drop(&mut self) {
        if !self.data.is_null() {
            unsafe { (self.free)(self.data) };
        }
    }
}

fn owner_result(status: i32, bytes: &[u8]) -> i32 {
    if status != 0 && status != -libc::ETIMEDOUT {
        return if status < 0 { status } else { -libc::EIO };
    }
    rustyrbd::decode_lock_owner_reply(bytes).unwrap_or_else(|error| match error {
        LockOwnerReplyError::MalformedAggregate => -libc::EBADMSG,
        LockOwnerReplyError::MissingOwner => -libc::ETIMEDOUT,
        LockOwnerReplyError::MultipleOwners | LockOwnerReplyError::MalformedResponse => {
            -libc::EINVAL
        }
    })
}

fn resend_delay(value: i64) -> Duration {
    // Pinned Linux C++ narrows signed int64 to int32 BEFORE the sign test.
    let seconds = value as i32;
    Duration::from_secs(if seconds < 0 { 1 } else { seconds as u64 })
}

struct HeaderNotifyTransport {
    contexts: RadosContextPair,
    object: CString,
    notify: Notify,
    free: NotifyBufferFree,
}
impl HeaderNotifyTransport {
    fn send(&self, payload: &[u8]) -> (i32, Reply) {
        let mut reply = Reply {
            data: ptr::null_mut(),
            length: 0,
            free: self.free,
        };
        let status = unsafe {
            (self.notify)(
                self.contexts.owner.metadata,
                self.object.as_ptr(),
                payload.as_ptr().cast(),
                payload.len() as i32,
                5000,
                &mut reply.data,
                &mut reply.length,
            )
        };
        (status, reply)
    }
}

pub(crate) struct LockRequestTransport {
    transport: HeaderNotifyTransport,
    client: LockClientId,
}

pub(crate) struct AdminOperationTransport {
    transport: HeaderNotifyTransport,
}
impl AdminOperationTransport {
    /// Submit one modern operation notification and select its sole owner ACK.
    /// A zero result means accepted; final completion is delivered separately.
    pub(crate) fn submit(&self, payload: &[u8]) -> i32 {
        let (status, reply) = self.transport.send(payload);
        if status == -libc::ETIMEDOUT {
            diag!(
                "WARNING TIMEOUT RBD admin request notify exceeded 5s (object={:?})",
                self.transport.object
            );
        }
        if status != 0 && status != -libc::ETIMEDOUT {
            return owner_result(status, &[]);
        }
        match reply.bytes() {
            Ok(bytes) => owner_result(status, bytes),
            Err(error) => error,
        }
    }
}
impl LockRequestTransport {
    pub(crate) fn send(&self) -> i32 {
        let (status, reply) = self
            .transport
            .send(&rustyrbd::encode_lock_request(self.client));
        if status == -libc::ETIMEDOUT {
            diag!(
                "WARNING TIMEOUT RBD lock request notify exceeded 5s (object={:?})",
                self.transport.object
            );
        }
        if status != 0 && status != -libc::ETIMEDOUT {
            return owner_result(status, &[]);
        }
        match reply.bytes() {
            Ok(bytes) => owner_result(status, bytes),
            Err(error) => error,
        }
    }
    pub(crate) fn resend_delay(&self) -> Result<Duration, i32> {
        let value = self
            .transport
            .contexts
            .rbd_config_string(c"client_notify_timeout")?
            .parse::<i64>()
            .map_err(|_| -libc::EINVAL)?;
        Ok(resend_delay(value))
    }
}
// A single process-wide sequence also separates requests on a reused provider
// watch cookie. Checked increment refuses wrap rather than aliasing live IDs.
static REQUEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub(crate) struct QuiesceRequestTransport {
    transport: HeaderNotifyTransport,
    id: AsyncRequestId,
    attempts: u64,
    issued: bool,
}

// A sender owns its private ioctxs and library references. It moves to one
// group worker at a time, including its paired unquiesce; no borrowed buffers
// or mutable provider context cross concurrently between workers.
unsafe impl Send for QuiesceRequestTransport {}

fn quiesce_attempt(
    status: i32,
    bytes: Result<&[u8], i32>,
    attempt: u64,
    total: u64,
    progress: &mut impl FnMut(u64, u64),
) -> Result<i32, ()> {
    let decoded = if status != 0 && status != -libc::ETIMEDOUT {
        NotifyReply::decode(status, &[]).map_err(|_| -libc::EBADMSG)
    } else {
        bytes.and_then(|bytes| {
            NotifyReply::decode(notify_decode_status(status), bytes).map_err(|_| -libc::EBADMSG)
        })
    };
    // Outer decoding precedes progress even on malformed aggregate; progress
    // precedes retry/inner response parsing and its return cannot cancel.
    progress(attempt, total);
    let result = decoded.and_then(|reply| {
        reply.quiesce_result().map_err(|error| match error {
            QuiesceReplyError::Provider(status) => {
                if status == WIRE_ETIMEDOUT {
                    -libc::ETIMEDOUT
                } else if status > 0 {
                    -libc::EIO
                } else {
                    status
                }
            }
            QuiesceReplyError::MalformedAggregate => -libc::EBADMSG,
            QuiesceReplyError::MalformedResponse => -libc::EINVAL,
        })
    });
    match result {
        Err(error) if error == -libc::ETIMEDOUT && attempt < total => Err(()),
        Ok(status) | Err(status) => Ok(status),
    }
}

impl QuiesceRequestTransport {
    pub(crate) fn quiesce(&mut self, mut progress: impl FnMut(u64, u64)) -> i32 {
        let payload = match rustyrbd::encode_admin_notify(&AdminNotify::Quiesce { id: self.id }) {
            Ok(payload) => payload,
            Err(_) => return -libc::EINVAL,
        };
        self.issued = true;
        for attempt in 1..=self.attempts {
            let (status, reply) = self.transport.send(&payload);
            if status == -libc::ETIMEDOUT {
                diag!(
                    "WARNING TIMEOUT RBD quiesce notify exceeded 5s (object={:?}, attempt={attempt}/{}, id={:?})",
                    self.transport.object,
                    self.attempts,
                    self.id
                );
            }
            let bytes = if status != 0 && status != -libc::ETIMEDOUT {
                Ok(&[][..])
            } else {
                reply.bytes()
            };
            if let Ok(result) =
                quiesce_attempt(status, bytes, attempt, self.attempts, &mut progress)
            {
                return result;
            }
        }
        unreachable!("nonempty bounded quiesce attempt sequence")
    }
}
impl Drop for QuiesceRequestTransport {
    fn drop(&mut self) {
        if !self.issued {
            return;
        }
        let payload = rustyrbd::encode_admin_notify(&AdminNotify::Unquiesce { id: self.id })
            .expect("fixed-size unquiesce frame");
        let (provider_status, reply) = self.transport.send(&payload);
        let status = if provider_status == 0 || provider_status == -libc::ETIMEDOUT {
            match reply.bytes().and_then(|bytes| {
                NotifyReply::decode(notify_decode_status(provider_status), bytes)
                    .map_err(|_| -libc::EBADMSG)
            }) {
                Ok(_) => provider_status,
                Err(error) => error,
            }
        } else {
            provider_status
        };
        if provider_status == -libc::ETIMEDOUT {
            diag!(
                "WARNING TIMEOUT RBD unquiesce notify exceeded 5s (object={:?}, id={:?})",
                self.transport.object,
                self.id
            );
        }
        if status < 0 && status != -libc::ETIMEDOUT {
            diag!(
                "WARNING RBD unquiesce notify failed (status={status}, object={:?}, id={:?})",
                self.transport.object,
                self.id
            );
        }
    }
}

impl RadosContextPair {
    fn header_notify_transport(
        &self,
        image_id: &[u8],
    ) -> Result<HeaderNotifyTransport, ContextError> {
        let mut name = b"rbd_header.".to_vec();
        name.extend_from_slice(image_id);
        self.header_notify_transport_on(&name)
    }

    /// A header notification addressed to an explicit header object: the
    /// watched header (`rbd_header.<id>` for format 2, `<name>.rbd` for
    /// format 1).
    fn header_notify_transport_on(
        &self,
        object: &[u8],
    ) -> Result<HeaderNotifyTransport, ContextError> {
        Ok(HeaderNotifyTransport {
            contexts: self.duplicate_metadata_pair()?,
            object: CString::new(object).map_err(|_| ContextError::InvalidInput)?,
            notify: self.owner.fns.notify,
            free: self.owner.fns.notify_free,
        })
    }
    pub(crate) fn owner_request_transport(
        &self,
        image_id: &[u8],
        client: LockClientId,
    ) -> Result<LockRequestTransport, ContextError> {
        Ok(LockRequestTransport {
            transport: self.header_notify_transport(image_id)?,
            client,
        })
    }
    pub(crate) fn admin_operation_transport(
        &self,
        image_id: &[u8],
    ) -> Result<AdminOperationTransport, ContextError> {
        Ok(AdminOperationTransport {
            transport: self.header_notify_transport(image_id)?,
        })
    }
    /// A quiesce request on the watched header object (spec "Snapshot
    /// create": the quiesce notify addresses `<name>.rbd` for format 1 and
    /// `rbd_header.<id>` for format 2).
    pub(crate) fn quiesce_request_transport(
        &self,
        object: &std::ffi::CStr,
        client: LockClientId,
        attempts: u64,
    ) -> Result<QuiesceRequestTransport, i32> {
        if attempts == 0 {
            return Err(-libc::EINVAL);
        }
        let transport = self
            .header_notify_transport_on(object.to_bytes())
            .map_err(super::super::image_api::context_errno)?;
        let sequence = REQUEST_SEQUENCE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |sequence| {
                sequence.checked_add(1)
            })
            .map_err(|_| -libc::EOVERFLOW)?
            + 1;
        Ok(QuiesceRequestTransport {
            transport,
            id: AsyncRequestId { client, sequence },
            attempts,
            issued: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn aggregate(results: &[i32]) -> Vec<u8> {
        let mut bytes = (results.len() as u32).to_le_bytes().to_vec();
        for (index, result) in results.iter().enumerate() {
            bytes.extend_from_slice(&(index as u64).to_le_bytes());
            bytes.extend_from_slice(&42u64.to_le_bytes());
            let response = rustyrbd::encode_notify_response(*result);
            bytes.extend_from_slice(&(response.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&response);
        }
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes
    }
    #[test]
    fn provider_status_precedes_reply_parsing_and_owner_reply_can_override_timeout() {
        assert_eq!(owner_result(1, &aggregate(&[0])), -libc::EIO);
        for provider in [-libc::EIO, -libc::ESHUTDOWN, -libc::EROFS] {
            assert_eq!(owner_result(provider, &[]), provider);
        }
        for status in [0, -libc::ETIMEDOUT] {
            for result in [0, 1, -libc::EROFS, -libc::EIO] {
                assert_eq!(owner_result(status, &aggregate(&[result])), result);
            }
            assert_eq!(owner_result(status, &aggregate(&[])), -libc::ETIMEDOUT);
            assert_eq!(owner_result(status, &aggregate(&[0, 0])), -libc::EINVAL);
            assert_eq!(owner_result(status, &[]), -libc::EBADMSG);
        }
    }
    #[test]
    fn quiesce_progress_precedes_classification_and_retries_only_transport_timeout() {
        let mut reports = Vec::new();
        let mut progress = |attempt, total| reports.push((attempt, total));
        assert_eq!(
            quiesce_attempt(-libc::ETIMEDOUT, Ok(&aggregate(&[0])), 1, 2, &mut progress),
            Err(())
        );
        assert_eq!(
            quiesce_attempt(-libc::ETIMEDOUT, Ok(&aggregate(&[0])), 2, 2, &mut progress),
            Ok(-libc::ETIMEDOUT)
        );
        // A watcher application's timeout must not retransmit the request.
        assert_eq!(
            quiesce_attempt(0, Ok(&aggregate(&[WIRE_ETIMEDOUT])), 1, 2, &mut progress),
            Ok(WIRE_ETIMEDOUT)
        );
        assert_eq!(
            quiesce_attempt(-libc::ETIMEDOUT, Ok(&[]), 1, 2, &mut progress),
            Ok(-libc::EBADMSG)
        );
        assert_eq!(
            quiesce_attempt(-libc::EROFS, Err(-libc::EBADMSG), 1, 2, &mut progress),
            Ok(-libc::EROFS)
        );
        assert_eq!(
            quiesce_attempt(0, Err(-libc::EBADMSG), 1, 2, &mut progress),
            Ok(-libc::EBADMSG)
        );
        // ACK payloads carry Linux EOPNOTSUPP (-95), independent of host libc.
        assert_eq!(
            quiesce_attempt(0, Ok(&aggregate(&[0, -95, 7])), 1, 2, &mut progress),
            Ok(7)
        );
        assert_eq!(
            reports,
            [(1, 2), (2, 2), (1, 2), (1, 2), (1, 2), (1, 2), (1, 2)]
        );
    }

    #[test]
    fn resend_conversion_preserves_zero_and_narrows_before_clamping_negative() {
        for (input, seconds) in [
            (0, 0),
            (10, 10),
            (-1, 1),
            (i32::MAX as i64, i32::MAX as u64),
            (i32::MAX as i64 + 1, 1),
            (1i64 << 32, 0),
            ((1i64 << 32) + 3, 3),
            (i64::MAX, 1),
        ] {
            assert_eq!(resend_delay(input), Duration::from_secs(seconds));
        }
    }
    #[test]
    fn provider_reply_uses_its_matching_free_once_and_rejects_invalid_slots() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static FREED: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn free(data: *mut c_char) {
            drop(unsafe { Box::from_raw(data.cast::<[u8; 8]>()) });
            FREED.fetch_add(1, Ordering::SeqCst);
        }
        let before = FREED.load(Ordering::SeqCst);
        let data = Box::into_raw(Box::new([0u8; 8])).cast::<c_char>();
        {
            let reply = Reply {
                data,
                length: 8,
                free,
            };
            assert_eq!(reply.bytes(), Ok([0u8; 8].as_slice()));
        }
        assert_eq!(FREED.load(Ordering::SeqCst), before + 1);
        {
            let reply = Reply {
                data: ptr::null_mut(),
                length: 0,
                free,
            };
            assert_eq!(reply.bytes(), Ok([].as_slice()));
        }
        {
            let reply = Reply {
                data: ptr::null_mut(),
                length: 8,
                free,
            };
            assert_eq!(reply.bytes(), Err(-libc::EBADMSG));
        }
        assert_eq!(FREED.load(Ordering::SeqCst), before + 1);
    }
}
