// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! AES-256-XTS for at-rest storage encryption, backed by AWS-LC's `EVP_aes_256_xts`.
//!
//! A data unit is encrypted under a 64-byte key split into two independent AES-256 keys: the first
//! half (`key1`) transforms the data, the second half (`key2`) transforms the tweak. The caller
//! supplies the 128-bit tweak of every data unit; [`Xts256::encrypt_sectors`] derives it from a
//! sector number the way LUKS `xts-plain64` does: the sector number little-endian in the first eight
//! bytes, zero-padded to 16 bytes, which is `u128::to_le_bytes` for sector numbers below 2^64.
//! [`Xts256::encrypt_sectors_into`] transforms a batch out of place, straight from the caller's source
//! buffer into a destination buffer in one pass, for a source that must stay unchanged.
//!
//! This crate is a thin safe wrapper. All block-cipher and XTS work happens inside AWS-LC; this
//! module only owns the EVP contexts, validates arguments and maps errors. It never derives,
//! expands or combines keys itself.
//!
//! # Key derivation
//!
//! [`derive`] turns the mon's root secret into the 64-byte XTS key and the non-secret key id with
//! HKDF-SHA256, under a domain prefix and a label (adr 0763 point 10). This crate derives no key of its
//! own; AWS-LC's HKDF does.
//!
//! # AES-128-XTS and equal key halves
//!
//! AWS-LC has no 128-bit XTS cipher: `openssl/cipher.h` declares only `EVP_aes_256_xts`, and
//! `AES-128-XTS` exists solely as an object identifier (a NID) in its object table, not as a
//! fetchable or initialisable cipher. Its XTS init also refuses a key whose two halves are equal
//! (`CRYPTO_memcmp` in `aes_xts_init_key`), which a legacy image may still carry.
//!
//! Both cases are IEEE 1619 XTS, and [`Xts`] serves them with the RustCrypto `aes` + `xts-mode`
//! reference that this crate has always carried for exactly those keys: no own mode code, one
//! vetted implementation per case. [`Xts256`] stays the fast path for a 64-byte AES-256-XTS key with
//! independent halves, where AWS-LC's own XTS cipher does several blocks per call.
//!
//! # Key material
//!
//! The caller's key is kept in a [`Zeroizing`] buffer only because a context must be keyed when
//! every pooled slot is busy. Every context is keyed once and then reused; each one has both
//! expanded key schedules overwritten with a fixed, non-secret key before it is freed, because
//! AWS-LC's XTS `EVP_CIPHER` registers no cleanup callback and `EVP_CIPHER_CTX_free` therefore
//! releases the schedule memory without wiping it.
//!
//! # Concurrency
//!
//! The key schedules are immutable after [`Xts256::new`]; only the per-operation EVP context state
//! is mutable, so a context must not be used by two operations at once. [`Xts256`] owns a lock-free
//! pool of keyed contexts per direction instead of a lock: an operation claims a slot with an atomic
//! swap, uses that context exclusively, and publishes it back with a compare-exchange. A shared
//! `&Xts256` can therefore be used from any number of threads, and the steady state neither
//! allocates nor re-expands a key.
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, KeyInit, consts::U16};
use aes::{Aes128, Aes256};
use core::fmt;
use core::mem::ManuallyDrop;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicPtr, Ordering};
use xts_mode::{Array, Xts128};
use zeroize::Zeroizing;

pub mod derive;

/// Length of an AES block and of an XTS tweak in bytes.
const BLOCK_LEN: usize = 16;
/// Sector sizes [`Xts256::encrypt_sectors`] and [`Xts256::decrypt_sectors`] accept.
const SECTOR_SIZES: [usize; 2] = [512, 4096];
/// Largest data unit [`Xts::crypt_blocks`] stages for the AWS-LC arm (the largest LUKS data unit).
pub const MAX_UNIT: usize = 4096;
/// Lower bound on the contexts pooled per direction.
const MIN_SLOTS: usize = 2;
/// Upper bound on the contexts pooled per direction: about 0.5 KiB per context, so a very large
/// host cannot inflate one image's cipher state without bound.
const MAX_SLOTS: usize = 256;
/// Key that replaces the real one in a context before it is freed. Its halves differ, so AWS-LC's
/// XTS duplicate-key check accepts it and the schedules are actually overwritten.
const CLEANSE_KEY: [u8; 64] = {
    let mut key = [0x5au8; 64];
    let mut index = 32;
    while index < 64 {
        key[index] = 0xa5;
        index += 1;
    }
    key
};

/// Validate a batched transform: `len` bytes in `sector_size`-byte data units starting at sector `first`. `sector_size`
/// is 512 or 4096 bytes, `len` a multiple of it, and the range's last sector must not wrap the 64-bit counter.
fn check(len: usize, sector_size: usize, first: u64) -> Result<(), Error> {
    if !SECTOR_SIZES.contains(&sector_size) || !len.is_multiple_of(sector_size) {
        return Err(Error::BadSectorSize);
    }
    let count = len / sector_size;
    if count != 0 {
        first
            .checked_add(count as u64 - 1)
            .ok_or(Error::TweakOverflow)?;
    }
    Ok(())
}

/// A rejected XTS operation. Carries no key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Both 32-byte key halves are identical; XTS requires independent data and tweak keys.
    DuplicateKey,
    /// The key is not 32 bytes (AES-128-XTS) or 64 bytes (AES-256-XTS).
    BadKeySize,
    /// A data unit is empty or not a whole number of 16-byte AES blocks.
    BadLength,
    /// A batched sector size is not 512 or 4096, or the buffer is not a whole number of sectors.
    BadSectorSize,
    /// The sector range would wrap the 64-bit sector counter.
    TweakOverflow,
    /// The source and destination buffers of an out-of-place transform differ in length.
    MismatchedLengths,
    /// The root secret is shorter than [`derive::MIN_ROOT_SECRET`] bytes (the value is its length).
    RootSecretTooShort(usize),
    /// AWS-LC refused the HKDF derivation.
    Derivation,
    /// AWS-LC rejected the cipher operation.
    Cipher,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::DuplicateKey => "XTS key halves are identical",
            Self::BadKeySize => "key is not 32 bytes (AES-128-XTS) or 64 bytes (AES-256-XTS)",
            Self::BadLength => "data unit is empty or not a multiple of the 16-byte AES block",
            Self::BadSectorSize => {
                "sector size is not 512 or 4096, or the buffer is not a whole number of sectors"
            }
            Self::TweakOverflow => "sector range overflows the 64-bit sector counter",
            Self::MismatchedLengths => "source and destination lengths differ",
            Self::RootSecretTooShort(len) => {
                return write!(
                    f,
                    "root secret is {len} bytes, at least {} are required",
                    derive::MIN_ROOT_SECRET
                );
            }
            Self::Derivation => "AWS-LC rejected the HKDF derivation",
            Self::Cipher => "AWS-LC rejected the XTS operation",
        };
        f.write_str(text)
    }
}

impl std::error::Error for Error {}

/// Overwrite both expanded key schedules of a live context with [`CLEANSE_KEY`].
///
/// One encrypt-direction init writes `AES_set_encrypt_key(key1)` into the data-key schedule and
/// `AES_set_encrypt_key(key2)` into the tweak-key schedule, whatever direction the context was keyed
/// for, so a single call covers both regions. (The reference arm's `aes` schedules wipe themselves
/// on drop, feature `zeroize`.)
fn cleanse(ctx: NonNull<aws_lc_sys::EVP_CIPHER_CTX>) {
    // SAFETY: owned live context, valid 64-byte key, IV untouched; the result is ignored because
    // this runs on the drop path and nothing reads the context afterwards.
    unsafe {
        let _ = aws_lc_sys::EVP_EncryptInit_ex(
            ctx.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            CLEANSE_KEY.as_ptr(),
            ptr::null(),
        );
    }
}

/// One keyed AWS-LC cipher context for one direction, keyed once and re-IVed per data unit.
struct Ctx(NonNull<aws_lc_sys::EVP_CIPHER_CTX>);

impl Drop for Ctx {
    fn drop(&mut self) {
        cleanse(self.0);
        // SAFETY: this is the unique context returned by EVP_CIPHER_CTX_new, freed exactly once.
        unsafe { aws_lc_sys::EVP_CIPHER_CTX_free(self.0.as_ptr()) };
    }
}

impl Ctx {
    fn new(encrypt: bool, key: &[u8; 64]) -> Result<Self, Error> {
        // SAFETY: allocation needs no input pointers.
        let ptr = NonNull::new(unsafe { aws_lc_sys::EVP_CIPHER_CTX_new() }).ok_or(Error::Cipher)?;
        let ctx = Self(ptr);
        // SAFETY: owned context, AWS-LC's static AES-256-XTS descriptor, 64-byte key; the IV is set
        // per data unit. `EVP_aes_256_xts` returns a pointer to a static descriptor.
        let ok = unsafe {
            let (c, cipher, k) = (ctx.0.as_ptr(), aws_lc_sys::EVP_aes_256_xts(), key.as_ptr());
            if encrypt {
                aws_lc_sys::EVP_EncryptInit_ex(c, cipher, ptr::null_mut(), k, ptr::null())
            } else {
                aws_lc_sys::EVP_DecryptInit_ex(c, cipher, ptr::null_mut(), k, ptr::null())
            }
        };
        if ok != 1 {
            return Err(Error::Cipher);
        }
        Ok(ctx)
    }

    /// Hand the context to a pool slot without running its drop.
    fn into_raw(self) -> NonNull<aws_lc_sys::EVP_CIPHER_CTX> {
        let this = ManuallyDrop::new(self);
        this.0
    }

    /// Reclaim a context that a pool slot published.
    ///
    /// # Safety
    ///
    /// `ptr` must come from [`Ctx::into_raw`] and no other owner may exist.
    unsafe fn from_raw(ptr: NonNull<aws_lc_sys::EVP_CIPHER_CTX>) -> Self {
        Self(ptr)
    }

    /// Transform one data unit in place under `tweak`.
    fn apply(&mut self, encrypt: bool, sector: &mut [u8], tweak: u128) -> Result<(), Error> {
        if sector.is_empty() || !sector.len().is_multiple_of(BLOCK_LEN) {
            return Err(Error::BadLength);
        }
        let ptr = sector.as_mut_ptr();
        // SAFETY: the exclusive borrow makes the source and the destination the same buffer, valid for
        // `sector.len()` bytes; EVP's update accepts in-place operation.
        unsafe { self.transform(encrypt, ptr.cast_const(), ptr, sector.len(), tweak) }
    }

    /// Transform `src` into `dst` in one pass under `tweak`; the two buffers are distinct.
    fn apply_into(
        &mut self,
        encrypt: bool,
        src: &[u8],
        dst: &mut [u8],
        tweak: u128,
    ) -> Result<(), Error> {
        if src.len() != dst.len() {
            return Err(Error::MismatchedLengths);
        }
        if src.is_empty() || !src.len().is_multiple_of(BLOCK_LEN) {
            return Err(Error::BadLength);
        }
        // SAFETY: a shared and an exclusive borrow cannot overlap, so `src` and `dst` are distinct, each
        // valid for `src.len()` bytes.
        unsafe { self.transform(encrypt, src.as_ptr(), dst.as_mut_ptr(), src.len(), tweak) }
    }

    /// One EVP update plus final: `len` bytes from `src` to `dst` under `tweak`.
    ///
    /// # Safety
    ///
    /// `src` is valid for `len` reads and `dst` for `len` writes, and the two ranges are either the same
    /// or disjoint (never partially overlapping).
    unsafe fn transform(
        &mut self,
        encrypt: bool,
        src: *const u8,
        dst: *mut u8,
        len: usize,
        tweak: u128,
    ) -> Result<(), Error> {
        let len = i32::try_from(len).map_err(|_| Error::BadLength)?;
        let iv = tweak.to_le_bytes();
        let ctx = self.0.as_ptr();
        let mut written = 0i32;
        // SAFETY: owned context with a key set by `new`; `iv` is a 16-byte buffer and the reset below
        // only replaces the IV, keeping the key schedule. The caller guarantees that `src` and `dst` are
        // valid and do not partially overlap. XTS has a block size of one, so no output buffering
        // happens and the update writes exactly `len` bytes.
        unsafe {
            let ok = if encrypt {
                aws_lc_sys::EVP_EncryptInit_ex(
                    ctx,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    iv.as_ptr(),
                )
            } else {
                aws_lc_sys::EVP_DecryptInit_ex(
                    ctx,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    iv.as_ptr(),
                )
            };
            if ok != 1 {
                return Err(Error::Cipher);
            }
            let ok = if encrypt {
                aws_lc_sys::EVP_EncryptUpdate(ctx, dst, &mut written, src, len)
            } else {
                aws_lc_sys::EVP_DecryptUpdate(ctx, dst, &mut written, src, len)
            };
            if ok != 1 || written != len {
                return Err(Error::Cipher);
            }
            // XTS has no padding, so the final call must add nothing. It completes the operation and
            // surfaces any buffered tail as an error instead of silently dropping it.
            let mut tail = [0u8; BLOCK_LEN];
            let mut tail_len = 0i32;
            let ok = if encrypt {
                aws_lc_sys::EVP_EncryptFinal_ex(ctx, tail.as_mut_ptr(), &mut tail_len)
            } else {
                aws_lc_sys::EVP_DecryptFinal_ex(ctx, tail.as_mut_ptr(), &mut tail_len)
            };
            if ok != 1 || tail_len != 0 {
                return Err(Error::Cipher);
            }
        }
        Ok(())
    }
}

/// Lock-free pool of keyed contexts for one direction.
///
/// A slot holds either a live context or null, and only a claimed slot is ever dereferenced:
///
/// * taking a slot is one `swap(null)`, which hands the caller exclusive ownership of whatever
///   pointer was there and leaves the slot empty for the next thread;
/// * returning a context is one `compare_exchange(null, ptr)`, which succeeds only while the slot is
///   still empty and otherwise moves on to the next slot;
/// * a slot never stores two pointers and a pointer is only ever stored by its owner, so there is no
///   ABA hazard: a stale "null" observation can only make a return land in a different slot, never
///   hand the same context to two threads. `AcqRel` on the claim and on the return publishes the
///   context state before the pointer becomes visible and acquires it on the next claim.
struct Pool {
    slots: Box<[AtomicPtr<aws_lc_sys::EVP_CIPHER_CTX>]>,
    encrypt: bool,
}

impl Pool {
    fn new(encrypt: bool) -> Self {
        let slots = (0..slot_count())
            .map(|_| AtomicPtr::new(ptr::null_mut()))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self { slots, encrypt }
    }

    /// Claim a context, keying a new one only while the pool is still growing to the host's
    /// concurrency.
    fn take(&self, key: &[u8; 64]) -> Result<Lease<'_>, Error> {
        for slot in self.slots.iter() {
            // AcqRel: acquire the context state the previous owner published, release the empty slot.
            let ptr = slot.swap(ptr::null_mut(), Ordering::AcqRel);
            if let Some(ptr) = NonNull::new(ptr) {
                // SAFETY: the slot owned this context and the swap made the caller its only owner.
                let ctx = unsafe { Ctx::from_raw(ptr) };
                return Ok(Lease {
                    pool: self,
                    ctx: Some(ctx),
                    reusable: false,
                });
            }
        }
        Ok(Lease {
            pool: self,
            ctx: Some(Ctx::new(self.encrypt, key)?),
            reusable: false,
        })
    }

    /// Publish a context into the first empty slot, or wipe and free it when every slot is busy.
    fn put(&self, ctx: Ctx) {
        let ptr = ctx.into_raw();
        for slot in self.slots.iter() {
            // AcqRel: publish the context state before the pointer; Acquire on failure orders the
            // next slot read.
            if slot
                .compare_exchange(
                    ptr::null_mut(),
                    ptr.as_ptr(),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return;
            }
        }
        // SAFETY: no slot stored `ptr`, so this context is still owned here.
        drop(unsafe { Ctx::from_raw(ptr) });
    }

    /// Run one operation on a claimed context. A failed operation leaves the context in an unknown
    /// state, so it is wiped and freed instead of being pooled again.
    fn run<R>(
        &self,
        key: &[u8; 64],
        op: impl FnOnce(&mut Ctx) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let mut lease = self.take(key)?;
        let value = op(lease.ctx())?;
        lease.keep();
        Ok(value)
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        for slot in self.slots.iter() {
            // No operation can be in flight: dropping the pool takes `&mut Xts256`.
            let ptr = slot.swap(ptr::null_mut(), Ordering::AcqRel);
            if let Some(ptr) = NonNull::new(ptr) {
                // SAFETY: the slot owned this context and nothing else can reach it.
                drop(unsafe { Ctx::from_raw(ptr) });
            }
        }
    }
}

/// Exclusive use of one pooled context.
///
/// The context goes back to the pool only after a successful operation; a failed or panicking one is
/// wiped and freed when the lease drops.
struct Lease<'a> {
    pool: &'a Pool,
    ctx: Option<Ctx>,
    reusable: bool,
}

impl Lease<'_> {
    fn ctx(&mut self) -> &mut Ctx {
        self.ctx
            .as_mut()
            .expect("a lease holds its context until drop")
    }

    fn keep(&mut self) {
        self.reusable = true;
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if let Some(ctx) = self.ctx.take()
            && self.reusable
        {
            self.pool.put(ctx);
        }
    }
}

/// Contexts pooled per direction: one per hardware thread, so a host that runs one operation per
/// thread never keys a context more than once in steady state.
fn slot_count() -> usize {
    std::thread::available_parallelism()
        .map_or(1, |threads| threads.get())
        .clamp(MIN_SLOTS, MAX_SLOTS)
}

/// AES-256-XTS over one or more data units, with a lock-free pool of EVP contexts per direction.
///
/// Construct once per key and keep it: [`Xts256::new`] validates the key, the contexts are keyed on
/// first use and then reused. Every method takes `&self`, so one instance can be shared by all I/O
/// threads of an image without a lock. Each direction pools one context per hardware thread (at
/// least 2, at most 256).
pub struct Xts256 {
    /// Kept only to key a context when every slot is busy; wiped when the cipher is dropped.
    key: Zeroizing<[u8; 64]>,
    enc: Pool,
    dec: Pool,
}

impl fmt::Debug for Xts256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Xts256(..)")
    }
}

// SAFETY: the only shared state is the atomic slot array and the immutable key; a context is owned
// by exactly one operation at a time (atomic swap on claim, compare-exchange on return) and the EVP
// contexts have no thread affinity.
unsafe impl Send for Xts256 {}
// SAFETY: as above; every operation claims its context before touching it, and `Drop` needs
// `&mut self`, so no operation can be in flight while the pooled contexts are freed.
unsafe impl Sync for Xts256 {}

impl Xts256 {
    /// Key the cipher from a 64-byte key (`key1 || key2`).
    ///
    /// The two 32-byte halves are compared in constant time and must differ: XTS degrades to a
    /// single-key construction when they do not, and AWS-LC refuses to key such a context.
    pub fn new(key: &[u8; 64]) -> Result<Self, Error> {
        if constant_time_eq(&key[..32], &key[32..]) {
            return Err(Error::DuplicateKey);
        }
        Ok(Self {
            key: Zeroizing::new(*key),
            enc: Pool::new(true),
            dec: Pool::new(false),
        })
    }

    /// Encrypt one data unit in place; `sector` is a non-empty multiple of 16 bytes.
    ///
    /// `tweak` is the 128-bit XTS tweak, passed to AWS-LC little-endian, so a LUKS `plain64` sector
    /// number `n` is `u128::from(n)`.
    pub fn encrypt_sector(&self, sector: &mut [u8], tweak: u128) -> Result<(), Error> {
        self.enc
            .run(&self.key, |ctx| ctx.apply(true, sector, tweak))
    }

    /// Decrypt one data unit in place; the inverse of [`Xts256::encrypt_sector`].
    pub fn decrypt_sector(&self, sector: &mut [u8], tweak: u128) -> Result<(), Error> {
        self.dec
            .run(&self.key, |ctx| ctx.apply(false, sector, tweak))
    }

    /// Encrypt `buf` as consecutive `sector_size`-byte data units; unit `i` uses the tweak
    /// `first_sector + i`.
    ///
    /// `sector_size` is 512 or 4096 bytes and `buf.len()` a multiple of it; an empty buffer is a
    /// no-op. Each unit is one EVP call with its own IV, which keeps every unit inside AWS-LC's
    /// per-call data-unit limit; the whole batch uses one pooled context.
    pub fn encrypt_sectors(
        &self,
        buf: &mut [u8],
        sector_size: usize,
        first_sector: u64,
    ) -> Result<(), Error> {
        self.sectors(true, buf, sector_size, first_sector)
    }

    /// Decrypt `buf` as consecutive `sector_size`-byte data units; the inverse of
    /// [`Xts256::encrypt_sectors`].
    pub fn decrypt_sectors(
        &self,
        buf: &mut [u8],
        sector_size: usize,
        first_sector: u64,
    ) -> Result<(), Error> {
        self.sectors(false, buf, sector_size, first_sector)
    }

    /// Encrypt `src` into `dst` as consecutive `sector_size`-byte data units; unit `i` uses the tweak
    /// `first_sector + i`.
    ///
    /// `src` and `dst` have the same length, a multiple of `sector_size`, and `sector_size` is 512 or
    /// 4096 bytes. AWS-LC transforms straight from `src` into `dst` in one pass with one pooled context,
    /// so a caller whose source must stay unchanged (a shared write view, adr 0061 am. 4) pays no copy.
    /// There is no decrypt counterpart: the read path decrypts in place into the buffer the device filled.
    pub fn encrypt_sectors_into(
        &self,
        src: &[u8],
        dst: &mut [u8],
        sector_size: usize,
        first_sector: u64,
    ) -> Result<(), Error> {
        if src.len() != dst.len() {
            return Err(Error::MismatchedLengths);
        }
        check(src.len(), sector_size, first_sector)?;
        self.enc.run(&self.key, |ctx| {
            for (index, (from, to)) in src
                .chunks_exact(sector_size)
                .zip(dst.chunks_exact_mut(sector_size))
                .enumerate()
            {
                ctx.apply_into(true, from, to, u128::from(first_sector + index as u64))?;
            }
            Ok(())
        })
    }

    fn sectors(
        &self,
        encrypt: bool,
        buf: &mut [u8],
        sector_size: usize,
        first_sector: u64,
    ) -> Result<(), Error> {
        check(buf.len(), sector_size, first_sector)?;
        let pool = if encrypt { &self.enc } else { &self.dec };
        pool.run(&self.key, |ctx| {
            for (index, sector) in buf.chunks_exact_mut(sector_size).enumerate() {
                let tweak = u128::from(first_sector + index as u64);
                ctx.apply(encrypt, sector, tweak)?;
            }
            Ok(())
        })
    }
}

/// AES-XTS for LUKS data units: AES-256-XTS through AWS-LC's `EVP_aes_256_xts` for a 64-byte key
/// with independent halves, and the RustCrypto `aes` + `xts-mode` reference for the two cases AWS-LC
/// cannot serve (see the crate docs): an AES-128-XTS 32-byte key and a degenerate AES-256 key whose
/// halves are equal.
///
/// Both arms expose the same three operations, so a caller does not choose an implementation: a
/// whole data unit in place, and a run of AES blocks at a block offset inside a data unit (a
/// fragment of a unit, or a partially allocated one).
pub struct Xts {
    kind: Kind,
}

enum Kind {
    /// AWS-LC's own XTS cipher, pool of keyed EVP contexts.
    AwsLc(Xts256),
    /// The RustCrypto reference: one XTS area cipher plus the two block ciphers.
    Reference(Reference),
}

/// The RustCrypto `aes` + `xts-mode` reference, keyed for one AES key size.
enum Reference {
    /// AES-128-XTS (32-byte key). Boxed: the schedules differ by kilobytes (AES-NI vs soft backends).
    Aes128(Box<Keys<Aes128>>),
    /// AES-256-XTS with equal key halves, which AWS-LC's XTS init refuses.
    Aes256(Box<Keys<Aes256>>),
}

/// XTS area cipher plus the two block ciphers for block-range transforms.
struct Keys<C> {
    area: Xts128<C>,
    data: C,
    tweak: C,
}

impl<C: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt + KeyInit>
    Keys<C>
{
    fn new(key1: &[u8], key2: &[u8]) -> Result<Self, Error> {
        let cipher = |bytes: &[u8]| C::new_from_slice(bytes).map_err(|_| Error::BadKeySize);
        Ok(Self {
            area: Xts128::new(cipher(key1)?, cipher(key2)?),
            data: cipher(key1)?,
            tweak: cipher(key2)?,
        })
    }

    /// Transform one data unit under `tweak`.
    fn sector(&self, unit: &mut [u8], tweak: u128, decrypt: bool) -> Result<(), Error> {
        if unit.is_empty() || !unit.len().is_multiple_of(BLOCK_LEN) {
            return Err(Error::BadLength);
        }
        let get_tweak = |_: u128| Array(tweak.to_le_bytes());
        if decrypt {
            self.area.decrypt_area(unit, unit.len(), 0, get_tweak);
        } else {
            self.area.encrypt_area(unit, unit.len(), 0, get_tweak);
        }
        Ok(())
    }

    /// Transform the whole AES blocks of `data`, which start `block` blocks into the data unit whose
    /// tweak is `tweak`.
    fn blocks(
        &self,
        data: &mut [u8],
        tweak: u128,
        block: usize,
        decrypt: bool,
    ) -> Result<(), Error> {
        if data.is_empty() || !data.len().is_multiple_of(BLOCK_LEN) {
            return Err(Error::BadLength);
        }
        let mut tweak: Array<u8, U16> = Array(tweak.to_le_bytes());
        self.tweak.encrypt_block(&mut tweak);
        for _ in 0..block {
            advance_block(&mut tweak);
        }
        for block in data.as_chunks_mut::<BLOCK_LEN>().0 {
            let block = Array::slice_as_mut_array(block).expect("one AES block");
            for (byte, tweak) in block.iter_mut().zip(tweak.iter()) {
                *byte ^= *tweak;
            }
            if decrypt {
                self.data.decrypt_block(block);
            } else {
                self.data.encrypt_block(block);
            }
            for (byte, tweak) in block.iter_mut().zip(tweak.iter()) {
                *byte ^= *tweak;
            }
            advance_block(&mut tweak);
        }
        Ok(())
    }
}

impl Reference {
    fn new(key: &[u8]) -> Result<Self, Error> {
        Ok(match key.len() {
            32 => {
                let (key1, key2) = key.split_at(16);
                Self::Aes128(Box::new(Keys::new(key1, key2)?))
            }
            64 => {
                let (key1, key2) = key.split_at(32);
                Self::Aes256(Box::new(Keys::new(key1, key2)?))
            }
            _ => return Err(Error::BadKeySize),
        })
    }

    fn sector(&self, unit: &mut [u8], tweak: u128, decrypt: bool) -> Result<(), Error> {
        match self {
            Self::Aes128(keys) => keys.sector(unit, tweak, decrypt),
            Self::Aes256(keys) => keys.sector(unit, tweak, decrypt),
        }
    }

    fn blocks(
        &self,
        data: &mut [u8],
        tweak: u128,
        block: usize,
        decrypt: bool,
    ) -> Result<(), Error> {
        match self {
            Self::Aes128(keys) => keys.blocks(data, tweak, block, decrypt),
            Self::Aes256(keys) => keys.blocks(data, tweak, block, decrypt),
        }
    }
}

impl fmt::Debug for Xts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            Kind::AwsLc(_) => "Xts(aws-lc)",
            Kind::Reference(_) => "Xts(reference)",
        })
    }
}

impl Xts {
    /// Key the cipher from a 32-byte (AES-128-XTS) or 64-byte (AES-256-XTS) key.
    ///
    /// Equal key halves are accepted: this is the path that keeps a legacy image with a degenerate
    /// key readable, which AWS-LC's own XTS cipher refuses.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        let kind = match key.len() {
            32 => Kind::Reference(Reference::new(key)?),
            64 => {
                let key64: &[u8; 64] = key.try_into().map_err(|_| Error::BadKeySize)?;
                match Xts256::new(key64) {
                    Ok(xts) => Kind::AwsLc(xts),
                    Err(Error::DuplicateKey) => Kind::Reference(Reference::new(key)?),
                    Err(error) => return Err(error),
                }
            }
            _ => return Err(Error::BadKeySize),
        };
        Ok(Self { kind })
    }

    /// Encrypt one data unit in place; `unit` is a non-empty multiple of 16 bytes and `tweak` the
    /// 128-bit tweak, little-endian, exactly as [`Xts256::encrypt_sector`] takes it.
    pub fn encrypt_sector(&self, unit: &mut [u8], tweak: u128) -> Result<(), Error> {
        match &self.kind {
            Kind::AwsLc(xts) => xts.encrypt_sector(unit, tweak),
            Kind::Reference(reference) => reference.sector(unit, tweak, false),
        }
    }

    /// Decrypt one data unit in place; the inverse of [`Xts::encrypt_sector`].
    pub fn decrypt_sector(&self, unit: &mut [u8], tweak: u128) -> Result<(), Error> {
        match &self.kind {
            Kind::AwsLc(xts) => xts.decrypt_sector(unit, tweak),
            Kind::Reference(reference) => reference.sector(unit, tweak, true),
        }
    }

    /// Encrypt or decrypt the whole AES blocks of `data`, which start `block` blocks into the data
    /// unit whose tweak is `tweak`; `block * 16 + data.len()` must fit the largest data unit
    /// ([`MAX_UNIT`]).
    ///
    /// AWS-LC transforms a data unit from its first block, so the AWS-LC arm stages the fragment at
    /// its block offset in a zeroed unit: XTS block tweaks depend on the block position inside the
    /// unit, not on the unit length, so the staged blocks receive the tweaks this unit has at that
    /// offset. The reference arm walks the blocks directly.
    pub fn crypt_blocks(
        &self,
        data: &mut [u8],
        tweak: u128,
        block: usize,
        decrypt: bool,
    ) -> Result<(), Error> {
        match &self.kind {
            Kind::Reference(reference) => reference.blocks(data, tweak, block, decrypt),
            Kind::AwsLc(xts) => {
                if data.is_empty() || !data.len().is_multiple_of(BLOCK_LEN) {
                    return Err(Error::BadLength);
                }
                let at = block.checked_mul(BLOCK_LEN).ok_or(Error::BadSectorSize)?;
                let end = at.checked_add(data.len()).ok_or(Error::BadSectorSize)?;
                if end > MAX_UNIT {
                    return Err(Error::BadSectorSize);
                }
                let mut staged = Zeroizing::new([0u8; MAX_UNIT]);
                staged[at..end].copy_from_slice(data);
                if decrypt {
                    xts.decrypt_sector(&mut staged[..end], tweak)?;
                } else {
                    xts.encrypt_sector(&mut staged[..end], tweak)?;
                }
                data.copy_from_slice(&staged[at..end]);
                Ok(())
            }
        }
    }
}

/// Advance one AES-block tweak in place: the IEEE 1619 GF(2^128) multiply by x.
fn advance_block(tweak: &mut Array<u8, U16>) {
    tweak.0 = advance(u128::from_le_bytes(tweak.0)).to_le_bytes();
}

/// The IEEE 1619 tweak advance: multiply by x in GF(2^128) with `x^128 + x^7 + x^2 + x + 1` as the
/// reduction polynomial.
///
/// The tweak is a little-endian 128-bit value, so this is a left shift of the numeric value and a
/// reduction with `0x87` in the lowest byte when the top bit shifts out (the same rule as the
/// reference XTS implementations).
fn advance(tweak: u128) -> u128 {
    (tweak << 1) ^ if tweak >> 127 != 0 { 0x87 } else { 0 }
}

/// Compare two 32-byte halves without an early exit, so the comparison time does not depend on
/// where they differ.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    debug_assert_eq!(a.len(), b.len());
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two AES blocks, so one operation uses the data-key and the tweak-key schedule.
    const UNIT: usize = 2 * BLOCK_LEN;

    fn plaintext() -> Vec<u8> {
        (0..UNIT as u8).collect()
    }

    fn apply(ctx: &mut Ctx, encrypt: bool, data: &[u8], tweak: u128) -> Vec<u8> {
        let mut buf = data.to_vec();
        ctx.apply(encrypt, &mut buf, tweak).unwrap();
        buf
    }

    /// The wipe replaces both expanded key schedules before the context is freed. Reading the
    /// context's cipher data is not possible (AWS-LC does not expose `EVP_CIPHER_CTX_get_cipher_data`
    /// and its `EVP_AES_XTS_CTX` is internal), so this proves the wipe behaviourally: after
    /// [`cleanse`] the context produces exactly the ciphertext of a context freshly keyed with
    /// [`CLEANSE_KEY`], and no longer the ciphertext of the original key. One XTS operation uses both
    /// key schedules, so a match also covers the tweak-key schedule.
    #[test]
    fn cleanse_overwrites_the_key_schedule_before_free() {
        let mut key = [0x11u8; 64];
        key[32..].fill(0x22);
        let plaintext = plaintext();
        let mut reference = Ctx::new(true, &CLEANSE_KEY).unwrap();
        let cleanse_ciphertext = apply(&mut reference, true, &plaintext, 7);
        let mut keyed = Ctx::new(true, &key).unwrap();
        let ciphertext = apply(&mut keyed, true, &plaintext, 7);

        for encrypt in [true, false] {
            let mut ctx = Ctx::new(encrypt, &key).unwrap();
            // Before the wipe the context works with the real key, in its own direction.
            if encrypt {
                assert_eq!(apply(&mut ctx, true, &plaintext, 7), ciphertext);
            } else {
                assert_eq!(apply(&mut ctx, false, &ciphertext, 7), plaintext);
            }

            cleanse(ctx.0);
            // After the wipe both schedules are the cleanse key's: the context encrypts exactly like
            // a freshly keyed CLEANSE_KEY context, and no longer like the real key.
            let wiped = apply(&mut ctx, true, &plaintext, 7);
            assert_eq!(
                wiped, cleanse_ciphertext,
                "the schedule must be the cleanse key's (encrypt={encrypt})"
            );
            assert_ne!(
                wiped, ciphertext,
                "the original key must be gone (encrypt={encrypt})"
            );
        }
    }

    /// [`Xts256`] keeps the raw key in a [`Zeroizing`] buffer, so it is wiped on drop; the reference
    /// arm's `aes` schedules wipe themselves (feature `zeroize`).
    #[test]
    fn key_buffers_are_zeroizing() {
        fn wiped<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let mut key256 = [0x11u8; 64];
        key256[32..].fill(0x22);
        wiped(&Xts256::new(&key256).unwrap().key);
    }

    /// [`Xts`] accepts the equal key halves AWS-LC's XTS cipher refuses, and both directions invert
    /// each other.
    #[test]
    fn reference_accepts_equal_halves() {
        let key = [0x44u8; 64];
        assert!(matches!(Xts256::new(&key), Err(Error::DuplicateKey)));
        let xts = Xts::new(&key).unwrap();
        let unit = plaintext();
        let mut buf = unit.clone();
        xts.encrypt_sector(&mut buf, 5).unwrap();
        assert_ne!(buf, unit);
        xts.decrypt_sector(&mut buf, 5).unwrap();
        assert_eq!(buf, unit);
    }
}
