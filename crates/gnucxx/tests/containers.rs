// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! In-process round trip with libstdc++: compiles `gnucxx-containers.cc`
//! into a shared object with the system C++ compiler (`$CXX`, default `g++`;
//! extra flags from `$GNUCXX_TEST_CXXFLAGS`), dlopens it and passes container
//! storage both ways. Rust-built containers are checked, mutated and destroyed
//! by C++; C++-built ones are checked, mutated and dropped by Rust; each side
//! verifies the other's mutation. The element/mutation contract is described
//! at the top of the `.cc`. Address-sanitizer run: internal/rustyrbd/gnucxx-asan.sh.
#![cfg(target_os = "linux")]

use core::ffi::{c_char, c_int, c_void};
use core::mem::MaybeUninit;
use gnucxx::{
    GnuList, GnuMap, GnuSet, GnuString, GnuVector, data_symbols, export_pair, gnu_delete, sret,
};
use std::ffi::CString;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

struct Harness(*mut c_void);
unsafe impl Send for Harness {}
unsafe impl Sync for Harness {}

fn harness() -> &'static Harness {
    static LIB: OnceLock<Harness> = OnceLock::new();
    LIB.get_or_init(|| {
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/gnucxx-containers.cc");
        let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("gnucxx-containers.so");
        let cxx = std::env::var("CXX").unwrap_or_else(|_| "g++".into());
        let extra = std::env::var("GNUCXX_TEST_CXXFLAGS").unwrap_or_default();
        // A sanitizer preloaded into this process (internal/rustyrbd/gnucxx-asan.sh)
        // stays out of the compiler.
        let status = Command::new(&cxx)
            .env_remove("LD_PRELOAD")
            .args([
                "-std=c++17",
                "-O1",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fPIC",
                "-shared",
            ])
            .args(extra.split_whitespace())
            .arg(&source)
            .arg("-o")
            .arg(&out)
            .status()
            .unwrap_or_else(|error| panic!("{cxx}: {error}"));
        assert!(status.success(), "{cxx} failed on {}", source.display());
        let path = CString::new(out.into_os_string().into_encoded_bytes()).unwrap();
        let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        assert!(!handle.is_null(), "dlopen: {:?}", unsafe {
            std::ffi::CStr::from_ptr(libc::dlerror())
        });
        Harness(handle)
    })
}

/// Resolve `name` from the harness as a function pointer of type `F`.
fn sym<F: Copy>(name: &str) -> F {
    assert_eq!(size_of::<F>(), size_of::<*mut c_void>());
    let cname = CString::new(name).unwrap();
    let pointer = unsafe { libc::dlsym(harness().0, cname.as_ptr()) };
    assert!(!pointer.is_null(), "missing {name}");
    unsafe { core::mem::transmute_copy(&pointer) }
}

// ---- shared contract (see the .cc) ----

fn elem(i: usize) -> Vec<u8> {
    let mut s = format!("k{i:06}").into_bytes();
    if i.is_multiple_of(3) {
        s.extend([b'x'; 40]);
    }
    if i.is_multiple_of(5) {
        s.extend(b"\0z");
    }
    s
}

fn val(i: usize) -> Vec<u8> {
    let mut s = format!("v{i}").into_bytes();
    if i.is_multiple_of(4) {
        s.extend([b'y'; 50]);
    }
    s
}

fn vals(i: usize) -> Vec<Vec<u8>> {
    (0..i % 4).map(|j| val(i * 10 + j)).collect()
}

fn u(i: usize) -> u64 {
    i as u64 * 1000 + 7
}

fn new_elem() -> Vec<u8> {
    [b"m-new".as_slice(), &[b'n'; 30]].concat()
}

fn new_val() -> Vec<u8> {
    [b"nv".as_slice(), &[b'w'; 60]].concat()
}

const NEW_U: u64 = u64::MAX;

fn index_of(bytes: &[u8]) -> usize {
    std::str::from_utf8(&bytes[1..7]).unwrap().parse().unwrap()
}

fn sevens(i: usize) -> bool {
    i % 7 == 3
}

/// Indices present before (`mutated == false`) or after the mutation.
fn indices(n: usize, mutated: bool) -> Vec<usize> {
    if mutated {
        (1..n.saturating_sub(1)).filter(|i| !sevens(*i)).collect()
    } else {
        (0..n).collect()
    }
}

/// Deterministic shuffle of 0..n (LCG), so Rust tree inserts are unsorted.
fn shuffled(n: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..n).collect();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for at in (1..n).rev() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        order.swap(at, (state >> 33) as usize % (at + 1));
    }
    order
}

fn bytes(s: *const GnuString) -> Vec<u8> {
    unsafe { GnuString::as_bytes(s) }.to_vec()
}

unsafe fn put(s: *mut GnuString, b: &[u8]) {
    unsafe { GnuString::construct_from(s, b) };
}

// ---- per-container Rust side ----

type Build = unsafe extern "C" fn(*mut c_void, usize);
type Check = unsafe extern "C" fn(*const c_void, usize, c_int) -> c_int;
type Mutate = unsafe extern "C" fn(*mut c_void);
type Valid = unsafe extern "C" fn(*const c_void) -> c_int;

trait Case {
    type C;
    type Item: PartialEq + std::fmt::Debug;
    const NAME: &'static str;
    const TREE: bool;
    fn want(i: usize) -> Self::Item;
    fn fresh() -> Self::Item;
    unsafe fn build(c: *mut Self::C, n: usize);
    unsafe fn items(c: *mut Self::C) -> Vec<Self::Item>;
    unsafe fn mutate(c: *mut Self::C);
    unsafe fn destroy(c: *mut Self::C);
}

struct Vs;
impl Case for Vs {
    type C = GnuVector<GnuString>;
    type Item = Vec<u8>;
    const NAME: &'static str = "vs";
    const TREE: bool = false;
    fn want(i: usize) -> Vec<u8> {
        elem(i)
    }
    fn fresh() -> Vec<u8> {
        new_elem()
    }
    unsafe fn build(c: *mut Self::C, n: usize) {
        unsafe {
            GnuVector::construct(c);
            for i in 0..n {
                GnuVector::push_with(c, |s| put(s, &elem(i)));
            }
        }
    }
    unsafe fn items(c: *mut Self::C) -> Vec<Vec<u8>> {
        unsafe { GnuVector::as_slice(c) }
            .iter()
            .map(|s| bytes(s))
            .collect()
    }
    unsafe fn mutate(c: *mut Self::C) {
        unsafe {
            if GnuVector::len(c) > 0 {
                GnuVector::remove(c, 0);
            }
            if GnuVector::len(c) > 0 {
                GnuVector::remove(c, GnuVector::len(c) - 1);
            }
            GnuVector::retain(c, |s| !sevens(index_of(GnuString::as_bytes(s))));
            GnuVector::push_with(c, |s| put(s, &new_elem()));
        }
    }
    unsafe fn destroy(c: *mut Self::C) {
        unsafe { GnuVector::destroy(c) };
    }
}

struct Vu;
impl Case for Vu {
    type C = GnuVector<u64>;
    type Item = u64;
    const NAME: &'static str = "vu";
    const TREE: bool = false;
    fn want(i: usize) -> u64 {
        u(i)
    }
    fn fresh() -> u64 {
        NEW_U
    }
    unsafe fn build(c: *mut Self::C, n: usize) {
        unsafe {
            GnuVector::construct(c);
            GnuVector::reserve(c, n / 2);
            for i in 0..n {
                GnuVector::push_with(c, |v| v.write(u(i)));
            }
        }
    }
    unsafe fn items(c: *mut Self::C) -> Vec<u64> {
        unsafe { GnuVector::as_slice(c) }.to_vec()
    }
    unsafe fn mutate(c: *mut Self::C) {
        unsafe {
            if GnuVector::len(c) > 0 {
                GnuVector::remove(c, 0);
            }
            if GnuVector::len(c) > 0 {
                GnuVector::remove(c, GnuVector::len(c) - 1);
            }
            GnuVector::retain(c, |v| !sevens((*v / 1000) as usize));
            GnuVector::push_with(c, |v| v.write(NEW_U));
        }
    }
    unsafe fn destroy(c: *mut Self::C) {
        unsafe { GnuVector::destroy(c) };
    }
}

struct Ls;
impl Case for Ls {
    type C = GnuList<GnuString>;
    type Item = Vec<u8>;
    const NAME: &'static str = "ls";
    const TREE: bool = false;
    fn want(i: usize) -> Vec<u8> {
        elem(i)
    }
    fn fresh() -> Vec<u8> {
        new_elem()
    }
    unsafe fn build(c: *mut Self::C, n: usize) {
        unsafe {
            GnuList::construct(c);
            for i in 0..n {
                GnuList::push_back_with(c, |s| put(s, &elem(i)));
            }
        }
    }
    unsafe fn items(c: *mut Self::C) -> Vec<Vec<u8>> {
        unsafe { GnuList::iter(c) }.map(|s| bytes(s)).collect()
    }
    unsafe fn mutate(c: *mut Self::C) {
        unsafe {
            let n = GnuList::len(c);
            GnuList::retain(c, |s| {
                let i = index_of(GnuString::as_bytes(s));
                i != 0 && i + 1 != n && !sevens(i)
            });
            GnuList::push_back_with(c, |s| put(s, &new_elem()));
        }
    }
    unsafe fn destroy(c: *mut Self::C) {
        unsafe { GnuList::destroy(c) };
    }
}

struct Ss;
impl Case for Ss {
    type C = GnuSet<GnuString>;
    type Item = Vec<u8>;
    const NAME: &'static str = "ss";
    const TREE: bool = true;
    fn want(i: usize) -> Vec<u8> {
        elem(i)
    }
    fn fresh() -> Vec<u8> {
        new_elem()
    }
    unsafe fn build(c: *mut Self::C, n: usize) {
        unsafe {
            GnuSet::construct(c);
            for i in shuffled(n) {
                assert!(GnuSet::insert(c, &elem(i)).1);
            }
        }
    }
    unsafe fn items(c: *mut Self::C) -> Vec<Vec<u8>> {
        unsafe { GnuSet::iter(c) }.map(|s| bytes(s)).collect()
    }
    unsafe fn mutate(c: *mut Self::C) {
        unsafe {
            let n = GnuSet::len(c);
            GnuSet::retain(c, |s| {
                let i = index_of(GnuString::as_bytes(s));
                i != 0 && i + 1 != n && !sevens(i)
            });
            assert!(GnuSet::insert(c, &new_elem()).1);
        }
    }
    unsafe fn destroy(c: *mut Self::C) {
        unsafe { GnuSet::destroy(c) };
    }
}

struct Mss;
impl Case for Mss {
    type C = GnuMap<GnuString, GnuString>;
    type Item = (Vec<u8>, Vec<u8>);
    const NAME: &'static str = "mss";
    const TREE: bool = true;
    fn want(i: usize) -> Self::Item {
        (elem(i), val(i))
    }
    fn fresh() -> Self::Item {
        (new_elem(), new_val())
    }
    unsafe fn build(c: *mut Self::C, n: usize) {
        unsafe {
            GnuMap::construct(c);
            for i in shuffled(n) {
                assert!(GnuMap::insert_with(c, &elem(i), |v| put(v, &val(i))).1);
            }
        }
    }
    unsafe fn items(c: *mut Self::C) -> Vec<Self::Item> {
        unsafe { GnuMap::iter(c) }
            .map(|(k, v)| (bytes(k), bytes(v)))
            .collect()
    }
    unsafe fn mutate(c: *mut Self::C) {
        unsafe {
            let n = GnuMap::len(c);
            GnuMap::retain(c, |k, _| {
                let i = index_of(GnuString::as_bytes(k));
                i != 0 && i + 1 != n && !sevens(i)
            });
            assert!(GnuMap::insert_with(c, &new_elem(), |v| put(v, &new_val())).1);
        }
    }
    unsafe fn destroy(c: *mut Self::C) {
        unsafe { GnuMap::destroy(c) };
    }
}

struct Msv;
impl Case for Msv {
    type C = GnuMap<GnuString, GnuVector<GnuString>>;
    type Item = (Vec<u8>, Vec<Vec<u8>>);
    const NAME: &'static str = "msv";
    const TREE: bool = true;
    fn want(i: usize) -> Self::Item {
        (elem(i), vals(i))
    }
    fn fresh() -> Self::Item {
        (new_elem(), vec![new_val()])
    }
    unsafe fn build(c: *mut Self::C, n: usize) {
        unsafe {
            GnuMap::construct(c);
            for i in shuffled(n) {
                let (v, inserted) = GnuMap::insert_with(c, &elem(i), |v| GnuVector::construct(v));
                assert!(inserted);
                for s in vals(i) {
                    GnuVector::push_with(v, |slot| put(slot, &s));
                }
            }
        }
    }
    unsafe fn items(c: *mut Self::C) -> Vec<Self::Item> {
        unsafe { GnuMap::iter(c) }
            .map(|(k, v)| {
                (
                    bytes(k),
                    unsafe { GnuVector::as_slice(v) }
                        .iter()
                        .map(|s| bytes(s))
                        .collect(),
                )
            })
            .collect()
    }
    unsafe fn mutate(c: *mut Self::C) {
        unsafe {
            let n = GnuMap::len(c);
            GnuMap::retain(c, |k, _| {
                let i = index_of(GnuString::as_bytes(k));
                i != 0 && i + 1 != n && !sevens(i)
            });
            let (v, inserted) = GnuMap::insert_with(c, &new_elem(), |v| GnuVector::construct(v));
            assert!(inserted);
            GnuVector::push_with(v, |slot| put(slot, &new_val()));
        }
    }
    unsafe fn destroy(c: *mut Self::C) {
        unsafe { GnuMap::destroy(c) };
    }
}

unsafe fn rust_check<K: Case>(c: *mut K::C, n: usize, mutated: bool) {
    let mut want: Vec<K::Item> = indices(n, mutated).into_iter().map(K::want).collect();
    if mutated {
        want.push(K::fresh());
    }
    assert_eq!(
        unsafe { K::items(c) },
        want,
        "{} n={n} mutated={mutated}",
        K::NAME
    );
}

fn round_trip<K: Case>() {
    let build: Build = sym(&format!("gx_{}_build", K::NAME));
    let check: Check = sym(&format!("gx_{}_check", K::NAME));
    let mutate: Mutate = sym(&format!("gx_{}_mutate", K::NAME));
    let destroy: Mutate = sym(&format!("gx_{}_destroy", K::NAME));
    let valid: Option<Valid> = K::TREE.then(|| sym(&format!("gx_{}_valid", K::NAME)));
    let cxx_ok = |c: *mut K::C, n: usize, mutated: bool| {
        let c = c.cast::<c_void>();
        assert_eq!(
            unsafe { check(c, n, mutated.into()) },
            0,
            "{} C++ check n={n} mutated={mutated}",
            K::NAME
        );
        if let Some(valid) = valid {
            assert_eq!(
                unsafe { valid(c) },
                0,
                "{} C++ rb invariants n={n}",
                K::NAME
            );
        }
    };
    for n in [0, 1, 2, 3, 4, 17, 1000, 1500] {
        let mut storage = Box::new(MaybeUninit::<K::C>::uninit());
        let c = storage.as_mut_ptr();
        unsafe {
            // Rust builds; C++ reads, mutates, destroys.
            K::build(c, n);
            cxx_ok(c, n, false);
            mutate(c.cast());
            rust_check::<K>(c, n, true);
            cxx_ok(c, n, true);
            destroy(c.cast());

            // C++ builds; Rust reads, mutates, drops.
            build(c.cast(), n);
            rust_check::<K>(c, n, false);
            K::mutate(c);
            cxx_ok(c, n, true);
            rust_check::<K>(c, n, true);
            K::destroy(c);
        }
    }
}

#[test]
fn vector_of_strings() {
    round_trip::<Vs>();
}

#[test]
fn vector_of_u64() {
    round_trip::<Vu>();
}

#[test]
fn list_of_strings() {
    round_trip::<Ls>();
}

#[test]
fn set_of_strings() {
    round_trip::<Ss>();
}

#[test]
fn map_of_strings() {
    round_trip::<Mss>();
}

#[test]
fn map_of_string_vectors() {
    round_trip::<Msv>();
}

#[test]
fn sizes_match_libstdcxx() {
    let sizes: unsafe extern "C" fn(*mut [usize; 7]) = sym("gx_sizes");
    let mut got = [0usize; 7];
    unsafe { sizes(&mut got) };
    let want = [
        size_of::<GnuString>(),
        size_of::<GnuVector<GnuString>>(),
        size_of::<GnuList<GnuString>>(),
        size_of::<GnuSet<GnuString>>(),
        size_of::<GnuMap<GnuString, GnuString>>(),
        size_of::<gnucxx::GnuPair<GnuString, GnuString>>(),
        32,
    ];
    assert_eq!(got, want);
}

#[test]
fn strings_both_ways() {
    type Build = unsafe extern "C" fn(*mut c_void, *const c_char, usize);
    type Equals = unsafe extern "C" fn(*const c_void, *const c_char, usize) -> c_int;
    let build: Build = sym("gx_string_build");
    let equals: Equals = sym("gx_string_equals");
    let append: Build = sym("gx_string_append");
    let destroy: Mutate = sym("gx_string_destroy");
    let heap = vec![b'h'; 100];
    let cases: [&[u8]; 5] = [b"", b"small", b"a\0b\xff", &[b'f'; 15], &heap];
    for case in cases {
        let mut storage = Box::new(MaybeUninit::<GnuString>::uninit());
        let s = storage.as_mut_ptr();
        unsafe {
            put(s, case);
            assert_eq!(equals(s.cast(), case.as_ptr().cast(), case.len()), 0);
            append(s.cast(), b"+tail".as_ptr().cast(), 5);
            assert_eq!(bytes(s), [case, b"+tail"].concat());
            destroy(s.cast());

            build(s.cast(), case.as_ptr().cast(), case.len());
            assert_eq!(bytes(s), case);
            GnuString::assign(s, &[case, case, b"!"].concat());
            let now = bytes(s);
            assert_eq!(equals(s.cast(), now.as_ptr().cast(), now.len()), 0);
            GnuString::destroy(s);
        }
    }
}

// ---- sret! and data_symbols! end to end ----

sret! {
    symbol = "gnucxx_test_sret";
    pub unsafe extern "C-unwind" fn sret_impl(out: *mut GnuString, tag: *const u8, n: usize) -> *mut GnuString {
        let tag = unsafe { std::ffi::CStr::from_ptr(tag.cast()) }.to_bytes();
        let text = [tag, b":", n.to_string().as_bytes(), &[b'!'; 40]].concat();
        unsafe { put(out, &text) };
        out
    }
}

unsafe extern "C" {
    #[link_name = "gnucxx_test_sret"]
    fn sret_entry();
}

data_symbols! {
    (name PROBE_NAME "_ZTS11GnucxxProbe" "11GnucxxProbe")
    (info PROBE_INFO "_ZTI11GnucxxProbe" PROBE_NAME)
    (table PROBE_TABLE "_ZTV11GnucxxProbe" PROBE_INFO
        [probe_d1, probe_d0, gnucxx::cxa_pure_virtual])
}

static PROBE_DELETED: AtomicUsize = AtomicUsize::new(0);

extern "C" fn probe_d1(_this: *mut c_void) {}

extern "C" fn probe_d0(this: *mut c_void) {
    probe_d1(this);
    PROBE_DELETED.fetch_add(1, Ordering::SeqCst);
    unsafe { gnu_delete(this, size_of::<*mut c_void>()) };
}

#[test]
fn sret_returns_a_string_to_cxx() {
    let call: unsafe extern "C" fn(*const c_void) -> c_int = sym("gx_sret");
    assert_eq!(unsafe { call(sret_entry as *const c_void) }, 0);
}

#[test]
fn rtti_data_symbols_drive_typeid_and_delete() {
    let rtti: unsafe extern "C" fn(*const c_void, *const c_void) -> c_int = sym("gx_rtti");
    let ti = (&raw const PROBE_INFO).cast::<c_void>();
    let vt = (&raw const PROBE_TABLE).cast::<c_void>();
    assert_eq!(unsafe { rtti(ti, vt) }, 0);
    assert_eq!(PROBE_DELETED.load(Ordering::SeqCst), 1);
}

// ---- export_pair! ----

static PAIR_CALLS: AtomicUsize = AtomicUsize::new(0);

export_pair! {
    "gnucxx_test_pair_a" => pair_a, "gnucxx_test_pair_b" => pair_b;
    unsafe extern "C-unwind" fn pair_impl(add: usize, tag: usize) -> usize {
        PAIR_CALLS.fetch_add(add, Ordering::SeqCst);
        tag + 1
    }
}

#[test]
fn pair_exports_both_symbols_with_one_implementation() {
    let before = PAIR_CALLS.load(Ordering::SeqCst);
    assert_eq!(unsafe { pair_a(1, 10) }, 11);
    assert_eq!(unsafe { pair_b(2, 20) }, 21);
    assert_eq!(PAIR_CALLS.load(Ordering::SeqCst) - before, 3);
}

#[test]
fn data_symbols_have_the_itanium_shapes() {
    assert_eq!(&PROBE_NAME, b"11GnucxxProbe\0");
    assert_eq!(PROBE_INFO.len(), 2);
    assert_eq!(PROBE_INFO[1].0, PROBE_NAME.as_ptr().cast());
    assert_eq!(PROBE_TABLE.len(), 5);
    assert!(PROBE_TABLE[0].0.is_null());
    assert_eq!(PROBE_TABLE[1].0, (&raw const PROBE_INFO).cast());
    assert_eq!(PROBE_TABLE[2].0, probe_d1 as *const c_void);
    assert_eq!(PROBE_TABLE[3].0, probe_d0 as *const c_void);
    assert_eq!(PROBE_TABLE[4].0, gnucxx::cxa_pure_virtual as *const c_void);
}
