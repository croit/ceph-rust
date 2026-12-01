// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Rust-side unit tests. The libstdc++ round trip is `tests/containers.rs`.
use crate::{GnuElement, GnuKey, GnuList, GnuMap, GnuSet, GnuString, GnuVector};
use core::mem::MaybeUninit;
use std::boxed::Box;
use std::vec::Vec;
use std::{format, vec};

fn storage<T>() -> Box<MaybeUninit<T>> {
    Box::new(MaybeUninit::uninit())
}

fn bytes(s: *const GnuString) -> Vec<u8> {
    unsafe { GnuString::as_bytes(s) }.to_vec()
}

/// Deterministic shuffle of 0..n (LCG), so tree inserts are not sorted.
fn shuffled(n: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..n).collect();
    let mut state = 0x2545_f491_4f6c_dd1du64;
    for at in (1..n).rev() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        order.swap(at, (state >> 33) as usize % (at + 1));
    }
    order
}

#[test]
fn string_sso_heap_binary_and_relocate() {
    let mut a = storage::<GnuString>();
    let mut b = storage::<GnuString>();
    let (a, b) = (a.as_mut_ptr(), b.as_mut_ptr());
    unsafe {
        GnuString::construct(a);
        assert_eq!(GnuString::len(a), 0);
        GnuString::assign(a, b"sso\0\xff");
        assert_eq!(bytes(a), b"sso\0\xff");
        let heap = vec![0x83u8; 4096];
        GnuString::assign(a, &heap);
        assert_eq!(bytes(a), heap);
        GnuString::relocate(b, a);
        assert_eq!(bytes(b), heap);
        GnuString::construct_from(a, b"short");
        GnuString::destroy(b);
        GnuString::relocate(b, a);
        assert_eq!(bytes(b), b"short");
        GnuString::destroy(b);
    }
}

#[test]
fn vector_grows_removes_retains_and_clears() {
    let mut v = storage::<GnuVector<GnuString>>();
    let v = v.as_mut_ptr();
    unsafe {
        GnuVector::construct(v);
        assert_eq!(GnuVector::<GnuString>::capacity(v), 0);
        for i in 0..100 {
            GnuVector::push_with(v, |s| {
                GnuString::construct_from(s, format!("{i:040}").as_bytes())
            });
        }
        assert_eq!(GnuVector::len(v), 100);
        assert_eq!(GnuVector::<GnuString>::capacity(v), 128);
        GnuVector::remove(v, 0);
        GnuVector::remove(v, 98);
        GnuVector::retain(v, |s| GnuString::as_bytes(s).last() != Some(&b'3'));
        let seen: Vec<Vec<u8>> = GnuVector::as_slice(v).iter().map(|s| bytes(s)).collect();
        let want: Vec<Vec<u8>> = (1..99)
            .filter(|i| i % 10 != 3)
            .map(|i| format!("{i:040}").into_bytes())
            .collect();
        assert_eq!(seen, want);
        assert!(GnuVector::get(v, 1000).is_null());
        GnuVector::clear(v);
        assert_eq!(GnuVector::len(v), 0);
        assert_eq!(GnuVector::<GnuString>::capacity(v), 128);
        GnuVector::reserve(v, 200);
        assert!(GnuVector::<GnuString>::capacity(v) >= 200);
        GnuVector::destroy(v);
    }
}

#[test]
fn list_pushes_pops_and_retains() {
    let mut l = storage::<GnuList<u64>>();
    let l = l.as_mut_ptr();
    unsafe {
        GnuList::construct(l);
        assert!(GnuList::front(l).is_null() && GnuList::back(l).is_null());
        assert!(!GnuList::pop_front(l));
        for i in 0..10u64 {
            GnuList::push_back_with(l, |slot| slot.write(i));
        }
        assert_eq!(GnuList::len(l), 10);
        assert_eq!(*GnuList::front(l), 0);
        assert_eq!(*GnuList::back(l), 9);
        assert!(GnuList::pop_front(l));
        GnuList::retain(l, |v| *v % 2 == 0);
        let seen: Vec<u64> = GnuList::iter(l).map(|v| *v).collect();
        assert_eq!(seen, vec![2, 4, 6, 8]);
        assert_eq!(GnuList::len(l), 4);
        GnuList::destroy(l);
    }
}

#[test]
fn set_orders_dedups_and_erases() {
    let mut s = storage::<GnuSet<GnuString>>();
    let s = s.as_mut_ptr();
    let key = |i: usize| format!("k{i:06}");
    unsafe {
        GnuSet::construct(s);
        assert!(!GnuSet::remove(s, key(0).as_bytes()));
        for i in shuffled(2000) {
            assert!(GnuSet::insert(s, key(i).as_bytes()).1);
        }
        assert!(!GnuSet::insert(s, key(7).as_bytes()).1);
        assert_eq!(GnuSet::len(s), 2000);
        assert!(GnuSet::remove(s, key(0).as_bytes()) && GnuSet::remove(s, key(1999).as_bytes()));
        assert!(GnuSet::remove(s, key(500).as_bytes()));
        assert!(!GnuSet::remove(s, key(500).as_bytes()));
        GnuSet::retain(s, |k| GnuString::as_bytes(k)[6] != b'3');
        let seen: Vec<Vec<u8>> = GnuSet::iter(s).map(|k| bytes(k)).collect();
        let want: Vec<Vec<u8>> = (1..1999)
            .filter(|i| *i != 500 && i % 10 != 3)
            .map(|i| key(i).into_bytes())
            .collect();
        assert_eq!(seen, want);
        assert!(GnuSet::contains(s, key(1).as_bytes()));
        assert!(!GnuSet::contains(s, key(0).as_bytes()));
        GnuSet::destroy(s);
    }
}

#[test]
fn map_of_vectors_and_integer_keys() {
    let mut m = storage::<GnuMap<GnuString, GnuVector<GnuString>>>();
    let m = m.as_mut_ptr();
    let mut n = storage::<GnuMap<i64, u32>>();
    let n = n.as_mut_ptr();
    unsafe {
        GnuMap::construct(m);
        for i in shuffled(300) {
            let (value, inserted) =
                GnuMap::insert_with(m, format!("{i:03}").as_bytes(), |v| GnuVector::construct(v));
            assert!(inserted);
            for j in 0..i % 4 {
                GnuVector::push_with(value, |s| {
                    GnuString::construct_from(s, format!("{i}-{j}-{:050}", 0).as_bytes())
                });
            }
        }
        let (_, inserted) = GnuMap::insert_with(m, b"007", |_| unreachable!());
        assert!(!inserted);
        assert_eq!(GnuVector::len(GnuMap::get(m, b"007")), 3);
        assert!(GnuMap::get(m, b"nope").is_null());
        let keys: Vec<Vec<u8>> = GnuMap::iter(m).map(|(k, _)| bytes(k)).collect();
        assert_eq!(
            keys,
            (0..300)
                .map(|i| format!("{i:03}").into_bytes())
                .collect::<Vec<_>>()
        );
        GnuMap::destroy(m);

        GnuMap::construct(n);
        for i in shuffled(1000) {
            GnuMap::insert_with(n, &(i as i64 - 500), |v| v.write(i as u32));
        }
        let keys: Vec<i64> = GnuMap::iter(n).map(|(k, _)| *k).collect();
        assert_eq!(keys, (-500..500).collect::<Vec<_>>());
        GnuMap::retain(n, |k, _| *k >= 0);
        assert!(GnuMap::remove(n, &0) && GnuMap::remove(n, &499));
        assert_eq!(GnuMap::len(n), 498);
        GnuMap::destroy(n);
    }
}

#[test]
fn vector_relocates_self_referential_lists_and_sets() {
    let mut v = storage::<GnuVector<GnuList<u64>>>();
    let v = v.as_mut_ptr();
    let mut w = storage::<GnuVector<GnuSet<u64>>>();
    let w = w.as_mut_ptr();
    unsafe {
        GnuVector::construct(v);
        GnuVector::construct(w);
        for i in 0..20u64 {
            GnuVector::push_with(v, |l| {
                GnuList::construct(l);
                for j in 0..i % 3 {
                    GnuList::push_back_with(l, |x| x.write(j));
                }
            });
            GnuVector::push_with(w, |s| {
                GnuSet::construct(s);
                for j in 0..i % 3 {
                    GnuSet::insert(s, &j);
                }
            });
        }
        for (i, l) in GnuVector::as_slice(v).iter().enumerate() {
            let l = core::ptr::from_ref(l).cast_mut();
            assert_eq!(
                GnuList::iter(l).map(|x| *x).collect::<Vec<_>>(),
                (0..i as u64 % 3).collect::<Vec<_>>()
            );
            GnuList::push_back_with(l, |x| x.write(99));
            assert_eq!(*GnuList::back(l), 99);
        }
        for (i, s) in GnuVector::as_slice(w).iter().enumerate() {
            let s = core::ptr::from_ref(s).cast_mut();
            assert_eq!(
                GnuSet::iter(s).map(|x| *x).collect::<Vec<_>>(),
                (0..i as u64 % 3).collect::<Vec<_>>()
            );
            GnuSet::insert(s, &99);
            assert!(GnuSet::remove(s, &99));
        }
        GnuVector::destroy(v);
        GnuVector::destroy(w);
    }
}

/// A key whose destructor the unwind tests count: a key that was constructed
/// before a later step unwound must be destroyed, not leaked.
struct WatchedKey(u64);

static KEY_DESTROYS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

unsafe impl GnuElement for WatchedKey {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe { core::ptr::copy_nonoverlapping(src, dst, 1) };
    }

    unsafe fn destroy(_this: *mut Self) {
        KEY_DESTROYS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

unsafe impl GnuKey for WatchedKey {
    type Probe = u64;

    unsafe fn compare(this: *const Self, probe: &u64) -> core::cmp::Ordering {
        unsafe { (*this).0 }.cmp(probe)
    }

    unsafe fn construct_key(this: *mut Self, probe: &u64) {
        unsafe { this.write(WatchedKey(*probe)) };
    }
}

/// A construction that unwinds frees the unlinked node and destroys the key
/// that was already built for it (libstdc++'s `_M_create_node` catch does
/// both); a list element construction unwinds before the node is hooked, so
/// its node must go back to the allocator too.
#[test]
fn an_unwinding_construction_frees_the_node_and_its_key() {
    let nodes = crate::heap::FREED_NODES.load(core::sync::atomic::Ordering::Relaxed);
    let destroys = KEY_DESTROYS.load(core::sync::atomic::Ordering::Relaxed);
    let mut map = storage::<GnuMap<WatchedKey, GnuString>>();
    let map = map.as_mut_ptr();
    let mut list = storage::<GnuList<GnuString>>();
    let list = list.as_mut_ptr();
    unsafe {
        GnuMap::construct(map);
        GnuList::construct(list);
    }
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        GnuMap::insert_with(map, &7, |_| panic!("value construction failed"));
    }));
    let element = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        GnuList::push_back_with(list, |_| panic!("element construction failed"));
    }));
    assert!(value.is_err() && element.is_err());
    assert_eq!(
        crate::heap::FREED_NODES.load(core::sync::atomic::Ordering::Relaxed) - nodes,
        2
    );
    assert_eq!(
        KEY_DESTROYS.load(core::sync::atomic::Ordering::Relaxed) - destroys,
        1
    );
    unsafe {
        assert_eq!((GnuMap::len(map), GnuList::len(list)), (0, 0));
        GnuMap::destroy(map);
        GnuList::destroy(list);
    }
}
