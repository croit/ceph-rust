// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//
// Test provider shim for the rbd-ffi foreign boundary
// (doc/adr/0745-rbd-provider-foreign-boundary.md). It stands in for the C++
// librados a consumer loads: the GNU C++ ABI entry points rbd-ffi calls for a
// provider-owned IoCtx/std::string and the C watch entry points that invoke the
// Rust notification callback. It throws std::bad_alloc on demand so the tests
// can assert the documented outcome of each boundary.
//
// Mode comes from RBD_PROVIDER_SHIM_MODE:
//   ctor       the provider std::string constructor throws bad_alloc
//   assign     the provider std::string assignment throws bad_alloc
//   watch-ack  the notify ACK the Rust callback submits throws bad_alloc
//   watch-panic the provider delivers a notification (the Rust callback panics)
//
// stderr markers are the contract the Rust test asserts; rbd_test_shim_flags()
// reports the observed callbacks for the in-process checks.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>

namespace {

// Written by the constructor, checked by the destructor: a destructor call on
// an object whose constructor never returned must be reported, not executed.
constexpr uint64_t kMagic = 0x5242445348494d31ULL;
constexpr uint64_t kCheck = 0x5a5a5a5a5a5a5a5aULL;

struct StringStorage {
  uint64_t magic;
  uint64_t check;
  unsigned char rest[16];
};

enum {
  kFlagNotifyEntered = 1,
  kFlagNotifyReturned = 2,
  kFlagAckSubmitted = 4,
};

int g_flags = 0;
const char* g_mode = "";

void marker(const char* what) {
  std::fprintf(stderr, "SHIM %s\n", what);
  std::fflush(stderr);
}

bool mode_is(const char* expected) { return std::strcmp(g_mode, expected) == 0; }

[[noreturn]] void unconstructed_string_destroyed() {
  marker("UNCONSTRUCTED-STRING-DESTROYED");
  std::_Exit(77);
}

struct Init {
  Init() {
    const char* mode = std::getenv("RBD_PROVIDER_SHIM_MODE");
    g_mode = mode == nullptr ? "" : mode;
  }
} g_init;

}  // namespace

// ---- GNU C++ ABI provider entry points (librados::v14_2_0::IoCtx, std::string)

extern "C" void shim_iocx_ctor(void* self) asm("_ZN8librados7v14_2_05IoCtxC1Ev");
extern "C" void shim_iocx_ctor(void* self) {
  *static_cast<void**>(self) = nullptr;
}

extern "C" void shim_iocx_from(void* io, void** out)
    asm("_ZN8librados7v14_2_05IoCtx18from_rados_ioctx_tEPvRS1_");
extern "C" void shim_iocx_from(void* io, void** out) { *out = io; }

extern "C" void shim_iocx_dtor(void* self) asm("_ZN8librados7v14_2_05IoCtxD1Ev");
extern "C" void shim_iocx_dtor(void* self) {
  (void)self;
  marker("iocx-destroyed");
}

extern "C" void shim_string_ctor(void* self)
    asm("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC1Ev");
extern "C" void shim_string_ctor(void* self) {
  if (mode_is("ctor")) {
    throw std::bad_alloc();
  }
  auto* storage = static_cast<StringStorage*>(self);
  storage->magic = kMagic;
  storage->check = kCheck;
}

extern "C" void shim_string_dtor(void* self)
    asm("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED1Ev");
extern "C" void shim_string_dtor(void* self) {
  auto* storage = static_cast<StringStorage*>(self);
  if (storage->magic != kMagic || storage->check != kCheck) {
    unconstructed_string_destroyed();
  }
  storage->magic = 0;
  marker("string-destroyed");
}

extern "C" void* shim_string_assign(void* self, const char* bytes, size_t length)
    asm("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6assignEPKcm");
extern "C" void* shim_string_assign(void* self, const char* bytes, size_t length) {
  (void)bytes;
  (void)length;
  if (mode_is("assign")) {
    throw std::bad_alloc();
  }
  return self;
}

// ---- C provider entry points used by the watch path

// Framed HeaderNotify for "lock acquired" (opcode 0): version 7, body 20 bytes.
constexpr unsigned char kAcquired[26] = {7, 1, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                         0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

extern "C" int rados_watch3(
    void* io, const char* oid, uint64_t* cookie,
    void (*notify)(void*, uint64_t, uint64_t, uint64_t, void*, size_t),
    void (*error)(void*, uint64_t, int), uint32_t timeout, void* arg) {
  (void)io;
  (void)oid;
  (void)error;
  (void)timeout;
  *cookie = 23;
  if (notify == nullptr) {
    return 0;
  }
  g_flags |= kFlagNotifyEntered;
  marker("notify-entered");
  // A provider exception raised inside the Rust callback does not return here:
  // the Rust runtime's containment point terminates the process (the
  // documented fatal outcome), so this frame never observes it.
  notify(arg, 7, 23, 1, const_cast<unsigned char*>(kAcquired), sizeof(kAcquired));
  g_flags |= kFlagNotifyReturned;
  marker("notify-returned");
  return 0;
}

extern "C" int rados_unwatch2(void* io, uint64_t cookie) {
  (void)io;
  (void)cookie;
  return 0;
}

extern "C" int rados_watch_flush(void* cluster) {
  (void)cluster;
  return 0;
}

extern "C" int rados_watch_check(void* io, uint64_t cookie) {
  (void)io;
  (void)cookie;
  return 1;
}

extern "C" int rados_notify_ack(void* io, const char* oid, uint64_t notify_id,
                                uint64_t cookie, const char* buf, int buf_len) {
  (void)io;
  (void)oid;
  (void)notify_id;
  (void)cookie;
  (void)buf;
  (void)buf_len;
  if (mode_is("watch-ack") && (g_flags & kFlagAckSubmitted) == 0) {
    g_flags |= kFlagAckSubmitted;
    marker("ack-throws");
    throw std::bad_alloc();
  }
  return 0;
}

extern "C" int rbd_test_shim_flags() { return g_flags; }
