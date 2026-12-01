// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S2 consumer: ProgressContext D0/D1/D2 and the seven RTTI data symbols (names, typeinfos, vtable layout), RBD /
// ImageOptions / PoolStats constructor and destructor aliases, app subclasses of the three virtual bases (destructor
// chain, typeid, dynamic_cast, cross-cast), and the sized global operator delete reached by D0. No cluster needed.
#include <dlfcn.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <typeinfo>

#include <rbd/librbd.hpp>

#include "cxx-test.h"

// Counting global allocation functions: D0 must free through the sized global operator delete (interposable).
static size_t g_sized_deletes = 0;
static size_t g_last_delete_size = 0;
static void *g_last_delete_ptr = nullptr;

void *operator new(size_t n) {
  void *p = malloc(n ? n : 1);
  if (!p) abort();
  return p;
}
void operator delete(void *p) noexcept { free(p); }
void operator delete(void *p, size_t n) noexcept {
  ++g_sized_deletes;
  g_last_delete_size = n;
  g_last_delete_ptr = p;
  free(p);
}

namespace {

int g_prog_dtors = 0;

struct Prog : librbd::ProgressContext {
  uint64_t off = 0, total = 0;
  int update_progress(uint64_t o, uint64_t t) override {
    off = o;
    total = t;
    return 0;
  }
  ~Prog() override { ++g_prog_dtors; }
};

struct Watcher : librbd::UpdateWatchCtx, librbd::QuiesceWatchCtx {
  int notifies = 0, quiesces = 0, unquiesces = 0;
  void handle_notify() override { ++notifies; }
  void handle_quiesce() override { ++quiesces; }
  void handle_unquiesce() override { ++unquiesces; }
};

void *lookup(void *lib, const char *name) {
  void *p = dlsym(lib, name);
  EXPECT(name, p != nullptr, 0, "\"present\"");
  return p;
}

}  // namespace

int main() {
  void *lib = dlopen("librbd.so.1", RTLD_NOW | RTLD_LOCAL);
  EXPECT("dlopen-librbd", lib != nullptr, 0, "null");

  // Typeinfo names (R, NUL-terminated).
  const struct { const char *sym; const char *value; } names[] = {
      {"_ZTSN6librbd15ProgressContextE", "N6librbd15ProgressContextE"},
      {"_ZTSN6librbd14UpdateWatchCtxE", "N6librbd14UpdateWatchCtxE"},
      {"_ZTSN6librbd15QuiesceWatchCtxE", "N6librbd15QuiesceWatchCtxE"},
  };
  for (const auto &n : names) {
    const char *p = static_cast<const char *>(lookup(lib, n.sym));
    EXPECT(n.sym, strcmp(p, n.value) == 0, 0, jstr(p));
  }

  // Typeinfos: {&class_type_info vtable + 16, &name}.
  void *cti_vt = dlsym(RTLD_DEFAULT, "_ZTVN10__cxxabiv117__class_type_infoE");
  EXPECT("class_type_info-vtable", cti_vt != nullptr, 0, "null");
  const char *ti_syms[] = {"_ZTIN6librbd15ProgressContextE", "_ZTIN6librbd14UpdateWatchCtxE", "_ZTIN6librbd15QuiesceWatchCtxE"};
  for (size_t i = 0; i < 3; ++i) {
    void **ti = static_cast<void **>(lookup(lib, ti_syms[i]));
    // The process-wide symbol: the executable may copy-relocate a name it references (UpdateWatchCtx and QuiesceWatchCtx
    // are base classes here), and the library's own relocations then bind to that copy, not to its own definition.
    void *name = dlsym(RTLD_DEFAULT, names[i].sym);
    EXPECT("typeinfo-shape", ti[0] == static_cast<char *>(cti_vt) + 16 && ti[1] == name, 0, jstr(ti_syms[i]));
  }

  // ProgressContext vtable: {0, &typeinfo, &D1 (or its D2 alias), &D0, &__cxa_pure_virtual} (spec section 2; stock
  // librbd leaves both destructor slots NULL, see the Note there).
  void **vt = static_cast<void **>(lookup(lib, "_ZTVN6librbd15ProgressContextE"));
  void *d0 = lookup(lib, "_ZN6librbd15ProgressContextD0Ev");
  void *d1 = lookup(lib, "_ZN6librbd15ProgressContextD1Ev");
  void *d2 = lookup(lib, "_ZN6librbd15ProgressContextD2Ev");
  EXPECT("vtable-offset-to-top", vt[0] == nullptr, 0, "null");
  EXPECT("vtable-typeinfo", vt[1] == dlsym(RTLD_DEFAULT, ti_syms[0]), 0, "null");
  // Slot 2 is the complete-object destructor: D1, or D2 when D1 is an alias of D2 (callers never compare vtable
  // entries with destructor symbol addresses).
  // Stock fills both destructor slots of this abstract class with NULL (spec section 2 Note), so only ours is checked.
  if (!stock_oracle()) {
    EXPECT("vtable-d1", vt[2] == d1 || vt[2] == d2, 0, "null");
    EXPECT("vtable-d0", vt[3] == d0, 0, "null");
  }
  EXPECT("vtable-pure-virtual", vt[4] == dlsym(RTLD_DEFAULT, "__cxa_pure_virtual"), 0, "null");
  // D1 and D2 are two exports at different addresses (spec section 2); only D0 must differ from D1.
  EXPECT("d0-differs-from-d1", d1 != d0 && d2 != d0, 0, "null");

  // Constructor and destructor pairs: both symbols are exported (distinct addresses, callers never compare them).
  const struct { const char *a; const char *b; } pairs[] = {
      {"_ZN6librbd3RBDC1Ev", "_ZN6librbd3RBDC2Ev"},
      {"_ZN6librbd3RBDD1Ev", "_ZN6librbd3RBDD2Ev"},
      {"_ZN6librbd12ImageOptionsC1Ev", "_ZN6librbd12ImageOptionsC2Ev"},
      {"_ZN6librbd12ImageOptionsC1EPv", "_ZN6librbd12ImageOptionsC2EPv"},
      {"_ZN6librbd12ImageOptionsC1ERKS0_", "_ZN6librbd12ImageOptionsC2ERKS0_"},
      {"_ZN6librbd12ImageOptionsD1Ev", "_ZN6librbd12ImageOptionsD2Ev"},
      {"_ZN6librbd9PoolStatsC1Ev", "_ZN6librbd9PoolStatsC2Ev"},
      {"_ZN6librbd9PoolStatsD1Ev", "_ZN6librbd9PoolStatsD2Ev"},
  };
  for (const auto &pr : pairs) {
    lookup(lib, pr.a);
    lookup(lib, pr.b);
  }

  // typeid of the bases and subclasses.
  EXPECT("typeid-progress", strcmp(typeid(librbd::ProgressContext).name(), "N6librbd15ProgressContextE") == 0, 0, "null");
  EXPECT("typeid-update", strcmp(typeid(librbd::UpdateWatchCtx).name(), "N6librbd14UpdateWatchCtxE") == 0, 0, "null");
  EXPECT("typeid-quiesce", strcmp(typeid(librbd::QuiesceWatchCtx).name(), "N6librbd15QuiesceWatchCtxE") == 0, 0, "null");

  // App subclass of ProgressContext: virtual call, dynamic_cast, delete through the base (Prog D0 -> ~Prog -> our D2).
  {
    Prog stack;
    librbd::ProgressContext &base = stack;
    EXPECT("progress-virtual-call", base.update_progress(7, 9) == 0 && stack.off == 7 && stack.total == 9, 0, "null");
    EXPECT("progress-typeid-dynamic", typeid(base) == typeid(Prog) && dynamic_cast<Prog *>(&base) == &stack, 0, "null");
  }
  EXPECT("progress-stack-dtor-chain", g_prog_dtors == 1, 0, jnum(g_prog_dtors));
  librbd::ProgressContext *heap = new Prog;
  delete heap;
  EXPECT("progress-heap-delete-via-base", g_prog_dtors == 2, 0, jnum(g_prog_dtors));

  // Our D0 on a plain 8-byte object: D1 (no-op), then sized operator delete(this, 8) through the app's definition.
  {
    void *obj = ::operator new(sizeof(librbd::ProgressContext));
    memset(obj, 0, 8);
    size_t before = g_sized_deletes;
    reinterpret_cast<void (*)(void *)>(d0)(obj);
    EXPECT("d0-sized-delete", g_sized_deletes == before + 1 && g_last_delete_size == 8 && g_last_delete_ptr == obj, 0, jnum(g_last_delete_size));
    size_t mid = g_sized_deletes;
    void *stack_like = ::operator new(8);
    reinterpret_cast<void (*)(void *)>(d1)(stack_like);
    reinterpret_cast<void (*)(void *)>(d2)(stack_like);
    EXPECT("d1-d2-do-not-free", g_sized_deletes == mid, 0, "null");
    ::operator delete(stack_like);
  }

  // Cross-cast between the two watch bases (typeinfo base lists compare by name against ours).
  {
    Watcher w;
    librbd::UpdateWatchCtx *u = &w;
    librbd::QuiesceWatchCtx *q = dynamic_cast<librbd::QuiesceWatchCtx *>(u);
    EXPECT("watch-cross-cast", q != nullptr && static_cast<librbd::QuiesceWatchCtx *>(&w) == q, 0, "null");
    u->handle_notify();
    q->handle_quiesce();
    q->handle_unquiesce();
    EXPECT("watch-virtual-calls", w.notifies == 1 && w.quiesces == 1 && w.unquiesces == 1, 0, "null");
  }
  return 0;
}
