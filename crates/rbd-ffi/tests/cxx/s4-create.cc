// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S4 consumer: RBD::create/create2/3/4, clone/2/3/4,
// remove/remove_with_progress, rename, list, list2,
// features_to_string/features_from_string (spec section 13, S4), plus the two
// librbd-internal feature string symbols rbd-mirror imports (OQ 176 b).
// Offline: argument checks, the implicit-this guard, the feature string
// round trip including unknown names and the set-any error state, and the
// list (rep-ok, untouched on error) vs list2 (rep, cleared first) container
// contracts. With librados and CEPH_CONF: the full lifecycle on a test pool;
// the remove_with_progress callback reports every slot (100%).
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <ostream>
#include <sstream>
#include <string>
#include <vector>

#include <rbd/librbd.hpp>

#include "cxx-test.h"

namespace {

// Records one update_progress call per slot; the final slot is
// total - 1, so calls == total && offset == total - 1 is 100%.
struct RemoveProgress : librbd::ProgressContext {
  std::atomic<uint64_t> offset{0};
  std::atomic<uint64_t> total{0};
  int calls = 0;
  int update_progress(uint64_t o, uint64_t t) override {
    offset = o;
    total = t;
    ++calls;
    return 0;
  }
};

// The librbd-internal feature string helpers (OQ 176 b): not in librbd.hpp,
// so declared by their exact mangled names (extern "C" stops re-mangling).
extern "C" std::string
_ZN6librbd22rbd_features_to_stringB5cxx11EmPSo(unsigned long, std::ostream *);
extern "C" unsigned long
_ZN6librbd24rbd_features_from_stringERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPSo(
    const std::string &, std::ostream *);

}  // namespace

int main() {
  // Non-static members take the implicit this first and never write through
  // it: guard bytes after the 1-byte RBD catch it. A null IoCtx reference is
  // -EINVAL for every method (spec section 12).
  {
    struct Guarded {
      librbd::RBD rbd;
      unsigned char guard[55];
    };
    Guarded *g = new Guarded;
    memset(g->guard, 0x5a, sizeof g->guard);
    librados::IoCtx *null_io = nullptr;
    int order = 0;
    librbd::ImageOptions opts;
    RemoveProgress prog;
    std::vector<std::string> names;
    std::vector<librbd::image_spec_t> images;
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("create-null-io", g->rbd.create(*null_io, "s4", 1, &order) == -EINVAL, -EINVAL, "null");
      EXPECT("create2-null-io", g->rbd.create2(*null_io, "s4", 1, 61, &order) == -EINVAL, -EINVAL, "null");
      EXPECT("create3-null-io", g->rbd.create3(*null_io, "s4", 1, 61, &order, 4096, 2) == -EINVAL, -EINVAL, "null");
      EXPECT("create4-null-io", g->rbd.create4(*null_io, "s4", 1, opts) == -EINVAL, -EINVAL, "null");
      EXPECT("clone-null-io", g->rbd.clone(*null_io, "p", "s", *null_io, "c", 61, &order) == -EINVAL, -EINVAL, "null");
      EXPECT("clone2-null-io", g->rbd.clone2(*null_io, "p", "s", *null_io, "c", 61, &order, 4096, 2) == -EINVAL, -EINVAL, "null");
      EXPECT("clone3-null-io", g->rbd.clone3(*null_io, "p", "s", *null_io, "c", opts) == -EINVAL, -EINVAL, "null");
      EXPECT("clone4-null-io", g->rbd.clone4(*null_io, "p", 1, *null_io, "c", opts) == -EINVAL, -EINVAL, "null");
      EXPECT("remove-null-io", g->rbd.remove(*null_io, "s4") == -EINVAL, -EINVAL, "null");
      EXPECT("remove-with-progress-null-io", g->rbd.remove_with_progress(*null_io, "s4", prog) == -EINVAL, -EINVAL, "null");
      EXPECT("rename-null-io", g->rbd.rename(*null_io, "s4", "s5") == -EINVAL, -EINVAL, "null");
      EXPECT("list-null-io", g->rbd.list(*null_io, names) == -EINVAL, -EINVAL, "null");
      EXPECT("list2-null-io", g->rbd.list2(*null_io, &images) == -EINVAL, -EINVAL, "null");
      EXPECT("features-to-string-null-out", g->rbd.features_to_string(61, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("features-from-string-null-out", g->rbd.features_from_string(std::string("layering"), nullptr) == -EINVAL, -EINVAL, "null");
    }
    bool intact = true;
    for (unsigned char b : g->guard) {
      intact = intact && b == 0x5a;
    }
    EXPECT("s4-this-untouched", intact, 0, intact ? "true" : "false");
    delete g;
  }

  // list is rep-ok (untouched on error), list2 is rep (cleared first).
  {
    librbd::RBD rbd;
    librados::IoCtx *null_io = nullptr;
    std::vector<std::string> names;
    names.push_back("sentinel");
    std::vector<librbd::image_spec_t> images;
    images.push_back(librbd::image_spec_t{"sentinel", "sentinel"});
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("list-null-io-untouched", rbd.list(*null_io, names) == -EINVAL && names.size() == 1 && names[0] == "sentinel", -EINVAL, "null");
      EXPECT("list2-null-io-cleared", rbd.list2(*null_io, &images) == -EINVAL && images.empty(), -EINVAL, "null");
    }
  }

  // Feature strings: round trip, default mask, and the set-any error state.
  {
    librbd::RBD rbd;
    std::string s = "sentinel";
    uint64_t f = 0;
    EXPECT("features-to-string", rbd.features_to_string(61, &s) == 0 &&
      s == "deep-flatten,exclusive-lock,fast-diff,layering,object-map", 0, jstr(s));
    EXPECT("features-from-string", rbd.features_from_string(s, &f) == 0 && f == 61, 0, jnum(f));
    EXPECT("features-from-string-empty-default", rbd.features_from_string(std::string(), &f) == 0 && f == 61, 0, jnum(f));
    // Unknown name: -EINVAL, the known bits parsed so far stay (set-any).
    f = 0xA5A5A5A5A5A5A5A5ULL;
    EXPECT("features-from-string-unknown-name", rbd.features_from_string(std::string("layering,bogus"), &f) == -EINVAL && f == 1, -EINVAL, jnum(f));
    // Unknown bit: -EINVAL, the known names stay (set-any).
    s = "sentinel";
    EXPECT("features-to-string-unknown-bit", rbd.features_to_string(61ULL | (1ULL << 20), &s) == -EINVAL &&
      s == "deep-flatten,exclusive-lock,fast-diff,layering,object-map", -EINVAL, jstr(s));
  }

  // The librbd-internal feature strings (OQ 176 b): the return value is the
  // contract (names / bits); the diagnostics stream is not written (spec S4
  // OPEN note: no exported ostream::write symbol, stock text unconfirmed).
  {
    std::ostringstream ok;
    std::string s = _ZN6librbd22rbd_features_to_stringB5cxx11EmPSo(61, &ok);
    EXPECT("internal-to-string", s == "deep-flatten,exclusive-lock,fast-diff,layering,object-map", 0, jstr(s));
    std::ostringstream bad;
    s = _ZN6librbd22rbd_features_to_stringB5cxx11EmPSo(61ULL | (1ULL << 20), &bad);
    EXPECT("internal-to-string-unknown-bit", s == "deep-flatten,exclusive-lock,fast-diff,layering,object-map", 0, jstr(s));
    std::ostringstream parse_ok;
    uint64_t f = _ZN6librbd24rbd_features_from_stringERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPSo("layering", &parse_ok);
    EXPECT("internal-from-string", f == 1, 0, jnum(f));
    std::ostringstream parse_bad;
    f = _ZN6librbd24rbd_features_from_stringERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPSo("layering,bogus", &parse_bad);
    EXPECT("internal-from-string-unknown-name", f == 1, 0, jnum(f));
    f = _ZN6librbd24rbd_features_from_stringERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPSo("bogus", &parse_bad);
    EXPECT("internal-from-string-all-unknown", f == 0, 0, jnum(f));
  }

#ifdef HAS_RADOS
  if (getenv("CEPH_CONF") != nullptr) {
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s4create-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 ||
        rados_conf_read_file(cluster, nullptr) != 0 || rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s4-create"));
      return 0;
    }
    rados_ioctx_create(cluster, pool, &io);
    if (io == nullptr) {
      rados_pool_create(cluster, pool);
      rados_ioctx_create(cluster, pool, &io);
    }
    if (io != nullptr) {
      librados::IoCtx io_ctx;
      librados::IoCtx::from_rados_ioctx_t(io, io_ctx);
      librbd::RBD rbd;
      int order = 0;

      // The create family.
      int rc = rbd.create(io_ctx, "s4-base", 1ULL << 20, &order);
      EXPECT("cluster-create", rc == 0, rc, "null");
      rc = rbd.create2(io_ctx, "s4-features", 1ULL << 20, 61, &order);
      EXPECT("cluster-create2", rc == 0 && order > 0, rc, jnum(order));
      rc = rbd.create3(io_ctx, "s4-stripe", 1ULL << 20, 61, &order, 4096, 2);
      EXPECT("cluster-create3", rc == 0, rc, "null");
      {
        librbd::ImageOptions opts;
        opts.set(RBD_IMAGE_OPTION_ORDER, uint64_t(21));
        rc = rbd.create4(io_ctx, "s4-opts", 1ULL << 20, opts);
        EXPECT("cluster-create4", rc == 0, rc, "null");
      }

      // A snapshot of the base for the clone family. Our C API scopes the
      // snapshot operations to an open image handle (the pinned header
      // declares the stock ioctx-scoped signatures), so resolve the symbols
      // by name and use their real image-scoped forms.
      void *rbd_lib = dlopen("librbd.so.1", RTLD_NOW | RTLD_LOCAL);
      auto snap_create = reinterpret_cast<int (*)(void *, const char *)>(dlsym(rbd_lib, "rbd_snap_create"));
      auto snap_get_id = reinterpret_cast<int (*)(void *, const char *, uint64_t *)>(dlsym(rbd_lib, "rbd_snap_get_id"));
      auto snap_protect = reinterpret_cast<int (*)(void *, const char *)>(dlsym(rbd_lib, "rbd_snap_protect"));
      EXPECT("cluster-snap-symbols", snap_create != nullptr && snap_get_id != nullptr && snap_protect != nullptr, 0, "null");
      rbd_image_t base_img = nullptr;
      rc = rbd_open(io, "s4-base", &base_img, nullptr);
      EXPECT("cluster-open-base", rc == 0, rc, "null");
      EXPECT("cluster-snap", snap_create(base_img, "s4-snap1") == 0, 0, "null");
      uint64_t snap_id = 0;
      EXPECT("cluster-snap-id", snap_get_id(base_img, "s4-snap1", &snap_id) == 0 && snap_id != 0, 0, jnum(snap_id));
      // Clone format 1 (the cluster default here) needs a protected parent snapshot.
      EXPECT("cluster-snap-protect", snap_protect(base_img, "s4-snap1") == 0, 0, "null");
      EXPECT("cluster-close-base", rbd_close(base_img) == 0, 0, "null");

      rc = rbd.clone(io_ctx, "s4-base", "s4-snap1", io_ctx, "s4-child", 61, &order);
      EXPECT("cluster-clone", rc == 0, rc, "null");
      rc = rbd.clone2(io_ctx, "s4-base", "s4-snap1", io_ctx, "s4-child2", 61, &order, 4096, 2);
      EXPECT("cluster-clone2", rc == 0, rc, "null");
      {
        librbd::ImageOptions opts;
        rc = rbd.clone3(io_ctx, "s4-base", "s4-snap1", io_ctx, "s4-child3", opts);
        EXPECT("cluster-clone3", rc == 0, rc, "null");
      }
      {
        librbd::ImageOptions opts;
        rc = rbd.clone4(io_ctx, "s4-base", snap_id, io_ctx, "s4-child4", opts);
        EXPECT("cluster-clone4", rc == 0, rc, "null");
      }
      EXPECT("cluster-clone-missing-snap", rbd.clone(io_ctx, "s4-base", "s4-absent", io_ctx, "s4-childx", 61, &order) == -ENOENT, -ENOENT, "null");
      EXPECT("cluster-clone-missing-parent", rbd.clone(io_ctx, "s4-absent", "s4-snap1", io_ctx, "s4-childy", 61, &order) == -ENOENT, -ENOENT, "null");

      // list: the fresh pool's eight images, in list2 order.
      {
        std::vector<std::string> names;
        rc = rbd.list(io_ctx, names);
        EXPECT("cluster-list", rc == 0 && names.size() == 8, rc, jnum(names.size()));
        bool has_base = false;
        for (const std::string &n : names) {
          if (n == "s4-base") has_base = true;
        }
        EXPECT("cluster-list-has-base", has_base, 0, "null");
        // rep-ok: a failing list leaves the vector untouched.
        std::vector<std::string> kept = names;
        librados::IoCtx *null_io = nullptr;
        // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
        if (!stock_oracle()) {
          EXPECT("cluster-list-error-untouched", rbd.list(*null_io, names) == -EINVAL && names == kept, -EINVAL, "null");
        }
      }

      // list2: ids and names, replaced (the sentinel is gone).
      {
        std::vector<librbd::image_spec_t> images;
        images.push_back(librbd::image_spec_t{"sentinel", "sentinel"});
        rc = rbd.list2(io_ctx, &images);
        EXPECT("cluster-list2", rc == 0 && images.size() == 8, rc, jnum(images.size()));
        bool sentinel = false;
        for (const auto &spec : images) {
          if (spec.id.empty() || spec.name.empty()) sentinel = true;
          if (spec.id == "sentinel" || spec.name == "sentinel") sentinel = true;
        }
        EXPECT("cluster-list2-replaced", !sentinel, 0, "null");
      }

      // rename.
      rc = rbd.rename(io_ctx, "s4-base", "s4-renamed");
      EXPECT("cluster-rename", rc == 0, rc, "null");
      EXPECT("cluster-rename-missing", rbd.rename(io_ctx, "s4-base", "s4-again") == -ENOENT, -ENOENT, "null");
      EXPECT("cluster-rename-eexists", rbd.rename(io_ctx, "s4-renamed", "s4-features") == -EEXIST, -EEXIST, "null");

      // remove the children first: the parent has layered children.
      EXPECT("cluster-remove-child", rbd.remove(io_ctx, "s4-child") == 0, 0, "null");
      EXPECT("cluster-remove-child2", rbd.remove(io_ctx, "s4-child2") == 0, 0, "null");
      EXPECT("cluster-remove-child3", rbd.remove(io_ctx, "s4-child3") == 0, 0, "null");
      EXPECT("cluster-remove-child4", rbd.remove(io_ctx, "s4-child4") == 0, 0, "null");
      EXPECT("cluster-remove-missing", rbd.remove(io_ctx, "s4-absent") == -ENOENT, -ENOENT, "null");

      // The parent keeps a protected snapshot: unprotect and remove it first
      // (an image with snapshots cannot be removed).
      {
        auto snap_unprotect = reinterpret_cast<int (*)(void *, const char *)>(dlsym(rbd_lib, "rbd_snap_unprotect"));
        auto snap_remove = reinterpret_cast<int (*)(void *, const char *)>(dlsym(rbd_lib, "rbd_snap_remove"));
        rbd_image_t parent = nullptr;
        rc = rbd_open(io, "s4-renamed", &parent, nullptr);
        EXPECT("cluster-open-parent", rc == 0 && snap_unprotect != nullptr && snap_remove != nullptr, rc, "null");
        EXPECT("cluster-snap-unprotect", snap_unprotect(parent, "s4-snap1") == 0, 0, "null");
        EXPECT("cluster-snap-remove", snap_remove(parent, "s4-snap1") == 0, 0, "null");
        EXPECT("cluster-close-parent", rbd_close(parent) == 0, 0, "null");
      }

      // remove_with_progress: the callback reports every slot (100%).
      {
        RemoveProgress prog;
        rc = rbd.remove_with_progress(io_ctx, "s4-renamed", prog);
        EXPECT("cluster-remove-with-progress", rc == 0, rc, "null");
        EXPECT("cluster-progress-100", prog.total > 0 && prog.calls == static_cast<int>(prog.total) &&
          prog.offset == prog.total - 1, 0, jnum(prog.calls));
      }

      EXPECT("cluster-remove-features", rbd.remove(io_ctx, "s4-features") == 0, 0, "null");
      EXPECT("cluster-remove-stripe", rbd.remove(io_ctx, "s4-stripe") == 0, 0, "null");
      EXPECT("cluster-remove-opts", rbd.remove(io_ctx, "s4-opts") == 0, 0, "null");
      {
        std::vector<std::string> names;
        EXPECT("cluster-list-empty", rbd.list(io_ctx, names) == 0 && names.empty(), 0, "null");
      }

      rados_ioctx_destroy(io);
      rados_pool_delete(cluster, pool);
    } else {
      report("cluster-skip", 0, jstr("no pool"));
    }
    rados_shutdown(cluster);
  } else {
    report("cluster-skip", 0, jstr("no CEPH_CONF"));
  }
#else
  report("cluster-skip", 0, jstr("no librados"));
#endif

  report("done", 0, jstr("s4-create"));
  return 0;
}
