// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S9 consumer: the librbd::Image maintenance family (spec section 13,
// S9): resize/resize2/resize_with_progress, flatten/flatten_with_progress,
// sparsify/sparsify_with_progress, copy/copy2/copy3/copy4 and their
// *_with_progress forms, deep_copy(+progress), rebuild_object_map,
// check_object_map (no C API) and the encryption entry points.
// Offline: argument checks on a closed image (ctx null) — every method is
// -EINVAL (spec section 12), and a closed destination Image&/ImageOptions& is
// -EINVAL too (section 5). With librados and CEPH_CONF: the maintenance calls
// on a test image (progress called, a negative progress return aborts),
// copy/deep_copy, clone flatten, and check_object_map on a consistent map
// (0, INVALID flag clear) and on a corrupted map (0, INVALID flag set).
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <unistd.h>

#include <rados/librados.hpp>
#include <rbd/librbd.hpp>

#include "cxx-test.h"

namespace {

// Records every update_progress call; `fail_with` makes the next call return
// that status (a negative value aborts the operation).
struct MaintProgress : librbd::ProgressContext {
  std::atomic<int> calls{0};
  int fail_with = 0;
  int update_progress(uint64_t, uint64_t) override {
    ++calls;
    return fail_with;
  }
};

// The pinned header flags (librbd.h).
constexpr uint64_t FLAG_OBJECT_MAP_INVALID = 1 << 0;
constexpr uint64_t FEATURES = 61;  // layering|exclusive-lock|object-map|fast-diff|deep-flatten

}  // namespace

int main() {
  // ---- Offline: argument checks on a closed image (ctx null). -------------
  {
    struct Guarded {
      librbd::Image image;
      unsigned char guard[15];
    };
    Guarded *g = new Guarded;
    memset(g->guard, 0x5a, sizeof g->guard);

    MaintProgress prog;
    librbd::ImageOptions options;
    librbd::Image closed_dest;
    librados::IoCtx *null_io = nullptr;

    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("closed-resize", g->image.resize(1) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-resize2", g->image.resize2(1, true, prog) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-resize-progress", g->image.resize_with_progress(1, prog) == -EINVAL, -EINVAL,
             "null");
      EXPECT("closed-flatten", g->image.flatten() == -EINVAL, -EINVAL, "null");
      EXPECT("closed-flatten-progress", g->image.flatten_with_progress(prog) == -EINVAL, -EINVAL,
             "null");
      EXPECT("closed-sparsify", g->image.sparsify(4096) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-sparsify-progress", g->image.sparsify_with_progress(4096, prog) == -EINVAL,
             -EINVAL, "null");
      EXPECT("closed-copy", g->image.copy(*null_io, "dest") == -EINVAL, -EINVAL, "null");
      EXPECT("closed-copy2", g->image.copy2(closed_dest) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-copy3", g->image.copy3(*null_io, "dest", options) == -EINVAL, -EINVAL,
             "null");
      EXPECT("closed-copy4", g->image.copy4(*null_io, "dest", options, 4096) == -EINVAL, -EINVAL,
             "null");
      EXPECT("closed-copy-progress",
             g->image.copy_with_progress(*null_io, "dest", prog) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-copy-progress2",
             g->image.copy_with_progress2(closed_dest, prog) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-copy-progress3",
             g->image.copy_with_progress3(*null_io, "dest", options, prog) == -EINVAL, -EINVAL,
             "null");
      EXPECT("closed-copy-progress4",
             g->image.copy_with_progress4(*null_io, "dest", options, prog, 4096) == -EINVAL,
             -EINVAL, "null");
      EXPECT("closed-deep-copy", g->image.deep_copy(*null_io, "dest", options) == -EINVAL, -EINVAL,
             "null");
      EXPECT("closed-deep-copy-progress",
             g->image.deep_copy_with_progress(*null_io, "dest", options, prog) == -EINVAL, -EINVAL,
             "null");
      librbd::encryption_luks1_format_options_t luks1;
      luks1.alg = RBD_ENCRYPTION_ALGORITHM_AES128;
      luks1.passphrase = "secret";
      EXPECT("closed-encryption-format",
             g->image.encryption_format(RBD_ENCRYPTION_FORMAT_LUKS1, &luks1, sizeof luks1) ==
                 -EINVAL,
             -EINVAL, "null");
      EXPECT("closed-encryption-load",
             g->image.encryption_load(RBD_ENCRYPTION_FORMAT_LUKS1, &luks1, sizeof luks1) ==
                 -EINVAL,
             -EINVAL, "null");
      rbd_encryption_spec_t spec{RBD_ENCRYPTION_FORMAT_LUKS1, &luks1, sizeof luks1};
      EXPECT("closed-encryption-load2", g->image.encryption_load2(&spec, 1) == -EINVAL, -EINVAL,
             "null");
      EXPECT("closed-rebuild-object-map", g->image.rebuild_object_map(prog) == -EINVAL, -EINVAL,
             "null");
      EXPECT("closed-check-object-map", g->image.check_object_map(prog) == -EINVAL, -EINVAL,
             "null");
    }

    bool intact = true;
    for (unsigned char b : g->guard) {
      intact = intact && b == 0x5a;
    }
    EXPECT("s9-this-untouched", intact, 0, intact ? "true" : "false");

    delete g;
  }

#ifdef HAS_RADOS
  if (getenv("CEPH_CONF") != nullptr) {
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s9maint-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 || rados_conf_read_file(cluster, nullptr) != 0 ||
        rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s9-maint"));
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
      const uint64_t size = 16ULL << 20;
      int rc = rbd.create2(io_ctx, "s9-base", size, FEATURES, &order);
      EXPECT("cluster-create", rc == 0 && order > 0, rc, jnum(order));

      librbd::Image image;
      rc = rbd.open(io_ctx, image, "s9-base", nullptr);
      EXPECT("cluster-open", rc == 0, rc, "null");

      // One 4 MiB object so the object map and the copies have data.
      std::string payload(4ULL << 20, 'x');
      {
        ceph::bufferlist wbl;
        wbl.append(payload.data(), payload.size());
        ssize_t written = image.write(0, payload.size(), wbl);
        EXPECT("cluster-write", written == static_cast<ssize_t>(payload.size()), written, "null");
        EXPECT("cluster-flush", image.flush() == 0, 0, "null");
      }

      // ---- resize family (P). ------------------------------------------------
      MaintProgress rprog;
      rc = image.resize_with_progress(32ULL << 20, rprog);
      EXPECT("resize-progress", rc == 0, rc, "null");
      EXPECT("resize", image.resize(size) == 0, 0, "null");
      MaintProgress r2prog;
      rc = image.resize2(size, false, r2prog);
      EXPECT("resize2", rc == 0, rc, "null");
      // A null ProgressContext reference disables the callback and the
      // operation proceeds (spec section 12).
      if (!stock_oracle()) {
        librbd::ProgressContext *null_prog = nullptr;
        rc = image.resize_with_progress(32ULL << 20, *null_prog);
        EXPECT("resize-null-progress", rc == 0, rc, "null");
        EXPECT("resize-null-progress-back", image.resize(size) == 0, 0, "null");
      }

      // ---- sparsify family (P). ----------------------------------------------
      MaintProgress sprog;
      rc = image.sparsify_with_progress(4096, sprog);
      EXPECT("sparsify-progress", rc == 0 && sprog.calls.load() > 0, rc, jnum(sprog.calls.load()));
      EXPECT("sparsify", image.sparsify(4096) == 0, 0, "null");

      // ---- copy family. ------------------------------------------------------
      EXPECT("copy", image.copy(io_ctx, "s9-copy") == 0, 0, "null");
      MaintProgress cprog;
      rc = image.copy_with_progress(io_ctx, "s9-copy-prog", cprog);
      EXPECT("copy-progress", rc == 0 && cprog.calls.load() > 0, rc, jnum(cprog.calls.load()));
      {
        librbd::ImageOptions options;
        EXPECT("copy3", image.copy3(io_ctx, "s9-copy3", options) == 0, 0, "null");
        EXPECT("copy4", image.copy4(io_ctx, "s9-copy4", options, 4096) == 0, 0, "null");
        MaintProgress p3prog;
        rc = image.copy_with_progress3(io_ctx, "s9-copy3p", options, p3prog);
        EXPECT("copy-progress3", rc == 0 && p3prog.calls.load() > 0, rc, jnum(p3prog.calls.load()));
        MaintProgress p4prog;
        rc = image.copy_with_progress4(io_ctx, "s9-copy4p", options, p4prog, 4096);
        EXPECT("copy-progress4", rc == 0 && p4prog.calls.load() > 0, rc, jnum(p4prog.calls.load()));
        MaintProgress dprog;
        rc = image.deep_copy_with_progress(io_ctx, "s9-deep-p", options, dprog);
        EXPECT("deep-copy-progress", rc == 0 && dprog.calls.load() > 0, rc,
               jnum(dprog.calls.load()));
        EXPECT("deep-copy", image.deep_copy(io_ctx, "s9-deep", options) == 0, 0, "null");
      }
      // copy2 writes into an already-open destination image (dest Image&).
      {
        EXPECT("copy2-create", rbd.create2(io_ctx, "s9-copy2", size, FEATURES, &order) == 0, 0, "null");
        librbd::Image dest;
        EXPECT("copy2-open", rbd.open(io_ctx, dest, "s9-copy2", nullptr) == 0, 0, "null");
        EXPECT("copy2", image.copy2(dest) == 0, 0, "null");
        EXPECT("copy2-create-p",
               rbd.create2(io_ctx, "s9-copy2p", size, FEATURES, &order) == 0, 0, "null");
        librbd::Image dest_p;
        EXPECT("copy2-open-p", rbd.open(io_ctx, dest_p, "s9-copy2p", nullptr) == 0, 0, "null");
        MaintProgress cp2prog;
        rc = image.copy_with_progress2(dest_p, cp2prog);
        EXPECT("copy-progress2", rc == 0 && cp2prog.calls.load() > 0, rc,
               jnum(cp2prog.calls.load()));
        EXPECT("copy2-close", dest.close() == 0 && dest_p.close() == 0, 0, "null");
      }

      // ---- clone flatten (P). ------------------------------------------------
      EXPECT("clone-snap", image.snap_create("s9-snap") == 0, 0, "null");
      EXPECT("clone-protect", image.snap_protect("s9-snap") == 0, 0, "null");
      EXPECT("clone-create",
             rbd.clone(io_ctx, "s9-base", "s9-snap", io_ctx, "s9-clone", FEATURES, &order) == 0,
             0, "null");
      {
        librbd::Image clone;
        EXPECT("clone-open", rbd.open(io_ctx, clone, "s9-clone", nullptr) == 0, 0, "null");
        MaintProgress fprog;
        rc = clone.flatten_with_progress(fprog);
        EXPECT("flatten-progress", rc == 0 && fprog.calls.load() > 0, rc, jnum(fprog.calls.load()));
        // A flattened image has no parent any more.
        EXPECT("flatten", clone.flatten() == -EINVAL, -EINVAL, "null");
        EXPECT("clone-close", clone.close() == 0, 0, "null");
      }
      EXPECT("clone-remove", rbd.remove(io_ctx, "s9-clone") == 0, 0, "null");
      EXPECT("clone-unprotect", image.snap_unprotect("s9-snap") == 0, 0, "null");
      EXPECT("clone-snap-remove", image.snap_remove("s9-snap") == 0, 0, "null");

      // ---- check_object_map: exact map, consistent/corrupted. ---------------
      {
        EXPECT("check-create",
               rbd.create2(io_ctx, "s9-check", size, FEATURES, &order) == 0, 0, "null");
        librbd::Image check;
        EXPECT("check-open", rbd.open(io_ctx, check, "s9-check", nullptr) == 0, 0, "null");
        {
          ceph::bufferlist wbl;
          wbl.append(payload.data(), payload.size());
          ssize_t written = check.write(0, payload.size(), wbl);
          EXPECT("check-write", written == static_cast<ssize_t>(payload.size()), written, "null");
          EXPECT("check-flush", check.flush() == 0, 0, "null");
        }
        // An exact map: object 0 exists, the untouched objects do not.
        MaintProgress bprog;
        rc = check.rebuild_object_map(bprog);
        EXPECT("check-rebuild", rc == 0 && bprog.calls.load() > 0, rc, jnum(bprog.calls.load()));
        uint64_t flags = ~0ULL;
        EXPECT("check-rebuild-flags",
               check.get_flags(&flags) == 0 && (flags & FLAG_OBJECT_MAP_INVALID) == 0, 0,
               jnum(flags));

        MaintProgress kprog;
        rc = check.check_object_map(kprog);
        EXPECT("check-object-map", rc == 0 && kprog.calls.load() > 0, rc, jnum(kprog.calls.load()));
        flags = ~0ULL;
        EXPECT("check-flags-valid",
               check.get_flags(&flags) == 0 && (flags & FLAG_OBJECT_MAP_INVALID) == 0, 0,
               jnum(flags));

        // A negative progress return aborts the walk (spec section 10) and
        // leaves the map untouched.
        MaintProgress fprog;
        fprog.fail_with = -ECANCELED;
        rc = check.check_object_map(fprog);
        EXPECT("check-object-map-abort", rc == -ECANCELED && fprog.calls.load() > 0, rc,
               jnum(fprog.calls.load()));

        // Corrupt the map: an object that exists but the map calls nonexistent.
        // Format-2 data objects are "<block name prefix>.<16 hex digits>".
        std::string prefix = check.get_block_name_prefix();
        EXPECT("check-prefix", !prefix.empty(), 0, jstr(prefix));
        char object[200];
        snprintf(object, sizeof object, "%s.%016llx", prefix.c_str(), 1ULL);
        EXPECT("check-corrupt",
               rados_write(io, object, payload.data(), payload.size(), 0) == 0, 0, "null");
        uint64_t object_size = 0;
        time_t object_mtime = 0;
        EXPECT("check-corrupt-stat",
               rados_stat(io, object, &object_size, &object_mtime) == 0 &&
                   object_size == payload.size(),
               0, jnum(object_size));
        MaintProgress ckprog;
        rc = check.check_object_map(ckprog);
        EXPECT("check-object-map-corrupt", rc == 0 && ckprog.calls.load() > 0, rc,
               jnum(ckprog.calls.load()));
        flags = ~0ULL;
        EXPECT("check-flags-invalid",
               check.get_flags(&flags) == 0 && (flags & FLAG_OBJECT_MAP_INVALID) != 0, 0,
               jnum(flags));
        EXPECT("check-close", check.close() == 0, 0, "null");
      }

      // ---- encryption (options conversion + format/load). --------------------
      {
        librbd::encryption_luks1_format_options_t luks1;
        luks1.alg = RBD_ENCRYPTION_ALGORITHM_AES128;
        luks1.passphrase = "secret";
        EXPECT("luks1-create",
               rbd.create2(io_ctx, "s9-luks1", size, 1, &order) == 0, 0, "null");
        librbd::Image luks;
        EXPECT("luks1-open", rbd.open(io_ctx, luks, "s9-luks1", nullptr) == 0, 0, "null");
        rc = luks.encryption_format(RBD_ENCRYPTION_FORMAT_LUKS1, &luks1, sizeof luks1);
        EXPECT("luks1-format", rc == 0, rc, "null");
        EXPECT("luks1-close", luks.close() == 0, 0, "null");
        EXPECT("luks1-reopen", rbd.open(io_ctx, luks, "s9-luks1", nullptr) == 0, 0, "null");
        rc = luks.encryption_load(RBD_ENCRYPTION_FORMAT_LUKS1, &luks1, sizeof luks1);
        EXPECT("luks1-load", rc == 0, rc, "null");
        // The options size is checked against the C++ sizeof of the format
        // before any cryptor state is consulted.
        rc = luks.encryption_load(RBD_ENCRYPTION_FORMAT_LUKS1, &luks1, sizeof luks1 - 8);
        EXPECT("luks1-load-size", rc == -EINVAL, rc, "null");
        EXPECT("luks1-close2", luks.close() == 0, 0, "null");
        // A fresh handle: the loaded chain is per image handle.
        EXPECT("luks1-reopen2", rbd.open(io_ctx, luks, "s9-luks1", nullptr) == 0, 0, "null");
        rbd_encryption_spec_t spec{RBD_ENCRYPTION_FORMAT_LUKS1, &luks1, sizeof luks1};
        rc = luks.encryption_load2(&spec, 1);
        EXPECT("luks1-load2", rc == 0, rc, "null");
        EXPECT("luks1-close3", luks.close() == 0, 0, "null");

        // LUKS2 format (the second C++ options struct) and auto-LUKS load.
        librbd::encryption_luks2_format_options_t luks2;
        luks2.alg = RBD_ENCRYPTION_ALGORITHM_AES256;
        luks2.passphrase = "auto";
        librbd::encryption_luks_format_options_t auto_luks;
        auto_luks.passphrase = "auto";
        EXPECT("luks-create", rbd.create2(io_ctx, "s9-luks", size, 1, &order) == 0, 0, "null");
        librbd::Image auto_image;
        EXPECT("luks-open", rbd.open(io_ctx, auto_image, "s9-luks", nullptr) == 0, 0, "null");
        // Autodetect is load-only (ffi-encryption): formatting it is -EINVAL.
        rc = auto_image.encryption_format(RBD_ENCRYPTION_FORMAT_LUKS, &auto_luks,
                                          sizeof auto_luks);
        EXPECT("luks-format-auto-refused", rc == -EINVAL, rc, "null");
        rc = auto_image.encryption_format(RBD_ENCRYPTION_FORMAT_LUKS2, &luks2, sizeof luks2);
        EXPECT("luks2-format", rc == 0, rc, "null");
        EXPECT("luks-close", auto_image.close() == 0, 0, "null");
        EXPECT("luks-reopen", rbd.open(io_ctx, auto_image, "s9-luks", nullptr) == 0, 0, "null");
        rc = auto_image.encryption_load(RBD_ENCRYPTION_FORMAT_LUKS, &auto_luks,
                                        sizeof auto_luks);
        EXPECT("luks-load-auto", rc == 0, rc, "null");
        EXPECT("luks-close2", auto_image.close() == 0, 0, "null");
      }

      // ---- rebuild_object_map (P) on the object-map image. -------------------
      {
        librbd::Image rebuild;
        EXPECT("rebuild-open", rbd.open(io_ctx, rebuild, "s9-check", nullptr) == 0, 0, "null");
        MaintProgress bprog;
        rc = rebuild.rebuild_object_map(bprog);
        EXPECT("rebuild-object-map", rc == 0 && bprog.calls.load() > 0, rc,
               jnum(bprog.calls.load()));
        uint64_t flags = ~0ULL;
        EXPECT("rebuild-flags",
               rebuild.get_flags(&flags) == 0 && (flags & FLAG_OBJECT_MAP_INVALID) == 0, 0,
               jnum(flags));
        EXPECT("rebuild-close", rebuild.close() == 0, 0, "null");
      }

      EXPECT("cluster-close", image.close() == 0, 0, "null");
      for (const char *name :
           {"s9-copy", "s9-copy-prog", "s9-copy3", "s9-copy4", "s9-copy3p", "s9-copy4p",
            "s9-deep", "s9-deep-p", "s9-copy2", "s9-copy2p", "s9-check", "s9-luks1", "s9-luks",
            "s9-base"}) {
        EXPECT("cluster-remove", rbd.remove(io_ctx, name) == 0, 0, jstr(name));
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

  report("done", 0, jstr("s9-maint"));
  return 0;
}
