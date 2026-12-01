// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S8 consumer: the librbd::Image snapshot family (spec section 13, S8):
// snap_create/exists/exists2, snap_get_id (by-value string, set-any),
// snap_remove/remove2/remove_by_id, snap_rename, snap_protect/unprotect/
// is_protected, snap_rollback(+progress), snap_get_name, snap_get_limit/
// set_limit, snap_set/set_by_id, snap_get_timestamp, snap_get_namespace_type
// and the group/trash/mirror namespace getters (Z X), snap_list (V R0 app).
// Offline: argument checks on a closed image (ctx null) — every method is
// -EINVAL (bool returns false), every output stays untouched, and the Z
// checks precede the handle checks. With librados and CEPH_CONF: the full
// snapshot lifecycle on a test image; the namespace getters of a user
// snapshot return their spec'd errors with the outputs untouched; snap_list
// appends to a prefilled vector.
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include <rados/librados.hpp>
#include <rbd/librbd.hpp>

#include "cxx-test.h"

namespace {

// Records every update_progress call.
struct SnapProgress : librbd::ProgressContext {
  std::atomic<int> calls{0};
  int update_progress(uint64_t, uint64_t) override {
    ++calls;
    return 0;
  }
};

// snap_exists is deprecated in the pinned header (snap_exists2 is its
// successor); this step still covers the deprecated symbol.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
inline bool snap_exists(librbd::Image &image, const char *name) { return image.snap_exists(name); }
#pragma GCC diagnostic pop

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

    uint64_t id = 0xA5A5A5A5A5A5A5A5ULL;
    std::string name = "sentinel";
    bool exists2 = false;
    bool protected_ = true;
    uint64_t limit = 0xA5A5A5A5A5A5A5A5ULL;
    struct timespec ts;
    ts.tv_sec = 0x5A5A5A5A5A5A5A5ALL;
    ts.tv_nsec = 0x5A5A5A5A5A5A5A5ALL;
    rbd_snap_namespace_type_t ns_type = RBD_SNAP_NAMESPACE_TYPE_MIRROR;
    librbd::snap_group_namespace_t group_ns;
    group_ns.group_pool = 0xA5;
    group_ns.group_name = "sentinel";
    group_ns.group_snap_name = "sentinel";
    librbd::snap_trash_namespace_t trash_ns;
    trash_ns.original_namespace_type = static_cast<rbd_snap_namespace_type_t>(9);
    trash_ns.original_name = "sentinel";
    librbd::snap_mirror_namespace_t mirror_ns;
    mirror_ns.state = static_cast<rbd_snap_mirror_state_t>(9);
    mirror_ns.complete = true;
    mirror_ns.primary_mirror_uuid = "sentinel";
    mirror_ns.primary_snap_id = 0xA5;
    mirror_ns.last_copied_object_number = 0xA5;
    std::vector<librbd::snap_info_t> snaps;
    librbd::snap_info_t sentinel;
    sentinel.id = 99;
    sentinel.size = 99;
    sentinel.name = "sentinel";
    snaps.push_back(sentinel);
    SnapProgress prog;

    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("closed-snap-create", g->image.snap_create("s") == -EINVAL, -EINVAL, "null");
      EXPECT("closed-snap-exists", !snap_exists(g->image, "s"), 0, "true");
      EXPECT("closed-snap-get-id", g->image.snap_get_id(std::string("s"), &id) == -EINVAL &&
                                     id == 0xA5A5A5A5A5A5A5A5ULL, -EINVAL, "null");
      EXPECT("closed-snap-remove", g->image.snap_remove("s") == -EINVAL, -EINVAL, "null");
      EXPECT("closed-snap-rename", g->image.snap_rename("a", "b") == -EINVAL, -EINVAL, "null");
      EXPECT("closed-snap-create2", g->image.snap_create2("s", 0, prog) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-snap-exists2", g->image.snap_exists2("s", &exists2) == -EINVAL && !exists2,
             -EINVAL, "null");
      EXPECT("closed-snap-protect", g->image.snap_protect("s") == -EINVAL, -EINVAL, "null");
      EXPECT("closed-snap-remove2", g->image.snap_remove2("s", 0, prog) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-snap-get-name", g->image.snap_get_name(1, &name) == -EINVAL && name == "sentinel",
             -EINVAL, "null");
      EXPECT("closed-snap-rollback", g->image.snap_rollback("s") == -EINVAL, -EINVAL, "null");
      EXPECT("closed-snap-get-limit", g->image.snap_get_limit(&limit) == -EINVAL &&
                                         limit == 0xA5A5A5A5A5A5A5A5ULL, -EINVAL, "null");
      EXPECT("closed-snap-set-by-id", g->image.snap_set_by_id(1) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-snap-set-limit", g->image.snap_set_limit(1) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-snap-unprotect", g->image.snap_unprotect("s") == -EINVAL, -EINVAL, "null");
      EXPECT("closed-snap-is-protected", g->image.snap_is_protected("s", &protected_) == -EINVAL &&
                                            protected_, -EINVAL, "null");
      EXPECT("closed-snap-remove-by-id", g->image.snap_remove_by_id(1) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-snap-get-timestamp", g->image.snap_get_timestamp(1, &ts) == -EINVAL &&
                                             ts.tv_sec == 0x5A5A5A5A5A5A5A5ALL, -EINVAL, "null");
      EXPECT("closed-snap-ns-type", g->image.snap_get_namespace_type(1, &ns_type) == -EINVAL &&
                                        ns_type == RBD_SNAP_NAMESPACE_TYPE_MIRROR, -EINVAL, "null");
    }
    // Z: the C++ sizeof check precedes the handle checks.
    EXPECT("closed-snap-ns-group-range",
           g->image.snap_get_group_namespace(1, &group_ns, sizeof group_ns - 8) == -ERANGE, -ERANGE,
           "null");
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("closed-snap-ns-trash", g->image.snap_get_trash_namespace(1, &name) == -EINVAL &&
                                         name == "sentinel", -EINVAL, "null");
    }
    EXPECT("closed-snap-ns-mirror-range",
           g->image.snap_get_mirror_namespace(1, &mirror_ns, sizeof mirror_ns - 8) == -ERANGE,
           -ERANGE, "null");
    EXPECT("closed-snap-ns-trash2-range",
           g->image.snap_get_trash_namespace2(1, &trash_ns, sizeof trash_ns - 8) == -ERANGE, -ERANGE,
           "null");
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("closed-snap-rollback-progress",
             g->image.snap_rollback_with_progress("s", prog) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-snap-set", g->image.snap_set("s") == -EINVAL, -EINVAL, "null");
      // app: the prefilled entry stays on error.
      EXPECT("closed-snap-list", g->image.snap_list(snaps) == -EINVAL && snaps.size() == 1 &&
                                     snaps[0].name == "sentinel", -EINVAL, "null");
    }

    bool intact = true;
    for (unsigned char b : g->guard) {
      intact = intact && b == 0x5a;
    }
    EXPECT("s8-this-untouched", intact, 0, intact ? "true" : "false");

    delete g;
  }

  // Null out-pointers are refused before the core.
  {
    librbd::Image image;
    std::vector<librbd::snap_info_t> snaps;
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("null-snap-get-id", image.snap_get_id(std::string("s"), nullptr) == -EINVAL, -EINVAL,
             "null");
      EXPECT("null-snap-get-name", image.snap_get_name(1, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-snap-get-limit", image.snap_get_limit(nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-snap-exists2", image.snap_exists2("s", nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-snap-is-protected", image.snap_is_protected("s", nullptr) == -EINVAL, -EINVAL,
             "null");
      EXPECT("null-snap-get-timestamp", image.snap_get_timestamp(1, nullptr) == -EINVAL, -EINVAL,
             "null");
      EXPECT("null-snap-ns-type", image.snap_get_namespace_type(1, nullptr) == -EINVAL, -EINVAL,
             "null");
      EXPECT("null-snap-ns-trash", image.snap_get_trash_namespace(1, nullptr) == -EINVAL, -EINVAL,
             "null");
      EXPECT("null-snap-list", image.snap_list(snaps) == -EINVAL, -EINVAL, "null");
    }
  }

#ifdef HAS_RADOS
  if (getenv("CEPH_CONF") != nullptr) {
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s8snap-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 || rados_conf_read_file(cluster, nullptr) != 0 ||
        rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s8-snap"));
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
      int rc = rbd_create2(io, "s8-image", size, 61, &order);
      EXPECT("cluster-create", rc == 0 && order > 0, rc, jnum(order));

      librbd::Image image;
      rc = rbd.open(io_ctx, image, "s8-image", nullptr);
      EXPECT("cluster-open", rc == 0, rc, "null");

      // ---- create (with progress), exists. ---------------------------------
      SnapProgress cprog;
      rc = image.snap_create2("s1", 0, cprog);
      EXPECT("snap-create2", rc == 0 && cprog.calls.load() > 0, rc,
             jnum(cprog.calls.load()));
      EXPECT("snap-exists", snap_exists(image, "s1"), 0, "true");
      EXPECT("snap-exists-missing", !snap_exists(image, "nope"), 0, "true");
      bool e2 = false;
      EXPECT("snap-exists2", image.snap_exists2("s1", &e2) == 0 && e2, 0, "true");
      bool e2_missing = true;
      EXPECT("snap-exists2-missing", image.snap_exists2("nope", &e2_missing) == 0 && !e2_missing,
             0, "true");

      // ---- get_id (by-value string; set-any). -------------------------------
      uint64_t id = 0;
      rc = image.snap_get_id(std::string("s1"), &id);
      EXPECT("snap-get-id", rc == 0 && id > 0, rc, jnum(id));
      uint64_t id2 = 42;
      rc = image.snap_get_id(std::string("nope"), &id2);
      // set-any: -ENOENT leaves CEPH_NOSNAP (the pinned Ceph head id,
      // u64::MAX - 1).
      EXPECT("snap-get-id-missing", rc == -ENOENT && id2 == UINT64_MAX - 1, rc, jnum(id2));

      // ---- get_name. ---------------------------------------------------------
      std::string sname;
      EXPECT("snap-get-name", image.snap_get_name(id, &sname) == 0 && sname == "s1", 0,
             jstr(sname));
      std::string sname2 = "sentinel";
      rc = image.snap_get_name(id + 99, &sname2);
      EXPECT("snap-get-name-missing", rc == -ENOENT && sname2 == "sentinel", rc, "null");

      // ---- protect / is_protected / unprotect. -------------------------------
      EXPECT("snap-protect", image.snap_protect("s1") == 0, 0, "null");
      bool prot = false;
      EXPECT("snap-is-protected", image.snap_is_protected("s1", &prot) == 0 && prot, 0, "true");
      EXPECT("snap-unprotect", image.snap_unprotect("s1") == 0, 0, "null");
      prot = true;
      EXPECT("snap-is-unprotected", image.snap_is_protected("s1", &prot) == 0 && !prot, 0, "true");

      // ---- rename. ------------------------------------------------------------
      EXPECT("snap-rename", image.snap_rename("s1", "s1-renamed") == 0, 0, "null");
      EXPECT("snap-exists-renamed", snap_exists(image, "s1-renamed"), 0, "true");
      EXPECT("snap-get-name-renamed", image.snap_get_name(id, &sname) == 0 && sname == "s1-renamed",
             0, jstr(sname));

      // ---- rollback (with progress). ------------------------------------------
      SnapProgress rprog;
      EXPECT("snap-rollback-progress", image.snap_rollback_with_progress("s1-renamed", rprog) == 0 &&
                                           rprog.calls.load() > 0, 0, jnum(rprog.calls.load()));
      EXPECT("snap-rollback", image.snap_rollback("s1-renamed") == 0, 0, "null");

      // ---- set / set_by_id. -----------------------------------------------------
      EXPECT("snap-set", image.snap_set("s1-renamed") == 0, 0, "null");
      EXPECT("snap-set-by-id", image.snap_set_by_id(id) == 0, 0, "null");
      EXPECT("snap-set-head", image.snap_set("") == 0, 0, "null");

      // ---- limit. -----------------------------------------------------------------
      EXPECT("snap-set-limit", image.snap_set_limit(100) == 0, 0, "null");
      uint64_t lim = 0;
      EXPECT("snap-get-limit", image.snap_get_limit(&lim) == 0 && lim == 100, 0, jnum(lim));

      // ---- timestamp. -------------------------------------------------------------
      struct timespec ts;
      memset(&ts, 0, sizeof ts);
      EXPECT("snap-get-timestamp", image.snap_get_timestamp(id, &ts) == 0, 0, "null");

      // ---- namespace getters on a user snapshot. ----------------------------------
      rbd_snap_namespace_type_t ns_type = RBD_SNAP_NAMESPACE_TYPE_MIRROR;
      EXPECT("snap-ns-type-user",
             image.snap_get_namespace_type(id, &ns_type) == 0 &&
                 ns_type == RBD_SNAP_NAMESPACE_TYPE_USER,
             0, jnum(ns_type));
      // The group/trash/mirror getters return their spec'd errors for a user
      // snapshot and leave every output untouched.
      librbd::snap_group_namespace_t group_ns;
      group_ns.group_pool = 0xA5;
      group_ns.group_name = "sentinel";
      group_ns.group_snap_name = "sentinel";
      rc = image.snap_get_group_namespace(id, &group_ns, sizeof group_ns);
      EXPECT("snap-ns-group-err", rc == -EINVAL && group_ns.group_pool == 0xA5 &&
                                       group_ns.group_name == "sentinel" &&
                                       group_ns.group_snap_name == "sentinel",
             rc, "null");
      std::string tname = "sentinel";
      rc = image.snap_get_trash_namespace(id, &tname);
      EXPECT("snap-ns-trash-err", rc == -EINVAL && tname == "sentinel", rc, "null");
      librbd::snap_trash_namespace_t trash_ns;
      trash_ns.original_namespace_type = static_cast<rbd_snap_namespace_type_t>(9);
      trash_ns.original_name = "sentinel";
      rc = image.snap_get_trash_namespace2(id, &trash_ns, sizeof trash_ns);
      EXPECT("snap-ns-trash2-err", rc == -EINVAL && trash_ns.original_namespace_type == 9 &&
                                       trash_ns.original_name == "sentinel",
             rc, "null");
      librbd::snap_mirror_namespace_t mirror_ns;
      mirror_ns.state = static_cast<rbd_snap_mirror_state_t>(9);
      mirror_ns.complete = true;
      mirror_ns.primary_mirror_uuid = "sentinel";
      mirror_ns.primary_snap_id = 0xA5;
      mirror_ns.last_copied_object_number = 0xA5;
      rc = image.snap_get_mirror_namespace(id, &mirror_ns, sizeof mirror_ns);
      EXPECT("snap-ns-mirror-err", rc == -EINVAL && mirror_ns.state == 9 && mirror_ns.complete &&
                                       mirror_ns.primary_mirror_uuid == "sentinel" &&
                                       mirror_ns.primary_snap_id == 0xA5 &&
                                       mirror_ns.last_copied_object_number == 0xA5 &&
                                       mirror_ns.mirror_peer_uuids.empty(),
             rc, "null");
      // Z: the C++ sizeof check precedes everything, outputs untouched.
      rc = image.snap_get_group_namespace(id, &group_ns, sizeof group_ns - 8);
      EXPECT("snap-ns-group-range", rc == -ERANGE && group_ns.group_name == "sentinel", rc, "null");
      rc = image.snap_get_trash_namespace2(id, &trash_ns, sizeof trash_ns - 8);
      EXPECT("snap-ns-trash2-range", rc == -ERANGE && trash_ns.original_name == "sentinel", rc,
             "null");
      rc = image.snap_get_mirror_namespace(id, &mirror_ns, sizeof mirror_ns - 8);
      EXPECT("snap-ns-mirror-range", rc == -ERANGE && mirror_ns.primary_mirror_uuid == "sentinel",
             rc, "null");

      // ---- snap_list: appends to a prefilled vector (V R0 app). -------------------
      std::vector<librbd::snap_info_t> snaps;
      librbd::snap_info_t sentinel;
      sentinel.id = 99;
      sentinel.size = 99;
      sentinel.name = "sentinel";
      snaps.push_back(sentinel);
      rc = image.snap_list(snaps);
      EXPECT("snap-list", rc == 0 && snaps.size() == 2 && snaps[0].name == "sentinel" &&
                             snaps[1].name == "s1-renamed" && snaps[1].id == id &&
                             snaps[1].size == size,
             rc, jnum(snaps.size()));

      // ---- remove2 (with progress), remove_by_id, remove. -------------------------
      // The no-action remove2 form (flags 0) has the rbd_snap_remove contract,
      // so only the acceptance is asserted here.
      SnapProgress mprog;
      EXPECT("snap-remove2", image.snap_remove2("s1-renamed", 0, mprog) == 0, 0,
             jnum(mprog.calls.load()));
      EXPECT("snap-exists-after-remove2", !snap_exists(image, "s1-renamed"), 0, "true");
      EXPECT("snap-create-s2", image.snap_create("s2") == 0, 0, "null");
      uint64_t id3 = 0;
      EXPECT("snap-get-id-s2", image.snap_get_id(std::string("s2"), &id3) == 0 && id3 > 0, 0,
             jnum(id3));
      EXPECT("snap-remove-by-id", image.snap_remove_by_id(id3) == 0, 0, "null");

      image.close();
      EXPECT("cluster-remove-image", rbd.remove(io_ctx, "s8-image") == 0, 0, "null");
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

  report("done", 0, jstr("s8-snap"));
  return 0;
}
