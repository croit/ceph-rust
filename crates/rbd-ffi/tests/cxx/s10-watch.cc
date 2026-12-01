// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S10 consumer: the librbd::Image lock, watcher and update/quiesce watch
// family (spec section 13, S10): lock_exclusive/lock_shared/unlock/break_lock,
// lock_acquire/lock_release/lock_get_owners/lock_break, list_lockers (L R0
// rep-ok), update_watch/update_unwatch, quiesce_watch/quiesce_unwatch/
// quiesce_complete (U/Q trampolines) and list_watchers (L rep-ok).
// Offline: argument checks on a closed image (ctx null) — every method is
// -EINVAL, every output stays untouched. With librados and CEPH_CONF: the full
// advisory-lock lifecycle on a test image, the managed-lock owner query, the
// update and quiesce watches, and the watcher list (replaced, sentinel gone).
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <list>
#include <string>
#include <utility>

#include <rados/librados.hpp>
#include <rbd/librbd.hpp>

#include "cxx-test.h"

namespace {

// Counts the update and quiesce callbacks that reach the app vtable.
struct WatchCtx : librbd::UpdateWatchCtx {
  std::atomic<int> notify{0};
  void handle_notify() override { ++notify; }
};

struct QuiesceCtx : librbd::QuiesceWatchCtx {
  std::atomic<int> quiesce{0};
  std::atomic<int> unquiesce{0};
  void handle_quiesce() override { ++quiesce; }
  void handle_unquiesce() override { ++unquiesce; }
};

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

    std::string client = "sentinel";
    std::string cookie = "sentinel";
    std::string tag = "sentinel";
    bool exclusive = true;
    rbd_lock_mode_t mode = RBD_LOCK_MODE_SHARED;
    std::list<librbd::locker_t> lockers;
    librbd::locker_t sentinel_locker;
    sentinel_locker.client = "sentinel";
    sentinel_locker.cookie = "sentinel";
    sentinel_locker.address = "sentinel";
    lockers.push_back(sentinel_locker);
    std::list<std::string> owners;
    owners.push_back("sentinel");
    std::list<librbd::image_watcher_t> watchers;
    librbd::image_watcher_t sentinel_watcher;
    sentinel_watcher.addr = "sentinel";
    sentinel_watcher.id = 99;
    sentinel_watcher.cookie = 99;
    watchers.push_back(sentinel_watcher);
    WatchCtx watch;
    QuiesceCtx quiesce;
    uint64_t handle = 0xA5A5A5A5A5A5A5A5ULL;

    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("closed-break-lock", g->image.break_lock(client, cookie) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-lock-break",
             g->image.lock_break(RBD_LOCK_MODE_EXCLUSIVE, client) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-lock-shared", g->image.lock_shared(cookie, tag) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-lock-exclusive", g->image.lock_exclusive(cookie) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-unlock", g->image.unlock(cookie) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-lock-acquire", g->image.lock_acquire(RBD_LOCK_MODE_EXCLUSIVE) == -EINVAL,
             -EINVAL, "null");
      EXPECT("closed-lock-release", g->image.lock_release() == -EINVAL, -EINVAL, "null");
      EXPECT("closed-lock-get-owners", g->image.lock_get_owners(&mode, &owners) == -EINVAL &&
                                          mode == RBD_LOCK_MODE_SHARED && owners.size() == 1 &&
                                          owners.front() == "sentinel",
             -EINVAL, "null");
      EXPECT("closed-list-lockers",
             g->image.list_lockers(&lockers, &exclusive, &tag) == -EINVAL && exclusive &&
                 tag == "sentinel" && lockers.size() == 1 &&
                 lockers.front().client == "sentinel",
             -EINVAL, "null");
      EXPECT("closed-list-watchers",
             g->image.list_watchers(watchers) == -EINVAL && watchers.size() == 1 &&
                 watchers.front().addr == "sentinel",
             -EINVAL, "null");
      EXPECT("closed-update-watch", g->image.update_watch(&watch, &handle) == -EINVAL &&
                                       handle == 0xA5A5A5A5A5A5A5A5ULL,
             -EINVAL, "null");
      EXPECT("closed-update-unwatch", g->image.update_unwatch(1) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-quiesce-watch", g->image.quiesce_watch(&quiesce, &handle) == -EINVAL &&
                                        handle == 0xA5A5A5A5A5A5A5A5ULL,
             -EINVAL, "null");
      EXPECT("closed-quiesce-unwatch", g->image.quiesce_unwatch(1) == -EINVAL, -EINVAL, "null");
      // void, a closed image is a no-op (spec section 12).
      g->image.quiesce_complete(1, 0);
      EXPECT("closed-quiesce-complete", true, 0, "null");
    }

    bool intact = true;
    for (unsigned char b : g->guard) {
      intact = intact && b == 0x5a;
    }
    EXPECT("s10-watch-this-untouched", intact, 0, intact ? "true" : "false");

    delete g;
  }

  // Null out-pointers are refused before the core.
  {
    librbd::Image image;
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("null-lock-get-owners",
             image.lock_get_owners(nullptr, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-list-lockers", image.list_lockers(nullptr, nullptr, nullptr) == -EINVAL,
             -EINVAL, "null");
      EXPECT("null-update-watch", image.update_watch(nullptr, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-quiesce-watch", image.quiesce_watch(nullptr, nullptr) == -EINVAL, -EINVAL,
             "null");
      // A null watch context is refused as well.
      uint64_t handle = 0;
      EXPECT("null-update-ctx", image.update_watch(nullptr, &handle) == -EINVAL, -EINVAL, "null");
      EXPECT("null-quiesce-ctx", image.quiesce_watch(nullptr, &handle) == -EINVAL, -EINVAL,
             "null");
    }
  }

#ifdef HAS_RADOS
  if (getenv("CEPH_CONF") != nullptr) {
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s10watch-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 || rados_conf_read_file(cluster, nullptr) != 0 ||
        rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s10-watch"));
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
      // exclusive-lock (4) + layering/object-map/fast-diff/deep-flatten (61).
      int rc = rbd_create2(io, "s10-watch", size, 61, &order);
      EXPECT("cluster-create", rc == 0 && order > 0, rc, jnum(order));

      librbd::Image image;
      rc = rbd.open(io_ctx, image, "s10-watch", nullptr);
      EXPECT("cluster-open", rc == 0, rc, "null");

      // ---- exclusive advisory lock. -----------------------------------------
      EXPECT("lock-exclusive", image.lock_exclusive("s10-cookie") == 0, 0, "null");
      std::list<librbd::locker_t> lockers;
      bool exclusive = false;
      std::string tag = "sentinel";
      rc = image.list_lockers(&lockers, &exclusive, &tag);
      EXPECT("list-lockers-exclusive",
             rc == 0 && lockers.size() == 1 && exclusive && tag.empty() &&
                 lockers.front().cookie == "s10-cookie" && !lockers.front().client.empty() &&
                 !lockers.front().address.empty(),
             rc, jnum(lockers.size()));
      EXPECT("unlock", image.unlock("s10-cookie") == 0, 0, "null");
      lockers.clear();
      exclusive = true;
      tag = "sentinel";
      rc = image.list_lockers(&lockers, &exclusive, &tag);
      // The exclusive flag with no lockers is the stock value (both stock and
      // ours report the default lock type), so only the empty list is asserted.
      EXPECT("list-lockers-empty", rc == 0 && lockers.empty(), rc, jnum(lockers.size()));

      // ---- shared advisory lock. ---------------------------------------------
      EXPECT("lock-shared", image.lock_shared("s10-shared", "s10-tag") == 0, 0, "null");
      lockers.clear();
      exclusive = true;
      tag = "sentinel";
      rc = image.list_lockers(&lockers, &exclusive, &tag);
      EXPECT("list-lockers-shared",
             rc == 0 && lockers.size() == 1 && !exclusive && tag == "s10-tag" &&
                 lockers.front().cookie == "s10-shared",
             rc, jstr(tag));
      EXPECT("unlock-shared", image.unlock("s10-shared") == 0, 0, "null");

      // ---- managed exclusive lock. --------------------------------------------
      rc = image.lock_acquire(RBD_LOCK_MODE_EXCLUSIVE);
      EXPECT("lock-acquire", rc == 0, rc, "null");
      rbd_lock_mode_t mode = RBD_LOCK_MODE_SHARED;
      std::list<std::string> owners;
      owners.push_back("sentinel");
      rc = image.lock_get_owners(&mode, &owners);
      EXPECT("lock-get-owners", rc == 0 && mode == RBD_LOCK_MODE_EXCLUSIVE && owners.size() == 1 &&
                                    owners.front() != "sentinel",
             rc, jnum(owners.size()));
      // A wrong owner address is refused; a shared break is unsupported.
      EXPECT("lock-break-wrong-owner",
             image.lock_break(RBD_LOCK_MODE_EXCLUSIVE, "0.0.0.0:0/0") == -EBUSY, -EBUSY, "null");
      EXPECT("lock-break-shared-mode",
             image.lock_break(RBD_LOCK_MODE_SHARED, owners.front()) == -EOPNOTSUPP, -EOPNOTSUPP,
             "null");
      EXPECT("lock-release", image.lock_release() == 0, 0, "null");
      // A malformed client entity name is refused before any cluster round trip.
      EXPECT("break-lock-bad-client", image.break_lock("not-an-entity", "cookie") == -EINVAL,
             -EINVAL, "null");

      // ---- update watch (U trampoline). ----------------------------------------
      // Stock librbd mints watch handles from a per-image counter that starts
      // at 0 and increments per registration (update and quiesce separate).
      WatchCtx watch;
      WatchCtx watch2;
      uint64_t handle = 0xA5A5A5A5A5A5A5A5ULL;
      uint64_t handle2 = 0xA5A5A5A5A5A5A5A5ULL;
      rc = image.update_watch(&watch, &handle);
      EXPECT("update-watch", rc == 0 && handle == 0, rc, jnum(handle));
      rc = image.update_watch(&watch2, &handle2);
      EXPECT("update-watch-second", rc == 0 && handle2 == 1, rc, jnum(handle2));
      EXPECT("update-unwatch", image.update_unwatch(handle) == 0, 0, "null");
      EXPECT("update-unwatch-second", image.update_unwatch(handle2) == 0, 0, "null");

      // ---- quiesce watch (Q trampolines). ---------------------------------------
      QuiesceCtx quiesce;
      QuiesceCtx quiesce2;
      uint64_t qhandle = 0xA5A5A5A5A5A5A5A5ULL;
      uint64_t qhandle2 = 0xA5A5A5A5A5A5A5A5ULL;
      rc = image.quiesce_watch(&quiesce, &qhandle);
      EXPECT("quiesce-watch", rc == 0 && qhandle == 0, rc, jnum(qhandle));
      rc = image.quiesce_watch(&quiesce2, &qhandle2);
      EXPECT("quiesce-watch-second", rc == 0 && qhandle2 == 1, rc, jnum(qhandle2));
      // No quiesce is pending: stock asserts and aborts (cxx-abi.md section
      // 12), ours treats the completion as a no-op. Skipped in the oracle.
      if (!stock_oracle()) {
        image.quiesce_complete(qhandle, 0);
      }
      EXPECT("quiesce-unwatch", image.quiesce_unwatch(qhandle) == 0, 0, "null");
      EXPECT("quiesce-unwatch-second", image.quiesce_unwatch(qhandle2) == 0, 0, "null");

      // ---- watcher list (L rep-ok). ----------------------------------------------
      std::list<librbd::image_watcher_t> watchers;
      librbd::image_watcher_t sentinel;
      sentinel.addr = "sentinel";
      sentinel.id = 99;
      sentinel.cookie = 99;
      watchers.push_back(sentinel);
      rc = image.list_watchers(watchers);
      bool sentinel_gone = true;
      bool addrs_ok = true;
      for (const auto &watcher : watchers) {
        sentinel_gone = sentinel_gone && watcher.addr != "sentinel";
        addrs_ok = addrs_ok && !watcher.addr.empty();
      }
      EXPECT("list-watchers", rc == 0 && sentinel_gone && addrs_ok, rc, jnum(watchers.size()));

      image.close();
      EXPECT("cluster-remove-image", rbd.remove(io_ctx, "s10-watch") == 0, 0, "null");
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

  report("done", 0, jstr("s10-watch"));
  return 0;
}
