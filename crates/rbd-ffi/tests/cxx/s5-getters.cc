// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S5 consumer: librbd::Image getters and small setters (spec section 13,
// S5): stat, size, features, update_features, get_op_features, get_flags,
// old_format, get_name, get_id, get_block_name_prefix (sret),
// parent_info/parent_info2/get_parent, overlap, get_data_pool_id,
// get_stripe_unit/get_stripe_count, get_group, get_migration_source_spec,
// the create/access/modify timestamps, is_exclusive_lock_owner and
// set_image_notification.
// Offline: argument checks on a closed image (ctx null) — every int getter is
// -EINVAL with the out untouched, the value getters are 0, the sret getter is
// "", and the Z check of get_group precedes the handle checks. With librados
// and CEPH_CONF: a fresh image checks every getter, a clone checks the parent
// family, and the error paths leave the outputs untouched.
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <unistd.h>

#include <rbd/librbd.hpp>

#include "cxx-test.h"

int main() {
  // Non-static members take the implicit this first and never write through
  // it: guard bytes after the 8-byte object catch it. A closed image (ctx
  // null) answers the section 12 values.
  {
    struct Guarded {
      librbd::Image image;
      unsigned char guard[15];
    };
    Guarded *g = new Guarded;
    memset(g->guard, 0x5a, sizeof g->guard);
    librbd::image_info_t info;
    memset(&info, 0xA5, sizeof info);
    uint64_t size = 0xA5A5A5A5A5A5A5A5ULL;
    uint64_t features = 0xA5A5A5A5A5A5A5A5ULL;
    uint64_t op_features = 0xA5A5A5A5A5A5A5A5ULL;
    uint64_t flags = 0xA5A5A5A5A5A5A5A5ULL;
    uint64_t overlap = 0xA5A5A5A5A5A5A5A5ULL;
    uint8_t old = 0xA5;
    std::string s = "sentinel";
    struct timespec ts;
    ts.tv_sec = 0xA5A5A5A5A5A5A5A5LL;
    ts.tv_nsec = 0xA5A5A5A5A5A5A5A5LL;
    bool owner = true;
    librbd::group_info_t group;
    group.name = "sentinel";
    group.pool = 0xA5A5;
    librbd::linked_image_spec_t parent_image;
    parent_image.pool_name = "sentinel";
    parent_image.image_name = "sentinel";
    librbd::snap_spec_t parent_snap;
    parent_snap.name = "sentinel";

    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("closed-stat", g->image.stat(info, sizeof info) == -EINVAL &&
        info.size == 0xA5A5A5A5A5A5A5A5ULL, -EINVAL, "null");
      EXPECT("closed-size", g->image.size(&size) == -EINVAL && size == 0xA5A5A5A5A5A5A5A5ULL, -EINVAL, "null");
      EXPECT("closed-features", g->image.features(&features) == -EINVAL && features == 0xA5A5A5A5A5A5A5A5ULL, -EINVAL, "null");
      EXPECT("closed-op-features", g->image.get_op_features(&op_features) == -EINVAL && op_features == 0xA5A5A5A5A5A5A5A5ULL, -EINVAL, "null");
      EXPECT("closed-flags", g->image.get_flags(&flags) == -EINVAL && flags == 0xA5A5A5A5A5A5A5A5ULL, -EINVAL, "null");
      EXPECT("closed-old-format", g->image.old_format(&old) == -EINVAL && old == 0xA5, -EINVAL, "null");
      EXPECT("closed-overlap", g->image.overlap(&overlap) == -EINVAL && overlap == 0xA5A5A5A5A5A5A5A5ULL, -EINVAL, "null");
      EXPECT("closed-get-name", g->image.get_name(&s) == -EINVAL && s == "sentinel", -EINVAL, "null");
      EXPECT("closed-get-id", g->image.get_id(&s) == -EINVAL && s == "sentinel", -EINVAL, "null");
      EXPECT("closed-migration-source-spec", g->image.get_migration_source_spec(&s) == -EINVAL && s == "sentinel", -EINVAL, "null");
      EXPECT("closed-parent-info", g->image.parent_info(&s, &s, &s) == -EINVAL && s == "sentinel", -EINVAL, "null");
      EXPECT("closed-parent-info2", g->image.parent_info2(&s, &s, &s, &s) == -EINVAL && s == "sentinel", -EINVAL, "null");
      EXPECT("closed-get-parent", g->image.get_parent(&parent_image, &parent_snap) == -EINVAL &&
        parent_image.pool_name == "sentinel" && parent_snap.name == "sentinel", -EINVAL, "null");
    }
    // Z: the sizeof check precedes the handle checks (spec section 9).
    EXPECT("closed-get-group-erange", g->image.get_group(&group, sizeof group - 1) == -ERANGE &&
      group.name == "sentinel", -ERANGE, "null");
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("closed-get-group", g->image.get_group(&group, sizeof group) == -EINVAL &&
        group.name == "sentinel" && group.pool == 0xA5A5, -EINVAL, "null");
      EXPECT("closed-create-timestamp", g->image.get_create_timestamp(&ts) == -EINVAL &&
        ts.tv_sec == 0xA5A5A5A5A5A5A5A5LL, -EINVAL, "null");
      EXPECT("closed-access-timestamp", g->image.get_access_timestamp(&ts) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-modify-timestamp", g->image.get_modify_timestamp(&ts) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-exclusive-lock-owner", g->image.is_exclusive_lock_owner(&owner) == -EINVAL && owner, -EINVAL, "null");
      EXPECT("closed-set-image-notification", g->image.set_image_notification(0, EVENT_TYPE_PIPE) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-update-features", g->image.update_features(RBD_FEATURE_FAST_DIFF, true) == -EINVAL, -EINVAL, "null");
      // Value returns: a closed image gives 0.
      EXPECT("closed-data-pool-id", g->image.get_data_pool_id() == 0, 0, "null");
      EXPECT("closed-stripe-unit", g->image.get_stripe_unit() == 0, 0, "null");
      EXPECT("closed-stripe-count", g->image.get_stripe_count() == 0, 0, "null");
      // sret: a closed image constructs the empty string, never fails.
      EXPECT("closed-block-name-prefix", g->image.get_block_name_prefix() == std::string(), 0, "null");
    }

    bool intact = true;
    for (unsigned char b : g->guard) {
      intact = intact && b == 0x5a;
    }
    EXPECT("s5-this-untouched", intact, 0, intact ? "true" : "false");
    delete g;
  }

#ifdef HAS_RADOS
  if (getenv("CEPH_CONF") != nullptr) {
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s5get-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 ||
        rados_conf_read_file(cluster, nullptr) != 0 || rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s5-getters"));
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
      int rc = rbd_create2(io, "s5-image", 1ULL << 20, 61, &order);
      EXPECT("cluster-create", rc == 0 && order > 0, rc, jnum(order));

      librbd::Image image;
      rc = rbd.open_read_only(io_ctx, image, "s5-image", nullptr);
      EXPECT("cluster-open", rc == 0, rc, "null");

      // The scalar getters.
      uint64_t size = 0;
      EXPECT("cluster-size", image.size(&size) == 0 && size == (1ULL << 20), 0, jnum(size));
      librbd::image_info_t info;
      memset(&info, 0xA5, sizeof info);
      rc = image.stat(info, sizeof info);
      EXPECT("cluster-stat", rc == 0 && info.size == (1ULL << 20) &&
        info.order == order && info.obj_size == (1ULL << order), rc, jnum(info.size));
      uint64_t features = 0;
      EXPECT("cluster-features", image.features(&features) == 0 && features == 61, 0, jnum(features));
      uint64_t op_features = 0;
      EXPECT("cluster-op-features", image.get_op_features(&op_features) == 0, 0, jnum(op_features));
      uint64_t flags = 0;
      EXPECT("cluster-flags", image.get_flags(&flags) == 0 && flags == 0, 0, jnum(flags));
      uint8_t old = 0xFF;
      EXPECT("cluster-old-format", image.old_format(&old) == 0 && old == 0, 0, jnum(old));
      uint64_t overlap = 0;
      EXPECT("cluster-overlap", image.overlap(&overlap) == 0 && overlap == 0, 0, jnum(overlap));

      // The string getters.
      std::string name;
      EXPECT("cluster-get-name", image.get_name(&name) == 0 && name == "s5-image", 0, jstr(name));
      std::string id;
      EXPECT("cluster-get-id", image.get_id(&id) == 0 && !id.empty(), 0, jstr(id));
      std::string prefix = image.get_block_name_prefix();
      EXPECT("cluster-block-name-prefix", !prefix.empty(), 0, jstr(prefix));

      // The value getters.
      int64_t pool_id = image.get_data_pool_id();
      EXPECT("cluster-data-pool-id", pool_id > 0, 0, jnum(pool_id));
      EXPECT("cluster-stripe-unit", image.get_stripe_unit() == (1ULL << order), 0, jnum(image.get_stripe_unit()));
      EXPECT("cluster-stripe-count", image.get_stripe_count() == 1, 0, jnum(image.get_stripe_count()));

      // The group: an ungrouped image is pool -1 with an empty name.
      librbd::group_info_t group;
      group.name = "sentinel";
      group.pool = 0xA5A5;
      rc = image.get_group(&group, sizeof group);
      EXPECT("cluster-get-group", rc == 0 && group.pool == -1 && group.name.empty(), rc, jnum(group.pool));

      // The migration source spec: a non-migrated image has none, the
      // sentinel string stays untouched.
      std::string spec = "sentinel";
      rc = image.get_migration_source_spec(&spec);
      EXPECT("cluster-migration-source-spec-untouched", rc < 0 && spec == "sentinel", rc, "null");

      // The timestamps: always 0, always written; the create time is set.
      struct timespec ts;
      memset(&ts, 0xA5, sizeof ts);
      EXPECT("cluster-create-timestamp", image.get_create_timestamp(&ts) == 0 && ts.tv_sec > 0, 0, jnum(ts.tv_sec));
      EXPECT("cluster-access-timestamp", image.get_access_timestamp(&ts) == 0, 0, "null");
      EXPECT("cluster-modify-timestamp", image.get_modify_timestamp(&ts) == 0, 0, "null");

      // The exclusive lock owner: the wrapper succeeds and converts the C
      // int to a bool (the value is core behaviour, not asserted here).
      bool owner = false;
      EXPECT("cluster-exclusive-lock-owner", image.is_exclusive_lock_owner(&owner) == 0, 0, owner ? "true" : "false");

      // The event socket: a pipe fd registers, a bad type is refused.
      {
        int fds[2];
        pipe(fds);
        EXPECT("cluster-set-image-notification", image.set_image_notification(fds[0], EVENT_TYPE_PIPE) == 0, 0, "null");
        EXPECT("cluster-set-image-notification-bad-type", image.set_image_notification(fds[0], 99) == -EINVAL, -EINVAL, "null");
        close(fds[0]);
        close(fds[1]);
      }
      image.close();

      // update_features needs a writable open. Disabling FAST_DIFF disables
      // OBJECT_MAP too (the public disable interlocks both).
      rc = rbd.open(io_ctx, image, "s5-image", nullptr);
      EXPECT("cluster-open-write", rc == 0, rc, "null");
      EXPECT("cluster-update-features", image.update_features(RBD_FEATURE_FAST_DIFF, false) == 0, 0, "null");
      EXPECT("cluster-update-features-visible", image.features(&features) == 0 && features == (61 & ~(RBD_FEATURE_FAST_DIFF | RBD_FEATURE_OBJECT_MAP)), 0, jnum(features));
      image.close();

      // The parent family on a clone.
      int rc_parent = rbd_create2(io, "s5-parent", 1ULL << 20, 61, &order);
      EXPECT("cluster-create-parent", rc_parent == 0, rc_parent, "null");
      rbd_image_t parent = nullptr;
      rc = rbd_open(io, "s5-parent", &parent, nullptr);
      EXPECT("cluster-open-parent", rc == 0, rc, "null");
      EXPECT("cluster-snap", rbd_snap_create(parent, "s5-snap") == 0, 0, "null");
      uint64_t snap_id = 0;
      EXPECT("cluster-snap-id", rbd_snap_get_id(parent, "s5-snap", &snap_id) == 0 && snap_id != 0, 0, jnum(snap_id));
      // Clone format 1 (the cluster default here) needs a protected parent snapshot.
      EXPECT("cluster-snap-protect", rbd_snap_protect(parent, "s5-snap") == 0, 0, "null");
      EXPECT("cluster-close-parent", rbd_close(parent) == 0, 0, "null");
      rc = rbd.clone(io_ctx, "s5-parent", "s5-snap", io_ctx, "s5-clone", 61, &order);
      EXPECT("cluster-clone", rc == 0, rc, "null");

      librbd::Image clone;
      rc = rbd.open_read_only(io_ctx, clone, "s5-clone", nullptr);
      EXPECT("cluster-open-clone", rc == 0, rc, "null");

      std::string pool_name, parent_name, parent_id, snap_name;
      rc = clone.parent_info(&pool_name, &parent_name, &snap_name);
      EXPECT("cluster-parent-info", rc == 0 && pool_name == std::string(pool) &&
        parent_name == "s5-parent" && snap_name == "s5-snap", rc, jstr(pool_name));
      rc = clone.parent_info2(&pool_name, &parent_name, &parent_id, &snap_name);
      EXPECT("cluster-parent-info2", rc == 0 && parent_name == "s5-parent" &&
        !parent_id.empty() && snap_name == "s5-snap", rc, jstr(parent_id));
      librbd::linked_image_spec_t parent_image;
      librbd::snap_spec_t parent_snap;
      rc = clone.get_parent(&parent_image, &parent_snap);
      EXPECT("cluster-get-parent", rc == 0 &&
        parent_image.pool_name == std::string(pool) &&
        parent_image.image_name == "s5-parent" &&
        !parent_image.image_id.empty() &&
        parent_image.pool_id == clone.get_data_pool_id() &&
        !parent_image.trash &&
        parent_snap.id == snap_id &&
        parent_snap.name == "s5-snap" &&
        parent_snap.namespace_type == 0, rc, jstr(parent_image.image_name));
      // The parent overlap matches the parent size (a full clone).
      EXPECT("cluster-clone-overlap", clone.overlap(&overlap) == 0 && overlap == (1ULL << 20), 0, jnum(overlap));

      // Error paths leave the outputs untouched: the plain image has no
      // parent.
      librbd::Image plain;
      rc = rbd.open_read_only(io_ctx, plain, "s5-image", nullptr);
      EXPECT("cluster-open-plain", rc == 0, rc, "null");
      std::string sentinel = "sentinel";
      rc = plain.parent_info(&sentinel, &sentinel, &sentinel);
      EXPECT("cluster-parent-info-error-untouched", rc == -ENOENT && sentinel == "sentinel", rc, "null");
      rc = plain.parent_info2(&sentinel, &sentinel, &sentinel, &sentinel);
      EXPECT("cluster-parent-info2-error-untouched", rc == -ENOENT && sentinel == "sentinel", rc, "null");
      parent_image.pool_name = "sentinel";
      parent_snap.name = "sentinel";
      rc = plain.get_parent(&parent_image, &parent_snap);
      EXPECT("cluster-get-parent-error-untouched", rc == -ENOENT &&
        parent_image.pool_name == "sentinel" && parent_snap.name == "sentinel", rc, "null");
      plain.close();
      clone.close();

      EXPECT("cluster-remove-clone", rbd.remove(io_ctx, "s5-clone") == 0, 0, "null");
      EXPECT("cluster-remove-image", rbd.remove(io_ctx, "s5-image") == 0, 0, "null");
      rc = rbd_open(io, "s5-parent", &parent, nullptr);
      EXPECT("cluster-reopen-parent", rc == 0, rc, "null");
      EXPECT("cluster-snap-unprotect", rbd_snap_unprotect(parent, "s5-snap") == 0, 0, "null");
      EXPECT("cluster-snap-remove", rbd_snap_remove(parent, "s5-snap") == 0, 0, "null");
      EXPECT("cluster-close-parent-again", rbd_close(parent) == 0, 0, "null");
      EXPECT("cluster-remove-parent", rbd.remove(io_ctx, "s5-parent") == 0, 0, "null");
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

  report("done", 0, jstr("s5-getters"));
  return 0;
}
