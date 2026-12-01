// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S12 consumer: the librbd::RBD image-group family (spec section 13, S12):
// group_create/remove/rename/list, group_get_id, group_image_add/remove/
// remove_by_id/list, group_snap_create/create2/remove/rename/rollback(+progress),
// group_snap_list (V R0 Z app), group_snap_list2 (V rep-ok) and
// group_snap_get_info (X set).
// Offline: a null IoCtx first word answers -EINVAL (spec section 12) and every
// output stays untouched; the two Z rows answer -ERANGE before the handle
// check. With librados and CEPH_CONF: the full group lifecycle on a test pool,
// group_snap_list appends to a prefilled vector and leaves it untouched on an
// error, group_snap_list2 replaces it only on success.
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <atomic>
#include <string>
#include <vector>

#include <rados/librados.hpp>
#include <rbd/librbd.hpp>

#include "cxx-test.h"

namespace {

// Records every update_progress call.
struct GroupProgress : librbd::ProgressContext {
  std::atomic<int> calls{0};
  int update_progress(uint64_t, uint64_t) override {
    ++calls;
    return 0;
  }
};

}  // namespace

int main() {
#ifdef HAS_RADOS
  // ---- Offline: a default-constructed IoCtx has a null first word. ---------
  // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock
  // oracle. IoCtx's ctor/dtor come from librados, so this block needs it.
  if (!stock_oracle()) {
    librbd::RBD rbd;
    librbd::IoCtx null_io;

    std::vector<std::string> names;
    names.push_back("sentinel");
    std::string id = "sentinel";

    librbd::group_snap_info_t snap_sentinel;
    snap_sentinel.name = "sentinel";
    snap_sentinel.state = RBD_GROUP_SNAP_STATE_INCOMPLETE;
    std::vector<librbd::group_snap_info_t> snaps;
    snaps.push_back(snap_sentinel);

    librbd::group_image_info_t image_sentinel;
    image_sentinel.name = "sentinel";
    image_sentinel.pool = 99;
    image_sentinel.state = RBD_GROUP_IMAGE_STATE_INCOMPLETE;
    std::vector<librbd::group_image_info_t> images;
    images.push_back(image_sentinel);

    librbd::group_image_snap_info_t member_sentinel;
    member_sentinel.image_name = "sentinel";
    member_sentinel.pool_id = 99;
    member_sentinel.snap_id = 99;
    librbd::group_snap_info2_t snap2_sentinel;
    snap2_sentinel.id = "sentinel-id";
    snap2_sentinel.name = "sentinel";
    snap2_sentinel.image_snap_name = "sentinel-snap";
    snap2_sentinel.state = RBD_GROUP_SNAP_STATE_INCOMPLETE;
    snap2_sentinel.namespace_type = RBD_GROUP_SNAP_NAMESPACE_TYPE_USER;
    snap2_sentinel.image_snaps.push_back(member_sentinel);
    std::vector<librbd::group_snap_info2_t> snaps2;
    snaps2.push_back(snap2_sentinel);

    librbd::group_snap_info2_t info = snap2_sentinel;
    GroupProgress prog;

    EXPECT("nullio-group-create", rbd.group_create(null_io, "g") == -EINVAL, -EINVAL, "null");
    EXPECT("nullio-group-remove", rbd.group_remove(null_io, "g") == -EINVAL, -EINVAL, "null");
    EXPECT("nullio-group-list",
           rbd.group_list(null_io, &names) == -EINVAL && names.size() == 1 &&
               names[0] == "sentinel",
           -EINVAL, "null");
    EXPECT("nullio-group-get-id",
           rbd.group_get_id(null_io, "g", &id) == -EINVAL && id == "sentinel", -EINVAL, "null");
    EXPECT("nullio-group-rename", rbd.group_rename(null_io, "a", "b") == -EINVAL, -EINVAL, "null");
    EXPECT("nullio-group-image-add",
           rbd.group_image_add(null_io, "g", null_io, "i") == -EINVAL, -EINVAL, "null");
    EXPECT("nullio-group-image-remove",
           rbd.group_image_remove(null_io, "g", null_io, "i") == -EINVAL, -EINVAL, "null");
    EXPECT("nullio-group-image-remove-by-id",
           rbd.group_image_remove_by_id(null_io, "g", null_io, "i") == -EINVAL, -EINVAL, "null");
    EXPECT("nullio-group-image-list",
           rbd.group_image_list(null_io, "g", &images, sizeof(librbd::group_image_info_t)) ==
                   -EINVAL &&
               images.size() == 1 && images[0].name == "sentinel" && images[0].pool == 99,
           -EINVAL, "null");
    EXPECT("nullio-group-snap-create",
           rbd.group_snap_create(null_io, "g", "s") == -EINVAL, -EINVAL, "null");
    EXPECT("nullio-group-snap-create2",
           rbd.group_snap_create2(null_io, "g", "s", 0) == -EINVAL, -EINVAL, "null");
    EXPECT("nullio-group-snap-remove",
           rbd.group_snap_remove(null_io, "g", "s") == -EINVAL, -EINVAL, "null");
    EXPECT("nullio-group-snap-rename",
           rbd.group_snap_rename(null_io, "g", "a", "b") == -EINVAL, -EINVAL, "null");
    EXPECT("nullio-group-snap-list",
           rbd.group_snap_list(null_io, "g", &snaps, sizeof(librbd::group_snap_info_t)) ==
                   -EINVAL &&
               snaps.size() == 1 && snaps[0].name == "sentinel",
           -EINVAL, "null");
    EXPECT("nullio-group-snap-list2",
           rbd.group_snap_list2(null_io, "g", &snaps2) == -EINVAL && snaps2.size() == 1 &&
               snaps2[0].name == "sentinel" && snaps2[0].image_snaps.size() == 1,
           -EINVAL, "null");
    EXPECT("nullio-group-snap-get-info",
           rbd.group_snap_get_info(null_io, "g", "s", &info) == -EINVAL &&
               info.name == "sentinel" && info.image_snaps.size() == 1,
           -EINVAL, "null");
    EXPECT("nullio-group-snap-rollback",
           rbd.group_snap_rollback(null_io, "g", "s") == -EINVAL, -EINVAL, "null");
    EXPECT("nullio-group-snap-rollback-progress",
           rbd.group_snap_rollback_with_progress(null_io, "g", "s", prog) == -EINVAL &&
               prog.calls.load() == 0,
           -EINVAL, "null");
    // Z: the C++ sizeof check precedes the handle checks (-ERANGE even with a
    // null IoCtx), and the vectors stay untouched.
    EXPECT("nullio-group-snap-list-range",
           rbd.group_snap_list(null_io, "g", &snaps,
                               sizeof(librbd::group_snap_info_t) - 8) == -ERANGE &&
               snaps.size() == 1,
           -ERANGE, "null");
    EXPECT("nullio-group-image-list-range",
           rbd.group_image_list(null_io, "g", &images,
                                sizeof(librbd::group_image_info_t) - 8) == -ERANGE &&
               images.size() == 1,
           -ERANGE, "null");
  }

  if (getenv("CEPH_CONF") != nullptr) {
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s12grp-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 || rados_conf_read_file(cluster, nullptr) != 0 ||
        rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s12-group"));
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
      int rc = rbd_create2(io, "s12-image", size, 61, &order);
      EXPECT("cluster-create", rc == 0 && order > 0, rc, jnum(order));

      // ---- group_create / get_id / list (V R0 app). -----------------------
      rc = rbd.group_create(io_ctx, "s12group");
      EXPECT("group-create", rc == 0, rc, "null");
      std::string gid;
      rc = rbd.group_get_id(io_ctx, "s12group", &gid);
      EXPECT("group-get-id", rc == 0 && !gid.empty(), rc, jstr(gid));
      std::string gid_missing = "sentinel";
      rc = rbd.group_get_id(io_ctx, "s12group-missing", &gid_missing);
      EXPECT("group-get-id-missing", rc == -ENOENT && gid_missing == "sentinel", rc, "null");
      std::vector<std::string> names;
      names.push_back("sentinel");
      rc = rbd.group_list(io_ctx, &names);
      EXPECT("group-list", rc == 0 && names.size() == 2 && names[0] == "sentinel" &&
                               names[1] == "s12group",
             rc, jnum(names.size()));

      // ---- membership (V R0 Z app). ---------------------------------------
      librbd::Image image;
      rc = rbd.open(io_ctx, image, "s12-image", nullptr);
      EXPECT("cluster-open", rc == 0, rc, "null");
      rc = rbd.group_image_add(io_ctx, "s12group", io_ctx, "s12-image");
      EXPECT("group-image-add", rc == 0, rc, "null");
      librbd::group_image_info_t image_sentinel;
      image_sentinel.name = "sentinel";
      image_sentinel.pool = 99;
      image_sentinel.state = RBD_GROUP_IMAGE_STATE_INCOMPLETE;
      std::vector<librbd::group_image_info_t> images;
      images.push_back(image_sentinel);
      rc = rbd.group_image_list(io_ctx, "s12group", &images,
                                sizeof(librbd::group_image_info_t) - 8);
      EXPECT("group-image-list-range",
             rc == -ERANGE && images.size() == 1 && images[0].name == "sentinel", rc, "null");
      rc = rbd.group_image_list(io_ctx, "s12group", &images,
                                sizeof(librbd::group_image_info_t));
      EXPECT("group-image-list", rc == 0 && images.size() == 2 &&
                                     images[0].name == "sentinel" &&
                                     images[1].name == "s12-image" &&
                                     images[1].state == RBD_GROUP_IMAGE_STATE_ATTACHED,
             rc, jnum(images.size()));

      // ---- group snapshots. -----------------------------------------------
      rc = rbd.group_snap_create(io_ctx, "s12group", "gs1");
      EXPECT("group-snap-create", rc == 0, rc, "null");
      librbd::group_snap_info_t snap_sentinel;
      snap_sentinel.name = "sentinel";
      snap_sentinel.state = RBD_GROUP_SNAP_STATE_INCOMPLETE;
      std::vector<librbd::group_snap_info_t> snaps;
      snaps.push_back(snap_sentinel);
      rc = rbd.group_snap_list(io_ctx, "s12group", &snaps,
                               sizeof(librbd::group_snap_info_t) - 8);
      EXPECT("group-snap-list-range",
             rc == -ERANGE && snaps.size() == 1 && snaps[0].name == "sentinel", rc, "null");
      rc = rbd.group_snap_list(io_ctx, "s12group", &snaps, sizeof(librbd::group_snap_info_t));
      EXPECT("group-snap-list", rc == 0 && snaps.size() == 2 && snaps[0].name == "sentinel" &&
                                    snaps[1].name == "gs1" &&
                                    snaps[1].state == RBD_GROUP_SNAP_STATE_COMPLETE,
             rc, jnum(snaps.size()));
      // A group that does not exist: the vector stays untouched (V R0 app).
      snaps.clear();
      snaps.push_back(snap_sentinel);
      rc = rbd.group_snap_list(io_ctx, "s12group-missing", &snaps,
                               sizeof(librbd::group_snap_info_t));
      EXPECT("group-snap-list-missing",
             rc == -ENOENT && snaps.size() == 1 && snaps[0].name == "sentinel", rc, "null");

      // group_snap_list2 replaces the caller's vector only on success.
      librbd::group_image_snap_info_t member_sentinel;
      member_sentinel.image_name = "sentinel";
      member_sentinel.pool_id = 99;
      member_sentinel.snap_id = 99;
      librbd::group_snap_info2_t snap2_sentinel;
      snap2_sentinel.id = "sentinel-id";
      snap2_sentinel.name = "sentinel";
      snap2_sentinel.image_snap_name = "sentinel-snap";
      snap2_sentinel.state = RBD_GROUP_SNAP_STATE_INCOMPLETE;
      snap2_sentinel.namespace_type = RBD_GROUP_SNAP_NAMESPACE_TYPE_USER;
      snap2_sentinel.image_snaps.push_back(member_sentinel);
      std::vector<librbd::group_snap_info2_t> snaps2;
      snaps2.push_back(snap2_sentinel);
      rc = rbd.group_snap_list2(io_ctx, "s12group", &snaps2);
      EXPECT("group-snap-list2", rc == 0 && snaps2.size() == 1 && snaps2[0].name == "gs1" &&
                                     snaps2[0].state == RBD_GROUP_SNAP_STATE_COMPLETE &&
                                     snaps2[0].namespace_type == RBD_GROUP_SNAP_NAMESPACE_TYPE_USER &&
                                     !snaps2[0].id.empty() && snaps2[0].image_snaps.size() == 1 &&
                                     snaps2[0].image_snaps[0].image_name == "s12-image" &&
                                     snaps2[0].image_snaps[0].snap_id > 0,
             rc, jnum(snaps2.size()));

      // group_snap_get_info (X set) on success and on a missing snapshot.
      librbd::group_snap_info2_t info = snap2_sentinel;
      rc = rbd.group_snap_get_info(io_ctx, "s12group", "gs1-missing", &info);
      EXPECT("group-snap-get-info-missing",
             rc == -ENOENT && info.name == "sentinel" && info.image_snaps.size() == 1 &&
                 info.image_snaps[0].image_name == "sentinel",
             rc, "null");
      rc = rbd.group_snap_get_info(io_ctx, "s12group", "gs1", &info);
      EXPECT("group-snap-get-info", rc == 0 && info.name == "gs1" &&
                                        info.state == RBD_GROUP_SNAP_STATE_COMPLETE &&
                                        info.image_snaps.size() == 1 &&
                                        info.image_snaps[0].image_name == "s12-image",
             rc, "null");

      // ---- rollback (with progress). --------------------------------------
      // Write data so the rollback has objects to restore and reports progress.
      // Use the open C++ handle: a second open of the same image would fight
      // over the exclusive lock.
      std::string payload_bytes(1U << 20, 'x');
      ceph::bufferlist payload;
      payload.append(ceph::buffer::ptr(payload_bytes.data(), payload_bytes.size()));
      ssize_t written = image.write(0, payload_bytes.size(), payload);
      EXPECT("cluster-write", written == (ssize_t)payload_bytes.size(), (long long)written,
             jnum(payload_bytes.size()));
      GroupProgress prog;
      rc = rbd.group_snap_rollback_with_progress(io_ctx, "s12group", "gs1", prog);
      EXPECT("group-snap-rollback-progress", rc == 0 && prog.calls.load() > 0, rc,
             jnum(prog.calls.load()));
      rc = rbd.group_snap_rollback(io_ctx, "s12group", "gs1");
      EXPECT("group-snap-rollback", rc == 0, rc, "null");

      // ---- rename / remove / create2. -------------------------------------
      rc = rbd.group_snap_rename(io_ctx, "s12group", "gs1", "gs1-renamed");
      EXPECT("group-snap-rename", rc == 0, rc, "null");
      snaps2.clear();
      rc = rbd.group_snap_list2(io_ctx, "s12group", &snaps2);
      EXPECT("group-snap-list2-renamed",
             rc == 0 && snaps2.size() == 1 && snaps2[0].name == "gs1-renamed", rc,
             jnum(snaps2.size()));
      rc = rbd.group_snap_remove(io_ctx, "s12group", "gs1-renamed");
      EXPECT("group-snap-remove", rc == 0, rc, "null");
      snaps2.clear();
      rc = rbd.group_snap_list2(io_ctx, "s12group", &snaps2);
      EXPECT("group-snap-list2-empty", rc == 0 && snaps2.empty(), rc, jnum(snaps2.size()));
      rc = rbd.group_snap_create2(io_ctx, "s12group", "gs2", 0);
      EXPECT("group-snap-create2", rc == 0, rc, "null");
      rc = rbd.group_snap_remove(io_ctx, "s12group", "gs2");
      EXPECT("group-snap-remove2", rc == 0, rc, "null");

      // ---- remove by id, add/remove by name. ------------------------------
      std::string iid;
      rc = image.get_id(&iid);
      EXPECT("cluster-image-id", rc == 0 && !iid.empty(), rc, jstr(iid));
      rc = rbd.group_image_remove_by_id(io_ctx, "s12group", io_ctx, iid.c_str());
      EXPECT("group-image-remove-by-id", rc == 0, rc, "null");
      rc = rbd.group_image_add(io_ctx, "s12group", io_ctx, "s12-image");
      EXPECT("group-image-add-again", rc == 0, rc, "null");
      rc = rbd.group_image_remove(io_ctx, "s12group", io_ctx, "s12-image");
      EXPECT("group-image-remove", rc == 0, rc, "null");

      // ---- rename / remove the group (V R0 app). --------------------------
      rc = rbd.group_rename(io_ctx, "s12group", "s12group-renamed");
      EXPECT("group-rename", rc == 0, rc, "null");
      names.clear();
      rc = rbd.group_list(io_ctx, &names);
      EXPECT("group-list-renamed",
             rc == 0 && names.size() == 1 && names[0] == "s12group-renamed", rc,
             jnum(names.size()));
      rc = rbd.group_remove(io_ctx, "s12group-renamed");
      EXPECT("group-remove", rc == 0, rc, "null");
      names.clear();
      rc = rbd.group_list(io_ctx, &names);
      EXPECT("group-list-empty", rc == 0 && names.empty(), rc, jnum(names.size()));

      // Null out-pointers with a live IoCtx: stock librbd crashes here
      // (cxx-abi.md section 12); skipped in the stock oracle.
      if (!stock_oracle()) {
        EXPECT("null-group-list", rbd.group_list(io_ctx, nullptr) == -EINVAL, -EINVAL, "null");
        EXPECT("null-group-get-id", rbd.group_get_id(io_ctx, "g", nullptr) == -EINVAL, -EINVAL,
               "null");
        EXPECT("null-group-snap-list",
               rbd.group_snap_list(io_ctx, "g", nullptr, sizeof(librbd::group_snap_info_t)) ==
                   -EINVAL,
               -EINVAL, "null");
        EXPECT("null-group-snap-list2", rbd.group_snap_list2(io_ctx, "g", nullptr) == -EINVAL,
               -EINVAL, "null");
        EXPECT("null-group-snap-get-info",
               rbd.group_snap_get_info(io_ctx, "g", "s", nullptr) == -EINVAL, -EINVAL, "null");
        EXPECT("null-group-image-list",
               rbd.group_image_list(io_ctx, "g", nullptr,
                                    sizeof(librbd::group_image_info_t)) == -EINVAL,
               -EINVAL, "null");
      }

      image.close();
      EXPECT("cluster-remove-image", rbd.remove(io_ctx, "s12-image") == 0, 0, "null");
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

  report("done", 0, jstr("s12-group"));
  return 0;
}
