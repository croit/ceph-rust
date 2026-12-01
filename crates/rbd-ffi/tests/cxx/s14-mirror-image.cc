// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S14 consumer: the librbd::Image mirror-image family (spec section 13,
// S14): enable/disable/promote/demote/resync, mirror snapshots, and the
// info/mode/status/global-status/instance-id reads with their aio variants.
// Offline: argument checks on a closed image (ctx null) — every method is
// -EINVAL and every output stays untouched (spec section 12); a null
// out-pointer is -EINVAL. With librados and CEPH_CONF: on a plain image the
// Z rows refuse any size but the C++ sizeof, the reads report the disabled
// state (info 0/DISABLED, mode -EINVAL, status 0/UNKNOWN with the synthetic
// local site, global status 0 with exactly one synthetic local site, instance
// id -EINVAL), the writes fail with -EINVAL (the pool is not in image mirror
// mode), and the aio forms deliver the same results through the completion.
// The info, global-status and deprecated-status success conversions therefore
// run on the real disabled record.
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <rados/librados.hpp>
#include <rbd/librbd.h>
#include <rbd/librbd.hpp>

#include "cxx-test.h"

// The deprecated members of this step: librbd.hpp marks mirror_image_status_t
// and mirror_image_enable deprecated, and this step's contract covers them.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

namespace {

// The disabled mirror-image state of a plain image (librbd.h).
constexpr int MIRROR_DISABLED = RBD_MIRROR_IMAGE_DISABLED;
// One prefill value that is not a valid enum member.
constexpr int SENTINEL_STATE = 0xA5;
constexpr uint64_t SENTINEL_U64 = 0xA5A5A5A5A5A5A5A5ULL;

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

    librbd::mirror_image_info_t info;
    info.global_id = "sentinel";
    info.state = static_cast<librbd::mirror_image_state_t>(SENTINEL_STATE);
    info.primary = true;
    librbd::mirror_image_status_t status;
    status.name = "sentinel";
    status.info.global_id = "sentinel";
    status.info.state = static_cast<librbd::mirror_image_state_t>(SENTINEL_STATE);
    status.info.primary = false;
    status.state = static_cast<librbd::mirror_image_status_state_t>(SENTINEL_STATE);
    status.description = "sentinel";
    status.last_update = SENTINEL_U64;
    status.up = false;
    librbd::mirror_image_global_status_t global;
    global.name = "sentinel";
    global.info.global_id = "sentinel";
    global.info.state = static_cast<librbd::mirror_image_state_t>(SENTINEL_STATE);
    global.info.primary = false;
    global.site_statuses.resize(1);
    global.site_statuses[0].mirror_uuid = "sentinel";
    global.site_statuses[0].state =
        static_cast<librbd::mirror_image_status_state_t>(SENTINEL_STATE);
    global.site_statuses[0].description = "sentinel";
    global.site_statuses[0].last_update = SENTINEL_U64;
    global.site_statuses[0].up = false;
    std::string instance_id = "sentinel";
    librbd::mirror_image_mode_t mode = static_cast<librbd::mirror_image_mode_t>(SENTINEL_STATE);
    uint64_t snap_id = SENTINEL_U64;

    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("closed-demote", g->image.mirror_image_demote() == -EINVAL, -EINVAL, "null");
      EXPECT("closed-enable", g->image.mirror_image_enable() == -EINVAL, -EINVAL, "null");
      EXPECT("closed-resync", g->image.mirror_image_resync() == -EINVAL, -EINVAL, "null");
      EXPECT("closed-disable", g->image.mirror_image_disable(false) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-enable2",
             g->image.mirror_image_enable2(RBD_MIRROR_IMAGE_MODE_JOURNAL) == -EINVAL, -EINVAL,
             "null");
      EXPECT("closed-promote", g->image.mirror_image_promote(false) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-get-info",
             g->image.mirror_image_get_info(&info, sizeof info) == -EINVAL &&
                 info.global_id == "sentinel" && static_cast<int>(info.state) == SENTINEL_STATE,
             -EINVAL, "null");
      EXPECT("closed-get-mode",
             g->image.mirror_image_get_mode(&mode) == -EINVAL &&
                 static_cast<int>(mode) == SENTINEL_STATE,
             -EINVAL, "null");
      EXPECT("closed-get-status",
             g->image.mirror_image_get_status(&status, sizeof status) == -EINVAL &&
                 status.name == "sentinel" && status.description == "sentinel" &&
                 static_cast<int>(status.state) == SENTINEL_STATE,
             -EINVAL, "null");
      EXPECT("closed-get-global-status",
             g->image.mirror_image_get_global_status(&global, sizeof global) == -EINVAL &&
                 global.name == "sentinel" && global.site_statuses.size() == 1 &&
                 global.site_statuses[0].mirror_uuid == "sentinel",
             -EINVAL, "null");
      EXPECT("closed-get-instance-id",
             g->image.mirror_image_get_instance_id(&instance_id) == -EINVAL &&
                 instance_id == "sentinel",
             -EINVAL, "null");
      EXPECT("closed-create-snapshot",
             g->image.mirror_image_create_snapshot(&snap_id) == -EINVAL && snap_id == SENTINEL_U64,
             -EINVAL, "null");
      EXPECT("closed-create-snapshot2",
             g->image.mirror_image_create_snapshot2(0, &snap_id) == -EINVAL &&
                 snap_id == SENTINEL_U64,
             -EINVAL, "null");
      // The aio family is refused synchronously: the completion is never
      // claimed, so a fresh one is used for each call.
      auto *c = new librbd::RBD::AioCompletion(nullptr, nullptr);
      EXPECT("closed-aio-demote", g->image.aio_mirror_image_demote(c) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-aio-promote",
             g->image.aio_mirror_image_promote(false, c) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-aio-get-info",
             g->image.aio_mirror_image_get_info(&info, sizeof info, c) == -EINVAL, -EINVAL,
             "null");
      EXPECT("closed-aio-get-mode",
             g->image.aio_mirror_image_get_mode(&mode, c) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-aio-get-status",
             g->image.aio_mirror_image_get_status(&status, sizeof status, c) == -EINVAL, -EINVAL,
             "null");
      EXPECT("closed-aio-create-snapshot",
             g->image.aio_mirror_image_create_snapshot(0, &snap_id, c) == -EINVAL, -EINVAL,
             "null");
      EXPECT("closed-aio-get-global-status",
             g->image.aio_mirror_image_get_global_status(&global, sizeof global, c) == -EINVAL,
             -EINVAL, "null");
      c->release();
    }

    bool intact = true;
    for (unsigned char b : g->guard) {
      intact = intact && b == 0x5a;
    }
    EXPECT("s14-this-untouched", intact, 0, intact ? "true" : "false");

    delete g;
  }

  // Null out-pointers are refused before the core (spec section 12).
  {
    librbd::Image image;
    librbd::RBD::AioCompletion *c = new librbd::RBD::AioCompletion(nullptr, nullptr);
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("null-get-info",
             image.mirror_image_get_info(nullptr, sizeof(librbd::mirror_image_info_t)) == -EINVAL,
             -EINVAL, "null");
      EXPECT("null-get-mode", image.mirror_image_get_mode(nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-get-status",
             image.mirror_image_get_status(nullptr, sizeof(librbd::mirror_image_status_t)) ==
                 -EINVAL,
             -EINVAL, "null");
      EXPECT("null-get-global-status",
             image.mirror_image_get_global_status(
                 nullptr, sizeof(librbd::mirror_image_global_status_t)) == -EINVAL,
             -EINVAL, "null");
      EXPECT("null-get-instance-id", image.mirror_image_get_instance_id(nullptr) == -EINVAL,
             -EINVAL, "null");
      EXPECT("null-create-snapshot", image.mirror_image_create_snapshot(nullptr) == -EINVAL,
             -EINVAL, "null");
      EXPECT("null-create-snapshot2", image.mirror_image_create_snapshot2(0, nullptr) == -EINVAL,
             -EINVAL, "null");
      EXPECT("null-aio-get-info",
             image.aio_mirror_image_get_info(nullptr, sizeof(librbd::mirror_image_info_t), c) ==
                 -EINVAL,
             -EINVAL, "null");
      EXPECT("null-aio-get-mode", image.aio_mirror_image_get_mode(nullptr, c) == -EINVAL, -EINVAL,
             "null");
      EXPECT("null-aio-get-status",
             image.aio_mirror_image_get_status(nullptr, sizeof(librbd::mirror_image_status_t),
                                               c) == -EINVAL,
             -EINVAL, "null");
      EXPECT("null-aio-get-global-status",
             image.aio_mirror_image_get_global_status(
                 nullptr, sizeof(librbd::mirror_image_global_status_t), c) == -EINVAL,
             -EINVAL, "null");
      EXPECT("null-aio-create-snapshot",
             image.aio_mirror_image_create_snapshot(0, nullptr, c) == -EINVAL, -EINVAL, "null");
    }
    c->release();
  }

#ifdef HAS_RADOS
  if (getenv("CEPH_CONF") != nullptr) {
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s14mirror-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 || rados_conf_read_file(cluster, nullptr) != 0 ||
        rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s14-mirror-image"));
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
      int rc = rbd_create2(io, "s14-image", size, 61, &order);
      EXPECT("cluster-create", rc == 0 && order > 0, rc, jnum(order));

      librbd::Image image;
      rc = rbd.open(io_ctx, image, "s14-image", nullptr);
      EXPECT("cluster-open", rc == 0, rc, "null");

      // ---- Z rows on a live image: only the C++ sizeof is accepted, and the
      // out stays untouched (spec section 9).
      librbd::mirror_image_info_t info;
      info.global_id = "sentinel";
      info.state = static_cast<librbd::mirror_image_state_t>(SENTINEL_STATE);
      info.primary = false;
      rc = image.mirror_image_get_info(&info, sizeof info - 1);
      EXPECT("size-get-info",
             rc == -ERANGE && info.global_id == "sentinel" &&
                 static_cast<int>(info.state) == SENTINEL_STATE,
             rc, "null");
      rc = image.mirror_image_get_info(&info, sizeof info + 1);
      EXPECT("size-get-info-large",
             rc == -ERANGE && info.global_id == "sentinel" &&
                 static_cast<int>(info.state) == SENTINEL_STATE,
             rc, "null");

      librbd::mirror_image_status_t status;
      status.name = "sentinel";
      status.info.global_id = "sentinel";
      status.info.state = static_cast<librbd::mirror_image_state_t>(SENTINEL_STATE);
      status.info.primary = false;
      status.state = static_cast<librbd::mirror_image_status_state_t>(SENTINEL_STATE);
      status.description = "sentinel";
      status.last_update = SENTINEL_U64;
      status.up = false;
      rc = image.mirror_image_get_status(&status, sizeof status - 1);
      EXPECT("size-get-status",
             rc == -ERANGE && status.name == "sentinel" && status.description == "sentinel" &&
                 static_cast<int>(status.state) == SENTINEL_STATE,
             rc, "null");

      librbd::mirror_image_global_status_t global;
      global.name = "sentinel";
      global.info.global_id = "sentinel";
      global.info.state = static_cast<librbd::mirror_image_state_t>(SENTINEL_STATE);
      global.info.primary = false;
      global.site_statuses.resize(1);
      global.site_statuses[0].mirror_uuid = "sentinel";
      global.site_statuses[0].state =
          static_cast<librbd::mirror_image_status_state_t>(SENTINEL_STATE);
      global.site_statuses[0].description = "sentinel";
      global.site_statuses[0].last_update = SENTINEL_U64;
      global.site_statuses[0].up = false;
      rc = image.mirror_image_get_global_status(&global, sizeof global - 1);
      EXPECT("size-get-global-status",
             rc == -ERANGE && global.name == "sentinel" && global.site_statuses.size() == 1 &&
                 global.site_statuses[0].mirror_uuid == "sentinel",
             rc, "null");

      // The aio Z rows refuse the size synchronously, before the completion is
      // claimed.
      {
        auto *c = new librbd::RBD::AioCompletion(nullptr, nullptr);
        rc = image.aio_mirror_image_get_info(&info, sizeof info - 1, c);
        EXPECT("size-aio-get-info", rc == -ERANGE, rc, "null");
        c->release();
        c = new librbd::RBD::AioCompletion(nullptr, nullptr);
        rc = image.aio_mirror_image_get_status(&status, sizeof status - 1, c);
        EXPECT("size-aio-get-status", rc == -ERANGE, rc, "null");
        c->release();
        c = new librbd::RBD::AioCompletion(nullptr, nullptr);
        rc = image.aio_mirror_image_get_global_status(&global, sizeof global - 1, c);
        EXPECT("size-aio-get-global-status", rc == -ERANGE, rc, "null");
        c->release();
      }

      // ---- Not mirrored: the reads report the disabled state. --------------
      info.global_id = "sentinel";
      info.state = static_cast<librbd::mirror_image_state_t>(SENTINEL_STATE);
      info.primary = true;
      rc = image.mirror_image_get_info(&info, sizeof info);
      EXPECT("get-info-disabled",
             rc == 0 && static_cast<int>(info.state) == MIRROR_DISABLED && !info.primary &&
                 info.global_id.empty(),
             rc, jstr(info.global_id));

      librbd::mirror_image_mode_t mode = static_cast<librbd::mirror_image_mode_t>(SENTINEL_STATE);
      rc = image.mirror_image_get_mode(&mode);
      EXPECT("get-mode-disabled",
             rc == -EINVAL && static_cast<int>(mode) == SENTINEL_STATE, rc, "null");

      std::string instance_id = "sentinel";
      rc = image.mirror_image_get_instance_id(&instance_id);
      EXPECT("get-instance-id-disabled", rc == -EINVAL && instance_id == "sentinel", rc, "null");

      uint64_t snap_id = SENTINEL_U64;
      rc = image.mirror_image_create_snapshot(&snap_id);
      EXPECT("create-snapshot-disabled", rc == -EINVAL && snap_id == SENTINEL_U64, rc, "null");
      rc = image.mirror_image_create_snapshot2(0, &snap_id);
      EXPECT("create-snapshot2-disabled", rc == -EINVAL && snap_id == SENTINEL_U64, rc, "null");

      // ---- Not mirrored: the writes are -EINVAL (no mirror record). --------
      EXPECT("promote-disabled", image.mirror_image_promote(false) == -EINVAL, -EINVAL, "null");
      EXPECT("promote-forced-disabled", image.mirror_image_promote(true) == -EINVAL, -EINVAL,
             "null");
      EXPECT("demote-disabled", image.mirror_image_demote() == -EINVAL, -EINVAL, "null");
      EXPECT("resync-disabled", image.mirror_image_resync() == -EINVAL, -EINVAL, "null");
      // The pool is not in image mirror mode: all four transitions are
      // -EINVAL (stock) and nothing is enabled or disabled.
      EXPECT("enable-disabled", image.mirror_image_enable() == -EINVAL, -EINVAL, "null");
      EXPECT("enable2-disabled",
             image.mirror_image_enable2(RBD_MIRROR_IMAGE_MODE_JOURNAL) == -EINVAL, -EINVAL,
             "null");
      EXPECT("enable2-snapshot-disabled",
             image.mirror_image_enable2(RBD_MIRROR_IMAGE_MODE_SNAPSHOT) == -EINVAL, -EINVAL,
             "null");
      EXPECT("disable-disabled", image.mirror_image_disable(false) == -EINVAL, -EINVAL, "null");

      // ---- Not mirrored: the aio forms deliver the same results through the
      // completion, and the conversion ran before the callback returned. ----
      info.global_id = "sentinel";
      info.state = static_cast<librbd::mirror_image_state_t>(SENTINEL_STATE);
      info.primary = true;
      {
        auto *c = new librbd::RBD::AioCompletion(nullptr, nullptr);
        rc = image.aio_mirror_image_get_info(&info, sizeof info, c);
        EXPECT("aio-get-info-submit", rc == 0, rc, "null");
        c->wait_for_complete();
        ssize_t rv = c->get_return_value();
        c->release();
        EXPECT("aio-get-info",
               rv == 0 && static_cast<int>(info.state) == MIRROR_DISABLED && !info.primary &&
                   info.global_id.empty(),
               rv, jstr(info.global_id));
      }
      {
        mode = static_cast<librbd::mirror_image_mode_t>(SENTINEL_STATE);
        auto *c = new librbd::RBD::AioCompletion(nullptr, nullptr);
        rc = image.aio_mirror_image_get_mode(&mode, c);
        EXPECT("aio-get-mode-submit", rc == 0, rc, "null");
        c->wait_for_complete();
        ssize_t rv = c->get_return_value();
        c->release();
        EXPECT("aio-get-mode", rv == -EINVAL && static_cast<int>(mode) == SENTINEL_STATE, rv,
               "null");
      }
      {
        uint64_t aio_snap_id = SENTINEL_U64;
        auto *c = new librbd::RBD::AioCompletion(nullptr, nullptr);
        rc = image.aio_mirror_image_create_snapshot(0, &aio_snap_id, c);
        EXPECT("aio-create-snapshot-submit", rc == 0, rc, "null");
        c->wait_for_complete();
        ssize_t rv = c->get_return_value();
        c->release();
        EXPECT("aio-create-snapshot", rv == -EINVAL && aio_snap_id == SENTINEL_U64, rv, "null");
      }
      {
        auto *c = new librbd::RBD::AioCompletion(nullptr, nullptr);
        rc = image.aio_mirror_image_promote(false, c);
        EXPECT("aio-promote-submit", rc == 0, rc, "null");
        c->wait_for_complete();
        ssize_t rv = c->get_return_value();
        c->release();
        EXPECT("aio-promote", rv == -EINVAL, rv, "null");
      }
      {
        auto *c = new librbd::RBD::AioCompletion(nullptr, nullptr);
        rc = image.aio_mirror_image_demote(c);
        EXPECT("aio-demote-submit", rc == 0, rc, "null");
        c->wait_for_complete();
        ssize_t rv = c->get_return_value();
        c->release();
        EXPECT("aio-demote", rv == -EINVAL, rv, "null");
      }

      // ---- The global-status rows: a non-enabled image reports the name,
      // the disabled info and exactly ONE synthetic local site entry
      // (empty UUID, UNKNOWN, "status not found", zero timestamp, down).
      global.name = "sentinel";
      global.info.global_id = "sentinel";
      global.info.state = static_cast<librbd::mirror_image_state_t>(SENTINEL_STATE);
      global.site_statuses.resize(1);
      global.site_statuses[0].mirror_uuid = "sentinel";
      rc = image.mirror_image_get_global_status(&global, sizeof global);
      EXPECT("get-global-status-disabled",
             rc == 0 && global.name == "s14-image" && global.info.global_id.empty() &&
                 static_cast<int>(global.info.state) == MIRROR_DISABLED && !global.info.primary &&
                 global.site_statuses.size() == 1 &&
                 global.site_statuses[0].mirror_uuid.empty() &&
                 global.site_statuses[0].state == MIRROR_IMAGE_STATUS_STATE_UNKNOWN &&
                 global.site_statuses[0].description == "status not found" &&
                 global.site_statuses[0].last_update == 0 && !global.site_statuses[0].up,
             rc, jnum(global.site_statuses.size()));
      {
        global.name = "sentinel";
        global.info.global_id = "sentinel";
        global.info.state = static_cast<librbd::mirror_image_state_t>(SENTINEL_STATE);
        global.site_statuses.resize(1);
        global.site_statuses[0].mirror_uuid = "sentinel";
        auto *c = new librbd::RBD::AioCompletion(nullptr, nullptr);
        rc = image.aio_mirror_image_get_global_status(&global, sizeof global, c);
        EXPECT("aio-get-global-status-submit", rc == 0, rc, "null");
        c->wait_for_complete();
        ssize_t rv = c->get_return_value();
        c->release();
        EXPECT("aio-get-global-status",
               rv == 0 && global.name == "s14-image" && global.info.global_id.empty() &&
                   static_cast<int>(global.info.state) == MIRROR_DISABLED && !global.info.primary &&
                   global.site_statuses.size() == 1 &&
                   global.site_statuses[0].mirror_uuid.empty() &&
                   global.site_statuses[0].state == MIRROR_IMAGE_STATUS_STATE_UNKNOWN &&
                   global.site_statuses[0].description == "status not found" &&
                   global.site_statuses[0].last_update == 0 && !global.site_statuses[0].up,
               rv, jnum(global.site_statuses.size()));
      }

      // ---- The deprecated per-image status: the global status converted
      // through its local site entry, so a non-enabled image reports 0 with
      // UNKNOWN / "status not found" / zero timestamp / down.
      status.name = "sentinel";
      status.description = "sentinel";
      status.state = static_cast<librbd::mirror_image_status_state_t>(SENTINEL_STATE);
      rc = image.mirror_image_get_status(&status, sizeof status);
      EXPECT("get-status-disabled",
             rc == 0 && status.name == "s14-image" && status.info.global_id.empty() &&
                 static_cast<int>(status.info.state) == MIRROR_DISABLED && !status.info.primary &&
                 status.state == MIRROR_IMAGE_STATUS_STATE_UNKNOWN &&
                 status.description == "status not found" && status.last_update == 0 && !status.up,
             rc, "null");
      {
        status.name = "sentinel";
        status.description = "sentinel";
        status.state = static_cast<librbd::mirror_image_status_state_t>(SENTINEL_STATE);
        auto *c = new librbd::RBD::AioCompletion(nullptr, nullptr);
        rc = image.aio_mirror_image_get_status(&status, sizeof status, c);
        EXPECT("aio-get-status-submit", rc == 0, rc, "null");
        c->wait_for_complete();
        ssize_t rv = c->get_return_value();
        c->release();
        EXPECT("aio-get-status",
               rv == 0 && status.name == "s14-image" && status.info.global_id.empty() &&
                   static_cast<int>(status.info.state) == MIRROR_DISABLED && !status.info.primary &&
                   status.state == MIRROR_IMAGE_STATUS_STATE_UNKNOWN &&
                   status.description == "status not found" && status.last_update == 0 &&
                   !status.up,
               rv, "null");
      }

      image.close();
      EXPECT("cluster-remove", rbd.remove(io_ctx, "s14-image") == 0, 0, "null");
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

  report("done", 0, jstr("s14-mirror-image"));
  return 0;
}

#pragma GCC diagnostic pop
