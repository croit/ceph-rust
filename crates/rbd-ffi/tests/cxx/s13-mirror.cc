// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S13 consumer: the librbd::RBD pool mirroring family (spec section 13,
// S13): pool mirror mode, mirror uuid, peer and peer-site management, the
// site name, the bootstrap token, and the pool-level image status summaries
// and lists.
// Offline: argument checks on an empty IoCtx/Rados (first word null) — every
// method is -EINVAL (spec section 12; stock crashes, we do not). With
// librados and CEPH_CONF: single-site status calls — the mode round-trip, the
// uuid, a peer add/list/remove, the site name, the remote namespace, the
// bootstrap token, and the empty status summaries/lists (incl. the append vs
// replace container effects).
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include <rados/librados.hpp>
#include <rbd/librbd.hpp>

#include "cxx-test.h"

// Several S13 methods (mirror_peer_list, mirror_image_status_list, ...) are
// deprecated in the pinned header; this step covers them, so suppress the
// deprecation warnings.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

int main() {
  // ---- Offline: argument checks on an empty IoCtx/Rados. ------------------
  {
    librados::IoCtx *null_io = nullptr;    // null IoCtx& (spec section 12)
    librados::Rados *null_rados = nullptr; // null Rados& (spec section 12)
    librbd::RBD rbd;

    rbd_mirror_mode_t mode = RBD_MIRROR_MODE_DISABLED;
    std::string out = "sentinel";
    std::vector<librbd::mirror_peer_t> peers;
    librbd::mirror_peer_t sentinel_peer;
    sentinel_peer.uuid = "sentinel";
    sentinel_peer.cluster_name = "sentinel";
    sentinel_peer.client_name = "sentinel";
    peers.push_back(sentinel_peer);
    std::vector<librbd::mirror_peer_site_t> sites;
    librbd::mirror_peer_site_t sentinel_site;
    sentinel_site.uuid = "sentinel";
    sites.push_back(sentinel_site);
    std::map<std::string, std::pair<rbd_mirror_image_mode_t, librbd::mirror_image_info_t>> entries;
    std::map<std::string, librbd::mirror_image_status_t> statuses;
    std::map<rbd_mirror_image_status_state_t, int> summary;
    summary[static_cast<rbd_mirror_image_status_state_t>(0)] = 1;
    std::map<std::string, std::string> attrs;
    attrs["sentinel"] = "sentinel";
    std::map<std::string, std::string> ids;
    std::map<std::string, librbd::mirror_image_global_status_t> global_statuses;

    // stock librbd crashes on a null IoCtx/Rados first word (cxx-abi.md
    // section 12); skipped in the stock oracle.
    if (!stock_oracle()) {
      EXPECT("offline-mode-get", rbd.mirror_mode_get(*null_io, &mode) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-mode-set",
             rbd.mirror_mode_set(*null_io, RBD_MIRROR_MODE_POOL) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-peer-add",
             rbd.mirror_peer_add(*null_io, &out, "cluster", "client") == -EINVAL, -EINVAL, "null");
      EXPECT("offline-uuid-get", rbd.mirror_uuid_get(*null_io, &out) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-peer-list", rbd.mirror_peer_list(*null_io, &peers) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-peer-remove", rbd.mirror_peer_remove(*null_io, "id") == -EINVAL, -EINVAL, "null");
      EXPECT("offline-peer-site-add",
             rbd.mirror_peer_site_add(*null_io, &out, RBD_MIRROR_PEER_DIRECTION_RX, "site", "client") ==
                 -EINVAL,
             -EINVAL, "null");
      EXPECT("offline-site-name-get",
             rbd.mirror_site_name_get(*null_rados, &out) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-site-name-set",
             rbd.mirror_site_name_set(*null_rados, "name") == -EINVAL, -EINVAL, "null");
      EXPECT("offline-peer-site-list",
             rbd.mirror_peer_site_list(*null_io, &sites) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-image-info-list",
             rbd.mirror_image_info_list(*null_io, nullptr, std::string(""), 0, &entries) == -EINVAL,
             -EINVAL, "null");
      EXPECT("offline-peer-set-client",
             rbd.mirror_peer_set_client(*null_io, "id", "client") == -EINVAL, -EINVAL, "null");
      EXPECT("offline-peer-set-cluster",
             rbd.mirror_peer_set_cluster(*null_io, "id", "cluster") == -EINVAL, -EINVAL, "null");
      EXPECT("offline-peer-site-remove",
             rbd.mirror_peer_site_remove(*null_io, "uuid") == -EINVAL, -EINVAL, "null");
      EXPECT("offline-image-status-list",
             rbd.mirror_image_status_list(*null_io, std::string(""), 0, &statuses) == -EINVAL, -EINVAL,
             "null");
      EXPECT("offline-peer-site-set-name",
             rbd.mirror_peer_site_set_name(*null_io, "id", "site") == -EINVAL, -EINVAL, "null");
      EXPECT("offline-peer-get-attrs",
             rbd.mirror_peer_get_attributes(*null_io, "id", &attrs) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-peer-set-attrs",
             rbd.mirror_peer_set_attributes(*null_io, "id", attrs) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-status-summary",
             rbd.mirror_image_status_summary(*null_io, &summary) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-remote-ns-get",
             rbd.mirror_remote_namespace_get(*null_io, &out) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-remote-ns-set",
             rbd.mirror_remote_namespace_set(*null_io, "ns") == -EINVAL, -EINVAL, "null");
      EXPECT("offline-bootstrap-create",
             rbd.mirror_peer_bootstrap_create(*null_io, &out) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-bootstrap-import",
             rbd.mirror_peer_bootstrap_import(*null_io, RBD_MIRROR_PEER_DIRECTION_RX, "token") ==
                 -EINVAL,
             -EINVAL, "null");
      EXPECT("offline-instance-id-list",
             rbd.mirror_image_instance_id_list(*null_io, std::string(""), 0, &ids) == -EINVAL, -EINVAL,
             "null");
      EXPECT("offline-peer-site-set-direction",
             rbd.mirror_peer_site_set_direction(*null_io, "uuid", RBD_MIRROR_PEER_DIRECTION_RX) ==
                 -EINVAL,
             -EINVAL, "null");
      EXPECT("offline-global-status-list",
             rbd.mirror_image_global_status_list(*null_io, std::string(""), 0, &global_statuses) ==
                 -EINVAL,
             -EINVAL, "null");
      EXPECT("offline-peer-site-get-attrs",
             rbd.mirror_peer_site_get_attributes(*null_io, "uuid", &attrs) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-peer-site-set-attrs",
             rbd.mirror_peer_site_set_attributes(*null_io, "uuid", attrs) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-peer-site-set-client",
             rbd.mirror_peer_site_set_client_name(*null_io, "uuid", "client") == -EINVAL, -EINVAL,
             "null");
      // The outs stayed untouched.
      EXPECT("offline-outs-untouched", out == "sentinel" && peers.size() == 1 &&
                                           sites.size() == 1 && attrs.size() == 1 &&
                                           summary.size() == 1 && ids.empty() &&
                                           entries.empty() && statuses.empty() &&
                                           global_statuses.empty(),
             0, "true");
    }
  }

  // Null out-pointers are refused before the core (needs a live IoCtx).
  {
    librados::IoCtx *null_io = nullptr;  // null IoCtx& (spec section 12)
    librbd::RBD rbd;
    if (!stock_oracle()) {
      EXPECT("null-mode-get", rbd.mirror_mode_get(*null_io, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-uuid-get", rbd.mirror_uuid_get(*null_io, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-peer-list", rbd.mirror_peer_list(*null_io, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-peer-site-list", rbd.mirror_peer_site_list(*null_io, nullptr) == -EINVAL, -EINVAL,
             "null");
      EXPECT("null-status-summary", rbd.mirror_image_status_summary(*null_io, nullptr) == -EINVAL,
             -EINVAL, "null");
    }
  }

#ifdef HAS_RADOS
  if (getenv("CEPH_CONF") != nullptr) {
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s13mirror-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 || rados_conf_read_file(cluster, nullptr) != 0 ||
        rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s13-mirror"));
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
      librados::Rados rados_pp;
      librados::Rados::from_rados_t(cluster, rados_pp);
      librbd::RBD rbd;

      // ---- pool mirror mode round-trip. ------------------------------------
      rbd_mirror_mode_t mode = RBD_MIRROR_MODE_DISABLED;
      EXPECT("mode-get-default", rbd.mirror_mode_get(io_ctx, &mode) == 0, 0, jnum(mode));
      EXPECT("mode-set-pool", rbd.mirror_mode_set(io_ctx, RBD_MIRROR_MODE_POOL) == 0, 0, "null");
      mode = RBD_MIRROR_MODE_DISABLED;
      EXPECT("mode-get-pool", rbd.mirror_mode_get(io_ctx, &mode) == 0 &&
                                 mode == RBD_MIRROR_MODE_POOL,
             0, jnum(mode));

      // ---- mirror uuid (set after enabling pool mode). ----------------------
      std::string uuid = "sentinel";
      EXPECT("uuid-get", rbd.mirror_uuid_get(io_ctx, &uuid) == 0 && !uuid.empty(), 0,
             jstr(uuid));

      // ---- remote namespace (defaults to the selected namespace). -----------
      std::string ns = "sentinel";
      EXPECT("remote-ns-get", rbd.mirror_remote_namespace_get(io_ctx, &ns) == 0 && ns.empty(), 0,
             jstr(ns));

      // ---- site name (defaults to the cluster fsid). ------------------------
      std::string site_name = "sentinel";
      EXPECT("site-name-get", rbd.mirror_site_name_get(rados_pp, &site_name) == 0 &&
                                  !site_name.empty(),
             0, jstr(site_name));

      // ---- peer add / list / remove. ----------------------------------------
      std::string peer_uuid = "sentinel";
      EXPECT("peer-add", rbd.mirror_peer_add(io_ctx, &peer_uuid, "site-1", "client.admin") == 0 &&
                             peer_uuid.size() == 36,
             0, jstr(peer_uuid));

      // V rep-ok: the prefilled vector is replaced (cleared) on success.
      std::vector<librbd::mirror_peer_t> peers;
      librbd::mirror_peer_t sentinel_peer;
      sentinel_peer.uuid = "sentinel";
      peers.push_back(sentinel_peer);
      int rc = rbd.mirror_peer_list(io_ctx, &peers);
      bool peer_ok =
          peers.size() == 1 && peers.front().uuid == peer_uuid && peers.front().cluster_name == "site-1";
      EXPECT("peer-list", rc == 0 && peer_ok, rc, jnum(peers.size()));

      // V rep-ok: the prefilled vector is replaced (cleared) on success.
      std::vector<librbd::mirror_peer_site_t> sites;
      librbd::mirror_peer_site_t sentinel_site;
      sentinel_site.uuid = "sentinel";
      sites.push_back(sentinel_site);
      rc = rbd.mirror_peer_site_list(io_ctx, &sites);
      bool site_ok =
          sites.size() == 1 && sites.front().uuid == peer_uuid && sites.front().site_name == "site-1";
      EXPECT("peer-site-list", rc == 0 && site_ok, rc, jnum(sites.size()));

      // M rep: cleared first, and a peer with no connectivity attributes is
      // -ENOENT (the prefilled sentinel is cleared on the error return).
      std::map<std::string, std::string> attrs;
      attrs["sentinel"] = "sentinel";
      rc = rbd.mirror_peer_get_attributes(io_ctx, peer_uuid, &attrs);
      EXPECT("peer-get-attrs", rc == -ENOENT && attrs.empty(), rc, jnum(attrs.size()));

      EXPECT("peer-site-remove", rbd.mirror_peer_site_remove(io_ctx, peer_uuid) == 0, 0, "null");

      // The peer is gone: the lists are empty (and the sentinels replaced).
      peers.clear();
      peers.push_back(sentinel_peer);
      rc = rbd.mirror_peer_list(io_ctx, &peers);
      EXPECT("peer-list-empty", rc == 0 && peers.empty(), rc, jnum(peers.size()));

      // ---- bootstrap token. -------------------------------------------------
      std::string bootstrap = "sentinel";
      EXPECT("bootstrap-create",
             rbd.mirror_peer_bootstrap_create(io_ctx, &bootstrap) == 0 && !bootstrap.empty(), 0,
             jnum(bootstrap.size()));

      // ---- empty status summaries / lists (no mirrored images). -------------
      // M app: the prefilled sentinel stays (no clear).
      std::map<rbd_mirror_image_status_state_t, int> summary;
      summary[static_cast<rbd_mirror_image_status_state_t>(0)] = 1;
      rc = rbd.mirror_image_status_summary(io_ctx, &summary);
      EXPECT("status-summary",
             rc == 0 &&
                 summary.count(static_cast<rbd_mirror_image_status_state_t>(0)) == 1,
             rc, jnum(summary.size()));

      // M rep-ok: the prefilled map is cleared on success (empty -> empty).
      std::map<std::string, librbd::mirror_image_status_t> statuses;
      librbd::mirror_image_status_t sentinel_status;
      sentinel_status.name = "sentinel";
      statuses["sentinel"] = sentinel_status;
      rc = rbd.mirror_image_status_list(io_ctx, std::string(""), 0, &statuses);
      EXPECT("image-status-list", rc == 0 && statuses.empty(), rc, jnum(statuses.size()));

      // M app: the prefilled map is not cleared (empty -> sentinel stays).
      std::map<std::string, librbd::mirror_image_global_status_t> global_statuses;
      librbd::mirror_image_global_status_t sentinel_global;
      sentinel_global.name = "sentinel";
      global_statuses["sentinel"] = sentinel_global;
      rc = rbd.mirror_image_global_status_list(io_ctx, std::string(""), 0, &global_statuses);
      EXPECT("image-global-status-list",
             rc == 0 && global_statuses.count("sentinel") == 1, rc, jnum(global_statuses.size()));

      // M app: the prefilled map is not cleared (empty -> sentinel stays).
      std::map<std::string, std::string> ids;
      ids["sentinel"] = "sentinel";
      rc = rbd.mirror_image_instance_id_list(io_ctx, std::string(""), 0, &ids);
      EXPECT("image-instance-id-list", rc == 0 && ids.count("sentinel") == 1, rc, jnum(ids.size()));

      // M rep: the prefilled map is cleared on success (empty -> empty).
      std::map<std::string, std::pair<rbd_mirror_image_mode_t, librbd::mirror_image_info_t>>
          entries;
      entries["sentinel"] = std::make_pair(rbd_mirror_image_mode_t(0), librbd::mirror_image_info_t());
      rc = rbd.mirror_image_info_list(io_ctx, nullptr, std::string(""), 0, &entries);
      EXPECT("image-info-list", rc == 0 && entries.empty(), rc, jnum(entries.size()));

      // Null out-pointers are refused before the core (live IoCtx).
      if (!stock_oracle()) {
        EXPECT("live-null-mode-get", rbd.mirror_mode_get(io_ctx, nullptr) == -EINVAL, -EINVAL,
               "null");
        EXPECT("live-null-uuid-get", rbd.mirror_uuid_get(io_ctx, nullptr) == -EINVAL, -EINVAL,
               "null");
        EXPECT("live-null-peer-list", rbd.mirror_peer_list(io_ctx, nullptr) == -EINVAL, -EINVAL,
               "null");
        EXPECT("live-null-status-summary",
               rbd.mirror_image_status_summary(io_ctx, nullptr) == -EINVAL, -EINVAL, "null");
      }

      // ---- restore: disable pool mirroring. ---------------------------------
      EXPECT("mode-set-disabled", rbd.mirror_mode_set(io_ctx, RBD_MIRROR_MODE_DISABLED) == 0, 0,
             "null");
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

  report("done", 0, jstr("s13-mirror"));
  return 0;
}
#pragma GCC diagnostic pop
