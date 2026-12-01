// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S11 consumer: the librbd::RBD pool and namespace family (spec section
// 13, S11): trash (list/get/move/restore/remove/purge and the two progress
// forms), the pool config list, namespace create/exists/remove/list, pool_init,
// pool_stats_get and pool metadata get/set/remove/list.
// Offline: a null IoCtx first word is -EINVAL for every method (spec section
// 12), every output stays untouched, and the migration_status C++ sizeof check
// answers -ERANGE before anything else (Z).
// With librados and CEPH_CONF: pool_init, pool stats, pool metadata (map rep,
// binary-safe keys and values), the pool config list (V app), the namespace
// family (V R0 app), the trash
// lifecycle (V R0 app, X set, progress) and the migration prepare/status path
// plus the not-found errors of execute/abort/commit and their progress forms.
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include <rados/librados.hpp>
#include <rbd/librbd.hpp>

#include "cxx-test.h"

namespace {

// Records every update_progress call.
struct PoolProgress : librbd::ProgressContext {
  int calls = 0;
  int update_progress(uint64_t, uint64_t) override {
    ++calls;
    return 0;
  }
};

constexpr const char *POOL_KEY = "s11key";
// An out-of-range state that no real migration reports (the untouched marker).
const rbd_image_migration_state_t SENTINEL_STATE = static_cast<rbd_image_migration_state_t>(9);

// The sentinel values that prove an output was not touched.
librbd::trash_image_info_t sentinel_trash() {
  librbd::trash_image_info_t entry;
  entry.id = "sentinel";
  entry.name = "sentinel";
  entry.source = RBD_TRASH_IMAGE_SOURCE_MIRRORING;
  entry.deletion_time = 0xA5;
  entry.deferment_end_time = 0xA5;
  return entry;
}

librbd::config_option_t sentinel_option() {
  librbd::config_option_t option;
  option.name = "sentinel";
  option.value = "sentinel";
  option.source = RBD_CONFIG_SOURCE_CONFIG;
  return option;
}

librbd::image_migration_status_t sentinel_status() {
  librbd::image_migration_status_t status;
  status.source_pool_id = 0xA5;
  status.source_pool_namespace = "sentinel";
  status.source_image_name = "sentinel";
  status.source_image_id = "sentinel";
  status.dest_pool_id = 0xA5;
  status.dest_pool_namespace = "sentinel";
  status.dest_image_name = "sentinel";
  status.dest_image_id = "sentinel";
  status.state = SENTINEL_STATE;
  status.state_description = "sentinel";
  return status;
}

bool untouched(const librbd::image_migration_status_t &status) {
  return status.source_pool_id == 0xA5 && status.source_pool_namespace == "sentinel" &&
         status.source_image_name == "sentinel" && status.source_image_id == "sentinel" &&
         status.dest_pool_id == 0xA5 && status.dest_pool_namespace == "sentinel" &&
         status.dest_image_name == "sentinel" && status.dest_image_id == "sentinel" &&
         status.state == SENTINEL_STATE && status.state_description == "sentinel";
}

bool untouched(const librbd::trash_image_info_t &entry) {
  return entry.id == "sentinel" && entry.name == "sentinel" &&
         entry.source == RBD_TRASH_IMAGE_SOURCE_MIRRORING && entry.deletion_time == 0xA5 &&
         entry.deferment_end_time == 0xA5;
}

}  // namespace

int main() {
  // ---- Offline: argument checks on a null IoCtx (first word null). --------
  {
    struct Guarded {
      librbd::RBD rbd;
      unsigned char guard[55];
    };
    Guarded *g = new Guarded;
    memset(g->guard, 0x5a, sizeof g->guard);

    // A null IoCtx reference: the first word of a librados::IoCtx is its
    // implementation pointer, so this is the section 12 null-handle case.
    librados::IoCtx *null_io = nullptr;
    PoolProgress prog;
    librbd::PoolStats stats;
    librbd::ImageOptions mig_opts;

    std::vector<librbd::trash_image_info_t> entries;
    entries.push_back(sentinel_trash());
    librbd::trash_image_info_t info = sentinel_trash();
    std::vector<std::string> names;
    names.push_back("sentinel");
    std::vector<librbd::config_option_t> options;
    options.push_back(sentinel_option());
    std::string key = "sentinel";
    std::string value = "sentinel";
    bool exists = true;
    librbd::image_migration_status_t status = sentinel_status();

    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("trash-list-null-io",
             g->rbd.trash_list(*null_io, entries) == -EINVAL && entries.size() == 1 &&
                 untouched(entries.front()),
             -EINVAL, "null");
      EXPECT("trash-get-null-io",
             g->rbd.trash_get(*null_io, "id", &info) == -EINVAL && untouched(info), -EINVAL,
             "null");
      EXPECT("trash-move-null-io", g->rbd.trash_move(*null_io, "img", 0) == -EINVAL, -EINVAL,
             "null");
      EXPECT("trash-purge-null-io", g->rbd.trash_purge(*null_io, 0, -1.0f) == -EINVAL, -EINVAL,
             "null");
      EXPECT("trash-purge-progress-null-io",
             g->rbd.trash_purge_with_progress(*null_io, 0, -1.0f, prog) == -EINVAL, -EINVAL,
             "null");
      EXPECT("trash-remove-null-io", g->rbd.trash_remove(*null_io, "id", false) == -EINVAL,
             -EINVAL, "null");
      EXPECT("trash-remove-progress-null-io",
             g->rbd.trash_remove_with_progress(*null_io, "id", false, prog) == -EINVAL, -EINVAL,
             "null");
      EXPECT("trash-restore-null-io", g->rbd.trash_restore(*null_io, "id", "name") == -EINVAL,
             -EINVAL, "null");
      EXPECT("namespace-list-null-io",
             g->rbd.namespace_list(*null_io, &names) == -EINVAL && names.size() == 1 &&
                 names.front() == "sentinel",
             -EINVAL, "null");
      EXPECT("namespace-create-null-io", g->rbd.namespace_create(*null_io, "ns") == -EINVAL,
             -EINVAL, "null");
      EXPECT("namespace-remove-null-io", g->rbd.namespace_remove(*null_io, "ns") == -EINVAL,
             -EINVAL, "null");
      EXPECT("namespace-exists-null-io",
             g->rbd.namespace_exists(*null_io, "ns", &exists) == -EINVAL && exists, -EINVAL,
             "null");
      EXPECT("pool-init-null-io", g->rbd.pool_init(*null_io, true) == -EINVAL, -EINVAL, "null");
      EXPECT("pool-stats-get-null-io", g->rbd.pool_stats_get(*null_io, &stats) == -EINVAL, -EINVAL,
             "null");
      EXPECT("pool-config-list-null-io",
             g->rbd.config_list(*null_io, &options) == -EINVAL && options.size() == 1 &&
                 options.front().name == "sentinel",
             -EINVAL, "null");
      EXPECT("pool-metadata-get-null-io",
             g->rbd.pool_metadata_get(*null_io, key, &value) == -EINVAL && value == "sentinel",
             -EINVAL, "null");
      EXPECT("pool-metadata-set-null-io",
             g->rbd.pool_metadata_set(*null_io, key, value) == -EINVAL, -EINVAL, "null");
      EXPECT("pool-metadata-remove-null-io", g->rbd.pool_metadata_remove(*null_io, key) == -EINVAL,
             -EINVAL, "null");
      // The map needs the librados buffer implementation at link time, so this
      // check runs only with librados present (as in s6-io.cc).
#ifdef HAS_RADOS
      std::map<std::string, ceph::bufferlist> pairs;
      pairs["sentinel"] = ceph::bufferlist();
      EXPECT("pool-metadata-list-null-io",
             g->rbd.pool_metadata_list(*null_io, key, 0, &pairs) == -EINVAL && pairs.size() == 1 &&
                 pairs.count("sentinel") == 1,
             -EINVAL, "null");
#endif
      EXPECT("migration-prepare-null-io",
             g->rbd.migration_prepare(*null_io, "src", *null_io, "dst", mig_opts) == -EINVAL,
             -EINVAL, "null");
      EXPECT("migration-execute-null-io", g->rbd.migration_execute(*null_io, "img") == -EINVAL,
             -EINVAL, "null");
      EXPECT("migration-abort-null-io", g->rbd.migration_abort(*null_io, "img") == -EINVAL,
             -EINVAL, "null");
      EXPECT("migration-commit-null-io", g->rbd.migration_commit(*null_io, "img") == -EINVAL,
             -EINVAL, "null");
      EXPECT("migration-execute-progress-null-io",
             g->rbd.migration_execute_with_progress(*null_io, "img", prog) == -EINVAL, -EINVAL,
             "null");
      EXPECT("migration-abort-progress-null-io",
             g->rbd.migration_abort_with_progress(*null_io, "img", prog) == -EINVAL, -EINVAL,
             "null");
      EXPECT("migration-commit-progress-null-io",
             g->rbd.migration_commit_with_progress(*null_io, "img", prog) == -EINVAL, -EINVAL,
             "null");
      EXPECT("migration-status-null-io",
             g->rbd.migration_status(*null_io, "img", &status, sizeof status) == -EINVAL &&
                 untouched(status),
             -EINVAL, "null");
      EXPECT("migration-prepare-import-null-io",
             g->rbd.migration_prepare_import("rbd:pool/img@snap", *null_io, "dst", mig_opts) ==
                 -EINVAL,
             -EINVAL, "null");
      // Z: the C++ sizeof check answers -ERANGE before the core. Stock also
      // dereferences the null IoCtx first (section 12), so this is guarded too;
      // the live part checks the same rule against stock.
      EXPECT("migration-status-range",
             g->rbd.migration_status(*null_io, "img", &status, sizeof status - 8) == -ERANGE &&
                 untouched(status),
             -ERANGE, "null");
      EXPECT("migration-status-range-large",
             g->rbd.migration_status(*null_io, "img", &status, sizeof status + 8) == -ERANGE &&
                 untouched(status),
             -ERANGE, "null");
    }

    bool intact = true;
    for (unsigned char b : g->guard) {
      intact = intact && b == 0x5a;
    }
    EXPECT("s11-pool-this-untouched", intact, 0, intact ? "true" : "false");

    delete g;
  }

  // Null out-pointers are refused before the core.
  {
    librbd::RBD rbd;
    librados::IoCtx *null_io = nullptr;
    librbd::image_migration_status_t status = sentinel_status();
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("null-trash-get", rbd.trash_get(*null_io, "id", nullptr) == -EINVAL, -EINVAL,
             "null");
      EXPECT("null-pool-config-list", rbd.config_list(*null_io, nullptr) == -EINVAL, -EINVAL,
             "null");
      EXPECT("null-pool-stats-get", rbd.pool_stats_get(*null_io, nullptr) == -EINVAL, -EINVAL,
             "null");
      EXPECT("null-pool-metadata-get",
             rbd.pool_metadata_get(*null_io, std::string("k"), nullptr) == -EINVAL, -EINVAL,
             "null");
      EXPECT("null-namespace-exists", rbd.namespace_exists(*null_io, "ns", nullptr) == -EINVAL,
             -EINVAL, "null");
      EXPECT("null-migration-status",
             rbd.migration_status(*null_io, "img", nullptr, sizeof status) == -EINVAL, -EINVAL,
             "null");
    }
  }

#ifdef HAS_RADOS
  if (getenv("CEPH_CONF") != nullptr) {
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s11pool-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 || rados_conf_read_file(cluster, nullptr) != 0 ||
        rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s11-pool"));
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
      int rc = 0;

      // Null out-pointers are refused before the core (spec section 12).
      // stock librbd crashes here; skipped in the stock oracle
      if (!stock_oracle()) {
        EXPECT("live-null-trash-get", rbd.trash_get(io_ctx, "id", nullptr) == -EINVAL, -EINVAL,
               "null");
        EXPECT("live-null-migration-status",
               rbd.migration_status(io_ctx, "img", nullptr,
                                    sizeof(librbd::image_migration_status_t)) == -EINVAL,
               -EINVAL, "null");
      }

      // Z: the C++ sizeof check answers -ERANGE before the core, with a live
      // ioctx (stock returns the same).
      {
        librbd::image_migration_status_t ranged = sentinel_status();
        rc = rbd.migration_status(io_ctx, "img", &ranged, sizeof ranged - 8);
        EXPECT("migration-status-range-live", rc == -ERANGE && untouched(ranged), rc, "null");
        ranged = sentinel_status();
        rc = rbd.migration_status(io_ctx, "img", &ranged, sizeof ranged + 8);
        EXPECT("migration-status-range-live-large", rc == -ERANGE && untouched(ranged), rc,
               "null");
      }

      // ---- pool_init and pool stats. ---------------------------------------
      rc = rbd.pool_init(io_ctx, false);
      EXPECT("cluster-pool-init", rc == 0, rc, "null");
      librbd::PoolStats stats;
      uint64_t images = 0xA5;
      EXPECT("pool-stats-add", stats.add(RBD_POOL_STAT_OPTION_IMAGES, &images) == 0, 0, "null");
      rc = rbd.pool_stats_get(io_ctx, &stats);
      EXPECT("pool-stats-get", rc == 0 && images == 0, rc, jnum(images));

      // ---- pool metadata: get/set/remove and the map (rep). ------------------
      rc = rbd.pool_metadata_set(io_ctx, POOL_KEY, "v1");
      EXPECT("pool-metadata-set", rc == 0, rc, "null");
      std::string got = "sentinel";
      rc = rbd.pool_metadata_get(io_ctx, POOL_KEY, &got);
      EXPECT("pool-metadata-get", rc == 0 && got == "v1", rc, jstr(got));
      std::map<std::string, ceph::bufferlist> pairs;
      pairs["sentinel"] = ceph::bufferlist();
      rc = rbd.pool_metadata_list(io_ctx, "", 0, &pairs);
      EXPECT("pool-metadata-list",
             rc == 0 && pairs.count("sentinel") == 0 && pairs.count(POOL_KEY) == 1 &&
                 pairs[POOL_KEY].to_str() == "v1",
             rc, jnum(pairs.size()));
      got = "sentinel";
      rc = rbd.pool_metadata_get(io_ctx, "s11-no-such-key", &got);
      EXPECT("pool-metadata-get-missing", rc == -ENOENT && got == "sentinel", rc, "null");
      rc = rbd.pool_metadata_remove(io_ctx, POOL_KEY);
      EXPECT("pool-metadata-remove", rc == 0, rc, "null");

      // Keys and values are binary-safe in C++ (spec section 11): stock hands
      // the std::string to the pool metadata object class unchanged, so this
      // part runs against both libraries.
      const std::string bin_key("pk\0x", 4);
      const std::string bin_value("v\0w", 3);
      rc = rbd.pool_metadata_set(io_ctx, bin_key, bin_value);
      EXPECT("pool-metadata-set-binary", rc == 0, rc, "null");
      std::string bin_got = "sentinel";
      rc = rbd.pool_metadata_get(io_ctx, bin_key, &bin_got);
      EXPECT("pool-metadata-get-binary", rc == 0 && bin_got == bin_value, rc, jstr(bin_got));
      std::map<std::string, ceph::bufferlist> bin_pairs;
      rc = rbd.pool_metadata_list(io_ctx, "", 0, &bin_pairs);
      EXPECT("pool-metadata-list-binary",
             rc == 0 && bin_pairs.count(bin_key) == 1 &&
                 bin_pairs[bin_key].to_str() == bin_value,
             rc, jnum(bin_pairs.size()));
      rc = rbd.pool_metadata_remove(io_ctx, bin_key);
      EXPECT("pool-metadata-remove-binary", rc == 0, rc, "null");
      const std::string missing_bin_key("pk\0y", 4);
      bin_got = "sentinel";
      rc = rbd.pool_metadata_get(io_ctx, missing_bin_key, &bin_got);
      EXPECT("pool-metadata-get-binary-missing", rc == -ENOENT && bin_got == "sentinel", rc,
             "null");

      // ---- pool config list (V app): a fresh pool has no overrides. ----------
      std::vector<librbd::config_option_t> options;
      options.push_back(sentinel_option());
      rc = rbd.config_list(io_ctx, &options);
      EXPECT("pool-config-list",
             rc == 0 && options.size() >= 1 && options.front().name == "sentinel", rc,
             jnum(options.size()));

      // ---- namespaces (V R0 app). -------------------------------------------
      bool exists = true;
      rc = rbd.namespace_create(io_ctx, "s11ns");
      EXPECT("namespace-create", rc == 0, rc, "null");
      rc = rbd.namespace_exists(io_ctx, "s11ns", &exists);
      EXPECT("namespace-exists", rc == 0 && exists, rc, exists ? "true" : "false");
      std::vector<std::string> ns_names;
      ns_names.push_back("sentinel");
      rc = rbd.namespace_list(io_ctx, &ns_names);
      EXPECT("namespace-list",
             rc == 0 && ns_names.size() == 2 && ns_names.front() == "sentinel" &&
                 ns_names.back() == "s11ns",
             rc, jnum(ns_names.size()));
      rc = rbd.namespace_remove(io_ctx, "s11ns");
      EXPECT("namespace-remove", rc == 0, rc, "null");
      exists = true;
      rc = rbd.namespace_exists(io_ctx, "s11ns", &exists);
      EXPECT("namespace-gone", rc == 0 && !exists, rc, exists ? "true" : "false");

      // ---- trash: move, list (app), get (X), remove with progress. ----------
      int order = 0;
      rc = rbd.create2(io_ctx, "s11-trash-a", 1ULL << 20, 61, &order);
      EXPECT("trash-create", rc == 0, rc, "null");
      // One data object, so the removal has an object slot to report progress
      // for.
      {
        librbd::Image image;
        rc = rbd.open(io_ctx, image, "s11-trash-a", nullptr);
        EXPECT("trash-open", rc == 0, rc, "null");
        ceph::bufferlist data;
        data.append(std::string(4096, 'x'));
        // Image::write returns the number of bytes written (S6 row).
        rc = image.write(0, data.length(), data);
        EXPECT("trash-write", rc == static_cast<int>(data.length()), rc, "null");
        image.close();
      }
      rc = rbd.trash_move(io_ctx, "s11-trash-a", 0);
      EXPECT("trash-move", rc == 0, rc, "null");

      std::vector<librbd::trash_image_info_t> entries;
      entries.push_back(sentinel_trash());
      rc = rbd.trash_list(io_ctx, entries);
      bool found = false;
      std::string trash_id;
      for (size_t index = 1; index < entries.size(); ++index) {
        if (entries[index].name == "s11-trash-a") {
          found = true;
          trash_id = entries[index].id;
        }
      }
      EXPECT("trash-list",
             rc == 0 && entries.size() == 2 && entries.front().id == "sentinel" && found &&
                 !trash_id.empty(),
             rc, jnum(entries.size()));

      librbd::trash_image_info_t info = sentinel_trash();
      rc = rbd.trash_get(io_ctx, trash_id.c_str(), &info);
      EXPECT("trash-get",
             rc == 0 && info.id == trash_id && info.name == "s11-trash-a" &&
                 info.source == RBD_TRASH_IMAGE_SOURCE_USER && info.deletion_time > 0,
             rc, jstr(info.name));

      PoolProgress remove_prog;
      // force: a freshly trashed image still has a deferment time in the
      // future, so a non-forced removal is -EPERM in stock and in the core.
      rc = rbd.trash_remove_with_progress(io_ctx, trash_id.c_str(), true, remove_prog);
      EXPECT("trash-remove-progress", rc == 0 && remove_prog.calls >= 1, rc,
             jnum(remove_prog.calls));

      // ---- trash: restore under a new name, then purge (nothing eligible). ---
      rc = rbd.create(io_ctx, "s11-trash-b", 1ULL << 20, &order);
      EXPECT("trash-create-b", rc == 0, rc, "null");
      rc = rbd.trash_move(io_ctx, "s11-trash-b", 0);
      EXPECT("trash-move-b", rc == 0, rc, "null");
      std::vector<librbd::trash_image_info_t> entries_b;
      rc = rbd.trash_list(io_ctx, entries_b);
      std::string id_b;
      for (size_t index = 0; index < entries_b.size(); ++index) {
        if (entries_b[index].name == "s11-trash-b") {
          id_b = entries_b[index].id;
        }
      }
      EXPECT("trash-list-b", rc == 0 && !id_b.empty(), rc, jnum(entries_b.size()));
      rc = rbd.trash_restore(io_ctx, id_b.c_str(), "s11-trash-b2");
      EXPECT("trash-restore", rc == 0, rc, "null");
      {
        librbd::Image image;
        rc = rbd.open(io_ctx, image, "s11-trash-b2", nullptr);
        EXPECT("trash-restored-open", rc == 0, rc, "null");
        image.close();
      }
      rc = rbd.remove(io_ctx, "s11-trash-b2");
      EXPECT("trash-restored-remove", rc == 0, rc, "null");

      PoolProgress purge_prog;
      rc = rbd.trash_purge(io_ctx, 0, -1.0f);
      EXPECT("trash-purge", rc == 0, rc, "null");
      rc = rbd.trash_purge_with_progress(io_ctx, 0, -1.0f, purge_prog);
      EXPECT("trash-purge-progress", rc == 0 && purge_prog.calls == 0, rc,
             jnum(purge_prog.calls));

      // ---- migration: the not-found errors and the prepare/status path. -----
      librbd::image_migration_status_t status = sentinel_status();
      rc = rbd.migration_status(io_ctx, "s11-no-such-image", &status, sizeof status);
      EXPECT("migration-status-missing", rc == -ENOENT && untouched(status), rc, "null");
      PoolProgress mig_prog;
      rc = rbd.migration_execute(io_ctx, "s11-no-such-image");
      EXPECT("migration-execute-missing", rc == -ENOENT, rc, "null");
      rc = rbd.migration_abort(io_ctx, "s11-no-such-image");
      EXPECT("migration-abort-missing", rc == -ENOENT, rc, "null");
      rc = rbd.migration_commit(io_ctx, "s11-no-such-image");
      EXPECT("migration-commit-missing", rc == -ENOENT, rc, "null");
      rc = rbd.migration_execute_with_progress(io_ctx, "s11-no-such-image", mig_prog);
      EXPECT("migration-execute-progress-missing", rc == -ENOENT && mig_prog.calls == 0, rc,
             jnum(mig_prog.calls));
      rc = rbd.migration_abort_with_progress(io_ctx, "s11-no-such-image", mig_prog);
      EXPECT("migration-abort-progress-missing", rc == -ENOENT, rc, "null");
      rc = rbd.migration_commit_with_progress(io_ctx, "s11-no-such-image", mig_prog);
      EXPECT("migration-commit-progress-missing", rc == -ENOENT, rc, "null");

      rc = rbd.create(io_ctx, "s11-mig-src", 1ULL << 20, &order);
      EXPECT("migration-create-src", rc == 0, rc, "null");
      librbd::ImageOptions mig_opts;
      rc = rbd.migration_prepare(io_ctx, "s11-mig-src", io_ctx, "s11-mig-dst", mig_opts);
      EXPECT("migration-prepare", rc == 0, rc, "null");
      status = sentinel_status();
      rc = rbd.migration_status(io_ctx, "s11-mig-src", &status, sizeof status);
      EXPECT("migration-status-prepared",
             rc == 0 && status.state == RBD_IMAGE_MIGRATION_STATE_PREPARED &&
                 status.source_image_name == "s11-mig-src" &&
                 status.dest_image_name == "s11-mig-dst" && !status.source_image_id.empty() &&
                 !status.dest_image_id.empty() && status.source_pool_id > 0 &&
                 status.dest_pool_id == status.source_pool_id,
             rc, jnum(status.state));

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

  report("done", 0, jstr("s11-pool"));
  return 0;
}
