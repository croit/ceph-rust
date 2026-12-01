// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S10 consumer: the librbd::Image metadata, children/descendants and image
// config family (spec section 13, S10): metadata_get/set/remove/list
// (binary-safe values), list_children (T app), list_children2 (V app),
// list_children3/list_descendants (V rep) and config_list (V app).
// Offline: argument checks on a closed image (ctx null) — every method is
// -EINVAL, every output stays untouched. With librados and CEPH_CONF: metadata
// round-trip incl. embedded NUL key and value bytes, the metadata map (append),
// the config list (append) and the children queries of a protected clone.
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <rados/librados.hpp>
#include <rbd/librbd.hpp>

#include "cxx-test.h"

namespace {

// list_children and list_children2 are deprecated in the pinned header
// (list_children3 is their successor); this step still covers both.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
inline int list_children(librbd::Image &image,
                         std::set<std::pair<std::string, std::string>> *children) {
  return image.list_children(children);
}
inline int list_children2(librbd::Image &image, std::vector<librbd::child_info_t> *children) {
  return image.list_children2(children);
}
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

    std::string key = "sentinel";
    std::string value = "sentinel";
    std::vector<librbd::config_option_t> options;
    librbd::config_option_t sentinel_option;
    sentinel_option.name = "sentinel";
    sentinel_option.value = "sentinel";
    sentinel_option.source = RBD_CONFIG_SOURCE_CONFIG;
    options.push_back(sentinel_option);
    std::set<std::pair<std::string, std::string>> children;
    children.insert(std::make_pair(std::string("sentinel"), std::string("sentinel")));
    std::vector<librbd::child_info_t> child_infos;
    librbd::child_info_t sentinel_child;
    sentinel_child.pool_name = "sentinel";
    sentinel_child.image_name = "sentinel";
    sentinel_child.image_id = "sentinel";
    sentinel_child.trash = false;
    child_infos.push_back(sentinel_child);
    std::vector<librbd::linked_image_spec_t> linked;
    librbd::linked_image_spec_t sentinel_link;
    sentinel_link.pool_id = 99;
    sentinel_link.pool_name = "sentinel";
    sentinel_link.pool_namespace = "sentinel";
    sentinel_link.image_id = "sentinel";
    sentinel_link.image_name = "sentinel";
    sentinel_link.trash = true;
    linked.push_back(sentinel_link);

    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("closed-metadata-get",
             g->image.metadata_get(key, &value) == -EINVAL && value == "sentinel", -EINVAL,
             "null");
      EXPECT("closed-metadata-set", g->image.metadata_set(key, value) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-metadata-remove", g->image.metadata_remove(key) == -EINVAL, -EINVAL, "null");
      // The map needs the librados buffer implementation at link time, so this
      // check runs only with librados present (as in s6-io.cc).
#ifdef HAS_RADOS
      std::map<std::string, ceph::bufferlist> pairs;
      pairs["sentinel"] = ceph::bufferlist();
      EXPECT("closed-metadata-list",
             g->image.metadata_list(key, 0, &pairs) == -EINVAL && pairs.size() == 1 &&
                 pairs.count("sentinel") == 1,
             -EINVAL, "null");
#endif
      EXPECT("closed-list-children",
             list_children(g->image, &children) == -EINVAL && children.size() == 1 &&
                 children.count(std::make_pair(std::string("sentinel"),
                                               std::string("sentinel"))) == 1,
             -EINVAL, "null");
      EXPECT("closed-list-children2",
             list_children2(g->image, &child_infos) == -EINVAL && child_infos.size() == 1 &&
                 child_infos.front().pool_name == "sentinel",
             -EINVAL, "null");
      EXPECT("closed-list-children3",
             g->image.list_children3(&linked) == -EINVAL && linked.size() == 1 &&
                 linked.front().pool_name == "sentinel",
             -EINVAL, "null");
      EXPECT("closed-list-descendants",
             g->image.list_descendants(&linked) == -EINVAL && linked.size() == 1 &&
                 linked.front().pool_name == "sentinel",
             -EINVAL, "null");
      EXPECT("closed-config-list",
             g->image.config_list(&options) == -EINVAL && options.size() == 1 &&
                 options.front().name == "sentinel",
             -EINVAL, "null");
    }

    bool intact = true;
    for (unsigned char b : g->guard) {
      intact = intact && b == 0x5a;
    }
    EXPECT("s10-meta-this-untouched", intact, 0, intact ? "true" : "false");

    delete g;
  }

  // Null out-pointers are refused before the core.
  {
    librbd::Image image;
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("null-metadata-get", image.metadata_get(std::string("k"), nullptr) == -EINVAL,
             -EINVAL, "null");
      EXPECT("null-metadata-list",
             image.metadata_list(std::string(""), 0, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-list-children", list_children(image, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-list-children2", list_children2(image, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-list-children3", image.list_children3(nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-list-descendants", image.list_descendants(nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-config-list", image.config_list(nullptr) == -EINVAL, -EINVAL, "null");
    }
  }

#ifdef HAS_RADOS
  if (getenv("CEPH_CONF") != nullptr) {
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s10meta-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 || rados_conf_read_file(cluster, nullptr) != 0 ||
        rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s10-meta"));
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
      int rc = rbd_create2(io, "s10-parent", size, 61, &order);
      EXPECT("cluster-create", rc == 0 && order > 0, rc, jnum(order));

      // A protected snapshot and one clone: the children queries need it.
      {
        librbd::Image parent;
        rc = rbd.open(io_ctx, parent, "s10-parent", nullptr);
        EXPECT("cluster-open-parent", rc == 0, rc, "null");
        EXPECT("cluster-snap-create", parent.snap_create("s10snap") == 0, 0, "null");
        EXPECT("cluster-snap-protect", parent.snap_protect("s10snap") == 0, 0, "null");
        parent.close();
      }
      rc = rbd.clone(io_ctx, "s10-parent", "s10snap", io_ctx, "s10-child", 61, &order);
      EXPECT("cluster-clone", rc == 0, rc, "null");

      librbd::Image image;
      rc = rbd.open(io_ctx, image, "s10-parent", nullptr);
      EXPECT("cluster-open", rc == 0, rc, "null");

      // ---- metadata: plain and binary-safe values. ---------------------------
      EXPECT("metadata-set", image.metadata_set("k1", "v1") == 0, 0, "null");
      std::string got = "sentinel";
      EXPECT("metadata-get", image.metadata_get("k1", &got) == 0 && got == "v1", 0, jstr(got));
      const std::string binary("a\0b", 3);
      EXPECT("metadata-set-binary", image.metadata_set("k2", binary) == 0, 0, "null");
      got = "sentinel";
      EXPECT("metadata-get-binary", image.metadata_get("k2", &got) == 0 && got == binary, 0,
             jstr(got));
      // Keys are binary-safe like the values (spec section 11): the key bytes
      // reach the header object unchanged, so a 3-byte key with an interior NUL
      // is an ordinary key. Stock librbd behaves the same (measured 2026-11-09:
      // get of the missing key -ENOENT with the out untouched, set 0).
      const std::string binary_key("k\0x", 3);
      got = "sentinel";
      rc = image.metadata_get(binary_key, &got);
      EXPECT("metadata-get-missing-binary-key", rc == -ENOENT && got == "sentinel", rc, "null");
      EXPECT("metadata-set-binary-key", image.metadata_set(binary_key, "v") == 0, 0, "null");
      got = "sentinel";
      rc = image.metadata_get(binary_key, &got);
      EXPECT("metadata-get-binary-key", rc == 0 && got == "v", rc, jstr(got));

      // The map appends: the prefilled sentinel stays, both keys arrive with
      // their exact bytes.
      std::map<std::string, ceph::bufferlist> pairs;
      pairs["sentinel"] = ceph::bufferlist();
      rc = image.metadata_list("", 0, &pairs);
      bool values_ok = pairs.count("k1") == 1 && pairs.count("k2") == 1 &&
                       pairs.count(binary_key) == 1 && pairs["k1"].to_str() == "v1" &&
                       pairs["k2"].to_str() == binary && pairs[binary_key].to_str() == "v";
      EXPECT("metadata-list", rc == 0 && pairs.size() >= 4 && pairs.count("sentinel") == 1 &&
                                  values_ok,
             rc, jnum(pairs.size()));

      EXPECT("metadata-remove", image.metadata_remove("k1") == 0, 0, "null");
      got = "sentinel";
      rc = image.metadata_get("k1", &got);
      EXPECT("metadata-get-removed", rc == -ENOENT && got == "sentinel", rc, "null");
      EXPECT("metadata-remove-binary-key", image.metadata_remove(binary_key) == 0, 0, "null");
      got = "sentinel";
      rc = image.metadata_get(binary_key, &got);
      EXPECT("metadata-get-removed-binary-key", rc == -ENOENT && got == "sentinel", rc, "null");

      // ---- image config: appended to the prefilled vector. ---------------------
      std::vector<librbd::config_option_t> options;
      librbd::config_option_t sentinel_option;
      sentinel_option.name = "sentinel";
      sentinel_option.value = "sentinel";
      sentinel_option.source = RBD_CONFIG_SOURCE_CONFIG;
      options.push_back(sentinel_option);
      rc = image.config_list(&options);
      bool names_ok = options.size() > 1 && options.front().name == "sentinel";
      for (size_t index = 1; index < options.size(); ++index) {
        names_ok = names_ok && options[index].name.rfind("rbd_", 0) == 0;
      }
      EXPECT("config-list", rc == 0 && names_ok, rc, jnum(options.size()));

      // ---- children: one protected clone. --------------------------------------
      std::set<std::pair<std::string, std::string>> children;
      children.insert(std::make_pair(std::string("sentinel"), std::string("sentinel")));
      rc = list_children(image, &children);
      EXPECT("list-children", rc == 0 && children.size() == 2 &&
                                  children.count(std::make_pair(std::string(pool),
                                                                std::string("s10-child"))) == 1,
             rc, jnum(children.size()));

      std::vector<librbd::child_info_t> child_infos;
      librbd::child_info_t sentinel_child;
      sentinel_child.pool_name = "sentinel";
      sentinel_child.image_name = "sentinel";
      sentinel_child.image_id = "sentinel";
      sentinel_child.trash = false;
      child_infos.push_back(sentinel_child);
      rc = list_children2(image, &child_infos);
      EXPECT("list-children2", rc == 0 && child_infos.size() == 2 &&
                                   child_infos.front().pool_name == "sentinel" &&
                                   child_infos.back().image_name == "s10-child" &&
                                   !child_infos.back().trash,
             rc, jnum(child_infos.size()));

      // rep: the prefilled vector is cleared before the fill.
      std::vector<librbd::linked_image_spec_t> linked;
      librbd::linked_image_spec_t sentinel_link;
      sentinel_link.pool_id = 99;
      sentinel_link.pool_name = "sentinel";
      sentinel_link.pool_namespace = "sentinel";
      sentinel_link.image_id = "sentinel";
      sentinel_link.image_name = "sentinel";
      sentinel_link.trash = true;
      linked.push_back(sentinel_link);
      rc = image.list_children3(&linked);
      EXPECT("list-children3", rc == 0 && linked.size() == 1 &&
                                   linked.front().image_name == "s10-child" &&
                                   linked.front().pool_name == pool && !linked.front().trash &&
                                   !linked.front().image_id.empty(),
             rc, jnum(linked.size()));

      linked.clear();
      linked.push_back(sentinel_link);
      rc = image.list_descendants(&linked);
      EXPECT("list-descendants", rc == 0 && linked.size() == 1 &&
                                     linked.front().image_name == "s10-child" &&
                                     !linked.front().trash,
             rc, jnum(linked.size()));

      image.close();
      // The parent keeps a protected snapshot: remove the child, unprotect and
      // remove the snapshot, then the parent.
      EXPECT("cluster-remove-child", rbd.remove(io_ctx, "s10-child") == 0, 0, "null");
      {
        librbd::Image parent;
        rc = rbd.open(io_ctx, parent, "s10-parent", nullptr);
        EXPECT("cluster-reopen-parent", rc == 0, rc, "null");
        EXPECT("cluster-snap-unprotect", parent.snap_unprotect("s10snap") == 0, 0, "null");
        EXPECT("cluster-snap-remove", parent.snap_remove("s10snap") == 0, 0, "null");
        parent.close();
      }
      EXPECT("cluster-remove-parent", rbd.remove(io_ctx, "s10-parent") == 0, 0, "null");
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

  report("done", 0, jstr("s10-meta"));
  return 0;
}
