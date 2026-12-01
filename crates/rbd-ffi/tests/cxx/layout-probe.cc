// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Stock layout probe (spec S1, section 4): prints sizeof and the offsetof of
// every member of the librbd.hpp in/out structs, the class sizes and the
// container sizes as JSON lines {"t":NAME,"size":N,"off":{MEMBER:N,...}}.
// It holds no expectations: internal/rustyrbd/cxx-layout-probe.sh compares the
// output with the const asserts of crates/rbd-ffi/src/cxx/layout.rs.
#include <rbd/librbd.hpp>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <list>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace {

struct Member {
  const char* name;
  std::size_t offset;
};

void emit(const char* type, std::size_t size, std::initializer_list<Member> members) {
  std::printf("{\"t\":\"%s\",\"size\":%zu,\"off\":{", type, size);
  const char* sep = "";
  for (const Member& m : members) {
    std::printf("%s\"%s\":%zu", sep, m.name, m.offset);
    sep = ",";
  }
  std::printf("}}\n");
}

}  // namespace

#define F(type_, member_) Member{#member_, offsetof(type_, member_)}

int main() {
  using namespace librbd;
  emit("librbd::encryption_luks1_format_options_t", sizeof(encryption_luks1_format_options_t), {
      F(encryption_luks1_format_options_t, alg),
      F(encryption_luks1_format_options_t, passphrase)});
  emit("librbd::encryption_luks2_format_options_t", sizeof(encryption_luks2_format_options_t), {
      F(encryption_luks2_format_options_t, alg),
      F(encryption_luks2_format_options_t, passphrase)});
  emit("librbd::encryption_luks_format_options_t", sizeof(encryption_luks_format_options_t), {
      F(encryption_luks_format_options_t, passphrase)});
  emit("librbd::image_spec_t", sizeof(image_spec_t), {
      F(image_spec_t, id),
      F(image_spec_t, name)});
  emit("librbd::linked_image_spec_t", sizeof(linked_image_spec_t), {
      F(linked_image_spec_t, pool_id),
      F(linked_image_spec_t, pool_name),
      F(linked_image_spec_t, pool_namespace),
      F(linked_image_spec_t, image_id),
      F(linked_image_spec_t, image_name),
      F(linked_image_spec_t, trash)});
  emit("librbd::snap_spec_t", sizeof(snap_spec_t), {      F(snap_spec_t, id),
      F(snap_spec_t, namespace_type),
      F(snap_spec_t, name)});
  emit("librbd::snap_info_t", sizeof(snap_info_t), {
      F(snap_info_t, id),
      F(snap_info_t, size),
      F(snap_info_t, name)});
  emit("librbd::snap_group_namespace_t", sizeof(snap_group_namespace_t), {
      F(snap_group_namespace_t, group_pool),
      F(snap_group_namespace_t, group_name),
      F(snap_group_namespace_t, group_snap_name)});
  emit("librbd::snap_trash_namespace_t", sizeof(snap_trash_namespace_t), {
      F(snap_trash_namespace_t, original_namespace_type),
      F(snap_trash_namespace_t, original_name)});
  emit("librbd::snap_mirror_namespace_t", sizeof(snap_mirror_namespace_t), {
      F(snap_mirror_namespace_t, state),
      F(snap_mirror_namespace_t, mirror_peer_uuids),
      F(snap_mirror_namespace_t, complete),
      F(snap_mirror_namespace_t, primary_mirror_uuid),
      F(snap_mirror_namespace_t, primary_snap_id),
      F(snap_mirror_namespace_t, last_copied_object_number)});
  emit("librbd::locker_t", sizeof(locker_t), {
      F(locker_t, client),
      F(locker_t, cookie),
      F(locker_t, address)});
  emit("librbd::mirror_peer_t", sizeof(mirror_peer_t), {
      F(mirror_peer_t, uuid),
      F(mirror_peer_t, cluster_name),
      F(mirror_peer_t, client_name)});
  emit("librbd::mirror_peer_site_t", sizeof(mirror_peer_site_t), {
      F(mirror_peer_site_t, uuid),
      F(mirror_peer_site_t, direction),
      F(mirror_peer_site_t, site_name),
      F(mirror_peer_site_t, mirror_uuid),
      F(mirror_peer_site_t, client_name),
      F(mirror_peer_site_t, last_seen)});
  emit("librbd::mirror_image_info_t", sizeof(mirror_image_info_t), {
      F(mirror_image_info_t, global_id),
      F(mirror_image_info_t, state),
      F(mirror_image_info_t, primary)});
  emit("librbd::mirror_image_status_t", sizeof(mirror_image_status_t), {
      F(mirror_image_status_t, name),
      F(mirror_image_status_t, info),
      F(mirror_image_status_t, state),
      F(mirror_image_status_t, description),
      F(mirror_image_status_t, last_update),
      F(mirror_image_status_t, up)});
  emit("librbd::mirror_image_site_status_t", sizeof(mirror_image_site_status_t), {
      F(mirror_image_site_status_t, mirror_uuid),
      F(mirror_image_site_status_t, state),
      F(mirror_image_site_status_t, description),
      F(mirror_image_site_status_t, last_update),
      F(mirror_image_site_status_t, up)});
  emit("librbd::mirror_image_global_status_t", sizeof(mirror_image_global_status_t), {
      F(mirror_image_global_status_t, name),
      F(mirror_image_global_status_t, info),
      F(mirror_image_global_status_t, site_statuses)});
  emit("librbd::group_image_info_t", sizeof(group_image_info_t), {
      F(group_image_info_t, name),
      F(group_image_info_t, pool),
      F(group_image_info_t, state)});
  emit("librbd::group_info_t", sizeof(group_info_t), {
      F(group_info_t, name),
      F(group_info_t, pool)});
  emit("librbd::group_image_snap_info_t", sizeof(group_image_snap_info_t), {
      F(group_image_snap_info_t, image_name),
      F(group_image_snap_info_t, pool_id),
      F(group_image_snap_info_t, snap_id)});
  emit("librbd::group_snap_info_t", sizeof(group_snap_info_t), {
      F(group_snap_info_t, name),
      F(group_snap_info_t, state)});
  emit("librbd::group_snap_info2_t", sizeof(group_snap_info2_t), {
      F(group_snap_info2_t, id),
      F(group_snap_info2_t, name),
      F(group_snap_info2_t, image_snap_name),
      F(group_snap_info2_t, state),
      F(group_snap_info2_t, namespace_type),
      F(group_snap_info2_t, image_snaps)});
  emit("librbd::trash_image_info_t", sizeof(trash_image_info_t), {
      F(trash_image_info_t, id),
      F(trash_image_info_t, name),
      F(trash_image_info_t, source),
      F(trash_image_info_t, deletion_time),
      F(trash_image_info_t, deferment_end_time)});
  emit("librbd::child_info_t", sizeof(child_info_t), {
      F(child_info_t, pool_name),
      F(child_info_t, image_name),
      F(child_info_t, image_id),
      F(child_info_t, trash)});
  emit("librbd::image_watcher_t", sizeof(image_watcher_t), {
      F(image_watcher_t, addr),
      F(image_watcher_t, id),
      F(image_watcher_t, cookie)});
  emit("librbd::config_option_t", sizeof(config_option_t), {
      F(config_option_t, name),
      F(config_option_t, value),
      F(config_option_t, source)});
  emit("librbd::image_migration_status_t", sizeof(image_migration_status_t), {
      F(image_migration_status_t, source_pool_id),
      F(image_migration_status_t, source_pool_namespace),
      F(image_migration_status_t, source_image_name),
      F(image_migration_status_t, source_image_id),
      F(image_migration_status_t, dest_pool_id),
      F(image_migration_status_t, dest_pool_namespace),
      F(image_migration_status_t, dest_image_name),
      F(image_migration_status_t, dest_image_id),
      F(image_migration_status_t, state),
      F(image_migration_status_t, state_description)});

  emit("librbd::RBD", sizeof(RBD), {});
  emit("librbd::Image", sizeof(Image), {});
  emit("librbd::ImageOptions", sizeof(ImageOptions), {});
  emit("librbd::PoolStats", sizeof(PoolStats), {});
  emit("librbd::RBD::AioCompletion", sizeof(RBD::AioCompletion), {});
  emit("librbd::ProgressContext", sizeof(ProgressContext), {});
  emit("librbd::UpdateWatchCtx", sizeof(UpdateWatchCtx), {});
  emit("librbd::QuiesceWatchCtx", sizeof(QuiesceWatchCtx), {});

  emit("std::string", sizeof(std::string), {});
  emit("std::vector", sizeof(std::vector<std::uint64_t>), {});
  emit("std::list", sizeof(std::list<std::uint64_t>), {});
  emit("std::set", sizeof(std::set<std::uint64_t>), {});
  emit("std::map", sizeof(std::map<std::uint64_t, std::uint64_t>), {});
  emit("std::pair<std::string,std::string>", sizeof(std::pair<std::string, std::string>), {});
  emit("ceph::bufferlist", sizeof(ceph::bufferlist), {});
  return 0;
}
