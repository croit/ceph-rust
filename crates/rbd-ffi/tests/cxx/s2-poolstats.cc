// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S2 consumer: librbd::PoolStats ctor/dtor and add(). The values are filled by RBD::pool_stats_get (step S11, needs a
// cluster), so this offline test covers the registration contract only.
#include <cerrno>
#include <cstdint>

#include <rbd/librbd.hpp>

#include "cxx-test.h"

int main() {
  const uint64_t sentinel = 0xA5A5A5A5A5A5A5A5ULL;
  uint64_t images = sentinel, trash = sentinel;
  {
    librbd::PoolStats stats;
    EXPECT("add-images", stats.add(RBD_POOL_STAT_OPTION_IMAGES, &images) == 0, 0, "null");
    EXPECT("add-trash-images", stats.add(RBD_POOL_STAT_OPTION_TRASH_IMAGES, &trash) == 0, 0, "null");
    EXPECT("add-again-is-ok", stats.add(RBD_POOL_STAT_OPTION_IMAGES, &images) == 0, 0, "null");
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("add-null-value", stats.add(RBD_POOL_STAT_OPTION_IMAGES, nullptr) == -EINVAL, -EINVAL, "null");
    }
    EXPECT("add-unknown-option", stats.add(static_cast<rbd_pool_stat_option_t>(99), &images) == -ENOENT, -ENOENT, "null");
    EXPECT("add-writes-nothing", images == sentinel && trash == sentinel, 0, "null");
  }
  EXPECT("destroy-writes-nothing", images == sentinel && trash == sentinel, 0, "null");
  for (int i = 0; i < 1000; ++i) {
    librbd::PoolStats stats;
    stats.add(RBD_POOL_STAT_OPTION_IMAGES, &images);
  }
  report("churn", 0, "1000");
  return 0;
}
