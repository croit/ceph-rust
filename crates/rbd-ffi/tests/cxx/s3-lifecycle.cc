// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S3 consumer: librbd::Image lifecycle and the RBD open family (spec
// section 13, S3). Offline: default-constructed images (empty close is 0,
// empty aio_close is -EINVAL, move ctor/assign on empties) and the implicit
// this of non-static members. With librados and CEPH_CONF: the open family
// closes the prior image, move/assign close the old image, and aio_close
// completes a wrapper.
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <rbd/librbd.hpp>

#include "cxx-test.h"

int main() {
  // Non-static members take the implicit this first and never write through
  // it: guard bytes after the 8-byte object catch it.
  {
    struct Guarded {
      librbd::Image image;
      unsigned char guard[15];
    };
    Guarded *g = new Guarded;
    memset(g->guard, 0x5a, sizeof g->guard);
    EXPECT("empty-close", g->image.close() == 0, 0, "null");
    EXPECT("empty-aio-close", g->image.aio_close(nullptr) == -EINVAL, -EINVAL, "null");
    librbd::Image moved(std::move(g->image));
    moved = std::move(g->image);
    EXPECT("empty-move-assign", g->image.close() == 0, 0, "null");
    bool intact = true;
    for (unsigned char b : g->guard) {
      intact = intact && b == 0x5a;
    }
    EXPECT("members-this-untouched", intact, 0, intact ? "true" : "false");
    delete g;
  }

  // Move ctor steals, move assign leaves the source closed, the dtor closes
  // what it holds: with empty images every path is a no-op.
  {
    librbd::Image a;
    librbd::Image b;
    EXPECT("empty-a", a.close() == 0, 0, "null");
    librbd::Image c(std::move(b));
    EXPECT("empty-b", b.close() == 0, 0, "null");
    a = std::move(c);
    EXPECT("empty-c", c.close() == 0, 0, "null");
  }

#ifdef HAS_RADOS
  if (getenv("CEPH_CONF") != nullptr) {
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s3life-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 ||
        rados_conf_read_file(cluster, nullptr) != 0 || rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s3-lifecycle"));
      return 0;
    }
    rados_ioctx_create(cluster, pool, &io);
    if (io == nullptr) {
      rados_pool_create(cluster, pool);
      rados_ioctx_create(cluster, pool, &io);
    }
    if (io != nullptr) {
      const char *name = "s3life-image";
      const char *other = "s3life-other";
      uint64_t features = RBD_FEATURE_LAYERING;
      int order = 0;
      int rc = rbd_create2(io, name, 1ULL << 20, features, &order);
      EXPECT("cluster-create", rc == 0, rc, "null");
      rc = rbd_create2(io, other, 1ULL << 20, features, &order);
      EXPECT("cluster-create-2", rc == 0, rc, "null");

      librados::IoCtx io_ctx;
      librados::IoCtx::from_rados_ioctx_t(io, io_ctx);

      // The open family: non-static members of RBD (implicit this first).
      // Reopening an Image closes the prior image first.
      librbd::RBD rbd;
      librbd::Image first;
      rc = rbd.open_read_only(io_ctx, first, name, nullptr);
      EXPECT("open-read-only", rc == 0, rc, "null");
      rc = rbd.open_read_only(io_ctx, first, other, nullptr);
      EXPECT("reopen-closes-prior", rc == 0, rc, "null");
      EXPECT("closed-prior-empty", first.close() == 0, 0, "null");

      // A failed open leaves the image closed.
      librbd::Image missing;
      rc = rbd.open_read_only(io_ctx, missing, "s3life-absent", nullptr);
      EXPECT("open-missing-fails", rc == -ENOENT, rc, "null");
      EXPECT("failed-open-stays-closed", missing.close() == 0, 0, "null");

      // open_by_id with a string that is no image id fails cleanly.
      librbd::Image by_id;
      rc = rbd.open_by_id_read_only(io_ctx, by_id, "s3life-not-an-id", nullptr);
      EXPECT("open-by-id-missing", rc == -ENOENT, rc, "null");
      EXPECT("open-by-id-stays-closed", by_id.close() == 0, 0, "null");

      // Move ctor steals a live handle; the source is closed.
      librbd::Image a;
      rc = rbd.open_read_only(io_ctx, a, name, nullptr);
      EXPECT("open-a", rc == 0, rc, "null");
      librbd::Image b;
      rc = rbd.open_read_only(io_ctx, b, other, nullptr);
      EXPECT("open-b", rc == 0, rc, "null");
      {
        librbd::Image c(std::move(b));
        EXPECT("moved-source-closed", b.close() == 0, 0, "null");
        // The moved image is live: aio_close completes a wrapper on it.
        librbd::RBD::AioCompletion *w = new librbd::RBD::AioCompletion(nullptr, nullptr);
        rc = c.aio_close(w);
        EXPECT("aio-close", rc == 0, rc, "null");
        EXPECT("aio-close-wait", w->wait_for_complete() == 0, 0, "null");
        EXPECT("aio-close-return", w->get_return_value() == 0, 0, "null");
        w->release();
        EXPECT("closed-image-empty", c.close() == 0, 0, "null");
      }

      // Move assign closes the old image of the destination.
      librbd::Image b2;
      rc = rbd.open_read_only(io_ctx, b2, name, nullptr);
      EXPECT("open-b2", rc == 0, rc, "null");
      a = std::move(b2);
      EXPECT("assign-source-closed", b2.close() == 0, 0, "null");
      {
        librbd::RBD::AioCompletion *w = new librbd::RBD::AioCompletion(nullptr, nullptr);
        rc = a.aio_close(w);
        EXPECT("assign-dest-live", rc == 0, rc, "null");
        EXPECT("assign-dest-wait", w->wait_for_complete() == 0, 0, "null");
        w->release();
        EXPECT("assign-dest-empty", a.close() == 0, 0, "null");
      }

      // The destructor closes what it holds.
      {
        librbd::Image d;
        rc = rbd.open_read_only(io_ctx, d, name, nullptr);
        EXPECT("open-d", rc == 0, rc, "null");
      }
      rc = rbd.open_read_only(io_ctx, first, name, nullptr);
      EXPECT("reopen-after-dtor", rc == 0, rc, "null");
      first.close();

      EXPECT("cluster-remove", rbd_remove(io, name) == 0, 0, "null");
      EXPECT("cluster-remove-2", rbd_remove(io, other) == 0, 0, "null");
      rados_ioctx_destroy(io);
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

  report("done", 0, jstr("s3-lifecycle"));
  return 0;
}
