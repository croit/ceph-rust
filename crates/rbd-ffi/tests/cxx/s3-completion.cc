// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S3 consumer: RBD::AioCompletion completion model (spec section 7).
// Offline: the wrapper ctor sets pc, the callback gets the wrapper, C handles
// and wrappers mix freely, release() frees the wrapper through the interposed
// sized operator delete, and a null pc answers the section 12 values. With
// librados and CEPH_CONF: rbd_poll_io_events returns the wrapper.
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <unistd.h>

#include <fcntl.h>

#include <rbd/librbd.hpp>

#include "cxx-test.h"

static std::atomic<int> g_alloc8{0};
static std::atomic<int> g_free8{0};

void *operator new(std::size_t size) {
  if (size == 8) {
    g_alloc8.fetch_add(1, std::memory_order_relaxed);
  }
  return std::malloc(size);
}

void operator delete(void *ptr, std::size_t size) noexcept {
  if (ptr != nullptr && size == 8) {
    g_free8.fetch_add(1, std::memory_order_relaxed);
  }
  std::free(ptr);
}

void operator delete(void *ptr) noexcept { std::free(ptr); }

static int frees() { return g_free8.load(std::memory_order_relaxed); }

// The callback argument: the callback records the handle it was given.
struct Seen {
  std::atomic<void *> handle{nullptr};
};

static void completion_cb(void *cb, void *arg) {
  auto *seen = static_cast<Seen *>(arg);
  seen->handle.store(cb, std::memory_order_release);
}

int main() {
  // The wrapper ctor sets pc; the C core completes the wrapper and the
  // callback receives the wrapper, not the completion.
  {
    Seen seen;
    auto *w = new librbd::RBD::AioCompletion(&seen, completion_cb);
    rbd_completion_t c = reinterpret_cast<rbd_completion_t>(w);
    EXPECT("wrapper-ctor-pc-set", c != nullptr, 0,
           jnum(reinterpret_cast<uintptr_t>(c)));
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("wrapper-to-c-accepted",
             rbd_aio_read(nullptr, 0, 0, nullptr, c) == 0, 0, "null");
      EXPECT("wrapper-wait", w->wait_for_complete() == 0, 0, "null");
      EXPECT("wrapper-is-complete", w->is_complete(), 0, "true");
      EXPECT("wrapper-return-value", w->get_return_value() == -EINVAL, -EINVAL, "null");
      EXPECT("wrapper-get-arg", w->get_arg() == &seen, 0, "true");
      EXPECT("callback-got-wrapper",
             seen.handle.load(std::memory_order_acquire) == reinterpret_cast<void *>(w),
             0, "true");
    }
  }

  // release() frees the wrapper with the interposed sized operator delete.
  {
    int value = 7;
    auto *w = new librbd::RBD::AioCompletion(&value, nullptr);
    int before = frees();
    w->release();
    EXPECT("wrapper-release-freed", frees() == before + 1, 0, "true");
  }

  // A C handle is itself a wrapper: the C++ methods work on it, and release
  // does not free the C handle.
  {
    Seen seen;
    rbd_completion_t c;
    EXPECT("c-ctor", rbd_aio_create_completion(&seen, completion_cb, &c) == 0, 0, "null");
    auto *w = reinterpret_cast<librbd::RBD::AioCompletion *>(c);
    // Ours: the C handle is the wrapper, so pc is the handle itself (spec
    // section 7). Stock points pc at an internal object; app-visible methods
    // behave the same, so the oracle skips this layout check.
    if (!stock_oracle()) {
      EXPECT("c-handle-pc-is-self", w->pc == c, 0, "true");
    }
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("c-accepted", rbd_aio_read(nullptr, 0, 0, nullptr, c) == 0, 0, "null");
      EXPECT("c-wait", w->wait_for_complete() == 0, 0, "null");
      EXPECT("c-return-value", w->get_return_value() == -EINVAL, -EINVAL, "null");
      EXPECT("c-get-arg", w->get_arg() == &seen, 0, "true");
      EXPECT("c-callback-got-handle",
             seen.handle.load(std::memory_order_acquire) == reinterpret_cast<void *>(c),
             0, "true");
    }
    int before = frees();
    w->release();
    // Ours-only like pc == self: stock's C handle is a separate 8-byte
    // wrapper that release() frees through operator delete.
    if (!stock_oracle()) {
      EXPECT("c-release-no-wrapper-free", frees() == before, 0, "true");
    }
  }

  // A wrapper with pc == null (failed initialization) answers the section 12
  // values and never touches the completion storage.
  {
    uintptr_t word = 0;
    auto *bad = reinterpret_cast<librbd::RBD::AioCompletion *>(&word);
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("null-pc-not-complete", !bad->is_complete(), 0, "false");
      EXPECT("null-pc-return-value", bad->get_return_value() == -EINVAL, -EINVAL, "null");
      EXPECT("null-pc-get-arg", bad->get_arg() == nullptr, 0, "null");
      EXPECT("null-pc-wait", bad->wait_for_complete() == -EINVAL, -EINVAL, "null");
    }
  }

  // release() on a null-pc wrapper frees the wrapper only.
  {
    void *raw = ::operator new(sizeof(librbd::RBD::AioCompletion));
    *static_cast<void **>(raw) = nullptr;
    auto *bad = static_cast<librbd::RBD::AioCompletion *>(raw);
    int before = frees();
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      bad->release();
      EXPECT("null-pc-release-freed", frees() == before + 1, 0, "true");
    }
  }

#ifdef HAS_RADOS
  if (getenv("CEPH_CONF") != nullptr) {
    // poll returns the wrapper: a rejected read on a live image completes the
    // wrapper, and rbd_poll_io_events hands back the wrapper pointer.
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s3comp-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 ||
        rados_conf_read_file(cluster, nullptr) != 0 || rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s3-completion"));
      return 0;
    }
    rados_ioctx_create(cluster, pool, &io);
    if (io == nullptr) {
      rados_pool_create(cluster, pool);
      rados_ioctx_create(cluster, pool, &io);
    }
    if (io != nullptr) {
      const char *name = "s3comp-image";
      uint64_t features = RBD_FEATURE_LAYERING;
      int order = 0;
      int rc = rbd_create2(io, name, 1ULL << 20, features, &order);
      EXPECT("cluster-create", rc == 0, rc, "null");
      rbd_image_t img = nullptr;
      rc = rbd_open_read_only(io, name, &img, nullptr);
      EXPECT("cluster-open", rc == 0, rc, "null");
      if (rc == 0) {
        int fds[2];
        pipe(fds);
        fcntl(fds[0], F_SETFL, O_NONBLOCK);
        fcntl(fds[1], F_SETFL, O_NONBLOCK);
        EXPECT("cluster-notify",
               rbd_set_image_notification(img, fds[1], EVENT_TYPE_PIPE) == 0, 0, "null");
        Seen seen;
        auto *w = new librbd::RBD::AioCompletion(&seen, completion_cb);
        // The C API takes the wrapper itself (a C rbd_completion_t is such a
        // wrapper, spec section 7); callbacks and polled events carry it too.
        static char buf[4096];
        rc = rbd_aio_read(img, 0, sizeof(buf), buf,
                          reinterpret_cast<rbd_completion_t>(w));
        EXPECT("cluster-aio-read-accepted", rc == 0, rc, "null");
        EXPECT("cluster-wait", w->wait_for_complete() == 0, 0, "null");
        EXPECT("cluster-return-value", w->get_return_value() == (ssize_t)sizeof(buf),
               w->get_return_value(), "null");
        rbd_completion_t polled = nullptr;
        rc = rbd_poll_io_events(img, &polled, 1);
        EXPECT("poll-returns-wrapper",
               rc == 1 && polled == reinterpret_cast<rbd_completion_t>(w), rc,
               jnum(reinterpret_cast<uintptr_t>(polled)));
        EXPECT("poll-callback-got-wrapper",
               seen.handle.load(std::memory_order_acquire) ==
                   reinterpret_cast<void *>(w),
               0, "true");
        w->release();
        char event = 0;
        EXPECT("cluster-notify-byte", read(fds[0], &event, 1) == 1, 0, "null");
        close(fds[0]);
        close(fds[1]);
      }
      rbd_close(img);
      EXPECT("cluster-remove", rbd_remove(io, name) == 0, 0, "null");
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

  report("done", 0, jstr("s3-completion"));
  return 0;
}
