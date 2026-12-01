// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S7 consumer: librbd::Image asynchronous I/O (spec section 13, S7):
// aio_write/aio_write2, aio_read/aio_read2, aio_discard, aio_writesame,
// aio_write_zeroes, aio_compare_and_write, aio_flush and poll_io_events.
// Offline: argument checks on a closed image (ctx null) — every method is
// -EINVAL and every bufferlist/output stays untouched. With librados and
// CEPH_CONF: the app mutates its bufferlist right after submit and the data on
// disk is the pre-mutation content; the read list is filled when the callback
// runs; compare_and_write reports the mismatch offset; 256 writes in flight all
// complete; poll_io_events returns the wrappers through an EVENT_TYPE_PIPE.
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

#include <fcntl.h>

#include <rados/librados.hpp>
#include <rbd/librbd.h>
#include <rbd/librbd.hpp>

#include "cxx-test.h"

namespace {

#ifdef HAS_RADOS
// One multi-segment pattern with embedded NUL bytes: the byte at every 33rd
// position is 0x00, so a C-string read of it would stop early.
std::vector<std::string> pattern_segments() {
  std::vector<std::string> segments;
  std::string body;
  body.reserve(10000);
  for (int i = 0; i < 10000; ++i) {
    body += static_cast<char>(i % 33 == 0 ? 0 : 'A' + (i % 26));
  }
  segments.push_back(body.substr(0, 5000));
  segments.push_back(body.substr(5000, 3000));
  segments.push_back(body.substr(8000, 2000));
  return segments;
}

std::string join_segments(const std::vector<std::string> &segments) {
  std::string out;
  for (const std::string &segment : segments) {
    out += segment;
  }
  return out;
}

// The logical bytes of a bufferlist, across segment boundaries, NUL-safe.
std::string list_bytes(const ceph::bufferlist &bl) { return bl.to_str(); }

// The callback argument and shared completion counter.
std::atomic<int> g_completed{0};

void count_cb(void *cb, void *arg) {
  (void)cb;
  (void)arg;
  g_completed.fetch_add(1, std::memory_order_relaxed);
}

// The aio_read callback checks the output list while it runs: the list must
// already be filled (the finalize step runs before the callback, spec
// section 7/8).
ceph::bufferlist *g_read_bl = nullptr;
std::atomic<ssize_t> g_read_rc{-1};
std::atomic<bool> g_read_checked{false};
std::string g_read_bytes;

void read_cb(void *cb, void *arg) {
  (void)cb;
  (void)arg;
  if (g_read_bl != nullptr) {
    g_read_bytes = g_read_bl->to_str();
    g_read_checked.store(true, std::memory_order_release);
  }
}

// The aio_compare_and_write callback records the result and mismatch offset.
std::atomic<ssize_t> g_caw_rc{0};
std::atomic<uint64_t> g_caw_mismatch{0};
std::atomic<bool> g_caw_done{false};

void caw_cb(void *cb, void *arg) {
  (void)cb;
  (void)arg;
  auto *w = static_cast<librbd::RBD::AioCompletion *>(cb);
  g_caw_rc.store(w->get_return_value(), std::memory_order_release);
  g_caw_done.store(true, std::memory_order_release);
}

// The C rbd_aio_compare_and_write completion records that it ran.
std::atomic<bool> g_c_caw_done{false};

void c_caw_cb(rbd_completion_t cb, void *arg) {
  (void)cb;
  (void)arg;
  g_c_caw_done.store(true, std::memory_order_release);
}
#endif  // HAS_RADOS

}  // namespace

int main() {
  // ---- Offline: argument checks on a closed image (ctx null). -------------
  // The non-bufferlist methods need no librados symbols and run offline.
  {
    struct Guarded {
      librbd::Image image;
      unsigned char guard[15];
    };
    Guarded *g = new Guarded;
    memset(g->guard, 0x5a, sizeof g->guard);

    librbd::RBD::AioCompletion *c = new librbd::RBD::AioCompletion(nullptr, nullptr);

    librbd::RBD::AioCompletion *comps[1] = {nullptr};
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("closed-aio-discard", g->image.aio_discard(0, 4096, c) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-aio-write-zeroes", g->image.aio_write_zeroes(0, 4096, c, 0, 0) == -EINVAL,
             -EINVAL, "null");
      EXPECT("closed-aio-flush", g->image.aio_flush(c) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-poll-io-events", g->image.poll_io_events(comps, 1) == -EINVAL, -EINVAL, "null");
    }

    bool intact = true;
    for (unsigned char b : g->guard) {
      intact = intact && b == 0x5a;
    }
    EXPECT("s7-this-untouched", intact, 0, intact ? "true" : "false");

    c->release();
    delete g;
  }

  // Null completions are refused before the core (non-bufferlist methods).
  {
    librbd::Image image;
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("null-aio-discard", image.aio_discard(0, 4096, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-aio-flush", image.aio_flush(nullptr) == -EINVAL, -EINVAL, "null");
    }
  }

#ifdef HAS_RADOS
  // The bufferlist methods need the librados buffer implementation at link
  // time, so they run only with librados present.
  {
    struct Guarded {
      librbd::Image image;
      unsigned char guard[15];
    };
    Guarded *g = new Guarded;
    memset(g->guard, 0x5a, sizeof g->guard);

    ceph::bufferlist bl;
    bl.append("abc", 3);
    librbd::RBD::AioCompletion *c = new librbd::RBD::AioCompletion(nullptr, nullptr);
    uint64_t mismatch = 0xA5A5A5A5A5A5A5A5ULL;

    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("closed-aio-write", g->image.aio_write(0, 3, bl, c) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-aio-write2", g->image.aio_write2(0, 3, bl, c, 0) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-aio-read", g->image.aio_read(0, 3, bl, c) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-aio-read2", g->image.aio_read2(0, 3, bl, c, 0) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-aio-writesame", g->image.aio_writesame(0, 3, bl, c, 0) == -EINVAL, -EINVAL,
             "null");
      EXPECT("closed-aio-compare-and-write",
             g->image.aio_compare_and_write(0, 3, bl, bl, c, &mismatch, 0) == -EINVAL, -EINVAL,
             "null");
    }

    // The inputs survive: the list and the mismatch out.
    EXPECT("offline-list-intact", bl.length() == 3 && memcmp(bl.c_str(), "abc", 3) == 0, 0, "true");
    EXPECT("offline-mismatch-intact", mismatch == 0xA5A5A5A5A5A5A5A5ULL, 0, "true");

    bool intact = true;
    for (unsigned char b : g->guard) {
      intact = intact && b == 0x5a;
    }
    EXPECT("s7-blist-this-untouched", intact, 0, intact ? "true" : "false");

    c->release();
    delete g;
  }

  // Null completions (bufferlist methods).
  {
    librbd::Image image;
    ceph::bufferlist bl;
    bl.append("abc", 3);
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("null-aio-write", image.aio_write(0, 3, bl, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("null-aio-read", image.aio_read(0, 3, bl, nullptr) == -EINVAL, -EINVAL, "null");
    }
  }

  if (getenv("CEPH_CONF") != nullptr) {
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s7aio-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 || rados_conf_read_file(cluster, nullptr) != 0 ||
        rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s7-aio"));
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
      const uint64_t size = 64ULL << 20;
      int rc = rbd_create2(io, "s7-image", size, 61, &order);
      EXPECT("cluster-create", rc == 0 && order > 0, rc, jnum(order));

      librbd::Image image;
      rc = rbd.open(io_ctx, image, "s7-image", nullptr);
      EXPECT("cluster-open", rc == 0, rc, "null");

      // ---- aio_write: the app mutates its list right after submit, and the
      // data on disk is the pre-mutation content. ---------------------------
      {
        auto segments = pattern_segments();
        std::string body = join_segments(segments);
        ceph::bufferlist wbl;
        for (const std::string &segment : segments) {
          wbl.append(ceph::buffer::ptr(segment.data(), segment.size()));
        }
        const uint64_t off = 4096;
        auto *c = new librbd::RBD::AioCompletion(nullptr, count_cb);
        rc = image.aio_write(off, body.size(), wbl, c);
        EXPECT("aio-write-accepted", rc == 0, rc, "null");
        // The list is mutated (cleared) right after submit: the retained
        // references must keep the pre-mutation bytes alive.
        wbl.clear();
        wbl.append("garbage-after-submit", 21);
        EXPECT("aio-write-wait", c->wait_for_complete() == 0, 0, "null");
        EXPECT("aio-write-rc", c->get_return_value() == 0, c->get_return_value(), "null");
        c->release();
        ceph::bufferlist rbl;
        ssize_t read = image.read(off, body.size(), rbl);
        EXPECT("aio-write-pre-mutation-data",
               read == static_cast<ssize_t>(body.size()) && list_bytes(rbl) == body, read, "null");

        // aio_write2 with op_flags.
        ceph::bufferlist wbl2;
        for (const std::string &segment : segments) {
          wbl2.append(ceph::buffer::ptr(segment.data(), segment.size()));
        }
        const uint64_t off2 = 2 * 4096;
        auto *c2 = new librbd::RBD::AioCompletion(nullptr, count_cb);
        rc = image.aio_write2(off2, body.size(), wbl2, c2, 0);
        EXPECT("aio-write2-accepted", rc == 0, rc, "null");
        EXPECT("aio-write2-wait", c2->wait_for_complete() == 0 && c2->get_return_value() == 0, 0,
               "null");
        c2->release();
        ceph::bufferlist rbl2;
        read = image.read(off2, body.size(), rbl2);
        EXPECT("aio-write2-data",
               read == static_cast<ssize_t>(body.size()) && list_bytes(rbl2) == body, read, "null");

        // Short lists are refused.
        ceph::bufferlist short_bl;
        short_bl.append("x", 1);
        auto *c3 = new librbd::RBD::AioCompletion(nullptr, count_cb);
        rc = image.aio_write(off2, 8, short_bl, c3);
        EXPECT("aio-write-short", rc == -EINVAL, rc, "null");
        c3->release();
      }

      // ---- aio_read: the list is filled when the callback runs. ------------
      {
        auto segments = pattern_segments();
        std::string body = join_segments(segments);
        ceph::bufferlist wbl;
        for (const std::string &segment : segments) {
          wbl.append(ceph::buffer::ptr(segment.data(), segment.size()));
        }
        const uint64_t off = 8 * 4096;
        EXPECT("aio-read-setup", image.write(off, body.size(), wbl) ==
               static_cast<ssize_t>(body.size()), 0, "null");

        ceph::bufferlist rbl;
        rbl.append("sentinel", 8);
        g_read_bl = &rbl;
        g_read_checked.store(false, std::memory_order_release);
        g_read_bytes.clear();
        auto *c = new librbd::RBD::AioCompletion(nullptr, read_cb);
        rc = image.aio_read(off, body.size(), rbl, c);
        EXPECT("aio-read-accepted", rc == 0, rc, "null");
        EXPECT("aio-read-wait", c->wait_for_complete() == 0, 0, "null");
        EXPECT("aio-read-rc", c->get_return_value() == static_cast<ssize_t>(body.size()),
               c->get_return_value(), "null");
        EXPECT("aio-read-filled-in-callback",
               g_read_checked.load(std::memory_order_acquire) && g_read_bytes == body, 0, "true");
        EXPECT("aio-read-replaces", list_bytes(rbl) == body && rbl.length() == body.size(), 0,
               jnum(rbl.length()));
        c->release();
        g_read_bl = nullptr;

        // aio_read2 with op_flags.
        ceph::bufferlist rbl2;
        g_read_bl = &rbl2;
        g_read_checked.store(false, std::memory_order_release);
        g_read_bytes.clear();
        auto *c2 = new librbd::RBD::AioCompletion(nullptr, read_cb);
        rc = image.aio_read2(off, body.size(), rbl2, c2, 0);
        EXPECT("aio-read2-accepted", rc == 0, rc, "null");
        EXPECT("aio-read2-wait", c2->wait_for_complete() == 0 &&
               c2->get_return_value() == static_cast<ssize_t>(body.size()), 0, "null");
        EXPECT("aio-read2-filled", g_read_checked.load(std::memory_order_acquire) &&
               g_read_bytes == body, 0, "true");
        c2->release();
        g_read_bl = nullptr;

        // An error leaves the list untouched.
        ceph::bufferlist err_bl;
        err_bl.append("sentinel", 8);
        auto *c3 = new librbd::RBD::AioCompletion(nullptr, count_cb);
        rc = image.aio_read(size + 1, 8, err_bl, c3);
        EXPECT("aio-read-error-accepted", rc == 0, rc, "null");
        EXPECT("aio-read-error-wait", c3->wait_for_complete() == 0, 0, "null");
        EXPECT("aio-read-error-rc", c3->get_return_value() == -EINVAL, c3->get_return_value(),
               "null");
        EXPECT("aio-read-error-untouched", err_bl.length() == 8, 0, "true");
        c3->release();

        // A read longer than the image remainder is clipped before anything is
        // allocated: the completion reports the clipped length and the list
        // holds exactly those bytes (spec 3.1).
        ceph::bufferlist clip_bl;
        auto *c4 = new librbd::RBD::AioCompletion(nullptr, count_cb);
        rc = image.aio_read(size - 4096, static_cast<size_t>(1) << 30, clip_bl, c4);
        EXPECT("aio-read-clip-accepted", rc == 0, rc, "null");
        EXPECT("aio-read-clip-wait", c4->wait_for_complete() == 0, 0, "null");
        EXPECT("aio-read-clip-rc", c4->get_return_value() == 4096, c4->get_return_value(), "null");
        EXPECT("aio-read-clip-length", clip_bl.length() == 4096, 0, jnum(clip_bl.length()));
        c4->release();
      }

      // ---- aio_writesame. --------------------------------------------------
      {
        std::string pattern(1024, 'P');
        ceph::bufferlist pattern_bl;
        pattern_bl.append(ceph::buffer::ptr(pattern.data(), 512));
        pattern_bl.append(ceph::buffer::ptr(pattern.data() + 512, 512));
        const uint64_t off = 16 * 4096;
        auto *c = new librbd::RBD::AioCompletion(nullptr, count_cb);
        rc = image.aio_writesame(off, 4 * 4096, pattern_bl, c, 0);
        EXPECT("aio-writesame-accepted", rc == 0, rc, "null");
        EXPECT("aio-writesame-wait", c->wait_for_complete() == 0 && c->get_return_value() == 0, 0,
               "null");
        c->release();
        ceph::bufferlist same_bl;
        ssize_t read = image.read(off, 4 * 4096, same_bl);
        std::string expected;
        for (uint64_t i = 0; i < 4 * 4096 / pattern.size(); ++i) {
          expected += pattern;
        }
        EXPECT("aio-writesame-data",
               read == static_cast<ssize_t>(expected.size()) && list_bytes(same_bl) == expected,
               read, "null");
        ceph::bufferlist empty_bl;
        auto *c2 = new librbd::RBD::AioCompletion(nullptr, count_cb);
        rc = image.aio_writesame(off, 4096, empty_bl, c2, 0);
        EXPECT("aio-writesame-empty", rc == -EINVAL, rc, "null");
        c2->release();
        auto *c3 = new librbd::RBD::AioCompletion(nullptr, count_cb);
        rc = image.aio_writesame(off, 4097, pattern_bl, c3, 0);
        EXPECT("aio-writesame-remainder", rc == -EINVAL, rc, "null");
        c3->release();
      }

      // ---- aio_discard / aio_write_zeroes. ----------------------------------
      {
        // A discard smaller than the discard granularity (64 KiB) that does not
        // align is a no-op (the C core's align_discard), so use a whole
        // granularity-aligned range: write 64 KiB, discard it, read back zeros.
        const uint64_t gran = 64ULL * 1024;
        const uint64_t off = 16 * gran;  // 1 MiB, granularity-aligned
        ceph::bufferlist dfill;
        std::string ddata(gran, 'F');
        dfill.append(ddata.data(), ddata.size());
        EXPECT("aio-discard-setup", image.write(off, gran, dfill) ==
               static_cast<ssize_t>(gran), 0, "null");
        auto *c = new librbd::RBD::AioCompletion(nullptr, count_cb);
        rc = image.aio_discard(off, gran, c);
        EXPECT("aio-discard-accepted", rc == 0, rc, "null");
        EXPECT("aio-discard-wait", c->wait_for_complete() == 0 && c->get_return_value() == 0, 0,
               "null");
        c->release();
        ceph::bufferlist hole_bl;
        ssize_t dread = image.read(off, gran, hole_bl);
        std::string dzeros(gran, '\0');
        EXPECT("aio-discard-zeros",
               dread == static_cast<ssize_t>(gran) && list_bytes(hole_bl) == dzeros, dread,
               "null");

        const uint64_t zero_off = 25 * 4096;
        ceph::bufferlist fill;
        std::string data(4096, 'F');
        fill.append(data.data(), data.size());
        EXPECT("aio-zeroes-setup", image.write(zero_off, 4096, fill) == 4096, 0, "null");
        auto *c2 = new librbd::RBD::AioCompletion(nullptr, count_cb);
        rc = image.aio_write_zeroes(zero_off, 4096, c2, 0, 0);
        EXPECT("aio-zeroes-accepted", rc == 0, rc, "null");
        EXPECT("aio-zeroes-wait", c2->wait_for_complete() == 0 && c2->get_return_value() == 0, 0,
               "null");
        c2->release();
        ceph::bufferlist zero_bl;
        image.read(zero_off, 4096, zero_bl);
        std::string zeros(4096, '\0');
        EXPECT("aio-zeroes-data", list_bytes(zero_bl) == zeros, 0, "true");
      }

      // ---- aio_compare_and_write: mismatch offset. --------------------------
      {
        // The mismatch offset is image-absolute (cxx-abi.md Note S7 CAW): the
        // image offset of the first differing byte. An object-aligned start
        // yields it in stock too; a non-aligned start is image-absolute in
        // ours, but stock publishes the object base plus the index (a stock
        // quirk), so the non-aligned case is ours-only.
        const uint64_t obj = 4ULL << 20;
        const uint64_t offs[2] = {4 * obj, 4 * obj + 4096};
        const char *tags[2] = {"aligned", "unaligned"};
        for (int k = 0; k < 2; ++k) {
          // Stock publishes the object base plus the index for a non-aligned
          // start (cxx-abi.md Note S7 CAW); ours-only.
          if (k == 1 && stock_oracle()) continue;
          const uint64_t off = offs[k];
          const std::string suffix = std::string("-") + tags[k];
          std::string caw_data(4096, 'C');
          ceph::bufferlist caw_write;
          for (uint64_t i = 0; i < 4096; i += 1024) {
            caw_write.append(caw_data.data() + i, 1024);
          }
          EXPECT(("aio-caw-setup" + suffix).c_str(),
                 image.write(off, 4096, caw_write) == 4096, 0, "null");

          std::string cmp_data = caw_data;
          cmp_data[100] = 'X';
          ceph::bufferlist cmp_bl, rep_bl;
          for (uint64_t i = 0; i < 4096; i += 1024) {
            cmp_bl.append(cmp_data.data() + i, 1024);
            rep_bl.append(caw_data.data() + i, 1024);
          }
          uint64_t mismatch = 0xA5A5;
          g_caw_rc.store(0, std::memory_order_release);
          g_caw_done.store(false, std::memory_order_release);
          auto *comp = new librbd::RBD::AioCompletion(nullptr, caw_cb);
          rc = image.aio_compare_and_write(off, 4096, cmp_bl, rep_bl, comp, &mismatch, 0);
          EXPECT(("aio-caw-accepted" + suffix).c_str(), rc == 0, rc, "null");
          EXPECT(("aio-caw-wait" + suffix).c_str(), comp->wait_for_complete() == 0, 0,
                 "null");
          EXPECT(("aio-caw-mismatch" + suffix).c_str(),
                 comp->get_return_value() == -EILSEQ && mismatch == off + 100,
                 comp->get_return_value(), jnum(mismatch));
          comp->release();
        }

        // Short lists are refused.
        ceph::bufferlist tiny;
        tiny.append("x", 1);
        auto *c2 = new librbd::RBD::AioCompletion(nullptr, count_cb);
        rc = image.aio_compare_and_write(4 * obj, 8, tiny, tiny, c2, nullptr, 0);
        EXPECT("aio-caw-short", rc == -EINVAL, rc, "null");
        c2->release();
      }

      // ---- C rbd_aio_compare_and_write: image-absolute mismatch offset. ----
      // The C aio entry point shares the core conversion (cxx-abi.md Note S7
      // CAW). Non-aligned start: image-absolute in ours; stock publishes the
      // object base plus the index, so ours-only.
      if (!stock_oracle()) {
        const uint64_t c_off = 4 * (4ULL << 20) + 4096;  // 16 MiB + 4096
        std::string c_data(4096, 'A');
        ceph::bufferlist c_write;
        for (uint64_t i = 0; i < 4096; i += 1024) {
          c_write.append(c_data.data() + i, 1024);
        }
        EXPECT("c-aio-caw-setup", image.write(c_off, 4096, c_write) == 4096, 0, "null");
        rbd_image_t c_image = nullptr;
        EXPECT("c-aio-caw-open",
               rbd_open(io, "s7-image", &c_image, nullptr) == 0 && c_image != nullptr, 0, "null");
        if (c_image != nullptr) {
          std::string c_cmp = c_data;
          c_cmp[100] = 'X';
          uint64_t c_mismatch = 0xA5A5;
          rbd_completion_t c_comp = nullptr;
          g_c_caw_done.store(false, std::memory_order_release);
          rbd_aio_create_completion(nullptr, c_caw_cb, &c_comp);
          int c_rc = rbd_aio_compare_and_write(c_image, c_off, 4096, c_cmp.data(), c_data.data(),
                                               c_comp, &c_mismatch, 0);
          EXPECT("c-aio-caw-accepted", c_rc == 0, c_rc, "null");
          EXPECT("c-aio-caw-wait", rbd_aio_wait_for_complete(c_comp) == 0, 0, "null");
          EXPECT("c-aio-caw-mismatch",
                 rbd_aio_get_return_value(c_comp) == -EILSEQ && c_mismatch == c_off + 100,
                 rbd_aio_get_return_value(c_comp), jnum(c_mismatch));
          EXPECT("c-aio-caw-callback", g_c_caw_done.load(std::memory_order_acquire), 0, "true");
          rbd_aio_release(c_comp);
          EXPECT("c-aio-caw-close", rbd_close(c_image) == 0, 0, "null");
        }
      }

      // ---- aio_flush. -------------------------------------------------------
      {
        auto *c = new librbd::RBD::AioCompletion(nullptr, count_cb);
        rc = image.aio_flush(c);
        EXPECT("aio-flush-accepted", rc == 0, rc, "null");
        EXPECT("aio-flush-wait", c->wait_for_complete() == 0 && c->get_return_value() == 0, 0,
               "null");
        c->release();
      }

      // ---- 256 writes in flight, all completions delivered. -----------------
      {
        const int n = 256;
        std::vector<librbd::RBD::AioCompletion *> comps;
        comps.reserve(n);
        std::string block(4096, 'Q');
        ceph::bufferlist bl;
        bl.append(block.data(), block.size());
        g_completed.store(0, std::memory_order_release);
        bool accepted = true;
        for (int i = 0; i < n; ++i) {
          auto *c = new librbd::RBD::AioCompletion(nullptr, count_cb);
          comps.push_back(c);
          uint64_t off = (64ULL << 20) / 2 + static_cast<uint64_t>(i) * 4096;
          if (image.aio_write(off, block.size(), bl, c) != 0) {
            accepted = false;
          }
        }
        EXPECT("aio-256-accepted", accepted, 0, "true");
        bool done = true;
        for (auto *c : comps) {
          if (c->wait_for_complete() != 0 || c->get_return_value() != 0) {
            done = false;
          }
        }
        EXPECT("aio-256-completed", done && g_completed.load(std::memory_order_acquire) == n, 0,
               jnum(g_completed.load(std::memory_order_acquire)));
        for (auto *c : comps) {
          c->release();
        }
      }

      // ---- poll_io_events with EVENT_TYPE_PIPE. -----------------------------
      {
        int fds[2];
        pipe(fds);
        fcntl(fds[0], F_SETFL, O_NONBLOCK);
        fcntl(fds[1], F_SETFL, O_NONBLOCK);
        EXPECT("poll-notify", image.set_image_notification(fds[1], EVENT_TYPE_PIPE) == 0, 0,
               "null");
        // Submit a batch of writes; each completion is signalled on the pipe.
        std::string block(4096, 'R');
        ceph::bufferlist bl;
        bl.append(block.data(), block.size());
        std::vector<librbd::RBD::AioCompletion *> comps;
        const int n = 8;
        for (int i = 0; i < n; ++i) {
          auto *c = new librbd::RBD::AioCompletion(nullptr, count_cb);
          comps.push_back(c);
          uint64_t off = static_cast<uint64_t>(i) * 4096;
          int w = image.aio_write(off, block.size(), bl, c);
          if (w != 0) {
            EXPECT("poll-write-accepted", false, w, "null");
          }
        }
        // Wait for every completion, then read the event byte from the read
        // end and drain the queue through poll_io_events.
        for (auto *c : comps) {
          c->wait_for_complete();
        }
        char event = 0;
        ssize_t got = read(fds[0], &event, 1);
        EXPECT("poll-event-byte", got == 1, static_cast<long long>(got), "null");
        librbd::RBD::AioCompletion *polled[64];
        int count = image.poll_io_events(polled, 64);
        EXPECT("poll-returns-all", count == n, count, "null");
        // Every polled completion is one of the submitted wrappers.
        bool all_known = true;
        for (int i = 0; i < count; ++i) {
          bool known = false;
          for (auto *c : comps) {
            if (polled[i] == c) {
              known = true;
              break;
            }
          }
          if (!known) {
            all_known = false;
          }
        }
        EXPECT("poll-returns-wrappers", all_known, 0, "true");
        for (auto *c : comps) {
          c->release();
        }
        close(fds[0]);
        close(fds[1]);
      }

      image.close();
      EXPECT("cluster-remove-image", rbd.remove(io_ctx, "s7-image") == 0, 0, "null");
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

  report("done", 0, jstr("s7-aio"));
  return 0;
}
