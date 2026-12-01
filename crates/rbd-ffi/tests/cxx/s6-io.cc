// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S6 consumer: librbd::Image synchronous I/O (spec section 13, S6):
// read/read2, write/write2, writesame, compare_and_write, discard,
// write_zeroes, flush, invalidate_cache, read_iterate/read_iterate2 and
// the diff_iterate family, over ceph::bufferlist arguments.
// Offline: argument checks on a closed image (ctx null) — every method is
// -EINVAL and every bufferlist/output stays untouched; multi-segment lists
// with embedded NUL bytes prove the input walk sees the stock layout.
// With librados and CEPH_CONF: multi-segment write/read round trips
// (embedded NULs), read replaces the list and leaves it untouched on
// error, writesame, compare_and_write match + mismatch offset, discard,
// write_zeroes, flush, invalidate_cache, read_iterate and diff_iterate
// over a snapshot.
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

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

// The logical bytes of a bufferlist, across segment boundaries, without
// mutating the list (to_str builds the string from every span, NUL-safe).
std::string list_bytes(const ceph::bufferlist &bl) {
  return bl.to_str();
}

// The number of buffer segments (nodes) in the list; bl.begin() would walk bytes.
size_t list_segments(const ceph::bufferlist &bl) {
  size_t count = 0;
  for (const auto &node : bl.buffers()) {
    (void)node;
    count += 1;
  }
  return count;
}

// True when `bl` holds exactly the segments (count and bytes).
bool list_is(const ceph::bufferlist &bl, const std::vector<std::string> &segments,
             size_t expected_segments) {
  if (bl.length() != join_segments(segments).size()) {
    return false;
  }
  if (list_segments(bl) != expected_segments) {
    return false;
  }
  return list_bytes(bl) == join_segments(segments);
}
#endif  // HAS_RADOS

// read_iterate accumulation.
struct ReadIterateAcc {
  uint64_t total = 0;
  int calls = 0;
  bool ok = true;
  const std::string *expected = nullptr;
  uint64_t base_offset = 0;
};

int read_iterate_cb(uint64_t offset, size_t length, const char *data, void *arg) {
  auto *acc = static_cast<ReadIterateAcc *>(arg);
  acc->calls += 1;
  acc->total += length;
  if (acc->expected != nullptr) {
    uint64_t position = acc->base_offset + offset;
    if (position + length > acc->expected->size() ||
        memcmp(&(*acc->expected)[position], data, length) != 0) {
      acc->ok = false;
      return -1;
    }
  }
  return 0;
}

// diff_iterate accumulation.
struct DiffAcc {
  uint64_t allocated = 0;
  uint64_t holes = 0;
  uint64_t min = UINT64_MAX;
  uint64_t max = 0;
  bool exists_only = true;
  int calls = 0;
};

int diff_cb(uint64_t offset, size_t length, int exists, void *arg) {
  auto *acc = static_cast<DiffAcc *>(arg);
  acc->calls += 1;
  if (offset < acc->min) {
    acc->min = offset;
  }
  if (offset + length > acc->max) {
    acc->max = offset + length;
  }
  if (exists) {
    acc->allocated += length;
  } else {
    acc->holes += length;
    acc->exists_only = false;
  }
  return 0;
}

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
    uint64_t mismatch = 0xA5A5A5A5A5A5A5A5ULL;

    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("closed-discard", g->image.discard(0, 4096) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-write-zeroes", g->image.write_zeroes(0, 4096, 0, 0) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-flush", g->image.flush() == -EINVAL, -EINVAL, "null");
      EXPECT("closed-invalidate-cache", g->image.invalidate_cache() == -EINVAL, -EINVAL, "null");
      EXPECT("closed-read-iterate",
        g->image.read_iterate(0, 4096, read_iterate_cb, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-read-iterate2",
        g->image.read_iterate2(0, 4096, read_iterate_cb, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-diff-iterate",
        g->image.diff_iterate(nullptr, 0, 4096, diff_cb, nullptr) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-diff-iterate2",
        g->image.diff_iterate2(nullptr, 0, 4096, true, false, diff_cb, nullptr) == -EINVAL,
        -EINVAL, "null");
      EXPECT("closed-diff-iterate3",
        g->image.diff_iterate3(0, 0, 4096, 0, diff_cb, nullptr) == -EINVAL, -EINVAL, "null");
    }

    bool intact = true;
    for (unsigned char b : g->guard) {
      intact = intact && b == 0x5a;
    }
    EXPECT("s6-this-untouched", intact, 0, intact ? "true" : "false");
    EXPECT("s6-mismatch-untouched", mismatch == 0xA5A5A5A5A5A5A5A5ULL, 0, "true");
    delete g;
  }

#ifdef HAS_RADOS
  // The bufferlist parts need the librados buffer implementation at link
  // time, so they run only with librados present.
  {
    struct Guarded {
      librbd::Image image;
      unsigned char guard[15];
    };
    Guarded *g = new Guarded;
    memset(g->guard, 0x5a, sizeof g->guard);

    auto segments = pattern_segments();
    std::string body = join_segments(segments);
    // One buffer::ptr per segment: append(ptr) adds a distinct node, so the
    // list is multi-segment (byte-append would reuse the carriage space).
    ceph::bufferlist bl;
    for (const std::string &segment : segments) {
      bl.append(ceph::buffer::ptr(segment.data(), segment.size()));
    }
    ceph::bufferlist sentinel;
    sentinel.append("sentinel", 8);
    uint64_t mismatch = 0xA5A5A5A5A5A5A5A5ULL;

    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("closed-write", g->image.write(0, 10000, bl) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-write2", g->image.write2(0, 10000, bl, 0) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-read", g->image.read(0, 10000, bl) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-read2", g->image.read2(0, 10000, bl, 0) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-writesame", g->image.writesame(0, 10000, bl, 0) == -EINVAL, -EINVAL, "null");
      EXPECT("closed-compare-and-write",
        g->image.compare_and_write(0, 10000, bl, bl, &mismatch, 0) == -EINVAL, -EINVAL, "null");
    }
    // The inputs survive: multi-segment list, sentinel list and mismatch out.
    EXPECT("offline-list-intact", list_is(bl, segments, 3), 0, "true");
    EXPECT("offline-sentinel-intact", sentinel.length() == 8 && sentinel.c_str() != nullptr &&
      memcmp(sentinel.c_str(), "sentinel", 8) == 0, 0, "true");
    EXPECT("offline-mismatch-intact", mismatch == 0xA5A5A5A5A5A5A5A5ULL, 0, "true");
    // The embedded NUL is inside the pattern (the test data is right).
    EXPECT("offline-embedded-nul", body[33] == 0 && body[1] != 0, 0, "true");

    bool intact = true;
    for (unsigned char b : g->guard) {
      intact = intact && b == 0x5a;
    }
    EXPECT("s6-blist-this-untouched", intact, 0, intact ? "true" : "false");
    delete g;
  }

  {
    librbd::Image image;
    ceph::bufferlist short_bl;
    short_bl.append("abc", 3);
    ceph::bufferlist empty_bl;
    ceph::bufferlist odd_bl;
    odd_bl.append("abcd", 4);
    ceph::bufferlist cmp_bl, rep_bl;
    cmp_bl.append("abc", 3);
    rep_bl.append("abcd", 4);
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("offline-short-write", image.write(0, 8, short_bl) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-short-write2", image.write2(0, 8, short_bl, 0) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-short-read", image.read(0, 8, short_bl) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-empty-writesame", image.writesame(0, 8, empty_bl, 0) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-odd-writesame", image.writesame(0, 10, odd_bl, 0) == -EINVAL, -EINVAL, "null");
      EXPECT("offline-short-caw", image.compare_and_write(0, 8, cmp_bl, rep_bl, nullptr, 0) ==
        -EINVAL, -EINVAL, "null");
    }
  }

  if (getenv("CEPH_CONF") != nullptr) {
    rados_t cluster = nullptr;
    rados_ioctx_t io = nullptr;
    char pool[64];
    snprintf(pool, sizeof pool, "s6io-%d", (int)getpid());
    if (rados_create(&cluster, nullptr) != 0 ||
        rados_conf_read_file(cluster, nullptr) != 0 || rados_connect(cluster) != 0) {
      report("cluster-skip", 0, jstr("no cluster"));
      if (cluster != nullptr) {
        rados_shutdown(cluster);
      }
      report("done", 0, jstr("s6-io"));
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
      // order 0 asks for the default object size (4 MiB); 64 MiB holds the
      // 16 objects the offsets below span.
      const uint64_t size = 64ULL << 20;
      int rc = rbd_create2(io, "s6-image", size, 61, &order);
      EXPECT("cluster-create", rc == 0 && order > 0, rc, jnum(order));
      const uint64_t obj_size = 1ULL << order;

      librbd::Image image;
      rc = rbd.open(io_ctx, image, "s6-image", nullptr);
      EXPECT("cluster-open", rc == 0, rc, "null");

      // ---- Multi-segment write (embedded NULs) and read back. ------------
      auto segments = pattern_segments();
      std::string body = join_segments(segments);
      const uint64_t off = 4096;
      ceph::bufferlist wbl;
      for (const std::string &segment : segments) {
        wbl.append(ceph::buffer::ptr(segment.data(), segment.size()));
      }
      ssize_t written = image.write(off, body.size(), wbl);
      EXPECT("cluster-write", written == static_cast<ssize_t>(body.size()),
             static_cast<long long>(written), jnum(body.size()));
      written = image.write2(off, body.size(), wbl, 0);
      EXPECT("cluster-write2", written == static_cast<ssize_t>(body.size()),
             static_cast<long long>(written), "null");

      // Read replaces the caller's contents: prefill with a sentinel.
      ceph::bufferlist sentinel;
      sentinel.append("sentinel", 8);
      ceph::bufferlist rbl;
      rbl.append("sentinel", 8);
      ssize_t read = image.read(off, body.size(), rbl);
      EXPECT("cluster-read", read == static_cast<ssize_t>(body.size()),
             static_cast<long long>(read), jnum(rbl.length()));
      EXPECT("cluster-read-replaces", list_bytes(rbl) == body && rbl.length() == body.size(),
             0, jnum(rbl.length()));
      read = image.read2(off, body.size(), rbl, 0);
      EXPECT("cluster-read2", read == static_cast<ssize_t>(body.size()) && list_bytes(rbl) == body,
             static_cast<long long>(read), "null");

      // A zero-byte read returns 0 and leaves the list empty.
      ceph::bufferlist zero_bl;
      zero_bl.append("sentinel", 8);
      read = image.read(off, 0, zero_bl);
      EXPECT("cluster-read-zero", read == 0 && zero_bl.length() == 0,
             static_cast<long long>(read), "true");

      // A read crossing the image end clips to the bytes inside.
      ceph::bufferlist clip_bl;
      read = image.read(size - 100, 500, clip_bl);
      EXPECT("cluster-read-clip", read == 100 && clip_bl.length() == 100,
             static_cast<long long>(read), jnum(clip_bl.length()));

      // Error paths leave the list untouched.
      ceph::bufferlist err_bl;
      err_bl.append("sentinel", 8);
      read = image.read(size + 1, 8, err_bl);
      EXPECT("cluster-read-error-untouched", read == -EINVAL && err_bl.length() == 8,
             static_cast<long long>(read), "true");

      // ---- writesame (multi-segment pattern). ----------------------------
      std::string pattern(1024, 'P');
      pattern[100] = 0;  // embedded NUL in the pattern
      ceph::bufferlist pattern_bl;
      pattern_bl.append(ceph::buffer::ptr(pattern.data(), 512));
      pattern_bl.append(ceph::buffer::ptr(pattern.data() + 512, 512));
      const uint64_t same_off = obj_size;
      ssize_t same = image.writesame(same_off, 4 * obj_size, pattern_bl, 0);
      EXPECT("cluster-writesame", same == static_cast<ssize_t>(4 * obj_size),
             static_cast<long long>(same), "null");
      ceph::bufferlist same_bl;
      read = image.read(same_off, 4 * obj_size, same_bl);
      std::string expected_same;
      for (uint64_t i = 0; i < 4 * obj_size / pattern.size(); ++i) {
        expected_same += pattern;
      }
      EXPECT("cluster-writesame-data",
             read == static_cast<ssize_t>(expected_same.size()) && list_bytes(same_bl) == expected_same,
             0, jnum(same_bl.length()));
      ceph::bufferlist empty_pattern;
      rc = static_cast<int>(image.writesame(same_off, obj_size, empty_pattern, 0));
      EXPECT("cluster-writesame-empty", rc == -EINVAL, rc, "null");
      rc = static_cast<int>(image.writesame(same_off, obj_size + 1, pattern_bl, 0));
      EXPECT("cluster-writesame-remainder", rc == -EINVAL, rc, "null");

      // ---- compare_and_write. --------------------------------------------
      const uint64_t caw_off = 2 * obj_size;
      std::string caw_data(obj_size, 'C');
      ceph::bufferlist caw_write;
      for (uint64_t i = 0; i < obj_size; i += 1024) {
        caw_write.append(caw_data.data() + i, 1024);
      }
      EXPECT("cluster-caw-setup",
             image.write(caw_off, obj_size, caw_write) == static_cast<ssize_t>(obj_size), 0, "null");

      // Mismatch at byte 100: -EILSEQ, the image-absolute mismatch offset
      // (cxx-abi.md Note S7 CAW), data untouched.
      std::string cmp_data = caw_data;
      cmp_data[100] = 'X';
      ceph::bufferlist cmp_bl, rep_bl;
      for (uint64_t i = 0; i < obj_size; i += 1024) {
        cmp_bl.append(cmp_data.data() + i, 1024);
        rep_bl.append(caw_data.data() + i, 1024);
      }
      uint64_t mismatch = 0xA5A5;
      ssize_t caw;
      // stock librbd aborts on a full-object CAW mismatch (cxx-abi.md
      // section 12); skipped in the stock oracle
      if (!stock_oracle()) {
        caw = image.compare_and_write(caw_off, obj_size, cmp_bl, rep_bl, &mismatch, 0);
        EXPECT("cluster-caw-mismatch",
               caw == -EILSEQ && mismatch == caw_off + 100,
               static_cast<long long>(caw), jnum(mismatch));
        ceph::bufferlist after_mismatch;
        read = image.read(caw_off, obj_size, after_mismatch);
        EXPECT("cluster-caw-mismatch-untouched",
               read == static_cast<ssize_t>(obj_size) && list_bytes(after_mismatch) == caw_data, 0, "true");
      }

      // Match: the replacement is written; mismatch_off is untouched on
      // success.
      std::string rep_data(obj_size, 'R');
      rep_bl.clear();
      for (uint64_t i = 0; i < obj_size; i += 1024) {
        rep_bl.append(rep_data.data() + i, 1024);
      }
      mismatch = 0xA5A5;
      cmp_bl.clear();
      for (uint64_t i = 0; i < obj_size; i += 1024) {
        cmp_bl.append(caw_data.data() + i, 1024);
      }
      caw = image.compare_and_write(caw_off, obj_size, cmp_bl, rep_bl, &mismatch, 0);
      EXPECT("cluster-caw-match", caw == static_cast<ssize_t>(obj_size) && mismatch == 0xA5A5,
             static_cast<long long>(caw), jnum(mismatch));
      ceph::bufferlist after_caw;
      read = image.read(caw_off, obj_size, after_caw);
      EXPECT("cluster-caw-match-data",
             read == static_cast<ssize_t>(obj_size) && list_bytes(after_caw) == rep_data, 0, "true");

      // Short lists are refused.
      ceph::bufferlist tiny;
      tiny.append("x", 1);
      caw = image.compare_and_write(caw_off, 8, tiny, rep_bl, &mismatch, 0);
      EXPECT("cluster-caw-short", caw == -EINVAL, static_cast<long long>(caw), "null");

      // Non-aligned comparison start: the image-absolute mismatch offset
      // (cxx-abi.md Note S7 CAW). Placed after the full-object match so its
      // setup write does not disturb the compared region. Stock publishes the
      // object base plus the index for a non-aligned start, so ours-only.
      if (!stock_oracle()) {
        const uint64_t unaligned_off = caw_off + 4096;
        std::string un_data(4096, 'U');
        ceph::bufferlist un_write;
        for (uint64_t i = 0; i < 4096; i += 1024) {
          un_write.append(un_data.data() + i, 1024);
        }
        EXPECT("cluster-caw-unaligned-setup",
               image.write(unaligned_off, 4096, un_write) == 4096, 0, "null");
        std::string un_cmp = un_data;
        un_cmp[100] = 'X';
        ceph::bufferlist un_cmp_bl, un_rep_bl;
        for (uint64_t i = 0; i < 4096; i += 1024) {
          un_cmp_bl.append(un_cmp.data() + i, 1024);
          un_rep_bl.append(un_data.data() + i, 1024);
        }
        mismatch = 0xA5A5;
        caw = image.compare_and_write(unaligned_off, 4096, un_cmp_bl, un_rep_bl, &mismatch, 0);
        EXPECT("cluster-caw-unaligned-mismatch",
               caw == -EILSEQ && mismatch == unaligned_off + 100,
               static_cast<long long>(caw), jnum(mismatch));
      }

      // ---- C rbd_compare_and_write: image-absolute mismatch offset. --------
      // The C entry point shares the core conversion (cxx-abi.md Note S7
      // CAW). Non-aligned start: image-absolute in ours; stock publishes the
      // object base plus the index, so ours-only.
      if (!stock_oracle()) {
        const uint64_t c_off = 2 * obj_size + 4096;  // non-aligned
        std::string c_data(4096, 'W');
        ceph::bufferlist c_write;
        for (uint64_t i = 0; i < 4096; i += 1024) {
          c_write.append(c_data.data() + i, 1024);
        }
        EXPECT("cluster-c-caw-setup", image.write(c_off, 4096, c_write) == 4096, 0, "null");
        rbd_image_t c_image = nullptr;
        EXPECT("cluster-c-caw-open",
               rbd_open(io, "s6-image", &c_image, nullptr) == 0 && c_image != nullptr, 0, "null");
        if (c_image != nullptr) {
          std::string c_cmp = c_data;
          c_cmp[100] = 'X';
          uint64_t c_mismatch = 0xA5A5;
          int c_rc = rbd_compare_and_write(c_image, c_off, 4096, c_cmp.data(), c_data.data(),
                                           &c_mismatch, 0);
          EXPECT("cluster-c-caw-mismatch",
                 c_rc == -EILSEQ && c_mismatch == c_off + 100, c_rc, jnum(c_mismatch));
          EXPECT("cluster-c-caw-close", rbd_close(c_image) == 0, 0, "null");
        }
      }

      // ---- fancy striping: image-absolute mismatch offset. ------------------
      // stripe_count > 1, stripe_unit < object_size: the striping map is
      // non-trivial, but the image-absolute mismatch offset is unaffected
      // (cxx-abi.md Note S7 CAW). The range stays within one stripe unit so it
      // maps to a single object. Non-aligned start: stock publishes the object
      // base plus the index, so ours-only.
      if (!stock_oracle()) {
        int strip_order = 0;
        // Features 0: the create path adds STRIPINGV2 for non-default
        // striping (stripe_unit < object_size, stripe_count > 1).
        const uint64_t strip_features = 0;
        int strip_rc = rbd_create3(io, "s6-strip", 64 * 1024 * 1024, strip_features,
                                   &strip_order, 512 * 1024, 4);
        EXPECT("cluster-strip-create", strip_rc == 0, strip_rc, "null");
        if (strip_rc == 0) {
          librbd::Image strip_image;
          int open_rc = rbd.open(io_ctx, strip_image, "s6-strip", nullptr);
          EXPECT("cluster-strip-open", open_rc == 0, open_rc, "null");
          if (open_rc == 0) {
            const uint64_t off = 100000;  // within the first 512 KiB stripe unit
            std::string s_data(4096, 'S');
            ceph::bufferlist s_write;
            for (uint64_t i = 0; i < 4096; i += 1024) {
              s_write.append(s_data.data() + i, 1024);
            }
            EXPECT("cluster-strip-setup",
                   strip_image.write(off, 4096, s_write) == 4096, 0, "null");
            std::string s_cmp = s_data;
            s_cmp[100] = 'X';
            ceph::bufferlist s_cmp_bl, s_rep_bl;
            for (uint64_t i = 0; i < 4096; i += 1024) {
              s_cmp_bl.append(s_cmp.data() + i, 1024);
              s_rep_bl.append(s_data.data() + i, 1024);
            }
            uint64_t s_mismatch = 0xA5A5;
            ssize_t s_caw =
                strip_image.compare_and_write(off, 4096, s_cmp_bl, s_rep_bl, &s_mismatch, 0);
            EXPECT("cluster-strip-caw-mismatch",
                   s_caw == -EILSEQ && s_mismatch == off + 100,
                   static_cast<long long>(s_caw), jnum(s_mismatch));
          }
          strip_image.close();
          EXPECT("cluster-strip-remove", rbd.remove(io_ctx, "s6-strip") == 0, 0, "null");
        }
      }

      // ---- discard / write_zeroes. ----------------------------------------
      const uint64_t disc_off = 3 * obj_size;
      ceph::bufferlist disc_data;
      std::string fill(obj_size, 'F');
      disc_data.append(fill.data(), obj_size);
      EXPECT("cluster-discard-setup",
             image.write(disc_off, obj_size, disc_data) == static_cast<ssize_t>(obj_size), 0, "null");
      rc = image.discard(disc_off, obj_size);
      EXPECT("cluster-discard", rc == static_cast<int>(obj_size), rc, "null");
      ceph::bufferlist hole_bl;
      read = image.read(disc_off, obj_size, hole_bl);
      std::string zeros(obj_size, '\0');
      EXPECT("cluster-discard-zeros",
             read == static_cast<ssize_t>(obj_size) && list_bytes(hole_bl) == zeros, 0, "true");
      rc = image.discard(0, static_cast<uint64_t>(INT_MAX) + 1);
      EXPECT("cluster-discard-int-max", rc == -EINVAL, rc, "null");

      const uint64_t zero_off = 4 * obj_size;
      EXPECT("cluster-zeroes-setup", image.write(zero_off, obj_size, disc_data) ==
             static_cast<ssize_t>(obj_size), 0, "null");
      ssize_t zeroed = image.write_zeroes(zero_off, obj_size, 0, 0);
      EXPECT("cluster-write-zeroes", zeroed == static_cast<ssize_t>(obj_size),
             static_cast<long long>(zeroed), "null");
      ceph::bufferlist zero_bl2;
      read = image.read(zero_off, obj_size, zero_bl2);
      EXPECT("cluster-write-zeroes-data",
             read == static_cast<ssize_t>(obj_size) && list_bytes(zero_bl2) == zeros, 0, "true");

      // ---- flush / invalidate_cache. --------------------------------------
      EXPECT("cluster-flush", image.flush() == 0, 0, "null");
      EXPECT("cluster-invalidate-cache", image.invalidate_cache() == 0, 0, "null");

      // ---- read_iterate / read_iterate2. ----------------------------------
      const uint64_t it_off = 0;
      const uint64_t it_len = 16384;
      std::string it_body;
      for (uint64_t i = 0; i < it_len; ++i) {
        it_body += static_cast<char>('a' + (i % 25));
      }
      ceph::bufferlist it_bl;
      for (uint64_t i = 0; i < it_len; i += 1024) {
        it_bl.append(it_body.data() + i, 1024);
      }
      EXPECT("cluster-iterate-setup", image.write(it_off, it_len, it_bl) ==
             static_cast<ssize_t>(it_len), 0, "null");
      ReadIterateAcc acc;
      acc.expected = &it_body;
      int64_t iterated = image.read_iterate(it_off, it_len, read_iterate_cb, &acc);
      EXPECT("cluster-read-iterate",
             iterated == static_cast<int64_t>(it_len) && acc.ok && acc.calls > 0,
             static_cast<long long>(iterated), jnum(acc.total));
      int iterated2 = image.read_iterate2(it_off, it_len, read_iterate_cb, &acc);
      EXPECT("cluster-read-iterate2", iterated2 == 0 && acc.ok, iterated2, jnum(acc.total));

      // ---- diff_iterate over a snapshot. ----------------------------------
      // The snapshot APIs are S8; the C core is available now.
      rbd_image_t snap_image = nullptr;
      rc = rbd_open(io, "s6-image", &snap_image, nullptr);
      EXPECT("cluster-snap-open", rc == 0, rc, "null");
      EXPECT("cluster-snap", rbd_snap_create(snap_image, "s6-snap") == 0, 0, "null");
      uint64_t snap_id = 0;
      EXPECT("cluster-diff-snap-id",
             rbd_snap_get_id(snap_image, "s6-snap", &snap_id) == 0 && snap_id != 0, 0, jnum(snap_id));
      // Allocate exactly two objects after the snapshot.
      const uint64_t diff_off = 8 * obj_size;
      ceph::bufferlist diff_bl;
      std::string diff_fill(2 * obj_size, 'D');
      diff_bl.append(diff_fill.data(), diff_fill.size());
      EXPECT("cluster-diff-setup",
             image.write(diff_off, diff_fill.size(), diff_bl) ==
               static_cast<ssize_t>(diff_fill.size()), 0, "null");
      DiffAcc dacc;
      rc = image.diff_iterate("s6-snap", 0, size, diff_cb, &dacc);
      EXPECT("cluster-diff-iterate", rc == 0 && dacc.calls > 0 && dacc.exists_only &&
             dacc.allocated == 2 * obj_size && dacc.min == diff_off && dacc.max == diff_off + 2 * obj_size,
             rc, jnum(dacc.allocated));
      DiffAcc dacc2;
      rc = image.diff_iterate2("s6-snap", 0, size, true, true, diff_cb, &dacc2);
      EXPECT("cluster-diff-iterate2", rc == 0 && dacc2.allocated == 2 * obj_size &&
             dacc2.min == diff_off && dacc2.max == diff_off + 2 * obj_size,
             rc, jnum(dacc2.allocated));
      DiffAcc dacc3;
      rc = image.diff_iterate3(snap_id, 0, size, 0, diff_cb, &dacc3);
      EXPECT("cluster-diff-iterate3", rc == 0 && dacc3.allocated == 2 * obj_size &&
             dacc3.min == diff_off && dacc3.max == diff_off + 2 * obj_size,
             rc, jnum(dacc3.allocated));
      // An image with a snapshot cannot be removed (stock: -ENOTEMPTY).
      rc = rbd_snap_remove(snap_image, "s6-snap");
      EXPECT("cluster-snap-remove", rc == 0, rc, "null");
      EXPECT("cluster-snap-close", rbd_close(snap_image) == 0, 0, "null");
      image.close();

      EXPECT("cluster-remove-image", rbd.remove(io_ctx, "s6-image") == 0, 0, "null");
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

  report("done", 0, jstr("s6-io"));
  return 0;
}
