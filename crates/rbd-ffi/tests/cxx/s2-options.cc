// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Step S2 consumer: librbd::ImageOptions (all ctors and dtors, set/get/unset/is_set/clear/empty, reference sharing, deep
// copy, error codes with untouched out-params) and RBD::version / RBD ctor+dtor. No cluster needed.
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>

#include <rbd/librbd.hpp>

#include "cxx-test.h"

static const uint64_t kSentinel = 0xA5A5A5A5A5A5A5A5ULL;

static uint64_t number(librbd::ImageOptions &o, int name, int *rc) {
  uint64_t v = kSentinel;
  *rc = const_cast<const librbd::ImageOptions &>(o).get(name, &v);
  return v;
}

int main() {
  // RBD and its version.
  {
    // RBD is an empty (1-byte) object and version() a non-static member: the
    // implicit this must not be written through. Guard bytes catch it.
    struct Guarded {
      librbd::RBD rbd;
      unsigned char guard[15];
    };
    Guarded *g = new Guarded;
    memset(g->guard, 0x5a, sizeof g->guard);
    int major = -1, minor = -1, extra = -1;
    g->rbd.version(&major, &minor, &extra);
    EXPECT("rbd-version", major == 1 && minor == 21 && extra == 0, 0, jstr(std::to_string(major) + "." + std::to_string(minor) + "." + std::to_string(extra)));
    bool intact = true;
    for (unsigned char b : g->guard) intact = intact && b == 0x5a;
    EXPECT("rbd-version-this-untouched", intact, 0, intact ? "true" : "false");
    major = -1;
    g->rbd.version(&major, nullptr, nullptr);
    EXPECT("rbd-version-null-outs", major == 1, 0, jnum(major));
    delete g;
  }

  // Default-constructed options: numeric values.
  {
    librbd::ImageOptions o;
    EXPECT("empty-new", o.empty(), 0, "true");
    bool set = true;
    EXPECT("is-set-absent", o.is_set(RBD_IMAGE_OPTION_ORDER, &set) == 0 && !set, 0, "false");
    EXPECT("set-order", o.set(RBD_IMAGE_OPTION_ORDER, uint64_t(22)) == 0, 0, "22");
    EXPECT("set-features", o.set(RBD_IMAGE_OPTION_FEATURES, uint64_t(61)) == 0, 0, "61");
    EXPECT("not-empty", !o.empty(), 0, "false");
    int rc = 0;
    uint64_t v = number(o, RBD_IMAGE_OPTION_ORDER, &rc);
    EXPECT("get-order", rc == 0 && v == 22, rc, jnum(v));
    set = false;
    EXPECT("is-set-present", o.is_set(RBD_IMAGE_OPTION_ORDER, &set) == 0 && set, 0, "true");
    EXPECT("unset-order", o.unset(RBD_IMAGE_OPTION_ORDER) == 0, 0, "null");
    EXPECT("unset-order-again", o.unset(RBD_IMAGE_OPTION_ORDER) == -ENOENT, -ENOENT, "null");
    v = number(o, RBD_IMAGE_OPTION_ORDER, &rc);
    EXPECT("get-unset-untouched", rc == -ENOENT && v == kSentinel, rc, "null");
    o.clear();
    EXPECT("empty-after-clear", o.empty(), 0, "true");
    v = number(o, RBD_IMAGE_OPTION_FEATURES, &rc);
    EXPECT("clear-removed-features", rc == -ENOENT && v == kSentinel, rc, "null");
  }

  // Invalid names and kinds, untouched out-params.
  {
    librbd::ImageOptions o;
    EXPECT("set-bad-name", o.set(99, uint64_t(1)) == -EINVAL, -EINVAL, "null");
    EXPECT("set-negative-name", o.set(-1, uint64_t(1)) == -EINVAL, -EINVAL, "null");
    EXPECT("unset-bad-name", o.unset(14) == -EINVAL, -EINVAL, "null");
    EXPECT("set-u64-on-string-kind", o.set(RBD_IMAGE_OPTION_DATA_POOL, uint64_t(1)) == -EINVAL, -EINVAL, "null");
    EXPECT("set-string-on-number-kind", o.set(RBD_IMAGE_OPTION_ORDER, std::string("x")) == -EINVAL, -EINVAL, "null");
    bool set = true;
    EXPECT("is-set-bad-name-untouched", o.is_set(99, &set) == -EINVAL && set, -EINVAL, "true");
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("is-set-null-out", o.is_set(RBD_IMAGE_OPTION_ORDER, nullptr) == -EINVAL, -EINVAL, "null");
    }
    int rc = 0;
    uint64_t v = number(o, 99, &rc);
    EXPECT("get-bad-name-untouched", rc == -EINVAL && v == kSentinel, rc, "null");
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      EXPECT("get-u64-null-out", const_cast<const librbd::ImageOptions &>(o).get(RBD_IMAGE_OPTION_ORDER, static_cast<uint64_t *>(nullptr)) == -EINVAL, -EINVAL, "null");
    }
    EXPECT("get-u64-on-string-kind", number(o, RBD_IMAGE_OPTION_DATA_POOL, &rc) == kSentinel && rc == -EINVAL, rc, "null");
    std::string s = "sentinel";
    rc = const_cast<const librbd::ImageOptions &>(o).get(RBD_IMAGE_OPTION_ORDER, &s);
    EXPECT("get-string-on-number-kind-untouched", rc == -EINVAL && s == "sentinel", rc, jstr(s));
    rc = const_cast<const librbd::ImageOptions &>(o).get(RBD_IMAGE_OPTION_DATA_POOL, &s);
    EXPECT("get-string-absent-untouched", rc == -ENOENT && s == "sentinel", rc, jstr(s));
    // stock librbd crashes here (cxx-abi.md section 12); skipped in the stock oracle
    if (!stock_oracle()) {
      rc = const_cast<const librbd::ImageOptions &>(o).get(RBD_IMAGE_OPTION_DATA_POOL, static_cast<std::string *>(nullptr));
      EXPECT("get-string-null-out", rc == -EINVAL, rc, "null");
    }
  }

  // String options, short and heap-allocated values.
  {
    librbd::ImageOptions o;
    EXPECT("set-data-pool", o.set(RBD_IMAGE_OPTION_DATA_POOL, std::string("ec-pool")) == 0, 0, jstr("ec-pool"));
    std::string s = "sentinel";
    int rc = const_cast<const librbd::ImageOptions &>(o).get(RBD_IMAGE_OPTION_DATA_POOL, &s);
    EXPECT("get-data-pool", rc == 0 && s == "ec-pool", rc, jstr(s));
    std::string longname(200, 'p');
    EXPECT("set-data-pool-long", o.set(RBD_IMAGE_OPTION_DATA_POOL, longname) == 0, 0, "null");
    rc = const_cast<const librbd::ImageOptions &>(o).get(RBD_IMAGE_OPTION_DATA_POOL, &s);
    EXPECT("get-data-pool-long", rc == 0 && s == longname, rc, jnum(s.size()));
    EXPECT("set-data-pool-empty", o.set(RBD_IMAGE_OPTION_DATA_POOL, std::string()) == 0, 0, "null");
    rc = const_cast<const librbd::ImageOptions &>(o).get(RBD_IMAGE_OPTION_DATA_POOL, &s);
    EXPECT("get-data-pool-empty", rc == 0 && s.empty(), rc, jstr(s));
    EXPECT("set-journal-pool", o.set(RBD_IMAGE_OPTION_JOURNAL_POOL, std::string("jp")) == 0, 0, "null");
    rc = const_cast<const librbd::ImageOptions &>(o).get(RBD_IMAGE_OPTION_JOURNAL_POOL, &s);
    EXPECT("get-journal-pool", rc == 0 && s == "jp", rc, jstr(s));
  }

  // The rbd_image_options_t constructor shares the caller's map.
  {
    rbd_image_options_t raw;
    rbd_image_options_create(&raw);
    {
      librbd::ImageOptions ref(raw);
      EXPECT("ref-set-visible-in-raw", ref.set(RBD_IMAGE_OPTION_ORDER, uint64_t(20)) == 0, 0, "20");
      uint64_t v = kSentinel;
      int rc = rbd_image_options_get_uint64(raw, RBD_IMAGE_OPTION_ORDER, &v);
      EXPECT("raw-sees-ref-set", rc == 0 && v == 20, rc, jnum(v));
      EXPECT("raw-set-visible-in-ref", rbd_image_options_set_uint64(raw, RBD_IMAGE_OPTION_FEATURES, 3) == 0, 0, "3");
      int rc2 = 0;
      uint64_t f = number(ref, RBD_IMAGE_OPTION_FEATURES, &rc2);
      EXPECT("ref-sees-raw-set", rc2 == 0 && f == 3, rc2, jnum(f));
    }
    // The reference's destructor dropped one reference only: raw is still live.
    uint64_t v = kSentinel;
    int rc = rbd_image_options_get_uint64(raw, RBD_IMAGE_OPTION_ORDER, &v);
    EXPECT("raw-survives-ref-destroy", rc == 0 && v == 20, rc, jnum(v));
    // And the other way: the reference outlives the raw handle's destruction.
    librbd::ImageOptions *ref2 = new librbd::ImageOptions(raw);
    rbd_image_options_destroy(raw);
    int rc2 = 0;
    uint64_t o = number(*ref2, RBD_IMAGE_OPTION_ORDER, &rc2);
    EXPECT("ref-survives-raw-destroy", rc2 == 0 && o == 20, rc2, jnum(o));
    delete ref2;
  }

  // The copy constructor is a deep copy.
  {
    librbd::ImageOptions *a = new librbd::ImageOptions();
    a->set(RBD_IMAGE_OPTION_ORDER, uint64_t(18));
    a->set(RBD_IMAGE_OPTION_DATA_POOL, std::string("dp"));
    librbd::ImageOptions b(*a);
    int rc = 0;
    uint64_t v = number(b, RBD_IMAGE_OPTION_ORDER, &rc);
    EXPECT("copy-carries-number", rc == 0 && v == 18, rc, jnum(v));
    std::string s;
    rc = const_cast<const librbd::ImageOptions &>(b).get(RBD_IMAGE_OPTION_DATA_POOL, &s);
    EXPECT("copy-carries-string", rc == 0 && s == "dp", rc, jstr(s));
    b.set(RBD_IMAGE_OPTION_ORDER, uint64_t(19));
    b.set(RBD_IMAGE_OPTION_FEATURES, uint64_t(1));
    v = number(*a, RBD_IMAGE_OPTION_ORDER, &rc);
    EXPECT("copy-write-not-visible-in-source", rc == 0 && v == 18, rc, jnum(v));
    bool set = true;
    a->is_set(RBD_IMAGE_OPTION_FEATURES, &set);
    EXPECT("copy-new-key-not-in-source", !set, 0, "false");
    delete a;
    v = number(b, RBD_IMAGE_OPTION_ORDER, &rc);
    EXPECT("copy-survives-source-destroy", rc == 0 && v == 19, rc, jnum(v));
  }

  // Many create/destroy cycles (leak and double-free canary under ASan or valgrind).
  for (int i = 0; i < 1000; ++i) {
    librbd::ImageOptions o;
    o.set(RBD_IMAGE_OPTION_ORDER, uint64_t(i % 30));
    librbd::ImageOptions c(o);
    c.clear();
  }
  report("churn", 0, "1000");
  return 0;
}
