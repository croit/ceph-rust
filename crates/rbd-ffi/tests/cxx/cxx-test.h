// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Shared helpers of the C++ ABI consumer tests (doc/spec/rustyrbd/cxx-abi.md section 15 and
// doc/spec/rados-abi/libradosstriper.md section 3.3): one JSON object per
// check, {"t":"<check>","rc":<int>,"val":<json>}, and exit 1 on the first failed check.
#pragma once
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

static inline std::string jstr(const std::string &s) {
  std::string out = "\"";
  for (unsigned char c : s) {
    if (c == '"' || c == '\\') {
      out += '\\';
      out += static_cast<char>(c);
    } else if (c < 0x20 || c >= 0x7f) {
      char buf[8];
      snprintf(buf, sizeof buf, "\\u%04x", c);
      out += buf;
    } else {
      out += static_cast<char>(c);
    }
  }
  return out + "\"";
}

static inline std::string jnum(unsigned long long v) { return std::to_string(v); }

static inline void report(const char *t, long long rc, const std::string &val) {
  printf("{\"t\":\"%s\",\"rc\":%lld,\"val\":%s}\n", t, rc, val.c_str());
  fflush(stdout);
}

// True when running as the stock librbd oracle (internal/rustyrbd/cxx-live-run.sh
// step 5): the checks of doc/spec/rustyrbd/cxx-abi.md section 12 that stock
// librbd crashes on are skipped there (ours answers them, stock does not).
static inline bool stock_oracle() {
  const char *v = getenv("CXX_ORACLE_STOCK");
  return v != nullptr && strcmp(v, "1") == 0;
}

// The condition runs first, so rc and val may read what the checked call produced.
#define EXPECT(t, cond, rc, val)                                                    \
  do {                                                                              \
    const bool expect_ok_ = static_cast<bool>(cond);                                \
    report((t), (rc), (val));                                                       \
    if (!expect_ok_) {                                                              \
      fprintf(stderr, "FAIL %s (%s:%d): %s\n", (t), __FILE__, __LINE__, #cond);     \
      exit(1);                                                                      \
    }                                                                               \
  } while (0)
