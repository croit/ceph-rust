// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// Diagnostic probe for the two librbd-internal feature string symbols (OQ 176
// b): isolates the sret by-value return, the std::ostream vtable write and the
// in-place string construction. Not a step test (no s-prefix, so the harness
// glob skips it); run with internal/rustyrbd/cxx-single-test.sh.
#include <cstdio>
#include <ostream>
#include <sstream>
#include <string>

extern "C" std::string
_ZN6librbd22rbd_features_to_stringB5cxx11EmPSo(unsigned long, std::ostream *);
extern "C" unsigned long
_ZN6librbd24rbd_features_from_stringERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPSo(
    const std::string &, std::ostream *);

int main() {
  // 1: sret + in-place construction, null stream.
  std::string s = _ZN6librbd22rbd_features_to_stringB5cxx11EmPSo(61, nullptr);
  printf("null-stream: %s\n", s.c_str());
  // 2: with a stream (the stream is not written; the return is the contract).
  std::ostringstream ok;
  s = _ZN6librbd22rbd_features_to_stringB5cxx11EmPSo(61, &ok);
  printf("stream: %s | %s\n", s.c_str(), ok.str().c_str());
  // 3: from_string with a diagnostic on the stream.
  std::ostringstream bad;
  unsigned long f =
      _ZN6librbd24rbd_features_from_stringERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPSo(
          "layering,bogus", &bad);
  printf("from: %lu | %s\n", f, bad.str().c_str());
  return 0;
}
