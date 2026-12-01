// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// The harness's negative control (internal/rustyrbd/cxx-abi-test.sh): this test
// MUST fail. The harness reports it as an expected failure; if it ever
// passes, the harness masks real failures and the whole run is broken
// (exit 4).
#include "cxx-test.h"

int main() {
  EXPECT("negative-control-must-fail", false, 0, "null");
  return 0;
}
