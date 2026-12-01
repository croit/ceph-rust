// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
// Feature `verbs`: compile the libibverbs shim against the rdma-core headers of the build environment (a build
// dependency only). Nothing here links rdma-core: the host package's libibverbs.so.1 is resolved at run time by
// rdma::library (adr 0809).
fn main() {
    println!("cargo:rerun-if-changed=csrc/shim.c");
    if std::env::var_os("CARGO_FEATURE_VERBS").is_none() {
        return;
    }
    let mut shim = cc::Build::new();
    if std::env::var_os("CARGO_FEATURE_MEMORY_WINDOWS").is_some() {
        shim.define("FLASHSTORE_MEMORY_WINDOWS", None);
    }
    if std::env::var_os("CARGO_FEATURE_FAULT_INJECT").is_some() {
        shim.define("FLASHSTORE_FAULT_INJECT", None);
    }
    shim.file("csrc/shim.c").warnings(true).compile("rdmashim");
}
