// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Compiles the vendored PQCA ML-KEM / ML-DSA (third_party/pqca) the same
// way the hypervisor does (pqc/CMakeLists.txt): one monobuild unit per
// library, all parameter sets, `qv_` symbol prefix, randomness from
// pqc/rng/pqc_randombytes.c.

use std::path::PathBuf;

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let pqca = root.join("third_party/pqca");
    let alg = root.join("pqc/algorithms");

    let mut b = cc::Build::new();
    b.file(alg.join("mlkem/mlkem_pqca.c"))
        .file(alg.join("mldsa/mldsa_pqca.c"))
        .file(root.join("pqc/rng/pqc_randombytes.c"))
        .include(pqca.join("mlkem-native/mlkem"))
        .include(alg.join("mlkem"))
        .include(pqca.join("mldsa-native/mldsa"))
        .include(alg.join("mldsa"))
        .warnings(false);
    // The two units include their library's sources by path relative to
    // themselves and name their own config (MLK_/MLD_CONFIG_FILE), so one
    // include list serves both.
    b.compile("qvpqca");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-lib=bcrypt");
    }
    println!("cargo:rerun-if-changed={}", pqca.display());
    println!("cargo:rerun-if-changed={}", alg.join("mlkem").display());
    println!("cargo:rerun-if-changed={}", alg.join("mldsa").display());
    println!(
        "cargo:rerun-if-changed={}",
        root.join("pqc/rng/pqc_randombytes.c").display()
    );
}
