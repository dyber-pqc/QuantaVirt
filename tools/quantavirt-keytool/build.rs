// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
//
// Compiles the vendored PQCA ML-KEM / ML-DSA (third_party/pqca) the same
// way the hypervisor does (pqc/CMakeLists.txt): one monobuild unit per
// library, all parameter sets, `qv_` symbol prefix, randomness from
// pqc/rng/pqc_randombytes.c.

use std::path::{Path, PathBuf};

// Each library is its own compilation with only its own include paths: both
// have a `src/sys.h` etc., and the configs include them by those names.
fn unit(name: &str, src: PathBuf, includes: &[PathBuf]) {
    let mut b = cc::Build::new();
    b.file(src).warnings(false);
    for dir in includes {
        b.include(dir);
    }
    b.compile(name);
}

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let pqca = root.join("third_party/pqca");
    let alg = root.join("pqc/algorithms");
    let rng = root.join("pqc/rng/pqc_randombytes.c");

    unit(
        "qvmlkem",
        alg.join("mlkem/mlkem_pqca.c"),
        &[pqca.join("mlkem-native/mlkem"), alg.join("mlkem")],
    );
    unit(
        "qvmldsa",
        alg.join("mldsa/mldsa_pqca.c"),
        &[pqca.join("mldsa-native/mldsa"), alg.join("mldsa")],
    );
    unit("qvpqcrng", rng.clone(), &[]);

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-lib=bcrypt");
    }
    for p in [
        pqca.as_path(),
        alg.join("mlkem").as_path(),
        alg.join("mldsa").as_path(),
        rng.as_path(),
    ] {
        rerun(p);
    }
}

fn rerun(p: &Path) {
    println!("cargo:rerun-if-changed={}", p.display());
}
