# Vendored PQCA libraries

QuantaVirt's ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) are
the [Post-Quantum Cryptography Alliance](https://pqca.org/) implementations,
vendored here unmodified. They replace QuantaVirt's former in-tree versions,
which did not produce standard outputs.

| Directory | Upstream | Version | Commit |
|---|---|---|---|
| `mlkem-native/` | <https://github.com/pq-code-package/mlkem-native> | v2.1.0 | `4d69d6b0358e678e3a694ea1bb8404a41770f68e` |
| `mldsa-native/` | <https://github.com/pq-code-package/mldsa-native> | v2.1.0 | `c9999d77599a9f0f0281ad745ad59a83f177b22c` |
| `slhdsa-c/` | <https://github.com/pq-code-package/slhdsa-c> | main, 2026-12-06 (no release yet) | `4d41884ab277ad7511fdc54123744a565b79b9a1` |

All three are licensed `Apache-2.0 OR ISC OR MIT` (each directory's
`LICENSE`); QuantaVirt uses them under Apache-2.0.

## What is vendored

- **mlkem-native, mldsa-native:** `LICENSE`, `README.md`, `SECURITY.md`, and
  from `mlkem/` (`mldsa/`) the monobuild unit (`*_native.c`, `*_native.h`),
  the default config and `src/`. Left out: `src/native/` and
  `src/fips202/native/` (assembly and intrinsics backends: QuantaVirt uses the
  portable C backend), tests, CBMC and HOL-Light proofs, scripts and examples.
- **slhdsa-c:** the library's `.c` and `.h` files, `LICENSE`, `README.md`,
  `SECURITY.md`. Left out: `slh_prehash.c`/`.h` (HashSLH-DSA; it uses stdio
  and QuantaVirt does not offer pre-hash signing), tests, proofs and tooling.

No vendored file is edited. QuantaVirt's own glue lives in `pqc/`:

| File | Role |
|---|---|
| `pqc/algorithms/mlkem/qv_mlkem_config.h`, `pqc/algorithms/mldsa/qv_mldsa_config.h` | Library configs, generated from upstream's `examples/monolithic_build_multilevel` config: all parameter sets in one translation unit with `static` internals, `qv_mlkem`/`qv_mldsa` symbol prefix, randomness from `qv_pqc_randombytes()`, keygen pairwise consistency test on |
| `pqc/algorithms/{mlkem,mldsa}/*_pqca.c` | The monobuild units: include `*_native.c` once per parameter set |
| `pqc/algorithms/{mlkem,mldsa,slhdsa}/*_api.c` | The QuantaVirt API (`pqc/include/pqc/*.h`) over the libraries |
| `pqc/algorithms/slhdsa/qv_slhdsa_namespace.h` | Force-included into slhdsa-c: renames its generic hash symbols (`sha3_update`, `keccak_f1600`, ...) to `qv_slh_*`, which would otherwise collide with `pqc/crypto/sha3.c` |
| `pqc/rng/pqc_randombytes.c` | `qv_pqc_randombytes()`: QRNG/DRBG or RDSEED/RDRAND in the kernel, `getrandom()`/`BCryptGenRandom` on a host; fails closed |

Compiled this way, the libraries need only `memcpy`, `memset`, `memmove`,
`memcmp` and `qv_pqc_randombytes` from their environment, so the same code
links into the freestanding kernel and into the host tools
(`pqc/pqc-host.mk`).

## Verification

`tests/compliance/acvp/test_acvp_kat.c` runs NIST ACVP-Server vectors
(`usnistgov/ACVP-Server` commit `975de31eb83d87039ec88934fdc47d8c312b892d`,
release 1.1.0.43) for ML-KEM keyGen/encap/decap, ML-DSA keyGen/sigGen/sigVer
and SLH-DSA keyGen/sigGen/sigVer through QuantaVirt's API, as the blocking
"NIST Compliance Tests" CI step. `scripts/crypto/gen-acvp-kat.py` regenerates
the vector header. The kernel's power-on self-tests (`pqc/fips/fips_kat.c`)
check fixed-seed known answers from the same code.

## Updating

```sh
# edit the commits at the top of the script, then:
scripts/crypto/vendor-pqca.sh
git diff --stat -- third_party/pqca pqc/algorithms
```

The script fetches the pinned commits, copies the files listed above and
regenerates the two configs and the namespace header. Rebuild and run the
ACVP test before committing; the FIPS self-test digests must not change for
the same standard.
