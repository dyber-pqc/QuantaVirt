# Third-party code

| Directory | Contents |
|---|---|
| `pqca/` | **Vendored, built into QuantaVirt.** The PQCA implementations of ML-KEM (mlkem-native), ML-DSA (mldsa-native) and SLH-DSA (slhdsa-c). Pinned commits, licences and how to update: [`pqca/VENDOR.md`](pqca/VENDOR.md). |
| `liboqs/`, `mbedtls/`, `zlib/`, `lz4/`, `pixman/`, `spice/`, `dtc/` | Empty placeholders (`.gitkeep` only). Nothing in the build uses them. liboqs is optional: `pqc/CMakeLists.txt` uses an installed liboqs found by pkg-config, if any, only for its adapter in `pqc/oqs/`. |

These are not git submodules; the repository's only submodule is
`tools/quantavnc`.
