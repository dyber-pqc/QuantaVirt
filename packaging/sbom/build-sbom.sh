#!/usr/bin/env bash
# ===========================================================================
# Generate the QuantaVirt release SBOM (CycloneDX 1.5, JSON).
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
#
# Usage: bash packaging/sbom/build-sbom.sh [OUTPUT_DIR]     # default: dist/sbom
# Output: OUTPUT_DIR/quantavirt-<VERSION>.cdx.json
#
# Covers:
#   - every Rust workspace crate the release ships (quantavirt-gui is not
#     built for releases and is left out) and its full dependency graph from
#     Cargo.lock, for all target platforms (Linux x86_64/ARM64 and Windows
#     share one SBOM), via cargo-cyclonedx at a pinned version;
#   - the C libraries vendored in third_party/pqca, from
#     packaging/sbom/vendored-c.cdx.json (checked against VENDOR.md).
# cargo-cyclonedx writes one file next to each crate's Cargo.toml; they are
# deleted after merging.
# ===========================================================================
set -euo pipefail

CARGO_CYCLONEDX_VERSION="0.5.9"
EXCLUDE_CRATES=(quantavirt-gui)
TMPNAME="qv-crate-sbom"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
OUT="${1:-dist/sbom}"
VERSION="$(tr -d ' \t\r\n' < VERSION)"

if ! cargo cyclonedx --version 2>/dev/null | grep -q " ${CARGO_CYCLONEDX_VERSION}\$"; then
    cargo install --locked cargo-cyclonedx --version "$CARGO_CYCLONEDX_VERSION"
fi

cleanup() { find . -path ./target -prune -o -name "${TMPNAME}.json" -type f -exec rm -f {} + ; }
trap cleanup EXIT
cleanup

cargo cyclonedx --format json --spec-version 1.5 --target all \
    --override-filename "$TMPNAME"

mapfile -t boms < <(find . -path ./target -prune -o -name "${TMPNAME}.json" -type f -print | sort)
[ "${#boms[@]}" -gt 0 ] || { echo "::error::cargo-cyclonedx produced no SBOMs" >&2; exit 1; }

exclude_args=()
for c in "${EXCLUDE_CRATES[@]}"; do exclude_args+=(--exclude "$c"); done

python3 packaging/sbom/merge_sbom.py \
    --version "$VERSION" \
    --vendored packaging/sbom/vendored-c.cdx.json \
    --vendor-md third_party/pqca/VENDOR.md \
    --repo-root . \
    --tool-version "$CARGO_CYCLONEDX_VERSION" \
    "${exclude_args[@]}" \
    --output "$OUT/quantavirt-${VERSION}.cdx.json" \
    "${boms[@]}"
