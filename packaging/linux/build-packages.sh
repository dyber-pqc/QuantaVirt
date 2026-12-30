#!/usr/bin/env bash
# ===========================================================================
# Build the quantavirt .deb and .rpm with nFPM.
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
#
# Usage (from anywhere; works on the repository root):
#   bash packaging/linux/build-binaries.sh      # AlmaLinux 8 build (glibc 2.28)
#   bash packaging/linux/build-packages.sh [OUTPUT_DIR]     # default: dist/packages
#
# Linux x86_64 only. The package version comes from the VERSION file; the
# script fails if the Cargo workspace version disagrees with it. nFPM is
# downloaded at a pinned version and checked against a pinned SHA-256 unless
# an nfpm of that exact version is already on PATH.
# ===========================================================================
set -euo pipefail

NFPM_VERSION="2.48.0"
NFPM_SHA256="6d7f9a28b2f397934403950fcbba83f598b08d02edbe79a0815b3b4897341750" # nfpm_2.48.0_Linux_x86_64.tar.gz

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
OUT="${1:-dist/packages}"
WORK="target/packaging"
BINS=(quantacenterd quantavirt-agent quantavirt)

die() { echo "::error::$*" >&2; exit 1; }

[ "$(uname -s)-$(uname -m)" = "Linux-x86_64" ] || die "build-packages.sh builds x86_64 Linux packages and must run on x86_64 Linux"

# --- version ----------------------------------------------------------------
QV_VERSION="$(tr -d ' \t\r\n' < VERSION)"
[[ "$QV_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] \
    || die "VERSION ('$QV_VERSION') is not MAJOR.MINOR.PATCH[-PRERELEASE]"
CARGO_VERSION="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n1)"
[ "$CARGO_VERSION" = "$QV_VERSION" ] \
    || die "Cargo.toml [workspace.package] version ($CARGO_VERSION) != VERSION ($QV_VERSION); the binaries would report the wrong version"

# --- binaries ---------------------------------------------------------------
for b in "${BINS[@]}"; do
    [ -x "target/release/$b" ] || die "target/release/$b missing: run cargo build --release --locked -p quantacenter -p quantavirt-agent -p quantavirt-cli"
done

# The package dependency lists in nfpm.yaml cover glibc and libgcc_s only.
# Fail if a binary starts linking anything else, so the lists are updated.
needed="$(for b in "${BINS[@]}"; do
    readelf -d "target/release/$b" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p'
done | sort -u)"
echo "Shared libraries needed:"; echo "$needed" | sed 's/^/  /'
unexpected="$(echo "$needed" | grep -Ev '^(libc\.so\.6|libm\.so\.6|libgcc_s\.so\.1|libpthread\.so\.0|libdl\.so\.2|librt\.so\.1|ld-linux-x86-64\.so\.2)$' || true)"
[ -z "$unexpected" ] || die "binaries need libraries the package does not depend on: $unexpected (update packaging/linux/nfpm.yaml and this check)"

QV_GLIBC_MIN="$(for b in "${BINS[@]}"; do
    objdump -T "target/release/$b" | grep -o 'GLIBC_[0-9][0-9.]*' || true
done | sed 's/^GLIBC_//' | sort -u -V | tail -n1)"
[ -n "$QV_GLIBC_MIN" ] || die "could not determine the glibc version the binaries need"
echo "Minimum glibc: $QV_GLIBC_MIN"
# QV_GLIBC_MAX (CI sets 2.28): refuse binaries that need a newer glibc, e.g.
# ones built on the host instead of by build-binaries.sh.
if [ -n "${QV_GLIBC_MAX:-}" ] && [ "$(printf '%s
%s
' "$QV_GLIBC_MAX" "$QV_GLIBC_MIN" | sort -V | tail -n1)" != "$QV_GLIBC_MAX" ]; then
    die "binaries need glibc $QV_GLIBC_MIN, newer than QV_GLIBC_MAX=$QV_GLIBC_MAX: build them with packaging/linux/build-binaries.sh"
fi

# --- systemd units ----------------------------------------------------------
# installer/linux/*.service point at /usr/local/bin (where install.sh puts the
# binaries); packages install to /usr/bin.
mkdir -p "$WORK/units"
for u in quantacenterd.service quantavirt-agent.service quantavirt-fence-watchdog.service; do
    sed 's#/usr/local/bin/#/usr/bin/#g' "installer/linux/$u" > "$WORK/units/$u"
    grep -q '^ExecStart=/usr/bin/' "$WORK/units/$u" || die "$u: ExecStart does not point at /usr/bin"
done

# --- nfpm -------------------------------------------------------------------
NFPM=nfpm
if ! command -v nfpm >/dev/null 2>&1 || ! nfpm --version 2>/dev/null | grep -q "GitVersion: *v\?${NFPM_VERSION}\$"; then
    mkdir -p "$WORK/nfpm"
    tarball="$WORK/nfpm/nfpm_${NFPM_VERSION}_Linux_x86_64.tar.gz"
    curl -fsSL --retry 3 -o "$tarball" \
        "https://github.com/goreleaser/nfpm/releases/download/v${NFPM_VERSION}/nfpm_${NFPM_VERSION}_Linux_x86_64.tar.gz"
    echo "${NFPM_SHA256}  ${tarball}" | sha256sum -c - || die "nfpm download does not match the pinned SHA-256"
    tar -xzf "$tarball" -C "$WORK/nfpm" nfpm
    NFPM="$WORK/nfpm/nfpm"
fi

# --- build ------------------------------------------------------------------
export QV_VERSION QV_GLIBC_MIN
mkdir -p "$OUT"
DEB="$OUT/quantavirt_${QV_VERSION}-1_amd64.deb"
RPM="$OUT/quantavirt-${QV_VERSION}-1.x86_64.rpm"
rm -f "$DEB" "$RPM"
"$NFPM" package --config packaging/linux/nfpm.yaml --packager deb --target "$DEB"
"$NFPM" package --config packaging/linux/nfpm.yaml --packager rpm --target "$RPM"

# --- quick static checks ----------------------------------------------------
echo "== $DEB"
dpkg-deb --info "$DEB"
dpkg-deb --contents "$DEB"
[ "$(dpkg-deb --field "$DEB" Version)" = "${QV_VERSION/-/\~}-1" ] || die "$DEB has version $(dpkg-deb --field "$DEB" Version)"
if command -v rpm >/dev/null 2>&1; then
    echo "== $RPM"
    rpm -qip "$RPM"
    rpm -qlvp "$RPM"
    echo "Config files:"; rpm -qcp "$RPM"
    echo "Requires:"; rpm -qp --requires "$RPM"
fi

ls -l "$DEB" "$RPM"
