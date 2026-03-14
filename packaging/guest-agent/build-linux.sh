#!/bin/bash
# ===========================================================================
# QuantaVirt Guest Agent — Linux Package Builder
# File: packaging/guest-agent/build-linux.sh
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
#
# Builds .deb and .rpm packages for the QuantaVirt Guest Agent.
#
# Usage:
#   ./packaging/guest-agent/build-linux.sh [--deb] [--rpm] [--all]
#
# Prerequisites:
#   - Rust toolchain (cargo, rustc)
#   - For .deb: dpkg-deb
#   - For .rpm: rpmbuild
#
# Output:
#   packaging/guest-agent/dist/quantavirt-guest-agent_1.0.0_amd64.deb
#   packaging/guest-agent/dist/quantavirt-guest-agent-1.0.0.x86_64.rpm

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
AGENT_SRC="${PROJECT_ROOT}/tools/quantavirt-guest-agent"
DIST_DIR="${SCRIPT_DIR}/dist"
VERSION="1.0.0"
ARCH="amd64"
RPM_ARCH="x86_64"

BUILD_DEB=false
BUILD_RPM=false

# Parse arguments
if [ $# -eq 0 ] || [ "$1" = "--all" ]; then
    BUILD_DEB=true
    BUILD_RPM=true
else
    while [ $# -gt 0 ]; do
        case "$1" in
            --deb) BUILD_DEB=true ;;
            --rpm) BUILD_RPM=true ;;
            --all) BUILD_DEB=true; BUILD_RPM=true ;;
            *)
                echo "Usage: $0 [--deb] [--rpm] [--all]"
                exit 1
                ;;
        esac
        shift
    done
fi

echo "========================================"
echo " QuantaVirt Guest Agent — Package Builder"
echo " Version: ${VERSION}"
echo "========================================"
echo ""

# Step 1: Build the Rust binary
echo "[1/3] Building guest agent binary..."
cd "${AGENT_SRC}"
cargo build --release
BINARY="${AGENT_SRC}/target/release/quantavirt-guest-agent"

if [ ! -f "${BINARY}" ]; then
    echo "ERROR: Binary not found at ${BINARY}"
    exit 1
fi

echo "  Binary size: $(du -h "${BINARY}" | cut -f1)"
echo "  Binary path: ${BINARY}"
echo ""

mkdir -p "${DIST_DIR}"

# Step 2: Build .deb package
if [ "${BUILD_DEB}" = true ]; then
    echo "[2/3] Building Debian package..."

    DEB_ROOT="${DIST_DIR}/deb-staging"
    DEB_PKG="quantavirt-guest-agent_${VERSION}_${ARCH}"

    rm -rf "${DEB_ROOT}"
    mkdir -p "${DEB_ROOT}/${DEB_PKG}/DEBIAN"
    mkdir -p "${DEB_ROOT}/${DEB_PKG}/usr/sbin"
    mkdir -p "${DEB_ROOT}/${DEB_PKG}/lib/systemd/system"

    # Copy binary
    install -m 0755 "${BINARY}" "${DEB_ROOT}/${DEB_PKG}/usr/sbin/quantavirt-guest-agent"

    # Copy systemd unit
    install -m 0644 "${SCRIPT_DIR}/systemd/quantavirt-guest-agent.service" \
        "${DEB_ROOT}/${DEB_PKG}/lib/systemd/system/quantavirt-guest-agent.service"

    # Create DEBIAN/control
    INSTALLED_SIZE=$(du -sk "${DEB_ROOT}/${DEB_PKG}/usr" | cut -f1)
    cat > "${DEB_ROOT}/${DEB_PKG}/DEBIAN/control" <<EOF
Package: quantavirt-guest-agent
Version: ${VERSION}
Architecture: ${ARCH}
Maintainer: Dyber, Inc. <engineering@dyber.org>
Installed-Size: ${INSTALLED_SIZE}
Depends: systemd
Section: admin
Priority: optional
Homepage: https://github.com/dyber-pqc/quantavirt
Description: QuantaVirt Guest Agent for host-guest communication
 Lightweight daemon for guest VMs on the QuantaVirt hypervisor.
 Provides heartbeat, clean shutdown, time sync, memory/network
 stats, file transfer, command execution, and filesystem
 freeze/thaw via VirtIO Console.
EOF

    # Copy maintainer scripts
    install -m 0755 "${SCRIPT_DIR}/debian/postinst" "${DEB_ROOT}/${DEB_PKG}/DEBIAN/postinst"
    install -m 0755 "${SCRIPT_DIR}/debian/prerm" "${DEB_ROOT}/${DEB_PKG}/DEBIAN/prerm"
    install -m 0755 "${SCRIPT_DIR}/debian/postrm" "${DEB_ROOT}/${DEB_PKG}/DEBIAN/postrm"

    # Build .deb
    dpkg-deb --build --root-owner-group "${DEB_ROOT}/${DEB_PKG}" "${DIST_DIR}/${DEB_PKG}.deb"

    echo "  Output: ${DIST_DIR}/${DEB_PKG}.deb"
    echo "  Size:   $(du -h "${DIST_DIR}/${DEB_PKG}.deb" | cut -f1)"
    echo ""

    # Cleanup staging
    rm -rf "${DEB_ROOT}"
fi

# Step 3: Build .rpm package
if [ "${BUILD_RPM}" = true ]; then
    echo "[3/3] Building RPM package..."

    RPM_ROOT="${DIST_DIR}/rpm-staging"

    rm -rf "${RPM_ROOT}"
    mkdir -p "${RPM_ROOT}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

    # Create tarball for rpmbuild
    TARBALL_DIR="quantavirt-guest-agent-${VERSION}"
    TARBALL_PATH="${RPM_ROOT}/SOURCES/${TARBALL_DIR}.tar.gz"

    cd "${PROJECT_ROOT}"
    tar czf "${TARBALL_PATH}" \
        --transform "s,^,${TARBALL_DIR}/," \
        tools/quantavirt-guest-agent/ \
        packaging/guest-agent/systemd/ \
        LICENSE \
        README.md

    # Copy spec file
    cp "${SCRIPT_DIR}/rpm/quantavirt-guest-agent.spec" "${RPM_ROOT}/SPECS/"

    # Build RPM
    rpmbuild --define "_topdir ${RPM_ROOT}" \
        -bb "${RPM_ROOT}/SPECS/quantavirt-guest-agent.spec"

    # Move output
    RPM_FILE=$(find "${RPM_ROOT}/RPMS" -name "*.rpm" -type f | head -1)
    if [ -n "${RPM_FILE}" ]; then
        cp "${RPM_FILE}" "${DIST_DIR}/"
        echo "  Output: ${DIST_DIR}/$(basename "${RPM_FILE}")"
        echo "  Size:   $(du -h "${RPM_FILE}" | cut -f1)"
    else
        echo "  WARNING: RPM build completed but no .rpm found"
        echo "  Check ${RPM_ROOT}/RPMS/ for output"
    fi
    echo ""

    # Cleanup staging
    rm -rf "${RPM_ROOT}"
fi

echo "========================================"
echo " Build complete!"
echo " Packages in: ${DIST_DIR}/"
ls -lh "${DIST_DIR}/"*.{deb,rpm} 2>/dev/null || true
echo "========================================"
