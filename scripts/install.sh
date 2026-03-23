#!/bin/bash
# ===========================================================================
# QuantaVirt Installer — Linux (Ubuntu/Debian)
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
# Usage: sudo bash install.sh
#
# Installs:
#   - quantavirt-agent (host agent daemon)
#   - quantavirt (CLI tool)
#   - quantavirt-keytool (PQC key management)
#   - quantavirt-img (disk image tool)
#   - quantavirt-guest-agent (in-guest agent)
#   - Dyber BIOS firmware
#   - systemd service files
# ===========================================================================

set -e

VERSION="1.0.2.3"
PREFIX="/usr/local"
BINDIR="$PREFIX/bin"
LIBDIR="$PREFIX/lib/quantavirt"
FWDIR="$LIBDIR/firmware"
CONFDIR="/etc/quantavirt"
DATADIR="/var/lib/quantavirt"
LOGDIR="/var/log/quantavirt"
SYSTEMD_DIR="/etc/systemd/system"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

# ---------------------------------------------------------------------------
# Pre-flight checks
# ---------------------------------------------------------------------------

if [ "$(id -u)" -ne 0 ]; then
    error "This installer must be run as root (use: sudo bash install.sh)"
fi

echo ""
echo "  ╔══════════════════════════════════════════════════════╗"
echo "  ║     Dyber QuantaVirt Installer v${VERSION}            ║"
echo "  ║     Post-Quantum Cryptographic Hypervisor            ║"
echo "  ║     Copyright (c) 2024 Dyber, Inc.                   ║"
echo "  ╚══════════════════════════════════════════════════════╝"
echo ""

# Check architecture
ARCH=$(uname -m)
if [ "$ARCH" != "x86_64" ]; then
    error "QuantaVirt requires x86_64 architecture (detected: $ARCH)"
fi

# Check OS
if [ ! -f /etc/os-release ]; then
    error "Cannot detect OS. QuantaVirt requires Ubuntu 22.04+ or Debian 12+."
fi
. /etc/os-release
info "Detected: $PRETTY_NAME ($ARCH)"

# ---------------------------------------------------------------------------
# Create directories
# ---------------------------------------------------------------------------

info "Creating directories..."
mkdir -p "$BINDIR" "$LIBDIR" "$FWDIR" "$CONFDIR" "$DATADIR" "$LOGDIR"
mkdir -p "$DATADIR/disks" "$DATADIR/isos" "$DATADIR/keys"

# ---------------------------------------------------------------------------
# Install binaries
# ---------------------------------------------------------------------------

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"

# Check if pre-built binaries exist
if [ -f "$REPO_ROOT/target/release/quantavirt-agent" ]; then
    RELEASE_DIR="$REPO_ROOT/target/release"
    info "Installing from pre-built release binaries..."
else
    info "Building from source (this may take a few minutes)..."
    cd "$REPO_ROOT"
    cargo build --workspace --release --exclude quantacenter --exclude quantavirt-gui 2>&1 | tail -3
    RELEASE_DIR="$REPO_ROOT/target/release"
fi

# Install Rust binaries
for bin in quantavirt-agent quantavirt quantavirt-keytool quantavirt-img quantavirt-guest-agent; do
    if [ -f "$RELEASE_DIR/$bin" ]; then
        install -m 755 "$RELEASE_DIR/$bin" "$BINDIR/$bin"
        info "  Installed: $BINDIR/$bin"
    else
        warn "  Binary not found: $bin (skipping)"
    fi
done

# ---------------------------------------------------------------------------
# Install firmware
# ---------------------------------------------------------------------------

if [ -f "$REPO_ROOT/firmware/dyber-bios/bios.bin" ]; then
    install -m 644 "$REPO_ROOT/firmware/dyber-bios/bios.bin" "$FWDIR/dyber-bios.bin"
    info "  Installed: $FWDIR/dyber-bios.bin (Dyber BIOS firmware)"
fi

# ---------------------------------------------------------------------------
# Install configuration
# ---------------------------------------------------------------------------

if [ ! -f "$CONFDIR/agent.toml" ]; then
    cat > "$CONFDIR/agent.toml" << 'TOML'
# QuantaVirt Host Agent Configuration
# See: https://docs.dyber.org/quantavirt/agent-config

[system]
hostname = ""  # Auto-detected if empty
data_dir = "/var/lib/quantavirt"

[api]
listen_addr = "0.0.0.0"
listen_port = 8080

[tls]
enabled = true
cert_path = "/etc/quantavirt/tls/cert.pem"
key_path = "/etc/quantavirt/tls/key.pem"

[hypervisor]
# URL of the local QuantaVirt C REST server (if running)
# local_url = "http://127.0.0.1:8081"

[heartbeat]
interval_secs = 30
quantacenter_url = ""  # Set to QuantaCenter address for registration

[pqc]
enabled = true
algorithm = "ml-kem-768"
TOML
    info "  Created: $CONFDIR/agent.toml"
else
    info "  Config exists: $CONFDIR/agent.toml (preserved)"
fi

# ---------------------------------------------------------------------------
# Install systemd service
# ---------------------------------------------------------------------------

cat > "$SYSTEMD_DIR/quantavirt-agent.service" << 'SERVICE'
[Unit]
Description=QuantaVirt Host Agent
Documentation=https://docs.dyber.org/quantavirt
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/quantavirt-agent --config /etc/quantavirt/agent.toml
Restart=always
RestartSec=5
LimitNOFILE=65536
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
SERVICE

info "  Installed: $SYSTEMD_DIR/quantavirt-agent.service"

systemctl daemon-reload
info "  systemd reloaded"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

echo ""
echo "  ╔══════════════════════════════════════════════════════╗"
echo "  ║     Installation Complete!                           ║"
echo "  ╠══════════════════════════════════════════════════════╣"
echo "  ║                                                      ║"
echo "  ║  Binaries:   $BINDIR/quantavirt-*                    ║"
echo "  ║  Config:     $CONFDIR/agent.toml                     ║"
echo "  ║  Data:       $DATADIR/                               ║"
echo "  ║  Firmware:   $FWDIR/dyber-bios.bin                   ║"
echo "  ║  Logs:       $LOGDIR/                                ║"
echo "  ║                                                      ║"
echo "  ║  Start agent:                                        ║"
echo "  ║    sudo systemctl start quantavirt-agent             ║"
echo "  ║    sudo systemctl enable quantavirt-agent            ║"
echo "  ║                                                      ║"
echo "  ║  CLI:                                                ║"
echo "  ║    quantavirt system status                          ║"
echo "  ║    quantavirt vm list                                ║"
echo "  ║                                                      ║"
echo "  ╚══════════════════════════════════════════════════════╝"
echo ""
