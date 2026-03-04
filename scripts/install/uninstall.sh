#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2024-2026 Dyber, Inc. All rights reserved.
#
# QuantaVirt - Type 1 Bare-Metal Hypervisor with Post-Quantum Cryptography
# Uninstallation Script

set -euo pipefail

readonly QUANTAVIRT_USER="quantavirt"
readonly QUANTAVIRT_GROUP="quantavirt"
readonly CONFIG_DIR="/etc/quantavirt"
readonly DATA_DIR="/var/lib/quantavirt"
readonly LOG_DIR="/var/log/quantavirt"

PURGE=false

# --- Helper Functions ---

log_info()  { echo -e "\033[1;34m[INFO]\033[0m  $*"; }
log_ok()    { echo -e "\033[1;32m[OK]\033[0m    $*"; }
log_warn()  { echo -e "\033[1;33m[WARN]\033[0m  $*"; }
log_error() { echo -e "\033[1;31m[ERROR]\033[0m $*"; }

die() { log_error "$@"; exit 1; }

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --purge    Remove all data, configuration, logs, user, and group
  --help     Show this help message

Without --purge, configuration and data directories are preserved.
EOF
    exit 0
}

# --- Argument Parsing ---

while [[ $# -gt 0 ]]; do
    case "$1" in
        --purge) PURGE=true; shift ;;
        --help)  usage ;;
        *)       die "Unknown option: $1" ;;
    esac
done

# --- Pre-flight Checks ---

[[ $EUID -eq 0 ]] || die "This script must be run as root (use sudo)."

# --- Detect Distribution ---

detect_distro() {
    if [[ -f /etc/os-release ]]; then
        # shellcheck source=/dev/null
        source /etc/os-release
        case "${ID}" in
            ubuntu|debian)    DISTRO="debian" ;;
            fedora|rhel|centos|rocky|alma) DISTRO="rhel" ;;
            arch|manjaro)     DISTRO="arch" ;;
            *)                DISTRO="unknown" ;;
        esac
    else
        DISTRO="unknown"
    fi
}

# --- Uninstall Steps ---

stop_service() {
    if systemctl is-active --quiet quantavirt.service 2>/dev/null; then
        log_info "Stopping QuantaVirt service..."
        systemctl stop quantavirt.service
    fi
    if systemctl is-enabled --quiet quantavirt.service 2>/dev/null; then
        log_info "Disabling QuantaVirt service..."
        systemctl disable quantavirt.service
    fi
    rm -f /etc/systemd/system/quantavirt.service
    systemctl daemon-reload
    log_ok "Service stopped and removed."
}

remove_packages() {
    log_info "Removing QuantaVirt packages..."
    case "${DISTRO}" in
        debian)
            if dpkg -l quantavirt &>/dev/null; then
                apt-get remove -y --purge quantavirt
                apt-get autoremove -y
            fi
            rm -f /etc/apt/sources.list.d/quantavirt.list
            rm -f /usr/share/keyrings/quantavirt.gpg
            ;;
        rhel)
            if rpm -q quantavirt &>/dev/null; then
                dnf remove -y quantavirt
            fi
            rm -f /etc/yum.repos.d/quantavirt.repo
            ;;
        arch)
            if pacman -Qi quantavirt &>/dev/null; then
                pacman -Rns --noconfirm quantavirt
            fi
            ;;
        *)
            log_warn "Unknown distro; skipping package removal. Remove binaries manually."
            ;;
    esac
    # Remove any locally-installed binaries
    rm -f /usr/local/bin/quantavirtd /usr/local/bin/quantavirt
    log_ok "Packages and binaries removed."
}

purge_data() {
    if [[ "${PURGE}" == true ]]; then
        log_info "Purging data, configuration, and logs..."
        rm -rf "${CONFIG_DIR}" "${DATA_DIR}" "${LOG_DIR}"
        log_ok "Data directories removed."

        log_info "Removing user and group..."
        if id "${QUANTAVIRT_USER}" &>/dev/null; then
            userdel "${QUANTAVIRT_USER}" 2>/dev/null || true
        fi
        if getent group "${QUANTAVIRT_GROUP}" &>/dev/null; then
            groupdel "${QUANTAVIRT_GROUP}" 2>/dev/null || true
        fi
        log_ok "User and group removed."
    fi
}

# --- Main ---

main() {
    log_info "QuantaVirt Uninstaller"
    echo "========================================="

    detect_distro
    stop_service
    remove_packages
    purge_data

    echo ""
    log_ok "QuantaVirt has been uninstalled."
    echo ""
    echo "Summary:"
    echo "  [Removed]    Systemd service unit"
    echo "  [Removed]    QuantaVirt packages and binaries"
    echo "  [Removed]    Package repository configuration"
    if [[ "${PURGE}" == true ]]; then
        echo "  [Removed]    ${CONFIG_DIR} (configuration)"
        echo "  [Removed]    ${DATA_DIR} (data)"
        echo "  [Removed]    ${LOG_DIR} (logs)"
        echo "  [Removed]    User: ${QUANTAVIRT_USER}, Group: ${QUANTAVIRT_GROUP}"
    else
        echo "  [Preserved]  ${CONFIG_DIR} (configuration)"
        echo "  [Preserved]  ${DATA_DIR} (data)"
        echo "  [Preserved]  ${LOG_DIR} (logs)"
        echo "  [Preserved]  User: ${QUANTAVIRT_USER}, Group: ${QUANTAVIRT_GROUP}"
        echo ""
        echo "  To remove all data, re-run with: $(basename "$0") --purge"
    fi
    echo ""
}

main "$@"
