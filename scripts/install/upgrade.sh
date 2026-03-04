#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2024-2026 Dyber, Inc. All rights reserved.
#
# QuantaVirt - Type 1 Bare-Metal Hypervisor with Post-Quantum Cryptography
# Upgrade Script

set -euo pipefail

readonly CONFIG_DIR="/etc/quantavirt"
readonly DATA_DIR="/var/lib/quantavirt"
readonly BACKUP_DIR="/var/lib/quantavirt/backups"
readonly MIGRATION_DIR="/usr/share/quantavirt/migrations"

FROM_SOURCE=false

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
  --from-source    Rebuild and install from source
  --help           Show this help message

Upgrades QuantaVirt to the latest available version.
EOF
    exit 0
}

# --- Argument Parsing ---

while [[ $# -gt 0 ]]; do
    case "$1" in
        --from-source) FROM_SOURCE=true; shift ;;
        --help)        usage ;;
        *)             die "Unknown option: $1" ;;
    esac
done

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
            *)                die "Unsupported distribution: ${ID}" ;;
        esac
    else
        die "Cannot detect distribution."
    fi
}

# --- Upgrade Steps ---

get_current_version() {
    if command -v quantavirtd &>/dev/null; then
        CURRENT_VERSION=$(quantavirtd --version 2>/dev/null | grep -oP '\d+\.\d+\.\d+' || echo "unknown")
    else
        CURRENT_VERSION="unknown"
    fi
    log_info "Current version: ${CURRENT_VERSION}"
}

backup_config() {
    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)
    local backup_path="${BACKUP_DIR}/pre-upgrade_${timestamp}"

    mkdir -p "${backup_path}"
    if [[ -d "${CONFIG_DIR}" ]]; then
        cp -a "${CONFIG_DIR}" "${backup_path}/config"
        log_ok "Configuration backed up to ${backup_path}/config"
    fi
    # Back up the database/state if it exists
    if [[ -f "${DATA_DIR}/quantavirt.db" ]]; then
        cp -a "${DATA_DIR}/quantavirt.db" "${backup_path}/quantavirt.db"
        log_ok "Database backed up to ${backup_path}/quantavirt.db"
    fi
    BACKUP_PATH="${backup_path}"
}

stop_running_vms() {
    local running_vms
    running_vms=$(quantavirt vm list --state running --format json 2>/dev/null || echo "[]")
    local count
    count=$(echo "${running_vms}" | jq 'length' 2>/dev/null || echo "0")

    if [[ "${count}" -gt 0 ]]; then
        log_warn "There are ${count} running VM(s). They will be gracefully stopped."
        echo ""
        echo "Running VMs:"
        echo "${running_vms}" | jq -r '.[].name' 2>/dev/null || true
        echo ""
        read -rp "Continue with upgrade? VMs will be stopped. [y/N]: " confirm
        [[ "${confirm}" =~ ^[Yy]$ ]] || die "Upgrade cancelled by user."

        log_info "Stopping running VMs..."
        quantavirt vm stop --all --graceful --timeout 60 2>/dev/null || true
        log_ok "All VMs stopped."
    else
        log_info "No running VMs detected."
    fi
}

stop_service() {
    log_info "Stopping QuantaVirt service..."
    systemctl stop quantavirt.service 2>/dev/null || true
    log_ok "Service stopped."
}

perform_upgrade() {
    if [[ "${FROM_SOURCE}" == true ]]; then
        log_info "Rebuilding from source..."
        local src_dir
        src_dir="$(cd "$(dirname "$0")/../.." && pwd)"
        mkdir -p "${src_dir}/build"
        cd "${src_dir}/build"
        cmake -DCMAKE_BUILD_TYPE=Release ..
        make -j"$(nproc)"
        make install
        log_ok "Built and installed from source."
    else
        log_info "Upgrading via package manager..."
        case "${DISTRO}" in
            debian)
                apt-get update -qq
                apt-get install -y --only-upgrade quantavirt
                ;;
            rhel)
                dnf upgrade -y quantavirt
                ;;
            arch)
                pacman -Syu --noconfirm quantavirt
                ;;
        esac
        log_ok "Package upgraded."
    fi
}

run_migrations() {
    if [[ -d "${MIGRATION_DIR}" ]]; then
        local applied=0
        for migration in "${MIGRATION_DIR}"/*.sh; do
            [[ -f "${migration}" ]] || continue
            local migration_name
            migration_name=$(basename "${migration}")
            local marker_file="${DATA_DIR}/.migrations/${migration_name}.done"

            if [[ ! -f "${marker_file}" ]]; then
                log_info "Running migration: ${migration_name}"
                bash "${migration}"
                mkdir -p "${DATA_DIR}/.migrations"
                touch "${marker_file}"
                applied=$((applied + 1))
            fi
        done
        if [[ ${applied} -gt 0 ]]; then
            log_ok "Applied ${applied} migration(s)."
        else
            log_info "No new migrations to apply."
        fi
    else
        log_info "No migration directory found; skipping."
    fi
}

restart_service() {
    log_info "Restarting QuantaVirt service..."
    systemctl start quantavirt.service
    log_ok "Service restarted."
}

verify_upgrade() {
    local new_version
    new_version=$(quantavirtd --version 2>/dev/null | grep -oP '\d+\.\d+\.\d+' || echo "unknown")

    if systemctl is-active --quiet quantavirt.service; then
        log_ok "Service is running."
    else
        log_error "Service failed to start. Check: journalctl -u quantavirt -n 50"
        log_warn "Configuration backup is at: ${BACKUP_PATH}"
        exit 1
    fi

    echo ""
    log_ok "Upgrade complete!"
    echo ""
    echo "  Previous version: ${CURRENT_VERSION}"
    echo "  Current version:  ${new_version}"
    echo "  Config backup:    ${BACKUP_PATH}"
    echo ""
    echo "  Verify:  systemctl status quantavirt"
    echo "  Logs:    journalctl -u quantavirt -f"
    echo ""
}

# --- Main ---

main() {
    log_info "QuantaVirt Upgrade"
    echo "========================================="

    detect_distro
    get_current_version
    backup_config
    stop_running_vms
    stop_service
    perform_upgrade
    run_migrations
    restart_service
    verify_upgrade
}

main "$@"
