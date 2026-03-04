#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2024-2026 Dyber, Inc. All rights reserved.
#
# QuantaVirt - Type 1 Bare-Metal Hypervisor with Post-Quantum Cryptography
# Installation Script

set -euo pipefail

readonly QUANTAVIRT_VERSION="0.1.0"
readonly QUANTAVIRT_USER="quantavirt"
readonly QUANTAVIRT_GROUP="quantavirt"
readonly CONFIG_DIR="/etc/quantavirt"
readonly DATA_DIR="/var/lib/quantavirt"
readonly LOG_DIR="/var/log/quantavirt"
readonly REPO_URL="https://pkg.quantavirt.io"
readonly MIN_KERNEL_VERSION="5.15"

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
  --from-source    Build and install from source instead of packages
  --help           Show this help message

Requires root privileges. Supports Ubuntu/Debian, Fedora/RHEL, and Arch Linux.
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

# --- Pre-flight Checks ---

check_root() {
    [[ $EUID -eq 0 ]] || die "This script must be run as root (use sudo)."
}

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
        die "Cannot detect distribution (missing /etc/os-release)."
    fi
    log_info "Detected distribution family: ${DISTRO}"
}

check_cpu_virt() {
    if grep -qE '(vmx|svm)' /proc/cpuinfo; then
        log_ok "CPU virtualization extensions detected."
    else
        die "CPU virtualization (VT-x/AMD-V) not found. Enable it in BIOS/UEFI."
    fi
}

check_kernel_version() {
    local current
    current=$(uname -r | cut -d'-' -f1)
    if [[ "$(printf '%s\n' "${MIN_KERNEL_VERSION}" "${current}" | sort -V | head -n1)" == "${MIN_KERNEL_VERSION}" ]]; then
        log_ok "Kernel version ${current} meets minimum requirement (${MIN_KERNEL_VERSION})."
    else
        die "Kernel version ${current} is below minimum ${MIN_KERNEL_VERSION}."
    fi
}

# --- Installation Steps ---

install_dependencies() {
    log_info "Installing dependencies for ${DISTRO}..."
    case "${DISTRO}" in
        debian)
            apt-get update -qq
            apt-get install -y -qq build-essential cmake pkg-config \
                libssl-dev liboqs-dev libvirt-dev qemu-utils \
                bridge-utils iproute2 curl jq
            ;;
        rhel)
            dnf install -y gcc gcc-c++ cmake pkgconf-pkg-config \
                openssl-devel liboqs-devel libvirt-devel qemu-img \
                bridge-utils iproute curl jq
            ;;
        arch)
            pacman -Syu --noconfirm base-devel cmake pkg-config \
                openssl liboqs libvirt qemu-base \
                bridge-utils iproute2 curl jq
            ;;
    esac
    log_ok "Dependencies installed."
}

build_from_source() {
    log_info "Building QuantaVirt from source..."
    local src_dir
    src_dir="$(cd "$(dirname "$0")/../.." && pwd)"
    mkdir -p "${src_dir}/build"
    cd "${src_dir}/build"
    cmake -DCMAKE_BUILD_TYPE=Release ..
    make -j"$(nproc)"
    make install
    log_ok "Built and installed from source."
}

install_from_packages() {
    log_info "Installing QuantaVirt packages..."
    case "${DISTRO}" in
        debian)
            curl -fsSL "${REPO_URL}/gpg.key" | gpg --dearmor -o /usr/share/keyrings/quantavirt.gpg
            echo "deb [signed-by=/usr/share/keyrings/quantavirt.gpg] ${REPO_URL}/apt stable main" \
                > /etc/apt/sources.list.d/quantavirt.list
            apt-get update -qq
            apt-get install -y -qq quantavirt
            ;;
        rhel)
            cat > /etc/yum.repos.d/quantavirt.repo <<REPO
[quantavirt]
name=QuantaVirt Repository
baseurl=${REPO_URL}/rpm
enabled=1
gpgcheck=1
gpgkey=${REPO_URL}/gpg.key
REPO
            dnf install -y quantavirt
            ;;
        arch)
            # AUR-style installation
            curl -fsSL "${REPO_URL}/arch/quantavirt-${QUANTAVIRT_VERSION}.pkg.tar.zst" -o /tmp/quantavirt.pkg.tar.zst
            pacman -U --noconfirm /tmp/quantavirt.pkg.tar.zst
            rm -f /tmp/quantavirt.pkg.tar.zst
            ;;
    esac
    log_ok "Packages installed."
}

create_user_and_group() {
    if ! getent group "${QUANTAVIRT_GROUP}" > /dev/null 2>&1; then
        groupadd --system "${QUANTAVIRT_GROUP}"
        log_info "Created group: ${QUANTAVIRT_GROUP}"
    fi
    if ! id "${QUANTAVIRT_USER}" > /dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin \
            -g "${QUANTAVIRT_GROUP}" "${QUANTAVIRT_USER}"
        log_info "Created user: ${QUANTAVIRT_USER}"
    fi
    log_ok "User and group ready."
}

create_directories() {
    mkdir -p "${CONFIG_DIR}" "${DATA_DIR}" "${LOG_DIR}"
    chown "${QUANTAVIRT_USER}:${QUANTAVIRT_GROUP}" "${DATA_DIR}" "${LOG_DIR}"
    chmod 750 "${DATA_DIR}" "${LOG_DIR}"
    chmod 755 "${CONFIG_DIR}"
    log_ok "Directories created."
}

install_systemd_service() {
    cat > /etc/systemd/system/quantavirt.service <<SERVICE
[Unit]
Description=QuantaVirt Hypervisor Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=${QUANTAVIRT_USER}
Group=${QUANTAVIRT_GROUP}
ExecStart=/usr/local/bin/quantavirtd --config ${CONFIG_DIR}/quantavirt.toml
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
LimitMEMLOCK=infinity

[Install]
WantedBy=multi-user.target
SERVICE
    systemctl daemon-reload
    log_ok "Systemd service installed."
}

enable_and_start_service() {
    systemctl enable quantavirt.service
    systemctl start quantavirt.service
    log_ok "Service enabled and started."
}

# --- Main ---

main() {
    log_info "QuantaVirt ${QUANTAVIRT_VERSION} Installer"
    echo "========================================="

    check_root
    detect_distro
    check_cpu_virt
    check_kernel_version

    install_dependencies

    if [[ "${FROM_SOURCE}" == true ]]; then
        build_from_source
    else
        install_from_packages
    fi

    create_user_and_group
    create_directories
    install_systemd_service
    enable_and_start_service

    echo ""
    log_ok "QuantaVirt ${QUANTAVIRT_VERSION} installed successfully!"
    echo ""
    echo "Next steps:"
    echo "  1. Edit configuration:  sudo vim ${CONFIG_DIR}/quantavirt.toml"
    echo "  2. Check service status: systemctl status quantavirt"
    echo "  3. View logs:            journalctl -u quantavirt -f"
    echo "  4. Create your first VM: quantavirt vm create --name my-vm --vcpus 2 --memory 2048"
    echo ""
}

main "$@"
