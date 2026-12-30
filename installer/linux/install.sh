#!/usr/bin/env bash
# ===========================================================================
# QuantaVirt Universal Linux Installer
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
#
# Usage: curl -fsSL https://get.dyber.org/quantavirt | bash
#    or: bash install.sh [--version 1.2.0] [--skip-db] [--skip-tls]
# ===========================================================================

set -euo pipefail

QUANTAVIRT_VERSION="${QUANTAVIRT_VERSION:-1.5.0}"
GITHUB_REPO="dyber-pqc/quantavirt"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/quantavirt"
DATA_DIR="/var/lib/quantavirt"
LOG_DIR="/var/log/quantavirt"
TLS_DIR="${CONFIG_DIR}/tls"
SKIP_DB=false
SKIP_TLS=false
SKIP_SIGNATURE=false

# ---------------------------------------------------------------------------
# Color output helpers
# ---------------------------------------------------------------------------
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${CYAN}[INFO]${NC}  $*"; }
ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }
fatal() { error "$@"; exit 1; }

# ---------------------------------------------------------------------------
# Parse arguments
# ---------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)  QUANTAVIRT_VERSION="$2"; shift 2 ;;
        --skip-db)  SKIP_DB=true; shift ;;
        --skip-tls) SKIP_TLS=true; shift ;;
        --no-signature-check) SKIP_SIGNATURE=true; shift ;;
        --help|-h)
            echo "Usage: $0 [--version VERSION] [--skip-db] [--skip-tls] [--no-signature-check]"
            exit 0 ;;
        *) fatal "Unknown option: $1" ;;
    esac
done

# ---------------------------------------------------------------------------
# Root check
# ---------------------------------------------------------------------------
if [[ $EUID -ne 0 ]]; then
    fatal "This installer must be run as root (use sudo)."
fi

# ---------------------------------------------------------------------------
# Detect distribution
# ---------------------------------------------------------------------------
detect_distro() {
    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        DISTRO_ID="${ID}"
        DISTRO_FAMILY="${ID_LIKE:-${ID}}"
    elif [[ -f /etc/redhat-release ]]; then
        DISTRO_ID="rhel"
        DISTRO_FAMILY="rhel"
    elif [[ -f /etc/debian_version ]]; then
        DISTRO_ID="debian"
        DISTRO_FAMILY="debian"
    else
        fatal "Unsupported Linux distribution."
    fi
    info "Detected distribution: ${DISTRO_ID} (family: ${DISTRO_FAMILY})"
}

# ---------------------------------------------------------------------------
# Install system dependencies
# ---------------------------------------------------------------------------
install_deps() {
    info "Installing system dependencies..."
    case "${DISTRO_FAMILY}" in
        *debian*|*ubuntu*)
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -qq
            apt-get install -y -qq curl tar openssl libssl3 ca-certificates \
                systemd qemu-kvm libvirt-daemon-system >/dev/null
            ;;
        *rhel*|*centos*|*fedora*)
            dnf install -y -q curl tar openssl openssl-libs ca-certificates \
                systemd qemu-kvm libvirt >/dev/null 2>&1 \
            || yum install -y -q curl tar openssl openssl-libs ca-certificates \
                systemd qemu-kvm libvirt >/dev/null 2>&1
            ;;
        *suse*|*sles*)
            zypper --non-interactive install -y curl tar openssl libopenssl3 \
                ca-certificates systemd qemu-kvm libvirt >/dev/null
            ;;
        *)
            warn "Unknown distro family '${DISTRO_FAMILY}' — skipping dependency install."
            warn "Ensure openssl, qemu-kvm, and systemd are installed."
            ;;
    esac
    ok "Dependencies installed."
}

# ---------------------------------------------------------------------------
# Download and extract release tarball
# ---------------------------------------------------------------------------
download_release() {
    local arch
    arch="$(uname -m)"
    case "${arch}" in
        x86_64)  arch="x86_64" ;;
        aarch64) arch="aarch64" ;;
        *)       fatal "Unsupported architecture: ${arch}" ;;
    esac

    local tarball="quantavirt-${QUANTAVIRT_VERSION}-${arch}-linux.tar.gz"
    local url="https://github.com/${GITHUB_REPO}/releases/download/v${QUANTAVIRT_VERSION}/${tarball}"

    info "Downloading QuantaVirt v${QUANTAVIRT_VERSION} for ${arch}..."
    local tmpdir
    tmpdir="$(mktemp -d)"
    trap "rm -rf '${tmpdir}'" EXIT

    curl -fSL --progress-bar -o "${tmpdir}/${tarball}" "${url}" \
        || fatal "Download failed. Check version and network connectivity."
    ok "Downloaded ${tarball}"

    # --- Integrity + signature verification (fail closed) -------------------
    local base="https://github.com/${GITHUB_REPO}/releases/download/v${QUANTAVIRT_VERSION}"
    curl -fSL -o "${tmpdir}/SHA256SUMS" "${base}/SHA256SUMS" \
        || fatal "Could not download SHA256SUMS (required for verification)."
    ( cd "${tmpdir}" && grep " ${tarball}\$" SHA256SUMS | sha256sum -c - ) \
        || fatal "Checksum verification FAILED for ${tarball} — refusing to install."
    ok "Checksum verified."

    # SHA256SUMS comes from the same place as the tarball, so the checksum
    # alone proves nothing against a tampered release or mirror: the
    # Sigstore signature is what ties it to this repository's release
    # workflow, run for exactly this version's tag.
    if [[ "${SKIP_SIGNATURE}" == true ]]; then
        warn "--no-signature-check: NOT verifying the release signature. Anyone who"
        warn "can change the release files or the download path can change what"
        warn "gets installed as root."
    elif ! command -v cosign >/dev/null 2>&1; then
        fatal "cosign is required to verify the release signature. Install it" \
              "(https://docs.sigstore.dev/cosign/system_config/installation/) and" \
              "run this again, or pass --no-signature-check to install unverified."
    else
        local identity
        identity="^https://github\.com/dyber-pqc/(?i:quantavirt)/\.github/workflows/release\.yml@refs/tags/v${QUANTAVIRT_VERSION//./\\.}\$"
        curl -fSL -o "${tmpdir}/SHA256SUMS.sig" "${base}/SHA256SUMS.sig" \
            && curl -fSL -o "${tmpdir}/SHA256SUMS.pem" "${base}/SHA256SUMS.pem" \
            && cosign verify-blob \
                --certificate "${tmpdir}/SHA256SUMS.pem" \
                --signature "${tmpdir}/SHA256SUMS.sig" \
                --certificate-identity-regexp "${identity}" \
                --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
                "${tmpdir}/SHA256SUMS" \
            && ok "Signature verified (Sigstore keyless, release.yml at v${QUANTAVIRT_VERSION})." \
            || fatal "Signature verification FAILED — refusing to install."
    fi

    info "Extracting..."
    tar -xzf "${tmpdir}/${tarball}" -C "${tmpdir}"
    ok "Extracted."

    # Install binaries
    for bin in quantavirt quantacenterd quantavirt-agent quantavirt-gui \
               quantavirt-keytool quantavirt-img; do
        if [[ -f "${tmpdir}/${bin}" ]]; then
            install -m 0755 "${tmpdir}/${bin}" "${INSTALL_DIR}/${bin}"
            ok "Installed ${INSTALL_DIR}/${bin}"
        fi
    done
}

# ---------------------------------------------------------------------------
# Create user and directories
# ---------------------------------------------------------------------------
setup_user_and_dirs() {
    info "Creating quantavirt system user..."
    if ! id -u quantavirt &>/dev/null; then
        useradd --system --home-dir "${DATA_DIR}" --shell /usr/sbin/nologin \
                --comment "QuantaVirt service account" quantavirt
        ok "Created user 'quantavirt'."
    else
        ok "User 'quantavirt' already exists."
    fi

    info "Creating directories..."
    install -d -m 0750 -o quantavirt -g quantavirt "${CONFIG_DIR}"
    install -d -m 0700 -o quantavirt -g quantavirt "${TLS_DIR}"
    install -d -m 0750 -o quantavirt -g quantavirt "${DATA_DIR}"
    install -d -m 0750 -o quantavirt -g quantavirt "${DATA_DIR}/disks"
    install -d -m 0750 -o quantavirt -g quantavirt "${DATA_DIR}/images"
    install -d -m 0750 -o quantavirt -g quantavirt "${LOG_DIR}"
    ok "Directories created."
}

# ---------------------------------------------------------------------------
# Install systemd units
# ---------------------------------------------------------------------------
install_services() {
    info "Installing systemd service files..."
    local unitdir="/etc/systemd/system"

    cat > "${unitdir}/quantacenterd.service" <<'UNIT'
# ===========================================================================
# QuantaCenter Management Server — systemd unit
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================

[Unit]
Description=QuantaCenter Management Server
Documentation=https://docs.dyber.org/quantavirt
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=quantavirt
Group=quantavirt
ExecStart=/usr/local/bin/quantacenterd --config /etc/quantavirt/quantacenter.toml
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
WorkingDirectory=/var/lib/quantavirt

# Security hardening
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/quantavirt /var/log/quantavirt /etc/quantavirt/tls
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0027

Environment=QUANTAVIRT_LOG=info
Environment=QUANTAVIRT_LOG_DIR=/var/log/quantavirt

[Install]
WantedBy=multi-user.target
UNIT

    cat > "${unitdir}/quantavirt-agent.service" <<'UNIT'
# ===========================================================================
# QuantaVirt Host Agent — systemd unit
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================

[Unit]
Description=QuantaVirt Host Agent
Documentation=https://docs.dyber.org/quantavirt
After=network-online.target quantavirt-fence-watchdog.service
Wants=network-online.target quantavirt-fence-watchdog.service

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/quantavirt-agent --config /etc/quantavirt/agent.toml
Restart=always
RestartSec=3
LimitNOFILE=65536

# The VMs outlive the agent: stopping, restarting or upgrading it leaves its
# QEMU processes running, and it takes them back when it starts. Only when the
# host shuts down do they go with it. One VM that runs out of memory does not
# stop the agent either.
KillMode=process
OOMPolicy=continue
ExecStopPost=-/bin/sh -c '[ "$$(systemctl is-system-running)" != stopping ] || systemctl kill --signal=SIGTERM quantavirt-agent.service'

# Security hardening. The agent stays root: it opens /dev/kvm (and VFIO
# devices for passthrough), runs QEMU and writes VM disks wherever
# [storage] image_dirs / backup_dirs point, so devices and /home stay
# reachable. Nothing it or QEMU does needs what is taken away here: QEMU
# uses user-mode networking, and the agent writes no sysfs, /proc/sys or
# /etc file except its own TLS certificate.
NoNewPrivileges=yes
ProtectSystem=full
ReadWritePaths=-/etc/quantavirt/tls
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
CapabilityBoundingSet=~CAP_SYS_MODULE CAP_SYS_BOOT CAP_SYS_TIME CAP_SYSLOG CAP_MAC_ADMIN CAP_MAC_OVERRIDE CAP_AUDIT_CONTROL CAP_AUDIT_READ CAP_LINUX_IMMUTABLE CAP_WAKE_ALARM CAP_BLOCK_SUSPEND
UMask=0077

Environment=QUANTAVIRT_LOG=info
Environment=QUANTAVIRT_LOG_DIR=/var/log/quantavirt

[Install]
WantedBy=multi-user.target
UNIT

    cat > "${unitdir}/quantavirt-fence-watchdog.service" <<'UNIT'
# ===========================================================================
# QuantaVirt Fence Watchdog — systemd unit
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# ===========================================================================
#
# Kills this host's HA VMs when the host's cluster lease ends and the agent
# does not do it, so that QuantaCenter can restart them elsewhere. It is a
# service of its own: it must run while the agent hangs, stops or restarts.
# quantavirt-agent.service starts it; it has nothing to do on a host outside
# a cluster.

[Unit]
Description=QuantaVirt Fence Watchdog
Documentation=https://docs.dyber.org/quantavirt
After=local-fs.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/quantavirt-agent --config /etc/quantavirt/agent.toml --fence-watchdog
Restart=always
RestartSec=1

# It has to act on a host that is out of memory or overloaded.
OOMScoreAdjust=-1000
Nice=-10

# Security hardening. It reads the lease file and /proc, writes its sign of
# life beside the lease file, and sends SIGKILL; it needs no network. For
# --hw-watchdog, a drop-in has to set PrivateDevices=no and ExecStart.
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=-/var/lib/quantavirt
PrivateNetwork=yes
PrivateDevices=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
CapabilityBoundingSet=CAP_KILL CAP_DAC_OVERRIDE
UMask=0077

Environment=QUANTAVIRT_LOG=info

[Install]
WantedBy=multi-user.target
UNIT

    systemctl daemon-reload
    ok "systemd units installed."
}

# ---------------------------------------------------------------------------
# Generate default configuration
# ---------------------------------------------------------------------------
generate_config() {
    info "Generating default configuration..."

    if [[ ! -f "${CONFIG_DIR}/quantacenter.toml" ]]; then
        local jwt_secret
        jwt_secret="$(openssl rand -hex 32)"
        cat > "${CONFIG_DIR}/quantacenter.toml" <<EOF
# QuantaCenter configuration — generated by installer
[server]
bind = "0.0.0.0"
port = 8443
tls_cert = "/etc/quantavirt/tls/server.crt"
tls_key = "/etc/quantavirt/tls/server.key"

[database]
url = "sqlite:///var/lib/quantavirt/quantacenter.db"
# For PostgreSQL: url = "postgres://quantavirt:password@localhost/quantavirt"

[auth]
jwt_secret = "${jwt_secret}"
token_expiry_hours = 24

[logging]
level = "info"
file = "/var/log/quantavirt/quantacenterd.log"
EOF
        chown quantavirt:quantavirt "${CONFIG_DIR}/quantacenter.toml"
        chmod 0640 "${CONFIG_DIR}/quantacenter.toml"
        ok "Generated ${CONFIG_DIR}/quantacenter.toml"
    else
        warn "Configuration already exists — skipping."
    fi

    if [[ ! -f "${CONFIG_DIR}/agent.toml" ]]; then
        cat > "${CONFIG_DIR}/agent.toml" <<EOF
# QuantaVirt Agent configuration — generated by installer
[agent]
server_url = "https://localhost:8443"
heartbeat_interval_secs = 10

[logging]
level = "info"
file = "/var/log/quantavirt/agent.log"
EOF
        chmod 0640 "${CONFIG_DIR}/agent.toml"
        ok "Generated ${CONFIG_DIR}/agent.toml"
    fi
}

# ---------------------------------------------------------------------------
# Generate self-signed TLS certificates
# ---------------------------------------------------------------------------
generate_tls() {
    if [[ "${SKIP_TLS}" == "true" ]]; then
        warn "Skipping TLS certificate generation (--skip-tls)."
        return
    fi

    if [[ -f "${TLS_DIR}/server.crt" ]]; then
        warn "TLS certificate already exists — skipping."
        return
    fi

    info "Generating self-signed TLS certificate..."
    openssl req -x509 -newkey rsa:4096 -sha256 -days 365 \
        -nodes -keyout "${TLS_DIR}/server.key" -out "${TLS_DIR}/server.crt" \
        -subj "/CN=quantavirt/O=Dyber Inc/C=US" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
    chown quantavirt:quantavirt "${TLS_DIR}/server.key" "${TLS_DIR}/server.crt"
    chmod 0600 "${TLS_DIR}/server.key"
    chmod 0644 "${TLS_DIR}/server.crt"
    ok "TLS certificate generated (valid 365 days)."
    warn "Replace with a proper certificate for production use."
}

# ---------------------------------------------------------------------------
# Initialize database
# ---------------------------------------------------------------------------
init_database() {
    if [[ "${SKIP_DB}" == "true" ]]; then
        warn "Skipping database initialization (--skip-db)."
        return
    fi

    info "Initializing database..."
    # QuantaCenter uses SQLite by default; initialize with the built-in migrate
    if command -v quantacenterd &>/dev/null; then
        su -s /bin/bash quantavirt -c \
            "quantacenterd --config ${CONFIG_DIR}/quantacenter.toml migrate" 2>/dev/null \
            || warn "Database migration command not available — will auto-migrate on first start."
    fi
    ok "Database initialized."
}

# ---------------------------------------------------------------------------
# Enable and start services
# ---------------------------------------------------------------------------
start_services() {
    info "Enabling and starting services..."
    systemctl enable --now quantacenterd.service
    systemctl enable --now quantavirt-fence-watchdog.service
    systemctl enable --now quantavirt-agent.service
    ok "Services started."
}

# ---------------------------------------------------------------------------
# Print summary
# ---------------------------------------------------------------------------
print_summary() {
    local ip
    ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    ip="${ip:-127.0.0.1}"

    echo ""
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN} QuantaVirt v${QUANTAVIRT_VERSION} installed successfully${NC}"
    echo -e "${GREEN}========================================${NC}"
    echo ""
    echo "  Web UI:       https://${ip}:8443"
    echo "  API endpoint: https://${ip}:8443/api/v1"
    echo ""
    echo "  First login: user 'admin'. QuantaCenter writes its random password,"
    echo "  on first start, to /var/lib/quantavirt/initial-admin-password"
    echo "  (readable by root and the quantavirt user only)."
    echo ""
    echo -e "  ${YELLOW}Change the password immediately, then delete that file:${NC}"
    echo "    quantavirt user passwd admin"
    echo ""
    echo "  Config:   ${CONFIG_DIR}/"
    echo "  Data:     ${DATA_DIR}/"
    echo "  Logs:     ${LOG_DIR}/"
    echo ""
    echo "  Service status:"
    echo "    systemctl status quantacenterd"
    echo "    systemctl status quantavirt-agent"
    echo "    systemctl status quantavirt-fence-watchdog"
    echo ""
    echo "  Documentation: https://docs.dyber.org/quantavirt"
    echo ""
}

# ---------------------------------------------------------------------------
# Splash banner (Dyber Shield Duck)
# ---------------------------------------------------------------------------
banner() {
    echo ""
    echo -e "${CYAN}  =====================================================${NC}"
    echo -e "        ${YELLOW}__${NC}"
    echo -e "      ${YELLOW}<(o )___${NC}     ${GREEN}QuantaVirt${NC}  Post-Quantum Hypervisor"
    echo -e "      ${YELLOW} ( ._> /${NC}     Dyber, Inc.   dyber.org"
    echo -e "        ${YELLOW}~~~~${NC}       Installer  v${QUANTAVIRT_VERSION}"
    echo -e "${CYAN}  =====================================================${NC}"
    echo ""
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    banner

    detect_distro
    install_deps
    download_release
    setup_user_and_dirs
    install_services
    generate_config
    generate_tls
    init_database
    start_services
    print_summary
}

main "$@"
