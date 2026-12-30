#!/bin/sh
# ===========================================================================
# quantavirt package: post-install (deb postinst / rpm %post)
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
#
# Runs on install and on upgrade, so every step is idempotent. Creates the
# same service account and directories as installer/linux/install.sh.
# Arguments: deb "configure <old-version>" / rpm "1" (install) or "2" (upgrade).
# ===========================================================================
set -e

case "${1:-}" in
    abort-upgrade|abort-remove|abort-deconfigure) exit 0 ;;
esac

# --- service account --------------------------------------------------------
if ! getent group quantavirt >/dev/null 2>&1; then
    groupadd --system quantavirt
fi
if ! getent passwd quantavirt >/dev/null 2>&1; then
    nologin=/usr/sbin/nologin
    [ -x "$nologin" ] || nologin=/sbin/nologin
    useradd --system --gid quantavirt --home-dir /var/lib/quantavirt \
        --no-create-home --shell "$nologin" \
        --comment "QuantaVirt service account" quantavirt
fi

# --- directories ------------------------------------------------------------
# /etc/quantavirt: root-owned, readable by the service group (the configs must
# not be writable by the daemon that reads them).
# /etc/quantavirt/tls: quantacenterd writes its generated certificate here.
mkdir_owned() {  # mode owner:group dir
    mkdir -p "$3"
    chown "$2" "$3"
    chmod "$1" "$3"
}
mkdir_owned 0750 root:quantavirt       /etc/quantavirt
mkdir_owned 0700 quantavirt:quantavirt /etc/quantavirt/tls
mkdir_owned 0750 quantavirt:quantavirt /var/lib/quantavirt
mkdir_owned 0750 quantavirt:quantavirt /var/lib/quantavirt/disks
mkdir_owned 0750 quantavirt:quantavirt /var/lib/quantavirt/images
mkdir_owned 0750 quantavirt:quantavirt /var/log/quantavirt

# --- configuration permissions ---------------------------------------------
# quantacenterd runs as quantavirt and must read its config; the agent runs as
# root and its config holds the agent API token.
if [ -f /etc/quantavirt/quantacenter.toml ]; then
    chown root:quantavirt /etc/quantavirt/quantacenter.toml
    chmod 0640 /etc/quantavirt/quantacenter.toml
fi
if [ -f /etc/quantavirt/agent.toml ]; then
    chown root:root /etc/quantavirt/agent.toml
    chmod 0600 /etc/quantavirt/agent.toml
fi

# --- systemd ----------------------------------------------------------------
# Units are not enabled automatically: quantacenterd needs a database and the
# agent needs a token before either is useful. Running services are restarted
# so an upgrade takes effect.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    # (An agent that is running starts the fence watchdog, if it is new.)
    systemctl try-restart quantavirt-fence-watchdog.service >/dev/null 2>&1 || true
    systemctl try-restart quantacenterd.service quantavirt-agent.service >/dev/null 2>&1 || true
fi

if [ "${1:-}" = "1" ] || { [ "${1:-}" = "configure" ] && [ -z "${2:-}" ]; }; then
    cat <<'EOF'

QuantaVirt is installed (services not started).
  1. Edit /etc/quantavirt/quantacenter.toml (database) and
     /etc/quantavirt/agent.toml ([auth] token; set the same value as
     [agent] token in quantacenter.toml).
  2. systemctl enable --now quantacenterd quantavirt-agent
     (the agent also starts quantavirt-fence-watchdog, which high
     availability relies on)
  3. Log in as admin with the password in
     /var/lib/quantavirt/initial-admin-password (written on first start),
     change it, then delete that file.
QuantaVirt is experimental and not for production use.

EOF
fi

exit 0
