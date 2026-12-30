#!/bin/sh
# ===========================================================================
# quantavirt package: pre-remove (deb prerm / rpm %preun)
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
#
# Stops and disables the services only when the package is really being
# removed: deb "remove", rpm "0". Upgrades (deb "upgrade", rpm "1") leave them
# running; postinstall restarts them.
# ===========================================================================
set -e

case "${1:-}" in
    remove|0)
        if [ -d /run/systemd/system ]; then
            systemctl disable --now quantacenterd.service quantavirt-agent.service \
                >/dev/null 2>&1 || true
            # Last: the agent wants it.
            systemctl disable --now quantavirt-fence-watchdog.service \
                >/dev/null 2>&1 || true
            if pgrep -f '^[^ ]*qemu-system[^ ]* .*/var/lib/quantavirt/vms/' >/dev/null 2>&1; then
                echo "quantavirt: this host's VMs keep running, now without an agent."
            fi
        fi
        ;;
esac

exit 0
