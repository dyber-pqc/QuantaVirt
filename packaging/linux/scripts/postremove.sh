#!/bin/sh
# ===========================================================================
# quantavirt package: post-remove (deb postrm / rpm %postun)
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
#
# Reloads systemd after the unit files are gone. The quantavirt user,
# /var/lib/quantavirt (VM disks and images), /var/log/quantavirt and
# /etc/quantavirt/tls are deliberately left in place, also on purge: deleting
# them could destroy VM data. Remove them by hand if you need to.
# ===========================================================================
set -e

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

exit 0
