#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# installer/linux/install.sh embeds the systemd units (it is run on its own,
# piped from the network, so it cannot read installer/linux/*.service). The
# packages use the .service files. Fail if the two copies differ, so that
# hardening added to one is not missing from the other.
set -euo pipefail
cd "$(dirname "$0")/../.."
status=0
for u in quantacenterd.service quantavirt-agent.service quantavirt-fence-watchdog.service; do
    embedded=$(awk -v start="    cat > \"\${unitdir}/$u\" <<'UNIT'" '
        $0 == start { on = 1; next }
        on && $0 == "UNIT" { exit }
        on { print }' installer/linux/install.sh)
    if [ -z "$embedded" ]; then
        echo "::error::install.sh does not embed $u"
        status=1
    elif ! diff -u <(tr -d '\r' < "installer/linux/$u") <(printf '%s\n' "$embedded"); then
        echo "::error::install.sh's copy of $u differs from installer/linux/$u"
        status=1
    fi
done
[ "$status" -eq 0 ] && echo "systemd units in install.sh match installer/linux/*.service"
exit "$status"
