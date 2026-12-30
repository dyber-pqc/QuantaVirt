#!/usr/bin/env bash
# ===========================================================================
# Smoke-test the quantavirt .rpm in a Fedora container (needs docker).
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
#
# Usage: bash packaging/linux/smoke-test-rpm.sh dist/packages/quantavirt-<ver>-1.x86_64.rpm
#
# Installs the package with dnf (which resolves its dependencies), checks
# files, config marking, the service account, directories and --version,
# then removes it. systemd is not running in the container, so the unit
# start test is covered by the .deb smoke test only.
# ===========================================================================
set -euo pipefail

RPM="$(realpath "${1:?usage: smoke-test-rpm.sh PACKAGE.rpm}")"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="$(tr -d ' \t\r\n' < "$ROOT/VERSION")"
# Any current Fedora works: the binaries need glibc 2.28 or newer.
IMAGE="${QV_RPM_TEST_IMAGE:-fedora:43}"

docker run --rm \
    -e VERSION="$VERSION" \
    -v "$RPM:/tmp/quantavirt.rpm:ro" \
    "$IMAGE" bash -euo pipefail -c '
fail() { echo "::error::rpm smoke test: $*" >&2; exit 1; }
pass() { echo "ok - $*"; }

dnf install -y -q --setopt=install_weak_deps=False /tmp/quantavirt.rpm
rpmver="$(rpm -q --qf "%{VERSION}-%{RELEASE}" quantavirt)"
[ "$rpmver" = "${VERSION/-/\~}-1" ] || fail "package version $rpmver, expected ${VERSION}-1"
pass "installed quantavirt $rpmver"

for f in /usr/bin/quantacenterd /usr/bin/quantavirt-agent /usr/bin/quantavirt; do
    [ -x "$f" ] || fail "$f missing or not executable"
done
for u in quantacenterd quantavirt-agent; do
    grep -q "^ExecStart=/usr/bin/$u " "/usr/lib/systemd/system/$u.service" || fail "$u.service missing or wrong ExecStart"
done
grep -q "^ExecStart=/usr/bin/quantavirt-agent .*--fence-watchdog" \
    /usr/lib/systemd/system/quantavirt-fence-watchdog.service || fail "fence watchdog unit missing or wrong ExecStart"
pass "binaries and unit files present"

cfg="$(rpm -qc quantavirt)"
for f in /etc/quantavirt/quantacenter.toml /etc/quantavirt/agent.toml; do
    [ -f "$f" ] || fail "$f missing"
    grep -qx "$f" <<<"$cfg" || fail "$f is not marked %config"
done
pass "config files present and marked %config"

getent passwd quantavirt >/dev/null || fail "user quantavirt missing"
for spec in "/etc/quantavirt root:quantavirt 750" "/etc/quantavirt/tls quantavirt:quantavirt 700" \
            "/etc/quantavirt/quantacenter.toml root:quantavirt 640" "/etc/quantavirt/agent.toml root:root 600" \
            "/var/lib/quantavirt quantavirt:quantavirt 750" "/var/lib/quantavirt/disks quantavirt:quantavirt 750" \
            "/var/lib/quantavirt/images quantavirt:quantavirt 750" "/var/log/quantavirt quantavirt:quantavirt 750"; do
    set -- $spec
    got="$(stat -c "%U:%G %a" "$1")" || fail "$1 missing"
    [ "$got" = "$2 $3" ] || fail "$1 is $got, expected $2 $3"
done
pass "service account and directories"

for b in quantacenterd quantavirt-agent; do
    got="$("$b" --version)"
    [ "$got" = "$b $VERSION" ] || fail "\"$b --version\" printed \"$got\", expected \"$b $VERSION\""
done
pass "quantacenterd and quantavirt-agent report $VERSION"
got="$(quantavirt --version)"
[ "$got" = "quantavirt $VERSION" ] || fail "\"quantavirt --version\" printed \"$got\", expected \"quantavirt $VERSION\""
pass "quantavirt CLI reports $VERSION"

dnf remove -y -q quantavirt
[ ! -e /usr/bin/quantacenterd ] || fail "binary left after remove"
[ -d /var/lib/quantavirt ] || fail "/var/lib/quantavirt deleted (VM data must survive removal)"
pass "remove"
echo "rpm smoke test passed"
'
