#!/usr/bin/env bash
# ===========================================================================
# Smoke-test the quantavirt .deb on a systemd host (the CI runner).
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
#
# Usage: sudo bash packaging/linux/smoke-test-deb.sh dist/packages/quantavirt_<ver>-1_amd64.deb
#
# Installs the package (it modifies the machine: run it on a throwaway CI
# runner or VM), checks files, config handling, the service account,
# directories, unit files and --version, starts the agent through systemd
# and probes /health, then removes and purges the package.
# ===========================================================================
set -euo pipefail

DEB="$(realpath "${1:?usage: smoke-test-deb.sh PACKAGE.deb}")"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="$(tr -d ' \t\r\n' < "$ROOT/VERSION")"
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

fail() { echo "::error::smoke test: $*" >&2; exit 1; }
pass() { echo "ok - $*"; }

export DEBIAN_FRONTEND=noninteractive
dpkg -s quantavirt >/dev/null 2>&1 && fail "quantavirt is already installed on this machine"

# --- install ----------------------------------------------------------------
apt-get update -qq
apt-get install -y --no-install-recommends "$DEB"
[ "$(dpkg-query -W -f='${Status}' quantavirt)" = "install ok installed" ] || fail "package not installed"
pkgver="$(dpkg-query -W -f='${Version}' quantavirt)"
[ "$pkgver" = "${VERSION/-/\~}-1" ] || fail "package version $pkgver, expected ${VERSION}-1"
pass "installed quantavirt $pkgver"

# --- files ------------------------------------------------------------------
for f in /usr/bin/quantacenterd /usr/bin/quantavirt-agent /usr/bin/quantavirt; do
    [ -x "$f" ] || fail "$f missing or not executable"
done
for u in quantacenterd quantavirt-agent; do
    f="/usr/lib/systemd/system/$u.service"
    [ -f "$f" ] || fail "$f missing"
    grep -q "^ExecStart=/usr/bin/$u " "$f" || fail "$f does not start /usr/bin/$u"
done
f=/usr/lib/systemd/system/quantavirt-fence-watchdog.service
grep -q '^ExecStart=/usr/bin/quantavirt-agent .*--fence-watchdog' "$f" || fail "$f missing or wrong ExecStart"
pass "binaries and unit files present"

conffiles="$(dpkg-query -W -f='${Conffiles}' quantavirt)"
for f in /etc/quantavirt/quantacenter.toml /etc/quantavirt/agent.toml; do
    [ -f "$f" ] || fail "$f missing"
    grep -q " $f " <<<"$conffiles" || fail "$f is not a conffile"
done
pass "config files present and marked as conffiles"

# --- service account and directories (same as installer/linux/install.sh) ---
getent passwd quantavirt >/dev/null || fail "user quantavirt missing"
getent group quantavirt >/dev/null || fail "group quantavirt missing"
check_stat() {  # path expected "%U:%G %a"
    local got; got="$(stat -c '%U:%G %a' "$1")" || fail "$1 missing"
    [ "$got" = "$2" ] || fail "$1 is $got, expected $2"
}
check_stat /etc/quantavirt                   "root:quantavirt 750"
check_stat /etc/quantavirt/tls               "quantavirt:quantavirt 700"
check_stat /etc/quantavirt/quantacenter.toml "root:quantavirt 640"
check_stat /etc/quantavirt/agent.toml        "root:root 600"
check_stat /var/lib/quantavirt               "quantavirt:quantavirt 750"
check_stat /var/lib/quantavirt/disks         "quantavirt:quantavirt 750"
check_stat /var/lib/quantavirt/images        "quantavirt:quantavirt 750"
check_stat /var/log/quantavirt               "quantavirt:quantavirt 750"
pass "service account and directories"

# --- versions ---------------------------------------------------------------
for b in quantacenterd quantavirt-agent; do
    got="$("$b" --version)"
    [ "$got" = "$b $VERSION" ] || fail "'$b --version' printed '$got', expected '$b $VERSION'"
done
pass "quantacenterd and quantavirt-agent report $VERSION"
got="$(quantavirt --version)"
if [ "$got" = "quantavirt $VERSION" ]; then
    pass "quantavirt CLI reports $VERSION"
else
    fail "'quantavirt --version' printed '$got', expected 'quantavirt $VERSION'"
fi

# --- systemd ----------------------------------------------------------------
if [ -d /run/systemd/system ]; then
    systemd-analyze verify /usr/lib/systemd/system/quantacenterd.service \
        /usr/lib/systemd/system/quantavirt-agent.service \
        /usr/lib/systemd/system/quantavirt-fence-watchdog.service || fail "systemd-analyze verify failed"
    for u in quantacenterd quantavirt-agent quantavirt-fence-watchdog; do
        systemctl cat "$u.service" >/dev/null || fail "systemd does not know $u.service"
        [ "$(systemctl is-enabled "$u.service" || true)" = "disabled" ] || fail "$u.service should not be enabled by the package"
    done
    pass "units load and are not auto-enabled"

    # The agent needs no database: start it with the packaged config.
    # 1. Default config: TLS 1.3 with X25519MLKEM768 required, so a client
    #    offering only classical X25519 must be refused in the handshake
    #    (curl exit 35). Exit 7 means the agent is not listening yet.
    systemctl start quantavirt-agent.service
    rc=""
    for _ in $(seq 1 30); do
        rc=0
        curl -sk --curves X25519 --max-time 2 -o /dev/null https://127.0.0.1:8080/health || rc=$?
        [ "$rc" = 7 ] || [ "$rc" = 28 ] || break
        sleep 1
    done
    if [ "$rc" != 35 ]; then
        systemctl status --no-pager quantavirt-agent.service || true
        journalctl -u quantavirt-agent.service --no-pager | tail -n 50 || true
        fail "a classical-only TLS client got curl exit $rc from the agent (want 35: handshake refused)"
    fi
    journalctl -u quantavirt-agent.service --no-pager | grep -q 'X25519MLKEM768 required'         || fail "agent did not log that X25519MLKEM768 is required"
    [ -f /etc/quantavirt/tls/quantavirt-agent.crt ] || fail "agent did not write its certificate to /etc/quantavirt/tls"
    systemctl stop quantavirt-agent.service
    pass "quantavirt-agent starts under systemd and refuses classical-only TLS clients"

    # The fence watchdog: started by the agent, outlives it, comes back when
    # it is killed, and inside its sandbox still kills the VMs of an expired
    # lease (and only those: a process that merely has a listed PID survives).
    wd=quantavirt-fence-watchdog.service
    [ "$(systemctl is-active $wd)" = active ] || fail "the agent did not start $wd, or $wd stopped with it"
    pass "the agent started the fence watchdog, which outlives it"
    kill -9 "$(systemctl show -p MainPID --value $wd)"
    for _ in $(seq 1 10); do sleep 1; [ "$(systemctl is-active $wd)" = active ] && break; done
    [ "$(systemctl is-active $wd)" = active ] || fail "$wd did not come back after SIGKILL"
    pass "the fence watchdog restarts after SIGKILL"
    dir="$(mktemp -d)"; mkdir "$dir/vm-smoke"; touch "$dir/vm-smoke/log"
    (exec -a qemu-system-x86_64 tail -f "$dir/vm-smoke/log") & vm=$!
    sleep 600 & other=$!
    lease=/var/lib/quantavirt/ha/lease
    mkdir -p "$(dirname $lease)"
    write_lease() {
        printf 'QVLEASE1\nclock boottime\ndeadline_ns %s\nvm vm-smoke %s\nvm vm-other %s\n' \
            "$1" "$vm" "$other" > $lease.tmp && mv $lease.tmp $lease
    }
    write_lease 999999999999999999
    sleep 3
    kill -0 "$vm" || fail "the fence watchdog killed a VM whose lease is valid"
    write_lease 1
    for _ in $(seq 1 20); do kill -0 "$vm" 2>/dev/null || break; sleep 0.5; done
    if kill -0 "$vm" 2>/dev/null; then
        journalctl -u $wd --no-pager | tail -n 30
        fail "the fence watchdog did not kill a VM whose lease had expired"
    fi
    kill -0 "$other" || fail "the fence watchdog killed a process that is not the listed VM"
    [ -s /var/lib/quantavirt/ha/lease.watchdog ] || fail "no sign of life from the fence watchdog"
    kill "$other"; rm -rf "$dir" $lease
    pass "the fence watchdog kills the VM of an expired lease, and nothing else"

    # VMs outlive the agent. No QEMU here: a process of that name, put where
    # the agent's QEMU would run (its control group), with the agent's record
    # of the VM.
    ag=quantavirt-agent.service
    vmdir=/var/lib/quantavirt/vms/smoke-1
    mkdir -p "$vmdir"; touch "$vmdir/log"
    (exec -a qemu-system-x86_64 tail -f "$vmdir/log") & kept=$!
    disown "$kept"
    echo "$kept" > "$vmdir/qemu.pid"
    cat > "$vmdir/run.json" <<JSON
{"config": {"name": "kept", "uuid": "smoke-1", "vcpus": 1, "memory_mb": 64, "disk_path": null,
  "cdrom_path": null, "vnc_port": 5999, "boot_order": "cdn", "pqc_enabled": false,
  "firmware": "bios", "disk_size_gb": 0, "gpu_passthrough": null, "cloud_init": null},
 "started_at": "2026-01-01T00:00:00+00:00", "boot_id": "$(cat /proc/sys/kernel/random/boot_id)"}
JSON
    taken_back() {  # taken_back COUNT WHAT
        for _ in $(seq 1 30); do
            [ "$(journalctl -u $ag --no-pager | grep -c "VM smoke-1 (kept) runs on: taken back")" -ge "$1" ] && break
            sleep 1
        done
        if [ "$(journalctl -u $ag --no-pager | grep -c "VM smoke-1 (kept) runs on: taken back")" -lt "$1" ]; then
            journalctl -u $ag --no-pager | tail -n 40
            fail "the agent did not take back a running VM after $2"
        fi
        kill -0 "$kept" 2>/dev/null || fail "$2 ended a VM"
        pass "a VM runs on through $2, and the agent takes it back"
    }
    systemctl start $ag
    taken_back 1 "a start of the agent"
    echo "$kept" > "/sys/fs/cgroup$(systemctl show -p ControlGroup --value $ag)/cgroup.procs"
    systemctl restart $ag
    taken_back 2 "systemctl restart"
    kill -9 "$(systemctl show -p MainPID --value $ag)"
    taken_back 3 "a crash of the agent"
    apt-get install -y --no-install-recommends --reinstall "$DEB" >/dev/null
    taken_back 4 "a package upgrade"
    systemctl stop $ag
    kill -0 "$kept" 2>/dev/null || fail "stopping the agent ended a VM"
    pass "stopping the agent leaves its VMs running"
    kill "$kept"; rm -rf "$vmdir"

    # 2. This runner's curl (OpenSSL < 3.5) has no ML-KEM: allow classical
    #    key exchange for a moment to check /health and the API over TLS.
    cp -p /etc/quantavirt/agent.toml /tmp/agent.toml.orig
    sed -i 's/^# pqc = "required"$/pqc = "preferred"/' /etc/quantavirt/agent.toml
    grep -q '^pqc = "preferred"$' /etc/quantavirt/agent.toml || fail "could not set [tls] pqc in agent.toml"
    systemctl start quantavirt-agent.service
    ok=""
    for _ in $(seq 1 30); do
        if curl -fsk --max-time 2 https://127.0.0.1:8080/health >/dev/null; then ok=1; break; fi
        sleep 1
    done
    if [ -z "$ok" ]; then
        systemctl status --no-pager quantavirt-agent.service || true
        journalctl -u quantavirt-agent.service --no-pager | tail -n 50 || true
        fail "quantavirt-agent did not answer https://127.0.0.1:8080/health"
    fi
    # The packaged config sets no token, so the API must fail closed.
    code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 https://127.0.0.1:8080/api/v1/system/health || true)"
    case "$code" in
        2??|000) fail "agent API answered $code without a token (want 401/403)" ;;
    esac
    systemctl stop quantavirt-agent.service
    cp -p /tmp/agent.toml.orig /etc/quantavirt/agent.toml
    pass "quantavirt-agent serves /health over TLS, API refuses unauthenticated calls ($code)"

    # quantacenterd needs PostgreSQL, which is not installed here, so it
    # exits after starting. Check only that systemd could run it inside its
    # sandbox: a sandbox setting this systemd or kernel rejects fails before
    # the binary runs ("Failed at step ...", exit status 2xx).
    systemctl start quantacenterd.service || true
    for _ in $(seq 1 10); do
        journalctl -u quantacenterd.service --no-pager | grep -q 'QuantaCenter starting' && break
        sleep 1
    done
    if journalctl -u quantacenterd.service --no-pager | grep -E 'Failed at step|status=2[0-9][0-9]/'; then
        fail "systemd could not start quantacenterd inside its sandbox"
    fi
    journalctl -u quantacenterd.service --no-pager | grep -q 'QuantaCenter starting' \
        || { journalctl -u quantacenterd.service --no-pager | tail -n 30; fail "quantacenterd did not run under its unit"; }
    systemctl stop quantacenterd.service || true
    systemctl reset-failed quantacenterd.service 2>/dev/null || true
    pass "quantacenterd runs inside its systemd sandbox"
else
    echo "::warning::systemd is not running; unit start test skipped"
fi

# --- upgrade-in-place keeps edited config -----------------------------------
echo "# local edit" >> /etc/quantavirt/agent.toml
apt-get install -y --no-install-recommends --reinstall "$DEB"
grep -q '^# local edit$' /etc/quantavirt/agent.toml || fail "reinstall overwrote an edited config file"
pass "reinstall keeps edited config"

# --- remove and purge -------------------------------------------------------
apt-get remove -y quantavirt
[ ! -e /usr/bin/quantacenterd ] || fail "binary left after remove"
[ ! -e /usr/lib/systemd/system/quantacenterd.service ] || fail "unit left after remove"
if [ -d /run/systemd/system ]; then
    [ "$(systemctl is-active quantavirt-fence-watchdog.service || true)" != active ] || fail "fence watchdog still runs after remove"
fi
[ -f /etc/quantavirt/agent.toml ] || fail "config removed by 'remove' (only purge should)"
apt-get purge -y quantavirt
[ ! -e /etc/quantavirt/agent.toml ] || fail "config left after purge"
[ -d /var/lib/quantavirt ] || fail "/var/lib/quantavirt deleted (VM data must survive removal)"
pass "remove/purge"

echo "deb smoke test passed: $DEB"
