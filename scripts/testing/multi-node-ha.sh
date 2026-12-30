#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# Multi-node cluster test on one machine: QuantaCenter and three agents, each
# agent with QEMU (KVM if /dev/kvm exists, else TCG) in its own network
# namespace (n1..n3, 10.77.0.11-13 on a bridge; QuantaCenter on 10.77.0.1)
# and its own mount namespace (its own /var/lib/quantavirt, with
# /var/lib/quantavirt/images shared: the "shared storage"). Each node also
# runs the fence watchdog. Guests boot a busybox initramfs that runs
# memstress (tests/multinode/memstress.c): it rewrites and checks every
# cache line of 128 MiB on every pass and serves its pass count, error
# count and boot id on port 80.
#
#   A. Live migration under memory load, with the CLI (over QuantaCenter's
#      ML-KEM TLS; the agents migrate over their X25519MLKEM768 tunnel): the
#      guest keeps its boot id, keeps counting, and finds no lost write.
#   B. A bandwidth-capped migration, cancelled with the CLI: the VM stays on
#      its source and keeps running.
#      B2: a QEMU that does not answer does not cost its host the lease.
#   C. Evacuation of a node: all its VMs move (anti-affinity respected, one
#      migration at a time per host), and the guests keep running.
#   D. A node's agent is killed and its network cut: its fence watchdog kills
#      the HA VMs' QEMU once the lease ends, QuantaCenter fences the node
#      through the quorum lease and restarts its HA VMs on the other nodes
#      exactly once, honouring anti-affinity. The node comes back and is
#      cleaned of the moved VMs.
#   E. Partition {QuantaCenter, n1} | {n2, n3}: nothing is fenced or
#      restarted; the majority side's VMs run on untouched; n1, alone,
#      self-fences its HA VM. After healing, everything returns, and n1's VM
#      restarts in place.
#   F. QuantaCenter is killed (SIGKILL) and started again:
#      F1. down for longer than any failure timeout, with healthy nodes:
#          nothing is fenced or restarted;
#      F2. while a node is being fenced, and again right after its VMs were
#          claimed: fencing finishes by itself through the quorum lease, and
#          each HA VM restarts exactly once;
#      F3. during a live migration that finishes without it: the VM is found
#          on its destination;
#      F4. as F3, and the source node is lost as well: the source is fenced,
#          and the VM, which runs on the destination, is not started again.
#   G. Agents are killed (SIGKILL) and started again:
#      G1. all of them at once: every VM runs on in the same QEMU, and can
#          be managed (migrated) by the new agent;
#      G2. an HA VM's QEMU is killed: it starts again on its node;
#      G3. the same while the node's agent is down;
#      G4. an agent stays away for longer than its lease: the HA VM is fenced
#          and restarted elsewhere, the other VM runs on and is taken back;
#      G5. an agent restarts during a live migration to, then from, its node:
#          the guest runs on, in one QEMU.
#
#   multi-node-ha.sh BIN_DIR
#
# BIN_DIR holds quantavirt-agent, quantacenterd and quantavirt (the CLI).
# Run as root with the QuantaVirt QEMU in /opt/quantavirt/qemu and a
# PostgreSQL server on 127.0.0.1:5432 with database "quantacenter" for user
# postgres, password $QV_MN_PGPASS. Needs: a distro kernel, busybox-static,
# grub-pc-bin, xorriso, mtools, zstd, cpio, gcc (static libc), jq, curl,
# iproute2, iptables, openssl, util-linux (unshare).
set -euo pipefail

BIN="$(realpath "$1")"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
AGENT="$BIN/quantavirt-agent"
QCD="$BIN/quantacenterd"
CLI="$BIN/quantavirt"
QEMU_DIR=/opt/quantavirt/qemu
LOG_DIR="${QV_MN_LOG_DIR:-$PWD/multinode-logs}"
PGPASS="${QV_MN_PGPASS:?set QV_MN_PGPASS}"

QC_IP=10.77.0.1
QC_URL="https://$QC_IP:8443"
AGENT_PORT=18443
CLUSTER_PORT=49151
SRV=/srv/qv
IMAGES="$SRV/images"
ISO_NAME=multinode.iso
ISO_PATH=/var/lib/quantavirt/images/$ISO_NAME

# HA timings, short for CI.
HB=1 SUSPECT=6 FAULTED=10 TTL=10 RENEW_MS=1000 MARGIN=5

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
for b in "$AGENT" "$QCD" "$CLI" "$QEMU_DIR/bin/qemu-system-x86_64"; do
    [ -x "$b" ] || { echo "::error::missing $b" >&2; exit 2; }
done

FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "::error::FAIL: $*"; FAILS=$((FAILS + 1)); }
step() { echo; echo "=== $* ($(date +%T))"; }

WORK="$(mktemp -d)"
mkdir -p "$LOG_DIR"
declare -A PIDS=()       # name -> pid of a background daemon

cleanup() {
    set +e
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    pkill -9 -f "^$QEMU_DIR/bin/qemu-system" 2>/dev/null
    sleep 1
    for n in 1 2 3; do
        for f in "$WORK/n$n/"*.log; do cp "$f" "$LOG_DIR/n$n-$(basename "$f")" 2>/dev/null; done
        ip netns del "n$n" 2>/dev/null
        ip link del "vn$n" 2>/dev/null   # if something still holds the namespace
    done
    cp "$WORK/qc/"*.log "$LOG_DIR/" 2>/dev/null
    cp "$WORK"/*.json "$LOG_DIR/" 2>/dev/null
    ip link del qvbr0 2>/dev/null
    iptables -D FORWARD -i qvbr0 -o qvbr0 -j ACCEPT 2>/dev/null
    umount "$SRV"/n*/images 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'echo "::error::multi-node-ha.sh stopped at line $LINENO: $BASH_COMMAND"' ERR

# ---------------------------------------------------------------------------
step "1. Guest image: distro kernel, busybox initramfs, memstress"
KVER="$(ls /lib/modules | grep -- '-generic$' | sort -V | tail -n1)"
[ -n "$KVER" ] || { echo "::error::no -generic kernel installed" >&2; exit 2; }
R="$WORK/root"
mkdir -p "$R"/{bin,dev,proc,sys,tmp,mod,www}
cp /bin/busybox "$R/bin/busybox"
gcc -static -O2 -o "$R/bin/memstress" "$REPO/tests/multinode/memstress.c"
: > "$R/modules.order"
for m in virtio_pci virtio_net; do
    modprobe -S "$KVER" --show-depends "$m" | while read -r kind path _; do
        [ "$kind" = insmod ] || continue
        name="$(basename "$path")"; name="${name%.zst}"; name="${name%.xz}"
        grep -qx "$name" "$R/modules.order" && continue
        case "$path" in
            *.zst) zstd -q -d -o "$R/mod/$name" "$path" ;;
            *.xz)  xz -d -c "$path" > "$R/mod/$name" ;;
            *)     cp "$path" "$R/mod/$name" ;;
        esac
        echo "$name" >> "$R/modules.order"
    done
done
cat > "$R/init" <<'EOF'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
for m in $(cat /modules.order); do insmod /mod/$m; done
ip link set lo up
for i in $(seq 50); do [ -e /sys/class/net/eth0 ] && break; sleep 0.2; done
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2
echo "multinode guest $(cat /proc/sys/kernel/random/boot_id)" > /www/index.html
/bin/memstress 128 /www/status.txt 10000 &
httpd -p 80 -h /www
echo "multinode guest ready" > /dev/console
while :; do sleep 3600; done
EOF
chmod 755 "$R/init"
(cd "$R" && find . | cpio -o -H newc --quiet | gzip -9) > "$WORK/initrd.gz"
I="$WORK/iso"
mkdir -p "$I/boot/grub" "$IMAGES"
cp "/boot/vmlinuz-$KVER" "$I/boot/vmlinuz"
cp "$WORK/initrd.gz" "$I/boot/initrd.gz"
cat > "$I/boot/grub/grub.cfg" <<'EOF'
set timeout=0
menuentry "QuantaVirt multinode guest" {
    linux /boot/vmlinuz console=ttyS0 panic=-1
    initrd /boot/initrd.gz
}
EOF
grub-mkrescue -o "$IMAGES/$ISO_NAME" "$I" 2>"$WORK/grub.log" || { cat "$WORK/grub.log"; exit 1; }
pass "guest ISO built ($(stat -c %s "$IMAGES/$ISO_NAME") bytes, kernel $KVER)"

# ---------------------------------------------------------------------------
step "2. Network: bridge qvbr0 ($QC_IP) and namespaces n1..n3"
ip link add qvbr0 type bridge
ip addr add "$QC_IP/24" dev qvbr0
ip link set qvbr0 up
# Docker on the runner sets FORWARD to DROP and may filter bridged traffic.
iptables -I FORWARD -i qvbr0 -o qvbr0 -j ACCEPT
sysctl -qw net.bridge.bridge-nf-call-iptables=0 2>/dev/null || true
for n in 1 2 3; do
    ip netns add "n$n"
    ip link add "vn$n" type veth peer name eth0 netns "n$n"
    ip link set "vn$n" master qvbr0 up
    ip -n "n$n" addr add "10.77.0.1$n/24" dev eth0
    ip -n "n$n" link set lo up
    ip -n "n$n" link set eth0 up
    ip -n "n$n" route add default via "$QC_IP"
done
for n in 1 2 3; do
    ip netns exec n1 ping -c1 -W2 "10.77.0.1$n" >/dev/null &&
        ip netns exec "n$n" ping -c1 -W2 "$QC_IP" >/dev/null ||
        { echo "::error::network setup: n$n unreachable" >&2; exit 1; }
done
pass "nodes reach each other and QuantaCenter"

mkdir -p /var/lib/quantavirt   # bind-mount target for each node's directory

# Run a command as node N: its network namespace, and a mount namespace in
# which its own directory is /var/lib/quantavirt, images shared. Replaces the
# shell: run it with `&`, so that $! is the command itself (killing a shell
# around the agent would leave the agent running).
node_exec() {
    local n="$1"; shift
    exec ip netns exec "n$n" unshare -m --propagation private sh -c '
        mount --bind "$0/n$1" /var/lib/quantavirt &&
        mount --bind "$0/images" /var/lib/quantavirt/images &&
        shift && exec "$@"' "$SRV" "$n" "$@"
}

# ---------------------------------------------------------------------------
step "3. QuantaCenter"
mkdir -p "$WORK/qc"
TOKEN="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
cat > "$WORK/qc/quantacenter.toml" <<EOF
[server]
host = "0.0.0.0"
port = 8443

[tls]
enabled = true
auto_generate = true
cert_dir = "$WORK/qc/certs"
# The harness talks to QuantaCenter with curl (OpenSSL without ML-KEM);
# QuantaCenter's links to the agents and the agents' heartbeats still
# require X25519MLKEM768, and the CLI below negotiates it.
pqc = "preferred"

[database]
host = "127.0.0.1"
port = 5432
dbname = "quantacenter"
user = "postgres"
password = "$PGPASS"

[auth]
token_expiry_hours = 24

[agent]
token = "$TOKEN"
timeout_secs = 10

[poller]
interval_secs = 2
timeout_secs = 3
offline_after_missed = 2

[ha]
enabled = true
check_interval_secs = 1
suspect_after_secs = $SUSPECT
faulted_after_secs = $FAULTED
lease_ttl_secs = $TTL
lease_renew_ms = $RENEW_MS
fence_margin_secs = $MARGIN
max_concurrent_restarts = 4

[migration]
max_concurrent = 2
max_per_host = 1
downtime_limit_ms = 500
auto_converge = true
timeout_secs = 600
EOF
start_qc() {  # start QuantaCenter, wait until it answers, log in (sets JWT)
    (cd "$WORK/qc" && RUST_LOG=quantacenterd=info,quantacenter=info \
        exec "$QCD" --config quantacenter.toml >> "$WORK/qc/quantacenter.log" 2>&1) &
    PIDS[qc]=$!
    for _ in $(seq 180); do
        curl -sk --max-time 5 -o /dev/null "$QC_URL/api/v1/openapi.json" && break
        kill -0 "${PIDS[qc]}" 2>/dev/null || { cat "$WORK/qc/quantacenter.log"; exit 1; }
        sleep 0.5
    done
    ADMIN_PW="$(cat "$WORK/qc/initial-admin-password")"
    JWT="$(curl -sk -X POST -H 'Content-Type: application/json' \
        --data "$(jq -nc --arg p "$ADMIN_PW" '{username: "admin", password: $p}')" \
        "$QC_URL/api/v1/auth/login" | jq -r .token)"
    [ -n "$JWT" ] && [ "$JWT" != null ] || { echo "::error::login failed" >&2; exit 1; }
}
kill_qc() {
    kill -9 "${PIDS[qc]}"
    wait "${PIDS[qc]}" 2>/dev/null || true
    echo "QuantaCenter killed at $(date +%T)"
}
start_qc
QC_FP="$(openssl x509 -in "$WORK/qc/certs/quantacenter.crt" -noout -fingerprint -sha256 | cut -d= -f2)"
pass "QuantaCenter up (certificate $QC_FP), admin logged in"

qc() {  # qc METHOD PATH [JSON]: body, then the HTTP code on the last line
    curl -sk -X "$1" -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
        ${3:+--data "$3"} -w '\n%{http_code}' "$QC_URL/api/v1$2"
}
qcj() {  # qcj METHOD PATH [JSON]: body; fails on a non-2xx answer
    local r c
    r="$(qc "$@")"; c="$(tail -n1 <<<"$r")"
    if [[ "$c" != 2* ]]; then
        echo "QuantaCenter $1 $2 -> $c: $(sed '$d' <<<"$r")" >&2
        return 1
    fi
    sed '$d' <<<"$r"
}
cli() {
    QUANTAVIRT_TOKEN="$JWT" "$CLI" --api-url "$QC_URL" --tls-pin "$QC_FP" "$@"
}

# ---------------------------------------------------------------------------
step "4. Agents and fence watchdogs"
declare -A HOSTID=() NODEOF=()
for n in 1 2 3; do
    D="$SRV/n$n"
    mkdir -p "$D/images" "$WORK/n$n"
    ip="10.77.0.1$n"
    cat > "$WORK/n$n/agent.toml" <<EOF
[server]
host = "$ip"
port = $AGENT_PORT

[tls]
enabled = true
auto_generate = true
cert_dir = "$D/certs"
pqc = "preferred"

[auth]
token = "$TOKEN"

[center]
url = "$QC_URL"
heartbeat_interval_secs = $HB
node_name = "n$n"
tls_pin = ["$QC_FP"]

[qemu]
sandbox = true
require_quantavirt_build = true

[migration]
listen_host = "$ip"

[cluster]
enabled = true
listen_host = "$ip"
port = $CLUSTER_PORT
EOF
done
start_agent() {
    local n="$1"
    node_exec "$n" "$AGENT" --config "$WORK/n$n/agent.toml" --name "n$n" \
        >> "$WORK/n$n/agent.log" 2>&1 &
    PIDS[agent$n]=$!
}
for n in 1 2 3; do
    start_agent "$n"
    node_exec "$n" "$AGENT" --config "$WORK/n$n/agent.toml" --fence-watchdog \
        >> "$WORK/n$n/watchdog.log" 2>&1 &
    PIDS[watchdog$n]=$!
done
agent() {  # agent N METHOD PATH: the agent's API, from inside its namespace
    ip netns exec "n$1" curl -sk --max-time 5 -X "$2" -H "Authorization: Bearer $TOKEN" \
        "https://10.77.0.1$1:$AGENT_PORT/api/v1$3"
}
for n in 1 2 3; do
    for _ in $(seq 60); do
        [ -s "$SRV/n$n/certs/quantavirt-agent.crt" ] && agent "$n" GET /system/health >/dev/null 2>&1 && break
        kill -0 "${PIDS[agent$n]}" 2>/dev/null || { cat "$WORK/n$n/agent.log"; exit 1; }
        sleep 1
    done
    fp="$(openssl x509 -in "$SRV/n$n/certs/quantavirt-agent.crt" -noout -fingerprint -sha256 | cut -d= -f2)"
    h="$(qcj POST /hosts "$(jq -nc --arg n "n$n" --arg a "https://10.77.0.1$n:$AGENT_PORT" \
        '{name: $n, address: $a}')")"
    id="$(jq -r .id <<<"$h")"
    qcj PUT "/hosts/$id/agent-credentials" \
        "$(jq -nc --arg t "$TOKEN" --arg p "$fp" '{agent_token: $t, tls_pin: $p}')" >/dev/null
    HOSTID[$n]="$id"; NODEOF[$id]="$n"
    pass "agent n$n up (certificate $fp), registered as host $id"
done

host_state() { qcj GET "/hosts/${HOSTID[$1]}" | jq -r .state; }
ha_status() { qcj GET /ha/status; }
# A failed wait is recorded as a failure; it does not end the run (a bare
# `wait_for ...` line would, under set -e, if it returned non-zero), so
# callers that depend on it test it: `wait_for ... && pass ...`.
wait_for() {  # wait_for SECONDS DESCRIPTION COMMAND...: poll until COMMAND succeeds
    local t="$1" what="$2"; shift 2
    for _ in $(seq "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
    fail "timed out after ${t}s: $what"
    return 1
}
all_online() { for n in 1 2 3; do [ "$(host_state "$n")" = online ] || return 1; done; }
cluster_formed() {
    local s; s="$(ha_status)"
    [ "$(jq '.cluster.members | length' <<<"$s")" = 3 ] &&
        [ "$(jq -r .cluster.has_quorum <<<"$s")" = true ]
}
holds_lease() { [ "$(agent "$1" GET /cluster/status | jq -r .holds_lease)" = true ]; }
all_hold_lease() { for n in 1 2 3; do holds_lease "$n" || return 1; done; }

wait_for 60 "all hosts online" all_online && pass "all three hosts online"
wait_for 60 "cluster of three with quorum" cluster_formed &&
    pass "QuantaCenter sees a three-member cluster with quorum"
wait_for 60 "every agent holds its quorum lease" all_hold_lease &&
    pass "every agent holds its quorum lease (votes from a majority, mTLS X25519MLKEM768)"
ha_status > "$WORK/ha-status-formed.json"
no_unguarded() { ha_status | jq -e '.cluster.without_watchdog == []' >/dev/null; }
wait_for 15 "every node reports its fence watchdog" no_unguarded &&
    pass "every node reports a running fence watchdog"

# ---------------------------------------------------------------------------
step "5. VMs"
declare -A VMID=() PORT=([va]=18081 [vb]=18082 [vc]=18083 [vd]=18084)
create_vm() {  # create_vm NAME NODE
    local v
    v="$(qcj POST /vms "$(jq -nc --arg n "$1" --arg h "${HOSTID[$2]}" --arg iso "$ISO_PATH" \
        --argjson p "${PORT[$1]}" \
        '{name: $n, vcpus: 1, memory_mb: 512, host_id: $h, iso_path: $iso,
          port_forwards: [{protocol: "tcp", host_port: $p, guest_port: 80}]}')")"
    VMID[$1]="$(jq -r .id <<<"$v")"
}
create_vm va 1; create_vm vb 2; create_vm vc 1; create_vm vd 3
qcj PUT "/ha/vms/${VMID[va]}" '{"enabled": true, "priority": 10, "anti_affinity_group": "db"}' >/dev/null
qcj PUT "/ha/vms/${VMID[vb]}" '{"enabled": true, "priority": 10, "anti_affinity_group": "db"}' >/dev/null
qcj PUT "/ha/vms/${VMID[vc]}" '{"enabled": true, "priority": 5}' >/dev/null
for v in va vb vc vd; do
    r="$(qc POST "/vms/${VMID[$v]}/start")"
    [ "$(tail -n1 <<<"$r")" = 200 ] && pass "VM $v started" ||
        { fail "start $v: $r"; exit 1; }
done

vm() { qcj GET "/vms/${VMID[$1]}"; }
vm_node() { local h; h="$(vm "$1" | jq -r .host_id)"; echo "${NODEOF[$h]:-?}"; }
gstatus() {  # gstatus VM [NODE]: the guest's memstress status line
    local n="${2:-$(vm_node "$1")}"
    ip netns exec "n$n" curl -s --max-time 3 "http://127.0.0.1:${PORT[$1]}/status.txt" 2>/dev/null || true
}
gfield() { grep -o "$2=[^ ]*" <<<"$1" | cut -d= -f2; }
guest_up() { [ -n "$(gfield "$(gstatus "$@")" pass)" ]; }
qemu_pids() {  # PIDs of the QEMU processes running a VM, on any node
    pgrep -f "^$QEMU_DIR/bin/qemu-system.*/vms/${VMID[$1]}/" || true
}
qemu_nodes() {  # node of each of a VM's QEMU processes
    local p
    for p in $(qemu_pids "$1"); do ip netns identify "$p"; done | sort | tr '\n' ' '
}
for v in va vb vc vd; do
    wait_for 180 "guest $v running memstress" guest_up "$v" &&
        pass "guest $v on n$(vm_node "$v"): $(gstatus "$v")"
done
for v in va vb vc vd; do echo "$v=${VMID[$v]} on n$(vm_node "$v"), QEMU in: $(qemu_nodes "$v")"; done

only_on() { [ "$(qemu_nodes "$1")" = "n$2 " ]; }

# Wait until a guest has done at least N more passes than BASE.
passes_after() { local p; p="$(gfield "$(gstatus "$1" "${4:-}")" pass)"; [ -n "$p" ] && [ "$p" -ge $(( $2 + $3 )) ]; }
check_guest_continued() {  # VM BOOT_ID PASS_BEFORE LABEL
    local s
    wait_for 60 "$1 keeps running after $4" passes_after "$1" "$3" 2 || return 0
    s="$(gstatus "$1")"
    [ "$(gfield "$s" boot_id)" = "$2" ] && pass "$1 kept its boot id across $4 (no reboot)" ||
        fail "$1 rebooted during $4: $s"
    [ "$(gfield "$s" errors)" = 0 ] && pass "$1: no lost or stale write ($s)" ||
        fail "$1 found memory errors after $4: $s"
}

# ---------------------------------------------------------------------------
step "A. Live migration under memory load (va: n1 -> n3, through the CLI)"
s0="$(gstatus va)"; boot_a="$(gfield "$s0" boot_id)"; p0="$(gfield "$s0" pass)"
echo "before: $s0"
if cli migrate start "${VMID[va]}" --to "${HOSTID[3]}" --max-bandwidth-mbps 2000 --wait \
    > "$WORK/cli-migrate.out" 2>&1; then
    pass "CLI: migration completed"
else
    fail "CLI migrate start --wait failed"
fi
cat "$WORK/cli-migrate.out"
m="$(qcj GET /migrations | jq -c --arg v "${VMID[va]}" '[.[] | select(.vm_id == $v)] | first')"
echo "$m" > "$WORK/migration-a.json"
[ "$(jq -r .state <<<"$m")" = completed ] && pass "migration record completed" ||
    fail "migration record: $m"
jq -e '.progress.ram.transferred > 0' <<<"$m" >/dev/null &&
    pass "QEMU progress recorded ($(jq -c '{status: .progress.status, transferred: .progress.ram.transferred, total: .progress.ram.total, downtime: .progress.downtime}' <<<"$m"))" ||
    fail "no migration progress recorded"
[ "$(vm_node va)" = 3 ] && pass "QuantaCenter places va on n3" || fail "va is on n$(vm_node va)"
wait_for 30 "the source QEMU of va exits" only_on va 3 &&
    pass "the source QEMU on n1 is gone; va runs on n3 only"
grep -q "VM ${VMID[va]} now on host n3 (channel X25519MLKEM768)" "$WORK/qc/quantacenter.log" &&
    pass "migration channel was X25519MLKEM768" || fail "no X25519MLKEM768 migration channel logged"
check_guest_continued va "$boot_a" "$p0" "live migration"

# ---------------------------------------------------------------------------
step "B. Bandwidth-capped migration, cancelled (vc: n1 -> n2)"
s0="$(gstatus vc)"; boot_c="$(gfield "$s0" boot_id)"; p0="$(gfield "$s0" pass)"
m="$(qcj POST /migrations/trigger "$(jq -nc --arg v "${VMID[vc]}" --arg d "${HOSTID[2]}" \
    '{vm_id: $v, dst_host_id: $d, max_bandwidth_mbps: 8}')")"
mid="$(jq -r .id <<<"$m")"
copying() { qcj GET "/migrations/$mid" | jq -e '.progress.ram.transferred > 1048576' >/dev/null; }
wait_for 90 "capped migration copying" copying || true
m="$(qcj GET "/migrations/$mid")"
echo "$m" > "$WORK/migration-b.json"
mbps="$(jq -r '.progress.ram.mbps // 0' <<<"$m")"
echo "capped migration: $(jq -c '.progress.ram' <<<"$m")"
awk -v r="$mbps" 'BEGIN { exit !(r > 0 && r <= 8 * 1.5) }' &&
    pass "bandwidth cap holds: $mbps Mbit/s (cap 8)" || fail "transfer rate $mbps Mbit/s over the 8 Mbit/s cap"
cli migrate cancel "$mid" && pass "CLI: cancel accepted" || fail "CLI migrate cancel failed"
cancelled() { [ "$(qcj GET "/migrations/$mid" | jq -r .state)" = cancelled ]; }
wait_for 60 "migration cancelled" cancelled && pass "migration $mid cancelled"
[ "$(vm_node vc)" = 1 ] && pass "vc stays on n1" || fail "vc moved to n$(vm_node vc)"
wait_for 30 "vc's QEMU only on n1" only_on vc 1 &&
    pass "the waiting QEMU on n2 is gone; vc runs on n1 only"
check_guest_continued vc "$boot_c" "$p0" "a cancelled migration"

# ---------------------------------------------------------------------------
step "B2. A QEMU that does not answer (vc on n1)"
# The agent asks QEMU for the state of a migration and may wait 10 s for it.
# That must not keep the host from renewing its lease: it would lose it, and
# its HA VMs with it.
s0="$(gstatus vc)"; boot_c="$(gfield "$s0" boot_id)"; p0="$(gfield "$s0" pass)"
pid_c="$(qemu_pids vc)"
kill -STOP "$pid_c"
asks=()
for _ in $(seq $(($(nproc) * 2 + 4))); do   # more than the agent has runtime threads
    agent 1 GET "/vms/${VMID[vc]}/migrate/status" >/dev/null 2>&1 & asks+=($!)
done
late=0; end=$((SECONDS + TTL + 5))
while [ $SECONDS -lt $end ]; do
    holds_lease 1 || late=$((late + 1))
    sleep 1
done
kill -CONT "$pid_c" 2>/dev/null || true
wait "${asks[@]}" 2>/dev/null || true
[ "$late" = 0 ] && pass "n1's agent answered and held its lease for $((TTL + 5))s beside a stopped QEMU" ||
    fail "n1's agent did not answer or had no lease ($late checks)"
[ "$(agent 1 GET /cluster/status | jq -r .self_fenced_at)" = null ] && [ "$(qemu_pids vc)" = "$pid_c" ] &&
    pass "no self-fence; vc still runs in QEMU $pid_c" || fail "vc was killed (QEMU: $(qemu_pids vc))"
check_guest_continued vc "$boot_c" "$p0" "a stopped QEMU"

# ---------------------------------------------------------------------------
step "C. Evacuate n3 (va, vd)"
s_va="$(gstatus va)"; s_vd="$(gstatus vd)"
cli cluster evacuate "${HOSTID[3]}" --wait > "$WORK/cli-evacuate.out" 2>&1 &
evac=$!
max_n3=0; saw_queued=0
while kill -0 "$evac" 2>/dev/null; do
    l="$(qcj GET /migrations 2>/dev/null || echo '[]')"
    run="$(jq --arg h "${HOSTID[3]}" '[.[] | select(.src_host == $h and .state == "in_progress")] | length' <<<"$l")"
    q="$(jq --arg h "${HOSTID[3]}" '[.[] | select(.src_host == $h and .state == "queued")] | length' <<<"$l")"
    [ "$run" -gt "$max_n3" ] && max_n3="$run"
    [ "$q" -gt 0 ] && [ "$run" -gt 0 ] && saw_queued=1
    sleep 0.5
done
wait "$evac" && pass "CLI: evacuation finished" || fail "CLI cluster evacuate --wait failed"
cat "$WORK/cli-evacuate.out"
[ "$max_n3" -le 1 ] && pass "at most one migration at a time from n3 (max_per_host = 1)" ||
    fail "$max_n3 migrations ran at once from n3"
[ "$saw_queued" = 1 ] && pass "the second migration waited in the queue" ||
    echo "note: never saw a queued migration beside a running one"
[ "$(host_state 3)" = maintenance ] && pass "n3 is in maintenance" || fail "n3 is $(host_state 3)"
left="$(qcj GET /vms | jq --arg h "${HOSTID[3]}" '[.data[] | select(.host_id == $h)] | length')"
[ "$left" = 0 ] && pass "no VM left on n3" || fail "$left VMs still on n3"
[ -z "$(qemu_pids va | xargs -r -n1 ip netns identify | grep n3 || true)" ] &&
    [ -z "$(qemu_pids vd | xargs -r -n1 ip netns identify | grep n3 || true)" ] &&
    pass "no QEMU left in n3" || fail "QEMU processes still in n3"
[ "$(vm_node va)" = 1 ] && pass "va (anti-affinity db, vb on n2) went to n1" ||
    fail "va went to n$(vm_node va)"
echo "vd went to n$(vm_node vd)"
check_guest_continued va "$(gfield "$s_va" boot_id)" "$(gfield "$s_va" pass)" "evacuation"
check_guest_continued vd "$(gfield "$s_vd" boot_id)" "$(gfield "$s_vd" pass)" "evacuation"
cli cluster maintenance "${HOSTID[3]}" off && [ "$(host_state 3)" = online ] &&
    pass "n3 back online" || fail "n3 did not leave maintenance"

# ---------------------------------------------------------------------------
step "D. Kill n1's agent and cut its network"
for v in va vb vc vd; do echo "$v on n$(vm_node "$v")"; done
declare -A OLDPID=() OLDBOOT=() OLDNODE=()
victims=()
for v in va vb vc vd; do
    OLDNODE[$v]="$(vm_node "$v")"
    OLDBOOT[$v]="$(gfield "$(gstatus "$v")" boot_id)"
    if [ "${OLDNODE[$v]}" = 1 ]; then
        OLDPID[$v]="$(qemu_pids "$v")"
        victims+=("$v")
    fi
done
echo "HA VMs on n1: ${victims[*]} (QEMU ${OLDPID[*]})"
[ "${#victims[@]}" -ge 2 ] || fail "expected two HA VMs on n1, have: ${victims[*]}"
t0="$(date +%s)"
kill -9 "${PIDS[agent1]}"
ip -n n1 link set eth0 down
echo "n1 agent killed and network cut at $(date +%T)"
sleep 1
! pgrep -f "^$AGENT .*--name n1\$" >/dev/null && pass "n1's agent is dead; only its fence watchdog is left" ||
    fail "n1's agent survived SIGKILL"

declare -A GONE=() MOVED=()
for _ in $(seq 150); do
    now=$(( $(date +%s) - t0 ))
    for v in "${victims[@]}"; do
        if [ -z "${GONE[$v]:-}" ] && ! kill -0 ${OLDPID[$v]} 2>/dev/null; then GONE[$v]=$now; fi
        if [ -z "${MOVED[$v]:-}" ] && [ "$(vm_node "$v")" != 1 ]; then MOVED[$v]=$now; fi
    done
    done_all=1
    for v in "${victims[@]}"; do
        [ -n "${MOVED[$v]:-}" ] && [ "$(vm "$v" | jq -r .state)" = running ] || done_all=0
    done
    [ "$done_all" = 1 ] && break
    sleep 1
done
for v in "${victims[@]}"; do
    echo "$v: old QEMU gone at +${GONE[$v]:-never}s, claimed for another host at +${MOVED[$v]:-never}s"
    if [ -n "${GONE[$v]:-}" ] && [ -n "${MOVED[$v]:-}" ] && [ "${GONE[$v]}" -lt "${MOVED[$v]}" ]; then
        pass "$v: n1's fence watchdog killed its QEMU before QuantaCenter restarted it elsewhere"
    else
        fail "$v: old QEMU not gone before the restart (gone ${GONE[$v]:-never}, moved ${MOVED[$v]:-never})"
    fi
done
grep -q "Fence watchdog: lease expired .* killed VM" "$WORK/n1/watchdog.log" &&
    pass "watchdog log: $(grep "killed VM" "$WORK/n1/watchdog.log" | head -n2 | tr '\n' ' ')" ||
    fail "the n1 watchdog logged no kill"
h1="$(qcj GET "/hosts/${HOSTID[1]}")"
[ "$(jq -r .state <<<"$h1")" = fenced ] && [ "$(jq -r .fence_method <<<"$h1")" = quorum_lease ] &&
    pass "n1 fenced through the quorum lease" || fail "n1: $(jq -c '{state, fence_method}' <<<"$h1")"
for v in "${victims[@]}"; do
    wait_for 120 "guest $v up again" guest_up "$v" || continue
    s="$(gstatus "$v")"
    [ "$(gfield "$s" boot_id)" != "${OLDBOOT[$v]}" ] && pass "$v restarted on n$(vm_node "$v"): $s" ||
        fail "$v has its old boot id"
done
[ "$(vm_node va)" = 3 ] && pass "va restarted on n3: anti-affinity kept it off n2 (vb)" ||
    fail "va restarted on n$(vm_node va)"
check_exactly_once() {
    local v
    for v in "${victims[@]}"; do
        local r q
        r="$(vm "$v" | jq -r .ha_restarts)"
        q="$(qemu_nodes "$v")"
        [ "$r" = 1 ] && [ "$(wc -w <<<"$q")" = 1 ] && [ "$q" = "n$(vm_node "$v") " ] &&
            pass "$v restarted exactly once (ha_restarts=$r, QEMU on $q) $1" ||
            fail "$v: ha_restarts=$r, QEMU on: $q $1"
    done
}
check_exactly_once ""
for v in va vb vc vd; do
    printf '%s ' "${victims[@]}" | grep -qw "$v" && continue
    [ "$(vm "$v" | jq -r .ha_restarts)" = 0 ] && [ "$(vm_node "$v")" = "${OLDNODE[$v]}" ] &&
        pass "$v (not on n1) untouched" || fail "$v was moved or restarted"
done
echo "holding 30s to look for a second restart"
sleep 30
check_exactly_once "after 30s more"

echo "n1 returns"
ip -n n1 link set eth0 up
start_agent 1
back() { [ "$(host_state 1)" = online ]; }
wait_for 90 "n1 back online" back && pass "fenced n1 back in service"
gone_from_n1() {
    local l; l="$(agent 1 GET /vms)" || return 1
    for v in "${victims[@]}"; do jq -e --arg id "${VMID[$v]}" 'any(.[]; .id == $id)' <<<"$l" >/dev/null && return 1; done
    return 0
}
wait_for 30 "moved VMs removed from n1" gone_from_n1 && pass "n1 no longer holds the VMs that moved"
wait_for 60 "n1 holds its lease again" holds_lease 1 && pass "n1 holds its lease again"
qcj GET "/ha/events" > "$WORK/ha-events-d.json"

# ---------------------------------------------------------------------------
step "E. Partition: {QuantaCenter, n1} | {n2, n3}"
# Put an HA VM on n1 again (vc, live).
src_c="$(vm_node vc)"
m="$(qcj POST /migrations/trigger "$(jq -nc --arg v "${VMID[vc]}" --arg d "${HOSTID[1]}" \
    '{vm_id: $v, dst_host_id: $d}')")"
mid="$(jq -r .id <<<"$m")"
mig_done() { [ "$(qcj GET "/migrations/$mid" | jq -r .state)" = completed ]; }
wait_for 180 "vc back to n1" mig_done && pass "vc migrated n$src_c -> n1"
wait_for 30 "all hold the lease" all_hold_lease || true
declare -A EPID=() EBOOT=() EPASS=() ENODE=() ERESTARTS=()
for v in va vb vc vd; do
    ENODE[$v]="$(vm_node "$v")"; EPID[$v]="$(qemu_pids "$v")"
    s="$(gstatus "$v")"; EBOOT[$v]="$(gfield "$s" boot_id)"; EPASS[$v]="$(gfield "$s" pass)"
    ERESTARTS[$v]="$(vm "$v" | jq -r .ha_restarts)"
    echo "$v on n${ENODE[$v]} QEMU ${EPID[$v]} $s"
done
for n in 2 3; do
    for src in "$QC_IP" 10.77.0.11; do
        ip netns exec "n$n" iptables -A INPUT -s "$src" -j DROP
        ip netns exec "n$n" iptables -A OUTPUT -d "$src" -j DROP
    done
done
for dst in 10.77.0.12 10.77.0.13; do
    ip netns exec n1 iptables -A INPUT -s "$dst" -j DROP
    ip netns exec n1 iptables -A OUTPUT -d "$dst" -j DROP
done
echo "partitioned at $(date +%T)"
HOLD=$(( FAULTED + TTL + MARGIN + 25 ))
violations=0
for _ in $(seq "$HOLD"); do
    for v in va vb vd; do
        [ "$(qemu_pids "$v")" = "${EPID[$v]}" ] || { violations=$((violations + 1)); echo "$v QEMU changed: $(qemu_pids "$v")"; }
    done
    sleep 1
done
l="$(qcj GET /vms)"
for v in va vb vc vd; do
    r="$(jq -r --arg id "${VMID[$v]}" '.data[] | select(.id == $id) | "\(.host_id) \(.ha_restarts)"' <<<"$l")"
    [ "$r" = "${HOSTID[${ENODE[$v]}]} ${ERESTARTS[$v]}" ] && pass "$v neither moved nor restarted during the partition" ||
        fail "$v changed during the partition: $r"
done
[ "$violations" = 0 ] && pass "majority-side QEMUs (va, vb, vd) untouched for ${HOLD}s" ||
    fail "$violations QEMU changes on the majority side"
s="$(ha_status)"; echo "$s" > "$WORK/ha-status-partition.json"
[ "$(jq -r .cluster.has_quorum <<<"$s")" = false ] &&
    pass "QuantaCenter knows it has no quorum (reaches $(jq -c .cluster.reachable <<<"$s"))" ||
    fail "QuantaCenter claims quorum in the minority"
for n in 2 3; do
    st="$(host_state "$n")"
    [ "$st" != fenced ] && pass "n$n not fenced by the minority (state $st)" || fail "n$n was fenced by the minority"
done
for v in va vb vd; do
    s="$(gstatus "$v" "${ENODE[$v]}")"
    [ "$(gfield "$s" boot_id)" = "${EBOOT[$v]}" ] && [ "$(gfield "$s" pass)" -gt "${EPASS[$v]}" ] &&
        [ "$(gfield "$s" errors)" = 0 ] &&
        pass "$v kept running on the majority side: $s" || fail "$v on n${ENODE[$v]}: $s"
done
c="$(agent 1 GET /cluster/status)"; echo "n1 cluster status: $c"
[ "$(jq -r .holds_lease <<<"$c")" = false ] && pass "n1 (minority) lost its lease" || fail "n1 still holds a lease"
jq -e --arg id "${VMID[vc]}" '.self_fenced_vms | index($id)' <<<"$c" >/dev/null &&
    [ -z "$(qemu_pids vc)" ] && pass "n1 self-fenced its HA VM vc" ||
    fail "vc not self-fenced on n1 (QEMU: $(qemu_pids vc))"

echo "healing the partition"
# n2's heartbeats arrive last, when n1 and n3 are already enough to fence it.
ip netns exec n2 iptables -I OUTPUT -d "$QC_IP" -p tcp --dport 8443 -j DROP
for src in "$QC_IP" 10.77.0.11; do ip netns exec n2 iptables -D OUTPUT -d "$src" -j DROP; done
ip netns exec n2 iptables -F INPUT
for n in 1 3; do ip netns exec "n$n" iptables -F; done
sleep 4
ip netns exec n2 iptables -F
wait_for 90 "all hosts online after the partition" all_online &&
    pass "n2 and n3 online again (fencing aborted, nothing restarted)"
wait_for 60 "all hold the lease" all_hold_lease && pass "every agent holds its lease again"
vc_back() { [ "$(vm_node vc)" = 1 ] && guest_up vc 1 && [ "$(gfield "$(gstatus vc 1)" boot_id)" != "${EBOOT[vc]}" ]; }
wait_for 120 "vc restarted in place on n1" vc_back && pass "vc restarted in place on n1: $(gstatus vc 1)"
for v in va vb vc vd; do
    r="$(vm "$v" | jq -r .ha_restarts)"
    [ "$r" = "${ERESTARTS[$v]}" ] && pass "$v ha_restarts unchanged ($r)" || fail "$v ha_restarts $r (was ${ERESTARTS[$v]})"
done
qcj GET "/ha/events" > "$WORK/ha-events.json"

# ---------------------------------------------------------------------------
# F needs to know where a VM is while QuantaCenter is down, so it asks for
# QEMU processes, not for QuantaCenter's records.
snapshot() {  # remember every VM's node, QEMU, boot id, passes, restarts
    local v s
    for v in va vb vc vd; do
        # (It may still be booting after the step before.)
        wait_for 120 "guest $v up" guest_up "$v" || true
        ENODE[$v]="$(vm_node "$v")"; EPID[$v]="$(qemu_pids "$v")"
        s="$(gstatus "$v" "${ENODE[$v]}")"
        EBOOT[$v]="$(gfield "$s" boot_id)"; EPASS[$v]="$(gfield "$s" pass)"
        ERESTARTS[$v]="$(vm "$v" | jq -r .ha_restarts)"
        echo "$v on n${ENODE[$v]} QEMU ${EPID[$v]} $s"
    done
}
check_untouched() {  # check_untouched LABEL VM...: same place, QEMU and boot
    local what="$1" v s; shift
    for v in "$@"; do
        s="$(gstatus "$v" "${ENODE[$v]}")"
        [ "$(vm_node "$v")" = "${ENODE[$v]}" ] && [ "$(qemu_pids "$v")" = "${EPID[$v]}" ] &&
            [ "$(gfield "$s" boot_id)" = "${EBOOT[$v]}" ] &&
            [ "$(vm "$v" | jq -r .ha_restarts)" = "${ERESTARTS[$v]}" ] &&
            pass "$v untouched $what" ||
            fail "$v changed $what: on n$(vm_node "$v"), QEMU $(qemu_pids "$v") on $(qemu_nodes "$v"), $s"
    done
}
last_event() { qcj GET /ha/events | jq -r '[.[].id] | max // 0'; }
events_since() {  # events_since ID TYPE [ENTITY]: how many
    qcj GET /ha/events | jq --argjson i "$1" --arg t "$2" --arg e "${3:-}" \
        '[.[] | select(.id > $i and .event_type == $t and ($e == "" or .entity_id == $e))] | length'
}
settled() { all_online && all_hold_lease; }

step "F1. QuantaCenter down for longer than any timeout, all nodes healthy"
wait_for 60 "cluster settled" settled || true
snapshot
ev="$(last_event)"
kill_qc
DOWN=$(( FAULTED + TTL + MARGIN + 10 ))
sleep "$DOWN"
start_qc
echo "QuantaCenter back at $(date +%T) after ${DOWN}s"
for _ in $(seq $(( FAULTED + TTL + MARGIN + 5 ))); do sleep 1; done
for t in host_faulted host_fencing host_fenced vm_restart_claimed; do
    n="$(events_since "$ev" "$t")"
    [ "$n" = 0 ] && pass "no $t event after the outage" || fail "$n $t event(s) after the outage"
done
wait_for 30 "cluster settled after the outage" settled && pass "all nodes online, holding their leases"
check_untouched "by a ${DOWN}s QuantaCenter outage" va vb vc vd

# ---------------------------------------------------------------------------
step "F2. QuantaCenter killed while it fences a node, and after it claimed the VMs"
F="${ENODE[va]}"
victims=()
for v in va vb vc vd; do
    [ "${ENODE[$v]}" = "$F" ] && [ "$v" != vd ] && victims+=("$v")
done
others=()
for v in va vb vc vd; do [ "${ENODE[$v]}" = "$F" ] || others+=("$v"); done
echo "losing n$F with HA VMs: ${victims[*]}"
ev="$(last_event)"
kill -9 "${PIDS[agent$F]}"
ip -n "n$F" link set eth0 down
holding() {
    ha_status | jq -e --arg h "${HOSTID[$F]}" \
        '.cluster.fencing[] | select(.host_id == $h and .fenced_in_secs != null)' >/dev/null
}
wait_for 60 "QuantaCenter waits for n$F's lease to end" holding &&
    pass "n$F is being fenced; its lease was revoked"
kill_qc
sleep 2
start_qc
[ "$(events_since "$ev" host_fenced)" = 0 ] && pass "QuantaCenter stopped before n$F was fenced" ||
    fail "n$F was fenced before QuantaCenter was killed: F2 tested nothing"
resumed() { [ "$(events_since "$ev" fence_resumed "${HOSTID[$F]}")" = 1 ]; }
wait_for 30 "fencing taken up again" resumed && pass "the new QuantaCenter took up the fencing of n$F"
claimed() { for v in "${victims[@]}"; do [ "$(vm_node "$v")" != "$F" ] || return 1; done; }
t0="$(date +%s)"
for _ in $(seq 600); do claimed 2>/dev/null && break; sleep 0.1; done
for v in "${victims[@]}"; do
    kill -0 "${EPID[$v]}" 2>/dev/null &&
        fail "$v was claimed for another host while its old QEMU ran" ||
        pass "$v: its old QEMU was gone when it was claimed"
done
claimed && pass "HA VMs claimed $(( $(date +%s) - t0 ))s later, without an admin" ||
    fail "HA VMs of n$F not claimed: $(ha_status | jq -c .cluster.fencing)"
# Again, before (or while) they start.
kill_qc
start_qc
running_again() {
    for v in "${victims[@]}"; do
        [ "$(vm "$v" | jq -r .state)" = running ] && guest_up "$v" || return 1
    done
}
wait_for 180 "HA VMs of n$F up again" running_again && pass "HA VMs of n$F run again"
h="$(qcj GET "/hosts/${HOSTID[$F]}")"
[ "$(jq -r .state <<<"$h")" = fenced ] && [ "$(jq -r .fence_method <<<"$h")" = quorum_lease ] &&
    pass "n$F was fenced through the quorum lease" || fail "n$F: $(jq -c '{state, fence_method}' <<<"$h")"
sleep 20
for v in "${victims[@]}"; do
    r="$(vm "$v" | jq -r .ha_restarts)"; q="$(qemu_nodes "$v")"
    [ "$r" = $(( ERESTARTS[$v] + 1 )) ] && [ "$q" = "n$(vm_node "$v") " ] &&
        pass "$v restarted exactly once, across two QuantaCenter restarts (QEMU on $q)" ||
        fail "$v: ha_restarts=$r (was ${ERESTARTS[$v]}), QEMU on: $q"
done
check_untouched "by the failure of n$F" "${others[@]}"
echo "n$F returns"
ip -n "n$F" link set eth0 up
start_agent "$F"
wait_for 90 "cluster settled with n$F" settled && pass "n$F back in service"

# ---------------------------------------------------------------------------
# Start a migration of VM $1 to node $2, kill QuantaCenter once memory is being
# copied, and wait until QEMU has finished it. Sets MID.
migrate_and_kill_qc() {
    local v="$1" dst="$2" m
    m="$(qcj POST /migrations/trigger "$(jq -nc --arg v "${VMID[$v]}" --arg d "${HOSTID[$dst]}" \
        '{vm_id: $v, dst_host_id: $d, max_bandwidth_mbps: 400}')")"
    MID="$(jq -r .id <<<"$m")"
    for _ in $(seq 600); do
        qcj GET "/migrations/$MID" | jq -e '.state == "in_progress" and .progress.ram.transferred > 0' >/dev/null && break
        sleep 0.1
    done
    kill_qc
    guest_on_dst() { [ -n "$(gfield "$(gstatus "$v" "$dst")" pass)" ]; }
    wait_for 240 "$v's guest reaches n$dst without QuantaCenter" guest_on_dst &&
        pass "$v's migration to n$dst finished without QuantaCenter"
}
mig_state() { [ "$(qcj GET "/migrations/$MID" | jq -r .state)" = "$1" ]; }
other_node() {  # a node without VM $1
    local n
    for n in 1 2 3; do
        [ "$n" != "${ENODE[$1]}" ] && { echo "$n"; return; }
    done
}

step "F3. QuantaCenter killed during a live migration"
snapshot
S="${ENODE[vc]}"; T="$(other_node vc)"
migrate_and_kill_qc vc "$T"
start_qc
taken_up() { grep -q "Migration $MID of VM .* taking it up" "$WORK/qc/quantacenter.log"; }
wait_for 15 "migration taken up" taken_up && pass "the new QuantaCenter took up the migration"
wait_for 60 "migration settled" mig_state completed && pass "migration recorded as completed"
[ "$(vm_node vc)" = "$T" ] && pass "QuantaCenter places vc on n$T" || fail "vc is on n$(vm_node vc)"
wait_for 30 "vc's source QEMU exits" only_on vc "$T" && pass "vc runs on n$T only"
check_guest_continued vc "${EBOOT[vc]}" "${EPASS[vc]}" "a migration without QuantaCenter"

# ---------------------------------------------------------------------------
step "F4. The same, and the source node is lost before QuantaCenter returns"
wait_for 60 "cluster settled" settled || true
snapshot
S="${ENODE[vc]}"; T="$(other_node vc)"
ev="$(last_event)"
migrate_and_kill_qc vc "$T"
kill -9 "${PIDS[agent$S]}"
ip -n "n$S" link set eth0 down
echo "n$S lost at $(date +%T)"
start_qc
wait_for 90 "migration settled by the destination" mig_state completed &&
    pass "migration settled by asking the destination"
source_fenced() { [ "$(host_state "$S")" = fenced ]; }
wait_for 90 "n$S fenced" source_fenced && pass "n$S fenced"
sleep 20
r="$(vm vc | jq -r .ha_restarts)"
[ "$(vm_node vc)" = "$T" ] && [ "$r" = "${ERESTARTS[vc]}" ] &&
    pass "vc was not restarted: it runs on n$T" ||
    fail "vc: on n$(vm_node vc), ha_restarts=$r (was ${ERESTARTS[vc]})"
only_on vc "$T" && pass "one QEMU runs vc, on n$T" || fail "vc's QEMU on: $(qemu_nodes vc)"
check_guest_continued vc "${EBOOT[vc]}" "${EPASS[vc]}" "losing its old host"
echo "n$S returns"
ip -n "n$S" link set eth0 up
start_agent "$S"
wait_for 90 "cluster settled with n$S" settled && pass "n$S back in service"

qcj GET "/ha/events" > "$WORK/ha-events-f.json"

# ---------------------------------------------------------------------------
agent_vm() { agent "$1" GET "/vms/${VMID[$2]}"; }
taken_back() { [ "$(agent_vm "$1" "$2" | jq -r '"\(.state) \(.pid)"')" = "running $3" ]; }
restart_agent() { kill -9 "${PIDS[agent$1]}"; wait "${PIDS[agent$1]}" 2>/dev/null || true; start_agent "$1"; }

no_failover() {  # no_failover EVENT_ID LABEL: HA has done nothing since
    local t n
    for t in host_fencing host_fenced vm_restart_claimed vm_lost; do
        n="$(events_since "$1" "$t")"
        [ "$n" = 0 ] && pass "no $t event $2" || fail "$n $t event(s) $2"
    done
}

step "G1. Every agent is killed and started again; the VMs run on"
snapshot
ev="$(last_event)"
for n in 1 2 3; do restart_agent "$n"; done
for v in va vb vc vd; do
    wait_for 20 "$v known to its host's new agent" taken_back "${ENODE[$v]}" "$v" "${EPID[$v]}" &&
        pass "$v: the new agent on n${ENODE[$v]} took back QEMU ${EPID[$v]}"
done
wait_for 60 "cluster settled" settled && pass "every node in service, holding its lease"
sleep $((TTL + 5))
for v in va vb vc vd; do
    [ "$(qemu_pids "$v")" = "${EPID[$v]}" ] && pass "$v still runs in the same QEMU" ||
        fail "$v's QEMU: $(qemu_pids "$v") (was ${EPID[$v]})"
    check_guest_continued "$v" "${EBOOT[$v]}" "${EPASS[$v]}" "an agent restart"
done
no_failover "$ev" "after the agent restarts"
S="${ENODE[vc]}"; T="$(other_node vc)"
m="$(qcj POST /migrations/trigger "$(jq -nc --arg v "${VMID[vc]}" --arg d "${HOSTID[$T]}" \
    '{vm_id: $v, dst_host_id: $d}')")"
MID="$(jq -r .id <<<"$m")"
wait_for 120 "migration of a VM that was taken back" mig_state completed &&
    pass "vc, taken back on n$S, migrated to n$T"
wait_for 30 "vc only on n$T" only_on vc "$T" && pass "vc runs on n$T only"
check_guest_continued vc "${EBOOT[vc]}" "${EPASS[vc]}" "an agent restart and a migration"

step "G2. An HA VM's QEMU is killed on a healthy node"
wait_for 60 "cluster settled" settled || true
snapshot
N="${ENODE[vc]}"
kill -9 "${EPID[vc]}"
restarted() { local p; p="$(qemu_pids vc)"; [ -n "$p" ] && [ "$p" != "${EPID[vc]}" ] && guest_up vc; }
wait_for 90 "vc restarted" restarted && pass "vc runs again"
only_on vc "$N" && pass "vc restarted in place, on n$N" || fail "vc's QEMU on: $(qemu_nodes vc)"
[ "$(host_state "$N")" = online ] && pass "n$N was not fenced for it" || fail "n$N: $(host_state "$N")"

step "G3. The same while the node's agent is down"
wait_for 60 "cluster settled" settled || true
snapshot
kill -9 "${PIDS[agent$N]}"; wait "${PIDS[agent$N]}" 2>/dev/null || true
kill -9 "${EPID[vc]}"
sleep 1
start_agent "$N"
wait_for 90 "vc restarted" restarted && pass "vc, killed while no agent watched, runs again"
only_on vc "$N" && pass "one QEMU runs vc, on n$N" || fail "vc's QEMU on: $(qemu_nodes vc)"

step "G4. An agent stays away for longer than its lease"
wait_for 60 "cluster settled" settled || true
snapshot
N="${ENODE[vd]}"     # vd is not HA-protected
if [ "${ENODE[vc]}" != "$N" ]; then     # an HA VM beside it
    m="$(qcj POST /migrations/trigger "$(jq -nc --arg v "${VMID[vc]}" --arg d "${HOSTID[$N]}" \
        '{vm_id: $v, dst_host_id: $d}')")"
    MID="$(jq -r .id <<<"$m")"
    wait_for 120 "vc on n$N" mig_state completed || true
    snapshot
fi
kill -9 "${PIDS[agent$N]}"; wait "${PIDS[agent$N]}" 2>/dev/null || true
moved_vc() { [ "$(vm_node vc)" != "$N" ] && guest_up vc; }
wait_for 120 "vc restarted elsewhere" moved_vc && pass "vc, HA-protected, was fenced and runs on n$(vm_node vc)"
[ "$(qemu_pids vd)" = "${EPID[vd]}" ] && pass "vd, not HA-protected, runs on without an agent" ||
    fail "vd's QEMU: $(qemu_pids vd) (was ${EPID[vd]})"
start_agent "$N"
wait_for 90 "cluster settled with n$N" settled && pass "n$N back in service"
taken_back "$N" vd "${EPID[vd]}" && pass "vd taken back" || fail "vd: $(agent_vm "$N" vd)"
check_guest_continued vd "${EBOOT[vd]}" "${EPASS[vd]}" "a long agent outage"
[ "$(wc -w <<<"$(qemu_nodes vc)")" = 1 ] && pass "one QEMU runs vc" || fail "vc's QEMU on: $(qemu_nodes vc)"

step "G5. An agent restarts during a live migration"
for side in destination source; do
    wait_for 90 "cluster settled" settled || true
    snapshot
    S="${ENODE[vc]}"; T="$(other_node vc)"
    m="$(qcj POST /migrations/trigger "$(jq -nc --arg v "${VMID[vc]}" --arg d "${HOSTID[$T]}" \
        '{vm_id: $v, dst_host_id: $d, max_bandwidth_mbps: 200}')")"
    MID="$(jq -r .id <<<"$m")"
    for _ in $(seq 600); do
        qcj GET "/migrations/$MID" | jq -e '.state == "in_progress" and .progress.ram.transferred > 0' >/dev/null && break
        sleep 0.1
    done
    if [ "$side" = source ]; then restart_agent "$S"; else restart_agent "$T"; fi
    settled_mig() { qcj GET "/migrations/$MID" | jq -e '.state | IN("completed", "failed", "cancelled")' >/dev/null; }
    wait_for 120 "migration settled" settled_mig &&
        pass "$side agent restarted: migration $(qcj GET "/migrations/$MID" | jq -r .state)"
    sleep 15
    n="$(vm_node vc)"
    only_on vc "$n" && pass "one QEMU runs vc, on n$n, where QuantaCenter has it" ||
        fail "vc is on n$n, its QEMU on: $(qemu_nodes vc)"
    check_guest_continued vc "${EBOOT[vc]}" "${EPASS[vc]}" "a restart of the $side agent"
done

qcj GET "/ha/events" > "$WORK/ha-events-g.json"
qcj GET /migrations > "$WORK/migrations.json"

echo
if [ "$FAILS" -gt 0 ]; then
    echo "$FAILS check(s) failed; logs are uploaded as the job's artifact."
    for f in "$WORK/qc/quantacenter.log" "$WORK"/n*/agent.log "$WORK"/n*/watchdog.log; do
        echo "----- $f (last 60 lines)"; tail -n 60 "$f"
    done
    exit 1
fi
echo "All multi-node checks passed."
