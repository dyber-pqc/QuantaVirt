#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# End-to-end test: the agent boots a VM with the QuantaVirt QEMU build.
#
# Builds a small bootable ISO (the host's distro kernel and a busybox
# initramfs that serves a web page on port 80), starts the agent with
# require_quantavirt_build = true, then, through the agent's API only:
#
#   - /api/v1/system/health reports the QuantaVirt build (/opt/quantavirt),
#     with post-quantum TLS and sealed boot images;
#   - registers and starts a VM with the given firmware;
#   - the QEMU the agent started is the QuantaVirt build, runs with
#     sealed-boot-images=on under the seccomp sandbox (Seccomp: 2,
#     NoNewPrivs: 1);
#   - query-boot-images, asked independently of the agent, reports the
#     firmware: for "uefi" the sealed memfd with the SHA-256 of the OVMF file
#     on disk, for "bios" SeaBIOS from QEMU's own firmware directory;
#   - the guest boots and its web server answers through the VM's port
#     forward (so firmware, boot loader, kernel and virtio-net all ran);
#   - stopping the VM through the API ends its QEMU.
#
#   agent-qemu-e2e.sh AGENT_BINARY [bios|uefi]
#
# Run as root, with the QuantaVirt QEMU unpacked in /opt/quantavirt/qemu.
# Needs: a distro kernel (linux-image-generic), busybox-static, grub-pc-bin,
# grub-efi-amd64-bin, xorriso, mtools, zstd, curl, jq, python3; ovmf for uefi.
set -euo pipefail

AGENT="$(realpath "$1")"
FW="${2:-bios}"
QEMU_DIR=/opt/quantavirt/qemu
LOG_DIR="${QV_E2E_LOG_DIR:-$PWD/e2e-logs-$FW}"
API_PORT=18089
GUEST_PORT=18080
VM_ID="e2e-$FW"
IMAGES=/var/lib/quantavirt/images
ISO="$IMAGES/agent-e2e.iso"
MARKER="quantavirt-e2e-guest-ok"

case "$FW" in bios|uefi) ;; *) echo "firmware must be bios or uefi" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
[ -x "$QEMU_DIR/bin/qemu-system-x86_64" ] || {
    echo "::error::no QuantaVirt QEMU in $QEMU_DIR" >&2; exit 2; }

FAILS=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }

WORK="$(mktemp -d)"
mkdir -p "$LOG_DIR"
AGENT_PID=
cleanup() {
    [ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null || true
    pkill -f "^$QEMU_DIR/bin/qemu-system" 2>/dev/null || true
    cp "$WORK/agent.log" "$LOG_DIR/" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# 1. Guest: distro kernel + busybox initramfs on a BIOS and UEFI bootable ISO.
KVER="$(ls /lib/modules | grep -- '-generic$' | sort -V | tail -n1)"
[ -n "$KVER" ] || { echo "::error::no -generic kernel installed" >&2; exit 2; }
echo "Guest kernel: $KVER"

R="$WORK/root"
mkdir -p "$R"/{bin,dev,proc,sys,tmp,mod,www}
cp /bin/busybox "$R/bin/busybox"
: > "$R/modules.order"
for m in virtio_pci virtio_net; do
    modprobe -S "$KVER" --show-depends "$m" | while read -r kind path _; do
        [ "$kind" = insmod ] || continue   # "builtin ..." needs nothing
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
echo "Guest modules: $(tr '\n' ' ' < "$R/modules.order")"

cat > "$R/init" <<EOF
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
for m in \$(cat /modules.order); do insmod /mod/\$m; done
ip link set lo up
for i in \$(seq 50); do [ -e /sys/class/net/eth0 ] && break; sleep 0.2; done
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
ip route add default via 10.0.2.2
echo "$MARKER \$(uname -r)" > /www/index.html
httpd -p 80 -h /www
echo "e2e guest ready" > /dev/console
while :; do sleep 3600; done
EOF
chmod 755 "$R/init"
(cd "$R" && find . | cpio -o -H newc --quiet | gzip -9) > "$WORK/initrd.gz"

I="$WORK/iso"
mkdir -p "$I/boot/grub"
cp "/boot/vmlinuz-$KVER" "$I/boot/vmlinuz"
cp "$WORK/initrd.gz" "$I/boot/initrd.gz"
cat > "$I/boot/grub/grub.cfg" <<'EOF'
set timeout=0
menuentry "QuantaVirt e2e guest" {
    linux /boot/vmlinuz console=ttyS0 panic=-1
    initrd /boot/initrd.gz
}
EOF
mkdir -p "$IMAGES"
grub-mkrescue -o "$ISO" "$I" 2>"$WORK/grub-mkrescue.log" || {
    cat "$WORK/grub-mkrescue.log"; exit 1; }
echo "Guest ISO: $ISO ($(stat -c %s "$ISO") bytes)"

# ---------------------------------------------------------------------------
# 2. The agent, refusing any QEMU but the QuantaVirt build.
TOKEN="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
cat > "$WORK/agent.toml" <<EOF
[server]
host = "127.0.0.1"
port = $API_PORT

[tls]
enabled = false

[qemu]
sandbox = true
require_quantavirt_build = true
EOF

# The API is plaintext here only because it is loopback inside the CI VM;
# the agent's TLS (X25519MLKEM768) has its own tests.
QUANTAVIRT_AGENT_TOKEN="$TOKEN" "$AGENT" --config "$WORK/agent.toml" \
    --no-tls --no-heartbeat --name e2e > "$WORK/agent.log" 2>&1 &
AGENT_PID=$!

BASE="http://127.0.0.1:$API_PORT"
api() {  # api METHOD PATH [JSON]
    curl -sS -X "$1" -H "Authorization: Bearer $TOKEN" \
        -H 'Content-Type: application/json' ${3:+--data "$3"} \
        -w '\n%{http_code}' "$BASE/api/v1$2"
}
body() { sed '$d' <<<"$1"; }
code() { tail -n1 <<<"$1"; }

for _ in $(seq 60); do
    curl -fsS "$BASE/health" >/dev/null 2>&1 && break
    kill -0 "$AGENT_PID" 2>/dev/null || { cat "$WORK/agent.log"; exit 1; }
    sleep 0.5
done
curl -fsS "$BASE/health" >/dev/null || { cat "$WORK/agent.log"; exit 1; }
pass "agent is up"

# ---------------------------------------------------------------------------
# 3. The agent's view of QEMU.
r="$(api GET /system/health)"
q="$(body "$r" | jq -c .qemu)"
echo "system/health qemu: $q"
[ "$(jq -r .binary <<<"$q")" = "$QEMU_DIR/bin/qemu-system-x86_64" ] &&
    pass "agent chose the QuantaVirt build in $QEMU_DIR" ||
    fail "agent runs $(jq -r .binary <<<"$q"), not $QEMU_DIR/bin/qemu-system-x86_64"
for f in quantavirt_build pq_tls sealed_boot_images; do
    [ "$(jq -r ".$f" <<<"$q")" = true ] && pass "health: $f" || fail "health: $f is not true"
done

# ---------------------------------------------------------------------------
# 4. Register and start the VM.
req="$(jq -nc --arg id "$VM_ID" --arg fw "$FW" --arg iso "$ISO" \
    --argjson hp "$GUEST_PORT" \
    '{id: $id, name: $id, vcpus: 1, memory_mb: 512, firmware: $fw,
      cdrom_path: $iso,
      port_forwards: [{protocol: "tcp", host_port: $hp, guest_port: 80}]}')"
r="$(api POST /vms "$req")"
[ "$(code "$r")" = 201 ] && pass "VM registered" ||
    { fail "register: $(code "$r") $(body "$r")"; exit 1; }

r="$(api POST "/vms/$VM_ID/start")"
if [ "$(code "$r")" = 200 ] && [ "$(body "$r" | jq -r .state)" = running ]; then
    pass "VM started through the API"
else
    fail "start: $(code "$r") $(body "$r")"
    cat "$WORK/agent.log"
    exit 1
fi
QPID="$(body "$r" | jq -r .pid)"
echo "QEMU pid: $QPID"

# ---------------------------------------------------------------------------
# 5. The QEMU process itself.
exe="$(readlink "/proc/$QPID/exe")"
[ "$exe" = "$QEMU_DIR/bin/qemu-system-x86_64" ] && pass "QEMU is $exe" ||
    fail "QEMU process is $exe"
cmdline="$(tr '\0' ' ' < "/proc/$QPID/cmdline")"
echo "QEMU command line: $cmdline"
grep -q 'sealed-boot-images=on' <<<"$cmdline" && pass "sealed-boot-images=on" ||
    fail "sealed-boot-images=on missing"
grep -q -- '-sandbox on' <<<"$cmdline" && pass "-sandbox on" || fail "-sandbox missing"
grep -q '^Seccomp:[[:space:]]*2' "/proc/$QPID/status" && pass "seccomp filter active" ||
    fail "no seccomp filter on QEMU"
grep -q '^NoNewPrivs:[[:space:]]*1' "/proc/$QPID/status" && pass "no_new_privs set" ||
    fail "no_new_privs not set on QEMU"
if [ "$FW" = uefi ]; then
    grep -q -- '-bios /dev/fdset/' <<<"$cmdline" && pass "OVMF passed as an fdset" ||
        fail "OVMF not passed through /dev/fdset"
fi

# ---------------------------------------------------------------------------
# 6. query-boot-images, asked directly (not through the agent).
OVMF=
if [ "$FW" = uefi ]; then
    # The agent's search order (vm_launcher::firmware_file).
    for p in /usr/share/OVMF/OVMF_CODE.fd /usr/share/edk2/ovmf/OVMF_CODE.fd \
             /usr/share/qemu/OVMF.fd; do
        [ -e "$p" ] && { OVMF="$p"; break; }
    done
    echo "OVMF: $OVMF -> $(realpath "$OVMF")"
fi
python3 - "/var/lib/quantavirt/vms/$VM_ID/qmp.sock" "$FW" "$OVMF" \
    "$QEMU_DIR" > "$WORK/qmp.out" <<'EOF' || true
import hashlib, json, socket, sys

sock, fw, ovmf, qemu_dir = sys.argv[1:5]
s = socket.socket(socket.AF_UNIX)
s.settimeout(30)
s.connect(sock)
f = s.makefile('rw')

def cmd(c):
    f.write(json.dumps({'execute': c}) + '\n')
    f.flush()
    while True:
        r = json.loads(f.readline())
        if 'return' in r or 'error' in r:
            return r

json.loads(f.readline())
cmd('qmp_capabilities')
st = cmd('query-status')['return']['status']
imgs = cmd('query-boot-images')['return']
print('query-status:', st)
for i in imgs:
    print('boot image:', json.dumps(i))
ok = st == 'running'
if fw == 'uefi':
    want = hashlib.sha256(open(ovmf, 'rb').read()).hexdigest()
    match = [i for i in imgs
             if i['sealed'] and i['sha256'] == want
             and i['path'].startswith('/dev/fdset/')]
    print('OVMF sha256 on disk:', want)
    ok = ok and len(match) == 1
else:
    bios = [i for i in imgs if i['path'].endswith('/bios-256k.bin')]
    ok = ok and len(bios) == 1 and bios[0]['qemu-data-dir'] \
        and bios[0]['path'].startswith(qemu_dir + '/')
print('RESULT', 'ok' if ok else 'bad')
EOF
cat "$WORK/qmp.out"
if grep -q '^RESULT ok' "$WORK/qmp.out"; then
    [ "$FW" = uefi ] &&
        pass "QEMU loaded OVMF from a sealed memfd with the file's SHA-256" ||
        pass "QEMU loaded SeaBIOS from its own firmware directory"
else
    fail "query-boot-images does not show the expected firmware"
fi
grep -q 'boot image .* sha256' "$WORK/agent.log" &&
    pass "agent checked query-boot-images at start" ||
    fail "agent log has no boot image check"

# ---------------------------------------------------------------------------
# 7. The guest boots and answers through the port forward.
got=
for _ in $(seq 120); do
    got="$(curl -s --max-time 3 "http://127.0.0.1:$GUEST_PORT/" || true)"
    grep -q "$MARKER" <<<"$got" && break
    kill -0 "$QPID" 2>/dev/null || break
    sleep 2
done
if grep -q "$MARKER" <<<"$got"; then
    pass "guest booted and answered through the port forward: $got"
else
    fail "guest did not answer on port $GUEST_PORT"
fi

# ---------------------------------------------------------------------------
# 8. Stop through the API.
r="$(api POST "/vms/$VM_ID/stop")"
[ "$(code "$r")" = 200 ] && pass "VM stopped through the API" ||
    fail "stop: $(code "$r") $(body "$r")"
for _ in $(seq 30); do kill -0 "$QPID" 2>/dev/null || break; sleep 1; done
kill -0 "$QPID" 2>/dev/null && fail "QEMU still running after stop" ||
    pass "QEMU exited"
r="$(api DELETE "/vms/$VM_ID")"
[ "$(code "$r")" = 204 ] && pass "VM unregistered" || fail "delete: $(code "$r")"

echo
if [ "$FAILS" -gt 0 ]; then
    echo "$FAILS check(s) failed; agent log:"
    cat "$WORK/agent.log"
    exit 1
fi
echo "All checks passed ($FW)."
