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
#     firmware: for "uefi" the sealed memfd with the SHA-256 of the UEFI
#     firmware in the QEMU package, for "bios" SeaBIOS from QEMU's own
#     firmware directory;
#   - the guest boots and its web server answers through the VM's port
#     forward (so firmware, boot loader, kernel and virtio-net all ran);
#   - the VM shows the Dyber duck when it starts;
#   - stopping the VM through the API ends its QEMU.
#
# With bios, also an encrypted disk (roadmap item 5 of the QEMU fork): the
# agent publishes its ML-KEM-768 disk key, quantavirt-keytool wraps a fresh
# passphrase to it for the VM's id, and the VM starts with a qcow2+LUKS disk
# that QEMU's secret_mlkem object unlocks:
#   - QEMU got the host key through a pipe that is empty afterwards, and
#     the host-key object is gone once the VM runs (object-del);
#   - what the guest writes to its disk is not in the image file in clear,
#     and qemu-img reports LUKS encryption;
#   - after a restart the guest reads its data back;
#   - a passphrase wrapped for another VM id does not open.
#
# With uefi, also a VM with a TPM 2.0 (tpm.rs in the agent), whose guest keeps
# a boot counter in the TPM's NV memory:
#   - OVMF measured the boot into PCR 0;
#   - once the VM stops, however it stops (through the API, by itself, QEMU
#     killed), the emulator is gone and the TPM's state is only there sealed
#     to the host's ML-KEM-768 key;
#   - the counter goes on after each of them, so no start uses old state;
#   - another VM cannot use the sealed state.
# The emulator is what the agent finds: $QUANTAVIRT_TPM_SIMULATOR,
# quantatpm-sim or swtpm.
#
#   agent-qemu-e2e.sh AGENT_BINARY [bios|uefi]
#
# quantavirt-keytool is taken from next to the agent, or from $QV_KEYTOOL.
#
# Run as root, with the QuantaVirt QEMU unpacked in /opt/quantavirt/qemu.
# Needs: a distro kernel (linux-image-generic), busybox-static, grub-pc-bin,
# grub-efi-amd64-bin, xorriso, mtools, zstd, curl, jq, python3; a TPM
# emulator for uefi (AppArmor must let swtpm use /var/lib/quantavirt/vms, see
# "VM TPMs" in docs/admin_guide/security.md).
set -euo pipefail

AGENT="$(realpath "$1")"
FW="${2:-bios}"
KEYTOOL="${QV_KEYTOOL:-$(dirname "$AGENT")/quantavirt-keytool}"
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
for m in virtio_pci virtio_net virtio_blk; do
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
# A disk, if there is one: write a marker on first boot, report it after.
for i in \$(seq 25); do [ -b /dev/vda ] && break; sleep 0.2; done
if [ -b /dev/vda ]; then
    if head -c 8 /dev/vda | grep -q QVDISKOK; then
        echo "disk: persisted" > /www/disk.txt
    else
        printf 'QVDISKOK quantavirt-encrypted-disk-plaintext\\n' |
            dd of=/dev/vda conv=fsync 2>/dev/null
        sync
        echo "disk: written" > /www/disk.txt
    fi
fi
# A TPM, if there is one: a boot counter in NV index 0x01500001 ("boot0001"
# after the first boot). Raw commands, so that busybox is enough; owner
# authorization with an empty password.
if [ -c /dev/tpm0 ]; then
    exec 3<>/dev/tpm0
    tpm() { printf "\$1" >&3; dd bs=4096 count=1 <&3 2>/dev/null; }
    auth='\\x00\\x00\\x00\\x09\\x40\\x00\\x00\\x09\\x00\\x00\\x00\\x00\\x00'
    index='\\x40\\x00\\x00\\x01\\x01\\x50\\x00\\x01'
    # TPM2_NV_Read, 8 bytes; the data starts at byte 16 of the response.
    last=\$(tpm "\\x80\\x02\\x00\\x00\\x00\\x23\\x00\\x00\\x01\\x4e\$index\$auth\\x00\\x08\\x00\\x00" |
        dd bs=1 skip=16 count=8 2>/dev/null)
    if [ -z "\$last" ]; then
        last=boot0000
        # TPM2_NV_DefineSpace: 8 bytes, owner and auth read and write, no DA.
        tpm "\\x80\\x02\\x00\\x00\\x00\\x2d\\x00\\x00\\x01\\x2a\\x40\\x00\\x00\\x01\$auth\\x00\\x00\\x00\\x0e\\x01\\x50\\x00\\x01\\x00\\x0b\\x02\\x06\\x00\\x06\\x00\\x00\\x00\\x08" >/dev/null
    fi
    next=\$(printf 'boot%04d' \$((1\${last#boot} - 9999)))
    # TPM2_NV_Write
    tpm "\\x80\\x02\\x00\\x00\\x00\\x2b\\x00\\x00\\x01\\x37\$index\$auth\\x00\\x08\$next\\x00\\x00" >/dev/null
    exec 3>&-
    echo "tpm: before=\$last pcr0=\$(cat /sys/class/tpm/tpm0/pcr-sha256/0)" > /www/tpm.txt
fi
# GET /cgi-bin/off: the guest shuts itself down.
mkdir -p /www/cgi-bin
printf '#!/bin/sh\\necho\\necho off\\n(sleep 1; poweroff -f) >/dev/null 2>&1 &\\n' > /www/cgi-bin/off
chmod 755 /www/cgi-bin/off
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
    grep -q -- '-bios /dev/fdset/' <<<"$cmdline" && pass "UEFI firmware passed as an fdset" ||
        fail "UEFI firmware not passed through /dev/fdset"
fi

# ---------------------------------------------------------------------------
# 6. query-boot-images, asked directly (not through the agent).
OVMF=
if [ "$FW" = uefi ]; then
    # The package's variable store and code (qemu_build::bundled_uefi).
    OVMF="$WORK/uefi.fd"
    cat "$QEMU_DIR/share/qemu/edk2-i386-vars.fd" \
        "$QEMU_DIR/share/qemu/edk2-x86_64-code.fd" > "$OVMF"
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
    print('UEFI firmware sha256 on disk:', want)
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
        pass "QEMU loaded its package's UEFI firmware from a sealed memfd" ||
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

# The duck: the firmware shows a dark screen with the duck's orange beak in the
# middle. With UEFI it is still there, since this guest only writes to its
# serial port. SeaBIOS clears it: reset the VM and watch the screen.
if python3 - "/var/lib/quantavirt/vms/$VM_ID/qmp.sock" \
    "/var/lib/quantavirt/vms/$VM_ID/duck.ppm" <<'EOF'
import json, socket, sys, time

sock, path = sys.argv[1:3]
s = socket.socket(socket.AF_UNIX)
s.settimeout(30)
s.connect(sock)
f = s.makefile('rw')

def cmd(name, **args):
    f.write(json.dumps({'execute': name, 'arguments': args}) + '\n')
    f.flush()
    while True:
        r = json.loads(f.readline())
        if 'return' in r or 'error' in r:
            return r

def duck():
    if 'error' in cmd('screendump', filename=path):
        return False
    data = open(path, 'rb').read()
    w, h = map(int, data.split(None, 3)[1:3])
    px = data[len(data) - w * h * 3:]
    beak = 0
    for y in range(h // 4, 3 * h // 4, 2):
        for x in range(w // 3, 2 * w // 3, 2):
            r, g, b = px[(y * w + x) * 3:(y * w + x) * 3 + 3]
            beak += r > 200 and 120 < g < 210 and b < 90
    return beak > 100

json.loads(f.readline())
cmd('qmp_capabilities')
if duck():
    sys.exit(0)
cmd('system_reset')
end = time.time() + 60
while time.time() < end:
    if duck():
        sys.exit(0)
    time.sleep(0.1)
sys.exit(1)
EOF
then pass "the VM shows the duck when it starts"
else fail "no duck on the VM's screen"; fi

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

# ---------------------------------------------------------------------------
# 9. Encrypted disk (bios run only): passphrase sealed to the host's
#    ML-KEM-768 key, opened by QEMU's secret_mlkem.
if [ "$FW" = bios ]; then
    ENC_ID="e2e-enc"
    ENC_DIR="/var/lib/quantavirt/vms/$ENC_ID"
    [ "$(jq -r .secret_mlkem <<<"$q")" = true ] && pass "health: secret_mlkem" ||
        fail "health: secret_mlkem is not true"
    fp=
    r="$(api GET /host/disk-key)"
    if [ "$(code "$r")" = 200 ]; then
        body "$r" > "$WORK/disk-key.json"
        fp="$(jq -r .fingerprint "$WORK/disk-key.json")"
        pass "agent published its disk key: $(jq -r .algorithm "$WORK/disk-key.json") sha256 $fp"
        [ "$(jq -r .disk_key_fingerprint <<<"$q")" = "$fp" ] &&
            pass "health reports the same key" || fail "health has another key fingerprint"
        mode="$(stat -c %a /var/lib/quantavirt/keys/disk-mlkem768.seed)"
        [ "$mode" = 600 ] && pass "disk key file is mode 600" || fail "disk key file mode $mode"
    else
        fail "GET /host/disk-key: $(code "$r") $(body "$r")"
    fi

    wrapped="$("$KEYTOOL" wrap-secret --public-key "$WORK/disk-key.json" \
        --fingerprint "$fp" --context "$ENC_ID" --save-secret "$WORK/passphrase")" || true
    [ -n "$wrapped" ] && pass "keytool wrapped a new passphrase for $ENC_ID" ||
        fail "keytool wrap-secret failed"

    enc_req="$(jq -nc --arg id "$ENC_ID" --arg iso "$ISO" --arg w "$wrapped" \
        --argjson hp "$GUEST_PORT" \
        '{id: $id, name: $id, vcpus: 1, memory_mb: 512, firmware: "bios",
          cdrom_path: $iso, disk_size_gb: 1, wrapped_disk_key: $w,
          port_forwards: [{protocol: "tcp", host_port: $hp, guest_port: 80}]}')"
    r="$(api POST /vms "$enc_req")"
    [ "$(code "$r")" = 201 ] && pass "encrypted VM registered" ||
        fail "register encrypted VM: $(code "$r") $(body "$r")"

    guest_disk() {  # wait for the guest's disk report
        local got=
        for _ in $(seq 120); do
            got="$(curl -s --max-time 3 "http://127.0.0.1:$GUEST_PORT/disk.txt" || true)"
            grep -q '^disk:' <<<"$got" && break
            sleep 2
        done
        echo "$got"
    }
    stop_enc() {
        api POST "/vms/$ENC_ID/stop" >/dev/null
        for _ in $(seq 30); do kill -0 "$1" 2>/dev/null || break; sleep 1; done
    }

    r="$(api POST "/vms/$ENC_ID/start")"
    if [ "$(code "$r")" = 200 ] && [ "$(body "$r" | jq -r .state)" = running ]; then
        pass "encrypted VM started"
        EPID="$(body "$r" | jq -r .pid)"
        ecmd="$(tr '\0' ' ' < "/proc/$EPID/cmdline")"
        echo "QEMU command line: $ecmd"
        grep -q "secret_mlkem,id=qv-disk0-key,key-secret=qv-hostkey,context=$ENC_ID," \
            <<<"$ecmd" && pass "secret_mlkem bound to the VM id" ||
            fail "no secret_mlkem object for $ENC_ID"
        grep -q 'encrypt.format=luks,encrypt.key-secret=qv-disk0-key' <<<"$ecmd" &&
            pass "disk opened with encrypt.format=luks" || fail "drive is not opened encrypted"
        grep -qF "$(cat "$WORK/passphrase")" <<<"$ecmd" &&
            fail "the passphrase is on QEMU's command line" ||
            pass "the passphrase is not on the command line"
        kfd="$(grep -oE 'secret,id=qv-hostkey,file=/proc/self/fd/[0-9]+' <<<"$ecmd" |
            grep -oE '[0-9]+$' || true)"
        if [ -n "$kfd" ]; then
            left="$(timeout 5 cat "/proc/$EPID/fd/$kfd" | wc -c)"
            [ "$left" = 0 ] && pass "host key pipe (fd $kfd) is empty after QEMU read it" ||
                fail "host key pipe still holds $left bytes"
        else
            fail "host key is not passed through /proc/self/fd"
        fi
        python3 - "$ENC_DIR/qmp.sock" > "$WORK/qom.out" <<'PYEOF' || true
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(30)
s.connect(sys.argv[1])
f = s.makefile('rw')

def cmd(c, a=None):
    m = {'execute': c}
    if a:
        m['arguments'] = a
    f.write(json.dumps(m) + '\n')
    f.flush()
    while True:
        r = json.loads(f.readline())
        if 'return' in r or 'error' in r:
            return r

json.loads(f.readline())
cmd('qmp_capabilities')
names = sorted(o['name'] for o in cmd('qom-list', {'path': '/objects'})['return'])
print('objects:', ' '.join(names), '')
PYEOF
        cat "$WORK/qom.out"
        if grep -q ' qv-disk0-key ' "$WORK/qom.out" && ! grep -q ' qv-hostkey ' "$WORK/qom.out"; then
            pass "host key object dropped once the disk was open"
        else
            fail "QEMU still holds qv-hostkey (or lost qv-disk0-key)"
        fi
        grep -q 'disk passphrase opened; host key dropped' "$WORK/agent.log" &&
            pass "agent logged the host key drop" || fail "agent did not drop the host key"

        d="$(guest_disk)"
        [ "$d" = "disk: written" ] && pass "guest wrote to its encrypted disk" ||
            fail "guest disk report: '$d'"
        stop_enc "$EPID"

        img="$ENC_DIR/disk0.qcow2"
        info="$("$QEMU_DIR/bin/qemu-img" info --output=json "$img")"
        if [ "$(jq -r .encrypted <<<"$info")" = true ] &&
            [ "$(jq -r '."format-specific".data.encrypt.format' <<<"$info")" = luks ]; then
            pass "qemu-img: qcow2 with LUKS encryption"
        else
            fail "image is not LUKS encrypted: $(jq -c '."format-specific"' <<<"$info")"
        fi
        grep -qa quantavirt-encrypted-disk-plaintext "$img" &&
            fail "the guest's data is in the image in clear" ||
            pass "the guest's data is not in the image in clear"
        grep -qaF "$(cat "$WORK/passphrase")" "$img" "$ENC_DIR/disk0.key.qvsm" &&
            fail "the passphrase is stored on disk" || pass "the passphrase is not stored on disk"

        r="$(api POST "/vms/$ENC_ID/start")"
        if [ "$(code "$r")" = 200 ]; then
            EPID="$(body "$r" | jq -r .pid)"
            d="$(guest_disk)"
            [ "$d" = "disk: persisted" ] &&
                pass "after a restart the guest read its data back" ||
                fail "after restart the guest reports '$d'"
            stop_enc "$EPID"
        else
            fail "restart: $(code "$r") $(body "$r")"
        fi
    else
        fail "start encrypted VM: $(code "$r") $(body "$r")"
    fi

    # The same passphrase, wrapped for $ENC_ID, given to another VM id.
    other_req="$(jq -c '.id = "e2e-enc-other" | .name = "e2e-enc-other"' <<<"$enc_req")"
    api POST /vms "$other_req" >/dev/null
    r="$(api POST /vms/e2e-enc-other/start)"
    if [ "$(code "$r")" != 200 ] &&
        grep -q "Unable to unwrap secret 'qv-disk0-key'" "$WORK/agent.log"; then
        pass "a passphrase wrapped for $ENC_ID does not open for another VM"
    else
        fail "another VM id opened $ENC_ID's passphrase: $(code "$r") $(body "$r")"
    fi
    api DELETE /vms/e2e-enc-other >/dev/null
    api DELETE "/vms/$ENC_ID" >/dev/null
fi

# ---------------------------------------------------------------------------
# 10. TPM 2.0 (uefi run only).
if [ "$FW" = uefi ]; then
    TPM_ID="e2e-tpm"
    TPM_DIR="/var/lib/quantavirt/vms/$TPM_ID"
    [ "$(jq -r .tpm <<<"$q")" = true ] && pass "health: tpm" || fail "health: tpm is not true"
    grep 'TPM 2.0' "$WORK/agent.log" || true

    tpm_req="$(jq -nc --arg id "$TPM_ID" --arg iso "$ISO" --argjson hp "$GUEST_PORT" \
        '{id: $id, name: $id, vcpus: 1, memory_mb: 512, firmware: "uefi",
          cdrom_path: $iso, tpm: {mode: "simulator"},
          port_forwards: [{protocol: "tcp", host_port: $hp, guest_port: 80}]}')"
    r="$(api POST /vms "$tpm_req")"
    [ "$(code "$r")" = 201 ] && pass "TPM VM registered" ||
        fail "register TPM VM: $(code "$r") $(body "$r")"

    TQPID=
    TPM_REPORT=
    tpm_boot() {  # tpm_boot COUNTER WHAT: start; the guest must find COUNTER
        local got=
        r="$(api POST "/vms/$TPM_ID/start")"
        if [ "$(code "$r")" != 200 ]; then
            # Nothing below can work without it.
            fail "$2: start: $(code "$r") $(body "$r")"
            exit 1
        fi
        TQPID="$(body "$r" | jq -r .pid)"
        for _ in $(seq 120); do
            got="$(curl -s --max-time 3 "http://127.0.0.1:$GUEST_PORT/tpm.txt" || true)"
            grep -q '^tpm:' <<<"$got" && break
            sleep 2
        done
        echo "guest: $got"
        grep -q "before=$1 " <<<"$got" && pass "$2: the TPM's counter was $1" ||
            fail "$2: expected counter $1, guest reports '$got'"
        TPM_REPORT="$got"
    }
    tpm_sealed() {  # tpm_sealed WHAT: after a stop
        for _ in $(seq 30); do kill -0 "$TQPID" 2>/dev/null || break; sleep 1; done
        # Asking for the VM's state makes the agent notice that QEMU is gone.
        r="$(api GET "/vms/$TPM_ID")"
        [ "$(body "$r" | jq -r .state)" = stopped ] && pass "$1: VM is stopped" ||
            fail "$1: $(body "$r")"
        pgrep -f "$TPM_DIR/swtpm-sock" >/dev/null && fail "$1: the TPM emulator still runs" ||
            pass "$1: the TPM emulator is gone"
        if [ -s "$TPM_DIR/tpm-state.qvsm" ] && [ ! -e "$TPM_DIR/tpm" ] &&
            [ ! -e "$TPM_DIR/tpm.old" ] && [ "$(stat -c %a "$TPM_DIR/tpm-state.qvsm")" = 600 ] &&
            ! grep -qaE 'boot[0-9]{4}' "$TPM_DIR/tpm-state.qvsm"; then
            pass "$1: TPM state is sealed, no plaintext left"
        else
            fail "$1: TPM state is not sealed: $(ls -lA "$TPM_DIR")"
        fi
    }

    tpm_boot boot0000 "first boot"
    grep -q 'tpm-crb,tpmdev=tpm0' < <(tr '\0' ' ' < "/proc/$TQPID/cmdline") &&
        pass "QEMU has a tpm-crb device" || fail "no tpm-crb on QEMU's command line"
    if grep -qE 'pcr0=[0-9A-F]{64}$' <<<"$TPM_REPORT" && ! grep -qE 'pcr0=0+$' <<<"$TPM_REPORT"; then
        pass "OVMF measured the boot into PCR 0"
    else
        fail "PCR 0 is empty"
    fi
    grep -rqaE 'boot0001' "$TPM_DIR/tpm" && pass "the counter is in the running TPM's state" ||
        echo "note: the running TPM's state does not show the counter in clear"
    api POST "/vms/$TPM_ID/stop" >/dev/null
    tpm_sealed "stopped through the API"

    tpm_boot boot0001 "after a stop"
    curl -s --max-time 5 "http://127.0.0.1:$GUEST_PORT/cgi-bin/off" >/dev/null || true
    tpm_sealed "guest shut itself down"

    tpm_boot boot0002 "after the guest shut itself down"
    kill -9 "$TQPID"
    tpm_sealed "QEMU killed"

    tpm_boot boot0003 "after QEMU was killed"
    api POST "/vms/$TPM_ID/stop" >/dev/null
    tpm_sealed "stopped again"

    # The sealed state, given to another VM.
    api POST /vms "$(jq -c '.id = "e2e-tpm-other" | .name = .id' <<<"$tpm_req")" >/dev/null
    cp "$TPM_DIR/tpm-state.qvsm" /var/lib/quantavirt/vms/e2e-tpm-other/
    r="$(api POST /vms/e2e-tpm-other/start)"
    if [ "$(code "$r")" != 200 ] && grep -q 'cannot unseal TPM state' <<<"$(body "$r")"; then
        pass "TPM state sealed for $TPM_ID does not open for another VM"
    else
        fail "another VM used $TPM_ID's TPM state: $(code "$r") $(body "$r")"
    fi
    api DELETE /vms/e2e-tpm-other >/dev/null
    api DELETE "/vms/$TPM_ID" >/dev/null
    [ ! -e "$TPM_DIR" ] && pass "deleting the VM removes its TPM" || fail "$TPM_DIR is still there"
fi

echo
if [ "$FAILS" -gt 0 ]; then
    echo "$FAILS check(s) failed; agent log:"
    cat "$WORK/agent.log"
    exit 1
fi
echo "All checks passed ($FW)."
