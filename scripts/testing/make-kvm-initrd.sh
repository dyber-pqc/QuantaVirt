#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# Build an initramfs for the runner's own kernel, run as QuantaVirt's Linux
# guest with nested_vmx=1: busybox, the kvm-intel module and the modules it
# needs (from the runner's /lib/modules, decompressed), and the static
# KVM test program (kvm-l2-test.c). Its /init prints QV-LINUX-INIT, loads
# kvm-intel and runs the test, which prints QV-KVM-L2-PASS or -FAIL.
#
#   make-kvm-initrd.sh OUTPUT [KVM_INTEL_ARGS]
#
# Needs busybox-static, gcc, zstd/xz/gzip (as the modules are compressed)
# and cpio. Run on the machine whose kernel the guest boots.
set -euo pipefail

OUT="$1"
KVM_ARGS="${2:-}"
KVER="$(uname -r)"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK"/{bin,dev,proc,sys,lib/modules}
cp "$(command -v busybox)" "$WORK/bin/busybox"
gcc -static -O2 -Wall -o "$WORK/kvm-l2-test" "$HERE/kvm-l2-test.c"

# kvm-intel and what it depends on, in load order.
: > "$WORK/modules.order"
while read -r cmd path _; do
    [ "$cmd" = insmod ] || continue
    name="$(basename "$path")"
    case "$name" in
        *.zst) zstd -q -d -c "$path" > "$WORK/lib/modules/${name%.zst}"; name="${name%.zst}" ;;
        *.xz)  xz -d -c "$path" > "$WORK/lib/modules/${name%.xz}"; name="${name%.xz}" ;;
        *.gz)  gzip -d -c "$path" > "$WORK/lib/modules/${name%.gz}"; name="${name%.gz}" ;;
        *)     cp "$path" "$WORK/lib/modules/$name" ;;
    esac
    echo "$name" >> "$WORK/modules.order"
done < <(modprobe --show-depends -S "$KVER" kvm_intel)
echo "modules: $(tr '\n' ' ' < "$WORK/modules.order")"

cat > "$WORK/init" <<EOF
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
echo QV-LINUX-INIT
for m in \$(cat /modules.order); do
    args=""
    [ "\$m" = kvm-intel.ko ] && args="$KVM_ARGS"
    insmod /lib/modules/\$m \$args || echo "QV-KVM-L2-FAIL: insmod \$m"
done
dmesg | grep -iE "kvm|vmx" | tail -n 20
/kvm-l2-test
echo QV-KVM-L2-DONE
sleep 100000
EOF
chmod +x "$WORK/init"
(cd "$WORK" && find . | cpio -o -H newc --quiet) > "$OUT"
ls -l "$OUT"
