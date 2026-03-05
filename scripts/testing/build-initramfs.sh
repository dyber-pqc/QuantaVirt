#!/bin/bash
# Build a minimal BusyBox initramfs and copy kernel for QuantaVirt Linux boot testing
set -e

CPIO="$HOME/qv-deps/extract/usr/bin/cpio"
BUSYBOX="$HOME/qv-deps/extract/usr/bin/busybox"
INITRAMFS_DIR="$HOME/qv-deps/initramfs"
OUTDIR="${1:-/mnt/h/quantavirt-main/build-kernel}"
VMLINUZ="$HOME/qv-deps/kernel-extract/boot/vmlinuz-6.8.0-31-generic"

echo "=== Building minimal initramfs ==="

# Create initramfs structure
rm -rf "$INITRAMFS_DIR"
mkdir -p "$INITRAMFS_DIR"/{bin,sbin,proc,sys,dev,etc,tmp}

# Copy busybox
cp "$BUSYBOX" "$INITRAMFS_DIR/bin/busybox"
chmod +x "$INITRAMFS_DIR/bin/busybox"

# Create symlinks for common commands
cd "$INITRAMFS_DIR/bin"
for cmd in sh ash ls cat echo mount umount mkdir rm cp mv sleep dmesg; do
    ln -sf busybox "$cmd"
done
cd "$INITRAMFS_DIR/sbin"
for cmd in init halt reboot; do
    ln -sf ../bin/busybox "$cmd"
done

# Create /init script
cat > "$INITRAMFS_DIR/init" << 'INITEOF'
#!/bin/sh
mount -t proc none /proc
mount -t sysfs none /sys
mount -t devtmpfs none /dev 2>/dev/null

echo ""
echo "============================================"
echo "  QuantaVirt Linux Guest - Hello World!"
echo "============================================"
echo ""
echo "Kernel: $(cat /proc/version 2>/dev/null || echo unknown)"
echo "Uptime: $(cat /proc/uptime 2>/dev/null || echo unknown)"
echo "Memory:"
cat /proc/meminfo 2>/dev/null | head -3
echo ""
echo "QuantaVirt hypervisor successfully booted Linux!"
echo ""

# Keep running
exec /bin/sh
INITEOF
chmod +x "$INITRAMFS_DIR/init"

# Pack initramfs
cd "$INITRAMFS_DIR"
find . | "$CPIO" -H newc -o 2>/dev/null | gzip > "$OUTDIR/initrd.img"

# Copy kernel
cp "$VMLINUZ" "$OUTDIR/vmlinuz"

echo "=== Results ==="
ls -la "$OUTDIR/vmlinuz" "$OUTDIR/initrd.img"
echo "=== Done ==="
