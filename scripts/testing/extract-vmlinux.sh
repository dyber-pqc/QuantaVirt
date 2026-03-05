#!/bin/bash
# Extract pre-decompressed vmlinux.bin from bzImage
# Usage: extract-vmlinux.sh <vmlinuz> <output-dir>
set -e

VMLINUZ="${1:?Usage: extract-vmlinux.sh <vmlinuz> <output-dir>}"
OUTDIR="${2:-.}"

if [ ! -f "$VMLINUZ" ]; then
    echo "Error: $VMLINUZ not found"
    exit 1
fi

# Read setup_sects from offset 0x1F1
SETUP_SECTS=$(od -An -t u1 -j 0x1F1 -N 1 "$VMLINUZ" | tr -d ' ')
if [ "$SETUP_SECTS" -eq 0 ]; then
    SETUP_SECTS=4
fi
SETUP_SZ=$(( (SETUP_SECTS + 1) * 512 ))

# Read payload_offset from offset 0x248 (4 bytes LE)
PAYLOAD_OFFSET=$(od -An -t u4 -j 0x248 -N 4 "$VMLINUZ" | tr -d ' ')

# Read payload_length from offset 0x24C (4 bytes LE)
PAYLOAD_LENGTH=$(od -An -t u4 -j 0x24C -N 4 "$VMLINUZ" | tr -d ' ')

# Read init_size from offset 0x260 (4 bytes LE)
INIT_SIZE=$(od -An -t u4 -j 0x260 -N 4 "$VMLINUZ" | tr -d ' ')

SKIP=$(( SETUP_SZ + PAYLOAD_OFFSET ))

echo "=== bzImage Analysis ==="
echo "setup_sects:    $SETUP_SECTS"
echo "setup_size:     $SETUP_SZ bytes"
echo "payload_offset: $PAYLOAD_OFFSET"
echo "payload_length: $PAYLOAD_LENGTH bytes"
echo "init_size:      $INIT_SIZE bytes"
echo "skip:           $SKIP bytes"
echo ""

# Extract ZSTD payload using tail+head for speed (bs=1 dd is very slow)
ZSTD_FILE="$OUTDIR/kernel.zst"
tail -c +$(( SKIP + 1 )) "$VMLINUZ" | head -c "$PAYLOAD_LENGTH" > "$ZSTD_FILE"
echo ""
echo "Extracted $(stat -c%s "$ZSTD_FILE") bytes to $ZSTD_FILE"

# Verify ZSTD magic
MAGIC=$(xxd -l 4 -p "$ZSTD_FILE")
echo "Magic: $MAGIC (expected 28b52ffd)"
if [ "$MAGIC" != "28b52ffd" ]; then
    echo "ERROR: Not a ZSTD file!"
    exit 1
fi

# Decompress
VMLINUX_FILE="$OUTDIR/vmlinux.bin"
echo ""
echo "Decompressing with zstd..."
zstd -d -f "$ZSTD_FILE" -o "$VMLINUX_FILE" 2>&1
echo ""
VMLINUX_SIZE=$(stat -c%s "$VMLINUX_FILE")
echo "Decompressed vmlinux.bin: $VMLINUX_SIZE bytes"

# Verify ELF header
ELF_MAGIC=$(xxd -l 4 -p "$VMLINUX_FILE")
echo "ELF magic: $ELF_MAGIC (expected 7f454c46)"
if [ "$ELF_MAGIC" != "7f454c46" ]; then
    echo "WARNING: Not an ELF file - may be a flat binary"
fi

# Show first 64 bytes
echo ""
echo "First 64 bytes of vmlinux.bin:"
xxd -l 64 "$VMLINUX_FILE"

echo ""
echo "Done. Files:"
echo "  $ZSTD_FILE ($PAYLOAD_LENGTH bytes)"
echo "  $VMLINUX_FILE ($VMLINUX_SIZE bytes)"
