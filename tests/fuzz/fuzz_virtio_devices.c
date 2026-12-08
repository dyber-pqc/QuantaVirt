/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - libFuzzer harness: guest -> VirtIO-net / VirtIO-blk
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Models a malicious guest. It links the real boot/common/guest_virtio_net.c,
 * guest_virtio_blk.c, guest_mem_window.c and the devices/ virtio + PCI + PIO
 * core, then lets the fuzzer:
 *   - write arbitrary bytes anywhere in guest RAM (descriptor tables, avail
 *     rings, packet/request headers), and
 *   - issue arbitrary port I/O to every BAR of both devices (queue setup,
 *     notify, status, device config).
 *
 * Guest RAM is a heap allocation, so any device-emulation access that escapes
 * guest RAM is reported by AddressSanitizer as a heap-buffer-overflow (or a
 * SEGV for wild pointers). That is exactly the guest -> host escape class.
 *
 * Input format: a stream of ops, each starting with an opcode byte.
 *   0x00 RAM write : off_lo off_hi len data[len]
 *   0x01 PIO write : sel off size(1/2/4) val[4]
 *   0x02 PIO read  : sel off size(1/2/4)
 *   0x03 RAM u64   : off_lo off_hi val[8]          (aligned helper)
 * sel bit0 picks net/blk, bits 1-2 pick the BAR.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <boot/guest_mem_window.h>

#define GUEST_RAM_SIZE  (64u * 1024u)
#define DISK_SIZE       (64u * 1024u)

/* Real kernel entry points under test. */
extern int guest_virtio_net_init(const uint8_t *mac);
extern int guest_virtio_blk_init(void *disk_data, size_t disk_size);
extern int pio_init(void);
extern uint32_t pio_read(void *pio, uint16_t port, int size);
extern void pio_write(void *pio, uint16_t port, uint32_t val, int size);
struct vm;
extern void *pci_host_create(struct vm *vm);

/* BAR layout from guest_virtio_net.c / guest_virtio_blk.c. */
static const uint16_t bar_base[2][4] = {
    { 0xE000, 0xE040, 0xE100, 0xE200 },   /* net */
    { 0xD000, 0xD040, 0xD100, 0xD200 },   /* blk */
};
static const uint16_t bar_size[4] = { 64, 4, 256, 256 };

#define VIRTIO_PCI_COMMON_STATUS 0x14

static uint8_t *g_ram;
static uint8_t *g_disk;
static void *g_pci_host;

/* Called by the real device init code. */
void *device_get_pci_host(void)
{
    return g_pci_host;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;

    if (pio_init() != 0)
        abort();
    g_pci_host = pci_host_create(NULL);
    if (!g_pci_host)
        abort();

    g_ram = malloc(GUEST_RAM_SIZE);
    g_disk = calloc(1, DISK_SIZE);
    if (!g_ram || !g_disk)
        abort();

    /* Exactly what the Linux boot paths do: GPA 0 lives at g_ram. */
    guest_mem_window_set((uint64_t)(uintptr_t)g_ram, GUEST_RAM_SIZE);

    if (guest_virtio_net_init(NULL) != 0)
        abort();
    if (guest_virtio_blk_init(g_disk, DISK_SIZE) != 0)
        abort();
    return 0;
}

static void reset_devices(void)
{
    /* VirtIO reset: writing 0 to device_status tears down all queues. */
    pio_write(NULL, bar_base[0][0] + VIRTIO_PCI_COMMON_STATUS, 0, 1);
    pio_write(NULL, bar_base[1][0] + VIRTIO_PCI_COMMON_STATUS, 0, 1);
    memset(g_ram, 0, GUEST_RAM_SIZE);
}

static int io_size(uint8_t b)
{
    static const int sizes[3] = { 1, 2, 4 };
    return sizes[b % 3];
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t i = 0;

    reset_devices();

    while (i < size) {
        uint8_t op = data[i++] & 0x03;

        switch (op) {
        case 0x00: { /* RAM write */
            if (size - i < 3)
                return 0;
            uint32_t off = (uint32_t)(data[i] | (data[i + 1] << 8)) % GUEST_RAM_SIZE;
            uint32_t len = data[i + 2];
            i += 3;
            if (len > size - i)
                len = (uint32_t)(size - i);
            if (len > GUEST_RAM_SIZE - off)
                len = GUEST_RAM_SIZE - off;
            memcpy(g_ram + off, data + i, len);
            i += len;
            break;
        }
        case 0x01:   /* PIO write */
        case 0x02: { /* PIO read */
            size_t need = (op == 0x01) ? 7 : 3;
            if (size - i < need)
                return 0;
            uint8_t sel = data[i];
            int dev = sel & 1;
            int bar = (sel >> 1) & 3;
            uint16_t port = (uint16_t)(bar_base[dev][bar] + (data[i + 1] % bar_size[bar]));
            int sz = io_size(data[i + 2]);
            if (op == 0x01) {
                uint32_t val;
                memcpy(&val, data + i + 3, 4);
                pio_write(NULL, port, val, sz);
            } else {
                (void)pio_read(NULL, port, sz);
            }
            i += need;
            break;
        }
        case 0x03: { /* aligned u64 store into RAM */
            if (size - i < 10)
                return 0;
            uint32_t off = (uint32_t)(data[i] | (data[i + 1] << 8)) % (GUEST_RAM_SIZE - 8);
            off &= ~7u;
            memcpy(g_ram + off, data + i + 2, 8);
            i += 10;
            break;
        }
        }
    }
    return 0;
}
