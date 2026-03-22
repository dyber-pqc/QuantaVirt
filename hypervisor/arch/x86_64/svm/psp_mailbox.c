/* ===========================================================================
 * QuantaVirt Hypervisor - AMD PSP (Platform Security Processor) Mailbox
 * File: hypervisor/arch/x86_64/svm/psp_mailbox.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Communicates with the AMD PSP via MMIO mailbox registers to manage SEV
 * encryption keys and guest lifecycle. The PSP is discovered through PCI
 * configuration space (AMD Cryptographic Co-processor) and its BAR is
 * mapped for MMIO access.
 *
 * Command flow:
 * 1. Write physical address of command struct to PSP_CMDRESP_ADDR
 * 2. Write (cmd_id << 16) to PSP_CMDRESP_CMD
 * 3. Poll PSP_CMDRESP_CMD until bit 31 (RESPONSE_READY) is set
 * 4. Read status from PSP_CMDRESP_STATUS
 *
 * Reference: AMD SEV API Specification, Rev 0.24
 */

#include "psp_mailbox.h"
#include <boot/types.h>
#include <boot/print.h>
#include <boot/page_alloc.h>
#include <boot/string.h>

/* ===========================================================================
 * x86 Helpers
 * ===========================================================================
 */

static inline uint32_t pci_config_read32(uint8_t bus, uint8_t dev,
                                          uint8_t func, uint8_t offset)
{
    uint32_t address = (1U << 31) | ((uint32_t)bus << 16) |
                       ((uint32_t)dev << 11) | ((uint32_t)func << 8) |
                       (offset & 0xFC);
    __asm__ volatile("outl %0, %1" : : "a"(address), "Nd"((uint16_t)0xCF8));
    uint32_t val;
    __asm__ volatile("inl %1, %0" : "=a"(val) : "Nd"((uint16_t)0xCFC));
    return val;
}

static inline void mmio_write32(volatile uint32_t *addr, uint32_t val)
{
    *addr = val;
    __asm__ volatile("mfence" ::: "memory");
}

static inline uint32_t mmio_read32(volatile uint32_t *addr)
{
    uint32_t val = *addr;
    __asm__ volatile("lfence" ::: "memory");
    return val;
}

static inline void cpu_pause(void)
{
    __asm__ volatile("pause");
}

static inline uint64_t rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/* Invalidate all cache lines (required before SEV operations) */
static inline void wbinvd(void)
{
    __asm__ volatile("wbinvd" ::: "memory");
}

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static psp_state_t g_psp = {0};

/* ===========================================================================
 * PSP Discovery via PCI
 * ===========================================================================
 */

/* Scan PCI bus 0 for the AMD Cryptographic Co-processor (PSP) */
static int psp_discover(uint64_t *mmio_base)
{
    static const uint16_t psp_device_ids[] = {
        PSP_PCI_DEVICE_ZEN4,
        PSP_PCI_DEVICE_ZEN3,
        PSP_PCI_DEVICE_ZEN2,
        PSP_PCI_DEVICE_ZEN1,
        0
    };

    int bus, dev, func;

    for (bus = 0; bus < 256; bus++) {
        for (dev = 0; dev < 32; dev++) {
            for (func = 0; func < 8; func++) {
                uint32_t id = pci_config_read32(bus, dev, func, 0);
                uint16_t vendor = id & 0xFFFF;
                uint16_t device = (id >> 16) & 0xFFFF;

                if (vendor != PSP_PCI_VENDOR_AMD) {
                    continue;
                }

                for (int i = 0; psp_device_ids[i] != 0; i++) {
                    if (device == psp_device_ids[i]) {
                        /* Found PSP — read BAR2 (MMIO base) */
                        uint32_t bar2_lo = pci_config_read32(bus, dev,
                                                             func, 0x18);
                        uint32_t bar2_hi = pci_config_read32(bus, dev,
                                                             func, 0x1C);

                        /* BAR is memory-mapped (bit 0 clear) */
                        if (bar2_lo & 1) {
                            continue;   /* I/O BAR — not what we want */
                        }

                        *mmio_base = ((uint64_t)bar2_hi << 32) |
                                     (bar2_lo & 0xFFFFFFF0);

                        print_str("[PSP] Found AMD PSP at PCI ");
                        print_dec(bus); print_str(":");
                        print_dec(dev); print_str(".");
                        print_dec(func);
                        print_str(" (device 0x");
                        print_hex(device);
                        print_str(") MMIO=0x");
                        print_hex(*mmio_base);
                        print_str("\n");
                        return 0;
                    }
                }

                /* If function 0 doesn't have multi-function bit, skip rest */
                if (func == 0) {
                    uint32_t hdr = pci_config_read32(bus, dev, 0, 0x0C);
                    if (!((hdr >> 16) & 0x80)) {
                        break;
                    }
                }
            }
        }
    }

    return -ENODEV;
}

/* ===========================================================================
 * PSP Command Interface
 * ===========================================================================
 */

int psp_send_command(uint32_t cmd_id, uint64_t cmd_data, psp_result_t *result)
{
    volatile uint32_t *cmd_addr_reg;
    volatile uint32_t *cmd_reg;
    volatile uint32_t *status_reg;
    uint32_t cmd_val;
    uint64_t start;
    uint64_t timeout_cycles;

    if (!g_psp.initialized) {
        if (result) {
            result->ret = -ENODEV;
            result->psp_error = 0;
            result->fw_error = 0;
        }
        return -ENODEV;
    }

    cmd_addr_reg = (volatile uint32_t *)((uint8_t *)g_psp.regs +
                    PSP_CMDRESP_ADDR);
    cmd_reg = (volatile uint32_t *)((uint8_t *)g_psp.regs +
               PSP_CMDRESP_CMD);
    status_reg = (volatile uint32_t *)((uint8_t *)g_psp.regs +
                  PSP_CMDRESP_STATUS);

    /* Flush caches before PSP operation to ensure data visibility */
    wbinvd();

    /* Write physical address of command data structure */
    mmio_write32(cmd_addr_reg, (uint32_t)(cmd_data & 0xFFFFFFFF));

    /* Write command: (cmd_id << 16) | IOC flag */
    cmd_val = (cmd_id << PSP_CMD_SEV_CMD_SHIFT) | PSP_CMD_IOC;
    mmio_write32(cmd_reg, cmd_val);

    /* Poll for completion — check bit 31 of command register */
    /* Timeout: ~10 seconds at 3 GHz ≈ 30 billion cycles */
    timeout_cycles = 30000000000ULL;
    start = rdtsc();

    while (1) {
        uint32_t resp = mmio_read32(cmd_reg);
        if (resp & PSP_CMD_RESPONSE_READY) {
            break;
        }

        if ((rdtsc() - start) > timeout_cycles) {
            print_str("[PSP] Command 0x");
            print_hex(cmd_id);
            print_str(" timed out\n");
            if (result) {
                result->ret = -ETIMEDOUT;
                result->psp_error = 0;
                result->fw_error = 0;
            }
            return -ETIMEDOUT;
        }

        cpu_pause();
    }

    /* Read status */
    uint32_t status = mmio_read32(status_reg);

    if (result) {
        result->psp_error = status & 0xFFFF;
        result->fw_error = (status >> 16) & 0xFFFF;
        result->ret = (result->psp_error == 0) ? 0 : -EIO;
    }

    if ((status & 0xFFFF) != 0) {
        print_str("[PSP] Command 0x");
        print_hex(cmd_id);
        print_str(" failed: error=0x");
        print_hex(status & 0xFFFF);
        print_str("\n");
        return -EIO;
    }

    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int psp_init(void)
{
    uint64_t mmio_base;
    int ret;

    if (g_psp.initialized) {
        return 0;
    }

    /* Discover PSP via PCI bus scan */
    ret = psp_discover(&mmio_base);
    if (ret < 0) {
        print_str("[PSP] AMD PSP not found on PCI bus\n");
        return ret;
    }

    g_psp.mmio_base = mmio_base;

    /* Map MMIO region — in a bare-metal hypervisor this is identity-mapped
     * or mapped via the hypervisor's page tables. For simplicity, we assume
     * identity mapping is available for MMIO regions above 4GB. */
    g_psp.regs = (volatile uint32_t *)(uintptr_t)mmio_base;

    /* Allocate a page for command buffers (must be physically contiguous) */
    g_psp.cmd_buf_virt = page_alloc_zero();
    if (!g_psp.cmd_buf_virt) {
        return -ENOMEM;
    }
    /* In bare-metal with identity mapping, virt == phys for allocated pages */
    g_psp.cmd_buf_phys = (uint64_t)(uintptr_t)g_psp.cmd_buf_virt;

    g_psp.initialized = 1;

    /* Query platform status */
    psp_platform_status_t status;
    ret = psp_platform_status(&status);
    if (ret == 0) {
        g_psp.api_major = status.api_major;
        g_psp.api_minor = status.api_minor;
        g_psp.build_id = status.build_id;
        g_psp.guest_count = status.guest_count;

        print_str("[PSP] Firmware: API ");
        print_dec(status.api_major); print_str(".");
        print_dec(status.api_minor);
        print_str(" build=0x");
        print_hex(status.build_id);
        print_str(" state=");
        print_dec(status.state);
        print_str(" guests=");
        print_dec(status.guest_count);
        print_str("\n");
    } else {
        print_str("[PSP] Platform status query failed (may not be on real SEV hardware)\n");
    }

    return 0;
}

void psp_shutdown(void)
{
    if (!g_psp.initialized) {
        return;
    }

    /* Send SEV SHUTDOWN to PSP */
    psp_sev_shutdown();

    if (g_psp.cmd_buf_virt) {
        page_free(g_psp.cmd_buf_virt);
    }

    print_str("[PSP] Shutdown complete\n");
    memset(&g_psp, 0, sizeof(g_psp));
}

int psp_is_available(void)
{
    return g_psp.initialized;
}

int psp_platform_status(psp_platform_status_t *status)
{
    psp_result_t result;

    memset(g_psp.cmd_buf_virt, 0, sizeof(psp_platform_status_t));

    int ret = psp_send_command(0x004 /* SEV_CMD_PLATFORM_STATUS */,
                               g_psp.cmd_buf_phys, &result);
    if (ret == 0) {
        memcpy(status, g_psp.cmd_buf_virt, sizeof(psp_platform_status_t));
    }
    return ret;
}

int psp_sev_init(void)
{
    psp_result_t result;
    return psp_send_command(0x001 /* SEV_CMD_INIT */, 0, &result);
}

int psp_sev_shutdown(void)
{
    psp_result_t result;
    return psp_send_command(0x002 /* SEV_CMD_SHUTDOWN */, 0, &result);
}

int psp_launch_start(uint32_t policy, uint32_t *out_handle)
{
    psp_launch_start_t *cmd = (psp_launch_start_t *)g_psp.cmd_buf_virt;
    psp_result_t result;
    int ret;

    memset(cmd, 0, sizeof(psp_launch_start_t));
    cmd->policy = policy;

    ret = psp_send_command(0x030 /* SEV_CMD_LAUNCH_START */,
                           g_psp.cmd_buf_phys, &result);
    if (ret == 0 && out_handle) {
        *out_handle = cmd->handle;
    }
    return ret;
}

int psp_launch_update_data(uint32_t handle, uint64_t phys_addr, uint32_t len)
{
    psp_launch_update_data_t *cmd =
        (psp_launch_update_data_t *)g_psp.cmd_buf_virt;
    psp_result_t result;

    memset(cmd, 0, sizeof(psp_launch_update_data_t));
    cmd->handle = handle;
    cmd->address = phys_addr;
    cmd->length = len;

    return psp_send_command(0x031 /* SEV_CMD_LAUNCH_UPDATE_DATA */,
                            g_psp.cmd_buf_phys, &result);
}

int psp_launch_measure(uint32_t handle, uint8_t *measurement,
                       uint32_t *meas_len)
{
    psp_launch_measure_t *cmd = (psp_launch_measure_t *)g_psp.cmd_buf_virt;
    psp_result_t result;
    int ret;

    /* Measurement buffer is placed after the command struct in the same page */
    uint64_t meas_phys = g_psp.cmd_buf_phys + 256;
    uint8_t *meas_virt = (uint8_t *)g_psp.cmd_buf_virt + 256;

    memset(cmd, 0, sizeof(psp_launch_measure_t));
    cmd->handle = handle;
    cmd->measure_addr = meas_phys;
    cmd->measure_len = *meas_len;

    ret = psp_send_command(0x033 /* SEV_CMD_LAUNCH_MEASURE */,
                           g_psp.cmd_buf_phys, &result);
    if (ret == 0) {
        uint32_t actual_len = cmd->measure_len;
        if (actual_len > *meas_len) actual_len = *meas_len;
        memcpy(measurement, meas_virt, actual_len);
        *meas_len = actual_len;
    }
    return ret;
}

int psp_launch_finish(uint32_t handle)
{
    psp_launch_finish_t *cmd = (psp_launch_finish_t *)g_psp.cmd_buf_virt;
    psp_result_t result;

    memset(cmd, 0, sizeof(psp_launch_finish_t));
    cmd->handle = handle;

    return psp_send_command(0x035 /* SEV_CMD_LAUNCH_FINISH */,
                            g_psp.cmd_buf_phys, &result);
}

int psp_activate(uint32_t handle, uint32_t asid)
{
    psp_activate_t *cmd = (psp_activate_t *)g_psp.cmd_buf_virt;
    psp_result_t result;

    memset(cmd, 0, sizeof(psp_activate_t));
    cmd->handle = handle;
    cmd->asid = asid;

    return psp_send_command(0x080 /* SEV_CMD_ACTIVATE */,
                            g_psp.cmd_buf_phys, &result);
}

int psp_deactivate(uint32_t handle)
{
    psp_deactivate_t *cmd = (psp_deactivate_t *)g_psp.cmd_buf_virt;
    psp_result_t result;

    memset(cmd, 0, sizeof(psp_deactivate_t));
    cmd->handle = handle;

    return psp_send_command(0x081 /* SEV_CMD_DEACTIVATE */,
                            g_psp.cmd_buf_phys, &result);
}

int psp_decommission(uint32_t handle)
{
    psp_decommission_t *cmd = (psp_decommission_t *)g_psp.cmd_buf_virt;
    psp_result_t result;

    memset(cmd, 0, sizeof(psp_decommission_t));
    cmd->handle = handle;

    return psp_send_command(0x082 /* SEV_CMD_DECOMMISSION */,
                            g_psp.cmd_buf_phys, &result);
}

int psp_guest_status(uint32_t handle, psp_guest_status_t *status)
{
    psp_guest_status_t *cmd = (psp_guest_status_t *)g_psp.cmd_buf_virt;
    psp_result_t result;
    int ret;

    memset(cmd, 0, sizeof(psp_guest_status_t));
    cmd->handle = handle;

    ret = psp_send_command(0x060 /* SEV_CMD_GUEST_STATUS */,
                           g_psp.cmd_buf_phys, &result);
    if (ret == 0 && status) {
        memcpy(status, cmd, sizeof(psp_guest_status_t));
    }
    return ret;
}
