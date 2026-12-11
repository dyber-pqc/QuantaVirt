/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 boot test: SMMUv3 device passthrough
 * File: hypervisor/arch/aarch64/test/qv_test_smmu.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Runs when scripts/testing/aarch64-boot-test.sh is given QV_IOMMU=smmuv3:
 * QEMU virt with its SMMUv3 (stage 2 enabled) in front of PCIe, and the
 * "edu" PCI test device, which does DMA through it.
 *
 * The driver (smmu.c) brings the SMMU up; a VM's stage-2 tables (s2_*)
 * map one IOVA page; vsmmu attaches edu's StreamID to that VM. Then:
 *
 *   - edu DMAs a buffer in from the mapped IOVA and back out to another
 *     offset of it: the data lands in the page the IOVA translates to
 *   - a DMA to an unmapped IOVA is stopped, and the SMMU reports a
 *     translation fault with edu's StreamID and the IOVA in the event
 *     queue
 *   - after detach the stream aborts: a DMA to the once-mapped IOVA no
 *     longer reaches memory
 *
 * edu's DMA engine only takes 28-bit addresses, so the IOVAs are low;
 * the SMMU maps them to RAM at 0x4xxxxxxx.
 * ===========================================================================
 */

#include <stddef.h>
#include <stdint.h>

#include "../include/aarch64_hw.h"
#include "../smmu/smmu.h"
#include "../stage2/stage2.h"
#include "qv_test.h"

/* QEMU virt, highmem=off */
#define SMMU_BASE 0x09050000ULL
#define PCIE_ECAM 0x3F000000ULL
#define PCIE_MMIO 0x10000000ULL

/* edu (hw/misc/edu.c) */
#define EDU_VENDOR_DEVICE 0x11E81234u
#define EDU_ID 0x00
#define EDU_LIVENESS 0x04
#define EDU_DMA_SRC 0x80
#define EDU_DMA_DST 0x88
#define EDU_DMA_CNT 0x90
#define EDU_DMA_CMD 0x98
#define EDU_DMA_RUN 0x1
#define EDU_DMA_TO_RAM 0x2
#define EDU_BUF 0x40000 /* the device's 4 KiB DMA buffer */

#define IOVA_MAPPED 0x01000000ULL
#define IOVA_UNMAPPED 0x02000000ULL
#define DMA_LEN 64
#define VMID_DMA 2

static smmu_device_t smmu;
static s2_context_t dma_s2;
static vsmmu_t vs;

static uint64_t ecam(uint32_t bdf, uint32_t reg) {
    return PCIE_ECAM + ((uint64_t)bdf << 12) + reg;
}

/* edu's bus/device/function on bus 0, or -1 */
static int find_edu(void) {
    for (uint32_t dev = 0; dev < 32; dev++) {
        uint32_t bdf = dev << 3;
        if (mmio_read32(ecam(bdf, 0)) == EDU_VENDOR_DEVICE)
            return (int)bdf;
    }
    return -1;
}

/* Run one DMA and wait for edu to finish it (bounded). */
static int edu_dma(uint64_t bar, uint64_t src, uint64_t dst, uint32_t cmd) {
    mmio_write64(bar + EDU_DMA_SRC, src);
    mmio_write64(bar + EDU_DMA_DST, dst);
    mmio_write64(bar + EDU_DMA_CNT, DMA_LEN);
    mmio_write32(bar + EDU_DMA_CMD, EDU_DMA_RUN | cmd);
    for (uint32_t i = 0; i < 50000000; i++) {
        if (!(mmio_read32(bar + EDU_DMA_CMD) & EDU_DMA_RUN))
            return 0;
    }
    return -1;
}

static int pattern_ok(const volatile uint8_t *p, uint8_t seed) {
    for (int i = 0; i < DMA_LEN; i++) {
        if (p[i] != (uint8_t)(seed + i * 7))
            return 0;
    }
    return 1;
}

void qv_test_smmu(void) {
    puts_("\nSMMUv3 + edu DMA (QEMU virt,iommu=smmuv3)\n");

    check(smmu_init(&smmu, SMMU_BASE) == 0, "smmu_init: SMMUv3 with AArch64 tables");
    check(smmu.has_s2, "SMMU implements stage 2 (arm-smmuv3.stage=2)");
    check(smmu_alloc_strtab(&smmu, 256) == 0 && smmu_cmdq_init(&smmu, 64) == 0 &&
              smmu_evtq_init(&smmu, 64) == 0,
          "stream table (256 StreamIDs), command and event queues");
    check(smmu_enable(&smmu) == 0, "SMMU enabled (CR0ACK, CFGI_ALL + CMD_SYNC)");

    int bdf = find_edu();
    check(bdf >= 0, "edu found on PCIe bus 0");
    if (bdf < 0 || !smmu.has_s2)
        return;

    /* BAR0 in the 32-bit MMIO window; memory decode and bus mastering on */
    uint64_t bar = PCIE_MMIO;
    mmio_write32(ecam((uint32_t)bdf, 0x10), (uint32_t)bar);
    mmio_write32(ecam((uint32_t)bdf, 0x04), 0x6);
    check_val((mmio_read32(bar + EDU_ID) & 0xFF) == 0xED, "edu BAR0 responds",
              mmio_read32(bar + EDU_ID));
    mmio_write32(bar + EDU_LIVENESS, 0x12345678);
    check(mmio_read32(bar + EDU_LIVENESS) == ~0x12345678u, "edu liveness register");

    /* VM 2's DMA view: one page at IOVA_MAPPED */
    uint8_t *page = page_alloc();
    for (int i = 0; i < DMA_LEN; i++)
        page[i] = (uint8_t)(0x30 + i * 7);
    check(page && s2_init(&dma_s2, VMID_DMA, 40) == 0 &&
              s2_map_page(&dma_s2, IOVA_MAPPED, virt_to_phys_impl(page),
                          S2_NORMAL_MEMORY) == 0,
          "stage-2 tables for VMID 2: one IOVA page");

    check(vsmmu_create(&vs, &smmu, VMID_DMA) == 0 &&
              vsmmu_set_s2(&vs, dma_s2.root_pa, dma_s2.vtcr_el2) == 0 &&
              vsmmu_attach_device(&vs, 0, (uint32_t)bdf) == 0,
          "edu's StreamID attached to VMID 2 (STE: stage-2 translate)");

    /* In from the IOVA, out to IOVA + 0x800 */
    int rc = edu_dma(bar, IOVA_MAPPED, EDU_BUF, 0);
    rc |= edu_dma(bar, EDU_BUF, IOVA_MAPPED + 0x800, EDU_DMA_TO_RAM);
    check(rc == 0, "edu DMA in and out completed");
    check(pattern_ok(page + 0x800, 0x30),
          "DMA through the SMMU landed in the page the IOVA maps to");

    smmu_evt_t evt;
    check(smmu_evtq_read(&smmu, &evt) < 0, "no SMMU events so far");

    /* Unmapped IOVA: translation fault, recorded */
    check(edu_dma(bar, EDU_BUF, IOVA_UNMAPPED, EDU_DMA_TO_RAM) == 0,
          "DMA to an unmapped IOVA (edu itself completes)");
    int got = smmu_evtq_read(&smmu, &evt) == 0;
    check_val(got && (evt.dword[0] & 0xFF) == EVT_F_TRANSLATION,
              "SMMU event: F_TRANSLATION", evt.dword[0]);
    check_val(got && (evt.dword[0] >> 32) == (uint64_t)bdf,
              "event carries edu's StreamID", evt.dword[0] >> 32);
    check_val(got && evt.dword[2] == IOVA_UNMAPPED, "event carries the IOVA",
              evt.dword[2]);
    if (got)
        smmu_evtq_ack(&smmu);

    /* Detached: the stream aborts */
    for (int i = 0; i < DMA_LEN; i++)
        page[0x800 + i] = 0;
    check(vsmmu_detach_device(&vs, 0) == 0, "edu detached (STE: abort)");
    edu_dma(bar, EDU_BUF, IOVA_MAPPED + 0x800, EDU_DMA_TO_RAM);
    int untouched = 1;
    for (int i = 0; i < DMA_LEN; i++)
        if (page[0x800 + i])
            untouched = 0;
    check(untouched, "after detach the DMA no longer reaches memory");
}
