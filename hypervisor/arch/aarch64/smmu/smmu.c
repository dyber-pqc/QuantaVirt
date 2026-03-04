/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 SMMU Implementation
 * File: hypervisor/arch/aarch64/smmu/smmu.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ARM SMMUv3 driver for DMA remapping and device isolation.
 * ===========================================================================
 */

#include "smmu.h"

/* Freestanding type definitions */
#ifndef NULL
#define NULL ((void *)0)
#endif

typedef unsigned long size_t;

/* ===========================================================================
 * MMIO Access
 * ===========================================================================
 */

static inline void mmio_write32(uint64_t addr, uint32_t val) {
    *(volatile uint32_t *)addr = val;
}

static inline uint32_t mmio_read32(uint64_t addr) {
    return *(volatile uint32_t *)addr;
}

static inline void mmio_write64(uint64_t addr, uint64_t val) {
    *(volatile uint64_t *)addr = val;
}

static inline uint64_t mmio_read64(uint64_t addr) {
    return *(volatile uint64_t *)addr;
}

#define dsb(opt) __asm__ volatile("dsb " #opt ::: "memory")

/* ===========================================================================
 * Memory Allocation Helpers
 * ===========================================================================
 */

static inline void *alloc_pages_aligned(size_t size, size_t align) {
    extern void *alloc_pages(size_t size, size_t align);
    return alloc_pages(size, align);
}

static inline void free_pages(void *ptr) {
    extern void free_pages_impl(void *ptr);
    free_pages_impl(ptr);
}

static inline void mem_zero(void *ptr, size_t size) {
    uint8_t *p = ptr;
    while (size--)
        *p++ = 0;
}

/* ===========================================================================
 * SMMU Initialization
 * ===========================================================================
 */

static int smmu_probe(smmu_device_t *smmu) {
    uint32_t idr0, idr1;

    /* Read IDR0 */
    idr0 = mmio_read32(smmu->base + SMMU_IDR0);

    /* Check for SMMUv3 */
    if (!(idr0 & IDR0_TTF_AARCH64)) {
        return -1; /* Not SMMUv3 or no AArch64 support */
    }

    smmu->version = SMMU_V3;

    /* Parse capabilities */
    smmu->has_s1 = (idr0 & IDR0_S1P) ? 1 : 0;
    smmu->has_s2 = (idr0 & IDR0_S2P) ? 1 : 0;
    smmu->has_hyp = (idr0 & IDR0_HYP) ? 1 : 0;
    smmu->has_ats = (idr0 & IDR0_ATS) ? 1 : 0;
    smmu->has_pri = (idr0 & IDR0_PRI) ? 1 : 0;
    smmu->has_vmid16 = (idr0 & IDR0_VMID16) ? 1 : 0;
    smmu->has_asid16 = (idr0 & IDR0_ASID16) ? 1 : 0;

    /* Read IDR1 */
    idr1 = mmio_read32(smmu->base + SMMU_IDR1);

    smmu->sid_bits = (idr1 & IDR1_SIDSIZE_MASK) >> IDR1_SIDSIZE_SHIFT;
    smmu->ssid_bits = (idr1 & IDR1_SSIDSIZE_MASK) >> IDR1_SSIDSIZE_SHIFT;
    smmu->cmdq_bits = (idr1 & IDR1_CMDQS_MASK) >> IDR1_CMDQS_SHIFT;
    smmu->evtq_bits = (idr1 & IDR1_EVTQS_MASK) >> IDR1_EVTQS_SHIFT;

    return 0;
}

static void smmu_setup_cr1(smmu_device_t *smmu) {
    uint32_t cr1 = 0;

    /* Set memory attributes for tables and queues */
    cr1 |= CR1_TABLE_SH_ISH; /* Inner shareable */
    cr1 |= CR1_TABLE_OC_WB;  /* Outer write-back */
    cr1 |= CR1_TABLE_IC_WB;  /* Inner write-back */
    cr1 |= CR1_QUEUE_SH_ISH;
    cr1 |= CR1_QUEUE_OC_WB;
    cr1 |= CR1_QUEUE_IC_WB;

    mmio_write32(smmu->base + SMMU_CR1, cr1);
}

static void smmu_setup_cr2(smmu_device_t *smmu) {
    uint32_t cr2 = 0;

    /* Default settings */
    /* Can enable private translation broadcasts, etc. */

    mmio_write32(smmu->base + SMMU_CR2, cr2);
}

int smmu_init(smmu_device_t *smmu, uint64_t base) {
    if (!smmu)
        return -1;

    mem_zero(smmu, sizeof(smmu_device_t));
    smmu->base = base;

    /* Probe SMMU capabilities */
    if (smmu_probe(smmu) < 0) {
        return -1;
    }

    /* Disable SMMU first */
    mmio_write32(smmu->base + SMMU_CR0, 0);

    /* Wait for CR0ACK */
    while (mmio_read32(smmu->base + SMMU_CR0ACK) != 0) {
        /* Spin */
    }

    /* Set up CR1 and CR2 */
    smmu_setup_cr1(smmu);
    smmu_setup_cr2(smmu);

    /* Set GBPA to abort all transactions while disabled */
    mmio_write32(smmu->base + SMMU_GBPA, GBPA_ABORT | GBPA_UPDATE);
    while (mmio_read32(smmu->base + SMMU_GBPA) & GBPA_UPDATE) {
        /* Wait for update */
    }

    smmu->initialized = 1;

    return 0;
}

void smmu_enable(smmu_device_t *smmu) {
    if (!smmu || !smmu->initialized)
        return;

    uint32_t cr0 = CR0_SMMUEN | CR0_CMDQEN | CR0_EVTQEN;

    /* Enable ATS checking if supported */
    if (smmu->has_ats) {
        cr0 |= CR0_ATSCHK;
    }

    /* Clear GBPA abort */
    mmio_write32(smmu->base + SMMU_GBPA, GBPA_UPDATE);
    while (mmio_read32(smmu->base + SMMU_GBPA) & GBPA_UPDATE)
        ;

    /* Enable SMMU */
    mmio_write32(smmu->base + SMMU_CR0, cr0);

    /* Wait for acknowledgment */
    while ((mmio_read32(smmu->base + SMMU_CR0ACK) & CR0_SMMUEN) == 0) {
        /* Spin */
    }
}

void smmu_disable(smmu_device_t *smmu) {
    if (!smmu)
        return;

    /* Set GBPA to abort */
    mmio_write32(smmu->base + SMMU_GBPA, GBPA_ABORT | GBPA_UPDATE);
    while (mmio_read32(smmu->base + SMMU_GBPA) & GBPA_UPDATE)
        ;

    /* Disable SMMU */
    mmio_write32(smmu->base + SMMU_CR0, 0);
    while (mmio_read32(smmu->base + SMMU_CR0ACK) != 0)
        ;
}

/* ===========================================================================
 * Stream Table Management
 * ===========================================================================
 */

int smmu_alloc_strtab(smmu_device_t *smmu, uint32_t nr_entries) {
    if (!smmu || nr_entries == 0)
        return -1;

    /* Limit to max supported */
    uint32_t max_entries = 1 << smmu->sid_bits;
    if (nr_entries > max_entries) {
        nr_entries = max_entries;
    }

    /* Allocate stream table (64-byte aligned STEs) */
    size_t size = nr_entries * sizeof(smmu_ste_t);
    smmu->strtab = alloc_pages_aligned(size, 4096);
    if (!smmu->strtab) {
        return -1;
    }

    mem_zero(smmu->strtab, size);
    smmu->strtab_entries = nr_entries;

    /* Configure stream table base */
    uint64_t strtab_base = (uint64_t)smmu->strtab;
    strtab_base |= STRTAB_BASE_RA; /* Read-allocate */
    mmio_write64(smmu->base + SMMU_STRTAB_BASE, strtab_base);

    /* Configure stream table size (linear format) */
    uint32_t log2size = 0;
    while ((1U << log2size) < nr_entries)
        log2size++;

    uint32_t cfg = STRTAB_BASE_CFG_FMT_LINEAR;
    cfg |= (log2size << STRTAB_BASE_CFG_LOG2SIZE_SHIFT);
    mmio_write32(smmu->base + SMMU_STRTAB_BASE_CFG, cfg);

    return 0;
}

void smmu_free_strtab(smmu_device_t *smmu) {
    if (smmu && smmu->strtab) {
        free_pages(smmu->strtab);
        smmu->strtab = NULL;
        smmu->strtab_entries = 0;
    }
}

int smmu_write_ste(smmu_device_t *smmu, uint32_t sid, smmu_ste_t *ste) {
    if (!smmu || !smmu->strtab || sid >= smmu->strtab_entries || !ste) {
        return -1;
    }

    /* Copy STE to stream table */
    smmu_ste_t *target = &smmu->strtab[sid];

    /* Clear valid bit first (atomic) */
    target->dword[0] = 0;
    dsb(ish);

    /* Copy remaining dwords */
    for (int i = 1; i < 8; i++) {
        target->dword[i] = ste->dword[i];
    }
    dsb(ish);

    /* Set valid bit last */
    target->dword[0] = ste->dword[0];
    dsb(ish);

    /* Invalidate STE in SMMU */
    smmu_cmd_t cmd;
    smmu_cmdq_cfgi_ste(&cmd, sid);
    smmu_cmdq_issue(smmu, &cmd);
    smmu_cmdq_sync(smmu);

    return 0;
}

int smmu_read_ste(smmu_device_t *smmu, uint32_t sid, smmu_ste_t *ste) {
    if (!smmu || !smmu->strtab || sid >= smmu->strtab_entries || !ste) {
        return -1;
    }

    for (int i = 0; i < 8; i++) {
        ste->dword[i] = smmu->strtab[sid].dword[i];
    }

    return 0;
}

/* ===========================================================================
 * STE Configuration Helpers
 * ===========================================================================
 */

void smmu_ste_bypass(smmu_ste_t *ste) {
    mem_zero(ste, sizeof(smmu_ste_t));
    ste->dword[0] = STE_VALID | STE_CONFIG_BYPASS;
}

void smmu_ste_abort(smmu_ste_t *ste) {
    mem_zero(ste, sizeof(smmu_ste_t));
    ste->dword[0] = STE_VALID | STE_CONFIG_ABORT;
}

void smmu_ste_s2_only(smmu_ste_t *ste, uint16_t vmid, uint64_t s2_ttb,
                      uint64_t s2_tcr) {
    mem_zero(ste, sizeof(smmu_ste_t));

    /* DWORD 0: Valid, S2 translation only */
    ste->dword[0] = STE_VALID | STE_CONFIG_S2_TRANS;

    /* DWORD 1: Default attributes */
    ste->dword[1] = STE_SHCFG_INCOMING;

    /* DWORD 2: S2 configuration */
    uint64_t dword2 = 0;
    dword2 |= vmid & STE_S2VMID_MASK;

    /* Extract T0SZ from TCR */
    uint64_t t0sz = s2_tcr & 0x3F;
    dword2 |= (t0sz << 32);

    /* Extract SL0 from TCR */
    uint64_t sl0 = (s2_tcr >> 6) & 0x3;
    dword2 |= (sl0 << 38);

    /* Memory attributes */
    dword2 |= STE_S2IR0_WB_WA | STE_S2OR0_WB_WA | STE_S2SH0_ISH;
    dword2 |= STE_S2TG_4K;

    /* Physical address size */
    uint64_t ps = (s2_tcr >> 16) & 0x7;
    dword2 |= (ps << 48);

    dword2 |= STE_S2AA64; /* AArch64 format */
    dword2 |= STE_S2AFFD; /* Access flag faults disabled */

    ste->dword[2] = dword2;

    /* DWORD 3: S2 TTB */
    ste->dword[3] = (s2_ttb & STE_S2TTB_MASK);
}

void smmu_ste_s1_s2(smmu_ste_t *ste, uint64_t cd_ptr, uint16_t vmid,
                    uint64_t s2_ttb, uint64_t s2_tcr) {
    /* First set up S2 */
    smmu_ste_s2_only(ste, vmid, s2_ttb, s2_tcr);

    /* Add S1 configuration */
    ste->dword[0] &= ~STE_CONFIG_S2_TRANS;
    ste->dword[0] |= STE_CONFIG_S1_TRANS | STE_CONFIG_S2_TRANS;
    ste->dword[0] |= ((cd_ptr >> 6) << STE_S1CONTEXTPTR_SHIFT);

    /* S1 attributes */
    ste->dword[1] |= STE_S1CIR_WB_WA | STE_S1COR_WB_WA | STE_S1CSH_ISH;
}

/* ===========================================================================
 * Context Descriptor Management
 * ===========================================================================
 */

void smmu_cd_init(smmu_cd_t *cd, uint16_t asid, uint64_t ttb, uint64_t tcr) {
    mem_zero(cd, sizeof(smmu_cd_t));

    /* DWORD 0: TCR + flags */
    uint64_t dword0 = CD_VALID;

    /* Extract T0SZ */
    dword0 |= (tcr & 0x3F);

    /* Granule size */
    uint64_t tg0 = (tcr >> 14) & 0x3;
    dword0 |= (tg0 << 6);

    /* Cacheability and shareability */
    dword0 |= CD_TCR_IRGN0_WB_WA | CD_TCR_ORGN0_WB_WA | CD_TCR_SH0_ISH;

    dword0 |= CD_AA64; /* AArch64 format */
    dword0 |= CD_R;    /* Read permission */
    dword0 |= CD_A;    /* Access flag update */
    dword0 |= ((uint64_t)asid << CD_ASID_SHIFT);

    cd->dword[0] = dword0;

    /* DWORD 1: TTB0 */
    cd->dword[1] = (ttb & CD_TTB0_MASK);
}

/* ===========================================================================
 * Command Queue Operations
 * ===========================================================================
 */

int smmu_cmdq_init(smmu_device_t *smmu, uint32_t nr_entries) {
    if (!smmu)
        return -1;

    /* Round up to power of 2 */
    uint32_t log2size = 0;
    while ((1U << log2size) < nr_entries)
        log2size++;
    nr_entries = 1 << log2size;

    /* Allocate command queue */
    size_t size = nr_entries * sizeof(smmu_cmd_t);
    smmu->cmdq = alloc_pages_aligned(size, 4096);
    if (!smmu->cmdq) {
        return -1;
    }

    mem_zero(smmu->cmdq, size);
    smmu->cmdq_prod = 0;
    smmu->cmdq_cons = 0;

    /* Configure command queue base */
    uint64_t cmdq_base = (uint64_t)smmu->cmdq;
    cmdq_base |= CMDQ_BASE_RA;
    cmdq_base |= ((uint64_t)log2size << 0); /* LOG2SIZE in bits [4:0] */
    mmio_write64(smmu->base + SMMU_CMDQ_BASE, cmdq_base);

    /* Initialize producer/consumer */
    mmio_write32(smmu->base + SMMU_CMDQ_PROD, 0);
    mmio_write32(smmu->base + SMMU_CMDQ_CONS, 0);

    return 0;
}

int smmu_cmdq_issue(smmu_device_t *smmu, smmu_cmd_t *cmd) {
    if (!smmu || !smmu->cmdq || !cmd)
        return -1;

    /* Get queue size */
    uint32_t size = 1 << smmu->cmdq_bits;
    uint32_t mask = size - 1;

    /* Check for space */
    uint32_t prod = smmu->cmdq_prod;
    uint32_t cons =
        mmio_read32(smmu->base + SMMU_CMDQ_CONS) & CMDQ_CONS_RD_MASK;

    if (((prod + 1) & mask) == (cons & mask)) {
        return -1; /* Queue full */
    }

    /* Write command */
    smmu->cmdq[prod & mask] = *cmd;
    dsb(ish);

    /* Update producer */
    prod = (prod + 1) & CMDQ_PROD_WR_MASK;
    smmu->cmdq_prod = prod;
    mmio_write32(smmu->base + SMMU_CMDQ_PROD, prod);

    return 0;
}

int smmu_cmdq_sync(smmu_device_t *smmu) {
    if (!smmu)
        return -1;

    /* Issue CMD_SYNC */
    smmu_cmd_t cmd = {0};
    cmd.dword[0] = CMDQ_OP_CMD_SYNC;

    if (smmu_cmdq_issue(smmu, &cmd) < 0) {
        return -1;
    }

    /* Wait for completion */
    uint32_t prod = smmu->cmdq_prod;
    while ((mmio_read32(smmu->base + SMMU_CMDQ_CONS) & CMDQ_CONS_RD_MASK) !=
           prod) {
        /* Check for error */
        uint32_t cons = mmio_read32(smmu->base + SMMU_CMDQ_CONS);
        if (cons & (0xF << CMDQ_CONS_ERR_SHIFT)) {
            return -1; /* Command error */
        }
    }

    return 0;
}

void smmu_cmdq_cfgi_ste(smmu_cmd_t *cmd, uint32_t sid) {
    cmd->dword[0] = CMDQ_OP_CFGI_STE | ((uint64_t)sid << 32);
    cmd->dword[1] = 1; /* Leaf = 1 for single STE */
}

void smmu_cmdq_cfgi_all(smmu_cmd_t *cmd) {
    cmd->dword[0] = CMDQ_OP_CFGI_ALL;
    cmd->dword[1] = 0;
}

void smmu_cmdq_tlbi_s2_vmall(smmu_cmd_t *cmd, uint16_t vmid) {
    cmd->dword[0] = CMDQ_OP_TLBI_S12_VMALL | ((uint64_t)vmid << 32);
    cmd->dword[1] = 0;
}

void smmu_cmdq_tlbi_s2_ipa(smmu_cmd_t *cmd, uint16_t vmid, uint64_t ipa) {
    cmd->dword[0] = CMDQ_OP_TLBI_S2_IPA | ((uint64_t)vmid << 32);
    cmd->dword[1] = ipa >> 12; /* IPA shifted right by 12 */
}

/* ===========================================================================
 * Event Queue Operations
 * ===========================================================================
 */

int smmu_evtq_init(smmu_device_t *smmu, uint32_t nr_entries) {
    if (!smmu)
        return -1;

    uint32_t log2size = 0;
    while ((1U << log2size) < nr_entries)
        log2size++;
    nr_entries = 1 << log2size;

    size_t size = nr_entries * sizeof(smmu_evt_t);
    smmu->evtq = alloc_pages_aligned(size, 4096);
    if (!smmu->evtq) {
        return -1;
    }

    mem_zero(smmu->evtq, size);
    smmu->evtq_prod = 0;
    smmu->evtq_cons = 0;

    uint64_t evtq_base = (uint64_t)smmu->evtq;
    evtq_base |= EVTQ_BASE_WA;
    evtq_base |= ((uint64_t)log2size << 0);
    mmio_write64(smmu->base + SMMU_EVTQ_BASE, evtq_base);

    return 0;
}

int smmu_evtq_read(smmu_device_t *smmu, smmu_evt_t *evt) {
    if (!smmu || !smmu->evtq || !evt)
        return -1;

    uint32_t prod = mmio_read32(smmu->base + SMMU_EVTQ_PROD);
    uint32_t cons = smmu->evtq_cons;

    if (prod == cons) {
        return -1; /* Queue empty */
    }

    uint32_t size = 1 << smmu->evtq_bits;
    *evt = smmu->evtq[cons & (size - 1)];

    return 0;
}

void smmu_evtq_ack(smmu_device_t *smmu) {
    if (!smmu)
        return;

    uint32_t size = 1 << smmu->evtq_bits;
    smmu->evtq_cons = (smmu->evtq_cons + 1) & (size - 1);
    mmio_write32(smmu->base + SMMU_EVTQ_CONS, smmu->evtq_cons);
}

/* ===========================================================================
 * TLB Invalidation
 * ===========================================================================
 */

void smmu_tlbi_vmid(smmu_device_t *smmu, uint16_t vmid) {
    if (!smmu)
        return;

    smmu_cmd_t cmd;
    smmu_cmdq_tlbi_s2_vmall(&cmd, vmid);
    smmu_cmdq_issue(smmu, &cmd);
    smmu_cmdq_sync(smmu);
}

void smmu_tlbi_ipa(smmu_device_t *smmu, uint16_t vmid, uint64_t ipa,
                   size_t size) {
    if (!smmu)
        return;

    /* Invalidate each page */
    for (uint64_t addr = ipa; addr < ipa + size; addr += 4096) {
        smmu_cmd_t cmd;
        smmu_cmdq_tlbi_s2_ipa(&cmd, vmid, addr);
        smmu_cmdq_issue(smmu, &cmd);
    }

    smmu_cmdq_sync(smmu);
}

/* ===========================================================================
 * Virtual SMMU for Guests
 * ===========================================================================
 */

int vsmmu_create(vsmmu_t *vsmmu, smmu_device_t *hw, uint16_t vmid) {
    if (!vsmmu || !hw)
        return -1;

    mem_zero(vsmmu, sizeof(vsmmu_t));
    vsmmu->hw = hw;
    vsmmu->vmid = vmid;

    /* Allocate SID mapping table */
    vsmmu->nr_sids = 256; /* Initial capacity */
    vsmmu->sid_map =
        alloc_pages_aligned(vsmmu->nr_sids * sizeof(uint32_t), 4096);
    if (!vsmmu->sid_map) {
        return -1;
    }

    /* Initialize to invalid */
    for (uint32_t i = 0; i < vsmmu->nr_sids; i++) {
        vsmmu->sid_map[i] = 0xFFFFFFFF;
    }

    return 0;
}

void vsmmu_destroy(vsmmu_t *vsmmu) {
    if (!vsmmu)
        return;

    /* Detach all devices */
    for (uint32_t i = 0; i < vsmmu->nr_sids; i++) {
        if (vsmmu->sid_map[i] != 0xFFFFFFFF) {
            vsmmu_detach_device(vsmmu, i);
        }
    }

    if (vsmmu->sid_map) {
        free_pages(vsmmu->sid_map);
        vsmmu->sid_map = NULL;
    }
}

int vsmmu_set_s2(vsmmu_t *vsmmu, uint64_t s2_ttb, uint64_t s2_tcr) {
    if (!vsmmu)
        return -1;

    vsmmu->s2_ttb = s2_ttb;
    vsmmu->s2_tcr = s2_tcr;

    /* Update all attached devices */
    for (uint32_t i = 0; i < vsmmu->nr_sids; i++) {
        if (vsmmu->sid_map[i] != 0xFFFFFFFF) {
            smmu_ste_t ste;
            smmu_ste_s2_only(&ste, vsmmu->vmid, s2_ttb, s2_tcr);
            smmu_write_ste(vsmmu->hw, vsmmu->sid_map[i], &ste);
        }
    }

    return 0;
}

int vsmmu_attach_device(vsmmu_t *vsmmu, uint32_t guest_sid, uint32_t host_sid) {
    if (!vsmmu || guest_sid >= vsmmu->nr_sids)
        return -1;

    /* Record mapping */
    vsmmu->sid_map[guest_sid] = host_sid;

    /* Configure STE for S2 translation */
    smmu_ste_t ste;
    smmu_ste_s2_only(&ste, vsmmu->vmid, vsmmu->s2_ttb, vsmmu->s2_tcr);

    return smmu_write_ste(vsmmu->hw, host_sid, &ste);
}

int vsmmu_detach_device(vsmmu_t *vsmmu, uint32_t guest_sid) {
    if (!vsmmu || guest_sid >= vsmmu->nr_sids)
        return -1;

    uint32_t host_sid = vsmmu->sid_map[guest_sid];
    if (host_sid == 0xFFFFFFFF) {
        return 0; /* Not attached */
    }

    /* Set STE to abort */
    smmu_ste_t ste;
    smmu_ste_abort(&ste);
    smmu_write_ste(vsmmu->hw, host_sid, &ste);

    vsmmu->sid_map[guest_sid] = 0xFFFFFFFF;

    return 0;
}