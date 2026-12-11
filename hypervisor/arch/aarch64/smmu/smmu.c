/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 SMMU Implementation
 * File: hypervisor/arch/aarch64/smmu/smmu.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ARM SMMUv3 driver for DMA remapping and device isolation: a linear stream
 * table, the command and event queues, stream table entries for stage-2
 * (a guest's IPA space) and nested translation, context descriptors, and a
 * per-VM view (vsmmu) that points a guest's devices at its stage-2 tables.
 *
 * Every wait on the SMMU is bounded (SMMU_POLL_LIMIT reads) and reported as
 * a failure instead of hanging the hypervisor.
 *
 * Host unit test: tests/unit/test_aarch64_smmu.c. Boot test against QEMU's
 * SMMUv3 model: hypervisor/arch/aarch64/test (qv_test_smmu.c).
 * ===========================================================================
 */

#include "smmu.h"
#include "../include/aarch64_hw.h"

#define SMMU_POLL_LIMIT 1000000

/* ===========================================================================
 * Helpers
 * ===========================================================================
 */

static inline void mem_zero(void *ptr, size_t size) {
    uint8_t *p = ptr;
    while (size--)
        *p++ = 0;
}

/* Wait until (reg & mask) == want; 0 on success, -1 on timeout. */
static int smmu_wait32(smmu_device_t *smmu, uint32_t reg, uint32_t mask,
                       uint32_t want) {
    for (uint32_t i = 0; i < SMMU_POLL_LIMIT; i++) {
        if ((mmio_read32(smmu->base + reg) & mask) == want) {
            return 0;
        }
    }
    return -1;
}

static uint32_t log2_ceil(uint32_t n) {
    uint32_t l = 0;
    while ((1ULL << l) < n)
        l++;
    return l;
}

/* Queue index helpers: index in [log2-1:0], wrap flag at bit log2. */
static inline uint32_t q_idx(uint32_t v, uint8_t log2) {
    return v & ((1u << log2) - 1);
}
static inline uint32_t q_wrp(uint32_t v, uint8_t log2) {
    return v & (1u << log2);
}
static inline uint32_t q_inc(uint32_t v, uint8_t log2) {
    return (v + 1) & ((2u << log2) - 1);
}
static inline int q_full(uint32_t prod, uint32_t cons, uint8_t log2) {
    return q_idx(prod, log2) == q_idx(cons, log2) &&
           q_wrp(prod, log2) != q_wrp(cons, log2);
}

/* ===========================================================================
 * SMMU Initialization
 * ===========================================================================
 */

static int smmu_probe(smmu_device_t *smmu) {
    uint32_t idr0 = mmio_read32(smmu->base + SMMU_IDR0);

    /* SMMUv3 with AArch64 translation tables (TTF = 0b10 or 0b11) */
    if (!(idr0 & IDR0_TTF_AARCH64)) {
        return -1;
    }

    smmu->version = SMMU_V3;
    smmu->has_s1 = (idr0 & IDR0_S1P) ? 1 : 0;
    smmu->has_s2 = (idr0 & IDR0_S2P) ? 1 : 0;
    smmu->has_hyp = (idr0 & IDR0_HYP) ? 1 : 0;
    smmu->has_ats = (idr0 & IDR0_ATS) ? 1 : 0;
    smmu->has_pri = (idr0 & IDR0_PRI) ? 1 : 0;
    smmu->has_vmid16 = (idr0 & IDR0_VMID16) ? 1 : 0;
    smmu->has_asid16 = (idr0 & IDR0_ASID16) ? 1 : 0;

    uint32_t idr1 = mmio_read32(smmu->base + SMMU_IDR1);
    smmu->sid_bits = (idr1 & IDR1_SIDSIZE_MASK) >> IDR1_SIDSIZE_SHIFT;
    smmu->ssid_bits = (idr1 & IDR1_SSIDSIZE_MASK) >> IDR1_SSIDSIZE_SHIFT;
    smmu->cmdq_bits = (idr1 & IDR1_CMDQS_MASK) >> IDR1_CMDQS_SHIFT;
    smmu->evtq_bits = (idr1 & IDR1_EVTQS_MASK) >> IDR1_EVTQS_SHIFT;

    return 0;
}

int smmu_init(smmu_device_t *smmu, uint64_t base) {
    if (!smmu)
        return -1;

    mem_zero(smmu, sizeof(smmu_device_t));
    smmu->base = base;

    if (smmu_probe(smmu) < 0) {
        return -1;
    }

    /* While the SMMU is off, abort all transactions (no bypass window).
     * GBPA stays at abort for as long as this driver owns the SMMU. */
    mmio_write32(smmu->base + SMMU_GBPA, GBPA_ABORT | GBPA_UPDATE);
    if (smmu_wait32(smmu, SMMU_GBPA, GBPA_UPDATE, 0) < 0) {
        return -1;
    }

    mmio_write32(smmu->base + SMMU_CR0, 0);
    if (smmu_wait32(smmu, SMMU_CR0ACK, 0xFFFFFFFF, 0) < 0) {
        return -1;
    }

    /* Tables and queues: inner shareable, write-back */
    mmio_write32(smmu->base + SMMU_CR1,
                 CR1_TABLE_SH_ISH | CR1_TABLE_OC_WB | CR1_TABLE_IC_WB |
                     CR1_QUEUE_SH_ISH | CR1_QUEUE_OC_WB | CR1_QUEUE_IC_WB);
    mmio_write32(smmu->base + SMMU_CR2, 0);

    smmu->initialized = 1;
    return 0;
}

/* Enable the queues, then translation. The stream table and both queues
 * must be set up first. Returns -1 if the SMMU does not acknowledge. */
int smmu_enable(smmu_device_t *smmu) {
    if (!smmu || !smmu->initialized || !smmu->strtab || !smmu->cmdq ||
        !smmu->evtq)
        return -1;

    uint32_t cr0 = CR0_CMDQEN | CR0_EVTQEN;
    if (smmu->has_ats) {
        cr0 |= CR0_ATSCHK;
    }

    mmio_write32(smmu->base + SMMU_CR0, cr0);
    if (smmu_wait32(smmu, SMMU_CR0ACK, cr0, cr0) < 0) {
        return -1;
    }

    /* Drop any configuration cached from before. */
    smmu_cmd_t cmd;
    smmu_cmdq_cfgi_all(&cmd);
    if (smmu_cmdq_issue(smmu, &cmd) < 0 || smmu_cmdq_sync(smmu) < 0) {
        return -1;
    }

    cr0 |= CR0_SMMUEN;
    mmio_write32(smmu->base + SMMU_CR0, cr0);
    return smmu_wait32(smmu, SMMU_CR0ACK, cr0, cr0);
}

void smmu_disable(smmu_device_t *smmu) {
    if (!smmu)
        return;

    mmio_write32(smmu->base + SMMU_GBPA, GBPA_ABORT | GBPA_UPDATE);
    smmu_wait32(smmu, SMMU_GBPA, GBPA_UPDATE, 0);

    mmio_write32(smmu->base + SMMU_CR0, 0);
    smmu_wait32(smmu, SMMU_CR0ACK, 0xFFFFFFFF, 0);
}

/* ===========================================================================
 * Stream Table Management (linear format)
 * ===========================================================================
 */

int smmu_alloc_strtab(smmu_device_t *smmu, uint32_t nr_entries) {
    if (!smmu || nr_entries == 0)
        return -1;

    /* A linear table this driver allocates is at most 2^16 entries. */
    uint32_t max_log2 = smmu->sid_bits < 16 ? smmu->sid_bits : 16;
    uint32_t log2size = log2_ceil(nr_entries);
    if (log2size > max_log2) {
        log2size = max_log2;
    }
    nr_entries = 1u << log2size;

    /* The SMMU takes the table base aligned to the table's size. */
    size_t size = nr_entries * sizeof(smmu_ste_t);
    smmu->strtab = alloc_pages(size, size > 4096 ? size : 4096);
    if (!smmu->strtab) {
        return -1;
    }

    /* Every STE starts invalid: V=0 aborts that stream's traffic. */
    mem_zero(smmu->strtab, size);
    smmu->strtab_entries = nr_entries;
    dsb(ishst);

    uint64_t base = (virt_to_phys_impl(smmu->strtab) & STRTAB_BASE_ADDR_MASK) |
                    STRTAB_BASE_RA;
    mmio_write64(smmu->base + SMMU_STRTAB_BASE, base);
    mmio_write32(smmu->base + SMMU_STRTAB_BASE_CFG,
                 STRTAB_BASE_CFG_FMT_LINEAR |
                     (log2size << STRTAB_BASE_CFG_LOG2SIZE_SHIFT));

    return 0;
}

void smmu_free_strtab(smmu_device_t *smmu) {
    if (smmu && smmu->strtab) {
        free_pages_impl(smmu->strtab);
        smmu->strtab = NULL;
        smmu->strtab_entries = 0;
    }
}

/*
 * Install an STE. The live entry is first made invalid and the SMMU told
 * to forget it, so the SMMU never fetches a half-written entry; then
 * dwords 1-7 are written, then dword 0 (with V), then the SMMU is told
 * again.
 */
int smmu_write_ste(smmu_device_t *smmu, uint32_t sid, smmu_ste_t *ste) {
    if (!smmu || !smmu->strtab || sid >= smmu->strtab_entries || !ste) {
        return -1;
    }

    smmu_ste_t *target = &smmu->strtab[sid];
    smmu_cmd_t cmd;
    smmu_cmdq_cfgi_ste(&cmd, sid);

    if (target->dword[0] & STE_VALID) {
        target->dword[0] = 0;
        dsb(ishst);
        if (smmu->cmdq &&
            (smmu_cmdq_issue(smmu, &cmd) < 0 || smmu_cmdq_sync(smmu) < 0)) {
            return -1;
        }
    }

    for (int i = 1; i < 8; i++) {
        target->dword[i] = ste->dword[i];
    }
    dsb(ishst);
    target->dword[0] = ste->dword[0];
    dsb(ishst);

    if (smmu->cmdq &&
        (smmu_cmdq_issue(smmu, &cmd) < 0 || smmu_cmdq_sync(smmu) < 0)) {
        return -1;
    }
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
    ste->dword[1] = STE_SHCFG_INCOMING;
}

void smmu_ste_abort(smmu_ste_t *ste) {
    mem_zero(ste, sizeof(smmu_ste_t));
    ste->dword[0] = STE_VALID | STE_CONFIG_ABORT;
}

/* Stage-2 only: the device's DMA addresses are IPAs of VM vmid, walked
 * through the stage-2 tables at s2_ttb with VTCR_EL2-format s2_tcr. */
void smmu_ste_s2_only(smmu_ste_t *ste, uint16_t vmid, uint64_t s2_ttb,
                      uint64_t s2_tcr) {
    mem_zero(ste, sizeof(smmu_ste_t));

    ste->dword[0] = STE_VALID | STE_CONFIG_S2_TRANS;
    ste->dword[1] = STE_SHCFG_INCOMING;

    uint64_t dw2 = (uint64_t)vmid & STE_S2VMID_MASK;
    dw2 |= (s2_tcr & 0x3F) << STE_S2T0SZ_SHIFT;       /* VTCR.T0SZ */
    dw2 |= ((s2_tcr >> 6) & 0x3) << STE_S2SL0_SHIFT;  /* VTCR.SL0 */
    dw2 |= STE_S2IR0_WB_WA | STE_S2OR0_WB_WA | STE_S2SH0_ISH;
    dw2 |= STE_S2TG_4K;
    dw2 |= ((s2_tcr >> 16) & 0x7) << STE_S2PS_SHIFT;  /* VTCR.PS */
    dw2 |= STE_S2AA64;
    dw2 |= STE_S2AFFD; /* no access-flag faults: tables are built with AF=1 */
    dw2 |= STE_S2R;    /* record stage-2 faults in the event queue */
    ste->dword[2] = dw2;

    ste->dword[3] = s2_ttb & STE_S2TTB_MASK;
}

/* Nested: stage 1 from the context descriptor(s) at cd_ptr, then stage 2. */
void smmu_ste_s1_s2(smmu_ste_t *ste, uint64_t cd_ptr, uint16_t vmid,
                    uint64_t s2_ttb, uint64_t s2_tcr) {
    smmu_ste_s2_only(ste, vmid, s2_ttb, s2_tcr);

    ste->dword[0] = STE_VALID | STE_CONFIG_NESTED | STE_S1FMT_LINEAR |
                    (cd_ptr & STE_S1CONTEXTPTR_MASK);
    ste->dword[1] |= STE_S1CIR_WB_WA | STE_S1COR_WB_WA | STE_S1CSH_ISH;
}

/* ===========================================================================
 * Context Descriptor
 * ===========================================================================
 */

void smmu_cd_init(smmu_cd_t *cd, uint16_t asid, uint64_t ttb, uint64_t tcr,
                  uint64_t mair) {
    mem_zero(cd, sizeof(smmu_cd_t));

    uint64_t dw0 = CD_VALID;
    dw0 |= tcr & 0x3F;                          /* T0SZ */
    dw0 |= ((tcr >> 14) & 0x3) << 6;            /* TG0 */
    dw0 |= CD_TCR_IRGN0_WB_WA | CD_TCR_ORGN0_WB_WA | CD_TCR_SH0_ISH;
    dw0 |= CD_TCR_EPD1;                         /* no TTB1 walks */
    dw0 |= ((tcr >> 32) & 0x7) << CD_IPS_SHIFT; /* IPS */
    dw0 |= CD_AA64;
    dw0 |= CD_R;    /* record faults */
    dw0 |= CD_A;    /* abort (not stall) on faults */
    dw0 |= CD_ASET; /* shared ASID set: broadcast TLBIs apply */
    dw0 |= (uint64_t)asid << CD_ASID_SHIFT;
    cd->dword[0] = dw0;

    cd->dword[1] = ttb & CD_TTB0_MASK;
    cd->dword[3] = mair;
}

/* ===========================================================================
 * Command Queue Operations
 * ===========================================================================
 */

int smmu_cmdq_init(smmu_device_t *smmu, uint32_t nr_entries) {
    if (!smmu || nr_entries == 0)
        return -1;

    uint32_t log2size = log2_ceil(nr_entries);
    if (log2size > smmu->cmdq_bits) {
        log2size = smmu->cmdq_bits;
    }
    if (log2size > 12) {
        log2size = 12; /* 4096 x 16 bytes = 64 KiB is plenty */
    }

    /* Queue bases are aligned to the queue size. */
    size_t size = (1u << log2size) * sizeof(smmu_cmd_t);
    smmu->cmdq = alloc_pages(size, size > 4096 ? size : 4096);
    if (!smmu->cmdq) {
        return -1;
    }

    mem_zero(smmu->cmdq, size);
    smmu->cmdq_log2 = (uint8_t)log2size;
    smmu->cmdq_prod = 0;
    smmu->cmdq_cons = 0;

    uint64_t base = (virt_to_phys_impl(smmu->cmdq) & CMDQ_BASE_ADDR_MASK) |
                    CMDQ_BASE_RA | log2size;
    mmio_write64(smmu->base + SMMU_CMDQ_BASE, base);
    mmio_write32(smmu->base + SMMU_CMDQ_PROD, 0);
    mmio_write32(smmu->base + SMMU_CMDQ_CONS, 0);

    return 0;
}

int smmu_cmdq_issue(smmu_device_t *smmu, smmu_cmd_t *cmd) {
    if (!smmu || !smmu->cmdq || !cmd)
        return -1;

    uint8_t log2 = smmu->cmdq_log2;
    uint32_t prod = smmu->cmdq_prod;
    uint32_t cons = mmio_read32(smmu->base + SMMU_CMDQ_CONS);

    /* Full: wait (bounded) for the SMMU to consume something. */
    for (uint32_t i = 0; q_full(prod, cons, log2); i++) {
        if (i == SMMU_POLL_LIMIT || (cons & (0x7Fu << CMDQ_CONS_ERR_SHIFT))) {
            return -1;
        }
        cons = mmio_read32(smmu->base + SMMU_CMDQ_CONS);
    }

    smmu->cmdq[q_idx(prod, log2)] = *cmd;
    dsb(ishst);

    prod = q_inc(prod, log2);
    smmu->cmdq_prod = prod;
    mmio_write32(smmu->base + SMMU_CMDQ_PROD, prod);

    return 0;
}

/* Issue CMD_SYNC and wait until the SMMU has consumed everything before
 * it. -1 on a command error (CONS.ERR) or timeout. */
int smmu_cmdq_sync(smmu_device_t *smmu) {
    if (!smmu)
        return -1;

    smmu_cmd_t cmd = {{CMDQ_OP_CMD_SYNC, 0}};
    if (smmu_cmdq_issue(smmu, &cmd) < 0) {
        return -1;
    }

    uint32_t mask = (2u << smmu->cmdq_log2) - 1;
    uint32_t prod = smmu->cmdq_prod;
    for (uint32_t i = 0; i < SMMU_POLL_LIMIT; i++) {
        uint32_t cons = mmio_read32(smmu->base + SMMU_CMDQ_CONS);
        if (cons & (0x7Fu << CMDQ_CONS_ERR_SHIFT)) {
            return -1;
        }
        if ((cons & mask) == prod) {
            smmu->cmdq_cons = cons & mask;
            return 0;
        }
    }
    return -1;
}

void smmu_cmdq_cfgi_ste(smmu_cmd_t *cmd, uint32_t sid) {
    cmd->dword[0] = CMDQ_OP_CFGI_STE | ((uint64_t)sid << 32);
    cmd->dword[1] = 1; /* Leaf: just this STE */
}

void smmu_cmdq_cfgi_all(smmu_cmd_t *cmd) {
    cmd->dword[0] = CMDQ_OP_CFGI_ALL;
    cmd->dword[1] = 31; /* Range = 31: every StreamID */
}

void smmu_cmdq_tlbi_s2_vmall(smmu_cmd_t *cmd, uint16_t vmid) {
    cmd->dword[0] = CMDQ_OP_TLBI_S12_VMALL | ((uint64_t)vmid << 32);
    cmd->dword[1] = 0;
}

void smmu_cmdq_tlbi_s2_ipa(smmu_cmd_t *cmd, uint16_t vmid, uint64_t ipa) {
    cmd->dword[0] = CMDQ_OP_TLBI_S2_IPA | ((uint64_t)vmid << 32);
    cmd->dword[1] = ipa & 0x000FFFFFFFFFF000ULL; /* Address[51:12] in place */
}

/* ===========================================================================
 * Event Queue Operations
 * ===========================================================================
 */

int smmu_evtq_init(smmu_device_t *smmu, uint32_t nr_entries) {
    if (!smmu || nr_entries == 0)
        return -1;

    uint32_t log2size = log2_ceil(nr_entries);
    if (log2size > smmu->evtq_bits) {
        log2size = smmu->evtq_bits;
    }
    if (log2size > 11) {
        log2size = 11;
    }

    size_t size = (1u << log2size) * sizeof(smmu_evt_t);
    smmu->evtq = alloc_pages(size, size > 4096 ? size : 4096);
    if (!smmu->evtq) {
        return -1;
    }

    mem_zero(smmu->evtq, size);
    smmu->evtq_log2 = (uint8_t)log2size;
    smmu->evtq_prod = 0;
    smmu->evtq_cons = 0;

    uint64_t base = (virt_to_phys_impl(smmu->evtq) & EVTQ_BASE_ADDR_MASK) |
                    EVTQ_BASE_WA | log2size;
    mmio_write64(smmu->base + SMMU_EVTQ_BASE, base);
    mmio_write32(smmu->base + SMMU_EVTQ_PROD, 0);
    mmio_write32(smmu->base + SMMU_EVTQ_CONS, 0);

    return 0;
}

/* Copy the oldest unread event to *evt. -1 if the queue is empty. */
int smmu_evtq_read(smmu_device_t *smmu, smmu_evt_t *evt) {
    if (!smmu || !smmu->evtq || !evt)
        return -1;

    uint32_t mask = (2u << smmu->evtq_log2) - 1;
    uint32_t prod = mmio_read32(smmu->base + SMMU_EVTQ_PROD) & mask;
    smmu->evtq_prod = prod;

    if (prod == smmu->evtq_cons) {
        return -1;
    }

    *evt = smmu->evtq[q_idx(smmu->evtq_cons, smmu->evtq_log2)];
    return 0;
}

/* Release the event smmu_evtq_read() returned. */
void smmu_evtq_ack(smmu_device_t *smmu) {
    if (!smmu || !smmu->evtq)
        return;

    smmu->evtq_cons = q_inc(smmu->evtq_cons, smmu->evtq_log2);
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

    /* Past 512 pages invalidate the whole VMID instead. */
    if (size > 512 * 4096) {
        smmu_tlbi_vmid(smmu, vmid);
        return;
    }

    for (uint64_t addr = ipa & ~0xFFFULL; addr < ipa + size; addr += 4096) {
        smmu_cmd_t cmd;
        smmu_cmdq_tlbi_s2_ipa(&cmd, vmid, addr);
        if (smmu_cmdq_issue(smmu, &cmd) < 0) {
            /* Queue stuck: fall back to everything for this VMID. */
            smmu_tlbi_vmid(smmu, vmid);
            return;
        }
    }

    smmu_cmdq_sync(smmu);
}

/* ===========================================================================
 * Virtual SMMU for Guests
 * ===========================================================================
 */

#define VSMMU_NO_SID 0xFFFFFFFFu

int vsmmu_create(vsmmu_t *vsmmu, smmu_device_t *hw, uint16_t vmid) {
    if (!vsmmu || !hw || !hw->has_s2)
        return -1;

    mem_zero(vsmmu, sizeof(vsmmu_t));
    vsmmu->hw = hw;
    vsmmu->vmid = vmid;

    vsmmu->nr_sids = 256;
    vsmmu->sid_map = alloc_pages(vsmmu->nr_sids * sizeof(uint32_t), 4096);
    if (!vsmmu->sid_map) {
        return -1;
    }

    for (uint32_t i = 0; i < vsmmu->nr_sids; i++) {
        vsmmu->sid_map[i] = VSMMU_NO_SID;
    }

    return 0;
}

void vsmmu_destroy(vsmmu_t *vsmmu) {
    if (!vsmmu || !vsmmu->sid_map)
        return;

    for (uint32_t i = 0; i < vsmmu->nr_sids; i++) {
        if (vsmmu->sid_map[i] != VSMMU_NO_SID) {
            vsmmu_detach_device(vsmmu, i);
        }
    }

    free_pages_impl(vsmmu->sid_map);
    vsmmu->sid_map = NULL;
}

/* Point every attached device at new stage-2 tables, then drop cached
 * translations for the VM. */
int vsmmu_set_s2(vsmmu_t *vsmmu, uint64_t s2_ttb, uint64_t s2_tcr) {
    if (!vsmmu || !s2_ttb)
        return -1;

    vsmmu->s2_ttb = s2_ttb;
    vsmmu->s2_tcr = s2_tcr;

    int rc = 0;
    for (uint32_t i = 0; i < vsmmu->nr_sids; i++) {
        if (vsmmu->sid_map[i] != VSMMU_NO_SID) {
            smmu_ste_t ste;
            smmu_ste_s2_only(&ste, vsmmu->vmid, s2_ttb, s2_tcr);
            if (smmu_write_ste(vsmmu->hw, vsmmu->sid_map[i], &ste) < 0)
                rc = -1;
        }
    }
    smmu_tlbi_vmid(vsmmu->hw, vsmmu->vmid);

    return rc;
}

/* Give the guest the device behind host StreamID host_sid: its DMA goes
 * through the VM's stage-2 tables. Needs vsmmu_set_s2() first. */
int vsmmu_attach_device(vsmmu_t *vsmmu, uint32_t guest_sid, uint32_t host_sid) {
    if (!vsmmu || guest_sid >= vsmmu->nr_sids || !vsmmu->s2_ttb ||
        host_sid >= vsmmu->hw->strtab_entries) {
        return -1;
    }

    smmu_ste_t ste;
    smmu_ste_s2_only(&ste, vsmmu->vmid, vsmmu->s2_ttb, vsmmu->s2_tcr);
    if (smmu_write_ste(vsmmu->hw, host_sid, &ste) < 0) {
        return -1;
    }

    vsmmu->sid_map[guest_sid] = host_sid;
    return 0;
}

/* Take the device away: its stream aborts all DMA from now on. */
int vsmmu_detach_device(vsmmu_t *vsmmu, uint32_t guest_sid) {
    if (!vsmmu || guest_sid >= vsmmu->nr_sids)
        return -1;

    uint32_t host_sid = vsmmu->sid_map[guest_sid];
    if (host_sid == VSMMU_NO_SID) {
        return 0;
    }

    smmu_ste_t ste;
    smmu_ste_abort(&ste);
    int rc = smmu_write_ste(vsmmu->hw, host_sid, &ste);
    smmu_tlbi_vmid(vsmmu->hw, vsmmu->vmid);

    vsmmu->sid_map[guest_sid] = VSMMU_NO_SID;
    return rc;
}
