/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 SMMU (System MMU) Header
 * File: hypervisor/arch/aarch64/smmu/smmu.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ARM SMMU v3 virtualization support for device DMA isolation.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_AARCH64_SMMU_H
#define QUANTAVIRT_AARCH64_SMMU_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ===========================================================================
 * SMMU Architecture Constants
 * ===========================================================================
 */

/* SMMU versions */
#define SMMU_V1 1
#define SMMU_V2 2
#define SMMU_V3 3

/* Stream ID constants */
#define SMMU_MAX_STREAMS (1 << 16)
#define SMMU_SID_MASK 0xFFFF

/* Context descriptor fields: see CD_* below */

/* ===========================================================================
 * SMMUv3 Register Definitions
 * ===========================================================================
 */

/* Global registers (offset from SMMU base) */
#define SMMU_IDR0 0x0000
#define SMMU_IDR1 0x0004
#define SMMU_IDR2 0x0008
#define SMMU_IDR3 0x000C
#define SMMU_IDR4 0x0010
#define SMMU_IDR5 0x0014
#define SMMU_IIDR 0x0018
#define SMMU_AIDR 0x001C
#define SMMU_CR0 0x0020
#define SMMU_CR0ACK 0x0024
#define SMMU_CR1 0x0028
#define SMMU_CR2 0x002C
#define SMMU_GBPA 0x0044
#define SMMU_AGBPA 0x0048
#define SMMU_IRQ_CTRL 0x0050
#define SMMU_IRQ_CTRLACK 0x0054
#define SMMU_GERROR 0x0060
#define SMMU_GERRORN 0x0064
#define SMMU_GERROR_IRQ_CFG0 0x0068
#define SMMU_GERROR_IRQ_CFG1 0x0070
#define SMMU_GERROR_IRQ_CFG2 0x0074
#define SMMU_STRTAB_BASE 0x0080
#define SMMU_STRTAB_BASE_CFG 0x0088
#define SMMU_CMDQ_BASE 0x0090
#define SMMU_CMDQ_PROD 0x0098
#define SMMU_CMDQ_CONS 0x009C
#define SMMU_EVTQ_BASE 0x00A0
#define SMMU_EVTQ_PROD 0x100A8
#define SMMU_EVTQ_CONS 0x100AC
#define SMMU_EVTQ_IRQ_CFG0 0x00B0
#define SMMU_EVTQ_IRQ_CFG1 0x00B8
#define SMMU_EVTQ_IRQ_CFG2 0x00BC
#define SMMU_PRIQ_BASE 0x00C0
#define SMMU_PRIQ_PROD 0x100C8
#define SMMU_PRIQ_CONS 0x100CC
#define SMMU_PRIQ_IRQ_CFG0 0x00D0
#define SMMU_PRIQ_IRQ_CFG1 0x00D8
#define SMMU_PRIQ_IRQ_CFG2 0x00DC

/* SMMU_IDR0 fields */
#define IDR0_ST_LVL_MASK (3 << 27)
#define IDR0_ST_LVL_2 (1 << 27)
#define IDR0_TERM_MODEL (1 << 26)
#define IDR0_STALL_MODEL (3 << 24)
#define IDR0_TTENDIAN_MASK (3 << 21)
#define IDR0_TTENDIAN_LE (2 << 21)
#define IDR0_CD2L (1 << 19)
#define IDR0_VMID16 (1 << 18)
#define IDR0_PRI (1 << 16)
#define IDR0_ATOS (1 << 15)
#define IDR0_SEV (1 << 14)
#define IDR0_MSI (1 << 13)
#define IDR0_ASID16 (1 << 12)
#define IDR0_ATS (1 << 10)
#define IDR0_HYP (1 << 9)
#define IDR0_COHACC (1 << 4)
#define IDR0_TTF_MASK (3 << 2)
#define IDR0_TTF_AARCH64 (2 << 2)
#define IDR0_S1P (1 << 1)
#define IDR0_S2P (1 << 0)

/* SMMU_IDR1 fields */
#define IDR1_TABLES_PRESET (1 << 30)
#define IDR1_QUEUES_PRESET (1 << 29)
#define IDR1_REL (1 << 28)
#define IDR1_CMDQS_SHIFT 21
#define IDR1_CMDQS_MASK (0x1F << 21)
#define IDR1_EVTQS_SHIFT 16
#define IDR1_EVTQS_MASK (0x1F << 16)
#define IDR1_PRIQS_SHIFT 11
#define IDR1_PRIQS_MASK (0x1F << 11)
#define IDR1_SSIDSIZE_SHIFT 6
#define IDR1_SSIDSIZE_MASK (0x1F << 6)
#define IDR1_SIDSIZE_SHIFT 0
#define IDR1_SIDSIZE_MASK 0x3F

/* SMMU_CR0 fields */
#define CR0_SMMUEN (1 << 0)
#define CR0_PRIQEN (1 << 1)
#define CR0_EVTQEN (1 << 2)
#define CR0_CMDQEN (1 << 3)
#define CR0_ATSCHK (1 << 4)
#define CR0_VMW_SHIFT 6
#define CR0_VMW_MASK (7 << 6)

/* SMMU_CR1 fields */
#define CR1_TABLE_SH_ISH (3 << 10)
#define CR1_TABLE_OC_WB (1 << 8)
#define CR1_TABLE_IC_WB (1 << 6)
#define CR1_QUEUE_SH_ISH (3 << 4)
#define CR1_QUEUE_OC_WB (1 << 2)
#define CR1_QUEUE_IC_WB (1 << 0)

/* SMMU_GBPA fields */
#define GBPA_ABORT (1 << 20)
#define GBPA_UPDATE (1u << 31)

/* Stream Table Base */
#define STRTAB_BASE_RA (1ULL << 62)
#define STRTAB_BASE_ADDR_MASK 0x000FFFFFFFFFFFC0ULL /* [51:6] */

/* Stream Table Base Configuration */
#define STRTAB_BASE_CFG_FMT_LINEAR (0 << 16)
#define STRTAB_BASE_CFG_FMT_2LEVEL (1 << 16)
#define STRTAB_BASE_CFG_LOG2SIZE_SHIFT 0
#define STRTAB_BASE_CFG_SPLIT_SHIFT 6

/* Command Queue */
#define CMDQ_BASE_RA (1ULL << 62)
#define CMDQ_BASE_ADDR_MASK 0x000FFFFFFFFFFFE0ULL /* [51:5] */

#define CMDQ_PROD_WR_MASK 0x7FFFF
#define CMDQ_CONS_RD_MASK 0x7FFFF
#define CMDQ_CONS_ERR_SHIFT 24

/* Event Queue */
#define EVTQ_BASE_WA (1ULL << 62)
#define EVTQ_BASE_ADDR_MASK 0x000FFFFFFFFFFFE0ULL /* [51:5] */

/* ===========================================================================
 * Stream Table Entry (STE) Structure
 * ===========================================================================
 */

/* STE DWORD 0 */
#define STE_VALID (1ULL << 0)
#define STE_CONFIG_SHIFT 1
#define STE_CONFIG_MASK (7ULL << 1)
/* STE.Config [3:1] */
#define STE_CONFIG_S1_TRANS (5ULL << 1) /* 0b101: S1 translate, S2 bypass */
#define STE_CONFIG_S2_TRANS (6ULL << 1) /* 0b110: S1 bypass, S2 translate */
#define STE_CONFIG_NESTED (7ULL << 1)   /* 0b111: S1 and S2 translate */
#define STE_CONFIG_ABORT (0ULL << 1)    /* 0b000: abort, no event */
#define STE_CONFIG_BYPASS (4ULL << 1)   /* 0b100: S1 and S2 bypass */
#define STE_S1CONTEXTPTR_SHIFT 6
#define STE_S1CONTEXTPTR_MASK 0x000FFFFFFFFFFFC0ULL /* [51:6] */
#define STE_S1CDMax_SHIFT 59
#define STE_S1CDMax_MASK (0x1FULL << 59)
#define STE_S1FMT_LINEAR (0ULL << 4)
#define STE_S1FMT_64K (1ULL << 4)

/* STE DWORD 1 */
#define STE_S1DSS_SSID0 (0ULL << 0)
#define STE_S1DSS_BYPASS (1ULL << 0)
#define STE_S1DSS_TERM (2ULL << 0)
#define STE_S1CIR_NC (0ULL << 2)
#define STE_S1CIR_WB_WA (1ULL << 2)
#define STE_S1CIR_WT (2ULL << 2)
#define STE_S1CIR_WB (3ULL << 2)
#define STE_S1COR_NC (0ULL << 4)
#define STE_S1COR_WB_WA (1ULL << 4)
#define STE_S1COR_WT (2ULL << 4)
#define STE_S1COR_WB (3ULL << 4)
#define STE_S1CSH_NSH (0ULL << 6)
#define STE_S1CSH_OSH (2ULL << 6)
#define STE_S1CSH_ISH (3ULL << 6)
#define STE_S1STALLD (1ULL << 27)
#define STE_EATS_FULLATS (2ULL << 28)
#define STE_STRW_NS_EL1 (0ULL << 30)
#define STE_SHCFG_INCOMING (1ULL << 44)
#define STE_MTCFG (1ULL << 36)
#define STE_MEMATTR_OIWB (0xFULL << 32)

/* STE DWORD 2 (Stage 2) */
#define STE_S2VMID_SHIFT 0
#define STE_S2VMID_MASK 0xFFFF
#define STE_S2T0SZ_SHIFT 32
#define STE_S2T0SZ_MASK (0x3FULL << 32)
#define STE_S2SL0_SHIFT 38
#define STE_S2SL0_MASK (0x3ULL << 38)
#define STE_S2IR0_WB_WA (1ULL << 40)
#define STE_S2OR0_WB_WA (1ULL << 42)
#define STE_S2SH0_ISH (3ULL << 44)
#define STE_S2TG_4K (0ULL << 46)
#define STE_S2TG_64K (1ULL << 46)
#define STE_S2TG_16K (2ULL << 46)
#define STE_S2PS_SHIFT 48
#define STE_S2PS_MASK (7ULL << 48)
#define STE_S2AA64 (1ULL << 51)
#define STE_S2ENDI_LE (0ULL << 52)
#define STE_S2AFFD (1ULL << 53)
#define STE_S2PTW (1ULL << 54)
#define STE_S2HD (1ULL << 55)
#define STE_S2HA (1ULL << 56)
#define STE_S2S (1ULL << 57)
#define STE_S2R (1ULL << 58)

/* STE DWORD 3 */
#define STE_S2TTB_SHIFT 4
#define STE_S2TTB_MASK 0x000FFFFFFFFFFFF0ULL /* [51:4] */

/* ===========================================================================
 * Context Descriptor (CD) Structure
 * ===========================================================================
 */

/* CD DWORD 0 */
#define CD_VALID (1ULL << 31)
#define CD_TCR_T0SZ_SHIFT 0
#define CD_TCR_TG0_4K (0ULL << 6)
#define CD_TCR_TG0_64K (1ULL << 6)
#define CD_TCR_TG0_16K (2ULL << 6)
#define CD_TCR_IRGN0_WB_WA (1ULL << 8)
#define CD_TCR_ORGN0_WB_WA (1ULL << 10)
#define CD_TCR_SH0_ISH (3ULL << 12)
#define CD_TCR_EPD0 (1ULL << 14)
#define CD_TCR_EPD1 (1ULL << 30)
#define CD_IPS_SHIFT 32 /* [34:32], TCR_ELx.IPS encoding */
#define CD_AFFD (1ULL << 35)
#define CD_AA64 (1ULL << 41)
#define CD_S (1ULL << 44)
#define CD_R (1ULL << 45)
#define CD_A (1ULL << 46)
#define CD_ASET (1ULL << 47)
#define CD_ASID_SHIFT 48

/* CD DWORD 1 */
#define CD_TTB0_SHIFT 4
#define CD_TTB0_MASK 0x000FFFFFFFFFFFF0ULL /* [51:4] */

/* ===========================================================================
 * Command Queue Commands
 * ===========================================================================
 */

/* Command opcodes */
#define CMDQ_OP_PREFETCH_CFG 0x01
#define CMDQ_OP_PREFETCH_ADDR 0x02
#define CMDQ_OP_CFGI_STE 0x03
#define CMDQ_OP_CFGI_STE_RANGE 0x04
#define CMDQ_OP_CFGI_CD 0x05
#define CMDQ_OP_CFGI_CD_ALL 0x06
#define CMDQ_OP_CFGI_ALL 0x04 /* CFGI_STE_RANGE with Range = 31 */
#define CMDQ_OP_TLBI_NH_ASID 0x11
#define CMDQ_OP_TLBI_NH_VA 0x12
#define CMDQ_OP_TLBI_NH_VAA 0x13
#define CMDQ_OP_TLBI_NH_ALL 0x10
#define CMDQ_OP_TLBI_S12_VMALL 0x28
#define CMDQ_OP_TLBI_S2_IPA 0x2A
#define CMDQ_OP_TLBI_NSNH_ALL 0x30
#define CMDQ_OP_ATC_INV 0x40
#define CMDQ_OP_PRI_RESP 0x41
#define CMDQ_OP_RESUME 0x44
#define CMDQ_OP_STALL_TERM 0x45
#define CMDQ_OP_CMD_SYNC 0x46

/* ===========================================================================
 * Event Queue Events
 * ===========================================================================
 */

/* Event types */
#define EVT_F_UUT 0x01             /* Unsupported Upstream Transaction */
#define EVT_C_BAD_STREAMID 0x02    /* Invalid StreamID */
#define EVT_F_STE_FETCH 0x03       /* STE fetch error */
#define EVT_C_BAD_STE 0x04         /* Invalid STE */
#define EVT_F_BAD_ATS_TREQ 0x05    /* Bad ATS translation request */
#define EVT_F_STREAM_DISABLED 0x06 /* Stream disabled */
#define EVT_F_TRANS_FORBIDDEN 0x07 /* Translation forbidden */
#define EVT_C_BAD_SUBSTREAMID 0x08 /* Bad SubstreamID */
#define EVT_F_CD_FETCH 0x09        /* CD fetch error */
#define EVT_C_BAD_CD 0x0A          /* Invalid CD */
#define EVT_F_WALK_EABT 0x0B       /* Walk external abort */
#define EVT_F_TRANSLATION 0x10     /* Translation fault */
#define EVT_F_ADDR_SIZE 0x11       /* Address size fault */
#define EVT_F_ACCESS 0x12          /* Access fault */
#define EVT_F_PERMISSION 0x13      /* Permission fault */
#define EVT_F_TLB_CONFLICT 0x20    /* TLB conflict */
#define EVT_F_CFG_CONFLICT 0x21    /* Configuration conflict */
#define EVT_E_PAGE_REQUEST 0x24    /* Page request */

/* ===========================================================================
 * SMMU Data Structures
 * ===========================================================================
 */

/* Stream Table Entry */
typedef struct {
    uint64_t dword[8];
} __attribute__((aligned(64))) smmu_ste_t;

/* Context Descriptor */
typedef struct {
    uint64_t dword[8];
} __attribute__((aligned(64))) smmu_cd_t;

/* Command Queue Entry */
typedef struct {
    uint64_t dword[2];
} __attribute__((aligned(16))) smmu_cmd_t;

/* Event Queue Entry */
typedef struct {
    uint64_t dword[4];
} __attribute__((aligned(32))) smmu_evt_t;

/* SMMU device state */
typedef struct {
    uint64_t base; /* MMIO base address */
    uint8_t version;
    uint8_t initialized;

    /* Capabilities */
    uint8_t has_s1;     /* Stage 1 translation */
    uint8_t has_s2;     /* Stage 2 translation */
    uint8_t has_hyp;    /* Hypervisor support */
    uint8_t has_ats;    /* ATS support */
    uint8_t has_pri;    /* PRI support */
    uint8_t has_vmid16; /* 16-bit VMID */
    uint8_t has_asid16; /* 16-bit ASID */

    /* Size limits */
    uint8_t sid_bits;  /* StreamID bits */
    uint8_t ssid_bits; /* SubstreamID bits */
    uint8_t cmdq_bits; /* Command queue size (log2) */
    uint8_t evtq_bits; /* Event queue size (log2) */

    /* Tables */
    smmu_ste_t *strtab; /* Stream table */
    uint32_t strtab_entries;

    /* Queues. prod/cons are SMMU queue indexes: entry index in the low
     * log2 bits, wrap flag in bit log2. */
    smmu_cmd_t *cmdq; /* Command queue */
    uint8_t cmdq_log2; /* log2(entries) actually allocated */
    uint32_t cmdq_prod;
    uint32_t cmdq_cons;

    smmu_evt_t *evtq; /* Event queue */
    uint8_t evtq_log2;
    uint32_t evtq_prod;
    uint32_t evtq_cons;

} smmu_device_t;

/* Virtual SMMU for guest */
typedef struct {
    smmu_device_t *hw; /* Hardware SMMU */

    /* Guest configuration */
    uint16_t vmid;
    uint64_t s2_ttb; /* Stage 2 translation table */
    uint64_t s2_tcr; /* Stage 2 TCR */

    /* Stream mappings */
    uint32_t *sid_map; /* Guest SID -> Host SID mapping */
    uint32_t nr_sids;

} vsmmu_t;

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/* Hardware SMMU initialization */
int smmu_init(smmu_device_t *smmu, uint64_t base);
int smmu_enable(smmu_device_t *smmu);
void smmu_disable(smmu_device_t *smmu);

/* Stream Table management */
int smmu_alloc_strtab(smmu_device_t *smmu, uint32_t nr_entries);
void smmu_free_strtab(smmu_device_t *smmu);
int smmu_write_ste(smmu_device_t *smmu, uint32_t sid, smmu_ste_t *ste);
int smmu_read_ste(smmu_device_t *smmu, uint32_t sid, smmu_ste_t *ste);

/* STE configuration helpers */
void smmu_ste_bypass(smmu_ste_t *ste);
void smmu_ste_abort(smmu_ste_t *ste);
void smmu_ste_s2_only(smmu_ste_t *ste, uint16_t vmid, uint64_t s2_ttb,
                      uint64_t s2_tcr);
void smmu_ste_s1_s2(smmu_ste_t *ste, uint64_t cd_ptr, uint16_t vmid,
                    uint64_t s2_ttb, uint64_t s2_tcr);

/* Context Descriptor management */
/* ttb/tcr/mair as for TTBR0_EL1/TCR_EL1/MAIR_EL1 (TTB1 walks disabled) */
void smmu_cd_init(smmu_cd_t *cd, uint16_t asid, uint64_t ttb, uint64_t tcr,
                  uint64_t mair);

/* Command Queue operations */
int smmu_cmdq_init(smmu_device_t *smmu, uint32_t nr_entries);
int smmu_cmdq_issue(smmu_device_t *smmu, smmu_cmd_t *cmd);
int smmu_cmdq_sync(smmu_device_t *smmu);
void smmu_cmdq_cfgi_ste(smmu_cmd_t *cmd, uint32_t sid);
void smmu_cmdq_cfgi_all(smmu_cmd_t *cmd);
void smmu_cmdq_tlbi_s2_vmall(smmu_cmd_t *cmd, uint16_t vmid);
void smmu_cmdq_tlbi_s2_ipa(smmu_cmd_t *cmd, uint16_t vmid, uint64_t ipa);

/* Event Queue operations */
int smmu_evtq_init(smmu_device_t *smmu, uint32_t nr_entries);
int smmu_evtq_read(smmu_device_t *smmu, smmu_evt_t *evt);
void smmu_evtq_ack(smmu_device_t *smmu);

/* Virtual SMMU for guests */
int vsmmu_create(vsmmu_t *vsmmu, smmu_device_t *hw, uint16_t vmid);
void vsmmu_destroy(vsmmu_t *vsmmu);
int vsmmu_set_s2(vsmmu_t *vsmmu, uint64_t s2_ttb, uint64_t s2_tcr);
int vsmmu_attach_device(vsmmu_t *vsmmu, uint32_t guest_sid, uint32_t host_sid);
int vsmmu_detach_device(vsmmu_t *vsmmu, uint32_t guest_sid);

/* TLB invalidation */
void smmu_tlbi_vmid(smmu_device_t *smmu, uint16_t vmid);
void smmu_tlbi_ipa(smmu_device_t *smmu, uint16_t vmid, uint64_t ipa,
                   size_t size);

#endif /* QUANTAVIRT_AARCH64_SMMU_H */