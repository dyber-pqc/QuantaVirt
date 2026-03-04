/* ===========================================================================
 * QuantaVirt Hypervisor - ACPI Table Builder
 * File: devices/firmware/acpi_builder.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Constructs ACPI (Advanced Configuration and Power Interface) tables
 * for guest virtual machines.
 *
 * ACPI Tables Generated:
 *   - RSDP: Root System Description Pointer (entry point)
 *   - RSDT: Root System Description Table (32-bit pointers)
 *   - XSDT: Extended System Description Table (64-bit pointers)
 *   - FADT: Fixed ACPI Description Table (power management)
 *   - FACS: Firmware ACPI Control Structure
 *   - DSDT: Differentiated System Description Table (AML bytecode)
 *   - MADT: Multiple APIC Description Table (interrupt controllers)
 *   - MCFG: PCI Express Memory Mapped Configuration
 *   - HPET: High Precision Event Timer
 *   - SRAT: System Resource Affinity Table (NUMA)
 *   - SLIT: System Locality Information Table (NUMA distances)
 *
 * Memory Layout (typical):
 *   0x000E0000-0x000FFFFF: ACPI tables in low memory (legacy)
 *   ACPI RECLAIM memory: Tables that can be reclaimed after boot
 *   ACPI NVS memory: Tables that must persist
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/acpi.h>

/* ===========================================================================
 * ACPI Constants
 * ===========================================================================
 */

/* ACPI Revision */
#define ACPI_REVISION_1_0       1
#define ACPI_REVISION_2_0       2
#define ACPI_REVISION_3_0       3
#define ACPI_REVISION_5_0       5
#define ACPI_REVISION_6_0       6

/* Table Signatures (4 bytes, stored as uint32_t) */
#define ACPI_SIG_RSDP           "RSD PTR "  /* 8 bytes for RSDP */
#define ACPI_SIG_RSDT           0x54445352  /* "RSDT" */
#define ACPI_SIG_XSDT           0x54445358  /* "XSDT" */
#define ACPI_SIG_FADT           0x50434146  /* "FACP" */
#define ACPI_SIG_FACS           0x53434146  /* "FACS" */
#define ACPI_SIG_DSDT           0x54445344  /* "DSDT" */
#define ACPI_SIG_MADT           0x43495041  /* "APIC" */
#define ACPI_SIG_MCFG           0x4746434D  /* "MCFG" */
#define ACPI_SIG_HPET           0x54455048  /* "HPET" */
#define ACPI_SIG_SRAT           0x54415253  /* "SRAT" */
#define ACPI_SIG_SLIT           0x54494C53  /* "SLIT" */
#define ACPI_SIG_SSDT           0x54445353  /* "SSDT" */
#define ACPI_SIG_WAET           0x54454157  /* "WAET" */

/* MADT entry types */
#define MADT_TYPE_LOCAL_APIC            0
#define MADT_TYPE_IO_APIC               1
#define MADT_TYPE_INT_SRC_OVERRIDE      2
#define MADT_TYPE_NMI_SOURCE            3
#define MADT_TYPE_LOCAL_APIC_NMI        4
#define MADT_TYPE_LOCAL_APIC_OVERRIDE   5
#define MADT_TYPE_IO_SAPIC              6
#define MADT_TYPE_LOCAL_SAPIC           7
#define MADT_TYPE_PLATFORM_INT_SRC      8
#define MADT_TYPE_LOCAL_X2APIC          9
#define MADT_TYPE_LOCAL_X2APIC_NMI      10

/* SRAT entry types */
#define SRAT_TYPE_CPU_AFFINITY          0
#define SRAT_TYPE_MEMORY_AFFINITY       1
#define SRAT_TYPE_X2APIC_AFFINITY       2

/* FADT flags */
#define FADT_FLAG_WBINVD                (1 << 0)
#define FADT_FLAG_WBINVD_FLUSH          (1 << 1)
#define FADT_FLAG_PROC_C1               (1 << 2)
#define FADT_FLAG_P_LVL2_UP             (1 << 3)
#define FADT_FLAG_PWR_BUTTON            (1 << 4)
#define FADT_FLAG_SLP_BUTTON            (1 << 5)
#define FADT_FLAG_FIX_RTC               (1 << 6)
#define FADT_FLAG_RTC_S4                (1 << 7)
#define FADT_FLAG_TMR_VAL_EXT           (1 << 8)
#define FADT_FLAG_DCK_CAP               (1 << 9)
#define FADT_FLAG_RESET_REG_SUP         (1 << 10)
#define FADT_FLAG_SEALED_CASE           (1 << 11)
#define FADT_FLAG_HEADLESS              (1 << 12)
#define FADT_FLAG_CPU_SW_SLP            (1 << 13)
#define FADT_FLAG_HW_REDUCED_ACPI       (1 << 20)
#define FADT_FLAG_LOW_POWER_S0          (1 << 21)

/* Default addresses */
#define ACPI_DEFAULT_RSDP_ADDR          0x000E0000
#define ACPI_DEFAULT_TABLE_ADDR         0x000E1000
#define ACPI_DEFAULT_LAPIC_ADDR         0xFEE00000
#define ACPI_DEFAULT_IOAPIC_ADDR        0xFEC00000
#define ACPI_DEFAULT_HPET_ADDR          0xFED00000
#define ACPI_DEFAULT_PCIE_ECAM_ADDR     0xB0000000

/* OEM strings */
#define ACPI_OEM_ID                     "QVIRT "
#define ACPI_OEM_TABLE_ID               "QUANTAVT"
#define ACPI_CREATOR_ID                 "QVRT"

/* ===========================================================================
 * ACPI Table Headers
 * ===========================================================================
 */

/* Generic ACPI table header */
typedef struct acpi_header {
    uint32_t    signature;
    uint32_t    length;
    uint8_t     revision;
    uint8_t     checksum;
    char        oem_id[6];
    char        oem_table_id[8];
    uint32_t    oem_revision;
    char        creator_id[4];
    uint32_t    creator_revision;
} __attribute__((packed)) acpi_header_t;

/* RSDP - Root System Description Pointer */
typedef struct acpi_rsdp {
    char        signature[8];
    uint8_t     checksum;
    char        oem_id[6];
    uint8_t     revision;
    uint32_t    rsdt_addr;
    /* ACPI 2.0+ fields */
    uint32_t    length;
    uint64_t    xsdt_addr;
    uint8_t     ext_checksum;
    uint8_t     reserved[3];
} __attribute__((packed)) acpi_rsdp_t;

/* Generic Address Structure */
typedef struct acpi_gas {
    uint8_t     space_id;
    uint8_t     bit_width;
    uint8_t     bit_offset;
    uint8_t     access_width;
    uint64_t    address;
} __attribute__((packed)) acpi_gas_t;

/* Address space IDs */
#define ACPI_SPACE_MEMORY       0
#define ACPI_SPACE_IO           1
#define ACPI_SPACE_PCI_CONFIG   2
#define ACPI_SPACE_EMBEDDED     3
#define ACPI_SPACE_SMBUS        4
#define ACPI_SPACE_FIXED        0x7F

/* ===========================================================================
 * ACPI Builder Context
 * ===========================================================================
 */

typedef struct acpi_builder {
    /* Output buffer */
    uint8_t         *buffer;
    size_t          buffer_size;
    size_t          offset;
    
    /* Base addresses */
    uint64_t        rsdp_addr;
    uint64_t        table_addr;
    
    /* Table pointers (for RSDT/XSDT) */
    uint64_t        table_ptrs[32];
    int             table_count;
    
    /* VM configuration */
    int             num_cpus;
    uint64_t        ram_size;
    int             num_numa_nodes;
    
    /* Feature flags */
    bool            use_x2apic;
    bool            enable_hpet;
    bool            enable_pcie;
    uint64_t        pcie_ecam_base;
    uint8_t         pcie_start_bus;
    uint8_t         pcie_end_bus;
    
    /* NUMA configuration */
    struct {
        uint64_t    base;
        uint64_t    size;
        uint32_t    node;
    } numa_ranges[16];
    int             numa_range_count;
    
} acpi_builder_t;

/* ===========================================================================
 * Checksum Calculation
 * ===========================================================================
 */

/**
 * Calculate ACPI table checksum
 */
static uint8_t acpi_checksum(const void *data, size_t len)
{
    const uint8_t *ptr = data;
    uint8_t sum = 0;
    
    for (size_t i = 0; i < len; i++) {
        sum += ptr[i];
    }
    
    return -sum;  /* Return value that makes sum == 0 */
}

/**
 * Update checksum in ACPI table header
 */
static void acpi_update_checksum(acpi_header_t *hdr)
{
    hdr->checksum = 0;
    hdr->checksum = acpi_checksum(hdr, hdr->length);
}

/* ===========================================================================
 * Table Header Initialization
 * ===========================================================================
 */

/**
 * Initialize ACPI table header
 */
static void acpi_init_header(acpi_header_t *hdr, uint32_t sig, uint32_t len,
                             uint8_t rev)
{
    memset(hdr, 0, sizeof(*hdr));
    hdr->signature = sig;
    hdr->length = len;
    hdr->revision = rev;
    memcpy(hdr->oem_id, ACPI_OEM_ID, 6);
    memcpy(hdr->oem_table_id, ACPI_OEM_TABLE_ID, 8);
    hdr->oem_revision = 1;
    memcpy(hdr->creator_id, ACPI_CREATOR_ID, 4);
    hdr->creator_revision = 1;
}

/* ===========================================================================
 * Buffer Management
 * ===========================================================================
 */

/**
 * Allocate space in output buffer
 */
static void *acpi_alloc(acpi_builder_t *builder, size_t size)
{
    void *ptr;
    
    /* Align to 16 bytes */
    builder->offset = (builder->offset + 15) & ~15;
    
    if (builder->offset + size > builder->buffer_size) {
        pr_err("acpi: Buffer overflow (need %zu, have %zu)\n",
               builder->offset + size, builder->buffer_size);
        return NULL;
    }
    
    ptr = builder->buffer + builder->offset;
    builder->offset += size;
    
    memset(ptr, 0, size);
    
    return ptr;
}

/**
 * Get current buffer address
 */
static uint64_t acpi_current_addr(acpi_builder_t *builder)
{
    return builder->table_addr + builder->offset;
}

/* ===========================================================================
 * FACS - Firmware ACPI Control Structure
 * ===========================================================================
 */

typedef struct acpi_facs {
    uint32_t    signature;
    uint32_t    length;
    uint32_t    hardware_signature;
    uint32_t    firmware_waking_vector;
    uint32_t    global_lock;
    uint32_t    flags;
    uint64_t    x_firmware_waking_vector;
    uint8_t     version;
    uint8_t     reserved[3];
    uint32_t    ospm_flags;
    uint8_t     reserved2[24];
} __attribute__((packed)) acpi_facs_t;

static uint64_t acpi_build_facs(acpi_builder_t *builder)
{
    acpi_facs_t *facs;
    uint64_t addr = acpi_current_addr(builder);
    
    facs = acpi_alloc(builder, sizeof(*facs));
    if (!facs) return 0;
    
    facs->signature = ACPI_SIG_FACS;
    facs->length = sizeof(*facs);
    facs->version = 2;
    
    return addr;
}

/* ===========================================================================
 * DSDT - Differentiated System Description Table
 * ===========================================================================
 */

/* Minimal DSDT with basic device definitions in AML */
static const uint8_t minimal_dsdt_aml[] = {
    /* DefinitionBlock header */
    0x44, 0x53, 0x44, 0x54,  /* "DSDT" */
    0x00, 0x00, 0x00, 0x00,  /* Length (patched) */
    0x02,                    /* Revision */
    0x00,                    /* Checksum (patched) */
    'Q', 'V', 'I', 'R', 'T', ' ',  /* OEM ID */
    'Q', 'U', 'A', 'N', 'T', 'A', 'V', 'T',  /* OEM Table ID */
    0x01, 0x00, 0x00, 0x00,  /* OEM Revision */
    'I', 'N', 'T', 'L',      /* Creator ID */
    0x01, 0x00, 0x00, 0x00,  /* Creator Revision */
    
    /* Scope (\_SB) { ... } - System Bus */
    0x10, 0x40, 0x04,        /* Scope opcode, PkgLength */
    0x5C, 0x5F, 0x53, 0x42,  /* "\_SB" */
    
    /* Device (PCI0) - PCI Root Bridge */
    0x5B, 0x82, 0x30,        /* Device opcode, PkgLength */
    0x50, 0x43, 0x49, 0x30,  /* "PCI0" */
    
    /* Name (_HID, EISAID("PNP0A03")) */
    0x08,                    /* Name opcode */
    0x5F, 0x48, 0x49, 0x44,  /* "_HID" */
    0x0C, 0x41, 0xD0, 0x0A, 0x03,  /* EISAID */
    
    /* Name (_CRS, ResourceTemplate() { ... }) */
    0x08,                    /* Name opcode */
    0x5F, 0x43, 0x52, 0x53,  /* "_CRS" */
    0x11, 0x11, 0x0A, 0x0E,  /* Buffer, length */
    /* IO resource: 0xCF8-0xCFF */
    0x47, 0x01, 0xF8, 0x0C, 0xF8, 0x0C, 0x01, 0x08,
    /* End tag */
    0x79, 0x00,
    
    /* End of PCI0 device (implicit) */
    /* End of \_SB scope (implicit) */
};

static uint64_t acpi_build_dsdt(acpi_builder_t *builder)
{
    acpi_header_t *dsdt;
    uint64_t addr = acpi_current_addr(builder);
    size_t size = sizeof(minimal_dsdt_aml);
    
    dsdt = acpi_alloc(builder, size);
    if (!dsdt) return 0;
    
    memcpy(dsdt, minimal_dsdt_aml, size);
    
    /* Patch length and checksum */
    dsdt->length = size;
    acpi_update_checksum(dsdt);
    
    return addr;
}

/* ===========================================================================
 * FADT - Fixed ACPI Description Table
 * ===========================================================================
 */

typedef struct acpi_fadt {
    acpi_header_t   header;
    uint32_t        facs_addr;
    uint32_t        dsdt_addr;
    uint8_t         reserved1;
    uint8_t         preferred_pm_profile;
    uint16_t        sci_int;
    uint32_t        smi_cmd;
    uint8_t         acpi_enable;
    uint8_t         acpi_disable;
    uint8_t         s4bios_req;
    uint8_t         pstate_cnt;
    uint32_t        pm1a_evt_blk;
    uint32_t        pm1b_evt_blk;
    uint32_t        pm1a_cnt_blk;
    uint32_t        pm1b_cnt_blk;
    uint32_t        pm2_cnt_blk;
    uint32_t        pm_tmr_blk;
    uint32_t        gpe0_blk;
    uint32_t        gpe1_blk;
    uint8_t         pm1_evt_len;
    uint8_t         pm1_cnt_len;
    uint8_t         pm2_cnt_len;
    uint8_t         pm_tmr_len;
    uint8_t         gpe0_blk_len;
    uint8_t         gpe1_blk_len;
    uint8_t         gpe1_base;
    uint8_t         cst_cnt;
    uint16_t        p_lvl2_lat;
    uint16_t        p_lvl3_lat;
    uint16_t        flush_size;
    uint16_t        flush_stride;
    uint8_t         duty_offset;
    uint8_t         duty_width;
    uint8_t         day_alrm;
    uint8_t         mon_alrm;
    uint8_t         century;
    uint16_t        iapc_boot_arch;
    uint8_t         reserved2;
    uint32_t        flags;
    acpi_gas_t      reset_reg;
    uint8_t         reset_value;
    uint16_t        arm_boot_arch;
    uint8_t         minor_version;
    uint64_t        x_facs_addr;
    uint64_t        x_dsdt_addr;
    acpi_gas_t      x_pm1a_evt_blk;
    acpi_gas_t      x_pm1b_evt_blk;
    acpi_gas_t      x_pm1a_cnt_blk;
    acpi_gas_t      x_pm1b_cnt_blk;
    acpi_gas_t      x_pm2_cnt_blk;
    acpi_gas_t      x_pm_tmr_blk;
    acpi_gas_t      x_gpe0_blk;
    acpi_gas_t      x_gpe1_blk;
} __attribute__((packed)) acpi_fadt_t;

static uint64_t acpi_build_fadt(acpi_builder_t *builder, uint64_t facs_addr,
                                uint64_t dsdt_addr)
{
    acpi_fadt_t *fadt;
    uint64_t addr = acpi_current_addr(builder);
    
    fadt = acpi_alloc(builder, sizeof(*fadt));
    if (!fadt) return 0;
    
    acpi_init_header(&fadt->header, ACPI_SIG_FADT, sizeof(*fadt), 5);
    
    /* 32-bit addresses */
    fadt->facs_addr = (uint32_t)facs_addr;
    fadt->dsdt_addr = (uint32_t)dsdt_addr;
    
    /* 64-bit addresses */
    fadt->x_facs_addr = facs_addr;
    fadt->x_dsdt_addr = dsdt_addr;
    
    /* Power management profile: Desktop */
    fadt->preferred_pm_profile = 1;
    
    /* SCI interrupt */
    fadt->sci_int = 9;
    
    /* PM I/O ports (PIIX4/ICH compatible) */
    fadt->pm1a_evt_blk = 0x600;
    fadt->pm1a_cnt_blk = 0x604;
    fadt->pm_tmr_blk = 0x608;
    fadt->gpe0_blk = 0x620;
    
    fadt->pm1_evt_len = 4;
    fadt->pm1_cnt_len = 2;
    fadt->pm_tmr_len = 4;
    fadt->gpe0_blk_len = 8;
    
    /* Extended PM registers */
    fadt->x_pm1a_evt_blk.space_id = ACPI_SPACE_IO;
    fadt->x_pm1a_evt_blk.bit_width = 32;
    fadt->x_pm1a_evt_blk.address = 0x600;
    
    fadt->x_pm1a_cnt_blk.space_id = ACPI_SPACE_IO;
    fadt->x_pm1a_cnt_blk.bit_width = 16;
    fadt->x_pm1a_cnt_blk.address = 0x604;
    
    fadt->x_pm_tmr_blk.space_id = ACPI_SPACE_IO;
    fadt->x_pm_tmr_blk.bit_width = 32;
    fadt->x_pm_tmr_blk.address = 0x608;
    
    fadt->x_gpe0_blk.space_id = ACPI_SPACE_IO;
    fadt->x_gpe0_blk.bit_width = 64;
    fadt->x_gpe0_blk.address = 0x620;
    
    /* Latencies */
    fadt->p_lvl2_lat = 0xFFFF;  /* C2 not supported */
    fadt->p_lvl3_lat = 0xFFFF;  /* C3 not supported */
    
    /* RTC */
    fadt->day_alrm = 0x0D;
    fadt->mon_alrm = 0;
    fadt->century = 0x32;
    
    /* IA-PC boot flags */
    fadt->iapc_boot_arch = (1 << 0) |  /* Legacy devices */
                           (1 << 1);   /* 8042 */
    
    /* FADT flags */
    fadt->flags = FADT_FLAG_WBINVD |
                  FADT_FLAG_PROC_C1 |
                  FADT_FLAG_SLP_BUTTON |
                  FADT_FLAG_FIX_RTC |
                  FADT_FLAG_TMR_VAL_EXT |
                  FADT_FLAG_RESET_REG_SUP;
    
    /* Reset register */
    fadt->reset_reg.space_id = ACPI_SPACE_IO;
    fadt->reset_reg.bit_width = 8;
    fadt->reset_reg.address = 0xCF9;
    fadt->reset_value = 0x06;
    
    acpi_update_checksum(&fadt->header);
    
    return addr;
}

/* ===========================================================================
 * MADT - Multiple APIC Description Table
 * ===========================================================================
 */

typedef struct acpi_madt {
    acpi_header_t   header;
    uint32_t        lapic_addr;
    uint32_t        flags;
    /* Variable-length entries follow */
} __attribute__((packed)) acpi_madt_t;

typedef struct madt_lapic {
    uint8_t         type;
    uint8_t         length;
    uint8_t         acpi_id;
    uint8_t         apic_id;
    uint32_t        flags;
} __attribute__((packed)) madt_lapic_t;

typedef struct madt_x2apic {
    uint8_t         type;
    uint8_t         length;
    uint16_t        reserved;
    uint32_t        x2apic_id;
    uint32_t        flags;
    uint32_t        acpi_uid;
} __attribute__((packed)) madt_x2apic_t;

typedef struct madt_ioapic {
    uint8_t         type;
    uint8_t         length;
    uint8_t         id;
    uint8_t         reserved;
    uint32_t        address;
    uint32_t        gsi_base;
} __attribute__((packed)) madt_ioapic_t;

typedef struct madt_int_override {
    uint8_t         type;
    uint8_t         length;
    uint8_t         bus;
    uint8_t         source;
    uint32_t        gsi;
    uint16_t        flags;
} __attribute__((packed)) madt_int_override_t;

typedef struct madt_lapic_nmi {
    uint8_t         type;
    uint8_t         length;
    uint8_t         acpi_id;
    uint16_t        flags;
    uint8_t         lint;
} __attribute__((packed)) madt_lapic_nmi_t;

static uint64_t acpi_build_madt(acpi_builder_t *builder)
{
    acpi_madt_t *madt;
    uint8_t *ptr;
    uint64_t addr = acpi_current_addr(builder);
    size_t size;
    int i;
    
    /* Calculate size */
    size = sizeof(acpi_madt_t);
    
    if (builder->use_x2apic) {
        size += builder->num_cpus * sizeof(madt_x2apic_t);
    } else {
        size += builder->num_cpus * sizeof(madt_lapic_t);
    }
    
    size += sizeof(madt_ioapic_t);
    size += 2 * sizeof(madt_int_override_t);  /* IRQ 0 and 9 */
    size += sizeof(madt_lapic_nmi_t);
    
    madt = acpi_alloc(builder, size);
    if (!madt) return 0;
    
    acpi_init_header(&madt->header, ACPI_SIG_MADT, size, 4);
    
    madt->lapic_addr = ACPI_DEFAULT_LAPIC_ADDR;
    madt->flags = 1;  /* PCAT_COMPAT - dual 8259 present */
    
    ptr = (uint8_t *)(madt + 1);
    
    /* Local APICs / X2APICs */
    for (i = 0; i < builder->num_cpus; i++) {
        if (builder->use_x2apic) {
            madt_x2apic_t *x2apic = (madt_x2apic_t *)ptr;
            x2apic->type = MADT_TYPE_LOCAL_X2APIC;
            x2apic->length = sizeof(*x2apic);
            x2apic->x2apic_id = i;
            x2apic->flags = 1;  /* Enabled */
            x2apic->acpi_uid = i;
            ptr += sizeof(*x2apic);
        } else {
            madt_lapic_t *lapic = (madt_lapic_t *)ptr;
            lapic->type = MADT_TYPE_LOCAL_APIC;
            lapic->length = sizeof(*lapic);
            lapic->acpi_id = i;
            lapic->apic_id = i;
            lapic->flags = 1;  /* Enabled */
            ptr += sizeof(*lapic);
        }
    }
    
    /* I/O APIC */
    {
        madt_ioapic_t *ioapic = (madt_ioapic_t *)ptr;
        ioapic->type = MADT_TYPE_IO_APIC;
        ioapic->length = sizeof(*ioapic);
        ioapic->id = 0;
        ioapic->address = ACPI_DEFAULT_IOAPIC_ADDR;
        ioapic->gsi_base = 0;
        ptr += sizeof(*ioapic);
    }
    
    /* IRQ 0 -> GSI 2 (ISA timer) */
    {
        madt_int_override_t *ovr = (madt_int_override_t *)ptr;
        ovr->type = MADT_TYPE_INT_SRC_OVERRIDE;
        ovr->length = sizeof(*ovr);
        ovr->bus = 0;  /* ISA */
        ovr->source = 0;
        ovr->gsi = 2;
        ovr->flags = 0;  /* Conforms to bus */
        ptr += sizeof(*ovr);
    }
    
    /* IRQ 9 -> GSI 9 (SCI, level triggered) */
    {
        madt_int_override_t *ovr = (madt_int_override_t *)ptr;
        ovr->type = MADT_TYPE_INT_SRC_OVERRIDE;
        ovr->length = sizeof(*ovr);
        ovr->bus = 0;
        ovr->source = 9;
        ovr->gsi = 9;
        ovr->flags = 0x000D;  /* Active low, level triggered */
        ptr += sizeof(*ovr);
    }
    
    /* Local APIC NMI */
    {
        madt_lapic_nmi_t *nmi = (madt_lapic_nmi_t *)ptr;
        nmi->type = MADT_TYPE_LOCAL_APIC_NMI;
        nmi->length = sizeof(*nmi);
        nmi->acpi_id = 0xFF;  /* All processors */
        nmi->flags = 0;
        nmi->lint = 1;  /* LINT1 */
        ptr += sizeof(*nmi);
    }
    
    acpi_update_checksum(&madt->header);
    
    return addr;
}

/* ===========================================================================
 * MCFG - PCI Express Configuration Table
 * ===========================================================================
 */

typedef struct acpi_mcfg {
    acpi_header_t   header;
    uint64_t        reserved;
    /* Configuration space allocations follow */
} __attribute__((packed)) acpi_mcfg_t;

typedef struct mcfg_allocation {
    uint64_t        base_address;
    uint16_t        segment;
    uint8_t         start_bus;
    uint8_t         end_bus;
    uint32_t        reserved;
} __attribute__((packed)) mcfg_allocation_t;

static uint64_t acpi_build_mcfg(acpi_builder_t *builder)
{
    acpi_mcfg_t *mcfg;
    mcfg_allocation_t *alloc;
    uint64_t addr = acpi_current_addr(builder);
    size_t size;
    
    if (!builder->enable_pcie) {
        return 0;
    }
    
    size = sizeof(acpi_mcfg_t) + sizeof(mcfg_allocation_t);
    
    mcfg = acpi_alloc(builder, size);
    if (!mcfg) return 0;
    
    acpi_init_header(&mcfg->header, ACPI_SIG_MCFG, size, 1);
    
    alloc = (mcfg_allocation_t *)(mcfg + 1);
    alloc->base_address = builder->pcie_ecam_base;
    alloc->segment = 0;
    alloc->start_bus = builder->pcie_start_bus;
    alloc->end_bus = builder->pcie_end_bus;
    
    acpi_update_checksum(&mcfg->header);
    
    return addr;
}

/* ===========================================================================
 * HPET - High Precision Event Timer Table
 * ===========================================================================
 */

typedef struct acpi_hpet {
    acpi_header_t   header;
    uint32_t        event_timer_block_id;
    acpi_gas_t      base_address;
    uint8_t         hpet_number;
    uint16_t        min_tick;
    uint8_t         page_protection;
} __attribute__((packed)) acpi_hpet_t;

static uint64_t acpi_build_hpet(acpi_builder_t *builder)
{
    acpi_hpet_t *hpet;
    uint64_t addr = acpi_current_addr(builder);
    
    if (!builder->enable_hpet) {
        return 0;
    }
    
    hpet = acpi_alloc(builder, sizeof(*hpet));
    if (!hpet) return 0;
    
    acpi_init_header(&hpet->header, ACPI_SIG_HPET, sizeof(*hpet), 1);
    
    /* Event timer block ID: Vendor=0x8086, Legacy replacement, 3 comparators */
    hpet->event_timer_block_id = (0x8086 << 16) | (1 << 15) | (2 << 8);
    
    hpet->base_address.space_id = ACPI_SPACE_MEMORY;
    hpet->base_address.bit_width = 64;
    hpet->base_address.address = ACPI_DEFAULT_HPET_ADDR;
    
    hpet->hpet_number = 0;
    hpet->min_tick = 0x0080;  /* Minimum clock ticks */
    hpet->page_protection = 0;
    
    acpi_update_checksum(&hpet->header);
    
    return addr;
}

/* ===========================================================================
 * SRAT - System Resource Affinity Table (NUMA)
 * ===========================================================================
 */

typedef struct acpi_srat {
    acpi_header_t   header;
    uint32_t        reserved1;
    uint64_t        reserved2;
    /* Affinity structures follow */
} __attribute__((packed)) acpi_srat_t;

typedef struct srat_cpu_affinity {
    uint8_t         type;
    uint8_t         length;
    uint8_t         proximity_domain_lo;
    uint8_t         apic_id;
    uint32_t        flags;
    uint8_t         sapic_eid;
    uint8_t         proximity_domain_hi[3];
    uint32_t        clock_domain;
} __attribute__((packed)) srat_cpu_affinity_t;

typedef struct srat_memory_affinity {
    uint8_t         type;
    uint8_t         length;
    uint32_t        proximity_domain;
    uint16_t        reserved1;
    uint64_t        base_address;
    uint64_t        length_bytes;
    uint32_t        reserved2;
    uint32_t        flags;
    uint64_t        reserved3;
} __attribute__((packed)) srat_memory_affinity_t;

static uint64_t acpi_build_srat(acpi_builder_t *builder)
{
    acpi_srat_t *srat;
    uint8_t *ptr;
    uint64_t addr = acpi_current_addr(builder);
    size_t size;
    int i;
    
    if (builder->num_numa_nodes <= 1) {
        return 0;  /* No NUMA */
    }
    
    size = sizeof(acpi_srat_t);
    size += builder->num_cpus * sizeof(srat_cpu_affinity_t);
    size += builder->numa_range_count * sizeof(srat_memory_affinity_t);
    
    srat = acpi_alloc(builder, size);
    if (!srat) return 0;
    
    acpi_init_header(&srat->header, ACPI_SIG_SRAT, size, 3);
    srat->reserved1 = 1;
    
    ptr = (uint8_t *)(srat + 1);
    
    /* CPU affinity entries */
    for (i = 0; i < builder->num_cpus; i++) {
        srat_cpu_affinity_t *cpu = (srat_cpu_affinity_t *)ptr;
        cpu->type = SRAT_TYPE_CPU_AFFINITY;
        cpu->length = sizeof(*cpu);
        cpu->proximity_domain_lo = i % builder->num_numa_nodes;
        cpu->apic_id = i;
        cpu->flags = 1;  /* Enabled */
        ptr += sizeof(*cpu);
    }
    
    /* Memory affinity entries */
    for (i = 0; i < builder->numa_range_count; i++) {
        srat_memory_affinity_t *mem = (srat_memory_affinity_t *)ptr;
        mem->type = SRAT_TYPE_MEMORY_AFFINITY;
        mem->length = sizeof(*mem);
        mem->proximity_domain = builder->numa_ranges[i].node;
        mem->base_address = builder->numa_ranges[i].base;
        mem->length_bytes = builder->numa_ranges[i].size;
        mem->flags = 1;  /* Enabled */
        ptr += sizeof(*mem);
    }
    
    acpi_update_checksum(&srat->header);
    
    return addr;
}

/* ===========================================================================
 * RSDT/XSDT - Root/Extended System Description Tables
 * ===========================================================================
 */

static uint64_t acpi_build_rsdt(acpi_builder_t *builder)
{
    acpi_header_t *rsdt;
    uint32_t *ptrs;
    uint64_t addr = acpi_current_addr(builder);
    size_t size;
    int i;
    
    size = sizeof(acpi_header_t) + builder->table_count * sizeof(uint32_t);
    
    rsdt = acpi_alloc(builder, size);
    if (!rsdt) return 0;
    
    acpi_init_header(rsdt, ACPI_SIG_RSDT, size, 1);
    
    ptrs = (uint32_t *)(rsdt + 1);
    for (i = 0; i < builder->table_count; i++) {
        ptrs[i] = (uint32_t)builder->table_ptrs[i];
    }
    
    acpi_update_checksum(rsdt);
    
    return addr;
}

static uint64_t acpi_build_xsdt(acpi_builder_t *builder)
{
    acpi_header_t *xsdt;
    uint64_t *ptrs;
    uint64_t addr = acpi_current_addr(builder);
    size_t size;
    int i;
    
    size = sizeof(acpi_header_t) + builder->table_count * sizeof(uint64_t);
    
    xsdt = acpi_alloc(builder, size);
    if (!xsdt) return 0;
    
    acpi_init_header(xsdt, ACPI_SIG_XSDT, size, 1);
    
    ptrs = (uint64_t *)(xsdt + 1);
    for (i = 0; i < builder->table_count; i++) {
        ptrs[i] = builder->table_ptrs[i];
    }
    
    acpi_update_checksum(xsdt);
    
    return addr;
}

/* ===========================================================================
 * RSDP - Root System Description Pointer
 * ===========================================================================
 */

static void acpi_build_rsdp(acpi_builder_t *builder, uint64_t rsdt_addr,
                            uint64_t xsdt_addr)
{
    acpi_rsdp_t *rsdp = (acpi_rsdp_t *)builder->buffer;
    
    memset(rsdp, 0, sizeof(*rsdp));
    
    memcpy(rsdp->signature, ACPI_SIG_RSDP, 8);
    memcpy(rsdp->oem_id, ACPI_OEM_ID, 6);
    rsdp->revision = 2;  /* ACPI 2.0+ */
    rsdp->rsdt_addr = (uint32_t)rsdt_addr;
    rsdp->length = sizeof(*rsdp);
    rsdp->xsdt_addr = xsdt_addr;
    
    /* Checksum for ACPI 1.0 part */
    rsdp->checksum = acpi_checksum(rsdp, 20);
    
    /* Extended checksum */
    rsdp->ext_checksum = acpi_checksum(rsdp, sizeof(*rsdp));
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Create ACPI builder
 */
acpi_builder_t *acpi_builder_create(void *buffer, size_t buffer_size)
{
    acpi_builder_t *builder;
    
    builder = kzalloc(sizeof(acpi_builder_t), GFP_KERNEL);
    if (!builder) {
        return NULL;
    }
    
    builder->buffer = buffer;
    builder->buffer_size = buffer_size;
    builder->offset = sizeof(acpi_rsdp_t);  /* Reserve space for RSDP */
    
    builder->rsdp_addr = ACPI_DEFAULT_RSDP_ADDR;
    builder->table_addr = ACPI_DEFAULT_TABLE_ADDR;
    
    /* Defaults */
    builder->num_cpus = 1;
    builder->ram_size = 128 * 1024 * 1024;
    builder->num_numa_nodes = 1;
    builder->enable_hpet = true;
    builder->enable_pcie = true;
    builder->pcie_ecam_base = ACPI_DEFAULT_PCIE_ECAM_ADDR;
    builder->pcie_start_bus = 0;
    builder->pcie_end_bus = 255;
    
    return builder;
}

/**
 * Destroy ACPI builder
 */
void acpi_builder_destroy(acpi_builder_t *builder)
{
    kfree(builder);
}

/**
 * Set VM configuration
 */
void acpi_builder_set_config(acpi_builder_t *builder, int num_cpus,
                             uint64_t ram_size, bool use_x2apic)
{
    builder->num_cpus = num_cpus;
    builder->ram_size = ram_size;
    builder->use_x2apic = use_x2apic;
}

/**
 * Add NUMA memory range
 */
int acpi_builder_add_numa_range(acpi_builder_t *builder, uint64_t base,
                                uint64_t size, uint32_t node)
{
    if (builder->numa_range_count >= 16) {
        return -ENOMEM;
    }
    
    builder->numa_ranges[builder->numa_range_count].base = base;
    builder->numa_ranges[builder->numa_range_count].size = size;
    builder->numa_ranges[builder->numa_range_count].node = node;
    builder->numa_range_count++;
    
    if (node >= (uint32_t)builder->num_numa_nodes) {
        builder->num_numa_nodes = node + 1;
    }
    
    return 0;
}

/**
 * Build all ACPI tables
 */
int acpi_builder_build(acpi_builder_t *builder)
{
    uint64_t facs_addr, dsdt_addr, fadt_addr, madt_addr;
    uint64_t mcfg_addr, hpet_addr, srat_addr;
    uint64_t rsdt_addr, xsdt_addr;
    
    pr_info("acpi: Building ACPI tables for %d CPUs, %lu MB RAM\n",
            builder->num_cpus, builder->ram_size / (1024 * 1024));
    
    /* Build tables in order */
    facs_addr = acpi_build_facs(builder);
    dsdt_addr = acpi_build_dsdt(builder);
    fadt_addr = acpi_build_fadt(builder, facs_addr, dsdt_addr);
    madt_addr = acpi_build_madt(builder);
    mcfg_addr = acpi_build_mcfg(builder);
    hpet_addr = acpi_build_hpet(builder);
    srat_addr = acpi_build_srat(builder);
    
    /* Add table pointers */
    builder->table_ptrs[builder->table_count++] = fadt_addr;
    builder->table_ptrs[builder->table_count++] = madt_addr;
    if (mcfg_addr) builder->table_ptrs[builder->table_count++] = mcfg_addr;
    if (hpet_addr) builder->table_ptrs[builder->table_count++] = hpet_addr;
    if (srat_addr) builder->table_ptrs[builder->table_count++] = srat_addr;
    
    /* Build root tables */
    rsdt_addr = acpi_build_rsdt(builder);
    xsdt_addr = acpi_build_xsdt(builder);
    
    /* Build RSDP */
    acpi_build_rsdp(builder, rsdt_addr, xsdt_addr);
    
    pr_info("acpi: Built %d tables, %zu bytes total\n",
            builder->table_count + 4, builder->offset);
    
    return 0;
}

/**
 * Get total size of ACPI tables
 */
size_t acpi_builder_get_size(acpi_builder_t *builder)
{
    return builder->offset;
}
