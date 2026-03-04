/* ===========================================================================
 * QuantaVirt Hypervisor - ACPI Support Header
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ACPI table parsing for hardware discovery.
 * Supports RSDP, RSDT, XSDT, MADT, FADT, MCFG tables.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_ACPI_H
#define QUANTAVIRT_BOOT_ACPI_H

#include <boot/types.h>

/* ===========================================================================
 * ACPI Signatures
 * ===========================================================================
 */

#define ACPI_SIG_RSDP       "RSD PTR " /* Root System Description Pointer */
#define ACPI_SIG_RSDT       "RSDT"     /* Root System Description Table */
#define ACPI_SIG_XSDT       "XSDT"     /* Extended System Description Table */
#define ACPI_SIG_FADT       "FACP"     /* Fixed ACPI Description Table */
#define ACPI_SIG_MADT       "APIC"     /* Multiple APIC Description Table */
#define ACPI_SIG_MCFG       "MCFG"     /* Memory Mapped Configuration */
#define ACPI_SIG_HPET       "HPET"     /* High Precision Event Timer */
#define ACPI_SIG_SRAT       "SRAT"     /* System Resource Affinity Table */
#define ACPI_SIG_DMAR       "DMAR"     /* DMA Remapping Table (Intel VT-d) */
#define ACPI_SIG_IVRS       "IVRS"     /* I/O Virtualization Reporting (AMD) */

/* RSDP search area in BIOS memory */
#define ACPI_RSDP_BIOS_START    0x000E0000
#define ACPI_RSDP_BIOS_END      0x000FFFFF
#define ACPI_RSDP_ALIGN         16

/* ===========================================================================
 * RSDP - Root System Description Pointer
 * ===========================================================================
 */

/* ACPI 1.0 RSDP (20 bytes) */
typedef struct __attribute__((packed)) {
    char        signature[8];       /* "RSD PTR " */
    uint8_t     checksum;           /* Checksum of first 20 bytes */
    char        oem_id[6];          /* OEM identifier */
    uint8_t     revision;           /* 0 for ACPI 1.0, 2 for ACPI 2.0+ */
    uint32_t    rsdt_address;       /* Physical address of RSDT */
} acpi_rsdp_v1_t;

/* ACPI 2.0+ RSDP (36 bytes) */
typedef struct __attribute__((packed)) {
    /* First 20 bytes same as v1 */
    char        signature[8];       /* "RSD PTR " */
    uint8_t     checksum;           /* Checksum of first 20 bytes */
    char        oem_id[6];          /* OEM identifier */
    uint8_t     revision;           /* 0 for ACPI 1.0, 2 for ACPI 2.0+ */
    uint32_t    rsdt_address;       /* Physical address of RSDT */
    
    /* Extended fields (ACPI 2.0+) */
    uint32_t    length;             /* Length of entire RSDP */
    uint64_t    xsdt_address;       /* Physical address of XSDT */
    uint8_t     extended_checksum;  /* Checksum of entire table */
    uint8_t     reserved[3];
} acpi_rsdp_t;

/* ===========================================================================
 * Common ACPI Table Header
 * ===========================================================================
 */

typedef struct __attribute__((packed)) {
    char        signature[4];       /* Table signature */
    uint32_t    length;             /* Length of entire table */
    uint8_t     revision;           /* Table revision */
    uint8_t     checksum;           /* Checksum of entire table */
    char        oem_id[6];          /* OEM identifier */
    char        oem_table_id[8];    /* OEM table identifier */
    uint32_t    oem_revision;       /* OEM revision */
    uint32_t    creator_id;         /* Creator ID */
    uint32_t    creator_revision;   /* Creator revision */
} acpi_header_t;

/* ===========================================================================
 * RSDT/XSDT - Root/Extended System Description Tables
 * ===========================================================================
 */

typedef struct __attribute__((packed)) {
    acpi_header_t header;
    uint32_t    entries[];          /* Array of 32-bit physical addresses */
} acpi_rsdt_t;

typedef struct __attribute__((packed)) {
    acpi_header_t header;
    uint64_t    entries[];          /* Array of 64-bit physical addresses */
} acpi_xsdt_t;

/* ===========================================================================
 * MADT - Multiple APIC Description Table
 * ===========================================================================
 */

typedef struct __attribute__((packed)) {
    acpi_header_t header;
    uint32_t    local_apic_addr;    /* Physical address of local APIC */
    uint32_t    flags;              /* Flags (bit 0 = PC-AT compatible) */
    /* Followed by variable-length interrupt controller structures */
} acpi_madt_t;

/* MADT flags */
#define ACPI_MADT_PCAT_COMPAT   (1 << 0)    /* System has 8259 PICs */

/* MADT entry types */
#define ACPI_MADT_LOCAL_APIC        0   /* Processor Local APIC */
#define ACPI_MADT_IO_APIC           1   /* I/O APIC */
#define ACPI_MADT_INT_SRC_OVERRIDE  2   /* Interrupt Source Override */
#define ACPI_MADT_NMI_SOURCE        3   /* NMI Source */
#define ACPI_MADT_LOCAL_APIC_NMI    4   /* Local APIC NMI */
#define ACPI_MADT_LOCAL_APIC_ADDR   5   /* Local APIC Address Override */
#define ACPI_MADT_IO_SAPIC          6   /* I/O SAPIC */
#define ACPI_MADT_LOCAL_SAPIC       7   /* Local SAPIC */
#define ACPI_MADT_PLATFORM_INT_SRC  8   /* Platform Interrupt Sources */
#define ACPI_MADT_LOCAL_X2APIC      9   /* Processor Local x2APIC */
#define ACPI_MADT_LOCAL_X2APIC_NMI  10  /* Local x2APIC NMI */
#define ACPI_MADT_GIC_CPU           11  /* GIC CPU Interface */
#define ACPI_MADT_GIC_DIST          12  /* GIC Distributor */
#define ACPI_MADT_GIC_MSI           13  /* GIC MSI Frame */
#define ACPI_MADT_GIC_REDIS         14  /* GIC Redistributor */
#define ACPI_MADT_GIC_ITS           15  /* GIC ITS */

/* MADT entry header */
typedef struct __attribute__((packed)) {
    uint8_t     type;
    uint8_t     length;
} acpi_madt_entry_header_t;

/* Type 0: Processor Local APIC */
typedef struct __attribute__((packed)) {
    acpi_madt_entry_header_t header;
    uint8_t     acpi_processor_id;  /* ACPI processor ID */
    uint8_t     apic_id;            /* Local APIC ID */
    uint32_t    flags;              /* Flags (bit 0 = enabled) */
} acpi_madt_local_apic_t;

#define ACPI_MADT_LAPIC_ENABLED     (1 << 0)
#define ACPI_MADT_LAPIC_ONLINE_CAP  (1 << 1)

/* Type 1: I/O APIC */
typedef struct __attribute__((packed)) {
    acpi_madt_entry_header_t header;
    uint8_t     io_apic_id;         /* I/O APIC ID */
    uint8_t     reserved;
    uint32_t    io_apic_addr;       /* I/O APIC physical address */
    uint32_t    gsi_base;           /* Global System Interrupt base */
} acpi_madt_io_apic_t;

/* Type 2: Interrupt Source Override */
typedef struct __attribute__((packed)) {
    acpi_madt_entry_header_t header;
    uint8_t     bus;                /* Always 0 (ISA) */
    uint8_t     source;             /* ISA IRQ */
    uint32_t    gsi;                /* Global System Interrupt */
    uint16_t    flags;              /* MPS INTI flags */
} acpi_madt_int_override_t;

/* Interrupt flags (polarity and trigger) */
#define ACPI_MADT_POLARITY_MASK     0x03
#define ACPI_MADT_POLARITY_CONFORM  0x00
#define ACPI_MADT_POLARITY_HIGH     0x01
#define ACPI_MADT_POLARITY_LOW      0x03

#define ACPI_MADT_TRIGGER_MASK      0x0C
#define ACPI_MADT_TRIGGER_CONFORM   0x00
#define ACPI_MADT_TRIGGER_EDGE      0x04
#define ACPI_MADT_TRIGGER_LEVEL     0x0C

/* Type 4: Local APIC NMI */
typedef struct __attribute__((packed)) {
    acpi_madt_entry_header_t header;
    uint8_t     acpi_processor_id;  /* 0xFF means all processors */
    uint16_t    flags;              /* MPS INTI flags */
    uint8_t     lint;               /* LINT# (0 or 1) */
} acpi_madt_lapic_nmi_t;

/* Type 5: Local APIC Address Override */
typedef struct __attribute__((packed)) {
    acpi_madt_entry_header_t header;
    uint16_t    reserved;
    uint64_t    local_apic_addr;    /* 64-bit physical address */
} acpi_madt_lapic_addr_override_t;

/* Type 9: Processor Local x2APIC */
typedef struct __attribute__((packed)) {
    acpi_madt_entry_header_t header;
    uint16_t    reserved;
    uint32_t    x2apic_id;          /* x2APIC ID */
    uint32_t    flags;              /* Same as local APIC flags */
    uint32_t    acpi_uid;           /* ACPI processor UID */
} acpi_madt_local_x2apic_t;

/* ===========================================================================
 * FADT - Fixed ACPI Description Table
 * ===========================================================================
 */

typedef struct __attribute__((packed)) {
    acpi_header_t header;
    uint32_t    facs_addr;          /* Physical address of FACS */
    uint32_t    dsdt_addr;          /* Physical address of DSDT */
    
    uint8_t     reserved1;          /* Reserved in ACPI 2.0+ */
    uint8_t     preferred_pm_profile; /* Preferred power management profile */
    uint16_t    sci_interrupt;      /* SCI interrupt vector */
    uint32_t    smi_command;        /* SMI command port */
    uint8_t     acpi_enable;        /* Value to write to enable ACPI */
    uint8_t     acpi_disable;       /* Value to write to disable ACPI */
    uint8_t     s4bios_req;         /* Value for S4 BIOS request */
    uint8_t     pstate_control;     /* P-state control value */
    
    uint32_t    pm1a_event_block;   /* PM1a event register block */
    uint32_t    pm1b_event_block;   /* PM1b event register block */
    uint32_t    pm1a_control_block; /* PM1a control register block */
    uint32_t    pm1b_control_block; /* PM1b control register block */
    uint32_t    pm2_control_block;  /* PM2 control register block */
    uint32_t    pm_timer_block;     /* PM timer register block */
    uint32_t    gpe0_block;         /* GPE0 register block */
    uint32_t    gpe1_block;         /* GPE1 register block */
    
    uint8_t     pm1_event_length;
    uint8_t     pm1_control_length;
    uint8_t     pm2_control_length;
    uint8_t     pm_timer_length;
    uint8_t     gpe0_length;
    uint8_t     gpe1_length;
    uint8_t     gpe1_base;
    uint8_t     cstate_control;
    
    uint16_t    worst_c2_latency;
    uint16_t    worst_c3_latency;
    uint16_t    flush_size;
    uint16_t    flush_stride;
    uint8_t     duty_offset;
    uint8_t     duty_width;
    
    uint8_t     day_alarm;
    uint8_t     month_alarm;
    uint8_t     century;
    
    uint16_t    iapc_boot_arch;     /* IA-PC boot architecture flags */
    uint8_t     reserved2;
    uint32_t    flags;              /* Fixed feature flags */
    
    /* Generic Address Structure for reset register (12 bytes) */
    uint8_t     reset_reg[12];
    uint8_t     reset_value;
    
    uint16_t    arm_boot_arch;      /* ARM boot architecture flags */
    uint8_t     fadt_minor_version;
    
    /* 64-bit addresses (ACPI 2.0+) */
    uint64_t    x_facs_addr;
    uint64_t    x_dsdt_addr;
    
    /* Extended PM register blocks (Generic Address Structures) */
    uint8_t     x_pm1a_event_block[12];
    uint8_t     x_pm1b_event_block[12];
    uint8_t     x_pm1a_control_block[12];
    uint8_t     x_pm1b_control_block[12];
    uint8_t     x_pm2_control_block[12];
    uint8_t     x_pm_timer_block[12];
    uint8_t     x_gpe0_block[12];
    uint8_t     x_gpe1_block[12];
} acpi_fadt_t;

/* FADT flags */
#define ACPI_FADT_WBINVD            (1 << 0)
#define ACPI_FADT_WBINVD_FLUSH      (1 << 1)
#define ACPI_FADT_PROC_C1           (1 << 2)
#define ACPI_FADT_P_LVL2_UP         (1 << 3)
#define ACPI_FADT_PWR_BUTTON        (1 << 4)
#define ACPI_FADT_SLP_BUTTON        (1 << 5)
#define ACPI_FADT_FIX_RTC           (1 << 6)
#define ACPI_FADT_RTC_S4            (1 << 7)
#define ACPI_FADT_TMR_VAL_EXT       (1 << 8)
#define ACPI_FADT_DCK_CAP           (1 << 9)
#define ACPI_FADT_RESET_REG_SUP     (1 << 10)
#define ACPI_FADT_SEALED_CASE       (1 << 11)
#define ACPI_FADT_HEADLESS          (1 << 12)
#define ACPI_FADT_CPU_SW_SLP        (1 << 13)
#define ACPI_FADT_PCI_EXP_WAK       (1 << 14)
#define ACPI_FADT_USE_PLATFORM_CLK  (1 << 15)
#define ACPI_FADT_S4_RTC_STS_VALID  (1 << 16)
#define ACPI_FADT_REMOTE_POWER_ON   (1 << 17)
#define ACPI_FADT_FORCE_APIC_CLUSTER    (1 << 18)
#define ACPI_FADT_FORCE_APIC_PHYS       (1 << 19)
#define ACPI_FADT_HW_REDUCED_ACPI       (1 << 20)
#define ACPI_FADT_LOW_POWER_S0_IDLE     (1 << 21)

/* IA-PC boot architecture flags */
#define ACPI_IAPC_LEGACY_DEVICES    (1 << 0)
#define ACPI_IAPC_8042              (1 << 1)
#define ACPI_IAPC_VGA_NOT_PRESENT   (1 << 2)
#define ACPI_IAPC_MSI_NOT_SUPPORTED (1 << 3)
#define ACPI_IAPC_PCIE_ASPM         (1 << 4)
#define ACPI_IAPC_CMOS_RTC_ABSENT   (1 << 5)

/* ===========================================================================
 * MCFG - Memory Mapped Configuration Space
 * ===========================================================================
 */

typedef struct __attribute__((packed)) {
    acpi_header_t header;
    uint64_t    reserved;
    /* Followed by array of configuration space base address allocations */
} acpi_mcfg_t;

typedef struct __attribute__((packed)) {
    uint64_t    base_address;       /* Base address of configuration space */
    uint16_t    pci_segment;        /* PCI segment group number */
    uint8_t     start_bus;          /* Start PCI bus number */
    uint8_t     end_bus;            /* End PCI bus number */
    uint32_t    reserved;
} acpi_mcfg_entry_t;

/* ===========================================================================
 * HPET - High Precision Event Timer
 * ===========================================================================
 */

typedef struct __attribute__((packed)) {
    acpi_header_t header;
    uint32_t    event_timer_block_id;
    uint8_t     base_address[12];   /* Generic Address Structure */
    uint8_t     hpet_number;
    uint16_t    minimum_tick;
    uint8_t     page_protection;
} acpi_hpet_t;

/* ===========================================================================
 * DMAR - DMA Remapping Table (Intel VT-d)
 * ===========================================================================
 */

typedef struct __attribute__((packed)) {
    acpi_header_t header;
    uint8_t     host_address_width; /* Host address width */
    uint8_t     flags;
    uint8_t     reserved[10];
    /* Followed by remapping structures */
} acpi_dmar_t;

/* DMAR flags */
#define ACPI_DMAR_INTR_REMAP        (1 << 0)
#define ACPI_DMAR_X2APIC_OPT_OUT    (1 << 1)

/* DMAR structure types */
#define ACPI_DMAR_TYPE_DRHD     0   /* DMA Remapping Hardware Unit */
#define ACPI_DMAR_TYPE_RMRR     1   /* Reserved Memory Region */
#define ACPI_DMAR_TYPE_ATSR     2   /* Root Port ATS Capability */
#define ACPI_DMAR_TYPE_RHSA     3   /* Remapping Hardware Static Affinity */
#define ACPI_DMAR_TYPE_ANDD     4   /* ACPI Name-space Device Declaration */

/* ===========================================================================
 * Parsed ACPI Information Structure
 * ===========================================================================
 */

/* Maximum values */
#define ACPI_MAX_CPUS           256
#define ACPI_MAX_IOAPICS        8
#define ACPI_MAX_INT_OVERRIDES  32
#define ACPI_MAX_MCFG_ENTRIES   8

/* CPU information from MADT */
typedef struct {
    uint32_t    apic_id;            /* APIC ID (or x2APIC ID) */
    uint32_t    acpi_uid;           /* ACPI processor UID */
    uint8_t     acpi_processor_id;  /* ACPI processor ID */
    bool        enabled;            /* Processor is enabled */
    bool        is_x2apic;          /* x2APIC entry */
} acpi_cpu_info_t;

/* I/O APIC information from MADT */
typedef struct {
    uint32_t    id;                 /* I/O APIC ID */
    uint64_t    address;            /* Physical address */
    uint32_t    gsi_base;           /* Global System Interrupt base */
} acpi_ioapic_info_t;

/* Interrupt source override from MADT */
typedef struct {
    uint8_t     source;             /* ISA IRQ */
    uint32_t    gsi;                /* Global System Interrupt */
    uint16_t    flags;              /* Polarity and trigger mode */
} acpi_int_override_t;

/* PCIe configuration space from MCFG */
typedef struct {
    uint64_t    base_address;
    uint16_t    segment;
    uint8_t     start_bus;
    uint8_t     end_bus;
} acpi_pcie_config_t;

/* Complete parsed ACPI information */
typedef struct {
    /* ACPI version and OEM info */
    uint8_t     revision;           /* ACPI revision */
    char        oem_id[7];          /* OEM ID (null-terminated) */
    
    /* Table addresses */
    uint64_t    rsdp_addr;
    uint64_t    rsdt_addr;
    uint64_t    xsdt_addr;
    uint64_t    fadt_addr;
    uint64_t    madt_addr;
    uint64_t    mcfg_addr;
    uint64_t    hpet_addr;
    uint64_t    dmar_addr;
    
    /* Local APIC */
    uint64_t    local_apic_addr;    /* Physical address of local APIC */
    bool        pcat_compat;        /* Has 8259 PICs */
    
    /* CPUs */
    uint32_t    cpu_count;
    acpi_cpu_info_t cpus[ACPI_MAX_CPUS];
    
    /* I/O APICs */
    uint32_t    ioapic_count;
    acpi_ioapic_info_t ioapics[ACPI_MAX_IOAPICS];
    
    /* Interrupt source overrides */
    uint32_t    int_override_count;
    acpi_int_override_t int_overrides[ACPI_MAX_INT_OVERRIDES];
    
    /* PCIe configuration spaces */
    uint32_t    pcie_config_count;
    acpi_pcie_config_t pcie_configs[ACPI_MAX_MCFG_ENTRIES];
    
    /* FADT info */
    uint32_t    fadt_flags;
    uint16_t    iapc_boot_flags;
    uint16_t    sci_interrupt;
    bool        hw_reduced;         /* Hardware-reduced ACPI */
    
    /* HPET */
    bool        hpet_present;
    uint64_t    hpet_address;
    
    /* DMAR (Intel VT-d) */
    bool        dmar_present;
    bool        interrupt_remap;    /* Interrupt remapping supported */
    uint8_t     host_addr_width;    /* Host address width */
} acpi_info_t;

/* ===========================================================================
 * Function Prototypes
 * ===========================================================================
 */

/**
 * Initialize ACPI subsystem
 * Searches for RSDP and parses all relevant tables
 * 
 * @param rsdp_hint Optional hint for RSDP address (from Multiboot2)
 * @return 0 on success, negative on error
 */
int acpi_init(uint64_t rsdp_hint);

/**
 * Get parsed ACPI information
 * 
 * @return Pointer to ACPI info structure, or NULL if not initialized
 */
const acpi_info_t *acpi_get_info(void);

/**
 * Find an ACPI table by signature
 * 
 * @param signature 4-character table signature
 * @return Physical address of table, or 0 if not found
 */
uint64_t acpi_find_table(const char *signature);

/**
 * Verify ACPI table checksum
 * 
 * @param table Pointer to table
 * @param length Table length
 * @return true if checksum is valid
 */
bool acpi_verify_checksum(const void *table, size_t length);

/**
 * Get CPU information by index
 * 
 * @param index CPU index (0 to cpu_count-1)
 * @return Pointer to CPU info, or NULL if invalid index
 */
const acpi_cpu_info_t *acpi_get_cpu(uint32_t index);

/**
 * Get I/O APIC information by index
 * 
 * @param index I/O APIC index (0 to ioapic_count-1)
 * @return Pointer to I/O APIC info, or NULL if invalid index
 */
const acpi_ioapic_info_t *acpi_get_ioapic(uint32_t index);

/**
 * Get PCIe configuration space by index
 * 
 * @param index PCIe config index (0 to pcie_config_count-1)
 * @return Pointer to PCIe config info, or NULL if invalid index
 */
const acpi_pcie_config_t *acpi_get_pcie_config(uint32_t index);

/**
 * Get GSI (Global System Interrupt) for an ISA IRQ
 * Accounts for interrupt source overrides
 * 
 * @param irq ISA IRQ number (0-15)
 * @param flags Pointer to store flags (polarity/trigger), or NULL
 * @return GSI number
 */
uint32_t acpi_get_gsi_for_irq(uint8_t irq, uint16_t *flags);

/**
 * Print ACPI information summary
 */
void acpi_dump_info(void);

/**
 * Print detailed ACPI table information
 */
void acpi_dump_tables(void);

#endif /* QUANTAVIRT_BOOT_ACPI_H */
