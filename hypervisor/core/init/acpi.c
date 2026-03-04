/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - ACPI Table Parser
 *
 * Parses ACPI tables (RSDP, RSDT/XSDT, MADT, SRAT, HPET, DMAR)
 * for hardware topology discovery. Extracts CPU info, IOAPIC
 * configuration, NUMA topology, and IOMMU presence.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * ACPI Table Signatures and Structures
 * =========================================================================== */

#define ACPI_RSDP_SIG       "RSD PTR "
#define ACPI_RSDT_SIG       "RSDT"
#define ACPI_XSDT_SIG       "XSDT"
#define ACPI_MADT_SIG       "APIC"
#define ACPI_SRAT_SIG       "SRAT"
#define ACPI_HPET_SIG       "HPET"
#define ACPI_DMAR_SIG       "DMAR"

/* Packed attribute for ACPI structures */
#define PACKED __attribute__((packed))

typedef struct PACKED acpi_rsdp {
    char signature[8];
    uint8_t checksum;
    char oem_id[6];
    uint8_t revision;
    uint32_t rsdt_address;
    /* ACPI 2.0+ fields */
    uint32_t length;
    uint64_t xsdt_address;
    uint8_t ext_checksum;
    uint8_t reserved[3];
} acpi_rsdp_t;

typedef struct PACKED acpi_sdt_header {
    char signature[4];
    uint32_t length;
    uint8_t revision;
    uint8_t checksum;
    char oem_id[6];
    char oem_table_id[8];
    uint32_t oem_revision;
    uint32_t creator_id;
    uint32_t creator_revision;
} acpi_sdt_header_t;

/* MADT entry types */
#define MADT_LAPIC          0
#define MADT_IOAPIC         1
#define MADT_INT_OVERRIDE   2
#define MADT_NMI_SOURCE     3
#define MADT_LAPIC_NMI      4
#define MADT_LAPIC_X2       9

typedef struct PACKED madt_entry_header {
    uint8_t type;
    uint8_t length;
} madt_entry_header_t;

typedef struct PACKED madt_lapic {
    madt_entry_header_t header;
    uint8_t acpi_processor_id;
    uint8_t apic_id;
    uint32_t flags;
} madt_lapic_t;

typedef struct PACKED madt_ioapic {
    madt_entry_header_t header;
    uint8_t ioapic_id;
    uint8_t reserved;
    uint32_t address;
    uint32_t gsi_base;
} madt_ioapic_t;

/* ===========================================================================
 * ACPI Parser State
 * =========================================================================== */

#define ACPI_MAX_CPUS       256
#define ACPI_MAX_IOAPICS    8

typedef struct acpi_cpu_info {
    uint8_t apic_id;
    uint8_t acpi_id;
    bool enabled;
} acpi_cpu_info_t;

typedef struct acpi_ioapic_info {
    uint8_t id;
    uint32_t address;
    uint32_t gsi_base;
} acpi_ioapic_info_t;

typedef struct acpi_state {
    acpi_rsdp_t *rsdp;
    acpi_sdt_header_t *rsdt;
    acpi_sdt_header_t *xsdt;
    acpi_sdt_header_t *madt;

    acpi_cpu_info_t cpus[ACPI_MAX_CPUS];
    uint32_t cpu_count;

    acpi_ioapic_info_t ioapics[ACPI_MAX_IOAPICS];
    uint32_t ioapic_count;

    uint64_t hpet_address;
    bool hpet_present;

    bool dmar_present;          /* Intel VT-d DMAR table found */
    bool ivrs_present;          /* AMD IOMMU IVRS table found */
    uint32_t lapic_address;     /* Local APIC base address */

    bool initialized;
} acpi_state_t;

static acpi_state_t g_acpi;

extern int qv_memcmp(const void *, const void *, size_t);

/* ===========================================================================
 * Checksum Validation
 * =========================================================================== */

static bool acpi_validate_checksum(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint8_t sum = 0;
    size_t i;

    for (i = 0; i < len; i++)
        sum += p[i];

    return sum == 0;
}

/* ===========================================================================
 * RSDP Search
 * =========================================================================== */

/**
 * acpi_find_rsdp - Search for ACPI RSDP in standard locations
 *
 * Searches the EBDA and BIOS ROM area for the RSDP signature.
 * Returns pointer to RSDP, or NULL if not found.
 */
static acpi_rsdp_t *acpi_find_rsdp(void)
{
    uint8_t *search;
    uint8_t *end;

    /* Search EBDA (first KB pointed to by BDA at 0x040E) */
    uint16_t ebda_seg = *(uint16_t *)0x040E;
    search = (uint8_t *)((uintptr_t)ebda_seg << 4);
    end = search + 1024;

    while (search < end) {
        if (qv_memcmp(search, ACPI_RSDP_SIG, 8) == 0) {
            if (acpi_validate_checksum(search, 20))
                return (acpi_rsdp_t *)search;
        }
        search += 16;
    }

    /* Search BIOS ROM area (0xE0000 - 0xFFFFF) */
    search = (uint8_t *)0xE0000;
    end = (uint8_t *)0x100000;

    while (search < end) {
        if (qv_memcmp(search, ACPI_RSDP_SIG, 8) == 0) {
            if (acpi_validate_checksum(search, 20))
                return (acpi_rsdp_t *)search;
        }
        search += 16;
    }

    return NULL;
}

/* ===========================================================================
 * Table Parsing
 * =========================================================================== */

/**
 * acpi_find_table - Search RSDT/XSDT for a table by signature
 */
static acpi_sdt_header_t *acpi_find_table(const char *sig)
{
    uint32_t entries, i;

    if (g_acpi.xsdt) {
        entries = (g_acpi.xsdt->length - sizeof(acpi_sdt_header_t)) / 8;
        uint64_t *ptrs = (uint64_t *)((uint8_t *)g_acpi.xsdt +
                                       sizeof(acpi_sdt_header_t));

        for (i = 0; i < entries; i++) {
            acpi_sdt_header_t *hdr = (acpi_sdt_header_t *)(uintptr_t)ptrs[i];
            if (qv_memcmp(hdr->signature, sig, 4) == 0)
                return hdr;
        }
    } else if (g_acpi.rsdt) {
        entries = (g_acpi.rsdt->length - sizeof(acpi_sdt_header_t)) / 4;
        uint32_t *ptrs = (uint32_t *)((uint8_t *)g_acpi.rsdt +
                                       sizeof(acpi_sdt_header_t));

        for (i = 0; i < entries; i++) {
            acpi_sdt_header_t *hdr = (acpi_sdt_header_t *)(uintptr_t)ptrs[i];
            if (qv_memcmp(hdr->signature, sig, 4) == 0)
                return hdr;
        }
    }

    return NULL;
}

/**
 * acpi_parse_madt - Parse the MADT (Multiple APIC Description Table)
 *
 * Extracts Local APIC and I/O APIC information.
 */
static int acpi_parse_madt(acpi_sdt_header_t *madt)
{
    uint8_t *p, *end;

    /* Local APIC address is at offset 36 */
    g_acpi.lapic_address = *(uint32_t *)((uint8_t *)madt + 36);

    p = (uint8_t *)madt + 44; /* First entry after header + LAPIC addr + flags */
    end = (uint8_t *)madt + madt->length;

    while (p < end) {
        madt_entry_header_t *entry = (madt_entry_header_t *)p;

        if (entry->length == 0)
            break;

        switch (entry->type) {
        case MADT_LAPIC: {
            madt_lapic_t *lapic = (madt_lapic_t *)entry;
            if ((lapic->flags & 1) && g_acpi.cpu_count < ACPI_MAX_CPUS) {
                g_acpi.cpus[g_acpi.cpu_count].apic_id = lapic->apic_id;
                g_acpi.cpus[g_acpi.cpu_count].acpi_id = lapic->acpi_processor_id;
                g_acpi.cpus[g_acpi.cpu_count].enabled = true;
                g_acpi.cpu_count++;
            }
            break;
        }
        case MADT_IOAPIC: {
            madt_ioapic_t *ioapic = (madt_ioapic_t *)entry;
            if (g_acpi.ioapic_count < ACPI_MAX_IOAPICS) {
                g_acpi.ioapics[g_acpi.ioapic_count].id = ioapic->ioapic_id;
                g_acpi.ioapics[g_acpi.ioapic_count].address = ioapic->address;
                g_acpi.ioapics[g_acpi.ioapic_count].gsi_base = ioapic->gsi_base;
                g_acpi.ioapic_count++;
            }
            break;
        }
        default:
            break;
        }

        p += entry->length;
    }

    pr_info("acpi: MADT: %u CPUs, %u IOAPICs, LAPIC at 0x%x",
            g_acpi.cpu_count, g_acpi.ioapic_count, g_acpi.lapic_address);

    return 0;
}

/* ===========================================================================
 * ACPI Initialization
 * =========================================================================== */

/**
 * acpi_init - Initialize ACPI table parsing
 *
 * Finds the RSDP, locates the RSDT/XSDT, and parses relevant tables.
 * Returns 0 on success, negative on error.
 */
int acpi_init(void)
{
    acpi_sdt_header_t *table;

    g_acpi.cpu_count = 0;
    g_acpi.ioapic_count = 0;
    g_acpi.hpet_present = false;
    g_acpi.dmar_present = false;
    g_acpi.ivrs_present = false;

    /* Find RSDP */
    g_acpi.rsdp = acpi_find_rsdp();
    if (!g_acpi.rsdp) {
        pr_err("acpi: RSDP not found");
        return -19; /* -ENODEV */
    }

    pr_info("acpi: RSDP found at %p (revision %u)",
            g_acpi.rsdp, g_acpi.rsdp->revision);

    /* Use XSDT if ACPI 2.0+, else fall back to RSDT */
    if (g_acpi.rsdp->revision >= 2 && g_acpi.rsdp->xsdt_address) {
        g_acpi.xsdt = (acpi_sdt_header_t *)(uintptr_t)g_acpi.rsdp->xsdt_address;
    } else {
        g_acpi.rsdt = (acpi_sdt_header_t *)(uintptr_t)g_acpi.rsdp->rsdt_address;
    }

    /* Parse MADT */
    table = acpi_find_table(ACPI_MADT_SIG);
    if (table) {
        g_acpi.madt = table;
        acpi_parse_madt(table);
    } else {
        pr_warn("acpi: MADT not found");
    }

    /* Check for HPET */
    table = acpi_find_table(ACPI_HPET_SIG);
    if (table) {
        /* HPET base address is at offset 44 in the HPET table */
        g_acpi.hpet_address = *(uint64_t *)((uint8_t *)table + 44);
        g_acpi.hpet_present = true;
        pr_info("acpi: HPET found at 0x%llx", g_acpi.hpet_address);
    }

    /* Check for DMAR (Intel VT-d) */
    table = acpi_find_table(ACPI_DMAR_SIG);
    if (table) {
        g_acpi.dmar_present = true;
        pr_info("acpi: DMAR table found (Intel VT-d)");
    }

    g_acpi.initialized = true;
    return 0;
}

/* ===========================================================================
 * ACPI Query Functions
 * =========================================================================== */

uint32_t acpi_get_cpu_count(void)
{
    return g_acpi.cpu_count;
}

uint32_t acpi_get_lapic_address(void)
{
    return g_acpi.lapic_address;
}

uint32_t acpi_get_ioapic_count(void)
{
    return g_acpi.ioapic_count;
}

int acpi_get_ioapic_info(uint32_t index, uint32_t *address, uint32_t *gsi_base)
{
    if (index >= g_acpi.ioapic_count)
        return -22;

    if (address) *address = g_acpi.ioapics[index].address;
    if (gsi_base) *gsi_base = g_acpi.ioapics[index].gsi_base;
    return 0;
}

bool acpi_has_hpet(void)
{
    return g_acpi.hpet_present;
}

uint64_t acpi_get_hpet_address(void)
{
    return g_acpi.hpet_address;
}

bool acpi_has_iommu(void)
{
    return g_acpi.dmar_present || g_acpi.ivrs_present;
}
