/* ===========================================================================
 * QuantaVirt Hypervisor - Guest ACPI Table Builder
 * File: boot/common/guest_acpi.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Builds minimal ACPI tables in guest physical memory so that Linux can
 * discover the LAPIC, I/O APIC, and basic platform configuration.
 *
 * Tables placed at guest physical 0xE0000 (in the E820 reserved region):
 *   0xE0000: RSDP (Root System Description Pointer)
 *   0xE0024: RSDT (Root System Description Table)
 *   0xE0060: MADT (Multiple APIC Description Table)
 *   0xE0100: FADT (Fixed ACPI Description Table) — stub
 *   0xE0200: DSDT (Differentiated System Description Table) — minimal
 *
 * This is enough for Linux to find the APIC and boot.
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/print.h>
#include <boot/string.h>

/* ===========================================================================
 * ACPI Constants
 * ===========================================================================
 */

#define GUEST_ACPI_BASE         0x000E0000

#define RSDP_OFFSET             0x000
#define RSDT_OFFSET             0x024
#define MADT_OFFSET             0x060
#define FADT_OFFSET             0x100
#define DSDT_OFFSET             0x200

/* MADT subtable types */
#define ACPI_MADT_LAPIC         0
#define ACPI_MADT_IOAPIC        1
#define ACPI_MADT_INT_OVERRIDE  2

/* Standard addresses */
#define LAPIC_DEFAULT_ADDR      0xFEE00000
#define IOAPIC_DEFAULT_ADDR     0xFEC00000

/* ===========================================================================
 * ACPI Structures (packed)
 * ===========================================================================
 */

typedef struct {
    char     signature[8];
    uint8_t  checksum;
    char     oemid[6];
    uint8_t  revision;
    uint32_t rsdt_address;
} PACKED acpi_rsdp_t;

typedef struct {
    char     signature[4];
    uint32_t length;
    uint8_t  revision;
    uint8_t  checksum;
    char     oemid[6];
    char     oem_table_id[8];
    uint32_t oem_revision;
    uint32_t creator_id;
    uint32_t creator_revision;
} PACKED acpi_sdt_header_t;

typedef struct {
    uint8_t  type;          /* 0 = Processor Local APIC */
    uint8_t  length;        /* 8 */
    uint8_t  processor_id;
    uint8_t  apic_id;
    uint32_t flags;         /* bit 0 = enabled */
} PACKED acpi_madt_lapic_t;

typedef struct {
    uint8_t  type;          /* 1 = I/O APIC */
    uint8_t  length;        /* 12 */
    uint8_t  ioapic_id;
    uint8_t  reserved;
    uint32_t address;
    uint32_t gsi_base;
} PACKED acpi_madt_ioapic_t;

typedef struct {
    uint8_t  type;          /* 2 = Interrupt Source Override */
    uint8_t  length;        /* 10 */
    uint8_t  bus;           /* 0 = ISA */
    uint8_t  source;        /* IRQ source */
    uint32_t gsi;           /* Global System Interrupt */
    uint16_t flags;
} PACKED acpi_madt_override_t;

/* ===========================================================================
 * Checksum Helper
 * ===========================================================================
 */

static uint8_t acpi_checksum(void *data, int len)
{
    uint8_t sum = 0;
    uint8_t *p = (uint8_t *)data;
    for (int i = 0; i < len; i++)
        sum += p[i];
    return (uint8_t)(0 - sum);
}

/* ===========================================================================
 * API: Build ACPI tables in guest memory
 * ===========================================================================
 */

/**
 * Build minimal ACPI tables in guest physical memory.
 *
 * @param guest_mem     Host pointer to guest memory base
 * @param num_cpus      Number of CPUs (LAPIC entries in MADT)
 * @return              Guest physical address of RSDP
 */
uint64_t guest_acpi_build(uint8_t *guest_mem, int num_cpus)
{
    uint8_t *base = guest_mem + GUEST_ACPI_BASE;
    uint32_t acpi_base = GUEST_ACPI_BASE;

    if (num_cpus < 1) num_cpus = 1;
    if (num_cpus > 8) num_cpus = 8;

    kprintf("[ACPI] Building guest ACPI tables at 0x%x\n", acpi_base);

    /* Clear the ACPI region */
    memset(base, 0, 0x300);

    /* ----- DSDT (minimal empty definition block) ----- */
    {
        acpi_sdt_header_t *dsdt = (acpi_sdt_header_t *)(base + DSDT_OFFSET);
        memcpy(dsdt->signature, "DSDT", 4);
        dsdt->length = sizeof(acpi_sdt_header_t);
        dsdt->revision = 1;
        memcpy(dsdt->oemid, "QVIRT ", 6);
        memcpy(dsdt->oem_table_id, "QVDSDT  ", 8);
        dsdt->oem_revision = 1;
        dsdt->creator_id = 0x54524951;  /* "QIRT" */
        dsdt->creator_revision = 1;
        dsdt->checksum = acpi_checksum(dsdt, dsdt->length);
    }

    /* ----- FADT (stub, points to DSDT) ----- */
    {
        /* FADT is 116 bytes for ACPI 1.0 */
        uint8_t *fadt_raw = base + FADT_OFFSET;
        acpi_sdt_header_t *fadt = (acpi_sdt_header_t *)fadt_raw;
        memcpy(fadt->signature, "FACP", 4);
        fadt->length = 116;  /* ACPI 1.0 FADT size */
        fadt->revision = 1;
        memcpy(fadt->oemid, "QVIRT ", 6);
        memcpy(fadt->oem_table_id, "QVFADT  ", 8);
        fadt->oem_revision = 1;
        fadt->creator_id = 0x54524951;
        fadt->creator_revision = 1;

        /* DSDT address at offset 40 in FADT */
        *(uint32_t *)(fadt_raw + 40) = acpi_base + DSDT_OFFSET;

        /* SCI interrupt = 9 (offset 46) */
        *(uint16_t *)(fadt_raw + 46) = 9;

        /* PM1a_EVT_BLK at offset 56, PM1a_CNT_BLK at offset 64 */
        *(uint32_t *)(fadt_raw + 56) = 0x600;  /* PM1a event */
        *(uint32_t *)(fadt_raw + 64) = 0x604;  /* PM1a control */

        /* PM_TMR_BLK at offset 76 */
        *(uint32_t *)(fadt_raw + 76) = 0x608;

        /* Lengths: PM1_EVT_LEN=4, PM1_CNT_LEN=2, PM_TMR_LEN=4 */
        fadt_raw[88] = 4;  /* PM1_EVT_LEN */
        fadt_raw[89] = 2;  /* PM1_CNT_LEN */
        fadt_raw[91] = 4;  /* PM_TMR_LEN */

        /* FADT flags at offset 112: WBINVD=1, PROC_C1=1 */
        *(uint32_t *)(fadt_raw + 112) = (1 << 0) | (1 << 2);

        fadt->checksum = acpi_checksum(fadt, fadt->length);
    }

    /* ----- MADT ----- */
    {
        uint8_t *madt_raw = base + MADT_OFFSET;
        acpi_sdt_header_t *madt = (acpi_sdt_header_t *)madt_raw;
        uint8_t *ptr = madt_raw + sizeof(acpi_sdt_header_t);

        memcpy(madt->signature, "APIC", 4);
        madt->revision = 1;
        memcpy(madt->oemid, "QVIRT ", 6);
        memcpy(madt->oem_table_id, "QVMADT  ", 8);
        madt->oem_revision = 1;
        madt->creator_id = 0x54524951;
        madt->creator_revision = 1;

        /* Local APIC address (at offset 36 from start = offset 0 after header) */
        *(uint32_t *)ptr = LAPIC_DEFAULT_ADDR;
        ptr += 4;

        /* Flags: PC-AT compatible (dual 8259) */
        *(uint32_t *)ptr = 1;
        ptr += 4;

        /* LAPIC entries */
        for (int i = 0; i < num_cpus; i++) {
            acpi_madt_lapic_t *lapic = (acpi_madt_lapic_t *)ptr;
            lapic->type = ACPI_MADT_LAPIC;
            lapic->length = 8;
            lapic->processor_id = (uint8_t)i;
            lapic->apic_id = (uint8_t)i;
            lapic->flags = 1;   /* Enabled */
            ptr += 8;
        }

        /* I/O APIC entry */
        {
            acpi_madt_ioapic_t *ioapic = (acpi_madt_ioapic_t *)ptr;
            ioapic->type = ACPI_MADT_IOAPIC;
            ioapic->length = 12;
            ioapic->ioapic_id = 0;
            ioapic->address = IOAPIC_DEFAULT_ADDR;
            ioapic->gsi_base = 0;
            ptr += 12;
        }

        /* ISA IRQ override: IRQ 0 -> GSI 2 (standard PC mapping) */
        {
            acpi_madt_override_t *ovr = (acpi_madt_override_t *)ptr;
            ovr->type = ACPI_MADT_INT_OVERRIDE;
            ovr->length = 10;
            ovr->bus = 0;       /* ISA */
            ovr->source = 0;   /* IRQ 0 */
            ovr->gsi = 2;      /* GSI 2 */
            ovr->flags = 0;    /* Conforming */
            ptr += 10;
        }

        madt->length = (uint32_t)(ptr - madt_raw);
        madt->checksum = acpi_checksum(madt, madt->length);
    }

    /* ----- RSDT ----- */
    {
        uint8_t *rsdt_raw = base + RSDT_OFFSET;
        acpi_sdt_header_t *rsdt = (acpi_sdt_header_t *)rsdt_raw;
        uint32_t *entries = (uint32_t *)(rsdt_raw + sizeof(acpi_sdt_header_t));

        memcpy(rsdt->signature, "RSDT", 4);
        rsdt->revision = 1;
        memcpy(rsdt->oemid, "QVIRT ", 6);
        memcpy(rsdt->oem_table_id, "QVRSDT  ", 8);
        rsdt->oem_revision = 1;
        rsdt->creator_id = 0x54524951;
        rsdt->creator_revision = 1;

        /* Table pointers */
        entries[0] = acpi_base + FADT_OFFSET;   /* FADT */
        entries[1] = acpi_base + MADT_OFFSET;   /* MADT */

        rsdt->length = sizeof(acpi_sdt_header_t) + 2 * sizeof(uint32_t);
        rsdt->checksum = acpi_checksum(rsdt, rsdt->length);
    }

    /* ----- RSDP ----- */
    {
        acpi_rsdp_t *rsdp = (acpi_rsdp_t *)(base + RSDP_OFFSET);
        memcpy(rsdp->signature, "RSD PTR ", 8);
        memcpy(rsdp->oemid, "QVIRT ", 6);
        rsdp->revision = 0;    /* ACPI 1.0 */
        rsdp->rsdt_address = acpi_base + RSDT_OFFSET;
        rsdp->checksum = acpi_checksum(rsdp, sizeof(acpi_rsdp_t));
    }

    kprintf("[ACPI] RSDP at 0x%x, RSDT at 0x%x, MADT at 0x%x\n",
            acpi_base + RSDP_OFFSET,
            acpi_base + RSDT_OFFSET,
            acpi_base + MADT_OFFSET);

    return acpi_base + RSDP_OFFSET;
}
