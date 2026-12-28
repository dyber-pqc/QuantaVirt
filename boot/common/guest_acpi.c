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
#define TPM2_OFFSET             0x300

/* MADT subtable types */
#define ACPI_MADT_LAPIC         0
#define ACPI_MADT_IOAPIC        1
#define ACPI_MADT_INT_OVERRIDE  2

/* Standard addresses */
#define LAPIC_DEFAULT_ADDR      0xFEE00000
#define IOAPIC_DEFAULT_ADDR     0xFEC00000

/*
 * vTPM 2.0 CRB interface — must match devices/tpm/vtpm.h (VTPM_MMIO_BASE /
 * VTPM_MMIO_SIZE) and devices/tpm/tpm_crb.c (TPM_CRB_BASE / TPM_CRB_CTRL_REQ).
 * The guest-facing TPM is the CRB interface; the TIS interface in
 * devices/tpm/tpm_tis.c is mutually exclusive with CRB (same MMIO base) and is
 * NOT advertised to the guest.
 */
#define VTPM_CRB_BASE           0xFED40000U
#define VTPM_CRB_SIZE           0x5000U      /* 5 localities x 4KB */
#define VTPM_CRB_CONTROL_AREA   (VTPM_CRB_BASE + 0x40U)  /* CTRL_REQ */
#define TPM2_START_METHOD_CRB   7            /* TCG: CRB start method */
#define TPM2_PLATFORM_CLIENT    0            /* TCG: client platform */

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

/* TCG ACPI "TPM2" table (revision 4, 52-byte CRB form, no event log) */
typedef struct {
    char     signature[4];      /* "TPM2" */
    uint32_t length;            /* 52 */
    uint8_t  revision;          /* 4 */
    uint8_t  checksum;
    char     oemid[6];
    char     oem_table_id[8];
    uint32_t oem_revision;
    uint32_t creator_id;
    uint32_t creator_revision;
    uint16_t platform_class;    /* 0 = client */
    uint16_t reserved;
    uint64_t control_area;      /* phys addr of CRB control area */
    uint32_t start_method;      /* 7 = CRB */
} PACKED acpi_tpm2_t;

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
    memset(base, 0, 0x400);

    /* ----- DSDT with PCI root bridge (hand-crafted AML) ----- */
    {
        /*
         * Minimal DSDT containing a PCI root bridge so Linux scans bus 0.
         *
         * AML structure (133 bytes, all PkgLen values pre-computed):
         *   Scope(\_SB) {                              // PkgLen = 132
         *     Device(PCI0) {                           // PkgLen = 122
         *       Name(_HID, EisaId("PNP0A03"))          // PCI Host Bridge
         *       Name(_UID, 0)
         *       Name(_BBN, 0)                          // Base bus number
         *       Name(_CRS, Buffer(84) {                // PkgLen = 88
         *         WordBusNumber(0, 0, 0xFF, 0, 0x100)
         *         IO(Decode16, 0x0CF8, 0x0CF8, 1, 8)
         *         WordIO(0, 0, 0x0CF7, 0, 0x0CF8)
         *         WordIO(0, 0x1000, 0xFFFF, 0, 0xF000)
         *         DWordMemory(0, 0, 0xA0000000, 0xBFFFFFFF, 0, 0x20000000)
         *       })
         *     }
         *   }
         *
         * PkgLen 2-byte encoding: byte0 = 0x40 | (val & 0xF), byte1 = val >> 4
         *   Scope:  132 = 0x84 → 0x44, 0x08
         *   Device: 122 = 0x7A → 0x4A, 0x07
         *   Buffer:  88 = 0x58 → 0x48, 0x05
         */
        static const uint8_t dsdt_aml[] = {
            /* Scope(\_SB) */
            0x10,                                       /* ScopeOp */
            0x44, 0x08,                                 /* PkgLen: 132 */
            0x5C, 0x2E, 0x5F, 0x53, 0x42, 0x5F,        /* "\_SB_" */

            /* Device(PCI0) */
            0x5B, 0x82,                                 /* DeviceOp */
            0x4A, 0x07,                                 /* PkgLen: 122 */
            0x50, 0x43, 0x49, 0x30,                     /* "PCI0" */

            /* Name(_HID, EisaId("PNP0A03")) */
            0x08,                                       /* NameOp */
            0x5F, 0x48, 0x49, 0x44,                     /* "_HID" */
            0x0C,                                       /* DWordPrefix */
            0x41, 0xD0, 0x0A, 0x03,                     /* EISA ID for PNP0A03 */

            /* Name(_UID, 0) */
            0x08,
            0x5F, 0x55, 0x49, 0x44,                     /* "_UID" */
            0x00,                                       /* ZeroOp */

            /* Name(_BBN, 0) */
            0x08,
            0x5F, 0x42, 0x42, 0x4E,                     /* "_BBN" */
            0x00,                                       /* ZeroOp */

            /* Name(_CRS, ResourceTemplate() { ... }) */
            0x08,                                       /* NameOp */
            0x5F, 0x43, 0x52, 0x53,                     /* "_CRS" */
            0x11,                                       /* BufferOp */
            0x48, 0x05,                                 /* PkgLen: 88 */
            0x0A, 0x54,                                 /* BytePrefix, 84 (resource size) */

            /* WordBusNumber: min=0, max=0xFF, len=0x100 */
            0x88, 0x0D, 0x00,                           /* Word addr space, length=13 */
            0x02,                                       /* bus number range */
            0x0C,                                       /* min fixed, max fixed */
            0x00,                                       /* type-specific flags */
            0x00, 0x00,                                 /* granularity */
            0x00, 0x00,                                 /* min: 0 */
            0xFF, 0x00,                                 /* max: 255 */
            0x00, 0x00,                                 /* translation */
            0x00, 0x01,                                 /* length: 256 */

            /* IO(Decode16, 0x0CF8, 0x0CF8, 1, 8) — PCI config ports */
            0x47, 0x01,                                 /* IO descriptor, Decode16 */
            0xF8, 0x0C,                                 /* min: 0x0CF8 */
            0xF8, 0x0C,                                 /* max: 0x0CF8 */
            0x01,                                       /* alignment */
            0x08,                                       /* length: 8 */

            /* WordIO: min=0x0000, max=0x0CF7, len=0x0CF8 (low I/O) */
            0x88, 0x0D, 0x00,
            0x01,                                       /* I/O */
            0x0C,                                       /* min fixed, max fixed */
            0x03,                                       /* ISA + full decode */
            0x00, 0x00,                                 /* granularity */
            0x00, 0x00,                                 /* min: 0x0000 */
            0xF7, 0x0C,                                 /* max: 0x0CF7 */
            0x00, 0x00,                                 /* translation */
            0xF8, 0x0C,                                 /* length: 0x0CF8 */

            /* WordIO: min=0x1000, max=0xFFFF, len=0xF000 (high I/O) */
            0x88, 0x0D, 0x00,
            0x01, 0x0C, 0x03,
            0x00, 0x00,
            0x00, 0x10,                                 /* min: 0x1000 */
            0xFF, 0xFF,                                 /* max: 0xFFFF */
            0x00, 0x00,
            0x00, 0xF0,                                 /* length: 0xF000 */

            /* DWordMemory: min=0xA0000000, max=0xBFFFFFFF, len=0x20000000 */
            0x87, 0x17, 0x00,                           /* DWord addr space, length=23 */
            0x00,                                       /* memory */
            0x0C,                                       /* min fixed, max fixed */
            0x03,                                       /* read/write */
            0x00, 0x00, 0x00, 0x00,                     /* granularity */
            0x00, 0x00, 0x00, 0xA0,                     /* min: 0xA0000000 */
            0xFF, 0xFF, 0xFF, 0xBF,                     /* max: 0xBFFFFFFF */
            0x00, 0x00, 0x00, 0x00,                     /* translation */
            0x00, 0x00, 0x00, 0x20,                     /* length: 0x20000000 */

            /* End Tag */
            0x79, 0x00,

            /*
             * ----- Second Scope(\_SB): TPM 2.0 CRB device (MSFT0101) -----
             *
             * Scope(\_SB) {                               // PkgLen = 68
             *   Device(TPM0) {                            // PkgLen = 59
             *     Name(_HID, "MSFT0101")                  // Windows/Linux CRB
             *     Name(_UID, One)
             *     Name(_CRS, ResourceTemplate() {
             *       Memory32Fixed(ReadWrite, 0xFED40000, 0x5000)
             *     })
             *     Method(_STA, 0) { Return(0x0F) }        // present+enabled
             *   }
             * }
             * The _CRS window and the TPM2 table's control-area address both
             * target the CRB at VTPM_CRB_BASE (see devices/tpm/vtpm.h).
             */
            0x10,                                       /* ScopeOp */
            0x44, 0x04,                                 /* PkgLen: 68 */
            0x5C, 0x5F, 0x53, 0x42, 0x5F,              /* "\_SB_" */

            0x5B, 0x82,                                 /* DeviceOp */
            0x3B,                                       /* PkgLen: 59 */
            0x54, 0x50, 0x4D, 0x30,                     /* "TPM0" */

            /* Name(_HID, "MSFT0101") */
            0x08,                                       /* NameOp */
            0x5F, 0x48, 0x49, 0x44,                     /* "_HID" */
            0x0D,                                       /* StringPrefix */
            0x4D, 0x53, 0x46, 0x54,                     /* "MSFT" */
            0x30, 0x31, 0x30, 0x31,                     /* "0101" */
            0x00,                                       /* null terminator */

            /* Name(_UID, One) */
            0x08,                                       /* NameOp */
            0x5F, 0x55, 0x49, 0x44,                     /* "_UID" */
            0x01,                                       /* OneOp */

            /* Name(_CRS, ResourceTemplate() { Memory32Fixed(...) }) */
            0x08,                                       /* NameOp */
            0x5F, 0x43, 0x52, 0x53,                     /* "_CRS" */
            0x11,                                       /* BufferOp */
            0x11,                                       /* PkgLen: 17 */
            0x0A, 0x0E,                                 /* BufferSize: 14 */
            0x86, 0x09, 0x00,                           /* Memory32Fixed, len=9 */
            0x01,                                       /* ReadWrite */
            0x00, 0x00, 0xD4, 0xFE,                     /* base: 0xFED40000 */
            0x00, 0x50, 0x00, 0x00,                     /* length: 0x5000 */
            0x79, 0x00,                                 /* End Tag */

            /* Method(_STA, 0, NotSerialized) { Return(0x0F) } */
            0x14,                                       /* MethodOp */
            0x09,                                       /* PkgLen: 9 */
            0x5F, 0x53, 0x54, 0x41,                     /* "_STA" */
            0x00,                                       /* 0 args, not serialized */
            0xA4, 0x0A, 0x0F,                           /* Return(0x0F) */
        };

        /* Build DSDT: SDT header + pre-computed AML (no patching needed) */
        acpi_sdt_header_t *dsdt = (acpi_sdt_header_t *)(base + DSDT_OFFSET);
        memcpy(dsdt->signature, "DSDT", 4);
        dsdt->revision = 1;
        memcpy(dsdt->oemid, "QVIRT ", 6);
        memcpy(dsdt->oem_table_id, "QVDSDT  ", 8);
        dsdt->oem_revision = 1;
        dsdt->creator_id = 0x54524951;  /* "QIRT" */
        dsdt->creator_revision = 1;

        uint8_t *aml = (uint8_t *)dsdt + sizeof(acpi_sdt_header_t);
        memcpy(aml, dsdt_aml, sizeof(dsdt_aml));

        dsdt->length = sizeof(acpi_sdt_header_t) + sizeof(dsdt_aml);
        dsdt->checksum = 0;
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

    /* ----- TPM2 (TCG ACPI table, CRB start method) ----- */
    {
        acpi_tpm2_t *tpm2 = (acpi_tpm2_t *)(base + TPM2_OFFSET);
        memcpy(tpm2->signature, "TPM2", 4);
        tpm2->length = sizeof(acpi_tpm2_t);   /* 52 */
        tpm2->revision = 4;
        memcpy(tpm2->oemid, "QVIRT ", 6);
        memcpy(tpm2->oem_table_id, "QVTPM2  ", 8);
        tpm2->oem_revision = 1;
        tpm2->creator_id = 0x54524951;        /* "QIRT" */
        tpm2->creator_revision = 1;
        tpm2->platform_class = TPM2_PLATFORM_CLIENT;
        tpm2->reserved = 0;
        tpm2->control_area = VTPM_CRB_CONTROL_AREA;
        tpm2->start_method = TPM2_START_METHOD_CRB;
        tpm2->checksum = 0;
        tpm2->checksum = acpi_checksum(tpm2, tpm2->length);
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
        entries[2] = acpi_base + TPM2_OFFSET;   /* TPM2 */

        rsdt->length = sizeof(acpi_sdt_header_t) + 3 * sizeof(uint32_t);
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
    kprintf("[ACPI] TPM2 at 0x%x (CRB control area 0x%x, start method %d)\n",
            acpi_base + TPM2_OFFSET,
            (uint32_t)VTPM_CRB_CONTROL_AREA,
            TPM2_START_METHOD_CRB);

    return acpi_base + RSDP_OFFSET;
}
