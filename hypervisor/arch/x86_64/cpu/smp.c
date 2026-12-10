// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Symmetric Multi-Processing
 * File: hypervisor/arch/x86_64/cpu/smp.c
 *
 * Detects and initializes all logical CPUs (Application Processors) in
 * the system.  The bootstrap processor (BSP) uses ACPI MADT to discover
 * APs, then brings them online via the INIT-SIPI-SIPI protocol.  Each
 * AP executes a 16-bit real-mode trampoline that transitions through
 * protected mode to 64-bit long mode before entering the hypervisor's
 * AP initialization path.
 *
 * Reference: Intel 64 and IA-32 Architectures Software Developer's Manual
 *            Volume 3A, Chapter 8.4: Multiple-Processor (MP) Initialization
 *            ACPI Specification 6.5, Section 5.2.12: MADT
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/compiler.h>
#include <quantavirt/config.h>
#include <asm/x86_64/cpu.h>
#include <asm/x86_64/msr.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define MAX_CPUS                CONFIG_MAX_PCPUS
#define AP_TRAMPOLINE_ADDR      0x8000      /* Physical address for AP code */
#define AP_TRAMPOLINE_MAX_SIZE  PAGE_SIZE   /* Max trampoline code size */

/* APIC register offsets (memory-mapped) */
#define APIC_DEFAULT_BASE       0xFEE00000
#define APIC_REG_ID             0x020
#define APIC_REG_VERSION        0x030
#define APIC_REG_TPR            0x080
#define APIC_REG_EOI            0x0B0
#define APIC_REG_SVR            0x0F0
#define APIC_REG_ICR_LOW        0x300
#define APIC_REG_ICR_HIGH       0x310
#define APIC_REG_LVT_TIMER     0x320
#define APIC_REG_TIMER_INIT     0x380
#define APIC_REG_TIMER_CURRENT  0x390
#define APIC_REG_TIMER_DIVIDE   0x3E0

/* ICR delivery modes */
#define ICR_DELIVERY_FIXED      (0 << 8)
#define ICR_DELIVERY_LOWEST     (1 << 8)
#define ICR_DELIVERY_SMI        (2 << 8)
#define ICR_DELIVERY_NMI        (4 << 8)
#define ICR_DELIVERY_INIT       (5 << 8)
#define ICR_DELIVERY_STARTUP    (6 << 8)

/* ICR destination modes */
#define ICR_DEST_PHYSICAL       (0 << 11)
#define ICR_DEST_LOGICAL        (1 << 11)

/* ICR levels */
#define ICR_LEVEL_DEASSERT      (0 << 14)
#define ICR_LEVEL_ASSERT        (1 << 14)

/* ICR trigger modes */
#define ICR_TRIGGER_EDGE        (0 << 15)
#define ICR_TRIGGER_LEVEL       (1 << 15)

/* ICR shorthand */
#define ICR_DEST_NO_SHORTHAND   (0 << 18)
#define ICR_DEST_SELF           (1 << 18)
#define ICR_DEST_ALL_INC_SELF   (2 << 18)
#define ICR_DEST_ALL_EXC_SELF   (3 << 18)

/* ICR status */
#define ICR_STATUS_PENDING      BIT(12)

/* APIC SVR bits */
#define APIC_SVR_ENABLE         BIT(8)
#define APIC_SVR_VECTOR         0xFF

/* ACPI MADT signature */
#define ACPI_MADT_SIGNATURE     0x43495041  /* "APIC" */

/* MADT entry types */
#define MADT_TYPE_LOCAL_APIC    0
#define MADT_TYPE_IO_APIC       1
#define MADT_TYPE_INT_OVERRIDE  2
#define MADT_TYPE_NMI           3
#define MADT_TYPE_LOCAL_APIC_NMI 4
#define MADT_TYPE_LOCAL_APIC_OVERRIDE 5
#define MADT_TYPE_X2APIC        9

/* Local APIC flags */
#define MADT_LAPIC_ENABLED      BIT(0)
#define MADT_LAPIC_ONLINE_CAP   BIT(1)

/* Delay loop iterations (approximate microsecond calibration) */
#define DELAY_1US_LOOPS         1000
#define DELAY_1MS_LOOPS         (1000 * DELAY_1US_LOOPS)

/* AP boot timeout in milliseconds */
#define AP_BOOT_TIMEOUT_MS      200

/* ===========================================================================
 * CPU Information Structure
 * ===========================================================================
 */

typedef enum {
    SMP_CPU_OFFLINE = 0,
    SMP_CPU_BSP,
    SMP_CPU_AP_BOOTING,
    SMP_CPU_AP_ONLINE,
    SMP_CPU_AP_FAILED,
    SMP_CPU_AP_HALTED
} smp_cpu_state_t;

typedef struct {
    uint32_t            apic_id;
    uint32_t            cpu_id;     /* Logical CPU index */
    smp_cpu_state_t     state;
    bool                is_bsp;
    bool                present;
} smp_cpu_info_t;

/* ===========================================================================
 * ACPI Table Structures (minimal for MADT parsing)
 * ===========================================================================
 */

typedef struct __packed {
    char        signature[4];
    uint32_t    length;
    uint8_t     revision;
    uint8_t     checksum;
    char        oem_id[6];
    char        oem_table_id[8];
    uint32_t    oem_revision;
    uint32_t    creator_id;
    uint32_t    creator_revision;
} acpi_sdt_header_t;

typedef struct __packed {
    acpi_sdt_header_t header;
    uint32_t    local_apic_addr;
    uint32_t    flags;
    /* Followed by variable-length entries */
} acpi_madt_t;

typedef struct __packed {
    uint8_t     type;
    uint8_t     length;
} madt_entry_header_t;

typedef struct __packed {
    madt_entry_header_t header;
    uint8_t     acpi_processor_id;
    uint8_t     apic_id;
    uint32_t    flags;
} madt_local_apic_t;

typedef struct __packed {
    madt_entry_header_t header;
    uint16_t    reserved;
    uint32_t    x2apic_id;
    uint32_t    flags;
    uint32_t    acpi_processor_uid;
} madt_x2apic_t;

/* ===========================================================================
 * Global SMP State
 * ===========================================================================
 */

static smp_cpu_info_t   g_cpu_info[MAX_CPUS];
static uint32_t         g_nr_cpus_present;
static uint32_t         g_nr_cpus_online;
static uint32_t         g_bsp_apic_id;
static volatile uint64_t *g_apic_base;
static bool             g_smp_initialized;

/* AP boot synchronization */
static volatile uint32_t g_ap_boot_cpu_id;
static volatile bool     g_ap_boot_done;

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

static void smp_delay_us(uint32_t us);
static void smp_delay_ms(uint32_t ms);
static uint32_t smp_read_apic(uint32_t reg);
static void smp_write_apic(uint32_t reg, uint32_t val);
static void smp_send_ipi(uint32_t apic_id, uint32_t icr_low);
static void smp_wait_ipi_idle(void);
static int  smp_parse_madt(phys_addr_t madt_addr);
static int  smp_setup_trampoline(void);
static int  smp_boot_ap(uint32_t cpu_id);

/* ===========================================================================
 * APIC Access Helpers
 * ===========================================================================
 */

/**
 * smp_read_apic - Read a local APIC register
 * @reg: Register offset from APIC base
 */
static uint32_t smp_read_apic(uint32_t reg)
{
    volatile uint32_t *addr = (volatile uint32_t *)
        ((uint8_t *)g_apic_base + reg);
    return *addr;
}

/**
 * smp_write_apic - Write a local APIC register
 * @reg: Register offset
 * @val: Value to write
 */
static void smp_write_apic(uint32_t reg, uint32_t val)
{
    volatile uint32_t *addr = (volatile uint32_t *)
        ((uint8_t *)g_apic_base + reg);
    *addr = val;
}

/**
 * smp_wait_ipi_idle - Wait for the ICR delivery status to clear
 *
 * Spins until the local APIC reports that the previous IPI has
 * been accepted by the target.
 */
static void smp_wait_ipi_idle(void)
{
    uint32_t timeout = 100000;

    while ((smp_read_apic(APIC_REG_ICR_LOW) & ICR_STATUS_PENDING) &&
           timeout > 0) {
        cpu_pause();
        timeout--;
    }

    if (timeout == 0)
        pr_warn("smp: IPI delivery timeout\n");
}

/**
 * smp_send_ipi - Send an Inter-Processor Interrupt to a target APIC
 * @apic_id: Target APIC ID
 * @icr_low: ICR low word (delivery mode, vector, etc.)
 */
static void smp_send_ipi(uint32_t apic_id, uint32_t icr_low)
{
    smp_wait_ipi_idle();

    /* Write destination APIC ID to ICR high word */
    smp_write_apic(APIC_REG_ICR_HIGH, apic_id << 24);

    /* Write command to ICR low word (triggers the IPI) */
    smp_write_apic(APIC_REG_ICR_LOW, icr_low);
}

/* ===========================================================================
 * Delay Helpers
 * ===========================================================================
 */

/**
 * smp_delay_us - Busy-wait delay in microseconds (approximate)
 * @us: Microseconds to delay
 */
static void smp_delay_us(uint32_t us)
{
    volatile uint32_t i;
    for (i = 0; i < us * (DELAY_1US_LOOPS / 100); i++) {
        cpu_pause();
    }
}

/**
 * smp_delay_ms - Busy-wait delay in milliseconds (approximate)
 * @ms: Milliseconds to delay
 */
static void smp_delay_ms(uint32_t ms)
{
    uint32_t i;
    for (i = 0; i < ms; i++) {
        smp_delay_us(1000);
    }
}

/* ===========================================================================
 * MADT Parsing
 * ===========================================================================
 */

/**
 * smp_parse_madt - Parse the ACPI MADT to discover CPUs
 * @madt_addr: Physical address of the MADT table
 *
 * Walks through the MADT entries to find all Local APIC and x2APIC
 * entries, populating g_cpu_info with discovered CPUs.
 *
 * @return Number of CPUs discovered, or negative errno on error
 */
static int smp_parse_madt(phys_addr_t madt_addr)
{
    acpi_madt_t *madt = (acpi_madt_t *)madt_addr;
    uint8_t *ptr, *end;
    uint32_t cpu_count = 0;
    uint32_t bsp_id;

    if (!madt) {
        pr_err("smp: NULL MADT address\n");
        return -EINVAL;
    }

    /* Get BSP APIC ID */
    bsp_id = (smp_read_apic(APIC_REG_ID) >> 24) & 0xFF;
    g_bsp_apic_id = bsp_id;

    pr_info("smp: parsing MADT at %p, local APIC at 0x%x\n",
            madt, madt->local_apic_addr);

    /* Walk MADT entries */
    ptr = (uint8_t *)madt + sizeof(acpi_madt_t);
    end = (uint8_t *)madt + madt->header.length;

    while (ptr < end && cpu_count < MAX_CPUS) {
        madt_entry_header_t *entry = (madt_entry_header_t *)ptr;

        if (entry->length < 2) {
            pr_warn("smp: invalid MADT entry length %u\n",
                    entry->length);
            break;
        }

        switch (entry->type) {
        case MADT_TYPE_LOCAL_APIC: {
            madt_local_apic_t *lapic = (madt_local_apic_t *)entry;

            if (!(lapic->flags & (MADT_LAPIC_ENABLED |
                                  MADT_LAPIC_ONLINE_CAP))) {
                pr_debug("smp: APIC %u disabled, skipping\n",
                         lapic->apic_id);
                break;
            }

            g_cpu_info[cpu_count].apic_id  = lapic->apic_id;
            g_cpu_info[cpu_count].cpu_id   = cpu_count;
            g_cpu_info[cpu_count].present  = true;
            g_cpu_info[cpu_count].is_bsp   =
                (lapic->apic_id == bsp_id);

            if (lapic->apic_id == bsp_id) {
                g_cpu_info[cpu_count].state = SMP_CPU_BSP;
            } else {
                g_cpu_info[cpu_count].state = SMP_CPU_OFFLINE;
            }

            pr_debug("smp: found CPU %u: APIC ID %u%s\n",
                     cpu_count, lapic->apic_id,
                     lapic->apic_id == bsp_id ? " (BSP)" : "");
            cpu_count++;
            break;
        }

        case MADT_TYPE_X2APIC: {
            madt_x2apic_t *x2 = (madt_x2apic_t *)entry;

            if (!(x2->flags & (MADT_LAPIC_ENABLED |
                                MADT_LAPIC_ONLINE_CAP)))
                break;

            g_cpu_info[cpu_count].apic_id  = x2->x2apic_id;
            g_cpu_info[cpu_count].cpu_id   = cpu_count;
            g_cpu_info[cpu_count].present  = true;
            g_cpu_info[cpu_count].is_bsp   =
                (x2->x2apic_id == bsp_id);

            if (x2->x2apic_id == bsp_id) {
                g_cpu_info[cpu_count].state = SMP_CPU_BSP;
            } else {
                g_cpu_info[cpu_count].state = SMP_CPU_OFFLINE;
            }

            pr_debug("smp: found x2APIC CPU %u: APIC ID %u%s\n",
                     cpu_count, x2->x2apic_id,
                     x2->x2apic_id == bsp_id ? " (BSP)" : "");
            cpu_count++;
            break;
        }

        default:
            break;
        }

        ptr += entry->length;
    }

    g_nr_cpus_present = cpu_count;

    pr_info("smp: discovered %u CPUs (BSP APIC ID: %u)\n",
            cpu_count, bsp_id);

    return (int)cpu_count;
}

/* ===========================================================================
 * AP Trampoline
 * ===========================================================================
 */

/*
 * The AP trampoline is a small piece of code placed at a fixed physical
 * address below 1MB (typically 0x8000).  When an AP receives a STARTUP
 * IPI, it begins executing in 16-bit real mode at the address specified
 * in the SIPI vector.  The trampoline must:
 *   1. Set up a minimal GDT
 *   2. Enable protected mode (PE in CR0)
 *   3. Load a temporary 32-bit code segment
 *   4. Enable PAE and PGE in CR4
 *   5. Load the page table root (CR3)
 *   6. Enable long mode (EFER.LME)
 *   7. Enable paging (CR0.PG)
 *   8. Far jump to 64-bit code
 *   9. Set up a stack and call the C entry point
 */

/* Trampoline symbols from trampoline.asm */
extern uint8_t ap_trampoline_start[];
extern uint8_t ap_trampoline_end[];
extern uint32_t ap_page_table;
extern uint64_t ap_stack_ptr;

/**
 * smp_setup_trampoline - Copy the AP trampoline code to low memory
 *
 * Copies the trampoline binary from its link address to AP_TRAMPOLINE_ADDR
 * (0x8000) and patches in the BSP's CR3 so APs share the same page tables.
 *
 * @return 0 on success, negative errno on failure
 */
static int smp_setup_trampoline(void)
{
    uint8_t *dest = (uint8_t *)(uintptr_t)AP_TRAMPOLINE_ADDR;
    size_t tramp_size = (size_t)(ap_trampoline_end - ap_trampoline_start);

    if (tramp_size > AP_TRAMPOLINE_MAX_SIZE) {
        pr_err("smp: trampoline too large (%zu bytes, max %zu)\n",
               tramp_size, (size_t)AP_TRAMPOLINE_MAX_SIZE);
        return -ENOSPC;
    }

    /* Copy trampoline binary to low memory */
    memcpy(dest, ap_trampoline_start, tramp_size);

    /* Patch ap_page_table with BSP's CR3 (PML4 physical address).
     * The variable is at a known offset within the trampoline. */
    size_t pt_offset = (size_t)((uint8_t *)&ap_page_table -
                                 ap_trampoline_start);
    *(uint32_t *)(dest + pt_offset) = (uint32_t)read_cr3();

    g_ap_boot_done   = false;
    g_ap_boot_cpu_id = 0;

    pr_info("smp: trampoline copied to 0x%x (%zu bytes, CR3=0x%x)\n",
            AP_TRAMPOLINE_ADDR, tramp_size, (uint32_t)read_cr3());

    return 0;
}

/* ===========================================================================
 * AP Boot Sequence
 * ===========================================================================
 */

/**
 * smp_boot_ap - Boot a single Application Processor
 * @cpu_id: Logical CPU ID of the AP to boot
 *
 * Uses the INIT-SIPI-SIPI protocol to bring an AP from the HALT
 * state into the hypervisor's initialization code.
 *
 * Protocol:
 *   1. Send INIT IPI (resets the AP)
 *   2. Wait 10ms
 *   3. Send STARTUP IPI with trampoline address
 *   4. Wait 200us
 *   5. Send second STARTUP IPI (in case first was missed)
 *   6. Wait for AP to signal it's online
 *
 * @return 0 on success, negative errno on failure
 */
static int smp_boot_ap(uint32_t cpu_id)
{
    uint32_t apic_id;
    uint32_t sipi_vector;
    uint32_t timeout;

    if (cpu_id >= g_nr_cpus_present)
        return -EINVAL;

    if (g_cpu_info[cpu_id].is_bsp)
        return 0;  /* Don't boot the BSP */

    apic_id = g_cpu_info[cpu_id].apic_id;

    /* SIPI vector: physical page number of trampoline (0x8000 -> 0x08) */
    sipi_vector = AP_TRAMPOLINE_ADDR >> 12;

    /* Allocate a 16KB stack for this AP (4 contiguous pages) */
    {
        uint8_t *dest = (uint8_t *)(uintptr_t)AP_TRAMPOLINE_ADDR;
        size_t sp_offset = (size_t)((uint8_t *)&ap_stack_ptr -
                                     ap_trampoline_start);
        /* Use a fixed stack region for each AP: 0x80000 + cpu_id * 0x4000 */
        uint64_t ap_stack_top = 0x80000 + (uint64_t)cpu_id * 0x4000;
        *(uint64_t *)(dest + sp_offset) = ap_stack_top;
    }

    pr_info("smp: booting AP %u (APIC ID %u)...\n", cpu_id, apic_id);

    g_cpu_info[cpu_id].state = SMP_CPU_AP_BOOTING;
    g_ap_boot_cpu_id = cpu_id;
    g_ap_boot_done   = false;

    /* Ensure writes are visible before sending IPIs */
    smp_mb();

    /* Step 1: Send INIT IPI */
    smp_send_ipi(apic_id,
                 ICR_DELIVERY_INIT |
                 ICR_LEVEL_ASSERT |
                 ICR_TRIGGER_LEVEL |
                 ICR_DEST_NO_SHORTHAND);

    smp_delay_us(10);

    /* Deassert INIT */
    smp_send_ipi(apic_id,
                 ICR_DELIVERY_INIT |
                 ICR_LEVEL_DEASSERT |
                 ICR_TRIGGER_LEVEL |
                 ICR_DEST_NO_SHORTHAND);

    /* Step 2: Wait 10ms after INIT */
    smp_delay_ms(10);

    /* Step 3: Send first STARTUP IPI */
    smp_send_ipi(apic_id,
                 ICR_DELIVERY_STARTUP |
                 ICR_DEST_NO_SHORTHAND |
                 (sipi_vector & 0xFF));

    /* Step 4: Wait 200us */
    smp_delay_us(200);

    /* Check if AP responded */
    smp_mb();
    if (g_ap_boot_done)
        goto boot_success;

    /* Step 5: Send second STARTUP IPI */
    smp_send_ipi(apic_id,
                 ICR_DELIVERY_STARTUP |
                 ICR_DEST_NO_SHORTHAND |
                 (sipi_vector & 0xFF));

    /* Step 6: Wait for AP with timeout */
    timeout = AP_BOOT_TIMEOUT_MS;
    while (!g_ap_boot_done && timeout > 0) {
        smp_delay_ms(1);
        smp_mb();
        timeout--;
    }

    if (!g_ap_boot_done) {
        pr_err("smp: AP %u (APIC ID %u) failed to boot (timeout)\n",
               cpu_id, apic_id);
        g_cpu_info[cpu_id].state = SMP_CPU_AP_FAILED;
        return -ETIMEDOUT;
    }

boot_success:
    g_cpu_info[cpu_id].state = SMP_CPU_AP_ONLINE;
    g_nr_cpus_online++;

    pr_info("smp: AP %u (APIC ID %u) is online\n", cpu_id, apic_id);
    return 0;
}

/**
 * smp_ap_entry - C entry point for Application Processors
 *
 * Called by the AP trampoline code after the AP has reached 64-bit
 * long mode.  Performs per-AP initialization.
 */
void smp_ap_entry(void)
{
    uint32_t cpu_id = g_ap_boot_cpu_id;
    extern void hv_harden_cpu(void);    /* boot/common/hv_harden.c */
    extern void mitigations_init_cpu(void); /* security/side_channel */

    /* Same CR0.WP / CR4.SMEP/SMAP as the BSP (the trampoline already set
     * EFER.NXE, which the shared page tables need) */
    hv_harden_cpu();

    /* Same IA32_SPEC_CTRL (IBRS/STIBP) and TSX_CTRL as the BSP: both are
     * per logical CPU. The BSP chose the policy before starting APs. */
    mitigations_init_cpu();

    /* Signal that we're alive */
    smp_mb();
    g_ap_boot_done = true;
    smp_mb();

    pr_info("smp: AP %u executing C entry point\n", cpu_id);

    /*
     * Per-AP initialization sequence:
     *   1. Set up per-CPU GS base (percpu_setup_gs)
     *   2. Enable CPU features (features_enable)
     *   3. Initialize VMX/SVM on this CPU
     *   4. Enter idle loop waiting for vCPU assignments
     */

    /* The AP enters the scheduler idle loop here */
    for (;;) {
        cpu_halt();
    }
}

/* ===========================================================================
 * Public API - IPI Helpers
 * ===========================================================================
 */

/**
 * smp_send_ipi_fixed - Send a fixed-vector IPI to a specific CPU
 * @cpu_id: Target logical CPU ID
 * @vector: Interrupt vector to deliver
 *
 * @return 0 on success, negative errno on failure
 */
int smp_send_ipi_fixed(uint32_t cpu_id, uint8_t vector)
{
    if (cpu_id >= g_nr_cpus_present || !g_cpu_info[cpu_id].present)
        return -EINVAL;

    smp_send_ipi(g_cpu_info[cpu_id].apic_id,
                 ICR_DELIVERY_FIXED |
                 ICR_DEST_NO_SHORTHAND |
                 ICR_LEVEL_ASSERT |
                 vector);
    return 0;
}

/**
 * smp_send_ipi_nmi - Send an NMI IPI to a specific CPU
 * @cpu_id: Target logical CPU ID
 *
 * @return 0 on success, negative errno on failure
 */
int smp_send_ipi_nmi(uint32_t cpu_id)
{
    if (cpu_id >= g_nr_cpus_present || !g_cpu_info[cpu_id].present)
        return -EINVAL;

    smp_send_ipi(g_cpu_info[cpu_id].apic_id,
                 ICR_DELIVERY_NMI |
                 ICR_DEST_NO_SHORTHAND |
                 ICR_LEVEL_ASSERT);
    return 0;
}

/**
 * smp_send_ipi_all - Send a fixed-vector IPI to all CPUs except self
 * @vector: Interrupt vector to deliver
 */
void smp_send_ipi_all(uint8_t vector)
{
    smp_wait_ipi_idle();
    smp_write_apic(APIC_REG_ICR_LOW,
                   ICR_DELIVERY_FIXED |
                   ICR_DEST_ALL_EXC_SELF |
                   ICR_LEVEL_ASSERT |
                   vector);
}

/**
 * smp_send_ipi_self - Send a fixed-vector IPI to self
 * @vector: Interrupt vector to deliver
 */
void smp_send_ipi_self(uint8_t vector)
{
    smp_wait_ipi_idle();
    smp_write_apic(APIC_REG_ICR_LOW,
                   ICR_DELIVERY_FIXED |
                   ICR_DEST_SELF |
                   ICR_LEVEL_ASSERT |
                   vector);
}

/* ===========================================================================
 * Public API - CPU Online / Offline
 * ===========================================================================
 */

/**
 * smp_cpu_online - Mark a CPU as online
 * @cpu_id: Logical CPU ID
 *
 * @return 0 on success, negative errno on failure
 */
int smp_cpu_online(uint32_t cpu_id)
{
    if (cpu_id >= g_nr_cpus_present)
        return -EINVAL;

    if (g_cpu_info[cpu_id].state == SMP_CPU_AP_ONLINE ||
        g_cpu_info[cpu_id].state == SMP_CPU_BSP)
        return 0;  /* Already online */

    g_cpu_info[cpu_id].state = SMP_CPU_AP_ONLINE;
    g_nr_cpus_online++;

    pr_info("smp: CPU %u (APIC %u) marked online\n",
            cpu_id, g_cpu_info[cpu_id].apic_id);

    return 0;
}

/**
 * smp_cpu_offline - Mark a CPU as offline (halted)
 * @cpu_id: Logical CPU ID
 *
 * @return 0 on success, negative errno on failure
 */
int smp_cpu_offline(uint32_t cpu_id)
{
    if (cpu_id >= g_nr_cpus_present)
        return -EINVAL;

    if (g_cpu_info[cpu_id].is_bsp) {
        pr_err("smp: cannot take BSP offline\n");
        return -EPERM;
    }

    if (g_cpu_info[cpu_id].state != SMP_CPU_AP_ONLINE)
        return -EINVAL;

    g_cpu_info[cpu_id].state = SMP_CPU_AP_HALTED;
    if (g_nr_cpus_online > 0)
        g_nr_cpus_online--;

    pr_info("smp: CPU %u (APIC %u) marked offline\n",
            cpu_id, g_cpu_info[cpu_id].apic_id);

    return 0;
}

/* ===========================================================================
 * Public API - Initialization
 * ===========================================================================
 */

/**
 * smp_init - Detect and boot all Application Processors
 * @madt_addr: Physical address of the ACPI MADT table
 *
 * Main entry point for SMP initialization.  Parses the MADT to
 * discover CPUs, sets up the AP trampoline, and boots all APs.
 *
 * @return 0 on success, negative errno on failure
 */
int smp_init(phys_addr_t madt_addr)
{
    int ret;
    uint32_t i;

    if (g_smp_initialized) {
        pr_warn("smp: already initialized\n");
        return 0;
    }

    pr_info("smp: initializing multi-processor support...\n");

    memset(g_cpu_info, 0, sizeof(g_cpu_info));
    g_nr_cpus_present = 0;
    g_nr_cpus_online  = 1;  /* BSP is already online */

    /* Map APIC base address */
    uint64_t apic_msr = rdmsr(MSR_IA32_APIC_BASE);
    phys_addr_t apic_phys = apic_msr & 0xFFFFF000;

    /*
     * In a real hypervisor, we would map the APIC MMIO region.
     * For now, assume identity mapping.
     */
    g_apic_base = (volatile uint64_t *)(uintptr_t)apic_phys;

    /* Enable local APIC via SVR */
    uint32_t svr = smp_read_apic(APIC_REG_SVR);
    svr |= APIC_SVR_ENABLE;
    svr = (svr & ~APIC_SVR_VECTOR) | 0xFF;  /* Spurious vector = 0xFF */
    smp_write_apic(APIC_REG_SVR, svr);

    /* Parse MADT */
    ret = smp_parse_madt(madt_addr);
    if (ret < 0) {
        pr_err("smp: failed to parse MADT\n");
        return ret;
    }

    if (g_nr_cpus_present <= 1) {
        pr_info("smp: single CPU system, no APs to boot\n");
        g_smp_initialized = true;
        return 0;
    }

    /* Set up AP trampoline */
    ret = smp_setup_trampoline();
    if (ret < 0) {
        pr_err("smp: failed to set up AP trampoline\n");
        return ret;
    }

    /* Boot each AP */
    for (i = 0; i < g_nr_cpus_present; i++) {
        if (g_cpu_info[i].is_bsp)
            continue;

        ret = smp_boot_ap(i);
        if (ret < 0) {
            pr_warn("smp: failed to boot AP %u (continuing)\n", i);
            /* Non-fatal: continue booting remaining APs */
        }
    }

    g_smp_initialized = true;

    pr_info("smp: initialization complete (%u present, %u online)\n",
            g_nr_cpus_present, g_nr_cpus_online);

    return 0;
}

/* ===========================================================================
 * Public API - Query
 * ===========================================================================
 */

/**
 * smp_get_nr_cpus - Get total number of CPUs present in the system
 */
uint32_t smp_get_nr_cpus(void)
{
    return g_nr_cpus_present;
}

/**
 * smp_get_nr_online - Get number of CPUs currently online
 */
uint32_t smp_get_nr_online(void)
{
    return g_nr_cpus_online;
}

/**
 * smp_get_bsp_id - Get the APIC ID of the bootstrap processor
 */
uint32_t smp_get_bsp_id(void)
{
    return g_bsp_apic_id;
}

/**
 * smp_get_cpu_info - Get info for a specific CPU
 * @cpu_id: Logical CPU ID
 *
 * @return Pointer to cpu info, or NULL if invalid
 */
const smp_cpu_info_t *smp_get_cpu_info(uint32_t cpu_id)
{
    if (cpu_id >= g_nr_cpus_present)
        return NULL;
    return &g_cpu_info[cpu_id];
}

/**
 * smp_apic_id_to_cpu_id - Convert an APIC ID to a logical CPU ID
 * @apic_id: Hardware APIC ID
 *
 * @return Logical CPU ID, or UINT32_MAX if not found
 */
uint32_t smp_apic_id_to_cpu_id(uint32_t apic_id)
{
    uint32_t i;

    for (i = 0; i < g_nr_cpus_present; i++) {
        if (g_cpu_info[i].apic_id == apic_id && g_cpu_info[i].present)
            return i;
    }

    return UINT32_MAX;
}

/**
 * smp_dump - Dump SMP state for debugging
 */
void smp_dump(void)
{
    uint32_t i;
    static const char *state_names[] = {
        "OFFLINE", "BSP", "BOOTING", "ONLINE", "FAILED", "HALTED"
    };

    pr_info("=== SMP State Dump ===\n");
    pr_info("  CPUs: %u present, %u online, BSP APIC=%u\n",
            g_nr_cpus_present, g_nr_cpus_online, g_bsp_apic_id);

    for (i = 0; i < g_nr_cpus_present; i++) {
        const smp_cpu_info_t *info = &g_cpu_info[i];
        const char *sname = (info->state <= SMP_CPU_AP_HALTED) ?
                            state_names[info->state] : "UNKNOWN";

        pr_info("  CPU %u: APIC=%u state=%s%s\n",
                info->cpu_id, info->apic_id, sname,
                info->is_bsp ? " (BSP)" : "");
    }

    pr_info("=== End SMP Dump ===\n");
}
