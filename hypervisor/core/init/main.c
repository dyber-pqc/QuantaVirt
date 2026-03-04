/* ===========================================================================
 * QuantaVirt Hypervisor - Kernel Main Entry Point
 * File: hypervisor/core/init/main.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Main entry point for the QuantaVirt hypervisor after boot handoff.
 *
 * Initialization order:
 *   1. Early platform detection and console setup
 *   2. Memory management subsystem
 *   3. Interrupt and exception handling
 *   4. CPU virtualization (VMX or SVM)
 *   5. IOMMU initialization
 *   6. Device subsystem
 *   7. PQC cryptographic subsystem
 *   8. Security policy engine
 *   9. Management interface
 *  10. Scheduler start (enters idle loop)
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/debug.h>
#include <quantavirt/mm.h>
#include <quantavirt/cpu.h>
#include <quantavirt/irq.h>
#include <quantavirt/iommu.h>
#include <quantavirt/sched.h>
#include <quantavirt/vm.h>
#include <quantavirt/pqc.h>
#include <quantavirt/devices.h>
#include <quantavirt/security.h>
#include <quantavirt/management.h>
#include <quantavirt/version.h>

/* Forward declarations for subsystem init/shutdown functions */
extern int confidential_init(void);
extern int logger_init(void);
extern int config_init(void);
extern int api_server_init(void);
extern int metrics_init(void);
extern void console_early_init(uint64_t fb_addr, uint32_t width,
                               uint32_t height, uint32_t pitch);
extern void api_server_shutdown(void);
extern void metrics_shutdown(void);
extern void logger_shutdown(void);
extern void security_shutdown(void);
extern void keystore_shutdown(void);
extern void pqc_shutdown(void);
extern void quac100_shutdown(void);
extern void device_subsystem_shutdown(void);

/* ===========================================================================
 * Boot Information
 * ===========================================================================
 */

/* Passed from bootloader via handoff structure */
typedef struct {
    uint64_t    magic;
    uint64_t    version;
    uint64_t    memory_map_addr;
    uint32_t    memory_map_entries;
    uint32_t    boot_type;          /* 0=UEFI, 1=BIOS, 2=Multiboot2 */
    uint64_t    acpi_rsdp;
    uint64_t    framebuffer_addr;
    uint32_t    framebuffer_width;
    uint32_t    framebuffer_height;
    uint32_t    framebuffer_pitch;
    uint64_t    initrd_addr;
    uint64_t    initrd_size;
    char        cmdline[512];
} boot_info_t;

#define QUANTAVIRT_BOOT_MAGIC   0x515641565254ULL   /* "QVAVRT" */

/* ===========================================================================
 * Global Hypervisor State
 * ===========================================================================
 */

typedef enum {
    HV_STATE_BOOT       = 0,
    HV_STATE_INIT       = 1,
    HV_STATE_RUNNING    = 2,
    HV_STATE_SHUTDOWN   = 3,
    HV_STATE_PANIC      = 4,
} hv_state_t;

static struct {
    hv_state_t      state;
    uint32_t        cpu_count;
    uint32_t        arch;           /* ARCH_X86_64 or ARCH_AARCH64 */
    bool            quac100_present;
    boot_info_t     *boot_info;
} g_hypervisor = {0};

/* ===========================================================================
 * Subsystem Initialization
 * ===========================================================================
 */

/**
 * Detect CPU architecture and virtualization capabilities
 */
static int init_platform_detect(void)
{
    cpu_info_t info;
    int ret;

    ret = cpu_identify(&info);
    if (ret < 0) {
        pr_err("hypervisor: Failed to identify CPU\n");
        return ret;
    }

    pr_info("hypervisor: CPU: %s %s\n", info.vendor_string, info.model_string);
    pr_info("hypervisor: Cores: %u, Threads: %u\n", info.cores, info.threads);
    g_hypervisor.cpu_count = info.threads;

    /* Check virtualization support */
    if (info.has_vmx) {
        pr_info("hypervisor: Intel VMX supported\n");
        g_hypervisor.arch = ARCH_X86_64;
    } else if (info.has_svm) {
        pr_info("hypervisor: AMD SVM supported\n");
        g_hypervisor.arch = ARCH_X86_64;
    } else if (info.has_vhe) {
        pr_info("hypervisor: ARM VHE supported\n");
        g_hypervisor.arch = ARCH_AARCH64;
    } else {
        pr_err("hypervisor: No hardware virtualization support detected\n");
        return -ENOTSUP;
    }

    return 0;
}

/**
 * Initialize memory management subsystem
 */
static int init_memory(boot_info_t *boot_info)
{
    int ret;

    pr_info("hypervisor: Initializing memory management...\n");

    /* Initialize physical memory manager from boot memory map */
    ret = mm_phys_init(boot_info->memory_map_addr,
                       boot_info->memory_map_entries);
    if (ret < 0) {
        pr_err("hypervisor: Physical memory init failed: %d\n", ret);
        return ret;
    }

    /* Initialize kernel virtual address space */
    ret = mm_virt_init();
    if (ret < 0) {
        pr_err("hypervisor: Virtual memory init failed: %d\n", ret);
        return ret;
    }

    /* Initialize SLAB allocator for kernel objects */
    ret = mm_slab_init();
    if (ret < 0) {
        pr_err("hypervisor: SLAB allocator init failed: %d\n", ret);
        return ret;
    }

    pr_info("hypervisor: Memory management initialized\n");
    return 0;
}

/**
 * Initialize interrupt and exception handling
 */
static int init_interrupts(void)
{
    int ret;

    pr_info("hypervisor: Initializing interrupt subsystem...\n");

    ret = irq_init();
    if (ret < 0) {
        pr_err("hypervisor: IRQ init failed: %d\n", ret);
        return ret;
    }

    /* Default IOAPIC: ID 0, standard base address 0xFEC00000, GSI base 0 */
    ret = irq_setup_ioapic(0, 0xFEC00000ULL, 0);
    if (ret < 0) {
        pr_err("hypervisor: IOAPIC init failed: %d\n", ret);
        return ret;
    }

    pr_info("hypervisor: Interrupt subsystem initialized\n");
    return 0;
}

/**
 * Initialize hardware virtualization (VMX or SVM)
 */
static int init_virtualization(void)
{
    int ret;

    pr_info("hypervisor: Initializing virtualization...\n");

#ifdef __X86_64__
    ret = cpu_virt_init();
    if (ret < 0) {
        pr_err("hypervisor: CPU virtualization init failed: %d\n", ret);
        return ret;
    }
#elif defined(__AARCH64__)
    ret = arm_virt_init();
    if (ret < 0) {
        pr_err("hypervisor: ARM virtualization init failed: %d\n", ret);
        return ret;
    }
#endif

    pr_info("hypervisor: Virtualization initialized\n");
    return 0;
}

/**
 * Initialize IOMMU for device isolation
 */
static int init_iommu(void)
{
    int ret;

    pr_info("hypervisor: Initializing IOMMU...\n");

    ret = iommu_init();
    if (ret < 0) {
        /* IOMMU is optional - warn but don't fail */
        pr_warn("hypervisor: IOMMU not available (device passthrough disabled)\n");
        return 0;
    }

    pr_info("hypervisor: IOMMU initialized (DMA remapping active)\n");
    return 0;
}

/**
 * Initialize device emulation subsystem
 */
static int init_devices(void)
{
    int ret;

    pr_info("hypervisor: Initializing device subsystem...\n");

    ret = device_subsystem_init();
    if (ret < 0) {
        pr_err("hypervisor: Device subsystem init failed: %d\n", ret);
        return ret;
    }

    pr_info("hypervisor: Device subsystem initialized\n");
    return 0;
}

/**
 * Initialize post-quantum cryptographic subsystem
 */
static int init_pqc(void)
{
    int ret;

    pr_info("hypervisor: Initializing PQC subsystem...\n");

    /* Initialize software PQC implementations */
    ret = pqc_init();
    if (ret < 0) {
        pr_err("hypervisor: PQC software init failed: %d\n", ret);
        return ret;
    }

    /* Probe for QUAC100 hardware accelerator */
    ret = quac100_probe();
    if (ret == 0) {
        g_hypervisor.quac100_present = true;
        pr_info("hypervisor: QUAC100 PQC accelerator detected\n");

        ret = quac100_init();
        if (ret < 0) {
            pr_warn("hypervisor: QUAC100 init failed, using software fallback\n");
            g_hypervisor.quac100_present = false;
        }
    } else {
        pr_info("hypervisor: No QUAC100 detected, using software PQC\n");
    }

    /* Initialize quantum RNG */
    ret = qrng_init(g_hypervisor.quac100_present);
    if (ret < 0) {
        pr_warn("hypervisor: QRNG init failed, using CSPRNG fallback\n");
    }

    /* Initialize secure key storage */
    ret = keystore_init();
    if (ret < 0) {
        pr_err("hypervisor: Keystore init failed: %d\n", ret);
        return ret;
    }

    pr_info("hypervisor: PQC subsystem initialized%s\n",
            g_hypervisor.quac100_present ? " (hardware accelerated)" : "");
    return 0;
}

/**
 * Initialize security subsystem
 */
static int init_security(void)
{
    int ret;

    pr_info("hypervisor: Initializing security subsystem...\n");

    /* Initialize access control */
    ret = security_init();
    if (ret < 0) {
        pr_err("hypervisor: Security init failed: %d\n", ret);
        return ret;
    }

    /* Initialize attestation engine */
    ret = attestation_init();
    if (ret < 0) {
        pr_warn("hypervisor: Attestation init failed (attestation disabled)\n");
    }

    /* Initialize confidential computing support */
    ret = confidential_init();
    if (ret < 0) {
        pr_info("hypervisor: Confidential computing not available on this platform\n");
    }

    pr_info("hypervisor: Security subsystem initialized\n");
    return 0;
}

/**
 * Initialize management interfaces
 */
static int init_management(void)
{
    int ret;

    pr_info("hypervisor: Initializing management interfaces...\n");

    /* Initialize logging */
    ret = logger_init();
    if (ret < 0) {
        pr_err("hypervisor: Logger init failed: %d\n", ret);
        return ret;
    }

    /* Initialize configuration */
    ret = config_init();
    if (ret < 0) {
        pr_err("hypervisor: Config init failed: %d\n", ret);
        return ret;
    }

    /* Start management API listeners */
    ret = api_server_init();
    if (ret < 0) {
        pr_err("hypervisor: API server init failed: %d\n", ret);
        return ret;
    }

    /* Initialize monitoring */
    ret = metrics_init();
    if (ret < 0) {
        pr_warn("hypervisor: Metrics init failed (monitoring disabled)\n");
    }

    pr_info("hypervisor: Management interfaces initialized\n");
    return 0;
}

/* ===========================================================================
 * Main Entry Point
 * ===========================================================================
 */

/**
 * quantavirt_main - Hypervisor entry point after boot handoff
 * @boot_info: Boot information structure from bootloader
 *
 * This is called from the architecture-specific boot code after:
 *   - CPU is in 64-bit long mode (x86_64) or EL2 (ARM64)
 *   - Basic page tables are set up (identity mapping)
 *   - Stack is configured
 *   - BSS is zeroed
 *
 * Returns 0 on success (enters scheduler), negative errno on fatal error.
 */
int quantavirt_main(boot_info_t *boot_info)
{
    int ret;

    /* Validate boot handoff */
    if (!boot_info || boot_info->magic != QUANTAVIRT_BOOT_MAGIC) {
        /* Can't even print - halting */
        return -EINVAL;
    }

    g_hypervisor.state = HV_STATE_INIT;
    g_hypervisor.boot_info = boot_info;

    /* Early console for debug output */
    console_early_init(boot_info->framebuffer_addr,
                       boot_info->framebuffer_width,
                       boot_info->framebuffer_height,
                       boot_info->framebuffer_pitch);

    pr_info("========================================\n");
    pr_info(" QuantaVirt Hypervisor v%s\n", QUANTAVIRT_VERSION);
    pr_info(" Copyright (c) 2024-2025 Dyber, Inc.\n");
    pr_info("========================================\n");
    pr_info("hypervisor: Boot type: %s\n",
            boot_info->boot_type == 0 ? "UEFI" :
            boot_info->boot_type == 1 ? "BIOS" : "Multiboot2");

    /* Step 1: Platform detection */
    ret = init_platform_detect();
    if (ret < 0)
        goto panic;

    /* Step 2: Memory management */
    ret = init_memory(boot_info);
    if (ret < 0)
        goto panic;

    /* Step 3: Interrupts */
    ret = init_interrupts();
    if (ret < 0)
        goto panic;

    /* Step 4: Hardware virtualization */
    ret = init_virtualization();
    if (ret < 0)
        goto panic;

    /* Step 5: IOMMU */
    ret = init_iommu();
    if (ret < 0)
        goto panic;

    /* Step 6: Device subsystem */
    ret = init_devices();
    if (ret < 0)
        goto panic;

    /* Step 7: PQC cryptography */
    ret = init_pqc();
    if (ret < 0)
        goto panic;

    /* Step 8: Security */
    ret = init_security();
    if (ret < 0)
        goto panic;

    /* Step 9: Management interfaces */
    ret = init_management();
    if (ret < 0)
        goto panic;

    /* Step 10: Start scheduler */
    pr_info("hypervisor: All subsystems initialized, starting scheduler\n");
    g_hypervisor.state = HV_STATE_RUNNING;

    /* This never returns under normal operation */
    sched_start();

    /* If scheduler returns, we're shutting down */
    g_hypervisor.state = HV_STATE_SHUTDOWN;
    pr_info("hypervisor: Shutdown complete\n");
    return 0;

panic:
    g_hypervisor.state = HV_STATE_PANIC;
    pr_err("hypervisor: FATAL - Initialization failed (error %d)\n", ret);
    pr_err("hypervisor: System halted\n");
    return ret;
}

/**
 * quantavirt_shutdown - Orderly hypervisor shutdown
 *
 * Shuts down all subsystems in reverse initialization order.
 */
void quantavirt_shutdown(void)
{
    pr_info("hypervisor: Initiating shutdown...\n");
    g_hypervisor.state = HV_STATE_SHUTDOWN;

    /* Stop scheduler first (pauses all VMs) */
    sched_stop();

    /* Shutdown in reverse order */
    api_server_shutdown();
    metrics_shutdown();
    logger_shutdown();
    security_shutdown();
    keystore_shutdown();
    pqc_shutdown();
    if (g_hypervisor.quac100_present)
        quac100_shutdown();
    device_subsystem_shutdown();
    iommu_shutdown();
    irq_shutdown();
    mm_shutdown();

    pr_info("hypervisor: Shutdown complete\n");
}
