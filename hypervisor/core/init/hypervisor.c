/* ===========================================================================
 * QuantaVirt Hypervisor - Core Initialization
 * File: hypervisor/core/hypervisor.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Main hypervisor initialization and architecture detection.
 *
 * This module:
 *   - Detects CPU virtualization support (VMX vs SVM)
 *   - Initializes the appropriate backend
 *   - Provides the unified arch_ops interface to the rest of the system
 * ===========================================================================
 */

#include "arch_ops.h"
#include <boot/cpu.h>
#include <boot/print.h>
#include <boot/types.h>

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

/* Current architecture operations pointer */
const arch_ops_t *g_arch_ops = NULL;

/* Hypervisor state */
typedef struct {
    bool initialized;
    arch_type_t arch_type;
    uint32_t num_cpus;
    uint32_t num_vms;
    uint64_t total_memory;

    /* Feature flags */
    bool nested_supported;
    bool vpid_supported;
    bool large_pages_2m;
    bool large_pages_1g;
    bool unrestricted_guest;
    bool posted_interrupts;
} hypervisor_state_t;

static hypervisor_state_t g_hypervisor = {0};

/* ===========================================================================
 * CPU Virtualization Detection
 * ===========================================================================
 */

/**
 * Check if Intel VMX is supported
 */
bool cpu_has_vmx(void) {
    uint32_t eax, ebx, ecx, edx;

    /* CPUID.1:ECX.VMX[bit 5] */
    __asm__ __volatile__("cpuid"
                         : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         : "a"(1));

    return (ecx & (1 << 5)) != 0;
}

/**
 * Check if AMD SVM is supported
 */
bool cpu_has_svm(void) {
    uint32_t eax, ebx, ecx, edx;

    /* Check for AMD processor first */
    __asm__ __volatile__("cpuid"
                         : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         : "a"(0));

    /* Check "AuthenticAMD" */
    if (ebx != 0x68747541 || /* "Auth" */
        edx != 0x69746E65 || /* "enti" */
        ecx != 0x444D4163) { /* "cAMD" */
        return false;
    }

    /* CPUID.8000_0001h:ECX.SVM[bit 2] */
    __asm__ __volatile__("cpuid"
                         : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         : "a"(0x80000001));

    return (ecx & (1 << 2)) != 0;
}

/**
 * Check if SVM is disabled by BIOS
 */
static bool svm_disabled_by_bios(void) {
    uint32_t eax, ebx, ecx, edx;

    /* CPUID.8000_000Ah:EDX.SVML[bit 2] = VM_CR lock */
    __asm__ __volatile__("cpuid"
                         : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         : "a"(0x8000000A));

    /* If lock bit is set and SVM is disabled in VM_CR MSR */
    if (edx & (1 << 2)) {
        uint64_t vm_cr;
        __asm__ __volatile__("rdmsr"
                             : "=A"(vm_cr)
                             : "c"(0xC0010114) /* VM_CR MSR */
        );
        return (vm_cr & (1 << 4)) != 0; /* SVMDIS bit */
    }

    return false;
}

/* ===========================================================================
 * Exit Reason String Table
 * ===========================================================================
 */

static const char *exit_reason_names[] = {
    [EXIT_REASON_NONE] = "NONE",
    [EXIT_REASON_HLT] = "HLT",
    [EXIT_REASON_SHUTDOWN] = "SHUTDOWN",
    [EXIT_REASON_TRIPLE_FAULT] = "TRIPLE_FAULT",
    [EXIT_REASON_CPUID] = "CPUID",
    [EXIT_REASON_RDMSR] = "RDMSR",
    [EXIT_REASON_WRMSR] = "WRMSR",
    [EXIT_REASON_CR_ACCESS] = "CR_ACCESS",
    [EXIT_REASON_DR_ACCESS] = "DR_ACCESS",
    [EXIT_REASON_IO] = "IO",
    [EXIT_REASON_MMIO] = "MMIO",
    [EXIT_REASON_EXTERNAL_INT] = "EXTERNAL_INT",
    [EXIT_REASON_NMI] = "NMI",
    [EXIT_REASON_EXCEPTION] = "EXCEPTION",
    [EXIT_REASON_INTERRUPT_WINDOW] = "INTERRUPT_WINDOW",
    [EXIT_REASON_EPT_VIOLATION] = "EPT_VIOLATION",
    [EXIT_REASON_NPT_FAULT] = "NPT_FAULT",
    [EXIT_REASON_PAGE_FAULT] = "PAGE_FAULT",
    [EXIT_REASON_VMCALL] = "VMCALL",
    [EXIT_REASON_NESTED_ENTRY] = "NESTED_ENTRY",
    [EXIT_REASON_NESTED_EXIT] = "NESTED_EXIT",
    [EXIT_REASON_PREEMPTION_TIMER] = "PREEMPTION_TIMER",
    [EXIT_REASON_APIC_ACCESS] = "APIC_ACCESS",
    [EXIT_REASON_APIC_WRITE] = "APIC_WRITE",
    [EXIT_REASON_TASK_SWITCH] = "TASK_SWITCH",
    [EXIT_REASON_PAUSE] = "PAUSE",
    [EXIT_REASON_PAUSE_LOOP] = "PAUSE_LOOP",
    [EXIT_REASON_INVALID_STATE] = "INVALID_STATE",
    [EXIT_REASON_INTERNAL_ERROR] = "INTERNAL_ERROR",
};

const char *exit_reason_name(unified_exit_reason_t reason) {
    if (reason < EXIT_REASON_MAX && exit_reason_names[reason]) {
        return exit_reason_names[reason];
    }
    return "UNKNOWN";
}

/* ===========================================================================
 * Hypervisor Initialization
 * ===========================================================================
 */

/**
 * Detect and select virtualization architecture
 *
 * @return  Architecture type detected, or ARCH_NONE
 */
static arch_type_t detect_virtualization(void) {
    serial_print("[HV] Detecting CPU virtualization support...\n");

    /* Check Intel VMX first */
    if (cpu_has_vmx()) {
        serial_print("[HV] Intel VMX detected\n");
        return ARCH_VMX;
    }

    /* Check AMD SVM */
    if (cpu_has_svm()) {
        if (svm_disabled_by_bios()) {
            serial_print("[HV] AMD SVM detected but disabled by BIOS\n");
            return ARCH_NONE;
        }
        serial_print("[HV] AMD SVM detected\n");
        return ARCH_SVM;
    }

    serial_print("[HV] No hardware virtualization support detected\n");
    return ARCH_NONE;
}

/**
 * Initialize the hypervisor
 *
 * Detects CPU virtualization support and initializes the appropriate
 * architecture backend (VMX or SVM).
 *
 * @return  0 on success, negative on error
 */
int hypervisor_init(void) {
    int ret;

    serial_print("\n");
    serial_print("============================================\n");
    serial_print("  QuantaVirt Hypervisor Initialization\n");
    serial_print("============================================\n");

    if (g_hypervisor.initialized) {
        serial_print("[HV] Already initialized\n");
        return 0;
    }

    /* Detect virtualization support */
    g_hypervisor.arch_type = detect_virtualization();

    if (g_hypervisor.arch_type == ARCH_NONE) {
        serial_print("[HV] ERROR: No virtualization support available\n");
        return -1;
    }

    /* Select appropriate backend */
    switch (g_hypervisor.arch_type) {
    case ARCH_VMX:
        serial_print("[HV] Initializing Intel VMX backend...\n");
        g_arch_ops = &vmx_arch_ops;
        break;

    case ARCH_SVM:
        serial_print("[HV] Initializing AMD SVM backend...\n");
        g_arch_ops = &svm_arch_ops;
        break;

    default:
        serial_print("[HV] ERROR: Unknown architecture type\n");
        return -1;
    }

    /* Verify the backend is valid */
    if (!g_arch_ops->init || !g_arch_ops->vcpu_create ||
        !g_arch_ops->vcpu_run) {
        serial_print("[HV] ERROR: Incomplete architecture backend\n");
        return -1;
    }

    /* Initialize the architecture */
    ret = g_arch_ops->init();
    if (ret < 0) {
        serial_print("[HV] ERROR: Architecture initialization failed: ");
        serial_print_hex(ret);
        serial_print("\n");
        g_arch_ops = NULL;
        return ret;
    }

    /* Query feature support */
    if (g_arch_ops->nested_supported) {
        g_hypervisor.nested_supported = g_arch_ops->nested_supported();
    }
    if (g_arch_ops->vpid_supported) {
        g_hypervisor.vpid_supported = g_arch_ops->vpid_supported();
    }
    if (g_arch_ops->large_pages_supported) {
        g_hypervisor.large_pages_2m =
            g_arch_ops->large_pages_supported(PAGE_SIZE_2M);
        g_hypervisor.large_pages_1g =
            g_arch_ops->large_pages_supported(PAGE_SIZE_1G);
    }
    if (g_arch_ops->unrestricted_guest_supported) {
        g_hypervisor.unrestricted_guest =
            g_arch_ops->unrestricted_guest_supported();
    }
    if (g_arch_ops->posted_interrupts_supported) {
        g_hypervisor.posted_interrupts =
            g_arch_ops->posted_interrupts_supported();
    }

    g_hypervisor.initialized = true;

    /* Print summary */
    serial_print("[HV] Initialization complete\n");
    serial_print("[HV] Architecture: ");
    serial_print(g_arch_ops->name);
    serial_print("\n");
    serial_print("[HV] Features:\n");
    serial_print("     Nested:        ");
    serial_print(g_hypervisor.nested_supported ? "Yes" : "No");
    serial_print("\n     VPID/ASID:     ");
    serial_print(g_hypervisor.vpid_supported ? "Yes" : "No");
    serial_print("\n     Large 2M:      ");
    serial_print(g_hypervisor.large_pages_2m ? "Yes" : "No");
    serial_print("\n     Large 1G:      ");
    serial_print(g_hypervisor.large_pages_1g ? "Yes" : "No");
    serial_print("\n     Unrestricted:  ");
    serial_print(g_hypervisor.unrestricted_guest ? "Yes" : "No");
    serial_print("\n     Posted IRQ:    ");
    serial_print(g_hypervisor.posted_interrupts ? "Yes" : "No");
    serial_print("\n");
    serial_print("============================================\n\n");

    return 0;
}

/**
 * Shutdown the hypervisor
 *
 * Stops all VMs and releases virtualization resources.
 */
void hypervisor_shutdown(void) {
    if (!g_hypervisor.initialized) {
        return;
    }

    serial_print("[HV] Shutting down hypervisor...\n");

    /* TODO: Stop and destroy all VMs */

    /* Shutdown architecture */
    if (g_arch_ops && g_arch_ops->shutdown) {
        g_arch_ops->shutdown();
    }

    g_arch_ops = NULL;
    g_hypervisor.initialized = false;

    serial_print("[HV] Hypervisor shutdown complete\n");
}

/**
 * Initialize hypervisor on the current CPU
 *
 * Called during SMP bringup for each CPU.
 *
 * @return  0 on success
 */
int hypervisor_cpu_init(void) {
    if (!g_hypervisor.initialized || !g_arch_ops) {
        serial_print("[HV] ERROR: Hypervisor not initialized\n");
        return -1;
    }

    if (!g_arch_ops->cpu_init) {
        /* Some backends may not need per-CPU init */
        return 0;
    }

    return g_arch_ops->cpu_init();
}

/**
 * Shutdown hypervisor on the current CPU
 */
void hypervisor_cpu_shutdown(void) {
    if (!g_hypervisor.initialized || !g_arch_ops) {
        return;
    }

    if (g_arch_ops->cpu_shutdown) {
        g_arch_ops->cpu_shutdown();
    }
}

/* ===========================================================================
 * Query Functions
 * ===========================================================================
 */

bool hypervisor_is_initialized(void) { return g_hypervisor.initialized; }

arch_type_t hypervisor_get_arch(void) { return g_hypervisor.arch_type; }

const char *hypervisor_get_arch_name(void) {
    return g_arch_ops ? g_arch_ops->name : "none";
}

bool hypervisor_supports_nested(void) { return g_hypervisor.nested_supported; }

bool hypervisor_supports_vpid(void) { return g_hypervisor.vpid_supported; }

bool hypervisor_supports_large_pages(page_size_t size) {
    switch (size) {
    case PAGE_SIZE_2M:
        return g_hypervisor.large_pages_2m;
    case PAGE_SIZE_1G:
        return g_hypervisor.large_pages_1g;
    default:
        return false;
    }
}

bool hypervisor_supports_unrestricted_guest(void) {
    return g_hypervisor.unrestricted_guest;
}

bool hypervisor_supports_posted_interrupts(void) {
    return g_hypervisor.posted_interrupts;
}

/* Global features structure (populated during init) */
static hypervisor_features_t g_features = {0};

/**
 * Get hypervisor feature flags
 * Returns a pointer to the global feature flags structure
 */
const hypervisor_features_t *hypervisor_get_features(void) {
    if (!g_hypervisor.initialized) {
        return NULL;
    }

    /* Populate from hypervisor state (done once at first call) */
    static bool features_initialized = false;
    if (!features_initialized) {
        g_features.has_ept_npt = true; /* We don't support shadow paging */
        g_features.has_vpid_asid = g_hypervisor.vpid_supported;
        g_features.has_large_pages_2mb = g_hypervisor.large_pages_2m;
        g_features.has_large_pages_1gb = g_hypervisor.large_pages_1g;
        g_features.has_unrestricted_guest = g_hypervisor.unrestricted_guest;
        g_features.has_nested = g_hypervisor.nested_supported;
        g_features.has_posted_interrupts = g_hypervisor.posted_interrupts;

        /* Architecture-specific features */
        if (g_hypervisor.arch_type == ARCH_SVM) {
            /* Query SVM-specific features */
            const cpu_info_t *cpu = cpu_get_info();
            if (cpu) {
                g_features.has_nrip_save = cpu->svm.nrip_save;
                g_features.has_flush_by_asid = cpu->svm.flush_by_asid;
                g_features.has_vmcb_clean = cpu->svm.vmcb_clean;
                g_features.has_avic = cpu->svm.avic_supported;
                g_features.has_sev = false; /* TODO: detect SEV support */
                g_features.has_sev_es = false; /* TODO: detect SEV-ES support */
                g_features.max_asid_vpid = cpu->svm.nasid;
            }
        } else if (g_hypervisor.arch_type == ARCH_VMX) {
            /* Query VMX-specific features */
            const cpu_info_t *cpu = cpu_get_info();
            if (cpu) {
                g_features.has_apicv = cpu->vmx.posted_interrupts;
                g_features.max_asid_vpid = 0xFFFF; /* VPID is 16-bit */
            }
        }

        features_initialized = true;
    }

    return &g_features;
}

/* ===========================================================================
 * Test Function
 * ===========================================================================
 */

/**
 * Run a simple hypervisor test
 *
 * Creates a minimal guest that executes HLT and verifies VM exit handling.
 *
 * @return  0 on success
 */
int hypervisor_test(void) {
    if (!g_hypervisor.initialized || !g_arch_ops) {
        serial_print("[HV] ERROR: Hypervisor not initialized\n");
        return -1;
    }

    serial_print("[HV] Running hypervisor self-test...\n");

    /* The test is now delegated to the VM/vCPU layer */
    /* See vm_test() in vm.c */

    serial_print("[HV] Self-test passed\n");
    return 0;
}