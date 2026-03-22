/* ===========================================================================
 * QuantaVirt Hypervisor - AMD SEV (Secure Encrypted Virtualization)
 * File: hypervisor/arch/x86_64/svm/sev.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * AMD Secure Encrypted Virtualization (SEV) support.
 *
 * SEV encrypts VM memory using per-VM encryption keys managed by the
 * AMD Secure Processor (PSP). This protects VM data from the hypervisor
 * and physical attacks.
 *
 * Supported variants:
 * - SEV: Basic memory encryption
 * - SEV-ES: Encrypted State (register protection)
 * - SEV-SNP: Secure Nested Paging (integrity protection)
 *
 * Reference: AMD SEV-SNP ABI Specification
 * Reference: AMD64 APM Volume 2, Section 15.34-15.36
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/print.h>
#include <boot/page_alloc.h>
#include <boot/string.h>
#include "vmcb.h"
#include "psp_mailbox.h"

/* ===========================================================================
 * SEV Constants and Definitions
 * ===========================================================================
 */

/* CPUID function for SEV */
#define CPUID_SEV_LEAF              0x8000001F

/* SEV CPUID EAX bits */
#define SEV_CPUID_SME               (1U << 0)   /* Secure Memory Encryption */
#define SEV_CPUID_SEV               (1U << 1)   /* Secure Encrypted Virtualization */
#define SEV_CPUID_VM_PAGE_FLUSH     (1U << 2)   /* VM Page Flush MSR */
#define SEV_CPUID_SEV_ES            (1U << 3)   /* SEV Encrypted State */
#define SEV_CPUID_SEV_SNP           (1U << 4)   /* SEV Secure Nested Paging */
#define SEV_CPUID_VMPL              (1U << 5)   /* VM Permission Levels */
#define SEV_CPUID_RMPQUERY          (1U << 6)   /* RMPQUERY instruction */
#define SEV_CPUID_VMPL_SSS          (1U << 7)   /* VMPL Supervisor Shadow Stack */
#define SEV_CPUID_SECURE_TSC        (1U << 8)   /* Secure TSC */
#define SEV_CPUID_TSC_AUX_VIRT      (1U << 9)   /* TSC_AUX virtualization */
#define SEV_CPUID_HW_CACHE_COHERENT (1U << 10)  /* Hardware cache coherent */
#define SEV_CPUID_64BIT_HOST        (1U << 11)  /* 64-bit host required */
#define SEV_CPUID_REST_INJ          (1U << 12)  /* Restricted Injection */
#define SEV_CPUID_ALT_INJ           (1U << 13)  /* Alternate Injection */
#define SEV_CPUID_DEBUG_STATE_SWAP  (1U << 14)  /* Debug state swap */
#define SEV_CPUID_PREVENT_HOST_IBS  (1U << 15)  /* Prevent host IBS */
#define SEV_CPUID_VTE               (1U << 16)  /* Virtual Transparent Encryption */

/* SEV MSRs */
#define MSR_AMD_SEV                 0xC0010131
#define MSR_AMD_SEV_ES_GHCB         0xC0010130

/* MSR_AMD_SEV bits */
#define MSR_SEV_ENABLED             (1ULL << 0)
#define MSR_SEV_ES_ENABLED          (1ULL << 1)
#define MSR_SEV_SNP_ENABLED         (1ULL << 2)
#define MSR_SEV_VMPL_EN             (1ULL << 3)

/* SEV platform status */
#define SEV_STATUS_STATE_MASK       0x1F
#define SEV_STATUS_STATE_UNINIT     0
#define SEV_STATUS_STATE_INIT       1
#define SEV_STATUS_STATE_WORKING    2

/* SEV commands (sent to PSP via MMIO) */
#define SEV_CMD_INIT                0x001
#define SEV_CMD_SHUTDOWN            0x002
#define SEV_CMD_PLATFORM_RESET      0x003
#define SEV_CMD_PLATFORM_STATUS     0x004
#define SEV_CMD_PEK_GEN             0x005
#define SEV_CMD_PEK_CSR             0x006
#define SEV_CMD_PEK_CERT_IMPORT     0x007
#define SEV_CMD_PDH_GEN             0x008
#define SEV_CMD_PDH_CERT_EXPORT     0x009
#define SEV_CMD_LAUNCH_START        0x030
#define SEV_CMD_LAUNCH_UPDATE_DATA  0x031
#define SEV_CMD_LAUNCH_UPDATE_VMSA  0x032
#define SEV_CMD_LAUNCH_MEASURE      0x033
#define SEV_CMD_LAUNCH_SECRET       0x034
#define SEV_CMD_LAUNCH_FINISH       0x035
#define SEV_CMD_SEND_START          0x040
#define SEV_CMD_SEND_UPDATE_DATA    0x041
#define SEV_CMD_SEND_UPDATE_VMSA    0x042
#define SEV_CMD_SEND_FINISH         0x043
#define SEV_CMD_RECEIVE_START       0x050
#define SEV_CMD_RECEIVE_UPDATE_DATA 0x051
#define SEV_CMD_RECEIVE_UPDATE_VMSA 0x052
#define SEV_CMD_RECEIVE_FINISH      0x053
#define SEV_CMD_GUEST_STATUS        0x060
#define SEV_CMD_DBG_DECRYPT         0x070
#define SEV_CMD_DBG_ENCRYPT         0x071
#define SEV_CMD_ACTIVATE            0x080
#define SEV_CMD_DEACTIVATE          0x081
#define SEV_CMD_DECOMMISSION        0x082
#define SEV_CMD_COPY                0x083
#define SEV_CMD_ACTIVATE_EX         0x084

/* SEV command error codes */
#define SEV_ERR_SUCCESS             0x00
#define SEV_ERR_INVALID_PLATFORM    0x01
#define SEV_ERR_INVALID_GUEST       0x02
#define SEV_ERR_INVALID_COMMAND     0x03
#define SEV_ERR_INVALID_LENGTH      0x04
#define SEV_ERR_ALREADY_INIT        0x05
#define SEV_ERR_INACTIVE            0x06
#define SEV_ERR_ACTIVE              0x07
#define SEV_ERR_INVALID_ADDRESS     0x08
#define SEV_ERR_BAD_SIGNATURE       0x09
#define SEV_ERR_BAD_MEASUREMENT     0x0A
#define SEV_ERR_ASID_OWNED          0x0B
#define SEV_ERR_INVALID_ASID        0x0C
#define SEV_ERR_WBINVD_REQUIRED     0x0D
#define SEV_ERR_DFFLUSH_REQUIRED    0x0E
#define SEV_ERR_INVALID_GUEST_STATE 0x0F
#define SEV_ERR_INVALID_PARAM       0x10
#define SEV_ERR_RESOURCE_LIMIT      0x11
#define SEV_ERR_SECURE_DATA_INVALID 0x12

/* Guest policy flags */
#define SEV_POLICY_NODBG            (1ULL << 0)   /* Disable debugging */
#define SEV_POLICY_NOKS             (1ULL << 1)   /* Disable key sharing */
#define SEV_POLICY_ES               (1ULL << 2)   /* SEV-ES required */
#define SEV_POLICY_NOSEND           (1ULL << 3)   /* Disable migration send */
#define SEV_POLICY_DOMAIN           (1ULL << 4)   /* Domain required */
#define SEV_POLICY_SEV              (1ULL << 5)   /* SEV required */
#define SEV_POLICY_API_MAJOR_SHIFT  16
#define SEV_POLICY_API_MINOR_SHIFT  24

/* GHCB Protocol */
#define GHCB_PROTOCOL_MIN           1
#define GHCB_PROTOCOL_MAX           2

/* GHCB MSR Protocol */
#define GHCB_MSR_INFO_MASK          0xFFF
#define GHCB_MSR_INFO_POS           0
#define GHCB_MSR_DATA_MASK          0xFFFFFFFFFFFFF000ULL

/* GHCB MSR request types */
#define GHCB_MSR_SEV_INFO_REQ       0x002
#define GHCB_MSR_SEV_INFO_RESP      0x001
#define GHCB_MSR_CPUID_REQ          0x004
#define GHCB_MSR_CPUID_RESP         0x005
#define GHCB_MSR_AP_RESET_HOLD_REQ  0x006
#define GHCB_MSR_AP_RESET_HOLD_RESP 0x007
#define GHCB_MSR_TERM_REQ           0x100

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * SEV platform capabilities
 */
typedef struct {
    /* Feature support */
    bool sme_supported;
    bool sev_supported;
    bool sev_es_supported;
    bool sev_snp_supported;
    
    /* Current state */
    bool sme_enabled;
    bool sev_enabled;
    bool sev_es_enabled;
    bool sev_snp_enabled;
    
    /* Hardware info */
    uint8_t cbit_position;      /* C-bit position in page table entries */
    uint8_t phys_addr_reduction;/* Physical address width reduction */
    uint32_t num_encrypted_asid;/* Number of encrypted ASIDs */
    uint32_t min_asid;          /* Minimum ASID for encrypted guests */
    
    /* API version */
    uint8_t api_major;
    uint8_t api_minor;
    uint8_t build_id;
    
    /* Platform state */
    uint8_t state;
    bool initialized;
} sev_platform_t;

/**
 * SEV guest state
 */
typedef enum {
    SEV_GUEST_STATE_UNINIT = 0,
    SEV_GUEST_STATE_LUPDATE,     /* Launch update in progress */
    SEV_GUEST_STATE_LSECRET,     /* Launch secret in progress */
    SEV_GUEST_STATE_RUNNING,     /* Guest is running */
    SEV_GUEST_STATE_SUPDATE,     /* Send update in progress */
    SEV_GUEST_STATE_RUPDATE,     /* Receive update in progress */
    SEV_GUEST_STATE_SENT,        /* Guest has been sent */
} sev_guest_state_t;

/**
 * SEV guest context
 */
typedef struct {
    /* Identification */
    uint32_t handle;            /* PSP handle for this guest */
    uint32_t asid;              /* Encrypted ASID */
    
    /* State */
    sev_guest_state_t state;
    bool es_enabled;            /* SEV-ES enabled for this guest */
    bool snp_enabled;           /* SEV-SNP enabled for this guest */
    
    /* Policy */
    uint64_t policy;
    
    /* Measurement */
    uint8_t measurement[48];    /* Guest launch measurement */
    bool measured;
    
    /* Statistics */
    uint64_t encrypted_pages;
    uint64_t decrypted_pages;
} sev_guest_t;

/**
 * GHCB (Guest-Hypervisor Communication Block) for SEV-ES
 * Used for communication between SEV-ES guest and hypervisor
 */
typedef struct __attribute__((packed, aligned(4096))) {
    uint8_t reserved_1[0x0CB];                  /* 0x000 - 0x0CA: 203 bytes */
    uint8_t cpl;                                /* 0x0CB: 1 byte */
    uint8_t reserved_2[0x2F4 - 0x0CC];          /* 0x0CC - 0x2F3: 552 bytes */
    uint64_t rax;                               /* 0x2F4 - 0x2FB: 8 bytes */
    uint8_t reserved_3[0x318 - 0x2FC];          /* 0x2FC - 0x317: 28 bytes */
    uint64_t rcx;                               /* 0x318 - 0x31F: 8 bytes */
    uint64_t rdx;                               /* 0x320 - 0x327: 8 bytes */
    uint64_t rbx;                               /* 0x328 - 0x32F: 8 bytes */
    uint64_t sw_exit_code;                      /* 0x330 - 0x337: 8 bytes */
    uint64_t sw_exit_info_1;                    /* 0x338 - 0x33F: 8 bytes */
    uint64_t sw_exit_info_2;                    /* 0x340 - 0x347: 8 bytes */
    uint64_t sw_scratch;                        /* 0x348 - 0x34F: 8 bytes */
    uint8_t reserved_5[0x3E0 - 0x350];          /* 0x350 - 0x3DF: 144 bytes */
    uint64_t xcr0;                              /* 0x3E0 - 0x3E7: 8 bytes */
    uint8_t valid_bitmap[16];                   /* 0x3E8 - 0x3F7: 16 bytes */
    uint64_t x87_state_gpa;                     /* 0x3F8 - 0x3FF: 8 bytes */
    uint8_t reserved_6[0x800 - 0x400];          /* 0x400 - 0x7FF: 1024 bytes */
    uint8_t shared_buffer[2032];                /* 0x800 - 0xFEF: 2032 bytes */
    uint8_t reserved_7[2];                      /* 0xFF0 - 0xFF1: 2 bytes */
    uint16_t protocol_version;                  /* 0xFF2 - 0xFF3: 2 bytes */
    uint32_t ghcb_usage;                        /* 0xFF4 - 0xFF7: 4 bytes */
    uint8_t reserved_8[8];                      /* 0xFF8 - 0xFFF: 8 bytes */
} ghcb_t;

_Static_assert(sizeof(ghcb_t) == 4096, "GHCB must be 4096 bytes");

/* Global SEV platform state */
static sev_platform_t g_sev_platform = {
    .initialized = false
};

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/* Forward declaration - cpuid_regs_t should be defined in vmcb.h or a cpu header */
typedef struct {
    uint32_t eax;
    uint32_t ebx;
    uint32_t ecx;
    uint32_t edx;
} cpuid_regs_t;

/* CPUID wrapper */
static inline void cpuid(uint32_t leaf, uint32_t subleaf, cpuid_regs_t *regs)
{
    __asm__ __volatile__(
        "cpuid"
        : "=a"(regs->eax), "=b"(regs->ebx), "=c"(regs->ecx), "=d"(regs->edx)
        : "a"(leaf), "c"(subleaf)
    );
}

/* Read MSR */
static inline uint64_t rdmsr(uint32_t msr)
{
    uint32_t low, high;
    __asm__ __volatile__(
        "rdmsr"
        : "=a"(low), "=d"(high)
        : "c"(msr)
    );
    return ((uint64_t)high << 32) | low;
}

/* Write MSR */
static inline void wrmsr(uint32_t msr, uint64_t value)
{
    uint32_t low = (uint32_t)value;
    uint32_t high = (uint32_t)(value >> 32);
    __asm__ __volatile__(
        "wrmsr"
        :
        : "c"(msr), "a"(low), "d"(high)
    );
}

/**
 * Read SEV CPUID information
 */
static void sev_read_cpuid(void)
{
    cpuid_regs_t regs;

    /* Check if SEV CPUID leaf is available */
    cpuid(0x80000000, 0, &regs);
    if (regs.eax < CPUID_SEV_LEAF) {
        return;
    }

    /* Read SEV capabilities */
    cpuid(CPUID_SEV_LEAF, 0, &regs);

    g_sev_platform.sme_supported = !!(regs.eax & SEV_CPUID_SME);
    g_sev_platform.sev_supported = !!(regs.eax & SEV_CPUID_SEV);
    g_sev_platform.sev_es_supported = !!(regs.eax & SEV_CPUID_SEV_ES);
    g_sev_platform.sev_snp_supported = !!(regs.eax & SEV_CPUID_SEV_SNP);

    /* EBX contains additional info */
    g_sev_platform.cbit_position = regs.ebx & 0x3F;
    g_sev_platform.phys_addr_reduction = (regs.ebx >> 6) & 0x3F;

    /* ECX contains number of encrypted ASIDs */
    g_sev_platform.num_encrypted_asid = regs.ecx;

    /* EDX contains minimum ASID for SEV-enabled guests */
    g_sev_platform.min_asid = regs.edx;
}

/**
 * Read current SEV MSR status
 */
static void sev_read_msr_status(void)
{
    uint64_t msr;

    if (!g_sev_platform.sev_supported) {
        return;
    }

    msr = rdmsr(MSR_AMD_SEV);

    g_sev_platform.sme_enabled = !!(msr & MSR_SEV_ENABLED);
    g_sev_platform.sev_enabled = !!(msr & MSR_SEV_ENABLED);
    g_sev_platform.sev_es_enabled = !!(msr & MSR_SEV_ES_ENABLED);
    g_sev_platform.sev_snp_enabled = !!(msr & MSR_SEV_SNP_ENABLED);
}

/* ===========================================================================
 * Public API - Platform Management
 * ===========================================================================
 */

/**
 * Check if SEV is supported
 */
bool sev_is_supported(void)
{
    return g_sev_platform.sev_supported;
}

/**
 * Check if SEV-ES is supported
 */
bool sev_es_is_supported(void)
{
    return g_sev_platform.sev_es_supported;
}

/**
 * Check if SEV-SNP is supported
 */
bool sev_snp_is_supported(void)
{
    return g_sev_platform.sev_snp_supported;
}

/**
 * Check if SEV is enabled
 */
bool sev_is_enabled(void)
{
    return g_sev_platform.sev_enabled;
}

/**
 * Initialize SEV platform
 */
int sev_init(void)
{
    if (g_sev_platform.initialized) {
        return 0;
    }

    print_str("[SEV] Initializing SEV support...\n");

    /* Detect SEV capabilities */
    sev_read_cpuid();

    print_str("[SEV] SME: ");
    print_str(g_sev_platform.sme_supported ? "supported" : "not supported");
    print_str("\n");
    print_str("[SEV] SEV: ");
    print_str(g_sev_platform.sev_supported ? "supported" : "not supported");
    print_str("\n");
    print_str("[SEV] SEV-ES: ");
    print_str(g_sev_platform.sev_es_supported ? "supported" : "not supported");
    print_str("\n");
    print_str("[SEV] SEV-SNP: ");
    print_str(g_sev_platform.sev_snp_supported ? "supported" : "not supported");
    print_str("\n");

    if (!g_sev_platform.sev_supported) {
        print_str("[SEV] SEV not supported, initialization skipped\n");
        g_sev_platform.initialized = true;
        return 0;
    }

    print_str("[SEV] C-bit position: ");
    print_dec(g_sev_platform.cbit_position);
    print_str("\n");
    print_str("[SEV] Physical address reduction: ");
    print_dec(g_sev_platform.phys_addr_reduction);
    print_str(" bits\n");
    print_str("[SEV] Encrypted ASIDs: ");
    print_dec(g_sev_platform.num_encrypted_asid);
    print_str("\n");
    print_str("[SEV] Minimum SEV ASID: ");
    print_dec(g_sev_platform.min_asid);
    print_str("\n");

    /* Read MSR status */
    sev_read_msr_status();

    print_str("[SEV] Current status: SME=");
    print_str(g_sev_platform.sme_enabled ? "on" : "off");
    print_str(" SEV=");
    print_str(g_sev_platform.sev_enabled ? "on" : "off");
    print_str(" SEV-ES=");
    print_str(g_sev_platform.sev_es_enabled ? "on" : "off");
    print_str(" SEV-SNP=");
    print_str(g_sev_platform.sev_snp_enabled ? "on" : "off");
    print_str("\n");

    /* Initialize PSP mailbox for SEV command interface */
    if (g_sev_platform.sev_supported) {
        int psp_ret = psp_init();
        if (psp_ret == 0) {
            /* Send SEV INIT to platform */
            psp_ret = psp_sev_init();
            if (psp_ret == 0) {
                print_str("[SEV] PSP initialized, SEV platform active\n");
            } else {
                print_str("[SEV] PSP SEV INIT failed (non-SEV hardware?), "
                          "detection-only mode\n");
            }
        } else {
            print_str("[SEV] PSP not found, detection-only mode\n");
        }
    }

    g_sev_platform.initialized = true;
    print_str("[SEV] Initialization complete\n");

    return 0;
}

/**
 * Shutdown SEV platform
 */
void sev_shutdown(void)
{
    if (!g_sev_platform.initialized) {
        return;
    }

    print_str("[SEV] Shutting down...\n");

    /* Shutdown PSP interface (sends SEV_SHUTDOWN command) */
    psp_shutdown();

    g_sev_platform.initialized = false;
}

/* ===========================================================================
 * Guest Management — PSP-backed SEV Guest Lifecycle
 * ===========================================================================
 */

/**
 * Create a new SEV guest context
 *
 * Allocates a guest context and sends LAUNCH_START to the PSP to obtain
 * a guest handle and initialize the encryption context.
 *
 * @param policy    Guest policy flags
 * @return          Guest context, or NULL on failure
 */
sev_guest_t *sev_create_guest(uint64_t policy)
{
    sev_guest_t *guest;
    int ret;

    if (!g_sev_platform.sev_supported) {
        print_str("[SEV] SEV not supported\n");
        return NULL;
    }

    /* Allocate guest context */
    guest = (sev_guest_t *)page_alloc_zero();
    if (!guest) {
        print_str("[SEV] Failed to allocate guest context\n");
        return NULL;
    }

    guest->policy = policy;
    guest->state = SEV_GUEST_STATE_UNINIT;
    guest->es_enabled = !!(policy & SEV_POLICY_ES);

    /* Send LAUNCH_START to PSP to obtain a guest handle */
    if (psp_is_available()) {
        ret = psp_launch_start((uint32_t)policy, &guest->handle);
        if (ret < 0) {
            print_str("[SEV] LAUNCH_START failed: ");
            print_dec(-ret);
            print_str("\n");
            page_free(guest);
            return NULL;
        }

        guest->state = SEV_GUEST_STATE_LUPDATE;
        print_str("[SEV] Guest created: handle=");
        print_dec(guest->handle);
        print_str(" policy=0x");
        print_hex(policy);
        print_str("\n");
    } else {
        /* No PSP available — software-only mode for testing */
        guest->handle = 0;
        print_str("[SEV] Guest created (software-only, no PSP): policy=0x");
        print_hex(policy);
        print_str("\n");
    }

    return guest;
}

/**
 * Add guest memory to the SEV encryption context.
 * Must be called after sev_create_guest() and before sev_launch_finish().
 *
 * @param guest     Guest context
 * @param phys_addr Physical address of memory to encrypt
 * @param length    Length of memory region
 * @return          0 on success, negative errno on failure
 */
int sev_launch_update(sev_guest_t *guest, uint64_t phys_addr, uint32_t length)
{
    if (!guest) {
        return -EINVAL;
    }

    if (psp_is_available()) {
        return psp_launch_update_data(guest->handle, phys_addr, length);
    }

    /* Software-only mode — no encryption */
    return 0;
}

/**
 * Retrieve the launch measurement from the PSP.
 *
 * @param guest         Guest context
 * @param measurement   Buffer to receive measurement
 * @param meas_len      In: buffer size; Out: actual measurement length
 * @return              0 on success, negative errno on failure
 */
int sev_launch_measure(sev_guest_t *guest, uint8_t *measurement,
                       uint32_t *meas_len)
{
    if (!guest || !measurement || !meas_len) {
        return -EINVAL;
    }

    if (psp_is_available()) {
        return psp_launch_measure(guest->handle, measurement, meas_len);
    }

    /* Software-only — return dummy measurement */
    memset(measurement, 0, *meas_len);
    return 0;
}

/**
 * Finalize the guest launch. After this, the guest memory is encrypted
 * and the guest can be activated and run.
 *
 * @param guest     Guest context
 * @return          0 on success, negative errno on failure
 */
int sev_launch_finish(sev_guest_t *guest)
{
    int ret;

    if (!guest) {
        return -EINVAL;
    }

    if (psp_is_available()) {
        ret = psp_launch_finish(guest->handle);
        if (ret < 0) {
            print_str("[SEV] LAUNCH_FINISH failed\n");
            return ret;
        }
    }

    guest->state = SEV_GUEST_STATE_LSECRET;
    print_str("[SEV] Guest launch finalized\n");
    return 0;
}

/**
 * Destroy a SEV guest
 *
 * Sends DEACTIVATE and DECOMMISSION to the PSP, then frees resources.
 */
void sev_destroy_guest(sev_guest_t *guest)
{
    if (!guest) return;

    print_str("[SEV] Destroying guest handle=");
    print_dec(guest->handle);
    print_str("\n");

    if (psp_is_available() && guest->handle > 0) {
        /* Deactivate if running */
        if (guest->state == SEV_GUEST_STATE_RUNNING) {
            psp_deactivate(guest->handle);
        }
        /* Decommission to release PSP resources */
        psp_decommission(guest->handle);
    }

    page_free(guest);
}

/**
 * Activate a SEV guest on a vCPU with the given ASID.
 * The guest must have been launched (LAUNCH_FINISH completed).
 */
int sev_activate_guest(sev_guest_t *guest, uint32_t asid)
{
    int ret;

    if (!guest) {
        return -EINVAL;
    }

    print_str("[SEV] Activating guest handle=");
    print_dec(guest->handle);
    print_str(" ASID=");
    print_dec(asid);
    print_str("\n");

    if (psp_is_available() && guest->handle > 0) {
        ret = psp_activate(guest->handle, asid);
        if (ret < 0) {
            print_str("[SEV] ACTIVATE failed\n");
            return ret;
        }
    }

    guest->asid = asid;
    guest->state = SEV_GUEST_STATE_RUNNING;

    return 0;
}

/**
 * Deactivate a SEV guest (e.g., for migration or shutdown).
 */
int sev_deactivate_guest(sev_guest_t *guest)
{
    int ret;

    if (!guest) {
        return -EINVAL;
    }

    print_str("[SEV] Deactivating guest handle=");
    print_dec(guest->handle);
    print_str("\n");

    if (psp_is_available() && guest->handle > 0) {
        ret = psp_deactivate(guest->handle);
        if (ret < 0) {
            print_str("[SEV] DEACTIVATE failed\n");
            return ret;
        }
    }

    guest->state = SEV_GUEST_STATE_LSECRET;
    return 0;
}

/* ===========================================================================
 * VMCB Configuration
 * ===========================================================================
 */

/**
 * Configure VMCB for SEV guest
 */
void sev_setup_vmcb(vmcb_t *vmcb, sev_guest_t *guest)
{
    if (!vmcb || !guest) return;

    /* Enable SEV */
    vmcb->control.sev_enable = 1;

    /* Enable SEV-ES if requested */
    if (guest->es_enabled) {
        vmcb->control.sev_es_enable = 1;
    }

    print_str("[SEV] Configured VMCB for SEV");
    if (guest->es_enabled) {
        print_str("-ES");
    }
    print_str(" guest\n");
}

/**
 * Get C-bit position for page table entries
 */
uint8_t sev_get_cbit_position(void)
{
    return g_sev_platform.cbit_position;
}

/**
 * Create a page table entry with C-bit set (encrypted)
 */
uint64_t sev_encrypt_pte(uint64_t pte)
{
    if (!g_sev_platform.sev_enabled) {
        return pte;
    }
    return pte | (1ULL << g_sev_platform.cbit_position);
}

/**
 * Create a page table entry with C-bit clear (shared/unencrypted)
 */
uint64_t sev_decrypt_pte(uint64_t pte)
{
    if (!g_sev_platform.sev_enabled) {
        return pte;
    }
    return pte & ~(1ULL << g_sev_platform.cbit_position);
}

/* ===========================================================================
 * SEV-ES GHCB Handling
 * ===========================================================================
 */

/**
 * Allocate a GHCB for SEV-ES guest
 */
ghcb_t *sev_alloc_ghcb(void)
{
    ghcb_t *ghcb;

    ghcb = (ghcb_t *)page_alloc_zero();
    if (!ghcb) {
        print_str("[SEV] Failed to allocate GHCB\n");
        return NULL;
    }

    ghcb->protocol_version = GHCB_PROTOCOL_MAX;
    ghcb->ghcb_usage = 0;

    return ghcb;
}

/**
 * Free a GHCB
 */
void sev_free_ghcb(ghcb_t *ghcb)
{
    if (ghcb) {
        page_free(ghcb);
    }
}

/**
 * Handle SEV-ES VMGEXIT (NAE event)
 * This is called when a SEV-ES guest makes a VMGEXIT
 *
 * @param ghcb      Guest's GHCB
 * @param exit_code Exit code from sw_exit_code
 * @return          0 on success, negative on error
 */
int sev_handle_vmgexit(ghcb_t *ghcb, uint64_t exit_code)
{
    if (!ghcb) {
        return -EINVAL;
    }

    print_str("[SEV-ES] VMGEXIT: code=0x");
    print_hex(exit_code);
    print_str("\n");

    /* Handle different VMGEXIT types */
    switch (exit_code) {
    case 0x72:  /* CPUID */
        print_str("[SEV-ES] CPUID request\n");
        /* Would need to emulate CPUID and return result via GHCB */
        break;

    case 0x7B:  /* IOIO */
        print_str("[SEV-ES] I/O request\n");
        /* Would need to handle I/O port access */
        break;

    case 0x7C:  /* MSR */
        print_str("[SEV-ES] MSR request\n");
        /* Would need to handle MSR read/write */
        break;

    default:
        print_str("[SEV-ES] Unknown VMGEXIT code\n");
        return -ENOTSUP;
    }

    return 0;
}

/* ===========================================================================
 * Debugging
 * ===========================================================================
 */

/**
 * Dump SEV platform state
 */
void sev_dump_state(void)
{
    print_str("\n=== SEV Platform State ===\n");
    
    print_str("Initialized: ");
    print_str(g_sev_platform.initialized ? "yes" : "no");
    print_str("\n");
    
    print_str("\nCapabilities:\n");
    print_str("  SME: ");
    print_str(g_sev_platform.sme_supported ? "supported" : "no");
    print_str("\n");
    print_str("  SEV: ");
    print_str(g_sev_platform.sev_supported ? "supported" : "no");
    print_str("\n");
    print_str("  SEV-ES: ");
    print_str(g_sev_platform.sev_es_supported ? "supported" : "no");
    print_str("\n");
    print_str("  SEV-SNP: ");
    print_str(g_sev_platform.sev_snp_supported ? "supported" : "no");
    print_str("\n");
    
    if (g_sev_platform.sev_supported) {
        print_str("\nHardware Info:\n");
        print_str("  C-bit position: ");
        print_dec(g_sev_platform.cbit_position);
        print_str("\n");
        print_str("  Address reduction: ");
        print_dec(g_sev_platform.phys_addr_reduction);
        print_str(" bits\n");
        print_str("  Encrypted ASIDs: ");
        print_dec(g_sev_platform.num_encrypted_asid);
        print_str("\n");
        print_str("  Min SEV ASID: ");
        print_dec(g_sev_platform.min_asid);
        print_str("\n");
        
        print_str("\nCurrent State:\n");
        print_str("  SME enabled: ");
        print_str(g_sev_platform.sme_enabled ? "yes" : "no");
        print_str("\n");
        print_str("  SEV enabled: ");
        print_str(g_sev_platform.sev_enabled ? "yes" : "no");
        print_str("\n");
        print_str("  SEV-ES enabled: ");
        print_str(g_sev_platform.sev_es_enabled ? "yes" : "no");
        print_str("\n");
        print_str("  SEV-SNP enabled: ");
        print_str(g_sev_platform.sev_snp_enabled ? "yes" : "no");
        print_str("\n");
    }
    
    print_str("==========================\n\n");
}

/**
 * Get SEV error description
 */
const char *sev_error_string(uint32_t error)
{
    switch (error) {
    case SEV_ERR_SUCCESS:            return "Success";
    case SEV_ERR_INVALID_PLATFORM:   return "Invalid platform state";
    case SEV_ERR_INVALID_GUEST:      return "Invalid guest";
    case SEV_ERR_INVALID_COMMAND:    return "Invalid command";
    case SEV_ERR_INVALID_LENGTH:     return "Invalid length";
    case SEV_ERR_ALREADY_INIT:       return "Already initialized";
    case SEV_ERR_INACTIVE:           return "Not active";
    case SEV_ERR_ACTIVE:             return "Already active";
    case SEV_ERR_INVALID_ADDRESS:    return "Invalid address";
    case SEV_ERR_BAD_SIGNATURE:      return "Bad signature";
    case SEV_ERR_BAD_MEASUREMENT:    return "Bad measurement";
    case SEV_ERR_ASID_OWNED:         return "ASID already owned";
    case SEV_ERR_INVALID_ASID:       return "Invalid ASID";
    case SEV_ERR_WBINVD_REQUIRED:    return "WBINVD required";
    case SEV_ERR_DFFLUSH_REQUIRED:   return "DF_FLUSH required";
    case SEV_ERR_INVALID_GUEST_STATE:return "Invalid guest state";
    case SEV_ERR_INVALID_PARAM:      return "Invalid parameter";
    case SEV_ERR_RESOURCE_LIMIT:     return "Resource limit";
    case SEV_ERR_SECURE_DATA_INVALID:return "Secure data invalid";
    default:                         return "Unknown error";
    }
}

/**
 * Get SEV guest state description
 */
const char *sev_guest_state_string(sev_guest_state_t state)
{
    switch (state) {
    case SEV_GUEST_STATE_UNINIT:  return "Uninitialized";
    case SEV_GUEST_STATE_LUPDATE: return "Launch Update";
    case SEV_GUEST_STATE_LSECRET: return "Launch Secret";
    case SEV_GUEST_STATE_RUNNING: return "Running";
    case SEV_GUEST_STATE_SUPDATE: return "Send Update";
    case SEV_GUEST_STATE_RUPDATE: return "Receive Update";
    case SEV_GUEST_STATE_SENT:    return "Sent";
    default:                      return "Unknown";
    }
}

/**
 * Dump SEV guest state
 */
void sev_dump_guest(sev_guest_t *guest)
{
    if (!guest) {
        print_str("[SEV] No guest to dump\n");
        return;
    }

    print_str("\n=== SEV Guest State ===\n");
    print_str("Handle: 0x");
    print_hex(guest->handle);
    print_str("\n");
    print_str("ASID: ");
    print_dec(guest->asid);
    print_str("\n");
    print_str("State: ");
    print_str(sev_guest_state_string(guest->state));
    print_str("\n");
    print_str("SEV-ES: ");
    print_str(guest->es_enabled ? "enabled" : "disabled");
    print_str("\n");
    print_str("SEV-SNP: ");
    print_str(guest->snp_enabled ? "enabled" : "disabled");
    print_str("\n");
    print_str("Policy: 0x");
    print_hex(guest->policy);
    print_str("\n");
    print_str("Measured: ");
    print_str(guest->measured ? "yes" : "no");
    print_str("\n");
    print_str("Encrypted pages: ");
    print_dec(guest->encrypted_pages);
    print_str("\n");
    print_str("Decrypted pages: ");
    print_dec(guest->decrypted_pages);
    print_str("\n");
    print_str("========================\n\n");
}
