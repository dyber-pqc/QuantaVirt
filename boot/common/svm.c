/* ===========================================================================
 * QuantaVirt Hypervisor - AMD SVM Implementation
 * File: boot/common/svm.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/cpu.h>
#include <boot/svm.h>
#include <boot/npt.h>
#include <boot/vmexit.h>
#include <boot/print.h>
#include <boot/page_alloc.h>
#include <boot/memory.h>
#include <boot/guest_cpu_policy.h>
#include <boot/guest_fpu.h>
#include <boot/svm_nested.h>
#include <side_channel/side_channel.h>

/* Assembly routine for VMRUN - defined in svm_asm.asm */
extern uint64_t svm_vmrun_asm(svm_vcpu_t *vcpu);

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static svm_state_t g_svm_state = {0};

/* Page that VMSAVE/VMLOAD keep the host's FS/GS/TR/LDTR, KernelGsBase,
 * STAR/LSTAR/CSTAR/SFMASK and SYSENTER_* in while a guest runs. Read by
 * svm_vmrun_asm (svm_asm.asm); 0 until svm_alloc_structures() runs. */
uint64_t g_svm_host_vmsave_pa = 0;

/* ===========================================================================
 * MSR permission map
 * ===========================================================================
 * The MSRPM starts all ones: every RDMSR/WRMSR exits to handle_exit_msr()
 * (vmexit.c), which emulates an allow-list and injects #GP for the rest.
 *
 * Only MSRs whose guest value lives in the VMCB and is swapped on every
 * entry and exit are passed through. VMRUN/#VMEXIT swap EFER, CR*, DR6/7,
 * the ES/CS/SS/DS segments and G_PAT; svm_vmrun_asm adds VMLOAD/VMSAVE,
 * which swap exactly the MSRs below. Their architectural checks (canonical
 * addresses) are done by the CPU on WRMSR, as on bare metal. Everything the
 * VMCB does not hold (TSC_AUX, SPEC_CTRL, PAT without NPT, MTRRs, APIC,
 * the AMD SVM MSRs VM_CR/VM_HSAVE_PA, ...) stays intercepted, so a guest
 * can neither read nor change host values.
 */
static const uint32_t g_svm_msr_passthrough[] = {
    0xC0000100,     /* FS_BASE          - VMCB fs.base        (VMLOAD/VMSAVE) */
    0xC0000101,     /* GS_BASE          - VMCB gs.base        (VMLOAD/VMSAVE) */
    0xC0000102,     /* KERNEL_GS_BASE   - VMCB kernel_gs_base (VMLOAD/VMSAVE) */
    0xC0000081,     /* STAR             - VMCB star           (VMLOAD/VMSAVE) */
    0xC0000082,     /* LSTAR            - VMCB lstar          (VMLOAD/VMSAVE) */
    0xC0000083,     /* CSTAR            - VMCB cstar          (VMLOAD/VMSAVE) */
    0xC0000084,     /* SFMASK           - VMCB sfmask         (VMLOAD/VMSAVE) */
    0x00000174,     /* SYSENTER_CS      - VMCB sysenter_cs    (VMLOAD/VMSAVE) */
    0x00000175,     /* SYSENTER_ESP     - VMCB sysenter_esp   (VMLOAD/VMSAVE) */
    0x00000176,     /* SYSENTER_EIP     - VMCB sysenter_eip   (VMLOAD/VMSAVE) */
};

/**
 * svm_msrpm_set - Set the read and write intercept bits for one MSR
 *
 * MSRPM layout (AMD APM vol. 2, 15.11): 2 bits per MSR, bit 2n = read,
 * bit 2n+1 = write, in three 2 KB vectors:
 *   0x000-0x7FF  MSRs 0x00000000-0x00001FFF
 *   0x800-0xFFF  MSRs 0xC0000000-0xC0001FFF
 *   0x1000-0x17FF MSRs 0xC0010000-0xC0011FFF
 * MSRs outside these ranges always exit.
 */
static void svm_msrpm_set(uint8_t *msrpm, uint32_t msr, bool rd, bool wr)
{
    uint32_t base;
    uint32_t off;

    if (msr <= 0x1FFF) {
        base = 0x000;
        off = msr;
    } else if (msr >= 0xC0000000 && msr <= 0xC0001FFF) {
        base = 0x800;
        off = msr - 0xC0000000;
    } else if (msr >= 0xC0010000 && msr <= 0xC0011FFF) {
        base = 0x1000;
        off = msr - 0xC0010000;
    } else {
        return;
    }

    uint8_t *byte = &msrpm[base + (off * 2) / 8];
    uint8_t shift = (uint8_t)((off * 2) % 8);

    *byte = (uint8_t)((*byte & ~(3u << shift)) |
                      ((rd ? 1u : 0u) << shift) |
                      ((wr ? 1u : 0u) << (shift + 1)));
}

/* ===========================================================================
 * Internal Helper Functions
 * ===========================================================================
 */

/**
 * Check if SVM is supported and available
 */
static int svm_check_support(void)
{
    cpuid_regs_t regs;
    uint64_t vm_cr;

    /* Check CPUID for SVM support (CPUID.80000001h:ECX.SVM[bit 2]) */
    cpuid(0x80000001, 0, &regs);
    if (!(regs.ecx & BIT(2))) {
        kprintf("SVM: Not supported by CPU\n");
        return -ENOTSUP;
    }

    /* Check VM_CR MSR for SVM lock */
    vm_cr = rdmsr(MSR_AMD_VM_CR);
    if (vm_cr & VM_CR_SVMDIS) {
        /* Check if lock is set (cannot enable SVM) */
        if (vm_cr & VM_CR_LOCK) {
            kprintf("SVM: Disabled and locked by BIOS\n");
            return -EBUSY;
        }
        kprintf("SVM: Disabled but not locked\n");
    }

    kprintf("SVM: Supported and available\n");
    return 0;
}

/**
 * Detect SVM hardware features
 */
static void svm_detect_features(void)
{
    cpuid_regs_t regs;

    /* Get SVM features from CPUID.8000000Ah */
    cpuid(0x8000000A, 0, &regs);

    g_svm_state.svm_revision = regs.eax & 0xFF;
    g_svm_state.nasid = regs.ebx;
    g_svm_state.features = regs.edx;

    /* Decode feature flags */
    g_svm_state.has_npt = !!(regs.edx & BIT(0));           /* Nested Page Tables */
    g_svm_state.has_nrip = !!(regs.edx & BIT(3));          /* Next RIP save */
    g_svm_state.has_vmcb_clean = !!(regs.edx & BIT(5));    /* VMCB clean bits */
    g_svm_state.has_flush_asid = !!(regs.edx & BIT(6));    /* Flush by ASID */
    g_svm_state.has_decode_assists = !!(regs.edx & BIT(7));/* Decode assists */
    g_svm_state.has_pause_filter = !!(regs.edx & BIT(10)); /* Pause filtering */
    g_svm_state.has_avic = !!(regs.edx & BIT(13));         /* AVIC support */
    g_svm_state.has_vgif = !!(regs.edx & BIT(16));         /* Virtual GIF */
    g_svm_state.has_vnmi = !!(regs.edx & BIT(25));         /* Virtual NMI */

    kprintf("SVM: Revision %u, %u ASIDs available\n",
            g_svm_state.svm_revision, g_svm_state.nasid);
    kprintf("SVM: Features: NPT=%d NRIP=%d VMCB_CLEAN=%d AVIC=%d VGIF=%d\n",
            g_svm_state.has_npt, g_svm_state.has_nrip,
            g_svm_state.has_vmcb_clean, g_svm_state.has_avic,
            g_svm_state.has_vgif);
}

/**
 * Allocate SVM data structures
 */
static int svm_alloc_structures(void)
{
    uint64_t addr;

    /* Allocate host save area (4KB, page-aligned) */
    addr = page_alloc();
    if (!addr) {
        kprintf("SVM: Failed to allocate host save area\n");
        return -ENOMEM;
    }
    g_svm_state.host_save = (svm_host_save_t *)addr;
    g_svm_state.host_save_pa = addr;
    memset(g_svm_state.host_save, 0, SVM_HOST_SAVE_SIZE);

    /* Allocate IOPM (12KB = 3 pages) */
    addr = page_alloc_contiguous(3);
    if (!addr) {
        page_free((void *)(uintptr_t)g_svm_state.host_save_pa);
        kprintf("SVM: Failed to allocate IOPM\n");
        return -ENOMEM;
    }
    g_svm_state.iopm = (void *)addr;
    g_svm_state.iopm_pa = addr;
    /* Initialize IOPM: all 1s means intercept all I/O */
    memset(g_svm_state.iopm, 0xFF, SVM_IOPM_SIZE);

    /* Allocate MSRPM (8KB = 2 pages) */
    addr = page_alloc_contiguous(2);
    if (!addr) {
        page_free((void *)(uintptr_t)g_svm_state.host_save_pa);
        page_free_contiguous(g_svm_state.iopm, 3);
        kprintf("SVM: Failed to allocate MSRPM\n");
        return -ENOMEM;
    }
    g_svm_state.msrpm = (void *)addr;
    g_svm_state.msrpm_pa = addr;
    /* Initialize MSRPM: all 1s means intercept all MSRs, then pass
     * through the VMLOAD/VMSAVE-swapped ones (see g_svm_msr_passthrough) */
    memset(g_svm_state.msrpm, 0xFF, SVM_MSRPM_SIZE);
    for (size_t i = 0; i < ARRAY_SIZE(g_svm_msr_passthrough); i++)
        svm_msrpm_set((uint8_t *)g_svm_state.msrpm,
                      g_svm_msr_passthrough[i], false, false);

    /* Host VMSAVE area (4KB, page-aligned) */
    addr = page_alloc();
    if (!addr) {
        page_free((void *)(uintptr_t)g_svm_state.host_save_pa);
        page_free_contiguous((void *)(uintptr_t)g_svm_state.iopm_pa, 3);
        page_free_contiguous((void *)(uintptr_t)g_svm_state.msrpm_pa, 2);
        kprintf("SVM: Failed to allocate host VMSAVE area\n");
        return -ENOMEM;
    }
    memset((void *)(uintptr_t)addr, 0, PAGE_SIZE);
    g_svm_host_vmsave_pa = addr;

    kprintf("SVM: Host save area at 0x%llx\n", (unsigned long long)g_svm_state.host_save_pa);
    kprintf("SVM: IOPM at 0x%llx, MSRPM at 0x%llx\n",
            (unsigned long long)g_svm_state.iopm_pa,
            (unsigned long long)g_svm_state.msrpm_pa);

    return 0;
}

/**
 * Enable SVM in hardware
 */
static int svm_enable_hardware(void)
{
    uint64_t efer;

    /* Enable SVME in EFER */
    efer = rdmsr(MSR_EFER);
    efer |= EFER_SVME;
    wrmsr(MSR_EFER, efer);

    /* Verify SVME is set */
    efer = rdmsr(MSR_EFER);
    if (!(efer & EFER_SVME)) {
        kprintf("SVM: Failed to enable EFER.SVME\n");
        return -EIO;
    }

    /* Set host save area physical address */
    wrmsr(MSR_AMD_VM_HSAVE_PA, g_svm_state.host_save_pa);

    kprintf("SVM: Hardware enabled (EFER.SVME=1)\n");
    return 0;
}

/**
 * Allocate an ASID for a new vCPU
 */
static uint32_t svm_alloc_asid(void)
{
    uint32_t asid;

    /* Simple round-robin ASID allocation */
    asid = g_svm_state.next_asid;
    g_svm_state.next_asid++;

    /* Wrap around (ASID 0 is reserved for host) */
    if (g_svm_state.next_asid >= g_svm_state.nasid) {
        g_svm_state.next_asid = 1;
    }

    return asid;
}

uint32_t svm_asid_alloc(void)
{
    return svm_alloc_asid();
}

/* ===========================================================================
 * VMCB Initialization
 * ===========================================================================
 */

/**
 * Initialize VMCB with default values for real-mode guest
 */
void svm_vmcb_init(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb;
    
    if (!vcpu || !vcpu->vmcb) {
        return;
    }
    
    vmcb = vcpu->vmcb;

    /* Clear entire VMCB */
    memset(vmcb, 0, sizeof(vmcb_t));

    /* Keep nested paging for a vCPU created with NPT. (Clearing it here made
     * the NPT test guest run on host physical memory with no NPT at all.) */
    if (vcpu->npt && vcpu->use_npt) {
        vmcb->control.np_enable = 1;
        vmcb->control.n_cr3 = npt_get_cr3(vcpu->npt);
    }

    /* Set up control area intercepts */
    vmcb->control.intercept_cr = 0;  /* No CR intercepts */
    vmcb->control.intercept_dr = 0;  /* No DR intercepts */
    vmcb->control.intercept_exceptions = 0;

    /* Intercept key instructions. MSR: every RDMSR/WRMSR not passed
     * through in the MSRPM exits to handle_exit_msr(). */
    vmcb->control.intercept_misc1 = SVM_INTERCEPT_HLT |
                                    SVM_INTERCEPT_CPUID |
                                    SVM_INTERCEPT_IOIO |       /* Enable I/O interception */
                                    SVM_INTERCEPT_MSR |
                                    SVM_INTERCEPT_INVLPGA |
                                    SVM_INTERCEPT_SHUTDOWN;

    /* The guest's EFER.SVME must be 1 for VMRUN, so without intercepts the
     * guest could run the SVM instructions itself: CLGI/STGI change the
     * host's GIF, VMLOAD/VMSAVE read and write state at a physical address
     * of its choosing, SKINIT reinitialises the CPU. SVM is hidden from
     * guests (CPUID), so all of them get #UD (svm_handle_exit).
     * XSETBV: validated and kept per vCPU (handle_exit_xsetbv).
     * RDTSCP: returns the guest's TSC_AUX, which is not in the VMCB
     * (svm_vmrun also loads it into the register, for RDPID). */
    vmcb->control.intercept_misc2 = SVM_INTERCEPT_VMRUN |
                                    SVM_INTERCEPT_VMMCALL |
                                    SVM_INTERCEPT_VMLOAD |
                                    SVM_INTERCEPT_VMSAVE |
                                    SVM_INTERCEPT_STGI |
                                    SVM_INTERCEPT_CLGI |
                                    SVM_INTERCEPT_SKINIT |
                                    SVM_INTERCEPT_XSETBV |
                                    SVM_INTERCEPT_RDTSCP;

    /* Set permission map addresses */
    vmcb->control.iopm_base_pa = g_svm_state.iopm_pa;
    vmcb->control.msrpm_base_pa = g_svm_state.msrpm_pa;

    /* Set guest ASID */
    vmcb->control.guest_asid = vcpu->asid;

    /* Flush TLB on first VMRUN to avoid stale ASID entries */
    vmcb->control.tlb_control = 1;  /* Flush entire TLB */

    /* Set up state save area for real mode */
    /* CS segment */
    vmcb->state.cs.selector = 0;
    vmcb->state.cs.base = 0;
    vmcb->state.cs.limit = 0xFFFF;
    vmcb->state.cs.attrib = 0x9B;  /* Present, DPL=0, Code, Readable */

    /* DS segment */
    vmcb->state.ds.selector = 0;
    vmcb->state.ds.base = 0;
    vmcb->state.ds.limit = 0xFFFF;
    vmcb->state.ds.attrib = 0x93;  /* Present, DPL=0, Data, Writable */

    /* Other data segments same as DS */
    vmcb->state.es = vmcb->state.ds;
    vmcb->state.ss = vmcb->state.ds;
    vmcb->state.fs = vmcb->state.ds;
    vmcb->state.gs = vmcb->state.ds;

    /* TR and LDTR are loaded by VMLOAD (svm_vmrun_asm): give them the
     * reset state (TR: busy TSS, LDTR: LDT, both limit 0xFFFF). */
    vmcb->state.tr.selector = 0;
    vmcb->state.tr.base = 0;
    vmcb->state.tr.limit = 0xFFFF;
    vmcb->state.tr.attrib = 0x8B;
    vmcb->state.ldtr.selector = 0;
    vmcb->state.ldtr.base = 0;
    vmcb->state.ldtr.limit = 0xFFFF;
    vmcb->state.ldtr.attrib = 0x82;

    /* GDT and IDT */
    vmcb->state.gdtr.base = 0;
    vmcb->state.gdtr.limit = 0xFFFF;
    vmcb->state.idtr.base = 0;
    vmcb->state.idtr.limit = 0xFFFF;

    /* Control registers for real mode */
    vmcb->state.cr0 = 0x60000010;  /* CD=1, NW=1, ET=1 */
    vmcb->state.cr3 = 0;
    vmcb->state.cr4 = 0;

    /* RFLAGS - interrupts disabled */
    vmcb->state.rflags = 0x202;

    /* EFER - SVME must be set for guest (VMRUN requires it). The guest
     * never sees it: handle_exit_msr() hides it on RDMSR and refuses it on
     * WRMSR. */
    vmcb->state.efer = EFER_SVME;

    /* Guest PAT (used with NPT): power-on value */
    vmcb->state.g_pat = GCP_PAT_DEFAULT;
    vcpu->msr_pat = GCP_PAT_DEFAULT;

    /* Initial instruction pointer */
    vmcb->state.rip = 0x7C00;  /* Boot sector entry */
    vmcb->state.rsp = 0x7C00;

    /* Debug registers */
    vmcb->state.dr6 = 0xFFFF0FF0;
    vmcb->state.dr7 = 0x400;

    /* CPL */
    vmcb->state.cpl = 0;
}

/* ===========================================================================
 * Public API Implementation
 * ===========================================================================
 */

int svm_init(void)
{
    int ret;

    if (g_svm_state.initialized) {
        kprintf("SVM: Already initialized\n");
        return 0;
    }

    kprintf("SVM: Initializing AMD SVM support...\n");

    /* Check CPU support */
    ret = svm_check_support();
    if (ret < 0) {
        return ret;
    }

    /* Detect features */
    svm_detect_features();

    /* Allocate data structures */
    ret = svm_alloc_structures();
    if (ret < 0) {
        return ret;
    }

    /* Enable hardware */
    ret = svm_enable_hardware();
    if (ret < 0) {
        /* Clean up on failure */
        page_free((void *)(uintptr_t)g_svm_state.host_save_pa);
        page_free_contiguous((void *)(uintptr_t)g_svm_state.iopm_pa, 3);
        page_free_contiguous((void *)(uintptr_t)g_svm_state.msrpm_pa, 2);
        page_free((void *)(uintptr_t)g_svm_host_vmsave_pa);
        g_svm_host_vmsave_pa = 0;
        return ret;
    }

    g_svm_state.initialized = true;
    g_svm_state.enabled = true;
    g_svm_state.next_asid = 1;  /* ASID 0 is reserved */

    kprintf("SVM: Initialization complete\n");
    return 0;
}

void svm_shutdown(void)
{
    uint64_t efer;

    if (!g_svm_state.initialized) {
        return;
    }

    /* Disable SVME in EFER */
    efer = rdmsr(MSR_EFER);
    efer &= ~EFER_SVME;
    wrmsr(MSR_EFER, efer);

    /* Free allocated memory */
    if (g_svm_state.host_save_pa) {
        page_free((void *)(uintptr_t)g_svm_state.host_save_pa);
    }
    if (g_svm_state.iopm_pa) {
        page_free_contiguous((void *)(uintptr_t)g_svm_state.iopm_pa, 3);
    }
    if (g_svm_state.msrpm_pa) {
        page_free_contiguous((void *)(uintptr_t)g_svm_state.msrpm_pa, 2);
    }
    if (g_svm_host_vmsave_pa) {
        page_free((void *)(uintptr_t)g_svm_host_vmsave_pa);
        g_svm_host_vmsave_pa = 0;
    }

    memset(&g_svm_state, 0, sizeof(g_svm_state));
    kprintf("SVM: Shutdown complete\n");
}

bool svm_is_enabled(void)
{
    return g_svm_state.initialized && g_svm_state.enabled;
}

const svm_state_t *svm_get_state(void)
{
    return &g_svm_state;
}

/* vCPU slots. A destroyed vCPU's slot is reused; its id is the slot index,
 * so the ids of live vCPUs are unique. */
#define SVM_MAX_VCPUS 16
static svm_vcpu_t g_svm_vcpu_storage[SVM_MAX_VCPUS];
static bool g_svm_vcpu_in_use[SVM_MAX_VCPUS];

svm_vcpu_t *svm_vcpu_create(void)
{
    svm_vcpu_t *vcpu;
    uint64_t vmcb_addr;
    uint32_t slot;

    if (!g_svm_state.initialized) {
        kprintf("SVM: Cannot create vCPU - SVM not initialized\n");
        return NULL;
    }

    for (slot = 0; slot < SVM_MAX_VCPUS && g_svm_vcpu_in_use[slot]; slot++)
        ;
    if (slot == SVM_MAX_VCPUS) {
        kprintf("SVM: Maximum vCPU count reached\n");
        return NULL;
    }

    vcpu = &g_svm_vcpu_storage[slot];
    memset(vcpu, 0, sizeof(svm_vcpu_t));

    /* Allocate VMCB (4KB, page-aligned) */
    vmcb_addr = page_alloc();
    if (!vmcb_addr) {
        kprintf("SVM: Failed to allocate VMCB\n");
        return NULL;
    }
    vcpu->vmcb = (vmcb_t *)vmcb_addr;
    vcpu->vmcb_pa = vmcb_addr;

    /* Assign ASID */
    vcpu->asid = svm_alloc_asid();

    /* Initialize VMCB */
    svm_vmcb_init(vcpu);

    vcpu->vcpu_id = slot;
    g_svm_vcpu_in_use[slot] = true;

    kprintf("SVM: vCPU %u created with ASID %u, VMCB at 0x%llx\n",
            vcpu->vcpu_id, vcpu->asid, (unsigned long long)vcpu->vmcb_pa);

    return vcpu;
}

void svm_vcpu_destroy(svm_vcpu_t *vcpu)
{
    if (!vcpu) {
        return;
    }

    /* Nested SVM state first: it points vcpu->vmcb back at VMCB01. */
    nsvm_free(vcpu);

    /* A later vCPU may reuse this address: make its first entry IBPB */
    mitigations_forget_guest(vcpu);

    guest_fpu_free(vcpu->fpu_area);
    vcpu->fpu_area = NULL;

    /* Free NPT context if present */
    if (vcpu->npt) {
        npt_destroy_context(vcpu->npt);
        vcpu->npt = NULL;
    }

    if (vcpu->vmcb_pa) {
        page_free((void *)(uintptr_t)vcpu->vmcb_pa);
        vcpu->vmcb = NULL;
        vcpu->vmcb_pa = 0;
    }

    kprintf("SVM: vCPU %u destroyed\n", vcpu->vcpu_id);

    if (vcpu >= g_svm_vcpu_storage && vcpu < g_svm_vcpu_storage + SVM_MAX_VCPUS)
        g_svm_vcpu_in_use[vcpu - g_svm_vcpu_storage] = false;
}

int svm_vcpu_enable_npt(svm_vcpu_t *vcpu, uint32_t guest_mem_kb)
{
    npt_context_t *npt_ctx;
    uint64_t guest_mem_bytes;
    int ret;
    
    if (!vcpu || !vcpu->vmcb) {
        return -EINVAL;
    }
    
    /* Check if hardware NPT is available */
    if (!g_svm_state.has_npt) {
        kprintf("SVM: NPT not available in hardware\n");
        return -ENOTSUP;
    }
    
    /* Initialize NPT subsystem if not done */
    ret = npt_init();
    if (ret < 0) {
        return ret;
    }
    
    guest_mem_bytes = (uint64_t)guest_mem_kb * 1024;
    
    /* Create NPT context */
    npt_ctx = npt_create_context(guest_mem_bytes);
    if (!npt_ctx) {
        kprintf("SVM: Failed to create NPT context\n");
        return -ENOMEM;
    }
    
    /* Set up identity mapping for guest memory */
    ret = npt_setup_identity_map(npt_ctx);
    if (ret < 0) {
        kprintf("SVM: Failed to setup NPT identity mapping\n");
        npt_destroy_context(npt_ctx);
        return ret;
    }
    
    /* Attach to vCPU */
    vcpu->npt = npt_ctx;
    vcpu->use_npt = true;
    
    /* Enable NPT in VMCB */
    vcpu->vmcb->control.np_enable = 1;
    vcpu->vmcb->control.n_cr3 = npt_get_cr3(npt_ctx);
    
    /* Mark VMCB clean bits as dirty for NP fields */
    vcpu->vmcb->control.vmcb_clean &= ~VMCB_CLEAN_NP;
    
    kprintf("SVM: NPT enabled for vCPU %u, nCR3=0x%llx\n",
            vcpu->vcpu_id,
            (unsigned long long)vcpu->vmcb->control.n_cr3);
    
    return 0;
}

svm_vcpu_t *svm_vcpu_create_with_npt(uint32_t guest_mem_kb)
{
    svm_vcpu_t *vcpu;
    int ret;
    
    /* First create the basic vCPU */
    vcpu = svm_vcpu_create();
    if (!vcpu) {
        return NULL;
    }
    
    /* Enable NPT if hardware supports it */
    if (g_svm_state.has_npt) {
        ret = svm_vcpu_enable_npt(vcpu, guest_mem_kb);
        if (ret < 0) {
            kprintf("SVM: Warning - NPT setup failed, continuing without NPT\n");
            /* Continue without NPT - will use shadow paging or identity map */
        }
    } else {
        kprintf("SVM: Hardware NPT not available\n");
    }
    
    return vcpu;
}

svm_vcpu_t *svm_vcpu_create_ap(svm_vcpu_t *bsp)
{
    svm_vcpu_t *ap;

    if (!bsp)
        return NULL;

    /* Create a basic vCPU */
    ap = svm_vcpu_create();
    if (!ap)
        return NULL;

    /* Share BSP's NPT — AP uses the same guest physical memory */
    if (bsp->npt && bsp->use_npt) {
        ap->npt = bsp->npt;
        ap->use_npt = true;
        ap->vmcb->control.np_enable = 1;
        ap->vmcb->control.n_cr3 = bsp->vmcb->control.n_cr3;
    }

    /* Copy BSP's intercept configuration */
    ap->vmcb->control.intercept_cr = bsp->vmcb->control.intercept_cr;
    ap->vmcb->control.intercept_dr = bsp->vmcb->control.intercept_dr;
    ap->vmcb->control.intercept_misc1 = bsp->vmcb->control.intercept_misc1;
    ap->vmcb->control.intercept_misc2 = bsp->vmcb->control.intercept_misc2;

    /* AP starts in real mode (will be configured when SIPI arrives) */
    ap->vmcb->state.cr0 = 0x10;  /* Real mode, ET set */
    ap->vmcb->state.rflags = 0x02;

    /* Nested SVM is per VM: every vCPU of a VM that has it gets it. */
    if (bsp->nested && nsvm_enable(ap) != 0)
        kprintf("SVM: AP vCPU %u: nested SVM could not be enabled\n",
                ap->vcpu_id);

    return ap;
}

void svm_dump_state(void)
{
    kprintf("=== SVM Global State ===\n");
    kprintf("Initialized: %d\n", g_svm_state.initialized);
    kprintf("Enabled:     %d\n", g_svm_state.enabled);
    kprintf("Host Save:   0x%llx\n", (unsigned long long)g_svm_state.host_save_pa);
    kprintf("IOPM:        0x%llx\n", (unsigned long long)g_svm_state.iopm_pa);
    kprintf("MSRPM:       0x%llx\n", (unsigned long long)g_svm_state.msrpm_pa);
    kprintf("Revision:    %u\n", g_svm_state.svm_revision);
    kprintf("ASIDs:       %u (next: %u)\n", g_svm_state.nasid, g_svm_state.next_asid);
    kprintf("Features:    NPT=%d NRIP=%d AVIC=%d VGIF=%d\n",
            g_svm_state.has_npt, g_svm_state.has_nrip,
            g_svm_state.has_avic, g_svm_state.has_vgif);
    kprintf("========================\n");
}

void svm_dump_vmcb(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb;

    if (!vcpu || !vcpu->vmcb) {
        kprintf("SVM: Invalid vCPU for VMCB dump\n");
        return;
    }

    vmcb = vcpu->vmcb;

    kprintf("=== VMCB Dump (vCPU %u) ===\n", vcpu->vcpu_id);
    kprintf("Control Area:\n");
    kprintf("  Intercept CR:    0x%08x\n", vmcb->control.intercept_cr);
    kprintf("  Intercept DR:    0x%08x\n", vmcb->control.intercept_dr);
    kprintf("  Intercept Misc1: 0x%08x\n", vmcb->control.intercept_misc1);
    kprintf("  Intercept Misc2: 0x%08x\n", vmcb->control.intercept_misc2);
    kprintf("  Guest ASID:      %u\n", vmcb->control.guest_asid);
    kprintf("  Exit Code:       0x%llx\n", (unsigned long long)vmcb->control.exit_code);
    kprintf("  Exit Info 1:     0x%llx\n", (unsigned long long)vmcb->control.exit_info_1);
    kprintf("  Exit Info 2:     0x%llx\n", (unsigned long long)vmcb->control.exit_info_2);
    kprintf("State Save Area:\n");
    kprintf("  CS:   sel=0x%04x base=0x%llx limit=0x%08x\n",
            vmcb->state.cs.selector, (unsigned long long)vmcb->state.cs.base,
            vmcb->state.cs.limit);
    kprintf("  RIP:  0x%llx\n", (unsigned long long)vmcb->state.rip);
    kprintf("  RSP:  0x%llx\n", (unsigned long long)vmcb->state.rsp);
    kprintf("  RAX:  0x%llx\n", (unsigned long long)vmcb->state.rax);
    kprintf("  CR0:  0x%llx\n", (unsigned long long)vmcb->state.cr0);
    kprintf("  CR3:  0x%llx\n", (unsigned long long)vmcb->state.cr3);
    kprintf("  CR4:  0x%llx\n", (unsigned long long)vmcb->state.cr4);
    kprintf("  EFER: 0x%llx\n", (unsigned long long)vmcb->state.efer);
    kprintf("  RFLAGS: 0x%llx\n", (unsigned long long)vmcb->state.rflags);
    kprintf("==========================\n");
}

void svm_dump_vcpu(svm_vcpu_t *vcpu)
{
    if (!vcpu) {
        kprintf("SVM: Invalid vCPU for dump\n");
        return;
    }

    kprintf("=== vCPU %u State ===\n", vcpu->vcpu_id);
    kprintf("VMCB PA:    0x%llx\n", (unsigned long long)vcpu->vmcb_pa);
    kprintf("ASID:       %u\n", vcpu->asid);
    kprintf("Launched:   %d\n", vcpu->launched);
    kprintf("Running:    %d\n", vcpu->running);
    kprintf("Exit Count: %llu\n", (unsigned long long)vcpu->exit_count);
    kprintf("Last Exit:  0x%llx\n", (unsigned long long)vcpu->last_exit_code);
    kprintf("GPRs:\n");
    kprintf("  RBX: 0x%llx  RCX: 0x%llx\n",
            (unsigned long long)vcpu->rbx, (unsigned long long)vcpu->rcx);
    kprintf("  RDX: 0x%llx  RSI: 0x%llx\n",
            (unsigned long long)vcpu->rdx, (unsigned long long)vcpu->rsi);
    kprintf("  RDI: 0x%llx  RBP: 0x%llx\n",
            (unsigned long long)vcpu->rdi, (unsigned long long)vcpu->rbp);
    kprintf("  R8:  0x%llx  R9:  0x%llx\n",
            (unsigned long long)vcpu->r8, (unsigned long long)vcpu->r9);
    kprintf("  R10: 0x%llx  R11: 0x%llx\n",
            (unsigned long long)vcpu->r10, (unsigned long long)vcpu->r11);
    kprintf("  R12: 0x%llx  R13: 0x%llx\n",
            (unsigned long long)vcpu->r12, (unsigned long long)vcpu->r13);
    kprintf("  R14: 0x%llx  R15: 0x%llx\n",
            (unsigned long long)vcpu->r14, (unsigned long long)vcpu->r15);
    kprintf("=====================\n");
}

const char *svm_exit_code_name(uint64_t exit_code)
{
    switch (exit_code) {
    case SVM_EXIT_CR0_READ:     return "CR0_READ";
    case SVM_EXIT_CR3_READ:     return "CR3_READ";
    case SVM_EXIT_CR4_READ:     return "CR4_READ";
    case SVM_EXIT_CR0_WRITE:    return "CR0_WRITE";
    case SVM_EXIT_CR3_WRITE:    return "CR3_WRITE";
    case SVM_EXIT_CR4_WRITE:    return "CR4_WRITE";
    case SVM_EXIT_EXCP_DE:      return "EXCEPTION_DE";
    case SVM_EXIT_EXCP_DB:      return "EXCEPTION_DB";
    case SVM_EXIT_EXCP_BP:      return "EXCEPTION_BP";
    case SVM_EXIT_EXCP_UD:      return "EXCEPTION_UD";
    case SVM_EXIT_EXCP_GP:      return "EXCEPTION_GP";
    case SVM_EXIT_EXCP_PF:      return "EXCEPTION_PF";
    case SVM_EXIT_INTR:         return "INTR";
    case SVM_EXIT_NMI:          return "NMI";
    case SVM_EXIT_SMI:          return "SMI";
    case SVM_EXIT_INIT:         return "INIT";
    case SVM_EXIT_VINTR:        return "VINTR";
    case SVM_EXIT_CPUID:        return "CPUID";
    case SVM_EXIT_HLT:          return "HLT";
    case SVM_EXIT_INVLPG:       return "INVLPG";
    case SVM_EXIT_IOIO:         return "IOIO";
    case SVM_EXIT_MSR:          return "MSR";
    case SVM_EXIT_SHUTDOWN:     return "SHUTDOWN";
    case SVM_EXIT_VMRUN:        return "VMRUN";
    case SVM_EXIT_VMMCALL:      return "VMMCALL";
    case SVM_EXIT_NPF:          return "NPF";
    default:                    return "UNKNOWN";
    }
}

int svm_run_test(void)
{
    svm_vcpu_t *vcpu;

    kprintf("SVM: Running self-test...\n");

    if (!g_svm_state.initialized) {
        kprintf("SVM: Test failed - not initialized\n");
        return -ENOTSUP;
    }

    /* Create a test vCPU */
    vcpu = svm_vcpu_create();
    if (!vcpu) {
        kprintf("SVM: Test failed - could not create vCPU\n");
        return -ENOMEM;
    }

    kprintf("SVM: Test vCPU created successfully\n");
    kprintf("     VMCB at:     0x%llx\n", (unsigned long long)vcpu->vmcb_pa);
    kprintf("     ASID:        %u\n", vcpu->asid);
    kprintf("     Guest RIP:   0x%llx\n", (unsigned long long)vcpu->vmcb->state.rip);
    kprintf("     Guest RSP:   0x%llx\n", (unsigned long long)vcpu->vmcb->state.rsp);
    kprintf("     Guest CR0:   0x%llx\n", (unsigned long long)vcpu->vmcb->state.cr0);
    kprintf("     Guest EFER:  0x%llx\n", (unsigned long long)vcpu->vmcb->state.efer);

    /* Verify IOPM and MSRPM are set */
    if (vcpu->vmcb->control.iopm_base_pa != g_svm_state.iopm_pa) {
        kprintf("SVM: Test failed - IOPM not set correctly\n");
        svm_vcpu_destroy(vcpu);
        return -EIO;
    }

    if (vcpu->vmcb->control.msrpm_base_pa != g_svm_state.msrpm_pa) {
        kprintf("SVM: Test failed - MSRPM not set correctly\n");
        svm_vcpu_destroy(vcpu);
        return -EIO;
    }

    /* Clean up */
    svm_vcpu_destroy(vcpu);

    kprintf("SVM: Self-test passed\n");
    return 0;
}

/* ===========================================================================
 * Event Injection
 * ===========================================================================
 */

void svm_inject_event(svm_vcpu_t *vcpu, uint8_t vector, uint32_t type,
                      uint32_t error_code, bool has_error)
{
    uint64_t event;

    if (!vcpu || !vcpu->vmcb) {
        return;
    }

    event = SVM_EVTINJ_VALID | type | vector;
    if (has_error) {
        event |= SVM_EVTINJ_EV;
        event |= ((uint64_t)error_code << SVM_EVTINJ_ERRORCODE_SHIFT);
    }

    vcpu->vmcb->control.event_inj = event;
    vcpu->pending_event = true;
}

void svm_inject_exception(svm_vcpu_t *vcpu, uint8_t vector)
{
    svm_inject_event(vcpu, vector, SVM_EVTINJ_TYPE_EXCP, 0, false);
}

void svm_inject_exception_ec(svm_vcpu_t *vcpu, uint8_t vector, uint32_t error_code)
{
    svm_inject_event(vcpu, vector, SVM_EVTINJ_TYPE_EXCP, error_code, true);
}

void svm_inject_interrupt(svm_vcpu_t *vcpu, uint8_t vector)
{
    svm_inject_event(vcpu, vector, SVM_EVTINJ_TYPE_INTR, 0, false);
}

/* ===========================================================================
 * VM Entry - Real Implementation using Assembly
 * ===========================================================================
 */

/* TSC_AUX: neither VMRUN nor VMLOAD switches it, and RDPID reads it with no
 * intercept available, so without this a guest read the host's value.
 * RDTSCP stays intercepted (vmexit.c); RDPID needs the real register to
 * hold the guest's value. The hypervisor never reads TSC_AUX itself, so the
 * guest value is written before VMRUN when it differs from what the
 * register holds and is left there after the exit. Only the BSP runs
 * guests, so one cached value is enough (like the IBPB slot in
 * security/side_channel). */
#define SVM_MSR_TSC_AUX 0xC0000103

static void svm_load_guest_tsc_aux(const svm_vcpu_t *vcpu)
{
    static int8_t has_tsc_aux = -1;             /* -1: not checked yet */
    static uint64_t loaded = ~0ULL;             /* never a valid value */
    uint64_t value = (uint32_t)vcpu->msr_tsc_aux;

    if (has_tsc_aux < 0) {
        cpuid_regs_t r;
        bool rdtscp = false, rdpid = false;

        cpuid(0x80000000, 0, &r);
        if (r.eax >= 0x80000001) {
            cpuid(0x80000001, 0, &r);
            rdtscp = (r.edx & (1U << 27)) != 0;
        }
        cpuid(0, 0, &r);
        if (r.eax >= 7) {
            cpuid(7, 0, &r);
            rdpid = (r.ecx & (1U << 22)) != 0;
        }
        has_tsc_aux = (rdtscp || rdpid) ? 1 : 0;
    }
    if (!has_tsc_aux || value == loaded)
        return;
    wrmsr(SVM_MSR_TSC_AUX, value);
    loaded = value;
}

uint64_t svm_vmrun(svm_vcpu_t *vcpu)
{
    uint64_t exit_code;

    if (!vcpu || !vcpu->vmcb) {
        return SVM_EXIT_INVALID;
    }

    /* svm_vmrun_asm swaps FS/GS/TR/syscall MSRs through this page; never
     * run a guest on the host's copies. */
    if (!g_svm_host_vmsave_pa) {
        kprintf("SVM: no host VMSAVE area, refusing VMRUN\n");
        return SVM_EXIT_INVALID;
    }

    /* VMRUN switches neither the x87/SSE/AVX registers nor XCR0:
     * svm_vmrun_asm loads both from here (guest_fpu_svm_enter) and saves
     * them again (guest_fpu_svm_exit) while GIF is clear. */
    if (!vcpu->fpu_area) {
        vcpu->fpu_area = guest_fpu_alloc();
        if (!vcpu->fpu_area) {
            kprintf("SVM: no memory for the guest FPU state, refusing VMRUN\n");
            return SVM_EXIT_INVALID;
        }
    }

    svm_load_guest_tsc_aux(vcpu);

    /* Nested SVM: an event for L2 that L1 intercepts becomes L1's #VMEXIT
     * here (which points vcpu->vmcb back at VMCB01). */
    if (vcpu->nested)
        nsvm_prepare_entry(vcpu);

    /* Save host CR3 for potential use during exit handling */
    __asm__ volatile("mov %%cr3, %0" : "=r"(vcpu->host_cr3));

    /* Mark as running */
    vcpu->running = true;
    vcpu->launched = true;

    /* Update VMCB statistics */
    g_svm_state.vmrun_count++;

    /* 
     * Call the assembly VMRUN wrapper.
     * This function:
     *   1. Saves host callee-saved registers
     *   2. Clears GIF (CLGI)
     *   3. Loads guest GPRs from vcpu structure
     *   4. Executes VMRUN instruction
     *   5. Saves guest GPRs to vcpu structure after exit
     *   6. Sets GIF (STGI)
     *   7. Returns exit code from VMCB
     *
     * Side-channel hooks immediately around it: IBPB when this CPU last
     * ran a different vCPU and VERW (MDS) before the entry, IA32_SPEC_CTRL
     * re-written after the exit when IBRS is not enhanced
     * (security/side_channel). Every SVM run loop (guest_test.c, the
     * Linux guest loop in kernel_main.c) enters guests through here.
     */
    mitigations_on_vmentry(vcpu, false);
    exit_code = svm_vmrun_asm(vcpu);
    mitigations_on_vmexit();

    /* Update state after VM exit */
    vcpu->running = false;
    vcpu->exit_count++;
    vcpu->last_exit_code = exit_code;
    g_svm_state.vmexit_count++;

    return exit_code;
}

/* ===========================================================================
 * Long Mode and Protected Mode Setup
 * ===========================================================================
 */

void svm_vmcb_setup_long_mode(svm_vcpu_t *vcpu, uint64_t entry_rip,
                               uint64_t entry_rsp, uint64_t cr3)
{
    vmcb_t *vmcb;

    if (!vcpu || !vcpu->vmcb) {
        return;
    }

    vmcb = vcpu->vmcb;

    /* Enable long mode in EFER */
    vmcb->state.efer = EFER_SVME | BIT(8) | BIT(10);  /* SVME + LME + LMA */

    /* Set up CR0 for protected mode with paging */
    vmcb->state.cr0 = BIT(0) | BIT(31);  /* PE + PG */
    vmcb->state.cr3 = cr3;
    vmcb->state.cr4 = BIT(5);  /* PAE */

    /* Set up 64-bit code segment */
    vmcb->state.cs.selector = 0x08;
    vmcb->state.cs.base = 0;
    vmcb->state.cs.limit = 0xFFFFFFFF;
    vmcb->state.cs.attrib = SVM_SEG_ATTR_CODE64;

    /* Set up 64-bit data segments */
    vmcb->state.ds.selector = 0x10;
    vmcb->state.ds.base = 0;
    vmcb->state.ds.limit = 0xFFFFFFFF;
    vmcb->state.ds.attrib = SVM_SEG_ATTR_DATA;
    vmcb->state.es = vmcb->state.ds;
    vmcb->state.ss = vmcb->state.ds;
    vmcb->state.fs = vmcb->state.ds;
    vmcb->state.gs = vmcb->state.ds;

    /* Set entry point */
    vmcb->state.rip = entry_rip;
    vmcb->state.rsp = entry_rsp;
    vmcb->state.rflags = 0x202;

    kprintf("SVM: Configured for 64-bit long mode, RIP=0x%llx\n",
            (unsigned long long)entry_rip);
}

void svm_vmcb_setup_protected_mode(svm_vcpu_t *vcpu, uint32_t entry_eip,
                                    uint32_t entry_esp)
{
    vmcb_t *vmcb;

    if (!vcpu || !vcpu->vmcb) {
        return;
    }

    vmcb = vcpu->vmcb;

    /* Enable protected mode */
    vmcb->state.cr0 = BIT(0);  /* PE */
    vmcb->state.cr3 = 0;
    vmcb->state.cr4 = 0;
    vmcb->state.efer = EFER_SVME;

    /* Set up 32-bit code segment */
    vmcb->state.cs.selector = 0x08;
    vmcb->state.cs.base = 0;
    vmcb->state.cs.limit = 0xFFFFFFFF;
    vmcb->state.cs.attrib = SVM_SEG_ATTR_CODE32;

    /* Set up 32-bit data segments */
    vmcb->state.ds.selector = 0x10;
    vmcb->state.ds.base = 0;
    vmcb->state.ds.limit = 0xFFFFFFFF;
    vmcb->state.ds.attrib = SVM_SEG_ATTR_DATA32;
    vmcb->state.es = vmcb->state.ds;
    vmcb->state.ss = vmcb->state.ds;
    vmcb->state.fs = vmcb->state.ds;
    vmcb->state.gs = vmcb->state.ds;

    /* Set entry point */
    vmcb->state.rip = entry_eip;
    vmcb->state.rsp = entry_esp;
    vmcb->state.rflags = 0x202;

    kprintf("SVM: Configured for 32-bit protected mode, EIP=0x%x\n", entry_eip);
}
